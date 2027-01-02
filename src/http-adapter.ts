import http from 'node:http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { HttpSecurity, INSECURE_VARIABLE, type HttpSecurityOptions, type Rejection } from './http-security.js';
import { VERSION } from './version.js';

export interface HttpAdapterOptions {
  port?: number;
  host?: string;
  serverFactory?: () => Server;
  /** Overrides for the HELA_MEMBRANE_HTTP_* environment variables. */
  security?: HttpSecurityOptions;
}

class BodyError extends Error {
  constructor(readonly status: 400 | 408 | 413, message: string) {
    super(message);
  }
}

/** Reads a request body within a size and time limit, without buffering past either. */
function readBody(req: http.IncomingMessage, maxBytes: number, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const settle = (finish: () => void): void => {
      clearTimeout(timer);
      req.off('data', onData).off('end', onEnd).off('close', onClose);
      finish();
    };
    const fail = (error: BodyError): void => settle(() => {
      req.pause();
      reject(error);
    });
    const tooLarge = (): void => fail(new BodyError(413, `Request body exceeds ${maxBytes} bytes`));
    const onData = (chunk: Buffer): void => {
      size += chunk.length;
      if (size > maxBytes) tooLarge();
      else chunks.push(chunk);
    };
    const onEnd = (): void => settle(() => resolve(Buffer.concat(chunks).toString('utf8')));
    const onClose = (): void => fail(new BodyError(400, 'Request was aborted'));
    const timer = setTimeout(() => fail(new BodyError(408, 'Request body was not received in time')), timeoutMs);
    req.on('error', () => {});
    if (Number(req.headers['content-length']) > maxBytes) return tooLarge();
    req.on('data', onData).on('end', onEnd).on('close', onClose);
  });
}

/** Answers without reading the rest of the request, so the connection cannot be reused. */
function refuse(res: http.ServerResponse, status: number, message: string): void {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    Connection: 'close',
    ...(status === 401 ? { 'WWW-Authenticate': 'Bearer' } : {}),
  });
  res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message }, id: null }));
}

/**
 * MCP 2026 Stateless HTTP Transport Adapter for FileSystem MCP (Membrane).
 *
 * Every request passes the Host, Origin and bearer token checks before its body is read or a server is created.
 * The only unauthenticated answers are GET /healthz and CORS preflights from allowed origins.
 */
export class HttpAdapter {
  private serverFactory: () => Server;
  private readonly options: { port: number; host: string };
  private readonly security: HttpSecurity;
  private httpServer?: http.Server;

  constructor(serverOrFactory: Server | (() => Server), options: HttpAdapterOptions = {}) {
    this.serverFactory = typeof serverOrFactory === 'function'
      ? serverOrFactory
      : (options.serverFactory ?? (() => serverOrFactory));
    this.options = {
      port: options.port ?? 8013,
      host: options.host ?? '0.0.0.0',
    };
    this.security = new HttpSecurity(this.options.host, options.security);
  }

  /** The port actually bound, which differs from the configured one when that is 0. */
  get port(): number {
    const address = this.httpServer?.address();
    return address && typeof address === 'object' ? address.port : this.options.port;
  }

  /** Runs the access checks. True when the request was answered here and must go no further. */
  private intercept(req: http.IncomingMessage, res: http.ServerResponse): boolean {
    const answer = ({ status, message }: Rejection): true => {
      refuse(res, status, message);
      return true;
    };
    const badSource = this.security.checkSource(req, this.port);
    if (badSource) return answer(badSource);
    if (!req.url?.startsWith('/')) return answer({ status: 400, message: 'Invalid request target' });

    if (req.headers.origin) {
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
      res.setHeader('Access-Control-Expose-Headers', 'mcp-protocol-version, mcp-method, mcp-name');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Cache-Control': 'no-store',
        Allow: 'GET, POST, OPTIONS',
        ...(req.headers.origin ? {
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-name',
        } : {}),
      });
      res.end();
      return true;
    }
    if (req.method === 'GET' && new URL(req.url, 'http://internal.invalid').pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ status: 'ok', server: 'filesystem-mcp', role: 'hela-membrane' }));
      return true;
    }
    const unauthorized = this.security.checkToken(req);
    return unauthorized ? answer(unauthorized) : false;
  }

  async start(): Promise<void> {
    this.httpServer = http.createServer(async (req, res) => {
      try {
        if (this.intercept(req, res)) return;
        const { pathname } = new URL(req.url || '/', 'http://internal.invalid');

        if (req.method === 'GET' && (pathname === '/discovery' || pathname === '/mcp')) {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Cache-Control': 'private, no-store',
            'mcp-protocol-version': '2026-07-28',
          });
          res.end(JSON.stringify({
            name: 'filesystem-mcp-server',
            version: VERSION,
            protocolVersion: '2026-07-28',
            role: 'hela-membrane',
            capabilities: {
              tools: { listChanged: false },
              resources: { listChanged: false },
            },
            cache: {
              tools: { ttlMs: 300000, scope: 'global' },
              resources: { ttlMs: 300000, scope: 'global' },
            },
            endpoints: {
              mcp: '/mcp',
              health: '/healthz',
              discovery: '/discovery',
            },
          }));
          return;
        }

        if (req.method === 'POST' && (pathname === '/' || pathname === '/mcp')) {
          const clientVersion = req.headers['mcp-protocol-version'] as string | undefined;
          if (!clientVersion || clientVersion === '2026-07-28') {
            req.headers['mcp-protocol-version'] = '2025-06-18';
          }
          const accept = (req.headers['accept'] as string) || '';
          if (!accept.includes('text/event-stream') || !accept.includes('application/json')) {
            req.headers['accept'] = 'application/json, text/event-stream';
          }

          let hasAccept = false;
          let hasProtocol = false;
          if (req.rawHeaders) {
            for (let i = 0; i < req.rawHeaders.length; i += 2) {
              const rawH = req.rawHeaders[i];
              if (rawH) {
                const h = rawH.toLowerCase();
                if (h === 'accept') {
                  req.rawHeaders[i + 1] = 'application/json, text/event-stream';
                  hasAccept = true;
                } else if (h === 'mcp-protocol-version') {
                  if (!clientVersion || clientVersion === '2026-07-28') {
                    req.rawHeaders[i + 1] = '2025-06-18';
                  }
                  hasProtocol = true;
                }
              }
            }
            if (!hasAccept) {
              req.rawHeaders.push('Accept', 'application/json, text/event-stream');
            }
            if (!hasProtocol) {
              req.rawHeaders.push('Mcp-Protocol-Version', '2025-06-18');
            }
          }

          const mcpMethod = (req.headers['mcp-method'] as string) || '';
          const mcpName = (req.headers['mcp-name'] as string) || '';

          if (mcpMethod) res.setHeader('mcp-method', mcpMethod);
          if (mcpName) res.setHeader('mcp-name', mcpName);
          res.setHeader('mcp-protocol-version', clientVersion || '2026-07-28');

          const rawBody = await readBody(req, this.security.maxBodyBytes, this.security.bodyTimeoutMs);
          let parsedBody: Record<string, unknown> | null;
          try {
            const parsed = rawBody ? JSON.parse(rawBody) : null;
            parsedBody = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
              ? parsed as Record<string, unknown>
              : null;
          } catch {
            parsedBody = null;
          }

          const method = typeof parsedBody?.['method'] === 'string' ? parsedBody['method'] : mcpMethod;

          if (method === 'server/discover') {
            const id = parsedBody?.['id'] ?? null;
            res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' });
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id,
              result: {
                name: 'filesystem-mcp-server',
                version: VERSION,
                protocolVersion: '2026-07-28',
                role: 'hela-membrane',
                capabilities: { tools: {}, resources: {} },
                cache: { tools: { ttlMs: 300000, scope: 'global' } }
              }
            }));
            return;
          }

          try {
            const mcpServer = this.serverFactory();
            const transport = new StreamableHTTPServerTransport({
              enableJsonResponse: true,
            });
            res.on('close', () => {
              transport.close().catch(() => {});
              mcpServer.close().catch(() => {});
            });
            await mcpServer.connect(transport);
            await transport.handleRequest(req, res, parsedBody as Parameters<typeof transport.handleRequest>[2]);
          } catch (transportErr) {
            console.error('Stateless transport error:', transportErr);
            if (!res.headersSent) {
              res.writeHead(500, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({
                jsonrpc: '2.0',
                error: { code: -32603, message: 'Internal server error' },
                id: parsedBody?.['id'] ?? null,
              }));
            }
          }
          return;
        }

        if (req.method === 'GET' && (pathname === '/' || pathname === '/mcp')) {
          res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST, GET' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32000, message: 'Method not allowed in stateless mode. Use POST.' },
            id: null,
          }));
          return;
        }

        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not Found', endpoints: ['/mcp', '/healthz', '/discovery'] }));
      } catch (err) {
        if (err instanceof BodyError) {
          if (!res.headersSent && !res.destroyed) refuse(res, err.status, err.message);
          return;
        }
        console.error('Error handling HTTP request:', err);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32603, message: 'Internal server error' },
            id: null,
          }));
        }
      }
    });

    return new Promise((resolve, reject) => {
      this.httpServer!.listen(this.options.port, this.options.host, () => {
        console.error(
          `FileSystem MCP Server running on HTTP (${this.options.host}:${this.port}, stateless MCP 2026)`
        );
        if (this.security.insecure) {
          console.error(`WARNING: ${INSECURE_VARIABLE} is active; anyone who can reach this port can use every tool without authentication.`);
        }
        resolve();
      });
      this.httpServer!.on('error', reject);
    });
  }

  async close(): Promise<void> {
    if (this.httpServer) {
      await new Promise<void>((resolve) => {
        this.httpServer!.close(() => resolve());
      });
    }
  }
}
