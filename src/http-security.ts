import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { isIPv4, isIPv6 } from 'node:net';
import { networkInterfaces } from 'node:os';

const MIN_TOKEN_LENGTH = 16;
const TOKEN = /^[A-Za-z0-9._~+/-]+=*$/;
const AUTHORITY = /^(\[[0-9a-f:.]+\]|[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?)(?::(\d{1,5}))?$/;
const LOOPBACK_NAMES = ['localhost', '127.0.0.1', '[::1]'];
const WILDCARD_BINDS = new Set(['', '0.0.0.0', '::']);

export const TOKEN_VARIABLE = 'HELA_MEMBRANE_HTTP_TOKEN';
export const INSECURE_VARIABLE = 'HELA_MEMBRANE_HTTP_ALLOW_INSECURE';
export const HOSTS_VARIABLE = 'HELA_MEMBRANE_HTTP_ALLOWED_HOSTS';
export const ORIGINS_VARIABLE = 'HELA_MEMBRANE_HTTP_ALLOWED_ORIGINS';
export const BODY_VARIABLE = 'HELA_MEMBRANE_HTTP_MAX_BODY_BYTES';

export interface HttpSecurityOptions {
  token?: string;
  allowInsecure?: boolean;
  allowedHosts?: string[];
  allowedOrigins?: string[];
  maxBodyBytes?: number;
  bodyTimeoutMs?: number;
}

export class HttpConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HttpConfigurationError';
  }
}

export interface Rejection {
  status: 400 | 401 | 403;
  message: string;
}

/**
 * Only literal loopback addresses count. A name can resolve to anything, and an IPv4-mapped address is not worth
 * guessing about, so both are treated as network binds.
 */
export function isLoopbackBind(host: string): boolean {
  return host === '::1' || (isIPv4(host) && host.startsWith('127.'));
}

function listFrom(variable: string): string[] {
  return (process.env[variable] ?? '').split(',').map(item => item.trim()).filter(Boolean);
}

function parseAuthority(value: string): { name: string; port: string | undefined } | undefined {
  const match = AUTHORITY.exec(value.toLowerCase());
  if (!match?.[1]) return undefined;
  if (match[2] !== undefined && Number(match[2]) > 65535) return undefined;
  if (match[1].startsWith('[') && !isIPv6(match[1].slice(1, -1))) return undefined;
  return { name: match[1], port: match[2] };
}

function bracketed(address: string): string {
  const bare = address.split('%')[0] ?? address;
  return isIPv6(bare) ? `[${bare.toLowerCase()}]` : bare.toLowerCase();
}

/** Values of one header as sent. `req.headers` keeps only the first of a repeated Host or Authorization. */
function headerValues(req: IncomingMessage, name: string): string[] {
  const values: string[] = [];
  for (let index = 0; index + 1 < req.rawHeaders.length; index += 2) {
    if (req.rawHeaders[index]?.toLowerCase() === name) values.push(req.rawHeaders[index + 1] ?? '');
  }
  return values;
}

const digest = (value: string): Buffer => createHash('sha256').update(value).digest();

/** Validated HTTP access rules. Construction fails on any configuration that would expose the server by accident. */
export class HttpSecurity {
  readonly maxBodyBytes: number;
  readonly bodyTimeoutMs: number;
  /** True when a network bind was explicitly allowed to run without authentication. */
  readonly insecure: boolean;
  private readonly tokenDigest: Buffer | undefined;
  private readonly allowedHosts: Array<{ name: string; port: string | undefined }>;
  private readonly allowedOrigins: ReadonlySet<string>;

  constructor(private readonly bindHost: string, options: HttpSecurityOptions = {}) {
    const token = options.token ?? process.env[TOKEN_VARIABLE];
    if (token !== undefined && (token.length < MIN_TOKEN_LENGTH || !TOKEN.test(token))) {
      throw new HttpConfigurationError(
        `${TOKEN_VARIABLE} must be at least ${MIN_TOKEN_LENGTH} characters of A-Z a-z 0-9 . _ ~ + / - (for example: openssl rand -hex 32)`);
    }
    this.tokenDigest = token === undefined ? undefined : digest(token);

    const allowInsecure = options.allowInsecure ?? process.env[INSECURE_VARIABLE] === 'true';
    this.insecure = !this.tokenDigest && !isLoopbackBind(bindHost);
    if (this.insecure && !allowInsecure) {
      throw new HttpConfigurationError(
        `Refusing to serve HTTP on '${bindHost}' without authentication. Set ${TOKEN_VARIABLE} (clients send it as a Bearer token), ` +
        `bind to 127.0.0.1, or accept unauthenticated access with ${INSECURE_VARIABLE}=true.`);
    }

    this.allowedHosts = (options.allowedHosts ?? listFrom(HOSTS_VARIABLE)).map(value => {
      const authority = parseAuthority(value);
      if (!authority) throw new HttpConfigurationError(`${HOSTS_VARIABLE}: '${value}' is not a host or host:port`);
      return authority;
    });
    this.allowedOrigins = new Set((options.allowedOrigins ?? listFrom(ORIGINS_VARIABLE)).map(value => {
      const origin = URL.canParse(value) ? new URL(value).origin : 'null';
      if (!/^https?:/.test(origin) || origin !== value.toLowerCase()) {
        throw new HttpConfigurationError(`${ORIGINS_VARIABLE}: '${value}' is not an origin such as https://app.example.com`);
      }
      return origin;
    }));

    this.maxBodyBytes = options.maxBodyBytes ?? Number(process.env[BODY_VARIABLE] || 1024 * 1024);
    if (!Number.isSafeInteger(this.maxBodyBytes) || this.maxBodyBytes <= 0) {
      throw new HttpConfigurationError(`${BODY_VARIABLE} must be a positive integer number of bytes`);
    }
    this.bodyTimeoutMs = options.bodyTimeoutMs ?? 15_000;
  }

  /** Host and Origin rules, which apply with and without a token: they are what stops DNS rebinding. */
  checkSource(req: IncomingMessage, listeningPort: number): Rejection | undefined {
    const hosts = headerValues(req, 'host');
    const authority = hosts.length === 1 && hosts[0] ? parseAuthority(hosts[0]) : undefined;
    if (!authority) return { status: 400, message: 'Exactly one valid Host header is required' };
    if (!this.isAllowedHost(authority, String(listeningPort))) {
      return { status: 403, message: `Host is not allowed. Add it to ${HOSTS_VARIABLE} on the server.` };
    }

    const origins = headerValues(req, 'origin');
    if (origins.length > 1 || (origins.length === 1 && !this.allowedOrigins.has(origins[0] ?? ''))) {
      return { status: 403, message: `Origin is not allowed. Add it to ${ORIGINS_VARIABLE} on the server.` };
    }
    return undefined;
  }

  checkToken(req: IncomingMessage): Rejection | undefined {
    if (!this.tokenDigest) return undefined;
    const values = headerValues(req, 'authorization');
    const presented = values.length === 1 ? /^Bearer +(\S+)$/i.exec(values[0] ?? '')?.[1] : undefined;
    if (presented !== undefined && timingSafeEqual(digest(presented), this.tokenDigest)) return undefined;
    return { status: 401, message: 'Unauthorized' };
  }

  /**
   * The bind address, loopback names and, for a wildcard bind, this machine's own addresses, all at the listening
   * port. Names and mapped ports have to be configured.
   */
  private isAllowedHost({ name, port }: { name: string; port: string | undefined }, listeningPort: string): boolean {
    if (this.allowedHosts.some(allowed => allowed.name === name
      && (allowed.port === port || (allowed.port === undefined && port === listeningPort)))) return true;
    if ((port ?? '80') !== listeningPort) return false;
    if (LOOPBACK_NAMES.includes(name)) return true;
    if (!WILDCARD_BINDS.has(this.bindHost)) return name === bracketed(this.bindHost);
    return Object.values(networkInterfaces()).some(addresses => addresses?.some(({ address }) => bracketed(address) === name));
  }
}
