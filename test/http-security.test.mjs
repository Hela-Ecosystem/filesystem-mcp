import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { networkInterfaces } from 'node:os';
import { resolve } from 'node:path';
import { HttpAdapter } from '../dist/http-adapter.js';
import { HttpSecurity, isLoopbackBind } from '../dist/http-security.js';
import { FileSystemMCPServer } from '../dist/server.js';

for (const key of Object.keys(process.env)) if (key.startsWith('HELA_MEMBRANE_HTTP_')) delete process.env[key];
const TOKEN = 'correct-horse-battery-staple';
const bearer = { Authorization: `Bearer ${TOKEN}` };
const mcp = new FileSystemMCPServer();
const running = [];
after(() => Promise.all(running.map(adapter => adapter.close())));

async function serve(host, security) {
  const stats = { created: 0 };
  const adapter = new HttpAdapter(() => { stats.created++; return mcp.createMcpServer(); }, { host, port: 0, security });
  await adapter.start();
  running.push(adapter);
  return { adapter, port: adapter.port, stats };
}

/** Raw request, so Host, Origin and repeated headers can be forged. `headers` may be a flat [name, value, ...] list. */
function send(port, { method = 'POST', path = '/mcp', headers = {}, body, address = '127.0.0.1' } = {}) {
  return new Promise((done, fail) => {
    const request = http.request({ host: address, port, method, path, headers, agent: false }, (response) => {
      let text = '';
      response.on('data', chunk => { text += chunk; }).on('end', () => done({
        status: response.statusCode, headers: response.headers, body: text && JSON.parse(text),
      }));
    });
    request.on('error', fail);
    request.end(body);
  });
}
const rpc = (method, params = {}) => JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
const json = { 'Content-Type': 'application/json' };

test('startup refuses a network bind without a token and never listens', async () => {
  for (const host of ['0.0.0.0', '::', '192.168.1.5', '100.64.0.7', 'localhost', 'example.test', '::ffff:127.0.0.1', '']) {
    assert.equal(isLoopbackBind(host), false, host);
    assert.throws(() => new HttpAdapter(() => mcp.createMcpServer(), { host, port: 0 }), /without authentication/, host);
    assert.doesNotThrow(() => new HttpSecurity(host, { token: TOKEN }));
    assert.equal(new HttpSecurity(host, { allowInsecure: true }).insecure, true);
    assert.equal(new HttpSecurity(host, { allowInsecure: true, token: TOKEN }).insecure, false);
  }
  for (const host of ['127.0.0.1', '127.8.8.8', '::1']) assert.equal(new HttpSecurity(host).insecure, false);
  await assert.rejects(new FileSystemMCPServer().run({ transport: 'http', port: 0 }), /without authentication/);
});

test('configuration: bad tokens, near-miss opt-ins and malformed lists are refused', () => {
  const withEnv = (name, value, check) => {
    process.env[name] = value;
    try { check(); } finally { delete process.env[name]; }
  };
  for (const token of ['', '   ', 'short', 'has spaces in the middle', `${TOKEN}\n`]) {
    withEnv('HELA_MEMBRANE_HTTP_TOKEN', token, () => assert.throws(() => new HttpSecurity('127.0.0.1'), /HTTP_TOKEN must be/, JSON.stringify(token)));
  }
  for (const value of ['', '1', 'TRUE', 'yes', 'true ', 'ture']) {
    withEnv('HELA_MEMBRANE_HTTP_ALLOW_INSECURE', value, () => assert.throws(() => new HttpSecurity('0.0.0.0'), /without authentication/, value));
  }
  withEnv('HELA_MEMBRANE_HTTP_ALLOW_INSECURE', 'true', () => assert.equal(new HttpSecurity('0.0.0.0').insecure, true));
  for (const host of ['*', 'http://a.test', 'a.test/path', 'a.test:99999']) assert.throws(() => new HttpSecurity('127.0.0.1', { allowedHosts: [host] }), /ALLOWED_HOSTS/);
  for (const origin of ['*', 'null', 'https://a.test/path', 'a.test', 'file:///x']) assert.throws(() => new HttpSecurity('127.0.0.1', { allowedOrigins: [origin] }), /ALLOWED_ORIGINS/);
});

test('every route needs the token, and a rejected request reaches neither body parsing nor a server', async () => {
  const { port, stats } = await serve('127.0.0.1', { token: TOKEN, allowInsecure: true });
  const host = { Host: `127.0.0.1:${port}` };
  const credentials = [
    {}, { Authorization: '' }, { Authorization: 'Bearer' }, { Authorization: 'Bearer wrong-token-of-some-length' },
    { Authorization: `Basic ${TOKEN}` }, { Authorization: `Bearer ${TOKEN} extra` }, { Authorization: `Bearer ${TOKEN}x` }, { Authorization: TOKEN },
  ];
  const requests = [
    ...['/', '/mcp'].flatMap(path => ['tools/list', 'tools/call', 'resources/read', 'server/discover'].map(method => ({ path, body: rpc(method), headers: { ...json, 'mcp-method': method } }))),
    { method: 'GET', path: '/mcp' }, { method: 'GET', path: '/discovery' }, { method: 'GET', path: '/unknown' },
    { method: 'POST', path: '/healthz' }, { method: 'GET', path: `/mcp?token=${TOKEN}` },
  ];
  for (const request of requests) {
    for (const credential of credentials) {
      const response = await send(port, { ...request, headers: { ...host, ...request.headers, ...credential } });
      assert.equal(response.status, 401, JSON.stringify([request.path, credential]));
      assert.equal(response.headers['www-authenticate'], 'Bearer');
      assert.equal(response.headers['cache-control'], 'no-store');
      assert.equal(response.body.error.message, 'Unauthorized');
    }
  }
  const repeated = await send(port, { body: rpc('tools/list'), headers: ['Host', host.Host, 'Authorization', bearer.Authorization, 'Authorization', bearer.Authorization, 'Content-Length', String(rpc('tools/list').length)] });
  assert.equal(repeated.status, 401, 'two Authorization headers are ambiguous');
  assert.equal(stats.created, 0);

  for (const path of ['/', '/mcp']) {
    const listed = await send(port, { path, body: rpc('tools/list'), headers: { ...host, ...json, Authorization: `bearer ${TOKEN}` } });
    assert.equal(listed.status, 200);
    assert.ok(listed.body.result.tools.some(tool => tool.name === 'read_file'));
  }
  const discovered = await send(port, { body: rpc('server/discover'), headers: { ...host, ...json, ...bearer } });
  assert.equal(discovered.body.result.role, 'hela-membrane');
  const manifest = await send(port, { method: 'GET', path: '/discovery', headers: { ...host, ...bearer } });
  assert.equal(manifest.status, 200);
  assert.equal(manifest.headers['cache-control'], 'private, no-store');
});

test('GET /healthz is the only open route and says nothing about the version', async () => {
  const { port } = await serve('127.0.0.1', { token: TOKEN });
  const health = await send(port, { method: 'GET', path: '/healthz' });
  assert.equal(health.status, 200);
  assert.deepEqual(health.body, { status: 'ok', server: 'filesystem-mcp', role: 'hela-membrane' });
});

test('Host must name this server exactly, with or without a token', async () => {
  for (const security of [{ token: TOKEN }, {}]) {
    const { port } = await serve('127.0.0.1', { ...security, allowedHosts: ['mcp.example.test', 'proxy.example.test:8443'] });
    const status = async (host, extra = {}) => (await send(port, { method: 'GET', path: '/discovery', headers: { ...bearer, Host: host, ...extra } })).status;
    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`, 'mcp.example.test', `MCP.example.test:${port}`, 'proxy.example.test:8443']) {
      assert.equal(await status(host), 200, host);
    }
    for (const host of ['127.0.0.1', '127.0.0.1:1', 'evil.test', `evil.test:${port}`, `mcp.example.test.evil.test:${port}`, 'mcp.example.test:1', 'proxy.example.test']) {
      assert.equal(await status(host), 403, host);
    }
    for (const host of ['a b', 'user@127.0.0.1', `127.0.0.1:${port}/x`, '127.0.0.1:']) assert.equal(await status(host), 400, host);
    assert.equal(await status('evil.test', { 'X-Forwarded-Host': `127.0.0.1:${port}`, 'X-Forwarded-For': '127.0.0.1', Forwarded: 'host=127.0.0.1' }), 403);
    const twice = await send(port, { method: 'GET', path: '/discovery', headers: ['Host', `127.0.0.1:${port}`, 'Host', 'evil.test', 'Authorization', bearer.Authorization] });
    assert.equal(twice.status, 400);
    assert.equal((await send(port, { method: 'GET', path: '/discovery', headers: ['Host', '', 'Authorization', bearer.Authorization] })).status, 400);
  }
});

test('Origin must be listed when present; preflight does no MCP work', async () => {
  const { port, stats } = await serve('127.0.0.1', { token: TOKEN, allowedOrigins: ['https://app.example.test'] });
  const request = (origin, extra = {}) => send(port, { body: rpc('tools/list'), headers: { Host: `127.0.0.1:${port}`, ...json, ...bearer, ...(origin ? { Origin: origin } : {}) }, ...extra });
  for (const origin of ['null', 'https://app.example.test.evil.test', 'http://app.example.test', 'https://app.example.test:444', 'https://evil.test', `http://127.0.0.1:${port}`]) {
    assert.equal((await request(origin)).status, 403, origin);
    assert.equal((await request(origin, { method: 'OPTIONS' })).status, 403, origin);
  }
  assert.equal(stats.created, 0);
  const preflight = await send(port, { method: 'OPTIONS', headers: { Host: `127.0.0.1:${port}`, Origin: 'https://app.example.test', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers['access-control-allow-origin'], 'https://app.example.test');
  assert.equal(stats.created, 0);
  assert.equal((await request('https://app.example.test')).headers['access-control-allow-origin'], 'https://app.example.test');
  assert.equal((await request(undefined)).status, 200, 'native clients send no Origin');
});

test('bodies are bounded in size and time after authentication', async () => {
  const { port, stats } = await serve('127.0.0.1', { token: TOKEN, maxBodyBytes: 500, bodyTimeoutMs: 300 });
  const headers = { Host: `127.0.0.1:${port}`, ...json, ...bearer };
  assert.equal((await send(port, { headers, body: 'x'.repeat(501) })).status, 413);

  const raw = (lines, body) => new Promise((done) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${lines.join('\r\n')}\r\n\r\n${body}`));
    let text = '';
    socket.on('data', chunk => { text += chunk; }).on('close', () => done(text)).on('error', () => {});
  });
  const authorization = `Authorization: ${bearer.Authorization}`;
  const chunked = await raw([authorization, 'Transfer-Encoding: chunked'], `${(600).toString(16)}\r\n${'y'.repeat(600)}\r\n`);
  assert.match(chunked, /^HTTP\/1\.1 413/);
  assert.match(await raw([authorization, 'Content-Length: 50'], 'partial'), /^HTTP\/1\.1 408/);
  assert.match(await raw(['Content-Length: 50'], 'partial'), /^HTTP\/1\.1 401/, 'rejected without waiting for the body');

  const aborted = net.connect(port, '127.0.0.1', () => aborted.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${authorization}\r\nContent-Length: 50\r\n\r\nabc`, () => aborted.destroy()));
  await new Promise(done => aborted.on('close', done));
  assert.equal(stats.created, 0);
  assert.equal((await send(port, { headers, body: rpc('tools/list') })).status, 200, 'still serving');
});

test('a wildcard bind is reachable over a real interface with the token, and only with it', async (t) => {
  const { port } = await serve('0.0.0.0', { token: TOKEN });
  const external = Object.values(networkInterfaces()).flat().find(entry => entry.family === 'IPv4' && !entry.internal)?.address;
  for (const address of ['127.0.0.1', ...(external ? [external] : [])]) {
    const call = headers => send(port, { address, body: rpc('tools/list'), headers: { ...json, ...headers } });
    assert.equal((await call(bearer)).status, 200, address);
    assert.equal((await call({})).status, 401, address);
    assert.equal((await call({ ...bearer, Host: `evil.test:${port}` })).status, 403);
  }
  if (!external) t.diagnostic('no external IPv4 interface; only loopback was exercised');
});

test('insecure mode warns without leaking anything and keeps Host and Origin rules', async () => {
  const logged = [];
  const original = console.error;
  console.error = (...args) => logged.push(args.join(' '));
  let port;
  try {
    ({ port } = await serve('0.0.0.0', { allowInsecure: true }));
    await serve('0.0.0.0', { allowInsecure: true, token: TOKEN });
  } finally {
    console.error = original;
  }
  assert.equal(logged.filter(line => line.includes('WARNING')).length, 1);
  assert.ok(!logged.join('\n').includes(TOKEN));
  assert.equal((await send(port, { body: rpc('tools/list'), headers: json })).status, 200);
  assert.equal((await send(port, { body: rpc('tools/list'), headers: { ...json, Host: 'evil.test' } })).status, 403);
  assert.equal((await send(port, { body: rpc('tools/list'), headers: { ...json, Origin: 'https://evil.test' } })).status, 403);
});

test('server errors do not return internal details', async () => {
  const adapter = new HttpAdapter(() => { throw new Error('secret detail'); }, { host: '127.0.0.1', port: 0 });
  await adapter.start();
  running.push(adapter);
  const original = console.error;
  console.error = () => {};
  try {
    const response = await send(adapter.port, { body: rpc('tools/list'), headers: json });
    assert.equal(response.status, 500);
    assert.ok(!JSON.stringify(response.body).includes('secret detail'));
  } finally {
    console.error = original;
  }
});

test('CLI: fail-closed exit, and the exact opt-in flag', { timeout: 20000 }, async () => {
  const launch = (args, env = {}) => new Promise((done) => {
    const child = spawn(process.execPath, [resolve('dist/index.js'), '--transport', 'http', '--port', '0', ...args], { env: { PATH: process.env.PATH, ...env } });
    let text = '';
    child.stderr.on('data', (chunk) => {
      text += chunk;
      if (/running on HTTP/.test(text)) setTimeout(() => child.kill('SIGKILL'), 50);
    });
    child.on('exit', code => done({ code, text }));
  });
  const refused = await launch([]);
  assert.equal(refused.code, 1);
  assert.match(refused.text, /HELA_MEMBRANE_HTTP_TOKEN/);
  assert.equal((await launch(['--allow-insecure-http=maybe'])).code, 1);
  assert.match((await launch(['--allow-insecure-http'])).text, /WARNING/);
  const authenticated = await launch([], { HELA_MEMBRANE_HTTP_TOKEN: TOKEN });
  assert.match(authenticated.text, /running on HTTP \(0\.0\.0\.0:/);
  assert.ok(!authenticated.text.includes(TOKEN) && !authenticated.text.includes('WARNING'));
  assert.match((await launch(['--host', '127.0.0.1'])).text, /running on HTTP/);
});
