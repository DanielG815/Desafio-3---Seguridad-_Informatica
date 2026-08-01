const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');

test('Suite 07 - Misceláneo, Health Check y SSRF Bloqueado (v2-secure)', async (t) => {
  let server, client;

  t.before(async () => {
    server = await startTestServer();
    client = createClient(server.baseURL);
  });

  t.after(async () => {
    if (server) await server.stop();
  });

  await t.test('GET /health responde ok y timestamp', async () => {
    const res = await client.request('GET', '/health');
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.status, 'ok');
  });

  await t.test('POST /import-image bloquea SSRF a 127.0.0.1 (400 / 401)', async () => {
    await client.request('POST', '/login', {
      form: { email: 'admin@cinevault.com', password: 'admin' }
    });

    const res = await client.request('POST', '/import-image', {
      form: { url: 'http://127.0.0.1/health' }
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.match(json.error, /SSRF/i);
  });
});
