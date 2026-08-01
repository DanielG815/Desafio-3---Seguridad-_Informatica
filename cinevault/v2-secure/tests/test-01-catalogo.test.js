const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');

test('Suite 01 - Catálogo y Búsqueda (v2-secure)', async (t) => {
  let server, client;

  t.before(async () => {
    server = await startTestServer();
    client = createClient(server.baseURL);
  });

  t.after(async () => {
    if (server) await server.stop();
  });

  await t.test('GET / debe responder 200 y cargar catálogo', async () => {
    const res = await client.request('GET', '/');
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /CineVault v2/);
  });

  await t.test('GET /search con consulta válida debe responder 200', async () => {
    const res = await client.request('GET', '/search?q=Padrino');
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /Resultados para/);
  });

  await t.test('GET /search sin q debe redirigir a /', async () => {
    const res = await client.request('GET', '/search');
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), '/');
  });
});
