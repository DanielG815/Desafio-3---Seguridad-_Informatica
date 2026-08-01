const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');

test('Suite 05 - Favoritos (v2-secure)', async (t) => {
  let server, client;

  t.before(async () => {
    server = await startTestServer();
    client = createClient(server.baseURL);

    await client.request('POST', '/login', {
      form: { email: 'test@cinevault.com', password: 'test' }
    });
  });

  t.after(async () => {
    if (server) await server.stop();
  });

  await t.test('POST /pelicula/2/favorito alterna favorito correctamente', async () => {
    const res = await client.request('POST', '/pelicula/2/favorito');
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.success, true);
  });
});
