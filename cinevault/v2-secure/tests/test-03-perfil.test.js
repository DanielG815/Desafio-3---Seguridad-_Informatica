const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');

test('Suite 03 - Perfil y Protección IDOR (v2-secure)', async (t) => {
  let server, clientUser1;

  t.before(async () => {
    server = await startTestServer();
    clientUser1 = createClient(server.baseURL);

    // Login usuario 2 (id 3 en seed)
    await clientUser1.request('POST', '/login', {
      form: { email: 'usuario2@cinevault.com', password: 'password' }
    });
  });

  t.after(async () => {
    if (server) await server.stop();
  });

  await t.test('GET /perfil/3 permite ver perfil propio', async () => {
    const res = await clientUser1.request('GET', '/perfil/3');
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /Perfil de Usuario Dos/);
  });

  await t.test('GET /perfil/1 bloquea IDOR a usuario no admin (403 Prohibido)', async () => {
    const res = await clientUser1.request('GET', '/perfil/1');
    assert.equal(res.status, 403);
    const body = await res.text();
    assert.match(body, /Acceso no autorizado/);
  });
});
