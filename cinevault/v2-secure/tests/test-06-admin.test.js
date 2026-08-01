const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');

test('Suite 06 - Panel de Administración y RBAC (v2-secure)', async (t) => {
  let server, clientUser, clientAdmin;

  t.before(async () => {
    server = await startTestServer();
    clientUser = createClient(server.baseURL);
    clientAdmin = createClient(server.baseURL);

    await clientUser.request('POST', '/login', {
      form: { email: 'usuario1@cinevault.com', password: 'password' }
    });
    await clientAdmin.request('POST', '/login', {
      form: { email: 'admin@cinevault.com', password: 'admin' }
    });
  });

  t.after(async () => {
    if (server) await server.stop();
  });

  await t.test('GET /admin/dashboard bloquea a usuario regular (403)', async () => {
    const res = await clientUser.request('GET', '/admin/dashboard');
    assert.equal(res.status, 403);
  });

  await t.test('GET /admin/dashboard permite acceso a administrador (200)', async () => {
    const res = await clientAdmin.request('GET', '/admin/dashboard');
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /Dashboard de Administración/);
  });

  await t.test('GET /admin/users permite ver lista de usuarios a admin', async () => {
    const res = await clientAdmin.request('GET', '/admin/users');
    assert.equal(res.status, 200);
  });
});
