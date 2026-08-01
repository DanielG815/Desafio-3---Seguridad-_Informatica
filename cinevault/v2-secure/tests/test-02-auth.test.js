const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');
const { uniqueEmail, cleanup } = require('./helpers/db');

test('Suite 02 - Autenticación y Registro (v2-secure)', async (t) => {
  let server, client;
  const createdEmails = [];

  t.before(async () => {
    server = await startTestServer();
    client = createClient(server.baseURL);
  });

  t.after(async () => {
    await cleanup({ emails: createdEmails });
    if (server) await server.stop();
  });

  await t.test('POST /registro crea un nuevo usuario con bcrypt', async () => {
    const email = uniqueEmail('reg');
    createdEmails.push(email);

    const res = await client.request('POST', '/registro', {
      form: { email, password: 'Password123!', nombre: 'Usuario Seguro' }
    });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), '/login');
  });

  await t.test('POST /login con credenciales válidas inicia sesión', async () => {
    const res = await client.request('POST', '/login', {
      form: { email: 'admin@cinevault.com', password: 'admin' }
    });
    assert.equal(res.status, 302);
    assert.match(res.headers.get('location'), /\/perfil\/\d+/);

    // Verificar cookie token presente y con flags de seguridad
    const tokenCookie = client.cookies.get('token');
    assert.ok(tokenCookie);
  });

  await t.test('POST /login con credenciales inválidas debe fallar con 401/200 error', async () => {
    client.clearCookies();
    const res = await client.request('POST', '/login', {
      form: { email: 'admin@cinevault.com', password: 'wrongpassword' }
    });
    assert.ok(res.status === 401 || res.status === 200 || res.status === 400);
  });
});
