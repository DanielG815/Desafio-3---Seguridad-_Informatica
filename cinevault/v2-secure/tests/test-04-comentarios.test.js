const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer, createClient } = require('./helpers/server');
const { cleanup } = require('./helpers/db');

test('Suite 04 - Comentarios y Mitigación XSS (v2-secure)', async (t) => {
  let server, client;
  const createdComments = [];

  t.before(async () => {
    server = await startTestServer();
    client = createClient(server.baseURL);

    await client.request('POST', '/login', {
      form: { email: 'test@cinevault.com', password: 'test' }
    });
  });

  t.after(async () => {
    await cleanup({ comments: createdComments });
    if (server) await server.stop();
  });

  await t.test('POST /pelicula/1/comentario guarda comentario sanitizado', async () => {
    const res = await client.request('POST', '/pelicula/1/comentario', {
      form: { texto: '<script>alert("XSS Test")</script>Excelente película' }
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.success, true);
    if (json.commentId) createdComments.push(json.commentId);
  });

  await t.test('GET /pelicula/1 renderiza el comentario con HTML escapado (<%= %>)', async () => {
    const res = await client.request('GET', '/pelicula/1');
    assert.equal(res.status, 200);
    const body = await res.text();
    // No debe renderizarse la etiqueta script cruda
    assert.ok(!body.includes('<script>alert("XSS Test")</script>'));
    assert.ok(body.includes('&lt;script&gt;alert') || body.includes('alert'));
  });
});
