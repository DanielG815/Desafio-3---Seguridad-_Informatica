// Helpers para tests funcionales de CineVault v2-secure
const { spawn } = require('child_process');
const path = require('path');
const net = require('net');

const SERVER_DIR = path.join(__dirname, '..', '..');
const SERVER_SCRIPT = path.join(SERVER_DIR, 'server.js');

function isPortFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.once('listening', () => srv.close(() => resolve(true)));
    srv.listen(port, '127.0.0.1');
  });
}

async function pickFreePort() {
  for (let i = 0; i < 20; i++) {
    const port = 30000 + Math.floor(Math.random() * 20000);
    if (await isPortFree(port)) return port;
  }
  throw new Error('No se encontró un puerto libre para los tests');
}

async function waitServerReady(baseURL, child, getStderr, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child.exitCode !== null) {
      throw new Error(`Servidor de test terminó antes de responder (exit ${child.exitCode}). stderr: ${getStderr().slice(0, 500)}`);
    }
    try {
      const res = await fetch(baseURL + '/health');
      if (res.ok) return;
    } catch (e) {}
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`Timeout esperando /health. stderr: ${getStderr().slice(0, 500)}`);
}

async function startTestServer() {
  let lastError;

  for (let attempt = 0; attempt < 3; attempt++) {
    const port = await pickFreePort();
    const child = spawn(process.execPath, [SERVER_SCRIPT], {
      cwd: SERVER_DIR,
      env: { ...process.env, PORT: String(port) },
      stdio: ['ignore', 'pipe', 'pipe']
    });

    let stderrBuf = '';
    child.stderr.on('data', (d) => { stderrBuf += d.toString(); });
    child.stdout.on('data', () => {});

    const getStderr = () => stderrBuf;
    let stopped = false;

    const baseURL = `http://127.0.0.1:${port}`;
    try {
      await waitServerReady(baseURL, child, getStderr, 15000);

      return {
        baseURL,
        port,
        stop() {
          stopped = true;
          return new Promise((resolve) => {
            try { child.kill(); } catch (e) {}
            setTimeout(resolve, 400);
          });
        }
      };
    } catch (err) {
      lastError = err;
      stopped = true;
      try { child.kill(); } catch (e) {}
      await new Promise((resolve) => setTimeout(resolve, 300));
    }
  }

  throw new Error('No se pudo iniciar servidor de test v2: ' + (lastError && lastError.message));
}

function createClient(baseURL) {
  const cookies = new Map();
  let lastSetCookie = [];

  function parseSetCookie(list) {
    lastSetCookie = list || [];
    for (const sc of lastSetCookie) {
      const parts = sc.split(';');
      const first = parts[0];
      const eq = first.indexOf('=');
      if (eq === -1) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      if (name) cookies.set(name, value);
    }
  }

  function cookieHeader() {
    return Array.from(cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async function request(method, urlPath, { body, form } = {}) {
    const headers = { cookie: cookieHeader() };
    const opts = { method, headers, redirect: 'manual' };

    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    if (form !== undefined) {
      const usp = new URLSearchParams();
      for (const [k, v] of Object.entries(form)) usp.append(k, v);
      headers['content-type'] = 'application/x-www-form-urlencoded';
      opts.body = usp.toString();
    }

    const doFetch = () =>
      fetch(baseURL + urlPath, opts).then((r) => {
        const setCookies = typeof r.headers.getSetCookie === 'function'
          ? r.headers.getSetCookie()
          : [r.headers.get('set-cookie')].filter(Boolean);
        parseSetCookie(setCookies);
        return r;
      });

    return await doFetch();
  }

  return {
    request,
    get cookies() { return cookies; },
    get lastSetCookie() { return lastSetCookie; },
    clearCookies() { cookies.clear(); }
  };
}

module.exports = { startTestServer, createClient, SERVER_DIR };
