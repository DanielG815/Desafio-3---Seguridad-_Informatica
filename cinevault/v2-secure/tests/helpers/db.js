// Helpers de base de datos para los tests funcionales de CineVault v2-secure.

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '..', '.env') });
const mysql = require('mysql2/promise');

const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || 'root',
  database: process.env.DB_NAME || 'cinevault_secure',
  connectTimeout: 5000
};

async function q(sql, params = []) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt++) {
    let conn;
    try {
      conn = await mysql.createConnection(dbConfig);
      const [rows] = await conn.query(sql, params);
      return rows;
    } catch (err) {
      lastError = err;
      await new Promise((resolve) => setTimeout(resolve, 200));
    } finally {
      if (conn) {
        try { await conn.end(); } catch (e) {}
      }
    }
  }
  throw lastError;
}

function uniqueEmail(prefix = 'test') {
  return `${prefix}${Date.now()}${Math.floor(Math.random() * 10000)}@cinevault.com`;
}

async function closeDb() {
  return;
}

async function cleanup({ emails = [], comments = [], reports = [], favorites = [] } = {}) {
  const ids = [];
  if (emails.length) {
    const rows = await q('SELECT id FROM usuarios WHERE email IN (?)', [emails]);
    ids.push(...rows.map((r) => r.id));
  }
  if (reports.length) await q('DELETE FROM reportes WHERE id IN (?)', [reports]);
  if (comments.length) await q('DELETE FROM reportes WHERE comentario_id IN (?)', [comments]);
  if (comments.length) await q('DELETE FROM comentarios WHERE id IN (?)', [comments]);
  if (ids.length) {
    await q('DELETE FROM favoritos WHERE usuario_id IN (?)', [ids]);
    await q('DELETE FROM logs_seguridad WHERE usuario_id IN (?)', [ids]);
    await q('DELETE FROM usuarios WHERE id IN (?)', [ids]);
  }
  for (const [uid, movie] of favorites) {
    await q('DELETE FROM favoritos WHERE usuario_id = ? AND pelicula_id_tmdb = ?', [uid, movie]);
  }
}

module.exports = { q, uniqueEmail, cleanup, closeDb };
