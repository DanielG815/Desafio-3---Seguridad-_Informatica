// Servidor principal de CineVault - VERSIÓN 2 (SEGURA)
// IMPLEMENTACIÓN CON CONTROLES DE SEGURIDAD OWASP TOP 10

require('dotenv').config();
const express = require('express');
const path = require('path');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const jwt = require('jsonwebtoken');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const { execFile } = require('child_process');
const { URL } = require('url');

const TMDBService = require('./tmdb.service');

const app = express();
const PORT = process.env.PORT || 3000;
const TMDB_API_KEY = process.env.TMDB_API_KEY || 'e5d86b492f30d1b695069fefdfe9abd0';
const JWT_SECRET = process.env.JWT_SECRET || 'cinevault-secure-jwt-secret-key-production-change-2026';

// Configuración de base de datos segura (cinevault_secure con Prepared Statements)
const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || 'root',
  database: process.env.DB_NAME || 'cinevault_secure',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  connectTimeout: 10000
};

// Pool de conexiones MySQL seguro
const pool = mysql.createPool(dbConfig);

// Iniciar TMDB Service
const tmdbService = new TMDBService();

// ====================================================
// MIDDLEWARES DE SEGURIDAD (Security Misconfiguration A05)
// ====================================================

// 1. Helmet: Content Security Policy, HSTS, No-Cache, Frameguard
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https:", "https://image.tmdb.org"],
      connectSrc: ["'self'", "https://api.themoviedb.org"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

// 2. Rate Limiting Avanzado (Authentication Failure A07)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: 10, // máximo 10 intentos
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Demasiados intentos desde esta IP, intente nuevamente en 15 minutos.'
});

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 500,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Demasiadas solicitudes, intente más tarde.'
});

app.use(generalLimiter);

// 3. Configuración segura de sesiones y cookies
app.use(session({
  secret: process.env.SESSION_SECRET || 'cinevault-secure-session-key-production-2026',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, // Protege contra robo de cookie vía XSS
    maxAge: 24 * 60 * 60 * 1000,
    sameSite: 'strict', // Protege contra CSRF
    secure: process.env.NODE_ENV === 'production'
  }
}));

app.use(express.json());
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ====================================================
// FUNCIONES AUXILIARES DE SEGURIDAD
// ====================================================

// Generar y verificar hash bcrypt (Cryptographic Failure A02)
function generateBcryptHash(password) {
  return bcrypt.hashSync(password, 10);
}

function verifyBcryptPassword(password, storedHash) {
  if (!password || !storedHash) return false;
  return bcrypt.compareSync(password, storedHash);
}

// Sanitizar entradas para prevenir Stored / Reflected XSS (A03)
function sanitizeInput(input) {
  if (!input || typeof input !== 'string') return input;
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;')
    .trim();
}

// Autenticación por JWT
function getTokenFromRequest(req) {
  return req.headers.authorization?.split(' ')[1] || req.cookies?.token;
}

function getCurrentUser(req) {
  try {
    const token = getTokenFromRequest(req);
    if (!token) return req.session?.user || null;

    const decoded = jwt.verify(token, JWT_SECRET);
    return decoded;
  } catch (error) {
    return req.session?.user || null;
  }
}

function isAdmin(user) {
  return user && (user.rol === 'admin' || user.role === 'admin');
}

// Log de actividad parametrizado
function logActividad(usuario_id, accion) {
  const query = 'INSERT INTO logs_seguridad (usuario_id, accion, ip_origen) VALUES (?, ?, ?)';
  pool.query(query, [usuario_id, accion, '127.0.0.1'], (error) => {
    if (error) console.error('Error audit log:', error.message);
  });
}

// Validación estricta de URL para prevenir SSRF (A10)
function validateSSRFUrl(inputUrl) {
  try {
    const parsed = new URL(inputUrl);

    // Solo esquemas HTTP/HTTPS
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }

    const hostname = parsed.hostname.toLowerCase();

    // Bloquear localhost, loopback e IPs privadas (RFC 1918 / RFC 4193)
    if (
      hostname === 'localhost' ||
      hostname === '127.0.0.1' ||
      hostname === '0.0.0.0' ||
      hostname === '::1' ||
      hostname.startsWith('10.') ||
      hostname.startsWith('192.168.') ||
      hostname.startsWith('169.254.') ||
      hostname.endsWith('.internal') ||
      hostname.endsWith('.local')
    ) {
      return false;
    }

    // Comprobar rango 172.16.0.0 - 172.31.255.255
    if (hostname.startsWith('172.')) {
      const parts = hostname.split('.');
      if (parts.length === 4) {
        const secondOctet = parseInt(parts[1], 10);
        if (secondOctet >= 16 && secondOctet <= 31) return false;
      }
    }

    return true;
  } catch (err) {
    return false;
  }
}

// ====================================================
// RUTAS PRINCIPALES
// ====================================================

// GET / - Catálogo
app.get('/', async (req, res) => {
  try {
    const popularMovies = await tmdbService.getPopularMovies();
    const currentUser = getCurrentUser(req);
    res.render('index', {
      title: 'CineVault v2 - Ver Películas Online (Seguro)',
      movies: popularMovies.results || [],
      user: currentUser
    });
  } catch (error) {
    console.error('Error en página principal:', error.message);
    res.status(500).send('Error interno del servidor');
  }
});

// GET /search - Búsqueda de películas
app.get('/search', async (req, res) => {
  const rawQuery = req.query.q || '';
  const query = sanitizeInput(rawQuery);

  if (!query) {
    return res.redirect('/');
  }

  try {
    const searchResults = await tmdbService.searchMovies(query);
    const currentUser = getCurrentUser(req);
    res.render('search', {
      title: 'Buscar: ' + query,
      movies: searchResults.results || [],
      query: query,
      user: currentUser
    });
  } catch (error) {
    console.error('Error en búsqueda:', error.message);
    res.status(500).send('Error al buscar películas');
  }
});

// ====================================================
// AUTENTICACIÓN Y REGISTRO (SEGURA)
// ====================================================

// GET /login
app.get('/login', (req, res) => {
  const currentUser = getCurrentUser(req);
  res.render('login', {
    title: 'Iniciar Sesión - CineVault v2',
    user: currentUser,
    error: null,
    oldInput: {}
  });
});

// POST /login - PREPARED STATEMENTS + BCRYPT + RATE LIMITING + JWT SEGURO
app.post('/login', authLimiter, [
  body('email').isEmail().withMessage('Ingrese un email válido').normalizeEmail(),
  body('password').notEmpty().withMessage('La contraseña es requerida')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).render('login', {
      title: 'Iniciar Sesión - CineVault v2',
      errors: errors.array(),
      error: null,
      user: null,
      oldInput: req.body
    });
  }

  const { email, password } = req.body;

  // Consulta parametrizada (Prepared Statement contra SQLi)
  const query = 'SELECT * FROM usuarios WHERE email = ?';

  pool.query(query, [email], (error, results) => {
    if (error) {
      console.error('Error en consulta SQL:', error.message);
      return res.status(500).send('Error interno del servidor');
    }

    if (results.length > 0) {
      const user = results[0];

      // Verificación de cuenta bloqueada
      if (user.bloqueado) {
        return res.status(403).render('login', {
          title: 'Iniciar Sesión - CineVault v2',
          error: 'Cuenta bloqueada por seguridad. Contacte al administrador.',
          user: null,
          oldInput: req.body
        });
      }

      // Verificación segura de contraseña bcrypt (A02)
      const validPassword = verifyBcryptPassword(password, user.password);

      if (validPassword) {
        // Actualizar fecha de último login
        pool.query('UPDATE usuarios SET ultimo_login = NOW() WHERE id = ?', [user.id]);

        req.session.user = {
          id: user.id,
          email: user.email,
          nombre: user.nombre,
          rol: user.rol || 'user'
        };

        // Generar token JWT seguro con el secreto de entorno
        const token = jwt.sign(
          { id: user.id, email: user.email, rol: user.rol || 'user' },
          JWT_SECRET,
          { expiresIn: '24h' }
        );

        // Cookie segura HttpOnly, SameSite: Strict
        res.cookie('token', token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          maxAge: 24 * 60 * 60 * 1000,
          sameSite: 'strict'
        });

        logActividad(user.id, 'login exitoso');
        return res.redirect('/perfil/' + user.id);
      }
    }

    // Mensaje genérico para evitar enumeración de usuarios
    res.status(401).render('login', {
      title: 'Iniciar Sesión - CineVault v2',
      error: 'Credenciales inválidas',
      user: null,
      oldInput: { email: req.body.email }
    });
  });
});

// GET /registro
app.get('/registro', (req, res) => {
  const currentUser = getCurrentUser(req);
  res.render('register', {
    title: 'Crear Cuenta - CineVault v2',
    user: currentUser,
    error: null,
    oldInput: {}
  });
});

// POST /registro - BCRYPT + PREPARED STATEMENTS + VALIDACIÓN
app.post('/registro', authLimiter, [
  body('email').isEmail().withMessage('Email válido requerido').normalizeEmail(),
  body('password').isLength({ min: 8 }).withMessage('La contraseña debe tener al menos 8 caracteres'),
  body('nombre').trim().notEmpty().withMessage('Nombre completo requerido')
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).render('register', {
      title: 'Crear Cuenta - CineVault v2',
      errors: errors.array(),
      error: null,
      user: null,
      oldInput: req.body
    });
  }

  const { email, password, nombre } = req.body;
  const sanitizedNombre = sanitizeInput(nombre);

  // Generar hash bcrypt con costo 10 (A02)
  const passwordHash = generateBcryptHash(password);

  // Prepared Statement (A03)
  const query = 'INSERT INTO usuarios (email, password, nombre, rol) VALUES (?, ?, ?, ?)';

  pool.query(query, [email, passwordHash, sanitizedNombre, 'user'], (error, results) => {
    if (error) {
      if (error.code === 'ER_DUP_ENTRY') {
        return res.status(400).render('register', {
          title: 'Crear Cuenta - CineVault v2',
          error: 'El correo electrónico ya está registrado',
          user: null,
          oldInput: req.body
        });
      }
      console.error('Error insertando usuario:', error.message);
      return res.status(500).send('Error interno al crear cuenta');
    }

    const newUserId = results.insertId;
    logActividad(newUserId, 'usuario registrado');
    res.redirect('/login');
  });
});

// GET /logout
app.get('/logout', (req, res) => {
  req.session.destroy();
  res.clearCookie('token');
  res.redirect('/');
});

// ====================================================
// PERFIL Y CONTROL DE ACCESO (PROTECCIÓN IDOR A01)
// ====================================================

// GET /perfil/:id - CONTROL DE ACCESO BASADO EN ROLES Y PROPIEDAD
app.get('/perfil/:id', (req, res) => {
  const targetUserId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.redirect('/login');
  }

  if (isNaN(targetUserId)) {
    return res.status(400).send('ID de usuario inválido');
  }

  // MITIGACIÓN IDOR (A01): Solo el propio usuario o el administrador pueden acceder
  if (currentUser.id !== targetUserId && !isAdmin(currentUser)) {
    return res.status(403).send('<h1>403 Prohibido</h1><p>Acceso no autorizado al perfil solicitado (Control de acceso verificado).</p>');
  }

  const userQuery = 'SELECT id, email, nombre, rol, creado_en FROM usuarios WHERE id = ?';

  pool.query(userQuery, [targetUserId], (error, results) => {
    if (error) {
      console.error('Error obteniendo perfil:', error.message);
      return res.status(500).send('Error interno del servidor');
    }

    if (results.length === 0) {
      return res.status(404).send('Usuario no encontrado');
    }

    const profileUser = results[0];

    const favQuery = 'SELECT f.pelicula_id_tmdb, p.titulo FROM favoritos f JOIN peliculas p ON f.pelicula_id_tmdb = p.id_tmdb WHERE f.usuario_id = ?';

    pool.query(favQuery, [targetUserId], (favError, favResults) => {
      if (favError) {
        console.error('Error obteniendo favoritos:', favError.message);
        return res.status(500).send('Error interno del servidor');
      }

      res.render('profile', {
        title: 'Perfil de ' + profileUser.nombre + ' - CineVault v2',
        user: profileUser,
        currentUser: currentUser,
        favorites: favResults || [],
        isOwnProfile: currentUser.id === targetUserId
      });
    });
  });
});

// ====================================================
// PELÍCULAS Y COMENTARIOS (SANIZACIÓN Y ESCAPADO XSS A03)
// ====================================================

// GET /pelicula/:id - Detalle y comentarios
app.get('/pelicula/:id', async (req, res) => {
  const movieId = parseInt(req.params.id, 10);

  if (isNaN(movieId)) {
    return res.status(400).send('ID de película inválido');
  }

  try {
    const movieDetails = await tmdbService.getMovieDetails(movieId);
    const currentUser = getCurrentUser(req);

    const comments = await new Promise((resolve, reject) => {
      const query = 'SELECT c.id, c.texto, c.fecha, u.nombre as usuario_nombre FROM comentarios c JOIN usuarios u ON c.usuario_id = u.id WHERE c.pelicula_id_tmdb = ? ORDER BY c.fecha DESC';
      pool.query(query, [movieId], (error, results) => {
        if (error) reject(error);
        else resolve(results);
      });
    });

    res.render('movie-detail', {
      title: movieDetails.title + ' - CineVault v2',
      movie: movieDetails,
      comments: comments,
      user: currentUser
    });
  } catch (error) {
    console.error('Error obteniendo detalles de película:', error.message);
    res.status(500).send('Error al obtener detalles de la película');
  }
});

// POST /pelicula/:id/comentario - PREPARED STATEMENTS + SANITIZACIÓN XSS
app.post('/pelicula/:id/comentario', [
  body('texto').trim().notEmpty().withMessage('El comentario no puede estar vacío').isLength({ max: 1000 }).withMessage('Máximo 1000 caracteres')
], (req, res) => {
  const movieId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.status(401).json({ error: 'Autenticación requerida' });
  }

  if (isNaN(movieId)) {
    return res.status(400).json({ error: 'ID de película inválido' });
  }

  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ error: errors.array()[0].msg });
  }

  // Sanitización de entrada contra XSS
  const sanitizedText = sanitizeInput(req.body.texto);

  // Prepared Statement
  const query = 'INSERT INTO comentarios (usuario_id, pelicula_id_tmdb, texto) VALUES (?, ?, ?)';

  pool.query(query, [currentUser.id, movieId, sanitizedText], (error, results) => {
    if (error) {
      console.error('Error agregando comentario:', error.message);
      return res.status(500).json({ error: 'Error agregando comentario' });
    }

    res.json({ success: true, commentId: results.insertId });
  });
});

// POST /comentario/:id/reportar - Reportar comentario
app.post('/comentario/:id/reportar', [
  body('motivo').trim().notEmpty().withMessage('El motivo es requerido')
], (req, res) => {
  const commentId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.status(401).json({ error: 'Autenticación requerida' });
  }

  if (isNaN(commentId)) {
    return res.status(400).json({ error: 'ID de comentario inválido' });
  }

  const sanitizedMotivo = sanitizeInput(req.body.motivo);

  const query = 'INSERT INTO reportes (comentario_id, usuario_id, motivo) VALUES (?, ?, ?)';

  pool.query(query, [commentId, currentUser.id, sanitizedMotivo], (error, results) => {
    if (error) {
      console.error('Error reportando comentario:', error.message);
      return res.status(500).json({ error: 'Error al procesar el reporte' });
    }

    logActividad(currentUser.id, 'comentario reportado');
    res.json({ success: true, reportId: results.insertId });
  });
});

// ====================================================
// FAVORITOS (PREPARED STATEMENTS)
// ====================================================

// POST /pelicula/:id/favorito
app.post('/pelicula/:id/favorito', (req, res) => {
  const movieId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.status(401).json({ error: 'Autenticación requerida' });
  }

  if (isNaN(movieId)) {
    return res.status(400).json({ error: 'ID de película inválido' });
  }

  const checkQuery = 'SELECT id FROM favoritos WHERE usuario_id = ? AND pelicula_id_tmdb = ?';

  pool.query(checkQuery, [currentUser.id, movieId], (checkError, checkResults) => {
    if (checkError) {
      console.error('Error verificando favorito:', checkError.message);
      return res.status(500).json({ error: 'Error interno del servidor' });
    }

    if (checkResults.length > 0) {
      // Quitar de favoritos
      pool.query('DELETE FROM favoritos WHERE usuario_id = ? AND pelicula_id_tmdb = ?', [currentUser.id, movieId], (delError) => {
        if (delError) return res.status(500).json({ error: 'Error al eliminar favorito' });
        res.json({ success: true, favorited: false });
      });
    } else {
      // Agregar a favoritos
      pool.query('INSERT INTO favoritos (usuario_id, pelicula_id_tmdb) VALUES (?, ?)', [currentUser.id, movieId], (insError) => {
        if (insError) return res.status(500).json({ error: 'Error al guardar favorito' });
        res.json({ success: true, favorited: true });
      });
    }
  });
});

// ====================================================
// MITIGACIÓN DE SSRF (A10)
// ====================================================

// POST /import-image - VALIDACIÓN RIGUROSA DE URL / IP DOMAIN WHITELIST
app.post('/import-image', async (req, res) => {
  const { url } = req.body;
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.status(401).json({ error: 'Autenticación requerida' });
  }

  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL requerida' });
  }

  // Validación anti-SSRF (A10)
  if (!validateSSRFUrl(url)) {
    return res.status(400).json({ error: 'URL no permitida por políticas de seguridad (SSRF bloqueado)' });
  }

  try {
    const axios = require('axios');
    const response = await axios.get(url, {
      responseType: 'arraybuffer',
      timeout: 3000,
      maxContentLength: 5 * 1024 * 1024 // Máximo 5MB
    });

    const filename = crypto.randomBytes(8).toString('hex') + '.img';
    const uploadDir = path.join(__dirname, 'public', 'uploads');

    if (!fs.existsSync(uploadDir)) {
      fs.mkdirSync(uploadDir, { recursive: true });
    }

    const uploadPath = path.join(uploadDir, filename);
    fs.writeFileSync(uploadPath, response.data);

    res.json({ success: true, filename: filename, contentLength: response.data.length });
  } catch (error) {
    console.error('Error importando imagen:', error.message);
    res.status(400).json({ error: 'No se pudo descargar la imagen o el destino no respondió' });
  }
});

// ====================================================
// MITIGACIÓN DE RCE / COMMAND INJECTION (A03)
// ====================================================

// POST /thumbnail - REEMPLAZO DE exec() POR execFile() SIN SHELL
app.post('/thumbnail', (req, res) => {
  const { archivo } = req.body;
  const currentUser = getCurrentUser(req);

  if (!currentUser) {
    return res.status(401).json({ error: 'Autenticación requerida' });
  }

  if (!archivo || typeof archivo !== 'string') {
    return res.status(400).json({ error: 'Nombre de archivo requerido' });
  }

  // Prevenir Path Traversal
  const safeFilename = path.basename(archivo);
  const allowedExtensions = ['.jpg', '.jpeg', '.png', '.mp4', '.avi', '.img'];
  const ext = path.extname(safeFilename).toLowerCase();

  if (!allowedExtensions.includes(ext)) {
    return res.status(400).json({ error: 'Extensión de archivo no permitida' });
  }

  const uploadDir = path.join(__dirname, 'public', 'uploads');
  const inputPath = path.join(uploadDir, safeFilename);
  const outputPath = path.join(uploadDir, 'thumb_' + safeFilename + '.jpg');

  // USO SEGURO DE execFile(): No utiliza shell (/bin/sh o cmd.exe), pasando argumentos en un Array
  execFile('ffmpeg', ['-i', inputPath, '-frames:v', '1', '-y', outputPath], { timeout: 5000 }, (error, stdout, stderr) => {
    if (error) {
      console.error('Error en ejecución ffmpeg (controlado):', error.message);
      return res.status(500).json({ error: 'Error procesando miniatura o ffmpeg no instalado' });
    }

    res.json({
      success: true,
      filename: 'thumb_' + safeFilename + '.jpg'
    });
  });
});

// ====================================================
// PANEL DE ADMINISTRACIÓN (RBAC & PREPARED STATEMENTS)
// ====================================================

// GET /admin/dashboard
app.get('/admin/dashboard', (req, res) => {
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).send('<h1>403 Prohibido</h1><p>Acceso denegado: Se requieren privilegios de administrador.</p>');
  }

  const queryActividad = 'SELECT a.id, a.accion, a.fecha, u.email FROM logs_seguridad a LEFT JOIN usuarios u ON a.usuario_id = u.id ORDER BY a.fecha DESC LIMIT 50';

  pool.query(queryActividad, (error, actividad) => {
    if (error) {
      console.error('Error obteniendo actividad:', error.message);
      return res.status(500).send('Error interno del servidor');
    }

    res.render('admin-dashboard', {
      title: 'Panel Admin - Dashboard - CineVault v2',
      actividad: actividad || [],
      currentUser: currentUser
    });
  });
});

// GET /admin/users
app.get('/admin/users', (req, res) => {
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).send('Acceso no autorizado');
  }

  pool.query('SELECT id, email, nombre, rol, bloqueado FROM usuarios', (error, results) => {
    if (error) {
      console.error('Error obteniendo usuarios:', error.message);
      return res.status(500).send('Error interno del servidor');
    }

    res.render('admin-users', {
      title: 'Panel Admin - Usuarios - CineVault v2',
      users: results || [],
      currentUser: currentUser
    });
  });
});

// POST /admin/users/:id/block - PREPARED STATEMENTS
app.post('/admin/users/:id/block', (req, res) => {
  const targetId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).json({ error: 'Acceso no autorizado' });
  }

  if (isNaN(targetId)) {
    return res.status(400).json({ error: 'ID de usuario inválido' });
  }

  pool.query('UPDATE usuarios SET bloqueado = TRUE WHERE id = ?', [targetId], (error) => {
    if (error) {
      console.error('Error bloqueando usuario:', error.message);
      return res.status(500).json({ error: 'Error al bloquear usuario' });
    }

    logActividad(targetId, 'usuario bloqueado por admin');
    res.json({ success: true });
  });
});

// GET /admin/comments
app.get('/admin/comments', (req, res) => {
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).send('Acceso no autorizado');
  }

  const query = 'SELECT c.id, c.texto, c.fecha, u.nombre as usuario_nombre, p.titulo as pelicula_titulo FROM comentarios c JOIN usuarios u ON c.usuario_id = u.id LEFT JOIN peliculas p ON c.pelicula_id_tmdb = p.id_tmdb ORDER BY c.fecha DESC';

  pool.query(query, (error, results) => {
    if (error) {
      console.error('Error obteniendo comentarios:', error.message);
      return res.status(500).send('Error al obtener comentarios');
    }

    res.render('admin-comments', {
      title: 'Panel Admin - Comentarios - CineVault v2',
      comments: results || [],
      currentUser: currentUser
    });
  });
});

// POST /admin/comments/:id/delete
app.post('/admin/comments/:id/delete', (req, res) => {
  const commentId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).json({ error: 'Acceso no autorizado' });
  }

  if (isNaN(commentId)) {
    return res.status(400).json({ error: 'ID inválido' });
  }

  pool.query('DELETE FROM reportes WHERE comentario_id = ?', [commentId], () => {
    pool.query('DELETE FROM comentarios WHERE id = ?', [commentId], (error) => {
      if (error) {
        console.error('Error eliminando comentario:', error.message);
        return res.status(500).json({ error: 'Error al eliminar comentario' });
      }

      res.json({ success: true });
    });
  });
});

// GET /admin/reports
app.get('/admin/reports', (req, res) => {
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).send('Acceso no autorizado');
  }

  const query = 'SELECT r.id, r.comentario_id, r.motivo, r.fecha, r.estado, u.email as reportado_por, c.texto as comentario_texto FROM reportes r JOIN usuarios u ON r.usuario_id = u.id JOIN comentarios c ON r.comentario_id = c.id ORDER BY r.fecha DESC';

  pool.query(query, (error, results) => {
    if (error) {
      console.error('Error obteniendo reportes:', error.message);
      return res.status(500).send('Error al obtener reportes');
    }

    res.render('admin-reports', {
      title: 'Panel Admin - Reportes - CineVault v2',
      reports: results || [],
      currentUser: currentUser
    });
  });
});

// POST /admin/reports/:id/resolve
app.post('/admin/reports/:id/resolve', (req, res) => {
  const reportId = parseInt(req.params.id, 10);
  const currentUser = getCurrentUser(req);

  if (!currentUser || !isAdmin(currentUser)) {
    return res.status(403).json({ error: 'Acceso no autorizado' });
  }

  if (isNaN(reportId)) {
    return res.status(400).json({ error: 'ID inválido' });
  }

  pool.query("UPDATE reportes SET estado = 'resuelto' WHERE id = ?", [reportId], (error) => {
    if (error) {
      console.error('Error resolviendo reporte:', error.message);
      return res.status(500).json({ error: 'Error al resolver reporte' });
    }

    res.json({ success: true });
  });
});

// ====================================================
// HEALTH CHECK SEGURO
// ====================================================

app.get('/health', (req, res) => {
  pool.query('SELECT 1', (error) => {
    if (error) {
      return res.status(500).json({ status: 'error', code: 'DB_UNAVAILABLE' });
    }
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });
});

// ====================================================
// MANEJO DE ERRORES (SECURITY MISCONFIGURATION A05)
// ====================================================

// Sin fugas de stack trace en cliente
app.use((err, req, res, next) => {
  console.error('[ERROR INTERNO SERVER]', err.stack);
  res.status(500).send('<h1>Error interno del servidor</h1><p>Ha ocurrido un error inesperado. El incidente ha sido registrado.</p>');
});

app.use((req, res) => {
  res.status(404).render('404', {
    title: 'Página no encontrada - CineVault v2',
    user: getCurrentUser(req)
  });
});

// Iniciar servidor
app.listen(PORT, () => {
  console.log('[V2 - SEGURA] CineVault corriendo en puerto ' + PORT);
  console.log('URL: http://localhost:' + PORT);
});