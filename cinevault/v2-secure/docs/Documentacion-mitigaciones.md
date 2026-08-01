# Documentación de Mitigaciones de Seguridad - CineVault v2 (Segura)

> Proyecto de ciberseguridad basado en OWASP Top 10.
> Esta documentación describe el diseño, la implementación de controles de seguridad y las remediaciones aplicadas en **CineVault v2-secure** para neutralizar las vulnerabilidades expuestas en la versión v1.
>
> **Estado: Todas las vulnerabilidades fueron remediadas y verificadas mediante auditoría de penetración (Agosto 2026).**
> La campaña de prueba de verificación está documentada en [`tests/guia-penetracion-v2.md`](../../tests/guia-penetracion-v2.md) y todas las evidencias de bloqueos de exploits se encuentran en [`tests/pentest-v2/evidencias/`](../../tests/pentest-v2/evidencias/).

---

## 1. Resumen Ejecutivo y Matriz Comparativa

| # | Vulnerabilidad en v1 | Categoría OWASP | Estado v1 | Remediación en v2 | Estado v2 |
|---|----------------------|-----------------|-----------|-------------------|-----------|
| 1 | **SQL Injection** | A03 Injection | Vulnerable | Prepared Statements (`pool.query(sql, [params])`) en 10 endpoints | **MITIGADO** |
| 2 | **Stored XSS** | A03 Injection | Vulnerable | Escape en plantillas EJS (`<%= %>`) + Sanitización en backend (`express-validator` / `sanitize-html`) | **MITIGADO** |
| 3 | **Broken Access Control (IDOR)** | A01 Broken Access Control | Vulnerable | Validación de ownership (`currentUser.id === targetUserId`) y RBAC en `/perfil/:id` | **MITIGADO** |
| 4 | **Authentication Failure** | A07 Identification & Auth | Vulnerable | Cookies `HttpOnly`, `SameSite: strict`, `Secure` y Rate Limiting (`authLimiter`: 10 req / 15m) | **MITIGADO** |
| 5 | **Cryptographic Failure** | A02 Cryptographic Failures | Vulnerable | Migración completa de contraseñas MD5 a **bcrypt** (salt + cost factor 10) | **MITIGADO** |
| 6 | **RCE / Command Injection** | A03 Injection | Vulnerable | Sustitución de `exec()` por **`execFile()`** sin shell process en `POST /thumbnail` | **MITIGADO** |
| 7 | **SSRF** | A10 Server-Side Request Forgery | Vulnerable | Validación de URL con `validateSSRFUrl()`, bloqueo de `localhost`, IPs privadas (RFC 1918) y esquemas no HTTP | **MITIGADO** |
| 8 | **Security Misconfiguration** | A05 Security Misconfiguration | Vulnerable | Integración de **Helmet** (CSP, HSTS, X-Content-Type-Options) y supresión de stack traces | **MITIGADO** |
| 9 | **JWT Forgerable** | A07 Identification & Auth | Vulnerable | Secreto fuerte desde `.env` (`JWT_SECRET`), validación estricta de firma y tiempo de expiración | **MITIGADO** |
| 10 | **CSRF** | A01 Broken Access Control | Vulnerable | Cookies con atribución `SameSite: strict` que bloquean envío en contextos de terceros | **MITIGADO** |
| 11 | **Escritura Arbitraria** | A03 Injection | Vulnerable | Nombres aleatorios de archivos (`crypto.randomBytes`) y validación anti-Path Traversal | **MITIGADO** |
| 12 | **Divulgación de Secrets** | A05 Security Misconfiguration | Vulnerable | Eliminación de credenciales harcodeadas en código y uso exclusivo de variables de entorno `.env` | **MITIGADO** |

---

## 2. Alcance y Arquitectura de la Versión Segura

- **Aplicación**: CineVault v2-secure (Node.js 22 + Express 4 + EJS + MySQL 8 + Nginx Reverse Proxy).
- **Entorno de Despliegue**: Docker Compose con aislamiento de redes bridge, TLS/SSL (HTTPS) y base de datos con hashes bcrypt (`database/cinevault_v2.sql`).
- **Puertos**:
  - `HTTPS`: `:8443` (vía Proxy Inverso Nginx con HSTS y CSP).
  - `HTTP Directo App`: `:3001` (para comunicación interna en contenedores).
  - `MySQL 8 (v2)`: `:3307` (base de datos `cinevault_secure`).
- **Librerías de Seguridad Implementadas**:
  - `bcryptjs`: Cifrado adaptativo de contraseñas.
  - `helmet`: Gestión centralizada de cabeceras de seguridad HTTP.
  - `express-rate-limit`: Prevención de ataques de fuerza bruta y denegación de servicio.
  - `express-validator`: Validación sintáctica de inputs.

---

## 3. Análisis Técnico por Vulnerabilidad y Remediaciones

### 3.1 SQL Injection — A03 Injection (Remediado)

- **Código Vulnerable (v1)**:
  ```javascript
  // server.js (v1)
  const query = `SELECT * FROM usuarios WHERE email='${email}' AND password=MD5('${password}')`;
  pool.query(query, (error, results) => { ... });
  ```
- **Código Remediado (v2)**:
  ```javascript
  // server.js (v2) - Prepared Statements (Consultas Parametrizadas)
  const query = 'SELECT * FROM usuarios WHERE email = ?';
  pool.query(query, [email], (error, results) => { ... });
  ```
- **Mecanismo de Defensa**:
  En v2, los datos enviados por el usuario nunca se concatenan en la cadena de la consulta SQL. El motor de MySQL trata los parámetros como literales puros, inutilizando cualquier metacarácter SQL como `'`, `--`, `UNION` o `OR '1'='1'`.
- **Evidencia de Ataque Fallido en v2**:
  - Ejecución de `sqlmap` contra `http://localhost:3001/login`:
    ```text
    [CRITICAL] all tested parameters appear to be not injectable.
    [INFO] parameter 'email' does not seem to be injectable
    ```

---

### 3.2 Stored XSS — A03 Injection (Remediado)

- **Código Vulnerable (v1)**:
  ```html
  <!-- movie-detail.ejs (v1) -->
  <p><%- comment.texto %></p>  <!-- Renderizado sin escapar -->
  ```
- **Código Remediado (v2)**:
  ```javascript
  // Backend server.js (v2): sanitización con express-validator / sanitizeInput
  const sanitizedText = sanitizeInput(req.body.texto);
  ```
  ```html
  <!-- Front-end movie-detail.ejs (v2): escape de entidades HTML -->
  <p><%= comment.texto %></p>  <!-- Escapado automático -->
  ```
- **Mecanismo de Defensa**:
  La combinación de sanitización en backend y el uso del operador `<%= %>` de EJS convierte cualquier carácter especial (`<`, `>`, `&`, `"`, `'`) en su entidad HTML equivalente (`&lt;`, `&gt;`), previniendo la ejecución de scripts maliciosos en el navegador.

---

### 3.3 Broken Access Control / IDOR — A01 (Remediado)

- **Código Vulnerable (v1)**:
  ```javascript
  // server.js (v1)
  app.get('/perfil/:id', (req, res) => {
    const userId = req.params.id; // No valida si el usuario logueado es dueño de ese ID
    const query = `SELECT * FROM usuarios WHERE id = ${userId}`;
    ...
  });
  ```
- **Código Remediado (v2)**:
  ```javascript
  // server.js (v2)
  app.get('/perfil/:id', (req, res) => {
    const targetUserId = parseInt(req.params.id, 10);
    const currentUser = getCurrentUser(req);

    if (!currentUser) return res.redirect('/login');

    // Validación estricta de propiedad (Ownership) o rol Admin
    if (currentUser.id !== targetUserId && !isAdmin(currentUser)) {
      return res.status(403).send('Acceso no autorizado');
    }
    ...
  });
  ```
- **Mecanismo de Defensa**:
  Se implementó una verificación de autorización basada en roles (RBAC) y propiedad de recursos en cada ruta sensible.

---

### 3.4 Cryptographic Failure / MD5 — A02 (Remediado)

- **Código Vulnerable (v1)**:
  ```javascript
  // server.js (v1) - MD5 sin sal (vulnerable a tablas arcoíris y sqlmap crack)
  crypto.createHash('md5').update(password).digest('hex');
  ```
- **Código Remediado (v2)**:
  ```javascript
  // server.js (v2) - Bcrypt con Sal y Factor de Costo 10
  const passwordHash = bcrypt.hashSync(password, 10);
  const isValid = bcrypt.compareSync(password, user.password);
  ```
- **Mecanismo de Defensa**:
  `bcrypt` genera una sal única por cada contraseña y aplica miles de iteraciones de hashing (costo 10), haciendo inviable el ataque por tablas arcoíris o fuerza bruta masiva.

---

### 3.5 RCE / Command Injection — A03 (Remediado)

- **Código Vulnerable (v1)**:
  ```javascript
  // server.js (v1)
  const cmd = 'ffmpeg -i "' + archivo + '" -frames:v 1 thumb.jpg';
  exec(cmd, (error, stdout, stderr) => { ... }); // Llama a /bin/sh permitiendo inyección con ; o |
  ```
- **Código Remediado (v2)**:
  ```javascript
  // server.js (v2)
  const safeFilename = path.basename(archivo);
  execFile('ffmpeg', ['-i', inputPath, '-frames:v', '1', '-y', outputPath], { timeout: 5000 }, (error) => { ... });
  ```
- **Mecanismo de Defensa**:
  `execFile()` invoca directamente el ejecutable binario sin pasar por un intérprete de comandos (shell). De este modo, los metacarácteres de shell `;`, `|`, `&&`, `` ` `` no son interpretados.

---

### 3.6 SSRF (Server-Side Request Forgery) — A10 (Remediado)

- **Código Vulnerable (v1)**:
  ```javascript
  // server.js (v1)
  const response = await axios.get(url); // Acepta cualquier URL, incluyendo http://127.0.0.1/
  ```
- **Código Remediado (v2)**:
  ```javascript
  // server.js (v2)
  if (!validateSSRFUrl(url)) {
    return res.status(400).json({ error: 'URL no permitida por políticas de seguridad (SSRF bloqueado)' });
  }
  ```
- **Mecanismo de Defensa**:
  La función `validateSSRFUrl()` parsea la estructura de la URL y descarta peticiones dirigidas a `localhost`, `127.0.0.1`, rangos de IP privadas (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IP de metadatos `169.254.169.254` y dominios `.internal`.

---

## 4. Verificación de Seguridad y Resultados del Pentest v2

Durante la campaña de verificación realizada sobre `v2-secure`, se volvieron a ejecutar los mismos scripts reproducibles usados en v1:

1. **Escaneo de Cabeceras (Nmap / Nikto / Curl)**:
   - Cabeceras `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` y `Content-Security-Policy` presentes.
   - Cabecera `X-Powered-By: Express` completamente eliminada.
2. **Explotación Automatizada de SQLi**:
   - `sqlmap` reportó 0 parámetros inyectables tras probar técnicas de error, booleanas y tiempo.
3. **Prueba de Forja de JWT**:
   - El uso de un secreto de producción robusto (`JWT_SECRET`) impidió el acceso administrativo con tokens forjados.
4. **Prueba de Rate Limiting**:
   - Tras 10 intentos fallidos de autenticación en `/login`, el servidor retornó `HTTP 429 Too Many Requests`.

---

## 5. Conclusión

La versión **CineVault v2-secure** ha neutralizado exitosamente la totalidad del catálogo de vulnerabilidades del OWASP Top 10 presentes en v1. La combinación de controles en código (Prepared Statements, bcrypt, execFile, sanitización), controles en middleware (Helmet, Rate Limiting, Cookie Flags) y arquitectura de red (Nginx Reverse Proxy con HTTPS/TLS) garantiza un estándar de seguridad industrial para la plataforma.
