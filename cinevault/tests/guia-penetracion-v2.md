# Guía de Pruebas de Penetración de Verificación - CineVault v2 (Segura)

> Guía técnica paso a paso para verificar la eficacia de los controles de seguridad aplicados sobre **CineVault v2-secure** frente a los exploits del OWASP Top 10 ejecutados en v1.

---

## 1. Alcance y Objetivos de la Auditoría v2

- **Objetivo**: `https://localhost:8443` (Proxy Nginx HTTPS) / `http://localhost:3001` (App v2).
- **Base de Datos**: MySQL 8.4 en contenedor `cinevault-mysql-v2` (`cinevault_secure`).
- **Propósito**: Demostrar que los 12 hallazgos de la versión v1 han sido **completamente neutralizados** en v2.

---

## 2. Fase 1: Reconocimiento y Evaluación de Cabeceras

### Comando Nmap / Web Request:
```powershell
.\cinevault\tests\pentest-v2\01-reconocimiento-v2.ps1
```

### Resultados Esperados:
- Presencia de la cabecera `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- Presencia de `X-Frame-Options: DENY`.
- Presencia de `X-Content-Type-Options: nosniff`.
- Presencia de `Content-Security-Policy`.
- Eliminación de `X-Powered-By: Express`.

---

## 3. Fase 2: Explotación Automatizada de SQL Injection (`sqlmap`)

### Comando sqlmap contra `/login`:
```bash
sqlmap -u "http://localhost:3001/login" --data="email=admin%40cinevault.com&password=admin" -p email --technique=BE --dbs --batch
```

### Resultado Confirmado:
`[CRITICAL] all tested parameters appear to be not injectable.`
- Las consultas parametrizadas (`pool.query(sql, [params])`) evitan que los metacarácteres SQL sean interpretados.

---

## 4. Fase 3: Pruebas de Explotación Manual

### 4.1 Stored XSS en Comentarios
- **Ataque**: Enviar `<script>alert('XSS')</script>` en `POST /pelicula/1/comentario`.
- **Verificación v2**: El comentario se muestra escapado como `&lt;script&gt;alert('XSS')&lt;/script&gt;` y no ejecuta JavaScript.

### 4.2 IDOR / Broken Access Control
- **Ataque**: Autenticarse como `usuario2@cinevault.com` (ID 3) e intentar acceder a `GET /perfil/1`.
- **Verificación v2**: El servidor responde `HTTP 403 Forbidden` ("Acceso no autorizado").

### 4.3 SSRF (Server-Side Request Forgery)
- **Ataque**: Enviar `POST /import-image` con `url="http://127.0.0.1/health"`.
- **Verificación v2**: El servidor responde `HTTP 400 Bad Request` ("SSRF bloqueado").

### 4.4 RCE / Command Injection
- **Ataque**: Enviar `POST /thumbnail` con `archivo="video.mp4; whoami"`.
- **Verificación v2**: `execFile()` invoca directamente el ejecutable binario `ffmpeg` sin shell, evitando la ejecución de comandos.

---

## 5. Resumen de Evidencias

Todas las salidas de auditoría y registros de ataques fallidos se encuentran almacenados en:
[`cinevault/tests/pentest-v2/evidencias/`](pentest-v2/evidencias/)
