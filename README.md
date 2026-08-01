# CineVault

Plataforma de streaming web tipo Netflix construida como **laboratorio de ciberseguridad** para demostrar las vulnerabilidades del **OWASP Top 10** y su mitigación.

El proyecto tiene **dos versiones completas** de la misma aplicación con la misma arquitectura y bases de datos dedicadas:

| Versión | Característica | Objetivo |
|---------|---------------|----------|
| `cinevault/v1-vulnerable` | **VULNERABLE** - OWASP Top 10 intencional | Ser explotada con herramientas reales (sqlmap, Burp Suite, nmap, Nikto, OWASP ZAP) |
| `cinevault/v2-secure` | **SEGURA** - controles de seguridad OWASP | Mismos ataques fallan tras aplicar Prepared Statements, bcrypt, Helmet, Rate Limit, Anti-SSRF y execFile |

> ⚠️ **AVISO LEGAL**: Este proyecto es **exclusivamente educativo** y debe ejecutarse únicamente en un entorno de laboratorio aislado. No utilices este código en producción ni contra sistemas que no te pertenezcan.

---

## Stack Tecnológico

- **Backend**: Node.js + Express.js
- **Frontend**: EJS (Server Side Rendering)
- **Base de datos**: MySQL 8 (`cinevault_v1.sql` / `cinevault_v2.sql`)
- **Infraestructura**: Docker Compose / Docker
- **Reverse Proxy (v2)**: Nginx (HTTP :8080 / HTTPS :8443)
- **HTTPS (v2)**: TLS v1.2/v1.3 con certificados SSL autofirmados
- **Controles en v2**: `bcryptjs`, `helmet`, `express-rate-limit`, `express-validator`, `execFile()` (sin shell), prepared statements, sanitización XSS y anti-SSRF.
- **Pentesting & Verificación**: Kali Linux, sqlmap, Burp Suite, Nmap, Nikto, OWASP ZAP, PowerShell test suite.

---

## Funcionalidades

- Registro y login de usuarios (bcrypt / MD5)
- Catálogo de películas desde **TMDB API**
- Búsqueda y detalle de películas
- Agregar favoritos
- Crear y reportar comentarios
- Panel de administración (usuarios, comentarios, reportes, actividad)

---

## Estructura del Proyecto

```
.
├── README.md                       # Este documento
├── docker-compose.yml              # 🐳 Orquestación Docker (BDs v1 y v2 + App v1 + App v2 + Nginx HTTPS)
├── nginx/                          # 🔒 Reverse Proxy Nginx con SSL/TLS para v2
│   ├── nginx.conf                  #   Configuración proxy, HSTS, CSP
│   └── certs/                      #   Certificados SSL autofirmados
├── docs/                           # 📄 Arquitectura de despliegue y guía de laboratorio
│   ├── arquitectura-despliegue.md  #   Topología, tecnologías y flujo de petición
│   └── guia-laboratorio-docker.md  #   Cómo levantar el laboratorio (Docker Compose)
├── database/                       # Schemas SQL de ambas versiones
│   ├── cinevault_v1.sql            #   BD vulnerable (usuarios con MD5)
│   └── cinevault_v2.sql            #   BD segura (bcrypt)
│
└── cinevault/
    ├── v1-vulnerable/              # Versión vulnerable (OWASP Top 10)
    │   ├── Dockerfile              #   Imagen de la app v1
    │   ├── server.js               #   Backend vulnerable (SQLi, XSS, RCE, SSRF...)
    │   ├── docs/                   #   📄 Documentación de vulnerabilidades (.md y .docx)
    │   └── tests/                  #   Pruebas funcionales automatizadas v1
    │
    ├── v2-secure/                  # Versión segura (OWASP Top 10 remediado)
    │   ├── Dockerfile              #   Imagen de la app v2 (con ffmpeg)
    │   ├── server.js               #   Prepared Statements, bcrypt, Helmet, Rate Limit, Anti-SSRF
    │   ├── tmdb.service.js         #   Integración TMDB segura
    │   ├── docs/                   #   📄 Documentación de mitigaciones (.md y .docx)
    │   ├── tests/                  #   Pruebas funcionales v2 (7 suites)
    │   └── views/                  #   Plantillas EJS seguras (<%= %> escape HTML)
    │
    └── tests/                      # 📄 Guías de pentest y evidencias v1 y v2
        ├── guia-penetracion-v1.md  #   Guía pentest v1 (.md y .docx)
        ├── guia-penetracion-v2.md  #   Guía pentest de verificación v2 (.md y .docx)
        ├── pentest-v1/             #   Scripts y evidencias v1
        └── pentest-v2/             #   Scripts y evidencias v2 (ataques bloqueados)
```

---

## Vulnerabilidades y Mitigaciones Implementadas

| # | Vulnerabilidad / Control | OWASP | v1 (Vulnerable) | v2 (Segura) |
|---|--------------------------|-------|-----------------|-------------|
| 1 | SQL Injection | A03 | 10 endpoints concatenados | Prepared Statements (`pool.query(sql, [params])`) |
| 2 | Stored XSS | A03 | Renderizado `<%- %>` sin escapar | Escape EJS (`<%= %>`) + Sanitización Backend |
| 3 | Broken Access Control (IDOR) | A01 | `GET /perfil/:id` sin verificar dueño | Validación de Ownership y RBAC (HTTP 403) |
| 4 | Authentication Failure | A07 | Sesión sin flags / sin rate-limit | Cookies `HttpOnly`, `SameSite: strict`, `Secure` + Rate Limit (10 req/15m) |
| 5 | Cryptographic Failure | A02 | Hashes MD5 sin salt | Hashes **bcrypt** (salt + cost factor 10) |
| 6 | RCE (Command Injection) | A03 | `POST /thumbnail` (ffmpeg con `exec()`) | `execFile('ffmpeg', [...])` sin shell process |
| 7 | SSRF | A10 | `POST /import-image` (fetch sin validar) | `validateSSRFUrl()` (bloqueo `127.0.0.1`, IPs privadas, dominios internos) |
| 8 | Security Misconfiguration | A05 | Stack traces visibles, cabeceras expuestas | **Helmet** (CSP, HSTS, X-Content-Type-Options) y errores 500 limpios |
| 9 | JWT Forgerable | A07 | Secret débil por defecto | `JWT_SECRET` robusto desde `.env` y firma estricta |
| 10 | CSRF | A01 | Cookies `sameSite: false` | Cookies `sameSite: 'strict'` |

---

## 📚 Documentación Completa

Toda la documentación técnica cuenta con versión **Markdown (.md)** y versión **Word (.docx)**:

| Documento | Ubicación | Contenido |
|-----------|-----------|-----------|
| **Documentación de Vulnerabilidades (v1)** | [`cinevault/v1-vulnerable/docs/Documentacion-vulnerabilidades.md`](cinevault/v1-vulnerable/docs/Documentacion-vulnerabilidades.md) · [`.docx`](cinevault/v1-vulnerable/docs/Documentacion-vulnerabilidades.docx) | Detalle técnico de vulnerabilidades v1 |
| **Documentación de Mitigaciones (v2)** | [`cinevault/v2-secure/docs/Documentacion-mitigaciones.md`](cinevault/v2-secure/docs/Documentacion-mitigaciones.md) · [`.docx`](cinevault/v2-secure/docs/Documentacion-mitigaciones.docx) | Detalle técnico de controles de seguridad v2 |
| **Guía de Pentest (v1)** | [`cinevault/tests/guia-penetracion-v1.md`](cinevault/tests/guia-penetracion-v1.md) · [`.docx`](cinevault/tests/guia-penetracion-v1.docx) | Pentest de explotación en v1 |
| **Guía de Pentest de Verificación (v2)** | [`cinevault/tests/guia-penetracion-v2.md`](cinevault/tests/guia-penetracion-v2.md) · [`.docx`](cinevault/tests/guia-penetracion-v2.docx) | Pentest de verificación en v2 (ataques fallidos) |
| **Arquitectura de Despliegue** | [`docs/arquitectura-despliegue.md`](docs/arquitectura-despliegue.md) | Topología Docker, Nginx, HTTPS y base de datos |
| **Guía de Laboratorio (Docker Compose)** | [`docs/guia-laboratorio-docker.md`](docs/guia-laboratorio-docker.md) | Instrucciones para levantar el laboratorio completo |

---

## Inicio Rápido con Docker Compose

```bash
# 1. Levantar laboratorio completo (v1 + v2 + Nginx HTTPS)
docker compose up --build -d

# 2. Verificar contenedores
docker compose ps
```

- **Versión v1 Vulnerable**: [http://localhost:3000](http://localhost:3000)
- **Versión v2 Segura (Proxy Nginx HTTPS)**: [https://localhost:8443](https://localhost:8443) (o HTTP [http://localhost:8080](http://localhost:8080))
- **Versión v2 Directa**: [http://localhost:3001](http://localhost:3001)

---

## Créditos

- Contenido cinematográfico: [TMDB API](https://www.themoviedb.org/)
- Proyecto académico de ciberseguridad basado en OWASP Top 10
