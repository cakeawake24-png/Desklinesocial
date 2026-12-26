# Deskline

| Ruta | Qué es |
|---|---|
| `index.html` | Web |
| `worker.js` | API en Cloudflare Workers |
| `schema.sql` | Tablas de Cloudflare D1 |
| `supabase/supabase.sql` | Auditoría, avisos, bloqueos y perfiles |
| `nextjs/` | Servidor de avisos y sitemap |

## Antes de desplegar
Añade a la raíz tus archivos `moderation.js`, `webauthn.js`, `wrangler.toml` y la carpeta `assets/`.

## Pasos
1. Ejecuta `supabase/supabase.sql` en el SQL Editor de Supabase.
2. Despliega `nextjs/` (en Vercel, usa `nextjs` como Root Directory) con las variables
   `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SECRETO`, `RESEND_API_KEY`, `CORREO_REMITENTE`.
3. En el Worker añade `NEXT_URL` y `SECRETO`, y despliégalo.
4. Publica `index.html`.

Nunca subas claves ni archivos `.env` al repositorio.
