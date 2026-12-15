# Deskline · acceso seguro (registro, passkey, 2FA, moderación)

## Qué cambió
- **Registro por pasos (con "Siguiente")**: 1 Cuenta → 2 Código por correo → 3 Passkey (obligatorio) → 4 Perfil real → 5 Recordatorio de verificación en dos pasos.
- **Códigos reales**: el código de 6 dígitos ya NO aparece en pantalla; lo envía el servidor por correo (Resend), vence en 10 min, 5 intentos.
- **Passkeys (WebAuthn)**: la cuenta solo se crea cuando se registra el passkey. Se entra con passkey o con contraseña + código.
- **2FA (app autenticadora)**: recordatorio que vuelve cada 24 h y en cada inicio de sesión hasta activarla; también en Perfil → Seguridad.
- **Nombre real**: nombre y apellido obligatorios, validados y bloqueados (no se puede editar luego).
- **Moderación automática**: reglas por combinación de señales + IA (Llama Guard de Workers AI). Suspensión: 24 h → 7 días → 30 días → permanente.
- Recuperar contraseña con código real por correo. Se quitó el acceso simulado con Google/Apple/Facebook/teléfono.

## Puesta en marcha
1. `npx wrangler d1 execute deskline --remote --file=schema.sql`  (es seguro repetirlo)
2. En `wrangler.toml` cambia `RP_ID`, `RP_ORIGIN`, `MAIL_FROM`, `ORIGIN`, `ADMIN_EMAIL` y `database_id`.
3. `npx wrangler secret put PEPPER`  y  `npx wrangler secret put RESEND_KEY` (cuenta en resend.com con tu dominio verificado).
4. `npx wrangler deploy`
5. En `Deskline.html` escribe la URL del Worker en `window.DESKLINE_API` (primeras líneas) y sube la página a tu dominio (debe ser **https** y el mismo dominio de `RP_ID`).
