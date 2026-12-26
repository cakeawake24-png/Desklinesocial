/* =====================================================================
   Deskline · Activación de planes con Izipay (Cloudflare Worker)
   ---------------------------------------------------------------------
   Izipay no activa nada por sí solo: avisa a TU Worker con una IPN
   (notificación instantánea, POST firmado). Este módulo la recibe,
   verifica la firma, identifica la cuenta y guarda el plan.

   CÓMO USARLO (3 pasos, ver el final del archivo):
   1. Pega este código en tu Worker y enruta  POST /api/izipay/ipn  a handleIzipayIPN.
   2. En /api/me devuelve también { plan, plan_until } con getPlan().
   3. En el Back Office de Izipay configura la URL de la IPN y crea los secretos.
   ===================================================================== */

/* Monto cobrado (en centavos) → plan y días. Debe coincidir con tus 4 links.
   Si cobras en soles u otra moneda, añade/ajusta filas (moneda:monto). */
const IZI_PLANS = {
  'PEN:1900':  { plan: 'pro',    days: 30  },   // Pro     S/ 19.00
  'PEN:5200':  { plan: 'studio', days: 30  },   // Studio  S/ 52.00
  'PEN:10430': { plan: 'stage',  days: 30  },   // Stage   S/ 104.30
  'USD:500':   { plan: 'pro',    days: 30  },   // Pro mensual    $5
  'USD:1400':  { plan: 'studio', days: 30  },   // Studio mensual $14
  'USD:5000':  { plan: 'pro',    days: 365 },   // Pro anual      $50
  'USD:10920': { plan: 'studio', days: 365 },   // Studio anual   $109.20
};

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');

/* HMAC-SHA256 y comparación en tiempo constante */
async function hmacHex(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/* ---------- Almacenamiento: KV (env.DESKLINE_KV) ----------
   Si tu Worker usa D1 u otra cosa, solo cambia estas tres funciones. */
const norm = s => String(s || '').trim().toLowerCase().replace(/^@/, '');

export async function getPlan(env, email) {
  const raw = await env.DESKLINE_KV.get('plan:' + norm(email), 'json');
  if (!raw || !raw.until || raw.until < Date.now()) return { plan: 'free', until: 0 };
  return { plan: raw.plan, until: raw.until };
}
async function savePlan(env, email, plan, until) {
  await env.DESKLINE_KV.put('plan:' + norm(email), JSON.stringify({ plan, until }));
}
/* Resuelve a qué cuenta de Deskline pertenece el pago.
   Primero por correo; si no existe, por @usuario si el cliente lo escribió.
   ADAPTA esto a tu esquema: devuelve el correo de la cuenta o null. */
async function resolveAccount(env, a) {
  const email = norm(a.customer && a.customer.email);
  if (email && await env.DESKLINE_KV.get('user:' + email)) return email;      // ← tu clave de usuarios
  const handles = [a.customer && a.customer.billingDetails && a.customer.billingDetails.firstName,
                   a.customer && a.customer.reference, a.orderDetails && a.orderDetails.orderId].map(norm).filter(Boolean);
  for (const h of handles) { const e = await env.DESKLINE_KV.get('handle:' + h); if (e) return e; } // ← tu clave de @usuarios
  return email || null;     // sin cuenta aún: se guarda igual y se activará cuando se registre con ese correo
}

/* ---------- Receptor de la IPN ---------- */
export async function handleIzipayIPN(request, env) {
  if (request.method !== 'POST') return new Response('method', { status: 405 });
  const form = await request.formData().catch(() => null);
  if (!form) return new Response('bad', { status: 400 });

  const krAnswer = String(form.get('kr-answer') || '');
  const krHash = String(form.get('kr-hash') || '');
  const alg = String(form.get('kr-hash-algorithm') || '');
  const keyType = String(form.get('kr-hash-key') || '');
  if (alg !== 'sha256_hmac' || !krAnswer || !krHash) return new Response('bad', { status: 400 });

  /* 1) Firma: HMAC-SHA256 de kr-answer (con "\/" → "/") */
  const secret = keyType === 'sha256_hmac' ? env.IZIPAY_HMAC_KEY : env.IZIPAY_PASSWORD;
  if (!secret) return new Response('config', { status: 500 });
  const calc = await hmacHex(secret, krAnswer.replace(/\\\//g, '/'));
  if (!safeEq(calc, krHash.toLowerCase())) return new Response('invalid signature', { status: 401 });

  /* 2) Solo pagos completados */
  let a; try { a = JSON.parse(krAnswer); } catch { return new Response('bad', { status: 400 }); }
  const tx = (a.transactions && a.transactions[0]) || {};
  if (a.orderStatus !== 'PAID') return new Response('ignored', { status: 200 });

  /* 3) Idempotencia: Izipay reintenta; no sumes dos veces el mismo pago */
  const uuid = tx.uuid || (a.orderDetails && a.orderDetails.orderId);
  if (!uuid) return new Response('bad', { status: 400 });
  if (await env.DESKLINE_KV.get('izi:' + uuid)) return new Response('OK (duplicate)', { status: 200 });

  /* 4) Qué plan es, por monto y moneda */
  const od = a.orderDetails || {};
  const spec = IZI_PLANS[(od.orderCurrency || tx.currency) + ':' + (od.orderTotalAmount || tx.amount)];
  if (!spec) {                                   // monto desconocido: no actives, deja rastro para revisar
    await env.DESKLINE_KV.put('izi_review:' + uuid, krAnswer);
    return new Response('OK (review)', { status: 200 });
  }

  /* 5) Cuenta y activación (si ya tiene plan vigente, se suma al vencimiento) */
  const account = await resolveAccount(env, a);
  if (!account) { await env.DESKLINE_KV.put('izi_review:' + uuid, krAnswer); return new Response('OK (review)', { status: 200 }); }
  const cur = await getPlan(env, account);
  const base = cur.until > Date.now() ? cur.until : Date.now();
  await savePlan(env, account, spec.plan, base + spec.days * 864e5);
  await env.DESKLINE_KV.put('izi:' + uuid, JSON.stringify({ account, spec, at: Date.now() }));
  return new Response('OK', { status: 200 });
}

/* =====================================================================
   PASOS DE INSTALACIÓN
   ---------------------------------------------------------------------
   1) En tu Worker (fetch handler), antes del 404:
        if (url.pathname === '/api/izipay/ipn') return handleIzipayIPN(request, env);
      (el endpoint es público a propósito: lo protege la firma HMAC; NO le pongas
       el control de sesión ni el CORS/CSRF de tus otras rutas).

   2) En la respuesta de GET /api/me, añade:
        const p = await getPlan(env, <correo del usuario>);
        body.plan = p.plan;  body.plan_until = p.until;      // 'free' | 'pro' | 'studio' | 'stage'
      y usa esos mismos valores para limitar funciones en el servidor
      (salas de 50 personas, 10.000 caracteres, etc.). El navegador es solo vista.

   3) Secretos y KV (terminal):
        wrangler kv namespace create DESKLINE_KV      # y añade el binding en wrangler.toml
        wrangler secret put IZIPAY_PASSWORD           # contraseña de producción (REST API)
        wrangler secret put IZIPAY_HMAC_KEY           # clave HMAC-SHA-256 de producción
      Izipay indica con "kr-hash-key" cuál de las dos usa; define ambas.

   4) Back Office de Izipay → Configuración → Reglas de notificación →
      "URL de notificación al final del pago" (IPN):
        https://api.desklinesocial.loan/api/izipay/ipn
      Actívala para pagos aceptados, en modo PRODUCCIÓN.
   ===================================================================== */
