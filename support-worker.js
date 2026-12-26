// Soporte y recuperación de Deskline (Cloudflare Worker).
// En tu fetch:  const res = await handleSupport(request, env); if (res) return res;
// KV:       SUPPORT
// Secretos: RESEND_API_KEY, ANTHROPIC_API_KEY, ADMIN_TOKEN
// Variables: MAIL_FROM (de un dominio verificado en Resend), APP_ORIGIN
const ADMIN = 'awerlery23@proton.me';

export async function handleSupport(req, env) {
  const url = new URL(req.url), p = url.pathname;
  if (!/^\/api\/(support|recover)\//.test(p)) return null;
  const cors = {
    'Access-Control-Allow-Origin': env.APP_ORIGIN || '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
  };
  const out = (body, status = 200) => Response.json(body, { status, headers: cors });
  const fail = (error, status = 400) => out({ error }, status);
  if (req.method === 'OPTIONS') return new Response(null, { headers: cors });

  const limit = async (name, max) => {
    const k = `rl:${name}:${req.headers.get('CF-Connecting-IP')}:${Math.floor(Date.now() / 36e5)}`;
    const n = Number(await env.SUPPORT.get(k)) || 0;
    if (n >= max) return false;
    await env.SUPPORT.put(k, String(n + 1), { expirationTtl: 3700 });
    return true;
  };
  const mail = async (to, subject, text, attachments) => (await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM, to, subject, text, attachments }),
  })).ok;
  const isMail = v => typeof v === 'string' && v.length < 200 && /^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(v);

  try {
    if (p === '/api/recover/start' && req.method === 'POST') {
      const { email } = await req.json();
      if (!isMail(email)) return fail('Correo no válido');
      if (!await limit('otp', 5)) return fail('Demasiados intentos. Espera una hora.', 429);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0');
      await env.SUPPORT.put(`otp:${email}`, JSON.stringify({ code, tries: 0 }), { expirationTtl: 600 });
      if (!await mail(email, 'Tu código de Deskline', `Tu código es ${code}. Vence en 10 minutos.`)) return fail('No se pudo enviar el correo', 502);
      return out({ ok: true });
    }
    if (p === '/api/recover/verify' && req.method === 'POST') {
      const { email, code } = await req.json();
      const rec = await env.SUPPORT.get(`otp:${email}`, 'json');
      if (!rec || rec.tries >= 5 || !await limit('verify', 10)) return fail('Código incorrecto o vencido', 401);
      if (rec.code !== code) {
        await env.SUPPORT.put(`otp:${email}`, JSON.stringify({ ...rec, tries: rec.tries + 1 }), { expirationTtl: 600 });
        return fail('Código incorrecto o vencido', 401);
      }
      await env.SUPPORT.delete(`otp:${email}`);
      return out({ ok: true });
    }
    if (p === '/api/support/ticket' && req.method === 'POST') {
      if (!await limit('ticket', 3)) return fail('Demasiados reportes. Espera una hora.', 429);
      if (Number(req.headers.get('Content-Length')) > 17e6) return fail('Archivos demasiado grandes', 413);
      const form = await req.formData();
      const email = form.get('email'), report = form.get('report'), files = form.getAll('files');
      if (!isMail(email) || typeof report !== 'string' || !report.startsWith('-----BEGIN PGP MESSAGE-----')) return fail('Formulario no válido');
      if (files.length > 3 || files.reduce((n, f) => n + f.size, 0) > 16e6) return fail('Archivos demasiado grandes', 413);
      const b64 = async blob => {
        const u = new Uint8Array(await blob.arrayBuffer());
        let s = '';
        for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode(...u.subarray(i, i + 32768));
        return btoa(s);
      };
      const attachments = [];
      for (const [i, f] of files.entries()) attachments.push({ filename: `imagen-${i + 1}-${f.name.replace(/[^\w.-]/g, '_')}`, content: await b64(f) });
      const ticket = `DL-${new Date().toISOString().slice(0, 10).replaceAll('-', '')}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      if (!await mail(ADMIN, `Caso ${ticket} (pending review)`, report, attachments)) return fail('No se pudo entregar el reporte', 502);
      await env.SUPPORT.put(`ticket:${ticket}`, JSON.stringify({ email, status: 'pending review' }));
      const mailed = await mail(email, `Deskline: caso ${ticket}`, `Recibimos tu reporte.\nNúmero de caso: ${ticket}\nEstado: pending review`);
      return out({ ticket, mailed });
    }
    if (p === '/api/support/status' && req.method === 'GET') {
      if (!await limit('status', 30)) return fail('Espera un momento', 429);
      const t = await env.SUPPORT.get(`ticket:${url.searchParams.get('ticket')}`, 'json');
      if (!t || t.email !== url.searchParams.get('email')) return fail('Caso no encontrado', 404);
      return out({ status: t.status });
    }
    if (p === '/api/support/close' && req.method === 'POST') {
      if (!env.ADMIN_TOKEN || req.headers.get('Authorization') !== `Bearer ${env.ADMIN_TOKEN}`) return fail('No autorizado', 401);
      const { ticket } = await req.json();
      const t = await env.SUPPORT.get(`ticket:${ticket}`, 'json');
      if (!t) return fail('Caso no encontrado', 404);
      await env.SUPPORT.put(`ticket:${ticket}`, JSON.stringify({ ...t, status: 'finalizado' }));
      const mailed = await mail(t.email, `Deskline: caso ${ticket} finalizado`, `Tu caso ${ticket} está finalizado.`);
      return out({ ok: true, mailed });
    }
    if (p === '/api/support/chat' && req.method === 'POST') {
      if (!await limit('chat', 30)) return fail('Llegaste al límite por hora. Usa Reportar.', 429);
      const { messages } = await req.json();
      const clean = (Array.isArray(messages) ? messages.slice(-9) : []).map(m => ({
        role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content).slice(0, 2000),
      }));
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: 'claude-haiku-5-5', max_tokens: 600, messages: clean,
          system: 'Eres el asistente de soporte de Deskline, una red social de bitácoras y reels. Responde en español, breve y claro. No pidas contraseñas ni códigos. No puedes ver cuentas ni crear o cerrar casos: para problemas sin solución o para reportar a un usuario, indica la pestaña Reportar. No inventes funciones ni plazos. Si alguien está en peligro, indica que contacte a emergencias de su país.',
        }),
      });
      if (!r.ok) return fail('El asistente no está disponible', 502);
      const data = await r.json();
      return out({ reply: data.content.filter(c => c.type === 'text').map(c => c.text).join('') });
    }
    return fail('No encontrado', 404);
  } catch {
    return fail('Error interno', 500);
  }
}
