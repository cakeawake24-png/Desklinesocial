// Rutas Deskline para Cloudflare Workers + D1 (binding env.DB).
// email: el del usuario autenticado, obtenido con TU validación de sesión (null si no hay sesión).
const json = (body, status = 200) => Response.json(body, { status });
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const https = v => { try { return new URL(v).protocol === 'https:'; } catch { return false; } };

function clean(b) {
  const label = str(b?.label, 80);
  if (!label) return null;
  if (b.type === 'text') return { type: 'text', data: { label, text: str(b.text, 500) } };
  if (b.type === 'link' || b.type === 'post_embed') {
    const url = str(b.url, 500);
    return https(url) ? { type: b.type, data: { label, url } } : null;
  }
  return null;
}

export async function handleDeskline(request, env, email) {
  const path = new URL(request.url).pathname;
  const pub = path.match(/^\/api\/deskline\/([a-z0-9_.]{3,30})$/);

  if (request.method === 'GET' && pub) {
    const page = await env.DB.prepare('SELECT id,handle,title,bio,theme FROM deskline_pages WHERE handle=? AND is_published=1').bind(pub[1]).first();
    if (!page) return json({ error: 'No encontrado' }, 404);
    const { results } = await env.DB.prepare('SELECT type,data FROM deskline_blocks WHERE page_id=? ORDER BY position').bind(page.id).all();
    const { id, theme, ...rest } = page;
    return json({ ...rest, theme: JSON.parse(theme), blocks: results.map(r => ({ type: r.type, ...JSON.parse(r.data) })) });
  }

  if (request.method === 'PUT' && path === '/api/deskline') {
    if (!email) return json({ error: 'Inicia sesión' }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: 'JSON no válido' }, 400); }
    const handle = str(body?.handle, 31).toLowerCase(), title = str(body?.title, 80), bio = str(body?.bio, 160);
    if (!/^[a-z0-9][a-z0-9_.]{2,29}$/.test(handle) || !title) return json({ error: 'Usuario o título no válido' }, 400);
    if (!Array.isArray(body.blocks) || body.blocks.length > 30) return json({ error: 'Bloques no válidos' }, 400);
    const blocks = body.blocks.map(clean);
    if (blocks.includes(null)) return json({ error: 'Hay un bloque no válido' }, 400);
    const t = body.theme || {};
    const theme = JSON.stringify({
      mode: t.mode === 'light' ? 'light' : 'dark',
      accent: /^#[0-9a-f]{6}$/i.test(t.accent) ? t.accent : '#4f8cff',
      layout: t.layout === 'list' ? 'list' : 'bento',
    });

    // El dueño sale de la sesión, nunca del cuerpo de la petición.
    const taken = await env.DB.prepare('SELECT 1 FROM deskline_pages WHERE handle=?1 AND email<>?2 UNION SELECT 1 FROM prof WHERE lower(handle) IN (?1, ?3) AND email<>?2').bind(handle, email, '@' + handle).first();
    if (taken) return json({ error: 'Ese usuario ya está en uso' }, 409);
    const mine = await env.DB.prepare('SELECT id FROM deskline_pages WHERE email=?').bind(email).first();
    const id = mine?.id || crypto.randomUUID(), now = Date.now();

    try {
      // batch() de D1 es una transacción: se guarda todo o nada.
      await env.DB.batch([
        env.DB.prepare('INSERT INTO deskline_pages(id,email,handle,title,bio,theme,is_published,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET handle=excluded.handle,title=excluded.title,bio=excluded.bio,theme=excluded.theme,is_published=excluded.is_published,updated_at=excluded.updated_at')
          .bind(id, email, handle, title, bio, theme, body.is_published === true ? 1 : 0, now),
        env.DB.prepare('DELETE FROM deskline_blocks WHERE page_id=?').bind(id),
        ...blocks.map((b, i) => env.DB.prepare('INSERT INTO deskline_blocks(id,page_id,type,position,data,created_at) VALUES(?,?,?,?,?,?)')
          .bind(crypto.randomUUID(), id, b.type, i, JSON.stringify(b.data), now)),
      ]);
    } catch (e) {
      if (String(e).includes('UNIQUE')) return json({ error: 'Conflicto al guardar, inténtalo de nuevo' }, 409);
      throw e;
    }
    return json({ ok: true, handle });
  }
  return null; // no es una ruta Deskline
}
