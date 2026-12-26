// GET /api/users/search?q=  (Cloudflare Worker + D1)
// email: usuario de la sesión ya verificada. Sin sesión no se busca.
export async function buscarUsuarios(env, request, email) {
  if (!email) return Response.json({ ok: false }, { status: 401 });
  const q = (new URL(request.url).searchParams.get('q') || '')
    .trim().replace(/^@/, '').toLowerCase().slice(0, 30);
  if (q.length < 2) return Response.json({ ok: true, usuarios: [] });
  const like = q.replace(/[\\%_]/g, '\\$&'); // % y _ se buscan como texto
  const { results } = await env.DB.prepare(`
    SELECT ltrim(p.handle,'@') AS username,
           trim(coalesce(p.first,'')||' '||coalesce(p.last,'')) AS nombre,
           p.emoji AS emoji, d.handle AS pagina
    FROM prof p
    LEFT JOIN deskline_pages d ON d.email = p.email AND d.is_published = 1
    LEFT JOIN sus s ON s.email = p.email
    WHERE p.handle IS NOT NULL
      AND coalesce(s.perm,0) = 0 AND coalesce(s.until,0) < ?3
      AND (lower(ltrim(p.handle,'@')) LIKE ?1||'%' ESCAPE '\\'
        OR lower(coalesce(p.first,'')||' '||coalesce(p.last,'')) LIKE '%'||?1||'%' ESCAPE '\\')
    ORDER BY lower(ltrim(p.handle,'@')) = ?2 DESC,
             lower(ltrim(p.handle,'@')) LIKE ?1||'%' ESCAPE '\\' DESC,
             username
    LIMIT 10`).bind(like, q, Date.now()).all();
  return Response.json({ ok: true, usuarios: results });
}
