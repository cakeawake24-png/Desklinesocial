// POST /api/reels/:id/view  (Cloudflare Worker + D1)
// email: el usuario de tu sesión ya verificada, o null. Nunca lo tomes del body.
export async function registrarVista(env, request, reelId, email) {
  const quien = email || 'ip:' + (request.headers.get('CF-Connecting-IP') || '?');
  const [, , total] = await env.DB.batch([
    env.DB.prepare(`INSERT INTO reel_views(reel_id,viewer,ts) VALUES(?1,?2,?3)
      ON CONFLICT(reel_id,viewer) DO UPDATE SET ts=excluded.ts
      WHERE excluded.ts - reel_views.ts >= 1800000`).bind(reelId, quien, Date.now()),
    env.DB.prepare(`INSERT INTO reel_stats(reel_id,vistas) SELECT ?1,1 WHERE changes()>0
      ON CONFLICT(reel_id) DO UPDATE SET vistas=vistas+1`).bind(reelId),
    env.DB.prepare(`SELECT vistas FROM reel_stats WHERE reel_id=?1`).bind(reelId),
  ]);
  return Response.json({ ok: true, vistas: total.results[0]?.vistas ?? 0 });
}
