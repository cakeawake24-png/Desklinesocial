// Uso en tu Worker:
//   import { handleGiphy } from './giphy.js';
//   dentro de fetch(request, env):
//   const giphy = await handleGiphy(request, env); if (giphy) return giphy;
// Secreto: npx wrangler secret put GIPHY_API_KEY
export async function handleGiphy(request, env) {
  const url = new URL(request.url);
  if (url.pathname !== '/api/giphy' || request.method !== 'GET') return null;

  const json = (body, status = 200, extra = {}) => new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*', // Cambia '*' por tu dominio en producción
      ...extra,
    },
  });

  const q = url.searchParams.get('q')?.trim().slice(0, 50) || '';
  const type = url.searchParams.get('type') === 'stickers' ? 'stickers' : 'gifs';
  const limit = Math.max(1, Math.min(Math.trunc(Number(url.searchParams.get('limit'))) || 12, 24));

  const params = new URLSearchParams({ api_key: env.GIPHY_API_KEY, limit, rating: 'pg-13' });
  if (q) { params.set('q', q); params.set('lang', 'es'); }

  try {
    const res = await fetch(`https://api.giphy.com/v1/${type}/${q ? 'search' : 'trending'}?${params}`);
    if (!res.ok) return json({ error: 'Error consultando Giphy' }, 502);
    const { data } = await res.json();
    const gifs = data.map(g => ({
      id: g.id,
      title: g.title,
      preview: g.images.fixed_width_small.url,
      url: g.images.fixed_width.url,
    }));
    return json({ gifs }, 200, { 'Cache-Control': 'public, max-age=300' });
  } catch {
    return json({ error: 'Error interno' }, 500);
  }
}
