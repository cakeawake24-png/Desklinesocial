// Ruta POST /api/translate. Secreto: npx wrangler secret put GEMINI_API_KEY
const ORIGINS = ['https://desklinesocial.loan', 'https://www.desklinesocial.loan'];
const LANGS = ['English', 'Portuguese', 'French'];

export async function translate(request, env) {
  const origin = request.headers.get('Origin');
  if (!ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });
  const headers = { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Headers': 'Content-Type', Vary: 'Origin' };
  if (request.method === 'OPTIONS') return new Response(null, { headers });
  const reply = (data, status = 200) => Response.json(data, { status, headers });
  try {
    const { lang, texts } = await request.json();
    if (!LANGS.includes(lang) || !Array.isArray(texts) || texts.length > 100 || texts.join('').length > 3000) return reply({ error: 'Solicitud no válida' }, 400);
    const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_API_KEY },
      body: JSON.stringify({
        contents: [{ parts: [{ text: `Traduce cada texto de este arreglo JSON a ${lang}. No traduzcas nombres propios. Devuelve solo el arreglo JSON.\n${JSON.stringify(texts)}` }] }],
        generationConfig: { responseMimeType: 'application/json' }
      })
    });
    if (!r.ok) return reply({ error: 'Gemini no respondió' }, 502);
    const out = JSON.parse((await r.json()).candidates[0].content.parts[0].text);
    return reply({ texts: out });
  } catch (e) {
    return reply({ error: 'No se pudo traducir' }, 500);
  }
}

// Si ya tienes un Worker, importa translate y añade dentro de fetch():
//   if (new URL(request.url).pathname === '/api/translate') return translate(request, env);
