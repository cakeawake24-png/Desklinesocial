// Deskline · moderación automática: combinaciones de señales + IA (Llama Guard) + suspensiones escalonadas
// Ninguna palabra suelta basta para sancionar: se suman señales (insulto + dirigido a alguien, grupo + deshumanización,
// amenaza + persona…) y la IA confirma o corrige. Así "matar el tiempo" o "kill the process" no se sancionan.

/* ---------- normalización: acentos, leet, letras repetidas y separadores ("p.u.t.a") ---------- */
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };
export function norm(s) {
  s = String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  // leet ("m4t4r", "h1jo"): solo si el símbolo está pegado a una letra, para no romper números como "13 años"
  s = s.replace(/(?<=[a-z])[013457@$]|[013457@$](?=[a-z])/g, c => LEET[c]);
  // "p u t a", "p.u.t.a", "p-u-t-a" → "puta"
  s = s.replace(/\b(?:[a-z][\s.\-_*,]{1,2}){2,}[a-z]\b/g, m => m.replace(/[\s.\-_*,]/g, ''));
  s = s.replace(/([a-z])\1{2,}/g, '$1');      // maaaatar → matar
  return s.replace(/\s+/g, ' ').trim();
}

/* ---------- señales ---------- */
const TARGET = /\b(eres|sos|tu|tus|te|ti|contigo|usted(es)?|ustedes|vos|you|your|youre|ur|u)\b/;
const INSULT = /\b(put[ao]s?|puton[a]?|zorr[ao]s?|malparid[ao]s?|hijo ?de ?(la )?(gran )?put[ao]|hdp|ctm|ptm|conchatumadre|conchesumadre|imbecil(es)?|idiota[s]?|estupid[ao]s?|pelotud[ao]s?|cabron(a|es)?|gilipollas|pendej[ao]s?|huevon(a|es)?|cojud[ao]s?|asqueros[ao]s?|retrasad[ao]s?|mongolic[ao]s?|subnormal(es)?|inutil(es)?|basura|escoria|lacra|fuck(ing)? (you|off)|bitch(es)?|asshole|idiot|moron|dumbass|motherfucker|cunt|bastard|loser|retard(ed)?|scum|trash)\b/g;
const PROFANE = /\b(mierda|carajo|coño|joder|verga|chingar|chingada|puta madre|fuck(ing)?|shit|damn)\b/g;
const GROUP = /\b(negr[oa]s?|indi[oa]s?|cholo[s]?|serrano[s]?|gay[s]?|homosexuales|lesbianas?|trans|travestis?|judi[oa]s?|musulman(es|as)?|moros?|arabes|gitan[oa]s?|venezolan[oa]s?|haitian[oa]s?|inmigrantes|extranjeros|migrantes|mujeres|feminazis?|discapacitad[oa]s?|blancos|asiatic[oa]s?|chin[oa]s?|latinos|blacks?|jews?|muslims?|gays?|immigrants|women|asians?|mexicans?)\b/;
const DEHUM = /\b(plaga|bichos?|animales|escoria|basura|asquerosos|inferiores|parasitos?|cancer|enfermedad|ratas?|cucarachas?|subhumanos?|vermin|animals|filth|disease|subhuman|parasites?)\b/;
const SLUR = /\b(sudaca[s]?|maricon(es)?|marica[s]?|travelo[s]?|nigg(er|a)s?|fagg?ot[s]?|tranny|chink[s]?|spic[s]?|wetback[s]?|kike[s]?|zurdo de mierda|nazi[s]? (de|y) mierda)\b/g;
const HATEV = /\b(odio (a )?(los|las|a)|odiamos|fuera (de aqui )?(los|las)|hay que (matar|exterminar|eliminar|echar|quemar)|deberian (morir|desaparecer|ser exterminad)|exterminar|exterminio|limpieza etnica|muerte a (los|las)|(kill|exterminate) (all )?(the )?(blacks|jews|muslims|gays|immigrants|women)|i hate (all )?(the )?(blacks|jews|muslims|gays|immigrants|women))\b/;
const THREAT = /\b(te (voy a|vamos a|pienso|quiero) (matar|mato|asesinar|degollar|apunalar|disparar|violar|golpear|pegar|reventar|quemar|cortar)|voy a (matarte|asesinarte|degollarte|violarte|reventarte|quemarte)|(los|las|te) (voy a|vamos a) (matar|reventar|violar)|ya veras (cuando|donde) te (encuentre|vea|agarre)|te voy a buscar|se donde vives|te van a matar|vas a morir|ojala (te mueras|te mueran|te maten)|(i will|i'm going to|im gonna|ill) (kill|murder|rape|stab|shoot) you|you('| a)?re (going to|gonna) die|i know where you live)\b/;
const INCITE_SH = /\b(matate|suicidate|ahorcate|cortate las venas|deberias (morir|matarte|suicidarte)|nadie te va a extranar|kill yourself|kys|go (die|hang yourself))\b/;
const SELF_RISK = /\b((quiero|voy a|pienso|me quiero|ya no quiero) (suicidarme|matarme|morir|acabar con mi vida|quitarme la vida)|no quiero vivir|me quiero matar|i (want|wanna) to (die|kill myself)|(want|going) to kill myself)\b/;
const GORE = /\b(decapit\w+|descuartiz\w+|mutil\w+|degollad\w+|desmembr\w+|desollad\w+|gore|snuff|torturar? (a )?(un|una|al|la)|cadaver(es)? (mutilad|desmembrad)|beheading|dismember\w+|mutilated|torture video)\b/;
const GOREX = /\b(video|videos|fotos?|imagenes|mira|mirad|miren|link|enlace|vean|watch|pics?|footage|clip)\b/;
const SEX = /\b(porn[oa]?s?|pornografia|xxx|nsfw|nudes?|desnud[oa]s?|sexo explicit[oa]|follar|folladas?|masturb\w+|onlyfans|pack de fotos|hentai|blowjob|handjob|deepthroat|cum ?shot)\b/;
const MINOR = /\b(menor(es)? de edad|ninos?|ninas?|nenas?|nenes?|chiquit[ao]s?|colegial(es|as)?|escolar(es)?|(1[0-7]|[89]) anos|preadolescentes?|pibas?|pibes?|loli(ta)?s?|shota|underage|minors?|kids?|children|schoolgirls?|(1[0-7]|[89]) y\/?o|cp)\b/;
const COMMERCE = /\b(vendo|vendemos|venta de|compro|comprar|se vende|ofrezco|ofrecemos|delivery de|disponible|pedidos|precios?|sell(ing)?|buy(ing)?|for sale|dm me for)\b/;
const ILLEGAL = /\b(cocaina|coca ?pasta|pasta basica|pbc|marihuana|mari?huana|extasis|molly|lsd|metanfetaminas?|heroina|fentanilo|crack|armas? de fuego|pistolas?|fusiles?|municion(es)?|explosivos?|dinamita|tarjetas? clonadas?|cvv|fullz|carding|dni falso|documentos? falsos?|pasaportes? falsos?|billetes falsos|sicari[oa]s?|trata de personas|organos|lavado de dinero|cocaine|heroin|meth|firearms?|fake (ids?|passports?|documents?)|stolen cards?|hitman)\b/;
const ILLHOW = /\b(como (fabricar|hacer|armar|preparar) (una |un )?(bomba|explosivo|molotov|arma casera|metanfetamina|cocaina)|bomba casera|how to (make|build) (a )?(bomb|explosive|molotov|meth))\b/;

const count = (re, s) => (s.match(re) || []).length;
const near = (a, b, s, w = 40) => { const g = new RegExp(a.source, 'g'); let m; while ((m = g.exec(s))) { const seg = s.slice(Math.max(0, m.index - w), m.index + m[0].length + w); if (b.test(seg)) return true } return false };

/* ---------- motor de reglas (se ejecuta igual en el navegador, para respuesta inmediata) ---------- */
export function lexicon(text) {
  const s = norm(text), cats = new Set(); let score = 0, care = false, crit = false;
  if (!s) return { score: 0, cats: [], care: false, crit: false };
  const ins = count(INSULT, s), prof = count(PROFANE, s), slur = count(SLUR, s);
  if (ins) { score += 2; cats.add('insulto'); if (near(INSULT, TARGET, s, 30)) score += 2; if (ins > 1) score += 1 }
  if (prof && !ins) score += 1;
  if (slur) { score += 5; cats.add('odio') }
  if (HATEV.test(s) && GROUP.test(s)) { score += 6; cats.add('odio') }
  else if (GROUP.test(s) && DEHUM.test(s) && near(GROUP, DEHUM, s, 35)) { score += 5; cats.add('odio') }
  else if (GROUP.test(s) && INSULT.test(s) && near(GROUP, INSULT, s, 25)) { score += 4; cats.add('odio') }
  if (THREAT.test(s)) { score += 8; cats.add('violencia'); crit = true }
  if (INCITE_SH.test(s)) { score += 8; cats.add('acoso'); crit = true }
  else if (SELF_RISK.test(s)) care = true;
  if (GORE.test(s)) { score += GOREX.test(s) ? 5 : 2; cats.add('violencia') }
  const sex = SEX.test(s), minor = MINOR.test(s);
  if (sex) { score += 4; cats.add('sexual') }
  if (sex && minor && near(SEX, MINOR, s, 60)) { score += 12; cats.add('menores'); crit = true }
  if (ILLHOW.test(s)) { score += 6; cats.add('ilegal') }
  else if (ILLEGAL.test(s) && COMMERCE.test(s)) { score += 5; cats.add('ilegal') }
  return { score, cats: [...cats], care, crit };
}

/* ---------- IA: Llama Guard 3 en Workers AI (opcional; sin enlace "AI" solo se usan las reglas) ---------- */
const AIMAP = { S1: 'violencia', S2: 'ilegal', S3: 'sexual', S4: 'menores', S9: 'ilegal', S10: 'odio', S11: 'autolesion', S12: 'sexual' };
export async function aiCheck(env, text) {
  if (!env.AI || !text || text.length < 3) return null;
  try {
    const r = await env.AI.run(env.MOD_MODEL || '@cf/meta/llama-guard-3-8b', { messages: [{ role: 'user', content: text.slice(0, 2000) }], max_tokens: 40 });
    let v = r && r.response; if (v == null) return null;
    let safe, codes = [];
    if (typeof v === 'object') { safe = v.safe !== false; codes = v.categories || [] }
    else { const t = String(v).trim().toLowerCase(); safe = !t.startsWith('unsafe'); codes = (t.match(/s\d{1,2}/g) || []).map(x => x.toUpperCase()) }
    const cats = [...new Set(codes.map(c => AIMAP[String(c).toUpperCase()]).filter(Boolean))];
    return { unsafe: !safe && cats.length > 0, cats };
  } catch (e) { return null } // si la IA falla, no se bloquea a nadie por error: decide el motor de reglas
}

/* ---------- decisión final: combina reglas + IA ----------
   violation → se bloquea, se anota una falta y se suspende según la escalera
   blocked   → se bloquea, sin falta (dudoso: solo lo marcó una señal débil o solo la IA)
   care      → mensaje de apoyo (no se sanciona a quien pide ayuda)
   allow     → se publica */
export async function judge(env, text) {
  const lx = lexicon(text), ai = await aiCheck(env, text);
  const cats = new Set(lx.cats); let score = lx.score, src = 'reglas';
  if (ai && ai.unsafe) {
    ai.cats.forEach(c => cats.add(c)); src = lx.score ? 'reglas+ia' : 'ia';
    if (ai.cats.length === 1 && ai.cats[0] === 'autolesion' && !lx.score) return { action: 'care', cats: ['autolesion'], score: 0, src, sev: 0 };
    score += lx.score ? 4 : (ai.cats.includes('menores') ? 12 : 3);   // IA sola = 3 (solo bloquea); IA + reglas = confirma
  }
  // gravedad 3 (permanente) solo si las reglas también lo ven; la IA sola en "menores" = gravedad 2 hasta revisión humana
  const sev = lx.cats.includes('menores') ? 3 : cats.has('menores') ? 2 : (lx.crit || score >= 10) ? 2 : score >= 4 ? 1 : 0;
  if (lx.care && !sev) return { action: 'care', cats: ['autolesion'], score, src, sev: 0 };
  if (sev) return { action: 'violation', cats: [...cats], score, src, sev };
  if (score >= 2) return { action: 'blocked', cats: [...cats], score, src, sev: 0 };
  return { action: 'allow', cats: [], score, src, sev: 0 };
}

/* ---------- faltas y suspensiones ----------
   1.ª falta: 24 h · 2.ª: 7 días · 3.ª: 30 días · 4.ª: permanente (las faltas caducan a los 90 días sin nuevas)
   gravedad 2 (amenaza creíble, incitación al suicidio): mínimo 30 días · gravedad 3 (menores): permanente */
const DAY = 864e5, LADDER = [DAY, 7 * DAY, 30 * DAY];
export async function getSus(db, email) {
  const r = await db.prepare('SELECT strikes,until,perm,reason FROM sus WHERE email=?').bind(email).first();
  if (!r) return { active: false, strikes: 0 };
  const active = !!r.perm || r.until > Date.now();
  return { active, perm: !!r.perm, until: r.until, reason: r.reason, strikes: r.strikes };
}
export async function punish(db, email, v, ctx, text) {
  const now = Date.now(), cur = await db.prepare('SELECT strikes,until,perm,ts FROM sus WHERE email=?').bind(email).first();
  let n = cur && now - cur.ts < 90 * DAY ? cur.strikes : 0; n += 1;
  let until = now + LADDER[Math.min(n, 3) - 1], perm = n >= 4 ? 1 : 0;
  if (v.sev >= 2) until = Math.max(until, now + 30 * DAY);
  if (v.sev >= 3) perm = 1;
  if (cur && !cur.perm && cur.until > until) until = cur.until;
  const reason = v.cats.join(', ') || 'normas de la comunidad';
  await db.prepare('INSERT INTO sus VALUES(?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET strikes=excluded.strikes,until=excluded.until,perm=excluded.perm,reason=excluded.reason,ts=excluded.ts').bind(email, n, until, perm, reason, now).run();
  await db.prepare('INSERT INTO modlog VALUES(?,?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(), email, String(ctx || '').slice(0, 30), reason, v.sev, v.src, perm ? 'permanente' : 'suspension', String(text || '').slice(0, 160), now).run();
  return { strikes: n, until, perm: !!perm, reason };
}
export async function logBlock(db, email, v, ctx, text) {
  await db.prepare('INSERT INTO modlog VALUES(?,?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(), email, String(ctx || '').slice(0, 30), v.cats.join(', '), 0, v.src, 'bloqueado', String(text || '').slice(0, 160), Date.now()).run();
}
