// Publicación y transmisión de Deskline: Node + Express + MediaMTX.
// npm i express multer cors   ·   node deskline-media.js
const express = require('express'), multer = require('multer'), cors = require('cors');
const crypto = require('crypto'), fs = require('fs');
const { APP_ORIGIN = 'http://localhost:8080', PUBLIC_URL = 'http://localhost:3000',
  WHIP_BASE = 'http://localhost:8889', HLS_BASE = 'http://localhost:8888', PORT = 3000 } = process.env;

// CONECTA AQUÍ tu sesión real: devuelve el id del usuario o null. Mientras sea null, nadie publica.
const getUser = async (req) => null;

const TYPES = { 'video/webm': 'webm', 'video/mp4': 'mp4', 'image/jpeg': 'jpg', 'image/png': 'png' };
fs.mkdirSync('uploads', { recursive: true });
const upload = multer({
  storage: multer.diskStorage({ destination: 'uploads', filename: (req, f, cb) => cb(null, `${crypto.randomUUID()}.${TYPES[f.mimetype.split(';')[0]]}`) }),
  limits: { fileSize: 200 * 1024 * 1024, files: 1 },
  fileFilter: (req, f, cb) => cb(null, Boolean(TYPES[f.mimetype.split(';')[0]])),
});
const content = [], streams = new Map(); // en memoria: usa tu base de datos en producción
const app = express();
app.use(cors({ origin: APP_ORIGIN, credentials: true }), express.json());
app.use('/media', express.static('uploads', { setHeaders: r => r.set('X-Content-Type-Options', 'nosniff') }));
const auth = async (req, res, next) => {
  // Solo se aceptan cambios desde tu propia app (protege la sesión por cookie).
  if (req.headers.origin !== APP_ORIGIN) return res.status(403).json({ error: 'Origen no permitido' });
  req.user = await getUser(req);
  req.user ? next() : res.status(401).json({ error: 'Inicia sesión' });
};

app.post('/api/content/publish', auth, upload.single('media'), (req, res) => {
  const { mode, title = '', saveToReels } = req.body;
  if (!['historia', 'live', 'reels', 'publicacion'].includes(mode)) return res.status(400).json({ error: 'Modo no válido' });
  if (!req.file && !String(title).trim()) return res.status(400).json({ error: 'Falta título o archivo' });
  const item = { id: crypto.randomUUID(), userId: req.user, mode, title: String(title).slice(0, 120),
    description: String(req.body.desc || '').slice(0, 500), tags: String(req.body.tags || '').slice(0, 300),
    link: /^https:\/\/\S+$/i.test(req.body.link || '') ? req.body.link : null,
    mediaUrl: req.file ? `${PUBLIC_URL}/media/${req.file.filename}` : null, createdAt: Date.now(),
    expiresAt: mode === 'historia' ? Date.now() + 864e5 : null };
  content.push(item);
  if (saveToReels === 'true' && item.mediaUrl && !['reels', 'publicacion'].includes(mode))
    content.push({ ...item, id: crypto.randomUUID(), mode: 'reels', sourceId: item.id, expiresAt: null });
  res.status(201).json({ ok: true, item });
});

app.post('/api/streams/create', auth, (req, res) => {
  for (const [id, s] of streams) if (s.userId === req.user) streams.delete(id); // un directo por usuario
  const streamId = crypto.randomUUID(), token = crypto.randomBytes(24).toString('hex');
  streams.set(streamId, { userId: req.user, token, title: String(req.body.title || '').slice(0, 120), live: false });
  res.json({ streamId, token, whipUrl: `${WHIP_BASE}/live/${streamId}/whip` });
});
app.post('/api/streams/:id/end', auth, (req, res) => {
  if (streams.get(req.params.id)?.userId !== req.user) return res.sendStatus(404);
  streams.delete(req.params.id);
  res.json({ ok: true });
});
app.get('/api/streams/live', (req, res) => res.json([...streams].filter(([, s]) => s.live)
  .map(([id, s]) => ({ title: s.title, playbackUrl: `${HLS_BASE}/live/${id}/index.m3u8` }))));

// MediaMTX pregunta aquí antes de permitir publicar o ver. No expongas esta ruta a internet.
app.post('/api/streams/auth', (req, res) => {
  const { action, path = '', token, password } = req.body;
  const s = streams.get(path.replace(/^live\//, ''));
  if (!s) return res.sendStatus(401);
  if (action === 'read') return res.sendStatus(200);
  if (action !== 'publish' || (token || password) !== s.token) return res.sendStatus(401);
  s.live = true;
  res.sendStatus(200);
});
app.use((err, req, res, next) => res.status(400).json({ error: 'No se pudo procesar la petición' }));
app.listen(PORT, () => console.log(`Deskline media en ${PORT}`));
