CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT, ver INTEGER);
CREATE TABLE IF NOT EXISTS auth(email TEXT PRIMARY KEY, hash TEXT);
CREATE TABLE IF NOT EXISTS tok(t TEXT PRIMARY KEY, email TEXT, exp INTEGER);
CREATE TABLE IF NOT EXISTS att(k TEXT PRIMARY KEY, n INTEGER, ts INTEGER);
CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY, email TEXT, plan TEXT, amount INTEGER, method TEXT, op TEXT, holder TEXT, receipt TEXT, status TEXT, reason TEXT, ts INTEGER, decided INTEGER);

-- v3: registro seguro, passkeys, 2FA, perfil real y moderación
CREATE TABLE IF NOT EXISTS reg(email TEXT PRIMARY KEY, hash TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS otp(email TEXT, purpose TEXT, code TEXT, exp INTEGER, tries INTEGER, ts INTEGER, PRIMARY KEY(email,purpose));
CREATE TABLE IF NOT EXISTS pre(t TEXT PRIMARY KEY, email TEXT, kind TEXT, exp INTEGER);
CREATE TABLE IF NOT EXISTS chal(id TEXT PRIMARY KEY, c TEXT, email TEXT, kind TEXT, exp INTEGER);
CREATE TABLE IF NOT EXISTS pk(id TEXT PRIMARY KEY, email TEXT, pub TEXT, alg INTEGER, ctr INTEGER, tr TEXT, name TEXT, ts INTEGER);
CREATE INDEX IF NOT EXISTS pk_email ON pk(email);
CREATE TABLE IF NOT EXISTS prof(email TEXT PRIMARY KEY, first TEXT, last TEXT, handle TEXT UNIQUE, emoji TEXT, kind TEXT, phone TEXT, ts INTEGER, dk TEXT, totp TEXT, totp_on INTEGER DEFAULT 0, remind INTEGER DEFAULT 0, tctr INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS modlog(id TEXT PRIMARY KEY, email TEXT, ctx TEXT, cats TEXT, sev INTEGER, src TEXT, action TEXT, excerpt TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS sus(email TEXT PRIMARY KEY, strikes INTEGER, until INTEGER, perm INTEGER, reason TEXT, ts INTEGER);

-- v4: historial de accesos y avisos de inicio de sesión inesperado
CREATE TABLE IF NOT EXISTS logins(id TEXT PRIMARY KEY, email TEXT, ts INTEGER, label TEXT, dev TEXT, fp TEXT, country TEXT, city TEXT, tz TEXT, flag INTEGER DEFAULT 0, ok INTEGER);
CREATE INDEX IF NOT EXISTS logins_email ON logins(email, ts);

-- v5: páginas Deskline (/d/usuario)
CREATE TABLE IF NOT EXISTS deskline_pages(id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, handle TEXT NOT NULL UNIQUE, title TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '', theme TEXT NOT NULL, is_published INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS deskline_blocks(id TEXT PRIMARY KEY, page_id TEXT NOT NULL REFERENCES deskline_pages(id) ON DELETE CASCADE, type TEXT NOT NULL CHECK (type IN ('link','post_embed','text','gallery')), position INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_deskline_blocks_page_pos ON deskline_blocks(page_id, position);

-- v6: vistas de reels sin duplicados
CREATE TABLE IF NOT EXISTS reel_views(reel_id TEXT NOT NULL, viewer TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(reel_id, viewer));
CREATE TABLE IF NOT EXISTS reel_stats(reel_id TEXT PRIMARY KEY, vistas INTEGER NOT NULL DEFAULT 0);
