// Deskline · verificación de passkeys (WebAuthn nivel 2) sin dependencias externas
const te = new TextEncoder(), td = new TextDecoder();
export const b64u = b => { const u = new Uint8Array(b); let s = ''; for (const x of u) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const unb64u = s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const sha256 = async d => new Uint8Array(await crypto.subtle.digest('SHA-256', d));
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0 };
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length } return o };

/* ---------- CBOR mínimo (lo que usa WebAuthn) ---------- */
function cbor(u, i = 0) {
  const ib = u[i++], mt = ib >> 5; let ai = ib & 31, n;
  const big = k => { let v = 0; for (let j = 0; j < k; j++) v = v * 256 + u[i++]; return v };
  if (ai < 24) n = ai; else if (ai === 24) n = big(1); else if (ai === 25) n = big(2); else if (ai === 26) n = big(4); else if (ai === 27) n = big(8); else throw new Error('cbor');
  switch (mt) {
    case 0: return [n, i];
    case 1: return [-1 - n, i];
    case 2: return [u.slice(i, i + n), i + n];
    case 3: return [td.decode(u.slice(i, i + n)), i + n];
    case 4: { const a = []; for (let k = 0; k < n; k++) { const [v, j] = cbor(u, i); a.push(v); i = j } return [a, i] }
    case 5: { const m = new Map(); for (let k = 0; k < n; k++) { const [key, j] = cbor(u, i); const [v, l] = cbor(u, j); m.set(key, v); i = l } return [m, i] }
    case 7: return [ai === 20 ? false : ai === 21 ? true : null, i];
    default: throw new Error('cbor');
  }
}

function clientData(raw, type, challenge, origins) {
  const bytes = unb64u(raw), cd = JSON.parse(td.decode(bytes));
  if (cd.type !== type) throw new Error('type');
  if (cd.challenge !== challenge) throw new Error('challenge');
  if (!origins.includes(cd.origin)) throw new Error('origin');
  if (cd.crossOrigin === true) throw new Error('cross');
  return bytes;
}
async function checkAuth(ad, rpId) {
  if (ad.length < 37) throw new Error('authdata');
  if (!same(ad.slice(0, 32), await sha256(te.encode(rpId)))) throw new Error('rpid');
  const fl = ad[32];
  if (!(fl & 1)) throw new Error('up');   // presencia del usuario
  if (!(fl & 4)) throw new Error('uv');   // verificación del usuario (huella, rostro o PIN)
  return new DataView(ad.buffer, ad.byteOffset, ad.byteLength).getUint32(33);
}

/* ---------- registro (creación del passkey) ---------- */
export async function verifyCreate(cred, challenge, origins, rpId) {
  if (!cred || !cred.response || cred.type !== 'public-key') throw new Error('cred');
  clientData(cred.response.clientDataJSON, 'webauthn.create', challenge, origins);
  const [att] = cbor(unb64u(cred.response.attestationObject)), ad = att.get('authData');
  if (!(ad instanceof Uint8Array)) throw new Error('att');
  const ctr = await checkAuth(ad, rpId);
  if (!(ad[32] & 0x40)) throw new Error('at'); // debe traer la clave pública
  let p = 37 + 16; const len = (ad[p] << 8) | ad[p + 1]; p += 2;
  const id = ad.slice(p, p + len); p += len;
  if (b64u(id) !== cred.id) throw new Error('id');
  const [k] = cbor(ad, p), alg = k.get(3), kty = k.get(1);
  let jwk;
  if (alg === -7 && kty === 2 && k.get(-1) === 1) jwk = { kty: 'EC', crv: 'P-256', x: b64u(k.get(-2)), y: b64u(k.get(-3)), ext: true };
  else if (alg === -257 && kty === 3) jwk = { kty: 'RSA', alg: 'RS256', n: b64u(k.get(-1)), e: b64u(k.get(-2)), ext: true };
  else throw new Error('alg');
  await importPub(jwk, alg); // valida que la clave sea utilizable
  return { id: cred.id, pub: JSON.stringify(jwk), alg, ctr, tr: (cred.response.transports || []).slice(0, 6).join(',') };
}

const importPub = (jwk, alg) => alg === -7
  ? crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
  : crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);

// firma ECDSA en DER → formato r||s que espera WebCrypto
function derToRaw(d) {
  let i = 2; if (d[1] & 0x80) i += d[1] & 0x7f;
  const rd = () => { if (d[i++] !== 2) throw new Error('der'); let n = d[i++], s = d.slice(i, i + n); i += n; while (s.length > 32 && s[0] === 0) s = s.slice(1); const o = new Uint8Array(32); o.set(s, 32 - s.length); return o };
  const r = rd(), s = rd(); return cat(r, s);
}

/* ---------- inicio de sesión con passkey ---------- */
export async function verifyGet(cred, challenge, origins, rpId, row) {
  if (!cred || !cred.response || cred.type !== 'public-key') throw new Error('cred');
  const cdBytes = clientData(cred.response.clientDataJSON, 'webauthn.get', challenge, origins);
  const ad = unb64u(cred.response.authenticatorData), ctr = await checkAuth(ad, rpId);
  const data = cat(ad, await sha256(cdBytes)), sig = unb64u(cred.response.signature), key = await importPub(JSON.parse(row.pub), row.alg);
  const ok = row.alg === -7 ? await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(sig), data) : await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
  if (!ok) throw new Error('sig');
  if ((ctr || row.ctr) && ctr <= row.ctr) throw new Error('clone'); // contador que retrocede = credencial clonada
  return ctr;
}
