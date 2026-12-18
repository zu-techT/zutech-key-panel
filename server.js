'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
// Optional shared secret for the public verify endpoint (header X-API-Key).
// Empty = open verify (simple linking). Set it on the server and in your app for a speed bump against key guessing.
const API_SECRET = process.env.API_SECRET || '';
// Optional MongoDB Atlas persistence. Without it, keys live in DATA_FILE (JSON on disk),
// which is ephemeral on most free hosts. With MONGODB_URI set, keys persist in MongoDB.
const MONGODB_URI = process.env.MONGODB_URI || '';
const MONGODB_DB = process.env.MONGODB_DB || 'zutech_panel';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'keys.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
// ---- V2 (native .so loader) settings ----
const VERSION = '2.1.0';
const DATA_DIR = path.dirname(DATA_FILE);
const APP_UPDATE_MAX_BYTES = 120 * 1024 * 1024;
const APP_UPDATE_CHUNK_SIZE = 2 * 1024 * 1024;
const APP_UPDATE_FILE = path.join(DATA_DIR, 'app_update.apk');
const APP_UPDATE_META_FILE = path.join(DATA_DIR, 'app_update.json');
const SIGNING_KEY_FILE = process.env.LICENSE_PRIVATE_KEY_FILE || path.join(DATA_DIR, 'license_private.pem');
const PAYLOAD_FILE = path.join(DATA_DIR, 'payload.enc');
const PAYLOAD_META_FILE = path.join(DATA_DIR, 'payload.json');
const PAYLOAD_KEY_FILE = path.join(DATA_DIR, 'payload.key');
const TOKEN_TTL_MS = 10 * 60 * 1000; // signed session token lives 10 minutes
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const PAYLOAD_MAX_BYTES = 64 * 1024 * 1024;
let SIGNING = null; // { privateKey, publicKey, publicRaw, fingerprint }
let PAYLOAD_MASTER_KEY = null;
const v2Sessions = new Map(); // jti -> { secret, key, hwid, device_pub, exp }
const v2Challenges = new Map(); // nonce -> expiresAt ms

// ---------- storage ----------
function ensureDataDir() { fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true }); }
function seedDb() {
  return {
    keys: [{
      key: 'ZUTECH_VIP_TRIAL_KEY',
      active: true,
      pinned: true,
      expires_at: '2028-12-31T23:59:00.000Z',
      max_devices: 55,
      devices: [],
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    }]
  };
}
function loadDb() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8').trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.keys)) return parsed;
      }
      return { keys: [] };
    }
  } catch (e) { console.error('Failed to load data file, reseeding empty:', e.message); }
  const db = seedDb();
  saveDb(db, true);
  return db;
}
function saveDb(db, force) {
  try {
    ensureDataDir();
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, DATA_FILE);
  } catch (e) { console.error('Failed to save data:', e.message); if (force) throw e; }
}
let db = { keys: [] };
let mongoCol = null;
let mongoPayloadCol = null;
let mongoAppMetaCol = null;
let mongoAppChunkCol = null;
let appUpdateMetaCache = null;
let payloadMetaCache = {};
let mongoSaveChain = Promise.resolve();
function save() {
  if (mongoCol) {
    const snapshot = JSON.stringify(db.keys);
    mongoSaveChain = mongoSaveChain
      .then(() => mongoCol.updateOne(
        { _id: 'state' },
        { $set: { keys: JSON.parse(snapshot), updated_at: new Date().toISOString() } },
        { upsert: true }
      ))
      .catch(e => console.error('Mongo save failed:', e.message));
    return;
  }
  saveDb(db, false);
}
async function initDb() {
  if (!MONGODB_URI) { db = loadDb(); payloadMetaCache = scanFilePayloads(); appUpdateMetaCache = readAppUpdateMetaFile(); return; }
  try {
    const { MongoClient } = await import('mongodb');
    const client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
    await client.connect();
    mongoCol = client.db(MONGODB_DB).collection('keys');
    mongoPayloadCol = client.db(MONGODB_DB).collection('payload');
    mongoAppMetaCol = client.db(MONGODB_DB).collection('app_update');
    mongoAppChunkCol = client.db(MONGODB_DB).collection('app_update_chunks');
    try { await refreshPayloadMeta(); }
    catch (e) { console.error('Payload meta load failed:', e.message); payloadMetaCache = {}; }
    try { await getAppUpdateMeta(); }
    catch (e) { console.error('App update meta load failed:', e.message); appUpdateMetaCache = null; }
    const doc = await mongoCol.findOne({ _id: 'state' });
    if (doc && Array.isArray(doc.keys)) {
      db = { keys: doc.keys };
      console.log(`Loaded ${db.keys.length} key(s) from MongoDB (${MONGODB_DB}.keys)`);
    } else {
      db = seedDb();
      await mongoCol.updateOne(
        { _id: 'state' },
        { $set: { keys: db.keys, updated_at: new Date().toISOString() } },
        { upsert: true }
      );
      console.log('Seeded MongoDB with the default trial key');
    }
  } catch (e) {
    // Stay up on local file storage, but make the failure loud in the logs.
    console.error('MongoDB init failed, falling back to DATA_FILE storage:', e.message);
    mongoCol = null;
    mongoPayloadCol = null;
    mongoAppMetaCol = null;
    mongoAppChunkCol = null;
    db = loadDb();
    payloadMetaCache = scanFilePayloads();
    appUpdateMetaCache = readAppUpdateMetaFile();
  }
}

function ensureDataDir2() { fs.mkdirSync(DATA_DIR, { recursive: true }); }
function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function fromB64url(s) { try { return Buffer.from(String(s || ''), 'base64url'); } catch { return Buffer.alloc(0); } }
function sha256hex(input) { return crypto.createHash('sha256').update(input).digest('hex'); }
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
function spkiPrefix(alg) { return alg === 'x25519' ? X25519_SPKI_PREFIX : ED25519_SPKI_PREFIX; }
function rawPubFromKeyObj(keyObj) {
  const der = keyObj.export({ type: 'spki', format: 'der' });
  return Buffer.from(der).subarray(der.length - 32);
}
function pubKeyObjFromRaw(raw, alg) {
  return crypto.createPublicKey({ key: Buffer.concat([spkiPrefix(alg), Buffer.from(raw)]), format: 'der', type: 'spki' });
}
function tryParseEd25519(candidatePem) {
  try {
    const k = crypto.createPrivateKey(candidatePem);
    if (k.asymmetricKeyType !== 'ed25519') return null;
    return k;
  } catch { return null; }
}
function parseLicensePrivateKey(raw) {
  let v = String(raw || '').replace(/\\n/g, '\n').trim();
  v = v.replace(/^["']+|["']+$/g, '').trim();
  // 1) Clean PEM block anywhere in the value (tolerates labels/quotes around it)
  const block = v.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/);
  if (block) { const k = tryParseEd25519(block[0]); if (k) return k; }
  // 2) Extract the longest base64-looking token and rebuild a PEM around it.
  //    Handles: bare base64 PKCS8 pastes, one-line PEMs whose \n got mangled
  //    during copy-paste on phones, and values with stray surrounding text.
  const vClean = v.replace(/BEGIN PRIVATE KEY/gi, ' ').replace(/END PRIVATE KEY/gi, ' ').replace(/-+/g, ' ');
  const rawCands = (vClean.match(/[A-Za-z0-9+/=_]{40,}/g) || []).sort((a, b) => b.length - a.length);
  const cands = [];
  for (const c of rawCands) {
    // mangled separators can glue a stray char (e.g. 'n' from \n) to the blob — try trims too
    for (const v2 of [c, c.slice(1), c.slice(0, -1), c.slice(1, -1)]) if (v2.length >= 40 && !cands.includes(v2)) cands.push(v2);
  }
  for (const cand of cands) {
    const cleaned = cand.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    const wrapped = cleaned.match(/.{1,64}/g).join('\n');
    const pem = '-----BEGIN PRIVATE KEY-----\n' + wrapped + '\n-----END PRIVATE KEY-----\n';
    const k = tryParseEd25519(pem);
    if (k) return k;
    try {
      const k2 = crypto.createPrivateKey({ key: Buffer.from(cleaned, 'base64'), format: 'der', type: 'pkcs8' });
      if (k2.asymmetricKeyType === 'ed25519') return k2;
    } catch {}
  }
  throw new Error('LICENSE_PRIVATE_KEY invalid: could not parse an Ed25519 private key. Paste either the full PEM block (BEGIN...END, 3 lines) or the one-line version from the secrets file, with nothing before/after it.');
}
function initSigningKey() {
  if (SIGNING) return SIGNING;
  let privateKey = null;
  const envKey = process.env.LICENSE_PRIVATE_KEY || '';
  if (envKey) {
    privateKey = parseLicensePrivateKey(envKey);
  } else {
    ensureDataDir2();
    if (fs.existsSync(SIGNING_KEY_FILE)) {
      privateKey = crypto.createPrivateKey(fs.readFileSync(SIGNING_KEY_FILE));
    } else {
      const kp = crypto.generateKeyPairSync('ed25519');
      privateKey = kp.privateKey;
      fs.writeFileSync(SIGNING_KEY_FILE, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
      console.warn('WARNING: generated Ed25519 signing key at ' + SIGNING_KEY_FILE + ' — BACK IT UP. If lost, all issued tokens break and clients must get the new public key.');
    }
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const publicRaw = rawPubFromKeyObj(publicKey);
  SIGNING = { privateKey, publicKey, publicRaw, fingerprint: sha256hex(publicRaw) };
  console.log('V2 signing public key fingerprint (sha256): ' + SIGNING.fingerprint);
  return SIGNING;
}
function payloadMasterKey() {
  if (PAYLOAD_MASTER_KEY) return PAYLOAD_MASTER_KEY;
  const envKey = process.env.PAYLOAD_MASTER_KEY || '';
  if (envKey) {
    let key = null;
    if (/^[0-9a-fA-F]{64}$/.test(envKey.trim())) key = Buffer.from(envKey.trim(), 'hex');
    else { try { const b = Buffer.from(envKey.trim(), 'base64'); if (b.length === 32) key = b; } catch {} }
    if (!key) throw new Error('PAYLOAD_MASTER_KEY must be 32 bytes (64 hex chars or base64)');
    PAYLOAD_MASTER_KEY = key;
    return key;
  }
  ensureDataDir2();
  if (fs.existsSync(PAYLOAD_KEY_FILE)) {
    PAYLOAD_MASTER_KEY = Buffer.from(fs.readFileSync(PAYLOAD_KEY_FILE, 'utf8').trim(), 'hex');
  } else {
    PAYLOAD_MASTER_KEY = crypto.randomBytes(32);
    fs.writeFileSync(PAYLOAD_KEY_FILE, PAYLOAD_MASTER_KEY.toString('hex') + '\n', { mode: 0o600 });
    console.warn('WARNING: generated payload master key at ' + PAYLOAD_KEY_FILE + ' — BACK IT UP or encrypted payload is lost forever.');
  }
  return PAYLOAD_MASTER_KEY;
}
function hkdf32(shared, saltRaw, info) {
  return Buffer.from(crypto.hkdfSync('sha256', shared, saltRaw, info, 32));
}
function aesGcmEncrypt(key, plaintext, aad) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  if (aad) cipher.setAAD(Buffer.from(String(aad)));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { nonce, ct, tag: cipher.getAuthTag() };
}
function aesGcmDecrypt(key, nonce, ct, tag, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(nonce));
  if (aad) decipher.setAAD(Buffer.from(String(aad)));
  decipher.setAuthTag(Buffer.from(tag));
  return Buffer.concat([decipher.update(Buffer.from(ct)), decipher.final()]);
}
function wrapSecretToDevice(devicePubRaw, secret, info, aad) {
  const eph = crypto.generateKeyPairSync('x25519');
  const ephPubRaw = rawPubFromKeyObj(eph.publicKey);
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pubKeyObjFromRaw(devicePubRaw, 'x25519') });
  const key = hkdf32(shared, ephPubRaw, info);
  const enc = aesGcmEncrypt(key, secret, aad);
  return { ephemeral_pub: b64url(ephPubRaw), nonce: b64url(enc.nonce), ciphertext: b64url(enc.ct), tag: b64url(enc.tag) };
}
function signV2Token(payloadObj) {
  const header = b64url(JSON.stringify({ alg: 'Ed25519', typ: 'ZUTECH2' }));
  const payload = b64url(JSON.stringify(payloadObj));
  const input = header + '.' + payload;
  const sig = crypto.sign(null, Buffer.from(input), initSigningKey().privateKey);
  return input + '.' + b64url(sig);
}
function verifyV2Token(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const input = parts[0] + '.' + parts[1];
  let ok = false;
  try { ok = crypto.verify(null, Buffer.from(input), initSigningKey().publicKey, fromB64url(parts[2])); } catch { return null; }
  if (!ok) return null;
  let payload;
  try { payload = JSON.parse(fromB64url(parts[1]).toString('utf8')); } catch { return null; }
  if (!payload || payload.v !== 2 || !payload.exp || payload.exp * 1000 <= Date.now()) return null;
  return payload;
}
function pruneV2() {
  const now = Date.now();
  for (const [n, e] of v2Challenges) if (e < now) v2Challenges.delete(n);
  for (const [j, s] of v2Sessions) if (s.exp < now) v2Sessions.delete(j);
}
function makeChallenge() {
  pruneV2();
  const nonce = crypto.randomBytes(32).toString('hex');
  v2Challenges.set(nonce, Date.now() + CHALLENGE_TTL_MS);
  return { nonce, expires_at: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString() };
}
function consumeChallenge(nonce) {
  if (typeof nonce !== 'string' || !nonce) return false;
  const exp = v2Challenges.get(nonce);
  v2Challenges.delete(nonce);
  return !!exp && exp > Date.now();
}
function dropSessionsForKey(keyName) {
  const up = String(keyName || '').toUpperCase();
  for (const [j, s] of v2Sessions) if (String(s.key).toUpperCase() === up) v2Sessions.delete(j);
}
function hmacHex(secret, msg) { return crypto.createHmac('sha256', secret).update(msg).digest('hex'); }
function proofOk(givenHex, secret, msg) {
  if (typeof givenHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(givenHex)) return false;
  const a = Buffer.from(givenHex.toLowerCase(), 'hex');
  const b = Buffer.from(hmacHex(secret, msg), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function devicePubs(dev) {
  if (!dev) return [];
  const out = [];
  if (dev.pub) out.push(dev.pub);
  for (const x of (dev.pubs || [])) if (!out.includes(x)) out.push(x);
  return out;
}
function findKeyByLid(lid) {
  if (!lid) return null;
  return db.keys.find(k => sha256hex(k.key) === lid) || null;
}
function publicKeyFingerprint(devicePubB64) {
  if (!devicePubB64) return null;
  try { return sha256hex(fromB64url(devicePubB64)).slice(0, 16); } catch { return null; }
}
const PAYLOAD_MAGIC = Buffer.from('ZUTECH1\n');
const PAYLOADS_DIR = path.join(DATA_DIR, 'payloads');
function payloadIdFromFilename(fname) {
  let b = path.basename(String(fname || 'payload.so')).toLowerCase();
  b = b.replace(/^lib/, '').replace(/\.so$/, '').replace(/[^a-z0-9_-]/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  return b || 'payload';
}
function sanitizePayloadId(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40);
}
function payloadFileFor(id) { return path.join(PAYLOADS_DIR, 'payload_' + id + '.enc'); }
function payloadMetaFileFor(id) { return path.join(PAYLOADS_DIR, 'payload_' + id + '.json'); }
function getPayloadMetaFromFile(id) {
  const sid = sanitizePayloadId(id) || 'vasanth';
  try { return { ...JSON.parse(fs.readFileSync(payloadMetaFileFor(sid), 'utf8')), id: sid }; } catch {}
  if (sid === 'vasanth') { try { return { ...JSON.parse(fs.readFileSync(PAYLOAD_META_FILE, 'utf8')), id: sid }; } catch {} }
  return null;
}
function scanFilePayloads() {
  const map = {};
  try {
    for (const f of fs.readdirSync(PAYLOADS_DIR)) {
      if (f.startsWith('payload_') && f.endsWith('.json')) {
        const id = f.slice(8, -5);
        try { map[id] = { ...JSON.parse(fs.readFileSync(path.join(PAYLOADS_DIR, f), 'utf8')), id }; } catch {}
      }
    }
  } catch {}
  try {
    const lm = JSON.parse(fs.readFileSync(PAYLOAD_META_FILE, 'utf8'));
    if (lm && !map['vasanth']) map['vasanth'] = { ...lm, id: 'vasanth' };
  } catch {}
  return map;
}
function getPayloadMeta(id) {
  if (id) { const sid = sanitizePayloadId(id); return (sid && payloadMetaCache[sid]) || null; }
  return payloadMetaCache['vasanth'] || Object.values(payloadMetaCache)[0] || null;
}
function resolvePayloadId(requested) {
  const sid = sanitizePayloadId(requested || '');
  if (sid) return sid;
  if (payloadMetaCache['vasanth']) return 'vasanth';
  const ks = Object.keys(payloadMetaCache);
  return ks.length ? ks[0] : 'vasanth';
}
async function refreshPayloadMeta() {
  const fileMap = scanFilePayloads();
  if (mongoPayloadCol) {
    try {
      const docs = await mongoPayloadCol.find({}, { projection: { meta: 1 } }).toArray();
      const map = { ...fileMap };
      for (const doc of docs) {
        if (doc.meta) { const id = doc._id === 'payload' ? 'vasanth' : doc._id; map[id] = { ...doc.meta, id }; }
      }
      payloadMetaCache = map;
      return payloadMetaCache;
    } catch (e) { console.error('Payload meta refresh failed:', e.message); }
  }
  payloadMetaCache = fileMap;
  return payloadMetaCache;
}
async function deletePayloadEverywhere(requestedId) {
  const sid = sanitizePayloadId(requestedId || '');
  const id = sid || resolvePayloadId();
  if (mongoPayloadCol) {
    try { await mongoPayloadCol.deleteOne({ _id: id }); } catch (e) { console.error('Mongo payload delete failed:', e.message); }
    if (id === 'vasanth') { try { await mongoPayloadCol.deleteOne({ _id: 'payload' }); } catch {} }
  }
  try { fs.unlinkSync(payloadFileFor(id)); } catch {}
  try { fs.unlinkSync(payloadMetaFileFor(id)); } catch {}
  if (id === 'vasanth') {
    try { fs.unlinkSync(PAYLOAD_FILE); } catch {}
    try { fs.unlinkSync(PAYLOAD_META_FILE); } catch {}
  }
  delete payloadMetaCache[id];
  return id;
}
function binaryToBuffer(enc) {
  if (!enc) return null;
  if (Buffer.isBuffer(enc)) return enc;
  if (enc instanceof Uint8Array) return Buffer.from(enc.buffer.slice(enc.byteOffset, enc.byteOffset + enc.byteLength));
  if (typeof enc.value === 'function') {
    for (const raw of [true, false]) {
      try {
        const v = enc.value(raw);
        if (v) return binaryToBuffer(v);
      } catch {}
    }
  }
  if (enc.buffer) {
    const ub = enc.buffer;
    if (ub instanceof ArrayBuffer) return Buffer.from(ub);
    if (ArrayBuffer.isView(ub)) return Buffer.from(ub.buffer, ub.byteOffset, ub.byteLength);
    if (ub.buffer instanceof ArrayBuffer) {
      const off = ub.byteOffset || 0;
      const len = ub.byteLength || (ub.buffer.byteLength - off);
      return Buffer.from(ub.buffer, off, len);
    }
  }
  if (typeof enc.toString === 'function') { try { return Buffer.from(enc.toString(), 'binary'); } catch { return null; } }
  return null;
}
async function savePayloadEncrypted(filename, plaintext, opts) {
  ensureDataDir2();
  fs.mkdirSync(PAYLOADS_DIR, { recursive: true });
  const id = payloadIdFromFilename(filename);
  const enc = aesGcmEncrypt(payloadMasterKey(), plaintext, filename);
  const blob = Buffer.concat([PAYLOAD_MAGIC, enc.nonce, enc.tag, enc.ct]);
  const extra = opts || {};
  const meta = {
    id, filename, size: plaintext.length, sha256: sha256hex(plaintext),
    enc_size: blob.length,
    version: String(extra.version || '').trim().slice(0, 40),
    notes: String(extra.notes || '').trim().slice(0, 1200),
    updated_at: nowIso()
  };
  // Prefer MongoDB storage (permanent across redeploys), 15MB safety margin under the 16MB doc limit.
  if (mongoPayloadCol && blob.length < 15 * 1024 * 1024) {
    await mongoPayloadCol.updateOne({ _id: id }, { $set: { enc: blob, meta, updated_at: meta.updated_at } }, { upsert: true });
    try { fs.unlinkSync(payloadFileFor(id)); } catch {}
    try { fs.unlinkSync(payloadMetaFileFor(id)); } catch {}
    if (id === 'vasanth') {
      try { fs.unlinkSync(PAYLOAD_FILE); } catch {}
      try { fs.unlinkSync(PAYLOAD_META_FILE); } catch {}
    }
    payloadMetaCache[id] = meta;
    return meta;
  }
  const target = payloadFileFor(id);
  const tmp = target + '.tmp';
  fs.writeFileSync(tmp, blob);
  fs.renameSync(tmp, target);
  fs.writeFileSync(payloadMetaFileFor(id), JSON.stringify(meta, null, 2));
  payloadMetaCache[id] = meta;
  return meta;
}
async function updatePayloadNotice(requestedId, version, notes) {
  await refreshPayloadMeta();
  const id = sanitizePayloadId(requestedId || '') || resolvePayloadId(requestedId || '');
  const cur = payloadMetaCache[id] || getPayloadMetaFromFile(id);
  if (!cur) return null;
  const meta = { ...cur, id };
  if (version !== undefined) meta.version = String(version || '').trim().slice(0, 40);
  if (notes !== undefined) meta.notes = String(notes || '').trim().slice(0, 1200);
  meta.notice_updated_at = nowIso();
  meta.updated_at = meta.notice_updated_at;
  if (mongoPayloadCol) {
    try {
      let doc = await mongoPayloadCol.findOne({ _id: id });
      if (!doc && id === 'vasanth') doc = await mongoPayloadCol.findOne({ _id: 'payload' });
      if (doc) {
        await mongoPayloadCol.updateOne({ _id: doc._id }, { $set: { meta, updated_at: meta.updated_at } });
        payloadMetaCache[id] = meta;
        return meta;
      }
    } catch (e) { console.error('Payload notice update failed:', e.message); }
  }
  try {
    fs.mkdirSync(PAYLOADS_DIR, { recursive: true });
    fs.writeFileSync(payloadMetaFileFor(id), JSON.stringify(meta, null, 2));
    if (id === 'vasanth') fs.writeFileSync(PAYLOAD_META_FILE, JSON.stringify(meta, null, 2));
  } catch (e) { console.error('Payload notice file write failed:', e.message); }
  payloadMetaCache[id] = meta;
  return meta;
}
function payloadUpdateEntry(meta) {
  if (!meta) return null;
  return {
    id: 'payload:' + (meta.sha256 || meta.updated_at || ''),
    kind: 'payload',
    version: meta.version || '',
    notes: meta.notes || '',
    updated_at: meta.updated_at || null,
    sha256: meta.sha256 || null,
    size: meta.size || null,
    filename: meta.filename || null
  };
}
function appUpdateEntry(meta) {
  if (!meta) return null;
  return {
    id: 'app:' + (meta.version_code || 0) + ':' + (meta.sha256 || meta.updated_at || ''),
    kind: 'app',
    version: meta.version || '',
    version_code: meta.version_code || 0,
    notes: meta.notes || '',
    updated_at: meta.updated_at || null,
    sha256: meta.sha256 || null,
    size: meta.size || null,
    filename: meta.filename || null,
    apk_url: '/api/v2/app/download'
  };
}
async function loadPayloadPlaintext(requestedId) {
  await refreshPayloadMeta();
  const id = resolvePayloadId(requestedId);
  let meta = payloadMetaCache[id] || null;
  let blob = null;
  if (mongoPayloadCol) {
    try {
      let doc = await mongoPayloadCol.findOne({ _id: id });
      if (!doc && id === 'vasanth') doc = await mongoPayloadCol.findOne({ _id: 'payload' });
      if (doc && doc.enc) { blob = binaryToBuffer(doc.enc); meta = doc.meta || meta; }
    } catch (e) { console.error('Mongo payload load failed, trying file:', e.message); }
  }
  if (!blob) {
    meta = meta || getPayloadMetaFromFile(id);
    let fp = payloadFileFor(id);
    if (id === 'vasanth' && !fs.existsSync(fp) && fs.existsSync(PAYLOAD_FILE)) fp = PAYLOAD_FILE;
    if (!meta || !fs.existsSync(fp)) return null;
    blob = fs.readFileSync(fp);
  }
  if (!meta) return null;
  const off = PAYLOAD_MAGIC.length;
  if (blob.length < off + 12 + 16 || !blob.subarray(0, off).equals(PAYLOAD_MAGIC)) throw new Error('payload file corrupt');
  const nonce = blob.subarray(off, off + 12);
  const tag = blob.subarray(off + 12, off + 28);
  const ct = blob.subarray(off + 28);
  const pt = aesGcmDecrypt(payloadMasterKey(), nonce, ct, tag, meta.filename);
  return { meta, plaintext: pt, id };
}
function readRawBody(req, limit) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0, tooBig = false;
    req.on('data', c => { total += c.length; if (total > limit) tooBig = true; else chunks.push(c); });
    req.on('end', () => resolve(tooBig ? null : Buffer.concat(chunks)));
    req.on('error', () => resolve(null));
  });
}

// ---------- app auto-update storage + Telegram alerts ----------
function readAppUpdateMetaFile() {
  try {
    if (fs.existsSync(APP_UPDATE_META_FILE)) return JSON.parse(fs.readFileSync(APP_UPDATE_META_FILE, 'utf8'));
  } catch (e) { console.error('App update meta read failed:', e.message); }
  return null;
}
async function getAppUpdateMeta() {
  if (mongoAppMetaCol) {
    try {
      const doc = await mongoAppMetaCol.findOne({ _id: 'app_update' });
      if (doc) { const meta = { ...doc }; delete meta._id; appUpdateMetaCache = meta; return meta; }
      appUpdateMetaCache = null;
      return null;
    } catch (e) { console.error('App update meta load failed:', e.message); }
  }
  appUpdateMetaCache = readAppUpdateMetaFile();
  return appUpdateMetaCache;
}
async function saveAppUpdate(filename, raw, version, versionCode, notes) {
  const meta = {
    filename,
    size: raw.length,
    sha256: sha256hex(raw),
    version: version || '0.0.0',
    version_code: Math.max(1, parseInt(versionCode, 10) || 1),
    notes: String(notes || '').slice(0, 1200),
    upload_id: crypto.randomBytes(8).toString('hex'),
    updated_at: nowIso()
  };
  if (mongoAppMetaCol && mongoAppChunkCol) {
    const up = meta.upload_id;
    const docs = [];
    for (let off = 0, n = 0; off < raw.length; off += APP_UPDATE_CHUNK_SIZE, n++) {
      docs.push({ _id: up + ':' + n, upload_id: up, n, data: raw.subarray(off, Math.min(off + APP_UPDATE_CHUNK_SIZE, raw.length)) });
    }
    if (docs.length) await mongoAppChunkCol.insertMany(docs);
    await mongoAppMetaCol.updateOne({ _id: 'app_update' }, { $set: meta }, { upsert: true });
    await mongoAppChunkCol.deleteMany({ upload_id: { $ne: up } });
    try { fs.unlinkSync(APP_UPDATE_FILE); } catch {}
    try { fs.unlinkSync(APP_UPDATE_META_FILE); } catch {}
    appUpdateMetaCache = meta;
    return meta;
  }
  ensureDataDir2();
  const tmp = APP_UPDATE_FILE + '.tmp';
  fs.writeFileSync(tmp, raw);
  fs.renameSync(tmp, APP_UPDATE_FILE);
  fs.writeFileSync(APP_UPDATE_META_FILE, JSON.stringify(meta, null, 2));
  appUpdateMetaCache = meta;
  return meta;
}
async function deleteAppUpdate() {
  if (mongoAppMetaCol) { try { await mongoAppMetaCol.deleteOne({ _id: 'app_update' }); } catch (e) { console.error('App update meta delete failed:', e.message); } }
  if (mongoAppChunkCol) { try { await mongoAppChunkCol.deleteMany({}); } catch (e) { console.error('App update chunks delete failed:', e.message); } }
  try { fs.unlinkSync(APP_UPDATE_FILE); } catch {}
  try { fs.unlinkSync(APP_UPDATE_META_FILE); } catch {}
  appUpdateMetaCache = null;
}
function htmlEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
async function sendTelegram(text) {
  const token = process.env.TELEGRAM_BOT_TOKEN || '';
  const chat = process.env.TELEGRAM_CHAT_ID || '';
  if (!token || !chat) return { ok: false, skipped: true, message: 'TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not configured on server' };
  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chat, text, parse_mode: 'HTML', disable_web_page_preview: true })
    });
    const j = await r.json().catch(() => null);
    return { ok: !!(r.ok && j && j.ok), status: r.status, message: (j && (j.description || j.ok)) || '' };
  } catch (e) { return { ok: false, message: e.message }; }
}

// ---------- helpers ----------
const sessions = new Map(); // token -> expiresAt ms
function nowIso() { return new Date().toISOString(); }
function isExpired(k) { return !!(k.expires_at && new Date(k.expires_at).getTime() <= Date.now()); }
function statusOf(k) {
  if (!k.active) return 'disabled';
  if (isExpired(k)) return 'expired';
  return 'active';
}
function publicKey(k) {
  return {
    key: k.key,
    active: !!k.active,
    pinned: !!k.pinned,
    status: statusOf(k),
    expires_at: k.expires_at || null,
    max_devices: k.max_devices,
    devices_used: (k.devices || []).length,
    devices: (k.devices || []).map(d => ({ id: d.id, pub: d.pub || null, pubs: devicePubs(d), pub_fingerprint: d.pub ? sha256hex(fromB64url(d.pub)).slice(0, 16) : null, first_seen: d.first_seen, last_seen: d.last_seen })),
    created_at: k.created_at,
    updated_at: k.updated_at
  };
}
function findKey(name) {
  if (!name || typeof name !== 'string') return null;
  const up = name.trim().toUpperCase();
  return db.keys.find(k => String(k.key).toUpperCase() === up) || null;
}
function genKey(prefix) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = (n) => Array.from(crypto.randomBytes(n), b => chars[b % chars.length]).join('');
  const p = (prefix || 'ZUTECH').toString().trim().toUpperCase().replace(/[^A-Z0-9_]/g, '') || 'ZUTECH';
  return `${p}_${seg(4)}-${seg(4)}-${seg(4)}-${seg(4)}`;
}
function cleanDevice(v) {
  if (v == null) return '';
  return String(v).trim().slice(0, 200);
}
function parseMaxDevices(v, def) {
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return def;
  return Math.min(Math.max(n, 1), 100000);
}
function parseExpiry(body) {
  if (!body) return { ok: true, value: undefined };
  if (body.no_expiry === true) return { ok: true, value: null };
  if (body.expires_at != null) {
    if (body.expires_at === '' || body.expires_at === null) return { ok: true, value: null };
    const d = new Date(body.expires_at);
    if (Number.isNaN(d.getTime())) return { ok: false, error: 'Invalid expiry date' };
    return { ok: true, value: d.toISOString() };
  }
  if (body.days != null) {
    const days = parseFloat(body.days);
    if (Number.isNaN(days) || days < 0) return { ok: false, error: 'Invalid number of days' };
    if (days === 0) return { ok: true, value: null };
    return { ok: true, value: new Date(Date.now() + days * 86400000).toISOString() };
  }
  return { ok: true, value: undefined };
}
function passwordOk(candidate) {
  if (typeof candidate !== 'string') return false;
  const a = Buffer.from(candidate), b = Buffer.from(ADMIN_PASSWORD);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
function makeSession() {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, Date.now() + SESSION_TTL_MS);
  return token;
}
function sessionOk(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : (req.headers['x-admin-token'] || '');
  if (!token) return false;
  const exp = sessions.get(token);
  if (!exp) return false;
  if (exp < Date.now()) { sessions.delete(token); return false; }
  return true;
}
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token, X-API-Key, X-Session-Proof, X-Filename, X-Version, X-Version-Code, X-Notes',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    let tooBig = false;
    req.on('data', c => { data += c; if (data.length > 1024 * 1024) tooBig = true; });
    req.on('end', () => {
      if (tooBig) return resolve({ __error: 'body_too_large' });
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}
const rateBuckets = new Map();
function rateOk(req, bucket, limit, windowMs) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = forwarded || (req.socket && req.socket.remoteAddress) || 'unknown';
  const bkey = bucket + ':' + ip;
  const now = Date.now();
  const arr = (rateBuckets.get(bkey) || []).filter(t => now - t < windowMs);
  arr.push(now);
  rateBuckets.set(bkey, arr);
  if (rateBuckets.size > 10000) rateBuckets.clear();
  return arr.length <= limit;
}
function secretOk(given) {
  if (!API_SECRET) return true;
  if (typeof given !== 'string') return false;
  const a = Buffer.from(given), b = Buffer.from(API_SECRET);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function serveStatic(res, urlPath) {
  let rel = urlPath === '/' ? 'index.html' : decodeURIComponent(urlPath).replace(/^\/+/, '');
  if (rel.startsWith('api/')) return false;
  const file = path.join(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end('Forbidden'); return true; }
  fs.readFile(file, (err, content) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Not found'); return; }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(content);
  });
  return true;
}

// ---------- verify logic (used by other apps) ----------
function handleVerify(res, keyName, deviceRaw) {
  const device = cleanDevice(deviceRaw);
  const base = { server_time: nowIso() };
  if (!keyName || !String(keyName).trim()) {
    return sendJson(res, 200, { ...base, success: false, valid: false, status: 'missing_key', message: 'Key is required', key: null });
  }
  if (!device) {
    const k0 = findKey(keyName);
    return sendJson(res, 200, { ...base, success: false, valid: false, status: 'missing_device', message: 'Device ID (HWID) is required', key: k0 ? k0.key : String(keyName), expires_at: k0 ? k0.expires_at : null, devices_used: k0 ? k0.devices.length : 0, devices_max: k0 ? k0.max_devices : null });
  }
  const k = findKey(String(keyName));
  if (!k) {
    return sendJson(res, 200, { ...base, success: false, valid: false, status: 'not_found', message: 'Key not found', key: String(keyName) });
  }
  const fields = { key: k.key, expires_at: k.expires_at || null, devices_used: k.devices.length, devices_max: k.max_devices, device };
  if (!k.active) {
    return sendJson(res, 200, { ...base, ...fields, success: false, valid: false, status: 'disabled', message: 'Key is disabled' });
  }
  if (isExpired(k)) {
    return sendJson(res, 200, { ...base, ...fields, success: false, valid: false, status: 'expired', message: 'Key expired' });
  }
  const existing = k.devices.find(d => d.id === device);
  if (existing) {
    existing.last_seen = nowIso();
    k.updated_at = nowIso();
    save();
    return sendJson(res, 200, { ...base, ...fields, devices_used: k.devices.length, success: true, valid: true, status: 'active', message: 'Key valid' });
  }
  if (k.devices.length >= k.max_devices) {
    return sendJson(res, 200, { ...base, ...fields, success: false, valid: false, status: 'device_limit', message: 'Device limit reached' });
  }
  k.devices.push({ id: device, first_seen: nowIso(), last_seen: nowIso() });
  k.updated_at = nowIso();
  save();
  return sendJson(res, 200, { ...base, ...fields, devices_used: k.devices.length, success: true, valid: true, status: 'active', message: 'Device activated' });
}

// ---------- v2 auth helper (signed token + session proof + live license re-check) ----------
// Returns { payload, sess, lic } on success; on failure it sends the response and returns null.
// NOTE: license is re-checked against the DB on EVERY refresh/payload call, so disabling a
// key in the panel kills downloads immediately even if a token was already issued.
function authenticateV2(req, res, purpose, bodyNonce) {
  const authH = req.headers.authorization || '';
  const token = authH.startsWith('Bearer ') ? authH.slice(7).trim() : '';
  const payload = verifyV2Token(token);
  if (!payload) { sendJson(res, 401, { success: false, valid: false, status: 'bad_token', message: 'invalid or expired token' }); return null; }
  if (!consumeChallenge(bodyNonce)) { sendJson(res, 401, { success: false, valid: false, status: 'bad_challenge', message: 'invalid or reused nonce — request fresh challenge' }); return null; }
  pruneV2();
  const sess = v2Sessions.get(payload.jti);
  if (!sess) { sendJson(res, 401, { success: false, valid: false, status: 'session_gone', message: 'session expired — login again' }); return null; }
  const proof = req.headers['x-session-proof'] || '';
  if (!proofOk(proof, sess.secret, purpose + ':' + bodyNonce + '.' + payload.jti)) {
    sendJson(res, 401, { success: false, valid: false, status: 'bad_proof', message: 'session proof failed' });
    return null;
  }
  const lic = findKeyByLid(payload.lid);
  if (!lic) { v2Sessions.delete(payload.jti); sendJson(res, 401, { success: false, valid: false, status: 'not_found', message: 'key not found' }); return null; }
  if (!lic.active) { sendJson(res, 403, { success: false, valid: false, status: 'disabled', message: 'key disabled' }); return null; }
  if (isExpired(lic)) { sendJson(res, 403, { success: false, valid: false, status: 'expired', message: 'key expired' }); return null; }
  const dev = (lic.devices || []).find(d => d.id === sess.hwid);
  const devOk = dev && devicePubs(dev).includes(sess.device_pub);
  if (!devOk || payload.dpk !== sha256hex(fromB64url(sess.device_pub))) {
    sendJson(res, 403, { success: false, valid: false, status: 'device_revoked', message: 'device binding changed — login again' });
    return null;
  }
  return { payload, sess, lic };
}
function issueV2Session(res, lic, hwid, devicePubB64, devicePubRaw) {
  const jti = crypto.randomBytes(32).toString('hex');
  const secret = crypto.randomBytes(32);
  const expSec = Math.floor((Date.now() + TOKEN_TTL_MS) / 1000);
  v2Sessions.set(jti, { secret, key: lic.key, hwid, device_pub: devicePubB64, exp: Date.now() + TOKEN_TTL_MS });
  const payloadObj = {
    v: 2, iss: 'zutech-panel',
    lid: sha256hex(lic.key), hw: sha256hex(hwid), dpk: sha256hex(devicePubRaw),
    iat: Math.floor(Date.now() / 1000), exp: expSec, jti,
    lic_exp: lic.expires_at || null
  };
  const token = signV2Token(payloadObj);
  const wrap = wrapSecretToDevice(devicePubRaw, secret, 'zutech-v2-session-wrap', jti);
  return sendJson(res, 200, {
    success: true, valid: true, status: 'active', message: 'session issued',
    token, token_type: 'ZUTECH2', expires_at: new Date(expSec * 1000).toISOString(),
    license_expires_at: lic.expires_at || null, wrap, server_time: nowIso()
  });
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,PATCH,PUT,DELETE,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token, X-API-Key, X-Session-Proof, X-Filename, X-Version, X-Version-Code, X-Notes' });
    return res.end();
  }

  // public health
  if (p === '/api/health' && req.method === 'GET') {
    const sig = initSigningKey();
    return sendJson(res, 200, { ok: true, service: 'Zutech License Panel', version: VERSION, storage: mongoCol ? 'mongodb' : 'file', time: nowIso(), auth_v2: 'ed25519-signed-token', legacy_verify: 'unsafe-bool-do-not-use-for-native-loader', payload_ready: !!getPayloadMeta(), app_update_ready: !!(await getAppUpdateMeta()), telegram_ready: !!(process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_CHAT_ID), signing_fingerprint: sig.fingerprint });
  }

  // ===== App auto-update (public, read-only) =====
  if (p === '/api/v2/app/version' && req.method === 'GET') {
    if (!rateOk(req, 'appversion', 120, 60000)) return sendJson(res, 429, { ok: false, status: 'rate_limited', message: 'too many requests' });
    const appMeta = await getAppUpdateMeta();
    const payloadMeta = getPayloadMeta('xian') || getPayloadMeta();
    const appEntry = appUpdateEntry(appMeta);
    const payloadEntry = payloadUpdateEntry(payloadMeta);
    if (!appEntry && !payloadEntry) return sendJson(res, 404, { ok: false, status: 'no_update', message: 'no app update uploaded' });
    let latest = null;
    if (appEntry && payloadEntry) latest = (Date.parse(payloadEntry.updated_at || 0) >= Date.parse(appEntry.updated_at || 0)) ? payloadEntry : appEntry;
    else latest = appEntry || payloadEntry;
    const flat = appEntry || { version: '', version_code: 0, notes: '', size: 0, sha256: null, updated_at: null };
    return sendJson(res, 200, {
      ok: true,
      version: flat.version,
      version_code: flat.version_code,
      notes: flat.notes,
      size: flat.size,
      sha256: flat.sha256,
      apk_url: '/api/v2/app/download',
      updated_at: flat.updated_at,
      app: appEntry,
      payload: payloadEntry,
      latest
    });
  }
  if (p === '/api/v2/app/download' && req.method === 'GET') {
    if (!rateOk(req, 'appdownload', 30, 60000)) return sendJson(res, 429, { ok: false, status: 'rate_limited', message: 'too many requests' });
    const meta = await getAppUpdateMeta();
    if (!meta) return sendJson(res, 404, { ok: false, status: 'no_update', message: 'no app update uploaded' });
    let body = null;
    if (mongoAppChunkCol) {
      try {
        const idx = await mongoAppChunkCol.find({ upload_id: meta.upload_id }, { projection: { _id: 0, n: 1 } }).sort({ n: 1 }).toArray();
        const docs = await mongoAppChunkCol.find({ upload_id: meta.upload_id }).toArray();
        const byN = new Map(docs.map(d => [d.n, d]));
        const parts = [];
        for (const ix of idx) {
          const c = byN.get(ix.n);
          if (!c) continue;
          const b = binaryToBuffer(c.data);
          if (b && b.length) parts.push(b);
        }
        body = Buffer.concat(parts);
        if (body.length !== meta.size) {
          console.error('App update chunk size mismatch:', body.length, 'expected', meta.size, 'docs', docs.length);
          return sendJson(res, 500, { ok: false, status: 'corrupt', message: 'stored app update is incomplete' });
        }
      } catch (e) {
        console.error('App update chunk load failed:', e && e.stack || e);
        return sendJson(res, 500, { ok: false, status: 'error', message: 'failed to load app update' });
      }
    } else {
      try { body = fs.readFileSync(APP_UPDATE_FILE); }
      catch (e) {
        console.error('App update file read failed:', e.message);
        return sendJson(res, 500, { ok: false, status: 'error', message: 'app update file not found' });
      }
    }
    const safeName = String(meta.filename || 'vixen-update.apk').replace(/[^\w.\-]/g, '_');
    res.writeHead(200, {
      'Content-Type': 'application/vnd.android.package-archive',
      'Content-Length': String(body.length),
      'Content-Disposition': `attachment; filename="${safeName}"`,
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    return res.end(body);
  }

  // ===== V2 API for native (.so) loader =====
  // Public key the client embeds/verifies against. Verification happens in the client
  // BEFORE trusting anything; the server signature stops fake-server/MITM forgery.
  if (p === '/api/v2/public-key' && req.method === 'GET') {
    const sig = initSigningKey();
    return sendJson(res, 200, { alg: 'Ed25519', public_key_raw_b64url: b64url(sig.publicRaw), public_key_spki_der_b64: sig.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), fingerprint: sig.fingerprint, version: VERSION });
  }
  if (p === '/api/v2/challenge' && (req.method === 'GET' || req.method === 'POST')) {
    if (!rateOk(req, 'v2challenge', 60, 60000)) return sendJson(res, 429, { success: false, valid: false, status: 'rate_limited', message: 'too many requests' });
    return sendJson(res, 200, { success: true, ...makeChallenge() });
  }
  if (p === '/api/v2/session' && req.method === 'POST') {
    if (!rateOk(req, 'v2session', 60, 60000)) return sendJson(res, 429, { success: false, valid: false, status: 'rate_limited', message: 'too many requests' });
    if (!secretOk(req.headers['x-api-key'] || req.headers['x-api-secret'] || '')) return sendJson(res, 401, { success: false, valid: false, status: 'unauthorized', message: 'invalid API key' });
    const body = await readBody(req);
    if (body.__error) return sendJson(res, 413, { success: false, valid: false, status: 'error', message: 'request too large' });
    if (!consumeChallenge(body.nonce)) return sendJson(res, 401, { success: false, valid: false, status: 'bad_challenge', message: 'invalid or reused nonce — request fresh challenge' });
    const keyName = String(body.key || body.license || '').trim();
    const hwid = cleanDevice(body.hwid || body.device || body.device_id);
    const devicePubB64 = String(body.device_pub || body.device_pubkey || '').trim();
    const devicePubRaw = fromB64url(devicePubB64);
    if (!keyName) return sendJson(res, 200, { success: false, valid: false, status: 'missing_key', message: 'key required' });
    if (!hwid) return sendJson(res, 200, { success: false, valid: false, status: 'missing_device', message: 'hwid required' });
    if (devicePubRaw.length !== 32) return sendJson(res, 200, { success: false, valid: false, status: 'invalid_device_key', message: 'device_pub must be raw 32-byte X25519 public key (base64url)' });
    const lic = findKey(keyName);
    if (!lic) return sendJson(res, 200, { success: false, valid: false, status: 'not_found', message: 'key not found' });
    if (!lic.active) return sendJson(res, 200, { success: false, valid: false, status: 'disabled', message: 'key disabled' });
    if (isExpired(lic)) return sendJson(res, 200, { success: false, valid: false, status: 'expired', message: 'key expired' });
    let dev = (lic.devices || []).find(d => d.id === hwid);
    // One physical device (same HWID) may legitimately present a few different
    // app-sandbox device keys (loader app + mod app each generate their own
    // keypair in their private storage). Allow up to 3 registered pubkeys per
    // HWID; a different HWID is still blocked by max_devices as before.
    const knownPubs = devicePubs(dev);
    if (dev && knownPubs.length && !knownPubs.includes(devicePubB64) && knownPubs.length >= 3) {
      return sendJson(res, 200, { success: false, valid: false, status: 'device_key_mismatch', message: 'this hwid is bound to a different device key — admin must reset devices' });
    }
    if (!dev) {
      if (lic.devices.length >= lic.max_devices) return sendJson(res, 200, { success: false, valid: false, status: 'device_limit', message: 'device limit reached' });
      dev = { id: hwid, pub: devicePubB64, pubs: [devicePubB64], first_seen: nowIso(), last_seen: nowIso() };
      lic.devices.push(dev);
      sendTelegram(`🔐 <b>ViXeN Panel</b>\nNew device login\nKey: <code>${htmlEsc(keyName)}</code>\nHWID: <code>${htmlEsc(hwid)}</code>\nTime: ${htmlEsc(nowIso())}`).catch(() => {});
    } else {
      if (!dev.pub) dev.pub = devicePubB64; // migrate legacy HWID-only binding
      if (!knownPubs.includes(devicePubB64)) knownPubs.push(devicePubB64);
      dev.pubs = knownPubs;
      dev.last_seen = nowIso();
    }
    lic.updated_at = nowIso();
    save();
    return issueV2Session(res, lic, hwid, devicePubB64, devicePubRaw);
  }
  if (p === '/api/v2/refresh' && req.method === 'POST') {
    if (!rateOk(req, 'v2refresh', 60, 60000)) return sendJson(res, 429, { success: false, valid: false, status: 'rate_limited', message: 'too many requests' });
    if (!secretOk(req.headers['x-api-key'] || req.headers['x-api-secret'] || '')) return sendJson(res, 401, { success: false, valid: false, status: 'unauthorized', message: 'invalid API key' });
    const body = await readBody(req);
    const auth = authenticateV2(req, res, 'refresh', body.nonce);
    if (!auth) return;
    v2Sessions.delete(auth.payload.jti); // rotate: old token's session is dead
    return issueV2Session(res, auth.lic, auth.sess.hwid, auth.sess.device_pub, fromB64url(auth.sess.device_pub));
  }
  if (p === '/api/v2/payload' && req.method === 'POST') {
    if (!rateOk(req, 'v2payload', 30, 60000)) return sendJson(res, 429, { success: false, valid: false, status: 'rate_limited', message: 'too many requests' });
    if (!secretOk(req.headers['x-api-key'] || req.headers['x-api-secret'] || '')) return sendJson(res, 401, { success: false, valid: false, status: 'unauthorized', message: 'invalid API key' });
    const body = await readBody(req);
    const auth = authenticateV2(req, res, 'payload', body.nonce);
    if (!auth) return;
    let loaded;
    try { loaded = await loadPayloadPlaintext(body.payload); } catch (e) { return sendJson(res, 500, { success: false, valid: false, status: 'payload_corrupt', message: e.message }); }
    if (!loaded) return sendJson(res, 404, { success: false, valid: false, status: 'payload_not_ready', message: 'no mod payload uploaded by admin yet' });
    // Re-encrypt fresh for THIS device only: ephemeral X25519 -> HKDF -> AES-256-GCM.
    // Ciphertext intercepted by anyone else (or a patched client with no valid key) is useless.
    const eph = crypto.generateKeyPairSync('x25519');
    const ephPubRaw = rawPubFromKeyObj(eph.publicKey);
    const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pubKeyObjFromRaw(fromB64url(auth.sess.device_pub), 'x25519') });
    const key = hkdf32(shared, ephPubRaw, 'zutech-v2-payload');
    const enc = aesGcmEncrypt(key, loaded.plaintext, auth.payload.jti);
    return sendJson(res, 200, {
      success: true, valid: true, status: 'active',
      payload_id: loaded.id, filename: loaded.meta.filename, size: loaded.meta.size, sha256: loaded.meta.sha256,
      alg: 'X25519+HKDF-SHA256+AES-256-GCM',
      ephemeral_pub: b64url(ephPubRaw), nonce: b64url(enc.nonce), ciphertext: b64url(enc.ct), tag: b64url(enc.tag),
      aad: auth.payload.jti, license_expires_at: auth.lic.expires_at || null, server_time: nowIso()
    });
  }

  // public verify endpoint for linking other apps
  if (p === '/api/verify') {
    if (!rateOk(req, 'verify', 120, 60000)) {
      return sendJson(res, 429, { success: false, valid: false, status: 'rate_limited', message: 'Too many requests — try again in a minute' });
    }
    if (!secretOk(req.headers['x-api-key'] || req.headers['x-api-secret'] || '')) {
      return sendJson(res, 401, { success: false, valid: false, status: 'unauthorized', message: 'Invalid API key' });
    }
    if (req.method === 'GET') {
      const q = url.searchParams;
      const keyName = q.get('key') || q.get('license') || q.get('licence');
      const device = q.get('device') || q.get('hwid') || q.get('device_id') || q.get('deviceId');
      return handleVerify(res, keyName, device);
    }
    if (req.method === 'POST') {
      const body = await readBody(req);
      if (body.__error) return sendJson(res, 413, { success: false, valid: false, status: 'error', message: 'request too large' });
      return handleVerify(res, body.key || body.license, body.device || body.hwid || body.device_id);
    }
    return sendJson(res, 405, { success: false, valid: false, status: 'error', message: 'method not allowed' });
  }

  // admin login
  if (p === '/api/admin/login' && req.method === 'POST') {
    if (!rateOk(req, 'login', 10, 60000)) return sendJson(res, 429, { ok: false, message: 'Too many attempts — try again in a minute' });
    const body = await readBody(req);
    if (!passwordOk(body.password)) return sendJson(res, 401, { ok: false, message: 'Incorrect password' });
    return sendJson(res, 200, { ok: true, token: makeSession() });
  }

  // everything under /api/admin/* below requires a session, except login above
  if (p.startsWith('/api/admin/')) {
    if (!sessionOk(req)) return sendJson(res, 401, { ok: false, message: 'Unauthorized' });
    // Payload upload is RAW BINARY (.so) — must run before JSON body parsing.
    if (p === '/api/admin/payload' && (req.method === 'POST' || req.method === 'PUT')) {
      const raw = await readRawBody(req, PAYLOAD_MAX_BYTES);
      if (raw === null) return sendJson(res, 413, { ok: false, message: 'payload too large (max 64MB) or read error' });
      if (!raw.length) return sendJson(res, 400, { ok: false, message: 'empty payload' });
      let fname = 'payload.so';
      try { fname = decodeURIComponent(req.headers['x-filename'] || '') || fname; } catch {}
      fname = path.basename(fname).replace(/[^\w.\- ]/g, '_').slice(0, 120) || 'payload.so';
      const dec = (v) => { try { return decodeURIComponent(String(v || '')); } catch { return String(v || ''); } };
      const payloadVersion = dec(req.headers['x-version'] || '').trim().slice(0, 40);
      const payloadNotes = dec(req.headers['x-notes'] || '').trim().slice(0, 1200);
      try {
        const meta = await savePayloadEncrypted(fname, raw, { version: payloadVersion, notes: payloadNotes });
        sendTelegram(`🧩 <b>ViXeN Payload Update</b>\nFile: <code>${htmlEsc(meta.filename)}</code>${meta.version ? `\nVersion: <code>${htmlEsc(meta.version)}</code>` : ''}\nSize: ${meta.size} bytes${meta.notes ? `\nNotes: ${htmlEsc(meta.notes)}` : ''}`).catch(() => {});
        return sendJson(res, 200, { ok: true, payload: meta });
      } catch (e) { return sendJson(res, 500, { ok: false, message: e.message }); }
    }
    if (p === '/api/admin/payload/notice' && (req.method === 'POST' || req.method === 'PUT')) {
      const body = (req.method === 'POST' || req.method === 'PUT') ? await readBody(req) : {};
      const meta = await updatePayloadNotice(body.name || body.id || '', body.version, body.notes);
      if (!meta) return sendJson(res, 404, { ok: false, message: 'payload not found' });
      sendTelegram(`📣 <b>ViXeN Menu Update Notice</b>${meta.version ? `\nVersion: <code>${htmlEsc(meta.version)}</code>` : ''}${meta.notes ? `\n${htmlEsc(meta.notes)}` : ''}`).catch(() => {});
      return sendJson(res, 200, { ok: true, payload: meta });
    }
    if (p === '/api/admin/payload' && req.method === 'GET') {
      const metas = await refreshPayloadMeta();
      const list = Object.values(metas);
      return sendJson(res, 200, { ok: true, payloads: list, payload: metas['vasanth'] || list[0] || null });
    }
    if (p === '/api/admin/payload' && req.method === 'DELETE') {
      const delId = await deletePayloadEverywhere(url.searchParams.get('name') || url.searchParams.get('id') || '');
      return sendJson(res, 200, { ok: true, id: delId });
    }
    // App auto-update APK upload (RAW BINARY) — must run before JSON body parsing.
    if (p === '/api/admin/app' && (req.method === 'POST' || req.method === 'PUT')) {
      const raw = await readRawBody(req, APP_UPDATE_MAX_BYTES);
      if (raw === null) return sendJson(res, 413, { ok: false, message: 'APK too large (max 120MB) or read error' });
      if (!raw.length || raw.length < 4 || raw[0] !== 0x50 || raw[1] !== 0x4b) return sendJson(res, 400, { ok: false, message: 'empty or invalid APK (ZIP expected)' });
      const dec = (v) => { try { return decodeURIComponent(String(v || '')); } catch { return String(v || ''); } };
      const version = dec(req.headers['x-version'] || '').trim().slice(0, 40);
      const versionCode = parseInt(dec(req.headers['x-version-code'] || '1'), 10) || 1;
      const notes = dec(req.headers['x-notes'] || '').trim().slice(0, 1200);
      if (!version) return sendJson(res, 400, { ok: false, message: 'X-Version header required (e.g. 1.2.0)' });
      let fname = dec(req.headers['x-filename'] || '') || 'vixen-update.apk';
      fname = path.basename(fname).replace(/[^\w.\- ]/g, '_').slice(0, 120) || 'vixen-update.apk';
      try {
        const meta = await saveAppUpdate(fname, raw, version, versionCode, notes);
        sendTelegram(`📦 <b>ViXeN App Update</b>\nVersion: <code>${htmlEsc(meta.version)}</code> (code ${meta.version_code})\nSize: ${meta.size} bytes\nSHA-256: <code>${meta.sha256}</code>${meta.notes ? `\nNotes: ${htmlEsc(meta.notes)}` : ''}`).catch(() => {});
        return sendJson(res, 200, { ok: true, app_update: meta });
      } catch (e) { return sendJson(res, 500, { ok: false, message: e.message }); }
    }
    if (p === '/api/admin/app' && req.method === 'GET') {
      const meta = await getAppUpdateMeta();
      return sendJson(res, 200, { ok: true, app_update: meta || null });
    }
    if (p === '/api/admin/app' && req.method === 'DELETE') {
      await deleteAppUpdate();
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/admin/telegram/test' && req.method === 'POST') {
      const r = await sendTelegram('✅ <b>ViXeN Panel</b>\nTelegram alerts are working.');
      return sendJson(res, 200, r);
    }
    const body = (req.method === 'POST' || req.method === 'PATCH' || req.method === 'PUT') ? await readBody(req) : {};

    if (p === '/api/admin/logout' && req.method === 'POST') {
      const h = req.headers.authorization || '';
      const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
      if (token) sessions.delete(token);
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/admin/keys' && req.method === 'GET') {
      const keys = db.keys.map(publicKey).sort((x, y) => (y.pinned - x.pinned) || (new Date(y.created_at) - new Date(x.created_at)));
      const stats = {
        total: keys.length,
        active: keys.filter(k => k.status === 'active').length,
        stopped: keys.filter(k => k.status !== 'active').length
      };
      return sendJson(res, 200, { ok: true, keys, stats });
    }

    if (p === '/api/admin/keys' && req.method === 'POST') {
      let keyName = (body.key || '').toString().trim();
      if (!keyName) keyName = genKey(body.prefix || 'ZUTECH');
      if (!/^[A-Za-z0-9_\-]{3,80}$/.test(keyName)) return sendJson(res, 400, { ok: false, message: 'Key contains invalid characters (letters, numbers, _ and - only, 3 to 80 characters)' });
      if (findKey(keyName)) return sendJson(res, 409, { ok: false, message: 'This key already exists' });
      const exp = parseExpiry(body);
      if (!exp.ok) return sendJson(res, 400, { ok: false, message: exp.error });
      const rec = {
        key: keyName,
        active: body.active !== false,
        pinned: !!body.pinned,
        expires_at: exp.value !== undefined ? exp.value : null,
        max_devices: parseMaxDevices(body.max_devices, 1),
        devices: [],
        created_at: nowIso(),
        updated_at: nowIso()
      };
      db.keys.push(rec);
      save();
      return sendJson(res, 201, { ok: true, key: publicKey(rec) });
    }

    if (p === '/api/admin/export' && req.method === 'GET') {
      const data = JSON.stringify(db, null, 2);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': 'attachment; filename="zutech-keys-backup.json"', 'Access-Control-Allow-Origin': '*' });
      return res.end(data);
    }

    if (p === '/api/admin/clear-stopped' && (req.method === 'POST' || req.method === 'DELETE')) {
      const before = db.keys.length;
      db.keys = db.keys.filter(k => statusOf(k) === 'active');
      save();
      return sendJson(res, 200, { ok: true, removed: before - db.keys.length });
    }

    const m = p.match(/^\/api\/admin\/keys\/([^/]+)(\/reset-devices)?$/);
    if (m) {
      const k = findKey(decodeURIComponent(m[1]));
      if (!k) return sendJson(res, 404, { ok: false, message: 'Key not found' });
      if (m[2] === '/reset-devices' && req.method === 'POST') {
        k.devices = [];
        k.updated_at = nowIso();
        dropSessionsForKey(k.key);
        save();
        return sendJson(res, 200, { ok: true, key: publicKey(k) });
      }
      if ((req.method === 'PATCH' || req.method === 'PUT' || req.method === 'POST') && !m[2]) {
        if (body.active !== undefined) k.active = !!body.active;
        if (body.pinned !== undefined) k.pinned = !!body.pinned;
        if (body.max_devices !== undefined) k.max_devices = parseMaxDevices(body.max_devices, k.max_devices);
        const exp = parseExpiry(body);
        if (!exp.ok) return sendJson(res, 400, { ok: false, message: exp.error });
        if (exp.value !== undefined) k.expires_at = exp.value;
        k.updated_at = nowIso();
        if (!k.active) dropSessionsForKey(k.key);
        save();
        return sendJson(res, 200, { ok: true, key: publicKey(k) });
      }
      if (req.method === 'DELETE' && !m[2]) {
        db.keys = db.keys.filter(x => x !== k);
        dropSessionsForKey(k.key);
        save();
        return sendJson(res, 200, { ok: true });
      }
    }

    return sendJson(res, 404, { ok: false, message: 'not found' });
  }

  if (p.startsWith('/api/')) return sendJson(res, 404, { ok: false, message: 'not found' });
  serveStatic(res, p);
});

initDb().then(() => {
  initSigningKey();
  server.listen(PORT, HOST, () => {
    console.log(`Zutech License Panel v${VERSION} listening on http://${HOST}:${PORT} (storage: ${mongoCol ? 'mongodb' : 'file'})`);
    console.log(`Panel: http://localhost:${PORT}/`);
    console.log(`Verify: http://localhost:${PORT}/api/verify?key=KEY&device=DEVICE_ID`);
    if (ADMIN_PASSWORD === 'admin123') console.warn('WARNING: ADMIN_PASSWORD is still the default "admin123" — change it before publishing!');
    if (!MONGODB_URI) console.warn('WARNING: MONGODB_URI is not set — keys are stored in a local JSON file, which is ephemeral on free hosts. Set MONGODB_URI for permanent storage.');
    if (!API_SECRET) console.warn('TIP: API_SECRET is not set — the verify endpoint is open to anyone who knows a key. Set API_SECRET and send it as X-API-Key from your app.');
    console.log('V2 (native .so): GET /api/v2/public-key | POST /api/v2/challenge -> /api/v2/session -> /api/v2/payload');
    console.warn('WARNING: legacy /api/verify returns a plain boolean — a patched client can forge it. NEVER rely on it for the .so loader; use v2 signed tokens only.');
    if (!getPayloadMeta()) console.warn('TIP: no mod payload uploaded yet — upload it from the panel (Payload card) so v2 clients can download it encrypted per-device. Payload + signing key live in ' + DATA_DIR + ' — back them up / use a persistent disk.');
  });
}).catch(e => { console.error('Failed to start:', e.message); process.exit(1); });
