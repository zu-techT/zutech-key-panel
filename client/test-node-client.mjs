// Zutech Panel V2 — reference TEST client (simulates the native .so loader flow in Node).
// This proves the protocol end-to-end. Your real loader (.so) must do the SAME steps
// in C++ — see client/native/loader_auth.h for the OpenSSL implementation.
//
// Flow:
//   1. Generate device X25519 keypair (in the real loader: generate once, store the
//      private key ONLY on the device, obfuscated / Android Keystore where possible).
//   2. GET  /api/v2/challenge            -> nonce
//   3. POST /api/v2/session {key,hwid,device_pub,nonce}
//        -> signed Ed25519 token (verify it! never trust fields before signature check)
//           + session secret WRAPPED to our device_pub (only our private key can unwrap)
//   4. POST /api/v2/payload  (Bearer token + X-Session-Proof = HMAC(secret,"payload:<nonce>.<jti>"))
//        -> payload re-encrypted fresh for THIS device (X25519 ECDH + HKDF + AES-256-GCM)
//   5. Decrypt, check sha256, THEN dlopen. Refresh token before it expires (10 min).
//
// Usage (server must be running):
//   ADMIN_PASSWORD=yourpass node client/test-node-client.mjs [baseUrl] [licenseKey]
// Env: BASE_URL, ADMIN_PASSWORD (for the auto upload/create steps), LICENSE_KEY

import crypto from 'node:crypto';

const BASE = (process.argv[2] || process.env.BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
let LICENSE = process.argv[3] || process.env.LICENSE_KEY || '';
const HWID = process.env.HWID || 'TESTDEVICE-' + crypto.randomBytes(4).toString('hex');

const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');
const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
function hkdf32(shared, salt, info) { return Buffer.from(crypto.hkdfSync('sha256', shared, salt, info, 32)); }
function aesGcmDecrypt(key, nonce, ct, tag, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  if (aad) d.setAAD(Buffer.from(String(aad)));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
function rawPub(keyObj) { const der = keyObj.export({ type: 'spki', format: 'der' }); return Buffer.from(der).subarray(der.length - 32); }
function pubFromRaw(raw) {
  return crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), raw]), format: 'der', type: 'spki' });
}
async function j(method, path, body, headers = {}) {
  const hdrs = { 'Content-Type': 'application/json', ...headers };
  if (process.env.API_SECRET) hdrs['X-API-Key'] = process.env.API_SECRET;
  const r = await fetch(BASE + path, {
    method,
    headers: hdrs,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { throw new Error(path + ' non-JSON: ' + text.slice(0, 200)); }
  return { status: r.status, data };
}
function assert(cond, msg) { if (!cond) { console.error('FAIL:', msg); process.exit(1); } console.log('PASS:', msg); }

// --- 0. Device keypair (real loader: persist private key on-device, never send it) ---
const dev = crypto.generateKeyPairSync('x25519');
const devPubRaw = rawPub(dev.publicKey);
const devPubB64 = b64u(devPubRaw);

// --- 1. Admin: login, create license, upload a fake payload .so ---
const login = await j('POST', '/api/admin/login', { password: ADMIN_PASSWORD });
assert(login.data.ok && login.data.token, 'admin login');
const AH = { Authorization: 'Bearer ' + login.data.token };
if (!LICENSE) {
  LICENSE = 'V2TEST_' + crypto.randomBytes(3).toString('hex').toUpperCase();
  const c = await j('POST', '/api/admin/keys', { key: LICENSE, max_devices: 1, days: 30 }, AH);
  assert(c.data.ok, 'create license ' + LICENSE);
}
const FAKE_SO = Buffer.from('FAKE-MOD-SO-BINARY-CONTENT-zutech-v2-test-payload-' + crypto.randomBytes(64).toString('hex'));
{
  const r = await fetch(BASE + '/api/admin/payload', { method: 'POST', headers: { ...AH, 'X-Filename': encodeURIComponent('mod.so') }, body: FAKE_SO });
  const d = await r.json();
  assert(d.ok, 'upload payload (encrypted at rest on server)');
}

// --- 2. Challenge ---
const ch1 = await j('POST', '/api/v2/challenge', {});
assert(ch1.data.nonce, 'challenge issued');

// --- 3. Session: signed token + wrapped secret ---
const ses = await j('POST', '/api/v2/session', { key: LICENSE, hwid: HWID, device_pub: devPubB64, nonce: ch1.data.nonce });
assert(ses.data.success && ses.data.token && ses.data.wrap, 'v2 session issued: ' + (ses.data.message || ''));

// 3a. VERIFY the Ed25519 signature with the server public key (fetch it like the .so embeds it)
const pk = await j('GET', '/api/v2/public-key');
assert(pk.data.public_key_raw_b64url, 'fetch server public key, fingerprint=' + pk.data.fingerprint);
{
  const [h, p, s] = ses.data.token.split('.');
  const srvPub = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), fromB64u(pk.data.public_key_raw_b64url)]), format: 'der', type: 'spki' });
  const ok = crypto.verify(null, Buffer.from(h + '.' + p), srvPub, fromB64u(s));
  assert(ok, 'token Ed25519 signature VALID (fake server / MITM cannot forge this)');
  const payload = JSON.parse(fromB64u(p).toString('utf8'));
  assert(payload.exp * 1000 > Date.now(), 'token not expired');
  var JTI = payload.jti;
}

// 3b. Unwrap session secret — only THIS device's private key can do it
const sessionSecret = (() => {
  const ephPubRaw = fromB64u(ses.data.wrap.ephemeral_pub);
  const shared = crypto.diffieHellman({ privateKey: dev.privateKey, publicKey: pubFromRaw(ephPubRaw) });
  const key = hkdf32(shared, ephPubRaw, 'zutech-v2-session-wrap');
  return aesGcmDecrypt(key, fromB64u(ses.data.wrap.nonce), fromB64u(ses.data.wrap.ciphertext), fromB64u(ses.data.wrap.tag), JTI);
})();
assert(sessionSecret.length === 32, 'session secret unwrapped with device private key');

// --- 4. Payload download with HMAC proof ---
async function downloadPayload(label) {
  const ch = await j('POST', '/api/v2/challenge', {});
  const proof = crypto.createHmac('sha256', sessionSecret).update('payload:' + ch.data.nonce + '.' + JTI).digest('hex');
  return j('POST', '/api/v2/payload', { nonce: ch.data.nonce }, { Authorization: 'Bearer ' + ses.data.token, 'X-Session-Proof': proof });
}
const dl = await downloadPayload();
assert(dl.data.success && dl.data.ciphertext, 'payload downloaded (encrypted per-device)');

const plain = (() => {
  const ephPubRaw = fromB64u(dl.data.ephemeral_pub);
  const shared = crypto.diffieHellman({ privateKey: dev.privateKey, publicKey: pubFromRaw(ephPubRaw) });
  const key = hkdf32(shared, ephPubRaw, 'zutech-v2-payload');
  return aesGcmDecrypt(key, fromB64u(dl.data.nonce), fromB64u(dl.data.ciphertext), fromB64u(dl.data.tag), dl.data.aad);
})();
assert(sha256hex(plain) === dl.data.sha256, 'decrypted payload sha256 matches');
assert(plain.equals(FAKE_SO), 'decrypted payload == uploaded mod file');

// --- 5. Crack simulations (these MUST all fail) ---
// 5a. Tampered token (attacker flips a character to fake "valid")
{
  const ch = await j('POST', '/api/v2/challenge', {});
  const proof = crypto.createHmac('sha256', sessionSecret).update('payload:' + ch.data.nonce + '.' + JTI).digest('hex');
  const fake = ses.data.token.slice(0, -2) + 'AA';
  const r = await j('POST', '/api/v2/payload', { nonce: ch.data.nonce }, { Authorization: 'Bearer ' + fake, 'X-Session-Proof': proof });
  assert(r.status === 401, 'tampered token rejected (HTTP ' + r.status + ')');
}
// 5b. No token at all (patched client that just calls payload)
{
  const ch = await j('POST', '/api/v2/challenge', {});
  const r = await j('POST', '/api/v2/payload', { nonce: ch.data.nonce }, {});
  assert(r.status === 401, 'no-token payload request rejected');
}
// 5c. Wrong device key trying to unwrap (another device's private key)
{
  const other = crypto.generateKeyPairSync('x25519');
  let ok = false;
  try {
    const ephPubRaw = fromB64u(ses.data.wrap.ephemeral_pub);
    const shared = crypto.diffieHellman({ privateKey: other.privateKey, publicKey: pubFromRaw(ephPubRaw) });
    const key = hkdf32(shared, ephPubRaw, 'zutech-v2-session-wrap');
    aesGcmDecrypt(key, fromB64u(ses.data.wrap.nonce), fromB64u(ses.data.wrap.ciphertext), fromB64u(ses.data.wrap.tag), JTI);
    ok = true;
  } catch { ok = false; }
  assert(!ok, 'wrong device private key CANNOT unwrap session secret');
}
// 5d. Second device with same HWID but different keypair -> mismatch
{
  const ch = await j('POST', '/api/v2/challenge', {});
  const r = await j('POST', '/api/v2/session', { key: LICENSE, hwid: HWID, device_pub: b64u(rawPub(crypto.generateKeyPairSync('x25519').publicKey)), nonce: ch.data.nonce });
  assert(r.data.status === 'device_key_mismatch', 'different device keypair for same HWID rejected');
}

console.log('\nALL V2 TESTS PASSED — license:', LICENSE, 'hwid:', HWID);
console.log('Note: in the real .so loader, decrypt the payload to a private temp file and dlopen() it immediately; wipe the plaintext from memory right after.');
