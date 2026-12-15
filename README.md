# Zutech License Panel v2 — Native (.so) Loader ke liye Strong System

> **Pehle `SECURITY-V2-HINDI.md` padho** — usme poora design Hinglish me samjhaya hai, aur kya crack ho sakta hai / kya nahi, wo sach bhi likha hai.

## v1 se kya badla? (Sabse important)

|  | v1 (purana) | v2 (ye wala) |
|---|---|---|
| Verify response | `{"valid": true}` — ek boolean | **Ed25519 signed token** (10 min expiry) |
| Crack ka tareeka v1 pe | `valid=true` patch / fake server → **2 minute me bypass** | Fake server token forge **nahi** kar sakta (private key sirf server pe) |
| Mod file | Loader ke andar hi hoti thi | **Server se per-device encrypted download** — bina valid key ke mod file milti hi nahi |
| Device binding | Sirf HWID string (spoof easy) | HWID + **X25519 device keypair** — dusra device same HWID se bhi nahi ghus sakta |
| Key disable karne pe | Sirf agla verify fail | Panic: refresh + payload **turant band** (server har call pe re-check) |
| Panel | Keys manage | Keys + **Mod Payload upload card** (encrypted at rest) |

Purana `GET/POST /api/verify` backwards-compat ke liye abhi bhi hai, lekin
**native loader me usko bilkul mat use karo** — wo sirf purane apps ke liye legacy hai.

## Quick start

```bash
cd zutech-key-panel-v2
npm install
ADMIN_PASSWORD=ek-strong-password node server.js
# Panel: http://localhost:3000
```

Production (Render) ke liye `.env.example` wale saare variables set karo,
khaas taur par `LICENSE_PRIVATE_KEY` aur `PAYLOAD_MASTER_KEY` pehli baar se.
`render.yaml` me dono add kar diye hain.

## V2 Flow (loader ke andar ye steps honge)

```
1. Device keypair generate karo (ek baar) — private key sirf device pe rakho
2. POST /api/v2/challenge                      -> { nonce }
3. POST /api/v2/session {key, hwid, device_pub, nonce}
   -> { token (Ed25519-signed), wrap{...} }     // token VERIFY karo signature se pehle!
4. wrap unwrap karo device private key se       -> session secret (sirf memory me)
5. POST /api/v2/challenge -> nonce2
   POST /api/v2/payload  (Bearer token, X-Session-Proof: HMAC(secret,"payload:<nonce2>.<jti>"))
   -> mod file, is device ke liye fresh encrypted (X25519+HKDF+AES-256-GCM)
6. Decrypt -> sha256 check -> private temp file me likho -> dlopen -> buffer wipe
7. Token 10 min ka hai — expire hone se pehle POST /api/v2/refresh (usi HMAC proof ke saath purpose="refresh")
```

Ready reference code is repo me hai:

- `client/native/loader_auth.h` / `loader_auth.cpp` — C++ (OpenSSL) implementation, apne `.so` me copy karo
- `client/native/test_loader_auth.cpp` — offline test: `g++ -std=c++17 -O2 -o test_loader_auth test_loader_auth.cpp loader_auth.cpp -lcrypto && ./test_loader_auth`
- `client/test-node-client.mjs` — poora live flow test server ke against: `npm run test:client` (server chal raha ho)

## Server public key loader me daalna

`GET /api/v2/public-key` se `public_key_raw_b64url` lo aur apne loader me embed kar do
(`loader_auth.h` ke comments me exact jagah batayi hai). Server key rotate karo to loader update bhi bhej na padega — isiliye production se pehle key fix karke backup rakho.

## Files jo backup karni hain (nahi to sab khatam)

- `LICENSE_PRIVATE_KEY` (ya `data/license_private.pem`) — khoya to purane tokens invalid, naya public key loader update chahiye
- `PAYLOAD_MASTER_KEY` (ya `data/payload.key`) — khoya to uploaded mod payload hamesha ke liye gaya
- MongoDB URI / `data/keys.json` — license keys

Render free tier pe disk ephemeral hoti hai: v2 ke liye ya to env vars me dono keys
daal do (payload file phir bhi disk pe rahegi — upload dobara karna pad sakta hai
restart pe), ya persistent disk / VPS use karo. Ye `SECURITY-V2-HINDI.md` me detail me hai.
