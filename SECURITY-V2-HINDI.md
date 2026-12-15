# Sach baat pehle: "100% uncrackable" kuch nahi hota

Ye jhooth bolna aasan hoga ki "ab koi crack nahi kar payega". Sach ye hai:

**Jo cheez tumhare user ke phone me chalti hai, usko jad se (root) koi bhi
programmer nikaal sakta hai.** Agar mod ka poora code tumhare loader ke andar
hota, to cracker usko patch karke bina key ke chala sakta tha — bilkul waise
hi jaise purane loaders me `valid = true` patch ho jata tha.

Isliye v2 ne **question badal diya hai**:
- ❌ Purana sawal: "login check bypass hoga to kya hoga?" → mod chal jayega.
- ✅ V2 ka sawal: "login check bypass karne ke baad bhi asal mod file milegi?" → **Nahi.**

Mod file loader ke andar hoti hi nahi. Wo server pe encrypted padhi hai, aur
sirf tab tumhare device ke liye decrypt hoti hai jab server ko pakka pata ho ki:
key valid hai + key band nahi hui + ye wahi device hai jispe key bind hai.
Patch karke screen pe "Login Success" dikha lo — mod file phir bhi nahi milegi,
kyunki server ne bheji hi nahi, aur bheji bhi to dusre device ke liye bekaar hai.

Ek paid user apni valid key se file download karke aage share kar sakta hai —
ye har software me hota hai aur isko pura rokna namumkin hai. Lekin v2 me wo
file **ek specific device keypair se bandhi** hoti hai; aage dene wale ko wo
wahin se kholni padegi (jahan uska private key hai). Aur tum panel se us key ko
turant band karke aage ka saara download rok sakte ho.

---

# Purana system crack kyun hota tha (v1 ki kamzori)

Purana flow sirf ye tha: server ne bola `{"success": true, "valid": true}`
aur loader ne `if (valid) modChalao()` kar diya. Cracker ko teen aasan tareeke milte the:

1. **Patch:** APK/.so me wo `if` dhoond ke hamesha-true kar do. Bas.
2. **Fake server:** Apna server bana ke wahi `{"valid": true}` wapas bhej do
   (loader ko pata hi nahi chalta, kyunki jawab pe koi signature nahi tha).
3. **HWID spoof:** HWID sirf ek string thi (`ANDROID_ID` ka hash wagera) —
   badal lo, naya device ban gaya.

v2 teeno band karta hai: jawab Ed25519 se **sign** hota hai (fake server sign
nahi kar sakta), mod file server se encrypted aati hai (patch se file nahi
milti), aur device ek asli **keypair** se pehchana jata hai (string badalne se
nahi hota).

---

# V2 design — layer by layer

## Layer 1: Signed Token (Ed25519)
- Server ke paas ek Ed25519 private key hai jo **kabhi server se bahar nahi jati**.
- Login pe server 10-minute ka token deta hai: `header.payload.signature`.
- Payload me hai: key ka hash, HWID ka hash, device public key ka hash, expiry, `jti`.
- Loader token ko **pehle signature se verify** karta hai, phir payload padhta hai.
  Order ulta kiya to cracker apna payload ghusa dega — `loader_auth.h` me isiliye
  `verify_zutech2_token()` payload tabhi deta hai jab signature pass ho.

## Layer 2: Device Keypair (X25519)
- Pehli baar loader ek X25519 keypair banata hai. Private key device pe hi rehti hai
  (obfuscate karke file me, ya Android Keystore me rakho to aur achha).
- Public key server pe us HWID ke saath bind ho jati hai.
- Wahi HWID, doosri keypair → `device_key_mismatch`. Admin panel se devices reset
  karne par hi naya device jud sakta hai.

## Layer 3: Session Secret (wrapped)
- Server ek random session secret banata hai, usko **device public key se wrap**
  (encrypt) karke bhejta hai. Sirf sahi private key wala device khol sakta hai.
- Ye secret sirf memory me rehta hai, disk pe kabhi nahi likhna.

## Layer 4: Proof-of-Possession (HMAC)
- Har payload/refresh call pe loader ko ek fresh **nonce** lena padta hai, phir
  `HMAC(session_secret, "payload:<nonce>.<jti>")` bhej na padta hai.
- Nonce ek baar use hota hai (replay attack fail). Token chori ho bhi jaye to
  session secret ke bina proof nahi banega.

## Layer 5: Per-Device Encrypted Payload ⭐ (asli taqat yahan hai)
- Admin panel se mod file (`.so`) upload hoti hai → server pe **AES-256-GCM se
  encrypted** padhi rehti hai (`payload.enc`, master key `PAYLOAD_MASTER_KEY` se).
- Download pe server file ko **har baar fresh** us device ke liye encrypt karta hai:
  ephemeral X25519 → ECDH shared secret → HKDF → AES-256-GCM.
- Beech me koi pakde (MITM, proxy) to ciphertext bekaar hai. Doosre device pe bekaar hai.
- Loader decrypt karke private temp file me likhta hai, `dlopen` karta hai, buffer wipe.

## Layer 6: Live re-check (kill switch)
- Server har refresh/payload call pe DB me check karta hai: key active hai? expired to nahi?
- Panel se key disable/delete/reset karte hi sessions mar jate hain — chori hua token
  bhi 10 minute ke andar band. Purana system me band key sirf agle verify pe pakdi jati thi.

## Layer 7: Rate limits + purana protection
- Challenge/session 60/min, payload 30/min, login 10/min per IP.
- Optional `API_SECRET` ab bhi lag sakta hai (`X-API-Key` header) — lekin dhyaan do,
  ye loader me hardcode hota hai isliye nikala ja sakta hai. Isko asli suraksha mat samjho,
  asli suraksha upar wale layers hain.

---

# Loader (.so) me lagane ke steps

1. **Server key banao (ek baar, production se pehle):**
   ```bash
   openssl genpkey -algorithm ED25519 -out license_private.pem
   openssl rand -hex 32   # PAYLOAD_MASTER_KEY
   ```
   Dono ko Render env me daalo (`LICENSE_PRIVATE_KEY` me PEM ka poora text,
   `PAYLOAD_MASTER_KEY` me hex). Ya khaali chhodo to server `data/` me bana dega —
   lekin backup tumhari zimmedari hai, file gayi to sab gaya.

2. **Public key embed karo:** Server chala ke `GET /api/v2/public-key` se
   `public_key_raw_b64url` lo, `loader_auth.h` wali jagah string constant me daal do.

3. **C++ code copy karo:** `client/native/loader_auth.h` + `loader_auth.cpp` ko
   apne loader project me le jao, OpenSSL link karo. Networking (HTTP POST JSON)
   tumhare existing code se kar lo — crypto helpers ready hain.

4. **Flow lagao** (comments `loader_auth.h` me step-by-step hain):
   challenge → session → token verify → unwrap → proof ke saath payload → decrypt → dlopen.
   Token 10 min purana hone se pehle refresh karna mat bhoolna (8 min pe refresh rakho).

5. **Mod file upload karo:** Panel login → "Mod Payload" card → apni `mod.so` upload.
   Dhyaan do: loader me ab nakli/khaali .so rakho jisme sirf ye auth code ho.
   Asli mod server pe upload hoga.

6. **Test karo:** Pehle Node test client chalao (`npm run test:client`) — poora flow
   aur crack-simulations (tampered token, no-token, wrong device) wahi verify karta hai.
   Phir native test: `client/native/test_loader_auth.cpp` compile karke chalao.

---

# Ab bhi kya crack ho sakta hai? (imaandari wali list)

| Hamla | v2 me kya hoga |
|---|---|
| Login check patch karke "true" karna | **Bekaar.** Mod file server se aati hai, patch se nahi milti |
| Fake server bana ke valid jawab bhejna | **Fail.** Ed25519 signature verify hoga, nakli sign nahi ban sakta |
| MITM / proxy se traffic pakadna | **Fail.** Payload usi device ke liye encrypted hai jiska private key paas nahi |
| Dusre phone pe token/key copy karna | **Fail.** Device keypair mismatch — naya device jud nahi sakta |
| Chori hua token dusre server call pe | **Fail.** Session proof (HMAC) ke bina server jawab nahi deta; nonce replay bhi band |
| Key panel se band kar di | **Turant band.** Agla refresh/payload fail |
| Paid user file download karke share kare | ⚠️ **Ye ruk nahi sakta** (har software me hota hai). Lekin file uske device se bandhi hai, aur key band karke aage distribution rok sakte ho |
| Root phone pe memory se decrypted .so dump karna | ⚠️ **Ye bhi namumkin ko rokna hai.** Jo file phone pe chalegi, wo memory me khulegi. Expert dump kar sakta hai — isiliye key ki keemat + band karne ki taqat hi tumhara hathiyar hai |

**Matlab:** v2 "crack 2 minute me" wala system khatam karta hai. Ab crack karne wale
ko poora protocol todna padega jo cryptography pe tika hai — practically namumkin.
Jo bacha hai wo "ek kharidaar file aage de de" hai, uske liye per-key watermarking
(size/file me chhupa nishan) agla step ho sakta hai agar chahiye ho.

---

# Extra hardening jo tum khud loader me jod sakte ho (code me ready nahi, salah hai)

- **Package/signature check:** Loader verify kare ki app ka signing cert tumhari
  release key se match karta hai (cracker dobara sign karega to cert badalega).
- **Anti-debug / anti-Frida:** `ptrace` khud pe, aur common hook frameworks ki
  jaanch — ye sirf waqt kharidta hai, pakka rok nahi. Speed-breaker samjho.
- **Obfuscation:** `loader_auth.cpp` ke strings/info constants ko build time pe
  encrypt karke rakho; R8/OLLVM optionally.
- **Play Integrity API:** Agar Play Store build hai to device integrity token
  server pe verify karo. Sideload loaders me kaam nahi karta, isliye optional.
- **HTTPS pinning:** Certificate pin jod do — MITM aur mushkil hoga (lekin pin
  bypass hota hai, isiliye signature hi asli raksha hai, pin sirf dusri deewar).
- **HWID gehri karo:** Sirf `ANDROID_ID` nahi — model + serial-ish + Keystore
  fingerprint mila ke hash banao. Spoof mushkil hoga (lekin keypair binding
  zaten HWID se zyada mazboot hai).
- **Version exploit band:** Server purane loader version ko `session` dene se
  mana kare (force update). Abhi version field protocol me nahi hai — zaroorat
  pade to add kar sakte hain.
- **Har key pe alag plain payload watermark:** Download pe file ke end me license
  ka chhupa marker jodna (loader ignore kare aisi jagah) — leak trace karne ke liye.

---

# Files aur backup checklist

Backup karna **zaroori** hai, warna server restart pe sab ja sakta hai:

- [ ] `LICENSE_PRIVATE_KEY` (env ya `data/license_private.pem`) — **khoya = saare tokens invalid, loader update laa-na padega**
- [ ] `PAYLOAD_MASTER_KEY` (env ya `data/payload.key`) — **khoya = uploaded mod payload hamesha ke liye gaya**
- [ ] MongoDB connection / `data/keys.json` — license keys
- [ ] `data/payload.enc` + `data/payload.json` — encrypted mod file
- [ ] Panel backup export (JSON) — waqt-waqt pe lete raho

Render free tier pe disk restart pe saaf ho jati hai. Isliye:
- Keys env vars me daalo (restart-safe).
- Payload file ke liye ya to Render persistent disk use karo, ya restart ke baad
  panel se dobara upload kar do (keys env me hain to token system chalta rahega).
- Server restart hone pe saare live sessions mar jayenge — loader ko login flow
  khud dobara chalana chahiye (ye normal hai, refresh fail pe fresh session banao).
