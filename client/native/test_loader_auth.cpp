// Offline test for loader_auth.cpp — simulates the server side (sign token,
// wrap secret, encrypt payload) and checks the client helpers agree with it.
// Build & run (Linux/Termux):
//   g++ -std=c++17 -O2 -o test_loader_auth test_loader_auth.cpp loader_auth.cpp -lcrypto
//   ./test_loader_auth
#include "loader_auth.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace zutechv2;

static int failures = 0;
static void check(bool cond, const char* msg) {
    std::printf("%s: %s\n", cond ? "PASS" : "FAIL", msg);
    if (!cond) failures++;
}

static std::string b64url_enc(const unsigned char* data, size_t len) {
    std::string s;
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0;
    while (i + 3 <= len) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]);
        s.push_back(T[(v >> 6) & 63]); s.push_back(T[v & 63]);
        i += 3;
    }
    if (len - i == 1) { unsigned v = data[i] << 16; s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]); }
    if (len - i == 2) { unsigned v = (data[i] << 16) | (data[i + 1] << 8); s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]); s.push_back(T[(v >> 6) & 63]); }
    return s;
}

static void raw_pub(EVP_PKEY* pkey, unsigned char out[32]) {
    size_t len = 32;
    EVP_PKEY_get_raw_public_key(pkey, out, &len);
}

static bool aes_gcm_encrypt(const std::vector<unsigned char>& key,
                            const std::vector<unsigned char>& pt,
                            const std::string& aad,
                            std::vector<unsigned char>& nonceOut,
                            std::vector<unsigned char>& ctOut,
                            std::vector<unsigned char>& tagOut) {
    nonceOut.assign(12, 0);
    if (RAND_bytes(nonceOut.data(), 12) != 1) return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    ctOut.assign(pt.size(), 0);
    tagOut.assign(16, 0);
    int len = 0, total = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonceOut.data()) == 1;
    if (ok && !aad.empty())
        ok = EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(aad.data()), (int)aad.size()) == 1;
    if (ok) ok = EVP_EncryptUpdate(ctx, ctOut.data(), &len, pt.data(), (int)pt.size()) == 1;
    if (ok) { total = len; ok = EVP_EncryptFinal_ex(ctx, ctOut.data() + total, &len) == 1; }
    if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tagOut.data()) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// Server-side: encrypt `pt` to device pub with a fresh ephemeral (same recipe as server.js).
static bool server_wrap_or_encrypt(const unsigned char devicePubRaw[32],
                                   const std::vector<unsigned char>& pt,
                                   const std::string& info,
                                   const std::string& aad,
                                   std::string& ephPubB64, std::string& nonceB64,
                                   std::string& ctB64, std::string& tagB64) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    EVP_PKEY* eph = nullptr;
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 || EVP_PKEY_keygen(kctx, &eph) != 1) return false;
    EVP_PKEY_CTX_free(kctx);
    unsigned char ephPub[32]; raw_pub(eph, ephPub);
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, devicePubRaw, 32);
    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new(eph, nullptr);
    std::vector<unsigned char> shared(32); size_t slen = 32;
    bool ok = peer && dctx && EVP_PKEY_derive_init(dctx) == 1 &&
              EVP_PKEY_derive_set_peer(dctx, peer) == 1 &&
              EVP_PKEY_derive(dctx, shared.data(), &slen) == 1;
    EVP_PKEY_CTX_free(dctx); EVP_PKEY_free(peer); EVP_PKEY_free(eph);
    if (!ok) return false;
    std::vector<unsigned char> salt(ephPub, ephPub + 32), key;
    if (!hkdf256_32(shared, salt, info, key)) return false;
    std::vector<unsigned char> nonce, ct, tag;
    if (!aes_gcm_encrypt(key, pt, aad, nonce, ct, tag)) return false;
    ephPubB64 = b64url_enc(ephPub, 32);
    nonceB64 = b64url_enc(nonce.data(), nonce.size());
    ctB64 = b64url_enc(ct.data(), ct.size());
    tagB64 = b64url_enc(tag.data(), tag.size());
    return true;
}

int main() {
    // --- Server Ed25519 keypair + signed token ---
    EVP_PKEY_CTX* sctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    EVP_PKEY* srvPriv = nullptr;
    bool keygenOk = sctx && EVP_PKEY_keygen_init(sctx) == 1 && EVP_PKEY_keygen(sctx, &srvPriv) == 1;
    EVP_PKEY_CTX_free(sctx);
    check(keygenOk, "server Ed25519 keygen");
    if (!keygenOk) return 1;
    unsigned char srvPub[32]; raw_pub(srvPriv, srvPub);
    std::string srvPubB64 = b64url_enc(srvPub, 32);

    const std::string jti = "test-jti-123";
    std::string payloadJson = "{\"v\":2,\"jti\":\"" + jti + "\",\"exp\":9999999999}";
    std::string input = b64url_enc(reinterpret_cast<const unsigned char*>("{\"alg\":\"Ed25519\",\"typ\":\"ZUTECH2\"}"), 31) + "." +
                        b64url_enc(reinterpret_cast<const unsigned char*>(payloadJson.data()), payloadJson.size());
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    unsigned char sig[64]; size_t sigLen = sizeof(sig);
    bool signOk = EVP_DigestSignInit(mctx, nullptr, nullptr, nullptr, srvPriv) == 1 &&
                  EVP_DigestSign(mctx, sig, &sigLen, reinterpret_cast<const unsigned char*>(input.data()), input.size()) == 1;
    EVP_MD_CTX_free(mctx);
    check(signOk, "server signs token");
    std::string token = input + "." + b64url_enc(sig, sigLen);

    std::string gotPayload;
    check(verify_zutech2_token(token, srvPubB64, gotPayload) && gotPayload == payloadJson,
          "client verifies token signature");

    std::string tampered = token;
    tampered[tampered.size() - 3] = (tampered[tampered.size() - 3] == 'A' ? 'B' : 'A');
    std::string dummy;
    check(!verify_zutech2_token(tampered, srvPubB64, dummy), "tampered token REJECTED");

    // --- Device keypair + wrapped session secret ---
    std::string devPrivB64, devPubB64;
    check(generate_x25519_keypair(devPrivB64, devPubB64), "device X25519 keygen");
    unsigned char devPubRaw[32];
    { std::vector<unsigned char> v; b64url_decode(devPubB64, v); std::memcpy(devPubRaw, v.data(), 32); }

    std::vector<unsigned char> sessionSecret(32, 0x42);
    std::string ephB64, nonceB64, ctB64, tagB64;
    check(server_wrap_or_encrypt(devPubRaw, sessionSecret, "zutech-v2-session-wrap", jti, ephB64, nonceB64, ctB64, tagB64),
          "server wraps session secret");
    std::vector<unsigned char> unwrapped;
    check(unwrap_secret(devPrivB64, ephB64, nonceB64, ctB64, tagB64, jti, unwrapped) && unwrapped == sessionSecret,
          "device unwraps session secret");

    // Wrong device must fail
    std::string otherPrivB64, otherPubB64;
    generate_x25519_keypair(otherPrivB64, otherPubB64);
    std::vector<unsigned char> bad;
    check(!unwrap_secret(otherPrivB64, ephB64, nonceB64, ctB64, tagB64, jti, bad),
          "wrong device CANNOT unwrap");

    // --- Payload decrypt ---
    std::string fakeSo = "FAKE-MOD-SO-CONTENT-for-native-test";
    std::vector<unsigned char> pt(fakeSo.begin(), fakeSo.end());
    std::string eph2, n2, c2, t2;
    check(server_wrap_or_encrypt(devPubRaw, pt, "zutech-v2-payload", jti, eph2, n2, c2, t2),
          "server encrypts payload per-device");
    std::vector<unsigned char> dec;
    bool decOk = decrypt_payload_for_device(devPrivB64, eph2, n2, c2, t2, jti, dec);
    check(decOk && dec == pt, "device decrypts payload");
    check(decOk && sha256_hex(dec).size() == 64, "sha256 helper works");

    // --- HMAC proof ---
    std::string proof = hmac_sha256_hex(sessionSecret, "payload:nonce123." + jti);
    check(proof.size() == 64 && proof_equal(proof, proof) && !proof_equal(proof, proof + "0"),
          "HMAC proof helpers work");

    EVP_PKEY_free(srvPriv);
    std::printf(failures == 0 ? "\nALL NATIVE TESTS PASSED\n" : "\n%d FAILURES\n", failures);
    return failures == 0 ? 0 : 1;
}
