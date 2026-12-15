// Zutech Panel V2 — native (.so) loader authentication helpers (OpenSSL 3).
// See loader_auth.h for the integration order and protocol notes.
#include "loader_auth.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>

#include <cstring>

namespace zutechv2 {

bool b64url_decode(const std::string& in, std::vector<unsigned char>& out) {
    out.clear();
    std::string s;
    s.reserve(in.size() + 4);
    for (char c : in) {
        if (c == '-') s.push_back('+');
        else if (c == '_') s.push_back('/');
        else s.push_back(c);
    }
    while (s.size() % 4) s.push_back('=');
    std::vector<unsigned char> tmp((s.size() * 3) / 4 + 4);
    int len = EVP_DecodeBlock(tmp.data(), reinterpret_cast<const unsigned char*>(s.data()), (int)s.size());
    if (len < 0) return false;
    // Strip padding bytes counted by EVP_DecodeBlock.
    int pad = 0;
    if (!s.empty() && s.back() == '=') pad++;
    if (s.size() >= 2 && s[s.size() - 2] == '=') pad++;
    len -= pad;
    if (len < 0) return false;
    tmp.resize((size_t)len);
    out = tmp;
    return true;
}

static std::string b64url_encode(const unsigned char* data, size_t len) {
    std::string s;
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0;
    while (i + 3 <= len) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]);
        s.push_back(T[(v >> 6) & 63]); s.push_back(T[v & 63]);
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        unsigned v = data[i] << 16;
        s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]);
    } else if (rem == 2) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8);
        s.push_back(T[(v >> 18) & 63]); s.push_back(T[(v >> 12) & 63]); s.push_back(T[(v >> 6) & 63]);
    }
    return s;
}

std::string sha256_hex(const unsigned char* data, size_t len) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(data, len, digest);
    static const char* H = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        out.push_back(H[digest[i] >> 4]); out.push_back(H[digest[i] & 15]);
    }
    return out;
}

bool verify_zutech2_token(const std::string& token,
                        const std::string& serverPubRawB64url,
                        std::string& payloadJsonOut) {
    // Split header.payload.signature
    size_t d1 = token.find('.');
    if (d1 == std::string::npos) return false;
    size_t d2 = token.find('.', d1 + 1);
    if (d2 == std::string::npos) return false;
    if (token.find('.', d2 + 1) != std::string::npos) return false;
    std::string input = token.substr(0, d2);
    std::string sigPart = token.substr(d2 + 1);

    std::vector<unsigned char> pubRaw, sig;
    if (!b64url_decode(serverPubRawB64url, pubRaw) || pubRaw.size() != 32) return false;
    if (!b64url_decode(sigPart, sig) || sig.size() != 64) return false;

    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pubRaw.data(), pubRaw.size());
    if (!pkey) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = false;
    if (ctx) {
        if (EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1) {
            int r = EVP_DigestVerify(ctx, sig.data(), sig.size(),
                                     reinterpret_cast<const unsigned char*>(input.data()), input.size());
            ok = (r == 1);
        }
        EVP_MD_CTX_free(ctx);
    }
    EVP_PKEY_free(pkey);
    if (!ok) return false;

    // Signature passed — only now is it safe to look at the payload.
    std::vector<unsigned char> payloadBytes;
    if (!b64url_decode(token.substr(d1 + 1, d2 - d1 - 1), payloadBytes)) return false;
    payloadJsonOut.assign(payloadBytes.begin(), payloadBytes.end());
    return true;
}

bool generate_x25519_keypair(std::string& privRawB64urlOut,
                             std::string& pubRawB64urlOut) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!ctx) return false;
    EVP_PKEY* pkey = nullptr;
    bool ok = EVP_PKEY_keygen_init(ctx) == 1 &&
              EVP_PKEY_keygen(ctx, &pkey) == 1 && pkey != nullptr;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return false;
    unsigned char priv[32], pub[32];
    size_t plen = sizeof(priv), ulen = sizeof(pub);
    ok = EVP_PKEY_get_raw_private_key(pkey, priv, &plen) == 1 && plen == 32 &&
         EVP_PKEY_get_raw_public_key(pkey, pub, &ulen) == 1 && ulen == 32;
    EVP_PKEY_free(pkey);
    if (!ok) return false;
    privRawB64urlOut = b64url_encode(priv, 32);
    pubRawB64urlOut = b64url_encode(pub, 32);
    OPENSSL_cleanse(priv, sizeof(priv));
    return true;
}

bool x25519_shared(const std::vector<unsigned char>& myPrivRaw,
                   const std::vector<unsigned char>& peerPubRaw,
                   std::vector<unsigned char>& sharedOut) {
    if (myPrivRaw.size() != 32 || peerPubRaw.size() != 32) return false;
    EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, myPrivRaw.data(), myPrivRaw.size());
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peerPubRaw.data(), peerPubRaw.size());
    if (!priv || !peer) { EVP_PKEY_free(priv); EVP_PKEY_free(peer); return false; }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    bool ok = false;
    size_t slen = 0;
    if (ctx && EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
        EVP_PKEY_derive(ctx, nullptr, &slen) == 1 && slen > 0) {
        sharedOut.assign(slen, 0);
        ok = EVP_PKEY_derive(ctx, sharedOut.data(), &slen) == 1;
        if (ok) sharedOut.resize(slen);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    return ok;
}

bool hkdf256_32(const std::vector<unsigned char>& ikm,
                const std::vector<unsigned char>& salt,
                const std::string& info,
                std::vector<unsigned char>& out32) {
    // RFC 5869: PRK = HMAC(salt, IKM); OKM = HMAC(PRK, info || 0x01) for 32 bytes.
    std::vector<unsigned char> zeroSalt(32, 0);
    const unsigned char* saltPtr = salt.empty() ? zeroSalt.data() : salt.data();
    size_t saltLen = salt.empty() ? zeroSalt.size() : salt.size();
    unsigned char prk[32];
    unsigned int prkLen = 0;
    if (!HMAC(EVP_sha256(), saltPtr, (int)saltLen, ikm.data(), ikm.size(), prk, &prkLen) || prkLen != 32) return false;
    std::vector<unsigned char> t;
    t.reserve(info.size() + 1);
    t.insert(t.end(), info.begin(), info.end());
    t.push_back(0x01);
    unsigned char okm[32];
    unsigned int okmLen = 0;
    if (!HMAC(EVP_sha256(), prk, 32, t.data(), t.size(), okm, &okmLen) || okmLen != 32) return false;
    out32.assign(okm, okm + 32);
    return true;
}

bool aes256gcm_decrypt(const std::vector<unsigned char>& key32,
                       const std::vector<unsigned char>& nonce12,
                       const std::vector<unsigned char>& ciphertext,
                       const std::vector<unsigned char>& tag16,
                       const std::string& aad,
                       std::vector<unsigned char>& plaintextOut) {
    if (key32.size() != 32 || nonce12.size() != 12 || tag16.size() != 16) return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int len = 0;
    plaintextOut.assign(ciphertext.size(), 0);
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce12.size(), nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key32.data(), nonce12.data()) == 1) {
        ok = true;
        if (!aad.empty()) {
            if (EVP_DecryptUpdate(ctx, nullptr, &len,
                                  reinterpret_cast<const unsigned char*>(aad.data()), (int)aad.size()) != 1) ok = false;
        }
        if (ok && EVP_DecryptUpdate(ctx, plaintextOut.data(), &len, ciphertext.data(), (int)ciphertext.size()) == 1) {
            int total = len;
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag16.size(),
                                    const_cast<unsigned char*>(tag16.data())) == 1 &&
                EVP_DecryptFinal_ex(ctx, plaintextOut.data() + total, &len) == 1) {
                plaintextOut.resize((size_t)(total + len));
            } else ok = false;
        } else ok = false;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static bool ecdh_hkdf_aes_decrypt(const std::string& myPrivB64,
                                  const std::string& peerPubB64,
                                  const std::string& nonceB64,
                                  const std::string& ctB64,
                                  const std::string& tagB64,
                                  const std::string& info,
                                  const std::string& aad,
                                  std::vector<unsigned char>& out) {
    std::vector<unsigned char> priv, peerPub, shared, key, nonce, ct, tag;
    if (!b64url_decode(myPrivB64, priv) || !b64url_decode(peerPubB64, peerPub) ||
        !b64url_decode(nonceB64, nonce) || !b64url_decode(ctB64, ct) ||
        !b64url_decode(tagB64, tag)) return false;
    if (!x25519_shared(priv, peerPub, shared)) return false;
    if (!hkdf256_32(shared, peerPub /* salt = ephemeral/server pub raw */, info, key)) return false;
    return aes256gcm_decrypt(key, nonce, ct, tag, aad, out);
}

bool unwrap_secret(const std::string& devicePrivRawB64url,
                   const std::string& ephemeralPubB64url,
                   const std::string& nonceB64url,
                   const std::string& ciphertextB64url,
                   const std::string& tagB64url,
                   const std::string& aadJti,
                   std::vector<unsigned char>& secretOut) {
    return ecdh_hkdf_aes_decrypt(devicePrivRawB64url, ephemeralPubB64url, nonceB64url,
                                 ciphertextB64url, tagB64url,
                                 "zutech-v2-session-wrap", aadJti, secretOut);
}

bool decrypt_payload_for_device(const std::string& devicePrivRawB64url,
                                const std::string& ephemeralPubB64url,
                                const std::string& nonceB64url,
                                const std::string& ciphertextB64url,
                                const std::string& tagB64url,
                                const std::string& aad,
                                std::vector<unsigned char>& plaintextOut) {
    return ecdh_hkdf_aes_decrypt(devicePrivRawB64url, ephemeralPubB64url, nonceB64url,
                                 ciphertextB64url, tagB64url,
                                 "zutech-v2-payload", aad, plaintextOut);
}

std::string hmac_sha256_hex(const std::vector<unsigned char>& secret,
                            const std::string& message) {
    unsigned char mac[32];
    unsigned int macLen = 0;
    HMAC(EVP_sha256(), secret.data(), (int)secret.size(),
         reinterpret_cast<const unsigned char*>(message.data()), message.size(), mac, &macLen);
    static const char* H = "0123456789abcdef";
    std::string out;
    for (unsigned int i = 0; i < macLen; i++) {
        out.push_back(H[mac[i] >> 4]); out.push_back(H[mac[i] & 15]);
    }
    return out;
}

bool proof_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

} // namespace zutechv2
