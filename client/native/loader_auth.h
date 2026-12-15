#pragma once
// Zutech Panel V2 — native (.so) loader authentication helpers (OpenSSL).
//
// WHY THIS EXISTS: the old /api/verify returned {"valid": true} and the client
// branched on that boolean. Anyone can patch that branch (or fake the server)
// and the "check" is gone. V2 removes the boolean as a trust root:
//   1. Server signs a short-lived token with Ed25519 -> verify_zutech2_token().
//      A fake/MITM server cannot forge it without the server private key.
//   2. Session secret + mod payload are encrypted to THIS device's X25519 key.
//      Patching the login screen gives the attacker nothing usable.
//   3. Server re-checks the license on every payload/refresh call, so a key
//      disabled in the panel stops working immediately.
//
// INTEGRATION ORDER (do not reorder!):
//   a. Generate/load device X25519 keypair (generate_x25519_keypair once,
//      store private key on-device only — obfuscated / Keystore-backed file).
//   b. POST /api/v2/challenge -> nonce
//   c. POST /api/v2/session   -> token + wrap{}
//   d. FIRST verify_zutech2_token(token, EMBEDDED_SERVER_PUBKEY_RAW_B64URL, payload)
//      Only AFTER the signature passes may you read exp/jti from payload.
//   e. unwrap_secret() with device private key -> session secret (memory only)
//   f. For payload: fresh challenge, proof = hmac_hex(secret,"payload:<nonce>.<jti>")
//      POST /api/v2/payload (Bearer token, X-Session-Proof: proof)
//   g. decrypt_payload_for_device() -> write to private temp file -> dlopen()
//      -> wipe plaintext buffer. NEVER branch to "load mod" on a bool alone.
//
// Embed the server public key (from GET /api/v2/public-key ->
// public_key_raw_b64url) as a string constant in your loader. If you rotate
// the server signing key you must ship a loader update with the new key.
//
// Requires: OpenSSL 3.x (-lcrypto). Android: link the OpenSSL build your
// project already uses (most NDK mod loaders bundle it).

#include <string>
#include <vector>

namespace zutechv2 {

// Decode base64url (no padding required) into bytes.
bool b64url_decode(const std::string& in, std::vector<unsigned char>& out);

// Hex SHA-256 of data.
std::string sha256_hex(const unsigned char* data, size_t len);
inline std::string sha256_hex(const std::vector<unsigned char>& v) { return sha256_hex(v.data(), v.size()); }
inline std::string sha256_hex(const std::string& s) { return sha256_hex(reinterpret_cast<const unsigned char*>(s.data()), s.size()); }

// Verify an ZUTECH2 token: base64url(header).base64url(payload).base64url(sig)
// serverPubRawB64url = raw 32-byte Ed25519 public key, base64url-encoded.
// On success returns true and payloadJsonOut = decoded payload JSON string.
bool verify_zutech2_token(const std::string& token,
                        const std::string& serverPubRawB64url,
                        std::string& payloadJsonOut);

// Generate a device X25519 keypair. Outputs are raw 32-byte keys, base64url.
// Store the PRIVATE key only on the device. Send only the public key.
bool generate_x25519_keypair(std::string& privRawB64urlOut,
                             std::string& pubRawB64urlOut);

// X25519 ECDH: shared secret from my raw private key + peer raw public key.
bool x25519_shared(const std::vector<unsigned char>& myPrivRaw,
                   const std::vector<unsigned char>& peerPubRaw,
                   std::vector<unsigned char>& sharedOut);

// HKDF-SHA256, 32-byte output (matches the server and the Node test client).
bool hkdf256_32(const std::vector<unsigned char>& ikm,
                const std::vector<unsigned char>& salt,
                const std::string& info,
                std::vector<unsigned char>& out32);

// AES-256-GCM decrypt. aad may be empty.
bool aes256gcm_decrypt(const std::vector<unsigned char>& key32,
                       const std::vector<unsigned char>& nonce12,
                       const std::vector<unsigned char>& ciphertext,
                       const std::vector<unsigned char>& tag16,
                       const std::string& aad,
                       std::vector<unsigned char>& plaintextOut);

// Unwrap the session secret from /api/v2/session's "wrap" object.
// info string is fixed by the protocol: "zutech-v2-session-wrap", aad = token jti.
bool unwrap_secret(const std::string& devicePrivRawB64url,
                   const std::string& ephemeralPubB64url,
                   const std::string& nonceB64url,
                   const std::string& ciphertextB64url,
                   const std::string& tagB64url,
                   const std::string& aadJti,
                   std::vector<unsigned char>& secretOut);

// Decrypt a /api/v2/payload response for this device.
// info is fixed by the protocol: "zutech-v2-payload", aad = token jti (response field "aad").
bool decrypt_payload_for_device(const std::string& devicePrivRawB64url,
                                const std::string& ephemeralPubB64url,
                                const std::string& nonceB64url,
                                const std::string& ciphertextB64url,
                                const std::string& tagB64url,
                                const std::string& aad,
                                std::vector<unsigned char>& plaintextOut);

// HMAC-SHA256 hex — used for X-Session-Proof headers.
std::string hmac_sha256_hex(const std::vector<unsigned char>& secret,
                            const std::string& message);

// Constant-time-ish equality for hex proofs.
bool proof_equal(const std::string& a, const std::string& b);

} // namespace zutechv2
