// ck_crypto.h — the cryptography toolbox: randomness, key derivation, encryption, wiping.
//
// HOW THE PIECES FIT TOGETHER
// ---------------------------
// Everything secret in CardKey is protected by AES-256-GCM. GCM ("Galois/Counter Mode")
// does two jobs at once:
//   * it ENCRYPTS the data, so nobody can read it without the key, and
//   * it AUTHENTICATES it with a 16-byte "tag", so if even one bit of the file is changed
//     (or the key is wrong) decryption fails instead of returning garbage.
// GCM needs a 12-byte "nonce" (number used once). Reusing a nonce with the same key is
// catastrophic for GCM, so we make a fresh random nonce every single time we encrypt.
//
// A human password is not a key. We turn it into one with PBKDF2-HMAC-SHA256: it hashes
// the password together with a random "salt" tens of thousands of times. The salt means
// two vaults with the same password still get different keys, and the repetition makes
// every guess slow (about 1.5 s on the Cardputer), which is what stops brute force.
//
// Random numbers come from mbedtls' CTR-DRBG, a standard random generator, seeded at boot
// from the ESP32's true hardware noise source (see rngInitAtBoot).
//
// Nothing here is home-made crypto: all of it is mbedtls, which ships inside the ESP32
// Arduino core. This file just wraps it in small, hard-to-misuse functions.
#pragma once
#include <Arduino.h>

namespace ck {

constexpr size_t KEY_LEN   = 32;  // 256-bit keys (AES-256)
constexpr size_t SALT_LEN  = 16;  // 128-bit random salt per password-derived key
constexpr size_t NONCE_LEN = 12;  // the standard GCM nonce size
constexpr size_t TAG_LEN   = 16;  // GCM authentication tag
constexpr uint32_t DEFAULT_ITERATIONS = 30000;  // PBKDF2 rounds if the device hasn't been calibrated

// Call FIRST in setup(), before the display, speaker or microphone start.
// Collects true hardware entropy and seeds the random generator.
void rngInitAtBoot();

// Cryptographically secure random bytes (keys, salts, nonces, padding).
void randomBytes(uint8_t* out, size_t len);

// Uniform random number in [0, bound) without "modulo bias".
uint32_t randomBelow(uint32_t bound);

// PBKDF2-HMAC-SHA256: password + salt (SALT_LEN bytes) -> 32-byte key.
bool deriveKey(const String& password, const uint8_t* salt, uint32_t iterations, uint8_t* keyOut);

// AES-256-GCM. `aad` ("additional authenticated data") is not encrypted but IS covered by
// the tag: we pass the file header here, so nobody can tamper with the header either.
bool gcmEncrypt(const uint8_t* key, const uint8_t* nonce,
                const uint8_t* aad, size_t aadLen,
                const uint8_t* plain, size_t len,
                uint8_t* cipherOut, uint8_t* tagOut);

// Returns false if the key is wrong or anything (data, header or tag) was changed.
// On failure the output buffer is wiped, so half-decrypted data never leaks.
bool gcmDecrypt(const uint8_t* key, const uint8_t* nonce,
                const uint8_t* aad, size_t aadLen,
                const uint8_t* cipher, size_t len,
                const uint8_t* tag, uint8_t* plainOut);

// HMAC-SHA256: a keyed hash (32-byte output). We use it to mix keys together
// ("key binding") and to derive several independent sub-keys from one key.
void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t out[32]);

// Streaming encryption for data too big for RAM (voice memos, up to ~10 MB):
// AES-256-CTR for secrecy + HMAC-SHA256 for integrity ("encrypt-then-MAC").
// GCM would work too, but this lets us check the whole memo BEFORE playing any of it.
class StreamCipher {
 public:
  // fileKey: 32 bytes. nonce: 12 bytes, fresh for every memo.
  void begin(const uint8_t* fileKey, const uint8_t* nonce);
  void crypt(const uint8_t* in, uint8_t* out, size_t len);  // CTR mode: same call encrypts or decrypts
  void macUpdate(const uint8_t* data, size_t len);           // feed the CIPHERTEXT, never the plaintext
  void macFinish(uint8_t tag[16]);
  void end();                                                // frees and wipes everything
 private:
  void* aes_ = nullptr;  // mbedtls_aes_context (kept opaque so this header stays small)
  void* md_ = nullptr;   // mbedtls_md_context_t for the HMAC
  uint8_t ctr_[16];
  uint8_t stream_[16];
  size_t off_ = 0;
};

// Overwrite memory so secrets don't linger in RAM after use. Uses mbedtls_platform_zeroize,
// which the compiler is not allowed to optimise away (a plain memset can be).
void wipe(void* p, size_t n);
void wipeString(String& s);

// Compares two buffers in time that doesn't depend on where they differ,
// so timing can't leak how much of a secret was right.
bool constTimeEqual(const uint8_t* a, const uint8_t* b, size_t n);

// Random password with at least one upper, lower, digit and symbol.
// Skips look-alike characters (I, O, l, 0, 1) so it's easy to read off the small screen.
String generatePassword(size_t length);

}  // namespace ck
