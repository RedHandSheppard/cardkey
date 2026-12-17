// ck_crypto.cpp — see ck_crypto.h for the big picture.
//
// mbedtls changed some function names between versions (the ESP32 Arduino core 2.x ships
// mbedtls 2.x, core 3.x ships mbedtls 3.x), so a couple of spots check
// MBEDTLS_VERSION_NUMBER and call whichever version exists.
#include "ck_crypto.h"

#include "esp_system.h"
#if __has_include("esp_random.h")
#include "esp_random.h"
#endif
#include "bootloader_random.h"

#include "mbedtls/version.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/gcm.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/aes.h"

namespace ck {

// ---------------------------------------------------------------- random

static mbedtls_ctr_drbg_context s_drbg;
static bool s_drbgReady = false;

// Extra entropy for the DRBG whenever it reseeds itself. The ESP32's hardware RNG is only
// fully random while the Wi-Fi/Bluetooth radio or the "bootloader random" source is on.
// We never turn the radio on, so the strong part of our randomness is the boot-time seed
// below; this just keeps stirring in more.
static int hwEntropy(void*, unsigned char* out, size_t len) {
  esp_fill_random(out, len);
  return 0;
}

void rngInitAtBoot() {
  // bootloader_random_enable() switches on a true noise source (it borrows the ADC).
  // It must run before the microphone/speaker (I2S) are in use, so setup() calls this first.
  // 48 bytes = 384 bits of real entropy, far more than the 256 bits a key needs.
  uint8_t seed[48];
  bootloader_random_enable();
  esp_fill_random(seed, sizeof(seed));
  bootloader_random_disable();

  mbedtls_ctr_drbg_init(&s_drbg);
  const char* label = "cardkey2";
  // The true-random seed goes in as the "personalization string", which mbedtls mixes into
  // the generator's initial state together with whatever hwEntropy() returns.
  uint8_t pers[sizeof(seed) + 8];
  memcpy(pers, seed, sizeof(seed));
  memcpy(pers + sizeof(seed), label, 8);
  int r = mbedtls_ctr_drbg_seed(&s_drbg, hwEntropy, nullptr, pers, sizeof(pers));
  s_drbgReady = (r == 0);
  wipe(seed, sizeof(seed));
  wipe(pers, sizeof(pers));
}

void randomBytes(uint8_t* out, size_t len) {
  while (len > 0) {
    size_t n = len > 256 ? 256 : len;
    if (!s_drbgReady || mbedtls_ctr_drbg_random(&s_drbg, out, n) != 0) {
      esp_fill_random(out, n);  // fallback (shouldn't happen): hardware RNG directly
    }
    out += n;
    len -= n;
  }
}

uint32_t randomBelow(uint32_t bound) {
  if (bound < 2) return 0;
  // "x % bound" alone would make small numbers slightly more likely whenever 2^32 isn't a
  // multiple of bound. So we throw away values in the uneven tail and draw again.
  const uint64_t range = 1ULL << 32;
  const uint64_t limit = range - (range % bound);
  uint32_t x;
  do {
    randomBytes(reinterpret_cast<uint8_t*>(&x), sizeof(x));
  } while ((uint64_t)x >= limit);
  return x % bound;
}

// ---------------------------------------------------------------- KDF

bool deriveKey(const String& password, const uint8_t* salt, uint32_t iterations, uint8_t* keyOut) {
  const unsigned char* pw = reinterpret_cast<const unsigned char*>(password.c_str());
  size_t pwLen = password.length();
#if MBEDTLS_VERSION_NUMBER >= 0x03030000
  return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pw, pwLen, salt, SALT_LEN,
                                       iterations, KEY_LEN, keyOut) == 0;
#else
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  int r = mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  if (r == 0) {
    r = mbedtls_pkcs5_pbkdf2_hmac(&ctx, pw, pwLen, salt, SALT_LEN, iterations, KEY_LEN, keyOut);
  }
  mbedtls_md_free(&ctx);
  return r == 0;
#endif
}

// ---------------------------------------------------------------- AES-GCM

bool gcmEncrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
                const uint8_t* plain, size_t len, uint8_t* cipherOut, uint8_t* tagOut) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  int r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, KEY_LEN * 8);
  if (r == 0) {
    r = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, len, nonce, NONCE_LEN, aad, aadLen,
                                  plain, cipherOut, TAG_LEN, tagOut);
  }
  mbedtls_gcm_free(&g);
  return r == 0;
}

bool gcmDecrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
                const uint8_t* cipher, size_t len, const uint8_t* tag, uint8_t* plainOut) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  int r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, KEY_LEN * 8);
  if (r == 0) {
    r = mbedtls_gcm_auth_decrypt(&g, len, nonce, NONCE_LEN, aad, aadLen, tag, TAG_LEN,
                                 cipher, plainOut);
  }
  mbedtls_gcm_free(&g);
  if (r != 0) wipe(plainOut, len);  // never leave half-decrypted data around
  return r == 0;
}

// ---------------------------------------------------------------- HMAC + stream cipher

void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keyLen, data, len, out);
}

void StreamCipher::begin(const uint8_t* fileKey, const uint8_t* nonce) {
  // Never use the same key for two different jobs: derive one key for encryption and an
  // independent one for the MAC from the memo's key.
  uint8_t encKey[32], macKey[32];
  hmacSha256(fileKey, 32, (const uint8_t*)"enc", 3, encKey);
  hmacSha256(fileKey, 32, (const uint8_t*)"mac", 3, macKey);

  auto* aes = new mbedtls_aes_context;
  mbedtls_aes_init(aes);
  mbedtls_aes_setkey_enc(aes, encKey, 256);
  aes_ = aes;
  // CTR mode counter block: 12-byte nonce + 4-byte block counter starting at 0.
  memset(ctr_, 0, sizeof(ctr_));
  memcpy(ctr_, nonce, 12);
  memset(stream_, 0, sizeof(stream_));
  off_ = 0;

  auto* md = new mbedtls_md_context_t;
  mbedtls_md_init(md);
  mbedtls_md_setup(md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(md, macKey, 32);
  md_ = md;

  wipe(encKey, 32);
  wipe(macKey, 32);
}

void StreamCipher::crypt(const uint8_t* in, uint8_t* out, size_t len) {
  if (!aes_) return;
  mbedtls_aes_crypt_ctr((mbedtls_aes_context*)aes_, len, &off_, ctr_, stream_, in, out);
}

void StreamCipher::macUpdate(const uint8_t* data, size_t len) {
  if (md_) mbedtls_md_hmac_update((mbedtls_md_context_t*)md_, data, len);
}

// We keep the first 16 bytes of the 32-byte HMAC: 128 bits is plenty for a tag.
void StreamCipher::macFinish(uint8_t tag[16]) {
  uint8_t full[32] = {0};
  if (md_) mbedtls_md_hmac_finish((mbedtls_md_context_t*)md_, full);
  memcpy(tag, full, 16);
  wipe(full, 32);
}

void StreamCipher::end() {
  if (aes_) { mbedtls_aes_free((mbedtls_aes_context*)aes_); delete (mbedtls_aes_context*)aes_; aes_ = nullptr; }
  if (md_) { mbedtls_md_free((mbedtls_md_context_t*)md_); delete (mbedtls_md_context_t*)md_; md_ = nullptr; }
  wipe(ctr_, sizeof(ctr_));
  wipe(stream_, sizeof(stream_));
}

// ---------------------------------------------------------------- helpers

void wipe(void* p, size_t n) {
  if (p && n) mbedtls_platform_zeroize(p, n);
}

// Arduino Strings own a heap buffer; overwrite it before letting it go.
// (Copies made earlier by String operations can't be reached from here, which is why the
// code tries hard not to copy secrets around in the first place.)
void wipeString(String& s) {
  if (s.length()) wipe(const_cast<char*>(s.c_str()), s.length());
  s = String();
}

bool constTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
  return diff == 0;
}

String generatePassword(size_t length) {
  static const char* UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  static const char* LOWER = "abcdefghijkmnopqrstuvwxyz";
  static const char* DIGIT = "23456789";
  static const char* SYMBOL = "!@#$%^&*-_=+?";
  static const char* SETS[4] = {UPPER, LOWER, DIGIT, SYMBOL};

  if (length < 8) length = 8;
  String all = String(UPPER) + LOWER + DIGIT + SYMBOL;

  String pw;
  pw.reserve(length);
  for (int s = 0; s < 4; s++) {  // guarantee one of each kind
    const char* set = SETS[s];
    pw += set[randomBelow(strlen(set))];
  }
  while (pw.length() < length) pw += all[randomBelow(all.length())];

  // Shuffle (Fisher-Yates) so the guaranteed characters aren't always first.
  for (int i = (int)pw.length() - 1; i > 0; i--) {
    int j = (int)randomBelow(i + 1);
    char t = pw[i];
    pw.setCharAt(i, pw[j]);
    pw.setCharAt(j, t);
  }
  return pw;
}

}  // namespace ck
