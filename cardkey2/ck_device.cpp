// ck_device.cpp — see ck_device.h for what is stored and why.
//
// Each function opens the Preferences namespace, does one thing and closes it again.
// That is a little slower than keeping it open, but it means a power cut can never leave
// a half-finished write hanging around, and there's no global state to get wrong.
#include "ck_device.h"
#include "ck_crypto.h"
#include <Preferences.h>
#include <vector>

namespace ck {

static const char* NS = "cardkey";  // NVS namespace (max 15 characters)

// ---------------------------------------------------------------- device key

bool devHasKey() {
  Preferences p;
  if (!p.begin(NS, true)) return false;  // read-only open fails if nothing was ever saved
  bool has = p.getBytesLength("devkey") == DEVICE_KEY_LEN;
  p.end();
  return has;
}

bool devGetKey(uint8_t* out) {
  Preferences p;
  if (!p.begin(NS, true)) return false;
  size_t n = p.getBytes("devkey", out, DEVICE_KEY_LEN);
  p.end();
  return n == DEVICE_KEY_LEN;
}

void devCreate(uint32_t iterations) {
  uint8_t key[DEVICE_KEY_LEN];
  randomBytes(key, sizeof(key));
  Preferences p;
  if (p.begin(NS, false)) {
    p.putBytes("devkey", key, sizeof(key));
    p.putUInt("iters", iterations);
    // These were computed from the OLD device key, so they're meaningless now.
    p.remove("decoyh");
    p.remove("quick");
    p.end();
  }
  wipe(key, sizeof(key));
}

void devWipe() {
  Preferences p;
  if (p.begin(NS, false)) {
    p.remove("devkey");
    p.remove("decoyh");
    p.remove("quick");
    p.remove("iters");
    p.remove("fails");
    p.end();
  }
}

uint32_t devIterations() {
  Preferences p;
  if (!p.begin(NS, true)) return DEFAULT_ITERATIONS;
  uint32_t it = p.getUInt("iters", DEFAULT_ITERATIONS);
  p.end();
  return it;
}

// ---------------------------------------------------------------- wrong-password counter

uint8_t devFailCount() {
  Preferences p;
  if (!p.begin(NS, true)) return 0;
  uint8_t n = p.getUChar("fails", 0);
  p.end();
  return n;
}

void devSetFailCount(uint8_t n) {
  Preferences p;
  if (p.begin(NS, false)) {
    if (n == 0) p.remove("fails"); else p.putUChar("fails", n);
    p.end();
  }
}

// ---------------------------------------------------------------- keys-only unlock

// The key that protects the stored password: derived from the device key with a label, so it
// can never be confused with any other key made from the device key.
static bool quickKey(uint8_t out[32]) {
  uint8_t dk[DEVICE_KEY_LEN];
  if (!devGetKey(dk)) return false;
  static const char label[] = "keys-only-unlock";
  hmacSha256(dk, sizeof(dk), (const uint8_t*)label, sizeof(label) - 1, out);
  wipe(dk, sizeof(dk));
  return true;
}

bool devHasQuickUnlock() {
  Preferences p;
  if (!p.begin(NS, true)) return false;
  bool has = p.isKey("quick");
  p.end();
  return has;
}

// Stored blob: nonce[12] | ciphertext | tag[16]
bool devSetQuickUnlock(const String& password) {
  size_t n = password.length();
  if (n == 0 || n > 128) return false;
  uint8_t key[32];
  if (!quickKey(key)) return false;
  std::vector<uint8_t> blob(NONCE_LEN + n + TAG_LEN);
  randomBytes(blob.data(), NONCE_LEN);
  bool ok = gcmEncrypt(key, blob.data(), nullptr, 0, (const uint8_t*)password.c_str(), n,
                       blob.data() + NONCE_LEN, blob.data() + NONCE_LEN + n);
  wipe(key, sizeof(key));
  if (!ok) return false;
  Preferences p;
  if (!p.begin(NS, false)) return false;
  ok = p.putBytes("quick", blob.data(), blob.size()) == blob.size();
  p.end();
  return ok;
}

bool devGetQuickUnlock(String& out) {
  out = "";
  Preferences p;
  if (!p.begin(NS, true)) return false;
  size_t len = p.isKey("quick") ? p.getBytesLength("quick") : 0;
  if (len <= NONCE_LEN + TAG_LEN || len > NONCE_LEN + 128 + TAG_LEN) { p.end(); return false; }
  std::vector<uint8_t> blob(len);
  p.getBytes("quick", blob.data(), len);
  p.end();
  size_t n = len - NONCE_LEN - TAG_LEN;
  uint8_t key[32];
  if (!quickKey(key)) return false;
  std::vector<uint8_t> plain(n + 1, 0);
  bool ok = gcmDecrypt(key, blob.data(), nullptr, 0, blob.data() + NONCE_LEN, n,
                       blob.data() + NONCE_LEN + n, plain.data());
  wipe(key, sizeof(key));
  if (ok) { out.reserve(n); out.concat((const char*)plain.data(), n); }
  wipe(plain.data(), plain.size());
  return ok;
}

void devClearQuickUnlock() {
  Preferences p;
  if (p.begin(NS, false)) { p.remove("quick"); p.end(); }
}

// ---------------------------------------------------------------- decoy password

// We never store the decoy password itself, only HMAC(deviceKey, "decoy-password:" + pw).
// To check a typed password we compute the same HMAC and compare. The "decoy-password:"
// prefix ("domain separation") makes sure this value can't be mistaken for any other HMAC
// we compute from the device key.
static bool decoyHash(const String& pw, uint8_t out[32]) {
  uint8_t key[DEVICE_KEY_LEN];
  if (!devGetKey(key)) return false;
  String msg = "decoy-password:" + pw;
  hmacSha256(key, sizeof(key), (const uint8_t*)msg.c_str(), msg.length(), out);
  wipeString(msg);
  wipe(key, sizeof(key));
  return true;
}

bool devHasDecoyPassword() {
  Preferences p;
  if (!p.begin(NS, true)) return false;
  bool has = p.getBytesLength("decoyh") == 32;
  p.end();
  return has;
}

void devSetDecoyPassword(const String& pw) {
  uint8_t h[32];
  if (!decoyHash(pw, h)) return;
  Preferences p;
  if (p.begin(NS, false)) { p.putBytes("decoyh", h, 32); p.end(); }
  wipe(h, 32);
}

void devClearDecoyPassword() {
  Preferences p;
  if (p.begin(NS, false)) { p.remove("decoyh"); p.end(); }
}

bool devIsDecoyPassword(const String& pw) {
  uint8_t stored[32], h[32];
  Preferences p;
  if (!p.begin(NS, true)) return false;
  size_t n = p.getBytes("decoyh", stored, 32);
  p.end();
  if (n != 32 || !decoyHash(pw, h)) return false;
  bool same = constTimeEqual(stored, h, 32);
  wipe(h, 32);
  return same;
}

void devDecoySeed(const String& pw, uint8_t out[32]) {
  uint8_t key[DEVICE_KEY_LEN] = {0};
  devGetKey(key);  // if there's no device key (e.g. after a self-wipe) the seed still depends on pw
  String msg = "decoy-seed:" + pw;
  hmacSha256(key, sizeof(key), (const uint8_t*)msg.c_str(), msg.length(), out);
  wipeString(msg);
  wipe(key, sizeof(key));
}

// ---------------------------------------------------------------- typing speed

bool devSlowTyping() {
  Preferences p;
  if (!p.begin(NS, true)) return false;
  bool s = p.getBool("slow", false);
  p.end();
  return s;
}

void devSetSlowTyping(bool slow) {
  Preferences p;
  if (p.begin(NS, false)) { p.putBool("slow", slow); p.end(); }
}

}  // namespace ck
