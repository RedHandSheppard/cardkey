// ck_vault.cpp — see ck_vault.h for the on-card and backup formats.
//
// A FEW HABITS YOU'LL SEE EVERYWHERE IN THIS FILE
//  * Every buffer that held a key or plaintext is wiped (wipe / wipeString) as soon as it's
//    no longer needed, including on error paths.
//  * Everything read from the card is bounds-checked before use: a corrupted or malicious
//    card must never make us read past a buffer.
//  * A save never overwrites the only good copy: we write the OTHER slot, and only then
//    switch to it.
#include "ck_vault.h"
#include "ck_device.h"
#include <SD.h>

namespace ck {

static const uint8_t DATA_MAGIC2[4] = {'C', 'K', 'D', '2'};   // current plaintext format
static const uint8_t DATA_MAGIC[4]  = {'C', 'K', 'D', '1'};   // early v2 plaintext (old backups only)
static const uint8_t BACKUP_MAGIC[4] = {'C', 'K', 'B', '1'};  // early v2 backup header (still readable)
static const size_t SLOT_HDR = SALT_LEN + NONCE_LEN + 4;      // 32 bytes: salt | nonce | length

// ---------------------------------------------------------------- byte helpers
// Explicit little-endian packing, so the format doesn't depend on the CPU or compiler
// (and the HTML backup reader can parse it the same way).

static void putU16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x & 0xFF); v.push_back(x >> 8); }
static void putU32(uint8_t* p, uint32_t x) { for (int i = 0; i < 4; i++) p[i] = (x >> (8 * i)) & 0xFF; }
static uint16_t getU16(const uint8_t* p) { return p[0] | (p[1] << 8); }
static uint32_t getU32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

static void putStr(std::vector<uint8_t>& v, const String& s) {
  putU16(v, (uint16_t)s.length());
  v.insert(v.end(), s.c_str(), s.c_str() + s.length());
}

// Reads a length-prefixed string with bounds checks. Advances pos.
static bool getStr(const uint8_t* p, size_t n, size_t& pos, size_t maxLen, String& out) {
  if (pos + 2 > n) return false;
  uint16_t len = getU16(p + pos);
  pos += 2;
  if (len > maxLen || pos + len > n) return false;
  out = String();
  if (len) {
    if (!out.reserve(len)) return false;
    out.concat(reinterpret_cast<const char*>(p + pos), len);
  }
  pos += len;
  return true;
}

// ---------------------------------------------------------------- serialize

size_t Vault::plaintextSize() const {
  size_t n = 4 + 4 + 2 + 2 + 2;
  for (const auto& e : entries) n += 1 + 6 + e.label.length() + e.user.length() + e.secret.length();
  return n;
}

bool Vault::serialize(std::vector<uint8_t>& out) const {
  size_t size = plaintextSize();
  if (size > MAX_PLAINTEXT || entries.size() > MAX_ENTRIES) return false;
  out.clear();
  out.reserve(size);  // reserve once so secrets aren't copied around by regrowth
  out.insert(out.end(), DATA_MAGIC2, DATA_MAGIC2 + 4);
  for (int i = 0; i < 4; i++) out.push_back((seq_ >> (8 * i)) & 0xFF);
  putU16(out, settings.recent);
  putU16(out, settings.lockSeconds);
  putU16(out, (uint16_t)entries.size());
  for (const auto& e : entries) {
    out.push_back(e.type);
    putStr(out, e.label);
    putStr(out, e.user);
    putStr(out, e.secret);
  }
  return true;
}

bool Vault::deserialize(const uint8_t* p, size_t n) {
  size_t pos;
  uint32_t seq = 0;
  if (n >= 14 && memcmp(p, DATA_MAGIC2, 4) == 0) {        // current format
    seq = getU32(p + 4);
    pos = 8;
  } else if (n >= 10 && memcmp(p, DATA_MAGIC, 4) == 0) {  // early format (no sequence number)
    pos = 4;
  } else {
    return false;
  }
  Settings s;
  s.recent = getU16(p + pos);
  if (s.recent > 3) s.recent = 0;  // early versions stored a menu color in this field
  s.lockSeconds = getU16(p + pos + 2);
  if (s.lockSeconds < 10 || s.lockSeconds > 600) s.lockSeconds = 30;
  uint16_t count = getU16(p + pos + 4);
  if (count > MAX_ENTRIES) return false;
  pos += 6;
  // Parse into a separate list and only swap it in once EVERYTHING parsed, so a damaged
  // vault can never leave us with half of the entries.
  std::vector<Entry> list;
  list.reserve(count);
  auto fail = [&list]() {
    for (auto& x : list) { wipeString(x.label); wipeString(x.user); wipeString(x.secret); }
    return false;
  };
  for (uint16_t i = 0; i < count; i++) {
    if (pos + 1 > n) return fail();
    list.emplace_back();
    Entry& e = list.back();
    e.type = p[pos++];
    if (e.type != ENTRY_PASSWORD && e.type != ENTRY_NOTE && e.type != ENTRY_MEMO) return fail();
    size_t secretMax = (e.type == ENTRY_NOTE) ? MAX_NOTE_BODY : MAX_FIELD;
    if (!getStr(p, n, pos, MAX_FIELD, e.label) ||
        !getStr(p, n, pos, MAX_FIELD, e.user) ||
        !getStr(p, n, pos, secretMax, e.secret)) {
      return fail();
    }
  }
  if (pos != n) return fail();  // trailing junk = not our data

  clearEntries();
  entries = std::move(list);
  settings = s;
  seq_ = seq;
  return true;
}

// ---------------------------------------------------------------- keys

// Times PBKDF2 on this chip and picks a count that takes about 1.5 seconds. Slower would be
// safer but annoying; 1.5 s means a thief guessing on the device gets ~2,400 tries an hour
// at best (fewer with the wrong-attempt delays), while you barely notice it.
static uint32_t calibrateIterations() {
  const uint32_t probe = 5000;
  uint8_t salt[SALT_LEN] = {1}, out[KEY_LEN];
  uint32_t t0 = millis();
  deriveKey(String("calibrate"), salt, probe, out);
  uint32_t ms = millis() - t0;
  if (ms == 0) ms = 1;
  uint64_t it = (uint64_t)probe * 1500 / ms;
  if (it < 30000) it = 30000;
  if (it > 1000000) it = 1000000;
  return (uint32_t)(it / 1000 * 1000);
}

// key = HMAC(deviceKey, PBKDF2(password, salt, iterations))
// The HMAC step "binds" the key to this Cardputer: see ck_device.h.
static bool deriveBoundKey(const String& password, const uint8_t* salt, uint8_t* out) {
  uint8_t pk[KEY_LEN], dk[DEVICE_KEY_LEN];
  if (!devGetKey(dk)) return false;
  bool ok = deriveKey(password, salt, devIterations(), pk);
  if (ok) hmacSha256(dk, sizeof(dk), pk, sizeof(pk), out);
  wipe(pk, sizeof(pk));
  wipe(dk, sizeof(dk));
  return ok;
}

// ---------------------------------------------------------------- slots

bool Vault::encryptBlob(std::vector<uint8_t>& out) {
  std::vector<uint8_t> plain;
  if (!serialize(plain)) return false;
  const size_t len = plain.size();
  if (SLOT_HDR + len + TAG_LEN > SLOT_SECTORS * SECTOR) { wipe(plain.data(), len); return false; }
  out.assign(SLOT_HDR + len + TAG_LEN, 0);
  uint8_t* h = out.data();
  memcpy(h, salt_, SALT_LEN);
  randomBytes(h + SALT_LEN, NONCE_LEN);  // fresh nonce for every save (GCM must never reuse one)
  putU32(h + SALT_LEN + NONCE_LEN, (uint32_t)len);
  bool ok = gcmEncrypt(key_, h + SALT_LEN, h, SLOT_HDR, plain.data(), len, h + SLOT_HDR, h + SLOT_HDR + len);
  wipe(plain.data(), len);
  return ok;
}

bool Vault::writeSlot(int slot) {
  std::vector<uint8_t> blob;
  if (!encryptBlob(blob)) return false;
  return slotWrite(slot, blob.data(), blob.size());
}

// Tries to open one slot. Both slots normally share a salt, so the derived key is cached
// (cSalt/cKey) and the slow PBKDF2 runs only once per unlock.
static LoadResult openSlot(int slot, const String& password, uint8_t* cSalt, uint8_t* cKey, bool* have,
                           std::vector<uint8_t>& plainOut, uint8_t* keyOut, uint8_t* saltOut) {
  std::vector<uint8_t> buf;
  if (!slotRead(slot, buf)) return LoadResult::IO_ERROR;
  uint32_t len = getU32(buf.data() + SALT_LEN + NONCE_LEN);
  // An empty slot is random bytes, so its "length" is almost always impossibly large.
  if (len < 10 || SLOT_HDR + len + TAG_LEN > buf.size()) return LoadResult::NO_VAULT;
  const uint8_t* salt = buf.data();
  uint8_t key[KEY_LEN];
  if (*have && memcmp(cSalt, salt, SALT_LEN) == 0) {
    memcpy(key, cKey, KEY_LEN);
  } else {
    if (!deriveBoundKey(password, salt, key)) return LoadResult::IO_ERROR;
    memcpy(cSalt, salt, SALT_LEN);
    memcpy(cKey, key, KEY_LEN);
    *have = true;
  }
  plainOut.assign(len, 0);
  bool ok = gcmDecrypt(key, buf.data() + SALT_LEN, buf.data(), SLOT_HDR, buf.data() + SLOT_HDR, len,
                       buf.data() + SLOT_HDR + len, plainOut.data());
  if (!ok) { wipe(key, KEY_LEN); return LoadResult::WRONG_PASSWORD; }
  memcpy(keyOut, key, KEY_LEN);
  memcpy(saltOut, salt, SALT_LEN);
  wipe(key, KEY_LEN);
  return LoadResult::OK;
}

// ---------------------------------------------------------------- backups

// The iteration count must be stored in the backup (a new Cardputer can't know it), but a
// plain number there would act like a recognisable header. XOR-ing it with a value derived
// from the random salt makes the whole file look random.
static uint32_t iterMask(const uint8_t* salt) {
  uint8_t h[32];
  hmacSha256(salt, SALT_LEN, (const uint8_t*)"iterations", 10, h);
  uint32_t m = getU32(h);
  wipe(h, sizeof(h));
  return m;
}

// Tries to open one backup blob (standalone export or old CKB1 format).
LoadResult Vault::decodeBackup(const uint8_t* h, size_t size, const String& password) {
  if (size < 64 || size > MAX_PLAINTEXT + 128) return LoadResult::CORRUPT;
  uint32_t it;
  const uint8_t *salt, *nonce;
  size_t hl;
  if (memcmp(h, BACKUP_MAGIC, 4) == 0) {           // old "CKB1" export
    hl = 4 + 4 + SALT_LEN + NONCE_LEN + 4;
    it = getU32(h + 4);
    salt = h + 8;
    nonce = h + 8 + SALT_LEN;
    if (getU32(h + 8 + SALT_LEN + NONCE_LEN) != size - hl - TAG_LEN) return LoadResult::CORRUPT;
  } else {                                          // disguised export
    hl = SALT_LEN + NONCE_LEN + 4;
    salt = h;
    nonce = h + SALT_LEN;
    it = getU32(h + SALT_LEN + NONCE_LEN) ^ iterMask(salt);
  }
  // A random file gives a random "iteration count"; this cheap check rejects almost all of
  // them before we spend 1.5 s on PBKDF2.
  if (it < 1000 || it > 2000000) return LoadResult::WRONG_PASSWORD;
  const size_t len = size - hl - TAG_LEN;

  uint8_t key[KEY_LEN];
  if (!deriveKey(password, salt, it, key)) return LoadResult::IO_ERROR;
  std::vector<uint8_t> plain(len);
  bool ok = gcmDecrypt(key, nonce, h, hl, h + hl, len, h + hl + len, plain.data());
  wipe(key, KEY_LEN);
  if (!ok) return LoadResult::WRONG_PASSWORD;
  bool parsed = deserialize(plain.data(), plain.size());
  wipe(plain.data(), plain.size());
  if (!parsed) return LoadResult::CORRUPT;
  unlocked_ = true;  // key_ is set by loadBackup()
  return LoadResult::OK;
}

// HIDDEN BACKUPS are appended to the end of another file (a photo, a song, a PDF...).
// Most file formats say where their own data ends, so viewers ignore extra bytes after it.
// To find the backup again we add a 20-byte tail at the very end:
//   random[16] | (blobLength XOR first 4 bytes of HMAC-SHA256(random, "length")) u32
// Like the iteration mask above, this keeps the tail looking like random bytes.
static uint32_t lengthMask(const uint8_t* rnd) {
  uint8_t h[32];
  hmacSha256(rnd, 16, (const uint8_t*)"length", 6, h);
  uint32_t m = getU32(h);
  wipe(h, sizeof(h));
  return m;
}
static const size_t TAIL_LEN = 20;

// A backup file may be a plain export (any name), or any file with a backup hidden at its end.
LoadResult Vault::readBackupFile(const String& path, const String& password) {
  if (!SD.exists(path)) return LoadResult::NO_VAULT;
  File f = SD.open(path, FILE_READ);
  if (!f) return LoadResult::IO_ERROR;
  const size_t size = f.size();

  // 1) The whole file is a backup.
  if (size >= 64 && size <= MAX_PLAINTEXT + 128) {
    std::vector<uint8_t> buf(size);
    if (f.read(buf.data(), size) != size) { f.close(); return LoadResult::IO_ERROR; }
    LoadResult r = decodeBackup(buf.data(), size, password);
    if (r == LoadResult::OK || r == LoadResult::IO_ERROR) { f.close(); return r; }
  }

  // 2) A backup hidden at the end of the file.
  if (size >= 64 + TAIL_LEN) {
    uint8_t tail[TAIL_LEN];
    f.seek(size - TAIL_LEN);
    if (f.read(tail, TAIL_LEN) == TAIL_LEN) {
      uint32_t len = getU32(tail + 16) ^ lengthMask(tail);
      if (len >= 64 && len <= MAX_PLAINTEXT + 128 && len <= size - TAIL_LEN) {
        std::vector<uint8_t> buf(len);
        f.seek(size - TAIL_LEN - len);
        if (f.read(buf.data(), len) == len) {
          LoadResult r = decodeBackup(buf.data(), len, password);
          if (r == LoadResult::OK) { f.close(); return r; }
        }
      }
    }
  }
  f.close();
  return LoadResult::WRONG_PASSWORD;  // "wrong password, or there's no backup in this file"
}

// ---------------------------------------------------------------- public

// Quick check used at boot (for the jingle) and before unlocking: does either slot hold
// something with a plausible length? (Doesn't need the password.)
bool Vault::exists() {
  if (!storeReady() || !devHasKey()) return false;
  for (int s = 0; s < 2; s++) {
    std::vector<uint8_t> buf;
    if (!slotRead(s, buf)) continue;
    uint32_t len = getU32(buf.data() + SALT_LEN + NONCE_LEN);
    if (len >= 10 && SLOT_HDR + len + TAG_LEN <= buf.size()) return true;
  }
  return false;
}

LoadResult Vault::unlock(const String& password) {
  lock();
  if (!storeReady() || !devHasKey()) return LoadResult::NO_VAULT;
  uint8_t cSalt[SALT_LEN], cKey[KEY_LEN];
  bool have = false;
  LoadResult result = LoadResult::NO_VAULT;

  // Open both copies; the one with the higher sequence number is the newest.
  int bestSlot = -1;
  uint32_t bestSeq = 0;
  for (int s = 0; s < 2; s++) {
    std::vector<uint8_t> plain;
    uint8_t k[KEY_LEN], sa[SALT_LEN];
    LoadResult r = openSlot(s, password, cSalt, cKey, &have, plain, k, sa);
    if (r == LoadResult::OK) {
      uint32_t seq = 0;
      if (plain.size() >= 8 && memcmp(plain.data(), DATA_MAGIC2, 4) == 0) seq = getU32(plain.data() + 4);
      if ((bestSlot < 0 || seq > bestSeq) && deserialize(plain.data(), plain.size())) {
        bestSlot = s;
        bestSeq = seq;
        memcpy(key_, k, KEY_LEN);
        memcpy(salt_, sa, SALT_LEN);
      }
      wipe(plain.data(), plain.size());
    } else if (r == LoadResult::WRONG_PASSWORD) {
      result = LoadResult::WRONG_PASSWORD;
    } else if (r == LoadResult::IO_ERROR && result == LoadResult::NO_VAULT) {
      result = LoadResult::IO_ERROR;
    }
    wipe(k, sizeof(k));
  }
  wipe(cKey, sizeof(cKey));
  if (bestSlot < 0) return result;
  curSlot_ = bestSlot;
  unlocked_ = true;
  return LoadResult::OK;
}

bool Vault::create(const String& password) {
  lock();
  if (!storeReady()) return false;
  devCreate(calibrateIterations());
  randomBytes(salt_, SALT_LEN);
  if (!deriveBoundKey(password, salt_, key_)) { lock(); return false; }
  settings = Settings();
  seq_ = 0;
  curSlot_ = -1;
  unlocked_ = true;
  if (!commitNew()) { lock(); return false; }
  return true;
}

// Used after create, restore and password change: BOTH slots get the new data, so no copy
// encrypted under an old password (or old device key) is left behind.
bool Vault::commitNew() {
  if (!unlocked_ || decoy_ || !storeReady()) return false;
  seq_++;
  if (!writeSlot(0)) return false;
  seq_++;
  if (!writeSlot(1)) return false;
  curSlot_ = 1;
  return true;
}

// Normal save: write the slot we did NOT write last time. If this write fails or the power
// dies halfway, the other slot still holds the previous good version.
bool Vault::save() {
  if (!unlocked_) return false;
  if (decoy_) { delay(150); return true; }  // pretend: the decoy is never written anywhere
  if (!storeReady()) return false;
  int slot = (curSlot_ == 0) ? 1 : 0;
  seq_++;
  if (!writeSlot(slot)) { seq_--; return false; }
  curSlot_ = slot;
  return true;
}

bool Vault::checkPassword(const String& password) {
  if (!unlocked_) return false;
  if (decoy_) return true;
  uint8_t key[KEY_LEN];
  bool ok = deriveBoundKey(password, salt_, key) && constTimeEqual(key, key_, KEY_LEN);
  wipe(key, KEY_LEN);
  return ok;
}

bool Vault::changePassword(const String& newPassword) {
  if (!unlocked_) return false;
  if (decoy_) { delay(1500); return true; }
  uint8_t oldKey[KEY_LEN], oldSalt[SALT_LEN];
  memcpy(oldKey, key_, KEY_LEN);
  memcpy(oldSalt, salt_, SALT_LEN);
  randomBytes(salt_, SALT_LEN);
  bool ok = deriveBoundKey(newPassword, salt_, key_) && commitNew();  // both copies, so no old-password copy stays
  if (!ok) { memcpy(key_, oldKey, KEY_LEN); memcpy(salt_, oldSalt, SALT_LEN); }
  wipe(oldKey, KEY_LEN);
  return ok;
}

// Builds the encrypted backup bytes. Only PASSWORD entries go in: notes and voice memos never
// leave the device (memos couldn't anyway: they live in this card's private area).
// The entries are filtered in place and put back afterwards, so serialize() can be reused.
bool Vault::buildBackup(const String& password, std::vector<uint8_t>& out) {
  std::vector<uint8_t> plain;
  std::vector<Entry> all = entries;
  for (size_t i = 0; i < entries.size();) {
    if (entries[i].type != ENTRY_PASSWORD) entries.erase(entries.begin() + i);
    else i++;
  }
  bool ser = serialize(plain);
  entries = all;
  for (auto& e : all) { wipeString(e.user); wipeString(e.secret); }
  if (!ser) return false;
  const uint32_t it = devIterations();
  const size_t hl = SALT_LEN + NONCE_LEN + 4;
  out.assign(hl + plain.size() + TAG_LEN, 0);
  uint8_t* h = out.data();
  randomBytes(h, SALT_LEN + NONCE_LEN);
  putU32(h + SALT_LEN + NONCE_LEN, it ^ iterMask(h));
  uint8_t key[KEY_LEN];
  bool ok = deriveKey(password, h, it, key) &&
            gcmEncrypt(key, h + SALT_LEN, h, hl, plain.data(), plain.size(), h + hl, h + hl + plain.size());
  wipe(key, KEY_LEN);
  wipe(plain.data(), plain.size());
  return ok;
}

bool Vault::exportBackup(const String& password, String& pathOut) {
  pathOut = "";
  if (!unlocked_) return false;
  // Fixed name on purpose: a reminder to move it off the card. Any name works for restore.
  const char* name = "/PasswordBackup_MoveAndRename.AnyFileType";
  if (decoy_) { pathOut = name; delay(1500); return true; }  // pretend
  std::vector<uint8_t> out;
  if (!buildBackup(password, out)) return false;
  if (SD.exists(name)) SD.remove(name);  // replace an older backup left on the card
  File f = SD.open(name, FILE_WRITE);
  if (!f) return false;
  size_t w = f.write(out.data(), out.size());
  f.close();
  if (w != out.size()) { SD.remove(name); return false; }
  pathOut = name;
  return true;
}

// Appends the backup (plus the 20-byte tail) to the end of an existing file. Photos,
// music, PDFs and most documents still open normally with extra data at the end.
bool Vault::hideBackupIn(const String& password, const String& path) {
  if (!unlocked_) return false;
  if (decoy_) { delay(1500); return true; }  // pretend
  std::vector<uint8_t> out;
  if (!buildBackup(password, out)) return false;
  uint8_t tail[TAIL_LEN];
  randomBytes(tail, 16);
  putU32(tail + 16, (uint32_t)out.size() ^ lengthMask(tail));
  out.insert(out.end(), tail, tail + TAIL_LEN);
  File f = SD.open(path, FILE_APPEND);
  if (!f) return false;
  size_t w = f.write(out.data(), out.size());
  f.close();
  return w == out.size();
}

// Restore: decrypt with the password alone, then re-key for THIS Cardputer (new salt, new
// device-bound key). Nothing is written yet; the caller calls commitNew().
LoadResult Vault::loadBackup(const String& path, const String& password) {
  lock();
  LoadResult r = readBackupFile(path, password);
  if (r != LoadResult::OK) { lock(); return r; }
  // Backups restore passwords only (older backups may still hold notes or memos).
  for (size_t i = 0; i < entries.size();) {
    if (entries[i].type != ENTRY_PASSWORD) entries.erase(entries.begin() + i);
    else i++;
  }
  if (!devHasKey()) devCreate(calibrateIterations());
  randomBytes(salt_, SALT_LEN);
  if (!deriveBoundKey(password, salt_, key_)) { lock(); return LoadResult::IO_ERROR; }
  seq_ = 0;
  curSlot_ = -1;
  unlocked_ = true;
  return LoadResult::OK;
}

// Self-wipe (50th wrong password). Overwriting the slots alone would be enough, and
// forgetting the device key alone would be enough too: we do both. Voice memos stay on the
// card but their keys were inside the vault, so they are unreadable random data from now on.
void Vault::destroy() {
  if (storeReady()) {
    std::vector<uint8_t> junk(4096);
    for (int s = 0; s < 2; s++) {
      randomBytes(junk.data(), junk.size());
      slotWrite(s, junk.data(), junk.size());
    }
  }
  devWipe();
}

std::vector<Extent> Vault::memoExtents() const {
  std::vector<Extent> v;
  for (const auto& e : entries) {
    if (e.type != ENTRY_MEMO) continue;
    int comma = e.user.indexOf(',');
    if (comma < 0) continue;
    v.push_back({(uint32_t)e.user.substring(0, comma).toInt(), (uint32_t)e.user.substring(comma + 1).toInt()});
  }
  return v;
}

// ---------------------------------------------------------------- decoy

// ---- The decoy vault ----
// From the 5th wrong password (or the decoy password / decoy keys), the user is shown a FAKE
// vault built from the word lists below. It's generated from a seed that depends on the typed
// password and the device key, so the same password always shows the same fake contents and
// it looks consistent if someone comes back to it. It exists only in RAM: saves "succeed"
// but write nothing.
//
// Honest limit: this file is public, so someone who has read it can recognise these lists.
// The decoy is there to fool a casual snooper, not an expert.
//
// Small deterministic generator (xoshiro128**): NOT for anything secret, just fake data.
struct DecoyRng {
  uint32_t s[4];
  explicit DecoyRng(const uint8_t* seed) { memcpy(s, seed, 16); if (!(s[0] | s[1] | s[2] | s[3])) s[0] = 1; }
  uint32_t next() {  // xoshiro128**
    uint32_t r = rotl(s[1] * 5, 7) * 9, t = s[1] << 9;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 11);
    return r;
  }
  uint32_t below(uint32_t n) { return n ? next() % n : 0; }
  static uint32_t rotl(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }
};

static const char* D_SITES[] = {"Gmail", "Amazon", "Netflix", "Facebook", "Instagram", "Spotify",
  "Bank", "Credit card", "PayPal", "Work email", "Wi-Fi", "Library", "Etsy", "Hulu", "Apple ID",
  "Electric co.", "Phone carrier", "School portal", "Discord", "Steam", "eBay", "Pharmacy"};
static const char* D_FIRST[] = {"alex", "jamie", "sam", "taylor", "jordan", "casey", "morgan", "riley", "pat", "chris"};
static const char* D_LAST[] = {"smith", "lee", "brown", "miller", "davis", "clark", "lewis", "walker", "hall", "young"};
static const char* D_WORDS[] = {"sunshine", "dragon", "monkey", "summer", "blue", "garden", "coffee", "tiger",
  "river", "pumpkin", "maple", "rocket", "kitty", "winter", "shadow", "lucky"};
static const char* D_NOTES[][2] = {
  {"Groceries", "eggs\nmilk\nbread\nbananas\ncoffee\npaper towels"},
  {"Gift ideas", "mom - scarf\ndad - book\nkids - lego"},
  {"Car", "oil change every 5k\ntire pressure 35"},
  {"To do", "call dentist\nreturn library books\npay water bill"},
  {"Movies", "watch list:\n- the one with the boat\n- that documentary"},
};

void Vault::openDecoy(const String& password) {
  lock();
  uint8_t seed[32];
  devDecoySeed(password, seed);
  DecoyRng rng(seed);
  wipe(seed, sizeof(seed));

  const size_t nSites = sizeof(D_SITES) / sizeof(D_SITES[0]);
  String first = D_FIRST[rng.below(10)], last = D_LAST[rng.below(10)];
  String handle = first + "." + last + String(10 + rng.below(89));
  int count = 5 + rng.below(6);
  bool used[32] = {false};
  for (int i = 0; i < count; i++) {
    int s;
    do { s = rng.below(nSites); } while (used[s]);
    used[s] = true;
    Entry e;
    e.type = ENTRY_PASSWORD;
    e.label = D_SITES[s];
    e.user = (rng.below(3) == 0) ? handle : handle + "@gmail.com";
    // weak-but-plausible human passwords
    String pw = D_WORDS[rng.below(16)];
    if (rng.below(2)) pw.setCharAt(0, toupper(pw[0]));
    pw += String(rng.below(100));
    if (rng.below(2)) pw += "!";
    e.secret = pw;
    entries.push_back(e);
  }
  int notes = 1 + rng.below(3);
  bool usedN[8] = {false};
  for (int i = 0; i < notes; i++) {
    int n;
    do { n = rng.below(5); } while (usedN[n]);
    usedN[n] = true;
    Entry e;
    e.type = ENTRY_NOTE;
    e.label = D_NOTES[n][0];
    e.secret = D_NOTES[n][1];
    entries.push_back(e);
  }
  settings = Settings();
  decoy_ = true;
  unlocked_ = true;
}

void Vault::clearEntries() {
  for (auto& e : entries) {
    wipeString(e.label);
    wipeString(e.user);
    wipeString(e.secret);
  }
  entries.clear();
  entries.shrink_to_fit();
}

void Vault::lock() {
  wipe(key_, KEY_LEN);
  clearEntries();
  settings = Settings();
  unlocked_ = false;
  decoy_ = false;
  curSlot_ = -1;
}

}  // namespace ck
