// ck_vault.h — the vault: what it holds, how it's encrypted and saved, backups, and the decoy.
//
// IN MEMORY the vault is just a list of entries (passwords, notes, voice memos) plus a couple
// of settings. ON THE CARD it is one encrypted blob in each of the two private-area slots:
//
//   slot   = salt[16] | nonce[12] | length u32 | ciphertext | tag[16] | random padding
//   key    = HMAC-SHA256(deviceKey, PBKDF2-SHA256(password, salt, iterations))
//   cipher = AES-256-GCM; the first 32 bytes (salt, nonce, length) are authenticated too
//
// The plaintext inside is a simple binary format (all numbers little-endian):
//
//   "CKD2" | sequence u32 | recent u16 | lockSeconds u16 | entryCount u16 | entries...
//   entry  = type u8 | label | user | secret      (each string: length u16 + bytes)
//
// BACKUPS use the same plaintext, but are keyed by the password ONLY (no device key), so they
// open on any Cardputer, or on a PC with tools/CardKey Backup Reader.html:
//
//   backup = salt[16] | nonce[12] | maskedIterations u32 | ciphertext | tag[16]
//   key    = PBKDF2-SHA256(password, salt, iterations)
//   maskedIterations = iterations XOR first 4 bytes of HMAC-SHA256(salt, "iterations")
//
// There's no "CardKey" header: the file looks like random bytes. (Anyone who reads this code
// can still recognise one; the protection is the encryption, not the disguise.) A backup can
// also be HIDDEN at the end of another file (see hideBackupIn).
#pragma once
#include <Arduino.h>
#include <vector>
#include "ck_crypto.h"
#include "ck_store.h"

namespace ck {

enum EntryType : uint8_t { ENTRY_PASSWORD = 1, ENTRY_NOTE = 2, ENTRY_MEMO = 3 };

// One record. The three string fields mean different things per type:
//   Password: label = site name, user = username, secret = password
//   Note:     label = title,                      secret = body
//   Memo:     label = title, user = "start,count" (its sectors in the private area),
//             secret = the memo's own random 32-byte key, as hex
struct Entry {
  uint8_t type = ENTRY_PASSWORD;
  String label;
  String user;
  String secret;
};

struct Settings {
  uint16_t recent = 0;         // the first `recent` entries (max 3) are the most recently typed logins
  uint16_t lockSeconds = 15;   // auto-lock after this many idle seconds
};

enum class LoadResult { OK, NO_VAULT, WRONG_PASSWORD, CORRUPT, IO_ERROR };

// Limits that keep RAM use safe (the original Cardputer has no PSRAM, ~300 KB of heap).
constexpr size_t MAX_PLAINTEXT = 48 * 1024;
constexpr size_t MAX_ENTRIES   = 300;
constexpr size_t MAX_FIELD     = 128;
constexpr size_t MAX_NOTE_BODY = 4000;

class Vault {
 public:
  bool exists();                                   // is there a vault in this card's private area?
  LoadResult unlock(const String& password);       // opens the newest good slot
  bool create(const String& password);             // new empty vault + new device key (card must be set up)
  bool commitNew();                                // write the open vault to BOTH slots
  bool save();                                     // re-encrypt into the other slot (fresh nonce)
  bool checkPassword(const String& password);      // re-checks the master password while open
  bool changePassword(const String& newPassword);  // new salt + key, rewrites both slots

  // Backups go on the PUBLIC part (the caller takes the card from the computer first).
  bool exportBackup(const String& password, String& pathOut);
  bool hideBackupIn(const String& password, const String& path);  // append to the end of any file
  // Opens a backup into memory and ties it to this Cardputer. The caller then calls commitNew()
  // (after storeSetupCard() if the card has no private area yet).
  LoadResult loadBackup(const String& path, const String& password);

  void openDecoy(const String& password);          // fake vault in RAM; nothing is ever written
  bool isDecoy() const { return decoy_; }
  void lock();                                     // wipe everything from RAM
  static void destroy();                           // self-wipe: scramble both slots, forget the device key

  std::vector<Extent> memoExtents() const;         // private-area space used by memos

  std::vector<Entry> entries;
  Settings settings;

 private:
  bool unlocked_ = false;
  bool decoy_ = false;
  uint8_t key_[KEY_LEN] = {0};   // the vault key while unlocked
  uint8_t salt_[SALT_LEN] = {0};
  uint32_t seq_ = 0;             // save counter: tells which slot is newer
  int curSlot_ = -1;             // slot written last (-1 = none yet)

  size_t plaintextSize() const;
  bool serialize(std::vector<uint8_t>& out) const;
  bool deserialize(const uint8_t* p, size_t n);
  bool encryptBlob(std::vector<uint8_t>& out);
  bool writeSlot(int slot);
  LoadResult readBackupFile(const String& path, const String& password);
  LoadResult decodeBackup(const uint8_t* h, size_t size, const String& password);
  bool buildBackup(const String& password, std::vector<uint8_t>& out);
  void clearEntries();
};

}  // namespace ck
