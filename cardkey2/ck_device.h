// ck_device.h — small secrets and settings kept in the Cardputer's own flash memory.
//
// WHY A "DEVICE KEY"?
// -------------------
// If the vault were protected by the password alone, anyone who copied the SD card could
// try billions of passwords on a fast computer. So the first time a vault is created, the
// Cardputer makes a random 32-byte DEVICE KEY and stores it in its internal flash (the ESP32's
// "NVS" key-value store, through the Arduino Preferences library), never on the SD card.
// The vault key is then:
//
//     vaultKey = HMAC-SHA256(deviceKey, PBKDF2(password, salt, iterations))
//
// An SD card on its own is useless: without the device key, no password guess can be checked.
// Guessing has to happen on the Cardputer itself, at ~1.5 s per try, with the wrong-attempt
// rules (delays, decoy, self-wipe) on top.
//
// Limits worth knowing: NVS is not encrypted on a stock ESP32. Someone with the device,
// a USB cable and the right tools can dump the flash and read the device key; then they can
// guess passwords offline (still slowed by PBKDF2). A strong master password is what protects
// you in that case. ESP32 "flash encryption" would close that gap, but it is a one-way fuse
// setting that can brick a board if done wrong, so CardKey leaves it to advanced users.
//
// Everything stored here lives in the NVS namespace "cardkey":
//   devkey  32 bytes   the device key
//   iters   u32        PBKDF2 iterations, calibrated to ~1.5 s on this chip
//   fails   u8         wrong-password counter (survives reboots)
//   decoyh  32 bytes   HMAC(deviceKey, decoy password): checks the decoy password without storing it
//   quick   bytes      keys-only unlock: the master password, AES-GCM encrypted with a device-key-derived key
//   slow    bool       slow auto-typing
//   combo / dcombo     the unlock and decoy key combos (see ck_combo.cpp)
#pragma once
#include <Arduino.h>

namespace ck {

constexpr size_t DEVICE_KEY_LEN = 32;

// ---- device key
bool devHasKey();                              // has this Cardputer been set up?
bool devGetKey(uint8_t* out);                  // copies the 32-byte key (caller wipes it)
void devCreate(uint32_t iterations);           // NEW device key: anything tied to the old one stops working
void devWipe();                                // self-wipe: forget the device key and everything tied to it
uint32_t devIterations();

// ---- wrong-password counter
uint8_t devFailCount();
void devSetFailCount(uint8_t n);

// ---- keys-only unlock (the master password kept on the device)
bool devHasQuickUnlock();
bool devSetQuickUnlock(const String& password);
bool devGetQuickUnlock(String& passwordOut);   // caller wipes passwordOut
void devClearQuickUnlock();

// ---- decoy password (only a keyed hash is stored)
bool devHasDecoyPassword();
void devSetDecoyPassword(const String& pw);
void devClearDecoyPassword();
bool devIsDecoyPassword(const String& pw);
// Seed for the decoy vault's fake contents: the same password always shows the same fake data.
void devDecoySeed(const String& pw, uint8_t out[32]);

// ---- typing speed
bool devSlowTyping();
void devSetSlowTyping(bool slow);

}  // namespace ck
