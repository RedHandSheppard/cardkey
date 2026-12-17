// CardKey v2 — a USB keyboard with a hidden, encrypted password vault, for the M5Stack Cardputer.
//
// WHAT IT DOES
// ------------
// Plugged into a computer, the Cardputer acts as an ordinary USB keyboard (and, if an SD card
// is in, a USB drive). Nothing on screen; it just types. Holding a secret key combo opens the
// vault: passwords it can type into the computer for you, notes and voice memos, all encrypted
// on the SD card in an area the computer can't see.
//
// HOW THE CODE IS ORGANISED (read the files in this order to learn the system)
//   ck_crypto   the crypto toolbox: random numbers, PBKDF2, AES-256-GCM, wiping secrets
//   ck_device   secrets kept in the Cardputer's own flash: the device key, counters, settings
//   ck_store    the SD card split into a public USB drive and a hidden private area
//   ck_vault    the vault: format, encryption, saving, backups, the decoy vault
//   ck_memo     encrypted voice memos streamed into the private area
//   ck_combo    the secret key combos that open the vault
//   ck_ui       screens and keyboard input for the vault
//   this file   setup/loop, keyboard mode, the USB drive, and every menu and flow
//
// BUILD SETTINGS (Arduino IDE)
//   Board: M5Stack > M5Cardputer (M5Stack board package)
//   Tools > USB Mode: USB-OTG (TinyUSB)      Tools > USB CDC On Boot: Disabled
//   Tools > USB MSC On Boot: Disabled        Library: M5Cardputer (brings M5Unified + M5GFX)
// Crypto comes from mbedtls, which is built into the ESP32 Arduino core: nothing else to install.

#include <M5Cardputer.h>
#include <SPI.h>
#include <SD.h>
#include <USB.h>
#include <USBHIDKeyboard.h>
#include <algorithm>
#include <strings.h>

#include "ck_crypto.h"
#include "ck_vault.h"
#include "ck_ui.h"
#include "ck_combo.h"
#include "ck_device.h"
#include "ck_memo.h"
#include "ck_store.h"
#include "USBMSC.h"

// SD card pins on the Cardputer (it uses SPI, not the faster SD_MMC bus).
#define SD_SCK  40
#define SD_MISO 39
#define SD_MOSI 14
#define SD_CS   12

static const uint8_t WIPE_AFTER_FAILS = 50;   // wrong passwords before the self-wipe
static const uint8_t DECOY_AFTER_FAILS = 5;   // from this wrong password on, the decoy opens
static const size_t MAX_MASTER_LEN = 64;
static const uint32_t SPLASH_MS = 2500;

USBHIDKeyboard Keyboard;
USBMSC msc;                            // the SD card's public part, as a USB drive
volatile uint32_t lastHostWrite = 0;   // millis() of the computer's last write to the card
volatile uint32_t exposedSectors = 0;  // how big the card looks to the computer (public part only)
volatile bool hostHasCard = false;     // false while the Cardputer has borrowed the card
ck::Vault vault;
bool sdReady = false;                  // an SD card was found at boot (otherwise: plain keyboard)

// Forward declarations. (The Arduino IDE usually generates these, but listing them makes
// the sketch build the same way in every tool.)
static int32_t mscRead(uint32_t lba, uint32_t offset, void* buffer, uint32_t bufsize);
static int32_t mscWrite(uint32_t lba, uint32_t offset, uint8_t* buffer, uint32_t bufsize);
static bool mscStartStop(uint8_t power_condition, bool start, bool load_eject);
bool mountSD();
void keyboardStep();
void playSplash();
void openVault();
void openDecoyDirect();
void keysOnlyFlow();
bool createVaultFlow();
bool unlockFlow();
void mainMenu();
void passwordsMenu();
void passwordEdit(int i);
void notesMenu();
void noteEdit(int i);
void settingsMenu();
int addEntry(uint8_t type, const char* prompt);
bool deleteEntry(int i);
bool saveVault();
std::vector<int> entriesOfType(uint8_t type);
String stars(size_t n);
void changeMasterFlow();
int askNewMasterPassword(String& out);
void typeOverUSB(const String& text);
void toggleTypingSpeed();
int markUsed(int i);
bool setupCardFlow();
bool confirmErase(const String& why);
bool restoreFlow();
String pickFile(const String& title);
void giveCardToComputer();
bool takeCardFromComputer();
void recordMemo();
void playMemo(int i);
static bool memoExtent(const ck::Entry& e, ck::Extent& out);
void decoyPasswordFlow();
void exportBackupFlow();

// ============================================================ setup / loop

void setup() {
  ck::rngInitAtBoot();  // must be first: it borrows the ADC before anything else uses it

  auto cfg = M5.config();
  M5Cardputer.begin(cfg, true);  // true = enable the keyboard
  ck::uiBegin();
  ck::uiScreenOff();

  sdReady = mountSD();
  if (sdReady) ck::storeProbe();

  // USB devices must be declared before USB.begin(): a composite device that is both a
  // keyboard and a drive. The drive reports "no media" until giveCardToComputer().
  msc.vendorID("Generic");
  msc.productID("Card Reader");
  msc.productRevision("1.0");
  msc.onRead(mscRead);
  msc.onWrite(mscWrite);
  msc.onStartStop(mscStartStop);
  msc.mediaPresent(false);

  Keyboard.begin();
  USB.begin();
  ck::comboLoad();

  playSplash();
  giveCardToComputer();
}

void loop() {
  keyboardStep();
  delay(2);
}

bool mountSD() {
  SPI.begin(SD_SCK, SD_MISO, SD_MOSI, SD_CS);
  return SD.begin(SD_CS, SPI, 25000000);  // 25 MHz SPI
}

// The "USB Keyboard" screen and the jingle (rising = vault found, falling = none).
// Shown at power-on and every time the vault closes, so the device always looks the same.
void playSplash() {
  uint32_t t0 = millis();
  ck::uiScreenOn();
  ck::drawSplash();
  ck::startupChime(sdReady && vault.exists());
  while (millis() - t0 < SPLASH_MS) delay(10);
  ck::uiScreenOff();
  ck::waitAllReleased();
}

// ============================================================ the USB drive
//
// When the computer reads or writes the drive, TinyUSB calls these with a sector number
// (lba) and a buffer. We pass them straight to the SD card with readRAW/writeRAW.
// SECURITY: they refuse anything at or beyond exposedSectors, which is where the private
// area starts, so the computer can never touch the vault or memos.

// True if sectors [lba, lba + count) all lie inside the public part. Written so that huge
// lba values can't wrap around past the check.
static bool hostRangeOk(uint32_t lba, uint32_t count) {
  return hostHasCard && lba < exposedSectors && count <= exposedSectors - lba;
}

static int32_t mscRead(uint32_t lba, uint32_t offset, void* buffer, uint32_t bufsize) {
  const uint32_t ss = SD.sectorSize();
  if (offset != 0 || ss == 0 || bufsize % ss != 0 || !hostRangeOk(lba, bufsize / ss)) return -1;
  for (uint32_t i = 0; i < bufsize / ss; i++)
    if (!SD.readRAW((uint8_t*)buffer + i * ss, lba + i)) return -1;
  return bufsize;
}

static int32_t mscWrite(uint32_t lba, uint32_t offset, uint8_t* buffer, uint32_t bufsize) {
  const uint32_t ss = SD.sectorSize();
  if (offset != 0 || ss == 0 || bufsize % ss != 0 || !hostRangeOk(lba, bufsize / ss)) return -1;
  lastHostWrite = millis();
  for (uint32_t i = 0; i < bufsize / ss; i++)
    if (!SD.writeRAW(buffer + i * ss, lba + i)) return -1;
  lastHostWrite = millis();
  return bufsize;
}

static bool mscStartStop(uint8_t, bool, bool) {
  return true;  // "eject" from the computer: nothing to do
}

// Two things must never write the PUBLIC part's file system at the same time, or it gets
// corrupted. The computer normally owns it. The Cardputer only borrows it for a moment
// (backup export/restore, card setup), and while it does, the drive looks "ejected".
// The private area needs none of this: the computer can't see it.

// Give the card to the computer (the normal state).
void giveCardToComputer() {
  if (!sdReady) return;
  SD.end();                 // flush anything the Cardputer wrote
  sdReady = mountSD();
  if (!sdReady) return;
  ck::storeProbe();
  exposedSectors = ck::storeExposedSectors();
  msc.begin(exposedSectors, SD.sectorSize());
  hostHasCard = true;
  msc.mediaPresent(true);
}

// Borrow the card back. Waits while the computer is still writing (copying a file, say).
// Returns false if the user gave up.
bool takeCardFromComputer() {
  while (lastHostWrite != 0 && millis() - lastHostWrite < 3000) {
    ck::showStatus("Please wait", "The computer is using the card...");
    ck::drawHint("` cancel");
    ck::Key k = ck::pollKey();
    if (ck::keyBack(k)) return false;
    delay(100);
  }
  msc.mediaPresent(false);  // to the computer it looks like the card was taken out
  hostHasCard = false;
  delay(300);
  SD.end();                 // forget any cached view of the files: the computer may have changed them
  sdReady = mountSD();
  return sdReady;
}

// ============================================================ keyboard mode

// Called over and over from loop(). Every time the set of held keys changes, either open the
// vault (if the exact unlock or decoy combo is held) or forward the keys to the computer.
void keyboardStep() {
  M5Cardputer.update();
  auto& kb = M5Cardputer.Keyboard;
  if (!kb.isChange()) return;

  // No SD card at boot = no vault, so behave as a plain keyboard: no combos at all.
  if (sdReady) {
    bool decoyKeys = ck::decoyComboHeldNow();
    if (decoyKeys || ck::comboHeldNow()) {
      Keyboard.releaseAll();      // the computer must not see the combo as held keys
      ck::waitAllReleased();
      if (decoyKeys) openDecoyDirect(); else openVault();
      vault.lock();               // always wipe on the way out, however we left
      playSplash();
      Keyboard.releaseAll();
      return;
    }
  }

  if (kb.isPressed()) {
    KeyReport report;
    memset(&report, 0, sizeof(report));
    ck::buildHidReport(report.modifiers, report.keys);
    Keyboard.sendReport(&report);
  } else {
    Keyboard.releaseAll();
  }
}

// ============================================================ opening the vault

void openVault() {
  ck::uiScreenOn();
  ck::noteActivity();

  bool open = false;
  if (vault.exists() && ck::devHasQuickUnlock()) {
    // Keys-only unlock: the master password is kept on this Cardputer (see ck_device.h).
    String pw;
    if (ck::devGetQuickUnlock(pw)) {
      ck::showStatus("Unlocking", "One moment...");
      open = vault.unlock(pw) == ck::LoadResult::OK;
      if (open) ck::devSetFailCount(0);
      else vault.lock();
      ck::noteActivity();
    }
    ck::wipeString(pw);
  }
  // Otherwise (or if the stored password stopped working) ask for it.
  if (!open) open = vault.exists() ? unlockFlow() : createVaultFlow();
  if (!open) return;

  ck::uiSetLockSeconds(ck::Settings().lockSeconds);
  mainMenu();
}

// Decoy keys: straight to the fake vault, no password.
void openDecoyDirect() {
  ck::uiScreenOn();
  ck::noteActivity();
  ck::showStatus("Unlocking", "One moment...");
  delay(1500);  // same feel as a real unlock
  vault.openDecoy(String("\x01" "decoy-keys"));  // fixed seed: the same fake vault every time
  ck::uiSetLockSeconds(ck::Settings().lockSeconds);
  mainMenu();
}

// Warns that the card will be erased. Returns true only on a clear yes.
bool confirmErase(const String& why) {
  if (!ck::showMessage("Card setup", why + " This ERASES EVERYTHING on the card. Copy off any files you want to keep first.")) return false;
  return ck::confirm("Erase card?", "Erase the card and set it up now?") == ck::UI_OK;
}

// Splits the card into the public part and the private area (one time; erases the card).
bool setupCardFlow() {
  if (!takeCardFromComputer()) { giveCardToComputer(); return false; }
  bool ok = ck::storeSetupCard([](const char* msg) { ck::showStatus("Setting up card", msg); });
  giveCardToComputer();  // remounts and re-reads the new partition table
  ck::noteActivity();
  if (!ok || !ck::storeReady()) {
    ck::showMessage("Setup failed", "Couldn't set up the card. Is it at least 512 MB?");
    return false;
  }
  return true;
}

bool createVaultFlow() {
  const std::vector<String> choices = {"Create new vault", "Restore from backup"};
  ck::MenuEvent ev = ck::listScreen("No vault found", choices, 0, "ENTER pick   ` cancel");
  if (ev.type != ck::M_SELECT) return false;
  if (ev.index == 1) return restoreFlow();

  String pw;
  if (askNewMasterPassword(pw) != ck::UI_OK) return false;

  if (!ck::storeReady()) {
    if (!confirmErase("The vault needs a private area on the card.") || !setupCardFlow()) {
      ck::wipeString(pw);
      return false;
    }
  }
  ck::showStatus("Creating vault", "One moment...");
  bool ok = vault.create(pw);
  ck::wipeString(pw);
  if (!ok) {
    ck::showMessage("Error", "Could not write to the SD card.");
    return false;
  }
  ck::showMessage("Vault created", "Don't forget your master password. It can't be recovered. Tip: Settings > Export backup.");
  return !ck::lockDue();
}

// Asks for a new master password twice. Any length is allowed, but weak ones get a clear
// warning and a "use it anyway?" question. Returns UI_OK with the password in `out`.
int askNewMasterPassword(String& out) {
  for (;;) {
    String p1, p2;
    int r = ck::textInput("New master password", p1, true, MAX_MASTER_LEN, false, true);
    if (r != ck::UI_OK) { ck::wipeString(p1); return r; }
    if (p1.length() == 0) {
      if (!ck::showMessage("Empty", "Type a password. 3-4 random words with a number works well.")) return ck::UI_TIMEOUT;
      continue;
    }
    if (ck::passwordStrength(p1) < 2) {
      if (!ck::showMessage("Weak password", "If someone gets your Cardputer they could guess this. "
                           "Try 12+ characters, or 3-4 random words with a number.")) { ck::wipeString(p1); return ck::UI_TIMEOUT; }
      int c = ck::confirm("Weak password", "Use this weak password anyway?");
      if (c != ck::UI_OK) { ck::wipeString(p1); if (c == ck::UI_TIMEOUT) return c; continue; }
    }
    r = ck::textInput("Type it again", p2, true, MAX_MASTER_LEN);
    if (r != ck::UI_OK) { ck::wipeString(p1); ck::wipeString(p2); return r; }
    bool same = (p1 == p2);
    ck::wipeString(p2);
    if (!same) {
      ck::wipeString(p1);
      if (!ck::showMessage("No match", "The two passwords were different. Try again.")) return ck::UI_TIMEOUT;
      continue;
    }
    out = p1;
    ck::wipeString(p1);
    return ck::UI_OK;
  }
}

// THE WRONG-PASSWORD RULES
//   * Attempts 1-4 say "wrong", with a growing wait before the next try (1, 2, 4, 8 s).
//   * From attempt 5 on, ANY password seems to work and opens a decoy vault, so a guesser
//     can't tell whether they got in.
//   * The real password always opens the real vault, and resets the count to 0.
//   * The count is stored in flash, so switching off doesn't reset it.
//   * Attempt 50 destroys the real vault for good (only a backup can bring it back).
//     The decoy still opens as usual, so nothing looks different.
//   * The decoy password (Settings) is not counted: it just opens the decoy.
bool unlockFlow() {
  for (;;) {
    uint8_t fails = ck::devFailCount();
    if (fails > 0 && fails < DECOY_AFTER_FAILS) {
      uint32_t waitS = 1UL << (fails - 1);
      for (uint32_t s = waitS; s > 0; s--) {
        ck::showStatus("Please wait", "Wrong password. Try again in " + String(s) + "s");
        delay(1000);
      }
      ck::noteActivity();
    }

    String pw;
    int r = ck::textInput("Vault password", pw, true, MAX_MASTER_LEN);
    if (r != ck::UI_OK) { ck::wipeString(pw); return false; }

    ck::showStatus("Unlocking", "One moment...");
    ck::LoadResult res = vault.unlock(pw);
    ck::noteActivity();

    if (res == ck::LoadResult::OK) {
      ck::wipeString(pw);
      ck::devSetFailCount(0);
      return true;
    }
    if (res == ck::LoadResult::WRONG_PASSWORD) {
      if (ck::devIsDecoyPassword(pw)) {
        vault.openDecoy(pw);
        ck::wipeString(pw);
        return true;
      }
      if (fails < 250) fails++;
      ck::devSetFailCount(fails);
      if (fails >= DECOY_AFTER_FAILS) {
        vault.openDecoy(pw);  // before destroy(): the decoy seed uses the device key
        ck::wipeString(pw);
        if (fails >= WIPE_AFTER_FAILS) ck::Vault::destroy();
        return true;
      }
      ck::wipeString(pw);
      ck::beep(400, 150);
      continue;
    }
    ck::wipeString(pw);
    switch (res) {
      case ck::LoadResult::NO_VAULT:
        ck::showMessage("No vault", "No vault found on this card.");
        return false;
      case ck::LoadResult::CORRUPT:
        ck::showMessage("Vault damaged", "The vault can't be read. Restore it from a backup.");
        return false;
      default:
        ck::showMessage("SD error", "Couldn't read the SD card. Check it's inserted.");
        return false;
    }
  }
}

// ============================================================ helpers

// Save after any change. Returns false (and says so) if the SD write failed.
bool saveVault() {
  ck::showStatus("Saving", "One moment...");
  bool ok = vault.save();
  ck::noteActivity();
  if (!ok) ck::showMessage("Save failed", "Couldn't write to the SD card. Your last change was NOT saved.");
  return ok;
}

// Indexes of entries of one type, sorted by label (A-Z, ignoring case).
std::vector<int> entriesOfType(uint8_t type) {
  std::vector<int> idx;
  for (int i = 0; i < (int)vault.entries.size(); i++)
    if (vault.entries[i].type == type) idx.push_back(i);
  std::sort(idx.begin(), idx.end(), [](int a, int b) {
    int c = strcasecmp(vault.entries[a].label.c_str(), vault.entries[b].label.c_str());
    return c != 0 ? c < 0 : a < b;
  });
  return idx;
}

// Stars for a hidden password, capped at 12 so the length isn't obvious for long ones.
String stars(size_t n) {
  String s;
  for (size_t i = 0; i < n && i < 12; i++) s += '*';
  return s;
}

// ============================================================ main menu and settings

void mainMenu() {
  const std::vector<String> items = {"Passwords", "Notes", "Settings"};
  int sel = 0;
  for (;;) {
    ck::MenuEvent ev = ck::listScreen("CardKey", items, sel, "ENTER open   ` lock");
    if (ev.type == ck::M_BACK || ev.type == ck::M_TIMEOUT) return;
    if (ev.type != ck::M_SELECT) continue;
    sel = ev.index;
    if (sel == 0) passwordsMenu();
    else if (sel == 1) notesMenu();
    else settingsMenu();
    if (ck::lockDue()) return;
  }
}

// Inside the decoy, settings changes are "pretend": they look like they work but are never
// saved, because saving them would reveal or damage the real setup.
static bool s_decoyKeysOnly = false;

void settingsMenu() {
  int sel = 0;
  for (;;) {
    bool keysOnly = vault.isDecoy() ? s_decoyKeysOnly : ck::devHasQuickUnlock();
    const std::vector<String> items = {"Change master pass", "Decoy password", "Unlock keys", "Decoy keys",
                                       String("Keys-only: ") + (keysOnly ? "on" : "off"), "Export backup"};
    ck::MenuEvent ev = ck::listScreen("Settings", items, sel, "");
    if (ev.type == ck::M_BACK || ev.type == ck::M_TIMEOUT) return;
    if (ev.type != ck::M_SELECT) continue;
    sel = ev.index;
    if (sel == 0) changeMasterFlow();
    else if (sel == 1) decoyPasswordFlow();
    else if (sel == 2) ck::comboSetupFlow(vault.isDecoy());
    else if (sel == 3) ck::decoyComboSetupFlow(vault.isDecoy());
    else if (sel == 4) keysOnlyFlow();
    else exportBackupFlow();
    if (ck::lockDue()) return;
  }
}

// Keys-only unlock: asks for the master password once and keeps it on this Cardputer,
// encrypted with its device key. After that the unlock keys open the vault with no prompt.
void keysOnlyFlow() {
  bool on = vault.isDecoy() ? s_decoyKeysOnly : ck::devHasQuickUnlock();
  if (on) {
    if (ck::confirm("Keys-only", "Turn off keys-only unlock? You'll type the password again.") != ck::UI_OK) return;
    if (vault.isDecoy()) s_decoyKeysOnly = false; else ck::devClearQuickUnlock();
    ck::showMessage("Off", "The unlock keys ask for your password again.", 1500);
    return;
  }
  // fn + ctrl is printed in this code for everyone to see, so it can't be the only lock.
  if (ck::comboIsDefault()) {
    ck::showMessage("Keys-only", "First set your own unlock keys (Settings > Unlock keys). fn + ctrl is too well known.");
    return;
  }
  if (!ck::showMessage("Keys-only", "Your unlock keys open the vault with no password. Anyone who learns "
                       "the keys gets in, so pick keys that aren't obvious. Backups still need the password.")) return;
  if (ck::confirm("Keys-only", "Turn on keys-only unlock?") != ck::UI_OK) return;
  String pw;
  if (ck::textInput("Master password", pw, true, MAX_MASTER_LEN) != ck::UI_OK) { ck::wipeString(pw); return; }
  ck::showStatus("Checking", "One moment...");
  bool ok = vault.isDecoy() || vault.checkPassword(pw);
  if (!ok) {
    ck::wipeString(pw);
    ck::beep(400, 150);
    ck::showMessage("Wrong password", "Keys-only unlock is still off.");
    return;
  }
  if (vault.isDecoy()) s_decoyKeysOnly = true;
  else ok = ck::devSetQuickUnlock(pw);
  ck::wipeString(pw);
  ck::noteActivity();
  ck::showMessage(ok ? "On" : "Failed", ok ? "Your unlock keys now open the vault straight away." : "Couldn't save the setting.");
}

void changeMasterFlow() {
  String cur;
  if (ck::textInput("Current password", cur, true, MAX_MASTER_LEN) != ck::UI_OK) {
    ck::wipeString(cur);
    return;
  }
  ck::showStatus("Checking", "One moment...");
  bool ok = vault.checkPassword(cur);
  ck::wipeString(cur);
  if (!ok) {
    ck::beep(400, 150);
    ck::showMessage("Wrong password", "Master password not changed.");
    return;
  }

  String pw;
  if (askNewMasterPassword(pw) != ck::UI_OK) return;
  ck::showStatus("Saving", "Re-encrypting vault...");
  ok = vault.changePassword(pw);
  if (ok && ck::devHasQuickUnlock()) ck::devSetQuickUnlock(pw);  // keep keys-only unlock working
  ck::wipeString(pw);
  ck::noteActivity();
  if (ok) ck::showMessage("Done", "Master password changed. Old backups still open with the old one.");
  else ck::showMessage("Save failed", "Nothing changed. Your old password still works.");
}

// Set, change or remove the decoy password.
void decoyPasswordFlow() {
  bool has = vault.isDecoy() || ck::devHasDecoyPassword();
  if (!ck::showMessage("Decoy password", has
        ? "One is set. Type a new one, or leave it blank to remove it."
        : "At unlock, this password opens a fake vault with random info. Leave blank to cancel.")) return;
  String p1;
  if (ck::textInput("Decoy password", p1, true, MAX_MASTER_LEN) != ck::UI_OK) { ck::wipeString(p1); return; }
  if (p1.length() == 0) {
    if (has && ck::confirm("Decoy password", "Remove the decoy password?") == ck::UI_OK) {
      if (!vault.isDecoy()) ck::devClearDecoyPassword();
      ck::showMessage("Removed", "No decoy password now.", 1500);
    }
    return;
  }
  ck::showStatus("Checking", "One moment...");
  if (!vault.isDecoy() && vault.checkPassword(p1)) {
    ck::wipeString(p1);
    ck::showMessage("Not allowed", "The decoy password can't be your master password.");
    return;
  }
  String p2;
  if (ck::textInput("Type it again", p2, true, MAX_MASTER_LEN) != ck::UI_OK || p1 != p2) {
    bool timedOut = ck::lockDue();
    ck::wipeString(p1); ck::wipeString(p2);
    if (!timedOut) ck::showMessage("No match", "Nothing changed.");
    return;
  }
  if (!vault.isDecoy()) ck::devSetDecoyPassword(p1);
  ck::wipeString(p1); ck::wipeString(p2);
  ck::showMessage("Saved", "Decoy password set.", 1500);
}

// ============================================================ entries

// Asks for a label/title and adds a new entry. Returns its index, or -1.
int addEntry(uint8_t type, const char* prompt) {
  if (vault.entries.size() >= ck::MAX_ENTRIES) {
    ck::showMessage("Full", "The vault can't hold any more entries.");
    return -1;
  }
  String label;
  if (ck::textInput(prompt, label, false, 40) != ck::UI_OK || label.length() == 0) return -1;
  ck::Entry e;
  e.type = type;
  e.label = label;
  vault.entries.push_back(e);
  if (!saveVault()) { vault.entries.pop_back(); return -1; }
  return vault.entries.size() - 1;
}

// Asks first, then deletes and saves. Returns true if deleted.
bool deleteEntry(int i) {
  if (ck::confirm("Delete", "Delete \"" + vault.entries[i].label + "\"? This can't be undone.") != ck::UI_OK)
    return false;
  ck::Entry removed = vault.entries[i];
  uint16_t oldRecent = vault.settings.recent;
  vault.entries.erase(vault.entries.begin() + i);
  if (i < (int)vault.settings.recent) vault.settings.recent--;
  if (!saveVault()) {
    vault.entries.insert(vault.entries.begin() + i, removed);
    vault.settings.recent = oldRecent;
    return false;
  }
  if (removed.type == ck::ENTRY_MEMO && !vault.isDecoy()) {
    // The memo's key is gone with the entry; also scramble its header for good measure.
    ck::Extent ext;
    if (memoExtent(removed, ext)) {
      uint8_t junk[512];
      ck::randomBytes(junk, sizeof(junk));
      ck::storeWrite(ext.start, junk, 1);
    }
  }
  ck::wipeString(removed.user);
  ck::wipeString(removed.secret);
  return true;
}

// ============================================================ passwords

void passwordsMenu() {
  int sel = 0;
  for (;;) {
    // Recently typed logins first (marked *), then everything A-Z. The recent ones are simply
    // the first `recent` entries in the vault (markUsed() moves a login to the front).
    std::vector<int> idx;
    for (int i = 0; i < (int)vault.settings.recent && i < (int)vault.entries.size(); i++)
      if (vault.entries[i].type == ck::ENTRY_PASSWORD) idx.push_back(i);
    std::vector<String> items;
    for (int i : idx) items.push_back("* " + vault.entries[i].label);
    std::vector<int> all = entriesOfType(ck::ENTRY_PASSWORD);
    for (int i : all) { idx.push_back(i); items.push_back(vault.entries[i].label); }

    ck::MenuEvent ev = ck::listScreen("Passwords", items, sel, "fn+N new fn+ENT login fn+D del fn+S spd",
                                      "Empty. fn+N adds a password.");
    if (ev.type == ck::M_BACK || ev.type == ck::M_TIMEOUT) return;
    if (ev.index >= 0) sel = ev.index;

    if (ev.type == ck::M_SELECT) {
      passwordEdit(idx[ev.index]);
    } else if (ev.type == ck::M_FN_ENTER) {  // types: username, Tab, password, Enter
      ck::Entry& e = vault.entries[idx[ev.index]];
      String login = e.user + "\t" + e.secret + "\n";
      typeOverUSB(login);
      ck::wipeString(login);
      markUsed(idx[ev.index]);
    } else if (ev.type == ck::M_DELETE) {
      deleteEntry(idx[ev.index]);
    } else if (ev.type == ck::M_FN_KEY && ev.key == 'n') {
      int i = addEntry(ck::ENTRY_PASSWORD, "New entry: name");
      if (i >= 0) passwordEdit(i);
    } else if (ev.type == ck::M_FN_KEY && ev.key == 's') {
      toggleTypingSpeed();
    }
    if (ck::lockDue()) return;
  }
}

void passwordEdit(int i) {
  int sel = 1;
  for (;;) {
    ck::Entry& e = vault.entries[i];
    std::vector<String> items = {
      "LABEL: " + e.label,
      "USER: " + e.user,
      "PASS: " + stars(e.secret.length()),
    };
    ck::MenuEvent ev = ck::listScreen(e.label, items, sel, "ENT edit fn+ENT type fn+D del fn+S spd");
    for (auto& it : items) ck::wipeString(it);
    if (ev.type == ck::M_BACK || ev.type == ck::M_TIMEOUT) return;
    sel = ev.index;
    String& field = (sel == 0) ? e.label : (sel == 1 ? e.user : e.secret);

    if (ev.type == ck::M_FN_ENTER) {
      typeOverUSB(field);
      i = markUsed(i);  // the entry moves to the front, so its index changes
    } else if (ev.type == ck::M_FN_KEY && ev.key == 's') {
      toggleTypingSpeed();
    } else if (ev.type == ck::M_DELETE) {
      if (deleteEntry(i)) return;
    } else if (ev.type == ck::M_SELECT) {
      String v = field;
      const char* title = (sel == 0) ? "Label" : (sel == 1 ? "Username" : "Password");
      size_t maxLen = (sel == 0) ? 40 : ck::MAX_FIELD;
      int res = ck::textInput(title, v, sel == 2, maxLen, sel == 2);  // password box gets the generator
      if (res == ck::UI_OK && !(sel == 0 && v.length() == 0) && v != field) {
        String old = field;
        field = v;
        if (!saveVault()) field = old;
        ck::wipeString(old);
      }
      ck::wipeString(v);
    }
    if (ck::lockDue()) return;
  }
}

// Types text into the computer as if it came from the keyboard. Characters are mapped with
// the US keyboard layout, so the computer should be set to US (or a layout that matches for
// the characters you use).
void typeOverUSB(const String& text) {
  ck::showStatus("Typing...", "Sending to computer");
  delay(300);  // let the user let go of Enter first
  Keyboard.releaseAll();
  if (ck::devSlowTyping()) {
    for (size_t i = 0; i < text.length(); i++) { Keyboard.write((uint8_t)text[i]); delay(40); }
  } else {
    Keyboard.print(text);
  }
  Keyboard.releaseAll();
  ck::noteActivity();
}

// fn+S: switch auto-typing between normal and slow (remembered on this Cardputer).
void toggleTypingSpeed() {
  bool slow = !ck::devSlowTyping();
  ck::devSetSlowTyping(slow);
  ck::showMessage("Typing speed", slow ? "Slow (for computers that miss keys)." : "Normal.", 1200);
}

// After a login is typed: move it to the front of the vault so it shows under "recent".
// Returns its new index (0).
int markUsed(int i) {
  if (i < 0 || i >= (int)vault.entries.size() || vault.entries[i].type != ck::ENTRY_PASSWORD) return i;
  if (i == 0 && vault.settings.recent > 0) return 0;  // already the most recent
  uint16_t r = vault.settings.recent;
  if (i >= (int)r && r < 3) r++;
  std::rotate(vault.entries.begin(), vault.entries.begin() + i, vault.entries.begin() + i + 1);
  vault.settings.recent = r;
  vault.save();  // quietly; if it fails the order just isn't remembered
  ck::noteActivity();
  return 0;
}

// ============================================================ notes and voice memos

void notesMenu() {
  int sel = 0;
  for (;;) {
    // Notes A-Z first, then voice memos (marked >) at the bottom.
    std::vector<int> idx = entriesOfType(ck::ENTRY_NOTE);
    std::vector<int> memos = entriesOfType(ck::ENTRY_MEMO);
    idx.insert(idx.end(), memos.begin(), memos.end());
    std::vector<String> items;
    for (int i : idx) {
      const ck::Entry& e = vault.entries[i];
      items.push_back(e.type == ck::ENTRY_MEMO ? "> " + e.label : e.label);
    }

    ck::MenuEvent ev = ck::listScreen("Notes", items, sel, "fn+N note fn+M memo fn+R ren fn+D del",
                                      "Empty. fn+N new note, fn+M record a memo.");
    if (ev.type == ck::M_BACK || ev.type == ck::M_TIMEOUT) return;
    if (ev.index >= 0) sel = ev.index;

    if (ev.type == ck::M_SELECT) {
      int i = idx[ev.index];
      if (vault.entries[i].type == ck::ENTRY_MEMO) playMemo(i);
      else noteEdit(i);
    } else if (ev.type == ck::M_DELETE) {
      deleteEntry(idx[ev.index]);
    } else if (ev.type == ck::M_FN_KEY && ev.key == 'n') {
      int i = addEntry(ck::ENTRY_NOTE, "New note: title");
      if (i >= 0) noteEdit(i);
    } else if (ev.type == ck::M_FN_KEY && ev.key == 'm') {
      recordMemo();
    } else if (ev.type == ck::M_FN_KEY && ev.key == 'r' && ev.index >= 0) {
      ck::Entry& e = vault.entries[idx[ev.index]];
      String v = e.label;
      if (ck::textInput("Rename", v, false, 40) == ck::UI_OK && v.length() && v != e.label) {
        String old = e.label;
        e.label = v;
        if (!saveVault()) e.label = old;
      }
    }
    if (ck::lockDue()) return;
  }
}

// Opens the full-screen editor for a note's body.
void noteEdit(int i) {
  ck::Entry& e = vault.entries[i];
  String body = e.secret;
  int res = ck::textEditor(e.label, body, ck::MAX_NOTE_BODY);
  if (res == ck::UI_OK && body != e.secret) {
    String old = e.secret;
    e.secret = body;
    if (!saveVault()) e.secret = old;
    ck::wipeString(old);
  }
  ck::wipeString(body);
}

// Records a new voice memo into free space in the private area, then names it.
void recordMemo() {
  if (vault.entries.size() >= ck::MAX_ENTRIES) { ck::showMessage("Full", "The vault can't hold any more entries."); return; }
  ck::Extent ext;
  // The decoy doesn't know where the real memos are, so it must never write: it says "full".
  if (vault.isDecoy() || !ck::storeReady() || !ck::storeAllocate(vault.memoExtents(), ck::MEMO_MAX_SECTORS, ext)) {
    ck::showMessage("No space", "The private area is full. Delete some memos.");
    return;
  }
  uint8_t key[32];
  ck::randomBytes(key, sizeof(key));  // every memo gets its own key
  uint32_t secs = 0, used = 0;
  int r = ck::memoRecord(ext, key, secs, used);
  if (r != ck::UI_OK) { ck::wipe(key, sizeof(key)); return; }

  String title = "Memo " + String(entriesOfType(ck::ENTRY_MEMO).size() + 1);
  String t = title;
  if (ck::textInput("Memo name", t, false, 40) == ck::UI_OK && t.length()) title = t;

  ck::Entry e;
  e.type = ck::ENTRY_MEMO;
  e.label = title;
  e.user = String(ext.start) + "," + String(used);  // where it is on the card
  e.secret = ck::bytesToHex(key, sizeof(key));
  ck::wipe(key, sizeof(key));
  vault.entries.push_back(e);
  if (!saveVault()) vault.entries.pop_back();
}

static bool memoExtent(const ck::Entry& e, ck::Extent& out) {
  int comma = e.user.indexOf(',');
  if (comma < 0) return false;
  out = {(uint32_t)e.user.substring(0, comma).toInt(), (uint32_t)e.user.substring(comma + 1).toInt()};
  return out.count > 0;
}

void playMemo(int i) {
  ck::Entry& e = vault.entries[i];
  uint8_t key[32];
  ck::Extent ext;
  bool ok = memoExtent(e, ext) && ck::hexToBytes(e.secret, key, sizeof(key)) && ck::memoPlay(ext, key, e.label);
  ck::wipe(key, sizeof(key));
  if (!ok) ck::showMessage("Can't play", "This memo is damaged.");
}

// ============================================================ backups

// Writes an encrypted backup (passwords only) that opens with the master password on any
// Cardputer or in tools/CardKey Backup Reader.html: either as its own file, or hidden at
// the end of a file you pick.
void exportBackupFlow() {
  const std::vector<String> choices = {"New backup file", "Hide in a file"};
  ck::MenuEvent ev = ck::listScreen("Export backup", choices, 0, "");
  if (ev.type != ck::M_SELECT) return;
  bool hide = ev.index == 1;

  String pw;
  if (ck::textInput("Master password", pw, true, MAX_MASTER_LEN) != ck::UI_OK) { ck::wipeString(pw); return; }
  ck::showStatus("Checking", "One moment...");
  if (!vault.checkPassword(pw)) {
    ck::wipeString(pw);
    ck::beep(400, 150);
    ck::showMessage("Wrong password", "No backup made.");
    return;
  }
  if (!takeCardFromComputer()) { giveCardToComputer(); ck::wipeString(pw); return; }

  bool ok;
  if (hide) {
    String path = pickFile("Hide in:");
    if (!path.length()) { ck::wipeString(pw); giveCardToComputer(); return; }
    ck::showStatus("Exporting", "Hiding backup...");
    ok = vault.hideBackupIn(pw, path);
  } else {
    ck::showStatus("Exporting", "Writing backup...");
    String path;
    ok = vault.exportBackup(pw, path);
  }
  ck::wipeString(pw);
  giveCardToComputer();
  ck::noteActivity();
  if (!ok) ck::showMessage("Failed", "Couldn't write the backup to the SD card.");
  else if (hide) ck::showMessage("Backup hidden", "Passwords only. The file still opens as normal. Restore by picking that file.");
  else ck::showMessage("Backup saved", "Passwords only. Move it off the card and rename it to anything you like.");
}

// Browses the whole public drive. Enter opens a folder or picks a file, ` goes up (or
// cancels at the top). Returns the chosen file's path, or "" if cancelled.
// The caller must have taken the card from the computer first.
String pickFile(const String& title) {
  String dirPath = "/";
  for (;;) {
    // Read the folder: folders first, then files, each sorted A-Z.
    struct Item { String sortKey, label, path; bool isDir; };
    std::vector<Item> list;
    File dir = SD.open(dirPath);
    if (dir) {
      for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
        String full = String(f.path());
        String name = full.substring(full.lastIndexOf('/') + 1);
        if (f.isDirectory()) {
          list.push_back({name, name + "/", full, true});
        } else {
          String size = f.size() < 1024 ? String((unsigned)f.size()) + "B"
                                        : String((unsigned)((f.size() + 1023) / 1024)) + "K";
          list.push_back({name, name + " " + size, full, false});
        }
        f.close();
      }
      dir.close();
    }
    std::sort(list.begin(), list.end(), [](const Item& a, const Item& b) {
      if (a.isDir != b.isDir) return a.isDir;
      return strcasecmp(a.sortKey.c_str(), b.sortKey.c_str()) < 0;
    });
    std::vector<String> labels;
    for (const auto& it : list) labels.push_back(it.label);

    ck::MenuEvent ev = ck::listScreen(title + " " + dirPath, labels, 0, "ENTER open/pick   ` up", "(empty folder)");
    if (ev.type == ck::M_TIMEOUT) return "";
    if (ev.type == ck::M_BACK) {
      if (dirPath == "/") return "";
      int slash = dirPath.lastIndexOf('/');
      dirPath = slash > 0 ? dirPath.substring(0, slash) : "/";
      continue;
    }
    if (ev.type != ck::M_SELECT) continue;
    if (list[ev.index].isDir) dirPath = list[ev.index].path;
    else return list[ev.index].path;
  }
}

// Picks a backup file (anywhere on the card, any name, or a file with a backup hidden in it)
// and restores it onto this Cardputer.
bool restoreFlow() {
  for (;;) {
    if (!takeCardFromComputer()) { giveCardToComputer(); return false; }
    String path = pickFile("Backup:");
    if (!path.length()) { giveCardToComputer(); return false; }
    String pw;
    if (ck::textInput("Backup's password", pw, true, MAX_MASTER_LEN) != ck::UI_OK) {
      ck::wipeString(pw);
      giveCardToComputer();
      if (ck::lockDue()) return false;
      continue;
    }
    ck::showStatus("Restoring", "One moment...");
    ck::LoadResult r = vault.loadBackup(path, pw);
    ck::wipeString(pw);
    giveCardToComputer();
    ck::noteActivity();
    if (r != ck::LoadResult::OK) {
      if (r == ck::LoadResult::IO_ERROR) ck::showMessage("Error", "Couldn't read the card.");
      else ck::showMessage("Not restored", "Wrong password, or that file isn't a backup.");
      if (ck::lockDue()) return false;
      continue;
    }
    // The backup is open in memory. Set the card up if it has no private area yet, then save.
    if (!ck::storeReady()) {
      if (!confirmErase("The restored vault needs a private area on the card.") || !setupCardFlow()) return false;
    }
    ck::showStatus("Restoring", "Saving...");
    if (!vault.commitNew()) { ck::showMessage("Error", "Couldn't save the restored vault."); return false; }
    ck::devSetFailCount(0);
    ck::devClearQuickUnlock();  // the restored vault may use a different password
    ck::showMessage("Restored", "Your vault is back and tied to this Cardputer. Delete the backup file from the card.");
    return true;
  }
}
