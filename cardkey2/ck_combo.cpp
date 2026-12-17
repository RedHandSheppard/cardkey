// ck_combo.cpp — see ck_combo.h
//
// The rule "the unlock keys and decoy keys can't contain each other" matters because
// keyboardStep() checks the combos every time the set of held keys changes. Pressing
// fn + ctrl + x passes through fn + ctrl on the way, so if fn + ctrl were the unlock keys
// the vault would open before the x ever went down.
#include "ck_combo.h"
#include "ck_ui.h"
#include <M5Cardputer.h>
#include <Preferences.h>
#include <algorithm>
#include <vector>

namespace ck {

// Key positions on the Cardputer's 4 x 14 key grid (x = column, y = row).
struct KeyPos { uint8_t x, y; };
static bool operator==(const KeyPos& a, const KeyPos& b) { return a.x == b.x && a.y == b.y; }

static const KeyPos POS_FN   = {0, 2};
static const KeyPos POS_CTRL = {0, 3};
static const size_t MAX_KEYS = 4;

static std::vector<KeyPos> s_combo;   // unlock
static std::vector<KeyPos> s_decoy;   // decoy (empty = none)

static const char* PREF_NS  = "cardkey";
static const char* PREF_KEY = "combo";
static const char* PREF_DECOY = "dcombo";

static void setDefault() { s_combo = {POS_FN, POS_CTRL}; }

static std::vector<KeyPos> heldNow() {
  std::vector<KeyPos> v;
  for (const auto& p : M5Cardputer.Keyboard.keyList()) v.push_back({(uint8_t)p.x, (uint8_t)p.y});
  return v;
}

static bool sameSet(const std::vector<KeyPos>& a, const std::vector<KeyPos>& b) {
  if (a.size() != b.size()) return false;
  for (const auto& k : a)
    if (std::find(b.begin(), b.end(), k) == b.end()) return false;
  return true;
}

static void saveCombo(const char* key, const std::vector<KeyPos>& c) {
  uint8_t buf[1 + MAX_KEYS * 2] = {0};
  buf[0] = (uint8_t)c.size();
  for (size_t i = 0; i < c.size(); i++) { buf[1 + i * 2] = c[i].x; buf[2 + i * 2] = c[i].y; }
  Preferences prefs;
  if (prefs.begin(PREF_NS, false)) {
    if (c.empty()) prefs.remove(key);
    else prefs.putBytes(key, buf, 1 + c.size() * 2);
    prefs.end();
  }
}

static bool loadCombo(const char* key, std::vector<KeyPos>& out) {
  Preferences prefs;
  if (!prefs.begin(PREF_NS, true)) return false;  // nothing saved yet
  uint8_t buf[1 + MAX_KEYS * 2] = {0};
  size_t n = prefs.isKey(key) ? prefs.getBytes(key, buf, sizeof(buf)) : 0;
  prefs.end();
  if (n < 3 || buf[0] < 2 || buf[0] > MAX_KEYS || n != (size_t)(1 + buf[0] * 2)) return false;
  std::vector<KeyPos> c;
  for (int i = 0; i < buf[0]; i++) {
    KeyPos k = {buf[1 + i * 2], buf[2 + i * 2]};
    if (k.x >= 14 || k.y >= 4) return false;
    c.push_back(k);
  }
  if (std::find(c.begin(), c.end(), POS_FN) == c.end()) return false;  // must include fn
  out = c;
  return true;
}

// a's keys are all in b (so pressing b passes through a on the way)
static bool subsetOf(const std::vector<KeyPos>& a, const std::vector<KeyPos>& b) {
  for (const auto& k : a)
    if (std::find(b.begin(), b.end(), k) == b.end()) return false;
  return true;
}
static bool clash(const std::vector<KeyPos>& a, const std::vector<KeyPos>& b) {
  return !a.empty() && !b.empty() && (subsetOf(a, b) || subsetOf(b, a));
}

void comboLoad() {
  setDefault();
  std::vector<KeyPos> c;
  if (loadCombo(PREF_KEY, c)) s_combo = c;
  s_decoy.clear();
  if (loadCombo(PREF_DECOY, c) && !clash(c, s_combo)) s_decoy = c;
}

bool comboHeldNow() { return sameSet(heldNow(), s_combo); }
bool decoyComboHeldNow() { return !s_decoy.empty() && sameSet(heldNow(), s_decoy); }

bool comboIsDefault() { return sameSet(s_combo, {POS_FN, POS_CTRL}); }

static String keyName(const KeyPos& k) {
  Point2D_t p; p.x = k.x; p.y = k.y;
  uint8_t raw = (uint8_t)M5Cardputer.Keyboard.getKeyValue(p).value_first;
  switch (raw) {
    case 0xFF: return "fn";
    case 0x80: return "ctrl";
    case 0x81: return "shift";
    case 0x82: return "alt";
    case 0x00: return "opt";
    case 0x28: return "enter";
    case 0x2B: return "tab";
    case 0x2A: return "bksp";
    case ' ':  return "space";
    default:   return String((char)raw);
  }
}

static String describe(const std::vector<KeyPos>& c) {
  // fn first, then modifiers, then the rest — reads naturally.
  std::vector<KeyPos> sorted = c;
  auto rank = [](const KeyPos& k) { return k == POS_FN ? 0 : (k.x <= 2 && k.y >= 2 ? 1 : 2); };
  std::sort(sorted.begin(), sorted.end(), [&](const KeyPos& a, const KeyPos& b) { return rank(a) < rank(b); });
  String s;
  for (size_t i = 0; i < sorted.size(); i++) {
    if (i) s += " + ";
    s += keyName(sorted[i]);
  }
  return s;
}

String comboDescribe() { return describe(s_combo); }

// Waits for a key press, collects every key held at the same time, and returns
// when all keys are released. Returns false on timeout.
static bool captureChord(std::vector<KeyPos>& out) {
  out.clear();
  waitAllReleased();
  uint32_t start = millis();
  bool started = false;
  for (;;) {
    M5Cardputer.update();
    std::vector<KeyPos> now = heldNow();
    if (!now.empty()) {
      started = true;
      for (const auto& k : now)
        if (std::find(out.begin(), out.end(), k) == out.end()) out.push_back(k);
    } else if (started) {
      break;  // all released
    }
    if (millis() - start > 20000) return false;
    delay(5);
  }
  waitAllReleased();
  noteActivity();
  return true;
}

// Captures a new combo twice. `other` must not overlap it. Returns true with `out` filled.
static bool captureNewCombo(const String& title, const std::vector<KeyPos>& other, const String& otherName,
                            std::vector<KeyPos>& out) {
  std::vector<KeyPos> first, second;
  showStatus(title, "Hold the new keys now...");
  if (!captureChord(first)) { showMessage(title, "Timed out. Nothing changed."); return false; }

  bool hasFn = std::find(first.begin(), first.end(), POS_FN) != first.end();
  if (!hasFn || first.size() < 2 || first.size() > MAX_KEYS) {
    showMessage("Not allowed", "Use fn plus 1 to 3 other keys (for example fn + opt + k). Nothing changed.");
    return false;
  }
  if (clash(first, other)) {
    showMessage("Not allowed", "Too close to your " + otherName + " (" + describe(other) +
                "). Pick keys that don't contain each other. Nothing changed.");
    return false;
  }

  showStatus(title, "Got: " + describe(first) + ". Do it again to confirm...");
  if (!captureChord(second)) { showMessage(title, "Timed out. Nothing changed."); return false; }
  if (!sameSet(first, second)) {
    showMessage("No match", "The two tries were different. Nothing changed.");
    return false;
  }
  out = first;
  return true;
}

bool comboSetupFlow(bool dryRun) {
  if (!showMessage("Unlock keys", "Now: " + comboDescribe() + ". Next, hold your new keys together (must include fn), then let go.")) return false;
  std::vector<KeyPos> c;
  if (!captureNewCombo("Unlock keys", s_decoy, "decoy keys", c)) return false;
  if (!dryRun) { s_combo = c; saveCombo(PREF_KEY, c); }
  showMessage("Saved", "Unlock keys are now: " + describe(c) + ". Don't forget them: there's no reset.");
  return true;
}

bool decoyComboSetupFlow(bool dryRun) {
  if (!s_decoy.empty()) {
    int r = confirm("Decoy keys", "Now: " + describe(s_decoy) + ". Change them? (No = remove them)");
    if (r == UI_TIMEOUT) return false;
    if (r != UI_OK) {
      if (confirm("Decoy keys", "Remove the decoy keys?") != UI_OK) return false;
      if (!dryRun) { s_decoy.clear(); saveCombo(PREF_DECOY, s_decoy); }
      showMessage("Removed", "No decoy keys now.", 1500);
      return true;
    }
  } else if (!showMessage("Decoy keys", "These keys open the fake vault straight away. Hold them together (must include fn), then let go.")) {
    return false;
  }
  std::vector<KeyPos> c;
  if (!captureNewCombo("Decoy keys", s_combo, "unlock keys", c)) return false;
  if (!dryRun) { s_decoy = c; saveCombo(PREF_DECOY, c); }
  showMessage("Saved", "Decoy keys are now: " + describe(c) + ".");
  return true;
}

}  // namespace ck
