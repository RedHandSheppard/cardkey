// ck_ui.h — screen drawing and keyboard input for the vault screens.
//
// The vault UI is a handful of reusable screens (list, text box, yes/no, message, note
// editor). Each one is a small loop: draw, wait for a key, react, repeat. They all return
// UI_TIMEOUT when the idle timer runs out, and every caller treats that as "lock now", which
// is how auto-lock works everywhere without any global "lock" flag.
//
// Keys: plain keys type, fn + a key does an action. fn + ; . , / are the arrow keys (they
// have arrows printed on them), fn + Backspace is escape, fn + Enter is the "do it" key.
#pragma once
#include <Arduino.h>
#include <vector>

namespace ck {

enum UiResult : int {
  UI_OK = 1,
  UI_BACK = -1,     // user backed out / cancelled
  UI_TIMEOUT = -2,  // idle too long: caller should lock
};

// One key press, already decoded. Only keys that were *newly* pressed are reported.
struct Key {
  bool pressed = false;  // false = nothing happened (or timed out)
  String text;           // printable characters typed
  bool enter = false, backspace = false, tab = false;
  bool fnEnter = false;                                        // fn + Enter
  char fnChar = 0;  // fn + a letter/number/symbol key (the unshifted character), e.g. 'g'
  bool up = false, down = false, left = false, right = false;  // fn + ; , . /
  bool esc = false;                                            // fn + Backspace (or fn + `)
};

void uiBegin();
void uiSetLockSeconds(uint16_t seconds);
void uiScreenOn();
void uiScreenOff();

void noteActivity();  // reset the idle timer
bool lockDue();       // idle longer than the lock time?

Key pollKey();            // non-blocking
Key waitKey();            // blocks until a key, or returns pressed=false when lockDue()
void waitAllReleased();   // wait until no keys are held, and reset key tracking

// Keyboard mode: the USB HID report for the keys held right now (fn layer = arrows/Esc/Del).
void buildHidReport(uint8_t& modifiers, uint8_t keys[6]);

// Menu-style helpers for a Key.
bool keyUp(const Key& k);
bool keyDown(const Key& k);
bool keyBack(const Key& k);

void drawHeader(const String& title);
void drawHint(const String& hint);
void showStatus(const String& title, const String& message);  // draw and return at once
// Show a message. ms > 0: show for that long. ms == 0: wait for a key.
// Returns false only if it timed out waiting for a key.
bool showMessage(const String& title, const String& message, uint32_t ms = 0);

// Single-line text entry. Returns UI_OK, UI_BACK or UI_TIMEOUT.
// masked: show *** (Tab toggles reveal).
// generator: fn+G fills in a random password, fn+- / fn+= change its length.
int textInput(const String& title, String& value, bool masked, size_t maxLen, bool generator = false,
              bool strength = false);
// Rough strength of a master password: 0 empty, 1 weak, 2 ok, 3 strong.
int passwordStrength(const String& pw);

// The list screen used for every menu. Enter picks, fn + Enter / fn + a letter are
// shortcuts (reported back as events), typing a letter jumps to the next item starting with it.
enum MenuEventType { M_SELECT, M_FN_ENTER, M_FN_KEY, M_DELETE, M_BACK, M_TIMEOUT };
struct MenuEvent {
  MenuEventType type;
  int index;   // highlighted item, or -1 if the list is empty
  char key;    // for M_FN_KEY: which key was pressed with fn
};
// items may be empty (shows `emptyText`). hint is drawn at the bottom (leave "" for none).
MenuEvent listScreen(const String& title, const std::vector<String>& items, int startIndex,
                     const String& hint, const String& emptyText = "(empty)");

// Yes/No. Returns UI_OK for yes, UI_BACK for no, UI_TIMEOUT.
int confirm(const String& title, const String& question);

// Full-screen multi-line editor (notes). Arrows move the cursor, Enter = new line.
// fn+Enter saves (UI_OK, value updated), fn+Backspace quits without saving (UI_BACK), or UI_TIMEOUT.
int textEditor(const String& title, String& value, size_t maxLen);

void beep(int freq, int ms);

// Boot jingle: rising = vault found on the SD card, falling = no vault (or no card).
void startupChime(bool vaultFound);

// Start screen that just says "USB Keyboard", so the device looks like nothing special.
void drawSplash();

}  // namespace ck
