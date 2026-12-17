// ck_ui.cpp — see ck_ui.h
//
// Drawing uses M5GFX (bundled with M5Cardputer). Text sizes: Font0 at size 2 is 12 px per
// character, so 19-20 characters fit across the 240 px screen; Font2 at size 1 is the
// smaller font used in the title bar and hints.
#include "ck_ui.h"
#include <math.h>
#include <ctype.h>
#include "ck_crypto.h"
#include <M5Cardputer.h>
#include <algorithm>

namespace ck {

// Screen is 240 x 135.
static const int W = 240, H = 135;
static const int HEADER_H = 18;
static const int ROW_H = 23;
static const int ROWS = 5;          // visible menu rows
static const int CHARS = 19;        // characters per line at text size 2 (12 px each)
static const int BRIGHTNESS = 90;

// Screen orientation, 0-3. Each step turns the picture a quarter turn clockwise.
// The Cardputer library's normal value is 1. Change this if the screen is sideways.
static const int SCREEN_ROTATION = 0;

static const uint16_t s_accent = 0xFB20;  // safety orange (#FF6600) in RGB565
static uint32_t s_lockMs = 30000;
static uint32_t s_lastActivity = 0;

// Everything is drawn into this off-screen image first, then sent to the display in one
// go (present()). That stops the black flash between screens. 8-bit color keeps it small
// (about 32 KB of RAM). If it can't be created we fall back to drawing directly.
static M5Canvas s_canvas;
static bool s_useCanvas = false;

static lgfx::LovyanGFX& target() {
  if (s_useCanvas) return s_canvas;
  return M5Cardputer.Display;
}

static void present() {
  if (s_useCanvas) s_canvas.pushSprite(&M5Cardputer.Display, 0, 0);
}

// Key tracking so held keys don't repeat and overlapping presses type correctly.
static std::vector<Point2D_t> s_prevKeys;

static uint16_t contrastColor(uint16_t c) {
  uint32_t r = ((c >> 11) & 0x1F) * 255 / 31;
  uint32_t g = ((c >> 5) & 0x3F) * 255 / 63;
  uint32_t b = (c & 0x1F) * 255 / 31;
  uint32_t lum = (299 * r + 587 * g + 114 * b) / 1000;
  return lum > 140 ? TFT_BLACK : TFT_WHITE;
}

static String fit(const String& s, int n) {
  if ((int)s.length() <= n) return s;
  return s.substring(0, n - 1) + "~";
}

static std::vector<String> wrap(const String& text, int width) {
  std::vector<String> lines;
  String line, word;
  auto flushWord = [&]() {
    while ((int)word.length() > width) {  // very long word: hard-split
      if (line.length()) { lines.push_back(line); line = ""; }
      lines.push_back(word.substring(0, width));
      word = word.substring(width);
    }
    if (!word.length()) return;
    if (line.length() && (int)(line.length() + 1 + word.length()) > width) {
      lines.push_back(line);
      line = "";
    }
    if (line.length()) line += ' ';
    line += word;
    word = "";
  };
  for (size_t i = 0; i < text.length(); i++) {
    char c = text[i];
    if (c == ' ') flushWord();
    else if (c == '\n') { flushWord(); lines.push_back(line); line = ""; }
    else word += c;
  }
  flushWord();
  if (line.length()) lines.push_back(line);
  return lines;
}

// ---------------------------------------------------------------- setup

void uiBegin() {
  auto& d = M5Cardputer.Display;
  d.setRotation(SCREEN_ROTATION);
  d.setFont(&fonts::Font0);
  d.fillScreen(TFT_BLACK);
  s_canvas.setColorDepth(8);
  s_useCanvas = s_canvas.createSprite(d.width(), d.height()) != nullptr;
  if (s_useCanvas) s_canvas.fillScreen(TFT_BLACK);
  noteActivity();
}

void uiSetLockSeconds(uint16_t s) { s_lockMs = (uint32_t)s * 1000UL; }

void uiScreenOn() {
  if (s_useCanvas) s_canvas.fillScreen(TFT_BLACK);
  M5Cardputer.Display.fillScreen(TFT_BLACK);
  M5Cardputer.Display.setBrightness(BRIGHTNESS);
}

void uiScreenOff() {
  if (s_useCanvas) s_canvas.fillScreen(TFT_BLACK);  // nothing left in memory either
  M5Cardputer.Display.fillScreen(TFT_BLACK);        // nothing left on screen
  M5Cardputer.Display.setBrightness(0);
}

void noteActivity() { s_lastActivity = millis(); }
// Unsigned subtraction keeps working when millis() wraps around after ~49 days.
bool lockDue() { return millis() - s_lastActivity >= s_lockMs; }

// One cycle of a sine wave (unsigned 8-bit, 128 = silence). Sounds softer than
// the speaker's default buzzy tone.
static const uint8_t SINE_WAVE[32] = {
  128, 153, 177, 199, 218, 234, 245, 253, 255, 253, 245, 234, 218, 199, 177, 153,
  128, 103,  79,  57,  38,  22,  11,   3,   1,   3,  11,  22,  38,  57,  79, 103,
};

static void note(float freq, int ms) {
  M5Cardputer.Speaker.tone(freq, ms, -1, true, SINE_WAVE, sizeof(SINE_WAVE));
  delay(ms);
}

// Short, quiet jingles. Found = bright rising arpeggio (C-E-G-C).
// Not found = gentle falling three notes (G-E-C). Same sound family, easy to tell apart.
void startupChime(bool vaultFound) {
  M5Cardputer.Speaker.setVolume(40);
  if (vaultFound) {
    note(523.3f, 70);  delay(25);   // C5
    note(659.3f, 70);  delay(25);   // E5
    note(784.0f, 70);  delay(25);   // G5
    note(1046.5f, 160);             // C6
  } else {
    note(784.0f, 90);  delay(30);   // G5
    note(659.3f, 90);  delay(30);   // E5
    note(523.3f, 180);              // C5
  }
  M5Cardputer.Speaker.stop();
}

// Decoy start screen: looks like a plain USB keyboard adapter.
void drawSplash() {
  auto& d = target();
  d.fillScreen(TFT_BLACK);
  // simple keyboard outline: a rounded box with three rows of little keys
  const int kx = 70, ky = 22, kw = 100, kh = 46;
  d.drawRoundRect(kx, ky, kw, kh, 6, TFT_LIGHTGREY);
  for (int row = 0; row < 3; row++) {
    int cols = 8 - row;
    int rowW = cols * 11 - 2;
    int x0 = kx + (kw - rowW) / 2;
    for (int c = 0; c < cols; c++) d.fillRect(x0 + c * 11, ky + 8 + row * 12, 9, 8, TFT_DARKGREY);
  }
  d.setTextDatum(top_center);
  d.setFont(&fonts::Font2);
  d.setTextSize(1.5f);
  d.setTextColor(TFT_WHITE, TFT_BLACK);
  d.drawString("USB Keyboard", W / 2, 80);
  d.setTextSize(1);
  d.setTextColor(TFT_DARKGREY, TFT_BLACK);
  d.drawString("Connected - ready", W / 2, 108);
  d.setTextDatum(top_left);
  d.setFont(&fonts::Font0);
  present();
}

void beep(int freq, int ms) {
  note((float)freq, ms);
  delay(20);
}

// ---------------------------------------------------------------- keys

static bool wasHeld(const Point2D_t& p) {
  return std::find(s_prevKeys.begin(), s_prevKeys.end(), p) != s_prevKeys.end();
}

// Raw key codes from the Cardputer key map (value_first). Defined here with our own
// names because USBHIDKeyboard.h uses the same KEY_* names with different values.
static const uint8_t RAW_FN = 0xFF, RAW_OPT = 0x00;
static const uint8_t RAW_CTRL = 0x80, RAW_SHIFT = 0x81, RAW_ALT = 0x82;
static const uint8_t RAW_BACKSPACE = 0x2A, RAW_TAB = 0x2B, RAW_ENTER = 0x28;

// We decode keys ourselves from the raw key positions, so this works the same on
// every M5Cardputer library version (their "KeysState" fields differ between versions).
Key pollKey() {
  Key k;
  M5Cardputer.update();
  auto& kb = M5Cardputer.Keyboard;
  if (!kb.isChange()) return k;

  const auto& st = kb.keysState();
  const auto& now = kb.keyList();
  const bool fn = st.fn;
  const bool upper = st.shift || kb.capslocked();

  for (const auto& p : now) {
    if (wasHeld(p)) continue;  // only react to keys that were just pressed
    KeyValue_t v = kb.getKeyValue(p);
    uint8_t raw = (uint8_t)v.value_first;
    if (raw == RAW_FN || raw == RAW_OPT || raw == RAW_CTRL || raw == RAW_SHIFT || raw == RAW_ALT) continue;

    if (raw == RAW_ENTER) { if (fn) k.fnEnter = true; else k.enter = true; continue; }
    if (raw == RAW_TAB)   { k.tab = true; continue; }
    if (raw == RAW_BACKSPACE) { if (fn) k.esc = true; else k.backspace = true; continue; }  // fn+Bksp = escape

    if (fn) {  // fn layer: arrows and escape
      switch (raw) {
        case ';': k.up = true; break;
        case '.': k.down = true; break;
        case ',': k.left = true; break;
        case '/': k.right = true; break;
        case '`': k.esc = true; break;
        default:
          if (raw >= 32 && raw < 127) k.fnChar = (char)raw;
          break;
      }
      continue;
    }
    char c = upper ? v.value_second : v.value_first;
    if (c >= 32 && c < 127) k.text += c;
  }
  s_prevKeys = now;

  k.pressed = k.text.length() || k.enter || k.fnEnter || k.fnChar || k.backspace || k.tab || k.up || k.down ||
              k.left || k.right || k.esc;
  if (k.pressed) noteActivity();
  return k;
}

// Keyboard mode. A USB keyboard sends "reports": one byte of modifier bits (ctrl, shift,
// alt, GUI) and up to 6 key codes for the keys held right now. We rebuild the report from
// scratch every time the held keys change; the computer works out presses and releases.
// _kb_asciimap (from the USB HID library) turns an ASCII character into a key code
// (US layout), which is why typing assumes the computer is set to a US keyboard layout.
void buildHidReport(uint8_t& modifiers, uint8_t keys[6]) {
  auto& kb = M5Cardputer.Keyboard;
  const auto& st = kb.keysState();
  modifiers = 0;
  for (int i = 0; i < 6; i++) keys[i] = 0;
  int n = 0;
  for (const auto& p : kb.keyList()) {
    uint8_t raw = (uint8_t)kb.getKeyValue(p).value_first;
    uint8_t code = 0;
    switch (raw) {
      case RAW_CTRL:  modifiers |= 0x01; continue;
      case RAW_SHIFT: modifiers |= 0x02; continue;
      case RAW_ALT:   modifiers |= 0x04; continue;
      case RAW_OPT:   modifiers |= 0x08; continue;  // opt = Windows / Command key
      case RAW_FN:    continue;
      case RAW_ENTER: code = 0x28; break;
      case RAW_TAB:   code = 0x2B; break;
      case RAW_BACKSPACE: code = st.fn ? 0x4C : 0x2A; break;  // fn+backspace = Delete
      default:
        if (st.fn && raw == ';') code = 0x52;       // up
        else if (st.fn && raw == '.') code = 0x51;  // down
        else if (st.fn && raw == ',') code = 0x50;  // left
        else if (st.fn && raw == '/') code = 0x4F;  // right
        else if (st.fn && raw == '`') code = 0x29;  // escape
        else if (st.fn) code = 0;  // fn + other keys: send nothing
        else if (raw < 128) code = _kb_asciimap[raw] & 0x7F;
        break;
    }
    if (code && n < 6) keys[n++] = code;
  }
}

Key waitKey() {
  for (;;) {
    Key k = pollKey();
    if (k.pressed) return k;
    if (lockDue()) return Key();
    delay(5);
  }
}

void waitAllReleased() {
  for (;;) {
    M5Cardputer.update();
    if (!M5Cardputer.Keyboard.isPressed()) break;
    delay(10);
  }
  s_prevKeys = M5Cardputer.Keyboard.keyList();  // treat anything still held as old
}

bool keyUp(const Key& k)   { return k.up || k.text == ";"; }
bool keyDown(const Key& k) { return k.down || k.text == "."; }
bool keyBack(const Key& k) { return k.esc || k.backspace || k.text == "`"; }

// ---------------------------------------------------------------- drawing

void drawHeader(const String& title) {
  auto& d = target();
  d.fillRect(0, 0, W, HEADER_H, s_accent);
  d.setFont(&fonts::Font2);
  d.setTextSize(1);
  d.setTextColor(contrastColor(s_accent), s_accent);
  d.setTextDatum(middle_left);
  d.drawString(title, 4, HEADER_H / 2 + 1);
  d.setTextDatum(top_left);
  d.setFont(&fonts::Font0);
}

void drawHint(const String& hint) {
  auto& d = target();
  d.setFont(&fonts::Font0);
  d.setTextSize(1);
  d.fillRect(0, H - 10, W, 10, TFT_BLACK);
  d.setTextColor(TFT_DARKGREY, TFT_BLACK);
  d.drawString(hint, 2, H - 9);
  present();
}

static void drawStatusBody(const String& title, const String& message) {
  auto& d = target();
  d.fillScreen(TFT_BLACK);
  drawHeader(title);
  d.setFont(&fonts::Font0);
  d.setTextSize(2);
  d.setTextColor(TFT_WHITE, TFT_BLACK);
  int y = HEADER_H + 8;
  for (const auto& line : wrap(message, CHARS)) {
    if (y > H - 26) break;
    d.drawString(line, 6, y);
    y += 18;
  }
}

void showStatus(const String& title, const String& message) {
  drawStatusBody(title, message);
  present();
}

bool showMessage(const String& title, const String& message, uint32_t ms) {
  showStatus(title, message);
  if (ms > 0) {
    delay(ms);
    return true;
  }
  drawHint("press any key");
  Key k = waitKey();
  return k.pressed;
}

// Rough strength estimate: pool of character kinds used, raised to the (effective) length,
// in bits. Real crackers are smarter than this (dictionary words!), so treat it as a nudge.
// Under 60 bits = weak, under 80 = ok, above = strong.
int passwordStrength(const String& pw) {
  size_t n = pw.length();
  if (n == 0) return 0;
  bool lo = false, up = false, dg = false, sy = false;
  bool seen[128] = {false};
  int distinct = 0;
  for (size_t i = 0; i < n; i++) {
    char c = pw[i];
    if (c >= 'a' && c <= 'z') lo = true;
    else if (c >= 'A' && c <= 'Z') up = true;
    else if (c >= '0' && c <= '9') dg = true;
    else sy = true;
    if (c > 0 && !seen[(int)c]) { seen[(int)c] = true; distinct++; }
  }
  int pool = (lo ? 26 : 0) + (up ? 26 : 0) + (dg ? 10 : 0) + (sy ? 33 : 0);
  size_t eff = std::min(n, (size_t)distinct * 3);  // "aaaaaaaaaaaa" isn't 12 real characters
  float bits = eff * log2f((float)std::max(pool, 2));
  return bits < 60 ? 1 : (bits < 80 ? 2 : 3);
}

int textInput(const String& title, String& value, bool masked, size_t maxLen, bool generator, bool strength) {
  auto& d = target();
  bool reveal = false;
  static size_t genLen = 20;  // remembered between uses
  bool redraw = true;
  const int LINES = 3;
  const int boxY = HEADER_H + 6;
  const int boxH = LINES * 18 + 8;

  for (;;) {
    if (redraw) {
      d.fillScreen(TFT_BLACK);
      drawHeader(title);
      d.drawRect(2, boxY, W - 4, boxH, s_accent);

      // Build what's shown (stars or text) and keep only the tail that fits.
      String shown;
      if (masked && !reveal) {
        shown.reserve(value.length());
        for (size_t i = 0; i < value.length(); i++) shown += '*';
      } else {
        shown = value;
      }
      shown += '_';  // cursor
      const size_t cap = (CHARS - 1) * LINES;
      if (shown.length() > cap) shown = "<" + shown.substring(shown.length() - (cap - 1));

      d.setFont(&fonts::Font0);
      d.setTextSize(2);
      d.setTextColor(TFT_WHITE, TFT_BLACK);
      for (int line = 0; line < LINES; line++) {
        int start = line * (CHARS - 1);
        if (start >= (int)shown.length()) break;
        String part = shown.substring(start, start + CHARS - 1);
        d.drawString(part, 8, boxY + 5 + line * 18);
        wipeString(part);
      }
      wipeString(shown);

      String hint;
      if (generator) hint = "TAB show  fn+G new (" + String(genLen) + ")  fn+-/= len";
      else hint = masked ? "ENTER ok  TAB show  fn+BKSP cancel" : "ENTER ok   fn+BKSP cancel";
      if (strength) {
        static const char* names[] = {"empty", "weak", "ok", "strong"};
        hint = "TAB show  " + String(value.length()) + " chars  " + names[passwordStrength(value)];
      } else if (!generator) hint += "  " + String(value.length()) + "/" + String(maxLen);
      drawHint(hint);
      present();
      redraw = false;
    }

    Key k = waitKey();
    if (!k.pressed) return UI_TIMEOUT;
    if (k.enter) return UI_OK;
    if (k.esc) return UI_BACK;
    if (generator && k.fnChar) {
      char c = k.fnChar;
      if (c == '-' && genLen > 8) genLen--;
      else if (c == '=' && genLen < 64) genLen++;
      else if (c != 'g') continue;
      size_t len = genLen < maxLen ? genLen : maxLen;
      wipeString(value);
      value = generatePassword(len);
      reveal = true;  // show what was generated
      redraw = true;
      continue;
    }
    if (k.backspace) {
      if (value.length()) value.remove(value.length() - 1);
      redraw = true;
    } else if (k.tab && masked) {
      reveal = !reveal;
      redraw = true;
    } else if (k.text.length()) {
      for (size_t i = 0; i < k.text.length() && value.length() < maxLen; i++) value += k.text[i];
      redraw = true;
    }
  }
}

int confirm(const String& title, const String& question) {
  auto& d = target();
  int sel = 0;  // 0 = No (safe default), 1 = Yes
  bool redraw = true;
  for (;;) {
    if (redraw) {
      drawStatusBody(title, question);
      d.setTextSize(2);
      const int y = H - 34;
      const char* labels[2] = {"No", "Yes"};
      for (int i = 0; i < 2; i++) {
        int x = 30 + i * 110;
        bool s = (i == sel);
        uint16_t bg = s ? s_accent : (uint16_t)TFT_BLACK;
        d.fillRect(x, y, 70, 22, bg);
        d.drawRect(x, y, 70, 22, s_accent);
        d.setTextColor(s ? contrastColor(s_accent) : (uint16_t)TFT_WHITE, bg);
        d.setTextDatum(top_center);
        d.drawString(labels[i], x + 35, y + 4);
        d.setTextDatum(top_left);
      }
      present();
      redraw = false;
    }
    Key k = waitKey();
    if (!k.pressed) return UI_TIMEOUT;
    if (k.left || k.right || k.tab || k.text == "," || k.text == "/" || keyUp(k) || keyDown(k)) {
      sel = 1 - sel;
      redraw = true;
    } else if (k.text == "y" || k.text == "Y") {
      return UI_OK;
    } else if (k.text == "n" || k.text == "N" || keyBack(k)) {
      return UI_BACK;
    } else if (k.enter) {
      return sel == 1 ? UI_OK : UI_BACK;
    }
  }
}

}  // namespace ck

namespace ck {

// ---------------------------------------------------------------- note editor

// Splits text into screen lines: a new line after '\n' or every `cols` characters.
// lineStart[i] = index in text where screen line i begins.
static void layoutLines(const String& text, int cols, std::vector<int>& lineStart) {
  lineStart.clear();
  lineStart.push_back(0);
  int col = 0;
  for (int i = 0; i < (int)text.length(); i++) {
    if (text[i] == '\n') { lineStart.push_back(i + 1); col = 0; continue; }
    if (col == cols) { lineStart.push_back(i); col = 0; }
    col++;
  }
}

static int lineOf(const std::vector<int>& ls, int pos) {
  int line = 0;
  for (int i = 0; i < (int)ls.size(); i++) if (ls[i] <= pos) line = i;
  return line;
}

// Length of a screen line, not counting its '\n'.
static int lineLen(const String& text, const std::vector<int>& ls, int line) {
  int start = ls[line];
  int end = (line + 1 < (int)ls.size()) ? ls[line + 1] : (int)text.length();
  if (end > start && end - 1 < (int)text.length() && text[end - 1] == '\n') end--;
  return end - start;
}

int textEditor(const String& title, String& value, size_t maxLen) {
  const int COLS = CHARS;                     // 19 characters per line
  const int LINE_H = 16;
  const int LINES = (H - HEADER_H - 2) / LINE_H;  // 7 lines
  String text = value;
  int cursor = text.length();
  int top = 0;
  bool redraw = true;
  std::vector<int> ls;

  for (;;) {
    if (redraw) {
      layoutLines(text, COLS, ls);
      int cl = lineOf(ls, cursor);
      if (cl < top) top = cl;
      if (cl >= top + LINES) top = cl - LINES + 1;

      auto& d = target();
      d.fillScreen(TFT_BLACK);
      drawHeader(title + "  fn+Ent save  fn+Bksp quit");
      d.setFont(&fonts::Font0);
      d.setTextSize(2);
      d.setTextColor(TFT_WHITE, TFT_BLACK);
      for (int i = 0; i < LINES && top + i < (int)ls.size(); i++) {
        int line = top + i;
        int len = lineLen(text, ls, line);
        d.drawString(text.substring(ls[line], ls[line] + len), 2, HEADER_H + 2 + i * LINE_H);
      }
      // cursor: a bar under the character position
      int cx = 2 + (cursor - ls[cl]) * 12;
      int cy = HEADER_H + 2 + (cl - top) * LINE_H;
      d.fillRect(cx, cy + 14, 11, 2, s_accent);
      present();
      redraw = false;
    }

    Key k = waitKey();
    if (!k.pressed) { wipeString(text); return UI_TIMEOUT; }
    int cl = lineOf(ls, cursor);
    int col = cursor - ls[cl];
    if (k.fnEnter) { value = text; wipeString(text); return UI_OK; }
    if (k.esc)     { wipeString(text); return UI_BACK; }
    if (k.left)  { if (cursor > 0) cursor--; }
    else if (k.right) { if (cursor < (int)text.length()) cursor++; }
    else if (k.up) {
      if (cl > 0) cursor = ls[cl - 1] + std::min(col, lineLen(text, ls, cl - 1));
    } else if (k.down) {
      if (cl + 1 < (int)ls.size()) cursor = ls[cl + 1] + std::min(col, lineLen(text, ls, cl + 1));
    } else if (k.backspace) {
      if (cursor > 0) { text.remove(cursor - 1, 1); cursor--; }
    } else if (k.enter) {
      if (text.length() < maxLen) { text = text.substring(0, cursor) + "\n" + text.substring(cursor); cursor++; }
    } else if (k.tab) {
      // ignore
    } else if (k.text.length()) {
      for (size_t i = 0; i < k.text.length() && text.length() < maxLen; i++) {
        text = text.substring(0, cursor) + k.text[i] + text.substring(cursor);
        cursor++;
      }
    } else {
      continue;
    }
    redraw = true;
  }
}

}  // namespace ck

namespace ck {

MenuEvent listScreen(const String& title, const std::vector<String>& items, int startIndex,
                     const String& hint, const String& emptyText) {
  const int n = (int)items.size();
  const int rows = hint.length() ? ROWS - 1 : ROWS;  // the hint line takes the last row
  int sel = n ? std::max(0, std::min(startIndex, n - 1)) : -1;
  int top = 0;
  bool redraw = true;

  for (;;) {
    if (redraw) {
      auto& d = target();
      if (n) {
        if (sel < top) top = sel;
        if (sel >= top + rows) top = sel - rows + 1;
      }
      d.fillScreen(TFT_BLACK);
      drawHeader(title);
      d.setFont(&fonts::Font0);
      d.setTextSize(2);
      if (!n) {
        d.setTextColor(TFT_DARKGREY, TFT_BLACK);
        // Same font as the title bar, so the help fits.
        d.setFont(&fonts::Font2);
        d.setTextSize(1);
        int ly = HEADER_H + 8;
        for (const auto& line : wrap(emptyText, 28)) {
          if (ly > H - 26) break;
          d.drawString(line, 6, ly);
          ly += 17;
        }
        d.setFont(&fonts::Font0);
        d.setTextSize(2);
      }
      for (int i = 0; i < rows && top + i < n; i++) {
        int idx = top + i;
        int y = HEADER_H + i * ROW_H;
        bool selected = (idx == sel);
        uint16_t bg = selected ? s_accent : (uint16_t)TFT_BLACK;
        d.fillRect(0, y, W, ROW_H, bg);
        d.setTextColor(selected ? contrastColor(s_accent) : (uint16_t)TFT_WHITE, bg);
        d.drawString(fit(items[idx], CHARS), 6, y + 4);
      }
      if (n && top > 0) d.fillTriangle(W - 8, HEADER_H + 6, W - 3, HEADER_H + 6, W - 5, HEADER_H + 2, TFT_WHITE);
      if (n && top + rows < n) {
        int yb = HEADER_H + rows * ROW_H;
        d.fillTriangle(W - 8, yb - 6, W - 3, yb - 6, W - 5, yb - 2, TFT_WHITE);
      }
      if (hint.length()) {
        d.setTextSize(1);
        d.setTextColor(TFT_DARKGREY, TFT_BLACK);
        d.drawString(hint, 2, H - 9);
      }
      present();
      redraw = false;
    }

    Key k = waitKey();
    if (!k.pressed) return {M_TIMEOUT, sel, 0};
    if (n && keyUp(k))        { sel = (sel - 1 + n) % n; redraw = true; }
    else if (n && keyDown(k)) { sel = (sel + 1) % n; redraw = true; }
    else if (k.enter && n)    return {M_SELECT, sel, 0};
    else if (k.fnEnter && n)  return {M_FN_ENTER, sel, 0};
    else if (k.fnChar == 'd' && n) return {M_DELETE, sel, 0};  // fn+D deletes
    else if (k.fnChar)        return {M_FN_KEY, sel, k.fnChar};
    else if (n && k.text.length() == 1 && isalnum((unsigned char)k.text[0])) {
      // Type to jump: next item starting with that letter or digit (wraps around).
      char want = tolower((unsigned char)k.text[0]);
      for (int step = 1; step <= n; step++) {
        int j = (sel + step) % n;
        if (items[j].length() && tolower((unsigned char)items[j][0]) == want) { sel = j; redraw = true; break; }
      }
    }
    else if (keyBack(k))      return {M_BACK, sel, 0};
  }
}

}  // namespace ck
