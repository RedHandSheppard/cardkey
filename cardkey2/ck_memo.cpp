// ck_memo.cpp — see ck_memo.h for the memo layout.
//
// Audio is 16 kHz, 16-bit mono: good enough for speech, and 32 KB per second is easy for
// the SD card to keep up with.
#include "ck_memo.h"
#include "ck_crypto.h"
#include "ck_ui.h"
#include <M5Cardputer.h>

namespace ck {

static const uint8_t MAGIC[4] = {'C', 'K', 'M', '1'};
static const size_t INNER = 8;               // "CKM1" | sample rate u32 (encrypted)
static const size_t CHUNK = 1024;            // samples per buffer (64 ms)

String bytesToHex(const uint8_t* b, size_t n) {
  static const char* H = "0123456789abcdef";
  String s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) { s += H[b[i] >> 4]; s += H[b[i] & 15]; }
  return s;
}

bool hexToBytes(const String& hex, uint8_t* out, size_t n) {
  if (hex.length() != n * 2) return false;
  auto v = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < n; i++) {
    int hi = v(hex[i * 2]), lo = v(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (hi << 4) | lo;
  }
  return true;
}

static String clock(uint32_t s) {
  char b[12];
  snprintf(b, sizeof(b), "%lu:%02lu", (unsigned long)(s / 60), (unsigned long)(s % 60));
  return b;
}

static void drawMeter(const String& title, const String& line, int level, const String& hint) {
  // level 0..19 -> a bar of '|' characters
  String bar;
  for (int i = 0; i < level && i < 19; i++) bar += '|';
  showStatus(title, line + "\n" + bar);
  drawHint(hint);
}

// The SD card works in 512-byte sectors, but audio comes in 2 KB chunks and the inner
// header is 8 bytes. This little helper collects bytes and writes a sector whenever one is full.
struct SectorWriter {
  uint32_t next, end;
  uint8_t buf[512];
  size_t fill = 0;
  bool ok = true;
  SectorWriter(uint32_t from, uint32_t to) : next(from), end(to) {}
  void put(const uint8_t* p, size_t n) {
    while (n && ok) {
      size_t k = 512 - fill < n ? 512 - fill : n;
      memcpy(buf + fill, p, k);
      fill += k; p += k; n -= k;
      if (fill == 512) flush();
    }
  }
  void flush() {
    if (!fill) return;
    if (fill < 512) randomBytes(buf + fill, 512 - fill);
    if (next >= end || !storeWrite(next, buf, 1)) ok = false;
    next++;
    fill = 0;
  }
};

// ---------------------------------------------------------------- recording

int memoRecord(const Extent& ext, const uint8_t key[32], uint32_t& seconds, uint32_t& usedSectors) {
  seconds = 0;
  usedSectors = 0;
  if (ext.count < 4) return UI_BACK;
  const uint32_t maxBytes = (ext.count - 1) * 512;

  uint8_t nonce[12];
  randomBytes(nonce, 12);
  StreamCipher sc;
  sc.begin(key, nonce);
  sc.macUpdate(nonce, 12);
  SectorWriter w{ext.start + 1, ext.start + ext.count};
  uint32_t ctLen = 0;

  uint8_t inner[INNER];
  memcpy(inner, MAGIC, 4);
  uint32_t rate = MEMO_RATE;
  memcpy(inner + 4, &rate, 4);
  uint8_t encInner[INNER];
  sc.crypt(inner, encInner, INNER);
  sc.macUpdate(encInner, INNER);
  w.put(encInner, INNER);
  ctLen += INNER;

  static int16_t bufs[3][CHUNK];
  static uint8_t enc[CHUNK * 2];
  int result = UI_OK;
  uint32_t samples = 0;
  uint32_t lastDraw = 0;
  int level = 0;

  auto writeChunk = [&](int16_t* b) {
    if (ctLen + CHUNK * 2 > maxBytes) return;  // extent full
    int peak = 0;
    for (size_t i = 0; i < CHUNK; i++) { int a = abs(b[i]); if (a > peak) peak = a; }
    level = peak * 19 / 8000;
    sc.crypt((const uint8_t*)b, enc, CHUNK * 2);
    sc.macUpdate(enc, CHUNK * 2);
    w.put(enc, CHUNK * 2);
    ctLen += CHUNK * 2;
    samples += CHUNK;
  };

  M5Cardputer.Speaker.end();
  M5Cardputer.Mic.begin();
  waitAllReleased();

  // The mic records in the background (DMA). We rotate through three buffers: while the mic
  // fills buffer k, buffer k-2 is finished and safe to encrypt and write.
  uint32_t k = 0;
  for (;;) {
    M5Cardputer.Mic.record(bufs[k % 3], CHUNK, MEMO_RATE);
    if (k >= 2) writeChunk(bufs[(k - 2) % 3]);
    k++;

    if (millis() - lastDraw > 250) {
      lastDraw = millis();
      drawMeter("Recording", clock(samples / MEMO_RATE) + " / " + clock(MEMO_MAX_SECONDS), level,
                "ENTER stop & save   fn+BKSP cancel");
    }
    Key key = pollKey();
    noteActivity();  // don't auto-lock in the middle of a recording
    if (key.enter) break;
    if (key.esc) { result = UI_BACK; break; }
    if (!w.ok) break;
    if (samples / MEMO_RATE >= MEMO_MAX_SECONDS || ctLen + CHUNK * 2 > maxBytes) break;
  }
  while (M5Cardputer.Mic.isRecording()) delay(1);
  if (result == UI_OK && w.ok) {
    if (k >= 2) writeChunk(bufs[(k - 2) % 3]);
    if (k >= 1) writeChunk(bufs[(k - 1) % 3]);
  }
  M5Cardputer.Mic.end();
  M5Cardputer.Speaker.begin();
  wipe(bufs, sizeof(bufs));
  wipe(enc, sizeof(enc));

  w.flush();
  uint8_t lenBytes[4];
  memcpy(lenBytes, &ctLen, 4);
  sc.macUpdate(lenBytes, 4);
  uint8_t tag[16];
  sc.macFinish(tag);
  sc.end();

  if (result != UI_OK) return result;
  // Header sector last, so a half-written memo never looks valid.
  uint8_t hdr[512];
  randomBytes(hdr, sizeof(hdr));
  memcpy(hdr, nonce, 12);
  memcpy(hdr + 12, &ctLen, 4);
  memcpy(hdr + 16, tag, 16);
  if (!w.ok || !storeWrite(ext.start, hdr, 1)) {
    showMessage("Card error", "The memo couldn't be saved.");
    return UI_BACK;
  }
  seconds = samples / MEMO_RATE;
  usedSectors = 1 + (ctLen + 511) / 512;
  return UI_OK;
}

// ---------------------------------------------------------------- playback

bool memoPlay(const Extent& ext, const uint8_t key[32], const String& title) {
  uint8_t hdr[512];
  if (ext.count < 2 || !storeRead(ext.start, hdr, 1)) return false;
  uint8_t nonce[12], want[16];
  uint32_t ctLen;
  memcpy(nonce, hdr, 12);
  memcpy(&ctLen, hdr + 12, 4);
  memcpy(want, hdr + 16, 16);
  if (ctLen < INNER || 1 + (ctLen + 511) / 512 > ext.count) return false;

  // Pass 1: check the tag over the whole memo before playing anything. Playing first and
  // checking at the end would mean playing audio that might have been tampered with.
  showStatus(title, "Checking...");
  StreamCipher sc;
  sc.begin(key, nonce);
  sc.macUpdate(nonce, 12);
  static uint8_t sec[512];
  uint32_t left = ctLen, s = ext.start + 1;
  while (left) {
    if (!storeRead(s++, sec, 1)) { sc.end(); return false; }
    uint32_t n = left < 512 ? left : 512;
    sc.macUpdate(sec, n);
    left -= n;
  }
  uint8_t lenBytes[4], got[16];
  memcpy(lenBytes, &ctLen, 4);
  sc.macUpdate(lenBytes, 4);
  sc.macFinish(got);
  sc.end();
  if (!constTimeEqual(want, got, 16)) return false;

  // Pass 2: decrypt and play. Reads one sector at a time into 2 KB audio chunks.
  sc.begin(key, nonce);
  s = ext.start + 1;
  left = ctLen;
  size_t secPos = 512;  // force a read
  auto readCt = [&](uint8_t* out, size_t n) -> bool {
    size_t done = 0;
    while (done < n) {
      if (secPos == 512) { if (!storeRead(s++, sec, 1)) return false; secPos = 0; }
      size_t k = 512 - secPos < n - done ? 512 - secPos : n - done;
      sc.crypt(sec + secPos, out + done, k);
      secPos += k; done += k;
    }
    return true;
  };

  uint8_t inner[INNER];
  if (!readCt(inner, INNER)) { sc.end(); return false; }
  left -= INNER;
  uint32_t rate;
  memcpy(&rate, inner + 4, 4);
  if (memcmp(inner, MAGIC, 4) != 0 || rate < 4000 || rate > 48000) { sc.end(); return false; }

  static int16_t bufs[3][CHUNK];
  const uint32_t total = left / 2 / rate;
  uint32_t played = 0, lastDraw = 0, k = 0;
  M5Cardputer.Speaker.setVolume(200);
  waitAllReleased();
  bool stopped = false;
  while (left >= 2 && !stopped) {
    uint32_t n = left > CHUNK * 2 ? CHUNK * 2 : left;
    n &= ~1u;
    int16_t* b = bufs[k % 3];
    if (!readCt((uint8_t*)b, n)) break;
    // Wait for room in the speaker queue (it holds 2 buffers).
    while (M5Cardputer.Speaker.isPlaying(0) >= 2) {
      Key key = pollKey();
      noteActivity();
      if (key.esc || key.backspace || key.text == "`" || key.enter) { stopped = true; break; }
      delay(2);
    }
    if (stopped) break;
    M5Cardputer.Speaker.playRaw(b, n / 2, rate, false, 1, 0, false);
    played += n / 2;
    left -= n;
    k++;
    if (millis() - lastDraw > 300) {
      lastDraw = millis();
      showStatus(title, "Playing " + clock(played / rate) + " / " + clock(total));
      drawHint("` or ENTER stop");
    }
  }
  if (stopped) M5Cardputer.Speaker.stop(0);
  else while (M5Cardputer.Speaker.isPlaying(0)) delay(5);
  M5Cardputer.Speaker.setVolume(40);
  sc.end();
  wipe(bufs, sizeof(bufs));
  wipe(sec, sizeof(sec));
  waitAllReleased();
  return true;
}

}  // namespace ck
