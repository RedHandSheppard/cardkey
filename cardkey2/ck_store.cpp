// ck_store.cpp — see ck_store.h for the card layout.
//
// SD.readRAW / SD.writeRAW (from the ESP32 SD library) read or write one 512-byte sector by
// its number, ignoring any file system. They take the SPI bus lock for each call, so they are
// safe to use while the USB drive code (running in another task) also reads sectors.
#include "ck_store.h"
#include "ck_crypto.h"
#include <SD.h>
#include "ff.h"
#include "diskio_impl.h"
#include <algorithm>

namespace ck {

static const uint32_t PART_ALIGN = 8192;            // 8192 sectors = 4 MB. SD cards erase in big
                                                    // blocks; aligning to 4 MB keeps writes fast.
static const uint32_t MIN_PRIVATE = 131072;         // 64 MB: smallest tail we accept as ours
static const uint32_t NEW_PRIVATE_MIN = 262144;     // 128 MB
static const uint32_t NEW_PRIVATE_MAX = 2097152;    // 1 GB

static bool s_ready = false;
static uint32_t s_privStart = 0, s_end = 0;

// Partition tables store numbers little-endian (lowest byte first).
static uint32_t rd32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static void wr32(uint8_t* p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

bool storeReady() { return s_ready; }
// A card we haven't set up is shown to the computer whole; ours stops at the private area.
uint32_t storeExposedSectors() { return s_ready ? s_privStart : (uint32_t)SD.numSectors(); }
uint32_t memoAreaStart() { return s_privStart + 2 * SLOT_SECTORS; }
uint32_t memoAreaEnd() { return s_end; }

// Reads sector 0 and decides whether this card has OUR layout. It's deliberately strict:
// we only ever write raw sectors on a card whose table looks exactly like storeSetupCard()
// made it, so a card someone else partitioned is never damaged by mistake.
bool storeProbe() {
  s_ready = false;
  uint32_t num = SD.numSectors();
  if (num == 0) return false;
  uint8_t mbr[SECTOR];
  if (!SD.readRAW(mbr, 0)) return false;
  if (mbr[510] != 0x55 || mbr[511] != 0xAA) return false;
  if (mbr[0] == 0xEB || mbr[0] == 0xE9) return false;  // a file system starts at sector 0: no partition table
  // The table has 4 entries of 16 bytes each, starting at byte 446:
  //   [4] = partition type, [8..11] = first sector, [12..15] = number of sectors
  const uint8_t* e = mbr + 446;                        // first partition entry
  uint8_t type = e[4];
  uint32_t start = rd32(e + 8), size = rd32(e + 12);
  if (type == 0 || start == 0 || size == 0 || (uint64_t)start + size > num) return false;
  for (int i = 1; i < 4; i++) if (mbr[446 + i * 16 + 4] != 0) return false;  // ours has exactly one
  // Only accept the exact layout storeSetupCard() makes, so a card someone else
  // partitioned is never written to by mistake.
  if (start != PART_ALIGN || type != 0x0C) return false;
  uint32_t pend = start + size;
  if (pend % PART_ALIGN != 0 || num < pend) return false;
  uint32_t tail = num - pend;
  if (tail < MIN_PRIVATE || tail > NEW_PRIVATE_MAX + PART_ALIGN) return false;
  s_privStart = pend;
  s_end = num;
  s_ready = true;
  return true;
}

// ---------------------------------------------------------------- formatting the public part

// To format the public partition we use FatFs (the FAT library inside the ESP32 core).
// FatFs formats a whole "disk", so we register a temporary disk driver whose sector 0 is the
// first sector of OUR partition: every read/write is shifted by s_fmtOffset. f_mkfs then
// writes a normal FAT32 file system into exactly that range and nothing else.
static uint32_t s_fmtOffset = 0, s_fmtCount = 0;

static DSTATUS fmtInit(unsigned char) { return 0; }
static DSTATUS fmtStatus(unsigned char) { return 0; }
static DRESULT fmtRead(unsigned char, unsigned char* buff, uint32_t sector, unsigned count) {
  for (unsigned i = 0; i < count; i++)
    if (!SD.readRAW(buff + i * SECTOR, s_fmtOffset + sector + i)) return RES_ERROR;
  return RES_OK;
}
static DRESULT fmtWrite(unsigned char, const unsigned char* buff, uint32_t sector, unsigned count) {
  for (unsigned i = 0; i < count; i++)
    if (!SD.writeRAW((uint8_t*)buff + i * SECTOR, s_fmtOffset + sector + i)) return RES_ERROR;
  return RES_OK;
}
static DRESULT fmtIoctl(unsigned char, unsigned char cmd, void* buff) {
  switch (cmd) {
    case CTRL_SYNC: return RES_OK;
    case GET_SECTOR_COUNT: *(uint32_t*)buff = s_fmtCount; return RES_OK;
    case GET_SECTOR_SIZE: *(WORD*)buff = SECTOR; return RES_OK;
    case GET_BLOCK_SIZE: *(uint32_t*)buff = 1; return RES_OK;
  }
  return RES_PARERR;
}

static bool formatPublic(uint32_t start, uint32_t count) {
  BYTE pdrv = 0xFF;
  if (ff_diskio_get_drive(&pdrv) != ESP_OK || pdrv == 0xFF) return false;
  static const ff_diskio_impl_t impl = {fmtInit, fmtStatus, fmtRead, fmtWrite, fmtIoctl};
  s_fmtOffset = start;
  s_fmtCount = count;
  ff_diskio_register(pdrv, &impl);
  char path[3] = {(char)('0' + pdrv), ':', 0};
  const UINT workLen = 4096;
  void* work = malloc(workLen);
  FRESULT r = FR_NOT_ENOUGH_CORE;
  if (work) {
#if FF_DEFINED >= 86000 && FF_DEFINED < 86606
    // FM_SFD = "super floppy disk": no partition table inside our fake disk (we wrote the
    // real one ourselves). FM_ANY lets FatFs pick FAT32 or exFAT to suit the size.
    r = f_mkfs(path, FM_ANY | FM_SFD, 0, work, workLen);           // FatFs R0.13 (ESP32 core 2.x)
#else
    MKFS_PARM opt = {FM_ANY | FM_SFD, 0, 0, 0, 0};                 // FatFs R0.14+ (ESP32 core 3.x)
    r = f_mkfs(path, &opt, work, workLen);
#endif
    free(work);
  }
  ff_diskio_unregister(pdrv);
  return r == FR_OK;
}

bool storeSetupCard(void (*progress)(const char*)) {
  uint32_t num = SD.numSectors();
  if (num < 4 * NEW_PRIVATE_MIN) return false;  // card too small (< 512 MB)
  uint32_t priv = num / 8;
  if (priv < NEW_PRIVATE_MIN) priv = NEW_PRIVATE_MIN;
  if (priv > NEW_PRIVATE_MAX) priv = NEW_PRIVATE_MAX;
  uint32_t partStart = PART_ALIGN;
  uint32_t partEnd = (num - priv) / PART_ALIGN * PART_ALIGN;
  uint32_t partSize = partEnd - partStart;

  // 1. Partition table: one FAT32 partition, nothing listed after it.
  if (progress) progress("Writing partition table...");
  uint8_t mbr[SECTOR];
  memset(mbr, 0, sizeof(mbr));
  uint8_t* e = mbr + 446;
  e[0] = 0x00;                         // not bootable
  e[1] = 0xFE; e[2] = 0xFF; e[3] = 0xFF;   // CHS: "use LBA"
  e[4] = 0x0C;                         // FAT32 (LBA)
  e[5] = 0xFE; e[6] = 0xFF; e[7] = 0xFF;
  wr32(e + 8, partStart);
  wr32(e + 12, partSize);
  uint8_t r4[4];
  randomBytes(r4, 4);
  memcpy(mbr + 440, r4, 4);            // disk signature
  mbr[510] = 0x55; mbr[511] = 0xAA;
  if (!SD.writeRAW(mbr, 0)) return false;

  // 2. Wipe the old file system's start so nothing tries to use the old layout.
  uint8_t zero[SECTOR];
  memset(zero, 0, sizeof(zero));
  for (uint32_t s = 1; s < 64; s++) SD.writeRAW(zero, s);

  // 3. Format the public part.
  if (progress) progress("Formatting the public part (can take a minute)...");
  if (!formatPublic(partStart, partSize)) return false;

  // 4. Fill both vault slots with random data (an empty slot looks like a full one).
  if (progress) progress("Preparing the private area...");
  uint8_t buf[SECTOR];
  for (uint32_t s = 0; s < 2 * SLOT_SECTORS; s++) {
    randomBytes(buf, SECTOR);
    if (!SD.writeRAW(buf, partEnd + s)) return false;
  }
  s_privStart = partEnd;
  s_end = num;
  s_ready = true;
  return true;
}

// ---------------------------------------------------------------- slots and sectors

bool storeRead(uint32_t sector, uint8_t* buf, uint32_t count) {
  if (!s_ready || sector < s_privStart || (uint64_t)sector + count > s_end) return false;
  for (uint32_t i = 0; i < count; i++)
    if (!SD.readRAW(buf + i * SECTOR, sector + i)) return false;
  return true;
}

bool storeWrite(uint32_t sector, const uint8_t* buf, uint32_t count) {
  if (!s_ready || sector < s_privStart || (uint64_t)sector + count > s_end) return false;
  for (uint32_t i = 0; i < count; i++)
    if (!SD.writeRAW((uint8_t*)buf + i * SECTOR, sector + i)) return false;
  return true;
}

// Writes all 128 sectors of the slot every time (data, then random padding), so the
// on-card size of the vault never reveals how much is in it.
bool slotWrite(int slot, const uint8_t* data, size_t len) {
  if (!s_ready || len > SLOT_SECTORS * SECTOR) return false;
  uint32_t base = s_privStart + (slot ? SLOT_SECTORS : 0);
  uint8_t buf[SECTOR];
  for (uint32_t s = 0; s < SLOT_SECTORS; s++) {
    size_t off = s * SECTOR;
    if (off < len) {
      size_t n = len - off < SECTOR ? len - off : SECTOR;
      memcpy(buf, data + off, n);
      if (n < SECTOR) randomBytes(buf + n, SECTOR - n);  // random padding
    } else {
      randomBytes(buf, SECTOR);
    }
    if (!SD.writeRAW(buf, base + s)) return false;
  }
  // read back the used part to be sure it landed
  for (uint32_t s = 0; s * SECTOR < len; s++) {
    if (!SD.readRAW(buf, base + s)) return false;
    size_t off = s * SECTOR, n = len - off < SECTOR ? len - off : SECTOR;
    if (memcmp(buf, data + off, n) != 0) return false;
  }
  return true;
}

bool slotRead(int slot, std::vector<uint8_t>& out) {
  out.assign(SLOT_SECTORS * SECTOR, 0);
  uint32_t base = s_privStart + (slot ? SLOT_SECTORS : 0);
  return storeRead(base, out.data(), SLOT_SECTORS);
}

// Simple allocator: sort the used extents, walk the gaps between them, keep the biggest.
// Memos are recorded straight into the chosen gap; the final size is saved in the vault.
bool storeAllocate(const std::vector<Extent>& used, uint32_t want, Extent& out) {
  if (!s_ready) return false;
  std::vector<Extent> u = used;
  std::sort(u.begin(), u.end(), [](const Extent& a, const Extent& b) { return a.start < b.start; });
  uint32_t pos = memoAreaStart();
  Extent best = {0, 0};
  auto consider = [&](uint32_t from, uint32_t to) {
    if (to <= from) return;
    uint32_t len = to - from;
    if (len > best.count) best = {from, len};
  };
  for (const auto& e : u) {
    if (e.start > pos) consider(pos, e.start);
    if (e.start + e.count > pos) pos = e.start + e.count;
  }
  consider(pos, memoAreaEnd());
  if (best.count < 64) return false;  // less than 32 KB free
  out = {best.start, best.count < want ? best.count : want};
  return true;
}

}  // namespace ck
