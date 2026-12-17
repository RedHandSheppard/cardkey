// ck_store.h — splitting the SD card into a PUBLIC drive and a hidden PRIVATE area.
//
// THE IDEA
// --------
// An SD card starts with a partition table (sector 0, the "MBR") that lists where each
// partition is. Computers only look inside listed partitions. CardKey writes a table with
// ONE partition that stops short of the end of the card; the last 1/8 (128 MB to 1 GB) is
// simply not listed anywhere. That unlisted tail is the private area.
//
//   sector 0             : partition table, one FAT32 partition
//   sector 8192 ...      : PUBLIC partition. A normal USB drive for the computer.
//   privateStart ... end : PRIVATE area. Not in the table, and the Cardputer also tells the
//                          computer (over USB) that the card ENDS at privateStart, so the
//                          computer can't reach it even with disk tools.
//
// The Cardputer reads and writes the private area directly, sector by sector ("raw"),
// with no file system at all:
//
//   slot A   : 128 sectors (64 KB)  one encrypted copy of the vault
//   slot B   : 128 sectors (64 KB)  the other copy. Saves alternate A, B, A, B... so if the
//                                   power dies mid-save, the other slot still holds the last
//                                   good copy. The copy with the higher sequence number wins.
//   memo area: everything after the slots. Each voice memo is one contiguous run of sectors
//              (an "extent"); the vault remembers where each memo is.
//
// Unused space is filled with random bytes, so an empty slot looks exactly like a full one
// and an outsider reading the raw card can't tell what is used.
//
// Pulling the card and reading it elsewhere shows a normal drive plus some random-looking
// unpartitioned space. Without the device key (see ck_device.h) none of it can be decrypted.
#pragma once
#include <Arduino.h>
#include <vector>

namespace ck {

constexpr uint32_t SECTOR = 512;
constexpr uint32_t SLOT_SECTORS = 128;

bool storeProbe();                 // read the partition table; true if our private area exists
bool storeReady();                 // private area found (after storeProbe or storeSetupCard)
uint32_t storeExposedSectors();    // how big the card should look to the computer

// ERASES THE WHOLE CARD: writes a new partition table, formats the public part,
// and fills the vault slots with random data. progress: called with a short status text.
bool storeSetupCard(void (*progress)(const char*));

// Vault slots (0 = A, 1 = B). A slot holds one blob of up to 64 KB.
bool slotWrite(int slot, const uint8_t* data, size_t len);   // pads with random, then reads back to verify
bool slotRead(int slot, std::vector<uint8_t>& out);          // reads the whole 64 KB

// Raw sector access, limited to the private area (sector numbers are absolute on the card).
bool storeRead(uint32_t sector, uint8_t* buf, uint32_t count);
bool storeWrite(uint32_t sector, const uint8_t* buf, uint32_t count);
uint32_t memoAreaStart();
uint32_t memoAreaEnd();

struct Extent { uint32_t start, count; };
// Finds free space for a new memo: the largest gap between `used` extents, up to `want` sectors.
bool storeAllocate(const std::vector<Extent>& used, uint32_t want, Extent& out);

}  // namespace ck
