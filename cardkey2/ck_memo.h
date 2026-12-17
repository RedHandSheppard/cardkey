// ck_memo.h — encrypted voice memos, recorded with the Cardputer's microphone.
//
// A 5-minute memo is ~10 MB, far more than RAM, so it can't be encrypted in one go like the
// vault. Instead it's STREAMED: the mic fills small buffers, each buffer is encrypted
// (AES-256-CTR) and written straight into the card's private area, and an HMAC is updated as
// we go. Each memo is one contiguous run of sectors (an "extent"):
//
//   sector 0 : nonce[12] | ciphertext length u32 | tag[16] | random padding
//   sector 1+: ciphertext of ("CKM1" | sample rate u32 | 16-bit mono PCM audio), random padding
//
// The header sector is written LAST, after all the audio, so a recording interrupted by a
// power cut never looks like a valid memo.
//
// Every memo has its own random 32-byte key, stored inside the (encrypted) vault entry.
// Deleting the entry forgets the key and scrambles the header, so the audio becomes noise.
// Playback checks the HMAC over the WHOLE memo first, and only plays it if nothing changed.
#pragma once
#include <Arduino.h>
#include "ck_store.h"

namespace ck {

constexpr uint32_t MEMO_RATE = 16000;
constexpr uint32_t MEMO_MAX_SECONDS = 300;  // 5 minutes (about 9.6 MB)
// Sectors needed for the longest memo (header + audio + inner header).
constexpr uint32_t MEMO_MAX_SECTORS = 2 + (MEMO_MAX_SECONDS * MEMO_RATE * 2 + 8) / 512 + 1;

// Recording screen into `ext`. Enter stops and keeps it (UI_OK), fn+Backspace cancels (UI_BACK).
// usedSectors = how much of the extent the memo actually needs.
int memoRecord(const Extent& ext, const uint8_t key[32], uint32_t& seconds, uint32_t& usedSectors);

// Playback screen. Returns false if the memo is damaged or the key is wrong.
bool memoPlay(const Extent& ext, const uint8_t key[32], const String& title);

String bytesToHex(const uint8_t* b, size_t n);
bool hexToBytes(const String& hex, uint8_t* out, size_t n);

}  // namespace ck
