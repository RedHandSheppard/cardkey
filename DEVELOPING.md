# Notes for developers

Start with the "How it works" table in the README and read the files in that order: each one
opens with a comment explaining its part of the system. File formats are documented at the top
of `ck_vault.h` (vault and backups), `ck_memo.h` (voice memos), `ck_store.h` (card layout) and
`ck_device.h` (what's kept in internal flash).

## Gotchas

- **Keys are decoded from raw key positions** (`keyList()` + `getKeyValue().value_first/second`),
  not from `keysState()` fields like `up`/`esc`/`backspace`, because those only exist in newer
  M5Cardputer versions. Only `keysState().fn/.shift/.ctrl` are relied on.
- **Don't use the `KEY_*` macros** in sketch code: M5Cardputer and `USBHIDKeyboard.h` define the
  same names with different values. Use the `RAW_*` constants in `ck_ui.cpp`.
- **All drawing goes through `target()`** (an 8-bit off-screen canvas) and appears on `present()`.
  Drawing straight to the display after `fillScreen` makes the screen flash.
- **`rngInitAtBoot()` must be the first thing in `setup()`**: the true-entropy source shares the
  ADC with the microphone.
- **The USB drive and the Cardputer must never both write the public file system.** Use
  `takeCardFromComputer()` / `giveCardToComputer()` around anything that touches public files.
  Raw private-area access (vault slots, memos) needs neither.
- **Anything inside the decoy must never write** to the card or to flash. Check `vault.isDecoy()`
  and pretend instead.
- **Two compatibility switches**: `ck_crypto.cpp` checks `MBEDTLS_VERSION_NUMBER` (mbedtls 2 vs 3)
  and `ck_store.cpp` checks `FF_DEFINED` (FatFs `f_mkfs` signature) so the sketch builds on both
  ESP32 Arduino core 2.x and 3.x.

## Ideas not built (yet)

- A lock-timeout setting (the vault already stores `lockSeconds`)
- Key repeat when holding the arrow keys
- Keyboard layouts other than US for auto-typing

## Test checklist

1. No SD card: plain keyboard, unlock keys do nothing.
2. New card: create a vault (erases the card), the computer sees a drive a bit smaller than the card.
3. Add a password, type it with fn+Enter, check it shows under recent (`*`).
4. Record a memo, lock, unlock, play it, delete it.
5. Wrong password 4 times (with waits), 5th opens the decoy. Real password opens the real vault.
6. Export backup (file and hidden in a photo), open both in `tools/CardKey Backup Reader.html`.
7. Restore a backup onto a fresh card.
8. Keys-only unlock refuses while the unlock keys are still fn + ctrl.
