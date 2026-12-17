# CardKey security notes

This page explains what CardKey protects against, how, and where its limits are. Everything
here is public on purpose: CardKey's security comes from encryption and your master password,
not from keeping the design secret.

## What protects your passwords

| Layer | How it works |
|---|---|
| **Encryption** | AES-256-GCM, with a fresh random nonce every time the vault is saved. GCM also detects a wrong password or any change to the data. |
| **Password stretching** | PBKDF2-HMAC-SHA256, calibrated so one guess takes about 1.5 seconds on the Cardputer. |
| **Device key** | A random 32-byte key made the first time you create a vault, kept in the Cardputer's internal flash and never on the SD card. The vault key is `HMAC(deviceKey, PBKDF2(password))`. **An SD card on its own can't be attacked:** without the device key there's no way to check a password guess. |
| **Private area** | The vault and memos live in a part of the SD card that isn't in the partition table. The Cardputer also tells the computer the card ends before it, so the computer can't reach it, even with disk tools. Unused space is random, so you can't tell how much is stored. |
| **Wrong-password rules** | Wrong tries 1–4 say "wrong" and wait 1, 2, 4, then 8 seconds. From the 5th, every password seems to work and opens a fake decoy vault. The 50th wrong try destroys the real vault. The count is kept in flash, so switching off doesn't reset it. Only a correct unlock does. |
| **Auto-lock** | 15 seconds without a key press locks the vault and wipes keys and decrypted data from memory. |
| **Randomness** | True hardware entropy at boot, fed into mbedtls' CTR-DRBG. |
| **Backups** | Keyed by the master password only (so they work on a new device), with the same AES-256-GCM and PBKDF2. Passwords only: notes and voice memos never leave the device. |

All cryptography is standard mbedtls (built into the ESP32 Arduino core). Nothing is home-made.

## What publishing the code changes

Publishing doesn't weaken the encryption: anyone can read how it works and still can't open a
vault without the password (and, for the vault on the card, the device key). A few features are
**disguises**, though, and someone who has read this code can see through them:

- **The "USB Keyboard" splash.** Anyone who knows CardKey knows a Cardputer showing it might be one.
- **The decoy vault.** Its fake entries come from word lists in `ck_vault.cpp`. Someone who has
  read the code can recognise them, and knows that "it opened after 4 wrong tries" means decoy.
  It still fools a casual snooper. It is not protection against an expert.
- **Backups with no header.** They look like random data, but the format is documented, so a
  CardKey-aware person can tell a file *is* a CardKey backup (they still can't open it). The same
  goes for backups hidden inside other files.
- **The default unlock keys (fn + ctrl)** are printed in this code. Change them in
  Settings > Unlock keys. Keys-only unlock refuses to turn on until you do.

## Limits you should know about

- **Your master password is the last line of defence.** If someone has your Cardputer *and* the
  skills and tools to dump its flash memory, they can read the device key, because flash encryption
  is not enabled. Then they can guess passwords on a computer (still slowed by PBKDF2). A long
  passphrase (4+ random words) makes that impractical; a short or common password doesn't.
- **Keys-only unlock trades security for convenience.** The master password is stored on the device,
  encrypted with the device key. Anyone who learns your unlock keys gets in, and a flash dump reveals
  the password directly.
- **A Cardputer that left your hands could have been tampered with.** Secure boot isn't enabled, so
  someone could flash modified firmware that records your password the next time you type it. If that
  worries you, reflash it yourself from source before using it again.
- **The computer you type into sees your passwords.** CardKey types like a keyboard; a keylogger or
  malware on that computer can record what it types.
- **Typing uses the US keyboard layout.** On other layouts some symbols come out differently.
- **There's no remote wipe.** If you lose the device, change your important passwords, especially if
  your master password is weak.
- **Memory wiping is best-effort.** Keys and decrypted buffers are wiped after use, but Arduino
  `String` operations can leave copies in RAM that the code can't reach. They're gone once the
  device is switched off.

## Advanced hardening (optional, for experts)

The ESP32-S3 supports **flash encryption** and **secure boot**, which would close the flash-dump and
tampered-firmware gaps above. They work by permanently burning eFuses: a mistake can lock you out of
reflashing the board for good. CardKey doesn't enable them. If you know what you're doing, read
Espressif's documentation on flash encryption and secure boot for the ESP32-S3 first.

## Reporting a problem

If you find a security issue, please open an issue on the repository (leave out working exploit
details in public) or contact the maintainer.
