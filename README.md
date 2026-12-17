# CardKey v2

**A USB keyboard with a secret: an encrypted password vault hidden inside the M5Stack Cardputer.**

Plug the Cardputer into a computer and it behaves like a plain USB keyboard (and, with an SD
card in, a normal USB drive). Hold your secret key combo and a password vault opens on its
screen. Pick a login and CardKey types the username and password into the computer for you.

Built for the **original M5Stack Cardputer** (ESP32-S3). Not tested on the Cardputer ADV.

## Features

- **Looks like a keyboard.** It boots to a "USB Keyboard" splash with a short jingle, then the
  screen goes dark and every key goes straight to the computer.
- **Password vault.** Save site, username and password. One shortcut types the whole login
  (username, Tab, password, Enter). There's a built-in password generator, and your 3 most
  recently typed logins show at the top.
- **Notes and voice memos.** Text notes and encrypted voice recordings, up to 5 minutes each.
- **Strong encryption.** AES-256-GCM with the key stretched by PBKDF2 and tied to the device.
  The SD card alone can't be attacked. See [SECURITY.md](SECURITY.md).
- **Hidden storage.** The vault lives in a private area of the SD card that the computer can't
  see. The rest of the card works as a normal USB drive.
- **Decoy vault.** After 4 wrong passwords, any password "works" and opens a convincing fake
  vault. You can also set a decoy password or decoy key combo to open it on purpose.
- **Self-wipe.** The 50th wrong password destroys the real vault.
- **Backups.** Export an encrypted backup (passwords only) as its own file, or hide it inside
  another file such as a photo. Restore it on any Cardputer, or read it on a PC with
  `tools/CardKey Backup Reader.html`, which works fully offline.
- **Keys-only unlock (optional).** Let your key combo open the vault with no password.

## What you need

- An M5Stack Cardputer (original)
- A microSD card, **512 MB or larger**. Setting it up **erases it**.
- A computer with the Arduino IDE 2.x to flash the firmware

## Install

1. **Add the M5Stack boards.** In Arduino IDE, open File > Preferences > *Additional boards
   manager URLs* and add:
   `https://static-cdn.m5stack.com/resource/arduino/package_m5stack_index.json`
   Then in Boards Manager, install **M5Stack**.
2. **Install the library.** In Library Manager, install **M5Cardputer** and accept its
   dependencies (M5Unified, M5GFX). No crypto library is needed: CardKey uses mbedtls, which
   comes with the board package.
3. **Open the sketch.** The `cardkey2` folder must keep that name and contain `cardkey2.ino`
   and all the `ck_*` files. Open `cardkey2.ino`; the other files appear as tabs.
4. **Set the board options** under Tools:

   | Setting | Value |
   |---|---|
   | Board | M5Stack > **M5Cardputer** |
   | USB Mode | **USB-OTG (TinyUSB)** |
   | USB CDC On Boot | **Disabled** |
   | USB MSC On Boot | **Disabled** |
   | Upload Mode | default |

5. **Upload.** If the upload can't connect, hold the **G0** button while plugging in the USB
   cable, then upload again.

Tested with M5Stack board package 3.3.10, M5Cardputer 1.1.1, M5Unified 0.3.1 and M5GFX 0.3.1.
If your screen shows up sideways, change `SCREEN_ROTATION` near the top of `ck_ui.cpp`.

## First use

1. Put in an SD card and plug the Cardputer into a computer. You'll see the "USB Keyboard"
   splash. A falling jingle means no vault was found.
2. Hold **fn + ctrl** (the default unlock keys) and choose **Create new vault**.
3. CardKey sets up the card. This **erases it** and splits it into a public drive plus a
   hidden private area.
4. Pick a master password. A long passphrase, such as 4 random words, is best. There's no way
   to recover it if you forget it.
5. Go to Settings > **Unlock keys** and pick your own combo. fn + ctrl is the default for
   everyone, so change it.
6. Settings > **Export backup** now and then, and keep the backup somewhere safe off the card.

With no SD card in, CardKey is a plain keyboard: the unlock keys do nothing.

## Controls

**Keyboard mode:** keys go to the computer. fn + `;` `,` `.` `/` are the arrow keys, fn + `` ` `` is Esc,
fn + Backspace is Delete, and opt is the Windows/Command key.

**In the vault:**
- `;` and `.` move up and down, **Enter** opens. **`** or **Backspace** goes back; on the main
  menu that locks the vault.
- Type a letter to jump to the next item starting with it.
- **fn + Backspace** cancels a text box or quits the note editor without saving.

| Where | Shortcuts |
|---|---|
| Passwords list | **fn+Enter** type the login, **fn+N** new, **fn+D** delete, **fn+S** typing speed |
| A password | **Enter** edit field, **fn+Enter** type that field, **fn+D** delete |
| Password box | **fn+G** generate, **fn+-** / **fn+=** change the generated length, **Tab** show/hide |
| Notes list | **fn+N** new note, **fn+M** record a memo, **fn+R** rename, **fn+D** delete |
| Note editor | **fn+Enter** save, **fn+Backspace** quit, fn + arrows move |
| Recording | **Enter** stop and save, **fn+Backspace** cancel |

**Settings:** Change master pass, Decoy password, Unlock keys, Decoy keys, Keys-only on/off,
Export backup.

The vault locks itself after 15 seconds without a key press.

## Backups and recovery

- **Export backup > New backup file** saves `PasswordBackup_MoveAndRename.AnyFileType` to the
  USB drive. Move it off the card and rename it to anything; the name and extension don't matter.
- **Export backup > Hide in a file** attaches the backup to the end of a file you pick. Photos
  (.jpg, .png), music (.mp3) and PDFs keep working normally. Avoid .zip and Office files.
  Re-saving or compressing the file (photo editors, messaging apps, "storage saver" photo
  backups) throws the hidden backup away. Plain file storage like Google Drive keeps it.
- **Restore:** on a Cardputer with no vault, open the vault and choose **Restore from backup**,
  then pick the file (or the file it's hidden in) and type the master password you had when you
  made the backup.
- **On a PC:** open `tools/CardKey Backup Reader.html` in Chrome, Edge or Firefox, pick the file
  and type the password. It runs offline and can't send anything anywhere.

Backups contain **passwords only**. Notes and voice memos stay on the device. If you forget
your unlock keys, reflash with *Tools > Erase All Flash Before Sketch Upload* enabled, then
restore a backup.

## How it works

The code is commented as a walkthrough. Read the files in this order:

| File | What it does |
|---|---|
| `ck_crypto` | random numbers, PBKDF2, AES-256-GCM, wiping secrets from memory |
| `ck_device` | the device key and settings kept in the Cardputer's flash |
| `ck_store` | the SD card split into a public drive and a hidden private area |
| `ck_vault` | the vault format, saving with two alternating copies, backups, the decoy |
| `ck_memo` | voice memos streamed and encrypted straight into the private area |
| `ck_combo` | the secret unlock and decoy key combos |
| `ck_ui` | screens and keyboard input |
| `cardkey2.ino` | keyboard mode, the USB drive, and all the menus |

[SECURITY.md](SECURITY.md) covers the threat model and the honest limits.

## License

Released into the public domain under [The Unlicense](LICENSE): use it, change it, sell it,
no strings attached. There's no warranty, so keep backups of anything that matters.
