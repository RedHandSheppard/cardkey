// ck_combo.h — the secret key combos that open the vault from keyboard mode.
// Stored in the Cardputer's internal flash (not on the SD card), so the card
// gives no hint about how to open the vault.
//   unlock combo: opens the vault (password prompt, or straight in with keys-only unlock)
//   decoy combo : optional; opens the decoy vault straight away
#pragma once
#include <Arduino.h>

namespace ck {

//
// Keys are remembered by their POSITION on the 4 x 14 key grid (not by the character they
// type), so a combo like fn + opt + k works no matter what shift or caps lock are doing.
// The default unlock combo is fn + ctrl. Everyone who reads this code knows that, so change it
// in Settings > Unlock keys (keys-only unlock refuses to turn on until you do).

void comboLoad();                 // call once in setup(); unlock falls back to fn + ctrl
bool comboHeldNow();              // are exactly the unlock keys held right now?
bool decoyComboHeldNow();         // are exactly the decoy keys held right now? (false if none set)
bool comboIsDefault();            // still fn + ctrl?
String comboDescribe();           // e.g. "fn + ctrl"

// Settings flows: hold the new combo, then repeat it to confirm. Return true if saved.
// dryRun: go through the motions but don't save (used inside the decoy vault).
bool comboSetupFlow(bool dryRun = false);
bool decoyComboSetupFlow(bool dryRun = false);  // also offers to remove it

}  // namespace ck
