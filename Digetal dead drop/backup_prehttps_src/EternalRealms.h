#pragma once
#include <M5Cardputer.h>

// Eternal Realms module entry points used by main.cpp's device UI.
// The module owns its screens/state while the game screen is active.
void realmsEnter();          // switch to the game (title screen)
bool realmsExited();         // true once the player asked to leave (Esc at root)
void realmsResetExited();
void realmsDraw();
void realmsProcessKeys(const Keyboard_Class::KeysState& status);
