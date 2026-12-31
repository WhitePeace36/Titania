/* keyboard layouts on the xkb keymap (kbdlayout.cpp), for user32 and the Wayland backend */
#pragma once
#include "titania.h"

struct xkb_keymap;
void   tt_kbd_set_keymap(struct xkb_keymap *km);       /* the compositor's keymap (Wayland thread) */
HANDLE tt_kbd_set_group(uint32_t group);               /* the compositor's active group: the new HKL, NULL if unchanged */
bool   tt_kbd_available(void);
bool   tt_kbd_scan(uint32_t evdev, uint8_t *scan, bool *ext);   /* the key's scan code (layout independent) */
uint8_t tt_kbd_numpad_nav(uint32_t evdev);             /* keypad key -> its virtual key without Num Lock (0: none) */
uint8_t tt_kbd_vk(HANDLE hkl, uint32_t evdev);         /* hkl NULL: the active layout */
int    tt_kbd_evdev(HANDLE hkl, UINT vk, bool ext);    /* the physical key of a virtual key, -1 if none */
bool   tt_kbd_altgr(HANDLE hkl);                       /* right Alt is AltGr (KLLF_ALTGR) */
/* characters of a key in a keyboard state (VK_SHIFT/VK_CONTROL/VK_MENU/VK_CAPITAL): count, *dead for
 * a dead key (out[0] its spacing character); tt_kbd_key_chars returns -1 when there is no layout */
int    tt_kbd_key_chars(HANDLE hkl, uint32_t evdev, UINT vk, const BYTE *state, WCHAR out[2], bool *dead);
int    tt_kbd_vk_chars(HANDLE hkl, UINT vk, const BYTE *state, WCHAR out[2], bool *dead);
WCHAR  tt_kbd_compose(WCHAR dead_spacing, WCHAR base); /* the composed character, 0 if none */
WINAPI SHORT  tt_kbd_vk_scan(HANDLE hkl, WCHAR ch);
UINT   tt_kbd_map_vk(HANDLE hkl, UINT code, UINT type);
WINAPI HANDLE tt_kbd_active(void);
int    tt_kbd_list(int n, HANDLE *out);
bool   tt_kbd_name(HANDLE hkl, WCHAR out[9]);
HANDLE tt_kbd_load(const WCHAR *klid, UINT flags);
HANDLE tt_kbd_activate(HANDLE hkl);
WINAPI HANDLE tt_kbd_resolve(HANDLE hkl, HANDLE cur, bool set_active);
bool   tt_kbd_unload(HANDLE hkl);
