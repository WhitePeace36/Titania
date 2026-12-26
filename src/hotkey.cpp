/*
 * comctl32: the hot key control (msctls_hotkey32).
 *
 *  - HKM_SETHOTKEY / HKM_GETHOTKEY: MAKEWORD(virtual key, HOTKEYF_* modifiers); HKM_SETRULES: the
 *    modifier combinations (HKCOMB_*) that are not allowed and the modifiers used instead.
 *  - Typing a key with Shift/Ctrl/Alt pressed sets the hot key (also through WM_SYSKEYDOWN, so Alt
 *    combinations work); Backspace, Delete and Space without modifiers clear it. Each change sends
 *    EN_CHANGE to the parent in a WM_COMMAND.
 *  - Shows "Ctrl + Shift + A" like an edit control (client edge, caret after the text).
 */
#include "ui.h"
#include "controls_ref.h"

using namespace tt_ui;

namespace {

enum { HOTKEYF_SHIFT = 1, HOTKEYF_CONTROL = 2, HOTKEYF_ALT = 4, HOTKEYF_EXT = 8 };
enum { HKCOMB_NONE = 1, HKCOMB_S = 2, HKCOMB_C = 4, HKCOMB_A = 8, HKCOMB_SC = 0x10, HKCOMB_SA = 0x20, HKCOMB_CA = 0x40, HKCOMB_SCA = 0x80 };

struct hotkey : tt::ctl_base {
    HWND hwnd = nullptr;
    WORD vk = 0, mods = 0;
    WORD invalid = 0, fallback = 0;
    HANDLE font = nullptr;
    bool focused = false;
};

bool combination_invalid(hotkey *k, WORD mods)
{
    static const WORD bit[8] = { HKCOMB_NONE, HKCOMB_S, HKCOMB_C, HKCOMB_SC, HKCOMB_A, HKCOMB_SA, HKCOMB_CA, HKCOMB_SCA };
    return k->invalid & bit[mods & 7];
}

std::u16string key_name(WORD vk, bool ext)
{
    UI("user32", MapVirtualKeyW, UINT (WINAPI *)(UINT, UINT));
    UI("user32", GetKeyNameTextW, int (WINAPI *)(LONG, WCHAR *, int));
    UINT sc = MapVirtualKeyW_(vk, 0 /* MAPVK_VK_TO_VSC */);
    struct KeyNameBuf { WCHAR buf[64]; };
    tt::GuestScratch<KeyNameBuf> scratch;
    if (scratch && GetKeyNameTextW_((LONG)((sc << 16) | (ext ? 1u << 24 : 0)), scratch->buf, 64) > 0) {
        scratch->buf[63] = 0;
        return std::u16string((const char16_t *)scratch->buf);
    }
    if ((vk >= '0' && vk <= '9') || (vk >= 'A' && vk <= 'Z')) return std::u16string(1, (char16_t)vk);
    return u"";
}

std::u16string text_of(hotkey *k)
{
    if (!k->vk && !k->mods) return u"None";
    std::u16string s;
    if (k->mods & HOTKEYF_CONTROL) s += u"Ctrl + ";
    if (k->mods & HOTKEYF_SHIFT) s += u"Shift + ";
    if (k->mods & HOTKEYF_ALT) s += u"Alt + ";
    if (k->vk) s += key_name(k->vk, k->mods & HOTKEYF_EXT);
    return s;
}

void paint(hotkey *k, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(k->hwnd, &c);
    bool en = enabled(k->hwnd);
    g.fill(c, sysbrush(en ? COLOR_WINDOW : COLOR_BTNFACE));
    HANDLE of = g.select(k->font ? k->font : default_font());
    g.mode(1);
    g.fg(syscolor(en ? COLOR_WINDOWTEXT : COLOR_GRAYTEXT));
    RECT r = c; r.left += 2;
    std::u16string t = text_of(k);
    g.text(t, r, 0x20 | 0x800 /* DT_SINGLELINE | DT_NOPREFIX */);
    g.select(of);
}

void place_caret(hotkey *k)
{
    if (!k->focused) return;
    UI("user32", SetCaretPos, BOOL (WINAPI *)(int, int));
    SetCaretPos_(2 + string_width(k->hwnd, k->font, text_of(k)), 1);
}

void changed(hotkey *k)
{
    invalidate(k->hwnd);
    place_caret(k);
    command(k->hwnd, 0x0300 /* EN_CHANGE */);
}

WORD current_mods()
{
    WORD m = 0;
    if (key_down(0x10)) m |= HOTKEYF_SHIFT;
    if (key_down(0x11)) m |= HOTKEYF_CONTROL;
    if (key_down(0x12)) m |= HOTKEYF_ALT;
    return m;
}

void key(hotkey *k, WPARAM vk, LPARAM lp)
{
    WORD mods = current_mods();
    if (vk == 0x10 || vk == 0x11 || vk == 0x12) {   /* a modifier alone shows the pending combination */
        k->vk = 0; k->mods = mods; changed(k);
        return;
    }
    if (!mods && (vk == 0x08 || vk == 0x2E || vk == 0x20 || vk == 0x09)) {   /* Backspace, Delete, Space clear; Tab moves on */
        if (vk == 0x09) return;
        k->vk = 0; k->mods = 0; changed(k);
        return;
    }
    if (combination_invalid(k, mods)) mods = k->fallback;
    if (lp & (1 << 24)) mods |= HOTKEYF_EXT;
    k->vk = (WORD)vk; k->mods = mods;
    changed(k);
}

LRESULT WINAPI hotkey_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<hotkey> ref = tt::ctl_pin<hotkey>(h);
    hotkey *k = ref.get();
    if (!k && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081:
        k = tt::ctl_attach<hotkey>(h);
        if (!k) return FALSE;
        ref = tt::ctl_pin<hotkey>(h);
        k->hwnd = h;
        set_long(h, -20, (LONG)(exstyle_of(h) | 0x200 /* WS_EX_CLIENTEDGE */));
        if (!ref.alive()) return FALSE;
        return defproc(h, m, wp, lp);
    case 0x0082: tt::ctl_detach<hotkey>(h); return defproc(h, m, wp, lp);
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(k, dc); }); return 0;
    case 0x0030: k->font = (HANDLE)wp; if (lp) invalidate(h); return 0;
    case 0x0031: return (LRESULT)k->font;
    case 0x0087: return 0x4 | 0x80;   /* DLGC_WANTALLKEYS | DLGC_WANTCHARS */
    case 0x0007: {
        UI("user32", CreateCaret, BOOL (WINAPI *)(HWND, HANDLE, int, int)); UI("user32", ShowCaret, BOOL (WINAPI *)(HWND));
        k->focused = true;
        CreateCaret_(h, nullptr, 1, font_height(h, k->font)); place_caret(k); ShowCaret_(h);
        return 0;
    }
    case 0x0008: { UI("user32", DestroyCaret, BOOL (WINAPI *)(void)); k->focused = false; DestroyCaret_(); return 0; }
    case 0x0201: set_focus(h); return 0;
    case 0x0100: case 0x0104: key(k, wp, lp); return 0;   /* WM_KEYDOWN, WM_SYSKEYDOWN */
    case 0x0101: case 0x0105:   /* key up: a lone modifier released leaves no half-made hot key */
        if (!k->vk && k->mods) { k->mods = current_mods(); if (!k->mods) changed(k); else invalidate(h); }
        return 0;
    case 0x0102: case 0x0106: return 0;   /* WM_CHAR, WM_SYSCHAR: no menu activation, no beep */
    case 0x0400 + 1: k->vk = (WORD)(wp & 0xFF); k->mods = (WORD)((wp >> 8) & 0xFF); invalidate(h); place_caret(k); return 0;   /* HKM_SETHOTKEY */
    case 0x0400 + 2: return (LRESULT)(WORD)(k->vk | (k->mods << 8));   /* HKM_GETHOTKEY */
    case 0x0400 + 3: k->invalid = (WORD)wp; k->fallback = (WORD)lp; return 0;   /* HKM_SETRULES */
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_hotkey_proc(void) { return (WNDPROC)hotkey_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_hotkey, (void *)hotkey_proc)
