/* Keyboard layouts on the xkb keymap (src/kbdlayout.cpp), run with a German keymap: from
 * XKB_DEFAULT_LAYOUT=de without a compositor, or from the compositor (KWin started with a German
 * keymap). From 4Classic's chat, where "@" (AltGr+Q) could not be typed:
 *  - GetKeyboardLayout/GetKeyboardLayoutName(A/W)/GetKeyboardLayoutList report the real layout
 *    (04070407 / "00000407"), LoadKeyboardLayout(A/W), ActivateKeyboardLayout (WM_INPUTLANGCHANGE),
 *    UnloadKeyboardLayout.
 *  - MapVirtualKey(Ex)(A/W): the German virtual keys (Z/Y, OEM keys), scan codes, characters, dead keys.
 *  - VkKeyScan(Ex)(A/W): AltGr characters as Ctrl+Alt (0x06xx).
 *  - ToUnicode(Ex), ToAscii(Ex): AltGr, Caps Lock, Ctrl characters, dead keys (^ ´ `) and their state.
 *  - GetKeyboardState/SetKeyboardState.
 *  - keys as the compositor delivers them (TitaniaInjectKey, TITANIA_TEST_HOOKS=1): AltGr arrives as
 *    Windows sends it (a left Ctrl, then the right Alt; WM_KEYDOWN, not WM_SYSKEYDOWN), "@" as WM_CHAR
 *    into an EDIT control, dead keys as WM_DEADCHAR + the composed WM_CHAR, Caps/Num Lock.
 *    AltGr's left Ctrl also reaches raw input (WM_INPUT) and DirectInput (DIK_LCONTROL). */
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <dinput.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define DE ((HKL)(ULONG_PTR)0x04070407)
#define US ((HKL)(ULONG_PTR)0x04090409)

static void test_layout_name(void)
{
    WCHAR w[KL_NAMELENGTH]; char a[KL_NAMELENGTH];
    CHECK(GetKeyboardLayout(0) == DE);
    CHECK(GetKeyboardLayoutNameW(w) && !wcscmp(w, L"00000407"));   /* bug: always "00000409" */
    CHECK(GetKeyboardLayoutNameA(a) && !strcmp(a, "00000407"));
    SetLastError(0xdeadbeef);
    CHECK(!GetKeyboardLayoutNameW(NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!GetKeyboardLayoutNameA(NULL) && GetLastError() == ERROR_NOACCESS);
    HKL list[8] = { 0 };
    int n = GetKeyboardLayoutList(0, NULL);
    CHECK(n >= 1);
    CHECK(GetKeyboardLayoutList(8, list) == n && list[0] == DE);
}

static void test_map_virtual_key(void)
{
    HKL de = GetKeyboardLayout(0);
    /* MAPVK_VK_TO_VSC: Y and Z swap places on QWERTZ */
    CHECK(MapVirtualKeyExW('Z', MAPVK_VK_TO_VSC, de) == 0x15);
    CHECK(MapVirtualKeyExW('Y', MAPVK_VK_TO_VSC, de) == 0x2C);
    CHECK(MapVirtualKeyW(VK_SHIFT, MAPVK_VK_TO_VSC) == 0x2A && MapVirtualKeyW(VK_RSHIFT, MAPVK_VK_TO_VSC) == 0x36);
    CHECK(MapVirtualKeyW(VK_RCONTROL, MAPVK_VK_TO_VSC) == 0x1D);       /* no prefix without _EX */
    /* MAPVK_VSC_TO_VK: the German OEM keys (KBDGR) */
    CHECK(MapVirtualKeyExW(0x15, MAPVK_VSC_TO_VK, de) == 'Z');
    CHECK(MapVirtualKeyExW(0x27, MAPVK_VSC_TO_VK, de) == VK_OEM_3);    /* ö */
    CHECK(MapVirtualKeyExW(0x28, MAPVK_VSC_TO_VK, de) == VK_OEM_7);    /* ä */
    CHECK(MapVirtualKeyExW(0x1A, MAPVK_VSC_TO_VK, de) == VK_OEM_1);    /* ü */
    CHECK(MapVirtualKeyExW(0x0C, MAPVK_VSC_TO_VK, de) == VK_OEM_4);    /* ß */
    CHECK(MapVirtualKeyExW(0x0D, MAPVK_VSC_TO_VK, de) == VK_OEM_6);    /* ´ */
    CHECK(MapVirtualKeyExW(0x29, MAPVK_VSC_TO_VK, de) == VK_OEM_5);    /* ^ */
    CHECK(MapVirtualKeyExW(0x1B, MAPVK_VSC_TO_VK, de) == VK_OEM_PLUS);
    CHECK(MapVirtualKeyExW(0x2B, MAPVK_VSC_TO_VK, de) == VK_OEM_2);    /* # */
    CHECK(MapVirtualKeyExW(0x35, MAPVK_VSC_TO_VK, de) == VK_OEM_MINUS);
    CHECK(MapVirtualKeyExW(0x56, MAPVK_VSC_TO_VK, de) == VK_OEM_102);  /* < */
    CHECK(MapVirtualKeyW(0x2A, MAPVK_VSC_TO_VK) == VK_SHIFT && MapVirtualKeyW(0x36, MAPVK_VSC_TO_VK) == VK_SHIFT);
    CHECK(MapVirtualKeyW(0x47, MAPVK_VSC_TO_VK) == VK_HOME);           /* the non-numpad key, as Windows */
    /* MAPVK_VSC_TO_VK_EX: left and right, 0xE0 prefixes */
    CHECK(MapVirtualKeyW(0x2A, MAPVK_VSC_TO_VK_EX) == VK_LSHIFT && MapVirtualKeyW(0x36, MAPVK_VSC_TO_VK_EX) == VK_RSHIFT);
    CHECK(MapVirtualKeyW(0x1D, MAPVK_VSC_TO_VK_EX) == VK_LCONTROL && MapVirtualKeyW(0xE01D, MAPVK_VSC_TO_VK_EX) == VK_RCONTROL);
    CHECK(MapVirtualKeyW(0x38, MAPVK_VSC_TO_VK_EX) == VK_LMENU && MapVirtualKeyW(0xE038, MAPVK_VSC_TO_VK_EX) == VK_RMENU);
    CHECK(MapVirtualKeyW(0x45, MAPVK_VSC_TO_VK_EX) == VK_NUMLOCK && MapVirtualKeyW(0x37, MAPVK_VSC_TO_VK_EX) == VK_MULTIPLY);
    CHECK(MapVirtualKeyW(0xE037, MAPVK_VSC_TO_VK_EX) == VK_SNAPSHOT);
    /* MAPVK_VK_TO_VSC_EX */
    CHECK(MapVirtualKeyW(VK_RCONTROL, MAPVK_VK_TO_VSC_EX) == 0xE01D && MapVirtualKeyW(VK_RMENU, MAPVK_VK_TO_VSC_EX) == 0xE038);
    CHECK(MapVirtualKeyW(VK_RSHIFT, MAPVK_VK_TO_VSC_EX) == 0x36 && MapVirtualKeyW(VK_LCONTROL, MAPVK_VK_TO_VSC_EX) == 0x1D);
    CHECK(MapVirtualKeyW(VK_UP, MAPVK_VK_TO_VSC_EX) == 0x48 && MapVirtualKeyW(VK_SNAPSHOT, MAPVK_VK_TO_VSC_EX) == 0x54);
    CHECK(MapVirtualKeyW(VK_NUMLOCK, MAPVK_VK_TO_VSC_EX) == 0x45 && MapVirtualKeyW(VK_SCROLL, MAPVK_VK_TO_VSC_EX) == 0x46);
    /* MAPVK_VK_TO_CHAR: unshifted, letters upper case, dead keys with bit 31 */
    CHECK(MapVirtualKeyExW('A', MAPVK_VK_TO_CHAR, de) == 'A');
    CHECK(MapVirtualKeyExW('1', MAPVK_VK_TO_CHAR, de) == '1');
    CHECK(MapVirtualKeyExW(VK_OEM_3, MAPVK_VK_TO_CHAR, de) == 0xF6);              /* ö */
    CHECK(MapVirtualKeyExW(VK_OEM_PLUS, MAPVK_VK_TO_CHAR, de) == '+');
    CHECK(MapVirtualKeyExW(VK_OEM_5, MAPVK_VK_TO_CHAR, de) == 0x8000005E);       /* dead ^ */
    CHECK(MapVirtualKeyExW(VK_OEM_6, MAPVK_VK_TO_CHAR, de) == 0x800000B4);       /* dead ´ */
    CHECK(MapVirtualKeyExA(VK_OEM_3, MAPVK_VK_TO_CHAR, de) == (GetACP() == 1252 ? 0xF6 : 0));   /* in the ANSI code page (Titania's is UTF-8) */
    CHECK(MapVirtualKeyA('Q', MAPVK_VK_TO_VSC) == 0x10);
    /* failures: no such key, no such type, a bad prefix */
    CHECK(MapVirtualKeyW(0, MAPVK_VSC_TO_VK) == 0);
    CHECK(MapVirtualKeyW('A', 9) == 0);
    CHECK(MapVirtualKeyW(0x1D23, MAPVK_VSC_TO_VK_EX) == 0);
    CHECK(MapVirtualKeyW(VK_F1, MAPVK_VK_TO_CHAR) == 0);
}

static void test_vk_key_scan(void)
{
    HKL de = GetKeyboardLayout(0);
    CHECK(VkKeyScanExW('@', de) == 0x0651);        /* AltGr+Q = Ctrl+Alt+Q (bug: -1) */
    CHECK(VkKeyScanW(0x20AC) == 0x0645);           /* € AltGr+E */
    CHECK(VkKeyScanW('{') == 0x0637);              /* AltGr+7 */
    CHECK(VkKeyScanW('|') == 0x06E2);              /* AltGr+< (VK_OEM_102) */
    CHECK(VkKeyScanW('z') == 'Z' && VkKeyScanW('Y') == 0x0159);
    CHECK(VkKeyScanW(0xDF) == VK_OEM_4);           /* ß */
    CHECK(VkKeyScanW('"') == 0x0132);              /* Shift+2 */
    CHECK(VkKeyScanW('1') == '1' && VkKeyScanW(' ') == VK_SPACE && VkKeyScanW('\r') == VK_RETURN);
    CHECK(VkKeyScanW(1) == 0x0241);                /* Ctrl+A */
    CHECK(VkKeyScanW('\n') == 0x020D);             /* Ctrl+Enter */
    CHECK(VkKeyScanA('@') == 0x0651 && VkKeyScanExA('#', de) == VK_OEM_2);
    SHORT r = VkKeyScanExA((char)0xF6, de);        /* ö in cp1252; a lead byte alone in UTF-8 */
    CHECK(r == (GetACP() == 1252 ? VK_OEM_3 : -1));
    /* failures: characters the layout cannot type */
    CHECK(VkKeyScanW(0x4E00) == -1);
    CHECK(VkKeyScanExW(0x4E00, de) == -1);
}

static void set_mods(BYTE *st, int shift, int ctrl, int alt)
{
    st[VK_SHIFT] = st[VK_LSHIFT] = shift ? 0x80 : 0;
    st[VK_CONTROL] = st[VK_LCONTROL] = ctrl ? 0x80 : 0;
    st[VK_MENU] = st[VK_RMENU] = alt ? 0x80 : 0;
}
static void test_to_unicode(void)
{
    HKL de = GetKeyboardLayout(0);
    BYTE st[256] = { 0 }; WCHAR b[8];
    memset(b, 0xcc, sizeof b);
    CHECK(ToUnicodeEx('Q', 0x10, st, b, 8, 0, de) == 1 && b[0] == 'q' && b[1] == 0);
    set_mods(st, 0, 1, 1);
    CHECK(ToUnicodeEx('Q', 0x10, st, b, 8, 0, de) == 1 && b[0] == '@');            /* AltGr = Ctrl+Alt (bug: 0) */
    CHECK(ToUnicodeEx('E', 0x12, st, b, 8, 0, de) == 1 && b[0] == 0x20AC);
    CHECK(ToUnicodeEx(VK_TAB, 0x0F, st, b, 8, 0, de) == 0);                         /* no AltGr level */
    set_mods(st, 0, 0, 1);
    CHECK(ToUnicodeEx('Q', 0x10, st, b, 8, 0, de) == 1 && b[0] == 'q');             /* Alt alone: ignored */
    set_mods(st, 1, 0, 0);
    CHECK(ToUnicode('2', 0x03, st, b, 8, 0) == 1 && b[0] == '"');
    CHECK(ToUnicode('Z', 0x15, st, b, 8, 0) == 1 && b[0] == 'Z');
    set_mods(st, 0, 0, 0);
    CHECK(ToUnicode('Z', 0x15, st, b, 8, 0) == 1 && b[0] == 'z');
    CHECK(ToUnicode(VK_OEM_3, 0x27, st, b, 8, 0) == 1 && b[0] == 0xF6);
    st[VK_CAPITAL] = 1;
    CHECK(ToUnicode(VK_OEM_3, 0x27, st, b, 8, 0) == 1 && b[0] == 0xD6);             /* Caps Lock: Ö */
    set_mods(st, 1, 0, 0);
    CHECK(ToUnicode('A', 0x1E, st, b, 8, 0) == 1 && b[0] == 'a');                   /* Caps + Shift */
    st[VK_CAPITAL] = 0;
    /* Ctrl alone: control characters */
    set_mods(st, 0, 1, 0);
    CHECK(ToUnicode('A', 0x1E, st, b, 8, 0) == 1 && b[0] == 1);
    CHECK(ToUnicode(VK_RETURN, 0x1C, st, b, 8, 0) == 1 && b[0] == '\n');
    CHECK(ToUnicode('4', 0x05, st, b, 8, 0) == 0);
    set_mods(st, 1, 1, 0);
    CHECK(ToUnicode(VK_RETURN, 0x1C, st, b, 8, 0) == 0);
    set_mods(st, 0, 0, 0);
    CHECK(ToUnicode(VK_RETURN, 0x1C, st, b, 8, 0) == 1 && b[0] == '\r');
    CHECK(ToUnicode(VK_DELETE, 0x53, st, b, 8, 0) == 0);
    CHECK(ToUnicode(VK_NUMPAD7, 0x47, st, b, 8, 0) == 1 && b[0] == '7');
    CHECK(ToUnicode(VK_DECIMAL, 0x53, st, b, 8, 0) == 1 && b[0] == ',');           /* German keypad separator */
    /* dead keys: -1 with the spacing character, then the composed character */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == -1 && b[0] == '^');
    CHECK(ToUnicode('A', 0x1E, st, b, 8, 0) == 1 && b[0] == 0xE2 && b[1] == 0);    /* â */
    CHECK(ToUnicode(VK_OEM_6, 0x0D, st, b, 8, 0) == -1 && b[0] == 0xB4);
    CHECK(ToUnicode('E', 0x12, st, b, 8, 0) == 1 && b[0] == 0xE9);                 /* é */
    set_mods(st, 1, 0, 0);
    CHECK(ToUnicode(VK_OEM_6, 0x0D, st, b, 8, 0) == -1 && b[0] == '`');
    set_mods(st, 0, 0, 0);
    CHECK(ToUnicode('A', 0x1E, st, b, 8, 0) == 1 && b[0] == 0xE0);                 /* à */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == -1);
    CHECK(ToUnicode('Q', 0x10, st, b, 8, 0) == 2 && b[0] == '^' && b[1] == 'q');   /* nothing to compose: both */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == -1);
    CHECK(ToUnicode(VK_SPACE, 0x39, st, b, 8, 0) == 1 && b[0] == '^');             /* dead key + space */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == -1);
    CHECK(ToUnicode(VK_SHIFT, 0x2A, st, b, 8, 0) == 0);                            /* a modifier keeps the dead key */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == 2 && b[0] == '^' && b[1] == '^');
    /* flags bit 2: the dead key state is not changed */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 4) == -1 && b[0] == '^');
    CHECK(ToUnicode('A', 0x1E, st, b, 8, 0) == 1 && b[0] == 'a');
    /* a buffer of one: the first character */
    CHECK(ToUnicode(VK_OEM_5, 0x29, st, b, 8, 0) == -1);
    CHECK(ToUnicode('Q', 0x10, st, b, 1, 0) == 1 && b[0] == '^');
    /* failures: no state, no buffer, a key release, no character */
    CHECK(ToUnicode('A', 0x1E, NULL, b, 8, 0) == 0);
    CHECK(ToUnicodeEx('A', 0x1E, NULL, b, 8, 0, de) == 0);
    SetLastError(0xdeadbeef);
    CHECK(ToUnicode('A', 0x1E, st, b, 0, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetKeyState(256) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetAsyncKeyState(-1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ToUnicode('A', 0x1E | 0x8000, st, b, 8, 0) == 0);
    CHECK(ToUnicode(VK_F5, 0x3F, st, b, 8, 0) == 0);

    /* ToAscii(Ex): the same in the ANSI code page */
    WORD ch = 0;
    BOOL ansi = GetACP() == 1252;   /* Titania's ANSI code page is UTF-8: no single byte for ö */
    CHECK(ansi ? ToAscii(VK_OEM_3, 0x27, st, &ch, 0) == 1 && ch == 0xF6 : ToAscii(VK_OEM_3, 0x27, st, &ch, 0) == 0);
    set_mods(st, 0, 1, 1);
    CHECK(ToAsciiEx('Q', 0x10, st, &ch, 0, de) == 1 && ch == '@');
    set_mods(st, 0, 0, 0);
    CHECK(ToAscii(VK_OEM_5, 0x29, st, &ch, 0) == -1 && ch == '^');
    CHECK(ansi ? ToAscii('E', 0x12, st, &ch, 0) == 1 && ch == 0xEA : ToAscii('E', 0x12, st, &ch, 0) == 0);   /* ê */
    CHECK(ToAscii('A', 0x1E, NULL, &ch, 0) == 0);
}

static void test_keyboard_state(void)
{
    BYTE s[256], t[256];
    CHECK(GetKeyboardState(s));
    memcpy(t, s, sizeof t);
    t['K'] = 0x80; t[VK_CAPITAL] = 1;
    CHECK(SetKeyboardState(t));
    CHECK(GetKeyState('K') < 0 && (GetKeyState(VK_CAPITAL) & 1));
    CHECK(SetKeyboardState(s));
    CHECK(GetKeyState('K') >= 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetKeyboardState(NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!SetKeyboardState(NULL) && GetLastError() == ERROR_NOACCESS);
}

/* the messages a window gets */
static struct { UINT msg; WPARAM wp; LPARAM lp; } log_[64];
static int nlog;
static HKL lang_change;
static RAWKEYBOARD raw_[16];
static int nraw;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_INPUT: {
        RAWINPUT ri; UINT sz = sizeof ri;
        if (!nraw) {   /* GetRawInputData's sizes and errors, for this architecture (bug: 64-bit sizes on 32-bit) */
            UINT need = 0, small = 4; RAWINPUTHEADER hd;
            CHECK(GetRawInputData((HRAWINPUT)l, RID_INPUT, NULL, &need, sizeof(RAWINPUTHEADER)) == 0 && need == sizeof(RAWINPUTHEADER) + sizeof(RAWKEYBOARD));
            CHECK(GetRawInputData((HRAWINPUT)l, RID_HEADER, NULL, &need, sizeof(RAWINPUTHEADER)) == 0 && need == sizeof(RAWINPUTHEADER));
            CHECK(GetRawInputData((HRAWINPUT)l, RID_HEADER, &hd, &need, sizeof(RAWINPUTHEADER)) == sizeof hd && hd.dwType == RIM_TYPEKEYBOARD);
            SetLastError(0xdeadbeef);
            CHECK(GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &small, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            SetLastError(0xdeadbeef);
            CHECK(GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER) + 1) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(GetRawInputData((HRAWINPUT)(ULONG_PTR)0x1234, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE);
            sz = sizeof ri;
        }
        if (GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 && ri.header.dwType == RIM_TYPEKEYBOARD && nraw < 16)
            raw_[nraw++] = ri.data.keyboard;
        break;
    }
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP:
    case WM_CHAR: case WM_SYSCHAR: case WM_DEADCHAR: case WM_SYSDEADCHAR: case WM_SYSCOMMAND:
        if (nlog < 64) { log_[nlog].msg = m; log_[nlog].wp = w; log_[nlog].lp = l; nlog++; }
        if (m == WM_SYSCHAR || m == WM_SYSKEYUP) return 0;   /* no menu loop in the test */
        break;
    case WM_INPUTLANGCHANGE: lang_change = (HKL)l; break;
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; for (int k = 0; k < 3; k++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(5); } }
static BOOL (WINAPI *inject)(UINT evdev, BOOL down, UINT utf32);
static void key(UINT evdev, BOOL down) { inject(evdev, down, 0); }
static void tap(UINT evdev) { key(evdev, TRUE); key(evdev, FALSE); }
static int has(UINT msg, WPARAM wp) { for (int i = 0; i < nlog; i++) if (log_[i].msg == msg && log_[i].wp == wp) return 1; return 0; }
static int is(int i, UINT msg, WPARAM wp) { return i < nlog && log_[i].msg == msg && log_[i].wp == wp; }

enum { K_Q = 16, K_E = 18, K_Z = 21, K_A = 30, K_F = 33, K_OE = 39, K_CIRC = 41, K_ACUTE = 13, K_LSHIFT = 42, K_CAPS = 58,
       K_SPACE = 57, K_NUMLOCK = 69, K_KP7 = 71, K_LALT = 56, K_RALT = 100 };

static void test_messages(void)
{
    inject = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
    if (!inject || !inject(0, FALSE, 0)) { printf("keyboard: no key hook (TITANIA_TEST_HOOKS=1)\n"); fails++; return; }
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"KbdTest";
    RegisterClassW(&wc);
    HWND top = CreateWindowExW(0, L"KbdTest", L"keys", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    SetForegroundWindow(top); SetFocus(top);
    pump();

    /* AltGr+Q: a left Ctrl, then the right Alt (WM_KEYDOWN: Ctrl is down), Q and "@" as WM_CHAR.
     * Bug: WM_SYSKEYDOWN + WM_SYSCHAR '@', which DefWindowProc turned into SC_KEYMENU (no text). */
    nlog = 0;
    key(K_RALT, TRUE);
    pump();
    CHECK(GetKeyState(VK_LCONTROL) < 0 && GetKeyState(VK_CONTROL) < 0 && GetKeyState(VK_RMENU) < 0 && GetKeyState(VK_MENU) < 0);
    CHECK(GetAsyncKeyState(VK_LCONTROL) < 0 && GetAsyncKeyState(VK_RMENU) < 0 && GetAsyncKeyState(VK_RCONTROL) >= 0 && GetAsyncKeyState(VK_LMENU) >= 0);
    key(K_Q, TRUE); key(K_Q, FALSE); key(K_RALT, FALSE);
    pump();
    CHECK(nlog == 7);
    if (nlog != 7) for (int i = 0; i < nlog; i++) printf("  %04x %04x %08lx\n", log_[i].msg, (unsigned)log_[i].wp, (unsigned long)log_[i].lp);
    /* the flags as in Wine's Windows-verified rmenu_altgr test (user32/tests/input.c) */
    CHECK(is(0, WM_KEYDOWN, VK_CONTROL) && ((log_[0].lp >> 16) & 0xFFFF) == 0x1D);   /* scan 0x1D, not extended, Alt still up */
    /* bug: no KF_ALTDOWN on the right Alt's WM_KEYDOWN (it was set only on SYS messages) */
    CHECK(is(1, WM_KEYDOWN, VK_MENU) && ((log_[1].lp >> 16) & 0xFFFF) == (KF_ALTDOWN | KF_EXTENDED | 0x38));
    CHECK(is(2, WM_KEYDOWN, 'Q') && (HIWORD(log_[2].lp) & KF_ALTDOWN));
    CHECK(is(3, WM_CHAR, '@'));
    CHECK(is(4, WM_KEYUP, 'Q'));
    /* released first: Alt is still down, Ctrl no longer */
    CHECK(is(5, WM_SYSKEYUP, VK_CONTROL) && ((log_[5].lp >> 16) & 0xFFFF) == (KF_UP | KF_REPEAT | KF_ALTDOWN | 0x1D));
    /* bug: WM_SYSKEYUP; Windows sends WM_KEYUP for an Alt that did not go down as WM_SYSKEYDOWN */
    CHECK(is(6, WM_KEYUP, VK_MENU) && ((log_[6].lp >> 16) & 0xFFFF) == (KF_UP | KF_REPEAT | KF_EXTENDED | 0x38));
    CHECK(!has(WM_SYSCHAR, '@') && !has(WM_SYSKEYDOWN, 'Q') && !has(WM_SYSCOMMAND, SC_KEYMENU));
    CHECK(GetKeyState(VK_LCONTROL) >= 0 && GetKeyState(VK_CONTROL) >= 0 && GetKeyState(VK_MENU) >= 0);

    /* "@" reaches an EDIT control (the chat box) */
    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 10, 10, 150, 20, top, NULL, NULL, NULL);
    SetFocus(edit);
    pump();
    tap(K_A); key(K_RALT, TRUE); tap(K_Q); key(K_RALT, FALSE); tap(K_Z);
    pump();
    WCHAR text[16] = { 0 };
    GetWindowTextW(edit, text, 16);
    CHECK(!wcscmp(text, L"a@z"));
    DestroyWindow(edit);
    SetFocus(top);
    pump();

    /* Alt+F stays a menu key */
    nlog = 0;
    key(K_LALT, TRUE); tap(K_F); key(K_LALT, FALSE);
    pump();
    CHECK(is(0, WM_SYSKEYDOWN, VK_MENU) && is(1, WM_SYSKEYDOWN, 'F') && is(2, WM_SYSCHAR, 'f'));
    /* bug: the Alt after Alt+F came up as WM_SYSKEYUP, which DefWindowProc turns into SC_KEYMENU */
    CHECK(nlog >= 5 && is(nlog - 1, WM_KEYUP, VK_MENU) && !has(WM_SYSCOMMAND, SC_KEYMENU));
    /* Alt alone: WM_SYSKEYDOWN, WM_SYSKEYUP (menu mode) */
    nlog = 0;
    tap(K_LALT);
    pump();
    CHECK(is(0, WM_SYSKEYDOWN, VK_MENU) && (HIWORD(log_[0].lp) & KF_ALTDOWN) && is(1, WM_SYSKEYUP, VK_MENU) && !(HIWORD(log_[1].lp) & KF_ALTDOWN));

    /* AltGr in raw input and DirectInput: the left Ctrl the layout injects is a key of its own.
     * Bug: WM_INPUT and DirectInput only had the right Alt. */
    RAWINPUTDEVICE rid = { 1, 6, 0, top };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    IDirectInput8W *di = NULL;
    IDirectInputDevice8W *kb = NULL;
    CHECK(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL) == DI_OK);
    if (di) CHECK(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL) == DI_OK);
    if (kb) {
        DIPROPDWORD pd = { { sizeof pd, sizeof pd.diph, 0, DIPH_DEVICE }, 16 };
        CHECK(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard) == DI_OK);
        CHECK(IDirectInputDevice8_SetCooperativeLevel(kb, top, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
        CHECK(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph) == DI_OK);
        CHECK(IDirectInputDevice8_Acquire(kb) == DI_OK);
    }
    nraw = 0;
    key(K_RALT, TRUE);
    pump();
    if (kb) {
        BYTE st[256];
        CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK);
        CHECK(st[DIK_LCONTROL] == 0x80 && st[DIK_RMENU] == 0x80 && st[DIK_RCONTROL] == 0 && st[DIK_LMENU] == 0);
    }
    key(K_RALT, FALSE);
    pump();
    CHECK(nraw == 4);
    if (nraw != 4) for (int i = 0; i < nraw; i++) printf("  raw %02x %x vk %02x msg %04x\n", raw_[i].MakeCode, raw_[i].Flags, raw_[i].VKey, (unsigned)raw_[i].Message);
    CHECK(nraw > 0 && raw_[0].VKey == VK_CONTROL && raw_[0].MakeCode == 0x1D && raw_[0].Flags == RI_KEY_MAKE && raw_[0].Message == WM_KEYDOWN);
    CHECK(nraw > 1 && raw_[1].VKey == VK_MENU && raw_[1].MakeCode == 0x38 && raw_[1].Flags == (RI_KEY_MAKE | RI_KEY_E0) && raw_[1].Message == WM_KEYDOWN);
    CHECK(nraw > 2 && raw_[2].VKey == VK_CONTROL && raw_[2].Flags == RI_KEY_BREAK && raw_[2].Message == WM_KEYUP);
    CHECK(nraw > 3 && raw_[3].VKey == VK_MENU && raw_[3].Flags == (RI_KEY_BREAK | RI_KEY_E0) && raw_[3].Message == WM_KEYUP);
    if (kb) {
        DIDEVICEOBJECTDATA od[8]; DWORD n = 8;
        CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DI_OK);
        CHECK(n == 4 && od[0].dwOfs == DIK_LCONTROL && od[0].dwData == 0x80 && od[1].dwOfs == DIK_RMENU && od[1].dwData == 0x80 &&
              od[2].dwOfs == DIK_LCONTROL && od[2].dwData == 0 && od[3].dwOfs == DIK_RMENU && od[3].dwData == 0);
        IDirectInputDevice8_Unacquire(kb);
        IDirectInputDevice8_Release(kb);
    }
    if (di) IDirectInput8_Release(di);
    /* on a compositor, raw input follows its keyboard focus, not the program's active window: after
     * SetForegroundWindow(desktop) the focused process still gets WM_INPUT (bug: active_hwnd decided, so all
     * raw input without RIDEV_INPUTSINK stopped until the next focus change) */
    char wd[64] = "";   /* (tests/run_tests.sh runs headless with WAYLAND_DISPLAY=titania-none-<pid>) */
    if (GetEnvironmentVariableA("WAYLAND_DISPLAY", wd, sizeof wd) && strncmp(wd, "titania-none-", 13)) {
        pump();
        SetForegroundWindow(GetDesktopWindow());   /* (SetActiveWindow(NULL) changes nothing) */
        CHECK(GetActiveWindow() == NULL);
        nraw = 0;
        tap(K_A);
        pump();
        CHECK(nraw == 2 && raw_[0].Flags == RI_KEY_MAKE && raw_[1].Flags == RI_KEY_BREAK);
        SetForegroundWindow(top);
        pump();
    }
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));

    /* dead keys: WM_DEADCHAR, then the composed character */
    nlog = 0;
    tap(K_CIRC); tap(K_A);
    tap(K_ACUTE); tap(K_E);
    key(K_LSHIFT, TRUE); tap(K_ACUTE); key(K_LSHIFT, FALSE); tap(K_A);
    tap(K_CIRC); tap(K_SPACE);
    tap(K_CIRC); tap(K_Q);
    pump();
    CHECK(has(WM_DEADCHAR, '^') && has(WM_DEADCHAR, 0xB4) && has(WM_DEADCHAR, '`'));
    CHECK(has(WM_CHAR, 0xE2) && has(WM_CHAR, 0xE9) && has(WM_CHAR, 0xE0));   /* â é à */
    CHECK(has(WM_CHAR, '^') && has(WM_CHAR, 'q'));
    CHECK(!has(WM_CHAR, 'a') && !has(WM_CHAR, 'e'));

    /* QWERTZ: the key right of T is Z */
    nlog = 0;
    tap(K_Z);
    pump();
    CHECK(is(0, WM_KEYDOWN, 'Z') && is(1, WM_CHAR, 'z'));

    /* Caps Lock toggles and applies to ö */
    BOOL caps = GetKeyState(VK_CAPITAL) & 1;
    tap(K_CAPS);
    pump();
    CHECK((GetKeyState(VK_CAPITAL) & 1) == !caps);
    nlog = 0;
    tap(K_OE);
    pump();
    CHECK(is(0, WM_KEYDOWN, VK_OEM_3) && is(1, WM_CHAR, caps ? 0xF6 : 0xD6));
    tap(K_CAPS);
    pump();

    /* Num Lock decides between VK_HOME and VK_NUMPAD7 */
    if (GetKeyState(VK_NUMLOCK) & 1) { tap(K_NUMLOCK); pump(); }
    nlog = 0;
    tap(K_KP7);
    pump();
    CHECK(is(0, WM_KEYDOWN, VK_HOME) && !has(WM_CHAR, '7'));
    tap(K_NUMLOCK);
    pump();
    CHECK(GetKeyState(VK_NUMLOCK) & 1);
    nlog = 0;
    tap(K_KP7);
    pump();
    CHECK(is(0, WM_KEYDOWN, VK_NUMPAD7) && is(1, WM_CHAR, '7'));

    /* SendInput VK_RMENU on an AltGr layout is AltGr too */
    nlog = 0;
    INPUT in[4] = { 0 };
    for (int i = 0; i < 4; i++) in[i].type = INPUT_KEYBOARD;
    in[0].ki.wVk = VK_RMENU; in[0].ki.dwFlags = KEYEVENTF_EXTENDEDKEY;
    in[1].ki.wVk = 'Q';
    in[2].ki.wVk = 'Q'; in[2].ki.dwFlags = KEYEVENTF_KEYUP;
    in[3].ki.wVk = VK_RMENU; in[3].ki.dwFlags = KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP;
    CHECK(SendInput(4, in, sizeof *in) == 4);
    pump();
    CHECK(is(0, WM_KEYDOWN, VK_CONTROL) && is(1, WM_KEYDOWN, VK_MENU) && has(WM_CHAR, '@'));

    /* another layout: LoadKeyboardLayout, ActivateKeyboardLayout (WM_INPUTLANGCHANGE) */
    HKL us = LoadKeyboardLayoutW(L"00000409", 0);
    CHECK(us == US);
    CHECK(GetKeyboardLayout(0) == DE);                                    /* not activated */
    CHECK(GetKeyboardLayoutList(0, NULL) >= 2);
    BYTE st[256] = { 0 }; WCHAR b[4];
    CHECK(ToUnicodeEx('Z', 0x2C, st, b, 4, 0, us) == 1 && b[0] == 'z');
    CHECK(MapVirtualKeyExW('Z', MAPVK_VK_TO_VSC, us) == 0x2C);
    CHECK(MapVirtualKeyExW(0x27, MAPVK_VSC_TO_VK, us) == VK_OEM_1);
    CHECK(VkKeyScanExW('@', us) == 0x0132);                              /* Shift+2 */
    set_mods(st, 0, 1, 1);
    CHECK(ToUnicodeEx('Q', 0x10, st, b, 4, 0, us) == 0);                 /* no AltGr on US */
    lang_change = NULL;
    CHECK(ActivateKeyboardLayout(us, 0) == DE);
    CHECK(GetKeyboardLayout(0) == US && lang_change == US);
    WCHAR name[KL_NAMELENGTH];
    CHECK(GetKeyboardLayoutNameW(name) && !wcscmp(name, L"00000409"));
    /* right Alt on US is just Alt: no left Ctrl, Alt+Q is a menu key */
    nlog = 0;
    key(K_RALT, TRUE); tap(K_Q); key(K_RALT, FALSE);
    pump();
    CHECK(is(0, WM_SYSKEYDOWN, VK_MENU) && is(1, WM_SYSKEYDOWN, 'Q') && is(2, WM_SYSCHAR, 'q') && !has(WM_KEYDOWN, VK_CONTROL));
    CHECK(ActivateKeyboardLayout((HKL)HKL_NEXT, 0) == US && GetKeyboardLayout(0) != US);
    CHECK(ActivateKeyboardLayout(DE, 0) != NULL && GetKeyboardLayout(0) == DE);
    CHECK(LoadKeyboardLayoutA("00000409", KLF_ACTIVATE) == US && GetKeyboardLayout(0) == US);
    CHECK(ActivateKeyboardLayout(DE, 0) == US);
    CHECK(UnloadKeyboardLayout(us));
    /* failures */
    SetLastError(0xdeadbeef);
    CHECK(!UnloadKeyboardLayout(us) && GetLastError() == ERROR_INVALID_PARAMETER);   /* already unloaded */
    SetLastError(0xdeadbeef);
    CHECK(!ActivateKeyboardLayout(us, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetKeyboardLayout(0) == DE);
    SetLastError(0xdeadbeef);
    CHECK(!LoadKeyboardLayoutW(L"xyz", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!LoadKeyboardLayoutW(L"0000ffff", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    DestroyWindow(top);
}

/* GetKeyNameTextW: Windows' names in the layout's language, characters for typing keys
 * (bug: English-ish names for a few keys, "Key 26" for the others) */
static int keyname(LONG lp, const WCHAR *want)
{
    WCHAR b[64] = L"x";
    int n = GetKeyNameTextW(lp, b, 64);
    if (n != (int)wcslen(want) || wcscmp(b, want)) { printf("  GetKeyNameTextW(%#lx) = %d \"%ls\", want \"%ls\"\n", (long)lp, n, b, want); return 0; }
    return 1;
}
static void test_key_names(void)
{
    /* German layout (active) */
    CHECK(keyname(0x1D << 16, L"Strg"));
    CHECK(keyname(0x1C << 16 | 1 << 24, L"Eingabe (Zehnertastatur)"));
    CHECK(keyname(0x15 << 16, L"Z"));                                     /* QWERTZ */
    CHECK(keyname(0x1A << 16, L"\x00DC"));                                /* the key that types ü */
    CHECK(keyname(0x36 << 16 | 1 << 25, L"Umschalt"));                     /* right Shift, side does not matter */
    /* US English */
    HKL us = LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE);
    CHECK(GetKeyboardLayout(0) == us);
    CHECK(keyname(0x15 << 16, L"Y"));
    CHECK(keyname(0x0E << 16, L"Backspace"));
    CHECK(keyname(0x1D << 16 | 1 << 24, L"Right Ctrl"));
    CHECK(keyname(0x1D << 16 | 1 << 24 | 1 << 25, L"Ctrl"));
    CHECK(keyname(0x45 << 16, L"Pause") && keyname(0x45 << 16 | 1 << 24, L"Num Lock"));
    CHECK(keyname(0x4B << 16, L"Num 4") && keyname(0x4B << 16 | 1 << 24, L"Left"));
    CHECK(keyname(0x27 << 16, L";") && keyname(0x39 << 16, L"Space") && keyname(0x58 << 16, L"F12"));
    WCHAR b[8] = L"zzzzzzz";
    CHECK(GetKeyNameTextW(0x0E << 16, b, 3) == 2 && !wcscmp(b, L"Ba"));   /* truncated */
    CHECK(GetKeyNameTextW(0x0E << 16, b, 0) == 0);
    CHECK(GetKeyNameTextW(0x00 << 16, b, 8) == 0 && b[0] == 0);           /* no such key (Win11 26100 oracle) */
    CHECK(GetKeyNameTextW(0x7F << 16, b, 8) == 3 && !wcscmp(b, L"F16"));  /* Win11 26100 kbdus names 0x7F */
    char a[16];
    CHECK(GetKeyNameTextA(0x1C << 16, a, 16) == 5 && !strcmp(a, "Enter"));
    ActivateKeyboardLayout(DE, 0);
    UnloadKeyboardLayout(us);
}
int main(void)
{
    test_layout_name();
    test_map_virtual_key();
    test_vk_key_scan();
    test_to_unicode();
    test_keyboard_state();
    test_messages();
    test_key_names();
    if (fails) { printf("keyboard: %d failures\n", fails); return 1; }
    printf("KEYBOARD OK\n");
    return 0;
}
