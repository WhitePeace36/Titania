/* Wave 1250: Windows 11 26100 KLID/HKL parity for regional XKB layouts (at/au/za) +
 * budgeted TITANIA_DEBUG>=1 keyboard diagnostics (install_keymap, key_deliver, MapVirtualKey,
 * GetKeyboardLayout, GetKeyNameText, ToUnicode).
 *
 * Run with XKB_DEFAULT_LAYOUT=at,au,za (WAYLAND_DISPLAY=titania-none-$$, TITANIA_TEST_HOOKS=1). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

#define HKL_AT ((HKL)(ULONG_PTR)0x04070C07)
#define HKL_AU ((HKL)(ULONG_PTR)0x04090C09)
#define HKL_ZA ((HKL)(ULONG_PTR)0x04091C09)
#define HKL_FR ((HKL)(ULONG_PTR)0x040C040C)
#define HKL_IE ((HKL)(ULONG_PTR)0x18091809)

static int check_name(const WCHAR *want_w, const char *want_a)
{
    WCHAR w[KL_NAMELENGTH] = { 0 };
    char a[KL_NAMELENGTH] = { 0 };
    if (!GetKeyboardLayoutNameW(w) || wcscmp(w, want_w)) {
        printf("  GetKeyboardLayoutNameW=\"%ls\", want \"%ls\"\n", w, want_w);
        return 0;
    }
    if (!GetKeyboardLayoutNameA(a) || strcmp(a, want_a)) {
        printf("  GetKeyboardLayoutNameA=\"%s\", want \"%s\"\n", a, want_a);
        return 0;
    }
    return 1;
}

static int check_key_sym(UINT scan, UINT vk, const WCHAR *want_name)
{
    UINT got_vk = MapVirtualKeyW(scan, MAPVK_VSC_TO_VK);
    UINT got_sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    WCHAR nm[32] = { 0 };
    int n = GetKeyNameTextW((LONG)(scan << 16), nm, 32);
    if (got_vk != vk || got_sc != scan || n != (int)wcslen(want_name) || wcscmp(nm, want_name)) {
        printf("  scan=0x%02X vk=0x%02X got_vk=0x%02X got_sc=0x%02X name=\"%ls\" want=\"%ls\"\n",
               scan, vk, got_vk, got_sc, nm, want_name);
        return 0;
    }
    return 1;
}

static int key_events;
static LRESULT CALLBACK kbd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_KEYDOWN || m == WM_KEYUP) key_events++;
    return DefWindowProcW(h, m, w, l);
}

int main(void)
{
    /* 1. Multi-group regional XKB layouts: at (0x04070C07 / "00000407"), au (0x04090C09 / "00000409"),
     *    za (0x04091C09 / "00000409") — never non-existent KLIDs 00000C07 / 00000C09 / 00001C09. */
    HKL cur = GetKeyboardLayout(0);
    CHECK(cur == HKL_AT);
    CHECK(((ULONG_PTR)cur >> 16) == 0x0407 && ((ULONG_PTR)cur & 0xFFFF) == 0x0C07);
    CHECK(check_name(L"00000407", "00000407"));

    HKL list[8] = { 0 };
    int n = GetKeyboardLayoutList(0, NULL);
    CHECK(n == 3);
    CHECK(GetKeyboardLayoutList(8, list) == 3);
    CHECK(list[0] == HKL_AT && list[1] == HKL_AU && list[2] == HKL_ZA);

    /* LoadKeyboardLayoutW("00000407") matches existing de-AT layout (HIWORD=0x0407), no duplicate */
    CHECK(LoadKeyboardLayoutW(L"00000407", 0) == HKL_AT);
    CHECK(LoadKeyboardLayoutA("00000407", 0) == HKL_AT);
    CHECK(GetKeyboardLayoutList(0, NULL) == 3);

    /* Non-existent regional KLIDs must fail with ERROR_INVALID_PARAMETER (real Win11 26100) */
    SetLastError(0xdeadbeef);
    CHECK(!LoadKeyboardLayoutW(L"00000C07", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!LoadKeyboardLayoutW(L"00000C09", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!LoadKeyboardLayoutW(L"00001C09", 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* 2. Switch to Australian English (au) and South African English (za) */
    CHECK(ActivateKeyboardLayout(HKL_AU, 0) == HKL_AT);
    CHECK(GetKeyboardLayout(0) == HKL_AU);
    CHECK(check_name(L"00000409", "00000409"));
    CHECK(MapVirtualKeyW(0x15, MAPVK_VSC_TO_VK) == 'Y' && MapVirtualKeyW(0x2C, MAPVK_VSC_TO_VK) == 'Z');
    CHECK(LoadKeyboardLayoutW(L"00000409", 0) == HKL_AU);

    CHECK(ActivateKeyboardLayout(HKL_ZA, 0) == HKL_AU);
    CHECK(GetKeyboardLayout(0) == HKL_ZA);
    CHECK(check_name(L"00000409", "00000409"));

    /* 3. Standard layouts with their own KLIDs (French 0000040C, Irish 00001809) still load & unload cleanly */
    HKL fr = LoadKeyboardLayoutW(L"0000040C", KLF_ACTIVATE);
    CHECK(fr == HKL_FR && GetKeyboardLayout(0) == HKL_FR);
    CHECK(check_name(L"0000040C", "0000040C"));
    HKL ie = LoadKeyboardLayoutW(L"00001809", KLF_ACTIVATE);
    CHECK(ie == HKL_IE && GetKeyboardLayout(0) == HKL_IE);
    CHECK(check_name(L"00001809", "00001809"));

    /* 4. Back to Austrian German (at): symmetric MapVirtualKeyW + GetKeyNameTextW + ToUnicode */
    CHECK(ActivateKeyboardLayout(HKL_AT, 0) == HKL_IE);
    CHECK(UnloadKeyboardLayout(fr));
    CHECK(UnloadKeyboardLayout(ie));
    CHECK(GetKeyboardLayout(0) == HKL_AT);
    CHECK(check_name(L"00000407", "00000407"));

    CHECK(check_key_sym(0x10, 'Q', L"Q"));
    CHECK(check_key_sym(0x11, 'W', L"W"));
    CHECK(check_key_sym(0x12, 'E', L"E"));
    CHECK(check_key_sym(0x1E, 'A', L"A"));
    CHECK(check_key_sym(0x1F, 'S', L"S"));
    CHECK(check_key_sym(0x20, 'D', L"D"));
    CHECK(check_key_sym(0x15, 'Z', L"Z")); /* QWERTZ */
    CHECK(check_key_sym(0x2C, 'Y', L"Y")); /* QWERTZ */
    CHECK(check_key_sym(0x02, '1', L"1"));
    CHECK(check_key_sym(0x03, '2', L"2"));
    CHECK(check_key_sym(0x04, '3', L"3"));

    /* German modifier/special key names (LANG_GERMAN primary lang = 0x07) */
    WCHAR nm[32] = { 0 };
    CHECK(GetKeyNameTextW(0x1D << 16, nm, 32) == 4 && !wcscmp(nm, L"Strg"));
    CHECK(GetKeyNameTextW(0x1C << 16, nm, 32) == 7 && !wcscmp(nm, L"Eingabe"));

    /* ToUnicode / AltGr on de-AT */
    BYTE st[256] = { 0 };
    WCHAR buf[8] = { 0 };
    CHECK(ToUnicode('Z', 0x15, st, buf, 8, 0) == 1 && buf[0] == 'z');
    st[VK_CONTROL] = st[VK_LCONTROL] = 0x80;
    st[VK_MENU] = st[VK_RMENU] = 0x80;
    CHECK(ToUnicode('Q', 0x10, st, buf, 8, 0) == 1 && buf[0] == '@');

    /* 5. Exercise key_deliver + bounded counters (>32 MapVirtualKey/GetKeyboardLayout/GetKeyNameText/ToUnicode,
     *    >64 key deliveries when TITANIA_TEST_HOOKS=1) */
    for (int i = 0; i < 40; i++) {
        (void)MapVirtualKeyW(0x10, MAPVK_VSC_TO_VK);
        (void)GetKeyboardLayout(0);
        (void)GetKeyNameTextW(0x10 << 16, nm, 32);
        (void)ToUnicode('Q', 0x10, st, buf, 8, 0);
    }

    BOOL (WINAPI *inject)(UINT, BOOL, UINT) =
        (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
    if (inject && inject(0, FALSE, 0)) {
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = kbd_proc;
        wc.lpszClassName = L"Wave1250Kbd";
        RegisterClassW(&wc);
        HWND hw = CreateWindowExW(0, L"Wave1250Kbd", L"w1250", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL);
        SetForegroundWindow(hw);
        SetFocus(hw);
        for (int i = 0; i < 36; i++) {
            inject(16 /* KEY_Q */, TRUE, 'q');
            inject(16 /* KEY_Q */, FALSE, 0);
        }
        MSG msg;
        for (int k = 0; k < 4; k++) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
            Sleep(5);
        }
        CHECK(key_events >= 72);
        DestroyWindow(hw);
    } else CHECK(!test_hooks_on());

    if (fails) { printf("wave_1250_kbd_klid: %d failures\n", fails); return 1; }
    printf("WAVE_1250 OK\n");
    return 0;
}
