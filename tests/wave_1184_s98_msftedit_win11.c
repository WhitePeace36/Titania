/*
 * Wave 1184: Win11 26100 sweep98 Domain 5 parity (msftedit + windows.storage ordinals), x64 & i386:
 *  - msftedit exports no RichListBoxWndProc / RichComboBoxWndProc names (me_wp:eq00,r-1,-1)
 *  - loading msftedit registers no REListBox20W / REComboBox20W class (me_lb/me_cb:h0,i-1,c-1)
 *  - windows.storage ordinals #5-8/#10/#11 are not the Wine-spec named exports (ws_exp:n24/24,o0/6)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); g_fails++; } \
} while (0)

static void test_msftedit(void)
{
    HMODULE h = LoadLibraryA("msftedit.dll");
    CHECK(h != NULL, "LoadLibrary(msftedit)");
    if (!h) return;
    CHECK(GetProcAddress(h, "RichListBoxWndProc") == NULL, "RichListBoxWndProc exported");
    CHECK(GetProcAddress(h, "RichComboBoxWndProc") == NULL, "RichComboBoxWndProc exported");
    CHECK(GetProcAddress(h, "CreateTextServices") != NULL, "msftedit lost CreateTextServices");
    static const WCHAR *const cls[2] = { L"REListBox20W", L"REComboBox20W" };
    for (int i = 0; i < 2; i++) {
        WNDCLASSW wc;
        CHECK(!GetClassInfoW(NULL, cls[i], &wc), "class registered by msftedit");
        HWND w = CreateWindowExW(0, cls[i], L"", WS_POPUP | CBS_DROPDOWNLIST, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
        CHECK(w == NULL, "CreateWindowExW(REListBox20W/REComboBox20W) succeeded");
        if (w) DestroyWindow(w);
    }
    /* the RichEdit class itself still comes with the DLL */
    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(re != NULL, "CreateWindowExW(RICHEDIT50W)");
    if (re) DestroyWindow(re);
}

static void test_storage_ordinals(void)
{
    HMODULE h = LoadLibraryA("windows.storage.dll");
    CHECK(h != NULL, "LoadLibrary(windows.storage)");
    if (!h) return;
    static const struct { WORD ord; const char *name; } ords[6] = {
        { 5, "CreateStorageItemFromPath_FullTrustCaller" },
        { 6, "CreateStorageItemFromPath_FullTrustCaller_ForPackage" },
        { 7, "GatherProviderSettings" },
        { 8, "GetUserChoiceForUrl" },
        { 10, "RegisterChangeNotifications" },
        { 11, "UnregisterChangeNotifications" },
    };
    for (int i = 0; i < 6; i++) {
        FARPROC by_name = GetProcAddress(h, ords[i].name);
        CHECK(by_name != NULL, ords[i].name);
        CHECK(GetProcAddress(h, MAKEINTRESOURCEA(ords[i].ord)) != by_name, ords[i].name);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_msftedit();
    test_storage_ordinals();
    if (g_fails) { printf("WAVE_1184 FAIL (%d)\n", g_fails); return 1; }
    printf("WAVE_1184 OK\n");
    return 0;
}
