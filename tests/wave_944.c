/* Wave 944: Win11 10.0.26100 sweep 7 parity: window stations/desktops, hooks, keyboard, clipboard, raw input,
 * HID, activation contexts, paths, environment, FormatMessage, waveOutOpen. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)
#define SENT 0xC0DEF00Du

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}
static LRESULT CALLBACK hook_proc(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }

static void test_winsta_desktop(void)
{
    HANDLE ws = GetProcessWindowStation(), dk = GetThreadDesktop(GetCurrentThreadId());
    BYTE buf[128];
    DWORD need;
    /* a handle that is no window station or desktop: FALSE, nothing else touched */
    HANDLE bad[2] = { (HANDLE)(ULONG_PTR)0xdeadbeef, NULL };
    for (int i = 0; i < 2; i++) {
        need = SENT; SetLastError(SENT);
        CHECK(!GetUserObjectInformationW(bad[i], UOI_NAME, buf, sizeof buf, &need) && GetLastError() == SENT && need == SENT, "GUOI bad %d", i);
    }
    /* UOI_USER_SID: the logon SID */
    need = 0; SetLastError(SENT);
    CHECK(!GetUserObjectInformationW(ws, UOI_USER_SID, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0, "SID size %lu", need);
    CHECK(GetUserObjectInformationW(dk, UOI_USER_SID, buf, sizeof buf, &need) && IsValidSid(buf) && GetLengthSid(buf) == need, "SID");
    /* UOI_HEAPSIZE / UOI_IO: desktops only */
    need = SENT; SetLastError(SENT);
    CHECK(!GetUserObjectInformationW(ws, UOI_HEAPSIZE, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_FUNCTION && need == 0, "heap winsta");
    CHECK(GetUserObjectInformationW(dk, UOI_HEAPSIZE, buf, sizeof buf, &need) && need == 4, "heap desk");
    need = SENT;
    CHECK(!GetUserObjectInformationW(ws, 6 /* UOI_IO */, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_FUNCTION && need == 0, "io winsta");
    /* an unknown index: x64 sets ERROR_INVALID_PARAMETER + *needed=0; WoW64 leaves both untouched */
    need = SENT; SetLastError(SENT);
#ifdef _WIN64
    CHECK(!GetUserObjectInformationW(dk, 7, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_PARAMETER && need == 0, "index 7");
#else
    CHECK(!GetUserObjectInformationW(dk, 7, buf, sizeof buf, &need) && GetLastError() == SENT && need == SENT, "index 7 wow64");
#endif

    SetLastError(SENT);
    CHECK(!OpenWindowStationW(NULL, FALSE, READ_CONTROL) && GetLastError() == ERROR_FILE_NOT_FOUND, "OpenWindowStation(NULL)");
    CHECK(!OpenDesktopW(NULL, 0, FALSE, READ_CONTROL) && GetLastError() == ERROR_INVALID_HANDLE, "OpenDesktop(NULL)");
    CHECK(!OpenDesktopW(L"", 0, FALSE, READ_CONTROL) && GetLastError() == ERROR_INVALID_HANDLE, "OpenDesktop(\"\")");
    CHECK(!OpenDesktopW(L"TitaniaNoSuchDesktop944", 0x80000000, FALSE, READ_CONTROL) && GetLastError() == ERROR_FILE_NOT_FOUND, "OpenDesktop(missing, bad flags)");
    HDESK d = OpenDesktopW(L"Default", 0x80000000, FALSE, READ_CONTROL);   /* unknown flags are ignored */
    CHECK(d != NULL, "OpenDesktop(Default, bad flags)");
    if (d) CloseDesktop(d);
}

static void test_hooks_keys_clipboard(void)
{
    DWORD me = GetCurrentThreadId();
    HINSTANCE bad_mod = (HINSTANCE)(ULONG_PTR)0x12340000;
    SetLastError(SENT);
    CHECK(!SetWindowsHookExW(-2, hook_proc, bad_mod, 0) && GetLastError() == ERROR_MOD_NOT_FOUND, "hook: module first");
    CHECK(!SetWindowsHookExW(16, hook_proc, bad_mod, 0) && GetLastError() == ERROR_MOD_NOT_FOUND, "hook 16: module first");
    CHECK(!SetWindowsHookExW(WH_JOURNALRECORD, NULL, NULL, me) && GetLastError() == ERROR_ACCESS_DENIED, "journal before proc");
    CHECK(!SetWindowsHookExW(WH_JOURNALPLAYBACK, hook_proc, NULL, 0xFFFFFFFE) && GetLastError() == ERROR_ACCESS_DENIED, "journal before thread");
    CHECK(!SetWindowsHookExW(WH_KEYBOARD_LL, hook_proc, NULL, 0xFFFFFFFE) && GetLastError() == ERROR_INVALID_PARAMETER, "LL: thread before scope");
    CHECK(!SetWindowsHookExW(WH_SYSMSGFILTER, hook_proc, NULL, 0xFFFFFFFE) && GetLastError() == ERROR_INVALID_PARAMETER, "sysmsg: thread before scope");
    CHECK(!SetWindowsHookExW(WH_KEYBOARD_LL, hook_proc, NULL, me) && GetLastError() == ERROR_GLOBAL_ONLY_HOOK, "LL on a thread");
    HHOOK h = SetWindowsHookExW(WH_CBT, hook_proc, NULL, me);
    CHECK(h && UnhookWindowsHookEx(h), "local hook");

    SetLastError(SENT);
    CHECK(MapVirtualKeyW('A', MAPVK_VK_TO_CHAR) == 'A' && GetLastError() == SENT, "VK_TO_CHAR A");
    CHECK(MapVirtualKeyW(VK_SHIFT, MAPVK_VK_TO_CHAR) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "VK_TO_CHAR shift");
    SetLastError(SENT);
    CHECK(MapVirtualKeyW(0, MAPVK_VK_TO_VSC) == 0 && GetLastError() == SENT, "VK_TO_VSC 0 keeps the error");

    UINT fmt = RegisterClipboardFormatW(L"TitaniaWave944Fmt");
    WCHAR w[64];
    CHECK(fmt >= 0xC000, "register");
    SetLastError(SENT);
    CHECK(GetClipboardFormatNameW(fmt, NULL, 0) == 0 && GetLastError() == SENT, "name(reg, NULL)");
    CHECK(GetClipboardFormatNameW(0xFFFF, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "name(bogus, NULL)");
    CHECK(GetClipboardFormatNameW(1, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "name(std, NULL)");
    CHECK(GetClipboardFormatNameW(fmt, w, 64) == 17 && !wcscmp(w, L"TitaniaWave944Fmt"), "name(reg)");
}

static void test_input_hid(void)
{
    RAWINPUTDEVICE rid[2];
    UINT n;
    SetLastError(SENT);
    CHECK(GetRegisteredRawInputDevices(NULL, NULL, sizeof rid[0]) == (UINT)-1 && GetLastError() == ERROR_NOACCESS, "rid NULL count");
    n = 1;
    CHECK(GetRegisteredRawInputDevices(rid, &n, sizeof rid[0]) == 0 && n == 1, "rid fits: count untouched");
    n = 0;
#ifdef _WIN64
    CHECK(GetRegisteredRawInputDevices(rid, &n, sizeof rid[0]) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "rid count 0");
#else
    CHECK(GetRegisteredRawInputDevices(rid, &n, sizeof rid[0]) == 0 && n == 0, "rid count 0 (WoW64)");
#endif

    typedef BOOLEAN (WINAPI *attr_t)(HANDLE, void *);
    typedef BOOLEAN (WINAPI *str_t)(HANDLE, void *, ULONG);
    attr_t pAttr = (attr_t)gpa("hid.dll", "HidD_GetAttributes");
    str_t pProd = (str_t)gpa("hid.dll", "HidD_GetProductString");
    HANDLE f = CreateFileW(L"wave_944.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(pAttr && pProd && f != INVALID_HANDLE_VALUE, "hid setup");
    if (pAttr && pProd && f != INVALID_HANDLE_VALUE) {
        ULONG a[3] = { sizeof a };
        WCHAR s[32];
        SetLastError(SENT);
        CHECK(!pAttr(f, a) && GetLastError() == ERROR_INVALID_PARAMETER, "HidD_GetAttributes(file)");
        CHECK(!pProd(f, s, sizeof s) && GetLastError() == ERROR_INVALID_PARAMETER, "HidD_GetProductString(file)");
        CHECK(!pAttr(INVALID_HANDLE_VALUE, a) && GetLastError() == ERROR_INVALID_HANDLE, "HidD_GetAttributes(inv)");
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
}

static void test_actctx(void)
{
    HMODULE self = GetModuleHandleW(NULL);
    BOOL no_manifest = !FindResourceW(self, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(24));
    ACTCTXW ac;
    memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac;
    SetLastError(SENT);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateActCtx(no source)");
    ac.dwFlags = 0x80000000;
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateActCtx(bad flags)");
    ac.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID;
    ac.hModule = self; ac.lpResourceName = MAKEINTRESOURCEW(9999);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() >= 1812 && GetLastError() <= 1814, "CreateActCtx(missing resource) %lu", GetLastError());

    BYTE buf[128];
    SIZE_T wr;
    wr = SENT;
    CHECK(!QueryActCtxW(1, INVALID_HANDLE_VALUE, NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_INVALID_PARAMETER && wr == 0, "flag 1 + handle");
    CHECK(!QueryActCtxW(1 | QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, NULL, NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_INVALID_PARAMETER, "flag 1 + IS_ADDRESS");
    CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, NULL, NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_INVALID_PARAMETER, "HMODULE NULL");
    CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, INVALID_HANDLE_VALUE, NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_MOD_NOT_FOUND, "HMODULE bad");
    CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, (HANDLE)((BYTE *)self + 0x100), NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_MOD_NOT_FOUND, "HMODULE interior");
    CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, INVALID_HANDLE_VALUE, NULL, 7, buf, sizeof buf, &wr) && GetLastError() == ERROR_INVALID_PARAMETER, "class 7 first");
    CHECK(!QueryActCtxW(0, (HANDLE)self, NULL, ActivationContextBasicInformation, NULL, 0, &wr) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wr == 2 * sizeof(void *), "class 1: size before handle");
    CHECK(!QueryActCtxW(0, (HANDLE)self, NULL, RunlevelInformationInActivationContext, buf, 4, &wr) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wr == 12, "class 5: size before handle");
    CHECK(!QueryActCtxW(0, (HANDLE)self, NULL, ActivationContextBasicInformation, buf, sizeof buf, &wr) && GetLastError() == ERROR_INVALID_PARAMETER, "class 1: bad handle");
    if (no_manifest) {
        wr = SENT; memset(buf, 0xAA, sizeof buf); SetLastError(SENT);
        CHECK(QueryActCtxW(0, NULL, NULL, CompatibilityInformationInActivationContext, buf, sizeof buf, &wr) && wr == 0 && buf[0] == 0xAA && GetLastError() == SENT, "class 6 without a manifest");
        wr = SENT;
        CHECK(!QueryActCtxW(0, NULL, NULL, ActivationContextDetailedInformation, buf, 4, &wr) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wr == 0, "class 2 small, no context");
        CHECK(QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, (HANDLE)self, NULL, ActivationContextDetailedInformation, buf, sizeof buf, &wr) && wr > 0, "class 2 by module");
    }
}

static void test_path_env_fmt_wave(void)
{
    WCHAR b[64];
    SetLastError(SENT);
    CHECK(GetFullPathNameW(NULL, 64, b, NULL) == 0 && GetLastError() == ERROR_INVALID_NAME, "GFPN(NULL)");
    CHECK(GetFullPathNameW(L"C:\\a\\..\\b", 0, NULL, NULL) == 10, "GFPN size: before collapsing");
    CHECK(GetFullPathNameW(L"\\\\?\\C:\\a\\..\\b", 0, NULL, NULL) == 14, "GFPN size \\\\?\\");
    b[0] = 0x5555; b[1] = 0x5555;
    CHECK(GetFullPathNameW(L"C:\\a\\..\\b", 2, b, NULL) == 10 && b[0] == 0, "GFPN small buffer");
    CHECK(GetFullPathNameW(L"C:\\a\\..\\b", 10, b, NULL) == 4 && !wcscmp(b, L"C:\\b"), "GFPN fits the size it asked for");

    typedef HRESULT (WINAPI *canon_t)(WCHAR *, size_t, const WCHAR *, ULONG);
    canon_t pCanon = (canon_t)gpa("kernelbase.dll", "PathCchCanonicalizeEx");
    CHECK(pCanon != NULL, "PathCchCanonicalizeEx");
    if (pCanon) {
        CHECK(pCanon(b, 5, L"C:\\a\\..\\b", 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "canon: room for \"C:\\a\\\" first");
        CHECK(pCanon(b, 64, L"C:\\a\\..\\b", 0) == S_OK && !wcscmp(b, L"C:\\b"), "canon");
        CHECK(pCanon(b, 4, L"C:\\b", 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && pCanon(b, 5, L"C:\\b", 0) == S_OK, "canon exact");
    }

    SetEnvironmentVariableW(L"TT_WAVE944_V", L"abcde");
    b[0] = 0x5555;
    CHECK(GetEnvironmentVariableW(L"TT_WAVE944_V", b, 5) == 6 && b[0] == 0, "env too small: empty string");
    CHECK(GetEnvironmentVariableW(L"TT_WAVE944_V", b, 6) == 5 && !wcscmp(b, L"abcde"), "env");
    SetEnvironmentVariableW(L"TT_WAVE944_V", NULL);

    /* no message table in this module: the resource error FindResource gives */
    SetLastError(SENT);
    FindResourceW(NULL, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(11) /* RT_MESSAGETABLE */);
    DWORD want = GetLastError();
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 1, 0, b, 64, NULL) == 0 && GetLastError() == want,
          "FormatMessage(hmod NULL) %lu want %lu", GetLastError(), want);

    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    HWAVEOUT wo = NULL;
    MMRESULT r = waveOutOpen(&wo, WAVE_MAPPER, &pcm, 0, 0, 0x80000000);   /* unknown flag bits are ignored */
    CHECK(r == MMSYSERR_NOERROR || (r == MMSYSERR_BADDEVICEID && !waveOutGetNumDevs()), "waveOutOpen(bad flags) %u", r);
    if (!r) waveOutClose(wo);
    CHECK(waveOutOpen(&wo, 0, &pcm, 0, 0, 0x70000) == MMSYSERR_INVALFLAG, "bad callback type");
    CHECK(waveOutOpen(&wo, WAVE_MAPPER, NULL, 0, 0, 0) == MMSYSERR_INVALPARAM, "NULL format");
}

int main(void)
{
    test_winsta_desktop();
    test_hooks_keys_clipboard();
    test_input_hid();
    test_actctx();
    test_path_env_fmt_wave();
    if (fails) { printf("WAVE_944 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_944 OK\n");
    return 0;
}
