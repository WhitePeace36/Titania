/* .ini files, version.dll and the names of the monitors.
 * argv: (none)    what a write changes in an .ini file, byte for byte, in every encoding; it is never written over with old content;
 *                 a write does not take the whole file apart; hidden registry names behind IniFileMapping;
 *                 VerInstallFile over read-only, held and loaded files; VerLanguageName
 *       monitor   the monitor is not read from sysfs for every query (TITANIA_DRM_ROOT made by tests/fake_drm.py, may be written)
 *       bench N   N times WritePrivateProfileString into a file of 1000 lines (N < 0: -N times EnumDisplayDevices) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail, g_checks;
#define CHECK(cond, fmt, ...) do { DWORD gle_ = GetLastError(); g_checks++; if (!(cond)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } } while (0)

static WCHAR g_dir[MAX_PATH], g_ini[MAX_PATH];
static WCHAR *in_dir(WCHAR *out, const WCHAR *leaf) { swprintf(out, MAX_PATH, L"%ls\\%ls", g_dir, leaf); return out; }
static DWORD slurp(const WCHAR *p, char *b, DWORD cap)
{
    DWORD n = 0;
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE || !ReadFile(h, b, cap, &n, NULL)) n = 0;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return n;
}
static BOOL put(const WCHAR *p, const void *d, DWORD n)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &w, NULL) && w == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
static BOOL holds(const WCHAR *p, const void *d, DWORD n)
{
    static char b[4096];
    return slurp(p, b, sizeof b) == n && !memcmp(b, d, n);
}

/* ---- .ini files ---- */
#define T(s) s, sizeof s - 1
#define SECTION ((const WCHAR *)1)   /* the value is the list of a WritePrivateProfileSection */
static void test_bytes(void)
{
    static const struct { const char *in; int in_len; const WCHAR *sec, *key, *val; const char *out; int out_len; } c[] = {
        /* the first of two sections of one name, the first of two keys */
        { T("[a]\r\nk=1\r\nk=2\r\n[b]\r\nk=3\r\n[A]\r\nk=4\r\n"), L"A", L"K", L"9", T("[a]\r\nk=9\r\nk=2\r\n[b]\r\nk=3\r\n[A]\r\nk=4\r\n") },
        { T("[a]\r\nk=1\r\n[b]\r\nk=3\r\n[A]\r\nk=4\r\n"), L"a", L"n", L"9", T("[a]\r\nk=1\r\nn=9\r\n[b]\r\nk=3\r\n[A]\r\nk=4\r\n") },
        { T("[a]\r\nk=1\r\n[b]\r\nk=3\r\n[A]\r\nk=4\r\n"), L"a", NULL, NULL, T("[b]\r\nk=3\r\n[A]\r\nk=4\r\n") },
        { T("[a]\r\nk=1\r\n[b]\r\nk=3\r\nj=5"), L"b", L"k", NULL, T("[a]\r\nk=1\r\n[b]\r\nj=5") },
        { T("[a]\r\nk=1\r\n[b]\r\nk=3"), L"b", L"k", NULL, T("[a]\r\nk=1\r\n[b]\r\n") },
        /* blanks around everything stay */
        { T(" \t[ a ] rest\r\n  K\t=  1 \t\r\n"), L"a", L"k", L"9", T(" \t[ a ] rest\r\n  K\t=  9\r\n") },
        { T("[a\r\nkey=1\r\nke=2\r\nk=3"), L"a", L"k", L"9", T("[a\r\nkey=1\r\nke=2\r\nk=9") },
        { T("k=0\r\n[]\r\nk=1\r\n"), L"", L"k", L"9", T("k=0\r\n[]\r\nk=9\r\n") },
        { T("[a]\r\n;k=1\r\n=2\r\nk  \r\n"), L"a", L"k", L"9", T("[a]\r\n;k=1\r\n=2\r\nk  =9\r\n") },
        { T("[a]\r\n;k=1\r\n=2\r\nk  \r\n"), L"a", L"", L"9", T("[a]\r\n;k=1\r\n=9\r\nk  \r\n") },
        { T("[a]\r\nx=a=b\r\n"), L"a", L"x", L"c = d", T("[a]\r\nx=c = d\r\n") },
        /* line ends: CR, LF, CR LF, none */
        { T("[a]\rk=1\r\r\n[b]\r"), L"a", L"j", L"2", T("[a]\rk=1\rj=2\r\n\r\n[b]\r") },
        { T("[a]\nk=1\n\n\n[b]\nz"), L"b", L"j", L"2", T("[a]\nk=1\n\n\n[b]\nz\r\nj=2\r\n") },
        { T("[a]\nk=1\n[b]"), L"b", L"j", L"2", T("[a]\nk=1\n[b]\r\nj=2\r\n") },
        { T("[a]\nk=1\n[b]"), L"c", L"j", L"2", T("[a]\nk=1\n[b]\r\n[c]\r\nj=2\r\n") },
        { T(""), L"c", L"j", L"2", T("[c]\r\nj=2\r\n") },
        /* NULs: at the end none stay, elsewhere all */
        { T("a\0b\r\n[s]\r\nk=1\r\n\0\0"), L"s", L"j", L"2", T("a\0b\r\n[s]\r\nk=1\r\nj=2\r\n") },
        /* bytes that are no valid text */
        { T("\xEF\xBB\xBF[s]\nx=\xff\ny=\xfe\n"), L"s", L"x", L"\xFFFD", T("\xEF\xBB\xBF[s]\nx=\xff\ny=\xfe\n") },
        { T("\xEF\xBB\xBF[s]\nx=\xff\ny=\xfe\n"), L"s", L"y", L"\x00F6", T("\xEF\xBB\xBF[s]\nx=\xff\ny=\xC3\xB6\n") },
        /* UTF-8 with a mark, and without one as an earlier Titania wrote it */
        { T("\xEF\xBB\xBF[\xC3\xA4]\r\nk\xC3\xB6=1\r\n"), L"\x00C4", L"K\x00D6", L"\x20AC", T("\xEF\xBB\xBF[\xC3\xA4]\r\nk\xC3\xB6=\xE2\x82\xAC\r\n") },
        { T("[s]\nlong enough for eight at once=\xC3\xA4\nk=1\n"), L"s", L"k", L"\x00F6", T("[s]\nlong enough for eight at once=\xC3\xA4\nk=\xC3\xB6\n") },
        { T("[s]\nlong enough for eight at once=\xE4\nk=1\n"), L"s", L"k", L"\x00F6", T("[s]\nlong enough for eight at once=\xE4\nk=\xF6\n") },
        /* UTF-16, also with half a character at the end */
        { T("\xFE\xFF\0[\0s\0]\0\n\0k\0=\0" "1\0\n\0[\0t\0]"), L"s", L"j", L"\x20AC", T("\xFE\xFF\0[\0s\0]\0\n\0k\0=\0" "1\0\n\0j\0=\x20\xAC\0\r\0\n\0[\0t\0]") },
        { T("\xFF\xFE[\0s\0]\0\n\0k\0=\0" "1\0x"), L"t", L"j", L"2", T("\xFF\xFE[\0s\0]\0\n\0k\0=\0" "1\0\r\0\n\0[\0t\0]\0\r\0\n\0j\0=\0" "2\0\r\0\n\0") },
        /* a whole section, in place */
        { T("[a]\nk=1\n[b]\nk=2\n; c\n\n[d]\n"), L"B", SECTION, L"x=1\0 y = 2 \0z\0", T("[a]\nk=1\n[B]\r\nx=1\r\ny = 2\r\nz\r\n[d]\n") },
        { T("[a]\nk=1"), L"b", SECTION, L"x=1\0", T("[a]\nk=1\r\n[b]\r\nx=1\r\n") },
        { T("[a]\nk=1\n[b]\nk=2"), L"b", SECTION, L"\0", T("[a]\nk=1\n[b]\r\n") },
        { T("[a]\nk=1\n[b]\nk=2"), L"a", SECTION, NULL, T("[b]\nk=2") },
    };
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        CHECK(put(g_ini, c[i].in, c[i].in_len), "row %d", i);
        BOOL ok = c[i].key == SECTION ? WritePrivateProfileSectionW(c[i].sec, c[i].val, g_ini) : WritePrivateProfileStringW(c[i].sec, c[i].key, c[i].val, g_ini);
        CHECK(ok && holds(g_ini, c[i].out, c[i].out_len), "row %d: %d, other bytes", i, ok);
    }
}
/* another program changes the file between two writes and puts size and write time back: its text stays */
static void test_other_writer(void)
{
    WCHAR v[16];
    CHECK(WritePrivateProfileStringW(L"new", L"k", L"1", in_dir(g_ini, L"other.ini")) && WritePrivateProfileStringW(L"new", L"j", L"1", g_ini), "two keys");
    HANDLE h = CreateFileW(g_ini, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    FILETIME t; DWORD n;
    CHECK(GetFileTime(h, NULL, NULL, &t) && SetFilePointer(h, 9, NULL, FILE_BEGIN) == 9 && WriteFile(h, "7", 1, &n, NULL) && SetFileTime(h, NULL, NULL, &t), "a change from elsewhere");
    CloseHandle(h);
    CHECK(WritePrivateProfileStringW(L"new", L"j", L"2", g_ini) && holds(g_ini, T("[new]\r\nk=7\r\nj=2\r\n")), "the change of another program is lost");
    GetPrivateProfileStringW(L"new", L"k", L"", v, 16, g_ini);
    CHECK(!wcscmp(v, L"7"), "read: %ls", v);
    in_dir(g_ini, L"a.ini");
}
static void big_ini(int lines)
{
    static char b[400000];
    int n = 0;
    for (int i = 0; i < lines; i++) n += i % 20 ? sprintf(b + n, "Setting%d = value %d\r\n", i % 20, i) : sprintf(b + n, "[Section %d]\r\n", i / 20);
    CHECK(put(g_ini, b, n), "a file of %d lines", lines);
}
static ULONGLONG cpu(void)
{
    FILETIME c, e, k, u;
    GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    return ((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime);
}
/* a write needs the bytes of the file and the lines of one section; a read after a flush takes the whole file apart */
static void test_cost(void)
{
    WCHAR v[32], want[32] = L"";
    ULONGLONG w = 0, r = 0;
    big_ini(4000);
    for (int i = 0; i < 20; i++) {
        ULONGLONG a = cpu();
        swprintf(want, 32, L"value %d", 5000 + i);
        CHECK(WritePrivateProfileStringW(L"Section 199", L"Setting19", want, g_ini), "write %d", i);
        ULONGLONG b = cpu();
        WritePrivateProfileStringW(NULL, NULL, NULL, g_ini);
        GetPrivateProfileStringW(L"Section 199", L"Setting19", L"", v, 32, g_ini);
        CHECK(!wcscmp(v, want), "read %d: %ls", i, v);
        r += cpu() - b;
        w += b - a;
    }
    CHECK(w * 2 < r, "20 writes into 4000 lines took %lu us, as much as taking the file apart (%lu us)", (unsigned long)(w / 10), (unsigned long)(r / 10));
}

/* ---- a registry value a<NUL>b is not the value a ---- */
typedef NTSTATUS (NTAPI *set_t)(HANDLE, UNICODE_STRING *, ULONG, ULONG, void *, ULONG);
static LSTATUS set_hidden(HKEY k, const WCHAR *name, int chars, const WCHAR *val)
{
    UNICODE_STRING n = { (USHORT)(chars * 2), (USHORT)(chars * 2), (WCHAR *)name };
    return ((set_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtSetValueKey"))(k, &n, 0, REG_SZ, (void *)val, (ULONG)(wcslen(val) + 1) * 2);
}
static void test_hidden_names(void)
{
    static const WCHAR MAP[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\q1440.ini";
    WCHAR b[64]; DWORD n = sizeof b;
    HKEY m, t;
    CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, MAP, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &m, NULL) && !RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\q1440ini", &t), "keys");
    CHECK(!RegSetKeyValueW(m, L"Hidden", L"other", REG_SZ, L"USR:Software\\q1440ini", 44) && !RegSetKeyValueW(m, NULL, L"Plain", REG_SZ, L"USR:Software\\q1440ini", 44), "mapping");
    HKEY h;
    CHECK(!RegOpenKeyExW(m, L"Hidden", 0, KEY_ALL_ACCESS, &h) && !set_hidden(h, L"keep\0x", 6, L"USR:Software\\q1440ini"), "the mapping of keep<NUL>x");
    CHECK(!RegSetValueExW(t, L"keep", 0, REG_SZ, (const BYTE *)L"1", 4) && !set_hidden(t, L"keep\0y", 6, L"2"), "values");
    n = GetPrivateProfileSectionW(L"Plain", b, 64, L"q1440.ini");
    CHECK(n == 7 && !memcmp(b, L"keep=1\0", 16), "the section lists %lu characters: %ls, %ls", (unsigned long)n, b, b + wcslen(b) + 1);
    WritePrivateProfileStringW(L"Hidden", NULL, NULL, L"q1440.ini");
    n = sizeof b;
    CHECK(!RegQueryValueExW(t, L"keep", NULL, NULL, (BYTE *)b, &n) && !wcscmp(b, L"1"), "deleting a section with the key keep<NUL>x deleted keep");
    RegCloseKey(h); RegCloseKey(t);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440ini");
    RegDeleteTreeW(m, NULL); RegCloseKey(m);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, MAP, KEY_WOW64_64KEY, 0);
}

/* ---- version.dll ---- */
/* a copy of this program whose version resource says major.0.0.0 */
static BOOL versioned(const WCHAR *p, WORD major)
{
    WCHAR self[MAX_PATH]; WORD v[46] = { sizeof v, 52, 0 };
    DWORD *f = (DWORD *)(v + 20);
    memcpy(v + 3, L"VS_VERSION_INFO", 32);
    f[0] = 0xFEEF04BD; f[1] = 0x10000; f[2] = (DWORD)major << 16;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    HANDLE u = CopyFileW(self, p, FALSE) ? BeginUpdateResourceW(p, FALSE) : NULL;
    return u && UpdateResourceW(u, (LPCWSTR)RT_VERSION, MAKEINTRESOURCEW(1), 0, v, sizeof v) && EndUpdateResourceW(u, FALSE);
}
/* win26100 sweep208 q1440.verinst.VerInstallFileW.*: the flags, the last error kept, the new file under a temporary name beside the old one
 * where VIF_TEMPFILE says so; free.flags_0 with an older source (what the recorded files had is not in the rows) */
static void test_install(void)
{
    static const struct { const char *what; DWORD flags, attr, share; BOOL load; WORD src, dst; DWORD want; } c[] = {
        { "missing.FORCEINSTALL", VIFF_FORCEINSTALL, 0, ~0u, FALSE, 1, 0, 0 },
        { "free.FORCEINSTALL", VIFF_FORCEINSTALL, 0, ~0u, FALSE, 1, 2, 0 },
        { "free.flags_0", 0, 0, ~0u, FALSE, 1, 2, VIF_TEMPFILE | VIF_MISMATCH | VIF_SRCOLD },
        { "held_share_none.flags_0", 0, 0, 0, FALSE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },
        { "held_share_none.FORCEINSTALL", VIFF_FORCEINSTALL, 0, 0, FALSE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },
        { "held_share_read.flags_0", 0, 0, FILE_SHARE_READ, FALSE, 1, 2, VIF_TEMPFILE | VIF_MISMATCH | VIF_SRCOLD | VIF_FILEINUSE },
        { "held_share_all.flags_0", 0, 0, 7, FALSE, 1, 2, VIF_TEMPFILE | VIF_MISMATCH | VIF_SRCOLD | VIF_FILEINUSE },
        { "a_loaded_DLL.flags_0", 0, 0, ~0u, TRUE, 1, 2, VIF_TEMPFILE | VIF_MISMATCH | VIF_SRCOLD | VIF_FILEINUSE },
        { "held_share_read.FORCEINSTALL", VIFF_FORCEINSTALL, 0, FILE_SHARE_READ, FALSE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },
        { "held_share_read_write.FORCEINSTALL", VIFF_FORCEINSTALL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FALSE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },   /* (between two recorded ones) */
        { "held_share_all.FORCEINSTALL", VIFF_FORCEINSTALL, 0, 7, FALSE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },
        { "a_loaded_DLL.FORCEINSTALL", VIFF_FORCEINSTALL, 0, ~0u, TRUE, 1, 2, VIF_TEMPFILE | VIF_FILEINUSE },
        { "read_only.flags_0", 0, FILE_ATTRIBUTE_READONLY, ~0u, FALSE, 1, 2, VIF_WRITEPROT },
        { "read_only.FORCEINSTALL", VIFF_FORCEINSTALL, FILE_ATTRIBUTE_READONLY, ~0u, FALSE, 1, 2, VIF_WRITEPROT },
    };
    WCHAR src[MAX_PATH], v2[MAX_PATH], dst[MAX_PATH], tmp[MAX_PATH], name[MAX_PATH];
    static char fresh[4 << 20], old[4 << 20], now[4 << 20];
    CHECK(versioned(in_dir(src, L"src.dll"), 1) && versioned(in_dir(v2, L"v2.dll"), 2), "two versions");
    DWORD nf = slurp(src, fresh, sizeof fresh), n = slurp(v2, old, sizeof old);
    in_dir(dst, L"dst.dll");
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        CHECK(!c[i].dst || (CopyFileW(v2, dst, FALSE) && SetFileAttributesW(dst, c[i].attr | FILE_ATTRIBUTE_ARCHIVE)), "%s", c[i].what);
        HANDLE h = c[i].share == ~0u ? NULL : CreateFileW(dst, GENERIC_READ, c[i].share, NULL, OPEN_EXISTING, 0, NULL);
        HMODULE m = c[i].load ? LoadLibraryExW(dst, NULL, DONT_RESOLVE_DLL_REFERENCES) : NULL;
        CHECK(h != INVALID_HANDLE_VALUE && !m == !c[i].load, "%s", c[i].what);
        UINT len = MAX_PATH;
        wcscpy(name, L"?");
        SetLastError(77);
        DWORD r = VerInstallFileW(c[i].flags, L"src.dll", L"dst.dll", g_dir, g_dir, g_dir, name, &len), e = GetLastError();
        if (h) CloseHandle(h);
        if (m) FreeLibrary(m);
        CHECK(r == c[i].want && e == 77, "%s: %#lx, not %#lx, error %lu", c[i].what, (unsigned long)r, (unsigned long)c[i].want, (unsigned long)e);
        DWORD k = slurp(dst, now, sizeof now);
        if (!c[i].want) CHECK(k == nf && !memcmp(now, fresh, nf), "%s: the new file is not there", c[i].what);
        else CHECK(k == n && !memcmp(now, old, n), "%s: the old file changed", c[i].what);
        CHECK(len == wcslen(name) + 1, "%s: length %u", c[i].what, len);
        if (c[i].want & VIF_TEMPFILE) {
            in_dir(tmp, name);
            CHECK(slurp(tmp, now, sizeof now) == nf && !memcmp(now, fresh, nf), "%s: the new file is not at '%ls'", c[i].what, name);
            CHECK(MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING), "%s: the temporary file into its place", c[i].what);
        } else CHECK(!*name, "%s: a temporary name '%ls'", c[i].what, name);
        SetFileAttributesW(dst, FILE_ATTRIBUTE_NORMAL); DeleteFileW(dst);
    }
    DeleteFileW(src); DeleteFileW(v2);
}
/* the names in full: win26100 sweep212 q1440.lang.VerLanguageNameW.* (the rows cut four at 30 characters, their lengths 33, 35, 47 and 50 fit) */
static void test_languages(void)
{
    static const struct { WORD id; const WCHAR *is; } c[] = {
        { 0x0400, L"Process Default Language" }, { 0x040A, L"Spanish (Spain, Traditional Sort)" }, { 0x0C0A, L"Spanish (Spain, International Sort)" },
        { 0x0425, L"Estonian (Estonia)" }, { 0x081A, L"Serbian (Latin, Serbia and Montenegro (Former))" }, { 0x0009, L"English" }, { 0x0000, L"Language Neutral" },
        { 0x0409, L"English (United States)" }, { 0x0800, NULL }, { 0x0C00, NULL } /* the user's language */, { 0x7FFF, L"Language Neutral" }, { 0x0007, L"German" },
        { 0x0C1A, L"Serbian (Cyrillic, Serbia and Montenegro (Former))" }, { 0x7C1A, L"Serbian" },
        /* not recorded: as before */
        { 0x0407, L"German (Germany)" }, { 0x0421, L"Indonesian (Indonesia)" }, { 0x041A, L"Croatian (Croatia)" }, { 0x001A, L"Croatian" }, { 0x0014, L"Norwegian" },
        { 0x0403, L"Catalan (Catalan)" }, { 0x0405, L"Czech (Czech Republic)" }, { 0x0412, L"Korean (Korea)" }, { 0x0414, L"Norwegian, Bokmal (Norway)" },
        { 0x041F, L"Turkish (Turkey)" }, { 0x0804, L"Chinese (Simplified, PRC)" }, { 0x0404, L"Chinese (Traditional, Taiwan)" } };
    WCHAR w[128], user[128]; char a[128], wa[128];
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLANGUAGE, user, 128) > 1, "the user's language");
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        const WCHAR *is = c[i].is ? c[i].is : user;
        SetLastError(77);
        DWORD n = VerLanguageNameW(c[i].id, w, 128), e = GetLastError();
        CHECK(n == wcslen(is) && !wcscmp(w, is) && e == (c[i].id == 0x0400 ? 0 : 77), "VerLanguageName(%04X): %ls, error %lu", c[i].id, w, (unsigned long)e);
        WideCharToMultiByte(CP_ACP, 0, w, -1, wa, 128, NULL, NULL);
        CHECK(VerLanguageNameA(c[i].id, a, 128) == strlen(a) && !strcmp(a, wa), "VerLanguageNameA(%04X): %s", c[i].id, a);
    }
    CHECK(VerLanguageNameW(0x0409, w, 4) == 3 && !wcscmp(w, L"Eng"), "VerLanguageName cut: %ls", w);
}

/* ---- monitors ---- */
static BOOL monitor(char *name) { DISPLAY_DEVICEA d = { sizeof d }; BOOL ok = EnumDisplayDevicesA("\\\\.\\DISPLAY1", 0, &d, 0); strcpy(name, d.DeviceID); return ok; }
static unsigned long reads(void)   /* read calls of this process so far */
{
    static char b[512];
    HANDLE h = CreateFileA("Z:\\proc\\self\\io", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h);
    b[n] = 0;
    const char *p = strstr(b, "syscr:");
    return p ? strtoul(p + 6, NULL, 10) : 0;
}
static void test_monitor(void)
{
    char id[128], root[MAX_PATH], path[MAX_PATH]; WCHAR w[MAX_PATH]; BYTE e[256];
    GetEnvironmentVariableA("TITANIA_DRM_ROOT", root, MAX_PATH);
    sprintf(path, "Z:%s\\card0-HEADLESS-1\\vrr_capable", root);
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, MAX_PATH);
    CHECK(put(w, "1\n", 2), "vrr_capable");
    CHECK(monitor(id) && strstr(id, "TTA1234"), "the monitor: %s", id);
    unsigned long a = reads();
    for (int i = 0; i < 1000; i++) monitor(id);
    unsigned long b = reads();
    CHECK(a && b - a < 1000, "1000 queries: %lu reads", b - a);
    /* a second later the EDID is read again (two reads), not the variable refresh rate (two more): on a real card that costs a frame */
    Sleep(1100);
    a = reads(); b = reads();
    monitor(id);
    unsigned long d = reads();
    CHECK(d - b - (b - a) == 2, "a query after a second: %lu reads", d - b - (b - a));
    /* the display changes its EDID and stays the same output */
    sprintf(path, "Z:%s\\card0-HEADLESS-1\\edid", root);
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, MAX_PATH);
    CHECK(slurp(w, (char *)e, sizeof e) == 128, "the EDID");
    e[10]++; e[127]--;
    CHECK(put(w, e, 128), "another EDID");
    Sleep(1100);
    CHECK(monitor(id) && strstr(id, "TTA1235"), "the monitor a second after its change: %s", id);
}

int main(int argc, char **argv)
{
    WCHAR t[MAX_PATH];
    if (argc > 1 && !strcmp(argv[1], "monitor")) test_monitor();
    else {
        GetTempPathW(MAX_PATH, t);
        swprintf(g_dir, MAX_PATH, L"%lsiv1440.%lu", t, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(g_dir, NULL);
        in_dir(g_ini, L"a.ini");
        if (argc > 2) {
            int n = atoi(argv[2]); char id[128];
            big_ini(1000);
            for (int i = 0; i < -n; i++) monitor(id);
            for (int i = 0; i < n; i++) { swprintf(t, MAX_PATH, L"value %d", 100 + i); WritePrivateProfileStringW(L"Section 25", L"Setting7", t, g_ini); }
        } else {
            test_bytes(); test_other_writer(); test_cost(); test_hidden_names(); test_install(); test_languages();
        }
        DeleteFileW(g_ini); DeleteFileW(in_dir(t, L"other.ini"));
        CHECK(RemoveDirectoryW(g_dir), "files are left");
    }
    if (g_fail) { printf("TEST_INI_VERSION_1440 FAILED: %d of %d\n", g_fail, g_checks); return 1; }
    printf("TEST_INI_VERSION_1440 OK (%d checks)\n", g_checks);
    return 0;
}
