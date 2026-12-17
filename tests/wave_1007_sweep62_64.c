/* Wave 1007: Win11 26100 parity for Sweep Packs 62 and 64 (tools/win_probe/sweep6{2,4}_oracle.c):
 *   VM (MEM_RESET rounds inward, an empty range is 487; MEM_WRITE_WATCH without MEM_RESERVE works under WoW64),
 *   SDDL (W length estimate), SetEntriesInAcl (old zero-mask ACEs go), CreateWellKnownSid (capability / BUILTIN
 *   types), IP helpers (port 0, inet_ntop WSAEINVAL, ConvertIpv4MaskToLength, loopback LUID), GWLP_ID on a
 *   top-level window, NLS (locale before flags, invariant titlecase, width-folded ligatures and kana), UTF-8
 *   lpUsedDefaultChar, Get{Date,Time}FormatEx LOCALE_NOUSEROVERRIDE, invalid time-zone rules, GetTempFileName,
 *   ExpandEnvironmentStrings "%%", profile errors, GetFullPathName raw length, FindAtomW of a long name.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ VM */
static void test_vm(void)
{
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 4 pages");
    if (!base) return;
    SetLastError(0);
    CHECK(VirtualAlloc(base, 0xFFF, MEM_RESET, PAGE_NOACCESS) == NULL && GetLastError() == 487, "MEM_RESET under a page: inward range empty");
    SetLastError(0);
    CHECK(VirtualAlloc(base + 0x2001, 0x1000, MEM_RESET, PAGE_NOACCESS) == NULL && GetLastError() == 487, "MEM_RESET straddling a page boundary");
    CHECK(VirtualAlloc(base + 0x1001, 0x2FFF, MEM_RESET, PAGE_NOACCESS) != NULL, "MEM_RESET with one whole page inside");
    CHECK(VirtualAlloc(base, 0x4000, MEM_RESET, PAGE_NOACCESS) != NULL, "MEM_RESET page-aligned");
    SetLastError(0);
    CHECK(VirtualAlloc(base, 0x1000, MEM_RESET | MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "MEM_RESET|MEM_COMMIT");

    typedef LONG (WINAPI *nava_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
    nava_t nava = (nava_t)gp("ntdll.dll", "NtAllocateVirtualMemory");
    if (nava) {
        void *p = base + 0x10; SIZE_T sz = 0x1000;
        CHECK(nava(GetCurrentProcess(), &p, 0, &sz, MEM_RESET, PAGE_NOACCESS) == (LONG)0xC0000018, "NtAllocateVirtualMemory MEM_RESET empty: STATUS_CONFLICTING_ADDRESSES");
        p = base; sz = 0x2000;
        CHECK(nava(GetCurrentProcess(), &p, 0, &sz, MEM_RESET, PAGE_NOACCESS) == 0, "NtAllocateVirtualMemory MEM_RESET aligned");
    }
    VirtualFree(base, 0, MEM_RELEASE);

    SetLastError(0);
    void *w = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
#ifdef _WIN64
    CHECK(w == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "x64: MEM_WRITE_WATCH without MEM_RESERVE");
#else
    CHECK(w != NULL, "WoW64: MEM_COMMIT|MEM_WRITE_WATCH at NULL reserves too");
#endif
    if (w) VirtualFree(w, 0, MEM_RELEASE);
    w = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(w != NULL, "MEM_RESERVE|MEM_COMMIT|MEM_WRITE_WATCH");
    if (w) VirtualFree(w, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ security */
static ULONG sddl_w_len(const WCHAR *in, const WCHAR *want)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    WCHAR *s = NULL; ULONG len = 0xdead;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(in, SDDL_REVISION_1, &sd, NULL)) return 0xFFFFFFFF;
    BOOL ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &s, &len);
    if (!ok || wcscmp(s, want)) len = 0xFFFFFFFE;
    else if (LocalSize(s) < (SIZE_T)len * sizeof(WCHAR)) len = 0xFFFFFFFD;   /* a caller copying len characters stays in the block */
    LocalFree(s); LocalFree(sd);
    return len;
}

static void test_security(void)
{
    /* Windows' estimate: the text, one more per ACE, hex rights counted as 10 characters */
    ULONG l;
    CHECK((l = sddl_w_len(L"O:SY", L"O:SY")) == 4, "SDDL W O:SY len %lu", l);
    CHECK((l = sddl_w_len(L"D:(A;;GA;;;WD)", L"D:(A;;GA;;;WD)")) == 15, "SDDL W one ACE len %lu", l);
    CHECK((l = sddl_w_len(L"D:(A;;0x1200a9;;;WD)", L"D:(A;;0x1200a9;;;WD)")) == 23, "SDDL W hex rights len %lu", l);
    {
        PSECURITY_DESCRIPTOR sd = NULL; char *s = NULL; ULONG la = 0;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL) &&
              ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, &la) &&
              la == strlen(s) + 1, "SDDL A length is strlen + 1 (%lu)", la);
        LocalFree(s); LocalFree(sd);
    }

    /* an old ACE with no access mask does not survive SetEntriesInAcl */
    BYTE sid544[SECURITY_MAX_SID_SIZE], sid555[SECURITY_MAX_SID_SIZE];
    PSID s544 = sid544, s555 = sid555;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    InitializeSid(s544, &nt, 2); *GetSidSubAuthority(s544, 0) = 32; *GetSidSubAuthority(s544, 1) = 544;
    InitializeSid(s555, &nt, 2); *GetSidSubAuthority(s555, 0) = 32; *GetSidSubAuthority(s555, 1) = 555;
    BYTE ab[256]; PACL old = (PACL)ab;
    CHECK(InitializeAcl(old, sizeof ab, ACL_REVISION) && AddAccessDeniedAce(old, ACL_REVISION, 0, s555) &&
          AddAccessAllowedAceEx(old, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, GENERIC_READ, s544), "old ACL");
    EXPLICIT_ACCESS_W ea; memset(&ea, 0, sizeof ea);
    ea.grfAccessPermissions = GENERIC_READ; ea.grfAccessMode = SET_ACCESS; ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.TrusteeType = TRUSTEE_IS_ALIAS; ea.Trustee.ptstrName = (LPWSTR)s544;
    PACL na = NULL;
    CHECK(SetEntriesInAclW(1, &ea, old, &na) == ERROR_SUCCESS && na && na->AceCount == 1, "SetEntriesInAcl drops a zero-mask DENY (%u)", na ? na->AceCount : 0);
    LocalFree(na);

    /* well-known SID types the table lacked */
    static const struct { int type; const WCHAR *s; } wk[] = {
        { 92, L"S-1-15-3-9" }, { 88, L"S-1-15-3-4" }, { 108, L"S-1-15-3-11" }, { 111, L"S-1-5-32-581" }, { 118, L"S-1-18-3" },
    };
    for (size_t i = 0; i < sizeof wk / sizeof *wk; i++) {
        BYTE b[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof b; WCHAR *str = NULL;
        BOOL ok = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)wk[i].type, NULL, b, &n) && ConvertSidToStringSidW(b, &str);
        CHECK(ok && !wcscmp(str, wk[i].s), "CreateWellKnownSid(%d) -> %ls", wk[i].type, ok ? str : L"(failed)");
        if (str) LocalFree(str);
    }
    DWORD n = 0;
    SetLastError(0);
    CHECK(!CreateWellKnownSid((WELL_KNOWN_SID_TYPE)92, NULL, NULL, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 16, "type 92 size %lu", n);
}

/* ------------------------------------------------------------------ IP helpers */
static void test_ip(void)
{
    typedef LONG (WINAPI *v6ex_t)(const WCHAR *, void *, ULONG *, USHORT *);
    v6ex_t v6ex = (v6ex_t)gp("ntdll.dll", "RtlIpv6StringToAddressExW");
    if (v6ex) {
        BYTE a[16]; ULONG scope = 0xdead; USHORT port = 0xdead;
        CHECK(v6ex(L"[2001:db8::1]:0", a, &scope, &port) == 0 && port == 0 && scope == 0 && a[0] == 0x20 && a[15] == 1, "[2001:db8::1]:0");
        CHECK(v6ex(L"[2001:db8::1]:65536", a, &scope, &port) == (LONG)0xC000000D, "port 65536");
    }
    BYTE v4[4] = { 1, 2, 3, 4 }; char buf[64];
    memset(buf, 'x', sizeof buf);
    WSASetLastError(0);
    CHECK(inet_ntop(AF_INET, v4, buf, 7) == NULL && WSAGetLastError() == WSAEINVAL && buf[0] == 'x', "inet_ntop short buffer: WSAEINVAL");
    WSASetLastError(0);
    CHECK(inet_ntop(AF_INET, v4, NULL, 64) == NULL && WSAGetLastError() == WSAEINVAL, "inet_ntop NULL buffer");
    CHECK(inet_ntop(AF_INET, v4, buf, 8) == buf && !strcmp(buf, "1.2.3.4"), "inet_ntop fits");
    WSASetLastError(0);
    CHECK(inet_ntop(12345, v4, buf, 64) == NULL && WSAGetLastError() == WSAEAFNOSUPPORT, "inet_ntop bad family");

    UINT8 len = 0xEE;
    CHECK(ConvertIpv4MaskToLength(htonl(0xFF00FF00u), &len) == ERROR_INVALID_PARAMETER && len == 0xEE, "bad mask leaves the length (%u)", len);
    CHECK(ConvertIpv4MaskToLength(htonl(0xFFFFFF00u), &len) == NO_ERROR && len == 24, "/24");

    ULONG sz = 0;
    if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &sz) == ERROR_BUFFER_OVERFLOW && sz) {
        IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)HeapAlloc(GetProcessHeap(), 0, sz);
        if (aa && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, aa, &sz) == NO_ERROR) {
            for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) {
                if (a->IfType != IF_TYPE_SOFTWARE_LOOPBACK) continue;
                CHECK(a->Luid.Value == (24ull << 48), "loopback LUID %llx", (unsigned long long)a->Luid.Value);
                NET_IFINDEX idx = 0;
                CHECK(ConvertInterfaceLuidToIndex(&a->Luid, &idx) == NO_ERROR && idx == a->IfIndex, "loopback LUID -> index %lu", idx);
                NET_LUID back; back.Value = 0;
                CHECK(ConvertInterfaceIndexToLuid(a->IfIndex, &back) == NO_ERROR && back.Value == a->Luid.Value, "loopback index -> LUID");
            }
        }
        HeapFree(GetProcessHeap(), 0, aa);
    }
}

/* ------------------------------------------------------------------ GWLP_ID */
static void test_window_id(void)
{
    HWND top = CreateWindowExW(0, L"STATIC", L"w1007", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(top != NULL, "popup");
    if (!top) return;
    SetLastError(0);
    CHECK(SetWindowLongPtrW(top, GWLP_ID, 0x1234) == 0 && GetLastError() == ERROR_INVALID_MENU_HANDLE, "GWLP_ID non-menu on a top-level window");
    CHECK(GetWindowLongPtrW(top, GWLP_ID) == 0, "GWLP_ID unchanged");
    HMENU m = CreateMenu();
    CHECK(m && SetWindowLongPtrW(top, GWLP_ID, (LONG_PTR)m) == 0 && GetWindowLongPtrW(top, GWLP_ID) == (LONG_PTR)m, "GWLP_ID with a menu");
    SetLastError(0);
    CHECK(SetWindowLongPtrW(top, GWLP_ID, 0) == (LONG_PTR)m && GetWindowLongPtrW(top, GWLP_ID) == 0, "GWLP_ID 0");
    HWND child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 5, 5, top, (HMENU)7, NULL, NULL);
    CHECK(child && SetWindowLongPtrW(child, GWLP_ID, 0x1234) == 7 && GetWindowLongPtrW(child, GWLP_ID) == 0x1234, "GWLP_ID on a child");
    DestroyWindow(top);
    DestroyMenu(m);
}

/* ------------------------------------------------------------------ NLS */
static void test_nls(void)
{
    SetLastError(0);
    CHECK(CompareStringEx(L"x-invalid!", 0x80000000, L"a", 1, L"b", 1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "bad locale before bad flags");
    SetLastError(0);
    CHECK(CompareStringEx(L"en-US", 0x80000000, L"a", 1, L"b", 1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "bad flags");

    WCHAR b[64];
    CHECK(LCMapStringEx(L"", LCMAP_TITLECASE, L"hello wORLD", -1, b, 64, NULL, NULL, 0) == 12 && !wcscmp(b, L"hello wORLD"), "invariant titlecase leaves the text: %ls", b);
    CHECK(LCMapStringEx(L"en-US", LCMAP_TITLECASE, L"hello world", -1, b, 64, NULL, NULL, 0) == 12 && !wcscmp(b, L"Hello World"), "en-US titlecase");

    int r;
    CHECK((r = CompareStringEx(L"tr-TR", NORM_IGNOREWIDTH, L"\xFB01", 1, L"fi", 2, NULL, NULL, 0)) == CSTR_EQUAL, "fi ligature == fi with NORM_IGNOREWIDTH (%d)", r);
    CHECK((r = CompareStringEx(L"en-US", NORM_IGNOREWIDTH, L"x\xFB00y", 3, L"xffy", 4, NULL, NULL, 0)) == CSTR_EQUAL, "ff ligature (%d)", r);
    /* the ligature's letters count as places for the kana width weights after it */
    CHECK((r = CompareStringEx(L"en-US", NORM_IGNOREWIDTH, L"\xFB01\x304B", 2, L"fi\x304B", 3, NULL, NULL, 0)) == CSTR_EQUAL, "fi ligature + kana (%d)", r);
    {
        BYTE k1[64], k2[64];
        int n1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNOREWIDTH, L"\xFB01\x304B", 2, (WCHAR *)k1, sizeof k1, NULL, NULL, 0);
        int n2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNOREWIDTH, L"fi\x304B", 3, (WCHAR *)k2, sizeof k2, NULL, NULL, 0);
        CHECK(n1 > 0 && n1 == n2 && !memcmp(k1, k2, (size_t)n1), "fi ligature + kana sort key (%d, %d)", n1, n2);
    }
    CHECK((r = CompareStringEx(L"tr-TR", NORM_IGNOREWIDTH, L"\x30AB", 1, L"\x304B", 1, NULL, NULL, 0)) == CSTR_LESS_THAN, "katakana < hiragana (%d)", r);
    CHECK((r = CompareStringEx(L"tr-TR", NORM_IGNOREWIDTH, L"\x304B", 1, L"\x30AB", 1, NULL, NULL, 0)) == CSTR_GREATER_THAN, "hiragana > katakana (%d)", r);
    CHECK((r = CompareStringEx(L"en-US", NORM_IGNOREWIDTH | NORM_IGNOREKANATYPE, L"\x30AB", 1, L"\x304B", 1, NULL, NULL, 0)) == CSTR_EQUAL, "kana type ignored (%d)", r);
    CHECK((r = CompareStringEx(L"en-US", NORM_IGNORECASE | NORM_IGNOREWIDTH, L"\xff71", 1, L"\x30a2", 1, NULL, NULL, 0)) == CSTR_EQUAL, "half-width katakana (%d)", r);

    char out[4]; BOOL used = 7;
    SetLastError(0);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"h\xE9llo", -1, out, 2, NULL, &used) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == 7,
          "UTF-8 too small leaves *used (%d)", used);
}

/* ------------------------------------------------------------------ date / time / zone */
static void test_time(void)
{
    SYSTEMTIME st = { 2024, 3, 0, 5, 13, 7, 9, 0 }, bad = st;
    bad.wMonth = 13;
    WCHAR b[128];
    SetLastError(0);
    CHECK(GetDateFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, &st, L"yyyy", b, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "date picture + NOUSEROVERRIDE");
    SetLastError(0);
    CHECK(GetDateFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE | DATE_MONTHDAY, &st, NULL, b, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "DATE_MONTHDAY + NOUSEROVERRIDE");
    SetLastError(0);
    CHECK(GetDateFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, &bad, L"yyyy", b, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "flags before the date");
    SetLastError(0);
    CHECK(GetDateFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE | DATE_MONTHDAY, &st, NULL, NULL, -1, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "flags before the size");
    SetLastError(0);
    CHECK(GetDateFormatEx(L"x-invalid!", LOCALE_NOUSEROVERRIDE, &st, L"yyyy", b, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "locale before flags");
    CHECK(GetDateFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE | DATE_SHORTDATE, &st, NULL, b, 128, NULL) > 0, "NOUSEROVERRIDE with a locale picture");
    CHECK(GetDateFormatEx(L"en-US", 0, &st, L"yyyy", b, 128, NULL) == 5 && !wcscmp(b, L"2024"), "picture without flags");
    char a[32];
    SetLastError(0);
    CHECK(GetDateFormatA(0x409, LOCALE_NOUSEROVERRIDE, &st, "yyyy", a, 32) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "A: picture + NOUSEROVERRIDE");
    SetLastError(0);
    CHECK(GetDateFormatA(0x12345678, LOCALE_NOUSEROVERRIDE, &st, "yyyy", a, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "A: locale before flags (%lu)", GetLastError());

    SetLastError(0);
    CHECK(GetTimeFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, &st, L"HH", b, 128) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "time picture + NOUSEROVERRIDE");
    SetLastError(0);
    CHECK(GetTimeFormatEx(L"x-invalid!", LOCALE_NOUSEROVERRIDE, &st, L"HH", b, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "time: locale first");
    CHECK(GetTimeFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE | TIME_FORCE24HOURFORMAT, &st, NULL, b, 128) > 0, "time: NOUSEROVERRIDE without a picture");
    CHECK(GetTimeFormatEx(L"en-US", 0, &st, L"HH", b, 128) == 3 && !wcscmp(b, L"13"), "time picture");

    /* sweep 64 tz:6: no transition date in the year fails the conversion */
    TIME_ZONE_INFORMATION tz; memset(&tz, 0, sizeof tz);
    tz.Bias = -60; tz.DaylightBias = -60;
    tz.StandardDate.wMonth = 13; tz.StandardDate.wDay = 5; tz.StandardDate.wHour = 3;
    tz.DaylightDate.wMonth = 3; tz.DaylightDate.wDay = 9; tz.DaylightDate.wHour = 2;
    SYSTEMTIME u = { 2010, 3, 4, 18, 19, 1, 27, 660 }, o = { 7 };
    SetLastError(0);
    CHECK(!SystemTimeToTzSpecificLocalTime(&tz, &u, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7, "invalid zone rules");
    SetLastError(0);
    CHECK(!TzSpecificLocalTimeToSystemTime(&tz, &u, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7, "invalid zone rules (to UTC)");
    tz.StandardDate.wMonth = 10; tz.StandardDate.wDay = 5; tz.DaylightDate.wDay = 5;   /* CET */
    CHECK(SystemTimeToTzSpecificLocalTime(&tz, &u, &o) && o.wHour == 20, "valid zone rules: %u", o.wHour);
}

/* ------------------------------------------------------------------ files, environment, profile, atoms */
static void test_files(void)
{
    WCHAR dir[MAX_PATH], tn[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    size_t dl = wcslen(dir);
    CHECK(GetTempFileNameW(dir, L"t64", 1, tn) == 1 && !wcscmp(tn + dl, L"t641.tmp"), "unique 1: %ls", tn + dl);
    CHECK(GetTempFileNameW(dir, L"t64", 0xAB, tn) == 0xAB && !wcscmp(tn + dl, L"t64AB.tmp"), "unique AB: %ls", tn + dl);
    CHECK(GetTempFileNameW(dir, L"t64", 0x12345, tn) == 0x2345 && !wcscmp(tn + dl, L"t642345.tmp"), "unique 0x12345: %ls", tn + dl);
    CHECK(GetTempFileNameW(dir, L"t64", 0xFFFF, tn) == 0xFFFF && !wcscmp(tn + dl, L"t64FFFF.tmp"), "unique FFFF: %ls", tn + dl);
    UINT g = GetTempFileNameW(dir, L"t64", 0, tn);
    CHECK(g && GetFileAttributesW(tn) != INVALID_FILE_ATTRIBUTES, "unique 0 creates %ls", tn);
    if (g) DeleteFileW(tn);

    WCHAR e[64];
    SetEnvironmentVariableW(L"TT64_VAR_B", L"beta");
    CHECK(ExpandEnvironmentStringsW(L"%%TT64_VAR_B%%", e, 64) == 7 && !wcscmp(e, L"%beta%"), "%%%%name%%%%: %ls", e);
    CHECK(ExpandEnvironmentStringsW(L"%%", e, 64) == 3 && !wcscmp(e, L"%%"), "%%%%: %ls", e);
    CHECK(ExpandEnvironmentStringsW(L"%TT64_NOPE%%TT64_VAR_B%", e, 64) == 16 && !wcscmp(e, L"%TT64_NOPE%beta"), "unknown then known: %ls", e);
    SetEnvironmentVariableW(L"TT64_VAR_B", NULL);

    WCHAR fb[32]; LPWSTR fp = NULL;
    memset(fb, 0xCC, sizeof fb);
    CHECK(GetFullPathNameW(L"C:\\a\\..\\..\\..\\b", 5, fb, &fp) == 16 && fb[0] == 0xCCCC, "raw length must fit");
    CHECK(GetFullPathNameW(L"C:\\a\\..\\..\\..\\b", 16, fb, &fp) == 4 && !wcscmp(fb, L"C:\\b") && fp == fb + 3, "fits: %ls", fb);

    /* profile */
    WCHAR ini[MAX_PATH];
    swprintf(ini, MAX_PATH, L"%lsw1007_%lu.ini", dir, GetCurrentProcessId());
    CHECK(WritePrivateProfileStringW(L"alpha", L"key1", L"v1", ini) && WritePrivateProfileStringW(L"alpha", L"key2", L"v2", ini) &&
          WritePrivateProfileStringW(L"bravo", L"k", L"v", ini), "write ini");
    WCHAR pb[64];
    SetLastError(0);
    CHECK(GetPrivateProfileSectionNamesW(NULL, 0, ini) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "section names size 0");
    SetLastError(0);
    CHECK(GetPrivateProfileSectionNamesW(pb, 4, ini) == 2 && GetLastError() == ERROR_MORE_DATA, "section names truncated");
    SetLastError(0);
    CHECK(GetPrivateProfileSectionNamesW(pb, 64, ini) == 12 && GetLastError() == 0 && !wcscmp(pb, L"alpha"), "section names fit");
    char pa[8];
    SetLastError(0);
    CHECK(GetPrivateProfileSectionNamesA(pa, 0, "w1007_none.ini") == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "A: section names size 0");
    SetLastError(0);
    CHECK(GetPrivateProfileStringW(L"alpha", NULL, L"def", pb, 8, ini) == 6 && GetLastError() == ERROR_MORE_DATA, "key list truncated");
    SetLastError(0);
    CHECK(GetPrivateProfileStringW(L"nosuch", NULL, L"def  ", pb, 3, ini) == 2 && GetLastError() == ERROR_FILE_NOT_FOUND && !wcscmp(pb, L"de"),
          "missing section, no key: the default (%ls)", pb);
    SetLastError(0);
    CHECK(GetPrivateProfileStringW(L"nosuch", NULL, L"def", pb, 64, ini) == 3 && GetLastError() == ERROR_FILE_NOT_FOUND && !wcscmp(pb, L"def"),
          "missing section, no key, room");
    CHECK(GetPrivateProfileStringW(L"alpha", L"key1", L"def", pb, 64, ini) == 2 && !wcscmp(pb, L"v1"), "a key");
    DeleteFileW(ini);

    /* atoms: a name too long to add is not found locally, invalid globally */
    WCHAR big[257];
    for (int i = 0; i < 256; i++) big[i] = L'a' + i % 26;
    big[256] = 0;
    SetLastError(0);
    CHECK(FindAtomW(big) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "FindAtomW(256 chars)");
    SetLastError(0);
    CHECK(AddAtomW(big) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "AddAtomW(256 chars)");
    SetLastError(0);
    CHECK(GlobalFindAtomW(big) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GlobalFindAtomW(256 chars)");
    big[255] = 0;
    ATOM at = AddAtomW(big);
    CHECK(at && FindAtomW(big) == at, "255 characters is fine");
    if (at) DeleteAtom(at);
}

int main(void)
{
    test_vm();
    test_security();
    test_ip();
    test_window_id();
    test_nls();
    test_time();
    test_files();
    if (g_fail) { printf("WAVE_1007 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1007 OK\n");
    return 0;
}
