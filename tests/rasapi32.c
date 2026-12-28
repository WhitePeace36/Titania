/* rasapi32: the RAS client of a machine without dial-up/VPN connections (src/rasapi32.cpp). Loaded with LoadLibrary as
 * .NET's P/Invoke does: the .NET Framework's proxy detection (WebRequest.DefaultWebProxy, GetSystemWebProxy) calls
 * RasEnumConnectionsW with its own RASCONN (ras.h of WINVER 0x400) and RasConnectionNotificationW on
 * INVALID_HANDLE_VALUE; without the DLL every .NET HTTP request failed with "Error creating the Web Proxy specified in
 * the 'system.net/defaultProxy' configuration section" (Plutonium's launcher, topic 214).
 * The dial, phonebook, error string and Autodial functions are imported statically (librasapi32), as old dialers and
 * MFC/Delphi "connect" code do: before review 214 M1 they were loader stubs that returned 0 (ERROR_SUCCESS with
 * unwritten outputs) and on i386 did not pop their stdcall arguments. */
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#include <stddef.h>
#include <stdio.h>

#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* .NET's System.Net.UnsafeNclNativeMethods.RasHelper.RASCONN: Pack = 4, CharSet.Auto, the WINVER 0x400 fields */
#pragma pack(push, 4)
typedef struct { DWORD dwSize; HANDLE hrasconn; WCHAR szEntryName[RAS_MaxEntryName + 1], szDeviceType[RAS_MaxDeviceType + 1],
    szDeviceName[RAS_MaxDeviceName + 1]; } NETRASCONN;
#pragma pack(pop)
#define UP4(n) (((n) + 3) & ~(size_t)3)

typedef DWORD (WINAPI *enumconnw)(RASCONNW *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumconna)(RASCONNA *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumentw)(const WCHAR *, const WCHAR *, RASENTRYNAMEW *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumenta)(const char *, const char *, RASENTRYNAMEA *, DWORD *, DWORD *);
typedef DWORD (WINAPI *statusw)(HRASCONN, RASCONNSTATUSW *);
typedef DWORD (WINAPI *hangup)(HRASCONN);
typedef DWORD (WINAPI *notify)(HRASCONN, HANDLE, DWORD);

/* ---- the phonebook (topic claude-rasapi): files in the test prefix only (C:\ProgramData, %APPDATA%) ---- */
static WCHAR test_dir[MAX_PATH], empty_book[MAX_PATH], all_book[MAX_PATH], user_book[MAX_PATH];
static const WCHAR *const test_names[] = { L"TT VPN", L"TT VPN 2", L"TT User", L"New entry", L"TT Clone" };
#define PW_HANDLE L"****************"
#ifndef RASNP_Ipv6
#define RASNP_Ipv6 0x8
#endif
#define CM_ALL (RASCM_UserName | RASCM_Password | RASCM_Domain)
#define RAS_FN(type, name) __typeof__(type) name = (__typeof__(type))(void *)GetProcAddress(GetModuleHandleW(L"rasapi32.dll"), #name)

static void path_in(WCHAR *out, const WCHAR *dir, const WCHAR *file) { lstrcpyW(out, dir); lstrcatW(out, L"\\"); lstrcatW(out, file); }
static void write_file(const WCHAR *path, const void *data, DWORD n)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, data, n, &w, NULL) && w == n, "write %ls: %lu", path, GetLastError());
    CloseHandle(f);
}
/* the file's bytes, NUL-terminated (malloc'd; NULL when missing) */
static char *read_file(const WCHAR *path, DWORD *n)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD size = GetFileSize(f, NULL), got = 0;
    char *b = malloc(size + 1);
    ReadFile(f, b, size, &got, NULL);
    CloseHandle(f);
    b[got] = 0;
    if (n) *n = got;
    return b;
}
static int file_has(const WCHAR *path, const char *what)
{
    DWORD n = 0;
    char *b = read_file(path, &n);
    int found = 0;
    for (DWORD i = 0; b && !found && i + strlen(what) <= n; i++) found = !memcmp(b + i, what, strlen(what));
    free(b);
    return found;
}
static void setup(void)
{
    WCHAR pd[MAX_PATH], ad[MAX_PATH];
    CHECK(GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH) && GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH), "environment");
    path_in(test_dir, pd, L"titania-rasapi-test");
    CreateDirectoryW(test_dir, NULL);
    path_in(empty_book, test_dir, L"empty.pbk");
    write_file(empty_book, "", 0);
    path_in(all_book, pd, L"Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk");
    path_in(user_book, ad, L"Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk");
    /* entries an interrupted run left in the system phonebooks (removed through the API, never a file outside the prefix) */
    for (unsigned i = 0; i < sizeof test_names / sizeof *test_names; i++)
        while (RasDeleteEntryW(NULL, test_names[i]) == 0) {}
}
static void cleanup(void)
{
    static const WCHAR *const files[] = { L"empty.pbk", L"custom.pbk", L"rel.pbk", L"keep.pbk", L"bad.pbk", L"huge.pbk", L"xproc.pbk", L"acp.pbk",
                                          L"auth.pbk", L"ro.pbk", L"long.pbk", L"big.pbk" };
    for (unsigned i = 0; i < sizeof test_names / sizeof *test_names; i++)
        while (RasDeleteEntryW(NULL, test_names[i]) == 0) {}
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
        WCHAR p[MAX_PATH];
        path_in(p, test_dir, files[i]);
        SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);   /* ro.pbk after a failed run */
        DeleteFileW(p);
    }
    CreateDirectoryW(test_dir, NULL);
    RemoveDirectoryW(test_dir);
}

/* the newest RASENTRY (0x603) is past mingw's ras.h (0x501): its size and the 0x600 IPv4 metric by offset */
static DWORD newest_size(void)
{
    DWORD cb = 0;
    RasGetEntryPropertiesW(NULL, NULL, NULL, &cb, NULL, NULL);
    return cb;
}
#define V4METRIC(e) (*(DWORD *)((BYTE *)(e) + sizeof(RASENTRYW) + 32))

static void test_entries(void)
{
    DWORD r, cb, n, big = newest_size();
    CHECK(big > sizeof(RASENTRYW) + 40, "newest RASENTRYW size %lu", big);
    BYTE *buf = calloc(1, big + 1024);
    RASENTRYW *e = (RASENTRYW *)buf;
    e->dwSize = big; cb = big;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", e, &cb, NULL, NULL)) == 0, "default entry, newest: %lu", r);
    /* a VPN entry with two alternate numbers after the structure */
    e->dwType = RASET_Vpn;
    lstrcpyW(e->szDeviceType, L"vpn");
    lstrcpyW(e->szDeviceName, L"WAN Miniport (PPTP)");
    lstrcpyW(e->szLocalPhoneNumber, L"vpn.example.com");
    e->dwfOptions = RASEO_RequireMsCHAP2 | RASEO_RequireDataEncryption | RASEO_RemoteDefaultGateway | RASEO_SpecificIpAddr |
                    RASEO_ShowDialingProgress | RASEO_RequireEncryptedPw;
    e->dwfOptions2 = RASEO2_ReconnectIfDropped | RASEO2_DontNegotiateMultilink;
    e->ipaddr.a = 10; e->ipaddr.b = 1; e->ipaddr.c = 2; e->ipaddr.d = 3;
    e->ipaddrDns.a = 8; e->ipaddrDns.b = 8; e->ipaddrDns.c = 4; e->ipaddrDns.d = 4;
    e->dwVpnStrategy = VS_L2tpOnly;
    e->dwRedialCount = 5;
    e->dwIdleDisconnectSeconds = 300;
    e->dwEncryptionType = ET_Require;
    e->dwfNetProtocols = RASNP_Ip;
    lstrcpyW(e->szDnsSuffix, L"corp.example");
    V4METRIC(e) = 25;
    memcpy(buf + big, L"alt1\0alt2\0", 11 * sizeof(WCHAR));
    e->dwAlternateOffset = big;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT VPN", e, big + 11 * sizeof(WCHAR), NULL, 0)) == 0, "create TT VPN: %lu", r);
    e->dwAlternateOffset = big + 1000;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT Bad", e, big + 11 * sizeof(WCHAR), NULL, 0)) == ERROR_INVALID_PARAMETER, "alternates outside the buffer: %lu", r);
    e->dwAlternateOffset = 0; e->dwType = 9;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT Bad", e, big, NULL, 0)) == ERROR_INVALID_PARAMETER, "bad dwType: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"\x01" L"ctl", e, big, NULL, 0)) == ERROR_INVALID_NAME, "control character in the name: %lu", r);

    /* read back: size query, then every field */
    DWORD altb = 11 * sizeof(WCHAR);
    cb = 0;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT VPN", NULL, &cb, NULL, NULL)) == ERROR_BUFFER_TOO_SMALL && cb == big + altb, "size query: %lu cb %lu", r, cb);
    memset(buf, 0xCC, big + 1024);
    e->dwSize = big; cb = big + altb - 2;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT VPN", e, &cb, NULL, NULL)) == ERROR_BUFFER_TOO_SMALL && cb == big + altb, "small buffer: %lu cb %lu", r, cb);
    cb = big + 1024;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"tt vpn", e, &cb, NULL, NULL)) == 0 && cb == big + altb, "get (other case): %lu cb %lu", r, cb);
    CHECK(e->dwType == RASET_Vpn && !lstrcmpW(e->szDeviceType, L"vpn") && !lstrcmpW(e->szDeviceName, L"WAN Miniport (PPTP)") &&
          !lstrcmpW(e->szLocalPhoneNumber, L"vpn.example.com"), "device and number: %lu %ls %ls %ls", e->dwType, e->szDeviceType, e->szDeviceName, e->szLocalPhoneNumber);
    DWORD want = RASEO_RequireMsCHAP2 | RASEO_RequireDataEncryption | RASEO_RemoteDefaultGateway | RASEO_SpecificIpAddr |
                 RASEO_ShowDialingProgress | RASEO_RequireEncryptedPw | RASEO_RequireMsEncryptedPw;   /* MS-CHAPv2 only: Microsoft's scheme */
    CHECK(e->dwfOptions == want, "options %lx want %lx", e->dwfOptions, want);
    CHECK((e->dwfOptions2 & (RASEO2_ReconnectIfDropped | RASEO2_DontNegotiateMultilink)) == (RASEO2_ReconnectIfDropped | RASEO2_DontNegotiateMultilink),
          "options2 %lx", e->dwfOptions2);
    CHECK(e->ipaddr.a == 10 && e->ipaddr.d == 3 && e->ipaddrDns.a == 8 && e->ipaddrDns.c == 4, "addresses");
    CHECK(e->dwVpnStrategy == VS_L2tpOnly && e->dwRedialCount == 5 && e->dwIdleDisconnectSeconds == 300 && e->dwEncryptionType == ET_Require &&
          e->dwfNetProtocols == RASNP_Ip && !lstrcmpW(e->szDnsSuffix, L"corp.example") && V4METRIC(e) == 25 && e->dwSubEntries == 1,
          "numbers: strat %lu redial %lu idle %lu enc %lu net %lx metric %lu subs %lu", e->dwVpnStrategy, e->dwRedialCount,
          e->dwIdleDisconnectSeconds, e->dwEncryptionType, e->dwfNetProtocols, V4METRIC(e), e->dwSubEntries);
    static const BYTE zero[16];
    CHECK(memcmp(&e->guidId, zero, 16) != 0, "the entry has a GUID");
    CHECK(e->dwAlternateOffset == big && !memcmp(buf + big, L"alt1\0alt2\0", altb) && buf[big + altb] == 0xCC, "alternates");
    /* an old ras.h (0x400): only its part, the alternates right after it */
    memset(buf, 0xCC, big + 1024);
    DWORD s400 = UP4(offsetof(RASENTRYW, dwSubEntries));
    e->dwSize = s400; cb = big;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT VPN", e, &cb, NULL, NULL)) == 0 && cb == s400 + altb && e->dwAlternateOffset == s400 &&
          (e->dwfOptions & RASEO_RequireDataEncryption) && buf[s400 + altb] == 0xCC, "0x400 size: %lu cb %lu", r, cb);
    RASENTRYA *ea = (RASENTRYA *)buf;
    ea->dwSize = sizeof(RASENTRYA); cb = big;
    CHECK((r = RasGetEntryPropertiesA(NULL, "TT VPN", ea, &cb, NULL, NULL)) == 0 && !strcmp(ea->szLocalPhoneNumber, "vpn.example.com") &&
          !strcmp(ea->szDeviceName, "WAN Miniport (PPTP)") && !strcmp((char *)buf + ea->dwAlternateOffset, "alt1"), "get A: %lu", r);

    /* enumeration: both system phonebooks, every size */
    RASENTRYNAMEW names[4];
    cb = 0; n = 0;
    CHECK((r = RasEnumEntriesW(NULL, NULL, NULL, &cb, &n)) == ERROR_BUFFER_TOO_SMALL && n == 1 && cb == sizeof(RASENTRYNAMEW), "enum size query: %lu n %lu cb %lu", r, n, cb);
    names[0].dwSize = sizeof(RASENTRYNAMEW); cb = sizeof names;
    CHECK((r = RasEnumEntriesW(NULL, NULL, names, &cb, &n)) == 0 && n == 1 && cb == sizeof(RASENTRYNAMEW) && !lstrcmpW(names[0].szEntryName, L"TT VPN") &&
          names[0].dwFlags == REN_AllUsers && !lstrcmpiW(names[0].szPhonebookPath, all_book), "enum: %lu n %lu %ls %lu %ls", r, n, names[0].szEntryName, names[0].dwFlags, names[0].szPhonebookPath);
    names[0].dwSize = UP4(offsetof(RASENTRYNAMEW, dwFlags)); cb = sizeof names;
    CHECK((r = RasEnumEntriesW(NULL, NULL, names, &cb, &n)) == 0 && n == 1 && cb == UP4(offsetof(RASENTRYNAMEW, dwFlags)), "enum, 0x401 size: %lu cb %lu", r, cb);
    RASENTRYNAMEA namesa[2];
    namesa[0].dwSize = sizeof(RASENTRYNAMEA); cb = sizeof namesa;
    CHECK((r = RasEnumEntriesA(NULL, NULL, namesa, &cb, &n)) == 0 && n == 1 && !strcmp(namesa[0].szEntryName, "TT VPN"), "enum A: %lu", r);
    names[0].dwSize = sizeof(RASENTRYNAMEW); cb = 10; n = 0;
    CHECK((r = RasEnumEntriesW(NULL, NULL, names, &cb, &n)) == ERROR_BUFFER_TOO_SMALL && cb == sizeof(RASENTRYNAMEW) && n == 1, "enum, small buffer: %lu", r);
    CHECK((r = RasEnumEntriesW(NULL, all_book, names, NULL, &n)) == ERROR_INVALID_PARAMETER, "enum, NULL lpcb: %lu", r);
    CHECK((r = RasValidateEntryNameW(NULL, L"TT VPN")) == ERROR_ALREADY_EXISTS, "validate an existing name: %lu", r);
    CHECK((r = RasValidateEntryNameA(NULL, "tt vpn")) == ERROR_ALREADY_EXISTS, "validate A, other case: %lu", r);
    CHECK((r = RasValidateEntryNameW(all_book, L"TT Free")) == 0, "validate a free name in the named book: %lu", r);

    /* the file: Windows' format, the number, no secret */
    CHECK(file_has(all_book, "[TT VPN]\r\nEncoding=1\r\n") && file_has(all_book, "PhoneNumber=vpn.example.com") &&
          file_has(all_book, "DialParamsUID=") && file_has(all_book, "MEDIA=") && file_has(all_book, "DEVICE=vpn") &&
          file_has(all_book, "IpAddress=10.1.2.3") && file_has(all_book, "VpnStrategy=3"), "rasphone.pbk content");

    /* change: no alternates any more, another number */
    e->dwSize = big; cb = big + 1024;
    RasGetEntryPropertiesW(NULL, L"TT VPN", e, &cb, NULL, NULL);
    e->dwAlternateOffset = 0;
    lstrcpyW(e->szLocalPhoneNumber, L"vpn2.example.com");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT VPN", e, big, NULL, 0)) == 0, "change: %lu", r);
    cb = big + 1024;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT VPN", e, &cb, NULL, NULL) == 0 && cb == big && e->dwAlternateOffset == 0 &&
          !lstrcmpW(e->szLocalPhoneNumber, L"vpn2.example.com"), "changed: cb %lu alt %lu", cb, e->dwAlternateOffset);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, BOOL *), RasQueryRedialOnLinkFailure);
    BOOL redial = FALSE;
    CHECK(RasQueryRedialOnLinkFailure && RasQueryRedialOnLinkFailure(NULL, L"TT VPN", &redial) == 0 && redial, "redial on link failure");

    /* dial: the entry is found, there is no device */
    RASDIALPARAMSW dp = { sizeof dp };
    lstrcpyW(dp.szEntryName, L"TT VPN");
    HRASCONN h = (HRASCONN)1;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_PORT_NOT_AVAILABLE && h == NULL, "dial an existing entry: %lu", r);

    /* an X.25 entry from an old ras.h (0x400): no dwType (from the device type), still a GUID */
    memset(buf, 0, big);
    e->dwSize = s400; cb = big;
    RasGetEntryPropertiesW(NULL, NULL, e, &cb, NULL, NULL);
    lstrcpyW(e->szDeviceType, L"x25"); lstrcpyW(e->szDeviceName, L"PAD"); lstrcpyW(e->szX25Address, L"31341234");
    lstrcpyW(e->szX25UserData, L"ud");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", e, s400, NULL, 0)) == 0, "create from a 0x400 RASENTRY: %lu", r);
    memset(buf, 0, big);
    e->dwSize = big; cb = big;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL) == 0 && e->dwType == RASET_Phone && !lstrcmpW(e->szX25Address, L"31341234") &&
          !lstrcmpW(e->szX25UserData, L"ud") && memcmp(&e->guidId, zero, 16) && (e->dwfNetProtocols & RASNP_Ip), "X.25 entry: type %lu %ls", e->dwType, e->szX25Address);
    CHECK(RasDeleteEntryW(NULL, L"TT User") == 0, "delete the X.25 entry");
    free(buf);
}

/* every documented option flag round-trips; AuthRestrictions as Windows writes it; an older RASENTRY changes only its
 * part (review: M2, M4, L1); a bad lpRasEntry is ERROR_BUFFER_INVALID (L6) */
static void test_options(void)
{
    DWORD r, cb, big = newest_size();
    BYTE *buf = calloc(1, big + 64);
    RASENTRYW *e = (RASENTRYW *)buf;
    const DWORD pw_bits = RASEO_RequireEncryptedPw | RASEO_RequireMsEncryptedPw;
    for (int pass = 0; pass < 2; pass++) {
        e->dwSize = big; cb = big;
        RasGetEntryPropertiesW(NULL, NULL, e, &cb, NULL, NULL);
        e->dwType = RASET_Vpn;
        lstrcpyW(e->szDeviceType, L"vpn");
        e->dwfOptions = pass ? 0 : ~pw_bits;   /* the password-scheme flags follow from the protocols (below) */
        e->dwfOptions2 = pass ? 0 : 0xFFFFFFFF;
        e->dwEncryptionType = pass ? ET_None : ET_Require;
        CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", e, big, NULL, 0)) == 0, "flags pass %d: %lu", pass, r);
        DWORD o1 = e->dwfOptions, o2 = e->dwfOptions2;
        memset(buf, 0, big); e->dwSize = big; cb = big;
        CHECK(RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL) == 0 && e->dwfOptions == o1 && e->dwfOptions2 == o2,
              "flags pass %d: %lx/%lx want %lx/%lx", pass, e->dwfOptions, e->dwfOptions2, o1, o2);
    }
    CHECK(file_has(all_book, "AuthRestrictions=0\r\n") && file_has(all_book, "IpDnsFlags=0\r\n") && file_has(all_book, "Ipv6Assign=1\r\n"),
          "Windows' keys for the flags");
    /* the password schemes: Windows' bit patterns */
    static const struct { DWORD eo; const char *ar; } schemes[] = {
        { RASEO_RequireEncryptedPw, "AuthRestrictions=608\r\n" }, { RASEO_RequireMsEncryptedPw, "AuthRestrictions=576\r\n" },
        { RASEO_RequireMsCHAP2, "AuthRestrictions=512\r\n" }, { RASEO_RequireEAP, "AuthRestrictions=128\r\n" },
        { RASEO_RequirePAP | RASEO_RequireSPAP | RASEO_RequireCHAP | RASEO_RequireMsCHAP | RASEO_RequireMsCHAP2, "AuthRestrictions=632\r\n" },
    };
    for (unsigned i = 0; i < sizeof schemes / sizeof *schemes; i++) {
        e->dwfOptions = schemes[i].eo;
        CHECK(RasSetEntryPropertiesW(NULL, L"TT User", e, big, NULL, 0) == 0 && file_has(all_book, schemes[i].ar), "%s", schemes[i].ar);
    }
    /* an older RASENTRY (0x400) keeps what it has no field or flag for: type, IPv6, maximum encryption, MS-CHAPv2 */
    e->dwType = RASET_Direct; e->dwEncryptionType = ET_RequireMax; e->dwfNetProtocols = RASNP_Ip | RASNP_Ipv6;
    e->dwfOptions = RASEO_RequireMsCHAP2 | RASEO_RequireDataEncryption; e->dwfOptions2 = RASEO2_ReconnectIfDropped;
    CHECK(RasSetEntryPropertiesW(NULL, L"TT User", e, big, NULL, 0) == 0, "the newest entry");
    DWORD s400 = UP4(offsetof(RASENTRYW, dwSubEntries));
    memset(buf, 0, big); e->dwSize = s400; cb = big;
    RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL);
    lstrcpyW(e->szLocalPhoneNumber, L"5554000");
    e->dwfOptions &= ~(DWORD)RASEO_SwCompression;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", e, s400, NULL, 0)) == 0, "change through 0x400: %lu", r);
    memset(buf, 0, big); e->dwSize = big; cb = big;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL) == 0 && e->dwType == RASET_Direct && e->dwEncryptionType == ET_RequireMax &&
          e->dwfNetProtocols == (RASNP_Ip | RASNP_Ipv6) && (e->dwfOptions & RASEO_RequireMsCHAP2) && !(e->dwfOptions & RASEO_SwCompression) &&
          e->dwfOptions2 == RASEO2_ReconnectIfDropped && !lstrcmpW(e->szLocalPhoneNumber, L"5554000"),
          "kept: type %lu enc %lu net %lx opt %lx opt2 %lx", e->dwType, e->dwEncryptionType, e->dwfNetProtocols, e->dwfOptions, e->dwfOptions2);
    /* re-review 3: an older RASENTRY that clears a password-scheme flag clears it for good (not back from the protocols) */
    for (int which = 0; which < 2; which++) {
        e->dwSize = big; e->dwfOptions = RASEO_RequireMsCHAP2;   /* 512: both flags */
        CHECK(RasSetEntryPropertiesW(NULL, L"TT User", e, big, NULL, 0) == 0, "MS-CHAPv2 only");
        memset(buf, 0, big); e->dwSize = s400; cb = big;
        RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL);
        CHECK((e->dwfOptions & pw_bits) == pw_bits, "0x400 sees both flags: %lx", e->dwfOptions);
        e->dwfOptions &= ~(DWORD)(which ? RASEO_RequireMsEncryptedPw : pw_bits);
        CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", e, s400, NULL, 0)) == 0, "clear through 0x400: %lu", r);
        memset(buf, 0, big); e->dwSize = big; cb = big;
        RasGetEntryPropertiesW(NULL, L"TT User", e, &cb, NULL, NULL);
        CHECK((e->dwfOptions & pw_bits) == (which ? RASEO_RequireEncryptedPw : 0), "cleared %d: %lx", which, e->dwfOptions);
    }
    /* a bad RASENTRY address */
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", (RASENTRYW *)(ULONG_PTR)8, big, NULL, 0)) == ERROR_BUFFER_INVALID, "set, bad lpRasEntry: %lu", r);
    cb = big;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT User", (RASENTRYW *)(ULONG_PTR)8, &cb, NULL, NULL)) == ERROR_BUFFER_INVALID, "get, bad lpRasEntry: %lu", r);
    CHECK(RasDeleteEntryW(NULL, L"TT User") == 0, "delete TT User");
    free(buf);
}

static void test_credentials(void)
{
    DWORD r;
    RASCREDENTIALSW c = { sizeof c };
    c.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    lstrcpyW(c.szUserName, L"bob"); lstrcpyW(c.szPassword, L"Secr3tPW"); lstrcpyW(c.szDomain, L"CORP");
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, FALSE)) == 0, "set credentials: %lu", r);
    memset(&c, 0x55, sizeof c); c.dwSize = sizeof c; c.dwMask = CM_ALL;
    CHECK((r = RasGetCredentialsW(NULL, L"TT VPN", &c)) == 0 && c.dwMask == (RASCM_UserName | RASCM_Password | RASCM_Domain) &&
          !lstrcmpW(c.szUserName, L"bob") && !lstrcmpW(c.szDomain, L"CORP") && !lstrcmpW(c.szPassword, PW_HANDLE),
          "get credentials: %lu mask %lx %ls %ls %ls", r, c.dwMask, c.szUserName, c.szDomain, c.szPassword);
    CHECK(!file_has(all_book, "Secr3tPW") && !file_has(user_book, "Secr3tPW"), "no password in a phonebook");
    memset(&c, 0x55, sizeof c); c.dwSize = sizeof c; c.dwMask = RASCM_UserName;   /* review L6: only what dwMask asks */
    CHECK((r = RasGetCredentialsW(NULL, L"TT VPN", &c)) == 0 && c.dwMask == RASCM_UserName && !lstrcmpW(c.szUserName, L"bob") &&
          !c.szDomain[0] && !c.szPassword[0], "the user name only: %lu mask %lx", r, c.dwMask);
    c.dwMask = 0;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && c.dwMask == 0 && !c.szUserName[0], "nothing asked: mask %lx", c.dwMask);
    HKEY k;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SECURITY\\Runtime\\Ras", 0, KEY_READ, &k) != 0, "the secrets are out of programs' reach");
    /* review M1: a line break in a phonebook string must not add an entry sharing TT VPN's DialParamsUID (whose
     * deletion would take TT VPN's credentials along) */
    char *pb = read_file(all_book, NULL), *uid = pb ? strstr(pb, "DialParamsUID=") : NULL;
    WCHAR evil[RAS_MaxPhoneNumber + 1] = L"1\r\n[Evil]\r\nDialParamsUID=";
    for (int i = 0, at = lstrlenW(evil); uid && uid[14 + i] >= '0' && uid[14 + i] <= '9' && i < 10; i++, at++) { evil[at] = (WCHAR)uid[14 + i]; evil[at + 1] = 0; }
    free(pb);
    CHECK(uid != NULL, "TT VPN's DialParamsUID");
    BYTE eb[sizeof(RASENTRYW) + 16];
    RASENTRYW *ev = (RASENTRYW *)eb;
    memset(eb, 0, sizeof eb); ev->dwSize = sizeof *ev; DWORD ecb = sizeof *ev;
    RasGetEntryPropertiesW(NULL, L"", ev, &ecb, NULL, NULL);
    lstrcpyW(ev->szLocalPhoneNumber, evil);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", ev, sizeof *ev, NULL, 0)) == ERROR_INVALID_PARAMETER, "a line break in the number: %lu", r);
    CHECK(RasValidateEntryNameW(NULL, L"Evil") == 0 && RasValidateEntryNameW(NULL, L"TT User") == 0 && !file_has(all_book, "[Evil]"), "no entry added");
    CHECK((r = RasDeleteEntryW(NULL, L"Evil")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "nothing to delete: %lu", r);
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && !lstrcmpW(c.szUserName, L"bob"), "TT VPN's credentials stay: %ls", c.szUserName);
    lstrcpyW(ev->szLocalPhoneNumber, L"5550000"); lstrcpyW(ev->szDeviceName, L"x\ty");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", ev, sizeof *ev, NULL, 0)) == ERROR_INVALID_PARAMETER, "a tab in the device name: %lu", r);
    ev->szDeviceName[0] = 0; lstrcpyW(ev->szAutodialDll, L"a\nb");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", ev, sizeof *ev, NULL, 0)) == ERROR_INVALID_PARAMETER, "a line break in a DLL name: %lu", r);
    ev->szAutodialDll[0] = 0;
    memcpy(eb + sizeof *ev, L"9\n[X]\0", 7 * sizeof(WCHAR));
    ev->dwAlternateOffset = sizeof *ev;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", ev, sizeof eb, NULL, 0)) == ERROR_INVALID_PARAMETER, "a line break in an alternate: %lu", r);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, RASSUBENTRYW *, DWORD, BYTE *, DWORD), RasSetSubEntryPropertiesW);
    RASSUBENTRYW sub = { sizeof sub };
    lstrcpyW(sub.szDeviceType, L"modem"); lstrcpyW(sub.szLocalPhoneNumber, L"1\r\n[Evil]");
    CHECK((r = RasSetSubEntryPropertiesW(NULL, L"TT VPN", 2, &sub, sizeof sub, NULL, 0)) == ERROR_INVALID_PARAMETER, "a line break in a subentry: %lu", r);
    RASENTRYA ea = { sizeof ea };
    ecb = sizeof ea;
    RasGetEntryPropertiesA(NULL, "", &ea, &ecb, NULL, NULL);
    strcpy(ea.szLocalPhoneNumber, "1\r\n[Evil]");
    CHECK((r = RasSetEntryPropertiesA(NULL, "TT User", &ea, sizeof ea, NULL, 0)) == ERROR_INVALID_PARAMETER, "A: a line break in the number: %lu", r);
    /* the handle keeps the saved password; clearing removes it */
    c.dwMask = RASCM_Password; lstrcpyW(c.szPassword, PW_HANDLE);
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, FALSE)) == 0, "set the password handle: %lu", r);
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && (c.dwMask & RASCM_Password), "still saved: mask %lx", c.dwMask);
    c.dwMask = RASCM_Password;
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, TRUE)) == 0, "clear the password: %lu", r);
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && c.dwMask == (RASCM_UserName | RASCM_Domain) && !c.szPassword[0], "cleared: mask %lx", c.dwMask);
    RASCREDENTIALSA ca = { sizeof ca };
    ca.dwMask = RASCM_Password; strcpy(ca.szPassword, "An0ther");
    CHECK((r = RasSetCredentialsA(NULL, "TT VPN", &ca, FALSE)) == 0, "set credentials A: %lu", r);
    ca.dwMask = CM_ALL;
    CHECK((r = RasGetCredentialsA(NULL, "TT VPN", &ca)) == 0 && !strcmp(ca.szUserName, "bob") && !strcmp(ca.szPassword, "****************") &&
          (ca.dwMask & RASCM_Password), "get credentials A: %lu %s", r, ca.szUserName);
    /* every user's (default) credentials and the pre-shared key are separate */
    c.dwMask = RASCM_DefaultCreds | RASCM_UserName; lstrcpyW(c.szUserName, L"alice");
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, FALSE)) == 0, "set default credentials: %lu", r);
    c.dwMask = RASCM_DefaultCreds | RASCM_UserName;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && !lstrcmpW(c.szUserName, L"alice") && (c.dwMask & RASCM_DefaultCreds), "default: %ls", c.szUserName);
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && !lstrcmpW(c.szUserName, L"bob"), "the user's: %ls", c.szUserName);
    c.dwMask = RASCM_PreSharedKey; lstrcpyW(c.szPassword, L"psk123");
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, FALSE)) == 0, "set PSK: %lu", r);
    c.dwMask = RASCM_PreSharedKey;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && c.dwMask == RASCM_PreSharedKey && !lstrcmpW(c.szPassword, PW_HANDLE), "PSK: mask %lx", c.dwMask);
    CHECK(!file_has(all_book, "psk123"), "no key in the phonebook");
    /* failures */
    CHECK((r = RasGetCredentialsW(NULL, L"TT Missing", &c)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "missing entry: %lu", r);
    CHECK((r = RasSetCredentialsW(NULL, L"TT Missing", &c, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set, missing entry: %lu", r);
    c.dwMask = RASCM_ServerPreSharedKey;
    CHECK((r = RasSetCredentialsW(NULL, L"TT VPN", &c, FALSE)) == ERROR_INVALID_PARAMETER, "server key: %lu", r);
    c.dwSize = sizeof c + 4;
    CHECK((r = RasGetCredentialsW(NULL, L"TT VPN", &c)) == ERROR_INVALID_SIZE, "bad size: %lu", r);
    c.dwSize = sizeof c;

    /* dial parameters share the record */
    RASDIALPARAMSW dp;
    memset(&dp, 0, sizeof dp); dp.dwSize = sizeof dp;
    lstrcpyW(dp.szEntryName, L"TT VPN"); lstrcpyW(dp.szUserName, L"dial"); lstrcpyW(dp.szPassword, L"Pw2dial");
    lstrcpyW(dp.szDomain, L"D"); lstrcpyW(dp.szCallbackNumber, L"555"); lstrcpyW(dp.szPhoneNumber, L"ignored");
    CHECK((r = RasSetEntryDialParamsW(NULL, &dp, FALSE)) == 0, "set dial params: %lu", r);
    memset(&dp, 0x55, sizeof dp); dp.dwSize = sizeof dp; lstrcpyW(dp.szEntryName, L"TT VPN");
    BOOL pw = 7;
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == 0 && pw == TRUE && !lstrcmpW(dp.szUserName, L"dial") && !lstrcmpW(dp.szDomain, L"D") &&
          !lstrcmpW(dp.szCallbackNumber, L"555") && !dp.szPhoneNumber[0] && !lstrcmpW(dp.szPassword, PW_HANDLE),
          "get dial params: %lu pw %d %ls %ls", r, pw, dp.szUserName, dp.szPassword);
    CHECK(!file_has(all_book, "Pw2dial"), "no dial password in the phonebook");
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(NULL, L"TT VPN", &c) == 0 && !lstrcmpW(c.szUserName, L"dial"), "credentials see the dial parameters: %ls", c.szUserName);
    CHECK((r = RasSetEntryDialParamsW(NULL, &dp, TRUE)) == 0, "remove the password: %lu", r);
    CHECK(RasGetEntryDialParamsW(NULL, &dp, &pw) == 0 && pw == FALSE && !dp.szPassword[0], "removed: pw %d", pw);
    RASDIALPARAMSA dpa;
    memset(&dpa, 0, sizeof dpa); dpa.dwSize = UP4(offsetof(RASDIALPARAMSA, dwSubEntry)); strcpy(dpa.szEntryName, "TT VPN");   /* 0x400 */
    CHECK((r = RasGetEntryDialParamsA(NULL, &dpa, &pw)) == 0 && !strcmp(dpa.szUserName, "dial"), "get dial params A 0x400: %lu", r);
    lstrcpyW(dp.szEntryName, L"TT Missing");
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "dial params, missing entry: %lu", r);
    CHECK((r = RasSetEntryDialParamsW(NULL, &dp, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set dial params, missing entry: %lu", r);

    /* custom authentication data (the phonebook) and EAP user data (a secret) */
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, BYTE *, DWORD), RasSetCustomAuthDataW);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, BYTE *, DWORD *), RasGetCustomAuthDataW);
    RAS_FN(DWORD (WINAPI *)(LPCSTR, LPCSTR, BYTE *, DWORD *), RasGetCustomAuthDataA);
    RAS_FN(DWORD (WINAPI *)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD), RasSetEapUserDataW);
    RAS_FN(DWORD (WINAPI *)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD *), RasGetEapUserDataW);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, HWND, void **), RasGetEapUserIdentityW);
    BYTE auth[3] = { 0xDE, 0xAD, 0x01 }, got[16];
    DWORD cb = 0;
    CHECK((r = RasSetCustomAuthDataW(NULL, L"TT VPN", auth, 3)) == 0, "set custom auth data: %lu", r);
    CHECK((r = RasGetCustomAuthDataW(NULL, L"TT VPN", NULL, &cb)) == ERROR_BUFFER_TOO_SMALL && cb == 3, "custom auth size: %lu cb %lu", r, cb);
    cb = sizeof got;
    CHECK((r = RasGetCustomAuthDataW(NULL, L"TT VPN", got, &cb)) == 0 && cb == 3 && !memcmp(got, auth, 3), "custom auth data: %lu cb %lu", r, cb);
    cb = sizeof got;
    CHECK((r = RasGetCustomAuthDataA(NULL, "TT VPN", got, &cb)) == 0 && cb == 3, "custom auth data A: %lu", r);
    CHECK((r = RasSetCustomAuthDataW(NULL, L"TT VPN", NULL, 0)) == 0, "remove custom auth data: %lu", r);
    cb = sizeof got;
    CHECK((r = RasGetCustomAuthDataW(NULL, L"TT VPN", got, &cb)) == 0 && cb == 0, "none: %lu cb %lu", r, cb);
    CHECK((r = RasSetCustomAuthDataW(NULL, L"TT VPN", NULL, 4)) == ERROR_INVALID_PARAMETER, "data NULL with a size: %lu", r);
    BYTE eap[9] = "EAPSECRE";
    CHECK((r = RasSetEapUserDataW(NULL, NULL, L"TT VPN", eap, 9)) == 0, "set EAP user data: %lu", r);
    cb = sizeof got;
    CHECK((r = RasGetEapUserDataW(NULL, NULL, L"TT VPN", got, &cb)) == 0 && cb == 9 && !memcmp(got, eap, 9), "EAP user data: %lu cb %lu", r, cb);
    CHECK(!file_has(all_book, "EAPSECRE") && !file_has(all_book, "4541505345435245"), "no EAP data in the phonebook");
    cb = 2;
    CHECK((r = RasGetEapUserDataW(NULL, NULL, L"TT VPN", got, &cb)) == ERROR_BUFFER_TOO_SMALL && cb == 9, "EAP small buffer: %lu cb %lu", r, cb);
    CHECK((r = RasSetEapUserDataW(NULL, NULL, L"TT VPN", NULL, 0)) == 0, "remove EAP user data: %lu", r);
    cb = sizeof got;
    CHECK((r = RasGetEapUserDataW(NULL, NULL, L"TT VPN", got, &cb)) == 0 && cb == 0, "EAP none: %lu cb %lu", r, cb);
    void *id = (void *)1;
    CHECK((r = RasGetEapUserIdentityW(NULL, L"TT VPN", 0, NULL, &id)) == ERROR_INVALID_FUNCTION_FOR_ENTRY && id == NULL, "EAP identity of a non-EAP entry: %lu", r);
}

static void test_rename_subentries(void)
{
    DWORD r, cb;
    CHECK((r = RasRenameEntryW(NULL, L"TT VPN", L"TT VPN 2")) == 0, "rename: %lu", r);
    RASCREDENTIALSW c = { sizeof c, CM_ALL };
    CHECK((r = RasGetCredentialsW(NULL, L"TT VPN", &c)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "old name gone: %lu", r);
    CHECK((r = RasGetCredentialsW(NULL, L"TT VPN 2", &c)) == 0 && !lstrcmpW(c.szUserName, L"dial"), "credentials follow the entry: %lu", r);
    RASENTRYW e = { sizeof e };
    cb = sizeof e;
    RasGetEntryPropertiesW(NULL, L"", &e, &cb, NULL, NULL);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", &e, sizeof e, NULL, 0)) == 0, "a second entry: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"TT VPN 2", L"TT User")) == ERROR_ALREADY_EXISTS, "rename onto an entry: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"TT VPN 2", L"tt vpn 2")) == 0, "rename to another case: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"TT VPN 2", L".bad")) == ERROR_INVALID_NAME, "rename to a bad name: %lu", r);
    CHECK((r = RasRenameEntryA(NULL, "tt vpn 2", "TT VPN 2")) == 0, "rename A: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, L"TT User")) == 0, "delete: %lu", r);

    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, RASSUBENTRYW *, DWORD *, BYTE *, DWORD *), RasGetSubEntryPropertiesW);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, RASSUBENTRYW *, DWORD, BYTE *, DWORD), RasSetSubEntryPropertiesW);
    RAS_FN(DWORD (WINAPI *)(LPCSTR, LPCSTR, DWORD, RASSUBENTRYA *, DWORD *, BYTE *, DWORD *), RasGetSubEntryPropertiesA);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD), RasDeleteSubEntryW);
    BYTE sb[sizeof(RASSUBENTRYW) + 64];
    RASSUBENTRYW *s = (RASSUBENTRYW *)sb;
    memset(sb, 0, sizeof sb); s->dwSize = sizeof *s; cb = sizeof sb;
    CHECK((r = RasGetSubEntryPropertiesW(NULL, L"TT VPN 2", 1, s, &cb, NULL, NULL)) == 0 && !lstrcmpW(s->szDeviceName, L"WAN Miniport (PPTP)") &&
          !lstrcmpW(s->szDeviceType, L"vpn") && !lstrcmpW(s->szLocalPhoneNumber, L"vpn2.example.com"), "subentry 1: %lu %ls", r, s->szDeviceName);
    CHECK((r = RasGetSubEntryPropertiesW(NULL, L"TT VPN 2", 2, s, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "no subentry 2: %lu", r);
    memset(sb, 0, sizeof sb); s->dwSize = sizeof *s;
    lstrcpyW(s->szDeviceType, L"modem"); lstrcpyW(s->szDeviceName, L"Modem X"); lstrcpyW(s->szLocalPhoneNumber, L"5550002");
    memcpy(sb + sizeof *s, L"5550003\0", 9 * sizeof(WCHAR));
    s->dwAlternateOffset = sizeof *s;
    CHECK((r = RasSetSubEntryPropertiesW(NULL, L"TT VPN 2", 2, s, sizeof *s + 9 * sizeof(WCHAR), NULL, 0)) == 0, "add subentry 2: %lu", r);
    CHECK((r = RasSetSubEntryPropertiesW(NULL, L"TT VPN 2", 4, s, sizeof sb, NULL, 0)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "subentry 4: %lu", r);
    CHECK((r = RasSetSubEntryPropertiesW(NULL, L"TT VPN 2", 0, s, sizeof sb, NULL, 0)) == ERROR_INVALID_PARAMETER, "subentry 0: %lu", r);
    memset(sb, 0, sizeof sb); s->dwSize = sizeof *s; cb = 0;
    CHECK((r = RasGetSubEntryPropertiesW(NULL, L"TT VPN 2", 2, NULL, &cb, NULL, NULL)) == ERROR_BUFFER_TOO_SMALL && cb == sizeof *s + 9 * sizeof(WCHAR), "subentry size query: %lu cb %lu", r, cb);
    cb = sizeof sb;
    CHECK((r = RasGetSubEntryPropertiesW(NULL, L"TT VPN 2", 2, s, &cb, NULL, NULL)) == 0 && !lstrcmpW(s->szDeviceName, L"Modem X") &&
          !lstrcmpW(s->szLocalPhoneNumber, L"5550002") && s->dwAlternateOffset == sizeof *s && !lstrcmpW((WCHAR *)(sb + sizeof *s), L"5550003"), "subentry 2: %lu", r);
    RASSUBENTRYA sa = { sizeof sa };
    cb = sizeof sa;
    CHECK((r = RasGetSubEntryPropertiesA(NULL, "TT VPN 2", 1, &sa, &cb, NULL, NULL)) == 0 && !strcmp(sa.szDeviceType, "vpn"), "subentry A: %lu", r);
    sa.dwSize = sizeof(RASSUBENTRYW);
    CHECK((r = RasGetSubEntryPropertiesA(NULL, "TT VPN 2", 1, &sa, &cb, NULL, NULL)) == ERROR_INVALID_SIZE, "subentry A, W size: %lu", r);
    cb = sizeof e;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT VPN 2", &e, &cb, NULL, NULL) == 0 && e.dwSubEntries == 2 && !lstrcmpW(e.szDeviceName, L"WAN Miniport (PPTP)"), "two subentries: %lu", e.dwSubEntries);
    CHECK((r = RasDeleteSubEntryW(NULL, L"TT VPN 2", 3)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete subentry 3: %lu", r);
    CHECK((r = RasDeleteSubEntryW(NULL, L"TT VPN 2", 2)) == 0, "delete subentry 2: %lu", r);
    CHECK((r = RasDeleteSubEntryW(NULL, L"TT VPN 2", 1)) == ERROR_INVALID_PARAMETER, "delete the only subentry: %lu", r);
    cb = sizeof e;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT VPN 2", &e, &cb, NULL, NULL) == 0 && e.dwSubEntries == 1, "one subentry: %lu", e.dwSubEntries);

    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR), DwCloneEntry);
    CHECK(DwCloneEntry && (r = DwCloneEntry(NULL, L"TT VPN 2", L"TT Clone")) == 0, "clone: %lu", r);
    cb = sizeof e;
    CHECK(RasGetEntryPropertiesW(NULL, L"TT Clone", &e, &cb, NULL, NULL) == 0 && !lstrcmpW(e.szLocalPhoneNumber, L"vpn2.example.com"), "the clone");
    c.dwMask = CM_ALL;
    CHECK((r = RasGetCredentialsW(NULL, L"TT Clone", &c)) == 0 && c.dwMask == 0, "nothing saved for the clone: %lu mask %lx", r, c.dwMask);
    CHECK(RasDeleteEntryW(NULL, L"TT Clone") == 0, "delete the clone");
}

/* the user's phonebook, a phonebook a program names (also relative), deletion */
static void test_books(void)
{
    DWORD r, cb, n;
    RASENTRYW e = { sizeof e };
    cb = sizeof e;
    RasGetEntryPropertiesW(NULL, L"", &e, &cb, NULL, NULL);
    lstrcpyW(e.szLocalPhoneNumber, L"5551111");
    CHECK((r = RasSetEntryPropertiesW(user_book, L"TT User", &e, sizeof e, NULL, 0)) == 0, "create in the user's phonebook: %lu", r);
    RASENTRYNAMEW names[4] = { { sizeof names[0] } };
    cb = sizeof names;
    CHECK((r = RasEnumEntriesW(NULL, NULL, names, &cb, &n)) == 0 && n == 2 && names[0].dwFlags == REN_AllUsers && names[1].dwFlags == REN_User &&
          !lstrcmpW(names[1].szEntryName, L"TT User") && !lstrcmpiW(names[1].szPhonebookPath, user_book), "both phonebooks: %lu n %lu", r, n);
    cb = sizeof e;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT User", &e, &cb, NULL, NULL)) == 0 && !lstrcmpW(e.szLocalPhoneNumber, L"5551111"), "found in the user's: %lu", r);
    CHECK((r = RasGetEntryPropertiesW(all_book, L"TT User", &e, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "not in the all-users one: %lu", r);
    lstrcpyW(e.szLocalPhoneNumber, L"5552222");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"TT User", &e, sizeof e, NULL, 0)) == 0, "change it (NULL phonebook): %lu", r);
    cb = sizeof e; n = 0;
    CHECK(RasGetEntryPropertiesW(user_book, L"TT User", &e, &cb, NULL, NULL) == 0 && !lstrcmpW(e.szLocalPhoneNumber, L"5552222"), "changed where it is");
    cb = sizeof names;
    CHECK(RasEnumEntriesW(NULL, all_book, names, &cb, &n) == 0 && n == 1, "not copied to the all-users phonebook: n %lu", n);
    RAS_FN(BOOL (WINAPI *)(LPCWSTR), RasIsPublicPhonebook);
    CHECK(RasIsPublicPhonebook && RasIsPublicPhonebook(all_book) && !RasIsPublicPhonebook(user_book), "public phonebook");
    /* change notification registers (Win11 26100 @24: lpszPhonebook, lpszEntry, dwFlags, pfnCallback, pvContext, phNotif) */
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, void *, void *, HANDLE *), RasRegisterEntryChangeNotification);
    RAS_FN(DWORD (WINAPI *)(HANDLE), RasUnregisterEntryChangeNotification);
    HANDLE hNotif = NULL;
    CHECK(RasRegisterEntryChangeNotification && RasRegisterEntryChangeNotification(user_book, NULL, 0, (void *)(uintptr_t)1, NULL, &hNotif) == 0 &&
          hNotif != NULL && RasUnregisterEntryChangeNotification(hNotif) == 0, "change notification");
    CHECK((r = RasRegisterEntryChangeNotification(NULL, NULL, 0, (void *)(uintptr_t)1, NULL, &hNotif)) == ERROR_INVALID_PARAMETER, "change notification, NULL phonebook: %lu", r);
    CHECK((r = RasRegisterEntryChangeNotification(user_book, NULL, 0, NULL, NULL, &hNotif)) == ERROR_INVALID_PARAMETER, "change notification, no callback: %lu", r);
    CHECK((r = RasRegisterEntryChangeNotification(user_book, NULL, 0, (void *)(uintptr_t)1, NULL, NULL)) == ERROR_INVALID_PARAMETER, "change notification, NULL out: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, L"TT User")) == 0, "delete from the user's: %lu", r);

    WCHAR custom[MAX_PATH], old[MAX_PATH];
    path_in(custom, test_dir, L"custom.pbk");
    /* Win11 26100 (sweep103 s103_mprapi_ras.015): a nonexistent .pbk in an existing directory enumerates 0 entries. */
    cb = sizeof names; n = 7;
    CHECK((r = RasEnumEntriesW(NULL, custom, names, &cb, &n)) == 0 && n == 0 && cb == 0, "a missing named phonebook: %lu n %lu", r, n);
    CHECK((r = RasSetEntryPropertiesW(custom, L"TT Named", &e, sizeof e, NULL, 0)) == 0, "create a named phonebook: %lu", r);
    cb = sizeof names;
    CHECK((r = RasEnumEntriesW(NULL, custom, names, &cb, &n)) == 0 && n == 1 && names[0].dwFlags == REN_User && !lstrcmpiW(names[0].szPhonebookPath, custom),
          "its entry: %lu n %lu %ls", r, n, names[0].szPhonebookPath);
    CHECK((r = RasGetEntryPropertiesW(NULL, L"TT Named", &e, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "not a system phonebook's: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(L"C:\\no-such-dir\\x.pbk", L"TT Named", &e, sizeof e, NULL, 0)) == ERROR_CANNOT_OPEN_PHONEBOOK, "folder missing: %lu", r);
    GetCurrentDirectoryW(MAX_PATH, old);
    SetCurrentDirectoryW(test_dir);
    e.dwSize = sizeof e;
    CHECK((r = RasSetEntryPropertiesW(L"rel.pbk", L"TT Rel", &e, sizeof e, NULL, 0)) == 0, "a relative path: %lu", r);
    SetCurrentDirectoryW(old);
    WCHAR rel[MAX_PATH];
    path_in(rel, test_dir, L"rel.pbk");
    cb = sizeof names;
    CHECK(RasEnumEntriesW(NULL, rel, names, &cb, &n) == 0 && n == 1 && !lstrcmpiW(names[0].szPhonebookPath, rel), "the relative path's file: %ls", names[0].szPhonebookPath);
    CHECK((r = RasEnumEntriesW(NULL, test_dir, names, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK, "a folder: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(test_dir, L"TT X", &e, sizeof e, NULL, 0)) == ERROR_CANNOT_OPEN_PHONEBOOK, "write a folder: %lu", r);
    CHECK((r = RasDeleteEntryW(custom, L"TT Named")) == 0 && RasEnumEntriesW(NULL, custom, names, &cb, &n) == 0 && n == 0, "delete the named one: %lu", r);

    /* deleting the last test entry leaves the system phonebooks without one; its saved secrets go with it */
    CHECK((r = RasDeleteEntryW(NULL, L"TT VPN 2")) == 0, "delete: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, L"TT VPN 2")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete again: %lu", r);
    cb = sizeof names; n = 7;
    CHECK(RasEnumEntriesW(NULL, NULL, names, &cb, &n) == 0 && n == 0 && cb == 0, "no entry left: n %lu", n);
}

/* a file a program or older Windows wrote: unknown keys and other sections stay; malformed ones do not crash */
static void test_files(void)
{
    DWORD r, cb, n;
    WCHAR keep[MAX_PATH], bad[MAX_PATH], huge[MAX_PATH], acp[MAX_PATH];
    path_in(keep, test_dir, L"keep.pbk");
    static const char other[] = "[Other]\r\nWeird   =  spaced \r\nno equals line\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n\r\n";
    static const char last[] = "[Last]\nEncoding=1\nType=2\nMEDIA=rastapi\nPort=VPN1-0\nDEVICE=vpn";
    char text[2048];
    snprintf(text, sizeof text, "; written by hand\r\n%s[TT Keep]\r\nEncoding=1\r\nType=1\r\nFooUnknown=42\r\nMEDIA=rastapi\r\nPort=COM1\r\n"
             "Device=Old Modem\r\nBarLink=7\r\n\r\nDEVICE=modem\r\nPhoneNumber=111\r\nAreaCode=\r\nCountryCode=1\r\nCountryID=1\r\n"
             "UseDialingRules=0\r\nComment=keepme\r\nFriendlyName=\r\nLastSelectedPhone=0\r\nPromoteAlternates=0\r\n"
             "TryNextAlternateOnFail=1\r\n\r\n%s", other, last);
    write_file(keep, text, (DWORD)strlen(text));
    RASENTRYNAMEW names[8] = { { sizeof names[0] } };
    cb = sizeof names;
    CHECK((r = RasEnumEntriesW(NULL, keep, names, &cb, &n)) == 0 && n == 3 && !lstrcmpW(names[1].szEntryName, L"TT Keep"), "3 entries: %lu n %lu", r, n);
    RASENTRYW e = { sizeof e };
    cb = sizeof e;
    CHECK((r = RasGetEntryPropertiesW(keep, L"TT Keep", &e, &cb, NULL, NULL)) == 0 && !lstrcmpW(e.szLocalPhoneNumber, L"111") &&
          !lstrcmpW(e.szDeviceName, L"Old Modem") && !lstrcmpW(e.szDeviceType, L"modem") && e.dwCountryCode == 1 &&
          e.dwFramingProtocol == RASFP_Ppp && (e.dwfOptions & RASEO_RemoteDefaultGateway), "a hand-written entry: %lu %ls", r, e.szLocalPhoneNumber);
    lstrcpyW(e.szLocalPhoneNumber, L"222");
    CHECK((r = RasSetEntryPropertiesW(keep, L"TT Keep", &e, sizeof e, NULL, 0)) == 0, "change it: %lu", r);
    CHECK(file_has(keep, "; written by hand\r\n[Other]\r\nWeird   =  spaced \r\nno equals line\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n\r\n[TT Keep]\r\n") &&
          file_has(keep, "FooUnknown=42") && file_has(keep, "BarLink=7") && file_has(keep, "Comment=keepme") &&
          file_has(keep, "PhoneNumber=222") && !file_has(keep, "PhoneNumber=111") && file_has(keep, last), "kept what it did not change");
    CHECK((r = RasGetEntryPropertiesW(keep, L"Last", &e, &cb, NULL, NULL)) == 0 && e.dwType == RASET_Vpn, "the last entry: %lu type %lu", r, e.dwType);

    /* Encoding=1 entries are UTF-8, others in the ANSI code page */
    path_in(acp, test_dir, L"acp.pbk");
    static const char enc[] = "[Na\xc3\xafve]\r\nEncoding=1\r\nType=1\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n\r\n[Caf\xe9]\r\nType=1\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n";
    write_file(acp, enc, sizeof enc - 1);
    cb = sizeof names;
    CHECK(RasEnumEntriesW(NULL, acp, names, &cb, &n) == 0 && n == 2 && !lstrcmpW(names[0].szEntryName, L"Na\x00efve"), "UTF-8 name: %ls", names[0].szEntryName);
    if (GetACP() == 1252) CHECK(!lstrcmpW(names[1].szEntryName, L"Caf\x00e9"), "ANSI name: %ls", names[1].szEntryName);

    /* malformed: binary, headers without a name or end, a long line, keys outside any entry, nonsense values */
    path_in(bad, test_dir, L"bad.pbk");
    size_t bn = 3 * 65536 + 4096;
    char *junk = malloc(bn), *p = junk;
    p += sprintf(p, "Orphan=1\r\n[]\r\nType=1\r\n[\r\n]]][[[\r\n[Dup]\r\nType=1\r\n[Dup]\r\nType=2\r\n[TT Junk]\r\nRedialAttempts=abc\r\n"
                 "IpAddress=999.1.1.1\r\nPhoneNumber=early\r\nGuid=XYZ\r\nDEVICE=\r\nMEDIA=\r\nA=");
    memset(p, 'A', 65536); p += 65536;
    for (int i = 0; i < 65536; i++) *p++ = (char)(i * 7 + 3);   /* binary with NULs and \n */
    p += sprintf(p, "\r\n[\x01\x02]\r\n\x00\x00\r\n");
    write_file(bad, junk, (DWORD)(p - junk));
    free(junk);
    cb = sizeof names; n = 0;
    r = RasEnumEntriesW(NULL, bad, names, &cb, &n);
    CHECK(r == 0 || r == ERROR_BUFFER_TOO_SMALL, "enumerate a malformed file: %lu n %lu", r, n);
    cb = sizeof e; e.dwSize = sizeof e;
    CHECK((r = RasGetEntryPropertiesW(bad, L"TT Junk", &e, &cb, NULL, NULL)) == 0 && e.dwRedialCount == 3 && e.ipaddr.a == 0, "junk values: %lu redial %lu", r, e.dwRedialCount);
    CHECK((r = RasDeleteEntryW(bad, L"Dup")) == 0 && (r = RasDeleteEntryW(bad, L"Dup")) == 0 && RasDeleteEntryW(bad, L"Dup") == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "duplicates: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(bad, L"TT Junk", &e, sizeof e, NULL, 0)) == 0, "rewrite a malformed file: %lu", r);
    CHECK(RasGetEntryPropertiesW(bad, L"TT Junk", &e, &cb, NULL, NULL) == 0, "read back");

    /* STUB-S56-P2-9: no artificial 8 MiB phonebook cap; streaming handles > 8 MiB files */
    path_in(huge, test_dir, L"huge.pbk");
    HANDLE f = CreateFileW(huge, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    LARGE_INTEGER sz = { .QuadPart = 9 << 20 };
    CHECK(f != INVALID_HANDLE_VALUE && SetFilePointerEx(f, sz, NULL, FILE_BEGIN) && SetEndOfFile(f), "huge file");
    CloseHandle(f);
    CHECK((r = RasEnumEntriesW(NULL, huge, names, &cb, &n)) == 0 && n == 0, "a huge file: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(huge, L"TT X", &e, sizeof e, NULL, 0)) == 0, "write a huge file: %lu", r);
    DeleteFileW(huge);

    /* review M2: AuthRestrictions as Windows writes them; bits rasapi32 does not know stay */
    WCHAR auth[MAX_PATH];
    path_in(auth, test_dir, L"auth.pbk");
    static const char authf[] = "[A632]\r\nType=2\r\nAuthRestrictions=632\r\n[A608]\r\nType=2\r\nAuthRestrictions=608\r\n"
                                "[A512]\r\nType=2\r\nAuthRestrictions=512\r\n[A128]\r\nType=2\r\nAuthRestrictions=128\r\n"
                                "[AX]\r\nType=2\r\nAuthRestrictions=66048\r\n";
    write_file(auth, authf, sizeof authf - 1);
    static const struct { const WCHAR *name; DWORD want; } ars[] = {
        { L"A632", RASEO_RequirePAP | RASEO_RequireSPAP | RASEO_RequireCHAP | RASEO_RequireMsCHAP | RASEO_RequireMsCHAP2 },
        { L"A608", RASEO_RequireCHAP | RASEO_RequireMsCHAP | RASEO_RequireMsCHAP2 | RASEO_RequireEncryptedPw },
        { L"A512", RASEO_RequireMsCHAP2 | RASEO_RequireEncryptedPw | RASEO_RequireMsEncryptedPw },
        { L"A128", RASEO_RequireEAP },
    };
    const DWORD auth_mask = RASEO_RequirePAP | RASEO_RequireSPAP | RASEO_RequireCHAP | RASEO_RequireMsCHAP | RASEO_RequireMsCHAP2 |
                            RASEO_RequireW95MSCHAP | RASEO_RequireEAP | RASEO_RequireEncryptedPw | RASEO_RequireMsEncryptedPw;
    for (unsigned i = 0; i < sizeof ars / sizeof *ars; i++) {
        cb = sizeof e; e.dwSize = sizeof e;
        CHECK(RasGetEntryPropertiesW(auth, ars[i].name, &e, &cb, NULL, NULL) == 0 && (e.dwfOptions & auth_mask) == ars[i].want,
              "%ls: %lx want %lx", ars[i].name, e.dwfOptions & auth_mask, ars[i].want);
    }
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, HWND, void **), RasGetEapUserIdentityW);
    void *id = NULL;
    CHECK((r = RasGetEapUserIdentityW(auth, L"A632", 0, NULL, &id)) == ERROR_INVALID_FUNCTION_FOR_ENTRY, "632 is not EAP: %lu", r);
    CHECK((r = RasGetEapUserIdentityW(auth, L"A128", 0, NULL, &id)) == ERROR_NOT_SUPPORTED, "128 is EAP: %lu", r);
    cb = sizeof e; e.dwSize = sizeof e;
    RasGetEntryPropertiesW(auth, L"AX", &e, &cb, NULL, NULL);
    CHECK((r = RasSetEntryPropertiesW(auth, L"AX", &e, sizeof e, NULL, 0)) == 0 && file_has(auth, "AuthRestrictions=66048\r\n"), "an unknown bit stays: %lu", r);
    DeleteFileW(auth);

    /* review M3: a read-only phonebook is not rewritten; a write keeps the file's attributes */
    WCHAR ro[MAX_PATH];
    path_in(ro, test_dir, L"ro.pbk");
    static const char rof[] = "[RO]\r\nType=1\r\nDialParamsUID=77\r\n[NoUid]\r\nType=1\r\n";
    write_file(ro, rof, sizeof rof - 1);
    CHECK(SetFileAttributesW(ro, FILE_ATTRIBUTE_READONLY), "make it read only");
    cb = sizeof e; e.dwSize = sizeof e;
    CHECK(RasGetEntryPropertiesW(ro, L"RO", &e, &cb, NULL, NULL) == 0, "read a read-only phonebook");
    CHECK((r = RasSetEntryPropertiesW(ro, L"RO", &e, sizeof e, NULL, 0)) == ERROR_CANNOT_WRITE_PHONEBOOK, "change it: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(ro, L"New", &e, sizeof e, NULL, 0)) == ERROR_CANNOT_WRITE_PHONEBOOK, "add to it: %lu", r);
    CHECK((r = RasDeleteEntryW(ro, L"RO")) == ERROR_CANNOT_WRITE_PHONEBOOK, "delete from it: %lu", r);
    CHECK((r = RasRenameEntryW(ro, L"RO", L"RO2")) == ERROR_CANNOT_WRITE_PHONEBOOK, "rename in it: %lu", r);
    DWORD fn = 0;
    char *now = read_file(ro, &fn);
    CHECK(now && fn == sizeof rof - 1 && !memcmp(now, rof, fn) && GetFileAttributesW(ro) == FILE_ATTRIBUTE_READONLY, "unchanged");
    free(now);
    RASCREDENTIALSW c = { sizeof c, RASCM_UserName };
    lstrcpyW(c.szUserName, L"rouser");
    CHECK((r = RasSetCredentialsW(ro, L"RO", &c, FALSE)) == 0, "credentials of a read-only phonebook's entry: %lu", r);
    /* re-review 1: an entry that first needs a DialParamsUID cannot get one there: nothing is saved */
    CHECK((r = RasSetCredentialsW(ro, L"NoUid", &c, FALSE)) == ERROR_CANNOT_WRITE_PHONEBOOK, "credentials that need a new DialParamsUID: %lu", r);
    c.dwMask = CM_ALL;
    CHECK(RasGetCredentialsW(ro, L"NoUid", &c) == 0 && c.dwMask == 0 && !file_has(ro, "[NoUid]\r\nType=1\r\nDialParamsUID"), "none saved: %lx", c.dwMask);
    c.dwMask = RASCM_UserName;
    CHECK(SetFileAttributesW(ro, FILE_ATTRIBUTE_HIDDEN), "hidden, writable");
    CHECK((r = RasSetEntryPropertiesW(ro, L"RO", &e, sizeof e, NULL, 0)) == 0 && GetFileAttributesW(ro) == FILE_ATTRIBUTE_HIDDEN,
          "a write keeps the attributes: %lu %lx", r, GetFileAttributesW(ro));
    RasDeleteEntryW(ro, L"RO");
    SetFileAttributesW(ro, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(ro);

    /* STUB-S56-P2-9: no artificial 8192-line cap; >8192-line entries rewrite and clone intact */
    WCHAR lng[MAX_PATH];
    path_in(lng, test_dir, L"long.pbk");
    char *lb = malloc(200000), *lp = lb;
    lp += sprintf(lp, "[Long]\r\nType=1\r\n");
    for (int i = 0; i < 9000; i++) lp += sprintf(lp, "K%d=1\r\n", i);
    write_file(lng, lb, (DWORD)(lp - lb));
    free(lb);
    cb = sizeof e; e.dwSize = sizeof e;
    CHECK(RasGetEntryPropertiesW(lng, L"Long", &e, &cb, NULL, NULL) == 0, "read a long entry");
    CHECK((r = RasSetEntryPropertiesW(lng, L"Long", &e, sizeof e, NULL, 0)) == 0 && file_has(lng, "K8999=1\r\n"), "not cut: %lu", r);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR), DwCloneEntry);
    CHECK((r = DwCloneEntry(lng, L"Long", L"Long2")) == 0 && RasValidateEntryNameW(lng, L"Long2") == ERROR_ALREADY_EXISTS &&
          file_has(lng, "[Long2]\r\n") && file_has(lng, "K8999=1\r\n"), "clone it: %lu", r);
    CHECK((r = RasDeleteEntryW(lng, L"Long2")) == 0, "delete clone: %lu", r);
    CHECK((r = RasDeleteEntryW(lng, L"Long")) == 0, "delete it: %lu", r);
    DeleteFileW(lng);

    /* STUB-S56-P2-9: no artificial 8 MiB write cap; phonebooks grow past 8 MiB cleanly */
    WCHAR bigp[MAX_PATH];
    path_in(bigp, test_dir, L"big.pbk");
    size_t bs = (8u << 20) - 16384;
    char *bb = malloc(bs);
    static const char pad_hdr[] = "[Pad]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n;";
    memcpy(bb, pad_hdr, sizeof(pad_hdr) - 1);
    memset(bb + sizeof(pad_hdr) - 1, 'x', bs - (sizeof(pad_hdr) - 1));
    write_file(bigp, bb, (DWORD)bs);
    free(bb);
    CHECK((r = RasSetEntryPropertiesW(bigp, L"Small", &e, sizeof e, NULL, 0)) == 0, "a small entry still fits: %lu", r);
    RAS_FN(DWORD (WINAPI *)(LPCWSTR, LPCWSTR, BYTE *, DWORD), RasSetCustomAuthDataW);
    BYTE *blob = calloc(1, 65536);
    CHECK((r = RasSetCustomAuthDataW(bigp, L"Small", blob, 65536)) == 0, "past old 8MiB cap succeeds: %lu", r);
    free(blob);
    cb = sizeof names;
    CHECK(RasEnumEntriesW(NULL, bigp, names, &cb, &n) == 0 && n == 2, "still readable: n %lu", n);
    DeleteFileW(bigp);
}

/* two processes write one phonebook at once: nothing is lost; what one saves the other reads */
static int child_main(const char *book_a)
{
    WCHAR book[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, book_a, -1, book, MAX_PATH);
    HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"TitaniaRasTestGo");
    if (go) WaitForSingleObject(go, 10000);
    RASENTRYW e = { sizeof e };
    DWORD cb = sizeof e;
    RasGetEntryPropertiesW(NULL, L"", &e, &cb, NULL, NULL);
    for (int i = 0; i < 15; i++) {
        WCHAR name[32];
        wsprintfW(name, L"C%d", i);
        lstrcpyW(e.szLocalPhoneNumber, name);
        CHECK(RasSetEntryPropertiesW(book, name, &e, sizeof e, NULL, 0) == 0, "child entry %d", i);
        RASCREDENTIALSW u = { sizeof u, RASCM_UserName };   /* the parent saves X0's domain meanwhile */
        wsprintfW(u.szUserName, L"cu%d", i);
        CHECK(RasSetCredentialsW(book, L"X0", &u, FALSE) == 0, "child user name %d", i);
    }
    RASCREDENTIALSW c = { sizeof c, RASCM_UserName | RASCM_Password };
    lstrcpyW(c.szUserName, L"childuser"); lstrcpyW(c.szPassword, L"childpw");
    CHECK(RasSetCredentialsW(book, L"C0", &c, FALSE) == 0, "child credentials");
    return fails;
}
static void test_cross_process(void)
{
    WCHAR book[MAX_PATH], exe[MAX_PATH], cmd[3 * MAX_PATH];
    path_in(book, test_dir, L"xproc.pbk");
    static const char x0[] = "[X0]\r\nType=1\r\nDialParamsUID=4242\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n";
    write_file(book, x0, sizeof(x0) - 1);
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%ls\" child \"%ls\"", exe, book);
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"TitaniaRasTestGo");
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess: %lu", GetLastError()); return; }
    Sleep(300);
    SetEvent(go);
    RASENTRYW e = { sizeof e };
    DWORD cb = sizeof e, n = 0, code = 1;
    RasGetEntryPropertiesW(NULL, L"", &e, &cb, NULL, NULL);
    for (int i = 0; i < 15; i++) {
        WCHAR name[32];
        wsprintfW(name, L"P%d", i);
        CHECK(RasSetEntryPropertiesW(book, name, &e, sizeof e, NULL, 0) == 0, "parent entry %d", i);
        RASCREDENTIALSW d = { sizeof d, RASCM_Domain };
        wsprintfW(d.szDomain, L"pd%d", i);
        CHECK(RasSetCredentialsW(book, L"X0", &d, FALSE) == 0, "parent domain %d", i);
    }
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(go);
    CHECK(code == 0, "child: exit %lu", code);
    static RASENTRYNAMEW names[40];
    names[0].dwSize = sizeof names[0]; cb = sizeof names;
    CHECK(RasEnumEntriesW(NULL, book, names, &cb, &n) == 0 && n == 31, "every entry of both processes: n %lu", n);
    RASCREDENTIALSW x = { sizeof x, RASCM_UserName | RASCM_Domain };   /* review L4: no lost update of a record */
    CHECK(RasGetCredentialsW(book, L"X0", &x) == 0 && !lstrcmpW(x.szUserName, L"cu14") && !lstrcmpW(x.szDomain, L"pd14"),
          "both processes' changes: %ls %ls", x.szUserName, x.szDomain);
    RasDeleteEntryW(book, L"X0");
    cb = sizeof e;
    CHECK(RasGetEntryPropertiesW(book, L"C7", &e, &cb, NULL, NULL) == 0 && !lstrcmpW(e.szLocalPhoneNumber, L"C7"), "the child's entry");
    RASCREDENTIALSW c = { sizeof c, CM_ALL };
    CHECK(RasGetCredentialsW(book, L"C0", &c) == 0 && !lstrcmpW(c.szUserName, L"childuser") && (c.dwMask & RASCM_Password) &&
          !lstrcmpW(c.szPassword, PW_HANDLE), "the child's credentials: %ls mask %lx", c.szUserName, c.dwMask);
    CHECK(!file_has(book, "childpw"), "no password in the file");
    for (int i = 0; i < 15; i++) {
        WCHAR name[32];
        wsprintfW(name, L"C%d", i);
        RasDeleteEntryW(book, name);
    }
}

/* the remaining functions, statically imported (TITANIA_STRICT: an unimplemented import aborts) */
static void test_static(void)
{
    DWORD r, cb, n;
    HRASCONN bogus = (HRASCONN)(ULONG_PTR)0x1234;
    const WCHAR *nobook = L"C:\\no-such-dir\\rasphone.pbk";

    /* RasEnumEntries: a phonebook path that is not a file cannot be opened (review 214 L1: was 0 entries); a file is
     * opened and holds no entry */
    static RASENTRYNAMEW ew[2];
    ew[0].dwSize = sizeof(RASENTRYNAMEW); cb = sizeof ew; n = 7;
    CHECK((r = RasEnumEntriesW(NULL, nobook, ew, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK && n == 7, "entries, missing book: %lu", r);
    CHECK((r = RasEnumEntriesW(NULL, L"C:\\windows", ew, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entries, a directory: %lu", r);
    CHECK((r = RasEnumEntriesW(NULL, empty_book, ew, &cb, &n)) == 0 && n == 0 && cb == 0, "entries, an empty file: %lu n %lu", r, n);
    static RASENTRYNAMEA ea[2];
    ea[0].dwSize = sizeof(RASENTRYNAMEA); cb = sizeof ea; n = 7;
    CHECK((r = RasEnumEntriesA(NULL, "C:\\no-such-dir\\x.pbk", ea, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entries A, missing book: %lu", r);

    /* RasEnumDevices: Win11 26100 built-in WAN Miniport devices (sweep103 s103_mprapi_ras.009/073/116) */
    static RASDEVINFOW dw[8];
    cb = 99; n = 7;
    CHECK((r = RasEnumDevicesW(NULL, &cb, &n)) == ERROR_BUFFER_TOO_SMALL && n > 0 && cb == n * sizeof(RASDEVINFOW),
          "devices, size query: %lu cb %lu n %lu", r, cb, n);
    dw[0].dwSize = sizeof(RASDEVINFOW); cb = sizeof dw; n = 0;
    CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == 0 && n > 0 && cb == n * sizeof(RASDEVINFOW) && dw[0].szDeviceName[0],
          "devices W: %lu cb %lu n %lu", r, cb, n);
    CHECK(sizeof(RASDEVINFOW) == 296 && sizeof(RASDEVINFOA) == 152, "RASDEVINFO sizes %u %u", (unsigned)sizeof(RASDEVINFOW), (unsigned)sizeof(RASDEVINFOA));
    DWORD bad[] = { 0, sizeof(RASDEVINFOW) - 1, sizeof(RASDEVINFOW) + 1, sizeof(RASDEVINFOA) };
    for (int i = 0; i < 4; i++) {
        dw[0].dwSize = bad[i]; cb = sizeof dw; n = 7;
        CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "devices, size %lu: %lu n %lu", bad[i], r, n);
    }
    dw[0].dwSize = sizeof(RASDEVINFOW); cb = 0; n = 7;
    CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "devices, cb 0: %lu", r);
    CHECK((r = RasEnumDevicesW(dw, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "devices, NULL lpcb: %lu", r);
    cb = sizeof dw;
    CHECK((r = RasEnumDevicesW(dw, &cb, NULL)) == ERROR_INVALID_PARAMETER, "devices, NULL count: %lu", r);
    CHECK((r = RasEnumDevicesW(NULL, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "devices, NULL both: %lu", r);
    static RASDEVINFOA da[8];
    da[0].dwSize = sizeof(RASDEVINFOA); cb = sizeof da; n = 0;
    CHECK((r = RasEnumDevicesA(da, &cb, &n)) == 0 && n > 0 && da[0].szDeviceName[0], "devices A: %lu n %lu", r, n);
    da[0].dwSize = sizeof(RASDEVINFOW); cb = sizeof da; n = 7;
    CHECK((r = RasEnumDevicesA(da, &cb, &n)) == ERROR_INVALID_SIZE, "devices A with the W size: %lu", r);

    /* RasDial: no entry, no device; *lphRasConn is NULL after a failure (nothing to hang up) */
    static RASDIALPARAMSW dp;
    memset(&dp, 0, sizeof dp);
    dp.dwSize = sizeof dp;
    lstrcpyW(dp.szEntryName, L"My ISP");
    HRASCONN h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial an entry: %lu, h %p", r, h);
    h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 1, (void *)1, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial async: %lu", r);
    dp.szEntryName[0] = 0; lstrcpyW(dp.szPhoneNumber, L"5551234"); h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_PORT_NOT_AVAILABLE && h == NULL, "dial a number without a device: %lu", r);
    lstrcpyW(dp.szEntryName, L"My ISP"); h = bogus;
    CHECK((r = RasDialW(NULL, nobook, &dp, 0, NULL, &h)) == ERROR_CANNOT_OPEN_PHONEBOOK && h == NULL, "dial, missing book: %lu", r);
    dp.dwSize = UP4(offsetof(RASDIALPARAMSW, dwSubEntry)); h = bogus;   /* WINVER 0x400 */
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial, 0x400 size: %lu", r);
    dp.dwSize = offsetof(RASDIALPARAMSW, dwIfIndex); h = bogus;          /* 0x401 */
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "dial, 0x401 size: %lu", r);
    dp.dwSize = 12; h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_INVALID_SIZE && h == bogus, "dial, bad size: %lu h %p", r, h);
    dp.dwSize = sizeof dp;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, NULL)) == ERROR_INVALID_PARAMETER, "dial, NULL lphRasConn: %lu", r);
    h = bogus;
    CHECK((r = RasDialW(NULL, NULL, NULL, 0, NULL, &h)) == ERROR_INVALID_PARAMETER, "dial, NULL params: %lu", r);
    static RASDIALPARAMSA dpa;
    memset(&dpa, 0, sizeof dpa);
    dpa.dwSize = sizeof dpa; lstrcpyA(dpa.szEntryName, "My ISP"); h = bogus;
    CHECK((r = RasDialA(NULL, NULL, &dpa, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial A: %lu", r);
    dpa.dwSize = sizeof dp; h = bogus;
    CHECK((r = RasDialA(NULL, NULL, &dpa, 0, NULL, &h)) == ERROR_INVALID_SIZE, "dial A with the W size: %lu", r);

    /* RasGetEntryDialParams / RasSetEntryDialParams: the entry is missing */
    BOOL pw = 7;
    dp.dwSize = sizeof dp;
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && pw == 7, "get dial params: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, NULL)) == ERROR_INVALID_PARAMETER, "get dial params, NULL lpfPassword: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(NULL, NULL, &pw)) == ERROR_INVALID_PARAMETER, "get dial params, NULL params: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(nobook, &dp, &pw)) == ERROR_CANNOT_OPEN_PHONEBOOK, "get dial params, missing book: %lu", r);
    dp.dwSize = 3;
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == ERROR_INVALID_SIZE, "get dial params, bad size: %lu", r);
    CHECK((r = RasGetEntryDialParamsA(NULL, &dpa, &pw)) == ERROR_INVALID_SIZE, "get dial params A, the W size: %lu", r);
    dpa.dwSize = sizeof dpa;
    CHECK((r = RasGetEntryDialParamsA(NULL, &dpa, &pw)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "get dial params A: %lu", r);
    dp.dwSize = sizeof dp;
    CHECK((r = RasSetEntryDialParamsW(NULL, &dp, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set dial params: %lu", r);
    CHECK((r = RasSetEntryDialParamsA(NULL, &dpa, TRUE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set dial params A: %lu", r);
    CHECK((r = RasSetEntryDialParamsW(NULL, NULL, FALSE)) == ERROR_INVALID_PARAMETER, "set dial params, NULL: %lu", r);

    /* RasGetCredentials / RasSetCredentials */
    RASCREDENTIALSW cr; memset(&cr, 0x55, sizeof cr); cr.dwSize = sizeof cr; cr.dwMask = RASCM_UserName;
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", &cr)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && cr.szUserName[0] == 0x5555, "get credentials: %lu", r);
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", NULL)) == ERROR_INVALID_PARAMETER, "get credentials, NULL: %lu", r);
    CHECK((r = RasGetCredentialsW(NULL, NULL, &cr)) == ERROR_INVALID_PARAMETER, "get credentials, NULL entry: %lu", r);
    cr.dwSize = sizeof cr - 4;
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", &cr)) == ERROR_INVALID_SIZE, "get credentials, bad size: %lu", r);
    cr.dwSize = sizeof cr;
    CHECK((r = RasSetCredentialsW(NULL, L"My ISP", &cr, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set credentials: %lu", r);
    CHECK((r = RasSetCredentialsW(nobook, L"My ISP", &cr, FALSE)) == ERROR_CANNOT_OPEN_PHONEBOOK, "set credentials, missing book: %lu", r);
    RASCREDENTIALSA cra; memset(&cra, 0, sizeof cra); cra.dwSize = sizeof cra;
    CHECK((r = RasGetCredentialsA(NULL, "My ISP", &cra)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "get credentials A: %lu", r);
    CHECK((r = RasSetCredentialsA(NULL, "My ISP", &cra, TRUE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set credentials A: %lu", r);
    cra.dwSize = sizeof cr;
    CHECK((r = RasGetCredentialsA(NULL, "My ISP", &cra)) == ERROR_INVALID_SIZE, "get credentials A, W size: %lu", r);

    /* RasGetEntryProperties: a named entry is missing; the default entry (NULL, "") gives a new entry's settings */
    static RASENTRYW re[2];
    DWORD dev = 77;
    /* Win11 26100 (sweep103 s103_mprapi_ras.011/033): dwSize is validated before entry lookup (0 -> ERROR_INVALID_SIZE). */
    re[0].dwSize = sizeof(RASENTRYW);
    cb = sizeof re;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"My ISP", re, &cb, NULL, &dev)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && cb == sizeof re,
          "entry properties of a missing entry: %lu", r);
    cb = 0;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"My ISP", NULL, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "missing entry, size query: %lu", r);
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, NULL, NULL, NULL)) == ERROR_INVALID_PARAMETER, "entry properties, NULL lpdwEntryInfoSize: %lu", r);
    cb = 0;
    CHECK((r = RasGetEntryPropertiesW(nobook, L"", NULL, &cb, NULL, NULL)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entry properties, missing book: %lu", r);
    cb = 0; dev = 77;
    r = RasGetEntryPropertiesW(NULL, NULL, NULL, &cb, NULL, &dev);
    CHECK(r == ERROR_BUFFER_TOO_SMALL && cb >= sizeof(RASENTRYW) && dev == 0, "default entry, size query: %lu cb %lu dev %lu", r, cb, dev);
    DWORD need = cb;
    RASENTRYW *big = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need);
    big->dwSize = need; cb = need;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", big, &cb, NULL, NULL)) == 0 && cb == need && big->dwSize == need, "default entry, newest size %lu: %lu", need, r);
    HeapFree(GetProcessHeap(), 0, big);
    memset(re, 0xCC, sizeof re);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re; dev = 77;
    r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, &dev);
    CHECK(r == 0 && cb == sizeof(RASENTRYW) && dev == 0, "default entry: %lu cb %lu", r, cb);
    CHECK(re[0].dwSize == sizeof(RASENTRYW) && re[0].dwFramingProtocol == RASFP_Ppp && (re[0].dwfNetProtocols & RASNP_Ip) &&
          re[0].dwType == RASET_Phone && re[0].dwEncryptionType == ET_Optional && re[0].szLocalPhoneNumber[0] == 0 &&
          re[0].szDeviceName[0] == 0 && re[0].dwAlternateOffset == 0 && (re[0].dwfOptions & RASEO_RemoteDefaultGateway),
          "default entry values: proto %lu net %lx type %lu opts %lx", re[0].dwFramingProtocol, re[0].dwfNetProtocols, re[0].dwType, re[0].dwfOptions);
    CHECK(((BYTE *)re)[sizeof(RASENTRYW)] == 0xCC, "nothing written past dwSize");
    memset(re, 0xCC, sizeof re);
    re[0].dwSize = UP4(offsetof(RASENTRYW, dwSubEntries)); cb = sizeof re;   /* WINVER 0x400 */
    r = RasGetEntryPropertiesW(NULL, NULL, re, &cb, NULL, NULL);
    CHECK(r == 0 && cb == re[0].dwSize && re[0].dwFramingProtocol == RASFP_Ppp && ((BYTE *)re)[re[0].dwSize] == 0xCC,
          "default entry, 0x400 size: %lu cb %lu", r, cb);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof(RASENTRYW) - 4;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL)) == ERROR_BUFFER_TOO_SMALL && cb == sizeof(RASENTRYW), "default entry, small buffer: %lu cb %lu", r, cb);
    re[0].dwSize = 100; cb = sizeof re;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL)) == ERROR_INVALID_SIZE, "default entry, bad size: %lu", r);
    static RASENTRYA rea;
    rea.dwSize = sizeof rea; cb = sizeof rea;
    CHECK((r = RasGetEntryPropertiesA(NULL, "", &rea, &cb, NULL, NULL)) == 0 && rea.dwFramingProtocol == RASFP_Ppp, "default entry A: %lu", r);
    rea.dwSize = sizeof rea; cb = sizeof rea;
    CHECK((r = RasGetEntryPropertiesA(NULL, "My ISP", &rea, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "entry A: %lu", r);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re;   /* the W size is not an A size */
    CHECK((r = RasGetEntryPropertiesA(NULL, "", (RASENTRYA *)re, &cb, NULL, NULL)) == ERROR_INVALID_SIZE, "default entry A, W size: %lu", r);

    /* RasSetEntryProperties: checked, then written (NULL: the all-users phonebook); removed again here */
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re;
    RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL);
    lstrcpyW(re[0].szLocalPhoneNumber, L"5551234");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == 0, "set properties: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, L"New entry")) == 0, "delete it: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L".hidden", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_INVALID_NAME, "set properties, bad name: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, 8, NULL, 0)) == ERROR_BUFFER_TOO_SMALL, "set properties, short cb: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", NULL, 0, NULL, 0)) == ERROR_BUFFER_INVALID, "set properties, NULL: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(nobook, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_CANNOT_OPEN_PHONEBOOK, "set properties, missing book: %lu", r);
    re[0].dwSize = 8;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_INVALID_SIZE, "set properties, bad size: %lu", r);
    rea.dwSize = sizeof rea;
    CHECK((r = RasSetEntryPropertiesA(NULL, "New entry", &rea, sizeof rea, NULL, 0)) == 0, "set properties A: %lu", r);
    CHECK((r = RasDeleteEntryA(NULL, "New entry")) == 0, "delete it A: %lu", r);

    /* RasDeleteEntry, RasRenameEntry, subentries, custom auth data, the edit dialog: the entry is missing */
    CHECK((r = RasDeleteEntryW(NULL, L"My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete: %lu", r);
    CHECK((r = RasDeleteEntryA(NULL, "My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete A: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, NULL)) == ERROR_INVALID_PARAMETER, "delete NULL: %lu", r);
    CHECK((r = RasDeleteEntryW(nobook, L"My ISP")) == ERROR_CANNOT_OPEN_PHONEBOOK, "delete, missing book: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"My ISP", L"Other")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "rename: %lu", r);
    CHECK((r = RasRenameEntryA(NULL, "My ISP", "Other")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "rename A: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"My ISP", L"")) == ERROR_INVALID_NAME, "rename to an empty name: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, NULL, L"Other")) == ERROR_INVALID_PARAMETER, "rename NULL: %lu", r);
    /* (not in mingw's i386 import library) */
    DWORD (WINAPI *DeleteSub)(const WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(GetModuleHandleW(L"rasapi32.dll"), "RasDeleteSubEntryW");
    CHECK(DeleteSub && (r = DeleteSub(NULL, L"My ISP", 1)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete subentry: %lu", r);
    BYTE auth[4] = { 1, 2, 3, 4 };
    CHECK((r = RasSetCustomAuthDataW(NULL, L"My ISP", auth, sizeof auth)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "custom auth data: %lu", r);
    CHECK((r = RasEditPhonebookEntryW(NULL, NULL, L"My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "edit dialog: %lu", r);
    CHECK((r = RasCreatePhonebookEntryW(NULL, NULL)) == ERROR_NOT_SUPPORTED, "create dialog (no entry editor): %lu", r);

    /* RasValidateEntryName */
    CHECK((r = RasValidateEntryNameW(NULL, L"My VPN")) == 0, "validate a free name: %lu", r);
    CHECK((r = RasValidateEntryNameA(NULL, "My VPN")) == 0, "validate A: %lu", r);
    const WCHAR *badnames[] = { L"", L".dot", L"   ", L"tab\there", L"a\\b" };
    for (int i = 0; i < 5; i++) CHECK((r = RasValidateEntryNameW(NULL, badnames[i])) == ERROR_INVALID_NAME, "validate bad name %d: %lu", i, r);
    /* Win11 26100 (sweep103 s103_mprapi_ras.112): NULL entry name -> ERROR_INVALID_PARAMETER (87). */
    CHECK((r = RasValidateEntryNameW(NULL, NULL)) == ERROR_INVALID_PARAMETER, "validate NULL: %lu", r);
    CHECK((r = RasValidateEntryNameA(NULL, "")) == ERROR_INVALID_NAME, "validate A empty: %lu", r);
    static WCHAR longname[RAS_MaxEntryName + 2];
    for (int i = 0; i < RAS_MaxEntryName; i++) longname[i] = 'a';
    CHECK((r = RasValidateEntryNameW(NULL, longname)) == 0, "validate the longest name: %lu", r);
    longname[RAS_MaxEntryName] = 'a';
    CHECK((r = RasValidateEntryNameW(NULL, longname)) == ERROR_INVALID_NAME, "validate a name one too long: %lu", r);
    CHECK((r = RasValidateEntryNameW(nobook, L"My VPN")) == ERROR_CANNOT_OPEN_PHONEBOOK, "validate, missing book: %lu", r);

    /* RasGetErrorString: RAS errors and the system errors RAS functions return */
    WCHAR ws[512]; char as[512];
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, 512)) == 0 &&
          !lstrcmpW(ws, L"The system could not find the phone book entry for this connection."), "error string 623: %lu", r);
    CHECK((r = RasGetErrorStringA(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, as, sizeof as)) == 0 &&
          !strcmp(as, "The system could not find the phone book entry for this connection."), "error string A 623: %lu %s", r, as);
    UINT codes[] = { PENDING, ERROR_BUFFER_TOO_SMALL, ERROR_CANNOT_OPEN_PHONEBOOK, ERROR_INVALID_SIZE, ERROR_PORT_NOT_AVAILABLE,
                     ERROR_NO_DIALTONE, ERROR_AUTHENTICATION_FAILURE, ERROR_VPN_TIMEOUT, ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE };
    for (int i = 0; i < 10; i++) {
        ws[0] = 0;
        CHECK((r = RasGetErrorStringW(codes[i], ws, 512)) == 0 && ws[0] && ws[lstrlenW(ws) - 1] != '\n', "error string %u: %lu", codes[i], r);
    }
    CHECK((r = RasGetErrorStringW(0x7FFFFFFF, ws, 512)) == ERROR_INVALID_PARAMETER, "error string of an unknown code: %lu", r);
    CHECK((r = RasGetErrorStringW(ERROR_INVALID_SIZE, NULL, 512)) == ERROR_INVALID_PARAMETER, "error string, NULL buffer: %lu", r);
    /* Win11 26100 (sweep103 s103_mprapi_ras.004): RasGetErrorStringW truncates into buf on INSUFFICIENT_BUFFER. */
    lstrcpyW(ws, L"keep");
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, 10)) == ERROR_INSUFFICIENT_BUFFER && ws[0] != 0 && lstrlenW(ws) == 9,
          "error string, small buffer: %lu", r);
    int len = lstrlenW(L"The system could not find the phone book entry for this connection.");
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, len)) == ERROR_INSUFFICIENT_BUFFER, "error string, no room for the NUL: %lu", r);
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, len + 1)) == 0 && lstrlenW(ws) == len, "error string, exact size: %lu", r);
    CHECK((r = RasGetErrorStringA(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, as, len)) == ERROR_INSUFFICIENT_BUFFER, "error string A, small: %lu", r);
    CHECK((r = RasGetErrorStringA(0x7FFFFFFF, as, sizeof as)) == ERROR_INVALID_PARAMETER, "error string A, unknown: %lu", r);

    /* statistics, projection, subentry handles: no handle names a connection */
    RAS_STATS stats = { sizeof stats };
    CHECK((r = RasGetConnectionStatistics(bogus, &stats)) == ERROR_INVALID_HANDLE, "statistics: %lu", r);
    CHECK((r = RasGetLinkStatistics(bogus, 1, &stats)) == ERROR_INVALID_HANDLE, "link statistics: %lu", r);
    CHECK((r = RasGetConnectionStatistics(bogus, NULL)) == ERROR_INVALID_PARAMETER, "statistics, NULL: %lu", r);
    stats.dwSize = 8;
    CHECK((r = RasGetConnectionStatistics(bogus, &stats)) == ERROR_INVALID_SIZE, "statistics, bad size: %lu", r);
    RASPPPIPW ip = { sizeof ip }; cb = sizeof ip;
    CHECK((r = RasGetProjectionInfoW(bogus, RASP_PppIp, &ip, &cb)) == ERROR_INVALID_HANDLE, "projection: %lu", r);
    CHECK((r = RasGetProjectionInfoA(bogus, RASP_PppIp, &ip, &cb)) == ERROR_INVALID_HANDLE, "projection A: %lu", r);
    CHECK((r = RasGetProjectionInfoW(bogus, RASP_PppIp, &ip, NULL)) == ERROR_INVALID_PARAMETER, "projection, NULL lpcb: %lu", r);
    HRASCONN sub = bogus;
    CHECK((r = RasGetSubEntryHandleW(bogus, 1, &sub)) == ERROR_INVALID_HANDLE && sub == bogus, "subentry handle: %lu", r);
    CHECK((r = RasGetSubEntryHandleA(bogus, 1, NULL)) == ERROR_INVALID_PARAMETER, "subentry handle, NULL: %lu", r);

    /* Autodial: settings persist (HKCU), no address maps to an entry */
    BOOL en = 7;
    CHECK((r = RasGetAutodialEnableW(4242, &en)) == 0 && en == FALSE, "autodial enable default: %lu en %d", r, en);
    CHECK((r = RasSetAutodialEnableW(4242, TRUE)) == 0, "autodial enable set: %lu", r);
    CHECK((r = RasGetAutodialEnableA(4242, &en)) == 0 && en == TRUE, "autodial enable read back: %lu en %d", r, en);
    CHECK((r = RasGetAutodialEnableW(4243, &en)) == 0 && en == FALSE, "autodial, another location: %lu en %d", r, en);
    CHECK((r = RasSetAutodialEnableA(4242, FALSE)) == 0 && RasGetAutodialEnableW(4242, &en) == 0 && en == FALSE, "autodial disable: %lu", r);
    CHECK((r = RasGetAutodialEnableW(0, NULL)) == ERROR_INVALID_PARAMETER, "autodial enable, NULL: %lu", r);
    DWORD v = 99, vcb = sizeof v;
    CHECK((r = RasGetAutodialParamW(RASADP_SavedAddressesLimit, &v, &vcb)) == 0 && vcb == 4 && v == 100, "param limit: %lu v %lu", r, v);
    v = 99; vcb = sizeof v;
    CHECK((r = RasGetAutodialParamA(RASADP_ConnectionQueryTimeout, &v, &vcb)) == 0 && v == 60, "param query timeout: %lu v %lu", r, v);
    v = 1;
    CHECK((r = RasSetAutodialParamW(RASADP_FailedConnectionTimeout, &v, sizeof v)) == 0, "set param: %lu", r);
    v = 99; vcb = sizeof v;
    CHECK(RasGetAutodialParamW(RASADP_FailedConnectionTimeout, &v, &vcb) == 0 && v == 1, "param read back: %lu", v);
    v = 5;
    RasSetAutodialParamA(RASADP_FailedConnectionTimeout, &v, sizeof v);
    vcb = 2;
    CHECK((r = RasGetAutodialParamW(RASADP_LoginSessionDisable, &v, &vcb)) == ERROR_BUFFER_TOO_SMALL && vcb == 4, "param, small buffer: %lu cb %lu", r, vcb);
    vcb = 4;
    CHECK((r = RasGetAutodialParamW(99, &v, &vcb)) == ERROR_INVALID_PARAMETER, "param, unknown key: %lu", r);
    vcb = 0;
    CHECK((r = RasGetAutodialParamW(RASADP_LoginSessionDisable, NULL, &vcb)) == ERROR_BUFFER_TOO_SMALL && vcb == 4, "param, NULL value size query: %lu cb %lu", r, vcb);
    CHECK((r = RasGetAutodialParamW(RASADP_LoginSessionDisable, &v, NULL)) == ERROR_INVALID_PARAMETER, "param, NULL cb: %lu", r);
    CHECK((r = RasSetAutodialParamW(RASADP_LoginSessionDisable, &v, 2)) == ERROR_INVALID_SIZE, "set param, bad size: %lu", r);
    CHECK((r = RasSetAutodialParamW(99, &v, 4)) == ERROR_INVALID_PARAMETER, "set param, unknown key: %lu", r);
    RASAUTODIALENTRYW ade = { sizeof ade };
    cb = sizeof ade; n = 7;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", NULL, &ade, &cb, &n)) == ERROR_FILE_NOT_FOUND, "autodial address: %lu", r);
    CHECK((r = RasGetAutodialAddressA("www.example.com", NULL, NULL, &cb, &n)) == ERROR_FILE_NOT_FOUND, "autodial address A: %lu", r);
    DWORD resv = 0;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", &resv, &ade, &cb, &n)) == ERROR_INVALID_PARAMETER, "autodial address, reserved: %lu", r);
    CHECK((r = RasGetAutodialAddressW(NULL, NULL, &ade, &cb, &n)) == ERROR_INVALID_PARAMETER, "autodial address, NULL: %lu", r);
    ade.dwSize = 4;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", NULL, &ade, &cb, &n)) == ERROR_INVALID_SIZE, "autodial address, bad size: %lu", r);
    ade.dwSize = sizeof ade; lstrcpyW(ade.szEntry, L"My ISP");
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, &ade, sizeof ade, 1)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "map an address: %lu", r);
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, NULL, 0, 0)) == 0, "remove an address: %lu", r);
    CHECK((r = RasSetAutodialAddressA("www.example.com", 1, NULL, 0, 0)) == ERROR_INVALID_PARAMETER, "set address, reserved: %lu", r);
    ade.dwSize = 3;
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, &ade, sizeof ade, 1)) == ERROR_INVALID_SIZE, "set address, bad size: %lu", r);
    cb = 99; n = 7;
    CHECK((r = RasEnumAutodialAddressesW(NULL, &cb, &n)) == 0 && cb == 0 && n == 0, "enum addresses: %lu", r);
    cb = 99; n = 7;
    CHECK((r = RasEnumAutodialAddressesA(NULL, &cb, &n)) == 0 && cb == 0 && n == 0, "enum addresses A: %lu", r);
    CHECK((r = RasEnumAutodialAddressesW(NULL, NULL, &n)) == ERROR_INVALID_PARAMETER, "enum addresses, NULL: %lu", r);

    /* RasConnectionNotification flags (review 214 L2) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, 0)) == ERROR_INVALID_PARAMETER, "notification, no flag: %lu", r);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, RASCN_BandwidthAdded)) == ERROR_INVALID_PARAMETER, "notification, bandwidth on every connection: %lu", r);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, 0x10000)) == ERROR_INVALID_PARAMETER, "notification, unknown flag: %lu", r);
    CHECK((r = RasConnectionNotificationW(bogus, ev, RASCN_BandwidthRemoved)) == ERROR_INVALID_HANDLE, "notification, bandwidth of a bogus connection: %lu", r);
    CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child")) return child_main(argv[2]);
    HMODULE m = LoadLibraryW(L"rasapi32.dll");
    CHECK(m, "LoadLibrary(rasapi32.dll): error %lu", GetLastError());
    if (!m) return 1;
    enumconnw EnumConnW = (enumconnw)GetProcAddress(m, "RasEnumConnectionsW");
    enumconna EnumConnA = (enumconna)GetProcAddress(m, "RasEnumConnectionsA");
    enumentw EnumEntW = (enumentw)GetProcAddress(m, "RasEnumEntriesW");
    enumenta EnumEntA = (enumenta)GetProcAddress(m, "RasEnumEntriesA");
    statusw StatusW = (statusw)GetProcAddress(m, "RasGetConnectStatusW");
    hangup HangUpW = (hangup)GetProcAddress(m, "RasHangUpW"), HangUpA = (hangup)GetProcAddress(m, "RasHangUpA");
    notify NotifyW = (notify)GetProcAddress(m, "RasConnectionNotificationW"), NotifyA = (notify)GetProcAddress(m, "RasConnectionNotificationA");
    CHECK(EnumConnW && EnumConnA && EnumEntW && EnumEntA && StatusW && HangUpW && HangUpA && NotifyW && NotifyA, "exports");
    if (fails) return 1;
    HRASCONN bogus = (HRASCONN)(ULONG_PTR)0x1234;
    setup();

    /* RasEnumConnections: .NET's call (4 of its structs, the first dwSize set) and every ras.h version's size */
    static NETRASCONN net[4];
    DWORD cb = sizeof net, n = 4, r;
    net[0].dwSize = sizeof(NETRASCONN);
    r = EnumConnW((RASCONNW *)net, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, ".NET RASCONN (%u bytes): %lu, n %lu, cb %lu", (unsigned)sizeof(NETRASCONN), r, n, cb);
    CHECK(sizeof(NETRASCONN) == (sizeof(void *) == 8 ? 820 : 816), ".NET RASCONN size %u", (unsigned)sizeof(NETRASCONN));
    static RASCONNW cw[2];
    DWORD wsz[] = { sizeof(NETRASCONN), UP4(offsetof(RASCONNW, dwSubEntry) + 4), offsetof(RASCONNW, dwFlags), sizeof(RASCONNW),
        sizeof(RASCONNW) + 16 /* 0x601: guidCorrelationId */ };
    for (int i = 0; i < 5; i++) {
        cw[0].dwSize = wsz[i]; cb = sizeof cw; n = 7;
        r = EnumConnW(cw, &cb, &n);
        CHECK(r == 0 && n == 0 && cb == 0, "W size %lu: %lu, n %lu, cb %lu", wsz[i], r, n, cb);
    }
    cb = 0; n = 7;
    r = EnumConnW(NULL, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, "NULL buffer (size query): %lu, n %lu, cb %lu", r, n, cb);
    DWORD badsz[] = { 0, 4, sizeof(NETRASCONN) - 4, sizeof(RASCONNW) + 4, 0xFFFFFFFF };
    for (int i = 0; i < 5; i++) {
        cw[0].dwSize = badsz[i]; cb = sizeof cw; n = 7;
        r = EnumConnW(cw, &cb, &n);
        CHECK(r == ERROR_INVALID_SIZE && n == 7 && cb == sizeof cw, "bad size %lu: %lu (want 632), n %lu, cb %lu", badsz[i], r, n, cb);
    }
    cw[0].dwSize = sizeof(RASCONNW); n = 7;
    CHECK((r = EnumConnW(cw, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "NULL lpcb: %lu", r);
    cb = sizeof cw;
    CHECK((r = EnumConnW(cw, &cb, NULL)) == ERROR_INVALID_PARAMETER && cb == sizeof cw, "NULL lpcConnections: %lu", r);
    static RASCONNA ca[2];
    ca[0].dwSize = sizeof(RASCONNA); cb = sizeof ca; n = 7;
    r = EnumConnA(ca, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, "A: %lu, n %lu, cb %lu", r, n, cb);
    ca[0].dwSize = UP4(offsetof(RASCONNA, szPhonebook)); cb = sizeof ca; n = 7;   /* 0x400 */
    CHECK((r = EnumConnA(ca, &cb, &n)) == 0 && n == 0, "A 0x400 size: %lu", r);
    ca[0].dwSize = sizeof(RASCONNW); cb = sizeof ca; n = 7;   /* the W size is not an A size */
    CHECK((r = EnumConnA(ca, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "A with the W size: %lu", r);

    /* RasEnumEntries: no phonebook entries */
    static RASENTRYNAMEW ew[2];
    ew[0].dwSize = sizeof(RASENTRYNAMEW); cb = sizeof ew; n = 7;
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == 0 && n == 0 && cb == 0, "entries W: %lu, n %lu, cb %lu", r, n, cb);
    ew[0].dwSize = UP4(offsetof(RASENTRYNAMEW, dwFlags)); cb = sizeof ew; n = 7;   /* 0x401 */
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == 0 && n == 0, "entries W 0x401 size: %lu", r);
    ew[0].dwSize = 3; cb = sizeof ew; n = 7;
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "entries W bad size: %lu", r);
    CHECK((r = EnumEntW(NULL, NULL, ew, NULL, &n)) == ERROR_INVALID_PARAMETER, "entries W NULL lpcb: %lu", r);
    static RASENTRYNAMEA ea[2];
    ea[0].dwSize = sizeof(RASENTRYNAMEA); cb = sizeof ea; n = 7;
    CHECK((r = EnumEntA(NULL, NULL, ea, &cb, &n)) == 0 && n == 0 && cb == 0, "entries A: %lu, n %lu, cb %lu", r, n, cb);

    /* RasGetConnectStatus, RasHangUp: no handle names a connection */
    RASCONNSTATUSW st = { sizeof st };
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_HANDLE, "status of a bogus handle: %lu", r);
    st.dwSize = sizeof st + 44;   /* 0x601: two RASTUNNELENDPOINTs (20 bytes) and the substate */
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_HANDLE, "status, 0x601 size: %lu", r);
    st.dwSize = 5;
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_SIZE, "status, bad size: %lu", r);
    CHECK((r = HangUpW(bogus)) == ERROR_INVALID_HANDLE && (r = HangUpA(bogus)) == ERROR_INVALID_HANDLE, "hang up a bogus handle: %lu", r);

    /* RasConnectionNotification: every connection (INVALID_HANDLE_VALUE, .NET's call) registers; none ever changes */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((r = NotifyW(INVALID_HANDLE_VALUE, ev, RASCN_Connection | RASCN_Disconnection)) == 0, "notification W: %lu", r);
    CHECK((r = NotifyA(INVALID_HANDLE_VALUE, ev, RASCN_Connection)) == 0, "notification A: %lu", r);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "the event stays unsignalled");
    CHECK((r = NotifyW(bogus, ev, RASCN_Disconnection)) == ERROR_INVALID_HANDLE, "notification on a bogus connection: %lu", r);
    CHECK((r = NotifyW(INVALID_HANDLE_VALUE, NULL, RASCN_Connection)) == ERROR_INVALID_PARAMETER, "notification without an event: %lu", r);
    CloseHandle(ev);

    test_static();
    test_entries();
    test_options();
    test_credentials();
    test_rename_subentries();
    test_books();
    test_files();
    test_cross_process();
    cleanup();
    if (!fails) printf("RASAPI32 OK\n");
    return fails != 0;
}
