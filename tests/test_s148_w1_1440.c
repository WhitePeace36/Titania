/*
 * test_s148_w1_1440.c: Dual-arch regression tests for Sweep 148 Wave 1
 * (S148-OPEN-1, 2, 3, 4, 14, 17, 21 — live Win11 26100 parity):
 *   1. S148-OPEN-1: SDDL XA case-insensitive @USER./@RESOURCE./@DEVICE. +
 *      sechost!LocalGetConditionForString (@36), LocalGetStringForCondition (@28),
 *      LocalGetStringForRelativeAttribute (@28), I_ScQueryServiceConfig safe bogus handle
 *   2. S148-OPEN-17: sechost!CredBackupCredentials NULL token -> ERROR_ACCESS_DENIED (5)
 *   3. S148-OPEN-2: ntdll!RtlpConvertCultureNamesToLCIDs / RtlpConvertLCIDsToCultureNames
 *      PUNICODE_STRING ABI & raw-pointer STATUS_INVALID_PARAMETER (0xC000000D)
 *   4. S148-OPEN-3: AF_UNIX rejects SOCK_DGRAM/RAW/SEQPACKET (WSAEAFNOSUPPORT 10047)
 *      & unbound getsockname() fails WSAEINVAL (10022)
 *   5. S148-OPEN-4: wshtcpip.dll builtin + WSHGetProviderGuid(bogus -> 10022) +
 *      WSHGetSockaddrType(len=4 -> 10014)
 *   6. S148-OPEN-14: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) bad Type -> 10045,
 *      NSP_NOTIFY_HWND with hWnd=NULL -> WSA_IO_PENDING (997)
 *   7. S148-OPEN-21: WSAGetServiceClassNameByClassIdW/A unknown GUID -> 10065 (WSAEHOSTUNREACH)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <wincred.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TT_UNICODE_STRING;

typedef struct {
    unsigned short sun_family;
    char sun_path[108];
} TT_SOCKADDR_UN;

typedef struct {
    DWORD AddressInfo;
    DWORD EndpointInfo;
} TT_WSH_SOCKADDR_INFO;

/* ---- 1. S148-OPEN-1: SDDL XA + sechost @36/@28 ABI + I_ScQueryServiceConfig ---- */
static void test_sddl_and_sechost(void)
{
    /* SDDL XA conditional ACE with uppercase @USER., @RESOURCE., @DEVICE., mixed case */
    const WCHAR *cases[] = {
        L"D:(XA;;GA;;;WD;(@USER.Role == \"Admin\"))",
        L"D:(XA;;GA;;;WD;(@RESOURCE.Dept == \"Sec\"))",
        L"D:(XA;;GA;;;WD;(@DEVICE.Managed == 1))",
        L"D:(XA;;GA;;;WD;(@uSeR.Tag == \"Ok\"))",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG sd_len = 0;
        SetLastError(0);
        BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(cases[i], SDDL_REVISION_1, &sd, &sd_len);
        CHECK(ok && sd != NULL && sd_len >= 20, "SDDL XA[%zu] ok=%d err=%lu", i, ok, (unsigned long)GetLastError());
        if (sd) {
            LPWSTR rt = NULL;
            BOOL ok2 = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &rt, NULL);
            CHECK(ok2 && rt != NULL && wcsstr(rt, L"XA") != NULL, "SDDL XA[%zu] round-trip ok=%d", i, ok2);
            if (rt) LocalFree(rt);
            LocalFree(sd);
        }
    }
    /* Invalid condition still fails ERROR_INVALID_ACL (1336) */
    {
        PSECURITY_DESCRIPTOR sd = NULL;
        SetLastError(0);
        BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(XA;;GA;;;WD;(@BOGUS.Role == \"Admin\"))", SDDL_REVISION_1, &sd, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_ACL, "SDDL XA bad prefix ok=%d err=%lu", ok, (unsigned long)GetLastError());
        if (sd) LocalFree(sd);
    }

    HMODULE sh = LoadLibraryW(L"sechost.dll");
    CHECK(sh != NULL, "LoadLibraryW(sechost.dll)");
    if (!sh) return;

    typedef DWORD (WINAPI *str2cond_fn)(LPCWSTR, LPCWSTR *, BYTE **, ULONG *, void *, void *, void *, DWORD, DWORD);
    typedef DWORD (WINAPI *cond2str_fn)(const BYTE *, ULONG, LPWSTR *, ULONG *, void *, void *, BOOLEAN);
    typedef DWORD (WINAPI *relattr_fn)(LPCWSTR, LPCWSTR, DWORD, LPWSTR *, ULONG *, void *, void *);
    typedef DWORD (WINAPI *isc_qsc_fn)(SC_HANDLE, void *, ULONG *);

    str2cond_fn pS2C = (str2cond_fn)(void *)GetProcAddress(sh, "LocalGetConditionForString");
    cond2str_fn pC2S = (cond2str_fn)(void *)GetProcAddress(sh, "LocalGetStringForCondition");
    relattr_fn  pRel = (relattr_fn)(void *)GetProcAddress(sh, "LocalGetStringForRelativeAttribute");
    isc_qsc_fn  pQsc = (isc_qsc_fn)(void *)GetProcAddress(sh, "I_ScQueryServiceConfig");
    CHECK(pS2C && pC2S && pRel && pQsc, "sechost exports resolved");

    if (pS2C && pC2S) {
        /* Call in a loop to verify i386 @36 / @28 stack balance */
        for (int iter = 0; iter < 4; iter++) {
            BYTE *bin = NULL;
            ULONG blen = 0;
            LPCWSTR endp = NULL;
            const WCHAR *expr = L"(@USER.Role == \"Admin\")";
            DWORD r1 = pS2C(expr, &endp, &bin, &blen, NULL, NULL, NULL, 0, 0);
            CHECK(r1 == 0 && bin != NULL && blen >= 8 && memcmp(bin, "artx", 4) == 0 && endp == expr + wcslen(expr),
                  "LocalGetConditionForString iter=%d r=%lu len=%lu", iter, (unsigned long)r1, (unsigned long)blen);
            if (bin) {
                LPWSTR out_s = NULL;
                ULONG out_n = 0;
                DWORD r2 = pC2S(bin, blen, &out_s, &out_n, NULL, NULL, FALSE);
                CHECK(r2 == 0 && out_s != NULL && out_n == wcslen(out_s) &&
                      wcsstr(out_s, L"Role") && wcsstr(out_s, L"\"Admin\""),
                      "LocalGetStringForCondition iter=%d r=%lu", iter, (unsigned long)r2);
                if (out_s) LocalFree(out_s);
                LocalFree(bin);
            }
        }
    }
    if (pRel) {
        LPWSTR out = NULL;
        ULONG out_n = 0;
        DWORD r = pRel(L"@User", L"Role", 0, &out, &out_n, NULL, NULL);
        CHECK(r == 0 && out != NULL && wcscmp(out, L"@User.Role") == 0 && out_n == 10,
              "LocalGetStringForRelativeAttribute r=%lu n=%lu", (unsigned long)r, (unsigned long)out_n);
        if (out) LocalFree(out);
    }
    if (pQsc) {
        BYTE buf[64];
        ULONG sz = sizeof(buf);
        CHECK(pQsc(NULL, buf, &sz) == ERROR_INVALID_HANDLE, "I_ScQueryServiceConfig(NULL)");
        CHECK(pQsc((SC_HANDLE)(ULONG_PTR)0x1234, buf, NULL) == ERROR_INVALID_PARAMETER, "I_ScQueryServiceConfig(NULL sz)");
        sz = sizeof(buf);
        CHECK(pQsc((SC_HANDLE)(ULONG_PTR)0x1234, buf, &sz) == ERROR_INVALID_HANDLE, "I_ScQueryServiceConfig(bogus) safe");
    }
}

/* ---- 2. S148-OPEN-17: CredBackupCredentials NULL token -> ERROR_ACCESS_DENIED (5) ---- */
static void test_cred_backup(void)
{
    HMODULE sh = LoadLibraryW(L"sechost.dll");
    CHECK(sh != NULL, "LoadLibraryW(sechost.dll) for CredBackup");
    if (!sh) return;
    typedef BOOL (WINAPI *cred_bak_fn)(HANDLE, LPCWSTR, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *cred_res_fn)(LPCWSTR, void *, DWORD, DWORD);
    cred_bak_fn pBak = (cred_bak_fn)(void *)GetProcAddress(sh, "CredBackupCredentials");
    cred_res_fn pRes = (cred_res_fn)(void *)GetProcAddress(sh, "CredRestoreCredentials");
    CHECK(pBak && pRes, "CredBackupCredentials / CredRestoreCredentials resolved");
    if (!pBak || !pRes) return;

    WCHAR tmp_dir[MAX_PATH], bak_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(bak_path, MAX_PATH, L"%ls\\s148_w1_cb_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());

    SetLastError(0);
    CHECK(!pBak(NULL, NULL, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CredBackup(NULL, NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(NULL, L"", NULL, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "CredBackup(NULL, empty) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(NULL, bak_path, NULL, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "CredBackup(NULL, path) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak((HANDLE)(ULONG_PTR)0x1234, bak_path, NULL, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "CredBackup(bogus tok) err=%lu", (unsigned long)GetLastError());

    HANDLE hTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hTok) && hTok != NULL, "OpenProcessToken");
    if (hTok) {
        BYTE key[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
        /* Win11 26100: without backup privilege enabled, empty path fails ERROR_ACCESS_DENIED (5) first */
        SetLastError(0);
        CHECK(!pBak(hTok, L"", key, sizeof(key), 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "CredBackup(tok unpriv, empty) err=%lu", (unsigned long)GetLastError());
        TOKEN_PRIVILEGES tp = {0};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL), "enable SeBackupPrivilege");
        SetLastError(0);
        CHECK(!pBak(hTok, L"", key, sizeof(key), 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CredBackup(tok priv, empty) err=%lu", (unsigned long)GetLastError());
        CHECK(pBak(hTok, bak_path, key, sizeof(key), 0), "CredBackup(tok, valid path) err=%lu", (unsigned long)GetLastError());
        CHECK(pRes(bak_path, key, sizeof(key), 0), "CredRestore(valid path) err=%lu", (unsigned long)GetLastError());
        tp.Privileges[0].Attributes = 0;
        AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL);
        DeleteFileW(bak_path);
        CloseHandle(hTok);
    }
}

/* ---- 3. S148-OPEN-2: ntdll RtlpConvertCultureNamesToLCIDs / LCIDsToCultureNames ---- */
static void test_ntdll_culture_convert(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (!nt) return;

    typedef LONG (WINAPI *raw_fn)(const void *, void *);
    typedef LONG (WINAPI *us_fn)(const TT_UNICODE_STRING *, TT_UNICODE_STRING *);
    raw_fn pC2L_raw = (raw_fn)(void *)GetProcAddress(nt, "RtlpConvertCultureNamesToLCIDs");
    raw_fn pL2C_raw = (raw_fn)(void *)GetProcAddress(nt, "RtlpConvertLCIDsToCultureNames");
    us_fn  pC2L = (us_fn)(void *)pC2L_raw;
    us_fn  pL2C = (us_fn)(void *)pL2C_raw;
    CHECK(pC2L && pL2C, "RtlpConvert* exports resolved");
    if (!pC2L || !pL2C) return;

    /* Raw-pointer calls MUST fail STATUS_INVALID_PARAMETER (0xC000000D) leaving out untouched */
    {
        static const WCHAR raw_names[] = L"en-US\0de-DE\0";
        ULONG out_l[3] = { 0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu };
        CHECK((ULONG)pC2L_raw(raw_names, out_l) == 0xC000000Du &&
              out_l[0] == 0xDEADBEEFu && out_l[1] == 0xDEADBEEFu && out_l[2] == 0xDEADBEEFu,
              "raw c2l ok rejects 0xC000000D untouched");
        static const WCHAR raw_em[2] = { 0, 0 };
        ULONG out_em[2] = { 0x1111u, 0x2222u };
        CHECK((ULONG)pC2L_raw(raw_em, out_em) == 0xC000000Du && out_em[0] == 0x1111u,
              "raw c2l empty rejects 0xC000000D untouched");
        static const WCHAR raw_bd[] = L"xx-Bogus-S148\0";
        CHECK((ULONG)pC2L_raw(raw_bd, out_l) == 0xC000000Du, "raw c2l bogus rejects 0xC000000D");
        static const ULONG raw_lcids[3] = { 0x0409u, 0x0407u, 0u };
        WCHAR out_n[16] = { 1, 1, 1, 1 };
        CHECK((ULONG)pL2C_raw(raw_lcids, out_n) == 0xC000000Du && out_n[0] == 1 && out_n[1] == 1,
              "raw l2c ok rejects 0xC000000D untouched");
        static const ULONG raw_lem[1] = { 0u };
        CHECK((ULONG)pL2C_raw(raw_lem, out_n) == 0xC000000Du && out_n[0] == 1 && out_n[1] == 1,
              "raw l2c empty rejects 0xC000000D untouched");
    }

    /* Valid PUNICODE_STRING round-trip + short buffer + odd-length validation */
    {
        static const WCHAR names[] = L"en-US\0de-DE\0";
        TT_UNICODE_STRING in_n = { (USHORT)sizeof(names), (USHORT)sizeof(names), (WCHAR *)names };
        WCHAR lbuf[32] = { 0 };
        TT_UNICODE_STRING out_l = { 0, (USHORT)sizeof(lbuf), lbuf };
        LONG st = pC2L(&in_n, &out_l);
        CHECK(st == 0 && out_l.Length == 11 * sizeof(WCHAR) &&
              wcscmp(lbuf, L"0409") == 0 && wcscmp(lbuf + 5, L"0407") == 0 && lbuf[10] == 0,
              "PUNICODE_STRING c2l st=0x%08lx len=%u", (unsigned long)st, out_l.Length);

        WCHAR nbuf[32] = { 0 };
        TT_UNICODE_STRING out_n = { 0, (USHORT)sizeof(nbuf), nbuf };
        st = pL2C(&out_l, &out_n);
        CHECK(st == 0 && out_n.Length == 13 * sizeof(WCHAR) &&
              wcscmp(nbuf, L"en-US") == 0 && wcscmp(nbuf + 6, L"de-DE") == 0 && nbuf[12] == 0,
              "PUNICODE_STRING l2c st=0x%08lx len=%u", (unsigned long)st, out_n.Length);

        /* Too-small output buffer -> STATUS_BUFFER_TOO_SMALL (0xC0000023) */
        WCHAR tiny[4] = { 0 };
        TT_UNICODE_STRING out_tiny = { 0, (USHORT)sizeof(tiny), tiny };
        CHECK((ULONG)pC2L(&in_n, &out_tiny) == 0xC0000023u, "c2l tiny buf -> 0xC0000023");
        CHECK((ULONG)pL2C(&out_l, &out_tiny) == 0xC0000023u, "l2c tiny buf -> 0xC0000023");

        /* Odd Length -> STATUS_INVALID_PARAMETER (0xC000000D) */
        TT_UNICODE_STRING odd_in = { 3, 6, (WCHAR *)names };
        CHECK((ULONG)pC2L(&odd_in, &out_l) == 0xC000000Du, "c2l odd Length -> 0xC000000D");
    }
}

/* ---- 4. S148-OPEN-3: AF_UNIX SOCK_DGRAM 10047 & unbound getsockname 10022 ---- */
static void test_af_unix_edges(void)
{
    SOCKET s_dg = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(s_dg == INVALID_SOCKET && WSAGetLastError() == WSAEAFNOSUPPORT,
          "socket(AF_UNIX, SOCK_DGRAM, 0) s=%Ix err=%d", (size_t)s_dg, WSAGetLastError());
    if (s_dg != INVALID_SOCKET) closesocket(s_dg);

    SOCKET s_raw = socket(AF_UNIX, SOCK_RAW, 0);
    CHECK(s_raw == INVALID_SOCKET && WSAGetLastError() == WSAEAFNOSUPPORT,
          "socket(AF_UNIX, SOCK_RAW, 0) err=%d", WSAGetLastError());
    if (s_raw != INVALID_SOCKET) closesocket(s_raw);

    SOCKET s_seq = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    CHECK(s_seq == INVALID_SOCKET && WSAGetLastError() == WSAEAFNOSUPPORT,
          "socket(AF_UNIX, SOCK_SEQPACKET, 0) err=%d", WSAGetLastError());
    if (s_seq != INVALID_SOCKET) closesocket(s_seq);

    /* type=0 defaults to SOCK_STREAM */
    SOCKET s0 = socket(AF_UNIX, 0, 0);
    CHECK(s0 != INVALID_SOCKET, "socket(AF_UNIX, 0, 0) err=%d", WSAGetLastError());
    if (s0 != INVALID_SOCKET) {
        TT_SOCKADDR_UN got = { 0 };
        int glen = sizeof(got);
        CHECK(getsockname(s0, (struct sockaddr *)&got, &glen) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "unbound AF_UNIX getsockname err=%d", WSAGetLastError());

        /* Autobind with empty sun_path: getsockname must then succeed */
        TT_SOCKADDR_UN ab = { 0 };
        ab.sun_family = AF_UNIX;
        CHECK(bind(s0, (struct sockaddr *)&ab, sizeof(ab)) == 0, "AF_UNIX autobind err=%d", WSAGetLastError());
        glen = sizeof(got);
        CHECK(getsockname(s0, (struct sockaddr *)&got, &glen) == 0 && got.sun_family == AF_UNIX,
              "autobound AF_UNIX getsockname err=%d", WSAGetLastError());
        closesocket(s0);
    }

    /* Named bind + getsockname + connect client getsockname */
    char tmp_dir[MAX_PATH], spath[108];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(spath, sizeof(spath), "%ss148w1_%lu.sock", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(spath);

    SOCKET srv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(srv != INVALID_SOCKET, "AF_UNIX srv");
    if (srv != INVALID_SOCKET) {
        TT_SOCKADDR_UN sa = { 0 };
        sa.sun_family = AF_UNIX;
        strncpy(sa.sun_path, spath, sizeof(sa.sun_path) - 1);
        CHECK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0, "AF_UNIX bind err=%d", WSAGetLastError());
        TT_SOCKADDR_UN gn = { 0 };
        int gn_len = sizeof(gn);
        CHECK(getsockname(srv, (struct sockaddr *)&gn, &gn_len) == 0 && strcmp(gn.sun_path, spath) == 0,
              "bound AF_UNIX getsockname='%s'", gn.sun_path);
        CHECK(listen(srv, 2) == 0, "AF_UNIX listen");
        SOCKET cli = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0,
              "AF_UNIX connect err=%d", WSAGetLastError());
        if (cli != INVALID_SOCKET) {
            TT_SOCKADDR_UN cgn = { 0 };
            int cgn_len = sizeof(cgn);
            CHECK(getsockname(cli, (struct sockaddr *)&cgn, &cgn_len) == 0 && cgn.sun_family == AF_UNIX,
                  "connected client AF_UNIX getsockname err=%d", WSAGetLastError());
            closesocket(cli);
        }
        closesocket(srv);
    }
    DeleteFileA(spath);
}

/* ---- 5. S148-OPEN-4: wshtcpip.dll builtin + WSHGetProviderGuid + WSHGetSockaddrType ---- */
static void test_wshtcpip_and_wsh(void)
{
    HMODULE wsh = LoadLibraryW(L"wshtcpip.dll");
    CHECK(wsh != NULL, "LoadLibraryW(wshtcpip.dll) err=%lu", (unsigned long)GetLastError());
    HMODULE msw = LoadLibraryW(L"mswsock.dll");
    CHECK(msw != NULL, "LoadLibraryW(mswsock.dll)");

    typedef DWORD (WINAPI *wsh_map_fn)(void *, DWORD);
    typedef int   (WINAPI *wsh_guid_fn)(LPCWSTR, GUID *);
    typedef int   (WINAPI *wsh_satype_fn)(const void *, DWORD, TT_WSH_SOCKADDR_INFO *);

    if (wsh) {
        const char *exports[] = {
            "WSHAddressToString", "WSHEnumProtocols", "WSHGetBroadcastSockaddr", "WSHGetProviderGuid",
            "WSHGetSockaddrType", "WSHGetSocketInformation", "WSHGetWSAProtocolInfo", "WSHGetWildcardSockaddr",
            "WSHGetWinsockMapping", "WSHIoctl", "WSHJoinLeaf", "WSHNotify",
            "WSHOpenSocket", "WSHOpenSocket2", "WSHSetSocketInformation", "WSHStringToAddress"
        };
        for (size_t i = 0; i < sizeof(exports) / sizeof(exports[0]); i++) {
            CHECK(GetProcAddress(wsh, exports[i]) != NULL, "wshtcpip!%s present", exports[i]);
        }
        wsh_map_fn    pMap  = (wsh_map_fn)(void *)GetProcAddress(wsh, "WSHGetWinsockMapping");
        wsh_guid_fn   pGuid = (wsh_guid_fn)(void *)GetProcAddress(wsh, "WSHGetProviderGuid");
        wsh_satype_fn pType = (wsh_satype_fn)(void *)GetProcAddress(wsh, "WSHGetSockaddrType");
        if (pMap) CHECK(pMap(NULL, 0) > 0, "wshtcpip!WSHGetWinsockMapping size");
        if (pGuid) {
            GUID g = { 0 };
            CHECK(pGuid(L"Tcpip", &g) == 0 && g.Data1 == 0xE70F1AA0u, "wshtcpip!WSHGetProviderGuid(Tcpip)");
            CHECK(pGuid(L"TCPIP", &g) == 0, "wshtcpip!WSHGetProviderGuid(TCPIP)");
            CHECK(pGuid(L"NoSuchProviderS148", &g) == WSAEINVAL, "wshtcpip!WSHGetProviderGuid(bogus) == 10022");
            CHECK(pGuid(NULL, &g) == WSAEINVAL, "wshtcpip!WSHGetProviderGuid(NULL) == 10022");
        }
        if (pType) {
            struct sockaddr_in s4 = { 0 };
            s4.sin_family = AF_INET;
            s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            TT_WSH_SOCKADDR_INFO info = { 0, 0 };
            CHECK(pType(&s4, sizeof(s4), &info) == 0 && info.AddressInfo == 3 && info.EndpointInfo == 1,
                  "wshtcpip!WSHGetSockaddrType(127.0.0.1:0)");
            CHECK(pType(&s4, 4, &info) == WSAEFAULT, "wshtcpip!WSHGetSockaddrType(len=4) == 10014");
        }
        FreeLibrary(wsh);
    }
    if (msw) {
        wsh_guid_fn   pG4 = (wsh_guid_fn)(void *)GetProcAddress(msw, "Tcpip4_WSHGetProviderGuid");
        wsh_guid_fn   pG6 = (wsh_guid_fn)(void *)GetProcAddress(msw, "Tcpip6_WSHGetProviderGuid");
        wsh_satype_fn pT4 = (wsh_satype_fn)(void *)GetProcAddress(msw, "Tcpip4_WSHGetSockaddrType");
        wsh_satype_fn pT6 = (wsh_satype_fn)(void *)GetProcAddress(msw, "Tcpip6_WSHGetSockaddrType");
        CHECK(pG4 && pG6 && pT4 && pT6, "mswsock Tcpip4/6 WSH exports");
        if (pG4) {
            GUID g = { 0 };
            CHECK(pG4(L"Tcpip", &g) == 0, "Tcpip4_WSHGetProviderGuid(Tcpip)");
            CHECK(pG4(L"NoSuchProviderS148", &g) == WSAEINVAL, "Tcpip4_WSHGetProviderGuid(bogus) == 10022");
            CHECK(pG4(L"Tcpip6", &g) == WSAEINVAL, "Tcpip4_WSHGetProviderGuid(Tcpip6) == 10022");
        }
        if (pG6) {
            GUID g = { 0 };
            CHECK(pG6(L"Tcpip6", &g) == 0 && g.Data1 == 0xF9EAB0C0u, "Tcpip6_WSHGetProviderGuid(Tcpip6)");
            CHECK(pG6(L"Tcpip", &g) == WSAEINVAL, "Tcpip6_WSHGetProviderGuid(Tcpip) == 10022");
        }
        if (pT4) {
            struct sockaddr_in s4 = { 0 };
            s4.sin_family = AF_INET;
            TT_WSH_SOCKADDR_INFO info = { 0, 0 };
            CHECK(pT4(&s4, 4, &info) == WSAEFAULT, "Tcpip4_WSHGetSockaddrType(len=4) == 10014");
        }
        if (pT6) {
            struct sockaddr_in6 s6 = { 0 };
            s6.sin6_family = AF_INET6;
            s6.sin6_addr.s6_addr[15] = 1;
            TT_WSH_SOCKADDR_INFO info = { 0, 0 };
            CHECK(pT6(&s6, sizeof(s6), &info) == 0 && info.AddressInfo == 3 && info.EndpointInfo == 1,
                  "Tcpip6_WSHGetSockaddrType(::1)");
            CHECK(pT6(&s6, 4, &info) == WSAEFAULT, "Tcpip6_WSHGetSockaddrType(len=4) == 10014");
        }
        FreeLibrary(msw);
    }
}

/* ---- 6. S148-OPEN-14 & S148-OPEN-21: WSANSPIoctl & WSAGetServiceClassNameByClassId ---- */
static void test_nsp_and_service_class(void)
{
    WSAQUERYSETW qs = { 0 };
    qs.dwSize = sizeof(qs);
    qs.dwNameSpace = NS_NLA;
    HANDLE lh = NULL;
    CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "WSALookupServiceBeginW(NLA)");
    if (lh) {
        WSACOMPLETION comp = { 0 };
        DWORD ret = 0;
        comp.Type = (WSACOMPLETIONTYPE)99;
        int r = WSANSPIoctl(lh, 0x88000019u /* SIO_NSP_NOTIFY_CHANGE */, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP,
              "WSANSPIoctl(bad Type=99) r=%d err=%d", r, WSAGetLastError());

        memset(&comp, 0, sizeof(comp));
        comp.Type = NSP_NOTIFY_HWND;
        comp.Parameters.WindowMessage.hWnd = NULL;
        comp.Parameters.WindowMessage.uMsg = WM_USER + 1;
        r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
              "WSANSPIoctl(HWND=NULL) r=%d err=%d", r, WSAGetLastError());

        CHECK(WSALookupServiceEnd(lh) == 0, "WSALookupServiceEnd");
    }

    /* Unknown GUID -> WSAEHOSTUNREACH (10065) on both W and A; known SVCID_TCP(80) -> "http" */
    GUID bogus = { 0x12345678u, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    WCHAR wname[64] = { 0 };
    DWORD wlen = sizeof(wname);
    CHECK(WSAGetServiceClassNameByClassIdW(&bogus, wname, &wlen) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEHOSTUNREACH,
          "WSAGetServiceClassNameByClassIdW(bogus) err=%d", WSAGetLastError());
    char aname[64] = { 0 };
    DWORD alen = sizeof(aname);
    CHECK(WSAGetServiceClassNameByClassIdA(&bogus, aname, &alen) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEHOSTUNREACH,
          "WSAGetServiceClassNameByClassIdA(bogus) err=%d", WSAGetLastError());

    GUID tcp80 = { 0x00090050u, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    wlen = sizeof(wname);
    CHECK(WSAGetServiceClassNameByClassIdW(&tcp80, wname, &wlen) == 0 && wcscmp(wname, L"http") == 0,
          "WSAGetServiceClassNameByClassIdW(http)");
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    test_sddl_and_sechost();
    test_cred_backup();
    test_ntdll_culture_convert();
    test_af_unix_edges();
    test_wshtcpip_and_wsh();
    test_nsp_and_service_class();
    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "TEST_S148_W1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S148_W1_1440 OK\n");
    return 0;
}
