/*
 * Wave R1 Win11 26100 Parity Regression Test (Pass-2 v1 p8r2: 8 fixed bugs + siblings).
 *
 * Covers both exact differential-fuzzer triggers and end-to-end contracts across:
 *   1. AppModel: PackageIdFromFullName / VerifyPackageFullName double-dot names + roundtrip
 *   2. AppModel: OpenPackageInfoByFullName(ForUser) missing-before-reserved precedence
 *   3. State Repository: OpenState() unpackaged APPMODEL_ERROR_NO_PACKAGE + OpenStateExplicit lifecycle
 *   4. KernelBase: DeriveCapabilitySidsFromName(NULL / L"") + legacy & custom capability SIDs
 *   5. KernelBase: DnsHostnameToComputerNameExW (15-char no-dot-stop, ERROR_MORE_DATA len) vs W/A
 *   6. KernelBase: SystemTimeToTzSpecificLocalTimeEx / TzSpecificLocalTimeToSystemTimeEx empty key & valid roundtrip
 *   7. PerfLib: PerfStopProvider(NULL) == ERROR_INVALID_PARAMETER vs closed handle == ERROR_INVALID_HANDLE + lifecycle
 *   8. ShObj: CreateBoundaryDescriptorW/A(L"") preserves LastError + OpenPrivateNamespaceW duplicate alias rejection
 *   9. Normaliz: IdnToAscii / IdnToUnicode / IdnToNameprepUnicode C.2.1 control char rejection (0x01..0x1F, 0x7F)
 *  10. Profile: GetPrivateProfileSectionNamesW/A control-char trimming (0x01..0x20) without trimming high CP1252 bytes
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#ifndef PACKAGE_INFORMATION_BASIC
#define PACKAGE_INFORMATION_BASIC 0x00000000u
#endif
#ifndef APPMODEL_ERROR_NO_PACKAGE
#define APPMODEL_ERROR_NO_PACKAGE 15700u
#endif
#ifndef PRIVATE_NAMESPACE_FLAG_DESTROY
#define PRIVATE_NAMESPACE_FLAG_DESTROY 0x00000001u
#endif
#ifndef IDN_ALLOW_UNASSIGNED
#define IDN_ALLOW_UNASSIGNED 0x01u
#endif

#pragma pack(push, 4)
typedef struct R1_PACKAGE_VERSION {
    USHORT Revision;
    USHORT Build;
    USHORT Minor;
    USHORT Major;
} R1_PACKAGE_VERSION;

typedef struct R1_PACKAGE_ID {
    UINT32 reserved;
    UINT32 processorArchitecture;
    R1_PACKAGE_VERSION version;
    PWSTR name;
    PWSTR publisher;
    PWSTR resourceId;
    PWSTR publisherId;
} R1_PACKAGE_ID;
#pragma pack(pop)

typedef struct R1_PERF_COUNTERSET_INFO {
    GUID  CounterSetGuid;
    GUID  ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} R1_PERF_COUNTERSET_INFO;

typedef struct R1_PERF_COUNTER_INFO {
    ULONG     CounterId;
    ULONG     Type;
    ULONGLONG Attrib;
    ULONG     Size;
    ULONG     DetailLevel;
    LONG      Scale;
    ULONG     Offset;
} R1_PERF_COUNTER_INFO;

typedef struct R1_PERF_TEMPLATE {
    R1_PERF_COUNTERSET_INFO hdr;
    R1_PERF_COUNTER_INFO    c0;
} R1_PERF_TEMPLATE;

typedef struct R1_PERF_COUNTERSET_INSTANCE {
    GUID  CounterSetGuid;
    ULONG dwSize;
    ULONG InstanceId;
    ULONG InstanceNameOffset;
    ULONG InstanceNameSize;
} R1_PERF_COUNTERSET_INSTANCE;

static FARPROC get_proc(HMODULE m, const char *name) {
    return m ? GetProcAddress(m, name) : NULL;
}

/* 1. AppModel double-dot package names & OpenPackageInfoByFullName precedence */
static void test_appmodel(HMODULE kb) {
    typedef LONG (WINAPI *id_from_full_t)(LPCWSTR, UINT32, UINT32 *, BYTE *);
    typedef LONG (WINAPI *full_from_id_t)(const R1_PACKAGE_ID *, UINT32 *, PWSTR);
    typedef LONG (WINAPI *fam_from_id_t)(const R1_PACKAGE_ID *, UINT32 *, PWSTR);
    typedef LONG (WINAPI *verify_full_t)(LPCWSTR);
    typedef LONG (WINAPI *open_pkg_t)(LPCWSTR, UINT32, void **);
    typedef LONG (WINAPI *open_pkg_user_t)(PSID, LPCWSTR, UINT32, void **);
    typedef LONG (WINAPI *close_pkg_t)(void *);

    id_from_full_t pIdFromFull = (id_from_full_t)(void *)get_proc(kb, "PackageIdFromFullName");
    full_from_id_t pFullFromId = (full_from_id_t)(void *)get_proc(kb, "PackageFullNameFromId");
    fam_from_id_t  pFamFromId  = (fam_from_id_t)(void *)get_proc(kb, "PackageFamilyNameFromId");
    verify_full_t  pVerifyFull = (verify_full_t)(void *)get_proc(kb, "VerifyPackageFullName");
    open_pkg_t     pOpenPkg    = (open_pkg_t)(void *)get_proc(kb, "OpenPackageInfoByFullName");
    open_pkg_user_t pOpenPkgU  = (open_pkg_user_t)(void *)get_proc(kb, "OpenPackageInfoByFullNameForUser");
    close_pkg_t    pClosePkg   = (close_pkg_t)(void *)get_proc(kb, "ClosePackageInfo");
    CHECK(pIdFromFull && pFullFromId && pFamFromId && pVerifyFull && pOpenPkg && pOpenPkgU && pClosePkg,
          "appmodel exports missing");
    if (!pIdFromFull || !pFullFromId || !pFamFromId || !pVerifyFull || !pOpenPkg || !pOpenPkgU || !pClosePkg) return;

    /* Narrow bug: double-dot in package name (and sibling resourceId) must succeed as on Win11 26100 */
    BYTE buf[512];
    UINT32 blen = sizeof(buf);
    SetLastError(0x55AA1234u);
    LONG rc = pIdFromFull(L"Bad..Name_1.0.0.0_x64__8wekyb3d8bbwe", PACKAGE_INFORMATION_BASIC, &blen, buf);
    CHECK(rc == ERROR_SUCCESS && GetLastError() == 0x55AA1234u, "PackageIdFromFullName(Bad..Name) rc=%ld gle=%lu", (long)rc, (unsigned long)GetLastError());
    const R1_PACKAGE_ID *pid = (const R1_PACKAGE_ID *)buf;
    CHECK(pid->processorArchitecture == 9u && pid->version.Major == 1u && pid->version.Minor == 0u &&
          pid->name && wcscmp(pid->name, L"Bad..Name") == 0 &&
          pid->publisherId && wcscmp(pid->publisherId, L"8wekyb3d8bbwe") == 0,
          "Bad..Name parsed fields mismatch");

    /* Roundtrip back to full & family name */
    WCHAR full_out[256] = { 0 }, fam_out[256] = { 0 };
    UINT32 flen = 256, mlen = 256;
    CHECK(pFullFromId(pid, &flen, full_out) == ERROR_SUCCESS &&
          wcscmp(full_out, L"Bad..Name_1.0.0.0_x64__8wekyb3d8bbwe") == 0,
          "PackageFullNameFromId(Bad..Name) roundtrip failed");
    CHECK(pFamFromId(pid, &mlen, fam_out) == ERROR_SUCCESS &&
          wcscmp(fam_out, L"Bad..Name_8wekyb3d8bbwe") == 0,
          "PackageFamilyNameFromId(Bad..Name) roundtrip failed");

    /* Sibling VerifyPackageFullName & double-dot resourceId */
    CHECK(pVerifyFull(L"Bad..Name_1.0.0.0_x64__8wekyb3d8bbwe") == ERROR_SUCCESS, "VerifyPackageFullName(Bad..Name)");
    CHECK(pVerifyFull(L"Contoso.App_1.0.0.0_x64_res..1_8wekyb3d8bbwe") == ERROR_SUCCESS, "VerifyPackageFullName(res..1)");
    /* Leading/trailing dot and short name remain rejected */
    blen = sizeof(buf);
    CHECK(pIdFromFull(L".LeadDot_1.0.0.0_x64__8wekyb3d8bbwe", 0, &blen, buf) == ERROR_INVALID_PARAMETER, "leading dot rejected");
    blen = sizeof(buf);
    CHECK(pIdFromFull(L"TrailDot._1.0.0.0_x64__8wekyb3d8bbwe", 0, &blen, buf) == ERROR_INVALID_PARAMETER, "trailing dot rejected");
    blen = sizeof(buf);
    CHECK(pIdFromFull(L"Ab_1.0.0.0_x64__8wekyb3d8bbwe", 0, &blen, buf) == ERROR_INVALID_PARAMETER, "short name rejected");

    /* OpenPackageInfoByFullName(ForUser) precedence: missing -> ERROR_NOT_FOUND even with reserved != 0 */
    void *ref = (void *)(uintptr_t)0x1234;
    CHECK(pOpenPkg(L"Contoso.Missing_1.0.0.0_x64__8wekyb3d8bbwe", 1u, &ref) == ERROR_NOT_FOUND && ref == NULL,
          "OpenPackageInfoByFullName missing+reserved=1 must return ERROR_NOT_FOUND");
    CHECK(pOpenPkgU(NULL, L"Contoso.Missing_1.0.0.0_x64__8wekyb3d8bbwe", 1u, &ref) == ERROR_NOT_FOUND && ref == NULL,
          "OpenPackageInfoByFullNameForUser missing+reserved=1 must return ERROR_NOT_FOUND");
    CHECK(pOpenPkg(NULL, 0u, &ref) == ERROR_INVALID_PARAMETER, "OpenPackageInfoByFullName NULL");
    CHECK(pOpenPkg(L"bad_name", 1u, &ref) == ERROR_INVALID_PARAMETER, "OpenPackageInfoByFullName bad syntax");

    /* End-to-end installed package: reserved=1 -> ERROR_INVALID_PARAMETER, reserved=0 -> open+close */
    const WCHAR *pkg = L"Titania.R1Pkg_1.0.0.0_x64__8wekyb3d8bbwe";
    WCHAR regpath[512];
    _snwprintf(regpath, 512,
               L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages\\%ls",
               pkg);
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, regpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *pdir = L"C:\\Program Files\\WindowsApps\\Titania.R1Pkg";
        RegSetValueExW(hk, L"Path", 0, REG_SZ, (const BYTE *)pdir, (DWORD)(wcslen(pdir) + 1) * 2);
        RegCloseKey(hk);
        CHECK(pOpenPkg(pkg, 1u, &ref) == ERROR_INVALID_PARAMETER, "installed pkg with reserved=1 -> INVALID_PARAMETER");
        CHECK(pOpenPkg(pkg, 0u, &ref) == ERROR_SUCCESS && ref != NULL, "installed pkg with reserved=0 -> SUCCESS");
        if (ref) CHECK(pClosePkg(ref) == ERROR_SUCCESS, "ClosePackageInfo");
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, regpath);
    }
}

/* 2. OpenState unpackaged + OpenStateExplicit lifecycle */
static void test_state(HMODULE kb) {
    typedef HANDLE (WINAPI *open_state_t)(void);
    typedef HANDLE (WINAPI *open_state_exp_t)(HANDLE, LPCWSTR);
    typedef BOOL   (WINAPI *close_state_t)(HANDLE);
    typedef BOOL   (WINAPI *get_ver_t)(HANDLE, UINT32 *, void *);
    typedef BOOL   (WINAPI *set_ver_t)(HANDLE, UINT32);

    open_state_t     pOpen    = (open_state_t)(void *)get_proc(kb, "OpenState");
    open_state_exp_t pOpenExp = (open_state_exp_t)(void *)get_proc(kb, "OpenStateExplicit");
    close_state_t    pClose   = (close_state_t)(void *)get_proc(kb, "CloseState");
    get_ver_t        pGetVer  = (get_ver_t)(void *)get_proc(kb, "GetStateVersion");
    set_ver_t        pSetVer  = (set_ver_t)(void *)get_proc(kb, "SetStateVersion");
    CHECK(pOpen && pOpenExp && pClose && pGetVer && pSetVer, "state exports missing");
    if (!pOpen || !pOpenExp || !pClose || !pGetVer || !pSetVer) return;

    SetLastError(0x55AA1234u);
    HANDLE h0 = pOpen();
    CHECK(h0 == NULL && GetLastError() == APPMODEL_ERROR_NO_PACKAGE,
          "OpenState unpackaged expected NULL + 15700, got %p gle=%lu", h0, (unsigned long)GetLastError());

    HANDLE h1 = pOpenExp(NULL, L"Titania.R1State_8wekyb3d8bbwe");
    CHECK(h1 != NULL, "OpenStateExplicit failed");
    if (h1) {
        UINT32 v = 0;
        CHECK(pSetVer(h1, 77u) && pGetVer(h1, &v, NULL) && v == 77u, "StateVersion roundtrip");
        CHECK(pClose(h1), "CloseState(h1)");
        CHECK(!pClose(h1) && GetLastError() == ERROR_INVALID_HANDLE, "CloseState double close");
    }
    CHECK(!pClose(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CloseState(NULL)");
}

/* 3. DeriveCapabilitySidsFromName(NULL/L"") & happy path */
static void test_derive_cap_sid(HMODULE kb) {
    typedef BOOL (WINAPI *dcs_t)(LPCWSTR, PSID **, DWORD *, PSID **, DWORD *);
    dcs_t pDCS = (dcs_t)(void *)get_proc(kb, "DeriveCapabilitySidsFromName");
    CHECK(pDCS != NULL, "DeriveCapabilitySidsFromName missing");
    if (!pDCS) return;

    PSID *g1 = NULL, *c1 = NULL, *g2 = NULL, *c2 = NULL;
    DWORD gc1 = 0, cc1 = 0, gc2 = 0, cc2 = 0;

    SetLastError(0x55AA1234u);
    BOOL ok1 = pDCS(NULL, &g1, &gc1, &c1, &cc1);
    DWORD gle1 = GetLastError();
    CHECK(ok1 && gle1 == 0x55AA1234u && gc1 == 1 && cc1 == 1 && g1 && c1 &&
          IsValidSid(g1[0]) && IsValidSid(c1[0]),
          "DeriveCapabilitySidsFromName(NULL) ok=%d gle=%lu gc=%lu cc=%lu",
          ok1, (unsigned long)gle1, (unsigned long)gc1, (unsigned long)cc1);

    SetLastError(0x55AA1234u);
    BOOL ok2 = pDCS(L"", &g2, &gc2, &c2, &cc2);
    CHECK(ok2 && GetLastError() == 0x55AA1234u && gc2 == 1 && cc2 == 1 &&
          EqualSid(g1[0], g2[0]) && EqualSid(c1[0], c2[0]),
          "DeriveCapabilitySidsFromName(L\"\") should match NULL derivation");

    if (ok1) { LocalFree(g1[0]); LocalFree(g1); LocalFree(c1[0]); LocalFree(c1); }
    if (ok2) { LocalFree(g2[0]); LocalFree(g2); LocalFree(c2[0]); LocalFree(c2); }

    /* Legacy internetClient & NULL out-param validation */
    PSID *g3 = NULL, *c3 = NULL;
    DWORD gc3 = 0, cc3 = 0;
    CHECK(pDCS(L"internetClient", &g3, &gc3, &c3, &cc3) && gc3 == 1 && cc3 == 1 &&
          *GetSidSubAuthorityCount(c3[0]) == 2 && *GetSidSubAuthority(c3[0], 1) == 1,
          "DeriveCapabilitySidsFromName(internetClient)");
    if (g3) { LocalFree(g3[0]); LocalFree(g3); }
    if (c3) { LocalFree(c3[0]); LocalFree(c3); }

    CHECK(!pDCS(L"internetClient", NULL, &gc3, &c3, &cc3) && GetLastError() == ERROR_INVALID_PARAMETER,
          "DeriveCapabilitySidsFromName NULL out param");
}

/* 4. DnsHostnameToComputerNameExW vs DnsHostnameToComputerNameW/A */
static void test_dns_to_compname(HMODULE kb, HMODULE k32) {
    typedef BOOL (WINAPI *exw_t)(LPCWSTR, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *w_t)(LPCWSTR, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *a_t)(LPCSTR, LPSTR, DWORD *);

    exw_t pExW = (exw_t)(void *)get_proc(kb, "DnsHostnameToComputerNameExW");
    w_t   pW   = (w_t)(void *)get_proc(k32, "DnsHostnameToComputerNameW");
    a_t   pA   = (a_t)(void *)get_proc(k32, "DnsHostnameToComputerNameA");
    CHECK(pExW && pW && pA, "DnsHostnameToComputerName exports missing");
    if (!pExW || !pW || !pA) return;

    WCHAR nb[32] = { 0 };
    DWORD sz = 32;
    SetLastError(0x55AA1234u);
    CHECK(pExW(L"my-host.example.com", nb, &sz) && GetLastError() == 0x55AA1234u &&
          sz == 15 && wcscmp(nb, L"MY-HOST.EXAMPLE") == 0,
          "ExW(my-host.example.com) got sz=%lu '%ls'", (unsigned long)sz, nb);

    DWORD small_sz = 2;
    CHECK(!pExW(L"my-host.example.com", nb, &small_sz) &&
          GetLastError() == ERROR_MORE_DATA && small_sz == 15,
          "ExW small buf got gle=%lu need=%lu", (unsigned long)GetLastError(), (unsigned long)small_sz);

    DWORD exact_fail = 15;
    CHECK(!pExW(L"my-host.example.com", nb, &exact_fail) &&
          GetLastError() == ERROR_MORE_DATA && exact_fail == 15,
          "ExW sz=15 (no NUL room) must fail ERROR_MORE_DATA need=15");

    DWORD exact_ok = 16;
    memset(nb, 0, sizeof(nb));
    CHECK(pExW(L"my-host.example.com", nb, &exact_ok) && exact_ok == 15 &&
          wcscmp(nb, L"MY-HOST.EXAMPLE") == 0, "ExW sz=16 exact fit");

    sz = 32;
    CHECK(pExW(L"ab.c", nb, &sz) && sz == 4 && wcscmp(nb, L"AB.C") == 0, "ExW short dotted name");

    /* Sibling W/A keep first-dot truncation + need=len+1 */
    sz = 32;
    CHECK(pW(L"my-host.example.com", nb, &sz) && sz == 7 && wcscmp(nb, L"MY-HOST") == 0,
          "DnsHostnameToComputerNameW truncates at dot");
    small_sz = 2;
    CHECK(!pW(L"my-host.example.com", nb, &small_sz) && GetLastError() == ERROR_MORE_DATA && small_sz == 8,
          "DnsHostnameToComputerNameW need=len+1");

    char nba[32] = { 0 };
    DWORD sza = 32;
    CHECK(pA("my-host.example.com", nba, &sza) && sza == 7 && strcmp(nba, "MY-HOST") == 0,
          "DnsHostnameToComputerNameA truncates at dot");
}

/* 5. SystemTimeToTzSpecificLocalTimeEx & TzSpecificLocalTimeToSystemTimeEx */
static void test_tz_ex(HMODULE kb) {
    typedef BOOL (WINAPI *tzex_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
    tzex_t pS2L = (tzex_t)(void *)get_proc(kb, "SystemTimeToTzSpecificLocalTimeEx");
    tzex_t pL2S = (tzex_t)(void *)get_proc(kb, "TzSpecificLocalTimeToSystemTimeEx");
    CHECK(pS2L && pL2S, "TzSpecificLocalTimeEx exports missing");
    if (!pS2L || !pL2S) return;

    DYNAMIC_TIME_ZONE_INFORMATION dtz;
    memset(&dtz, 0, sizeof(dtz));
    dtz.Bias = 300;
    dtz.DaylightBias = -60;
    dtz.StandardDate.wMonth = 11; dtz.StandardDate.wDay = 1; dtz.StandardDate.wHour = 2;
    dtz.DaylightDate.wMonth = 3;  dtz.DaylightDate.wDay = 2; dtz.DaylightDate.wHour = 2;
    dtz.DynamicDaylightTimeDisabled = TRUE;

    SYSTEMTIME utc = { 2024, 1, 1, 15, 18, 30, 0, 0 };
    SYSTEMTIME loc = { 0 }, rt = { 0 };

    CHECK(!pS2L(&dtz, &utc, &loc), "S2L empty key + DynDisabled=TRUE must fail");
    CHECK(!pL2S(&dtz, &utc, &rt),  "L2S empty key + DynDisabled=TRUE must fail");

    dtz.DynamicDaylightTimeDisabled = FALSE;
    CHECK(!pS2L(&dtz, &utc, &loc), "S2L empty key + empty StandardName must fail");

    /* Valid registry TimeZoneKeyName roundtrip (winter PST = UTC-8, summer PDT = UTC-7) */
    memset(&dtz, 0, sizeof(dtz));
    wcscpy(dtz.TimeZoneKeyName, L"Pacific Standard Time");
    SYSTEMTIME utc_w = { 2024, 1, 1, 15, 18, 30, 0, 0 };
    SYSTEMTIME utc_s = { 2024, 7, 1, 15, 18, 30, 0, 0 };
    CHECK(pS2L(&dtz, &utc_w, &loc) && loc.wHour == 10 && loc.wMinute == 30,
          "PST winter S2L got %02u:%02u", loc.wHour, loc.wMinute);
    CHECK(pL2S(&dtz, &loc, &rt) && rt.wHour == 18 && rt.wMinute == 30,
          "PST winter L2S roundtrip got %02u:%02u", rt.wHour, rt.wMinute);
    CHECK(pS2L(&dtz, &utc_s, &loc) && loc.wHour == 11 && loc.wMinute == 30,
          "PDT summer S2L got %02u:%02u", loc.wHour, loc.wMinute);
    CHECK(pL2S(&dtz, &loc, &rt) && rt.wHour == 18 && rt.wMinute == 30,
          "PDT summer L2S roundtrip got %02u:%02u", rt.wHour, rt.wMinute);

    /* NULL dtz uses current/host timezone and roundtrips */
    CHECK(pS2L(NULL, &utc_w, &loc) && pL2S(NULL, &loc, &rt) &&
          rt.wYear == utc_w.wYear && rt.wMonth == utc_w.wMonth &&
          rt.wDay == utc_w.wDay && rt.wHour == utc_w.wHour && rt.wMinute == utc_w.wMinute,
          "NULL dtz roundtrip failed");
}

/* 6. PerfStopProvider(NULL) == ERROR_INVALID_PARAMETER + full lifecycle */
static void test_perflib(void) {
    HMODULE adv = LoadLibraryA("advapi32.dll");
    typedef ULONG (WINAPI *start_t)(LPGUID, void *, HANDLE *);
    typedef ULONG (WINAPI *stop_t)(HANDLE);
    typedef ULONG (WINAPI *setinfo_t)(HANDLE, R1_PERF_COUNTERSET_INFO *, ULONG);
    typedef R1_PERF_COUNTERSET_INSTANCE *(WINAPI *create_i_t)(HANDLE, LPCGUID, LPCWSTR, ULONG);
    typedef ULONG (WINAPI *set_u32_t)(HANDLE, R1_PERF_COUNTERSET_INSTANCE *, ULONG, ULONG);
    typedef ULONG (WINAPI *del_i_t)(HANDLE, R1_PERF_COUNTERSET_INSTANCE *);

    start_t    pStart   = (start_t)(void *)get_proc(adv, "PerfStartProvider");
    stop_t     pStop    = (stop_t)(void *)get_proc(adv, "PerfStopProvider");
    setinfo_t  pSetInfo = (setinfo_t)(void *)get_proc(adv, "PerfSetCounterSetInfo");
    create_i_t pCreate  = (create_i_t)(void *)get_proc(adv, "PerfCreateInstance");
    set_u32_t  pSetVal  = (set_u32_t)(void *)get_proc(adv, "PerfSetULongCounterValue");
    del_i_t    pDel     = (del_i_t)(void *)get_proc(adv, "PerfDeleteInstance");
    CHECK(pStart && pStop && pSetInfo && pCreate && pSetVal && pDel, "perflib exports missing");
    if (!pStart || !pStop || !pSetInfo || !pCreate || !pSetVal || !pDel) return;

    CHECK(pStop(NULL) == ERROR_INVALID_PARAMETER, "PerfStopProvider(NULL) must return 87");

    GUID prov = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID cset = { 0x55556666, 0x7777, 0x8888, { 9, 10, 11, 12, 13, 14, 15, 16 } };
    HANDLE hp = NULL;
    CHECK(pStart(&prov, NULL, &hp) == ERROR_SUCCESS && hp != NULL, "PerfStartProvider");
    R1_PERF_TEMPLATE tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.hdr.CounterSetGuid = cset;
    tpl.hdr.ProviderGuid = prov;
    tpl.hdr.NumCounters = 1;
    tpl.hdr.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
    tpl.c0.CounterId = 1;
    tpl.c0.Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
    tpl.c0.Size = 4;
    CHECK(pSetInfo(hp, &tpl.hdr, (ULONG)sizeof(tpl)) == ERROR_SUCCESS, "PerfSetCounterSetInfo");
    R1_PERF_COUNTERSET_INSTANCE *inst = pCreate(hp, &cset, L"r1inst", 1u);
    CHECK(inst != NULL, "PerfCreateInstance");
    if (inst) {
        CHECK(pSetVal(hp, inst, 1u, 123u) == ERROR_SUCCESS, "PerfSetULongCounterValue");
        CHECK(pDel(hp, inst) == ERROR_SUCCESS, "PerfDeleteInstance");
    }
    CHECK(pStop(hp) == ERROR_SUCCESS, "PerfStopProvider(hp)");
    CHECK(pStop(hp) == ERROR_INVALID_HANDLE, "PerfStopProvider(closed hp) must return 6");
}

/* 7. CreateBoundaryDescriptorW/A(L"") & OpenPrivateNamespaceW duplicate alias */
typedef struct R1PnsRaceArg {
    HANDLE       bd;
    const WCHAR *alias;
    HANDLE       go_ev;
    BOOL         create_mode;
    HANDLE       out_ns;
    DWORD        err;
} R1PnsRaceArg;

static DWORD WINAPI r1_pns_race_worker(LPVOID p) {
    R1PnsRaceArg *a = (R1PnsRaceArg *)p;
    WaitForSingleObject(a->go_ev, 5000);
    SetLastError(0);
    a->out_ns = a->create_mode
        ? CreatePrivateNamespaceW(NULL, a->bd, a->alias)
        : OpenPrivateNamespaceW(a->bd, a->alias);
    a->err = GetLastError();
    return 0;
}

static void test_shobj_ns(void) {
    SetLastError(0x55AA1234u);
    HANDLE bd_empty_w = CreateBoundaryDescriptorW(L"", 0);
    CHECK(bd_empty_w == NULL && GetLastError() == 0x55AA1234u,
          "CreateBoundaryDescriptorW(L\"\") expected NULL + untouched GLE, got %p gle=%lu",
          bd_empty_w, (unsigned long)GetLastError());

    SetLastError(0x55AA1234u);
    HANDLE bd_empty_a = CreateBoundaryDescriptorA("", 0);
    CHECK(bd_empty_a == NULL && GetLastError() == 0x55AA1234u,
          "CreateBoundaryDescriptorA(\"\") expected NULL + untouched GLE, got %p gle=%lu",
          bd_empty_a, (unsigned long)GetLastError());

    SetLastError(0x55AA1234u);
    CHECK(CreateBoundaryDescriptorW(NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBoundaryDescriptorW(NULL) -> INVALID_PARAMETER");

    WCHAR bd_name[64], alias1[64], alias2[64], ev_name1[96], ev_name2[96];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(bd_name, 64, L"R1_BD_%lu", (unsigned long)pid);
    _snwprintf(alias1,  64, L"R1_NS1_%lu", (unsigned long)pid);
    _snwprintf(alias2,  64, L"R1_NS2_%lu", (unsigned long)pid);
    _snwprintf(ev_name1, 96, L"%ls\\Ev", alias1);
    _snwprintf(ev_name2, 96, L"%ls\\Ev", alias2);

    HANDLE bd = CreateBoundaryDescriptorW(bd_name, 0);
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof(sid);
    CHECK(bd && CreateWellKnownSid(WinWorldSid, NULL, sid, &sid_sz) && AddSIDToBoundaryDescriptor(&bd, sid),
          "Boundary descriptor setup");
    if (!bd) return;

    HANDLE ns1 = CreatePrivateNamespaceW(NULL, bd, alias1);
    CHECK(ns1 != NULL, "CreatePrivateNamespaceW(alias1)");
    if (ns1) {
        /* Same process, same alias must fail ERROR_ALREADY_EXISTS */
        SetLastError(0);
        HANDLE ns_dup = OpenPrivateNamespaceW(bd, alias1);
        CHECK(ns_dup == NULL && GetLastError() == ERROR_ALREADY_EXISTS,
              "OpenPrivateNamespaceW(same alias) got %p gle=%lu", ns_dup, (unsigned long)GetLastError());
        if (ns_dup) ClosePrivateNamespace(ns_dup, 0);

        /* Same process, distinct alias must succeed and share objects */
        HANDLE ns2 = OpenPrivateNamespaceW(bd, alias2);
        CHECK(ns2 != NULL, "OpenPrivateNamespaceW(distinct alias2)");
        HANDLE ev1 = CreateEventW(NULL, TRUE, TRUE, ev_name1);
        HANDLE ev2 = ns2 ? OpenEventW(SYNCHRONIZE, FALSE, ev_name2) : NULL;
        CHECK(ev1 && ev2 && WaitForSingleObject(ev2, 0) == WAIT_OBJECT_0, "PrivateNamespace shared event across aliases");
        if (ev2) CloseHandle(ev2);
        if (ev1) CloseHandle(ev1);

        /* Closing ns1 frees alias1 so it can be reopened while ns2 keeps namespace alive */
        CHECK(ClosePrivateNamespace(ns1, 0), "ClosePrivateNamespace(ns1)");
        HANDLE ns1_reopen = OpenPrivateNamespaceW(bd, alias1);
        CHECK(ns1_reopen != NULL, "OpenPrivateNamespaceW(alias1) after close");
        if (ns1_reopen) ClosePrivateNamespace(ns1_reopen, PRIVATE_NAMESPACE_FLAG_DESTROY);
        if (ns2) ClosePrivateNamespace(ns2, 0);
    }
    DeleteBoundaryDescriptor(bd);

    /* Multi-threaded dup_alias race: losing creator/opener must NOT unlink a live namespace opened under another alias */
    {
        WCHAR r_bd_name[64], r_alias[64], r_other[64], r_ev2[96];
        _snwprintf(r_bd_name, 64, L"R1_BDR_%lu", (unsigned long)pid);
        _snwprintf(r_alias,   64, L"R1_NSR_%lu", (unsigned long)pid);
        _snwprintf(r_other,   64, L"R1_NSO_%lu", (unsigned long)pid);
        _snwprintf(r_ev2,     96, L"%ls\\Live", r_other);

        HANDLE rbd = CreateBoundaryDescriptorW(r_bd_name, 0);
        CHECK(rbd && AddSIDToBoundaryDescriptor(&rbd, sid), "race boundary setup");
        if (rbd) {
            HANDLE ns_live = CreatePrivateNamespaceW(NULL, rbd, r_other);
            HANDLE ev_live = ns_live ? CreateEventW(NULL, TRUE, TRUE, r_ev2) : NULL;
            CHECK(ns_live != NULL && ev_live != NULL, "race live namespace setup");

            if (ns_live) {
                for (int round = 0; round < 16; round++) {
                    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    R1PnsRaceArg args[4];
                    HANDLE th[4] = { 0 };
                    for (int t = 0; t < 4; t++) {
                        args[t].bd = rbd;
                        args[t].alias = r_alias;
                        args[t].go_ev = go_ev;
                        args[t].create_mode = FALSE;
                        args[t].out_ns = NULL;
                        args[t].err = 0;
                        th[t] = CreateThread(NULL, 0, r1_pns_race_worker, &args[t], 0, NULL);
                    }
                    SetEvent(go_ev);
                    WaitForMultipleObjects(4, th, TRUE, 5000);
                    int wins = 0, dups = 0;
                    for (int t = 0; t < 4; t++) {
                        if (th[t]) CloseHandle(th[t]);
                        if (args[t].out_ns) {
                            wins++;
                            ClosePrivateNamespace(args[t].out_ns, 0);
                        } else if (args[t].err == ERROR_ALREADY_EXISTS) {
                            dups++;
                        }
                    }
                    CloseHandle(go_ev);
                    CHECK(wins == 1 && dups == 3, "MT dup_alias open round %d: wins=%d dups=%d", round, wins, dups);
                    /* Live namespace must remain open and reachable under a third alias (backing file not unlinked) */
                    WCHAR r_probe[64];
                    _snwprintf(r_probe, 64, L"R1_NSP_%lu_%d", (unsigned long)pid, round);
                    HANDLE ns_p = OpenPrivateNamespaceW(rbd, r_probe);
                    CHECK(ns_p != NULL, "MT round %d: live namespace backing file intact", round);
                    if (ns_p) ClosePrivateNamespace(ns_p, 0);
                }
                CloseHandle(ev_live);
                ClosePrivateNamespace(ns_live, PRIVATE_NAMESPACE_FLAG_DESTROY);
            }

            /* Concurrent creators on the same alias + different boundaries: exactly 1 wins, losers fail ALREADY_EXISTS */
            for (int round = 0; round < 8; round++) {
                WCHAR cb_name[2][64], ca_name[64];
                _snwprintf(cb_name[0], 64, L"R1_CBD0_%lu_%d", (unsigned long)pid, round);
                _snwprintf(cb_name[1], 64, L"R1_CBD1_%lu_%d", (unsigned long)pid, round);
                _snwprintf(ca_name, 64, L"R1_CA_%lu_%d", (unsigned long)pid, round);
                HANDLE cbd[2] = { CreateBoundaryDescriptorW(cb_name[0], 0), CreateBoundaryDescriptorW(cb_name[1], 0) };
                if (cbd[0] && cbd[1] && AddSIDToBoundaryDescriptor(&cbd[0], sid) && AddSIDToBoundaryDescriptor(&cbd[1], sid)) {
                    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    R1PnsRaceArg args[2];
                    HANDLE th[2] = { 0 };
                    for (int t = 0; t < 2; t++) {
                        args[t].bd = cbd[t];
                        args[t].alias = ca_name;
                        args[t].go_ev = go_ev;
                        args[t].create_mode = TRUE;
                        args[t].out_ns = NULL;
                        args[t].err = 0;
                        th[t] = CreateThread(NULL, 0, r1_pns_race_worker, &args[t], 0, NULL);
                    }
                    SetEvent(go_ev);
                    WaitForMultipleObjects(2, th, TRUE, 5000);
                    int wins = 0, dups = 0;
                    for (int t = 0; t < 2; t++) {
                        if (th[t]) CloseHandle(th[t]);
                        if (args[t].out_ns) {
                            wins++;
                            ClosePrivateNamespace(args[t].out_ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
                        } else if (args[t].err == ERROR_ALREADY_EXISTS) {
                            dups++;
                        }
                    }
                    CloseHandle(go_ev);
                    CHECK(wins == 1 && dups == 1, "MT dup_alias create round %d: wins=%d dups=%d", round, wins, dups);
                }
                if (cbd[0]) DeleteBoundaryDescriptor(cbd[0]);
                if (cbd[1]) DeleteBoundaryDescriptor(cbd[1]);
            }
            DeleteBoundaryDescriptor(rbd);
        }
    }
}

/* 8. Normaliz: IdnToAscii / IdnToUnicode / IdnToNameprepUnicode C.2.1 control chars */
static void test_normaliz(HMODULE k32) {
    typedef int (WINAPI *idn_t)(DWORD, LPCWSTR, int, LPWSTR, int);
    idn_t pAscii = (idn_t)(void *)get_proc(k32, "IdnToAscii");
    idn_t pUni   = (idn_t)(void *)get_proc(k32, "IdnToUnicode");
    idn_t pPrep  = (idn_t)(void *)get_proc(k32, "IdnToNameprepUnicode");
    CHECK(pAscii && pUni && pPrep, "IDN exports missing");
    if (!pAscii || !pUni || !pPrep) return;

    WCHAR out[128];
    static const WCHAR *const kBad[] = {
        L"m\x00fcnchen.example.\x007frg",
        L"abc.\x0001.example.com",
        L"abc.\x001f.example.com",
        L"plain\x007f.com",
    };
    for (size_t i = 0; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
        SetLastError(0);
        CHECK(pAscii(0, kBad[i], -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
              "IdnToAscii(0) bad[%u] must fail ERROR_INVALID_NAME", (unsigned)i);
        SetLastError(0);
        CHECK(pAscii(IDN_ALLOW_UNASSIGNED, kBad[i], -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
              "IdnToAscii(ALLOW_UNASSIGNED) bad[%u] must fail ERROR_INVALID_NAME", (unsigned)i);
        SetLastError(0);
        CHECK(pPrep(0, kBad[i], -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
              "IdnToNameprepUnicode bad[%u] must fail ERROR_INVALID_NAME", (unsigned)i);
    }
    SetLastError(0);
    CHECK(pUni(0, L"example.\x007frg", -1, out, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToUnicode(0x7F) must fail ERROR_INVALID_NAME");

    /* Valid roundtrip */
    WCHAR asc[128] = { 0 }, uni[128] = { 0 };
    int ra = pAscii(0, L"m\x00fcnchen.example.org", -1, asc, 128);
    int ru = ra > 0 ? pUni(0, asc, -1, uni, 128) : 0;
    CHECK(ra > 0 && wcscmp(asc, L"xn--mnchen-3ya.example.org") == 0 &&
          ru > 0 && wcscmp(uni, L"m\x00fcnchen.example.org") == 0,
          "IDN roundtrip failed ra=%d ru=%d", ra, ru);
}

/* 9. Profile: INI control-char trimming (0x01..0x20) */
static void test_profile(void) {
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    DWORD tl = GetTempPathW(MAX_PATH, tmp);
    CHECK(tl > 0 && tl < MAX_PATH - 40, "GetTempPathW");
    _snwprintf(path, MAX_PATH, L"%lsr1_profile_%lu.ini", tmp, (unsigned long)GetCurrentProcessId());

    /* Exact mutated INI trigger from p8r2 mut_ini seed=8 m=1 */
    static const char kIni1[] = "[Sec1]\r\nKeyA=Hello\r\nNum=42\r\n:comment\r\n[Sec\x01\n\r\nKeyB=World\r\n";
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW ini1");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kIni1, (DWORD)(sizeof(kIni1) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    WCHAR sn[128] = { 0 }, val[64] = { 0 };
    DWORD rn = GetPrivateProfileSectionNamesW(sn, 128, path);
    DWORD rv = GetPrivateProfileStringW(L"Sec1", L"KeyA", L"D", val, 64, path);
    UINT  ri = GetPrivateProfileIntW(L"Sec1", L"Num", -1, path);
    CHECK(rn == 9 && memcmp(sn, L"Sec1\0Sec\0\0", 10 * sizeof(WCHAR)) == 0,
          "GetPrivateProfileSectionNamesW got rn=%lu", (unsigned long)rn);
    CHECK(rv == 5 && wcscmp(val, L"Hello") == 0 && ri == 42, "INI values mismatch");
    WritePrivateProfileStringW(NULL, NULL, NULL, path);

    /* Leading/trailing control chars trimmed; high CP1252 byte 0xE9 preserved */
    static const char kIni2[] = "[\x01\x02 TrimSec \x1f]\r\n\x03Key\x04=\x05Val\xE9\x06\r\n";
    hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kIni2, (DWORD)(sizeof(kIni2) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    memset(sn, 0, sizeof(sn));
    rn = GetPrivateProfileSectionNamesW(sn, 128, path);
    CHECK(rn == 8 && memcmp(sn, L"TrimSec\0\0", 9 * sizeof(WCHAR)) == 0,
          "TrimSec section name got rn=%lu", (unsigned long)rn);
    WCHAR wval[64] = { 0 };
    rv = GetPrivateProfileStringW(L"TrimSec", L"Key", L"MISS", wval, 64, path);
    CHECK(rv == 4 && wval[0] == L'V' && wval[1] == L'a' && wval[2] == L'l' && wval[3] == (WCHAR)0x00E9,
          "INI high byte 0xE9 preserved, got rv=%lu ch3=0x%04x", (unsigned long)rv, (unsigned)wval[3]);

    WritePrivateProfileStringW(NULL, NULL, NULL, path);
    DeleteFileW(path);
}

int main(void) {
    HMODULE kb  = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb && k32, "LoadLibrary kernelbase/kernel32");

    test_appmodel(kb);
    test_state(kb);
    test_derive_cap_sid(kb);
    test_dns_to_compname(kb, k32);
    test_tz_ex(kb);
    test_perflib();
    test_shobj_ns();
    test_normaliz(k32);
    test_profile();

    printf("test_fuzz_r1_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_FUZZ_R1_1440 OK\n");
        return 0;
    }
    return 1;
}
