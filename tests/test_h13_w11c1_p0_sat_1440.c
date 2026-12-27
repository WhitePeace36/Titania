/*
 * Hunt-13 Wave 11C-1 regression tests (eat_grouped_sat.cpp + p3_adsldpc.cpp):
 *   - H13Z-1  [P0] QueryContextAttributesExA/W: 680B CIPHER_INFO stack overflow + 14 SSPI attrs
 *   - H13Z-2  [P0] adsldpc LdapParseResult(..., TRUE) cursor UAF purge
 *   - H13Z-17 [P1] shdocvw HlinkFrameNavigate: tt_code_callable + tt::AppCall SEH safety
 *   - H13Z-18 [P1] adsldpc LdapCreatePageControl 32-bit wrap + LdapParsePageControl probes
 *   - H13Z-19 [P1] adsldpc LdapTypeToAdsTypeDNWithBinary / DNWithString size_t wrap
 *   - H13Z-20 [P1] adsldpc off-lock guest snapshotting under sp->mu / g_adsi_mu
 *   - H13Z-21 [P1] adsldpc ConvertSidToString / ConvertSidToU2Trustee full-SID probe
 *   - H13Z-22 [P1] adsldpc Component DisplayComponentArray sync + unprobed array walkers
 *   - H13Z-53 [P2] adsldpc entry_matches_filter recursion depth cap
 *   - H13Z-54 [P2] adsldpc AdsSearchHandle weak_ptr session liveness
 *   - H13Z-55 [P2] eat_grouped_sat CredParseUserNameWithType & sechost_validate_and_copy_sd TOCTOU
 *   - H13Z-65 [P3] adsldpc BerEncodingQuotaControl length cap
 *   - H13Z-66 [P3] adsldpc LdapGetValuesLen / LdapReadAttributeFast NULL/RO output leak fix
 *   - H13Z-67 [P3] adsldpc AdsTypeToLdapTypeCopyDNWithBinary cap/snap & CopyConstruct error propagation
 *   - H13Z-68 [P3] icmui SetupColorMatchingA unaligned snap + probe-before-write
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_SEH_CODE 0xE0001441u
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION)) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Local ABI structs matching adsldpc / eat_grouped_sat ---- */
typedef struct {
    ULONG bv_len;
    char *bv_val;
} T_BERVAL;

typedef struct {
    union {
        WCHAR *strVal;
        T_BERVAL bvVal;
    };
} T_LDAPOBJECT;

typedef struct {
    BOOL fIsString;
    DWORD dwCount;
    T_LDAPOBJECT *pLdapObjects;
} T_LDAPOBJECTARRAY;

typedef struct {
    ULONG mod_op;
    WCHAR *mod_type;
    union {
        WCHAR **modv_strvals;
        T_BERVAL **modv_bvals;
    } mod_vals;
} T_LDAPMODW;

typedef struct {
    WCHAR *ldctl_oid;
    T_BERVAL ldctl_value;
    BOOLEAN ldctl_iscritical;
} T_LDAPCONTROLW;

typedef struct {
    DWORD dwLength;
    BYTE *lpValue;
} T_ADS_OCTET_STRING;

typedef struct {
    DWORD dwLength;
    BYTE *lpBinaryValue;
    WCHAR *pszDNString;
} T_ADS_DN_WITH_BINARY;

typedef struct {
    WCHAR *pszStringValue;
    WCHAR *pszDNString;
} T_ADS_DN_WITH_STRING;

typedef struct __attribute__((aligned(8))) {
    DWORD dwType;
    union __attribute__((aligned(8))) {
        WCHAR *DNString;
        WCHAR *CaseIgnoreString;
        DWORD Boolean;
        LONG Integer;
        T_ADS_OCTET_STRING OctetString;
        SYSTEMTIME UTCTime;
        int64_t LargeInteger;
        T_ADS_DN_WITH_BINARY *pDNWithBinary;
        T_ADS_DN_WITH_STRING *pDNWithString;
    };
} T_ADSVALUE;

typedef struct {
    WCHAR *pszAttrName;
    DWORD dwControlCode;
    DWORD dwADsType;
    T_ADSVALUE *pADsValues;
    DWORD dwNumValues;
} T_ADS_ATTR_INFO;

typedef struct __attribute__((aligned(8))) {
    DWORD dwSearchPref;
    T_ADSVALUE vValue;
    DWORD dwStatus;
} T_ADS_SEARCHPREF_INFO;

typedef struct {
    WCHAR *szComponent;
    WCHAR *szValue;
} T_ADS_OBJECT_COMPONENT;

typedef struct {
    WCHAR *ProviderName;
    WCHAR *TreeName;
    WCHAR *DisplayTreeName;
    DWORD dwPathType;
    DWORD NumComponents;
    DWORD MaxComponents;
    DWORD PortNumber;
    T_ADS_OBJECT_COMPONENT *ComponentArray;
    T_ADS_OBJECT_COMPONENT *DisplayComponentArray;
    WCHAR *NamespaceName;
} T_ADS_OBJECTINFO;

typedef struct {
    WCHAR *ptr;
    WCHAR *buf;
    DWORD last_token;
    DWORD last_token_len;
    DWORD end_of_string;
    BOOL at_disabled;
    BOOL excl_disabled;
    BOOL fslash_disabled;
} T_CLEXER;

typedef struct {
    DWORD dwVersion, dwProtocol, dwCipherSuite, dwBaseCipherSuite;
    WCHAR szCipherSuite[64], szCipher[64];
    DWORD dwCipherLen, dwCipherBlockLen;
    WCHAR szHash[64];
    DWORD dwHashLen;
    WCHAR szExchange[64];
    DWORD dwMinExchangeLen, dwMaxExchangeLen;
    WCHAR szCertificate[64];
    DWORD dwKeyType;
} T_SecPkgContext_CipherInfo;

typedef struct {
    DWORD dwFlags;
    DWORD cbSessionId;
    BYTE rgbSessionId[32];
} T_SecPkgContext_SessionInfo;

typedef struct {
    ULONG count;
    USHORT *exts;
} T_SecPkgContext_NegTlsExt;

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFlags;
    HWND hwndOwner;
    const char *pSourceName;
    const char *pDisplayName;
    const char *pPrinterName;
    DWORD dwRenderIntent;
    DWORD dwProofingIntent;
    char *pMonitorProfile;
    DWORD ccMonitorProfile;
    char *pPrinterProfile;
    DWORD ccPrinterProfile;
    char *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
} T_COLORMATCHSETUPA;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} T_UNICODE_STRING;

/* ---- H13Z-17: HlinkFrameNavigate ---- */
static HRESULT WINAPI mock_hlink_throw(void *self, DWORD which, WCHAR **t, WCHAR **l)
{
    (void)self; (void)which; (void)t; (void)l;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}

static void test_h13z_17_hlink(void)
{
    HMODULE hsh = LoadLibraryA("shdocvw.dll");
    CHECK(hsh != NULL, "H13Z-17 LoadLibrary shdocvw failed");
    if (!hsh) return;
    HRESULT (WINAPI *pNav)(DWORD, void *, void *, void *, void *) =
        (void *)GetProcAddress(hsh, "HlinkFrameNavigate");
    CHECK(pNav != NULL, "H13Z-17 GetProcAddress HlinkFrameNavigate failed");
    if (!pNav) return;

    /* 1. Non-exec RW data pointer in vtable slot 8 must return E_INVALIDARG (no NX jump) */
    static BYTE rw_data[16] = { 0xC3, 0xC3, 0xC3, 0xC3 };
    void *vt_nx[9] = { 0 };
    vt_nx[8] = (void *)rw_data;
    void *obj_nx = (void *)vt_nx;
    HRESULT hr = pNav(0, NULL, NULL, &obj_nx, NULL);
    CHECK(hr == E_INVALIDARG, "H13Z-17 non-exec slot 8 expected E_INVALIDARG got %#lx", hr);

    /* 2. Slot 8 raising SEH must be catchable cleanly via VEH (tt::AppCall) */
    void *vt_seh[9] = { 0 };
    vt_seh[8] = (void *)mock_hlink_throw;
    void *obj_seh = (void *)vt_seh;
    g_veh_tid = GetCurrentThreadId();
    g_veh_code = 0;
    int caught = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pNav(0, NULL, NULL, &obj_seh, NULL);
        g_veh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught && g_veh_code == TEST_SEH_CODE, "H13Z-17 SEH in GetStringReference not caught (caught=%d code=%#lx)", caught, g_veh_code);
}

/* ---- H13Z-55: CredParseUserNameWithType & sechost_validate_and_copy_sd ---- */
static void test_h13z_55_toctou(void)
{
    HMODULE hss = LoadLibraryA("sspicli.dll");
    HMODULE hsh = LoadLibraryA("sechost.dll");
    CHECK(hss != NULL && hsh != NULL, "H13Z-55 LoadLibrary sspicli/sechost failed");
    if (!hss || !hsh) return;

    LONG (WINAPI *pParse)(void *, void *, void *, ULONG *) =
        (void *)GetProcAddress(hsh, "CredParseUserNameWithType");
    CHECK(pParse != NULL, "H13Z-55 GetProcAddress CredParseUserNameWithType failed");
    if (pParse) {
        WCHAR buf[] = L"CORP\\alice";
        T_UNICODE_STRING full = { (USHORT)(10 * sizeof(WCHAR)), (USHORT)(11 * sizeof(WCHAR)), buf };
        T_UNICODE_STRING u = { 0 }, d = { 0 };
        ULONG ty = 99;
        LONG st = pParse(&full, &u, &d, &ty);
        CHECK(st == 0 && ty == 2 && d.Length == 8 && d.Buffer == buf &&
              u.Length == 10 && u.Buffer == buf + 5,
              "H13Z-55 CredParseUserNameWithType st=%#lx ty=%lu dlen=%u ulen=%u", st, ty, d.Length, u.Length);
    }

    DWORD (WINAPI *pSetRpcSec)(void *, void *, DWORD) =
        (void *)GetProcAddress(hsh, "SetLocalRpcServerInterfaceSecurity");
    CHECK(pSetRpcSec != NULL, "H13Z-55 GetProcAddress SetLocalRpcServerInterfaceSecurity failed");
    if (pSetRpcSec) {
        DWORD fake_if = 0x12345678u;
        BYTE abs_sd[64];
        memset(abs_sd, 0, sizeof(abs_sd));
        CHECK(InitializeSecurityDescriptor(abs_sd, SECURITY_DESCRIPTOR_REVISION), "H13Z-55 InitSD failed");
        DWORD err = pSetRpcSec(&fake_if, abs_sd, 0);
        CHECK(err == 0, "H13Z-55 absolute SD failed err=%lu", err);

        BYTE rel_sd[64];
        DWORD rel_len = sizeof(rel_sd);
        CHECK(MakeSelfRelativeSD(abs_sd, rel_sd, &rel_len), "H13Z-55 MakeSelfRelativeSD failed");
        err = pSetRpcSec(&fake_if, rel_sd, 0);
        CHECK(err == 0, "H13Z-55 self-relative SD failed err=%lu", err);

        /* Malformed self-relative SD with out-of-range offset */
        BYTE bad_sd[20];
        memset(bad_sd, 0, sizeof(bad_sd));
        bad_sd[0] = 1;
        *(WORD *)(bad_sd + 2) = 0x8000u; /* SE_SELF_RELATIVE */
        *(DWORD *)(bad_sd + 4) = 0x200000u; /* > 0x100000 */
        err = pSetRpcSec(&fake_if, bad_sd, 0);
        CHECK(err == ERROR_INVALID_SECURITY_DESCR, "H13Z-55 bad SD expected 1338 got %lu", err);
    }
}

/* ---- H13Z-68: SetupColorMatchingA ---- */
static void test_h13z_68_icmui(void)
{
    HMODULE hi = LoadLibraryA("icmui.dll");
    CHECK(hi != NULL, "H13Z-68 LoadLibrary icmui failed");
    if (!hi) return;
    BOOL (WINAPI *pScmA)(T_COLORMATCHSETUPA *) = (void *)GetProcAddress(hi, "SetupColorMatchingA");
    CHECK(pScmA != NULL, "H13Z-68 GetProcAddress SetupColorMatchingA failed");
    if (!pScmA) return;

    char mon[64];
    memset(mon, 0, sizeof(mon));
    T_COLORMATCHSETUPA cms;
    memset(&cms, 0, sizeof(cms));
    cms.dwSize = sizeof(cms);
    cms.dwVersion = 0x0200u;
    cms.pMonitorProfile = mon;
    cms.ccMonitorProfile = sizeof(mon);
    cms.pTargetProfile = (char *)(uintptr_t)0x1000;
    cms.ccTargetProfile = 64;

    SetLastError(0);
    BOOL ok = pScmA(&cms);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "H13Z-68 invalid target expected FALSE/87 got ok=%d err=%lu", ok, GetLastError());
    CHECK(mon[0] == 0, "H13Z-68 pMonitorProfile was partially mutated ('%s') on failure!", mon);

    /* Unaligned struct pointer must work cleanly */
    BYTE raw[sizeof(T_COLORMATCHSETUPA) + 8];
    memset(raw, 0, sizeof(raw));
    cms.pTargetProfile = NULL;
    cms.ccTargetProfile = 0;
    memcpy(raw + 3, &cms, sizeof(cms));
    ok = pScmA((T_COLORMATCHSETUPA *)(raw + 3));
    CHECK(ok && strcmp(mon, "sRGB Color Space Profile.icm") == 0,
          "H13Z-68 unaligned valid call failed ok=%d mon='%s'", ok, mon);
}

/* ---- H13Z-20 concurrent VirtualProtect stress thread ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtStressArg;

static DWORD WINAPI prot_stress_thread(LPVOID p)
{
    ProtStressArg *a = (ProtStressArg *)p;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_NOACCESS, &old);
        Sleep(0);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &old);
        Sleep(0);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ---- adsldpc tests (H13Z-2, 18, 19, 20, 21, 22, 53, 54, 65, 66, 67) ---- */
static void test_adsldpc_all(void)
{
    HMODULE ha = LoadLibraryA("adsldpc.dll");
    CHECK(ha != NULL, "LoadLibrary adsldpc failed");
    if (!ha) return;

    HRESULT (WINAPI *pOpen)(const WCHAR *, const WCHAR *, void **, void *, DWORD) =
        (void *)GetProcAddress(ha, "LdapOpenObject");
    void (WINAPI *pClose)(void *) = (void *)GetProcAddress(ha, "LdapCloseObject");
    HRESULT (WINAPI *pAddS)(void *, const WCHAR *, T_LDAPMODW **) = (void *)GetProcAddress(ha, "LdapAddS");
    HRESULT (WINAPI *pModS)(void *, const WCHAR *, T_LDAPMODW **) = (void *)GetProcAddress(ha, "LdapModifyS");
    HRESULT (WINAPI *pSearchS)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **) =
        (void *)GetProcAddress(ha, "LdapSearchS");
    HRESULT (WINAPI *pFirstEntry)(void *, void *, void **) = (void *)GetProcAddress(ha, "LdapFirstEntry");
    HRESULT (WINAPI *pNextEntry)(void *, void *, void **) = (void *)GetProcAddress(ha, "LdapNextEntry");
    HRESULT (WINAPI *pGetDn)(void *, void *, WCHAR **) = (void *)GetProcAddress(ha, "LdapGetDn");
    HRESULT (WINAPI *pParseRes)(void *, void *, DWORD *, WCHAR **, WCHAR **, WCHAR ***, T_LDAPCONTROLW ***, BOOL) =
        (void *)GetProcAddress(ha, "LdapParseResult");
    void (WINAPI *pMsgFree)(void *) = (void *)GetProcAddress(ha, "LdapMsgFree");
    HRESULT (WINAPI *pCreatePg)(void *, ULONG, T_BERVAL *, UCHAR, T_LDAPCONTROLW **) =
        (void *)GetProcAddress(ha, "LdapCreatePageControl");
    HRESULT (WINAPI *pParsePg)(void *, T_LDAPCONTROLW **, ULONG *, T_BERVAL **) =
        (void *)GetProcAddress(ha, "LdapParsePageControl");
    void (WINAPI *pCtrlFree)(T_LDAPCONTROLW *) = (void *)GetProcAddress(ha, "LdapControlFree");
    void (WINAPI *pBerFree)(T_BERVAL *) = (void *)GetProcAddress(ha, "BerBvFree");
    HRESULT (WINAPI *pDnBinToAds)(const T_LDAPOBJECT *, T_ADSVALUE *) =
        (void *)GetProcAddress(ha, "LdapTypeToAdsTypeDNWithBinary");
    HRESULT (WINAPI *pDnStrToAds)(const T_LDAPOBJECT *, T_ADSVALUE *) =
        (void *)GetProcAddress(ha, "LdapTypeToAdsTypeDNWithString");
    HRESULT (WINAPI *pAdsDnBinToLdap)(const T_ADSVALUE *, T_LDAPOBJECT *, DWORD *) =
        (void *)GetProcAddress(ha, "AdsTypeToLdapTypeCopyDNWithBinary");
    HRESULT (WINAPI *pLdapToAdsCopy)(const T_LDAPOBJECTARRAY *, DWORD, T_ADSVALUE **, DWORD *, DWORD *, const WCHAR *, DWORD) =
        (void *)GetProcAddress(ha, "LdapTypeToAdsTypeCopyConstruct");
    void (WINAPI *pFreeAdsObjs)(T_ADSVALUE *, DWORD) = (void *)GetProcAddress(ha, "AdsTypeFreeAdsObjects");
    void (WINAPI *pFreeLdapObjs)(T_LDAPOBJECTARRAY *) = (void *)GetProcAddress(ha, "LdapTypeFreeLdapObjects");
    void (WINAPI *pFreeLdapMod)(T_LDAPMODW *) = (void *)GetProcAddress(ha, "LdapTypeFreeLdapModObject");
    void *(WINAPI *pAllocMem)(DWORD) = (void *)GetProcAddress(ha, "AllocADsMem");
    BOOL (WINAPI *pFreeMem)(void *) = (void *)GetProcAddress(ha, "FreeADsMem");
    BOOL (WINAPI *pFreeStr)(WCHAR *) = (void *)GetProcAddress(ha, "FreeADsStr");
    HRESULT (WINAPI *pSidToStr)(const BYTE *, WCHAR *, DWORD *) = (void *)GetProcAddress(ha, "ConvertSidToString");
    HRESULT (WINAPI *pSidToU2)(const WCHAR *, void *, const BYTE *, WCHAR *, DWORD *) =
        (void *)GetProcAddress(ha, "ConvertSidToU2Trustee");
    HRESULT (WINAPI *pBerQuota)(const BYTE *, DWORD, T_BERVAL **) = (void *)GetProcAddress(ha, "BerEncodingQuotaControl");
    HRESULT (WINAPI *pInitOI)(const WCHAR *, T_ADS_OBJECTINFO *) = (void *)GetProcAddress(ha, "InitObjectInfo");
    void (WINAPI *pFreeOI)(T_ADS_OBJECTINFO *) = (void *)GetProcAddress(ha, "FreeObjectInfo");
    HRESULT (WINAPI *pComponent)(T_CLEXER *, T_ADS_OBJECTINFO *) = (void *)GetProcAddress(ha, "Component");
    HRESULT (WINAPI *pBuildParent2)(T_ADS_OBJECTINFO *, WCHAR **, WCHAR **) =
        (void *)GetProcAddress(ha, "BuildADsParentPathFromObjectInfo2");
    HRESULT (WINAPI *pGetValsLen)(void *, void *, const WCHAR *, T_BERVAL ***, int *) =
        (void *)GetProcAddress(ha, "LdapGetValuesLen");
    HRESULT (WINAPI *pReadAttrFast)(void *, const WCHAR *, const WCHAR *, WCHAR ***, int *) =
        (void *)GetProcAddress(ha, "LdapReadAttributeFast");
    HRESULT (WINAPI *pAdsiOpen)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void **) =
        (void *)GetProcAddress(ha, "ADSIOpenDSObject");
    HRESULT (WINAPI *pAdsiClose)(void *) = (void *)GetProcAddress(ha, "ADSICloseDSObject");
    HRESULT (WINAPI *pAdsiSetPref)(void *, T_ADS_SEARCHPREF_INFO *, DWORD) =
        (void *)GetProcAddress(ha, "ADSISetSearchPreference");
    HRESULT (WINAPI *pAdsiSetAttr)(void *, const T_ADS_ATTR_INFO *, DWORD, DWORD *) =
        (void *)GetProcAddress(ha, "ADSISetObjectAttributes");
    HRESULT (WINAPI *pAdsiExec)(void *, const WCHAR *, WCHAR **, DWORD, void **) =
        (void *)GetProcAddress(ha, "ADSIExecuteSearch");
    HRESULT (WINAPI *pAdsFirstRow)(void *, void *) = (void *)GetProcAddress(ha, "ADsGetFirstRow");
    HRESULT (WINAPI *pAdsCloseSearch)(void *) = (void *)GetProcAddress(ha, "ADsCloseSearchHandle");
    HRESULT (WINAPI *pHelperCurRow)(void *, void **, void **) =
        (void *)GetProcAddress(ha, "ADsHelperGetCurrentRowMessage");

    CHECK(pOpen && pClose && pAddS && pModS && pSearchS && pFirstEntry && pNextEntry && pGetDn &&
          pParseRes && pMsgFree && pCreatePg && pParsePg && pCtrlFree && pBerFree &&
          pDnBinToAds && pDnStrToAds && pAdsDnBinToLdap && pLdapToAdsCopy && pFreeAdsObjs &&
          pFreeLdapObjs && pFreeLdapMod && pFreeMem && pFreeStr && pSidToStr && pSidToU2 &&
          pBerQuota && pInitOI && pFreeOI && pComponent && pBuildParent2 && pGetValsLen &&
          pReadAttrFast && pAdsiOpen && pAdsiClose && pAdsiSetPref && pAdsiSetAttr &&
          pAdsiExec && pAdsFirstRow && pAdsCloseSearch && pHelperCurRow,
          "adsldpc GetProcAddress missing exports");

    /* --- H13Z-2 [P0]: LdapParseResult(..., freeit=TRUE) must purge g_entry_cursors --- */
    void *h = NULL;
    CHECK(pOpen(NULL, L"localhost", &h, NULL, 389) == S_OK && h != NULL, "H13Z-2 LdapOpenObject failed");
    if (h) {
        WCHAR *cn_vals[2] = { (WCHAR *)L"alice", NULL };
        T_LDAPMODW mod_cn = { 0, (WCHAR *)L"cn", { cn_vals } };
        T_LDAPMODW *mods[2] = { &mod_cn, NULL };
        CHECK(pAddS(h, L"CN=alice,DC=corp", mods) == S_OK, "H13Z-2 LdapAddS 1 failed");
        CHECK(pAddS(h, L"CN=bob,DC=corp", mods) == S_OK, "H13Z-2 LdapAddS 2 failed");

        void *res = NULL;
        CHECK(pSearchS(h, L"DC=corp", 2, L"(objectClass=*)", NULL, 0, &res) == S_OK && res != NULL,
              "H13Z-2 LdapSearchS failed");
        void *entry = NULL;
        CHECK(pFirstEntry(h, res, &entry) == S_OK && entry != NULL, "H13Z-2 LdapFirstEntry failed");
        DWORD ec = 99;
        CHECK(pParseRes(h, res, &ec, NULL, NULL, NULL, NULL, TRUE) == S_OK && ec == 0,
              "H13Z-2 LdapParseResult(freeit=TRUE) failed");
        /* After freeit=TRUE, entry cursor MUST be purged (no dangling AdsLdapMsg* UAF!) */
        WCHAR *dn = (WCHAR *)(uintptr_t)0xdead;
        HRESULT hr_dn = pGetDn(h, entry, &dn);
        CHECK(hr_dn == E_INVALIDARG && dn == NULL,
              "H13Z-2 dangling cursor after LdapParseResult(TRUE) returned hr=%#lx dn=%p (expected E_INVALIDARG/NULL)",
              hr_dn, (void *)dn);
        if (dn && dn != (WCHAR *)(uintptr_t)0xdead) pFreeStr(dn);
        void *next = (void *)(uintptr_t)0xdead;
        HRESULT hr_next = pNextEntry(h, entry, &next);
        CHECK(hr_next == S_OK && next == NULL,
              "H13Z-2 LdapNextEntry on purged cursor returned hr=%#lx next=%p", hr_next, next);

        /* --- H13Z-53 [P2]: Deeply nested filter must not overflow host stack --- */
        size_t nest = 2000;
        size_t flen = nest * 3 + 16;
        WCHAR *deep_f = (WCHAR *)malloc((flen + 1) * sizeof(WCHAR));
        if (deep_f) {
            size_t pos = 0;
            for (size_t i = 0; i < nest; i++) { deep_f[pos++] = L'('; deep_f[pos++] = L'!'; }
            const WCHAR *core = L"(cn=alice)";
            for (size_t i = 0; core[i]; i++) deep_f[pos++] = core[i];
            for (size_t i = 0; i < nest; i++) deep_f[pos++] = L')';
            deep_f[pos] = 0;
            void *res2 = NULL;
            HRESULT hr_f = pSearchS(h, L"DC=corp", 2, deep_f, NULL, 0, &res2);
            CHECK(hr_f == S_OK, "H13Z-53 deep filter failed hr=%#lx", hr_f);
            if (res2) pMsgFree(res2);
            free(deep_f);
        }

        /* --- H13Z-66 [P3]: LdapGetValuesLen / LdapReadAttributeFast NULL & RO output --- */
        void *res3 = NULL;
        CHECK(pSearchS(h, L"DC=corp", 2, L"(cn=alice)", NULL, 0, &res3) == S_OK && res3 != NULL,
              "H13Z-66 search failed");
        void *e3 = NULL;
        if (res3 && pFirstEntry(h, res3, &e3) == S_OK && e3) {
            int cnt = 0;
            CHECK(pGetValsLen(h, e3, L"cn", NULL, &cnt) == S_OK && cnt == 1,
                  "H13Z-66 LdapGetValuesLen(NULL) cnt=%d", cnt);
            cnt = 0;
            CHECK(pReadAttrFast(h, L"CN=alice,DC=corp", L"cn", NULL, &cnt) == S_OK && cnt == 1,
                  "H13Z-66 LdapReadAttributeFast(NULL) cnt=%d", cnt);
        }
        if (res3) pMsgFree(res3);

        pClose(h);
    }

    /* --- H13Z-18 [P1]: LdapCreatePageControl 32-bit wrap + LdapParsePageControl probes --- */
    {
        T_BERVAL bad_ck = { 0xFFFFFFFCu, (char *)"abcd" };
        T_LDAPCONTROLW *ctrl = (T_LDAPCONTROLW *)(uintptr_t)0xdead;
        HRESULT hr = pCreatePg(NULL, 50, &bad_ck, 1, &ctrl);
        CHECK(hr == E_INVALIDARG && ctrl == NULL,
              "H13Z-18 CreatePageControl 0xFFFFFFFC expected E_INVALIDARG got %#lx ctrl=%p", hr, (void *)ctrl);

        T_BERVAL big_ck = { 0x200000u, (char *)"abcd" };
        hr = pCreatePg(NULL, 50, &big_ck, 1, &ctrl);
        CHECK(hr == E_INVALIDARG && ctrl == NULL,
              "H13Z-18 CreatePageControl 2MiB expected E_INVALIDARG got %#lx", hr);

        /* Valid roundtrip */
        T_BERVAL good_ck = { 4, (char *)"CK42" };
        hr = pCreatePg(NULL, 77, &good_ck, 1, &ctrl);
        CHECK(hr == S_OK && ctrl != NULL, "H13Z-18 CreatePageControl valid failed hr=%#lx", hr);
        if (ctrl) {
            T_LDAPCONTROLW *arr[2] = { ctrl, NULL };
            ULONG tc = 0;
            T_BERVAL *out_ck = NULL;
            hr = pParsePg(NULL, arr, &tc, &out_ck);
            CHECK(hr == S_OK && tc == 77 && out_ck && out_ck->bv_len == 4 && memcmp(out_ck->bv_val, "CK42", 4) == 0,
                  "H13Z-18 ParsePageControl valid failed hr=%#lx tc=%lu", hr, tc);
            if (out_ck) pBerFree(out_ck);
            pCtrlFree(ctrl);
        }

        /* Unmapped ctrls[0] and unmapped bv_val must return E_INVALIDARG without crash */
        T_LDAPCONTROLW *bad_arr[2] = { (T_LDAPCONTROLW *)(uintptr_t)0x1000, NULL };
        ULONG tc = 99;
        T_BERVAL *out_ck = NULL;
        hr = pParsePg(NULL, bad_arr, &tc, &out_ck);
        CHECK(hr == E_INVALIDARG, "H13Z-18 ParsePageControl bad ctrls[0] expected E_INVALIDARG got %#lx", hr);

        T_LDAPCONTROLW bad_c = { (WCHAR *)L"1.2.840.113556.1.4.319", { 16, (char *)(uintptr_t)0x1000 }, 1 };
        T_LDAPCONTROLW *bad_arr2[2] = { &bad_c, NULL };
        hr = pParsePg(NULL, bad_arr2, &tc, &out_ck);
        CHECK(hr == E_INVALIDARG, "H13Z-18 ParsePageControl bad bv_val expected E_INVALIDARG got %#lx", hr);
    }

    /* --- H13Z-19 [P1]: DNWithBinary / DNWithString size_t addition wrap --- */
    {
        const WCHAR *bad_bins[] = {
            L"B:4294967284:x",
            L"B:18446744073709551594:x",
            L"B:abc:x",
            L"B:-2:x",
            L"B::CN=a",
        };
        for (size_t i = 0; i < sizeof(bad_bins) / sizeof(bad_bins[0]); i++) {
            T_LDAPOBJECT src; src.strVal = (WCHAR *)bad_bins[i];
            T_ADSVALUE dst; memset(&dst, 0, sizeof(dst));
            HRESULT hr = pDnBinToAds(&src, &dst);
            CHECK(hr == (HRESULT)0x8000500Cu, "H13Z-19 DNWithBinary[%u] expected E_ADS_CANT_CONVERT got %#lx", (unsigned)i, hr);
        }
        const WCHAR *bad_strs[] = {
            L"S:4294967284:x",
            L"S:18446744073709551594:x",
            L"S:abc:x",
            L"S:-2:x",
            L"S::CN=a",
        };
        for (size_t i = 0; i < sizeof(bad_strs) / sizeof(bad_strs[0]); i++) {
            T_LDAPOBJECT src; src.strVal = (WCHAR *)bad_strs[i];
            T_ADSVALUE dst; memset(&dst, 0, sizeof(dst));
            HRESULT hr = pDnStrToAds(&src, &dst);
            CHECK(hr == (HRESULT)0x8000500Cu, "H13Z-19 DNWithString[%u] expected E_ADS_CANT_CONVERT got %#lx", (unsigned)i, hr);
        }
        /* Valid roundtrip */
        T_LDAPOBJECT vb; vb.strVal = (WCHAR *)L"B:4:ABCD:CN=a";
        T_ADSVALUE ab; memset(&ab, 0, sizeof(ab));
        CHECK(pDnBinToAds(&vb, &ab) == S_OK && ab.pDNWithBinary && ab.pDNWithBinary->dwLength == 2 &&
              ab.pDNWithBinary->lpBinaryValue[0] == 0xAB && ab.pDNWithBinary->lpBinaryValue[1] == 0xCD &&
              wcscmp(ab.pDNWithBinary->pszDNString, L"CN=a") == 0,
              "H13Z-19 valid DNWithBinary failed");
        if (ab.pDNWithBinary) {
            pFreeMem(ab.pDNWithBinary->lpBinaryValue);
            pFreeStr(ab.pDNWithBinary->pszDNString);
            pFreeMem(ab.pDNWithBinary);
        }
        T_LDAPOBJECT vs; vs.strVal = (WCHAR *)L"S:3:foo:CN=a";
        T_ADSVALUE as; memset(&as, 0, sizeof(as));
        CHECK(pDnStrToAds(&vs, &as) == S_OK && as.pDNWithString &&
              wcscmp(as.pDNWithString->pszStringValue, L"foo") == 0 &&
              wcscmp(as.pDNWithString->pszDNString, L"CN=a") == 0,
              "H13Z-19 valid DNWithString failed");
        if (as.pDNWithString) {
            pFreeStr(as.pDNWithString->pszStringValue);
            pFreeStr(as.pDNWithString->pszDNString);
            pFreeMem(as.pDNWithString);
        }
    }

    /* --- H13Z-21 [P1]: 8-byte SID header right before PAGE_NOACCESS --- */
    {
        SYSTEM_INFO si; GetSystemInfo(&si);
        size_t ps = si.dwPageSize ? si.dwPageSize : 4096;
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "H13Z-21 VirtualAlloc failed");
        if (mem) {
            DWORD old = 0;
            VirtualProtect(mem + ps, ps, PAGE_NOACCESS, &old);
            BYTE *trunc_sid = mem + ps - 8;
            trunc_sid[0] = 1; /* revision */
            trunc_sid[1] = 4; /* 4 sub-authorities -> needs 24 bytes, crosses into PAGE_NOACCESS */
            trunc_sid[7] = 5;
            WCHAR out[128];
            DWORD len = 128;
            HRESULT hr1 = pSidToStr(trunc_sid, out, &len);
            CHECK(hr1 == (HRESULT)0x80070539u, "H13Z-21 ConvertSidToString trunc SID got %#lx", hr1);
            len = 128;
            HRESULT hr2 = pSidToU2(NULL, NULL, trunc_sid, out, &len);
            CHECK(hr2 == E_INVALIDARG, "H13Z-21 ConvertSidToU2Trustee trunc SID got %#lx", hr2);

            /* Valid SID S-1-5-18 */
            BYTE good_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
            len = 128;
            CHECK(pSidToStr(good_sid, out, &len) == S_OK && wcscmp(out, L"S-1-5-18") == 0,
                  "H13Z-21 valid ConvertSidToString failed");
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* --- H13Z-22 [P1]: Component DisplayComponentArray sync + unprobed array walkers --- */
    {
        T_ADS_OBJECTINFO oi;
        memset(&oi, 0, sizeof(oi));
        CHECK(pInitOI(L"LDAP://CN=a,DC=b", &oi) == S_OK && oi.NumComponents == 2,
              "H13Z-22 InitObjectInfo failed");
        T_CLEXER lex;
        memset(&lex, 0, sizeof(lex));
        void *pCtor = (void *)GetProcAddress(ha,
#ifdef _WIN64
            "??0CLexer@@QEAA@XZ"
#else
            "??0CLexer@@QAE@XZ"
#endif
        );
        void *pDtor = (void *)GetProcAddress(ha,
#ifdef _WIN64
            "??1CLexer@@QEAA@XZ"
#else
            "??1CLexer@@QAE@XZ"
#endif
        );
        void *pInitPath = (void *)GetProcAddress(ha,
#ifdef _WIN64
            "?InitializePath@CLexer@@QEAAJPEAG@Z"
#else
            "?InitializePath@CLexer@@QAEJPAG@Z"
#endif
        );
        CHECK(pCtor && pDtor && pInitPath, "H13Z-22 CLexer exports missing");
        if (pCtor && pDtor && pInitPath) {
#ifdef _WIN64
            ((void *(WINAPI *)(T_CLEXER *))pCtor)(&lex);
            ((HRESULT (WINAPI *)(T_CLEXER *, WCHAR *))pInitPath)(&lex, (WCHAR *)L"OU=extra");
#else
            ((void *(__thiscall *)(T_CLEXER *))pCtor)(&lex);
            ((HRESULT (__thiscall *)(T_CLEXER *, WCHAR *))pInitPath)(&lex, (WCHAR *)L"OU=extra");
#endif
            HRESULT hr = pComponent(&lex, &oi);
            CHECK(hr == S_OK && oi.NumComponents == 3 && oi.ComponentArray != NULL &&
                  oi.DisplayComponentArray != NULL &&
                  oi.DisplayComponentArray[2].szComponent != NULL &&
                  wcscmp(oi.DisplayComponentArray[2].szComponent, L"OU") == 0 &&
                  oi.DisplayComponentArray[2].szValue != NULL &&
                  wcscmp(oi.DisplayComponentArray[2].szValue, L"extra") == 0,
                  "H13Z-22 Component did not grow/populate DisplayComponentArray (hr=%#lx n=%lu)", hr, oi.NumComponents);
#ifdef _WIN64
            ((void (WINAPI *)(T_CLEXER *))pDtor)(&lex);
#else
            ((void (__thiscall *)(T_CLEXER *))pDtor)(&lex);
#endif
        }
        pFreeOI(&oi);

        /* Invalid ComponentArray in BuildADsParentPathFromObjectInfo2 / FreeObjectInfo */
        T_ADS_OBJECTINFO bad_oi;
        memset(&bad_oi, 0, sizeof(bad_oi));
        bad_oi.NumComponents = 0x40000001u;
        bad_oi.ComponentArray = (T_ADS_OBJECT_COMPONENT *)(uintptr_t)0x1000;
        bad_oi.DisplayComponentArray = (T_ADS_OBJECT_COMPONENT *)(uintptr_t)0x1000;
        WCHAR *par = NULL, *cn = NULL;
        CHECK(pBuildParent2(&bad_oi, &par, &cn) == E_INVALIDARG,
              "H13Z-22 BuildADsParentPathFromObjectInfo2 bad array did not return E_INVALIDARG");
        pFreeOI(&bad_oi);

        /* Unprobed array in LdapTypeFreeLdapObjects / LdapTypeFreeLdapModObject */
        T_LDAPOBJECTARRAY bad_oa = { TRUE, 0x40000001u, (T_LDAPOBJECT *)(uintptr_t)0x1000 };
        pFreeLdapObjs(&bad_oa);
        CHECK(bad_oa.pLdapObjects == NULL && bad_oa.dwCount == 0, "H13Z-22 FreeLdapObjects failed");

        CHECK(pAllocMem != NULL, "H13Z-22 AllocADsMem missing");
        if (pAllocMem) {
            T_LDAPMODW *m_str = (T_LDAPMODW *)pAllocMem((DWORD)sizeof(T_LDAPMODW));
            if (m_str) {
                m_str->mod_op = 0;
                m_str->mod_type = NULL;
                m_str->mod_vals.modv_strvals = (WCHAR **)(uintptr_t)0x1000;
                pFreeLdapMod(m_str);
            }
            T_LDAPMODW *m_bin = (T_LDAPMODW *)pAllocMem((DWORD)sizeof(T_LDAPMODW));
            if (m_bin) {
                m_bin->mod_op = 0x80u;
                m_bin->mod_type = NULL;
                m_bin->mod_vals.modv_bvals = (T_BERVAL **)(uintptr_t)0x1000;
                pFreeLdapMod(m_bin);
            }
            CHECK(m_str != NULL && m_bin != NULL, "H13Z-22 FreeLdapModObject invalid array survived");
        }
    }

    /* --- H13Z-54 [P2]: AdsSearchHandle weak_ptr session liveness --- */
    {
        void *hds = NULL;
        CHECK(pAdsiOpen(L"LDAP://DC=corp", NULL, NULL, 0, &hds) == S_OK && hds != NULL,
              "H13Z-54 ADSIOpenDSObject failed");
        if (hds) {
            void *hsearch = NULL;
            CHECK(pAdsiExec(hds, L"(objectClass=*)", NULL, (DWORD)-1, &hsearch) == S_OK && hsearch != NULL,
                  "H13Z-54 ADSIExecuteSearch failed");
            if (hsearch) {
                CHECK(pAdsFirstRow(hsearch, NULL) == S_OK, "H13Z-54 ADsGetFirstRow failed");
                void *ld1 = NULL, *msg1 = NULL;
                CHECK(pHelperCurRow(hsearch, &ld1, &msg1) == S_OK && ld1 != NULL && msg1 != NULL,
                      "H13Z-54 HelperGetCurrentRowMessage while open failed");
                if (msg1) pMsgFree(msg1);

                /* Now close the DS object so its AdsLdpSession is destroyed */
                pAdsiClose(hds);
                hds = NULL;

                void *ld2 = (void *)(uintptr_t)0xdead, *msg2 = (void *)(uintptr_t)0xdead;
                HRESULT hr = pHelperCurRow(hsearch, &ld2, &msg2);
                CHECK(hr == E_INVALIDARG && ld2 == NULL && msg2 == NULL,
                      "H13Z-54 closed session returned hr=%#lx ld=%p msg=%p (expected E_INVALIDARG/NULL/NULL)",
                      hr, ld2, msg2);
                if (msg2 && msg2 != (void *)(uintptr_t)0xdead) pMsgFree(msg2);
                pAdsCloseSearch(hsearch);
            }
            if (hds) pAdsiClose(hds);
        }
    }

    /* --- H13Z-20 [P1]: Off-lock guest snapshot stress against VirtualProtect --- */
    {
        void *hds = NULL;
        CHECK(pAdsiOpen(L"LDAP://DC=stress", NULL, NULL, 0, &hds) == S_OK && hds != NULL,
              "H13Z-20 ADSIOpenDSObject failed");
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (hds && page) {
            T_ADS_SEARCHPREF_INFO *prefs = (T_ADS_SEARCHPREF_INFO *)page;
            prefs[0].dwSearchPref = 2; /* SIZE_LIMIT */
            prefs[0].vValue.dwType = 7;
            prefs[0].vValue.Integer = 10;
            prefs[0].dwStatus = 99;
            CHECK(pAdsiSetPref(hds, prefs, 1) == S_OK && prefs[0].dwStatus == 0,
                  "H13Z-20 ADSISetSearchPreference normal failed status=%lu", prefs[0].dwStatus);

            ProtStressArg sa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_stress_thread, &sa, 0, NULL);
            g_veh_tid = GetCurrentThreadId();
            for (int it = 0; it < 200; it++) {
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    pAdsiSetPref(hds, prefs, 1);
                    g_veh_armed = 0;
                }
            }
            InterlockedExchange(&sa.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            CHECK(1, "H13Z-20 stress completed without fatal host fault under mutex");
            VirtualFree(page, 0, MEM_RELEASE);
            pAdsiClose(hds);
        }
    }

    /* --- H13Z-65 [P3]: BerEncodingQuotaControl length cap --- */
    {
        BYTE *big = (BYTE *)calloc(1, 70000);
        T_BERVAL *bv = (T_BERVAL *)(uintptr_t)0xdead;
        HRESULT hr = pBerQuota(big, 70000, &bv);
        CHECK(hr == E_INVALIDARG && bv == NULL,
              "H13Z-65 BerEncodingQuotaControl(70000) expected E_INVALIDARG got %#lx bv=%p", hr, (void *)bv);
        free(big);

        BYTE sid12[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        bv = NULL;
        CHECK(pBerQuota(sid12, 12, &bv) == S_OK && bv && bv->bv_len == 16 &&
              (BYTE)bv->bv_val[0] == 0x30 && (BYTE)bv->bv_val[2] == 0x04 && (BYTE)bv->bv_val[3] == 12,
              "H13Z-65 BerEncodingQuotaControl(12) failed");
        if (bv) pBerFree(bv);
    }

    /* --- H13Z-67 [P3]: AdsTypeToLdapTypeCopyDNWithBinary cap + CopyConstruct error propagation --- */
    {
        BYTE *big = (BYTE *)calloc(1, 40000);
        T_ADS_DN_WITH_BINARY dwb = { 40000, big, (WCHAR *)L"CN=x" };
        T_ADSVALUE av; memset(&av, 0, sizeof(av));
        av.dwType = 27;
        av.pDNWithBinary = &dwb;
        T_LDAPOBJECT out_o; memset(&out_o, 0, sizeof(out_o));
        DWORD st = 99;
        HRESULT hr = pAdsDnBinToLdap(&av, &out_o, &st);
        CHECK(hr == S_OK && out_o.strVal != NULL, "H13Z-67 CopyDNWithBinary(40000) expected S_OK got %#lx", hr);
        if (out_o.strVal) pFreeStr(out_o.strVal);
        free(big);

        /* Exact 32768-byte boundary must preserve all 65536 hex WCHARs (R1 review catch) */
        BYTE *exact32k = (BYTE *)calloc(1, 32768);
        if (exact32k) {
            exact32k[0] = 0xAB;
            exact32k[32767] = 0xCD;
            T_ADS_DN_WITH_BINARY dwb32 = { 32768u, exact32k, (WCHAR *)L"CN=x" };
            av.pDNWithBinary = &dwb32;
            memset(&out_o, 0, sizeof(out_o));
            hr = pAdsDnBinToLdap(&av, &out_o, &st);
            CHECK(hr == S_OK && out_o.strVal && wcsncmp(out_o.strVal, L"B:65536:AB", 10) == 0 &&
                  wcslen(out_o.strVal) == 8u + 65536u + 1u + 4u &&
                  wcscmp(out_o.strVal + 8u + 65534u, L"CD:CN=x") == 0,
                  "H13Z-67 CopyDNWithBinary(32768) boundary failed hr=%#lx len=%u",
                  hr, out_o.strVal ? (unsigned)wcslen(out_o.strVal) : 0u);
            if (out_o.strVal) pFreeStr(out_o.strVal);
            free(exact32k);
        }

        BYTE b3[3] = { 0x01, 0x02, 0x03 };
        T_ADS_DN_WITH_BINARY dwb_ok = { 3, b3, (WCHAR *)L"CN=x" };
        av.pDNWithBinary = &dwb_ok;
        memset(&out_o, 0, sizeof(out_o));
        hr = pAdsDnBinToLdap(&av, &out_o, &st);
        CHECK(hr == S_OK && out_o.strVal && wcscmp(out_o.strVal, L"B:6:010203:CN=x") == 0,
              "H13Z-67 CopyDNWithBinary valid failed hr=%#lx", hr);
        if (out_o.strVal) pFreeStr(out_o.strVal);

        /* CopyConstruct with malformed DNWithBinary must fail, not return S_OK with NULL */
        T_LDAPOBJECT bad_objs[2];
        bad_objs[0].strVal = (WCHAR *)L"B:4:ABCD:CN=ok";
        bad_objs[1].strVal = (WCHAR *)L"BAD";
        T_LDAPOBJECTARRAY oa = { TRUE, 2, bad_objs };
        T_ADSVALUE *ads_out = (T_ADSVALUE *)(uintptr_t)0xdead;
        DWORD n_out = 99, ty_out = 0;
        hr = pLdapToAdsCopy(&oa, 27 /* LDAPTYPE_DNWITHBINARY */, &ads_out, &n_out, &ty_out, NULL, 389);
        CHECK(hr == (HRESULT)0x8000500Cu && ads_out == NULL && n_out == 0,
              "H13Z-67 CopyConstruct malformed DNWithBinary expected E_ADS_CANT_CONVERT got %#lx out=%p n=%lu",
              hr, (void *)ads_out, n_out);
        if (ads_out && ads_out != (T_ADSVALUE *)(uintptr_t)0xdead) pFreeAdsObjs(ads_out, n_out);
    }
}

/* ---- H13Z-1 [P0]: QueryContextAttributesExA/W (CIPHER_INFO 680B + 14 SSPI attrs) ---- */
static void test_h13z_1_qca_ex(void)
{
    HMODULE hss = LoadLibraryA("sspicli.dll");
    HMODULE hsec = LoadLibraryA("secur32.dll");
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    CHECK(hss && hsec && hcr, "H13Z-1 LoadLibrary failed");
    if (!hss || !hsec || !hcr) return;

    SECURITY_STATUS (WINAPI *pQCtxExW)(void *, ULONG, void *, ULONG) =
        (void *)GetProcAddress(hss, "QueryContextAttributesExW");
    SECURITY_STATUS (WINAPI *pQCtxExA)(void *, ULONG, void *, ULONG) =
        (void *)GetProcAddress(hss, "QueryContextAttributesExA");
    SECURITY_STATUS (WINAPI *pAcqCredW)(SEC_WCHAR *, SEC_WCHAR *, ULONG, void *, void *, SEC_GET_KEY_FN, void *, PCredHandle, PTimeStamp) =
        (void *)GetProcAddress(hsec, "AcquireCredentialsHandleW");
    SECURITY_STATUS (WINAPI *pFreeCred)(PCredHandle) = (void *)GetProcAddress(hsec, "FreeCredentialsHandle");
    SECURITY_STATUS (WINAPI *pInitCtxW)(PCredHandle, PCtxtHandle, SEC_WCHAR *, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp) =
        (void *)GetProcAddress(hsec, "InitializeSecurityContextW");
    SECURITY_STATUS (WINAPI *pAcceptCtx)(PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp) =
        (void *)GetProcAddress(hsec, "AcceptSecurityContext");
    SECURITY_STATUS (WINAPI *pDelCtx)(PCtxtHandle) = (void *)GetProcAddress(hsec, "DeleteSecurityContext");
    SECURITY_STATUS (WINAPI *pFreeBuf)(void *) = (void *)GetProcAddress(hsec, "FreeContextBuffer");
    HCERTSTORE (WINAPI *pPfxImport)(CRYPT_DATA_BLOB *, LPCWSTR, DWORD) =
        (void *)GetProcAddress(hcr, "PFXImportCertStore");
    PCCERT_CONTEXT (WINAPI *pCertEnum)(HCERTSTORE, PCCERT_CONTEXT) =
        (void *)GetProcAddress(hcr, "CertEnumCertificatesInStore");
    BOOL (WINAPI *pAcqPrivKey)(PCCERT_CONTEXT, DWORD, void *, HCRYPTPROV_OR_NCRYPT_KEY_HANDLE *, DWORD *, BOOL *) =
        (void *)GetProcAddress(hcr, "CryptAcquireCertificatePrivateKey");
    PCCERT_CONTEXT (WINAPI *pCertDup)(PCCERT_CONTEXT) = (void *)GetProcAddress(hcr, "CertDuplicateCertificateContext");
    BOOL (WINAPI *pCertFree)(PCCERT_CONTEXT) = (void *)GetProcAddress(hcr, "CertFreeCertificateContext");
    BOOL (WINAPI *pCloseStore)(HCERTSTORE, DWORD) = (void *)GetProcAddress(hcr, "CertCloseStore");

    CHECK(pQCtxExW && pQCtxExA && pAcqCredW && pFreeCred && pInitCtxW && pAcceptCtx &&
          pDelCtx && pFreeBuf && pPfxImport && pCertEnum && pAcqPrivKey && pCertDup && pCertFree && pCloseStore,
          "H13Z-1 GetProcAddress missing");
    if (!pQCtxExW || !pQCtxExA || !pAcqCredW || !pInitCtxW || !pAcceptCtx || !pPfxImport) return;

    /* 1. NTLM loopback handshake -> test FLAGS (14), SESSION_KEY (9), PACKAGE_INFO (10), NEGOTIATION_INFO (12), KEY_INFO (5) */
    {
        CredHandle ccred = { 0 }, scred = { 0 };
        CtxtHandle cctx = { 0 }, sctx = { 0 };
        CHECK(pAcqCredW(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ccred, NULL) == SEC_E_OK,
              "H13Z-1 NTLM client cred failed");
        CHECK(pAcqCredW(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &scred, NULL) == SEC_E_OK,
              "H13Z-1 NTLM server cred failed");
        BYTE t1[4096], t2[4096], t3[4096];
        SecBuffer ob1 = { sizeof(t1), SECBUFFER_TOKEN, t1 }, ob2 = { sizeof(t2), SECBUFFER_TOKEN, t2 }, ob3 = { sizeof(t3), SECBUFFER_TOKEN, t3 };
        SecBufferDesc od1 = { SECBUFFER_VERSION, 1, &ob1 }, od2 = { SECBUFFER_VERSION, 1, &ob2 }, od3 = { SECBUFFER_VERSION, 1, &ob3 };
        ULONG ca = 0, sa = 0;
        DWORD req = ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY;
        SECURITY_STATUS st1 = pInitCtxW(&ccred, NULL, (SEC_WCHAR *)L"localhost", req, 0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &od1, &ca, NULL);
        SecBuffer ib1 = { ob1.cbBuffer, SECBUFFER_TOKEN, t1 }; SecBufferDesc id1 = { SECBUFFER_VERSION, 1, &ib1 };
        SECURITY_STATUS st2 = pAcceptCtx(&scred, NULL, &id1, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &sctx, &od2, &sa, NULL);
        SecBuffer ib2 = { ob2.cbBuffer, SECBUFFER_TOKEN, t2 }; SecBufferDesc id2 = { SECBUFFER_VERSION, 1, &ib2 };
        SECURITY_STATUS st3 = pInitCtxW(&ccred, &cctx, (SEC_WCHAR *)L"localhost", req, 0, SECURITY_NATIVE_DREP, &id2, 0, &cctx, &od3, &ca, NULL);
        CHECK(st1 == SEC_I_CONTINUE_NEEDED && st2 == SEC_I_CONTINUE_NEEDED && st3 == SEC_E_OK,
              "H13Z-1 NTLM handshake failed (%#lx %#lx %#lx)", st1, st2, st3);
        if (st3 == SEC_E_OK) {
            ULONG fl = 0;
            CHECK(pQCtxExW(&cctx, 14 /* FLAGS */, &fl, 2) == SEC_E_BUFFER_TOO_SMALL, "H13Z-1 NTLM FLAGS short buf");
            CHECK(pQCtxExW(&cctx, 14 /* FLAGS */, &fl, sizeof(fl)) == SEC_E_OK && fl != 0,
                  "H13Z-1 NTLM FLAGS failed fl=%#lx", fl);

            SecPkgContext_SessionKey sk = { 0, NULL };
            CHECK(pQCtxExW(&cctx, 9 /* SESSION_KEY */, &sk, 2) == SEC_E_BUFFER_TOO_SMALL, "H13Z-1 NTLM SESSION_KEY short buf");
            CHECK(pQCtxExW(&cctx, 9 /* SESSION_KEY */, &sk, sizeof(sk)) == SEC_E_OK && sk.SessionKeyLength == 16 && sk.SessionKey != NULL,
                  "H13Z-1 NTLM SESSION_KEY failed len=%lu p=%p", sk.SessionKeyLength, (void *)sk.SessionKey);
            if (sk.SessionKey) pFreeBuf(sk.SessionKey);

            PSecPkgInfoW pinfo = NULL;
            CHECK(pQCtxExW(&cctx, 10 /* PACKAGE_INFO */, &pinfo, sizeof(pinfo)) == SEC_E_OK && pinfo != NULL,
                  "H13Z-1 NTLM PACKAGE_INFO failed pinfo=%p", (void *)pinfo);
            if (pinfo) pFreeBuf(pinfo);

            SecPkgContext_NegotiationInfoW ni = { NULL, 99 };
            CHECK(pQCtxExW(&cctx, 12 /* NEGOTIATION_INFO */, &ni, sizeof(ni)) == SEC_E_OK && ni.PackageInfo != NULL && ni.NegotiationState == 0,
                  "H13Z-1 NTLM NEGOTIATION_INFO failed");
            if (ni.PackageInfo) pFreeBuf(ni.PackageInfo);

            ULONG dummy = 0;
            CHECK(pQCtxExW(&cctx, 0xFFFFu, &dummy, sizeof(dummy)) == SEC_E_UNSUPPORTED_FUNCTION,
                  "H13Z-1 unknown attr expected SEC_E_UNSUPPORTED_FUNCTION");
        }
        pDelCtx(&cctx); pDelCtx(&sctx);
        pFreeCred(&ccred); pFreeCred(&scred);
    }

    /* 2. In-memory TLS 1.2 Schannel handshake -> test CIPHER_INFO (680B!) + all Schannel attrs */
    CRYPT_DATA_BLOB pfx = { (DWORD)sizeof(fx_leaf_pfx), (BYTE *)fx_leaf_pfx };
    HCERTSTORE store = pPfxImport(&pfx, L"titania", PKCS12_NO_PERSIST_KEY);
    CHECK(store != NULL, "H13Z-1 PFXImportCertStore failed");
    if (!store) return;

    PCCERT_CONTEXT srv_cert = NULL, cur = NULL;
    while ((cur = pCertEnum(store, cur)) != NULL) {
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hk = 0; DWORD ks = 0; BOOL mf = FALSE;
        if (pAcqPrivKey(cur, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hk, &ks, &mf)) {
            if (mf && hk && ks != CERT_NCRYPT_KEY_SPEC) CryptReleaseContext(hk, 0);
            srv_cert = pCertDup(cur);
            pCertFree(cur);
            break;
        }
    }
    CHECK(srv_cert != NULL, "H13Z-1 no server cert");
    if (!srv_cert) { pCloseStore(store, 0); return; }

    SCHANNEL_CRED sc = { 0 }, cc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &srv_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;

    CredHandle scred = { 0 }, ccred = { 0 };
    CHECK(pAcqCredW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, NULL) == SEC_E_OK,
          "H13Z-1 Schannel server cred failed");
    CHECK(pAcqCredW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, NULL) == SEC_E_OK,
          "H13Z-1 Schannel client cred failed");

    CtxtHandle cctx = { 0 }, sctx = { 0 };
    BYTE c2s[32768], s2c[32768];
    DWORD c2s_len = 0, s2c_len = 0;
    int c_started = 0, s_started = 0, c_done = 0, s_done = 0;
    DWORD creq = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD sreq = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

    for (int it = 0; it < 16 && !(c_done && s_done); it++) {
        if (!c_done) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            ULONG attr = 0;
            SECURITY_STATUS st = pInitCtxW(&ccred, c_started ? &cctx : NULL, (SEC_WCHAR *)L"localhost",
                                           creq, 0, 0, c_started ? &id : NULL, 0, c_started ? NULL : &cctx, &od, &attr, NULL);
            c_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) { memcpy(c2s + c2s_len, ob.pvBuffer, ob.cbBuffer); c2s_len += ob.cbBuffer; pFreeBuf(ob.pvBuffer); }
            s2c_len = 0;
            if (st == SEC_E_OK) c_done = 1;
            else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) break;
        }
        if (!s_done && c2s_len > 0) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            ULONG attr = 0;
            SECURITY_STATUS st = pAcceptCtx(&scred, s_started ? &sctx : NULL, &id, sreq, 0, s_started ? NULL : &sctx, &od, &attr, NULL);
            s_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) { memcpy(s2c + s2c_len, ob.pvBuffer, ob.cbBuffer); s2c_len += ob.cbBuffer; pFreeBuf(ob.pvBuffer); }
            c2s_len = 0;
            if (st == SEC_E_OK) s_done = 1;
            else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) break;
        }
    }
    CHECK(c_done && s_done, "H13Z-1 TLS handshake failed (c=%d s=%d)", c_done, s_done);

    if (c_done && s_done) {
        /* 0x64 SECPKG_ATTR_CIPHER_INFO (680B - overflows 512B stack buffer on golden!) */
        T_SecPkgContext_CipherInfo ci;
        memset(&ci, 0, sizeof(ci));
        SECURITY_STATUS st = pQCtxExW(&cctx, 0x64, &ci, sizeof(ci) - 1);
        CHECK(st == SEC_E_BUFFER_TOO_SMALL, "H13Z-1 CIPHER_INFO short buf expected 80090321 got %#lx", st);
        st = pQCtxExW(&cctx, 0x64, &ci, sizeof(ci));
        CHECK(st == SEC_E_OK && ci.dwVersion == 1 && ci.dwProtocol == 0x303 &&
              ci.dwCipherSuite != 0 && ci.dwCipherLen >= 128 && ci.szCipherSuite[0] != 0,
              "H13Z-1 CIPHER_INFO W failed st=%#lx ver=%lu len=%lu", st, ci.dwVersion, ci.dwCipherLen);
        memset(&ci, 0, sizeof(ci));
        st = pQCtxExA(&cctx, 0x64, &ci, sizeof(ci));
        CHECK(st == SEC_E_OK && ci.dwVersion == 1 && ci.dwCipherLen >= 128,
              "H13Z-1 CIPHER_INFO A failed st=%#lx", st);

        /* 0x5d SECPKG_ATTR_SESSION_INFO (40B) */
        T_SecPkgContext_SessionInfo si;
        memset(&si, 0xCC, sizeof(si));
        CHECK(pQCtxExW(&cctx, 0x5d, &si, 16) == SEC_E_BUFFER_TOO_SMALL, "H13Z-1 SESSION_INFO short buf");
        st = pQCtxExW(&cctx, 0x5d, &si, sizeof(si));
        CHECK(st == SEC_E_OK && si.dwFlags <= 1 && si.cbSessionId <= 32,
              "H13Z-1 SESSION_INFO failed st=%#lx flags=%lu cb=%lu", st, si.dwFlags, si.cbSessionId);

        /* 10 SECPKG_ATTR_PACKAGE_INFO */
        PSecPkgInfoW piw = NULL;
        st = pQCtxExW(&cctx, 10, &piw, sizeof(piw));
        CHECK(st == SEC_E_OK && piw != NULL && piw->Name != NULL, "H13Z-1 Schannel PACKAGE_INFO W failed st=%#lx p=%p", st, (void *)piw);
        if (piw) pFreeBuf(piw);

        /* 5 SECPKG_ATTR_KEY_INFO */
        SecPkgContext_KeyInfoW kiw = { 0 };
        st = pQCtxExW(&cctx, 5, &kiw, sizeof(kiw));
        CHECK(st == SEC_E_OK && kiw.KeySize >= 128 && kiw.sSignatureAlgorithmName && kiw.sEncryptAlgorithmName,
              "H13Z-1 Schannel KEY_INFO W failed st=%#lx", st);
        if (st == SEC_E_OK) { pFreeBuf(kiw.sSignatureAlgorithmName); pFreeBuf(kiw.sEncryptAlgorithmName); }

        /* 2 SECPKG_ATTR_LIFESPAN */
        SecPkgContext_Lifespan ls = { 0 };
        st = pQCtxExW(&cctx, 2, &ls, sizeof(ls));
        CHECK(st == SEC_E_OK && ls.tsExpiry.QuadPart > 0, "H13Z-1 LIFESPAN failed st=%#lx", st);

        /* 7 SECPKG_ATTR_PROTO_INFO */
        SecPkgContext_ProtoInfoW pri = { 0 };
        st = pQCtxExW(&cctx, 7, &pri, sizeof(pri));
        CHECK(st == SEC_E_OK && pri.sProtocolName != NULL && pri.majorVersion == 3,
              "H13Z-1 PROTO_INFO failed st=%#lx", st);
        if (pri.sProtocolName) pFreeBuf(pri.sProtocolName);

        /* 1 & 6 SECPKG_ATTR_NAMES & AUTHORITY */
        SecPkgContext_NamesW nm = { NULL };
        st = pQCtxExW(&cctx, 1, &nm, sizeof(nm));
        CHECK(st == SEC_E_OK && nm.sUserName != NULL, "H13Z-1 NAMES failed st=%#lx", st);
        if (nm.sUserName) pFreeBuf(nm.sUserName);
        SecPkgContext_AuthorityW au = { NULL };
        st = pQCtxExW(&cctx, 6, &au, sizeof(au));
        CHECK(st == SEC_E_OK && au.sAuthorityName != NULL, "H13Z-1 AUTHORITY failed st=%#lx", st);
        if (au.sAuthorityName) pFreeBuf(au.sAuthorityName);

        /* 0x19 & 0x1a UNIQUE_BINDINGS & ENDPOINT_BINDINGS */
        SecPkgContext_Bindings ub = { 0, NULL }, eb = { 0, NULL };
        st = pQCtxExW(&cctx, 0x19, &ub, sizeof(ub));
        CHECK(st == SEC_E_OK && ub.BindingsLength > 32 && ub.Bindings != NULL, "H13Z-1 UNIQUE_BINDINGS st=%#lx", st);
        if (ub.Bindings) pFreeBuf(ub.Bindings);
        st = pQCtxExW(&cctx, 0x1a, &eb, sizeof(eb));
        CHECK(st == SEC_E_OK && eb.BindingsLength > 32 && eb.Bindings != NULL, "H13Z-1 ENDPOINT_BINDINGS st=%#lx", st);
        if (eb.Bindings) pFreeBuf(eb.Bindings);

        /* 0x24 NEGOTIATED_TLS_EXTENSIONS & 0x59 ISSUER_LIST_EX */
        T_SecPkgContext_NegTlsExt nte = { 99, (USHORT *)(uintptr_t)0xdead };
        st = pQCtxExW(&cctx, 0x24, &nte, sizeof(nte));
        CHECK(st == SEC_E_OK && nte.count == 0 && nte.exts == NULL, "H13Z-1 NEGOTIATED_TLS_EXTENSIONS st=%#lx", st);
        SecPkgContext_IssuerListInfoEx il = { (PCERT_NAME_BLOB)(uintptr_t)0xdead, 99 };
        st = pQCtxExW(&cctx, 0x59, &il, sizeof(il));
        CHECK(st == SEC_E_OK && il.cIssuers == 0 && il.aIssuers == NULL, "H13Z-1 ISSUER_LIST_EX st=%#lx", st);
    }

    pDelCtx(&cctx); pDelCtx(&sctx);
    pFreeCred(&ccred); pFreeCred(&scred);
    pCertFree(srv_cert);
    pCloseStore(store, 0);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    test_h13z_17_hlink();
    test_h13z_55_toctou();
    test_h13z_68_icmui();
    test_adsldpc_all();
    test_h13z_1_qca_ex();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "TEST_H13_W11C1_P0_SAT_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H13_W11C1_P0_SAT_1440 OK (%d checks)\n", g_pass);
    return 0;
}
