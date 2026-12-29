/*
 * Bug Hunt 35/36/37 P2 regression test (test_h37_p2_ras_shc_sto_1440), dual-arch:
 *   1. src/rasapi32.cpp (H37-SC-06, H37-SC-09, H37-UNIFY-09):
 *      - Bounded LRU caches for g_rna_drivers (RnaInstallDriver/RnaFindDriver) and
 *        g_suprv_access (SuprvSetAccessInfo/SuprvGetAccessInfo) + RO pointer safety.
 *      - Single-pass O(N) CustomAuthData removal (64 dup lines) & write_link phone compaction.
 *      - str_conv.h round-trip for ANSI/Unicode RAS entry properties and dial-param secrets.
 *   2. src/shortcuts.cpp (H37-SC-07, H37-UNIFY-06):
 *      - Creates C:\h37_app.exe + C:\h37_big1088.ico (1088x1088 1-bpp BI_RGB DIB) +
 *        C:\users\Public\Desktop\H37BigIcon.lnk when H37_MAKE_LNK=1 so exit sync extracts
 *        a >1024px DIB icon (and run_tests.sh verifies PNG dims + O_NOFOLLOW mkdirs rejection).
 *   3. src/windows_storage.cpp (H36-UNIFY-07, H37-SC-06):
 *      - Per-package indexed bounded LRU for g_pkg_path_grants (GrantPathAccess / QueryStorageAccess)
 *        + RO pfAccess fault safety.
 *      - Unified WinRT IInspectable (GetIids/GetRuntimeClassName/GetTrustLevel) on factories,
 *        instances, and tear-offs + RO out-pointer E_POINTER parity.
 *   4. src/combase_winrt_co_ext.cpp (H36-UNIFY-07, H37-SC-06):
 *      - CoAllowUnmarshalerCLSID write-only sink removed (validation preserved).
 *      - CLSIDFromOle1Class bounded LRU eviction + RO lpclsid fault safety.
 *      - RoGetActivatableClassRegistration IInspectable & property RO out-pointer safety.
 *   5. src/combase_internal_ext.cpp (H35-AV-07):
 *      - InternalRegisterWindowPropInterface / InternalGetWindowPropInterface /
 *        InternalRevokeWindowPropInterface fault-safe probes, zero RW->RO partial clobbers,
 *        and no entry loss on failed revoke writeback.
 *      - InternalCMLSendReceive / InternalSTAInvoke / InternalStubInvoke / InternalIrotGetObject2 /
 *        InternalFillLocalOXIDInfo / InternalCompleteObjRef / InternalCreateIdentityHandler /
 *        InternalCreateCAggId / InternalCallerIsAppContainer / InternalRegOpenClassKey RO probes.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

static void *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

/* ---- RAS ABI types ---- */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize, dwfOptions, dwCountryID, dwCountryCode;
    char szAreaCode[11], szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    DWORD ipaddr, ipaddrDns, ipaddrDnsAlt, ipaddrWins, ipaddrWinsAlt;
    DWORD dwFrameSize, dwfNetProtocols, dwFramingProtocol;
    char szScript[260], szAutodialDll[260], szAutodialFunc[260];
    char szDeviceType[17], szDeviceName[129];
    char szX25PadType[33], szX25Address[201], szX25Facilities[201], szX25UserData[201];
    DWORD dwChannels, dwReserved1, dwReserved2;
} RASENTRYA_V400;

typedef struct {
    DWORD dwSize;
    char szEntryName[257], szPhoneNumber[129], szCallbackNumber[129];
    char szUserName[257], szPassword[257], szDomain[16];
} RASDIALPARAMSA_V400;
#pragma pack(pop)

/* ---- WinRT ABI types ---- */
typedef struct HSTRING__ *HSTRING_T;
typedef struct IInspectable_T IInspectable_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInspectable_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInspectable_T *);
    ULONG   (WINAPI *Release)(IInspectable_T *);
    HRESULT (WINAPI *GetIids)(IInspectable_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_T *, int *);
} IInspectable_Vtbl;
struct IInspectable_T { const IInspectable_Vtbl *lpVtbl; };

typedef struct IActivationFactory_T IActivationFactory_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActivationFactory_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActivationFactory_T *);
    ULONG   (WINAPI *Release)(IActivationFactory_T *);
    HRESULT (WINAPI *GetIids)(IActivationFactory_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IActivationFactory_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IActivationFactory_T *, int *);
    HRESULT (WINAPI *ActivateInstance)(IActivationFactory_T *, IInspectable_T **);
} IActivationFactory_Vtbl;
struct IActivationFactory_T { const IActivationFactory_Vtbl *lpVtbl; };

typedef struct IActivatableClassReg_T IActivatableClassReg_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActivatableClassReg_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActivatableClassReg_T *);
    ULONG   (WINAPI *Release)(IActivatableClassReg_T *);
    HRESULT (WINAPI *GetIids)(IActivatableClassReg_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IActivatableClassReg_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_ActivatableClassId)(IActivatableClassReg_T *, HSTRING_T *);
    HRESULT (WINAPI *get_ActivationType)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_RegistrationScope)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_RegisteredTrustLevel)(IActivatableClassReg_T *, int *);
    HRESULT (WINAPI *get_Attributes)(IActivatableClassReg_T *, void **);
} IActivatableClassReg_Vtbl;
struct IActivatableClassReg_T { const IActivatableClassReg_Vtbl *lpVtbl; };

/* ---- ComBase internal ABI types ---- */
#pragma pack(push, 4)
typedef struct {
    DWORD    flags;
    DWORD    cPublicRefs;
    uint64_t oxid;
    uint64_t oid;
    GUID     ipid;
} STDOBJREF_T;

typedef struct {
    USHORT wNumEntries;
    USHORT wSecurityOffset;
    USHORT aStringArray[2];
} DUALSTRINGARRAY_T;

typedef struct {
    DWORD signature;
    DWORD flags;
    GUID  iid;
    struct {
        STDOBJREF_T       std;
        DUALSTRINGARRAY_T saResAddr;
    } u_standard;
} OBJREF_STD_T;
#pragma pack(pop)

typedef struct { USHORT MajorVersion; USHORT MinorVersion; } COMVERSION_T;
typedef struct {
    DWORD              dwTid;
    DWORD              dwPid;
    DWORD              dwAuthnHint;
    COMVERSION_T       version;
    GUID               ipidRemUnknown;
    DWORD              dwFlags;
    DUALSTRINGARRAY_T *psa;
} OXID_INFO_T;

typedef struct {
    void  *reserved1;
    ULONG  dataRepresentation;
    void  *Buffer;
    ULONG  cbBuffer;
    ULONG  iMethod;
    void  *reserved2[5];
    ULONG  rpcFlags;
} RPCOLEMESSAGE_T;

static const GUID IID_IActivationFactory_L =
    { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IInputStream_L =
    { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IUnknown_L =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* ---- 1. rasapi32 tests ---- */
static void test_rasapi32(void)
{
    HMODULE hRas = LoadLibraryA("rasapi32.dll");
    CHECK(hRas != NULL, "LoadLibrary(rasapi32.dll)");
    if (!hRas) return;

    typedef DWORD (WINAPI *fn_RnaInstallDriver)(const char *);
    typedef DWORD (WINAPI *fn_RnaFindDriver)(const char *, void *);
    typedef DWORD (WINAPI *fn_SuprvSetAccessInfo)(const char *, void *);
    typedef DWORD (WINAPI *fn_SuprvGetAccessInfo)(const char *, void *);
    typedef DWORD (WINAPI *fn_RasSetCustomAuthDataW)(const WCHAR *, const WCHAR *, BYTE *, DWORD);
    typedef DWORD (WINAPI *fn_RasGetCustomAuthDataW)(const WCHAR *, const WCHAR *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_RasSetEntryPropertiesA)(const char *, const char *, void *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *fn_RasGetEntryPropertiesA)(const char *, const char *, void *, DWORD *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_RasSetEntryDialParamsA)(const char *, RASDIALPARAMSA_V400 *, BOOL);
    typedef DWORD (WINAPI *fn_RasGetEntryDialParamsA)(const char *, RASDIALPARAMSA_V400 *, BOOL *);

    fn_RnaInstallDriver pRnaInstall = (fn_RnaInstallDriver)GetProcAddress(hRas, "RnaInstallDriver");
    fn_RnaFindDriver pRnaFind = (fn_RnaFindDriver)GetProcAddress(hRas, "RnaFindDriver");
    fn_SuprvSetAccessInfo pSuprvSet = (fn_SuprvSetAccessInfo)GetProcAddress(hRas, "SuprvSetAccessInfo");
    fn_SuprvGetAccessInfo pSuprvGet = (fn_SuprvGetAccessInfo)GetProcAddress(hRas, "SuprvGetAccessInfo");
    fn_RasSetCustomAuthDataW pSetAuthW = (fn_RasSetCustomAuthDataW)GetProcAddress(hRas, "RasSetCustomAuthDataW");
    fn_RasGetCustomAuthDataW pGetAuthW = (fn_RasGetCustomAuthDataW)GetProcAddress(hRas, "RasGetCustomAuthDataW");
    fn_RasSetEntryPropertiesA pSetPropsA = (fn_RasSetEntryPropertiesA)GetProcAddress(hRas, "RasSetEntryPropertiesA");
    fn_RasGetEntryPropertiesA pGetPropsA = (fn_RasGetEntryPropertiesA)GetProcAddress(hRas, "RasGetEntryPropertiesA");
    fn_RasSetEntryDialParamsA pSetDialA = (fn_RasSetEntryDialParamsA)GetProcAddress(hRas, "RasSetEntryDialParamsA");
    fn_RasGetEntryDialParamsA pGetDialA = (fn_RasGetEntryDialParamsA)GetProcAddress(hRas, "RasGetEntryDialParamsA");

    CHECK(pRnaInstall && pRnaFind && pSuprvSet && pSuprvGet, "resolve Rna/Suprv exports");
    if (pRnaInstall && pRnaFind) {
        char name[64];
        for (int i = 0; i < 4150; i++) {
            snprintf(name, sizeof(name), "h37_drv_%04d", i);
            DWORD rc = pRnaInstall(name);
            if (rc != 0) { CHECK(0, "RnaInstallDriver(%d)=%lu", i, (unsigned long)rc); break; }
        }
        DWORD out = 0;
        CHECK(pRnaFind("h37_drv_4149", &out) == 0 && out == 1, "RnaFindDriver newest found");
        CHECK(pRnaFind("h37_drv_0000", &out) == ERROR_FILE_NOT_FOUND, "RnaFindDriver oldest LRU evicted");
        CHECK(pRnaFind("h37_drv_4149", g_ro_page) == ERROR_INVALID_PARAMETER, "RnaFindDriver RO out");
    }

    if (pSuprvSet && pSuprvGet) {
        char usr[64];
        for (int i = 0; i < 4150; i++) {
            snprintf(usr, sizeof(usr), "h37_usr_%04d", i);
            DWORD fl = 0x1000u + (DWORD)i;
            DWORD rc = pSuprvSet(usr, &fl);
            if (rc != 0) { CHECK(0, "SuprvSetAccessInfo(%d)=%lu", i, (unsigned long)rc); break; }
        }
        DWORD got = 0;
        CHECK(pSuprvGet("h37_usr_4149", &got) == 0 && got == 0x1000u + 4149u, "SuprvGetAccessInfo newest");
        CHECK(pSuprvGet("h37_usr_0000", &got) == ERROR_FILE_NOT_FOUND, "SuprvGetAccessInfo oldest LRU evicted");
        CHECK(pSuprvGet("h37_usr_4149", g_ro_page) == ERROR_INVALID_PARAMETER, "SuprvGetAccessInfo RO out");
    }

    if (pSetAuthW && pGetAuthW && pSetPropsA && pGetPropsA && pSetDialA && pGetDialA) {
        WCHAR tmpdir[MAX_PATH], pbkW[MAX_PATH];
        char pbkA[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmpdir);
        CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
        swprintf(pbkW, MAX_PATH, L"%ls\\h37_ras_%lu.pbk", tmpdir, (unsigned long)GetCurrentProcessId());
        WideCharToMultiByte(CP_ACP, 0, pbkW, -1, pbkA, MAX_PATH, NULL, NULL);

        /* Write entry with 64 duplicate CustomAuthData lines to exercise single-pass compaction */
        HANDLE hf = CreateFileW(pbkW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW pbk");
        if (hf != INVALID_HANDLE_VALUE) {
            const char *hdr = "[H37Auth]\r\nType=2\r\n";
            DWORD wr = 0;
            WriteFile(hf, hdr, (DWORD)strlen(hdr), &wr, NULL);
            for (int i = 0; i < 64; i++) {
                const char *ln = "CustomAuthData=DEADBEEF\r\n";
                WriteFile(hf, ln, (DWORD)strlen(ln), &wr, NULL);
            }
            CloseHandle(hf);
        }

        BYTE auth_in[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
        CHECK(pSetAuthW(pbkW, L"H37Auth", auth_in, sizeof(auth_in)) == 0, "RasSetCustomAuthDataW replace 64 dups");
        BYTE auth_out[16] = {0};
        DWORD acb = sizeof(auth_out);
        CHECK(pGetAuthW(pbkW, L"H37Auth", auth_out, &acb) == 0 && acb == sizeof(auth_in) &&
              memcmp(auth_out, auth_in, sizeof(auth_in)) == 0, "RasGetCustomAuthDataW round-trip");
        CHECK(pSetAuthW(pbkW, L"H37Auth", NULL, 0) == 0, "RasSetCustomAuthDataW clear");
        acb = sizeof(auth_out);
        CHECK(pGetAuthW(pbkW, L"H37Auth", auth_out, &acb) == 0 && acb == 0, "RasGetCustomAuthDataW cleared");

        /* Multi-phone -> single-phone update (exercises write_link single-pass phone compaction + str_conv.h) */
        BYTE buf[sizeof(RASENTRYA_V400) + 128];
        memset(buf, 0, sizeof(buf));
        RASENTRYA_V400 *re = (RASENTRYA_V400 *)buf;
        re->dwSize = sizeof(RASENTRYA_V400);
        strcpy(re->szDeviceType, "vpn");
        strcpy(re->szDeviceName, "WAN Miniport (IKEv2)");
        strcpy(re->szLocalPhoneNumber, "555-0100");
        re->dwAlternateOffset = sizeof(RASENTRYA_V400);
        const char alts[] = "555-0101\0" "555-0102\0" "555-0103\0" "555-0104\0";
        memcpy(buf + sizeof(RASENTRYA_V400), alts, sizeof(alts));
        CHECK(pSetPropsA(pbkA, "H37Link", buf, (DWORD)(sizeof(RASENTRYA_V400) + sizeof(alts)), NULL, 0) == 0,
              "RasSetEntryPropertiesA 5 phones");

        /* Shrink back to 1 phone (removes 4 alternate phone groups in one pass) */
        re->dwAlternateOffset = 0;
        CHECK(pSetPropsA(pbkA, "H37Link", re, sizeof(RASENTRYA_V400), NULL, 0) == 0,
              "RasSetEntryPropertiesA shrink to 1 phone");

        RASENTRYA_V400 got_re;
        memset(&got_re, 0, sizeof(got_re));
        got_re.dwSize = sizeof(got_re);
        DWORD rcb = sizeof(got_re);
        CHECK(pGetPropsA(pbkA, "H37Link", &got_re, &rcb, NULL, NULL) == 0 &&
              strcmp(got_re.szLocalPhoneNumber, "555-0100") == 0 &&
              got_re.dwAlternateOffset == 0, "RasGetEntryPropertiesA after compaction");

        /* Dial params secret round-trip (exercises take_secret<char> via tt_acp_to_u16) */
        RASDIALPARAMSA_V400 dp;
        memset(&dp, 0, sizeof(dp));
        dp.dwSize = sizeof(dp);
        strcpy(dp.szEntryName, "H37Link");
        strcpy(dp.szUserName, "alice_h37");
        strcpy(dp.szPassword, "s3cr3t_h37!");
        strcpy(dp.szDomain, "CORP");
        CHECK(pSetDialA(pbkA, &dp, FALSE) == 0, "RasSetEntryDialParamsA");

        RASDIALPARAMSA_V400 dp_out;
        memset(&dp_out, 0, sizeof(dp_out));
        dp_out.dwSize = sizeof(dp_out);
        strcpy(dp_out.szEntryName, "H37Link");
        BOOL has_pw = FALSE;
        CHECK(pGetDialA(pbkA, &dp_out, &has_pw) == 0 && has_pw &&
              strcmp(dp_out.szUserName, "alice_h37") == 0 &&
              strcmp(dp_out.szDomain, "CORP") == 0, "RasGetEntryDialParamsA secret round-trip");

        DeleteFileW(pbkW);
    }
}

/* ---- 2. windows_storage + combase_winrt_co_ext tests ---- */
static void test_storage_and_winrt_co(void)
{
    HMODULE hWs = LoadLibraryA("windows.storage.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hWs && hCb, "LoadLibrary(windows.storage, combase)");
    if (!hWs || !hCb) return;

    typedef HRESULT (WINAPI *fn_GrantPath)(const WCHAR *, const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *fn_QueryAccess)(const WCHAR *, const WCHAR *, DWORD, BOOL *);
    typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_T);
    typedef const WCHAR *(WINAPI *fn_WindowsGetStringRawBuffer)(HSTRING_T, UINT32 *);
    typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_T, REFIID, void **);
    typedef HRESULT (WINAPI *fn_CoAllowUnmarshalerCLSID)(const GUID *);
    typedef HRESULT (WINAPI *fn_CLSIDFromOle1Class)(const WCHAR *, GUID *, BOOL);
    typedef HRESULT (WINAPI *fn_RoGetActivatableClassRegistration)(HSTRING_T, void **);

    fn_GrantPath pGrant = (fn_GrantPath)GetProcAddress(hWs, "GrantPathAccess_FullTrustCaller_ForPackage");
    fn_QueryAccess pQuery = (fn_QueryAccess)GetProcAddress(hWs, "QueryStorageAccess_FullTrustCaller_ForPackage");
    fn_WindowsCreateString pCreateStr = (fn_WindowsCreateString)GetProcAddress(hCb, "WindowsCreateString");
    fn_WindowsDeleteString pDelStr = (fn_WindowsDeleteString)GetProcAddress(hCb, "WindowsDeleteString");
    fn_WindowsGetStringRawBuffer pGetBuf = (fn_WindowsGetStringRawBuffer)GetProcAddress(hCb, "WindowsGetStringRawBuffer");
    fn_RoGetActivationFactory pRoGetAF = (fn_RoGetActivationFactory)GetProcAddress(hCb, "RoGetActivationFactory");
    fn_CoAllowUnmarshalerCLSID pAllowUnm = (fn_CoAllowUnmarshalerCLSID)GetProcAddress(hCb, "CoAllowUnmarshalerCLSID");
    fn_CLSIDFromOle1Class pOle1Clsid = (fn_CLSIDFromOle1Class)GetProcAddress(hCb, "CLSIDFromOle1Class");
    fn_RoGetActivatableClassRegistration pRoGetReg = (fn_RoGetActivatableClassRegistration)GetProcAddress(hCb, "RoGetActivatableClassRegistration");

    /* windows_storage H37-SC-06: bounded per-package LRU for g_pkg_path_grants */
    CHECK(pGrant && pQuery, "resolve GrantPath/QueryAccess");
    if (pGrant && pQuery) {
        WCHAR pkg[64], path[64];
        for (int i = 0; i < 4150; i++) {
            swprintf(pkg, 64, L"H37Pkg.%04d", i);
            swprintf(path, 64, L"C:\\h37_root\\%04d", i);
            HRESULT hr = pGrant(path, pkg, 1);
            if (FAILED(hr)) { CHECK(0, "GrantPath(%d) hr=0x%08lx", i, (unsigned long)hr); break; }
        }
        BOOL allowed = FALSE;
        CHECK(pQuery(L"C:\\h37_root\\4149\\sub\\a.txt", L"H37Pkg.4149", 0, &allowed) == S_OK && allowed == TRUE,
              "QueryStorageAccess newest subpath allowed");
        allowed = TRUE;
        CHECK(pQuery(L"C:\\h37_root\\4149\\sub\\a.txt", L"H37Pkg.4148", 0, &allowed) == S_OK && allowed == FALSE,
              "QueryStorageAccess cross-package denied");
        allowed = TRUE;
        CHECK(pQuery(L"C:\\h37_root\\0000", L"H37Pkg.0000", 0, &allowed) == S_OK && allowed == FALSE,
              "QueryStorageAccess oldest LRU evicted");
        CHECK(pQuery(L"C:\\h37_root\\4149", L"H37Pkg.4149", 0, (BOOL *)g_ro_page) == E_POINTER,
              "QueryStorageAccess RO pfAccess");
    }

    /* windows_storage H36-UNIFY-07: unified WinRT IInspectable on factory, instance, tear-off */
    if (pCreateStr && pDelStr && pGetBuf && pRoGetAF) {
        const WCHAR *cls = L"Windows.Storage.Streams.InMemoryRandomAccessStream";
        HSTRING_T hcls = NULL;
        CHECK(pCreateStr(cls, (UINT32)wcslen(cls), &hcls) == S_OK && hcls != NULL, "WindowsCreateString InMemRAS");
        IActivationFactory_T *af = NULL;
        CHECK(pRoGetAF(hcls, &IID_IActivationFactory_L, (void **)&af) == S_OK && af != NULL, "RoGetActivationFactory InMemRAS");
        if (af) {
            int tl = -1;
            CHECK(af->lpVtbl->GetTrustLevel(af, &tl) == S_OK && tl == 0, "factory GetTrustLevel");
            CHECK(af->lpVtbl->GetTrustLevel(af, (int *)g_ro_page) == E_POINTER, "factory GetTrustLevel RO");
            HSTRING_T rcn = NULL;
            CHECK(af->lpVtbl->GetRuntimeClassName(af, &rcn) == (HRESULT)0x8000000Eu, "factory GetRuntimeClassName E_ILLEGAL_METHOD_CALL");
            CHECK(af->lpVtbl->GetRuntimeClassName(af, (HSTRING_T *)g_ro_page) == E_POINTER, "factory GetRuntimeClassName RO");
            ULONG cnt = 0; GUID *iids = NULL;
            CHECK(af->lpVtbl->GetIids(af, &cnt, &iids) == S_OK && cnt >= 1 && iids != NULL, "factory GetIids");
            if (iids) CoTaskMemFree(iids);
            CHECK(af->lpVtbl->GetIids(af, (ULONG *)g_ro_page, &iids) == E_POINTER, "factory GetIids RO");

            IInspectable_T *inst = NULL;
            CHECK(af->lpVtbl->ActivateInstance(af, &inst) == S_OK && inst != NULL, "ActivateInstance InMemRAS");
            if (inst) {
                tl = -1;
                CHECK(inst->lpVtbl->GetTrustLevel(inst, &tl) == S_OK && tl == 0, "inst GetTrustLevel");
                CHECK(inst->lpVtbl->GetTrustLevel(inst, (int *)g_ro_page) == E_POINTER, "inst GetTrustLevel RO");
                rcn = NULL;
                CHECK(inst->lpVtbl->GetRuntimeClassName(inst, &rcn) == S_OK && rcn != NULL, "inst GetRuntimeClassName");
                if (rcn) {
                    UINT32 rlen = 0;
                    const WCHAR *rbuf = pGetBuf(rcn, &rlen);
                    CHECK(rbuf && wcscmp(rbuf, cls) == 0, "inst class name match");
                    pDelStr(rcn);
                }
                IInspectable_T *in_tear = NULL;
                CHECK(inst->lpVtbl->QueryInterface(inst, &IID_IInputStream_L, (void **)&in_tear) == S_OK && in_tear != NULL,
                      "QI IInputStream tear-off");
                if (in_tear) {
                    tl = -1;
                    CHECK(in_tear->lpVtbl->GetTrustLevel(in_tear, &tl) == S_OK && tl == 0, "tear-off GetTrustLevel");
                    CHECK(in_tear->lpVtbl->GetTrustLevel(in_tear, (int *)g_ro_page) == E_POINTER, "tear-off GetTrustLevel RO");
                    rcn = NULL;
                    CHECK(in_tear->lpVtbl->GetRuntimeClassName(in_tear, &rcn) == S_OK && rcn != NULL, "tear-off GetRuntimeClassName");
                    if (rcn) pDelStr(rcn);
                    in_tear->lpVtbl->Release(in_tear);
                }
                inst->lpVtbl->Release(inst);
            }
            af->lpVtbl->Release(af);
        }

        /* combase_winrt_co_ext H36-UNIFY-07: RoGetActivatableClassRegistration RO safety */
        if (pRoGetReg) {
            IActivatableClassReg_T *reg = NULL;
            HRESULT hr = pRoGetReg(hcls, (void **)&reg);
            if (SUCCEEDED(hr) && reg) {
                int v = -1;
                CHECK(reg->lpVtbl->GetTrustLevel(reg, &v) == S_OK, "ACR GetTrustLevel");
                CHECK(reg->lpVtbl->GetTrustLevel(reg, (int *)g_ro_page) == E_POINTER, "ACR GetTrustLevel RO");
                CHECK(reg->lpVtbl->GetRuntimeClassName(reg, (HSTRING_T *)g_ro_page) == E_POINTER, "ACR GetRuntimeClassName RO");
                CHECK(reg->lpVtbl->get_ActivatableClassId(reg, (HSTRING_T *)g_ro_page) == E_POINTER, "ACR get_ActivatableClassId RO");
                CHECK(reg->lpVtbl->get_ActivationType(reg, (int *)g_ro_page) == E_POINTER, "ACR get_ActivationType RO");
                CHECK(reg->lpVtbl->get_RegistrationScope(reg, (int *)g_ro_page) == E_POINTER, "ACR get_RegistrationScope RO");
                CHECK(reg->lpVtbl->get_RegisteredTrustLevel(reg, (int *)g_ro_page) == E_POINTER, "ACR get_RegisteredTrustLevel RO");
                CHECK(reg->lpVtbl->get_Attributes(reg, (void **)g_ro_page) == E_POINTER, "ACR get_Attributes RO");
                CHECK(reg->lpVtbl->QueryInterface(reg, &IID_IUnknown_L, (void **)g_ro_page) == E_POINTER, "ACR QI RO");
                reg->lpVtbl->Release(reg);
            }
        }
        pDelStr(hcls);
    }

    /* combase_winrt_co_ext H37-SC-06: CoAllowUnmarshalerCLSID & CLSIDFromOle1Class */
    if (pAllowUnm) {
        CHECK(pAllowUnm(NULL) == E_INVALIDARG, "CoAllowUnmarshalerCLSID NULL");
        CHECK(pAllowUnm((const GUID *)g_noaccess_page) == E_INVALIDARG, "CoAllowUnmarshalerCLSID NOACCESS");
        for (DWORD i = 0; i < 5000; i++) {
            GUID g = { 0x37000000u + i, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
            if (pAllowUnm(&g) != S_OK) { CHECK(0, "CoAllowUnmarshalerCLSID(%lu)", (unsigned long)i); break; }
        }
    }
    if (pOle1Clsid) {
        WCHAR nm[64];
        GUID g_first = {0}, g_last = {0}, g_chk = {0};
        for (int i = 0; i < 4150; i++) {
            swprintf(nm, 64, L"H37.Ole1Class.%04d", i);
            HRESULT hr = pOle1Clsid(nm, &g_last, TRUE);
            if (hr != S_OK) { CHECK(0, "CLSIDFromOle1Class(%d) hr=0x%08lx", i, (unsigned long)hr); break; }
            if (i == 0) g_first = g_last;
        }
        CHECK(pOle1Clsid(L"H37.Ole1Class.4149", &g_chk, FALSE) == S_OK &&
              memcmp(&g_chk, &g_last, sizeof(GUID)) == 0, "CLSIDFromOle1Class newest hit");
        CHECK(pOle1Clsid(L"H37.Ole1Class.0000", &g_chk, FALSE) == S_OK &&
              memcmp(&g_chk, &g_first, sizeof(GUID)) == 0, "CLSIDFromOle1Class oldest preserved (no artificial cap)");
        CHECK(pOle1Clsid(L"H37.Ole1Class.4149", (GUID *)g_ro_page, FALSE) == E_INVALIDARG,
              "CLSIDFromOle1Class RO lpclsid");
    }
}

/* ---- 3. combase_internal_ext tests (H35-AV-07) ---- */
static void test_combase_internal(void)
{
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hCb != NULL, "LoadLibrary(combase.dll)");
    if (!hCb) return;

    typedef HRESULT (WINAPI *fn_RegWinProp)(HWND, const STDOBJREF_T *, const OXID_INFO_T *, DWORD_PTR *, DWORD);
    typedef HRESULT (WINAPI *fn_GetWinProp)(HWND, DWORD_PTR, BOOL, STDOBJREF_T *, OXID_INFO_T *);
    typedef HRESULT (WINAPI *fn_RevWinProp)(HWND, DWORD_PTR, STDOBJREF_T *, OXID_INFO_T *, DWORD);
    typedef HRESULT (WINAPI *fn_CMLSendRecv)(RPCOLEMESSAGE_T *, ULONG *, void *, void *);
    typedef HRESULT (WINAPI *fn_STAInvoke)(RPCOLEMESSAGE_T *, DWORD, void *, void *, void *, DWORD *, void *);
    typedef HRESULT (WINAPI *fn_StubInvoke)(RPCOLEMESSAGE_T *, void *, void *, void *, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_IrotGetObj2)(DWORD, const void *, void **, DWORD *, DWORD, DWORD);
    typedef HRESULT (WINAPI *fn_CreateId)(IUnknown *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_CreateAgg)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CallerAC)(BOOL *);
    typedef HRESULT (WINAPI *fn_FillOXID)(OBJREF_STD_T *, OXID_INFO_T *);
    typedef HRESULT (WINAPI *fn_CompleteOR)(OBJREF_STD_T *, const OXID_INFO_T *, const GUID *, BOOL *);
    typedef HRESULT (WINAPI *fn_RegOpenCls)(const GUID *, DWORD, HANDLE *);

    fn_RegWinProp pRegWP = (fn_RegWinProp)GetProcAddress(hCb, "InternalRegisterWindowPropInterface");
    fn_GetWinProp pGetWP = (fn_GetWinProp)GetProcAddress(hCb, "InternalGetWindowPropInterface");
    fn_RevWinProp pRevWP = (fn_RevWinProp)GetProcAddress(hCb, "InternalRevokeWindowPropInterface");
    fn_CMLSendRecv pCML = (fn_CMLSendRecv)GetProcAddress(hCb, "InternalCMLSendReceive");
    fn_STAInvoke pSTA = (fn_STAInvoke)GetProcAddress(hCb, "InternalSTAInvoke");
    fn_StubInvoke pStub = (fn_StubInvoke)GetProcAddress(hCb, "InternalStubInvoke");
    fn_IrotGetObj2 pIrot2 = (fn_IrotGetObj2)GetProcAddress(hCb, "InternalIrotGetObject2");
    fn_CreateId pCreateId = (fn_CreateId)GetProcAddress(hCb, "InternalCreateIdentityHandler");
    fn_CreateAgg pCreateAgg = (fn_CreateAgg)GetProcAddress(hCb, "InternalCreateCAggId");
    fn_CallerAC pCallerAC = (fn_CallerAC)GetProcAddress(hCb, "InternalCallerIsAppContainer");
    fn_FillOXID pFillOX = (fn_FillOXID)GetProcAddress(hCb, "InternalFillLocalOXIDInfo");
    fn_CompleteOR pCompOR = (fn_CompleteOR)GetProcAddress(hCb, "InternalCompleteObjRef");
    fn_RegOpenCls pRegCls = (fn_RegOpenCls)GetProcAddress(hCb, "InternalRegOpenClassKey");

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"h37_wp", 0, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for winprop");

    if (hwnd && pRegWP && pGetWP && pRevWP) {
        STDOBJREF_T std_in;
        memset(&std_in, 0, sizeof(std_in));
        std_in.flags = 1;
        std_in.cPublicRefs = 2;
        std_in.oxid = 0x1122334455667788ULL;
        std_in.oid = 0x8877665544332211ULL;
        std_in.ipid.Data1 = 0x37001440u;

        OXID_INFO_T ox_in;
        memset(&ox_in, 0, sizeof(ox_in));
        ox_in.dwPid = GetCurrentProcessId();
        ox_in.dwTid = GetCurrentThreadId();
        ox_in.dwAuthnHint = 2;
        ox_in.ipidRemUnknown.Data1 = 0x00000131u;

        /* RO pdwCookie -> E_POINTER, no crash, no leak */
        CHECK(pRegWP(hwnd, &std_in, &ox_in, (DWORD_PTR *)g_ro_page, 0) == E_POINTER,
              "InternalRegisterWindowPropInterface RO pdwCookie");

        DWORD_PTR cookie = 0;
        CHECK(pRegWP(hwnd, &std_in, &ox_in, &cookie, 0) == S_OK && cookie != 0,
              "InternalRegisterWindowPropInterface valid");

        /* RW pStd + RO pOxidInfo with fRevoke=TRUE: zero partial clobber + entry NOT lost */
        STDOBJREF_T std_sent;
        memset(&std_sent, 0x5A, sizeof(std_sent));
        STDOBJREF_T std_ref = std_sent;
        CHECK(pGetWP(hwnd, cookie, TRUE, &std_sent, (OXID_INFO_T *)g_ro_page) == E_INVALIDARG,
              "InternalGetWindowPropInterface RW+RO E_INVALIDARG");
        CHECK(memcmp(&std_sent, &std_ref, sizeof(std_sent)) == 0,
              "InternalGetWindowPropInterface zero RW->RO partial clobber on pStd");

        /* RO pStd + RW pOxidInfo with fRevoke=TRUE: zero partial clobber + entry NOT lost */
        OXID_INFO_T ox_sent;
        memset(&ox_sent, 0xA5, sizeof(ox_sent));
        OXID_INFO_T ox_ref = ox_sent;
        CHECK(pGetWP(hwnd, cookie, TRUE, (STDOBJREF_T *)g_ro_page, &ox_sent) == E_INVALIDARG,
              "InternalGetWindowPropInterface RO+RW E_INVALIDARG");
        CHECK(memcmp(&ox_sent, &ox_ref, sizeof(ox_sent)) == 0,
              "InternalGetWindowPropInterface zero RO->RW partial clobber on pOxidInfo");

        /* Entry must still exist and round-trip cleanly */
        STDOBJREF_T std_out;
        OXID_INFO_T ox_out;
        memset(&std_out, 0, sizeof(std_out));
        memset(&ox_out, 0, sizeof(ox_out));
        CHECK(pGetWP(hwnd, cookie, FALSE, &std_out, &ox_out) == S_OK &&
              std_out.oxid == std_in.oxid && std_out.oid == std_in.oid &&
              ox_out.dwPid == ox_in.dwPid, "InternalGetWindowPropInterface intact after RO fail");

        /* Revoke with RW pStd + RO pOxidInfo: zero partial clobber + entry NOT lost */
        memset(&std_sent, 0x5A, sizeof(std_sent));
        CHECK(pRevWP(hwnd, cookie, &std_sent, (OXID_INFO_T *)g_ro_page, 0) == E_INVALIDARG,
              "InternalRevokeWindowPropInterface RW+RO E_INVALIDARG");
        CHECK(memcmp(&std_sent, &std_ref, sizeof(std_sent)) == 0,
              "InternalRevokeWindowPropInterface zero partial clobber");

        /* Valid revoke succeeds once, second revoke fails with E_FAIL */
        memset(&std_out, 0, sizeof(std_out));
        memset(&ox_out, 0, sizeof(ox_out));
        CHECK(pRevWP(hwnd, cookie, &std_out, &ox_out, 0) == S_OK && std_out.oxid == std_in.oxid,
              "InternalRevokeWindowPropInterface valid");
        CHECK(pRevWP(hwnd, cookie, &std_out, &ox_out, 0) == E_FAIL,
              "InternalRevokeWindowPropInterface already revoked");
    }
    if (hwnd) DestroyWindow(hwnd);

    /* Zero RW->RO partial clobbers in CML/STA/Stub/Irot2 */
    if (pCML) {
        ULONG st_sent = 0x12345678u;
        CHECK(pCML((RPCOLEMESSAGE_T *)g_ro_page, &st_sent, NULL, NULL) == E_INVALIDARG && st_sent == 0x12345678u,
              "InternalCMLSendReceive RO pMsg preserves pulStatus");
    }
    if (pSTA) {
        DWORD flt_sent = 0x12345678u;
        CHECK(pSTA((RPCOLEMESSAGE_T *)g_ro_page, 1, NULL, NULL, NULL, &flt_sent, NULL) == E_INVALIDARG && flt_sent == 0x12345678u,
              "InternalSTAInvoke RO pMsg preserves pdwFault");
    }
    if (pStub) {
        DWORD flt_sent = 0x12345678u;
        CHECK(pStub((RPCOLEMESSAGE_T *)g_ro_page, NULL, NULL, NULL, NULL, &flt_sent) == E_INVALIDARG && flt_sent == 0x12345678u,
              "InternalStubInvoke RO pMsg preserves pdwFault");
    }
    if (pIrot2) {
        void *obj_sent = (void *)(uintptr_t)0x1234u;
        BYTE mk_buf[16] = { 4, 0, 0, 0, 't', 'e', 's', 't' };
        CHECK(pIrot2(0, mk_buf, &obj_sent, (DWORD *)g_ro_page, 0, 0) == E_INVALIDARG &&
              obj_sent == (void *)(uintptr_t)0x1234u,
              "InternalIrotGetObject2 RW pObjRef + RO pdwRegister preserves pObjRef");
    }
    if (pCreateId) {
        CHECK(pCreateId(NULL, 0, (void **)g_ro_page) == E_POINTER, "InternalCreateIdentityHandler RO");
        IUnknown *id = NULL;
        CHECK(pCreateId(NULL, 0, (void **)&id) == S_OK && id != NULL, "InternalCreateIdentityHandler valid");
        if (id) {
            CHECK(id->lpVtbl->QueryInterface(id, &IID_IUnknown_L, (void **)g_ro_page) == E_POINTER, "StdId QI RO");
            id->lpVtbl->Release(id);
        }
    }
    if (pCreateAgg) {
        CHECK(pCreateAgg(&IID_IUnknown_L, (void **)g_ro_page) == E_POINTER, "InternalCreateCAggId RO");
        IUnknown *ag = NULL;
        CHECK(pCreateAgg(&IID_IUnknown_L, (void **)&ag) == S_OK && ag != NULL, "InternalCreateCAggId valid");
        if (ag) {
            CHECK(ag->lpVtbl->QueryInterface(ag, &IID_IUnknown_L, (void **)g_ro_page) == E_POINTER, "AggId QI RO");
            ag->lpVtbl->Release(ag);
        }
    }
    if (pCallerAC) {
        BOOL ac = TRUE;
        CHECK(pCallerAC((BOOL *)g_ro_page) == E_POINTER, "InternalCallerIsAppContainer RO");
        CHECK(pCallerAC(&ac) == S_OK, "InternalCallerIsAppContainer valid");
    }
    if (pFillOX) {
        OBJREF_STD_T orf;
        memset(&orf, 0, sizeof(orf));
        orf.signature = 0x574F454Du;
        orf.flags = 1;
        CHECK(pFillOX(&orf, (OXID_INFO_T *)g_ro_page) == E_INVALIDARG, "InternalFillLocalOXIDInfo RO");
    }
    if (pCompOR) {
        OBJREF_STD_T orf;
        memset(&orf, 0, sizeof(orf));
        OXID_INFO_T ox;
        memset(&ox, 0, sizeof(ox));
        CHECK(pCompOR(&orf, &ox, &IID_IUnknown_L, (BOOL *)g_ro_page) == E_INVALIDARG && orf.signature == 0,
              "InternalCompleteObjRef RO pfLocal zero partial clobber");
    }
    if (pRegCls) {
        CHECK(pRegCls(&IID_IUnknown_L, KEY_READ, (HANDLE *)g_ro_page) == E_POINTER, "InternalRegOpenClassKey RO");
    }
}

/* ---- 4. shortcuts fixture (H37-SC-07 >1024px DIB icon) ---- */
static void put_u16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)(v >> 8); }
static void put_u32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)((v >> 8) & 0xFF);
    p[2] = (BYTE)((v >> 16) & 0xFF); p[3] = (BYTE)((v >> 24) & 0xFF);
}

static void setup_shortcuts_fixture(void)
{
    char env[16] = {0};
    if (!GetEnvironmentVariableA("H37_MAKE_LNK", env, sizeof(env)) || env[0] != '1') return;

    /* Dummy target executable */
    HANDLE hf = CreateFileW(L"C:\\h37_app.exe", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create C:\\h37_app.exe");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "MZ\0\0", 4, &wr, NULL);
        CloseHandle(hf);
    }

    /* 1088x1088 1-bpp BI_RGB DIB inside a .ico (exercises lifted >1024 cap) */
    const uint32_t W = 1088, H = 1088;
    const uint32_t stride = ((W + 31u) / 32u) * 4u; /* 136 bytes */
    const uint32_t plane = stride * H;              /* 147968 bytes */
    const uint32_t img_sz = 40u + 8u + plane + plane;
    const uint32_t ico_sz = 6u + 16u + img_sz;
    BYTE *ico = (BYTE *)calloc(1, ico_sz);
    CHECK(ico != NULL, "alloc 1088x1088 ico");
    if (ico) {
        /* ICONDIR */
        put_u16(ico + 0, 0);
        put_u16(ico + 2, 1); /* type = icon */
        put_u16(ico + 4, 1); /* count = 1 */
        /* ICONDIRENTRY */
        ico[6] = 0; ico[7] = 0; ico[8] = 2; ico[9] = 0;
        put_u16(ico + 10, 1);
        put_u16(ico + 12, 1);
        put_u32(ico + 14, img_sz);
        put_u32(ico + 18, 22u);
        /* BITMAPINFOHEADER */
        BYTE *bh = ico + 22;
        put_u32(bh + 0, 40u);
        put_u32(bh + 4, W);
        put_u32(bh + 8, H * 2u); /* XOR + AND height */
        put_u16(bh + 12, 1);
        put_u16(bh + 14, 1);     /* 1 bpp */
        put_u32(bh + 16, 0);     /* BI_RGB */
        put_u32(bh + 20, plane);
        put_u32(bh + 32, 2);     /* 2 palette colors */
        /* Palette: color 0 = blue, color 1 = white */
        bh[40] = 0xFF; bh[41] = 0x40; bh[42] = 0x10; bh[43] = 0x00;
        bh[44] = 0xFF; bh[45] = 0xFF; bh[46] = 0xFF; bh[47] = 0x00;
        /* XOR bitmap: alternating stripes; AND mask: all 0 (opaque) */
        memset(bh + 48, 0xAA, plane);

        HANDLE hico = CreateFileW(L"C:\\h37_big1088.ico", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hico != INVALID_HANDLE_VALUE, "create C:\\h37_big1088.ico");
        if (hico != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            BOOL ok = WriteFile(hico, ico, ico_sz, &wr, NULL);
            CHECK(ok && wr == ico_sz, "write 1088x1088 ico");
            CloseHandle(hico);
        }
        free(ico);
    }

    CreateDirectoryW(L"C:\\users", NULL);
    CreateDirectoryW(L"C:\\users\\Public", NULL);
    CreateDirectoryW(L"C:\\users\\Public\\Desktop", NULL);

    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "CoCreateInstance(CLSID_ShellLink) hr=0x%08lx", (unsigned long)hr);
    if (sl) {
        CHECK(SUCCEEDED(IShellLinkW_SetPath(sl, L"C:\\h37_app.exe")), "SetPath");
        CHECK(SUCCEEDED(IShellLinkW_SetIconLocation(sl, L"C:\\h37_big1088.ico", 0)), "SetIconLocation");
        IPersistFile *pf = NULL;
        hr = IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
        CHECK(SUCCEEDED(hr) && pf != NULL, "QI IPersistFile");
        if (pf) {
            hr = IPersistFile_Save(pf, L"C:\\users\\Public\\Desktop\\H37BigIcon.lnk", TRUE);
            CHECK(SUCCEEDED(hr), "IPersistFile::Save H37BigIcon.lnk hr=0x%08lx", (unsigned long)hr);
            IPersistFile_Release(pf);
        }
        IShellLinkW_Release(sl);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc probe pages");
    if (!g_ro_page || !g_noaccess_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    test_rasapi32();
    test_storage_and_winrt_co();
    test_combase_internal();
    setup_shortcuts_fixture();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H37_P2_RAS_SHC_STO_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H37_P2_RAS_SHC_STO_1440 OK\n");
    return 0;
}
