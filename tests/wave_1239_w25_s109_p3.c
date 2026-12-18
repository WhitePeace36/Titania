/*
 * wave_1239_w25_s109_p3.c: Win11 26100 Wave #25 sweep109 parity regression tests
 * across adsldpc, d3d8thk, msdelta, olethk32, inseng, ieproxy, qmgrprxy.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static volatile LONG g_arm = 0;
static volatile DWORD g_exc = 0;
static DWORD g_tid = 0;
static jmp_buf g_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_arm || GetCurrentThreadId() != g_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_arm = 0;
    g_exc = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jb, 1);
}

#define EXPECT_AV(stmt, msg) do { \
    g_exc = 0; \
    if (setjmp(g_jb) == 0) { g_arm = 1; stmt; g_arm = 0; } \
    CHECK(g_exc == EXCEPTION_ACCESS_VIOLATION, msg); \
} while (0)

typedef struct { DWORD dwLength; BYTE *lpValue; } W_ADS_OCTET;
typedef struct {
    DWORD dwType;
    union { LPWSTR s; SYSTEMTIME UTCTime; INT64 li; W_ADS_OCTET oct; };
} W_ADSVALUE;
typedef struct { ULONG bv_len; char *bv_val; } W_BERVAL;
typedef struct { union { LPWSTR strVal; W_BERVAL bvVal; }; } W_LDAPOBJ;
typedef struct { BOOL fIsString; DWORD dwCount; W_LDAPOBJ *pLdapObjects; } W_LDAPOBJARR;

typedef INT64 W_DELTA_FT;
typedef INT64 W_DELTA_FL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } W_DELTA_IN;
typedef struct { void *lpStart; SIZE_T uSize; } W_DELTA_OUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } W_DELTA_HASH;
typedef struct {
    W_DELTA_FT FileTypeSet, FileType;
    W_DELTA_FL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    W_DELTA_HASH TargetHash;
} W_DELTA_HDR;

static const GUID W_IID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_IID_IPSFactoryBuf = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID W_CLSID_IEProxyPS   = { 0xA4A1A128, 0x768F, 0x41E0, { 0xBF,0x75,0xE4,0xFD,0xDD,0x70,0x1C,0xBA } };
static const GUID W_CLSID_BITSPS      = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };

static void test_adsldpc_parity(void)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "load adsldpc.dll");
    if (!h) return;

    BOOL (WINAPI *pFree)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(h, "FreeADsMem");
    BOOL (WINAPI *pFreeStr)(LPWSTR) = (BOOL (WINAPI *)(LPWSTR))GetProcAddress(h, "FreeADsStr");
    HRESULT (WINAPI *pSid2Str)(const BYTE *, LPWSTR, DWORD *) =
        (HRESULT (WINAPI *)(const BYTE *, LPWSTR, DWORD *))GetProcAddress(h, "ConvertSidToString");
    HRESULT (WINAPI *pBuildAds2)(BOOL, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR *) =
        (HRESULT (WINAPI *)(BOOL, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR *))GetProcAddress(h, "BuildADsPathFromLDAPPath2");
    HRESULT (WINAPI *pBuildAds)(LPCWSTR, LPCWSTR, LPWSTR *) =
        (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, LPWSTR *))GetProcAddress(h, "BuildADsPathFromLDAPPath");
    HRESULT (WINAPI *pBuildLdap2)(LPCWSTR, LPWSTR *, LPWSTR *, DWORD *) =
        (HRESULT (WINAPI *)(LPCWSTR, LPWSTR *, LPWSTR *, DWORD *))GetProcAddress(h, "BuildLDAPPathFromADsPath2");
    HRESULT (WINAPI *pParent)(LPCWSTR, LPWSTR *, LPWSTR *) =
        (HRESULT (WINAPI *)(LPCWSTR, LPWSTR *, LPWSTR *))GetProcAddress(h, "BuildADsParentPath");
    HRESULT (WINAPI *pSortOids)(void *, DWORD *) =
        (HRESULT (WINAPI *)(void *, DWORD *))GetProcAddress(h, "SortAndRemoveDuplicateOIDs");
    HRESULT (WINAPI *pSchCnt)(void *, DWORD *, DWORD *) =
        (HRESULT (WINAPI *)(void *, DWORD *, DWORD *))GetProcAddress(h, "SchemaGetObjectCount");
    HRESULT (WINAPI *pSchCont)(void *, LPCWSTR, BOOL *) =
        (HRESULT (WINAPI *)(void *, LPCWSTR, BOOL *))GetProcAddress(h, "SchemaIsClassAContainer");
    HRESULT (WINAPI *pExec)(void *, LPCWSTR, LPWSTR *, DWORD, void **) =
        (HRESULT (WINAPI *)(void *, LPCWSTR, LPWSTR *, DWORD, void **))GetProcAddress(h, "ADSIExecuteSearch");
    HRESULT (WINAPI *pAds2Ldap)(const W_ADSVALUE *, DWORD, W_LDAPOBJARR *, DWORD *, BOOL) =
        (HRESULT (WINAPI *)(const W_ADSVALUE *, DWORD, W_LDAPOBJARR *, DWORD *, BOOL))GetProcAddress(h, "AdsTypeToLdapTypeCopyConstruct");
    HRESULT (WINAPI *pLdap2Ads)(const W_LDAPOBJARR *, DWORD, W_ADSVALUE **, DWORD *, DWORD *, LPCWSTR, DWORD) =
        (HRESULT (WINAPI *)(const W_LDAPOBJARR *, DWORD, W_ADSVALUE **, DWORD *, DWORD *, LPCWSTR, DWORD))GetProcAddress(h, "LdapTypeToAdsTypeCopyConstruct");
    void (WINAPI *pFreeLdap)(W_LDAPOBJARR *) =
        (void (WINAPI *)(W_LDAPOBJARR *))GetProcAddress(h, "LdapTypeFreeLdapObjects");

    /* 1. FreeADsMem(NULL) -> TRUE */
    CHECK(pFree && pFree(NULL) == TRUE, "adsldpc!FreeADsMem(NULL) == TRUE");

    /* 2. ConvertSidToString(NULL) -> HRESULT_FROM_WIN32(ERROR_INVALID_SID) = 0x80070539 */
    WCHAR sbuf[64] = {0}; DWORD slen = 64;
    CHECK(pSid2Str && pSid2Str(NULL, sbuf, &slen) == (HRESULT)0x80070539, "ConvertSidToString(NULL) == 0x80070539");

    /* 3. BuildADsPathFromLDAPPath2 without trailing ':' yields bad pathname for split/parent, port untouched */
    LPWSTR path = NULL, srv = NULL, dn = NULL, par = NULL, cn = NULL;
    DWORD port = 0;
    CHECK(pBuildAds2(TRUE, L"dc1.local", L"LDAP", 636, L"CN=Alice,DC=local", &path) == S_OK && path != NULL,
          "BuildADsPathFromLDAPPath2(ns without ':') returns S_OK");
    CHECK(pBuildLdap2(path, &srv, &dn, &port) == (HRESULT)0x80005000 && port == 0 && !srv && !dn,
          "BuildLDAPPathFromADsPath2 rejects colonless path with E_ADS_BAD_PATHNAME and preserves port");
    CHECK(pParent(path, &par, &cn) == (HRESULT)0x80005000, "BuildADsParentPath rejects colonless path");
    if (path) pFreeStr(path);

    /* 4. CLexer ':' token type == 13 (Win11 26100) */
#ifdef _WIN64
    void *(WINAPI *pCtor)(void *) = (void *(WINAPI *)(void *))GetProcAddress(h, "??0CLexer@@QEAA@XZ");
    void  (WINAPI *pDtor)(void *) = (void  (WINAPI *)(void *))GetProcAddress(h, "??1CLexer@@QEAA@XZ");
    HRESULT (WINAPI *pInit)(void *, LPWSTR) = (HRESULT (WINAPI *)(void *, LPWSTR))GetProcAddress(h, "?InitializePath@CLexer@@QEAAJPEAG@Z");
    HRESULT (WINAPI *pNext)(void *, LPWSTR, DWORD *) = (HRESULT (WINAPI *)(void *, LPWSTR, DWORD *))GetProcAddress(h, "?GetNextToken@CLexer@@QEAAJPEAGPEAK@Z");
    BYTE lex[256] = {0};
    WCHAR tok[64] = {0}; DWORD ty = 0;
    pCtor(lex);
    CHECK(pInit(lex, (LPWSTR)L"LDAP://dc01/CN=Users,DC=local") == S_OK, "CLexer::InitializePath");
    CHECK(pNext(lex, tok, &ty) == S_OK && wcscmp(tok, L"LDAP") == 0 && ty == 1, "CLexer tok1 = LDAP (1)");
    CHECK(pNext(lex, tok, &ty) == S_OK && wcscmp(tok, L":") == 0 && ty == 13, "CLexer tok2 = ':' (13)");
    pDtor(lex);
#endif

    /* 5. NULL-arg AVs verified on Win11 26100 */
    DWORD zero = 0, nc = 0, np = 0; BOOL ic = FALSE; void *hs = NULL;
    EXPECT_AV(pBuildAds(NULL, NULL, NULL), "BuildADsPathFromLDAPPath(NULL,NULL,NULL) AVs");
    EXPECT_AV(pParent(NULL, &par, &cn), "BuildADsParentPath(NULL) AVs");
    EXPECT_AV(pSortOids(NULL, &zero), "SortAndRemoveDuplicateOIDs(NULL) AVs");
    EXPECT_AV(pSchCnt(NULL, &nc, &np), "SchemaGetObjectCount(NULL) AVs");
    EXPECT_AV(pSchCont(NULL, L"user", &ic), "SchemaIsClassAContainer(NULL) AVs");
    EXPECT_AV(pExec(NULL, NULL, NULL, 0, &hs), "ADSIExecuteSearch(NULL) AVs");

    W_ADSVALUE av = {0}; av.dwType = 9;
    av.UTCTime.wYear = 2026; av.UTCTime.wMonth = 12; av.UTCTime.wDay = 18;
    W_LDAPOBJARR lo = {0}; DWORD syn = 0, nback = 0; W_ADSVALUE *av_back = NULL;
    CHECK(pAds2Ldap(&av, 1, &lo, &syn, TRUE) == S_OK, "AdsTypeToLdapTypeCopyConstruct");
    EXPECT_AV(pLdap2Ads(&lo, 11, &av_back, &nback, NULL, NULL, 389), "LdapTypeToAdsTypeCopyConstruct(pdwAdsType=NULL) AVs");
    pFreeLdap(&lo);
}

static void test_d3d8thk_parity(void)
{
    HMODULE h = LoadLibraryA("d3d8thk.dll");
    CHECK(h != NULL, "load d3d8thk.dll");
    if (!h) return;

    HANDLE (WINAPI *pCreateDD)(HDC) = (HANDLE (WINAPI *)(HDC))GetProcAddress(h, "OsThunkDdCreateDirectDrawObject");
    DWORD (WINAPI *pLock)(HANDLE, void *, HDC) = (DWORD (WINAPI *)(HANDLE, void *, HDC))GetProcAddress(h, "OsThunkDdLock");
    DWORD (WINAPI *pUnlock)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdUnlock");
    DWORD (WINAPI *pCanSurf)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdCanCreateSurface");
    DWORD (WINAPI *pBltSt)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetBltStatus");
    DWORD (WINAPI *pFlipSt)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetFlipStatus");
    DWORD (WINAPI *pScan)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetScanLine");
    DWORD (WINAPI *pVbl)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdWaitForVerticalBlank");
    DWORD (WINAPI *pDrvInfo)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetDriverInfo");
    DWORD (WINAPI *pMcGuids)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetMoCompGuids");
    DWORD (WINAPI *pMcDest)(HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdDestroyMoComp");
    DWORD (WINAPI *pCtxCr)(HANDLE, HANDLE, HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, HANDLE, HANDLE, void *))GetProcAddress(h, "OsThunkD3dContextCreate");
    DWORD (WINAPI *pCtxDs)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(h, "OsThunkD3dContextDestroy");
    DWORD (WINAPI *pValTss)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(h, "OsThunkD3dValidateTextureStageState");

    CHECK(pCreateDD(NULL) == NULL, "OsThunkDdCreateDirectDrawObject(NULL) == NULL");
    BYTE zbuf[128] = {0};
    HANDLE bad = (HANDLE)(uintptr_t)0xBAD00004u;
    CHECK(pLock(NULL, zbuf, NULL) == 0 && pLock(bad, zbuf, NULL) == 0, "OsThunkDdLock invalid -> 0");
    CHECK(pUnlock(NULL, zbuf) == 0 && pUnlock(bad, zbuf) == 0, "OsThunkDdUnlock invalid -> 0");
    CHECK(pCanSurf(bad, zbuf) == 0 && pBltSt(bad, zbuf) == 0 && pFlipSt(bad, zbuf) == 0, "Dd status invalid -> 0");
    CHECK(pScan(bad, zbuf) == 0 && pVbl(bad, zbuf) == 0 && pDrvInfo(bad, zbuf) == 0, "Dd query invalid -> 0");
    CHECK(pMcGuids(bad, zbuf) == 0 && pMcDest(bad, zbuf) == 0, "Dd mocomp invalid -> 0");
    CHECK(pCtxCr(bad, bad, NULL, zbuf) == 0 && pCtxDs(zbuf) == 0 && pValTss(zbuf) == 0, "D3d ctx invalid -> 0");
}

static void test_msdelta_parity(void)
{
    HMODULE h = LoadLibraryA("msdelta.dll");
    CHECK(h != NULL, "load msdelta.dll");
    if (!h) return;

    BOOL (WINAPI *pCreateB)(W_DELTA_FT, W_DELTA_FL, W_DELTA_FL, W_DELTA_IN, W_DELTA_IN,
                            W_DELTA_IN, W_DELTA_IN, W_DELTA_IN, const FILETIME *, DWORD, W_DELTA_OUT *) =
        (BOOL (WINAPI *)(W_DELTA_FT, W_DELTA_FL, W_DELTA_FL, W_DELTA_IN, W_DELTA_IN,
                         W_DELTA_IN, W_DELTA_IN, W_DELTA_IN, const FILETIME *, DWORD, W_DELTA_OUT *))GetProcAddress(h, "CreateDeltaB");
    BOOL (WINAPI *pApplyProvB)(W_DELTA_FL, W_DELTA_IN, W_DELTA_IN, void *, SIZE_T) =
        (BOOL (WINAPI *)(W_DELTA_FL, W_DELTA_IN, W_DELTA_IN, void *, SIZE_T))GetProcAddress(h, "ApplyDeltaProvidedB");
    BOOL (WINAPI *pInfoB)(W_DELTA_IN, W_DELTA_HDR *) = (BOOL (WINAPI *)(W_DELTA_IN, W_DELTA_HDR *))GetProcAddress(h, "GetDeltaInfoB");
    BOOL (WINAPI *pInfoA)(LPCSTR, W_DELTA_HDR *) = (BOOL (WINAPI *)(LPCSTR, W_DELTA_HDR *))GetProcAddress(h, "GetDeltaInfoA");
    BOOL (WINAPI *pSigB)(W_DELTA_FT, DWORD, W_DELTA_IN, W_DELTA_HASH *) =
        (BOOL (WINAPI *)(W_DELTA_FT, DWORD, W_DELTA_IN, W_DELTA_HASH *))GetProcAddress(h, "GetDeltaSignatureB");
    BOOL (WINAPI *pNormB)(W_DELTA_FT, W_DELTA_FL, W_DELTA_IN, void *, SIZE_T) =
        (BOOL (WINAPI *)(W_DELTA_FT, W_DELTA_FL, W_DELTA_IN, void *, SIZE_T))GetProcAddress(h, "DeltaNormalizeProvidedB");
    BOOL (WINAPI *pFree)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(h, "DeltaFree");

    W_DELTA_IN empty = { NULL, 0, FALSE };
    const char *src = "SRC_HEADER_0001_SHARED_PAYLOAD_ABCDEFGH_TAIL";
    const char *tgt = "SRC_HEADER_0001_PATCHED_PAYLOAD_ABCDEFGH_TAIL_42";
    W_DELTA_IN sin = { src, strlen(src), FALSE }, tin = { tgt, strlen(tgt), FALSE };
    W_DELTA_OUT dout = {0};
    W_DELTA_HASH sig = {0};

    /* SHA-256 (0x800C) rejected with ERROR_INVALID_DATA (13) */
    SetLastError(0);
    CHECK(!pCreateB(1, 0, 0, sin, tin, empty, empty, empty, NULL, 0x800C, &dout) && GetLastError() == 13,
          "CreateDeltaB(SHA256) fails with GLE=13");
    SetLastError(0);
    CHECK(!pSigB(1, 0x800C, tin, &sig) && GetLastError() == 13, "GetDeltaSignatureB(SHA256) fails with GLE=13");

    /* SHA1 (0x8004) succeeds; ApplyDeltaProvidedB requires exact TargetSize else GLE=13 */
    CHECK(pCreateB(1, 0, 0, sin, tin, empty, empty, empty, NULL, 0x8004, &dout) && dout.lpStart,
          "CreateDeltaB(SHA1) succeeds");
    W_DELTA_IN din = { dout.lpStart, dout.uSize, FALSE };
    char sm[4] = {0}, big[128] = {0};
    SetLastError(0);
    CHECK(!pApplyProvB(0, sin, din, sm, sizeof(sm)) && GetLastError() == 13, "ApplyDeltaProvidedB(small) -> GLE=13");
    SetLastError(0);
    CHECK(!pApplyProvB(0, sin, din, big, sizeof(big)) && GetLastError() == 13, "ApplyDeltaProvidedB(oversized) -> GLE=13");
    CHECK(pApplyProvB(0, sin, din, big, strlen(tgt)) && memcmp(big, tgt, strlen(tgt)) == 0,
          "ApplyDeltaProvidedB(exact size) succeeds");

    /* DeltaFree(NULL) -> TRUE with GLE unchanged */
    SetLastError(0);
    CHECK(pFree(NULL) == TRUE && GetLastError() == 0, "DeltaFree(NULL) == TRUE, GLE=0");
    CHECK(pFree(dout.lpStart) == TRUE, "DeltaFree(delta) == TRUE");

    /* Invalid args -> GLE=13 */
    BYTE raw[16] = {0};
    SetLastError(0);
    CHECK(!pNormB(0, 0, empty, raw, sizeof(raw)) && GetLastError() == 13, "DeltaNormalizeProvidedB(0) -> GLE=13");
    SetLastError(0);
    CHECK(!pNormB(1, 0, empty, NULL, 16) && GetLastError() == 13, "DeltaNormalizeProvidedB(NULL,16) -> GLE=13");

    /* GetDeltaInfoB/A(..., NULL) -> AV */
    W_DELTA_IN jin = { raw, sizeof(raw), FALSE };
    EXPECT_AV(pInfoB(jin, NULL), "GetDeltaInfoB(jin, NULL) AVs");
    EXPECT_AV(pInfoA("C:\\no_such_w1239.bin", NULL), "GetDeltaInfoA(path, NULL) AVs");
}

static void test_olethk32_parity(void)
{
    HMODULE h = LoadLibraryA("olethk32.dll");
    CHECK(h != NULL, "load olethk32.dll");
    if (!h) return;

    HRESULT (WINAPI *pInit)(DWORD, DWORD, DWORD) = (HRESULT (WINAPI *)(DWORD, DWORD, DWORD))GetProcAddress(h, "ThkMgrInitialize");
    HRESULT (WINAPI *pConv)(const void *, void **) = (HRESULT (WINAPI *)(const void *, void **))GetProcAddress(h, "ConvertObjDescriptor");
    HRESULT (WINAPI *pInv)(DWORD, void *, void *) = (HRESULT (WINAPI *)(DWORD, void *, void *))GetProcAddress(h, "InvokeOn32");
    HRESULT (WINAPI *pCb)(DWORD, void *, void *) = (HRESULT (WINAPI *)(DWORD, void *, void *))GetProcAddress(h, "CallbackProcessing_3216");
    HRESULT (WINAPI *pUnk)(void *, DWORD, void *) = (HRESULT (WINAPI *)(void *, DWORD, void *))GetProcAddress(h, "IUnknownObj32");
    HRESULT (WINAPI *pRel)(void *, DWORD, DWORD) = (HRESULT (WINAPI *)(void *, DWORD, DWORD))GetProcAddress(h, "CSm16ReleaseHandler_Release32");

    void *dst = NULL;
    EXPECT_AV(pInit(0, 0, 0), "olethk32!ThkMgrInitialize(0,0,0) AVs");
    EXPECT_AV(pConv(NULL, &dst), "olethk32!ConvertObjDescriptor(NULL) AVs");
    EXPECT_AV(pInv(0, NULL, NULL), "olethk32!InvokeOn32(NULL) AVs");
    EXPECT_AV(pCb(0, NULL, NULL), "olethk32!CallbackProcessing_3216(NULL) AVs");
    EXPECT_AV(pUnk(NULL, 0, NULL), "olethk32!IUnknownObj32(NULL) AVs");
    EXPECT_AV(pRel(NULL, 0, 0), "olethk32!CSm16ReleaseHandler_Release32(NULL) AVs");
}

static void test_inseng_ieproxy_parity(void)
{
    HMODULE hIns = LoadLibraryA("inseng.dll");
    CHECK(hIns != NULL, "load inseng.dll");
    if (hIns) {
        /* Win11 26100 inseng export surface mask = 0x1FF (no DllRegisterServer/DllUnregisterServer/DllInstall) */
        CHECK(GetProcAddress(hIns, "DllGetClassObject") != NULL &&
              GetProcAddress(hIns, "DllCanUnloadNow") != NULL &&
              GetProcAddress(hIns, "DllRegisterServer") == NULL &&
              GetProcAddress(hIns, "DllUnregisterServer") == NULL &&
              GetProcAddress(hIns, "DllInstall") == NULL, "inseng 0x1FF export surface");
        HRESULT (WINAPI *pCif)(void **, LPCSTR) = (HRESULT (WINAPI *)(void **, LPCSTR))GetProcAddress(hIns, "GetICifFileFromFile");
        HRESULT (WINAPI *pVer)(LPCSTR, DWORD, DWORD) = (HRESULT (WINAPI *)(LPCSTR, DWORD, DWORD))GetProcAddress(hIns, "CheckForVersionConflict");
        HRESULT (WINAPI *pTr)(LPCSTR, HWND, DWORD) = (HRESULT (WINAPI *)(LPCSTR, HWND, DWORD))GetProcAddress(hIns, "CheckTrust");
        HRESULT (WINAPI *pDl)(LPCSTR, LPCSTR, HWND, BOOL) = (HRESULT (WINAPI *)(LPCSTR, LPCSTR, HWND, BOOL))GetProcAddress(hIns, "DownloadFile");
        HRESULT (WINAPI *pPurge)(LPCSTR) = (HRESULT (WINAPI *)(LPCSTR))GetProcAddress(hIns, "PurgeDownloadDirectory");
        EXPECT_AV(pCif(NULL, NULL), "inseng!GetICifFileFromFile(NULL,NULL) AVs");
        EXPECT_AV(pVer(NULL, 0, 0), "inseng!CheckForVersionConflict(NULL) AVs");
        EXPECT_AV(pTr(NULL, NULL, 0), "inseng!CheckTrust(NULL) AVs");
        EXPECT_AV(pDl(NULL, NULL, NULL, FALSE), "inseng!DownloadFile(NULL) AVs");
        EXPECT_AV(pPurge(NULL), "inseng!PurgeDownloadDirectory(NULL) AVs");
    }

    HMODULE hIep = LoadLibraryA("ieproxy.dll");
    CHECK(hIep != NULL, "load ieproxy.dll");
    if (hIep) {
        HRESULT (WINAPI *pCU)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(hIep, "DllCanUnloadNow");
        HRESULT (WINAPI *pGCO)(const GUID *, const GUID *, void **) =
            (HRESULT (WINAPI *)(const GUID *, const GUID *, void **))GetProcAddress(hIep, "DllGetClassObject");
        void *cf = NULL, *ps = NULL;
        CHECK(pCU() == S_OK, "ieproxy!DllCanUnloadNow() == S_OK when idle");
        CHECK(pGCO(&W_CLSID_IEProxyPS, &W_IID_IClassFactory, &cf) == E_NOINTERFACE && !cf,
              "ieproxy!DllGetClassObject(IClassFactory) == E_NOINTERFACE");
        CHECK(pGCO(&W_CLSID_IEProxyPS, &W_IID_IPSFactoryBuf, &ps) == S_OK && ps,
              "ieproxy!DllGetClassObject(IPSFactoryBuffer) == S_OK");
        CHECK(pCU() == S_FALSE, "ieproxy!DllCanUnloadNow() == S_FALSE while object live");
        ((ULONG (WINAPI *)(void *))(*(void ***)ps)[2])(ps);
        CHECK(pCU() == S_OK, "ieproxy!DllCanUnloadNow() == S_OK after Release");
    }

    HMODULE hQmp = LoadLibraryA("qmgrprxy.dll");
    CHECK(hQmp != NULL, "load qmgrprxy.dll");
    if (hQmp) {
        HRESULT (WINAPI *pCU)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(hQmp, "DllCanUnloadNow");
        HRESULT (WINAPI *pGCO)(const GUID *, const GUID *, void **) =
            (HRESULT (WINAPI *)(const GUID *, const GUID *, void **))GetProcAddress(hQmp, "DllGetClassObject");
        void *cf = NULL, *ps = NULL;
        CHECK(pCU() == S_OK, "qmgrprxy!DllCanUnloadNow() == S_OK when idle");
        CHECK(pGCO(&W_CLSID_BITSPS, &W_IID_IClassFactory, &cf) == E_NOINTERFACE && !cf,
              "qmgrprxy!DllGetClassObject(IClassFactory) == E_NOINTERFACE");
        CHECK(pGCO(&W_CLSID_BITSPS, &W_IID_IPSFactoryBuf, &ps) == S_OK && ps,
              "qmgrprxy!DllGetClassObject(IPSFactoryBuffer) == S_OK");
        ((ULONG (WINAPI *)(void *))(*(void ***)ps)[2])(ps);
        CHECK(pCU() == S_OK, "qmgrprxy!DllCanUnloadNow() == S_OK after Release");
    }
}

int main(void)
{
    g_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh_handler);
    test_adsldpc_parity();
    test_d3d8thk_parity();
    test_msdelta_parity();
    test_olethk32_parity();
    test_inseng_ieproxy_parity();
    printf("wave_1239_w25_s109_p3: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1239 OK\n");
    return g_fail ? 1 : 0;
}
