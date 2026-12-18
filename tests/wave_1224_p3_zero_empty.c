/*
 * wave_1224_p3_zero_empty.c: dual-arch regression tests for all 10 final empty P3 builtin DLLs:
 *   adsldpc, d3d8thk, ieproxy, inseng, msdelta, olethk32, qmgrprxy, schedsvc, svrapi, wevtsvc.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

/* ---- adsldpc tests ---- */
typedef struct {
    DWORD dwLength;
    BYTE *lpValue;
} TEST_ADS_OCTET;
typedef struct {
    DWORD dwLength;
    BYTE *lpBinaryValue;
    LPWSTR pszDNString;
} TEST_ADS_DN_BIN;
typedef struct {
    LPWSTR pszStringValue;
    LPWSTR pszDNString;
} TEST_ADS_DN_STR;
typedef struct {
    DWORD dwType;
    union {
        LPWSTR DNString;
        LPWSTR CaseIgnoreString;
        DWORD Boolean;
        LONG Integer;
        TEST_ADS_OCTET OctetString;
        SYSTEMTIME UTCTime;
        INT64 LargeInteger;
        TEST_ADS_DN_BIN *pDNWithBinary;
        TEST_ADS_DN_STR *pDNWithString;
    };
} TEST_ADSVALUE;
typedef struct {
    LPWSTR pszAttrName;
    DWORD dwControlCode;
    DWORD dwADsType;
    TEST_ADSVALUE *pADsValues;
    DWORD dwNumValues;
} TEST_ADS_ATTR_INFO;
typedef struct {
    LPWSTR pszAttrName;
    DWORD dwADsType;
    TEST_ADSVALUE *pADsValues;
    DWORD dwNumValues;
    void *hReserved;
} TEST_ADS_SEARCH_COL;
typedef struct {
    ULONG bv_len;
    char *bv_val;
} TEST_BERVAL;
typedef struct {
    union {
        LPWSTR strVal;
        TEST_BERVAL bvVal;
    };
} TEST_LDAPOBJ;
typedef struct {
    BOOL fIsString;
    DWORD dwCount;
    TEST_LDAPOBJ *pLdapObjects;
} TEST_LDAPOBJARR;
typedef struct {
    ULONG mod_op;
    LPWSTR mod_type;
    union {
        LPWSTR *modv_strvals;
        TEST_BERVAL **modv_bvals;
    } mod_vals;
} TEST_LDAPMODW;

#ifdef _WIN64
#define THISCALL_ATTR WINAPI
#else
#define THISCALL_ATTR __attribute__((thiscall))
#endif

static void test_adsldpc(void)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibraryA(adsldpc.dll)");
    if (!h) return;

    /* Cross-DLL memory & error interop with activeds.dll */
    HMODULE hAct = LoadLibraryA("activeds.dll");
    void *(WINAPI *pAlloc)(DWORD) = (void *(WINAPI *)(DWORD))GetProcAddress(h, "AllocADsMem");
    BOOL (WINAPI *pFree)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(h, "FreeADsMem");
    BOOL (WINAPI *pActFree)(void *) = hAct ? (BOOL (WINAPI *)(void *))GetProcAddress(hAct, "FreeADsMem") : NULL;
    void (WINAPI *pSetErr)(DWORD, LPCWSTR, LPCWSTR) = (void (WINAPI *)(DWORD, LPCWSTR, LPCWSTR))GetProcAddress(h, "ADsSetLastError");
    HRESULT (WINAPI *pGetErr)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD) =
        (HRESULT (WINAPI *)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD))GetProcAddress(h, "ADsGetLastError");
    CHECK(pAlloc && pFree && pSetErr && pGetErr, "adsldpc core helpers resolve");
    void *m = pAlloc(64);
    CHECK(m != NULL, "AllocADsMem(64)");
    CHECK(pActFree ? pActFree(m) : pFree(m), "cross-DLL FreeADsMem");
    pSetErr(42, L"test error", L"LDAP");
    DWORD ec = 0; WCHAR eb[64] = {0}, pb[32] = {0};
    CHECK(pGetErr(&ec, eb, 64, pb, 32) == S_OK && ec == 42 && wcscmp(eb, L"test error") == 0, "ADsSet/GetLastError");

    /* CLexer C++ methods (dual-arch mangled names) */
#ifdef _WIN64
    void *(THISCALL_ATTR *pLexCtor)(void *) = (void *(THISCALL_ATTR *)(void *))GetProcAddress(h, "??0CLexer@@QEAA@XZ");
    void (THISCALL_ATTR *pLexDtor)(void *) = (void (THISCALL_ATTR *)(void *))GetProcAddress(h, "??1CLexer@@QEAA@XZ");
    HRESULT (THISCALL_ATTR *pLexInit)(void *, LPWSTR) = (HRESULT (THISCALL_ATTR *)(void *, LPWSTR))GetProcAddress(h, "?InitializePath@CLexer@@QEAAJPEAG@Z");
    HRESULT (THISCALL_ATTR *pLexNext)(void *, LPWSTR, DWORD *) = (HRESULT (THISCALL_ATTR *)(void *, LPWSTR, DWORD *))GetProcAddress(h, "?GetNextToken@CLexer@@QEAAJPEAGPEAK@Z");
    void (THISCALL_ATTR *pLexFSlash)(void *, BOOL) = (void (THISCALL_ATTR *)(void *, BOOL))GetProcAddress(h, "?SetFSlashDisabler@CLexer@@QEAAXH@Z");
#else
    void *(THISCALL_ATTR *pLexCtor)(void *) = (void *(THISCALL_ATTR *)(void *))GetProcAddress(h, "??0CLexer@@QAE@XZ");
    void (THISCALL_ATTR *pLexDtor)(void *) = (void (THISCALL_ATTR *)(void *))GetProcAddress(h, "??1CLexer@@QAE@XZ");
    HRESULT (THISCALL_ATTR *pLexInit)(void *, LPWSTR) = (HRESULT (THISCALL_ATTR *)(void *, LPWSTR))GetProcAddress(h, "?InitializePath@CLexer@@QAEJPAG@Z");
    HRESULT (THISCALL_ATTR *pLexNext)(void *, LPWSTR, DWORD *) = (HRESULT (THISCALL_ATTR *)(void *, LPWSTR, DWORD *))GetProcAddress(h, "?GetNextToken@CLexer@@QAEJPAGPAK@Z");
    void (THISCALL_ATTR *pLexFSlash)(void *, BOOL) = (void (THISCALL_ATTR *)(void *, BOOL))GetProcAddress(h, "?SetFSlashDisabler@CLexer@@QAEXH@Z");
#endif
    CHECK(pLexCtor && pLexDtor && pLexInit && pLexNext && pLexFSlash, "CLexer exports resolve");
    if (pLexCtor && pLexInit && pLexNext && pLexDtor) {
        BYTE lex_buf[128] = {0};
        pLexCtor(lex_buf);
        CHECK(pLexInit(lex_buf, (LPWSTR)L"LDAP://dc01/CN=Users,DC=local") == S_OK, "CLexer::InitializePath");
        WCHAR tok[64] = {0}; DWORD ttype = 0;
        CHECK(pLexNext(lex_buf, tok, &ttype) == S_OK && wcscmp(tok, L"LDAP") == 0 && ttype == 1, "CLexer token 1 = LDAP");
        CHECK(pLexNext(lex_buf, tok, &ttype) == S_OK && wcscmp(tok, L":") == 0, "CLexer token 2 = :");
        pLexFSlash(lex_buf, TRUE);
        CHECK(pLexNext(lex_buf, tok, &ttype) == S_OK && wcsstr(tok, L"//dc01/CN") != NULL, "CLexer FSlashDisabler honored");
        pLexDtor(lex_buf);
    }

    /* Path building & splitting */
    HRESULT (WINAPI *pBuildAds2)(BOOL, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR *) =
        (HRESULT (WINAPI *)(BOOL, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR *))GetProcAddress(h, "BuildADsPathFromLDAPPath2");
    HRESULT (WINAPI *pBuildLdap2)(LPCWSTR, LPWSTR *, LPWSTR *, DWORD *) =
        (HRESULT (WINAPI *)(LPCWSTR, LPWSTR *, LPWSTR *, DWORD *))GetProcAddress(h, "BuildLDAPPathFromADsPath2");
    HRESULT (WINAPI *pParent)(LPCWSTR, LPWSTR *, LPWSTR *) =
        (HRESULT (WINAPI *)(LPCWSTR, LPWSTR *, LPWSTR *))GetProcAddress(h, "BuildADsParentPath");
    BOOL (WINAPI *pIsGC)(LPCWSTR) = (BOOL (WINAPI *)(LPCWSTR))GetProcAddress(h, "IsGCNamespace");
    LPWSTR ads_path = NULL, srv = NULL, dn = NULL, par = NULL, cn = NULL;
    DWORD port = 0;
    /* Win11 26100 adsldpc!BuildADsPathFromLDAPPath2 expects trailing ':' on szNamespace ("LDAP:"). */
    CHECK(pBuildAds2(TRUE, L"dc1.corp", L"LDAP:", 636, L"CN=Alice,DC=local", &ads_path) == S_OK &&
          ads_path && wcscmp(ads_path, L"LDAP://dc1.corp:636/CN=Alice,DC=local") == 0, "BuildADsPathFromLDAPPath2");
    CHECK(pBuildLdap2(ads_path, &srv, &dn, &port) == S_OK &&
          srv && wcscmp(srv, L"dc1.corp") == 0 && dn && wcscmp(dn, L"CN=Alice,DC=local") == 0 && port == 636,
          "BuildLDAPPathFromADsPath2 round-trip");
    CHECK(pParent(ads_path, &par, &cn) == S_OK && cn && wcscmp(cn, L"CN=Alice") == 0 &&
          par && wcscmp(par, L"LDAP://dc1.corp:636/DC=local") == 0, "BuildADsParentPath");
    CHECK(pIsGC(L"GC://dc1/DC=local") == TRUE && pIsGC(L"LDAP://dc1/DC=local") == FALSE, "IsGCNamespace");
    pFree(ads_path); pFree(srv); pFree(dn); pFree(par); pFree(cn);

    /* Type conversion round-trip (GeneralizedTime, DNWithBinary, intcmp, SID, BER) */
    HRESULT (WINAPI *pAds2Ldap)(const TEST_ADSVALUE *, DWORD, TEST_LDAPOBJARR *, DWORD *, BOOL) =
        (HRESULT (WINAPI *)(const TEST_ADSVALUE *, DWORD, TEST_LDAPOBJARR *, DWORD *, BOOL))GetProcAddress(h, "AdsTypeToLdapTypeCopyConstruct");
    HRESULT (WINAPI *pLdap2Ads)(const TEST_LDAPOBJARR *, DWORD, TEST_ADSVALUE **, DWORD *, DWORD *, LPCWSTR, DWORD) =
        (HRESULT (WINAPI *)(const TEST_LDAPOBJARR *, DWORD, TEST_ADSVALUE **, DWORD *, DWORD *, LPCWSTR, DWORD))GetProcAddress(h, "LdapTypeToAdsTypeCopyConstruct");
    void (WINAPI *pFreeLdapObjs)(TEST_LDAPOBJARR *) = (void (WINAPI *)(TEST_LDAPOBJARR *))GetProcAddress(h, "LdapTypeFreeLdapObjects");
    void (WINAPI *pFreeAdsObjs)(TEST_ADSVALUE *, DWORD) = (void (WINAPI *)(TEST_ADSVALUE *, DWORD))GetProcAddress(h, "AdsTypeFreeAdsObjects");
    TEST_ADSVALUE av = {0};
    av.dwType = 9; /* UTC_TIME */
    av.UTCTime.wYear = 2026; av.UTCTime.wMonth = 12; av.UTCTime.wDay = 18;
    av.UTCTime.wHour = 19; av.UTCTime.wMinute = 30; av.UTCTime.wSecond = 45;
    TEST_LDAPOBJARR lo = {0}; DWORD syn = 0;
    CHECK(pAds2Ldap(&av, 1, &lo, &syn, TRUE) == S_OK && lo.dwCount == 1 && lo.pLdapObjects[0].strVal &&
          wcscmp(lo.pLdapObjects[0].strVal, L"20261218193045.0Z") == 0, "AdsTypeToLdapType GeneralizedTime");
    /* Win11 26100 adsldpc!LdapTypeToAdsTypeCopyConstruct requires non-NULL pdwAdsType (AVs on NULL). */
    TEST_ADSVALUE *av_back = NULL; DWORD nback = 0, ads_ty = 0;
    CHECK(pLdap2Ads(&lo, 11 /* GeneralizedTime */, &av_back, &nback, &ads_ty, NULL, 389) == S_OK &&
          nback == 1 && av_back[0].UTCTime.wYear == 2026 && av_back[0].UTCTime.wSecond == 45,
          "LdapTypeToAdsType GeneralizedTime round-trip");
    pFreeLdapObjs(&lo);
    pFreeAdsObjs(av_back, nback);

    int (__cdecl *pIntCmp)(const void *, const void *) = (int (__cdecl *)(const void *, const void *))GetProcAddress(h, "intcmp");
    int arr[4] = { 9, -2, 5, 1 };
    qsort(arr, 4, sizeof(int), pIntCmp);
    CHECK(arr[0] == -2 && arr[1] == 1 && arr[2] == 5 && arr[3] == 9, "adsldpc!intcmp qsort");

    int (__cdecl *pAdsiPrint)(DWORD, DWORD, const char *, ...) =
        (int (__cdecl *)(DWORD, DWORD, const char *, ...))GetProcAddress(h, "ADSIPrint");
    CHECK(pAdsiPrint && pAdsiPrint(0, 0, "k=%s v=%d", "ok", 42) == 9, "adsldpc!ADSIPrint ms_abi varargs");

    BYTE sid_bin[12] = { 1, 1, 0,0,0,0,0,5, 18,0,0,0 }; /* S-1-5-18 */
    HRESULT (WINAPI *pSid2Str)(const BYTE *, LPWSTR, DWORD *) = (HRESULT (WINAPI *)(const BYTE *, LPWSTR, DWORD *))GetProcAddress(h, "ConvertSidToString");
    WCHAR sid_s[64] = {0}; DWORD sid_l = 64;
    CHECK(pSid2Str(sid_bin, sid_s, &sid_l) == S_OK && wcscmp(sid_s, L"S-1-5-18") == 0, "ConvertSidToString(S-1-5-18)");

    HRESULT (WINAPI *pBerQuota)(const BYTE *, DWORD, TEST_BERVAL **) = (HRESULT (WINAPI *)(const BYTE *, DWORD, TEST_BERVAL **))GetProcAddress(h, "BerEncodingQuotaControl");
    void (WINAPI *pBerFree)(TEST_BERVAL *) = (void (WINAPI *)(TEST_BERVAL *))GetProcAddress(h, "BerBvFree");
    TEST_BERVAL *qbv = NULL;
    CHECK(pBerQuota(sid_bin, 12, &qbv) == S_OK && qbv && qbv->bv_len >= 16 && (BYTE)qbv->bv_val[0] == 0x30, "BerEncodingQuotaControl");
    pBerFree(qbv);

    /* Stateful LDAP session & ADSI search lifecycle */
    HRESULT (WINAPI *pLdapOpen)(LPCWSTR, LPCWSTR, void **, void *, DWORD) = (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, void **, void *, DWORD))GetProcAddress(h, "LdapOpenObject");
    void (WINAPI *pLdapClose)(void *) = (void (WINAPI *)(void *))GetProcAddress(h, "LdapCloseObject");
    HRESULT (WINAPI *pLdapAdd)(void *, LPCWSTR, TEST_LDAPMODW **) = (HRESULT (WINAPI *)(void *, LPCWSTR, TEST_LDAPMODW **))GetProcAddress(h, "LdapAddS");
    HRESULT (WINAPI *pLdapSearch)(void *, LPCWSTR, ULONG, LPCWSTR, LPWSTR *, ULONG, void **) =
        (HRESULT (WINAPI *)(void *, LPCWSTR, ULONG, LPCWSTR, LPWSTR *, ULONG, void **))GetProcAddress(h, "LdapSearchS");
    int (WINAPI *pLdapCount)(void *, void *) = (int (WINAPI *)(void *, void *))GetProcAddress(h, "LdapCountEntries");
    void (WINAPI *pLdapMsgFree)(void *) = (void (WINAPI *)(void *))GetProcAddress(h, "LdapMsgFree");
    HRESULT (WINAPI *pLdapDel)(void *, LPCWSTR) = (HRESULT (WINAPI *)(void *, LPCWSTR))GetProcAddress(h, "LdapDeleteS");

    void *ld = NULL;
    CHECK(pLdapOpen(L"local", L"dc01", &ld, NULL, 389) == S_OK && ld != NULL, "LdapOpenObject");
    LPWSTR cn_vals[] = { (LPWSTR)L"Bob", NULL };
    TEST_LDAPMODW m_cn = { 0, (LPWSTR)L"cn", { cn_vals } };
    TEST_LDAPMODW *mods[] = { &m_cn, NULL };
    CHECK(pLdapAdd(ld, L"CN=Bob,DC=local", mods) == S_OK, "LdapAddS(CN=Bob,DC=local)");
    void *msg = NULL;
    CHECK(pLdapSearch(ld, L"DC=local", 2, L"(cn=Bob)", NULL, 0, &msg) == S_OK && pLdapCount(ld, msg) == 1, "LdapSearchS finds Bob");
    pLdapMsgFree(msg);
    CHECK(pLdapDel(ld, L"CN=Bob,DC=local") == S_OK, "LdapDeleteS(CN=Bob,DC=local)");
    pLdapClose(ld);

    /* Stateful Schema cache */
    HRESULT (WINAPI *pSchOpen)(LPCWSTR, void **, void *, DWORD) = (HRESULT (WINAPI *)(LPCWSTR, void **, void *, DWORD))GetProcAddress(h, "SchemaOpen");
    HRESULT (WINAPI *pSchCnt)(void *, DWORD *, DWORD *) = (HRESULT (WINAPI *)(void *, DWORD *, DWORD *))GetProcAddress(h, "SchemaGetObjectCount");
    HRESULT (WINAPI *pSchCont)(void *, LPCWSTR, BOOL *) = (HRESULT (WINAPI *)(void *, LPCWSTR, BOOL *))GetProcAddress(h, "SchemaIsClassAContainer");
    HRESULT (WINAPI *pSchClose)(void *) = (HRESULT (WINAPI *)(void *))GetProcAddress(h, "SchemaClose");
    void *hs = NULL; DWORD nc = 0, np = 0; BOOL is_cont = FALSE;
    CHECK(pSchOpen(L"dc01", &hs, NULL, 389) == S_OK && hs != NULL, "SchemaOpen");
    CHECK(pSchCnt(hs, &nc, &np) == S_OK && nc >= 5 && np >= 10, "SchemaGetObjectCount");
    CHECK(pSchCont(hs, L"organizationalUnit", &is_cont) == S_OK && is_cont == TRUE, "SchemaIsClassAContainer(OU)=TRUE");
    CHECK(pSchClose(hs) == S_OK, "SchemaClose");

    /* High-level ADSIOpenDSObject -> Create -> Search -> Column -> Delete */
    HRESULT (WINAPI *pAdsiOpen)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void **) = (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void **))GetProcAddress(h, "ADSIOpenDSObject");
    HRESULT (WINAPI *pAdsiCreate)(void *, LPCWSTR, TEST_ADS_ATTR_INFO *, DWORD) = (HRESULT (WINAPI *)(void *, LPCWSTR, TEST_ADS_ATTR_INFO *, DWORD))GetProcAddress(h, "ADSICreateDSObject");
    HRESULT (WINAPI *pAdsiExec)(void *, LPCWSTR, LPWSTR *, DWORD, void **) = (HRESULT (WINAPI *)(void *, LPCWSTR, LPWSTR *, DWORD, void **))GetProcAddress(h, "ADSIExecuteSearch");
    HRESULT (WINAPI *pAdsiFirst)(void *, void *) = (HRESULT (WINAPI *)(void *, void *))GetProcAddress(h, "ADSIGetFirstRow");
    HRESULT (WINAPI *pAdsiCol)(void *, void *, LPCWSTR, TEST_ADS_SEARCH_COL *) = (HRESULT (WINAPI *)(void *, void *, LPCWSTR, TEST_ADS_SEARCH_COL *))GetProcAddress(h, "ADSIGetColumn");
    HRESULT (WINAPI *pAdsiFreeCol)(void *, TEST_ADS_SEARCH_COL *) = (HRESULT (WINAPI *)(void *, TEST_ADS_SEARCH_COL *))GetProcAddress(h, "ADSIFreeColumn");
    HRESULT (WINAPI *pAdsiCloseSearch)(void *, void *) = (HRESULT (WINAPI *)(void *, void *))GetProcAddress(h, "ADSICloseSearchHandle");
    HRESULT (WINAPI *pAdsiClose)(void *) = (HRESULT (WINAPI *)(void *))GetProcAddress(h, "ADSICloseDSObject");

    void *hObj = NULL, *hSrch = NULL;
    CHECK(pAdsiOpen(L"LDAP://dc01/DC=local", NULL, NULL, 0, &hObj) == S_OK && hObj, "ADSIOpenDSObject");
    TEST_ADSVALUE desc_v = {0}; desc_v.dwType = 3; desc_v.CaseIgnoreString = (LPWSTR)L"TestUser";
    TEST_ADS_ATTR_INFO ainfo = { (LPWSTR)L"description", 2, 3, &desc_v, 1 };
    CHECK(pAdsiCreate(hObj, L"CN=Carol", &ainfo, 1) == S_OK, "ADSICreateDSObject(CN=Carol)");
    CHECK(pAdsiExec(hObj, L"(description=TestUser)", NULL, (DWORD)-1, &hSrch) == S_OK && hSrch, "ADSIExecuteSearch");
    CHECK(pAdsiFirst(hObj, hSrch) == S_OK, "ADSIGetFirstRow");
    TEST_ADS_SEARCH_COL col = {0};
    CHECK(pAdsiCol(hObj, hSrch, L"description", &col) == S_OK && col.dwNumValues == 1 &&
          wcscmp(col.pADsValues[0].CaseIgnoreString, L"TestUser") == 0, "ADSIGetColumn(description)");
    CHECK(pAdsiFreeCol(hObj, &col) == S_OK, "ADSIFreeColumn");
    CHECK(pAdsiCloseSearch(hObj, hSrch) == S_OK, "ADSICloseSearchHandle");
    CHECK(pAdsiClose(hObj) == S_OK, "ADSICloseDSObject");
}

/* ---- d3d8thk tests ---- */
typedef struct {
    void *lpDD, *lpDDSurface;
    DWORD bHasRect;
    RECT rArea;
    void *lpSurfData;
    HRESULT ddRVal;
    void *Lock;
    DWORD dwFlags;
} T_DD_LOCKDATA;
typedef struct {
    void *lpDD, *lpDDSurface;
    HRESULT ddRVal;
    void *Unlock;
} T_DD_UNLOCKDATA;
typedef struct {
    void *lpDD, *lpDDSurfaceDesc, **lplpSList;
    DWORD dwSCnt;
    HRESULT ddRVal;
    void *CreateSurface;
} T_DD_CREATESURFACEDATA;
typedef struct {
    void *lpDD;
    DWORD c1, c2, c3, c4, dwTotal, dwFree;
    HRESULT ddRVal;
    void *fn;
} T_DD_AVAILMEM;
typedef struct {
    void *lpDDGbl, *lpDDS, *lpDDSZ;
    DWORD dwPID;
    ULONG_PTR dwhContext;
    HRESULT ddrval;
} T_D3D_CTXCREATE;
typedef struct {
    ULONG_PTR dwhContext;
    HRESULT ddrval;
} T_D3D_CTXDESTROY;
typedef struct {
    ULONG_PTR dwhContext;
    DWORD dwFlags;
    ULONG_PTR dwReserved;
    DWORD dwNumPasses;
    HRESULT ddrval;
} T_D3D_VALTSS;

static void test_d3d8thk(void)
{
    HMODULE h = LoadLibraryA("d3d8thk.dll");
    CHECK(h != NULL, "LoadLibraryA(d3d8thk.dll)");
    if (!h) return;

    static const char *const all56[] = {
        "OsThunkD3dContextCreate", "OsThunkD3dContextDestroy", "OsThunkD3dContextDestroyAll",
        "OsThunkD3dDrawPrimitives2", "OsThunkD3dValidateTextureStageState", "OsThunkDdAddAttachedSurface",
        "OsThunkDdAlphaBlt", "OsThunkDdAttachSurface", "OsThunkDdBeginMoCompFrame", "OsThunkDdBlt",
        "OsThunkDdCanCreateD3DBuffer", "OsThunkDdCanCreateSurface", "OsThunkDdColorControl",
        "OsThunkDdCreateD3DBuffer", "OsThunkDdCreateDirectDrawObject", "OsThunkDdCreateMoComp",
        "OsThunkDdCreateSurface", "OsThunkDdCreateSurfaceEx", "OsThunkDdCreateSurfaceObject",
        "OsThunkDdDeleteDirectDrawObject", "OsThunkDdDeleteSurfaceObject", "OsThunkDdDestroyD3DBuffer",
        "OsThunkDdDestroyMoComp", "OsThunkDdDestroySurface", "OsThunkDdEndMoCompFrame", "OsThunkDdFlip",
        "OsThunkDdFlipToGDISurface", "OsThunkDdGetAvailDriverMemory", "OsThunkDdGetBltStatus",
        "OsThunkDdGetDC", "OsThunkDdGetDriverInfo", "OsThunkDdGetDriverState", "OsThunkDdGetDxHandle",
        "OsThunkDdGetFlipStatus", "OsThunkDdGetInternalMoCompInfo", "OsThunkDdGetMoCompBuffInfo",
        "OsThunkDdGetMoCompFormats", "OsThunkDdGetMoCompGuids", "OsThunkDdGetScanLine", "OsThunkDdLock",
        "OsThunkDdLockD3D", "OsThunkDdQueryDirectDrawObject", "OsThunkDdQueryMoCompStatus",
        "OsThunkDdReenableDirectDrawObject", "OsThunkDdReleaseDC", "OsThunkDdRenderMoComp",
        "OsThunkDdResetVisrgn", "OsThunkDdSetColorKey", "OsThunkDdSetExclusiveMode",
        "OsThunkDdSetGammaRamp", "OsThunkDdSetOverlayPosition", "OsThunkDdUnattachSurface",
        "OsThunkDdUnlock", "OsThunkDdUnlockD3D", "OsThunkDdUpdateOverlay", "OsThunkDdWaitForVerticalBlank"
    };
    int resolved = 0;
    for (int i = 0; i < 56; i++) if (GetProcAddress(h, all56[i])) resolved++;
    CHECK(resolved == 56, "d3d8thk all 56 exports resolve");

    HANDLE (WINAPI *pCreateDD)(HDC) = (HANDLE (WINAPI *)(HDC))GetProcAddress(h, "OsThunkDdCreateDirectDrawObject");
    BOOL (WINAPI *pDeleteDD)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(h, "OsThunkDdDeleteDirectDrawObject");
    DWORD (WINAPI *pAvail)(HANDLE, T_DD_AVAILMEM *) = (DWORD (WINAPI *)(HANDLE, T_DD_AVAILMEM *))GetProcAddress(h, "OsThunkDdGetAvailDriverMemory");
    DWORD (WINAPI *pCreateSurf)(HANDLE, HANDLE *, void *, void *, void *, void *, T_DD_CREATESURFACEDATA *, HANDLE *) =
        (DWORD (WINAPI *)(HANDLE, HANDLE *, void *, void *, void *, void *, T_DD_CREATESURFACEDATA *, HANDLE *))GetProcAddress(h, "OsThunkDdCreateSurface");
    DWORD (WINAPI *pDestroySurf)(HANDLE, BOOL) = (DWORD (WINAPI *)(HANDLE, BOOL))GetProcAddress(h, "OsThunkDdDestroySurface");
    DWORD (WINAPI *pLock)(HANDLE, T_DD_LOCKDATA *, HDC) = (DWORD (WINAPI *)(HANDLE, T_DD_LOCKDATA *, HDC))GetProcAddress(h, "OsThunkDdLock");
    DWORD (WINAPI *pUnlock)(HANDLE, T_DD_UNLOCKDATA *) = (DWORD (WINAPI *)(HANDLE, T_DD_UNLOCKDATA *))GetProcAddress(h, "OsThunkDdUnlock");
    DWORD (WINAPI *pBlt)(HANDLE, HANDLE, void *) = (DWORD (WINAPI *)(HANDLE, HANDLE, void *))GetProcAddress(h, "OsThunkDdBlt");
    HDC (WINAPI *pGetDC)(HANDLE, void *) = (HDC (WINAPI *)(HANDLE, void *))GetProcAddress(h, "OsThunkDdGetDC");
    BOOL (WINAPI *pRelDC)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(h, "OsThunkDdReleaseDC");
    DWORD (WINAPI *pCtxCreate)(HANDLE, HANDLE, HANDLE, T_D3D_CTXCREATE *) = (DWORD (WINAPI *)(HANDLE, HANDLE, HANDLE, T_D3D_CTXCREATE *))GetProcAddress(h, "OsThunkD3dContextCreate");
    DWORD (WINAPI *pCtxDestroy)(T_D3D_CTXDESTROY *) = (DWORD (WINAPI *)(T_D3D_CTXDESTROY *))GetProcAddress(h, "OsThunkD3dContextDestroy");
    DWORD (WINAPI *pValTSS)(T_D3D_VALTSS *) = (DWORD (WINAPI *)(T_D3D_VALTSS *))GetProcAddress(h, "OsThunkD3dValidateTextureStageState");

    /* Win11 26100 d3d8thk!OsThunkDdCreateDirectDrawObject(NULL) returns NULL; valid display DC succeeds. */
    CHECK(pCreateDD(NULL) == NULL, "OsThunkDdCreateDirectDrawObject(NULL) == NULL");
    HMODULE hGdi = LoadLibraryA("gdi32.dll");
    HDC (WINAPI *pCreateCompatDC)(HDC) = hGdi ? (HDC (WINAPI *)(HDC))GetProcAddress(hGdi, "CreateCompatibleDC") : NULL;
    BOOL (WINAPI *pDeleteDC)(HDC) = hGdi ? (BOOL (WINAPI *)(HDC))GetProcAddress(hGdi, "DeleteDC") : NULL;
    HDC hdc_dd = pCreateCompatDC ? pCreateCompatDC(NULL) : (HDC)(uintptr_t)0x1;
    HANDLE hDD = pCreateDD(hdc_dd);
    CHECK(hDD != NULL, "OsThunkDdCreateDirectDrawObject");
    T_DD_AVAILMEM am = {0};
    CHECK(pAvail(hDD, &am) == 1 && am.ddRVal == 0 && am.dwTotal > 0 && am.dwFree > 0, "OsThunkDdGetAvailDriverMemory");

    DWORD desc[4] = { 108, 6 /* H|W */, 16, 16 };
    T_DD_CREATESURFACEDATA csd = {0};
    HANDLE s1 = NULL, s2 = NULL;
    CHECK(pCreateSurf(hDD, &s1, desc, NULL, NULL, NULL, &csd, NULL) == 1 && csd.ddRVal == 0 && s1, "OsThunkDdCreateSurface s1");
    CHECK(pCreateSurf(hDD, &s2, desc, NULL, NULL, NULL, &csd, NULL) == 1 && csd.ddRVal == 0 && s2, "OsThunkDdCreateSurface s2");

    T_DD_LOCKDATA ld = {0};
    CHECK(pLock(s1, &ld, NULL) == 1 && ld.ddRVal == 0 && ld.lpSurfData != NULL, "OsThunkDdLock s1");
    ((DWORD *)ld.lpSurfData)[0] = 0xDEADBEEFu;
    T_DD_LOCKDATA ld2 = {0};
    CHECK(pLock(s1, &ld2, NULL) == 1 && ld2.ddRVal == (HRESULT)0x887601AE, "double OsThunkDdLock returns DDERR_SURFACEBUSY");
    T_DD_UNLOCKDATA ud = {0};
    CHECK(pUnlock(s1, &ud) == 1 && ud.ddRVal == 0, "OsThunkDdUnlock s1");

    DWORD dummy_blt[4] = {0};
    CHECK(pBlt(s2, s1, dummy_blt) == 1, "OsThunkDdBlt s1->s2");
    memset(&ld, 0, sizeof(ld));
    CHECK(pLock(s2, &ld, NULL) == 1 && ld.ddRVal == 0 && ((DWORD *)ld.lpSurfData)[0] == 0xDEADBEEFu, "OsThunkDdBlt pixel copy verified");
    pUnlock(s2, &ud);

    HDC dc = pGetDC(s1, NULL);
    CHECK(dc != NULL && pRelDC(s1) == TRUE, "OsThunkDdGetDC/ReleaseDC");

    T_D3D_CTXCREATE cc = {0}; cc.dwPID = GetCurrentProcessId();
    CHECK(pCtxCreate(hDD, s1, NULL, &cc) == 1 && cc.ddrval == 0 && cc.dwhContext != 0, "OsThunkD3dContextCreate");
    T_D3D_VALTSS vt = {0}; vt.dwhContext = cc.dwhContext;
    CHECK(pValTSS(&vt) == 1 && vt.ddrval == 0 && vt.dwNumPasses == 1, "OsThunkD3dValidateTextureStageState");
    T_D3D_CTXDESTROY cd = { cc.dwhContext, 0 };
    CHECK(pCtxDestroy(&cd) == 1 && cd.ddrval == 0, "OsThunkD3dContextDestroy");

    CHECK(pDestroySurf(s1, TRUE) == 1 && pDestroySurf(s2, TRUE) == 1, "OsThunkDdDestroySurface");
    CHECK(pDeleteDD(hDD) == TRUE, "OsThunkDdDeleteDirectDrawObject");
    if (pCreateCompatDC && pDeleteDC && hdc_dd) pDeleteDC(hdc_dd);
}

/* ---- msdelta tests ---- */
typedef INT64 T_DELTA_FT;
typedef INT64 T_DELTA_FL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } T_DELTA_IN;
typedef struct { void *lpStart; SIZE_T uSize; } T_DELTA_OUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } T_DELTA_HASH;
typedef struct {
    T_DELTA_FT FileTypeSet, FileType;
    T_DELTA_FL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    T_DELTA_HASH TargetHash;
} T_DELTA_HDR;

static void test_msdelta(void)
{
    HMODULE h = LoadLibraryA("msdelta.dll");
    CHECK(h != NULL, "LoadLibraryA(msdelta.dll)");
    if (!h) return;

    BOOL (WINAPI *pCreateB)(T_DELTA_FT, T_DELTA_FL, T_DELTA_FL, T_DELTA_IN, T_DELTA_IN,
                            T_DELTA_IN, T_DELTA_IN, T_DELTA_IN, const FILETIME *, DWORD, T_DELTA_OUT *) =
        (BOOL (WINAPI *)(T_DELTA_FT, T_DELTA_FL, T_DELTA_FL, T_DELTA_IN, T_DELTA_IN,
                         T_DELTA_IN, T_DELTA_IN, T_DELTA_IN, const FILETIME *, DWORD, T_DELTA_OUT *))GetProcAddress(h, "CreateDeltaB");
    BOOL (WINAPI *pApplyB)(T_DELTA_FL, T_DELTA_IN, T_DELTA_IN, T_DELTA_OUT *) =
        (BOOL (WINAPI *)(T_DELTA_FL, T_DELTA_IN, T_DELTA_IN, T_DELTA_OUT *))GetProcAddress(h, "ApplyDeltaB");
    BOOL (WINAPI *pApplyProvB)(T_DELTA_FL, T_DELTA_IN, T_DELTA_IN, void *, SIZE_T) =
        (BOOL (WINAPI *)(T_DELTA_FL, T_DELTA_IN, T_DELTA_IN, void *, SIZE_T))GetProcAddress(h, "ApplyDeltaProvidedB");
    BOOL (WINAPI *pInfoB)(T_DELTA_IN, T_DELTA_HDR *) = (BOOL (WINAPI *)(T_DELTA_IN, T_DELTA_HDR *))GetProcAddress(h, "GetDeltaInfoB");
    BOOL (WINAPI *pSigB)(T_DELTA_FT, DWORD, T_DELTA_IN, T_DELTA_HASH *) =
        (BOOL (WINAPI *)(T_DELTA_FT, DWORD, T_DELTA_IN, T_DELTA_HASH *))GetProcAddress(h, "GetDeltaSignatureB");
    BOOL (WINAPI *pNormB)(T_DELTA_FT, T_DELTA_FL, T_DELTA_IN, void *, SIZE_T) =
        (BOOL (WINAPI *)(T_DELTA_FT, T_DELTA_FL, T_DELTA_IN, void *, SIZE_T))GetProcAddress(h, "DeltaNormalizeProvidedB");
    BOOL (WINAPI *pFree)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(h, "DeltaFree");
    BOOL (WINAPI *pCreateA)(T_DELTA_FT, T_DELTA_FL, T_DELTA_FL, LPCSTR, LPCSTR, LPCSTR, LPCSTR, T_DELTA_IN, const FILETIME *, DWORD, LPCSTR) =
        (BOOL (WINAPI *)(T_DELTA_FT, T_DELTA_FL, T_DELTA_FL, LPCSTR, LPCSTR, LPCSTR, LPCSTR, T_DELTA_IN, const FILETIME *, DWORD, LPCSTR))GetProcAddress(h, "CreateDeltaA");
    BOOL (WINAPI *pApplyA)(T_DELTA_FL, LPCSTR, LPCSTR, LPCSTR) =
        (BOOL (WINAPI *)(T_DELTA_FL, LPCSTR, LPCSTR, LPCSTR))GetProcAddress(h, "ApplyDeltaA");
    BOOL (WINAPI *pInfoA)(LPCSTR, T_DELTA_HDR *) = (BOOL (WINAPI *)(LPCSTR, T_DELTA_HDR *))GetProcAddress(h, "GetDeltaInfoA");
    BOOL (WINAPI *pSigA)(T_DELTA_FT, DWORD, LPCSTR, T_DELTA_HASH *) =
        (BOOL (WINAPI *)(T_DELTA_FT, DWORD, LPCSTR, T_DELTA_HASH *))GetProcAddress(h, "GetDeltaSignatureA");
    CHECK(pCreateB && pApplyB && pApplyProvB && pInfoB && pSigB && pNormB && pFree &&
          pCreateA && pApplyA && pInfoA && pSigA &&
          GetProcAddress(h, "CreateDeltaW") && GetProcAddress(h, "ApplyDeltaW") &&
          GetProcAddress(h, "GetDeltaInfoW") && GetProcAddress(h, "GetDeltaSignatureW"),
          "msdelta all 15 exports resolve");

    const char *src_data = "HEADER_BLOCK_0123456789_SHARED_PAYLOAD_ABCDEFGH_TAIL_1111";
    const char *tgt_data = "HEADER_BLOCK_0123456789_PATCHED_PAYLOAD_ABCDEFGH_TAIL_2222!";
    T_DELTA_IN s_in = { src_data, strlen(src_data), FALSE };
    T_DELTA_IN t_in = { tgt_data, strlen(tgt_data), FALSE };
    T_DELTA_IN empty_in = { NULL, 0, FALSE };
    T_DELTA_OUT d_out = {0}, r_out = {0};
    FILETIME ft = { 0x12345678u, 0x01DB0000u };

    /* Win11 26100 msdelta supports CALG_MD5 (0x8003) / CALG_SHA1 (0x8004) and rejects CALG_SHA_256 (0x800C) with ERROR_INVALID_DATA (13). */
    CHECK(pCreateB(1 /* RAW */, 0, 0, s_in, t_in, empty_in, empty_in, empty_in, &ft, 0x8004 /* SHA1 */, &d_out) &&
          d_out.lpStart && d_out.uSize > 128 && memcmp(d_out.lpStart, "PA30", 4) == 0, "CreateDeltaB PA30");
    T_DELTA_IN d_in = { d_out.lpStart, d_out.uSize, FALSE };
    T_DELTA_HDR hdr = {0};
    CHECK(pInfoB(d_in, &hdr) && hdr.TargetSize == strlen(tgt_data) && hdr.TargetHashAlgId == 0x8004 &&
          hdr.TargetHash.HashSize == 20 && hdr.TargetFileTime.dwLowDateTime == 0x12345678u, "GetDeltaInfoB");
    T_DELTA_HASH sig = {0};
    CHECK(pSigB(1, 0x8004, t_in, &sig) && sig.HashSize == 20 &&
          memcmp(sig.HashValue, hdr.TargetHash.HashValue, 20) == 0, "GetDeltaSignatureB matches TargetHash");
    CHECK(pApplyB(0, s_in, d_in, &r_out) && r_out.uSize == strlen(tgt_data) &&
          memcmp(r_out.lpStart, tgt_data, r_out.uSize) == 0, "ApplyDeltaB exact reconstruction");
    /* Win11 26100 ApplyDeltaProvidedB requires exact TargetSize match, else ERROR_INVALID_DATA (13). */
    char small_buf[4] = {0}, full_buf[128] = {0};
    CHECK(!pApplyProvB(0, s_in, d_in, small_buf, sizeof(small_buf)) && GetLastError() == ERROR_INVALID_DATA,
          "ApplyDeltaProvidedB small buffer fails with ERROR_INVALID_DATA");
    CHECK(pApplyProvB(0, s_in, d_in, full_buf, strlen(tgt_data)) &&
          memcmp(full_buf, tgt_data, strlen(tgt_data)) == 0, "ApplyDeltaProvidedB exact copy");
    CHECK(pFree(NULL) == TRUE, "DeltaFree(NULL) == TRUE");
    CHECK(pFree(r_out.lpStart) == TRUE && pFree(r_out.lpStart) == FALSE, "DeltaFree valid + double-free rejected");
    CHECK(pFree(d_out.lpStart) == TRUE, "DeltaFree delta");

    /* PE normalization check */
    BYTE fake_pe[256] = {0};
    fake_pe[0] = 'M'; fake_pe[1] = 'Z';
    *(DWORD *)(fake_pe + 0x3C) = 0x40;
    memcpy(fake_pe + 0x40, "PE\0\0", 4);
    *(WORD *)(fake_pe + 0x44) = 0x8664;
    *(DWORD *)(fake_pe + 0x48) = 0x55AA1234; /* TimeDateStamp */
    *(WORD *)(fake_pe + 0x54) = 0x70;        /* SizeOfOptionalHeader */
    *(DWORD *)(fake_pe + 0x40 + 24 + 64) = 0xCAFEBABE; /* CheckSum */
    CHECK(pNormB(0x09 /* RAW|AMD64 */, 0, empty_in, fake_pe, sizeof(fake_pe)) &&
          *(DWORD *)(fake_pe + 0x48) == 0 && *(DWORD *)(fake_pe + 0x40 + 24 + 64) == 0,
          "DeltaNormalizeProvidedB zeroes PE timestamp & checksum");

    /* File-based CreateDeltaA / GetDeltaInfoA / ApplyDeltaA round-trip */
    char tmpdir[MAX_PATH] = {0}, fsrc[MAX_PATH], ftgt[MAX_PATH], fdel[MAX_PATH], fout[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(fsrc, sizeof(fsrc), "%sw1224_src.bin", tmpdir);
    snprintf(ftgt, sizeof(ftgt), "%sw1224_tgt.bin", tmpdir);
    snprintf(fdel, sizeof(fdel), "%sw1224_del.bin", tmpdir);
    snprintf(fout, sizeof(fout), "%sw1224_out.bin", tmpdir);
    HANDLE hf = CreateFileA(fsrc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0; WriteFile(hf, src_data, (DWORD)strlen(src_data), &wr, NULL); CloseHandle(hf);
    hf = CreateFileA(ftgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    WriteFile(hf, tgt_data, (DWORD)strlen(tgt_data), &wr, NULL); CloseHandle(hf);
    CHECK(pCreateA(1, 0, 0, fsrc, ftgt, NULL, NULL, empty_in, NULL, 0x8004, fdel) == TRUE, "CreateDeltaA");
    memset(&hdr, 0, sizeof(hdr));
    CHECK(pInfoA(fdel, &hdr) && hdr.TargetSize == strlen(tgt_data), "GetDeltaInfoA");
    CHECK(pApplyA(0, fsrc, fdel, fout) == TRUE, "ApplyDeltaA");
    T_DELTA_HASH sig_f = {0};
    CHECK(pSigA(1, 0x8004, fout, &sig_f) && memcmp(sig_f.HashValue, hdr.TargetHash.HashValue, 20) == 0, "GetDeltaSignatureA matches");
    DeleteFileA(fsrc); DeleteFileA(ftgt); DeleteFileA(fdel); DeleteFileA(fout);
}

/* ---- svrapi tests ---- */
#pragma pack(push, 1)
typedef struct { char netname[13]; BYTE type; WORD flags; char *remark; char *path; char rw[9]; char ro[9]; } T_SHI50;
typedef struct { char netname[13]; char pad1; WORD type; char *remark; } T_SHI1;
typedef struct { char *res; short attr; short count; } T_ACCI1;
typedef struct { char ug[21]; char pad; short access; } T_ACCLIST;
typedef struct { char name[16]; BYTE maj, min; DWORD type; char *comment; } T_SVI1;
#pragma pack(pop)

static void test_svrapi(void)
{
    HMODULE h = LoadLibraryA("svrapi.dll");
    CHECK(h != NULL, "LoadLibraryA(svrapi.dll)");
    if (!h) return;

    DWORD (WINAPI *pSrvInfo)(LPCSTR, short, char *, WORD, WORD *) = (DWORD (WINAPI *)(LPCSTR, short, char *, WORD, WORD *))GetProcAddress(h, "NetServerGetInfo");
    DWORD (WINAPI *pSecInfo)(LPCSTR, short, char *, WORD, WORD *) = (DWORD (WINAPI *)(LPCSTR, short, char *, WORD, WORD *))GetProcAddress(h, "NetSecurityGetInfo");
    DWORD (WINAPI *pShAdd)(LPCSTR, short, LPCSTR, WORD) = (DWORD (WINAPI *)(LPCSTR, short, LPCSTR, WORD))GetProcAddress(h, "NetShareAdd");
    DWORD (WINAPI *pShGet)(LPCSTR, LPCSTR, short, char *, WORD, WORD *) = (DWORD (WINAPI *)(LPCSTR, LPCSTR, short, char *, WORD, WORD *))GetProcAddress(h, "NetShareGetInfo");
    DWORD (WINAPI *pShSet)(LPCSTR, LPCSTR, short, LPCSTR, WORD, short) = (DWORD (WINAPI *)(LPCSTR, LPCSTR, short, LPCSTR, WORD, short))GetProcAddress(h, "NetShareSetInfo");
    DWORD (WINAPI *pShEnum)(LPCSTR, short, char *, WORD, WORD *, WORD *) = (DWORD (WINAPI *)(LPCSTR, short, char *, WORD, WORD *, WORD *))GetProcAddress(h, "NetShareEnum");
    DWORD (WINAPI *pShDel)(LPCSTR, LPCSTR, WORD) = (DWORD (WINAPI *)(LPCSTR, LPCSTR, WORD))GetProcAddress(h, "NetShareDel");
    DWORD (WINAPI *pAccAdd)(LPCSTR, short, char *, WORD) = (DWORD (WINAPI *)(LPCSTR, short, char *, WORD))GetProcAddress(h, "NetAccessAdd");
    DWORD (WINAPI *pAccPerms)(char *, char *, char *, WORD *) = (DWORD (WINAPI *)(char *, char *, char *, WORD *))GetProcAddress(h, "NetAccessGetUserPerms");
    DWORD (WINAPI *pAccChk)(char *, char *, char *, WORD, WORD *) = (DWORD (WINAPI *)(char *, char *, char *, WORD, WORD *))GetProcAddress(h, "NetAccessCheck");
    DWORD (WINAPI *pAccDel)(LPCSTR, char *) = (DWORD (WINAPI *)(LPCSTR, char *))GetProcAddress(h, "NetAccessDel");

    char buf[1024] = {0}; WORD avail = 0, read = 0, tot = 0;
    CHECK(pSrvInfo(NULL, 1, buf, sizeof(buf), &avail) == 0 && ((T_SVI1 *)buf)->maj == 10, "svrapi!NetServerGetInfo(1)");
    CHECK(pSecInfo(NULL, 1, buf, sizeof(buf), &avail) == 0, "svrapi!NetSecurityGetInfo(1)");

    T_SHI50 sh = {0};
    strcpy(sh.netname, "TESTSH"); sh.type = 0; sh.flags = 2;
    sh.remark = (char *)"orig"; sh.path = (char *)"C:\\tmp";
    CHECK(pShAdd(NULL, 50, (const char *)&sh, sizeof(sh)) == 0, "NetShareAdd(TESTSH)");
    CHECK(pShAdd(NULL, 50, (const char *)&sh, sizeof(sh)) == 2118 /* NERR_DuplicateShare */, "NetShareAdd duplicate rejected");
    CHECK(pShSet(NULL, "TESTSH", 50, "updated", 8, 4 /* SHI_REMARK_PARMNUM */) == 0, "NetShareSetInfo remark");
    CHECK(pShGet(NULL, "TESTSH", 1, buf, sizeof(buf), &avail) == 0 &&
          strcmp(((T_SHI1 *)buf)->remark, "updated") == 0, "NetShareGetInfo sees updated remark");
    CHECK(pShEnum(NULL, 1, buf, sizeof(buf), &read, &tot) == 0 && read >= 3 && read == tot, "NetShareEnum >= 3 shares");
    CHECK(pShDel(NULL, "TESTSH", 0) == 0 && pShDel(NULL, "TESTSH", 0) == 2310, "NetShareDel + NotFound");

    /* Access control lifecycle */
    char abuf[128] = {0};
    T_ACCI1 *ai = (T_ACCI1 *)abuf;
    ai->res = (char *)"C:\\DATA"; ai->attr = 0; ai->count = 1;
    T_ACCLIST *al = (T_ACCLIST *)(abuf + sizeof(T_ACCI1));
    strcpy(al->ug, "ALICE"); al->access = 0x03; /* READ|WRITE */
    CHECK(pAccAdd(NULL, 1, abuf, sizeof(T_ACCI1) + sizeof(T_ACCLIST)) == 0, "NetAccessAdd");
    WORD perms = 0, chk = 99;
    CHECK(pAccPerms(NULL, (char *)"alice", (char *)"c:\\data", &perms) == 0 && perms == 0x03, "NetAccessGetUserPerms");
    CHECK(pAccChk(NULL, (char *)"alice", (char *)"c:\\data", 0x01, &chk) == 0 && chk == 0, "NetAccessCheck READ allowed");
    CHECK(pAccChk(NULL, (char *)"alice", (char *)"c:\\data", 0x10, &chk) == 0 && chk == 5, "NetAccessCheck DELETE denied");
    CHECK(pAccDel(NULL, (char *)"c:\\data") == 0 && pAccDel(NULL, (char *)"c:\\data") == 2226, "NetAccessDel");
}

/* ---- olethk32 tests ---- */
static void test_olethk32(void)
{
    HMODULE h = LoadLibraryA("olethk32.dll");
    CHECK(h != NULL, "LoadLibraryA(olethk32.dll)");
    if (!h) return;

    HRESULT (WINAPI *pInit)(DWORD, DWORD, DWORD) = (HRESULT (WINAPI *)(DWORD, DWORD, DWORD))GetProcAddress(h, "ThkMgrInitialize");
    HRESULT (WINAPI *pUninit)(DWORD, DWORD, DWORD) = (HRESULT (WINAPI *)(DWORD, DWORD, DWORD))GetProcAddress(h, "ThkMgrUninitialize");
    HRESULT (WINAPI *p1632)(HRESULT) = (HRESULT (WINAPI *)(HRESULT))GetProcAddress(h, "TransformHRESULT_1632");
    HRESULT (WINAPI *p3216)(HRESULT) = (HRESULT (WINAPI *)(HRESULT))GetProcAddress(h, "TransformHRESULT_3216");
    DWORD (WINAPI *pCompat)(DWORD) = (DWORD (WINAPI *)(DWORD))GetProcAddress(h, "ThkAddAppCompatFlag");
    CHECK(pInit && pUninit && p1632 && p3216 && pCompat, "olethk32 exports resolve");
    CHECK(GetProcAddress(h, (LPCSTR)(ULONG_PTR)11) == (FARPROC)p1632, "olethk32 ordinal #11 matches TransformHRESULT_1632");
    /* Win11 26100 x86 olethk32!ThkMgrInitialize(0,0,0) AVs; non-zero context succeeds. */
    CHECK(pInit(1, 0, 0) == S_OK && pUninit(0, 0, 0) == S_OK, "ThkMgrInitialize/Uninitialize");
    CHECK(p1632((HRESULT)0x80000002) == E_OUTOFMEMORY && p3216(E_OUTOFMEMORY) == (HRESULT)0x80000002, "TransformHRESULT 16<->32 E_OUTOFMEMORY");
    CHECK(p1632((HRESULT)0x80000003) == E_INVALIDARG && p3216(E_INVALIDARG) == (HRESULT)0x80000003, "TransformHRESULT 16<->32 E_INVALIDARG");
    CHECK((pCompat(0x10) & 0x10) == 0x10 && (pCompat(0x04) & 0x14) == 0x14, "ThkAddAppCompatFlag accumulates");
}

/* ---- inseng, ieproxy, qmgrprxy, schedsvc, wevtsvc tests ---- */
static const GUID T_CLSID_InstallEngine = { 0x6e449686, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
static const GUID T_IID_IInstallEngine2 = { 0x6e449689, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
static const GUID T_CLSID_IEProxyPS     = { 0xa4a1a128, 0x768f, 0x41e0, { 0xbf, 0x75, 0xe4, 0xfd, 0xdd, 0x70, 0x1c, 0xba } };
static const GUID T_CLSID_BITSPS        = { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } };
static const GUID T_IID_IPSFactoryBuf   = { 0xd5f569d0, 0x593b, 0x101a, { 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a } };

static int g_cb_start = 0, g_cb_stop = 0;
typedef struct TestCb { void **vtbl; LONG ref; } TestCb;
static HRESULT WINAPI cb_qi(TestCb *s, REFIID r, void **p) { (void)r; *p = s; s->ref++; return S_OK; }
static ULONG WINAPI cb_add(TestCb *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI cb_rel(TestCb *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI cb_stat(TestCb *s, DWORD a, DWORD b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI cb_start(TestCb *s, DWORD a, DWORD b) { (void)s;(void)a;(void)b; g_cb_start++; return S_OK; }
static HRESULT WINAPI cb_scomp(TestCb *s, const char *a, DWORD b, DWORD c, const char *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI cb_prog(TestCb *s, const char *a, DWORD b, const char *c, const char *d, ULONG e, ULONG f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI cb_ecomp(TestCb *s, const char *a, HRESULT b, DWORD c, const char *d, DWORD e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return S_OK; }
static HRESULT WINAPI cb_stop(TestCb *s, HRESULT e, const char *es, DWORD st) { (void)s;(void)e;(void)es;(void)st; g_cb_stop++; return S_OK; }
static HRESULT WINAPI cb_prob(TestCb *s, DWORD a, DWORD *b) { (void)s;(void)a;(void)b; return S_OK; }
static void *g_cb_vtbl[10] = {
    (void *)cb_qi, (void *)cb_add, (void *)cb_rel, (void *)cb_stat, (void *)cb_start,
    (void *)cb_scomp, (void *)cb_prog, (void *)cb_ecomp, (void *)cb_stop, (void *)cb_prob
};

static void test_inseng_proxies_services(void)
{
    /* inseng.dll */
    HMODULE hIns = LoadLibraryA("inseng.dll");
    CHECK(hIns != NULL, "LoadLibraryA(inseng.dll)");
    if (hIns) {
        HRESULT (WINAPI *pGetCifRW)(void **, LPCSTR) = (HRESULT (WINAPI *)(void **, LPCSTR))GetProcAddress(hIns, "GetICifRWFileFromFile");
        HRESULT (WINAPI *pGetCif)(void **, LPCSTR) = (HRESULT (WINAPI *)(void **, LPCSTR))GetProcAddress(hIns, "GetICifFileFromFile");
        HRESULT (WINAPI *pGCO)(REFCLSID, REFIID, void **) = (HRESULT (WINAPI *)(REFCLSID, REFIID, void **))GetProcAddress(hIns, "DllGetClassObject");
        BOOL (WINAPI *pTrustEx)(void *, void *, void *, void *, void *) = (BOOL (WINAPI *)(void *, void *, void *, void *, void *))GetProcAddress(hIns, "CheckTrustEx");
        CHECK(pGetCifRW && pGetCif && pGCO && pTrustEx &&
              GetProcAddress(hIns, "CheckForVersionConflict") && GetProcAddress(hIns, "CheckTrust") &&
              GetProcAddress(hIns, "DownloadFile") && GetProcAddress(hIns, "PurgeDownloadDirectory"),
              "inseng exports resolve");

        char tmpdir[MAX_PATH] = {0}, fcif[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(fcif, sizeof(fcif), "%sw1224_test.cif", tmpdir);
        void *rw = NULL, *ro = NULL, *comp = NULL;
        CHECK(pGetCifRW(&rw, fcif) == S_OK && rw, "GetICifRWFileFromFile");
        void **vt = *(void ***)rw;
        /* ICifRWFile slots: 11=SetDescription, 12=CreateComponent, 18=Flush */
        CHECK(((HRESULT (WINAPI *)(void *, LPCSTR))vt[11])(rw, "Wave1224 Pack") == S_OK, "ICifRWFile::SetDescription");
        CHECK(((HRESULT (WINAPI *)(void *, LPCSTR, void **))vt[12])(rw, "CoreComp", &comp) == S_OK && comp, "ICifRWFile::CreateComponent");
        ((ULONG (WINAPI *)(void *))(*(void ***)comp)[2])(comp);
        CHECK(((HRESULT (WINAPI *)(void *))vt[18])(rw) == S_OK, "ICifRWFile::Flush");
        ((ULONG (WINAPI *)(void *))vt[2])(rw);

        CHECK(pGetCif(&ro, fcif) == S_OK && ro, "GetICifFileFromFile");
        void **rovt = *(void ***)ro;
        char desc[64] = {0};
        CHECK(((HRESULT (WINAPI *)(void *, char *, DWORD))rovt[9])(ro, desc, sizeof(desc)) == S_OK &&
              strcmp(desc, "Wave1224 Pack") == 0, "ICifFile::GetDescription round-trip");
        comp = NULL;
        CHECK(((HRESULT (WINAPI *)(void *, LPCSTR, void **))rovt[4])(ro, "CoreComp", &comp) == S_OK && comp, "ICifFile::FindComponent");
        if (comp) ((ULONG (WINAPI *)(void *))(*(void ***)comp)[2])(comp);
        ((ULONG (WINAPI *)(void *))rovt[2])(ro);
        DeleteFileA(fcif);

        IClassFactory *cf = NULL;
        void *eng = NULL;
        CHECK(pGCO(&T_CLSID_InstallEngine, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "inseng DllGetClassObject");
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &T_IID_IInstallEngine2, &eng) == S_OK && eng, "CreateInstance(IInstallEngine2)");
        TestCb cb = { g_cb_vtbl, 1 };
        void **evt = *(void ***)eng;
        /* slot 10 = RegisterInstallEngineCallback, slot 6 = InstallComponents, slot 11 = Unregister */
        CHECK(((HRESULT (WINAPI *)(void *, void *))evt[10])(eng, &cb) == S_OK, "RegisterInstallEngineCallback");
        CHECK(((HRESULT (WINAPI *)(void *, DWORD))evt[6])(eng, 0) == S_OK && g_cb_start == 1 && g_cb_stop == 1,
              "InstallComponents invokes guest callback via AppCall");
        CHECK(((HRESULT (WINAPI *)(void *))evt[11])(eng) == S_OK && cb.ref == 1, "UnregisterInstallEngineCallback");
        ((ULONG (WINAPI *)(void *))evt[2])(eng);
        cf->lpVtbl->Release(cf);
    }

    /* ieproxy.dll */
    HMODULE hIep = LoadLibraryA("ieproxy.dll");
    CHECK(hIep != NULL, "LoadLibraryA(ieproxy.dll)");
    if (hIep) {
        void (WINAPI *pInfo)(const void ***, const GUID **) = (void (WINAPI *)(const void ***, const GUID **))GetProcAddress(hIep, "GetProxyDllInfo");
        HRESULT (WINAPI *pGCO)(REFCLSID, REFIID, void **) = (HRESULT (WINAPI *)(REFCLSID, REFIID, void **))GetProcAddress(hIep, "DllGetClassObject");
        const void **pfi = NULL; const GUID *clsid = NULL;
        CHECK(pInfo && GetProcAddress(hIep, (LPCSTR)(ULONG_PTR)3) == (FARPROC)pInfo, "ieproxy GetProxyDllInfo + ordinal #3");
        pInfo(&pfi, &clsid);
        CHECK(pfi != NULL && clsid != NULL && IsEqualGUID(clsid, &T_CLSID_IEProxyPS), "ieproxy GetProxyDllInfo outputs CLSID");
        /* Win11 26100 NdrDllGetClassObject: proxy/stub class object implements IPSFactoryBuffer, not IClassFactory. */
        IClassFactory *cf = NULL; void *ps = NULL;
        CHECK(pGCO(&T_CLSID_IEProxyPS, &IID_IClassFactory, (void **)&cf) == E_NOINTERFACE && !cf, "ieproxy DllGetClassObject(IClassFactory) == E_NOINTERFACE");
        CHECK(pGCO(&T_CLSID_IEProxyPS, &T_IID_IPSFactoryBuf, &ps) == S_OK && ps, "ieproxy IPSFactoryBuffer");
        ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
    }

    /* qmgrprxy.dll */
    HMODULE hQmp = LoadLibraryA("qmgrprxy.dll");
    CHECK(hQmp != NULL, "LoadLibraryA(qmgrprxy.dll)");
    if (hQmp) {
        void (WINAPI *pInfo)(const void ***, const GUID **) = (void (WINAPI *)(const void ***, const GUID **))GetProcAddress(hQmp, "GetProxyDllInfo");
        HRESULT (WINAPI *pGCO)(REFCLSID, REFIID, void **) = (HRESULT (WINAPI *)(REFCLSID, REFIID, void **))GetProcAddress(hQmp, "DllGetClassObject");
        const void **pfi = NULL; const GUID *clsid = NULL;
        CHECK(pInfo && pGCO, "qmgrprxy exports resolve");
        pInfo(&pfi, &clsid);
        CHECK(pfi != NULL && clsid != NULL && IsEqualGUID(clsid, &T_CLSID_BITSPS), "qmgrprxy GetProxyDllInfo outputs CLSID");
        IClassFactory *cf = NULL; void *ps = NULL;
        CHECK(pGCO(&T_CLSID_BITSPS, &IID_IClassFactory, (void **)&cf) == E_NOINTERFACE && !cf, "qmgrprxy DllGetClassObject(IClassFactory) == E_NOINTERFACE");
        CHECK(pGCO(&T_CLSID_BITSPS, &T_IID_IPSFactoryBuf, &ps) == S_OK && ps, "qmgrprxy IPSFactoryBuffer");
        ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
    }

    /* schedsvc.dll & wevtsvc.dll */
    HMODULE hSch = LoadLibraryA("schedsvc.dll");
    HMODULE hWev = LoadLibraryA("wevtsvc.dll");
    CHECK(hSch && hWev, "LoadLibraryA(schedsvc.dll & wevtsvc.dll)");
    if (hSch && hWev) {
        void (WINAPI *pSchMain)(DWORD, LPWSTR *) = (void (WINAPI *)(DWORD, LPWSTR *))GetProcAddress(hSch, "ServiceMain");
        void (WINAPI *pWevMain)(DWORD, LPWSTR *) = (void (WINAPI *)(DWORD, LPWSTR *))GetProcAddress(hWev, "ServiceMain");
        CHECK(pSchMain && pWevMain, "schedsvc & wevtsvc ServiceMain resolve");
        LPWSTR arg_s = (LPWSTR)L"Schedule";
        LPWSTR arg_e = (LPWSTR)L"EventLog";
        pSchMain(1, &arg_s);
        pWevMain(1, &arg_e);
        CHECK(1, "schedsvc & wevtsvc ServiceMain return cleanly outside SCM");
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_adsldpc();
    test_d3d8thk();
    test_msdelta();
    test_svrapi();
    test_olethk32();
    test_inseng_proxies_services();
    CoUninitialize();

    printf("wave_1224_p3_zero_empty: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1224 OK\n");
    return g_fail ? 1 : 0;
}
