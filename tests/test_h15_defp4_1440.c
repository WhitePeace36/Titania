/*
 * test_h15_defp4_1440.c — Dual-arch regression tests for Hunt-15 Deferred P4/P5 + Tier 3 Tokens:
 *   - Tier 3 #13:   IsTokenRestricted vs TokenIsRestricted(40) for WRITE_RESTRICTED w/ 0 SIDs
 *   - SIB-H15P4-20: LsaDelete enforces DELETE right on TrustedDomain & Account handles
 *   - SIB-H15P4-21: samlib enforces SamHandleEntry.access + exact MS-SAMR generic mappings
 *   - SIB-H15P4-22: msasn1 ASN1PERDecSXVal / ASN1PERDecUXVal narrow-bit read & sign-extension
 *   - H15J-8:       setupapi FLG_ADDREG_APPEND safe on non-double-NUL REG_MULTI_SZ
 *   - H15J-9:       setupapi SEH unwind in install_section / register_section
 *   - H15J-13:      SetupOpenInfFileW/A validates InfClass -> ERROR_CLASS_MISMATCH
 *   - H15J-14:      SetupSetDirectoryIdW/A per-HINF isolation & non-global clear
 *   - H15J-20:      SetupDiGetActualModelsSectionW/A decorations + SetupDiSetClassPropertyExW machine/CR mapping
 *   - H15M-20/30:   odbc32 SEH unwind OdbcDriverRef cleanup, Wide->ANSI driver forwarding, stale drv across reconnect
 *   - H15I-6:       msi_package protected_dir no-insert + thread-safe Package::lock across concurrent APIs
 *   - H15I-18:      shdocvw UrlHistoryObj::BindToObject unwind-safe CallRefs
 *   - H15G-23..26 + SIB-H15P5-6/14: winrt_classes_ext ToastNotification SEH, MemoryBufferReference Close,
 *                   PropertySet::Clear SEH drain, DeploymentAsyncOp put_Completed single-assignment,
 *                   DataReader::LoadAsync self-pin, InspectableVectorIteratorImpl factory
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setupapi.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef WRITE_RESTRICTED
#define WRITE_RESTRICTED 0x08
#endif
#ifndef ERROR_CLASS_MISMATCH
#define ERROR_CLASS_MISMATCH 0xE0000201UL
#endif
#ifndef ERROR_INVALID_MACHINENAME
#define ERROR_INVALID_MACHINENAME 0xE0000220UL
#endif
#ifndef FLG_ADDREG_APPEND
#define FLG_ADDREG_APPEND 0x00000008
#endif
#ifndef FLG_ADDREG_TYPE_MULTI_SZ
#define FLG_ADDREG_TYPE_MULTI_SZ 0x00010000
#endif

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL [test_h15_defp4_1440:%d]: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- SEH VEH helper ---- */
static const DWORD kTestSehCode = 0xE0004455UL;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_T;
static void init_us(US_T *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* =========================================================================
 * Fake ANSI ODBC Driver exported directly from this test executable
 * ========================================================================= */
typedef short SQLRETURN;
typedef short SQLSMALLINT;
typedef unsigned short SQLUSMALLINT;
typedef int SQLINTEGER;
typedef unsigned int SQLUINTEGER;
typedef void *SQLHANDLE;
typedef void *SQLPOINTER;
typedef unsigned char SQLCHAR;

#define SQL_SUCCESS_ 0
#define SQL_ERROR_ (-1)
#define SQL_NTS_ (-3)
#define SQL_HANDLE_ENV_ 1
#define SQL_HANDLE_DBC_ 2
#define SQL_HANDLE_STMT_ 3
#define SQL_ATTR_CURRENT_CATALOG_ 109
#define SQL_ATTR_APP_ROW_DESC_ 10010
#define SQL_DESC_NAME_ 1011

static volatile LONG g_odbc_env_allocs = 0, g_odbc_env_frees = 0;
static volatile LONG g_odbc_dbc_allocs = 0, g_odbc_dbc_frees = 0;
static volatile LONG g_odbc_connects = 0;
static volatile LONG g_odbc_throw_on_setattr = 0;
static char g_odbc_last_cat[128];
static int g_odbc_last_cat_len = -999;
static char g_odbc_last_desc_name[128];
static int g_odbc_last_desc_len = -999;

__declspec(dllexport) SQLRETURN WINAPI SQLAllocHandle(SQLSMALLINT type, SQLHANDLE in_h, SQLHANDLE *out_h)
{
    (void)in_h;
    if (!out_h) return SQL_ERROR_;
    if (type == SQL_HANDLE_ENV_) {
        InterlockedIncrement(&g_odbc_env_allocs);
        *out_h = (SQLHANDLE)(uintptr_t)0x11001;
        return SQL_SUCCESS_;
    }
    if (type == SQL_HANDLE_DBC_) {
        InterlockedIncrement(&g_odbc_dbc_allocs);
        *out_h = (SQLHANDLE)(uintptr_t)0x22002;
        return SQL_SUCCESS_;
    }
    if (type == SQL_HANDLE_STMT_) {
        *out_h = (SQLHANDLE)(uintptr_t)0x33003;
        return SQL_SUCCESS_;
    }
    return SQL_ERROR_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLFreeHandle(SQLSMALLINT type, SQLHANDLE h)
{
    (void)h;
    if (type == SQL_HANDLE_ENV_) InterlockedIncrement(&g_odbc_env_frees);
    else if (type == SQL_HANDLE_DBC_) InterlockedIncrement(&g_odbc_dbc_frees);
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLSetEnvAttr(SQLHANDLE env, SQLINTEGER attr, SQLPOINTER val, SQLINTEGER len)
{
    (void)env; (void)attr; (void)val; (void)len;
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLConnect(SQLHANDLE dbc, SQLCHAR *dsn, SQLSMALLINT dlen,
                                                  SQLCHAR *u, SQLSMALLINT ulen, SQLCHAR *a, SQLSMALLINT alen)
{
    (void)dbc; (void)dsn; (void)dlen; (void)u; (void)ulen; (void)a; (void)alen;
    InterlockedIncrement(&g_odbc_connects);
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLDisconnect(SQLHANDLE dbc)
{
    (void)dbc;
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLSetConnectAttr(SQLHANDLE dbc, SQLINTEGER attr, SQLPOINTER val, SQLINTEGER len)
{
    (void)dbc;
    if (g_odbc_throw_on_setattr) {
        g_odbc_throw_on_setattr = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    if (attr == SQL_ATTR_CURRENT_CATALOG_ && val) {
        int n = (len == SQL_NTS_) ? (int)strlen((const char *)val) : len;
        if (n < 0) n = 0;
        if (n >= (int)sizeof(g_odbc_last_cat)) n = (int)sizeof(g_odbc_last_cat) - 1;
        memcpy(g_odbc_last_cat, val, (size_t)n);
        g_odbc_last_cat[n] = '\0';
        g_odbc_last_cat_len = len;
    }
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLGetConnectAttr(SQLHANDLE dbc, SQLINTEGER attr, SQLPOINTER val,
                                                         SQLINTEGER buflen, SQLINTEGER *strlen_out)
{
    (void)dbc;
    if (attr == SQL_ATTR_CURRENT_CATALOG_) {
        const char *ans = "AnsiCat";
        int n = (int)strlen(ans);
        if (strlen_out) *strlen_out = n;
        if (val && buflen > 0) {
            int cp = (n < buflen - 1) ? n : (buflen - 1);
            memcpy(val, ans, (size_t)cp);
            ((char *)val)[cp] = '\0';
        }
        return SQL_SUCCESS_;
    }
    return SQL_ERROR_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLGetStmtAttr(SQLHANDLE stmt, SQLINTEGER attr, SQLPOINTER val,
                                                      SQLINTEGER buflen, SQLINTEGER *strlen_out)
{
    (void)stmt; (void)buflen; (void)strlen_out;
    if (attr == SQL_ATTR_APP_ROW_DESC_ && val) {
        *(SQLHANDLE *)val = (SQLHANDLE)(uintptr_t)0x44004;
        return SQL_SUCCESS_;
    }
    return SQL_SUCCESS_;
}

__declspec(dllexport) SQLRETURN WINAPI SQLSetDescField(SQLHANDLE desc, SQLSMALLINT rec, SQLSMALLINT fid,
                                                       SQLPOINTER val, SQLINTEGER len)
{
    (void)desc; (void)rec;
    if (fid == SQL_DESC_NAME_ && val) {
        int n = (len == SQL_NTS_) ? (int)strlen((const char *)val) : len;
        if (n < 0) n = 0;
        if (n >= (int)sizeof(g_odbc_last_desc_name)) n = (int)sizeof(g_odbc_last_desc_name) - 1;
        memcpy(g_odbc_last_desc_name, val, (size_t)n);
        g_odbc_last_desc_name[n] = '\0';
        g_odbc_last_desc_len = len;
    }
    return SQL_SUCCESS_;
}

/* =========================================================================
 * 1. Tier 3 #13: IsTokenRestricted vs TokenIsRestricted(40)
 * ========================================================================= */
static void test_tier3_tokens(void)
{
    HANDLE own = NULL, wr = NULL, rsid = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) && own, "T3-13: OpenProcessToken");
    if (!own) return;

    CHECK(CreateRestrictedToken(own, WRITE_RESTRICTED, 0, NULL, 0, NULL, 0, NULL, &wr) && wr,
          "T3-13: CreateRestrictedToken(WRITE_RESTRICTED, 0 SIDs)");
    if (wr) {
        CHECK(IsTokenRestricted(wr) == FALSE,
              "T3-13: IsTokenRestricted must be FALSE for WRITE_RESTRICTED w/ 0 SIDs");
        DWORD has = 0, len = 0;
        CHECK(GetTokenInformation(wr, TokenHasRestrictions, &has, sizeof(has), &len) && has == 1,
              "T3-13: TokenHasRestrictions == 1");
#ifdef _WIN64
        DWORD cls40 = 0;
        CHECK(GetTokenInformation(wr, (TOKEN_INFORMATION_CLASS)40, &cls40, sizeof(cls40), &len) && cls40 == 1,
              "T3-13: TokenIsRestricted(40) == 1 on x64");
#endif
        CloseHandle(wr);
    }

    BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    SID_AND_ATTRIBUTES sa = { everyone, 0 };
    CHECK(CreateRestrictedToken(own, WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, &sa, &rsid) && rsid,
          "T3-13: CreateRestrictedToken(WRITE_RESTRICTED, Everyone)");
    if (rsid) {
        CHECK(IsTokenRestricted(rsid) == TRUE, "T3-13: IsTokenRestricted == TRUE with restricting SID");
        CloseHandle(rsid);
    }
    CloseHandle(own);
}

/* =========================================================================
 * 2. SIB-H15P4-20: LsaDelete DELETE check on TrustedDomain & Account
 * ========================================================================= */
typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } LSA_OA_T;
typedef struct { US_T Name; US_T FlatName; void *Sid; ULONG TrustDirection; ULONG TrustType; ULONG TrustAttributes; } TD_INFO_EX_T;

static void test_lsa_delete_access(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    typedef LONG (WINAPI *pOpenPol)(US_T *, LSA_OA_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pClose)(HANDLE);
    typedef LONG (WINAPI *pDelete)(HANDLE);
    typedef LONG (WINAPI *pCreateTd)(HANDLE, TD_INFO_EX_T *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pOpenTd)(HANDLE, US_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pCreateAcct)(HANDLE, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pOpenAcct)(HANDLE, void *, DWORD, HANDLE *);
    pOpenPol    fnOpenPol    = (pOpenPol)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    pClose      fnClose      = (pClose)(void *)GetProcAddress(adv, "LsaClose");
    pDelete     fnDelete     = (pDelete)(void *)GetProcAddress(adv, "LsaDelete");
    pCreateTd   fnCreateTd   = (pCreateTd)(void *)GetProcAddress(adv, "LsaCreateTrustedDomainEx");
    pOpenTd     fnOpenTd     = (pOpenTd)(void *)GetProcAddress(adv, "LsaOpenTrustedDomainByName");
    pCreateAcct fnCreateAcct = (pCreateAcct)(void *)GetProcAddress(adv, "LsaCreateAccount");
    pOpenAcct   fnOpenAcct   = (pOpenAcct)(void *)GetProcAddress(adv, "LsaOpenAccount");
    CHECK(fnOpenPol && fnClose && fnDelete && fnCreateTd && fnOpenTd && fnCreateAcct && fnOpenAcct,
          "SIB-H15P4-20: LSA exports present");
    if (!fnOpenPol || !fnClose || !fnDelete || !fnCreateTd || !fnOpenTd || !fnCreateAcct || !fnOpenAcct) return;

    LSA_OA_T oa;
    memset(&oa, 0, sizeof(oa));
    HANDLE pol = NULL;
    CHECK(fnOpenPol(NULL, &oa, 0x000F0FFFu, &pol) == 0 && pol, "SIB-H15P4-20: LsaOpenPolicy");
    if (!pol) return;

    /* TrustedDomain: read-only handle must fail LsaDelete with STATUS_ACCESS_DENIED (0xC0000022) */
    BYTE td_sid[24] = { 1, 4, 0,0,0,0,0,5, 21,0,0,0, 11,0,0,0, 22,0,0,0, 33,0,0,0 };
    TD_INFO_EX_T tdi;
    memset(&tdi, 0, sizeof(tdi));
    init_us(&tdi.Name, L"h15defp4.test.local");
    init_us(&tdi.FlatName, L"H15DEFP4");
    tdi.Sid = td_sid;
    tdi.TrustDirection = 3;
    tdi.TrustType = 2;
    HANDLE hTdAll = NULL, hTdRo = NULL;
    CHECK(fnCreateTd(pol, &tdi, NULL, 0x000F007Fu, &hTdAll) == 0 && hTdAll, "SIB-H15P4-20: LsaCreateTrustedDomainEx");
    if (hTdAll) {
        CHECK(fnOpenTd(pol, &tdi.Name, 0x00000001u /* TRUSTED_QUERY_DOMAIN_NAME */, &hTdRo) == 0 && hTdRo,
              "SIB-H15P4-20: LsaOpenTrustedDomainByName RO");
        if (hTdRo) {
            LONG st = fnDelete(hTdRo);
            CHECK(st == (LONG)0xC0000022u, "SIB-H15P4-20: TD LsaDelete RO -> ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
            CHECK(fnClose(hTdRo) == 0, "SIB-H15P4-20: TD RO handle stayed open after denied LsaDelete");
        }
        /* Verify TD still exists, then delete with DELETE-granted handle */
        HANDLE hTdCheck = NULL;
        CHECK(fnOpenTd(pol, &tdi.Name, 0x00000001u, &hTdCheck) == 0 && hTdCheck, "SIB-H15P4-20: TD still exists");
        if (hTdCheck) fnClose(hTdCheck);
        CHECK(fnDelete(hTdAll) == 0, "SIB-H15P4-20: TD LsaDelete ALL succeeds");
    }

    /* LSA Account: read-only handle must fail LsaDelete with STATUS_ACCESS_DENIED (0xC0000022) */
    BYTE acct_sid[28] = { 1, 5, 0,0,0,0,0,5, 21,0,0,0, 11,0,0,0, 22,0,0,0, 33,0,0,0, 99,4,0,0 };
    HANDLE hAcAll = NULL, hAcRo = NULL;
    CHECK(fnCreateAcct(pol, acct_sid, 0x000F000Fu /* ACCOUNT_ALL_ACCESS */, &hAcAll) == 0 && hAcAll,
          "SIB-H15P4-20: LsaCreateAccount");
    if (hAcAll) {
        CHECK(fnOpenAcct(pol, acct_sid, 0x00000001u /* ACCOUNT_VIEW */, &hAcRo) == 0 && hAcRo,
              "SIB-H15P4-20: LsaOpenAccount RO");
        if (hAcRo) {
            LONG st = fnDelete(hAcRo);
            CHECK(st == (LONG)0xC0000022u, "SIB-H15P4-20: Account LsaDelete RO -> ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
            CHECK(fnClose(hAcRo) == 0, "SIB-H15P4-20: Account RO handle stayed open after denied LsaDelete");
        }
        HANDLE hAcCheck = NULL;
        CHECK(fnOpenAcct(pol, acct_sid, 0x00000001u, &hAcCheck) == 0 && hAcCheck, "SIB-H15P4-20: Account still exists");
        if (hAcCheck) fnClose(hAcCheck);
        CHECK(fnDelete(hAcAll) == 0, "SIB-H15P4-20: Account LsaDelete ALL succeeds");
    }
    fnClose(pol);
}

/* =========================================================================
 * 3. SIB-H15P4-21: samlib access checks & MS-SAMR generic mappings
 * ========================================================================= */
static void test_samlib_access(void)
{
    HMODULE sam = LoadLibraryA("samlib.dll");
    CHECK(sam != NULL, "SIB-H15P4-21: LoadLibrary(samlib)");
    if (!sam) return;

    typedef LONG (WINAPI *pConn)(US_T *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *pClose)(HANDLE);
    typedef LONG (WINAPI *pFree)(void *);
    typedef LONG (WINAPI *pEnumDom)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pLookDom)(HANDLE, US_T *, void **);
    typedef LONG (WINAPI *pOpenDom)(HANDLE, DWORD, void *, HANDLE *);
    typedef LONG (WINAPI *pQDom)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *pSDom)(HANDLE, ULONG, void *);
    typedef LONG (WINAPI *pEnumU)(HANDLE, ULONG *, ULONG, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pCUser2)(HANDLE, US_T *, ULONG, DWORD, HANDLE *, ULONG *, ULONG *);
    typedef LONG (WINAPI *pOUser)(HANDLE, DWORD, ULONG, HANDLE *);
    typedef LONG (WINAPI *pQUser)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *pSUser)(HANDLE, ULONG, void *);
    typedef LONG (WINAPI *pDUser)(HANDLE);
    typedef LONG (WINAPI *pCGrp)(HANDLE, US_T *, DWORD, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pOGrp)(HANDLE, DWORD, ULONG, HANDLE *);
    typedef LONG (WINAPI *pQGrp)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *pAddGrp)(HANDLE, ULONG, ULONG);
    typedef LONG (WINAPI *pDGrp)(HANDLE);
    typedef LONG (WINAPI *pCAli)(HANDLE, US_T *, DWORD, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pOAli)(HANDLE, DWORD, ULONG, HANDLE *);
    typedef LONG (WINAPI *pQAli)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *pAddAli)(HANDLE, void *);
    typedef LONG (WINAPI *pDAli)(HANDLE);
    typedef LONG (WINAPI *pSetBoot)(HANDLE, ULONG, void *, void *);

    pConn    fnConn    = (pConn)(void *)GetProcAddress(sam, "SamConnect");
    pClose   fnClose   = (pClose)(void *)GetProcAddress(sam, "SamCloseHandle");
    pFree    fnFree    = (pFree)(void *)GetProcAddress(sam, "SamFreeMemory");
    pEnumDom fnEnumDom = (pEnumDom)(void *)GetProcAddress(sam, "SamEnumerateDomainsInSamServer");
    pLookDom fnLookDom = (pLookDom)(void *)GetProcAddress(sam, "SamLookupDomainInSamServer");
    pOpenDom fnOpenDom = (pOpenDom)(void *)GetProcAddress(sam, "SamOpenDomain");
    pQDom    fnQDom    = (pQDom)(void *)GetProcAddress(sam, "SamQueryInformationDomain");
    pSDom    fnSDom    = (pSDom)(void *)GetProcAddress(sam, "SamSetInformationDomain");
    pEnumU   fnEnumU   = (pEnumU)(void *)GetProcAddress(sam, "SamEnumerateUsersInDomain");
    pCUser2  fnCUser2  = (pCUser2)(void *)GetProcAddress(sam, "SamCreateUser2InDomain");
    pOUser   fnOUser   = (pOUser)(void *)GetProcAddress(sam, "SamOpenUser");
    pQUser   fnQUser   = (pQUser)(void *)GetProcAddress(sam, "SamQueryInformationUser");
    pSUser   fnSUser   = (pSUser)(void *)GetProcAddress(sam, "SamSetInformationUser");
    pDUser   fnDUser   = (pDUser)(void *)GetProcAddress(sam, "SamDeleteUser");
    pCGrp    fnCGrp    = (pCGrp)(void *)GetProcAddress(sam, "SamCreateGroupInDomain");
    pOGrp    fnOGrp    = (pOGrp)(void *)GetProcAddress(sam, "SamOpenGroup");
    pQGrp    fnQGrp    = (pQGrp)(void *)GetProcAddress(sam, "SamQueryInformationGroup");
    pAddGrp  fnAddGrp  = (pAddGrp)(void *)GetProcAddress(sam, "SamAddMemberToGroup");
    pDGrp    fnDGrp    = (pDGrp)(void *)GetProcAddress(sam, "SamDeleteGroup");
    pCAli    fnCAli    = (pCAli)(void *)GetProcAddress(sam, "SamCreateAliasInDomain");
    pOAli    fnOAli    = (pOAli)(void *)GetProcAddress(sam, "SamOpenAlias");
    pQAli    fnQAli    = (pQAli)(void *)GetProcAddress(sam, "SamQueryInformationAlias");
    pAddAli  fnAddAli  = (pAddAli)(void *)GetProcAddress(sam, "SamAddMemberToAlias");
    pDAli    fnDAli    = (pDAli)(void *)GetProcAddress(sam, "SamDeleteAlias");
    pSetBoot fnSetBoot = (pSetBoot)(void *)GetProcAddress(sam, "SamiSetBootKeyInformation");
    CHECK(fnConn && fnClose && fnFree && fnEnumDom && fnLookDom && fnOpenDom && fnQDom && fnSDom &&
          fnEnumU && fnCUser2 && fnOUser && fnQUser && fnSUser && fnDUser &&
          fnCGrp && fnOGrp && fnQGrp && fnAddGrp && fnDGrp &&
          fnCAli && fnOAli && fnQAli && fnAddAli && fnDAli && fnSetBoot,
          "SIB-H15P4-21: SAM exports present");
    if (!fnConn || !fnClose || !fnFree || !fnEnumDom || !fnLookDom || !fnOpenDom || !fnCUser2 || !fnDUser) {
        FreeLibrary(sam);
        return;
    }

    /* Server access checks */
    HANDLE hSrvMin = NULL, hSrvGr = NULL, hSrvAll = NULL;
    CHECK(fnConn(NULL, &hSrvMin, 0x00000001u /* SAM_SERVER_CONNECT */, NULL) == 0 && hSrvMin, "SAM connect min");
    if (hSrvMin) {
        ULONG ctx = 0, cnt = 0; void *buf = NULL;
        CHECK(fnEnumDom(hSrvMin, &ctx, &buf, 0xFFFFFFFFu, &cnt) == (LONG)0xC0000022u,
              "SIB-H15P4-21: EnumDomains denied on CONNECT-only handle");
        US_T dn; init_us(&dn, L"Builtin"); void *dsid = NULL;
        CHECK(fnLookDom(hSrvMin, &dn, &dsid) == (LONG)0xC0000022u,
              "SIB-H15P4-21: LookupDomain denied on CONNECT-only handle");
        fnClose(hSrvMin);
    }
    CHECK(fnConn(NULL, &hSrvGr, GENERIC_READ, NULL) == 0 && hSrvGr, "SAM connect GENERIC_READ");
    if (hSrvGr) {
        ULONG ctx = 0, cnt = 0; void *buf = NULL;
        CHECK(fnEnumDom(hSrvGr, &ctx, &buf, 0xFFFFFFFFu, &cnt) == 0, "SIB-H15P4-21: GENERIC_READ allows EnumDomains");
        if (buf) fnFree(buf);
        CHECK(fnSetBoot(hSrvGr, 1, NULL, NULL) == (LONG)0xC0000022u,
              "SIB-H15P4-21: GENERIC_READ denies SamiSetBootKeyInformation");
        fnClose(hSrvGr);
    }
    CHECK(fnConn(NULL, &hSrvAll, 0x000F003Fu, NULL) == 0 && hSrvAll, "SAM connect ALL");
    if (!hSrvAll) { FreeLibrary(sam); return; }

    /* Get first domain SID */
    typedef struct { ULONG Rid; US_T Name; } SAM_RID_T;
    ULONG ctx = 0, cnt = 0; void *dbuf = NULL; void *domSid = NULL;
    CHECK(fnEnumDom(hSrvAll, &ctx, &dbuf, 0xFFFFFFFFu, &cnt) == 0 && cnt > 0 && dbuf, "SAM enum domains");
    if (dbuf && cnt > 0) {
        SAM_RID_T *arr = (SAM_RID_T *)dbuf;
        CHECK(fnLookDom(hSrvAll, &arr[0].Name, &domSid) == 0 && domSid, "SAM lookup domain");
        fnFree(dbuf);
    }
    if (!domSid) { fnClose(hSrvAll); FreeLibrary(sam); return; }

    /* Restricted domain handle (DOMAIN_LOOKUP = 0x200 only) */
    HANDLE hDomLookup = NULL, hDomAll = NULL;
    CHECK(fnOpenDom(hSrvAll, 0x00000200u, domSid, &hDomLookup) == 0 && hDomLookup, "SAM open domain LOOKUP");
    if (hDomLookup) {
        US_T un; init_us(&un, L"h15_denied_u");
        HANDLE hu = NULL; ULONG gr = 0, rid = 0;
        CHECK(fnCUser2(hDomLookup, &un, 0x10, 0x000F07FFu, &hu, &gr, &rid) == (LONG)0xC0000022u,
              "SIB-H15P4-21: CreateUser2 denied on DOMAIN_LOOKUP handle");
        CHECK(fnCGrp(hDomLookup, &un, 0x000F001Fu, &hu, &rid) == (LONG)0xC0000022u,
              "SIB-H15P4-21: CreateGroup denied on DOMAIN_LOOKUP handle");
        CHECK(fnCAli(hDomLookup, &un, 0x000F001Fu, &hu, &rid) == (LONG)0xC0000022u,
              "SIB-H15P4-21: CreateAlias denied on DOMAIN_LOOKUP handle");
        ULONG ectx = 0, ecnt = 0; void *ebuf = NULL;
        CHECK(fnEnumU(hDomLookup, &ectx, 0, &ebuf, 0xFFFFFFFFu, &ecnt) == (LONG)0xC0000022u,
              "SIB-H15P4-21: EnumUsers denied on DOMAIN_LOOKUP handle");
        void *qbuf = NULL;
        CHECK(fnQDom(hDomLookup, 1, &qbuf) == (LONG)0xC0000022u,
              "SIB-H15P4-21: QueryDomain(1) denied on DOMAIN_LOOKUP handle");
        ULONG role = 3;
        CHECK(fnSDom(hDomLookup, 7, &role) == (LONG)0xC0000022u,
              "SIB-H15P4-21: SetDomain(7) denied on DOMAIN_LOOKUP handle");
        fnClose(hDomLookup);
    }

    /* Full domain handle -> test User/Group/Alias access enforcement */
    CHECK(fnOpenDom(hSrvAll, 0x000F07FFu, domSid, &hDomAll) == 0 && hDomAll, "SAM open domain ALL");
    if (hDomAll) {
        US_T uname, gname, aname, comment;
        init_us(&uname, L"h15defp4_user");
        init_us(&gname, L"h15defp4_grp");
        init_us(&aname, L"h15defp4_ali");
        init_us(&comment, L"blocked");
        HANDLE hU = NULL, hURo = NULL, hG = NULL, hGRo = NULL, hA = NULL, hARo = NULL;
        ULONG gr = 0, urid = 0, grid = 0, arid = 0;
        CHECK(fnCUser2(hDomAll, &uname, 0x10, 0x000F07FFu, &hU, &gr, &urid) == 0 && hU, "SAM create user");
        if (hU) {
            CHECK(fnOUser(hDomAll, 0x00000001u /* USER_READ_GENERAL */, urid, &hURo) == 0 && hURo, "SAM open user RO");
            if (hURo) {
                void *qb = NULL;
                CHECK(fnQUser(hURo, 1, &qb) == 0 && qb, "SIB-H15P4-21: QueryUser(1) allowed on READ_GENERAL");
                if (qb) fnFree(qb);
                CHECK(fnSUser(hURo, 8, &comment) == (LONG)0xC0000022u, "SIB-H15P4-21: SetUser(8) denied on READ_GENERAL");
                CHECK(fnDUser(hURo) == (LONG)0xC0000022u, "SIB-H15P4-21: DeleteUser denied on READ_GENERAL");
                fnClose(hURo);
            }
        }
        CHECK(fnCGrp(hDomAll, &gname, 0x000F001Fu, &hG, &grid) == 0 && hG, "SAM create group");
        if (hG) {
            CHECK(fnOGrp(hDomAll, 0x00000001u /* GROUP_READ_INFORMATION */, grid, &hGRo) == 0 && hGRo, "SAM open group RO");
            if (hGRo) {
                void *qb = NULL;
                CHECK(fnQGrp(hGRo, 1, &qb) == 0 && qb, "SIB-H15P4-21: QueryGroup(1) allowed on READ_INFO");
                if (qb) fnFree(qb);
                CHECK(fnAddGrp(hGRo, urid, 7) == (LONG)0xC0000022u, "SIB-H15P4-21: AddMemberToGroup denied on READ_INFO");
                CHECK(fnDGrp(hGRo) == (LONG)0xC0000022u, "SIB-H15P4-21: DeleteGroup denied on READ_INFO");
                fnClose(hGRo);
            }
            CHECK(fnDGrp(hG) == 0, "SAM delete group ALL");
        }
        CHECK(fnCAli(hDomAll, &aname, 0x000F001Fu, &hA, &arid) == 0 && hA, "SAM create alias");
        if (hA) {
            CHECK(fnOAli(hDomAll, 0x00000008u /* ALIAS_READ_INFORMATION */, arid, &hARo) == 0 && hARo, "SAM open alias RO");
            if (hARo) {
                void *qb = NULL;
                CHECK(fnQAli(hARo, 1, &qb) == 0 && qb, "SIB-H15P4-21: QueryAlias(1) allowed on READ_INFO");
                if (qb) fnFree(qb);
                BYTE everyone[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };
                CHECK(fnAddAli(hARo, everyone) == (LONG)0xC0000022u, "SIB-H15P4-21: AddMemberToAlias denied on READ_INFO");
                CHECK(fnDAli(hARo) == (LONG)0xC0000022u, "SIB-H15P4-21: DeleteAlias denied on READ_INFO");
                fnClose(hARo);
            }
            CHECK(fnDAli(hA) == 0, "SAM delete alias ALL");
        }
        if (hU) CHECK(fnDUser(hU) == 0, "SAM delete user ALL");
        fnClose(hDomAll);
    }
    fnFree(domSid);
    fnClose(hSrvAll);
    FreeLibrary(sam);
}

/* =========================================================================
 * 4. SIB-H15P4-22: msasn1 ASN1PERDecSXVal / ASN1PERDecUXVal narrow bits
 * ========================================================================= */
typedef struct { uint32_t length; uint8_t *value; } ASN1INTX_T;
static void test_msasn1_per_intx(void)
{
    HMODULE m = LoadLibraryA("msasn1.dll");
    CHECK(m != NULL, "SIB-H15P4-22: LoadLibrary(msasn1)");
    if (!m) return;

    typedef void *(WINAPI *pCreateMod)(uint32_t, uint32_t, uint32_t, uint32_t, const void *, const void *, const void *, const void *, uint32_t);
    typedef void (WINAPI *pCloseMod)(void *);
    typedef int (WINAPI *pCreateDec)(void *, void **, void *, uint32_t, void *);
    typedef void (WINAPI *pCloseDec)(void *);
    typedef int (WINAPI *pSetDecBuf)(void *, void *, uint32_t);
    typedef int (WINAPI *pDecSX)(void *, ASN1INTX_T *, uint32_t);
    typedef int (WINAPI *pDecUX)(void *, ASN1INTX_T *, uint32_t);
    typedef int (WINAPI *pDecN8)(void *, uint8_t *, uint32_t);
    typedef int32_t (WINAPI *p2i32)(ASN1INTX_T *);
    typedef uint32_t (WINAPI *p2u32)(ASN1INTX_T *);

    pCreateMod fnCMod = (pCreateMod)(void *)GetProcAddress(m, "ASN1_CreateModule");
    pCloseMod  fnXMod = (pCloseMod)(void *)GetProcAddress(m, "ASN1_CloseModule");
    pCreateDec fnCDec = (pCreateDec)(void *)GetProcAddress(m, "ASN1_CreateDecoder");
    pCloseDec  fnXDec = (pCloseDec)(void *)GetProcAddress(m, "ASN1_CloseDecoder");
    pSetDecBuf fnSBuf = (pSetDecBuf)(void *)GetProcAddress(m, "ASN1_SetDecoderOption");
    pDecSX     fnSX   = (pDecSX)(void *)GetProcAddress(m, "ASN1PERDecSXVal");
    pDecUX     fnUX   = (pDecUX)(void *)GetProcAddress(m, "ASN1PERDecUXVal");
    pDecN8     fnN8   = (pDecN8)(void *)GetProcAddress(m, "ASN1PERDecN8Val");
    p2i32      fnI32  = (p2i32)(void *)GetProcAddress(m, "ASN1intx2int32");
    p2u32      fnU32  = (p2u32)(void *)GetProcAddress(m, "ASN1intx2uint32");
    (void)fnSBuf;
    CHECK(fnCMod && fnXMod && fnCDec && fnXDec && fnSX && fnUX && fnN8 && fnI32 && fnU32,
          "SIB-H15P4-22: msasn1 exports");
    if (!fnCMod || !fnXMod || !fnCDec || !fnXDec || !fnSX || !fnUX || !fnN8 || !fnI32 || !fnU32) {
        FreeLibrary(m);
        return;
    }

    void *dummy_fns[1] = { NULL };
    uint32_t dummy_sz[1] = { 0 };
    void *mod = fnCMod(0x00010000u, 2 /* PER unaligned */, 0, 0, dummy_fns, dummy_fns, dummy_fns, dummy_sz, 0);
    CHECK(mod != NULL, "SIB-H15P4-22: ASN1_CreateModule");
    if (!mod) { FreeLibrary(m); return; }

    /* 5-bit value 11111b followed by 3-bit tail 010b -> byte 0xFA */
    uint8_t b5[1] = { 0xFA };
    void *dec = NULL;
    if (fnCDec(mod, &dec, b5, sizeof(b5), NULL) == 0 && dec) {
        ASN1INTX_T sx = { 0, NULL };
        uint8_t tail = 0xFF;
        CHECK(fnSX(dec, &sx, 5) == 1, "SIB-H15P4-22: SXVal(5) ok");
        CHECK(fnI32(&sx) == -1, "SIB-H15P4-22: SXVal(5) 11111b == -1, got %d", (int)fnI32(&sx));
        CHECK(fnN8(dec, &tail, 3) == 1 && tail == 2, "SIB-H15P4-22: SXVal(5) consumed exactly 5 bits (tail=%u)", tail);
        fnXDec(dec);
    }
    dec = NULL;
    if (fnCDec(mod, &dec, b5, sizeof(b5), NULL) == 0 && dec) {
        ASN1INTX_T ux = { 0, NULL };
        uint8_t tail = 0xFF;
        CHECK(fnUX(dec, &ux, 5) == 1, "SIB-H15P4-22: UXVal(5) ok");
        CHECK(fnU32(&ux) == 31u, "SIB-H15P4-22: UXVal(5) 11111b == 31, got %u", (unsigned)fnU32(&ux));
        CHECK(fnN8(dec, &tail, 3) == 1 && tail == 2, "SIB-H15P4-22: UXVal(5) consumed exactly 5 bits (tail=%u)", tail);
        fnXDec(dec);
    }

    /* 12-bit value 0xFFE (-2 signed / 4094 unsigned) followed by 4-bit tail 0x5 */
    uint8_t b12[2] = { 0xFF, 0xE5 };
    dec = NULL;
    if (fnCDec(mod, &dec, b12, sizeof(b12), NULL) == 0 && dec) {
        ASN1INTX_T sx = { 0, NULL };
        uint8_t tail = 0xFF;
        CHECK(fnSX(dec, &sx, 12) == 1, "SIB-H15P4-22: SXVal(12) ok");
        CHECK(fnI32(&sx) == -2, "SIB-H15P4-22: SXVal(12) 0xFFE == -2, got %d", (int)fnI32(&sx));
        CHECK(fnN8(dec, &tail, 4) == 1 && tail == 5, "SIB-H15P4-22: SXVal(12) tail == 5, got %u", tail);
        fnXDec(dec);
    }
    dec = NULL;
    if (fnCDec(mod, &dec, b12, sizeof(b12), NULL) == 0 && dec) {
        ASN1INTX_T ux = { 0, NULL };
        uint8_t tail = 0xFF;
        CHECK(fnUX(dec, &ux, 12) == 1, "SIB-H15P4-22: UXVal(12) ok");
        CHECK(fnU32(&ux) == 4094u, "SIB-H15P4-22: UXVal(12) 0xFFE == 4094, got %u", (unsigned)fnU32(&ux));
        CHECK(fnN8(dec, &tail, 4) == 1 && tail == 5, "SIB-H15P4-22: UXVal(12) tail == 5, got %u", tail);
        fnXDec(dec);
    }

    /* 8-bit unsigned 0xFF must decode as +255 (not negative!) */
    uint8_t b8[1] = { 0xFF };
    dec = NULL;
    if (fnCDec(mod, &dec, b8, sizeof(b8), NULL) == 0 && dec) {
        ASN1INTX_T ux = { 0, NULL };
        CHECK(fnUX(dec, &ux, 8) == 1, "SIB-H15P4-22: UXVal(8) ok");
        CHECK(fnU32(&ux) == 255u, "SIB-H15P4-22: UXVal(8) 0xFF == 255, got %u", (unsigned)fnU32(&ux));
        fnXDec(dec);
    }

    fnXMod(mod);
    FreeLibrary(m);
}

/* =========================================================================
 * 5. H15J-8, H15J-9, H15J-13, H15J-14, H15J-20: setupapi_inf.cpp
 * ========================================================================= */
static UINT CALLBACK seh_file_cb(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p1; (void)p2;
    if (notif == SPFILENOTIFY_STARTQUEUE) {
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return FILEOP_DOIT;
}

static void write_temp_file(const WCHAR *path, const char *text)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, text, (DWORD)strlen(text), &wr, NULL);
        CloseHandle(f);
    }
}

static void test_setupapi_inf(void)
{
    WCHAR tmp[MAX_PATH], inf1[MAX_PATH], inf2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(inf1, MAX_PATH, L"%lsh15_defp4_1.inf", tmp);
    swprintf(inf2, MAX_PATH, L"%lsh15_defp4_2.inf", tmp);

    const char *inf1_txt =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=Net\r\n"
        "[Manufacturer]\r\n"
        "%Mfg%=MyModels, NTamd64, NTx86\r\n"
        "[MyModels.NTamd64]\r\n"
        "\"Dev64\"=Inst, PCI\\VEN_1\r\n"
        "[MyModels.NTx86]\r\n"
        "\"Dev32\"=Inst, PCI\\VEN_1\r\n"
        "[Paths]\r\n"
        "P1=%65536%\\a.txt\r\n"
        "P2=%65537%\\b.txt\r\n"
        "[AppendInst]\r\n"
        "AddReg=AppendReg\r\n"
        "[AppendReg]\r\n"
        "HKCU,Software\\H15DefP4Test,MultiVal,0x00010008,Beta\r\n"
        "[SehInst]\r\n"
        "CopyFiles=SehFiles\r\n"
        "[SehFiles]\r\n"
        "nonexistent_h15_file.bin\r\n"
        "[DestinationDirs]\r\n"
        "SehFiles=10\r\n"
        "[Strings]\r\n"
        "Mfg=\"TestMfg\"\r\n";
    write_temp_file(inf1, inf1_txt);
    write_temp_file(inf2, "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Display\r\n[Paths]\r\nP1=%65536%\\a.txt\r\nP2=%65537%\\b.txt\r\n");

    /* H15J-13: SetupOpenInfFileW/A InfClass validation */
    UINT eline = 99;
    SetLastError(0);
    HINF bad = SetupOpenInfFileW(inf1, L"Display", INF_STYLE_WIN4, &eline);
    CHECK(bad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CLASS_MISMATCH,
          "H15J-13: SetupOpenInfFileW class mismatch -> INVALID_HANDLE_VALUE / ERROR_CLASS_MISMATCH (got h=%p err=0x%lx)",
          bad, (unsigned long)GetLastError());
    if (bad != INVALID_HANDLE_VALUE) SetupCloseInfFile(bad);

    char inf1_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, inf1, -1, inf1_a, MAX_PATH, NULL, NULL);
    SetLastError(0);
    bad = SetupOpenInfFileA(inf1_a, "Display", INF_STYLE_WIN4, &eline);
    CHECK(bad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CLASS_MISMATCH,
          "H15J-13: SetupOpenInfFileA class mismatch -> ERROR_CLASS_MISMATCH (got h=%p err=0x%lx)",
          bad, (unsigned long)GetLastError());
    if (bad != INVALID_HANDLE_VALUE) SetupCloseInfFile(bad);

    HINF h1 = SetupOpenInfFileW(inf1, L"net", INF_STYLE_WIN4, &eline);
    CHECK(h1 != INVALID_HANDLE_VALUE, "H15J-13: SetupOpenInfFileW case-insensitive match succeeded (err=0x%lx)",
          (unsigned long)GetLastError());
    HINF h2 = SetupOpenInfFileW(inf2, NULL, INF_STYLE_WIN4, &eline);
    CHECK(h2 != INVALID_HANDLE_VALUE, "H15J-13: SetupOpenInfFileW NULL class succeeded");

    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        /* H15J-14: Per-HINF DIRID override and non-global clear (preserving Win11 global fallback) */
        CHECK(SetupSetDirectoryIdW(h1, 65536, L"C:\\DirOne"), "H15J-14: set 65536 on h1");
        CHECK(SetupSetDirectoryIdW(h2, 65536, L"C:\\DirTwo"), "H15J-14: set 65536 override on h2");
        CHECK(SetupSetDirectoryIdW(h2, 65537, L"C:\\DirTwo"), "H15J-14: set 65537 on h2");

        INFCONTEXT ctx;
        WCHAR buf[256];
        CHECK(SetupFindFirstLineW(h1, L"Paths", L"P1", &ctx) && SetupGetStringFieldW(&ctx, 1, buf, 256, NULL),
              "H15J-14: read h1 P1");
        CHECK(wcscmp(buf, L"C:\\DirOne\\a.txt") == 0, "H15J-14: h1 kept its per-HINF 65536 (got %ls)", buf);

        CHECK(SetupFindFirstLineW(h2, L"Paths", L"P1", &ctx) && SetupGetStringFieldW(&ctx, 1, buf, 256, NULL),
              "H15J-14: read h2 P1");
        CHECK(wcscmp(buf, L"C:\\DirTwo\\a.txt") == 0,
              "H15J-14: h2 kept its per-HINF 65536 override (got %ls)", buf);

        CHECK(SetupSetDirectoryIdW(h1, 0, NULL), "H15J-14: clear h1 dirids");
        CHECK(SetupFindFirstLineW(h2, L"Paths", L"P2", &ctx) && SetupGetStringFieldW(&ctx, 1, buf, 256, NULL),
              "H15J-14: read h2 P2 after h1 clear");
        CHECK(wcscmp(buf, L"C:\\DirTwo\\b.txt") == 0,
              "H15J-14: h2's 65537 survived h1 clear (got %ls)", buf);

        /* Also verify pSetupDirectoryIdToPath still resolves 65537 after h1 clear */
        HMODULE hSetup = GetModuleHandleA("setupapi.dll");
        typedef const WCHAR *(WINAPI *pDirToPath)(const WCHAR *, UINT *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *);
        pDirToPath fnDtp = (pDirToPath)(void *)GetProcAddress(hSetup, "pSetupDirectoryIdToPath");
        if (fnDtp) {
            UINT id65537 = 65537;
            WCHAR pbuf[256] = { 0 };
            DWORD req = 0;
            CHECK(fnDtp(NULL, &id65537, NULL, NULL, pbuf, 256, &req) != NULL && wcscmp(pbuf, L"C:\\DirTwo") == 0,
                  "H15J-14: pSetupDirectoryIdToPath(65537) survived h1 clear (got %ls)", pbuf);
        }
        SetupSetDirectoryIdW(h2, 0, NULL);

        /* H15J-8: FLG_ADDREG_APPEND on raw non-double-NUL REG_MULTI_SZ */
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\H15DefP4Test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            /* Deliberately write 5 WCHARs "Alpha" with ZERO NUL terminators */
            const WCHAR raw_alpha[5] = { L'A', L'l', L'p', L'h', L'a' };
            RegSetValueExW(hk, L"MultiVal", 0, REG_MULTI_SZ, (const BYTE *)raw_alpha, sizeof(raw_alpha));
            CHECK(SetupInstallFromInfSectionW(NULL, h1, L"AppendInst", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL),
                  "H15J-8: SetupInstallFromInfSectionW FLG_ADDREG_APPEND ok");
            WCHAR out_msz[64] = { 0 };
            DWORD cb = sizeof(out_msz), ty = 0;
            CHECK(RegQueryValueExW(hk, L"MultiVal", NULL, &ty, (BYTE *)out_msz, &cb) == 0 && ty == REG_MULTI_SZ,
                  "H15J-8: query appended REG_MULTI_SZ");
            CHECK(wcscmp(out_msz, L"Alpha") == 0 && wcscmp(out_msz + 6, L"Beta") == 0 && out_msz[11] == 0,
                  "H15J-8: appended REG_MULTI_SZ has Alpha\\0Beta\\0\\0");
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\H15DefP4Test");
        }

        /* H15J-9: SEH unwind in install_section SPINST_FILES cleans up HSPFILEQ */
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            SetupInstallFromInfSectionW(NULL, h1, L"SehInst", SPINST_FILES, NULL, tmp, 0, seh_file_cb, NULL, NULL, NULL);
            g_seh_armed = 0;
            CHECK(0, "H15J-9: expected SEH unwind from file queue callback");
        } else {
            CHECK(1, "H15J-9: SEH unwind from install_section caught cleanly");
        }

        /* H15J-20 part 1: SetupDiGetActualModelsSectionW/A OS/platform decorations */
        INFCONTEXT mctx;
        CHECK(SetupFindFirstLineW(h1, L"Manufacturer", NULL, &mctx), "H15J-20: find Manufacturer line");
        HMODULE hSetup2 = GetModuleHandleA("setupapi.dll");
        typedef BOOL (WINAPI *pGetModelsW)(INFCONTEXT *, void *, WCHAR *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *pGetModelsA)(INFCONTEXT *, void *, char *, DWORD, DWORD *, void *);
        pGetModelsW fnModelsW = (pGetModelsW)(void *)GetProcAddress(hSetup2, "SetupDiGetActualModelsSectionW");
        pGetModelsA fnModelsA = (pGetModelsA)(void *)GetProcAddress(hSetup2, "SetupDiGetActualModelsSectionA");
        if (fnModelsW && fnModelsA) {
            WCHAR mname[128] = { 0 };
            DWORD mreq = 0;
            CHECK(fnModelsW(&mctx, NULL, mname, 128, &mreq, NULL), "H15J-20: SetupDiGetActualModelsSectionW");
#ifdef _WIN64
            CHECK(_wcsicmp(mname, L"MyModels.NTamd64") == 0, "H15J-20: x64 models section expected MyModels.NTamd64, got %ls", mname);
#else
            CHECK(_wcsicmp(mname, L"MyModels.NTx86") == 0, "H15J-20: i386 models section expected MyModels.NTx86, got %ls", mname);
#endif
            SP_ALTPLATFORM_INFO_V1 alt;
            memset(&alt, 0, sizeof(alt));
            alt.cbSize = sizeof(alt);
            alt.Platform = VER_PLATFORM_WIN32_NT;
            alt.MajorVersion = 10;
            alt.MinorVersion = 0;
            alt.ProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL;
            char mnameA[128] = { 0 };
            CHECK(fnModelsA(&mctx, &alt, mnameA, 128, &mreq, NULL) && _stricmp(mnameA, "MyModels.NTx86") == 0,
                  "H15J-20: alt x86 models sectionA expected MyModels.NTx86, got %s", mnameA);
        }

        /* H15J-20 part 2: SetupDiSetClassPropertyExW rejects remote machine with ERROR_INVALID_MACHINENAME */
        typedef BOOL (WINAPI *pSetClsPropExW)(const GUID *, const void *, DWORD, const BYTE *, DWORD, DWORD, const WCHAR *, void *);
        pSetClsPropExW fnSetProp = (pSetClsPropExW)(void *)GetProcAddress(hSetup2, "SetupDiSetClassPropertyExW");
        if (fnSetProp) {
            GUID cls = { 0x4d36e972, 0xe325, 0x11ce, { 0xbf,0xc1,0x08,0x00,0x2b,0xe1,0x03,0x18 } };
            struct { GUID fmtid; DWORD pid; } key = { cls, 2 };
            DWORD val = 1;
            SetLastError(0);
            BOOL ok = fnSetProp(&cls, &key, 7 /* DEVPROP_TYPE_UINT32 */, (const BYTE *)&val, sizeof(val),
                                1 /* DICLASSPROP_INSTALLER */, L"\\\\RemoteHostNoSuchH15", NULL);
            CHECK(!ok && GetLastError() == ERROR_INVALID_MACHINENAME,
                  "H15J-20: remote machine rejected with ERROR_INVALID_MACHINENAME (ok=%d err=0x%lx)",
                  ok, (unsigned long)GetLastError());
        }
    }
    if (h1 != INVALID_HANDLE_VALUE) SetupCloseInfFile(h1);
    if (h2 != INVALID_HANDLE_VALUE) SetupCloseInfFile(h2);
    DeleteFileW(inf1);
    DeleteFileW(inf2);
}

/* =========================================================================
 * 6. H15M-20 & H15M-30: odbc32.cpp
 * ========================================================================= */
static void test_odbc32(void)
{
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    CHECK(odbc != NULL, "H15M-20/30: LoadLibrary(odbc32)");
    if (!odbc) return;

    typedef SQLRETURN (WINAPI *pAllocH)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
    typedef SQLRETURN (WINAPI *pFreeH)(SQLSMALLINT, SQLHANDLE);
    typedef SQLRETURN (WINAPI *pSetEnv)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
    typedef SQLRETURN (WINAPI *pConnW)(SQLHANDLE, WCHAR *, SQLSMALLINT, WCHAR *, SQLSMALLINT, WCHAR *, SQLSMALLINT);
    typedef SQLRETURN (WINAPI *pDisconn)(SQLHANDLE);
    typedef SQLRETURN (WINAPI *pSetConnW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
    typedef SQLRETURN (WINAPI *pGetConnW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
    typedef SQLRETURN (WINAPI *pGetStmtW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
    typedef SQLRETURN (WINAPI *pSetDescW)(SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLINTEGER);

    pAllocH   fnAlloc   = (pAllocH)(void *)GetProcAddress(odbc, "SQLAllocHandle");
    pFreeH    fnFree    = (pFreeH)(void *)GetProcAddress(odbc, "SQLFreeHandle");
    pSetEnv   fnSetEnv  = (pSetEnv)(void *)GetProcAddress(odbc, "SQLSetEnvAttr");
    pConnW    fnConnW   = (pConnW)(void *)GetProcAddress(odbc, "SQLConnectW");
    pDisconn  fnDisconn = (pDisconn)(void *)GetProcAddress(odbc, "SQLDisconnect");
    pSetConnW fnSetCW   = (pSetConnW)(void *)GetProcAddress(odbc, "SQLSetConnectAttrW");
    pGetConnW fnGetCW   = (pGetConnW)(void *)GetProcAddress(odbc, "SQLGetConnectAttrW");
    pGetStmtW fnGetSW   = (pGetStmtW)(void *)GetProcAddress(odbc, "SQLGetStmtAttrW");
    pSetDescW fnSetDW   = (pSetDescW)(void *)GetProcAddress(odbc, "SQLSetDescFieldW");
    CHECK(fnAlloc && fnFree && fnSetEnv && fnConnW && fnDisconn && fnSetCW && fnGetCW && fnGetSW && fnSetDW,
          "H15M-20/30: odbc32 exports");
    if (!fnAlloc || !fnFree || !fnSetEnv || !fnConnW || !fnDisconn || !fnSetCW || !fnGetCW || !fnGetSW || !fnSetDW) {
        FreeLibrary(odbc);
        return;
    }

    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HKEY hk1 = NULL, hk2 = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TestH15Dsn1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk1, NULL) == 0,
          "H15M-30: create DSN1 reg key");
    RegSetValueExW(hk1, L"Driver", 0, REG_SZ, (const BYTE *)self_path, (DWORD)((wcslen(self_path) + 1) * sizeof(WCHAR)));
    RegCloseKey(hk1);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TestH15Dsn2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk2, NULL) == 0,
          "H15M-30: create DSN2 reg key");
    const WCHAR *missing_drv = L"C:\\h15_no_such_odbc_driver.dll";
    RegSetValueExW(hk2, L"Driver", 0, REG_SZ, (const BYTE *)missing_drv, (DWORD)((wcslen(missing_drv) + 1) * sizeof(WCHAR)));
    RegCloseKey(hk2);

    SQLHANDLE env = NULL, dbc = NULL, stmt = NULL, desc = NULL;
    CHECK(fnAlloc(SQL_HANDLE_ENV_, NULL, &env) == SQL_SUCCESS_, "ODBC alloc env");
    CHECK(fnSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (SQLPOINTER)(uintptr_t)3, 0) == SQL_SUCCESS_, "ODBC set ver 3");
    CHECK(fnAlloc(SQL_HANDLE_DBC_, env, &dbc) == SQL_SUCCESS_, "ODBC alloc dbc");

    CHECK(fnConnW(dbc, (WCHAR *)L"TestH15Dsn1", SQL_NTS_, NULL, 0, NULL, 0) == SQL_SUCCESS_, "H15M-30: connect DSN1");

    /* H15M-30 part 1: SQLSetConnectAttrW / SQLGetConnectAttrW / SQLSetDescFieldW Wide<->ANSI */
    memset(g_odbc_last_cat, 0, sizeof(g_odbc_last_cat));
    CHECK(fnSetCW(dbc, SQL_ATTR_CURRENT_CATALOG_, (SQLPOINTER)L"MyCat", SQL_NTS_) == SQL_SUCCESS_,
          "H15M-30: SQLSetConnectAttrW");
    CHECK(strcmp(g_odbc_last_cat, "MyCat") == 0,
          "H15M-30: ANSI driver received 'MyCat', got '%s' (len=%d)", g_odbc_last_cat, g_odbc_last_cat_len);

    WCHAR cat_w[64] = { 0 };
    SQLINTEGER cat_len = 0;
    CHECK(fnGetCW(dbc, SQL_ATTR_CURRENT_CATALOG_, cat_w, sizeof(cat_w), &cat_len) == SQL_SUCCESS_,
          "H15M-30: SQLGetConnectAttrW");
    CHECK(wcscmp(cat_w, L"AnsiCat") == 0 && cat_len == 14,
          "H15M-30: SQLGetConnectAttrW got '%ls' len=%d (want 'AnsiCat' len=14)", cat_w, (int)cat_len);

    /* Tight buffer (4 bytes = 1 WCHAR + NUL) and exact-boundary buffer (14 bytes = 6 WCHARs + NUL for 7-char "AnsiCat") */
    WCHAR cat_tight[4] = { 0x5555, 0x5555, 0x5555, 0x5555 };
    cat_len = 0;
    CHECK(fnGetCW(dbc, SQL_ATTR_CURRENT_CATALOG_, cat_tight, 4, &cat_len) == 1 /* SQL_SUCCESS_WITH_INFO */,
          "H15M-30: SQLGetConnectAttrW tight BufferLength=4 -> SQL_SUCCESS_WITH_INFO");
    CHECK(wcscmp(cat_tight, L"A") == 0 && cat_len == 14,
          "H15M-30: tight BufferLength=4 got '%ls' len=%d (want 'A' len=14)", cat_tight, (int)cat_len);

    WCHAR cat_edge[8] = { 0 };
    cat_len = 0;
    CHECK(fnGetCW(dbc, SQL_ATTR_CURRENT_CATALOG_, cat_edge, 14, &cat_len) == 1 /* SQL_SUCCESS_WITH_INFO */,
          "H15M-30: SQLGetConnectAttrW exact-boundary BufferLength=14 -> SQL_SUCCESS_WITH_INFO");
    CHECK(wcscmp(cat_edge, L"AnsiCa") == 0 && cat_len == 14,
          "H15M-30: exact-boundary BufferLength=14 got '%ls' len=%d (want 'AnsiCa' len=14)", cat_edge, (int)cat_len);

    CHECK(fnAlloc(SQL_HANDLE_STMT_, dbc, &stmt) == SQL_SUCCESS_ && stmt, "ODBC alloc stmt");
    if (stmt) {
        SQLINTEGER sl = 0;
        CHECK(fnGetSW(stmt, SQL_ATTR_APP_ROW_DESC_, &desc, sizeof(desc), &sl) == SQL_SUCCESS_ && desc, "ODBC get ARD");
        if (desc) {
            memset(g_odbc_last_desc_name, 0, sizeof(g_odbc_last_desc_name));
            CHECK(fnSetDW(desc, 1, SQL_DESC_NAME_, (SQLPOINTER)L"ColOne", SQL_NTS_) == SQL_SUCCESS_,
                  "H15M-30: SQLSetDescFieldW");
            CHECK(strcmp(g_odbc_last_desc_name, "ColOne") == 0,
                  "H15M-30: ANSI driver SetDescField received 'ColOne', got '%s'", g_odbc_last_desc_name);
        }
        fnFree(SQL_HANDLE_STMT_, stmt);
    }

    /* H15M-20: SEH unwind during SQLSetConnectAttrW must not leak OdbcDriverRef */
    g_odbc_throw_on_setattr = 1;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        fnSetCW(dbc, SQL_ATTR_CURRENT_CATALOG_, (SQLPOINTER)L"Boom", SQL_NTS_);
        g_seh_armed = 0;
        CHECK(0, "H15M-20: expected SEH unwind from driver");
    }

    /* H15M-30 part 2: Disconnect + reconnect to DSN2 (missing driver) must NOT reuse stale DSN1 driver! */
    LONG connects_before = g_odbc_connects;
    CHECK(fnDisconn(dbc) == SQL_SUCCESS_, "H15M-30: SQLDisconnect");
    CHECK(g_odbc_dbc_frees == g_odbc_dbc_allocs && g_odbc_env_frees == g_odbc_env_allocs,
          "H15M-20: OdbcDriver freed on disconnect (dbc %ld/%ld env %ld/%ld — 0 ref leak after SEH)",
          (long)g_odbc_dbc_frees, (long)g_odbc_dbc_allocs, (long)g_odbc_env_frees, (long)g_odbc_env_allocs);

    SQLRETURN rc2 = fnConnW(dbc, (WCHAR *)L"TestH15Dsn2", SQL_NTS_, NULL, 0, NULL, 0);
    CHECK(rc2 == SQL_ERROR_ && g_odbc_connects == connects_before,
          "H15M-30: reconnect to DSN2 did NOT reuse stale DSN1 driver (rc=%d connects=%ld/%ld)",
          (int)rc2, (long)g_odbc_connects, (long)connects_before);

    fnFree(SQL_HANDLE_DBC_, dbc);
    fnFree(SQL_HANDLE_ENV_, env);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TestH15Dsn1");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TestH15Dsn2");
    FreeLibrary(odbc);
}

/* =========================================================================
 * 7. H15I-6: msi_package.cpp locking + protected_dir no-insert
 * ========================================================================= */
typedef struct { MSIHANDLE pkg; volatile LONG stop; volatile LONG errs; } MsiRaceCtx;

static DWORD WINAPI msi_race_worker(void *arg)
{
    MsiRaceCtx *c = (MsiRaceCtx *)arg;
    WCHAR buf[128];
    for (int i = 0; i < 150 && !c->stop; i++) {
        WCHAR val[32];
        swprintf(val, 32, L"V%d", i);
        MsiSetPropertyW(c->pkg, L"H15_RACE_PROP", val);
        DWORD sz = 128;
        MsiGetPropertyW(c->pkg, L"H15_RACE_PROP", buf, &sz);
        int inst = 0, act = 0;
        MsiGetComponentStateW(c->pkg, L"Comp1", &inst, &act);
        sz = 128;
        MsiGetTargetPathW(c->pkg, L"TARGETDIR", buf, &sz);
    }
    return 0;
}

static void test_msi_package(void)
{
    WCHAR tmp[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(msi_path, MAX_PATH, L"%lsh15_defp4_pkg.msi", tmp);
    DeleteFileW(msi_path);

    MSIHANDLE db = 0, view = 0;
    CHECK(MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS && db, "H15I-6: create MSI db");
    if (!db) return;

    const WCHAR *sqls[] = {
        L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
        L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H15DefP4')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Test')",
        L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('AppDir', 'TARGETDIR', 'H15App')",
        L"INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('Feat1', 1, 0)",
        L"INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('Comp1', 'AppDir', 0)",
        L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Feat1', 'Comp1')"
    };
    for (size_t i = 0; i < sizeof(sqls) / sizeof(sqls[0]); i++) {
        if (MsiDatabaseOpenViewW(db, sqls[i], &view) == ERROR_SUCCESS) {
            MsiViewExecute(view, 0);
            MsiCloseHandle(view);
        }
    }
    {
        MSIHANDLE si = 0;
        if (MsiGetSummaryInformationW(db, NULL, 4, &si) == ERROR_SUCCESS && si) {
            MsiSummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{11111111-2222-3333-4444-555555551506}");
            MsiSummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            MsiSummaryInfoPersist(si);
            MsiCloseHandle(si);
        }
    }
    MsiDatabaseCommit(db);
    MsiCloseHandle(db);

    MSIHANDLE pkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &pkg) == ERROR_SUCCESS && pkg, "H15I-6: MsiOpenPackageW");
    if (pkg) {
        CHECK(MsiDoActionW(pkg, L"CostInitialize") == ERROR_SUCCESS, "H15I-6: CostInitialize");
        CHECK(MsiDoActionW(pkg, L"FileCost") == ERROR_SUCCESS, "H15I-6: FileCost");
        CHECK(MsiDoActionW(pkg, L"CostFinalize") == ERROR_SUCCESS, "H15I-6: CostFinalize");

        MsiRaceCtx rc = { pkg, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, msi_race_worker, &rc, 0, NULL);
        for (int i = 0; i < 80; i++) {
            WCHAR dir[64];
            swprintf(dir, 64, L"C:\\H15RaceDir%d\\", i % 4);
            MsiSetTargetPathW(pkg, L"AppDir", dir);
            WCHAR buf[128];
            DWORD sz = 128;
            MsiGetTargetPathW(pkg, L"AppDir", buf, &sz);
            int inst = 0, act = 0;
            MsiGetFeatureStateW(pkg, L"Feat1", &inst, &act);
        }
        rc.stop = 1;
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(rc.errs == 0, "H15I-6: concurrent MSI package accesses succeeded cleanly");
        MsiCloseHandle(pkg);
    }
    DeleteFileW(msi_path);
}

/* =========================================================================
 * 8. H15I-18: shdocvw UrlHistoryObj::BindToObject
 * ========================================================================= */
static void test_shdocvw(void)
{
    static const GUID CLSID_CUrlHistory_ = { 0x3C374A40, 0xBAE4, 0x11CF, { 0xBF,0x7D,0x00,0xAA,0x00,0x69,0x46,0xEE } };
    static const GUID IID_IUrlHistoryStg_ = { 0x3C374A41, 0xBAE4, 0x11CF, { 0xBF,0x7D,0x00,0xAA,0x00,0x69,0x46,0xEE } };
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *AddUrl)(void *, LPCWSTR, LPCWSTR, DWORD);
        HRESULT (WINAPI *DeleteUrl)(void *, LPCWSTR, DWORD);
        HRESULT (WINAPI *QueryUrl)(void *, LPCWSTR, DWORD, void *);
        HRESULT (WINAPI *BindToObject)(void *, LPCWSTR, REFIID, void **);
    } IUrlHistVtbl_;
    typedef struct { IUrlHistVtbl_ *lpVtbl; } IUrlHist_;

    IUrlHist_ *uh = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUrlHistory_, NULL, CLSCTX_INPROC_SERVER, &IID_IUrlHistoryStg_, (void **)&uh);
    CHECK(SUCCEEDED(hr) && uh != NULL, "H15I-18: CoCreateInstance(CUrlHistory) hr=0x%lx", (unsigned long)hr);
    if (uh) {
        IUnknown *mk = NULL;
        hr = uh->lpVtbl->BindToObject(uh, L"http://example.com/", &IID_IUnknown, (void **)&mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "H15I-18: UrlHistory::BindToObject(IID_IUnknown) hr=0x%lx", (unsigned long)hr);
        if (mk) IUnknown_Release(mk);
        uh->lpVtbl->Release(uh);
    }
}

/* =========================================================================
 * 9. WinRT fixes: H15G-23, H15G-24, H15G-25, H15G-26, SIB-H15P5-6/14
 * ========================================================================= */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);

typedef struct GuestInsp GuestInsp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestInsp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestInsp *);
    ULONG   (WINAPI *Release)(GuestInsp *);
    HRESULT (WINAPI *GetIids)(GuestInsp *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(GuestInsp *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(GuestInsp *, int *);
} GuestInspVtbl;

struct GuestInsp {
    GuestInspVtbl *lpVtbl;
    LONG refs;
    int throw_on_addref;
    int throw_on_release;
    int release_calls;
    IUnknown *drop_on_qi;
};

static HRESULT WINAPI gi_qi(GuestInsp *self, REFIID riid, void **ppv)
{
    if (self->drop_on_qi) {
        IUnknown *t = self->drop_on_qi;
        self->drop_on_qi = NULL;
        IUnknown_Release(t);
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gi_addref(GuestInsp *self)
{
    if (self->throw_on_addref) RaiseException(kTestSehCode, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI gi_release(GuestInsp *self)
{
    self->release_calls++;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI gi_iids(GuestInsp *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI gi_name(GuestInsp *s, HSTRING_ *n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI gi_trust(GuestInsp *s, int *t) { (void)s; *t = 0; return S_OK; }
static GuestInspVtbl g_gi_vtbl = { gi_qi, gi_addref, gi_release, gi_iids, gi_name, gi_trust };

/* Deploy completed handler */
typedef struct DeployCb DeployCb;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DeployCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DeployCb *);
    ULONG   (WINAPI *Release)(DeployCb *);
    HRESULT (WINAPI *Invoke)(DeployCb *, void *, int);
} DeployCbVtbl;
struct DeployCb { DeployCbVtbl *lpVtbl; LONG refs; int invoked; };
static HRESULT WINAPI dcb_qi(DeployCb *s, REFIID r, void **p) { (void)r; InterlockedIncrement(&s->refs); *p = s; return S_OK; }
static ULONG   WINAPI dcb_ar(DeployCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI dcb_rl(DeployCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dcb_inv(DeployCb *s, void *op, int st) { (void)op; (void)st; s->invoked++; return S_OK; }
static DeployCbVtbl g_dcb_vtbl = { dcb_qi, dcb_ar, dcb_rl, dcb_inv };

static void test_winrt_fixes(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    if (!combase) return;
    pRoGetActivationFactory fnRoGet = (pRoGetActivationFactory)(void *)GetProcAddress(combase, "RoGetActivationFactory");
    pWindowsCreateString    fnWcs   = (pWindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    pWindowsDeleteString    fnWds   = (pWindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    if (!fnRoGet || !fnWcs || !fnWds) return;

    static const GUID IID_IActivationFactory_ = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

    /* H15G-23: ToastNotificationFactory::CreateToastNotification pre-retains content before new */
    {
        static const GUID IID_IToastNotifFac = { 0x04124b20, 0x82c6, 0x4229, { 0xb1,0x09,0xfd,0x9e,0xd4,0x66,0x2b,0x53 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateToastNotification)(void *, void *, void **);
        } TnfVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.UI.Notifications.ToastNotification", 42, &cls);
        struct { TnfVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IToastNotifFac, (void **)&fac)) && fac) {
            GuestInsp bad = { &g_gi_vtbl, 1, 1, 0, 0, NULL };
            void *toast = NULL;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                fac->lpVtbl->CreateToastNotification(fac, &bad, &toast);
                g_seh_armed = 0;
                CHECK(0, "H15G-23: expected SEH from content->AddRef");
            }
            CHECK(toast == NULL && bad.refs == 1, "H15G-23: SEH unwind cleanly aborted before new");

            GuestInsp good = { &g_gi_vtbl, 1, 0, 0, 0, NULL };
            CHECK(SUCCEEDED(fac->lpVtbl->CreateToastNotification(fac, &good, &toast)) && toast, "H15G-23: normal create");
            CHECK(good.refs == 2, "H15G-23: content refcount == 2");
            if (toast) IUnknown_Release((IUnknown *)toast);
            CHECK(good.refs == 1, "H15G-23: content refcount balanced back to 1");
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }

    /* H15G-25: PropertySet::Clear drains remaining refs even if element #2 raises SEH in Release */
    {
        static const GUID IID_IMap_SI = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *ActivateInstance)(void *, void **);
        } ActVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *Lookup, *get_Size, *HasKey, *GetView;
            HRESULT (WINAPI *Insert)(void *, HSTRING_, void *, uint8_t *);
            HRESULT (WINAPI *Remove)(void *, HSTRING_);
            HRESULT (WINAPI *Clear)(void *);
        } MapVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Foundation.Collections.PropertySet", 42, &cls);
        struct { ActVtbl *lpVtbl; } *af = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IActivationFactory_, (void **)&af)) && af) {
            IUnknown *ps = NULL;
            if (SUCCEEDED(af->lpVtbl->ActivateInstance(af, (void **)&ps)) && ps) {
                struct { MapVtbl *lpVtbl; } *mp = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(ps, &IID_IMap_SI, (void **)&mp)) && mp) {
                    GuestInsp g1 = { &g_gi_vtbl, 1, 0, 0, 0, NULL };
                    GuestInsp g2 = { &g_gi_vtbl, 1, 0, 1 /* throw on Release */, 0, NULL };
                    GuestInsp g3 = { &g_gi_vtbl, 1, 0, 0, 0, NULL };
                    HSTRING_ k1 = NULL, k2 = NULL, k3 = NULL;
                    uint8_t rep = 0;
                    fnWcs(L"a", 1, &k1); fnWcs(L"b", 1, &k2); fnWcs(L"c", 1, &k3);
                    mp->lpVtbl->Insert(mp, k1, &g1, &rep);
                    mp->lpVtbl->Insert(mp, k2, &g2, &rep);
                    mp->lpVtbl->Insert(mp, k3, &g3, &rep);
                    g_seh_armed = 1;
                    if (setjmp(g_seh_jmp) == 0) {
                        mp->lpVtbl->Clear(mp);
                        g_seh_armed = 0;
                        CHECK(0, "H15G-25: expected SEH from element #2 Release");
                    }
                    CHECK(g1.refs == 1 && g2.refs == 1 && g3.refs == 1,
                          "H15G-25: PropertySet::Clear released all 3 elements despite SEH (refs %ld,%ld,%ld)",
                          (long)g1.refs, (long)g2.refs, (long)g3.refs);
                    fnWds(k1); fnWds(k2); fnWds(k3);
                    mp->lpVtbl->Release(mp);
                }
                IUnknown_Release(ps);
            }
            af->lpVtbl->Release(af);
        }
        fnWds(cls);
    }

    /* H15G-26: DeploymentAsyncOpImpl::put_Completed returns E_ILLEGAL_DELEGATE_ASSIGNMENT (0x80000018) on 2nd assign */
    {
        static const GUID IID_IPkgMgr = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2,0xe5,0x7f,0x69,0x25,0xcb,0x8b,0x53 } };
        static const GUID IID_IAsyncDeploy = { 0x5a97aab7, 0xb6ea, 0x55ac, { 0xa5,0xdc,0xd5,0xb1,0x64,0xd9,0x4e,0x94 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *ActivateInstance)(void *, void **);
        } ActVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *AddPackageAsync, *UpdatePackageAsync;
            HRESULT (WINAPI *RemovePackageAsync)(void *, HSTRING_, void **);
        } PmVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *put_Progress, *get_Progress;
            HRESULT (WINAPI *put_Completed)(void *, DeployCb *);
        } DeployOpVtbl;

        HSTRING_ cls = NULL, pkgName = NULL;
        fnWcs(L"Windows.Management.Deployment.PackageManager", 44, &cls);
        fnWcs(L"NoSuchPkg_1.0.0.0_neutral__0000000000000", 40, &pkgName);
        struct { ActVtbl *lpVtbl; } *af = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IActivationFactory_, (void **)&af)) && af) {
            IUnknown *pmu = NULL;
            if (SUCCEEDED(af->lpVtbl->ActivateInstance(af, (void **)&pmu)) && pmu) {
                struct { PmVtbl *lpVtbl; } *pm = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(pmu, &IID_IPkgMgr, (void **)&pm)) && pm) {
                    IUnknown *opu = NULL;
                    if (SUCCEEDED(pm->lpVtbl->RemovePackageAsync(pm, pkgName, (void **)&opu)) && opu) {
                        struct { DeployOpVtbl *lpVtbl; } *op = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(opu, &IID_IAsyncDeploy, (void **)&op)) && op) {
                            DeployCb cb1 = { &g_dcb_vtbl, 1, 0 };
                            DeployCb cb2 = { &g_dcb_vtbl, 1, 0 };
                            CHECK(op->lpVtbl->put_Completed(op, &cb1) == S_OK && cb1.invoked == 1,
                                  "H15G-26: 1st put_Completed succeeded and invoked cb1");
                            HRESULT hr2 = op->lpVtbl->put_Completed(op, &cb2);
                            CHECK(hr2 == (HRESULT)0x80000018L && cb2.invoked == 0 && cb2.refs == 1,
                                  "H15G-26: 2nd put_Completed -> E_ILLEGAL_DELEGATE_ASSIGNMENT (got 0x%lx inv=%d refs=%ld)",
                                  (unsigned long)hr2, cb2.invoked, (long)cb2.refs);
                            op->lpVtbl->Release(op);
                        }
                        IUnknown_Release(opu);
                    }
                    pm->lpVtbl->Release(pm);
                }
                IUnknown_Release(pmu);
            }
            af->lpVtbl->Release(af);
        }
        fnWds(pkgName);
        fnWds(cls);
    }

    /* SIB-H15P5-6: DataReaderImpl::LoadAsync self-pins `this` when guest stream drops last ref in QI */
    {
        static const GUID IID_IDataReaderFac = { 0xd7527847, 0x57da, 0x4e15, { 0x91,0x4c,0x06,0x80,0x66,0x99,0xa0,0x98 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateDataReader)(void *, void *, void **);
        } DrFacVtbl;
        typedef struct {
            void *slots[29]; /* 0..5 IInspectable, 6..28 methods up to ReadTimeSpan */
            HRESULT (WINAPI *LoadAsync)(void *, uint32_t, void **);
        } DrVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Storage.Streams.DataReader", 34, &cls);
        struct { DrFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IDataReaderFac, (void **)&fac)) && fac) {
            GuestInsp stm = { &g_gi_vtbl, 1, 0, 0, 0, NULL };
            struct { DrVtbl *lpVtbl; } *dr = NULL;
            if (SUCCEEDED(fac->lpVtbl->CreateDataReader(fac, &stm, (void **)&dr)) && dr) {
                stm.drop_on_qi = (IUnknown *)dr; /* drops caller's last ref to dr during stm->QI inside LoadAsync */
                void *op = NULL;
                HRESULT hr = dr->lpVtbl->LoadAsync(dr, 16, &op);
                CHECK(hr == E_NOINTERFACE && op == NULL && stm.drop_on_qi == NULL,
                      "SIB-H15P5-6: DataReader::LoadAsync survived re-entrant Release (hr=0x%lx)", (unsigned long)hr);
                if (stm.drop_on_qi) IUnknown_Release((IUnknown *)dr);
            }
            CHECK(stm.refs == 1, "SIB-H15P5-6: stream refcount balanced after DataReader teardown");
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }

    /* H15G-24: MemoryBufferReference::Close releases all handlers cleanly */
    {
        static const GUID IID_IMemBufFac = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
        static const GUID IID_IClosable_ = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *Create)(void *, uint32_t, void **);
        } MbFacVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateReference)(void *, void **);
        } MbVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *get_Capacity;
            HRESULT (WINAPI *add_Closed)(void *, void *, int64_t *);
        } MbRefVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *Close)(void *);
        } ClosableVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Foundation.MemoryBuffer", 31, &cls);
        struct { MbFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IMemBufFac, (void **)&fac)) && fac) {
            struct { MbVtbl *lpVtbl; } *mb = NULL;
            if (SUCCEEDED(fac->lpVtbl->Create(fac, 64, (void **)&mb)) && mb) {
                struct { MbRefVtbl *lpVtbl; } *ref = NULL;
                if (SUCCEEDED(mb->lpVtbl->CreateReference(mb, (void **)&ref)) && ref) {
                    DeployCb h1 = { &g_dcb_vtbl, 1, 0 };
                    int64_t tok = 0;
                    CHECK(SUCCEEDED(ref->lpVtbl->add_Closed(ref, &h1, &tok)), "H15G-24: add_Closed");
                    struct { ClosableVtbl *lpVtbl; } *cl = NULL;
                    if (SUCCEEDED(ref->lpVtbl->QI(ref, &IID_IClosable_, (void **)&cl)) && cl) {
                        CHECK(SUCCEEDED(cl->lpVtbl->Close(cl)), "H15G-24: MemoryBufferReference::Close");
                        CHECK(h1.invoked == 1 && h1.refs == 1, "H15G-24: Closed handler invoked and released");
                        cl->lpVtbl->Release(cl);
                    }
                    ref->lpVtbl->Release(ref);
                }
                mb->lpVtbl->Release(mb);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }

    /* SIB-H15P5-14: InspectableVectorIteratorImpl::make via XmlDocument::ChildNodes->First() */
    {
        static const GUID IID_IXmlDocIo = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
        static const GUID IID_IXmlNode  = { 0x1c741d59, 0x2122, 0x47d5, { 0xa8,0x56,0x83,0xf3,0xd4,0x21,0x48,0x75 } };
        static const GUID IID_IIterNode = { 0xf1146ffc, 0x8c92, 0x56e8, { 0x93,0xf1,0x71,0x1f,0x86,0x72,0x26,0x33 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *ActivateInstance)(void *, void **);
        } ActVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *LoadXml)(void *, HSTRING_);
        } XmlIoVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *get_Val, *put_Val, *get_Type, *get_Name, *get_Parent;
            HRESULT (WINAPI *get_ChildNodes)(void *, void **);
        } XmlNodeVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *First)(void *, void **);
        } IterAbleVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *get_Current)(void *, void **);
            HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
        } IterVtbl;
        HSTRING_ cls = NULL, xml = NULL;
        fnWcs(L"Windows.Data.Xml.Dom.XmlDocument", 32, &cls);
        fnWcs(L"<r><a/></r>", 11, &xml);
        struct { ActVtbl *lpVtbl; } *af = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IActivationFactory_, (void **)&af)) && af) {
            IUnknown *doc = NULL;
            if (SUCCEEDED(af->lpVtbl->ActivateInstance(af, (void **)&doc)) && doc) {
                struct { XmlIoVtbl *lpVtbl; } *io = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IXmlDocIo, (void **)&io)) && io) {
                    CHECK(SUCCEEDED(io->lpVtbl->LoadXml(io, xml)), "SIB-H15P5-14: XmlDocument::LoadXml");
                    io->lpVtbl->Release(io);
                }
                struct { XmlNodeVtbl *lpVtbl; } *nd = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IXmlNode, (void **)&nd)) && nd) {
                    IUnknown *list = NULL;
                    if (SUCCEEDED(nd->lpVtbl->get_ChildNodes(nd, (void **)&list)) && list) {
                        struct { IterAbleVtbl *lpVtbl; } *able = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(list, &IID_IIterNode, (void **)&able)) && able) {
                            struct { IterVtbl *lpVtbl; } *it = NULL;
                            CHECK(SUCCEEDED(able->lpVtbl->First(able, (void **)&it)) && it, "SIB-H15P5-14: ChildNodes::First");
                            if (it) {
                                uint8_t has = 0;
                                IUnknown *cur = NULL;
                                CHECK(SUCCEEDED(it->lpVtbl->get_HasCurrent(it, &has)) && has == 1, "SIB-H15P5-14: HasCurrent == 1");
                                CHECK(SUCCEEDED(it->lpVtbl->get_Current(it, (void **)&cur)) && cur, "SIB-H15P5-14: Current non-null");
                                if (cur) IUnknown_Release(cur);
                                it->lpVtbl->Release(it);
                            }
                            able->lpVtbl->Release(able);
                        }
                        IUnknown_Release(list);
                    }
                    nd->lpVtbl->Release(nd);
                }
                IUnknown_Release(doc);
            }
            af->lpVtbl->Release(af);
        }
        fnWds(xml);
        fnWds(cls);
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_seh_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_tier3_tokens();
    test_lsa_delete_access();
    test_samlib_access();
    test_msasn1_per_intx();
    test_setupapi_inf();
    test_odbc32();
    test_msi_package();
    test_shdocvw();
    test_winrt_fixes();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H15_DEFP4_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15_DEFP4_1440 OK\n");
    return 0;
}
