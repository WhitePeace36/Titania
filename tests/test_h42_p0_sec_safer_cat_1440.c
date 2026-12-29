/*
 * test_h42_p0_sec_safer_cat_1440: Bug Hunt 40+42 P0/P1 regression tests:
 *   1. H40-SEC-01 + security_objects.cpp: CreatePrivateObjectSecurity / RtlNewSecurityObject
 *      ClientToken owner check + copy_sd RW->RO zero-clobber + DestroyPrivateObjectSecurity RO safety.
 *   2. H42-SEC-09: SaferComputeTokenFromLevel (CONSTRAINED Low IL + S-1-5-12, UNTRUSTED Untrusted IL
 *      + S-1-5-12, no IL raise) + SaferiReplaceProcessThreadTokens (access checks, suspended child
 *      process+thread replacement, self-process replacement).
 *   3. H42-SEC-07: wintrust_cat CryptCATAdmin* snapshot/traversal/dirfd confinement + RAND_bytes paths.
 *   4. H42-SEC-10: cryptxml guest-buffer snapshots before libxml2/OpenSSL + RW->RO output safety.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <winsafer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pRtlNewSecurityObject)(
    PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *,
    BOOLEAN, HANDLE, PGENERIC_MAPPING);
typedef NTSTATUS (WINAPI *pRtlDeleteSecurityObject)(PSECURITY_DESCRIPTOR *);
typedef BOOL (WINAPI *pSaferiReplaceProcessThreadTokens)(HANDLE, HANDLE, HANDLE);

/* Minimal wintrust catalog API typedefs */
typedef HANDLE HCATADMIN_;
typedef HANDLE HCATINFO_;
typedef struct {
    DWORD cbStruct;
    WCHAR wszCatalogFile[MAX_PATH];
} CATALOG_INFO_;
typedef BOOL (WINAPI *pCryptCATAdminAcquireContext)(HCATADMIN_ *, const GUID *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminReleaseContext)(HCATADMIN_, DWORD);
typedef HCATINFO_ (WINAPI *pCryptCATAdminAddCatalog)(HCATADMIN_, WCHAR *, WCHAR *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminRemoveCatalog)(HCATADMIN_, WCHAR *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminResolveCatalogPath)(HCATADMIN_, WCHAR *, CATALOG_INFO_ *, DWORD);
typedef BOOL (WINAPI *pCryptCATCatalogInfoFromContext)(HCATINFO_, CATALOG_INFO_ *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminReleaseCatalogContext)(HCATADMIN_, HCATINFO_, DWORD);
typedef HANDLE (WINAPI *pCryptCATOpen)(WCHAR *, DWORD, ULONG_PTR, DWORD, DWORD);
typedef BOOL (WINAPI *pCryptCATClose)(HANDLE);
typedef BOOL (WINAPI *pCryptCATPersistStore)(HANDLE);

/* Minimal cryptxml typedefs */
typedef void *HCRYPTXML_;
typedef struct {
    DWORD dwCharset;
    ULONG cbData;
    BYTE *pbData;
} CRYPT_XML_BLOB_;
typedef struct {
    ULONG cbSize;
    const WCHAR *wszAlgorithm;
    CRYPT_XML_BLOB_ Encoded;
} CRYPT_XML_ALGORITHM_;
typedef struct {
    ULONG cbData;
    BYTE *pbData;
} CRYPT_XML_DATA_BLOB_;
typedef struct {
    CRYPT_XML_DATA_BLOB_ Modulus;
    CRYPT_XML_DATA_BLOB_ Exponent;
} CRYPT_XML_KEY_RSA_KEY_VALUE_;
typedef struct {
    DWORD dwType;
    union {
        CRYPT_XML_KEY_RSA_KEY_VALUE_ RSAKeyValue;
    };
} CRYPT_XML_KEY_VALUE_;
typedef struct {
    ULONG cbSize;
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} CRYPT_XML_STATUS_;

typedef HRESULT (WINAPI *pCryptXmlOpenToDecode)(const void *, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_ *, HCRYPTXML_ *);
typedef HRESULT (WINAPI *pCryptXmlOpenToEncode)(const void *, DWORD, const WCHAR *, const void *, ULONG, const CRYPT_XML_BLOB_ *, HCRYPTXML_ *);
typedef HRESULT (WINAPI *pCryptXmlClose)(HCRYPTXML_);
typedef HRESULT (WINAPI *pCryptXmlAddObject)(HCRYPTXML_, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_ *, const void **);
typedef HRESULT (WINAPI *pCryptXmlSign)(HCRYPTXML_, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CRYPT_XML_ALGORITHM_ *, const CRYPT_XML_ALGORITHM_ *);
typedef HRESULT (WINAPI *pCryptXmlImportPublicKey)(DWORD, const CRYPT_XML_KEY_VALUE_ *, void **);
typedef LONG (WINAPI *pBCryptDestroyKey)(void *);
typedef HRESULT (WINAPI *pCryptXmlGetDocContext)(HCRYPTXML_, const void **);
typedef HRESULT (WINAPI *pCryptXmlGetSignature)(HCRYPTXML_, const void **);
typedef HRESULT (WINAPI *pCryptXmlGetStatus)(HCRYPTXML_, CRYPT_XML_STATUS_ *);
typedef HRESULT (WINAPI *pCryptXmlGetAlgorithmInfo)(const CRYPT_XML_ALGORITHM_ *, DWORD, void **);
typedef HRESULT (WINAPI *pCryptXmlCreateReference)(HCRYPTXML_, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const CRYPT_XML_ALGORITHM_ *, ULONG, const CRYPT_XML_ALGORITHM_ *, HCRYPTXML_ *);

static DWORD token_il_rid(HANDLE tok)
{
    BYTE buf[128];
    DWORD need = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &need)) return 0xFFFFFFFFu;
    PSID sid = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    return *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1u);
}

static BOOL token_has_restricted_sid(HANDLE tok, PSID want)
{
    BYTE buf[1024];
    DWORD need = 0;
    if (!GetTokenInformation(tok, TokenRestrictedSids, buf, sizeof(buf), &need)) return FALSE;
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)buf;
    for (DWORD i = 0; i < tg->GroupCount; i++) {
        if (EqualSid(tg->Groups[i].Sid, want)) return TRUE;
    }
    return FALSE;
}

static DWORD token_restricted_count(HANDLE tok)
{
    BYTE buf[1024];
    DWORD need = 0;
    if (!GetTokenInformation(tok, TokenRestrictedSids, buf, sizeof(buf), &need)) return 0xFFFFFFFFu;
    return ((TOKEN_GROUPS *)buf)->GroupCount;
}

/* ---- 1. H40-SEC-01 & security_objects.cpp RW->RO ---- */
static void test_security_objects(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlNewSecurityObject fn_rtl_new = (pRtlNewSecurityObject)GetProcAddress(nt, "RtlNewSecurityObject");
    pRtlDeleteSecurityObject fn_rtl_del = (pRtlDeleteSecurityObject)GetProcAddress(nt, "RtlDeleteSecurityObject");
    CHECK(fn_rtl_new && fn_rtl_del, "ntdll RtlNew/DeleteSecurityObject exports");

    BYTE admins_sid[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };
    HANDLE proc_tok = NULL, rtok = NULL, rimp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok), "OpenProcessToken %lu", GetLastError());
    SID_AND_ATTRIBUTES dis = { admins_sid, 0 };
    CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 1, &dis, 0, NULL, 0, NULL, &rtok),
          "CreateRestrictedToken %lu", GetLastError());
    CHECK(DuplicateTokenEx(rtok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &rimp),
          "DuplicateTokenEx %lu", GetLastError());

    PSECURITY_DESCRIPTOR admin_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BA", SDDL_REVISION_1, &admin_sd, NULL),
          "ConvertStringSD O:BA");

    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0x7 };
    PSECURITY_DESCRIPTOR out_sd = NULL;
    SetLastError(0);
    CHECK(!CreatePrivateObjectSecurity(NULL, admin_sd, &out_sd, FALSE, rimp, &gm) &&
          GetLastError() == ERROR_INVALID_OWNER,
          "H40-SEC-01: CreatePrivateObjectSecurity(ClientToken without BA) err=%lu", GetLastError());
    NTSTATUS st = fn_rtl_new(NULL, admin_sd, &out_sd, FALSE, rimp, &gm);
    CHECK(st == (NTSTATUS)0xC000005Au /* STATUS_INVALID_OWNER */,
          "H40-SEC-01: RtlNewSecurityObject(ClientToken without BA) st=0x%08lx", (unsigned long)st);

    /* Create a valid private SD so we can test GetPrivateObjectSecurity RW->RO clobber */
    PSECURITY_DESCRIPTOR valid_sd = NULL;
    CHECK(CreatePrivateObjectSecurity(NULL, NULL, &valid_sd, FALSE, rimp, &gm) && valid_sd != NULL,
          "CreatePrivateObjectSecurity valid %lu", GetLastError());

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO");
    DWORD need_sentinel = 0x12345678u;
    SetLastError(0);
    BOOL gok = GetPrivateObjectSecurity(valid_sd, OWNER_SECURITY_INFORMATION, ro_page, 256, &need_sentinel);
    CHECK(!gok && GetLastError() == ERROR_NOACCESS,
          "copy_sd RW->RO should fail with ERROR_NOACCESS (ok=%d err=%lu)", gok, GetLastError());
    CHECK(need_sentinel == 0x12345678u,
          "copy_sd RW->RO clobbered *need (got 0x%08lx)", (unsigned long)need_sentinel);

    /* DestroyPrivateObjectSecurity / RtlDeleteSecurityObject on RO pointer must fail cleanly */
    SetLastError(0);
    CHECK(!DestroyPrivateObjectSecurity((PSECURITY_DESCRIPTOR *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "DestroyPrivateObjectSecurity RO err=%lu", GetLastError());
    st = fn_rtl_del((PSECURITY_DESCRIPTOR *)ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlDeleteSecurityObject RO st=0x%08lx", (unsigned long)st);

    CHECK(DestroyPrivateObjectSecurity(&valid_sd) && valid_sd == NULL, "DestroyPrivateObjectSecurity ok");
    VirtualFree(ro_page, 0, MEM_RELEASE);
    LocalFree(admin_sd);
    CloseHandle(rimp);
    CloseHandle(rtok);
    CloseHandle(proc_tok);
}

/* ---- 2. H42-SEC-09: SAFER sandboxing ---- */
static void test_safer_sandboxing(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pSaferiReplaceProcessThreadTokens fn_repl =
        (pSaferiReplaceProcessThreadTokens)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
    CHECK(fn_repl != NULL, "SaferiReplaceProcessThreadTokens export");

    BYTE restricted_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 }; /* S-1-5-12 */

    /* NORMALUSER: no restricting SIDs, Medium/High IL unchanged */
    SAFER_LEVEL_HANDLE hNorm = NULL, hCons = NULL, hUntr = NULL;
    HANDLE tNorm = NULL, tCons = NULL, tUntr = NULL, tConsFromUntr = NULL;
    CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &hNorm, NULL), "SaferCreate NORMALUSER");
    CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_CONSTRAINED, SAFER_LEVEL_OPEN, &hCons, NULL), "SaferCreate CONSTRAINED");
    CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_UNTRUSTED, SAFER_LEVEL_OPEN, &hUntr, NULL), "SaferCreate UNTRUSTED");

    CHECK(SaferComputeTokenFromLevel(hNorm, NULL, &tNorm, 0, NULL) && tNorm, "Compute NORMALUSER");
    CHECK(token_restricted_count(tNorm) == 0, "NORMALUSER restricted count=%lu", token_restricted_count(tNorm));

    CHECK(SaferComputeTokenFromLevel(hCons, NULL, &tCons, 0, NULL) && tCons, "Compute CONSTRAINED");
    CHECK(token_il_rid(tCons) == 0x1000u, "CONSTRAINED IL=0x%lx (want 0x1000)", token_il_rid(tCons));
    CHECK(token_has_restricted_sid(tCons, restricted_sid), "CONSTRAINED missing S-1-5-12");

    CHECK(SaferComputeTokenFromLevel(hUntr, NULL, &tUntr, 0, NULL) && tUntr, "Compute UNTRUSTED");
    CHECK(token_il_rid(tUntr) == 0x0000u, "UNTRUSTED IL=0x%lx (want 0x0000)", token_il_rid(tUntr));
    CHECK(token_has_restricted_sid(tUntr, restricted_sid), "UNTRUSTED missing S-1-5-12");

    /* Computing CONSTRAINED from an already-UNTRUSTED token must keep Untrusted IL (never try to raise IL) */
    CHECK(SaferComputeTokenFromLevel(hCons, tUntr, &tConsFromUntr, 0, NULL) && tConsFromUntr,
          "Compute CONSTRAINED from UNTRUSTED err=%lu", GetLastError());
    CHECK(token_il_rid(tConsFromUntr) == 0x0000u, "CONSTRAINED-from-UNTRUSTED IL=0x%lx", token_il_rid(tConsFromUntr));
    CHECK(token_has_restricted_sid(tConsFromUntr, restricted_sid), "CONSTRAINED-from-UNTRUSTED missing S-1-5-12");

    /* RO out_tok must fail cleanly */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO safer");
    CHECK(!SaferComputeTokenFromLevel(hCons, NULL, (HANDLE *)ro_page, 0, NULL), "SaferCompute RO out_tok");
    VirtualFree(ro_page, 0, MEM_RELEASE);

    /* H37-ABI-03: SaferiReplaceProcessThreadTokens access-right checks */
    HANDLE p_ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE t_ro = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(p_ro && t_ro, "OpenProcess/OpenThread limited");
    SetLastError(0);
    CHECK(!fn_repl(tCons, p_ro, GetCurrentThread()) && GetLastError() == ERROR_ACCESS_DENIED,
          "SaferiReplaceProcessThreadTokens limited proc err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_repl(tCons, GetCurrentProcess(), t_ro) && GetLastError() == ERROR_ACCESS_DENIED,
          "SaferiReplaceProcessThreadTokens limited thread err=%lu", GetLastError());
    CloseHandle(p_ro);
    CloseHandle(t_ro);

    /* Suspended child process token replacement */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_check_constrained", exe);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessW suspended %lu", GetLastError());
    if (pi.hProcess) {
        /* Mismatched process/thread ownership must be rejected without touching caller thread token */
        SetLastError(0);
        CHECK(!fn_repl(tCons, pi.hProcess, GetCurrentThread()) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SaferiReplaceProcessThreadTokens (child proc, self thr) err=%lu", GetLastError());
        HANDLE self_tt = NULL;
        CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &self_tt) && GetLastError() == ERROR_NO_TOKEN,
              "caller thread remained unimpersonated after rejected replace");
        SetLastError(0);
        CHECK(!fn_repl(tCons, GetCurrentProcess(), pi.hThread) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SaferiReplaceProcessThreadTokens (self proc, child thr) err=%lu", GetLastError());

        CHECK(fn_repl(tCons, pi.hProcess, pi.hThread),
              "SaferiReplaceProcessThreadTokens suspended child err=%lu", GetLastError());
        HANDLE cpt = NULL, ctt = NULL;
        CHECK(OpenProcessToken(pi.hProcess, TOKEN_QUERY, &cpt) && cpt, "OpenProcessToken child %lu", GetLastError());
        if (cpt) {
            CHECK(token_il_rid(cpt) == 0x1000u, "child proc token IL=0x%lx", token_il_rid(cpt));
            CHECK(token_has_restricted_sid(cpt, restricted_sid), "child proc token missing S-1-5-12");
            CloseHandle(cpt);
        }
        CHECK(OpenThreadToken(pi.hThread, TOKEN_QUERY, TRUE, &ctt) && ctt, "OpenThreadToken child %lu", GetLastError());
        if (ctt) {
            CHECK(token_il_rid(ctt) == 0x1000u, "child thread token IL=0x%lx", token_il_rid(ctt));
            CHECK(token_has_restricted_sid(ctt, restricted_sid), "child thread token missing S-1-5-12");
            CloseHandle(ctt);
        }
        CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread child");
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "Wait child_check_constrained");
        DWORD rc = 99;
        GetExitCodeProcess(pi.hProcess, &rc);
        CHECK(rc == 0, "child_check_constrained exit=%lu", rc);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* Self-process token replacement in isolated child */
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_self_replace", exe);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcessW child_self_replace %lu", GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "Wait child_self_replace");
        DWORD rc = 99;
        GetExitCodeProcess(pi.hProcess, &rc);
        CHECK(rc == 0, "child_self_replace exit=%lu", rc);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    CloseHandle(tConsFromUntr);
    CloseHandle(tUntr);
    CloseHandle(tCons);
    CloseHandle(tNorm);
    SaferCloseLevel(hUntr);
    SaferCloseLevel(hCons);
    SaferCloseLevel(hNorm);
}

/* ---- 3. H42-SEC-07: wintrust_cat snapshot & traversal confinement ---- */
static volatile LONG g_cat_stop;
static WCHAR g_race_name[64];

static DWORD WINAPI cat_mutator_thread(LPVOID arg)
{
    (void)arg;
    static const WCHAR safe_n[] = L"h42_race.cat";
    static const WCHAR evil_n[] = L"..\\..\\..\\h42_esc.cat";
    unsigned i = 0;
    while (!InterlockedCompareExchange(&g_cat_stop, 0, 0)) {
        const WCHAR *src = (i++ & 1u) ? evil_n : safe_n;
        memcpy(g_race_name, src, (wcslen(src) + 1) * sizeof(WCHAR));
    }
    return 0;
}

static void test_wintrust_cat(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary wintrust.dll");
    if (!wt) return;

    pCryptCATAdminAcquireContext fnAcq = (pCryptCATAdminAcquireContext)GetProcAddress(wt, "CryptCATAdminAcquireContext");
    pCryptCATAdminReleaseContext fnRel = (pCryptCATAdminReleaseContext)GetProcAddress(wt, "CryptCATAdminReleaseContext");
    pCryptCATAdminAddCatalog fnAdd = (pCryptCATAdminAddCatalog)GetProcAddress(wt, "CryptCATAdminAddCatalog");
    pCryptCATAdminRemoveCatalog fnRem = (pCryptCATAdminRemoveCatalog)GetProcAddress(wt, "CryptCATAdminRemoveCatalog");
    pCryptCATAdminResolveCatalogPath fnRes = (pCryptCATAdminResolveCatalogPath)GetProcAddress(wt, "CryptCATAdminResolveCatalogPath");
    pCryptCATCatalogInfoFromContext fnInfo = (pCryptCATCatalogInfoFromContext)GetProcAddress(wt, "CryptCATCatalogInfoFromContext");
    pCryptCATAdminReleaseCatalogContext fnRelInfo = (pCryptCATAdminReleaseCatalogContext)GetProcAddress(wt, "CryptCATAdminReleaseCatalogContext");
    pCryptCATOpen fnOpen = (pCryptCATOpen)GetProcAddress(wt, "CryptCATOpen");
    pCryptCATClose fnClose = (pCryptCATClose)GetProcAddress(wt, "CryptCATClose");
    pCryptCATPersistStore fnPersist = (pCryptCATPersistStore)GetProcAddress(wt, "CryptCATPersistStore");
    CHECK(fnAcq && fnRel && fnAdd && fnRem && fnRes && fnInfo && fnRelInfo && fnOpen && fnClose && fnPersist,
          "wintrust catalog exports");

    /* Create a valid .cat file via CryptCATOpen + CryptCATPersistStore (tests checked RAND_bytes) */
    WCHAR tmp_dir[MAX_PATH], cat_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(cat_path, MAX_PATH, L"%ls\\h42_src_%lu.cat", tmp_dir, GetCurrentProcessId());
    HANDLE hCat = fnOpen(cat_path, 0x0001 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100, 1);
    CHECK(hCat && hCat != INVALID_HANDLE_VALUE, "CryptCATOpen %lu", GetLastError());
    if (hCat && hCat != INVALID_HANDLE_VALUE) {
        CHECK(fnPersist(hCat), "CryptCATPersistStore %lu", GetLastError());
        CHECK(fnClose(hCat), "CryptCATClose %lu", GetLastError());
    }

    HCATADMIN_ hAdmin = NULL;
    CHECK(fnAcq(&hAdmin, NULL, 0) && hAdmin, "CryptCATAdminAcquireContext %lu", GetLastError());

    /* Traversal names must be rejected */
    CHECK(!fnAdd(hAdmin, cat_path, (WCHAR *)L"..\\escape.cat", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AddCatalog ..\\escape rejected");
    CHECK(!fnAdd(hAdmin, cat_path, (WCHAR *)L"a/b.cat", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AddCatalog a/b rejected");
    CHECK(!fnAdd(hAdmin, cat_path, (WCHAR *)L".hidden.cat", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AddCatalog .hidden rejected");
    CHECK(!fnRem(hAdmin, (WCHAR *)L"..\\..\\escape.cat", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "RemoveCatalog ..\\.. rejected");

    /* Auto-generated name (tests checked RAND_bytes in CryptCATAdminAddCatalog) */
    HCATINFO_ ci_auto = fnAdd(hAdmin, cat_path, NULL, 0);
    CHECK(ci_auto != NULL, "AddCatalog auto-name %lu", GetLastError());
    if (ci_auto) {
        CATALOG_INFO_ info;
        memset(&info, 0, sizeof(info));
        info.cbStruct = sizeof(info);
        CHECK(fnInfo(ci_auto, &info, 0), "CryptCATCatalogInfoFromContext auto %lu", GetLastError());
        const WCHAR *base = wcsrchr(info.wszCatalogFile, L'\\');
        CHECK(base && base[1] != 0, "auto cat path has basename");
        if (base) CHECK(fnRem(hAdmin, (WCHAR *)(base + 1), 0), "RemoveCatalog auto %lu", GetLastError());
        CHECK(fnRelInfo(hAdmin, ci_auto, 0), "ReleaseCatalogContext auto");
    }

    /* Named catalog add + resolve + remove (also check CRT errno preservation via tt::KeepErrno) */
    WCHAR safe_name[64];
    swprintf(safe_name, 64, L"h42_safe_%lu.cat", GetCurrentProcessId());
    errno = EDOM;
    HCATINFO_ ci_named = fnAdd(hAdmin, cat_path, safe_name, 0);
    CHECK(ci_named != NULL, "AddCatalog named %lu", GetLastError());
    CHECK(errno == EDOM, "AddCatalog preserved CRT errno (got %d)", errno);
    if (ci_named) {
        CATALOG_INFO_ info;
        memset(&info, 0, sizeof(info));
        info.cbStruct = sizeof(info);
        CHECK(fnRes(hAdmin, safe_name, &info, 0), "ResolveCatalogPath %lu", GetLastError());
        CHECK(wcsstr(info.wszCatalogFile, safe_name) != NULL && wcsstr(info.wszCatalogFile, L"..") == NULL,
              "ResolveCatalogPath safe result");
        errno = EDOM;
        CHECK(fnRem(hAdmin, safe_name, 0), "RemoveCatalog named %lu", GetLastError());
        CHECK(errno == EDOM, "RemoveCatalog preserved CRT errno (got %d)", errno);
        errno = EDOM;
        CHECK(!fnRem(hAdmin, safe_name, 0), "RemoveCatalog missing returns FALSE");
        CHECK(errno == EDOM, "RemoveCatalog missing preserved CRT errno (got %d)", errno);
        CHECK(fnRelInfo(hAdmin, ci_named, 0), "ReleaseCatalogContext named");
    }

    /* Concurrent TOCTOU race on ResolveCatalogPath & RemoveCatalog: must never produce '..' or crash */
    wcscpy(g_race_name, L"h42_race.cat");
    InterlockedExchange(&g_cat_stop, 0);
    HANDLE mut = CreateThread(NULL, 0, cat_mutator_thread, NULL, 0, NULL);
    CHECK(mut != NULL, "CreateThread cat_mutator");
    for (int i = 0; i < 400; i++) {
        CATALOG_INFO_ ri;
        memset(&ri, 0, sizeof(ri));
        ri.cbStruct = sizeof(ri);
        if (fnRes(hAdmin, g_race_name, &ri, 0)) {
            CHECK(wcsstr(ri.wszCatalogFile, L"..") == NULL,
                  "TOCTOU leak in ResolveCatalogPath: %ls", ri.wszCatalogFile);
        }
        fnRem(hAdmin, g_race_name, 0);
    }
    InterlockedExchange(&g_cat_stop, 1);
    if (mut) {
        WaitForSingleObject(mut, 5000);
        CloseHandle(mut);
    }

    CHECK(fnRel(hAdmin, 0), "CryptCATAdminReleaseContext");
    DeleteFileW(cat_path);
}

/* ---- 4. H42-SEC-10: cryptxml guest snapshots & RW->RO safety ---- */
static volatile LONG g_xml_stop;
static char g_xml_buf[256];

static DWORD WINAPI xml_mutator_thread(LPVOID arg)
{
    (void)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&g_xml_stop, 0, 0)) {
        g_xml_buf[12] = (char)((i++ & 1u) ? 'A' : 'B');
    }
    return 0;
}

static void test_cryptxml(void)
{
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "LoadLibrary cryptxml.dll");
    if (!cx) return;

    pCryptXmlOpenToDecode fnDec = (pCryptXmlOpenToDecode)GetProcAddress(cx, "CryptXmlOpenToDecode");
    pCryptXmlOpenToEncode fnEnc = (pCryptXmlOpenToEncode)GetProcAddress(cx, "CryptXmlOpenToEncode");
    pCryptXmlClose fnClose = (pCryptXmlClose)GetProcAddress(cx, "CryptXmlClose");
    pCryptXmlAddObject fnAddObj = (pCryptXmlAddObject)GetProcAddress(cx, "CryptXmlAddObject");
    pCryptXmlImportPublicKey fnImpKey = (pCryptXmlImportPublicKey)GetProcAddress(cx, "CryptXmlImportPublicKey");
    pCryptXmlGetDocContext fnDoc = (pCryptXmlGetDocContext)GetProcAddress(cx, "CryptXmlGetDocContext");
    pCryptXmlGetSignature fnSig = (pCryptXmlGetSignature)GetProcAddress(cx, "CryptXmlGetSignature");
    pCryptXmlGetStatus fnStat = (pCryptXmlGetStatus)GetProcAddress(cx, "CryptXmlGetStatus");
    pCryptXmlGetAlgorithmInfo fnAlg = (pCryptXmlGetAlgorithmInfo)GetProcAddress(cx, "CryptXmlGetAlgorithmInfo");
    pCryptXmlCreateReference fnRef = (pCryptXmlCreateReference)GetProcAddress(cx, "CryptXmlCreateReference");
    CHECK(fnDec && fnEnc && fnClose && fnAddObj && fnImpKey && fnDoc && fnSig && fnStat && fnAlg && fnRef,
          "cryptxml exports");

    /* Concurrent buffer mutation during CryptXmlOpenToDecode must never fault libxml2 */
    const char *doc_xml = "<Root><Item>hello-world</Item></Root>";
    strcpy(g_xml_buf, doc_xml);
    CRYPT_XML_BLOB_ blob = { 1 /* UTF8 */, (ULONG)strlen(doc_xml), (BYTE *)g_xml_buf };
    InterlockedExchange(&g_xml_stop, 0);
    HANDLE mut = CreateThread(NULL, 0, xml_mutator_thread, NULL, 0, NULL);
    CHECK(mut != NULL, "CreateThread xml_mutator");
    for (int i = 0; i < 200; i++) {
        HCRYPTXML_ h = NULL;
        HRESULT hr = fnDec(NULL, 0, NULL, 0, &blob, &h);
        CHECK(hr == S_OK && h != NULL, "CryptXmlOpenToDecode race iter %d hr=0x%08lx", i, (unsigned long)hr);
        if (h) fnClose(h);
    }
    InterlockedExchange(&g_xml_stop, 1);
    if (mut) {
        WaitForSingleObject(mut, 5000);
        CloseHandle(mut);
    }

    /* CryptXmlOpenToEncode + CryptXmlAddObject snapshot path */
    HCRYPTXML_ hSig = NULL;
    CHECK(fnEnc(NULL, 0, L"sig1", NULL, 0, NULL, &hSig) == S_OK && hSig, "CryptXmlOpenToEncode");
    const char *obj_xml = "<Object Id=\"o1\">payload</Object>";
    CRYPT_XML_BLOB_ oblob = { 1 /* UTF8 */, (ULONG)strlen(obj_xml), (BYTE *)obj_xml };
    const void *pObj = NULL;
    CHECK(fnAddObj(hSig, 0, NULL, 0, &oblob, &pObj) == S_OK && pObj != NULL, "CryptXmlAddObject");

    /* CryptXmlImportPublicKey RSA snapshot path */
    BYTE mod[64];
    memset(mod, 0xAB, sizeof(mod));
    mod[0] = 0x81;
    mod[63] |= 1;
    BYTE exp[3] = { 0x01, 0x00, 0x01 };
    CRYPT_XML_KEY_VALUE_ kv;
    memset(&kv, 0, sizeof(kv));
    kv.dwType = 2 /* CRYPT_XML_KEY_VALUE_TYPE_RSA */;
    kv.RSAKeyValue.Modulus.cbData = sizeof(mod);
    kv.RSAKeyValue.Modulus.pbData = mod;
    kv.RSAKeyValue.Exponent.cbData = sizeof(exp);
    kv.RSAKeyValue.Exponent.pbData = exp;
    void *hKey = NULL;
    HRESULT hr = fnImpKey(0, &kv, &hKey);
    CHECK(hr == S_OK && hKey != NULL, "CryptXmlImportPublicKey RSA hr=0x%08lx", (unsigned long)hr);
    if (hKey) {
        HMODULE bc = LoadLibraryA("bcrypt.dll");
        pBCryptDestroyKey fnDk = bc ? (pBCryptDestroyKey)GetProcAddress(bc, "BCryptDestroyKey") : NULL;
        if (fnDk) fnDk(hKey);
    }

    /* RW->RO output safety across cryptxml APIs */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO cryptxml");
    CHECK(fnDec(NULL, 0, NULL, 0, &blob, (HCRYPTXML_ *)ro_page) == E_INVALIDARG, "CryptXmlOpenToDecode RO out");
    CHECK(fnEnc(NULL, 0, NULL, NULL, 0, NULL, (HCRYPTXML_ *)ro_page) == E_INVALIDARG, "CryptXmlOpenToEncode RO out");
    CHECK(fnAddObj(hSig, 0, NULL, 0, &oblob, (const void **)ro_page) == E_INVALIDARG, "CryptXmlAddObject RO out");
    CHECK(fnSig(hSig, (const void **)ro_page) == E_INVALIDARG, "CryptXmlGetSignature RO out");
    CHECK(fnStat(hSig, (CRYPT_XML_STATUS_ *)ro_page) == E_INVALIDARG, "CryptXmlGetStatus RO out");
    CHECK(fnImpKey(0, &kv, (void **)ro_page) == E_INVALIDARG, "CryptXmlImportPublicKey RO out");
    CRYPT_XML_ALGORITHM_ alg = { sizeof(alg), L"http://www.w3.org/2001/04/xmlenc#sha256", { 0, 0, NULL } };
    CHECK(fnAlg(&alg, 0, (void **)ro_page) == E_INVALIDARG, "CryptXmlGetAlgorithmInfo RO out");
    CHECK(fnRef(hSig, 0, L"r1", L"", NULL, &alg, 0, NULL, (HCRYPTXML_ *)ro_page) == E_INVALIDARG,
          "CryptXmlCreateReference RO out");
    VirtualFree(ro_page, 0, MEM_RELEASE);

    fnClose(hSig);
}

int main(int argc, char **argv)
{
    BYTE restricted_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };

    if (argc >= 2 && strcmp(argv[1], "child_check_constrained") == 0) {
        HANDLE tt = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt,
              "child OpenThreadToken %lu", GetLastError());
        if (tt) {
            CHECK(token_il_rid(tt) == 0x1000u, "child running thread IL=0x%lx", token_il_rid(tt));
            CHECK(token_has_restricted_sid(tt, restricted_sid), "child running thread missing S-1-5-12");
            CloseHandle(tt);
        }
        return g_fails ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "child_self_replace") == 0) {
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        pSaferiReplaceProcessThreadTokens fn_repl =
            (pSaferiReplaceProcessThreadTokens)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
        SAFER_LEVEL_HANDLE hUntr = NULL;
        HANDLE tUntr = NULL, pt = NULL;
        CHECK(fn_repl != NULL, "child SaferiReplaceProcessThreadTokens export");
        CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_UNTRUSTED, SAFER_LEVEL_OPEN, &hUntr, NULL),
              "child SaferCreate UNTRUSTED");
        CHECK(SaferComputeTokenFromLevel(hUntr, NULL, &tUntr, 0, NULL) && tUntr,
              "child SaferCompute UNTRUSTED");
        CHECK(fn_repl(tUntr, GetCurrentProcess(), GetCurrentThread()),
              "child SaferiReplaceProcessThreadTokens self %lu", GetLastError());
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &pt) && pt,
              "child OpenProcessToken after replace %lu", GetLastError());
        if (pt) {
            CHECK(token_il_rid(pt) == 0x0000u, "child self-replaced IL=0x%lx (want 0)", token_il_rid(pt));
            CHECK(token_has_restricted_sid(pt, restricted_sid), "child self-replaced missing S-1-5-12");
            CloseHandle(pt);
        }
        CloseHandle(tUntr);
        SaferCloseLevel(hUntr);
        return g_fails ? 1 : 0;
    }

    test_security_objects();
    test_safer_sandboxing();
    test_wintrust_cat();
    test_cryptxml();

    if (g_fails) {
        printf("TEST_H42_P0_SEC_SAFER_CAT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H42_P0_SEC_SAFER_CAT_1440 OK\n");
    return 0;
}
