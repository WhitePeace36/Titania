/*
 * Focused dual-arch regression test for Bug Hunt 85 P3 high-volume SysvScoped{,Rd,Wr}Lock sweep (perf9):
 * Exercises hot exports across wldap32, pdh, authz (p2_security_ext), msi (msi_package),
 * winsqlite3, httpapi, msacm32, crypt32, wintrust, advapi32 (advapi32_ext), samlib, and dstorage
 * with XMM6-15 canary preservation checks on x64 and smoke checks on both x64 & i386.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

/* 1. wldap32 */
static void test_wldap32(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL, "wldap32.dll loaded");
    if (!m) return;
    typedef void *(__cdecl *pBerAllocT)(INT);
    typedef INT (__cdecl *pBerPrintf)(void *, const char *, ...);
    typedef INT (__cdecl *pBerFlatten)(void *, void **);
    typedef void (__cdecl *pBerBvFree)(void *);
    typedef void (__cdecl *pBerFree)(void *, INT);
    pBerAllocT fnAlloc = (pBerAllocT)GetProcAddress(m, "ber_alloc_t");
    pBerPrintf fnPrintf = (pBerPrintf)GetProcAddress(m, "ber_printf");
    pBerFlatten fnFlat = (pBerFlatten)GetProcAddress(m, "ber_flatten");
    pBerBvFree fnBvFree = (pBerBvFree)GetProcAddress(m, "ber_bvfree");
    pBerFree fnFree = (pBerFree)GetProcAddress(m, "ber_free");
    CHECK(fnAlloc && fnPrintf && fnFlat && fnBvFree && fnFree, "wldap32 BER exports resolved");
    if (fnAlloc && fnPrintf && fnFlat && fnBvFree && fnFree) {
        void *ber = NULL, *bv = NULL;
        INT r1 = -1, r2 = -1;
        XMM_GUARD_BEGIN();
        ber = fnAlloc(1);
        if (ber) {
            r1 = fnPrintf(ber, "{i}", 42);
            r2 = fnFlat(ber, &bv);
            if (bv) fnBvFree(bv);
            fnFree(ber, 1);
        }
        XMM_GUARD_END("wldap32 BER roundtrip");
        CHECK(ber != NULL && r1 >= 0 && r2 == 0 && bv != NULL, "wldap32 BER roundtrip ok");
    }
    FreeLibrary(m);
}

/* 2. pdh */
static void test_pdh(void)
{
    HMODULE m = LoadLibraryA("pdh.dll");
    CHECK(m != NULL, "pdh.dll loaded");
    if (!m) return;
    typedef LONG (WINAPI *pOpenQ)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *pAddEng)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *pCollect)(HANDLE);
    typedef LONG (WINAPI *pGetFmt)(HANDLE, DWORD, DWORD *, void *);
    typedef LONG (WINAPI *pCloseQ)(HANDLE);
    typedef LONG (WINAPI *pSetSrc)(DWORD);
    pOpenQ fnOpen = (pOpenQ)GetProcAddress(m, "PdhOpenQueryW");
    pAddEng fnAdd = (pAddEng)GetProcAddress(m, "PdhAddEnglishCounterW");
    pCollect fnCol = (pCollect)GetProcAddress(m, "PdhCollectQueryData");
    pGetFmt fnFmt = (pGetFmt)GetProcAddress(m, "PdhGetFormattedCounterValue");
    pCloseQ fnClose = (pCloseQ)GetProcAddress(m, "PdhCloseQuery");
    pSetSrc fnSrc = (pSetSrc)GetProcAddress(m, "PdhSetDefaultRealTimeDataSource");
    CHECK(fnOpen && fnAdd && fnCol && fnFmt && fnClose && fnSrc, "pdh exports resolved");
    if (fnOpen && fnAdd && fnCol && fnFmt && fnClose && fnSrc) {
        HANDLE q = NULL, c = NULL;
        struct { DWORD status; DWORD pad; double dbl; } val;
        memset(&val, 0, sizeof(val));
        LONG st1 = -1, st2 = -1, st3 = -1, st4 = -1, st5 = -1, st6 = -1;
        XMM_GUARD_BEGIN();
        st6 = fnSrc(1);
        st1 = fnOpen(NULL, 0, &q);
        if (st1 == 0 && q) {
            st2 = fnAdd(q, L"\\Memory\\Available Bytes", 0, &c);
            st3 = fnCol(q);
            if (st2 == 0 && c) st4 = fnFmt(c, 0x00000200 /* PDH_FMT_DOUBLE */, NULL, &val);
            st5 = fnClose(q);
        }
        XMM_GUARD_END("pdh query cycle");
        CHECK(st6 == 0 && st1 == 0 && st2 == 0 && st3 == 0 && st4 == 0 && st5 == 0,
              "pdh query cycle ok (%ld,%ld,%ld,%ld,%ld,%ld)", st6, st1, st2, st3, st4, st5);
    }
    FreeLibrary(m);
}

/* 3. p2_security_ext (authz) */
static void test_authz(void)
{
    HMODULE m = LoadLibraryA("authz.dll");
    CHECK(m != NULL, "authz.dll loaded");
    if (!m) return;
    typedef BOOL (WINAPI *pInitRM)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
    typedef BOOL (WINAPI *pFreeRM)(HANDLE);
    pInitRM fnInit = (pInitRM)GetProcAddress(m, "AuthzInitializeResourceManager");
    pFreeRM fnFree = (pFreeRM)GetProcAddress(m, "AuthzFreeResourceManager");
    CHECK(fnInit && fnFree, "authz exports resolved");
    if (fnInit && fnFree) {
        HANDLE rm = NULL;
        BOOL ok1 = FALSE, ok2 = FALSE;
        XMM_GUARD_BEGIN();
        ok1 = fnInit(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"perf9", &rm);
        if (ok1 && rm) ok2 = fnFree(rm);
        XMM_GUARD_END("authz RM init/free");
        CHECK(ok1 && rm && ok2, "authz RM init/free ok");
    }
    FreeLibrary(m);
}

/* 4. msi_package */
static void test_msi_package(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "msi.dll loaded");
    if (!m) return;
    typedef UINT (WINAPI *pOpenDbW)(LPCWSTR, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *pGetSumInfoA)(ULONG, LPCSTR, UINT, ULONG *);
    typedef UINT (WINAPI *pSetSumPropA)(ULONG, UINT, UINT, INT, void *, LPCSTR);
    typedef UINT (WINAPI *pPersistSum)(ULONG);
    typedef UINT (WINAPI *pCommitDb)(ULONG);
    typedef UINT (WINAPI *pOpenPkgW)(LPCWSTR, ULONG *);
    typedef UINT (WINAPI *pSetPropW)(ULONG, LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *pGetPropW)(ULONG, LPCWSTR, LPWSTR, DWORD *);
    typedef int  (WINAPI *pEvalCondW)(ULONG, LPCWSTR);
    typedef UINT (WINAPI *pCloseH)(ULONG);
    pOpenDbW fnOpenDb = (pOpenDbW)GetProcAddress(m, "MsiOpenDatabaseW");
    pGetSumInfoA fnGetSum = (pGetSumInfoA)GetProcAddress(m, "MsiGetSummaryInformationA");
    pSetSumPropA fnSetSum = (pSetSumPropA)GetProcAddress(m, "MsiSummaryInfoSetPropertyA");
    pPersistSum fnPersistSum = (pPersistSum)GetProcAddress(m, "MsiSummaryInfoPersist");
    pCommitDb fnCommit = (pCommitDb)GetProcAddress(m, "MsiDatabaseCommit");
    pOpenPkgW fnOpenPkg = (pOpenPkgW)GetProcAddress(m, "MsiOpenPackageW");
    pSetPropW fnSetProp = (pSetPropW)GetProcAddress(m, "MsiSetPropertyW");
    pGetPropW fnGetProp = (pGetPropW)GetProcAddress(m, "MsiGetPropertyW");
    pEvalCondW fnEval = (pEvalCondW)GetProcAddress(m, "MsiEvaluateConditionW");
    pCloseH fnClose = (pCloseH)GetProcAddress(m, "MsiCloseHandle");
    CHECK(fnOpenDb && fnGetSum && fnSetSum && fnPersistSum && fnCommit &&
          fnOpenPkg && fnSetProp && fnGetProp && fnEval && fnClose, "msi_package exports resolved");
    if (fnOpenDb && fnGetSum && fnSetSum && fnPersistSum && fnCommit &&
        fnOpenPkg && fnSetProp && fnGetProp && fnEval && fnClose) {
        WCHAR tmpdir[MAX_PATH] = {0}, dbpath[MAX_PATH] = {0}, pkgref[64] = {0};
        GetTempPathW(MAX_PATH, tmpdir);
        _snwprintf(dbpath, MAX_PATH - 1, L"%sperf9_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
        ULONG db = 0, si = 0, pkg = 0;
        UINT r1 = fnOpenDb(dbpath, (LPCWSTR)(ULONG_PTR)4 /* MSIDBOPEN_CREATEDIRECT */, &db);
        CHECK(r1 == 0 && db != 0, "MsiOpenDatabaseW created (r=%u)", r1);
        if (r1 == 0 && db) {
            if (fnGetSum(db, NULL, 10, &si) == 0 && si) {
                fnSetSum(si, 1 /* CODEPAGE */, 2 /* VT_I2 */, 1252, NULL, NULL);
                fnSetSum(si, 2 /* TITLE */, 30 /* VT_LPSTR */, 0, NULL, "Perf9");
                fnSetSum(si, 7 /* TEMPLATE */, 30 /* VT_LPSTR */, 0, NULL, "Intel;1033");
                fnSetSum(si, 9 /* REVNUMBER */, 30 /* VT_LPSTR */, 0, NULL, "{9A000000-0000-0000-0000-000000000099}");
                fnSetSum(si, 14 /* PAGECOUNT */, 3 /* VT_I4 */, 200, NULL, NULL);
                fnSetSum(si, 15 /* WORDCOUNT */, 3 /* VT_I4 */, 2, NULL, NULL);
                fnPersistSum(si);
                fnClose(si);
            }
            fnCommit(db);
            _snwprintf(pkgref, 63, L"#%lu", (unsigned long)db);
            UINT r2 = 1, r3 = 1, r4 = 1;
            int cond = -1;
            WCHAR outbuf[32] = {0};
            DWORD outlen = 32;
            XMM_GUARD_BEGIN();
            r2 = fnOpenPkg(pkgref, &pkg);
            if (r2 == 0 && pkg) {
                r3 = fnSetProp(pkg, L"PERF9KEY", L"VAL42");
                r4 = fnGetProp(pkg, L"PERF9KEY", outbuf, &outlen);
                cond = fnEval(pkg, L"PERF9KEY=\"VAL42\"");
                fnClose(pkg);
            }
            XMM_GUARD_END("msi_package open/prop/eval");
            fnClose(db);
            CHECK(r2 == 0 && r3 == 0 && r4 == 0 && wcscmp(outbuf, L"VAL42") == 0 && cond == 1,
                  "msi_package prop/eval ok (r2=%u r3=%u r4=%u cond=%d)", r2, r3, r4, cond);
        }
        DeleteFileW(dbpath);
    }
    FreeLibrary(m);
}

/* 5. winsqlite3 */
static void test_winsqlite3(void)
{
    HMODULE m = LoadLibraryA("winsqlite3.dll");
    CHECK(m != NULL, "winsqlite3.dll loaded");
    if (!m) return;
    typedef int (WINAPI *pOpen)(const char *, void **);
    typedef int (WINAPI *pExec)(void *, const char *, void *, void *, char **);
    typedef int (WINAPI *pClose)(void *);
    pOpen fnOpen = (pOpen)GetProcAddress(m, "sqlite3_open");
    pExec fnExec = (pExec)GetProcAddress(m, "sqlite3_exec");
    pClose fnClose = (pClose)GetProcAddress(m, "sqlite3_close");
    CHECK(fnOpen && fnExec && fnClose, "winsqlite3 exports resolved");
    if (fnOpen && fnExec && fnClose) {
        void *db = NULL;
        int r1 = -1, r2 = -1, r3 = -1;
        XMM_GUARD_BEGIN();
        r1 = fnOpen(":memory:", &db);
        if (r1 == 0 && db) {
            r2 = fnExec(db, "CREATE TABLE t(x INT); INSERT INTO t VALUES(99); SELECT x FROM t;", NULL, NULL, NULL);
            r3 = fnClose(db);
        }
        XMM_GUARD_END("winsqlite3 open/exec/close");
        CHECK(r1 == 0 && r2 == 0 && r3 == 0, "winsqlite3 cycle ok (%d,%d,%d)", r1, r2, r3);
    }
    FreeLibrary(m);
}

/* 6. httpapi */
static void test_httpapi(void)
{
    HMODULE m = LoadLibraryA("httpapi.dll");
    CHECK(m != NULL, "httpapi.dll loaded");
    if (!m) return;
    typedef struct { USHORT maj, min; } HTTP_VER;
    typedef ULONG (WINAPI *pInit)(HTTP_VER, ULONG, void *);
    typedef ULONG (WINAPI *pTerm)(ULONG, void *);
    typedef ULONG (WINAPI *pCreateSS)(HTTP_VER, uint64_t *, ULONG);
    typedef ULONG (WINAPI *pCloseSS)(uint64_t);
    pInit fnInit = (pInit)GetProcAddress(m, "HttpInitialize");
    pTerm fnTerm = (pTerm)GetProcAddress(m, "HttpTerminate");
    pCreateSS fnCreate = (pCreateSS)GetProcAddress(m, "HttpCreateServerSession");
    pCloseSS fnClose = (pCloseSS)GetProcAddress(m, "HttpCloseServerSession");
    CHECK(fnInit && fnTerm && fnCreate && fnClose, "httpapi exports resolved");
    if (fnInit && fnTerm && fnCreate && fnClose) {
        HTTP_VER v2 = { 2, 0 };
        uint64_t sid = 0;
        ULONG r1 = 1, r2 = 1, r3 = 1, r4 = 1;
        XMM_GUARD_BEGIN();
        r1 = fnInit(v2, 3 /* SERVER | CONFIG */, NULL);
        if (r1 == 0) {
            r2 = fnCreate(v2, &sid, 0);
            if (r2 == 0 && sid) r3 = fnClose(sid);
            r4 = fnTerm(3, NULL);
        }
        XMM_GUARD_END("httpapi init/session/term");
        CHECK(r1 == 0 && r2 == 0 && sid != 0 && r3 == 0 && r4 == 0,
              "httpapi cycle ok (%lu,%lu,%lu,%lu)", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
    }
    FreeLibrary(m);
}

/* 7. msacm */
static void test_msacm(void)
{
    HMODULE m = LoadLibraryA("msacm32.dll");
    CHECK(m != NULL, "msacm32.dll loaded");
    if (!m) return;
    typedef UINT (WINAPI *pMetrics)(HANDLE, UINT, void *);
    typedef UINT (WINAPI *pOpen)(HANDLE *, HANDLE, const void *, const void *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT (WINAPI *pSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef UINT (WINAPI *pClose)(HANDLE, DWORD);
    pMetrics fnMet = (pMetrics)GetProcAddress(m, "acmMetrics");
    pOpen fnOpen = (pOpen)GetProcAddress(m, "acmStreamOpen");
    pSize fnSize = (pSize)GetProcAddress(m, "acmStreamSize");
    pClose fnClose = (pClose)GetProcAddress(m, "acmStreamClose");
    CHECK(fnMet && fnOpen && fnSize && fnClose, "msacm32 exports resolved");
    if (fnMet && fnOpen && fnSize && fnClose) {
        WAVEFORMATEX src = { 1, 1, 44100, 88200, 2, 16, 0 };
        WAVEFORMATEX dst = { 1, 2, 44100, 176400, 4, 16, 0 };
        DWORD drv_cnt = 0, out_sz = 0;
        HANDLE has = NULL;
        UINT r0 = 1, r1 = 1, r2 = 1, r3 = 1;
        XMM_GUARD_BEGIN();
        r0 = fnMet(NULL, 1 /* COUNT_DRIVERS */, &drv_cnt);
        r1 = fnOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0);
        if (r1 == 0 && has) {
            r2 = fnSize(has, 1024, &out_sz, 0);
            r3 = fnClose(has, 0);
        }
        XMM_GUARD_END("msacm metrics/stream cycle");
        CHECK(r0 == 0 && drv_cnt >= 1 && r1 == 0 && r2 == 0 && out_sz == 2048 && r3 == 0,
              "msacm cycle ok (%u,%lu,%u,%u,%lu,%u)", r0, (unsigned long)drv_cnt, r1, r2, (unsigned long)out_sz, r3);
    }
    FreeLibrary(m);
}

/* 8. crypt32 */
static void test_crypt32(void)
{
    HMODULE m = LoadLibraryA("crypt32.dll");
    CHECK(m != NULL, "crypt32.dll loaded");
    if (!m) return;
    typedef HANDLE (WINAPI *pOpen)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
    typedef HANDLE (WINAPI *pDup)(HANDLE);
    typedef const void *(WINAPI *pEnum)(HANDLE, const void *);
    typedef BOOL (WINAPI *pClose)(HANDLE, DWORD);
    pOpen fnOpen = (pOpen)GetProcAddress(m, "CertOpenStore");
    pDup fnDup = (pDup)GetProcAddress(m, "CertDuplicateStore");
    pEnum fnEnum = (pEnum)GetProcAddress(m, "CertEnumCertificatesInStore");
    pClose fnClose = (pClose)GetProcAddress(m, "CertCloseStore");
    CHECK(fnOpen && fnDup && fnEnum && fnClose, "crypt32 exports resolved");
    if (fnOpen && fnDup && fnEnum && fnClose) {
        HANDLE h1 = NULL, h2 = NULL;
        const void *ec = (const void *)1;
        BOOL c1 = FALSE, c2 = FALSE;
        XMM_GUARD_BEGIN();
        h1 = fnOpen((LPCSTR)(ULONG_PTR)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
        if (h1) {
            h2 = fnDup(h1);
            ec = fnEnum(h1, NULL);
            if (h2) c2 = fnClose(h2, 0);
            c1 = fnClose(h1, 0);
        }
        XMM_GUARD_END("crypt32 memory store cycle");
        CHECK(h1 && h2 == h1 && ec == NULL && c1 && c2, "crypt32 store cycle ok");
    }
    FreeLibrary(m);
}

/* 9. wintrust_cat */
static void test_wintrust_cat(void)
{
    HMODULE m = LoadLibraryA("wintrust.dll");
    CHECK(m != NULL, "wintrust.dll loaded");
    if (!m) return;
    typedef BOOL (WINAPI *pAcq)(HANDLE *, const GUID *, DWORD);
    typedef BOOL (WINAPI *pRel)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *pEnum)(HANDLE, BYTE *, DWORD, DWORD, HANDLE *);
    pAcq fnAcq = (pAcq)GetProcAddress(m, "CryptCATAdminAcquireContext");
    pRel fnRel = (pRel)GetProcAddress(m, "CryptCATAdminReleaseContext");
    pEnum fnEnum = (pEnum)GetProcAddress(m, "CryptCATAdminEnumCatalogFromHash");
    CHECK(fnAcq && fnRel && fnEnum, "wintrust_cat exports resolved");
    if (fnAcq && fnRel && fnEnum) {
        HANDLE cat = NULL, hit = (HANDLE)1;
        BYTE fake_hash[20] = { 1, 2, 3, 4 };
        BOOL ok1 = FALSE, ok2 = FALSE;
        XMM_GUARD_BEGIN();
        ok1 = fnAcq(&cat, NULL, 0);
        if (ok1 && cat) {
            hit = fnEnum(cat, fake_hash, sizeof(fake_hash), 0, NULL);
            ok2 = fnRel(cat, 0);
        }
        XMM_GUARD_END("wintrust_cat admin acquire/enum/release");
        CHECK(ok1 && cat && hit == NULL && ok2, "wintrust_cat cycle ok");
    }
    FreeLibrary(m);
}

/* 10. advapi32_ext */
static void test_advapi32_ext(void)
{
    HMODULE m = LoadLibraryA("advapi32.dll");
    CHECK(m != NULL, "advapi32.dll loaded");
    if (!m) return;
    typedef BOOL (WINAPI *pCreateLvl)(DWORD, DWORD, DWORD, HANDLE *, void *);
    typedef BOOL (WINAPI *pGetPol)(DWORD, DWORD, DWORD, void *, DWORD *, void *);
    typedef BOOL (WINAPI *pCloseLvl)(HANDLE);
    pCreateLvl fnCreate = (pCreateLvl)GetProcAddress(m, "SaferCreateLevel");
    pGetPol fnGetPol = (pGetPol)GetProcAddress(m, "SaferGetPolicyInformation");
    pCloseLvl fnClose = (pCloseLvl)GetProcAddress(m, "SaferCloseLevel");
    CHECK(fnCreate && fnGetPol && fnClose, "advapi32_ext Safer exports resolved");
    if (fnCreate && fnGetPol && fnClose) {
        HANDLE lvl = NULL;
        DWORD val = 0, req = 0;
        BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE;
        XMM_GUARD_BEGIN();
        ok1 = fnCreate(1 /* MACHINE */, 0x40000 /* FULLYTRUSTED */, 1 /* OPEN */, &lvl, NULL);
        ok2 = fnGetPol(1, 3 /* DefaultLevel */, sizeof(val), &val, &req, NULL);
        if (ok1 && lvl) ok3 = fnClose(lvl);
        XMM_GUARD_END("advapi32_ext Safer create/query/close");
        CHECK(ok1 && lvl && ok2 && req == sizeof(DWORD) && ok3, "advapi32_ext Safer ok");
    }
    FreeLibrary(m);
}

/* 11. samlib */
static void test_samlib(void)
{
    HMODULE m = LoadLibraryA("samlib.dll");
    CHECK(m != NULL, "samlib.dll loaded");
    if (!m) return;
    typedef LONG (WINAPI *pConnect)(void *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *pClose)(HANDLE);
    pConnect fnConn = (pConnect)GetProcAddress(m, "SamConnect");
    pClose fnClose = (pClose)GetProcAddress(m, "SamCloseHandle");
    CHECK(fnConn && fnClose, "samlib exports resolved");
    if (fnConn && fnClose) {
        HANDLE srv = NULL;
        LONG st1 = -1, st2 = -1;
        XMM_GUARD_BEGIN();
        st1 = fnConn(NULL, &srv, 0x000F003F /* SAM_SERVER_ALL_ACCESS */, NULL);
        if (st1 == 0 && srv) st2 = fnClose(srv);
        XMM_GUARD_END("samlib SamConnect/SamCloseHandle");
        CHECK(st1 == 0 && srv && st2 == 0, "samlib connect/close ok (st1=0x%lx st2=0x%lx)",
              (unsigned long)st1, (unsigned long)st2);
    }
    FreeLibrary(m);
}

/* 12. dstorage */
typedef struct IDStorageFactoryVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const void *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, const GUID *, void **);
    void    (WINAPI *SetDebugFlags)(void *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, UINT32);
} IDStorageFactoryVtbl_t;
typedef struct { const IDStorageFactoryVtbl_t *lpVtbl; } IDStorageFactory_t;

typedef struct IUnknownVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnknownVtbl_t;
typedef struct { const IUnknownVtbl_t *lpVtbl; } IUnknown_t;

static void test_dstorage(void)
{
    HMODULE m = LoadLibraryA("dstorage.dll");
    CHECK(m != NULL, "dstorage.dll loaded");
    if (!m) return;
    typedef HRESULT (WINAPI *pGetFactory)(const GUID *, void **);
    pGetFactory fnFac = (pGetFactory)GetProcAddress(m, "DStorageGetFactory");
    CHECK(fnFac != NULL, "DStorageGetFactory resolved");
    if (fnFac) {
        static const GUID kIID_Factory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
        static const GUID kIID_Status  = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
        IDStorageFactory_t *fac = NULL;
        IUnknown_t *sa = NULL;
        HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
        XMM_GUARD_BEGIN();
        hr1 = fnFac(&kIID_Factory, (void **)&fac);
        if (SUCCEEDED(hr1) && fac) {
            hr2 = fac->lpVtbl->SetStagingBufferSize(fac, 32u * 1024u * 1024u);
            hr3 = fac->lpVtbl->CreateStatusArray(fac, 4, "perf9", &kIID_Status, (void **)&sa);
            if (sa) sa->lpVtbl->Release(sa);
            fac->lpVtbl->Release(fac);
        }
        XMM_GUARD_END("dstorage factory/statusarray");
        CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && SUCCEEDED(hr3) && sa != NULL,
              "dstorage ok (0x%lx, 0x%lx, 0x%lx)", (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3);
    }
    FreeLibrary(m);
}

int main(void)
{
    test_wldap32();
    test_pdh();
    test_authz();
    test_msi_package();
    test_winsqlite3();
    test_httpapi();
    test_msacm();
    test_crypt32();
    test_wintrust_cat();
    test_advapi32_ext();
    test_samlib();
    test_dstorage();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF9_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF9_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
