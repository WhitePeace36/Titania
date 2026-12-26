/* Wave 859 regression test: x86 abi_delta stack balance + matrix host-crash & hang safety */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check(int cond, const char *name)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL: %s\n", name);
    }
}

#if defined(__i386__)
/* Call a stdcall function pointer with n 32-bit zero args and return exact bytes popped by callee. */
static int measure_stdcall_pop(FARPROC fn, int n)
{
    uint32_t popped = 0;
    __asm__ __volatile__(
        "movl %%esp, %%esi\n\t"
        "movl %2, %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "pushl $0\n\t"
        "decl %%ecx\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "movl %%esp, %%edi\n\t"
        "call *%1\n\t"
        "movl %%esp, %0\n\t"
        "subl %%edi, %0\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(popped)
        : "r"(fn), "r"(n)
        : "ecx", "edx", "esi", "edi", "memory", "cc"
    );
    return (int)popped;
}
#endif

static void check_abi(const char *dll, const char *sym, int nargs)
{
    HMODULE h = LoadLibraryA(dll);
    char label[128];
    snprintf(label, sizeof label, "load %s!%s", dll, sym);
    if (!h) { check(0, label); return; }
    FARPROC p = GetProcAddress(h, sym);
    if (!p) { check(0, label); return; }
#if defined(__i386__)
    int popped = measure_stdcall_pop(p, nargs);
    snprintf(label, sizeof label, "x86 abi %s!%s popped %d == %d", dll, sym, popped, nargs * 4);
    check(popped == nargs * 4, label);
#else
    (void)nargs;
    check(p != NULL, label);
#endif
}

static void test_abi_delta(void)
{
    check_abi("combase.dll", "InternalIrotGetObject", 5);
    check_abi("cryptext.dll", "CryptExtAddPFX", 4);
    check_abi("cryptext.dll", "CryptExtAddPFXW", 4);
    /* Win11 26100 & Wine iertutil.spec: 5 args (20 bytes) and 7 args (28 bytes) */
    check_abi("iertutil.dll", "PrivateCoInternetCombineIUri", 5);
    check_abi("iertutil.dll", "PrivateCoInternetParseIUri", 7);
    check_abi("mscat32.dll", "CryptCATCDFEnumMembersByCDFTag", 4);
    check_abi("olecli32.dll", "OleCreate", 8);
    check_abi("olecli32.dll", "OleCreateFromFile", 9);
    check_abi("shell32.dll", "FreeIconList", 2);
    check_abi("wintrust.dll", "TrustIsCertificateSelfSigned", 3);
    check_abi("wsock32.dll", "s_perror", 2);
}

static void test_shlwapi_shared(void)
{
    HMODULE h = LoadLibraryA("shlwapi.dll");
    check(h != NULL, "load shlwapi.dll");
    if (!h) return;
    typedef HANDLE (WINAPI *alloc_t)(const void *, DWORD, DWORD);
    typedef void *(WINAPI *lock_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *unlock_t)(void *);
    typedef BOOL (WINAPI *free_t)(HANDLE, DWORD);
    typedef void *(WINAPI *mstm_t)(const BYTE *, UINT);

    alloc_t pAlloc = (alloc_t)GetProcAddress(h, "SHAllocShared");
    lock_t pLock = (lock_t)GetProcAddress(h, "SHLockShared");
    unlock_t pUnlock = (unlock_t)GetProcAddress(h, "SHUnlockShared");
    free_t pFree = (free_t)GetProcAddress(h, "SHFreeShared");
    mstm_t pMemStm = (mstm_t)GetProcAddress(h, "SHCreateMemStream");

    check(pAlloc && pLock && pUnlock && pFree && pMemStm, "shlwapi exports");
    if (!pAlloc || !pLock || !pUnlock || !pFree || !pMemStm) return;

    /* Bad pointers must NOT unmap stack / recurse / crash */
    BYTE stack_buf[64];
    memset(stack_buf, 0xFF, sizeof stack_buf);
    check(pUnlock(NULL) == FALSE, "SHUnlockShared(NULL)");
    check(pUnlock(stack_buf) == FALSE, "SHUnlockShared(stack_buf)");
    check(pUnlock((void *)(uintptr_t)0xdeadbeefu) == FALSE, "SHUnlockShared(0xdeadbeef)");

    /* Valid roundtrip */
    DWORD pid = GetCurrentProcessId();
    const char msg[] = "wave859-shared";
    HANDLE sh = pAlloc(msg, (DWORD)sizeof msg, pid);
    check(sh != NULL, "SHAllocShared valid");
    if (sh) {
        void *v = pLock(sh, pid);
        check(v != NULL && memcmp(v, msg, sizeof msg) == 0, "SHLockShared valid");
        check(pUnlock(v) == TRUE, "SHUnlockShared valid");
        check(pUnlock(v) == FALSE, "SHUnlockShared double-unlock rejected");
        check(pFree(sh, pid) == TRUE, "SHFreeShared valid");
    }

    /* Huge SHCreateMemStream must fail fast */
    check(pMemStm(stack_buf, 0xFFFFFFFFu) == NULL, "SHCreateMemStream(0xFFFFFFFF)");
}

static void test_threadpool_safety(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    typedef void (WINAPI *v1_t)(void *);
    typedef void (WINAPI *cgm_t)(void *, BOOL, void *);
    typedef BOOL (WINAPI *dtq_t)(HANDLE);
    typedef BOOL (WINAPI *dtqe_t)(HANDLE, HANDLE);
    typedef BOOL (WINAPI *ctqt_t)(HANDLE, HANDLE, ULONG, ULONG);

    v1_t pClosePool = (v1_t)GetProcAddress(k, "CloseThreadpool");
    v1_t pCloseCG = (v1_t)GetProcAddress(k, "CloseThreadpoolCleanupGroup");
    cgm_t pCloseCGM = (cgm_t)GetProcAddress(k, "CloseThreadpoolCleanupGroupMembers");
    v1_t pCloseTimer = (v1_t)GetProcAddress(k, "CloseThreadpoolTimer");
    v1_t pCloseWait = (v1_t)GetProcAddress(k, "CloseThreadpoolWait");
    dtq_t pDelTQ = (dtq_t)GetProcAddress(k, "DeleteTimerQueue");
    dtqe_t pDelTQE = (dtqe_t)GetProcAddress(k, "DeleteTimerQueueEx");
    ctqt_t pChgTQT = (ctqt_t)GetProcAddress(k, "ChangeTimerQueueTimer");

    BYTE buf[64];
    memset(buf, 0xFF, sizeof buf);
    void *bad = (void *)(uintptr_t)0xdeadbeefu;

    if (pClosePool) { pClosePool(buf); pClosePool(bad); }
    if (pCloseCG) { pCloseCG(buf); pCloseCG(bad); }
    if (pCloseCGM) { pCloseCGM(buf, TRUE, NULL); pCloseCGM(bad, FALSE, NULL); }
    if (pCloseTimer) { pCloseTimer(buf); pCloseTimer(bad); }
    if (pCloseWait) { pCloseWait(buf); pCloseWait(bad); }
    if (pDelTQ) { check(pDelTQ(buf) == FALSE, "DeleteTimerQueue(buf)"); check(pDelTQ(bad) == FALSE, "DeleteTimerQueue(bad)"); }
    if (pDelTQE) { check(pDelTQE(buf, NULL) == FALSE, "DeleteTimerQueueEx(buf)"); }
    if (pChgTQT) { check(pChgTQT(buf, buf, 10, 10) == FALSE, "ChangeTimerQueueTimer(buf)"); }
    check(1, "threadpool bad handles survived without crash/hang");
}

static void test_gdiplus_safety(void)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    check(h != NULL, "load gdiplus.dll");
    if (!h) return;
    typedef int (WINAPI *del1_t)(void *);
    typedef int (WINAPI *clone_t)(void *, void **);
    typedef int (WINAPI *addpoly_t)(void *, const void *, int);

    del1_t pDelBrush = (del1_t)GetProcAddress(h, "GdipDeleteBrush");
    del1_t pDelCap = (del1_t)GetProcAddress(h, "GdipDeleteCustomLineCap");
    del1_t pDelCBmp = (del1_t)GetProcAddress(h, "GdipDeleteCachedBitmap");
    clone_t pCloneFam = (clone_t)GetProcAddress(h, "GdipCloneFontFamily");
    del1_t pCloseFig = (del1_t)GetProcAddress(h, "GdipClosePathFigure");
    del1_t pCloseFigs = (del1_t)GetProcAddress(h, "GdipClosePathFigures");
    addpoly_t pAddPolyI = (addpoly_t)GetProcAddress(h, "GdipAddPathPolygonI");

    BYTE buf[64];
    memset(buf, 0xFF, sizeof buf);
    void *bad = (void *)(uintptr_t)0xdeadbeefu;
    void *out = NULL;

    if (pDelBrush) check(pDelBrush(buf) != 0 && pDelBrush(bad) != 0, "GdipDeleteBrush(bad)");
    if (pDelCap) check(pDelCap(buf) != 0 && pDelCap(bad) != 0, "GdipDeleteCustomLineCap(bad)");
    if (pDelCBmp) check(pDelCBmp(buf) != 0 && pDelCBmp(bad) != 0, "GdipDeleteCachedBitmap(bad)");
    if (pCloneFam) check(pCloneFam(bad, &out) != 0, "GdipCloneFontFamily(bad)");
    if (pCloseFig) check(pCloseFig(buf) != 0, "GdipClosePathFigure(buf)");
    if (pCloseFigs) check(pCloseFigs(buf) != 0, "GdipClosePathFigures(buf)");
    if (pAddPolyI) check(pAddPolyI(buf, buf, 0x7FFFFFFF) != 0, "GdipAddPathPolygonI(bad, huge)");
}

static void test_usp10_safety(void)
{
    HMODULE h = LoadLibraryA("usp10.dll");
    check(h != NULL, "load usp10.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *alloc_t)(int, void **);
    typedef HRESULT (WINAPI *free_t)(void *);
    typedef HRESULT (WINAPI *fcache_t)(void **);
    typedef HRESULT (WINAPI *layout_t)(int, const BYTE *, int *, int *);

    alloc_t pAlloc = (alloc_t)GetProcAddress(h, "UspAllocCache");
    free_t pFree = (free_t)GetProcAddress(h, "UspFreeMem");
    fcache_t pFreeCache = (fcache_t)GetProcAddress(h, "ScriptFreeCache");
    layout_t pLayout = (layout_t)GetProcAddress(h, "ScriptLayout");

    BYTE buf[64];
    memset(buf, 0xFF, sizeof buf);
    void *bad_cache = (void *)(uintptr_t)0xdeadbeefu;

    if (pFree) {
        check(FAILED(pFree(NULL)), "UspFreeMem(NULL)");
        check(FAILED(pFree(buf)), "UspFreeMem(stack_buf)");
        check(FAILED(pFree((void *)(uintptr_t)0xdeadbeefu)), "UspFreeMem(0xdeadbeef)");
    }
    if (pAlloc && pFree) {
        void *mem = NULL;
        check(SUCCEEDED(pAlloc(64, &mem)) && mem != NULL, "UspAllocCache valid");
        check(SUCCEEDED(pFree(mem)), "UspFreeMem valid");
        check(FAILED(pFree(mem)), "UspFreeMem double-free rejected");
    }
    if (pFreeCache) {
        check(SUCCEEDED(pFreeCache(&bad_cache)), "ScriptFreeCache(bad_cache) safe");
        check(FAILED(pFreeCache((void **)(uintptr_t)0xdeadbeefu)), "ScriptFreeCache(unmapped)");
    }
    if (pLayout) {
        check(FAILED(pLayout(0x7FFFFFFF, buf, NULL, NULL)), "ScriptLayout(huge)");
    }
}

static void test_sqlite3_safety(void)
{
    HMODULE h = LoadLibraryA("winsqlite3.dll");
    check(h != NULL, "load winsqlite3.dll");
    if (!h) return;
    typedef void *(WINAPI *malloc_t)(int);
    typedef void *(WINAPI *realloc_t)(void *, int);
    typedef void *(WINAPI *realloc64_t)(void *, uint64_t);
    typedef void (WINAPI *free_t)(void *);
    typedef void (WINAPI *vfree_t)(void *);
    typedef void (WINAPI *menter_t)(void *);
    typedef int (WINAPI *stat64_t)(int, int64_t *, int64_t *, int);
    typedef int (WINAPI *wal_t)(void *, const char *);
    typedef void *(WINAPI *bk_t)(void *, const char *, void *, const char *);
    typedef int (WINAPI *vtab_t)(void *, const char *);

    malloc_t pMalloc = (malloc_t)GetProcAddress(h, "sqlite3_malloc");
    realloc_t pRealloc = (realloc_t)GetProcAddress(h, "sqlite3_realloc");
    realloc64_t pRealloc64 = (realloc64_t)GetProcAddress(h, "sqlite3_realloc64");
    free_t pFree = (free_t)GetProcAddress(h, "sqlite3_free");
    vfree_t pVFree = (vfree_t)GetProcAddress(h, "sqlite3_value_free");
    menter_t pMEnter = (menter_t)GetProcAddress(h, "sqlite3_mutex_enter");
    stat64_t pStat64 = (stat64_t)GetProcAddress(h, "sqlite3_status64");
    wal_t pWal = (wal_t)GetProcAddress(h, "sqlite3_wal_checkpoint");
    bk_t pBk = (bk_t)GetProcAddress(h, "sqlite3_backup_init");
    vtab_t pVtab = (vtab_t)GetProcAddress(h, "sqlite3_declare_vtab");

    BYTE buf[64];
    memset(buf, 0xFF, sizeof buf);
    if (pRealloc) check(pRealloc(buf, 32) == NULL, "sqlite3_realloc(stack_buf)");
    if (pRealloc64) check(pRealloc64(buf, 0xFFFFFFFFull) == NULL, "sqlite3_realloc64(stack_buf, huge)");
    if (pFree) { pFree(buf); pFree((void *)(uintptr_t)0xdeadbeefu); }
    if (pVFree) { pVFree(buf); pVFree((void *)(uintptr_t)0xdeadbeefu); }
    if (pMEnter) { pMEnter(buf); pMEnter((void *)(uintptr_t)0xdeadbeefu); }
    if (pStat64) check(pStat64(0x7FFFFFFF, NULL, NULL, 0) != 0, "sqlite3_status64(bad)");
    if (pWal) check(pWal(buf, "main") != 0, "sqlite3_wal_checkpoint(bad)");
    if (pBk) check(pBk(buf, "main", buf, "main") == NULL, "sqlite3_backup_init(bad)");
    if (pVtab) check(pVtab(buf, "CREATE TABLE t(x)") != 0, "sqlite3_declare_vtab(bad)");

    if (pMalloc && pRealloc && pFree) {
        void *p = pMalloc(32);
        check(p != NULL, "sqlite3_malloc valid");
        if (p) {
            memset(p, 0x5A, 32);
            void *p2 = pRealloc(p, 64);
            check(p2 != NULL && ((BYTE *)p2)[0] == 0x5A, "sqlite3_realloc valid");
            pFree(p2 ? p2 : p);
        }
    }

    /* sqlite3_win32_utf8_to_unicode -> sqlite3_msize -> sqlite3_free */
    typedef WCHAR *(WINAPI *u8tow_t)(const char *);
    typedef uint64_t (WINAPI *msize_t)(void *);
    typedef int (WINAPI *open_t)(const char *, void **);
    typedef int (WINAPI *close_t)(void *);
    typedef int (WINAPI *deser_t)(void *, const char *, unsigned char *, int64_t, int64_t, unsigned);
    typedef void (WINAPI *strapp_t)(void *, const char *, int);
    u8tow_t pU8toW = (u8tow_t)GetProcAddress(h, "sqlite3_win32_utf8_to_unicode");
    msize_t pMsize = (msize_t)GetProcAddress(h, "sqlite3_msize");
    open_t pOpen = (open_t)GetProcAddress(h, "sqlite3_open");
    close_t pClose = (close_t)GetProcAddress(h, "sqlite3_close");
    deser_t pDeser = (deser_t)GetProcAddress(h, "sqlite3_deserialize");
    strapp_t pStrApp = (strapp_t)GetProcAddress(h, "sqlite3_str_append");
    if (pU8toW && pMsize && pFree) {
        WCHAR *w = pU8toW("wave859");
        check(w != NULL && wcscmp(w, L"wave859") == 0, "sqlite3_win32_utf8_to_unicode valid");
        if (w) {
            check(pMsize(w) > 0, "sqlite3_msize on win32 converter alloc > 0");
            pFree(w);
        }
    }
    if (pOpen && pClose && pDeser) {
        void *db = NULL;
        check(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open(:memory:)");
        if (db) {
            check(pDeser(db, "main", buf, 0, 0, 1 /* SQLITE_DESERIALIZE_FREEONCLOSE */) == 21,
                  "sqlite3_deserialize(bad pData, FREEONCLOSE) -> SQLITE_MISUSE");
            check(pClose(db) == 0, "sqlite3_close valid");
            check(pClose(db) == 21, "sqlite3_close double-close -> SQLITE_MISUSE");
        }
    }
    if (pStrApp) {
        pStrApp(buf, "abc", 3);
        check(1, "sqlite3_str_append(bad str) safe");
    }
}

static void test_dns_rpc_etw_misc(void)
{
    /* DNS: invalid chars return 9560 immediately; valid DNS names & IP literals are NOT rejected as 9560 */
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    if (hdns) {
        typedef LONG (WINAPI *dqA_t)(const char *, WORD, DWORD, void *, void **, void **);
        typedef LONG (WINAPI *dqW_t)(const WCHAR *, WORD, DWORD, void *, void **, void **);
        typedef void (WINAPI *drlf_t)(void *, int);
        typedef void (WINAPI *dsf_t)(void *);
        dqA_t pDqA = (dqA_t)GetProcAddress(hdns, "DnsQuery_A");
        dqW_t pDqW = (dqW_t)GetProcAddress(hdns, "DnsQuery_W");
        drlf_t pDrlf = (drlf_t)GetProcAddress(hdns, "DnsRecordListFree");
        dsf_t pDsf = (dsf_t)GetProcAddress(hdns, "DnsServiceFreeInstance");
        void *rec = NULL;
        if (pDqA) {
            check(pDqA("bad!name", 1, 0, NULL, &rec, NULL) == 9560, "DnsQuery_A invalid char -> 9560");
            check(pDqA("_ldap._tcp.example.com", 33, 0x100 /* DNS_QUERY_NO_WIRE_QUERY */, NULL, &rec, NULL) != 9560,
                  "DnsQuery_A SRV underscore name != 9560");
            check(pDqA("my-host.example.com.", 1, 0x100, NULL, &rec, NULL) != 9560,
                  "DnsQuery_A hyphen + trailing dot != 9560");
            rec = NULL;
            LONG r4 = pDqA("127.0.0.1", 1, 0x100, NULL, &rec, NULL);
            check(r4 == 0 && rec != NULL, "DnsQuery_A IPv4 literal");
            if (rec && pDrlf) pDrlf(rec, 1);
            rec = NULL;
            LONG r6 = pDqA("::1", 28, 0x100, NULL, &rec, NULL);
            check(r6 == 0 && rec != NULL, "DnsQuery_A IPv6 literal");
            if (rec && pDrlf) pDrlf(rec, 1);
        }
        if (pDqW) check(pDqW(L"bad!name", 1, 0, NULL, &rec, NULL) == 9560, "DnsQuery_W invalid char -> 9560");
        BYTE buf[64];
        memset(buf, 0xFF, sizeof buf);
        if (pDsf) { pDsf(buf); pDsf((void *)(uintptr_t)0xdeadbeefu); check(1, "DnsServiceFreeInstance(bad) safe"); }
    }

    /* RPC: NDRSContextMarshall & I_UuidCreate & RpcErrorSaveErrorInfo */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    if (hrpc) {
        typedef void (WINAPI *scm_t)(void *, void *, void *);
        typedef LONG (WINAPI *iu_t)(GUID *);
        typedef LONG (WINAPI *rse_t)(void *, void **, SIZE_T *);
        scm_t pScm = (scm_t)GetProcAddress(hrpc, "NDRSContextMarshall");
        iu_t pIu = (iu_t)GetProcAddress(hrpc, "I_UuidCreate");
        rse_t pRse = (rse_t)GetProcAddress(hrpc, "RpcErrorSaveErrorInfo");
        BYTE buf[64], wire[20];
        memset(buf, 0xFF, sizeof buf);
        if (pScm) { pScm(buf, wire, NULL); check(1, "NDRSContextMarshall(bad sctx) safe"); }
        if (pIu) {
            GUID g = {0};
            check(pIu((GUID *)(uintptr_t)0xdeadbeefu) != 0, "I_UuidCreate(bad) fails without lock hang");
            LONG r = pIu(&g);
            check(r == 0 || r == 1824, "I_UuidCreate(valid) succeeds after bad call");
        }
        if (pRse) {
            check(pRse((void *)(uintptr_t)0xdeadbeefu, NULL, NULL) != 0, "RpcErrorSaveErrorInfo(bad)");
        }
    }

    /* ETW: EventRegister / SetTraceCallback with unmapped pointers must not poison lock */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef ULONG (WINAPI *er_t)(const GUID *, void *, void *, ULONGLONG *);
        typedef ULONG (WINAPI *eu_t)(ULONGLONG);
        er_t pEr = (er_t)GetProcAddress(hadv, "EventRegister");
        eu_t pEu = (eu_t)GetProcAddress(hadv, "EventUnregister");
        if (pEr && pEu) {
            ULONGLONG hreg = 0;
            GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            check(pEr((const GUID *)(uintptr_t)0xdeadbeefu, NULL, NULL, &hreg) != 0, "EventRegister(bad guid)");
            check(pEr(&g, NULL, NULL, (ULONGLONG *)(uintptr_t)0xdeadbeefu) != 0, "EventRegister(bad out)");
            check(pEr(&g, NULL, NULL, &hreg) == 0 && hreg != 0, "EventRegister(valid) works after bad calls");
            pEu(hreg);
        }
    }
}

static void test_huge_sizes(void)
{
    BYTE buf[64];
    memset(buf, 'A', sizeof buf);
    buf[63] = 0;

    HMODULE hads = LoadLibraryA("activeds.dll");
    if (hads) {
        typedef void *(WINAPI *a_t)(DWORD);
        typedef BOOL (WINAPI *f_t)(void *);
        a_t pA = (a_t)GetProcAddress(hads, "AllocADsMem");
        f_t pF = (f_t)GetProcAddress(hads, "FreeADsMem");
        if (pA) {
            void *p = pA(0xFFFFFFFFu);
#if defined(_WIN64)
            if (p && pF) pF(p);
            check(1, "AllocADsMem(0xFFFFFFFF) safe on x64");
#else
            check(p == NULL, "AllocADsMem(0xFFFFFFFF)");
#endif
        }
    }

    HMODULE hcr = LoadLibraryA("crypt32.dll");
    if (hcr) {
        typedef BOOL (WINAPI *csb_t)(const char *, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
        csb_t pCsb = (csb_t)GetProcAddress(hcr, "CryptStringToBinaryA");
        DWORD cb = 0;
        if (pCsb) check(pCsb((const char *)buf, 0xFFFFFFFFu, 1, NULL, &cb, NULL, NULL) == FALSE, "CryptStringToBinaryA(0xFFFFFFFF)");
    }

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    if (hdbg) {
        typedef DWORD (WINAPI *udw_t)(const WCHAR *, WCHAR *, DWORD, DWORD);
        udw_t pUdw = (udw_t)GetProcAddress(hdbg, "UnDecorateSymbolNameW");
        WCHAR wout[32] = {0};
        if (pUdw) { pUdw(L"foo", wout, 0xFFFFFFFFu, 0); check(wout[0] == L'f', "UnDecorateSymbolNameW(0xFFFFFFFF) fast"); }
    }

    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        typedef HANDLE (WINAPI *imcc_t)(DWORD);
        typedef HANDLE (WINAPI *imccf_t)(HANDLE);
        imcc_t pImcc = (imcc_t)GetProcAddress(himm, "ImmCreateIMCC");
        imccf_t pImccF = (imccf_t)GetProcAddress(himm, "ImmDestroyIMCC");
        if (pImcc) {
            HANDLE h = pImcc(0xFFFFFFFFu);
#if defined(_WIN64)
            if (h) check(pImccF && pImccF(h) == NULL, "ImmDestroyIMCC(0xFFFFFFFF)");
            else check(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "ImmCreateIMCC(0xFFFFFFFF) OOM");
#else
            check(h == NULL, "ImmCreateIMCC(0xFFFFFFFF)");
#endif
        }
    }

    HMODULE hdmo = LoadLibraryA("msdmo.dll");
    if (hdmo) {
        typedef HRESULT (WINAPI *mo_t)(void **, DWORD);
        typedef HRESULT (WINAPI *mod_t)(void *);
        mo_t pMo = (mo_t)GetProcAddress(hdmo, "MoCreateMediaType");
        mod_t pMod = (mod_t)GetProcAddress(hdmo, "MoDeleteMediaType");
        void *mt = NULL;
        if (pMo) {
            HRESULT hr = pMo(&mt, 0xFFFFFFFFu);
#if defined(_WIN64)
            if (SUCCEEDED(hr) && mt && pMod) pMod(mt);
            check(1, "MoCreateMediaType(0xFFFFFFFF) safe on x64");
#else
            check(FAILED(hr), "MoCreateMediaType(0xFFFFFFFF)");
#endif
        }
    }

    HMODULE hnet = LoadLibraryA("netapi32.dll");
    if (hnet) {
        typedef DWORD (WINAPI *nba_t)(DWORD, void **);
        typedef DWORD (WINAPI *nbf_t)(void *);
        nba_t pNba = (nba_t)GetProcAddress(hnet, "NetApiBufferAllocate");
        nbf_t pNbf = (nbf_t)GetProcAddress(hnet, "NetApiBufferFree");
        void *p = NULL;
        if (pNba) {
            DWORD r = pNba(0xFFFFFFFFu, &p);
#if defined(_WIN64)
            check((r == 0 && p != NULL) || (r == ERROR_NOT_ENOUGH_MEMORY && p == NULL),
                  "NetApiBufferAllocate(0xFFFFFFFF) x64");
            if (r == 0 && p && pNbf) check(pNbf(p) == 0, "NetApiBufferFree(0xFFFFFFFF)");
#else
            check(r != 0, "NetApiBufferAllocate(0xFFFFFFFF)");
#endif
        }
    }

    HMODULE hnorm = LoadLibraryA("normaliz.dll");
    if (hnorm) {
        typedef int (WINAPI *idn_t)(DWORD, const WCHAR *, int, WCHAR *, int);
        idn_t pIdn = (idn_t)GetProcAddress(hnorm, "IdnToAscii");
        WCHAR wout[32];
        if (pIdn) check(pIdn(0, L"a", 0x7FFFFFFF, wout, 32) == 0, "IdnToAscii(0x7FFFFFFF)");
    }

    {
        WCHAR wout[32] = {0};
        check(FoldStringW(0x80 /* MAP_FOLDDIGITS */, L"123", 0x7FFFFFFF, wout, 32) == 0, "FoldStringW(0x7FFFFFFF)");
        check(FoldStringW(0x80, L"\xFF11\xFF12", -1, wout, 32) == 3 && wcscmp(wout, L"12") == 0, "FoldStringW valid");
    }

    HMODULE hoau = LoadLibraryA("oleaut32.dll");
    if (hoau) {
        typedef HRESULT (WINAPI *ocpf_t)(HANDLE, UINT, UINT, const WCHAR *, ULONG, void **, ULONG, GUID *, LCID, DWORD, void *);
        ocpf_t pOcpf = (ocpf_t)GetProcAddress(hoau, "OleCreatePropertyFrame");
        GUID g = {0};
        if (pOcpf) check(FAILED(pOcpf(NULL, 0, 0, L"t", 0, NULL, 0xFFFFFFFFu, &g, 0, 0, NULL)), "OleCreatePropertyFrame(0xFFFFFFFF pages)");
    }

    HMODULE hsh32 = LoadLibraryA("shell32.dll");
    if (hsh32) {
        typedef BOOL (WINAPI *gfnb_t)(HWND, WCHAR *, UINT, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
        gfnb_t pGfnb = (gfnb_t)GetProcAddress(hsh32, "GetFileNameFromBrowse");
        WCHAR path[32] = {0};
        if (pGfnb) check(pGfnb((HWND)(uintptr_t)0xdeadbeefu, path, 32, NULL, NULL, NULL, NULL) == FALSE, "GetFileNameFromBrowse(bad hwnd)");
    }

    HMODULE hinet = LoadLibraryA("wininet.dll");
    if (hinet) {
        typedef BOOL (WINAPI *harh_t)(HANDLE, const char *, DWORD, DWORD);
        harh_t pHarh = (harh_t)GetProcAddress(hinet, "HttpAddRequestHeadersA");
        if (pHarh) check(pHarh((HANDLE)(uintptr_t)0xdeadbeefu, "X: 1", 0x7FFFFFFFu, 0) == FALSE, "HttpAddRequestHeadersA(bad handle, huge)");
    }

    HMODULE hspl = LoadLibraryA("spoolss.dll");
    if (hspl) {
        typedef void *(WINAPI *spl_t)(DWORD);
        typedef BOOL (WINAPI *splf_t)(void *);
        spl_t pSpl = (spl_t)GetProcAddress(hspl, "DllAllocSplMem");
        splf_t pSplf = (splf_t)GetProcAddress(hspl, "DllFreeSplMem");
        if (pSpl) {
            void *p = pSpl(0xFFFFFFFFu);
#if defined(_WIN64)
            if (p && pSplf) pSplf(p);
            check(1, "DllAllocSplMem(0xFFFFFFFF) safe on x64");
#else
            check(p == NULL, "DllAllocSplMem(0xFFFFFFFF)");
#endif
        }
    }

    HMODULE hwlan = LoadLibraryA("wlanapi.dll");
    if (hwlan) {
        typedef void *(WINAPI *wl_t)(DWORD);
        typedef void (WINAPI *wlf_t)(void *);
        wl_t pWl = (wl_t)GetProcAddress(hwlan, "WlanAllocateMemory");
        wlf_t pWlf = (wlf_t)GetProcAddress(hwlan, "WlanFreeMemory");
        if (pWl) {
            void *p = pWl(0xFFFFFFFFu);
#if defined(_WIN64)
            if (p && pWlf) pWlf(p);
            check(1, "WlanAllocateMemory(0xFFFFFFFF) safe on x64");
#else
            check(p == NULL, "WlanAllocateMemory(0xFFFFFFFF)");
#endif
        }
    }
}

int main(void)
{
    test_abi_delta();
    test_shlwapi_shared();
    test_threadpool_safety();
    test_gdiplus_safety();
    test_usp10_safety();
    test_sqlite3_safety();
    test_dns_rpc_etw_misc();
    test_huge_sizes();

    printf("wave_859: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_859 OK\n");
        return 0;
    }
    return 1;
}
