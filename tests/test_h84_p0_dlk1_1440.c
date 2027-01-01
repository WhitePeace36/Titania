/*
 * Regression tests for Bug Hunt 84 Wave 1 Part 1 (w1440-h84-p0-dlk1):
 *   - H84-DLK-01 (P0): completing.h tt_completing::wait & hid.cpp HidCompleting::wait destroy UnwindUndo off-lock
 *   - H84-DLK-02 / H84-DLK-18 (P0/P3): dcomp.cpp compose_with UnwindUndo/ChainGuard scope + OOM fallback; H84-PRF-06 SysvLock
 *   - H84-DLK-03 (P0): httpapi.cpp maybe_stop_io_thread_locked UnwindUndo constructed/destroyed off g_mu
 *   - H84-DLK-04 / H84-PRF-05 (P0/P1): process_thread.cpp terminate_thread -> rundown_terminated skips UnwindUndo under NoSuspend + SysvScopedLock
 *   - H84-DLK-09 (P0): ole32_propset.cpp off-CallLock save/load/reverted + ole32_storage.cpp LockBytesBacking reusable stages (zero UnwindUndo under Doc::lock)
 *   - H84-DLK-13 / H84-DLK-16 (P1/P2): file_lock.cpp fill_small/tt_session_page & shobj.cpp tt_shobj_promote mmap_unflocked
 *   - H84-DLK-14 (P1): cabinet.cpp FCIAddFile & crypt_asn1.cpp CryptEncode/DecodeObjectEx no plain std::string live across AppCall
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_jb[5];
static volatile int g_jump_armed = 0;

static __attribute__((noinline)) int run_with_bare_jump(void (*fn)(void *), void *arg)
{
    if (!__builtin_setjmp(g_jb)) {
        fn(arg);
        g_jump_armed = 0;
        return 0;
    }
    g_jump_armed = 0;
    return 1;
}

static BOOL CALLBACK enum_jump_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return FALSE;
}

static void call_enum_windows(void *arg)
{
    (void)arg;
    EnumWindows(enum_jump_cb, 0);
}

static void leave_stale_undo(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
    g_jump_armed = 1;
    (void)run_with_bare_jump(call_enum_windows, NULL);
    if (hw) DestroyWindow(hw);
}

/* =========================================================================
 * 1. H84-DLK-01: completing.h async pipe completion + CancelIoEx after stale undo
 * ========================================================================= */
typedef struct {
    HANDLE pipe_cli;
    volatile LONG stop;
} PipeChurnCtx;

static DWORD WINAPI pipe_churn_thread(void *arg)
{
    PipeChurnCtx *ctx = (PipeChurnCtx *)arg;
    unsigned char buf[64];
    memset(buf, 0x5A, sizeof(buf));
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        DWORD wr = 0;
        WriteFile(ctx->pipe_cli, buf, 16, &wr, NULL);
        Sleep(1);
    }
    return 0;
}

static void test_completing_pipe(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_h84_dlk1_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE srv = CreateNamedPipeW(pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ovc = {0};
    ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = ConnectNamedPipe(srv, &ovc);
    DWORD ce = ok ? 0 : GetLastError();
    CHECK(ok || ce == ERROR_IO_PENDING || ce == ERROR_PIPE_CONNECTED, "ConnectNamedPipe err=%lu", (unsigned long)ce);

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client failed err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(ovc.hEvent); CloseHandle(srv); return; }

    if (!ok && ce == ERROR_IO_PENDING) {
        DWORD tr = 0;
        CHECK(GetOverlappedResult(srv, &ovc, &tr, TRUE), "ConnectNamedPipe GetOverlappedResult failed");
    }

    PipeChurnCtx ctx = { cli, 0 };
    HANDLE th = CreateThread(NULL, 0, pipe_churn_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread pipe_churn failed");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    unsigned char rbuf[64];
    for (int i = 0; i < 30; i++) {
        ResetEvent(ev);
        OVERLAPPED ov = {0};
        ov.hEvent = ev;
        DWORD got = 0;
        BOOL r = ReadFile(srv, rbuf, sizeof(rbuf), &got, &ov);
        if (!r && GetLastError() == ERROR_IO_PENDING) {
            leave_stale_undo();
            CancelIoEx(srv, &ov);
            DWORD tr = 0;
            GetOverlappedResult(srv, &ov, &tr, TRUE);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "pipe_churn_thread timed out");
        CloseHandle(th);
    }
    leave_stale_undo();
    CloseHandle(ev);
    CloseHandle(ovc.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* =========================================================================
 * 2. H84-DLK-03: httpapi maybe_stop_io_thread_locked after stale undo
 * ========================================================================= */
typedef struct { USHORT major, minor; } HTTPAPI_VER_T;
typedef ULONG (WINAPI *PFN_HttpInitialize)(HTTPAPI_VER_T, ULONG, void *);
typedef ULONG (WINAPI *PFN_HttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *PFN_HttpCreateServerSession)(HTTPAPI_VER_T, uint64_t *, ULONG);
typedef ULONG (WINAPI *PFN_HttpCloseServerSession)(uint64_t);
typedef ULONG (WINAPI *PFN_HttpCreateUrlGroup)(uint64_t, uint64_t *, ULONG);
typedef ULONG (WINAPI *PFN_HttpCloseUrlGroup)(uint64_t);
typedef ULONG (WINAPI *PFN_HttpAddUrlToUrlGroup)(uint64_t, const WCHAR *, uint64_t, ULONG);
typedef ULONG (WINAPI *PFN_HttpRemoveUrlFromUrlGroup)(uint64_t, const WCHAR *, ULONG);
typedef ULONG (WINAPI *PFN_HttpCreateRequestQueue)(HTTPAPI_VER_T, const WCHAR *, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *PFN_HttpCloseRequestQueue)(HANDLE);

static void test_httpapi_stop_thread(void)
{
    HMODULE hm = LoadLibraryA("httpapi.dll");
    CHECK(hm != NULL, "LoadLibraryA(httpapi.dll) failed");
    if (!hm) return;
    PFN_HttpInitialize pInit = (PFN_HttpInitialize)(void *)GetProcAddress(hm, "HttpInitialize");
    PFN_HttpTerminate pTerm = (PFN_HttpTerminate)(void *)GetProcAddress(hm, "HttpTerminate");
    PFN_HttpCreateServerSession pCreateSess = (PFN_HttpCreateServerSession)(void *)GetProcAddress(hm, "HttpCreateServerSession");
    PFN_HttpCloseServerSession pCloseSess = (PFN_HttpCloseServerSession)(void *)GetProcAddress(hm, "HttpCloseServerSession");
    PFN_HttpCreateUrlGroup pCreateGrp = (PFN_HttpCreateUrlGroup)(void *)GetProcAddress(hm, "HttpCreateUrlGroup");
    PFN_HttpCloseUrlGroup pCloseGrp = (PFN_HttpCloseUrlGroup)(void *)GetProcAddress(hm, "HttpCloseUrlGroup");
    PFN_HttpAddUrlToUrlGroup pAddUrl = (PFN_HttpAddUrlToUrlGroup)(void *)GetProcAddress(hm, "HttpAddUrlToUrlGroup");
    PFN_HttpRemoveUrlFromUrlGroup pRemUrl = (PFN_HttpRemoveUrlFromUrlGroup)(void *)GetProcAddress(hm, "HttpRemoveUrlFromUrlGroup");
    PFN_HttpCreateRequestQueue pCreateQ = (PFN_HttpCreateRequestQueue)(void *)GetProcAddress(hm, "HttpCreateRequestQueue");
    PFN_HttpCloseRequestQueue pCloseQ = (PFN_HttpCloseRequestQueue)(void *)GetProcAddress(hm, "HttpCloseRequestQueue");
    CHECK(pInit && pTerm && pCreateSess && pCloseSess && pCreateGrp && pCloseGrp && pAddUrl && pRemUrl && pCreateQ && pCloseQ,
          "httpapi exports missing");
    if (!pInit || !pTerm || !pCreateSess || !pCloseSess || !pCreateGrp || !pCloseGrp || !pAddUrl || !pRemUrl || !pCreateQ || !pCloseQ) {
        FreeLibrary(hm);
        return;
    }

    HTTPAPI_VER_T ver = { 2, 0 };
    for (int round = 0; round < 3; round++) {
        ULONG rc = pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
        CHECK(rc == NO_ERROR, "HttpInitialize round %d rc=%lu", round, (unsigned long)rc);
        uint64_t sid = 0, gid = 0;
        HANDLE qh = NULL;
        CHECK(pCreateSess(ver, &sid, 0) == NO_ERROR && sid != 0, "HttpCreateServerSession failed");
        CHECK(pCreateGrp(sid, &gid, 0) == NO_ERROR && gid != 0, "HttpCreateUrlGroup failed");
        CHECK(pCreateQ(ver, NULL, NULL, 0, &qh) == NO_ERROR && qh != NULL, "HttpCreateRequestQueue failed");

        /* Bind a localhost port so io_thread actually spawns and runs before teardown. */
        WCHAR url[128];
        unsigned port = 43210u + (unsigned)(GetCurrentProcessId() % 1000u) + (unsigned)round;
        swprintf(url, 128, L"http://127.0.0.1:%u/h84_%d/", port, round);
        ULONG arc = pAddUrl(gid, url, 1, 0);
        if (arc == NO_ERROR) {
            leave_stale_undo();
            CHECK(pRemUrl(gid, url, 0) == NO_ERROR, "HttpRemoveUrlFromUrlGroup failed");
        }
        leave_stale_undo();
        CHECK(pCloseGrp(gid) == NO_ERROR, "HttpCloseUrlGroup failed");
        CHECK(pCloseSess(sid) == NO_ERROR, "HttpCloseServerSession failed");
        CHECK(pCloseQ(qh) == NO_ERROR, "HttpCloseRequestQueue failed");
        /* Now g_server_init_count drops 1 -> 0 with queues/listeners empty -> stops & joins io_thread! */
        leave_stale_undo();
        CHECK(pTerm(1, NULL) == NO_ERROR, "HttpTerminate round %d failed", round);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 3. H84-DLK-04 + H84-PRF-05: TerminateThread rundown under NoSuspend + priority/desc/affinity SysvScopedLock
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_SetThreadDescription)(HANDLE, PCWSTR);
typedef HRESULT (WINAPI *PFN_GetThreadDescription)(HANDLE, PWSTR *);

static DWORD WINAPI victim_sleep_thread(void *arg)
{
    HANDLE ready = (HANDLE)arg;
    SetEvent(ready);
    for (;;) Sleep(500);
    return 0;
}

static void test_terminate_thread_and_sysv_locks(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_SetThreadDescription pSetDesc = (PFN_SetThreadDescription)(void *)GetProcAddress(k32, "SetThreadDescription");
    PFN_GetThreadDescription pGetDesc = (PFN_GetThreadDescription)(void *)GetProcAddress(k32, "GetThreadDescription");

    for (int i = 0; i < 6; i++) {
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, victim_sleep_thread, ready, 0, NULL);
        CHECK(th != NULL, "CreateThread victim %d failed", i);
        if (!th) { CloseHandle(ready); continue; }
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "victim %d ready timeout", i);
        CloseHandle(ready);

        /* Exercise process_thread.cpp SysvScopedLock / SysvScopedRdLock / SysvScopedWrLock paths. */
        CHECK(SetThreadPriority(th, THREAD_PRIORITY_ABOVE_NORMAL), "SetThreadPriority failed");
        CHECK(GetThreadPriority(th) == THREAD_PRIORITY_ABOVE_NORMAL, "GetThreadPriority mismatch");
        BOOL boost = FALSE;
        CHECK(SetThreadPriorityBoost(th, TRUE), "SetThreadPriorityBoost failed");
        CHECK(GetThreadPriorityBoost(th, &boost) && boost == TRUE, "GetThreadPriorityBoost mismatch");
        DWORD_PTR proc_mask = 0, sys_mask = 0;
        if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask) {
            DWORD_PTR prev = SetThreadAffinityMask(th, proc_mask);
            CHECK(prev != 0, "SetThreadAffinityMask failed");
        }
        if (pSetDesc && pGetDesc) {
            CHECK(SUCCEEDED(pSetDesc(th, L"h84_victim")), "SetThreadDescription failed");
            PWSTR out = NULL;
            CHECK(SUCCEEDED(pGetDesc(th, &out)) && out && wcscmp(out, L"h84_victim") == 0, "GetThreadDescription mismatch");
            if (out) LocalFree(out);
        }

        /* Leave stale undo on caller thread before TerminateThread -> rundown_terminated! */
        leave_stale_undo();
        DWORD code = 0x1440u + (DWORD)i;
        CHECK(TerminateThread(th, code), "TerminateThread %d failed", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated thread %d wait timeout", i);
        DWORD got = 0;
        CHECK(GetExitCodeThread(th, &got) && got == code, "exit code mismatch got=%#lx want=%#lx",
              (unsigned long)got, (unsigned long)code);
        CloseHandle(th);
    }
}

/* =========================================================================
 * 4. H84-DLK-09: ole32_storage LockBytesBacking (foreign ILockBytes) + ole32_propset PropStg
 * ========================================================================= */
static jmp_buf g_seh_jb;

typedef struct {
    ILockBytes iface;
    LONG refs;
    uint8_t *data;
    size_t len, cap;
    int unwind_on_read;
    int reads, writes, stats;
} MemLockBytes;

static HRESULT WINAPI mlb_qi(ILockBytes *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ILockBytes)) {
        *out = This;
        InterlockedIncrement(&((MemLockBytes *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mlb_addref(ILockBytes *This) { return (ULONG)InterlockedIncrement(&((MemLockBytes *)This)->refs); }
static ULONG WINAPI mlb_release(ILockBytes *This)
{
    MemLockBytes *m = (MemLockBytes *)This;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) { free(m->data); free(m); }
    return (ULONG)r;
}
static HRESULT WINAPI mlb_read_at(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemLockBytes *m = (MemLockBytes *)This;
    m->reads++;
    if (m->unwind_on_read) {
        m->unwind_on_read = 0;
        longjmp(g_seh_jb, 1);
    }
    if (pcbRead) *pcbRead = 0;
    if (off.QuadPart >= m->len) return S_OK;
    size_t avail = m->len - (size_t)off.QuadPart;
    ULONG take = cb < avail ? cb : (ULONG)avail;
    if (take) memcpy(pv, m->data + (size_t)off.QuadPart, take);
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI mlb_write_at(ILockBytes *This, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemLockBytes *m = (MemLockBytes *)This;
    m->writes++;
    size_t end = (size_t)off.QuadPart + (size_t)cb;
    if (end > m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 4096;
        while (ncap < end) ncap *= 2;
        uint8_t *nd = (uint8_t *)realloc(m->data, ncap);
        if (!nd) return STG_E_MEDIUMFULL;
        memset(nd + m->cap, 0, ncap - m->cap);
        m->data = nd;
        m->cap = ncap;
    }
    if (cb) memcpy(m->data + (size_t)off.QuadPart, pv, cb);
    if (end > m->len) m->len = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *This) { (void)This; return S_OK; }
static HRESULT WINAPI mlb_set_size(ILockBytes *This, ULARGE_INTEGER cb)
{
    MemLockBytes *m = (MemLockBytes *)This;
    size_t nlen = (size_t)cb.QuadPart;
    if (nlen > m->cap) {
        uint8_t *nd = (uint8_t *)realloc(m->data, nlen);
        if (!nd) return STG_E_MEDIUMFULL;
        memset(nd + m->cap, 0, nlen - m->cap);
        m->data = nd;
        m->cap = nlen;
    }
    m->len = nlen;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)This; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)This; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *This, STATSTG *ps, DWORD flags)
{
    MemLockBytes *m = (MemLockBytes *)This;
    (void)flags;
    m->stats++;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = m->len;
    ps->grfLocksSupported = LOCK_EXCLUSIVE;
    return S_OK;
}

static ILockBytesVtbl g_mlb_vtbl = {
    mlb_qi, mlb_addref, mlb_release,
    mlb_read_at, mlb_write_at, mlb_flush, mlb_set_size,
    mlb_lock, mlb_unlock, mlb_stat
};

static void read_stream_seh_helper(IStream *stm)
{
    LARGE_INTEGER z = {{0, 0}};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    unsigned char buf[128];
    ULONG got = 0;
    IStream_Read(stm, buf, sizeof(buf), &got);
}

typedef struct {
    IPropertyStorage *pstg;
    DWORD base;
} PropRaceArg;

static DWORD WINAPI prop_race_worker(void *arg)
{
    PropRaceArg *a = (PropRaceArg *)arg;
    PROPSPEC ps = {0}; ps.ulKind = PRSPEC_PROPID; ps.propid = 2;
    for (DWORD i = 0; i < 20; i++) {
        PROPVARIANT pv = {0}; pv.vt = VT_UI4; pv.ulVal = a->base + i;
        HRESULT hr = IPropertyStorage_WriteMultiple(a->pstg, 1, &ps, &pv, 2);
        CHECK(SUCCEEDED(hr), "concurrent WriteMultiple hr=%#lx", (unsigned long)hr);
        hr = IPropertyStorage_Commit(a->pstg, STGC_DEFAULT);
        CHECK(SUCCEEDED(hr), "concurrent Commit hr=%#lx", (unsigned long)hr);
        if ((i & 3u) == 3u) {
            hr = IPropertyStorage_Revert(a->pstg);
            CHECK(SUCCEEDED(hr), "concurrent Revert hr=%#lx", (unsigned long)hr);
        }
    }
    return 0;
}

static void test_ole32_storage_and_propset(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll) failed");
    if (!ole) return;
    typedef HRESULT (WINAPI *PFN_CoInit)(void *, DWORD);
    typedef void (WINAPI *PFN_CoUninit)(void);
    typedef HRESULT (WINAPI *PFN_CreateDocLB)(ILockBytes *, DWORD, DWORD, IStorage **);
    typedef HRESULT (WINAPI *PFN_OpenDocLB)(ILockBytes *, IStorage *, DWORD, SNB, DWORD, IStorage **);
    typedef HRESULT (WINAPI *PFN_CreatePropStg)(IUnknown *, REFFMTID, const CLSID *, DWORD, DWORD, IPropertyStorage **);
    PFN_CoInit pCoInit = (PFN_CoInit)(void *)GetProcAddress(ole, "CoInitializeEx");
    PFN_CoUninit pCoUninit = (PFN_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    PFN_CreateDocLB pCreateLB = (PFN_CreateDocLB)(void *)GetProcAddress(ole, "StgCreateDocfileOnILockBytes");
    PFN_OpenDocLB pOpenLB = (PFN_OpenDocLB)(void *)GetProcAddress(ole, "StgOpenStorageOnILockBytes");
    PFN_CreatePropStg pCreateProp = (PFN_CreatePropStg)(void *)GetProcAddress(ole, "StgCreatePropStg");
    CHECK(pCoInit && pCoUninit && pCreateLB && pOpenLB && pCreateProp, "ole32 exports missing");
    if (!pCoInit || !pCoUninit || !pCreateLB || !pOpenLB || !pCreateProp) { FreeLibrary(ole); return; }

    HRESULT cohr = pCoInit(NULL, COINIT_MULTITHREADED);

    MemLockBytes *mlb = (MemLockBytes *)calloc(1, sizeof(*mlb));
    mlb->iface.lpVtbl = &g_mlb_vtbl;
    mlb->refs = 1;

    IStorage *stg = NULL;
    leave_stale_undo();
    HRESULT hr = pCreateLB(&mlb->iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfileOnILockBytes hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stg) {
        /* 4A: Stream write/read on foreign ILockBytes (LockBytesBacking::read/write/stat_lb without UnwindUndo under Doc::lock) */
        IStream *stm = NULL;
        hr = IStorage_CreateStream(stg, L"Payload", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && stm) {
            unsigned char pat[8192];
            for (size_t i = 0; i < sizeof(pat); i++) pat[i] = (unsigned char)((i * 37u + 11u) & 0xFFu);
            ULONG wr = 0;
            leave_stale_undo();
            hr = IStream_Write(stm, pat, (ULONG)sizeof(pat), &wr);
            CHECK(SUCCEEDED(hr) && wr == sizeof(pat), "IStream_Write hr=%#lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
            IStream_Commit(stm, STGC_DEFAULT);
            IStorage_Commit(stg, STGC_DEFAULT);

            /* Unwind mid-ReadAt via __builtin_longjmp, then verify subsequent ReadAt still works cleanly! */
            IStream_Release(stm);
            IStorage_Release(stg);
            stg = NULL;

            hr = pOpenLB(&mlb->iface, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg != NULL, "StgOpenStorageOnILockBytes hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && stg) {
                stm = NULL;
                hr = IStorage_OpenStream(stg, L"Payload", NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stm);
                CHECK(SUCCEEDED(hr) && stm != NULL, "OpenStream hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && stm) {
                    mlb->unwind_on_read = 1;
                    int jumped = 0;
                    if (!setjmp(g_seh_jb)) read_stream_seh_helper(stm);
                    else jumped = 1;
                    CHECK(jumped == 1, "expected longjmp unwind during foreign ILockBytes ReadAt");

                    LARGE_INTEGER z = {{0, 0}};
                    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                    unsigned char got_buf[8192];
                    memset(got_buf, 0, sizeof(got_buf));
                    ULONG got = 0;
                    leave_stale_undo();
                    hr = IStream_Read(stm, got_buf, (ULONG)sizeof(got_buf), &got);
                    CHECK(SUCCEEDED(hr) && got == sizeof(pat) && memcmp(got_buf, pat, sizeof(pat)) == 0,
                          "post-unwind IStream_Read hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    IStream_Release(stm);
                }
            }
        }

        /* 4B: IPropertyStorage Commit/WriteMultiple/Revert/Stat (off-CallLock save/load/reverted) */
        if (stg) {
            static const GUID fmtid = { 0x14408401, 0x1234, 0x5678, {0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44} };
            IStream *pstm = NULL;
            hr = IStorage_CreateStream(stg, L"PropStm", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &pstm);
            CHECK(SUCCEEDED(hr) && pstm != NULL, "CreateStream PropStm hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && pstm) {
                IPropertyStorage *pstg = NULL;
                hr = pCreateProp((IUnknown *)pstm, &fmtid, NULL, PROPSETFLAG_DEFAULT, 0, &pstg);
                CHECK(SUCCEEDED(hr) && pstg != NULL, "StgCreatePropStg hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && pstg) {
                    PROPSPEC ps = {0};
                    ps.ulKind = PRSPEC_PROPID;
                    ps.propid = 2;
                    PROPVARIANT pv = {0};
                    pv.vt = VT_UI4;
                    pv.ulVal = 0x84C0DEu;
                    leave_stale_undo();
                    hr = IPropertyStorage_WriteMultiple(pstg, 1, &ps, &pv, 2);
                    CHECK(SUCCEEDED(hr), "PropStg WriteMultiple hr=%#lx", (unsigned long)hr);
                    leave_stale_undo();
                    hr = IPropertyStorage_Commit(pstg, STGC_DEFAULT);
                    CHECK(SUCCEEDED(hr), "PropStg Commit hr=%#lx", (unsigned long)hr);

                    /* Overwrite in-memory, then Revert and verify committed value returns. */
                    pv.ulVal = 0xDEADu;
                    CHECK(SUCCEEDED(IPropertyStorage_WriteMultiple(pstg, 1, &ps, &pv, 2)), "WriteMultiple 2 failed");
                    leave_stale_undo();
                    hr = IPropertyStorage_Revert(pstg);
                    CHECK(SUCCEEDED(hr), "PropStg Revert hr=%#lx", (unsigned long)hr);

                    PROPVARIANT out = {0};
                    leave_stale_undo();
                    hr = IPropertyStorage_ReadMultiple(pstg, 1, &ps, &out);
                    CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 0x84C0DEu,
                          "PropStg ReadMultiple after Revert hr=%#lx vt=%u val=%#lx",
                          (unsigned long)hr, (unsigned)out.vt, (unsigned long)out.ulVal);

                    STATPROPSETSTG sps = {0};
                    leave_stale_undo();
                    hr = IPropertyStorage_Stat(pstg, &sps);
                    CHECK(SUCCEEDED(hr) && IsEqualGUID(&sps.fmtid, &fmtid), "PropStg Stat hr=%#lx", (unsigned long)hr);

                    /* Concurrent WriteMultiple/Commit/Revert must serialize stm I/O and leave readable committed state. */
                    PropRaceArg ra1 = { pstg, 0x1000u }, ra2 = { pstg, 0x2000u };
                    HANDLE t1 = CreateThread(NULL, 0, prop_race_worker, &ra1, 0, NULL);
                    HANDLE t2 = CreateThread(NULL, 0, prop_race_worker, &ra2, 0, NULL);
                    if (t1) { CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0, "prop_race t1 timeout"); CloseHandle(t1); }
                    if (t2) { CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0, "prop_race t2 timeout"); CloseHandle(t2); }
                    CHECK(SUCCEEDED(IPropertyStorage_Commit(pstg, STGC_DEFAULT)), "post-race Commit failed");
                    CHECK(SUCCEEDED(IPropertyStorage_Revert(pstg)), "post-race Revert failed");
                    PROPVARIANT post = {0};
                    CHECK(SUCCEEDED(IPropertyStorage_ReadMultiple(pstg, 1, &ps, &post)) && post.vt == VT_UI4 &&
                          ((post.ulVal >= 0x1000u && post.ulVal < 0x1020u) || (post.ulVal >= 0x2000u && post.ulVal < 0x2020u)),
                          "post-race ReadMultiple bad value vt=%u val=%#lx", (unsigned)post.vt, (unsigned long)post.ulVal);

                    IPropertyStorage_Release(pstg);
                }
                IStream_Release(pstm);
            }
            /* Also exercise PROPSETFLAG_UNBUFFERED (WriteMultiple -> flush_dirty off-CallLock). */
            IStream *upstm = NULL;
            hr = IStorage_CreateStream(stg, L"PropStmUnbuf", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &upstm);
            CHECK(SUCCEEDED(hr) && upstm != NULL, "CreateStream PropStmUnbuf hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && upstm) {
                IPropertyStorage *upstg = NULL;
                hr = pCreateProp((IUnknown *)upstm, &fmtid, NULL, PROPSETFLAG_UNBUFFERED, 0, &upstg);
                CHECK(SUCCEEDED(hr) && upstg != NULL, "StgCreatePropStg(UNBUFFERED) hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && upstg) {
                    PROPSPEC ps = {0}; ps.ulKind = PRSPEC_PROPID; ps.propid = 2;
                    PROPVARIANT pv = {0}; pv.vt = VT_UI4; pv.ulVal = 0xCAFE84u;
                    leave_stale_undo();
                    CHECK(SUCCEEDED(IPropertyStorage_WriteMultiple(upstg, 1, &ps, &pv, 2)), "Unbuf WriteMultiple failed");
                    leave_stale_undo();
                    CHECK(SUCCEEDED(IPropertyStorage_Revert(upstg)), "Unbuf Revert failed");
                    PROPVARIANT out = {0};
                    CHECK(SUCCEEDED(IPropertyStorage_ReadMultiple(upstg, 1, &ps, &out)) &&
                          out.vt == VT_UI4 && out.ulVal == 0xCAFE84u, "Unbuf ReadMultiple mismatch");
                    IPropertyStorage_Release(upstg);
                }
                IStream_Release(upstm);
            }
            IStorage_Release(stg);
        }
    }
    ILockBytes_Release(&mlb->iface);
    if (SUCCEEDED(cohr)) pCoUninit();
    FreeLibrary(ole);
}

/* =========================================================================
 * 5. H84-DLK-13 / H84-DLK-16: file_lock (LockFileEx) + shobj (promoted event/mutex)
 * ========================================================================= */
static void test_file_lock_and_shobj(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%s\\tt_h84_fl_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "CreateFileW lock test failed");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char msg[] = "h84-lock-test";
        WriteFile(h1, msg, sizeof(msg), &wr, NULL);
        OVERLAPPED ov1 = {0}, ov2 = {0};
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov1),
              "LockFileEx h1 failed");
        CHECK(!LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov2) &&
              GetLastError() == ERROR_LOCK_VIOLATION, "LockFileEx h2 should fail with LOCK_VIOLATION");
        CHECK(UnlockFileEx(h1, 0, 8, 0, &ov1), "UnlockFileEx h1 failed");
        CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov2),
              "LockFileEx h2 after unlock failed");
        CHECK(UnlockFileEx(h2, 0, 8, 0, &ov2), "UnlockFileEx h2 failed");
    }
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    DeleteFileW(path);

    /* Named + unnamed shobj event/mutex exercise tt_shobj_promote + mmap_unflocked_page */
    WCHAR evname[128];
    swprintf(evname, 128, L"Local\\tt_h84_ev_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, evname);
    HANDLE ev2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, evname);
    CHECK(ev != NULL && ev2 != NULL, "named event open failed");
    if (ev && ev2) {
        CHECK(SetEvent(ev), "SetEvent failed");
        CHECK(WaitForSingleObject(ev2, 1000) == WAIT_OBJECT_0, "WaitForSingleObject named event failed");
    }
    if (ev2) CloseHandle(ev2);
    if (ev) CloseHandle(ev);
}

/* =========================================================================
 * 6. H84-DLK-14: cabinet.cpp FCIAddFile unwind + crypt_asn1.cpp OID coder unwind
 * ========================================================================= */
typedef struct { int oper, type; BOOL error; } ERF_T;
typedef struct {
    ULONG cb, cbFolderThresh, cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
    int iCab, iDisk, fFailOnIncompressible;
    USHORT setID;
    char szDisk[256], szCab[256], szCabPath[256];
} CCAB_T;

static void * __cdecl fci_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl fci_free(void *p) { free(p); }
static INT_PTR __cdecl fci_open(char *fn, int oflag, int pmode, int *err, void *pv)
{ (void)fn; (void)oflag; (void)pmode; (void)err; (void)pv; return 1; }
static UINT __cdecl fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{ (void)hf; (void)mem; (void)cb; (void)err; (void)pv; return 0; }
static UINT __cdecl fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{ (void)hf; (void)mem; (void)err; (void)pv; return cb; }
static int __cdecl fci_close(INT_PTR hf, int *err, void *pv)
{ (void)hf; (void)err; (void)pv; return 0; }
static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{ (void)hf; (void)dist; (void)seektype; (void)err; (void)pv; return 0; }
static int __cdecl fci_delete(char *fn, int *err, void *pv)
{ (void)fn; (void)err; (void)pv; return 0; }
static BOOL __cdecl fci_temp(char *fn, int cb, void *pv)
{ (void)pv; if (cb > 8) strcpy(fn, "tmp.cab"); return TRUE; }
static int __cdecl fci_file_placed(CCAB_T *ccab, char *fn, LONG sz, BOOL cont, void *pv)
{ (void)ccab; (void)fn; (void)sz; (void)cont; (void)pv; return 0; }
static BOOL __cdecl fci_next_cab(CCAB_T *ccab, ULONG prev, void *pv)
{ (void)ccab; (void)prev; (void)pv; return TRUE; }
static LONG __cdecl fci_status(UINT st, ULONG c1, ULONG c2, void *pv)
{ (void)st; (void)c1; (void)c2; (void)pv; return 0; }

static volatile int g_fci_jump = 0;
static INT_PTR __cdecl fci_get_open_info(char *fn, USHORT *d, USHORT *t, USHORT *a, int *err, void *pv)
{
    (void)fn; (void)pv;
    if (g_fci_jump) {
        g_fci_jump = 0;
        __builtin_longjmp(g_jb, 1);
    }
    *d = 0; *t = 0; *a = 0; *err = 0;
    return 42;
}

typedef void * (__cdecl *PFN_FCICreate)(ERF_T *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, CCAB_T *, void *);
typedef BOOL (__cdecl *PFN_FCIAddFile)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
typedef BOOL (__cdecl *PFN_FCIDestroy)(void *);

typedef struct { PFN_FCIAddFile fn; void *hfci; } FciJumpArg;
static void call_fci_add(void *arg)
{
    FciJumpArg *a = (FciJumpArg *)arg;
    /* >32-byte source & target strings to force heap-allocated std::string (non-SSO). */
    char src[] = "C:\\very_long_source_path_for_h84_cabinet_non_sso_unwind_test.bin";
    char dst[] = "very_long_cabinet_member_name_for_h84_non_sso_unwind_test.bin";
    a->fn(a->hfci, src, dst, FALSE, (void *)fci_next_cab, (void *)fci_status, (void *)fci_get_open_info, 0);
}

static void test_cabinet_fci_unwind(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "LoadLibraryA(cabinet.dll) failed");
    if (!cab) return;
    PFN_FCICreate pCreate = (PFN_FCICreate)(void *)GetProcAddress(cab, "FCICreate");
    PFN_FCIAddFile pAdd = (PFN_FCIAddFile)(void *)GetProcAddress(cab, "FCIAddFile");
    PFN_FCIDestroy pDestroy = (PFN_FCIDestroy)(void *)GetProcAddress(cab, "FCIDestroy");
    CHECK(pCreate && pAdd && pDestroy, "cabinet FCI exports missing");
    if (!pCreate || !pAdd || !pDestroy) { FreeLibrary(cab); return; }

    ERF_T erf = {0};
    CCAB_T ccab = {0};
    ccab.cb = 0x100000;
    ccab.cbFolderThresh = 0x100000;
    strcpy(ccab.szCab, "test.cab");
    strcpy(ccab.szCabPath, "C:\\");
    void *hfci = pCreate(&erf, (void *)fci_file_placed, (void *)fci_alloc, (void *)fci_free,
                         (void *)fci_open, (void *)fci_read, (void *)fci_write, (void *)fci_close,
                         (void *)fci_seek, (void *)fci_delete, (void *)fci_temp, &ccab, NULL);
    CHECK(hfci != NULL, "FCICreate failed");
    if (hfci) {
        FciJumpArg ja = { pAdd, hfci };
        g_fci_jump = 1;
        CHECK(run_with_bare_jump(call_fci_add, &ja) == 1, "FCIAddFile jump did not fire");
        /* Follow-up normal FCIAddFile after unwind must succeed cleanly. */
        char src[] = "C:\\very_long_source_path_for_h84_cabinet_non_sso_normal_test.bin";
        char dst[] = "very_long_cabinet_member_name_for_h84_non_sso_normal_test.bin";
        CHECK(pAdd(hfci, src, dst, FALSE, (void *)fci_next_cab, (void *)fci_status, (void *)fci_get_open_info, 0),
              "FCIAddFile normal after unwind failed");
        CHECK(pDestroy(hfci), "FCIDestroy failed");
    }
    FreeLibrary(cab);
}

static volatile int g_crypt_jump = 0;
static BOOL WINAPI custom_enc_ex(DWORD enc, const char *type, const void *info, DWORD flags, void *para, void *out, DWORD *len)
{
    (void)enc; (void)type; (void)info; (void)flags; (void)para; (void)out;
    if (g_crypt_jump) {
        g_crypt_jump = 0;
        __builtin_longjmp(g_jb, 1);
    }
    if (len) *len = 4;
    if (out) memcpy(out, "H84!", 4);
    return TRUE;
}
static BOOL WINAPI custom_dec_ex(DWORD enc, const char *type, const BYTE *d, DWORD n, DWORD flags, void *para, void *out, DWORD *len)
{
    (void)enc; (void)type; (void)d; (void)n; (void)flags; (void)para;
    if (g_crypt_jump) {
        g_crypt_jump = 0;
        __builtin_longjmp(g_jb, 1);
    }
    if (len) *len = 4;
    if (out) memcpy(out, "OK84", 4);
    return TRUE;
}

typedef struct { const char *pszFuncName; void *pvFuncAddr; } OID_ENTRY_T;
typedef BOOL (WINAPI *PFN_InstallOID)(void *, DWORD, const char *, DWORD, const OID_ENTRY_T *, DWORD);
typedef BOOL (WINAPI *PFN_CryptEncodeObjectEx)(DWORD, const char *, const void *, DWORD, void *, void *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptDecodeObjectEx)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);

typedef struct { PFN_CryptEncodeObjectEx enc; PFN_CryptDecodeObjectEx dec; const char *oid; } CryptJumpArg;
static void call_crypt_enc(void *arg)
{
    CryptJumpArg *a = (CryptJumpArg *)arg;
    BYTE out[16]; DWORD len = sizeof(out);
    a->enc(1 /* X509_ASN_ENCODING */, a->oid, out, 0, NULL, out, &len);
}
static void call_crypt_dec(void *arg)
{
    CryptJumpArg *a = (CryptJumpArg *)arg;
    BYTE in[4] = {1,2,3,4}, out[16]; DWORD len = sizeof(out);
    a->dec(1 /* X509_ASN_ENCODING */, a->oid, in, sizeof(in), 0, NULL, out, &len);
}

static void test_crypt_asn1_oid_unwind(void)
{
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL, "LoadLibraryA(crypt32.dll) failed");
    if (!cr) return;
    PFN_InstallOID pInst = (PFN_InstallOID)(void *)GetProcAddress(cr, "CryptInstallOIDFunctionAddress");
    PFN_CryptEncodeObjectEx pEnc = (PFN_CryptEncodeObjectEx)(void *)GetProcAddress(cr, "CryptEncodeObjectEx");
    PFN_CryptDecodeObjectEx pDec = (PFN_CryptDecodeObjectEx)(void *)GetProcAddress(cr, "CryptDecodeObjectEx");
    CHECK(pInst && pEnc && pDec, "crypt32 exports missing");
    if (!pInst || !pEnc || !pDec) { FreeLibrary(cr); return; }

    /* >32-byte OID string to bypass SSO on std::string type_s. */
    const char *long_oid = "1.3.6.1.4.1.99999.84.1440.12345678901234567890.1";
    OID_ENTRY_T ee = { long_oid, (void *)custom_enc_ex };
    OID_ENTRY_T de = { long_oid, (void *)custom_dec_ex };
    CHECK(pInst(NULL, 1, "CryptDllEncodeObjectEx", 1, &ee, 0), "Install Encode OID failed");
    CHECK(pInst(NULL, 1, "CryptDllDecodeObjectEx", 1, &de, 0), "Install Decode OID failed");

    CryptJumpArg ja = { pEnc, pDec, long_oid };
    g_crypt_jump = 1;
    CHECK(run_with_bare_jump(call_crypt_enc, &ja) == 1, "CryptEncodeObjectEx jump did not fire");
    BYTE buf[16] = {0}; DWORD len = sizeof(buf);
    CHECK(pEnc(1, long_oid, buf, 0, NULL, buf, &len) && len == 4 && memcmp(buf, "H84!", 4) == 0,
          "CryptEncodeObjectEx post-unwind failed");

    g_crypt_jump = 1;
    CHECK(run_with_bare_jump(call_crypt_dec, &ja) == 1, "CryptDecodeObjectEx jump did not fire");
    len = sizeof(buf);
    BYTE in[4] = {1,2,3,4};
    CHECK(pDec(1, long_oid, in, sizeof(in), 0, NULL, buf, &len) && len == 4 && memcmp(buf, "OK84", 4) == 0,
          "CryptDecodeObjectEx post-unwind failed");

    FreeLibrary(cr);
}

/* =========================================================================
 * 7. H84-DLK-02 / H84-PRF-06: dcomp Visual/Target SetRoot/SetContent/Commit after stale undo
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_DCompositionCreateDevice)(IUnknown *, REFIID, void **);
static void test_dcomp_basic(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    if (!dc) return;
    static const GUID iid_dcomp_dev = { 0xC37EA93A, 0xE7AA, 0x450D, {0xB1,0x6F,0x97,0x46,0xCB,0x04,0x07,0xF3} };
    PFN_DCompositionCreateDevice pCreate = (PFN_DCompositionCreateDevice)(void *)GetProcAddress(dc, "DCompositionCreateDevice");
    if (pCreate) {
        IUnknown *dev = NULL;
        leave_stale_undo();
        HRESULT hr = pCreate(NULL, &iid_dcomp_dev, (void **)&dev);
        if (SUCCEEDED(hr) && dev) {
            /* IDCompositionDevice vtable: Commit=3, WaitForCommitCompletion=4, CreateTargetForHwnd=6, CreateVisual=7 */
            void **vt = *(void ***)dev;
            typedef HRESULT (WINAPI *PFN_CreateVisual)(void *, void **);
            typedef HRESULT (WINAPI *PFN_CreateTarget)(void *, HWND, BOOL, void **);
            typedef HRESULT (WINAPI *PFN_Commit)(void *);
            void *vis = NULL, *tgt = NULL;
            HWND hw = CreateWindowExW(0, L"STATIC", L"h84", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
            if (SUCCEEDED(((PFN_CreateVisual)vt[7])(dev, &vis)) && vis) {
                void **vvt = *(void ***)vis;
                /* IDCompositionVisual: SetContent=15 */
                typedef HRESULT (WINAPI *PFN_SetContent)(void *, IUnknown *);
                leave_stale_undo();
                CHECK(SUCCEEDED(((PFN_SetContent)vvt[15])(vis, NULL)), "Visual::SetContent(NULL) failed");
                /* Invalid content must return E_INVALIDARG (0-spill early return path) */
                CHECK(((PFN_SetContent)vvt[15])(vis, dev) == E_INVALIDARG, "Visual::SetContent(dev) expected E_INVALIDARG");
                if (hw && SUCCEEDED(((PFN_CreateTarget)vt[6])(dev, hw, TRUE, &tgt)) && tgt) {
                    void **tvt = *(void ***)tgt;
                    /* IDCompositionTarget: SetRoot=3 */
                    typedef HRESULT (WINAPI *PFN_SetRoot)(void *, void *);
                    leave_stale_undo();
                    CHECK(SUCCEEDED(((PFN_SetRoot)tvt[3])(tgt, vis)), "Target::SetRoot(vis) failed");
                    CHECK(SUCCEEDED(((PFN_SetRoot)tvt[3])(tgt, NULL)), "Target::SetRoot(NULL) failed");
                    CHECK(SUCCEEDED(((PFN_Commit)vt[3])(dev)), "Device::Commit failed");
                    IUnknown_Release((IUnknown *)tgt);
                }
                IUnknown_Release((IUnknown *)vis);
            }
            if (hw) DestroyWindow(hw);
            IUnknown_Release(dev);
        }
    }
    FreeLibrary(dc);
}

int main(void)
{
    test_completing_pipe();
    test_httpapi_stop_thread();
    test_terminate_thread_and_sysv_locks();
    test_ole32_storage_and_propset();
    test_file_lock_and_shobj();
    test_cabinet_fci_unwind();
    test_crypt_asn1_oid_unwind();
    test_dcomp_basic();

    if (g_fails == 0) {
        printf("TEST_H84_P0_DLK1_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H84_P0_DLK1_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
