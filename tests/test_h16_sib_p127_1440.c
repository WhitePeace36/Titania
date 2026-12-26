/*
 * Regression tests for Hunt-16 Sibling Pack P127 (w1440-h16-sib-p127):
 *   SIB-H16IO-5  : registry.cpp double tt_nosuspend_enter in hive_lock / ensure_loaded + RegDropGuard UnwindUndo
 *   SIB-H16IO-3  : oleaut32.cpp SAFEARRAY negative prefix probe, full SaTail probe, post-AppCall re-probe
 *   SIB-H16IO-17 : oleaut32.cpp post-AppCall raw writes (SafeArray{GetElement,PutElement,Copy,SetRecordInfo,GetRecordInfo})
 *   SIB-H16CB2-2 : threadpool.cpp tt_code_callable on all creation APIs + CancelCallback/FinalizationCallback
 *   SIB-H16IO-9  : threadpool.cpp condwait !tt_process_only_exiter() + tt_cond_wait_look (ExitProcess drain)
 *   H16P-1/H16P-2: ole32_ext.cpp CoRegisterMallocSpy 15-slot probe + CoSwitchCallContext probes
 *   SIB-H16IO-19 : ole32_ext.cpp post-AppCall raw writes (CoCopyProxy, CoUnmarshalHresult, CoQueryProxyBlanket,
 *                  ReadStringStream, DataCache::GetAdvise, DefaultHandler::GetClientSite, MonikerCommonPrefixWith)
 *   SIB-H16CB2-14: ole32_ext.cpp guest-addressable staging for ClassMoniker, DataCache::Save, DefaultHandler::ole_stream
 *   SIB-H16IO-18 : com_runtime.cpp CoRegisterClassObject post-AppCall tt_poke + revoke rollback
 *   SIB-H16IO-23 : propsys.cpp post-AppCall raw writes / *riid re-reads
 *   nw-perf      : iocp.cpp GetOverlappedResult/Ex + sio_on_thread_gone, ws2_32.cpp WSAGetLastError
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <propsys.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_IUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream        = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStorage       = { 0x0000000B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMoniker       = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStg    = { 0x0000010A, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IViewObject    = { 0x0000010D, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleCache      = { 0x0000011E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleObject     = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMallocSpy     = { 0x0000001D, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPropertyStore = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_IPropStoreCache= { 0x3017056D, 0x9A91, 0x4E90, { 0x93,0x7D,0x74,0x6C,0x72,0xAB,0xBF,0x4F } };
static const GUID kIID_IPropStoreFact = { 0xBC110B6D, 0x57E8, 0x4148, { 0xA9,0xC6,0x91,0x01,0x5A,0xB2,0xF3,0xA5 } };
static const GUID kCLSID_NULL         = { 0 };
static const GUID kCLSID_TestReg      = { 0x7A16F127, 0x1440, 0x4B22, { 0x88,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };

static int is_guest_committed(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p >= 0x7FFE0000u) return 0;
#endif
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ================================================================== 1. Threadpool NX callbacks (SIB-H16CB2-2) */

static void CALLBACK dummy_tp_work(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
}

static void test_threadpool_nx(void)
{
    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX page");
    if (!nx) return;
    ((unsigned char *)nx)[0] = 0xC3; /* ret byte on NX page */

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *tp_alloc_work_t)(PTP_WORK *, PTP_WORK_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
    typedef LONG (WINAPI *tp_alloc_timer_t)(PTP_TIMER *, PTP_TIMER_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
    typedef LONG (WINAPI *tp_alloc_wait_t)(PTP_WAIT *, PTP_WAIT_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
    typedef LONG (WINAPI *tp_alloc_io_t)(PTP_IO *, HANDLE, PVOID, PVOID, PTP_CALLBACK_ENVIRON);
    typedef LONG (WINAPI *rtl_create_timer_t)(HANDLE, HANDLE *, WAITORTIMERCALLBACK, PVOID, DWORD, DWORD, ULONG);
    typedef LONG (WINAPI *rtl_reg_wait_t)(HANDLE *, HANDLE, WAITORTIMERCALLBACK, PVOID, ULONG, ULONG);
    typedef LONG (WINAPI *rtl_set_io_cb_t)(HANDLE, LPOVERLAPPED_COMPLETION_ROUTINE, ULONG);

    tp_alloc_work_t pTpAllocWork = (tp_alloc_work_t)GetProcAddress(ntdll, "TpAllocWork");
    tp_alloc_timer_t pTpAllocTimer = (tp_alloc_timer_t)GetProcAddress(ntdll, "TpAllocTimer");
    tp_alloc_wait_t pTpAllocWait = (tp_alloc_wait_t)GetProcAddress(ntdll, "TpAllocWait");
    tp_alloc_io_t pTpAllocIo = (tp_alloc_io_t)GetProcAddress(ntdll, "TpAllocIoCompletion");
    rtl_create_timer_t pRtlCreateTimer = (rtl_create_timer_t)GetProcAddress(ntdll, "RtlCreateTimer");
    rtl_reg_wait_t pRtlRegisterWait = (rtl_reg_wait_t)GetProcAddress(ntdll, "RtlRegisterWait");
    rtl_set_io_cb_t pRtlSetIoCb = (rtl_set_io_cb_t)GetProcAddress(ntdll, "RtlSetIoCompletionCallback");

    SetLastError(0);
    PTP_WORK w = CreateThreadpoolWork((PTP_WORK_CALLBACK)nx, NULL, NULL);
    CHECK(w == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolWork NX rejected (w=%p gle=%lu)", (void *)w, GetLastError());
    if (w) CloseThreadpoolWork(w);

    PTP_TIMER tm = CreateThreadpoolTimer((PTP_TIMER_CALLBACK)nx, NULL, NULL);
    CHECK(tm == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolTimer NX rejected");
    if (tm) CloseThreadpoolTimer(tm);

    PTP_WAIT wt = CreateThreadpoolWait((PTP_WAIT_CALLBACK)nx, NULL, NULL);
    CHECK(wt == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolWait NX rejected");
    if (wt) CloseThreadpoolWait(wt);

    /* Overlapped pipe handle for Io / BindIoCompletionCallback */
    HANDLE pipe = CreateNamedPipeA("\\\\.\\pipe\\tt_h16_p127_nx_pipe",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    CHECK(pipe != INVALID_HANDLE_VALUE, "CreateNamedPipeA for TP_IO");
    if (pipe != INVALID_HANDLE_VALUE) {
        PTP_IO io = CreateThreadpoolIo(pipe, (PTP_WIN32_IO_CALLBACK)nx, NULL, NULL);
        CHECK(io == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolIo NX rejected");
        if (io) CloseThreadpoolIo(io);

        BOOL bok = BindIoCompletionCallback(pipe, (LPOVERLAPPED_COMPLETION_ROUTINE)nx, 0);
        CHECK(!bok && GetLastError() == ERROR_INVALID_PARAMETER, "BindIoCompletionCallback NX rejected");

        if (pTpAllocIo) {
            PTP_IO io2 = NULL;
            LONG st = pTpAllocIo(&io2, pipe, nx, NULL, NULL);
            CHECK(st == (LONG)0xC000000D && !io2, "TpAllocIoCompletion NX rejected (st=0x%lx)", (unsigned long)st);
            if (io2) CloseThreadpoolIo(io2);
        }
        if (pRtlSetIoCb) {
            LONG st = pRtlSetIoCb(pipe, (LPOVERLAPPED_COMPLETION_ROUTINE)nx, 0);
            CHECK(st == (LONG)0xC000000D, "RtlSetIoCompletionCallback NX rejected (st=0x%lx)", (unsigned long)st);
        }
        CloseHandle(pipe);
    }

    if (pTpAllocWork) {
        PTP_WORK w2 = NULL;
        LONG st = pTpAllocWork(&w2, (PTP_WORK_CALLBACK)nx, NULL, NULL);
        CHECK(st == (LONG)0xC000000D && !w2, "TpAllocWork NX rejected (st=0x%lx)", (unsigned long)st);
        if (w2) CloseThreadpoolWork(w2);
    }
    if (pTpAllocTimer) {
        PTP_TIMER t2 = NULL;
        LONG st = pTpAllocTimer(&t2, (PTP_TIMER_CALLBACK)nx, NULL, NULL);
        CHECK(st == (LONG)0xC000000D && !t2, "TpAllocTimer NX rejected (st=0x%lx)", (unsigned long)st);
        if (t2) CloseThreadpoolTimer(t2);
    }
    if (pTpAllocWait) {
        PTP_WAIT wt2 = NULL;
        LONG st = pTpAllocWait(&wt2, (PTP_WAIT_CALLBACK)nx, NULL, NULL);
        CHECK(st == (LONG)0xC000000D && !wt2, "TpAllocWait NX rejected (st=0x%lx)", (unsigned long)st);
        if (wt2) CloseThreadpoolWait(wt2);
    }

    HANDLE tq = CreateTimerQueue();
    HANDLE tqh = NULL;
    BOOL tok = CreateTimerQueueTimer(&tqh, tq, (WAITORTIMERCALLBACK)nx, NULL, 1000, 0, 0);
    CHECK(!tok && GetLastError() == ERROR_INVALID_PARAMETER, "CreateTimerQueueTimer NX rejected");
    if (tok && tqh) DeleteTimerQueueTimer(tq, tqh, INVALID_HANDLE_VALUE);
    if (pRtlCreateTimer) {
        HANDLE tqh2 = NULL;
        LONG st = pRtlCreateTimer(tq, &tqh2, (WAITORTIMERCALLBACK)nx, NULL, 1000, 0, 0);
        CHECK(st == (LONG)0xC000000D, "RtlCreateTimer NX rejected (st=0x%lx)", (unsigned long)st);
    }
    if (tq) DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE rw = NULL;
    BOOL rok = RegisterWaitForSingleObject(&rw, ev, (WAITORTIMERCALLBACK)nx, NULL, 1000, WT_EXECUTEONLYONCE);
    CHECK(!rok && GetLastError() == ERROR_INVALID_PARAMETER, "RegisterWaitForSingleObject NX rejected");
    if (rok && rw) UnregisterWaitEx(rw, INVALID_HANDLE_VALUE);
    if (pRtlRegisterWait) {
        HANDLE rw2 = NULL;
        LONG st = pRtlRegisterWait(&rw2, ev, (WAITORTIMERCALLBACK)nx, NULL, 1000, WT_EXECUTEONLYONCE);
        CHECK(st == (LONG)0xC000000D, "RtlRegisterWait NX rejected (st=0x%lx)", (unsigned long)st);
    }
    CloseHandle(ev);

    /* TP_CALLBACK_ENVIRON with NX CancelCallback and NX FinalizationCallback */
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackCleanupGroup(&env, grp, (PTP_CLEANUP_GROUP_CANCEL_CALLBACK)nx);
    PTP_WORK w_cancel = CreateThreadpoolWork(dummy_tp_work, NULL, &env);
    CHECK(w_cancel == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "TP_CALLBACK_ENVIRON NX CancelCallback rejected");
    if (w_cancel) CloseThreadpoolWork(w_cancel);

    InitializeThreadpoolEnvironment(&env);
    env.FinalizationCallback = (PTP_SIMPLE_CALLBACK)nx;
    PTP_WORK w_fin = CreateThreadpoolWork(dummy_tp_work, NULL, &env);
    CHECK(w_fin == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "TP_CALLBACK_ENVIRON NX FinalizationCallback rejected");
    if (w_fin) CloseThreadpoolWork(w_fin);
    if (grp) CloseThreadpoolCleanupGroup(grp);

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* ================================================================== 2. Threadpool ExitProcess drain (SIB-H16IO-9) */

static PTP_CLEANUP_GROUP g_exit_grp = NULL;
static HANDLE g_exit_started = NULL;
static HANDLE g_exit_never = NULL;

static void CALLBACK disassoc_blocking_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    DisassociateCurrentThreadFromCallback(inst);
    SetEvent(g_exit_started);
    WaitForSingleObject(g_exit_never, INFINITE);
}

static void NTAPI tp_exit_fls_cb(PVOID val)
{
    (void)val;
    if (g_exit_grp) CloseThreadpoolCleanupGroupMembers(g_exit_grp, TRUE, NULL);
}

static int run_child_tp_exit(void)
{
    g_exit_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_exit_never = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_exit_grp = CreateThreadpoolCleanupGroup();
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, g_exit_grp, NULL);
    PTP_WORK w = CreateThreadpoolWork(disassoc_blocking_cb, NULL, &env);
    if (!w) return 2;
    SubmitThreadpoolWork(w);
    if (WaitForSingleObject(g_exit_started, 3000) != WAIT_OBJECT_0) return 3;
    DWORD fls = FlsAlloc(tp_exit_fls_cb);
    if (fls == FLS_OUT_OF_INDEXES) return 4;
    FlsSetValue(fls, (PVOID)1);
    /* ExitProcess freezes/kills worker threads, then runs FLS callbacks -> CloseThreadpoolCleanupGroupMembers */
    ExitProcess(0);
    return 5;
}

static void test_threadpool_exit_drain(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-tp-exit", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn --child-tp-exit (gle=%lu)", GetLastError());
    if (!ok) return;
    DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
    DWORD code = 99;
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 2000);
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(wr == WAIT_OBJECT_0 && code == 0, "SIB-H16IO-9 CloseThreadpoolCleanupGroupMembers during ExitProcess exited cleanly (wr=%lu code=%lu)", wr, code);
}

/* ================================================================== 3. Shared COM mocks */

typedef struct GuardUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    void *protect_on_addref;
    DWORD protect_flags;
    void *protect_on_release;
    DWORD release_flags;
    void *protect_on_qi;
    DWORD qi_flags;
    HRESULT qi_hr;
} GuardUnk;

static HRESULT STDMETHODCALLTYPE gunk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    GuardUnk *self = (GuardUnk *)iface;
    if (self->protect_on_qi) {
        DWORD old = 0;
        VirtualProtect(self->protect_on_qi, 4096, self->qi_flags, &old);
    }
    if (IsEqualIID(riid, &kIID_IUnknown)) {
        self->refs++;
        if (ppv) *ppv = iface;
        return S_OK;
    }
    if (ppv) *ppv = NULL;
    return self->qi_hr ? self->qi_hr : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gunk_addref(IUnknown *iface)
{
    GuardUnk *self = (GuardUnk *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->protect_on_addref) {
        DWORD old = 0;
        VirtualProtect(self->protect_on_addref, 4096, self->protect_flags, &old);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE gunk_release(IUnknown *iface)
{
    GuardUnk *self = (GuardUnk *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->protect_on_release) {
        DWORD old = 0;
        VirtualProtect(self->protect_on_release, 4096, self->release_flags, &old);
    }
    return r;
}
static void STDMETHODCALLTYPE gunk_noop(void *t) { (void)t; }
static const void *g_gunk_vtbl_raw[8] = {
    (const void *)gunk_qi, (const void *)gunk_addref, (const void *)gunk_release,
    (const void *)gunk_noop, (const void *)gunk_noop, (const void *)gunk_noop,
    (const void *)gunk_noop, (const void *)gunk_noop
};
#define g_gunk_vtbl (*(const IUnknownVtbl *)g_gunk_vtbl_raw)

/* Mock IRecordInfo */
typedef struct GuardRecInfo {
    const void *lpVtbl;
    LONG refs;
    void *protect_on_addref;
    void *protect_on_release;
    DWORD protect_flags;
} GuardRecInfo;

static HRESULT STDMETHODCALLTYPE gri_qi(void *iface, REFIID riid, void **ppv)
{
    (void)riid;
    GuardRecInfo *s = (GuardRecInfo *)iface;
    s->refs++;
    if (ppv) *ppv = iface;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE gri_addref(void *iface)
{
    GuardRecInfo *s = (GuardRecInfo *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->protect_on_addref) {
        DWORD old = 0;
        VirtualProtect(s->protect_on_addref, 4096, s->protect_flags, &old);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE gri_release(void *iface)
{
    GuardRecInfo *s = (GuardRecInfo *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->protect_on_release) {
        DWORD old = 0;
        VirtualProtect(s->protect_on_release, 4096, s->protect_flags, &old);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE gri_rec_init(void *t, void *d) { (void)t; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE gri_rec_clear(void *t, void *d) { (void)t; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE gri_rec_copy(void *t, void *s, void *d) { (void)t; if (s && d) memcpy(d, s, 8); return S_OK; }
static HRESULT STDMETHODCALLTYPE gri_stub(void *t) { (void)t; return E_NOTIMPL; }
static const void *g_gri_vtbl[16] = {
    (const void *)gri_qi, (const void *)gri_addref, (const void *)gri_release,
    (const void *)gri_rec_init, (const void *)gri_rec_clear, (const void *)gri_rec_copy,
    (const void *)gri_stub, (const void *)gri_stub, (const void *)gri_stub, (const void *)gri_stub,
    (const void *)gri_stub, (const void *)gri_stub, (const void *)gri_stub, (const void *)gri_stub,
    (const void *)gri_stub, (const void *)gri_stub
};

/* ================================================================== 4. oleaut32.cpp (SIB-H16IO-3 + SIB-H16IO-17) */

static void test_oleaut32_sa(void)
{
    /* 4a. SIB-H16IO-3: page-start SAFEARRAY with PAGE_NOACCESS guard immediately before it */
    unsigned char *two = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc guard+SA");
    if (!two) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(two, 4096, PAGE_NOACCESS, &oldp), "guard page NOACCESS");

    SAFEARRAY *edge = (SAFEARRAY *)(two + 4096);
    DWORD cell_data[4] = { 0 };
    edge->cDims = 1;
    edge->cbElements = 8;
    edge->cLocks = 0;
    edge->pvData = cell_data;
    edge->rgsabound[0].cElements = 1;
    edge->rgsabound[0].lLbound = 0;

    /* FADF_RECORD at page start: sa_rec(edge) would read edge - sizeof(void*) -> guard page! */
    edge->fFeatures = FADF_RECORD;
    LONG ix = 0;
    BYTE tmp[8] = { 0 };
    SAFEARRAY *copy = NULL;
    HRESULT hr = SafeArrayPutElement(edge, &ix, tmp);
    CHECK(hr == E_INVALIDARG, "SIB-H16IO-3 PutElement FADF_RECORD at page start hr=0x%08lx", (unsigned long)hr);
    hr = SafeArrayGetElement(edge, &ix, tmp);
    CHECK(hr == E_INVALIDARG, "SIB-H16IO-3 GetElement FADF_RECORD at page start hr=0x%08lx", (unsigned long)hr);
    hr = SafeArrayCopy(edge, &copy);
    CHECK(hr == E_INVALIDARG && !copy, "SIB-H16IO-3 Copy FADF_RECORD at page start hr=0x%08lx", (unsigned long)hr);

    /* FADF_HAVEIID at page start: SafeArrayCopy reads edge - 16 */
    edge->fFeatures = FADF_HAVEIID;
    edge->cbElements = 4;
    hr = SafeArrayCopy(edge, &copy);
    CHECK(hr == E_INVALIDARG && !copy, "SIB-H16IO-3 Copy FADF_HAVEIID at page start hr=0x%08lx", (unsigned long)hr);

    /* FADF_HAVEVARTYPE at page start: SafeArrayCopy reads edge - 4 */
    edge->fFeatures = FADF_HAVEVARTYPE;
    hr = SafeArrayCopy(edge, &copy);
    CHECK(hr == E_INVALIDARG && !copy, "SIB-H16IO-3 Copy FADF_HAVEVARTYPE at page start hr=0x%08lx", (unsigned long)hr);

    /* 4b. SIB-H16IO-3: SafeArrayCopy with FADF_RECORD where AddRef unmaps psa descriptor page */
    unsigned char *rec_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rec_page != NULL, "VirtualAlloc rec_page");
    if (rec_page) {
        SAFEARRAY *rsa = (SAFEARRAY *)(rec_page + 64);
        GuardRecInfo gri = { g_gri_vtbl, 1, rec_page, NULL, PAGE_NOACCESS };
        ((void **)rsa)[-1] = &gri;
        rsa->cDims = 1;
        rsa->fFeatures = FADF_RECORD;
        rsa->cbElements = 8;
        rsa->pvData = cell_data;
        rsa->rgsabound[0].cElements = 1;
        rsa->rgsabound[0].lLbound = 0;
        copy = NULL;
        hr = SafeArrayCopy(rsa, &copy);
        VirtualProtect(rec_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG && !copy && gri.refs == 1,
              "SIB-H16IO-3 SafeArrayCopy post-AddRef psa NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)gri.refs);
        VirtualFree(rec_page, 0, MEM_RELEASE);
    }

    VirtualFree(two, 0, MEM_RELEASE);

    /* 4c. SIB-H16IO-17: SafeArrayGetElement post-AddRef out page NOACCESS */
    void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (!out_page) return;

    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    CHECK(sa != NULL, "SafeArrayCreateVector VT_UNKNOWN");
    if (sa) {
        GuardUnk u = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, NULL, 0, 0 };
        LONG i0 = 0;
        CHECK(SafeArrayPutElement(sa, &i0, (IUnknown *)&u) == S_OK && u.refs == 2, "seed SA VT_UNKNOWN");

        u.protect_on_addref = out_page;
        u.protect_flags = PAGE_NOACCESS;
        hr = SafeArrayGetElement(sa, &i0, out_page);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG && u.refs == 2,
              "SIB-H16IO-17 SafeArrayGetElement post-AddRef out NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)u.refs);

        /* 4d. SIB-H16IO-17: SafeArrayCopy post-AddRef out page NOACCESS */
        u.protect_on_addref = out_page;
        u.protect_flags = PAGE_NOACCESS;
        hr = SafeArrayCopy(sa, (SAFEARRAY **)out_page);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG && u.refs == 2,
              "SIB-H16IO-17 SafeArrayCopy post-AddRef out NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)u.refs);

        u.protect_on_addref = NULL;
        SafeArrayDestroy(sa);
        CHECK(u.refs == 1, "SA destroy released element (refs=%ld)", (long)u.refs);
    }

    /* 4e. SIB-H16IO-17: SafeArraySetRecordInfo post-Release prefix page READONLY */
    unsigned char *sri_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (sri_page) {
        SAFEARRAY *rsa = (SAFEARRAY *)(sri_page + 64);
        GuardRecInfo old_ri = { g_gri_vtbl, 2, NULL, sri_page, PAGE_READONLY };
        GuardRecInfo new_ri = { g_gri_vtbl, 1, NULL, NULL, 0 };
        ((void **)rsa)[-1] = &old_ri;
        rsa->cDims = 1;
        rsa->fFeatures = FADF_RECORD;
        rsa->cbElements = 8;
        rsa->rgsabound[0].cElements = 1;
        hr = SafeArraySetRecordInfo(rsa, (IRecordInfo *)&new_ri);
        VirtualProtect(sri_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG && new_ri.refs == 1,
              "SIB-H16IO-17 SafeArraySetRecordInfo post-Release READONLY hr=0x%08lx new_refs=%ld", (unsigned long)hr, (long)new_ri.refs);
        VirtualFree(sri_page, 0, MEM_RELEASE);
    }

    /* 4f. SIB-H16IO-17: SafeArrayPutElement post-Release cell page READONLY */
    unsigned char *cell_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (cell_page) {
        SAFEARRAY *usa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        if (usa) {
            void *orig_pv = usa->pvData;
            GuardUnk old_u = { &g_gunk_vtbl, 2, NULL, 0, cell_page, PAGE_READONLY, NULL, 0, 0 };
            GuardUnk new_u = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, NULL, 0, 0 };
            ((IUnknown **)cell_page)[0] = (IUnknown *)&old_u;
            usa->pvData = cell_page;
            LONG i0 = 0;
            hr = SafeArrayPutElement(usa, &i0, (IUnknown *)&new_u);
            VirtualProtect(cell_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_INVALIDARG && new_u.refs == 1,
                  "SIB-H16IO-17 SafeArrayPutElement post-Release cell READONLY hr=0x%08lx new_refs=%ld", (unsigned long)hr, (long)new_u.refs);
            usa->pvData = orig_pv;
            SafeArrayDestroy(usa);
        }
        VirtualFree(cell_page, 0, MEM_RELEASE);
    }

    /* 4g. R1-1 & R1-2: sa_drop_data / SaMark::end when Release unmaps or write-protects psa with valid SaTail */
    unsigned char *drop_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (drop_page) {
        for (int mode = 0; mode < 2; mode++) {
            memset(drop_page, 0, 4096);
            SAFEARRAY *dsa = (SAFEARRAY *)(drop_page + 64);
            IUnknown *elem_buf[1];
            GuardUnk du = { &g_gunk_vtbl, 2, NULL, 0, drop_page, mode == 0 ? PAGE_NOACCESS : PAGE_READONLY, NULL, 0, 0 };
            elem_buf[0] = (IUnknown *)&du;
            dsa->cDims = 1;
            dsa->fFeatures = FADF_UNKNOWN | FADF_STATIC;
            dsa->cbElements = sizeof(IUnknown *);
            dsa->pvData = elem_buf;
            dsa->rgsabound[0].cElements = 1;
            dsa->rgsabound[0].lLbound = 0;
            uint64_t *tkey = (uint64_t *)(dsa->rgsabound + 1);
            *tkey = 0x53414D4B5A5A5A5AULL ^ (uintptr_t)tkey;
            hr = SafeArrayDestroyData(dsa);
            VirtualProtect(drop_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == S_OK && du.refs == 1,
                  "R1-1/2 SafeArrayDestroyData SaTail mode=%d hr=0x%08lx refs=%ld", mode, (unsigned long)hr, (long)du.refs);
        }
        VirtualFree(drop_page, 0, MEM_RELEASE);
    }

    /* 4h. R1-6: SafeArrayCopyData when dst old->Release makes dst.pv READONLY */
    unsigned char *dst_cell_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (dst_cell_page) {
        SAFEARRAY *src = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        SAFEARRAY *dst = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        if (src && dst) {
            GuardUnk new_u = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, NULL, 0, 0 };
            GuardUnk old_u = { &g_gunk_vtbl, 2, NULL, 0, dst_cell_page, PAGE_READONLY, NULL, 0, 0 };
            LONG i0 = 0;
            CHECK(SafeArrayPutElement(src, &i0, (IUnknown *)&new_u) == S_OK && new_u.refs == 2, "R1-6 seed src");
            void *orig_dst_pv = dst->pvData;
            ((IUnknown **)dst_cell_page)[0] = (IUnknown *)&old_u;
            dst->pvData = dst_cell_page;
            hr = SafeArrayCopyData(src, dst);
            VirtualProtect(dst_cell_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_INVALIDARG && new_u.refs == 2 && old_u.refs == 1,
                  "R1-6 SafeArrayCopyData dst READONLY hr=0x%08lx new_refs=%ld old_refs=%ld",
                  (unsigned long)hr, (long)new_u.refs, (long)old_u.refs);
            dst->pvData = orig_dst_pv;
            SafeArrayDestroy(dst);
            SafeArrayDestroy(src);
            CHECK(new_u.refs == 1, "R1-6 src destroy released new_u (refs=%ld)", (long)new_u.refs);
        }
        VirtualFree(dst_cell_page, 0, MEM_RELEASE);
    }

    VirtualFree(out_page, 0, MEM_RELEASE);
}

/* ================================================================== 5. ole32_ext.cpp (H16P-1, H16P-2, SIB-H16IO-19, SIB-H16CB2-14) */

typedef struct BadSpyObj {
    void **lpVtbl;
    LONG refs;
    void *im_return;
} BadSpyObj;

static HRESULT STDMETHODCALLTYPE badspy_qi(void *t, REFIID riid, void **ppv)
{
    BadSpyObj *s = (BadSpyObj *)t;
    if (IsEqualIID(riid, &kIID_IMallocSpy) && s->im_return) {
        BadSpyObj *im = (BadSpyObj *)s->im_return;
        im->refs++;
        *ppv = im;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE badspy_addref(void *t) { return (ULONG)InterlockedIncrement(&((BadSpyObj *)t)->refs); }
static ULONG STDMETHODCALLTYPE badspy_release(void *t) { return (ULONG)InterlockedDecrement(&((BadSpyObj *)t)->refs); }

/* Mock IStream for ReadStringStream / CoUnmarshalHresult / ClassMoniker / DataCache::Save / ole_stream */
typedef struct CheckStream {
    const void *lpVtbl;
    LONG refs;
    void *protect_on_read;
    int read_step;
    int saw_non_guest_ptr;
    int write_calls;
    int read_calls;
    unsigned char data[256];
    size_t data_len;
    size_t pos;
} CheckStream;

static HRESULT STDMETHODCALLTYPE cstm_qi(void *t, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IStream)) {
        InterlockedIncrement(&((CheckStream *)t)->refs);
        *ppv = t;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cstm_addref(void *t) { return (ULONG)InterlockedIncrement(&((CheckStream *)t)->refs); }
static ULONG STDMETHODCALLTYPE cstm_release(void *t) { return (ULONG)InterlockedDecrement(&((CheckStream *)t)->refs); }
static HRESULT STDMETHODCALLTYPE cstm_read(void *t, void *pv, ULONG cb, ULONG *pcbRead)
{
    CheckStream *s = (CheckStream *)t;
    s->read_calls++;
    if (cb && !is_guest_committed(pv)) s->saw_non_guest_ptr++;
    ULONG avail = s->pos < s->data_len ? (ULONG)(s->data_len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take && pv) memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    if (s->protect_on_read && ++s->read_step >= 1) {
        if (s->pos >= s->data_len) {
            DWORD old = 0;
            VirtualProtect(s->protect_on_read, 4096, PAGE_NOACCESS, &old);
        }
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstm_write(void *t, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    CheckStream *s = (CheckStream *)t;
    s->write_calls++;
    if (cb && !is_guest_committed(pv)) s->saw_non_guest_ptr++;
    if (s->pos + cb <= sizeof(s->data)) {
        memcpy(s->data + s->pos, pv, cb);
        s->pos += cb;
        if (s->pos > s->data_len) s->data_len = s->pos;
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstm_stub(void *t) { (void)t; return E_NOTIMPL; }
static const void *g_cstm_vtbl[14] = {
    (const void *)cstm_qi, (const void *)cstm_addref, (const void *)cstm_release,
    (const void *)cstm_read, (const void *)cstm_write,
    (const void *)cstm_stub, (const void *)cstm_stub, (const void *)cstm_stub, (const void *)cstm_stub,
    (const void *)cstm_stub, (const void *)cstm_stub, (const void *)cstm_stub, (const void *)cstm_stub,
    (const void *)cstm_stub
};

/* Mock IStorage for DataCache::Save and DefaultHandler::InitNew (ole_stream) */
typedef struct CheckStorage {
    const void *lpVtbl;
    LONG refs;
    int saw_non_guest_name;
    int open_calls;
    int create_calls;
    CheckStream *child;
} CheckStorage;

static HRESULT STDMETHODCALLTYPE cstg_qi(void *t, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IStorage)) {
        InterlockedIncrement(&((CheckStorage *)t)->refs);
        *ppv = t;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cstg_addref(void *t) { return (ULONG)InterlockedIncrement(&((CheckStorage *)t)->refs); }
static ULONG STDMETHODCALLTYPE cstg_release(void *t) { return (ULONG)InterlockedDecrement(&((CheckStorage *)t)->refs); }
static HRESULT STDMETHODCALLTYPE cstg_create_stream(void *t, const WCHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream **ppstm)
{
    (void)mode; (void)r1; (void)r2;
    CheckStorage *s = (CheckStorage *)t;
    s->create_calls++;
    if (!is_guest_committed(name)) s->saw_non_guest_name++;
    if (s->child && ppstm) {
        s->child->refs++;
        *ppstm = (IStream *)s->child;
        return S_OK;
    }
    if (ppstm) *ppstm = NULL;
    return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE cstg_open_stream(void *t, const WCHAR *name, void *r1, DWORD mode, DWORD r2, IStream **ppstm)
{
    (void)r1; (void)mode; (void)r2;
    CheckStorage *s = (CheckStorage *)t;
    s->open_calls++;
    if (!is_guest_committed(name)) s->saw_non_guest_name++;
    if (ppstm) *ppstm = NULL;
    return STG_E_FILENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE cstg_destroy_elem(void *t, const WCHAR *name)
{
    CheckStorage *s = (CheckStorage *)t;
    if (!is_guest_committed(name)) s->saw_non_guest_name++;
    return STG_E_FILENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE cstg_stat(void *t, STATSTG *st, DWORD flags)
{
    (void)t; (void)flags;
    if (st) memset(st, 0, sizeof(*st));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstg_stub(void *t) { (void)t; return E_NOTIMPL; }
static const void *g_cstg_vtbl[18] = {
    (const void *)cstg_qi, (const void *)cstg_addref, (const void *)cstg_release,
    (const void *)cstg_create_stream, (const void *)cstg_open_stream,
    (const void *)cstg_stub, (const void *)cstg_stub, (const void *)cstg_stub, (const void *)cstg_stub,
    (const void *)cstg_stub, (const void *)cstg_stub, (const void *)cstg_stub,
    (const void *)cstg_destroy_elem, (const void *)cstg_stub, (const void *)cstg_stub,
    (const void *)cstg_stub, (const void *)cstg_stub, (const void *)cstg_stat
};

static void test_ole32_ext(void)
{
    /* 5a. H16P-1: CoRegisterMallocSpy truncated vtable & NX slot 3 */
    unsigned char *vpages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vpages != NULL, "VirtualAlloc spy vtable pages");
    if (vpages) {
        DWORD oldp = 0;
        VirtualProtect(vpages + 4096, 4096, PAGE_NOACCESS, &oldp);
        /* Place 4 slots right at end of page 0 so slot 4..14 cross into PAGE_NOACCESS */
        void **trunc_vtbl = (void **)(vpages + 4096 - 4 * sizeof(void *));
        trunc_vtbl[0] = (void *)badspy_qi;
        trunc_vtbl[1] = (void *)badspy_addref;
        trunc_vtbl[2] = (void *)badspy_release;
        trunc_vtbl[3] = (void *)badspy_addref;
        BadSpyObj trunc_im = { trunc_vtbl, 1, NULL };
        BadSpyObj outer_spy = { trunc_vtbl, 1, &trunc_im };
        HRESULT hr = CoRegisterMallocSpy((IMallocSpy *)&outer_spy);
        CHECK(hr == E_INVALIDARG && trunc_im.refs == 1,
              "H16P-1 CoRegisterMallocSpy truncated vtable rejected & released (hr=0x%08lx refs=%ld)", (unsigned long)hr, (long)trunc_im.refs);
        if (hr == S_OK) CoRevokeMallocSpy();

        /* NX IUnknown::AddRef (slot 1) rejected & released via valid Release (slot 2) */
        void *nx_iunk_vtbl[15];
        memset(nx_iunk_vtbl, 0, sizeof(nx_iunk_vtbl));
        nx_iunk_vtbl[0] = (void *)badspy_qi;
        nx_iunk_vtbl[1] = (void *)vpages; /* RW, NOT executable! */
        nx_iunk_vtbl[2] = (void *)badspy_release;
        BadSpyObj nx_iunk = { nx_iunk_vtbl, 1, NULL };
        outer_spy.im_return = &nx_iunk;
        hr = CoRegisterMallocSpy((IMallocSpy *)&outer_spy);
        CHECK(hr == E_INVALIDARG && nx_iunk.refs == 1,
              "H16P-1 CoRegisterMallocSpy NX IUnknown rejected & released (hr=0x%08lx refs=%ld)", (unsigned long)hr, (long)nx_iunk.refs);
        if (hr == S_OK) CoRevokeMallocSpy();

        /* Win11 parity: 15-slot vtable with valid IUnknown and NX slot 3 (PreAlloc) registers cleanly and skips NX slot at call time */
        void *nx_vtbl[15];
        memset(nx_vtbl, 0, sizeof(nx_vtbl));
        nx_vtbl[0] = (void *)badspy_qi;
        nx_vtbl[1] = (void *)badspy_addref;
        nx_vtbl[2] = (void *)badspy_release;
        nx_vtbl[3] = (void *)vpages; /* RW, NOT executable! */
        BadSpyObj nx_im = { nx_vtbl, 1, NULL };
        outer_spy.im_return = &nx_im;
        hr = CoRegisterMallocSpy((IMallocSpy *)&outer_spy);
        CHECK(hr == S_OK && nx_im.refs == 2,
              "H16P-1 CoRegisterMallocSpy NX PreAlloc registers (Win11 parity, hr=0x%08lx refs=%ld)", (unsigned long)hr, (long)nx_im.refs);
        if (hr == S_OK) {
            void *blk = CoTaskMemAlloc(32);
            CHECK(blk != NULL, "H16P-1 CoTaskMemAlloc skips NX PreAlloc safely");
            if (blk) CoTaskMemFree(blk);
            hr = CoRevokeMallocSpy();
            CHECK(hr == S_OK && nx_im.refs == 1,
                  "H16P-1 CoRevokeMallocSpy releases spy (hr=0x%08lx refs=%ld)", (unsigned long)hr, (long)nx_im.refs);
        }
        VirtualFree(vpages, 0, MEM_RELEASE);
    }

    /* 5b. H16P-2: CoSwitchCallContext unprobed old_obj / invalid new_obj */
    HMODULE ole = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *swctx_t)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *readstr_t)(IStream *, WCHAR **);
    swctx_t pSw = (swctx_t)GetProcAddress(ole, "CoSwitchCallContext");
    readstr_t pReadStr = (readstr_t)GetProcAddress(ole, "ReadStringStream");
    CHECK(pSw != NULL, "CoSwitchCallContext export");
    if (pSw) {
        HRESULT hr = pSw(NULL, (IUnknown **)(uintptr_t)0x10000);
        CHECK(hr == E_INVALIDARG, "H16P-2 CoSwitchCallContext bad old_obj hr=0x%08lx", (unsigned long)hr);
        IUnknown *old_ctx = (IUnknown *)(uintptr_t)0x1;
        hr = pSw((IUnknown *)(uintptr_t)0x10000, &old_ctx);
        CHECK(hr == E_INVALIDARG, "H16P-2 CoSwitchCallContext bad new_obj hr=0x%08lx", (unsigned long)hr);
    }

    /* 5c. SIB-H16IO-19: post-AppCall raw writes */
    void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc ole32 out_page");
    if (out_page) {
        DWORD oldp = 0;

        /* CoCopyProxy */
        GuardUnk proxy = { &g_gunk_vtbl, 1, out_page, PAGE_NOACCESS, NULL, 0, NULL, 0, E_NOINTERFACE };
        HRESULT hr = CoCopyProxy((IUnknown *)&proxy, (IUnknown **)out_page);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG && proxy.refs == 1,
              "SIB-H16IO-19 CoCopyProxy post-AddRef out NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)proxy.refs);

        /* CoQueryProxyBlanket */
        GuardUnk qproxy = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, out_page, PAGE_NOACCESS, E_NOINTERFACE };
        hr = CoQueryProxyBlanket((IUnknown *)&qproxy, (DWORD *)out_page, NULL, NULL, NULL, NULL, NULL, NULL);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG, "SIB-H16IO-19 CoQueryProxyBlanket post-QI out NOACCESS hr=0x%08lx", (unsigned long)hr);

        /* CoUnmarshalHresult */
        CheckStream stm = { g_cstm_vtbl, 1, out_page, 0, 0, 0, 0, { 0 }, 4, 0 };
        HRESULT val = S_FALSE;
        memcpy(stm.data, &val, 4);
        hr = CoUnmarshalHresult((IStream *)&stm, (HRESULT *)out_page);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_INVALIDARG, "SIB-H16IO-19 CoUnmarshalHresult post-Read out NOACCESS hr=0x%08lx", (unsigned long)hr);

        /* ReadStringStream */
        if (pReadStr) {
            CheckStream sstm = { g_cstm_vtbl, 1, out_page, 0, 0, 0, 0, { 0 }, 0, 0 };
            DWORD cb = 6; /* L"hi" + NUL */
            WCHAR hi[3] = { 'h', 'i', 0 };
            memcpy(sstm.data, &cb, 4);
            memcpy(sstm.data + 4, hi, 6);
            sstm.data_len = 10;
            hr = pReadStr((IStream *)&sstm, (WCHAR **)out_page);
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "SIB-H16IO-19 ReadStringStream post-Read out NOACCESS hr=0x%08lx", (unsigned long)hr);
        }

        /* DataCache::GetAdvise */
        IViewObject *vo = NULL;
        hr = CreateDataCache(NULL, &kCLSID_NULL, &kIID_IViewObject, (void **)&vo);
        CHECK(hr == S_OK && vo != NULL, "CreateDataCache IViewObject");
        if (vo) {
            GuardUnk sink = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, NULL, 0, 0 };
            CHECK(IViewObject_SetAdvise(vo, DVASPECT_CONTENT, 0, (IAdviseSink *)&sink) == S_OK, "DataCache::SetAdvise");
            sink.protect_on_addref = out_page;
            sink.protect_flags = PAGE_NOACCESS;
            DWORD asp = 0, advf = 0;
            hr = IViewObject_GetAdvise(vo, &asp, &advf, (IAdviseSink **)out_page);
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && sink.refs == 2,
                  "SIB-H16IO-19 DataCache::GetAdvise post-AddRef out NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)sink.refs);
            sink.protect_on_addref = NULL;
            IViewObject_Release(vo);
            CHECK(sink.refs == 1, "DataCache released sink");
        }

        /* DefaultHandler::GetClientSite */
        IOleObject *oo = NULL;
        hr = OleCreateDefaultHandler(&kCLSID_TestReg, NULL, &kIID_IOleObject, (void **)&oo);
        CHECK(hr == S_OK && oo != NULL, "OleCreateDefaultHandler IOleObject");
        if (oo) {
            GuardUnk site = { &g_gunk_vtbl, 1, NULL, 0, NULL, 0, NULL, 0, 0 };
            CHECK(IOleObject_SetClientSite(oo, (IOleClientSite *)&site) == S_OK, "DefaultHandler::SetClientSite");
            site.protect_on_addref = out_page;
            site.protect_flags = PAGE_NOACCESS;
            hr = IOleObject_GetClientSite(oo, (IOleClientSite **)out_page);
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && site.refs == 2,
                  "SIB-H16IO-19 DefaultHandler::GetClientSite post-AddRef out NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)site.refs);
            site.protect_on_addref = NULL;
            IOleObject_Release(oo);
            CHECK(site.refs == 1, "DefaultHandler released site");
        }

        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* 5d. SIB-H16CB2-14: guest-addressable pointers in ClassMoniker, DataCache::Save, DefaultHandler::InitNew */
    IMoniker *cm = NULL;
    HRESULT hr = CreateClassMoniker(&kCLSID_TestReg, &cm);
    CHECK(hr == S_OK && cm != NULL, "CreateClassMoniker");
    if (cm) {
        IPersistStream *ps = NULL;
        if (IMoniker_QueryInterface(cm, &kIID_IPersistStream, (void **)&ps) == S_OK && ps) {
            CheckStream cstm = { g_cstm_vtbl, 1, NULL, 0, 0, 0, 0, { 0 }, 0, 0 };
            /* Put extra data bytes into ClassMoniker via Load, then Save and verify all IStream buffers are guest-committed */
            struct { GUID clsid; ULONG bytes; WCHAR text[4]; } payload = { kCLSID_TestReg, 8, { 'a', 'b', 'c', 0 } };
            memcpy(cstm.data, &payload, sizeof(payload));
            cstm.data_len = sizeof(payload);
            hr = IPersistStream_Load(ps, (IStream *)&cstm);
            CHECK(hr == S_OK && cstm.read_calls >= 2 && cstm.saw_non_guest_ptr == 0,
                  "SIB-H16CB2-14 ClassMoniker::Load guest buf (hr=0x%08lx reads=%d bad=%d)", (unsigned long)hr, cstm.read_calls, cstm.saw_non_guest_ptr);
            cstm.pos = 0; cstm.data_len = 0; cstm.saw_non_guest_ptr = 0; cstm.write_calls = 0;
            hr = IPersistStream_Save(ps, (IStream *)&cstm, FALSE);
            CHECK(hr == S_OK && cstm.write_calls >= 2 && cstm.saw_non_guest_ptr == 0,
                  "SIB-H16CB2-14 ClassMoniker::Save guest buf (hr=0x%08lx writes=%d bad=%d)", (unsigned long)hr, cstm.write_calls, cstm.saw_non_guest_ptr);
            IPersistStream_Release(ps);
        }
        IMoniker_Release(cm);
    }

    /* DefaultHandler::InitNew -> ole_stream passes "\1Ole" name & header to IStorage::CreateStream / IStream::Write */
    IPersistStorage *dh_ps = NULL;
    hr = OleCreateDefaultHandler(&kCLSID_TestReg, NULL, &kIID_IPersistStg, (void **)&dh_ps);
    CHECK(hr == S_OK && dh_ps != NULL, "OleCreateDefaultHandler IPersistStorage");
    if (dh_ps) {
        CheckStream child = { g_cstm_vtbl, 1, NULL, 0, 0, 0, 0, { 0 }, 0, 0 };
        CheckStorage stg = { g_cstg_vtbl, 1, 0, 0, 0, &child };
        hr = IPersistStorage_InitNew(dh_ps, (IStorage *)&stg);
        CHECK(hr == S_OK && stg.create_calls >= 1 && stg.saw_non_guest_name == 0 && child.write_calls >= 1 && child.saw_non_guest_ptr == 0,
              "SIB-H16CB2-14 DefaultHandler::ole_stream guest ptrs (hr=0x%08lx bad_nm=%d bad_wr=%d)",
              (unsigned long)hr, stg.saw_non_guest_name, child.saw_non_guest_ptr);
        IPersistStorage_Release(dh_ps);
    }

    /* DataCache::Save -> OpenStream("\1Ole") & CreateStream("\2OlePres000") + write_stream_all */
    IOleCache *oc = NULL;
    hr = CreateDataCache(NULL, &kCLSID_NULL, &kIID_IOleCache, (void **)&oc);
    CHECK(hr == S_OK && oc != NULL, "CreateDataCache IOleCache");
    if (oc) {
        FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        CHECK(IOleCache_Cache(oc, &fmt, 0, &conn) == S_OK, "DataCache::Cache CF_DIB");
        IPersistStorage *dc_ps = NULL;
        if (IOleCache_QueryInterface(oc, &kIID_IPersistStg, (void **)&dc_ps) == S_OK && dc_ps) {
            CheckStream child = { g_cstm_vtbl, 1, NULL, 0, 0, 0, 0, { 0 }, 0, 0 };
            CheckStorage stg = { g_cstg_vtbl, 1, 0, 0, 0, &child };
            hr = IPersistStorage_Save(dc_ps, (IStorage *)&stg, FALSE);
            CHECK(hr == S_OK && stg.open_calls >= 1 && stg.saw_non_guest_name == 0 && child.saw_non_guest_ptr == 0,
                  "SIB-H16CB2-14 DataCache::Save guest ptrs (hr=0x%08lx opens=%d bad_nm=%d bad_wr=%d)",
                  (unsigned long)hr, stg.open_calls, stg.saw_non_guest_name, child.saw_non_guest_ptr);
            IPersistStorage_Release(dc_ps);
        }
        IOleCache_Release(oc);
    }
}

/* ================================================================== 6. com_runtime.cpp (SIB-H16IO-18) */

static void test_com_runtime_register(void)
{
    void *cookie_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cookie_page != NULL, "VirtualAlloc cookie_page");
    if (!cookie_page) return;
    DWORD oldp = 0;

    GuardUnk cf = { &g_gunk_vtbl, 1, cookie_page, PAGE_NOACCESS, NULL, 0, NULL, 0, 0 };
    HRESULT hr = CoRegisterClassObject(&kCLSID_TestReg, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, (DWORD *)cookie_page);
    VirtualProtect(cookie_page, 4096, PAGE_READWRITE, &oldp);
    CHECK(hr == E_INVALIDARG && cf.refs == 1,
          "SIB-H16IO-18 CoRegisterClassObject post-AddRef cookie NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)cf.refs);

    /* Verify class object was NOT left orphaned in classes table */
    void *got = NULL;
    HRESULT ghr = CoGetClassObject(&kCLSID_TestReg, CLSCTX_INPROC_SERVER, NULL, &kIID_IUnknown, &got);
    CHECK(ghr == REGDB_E_CLASSNOTREG && got == NULL,
          "SIB-H16IO-18 CoRegisterClassObject rollback removed class (ghr=0x%08lx)", (unsigned long)ghr);
    if (got) IUnknown_Release((IUnknown *)got);

    /* R1-5: RunningObjectTable::Register post-AppCall cookie NOACCESS -> E_POINTER + rot_revoke rollback */
    IRunningObjectTable *rot = NULL;
    hr = GetRunningObjectTable(0, &rot);
    CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=0x%08lx", (unsigned long)hr);
    if (rot) {
        IMoniker *mk = NULL;
        hr = CreateItemMoniker(L"!", L"tt_h16_p127_rot_test", &mk);
        CHECK(hr == S_OK && mk != NULL, "CreateItemMoniker hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            GuardUnk robj = { &g_gunk_vtbl, 1, cookie_page, PAGE_NOACCESS, NULL, 0, NULL, 0, 0 };
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&robj, mk, (DWORD *)cookie_page);
            VirtualProtect(cookie_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && robj.refs == 1,
                  "R1-5 ROT::Register post-AddRef cookie NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)robj.refs);
            CHECK(IRunningObjectTable_IsRunning(rot, mk) != S_OK, "R1-5 ROT::Register rollback removed entry");
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }

    VirtualFree(cookie_page, 0, MEM_RELEASE);
}

/* ================================================================== 7. propsys.cpp (SIB-H16IO-23) */

typedef struct GuardPsUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    void *protect_page;
    int protect_on_call;
    int call_num;
    HRESULT ret_hr;
    int bad_pss_on_call;
} GuardPsUnk;

static HRESULT STDMETHODCALLTYPE gps_qi(IUnknown *t, REFIID riid, void **ppv)
{
    (void)riid;
    GuardPsUnk *s = (GuardPsUnk *)t;
    s->call_num++;
    if (ppv) *ppv = NULL;
    if (s->bad_pss_on_call && s->call_num == s->bad_pss_on_call) {
        if (ppv) *ppv = (void *)(uintptr_t)0x10000;
        return S_OK;
    }
    if (s->protect_page && s->call_num == s->protect_on_call) {
        DWORD old = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return s->ret_hr;
}
static ULONG STDMETHODCALLTYPE gps_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((GuardPsUnk *)t)->refs); }
static ULONG STDMETHODCALLTYPE gps_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((GuardPsUnk *)t)->refs); }
static const IUnknownVtbl g_gps_vtbl = { gps_qi, gps_addref, gps_release };

static void test_propsys_postio(void)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibraryA propsys.dll");
    if (!ps) return;
    typedef HRESULT (WINAPI *ps_from_obj_t)(IUnknown *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *ps_mux_t)(IUnknown **, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *ps_get_sys_t)(REFIID, void **);
    ps_from_obj_t pFromObj = (ps_from_obj_t)GetProcAddress(ps, "PSCreatePropertyStoreFromObject");
    ps_mux_t pMux = (ps_mux_t)GetProcAddress(ps, "PSCreateMultiplexPropertyStore");
    ps_get_sys_t pGetSys = (ps_get_sys_t)GetProcAddress(ps, "PSGetPropertySystem");
    CHECK(pFromObj && pMux && pGetSys, "propsys exports");
    if (!pFromObj || !pMux || !pGetSys) return;

    void *p_ppv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *p_iid = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p_ppv && p_iid, "VirtualAlloc propsys pages");
    if (!p_ppv || !p_iid) return;
    DWORD oldp = 0;

    /* 7a. PSCreatePropertyStoreFromObject: QI for IPropertyStoreCache unmaps ppv */
    GuardPsUnk obj = { &g_gps_vtbl, 1, p_ppv, 2, 0, E_NOINTERFACE, 0 };
    HRESULT hr = pFromObj((IUnknown *)&obj, STGM_READ, &kIID_IPropStoreCache, (void **)p_ppv);
    VirtualProtect(p_ppv, 4096, PAGE_READWRITE, &oldp);
    CHECK(hr == E_POINTER, "SIB-H16IO-23 PSCreatePropertyStoreFromObject post-QI ppv NOACCESS hr=0x%08lx", (unsigned long)hr);

    /* 7a2. R1-3: PSCreatePropertyStoreFromObject: QI for IPropertySetStorage returns unmapped ptr -> E_INVALIDARG */
    GuardPsUnk bad_pss = { &g_gps_vtbl, 1, NULL, 0, 0, E_NOINTERFACE, 2 };
    void *bad_out = NULL;
    hr = pFromObj((IUnknown *)&bad_pss, STGM_READ, &kIID_IPropertyStore, &bad_out);
    CHECK(hr == E_INVALIDARG && bad_out == NULL, "R1-3 PSCreatePropertyStoreFromObject bad pss hr=0x%08lx", (unsigned long)hr);

    /* 7b. PSCreateMultiplexPropertyStore: QI unmaps riid -> must still succeed using snapshotted riid! */
    memcpy(p_iid, &kIID_IPropertyStore, sizeof(GUID));
    GuardPsUnk st1 = { &g_gps_vtbl, 1, p_iid, 1, 0, E_NOINTERFACE, 0 };
    IUnknown *arr[1] = { (IUnknown *)&st1 };
    void *out_store = NULL;
    hr = pMux(arr, 1, (const GUID *)p_iid, &out_store);
    VirtualProtect(p_iid, 4096, PAGE_READWRITE, &oldp);
    CHECK(hr == S_OK && out_store != NULL,
          "SIB-H16IO-23 PSCreateMultiplexPropertyStore snapshotted riid hr=0x%08lx out=%p", (unsigned long)hr, out_store);
    if (out_store) IUnknown_Release((IUnknown *)out_store);

    /* 7c. PSCreateMultiplexPropertyStore: QI unmaps ppv -> must return E_POINTER without crashing */
    GuardPsUnk st2 = { &g_gps_vtbl, 1, p_ppv, 1, 0, E_NOINTERFACE, 0 };
    arr[0] = (IUnknown *)&st2;
    hr = pMux(arr, 1, &kIID_IPropertyStore, (void **)p_ppv);
    VirtualProtect(p_ppv, 4096, PAGE_READWRITE, &oldp);
    CHECK(hr == E_POINTER, "SIB-H16IO-23 PSCreateMultiplexPropertyStore post-QI ppv NOACCESS hr=0x%08lx", (unsigned long)hr);

    /* 7d. PropSysStoreFactoryTearOff::GetPropertyStore: QI unmaps riid / ppv */
    typedef struct IPropStoreFactVtbl {
        HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG   (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *GetPropertyStore)(void *, DWORD, IUnknown *, REFIID, void **);
    } IPropStoreFactVtbl;
    typedef struct IPropStoreFact { const IPropStoreFactVtbl *lpVtbl; } IPropStoreFact;
    IPropStoreFact *psf = NULL;
    hr = pGetSys(&kIID_IPropStoreFact, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "PSGetPropertySystem(IPropertyStoreFactory) hr=0x%08lx", (unsigned long)hr);
    if (psf) {
        memcpy(p_iid, &kIID_IPropertyStore, sizeof(GUID));
        GuardPsUnk fac = { &g_gps_vtbl, 1, p_iid, 1, 0, E_NOINTERFACE, 0 };
        void *got = NULL;
        hr = psf->lpVtbl->GetPropertyStore(psf, 0, (IUnknown *)&fac, (const GUID *)p_iid, &got);
        VirtualProtect(p_iid, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == S_OK && got != NULL,
              "SIB-H16IO-23 GetPropertyStore snapshotted riid hr=0x%08lx got=%p", (unsigned long)hr, got);
        if (got) IUnknown_Release((IUnknown *)got);

        GuardPsUnk fac2 = { &g_gps_vtbl, 1, p_ppv, 1, 0, E_NOINTERFACE, 0 };
        hr = psf->lpVtbl->GetPropertyStore(psf, 0, (IUnknown *)&fac2, &kIID_IPropertyStore, (void **)p_ppv);
        VirtualProtect(p_ppv, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_POINTER, "SIB-H16IO-23 GetPropertyStore post-QI ppv NOACCESS hr=0x%08lx", (unsigned long)hr);
        psf->lpVtbl->Release(psf);
    }

    VirtualFree(p_ppv, 0, MEM_RELEASE);
    VirtualFree(p_iid, 0, MEM_RELEASE);
}

/* ================================================================== 8. IOCP / WS2 / Registry sanity */

static DWORD WINAPI blocking_pipe_reader(void *arg)
{
    HANDLE hr = (HANDLE)arg;
    char buf[16];
    DWORD got = 0;
    ReadFile(hr, buf, sizeof(buf), &got, NULL);
    return 0;
}

static volatile LONG g_reg_stop = 0;
static DWORD WINAPI reg_hammer_thread(void *arg)
{
    HKEY hk = (HKEY)arg;
    DWORD v = 0;
    while (!InterlockedCompareExchange(&g_reg_stop, 0, 0)) {
        v++;
        RegSetValueExW(hk, L"v", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
        if ((v & 7) == 0) RegFlushKey(hk);
    }
    return 0;
}

static void test_iocp_ws2_reg(void)
{
    /* 8a. GetOverlappedResult / GetOverlappedResultEx fast & slow paths */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Internal = 0;
    ov.InternalHigh = 42;
    DWORD n = 0;
    SetLastError(123);
    CHECK(GetOverlappedResult(NULL, &ov, &n, FALSE) && n == 42 && GetLastError() == 0, "GetOverlappedResult completed");
    n = 0;
    SetLastError(123);
    CHECK(GetOverlappedResultEx(NULL, &ov, &n, 0, FALSE) && n == 42 && GetLastError() == 0, "GetOverlappedResultEx completed");
    ov.Internal = 0x103 /* STATUS_PENDING */;
    CHECK(!GetOverlappedResult(NULL, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE, "GetOverlappedResult pending poll");
    CHECK(!GetOverlappedResultEx(NULL, &ov, &n, 0, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE, "GetOverlappedResultEx pending poll");
    ov.Internal = (ULONG_PTR)0xC0000011u /* STATUS_END_OF_FILE */;
    ov.InternalHigh = 7;
    n = 0;
    CHECK(!GetOverlappedResult(NULL, &ov, &n, FALSE) && n == 7 && GetLastError() == ERROR_HANDLE_EOF, "GetOverlappedResult EOF");

    /* 8b. sio_on_thread_gone: terminate thread blocked in sync pipe ReadFile, then close pipe cleanly */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe");
    if (pr && pw) {
        HANDLE th = CreateThread(NULL, 0, blocking_pipe_reader, pr, 0, NULL);
        CHECK(th != NULL, "CreateThread pipe reader");
        if (th) {
            Sleep(30);
            CHECK(TerminateThread(th, 1), "TerminateThread pipe reader");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "WaitForSingleObject terminated reader");
            CloseHandle(th);
        }
        CloseHandle(pw);
        CloseHandle(pr);
    }

    /* 8c. WSAGetLastError / WSASetLastError */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    WSASetLastError(WSAEWOULDBLOCK);
    CHECK(WSAGetLastError() == WSAEWOULDBLOCK, "WSAGetLastError == WSAEWOULDBLOCK");
    WSASetLastError(0);
    CHECK(WSAGetLastError() == 0, "WSAGetLastError == 0");
    WSACleanup();

    /* 8d. Registry SIB-H16IO-5: concurrent RegSetValueExW/RegFlushKey + SuspendThread/ResumeThread/TerminateThread */
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH16P127", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW");
    if (hk) {
        g_reg_stop = 0;
        HANDLE t1 = CreateThread(NULL, 0, reg_hammer_thread, hk, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, reg_hammer_thread, hk, 0, NULL);
        CHECK(t1 && t2, "CreateThread reg hammers");
        if (t1 && t2) {
            for (int i = 0; i < 8; i++) {
                Sleep(5);
                DWORD sc = SuspendThread(t2);
                CHECK(sc != (DWORD)-1, "SuspendThread reg contender %d (gle=%lu)", i, GetLastError());
                if (sc != (DWORD)-1) ResumeThread(t2);
            }
            CHECK(TerminateThread(t2, 0), "TerminateThread reg contender");
            CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "Wait terminated reg contender");
            InterlockedExchange(&g_reg_stop, 1);
            CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "Wait stopped reg hammer");
            CloseHandle(t1);
            CloseHandle(t2);
        }
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH16P127");
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-tp-exit") == 0)
        return run_child_tp_exit();

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_threadpool_nx();
    test_threadpool_exit_drain();
    test_oleaut32_sa();
    test_ole32_ext();
    test_com_runtime_register();
    test_propsys_postio();
    test_iocp_ws2_reg();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H16_SIB_P127_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SIB_P127_1440 OK\n");
    return 0;
}
