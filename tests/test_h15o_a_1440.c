/*
 * Regression test for Hunt-15 P6B Satellites Slice A (14 findings):
 *   1. H15O-1  (taskschd.cpp): MonthlyDOWTrigger::put_WeeksOfMonth OOB vector::insert on leading gap
 *   2. H15O-2  (orpc.cpp + SIB-H15P4-17): call_sta MTA/STA SEH unwind stack UAF, export_apt_override
 *      SEH wedge, and ClientChannel::SendReceive unprobed/NULL Buffer
 *   3. H15O-3  (dde.cpp): establish_raw_conv & raw_client_transaction stack RawDdeState UAF on SEH unwind
 *   4. H15O-17 (dde.cpp): x64 LPARAM sign-extension on DDE atoms >= 0xC000
 *   5. H15O-18 (dde.cpp): post-callback unprobed *pdwResult write & fallible WM_DDE_POKE/EXECUTE buffers
 *   6. H15O-5  (nonclient.cpp): tt_nc_paint UAF on w->style after owner-draw menu callback destroys window
 *   7. H15O-6  (atl.cpp): m_csWindowCreate SEH unwind, unvalidated callbacks (tt_code_callable),
 *      unprobed ATL pointers, DEVMODE over-read in AtlCreateTargetDC, CreateControlEx CallRefs/poke
 *   8. H15O-7  (ntdll_rtl_range.cpp): unvalidated conflict_cb_t, post-callback *available/*start_out
 *      unprobed writes, unprobed RtlIoEncodeMemIoResource
 *   9. H15O-8  (power_events.cpp): running/teller_on UnwindUndo when callback exits thread
 *  10. H15O-9  (services.cpp): GetServiceDisplayNameA/W & GetServiceKeyNameA/W unprobed len/raw_in/out
 *  11. H15O-10 (ntdll_rtl_ext.cpp): LocateXStateFeature / SetXStateFeaturesMask / GetXStateFeaturesMask probes
 *  12. H15O-11 (metafile.cpp): META_TEXTOUT / META_EXTTEXTOUT CP_ACP decoding (not UTF-8) & NULL check
 *  13. H15O-31 (metafile.cpp, p3_zero_empty.cpp): fallible EMF & msdelta/ddraw allocations
 *  14. H15O-13 (dstorage.cpp): DsQueue shutdown UAF when released during process exit
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <dde.h>
#include <ddeml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0151440u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;
static void *g_ro_page  = NULL;
static void *g_rw_data  = NULL; /* non-executable RW data page */

static const GUID kIID_IUnknown      = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream       = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IRpcChannelBuffer = { 0xD5F56B60, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;
typedef struct { const IUnkVtbl *vt; } IUnkObj;

static void rel_com(void *p) { if (p) ((IUnkObj *)p)->vt->Release(p); }

typedef HRESULT (WINAPI *pCoInitializeEx_t)(void *, DWORD);
typedef void    (WINAPI *pCoUninitialize_t)(void);
typedef HRESULT (WINAPI *pCoCreateInstance_t)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pCoRegisterClassObject_t)(const GUID *, void *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *pCoRevokeClassObject_t)(DWORD);
typedef HRESULT (WINAPI *pCoMarshalInterThreadInterfaceInStream_t)(const GUID *, void *, void **);
typedef HRESULT (WINAPI *pCoGetInterfaceAndReleaseStream_t)(void *, const GUID *, void **);

static pCoInitializeEx_t pCoInitializeEx;
static pCoUninitialize_t pCoUninitialize;
static pCoCreateInstance_t pCoCreateInstance;
static pCoRegisterClassObject_t pCoRegisterClassObject;
static pCoRevokeClassObject_t pCoRevokeClassObject;
static pCoMarshalInterThreadInterfaceInStream_t pCoMarshalInterThreadInterfaceInStream;
static pCoGetInterfaceAndReleaseStream_t pCoGetInterfaceAndReleaseStream;

/* ==================================================================
 * 1. H15O-1 (src/taskschd.cpp): MonthlyDOWTrigger::put_WeeksOfMonth
 * ================================================================== */
static void test_h15o_1_taskschd(void)
{
    static const GUID kCLSID_TaskScheduler = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
    static const GUID kIID_ITaskService    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };
    static const GUID kIID_IMonthlyDOWTrigger = { 0x77d025a3, 0x90fa, 0x43aa, { 0xb5,0x2e,0xcd,0xa5,0x49,0x9b,0x94,0x6a } };

    typedef struct {
        void *pad[7]; /* IUnknown(3) + IDispatch(4) */
        HRESULT (WINAPI *GetFolder)(void *, WCHAR *, void **);
        HRESULT (WINAPI *GetRunningTasks)(void *, LONG, void **);
        HRESULT (WINAPI *NewTask)(void *, DWORD, void **);
    } ITaskServiceVt;
    typedef struct {
        void *pad[7];
        HRESULT (WINAPI *get_RegistrationInfo)(void *, void **);
        HRESULT (WINAPI *put_RegistrationInfo)(void *, void *);
        HRESULT (WINAPI *get_Triggers)(void *, void **);
    } ITaskDefVt;
    typedef struct {
        void *pad[7];
        HRESULT (WINAPI *get_Count)(void *, LONG *);
        HRESULT (WINAPI *get_Item)(void *, LONG, void **);
        HRESULT (WINAPI *get__NewEnum)(void *, void **);
        HRESULT (WINAPI *Create)(void *, int, void **);
    } ITrigCollVt;
    typedef struct {
        void *pad[7 + 13]; /* IUnknown(3) + IDispatch(4) + ITrigger(13) */
        HRESULT (WINAPI *get_DaysOfWeek)(void *, short *);
        HRESULT (WINAPI *put_DaysOfWeek)(void *, short);
        HRESULT (WINAPI *get_WeeksOfMonth)(void *, short *);
        HRESULT (WINAPI *put_WeeksOfMonth)(void *, short);
        HRESULT (WINAPI *get_MonthsOfYear)(void *, short *);
        HRESULT (WINAPI *put_MonthsOfYear)(void *, short);
        HRESULT (WINAPI *get_RunOnLastWeekOfMonth)(void *, short *);
        HRESULT (WINAPI *put_RunOnLastWeekOfMonth)(void *, short);
    } IMonthlyDOWVt;

    void *svc = NULL, *def = NULL, *col = NULL, *trig = NULL, *mdow = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_TaskScheduler, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIID_ITaskService, &svc);
    CHECK(hr == S_OK && svc != NULL, "H15O-1: CoCreateInstance TaskScheduler hr=%#lx", (unsigned long)hr);
    if (!svc) return;

    hr = (*(ITaskServiceVt **)svc)->NewTask(svc, 0, &def);
    CHECK(hr == S_OK && def != NULL, "H15O-1: NewTask hr=%#lx", (unsigned long)hr);
    if (def) hr = (*(ITaskDefVt **)def)->get_Triggers(def, &col);
    CHECK(hr == S_OK && col != NULL, "H15O-1: get_Triggers hr=%#lx", (unsigned long)hr);
    if (col) hr = (*(ITrigCollVt **)col)->Create(col, 5 /* TASK_TRIGGER_MONTHLYDOW */, &trig);
    CHECK(hr == S_OK && trig != NULL, "H15O-1: Create MonthlyDOW hr=%#lx", (unsigned long)hr);
    if (trig) hr = ((IUnkObj *)trig)->vt->QueryInterface(trig, &kIID_IMonthlyDOWTrigger, &mdow);
    CHECK(hr == S_OK && mdow != NULL, "H15O-1: QI IMonthlyDOWTrigger hr=%#lx", (unsigned long)hr);

    if (mdow) {
        IMonthlyDOWVt *vt = *(IMonthlyDOWVt **)mdow;
        /* Leading-gap masks: 0x02 (2nd week), 0x04 (3rd), 0x08 (4th), 0x0A (2nd+4th) with RunOnLastWeekOfMonth */
        CHECK(vt->put_RunOnLastWeekOfMonth(mdow, -1) == S_OK, "H15O-1: put_RunOnLastWeek");
        static const short masks[] = { 0x08, 0x04, 0x02, 0x0A, 0x05, 0x0C, 0x0F };
        for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
            short got = 0, last = 0;
            CHECK(vt->put_WeeksOfMonth(mdow, masks[i]) == S_OK, "H15O-1: put_WeeksOfMonth(%#x)", masks[i]);
            CHECK(vt->get_WeeksOfMonth(mdow, &got) == S_OK && got == masks[i],
                  "H15O-1: get_WeeksOfMonth got=%#x want=%#x", got, masks[i]);
            CHECK(vt->get_RunOnLastWeekOfMonth(mdow, &last) == S_OK && last == -1,
                  "H15O-1: LastWeek preserved after mask=%#x (got=%d)", masks[i], last);
        }
    }
    rel_com(mdow); rel_com(trig); rel_com(col); rel_com(def); rel_com(svc);
}

/* ==================================================================
 * 2. H15O-2 + SIB-H15P4-17 (src/orpc.cpp)
 * ================================================================== */
static HANDLE g_orpc_entered = NULL;
static HANDLE g_orpc_release = NULL;
static HANDLE g_orpc_done    = NULL;
static volatile LONG g_orpc_qi_throw = 0;
static volatile LONG g_orpc_cf_calls = 0;
static HWND g_orpc_sta_hwnd = NULL;

typedef struct {
    IUnkVtbl unk;
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} ICFVtbl;
typedef struct { const ICFVtbl *vt; LONG refs; } MockCF;

static HRESULT WINAPI mock_cf_qi(void *self, const GUID *riid, void **out)
{
    if (InterlockedCompareExchange(&g_orpc_qi_throw, 0, 1) == 1) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 || memcmp(riid, &kIID_IClassFactory, 16) == 0) {
        InterlockedIncrement(&((MockCF *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_cf_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockCF *)self)->refs); }
static ULONG WINAPI mock_cf_rel(void *self) { return (ULONG)InterlockedDecrement(&((MockCF *)self)->refs); }
static HRESULT WINAPI mock_cf_create(void *self, void *outer, const GUID *riid, void **out)
{
    (void)self; (void)outer; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HANDLE g_orpc_caller_thread = NULL;
static volatile DWORD g_orpc_susp_rc = 0xFFFFFFFFu;
static volatile ULONGLONG g_orpc_susp_ms = 9999;

static HRESULT WINAPI mock_cf_lock(void *self, BOOL fLock)
{
    (void)self; (void)fLock;
    InterlockedIncrement(&g_orpc_cf_calls);
    if (g_orpc_entered) SetEvent(g_orpc_entered);
    if (g_orpc_release) WaitForSingleObject(g_orpc_release, 2000);
    if (g_orpc_done) SetEvent(g_orpc_done);
    return S_OK;
}
static const ICFVtbl g_mock_cf_vt = {
    { mock_cf_qi, mock_cf_addref, mock_cf_rel },
    mock_cf_create,
    mock_cf_lock
};
static MockCF g_mock_cf = { &g_mock_cf_vt, 1 };

static jmp_buf g_orpc_jmp;
static volatile int g_orpc_jmp_armed = 0;

static LRESULT CALLBACK orpc_throw_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1 && g_orpc_jmp_armed) {
        g_orpc_jmp_armed = 0;
        longjmp(g_orpc_jmp, 1);
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct orpc_mta_ctx {
    void *stream;
    HANDLE ready;
    HANDLE stop;
};
static DWORD WINAPI orpc_mta_host_thread(void *arg)
{
    struct orpc_mta_ctx *c = (struct orpc_mta_ctx *)arg;
    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IClassFactory, &g_mock_cf, &c->stream);
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 4000);
    pCoUninitialize();
    return 0;
}

static DWORD WINAPI orpc_sta_host_thread(void *arg)
{
    struct orpc_mta_ctx *c = (struct orpc_mta_ctx *)arg;
    pCoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IClassFactory, &g_mock_cf, &c->stream);
    SetEvent(c->ready);
    MSG msg;
    while (WaitForSingleObject(c->stop, 0) != WAIT_OBJECT_0) {
        DWORD r = MsgWaitForMultipleObjects(1, &c->stop, FALSE, 200, QS_ALLINPUT);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (r == WAIT_OBJECT_0) break;
    }
    pCoUninitialize();
    return 0;
}

static void invoke_lockserver_cb(void *proxy)
{
    typedef struct { const ICFVtbl *vt; } CFProxy;
    ((CFProxy *)proxy)->vt->LockServer(proxy, TRUE);
}

static __attribute__((noinline)) void scribble_stack_and_wait(HANDLE release_ev, HANDLE done_ev, volatile uint64_t *canary_ok)
{
    volatile uint64_t buf[256];
    for (int i = 0; i < 256; i++) buf[i] = 0xA5A5A5A55A5A5A5AULL ^ (uint64_t)i;
    SetEvent(release_ev);
    WaitForSingleObject(done_ev, 3000);
    Sleep(20);
    uint64_t ok = 1;
    for (int i = 0; i < 256; i++) {
        if (buf[i] != (0xA5A5A5A55A5A5A5AULL ^ (uint64_t)i)) { ok = 0; break; }
    }
    *canary_ok = ok;
}

static DWORD WINAPI orpc_suspend_check_thread(void *arg)
{
    (void)arg;
    Sleep(30); /* let caller enter wait_undo WaitForSingleObject */
    if (g_orpc_caller_thread) {
        ULONGLONG t0 = GetTickCount64();
        DWORD rc = SuspendThread(g_orpc_caller_thread);
        g_orpc_susp_ms = GetTickCount64() - t0;
        g_orpc_susp_rc = rc;
        if (rc != (DWORD)-1) ResumeThread(g_orpc_caller_thread);
    }
    if (g_orpc_release) SetEvent(g_orpc_release);
    return 0;
}

static DWORD WINAPI orpc_post_throw_thread(void *arg)
{
    (void)arg;
    if (WaitForSingleObject(g_orpc_entered, 3000) == WAIT_OBJECT_0) {
        HANDLE hSusp = CreateThread(NULL, 0, orpc_suspend_check_thread, NULL, 0, NULL);
        DWORD_PTR res = 0;
        /* CoWaitForMultipleHandles dispatches sent (QS_SENDMESSAGE) messages, not posted WM_APP */
        SendMessageTimeoutW(g_orpc_sta_hwnd, WM_APP + 1, 0, 0, SMTO_NORMAL, 1000, &res);
        if (hSusp) { WaitForSingleObject(hSusp, 3000); CloseHandle(hSusp); }
    }
    return 0;
}

static void run_orpc_unwind_case(BOOL target_mta)
{
    struct orpc_mta_ctx ctx = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    g_orpc_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_orpc_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_orpc_done    = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE hHost = CreateThread(NULL, 0, target_mta ? orpc_mta_host_thread : orpc_sta_host_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready, 3000);

    void *proxy = NULL;
    if (ctx.stream) {
        HRESULT hr = pCoGetInterfaceAndReleaseStream(ctx.stream, &kIID_IClassFactory, &proxy);
        CHECK(hr == S_OK && proxy != NULL, "H15O-2(%s): unmarshal hr=%#lx", target_mta ? "MTA" : "STA", (unsigned long)hr);
    }
    if (proxy) {
        g_orpc_caller_thread = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_orpc_caller_thread,
                        THREAD_SUSPEND_RESUME, FALSE, 0);
        g_orpc_susp_rc = 0xFFFFFFFFu;
        g_orpc_susp_ms = 9999;
        HANDLE hPost = CreateThread(NULL, 0, orpc_post_throw_thread, NULL, 0, NULL);
        volatile int caught = 0;
        g_orpc_jmp_armed = 1;
        if (setjmp(g_orpc_jmp) == 0) {
            invoke_lockserver_cb(proxy);
        } else {
            caught = 1;
        }
        g_orpc_jmp_armed = 0;
        CHECK(caught == 1, "H15O-2(%s): unwind caught=%d", target_mta ? "MTA" : "STA", caught);
        /* Reuse the popped stack frame and wait for worker/target STA to finish: stack UAF scribbles buf[] */
        volatile uint64_t canary_ok = 0;
        scribble_stack_and_wait(g_orpc_release, g_orpc_done, &canary_ok);
        CHECK(canary_ok == 1, "H15O-2(%s): stack canary corrupted by cross-thread stack UAF!", target_mta ? "MTA" : "STA");
        WaitForSingleObject(hPost, 3000);
        CloseHandle(hPost);
        if (g_orpc_caller_thread) { CloseHandle(g_orpc_caller_thread); g_orpc_caller_thread = NULL; }
        /* Review R1: wait_undo must run with at_end=false (tt_nosuspend==0) so SuspendThread does not stall */
        CHECK(g_orpc_susp_rc != (DWORD)-1 && g_orpc_susp_ms < 800,
              "H15O-2(%s): SuspendThread during unwind wait stalled (%llums, rc=%#lx)!",
              target_mta ? "MTA" : "STA", (unsigned long long)g_orpc_susp_ms, (unsigned long)g_orpc_susp_rc);
        rel_com(proxy);
    }
    SetEvent(ctx.stop);
    WaitForSingleObject(hHost, 3000);
    CloseHandle(hHost);
    CloseHandle(ctx.ready); CloseHandle(ctx.stop);
    CloseHandle(g_orpc_entered); CloseHandle(g_orpc_release); CloseHandle(g_orpc_done);
    g_orpc_entered = g_orpc_release = g_orpc_done = NULL;
}

typedef struct {
    IUnkVtbl unk;
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} MockStmVt;
typedef struct { const MockStmVt *vt; LONG refs; } MockStm;

static volatile LONG g_stm_qi_throw = 0;
static HRESULT WINAPI mock_stm_qi(void *self, const GUID *riid, void **out)
{
    if (InterlockedCompareExchange(&g_stm_qi_throw, 0, 1) == 1) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 || memcmp(riid, &kIID_IStream, 16) == 0) {
        InterlockedIncrement(&((MockStm *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_stm_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStm *)s)->refs); }
static ULONG WINAPI mock_stm_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockStm *)s)->refs); }
static HRESULT WINAPI mock_stm_read(void *s, void *p, ULONG c, ULONG *r) { (void)s; (void)p; (void)c; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI mock_stm_write(void *s, const void *p, ULONG c, ULONG *w) { (void)s; (void)p; if (w) *w = c; return S_OK; }
static HRESULT WINAPI mock_stm_seek(void *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)m; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI mock_stm_setsize(void *s, ULARGE_INTEGER l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI mock_stm_copyto(void *s, void *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)c; (void)r; (void)w; return S_OK; }
static HRESULT WINAPI mock_stm_commit(void *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mock_stm_revert(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mock_stm_lock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mock_stm_unlock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mock_stm_stat(void *s, void *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mock_stm_clone(void *s, void **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }

static const MockStmVt g_mock_stm_vt = {
    { mock_stm_qi, mock_stm_addref, mock_stm_rel },
    mock_stm_read, mock_stm_write, mock_stm_seek, mock_stm_setsize, mock_stm_copyto,
    mock_stm_commit, mock_stm_revert, mock_stm_lock, mock_stm_unlock, mock_stm_stat, mock_stm_clone
};
static MockStm g_mock_stm = { &g_mock_stm_vt, 1 };

static DWORD WINAPI orpc_stm_mta_thread(void *arg)
{
    struct orpc_mta_ctx *c = (struct orpc_mta_ctx *)arg;
    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IStream, &g_mock_stm, &c->stream);
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 4000);
    pCoUninitialize();
    return 0;
}

struct unmarshal_arg { void *stream; void *proxy; };
static void unmarshal_stm_cb(void *a)
{
    struct unmarshal_arg *u = (struct unmarshal_arg *)a;
    pCoGetInterfaceAndReleaseStream(u->stream, &kIID_IStream, &u->proxy);
}

static void test_h15o_2_orpc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = orpc_throw_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15O2ThrowWnd";
    RegisterClassW(&wc);
    g_orpc_sta_hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_orpc_sta_hwnd != NULL, "H15O-2: CreateWindow");

    if (g_orpc_sta_hwnd) {
        run_orpc_unwind_case(TRUE);
        run_orpc_unwind_case(FALSE);
        DestroyWindow(g_orpc_sta_hwnd);
        g_orpc_sta_hwnd = NULL;
    }

    /* export_apt_override SEH unwind test: cross-apartment IStream unmarshal calls tt_orpc_wrap_inproc -> tt_orpc_export_class -> export_itf -> QI */
    struct orpc_mta_ctx ctx = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE hMta = CreateThread(NULL, 0, orpc_stm_mta_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready, 3000);
    if (ctx.stream) {
        g_stm_qi_throw = 1;
        struct unmarshal_arg ua = { ctx.stream, NULL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(unmarshal_stm_cb, &ua, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H15O-2: export_apt_override SEH caught=%d code=%#lx",
              caught, (unsigned long)sn.code);
        g_stm_qi_throw = 0;
        if (ua.proxy) rel_com(ua.proxy);
    }
    SetEvent(ctx.stop);
    WaitForSingleObject(hMta, 3000);
    CloseHandle(hMta);
    CloseHandle(ctx.ready);
    CloseHandle(ctx.stop);

    /* Verify subsequent same-thread export still works (export_apt_override not wedged to MTA=0!) */
    void *stm2 = NULL;
    HRESULT hr = pCoMarshalInterThreadInterfaceInStream(&kIID_IStream, &g_mock_stm, &stm2);
    CHECK(hr == S_OK && stm2 != NULL, "H15O-2: post-unwind marshal hr=%#lx", (unsigned long)hr);
    if (stm2) rel_com(stm2);
}

/* ==================================================================
 * 3. H15O-3, H15O-17, H15O-18 (src/dde.cpp)
 * ================================================================== */
static volatile UINT_PTR g_dde_init_lp = 0;
static volatile UINT_PTR g_dde_req_lp  = 0;
static volatile int g_dde_throw_init   = 0;
static volatile int g_dde_throw_req    = 0;
static HWND g_dde_srv_hwnd = NULL;
static HWND g_dde_last_cli = NULL;

static jmp_buf g_dde_jmp;

static LRESULT CALLBACK raw_dde_srv_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x03E0 /* WM_DDE_INITIATE */) {
        WCHAR svc[64] = {0}, top[64] = {0};
        WORD a1 = LOWORD(lp), a2 = HIWORD(lp);
        if (a1) GlobalGetAtomNameW(a1, svc, 64);
        if (a2) GlobalGetAtomNameW(a2, top, 64);
        if (wcscmp(svc, L"H15O_DDE_SVC") == 0 && wcscmp(top, L"H15O_DDE_TOP") == 0) {
            g_dde_init_lp = (UINT_PTR)lp;
            g_dde_last_cli = (HWND)wp;
            if (g_dde_throw_init) {
                g_dde_throw_init = 0;
                longjmp(g_dde_jmp, 1);
            }
            ATOM r1 = GlobalAddAtomW(L"H15O_DDE_SVC");
            ATOM r2 = GlobalAddAtomW(L"H15O_DDE_TOP");
            SendMessageW((HWND)wp, 0x03E4 /* WM_DDE_ACK */, (WPARAM)h, MAKELPARAM(r1, r2));
        }
        return 0;
    }
    if (m == 0x03E6 /* WM_DDE_REQUEST */) {
        g_dde_req_lp = (UINT_PTR)lp;
        if (g_dde_throw_req) {
            g_dde_throw_req = 0;
            longjmp(g_dde_jmp, 1);
        }
        WORD aItem = HIWORD(lp);
        LPARAM ack_lp = PackDDElParam(0x03E4, 0x8000 /* DDE_FACK */, aItem);
        PostMessageW((HWND)wp, 0x03E4, (WPARAM)h, ack_lp);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct dde_conn_arg { DWORD inst; HSZ svc; HSZ top; HCONV res; };
static void dde_connect_cb(void *a)
{
    struct dde_conn_arg *p = (struct dde_conn_arg *)a;
    p->res = DdeConnect(p->inst, p->svc, p->top, NULL);
}

struct dde_tx_arg { HCONV conv; HSZ item; DWORD *pdwRes; HDDEDATA res; };
static void dde_tx_cb(void *a)
{
    struct dde_tx_arg *p = (struct dde_tx_arg *)a;
    p->res = DdeClientTransaction(NULL, 0, p->conv, p->item, CF_TEXT, XTYP_REQUEST, 1000, p->pdwRes);
}

static DWORD *g_dde_prot_res = NULL;
static HDDEDATA CALLBACK dde_cb_prot(UINT type, UINT fmt, HCONV hconv, HSZ h1, HSZ h2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)fmt; (void)hconv; (void)h1; (void)h2; (void)hdata; (void)d1; (void)d2;
    if (type == XTYP_CONNECT) return (HDDEDATA)TRUE;
    if (type == XTYP_POKE && g_dde_prot_res) {
        DWORD old = 0;
        VirtualProtect(g_dde_prot_res, 4096, PAGE_READONLY, &old);
        return (HDDEDATA)DDE_FACK;
    }
    return NULL;
}

static void test_h15o_3_17_18_dde(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = raw_dde_srv_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15O_RawDdeSrv";
    RegisterClassW(&wc);
    g_dde_srv_hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_dde_srv_hwnd != NULL, "H15O-3/17: CreateWindow raw DDE server");

    DWORD inst_cli = 0, inst = 0;
    UINT ir_cli = DdeInitializeW(&inst_cli, dde_cb_prot, APPCMD_CLIENTONLY, 0);
    UINT ir = DdeInitializeW(&inst, dde_cb_prot, APPCLASS_STANDARD | CBF_FAIL_CONNECTIONS, 0);
    CHECK(ir_cli == DMLERR_NO_ERROR && inst_cli != 0 && ir == DMLERR_NO_ERROR && inst != 0,
          "H15O-3/17: DdeInitializeW cli=%u srv=%u", ir_cli, ir);
    if (inst_cli && g_dde_srv_hwnd) {
        HSZ hSvc = DdeCreateStringHandleW(inst_cli, L"H15O_DDE_SVC", CP_WINUNICODE);
        HSZ hTop = DdeCreateStringHandleW(inst_cli, L"H15O_DDE_TOP", CP_WINUNICODE);
        HSZ hItm = DdeCreateStringHandleW(inst_cli, L"H15O_ITEM", CP_WINUNICODE);

        /* H15O-3: unwind during establish_raw_conv */
        g_dde_throw_init = 1;
        g_dde_last_cli = NULL;
        struct dde_conn_arg ca = { inst_cli, hSvc, hTop, NULL };
        volatile int caught = 0;
        if (setjmp(g_dde_jmp) == 0) dde_connect_cb(&ca); else caught = 1;
        CHECK(caught == 1, "H15O-3: init unwind caught=%d (flag=%d)", caught, g_dde_throw_init);
        /* Verify client window was destroyed or its GWLP_USERDATA cleared (no dangling stack ptr!) */
        if (g_dde_last_cli) {
            CHECK(!IsWindow(g_dde_last_cli) || GetWindowLongPtrW(g_dde_last_cli, GWLP_USERDATA) == 0,
                  "H15O-3: establish_raw_conv left dangling GWLP_USERDATA on unwind!");
        }

        /* H15O-17: normal raw DDE connect + request -> check x64 upper 32 bits == 0 */
        g_dde_init_lp = 0;
        g_dde_req_lp = 0;
        HCONV conv = DdeConnect(inst_cli, hSvc, hTop, NULL);
        CHECK(conv != NULL, "H15O-17: raw DdeConnect failed err=%u", DdeGetLastError(inst_cli));
#ifdef __x86_64__
        CHECK((g_dde_init_lp >> 32) == 0, "H15O-17: WM_DDE_INITIATE lParam sign-extended: %#llx",
              (unsigned long long)g_dde_init_lp);
#endif
        if (conv) {
            /* H15O-3: unwind during raw_client_transaction */
            g_dde_throw_req = 1;
            struct dde_tx_arg ta = { conv, hItm, NULL, NULL };
            caught = 0;
            if (setjmp(g_dde_jmp) == 0) dde_tx_cb(&ta); else caught = 1;
            CHECK(caught == 1, "H15O-3: raw tx unwind caught=%d", caught);
#ifdef __x86_64__
            CHECK((g_dde_req_lp >> 32) == 0, "H15O-17: WM_DDE_REQUEST lParam sign-extended: %#llx",
                  (unsigned long long)g_dde_req_lp);
#endif
            /* Send a follow-up WM_DDE_ACK to g_dde_last_cli to verify GWLP_USERDATA was cleared (no stack UAF) */
            if (g_dde_last_cli && IsWindow(g_dde_last_cli)) {
                CHECK(GetWindowLongPtrW(g_dde_last_cli, GWLP_USERDATA) == 0,
                      "H15O-3: raw_client_transaction left dangling GWLP_USERDATA on SEH unwind!");
            }
            DdeDisconnect(conv);
        }
        DdeFreeStringHandle(inst_cli, hItm);
        DdeFreeStringHandle(inst_cli, hTop);
        DdeFreeStringHandle(inst_cli, hSvc);
        DdeUninitialize(inst_cli);
    }
    if (inst) DdeUninitialize(inst);

    /* H15O-18: post-callback unprobed *pdwResult write */
    inst = 0;
    if (DdeInitializeW(&inst, dde_cb_prot, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR && inst) {
        HSZ hLocal = DdeCreateStringHandleW(inst, L"H15O_LOCAL_SVC", CP_WINUNICODE);
        HSZ hTop   = DdeCreateStringHandleW(inst, L"H15O_DDE_TOP", CP_WINUNICODE);
        HSZ hItm   = DdeCreateStringHandleW(inst, L"H15O_ITEM", CP_WINUNICODE);
        DdeNameService(inst, hLocal, NULL, DNS_REGISTER);
        HCONV lconv = DdeConnect(inst, hLocal, hTop, NULL);
        CHECK(lconv != NULL, "H15O-18: local DdeConnect failed");
        if (lconv) {
            DWORD *res_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(res_page != NULL, "H15O-18: VirtualAlloc");
            if (res_page) {
                g_dde_prot_res = res_page;
                BYTE payload[4] = { 1, 2, 3, 4 };
                HDDEDATA hd = DdeClientTransaction(payload, 4, lconv, hItm, CF_TEXT, XTYP_POKE, 1000, res_page);
                CHECK(hd == NULL, "H15O-18: expected NULL when pdwResult turned RO in callback");
                g_dde_prot_res = NULL;
                VirtualFree(res_page, 0, MEM_RELEASE);
            }
            DdeDisconnect(lconv);
        }
        DdeNameService(inst, hLocal, NULL, DNS_UNREGISTER);
        DdeFreeStringHandle(inst, hLocal);
        DdeFreeStringHandle(inst, hItm);
        DdeFreeStringHandle(inst, hTop);
        DdeUninitialize(inst);
    }
    if (g_dde_srv_hwnd) DestroyWindow(g_dde_srv_hwnd);
}

/* ==================================================================
 * 4. H15O-5 (src/nonclient.cpp): tt_nc_paint UAF after owner-draw menu
 * ================================================================== */
static volatile int g_nc_draw_destroyed = 0;
static LRESULT CALLBACK nc_destroy_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        mi->itemWidth = 40;
        mi->itemHeight = 20;
        return TRUE;
    }
    if (m == WM_DRAWITEM) {
        if (!g_nc_draw_destroyed) {
            g_nc_draw_destroyed = 1;
            DestroyWindow(h);
        }
        return TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h15o_5_nonclient(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = nc_destroy_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15O5_NcDestroyWnd";
    RegisterClassW(&wc);

    HMENU hm = CreateMenu();
    AppendMenuW(hm, MF_OWNERDRAW, 1001, (LPCWSTR)(uintptr_t)0x1234);
    g_nc_draw_destroyed = 0;
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"NC",
                             WS_OVERLAPPEDWINDOW | WS_HSCROLL | WS_VSCROLL,
                             10, 10, 240, 180, NULL, hm, wc.hInstance, NULL);
    CHECK(h != NULL, "H15O-5: CreateWindow");
    if (h) {
        /* Set scroll ranges so both scrollbars & sizebox are active, then show & trigger WM_NCPAINT */
        SetScrollRange(h, SB_HORZ, 0, 100, FALSE);
        SetScrollRange(h, SB_VERT, 0, 100, FALSE);
        ShowWindow(h, SW_SHOW);
        if (IsWindow(h)) SendMessageW(h, WM_NCPAINT, 1, 0);
        CHECK(g_nc_draw_destroyed == 1 && !IsWindow(h),
              "H15O-5: owner-draw menu callback destroyed window during WM_NCPAINT (got=%d alive=%d)",
              g_nc_draw_destroyed, IsWindow(h));
        if (IsWindow(h)) DestroyWindow(h);
    }
}

/* ==================================================================
 * 5. H15O-6 (src/atl.cpp): probes, tt_code_callable, DEVMODE, UnwindUndo
 * ================================================================== */
typedef struct {
    IUnkVtbl unk;
    HRESULT (WINAPI *Read)(void *, const WCHAR *, void *, void *);
    HRESULT (WINAPI *Write)(void *, const WCHAR *, void *);
} MockPropBagVt;
typedef struct { const MockPropBagVt *vt; LONG refs; } MockPropBag;

static HRESULT WINAPI mock_pb_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_pb_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPropBag *)s)->refs); }
static ULONG   WINAPI mock_pb_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockPropBag *)s)->refs); }
static HRESULT WINAPI mock_pb_read(void *s, const WCHAR *name, void *pvar, void *err)
{
    (void)s; (void)name; (void)err;
    /* VARIANT layout: WORD vt (+0), WORD r1..r3 (+2..+6), LONG lVal (+8) */
    *(WORD *)pvar = 3 /* VT_I4 */;
    *(LONG *)((BYTE *)pvar + 8) = 0x12345678;
    return S_OK;
}
static HRESULT WINAPI mock_pb_write(void *s, const WCHAR *name, void *pvar) { (void)s; (void)name; (void)pvar; return S_OK; }
static const MockPropBagVt g_mock_pb_vt = {
    { mock_pb_qi, mock_pb_addref, mock_pb_rel }, mock_pb_read, mock_pb_write
};

static void test_h15o_6_atl(void)
{
    HMODULE ma = LoadLibraryA("atl.dll");
    CHECK(ma != NULL, "H15O-6: LoadLibrary(atl.dll)");
    if (!ma) return;

    typedef HRESULT (WINAPI *pAtlInternalQI)(void *, const void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pAtlModRegSrv)(void *, BOOL, const GUID *);
    typedef HRESULT (WINAPI *pAtlModUnregSrv)(void *, BOOL, const GUID *);
    typedef HRESULT (WINAPI *pAtlModRevoke)(void *);
    typedef HRESULT (WINAPI *pAtlModLoadTL)(void *, const WCHAR *, WCHAR **, void **);
    typedef WORD    (WINAPI *pAtlRegWciW)(void *, void *, WNDPROC *);
    typedef WORD    (WINAPI *pAtlRegWciA)(void *, void *, WNDPROC *);
    typedef HDC     (WINAPI *pAtlCreateTargetDC)(HDC, const void *);
    typedef HRESULT (WINAPI *pAtlPSLoad)(void *, void *, void *, void *);

    pAtlInternalQI    fnQI     = (pAtlInternalQI)(void *)GetProcAddress(ma, "AtlInternalQueryInterface");
    pAtlModRegSrv     fnRegS   = (pAtlModRegSrv)(void *)GetProcAddress(ma, "AtlModuleRegisterServer");
    pAtlModUnregSrv   fnUnregS = (pAtlModUnregSrv)(void *)GetProcAddress(ma, "AtlModuleUnregisterServerEx");
    pAtlModRevoke     fnRevoke = (pAtlModRevoke)(void *)GetProcAddress(ma, "AtlModuleRevokeClassObjects");
    pAtlModLoadTL     fnLoadTL = (pAtlModLoadTL)(void *)GetProcAddress(ma, "AtlModuleLoadTypeLib");
    pAtlRegWciW       fnWciW   = (pAtlRegWciW)(void *)GetProcAddress(ma, "AtlModuleRegisterWndClassInfoW");
    pAtlRegWciA       fnWciA   = (pAtlRegWciA)(void *)GetProcAddress(ma, "AtlModuleRegisterWndClassInfoA");
    pAtlCreateTargetDC fnTDC   = (pAtlCreateTargetDC)(void *)GetProcAddress(ma, "AtlCreateTargetDC");
    pAtlPSLoad        fnPSL    = (pAtlPSLoad)(void *)GetProcAddress(ma, "AtlIPersistStreamInit_Load");

    CHECK(fnQI && fnRegS && fnUnregS && fnRevoke && fnLoadTL && fnWciW && fnWciA && fnTDC && fnPSL,
          "H15O-6: required atl.dll exports present");

    /* 5a. AtlInternalQueryInterface with non-executable callback in pFunc */
    if (fnQI) {
        struct { const GUID *piid; DWORD_PTR dw; void *pFunc; } entries[2];
        memset(entries, 0, sizeof(entries));
        entries[0].piid = &kIID_IClassFactory;
        entries[0].pFunc = g_rw_data; /* non-executable! */
        void *out = NULL;
        int dummy = 0;
        HRESULT hr = fnQI(&dummy, entries, &kIID_IClassFactory, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H15O-6: AtlInternalQI non-exec pFunc hr=%#lx", (unsigned long)hr);
        /* Unprobed pEntries */
        hr = fnQI(&dummy, g_noaccess, &kIID_IClassFactory, &out);
        CHECK(hr == E_INVALIDARG, "H15O-6: AtlInternalQI bad pEntries hr=%#lx", (unsigned long)hr);
    }

    /* 5b. AtlModuleRegisterServer / UnregisterServerEx with non-executable pfnUpdateRegistry */
    if (fnRegS && fnUnregS) {
        struct {
            const GUID *pclsid;
            void *pfnUpdateRegistry;
            void *pfnGetClassObject;
            void *pfnCreateInstance;
            void *pCF;
            DWORD dwRegister;
            void *pfnGetObjectDescription;
            void *pfnGetCategoryMap;
            void *pfnObjectMain;
        } map[2];
        memset(map, 0, sizeof(map));
        map[0].pclsid = &kIID_IClassFactory;
        map[0].pfnUpdateRegistry = g_rw_data; /* non-executable! */
        struct {
            UINT cbSize;
            HINSTANCE h1, h2, h3;
            void *pObjMap;
        } mod;
        memset(&mod, 0, sizeof(mod));
        mod.cbSize = sizeof(mod);
        mod.pObjMap = map;
        CHECK(fnRegS(&mod, FALSE, NULL) == E_INVALIDARG, "H15O-6: AtlModuleRegisterServer non-exec callback");
        CHECK(fnUnregS(&mod, FALSE, NULL) == E_INVALIDARG, "H15O-6: AtlModuleUnregisterServerEx non-exec callback");
        CHECK(fnRegS(g_noaccess, FALSE, NULL) == E_INVALIDARG, "H15O-6: AtlModuleRegisterServer bad pM");
    }

    /* 5c. AtlModuleRevokeClassObjects & AtlModuleLoadTypeLib with invalid pointers */
    if (fnRevoke) {
        CHECK(fnRevoke(g_noaccess) == E_INVALIDARG, "H15O-6: AtlModuleRevokeClassObjects bad pM");
    }
    if (fnLoadTL) {
        WCHAR *bstr = NULL;
        void *tl = NULL;
        CHECK(fnLoadTL(g_noaccess, NULL, &bstr, &tl) == E_POINTER, "H15O-6: AtlModuleLoadTypeLib bad pM");
        BYTE mod_buf[512] = {0};
        CHECK(fnLoadTL(mod_buf, (const WCHAR *)g_noaccess, &bstr, &tl) < 0, "H15O-6: AtlModuleLoadTypeLib bad lpszIndex");
        CHECK(fnLoadTL(mod_buf, NULL, (WCHAR **)g_ro_page, &tl) == E_POINTER, "H15O-6: AtlModuleLoadTypeLib RO pbstrPath");
    }

    /* 5d. AtlModuleRegisterWndClassInfoW/A with unprobed pm / wci */
    if (fnWciW && fnWciA) {
        CHECK(fnWciW(g_noaccess, g_noaccess, NULL) == 0, "H15O-6: AtlModuleRegisterWndClassInfoW bad ptrs");
        CHECK(fnWciA(g_noaccess, g_noaccess, NULL) == 0, "H15O-6: AtlModuleRegisterWndClassInfoA bad ptrs");
    }

    /* 5e. AtlCreateTargetDC with truncated DEVMODEW inside DVTARGETDEVICE */
    if (fnTDC) {
        struct {
            DWORD tdSize;
            WORD drv, dev, prt, dm;
            WCHAR drv_name[10]; /* "WINSPOOL\0" */
            WCHAR dev_name[8];  /* "DISPLAY\0" */
            BYTE trunc_dm[8];   /* far shorter than sizeof(DEVMODEW) = 220! */
        } td;
        memset(&td, 0, sizeof(td));
        td.tdSize = sizeof(td);
        td.drv = (WORD)((BYTE *)td.drv_name - (BYTE *)&td);
        td.dev = (WORD)((BYTE *)td.dev_name - (BYTE *)&td);
        td.dm  = (WORD)(td.trunc_dm - (BYTE *)&td);
        memcpy(td.drv_name, L"DISPLAY", sizeof(L"DISPLAY"));
        memcpy(td.dev_name, L"DISPLAY", sizeof(L"DISPLAY"));
        SetLastError(0);
        HDC hdc = fnTDC(NULL, &td);
        CHECK(hdc == NULL && GetLastError() == 1801,
              "H15O-6: AtlCreateTargetDC accepted truncated DEVMODEW (hdc=%p gle=%lu)", (void *)hdc, GetLastError());
        if (hdc) DeleteDC(hdc);
    }

    /* 5f. AtlIPersistStreamInit_Load with bad pMap + AtlIPersistPropertyBag_Load with RO pThis (Review R2) */
    if (fnPSL) {
        typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
        pCreateStreamOnHGlobal fnCS = (pCreateStreamOnHGlobal)(void *)GetProcAddress(GetModuleHandleA("ole32.dll"), "CreateStreamOnHGlobal");
        void *stm = NULL;
        if (fnCS && fnCS(NULL, TRUE, &stm) == S_OK && stm) {
            DWORD ver = 0x300;
            ULONG wr = 0;
            typedef struct {
                IUnkVtbl unk;
                HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
                HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
                HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            } IStmVt;
            (*(IStmVt **)stm)->Write(stm, &ver, sizeof(ver), &wr);
            LARGE_INTEGER z = {0};
            (*(IStmVt **)stm)->Seek(stm, z, 0, NULL);
            int dummy = 0;
            HRESULT hr = fnPSL(stm, g_noaccess, &dummy, NULL);
            CHECK(hr == E_INVALIDARG, "H15O-6: AtlIPersistStreamInit_Load bad pMap hr=%#lx", (unsigned long)hr);
            rel_com(stm);
        }
    }
    {
        typedef HRESULT (WINAPI *pAtlPBLoad)(void *, void *, void *, void *, void *);
        pAtlPBLoad fnPBL = (pAtlPBLoad)(void *)GetProcAddress(ma, "AtlIPersistPropertyBag_Load");
        CHECK(fnPBL != NULL, "H15O-6: AtlIPersistPropertyBag_Load export");
        if (fnPBL) {
            struct {
                const WCHAR *szDesc;
                LONG dispid;
                const GUID *pclsidPropPage;
                const GUID *piidDispatch;
                DWORD dwOffsetData;
                DWORD dwSizeData;
                USHORT vt;
            } pmap[2];
            memset(pmap, 0, sizeof(pmap));
            pmap[0].szDesc = L"PropA";
            pmap[0].pclsidPropPage = &kIID_IUnknown;
            pmap[0].dwOffsetData = 0;
            pmap[0].dwSizeData = 4;
            pmap[0].vt = 3 /* VT_I4 */;
            MockPropBag bag = { &g_mock_pb_vt, 1 };
            HRESULT hr = fnPBL(&bag, NULL, pmap, g_ro_page, NULL);
            CHECK(hr == E_INVALIDARG, "H15O-6(R2): AtlIPersistPropertyBag_Load RO pThis hr=%#lx", (unsigned long)hr);
        }
    }
}

/* ==================================================================
 * 6. H15O-7 (src/ntdll_rtl_range.cpp)
 * ================================================================== */
typedef struct {
    LIST_ENTRY ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
} RTL_RANGE_LIST_T;

static void *g_range_prot_target = NULL;
static BOOLEAN WINAPI range_cb_protect(void *ctx, void *range)
{
    (void)ctx; (void)range;
    if (g_range_prot_target) {
        DWORD old = 0;
        VirtualProtect(g_range_prot_target, 4096, PAGE_READONLY, &old);
    }
    return FALSE; /* conflict -> forces return/write of *available or continues in RtlFindRange */
}
static BOOLEAN WINAPI range_cb_protect_allow(void *ctx, void *range)
{
    (void)ctx; (void)range;
    if (g_range_prot_target) {
        DWORD old = 0;
        VirtualProtect(g_range_prot_target, 4096, PAGE_READONLY, &old);
    }
    return TRUE; /* allow -> forces *start_out = cand write */
}

static void test_h15o_7_rtl_range(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void (WINAPI *pInit)(RTL_RANGE_LIST_T *);
    typedef void (WINAPI *pFree)(RTL_RANGE_LIST_T *);
    typedef LONG (WINAPI *pAdd)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, UCHAR, ULONG, void *, void *);
    typedef LONG (WINAPI *pAvail)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, UCHAR, void *, void *, BOOLEAN *);
    typedef LONG (WINAPI *pFind)(RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, ULONG, ULONG, UCHAR, void *, void *, ULONGLONG *);
    typedef LONG (WINAPI *pIoEnc)(void *, UCHAR, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);

    pInit  fnInit  = (pInit)(void *)GetProcAddress(nt, "RtlInitializeRangeList");
    pFree  fnFree  = (pFree)(void *)GetProcAddress(nt, "RtlFreeRangeList");
    pAdd   fnAdd   = (pAdd)(void *)GetProcAddress(nt, "RtlAddRange");
    pAvail fnAvail = (pAvail)(void *)GetProcAddress(nt, "RtlIsRangeAvailable");
    pFind  fnFind  = (pFind)(void *)GetProcAddress(nt, "RtlFindRange");
    pIoEnc fnIoEnc = (pIoEnc)(void *)GetProcAddress(nt, "RtlIoEncodeMemIoResource");
    CHECK(fnInit && fnFree && fnAdd && fnAvail && fnFind && fnIoEnc, "H15O-7: ntdll range exports");
    if (!fnInit || !fnFree || !fnAdd || !fnAvail || !fnFind || !fnIoEnc) return;

    RTL_RANGE_LIST_T rl;
    fnInit(&rl);
    CHECK(fnAdd(&rl, 0x1000, 0x1FFF, 0, 0, NULL, (void *)1) == 0, "H15O-7: RtlAddRange");

    /* 6a. Non-executable conflict callback must return STATUS_ACCESS_VIOLATION (0xC0000005), not DEP SIGSEGV */
    BOOLEAN avail = FALSE;
    LONG st = fnAvail(&rl, 0x1000, 0x1FFF, 0, 0, NULL, g_rw_data, &avail);
    CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlIsRangeAvailable non-exec cb st=%#lx", (unsigned long)st);

    ULONGLONG start_out = 0;
    st = fnFind(&rl, 0x1000, 0x3FFF, 0x1000, 0x1000, 0, 0, NULL, g_rw_data, &start_out);
    CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlFindRange non-exec cb st=%#lx", (unsigned long)st);

    /* 6b. Post-callback unprobed *available / *start_out write */
    BOOLEAN *av_page = (BOOLEAN *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (av_page) {
        g_range_prot_target = av_page;
        st = fnAvail(&rl, 0x1000, 0x1FFF, 0, 0, NULL, (void *)range_cb_protect, av_page);
        CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlIsRangeAvailable post-cb RO st=%#lx", (unsigned long)st);
        g_range_prot_target = NULL;
        VirtualFree(av_page, 0, MEM_RELEASE);
    }

    ULONGLONG *st_page = (ULONGLONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (st_page) {
        g_range_prot_target = st_page;
        st = fnFind(&rl, 0x1000, 0x3FFF, 0x1000, 0x1000, 0, 0, NULL, (void *)range_cb_protect_allow, st_page);
        CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlFindRange post-cb RO st=%#lx", (unsigned long)st);
        g_range_prot_target = NULL;
        VirtualFree(st_page, 0, MEM_RELEASE);
    }

    /* 6c. RtlIoEncodeMemIoResource unprobed desc */
    st = fnIoEnc(g_ro_page, 3 /* CmResourceTypeMemory */, 0x1000, 0x1000, 0x10000, 0x20000);
    CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlIoEncodeMemIoResource RO desc st=%#lx", (unsigned long)st);
    st = fnIoEnc(g_noaccess, 3, 0x1000, 0x1000, 0x10000, 0x20000);
    CHECK(st == (LONG)0xC0000005L, "H15O-7: RtlIoEncodeMemIoResource NOACCESS desc st=%#lx", (unsigned long)st);

    fnFree(&rl);
}

/* ==================================================================
 * 7. H15O-8 (src/power_events.cpp): UnwindUndo on ExitThread in callback
 * ================================================================== */
static HANDLE g_pwr_ev1 = NULL;
static HANDLE g_pwr_ev2 = NULL;

static ULONG CALLBACK pwr_exit_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    if (g_pwr_ev1) SetEvent(g_pwr_ev1);
    ExitThread(0); /* exits teller thread while running == id and teller_on == true! */
    return 0;
}

static ULONG CALLBACK pwr_ok_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    if (g_pwr_ev2) SetEvent(g_pwr_ev2);
    return 0;
}

static void test_h15o_8_power_events(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "H15O-8: LoadLibrary(powrprof.dll)");
    if (!pp) return;
    typedef DWORD (WINAPI *pReg)(const GUID *, DWORD, void *, void **);
    typedef DWORD (WINAPI *pUnreg)(void *);
    pReg   fnReg   = (pReg)(void *)GetProcAddress(pp, "PowerSettingRegisterNotification");
    pUnreg fnUnreg = (pUnreg)(void *)GetProcAddress(pp, "PowerSettingUnregisterNotification");
    CHECK(fnReg && fnUnreg, "H15O-8: PowerSetting exports");
    if (!fnReg || !fnUnreg) return;

    static const GUID kACDC = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6,0xbd,0xff,0x34,0xff,0x51,0x65,0x48 } };
    struct { ULONG (CALLBACK *cb)(void *, ULONG, void *); void *ctx; } sub1 = { pwr_exit_cb, NULL };
    struct { ULONG (CALLBACK *cb)(void *, ULONG, void *); void *ctx; } sub2 = { pwr_ok_cb, NULL };

    g_pwr_ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pwr_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    void *h1 = NULL, *h2 = NULL;
    DWORD r1 = fnReg(&kACDC, 2 /* DEVICE_NOTIFY_CALLBACK */, &sub1, &h1);
    CHECK(r1 == ERROR_SUCCESS && h1 != NULL, "H15O-8: register cb1 r=%lu", r1);
    if (h1) {
        CHECK(WaitForSingleObject(g_pwr_ev1, 2000) == WAIT_OBJECT_0, "H15O-8: cb1 fired");
        Sleep(30); /* let ExitThread complete */
        ULONGLONG t0 = GetTickCount64();
        fnUnreg(h1);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(dt < 1000, "H15O-8: Unregister stalled for %llums (running wedged!)", (unsigned long long)dt);
    }

    /* Second registration MUST still fire (proves teller_on was cleared!) */
    DWORD r2 = fnReg(&kACDC, 2, &sub2, &h2);
    CHECK(r2 == ERROR_SUCCESS && h2 != NULL, "H15O-8: register cb2 r=%lu", r2);
    if (h2) {
        CHECK(WaitForSingleObject(g_pwr_ev2, 1500) == WAIT_OBJECT_0,
              "H15O-8: cb2 never fired (teller_on permanently wedged!)");
        fnUnreg(h2);
    }
    CloseHandle(g_pwr_ev1);
    CloseHandle(g_pwr_ev2);
}

/* ==================================================================
 * 8. H15O-9 (src/services.cpp): GetServiceDisplayName / KeyName probes
 * ================================================================== */
static void test_h15o_9_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "H15O-9: OpenSCManagerW gle=%lu", GetLastError());
    if (!scm) return;

    char bufA[64];
    WCHAR bufW[64];
    DWORD sz = 64;

    SetLastError(0);
    CHECK(!GetServiceDisplayNameA(scm, "Spooler", bufA, (DWORD *)g_ro_page) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameA RO len gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetServiceDisplayNameW(scm, L"Spooler", bufW, (DWORD *)g_noaccess) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameW NOACCESS len gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetServiceDisplayNameA(scm, (const char *)g_noaccess, bufA, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameA bad raw_in gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetServiceDisplayNameW(scm, (const WCHAR *)g_noaccess, bufW, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameW bad raw_in gle=%lu", GetLastError());

    sz = 64;
    SetLastError(0);
    CHECK(!GetServiceDisplayNameA(scm, "Spooler", (char *)g_ro_page, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameA RO out gle=%lu", GetLastError());
    sz = 64;
    SetLastError(0);
    CHECK(!GetServiceDisplayNameW(scm, L"Spooler", (WCHAR *)g_ro_page, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: DisplayNameW RO out gle=%lu", GetLastError());

    sz = 64;
    SetLastError(0);
    CHECK(!GetServiceKeyNameA(scm, "NoSuchDisplayName1440", (char *)g_ro_page, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: KeyNameA not-found RO out gle=%lu", GetLastError());
    sz = 64;
    SetLastError(0);
    CHECK(!GetServiceKeyNameW(scm, L"NoSuchDisplayName1440", (WCHAR *)g_ro_page, &sz) && GetLastError() == ERROR_INVALID_ADDRESS,
          "H15O-9: KeyNameW not-found RO out gle=%lu", GetLastError());

    CloseServiceHandle(scm);
}

/* ==================================================================
 * 9. H15O-10 (src/ntdll_rtl_ext.cpp): XState kernel32 probes
 * ================================================================== */
static void test_h15o_10_xstate(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef void *(WINAPI *pLoc)(CONTEXT *, DWORD, DWORD *);
    typedef BOOL  (WINAPI *pSet)(CONTEXT *, DWORD64);
    typedef BOOL  (WINAPI *pGet)(CONTEXT *, DWORD64 *);
    pLoc fnLoc = (pLoc)(void *)GetProcAddress(k32, "LocateXStateFeature");
    pSet fnSet = (pSet)(void *)GetProcAddress(k32, "SetXStateFeaturesMask");
    pGet fnGet = (pGet)(void *)GetProcAddress(k32, "GetXStateFeaturesMask");
    CHECK(fnLoc && fnSet && fnGet, "H15O-10: XState exports");
    if (!fnLoc || !fnSet || !fnGet) return;

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    DWORD64 mask = 0;

    CHECK(fnLoc((CONTEXT *)g_noaccess, 0, NULL) == NULL, "H15O-10: LocateXStateFeature bad ctx");
    CHECK(fnLoc(&ctx, 0, (DWORD *)g_ro_page) == NULL, "H15O-10: LocateXStateFeature RO len");

    SetLastError(0);
    CHECK(!fnSet((CONTEXT *)g_noaccess, 3) && GetLastError() == ERROR_NOACCESS,
          "H15O-10: SetXStateFeaturesMask bad ctx gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fnSet((CONTEXT *)g_ro_page, 3) && GetLastError() == ERROR_NOACCESS,
          "H15O-10: SetXStateFeaturesMask RO ctx gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(!fnGet((CONTEXT *)g_noaccess, &mask) && GetLastError() == ERROR_NOACCESS,
          "H15O-10: GetXStateFeaturesMask bad ctx gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fnGet(&ctx, (DWORD64 *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "H15O-10: GetXStateFeaturesMask RO mask gle=%lu", GetLastError());
}

/* ==================================================================
 * 10. H15O-11 & H15O-31 (src/metafile.cpp, src/p3_zero_empty.cpp)
 * ================================================================== */
static WCHAR g_emf_seen[8];
static int g_emf_seen_n = 0;

static int CALLBACK emf_text_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nObj, LPARAM lp)
{
    (void)hdc; (void)ht; (void)nObj; (void)lp;
    if (rec->iType == 84 /* EMR_EXTTEXTOUTW */ && rec->nSize >= 76) {
        const DWORD *d = (const DWORD *)rec;
        /* EMR_EXTTEXTOUTW: header(2) + bounds(4) + iGraphicsMode(1) + exScale(1) + eyScale(1) + EMRTEXT(ptlRef(2), nChars(1), offString(1)...) */
        DWORD nChars = d[11];
        DWORD offStr = d[12];
        if (nChars >= 1 && offStr + nChars * 2 <= rec->nSize && g_emf_seen_n < 8) {
            const WCHAR *ws = (const WCHAR *)((const BYTE *)rec + offStr);
            g_emf_seen[g_emf_seen_n++] = ws[0];
        }
    }
    return 1;
}

static void test_h15o_11_31_metafile_delta(void)
{
    /* Build minimal WMF with META_TEXTOUT (0x0521) and META_EXTTEXTOUT (0x0A32) containing CP1252 0xE9 ('é') */
    BYTE wmf[256];
    memset(wmf, 0, sizeof(wmf));
    size_t pos = 18; /* METAHEADER = 18 bytes */

    /* META_TEXTOUT (0x0521): rdSize=7 words (14 bytes): size(4), fn(2), count=1(2), str='é'\0(2), y=0(2), x=0(2) */
    *(DWORD *)(wmf + pos) = 7; pos += 4;
    *(WORD  *)(wmf + pos) = 0x0521; pos += 2;
    *(WORD  *)(wmf + pos) = 1; pos += 2;
    wmf[pos++] = 0xE9; wmf[pos++] = 0x00;
    *(WORD  *)(wmf + pos) = 10; pos += 2;
    *(WORD  *)(wmf + pos) = 10; pos += 2;

    /* META_EXTTEXTOUT (0x0A32): rdSize=8 words (16 bytes): size(4), fn(2), y(2), x(2), count=1(2), opt=0(2), str='é'\0(2) */
    *(DWORD *)(wmf + pos) = 8; pos += 4;
    *(WORD  *)(wmf + pos) = 0x0A32; pos += 2;
    *(WORD  *)(wmf + pos) = 20; pos += 2;
    *(WORD  *)(wmf + pos) = 20; pos += 2;
    *(WORD  *)(wmf + pos) = 1; pos += 2;
    *(WORD  *)(wmf + pos) = 0; pos += 2;
    wmf[pos++] = 0xE9; wmf[pos++] = 0x00;

    /* EOF record: rdSize=3 words (6 bytes), fn=0 */
    *(DWORD *)(wmf + pos) = 3; pos += 4;
    *(WORD  *)(wmf + pos) = 0; pos += 2;

    /* METAHEADER */
    *(WORD  *)(wmf + 0) = 1;  /* mtType = memory */
    *(WORD  *)(wmf + 2) = 9;  /* mtHeaderSize = 9 words */
    *(WORD  *)(wmf + 4) = 0x0300;
    *(DWORD *)(wmf + 6) = (DWORD)(pos / 2);
    *(WORD  *)(wmf + 10) = 0;
    *(DWORD *)(wmf + 12) = 8;
    *(WORD  *)(wmf + 16) = 0;

    HMETAFILE hmf = SetMetaFileBitsEx((UINT)pos, wmf);
    CHECK(hmf != NULL, "H15O-11: SetMetaFileBitsEx");
    if (hmf) {
        HDC emf_dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(emf_dc != NULL, "H15O-11: CreateEnhMetaFileW");
        if (emf_dc) {
            CHECK(PlayMetaFile(emf_dc, hmf), "H15O-11: PlayMetaFile");
            HENHMETAFILE hemf = CloseEnhMetaFile(emf_dc);
            CHECK(hemf != NULL, "H15O-11: CloseEnhMetaFile");
            if (hemf) {
                g_emf_seen_n = 0;
                EnumEnhMetaFile(NULL, hemf, emf_text_cb, NULL, NULL);
                CHECK(g_emf_seen_n >= 2 && g_emf_seen[0] == 0x00E9 && g_emf_seen[1] == 0x00E9,
                      "H15O-11: WMF CP1252 0xE9 decoded as U+%04X, U+%04X (n=%d; want U+00E9)",
                      (unsigned)g_emf_seen[0], (unsigned)g_emf_seen[1], g_emf_seen_n);
                DeleteEnhMetaFile(hemf);
            }
        }
        DeleteMetaFile(hmf);
    }

    /* H15O-31: msdelta smoke check (invalid/huge PA30 fails cleanly, never aborts) */
    HMODULE md = LoadLibraryA("msdelta.dll");
    if (md) {
        typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } DELTA_IN;
        typedef struct { void *lpStart; SIZE_T uSize; } DELTA_OUT;
        typedef BOOL (WINAPI *pApplyB)(UINT64, DELTA_IN, DELTA_IN, DELTA_OUT *);
        pApplyB fnApply = (pApplyB)(void *)GetProcAddress(md, "ApplyDeltaB");
        if (fnApply) {
            BYTE bad_delta[16] = { 'P', 'A', '3', '0', 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
            DELTA_IN src = { NULL, 0, FALSE }, del = { bad_delta, sizeof(bad_delta), FALSE };
            DELTA_OUT out = { NULL, 0 };
            CHECK(!fnApply(0, src, del, &out), "H15O-31: truncated PA30 rejected cleanly");
        }
    }
}

/* ==================================================================
 * 11. H15O-13 (src/dstorage.cpp): DsQueue shutdown UAF on process exit
 * ================================================================== */
static const GUID kIID_IDStorageFactory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1,0x0a,0xf6,0x4f,0x4e,0xd9,0x27,0xc1 } };
static const GUID kIID_IDStorageQueue   = { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e,0xa5,0x69,0x04,0x21,0x37,0xf4,0x9b } };

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8 Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC;

typedef struct {
    IUnkVtbl unk;
    HRESULT (WINAPI *CreateQueue)(void *, const DS_QUEUE_DESC *, const GUID *, void **);
} IDStorageFactoryVt;

static void *g_exit_ds_queue   = NULL;
static void *g_exit_ds_factory = NULL;

static void dstorage_atexit_release(void)
{
    /* Runs during process exit (tt_process_is_shutting_down() == true) while worker_thread_ is alive */
    if (g_exit_ds_queue) {
        rel_com(g_exit_ds_queue);
        g_exit_ds_queue = NULL;
    }
    if (g_exit_ds_factory) {
        rel_com(g_exit_ds_factory);
        g_exit_ds_factory = NULL;
    }
}

static int run_dstorage_exit_child(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    if (!ds) return 0; /* dstorage not built -> skip cleanly */
    typedef HRESULT (WINAPI *pGetFac)(const GUID *, void **);
    pGetFac fnFac = (pGetFac)(void *)GetProcAddress(ds, "DStorageGetFactory");
    if (!fnFac) return 0;
    void *fac = NULL, *q = NULL;
    if (fnFac(&kIID_IDStorageFactory, &fac) != S_OK || !fac) return 2;
    DS_QUEUE_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.SourceType = 1; /* DSTORAGE_REQUEST_SOURCE_MEMORY */
    desc.Capacity = 128;
    desc.Priority = 0;
    desc.Name = "h15o13_exit";
    HRESULT hr = (*(IDStorageFactoryVt **)fac)->CreateQueue(fac, &desc, &kIID_IDStorageQueue, &q);
    if (hr != S_OK || !q) { rel_com(fac); return 3; }
    g_exit_ds_queue = q;
    g_exit_ds_factory = fac;
    atexit(dstorage_atexit_release);
    return 0;
}

static void test_h15o_13_dstorage(void)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return;
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --dstorage-exit", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H15O-13: spawn --dstorage-exit child gle=%lu", GetLastError());
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0,
              "H15O-13: dstorage shutdown child wr=%lu ec=%#lx", wr, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--dstorage-exit") == 0) {
        return run_dstorage_exit_child();
    }

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_rw_data  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess && g_ro_page && g_rw_data, "setup guard pages");

    HMODULE ole = LoadLibraryA("ole32.dll");
    pCoInitializeEx     = (pCoInitializeEx_t)(void *)GetProcAddress(ole, "CoInitializeEx");
    pCoUninitialize     = (pCoUninitialize_t)(void *)GetProcAddress(ole, "CoUninitialize");
    pCoCreateInstance   = (pCoCreateInstance_t)(void *)GetProcAddress(ole, "CoCreateInstance");
    pCoRegisterClassObject = (pCoRegisterClassObject_t)(void *)GetProcAddress(ole, "CoRegisterClassObject");
    pCoRevokeClassObject   = (pCoRevokeClassObject_t)(void *)GetProcAddress(ole, "CoRevokeClassObject");
    pCoMarshalInterThreadInterfaceInStream = (pCoMarshalInterThreadInterfaceInStream_t)(void *)GetProcAddress(ole, "CoMarshalInterThreadInterfaceInStream");
    pCoGetInterfaceAndReleaseStream        = (pCoGetInterfaceAndReleaseStream_t)(void *)GetProcAddress(ole, "CoGetInterfaceAndReleaseStream");

    pCoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    test_h15o_1_taskschd();
    test_h15o_2_orpc();
    test_h15o_3_17_18_dde();
    test_h15o_5_nonclient();
    test_h15o_6_atl();
    test_h15o_7_rtl_range();
    test_h15o_8_power_events();
    test_h15o_9_services();
    test_h15o_10_xstate();
    test_h15o_11_31_metafile_delta();
    test_h15o_13_dstorage();

    pCoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H15O_A_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H15O_A_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
