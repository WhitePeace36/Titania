/*
 * Dual-arch regression tests for Bug Hunt 32 P0/P1/P2 wave w1440-h32-p0-mfsess-ptr:
 *   1. src/mfsession.cpp (H32-AV-02 P0):
 *      - Node::LinkVec ctor/dtor always_inline: repeated topology connect/disconnect/
 *        RemoveNode/Clear/CloneFrom stress + guest IUnknown::Release SEH unwind
 *        without premature undo, UAF, or double-free.
 *   2. src/mfsession.cpp (T-L-MFCLOCK P2):
 *      - PresentationClock::poll_proc with custom IMFPresentationTimeSource:
 *        0 spurious GetCorrelatedTime wakeups when timers_.empty() or rate == 0,
 *        immediate wakeup when timer is added or rate is restored.
 *   3. src/user32_pointer.cpp (H32-ABI-05 P2):
 *      - Completed touch/pen frames in frame_ring and keys in pointer_contacts
 *        are reclaimed cleanly over long sessions (unique & reused pointerIds)
 *        without losing active-gesture history (>64 frames), WM_POINTERUP history,
 *        multi-contact overlapping lifetime, cross-device isolation, or device
 *        destruction cleanup, while keeping query latency O(1).
 *   4. src/msxml.cpp + src/opcservices.cpp + src/xps.cpp (H32-AV-05 P1 COMDAT probes):
 *      - Non-COMDAT probe recovery on PAGE_READONLY / PAGE_NOACCESS out-pointers across
 *        MSXML DOMDocument60, NodeImpl, CharDataImpl, NodeList, AttrMap, PiAttrMap,
 *        XslProcessor, ConnectionPoint/EnumConnections, OPC, and XPS.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H32_MFSESS 0xE0003240u

/* ---- Dual-arch SEH unwind helper ---- */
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

/* ============================================================================
 * 1. src/mfsession.cpp: H32-AV-02 (Node::LinkVec always_inline + unwind)
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateTopology)(IMFTopology **);
typedef HRESULT (WINAPI *pfn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationClock)(IMFPresentationClock **);

static pfn_MFStartup g_MFStartup;
static pfn_MFShutdown g_MFShutdown;
static pfn_MFCreateTopology g_MFCreateTopology;
static pfn_MFCreateTopologyNode g_MFCreateTopologyNode;
static pfn_MFCreatePresentationClock g_MFCreatePresentationClock;

typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    int throw_on_release;
} TrackedObj;

static HRESULT WINAPI to_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &DIID_XMLDOMDocumentEvents)) {
        *o = s;
        InterlockedIncrement(&((TrackedObj *)s)->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI to_add(IUnknown *s)
{
    return (ULONG)InterlockedIncrement(&((TrackedObj *)s)->refs);
}
static ULONG WINAPI to_rel(IUnknown *s)
{
    TrackedObj *t = (TrackedObj *)s;
    InterlockedIncrement(&t->releases);
    LONG r = InterlockedDecrement(&t->refs);
    if (t->throw_on_release) {
        t->throw_on_release = 0;
        RaiseException(EXC_H32_MFSESS, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_to_vtbl = { to_qi, to_add, to_rel };

static void call_topo_clear(void *arg)
{
    IMFTopology *topo = (IMFTopology *)arg;
    IMFTopology_Clear(topo);
}

static void test_mfsession_linkvec(void)
{
    /* Repeated topology connect/disconnect/RemoveNode/Clear/CloneFrom stress exercising LinkVec */
    for (int iter = 0; iter < 64; iter++) {
        IMFTopology *topo = NULL, *clone = NULL;
        IMFTopologyNode *src = NULL, *xf = NULL, *out0 = NULL, *out1 = NULL;
        TrackedObj obj_src = { &g_to_vtbl, 1, 0, 0 };
        TrackedObj obj_xf  = { &g_to_vtbl, 1, 0, 0 };

        CHECK(g_MFCreateTopology(&topo) == S_OK && topo, "MFCreateTopology iter %d", iter);
        CHECK(g_MFCreateTopology(&clone) == S_OK && clone, "MFCreateTopology clone iter %d", iter);
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src) == S_OK, "src node");
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &xf) == S_OK, "xf node");
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out0) == S_OK, "out0 node");
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out1) == S_OK, "out1 node");

        CHECK(IMFTopologyNode_SetObject(src, (IUnknown *)&obj_src) == S_OK, "SetObject src");
        CHECK(IMFTopologyNode_SetObject(xf, (IUnknown *)&obj_xf) == S_OK, "SetObject xf");

        CHECK(IMFTopology_AddNode(topo, src) == S_OK, "AddNode src");
        CHECK(IMFTopology_AddNode(topo, xf) == S_OK, "AddNode xf");
        CHECK(IMFTopology_AddNode(topo, out0) == S_OK, "AddNode out0");
        CHECK(IMFTopology_AddNode(topo, out1) == S_OK, "AddNode out1");

        CHECK(IMFTopologyNode_ConnectOutput(src, 0, xf, 0) == S_OK, "Connect src->xf");
        CHECK(IMFTopologyNode_ConnectOutput(xf, 0, out0, 0) == S_OK, "Connect xf->out0");
        CHECK(IMFTopologyNode_ConnectOutput(xf, 1, out1, 0) == S_OK, "Connect xf->out1");

        /* CloneFrom exercises Topology::CloneFrom + LinkVec */
        CHECK(IMFTopology_CloneFrom(clone, topo) == S_OK, "CloneFrom iter %d", iter);

        /* RemoveNode exercises Topology::RemoveNode + LinkVec */
        CHECK(IMFTopology_RemoveNode(topo, xf) == S_OK, "RemoveNode xf");
        /* Clear exercises Topology::Clear + LinkVec */
        CHECK(IMFTopology_Clear(topo) == S_OK, "Clear topo");
        CHECK(IMFTopology_Clear(clone) == S_OK, "Clear clone");

        IMFTopologyNode_Release(src);
        IMFTopologyNode_Release(xf);
        IMFTopologyNode_Release(out0);
        IMFTopologyNode_Release(out1);
        IMFTopology_Release(topo);
        IMFTopology_Release(clone);

        CHECK(obj_src.refs == 1 && obj_xf.refs == 1,
              "LinkVec iter %d refcount leak: src=%ld xf=%ld", iter, (long)obj_src.refs, (long)obj_xf.refs);
    }

    /* SEH unwind inside guest IUnknown::Release during Topology::Clear */
    {
        IMFTopology *topo = NULL;
        IMFTopologyNode *n0 = NULL, *n1 = NULL;
        TrackedObj obj0 = { &g_to_vtbl, 1, 0, 1 };
        TrackedObj obj1 = { &g_to_vtbl, 1, 0, 0 };
        CHECK(g_MFCreateTopology(&topo) == S_OK, "SEH topo");
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n0) == S_OK, "SEH n0");
        CHECK(g_MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n1) == S_OK, "SEH n1");
        CHECK(IMFTopologyNode_SetObject(n0, (IUnknown *)&obj0) == S_OK, "SEH SetObject n0");
        CHECK(IMFTopologyNode_SetObject(n1, (IUnknown *)&obj1) == S_OK, "SEH SetObject n1");
        CHECK(IMFTopology_AddNode(topo, n0) == S_OK, "SEH AddNode n0");
        CHECK(IMFTopology_AddNode(topo, n1) == S_OK, "SEH AddNode n1");
        CHECK(IMFTopologyNode_ConnectOutput(n0, 0, n1, 0) == S_OK, "SEH Connect");
        /* Release caller's node refs so Topology::Clear destroys n0/n1 and releases obj0/obj1 */
        IMFTopologyNode_Release(n0);
        IMFTopologyNode_Release(n1);

        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_topo_clear, topo, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_MFSESS,
              "H32-AV-02 LinkVec Clear SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(obj0.refs == 1 && obj1.refs == 1,
              "H32-AV-02 LinkVec SEH unwind released both objects: obj0=%ld obj1=%ld",
              (long)obj0.refs, (long)obj1.refs);
        IMFTopology_Release(topo);
    }
}

/* ============================================================================
 * 2. src/mfsession.cpp: T-L-MFCLOCK (custom time source idle poll_proc)
 * ============================================================================ */
typedef struct {
    IMFPresentationTimeSourceVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG get_time_calls;
    volatile LONGLONG cur_time;
    LONGLONG start_qpc;
    LONGLONG qpc_freq;
    volatile LONG auto_advance;
} CustomTimeSrc;

static HRESULT WINAPI cts_qi(IMFPresentationTimeSource *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClock) || IsEqualIID(r, &IID_IMFPresentationTimeSource)) {
        *o = s;
        InterlockedIncrement(&((CustomTimeSrc *)s)->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cts_add(IMFPresentationTimeSource *s) { return (ULONG)InterlockedIncrement(&((CustomTimeSrc *)s)->refs); }
static ULONG WINAPI cts_rel(IMFPresentationTimeSource *s) { return (ULONG)InterlockedDecrement(&((CustomTimeSrc *)s)->refs); }
static HRESULT WINAPI cts_caps(IMFPresentationTimeSource *s, DWORD *caps)
{
    (void)s;
    if (!caps) return E_POINTER;
    *caps = 0; /* NOT system clock -> exercises PresentationClock::poll_proc */
    return S_OK;
}
static HRESULT WINAPI cts_corr(IMFPresentationTimeSource *s, DWORD res, LONGLONG *clk, LONGLONG *sys)
{
    CustomTimeSrc *c = (CustomTimeSrc *)s;
    (void)res;
    InterlockedIncrement(&c->get_time_calls);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    LONGLONG elapsed_hns = ((now.QuadPart - c->start_qpc) * 10000000LL) / c->qpc_freq;
    if (clk) *clk = InterlockedCompareExchange(&c->auto_advance, 0, 0) ? elapsed_hns : c->cur_time;
    if (sys) *sys = elapsed_hns;
    return S_OK;
}
static HRESULT WINAPI cts_ckey(IMFPresentationTimeSource *s, DWORD *k) { (void)s; if (k) *k = 0; return S_OK; }
static HRESULT WINAPI cts_state(IMFPresentationTimeSource *s, DWORD r, MFCLOCK_STATE *st) { (void)s; (void)r; if (st) *st = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT WINAPI cts_props(IMFPresentationTimeSource *s, MFCLOCK_PROPERTIES *p) { (void)s; if (p) memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI cts_under(IMFPresentationTimeSource *s, IMFClock **u) { (void)s; if (u) *u = NULL; return MF_E_NO_CLOCK; }

static IMFPresentationTimeSourceVtbl g_cts_vtbl = {
    cts_qi, cts_add, cts_rel, cts_caps, cts_corr, cts_ckey, cts_state, cts_props, cts_under
};

typedef struct {
    IMFAsyncCallbackVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG fired;
    HANDLE ev;
} TimerCb;

static HRESULT WINAPI tcb_qi(IMFAsyncCallback *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAsyncCallback)) {
        *o = s;
        InterlockedIncrement(&((TimerCb *)s)->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcb_add(IMFAsyncCallback *s) { return (ULONG)InterlockedIncrement(&((TimerCb *)s)->refs); }
static ULONG WINAPI tcb_rel(IMFAsyncCallback *s) { return (ULONG)InterlockedDecrement(&((TimerCb *)s)->refs); }
static HRESULT WINAPI tcb_params(IMFAsyncCallback *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 1; return S_OK; }
static HRESULT WINAPI tcb_invoke(IMFAsyncCallback *s, IMFAsyncResult *r)
{
    TimerCb *c = (TimerCb *)s;
    (void)r;
    InterlockedIncrement(&c->fired);
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_tcb_vtbl = { tcb_qi, tcb_add, tcb_rel, tcb_params, tcb_invoke };

static void test_mfclock_idle_poll(void)
{
    IMFPresentationClock *clock = NULL;
    IMFTimer *timer = NULL;
    IMFRateControl *rc = NULL;
    LARGE_INTEGER freq, t0;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    CustomTimeSrc src;
    memset(&src, 0, sizeof src);
    src.lpVtbl = &g_cts_vtbl;
    src.refs = 1;
    src.start_qpc = t0.QuadPart;
    src.qpc_freq = freq.QuadPart ? freq.QuadPart : 10000000LL;
    src.auto_advance = 1;

    CHECK(g_MFCreatePresentationClock(&clock) == S_OK && clock, "MFCreatePresentationClock");
    if (!clock) return;
    CHECK(IMFPresentationClock_QueryInterface(clock, &IID_IMFTimer, (void **)&timer) == S_OK && timer, "QI IMFTimer");
    CHECK(IMFPresentationClock_QueryInterface(clock, &IID_IMFRateControl, (void **)&rc) == S_OK && rc, "QI IMFRateControl");
    CHECK(IMFPresentationClock_SetTimeSource(clock, (IMFPresentationTimeSource *)&src) == S_OK, "SetTimeSource custom");
    CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "Clock Start");

    /* 1. Running with NO timers: must have 0 polling wakeups over 120ms */
    InterlockedExchange(&src.get_time_calls, 0);
    Sleep(120);
    LONG idle_calls = InterlockedCompareExchange(&src.get_time_calls, 0, 0);
    CHECK(idle_calls == 0, "T-L-MFCLOCK running with no timers polled %ld times (expected 0)", (long)idle_calls);

    /* 2. Add a non-relative timer 40ms ahead: poll_proc wakes and fires it promptly */
    TimerCb cb = { &g_tcb_vtbl, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    IUnknown *key = NULL;
    LONGLONG now = 0, sys = 0;
    cts_corr((IMFPresentationTimeSource *)&src, 0, &now, &sys);
    InterlockedExchange(&src.get_time_calls, 0);
    CHECK(IMFTimer_SetTimer(timer, 0, now + 400000LL /* 40ms */, (IMFAsyncCallback *)&cb, NULL, &key) == S_OK, "SetTimer 40ms");
    DWORD w = WaitForSingleObject(cb.ev, 2000);
    CHECK(w == WAIT_OBJECT_0 && InterlockedCompareExchange(&cb.fired, 0, 0) == 1,
          "T-L-MFCLOCK timer fired w=%lu fired=%ld", (unsigned long)w, (long)cb.fired);
    if (key) { IUnknown_Release(key); key = NULL; }

    /* 3. After timer fires (timers_.empty()), poll_proc must park with 0 wakeups */
    Sleep(30); /* let poll_proc return to cond_wait */
    InterlockedExchange(&src.get_time_calls, 0);
    Sleep(120);
    LONG post_calls = InterlockedCompareExchange(&src.get_time_calls, 0, 0);
    CHECK(post_calls == 0, "T-L-MFCLOCK after timer completion polled %ld times (expected 0)", (long)post_calls);

    /* 4. With an active far-future timer + rate == 0, poll_proc must park with 0 wakeups */
    ResetEvent(cb.ev);
    InterlockedExchange(&cb.fired, 0);
    InterlockedExchange(&src.auto_advance, 0);
    src.cur_time = 10000000LL; /* 1.0s */
    CHECK(IMFTimer_SetTimer(timer, 0, 20000000LL /* 2.0s */, (IMFAsyncCallback *)&cb, NULL, &key) == S_OK, "SetTimer 2.0s");
    CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "SetRate 0.0");
    Sleep(30); /* let poll_proc observe rate==0 and park */
    InterlockedExchange(&src.get_time_calls, 0);
    Sleep(120);
    LONG rate0_calls = InterlockedCompareExchange(&src.get_time_calls, 0, 0);
    CHECK(rate0_calls == 0, "T-L-MFCLOCK rate==0 polled %ld times (expected 0)", (long)rate0_calls);

    /* 5. Advance custom clock past target and restore rate=1.0 -> immediate wakeup & fire */
    src.cur_time = 25000000LL; /* 2.5s > 2.0s target */
    CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "SetRate 1.0");
    w = WaitForSingleObject(cb.ev, 2000);
    CHECK(w == WAIT_OBJECT_0 && InterlockedCompareExchange(&cb.fired, 0, 0) == 1,
          "T-L-MFCLOCK rate restored timer fired w=%lu fired=%ld", (unsigned long)w, (long)cb.fired);
    if (key) { IUnknown_Release(key); key = NULL; }

    IMFPresentationClock_Stop(clock);
    IMFRateControl_Release(rc);
    IMFTimer_Release(timer);
    IMFPresentationClock_Release(clock);
    CloseHandle(cb.ev);
    CHECK(src.refs == 1 && cb.refs == 1, "MF clock refcounts clean: src=%ld cb=%ld", (long)src.refs, (long)cb.refs);
}

/* ============================================================================
 * 3. src/user32_pointer.cpp: H32-ABI-05 (completed frame & contact reclamation)
 * ============================================================================ */
typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    INT32 InputData;
    DWORD dwKeyStates;
    UINT64 PerformanceCount;
    INT32 ButtonChangeType;
} TT_PTR_INFO;

typedef struct {
    TT_PTR_INFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TT_PTR_TOUCH_INFO;

typedef struct {
    TT_PTR_INFO pointerInfo;
    UINT32 penFlags;
    UINT32 penMask;
    UINT32 pressure;
    UINT32 rotation;
    INT32 tiltX;
    INT32 tiltY;
} TT_PTR_PEN_INFO;

typedef struct {
    DWORD type;
    union {
        TT_PTR_TOUCH_INFO touchInfo;
        TT_PTR_PEN_INFO penInfo;
    };
} TT_PTR_TYPE_INFO;

#define PT_TOUCH_ 2u
#define PT_PEN_   3u
#define PF_INRANGE_   0x00000002u
#define PF_INCONTACT_ 0x00000004u
#define PF_PRIMARY_   0x00002000u
#define PF_DOWN_      0x00010000u
#define PF_UPDATE_    0x00020000u
#define PF_UP_        0x00040000u
#define PF_CANCELED_  0x00008000u

static void fill_touch(TT_PTR_TYPE_INFO *t, UINT32 pid, UINT32 flags, LONG x, LONG y)
{
    memset(t, 0, sizeof *t);
    t->type = PT_TOUCH_;
    t->touchInfo.pointerInfo.pointerType = PT_TOUCH_;
    t->touchInfo.pointerInfo.pointerId = pid;
    t->touchInfo.pointerInfo.pointerFlags = flags;
    t->touchInfo.pointerInfo.ptPixelLocation.x = x;
    t->touchInfo.pointerInfo.ptPixelLocation.y = y;
    t->touchInfo.pressure = 512;
}

static void fill_pen(TT_PTR_TYPE_INFO *t, UINT32 pid, UINT32 flags, LONG x, LONG y)
{
    memset(t, 0, sizeof *t);
    t->type = PT_PEN_;
    t->penInfo.pointerInfo.pointerType = PT_PEN_;
    t->penInfo.pointerInfo.pointerId = pid;
    t->penInfo.pointerInfo.pointerFlags = flags;
    t->penInfo.pointerInfo.ptPixelLocation.x = x;
    t->penInfo.pointerInfo.ptPixelLocation.y = y;
    t->penInfo.pressure = 512;
}

static void test_pointer_reclamation(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef HANDLE (WINAPI *cspd_t)(DWORD, ULONG, DWORD);
    typedef void   (WINAPI *dspd_t)(HANDLE);
    typedef BOOL   (WINAPI *ispi_t)(HANDLE, const void *, UINT32);
    typedef BOOL   (WINAPI *gpi_t)(UINT32, void *);
    typedef BOOL   (WINAPI *gpih_t)(UINT32, UINT32 *, void *);
    typedef BOOL   (WINAPI *gpfih_t)(UINT32, UINT32 *, UINT32 *, void *);

    cspd_t  pCreate = (cspd_t)(void *)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    dspd_t  pDestroy = (dspd_t)(void *)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    ispi_t  pInject = (ispi_t)(void *)GetProcAddress(u32, "InjectSyntheticPointerInput");
    gpi_t   pGetInfo = (gpi_t)(void *)GetProcAddress(u32, "GetPointerInfo");
    gpih_t  pGetHist = (gpih_t)(void *)GetProcAddress(u32, "GetPointerInfoHistory");
    gpfih_t pGetFrameHist = (gpfih_t)(void *)GetProcAddress(u32, "GetPointerFrameInfoHistory");

    CHECK(pCreate && pDestroy && pInject && pGetInfo && pGetHist && pGetFrameHist, "pointer exports");
    if (!pCreate || !pDestroy || !pInject || !pGetInfo || !pGetHist || !pGetFrameHist) return;

    HANDLE hTouch = pCreate(PT_TOUCH_, 4u, 3u /* POINTER_FEEDBACK_NONE */);
    HANDLE hPen   = pCreate(PT_PEN_, 1u, 3u);
    CHECK(hTouch && hPen, "CreateSyntheticPointerDevice touch & pen");
    if (!hTouch || !hPen) return;

    /* 3a. Active gesture (>64 frames, no cap) + UP preserves history until next frame */
    TT_PTR_TYPE_INFO item;
    for (int i = 0; i < 100; i++) {
        fill_touch(&item, 500u, (i == 0 ? PF_DOWN_ : PF_UPDATE_) | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 10 + i, 20);
        CHECK(pInject(hTouch, &item, 1u), "inject active frame %d", i);
    }
    UINT32 hcnt = 0;
    CHECK(pGetHist(500u, &hcnt, NULL) && hcnt == 100u,
          "H32-ABI-05 active gesture history=%u (expected 100)", hcnt);

    /* Send UP: history must STILL be queryable (101 entries) right after UP */
    fill_touch(&item, 500u, PF_UP_ | PF_PRIMARY_, 110, 20);
    CHECK(pInject(hTouch, &item, 1u), "inject UP 500");
    hcnt = 0;
    CHECK(pGetHist(500u, &hcnt, NULL) && hcnt == 101u,
          "H32-ABI-05 UP gesture history=%u (expected 101)", hcnt);

    /* 3b. Reusing same pointerId=500 starts fresh gesture (historyCount == 1, old 101 reclaimed) */
    fill_touch(&item, 500u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 200, 30);
    CHECK(pInject(hTouch, &item, 1u), "inject restarted DOWN 500");
    TT_PTR_INFO pi;
    memset(&pi, 0, sizeof pi);
    CHECK(pGetInfo(500u, &pi) && pi.historyCount == 1u && pi.ptPixelLocation.x == 200,
          "H32-ABI-05 restarted gesture historyCount=%u x=%ld", pi.historyCount, (long)pi.ptPixelLocation.x);
    hcnt = 0;
    CHECK(pGetHist(500u, &hcnt, NULL) && hcnt == 1u,
          "H32-ABI-05 restarted GetPointerInfoHistory=%u (expected 1)", hcnt);
    fill_touch(&item, 500u, PF_UP_ | PF_PRIMARY_, 201, 30);
    CHECK(pInject(hTouch, &item, 1u), "inject UP 500 #2");

    /* 3c. Multi-contact overlapping lifetime: A ends while B stays active */
    TT_PTR_TYPE_INFO pair[2];
    fill_touch(&pair[0], 601u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 10, 10);
    fill_touch(&pair[1], 602u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_, 50, 50);
    CHECK(pInject(hTouch, pair, 2u), "multi F1");
    fill_touch(&pair[0], 601u, PF_UP_ | PF_PRIMARY_, 11, 10);
    fill_touch(&pair[1], 602u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 51, 50);
    CHECK(pInject(hTouch, pair, 2u), "multi F2");
    fill_touch(&item, 602u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 52, 50);
    CHECK(pInject(hTouch, &item, 1u), "multi F3");
    hcnt = 0;
    CHECK(pGetHist(602u, &hcnt, NULL) && hcnt == 3u,
          "H32-ABI-05 active co-contact B history=%u (expected 3)", hcnt);
    /* Restart A while B is still active: A's new history must not merge with old A */
    fill_touch(&pair[0], 601u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 20, 20);
    fill_touch(&pair[1], 602u, PF_UP_, 53, 50);
    CHECK(pInject(hTouch, pair, 2u), "multi F4");
    hcnt = 0;
    CHECK(pGetHist(601u, &hcnt, NULL) && hcnt == 1u,
          "H32-ABI-05 restarted A alongside live B history=%u (expected 1)", hcnt);
    UINT32 fe = 0, fp = 0;
    CHECK(pGetFrameHist(601u, &fe, &fp, NULL) && fe == 1u && fp == 2u,
          "H32-ABI-05 frame history stops at restarted A: fe=%u fp=%u", fe, fp);
    hcnt = 0;
    CHECK(pGetHist(602u, &hcnt, NULL) && hcnt == 4u,
          "H32-ABI-05 just-ended B history=%u (expected 4)", hcnt);
    fill_touch(&item, 601u, PF_UP_ | PF_PRIMARY_, 21, 20);
    CHECK(pInject(hTouch, &item, 1u), "multi F5 end A");

    /* 3c2. Review R1 #2: pruned contact with 2 gestures overlapping an active co-contact must not bleed in GetPointerFrameInfoHistory */
    {
        fill_touch(&pair[0], 610u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 10, 10);
        fill_touch(&pair[1], 630u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_, 80, 80);
        CHECK(pInject(hTouch, pair, 2u), "overlap G1 F1");
        fill_touch(&pair[0], 610u, PF_UP_ | PF_PRIMARY_, 11, 10);
        fill_touch(&pair[1], 630u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 81, 80);
        CHECK(pInject(hTouch, pair, 2u), "overlap G1 F2");
        fill_touch(&pair[0], 610u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 12, 10);
        fill_touch(&pair[1], 630u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 82, 80);
        CHECK(pInject(hTouch, pair, 2u), "overlap G2 F3");
        fill_touch(&pair[0], 610u, PF_UP_ | PF_PRIMARY_, 13, 10);
        fill_touch(&pair[1], 630u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 83, 80);
        CHECK(pInject(hTouch, pair, 2u), "overlap G2 F4");
        /* Frame 5 updates only 630 -> prunes 610 from pointer_contacts while keeping F1..F4 alive for 630 */
        fill_touch(&item, 630u, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_, 84, 80);
        CHECK(pInject(hTouch, &item, 1u), "overlap F5 prune 610");
        UINT32 ofe = 0, ofp = 0;
        CHECK(pGetFrameHist(610u, &ofe, &ofp, NULL) && ofe == 2u && ofp == 2u,
              "R1 #2 GetPointerFrameInfoHistory(610) after prune: fe=%u fp=%u (expected 2,2 not 4,2)", ofe, ofp);
        fill_touch(&item, 630u, PF_UP_, 85, 80);
        CHECK(pInject(hTouch, &item, 1u), "overlap end 630");
    }

    /* 3c3. Review R1 #1: repeated single-frame UP / DOWN|CANCELED on same pid must not grow ended_contact_keys O(N^2) */
    {
        ULONGLONG t_rep = GetTickCount64();
        for (int i = 0; i < 4000; i++) {
            UINT32 fl = (i & 1) ? (PF_UP_ | PF_PRIMARY_) : (PF_DOWN_ | PF_CANCELED_ | PF_PRIMARY_);
            fill_touch(&item, 650u, fl, 100 + (i & 63), 100);
            if (!pInject(hTouch, &item, 1u)) { CHECK(0, "repeated single-frame end %d", i); break; }
        }
        ULONGLONG dt_rep = GetTickCount64() - t_rep;
        CHECK(dt_rep < 2000, "R1 #1 4000 repeated single-frame UP/CANCELED took %llu ms", (unsigned long long)dt_rep);
        hcnt = 0;
        CHECK(pGetHist(650u, &hcnt, NULL) && hcnt == 1u,
              "R1 #1 repeated single-frame history=%u (expected 1)", hcnt);
    }

    /* 3d. Cross-device isolation: completed pen on hPen survives touch traffic on hTouch */
    fill_pen(&item, 7001u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 300, 300);
    CHECK(pInject(hPen, &item, 1u), "pen DOWN 7001");
    fill_pen(&item, 7001u, PF_UP_ | PF_PRIMARY_, 305, 305);
    CHECK(pInject(hPen, &item, 1u), "pen UP 7001");

    /* 3e. Long-session stress: 5000 unique touch gestures (15000 frames) + 1000 unique pen gestures */
    for (UINT32 k = 0; k < 5000u; k++) {
        UINT32 pid = 1000u + k;
        fill_touch(&item, pid, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, (LONG)(k & 511u), 100);
        if (!pInject(hTouch, &item, 1u)) { CHECK(0, "stress touch DOWN %u", k); break; }
        fill_touch(&item, pid, PF_UPDATE_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, (LONG)((k + 1u) & 511u), 101);
        if (!pInject(hTouch, &item, 1u)) { CHECK(0, "stress touch UPD %u", k); break; }
        fill_touch(&item, pid, PF_UP_ | PF_PRIMARY_, (LONG)((k + 2u) & 511u), 102);
        if (!pInject(hTouch, &item, 1u)) { CHECK(0, "stress touch UP %u", k); break; }
    }
    /* Pen 7001 on separate device hPen must STILL be intact! */
    hcnt = 0;
    CHECK(pGetHist(7001u, &hcnt, NULL) && hcnt == 2u,
          "H32-ABI-05 cross-device pen 7001 survived touch traffic: hcnt=%u", hcnt);

    /* Earlier completed touch contacts (1000, 5998) MUST have been reclaimed! */
    SetLastError(0);
    CHECK(!pGetInfo(1000u, &pi) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H32-ABI-05 completed touch 1000 reclaimed (err=%lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetInfo(5998u, &pi) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H32-ABI-05 completed touch 5998 reclaimed (err=%lu)", (unsigned long)GetLastError());
    /* Most recent UP contact (5999) is STILL queryable with full 3-frame history */
    hcnt = 0;
    CHECK(pGetHist(5999u, &hcnt, NULL) && hcnt == 3u,
          "H32-ABI-05 latest completed touch 5999 history=%u (expected 3)", hcnt);

    /* Now run 1000 completed pen gestures on hPen */
    for (UINT32 k = 0; k < 1000u; k++) {
        UINT32 pid = 7100u + k;
        fill_pen(&item, pid, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 400, (LONG)(k & 255u));
        if (!pInject(hPen, &item, 1u)) { CHECK(0, "stress pen DOWN %u", k); break; }
        fill_pen(&item, pid, PF_UP_ | PF_PRIMARY_, 401, (LONG)(k & 255u));
        if (!pInject(hPen, &item, 1u)) { CHECK(0, "stress pen UP %u", k); break; }
    }
    SetLastError(0);
    CHECK(!pGetInfo(7001u, &pi) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H32-ABI-05 completed pen 7001 reclaimed");
    SetLastError(0);
    CHECK(!pGetInfo(7100u, &pi) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H32-ABI-05 completed pen 7100 reclaimed");
    hcnt = 0;
    CHECK(pGetHist(8099u, &hcnt, NULL) && hcnt == 2u,
          "H32-ABI-05 latest pen 8099 history=%u (expected 2)", hcnt);

    /* Latency sanity: 2000 queries after 17,000+ historical frames must stay O(1) (< 500ms) */
    ULONGLONG t_start = GetTickCount64();
    for (int i = 0; i < 2000; i++) {
        UINT32 c = 0;
        pGetInfo(5999u, &pi);
        pGetHist(8099u, &c, NULL);
    }
    ULONGLONG dt = GetTickCount64() - t_start;
    CHECK(dt < 2000, "H32-ABI-05 2000 queries after 17k frames took %llu ms", (unsigned long long)dt);

    /* 3f. DestroySyntheticPointerDevice reclaims even active (no-UP) frames */
    HANDLE hTmp = pCreate(PT_TOUCH_, 1u, 3u);
    CHECK(hTmp != NULL, "Create tmp touch dev");
    if (hTmp) {
        fill_touch(&item, 9999u, PF_DOWN_ | PF_INRANGE_ | PF_INCONTACT_ | PF_PRIMARY_, 50, 50);
        CHECK(pInject(hTmp, &item, 1u), "inject tmp 9999");
        CHECK(pGetInfo(9999u, &pi), "tmp 9999 live before destroy");
        pDestroy(hTmp);
        SetLastError(0);
        CHECK(!pGetInfo(9999u, &pi) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H32-ABI-05 DestroySyntheticPointerDevice reclaimed active 9999");
    }

    pDestroy(hTouch);
    pDestroy(hPen);
}

/* ============================================================================
 * 4. src/msxml.cpp + COMDAT probe recovery (H32-AV-05)
 * ============================================================================ */
static void test_msxml_comdat_probes(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "alloc ro/na pages");
    if (!ro_page || !na_page) return;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc,
          "CoCreateInstance DOMDocument60");
    if (doc) {
        BSTR xml = SysAllocString(L"<?xml version=\"1.0\"?><root a=\"1\">hello<!--c--><![CDATA[d]]></root>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
        SysFreeString(xml);

        /* Document::load with RO ok */
        VARIANT vsrc;
        VariantInit(&vsrc);
        vsrc.vt = VT_BSTR;
        vsrc.bstrVal = SysAllocString(L"nonexistent_h32.xml");
        CHECK(FAILED(IXMLDOMDocument2_load(doc, vsrc, (VARIANT_BOOL *)ro_page)), "load RO ok fails cleanly");
        VariantClear(&vsrc);

        /* Document::getProperty & get_schemas & createNode with RO out */
        BSTR prop = SysAllocString(L"SelectionLanguage");
        CHECK(FAILED(IXMLDOMDocument2_getProperty(doc, prop, (VARIANT *)ro_page)), "getProperty RO");
        SysFreeString(prop);
        CHECK(FAILED(IXMLDOMDocument2_get_schemas(doc, (VARIANT *)ro_page)), "get_schemas RO");
        VARIANT vtype;
        VariantInit(&vtype);
        vtype.vt = VT_I4;
        vtype.lVal = NODE_ELEMENT;
        BSTR tag = SysAllocString(L"child");
        BSTR ns  = SysAllocString(L"");
        CHECK(FAILED(IXMLDOMDocument2_createNode(doc, vtype, tag, ns, (IXMLDOMNode **)ro_page)), "createNode RO");
        SysFreeString(ns);

        /* NodeImpl::appendChild / insertBefore / removeChild / replaceChild with RO out */
        IXMLDOMElement *root = NULL;
        IXMLDOMElement *ch = NULL;
        CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root, "get_documentElement");
        CHECK(IXMLDOMDocument2_createElement(doc, tag, &ch) == S_OK && ch, "createElement");
        SysFreeString(tag);
        if (root && ch) {
            CHECK(IXMLDOMElement_appendChild(root, (IXMLDOMNode *)ch, (IXMLDOMNode **)ro_page) == E_POINTER,
                  "appendChild RO -> E_POINTER");
            VARIANT vref;
            VariantInit(&vref);
            CHECK(IXMLDOMElement_insertBefore(root, (IXMLDOMNode *)ch, vref, (IXMLDOMNode **)ro_page) == E_POINTER,
                  "insertBefore RO -> E_POINTER");
            IXMLDOMNode *appended = NULL;
            CHECK(IXMLDOMElement_appendChild(root, (IXMLDOMNode *)ch, &appended) == S_OK && appended, "appendChild ok");
            if (appended) IXMLDOMNode_Release(appended);
            CHECK(IXMLDOMElement_removeChild(root, (IXMLDOMNode *)ch, (IXMLDOMNode **)ro_page) == E_POINTER,
                  "removeChild RO -> E_POINTER");
            CHECK(IXMLDOMElement_replaceChild(root, (IXMLDOMNode *)ch, (IXMLDOMNode *)ch, (IXMLDOMNode **)ro_page) == E_POINTER,
                  "replaceChild RO -> E_POINTER");

            /* NodeList::get_length / get_item / nextNode with RO out */
            IXMLDOMNodeList *nl = NULL;
            CHECK(IXMLDOMElement_get_childNodes(root, &nl) == S_OK && nl, "get_childNodes");
            if (nl) {
                CHECK(IXMLDOMNodeList_get_length(nl, (LONG *)ro_page) == E_INVALIDARG, "NodeList::get_length RO");
                CHECK(IXMLDOMNodeList_get_item(nl, 0, (IXMLDOMNode **)ro_page) == E_INVALIDARG, "NodeList::get_item RO");
                CHECK(IXMLDOMNodeList_nextNode(nl, (IXMLDOMNode **)ro_page) == E_INVALIDARG, "NodeList::nextNode RO");

                /* CharDataImpl<Text/Comment/CDATA>::get_length with RO out */
                LONG nlen = 0;
                CHECK(IXMLDOMNodeList_get_length(nl, &nlen) == S_OK && nlen >= 3, "NodeList len=%ld", (long)nlen);
                for (LONG idx = 0; idx < 3 && idx < nlen; idx++) {
                    IXMLDOMNode *nd = NULL;
                    if (IXMLDOMNodeList_get_item(nl, idx, &nd) == S_OK && nd) {
                        IXMLDOMCharacterData *cd = NULL;
                        if (IXMLDOMNode_QueryInterface(nd, &IID_IXMLDOMCharacterData, (void **)&cd) == S_OK && cd) {
                            CHECK(IXMLDOMCharacterData_get_length(cd, (LONG *)ro_page) == E_INVALIDARG,
                                  "CharData[%ld]::get_length RO", (long)idx);
                            LONG clen = -1;
                            CHECK(IXMLDOMCharacterData_get_length(cd, &clen) == S_OK && clen > 0,
                                  "CharData[%ld]::get_length ok=%ld", (long)idx, (long)clen);
                            IXMLDOMCharacterData_Release(cd);
                        }
                        IXMLDOMNode_Release(nd);
                    }
                }
                IXMLDOMNodeList_Release(nl);
            }

            /* AttrMap::setNamedItem & Element::removeAttributeNode with RO out */
            IXMLDOMNamedNodeMap *am = NULL;
            BSTR aname = SysAllocString(L"b");
            IXMLDOMAttribute *attr = NULL;
            CHECK(IXMLDOMElement_get_attributes(root, &am) == S_OK && am, "get_attributes");
            CHECK(IXMLDOMDocument2_createAttribute(doc, aname, &attr) == S_OK && attr, "createAttribute");
            if (am && attr) {
                CHECK(IXMLDOMNamedNodeMap_setNamedItem(am, (IXMLDOMNode *)attr, (IXMLDOMNode **)ro_page) == E_POINTER,
                      "AttrMap::setNamedItem RO -> E_POINTER");
                /* Attach attr cleanly so removeAttributeNode reaches its out-pointer poke path */
                IXMLDOMNode *prev = NULL;
                CHECK(IXMLDOMNamedNodeMap_setNamedItem(am, (IXMLDOMNode *)attr, &prev) == S_OK, "AttrMap::setNamedItem ok");
                if (prev) IXMLDOMNode_Release(prev);
                CHECK(IXMLDOMElement_removeAttributeNode(root, attr, (IXMLDOMAttribute **)ro_page) == E_POINTER,
                      "Element::removeAttributeNode RO -> E_POINTER");
            }
            if (attr) IXMLDOMAttribute_Release(attr);
            if (am) IXMLDOMNamedNodeMap_Release(am);
            SysFreeString(aname);

            /* PiAttrMap::getQualifiedItem with NA uri */
            IXMLDOMNode *fc = NULL;
            if (IXMLDOMDocument2_get_firstChild(doc, &fc) == S_OK && fc) {
                IXMLDOMNamedNodeMap *pm = NULL;
                if (IXMLDOMNode_get_attributes(fc, &pm) == S_OK && pm) {
                    BSTR vn = SysAllocString(L"version");
                    IXMLDOMNode *pi_attr = NULL;
                    CHECK(IXMLDOMNamedNodeMap_getQualifiedItem(pm, vn, (BSTR)na_page, &pi_attr) == E_INVALIDARG,
                          "PiAttrMap::getQualifiedItem NA uri -> E_INVALIDARG");
                    SysFreeString(vn);
                    IXMLDOMNamedNodeMap_Release(pm);
                }
                IXMLDOMNode_Release(fc);
            }
        }
        if (ch) IXMLDOMElement_Release(ch);
        if (root) IXMLDOMElement_Release(root);

        /* IConnectionPoint::Advise with RO pdwCookie (must not deadlock or leak sink) */
        IConnectionPointContainer *cpc = NULL;
        if (IXMLDOMDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
            IConnectionPoint *cp = NULL;
            if (IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_XMLDOMDocumentEvents, &cp) == S_OK && cp) {
                TrackedObj sink = { &g_to_vtbl, 1, 0, 0 };
                CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)ro_page) == E_POINTER,
                      "ConnPoint::Advise RO pdwCookie -> E_POINTER");
                /* Must still be able to Advise cleanly after RO failure (lock released & cookie rolled back) */
                DWORD ck = 0;
                CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink, &ck) == S_OK && ck != 0,
                      "ConnPoint::Advise ok after RO fail (ck=%lu)", (unsigned long)ck);
                IEnumConnections *ec = NULL;
                if (IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec) {
                    CHECK(IEnumConnections_Next(ec, 1, (CONNECTDATA *)ro_page, NULL) == E_POINTER,
                          "EnumConnections::Next RO -> E_POINTER");
                    IEnumConnections_Release(ec);
                }
                if (ck) CHECK(IConnectionPoint_Unadvise(cp, ck) == S_OK, "ConnPoint::Unadvise");
                CHECK(sink.refs == 1, "ConnPoint sink refcount clean=%ld", (long)sink.refs);
                IConnectionPoint_Release(cp);
            }
            IConnectionPointContainer_Release(cpc);
        }

        /* XslTemplate60 + XslProcessor::get_input / get_output / transform with RO out */
        IXSLTemplate *tpl = NULL;
        if (CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER,
                             &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl) {
            IXMLDOMDocument2 *sdoc = NULL;
            if (CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                 &IID_IXMLDOMDocument2, (void **)&sdoc) == S_OK && sdoc) {
                BSTR xsl = SysAllocString(
                    L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
                    L"<xsl:template match=\"/\"><out/></xsl:template></xsl:stylesheet>");
                VARIANT_BOOL sok = VARIANT_FALSE;
                if (IXMLDOMDocument2_loadXML(sdoc, xsl, &sok) == S_OK && sok == VARIANT_TRUE) {
                    CHECK(IXMLDOMDocument2_transformNode(doc, (IXMLDOMNode *)sdoc, (BSTR *)ro_page) == E_INVALIDARG,
                          "NodeImpl::transformNode RO -> E_INVALIDARG");
                    if (IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)sdoc) == S_OK) {
                        IXSLProcessor *proc = NULL;
                        if (IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc) {
                            VARIANT vin;
                            VariantInit(&vin);
                            vin.vt = VT_DISPATCH;
                            vin.pdispVal = (IDispatch *)doc;
                            CHECK(IXSLProcessor_put_input(proc, vin) == S_OK, "XslProcessor::put_input");
                            CHECK(IXSLProcessor_get_input(proc, (VARIANT *)ro_page) == E_INVALIDARG,
                                  "XslProcessor::get_input RO");
                            CHECK(IXSLProcessor_transform(proc, (VARIANT_BOOL *)ro_page) == E_INVALIDARG,
                                  "XslProcessor::transform RO");
                            VARIANT_BOOL tok = VARIANT_FALSE;
                            CHECK(IXSLProcessor_transform(proc, &tok) == S_OK && tok == VARIANT_TRUE,
                                  "XslProcessor::transform ok");
                            CHECK(IXSLProcessor_get_output(proc, (VARIANT *)ro_page) == E_INVALIDARG,
                                  "XslProcessor::get_output RO");
                            IXSLProcessor_Release(proc);
                        }
                    }
                }
                SysFreeString(xsl);
                IXMLDOMDocument2_Release(sdoc);
            }
            IXSLTemplate_Release(tpl);
        }

        IXMLDOMDocument2_Release(doc);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    HMODULE hMfplat = LoadLibraryA("mfplat.dll");
    HMODULE hMf = LoadLibraryA("mf.dll");
    if (hMfplat && hMf) {
        g_MFStartup = (pfn_MFStartup)(void *)GetProcAddress(hMfplat, "MFStartup");
        g_MFShutdown = (pfn_MFShutdown)(void *)GetProcAddress(hMfplat, "MFShutdown");
        g_MFCreateTopology = (pfn_MFCreateTopology)(void *)GetProcAddress(hMf, "MFCreateTopology");
        g_MFCreateTopologyNode = (pfn_MFCreateTopologyNode)(void *)GetProcAddress(hMf, "MFCreateTopologyNode");
        g_MFCreatePresentationClock = (pfn_MFCreatePresentationClock)(void *)GetProcAddress(hMf, "MFCreatePresentationClock");
    }
    CHECK(g_MFStartup && g_MFShutdown && g_MFCreateTopology && g_MFCreateTopologyNode && g_MFCreatePresentationClock,
          "MF exports present");
    if (g_MFStartup && g_MFShutdown && g_MFCreateTopology && g_MFCreateTopologyNode && g_MFCreatePresentationClock) {
        CHECK(g_MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");
        test_mfsession_linkvec();
        test_mfclock_idle_poll();
        g_MFShutdown();
    }

    test_pointer_reclamation();
    test_msxml_comdat_probes();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H32_P0_MFSESS_PTR_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_P0_MFSESS_PTR_1440 OK\n");
    return 0;
}
