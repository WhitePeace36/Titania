/* Hunt-15 P4A COM/Marshal/ActCtx/CoreMessaging/PropSys regression suite
 * Pins H15G-1, 3, 4, 5, 6, 7, 8, 11, 12, 13, 17, 18, 20, 22 (H15G-16 reverted: Win11 class 4 asm_idx is 0-based). */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propsys.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper (real RtlUnwindEx / RtlUnwind so UnwindUndo runs) ---- */
struct seh_node {
    volatile DWORD code;
    volatile ULONG_PTR info0;
    volatile ULONG_PTR info1;
};

#ifdef __x86_64__
int h15g_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h15g_seh_land[];
__asm__(
    ".text\n"
    ".globl h15g_seh_call\n"
    ".def h15g_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc h15g_seh_call\n"
    "h15g_seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler h15g_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl h15g_seh_land\n"
    "h15g_seh_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION h15g_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwindEx(frame, h15g_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};

static EXCEPTION_DISPOSITION __cdecl h15g_seh_handler(EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    f->n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}

static __attribute__((noinline)) int h15g_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)(uintptr_t)__readfsdword(0);
    f.handler = (void *)h15g_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)(uintptr_t)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)(uintptr_t)f.prev);
    return caught;
}
#endif

static const GUID IID_ThrowTest = { 0x15150001, 0x1440, 0x4000, { 0x80, 0x01, 0, 0, 0, 0, 0, 1 } };
static const GUID IID_FakeIface = { 0x15150002, 0x1440, 0x4000, { 0x80, 0x02, 0, 0, 0, 0, 0, 2 } };
static const GUID CLSID_TestA   = { 0x15150003, 0x1440, 0x4000, { 0x80, 0x03, 0, 0, 0, 0, 0, 3 } };
static const GUID CLSID_TestB   = { 0x15150004, 0x1440, 0x4000, { 0x80, 0x04, 0, 0, 0, 0, 0, 4 } };
static const GUID CLSID_PsTest  = { 0x15150005, 0x1440, 0x4000, { 0x80, 0x05, 0, 0, 0, 0, 0, 5 } };
static const GUID CLSID_ObjRefT = { 0x15150006, 0x1440, 0x4000, { 0x80, 0x06, 0, 0, 0, 0, 0, 6 } };

/* ================================================================== H15G-1: CreateDispatcherQueueController */
typedef struct {
    DWORD dwSize;
    int32_t threadType;
    int32_t apartmentType;
} DQOptions;

typedef HRESULT (WINAPI *pfn_CreateDQCtrl)(DQOptions, void **);

static void test_h15g_1(void)
{
    HMODULE mod = LoadLibraryW(L"coremessaging.dll");
    CHECK(mod != NULL, "H15G-1: LoadLibrary(coremessaging.dll) failed");
    if (!mod) return;
    pfn_CreateDQCtrl create_dq = (pfn_CreateDQCtrl)(void *)GetProcAddress(mod, "CreateDispatcherQueueController");
    CHECK(create_dq != NULL, "H15G-1: GetProcAddress(CreateDispatcherQueueController) failed");
    if (!create_dq) return;

    for (int i = 0; i < 4; i++) {
        DQOptions opt = { sizeof(DQOptions), 1 /* DQTYPE_THREAD_DEDICATED */, (i & 1) ? 2 /* STA */ : 0 /* NONE */ };
        IUnknown *ctrl = NULL;
        HRESULT hr = create_dq(opt, (void **)&ctrl);
        CHECK(hr == S_OK && ctrl != NULL, "H15G-1: CreateDispatcherQueueController[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (ctrl) IUnknown_Release(ctrl);
    }
}

/* ================================================================== H15G-13: PsmTimer* */
typedef LONG NTSTATUS_T;
typedef NTSTATUS_T (WINAPI *pfn_PsmInit)(void **);
typedef NTSTATUS_T (WINAPI *pfn_PsmStart)(void *, uint64_t);
typedef NTSTATUS_T (WINAPI *pfn_PsmGet)(void *, uint64_t *);
typedef NTSTATUS_T (WINAPI *pfn_PsmCleanup)(void *);

static void test_h15g_13(void)
{
    HMODULE mod = LoadLibraryW(L"twinapi.appcore.dll");
    CHECK(mod != NULL, "H15G-13: LoadLibrary(twinapi.appcore.dll) failed");
    if (!mod) return;
    pfn_PsmInit p_init = (pfn_PsmInit)(void *)GetProcAddress(mod, "PsmTimerInitialize");
    pfn_PsmStart p_start = (pfn_PsmStart)(void *)GetProcAddress(mod, "PsmTimerStart");
    pfn_PsmGet p_elapsed = (pfn_PsmGet)(void *)GetProcAddress(mod, "PsmTimerElapsedResourceTimeGet");
    pfn_PsmGet p_rem = (pfn_PsmGet)(void *)GetProcAddress(mod, "PsmTimerRemainingResourceTimeGet");
    pfn_PsmCleanup p_clean = (pfn_PsmCleanup)(void *)GetProcAddress(mod, "PsmTimerCleanup");
    CHECK(p_init && p_start && p_elapsed && p_rem && p_clean, "H15G-13: missing PsmTimer exports");
    if (!p_init || !p_start || !p_elapsed || !p_rem || !p_clean) return;

    void *timer_slot = NULL;
    CHECK(p_init(&timer_slot) == 0, "H15G-13: PsmTimerInitialize failed");
    CHECK(p_start(&timer_slot, 10000000ULL /* 1s */) == 0, "H15G-13: PsmTimerStart failed");

    /* Invalid pointers must fail cleanly without deadlocking g_bi_psm_lock */
    CHECK(p_elapsed(&timer_slot, (uint64_t *)(uintptr_t)0x1000) == (NTSTATUS_T)0xC000000D, "H15G-13: elapsed bad ptr");
    CHECK(p_rem(&timer_slot, (uint64_t *)(uintptr_t)0x1000) == (NTSTATUS_T)0xC000000D, "H15G-13: rem bad ptr");

    uint64_t el = 0xDEADBEEFULL, rem = 0xDEADBEEFULL;
    CHECK(p_elapsed(&timer_slot, &el) == 0 && el <= 100000000ULL, "H15G-13: elapsed valid failed");
    CHECK(p_rem(&timer_slot, &rem) == 0 && rem <= 10000000ULL, "H15G-13: rem valid failed");
    CHECK(p_clean(&timer_slot) == 0, "H15G-13: cleanup failed");
}

/* ================================================================== Shared Throw/Ftm COM Object */
typedef struct {
    IUnknown iface;
    LONG refs;
    int throw_on_qi_throw_iid;
    int throw_on_addref_after;
    int addref_calls;
    void *protect_page_on_addref;
    GUID *mutate_clsid_on_qi;
    IUnknown *ftm;
    IStream *release_stream_on_qi;
} TestObj;

static HRESULT WINAPI to_qi(IUnknown *self, REFIID riid, void **out)
{
    TestObj *o = (TestObj *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (o->mutate_clsid_on_qi && IsEqualGUID(riid, &IID_IUnknown)) {
        *o->mutate_clsid_on_qi = CLSID_TestB;
    }
    if (o->throw_on_qi_throw_iid && IsEqualGUID(riid, &IID_ThrowTest)) {
        if (o->release_stream_on_qi) {
            LARGE_INTEGER z = { { 0, 0 } };
            IStream *rs = o->release_stream_on_qi;
            o->release_stream_on_qi = NULL;
            IStream_Seek(rs, z, STREAM_SEEK_SET, NULL);
            CoReleaseMarshalData(rs);
        }
        RaiseException(0xE0001503u, 0, 0, NULL);
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_FakeIface)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    if (o->ftm && IsEqualGUID(riid, &IID_IMarshal)) {
        return IUnknown_QueryInterface(o->ftm, riid, out);
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI to_addref(IUnknown *self)
{
    TestObj *o = (TestObj *)self;
    int n = ++o->addref_calls;
    if (o->protect_page_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(o->protect_page_on_addref, 4096, PAGE_NOACCESS, &oldp);
        o->protect_page_on_addref = NULL;
    }
    if (o->throw_on_addref_after > 0 && n >= o->throw_on_addref_after) {
        RaiseException(0xE0001504u, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG WINAPI to_release(IUnknown *self)
{
    TestObj *o = (TestObj *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}

static IUnknownVtbl g_to_vtbl = { to_qi, to_addref, to_release };

/* ================================================================== H15G-3: StubMgr::pinners SEH leak */
struct h15g3_ctx {
    IStream *stm;
    HANDLE done_ev;
    HANDLE exit_ev;
    int caught;
};

static void h15g3_unmarshal_call(void *arg)
{
    IStream *stm = (IStream *)arg;
    void *out = NULL;
    CoUnmarshalInterface(stm, &IID_ThrowTest, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}

static DWORD WINAPI h15g3_worker(void *arg)
{
    struct h15g3_ctx *c = (struct h15g3_ctx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    struct seh_node sn = {0};
    c->caught = h15g_seh_call(h15g3_unmarshal_call, c->stm, &sn);
    SetEvent(c->done_ev);
    /* Stay alive until main finishes CoDisconnectObject so pinners.drop_ended cannot mask a leak! */
    WaitForSingleObject(c->exit_ev, 5000);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI h15g3_disconnect_thread(void *arg)
{
    IUnknown *obj = (IUnknown *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr = CoDisconnectObject(obj, 0);
    CoUninitialize();
    return (DWORD)hr;
}

static void test_h15g_3(void)
{
    TestObj obj = { { &g_to_vtbl }, 1, 1, 0, 0, NULL, NULL, NULL };
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "H15G-3: CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (!stm) return;

    hr = CoMarshalInterface(stm, &IID_IUnknown, &obj.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
    CHECK(hr == S_OK, "H15G-3: CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    struct h15g3_ctx ctx = { stm, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE wt = CreateThread(NULL, 0, h15g3_worker, &ctx, 0, NULL);
    WaitForSingleObject(ctx.done_ev, 5000);
    CHECK(ctx.caught == 1, "H15G-3: expected SEH unwind from stub_ensure_iface QI");

    /* Run CoDisconnectObject on a separate thread with a tight timeout so a deadlock fails fast instead of hanging */
    HANDLE dt = CreateThread(NULL, 0, h15g3_disconnect_thread, &obj.iface, 0, NULL);
    DWORD w = WaitForSingleObject(dt, 1500);
    CHECK(w == WAIT_OBJECT_0, "H15G-3: CoDisconnectObject deadlocked due to leaked StubMgr::pinners");

    SetEvent(ctx.exit_ev);
    WaitForSingleObject(wt, 5000);
    if (w != WAIT_OBJECT_0) WaitForSingleObject(dt, 2000);
    CloseHandle(wt);
    CloseHandle(dt);
    CloseHandle(ctx.done_ev);
    CloseHandle(ctx.exit_ev);
    IStream_Release(stm);

    /* 3b: MSHLFLAGS_NORMAL same-apartment SEH unwind in stub_ensure_iface must release adopted_strong */
    TestObj obj_norm = { { &g_to_vtbl }, 1, 1, 0, 0, NULL, NULL, NULL, NULL };
    IStream *stm2 = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm2);
    CHECK(hr == S_OK && stm2 != NULL, "H15G-3b: CreateStreamOnHGlobal");
    if (stm2) {
        hr = CoMarshalInterface(stm2, &IID_IUnknown, &obj_norm.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK && obj_norm.refs > 1, "H15G-3b: CoMarshalInterface hr=0x%08lx refs=%ld", (unsigned long)hr, obj_norm.refs);
        IStream_Seek(stm2, z, STREAM_SEEK_SET, NULL);
        struct seh_node sn = {0};
        int caught = h15g_seh_call(h15g3_unmarshal_call, stm2, &sn);
        CHECK(caught == 1, "H15G-3b: expected SEH unwind on NORMAL same-apt unmarshal");
        CHECK(obj_norm.refs == 1, "H15G-3b: adopted_strong leaked on SEH unwind! refs=%ld expected=1", obj_norm.refs);
        IStream_Release(stm2);
    }
}

/* ================================================================== H15G-4: FTM SEH pin/ref leaks */
struct h15g4_unm_arg {
    IStream *stm;
};

static void h15g4_unmarshal_call(void *arg)
{
    struct h15g4_unm_arg *a = (struct h15g4_unm_arg *)arg;
    void *out = NULL;
    CoUnmarshalInterface(a->stm, &IID_ThrowTest, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}

typedef struct {
    IStream iface;
    LONG refs;
} ThrowWriteStream;

static HRESULT WINAPI tws_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream) || IsEqualGUID(r, &IID_ISequentialStream)) {
        *o = s; IStream_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tws_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((ThrowWriteStream *)s)->refs); }
static ULONG WINAPI tws_release(IStream *s) { return (ULONG)InterlockedDecrement(&((ThrowWriteStream *)s)->refs); }
static HRESULT WINAPI tws_read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s;(void)pv;(void)cb;(void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI tws_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb; (void)pcb;
    RaiseException(0xE0001505u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI tws_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI tws_setsize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI tws_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI tws_commit(IStream *s, DWORD f) { (void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI tws_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI tws_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tws_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tws_stat(IStream *s, STATSTG *p, DWORD f) { (void)s;(void)p;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI tws_clone(IStream *s, IStream **p) { (void)s;(void)p; return E_NOTIMPL; }
static IStreamVtbl g_tws_vtbl = {
    tws_qi, tws_addref, tws_release, tws_read, tws_write, tws_seek, tws_setsize,
    tws_copyto, tws_commit, tws_revert, tws_lock, tws_unlock, tws_stat, tws_clone
};

struct h15g4_mar_arg {
    IStream *stm;
    IUnknown *obj;
};
static void h15g4_marshal_call(void *arg)
{
    struct h15g4_mar_arg *a = (struct h15g4_mar_arg *)arg;
    CoMarshalInterface(a->stm, &IID_IUnknown, a->obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
}

static void test_h15g_4(void)
{
    TestObj obj = { { &g_to_vtbl }, 1, 1, 0, 0, NULL, NULL, NULL };
    HRESULT hr = CoCreateFreeThreadedMarshaler(&obj.iface, &obj.ftm);
    CHECK(hr == S_OK && obj.ftm != NULL, "H15G-4: CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (!obj.ftm) return;

    LONG base_refs = obj.refs;
    LARGE_INTEGER z = { { 0, 0 } };

    /* 4a: TABLESTRONG unmarshal SEH unwind must not leak e.in_use (blocking CoReleaseMarshalData release) */
    IStream *stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    hr = CoMarshalInterface(stm, &IID_IUnknown, &obj.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
    CHECK(hr == S_OK && obj.refs == base_refs + 1, "H15G-4a: marshal refs=%ld base=%ld", obj.refs, base_refs);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    struct h15g4_unm_arg ua = { stm };
    struct seh_node sn = {0};
    int caught = h15g_seh_call(h15g4_unmarshal_call, &ua, &sn);
    CHECK(caught == 1, "H15G-4a: expected SEH unwind in FTM TABLESTRONG unmarshal");
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    hr = CoReleaseMarshalData(stm);
    CHECK(hr == S_OK, "H15G-4a: CoReleaseMarshalData hr=0x%08lx", (unsigned long)hr);
    CHECK(obj.refs == base_refs, "H15G-4a: TABLESTRONG e.in_use pin leaked! refs=%ld expected=%ld", obj.refs, base_refs);
    IStream_Release(stm);

    /* 4a-reentrant: CoReleaseMarshalData called INSIDE QueryInterface before RaiseException
     * queues e.pending_releases==1; outer at_end=false UnwindUndo must drain it after host unpin. */
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    hr = CoMarshalInterface(stm, &IID_IUnknown, &obj.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
    CHECK(hr == S_OK && obj.refs == base_refs + 1, "H15G-4a-re: marshal refs=%ld base=%ld", obj.refs, base_refs);
    obj.release_stream_on_qi = stm;
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    ua.stm = stm;
    caught = h15g_seh_call(h15g4_unmarshal_call, &ua, &sn);
    CHECK(caught == 1, "H15G-4a-re: expected SEH unwind after re-entrant CoReleaseMarshalData");
    CHECK(obj.refs == base_refs, "H15G-4a-re: pending_releases not drained on unwind! refs=%ld expected=%ld", obj.refs, base_refs);
    IStream_Release(stm);

    /* 4b: NORMAL unmarshal SEH unwind must release consumed itf ref */
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    hr = CoMarshalInterface(stm, &IID_IUnknown, &obj.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK && obj.refs == base_refs + 1, "H15G-4b: marshal refs=%ld base=%ld", obj.refs, base_refs);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    ua.stm = stm;
    caught = h15g_seh_call(h15g4_unmarshal_call, &ua, &sn);
    CHECK(caught == 1, "H15G-4b: expected SEH unwind in FTM NORMAL unmarshal");
    CHECK(obj.refs == base_refs, "H15G-4b: NORMAL itf ref leaked! refs=%ld expected=%ld", obj.refs, base_refs);
    IStream_Release(stm);

    /* 4c: ftm_marshal_interface SEH unwind during stream Write must release itf ref */
    ThrowWriteStream tws = { { &g_tws_vtbl }, 1 };
    struct h15g4_mar_arg ma = { &tws.iface, &obj.iface };
    caught = h15g_seh_call(h15g4_marshal_call, &ma, &sn);
    CHECK(caught == 1, "H15G-4c: expected SEH unwind in FTM marshal Write");
    CHECK(obj.refs == base_refs, "H15G-4c: marshal itf ref leaked! refs=%ld expected=%ld", obj.refs, base_refs);

    IUnknown_Release(obj.ftm);
}

/* ================================================================== H15G-5: InprocChannelBuffer */
static IRpcChannelBuffer *g_captured_chan = NULL;

typedef struct { IRpcProxyBuffer iface; LONG refs; } MockProxy;
static HRESULT WINAPI mp_qi(IRpcProxyBuffer *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IRpcProxyBuffer) || IsEqualGUID(r, &IID_FakeIface)) {
        *o = s; InterlockedIncrement(&((MockProxy *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IRpcProxyBuffer *s) { return (ULONG)InterlockedIncrement(&((MockProxy *)s)->refs); }
static ULONG WINAPI mp_release(IRpcProxyBuffer *s)
{
    LONG r = InterlockedDecrement(&((MockProxy *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI mp_connect(IRpcProxyBuffer *s, IRpcChannelBuffer *ch)
{
    (void)s;
    if (ch && !g_captured_chan) { IRpcChannelBuffer_AddRef(ch); g_captured_chan = ch; }
    return S_OK;
}
static void WINAPI mp_disconnect(IRpcProxyBuffer *s) { (void)s; }
static IRpcProxyBufferVtbl g_mp_vtbl = { mp_qi, mp_addref, mp_release, mp_connect, mp_disconnect };

typedef struct { IRpcStubBuffer iface; LONG refs; } MockStub;
static HRESULT WINAPI ms_qi(IRpcStubBuffer *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IRpcStubBuffer)) {
        *o = s; InterlockedIncrement(&((MockStub *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IRpcStubBuffer *s) { return (ULONG)InterlockedIncrement(&((MockStub *)s)->refs); }
static ULONG WINAPI ms_release(IRpcStubBuffer *s)
{
    LONG r = InterlockedDecrement(&((MockStub *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI ms_connect(IRpcStubBuffer *s, IUnknown *u) { (void)s;(void)u; return S_OK; }
static void WINAPI ms_disconnect(IRpcStubBuffer *s) { (void)s; }
static HRESULT WINAPI ms_invoke(IRpcStubBuffer *s, RPCOLEMESSAGE *m, IRpcChannelBuffer *c) { (void)s;(void)m;(void)c; return S_OK; }
static IRpcStubBuffer *WINAPI ms_is_iid(IRpcStubBuffer *s, REFIID r) { (void)r; return s; }
static ULONG WINAPI ms_count(IRpcStubBuffer *s) { (void)s; return 1; }
static HRESULT WINAPI ms_dbg(IRpcStubBuffer *s, void **p) { (void)s; if (p) *p = NULL; return S_OK; }
static IRpcStubBufferVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_connect, ms_disconnect, ms_invoke, ms_is_iid, ms_count, ms_dbg };

typedef struct { IPSFactoryBuffer iface; LONG refs; } MockPsFactory;
static HRESULT WINAPI mpf_qi(IPSFactoryBuffer *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPSFactoryBuffer)) {
        *o = s; InterlockedIncrement(&((MockPsFactory *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpf_addref(IPSFactoryBuffer *s) { return (ULONG)InterlockedIncrement(&((MockPsFactory *)s)->refs); }
static ULONG WINAPI mpf_release(IPSFactoryBuffer *s) { return (ULONG)InterlockedDecrement(&((MockPsFactory *)s)->refs); }
static HRESULT WINAPI mpf_create_proxy(IPSFactoryBuffer *s, IUnknown *outer, REFIID riid, IRpcProxyBuffer **pp, void **pv)
{
    (void)s; (void)outer; (void)riid;
    MockProxy *p = (MockProxy *)calloc(1, sizeof(*p));
    p->iface.lpVtbl = &g_mp_vtbl; p->refs = 2;
    *pp = &p->iface; *pv = &p->iface;
    return S_OK;
}
static HRESULT WINAPI mpf_create_stub(IPSFactoryBuffer *s, REFIID riid, IUnknown *srv, IRpcStubBuffer **ps)
{
    (void)s; (void)riid; (void)srv;
    MockStub *st = (MockStub *)calloc(1, sizeof(*st));
    st->iface.lpVtbl = &g_ms_vtbl; st->refs = 1;
    *ps = &st->iface;
    return S_OK;
}
static IPSFactoryBufferVtbl g_mpf_vtbl = { mpf_qi, mpf_addref, mpf_release, mpf_create_proxy, mpf_create_stub };

struct h15g5_sta_arg {
    IStream *stm;
    IPSFactoryBuffer *psf;
};

static DWORD WINAPI h15g5_sta_unmarshal(void *arg)
{
    struct h15g5_sta_arg *a = (struct h15g5_sta_arg *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    DWORD cookie = 0;
    CoRegisterClassObject(&CLSID_PsTest, (IUnknown *)a->psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CoRegisterPSClsid(&IID_FakeIface, &CLSID_PsTest);
    IUnknown *u = NULL;
    HRESULT hr = CoUnmarshalInterface(a->stm, &IID_IUnknown, (void **)&u);
    if (SUCCEEDED(hr) && u) {
        void *p = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(u, &IID_FakeIface, &p)) && p)
            IUnknown_Release((IUnknown *)p);
        IUnknown_Release(u);
    }
    if (cookie) CoRevokeClassObject(cookie);
    CoUninitialize();
    return 0;
}

static void test_h15g_5(void)
{
    MockPsFactory psf = { { &g_mpf_vtbl }, 1 };
    TestObj srv = { { &g_to_vtbl }, 1, 0, 0, 0, NULL, NULL, NULL };
    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, &srv.iface, &stm);
    CHECK(hr == S_OK && stm != NULL, "H15G-5: CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        struct h15g5_sta_arg sa = { stm, &psf.iface };
        HANDLE th = CreateThread(NULL, 0, h15g5_sta_unmarshal, &sa, 0, NULL);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    CHECK(g_captured_chan != NULL, "H15G-5: failed to capture InprocChannelBuffer");
    if (g_captured_chan) {
        /* Arbitrary stack buffer in msg.Buffer MUST NOT be passed to tt_heap_free! */
        char stack_buf[64] = "not-a-heap-block";
        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = stack_buf;
        msg.cbBuffer = 32;
        hr = IRpcChannelBuffer_GetBuffer(g_captured_chan, &msg, &IID_FakeIface);
        CHECK(hr == S_OK && msg.Buffer != NULL && msg.Buffer != stack_buf, "H15G-5: GetBuffer failed hr=0x%08lx", (unsigned long)hr);
        /* Second GetBuffer on same msg (request -> reply reallocation) must free prior tracked buffer cleanly */
        msg.cbBuffer = 64;
        hr = IRpcChannelBuffer_GetBuffer(g_captured_chan, &msg, &IID_FakeIface);
        CHECK(hr == S_OK && msg.Buffer != NULL && msg.Buffer != stack_buf, "H15G-5: GetBuffer(realloc) failed hr=0x%08lx", (unsigned long)hr);
        hr = IRpcChannelBuffer_FreeBuffer(g_captured_chan, &msg);
        CHECK(hr == S_OK && msg.Buffer == NULL, "H15G-5: FreeBuffer(tracked) hr=0x%08lx", (unsigned long)hr);

        /* FreeBuffer with arbitrary stack pointer MUST NOT crash/corrupt heap */
        msg.Buffer = stack_buf;
        hr = IRpcChannelBuffer_FreeBuffer(g_captured_chan, &msg);
        CHECK(hr == S_OK && msg.Buffer == NULL, "H15G-5: FreeBuffer(untracked) hr=0x%08lx", (unsigned long)hr);

        /* Unprobed invalid pointers must fail cleanly instead of SIGSEGV */
        CHECK(FAILED(IRpcChannelBuffer_GetBuffer(g_captured_chan, (RPCOLEMESSAGE *)(uintptr_t)0x1000, &IID_FakeIface)), "H15G-5: GetBuffer bad msg");
        CHECK(FAILED(IRpcChannelBuffer_FreeBuffer(g_captured_chan, (RPCOLEMESSAGE *)(uintptr_t)0x1000)), "H15G-5: FreeBuffer bad msg");
        ULONG st = 0;
        CHECK(FAILED(IRpcChannelBuffer_SendReceive(g_captured_chan, (RPCOLEMESSAGE *)(uintptr_t)0x1000, &st)), "H15G-5: SendReceive bad msg");
        CHECK(FAILED(IRpcChannelBuffer_SendReceive(g_captured_chan, &msg, (ULONG *)(uintptr_t)0x1000)), "H15G-5: SendReceive bad status");
        CHECK(FAILED(IRpcChannelBuffer_GetDestCtx(g_captured_chan, (DWORD *)(uintptr_t)0x1000, NULL)), "H15G-5: GetDestCtx bad ctx");
        CHECK(FAILED(IRpcChannelBuffer_GetDestCtx(g_captured_chan, NULL, (void **)(uintptr_t)0x1000)), "H15G-5: GetDestCtx bad pv");

        IRpcChannelBuffer_Release(g_captured_chan);
        g_captured_chan = NULL;
    }
}

/* ================================================================== H15G-6: CoRegisterClassObject clsid snapshot */
static void test_h15g_6(void)
{
    GUID *page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H15G-6: VirtualAlloc failed");
    if (!page) return;
    *page = CLSID_TestA;

    /* obj->AddRef() flips clsid page to PAGE_NOACCESS; snapshot before AddRef prevents AV under classes_lock */
    TestObj obj = { { &g_to_vtbl }, 1, 0, 0, 0, page, NULL, NULL };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(page, &obj.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK && cookie != 0, "H15G-6: CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);

    IUnknown *got = NULL;
    hr = CoGetClassObject(&CLSID_TestA, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&got);
    CHECK(hr == S_OK && got == &obj.iface, "H15G-6: CoGetClassObject hr=0x%08lx", (unsigned long)hr);
    if (got) IUnknown_Release(got);
    if (cookie) CoRevokeClassObject(cookie);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== H15G-7: NdrpFindInterface NX lookup rtn */
typedef int (WINAPI *pfn_iid_lookup)(const GUID *, int *);
struct ProxyFileInfo_test {
    void *const *pProxyVtblList;
    void *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    pfn_iid_lookup pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
};
typedef BOOL (WINAPI *pfn_NdrpFindInterface)(const struct ProxyFileInfo_test **, const GUID *, const struct ProxyFileInfo_test **, LONG *);

static void test_h15g_7(void)
{
    HMODULE mod = LoadLibraryW(L"combase.dll");
    CHECK(mod != NULL, "H15G-7: LoadLibrary(combase.dll) failed");
    if (!mod) return;
    pfn_NdrpFindInterface find_if = (pfn_NdrpFindInterface)(void *)GetProcAddress(mod, "NdrpFindInterface");
    CHECK(find_if != NULL, "H15G-7: GetProcAddress(NdrpFindInterface) failed");
    if (!find_if) return;

    /* Allocate a readable NON-EXECUTABLE page and point pIIDLookupRtn at it */
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "H15G-7: VirtualAlloc failed");
    if (!nx) return;
    nx[0] = 0xC3; /* ret */

    struct ProxyFileInfo_test info;
    memset(&info, 0, sizeof(info));
    info.pIIDLookupRtn = (pfn_iid_lookup)(void *)nx;
    const struct ProxyFileInfo_test *list[2] = { &info, NULL };
    const struct ProxyFileInfo_test *out_info = (const struct ProxyFileInfo_test *)(uintptr_t)0x1234;
    LONG out_idx = 77;
    BOOL ok = find_if(list, &IID_FakeIface, &out_info, &out_idx);
    CHECK(ok == FALSE && out_info == NULL && out_idx == 0, "H15G-7: NdrpFindInterface accepted NX pIIDLookupRtn");
    VirtualFree(nx, 0, MEM_RELEASE);
}

/* ================================================================== H15G-8: RasRefFactory::CreateFromStream NX vtbl[0] */
typedef void *HSTRING_T;
typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *pfn_WinDelStr)(HSTRING_T);
typedef HRESULT (WINAPI *pfn_RoGetActFact)(HSTRING_T, const GUID *, void **);

struct IRasRefStaticsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateFromFile)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
};
struct IRasRefStatics { struct IRasRefStaticsVtbl *lpVtbl; };

struct h15g8_arg {
    struct IRasRefStatics *statics;
    void *fake_stream;
};
static void h15g8_call(void *arg)
{
    struct h15g8_arg *a = (struct h15g8_arg *)arg;
    void *out = NULL;
    a->statics->lpVtbl->CreateFromStream(a->statics, a->fake_stream, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}

static void test_h15g_8(void)
{
    HMODULE mod = LoadLibraryW(L"combase.dll");
    CHECK(mod != NULL, "H15G-8: combase.dll");
    if (!mod) return;
    pfn_WinCreateStr mk = (pfn_WinCreateStr)(void *)GetProcAddress(mod, "WindowsCreateString");
    pfn_WinDelStr del = (pfn_WinDelStr)(void *)GetProcAddress(mod, "WindowsDeleteString");
    pfn_RoGetActFact get_fact = (pfn_RoGetActFact)(void *)GetProcAddress(mod, "RoGetActivationFactory");
    CHECK(mk && del && get_fact, "H15G-8: missing WinRT exports");
    if (!mk || !del || !get_fact) return;

    static const WCHAR cls[] = L"Windows.Storage.Streams.RandomAccessStreamReference";
    static const GUID IID_RasRefStatics = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };
    HSTRING_T hs = NULL;
    CHECK(mk(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hs) == S_OK, "H15G-8: WindowsCreateString");
    struct IRasRefStatics *st = NULL;
    HRESULT hr = get_fact(hs, &IID_RasRefStatics, (void **)&st);
    del(hs);
    CHECK(hr == S_OK && st != NULL, "H15G-8: RoGetActivationFactory hr=0x%08lx", (unsigned long)hr);
    if (!st) return;

    /* Put a readable NON-EXECUTABLE address in vtbl[0]: must raise STATUS_ACCESS_VIOLATION via tt_raise_av, not jump to NX */
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    nx[0] = 0xC3; /* ret — if Titania jumped to NX on a system without NX enforcement it would return garbage instead of AV */
    void *fake_vtbl[3] = { nx, nx, nx };
    void *fake_obj = fake_vtbl;
    struct h15g8_arg a = { st, &fake_obj };
    struct seh_node sn = {0};
    int caught = h15g_seh_call(h15g8_call, &a, &sn);
    CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION, "H15G-8: expected STATUS_ACCESS_VIOLATION caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
    VirtualFree(nx, 0, MEM_RELEASE);
    st->lpVtbl->Release(st);
}

/* ================================================================== H15G-11: MonikerEnum::Next n==0 & probes */
static void test_h15g_11(void)
{
    IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL;
    CHECK(CreateItemMoniker(L"!", L"a", &m1) == S_OK, "H15G-11: CreateItemMoniker a");
    CHECK(CreateItemMoniker(L"!", L"b", &m2) == S_OK, "H15G-11: CreateItemMoniker b");
    CHECK(CreateGenericComposite(m1, m2, &comp) == S_OK && comp != NULL, "H15G-11: CreateGenericComposite");
    IEnumMoniker *enm = NULL;
    CHECK(IMoniker_Enum(comp, TRUE, &enm) == S_OK && enm != NULL, "H15G-11: Enum");
    if (enm) {
        /* Win11 parity: Next(0, &z, &fetched) clears *out to NULL and sets *fetched = 0 */
        IMoniker *z = (IMoniker *)(uintptr_t)0x12345678;
        ULONG fetched = 99;
        HRESULT hr = IEnumMoniker_Next(enm, 0, &z, &fetched);
        CHECK(hr == S_OK && fetched == 0 && z == NULL,
              "H15G-11: Next(0) Win11 parity hr=0x%08lx fetched=%lu z=%p", (unsigned long)hr, (unsigned long)fetched, (void *)z);

        /* Read-only page with sentinel: Next(0, ro_out, &fetched) must probe & return E_POINTER instead of faulting */
        IMoniker **ro = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ro[0] = (IMoniker *)(uintptr_t)0x12345678;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        fetched = 99;
        hr = IEnumMoniker_Next(enm, 0, ro, &fetched);
        CHECK(hr == E_POINTER && ro[0] == (IMoniker *)(uintptr_t)0x12345678,
              "H15G-11: Next(0) RO out must fail with E_POINTER hr=0x%08lx", (unsigned long)hr);
        VirtualFree(ro, 0, MEM_RELEASE);

        /* Bad out / fetched pointers must return error HRESULT instead of SIGSEGV */
        CHECK(FAILED(IEnumMoniker_Next(enm, 1, (IMoniker **)(uintptr_t)0x1000, &fetched)), "H15G-11: Next bad out");
        IMoniker *one = NULL;
        CHECK(FAILED(IEnumMoniker_Next(enm, 1, &one, (ULONG *)(uintptr_t)0x1000)), "H15G-11: Next bad fetched");
        CHECK(IEnumMoniker_Next(enm, 1, &one, &fetched) == S_OK && fetched == 1 && one != NULL, "H15G-11: Next valid");
        if (one) IMoniker_Release(one);
        IEnumMoniker_Release(enm);
    }
    if (comp) IMoniker_Release(comp);
    if (m1) IMoniker_Release(m1);
    if (m2) IMoniker_Release(m2);
}

/* ================================================================== H15G-12, H15G-16, H15G-17: ActCtx */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_T;
typedef NTSTATUS_T (WINAPI *pfn_RtlGetActiveActCtx)(HANDLE *);
typedef NTSTATUS_T (WINAPI *pfn_RtlFindActCtxStr)(ULONG, const GUID *, ULONG, const USTR_T *, void *);

struct ACTCTX_QUERY_INDEX_T { ULONG ulAssemblyIndex; ULONG ulFileIndexInAssembly; };
struct ACTCTX_FILE_INFO_T { DWORD ulFlags, ulFilenameLength, ulPathLength; LPCWSTR lpFileName, lpFilePath; };

struct h15g12_thr_arg {
    HANDLE hctx;
    pfn_RtlGetActiveActCtx rtl_get;
    HANDLE cur_out;
    HANDLE rcur_out;
    NTSTATUS_T rtl_st;
    BOOL ok_get;
};

static DWORD WINAPI h15g12_worker(void *arg)
{
    struct h15g12_thr_arg *a = (struct h15g12_thr_arg *)arg;
    ULONG_PTR cookie = 0;
    if (!ActivateActCtx(a->hctx, &cookie)) return 1;
    a->ok_get = GetCurrentActCtx(&a->cur_out);
    if (a->cur_out) ReleaseActCtx(a->cur_out);
    if (a->rtl_get) {
        a->rtl_st = a->rtl_get(&a->rcur_out);
        if (a->rcur_out) ReleaseActCtx(a->rcur_out);
    }
    DeactivateActCtx(0, cookie);
    return 0;
}

static void test_h15g_12_16_17(void)
{
    WCHAR tmp_dir[MAX_PATH], manifest_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(manifest_path, L"%sh15g_test_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"H15G.TestAsm\" version=\"1.0.0.0\"/>\r\n"
        "  <file name=\"h15g_test_file.dll\"/>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(manifest_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H15G-12/16/17: CreateFileW manifest failed");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, manifest_xml, (DWORD)(sizeof(manifest_xml) - 1), &wr, NULL);
    CloseHandle(hf);

    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = manifest_path;
    HANDLE hctx = CreateActCtxW(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "H15G-12/16/17: CreateActCtxW failed err=%lu", (unsigned long)GetLastError());
    if (hctx == INVALID_HANDLE_VALUE) { DeleteFileW(manifest_path); return; }

    /* H15G-12: GetCurrentActCtx & RtlGetActiveActivationContext must work on non-LAA i386 too,
     * including on a worker thread whose host TLS lives >= 0x80000000 on i386. */
    ULONG_PTR cookie = 0;
    CHECK(ActivateActCtx(hctx, &cookie), "H15G-12: ActivateActCtx failed");
    HANDLE cur = NULL;
    CHECK(GetCurrentActCtx(&cur) && cur == hctx, "H15G-12: GetCurrentActCtx cur=%p expected=%p", cur, hctx);
    if (cur) ReleaseActCtx(cur);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlGetActiveActCtx rtl_get = (pfn_RtlGetActiveActCtx)(void *)GetProcAddress(ntdll, "RtlGetActiveActivationContext");
    pfn_RtlFindActCtxStr rtl_find = (pfn_RtlFindActCtxStr)(void *)GetProcAddress(ntdll, "RtlFindActivationContextSectionString");
    CHECK(rtl_get && rtl_find, "H15G-12/17: missing ntdll ActCtx exports");
    if (rtl_get) {
        HANDLE rcur = NULL;
        NTSTATUS_T st = rtl_get(&rcur);
        CHECK(st == 0 && rcur == hctx, "H15G-12: RtlGetActiveActivationContext st=0x%08lx rcur=%p expected=%p", (unsigned long)st, rcur, hctx);
        if (rcur) ReleaseActCtx(rcur);
    }
    {
        struct h15g12_thr_arg ta = { hctx, rtl_get, NULL, NULL, -1, FALSE };
        HANDLE th = CreateThread(NULL, 0, h15g12_worker, &ta, 0, NULL);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ta.ok_get && ta.cur_out == hctx, "H15G-12(worker): GetCurrentActCtx ok=%d cur=%p expected=%p", ta.ok_get, ta.cur_out, hctx);
        if (rtl_get) {
            CHECK(ta.rtl_st == 0 && ta.rcur_out == hctx, "H15G-12(worker): RtlGetActiveActivationContext st=0x%08lx rcur=%p expected=%p",
                  (unsigned long)ta.rtl_st, ta.rcur_out, hctx);
        }
    }

    /* Win11 26100 parity (H15G-16 reverted as Win11 FP): QueryActCtxW class 4 uses 0-based ulAssemblyIndex & ulFileIndexInAssembly */
    unsigned char qbuf[512];
    SIZE_T written = 0;
    struct ACTCTX_QUERY_INDEX_T qi0 = { 0, 0 };
    memset(qbuf, 0, sizeof(qbuf));
    BOOL ok0 = QueryActCtxW(0, hctx, &qi0, 4, qbuf, sizeof(qbuf), &written);
    struct ACTCTX_FILE_INFO_T *fi = (struct ACTCTX_FILE_INFO_T *)qbuf;
    CHECK(ok0 && written == 0 && fi->lpFileName != NULL && wcscmp(fi->lpFileName, L"h15g_test_file.dll") == 0,
          "H15G-16(Win11 0-based): class 4 asm_idx=0 failed (ok=%d wr=%lu err=%lu)", ok0, (unsigned long)written, (unsigned long)GetLastError());

    struct ACTCTX_QUERY_INDEX_T qi1 = { 1, 0 };
    SetLastError(0);
    BOOL ok1 = QueryActCtxW(0, hctx, &qi1, 4, qbuf, sizeof(qbuf), &written);
    CHECK(!ok1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H15G-16(Win11 0-based): class 4 out-of-range asm_idx=1 must fail (ok=%d err=%lu)", ok1, (unsigned long)GetLastError());

    /* H15G-17: RtlFindActivationContextSectionString with data==NULL + RETURN_HACTCTX must not leak actctx ref */
    if (rtl_find) {
        WCHAR dllname[] = L"h15g_test_file.dll";
        USTR_T us = { (USHORT)(wcslen(dllname) * sizeof(WCHAR)), (USHORT)((wcslen(dllname) + 1) * sizeof(WCHAR)), dllname };
        for (int i = 0; i < 4; i++) {
            NTSTATUS_T st = rtl_find(1 /* FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX */, NULL, 2 /* DLL_REDIRECTION */, &us, NULL);
            CHECK(st == 0, "H15G-17: RtlFindActivationContextSectionString(data=NULL) st=0x%08lx", (unsigned long)st);
        }
    }

    CHECK(DeactivateActCtx(0, cookie), "H15G-12/17: DeactivateActCtx failed");
    ReleaseActCtx(hctx);
    /* After releasing our only handle, hctx MUST be gone (no leaked refs from H15G-17)! */
    unsigned char bbuf[64];
    SetLastError(0);
    BOOL alive = QueryActCtxW(0, hctx, NULL, 1 /* BasicInfo */, bbuf, sizeof(bbuf), &written);
    CHECK(!alive, "H15G-17: hctx still alive after final ReleaseActCtx (leaked ref in RtlFindActivationContextSectionString)");

    DeleteFileW(manifest_path);
}

/* ================================================================== H15G-18: RegisterActiveObject + BindCtx */
struct h15g18_reg_arg {
    IUnknown *obj;
    const GUID *clsid;
    DWORD *reg;
};
static void h15g18_reg_call(void *arg)
{
    struct h15g18_reg_arg *a = (struct h15g18_reg_arg *)arg;
    RegisterActiveObject(a->obj, a->clsid, ACTIVEOBJECT_STRONG, a->reg);
}

struct h15g18_bc_arg {
    IBindCtx *bc;
    WCHAR *key;
    IUnknown *obj;
};
static void h15g18_bc_call(void *arg)
{
    struct h15g18_bc_arg *a = (struct h15g18_bc_arg *)arg;
    IBindCtx_RegisterObjectParam(a->bc, a->key, a->obj);
}

static void test_h15g_18(void)
{
    /* 18a: RegisterActiveObject must snapshot *clsid before calling obj->QueryInterface */
    GUID clsid_buf = CLSID_TestA;
    TestObj obj_a = { { &g_to_vtbl }, 1, 0, 0, 0, NULL, &clsid_buf, NULL };
    DWORD reg = 0;
    HRESULT hr = RegisterActiveObject(&obj_a.iface, &clsid_buf, ACTIVEOBJECT_STRONG, &reg);
    CHECK(hr == S_OK && reg != 0, "H15G-18a: RegisterActiveObject hr=0x%08lx", (unsigned long)hr);
    IUnknown *got = NULL;
    hr = GetActiveObject(&CLSID_TestA, NULL, &got);
    CHECK(hr == S_OK && got == &obj_a.iface, "H15G-18a: GetActiveObject(CLSID_TestA) failed (late *clsid read!) hr=0x%08lx", (unsigned long)hr);
    if (got) IUnknown_Release(got);
    got = NULL;
    hr = GetActiveObject(&CLSID_TestB, NULL, &got);
    CHECK(FAILED(hr), "H15G-18a: GetActiveObject(CLSID_TestB) spuriously succeeded");
    if (got) IUnknown_Release(got);
    if (reg) RevokeActiveObject(reg, NULL);

    /* 18b: RegisterActiveObject SEH unwind inside rot_register(AddRef) must release QI'd identity u */
    TestObj obj_b = { { &g_to_vtbl }, 1, 0, 1 /* throw on 1st AddRef */, 0, NULL, NULL, NULL };
    DWORD reg2 = 0;
    struct h15g18_reg_arg ra = { &obj_b.iface, &CLSID_TestA, &reg2 };
    struct seh_node sn = {0};
    int caught = h15g_seh_call(h15g18_reg_call, &ra, &sn);
    CHECK(caught == 1, "H15G-18b: expected SEH unwind in RegisterActiveObject");
    CHECK(obj_b.refs == 1, "H15G-18b: identity ref leaked on SEH unwind! refs=%ld expected=1", obj_b.refs);

    /* 18c: BindCtx::RegisterObjectParam SEH unwind inside obj->AddRef must not leak/corrupt BindCtx */
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "H15G-18c: CreateBindCtx");
    if (bc) {
        TestObj obj_c = { { &g_to_vtbl }, 1, 0, 1, 0, NULL, NULL, NULL };
        WCHAR key[] = L"H15G18_Key";
        struct h15g18_bc_arg ba = { bc, key, &obj_c.iface };
        caught = h15g_seh_call(h15g18_bc_call, &ba, &sn);
        CHECK(caught == 1, "H15G-18c: expected SEH unwind in RegisterObjectParam");
        IUnknown *found = NULL;
        CHECK(FAILED(IBindCtx_GetObjectParam(bc, key, &found)), "H15G-18c: key should not be registered");
        IBindCtx_Release(bc);
    }
}

/* ================================================================== H15G-20: ObjrefMoniker & ClassMoniker */
static void test_h15g_20(void)
{
    TestObj obj = { { &g_to_vtbl }, 1, 0, 0, 0, NULL, NULL, NULL };
    IMoniker *om = NULL, *cm = NULL, *res = NULL;
    CHECK(CreateObjrefMoniker(&obj.iface, &om) == S_OK && om != NULL, "H15G-20: CreateObjrefMoniker");
    CHECK(CreateClassMoniker(&CLSID_ObjRefT, &cm) == S_OK && cm != NULL, "H15G-20: CreateClassMoniker");

    /* 20a: ObjrefMoniker::ComposeWith(only_not_generic=TRUE) must return MK_E_NEEDGENERIC (0x800401E2) */
    if (om && cm) {
        HRESULT hr = IMoniker_ComposeWith(om, cm, TRUE, &res);
        CHECK(hr == MK_E_NEEDGENERIC && res == NULL, "H15G-20a: ObjrefMoniker ComposeWith hr=0x%08lx expected=0x%08lx",
              (unsigned long)hr, (unsigned long)MK_E_NEEDGENERIC);
        if (res) { IMoniker_Release(res); res = NULL; }
    }

    /* 20b: ClassMoniker::ComposeWith(count-2 AntiMoniker) must return count-1 AntiMoniker, not NULL */
    IMoniker *anti2 = NULL;
    CHECK(CreateAntiMoniker(&anti2) == S_OK && anti2 != NULL, "H15G-20b: CreateAntiMoniker");
    if (anti2 && cm) {
        IPersistStream *ps = NULL;
        IStream *stm = NULL;
        if (SUCCEEDED(IMoniker_QueryInterface(anti2, &IID_IPersistStream, (void **)&ps)) &&
            SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm))) {
            DWORD cnt = 2;
            ULONG wr = 0;
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Write(stm, &cnt, sizeof(cnt), &wr);
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            CHECK(IPersistStream_Load(ps, stm) == S_OK, "H15G-20b: AntiMoniker::Load(2)");
            IStream_Release(stm);
            IPersistStream_Release(ps);
        }
        HRESULT hr = IMoniker_ComposeWith(cm, anti2, FALSE, &res);
        DWORD sys = 0;
        CHECK(hr == S_OK && res != NULL, "H15G-20b: ClassMoniker+anti2 dropped remaining anti-moniker! hr=0x%08lx res=%p",
              (unsigned long)hr, res);
        if (res) {
            CHECK(IMoniker_IsSystemMoniker(res, &sys) == S_OK && sys == MKSYS_ANTIMONIKER,
                  "H15G-20b: expected MKSYS_ANTIMONIKER got %lu", (unsigned long)sys);
            IMoniker_Release(res);
        }
        IMoniker_Release(anti2);
    }
    if (cm) IMoniker_Release(cm);
    if (om) IMoniker_Release(om);
}

/* ================================================================== H15G-22: PropSys */
struct IPersistSerializedPropStorage_Vtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetFlags)(void *, DWORD);
    HRESULT (WINAPI *SetPropertyStorage)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetPropertyStorage)(void *, void **, DWORD *);
};
struct IPersistSerializedPropStorage_T { struct IPersistSerializedPropStorage_Vtbl_T *lpVtbl; };

typedef HRESULT (WINAPI *pfn_PSCreateMemStore)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSCreateSimpleChg)(DWORD, const PROPERTYKEY *, const PROPVARIANT *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_InitPVFromVecElem)(const PROPVARIANT *, ULONG, PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_PBReadStr)(IPropertyBag *, LPCWSTR, LPWSTR, int);
typedef HRESULT (WINAPI *pfn_PBReadStrAlloc)(IPropertyBag *, LPCWSTR, LPWSTR *);
typedef HRESULT (WINAPI *pfn_PBWriteStr)(IPropertyBag *, LPCWSTR, LPCWSTR);

struct h15g22_vec_arg {
    pfn_InitPVFromVecElem fn;
    const PROPVARIANT *in;
    PROPVARIANT *out;
};
static void h15g22_vec_call(void *arg)
{
    struct h15g22_vec_arg *a = (struct h15g22_vec_arg *)arg;
    a->fn(a->in, 0, a->out);
}

struct h15g22_chg_arg {
    pfn_PSCreateSimpleChg fn;
    const PROPERTYKEY *pk;
    const PROPVARIANT *pv;
};
static void h15g22_chg_call(void *arg)
{
    struct h15g22_chg_arg *a = (struct h15g22_chg_arg *)arg;
    void *out = NULL;
    static const GUID IID_IPropChg = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31 } };
    a->fn(0, a->pk, a->pv, &IID_IPropChg, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}

typedef struct {
    IPropertyBag iface;
    LONG refs;
    int bad_bstr_read;
    int throw_on_write;
} MockPropBag;
static HRESULT WINAPI mpb_qi(IPropertyBag *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPropertyBag)) { *o = s; InterlockedIncrement(&((MockPropBag *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpb_addref(IPropertyBag *s) { return (ULONG)InterlockedIncrement(&((MockPropBag *)s)->refs); }
static ULONG WINAPI mpb_release(IPropertyBag *s) { return (ULONG)InterlockedDecrement(&((MockPropBag *)s)->refs); }
static HRESULT WINAPI mpb_read(IPropertyBag *s, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    (void)name; (void)el;
    MockPropBag *b = (MockPropBag *)s;
    if (b->bad_bstr_read) {
        v->vt = VT_BSTR;
        v->bstrVal = (BSTR)(uintptr_t)0x1000; /* unreadable pointer -> ReadStr/ReadStrAlloc error path */
        return S_OK;
    }
    v->vt = VT_BSTR;
    v->bstrVal = SysAllocString(L"ok");
    return S_OK;
}
static HRESULT WINAPI mpb_write(IPropertyBag *s, LPCOLESTR name, VARIANT *v)
{
    (void)name; (void)v;
    MockPropBag *b = (MockPropBag *)s;
    if (b->throw_on_write) RaiseException(0xE0001522u, 0, 0, NULL);
    return S_OK;
}
static IPropertyBagVtbl g_mpb_vtbl = { mpb_qi, mpb_addref, mpb_release, mpb_read, mpb_write };

struct h15g22_pbw_arg {
    pfn_PBWriteStr fn;
    IPropertyBag *bag;
};
static void h15g22_pbw_call(void *arg)
{
    struct h15g22_pbw_arg *a = (struct h15g22_pbw_arg *)arg;
    a->fn(a->bag, L"prop", L"value");
}

static void test_h15g_22(void)
{
    HMODULE mod = LoadLibraryW(L"propsys.dll");
    CHECK(mod != NULL, "H15G-22: LoadLibrary(propsys.dll)");
    if (!mod) return;
    pfn_PSCreateMemStore mk_store = (pfn_PSCreateMemStore)(void *)GetProcAddress(mod, "PSCreateMemoryPropertyStore");
    pfn_PSCreateSimpleChg mk_chg = (pfn_PSCreateSimpleChg)(void *)GetProcAddress(mod, "PSCreateSimplePropertyChange");
    pfn_InitPVFromVecElem vec_elem = (pfn_InitPVFromVecElem)(void *)GetProcAddress(mod, "InitPropVariantFromPropVariantVectorElem");
    pfn_PBReadStr pb_rstr = (pfn_PBReadStr)(void *)GetProcAddress(mod, "PSPropertyBag_ReadStr");
    pfn_PBReadStrAlloc pb_rstra = (pfn_PBReadStrAlloc)(void *)GetProcAddress(mod, "PSPropertyBag_ReadStrAlloc");
    pfn_PBWriteStr pb_wstr = (pfn_PBWriteStr)(void *)GetProcAddress(mod, "PSPropertyBag_WriteStr");
    CHECK(mk_store && mk_chg && vec_elem && pb_rstr && pb_rstra && pb_wstr, "H15G-22: missing propsys exports");
    if (!mk_store || !mk_chg || !vec_elem || !pb_rstr || !pb_rstra || !pb_wstr) return;

    /* 22a: FPSPS_READONLY must reject SetValue, SetValueAndState, and INamedPropertyStore::SetNamedValue */
    static const GUID IID_PS = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
    static const GUID IID_PSC = { 0x3017056D, 0x9A91, 0x4E90, { 0x93, 0x7D, 0x74, 0x6C, 0x72, 0xAB, 0xBF, 0x4F } };
    static const GUID IID_NPS = { 0x71604B0F, 0x97B0, 0x4764, { 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22 } };
    static const GUID IID_PSPS = { 0xE318AD57, 0x0AA0, 0x450F, { 0xAC, 0xA5, 0x6F, 0xAB, 0x71, 0x03, 0xD9, 0x17 } };

    IPropertyStore *ps = NULL;
    CHECK(mk_store(&IID_PS, (void **)&ps) == S_OK && ps != NULL, "H15G-22a: PSCreateMemoryPropertyStore");
    if (ps) {
        struct IPersistSerializedPropStorage_T *psps = NULL;
        IPropertyStoreCache *psc = NULL;
        INamedPropertyStore *nps = NULL;
        IPropertyStore_QueryInterface(ps, &IID_PSPS, (void **)&psps);
        IPropertyStore_QueryInterface(ps, &IID_PSC, (void **)&psc);
        IPropertyStore_QueryInterface(ps, &IID_NPS, (void **)&nps);
        CHECK(psps && psc && nps, "H15G-22a: QI tearoffs");
        if (psps && psc && nps) {
            PROPERTYKEY pk = { CLSID_TestA, 2 };
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_UI4; pv.ulVal = 42;
            CHECK(IPropertyStore_SetValue(ps, &pk, &pv) == S_OK, "H15G-22a: initial SetValue");

            /* Factory copy with GPS_DEFAULT must preserve populated entries AND become read-only */
            static const GUID IID_PSF = { 0xBC110B6D, 0x57E8, 0x4148, { 0xA9, 0xC6, 0x91, 0x01, 0x5A, 0xB2, 0xF3, 0xA5 } };
            struct {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetPropertyStore)(void *, DWORD, IUnknown *, REFIID, void **);
                HRESULT (WINAPI *GetPropertyStoreForKeys)(void *, const PROPERTYKEY *, UINT, DWORD, REFIID, void **);
            } **psf = NULL;
            if (IPropertyStore_QueryInterface(ps, &IID_PSF, (void **)&psf) == S_OK && psf) {
                IPropertyStore *ro_copy = NULL;
                CHECK((*psf)->GetPropertyStore(psf, 0 /* GPS_DEFAULT */, NULL, &IID_PS, (void **)&ro_copy) == S_OK && ro_copy != NULL,
                      "H15G-22a: GetPropertyStore(GPS_DEFAULT)");
                if (ro_copy) {
                    DWORD cnt = 0;
                    CHECK(IPropertyStore_GetCount(ro_copy, &cnt) == S_OK && cnt == 1,
                          "H15G-22a: GetPropertyStore copied count=%lu expected=1", (unsigned long)cnt);
                    CHECK(IPropertyStore_SetValue(ro_copy, &pk, &pv) == STG_E_ACCESSDENIED,
                          "H15G-22a: GetPropertyStore(GPS_DEFAULT) copy must reject SetValue with STG_E_ACCESSDENIED");
                    IPropertyStore_Release(ro_copy);
                }
                (*psf)->Release(psf);
            }

            CHECK(psps->lpVtbl->SetFlags(psps, 1 /* FPSPS_READONLY */) == S_OK, "H15G-22a: SetFlags");
            CHECK(IPropertyStore_SetValue(ps, &pk, &pv) == STG_E_ACCESSDENIED, "H15G-22a: SetValue on readonly must return STG_E_ACCESSDENIED");
            CHECK(IPropertyStoreCache_SetValueAndState(psc, &pk, &pv, 0) == STG_E_ACCESSDENIED, "H15G-22a: SetValueAndState on readonly must return STG_E_ACCESSDENIED");
            CHECK(INamedPropertyStore_SetNamedValue(nps, L"k", &pv) == STG_E_ACCESSDENIED, "H15G-22a: SetNamedValue on readonly must return STG_E_ACCESSDENIED");
        }
        if (nps) INamedPropertyStore_Release(nps);
        if (psc) IPropertyStoreCache_Release(psc);
        if (psps) psps->lpVtbl->Release(psps);
        IPropertyStore_Release(ps);
    }

    /* 22b: SimplePropertyChange pre-copies PROPVARIANT before new (SEH + error propagation) */
    {
        TestObj obj_throw = { { &g_to_vtbl }, 1, 0, 1, 0, NULL, NULL, NULL };
        PROPERTYKEY pk = { CLSID_TestA, 3 };
        PROPVARIANT pv;
        PropVariantInit(&pv);
        pv.vt = VT_UNKNOWN;
        pv.punkVal = &obj_throw.iface;
        struct h15g22_chg_arg ca = { mk_chg, &pk, &pv };
        struct seh_node sn = {0};
        int caught = h15g_seh_call(h15g22_chg_call, &ca, &sn);
        CHECK(caught == 1, "H15G-22b: expected SEH unwind in PSCreateSimplePropertyChange");

        /* Unsupported VARTYPE must fail pv_copy and propagate error (not return S_OK) */
        PROPVARIANT bad_pv;
        PropVariantInit(&bad_pv);
        bad_pv.vt = 0x7FFF;
        static const GUID IID_IPropChg = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31 } };
        void *out = NULL;
        HRESULT hr = mk_chg(0, &pk, &bad_pv, &IID_IPropChg, &out);
        CHECK(FAILED(hr) && out == NULL, "H15G-22b: bad PROPVARIANT must fail instead of returning S_OK (hr=0x%08lx)", (unsigned long)hr);
        if (out) IUnknown_Release((IUnknown *)out);
    }

    /* 22c: InitPropVariantFromPropVariantVectorElem (PropVariantGetElem) must unlock SAFEARRAY on SEH unwind */
    {
        SAFEARRAYBOUND sb = { 1, 0 };
        SAFEARRAY *psa = SafeArrayCreate(VT_VARIANT, 1, &sb);
        CHECK(psa != NULL, "H15G-22c: SafeArrayCreate");
        if (psa) {
            TestObj obj_throw = { { &g_to_vtbl }, 1, 0, 1 /* throw on AddRef during VariantToPropVariant */, 0, NULL, NULL, NULL };
            VARIANT *elems = NULL;
            SafeArrayAccessData(psa, (void **)&elems);
            VariantInit(&elems[0]);
            elems[0].vt = VT_UNKNOWN;
            elems[0].punkVal = &obj_throw.iface;
            SafeArrayUnaccessData(psa);

            PROPVARIANT in_pv, out_pv;
            PropVariantInit(&in_pv); PropVariantInit(&out_pv);
            in_pv.vt = VT_ARRAY | VT_VARIANT;
            in_pv.parray = psa;
            struct h15g22_vec_arg va = { vec_elem, &in_pv, &out_pv };
            struct seh_node sn = {0};
            int caught = h15g_seh_call(h15g22_vec_call, &va, &sn);
            CHECK(caught == 1, "H15G-22c: expected SEH unwind in PropVariantGetElem");

            /* Clear VT_UNKNOWN element before SafeArrayDestroy so SafeArrayDestroy doesn't call Release on our stack obj */
            HRESULT uhr = SafeArrayAccessData(psa, (void **)&elems);
            if (SUCCEEDED(uhr)) { elems[0].vt = VT_EMPTY; elems[0].punkVal = NULL; SafeArrayUnaccessData(psa); }
            HRESULT dhr = SafeArrayDestroy(psa);
            CHECK(dhr == S_OK, "H15G-22c: SafeArrayDestroy failed (cLocks leaked on SEH!) hr=0x%08lx", (unsigned long)dhr);
        }
    }

    /* 22d: PSPropertyBag_ReadStr/ReadStrAlloc error cleanup + WriteStr SEH unwind */
    {
        MockPropBag bag = { { &g_mpb_vtbl }, 1, 1, 1 };
        WCHAR buf[16];
        LPWSTR alloc_s = NULL;
        CHECK(pb_rstr(&bag.iface, L"k", buf, 16) == E_POINTER, "H15G-22d: ReadStr bad bstr");
        CHECK(pb_rstra(&bag.iface, L"k", &alloc_s) == E_POINTER && alloc_s == NULL, "H15G-22d: ReadStrAlloc bad bstr");
        struct h15g22_pbw_arg wa = { pb_wstr, &bag.iface };
        struct seh_node sn = {0};
        int caught = h15g_seh_call(h15g22_pbw_call, &wa, &sn);
        CHECK(caught == 1, "H15G-22d: WriteStr SEH unwind");
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    if (!only || strcmp(only, "1") == 0) test_h15g_1();
    if (!only || strcmp(only, "13") == 0) test_h15g_13();
    if (!only || strcmp(only, "3") == 0) test_h15g_3();
    if (!only || strcmp(only, "4") == 0) test_h15g_4();
    if (!only || strcmp(only, "5") == 0) test_h15g_5();
    if (!only || strcmp(only, "6") == 0) test_h15g_6();
    if (!only || strcmp(only, "7") == 0) test_h15g_7();
    if (!only || strcmp(only, "8") == 0) test_h15g_8();
    if (!only || strcmp(only, "11") == 0) test_h15g_11();
    if (!only || strcmp(only, "12") == 0 || strcmp(only, "16") == 0 || strcmp(only, "17") == 0) test_h15g_12_16_17();
    if (!only || strcmp(only, "18") == 0) test_h15g_18();
    if (!only || strcmp(only, "20") == 0) test_h15g_20();
    if (!only || strcmp(only, "22") == 0) test_h15g_22();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H15G_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15G_COM_1440 OK\n");
    return 0;
}
