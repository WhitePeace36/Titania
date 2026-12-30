/*
 * Regression test for Hunt 46 P1 COM unwind headers:
 *   1. H46-COM-02 (src/util/call_refs.h): tt::CallRefs::undo_all() re-arms UnwindUndo across
 *      chained guest SEH (both from an unwind during an active call and from ~CallRefs() on normal
 *      exit) and drains >4 held refs (spilling to r->heap) + outer self-pin with zero double-release
 *      and zero leaks.
 *   2. H46-COM-01 (src/util/box_vec.h): tt::Box<T, Drop> keeps UnwindUndo armed across Drop(p)
 *      in ~Box() and re-arms UnwindUndo inside Box::drop() across chained guest SEH (verified via
 *      RtwqShutdown drop_all_timed_items with 4 guest IRtwqAsyncResult objects).
 *   3. H46-UNW-01 (src/util/box_vec.h): tt::BoxVec<T> drains non-trivially-destructible guest-
 *      releasing elements back-to-front with chained-SEH re-arming (verified via
 *      IPropertyStorage::DeleteMultiple BoxVec<std::shared_ptr<OwnedPV>> + IMallocSpy).
 *   4. H46-UNW-01 + H46-COM-01 (src/wic.cpp:2782): WicFastMetadataEncoder drop_snap_items /
 *      snapshot_sig pop/zero each PROPVARIANT before wic_pv_clear so chained SEH in Box::drop()
 *      clears all remaining items with zero double-clear and zero leaks.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <objidl.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static const char *volatile g_step = "init";
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d (%s): ", __FILE__, __LINE__, g_step); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH __try/__except helper (counts chained SEH catches) ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int h46_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h46_seh_land[];
__asm__(
    ".text\n.globl h46_seh_call\n.def h46_seh_call; .scl 2; .type 32; .endef\n.seh_proc h46_seh_call\nh46_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h46_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h46_seh_land\nh46_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h46_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    InterlockedIncrement(&n->caught);
    RtlUnwindEx(frame, h46_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h46_seh_frame {
    struct h46_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h46_seh_handler(
    EXCEPTION_RECORD *r, struct h46_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    InterlockedIncrement(&f->n->caught);
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h46_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h46_seh_frame f;
    f.prev = (struct h46_seh_frame *)__readfsdword(0);
    f.handler = (void *)h46_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static DWORD WINAPI watchdog_proc(void *ev)
{
    if (WaitForSingleObject((HANDLE)ev, 5000) == WAIT_OBJECT_0) return 0;
    printf("FAIL: timeout/hang in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

/* ============================================================================
 * 1. H46-COM-02: tt::CallRefs chained SEH (DataAdviseHolder::SendOnDataChange)
 * ============================================================================ */
#define N_SINKS 6

typedef struct TestSink {
    IAdviseSink iface;
    LONG refs;
    LONG addref_calls;
    LONG rel_calls;
    int idx;
    int unadvise_all_and_raise;
    int raise_on_zero_rel;
    DWORD exc_code;
    IDataAdviseHolder *holder;
    DWORD *cookies;
} TestSink;

static HRESULT WINAPI sink_qi(IAdviseSink *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IAdviseSink)) {
        *out = self;
        IAdviseSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI sink_addref(IAdviseSink *self)
{
    TestSink *s = (TestSink *)self;
    InterlockedIncrement(&s->addref_calls);
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG WINAPI sink_release(IAdviseSink *self)
{
    TestSink *s = (TestSink *)self;
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0 && s->raise_on_zero_rel) {
        s->raise_on_zero_rel = 0;
        RaiseException(s->exc_code, 0, 0, NULL);
    }
    return (ULONG)r;
}

static void WINAPI sink_on_data_change(IAdviseSink *self, FORMATETC *fe, STGMEDIUM *stg)
{
    TestSink *s = (TestSink *)self;
    (void)fe; (void)stg;
    if (s->unadvise_all_and_raise) {
        s->unadvise_all_and_raise = 0;
        for (int i = 0; i < N_SINKS; i++) {
            if (s->cookies[i]) {
                IDataAdviseHolder_Unadvise(s->holder, s->cookies[i]);
                s->cookies[i] = 0;
            }
        }
        RaiseException(0xE0460001u, 0, 0, NULL);
    }
}
static void WINAPI sink_on_view_change(IAdviseSink *s, DWORD a, LONG l) { (void)s; (void)a; (void)l; }
static void WINAPI sink_on_rename(IAdviseSink *s, IMoniker *m) { (void)s; (void)m; }
static void WINAPI sink_on_save(IAdviseSink *s) { (void)s; }
static void WINAPI sink_on_close(IAdviseSink *s) { (void)s; }

static IAdviseSinkVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_release,
    sink_on_data_change, sink_on_view_change, sink_on_rename, sink_on_save, sink_on_close
};

static void call_send_on_data_change(void *arg)
{
    IDataAdviseHolder *h = (IDataAdviseHolder *)arg;
    IDataAdviseHolder_SendOnDataChange(h, NULL, 0, 0);
}

static void test_callrefs_chained_seh(int normal_exit_mode)
{
    g_step = normal_exit_mode ? "callrefs_dtor_chained_seh" : "callrefs_unwind_chained_seh";
    IDataAdviseHolder *holder = NULL;
    HRESULT hr = CreateDataAdviseHolder(&holder);
    CHECK(SUCCEEDED(hr) && holder != NULL, "CreateDataAdviseHolder failed: 0x%08lx", (unsigned long)hr);
    if (!holder) return;

    TestSink sinks[N_SINKS];
    DWORD cookies[N_SINKS];
    memset(sinks, 0, sizeof(sinks));
    memset(cookies, 0, sizeof(cookies));

    FORMATETC fe;
    memset(&fe, 0, sizeof(fe));
    fe.cfFormat = CF_TEXT;
    fe.dwAspect = DVASPECT_CONTENT;
    fe.lindex = -1;
    fe.tymed = TYMED_HGLOBAL;

    for (int i = 0; i < N_SINKS; i++) {
        sinks[i].iface.lpVtbl = &g_sink_vtbl;
        sinks[i].refs = 1;
        sinks[i].idx = i;
        sinks[i].holder = holder;
        sinks[i].cookies = cookies;
        hr = IDataAdviseHolder_Advise(holder, NULL, &fe,
                                      normal_exit_mode ? ADVF_ONLYONCE : 0,
                                      &sinks[i].iface, &cookies[i]);
        CHECK(SUCCEEDED(hr) && cookies[i] != 0, "Advise[%d] failed: 0x%08lx", i, (unsigned long)hr);
    }

    /* Drop our local ref so the holder + CallRefs pins are the only refs left. */
    for (int i = 0; i < N_SINKS; i++) IAdviseSink_Release(&sinks[i].iface);

    if (!normal_exit_mode) {
        /* SEH #1 inside OnDataChange -> CallRefs::undo_all() pops sinks[5] -> SEH #2 ->
         * re-armed undo_all() pops sinks[4] -> SEH #3 -> drains sinks[3..0] + holder self-pin! */
        sinks[0].unadvise_all_and_raise = 1;
        sinks[5].raise_on_zero_rel = 1; sinks[5].exc_code = 0xE0460002u;
        sinks[4].raise_on_zero_rel = 1; sinks[4].exc_code = 0xE0460003u;
    } else {
        /* Normal-exit ~CallRefs() drains LIFO: sinks[5] raises SEH #1 -> on_unwind_ enters
         * undo_all() -> sinks[4] raises SEH #2 -> re-armed undo_all() drains sinks[3..0] + holder! */
        sinks[5].raise_on_zero_rel = 1; sinks[5].exc_code = 0xE0460011u;
        sinks[4].raise_on_zero_rel = 1; sinks[4].exc_code = 0xE0460012u;
    }

    struct seh_node n = { 0, 0 };
    int got = h46_seh_call(call_send_on_data_change, holder, &n);
    LONG want_catches = normal_exit_mode ? 2 : 3;
    CHECK(got != 0 && n.caught == want_catches,
          "expected %ld chained SEH catches, got=%d caught=%ld code=0x%08lx",
          (long)want_catches, got, (long)n.caught, (unsigned long)n.code);

    for (int i = 0; i < N_SINKS; i++) {
        CHECK(sinks[i].refs == 0 && sinks[i].rel_calls == sinks[i].addref_calls + 1,
              "sink[%d] leak or double-release: refs=%ld addref=%ld rel=%ld",
              i, (long)sinks[i].refs, (long)sinks[i].addref_calls, (long)sinks[i].rel_calls);
    }
    ULONG rem = IDataAdviseHolder_Release(holder);
    CHECK(rem == 0, "holder self-pin leaked: final Release=%lu", (unsigned long)rem);
}

/* ============================================================================
 * 2. H46-COM-01: tt::Box<T, Drop> chained SEH (RtwqShutdown drop_all_timed_items)
 * ============================================================================ */
#define N_RTWQ 4

typedef struct FakeAsyncResultVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetState)(void *, IUnknown **);
    HRESULT (WINAPI *GetStatus)(void *);
    HRESULT (WINAPI *SetStatus)(void *, HRESULT);
    HRESULT (WINAPI *GetObject)(void *, IUnknown **);
    IUnknown *(WINAPI *GetStateNoAddRef)(void *);
} FakeAsyncResultVtbl;

typedef struct FakeAsyncResult {
    FakeAsyncResultVtbl *lpVtbl;
    LONG refs;
    LONG addref_calls;
    LONG rel_calls;
    int raise_on_rel;
    DWORD exc_code;
} FakeAsyncResult;

static HRESULT WINAPI far_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        *out = self;
        ((FakeAsyncResult *)self)->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI far_addref(void *self)
{
    FakeAsyncResult *f = (FakeAsyncResult *)self;
    InterlockedIncrement(&f->addref_calls);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI far_release(void *self)
{
    FakeAsyncResult *f = (FakeAsyncResult *)self;
    InterlockedIncrement(&f->rel_calls);
    LONG r = InterlockedDecrement(&f->refs);
    if (f->raise_on_rel) {
        f->raise_on_rel = 0;
        RaiseException(f->exc_code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI far_get_state(void *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI far_get_status(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI far_set_status(void *s, HRESULT h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI far_get_object(void *s, IUnknown **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static IUnknown *WINAPI far_get_state_no_ar(void *s) { (void)s; return NULL; }

static FakeAsyncResultVtbl g_far_vtbl = {
    far_qi, far_addref, far_release,
    far_get_state, far_get_status, far_set_status, far_get_object, far_get_state_no_ar
};

typedef HRESULT (WINAPI *pfn_RtwqStartup)(void);
typedef HRESULT (WINAPI *pfn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *pfn_RtwqPutWaitingWorkItem)(HANDLE, LONG, void *, ULONGLONG *);

static void call_rtwq_shutdown(void *arg)
{
    pfn_RtwqShutdown fn = (pfn_RtwqShutdown)arg;
    fn();
}

static void test_box_drop_chained_seh(void)
{
    g_step = "box_drop_rtwq_chained_seh";
    HMODULE hmod = LoadLibraryA("rtworkq.dll");
    CHECK(hmod != NULL, "LoadLibraryA(rtworkq.dll) failed: %lu", GetLastError());
    if (!hmod) return;

    pfn_RtwqStartup fn_start = (pfn_RtwqStartup)(void *)GetProcAddress(hmod, "RtwqStartup");
    pfn_RtwqShutdown fn_shut = (pfn_RtwqShutdown)(void *)GetProcAddress(hmod, "RtwqShutdown");
    pfn_RtwqPutWaitingWorkItem fn_put = (pfn_RtwqPutWaitingWorkItem)(void *)GetProcAddress(hmod, "RtwqPutWaitingWorkItem");
    CHECK(fn_start && fn_shut && fn_put, "missing rtworkq exports");
    if (!fn_start || !fn_shut || !fn_put) return;

    HRESULT hr = fn_start();
    CHECK(SUCCEEDED(hr), "RtwqStartup failed: 0x%08lx", (unsigned long)hr);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA failed");
    if (!ev) return;

    FakeAsyncResult items[N_RTWQ];
    memset(items, 0, sizeof(items));
    for (int i = 0; i < N_RTWQ; i++) {
        items[i].lpVtbl = &g_far_vtbl;
        ULONGLONG key = 0;
        hr = fn_put(ev, 0, &items[i], &key);
        CHECK(SUCCEEDED(hr) && key != 0, "RtwqPutWaitingWorkItem[%d] failed: 0x%08lx", i, (unsigned long)hr);
    }

    /* Item 0 raises SEH #1 inside drop_all_timed_items -> Box::drop() re-arms retry ->
     * Item 1 raises SEH #2 -> retry re-enters Box::drop() -> drains items 2 & 3! */
    items[0].raise_on_rel = 1; items[0].exc_code = 0xE0460021u;
    items[1].raise_on_rel = 1; items[1].exc_code = 0xE0460022u;

    struct seh_node n = { 0, 0 };
    int got = h46_seh_call(call_rtwq_shutdown, (void *)fn_shut, &n);
    CHECK(got != 0 && n.caught == 2,
          "RtwqShutdown chained SEH: got=%d caught=%ld code=0x%08lx",
          got, (long)n.caught, (unsigned long)n.code);

    for (int i = 0; i < N_RTWQ; i++) {
        CHECK(items[i].addref_calls >= 1 && items[i].rel_calls == items[i].addref_calls && items[i].refs == 0,
              "rtwq item[%d] leak or double-release: refs=%ld addref=%ld rel=%ld",
              i, (long)items[i].refs, (long)items[i].addref_calls, (long)items[i].rel_calls);
    }
    CloseHandle(ev);
}

/* ============================================================================
 * Shared IMallocSpy for BoxVec (ole32_propset) & WIC drop_snap_items tests
 * ============================================================================ */
static const WCHAR g_marker[] = L"H46_TEST_MARK_";
#define MARKER_CHARS 14
#define MAX_SEEN_PTRS 64

static volatile LONG g_spy_armed = 0;
static volatile LONG g_spy_throws_left = 0;
static volatile LONG g_spy_marker_frees = 0;
static volatile LONG g_spy_dup_frees = 0;
static volatile LONG g_spy_last_was_marker = 0;
static void *g_seen_ptrs[MAX_SEEN_PTRS];
static LONG g_seen_count = 0;
static DWORD g_spy_exc_base = 0xE0460030u;

static void spy_reset(LONG throws_left, DWORD exc_base)
{
    g_spy_armed = 0;
    g_spy_throws_left = throws_left;
    g_spy_marker_frees = 0;
    g_spy_dup_frees = 0;
    g_spy_last_was_marker = 0;
    g_seen_count = 0;
    g_spy_exc_base = exc_base;
    memset(g_seen_ptrs, 0, sizeof(g_seen_ptrs));
}

typedef struct TestMallocSpy {
    IMallocSpy iface;
    LONG refs;
} TestMallocSpy;

static HRESULT WINAPI spy_qi(IMallocSpy *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMallocSpy)) {
        *out = self;
        IMallocSpy_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *s) { return (ULONG)InterlockedIncrement(&((TestMallocSpy *)s)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *s) { return (ULONG)InterlockedDecrement(&((TestMallocSpy *)s)->refs); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *s, void *p) { (void)s; return p; }
static void *WINAPI spy_pre_free(IMallocSpy *s, void *req, BOOL spyed)
{
    (void)s; (void)spyed;
    g_spy_last_was_marker = 0;
    if (g_spy_armed && req) {
        if (memcmp(req, g_marker, MARKER_CHARS * sizeof(WCHAR)) == 0) {
            for (LONG i = 0; i < g_seen_count; i++) {
                if (g_seen_ptrs[i] == req) InterlockedIncrement(&g_spy_dup_frees);
            }
            if (g_seen_count < MAX_SEEN_PTRS) g_seen_ptrs[g_seen_count++] = req;
            InterlockedIncrement(&g_spy_marker_frees);
            g_spy_last_was_marker = 1;
        }
    }
    return req;
}
static void WINAPI spy_post_free(IMallocSpy *s, BOOL spyed)
{
    (void)s; (void)spyed;
    if (g_spy_armed && g_spy_last_was_marker) {
        g_spy_last_was_marker = 0;
        if (g_spy_throws_left > 0) {
            LONG left = InterlockedDecrement(&g_spy_throws_left);
            RaiseException(g_spy_exc_base + (DWORD)left, 0, 0, NULL);
        }
    }
}
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *s, void *r, SIZE_T cb, void **n, BOOL sp) { (void)s; (void)sp; *n = r; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *s, void *r, BOOL sp) { (void)s; (void)sp; return r; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *s, SIZE_T cb, BOOL sp) { (void)s; (void)sp; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *s, void *r, BOOL sp) { (void)s; (void)sp; return r; }
static int WINAPI spy_post_didalloc(IMallocSpy *s, void *r, BOOL sp, int res) { (void)s; (void)r; (void)sp; return res; }
static void WINAPI spy_pre_heapmin(IMallocSpy *s) { (void)s; }
static void WINAPI spy_post_heapmin(IMallocSpy *s) { (void)s; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_heapmin, spy_post_heapmin
};

/* ============================================================================
 * 3. H46-UNW-01: tt::BoxVec<std::shared_ptr<OwnedPV>> (IPropertyStorage::DeleteMultiple)
 * ============================================================================ */
typedef struct {
    IPropertyStorage *ps;
    PROPSPEC specs[4];
} DelMultiArgs;

static void call_delete_multiple(void *arg)
{
    DelMultiArgs *a = (DelMultiArgs *)arg;
    IPropertyStorage_DeleteMultiple(a->ps, 4, a->specs);
}

static void test_boxvec_propset_chained_seh(void)
{
    g_step = "boxvec_propset_chained_seh";
    IPropertySetStorage *pss = NULL;
    HRESULT hr = StgCreateStorageEx(
        NULL,
        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE,
        STGFMT_STORAGE, 0, NULL, NULL, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "StgCreateStorageEx failed: 0x%08lx", (unsigned long)hr);
    if (!pss) return;

    static const GUID fmtid = { 0x46001440, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    IPropertyStorage *ps = NULL;
    hr = IPropertySetStorage_Create(pss, &fmtid, NULL, PROPSETFLAG_DEFAULT,
                                    STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "IPropertySetStorage::Create failed: 0x%08lx", (unsigned long)hr);
    if (!ps) { IPropertySetStorage_Release(pss); return; }

    PROPSPEC specs[4];
    PROPVARIANT vals[4];
    WCHAR strs[4][32];
    for (int i = 0; i < 4; i++) {
        specs[i].ulKind = PRSPEC_PROPID;
        specs[i].propid = (PROPID)(2 + i);
        memcpy(strs[i], g_marker, MARKER_CHARS * sizeof(WCHAR));
        strs[i][MARKER_CHARS] = (WCHAR)('P');
        strs[i][MARKER_CHARS + 1] = (WCHAR)('0' + i);
        strs[i][MARKER_CHARS + 2] = 0;
        memset(&vals[i], 0, sizeof(vals[i]));
        vals[i].vt = VT_LPWSTR;
        vals[i].pwszVal = strs[i];
    }
    hr = IPropertyStorage_WriteMultiple(ps, 4, specs, vals, 2);
    CHECK(SUCCEEDED(hr), "WriteMultiple failed: 0x%08lx", (unsigned long)hr);

    DelMultiArgs args;
    args.ps = ps;
    memcpy(args.specs, specs, sizeof(specs));

    spy_reset(2, 0xE0460040u);
    g_spy_armed = 1;
    struct seh_node n = { 0, 0 };
    int got = h46_seh_call(call_delete_multiple, &args, &n);
    g_spy_armed = 0;

    CHECK(got != 0 && n.caught == 2,
          "PropStg::DeleteMultiple chained SEH: got=%d caught=%ld code=0x%08lx",
          got, (long)n.caught, (unsigned long)n.code);
    CHECK(g_spy_marker_frees == 4 && g_spy_dup_frees == 0,
          "BoxVec<shared_ptr<OwnedPV>> drain: marker_frees=%ld (want 4) dup_frees=%ld (want 0)",
          (long)g_spy_marker_frees, (long)g_spy_dup_frees);

    ULONG rem = IPropertyStorage_Release(ps);
    CHECK(rem == 0, "IPropertyStorage self-pin leaked: Release=%lu", (unsigned long)rem);
    IPropertySetStorage_Release(pss);
}

/* ============================================================================
 * 4. H46-COM-01 + H46-UNW-01: WIC drop_snap_items chained SEH
 * ============================================================================ */
typedef struct FakeWicQR {
    void **lpVtbl;
    LONG refs;
} FakeWicQR;

static HRESULT WINAPI fqr_qi(void *s, REFIID iid, void **o)
{
    (void)iid;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((FakeWicQR *)s)->refs);
    return S_OK;
}
static ULONG WINAPI fqr_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeWicQR *)s)->refs); }
static ULONG WINAPI fqr_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeWicQR *)s)->refs); }
static HRESULT WINAPI fqr_get_container(void *s, GUID *g)
{
    (void)s;
    if (!g) return E_INVALIDARG;
    *g = GUID_ContainerFormatTiff;
    return S_OK;
}
static HRESULT WINAPI fqr_get_loc(void *s, UINT n, WCHAR *b, UINT *a) { (void)s; (void)n; (void)b; if (a) *a = 0; return E_NOTIMPL; }
static HRESULT WINAPI fqr_get_meta(void *s, const WCHAR *n, PROPVARIANT *v) { (void)s; (void)n; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fqr_get_enum(void *s, IEnumString **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }

static void *g_fqr_vtbl[7] = {
    (void *)fqr_qi, (void *)fqr_ar, (void *)fqr_rel,
    (void *)fqr_get_container, (void *)fqr_get_loc, (void *)fqr_get_meta, (void *)fqr_get_enum
};

typedef struct FakeWicDec {
    void **lpVtbl;
    LONG refs;
    FakeWicQR *qr;
} FakeWicDec;

static HRESULT WINAPI fdec_qi(void *s, REFIID iid, void **o) { (void)s; (void)iid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fdec_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeWicDec *)s)->refs); }
static ULONG WINAPI fdec_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeWicDec *)s)->refs); }
static HRESULT WINAPI fdec_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fdec_get_qr(void *s, void **out)
{
    FakeWicDec *d = (FakeWicDec *)s;
    if (!out) return E_INVALIDARG;
    InterlockedIncrement(&d->qr->refs);
    *out = d->qr;
    return S_OK;
}

/* IWICBitmapDecoder vtable: 0..2 IUnknown, 3 QueryCapability, 4 Initialize, 5 GetContainerFormat,
 * 6 GetDecoderInfo, 7 CopyPalette, 8 GetMetadataQueryReader, 9 GetPreview, 10 GetColorContexts,
 * 11 GetThumbnail, 12 GetFrameCount, 13 GetFrame */
static void *g_fdec_vtbl[14] = {
    (void *)fdec_qi, (void *)fdec_ar, (void *)fdec_rel,
    (void *)fdec_stub, (void *)fdec_stub, (void *)fdec_stub,
    (void *)fdec_stub, (void *)fdec_stub, (void *)fdec_get_qr,
    (void *)fdec_stub, (void *)fdec_stub, (void *)fdec_stub,
    (void *)fdec_stub, (void *)fdec_stub
};

static void call_fme_commit(void *arg)
{
    IWICFastMetadataEncoder *fme = (IWICFastMetadataEncoder *)arg;
    IWICFastMetadataEncoder_Commit(fme);
}

static void test_wic_drop_snap_items_chained_seh(void)
{
    g_step = "wic_drop_snap_items_chained_seh";
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICImagingFactory) failed: 0x%08lx", (unsigned long)hr);
    if (!fac) return;

    FakeWicQR qr = { g_fqr_vtbl, 1 };
    FakeWicDec dec = { g_fdec_vtbl, 1, &qr };

    IWICFastMetadataEncoder *fme = NULL;
    hr = IWICImagingFactory_CreateFastMetadataEncoderFromDecoder(
        fac, (IWICBitmapDecoder *)(void *)&dec, &fme);
    CHECK(SUCCEEDED(hr) && fme != NULL, "CreateFastMetadataEncoderFromDecoder failed: 0x%08lx", (unsigned long)hr);
    if (!fme) { IWICImagingFactory_Release(fac); return; }

    IWICMetadataQueryWriter *qw = NULL;
    hr = IWICFastMetadataEncoder_GetMetadataQueryWriter(fme, &qw);
    CHECK(SUCCEEDED(hr) && qw != NULL, "GetMetadataQueryWriter failed: 0x%08lx", (unsigned long)hr);
    if (!qw) { IWICFastMetadataEncoder_Release(fme); IWICImagingFactory_Release(fac); return; }

    static const WCHAR *names[4] = {
        L"/ifd/{ushort=1}", L"/ifd/{ushort=2}", L"/ifd/{ushort=3}", L"/ifd/{ushort=4}"
    };
    WCHAR strs[4][32];
    for (int i = 0; i < 4; i++) {
        memcpy(strs[i], g_marker, MARKER_CHARS * sizeof(WCHAR));
        strs[i][MARKER_CHARS] = (WCHAR)('W');
        strs[i][MARKER_CHARS + 1] = (WCHAR)('0' + i);
        strs[i][MARKER_CHARS + 2] = 0;
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_LPWSTR;
        pv.pwszVal = strs[i];
        hr = IWICMetadataQueryWriter_SetMetadataByName(qw, names[i], &pv);
        CHECK(SUCCEEDED(hr), "SetMetadataByName[%d] failed: 0x%08lx", i, (unsigned long)hr);
    }

    spy_reset(2, 0xE0460050u);
    g_spy_armed = 1;
    struct seh_node n = { 0, 0 };
    int got = h46_seh_call(call_fme_commit, fme, &n);
    g_spy_armed = 0;

    CHECK(got != 0 && n.caught == 2,
          "WIC drop_snap_items chained SEH: got=%d caught=%ld code=0x%08lx",
          got, (long)n.caught, (unsigned long)n.code);
    CHECK(g_spy_marker_frees == 4 && g_spy_dup_frees == 0,
          "WIC drop_snap_items drain: marker_frees=%ld (want 4) dup_frees=%ld (want 0)",
          (long)g_spy_marker_frees, (long)g_spy_dup_frees);

    IWICMetadataQueryWriter_Release(qw);
    ULONG rem = IWICFastMetadataEncoder_Release(fme);
    CHECK(rem == 0, "WIC FastMetadataEncoder self-pin leaked: Release=%lu", (unsigned long)rem);
    IWICImagingFactory_Release(fac);
}

int main(void)
{
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done_ev, 0, NULL);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    /* 1. tt::CallRefs chained SEH (both unwind path and ~CallRefs normal-exit path) */
    test_callrefs_chained_seh(0);
    test_callrefs_chained_seh(1);

    /* 2. tt::Box<T, Drop> chained SEH (rtworkq drop_all_timed_items) */
    test_box_drop_chained_seh();

    /* Register IMallocSpy for 3 & 4 */
    TestMallocSpy spy = { { &g_spy_vtbl }, 1 };
    hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(SUCCEEDED(hr), "CoRegisterMallocSpy failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        /* 3. tt::BoxVec<std::shared_ptr<OwnedPV>> chained SEH */
        test_boxvec_propset_chained_seh();

        /* 4. WIC drop_snap_items chained SEH */
        test_wic_drop_snap_items_chained_seh();

        CoRevokeMallocSpy();
    }

    CoUninitialize();
    SetEvent(done_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done_ev);

    if (g_fails == 0) {
        printf("TEST_H46_P1_COM01_02_HDR_1440 OK\n");
        return 0;
    }
    printf("TEST_H46_P1_COM01_02_HDR_1440 FAILED (%d)\n", g_fails);
    return 1;
}
