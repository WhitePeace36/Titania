/*
 * Focused regression tests for Hunt 55 P1 final tail:
 *   1. H55-COM-02 (mfsource.cpp — ResolverResult):
 *      - IMFSourceResolver::BeginCreateObjectFromURL with a local scheme handler
 *        returning a guest COM object whose Release() raises SEH; releasing the
 *        last ResolverResult ref unwinds cleanly without leaking and removes it
 *        from g_live_resolver_results (subsequent CancelObjectCreation returns E_INVALIDARG).
 *   2. H55-COM-02 (ole32_propset.cpp — PropStg):
 *      - Dirty simple PropStg over guest IStream whose Commit() AND Release()
 *        both raise SEH: chained-SEH destroy clears dirty once, does not loop,
 *        and still calls IStream::Release() exactly once.
 *      - Non-simple PropStg over guest IStorage + IStream where BOTH Release()
 *        calls raise SEH: chained-SEH destroy releases both IStream and IStorage.
 *   3. H55-AV-05 (urlmon.cpp — UrlMonikerUriContainer::GetIUri):
 *      - Normal GetIUri succeeds, NULL / PAGE_READONLY / PAGE_GUARD *out return
 *        E_POINTER cleanly with zero crash and zero post-writeback *out re-read.
 *   4. H55-PRF-05 (ole32_ext.cpp — DataCache::inner_qi, DefaultHandler::ole_stream,
 *      DefaultHandler::Release & MarshalTearOff):
 *      - DataCache QI (including PAGE_READONLY *out -> E_POINTER), DefaultHandler
 *        InitNew/Load creating "\1Ole" stream, and x86_64 XMM6-15 preservation.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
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

#define EXC_H55_FINAL 0xE0005599u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_fn(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    u->lpVtbl->Release(u);
}

/* ============================================================================
 * 1. H55-COM-02: mfsource.cpp ResolverResult chained-SEH destroy
 * ============================================================================ */
static const GUID IID_IMFSchemeHandler_t =
    { 0x6d4c7b74, 0x52a0, 0x4bb7, { 0xb0, 0xdb, 0x55, 0xf2, 0x9f, 0x47, 0xa6, 0x68 } };

typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateSourceResolver_t)(void **);
typedef HRESULT (WINAPI *pMFRegisterLocalSchemeHandler_t)(LPCWSTR, void *);
typedef HRESULT (WINAPI *pMFCreateAsyncResult_t)(IUnknown *, void *, IUnknown *, void **);

typedef struct {
    void **lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
} ThrowingObj;

static HRESULT WINAPI to_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    ThrowingObj *o = (ThrowingObj *)s;
    InterlockedIncrement(&o->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI to_add(void *s)
{
    ThrowingObj *o = (ThrowingObj *)s;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI to_rel(void *s)
{
    ThrowingObj *o = (ThrowingObj *)s;
    o->rel_calls++;
    LONG r = InterlockedDecrement(&o->refs);
    if (o->raise_on_rel) RaiseException(EXC_H55_FINAL, 0, 0, NULL);
    return (ULONG)r;
}
static void *g_to_vtbl[4] = { (void *)to_qi, (void *)to_add, (void *)to_rel, NULL };

static pMFCreateAsyncResult_t g_mf_create_ar = NULL;
static ThrowingObj g_res_obj = { g_to_vtbl, 1, 1, 0 };

typedef struct {
    void **lpVtbl;
    LONG refs;
} MockSchemeHandler;

static HRESULT WINAPI msh_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFSchemeHandler_t)) {
        InterlockedIncrement(&((MockSchemeHandler *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msh_add(void *s) { return (ULONG)InterlockedIncrement(&((MockSchemeHandler *)s)->refs); }
static ULONG WINAPI msh_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockSchemeHandler *)s)->refs); }
static HRESULT WINAPI msh_begin(void *s, LPCWSTR url, DWORD flags, IUnknown *props, IUnknown **cancel, void *cb, IUnknown *state)
{
    (void)s; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    if (!cb || !g_mf_create_ar) return E_POINTER;
    void *ar = NULL;
    HRESULT hr = g_mf_create_ar(NULL, cb, state, &ar);
    if (FAILED(hr) || !ar) return FAILED(hr) ? hr : E_FAIL;
    /* IMFAsyncResult::SetStatus = slot 5, IMFAsyncCallback::Invoke = slot 4 */
    void **arvt = *(void ***)ar;
    typedef HRESULT (WINAPI *pSetStatus_t)(void *, HRESULT);
    ((pSetStatus_t)arvt[5])(ar, S_OK);
    void **cbvt = *(void ***)cb;
    typedef HRESULT (WINAPI *pInvoke_t)(void *, void *);
    ((pInvoke_t)cbvt[4])(cb, ar);
    IUnknown_Release((IUnknown *)ar);
    return S_OK;
}
static HRESULT WINAPI msh_end(void *s, void *ar, DWORD *otype, IUnknown **out)
{
    (void)s; (void)ar;
    if (!otype || !out) return E_POINTER;
    *otype = 0; /* MF_OBJECT_MEDIASOURCE */
    InterlockedIncrement(&g_res_obj.refs);
    *out = (IUnknown *)&g_res_obj;
    return S_OK;
}
static HRESULT WINAPI msh_cancel(void *s, IUnknown *c) { (void)s; (void)c; return S_OK; }
static void *g_msh_vtbl[6] = { (void *)msh_qi, (void *)msh_add, (void *)msh_rel, (void *)msh_begin, (void *)msh_end, (void *)msh_cancel };
static MockSchemeHandler g_msh = { g_msh_vtbl, 1 };

typedef struct {
    void **lpVtbl;
    LONG refs;
} MockActivate;

static HRESULT WINAPI ma_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockActivate *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI ma_add(void *s) { return (ULONG)InterlockedIncrement(&((MockActivate *)s)->refs); }
static ULONG WINAPI ma_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockActivate *)s)->refs); }
static HRESULT WINAPI ma_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ma_activate(void *s, REFIID riid, void **out)
{
    (void)s;
    return msh_qi(&g_msh, riid, out);
}
static HRESULT WINAPI ma_shutdown(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ma_detach(void *s) { (void)s; return S_OK; }
static void *g_ma_vtbl[36] = {
    (void *)ma_qi, (void *)ma_add, (void *)ma_rel,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub,
    (void *)ma_activate, (void *)ma_shutdown, (void *)ma_detach
};
static MockActivate g_ma = { g_ma_vtbl, 1 };

typedef struct {
    void **lpVtbl;
    LONG refs;
    HANDLE ev;
} AsyncDoneCb;

static HRESULT WINAPI cb_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((AsyncDoneCb *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI cb_add(void *s) { return (ULONG)InterlockedIncrement(&((AsyncDoneCb *)s)->refs); }
static ULONG WINAPI cb_rel(void *s) { return (ULONG)InterlockedDecrement(&((AsyncDoneCb *)s)->refs); }
static HRESULT WINAPI cb_getparams(void *s, DWORD *f, DWORD *q) { (void)s; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI cb_invoke(void *s, void *ar)
{
    (void)ar;
    AsyncDoneCb *cb = (AsyncDoneCb *)s;
    SetEvent(cb->ev);
    return S_OK;
}
static void *g_cb_vtbl[5] = { (void *)cb_qi, (void *)cb_add, (void *)cb_rel, (void *)cb_getparams, (void *)cb_invoke };

static void test_mfsource_resolver_result(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL, "LoadLibrary(mfplat.dll) failed");
    if (!hmfplat) return;

    pMFStartup_t pStartup = (pMFStartup_t)GetProcAddress(hmfplat, "MFStartup");
    pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(hmfplat, "MFShutdown");
    pMFCreateSourceResolver_t pCreateSR = (pMFCreateSourceResolver_t)GetProcAddress(hmfplat, "MFCreateSourceResolver");
    if (!pCreateSR && hmf) pCreateSR = (pMFCreateSourceResolver_t)GetProcAddress(hmf, "MFCreateSourceResolver");
    pMFRegisterLocalSchemeHandler_t pRegSH = (pMFRegisterLocalSchemeHandler_t)GetProcAddress(hmfplat, "MFRegisterLocalSchemeHandler");
    if (!pRegSH && hmf) pRegSH = (pMFRegisterLocalSchemeHandler_t)GetProcAddress(hmf, "MFRegisterLocalSchemeHandler");
    g_mf_create_ar = (pMFCreateAsyncResult_t)GetProcAddress(hmfplat, "MFCreateAsyncResult");

    CHECK(pStartup && pShutdown && pCreateSR && pRegSH && g_mf_create_ar, "missing MF exports");
    if (!pStartup || !pShutdown || !pCreateSR || !pRegSH || !g_mf_create_ar) return;

    HRESULT hr = pStartup(0x00020070, 0);
    CHECK(SUCCEEDED(hr), "MFStartup hr=%#lx", (unsigned long)hr);

    hr = pRegSH(L"tth55:", &g_ma);
    CHECK(SUCCEEDED(hr), "MFRegisterLocalSchemeHandler hr=%#lx", (unsigned long)hr);

    void *sr = NULL;
    hr = pCreateSR(&sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "MFCreateSourceResolver hr=%#lx", (unsigned long)hr);
    if (sr) {
        void **srvt = *(void ***)sr;
        typedef HRESULT (WINAPI *pBeginURL_t)(void *, LPCWSTR, DWORD, IUnknown *, IUnknown **, void *, IUnknown *);
        typedef HRESULT (WINAPI *pCancel_t)(void *, IUnknown *);

        AsyncDoneCb cb = { g_cb_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
        IUnknown *cancel = NULL;
        g_res_obj.refs = 1;
        g_res_obj.raise_on_rel = 0;
        g_res_obj.rel_calls = 0;

        hr = ((pBeginURL_t)srvt[5])(sr, L"tth55://item", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &cancel, &cb, NULL);
        CHECK(SUCCEEDED(hr) && cancel != NULL, "BeginCreateObjectFromURL hr=%#lx cancel=%p", (unsigned long)hr, (void *)cancel);
        if (SUCCEEDED(hr) && cancel) {
            DWORD w = WaitForSingleObject(cb.ev, 5000);
            CHECK(w == WAIT_OBJECT_0, "WaitForSingleObject cb.ev w=%lu", (unsigned long)w);
            /* Wait until worker thread finishes Job::destroy and cancel holds the sole ResolverResult ref. */
            for (int i = 0; i < 200; i++) {
                IUnknown_AddRef(cancel);
                ULONG cur = IUnknown_Release(cancel);
                if (cur == 1) break;
                Sleep(5);
            }
            g_res_obj.rel_calls = 0;
            g_res_obj.raise_on_rel = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, cancel, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_FINAL,
                  "ResolverResult chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(g_res_obj.rel_calls == 1 && g_res_obj.refs == 1,
                  "ResolverResult object Release rel_calls=%d refs=%ld", g_res_obj.rel_calls, g_res_obj.refs);
            /* Verify ~ResolverResult erased cancel from g_live_resolver_results cleanly */
            HRESULT chr = ((pCancel_t)srvt[9])(sr, cancel);
            CHECK(chr == E_INVALIDARG, "CancelObjectCreation after destroy hr=%#lx (expected E_INVALIDARG)", (unsigned long)chr);
        }
        CloseHandle(cb.ev);
        IUnknown_Release((IUnknown *)sr);
    }

    pShutdown();
}

/* ============================================================================
 * 2. H55-COM-02: ole32_propset.cpp PropStg chained-SEH destroy
 * ============================================================================ */
static const GUID FMTID_SummaryInfo_t =
    { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };
static const GUID FMTID_CustomNonSimple_t =
    { 0x12345678, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

typedef HRESULT (WINAPI *pStgCreatePropStg_t)(IUnknown *, const GUID *, const GUID *, DWORD, DWORD, void **);

typedef struct {
    void **lpVtbl;
    LONG refs;
    BYTE buf[4096];
    ULONG size;
    ULONG pos;
    int raise_on_commit;
    int raise_on_rel;
    int commit_calls;
    int rel_calls;
} MockPropStream;

static HRESULT WINAPI mps_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        InterlockedIncrement(&((MockPropStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mps_add(void *s) { return (ULONG)InterlockedIncrement(&((MockPropStream *)s)->refs); }
static ULONG WINAPI mps_rel(void *s)
{
    MockPropStream *m = (MockPropStream *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H55_FINAL, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mps_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockPropStream *m = (MockPropStream *)s;
    ULONG avail = m->pos < m->size ? (m->size - m->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->buf + m->pos, n);
    m->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mps_write(void *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockPropStream *m = (MockPropStream *)s;
    if (m->pos + cb > sizeof(m->buf)) return STG_E_MEDIUMFULL;
    if (cb) memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->size) m->size = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mps_seek(void *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MockPropStream *m = (MockPropStream *)s;
    LONGLONG base = (origin == STREAM_SEEK_CUR) ? (LONGLONG)m->pos : (origin == STREAM_SEEK_END ? (LONGLONG)m->size : 0);
    LONGLONG np = base + move.QuadPart;
    if (np < 0 || (ULONG)np > sizeof(m->buf)) return STG_E_INVALIDFUNCTION;
    m->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI mps_setsize(void *s, ULARGE_INTEGER nsz)
{
    MockPropStream *m = (MockPropStream *)s;
    if (nsz.QuadPart > sizeof(m->buf)) return STG_E_MEDIUMFULL;
    m->size = (ULONG)nsz.QuadPart;
    return S_OK;
}
static HRESULT WINAPI mps_copyto(void *s, void *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{
    (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL;
}
static HRESULT WINAPI mps_commit(void *s, DWORD flags)
{
    (void)flags;
    MockPropStream *m = (MockPropStream *)s;
    m->commit_calls++;
    if (m->raise_on_commit) RaiseException(EXC_H55_FINAL, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mps_revert(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mps_lock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mps_unlock(void *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mps_stat(void *s, STATSTG *st, DWORD flags)
{
    (void)flags;
    MockPropStream *m = (MockPropStream *)s;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->size;
    return S_OK;
}
static HRESULT WINAPI mps_clone(void *s, void **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static void *g_mps_vtbl[14] = {
    (void *)mps_qi, (void *)mps_add, (void *)mps_rel,
    (void *)mps_read, (void *)mps_write, (void *)mps_seek, (void *)mps_setsize,
    (void *)mps_copyto, (void *)mps_commit, (void *)mps_revert,
    (void *)mps_lock, (void *)mps_unlock, (void *)mps_stat, (void *)mps_clone
};

typedef struct {
    void **lpVtbl;
    LONG refs;
    MockPropStream *stm;
    int raise_on_rel;
    int rel_calls;
} MockPropStorage;

static HRESULT WINAPI mst_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        InterlockedIncrement(&((MockPropStorage *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mst_add(void *s) { return (ULONG)InterlockedIncrement(&((MockPropStorage *)s)->refs); }
static ULONG WINAPI mst_rel(void *s)
{
    MockPropStorage *st = (MockPropStorage *)s;
    st->rel_calls++;
    LONG r = InterlockedDecrement(&st->refs);
    if (st->raise_on_rel) RaiseException(EXC_H55_FINAL, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mst_create_stream(void *s, LPCWSTR name, DWORD mode, DWORD r1, DWORD r2, IStream **out)
{
    (void)name; (void)mode; (void)r1; (void)r2;
    MockPropStorage *st = (MockPropStorage *)s;
    if (!out) return E_POINTER;
    InterlockedIncrement(&st->stm->refs);
    *out = (IStream *)st->stm;
    return S_OK;
}
static HRESULT WINAPI mst_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mst_vtbl[18] = {
    (void *)mst_qi, (void *)mst_add, (void *)mst_rel,
    (void *)mst_create_stream, (void *)mst_stub, (void *)mst_stub, (void *)mst_stub,
    (void *)mst_stub, (void *)mst_stub, (void *)mst_stub, (void *)mst_stub,
    (void *)mst_stub, (void *)mst_stub, (void *)mst_stub, (void *)mst_stub,
    (void *)mst_stub, (void *)mst_stub, (void *)mst_stub
};

static void test_propset_propstg(void)
{
    HMODULE hole32 = GetModuleHandleA("ole32.dll");
    if (!hole32) hole32 = LoadLibraryA("ole32.dll");
    pStgCreatePropStg_t pCreate = (pStgCreatePropStg_t)GetProcAddress(hole32, "StgCreatePropStg");
    CHECK(pCreate != NULL, "GetProcAddress(StgCreatePropStg) failed");
    if (!pCreate) return;

    /* 2a. Dirty simple PropStg: save()->Commit() throws SEH AND stm->Release() throws SEH */
    MockPropStream stm;
    memset(&stm, 0, sizeof(stm));
    stm.lpVtbl = g_mps_vtbl;
    stm.refs = 1;

    void *ps = NULL;
    HRESULT hr = pCreate((IUnknown *)&stm, &FMTID_SummaryInfo_t, NULL, 0 /* PROPSETFLAG_DEFAULT */, 0, &ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "StgCreatePropStg(simple) hr=%#lx", (unsigned long)hr);
    if (ps) {
        /* Write a UI4 property + LPWSTR property so dirty=true and props non-empty */
        void **psvt = *(void ***)ps;
        typedef HRESULT (WINAPI *pWriteMult_t)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
        PROPSPEC specs[2];
        PROPVARIANT vals[2];
        memset(specs, 0, sizeof(specs));
        memset(vals, 0, sizeof(vals));
        specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 2;
        vals[0].vt = VT_UI4; vals[0].ulVal = 0x12345678;
        specs[1].ulKind = PRSPEC_PROPID; specs[1].propid = 3;
        vals[1].vt = VT_LPWSTR; vals[1].pwszVal = (LPWSTR)L"h55_propset_val";
        hr = ((pWriteMult_t)psvt[4])(ps, 2, specs, vals, 2);
        CHECK(SUCCEEDED(hr), "IPropertyStorage::WriteMultiple hr=%#lx", (unsigned long)hr);

        /* Reset counters and arm SEH on Commit (triggered by dirty save in destroy) AND Release */
        stm.commit_calls = 0;
        stm.rel_calls = 0;
        stm.raise_on_commit = 1;
        stm.raise_on_rel = 1;

        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, ps, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_FINAL,
              "PropStg(simple dirty) chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(stm.commit_calls == 1, "PropStg save() Commit called once (got %d, no retry loop)", stm.commit_calls);
        CHECK(stm.rel_calls == 1 && stm.refs == 1,
              "PropStg(simple) stm->Release after throwing save() rel=%d refs=%ld", stm.rel_calls, stm.refs);
    }

    /* 2b. Non-simple PropStg: both stm->Release() AND holder->Release() throw SEH */
    MockPropStream nstm;
    memset(&nstm, 0, sizeof(nstm));
    nstm.lpVtbl = g_mps_vtbl;
    nstm.refs = 1;
    MockPropStorage nstg = { g_mst_vtbl, 1, &nstm, 0, 0 };

    void *nps = NULL;
    hr = pCreate((IUnknown *)&nstg, &FMTID_CustomNonSimple_t, NULL, 1 /* PROPSETFLAG_NONSIMPLE */, 0, &nps);
    CHECK(SUCCEEDED(hr) && nps != NULL, "StgCreatePropStg(nonsimple) hr=%#lx", (unsigned long)hr);
    if (nps) {
        nstm.rel_calls = 0;
        nstg.rel_calls = 0;
        nstm.raise_on_rel = 1;
        nstg.raise_on_rel = 1;

        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_fn, nps, &sn);
        CHECK(caught == 1 && sn.code == EXC_H55_FINAL,
              "PropStg(nonsimple) chained SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(nstm.rel_calls == 1 && nstm.refs == 1,
              "PropStg(nonsimple) stm->Release rel=%d refs=%ld", nstm.rel_calls, nstm.refs);
        CHECK(nstg.rel_calls == 1 && nstg.refs == 1,
              "PropStg(nonsimple) holder->Release after throwing stm rel=%d refs=%ld", nstg.rel_calls, nstg.refs);
    }
}

/* ============================================================================
 * 3. H55-AV-05: urlmon.cpp UrlMonikerUriContainer::GetIUri
 * ============================================================================ */
static const GUID IID_IUriContainer_t =
    { 0xA158A630, 0xED6F, 0x45FB, { 0xB9, 0x87, 0xF6, 0x86, 0x76, 0xF5, 0x77, 0x52 } };

typedef HRESULT (WINAPI *pCreateURLMonikerEx_t)(IMoniker *, LPCWSTR, IMoniker **, DWORD);

static void test_urlmon_uri_container(void)
{
    HMODULE hurlmon = LoadLibraryA("urlmon.dll");
    CHECK(hurlmon != NULL, "LoadLibrary(urlmon.dll) failed");
    if (!hurlmon) return;

    pCreateURLMonikerEx_t pCreateMk = (pCreateURLMonikerEx_t)GetProcAddress(hurlmon, "CreateURLMonikerEx");
    CHECK(pCreateMk != NULL, "GetProcAddress(CreateURLMonikerEx) failed");
    if (!pCreateMk) return;

    IMoniker *mk = NULL;
    HRESULT hr = pCreateMk(NULL, L"http://example.com/h55", &mk, 1 /* URL_MK_UNIFORM */);
    CHECK(SUCCEEDED(hr) && mk != NULL, "CreateURLMonikerEx hr=%#lx", (unsigned long)hr);
    if (!mk) return;

    void *uc = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)mk, &IID_IUriContainer_t, &uc);
    CHECK(SUCCEEDED(hr) && uc != NULL, "QI(IUriContainer) hr=%#lx", (unsigned long)hr);
    if (uc) {
        void **ucvt = *(void ***)uc;
        typedef HRESULT (WINAPI *pGetIUri_t)(void *, IUnknown **);
        pGetIUri_t fnGetIUri = (pGetIUri_t)ucvt[3];

        /* Normal call */
        IUnknown *uri = NULL;
        hr = fnGetIUri(uc, &uri);
        CHECK(hr == S_OK && uri != NULL, "GetIUri normal hr=%#lx uri=%p", (unsigned long)hr, (void *)uri);
        if (uri) IUnknown_Release(uri);

        /* NULL *out */
        hr = fnGetIUri(uc, NULL);
        CHECK(hr == E_POINTER, "GetIUri(NULL) hr=%#lx (expected E_POINTER)", (unsigned long)hr);

        /* PAGE_READONLY *out */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro failed");
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            hr = fnGetIUri(uc, (IUnknown **)ro);
            CHECK(hr == E_POINTER, "GetIUri(PAGE_READONLY) hr=%#lx (expected E_POINTER)", (unsigned long)hr);

            /* PAGE_GUARD *out */
            VirtualProtect(ro, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            hr = fnGetIUri(uc, (IUnknown **)ro);
            CHECK(hr == E_POINTER, "GetIUri(PAGE_GUARD) hr=%#lx (expected E_POINTER)", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        IUnknown_Release((IUnknown *)uc);
    }
    IUnknown_Release((IUnknown *)mk);
}

/* ============================================================================
 * 4. H55-PRF-05: ole32_ext.cpp DataCache::inner_qi & DefaultHandler::ole_stream
 * ============================================================================ */
static const GUID IID_IOleCache2_t =
    { 0x00000128, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IPersistStorage_t =
    { 0x0000010A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMarshal_t =
    { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef HRESULT (WINAPI *pCreateDataCache_t)(IUnknown *, const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *pOleCreateDefaultHandler_t)(const GUID *, IUnknown *, const GUID *, void **);

#ifdef __x86_64__
static int call_qi_check_xmm(IUnknown *u, const GUID *iid, void **out, HRESULT *hr_out)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0xA55A000011223344ull ^ ((uint64_t)i * 0x0101010101010101ull);
    typedef HRESULT (WINAPI *pQI_t)(IUnknown *, const GUID *, void **);
    pQI_t fn = (pQI_t)(*(void ***)u)[0];
    __asm__ __volatile__(
        "movups   0(%0), %%xmm6\n\t"
        "movups  16(%0), %%xmm7\n\t"
        "movups  32(%0), %%xmm8\n\t"
        "movups  48(%0), %%xmm9\n\t"
        "movups  64(%0), %%xmm10\n\t"
        "movups  80(%0), %%xmm11\n\t"
        "movups  96(%0), %%xmm12\n\t"
        "movups 112(%0), %%xmm13\n\t"
        "movups 128(%0), %%xmm14\n\t"
        "movups 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15"
    );
    *hr_out = fn(u, iid, out);
    __asm__ __volatile__(
        "movups %%xmm6,   0(%0)\n\t"
        "movups %%xmm7,  16(%0)\n\t"
        "movups %%xmm8,  32(%0)\n\t"
        "movups %%xmm9,  48(%0)\n\t"
        "movups %%xmm10, 64(%0)\n\t"
        "movups %%xmm11, 80(%0)\n\t"
        "movups %%xmm12, 96(%0)\n\t"
        "movups %%xmm13,112(%0)\n\t"
        "movups %%xmm14,128(%0)\n\t"
        "movups %%xmm15,144(%0)\n\t"
        : : "r"(after) : "memory"
    );
    return memcmp(before, after, sizeof(before)) == 0;
}
#endif

static void test_ole32_ext_dispatchers(void)
{
    HMODULE hole32 = GetModuleHandleA("ole32.dll");
    if (!hole32) hole32 = LoadLibraryA("ole32.dll");
    pCreateDataCache_t pCDC = (pCreateDataCache_t)GetProcAddress(hole32, "CreateDataCache");
    pOleCreateDefaultHandler_t pDefH = (pOleCreateDefaultHandler_t)GetProcAddress(hole32, "OleCreateDefaultHandler");
    CHECK(pCDC && pDefH, "missing CreateDataCache / OleCreateDefaultHandler");
    if (!pCDC || !pDefH) return;

    /* 4a. DataCache::inner_qi (normal, PAGE_READONLY *out, XMM6-15 preservation) */
    IUnknown *dc = NULL;
    HRESULT hr = pCDC(NULL, &CLSID_NULL, &IID_IOleCache2_t, (void **)&dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDataCache hr=%#lx", (unsigned long)hr);
    if (dc) {
        void *ps = NULL;
#ifdef __x86_64__
        int xmm_ok = call_qi_check_xmm(dc, &IID_IPersistStorage_t, &ps, &hr);
        CHECK(xmm_ok == 1, "DataCache::QueryInterface clobbered XMM6-15");
#else
        hr = IUnknown_QueryInterface(dc, &IID_IPersistStorage_t, &ps);
#endif
        CHECK(SUCCEEDED(hr) && ps != NULL, "DataCache QI(IPersistStorage) hr=%#lx", (unsigned long)hr);
        if (ps) IUnknown_Release((IUnknown *)ps);

        /* PAGE_READONLY *out on DataCache::inner_qi must return E_POINTER without crashing */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            hr = IUnknown_QueryInterface(dc, &IID_IPersistStorage_t, (void **)ro);
            CHECK(hr == E_POINTER, "DataCache QI(PAGE_READONLY) hr=%#lx (expected E_POINTER)", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        IUnknown_Release(dc);
    }

    /* 4b. DefaultHandler::InitNew / Load -> ole_stream creates "\1Ole" stream + MarshalTearOff Release */
    IUnknown *dh = NULL;
    hr = pDefH(&CLSID_NULL, NULL, &IID_IPersistStorage_t, (void **)&dh);
    CHECK(SUCCEEDED(hr) && dh != NULL, "OleCreateDefaultHandler hr=%#lx", (unsigned long)hr);
    if (dh) {
        /* Exercise MarshalTearOff AddRef/Release non-zero decrement */
        void *m = NULL;
        hr = IUnknown_QueryInterface(dh, &IID_IMarshal_t, &m);
        CHECK(SUCCEEDED(hr) && m != NULL, "DefaultHandler QI(IMarshal) hr=%#lx", (unsigned long)hr);
        if (m) IUnknown_Release((IUnknown *)m);

        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        CHECK(SUCCEEDED(hr) && lb != NULL, "CreateILockBytesOnHGlobal hr=%#lx", (unsigned long)hr);
        if (lb) {
            hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfileOnILockBytes hr=%#lx", (unsigned long)hr);
            if (stg) {
                void **psvt = *(void ***)dh;
                typedef HRESULT (WINAPI *pInitNew_t)(void *, IStorage *);
                hr = ((pInitNew_t)psvt[5])(dh, stg);
                CHECK(SUCCEEDED(hr), "DefaultHandler::InitNew hr=%#lx", (unsigned long)hr);

                /* Verify "\1Ole" stream was created by ole_stream() */
                static const WCHAR ole_name[] = { 1, 'O', 'l', 'e', 0 };
                IStream *os = NULL;
                hr = IStorage_OpenStream(stg, ole_name, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &os);
                CHECK(SUCCEEDED(hr) && os != NULL, "DefaultHandler::InitNew created \\1Ole hr=%#lx", (unsigned long)hr);
                if (os) IStream_Release(os);

                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }
        IUnknown_Release(dh);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mfsource_resolver_result();
    test_propset_propstg();
    test_urlmon_uri_container();
    test_ole32_ext_dispatchers();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H55_P1_FINAL_TAIL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H55_P1_FINAL_TAIL_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
