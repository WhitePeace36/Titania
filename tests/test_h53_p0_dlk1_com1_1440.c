/*
 * Focused regression tests for Hunt 53 P0 Wave + call_refs.h / completing.h (w1440-h53-p0-dlk1-com1):
 *  1. H53-DLK-01: shell_ext ThreadUndoManager TLS dtor retirement (no guest Release in TSD dtor)
 *                 + chained-SEH destroy(void*) draining remaining units after guest Release SEH.
 *  2. H53-COM-01: post-AppCall read-only *out poke + ref rollback in:
 *                 - mfformat: MFCreateVideoSampleFromSurface (+ VideoSurfaceBuffer chained-SEH destroy),
 *                             MFUnwrapMediaType, MFCreateMFVideoFormatFromMFMediaType
 *                 - mf_ext_asf: MFCreateASFMediaSink (create_asf_sink)
 *                 - urlmon: CreateURLMonikerEx (uri_from_moniker via IUriContainer)
 *  3. H53-COM-02: p4_satellites MimeMessagePartsImpl / MimeEnumMessagePartsImpl:
 *                 CombineParts RO *out rollback, EnumParts/Next/Clone/Skip/Reset/Count,
 *                 chained-SEH destroy, and concurrent CombineParts/EnumParts/AddPart stress.
 *  4. H53-COM-04: opcservices IOpcDigitalSignatureManager::GetSignatureOriginPartName (find_origin_uri).
 *  5. H53-DLK-05: quartz Graph::schedule_run spawning async worker outside CallLock.
 *  6. H53-DLK-08: mmio open/read/close & retired drain without NoStop.
 *  7. H53-DLK-06 + H53-DLK-03: pipe overlapped completing barrier & CallRefs retire on TerminateThread.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kSehCode = 0xE0531440u;

static LONG CALLBACK h53_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0, 4096);
    return p;
}

static void set_page_ro(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
}

static void set_page_rw(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
}

/* ================================================================
 * 1. H53-DLK-01: shell32 ThreadUndoManager TLS dtor + chained-SEH
 * ================================================================ */

typedef struct IOleUndoUnit_t IOleUndoUnit_t;
typedef struct IOleUndoUnit_vtbl {
    HRESULT (WINAPI *QueryInterface)(IOleUndoUnit_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOleUndoUnit_t *);
    ULONG   (WINAPI *Release)(IOleUndoUnit_t *);
    HRESULT (WINAPI *Do)(IOleUndoUnit_t *, void *);
    HRESULT (WINAPI *GetDescription)(IOleUndoUnit_t *, WCHAR **);
    HRESULT (WINAPI *GetUnitType)(IOleUndoUnit_t *, CLSID *, LONG *);
    HRESULT (WINAPI *OnNextAdd)(IOleUndoUnit_t *);
} IOleUndoUnit_vtbl;

typedef struct GuestUndoUnit {
    const IOleUndoUnit_vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile DWORD release_tid;
    volatile LONG raise_on_release;
} GuestUndoUnit;

static HRESULT WINAPI guu_qi(IOleUndoUnit_t *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI guu_addref(IOleUndoUnit_t *self)
{
    GuestUndoUnit *u = (GuestUndoUnit *)self;
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI guu_release(IOleUndoUnit_t *self)
{
    GuestUndoUnit *u = (GuestUndoUnit *)self;
    u->release_tid = GetCurrentThreadId();
    InterlockedIncrement(&u->release_calls);
    LONG r = InterlockedDecrement(&u->refs);
    if (InterlockedExchange(&u->raise_on_release, 0))
        RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI guu_do(IOleUndoUnit_t *self, void *mgr) { (void)self; (void)mgr; return S_OK; }
static HRESULT WINAPI guu_desc(IOleUndoUnit_t *self, WCHAR **b) { (void)self; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI guu_type(IOleUndoUnit_t *self, CLSID *c, LONG *id) { (void)self; (void)c; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI guu_onnext(IOleUndoUnit_t *self) { (void)self; return S_OK; }

static const IOleUndoUnit_vtbl g_guu_vtbl = {
    guu_qi, guu_addref, guu_release, guu_do, guu_desc, guu_type, guu_onnext
};

typedef struct IOleUndoManager_t IOleUndoManager_t;
typedef struct IOleUndoManager_vtbl {
    HRESULT (WINAPI *QueryInterface)(IOleUndoManager_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOleUndoManager_t *);
    ULONG   (WINAPI *Release)(IOleUndoManager_t *);
    HRESULT (WINAPI *Open)(IOleUndoManager_t *, void *);
    HRESULT (WINAPI *Close)(IOleUndoManager_t *, void *, BOOL);
    HRESULT (WINAPI *Add)(IOleUndoManager_t *, IOleUndoUnit_t *);
} IOleUndoManager_vtbl;
struct IOleUndoManager_t { const IOleUndoManager_vtbl *lpVtbl; };

typedef HRESULT (WINAPI *pSHGetThreadUndoManager)(void **, BOOL);
typedef void    (WINAPI *pSuspendUndo)(BOOL);

typedef struct UndoWorkerCtx {
    pSHGetThreadUndoManager fnGet;
    GuestUndoUnit *u1;
    GuestUndoUnit *u2;
    HRESULT hr_get, hr_add1, hr_add2;
    DWORD worker_tid;
} UndoWorkerCtx;

static DWORD WINAPI undo_worker_proc(void *arg)
{
    UndoWorkerCtx *c = (UndoWorkerCtx *)arg;
    c->worker_tid = GetCurrentThreadId();
    IOleUndoManager_t *um = NULL;
    c->hr_get = c->fnGet((void **)&um, TRUE);
    if (SUCCEEDED(c->hr_get) && um) {
        c->hr_add1 = um->lpVtbl->Add(um, (IOleUndoUnit_t *)c->u1);
        c->hr_add2 = um->lpVtbl->Add(um, (IOleUndoUnit_t *)c->u2);
        um->lpVtbl->Release(um); /* TLS still holds 1 ref; retired on thread exit */
    }
    return 0;
}

static void test_shell_undo_manager(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHK(hsh != NULL, "LoadLibrary shell32 failed");
    if (!hsh) return;
    pSHGetThreadUndoManager fnGet = (pSHGetThreadUndoManager)GetProcAddress(hsh, "SHELL32_SHGetThreadUndoManager");
    pSuspendUndo fnSusp = (pSuspendUndo)GetProcAddress(hsh, "SHELL32_SuspendUndo");
    CHK(fnGet != NULL && fnSusp != NULL, "SHELL32 undo exports missing");
    if (!fnGet || !fnSusp) return;

    /* Part A: TLS dtor retires ThreadUndoManager instead of calling guest Release during TSD teardown */
    GuestUndoUnit u1 = { &g_guu_vtbl, 1, 0, 0, 0 };
    GuestUndoUnit u2 = { &g_guu_vtbl, 1, 0, 0, 0 };
    UndoWorkerCtx ctx = { fnGet, &u1, &u2, E_FAIL, E_FAIL, E_FAIL, 0 };
    HANDLE th = CreateThread(NULL, 0, undo_worker_proc, &ctx, 0, NULL);
    CHK(th != NULL, "CreateThread undo worker A failed");
    if (th) {
        CHK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "undo worker A join");
        CloseHandle(th);
    }
    CHK(SUCCEEDED(ctx.hr_get) && SUCCEEDED(ctx.hr_add1) && SUCCEEDED(ctx.hr_add2),
        "undo worker A hr=0x%lx/0x%lx/0x%lx", ctx.hr_get, ctx.hr_add1, ctx.hr_add2);
    CHK(u1.release_calls == 0 && u2.release_calls == 0,
        "guest Release must NOT run in pthread_key dtor (got %ld/%ld)", u1.release_calls, u2.release_calls);

    DWORD main_tid = GetCurrentThreadId();
    for (int i = 0; i < 60 && (u1.release_calls == 0 || u2.release_calls == 0); i++) {
        fnSusp(FALSE); /* safe TEB-bearing shell_ext entry point drains retired ThreadUndoManager */
        if (u1.release_calls == 0 || u2.release_calls == 0) Sleep(5);
    }
    CHK(u1.release_calls == 1 && u2.release_calls == 1,
        "retired ThreadUndoManager did not drain (got %ld/%ld)", u1.release_calls, u2.release_calls);
    CHK(u1.release_tid == main_tid && u2.release_tid == main_tid,
        "drained on wrong tid (%lu/%lu vs main %lu)", u1.release_tid, u2.release_tid, main_tid);
    CHK(u1.refs == 1 && u2.refs == 1, "undo units refcount=%ld/%ld", u1.refs, u2.refs);

    /* Part B: chained-SEH destroy() drains remaining unit even when top unit throws guest SEH in Release */
    GuestUndoUnit lo = { &g_guu_vtbl, 1, 0, 0, 0 };
    GuestUndoUnit hi = { &g_guu_vtbl, 1, 0, 0, 1 }; /* hi is undo_.back(), popped first */
    UndoWorkerCtx ctx2 = { fnGet, &lo, &hi, E_FAIL, E_FAIL, E_FAIL, 0 };
    HANDLE th2 = CreateThread(NULL, 0, undo_worker_proc, &ctx2, 0, NULL);
    CHK(th2 != NULL, "CreateThread undo worker B failed");
    if (th2) {
        CHK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0, "undo worker B join");
        CloseHandle(th2);
    }
    int caught = 0;
    for (int i = 0; i < 60 && !caught; i++) {
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            fnSusp(FALSE);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        if (!caught) Sleep(5);
    }
    CHK(caught == 1, "expected guest SEH from ThreadUndoManager::destroy");
    CHK(hi.release_calls == 1 && lo.release_calls == 1,
        "chained-SEH destroy missed remaining unit (hi=%ld lo=%ld)", hi.release_calls, lo.release_calls);
    CHK(hi.refs == 1 && lo.refs == 1, "SEH destroy refs hi=%ld lo=%ld", hi.refs, lo.refs);
}

/* ================================================================
 * 2. H53-COM-01: mfformat, mf_ext_asf, urlmon post-AppCall RO *out
 * ================================================================ */

typedef struct GuardUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    void *ro_page;
    volatile LONG flip_ro_on_addref;
    volatile LONG raise_on_release;
} GuardUnk;

static HRESULT WINAPI gunk_qi(IUnknown *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gunk_addref(IUnknown *self)
{
    GuardUnk *g = (GuardUnk *)self;
    ULONG r = (ULONG)InterlockedIncrement(&g->refs);
    if (InterlockedExchange(&g->flip_ro_on_addref, 0) && g->ro_page)
        set_page_ro(g->ro_page);
    return r;
}
static ULONG WINAPI gunk_release(IUnknown *self)
{
    GuardUnk *g = (GuardUnk *)self;
    ULONG r = (ULONG)InterlockedDecrement(&g->refs);
    if (InterlockedExchange(&g->raise_on_release, 0))
        RaiseException(kSehCode, 0, 0, NULL);
    return r;
}
static const IUnknownVtbl g_gunk_vtbl = { gunk_qi, gunk_addref, gunk_release };

/* Delegating IMFMediaType proxy (35 vtable slots) that flips ro_page to RO inside GetAllocatedBlob / GetGUID */
typedef struct ProxyMediaType {
    void **lpVtbl;
    IUnknown *inner;
    void *ro_page;
    volatile LONG flip_on_get_alloc_blob;
    volatile LONG flip_on_get_guid;
    volatile LONG refs;
} ProxyMediaType;

static HRESULT WINAPI pmt_qi(ProxyMediaType *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI pmt_addref(ProxyMediaType *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI pmt_release(ProxyMediaType *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pmt_notimpl(ProxyMediaType *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pmt_get_u32(ProxyMediaType *s, REFGUID k, UINT32 *v)
{
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, UINT32 *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[7]);
    return f(s->inner, k, v);
}
static HRESULT WINAPI pmt_get_u64(ProxyMediaType *s, REFGUID k, UINT64 *v)
{
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, UINT64 *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[8]);
    return f(s->inner, k, v);
}
static HRESULT WINAPI pmt_get_guid(ProxyMediaType *s, REFGUID k, GUID *v)
{
    if (InterlockedExchange(&s->flip_on_get_guid, 0) && s->ro_page)
        set_page_ro(s->ro_page);
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, GUID *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[10]);
    return f(s->inner, k, v);
}
static HRESULT WINAPI pmt_get_blob_size(ProxyMediaType *s, REFGUID k, UINT32 *sz)
{
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, UINT32 *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[14]);
    return f(s->inner, k, sz);
}
static HRESULT WINAPI pmt_get_blob(ProxyMediaType *s, REFGUID k, BYTE *b, UINT32 sz, UINT32 *got)
{
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, BYTE *, UINT32, UINT32 *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[15]);
    return f(s->inner, k, b, sz, got);
}
static HRESULT WINAPI pmt_get_alloc_blob(ProxyMediaType *s, REFGUID k, BYTE **b, UINT32 *sz)
{
    if (InterlockedExchange(&s->flip_on_get_alloc_blob, 0) && s->ro_page)
        set_page_ro(s->ro_page);
    typedef HRESULT (WINAPI *fn_t)(void *, REFGUID, BYTE **, UINT32 *);
    fn_t f = (fn_t)(((void **)s->inner->lpVtbl)[16]);
    return f(s->inner, k, b, sz);
}

static void *g_pmt_vtbl[38];

static void init_pmt_vtbl(void)
{
    for (int i = 0; i < 38; i++) g_pmt_vtbl[i] = (void *)pmt_notimpl;
    g_pmt_vtbl[0]  = (void *)pmt_qi;
    g_pmt_vtbl[1]  = (void *)pmt_addref;
    g_pmt_vtbl[2]  = (void *)pmt_release;
    g_pmt_vtbl[7]  = (void *)pmt_get_u32;
    g_pmt_vtbl[8]  = (void *)pmt_get_u64;
    g_pmt_vtbl[10] = (void *)pmt_get_guid;
    g_pmt_vtbl[14] = (void *)pmt_get_blob_size;
    g_pmt_vtbl[15] = (void *)pmt_get_blob;
    g_pmt_vtbl[16] = (void *)pmt_get_alloc_blob;
}

static void test_mfformat_com01(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hevr = LoadLibraryA("evr.dll");
    CHK(hmf != NULL && hevr != NULL, "LoadLibrary mfplat/evr failed");
    if (!hmf || !hevr) return;
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateVideoSampleFromSurface)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pMFCreateMediaType)(IUnknown **);
    typedef HRESULT (WINAPI *pMFWrapMediaType)(IUnknown *, REFGUID, REFGUID, IUnknown **);
    typedef HRESULT (WINAPI *pMFUnwrapMediaType)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pMFCreateMFVideoFormatFromMFMediaType)(IUnknown *, void **, UINT *);

    pMFStartup fnStart = (pMFStartup)GetProcAddress(hmf, "MFStartup");
    pMFShutdown fnShut = (pMFShutdown)GetProcAddress(hmf, "MFShutdown");
    pMFCreateVideoSampleFromSurface fnVidSamp = (pMFCreateVideoSampleFromSurface)GetProcAddress(hevr, "MFCreateVideoSampleFromSurface");
    pMFCreateMediaType fnCreateMT = (pMFCreateMediaType)GetProcAddress(hmf, "MFCreateMediaType");
    pMFWrapMediaType fnWrap = (pMFWrapMediaType)GetProcAddress(hmf, "MFWrapMediaType");
    pMFUnwrapMediaType fnUnwrap = (pMFUnwrapMediaType)GetProcAddress(hmf, "MFUnwrapMediaType");
    pMFCreateMFVideoFormatFromMFMediaType fnVidFmt = (pMFCreateMFVideoFormatFromMFMediaType)GetProcAddress(hmf, "MFCreateMFVideoFormatFromMFMediaType");

    CHK(fnStart && fnShut && fnVidSamp && fnCreateMT && fnWrap && fnUnwrap && fnVidFmt, "mfplat exports missing");
    if (!fnStart || !fnShut || !fnVidSamp || !fnCreateMT || !fnWrap || !fnUnwrap || !fnVidFmt) return;
    CHK(SUCCEEDED(fnStart(0x00020070u, 0)), "MFStartup failed");

    void *pg = alloc_rw_page();
    CHK(pg != NULL, "VirtualAlloc pg failed");
    if (!pg) { fnShut(); return; }

    /* A. MFCreateVideoSampleFromSurface: surface->AddRef flips out page to RO -> E_POINTER + ref rollback */
    GuardUnk surf = { &g_gunk_vtbl, 1, pg, 1, 0 };
    HRESULT hr = fnVidSamp((IUnknown *)&surf, (IUnknown **)pg);
    CHK(hr == E_POINTER, "MFCreateVideoSampleFromSurface RO out hr=0x%lx", hr);
    CHK(surf.refs == 1, "MFCreateVideoSampleFromSurface leaked surface ref=%ld", surf.refs);

    /* B. VideoSurfaceBuffer::destroy chained-SEH when surface->Release throws */
    set_page_rw(pg);
    surf.flip_ro_on_addref = 0;
    IUnknown *samp = NULL;
    hr = fnVidSamp((IUnknown *)&surf, &samp);
    CHK(SUCCEEDED(hr) && samp != NULL && surf.refs == 2,
        "MFCreateVideoSampleFromSurface ok hr=0x%lx samp=%p refs=%ld", hr, samp, surf.refs);
    if (samp) {
        surf.raise_on_release = 1;
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            IUnknown_Release(samp);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        CHK(caught == 1 && surf.refs == 1,
            "VideoSurfaceBuffer::destroy SEH caught=%d surf.refs=%ld", caught, surf.refs);
    }

    /* C. MFUnwrapMediaType & MFCreateMFVideoFormatFromMFMediaType RO *out poke */
    init_pmt_vtbl();
    IUnknown *orig = NULL, *wrapped = NULL;
    hr = fnCreateMT(&orig);
    CHK(SUCCEEDED(hr) && orig != NULL, "MFCreateMediaType failed");
    if (orig) {
        static const GUID kMaj = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static const GUID kSub = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        hr = fnWrap(orig, &kMaj, &kSub, &wrapped);
        CHK(SUCCEEDED(hr) && wrapped != NULL, "MFWrapMediaType hr=0x%lx", hr);
        if (wrapped) {
            set_page_rw(pg);
            ProxyMediaType pmt = { g_pmt_vtbl, wrapped, pg, 1, 0, 1 };
            hr = fnUnwrap((IUnknown *)&pmt, (IUnknown **)pg);
            CHK(hr == E_POINTER, "MFUnwrapMediaType RO out hr=0x%lx", hr);

            set_page_rw(pg);
            pmt.flip_on_get_alloc_blob = 0;
            pmt.flip_on_get_guid = 1;
            UINT sz = 0;
            hr = fnVidFmt((IUnknown *)&pmt, (void **)pg, &sz);
            CHK(hr == E_POINTER, "MFCreateMFVideoFormatFromMFMediaType RO out hr=0x%lx", hr);
            IUnknown_Release(wrapped);
        }
        IUnknown_Release(orig);
    }

    VirtualFree(pg, 0, MEM_RELEASE);
    fnShut();
}

/* Guest IMFByteStream (17 slots) that flips ro_page to RO inside AddRef */
typedef struct GuestByteStream {
    void **lpVtbl;
    volatile LONG refs;
    void *ro_page;
    volatile LONG flip_ro_on_addref;
} GuestByteStream;

static HRESULT WINAPI gbs_qi(GuestByteStream *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI gbs_addref(GuestByteStream *s)
{
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (InterlockedExchange(&s->flip_ro_on_addref, 0) && s->ro_page)
        set_page_ro(s->ro_page);
    return r;
}
static ULONG   WINAPI gbs_release(GuestByteStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gbs_get_pos(GuestByteStream *s, UINT64 *pos) { (void)s; if (pos) *pos = 0; return S_OK; }
static HRESULT WINAPI gbs_stub(GuestByteStream *s) { (void)s; return E_NOTIMPL; }
static void *g_gbs_vtbl[20];

static void test_mf_ext_asf_com01(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmp = LoadLibraryA("mfplat.dll");
    CHK(hmf != NULL && hmp != NULL, "LoadLibrary mf/mfplat failed");
    if (!hmf || !hmp) return;
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateASFMediaSink)(void *, void **);
    pMFStartup fnStart = (pMFStartup)GetProcAddress(hmp, "MFStartup");
    pMFShutdown fnShut = (pMFShutdown)GetProcAddress(hmp, "MFShutdown");
    pMFCreateASFMediaSink fnAsf = (pMFCreateASFMediaSink)GetProcAddress(hmf, "MFCreateASFMediaSink");
    CHK(fnStart && fnShut && fnAsf, "MFCreateASFMediaSink export missing");
    if (!fnStart || !fnShut || !fnAsf) return;

    fnStart(0x00020070u, 0);
    for (int i = 0; i < 20; i++) g_gbs_vtbl[i] = (void *)gbs_stub;
    g_gbs_vtbl[0] = (void *)gbs_qi;
    g_gbs_vtbl[1] = (void *)gbs_addref;
    g_gbs_vtbl[2] = (void *)gbs_release;
    g_gbs_vtbl[6] = (void *)gbs_get_pos; /* GetCurrentPosition */

    void *pg = alloc_rw_page();
    CHK(pg != NULL, "VirtualAlloc asf pg failed");
    if (pg) {
        GuestByteStream bs = { g_gbs_vtbl, 1, pg, 1 };
        HRESULT hr = fnAsf(&bs, (void **)pg);
        CHK(hr == E_POINTER, "MFCreateASFMediaSink RO out hr=0x%lx", hr);
        CHK(bs.refs == 1, "MFCreateASFMediaSink leaked bs ref=%ld", bs.refs);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    fnShut();
}

/* Guest IMoniker + IUriContainer for urlmon uri_from_moniker */
static const GUID kIID_IUriContainer = { 0xa158a630, 0xed6f, 0x45fb, { 0xb9, 0x87, 0xf6, 0x86, 0x76, 0xf5, 0x77, 0x52 } };

typedef HRESULT (WINAPI *pCreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUnknown **);
typedef HRESULT (WINAPI *pCreateURLMonikerEx)(void *, LPCWSTR, IUnknown **, DWORD);

typedef struct GuestUriCont {
    void **lpVtbl;
    volatile LONG refs;
    pCreateUri fnCreateUri;
} GuestUriCont;

static HRESULT WINAPI guc_qi(GuestUriCont *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI guc_addref(GuestUriCont *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI guc_release(GuestUriCont *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI guc_get_iuri(GuestUriCont *s, IUnknown **out)
{
    return s->fnCreateUri(L"http://example.com/dir/page.html", 0, 0, out);
}
static void *g_guc_vtbl[4] = { (void *)guc_qi, (void *)guc_addref, (void *)guc_release, (void *)guc_get_iuri };

typedef struct GuestCtxMoniker {
    void **lpVtbl;
    volatile LONG refs;
    GuestUriCont *uc;
} GuestCtxMoniker;

static HRESULT WINAPI gmk_qi(GuestCtxMoniker *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &kIID_IUriContainer)) {
        guc_addref(s->uc);
        *ppv = s->uc;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG   WINAPI gmk_addref(GuestCtxMoniker *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI gmk_release(GuestCtxMoniker *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gmk_stub(GuestCtxMoniker *s) { (void)s; return E_NOTIMPL; }
static void *g_gmk_vtbl[23];

static void test_urlmon_com01(void)
{
    HMODULE hur = LoadLibraryA("urlmon.dll");
    CHK(hur != NULL, "LoadLibrary urlmon failed");
    if (!hur) return;
    pCreateUri fnUri = (pCreateUri)GetProcAddress(hur, "CreateUri");
    pCreateURLMonikerEx fnMk = (pCreateURLMonikerEx)GetProcAddress(hur, "CreateURLMonikerEx");
    CHK(fnUri && fnMk, "urlmon exports missing");
    if (!fnUri || !fnMk) return;

    for (int i = 0; i < 23; i++) g_gmk_vtbl[i] = (void *)gmk_stub;
    g_gmk_vtbl[0] = (void *)gmk_qi;
    g_gmk_vtbl[1] = (void *)gmk_addref;
    g_gmk_vtbl[2] = (void *)gmk_release;

    GuestUriCont uc = { g_guc_vtbl, 1, fnUri };
    GuestCtxMoniker mk = { g_gmk_vtbl, 1, &uc };
    IUnknown *out_mk = NULL;
    HRESULT hr = fnMk(&mk, L"sub.html", &out_mk, 1 /* URL_MK_UNIFORM */);
    CHK(SUCCEEDED(hr) && out_mk != NULL, "CreateURLMonikerEx hr=0x%lx out=%p", hr, out_mk);
    if (out_mk) IUnknown_Release(out_mk);
    CHK(uc.refs == 1 && mk.refs == 1, "urlmon guest refs uc=%ld mk=%ld", uc.refs, mk.refs);
}

/* ================================================================
 * 3. H53-COM-02: p4_satellites MimeMessagePartsImpl
 * ================================================================ */

typedef struct IMimeEnumParts_t IMimeEnumParts_t;
typedef struct IMimeEnumParts_vtbl {
    HRESULT (WINAPI *QueryInterface)(IMimeEnumParts_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeEnumParts_t *);
    ULONG   (WINAPI *Release)(IMimeEnumParts_t *);
    HRESULT (WINAPI *Next)(IMimeEnumParts_t *, ULONG, IUnknown **, ULONG *);
    HRESULT (WINAPI *Skip)(IMimeEnumParts_t *, ULONG);
    HRESULT (WINAPI *Reset)(IMimeEnumParts_t *);
    HRESULT (WINAPI *Clone)(IMimeEnumParts_t *, IMimeEnumParts_t **);
    HRESULT (WINAPI *Count)(IMimeEnumParts_t *, ULONG *);
} IMimeEnumParts_vtbl;
struct IMimeEnumParts_t { const IMimeEnumParts_vtbl *lpVtbl; };

typedef struct IMimeParts_t IMimeParts_t;
typedef struct IMimeParts_vtbl {
    HRESULT (WINAPI *QueryInterface)(IMimeParts_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeParts_t *);
    ULONG   (WINAPI *Release)(IMimeParts_t *);
    HRESULT (WINAPI *CombineParts)(IMimeParts_t *, void **);
    HRESULT (WINAPI *AddPart)(IMimeParts_t *, void *);
    HRESULT (WINAPI *SetMaxParts)(IMimeParts_t *, ULONG);
    HRESULT (WINAPI *CountParts)(IMimeParts_t *, ULONG *);
    HRESULT (WINAPI *EnumParts)(IMimeParts_t *, void **);
} IMimeParts_vtbl;
struct IMimeParts_t { const IMimeParts_vtbl *lpVtbl; };

typedef struct MimeStressCtx {
    IMimeParts_t *parts;
    volatile LONG stop;
    volatile LONG ops;
} MimeStressCtx;

static DWORD WINAPI mime_reader_proc(void *arg)
{
    MimeStressCtx *c = (MimeStressCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IUnknown *comb = NULL;
        if (SUCCEEDED(c->parts->lpVtbl->CombineParts(c->parts, (void **)&comb)) && comb) {
            IUnknown_Release(comb);
        }
        IMimeEnumParts_t *en = NULL;
        if (SUCCEEDED(c->parts->lpVtbl->EnumParts(c->parts, (void **)&en)) && en) {
            IUnknown *arr[4] = {0};
            ULONG got = 0;
            en->lpVtbl->Next(en, 4, arr, &got);
            for (ULONG i = 0; i < got; i++) if (arr[i]) IUnknown_Release(arr[i]);
            en->lpVtbl->Release(en);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_p4_satellites_com02(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHK(hic != NULL, "LoadLibrary inetcomm failed");
    if (!hic) return;
    typedef HRESULT (WINAPI *pMimeOleCreateMessageParts)(void **);
    pMimeOleCreateMessageParts fnCreate = (pMimeOleCreateMessageParts)GetProcAddress(hic, "MimeOleCreateMessageParts");
    CHK(fnCreate != NULL, "MimeOleCreateMessageParts missing");
    if (!fnCreate) return;

    void *pg = alloc_rw_page();
    CHK(pg != NULL, "VirtualAlloc mime pg failed");
    if (!pg) return;

    IMimeParts_t *mp = NULL;
    HRESULT hr = fnCreate((void **)&mp);
    CHK(SUCCEEDED(hr) && mp != NULL, "MimeOleCreateMessageParts hr=0x%lx", hr);
    if (!mp) { VirtualFree(pg, 0, MEM_RELEASE); return; }

    GuardUnk p0 = { &g_gunk_vtbl, 1, pg, 0, 0 };
    GuardUnk p1 = { &g_gunk_vtbl, 1, pg, 0, 0 };
    GuardUnk p2 = { &g_gunk_vtbl, 1, pg, 0, 0 };
    CHK(SUCCEEDED(mp->lpVtbl->AddPart(mp, &p0)), "AddPart p0");
    CHK(SUCCEEDED(mp->lpVtbl->AddPart(mp, &p1)), "AddPart p1");
    CHK(SUCCEEDED(mp->lpVtbl->AddPart(mp, &p2)), "AddPart p2");
    CHK(p0.refs == 2 && p1.refs == 2 && p2.refs == 2, "AddPart refs %ld/%ld/%ld", p0.refs, p1.refs, p2.refs);

    /* CombineParts normal + RO *out rollback */
    IUnknown *comb = NULL;
    hr = mp->lpVtbl->CombineParts(mp, (void **)&comb);
    CHK(SUCCEEDED(hr) && comb == (IUnknown *)&p0 && p0.refs == 3, "CombineParts ok hr=0x%lx refs=%ld", hr, p0.refs);
    if (comb) IUnknown_Release(comb);
    CHK(p0.refs == 2, "CombineParts release refs=%ld", p0.refs);

    p0.flip_ro_on_addref = 1;
    hr = mp->lpVtbl->CombineParts(mp, (void **)pg);
    CHK(hr == E_INVALIDARG && p0.refs == 2, "CombineParts RO hr=0x%lx refs=%ld", hr, p0.refs);
    set_page_rw(pg);

    /* EnumParts, Count, Next, Clone, Reset, Skip */
    IMimeEnumParts_t *en = NULL;
    hr = mp->lpVtbl->EnumParts(mp, (void **)&en);
    CHK(SUCCEEDED(hr) && en != NULL, "EnumParts hr=0x%lx", hr);
    if (en) {
        ULONG cnt = 0;
        CHK(SUCCEEDED(en->lpVtbl->Count(en, &cnt)) && cnt == 3, "EnumParts Count=%lu", cnt);
        IMimeEnumParts_t *cl = NULL;
        CHK(SUCCEEDED(en->lpVtbl->Clone(en, &cl)) && cl != NULL, "EnumParts Clone");
        IUnknown *arr[3] = {0};
        ULONG got = 0;
        CHK(en->lpVtbl->Next(en, 3, arr, &got) == S_OK && got == 3, "EnumParts Next got=%lu", got);
        for (ULONG i = 0; i < got; i++) IUnknown_Release(arr[i]);
        CHK(en->lpVtbl->Reset(en) == S_OK && en->lpVtbl->Skip(en, 2) == S_OK, "Reset/Skip");
        if (cl) cl->lpVtbl->Release(cl);
        en->lpVtbl->Release(en);
    }

    /* Concurrent CombineParts + EnumParts + AddPart stress */
    MimeStressCtx sc = { mp, 0, 0 };
    HANDLE t1 = CreateThread(NULL, 0, mime_reader_proc, &sc, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, mime_reader_proc, &sc, 0, NULL);
    for (int i = 0; i < 40; i++) mp->lpVtbl->AddPart(mp, &p1);
    Sleep(25);
    InterlockedExchange(&sc.stop, 1);
    if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
    if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
    CHK(sc.ops > 0, "mime concurrent ops=%ld", sc.ops);

    /* Chained-SEH destroy: p2 throws SEH on Release; p0 and p1 must still be released */
    p2.raise_on_release = 1;
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        mp->lpVtbl->Release(mp);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHK(caught == 1, "expected SEH from MimeMessagePartsImpl::destroy");
    CHK(p0.refs == 1 && p1.refs == 1 && p2.refs == 1,
        "MimeMessagePartsImpl::destroy leaked refs p0=%ld p1=%ld p2=%ld", p0.refs, p1.refs, p2.refs);

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ================================================================
 * 4. H53-COM-04: opcservices find_origin_uri CombinePartUri guard
 * ================================================================ */

static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

static void test_opcservices_com04(void)
{
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance OpcFactory hr=0x%lx", hr);
    if (!fac) return;

    void **fv = (void **)fac->lpVtbl;
    /* IOpcFactory slots: 3=CreatePackageRootUri, 4=CreatePartUri, 6=CreatePackage, 9=CreateDigitalSignatureManager */
    typedef HRESULT (WINAPI *pCreatePartUri)(void *, LPCWSTR, IUnknown **);
    typedef HRESULT (WINAPI *pCreatePackage)(void *, IUnknown **);
    typedef HRESULT (WINAPI *pCreateDSM)(void *, IUnknown *, IUnknown **);
    IUnknown *pkg = NULL, *dsm = NULL, *origin_uri = NULL;
    hr = ((pCreatePackage)fv[6])(fac, &pkg);
    CHK(SUCCEEDED(hr) && pkg != NULL, "CreatePackage hr=0x%lx", hr);
    if (pkg) {
        /* Add a signature origin relationship on package root so find_origin_uri runs CombinePartUri */
        typedef HRESULT (WINAPI *pGetRelSet)(void *, IUnknown **);
        IUnknown *rels = NULL;
        hr = ((pGetRelSet)((void **)pkg->lpVtbl)[4])(pkg, &rels);
        CHK(SUCCEEDED(hr) && rels != NULL, "pkg->GetRelationshipSet hr=0x%lx", hr);
        if (rels) {
            hr = ((pCreatePartUri)fv[4])(fac, L"/package/services/digital-signature/origin.psdsor", &origin_uri);
            CHK(SUCCEEDED(hr) && origin_uri != NULL, "CreatePartUri hr=0x%lx", hr);
            if (origin_uri) {
                typedef HRESULT (WINAPI *pCreateRel)(void *, LPCWSTR, LPCWSTR, IUnknown *, DWORD, IUnknown **);
                IUnknown *rel = NULL;
                static const WCHAR kOrigRel[] = L"http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";
                hr = ((pCreateRel)((void **)rels->lpVtbl)[4])(rels, L"rSigOrig", kOrigRel, origin_uri, 0, &rel);
                CHK(SUCCEEDED(hr), "CreateRelationship origin hr=0x%lx", hr);
                if (rel) IUnknown_Release(rel);
                IUnknown_Release(origin_uri);
            }
            IUnknown_Release(rels);
        }
        hr = ((pCreateDSM)fv[9])(fac, pkg, &dsm);
        CHK(SUCCEEDED(hr) && dsm != NULL, "CreateDigitalSignatureManager hr=0x%lx", hr);
        if (dsm) {
            typedef HRESULT (WINAPI *pGetOrigin)(void *, IUnknown **);
            IUnknown *found = NULL;
            hr = ((pGetOrigin)((void **)dsm->lpVtbl)[3])(dsm, &found);
            CHK(SUCCEEDED(hr) && found != NULL, "GetSignatureOriginPartName hr=0x%lx found=%p", hr, found);
            if (found) IUnknown_Release(found);
            IUnknown_Release(dsm);
        }
        IUnknown_Release(pkg);
    }
    IUnknown_Release(fac);
}

/* ================================================================
 * 5. H53-DLK-05: quartz Graph::schedule_run outside CallLock
 * ================================================================ */

static const GUID kCLSID_FilterGraph  = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IGraphBuilder  = { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaControl  = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter    = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct CueFilter {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG state;
    volatile LONG cue_ticks;
    volatile LONG run_calls;
} CueFilter;

static HRESULT WINAPI cf_qi(CueFilter *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IBaseFilter)) {
        InterlockedIncrement(&s->refs);
        *p = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG   WINAPI cf_addref(CueFilter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI cf_release(CueFilter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cf_get_clsid(CueFilter *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI cf_stop(CueFilter *s) { InterlockedExchange(&s->state, 0); return S_OK; }
static HRESULT WINAPI cf_pause(CueFilter *s) { InterlockedExchange(&s->state, 1); return 0x00040237 /* VFW_S_STATE_INTERMEDIATE */; }
static HRESULT WINAPI cf_run(CueFilter *s, LONGLONG t) { (void)t; InterlockedExchange(&s->state, 2); InterlockedIncrement(&s->run_calls); return S_OK; }
static HRESULT WINAPI cf_get_state(CueFilter *s, DWORD ms, DWORD *st)
{
    (void)ms;
    if (st) *st = (DWORD)InterlockedCompareExchange(&s->state, 0, 0);
    if (InterlockedDecrement(&s->cue_ticks) >= 0) return 0x00040237 /* VFW_S_STATE_INTERMEDIATE */;
    return S_OK;
}
static HRESULT WINAPI cf_set_sync(CueFilter *s, void *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI cf_get_sync(CueFilter *s, void **c) { (void)s; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI cf_enum_pins(CueFilter *s, void **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_find_pin(CueFilter *s, LPCWSTR id, void **p) { (void)s; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_qinfo(CueFilter *s, void *info) { (void)s; if (info) memset(info, 0, 256 + sizeof(void *)); return S_OK; }
static HRESULT WINAPI cf_join(CueFilter *s, void *g, LPCWSTR n) { (void)s; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI cf_vendor(CueFilter *s, WCHAR **v) { (void)s; if (v) *v = NULL; return E_NOTIMPL; }

static void *g_cf_vtbl[15] = {
    (void *)cf_qi, (void *)cf_addref, (void *)cf_release,
    (void *)cf_get_clsid,
    (void *)cf_stop, (void *)cf_pause, (void *)cf_run, (void *)cf_get_state,
    (void *)cf_set_sync, (void *)cf_get_sync,
    (void *)cf_enum_pins, (void *)cf_find_pin, (void *)cf_qinfo, (void *)cf_join, (void *)cf_vendor
};

static void test_quartz_dlk05(void)
{
    IUnknown *gb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IGraphBuilder, (void **)&gb);
    CHK(SUCCEEDED(hr) && gb != NULL, "CoCreateInstance FilterGraph hr=0x%lx", hr);
    if (!gb) return;

    CueFilter flt = { g_cf_vtbl, 1, 0, 2, 0 };
    typedef HRESULT (WINAPI *pAddFilter)(void *, void *, LPCWSTR);
    hr = ((pAddFilter)((void **)gb->lpVtbl)[3])(gb, &flt, L"CueFlt");
    CHK(SUCCEEDED(hr), "AddFilter hr=0x%lx", hr);

    IUnknown *mc = NULL;
    hr = IUnknown_QueryInterface(gb, &kIID_IMediaControl, (void **)&mc);
    CHK(SUCCEEDED(hr) && mc != NULL, "QI IMediaControl hr=0x%lx", hr);
    if (mc) {
        /* IMediaControl inherits IDispatch (slots 0..6), slot 7=Run, 8=Pause, 9=Stop */
        typedef HRESULT (WINAPI *pMcNoArg)(void *);
        hr = ((pMcNoArg)((void **)mc->lpVtbl)[7])(mc);
        CHK(SUCCEEDED(hr), "IMediaControl::Run hr=0x%lx", hr);
        for (int i = 0; i < 40 && !InterlockedCompareExchange(&flt.run_calls, 0, 0); i++)
            Sleep(10);
        CHK(flt.run_calls >= 1, "async worker did not run cueing filter (run_calls=%ld)", flt.run_calls);
        hr = ((pMcNoArg)((void **)mc->lpVtbl)[9])(mc);
        CHK(SUCCEEDED(hr), "IMediaControl::Stop hr=0x%lx", hr);
        IUnknown_Release(mc);
    }
    IUnknown_Release(gb);
    CHK(flt.refs == 1, "CueFilter refs=%ld", flt.refs);
}

/* ================================================================
 * 6. H53-DLK-08: mmio open/read/close & retired drain
 * ================================================================ */

static void test_mmio_dlk08(void)
{
    HMODULE hwm = LoadLibraryA("winmm.dll");
    CHK(hwm != NULL, "LoadLibrary winmm failed");
    if (!hwm) return;
    typedef HMMIO   (WINAPI *pMmioOpenA)(LPSTR, LPMMIOINFO, DWORD);
    typedef LONG    (WINAPI *pMmioRead)(HMMIO, HPSTR, LONG);
    typedef MMRESULT(WINAPI *pMmioClose)(HMMIO, UINT);
    pMmioOpenA fnOpen = (pMmioOpenA)GetProcAddress(hwm, "mmioOpenA");
    pMmioRead fnRead = (pMmioRead)GetProcAddress(hwm, "mmioRead");
    pMmioClose fnClose = (pMmioClose)GetProcAddress(hwm, "mmioClose");
    CHK(fnOpen && fnRead && fnClose, "mmio exports missing");
    if (!fnOpen || !fnRead || !fnClose) return;

    char mem[64] = "TITANIA-H53-MMIO-DATA";
    for (int i = 0; i < 8; i++) {
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.pchBuffer = mem;
        mi.cchBuffer = sizeof(mem);
        HMMIO hm = fnOpen(NULL, &mi, MMIO_READ);
        CHK(hm != NULL, "mmioOpenA mem failed iter=%d", i);
        if (hm) {
            char out[32] = {0};
            LONG n = fnRead(hm, out, 21);
            CHK(n == 21 && memcmp(out, mem, 21) == 0, "mmioRead n=%ld", n);
            CHK(fnClose(hm, 0) == 0, "mmioClose failed");
        }
    }
}

/* ================================================================
 * 7. H53-DLK-06 + H53-DLK-03: tt_completing::wait & CallRefs term
 * ================================================================ */

typedef struct PipeWaitCtx {
    HANDLE hp;
    HANDLE started;
} PipeWaitCtx;

static DWORD WINAPI pipe_ov_read_proc(void *arg)
{
    PipeWaitCtx *c = (PipeWaitCtx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    char buf[64];
    DWORD nr = 0;
    BOOL ok = ReadFile(c->hp, buf, sizeof(buf), &nr, &ov);
    DWORD err = ok ? 0 : GetLastError();
    SetEvent(c->started);
    if (!ok && err == ERROR_IO_PENDING)
        WaitForSingleObject(ov.hEvent, 5000);
    CloseHandle(ov.hEvent);
    return 0;
}

static void test_completing_and_callrefs_term(void)
{
    for (int iter = 0; iter < 4; iter++) {
        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h53_comp_%lu_%d", (unsigned long)GetCurrentProcessId(), iter);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed (%lu)", GetLastError());
        if (srv == INVALID_HANDLE_VALUE) break;
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov));
        cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ConnectNamedPipe(srv, &cov);
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe failed (%lu)", GetLastError());
        WaitForSingleObject(cov.hEvent, 2000);
        CloseHandle(cov.hEvent);

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        PipeWaitCtx ctx = { cli, ev };
        HANDLE th = CreateThread(NULL, 0, pipe_ov_read_proc, &ctx, 0, NULL);
        CHK(th != NULL, "CreateThread pipe_ov_read failed");
        WaitForSingleObject(ev, 2000);
        Sleep(10);
        CHK(CancelIoEx(cli, NULL) || GetLastError() == ERROR_NOT_FOUND, "CancelIoEx err=%lu", GetLastError());
        if (iter & 1) {
            CHK(TerminateThread(th, 11), "TerminateThread pipe waiter");
        }
        CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join pipe thread iter=%d", iter);
        CloseHandle(th);
        CloseHandle(ev);
        CloseHandle(cli);
        CloseHandle(srv);
    }
}

int main(void)
{
    CHK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");
    PVOID veh = AddVectoredExceptionHandler(1, h53_veh);
    CHK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_shell_undo_manager();
    test_mfformat_com01();
    test_mf_ext_asf_com01();
    test_urlmon_com01();
    test_p4_satellites_com02();
    test_opcservices_com04();
    test_quartz_dlk05();
    test_mmio_dlk08();
    test_completing_and_callrefs_term();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H53_P0_DLK1_COM1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H53_P0_DLK1_COM1_1440 OK\n");
    return 0;
}
