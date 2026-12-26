/*
 * Regression test for Hunt-14 P1B DComp & OpenGL findings:
 *   H14B-3  (P1): Non-LAA i386 host-stack pointers in DCompositionCreateDevice*,
 *                 DCompositionWaitForCompositorClock, animator_show
 *   H14B-6  (P1): hk_create_for_composition probes & single-snapshot desc
 *   H14B-7  (P1): Surface::Scroll NULL c.ctx guard + off-lock DXVK calls in Scroll & Resize
 *   H14B-8  (P1): Unprobed guest *out writes under dcomp::lock & off-lock DComp methods
 *   H14B-24 (P2): EGL dual-API (EGL_OPENGL_API <-> EGL_OPENGL_ES_API) same-display switch
 *   H14B-25 (P2): WGL pixel-format / context-attrib / dmabuf probes & NaN/Inf fa rejection
 *   H14B-26 (P2): RBO gen/delete bounds & probe guards (glGenRenderbuffers / glDeleteRenderbuffers)
 *   H14B-27 (P2): dcomp_vtable_ok NX check on AddRef/Release + tt::AppCall on guest COM calls
 *   H14B-28 (P2): glDebugMessageCallback* tt_code_callable & tt::AppCall
 *   H14B-29 (P2): wglCreateContextAttribsARB bitmap-DC setup & 24-bpp DIB writeback
 *   H14B-36 (P2): non-throwing new in dcomp_xform.inc (verified via transform/group creation)
 *   H14B-37 (P3): gone_dcs ERROR_TRANSFORM_NOT_SUPPORTED preservation & wglShareLists
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

/* ---- Dual-arch SEH helper for testing UnwindUndo in Surface::Scroll / Resize ---- */
struct h14_seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int h14_seh_call(void (*fn)(void *), void *arg, struct h14_seh_node *n);
extern char h14_seh_land[];
__asm__(
    ".text\n.globl h14_seh_call\n.def h14_seh_call; .scl 2; .type 32; .endef\n.seh_proc h14_seh_call\nh14_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h14_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h14_seh_land\nh14_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h14_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct h14_seh_node *n = *(struct h14_seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, h14_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h14_seh_frame {
    struct h14_seh_frame *prev;
    void *handler;
    struct h14_seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h14_seh_handler(
    EXCEPTION_RECORD *r, struct h14_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h14_seh_call(void (*fn)(void *), void *arg, struct h14_seh_node *n)
{
    volatile int caught = 0;
    volatile struct h14_seh_frame f;
    f.prev = (struct h14_seh_frame *)__readfsdword(0);
    f.handler = (void *)h14_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static volatile LONG g_fails = 0;
static const char *volatile g_step = "init";

#define CHECK(c) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d (%s): %s (gle=%lu)\n", __LINE__, g_step, #c, (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

#define CHECK_HR(e, want) do { \
    HRESULT hr_ = (e); \
    if (hr_ != (want)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d (%s): %s = 0x%08lx (want 0x%08lx)\n", __LINE__, g_step, #e, (unsigned long)hr_, (unsigned long)(want)); \
        fflush(stdout); \
    } \
} while (0)

static DWORD WINAPI watchdog_proc(void *ev)
{
    if (WaitForSingleObject((HANDLE)ev, 15000) == WAIT_OBJECT_0) return 0;
    printf("FAIL: timeout/deadlock in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

/* ---- GUIDs ---- */
static const GUID G_IUnknown         = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_ID3D11Device     = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_IDXGIFactory2    = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID G_IDCompDevice1    = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID G_IDCompDesktop    = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };
static const GUID G_PrivKey          = { 0x44332211, 0x6655, 0x8877, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };

#define VT(o) (*(void ***)(o))

typedef HRESULT (WINAPI *pfn_DCompCreateDev)(void *, const GUID *, void **);
typedef DWORD   (WINAPI *pfn_DCompWaitClock)(UINT, const HANDLE *, DWORD);
typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(const GUID *, void **);
typedef struct { UINT w, h, format; BOOL stereo; UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags; } SwapDesc1_;

typedef struct { UINT w, h, mips, array, format, count_s, quality_s, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { UINT left, top, front, right, bottom, back; } MockBox;

/* ---- Mock COM objects for DComp tests ---- */

/* 1. NX vtable test (H14B-27): fn0 is executable, fn1/fn2 are NX RW memory */
static volatile LONG g_nx_fn0_called = 0;
static HRESULT WINAPI nx_probe_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    InterlockedIncrement(&g_nx_fn0_called);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}

/* 2. Valid guest COM object calling Win32 APIs inside QI (H14B-27 AppCall) */
static volatile LONG g_appcall_qi_called = 0;
static HRESULT WINAPI appcall_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    InterlockedIncrement(&g_appcall_qi_called);
    DWORD tid = GetCurrentThreadId();
    void *p = HeapAlloc(GetProcessHeap(), 0, 64);
    if (p) {
        *(DWORD *)p = tid;
        HeapFree(GetProcessHeap(), 0, p);
    }
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stub_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI stub_release(void *self) { (void)self; return 1; }

/* 3. Mock ID3D11Device / Context / Texture2D for H14B-7 (NULL ctx + off-lock Scroll/Resize) */
typedef struct {
    void **vtbl;
    LONG refs;
    UINT w, h, fmt;
} MockTex;

static volatile LONG g_mtex_ar_calls = 0;
static void *g_mtex_lock_vis = NULL;
static HRESULT WINAPI mtex_qi(void *s, const GUID *g, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(g, &G_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockTex *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtex_ar(void *s)
{
    InterlockedIncrement(&g_mtex_ar_calls);
    if (g_mtex_lock_vis) {
        /* If dcomp::lock were held during AddRef, calling Visual::SetOffsetX on the same thread deadlocks */
        ((HRESULT (WINAPI *)(void *, float))VT(g_mtex_lock_vis)[4])(g_mtex_lock_vis, 7.0f);
    }
    return (ULONG)InterlockedIncrement(&((MockTex *)s)->refs);
}
static ULONG   WINAPI mtex_rl(void *s)
{
    MockTex *t = (MockTex *)s;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, t);
    return (ULONG)r;
}
static void WINAPI mtex_getdesc(void *s, MockTexDesc *d)
{
    MockTex *t = (MockTex *)s;
    memset(d, 0, sizeof(*d));
    d->w = t->w; d->h = t->h; d->format = t->fmt; d->mips = 1; d->array = 1; d->count_s = 1;
}
static void *g_mtex_vtbl[16];

static MockTex *make_mock_tex(UINT w, UINT h, UINT fmt)
{
    MockTex *t = (MockTex *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t));
    if (!t) return NULL;
    t->vtbl = g_mtex_vtbl;
    t->refs = 1;
    t->w = w; t->h = h; t->fmt = fmt;
    return t;
}

typedef struct {
    void **vtbl;
    LONG refs;
} MockCtx;

static volatile LONG g_copy_calls = 0;
static HRESULT WINAPI mctx_qi(void *s, const GUID *g, void **out) { (void)s; (void)g; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mctx_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockCtx *)s)->refs); }
static ULONG   WINAPI mctx_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockCtx *)s)->refs); }
static void    WINAPI mctx_copy_sub(void *s, void *dst, UINT ds, UINT x, UINT y, UINT z, void *src, UINT ss, const MockBox *b)
{
    (void)s; (void)dst; (void)ds; (void)x; (void)y; (void)z; (void)src; (void)ss; (void)b;
    InterlockedIncrement(&g_copy_calls);
}
static void    WINAPI mctx_clear_rtv(void *s, void *rtv, const float *col) { (void)s; (void)rtv; (void)col; }
static void *g_mctx_vtbl[64];
static MockCtx g_mock_ctx = { g_mctx_vtbl, 1 };

typedef struct {
    void **vtbl;
    LONG refs;
    int return_null_ctx;
    int raise_in_create_tex;
    void *dcomp_visual;        /* if non-NULL, CreateTexture2D spawns a thread calling Visual::SetOffsetX */
    volatile LONG lock_free_ok;
} MockD3D11;

static DWORD WINAPI lock_probe_thread(void *arg)
{
    void *vis = arg;
    /* IDCompVisual slot 4: SetOffsetX(float) takes dcomp::lock */
    HRESULT hr = ((HRESULT (WINAPI *)(void *, float))VT(vis)[4])(vis, 42.0f);
    return hr == S_OK ? 1 : 0;
}

static HRESULT WINAPI mdev_qi(void *s, const GUID *g, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(g, &G_ID3D11Device, sizeof(GUID)) == 0 || memcmp(g, &G_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockD3D11 *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdev_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D11 *)s)->refs); }
static ULONG WINAPI mdev_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D11 *)s)->refs); }
static HRESULT WINAPI mdev_create_tex2d(void *s, const MockTexDesc *d, const void *init, void **out)
{
    (void)init;
    MockD3D11 *dev = (MockD3D11 *)s;
    if (dev->raise_in_create_tex) {
        dev->raise_in_create_tex = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    if (dev->dcomp_visual) {
        HANDLE th = CreateThread(NULL, 0, lock_probe_thread, dev->dcomp_visual, 0, NULL);
        if (th) {
            DWORD wr = WaitForSingleObject(th, 500);
            DWORD ec = 0;
            if (wr == WAIT_OBJECT_0 && GetExitCodeThread(th, &ec) && ec == 1)
                InterlockedIncrement(&dev->lock_free_ok);
            CloseHandle(th);
        }
    }
    MockTex *t = make_mock_tex(d->w, d->h, d->format);
    if (!t) return E_OUTOFMEMORY;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI mdev_create_rtv(void *s, void *res, const void *desc, void **out)
{
    (void)s; (void)res; (void)desc;
    if (out) *out = NULL;
    return E_FAIL;
}
static void WINAPI mdev_get_ctx(void *s, void **out)
{
    MockD3D11 *dev = (MockD3D11 *)s;
    if (dev->return_null_ctx) {
        *out = NULL;
    } else {
        InterlockedIncrement(&g_mock_ctx.refs);
        *out = &g_mock_ctx;
    }
}
static void *g_mdev_vtbl[64];

static void init_mock_vtbls(void)
{
    g_mtex_vtbl[0] = (void *)mtex_qi;
    g_mtex_vtbl[1] = (void *)mtex_ar;
    g_mtex_vtbl[2] = (void *)mtex_rl;
    g_mtex_vtbl[10] = (void *)mtex_getdesc;

    g_mctx_vtbl[0] = (void *)mctx_qi;
    g_mctx_vtbl[1] = (void *)mctx_ar;
    g_mctx_vtbl[2] = (void *)mctx_rl;
    g_mctx_vtbl[46] = (void *)mctx_copy_sub;
    g_mctx_vtbl[50] = (void *)mctx_clear_rtv;

    g_mdev_vtbl[0] = (void *)mdev_qi;
    g_mdev_vtbl[1] = (void *)mdev_ar;
    g_mdev_vtbl[2] = (void *)mdev_rl;
    g_mdev_vtbl[5] = (void *)mdev_create_tex2d;
    g_mdev_vtbl[9] = (void *)mdev_create_rtv;
    g_mdev_vtbl[40] = (void *)mdev_get_ctx;
}

static void call_scroll_cb(void *vsurf)
{
    ((HRESULT (WINAPI *)(void *, const RECT *, const RECT *, int, int))VT(vsurf)[7])(vsurf, NULL, NULL, 2, 2);
}
static void call_resize_cb(void *vsurf)
{
    ((HRESULT (WINAPI *)(void *, UINT, UINT))VT(vsurf)[8])(vsurf, 48, 48);
}

/* ---- DComp tests (H14B-3, H14B-7, H14B-8, H14B-27, H14B-36) ---- */
static void test_dcomp(void *ro_page, void *noaccess_page, void *nx_page, HWND hwnd)
{
    HMODULE hDcomp = LoadLibraryA("dcomp.dll");
    CHECK(hDcomp != NULL);
    if (!hDcomp) return;

    pfn_DCompCreateDev pCreate1 = (pfn_DCompCreateDev)GetProcAddress(hDcomp, "DCompositionCreateDevice");
    pfn_DCompCreateDev pCreate2 = (pfn_DCompCreateDev)GetProcAddress(hDcomp, "DCompositionCreateDevice2");
    pfn_DCompWaitClock pWaitClock = (pfn_DCompWaitClock)GetProcAddress(hDcomp, "DCompositionWaitForCompositorClock");
    CHECK(pCreate1 && pCreate2 && pWaitClock);
    if (!pCreate1 || !pCreate2 || !pWaitClock) return;

    /* H14B-3: non-LAA i386 host-stack pointers in DCompositionCreateDevice* & WaitForCompositorClock */
    g_step = "H14B-3 DComp create & clock";
    void *dev1 = NULL, *dev2 = NULL;
    CHECK_HR(pCreate1(NULL, &G_IDCompDevice1, &dev1), S_OK);
    CHECK(dev1 != NULL);
    CHECK_HR(pCreate2(NULL, &G_IDCompDesktop, &dev2), S_OK);
    CHECK(dev2 != NULL);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    DWORD wr = pWaitClock(1, &ev, 10);
    /* Must NOT be STATUS_ACCESS_VIOLATION (0xC0000005); should be 1 (clock tick) or WAIT_TIMEOUT (0x102) */
    CHECK(wr == 1 || wr == WAIT_TIMEOUT);
    DWORD wr0 = pWaitClock(0, NULL, 15);
    CHECK(wr0 == 0 || wr0 == WAIT_TIMEOUT);
    CloseHandle(ev);

    /* H14B-27: dcomp_vtable_ok must reject NX fn1/fn2 BEFORE calling fn0 */
    g_step = "H14B-27 NX vtable & AppCall";
    void *nx_vtbl[3] = { (void *)nx_probe_qi, nx_page, nx_page };
    void *nx_obj_mem = &nx_vtbl[0];
    void *tmp_dev = NULL;
    g_nx_fn0_called = 0;
    CHECK_HR(pCreate1(&nx_obj_mem, &G_IDCompDevice1, &tmp_dev), E_INVALIDARG);
    CHECK(g_nx_fn0_called == 0);
    if (dev2) {
        void *sf = NULL;
        /* IDCompDesktopDevice slot 7: CreateSurfaceFactory */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void *, void **))VT(dev2)[7])(dev2, &nx_obj_mem, &sf), E_INVALIDARG);
        CHECK(g_nx_fn0_called == 0);
    }

    /* Valid guest COM object calling Win32 APIs inside QI (tt::AppCall) */
    void *ac_vtbl[3] = { (void *)appcall_qi, (void *)stub_addref, (void *)stub_release };
    void *ac_obj_mem = &ac_vtbl[0];
    g_appcall_qi_called = 0;
    CHECK_HR(pCreate1(&ac_obj_mem, &G_IDCompDevice1, &tmp_dev), E_INVALIDARG);
    CHECK(g_appcall_qi_called == 1);

    /* H14B-8: unprobed guest *out writes under dcomp::lock & off-lock */
    if (dev1 && dev2) {
        g_step = "H14B-8 unprobed *out";
        /* Under dcomp::lock in golden: CreateVisual (slot 7), CreateRectangleClip (slot 24), CreateTargetForHwnd (slot 6) */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[7])(dev1, (void **)ro_page), E_INVALIDARG);
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[24])(dev1, (void **)ro_page), E_INVALIDARG);
        CHECK_HR(((HRESULT (WINAPI *)(void *, HWND, BOOL, void **))VT(dev1)[6])(dev1, hwnd, FALSE, (void **)ro_page), E_INVALIDARG);

        /* Off-lock methods in dcomp.cpp & dcomp_xform.inc */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void *))VT(dev1)[5])(dev1, ro_page), E_INVALIDARG);                   /* GetFrameStatistics */
        CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, void **))VT(dev1)[8])(dev1, 16, 16, 87, 1, (void **)ro_page), E_INVALIDARG); /* CreateSurface */
        CHECK_HR(((HRESULT (WINAPI *)(void *, HWND, void **))VT(dev1)[11])(dev1, NULL, (void **)ro_page), E_INVALIDARG); /* CreateSurfaceFromHwnd (nimpl) */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[12])(dev1, (void **)ro_page), E_INVALIDARG);         /* CreateTranslateTransform */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[23])(dev1, (void **)ro_page), E_INVALIDARG);         /* CreateEffectGroup */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[25])(dev1, (void **)ro_page), E_INVALIDARG);         /* CreateAnimation */
        CHECK_HR(((HRESULT (WINAPI *)(void *, BOOL *))VT(dev1)[26])(dev1, (BOOL *)ro_page), E_INVALIDARG);           /* CheckDeviceState */
        CHECK_HR(((HRESULT (WINAPI *)(void *, void *, void **))VT(dev2)[7])(dev2, &ac_obj_mem, (void **)ro_page), E_INVALIDARG); /* CreateSurfaceFactory */

        /* Verify valid creation still works (H14B-36 non-throwing new paths) */
        void *anim = NULL, *eg = NULL, *xf = NULL, *grp = NULL;
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[25])(dev1, &anim), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[23])(dev1, &eg), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dev1)[12])(dev1, &xf), S_OK);
        CHECK(anim && eg && xf);
        if (xf) {
            CHECK_HR(((HRESULT (WINAPI *)(void *, void **, UINT, void **))VT(dev1)[17])(dev1, &xf, 1, &grp), S_OK);
            CHECK(grp != NULL);
        }
        if (grp) ((ULONG (WINAPI *)(void *))VT(grp)[2])(grp);
        if (xf) ((ULONG (WINAPI *)(void *))VT(xf)[2])(xf);
        if (eg) ((ULONG (WINAPI *)(void *))VT(eg)[2])(eg);
        if (anim) ((ULONG (WINAPI *)(void *))VT(anim)[2])(anim);
    }

    /* H14B-7: Surface::Scroll NULL c.ctx crash + off-lock DXVK calls in Scroll & Resize */
    g_step = "H14B-7 Surface Scroll/Resize";
    MockD3D11 mdev = { g_mdev_vtbl, 1, 1, 0, NULL, 0 };
    void *d3d_comp = NULL;
    CHECK_HR(pCreate1(&mdev, &G_IDCompDevice1, &d3d_comp), S_OK);
    if (d3d_comp) {
        void *vsurf = NULL, *vis = NULL;
        /* IDCompDevice1 slot 9: CreateVirtualSurface */
        CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, void **))VT(d3d_comp)[9])(d3d_comp, 16, 16, 87, 1, &vsurf), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(d3d_comp)[7])(d3d_comp, &vis), S_OK);
        if (vsurf && vis) {
            /* 1) return_null_ctx == 1 -> Scroll must fail cleanly, NOT crash dereferencing NULL c.ctx */
            HRESULT hr_null = ((HRESULT (WINAPI *)(void *, const RECT *, const RECT *, int, int))VT(vsurf)[7])(vsurf, NULL, NULL, 2, 2);
            CHECK(FAILED(hr_null));

            /* 2) return_null_ctx == 0 + lock probe in CreateTexture2D & MockTex::AddRef -> Scroll & Resize must NOT hold dcomp::lock */
            mdev.return_null_ctx = 0;
            mdev.dcomp_visual = vis;
            g_mtex_lock_vis = vis;
            g_mtex_ar_calls = 0;
            mdev.lock_free_ok = 0;
            g_copy_calls = 0;
            CHECK_HR(((HRESULT (WINAPI *)(void *, const RECT *, const RECT *, int, int))VT(vsurf)[7])(vsurf, NULL, NULL, 2, 2), S_OK);
            CHECK(mdev.lock_free_ok == 1);
            CHECK(g_copy_calls == 2);
            CHECK(g_mtex_ar_calls == 0);

            mdev.lock_free_ok = 0;
            /* IDCompVirtualSurface slot 8: Resize */
            CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT))VT(vsurf)[8])(vsurf, 32, 32), S_OK);
            CHECK(mdev.lock_free_ok == 1);
            CHECK(g_mtex_ar_calls == 0);
            g_mtex_lock_vis = NULL;
            mdev.dcomp_visual = NULL;

            /* 3) SEH unwind inside CreateTexture2D during Scroll & Resize must clear busy via UnwindUndo */
            struct h14_seh_node sn = { 0, 0 };
            mdev.raise_in_create_tex = 1;
            h14_seh_call(call_scroll_cb, vsurf, &sn);
            CHECK(sn.caught == 1 && sn.code == 0xE0001440u);
            /* Surface must NOT be wedged: Scroll, Resize, and BeginDraw/EndDraw must all succeed */
            CHECK_HR(((HRESULT (WINAPI *)(void *, const RECT *, const RECT *, int, int))VT(vsurf)[7])(vsurf, NULL, NULL, 1, 1), S_OK);

            sn.caught = 0; sn.code = 0;
            mdev.raise_in_create_tex = 1;
            h14_seh_call(call_resize_cb, vsurf, &sn);
            CHECK(sn.caught == 1 && sn.code == 0xE0001440u);
            CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT))VT(vsurf)[8])(vsurf, 24, 24), S_OK);

            void *bdraw_tex = NULL;
            POINT bdraw_off = { -1, -1 };
            CHECK_HR(((HRESULT (WINAPI *)(void *, const RECT *, const GUID *, void **, POINT *))VT(vsurf)[3])(vsurf, NULL, &G_IUnknown, &bdraw_tex, &bdraw_off), S_OK);
            CHECK(bdraw_tex != NULL && bdraw_off.x == 0 && bdraw_off.y == 0);
            if (bdraw_tex) ((ULONG (WINAPI *)(void *))VT(bdraw_tex)[2])(bdraw_tex);
            CHECK_HR(((HRESULT (WINAPI *)(void *))VT(vsurf)[4])(vsurf), S_OK);
        }
        if (vis) ((ULONG (WINAPI *)(void *))VT(vis)[2])(vis);
        if (vsurf) ((ULONG (WINAPI *)(void *))VT(vsurf)[2])(vsurf);
        ((ULONG (WINAPI *)(void *))VT(d3d_comp)[2])(d3d_comp);
    }

    /* H14B-6 + H14B-8/27 SwapChain: hk_create_for_composition probes & SwapChain methods */
    g_step = "H14B-6/8/27 SwapChain & hk_create_for_composition";
    HMODULE hDxgi = GetModuleHandleA("dxgi.dll");
    if (!hDxgi) hDxgi = LoadLibraryA("dxgi.dll");
    if (hDxgi) {
        pfn_CreateDXGIFactory1 pFac = (pfn_CreateDXGIFactory1)GetProcAddress(hDxgi, "CreateDXGIFactory1");
        void *fac = NULL;
        if (pFac && pFac(&G_IDXGIFactory2, &fac) == S_OK && fac) {
            typedef HRESULT (WINAPI *pfn_CreateComp)(void *, void *, const SwapDesc1_ *, void *, void **);
            pfn_CreateComp pComp = (pfn_CreateComp)VT(fac)[24];
            SwapDesc1_ sd;
            memset(&sd, 0, sizeof(sd));
            sd.w = 16; sd.h = 16; sd.format = 87; sd.count_s = 1; sd.buffers = 2;
            sd.scaling = 0; sd.effect = 4 /* FLIP_DISCARD */; sd.alpha = 1; sd.flags = 0x40;

            void *sc = NULL;
            const HRESULT DXGI_INV = (HRESULT)0x887A0001;
            CHECK_HR(pComp(fac, &mdev, &sd, NULL, (void **)ro_page), DXGI_INV);
            CHECK_HR(pComp(fac, &mdev, (const SwapDesc1_ *)noaccess_page, NULL, &sc), DXGI_INV);
            g_nx_fn0_called = 0;
            CHECK_HR(pComp(fac, &nx_obj_mem, &sd, NULL, &sc), DXGI_INV);
            CHECK(g_nx_fn0_called == 0);
            CHECK_HR(pComp(fac, &mdev, &sd, &nx_obj_mem, &sc), DXGI_INV);

            CHECK_HR(pComp(fac, &mdev, &sd, NULL, &sc), S_OK);
            CHECK(sc != NULL);
            if (sc) {
                /* SwapChain vtable slots: 3 SetPrivData, 4 SetPrivDataIface, 5 GetPrivData, 6 GetParent, 7 GetDevice,
                 * 9 GetBuffer, 11 GetFullscreenState, 15 GetContainingOutput, 16 GetFrameStatistics,
                 * 17 GetLastPresentCount, 20 GetHwnd, 21 GetCoreWindow, 24 GetRestrictToOutput,
                 * 28 GetRotation, 32 GetMaximumFrameLatency */
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(sc)[6])(sc, &G_IUnknown, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(sc)[7])(sc, &G_IUnknown, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))VT(sc)[9])(sc, 0, &G_IUnknown, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, BOOL *, void **))VT(sc)[11])(sc, (BOOL *)ro_page, NULL), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(sc)[15])(sc, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, void *))VT(sc)[16])(sc, ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, UINT *))VT(sc)[17])(sc, (UINT *)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, HWND *))VT(sc)[20])(sc, (HWND *)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(sc)[21])(sc, &G_IUnknown, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(sc)[24])(sc, (void **)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, UINT *))VT(sc)[28])(sc, (UINT *)ro_page), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, UINT *))VT(sc)[32])(sc, (UINT *)ro_page), E_INVALIDARG);

                /* H14B-27: SwapChain::SetPrivateDataInterface rejects NX AddRef/Release; GetPrivateData probes d */
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, void *))VT(sc)[4])(sc, &G_PrivKey, &nx_obj_mem), E_INVALIDARG);
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, void *))VT(sc)[4])(sc, &G_PrivKey, &ac_obj_mem), S_OK);
                UINT pdsz = sizeof(void *);
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, UINT *, void *))VT(sc)[5])(sc, &G_PrivKey, &pdsz, ro_page), E_INVALIDARG);
                void *got_u = NULL;
                pdsz = sizeof(void *);
                CHECK_HR(((HRESULT (WINAPI *)(void *, const GUID *, UINT *, void *))VT(sc)[5])(sc, &G_PrivKey, &pdsz, &got_u), S_OK);
                CHECK(got_u == &ac_obj_mem);

                ((ULONG (WINAPI *)(void *))VT(sc)[2])(sc);
            }
            ((ULONG (WINAPI *)(void *))VT(fac)[2])(fac);
        }
    }

    if (dev2) ((ULONG (WINAPI *)(void *))VT(dev2)[2])(dev2);
    if (dev1) ((ULONG (WINAPI *)(void *))VT(dev1)[2])(dev1);
}

/* ---- OpenGL / WGL tests (H14B-24, 25, 26, 28, 29, 37) ---- */
typedef HGLRC (WINAPI *pfn_wglCreateContextAttribsARB)(HDC, HGLRC, const int *);
typedef BOOL  (WINAPI *pfn_wglChoosePixelFormatARB)(HDC, const int *, const float *, UINT, int *, UINT *);
typedef void  (WINAPI *pfn_glGenRenderbuffers)(GLsizei, GLuint *);
typedef void  (WINAPI *pfn_glDeleteRenderbuffers)(GLsizei, const GLuint *);
typedef void  (WINAPI *pfn_GLDEBUGPROC)(GLenum, GLenum, GLuint, GLenum, GLsizei, const char *, const void *);
typedef void  (WINAPI *pfn_glDebugMessageCallback)(pfn_GLDEBUGPROC, const void *);
typedef void  (WINAPI *pfn_glDebugMessageInsert)(GLenum, GLenum, GLuint, GLenum, GLsizei, const char *);
typedef BOOL  (WINAPI *pfn_wglWineExportDmaBufWINE)(unsigned, unsigned, void *, int *);
typedef UINT  (WINAPI *pfn_wglWineHwndDmaBufGetCapsWINE)(HWND, void *, void *, UINT, UINT *);

#define WGL_CONTEXT_MAJOR_VERSION_ARB    0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB    0x2092
#define WGL_CONTEXT_FLAGS_ARB            0x2094
#define WGL_CONTEXT_DEBUG_BIT_ARB        0x0001
#define WGL_CONTEXT_PROFILE_MASK_ARB     0x9126
#define WGL_CONTEXT_COMPATIBILITY_BIT    0x0002
#define WGL_CONTEXT_ES2_PROFILE_BIT_EXT  0x0004

#define GL_DEBUG_OUTPUT_SYNCHRONOUS_     0x8242
#define GL_DEBUG_SOURCE_APPLICATION_     0x824A
#define GL_DEBUG_TYPE_OTHER_             0x8251
#define GL_DEBUG_SEVERITY_NOTIFICATION_  0x826B

typedef struct {
    HDC dc;
    HGLRC ctx;
    BOOL ok;
    DWORD gle;
} DualApiArg;

static DWORD WINAPI dual_api_worker(void *p)
{
    DualApiArg *a = (DualApiArg *)p;
    SetLastError(0);
    a->ok = wglMakeCurrent(a->dc, a->ctx);
    a->gle = GetLastError();
    if (a->ok) wglMakeCurrent(NULL, NULL);
    return 0;
}

static volatile LONG g_dbg_cb_hits = 0;
static void WINAPI valid_debug_cb(GLenum src, GLenum type, GLuint id, GLenum sev, GLsizei len, const char *msg, const void *user)
{
    (void)src; (void)type; (void)id; (void)sev; (void)len; (void)msg;
    if (user == (const void *)(uintptr_t)0x12345678u) {
        /* Exercise Win32 API calls inside debug callback (H14B-28 tt::AppCall) */
        void *p = HeapAlloc(GetProcessHeap(), 0, 32);
        if (p) {
            *(DWORD *)p = GetCurrentThreadId();
            HeapFree(GetProcessHeap(), 0, p);
        }
        InterlockedIncrement(&g_dbg_cb_hits);
    }
}

static HWND make_win(const char *cls)
{
    return CreateWindowExA(0, cls, "h14b", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
}

static void test_opengl(void *ro_page, void *noaccess_page, void *nx_page, const char *cls)
{
    g_step = "GL setup";
    HWND w1 = make_win(cls);
    HWND w2 = make_win(cls);
    CHECK(w1 && w2);
    if (!w1 || !w2) return;

    HDC dc1 = GetDC(w1);
    HDC dc2 = GetDC(w2);
    CHECK(dc1 && dc2);

    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;

    int pf1 = ChoosePixelFormat(dc1, &pfd);
    CHECK(pf1 > 0);
    CHECK(SetPixelFormat(dc1, pf1, &pfd));
    CHECK(SetPixelFormat(dc2, pf1, &pfd));

    HGLRC ctx1 = wglCreateContext(dc1);
    CHECK(ctx1 != NULL);
    CHECK(wglMakeCurrent(dc1, ctx1));

    pfn_wglCreateContextAttribsARB pCreateAttribs = (pfn_wglCreateContextAttribsARB)wglGetProcAddress("wglCreateContextAttribsARB");
    pfn_wglChoosePixelFormatARB pChooseARB = (pfn_wglChoosePixelFormatARB)wglGetProcAddress("wglChoosePixelFormatARB");
    pfn_glGenRenderbuffers pGenRBO = (pfn_glGenRenderbuffers)wglGetProcAddress("glGenRenderbuffers");
    pfn_glDeleteRenderbuffers pDelRBO = (pfn_glDeleteRenderbuffers)wglGetProcAddress("glDeleteRenderbuffers");
    pfn_glDebugMessageCallback pDbgCb = (pfn_glDebugMessageCallback)wglGetProcAddress("glDebugMessageCallback");
    pfn_glDebugMessageInsert pDbgIns = (pfn_glDebugMessageInsert)wglGetProcAddress("glDebugMessageInsert");
    CHECK(pCreateAttribs && pChooseARB && pGenRBO && pDelRBO);

    /* H14B-25: WGL pixel-format / context-attrib / dmabuf probes & NaN/Inf fa */
    g_step = "H14B-25 WGL probes";
    CHECK(DescribePixelFormat(dc1, 1, sizeof(pfd), (PIXELFORMATDESCRIPTOR *)ro_page) == 0);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ChoosePixelFormat(dc1, (const PIXELFORMATDESCRIPTOR *)noaccess_page) == 0);
    if (pChooseARB) {
        int out_pf = 0;
        UINT cnt = 0;
        CHECK(!pChooseARB(dc1, (const int *)noaccess_page, NULL, 1, &out_pf, &cnt));
        CHECK(!pChooseARB(dc1, NULL, NULL, 1, &out_pf, (UINT *)ro_page));
        CHECK(!pChooseARB(dc1, NULL, NULL, 1, (int *)ro_page, &cnt));

        union { uint32_t u; float f; } nan_u, inf_u;
        nan_u.u = 0x7FC00000u;
        inf_u.u = 0x7F800000u;
        float bad_fa_nan[4] = { 0x2014 /* WGL_COLOR_BITS_ARB */, nan_u.f, 0.0f, 0.0f };
        float bad_fa_inf[4] = { 0x2014, inf_u.f, 0.0f, 0.0f };
        CHECK(!pChooseARB(dc1, NULL, bad_fa_nan, 1, &out_pf, &cnt));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!pChooseARB(dc1, NULL, bad_fa_inf, 1, &out_pf, &cnt));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }
    if (pCreateAttribs) {
        CHECK(pCreateAttribs(dc1, NULL, (const int *)noaccess_page) == NULL);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }
    HMODULE hGL = GetModuleHandleA("opengl32.dll");
    if (hGL) {
        pfn_wglWineExportDmaBufWINE pExport = (pfn_wglWineExportDmaBufWINE)GetProcAddress(hGL, "wglWineExportDmaBufWINE");
        pfn_wglWineHwndDmaBufGetCapsWINE pCaps = (pfn_wglWineHwndDmaBufGetCapsWINE)GetProcAddress(hGL, "wglWineHwndDmaBufGetCapsWINE");
        if (pExport) {
            int dmabuf_fd = -2;
            CHECK(!pExport(1, 0x0DE1, ro_page, &dmabuf_fd));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(!pExport(1, 0x0DE1, &dmabuf_fd, (int *)ro_page));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        }
        if (pCaps) {
            CHECK(pCaps(w1, ro_page, NULL, 0, NULL) == 0);
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(pCaps(w1, NULL, NULL, 0, (UINT *)ro_page) == 0);
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        }
    }

    /* H14B-26: RBO gen/delete bounds & probe guards */
    if (pGenRBO && pDelRBO) {
        g_step = "H14B-26 RBO gen/delete probes";
        while (glGetError() != GL_NO_ERROR) {}
        pGenRBO(1, (GLuint *)ro_page);
        CHECK(glGetError() == GL_INVALID_VALUE);

        GLuint tmp_id = 0;
        pGenRBO(0x200000, &tmp_id);
        CHECK(glGetError() == GL_OUT_OF_MEMORY);

        pDelRBO(1, (const GLuint *)noaccess_page);
        CHECK(glGetError() == GL_INVALID_VALUE);

        pDelRBO(0x200000, &tmp_id);
        CHECK(glGetError() == GL_INVALID_VALUE);

        /* Valid gen + delete still works */
        GLuint rbo = 0;
        pGenRBO(1, &rbo);
        CHECK(glGetError() == GL_NO_ERROR && rbo != 0);
        pDelRBO(1, &rbo);
        CHECK(glGetError() == GL_NO_ERROR);
    }

    /* H14B-28: glDebugMessageCallback tt_code_callable & tt::AppCall */
    if (pDbgCb && pDbgIns) {
        g_step = "H14B-28 glDebugMessageCallback";
        int dbg_attrs[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
            WGL_CONTEXT_MINOR_VERSION_ARB, 2,
            WGL_CONTEXT_FLAGS_ARB, WGL_CONTEXT_DEBUG_BIT_ARB,
            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_COMPATIBILITY_BIT,
            0
        };
        HGLRC dctx = pCreateAttribs ? pCreateAttribs(dc1, NULL, dbg_attrs) : NULL;
        if (dctx && wglMakeCurrent(dc1, dctx)) {
            glEnable(GL_DEBUG_OUTPUT_SYNCHRONOUS_);
            while (glGetError() != GL_NO_ERROR) {}
            /* NX callback must be rejected with GL_INVALID_VALUE */
            pDbgCb((pfn_GLDEBUGPROC)nx_page, NULL);
            CHECK(glGetError() == GL_INVALID_VALUE);
            pDbgIns(GL_DEBUG_SOURCE_APPLICATION_, GL_DEBUG_TYPE_OTHER_, 1, GL_DEBUG_SEVERITY_NOTIFICATION_, -1, "nx_ignored");

            /* Valid callback making Win32 API calls inside tt::AppCall */
            g_dbg_cb_hits = 0;
            pDbgCb(valid_debug_cb, (const void *)(uintptr_t)0x12345678u);
            CHECK(glGetError() == GL_NO_ERROR);
            pDbgIns(GL_DEBUG_SOURCE_APPLICATION_, GL_DEBUG_TYPE_OTHER_, 2, GL_DEBUG_SEVERITY_NOTIFICATION_, -1, "hello_dbg");
            CHECK(g_dbg_cb_hits >= 1);
            pDbgCb(NULL, NULL);
            wglMakeCurrent(dc1, ctx1);
        }
        if (dctx) wglDeleteContext(dctx);
    }

    /* H14B-24: EGL dual-API (EGL_OPENGL_API -> EGL_OPENGL_ES_API) same-display switch */
    if (pCreateAttribs) {
        g_step = "H14B-24 EGL dual-API switch";
        int es_attrs[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 2,
            WGL_CONTEXT_MINOR_VERSION_ARB, 0,
            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_ES2_PROFILE_BIT_EXT,
            0
        };
        HGLRC es_ctx = pCreateAttribs(dc1, NULL, es_attrs);
        CHECK(es_ctx != NULL);
        if (es_ctx) {
            /* Main thread has desktop GL ctx1 current; switch directly to ES2 ctx on same display */
            CHECK(wglMakeCurrent(dc1, es_ctx));
            /* Worker thread binds desktop GL ctx1 on dc2: fails with EGL_BAD_ACCESS if ctx1 leaked bound in EGL */
            DualApiArg arg = { dc2, ctx1, FALSE, 0 };
            HANDLE th = CreateThread(NULL, 0, dual_api_worker, &arg, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0);
                CloseHandle(th);
            }
            CHECK(arg.ok == TRUE);
            CHECK(wglMakeCurrent(NULL, NULL));
            wglDeleteContext(es_ctx);
        }
    }

    /* H14B-37: wglShareLists & gone_dcs ERROR_TRANSFORM_NOT_SUPPORTED (2004) */
    g_step = "H14B-37 wglShareLists & gone_dcs";
    {
        HGLRC sctx = wglCreateContext(dc1);
        CHECK(sctx != NULL);
        if (sctx) {
            CHECK(wglShareLists(ctx1, sctx) == TRUE);
            wglDeleteContext(sctx);
        }
        HWND w3 = make_win(cls);
        CHECK(w3 != NULL);
        if (w3) {
            HDC dc3 = GetDC(w3);
            CHECK(dc3 != NULL);
            CHECK(SetPixelFormat(dc3, pf1, &pfd));
            DestroyWindow(w3);
            SetLastError(0);
            CHECK(!wglMakeCurrent(dc3, ctx1));
            CHECK(GetLastError() == 2004 /* ERROR_TRANSFORM_NOT_SUPPORTED */);
        }
    }

    /* H14B-29: wglCreateContextAttribsARB bitmap-DC setup & 24-bpp DIB writeback */
    if (pCreateAttribs) {
        g_step = "H14B-29 attribs bitmap DC & 24bpp DIB";
        HDC mdc = CreateCompatibleDC(NULL);
        CHECK(mdc != NULL);
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16; /* top-down */
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 24;
        bmi.bmiHeader.biCompression = BI_RGB;
        uint8_t *bits = NULL;
        HBITMAP hbmp = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        CHECK(hbmp != NULL && bits != NULL);
        if (hbmp && bits) {
            HGDIOBJ old_b = SelectObject(mdc, hbmp);
            PIXELFORMATDESCRIPTOR bpfd;
            memset(&bpfd, 0, sizeof(bpfd));
            bpfd.nSize = sizeof(bpfd);
            bpfd.nVersion = 1;
            bpfd.dwFlags = PFD_DRAW_TO_BITMAP | PFD_SUPPORT_OPENGL;
            bpfd.iPixelType = PFD_TYPE_RGBA;
            bpfd.cColorBits = 24;
            int bpf = ChoosePixelFormat(mdc, &bpfd);
            CHECK(bpf > 0);
            CHECK(SetPixelFormat(mdc, bpf, &bpfd));

            int battrs[] = {
                WGL_CONTEXT_MAJOR_VERSION_ARB, 2,
                WGL_CONTEXT_MINOR_VERSION_ARB, 1,
                WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_COMPATIBILITY_BIT,
                0
            };
            HGLRC bctx = pCreateAttribs(mdc, NULL, battrs);
            CHECK(bctx != NULL);
            if (bctx) {
                CHECK(wglMakeCurrent(mdc, bctx));
                glViewport(0, 0, 16, 16);
                glClearColor(0x11 / 255.0f, 0x55 / 255.0f, 0xAA / 255.0f, 1.0f);
                glClear(GL_COLOR_BUFFER_BIT);
                glFinish();

                /* 24-bpp DIB row stride = align4(16 * 3) = 48 bytes; check pixel 0 and rightmost pixel 15 */
                int bad_px = 0;
                for (int y = 0; y < 16; y++) {
                    const uint8_t *row = bits + y * 48;
                    for (int x = 0; x < 16; x++) {
                        int b = row[x * 3 + 0];
                        int g = row[x * 3 + 1];
                        int r = row[x * 3 + 2];
                        if (abs(b - 0xAA) > 2 || abs(g - 0x55) > 2 || abs(r - 0x11) > 2) bad_px++;
                    }
                }
                CHECK(bad_px == 0);
                wglMakeCurrent(NULL, NULL);
                wglDeleteContext(bctx);
            }
            SelectObject(mdc, old_b);
            DeleteObject(hbmp);
        }
        DeleteDC(mdc);
    }

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(ctx1);
    ReleaseDC(w2, dc2);
    ReleaseDC(w1, dc1);
    DestroyWindow(w2);
    DestroyWindow(w1);
}

int main(void)
{
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done_ev, 0, NULL);

    init_mock_vtbls();

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && noaccess_page && nx_page);
    if (!ro_page || !noaccess_page || !nx_page) return 2;

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H14BDCompGLCls";
    RegisterClassA(&wc);
    HWND hw = make_win(wc.lpszClassName);
    CHECK(hw != NULL);

    test_dcomp(ro_page, noaccess_page, nx_page, hw);
    test_opengl(ro_page, noaccess_page, nx_page, wc.lpszClassName);

    DestroyWindow(hw);
    VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(noaccess_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    SetEvent(done_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done_ev);

    if (g_fails == 0) {
        printf("TEST_H14B_DCOMPGL_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H14B_DCOMPGL_1440 FAILED (%ld)\n", (long)g_fails);
    fflush(stdout);
    return 1;
}
