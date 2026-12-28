/*
 * Focused regression tests for Bug Hunt 28 WSI/GFX/2D/UI fixes (w1440-h28-wsi-gfx-ui):
 *   1. P0: WIC Palette::InitializeFromBitmap & InitializeFromPalette reentrant Release() + SEH unwind.
 *   2. P1 #2: D3DKMT adapter open/enum bad out-ptr / concurrent PAGE_READONLY rollback without leaking handles.
 *   3. P1 #3: GDI GetGlyphOutlineW bad/huge buffer guard & GDI+ GdipDrawLines smoke.
 *   4. P1 #4 + P2 #2: DirectWrite TextAnalyzer GetGlyphs/GetGlyphPlacements SEH unwind + sa/glyph_props TOCTOU.
 *   5. P1 #5: TreeView/ListView/MDI SEH unwind safety across guest callbacks.
 *   6. P2 #3: NtUserGetIconInfo local snapshot (no guest info TOCTOU re-read for bpp).
 *   7. P2 #4: Removed artificial caps (TreeView >4096 visible horizontal scroll, >32-deep topmost owner chain,
 *             SetWindowCompositionAttribute payload >64 KB).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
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

#define EXC_H28_TEST 0xE0002801u

/* ---- Dual-arch real SEH unwind helper (RtlUnwindEx / RtlUnwind) ---- */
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
 * 1. P0: WIC Palette::InitializeFromBitmap & InitializeFromPalette SelfPin + SEH
 * ============================================================================ */
static const GUID T_CLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID T_IID_IWICImagingFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID T_GUID_BGRA32             = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };

typedef struct { INT X, Y, Width, Height; } T_WICRect;
typedef struct T_IWICPalette T_IWICPalette;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWICPalette *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IWICPalette *);
    ULONG   (WINAPI *Release)(T_IWICPalette *);
    HRESULT (WINAPI *InitializePredefined)(T_IWICPalette *, DWORD, BOOL);
    HRESULT (WINAPI *InitializeCustom)(T_IWICPalette *, const uint32_t *, UINT);
    HRESULT (WINAPI *InitializeFromBitmap)(T_IWICPalette *, void *, UINT, BOOL);
    HRESULT (WINAPI *InitializeFromPalette)(T_IWICPalette *, T_IWICPalette *);
    HRESULT (WINAPI *GetType)(T_IWICPalette *, DWORD *);
    HRESULT (WINAPI *GetColorCount)(T_IWICPalette *, UINT *);
    HRESULT (WINAPI *GetColors)(T_IWICPalette *, UINT, uint32_t *, UINT *);
    HRESULT (WINAPI *IsBlackWhite)(T_IWICPalette *, BOOL *);
    HRESULT (WINAPI *IsGrayscale)(T_IWICPalette *, BOOL *);
    HRESULT (WINAPI *HasAlpha)(T_IWICPalette *, BOOL *);
} T_IWICPaletteVtbl;
struct T_IWICPalette { const T_IWICPaletteVtbl *lpVtbl; };

typedef struct T_IWICFactory T_IWICFactory;
typedef struct {
    void *pad[9];
    HRESULT (WINAPI *CreatePalette)(T_IWICFactory *, T_IWICPalette **);
} T_IWICFactoryVtbl;
struct T_IWICFactory { const T_IWICFactoryVtbl *lpVtbl; };

typedef struct MockBitmapSrc MockBitmapSrc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockBitmapSrc *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(MockBitmapSrc *);
    ULONG   (WINAPI *Release)(MockBitmapSrc *);
    HRESULT (WINAPI *GetSize)(MockBitmapSrc *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(MockBitmapSrc *, GUID *);
    HRESULT (WINAPI *GetResolution)(MockBitmapSrc *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(MockBitmapSrc *, T_IWICPalette *);
    HRESULT (WINAPI *CopyPixels)(MockBitmapSrc *, const T_WICRect *, UINT, UINT, BYTE *);
} MockBitmapSrcVtbl;
struct MockBitmapSrc {
    const MockBitmapSrcVtbl *lpVtbl;
    T_IWICPalette *target_pal;
    int release_in_copy;
    int throw_in_copy;
    int saw_copy;
};

static HRESULT WINAPI mb_qi(MockBitmapSrc *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb_addref(MockBitmapSrc *self) { (void)self; return 1; }
static ULONG WINAPI mb_release(MockBitmapSrc *self) { (void)self; return 1; }
static HRESULT WINAPI mb_getsize(MockBitmapSrc *self, UINT *w, UINT *h) { (void)self; *w = 4; *h = 4; return S_OK; }
static HRESULT WINAPI mb_getfmt(MockBitmapSrc *self, GUID *g) { (void)self; *g = T_GUID_BGRA32; return S_OK; }
static HRESULT WINAPI mb_getres(MockBitmapSrc *self, double *x, double *y) { (void)self; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI mb_copypal(MockBitmapSrc *self, T_IWICPalette *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mb_copypx(MockBitmapSrc *self, const T_WICRect *rc, UINT stride, UINT size, BYTE *buf)
{
    (void)rc;
    self->saw_copy++;
    if (self->release_in_copy && self->target_pal) {
        T_IWICPalette *tp = self->target_pal;
        self->target_pal = NULL;
        tp->lpVtbl->Release(tp); /* drops caller's last ref; SelfPin must keep palette alive */
    }
    if (self->throw_in_copy) RaiseException(EXC_H28_TEST, 0, 0, NULL);
    for (UINT y = 0; y < 4 && (y + 1) * stride <= size; y++) {
        uint32_t *row = (uint32_t *)(buf + y * stride);
        for (UINT x = 0; x < 4; x++) row[x] = 0xFF102030u + (y * 16u + x) * 0x010101u;
    }
    return S_OK;
}
static const MockBitmapSrcVtbl g_mb_vtbl = { mb_qi, mb_addref, mb_release, mb_getsize, mb_getfmt, mb_getres, mb_copypal, mb_copypx };

typedef struct MockSrcPal MockSrcPal;
struct MockSrcPal {
    const T_IWICPaletteVtbl *lpVtbl;
    T_IWICPalette *target_pal;
    int saw_getcolors;
};
static HRESULT WINAPI mp_qi(T_IWICPalette *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mp_addref(T_IWICPalette *self) { (void)self; return 1; }
static ULONG WINAPI mp_release(T_IWICPalette *self) { (void)self; return 1; }
static HRESULT WINAPI mp_noop_predef(T_IWICPalette *self, DWORD t, BOOL tr) { (void)self; (void)t; (void)tr; return E_NOTIMPL; }
static HRESULT WINAPI mp_noop_custom(T_IWICPalette *self, const uint32_t *c, UINT n) { (void)self; (void)c; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mp_noop_bmp(T_IWICPalette *self, void *s, UINT n, BOOL tr) { (void)self; (void)s; (void)n; (void)tr; return E_NOTIMPL; }
static HRESULT WINAPI mp_noop_pal(T_IWICPalette *self, T_IWICPalette *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mp_gettype(T_IWICPalette *self, DWORD *t) { (void)self; *t = 0; return S_OK; }
static HRESULT WINAPI mp_getcnt(T_IWICPalette *self, UINT *n) { (void)self; *n = 2; return S_OK; }
static HRESULT WINAPI mp_getcolors(T_IWICPalette *self, UINT n, uint32_t *c, UINT *act)
{
    MockSrcPal *m = (MockSrcPal *)self;
    m->saw_getcolors++;
    if (m->target_pal) {
        T_IWICPalette *tp = m->target_pal;
        m->target_pal = NULL;
        tp->lpVtbl->Release(tp); /* drops caller's last ref; SelfPin must keep palette alive */
    }
    if (n >= 1) c[0] = 0xFF000000u;
    if (n >= 2) c[1] = 0xFFFFFFFFu;
    *act = n < 2 ? n : 2;
    return S_OK;
}
static HRESULT WINAPI mp_bool(T_IWICPalette *self, BOOL *b) { (void)self; *b = FALSE; return S_OK; }
static const T_IWICPaletteVtbl g_mp_vtbl = {
    mp_qi, mp_addref, mp_release, mp_noop_predef, mp_noop_custom, mp_noop_bmp, mp_noop_pal,
    mp_gettype, mp_getcnt, mp_getcolors, mp_bool, mp_bool, mp_bool
};

typedef struct { T_IWICPalette *pal; MockBitmapSrc *src; } WicSehCtx;
static void wic_seh_call(void *arg)
{
    WicSehCtx *ctx = (WicSehCtx *)arg;
    ctx->pal->lpVtbl->InitializeFromBitmap(ctx->pal, ctx->src, 4, FALSE);
}

static void test_wic_palette_selfpin_and_seh(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE wic = LoadLibraryA("windowscodecs.dll");
    CHECK(ole && wic, "load ole32/windowscodecs");
    if (!ole || !wic) return;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *cocreate_t)(const GUID *, void *, DWORD, const GUID *, void **);
    coinit_t pInit = (coinit_t)GetProcAddress(ole, "CoInitializeEx");
    couninit_t pUninit = (couninit_t)GetProcAddress(ole, "CoUninitialize");
    cocreate_t pCreate = (cocreate_t)GetProcAddress(ole, "CoCreateInstance");
    if (!pInit || !pUninit || !pCreate) { CHECK(0, "ole32 procs missing"); return; }

    HRESULT ihr = pInit(NULL, 0);
    T_IWICFactory *fac = NULL;
    HRESULT hr = pCreate(&T_CLSID_WICImagingFactory, NULL, 1 /* CLSCTX_INPROC_SERVER */, &T_IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) { if (SUCCEEDED(ihr)) pUninit(); return; }

    /* 1a. InitializeFromBitmap: guest CopyPixels drops last ref to target palette */
    T_IWICPalette *pal1 = NULL;
    hr = fac->lpVtbl->CreatePalette(fac, &pal1);
    CHECK(SUCCEEDED(hr) && pal1 != NULL, "CreatePalette #1");
    if (pal1) {
        MockBitmapSrc src = { &g_mb_vtbl, pal1, 1, 0, 0 };
        hr = pal1->lpVtbl->InitializeFromBitmap(pal1, &src, 4, FALSE);
        CHECK(hr == S_OK && src.saw_copy == 1 && src.target_pal == NULL,
              "InitializeFromBitmap survived reentrant Release (hr=0x%lx saw=%d)", (unsigned long)hr, src.saw_copy);
        /* pal1 was released inside CopyPixels and destroyed by SelfPin's ~SelfPin(); do not Release again */
    }

    /* 1b. InitializeFromPalette: guest GetColors drops last ref to target palette */
    T_IWICPalette *pal2 = NULL;
    hr = fac->lpVtbl->CreatePalette(fac, &pal2);
    CHECK(SUCCEEDED(hr) && pal2 != NULL, "CreatePalette #2");
    if (pal2) {
        MockSrcPal mpal = { &g_mp_vtbl, pal2, 0 };
        hr = pal2->lpVtbl->InitializeFromPalette(pal2, (T_IWICPalette *)&mpal);
        CHECK(hr == S_OK && mpal.saw_getcolors == 1 && mpal.target_pal == NULL,
              "InitializeFromPalette survived reentrant Release (hr=0x%lx saw=%d)", (unsigned long)hr, mpal.saw_getcolors);
    }

    /* 1c. InitializeFromBitmap SEH unwind cleans up wic_buf px and SelfPin */
    T_IWICPalette *pal3 = NULL;
    hr = fac->lpVtbl->CreatePalette(fac, &pal3);
    CHECK(SUCCEEDED(hr) && pal3 != NULL, "CreatePalette #3");
    if (pal3) {
        MockBitmapSrc src = { &g_mb_vtbl, NULL, 0, 1, 0 };
        WicSehCtx ctx = { pal3, &src };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(wic_seh_call, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H28_TEST && src.saw_copy == 1,
              "WIC InitializeFromBitmap SEH unwind (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
        /* Refcount must be back to 1 after SelfPin unwind -> Release returns 0 */
        ULONG rem = pal3->lpVtbl->Release(pal3);
        CHECK(rem == 0, "WIC palette refcount after SEH unwind (rem=%lu)", (unsigned long)rem);
    }

    ((T_IWICPalette *)fac)->lpVtbl->Release((T_IWICPalette *)fac);
    if (SUCCEEDED(ihr)) pUninit();
}

/* ============================================================================
 * 2. P1 #2: D3DKMT adapter open/enum bad out-ptr & concurrent PAGE_READONLY rollback
 * ============================================================================ */
typedef LONG NTSTATUS;
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPrecisePresentRegionsPreferred; } T_KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; T_KMT_ADAPTERINFO Adapters[16]; } T_KMT_ENUMADAPTERS;
typedef struct { ULONG NumAdapters; T_KMT_ADAPTERINFO *pAdapters; } T_KMT_ENUMADAPTERS2;
typedef struct { uint64_t Filter; ULONG NumAdapters; T_KMT_ADAPTERINFO *pAdapters; } T_KMT_ENUMADAPTERS3;
typedef struct { LUID AdapterLuid; UINT hAdapter; } T_KMT_OPENADAPTERFROMLUID;
typedef struct { UINT hAdapter; } T_KMT_CLOSEADAPTER;

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} ProtectFlipCtx;

static DWORD WINAPI protect_flip_thread(void *arg)
{
    ProtectFlipCtx *c = (ProtectFlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&c->flips);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_d3dkmt_adapter_rollback(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!gdi) return;
    typedef NTSTATUS (WINAPI *kmt_fn_t)(void *);
    kmt_fn_t pEnum1 = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn_t pEnum2 = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn_t pEnum3 = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTEnumAdapters3");
    kmt_fn_t pOpenLuid = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTOpenAdapterFromLuid");
    kmt_fn_t pClose = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    CHECK(pEnum1 && pEnum2 && pEnum3 && pOpenLuid && pClose, "D3DKMT adapter exports present");
    if (!pEnum1 || !pEnum2 || !pEnum3 || !pOpenLuid || !pClose) return;

    /* Baseline valid EnumAdapters2 + CloseAdapter */
    T_KMT_ADAPTERINFO infos[34];
    memset(infos, 0, sizeof infos);
    T_KMT_ENUMADAPTERS2 e2 = { 34, infos };
    NTSTATUS st = pEnum2(&e2);
    CHECK(st == 0 && e2.NumAdapters >= 1, "baseline D3DKMTEnumAdapters2 st=0x%lx n=%lu", (unsigned long)st, (unsigned long)e2.NumAdapters);
    LUID luid0 = infos[0].AdapterLuid;
    for (ULONG i = 0; i < e2.NumAdapters; i++) {
        T_KMT_CLOSEADAPTER ca = { infos[i].hAdapter };
        CHECK(pClose(&ca) == 0, "close baseline adapter %lu", (unsigned long)i);
    }

    /* Read-only output buffer rejected cleanly without crashing */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc D3DKMT test page");
    if (!page) return;
    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &oldp);
    CHECK(pEnum1(page) != 0, "D3DKMTEnumAdapters rejects PAGE_READONLY");
    CHECK(pEnum2(page) != 0, "D3DKMTEnumAdapters2 rejects PAGE_READONLY");
    CHECK(pEnum3(page) != 0, "D3DKMTEnumAdapters3 rejects PAGE_READONLY");
    CHECK(pOpenLuid(page) != 0, "D3DKMTOpenAdapterFromLuid rejects PAGE_READONLY");

    /* Concurrent VirtualProtect flip race against D3DKMTOpenAdapterFromLuid & D3DKMTEnumAdapters3.
     * Pre-populate input fields while exclusively RW so guest code only reads `page` during the race. */
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    T_KMT_OPENADAPTERFROMLUID *ol = (T_KMT_OPENADAPTERFROMLUID *)page;
    ol->AdapterLuid = luid0;
    ol->hAdapter = 0;
    T_KMT_ADAPTERINFO *infos_race = (T_KMT_ADAPTERINFO *)((char *)page + 64);
    ProtectFlipCtx fctx = { page, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, protect_flip_thread, &fctx, 0, NULL);
    CHECK(th != NULL, "spawn VirtualProtect race thread");
    if (th) {
        int ok_opens = 0, fail_opens = 0;
        for (int iter = 0; iter < 400; iter++) {
            NTSTATUS ost = pOpenLuid(ol);
            if (ost == 0) {
                UINT h = ol->hAdapter;
                T_KMT_CLOSEADAPTER ca = { h };
                if (h) pClose(&ca);
                ok_opens++;
            } else {
                fail_opens++;
            }
            /* Also race EnumAdapters3 with pAdapters on the flipping page */
            T_KMT_ENUMADAPTERS3 e3;
            e3.Filter = 0;
            e3.NumAdapters = 34;
            e3.pAdapters = infos_race;
            NTSTATUS est = pEnum3(&e3);
            if (est == 0) {
                for (ULONG i = 0; i < e3.NumAdapters && i < 34; i++) {
                    T_KMT_CLOSEADAPTER ca = { infos_race[i].hAdapter };
                    if (ca.hAdapter) pClose(&ca);
                }
            }
        }
        InterlockedExchange(&fctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ok_opens + fail_opens == 400, "D3DKMT concurrent VirtualProtect race completed safely");
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 3. P1 #3: GDI GetGlyphOutlineW unmapped/RO buffer guard
 * ============================================================================ */
static void test_gdi_glyph_outline_guard(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;
    HFONT f = CreateFontW(-32, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Sans");
    HGDIOBJ old = SelectObject(dc, f);
    GLYPHMETRICS gm;
    MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    memset(&gm, 0, sizeof gm);
    DWORD need = GetGlyphOutlineW(dc, L'A', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat);
    CHECK(need != GDI_ERROR && need > 0, "GetGlyphOutlineW size query need=%lu", (unsigned long)need);
    /* Passing an unmapped pointer with huge cbBuffer must return GDI_ERROR, not abort/crash */
    DWORD r = GetGlyphOutlineW(dc, L'A', GGO_GRAY8_BITMAP, &gm, 0x7FFFFFFFu, (void *)(uintptr_t)0x10000, &mat);
    CHECK(r == GDI_ERROR, "GetGlyphOutlineW rejects unmapped buffer (r=0x%lx)", (unsigned long)r);
    SelectObject(dc, old);
    if (f) DeleteObject(f);
    DeleteDC(dc);
}

/* ============================================================================
 * 4. P1 #4 + P2 #2: DirectWrite TextAnalyzer SEH unwind & sa/glyph_props TOCTOU
 * ============================================================================ */
static const GUID T_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
typedef struct { UINT16 script; UINT32 shapes; } T_DW_SCRIPT_ANALYSIS;
typedef struct { UINT16 bits; } T_DW_TEXT_PROPS;
typedef struct { UINT16 bits; } T_DW_GLYPH_PROPS;
typedef struct { FLOAT advanceOffset; FLOAT ascenderOffset; } T_DW_GLYPH_OFFSET;
typedef struct { UINT16 designUnitsPerEm, ascent, descent; INT16 lineGap; UINT16 capHeight, xHeight; INT16 underlinePosition; UINT16 underlineThickness; INT16 strikethroughPosition; UINT16 strikethroughThickness; } T_DW_FONT_METRICS;
typedef struct { INT32 leftSideBearing; UINT32 advanceWidth; INT32 rightSideBearing; INT32 topSideBearing; UINT32 advanceHeight; INT32 bottomSideBearing; INT32 verticalOriginY; } T_DW_GLYPH_METRICS;

typedef struct T_IDWriteTextAnalyzer T_IDWriteTextAnalyzer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDWriteTextAnalyzer *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IDWriteTextAnalyzer *);
    ULONG   (WINAPI *Release)(T_IDWriteTextAnalyzer *);
    void *analyze_pad[4];
    HRESULT (WINAPI *GetGlyphs)(T_IDWriteTextAnalyzer *, const WCHAR *, UINT32, void *, BOOL, BOOL,
        const T_DW_SCRIPT_ANALYSIS *, const WCHAR *, void *, const void **, const UINT32 *, UINT32,
        UINT32, UINT16 *, T_DW_TEXT_PROPS *, UINT16 *, T_DW_GLYPH_PROPS *, UINT32 *);
    HRESULT (WINAPI *GetGlyphPlacements)(T_IDWriteTextAnalyzer *, const WCHAR *, const UINT16 *, T_DW_TEXT_PROPS *,
        UINT32, const UINT16 *, const T_DW_GLYPH_PROPS *, UINT32, void *, FLOAT, BOOL, BOOL,
        const T_DW_SCRIPT_ANALYSIS *, const WCHAR *, const void **, const UINT32 *, UINT32,
        FLOAT *, T_DW_GLYPH_OFFSET *);
} T_IDWriteTextAnalyzerVtbl;
struct T_IDWriteTextAnalyzer { const T_IDWriteTextAnalyzerVtbl *lpVtbl; };

typedef struct T_IDWriteFactory T_IDWriteFactory;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDWriteFactory *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(T_IDWriteFactory *);
    ULONG   (WINAPI *Release)(T_IDWriteFactory *);
    void *pad[18];
    HRESULT (WINAPI *CreateTextAnalyzer)(T_IDWriteFactory *, T_IDWriteTextAnalyzer **);
} T_IDWriteFactoryVtbl;
struct T_IDWriteFactory { const T_IDWriteFactoryVtbl *lpVtbl; };

typedef struct MockFontFace MockFontFace;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockFontFace *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(MockFontFace *);
    ULONG   (WINAPI *Release)(MockFontFace *);
    int     (WINAPI *GetType)(MockFontFace *);
    HRESULT (WINAPI *GetFiles)(MockFontFace *, UINT32 *, void **);
    UINT32  (WINAPI *GetIndex)(MockFontFace *);
    int     (WINAPI *GetSimulations)(MockFontFace *);
    BOOL    (WINAPI *IsSymbolFont)(MockFontFace *);
    void    (WINAPI *GetMetrics)(MockFontFace *, T_DW_FONT_METRICS *);
    UINT16  (WINAPI *GetGlyphCount)(MockFontFace *);
    HRESULT (WINAPI *GetDesignGlyphMetrics)(MockFontFace *, const UINT16 *, UINT32, T_DW_GLYPH_METRICS *, BOOL);
    HRESULT (WINAPI *GetGlyphIndices)(MockFontFace *, const UINT32 *, UINT32, UINT16 *);
    HRESULT (WINAPI *TryGetFontTable)(MockFontFace *, UINT32, const void **, UINT32 *, void **, BOOL *);
    void    (WINAPI *ReleaseFontTable)(MockFontFace *, void *);
    void *tail_pad[4];
} MockFontFaceVtbl;
struct MockFontFace {
    const MockFontFaceVtbl *lpVtbl;
    int throw_in_glyphs;
    int throw_in_metrics;
    void *unmap_in_callback;
    int saw_cb;
};

static HRESULT WINAPI mf_qi(MockFontFace *s, const GUID *iid, void **o) { (void)s; (void)iid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mf_addref(MockFontFace *s) { (void)s; return 1; }
static ULONG WINAPI mf_release(MockFontFace *s) { (void)s; return 1; }
static int WINAPI mf_gettype(MockFontFace *s) { (void)s; return 0; }
static HRESULT WINAPI mf_getfiles(MockFontFace *s, UINT32 *n, void **f) { (void)s; (void)f; if (n) *n = 0; return S_OK; }
static UINT32 WINAPI mf_getidx(MockFontFace *s) { (void)s; return 0; }
static int WINAPI mf_getsim(MockFontFace *s) { (void)s; return 0; }
static BOOL WINAPI mf_issym(MockFontFace *s) { (void)s; return FALSE; }
static void WINAPI mf_getmetrics(MockFontFace *s, T_DW_FONT_METRICS *m)
{
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
    if (s->unmap_in_callback) {
        VirtualFree(s->unmap_in_callback, 0, MEM_RELEASE);
        s->unmap_in_callback = NULL;
    }
    s->saw_cb++;
}
static UINT16 WINAPI mf_getcnt(MockFontFace *s) { (void)s; return 256; }
static HRESULT WINAPI mf_getdgm(MockFontFace *s, const UINT16 *g, UINT32 n, T_DW_GLYPH_METRICS *m, BOOL sw)
{
    (void)g; (void)sw;
    s->saw_cb++;
    if (s->throw_in_metrics) RaiseException(EXC_H28_TEST, 0, 0, NULL);
    for (UINT32 i = 0; i < n; i++) {
        memset(&m[i], 0, sizeof m[i]);
        m[i].advanceWidth = 500;
        m[i].advanceHeight = 1000;
    }
    return S_OK;
}
static HRESULT WINAPI mf_getgi(MockFontFace *s, const UINT32 *cps, UINT32 n, UINT16 *out)
{
    s->saw_cb++;
    if (s->throw_in_glyphs) RaiseException(EXC_H28_TEST, 0, 0, NULL);
    if (s->unmap_in_callback) {
        VirtualFree(s->unmap_in_callback, 0, MEM_RELEASE);
        s->unmap_in_callback = NULL;
    }
    for (UINT32 i = 0; i < n; i++) out[i] = (UINT16)(cps[i] & 0xFF);
    return S_OK;
}
static HRESULT WINAPI mf_trytbl(MockFontFace *s, UINT32 tag, const void **d, UINT32 *sz, void **ctx, BOOL *ex)
{ (void)s; (void)tag; *d = NULL; *sz = 0; *ctx = NULL; *ex = FALSE; return S_OK; }
static void WINAPI mf_reltbl(MockFontFace *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT WINAPI mf_dummy(void) { return E_NOTIMPL; }
static const MockFontFaceVtbl g_mf_vtbl = {
    mf_qi, mf_addref, mf_release, mf_gettype, mf_getfiles, mf_getidx, mf_getsim, mf_issym,
    mf_getmetrics, mf_getcnt, mf_getdgm, mf_getgi, mf_trytbl, mf_reltbl,
    { (void *)mf_dummy, (void *)mf_dummy, (void *)mf_dummy, (void *)mf_dummy }
};

typedef struct {
    T_IDWriteTextAnalyzer *ta;
    MockFontFace *face;
    int do_place;
} DwSehCtx;

static void dw_seh_call(void *arg)
{
    DwSehCtx *c = (DwSehCtx *)arg;
    static const WCHAR txt[] = L"Hello";
    T_DW_SCRIPT_ANALYSIS sa = { 25 /* Latin */, 0 };
    UINT16 clusters[8] = { 0 }, glyphs[8] = { 65, 66, 67, 68, 69 };
    T_DW_TEXT_PROPS tprops[8];
    T_DW_GLYPH_PROPS gprops[8];
    memset(tprops, 0, sizeof tprops);
    memset(gprops, 0, sizeof gprops);
    if (!c->do_place) {
        UINT32 cnt = 0;
        c->ta->lpVtbl->GetGlyphs(c->ta, txt, 5, c->face, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0, 8, clusters, tprops, glyphs, gprops, &cnt);
    } else {
        FLOAT adv[8] = { 0 };
        T_DW_GLYPH_OFFSET off[8];
        memset(off, 0, sizeof off);
        c->ta->lpVtbl->GetGlyphPlacements(c->ta, txt, clusters, tprops, 5, glyphs, gprops, 5, c->face, 16.0f, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, adv, off);
    }
}

static void test_dwrite_text_analyzer_seh_and_toctou(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll)");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(int, const GUID *, void **);
    dw_create_t pCreate = (dw_create_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory present");
    if (!pCreate) return;

    T_IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(0, &T_IID_IDWriteFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory");
    if (!fac) return;
    T_IDWriteTextAnalyzer *ta = NULL;
    hr = fac->lpVtbl->CreateTextAnalyzer(fac, &ta);
    CHECK(SUCCEEDED(hr) && ta != NULL, "CreateTextAnalyzer");
    if (!ta) { fac->lpVtbl->Release(fac); return; }

    /* 4a. GetGlyphs SEH unwind from guest IDWriteFontFace::GetGlyphIndices */
    {
        MockFontFace mf = { &g_mf_vtbl, 1, 0, NULL, 0 };
        DwSehCtx ctx = { ta, &mf, 0 };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dw_seh_call, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H28_TEST && mf.saw_cb >= 1, "DWrite GetGlyphs SEH unwind");
    }

    /* 4b. GetGlyphPlacements SEH unwind from guest IDWriteFontFace::GetDesignGlyphMetrics */
    {
        MockFontFace mf = { &g_mf_vtbl, 0, 1, NULL, 0 };
        DwSehCtx ctx = { ta, &mf, 1 };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dw_seh_call, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H28_TEST && mf.saw_cb >= 1, "DWrite GetGlyphPlacements SEH unwind");
    }

    /* 4c. GetGlyphs TOCTOU: callback unmaps `sa` mid-call; snapshotted `sa_snap` prevents AV */
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc sa page");
        if (page) {
            T_DW_SCRIPT_ANALYSIS *sa = (T_DW_SCRIPT_ANALYSIS *)page;
            sa->script = 25; sa->shapes = 0;
            MockFontFace mf = { &g_mf_vtbl, 0, 0, page, 0 };
            static const WCHAR txt[] = L"ABC";
            UINT16 clusters[8] = { 0 }, glyphs[8] = { 0 };
            T_DW_TEXT_PROPS tprops[8]; T_DW_GLYPH_PROPS gprops[8];
            UINT32 cnt = 0;
            hr = ta->lpVtbl->GetGlyphs(ta, txt, 3, &mf, FALSE, FALSE, sa, L"en-US", NULL, NULL, NULL, 0, 8, clusters, tprops, glyphs, gprops, &cnt);
            CHECK(hr == S_OK && cnt == 3 && mf.unmap_in_callback == NULL,
                  "DWrite GetGlyphs survived sa unmap mid-CallOut (hr=0x%lx cnt=%u)", (unsigned long)hr, (unsigned)cnt);
        }
    }

    /* 4d. GetGlyphPlacements TOCTOU: callback unmaps `sa` & `glyph_props` mid-call; snapshots prevent AV */
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc glyph_props page");
        if (page) {
            T_DW_SCRIPT_ANALYSIS *sa = (T_DW_SCRIPT_ANALYSIS *)page;
            sa->script = 25; sa->shapes = 0;
            T_DW_GLYPH_PROPS *gp = (T_DW_GLYPH_PROPS *)((char *)page + 64);
            memset(gp, 0, 3 * sizeof *gp);
            gp[1].bits = (1u << 6); /* isZeroWidthSpace = 1 (bit 6 in DWRITE_SHAPING_GLYPH_PROPERTIES) */
            MockFontFace mf = { &g_mf_vtbl, 0, 0, page, 0 };
            static const WCHAR txt[] = L"ABC";
            UINT16 clusters[3] = { 0, 1, 2 }, glyphs[3] = { 65, 66, 67 };
            T_DW_TEXT_PROPS tprops[3]; memset(tprops, 0, sizeof tprops);
            FLOAT adv[3] = { -1, -1, -1 };
            T_DW_GLYPH_OFFSET off[3]; memset(off, 0, sizeof off);
            hr = ta->lpVtbl->GetGlyphPlacements(ta, txt, clusters, tprops, 3, glyphs, gp, 3, &mf, 16.0f, FALSE, FALSE, sa, L"en-US", NULL, NULL, 0, adv, off);
            CHECK(hr == S_OK && mf.unmap_in_callback == NULL && adv[0] > 0.0f && adv[1] == 0.0f && adv[2] > 0.0f,
                  "DWrite GetGlyphPlacements survived sa+glyph_props unmap (hr=0x%lx adv=%.1f,%.1f,%.1f)",
                  (unsigned long)hr, adv[0], adv[1], adv[2]);
        }
    }

    ta->lpVtbl->Release(ta);
    fac->lpVtbl->Release(fac);
}

/* ============================================================================
 * 5. P2 #3: NtUserGetIconInfo local snapshot (no guest info TOCTOU)
 * ============================================================================ */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } T_UNICODE_STRING;
typedef struct { BOOL fIcon; DWORD xHotspot, yHotspot; HBITMAP hbmMask, hbmColor; } T_ICONINFO;

static void test_ntuser_get_icon_info(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL, "LoadLibrary(win32u.dll)");
    if (!w32u) return;
    typedef BOOL (WINAPI *nt_gii_t)(HICON, T_ICONINFO *, T_UNICODE_STRING *, T_UNICODE_STRING *, DWORD *, LONG);
    nt_gii_t pGii = (nt_gii_t)GetProcAddress(w32u, "NtUserGetIconInfo");
    CHECK(pGii != NULL, "NtUserGetIconInfo export present");
    if (!pGii) return;

    BYTE and_bits[32], xor_bits[32];
    memset(and_bits, 0, sizeof and_bits);
    memset(xor_bits, 0xFF, sizeof xor_bits);
    HICON icon = CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
    CHECK(icon != NULL, "CreateIcon");
    if (!icon) return;

    T_ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    DWORD bpp = 0;
    BOOL ok = pGii(icon, &ii, NULL, NULL, &bpp, 0);
    CHECK(ok && ii.fIcon && ii.hbmMask != NULL && bpp >= 1,
          "NtUserGetIconInfo succeeded (ok=%d mask=%p bpp=%lu)", ok, ii.hbmMask, (unsigned long)bpp);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);

    /* Read-only info must fail cleanly without leaking bitmaps */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        DWORD bpp2 = 0;
        CHECK(!pGii(icon, (T_ICONINFO *)ro, NULL, NULL, &bpp2, 0), "NtUserGetIconInfo rejects PAGE_READONLY info");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    DestroyIcon(icon);
}

/* ============================================================================
 * 6. P1 #5 + P2 #4: TreeView SEH unwind & >4096 cap removal, >32 owner chain,
 *    and SetWindowCompositionAttribute >64 KB payload
 * ============================================================================ */
static int g_tv_throw = 0;
static HWND g_watch_wpc_hwnd = NULL;
static int g_watch_wpc_hits = 0;
static LRESULT CALLBACK tv_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING && h == g_watch_wpc_hwnd) {
        g_watch_wpc_hits++;
    }
    if (m == WM_NOTIFY && lp && g_tv_throw) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm->code == TVN_GETDISPINFOW || nm->code == TVN_ITEMEXPANDINGW) {
            g_tv_throw = 0;
            RaiseException(EXC_H28_TEST, 0, 0, NULL);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void tv_seh_expand(void *arg)
{
    HWND *pair = (HWND *)arg;
    SendMessageW(pair[0], TVM_ENSUREVISIBLE, 0, (LPARAM)pair[1]);
}

static void test_ui_caps_and_seh(void)
{
    InitCommonControls();
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = tv_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H28ParentCls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H28ParentCls", L"H28", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "create parent window");
    if (!parent) return;

    /* 6a. TreeView >4096 horizontal scroll cap removed */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS,
                              0, 0, 100, 100, parent, (HMENU)101, wc.hInstance, NULL);
    CHECK(tv != NULL, "create TreeView");
    if (tv) {
        SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
        TVINSERTSTRUCTW ins;
        memset(&ins, 0, sizeof ins);
        ins.hParent = TVI_ROOT;
        ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT;
        ins.item.pszText = (LPWSTR)L"a";
        for (int i = 0; i < 4100; i++)
            SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        static WCHAR wide_txt[128];
        for (int i = 0; i < 120; i++) wide_txt[i] = L'W';
        wide_txt[120] = 0;
        ins.item.pszText = wide_txt;
        SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        SendMessageW(tv, WM_SETREDRAW, TRUE, 0);

        SCROLLINFO si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.fMask = SIF_RANGE;
        BOOL hok = GetScrollInfo(tv, SB_HORZ, &si);
        CHECK(hok && si.nMax > 400, "TreeView horizontal scroll includes item beyond 4096 (hok=%d nMax=%d)", hok, si.nMax);

        /* 6b. TreeView expand_parents SEH unwind from TVN_ITEMEXPANDING */
        SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
        ins.hParent = TVI_ROOT;
        ins.item.pszText = (LPWSTR)L"root";
        HTREEITEM hroot = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        ins.hParent = hroot;
        ins.item.pszText = (LPWSTR)L"child";
        HTREEITEM hchild = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        if (hroot && hchild) {
            g_tv_throw = 1;
            HWND pair[2] = { tv, (HWND)hchild };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(tv_seh_expand, pair, &sn);
            CHECK(caught == 1 && sn.code == EXC_H28_TEST, "TreeView expand_parents SEH unwind");
        }
        DestroyWindow(tv);
    }

    /* 6c. Topmost owner-chain promotion beyond 32 owners (user32_geom.cpp) */
    {
        enum { NOWN = 40 };
        HWND chain[NOWN];
        memset(chain, 0, sizeof chain);
        for (int i = 0; i < NOWN; i++) {
            chain[i] = CreateWindowExW(0, L"H28ParentCls", L"O", WS_POPUP, 0, 0, 20, 20,
                                       i == 0 ? NULL : chain[i - 1], NULL, wc.hInstance, NULL);
        }
        CHECK(chain[NOWN - 1] != NULL, "created 40-deep owner chain");
        if (chain[NOWN - 1]) {
            g_watch_wpc_hwnd = chain[0];
            g_watch_wpc_hits = 0;
            SetWindowPos(chain[NOWN - 1], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            g_watch_wpc_hwnd = NULL;
            CHECK(g_watch_wpc_hits > 0, "40th-ancestor owner reached in topmost owner-chain promotion (hits=%d)", g_watch_wpc_hits);
        }
        for (int i = NOWN - 1; i >= 0; i--) if (chain[i]) DestroyWindow(chain[i]);
    }

    /* 6d. SetWindowCompositionAttribute payload >64 KB (user32_ui_ext.cpp) */
    {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        typedef struct { DWORD Attrib; void *pvData; SIZE_T cbData; } T_WCA;
        typedef BOOL (WINAPI *set_wca_t)(HWND, const T_WCA *);
        typedef BOOL (WINAPI *get_wca_t)(HWND, T_WCA *);
        set_wca_t pSetWca = (set_wca_t)GetProcAddress(u32, "SetWindowCompositionAttribute");
        get_wca_t pGetWca = (get_wca_t)GetProcAddress(u32, "GetWindowCompositionAttribute");
        CHECK(pSetWca != NULL, "SetWindowCompositionAttribute present");
        if (pSetWca) {
            SIZE_T big_sz = 100 * 1024;
            BYTE *big = (BYTE *)malloc(big_sz);
            CHECK(big != NULL, "malloc 100KB WCA payload");
            if (big) {
                memset(big, 0x5A, big_sz);
                big[0] = 0xA1; big[big_sz - 1] = 0xB2;
                T_WCA d = { 19 /* WCA_ACCENT_POLICY */, big, big_sz };
                BOOL ok = pSetWca(parent, &d);
                CHECK(ok, "SetWindowCompositionAttribute accepts 100KB payload (err=%lu)", (unsigned long)GetLastError());
                if (ok && pGetWca) {
                    BYTE *out = (BYTE *)calloc(1, big_sz);
                    T_WCA gd = { 19, out, big_sz };
                    BOOL gok = pGetWca(parent, &gd);
                    CHECK(gok && out[0] == 0xA1 && out[big_sz - 1] == 0xB2, "GetWindowCompositionAttribute round-tripped 100KB payload");
                    free(out);
                }
                free(big);
            }
        }
    }

    DestroyWindow(parent);
}

int main(void)
{
    test_wic_palette_selfpin_and_seh();
    test_d3dkmt_adapter_rollback();
    test_gdi_glyph_outline_guard();
    test_dwrite_text_analyzer_seh_and_toctou();
    test_ntuser_get_icon_info();
    test_ui_caps_and_seh();
    if (g_fails) {
        fprintf(stderr, "TEST_H28_WSI_GFX_UI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H28_WSI_GFX_UI_1440 OK\n");
    return 0;
}
