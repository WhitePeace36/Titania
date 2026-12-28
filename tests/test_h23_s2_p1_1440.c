/*
 * Bug Hunt 23 Slice 2 P1/P2 regression test (test_h23_s2_p1_1440), dual-arch:
 *   1. src/dinput.cpp: EnumEffectsInFile SEH unwind across callback + normal round-trip.
 *   2. src/wic.cpp: Converter::Initialize unprobed dst pointer (E_INVALIDARG) + SEH unwind in
 *      palette/source AppCalls (zero COM ref leak) + WICMatchMetadataContent SEH unwind.
 *   3. src/wic_meta.cpp: QueryReader GetMetadataByName & GetEnumerator SEH unwind (zero COM ref leaks).
 *   4. src/d2d1_geom.cpp + src/d2d1_target.cpp: Simplify/Tessellate/Widen/CombineWithGeometry/Outline
 *      sink SEH unwind + normal contracts; GetColorBitmapGlyphImage SEH unwind in IDWriteFontFace4
 *      (zero ff4 COM ref leak).
 *   5. src/d3dcompiler_link.cpp: D3DAssemble recursive ID3DInclude::Open SEH unwind (outer include
 *      Close runs on unwind, normal nested include succeeds).
 *   6. src/dwrite_fontset.cpp: CreateFontFaceReference AddRef SEH unwind + CreateFontCollectionFromFontSet
 *      external IDWriteFontSet SEH unwind (zero COM ref leaks) + normal contract.
 *   7. src/mfdxgi.cpp: IMFDXGIBuffer::SetUnknown > 1024 entries (1200 keys), GetUnknown, duplicate
 *      rejection, removal, and refcount balance.
 */
#define COBJMACROS
#define CINTERFACE
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <dinput.h>
#include <d2d1_1.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <d3d11.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002301u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

#define SLOT(o, i) ((*(void ***)(o))[i])

/* ================================================================== 1. dinput EnumEffectsInFile */
static const GUID kIID_IDirectInput8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID kGUID_SysKeyboard   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kGUID_ConstantForce = { 0x13541C20, 0x8E33, 0x11D0, { 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35 } };
static const GUID kGUID_Sine          = { 0x13541C23, 0x8E33, 0x11D0, { 0x9A,0xD0,0x00,0xA0,0xC9,0xA0,0x6E,0x35 } };

typedef struct { int count; int do_raise; char first[64]; } DiFfeCtx;
static BOOL CALLBACK di_ffe_cb(LPCDIFILEEFFECT fe, LPVOID ref)
{
    DiFfeCtx *c = (DiFfeCtx *)ref;
    if (c->count == 0 && fe) {
        strncpy(c->first, fe->szFriendlyName, sizeof(c->first) - 1);
        c->first[sizeof(c->first) - 1] = 0;
    }
    c->count++;
    if (c->do_raise) raise_it();
    return DIENUM_CONTINUE;
}
typedef struct { IDirectInputDevice8W *kb; const WCHAR *fp; DiFfeCtx *ctx; } DiCallCtx;
static void di_enum_call(void *p)
{
    DiCallCtx *c = (DiCallCtx *)p;
    IDirectInputDevice8_EnumEffectsInFile(c->kb, c->fp, di_ffe_cb, c->ctx, 0);
}

static void test_dinput_enum_effects(void)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "dinput: LoadLibrary dinput8.dll");
    if (!hDi) return;
    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_di8c pDi8c = (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create");
    IDirectInput8W *di = NULL;
    CHECK(pDi8c && pDi8c(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_IDirectInput8W, (void **)&di, NULL) == DI_OK && di,
          "dinput: DirectInput8Create");
    if (!di) { FreeLibrary(hDi); return; }

    IDirectInputDevice8W *kb = NULL;
    CHECK(IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard, &kb, NULL) == DI_OK && kb, "dinput: CreateDevice");
    if (kb) {
        WCHAR fp[MAX_PATH];
        _snwprintf(fp, MAX_PATH, L"Z:\\tmp\\h23_s2_p1_%lu.ffe", (unsigned long)GetCurrentProcessId());
        DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
        DIENVELOPE env = { sizeof(env), 1000, 50000, 200, 25000 };
        DICONSTANTFORCE cf = { 4000 };
        DIPERIODIC per = { 3000, 0, 0, 50000 };
        DIEFFECT e0 = { sizeof(e0), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 200000, 0, 8000, DIEB_NOTRIGGER, 0, 1, ax, dir, &env, sizeof(cf), &cf, 0 };
        DIEFFECT e1 = { sizeof(e1), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 150000, 0, 9000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof(per), &per, 0 };
        DIFILEEFFECT fes[2];
        memset(fes, 0, sizeof(fes));
        fes[0].dwSize = sizeof(DIFILEEFFECT); fes[0].GuidEffect = kGUID_ConstantForce; fes[0].lpDiEffect = &e0; strcpy(fes[0].szFriendlyName, "H23Kick");
        fes[1].dwSize = sizeof(DIFILEEFFECT); fes[1].GuidEffect = kGUID_Sine;          fes[1].lpDiEffect = &e1; strcpy(fes[1].szFriendlyName, "H23Wave");

        CHECK(IDirectInputDevice8_WriteEffectToFile(kb, fp, 2, fes, 0) == DI_OK, "dinput: WriteEffectToFile");
        for (int i = 0; i < 4; i++) {
            DiFfeCtx fc = { 0, 1, { 0 } };
            DiCallCtx cc = { kb, fp, &fc };
            CHECK(unwinds(di_enum_call, &cc) && fc.count == 1, "dinput: EnumEffectsInFile unwind #%d", i);
        }
        DiFfeCtx fc = { 0, 0, { 0 } };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, di_ffe_cb, &fc, 0) == DI_OK && fc.count == 2 && strcmp(fc.first, "H23Kick") == 0,
              "dinput: EnumEffectsInFile normal after unwind (count=%d first=%s)", fc.count, fc.first);
        DeleteFileW(fp);
        IDirectInputDevice8_Release(kb);
    }
    IDirectInput8_Release(di);
    FreeLibrary(hDi);
}

/* ================================================================== 2. WIC Converter + WICMatchMetadataContent */
static const GUID kGUID_WICPixelFormat8bppIndexed = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x04 } };
static const GUID kGUID_WICPixelFormat32bppBGRA   = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
static const GUID kGUID_WICPixelFormat32bppPBGRA  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x10 } };
static const GUID kGUID_ContainerFormatJpeg       = { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57 } };
static const GUID kGUID_MetadataFormatIfd         = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b,0xf8,0x2f,0x0a,0x8e,0x2a,0x3a,0xdf } };
static const GUID kIID_IWICComponentFactory       = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf,0x5b,0xdd,0x2a,0x06,0xc8,0xe8,0xfb } };
static const GUID kIID_IWICMetadataReader         = { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0,0x01,0x95,0x36,0xb0,0x67,0xa8,0x99 } };

typedef struct {
    void **vt;
    LONG refs;
    int raise_copy_pixels;
    int raise_copy_palette;
} MockWicSource;
static HRESULT WINAPI mws_qi(MockWicSource *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI mws_addref(MockWicSource *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mws_release(MockWicSource *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mws_getsize(MockWicSource *s, UINT *w, UINT *h) { (void)s; *w = 4; *h = 4; return S_OK; }
static HRESULT WINAPI mws_getpf(MockWicSource *s, GUID *pf) { (void)s; *pf = kGUID_WICPixelFormat8bppIndexed; return S_OK; }
static HRESULT WINAPI mws_getres(MockWicSource *s, double *x, double *y) { (void)s; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI mws_copypal(MockWicSource *s, IWICPalette *p)
{
    if (s->raise_copy_palette) raise_it();
    WICColor cols[4] = { 0xFF000000u, 0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu };
    return IWICPalette_InitializeCustom(p, cols, 4);
}
static HRESULT WINAPI mws_copypx(MockWicSource *s, const WICRect *rc, UINT st, UINT sz, BYTE *buf)
{
    (void)rc; (void)st; (void)sz; (void)buf;
    if (s->raise_copy_pixels) raise_it();
    if (buf && sz) memset(buf, 1, sz);
    return S_OK;
}
static void *g_mws_vt[8] = {
    (void *)mws_qi, (void *)mws_addref, (void *)mws_release,
    (void *)mws_getsize, (void *)mws_getpf, (void *)mws_getres, (void *)mws_copypal, (void *)mws_copypx
};

typedef struct { void **vt; LONG refs; int raise_get_colors; } MockWicPal;
static HRESULT WINAPI mwp_qi(MockWicPal *p, REFIID r, void **o) { (void)r; InterlockedIncrement(&p->refs); *o = p; return S_OK; }
static ULONG WINAPI mwp_addref(MockWicPal *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI mwp_release(MockWicPal *p) { return (ULONG)InterlockedDecrement(&p->refs); }
static HRESULT WINAPI mwp_noop(MockWicPal *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwp_gettype(MockWicPal *p, WICBitmapPaletteType *t) { (void)p; *t = WICBitmapPaletteTypeCustom; return S_OK; }
static HRESULT WINAPI mwp_getcnt(MockWicPal *p, UINT *n) { (void)p; *n = 4; return S_OK; }
static HRESULT WINAPI mwp_getcols(MockWicPal *p, UINT n, WICColor *c, UINT *got)
{
    (void)n; (void)c; (void)got;
    if (p->raise_get_colors) raise_it();
    *got = 0;
    return S_OK;
}
static HRESULT WINAPI mwp_bool(MockWicPal *p, BOOL *b) { (void)p; *b = FALSE; return S_OK; }
static void *g_mwp_vt[13] = {
    (void *)mwp_qi, (void *)mwp_addref, (void *)mwp_release,
    (void *)mwp_noop, (void *)mwp_noop, (void *)mwp_noop, (void *)mwp_noop,
    (void *)mwp_gettype, (void *)mwp_getcnt, (void *)mwp_getcols,
    (void *)mwp_bool, (void *)mwp_bool, (void *)mwp_bool
};

typedef struct { void **vt; LONG refs; int seeks; int raise_on_seek; } MockStream;
static HRESULT WINAPI ms_qi(MockStream *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI ms_addref(MockStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_release(MockStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_read(MockStream *s, void *pv, ULONG cb, ULONG *got) { (void)s; (void)pv; (void)cb; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI ms_write(MockStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_seek(MockStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    (void)move; (void)origin;
    s->seeks++;
    if (s->raise_on_seek && s->seeks == s->raise_on_seek) raise_it();
    if (np) np->QuadPart = 0;
    return S_OK;
}
static void *g_ms_vt[6] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, (void *)ms_write, (void *)ms_seek
};

typedef struct {
    IWICFormatConverter *conv;
    IWICBitmapSource *src;
    const GUID *dst;
    IWICPalette *pal;
    WICBitmapPaletteType ptype;
} WicInitCtx;
static void wic_init_call(void *p)
{
    WicInitCtx *c = (WicInitCtx *)p;
    IWICFormatConverter_Initialize(c->conv, c->src, c->dst, WICBitmapDitherTypeNone, c->pal, 0.0, c->ptype);
}

typedef HRESULT (WINAPI *pfn_WICMatchMetadataContent)(const GUID *, const GUID *, IStream *, GUID *);
typedef struct { pfn_WICMatchMetadataContent fn; IStream *s; GUID out; } WicMatchCtx;
static void wic_match_call(void *p)
{
    WicMatchCtx *c = (WicMatchCtx *)p;
    c->fn(&kGUID_ContainerFormatJpeg, NULL, c->s, &c->out);
}

static void test_wic_converter_and_match(IWICImagingFactory *fac)
{
    /* 1. Unprobed dst pointer -> E_INVALIDARG (no crash) */
    IWICFormatConverter *conv = NULL;
    CHECK(IWICImagingFactory_CreateFormatConverter(fac, &conv) == S_OK && conv, "wic: CreateFormatConverter");
    if (conv) {
        MockWicSource src = { g_mws_vt, 1, 0, 0 };
        HRESULT hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)&src, (const GUID *)(ULONG_PTR)0x1000,
                                                    WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        CHECK(hr == E_INVALIDARG, "wic: Converter::Initialize bad dst hr=0x%08lx", (unsigned long)hr);
        CHECK(src.refs == 1, "wic: bad dst leaked src ref (%ld)", (long)src.refs);
        IWICFormatConverter_Release(conv);
    }

    /* 2. Converter::Initialize SEH unwind in pal->GetColors (after local_spal populated) */
    conv = NULL;
    CHECK(IWICImagingFactory_CreateFormatConverter(fac, &conv) == S_OK && conv, "wic: CreateFormatConverter 2");
    if (conv) {
        MockWicSource src = { g_mws_vt, 1, 0, 0 };
        MockWicPal pal = { g_mwp_vt, 1, 1 };
        WicInitCtx ic = { conv, (IWICBitmapSource *)&src, &kGUID_WICPixelFormat8bppIndexed, (IWICPalette *)&pal, WICBitmapPaletteTypeCustom };
        CHECK(unwinds(wic_init_call, &ic), "wic: Converter::Initialize pal unwind");
        CHECK(src.refs == 1 && pal.refs == 1, "wic: Converter::Initialize pal unwind leaked refs (src=%ld pal=%ld)",
              (long)src.refs, (long)pal.refs);
        IWICFormatConverter_Release(conv);
    }

    /* 3. Converter::Initialize SEH unwind in MedianCut CopyPixels (spal + px) */
    conv = NULL;
    CHECK(IWICImagingFactory_CreateFormatConverter(fac, &conv) == S_OK && conv, "wic: CreateFormatConverter 3");
    if (conv) {
        MockWicSource src = { g_mws_vt, 1, 1, 0 };
        WicInitCtx ic = { conv, (IWICBitmapSource *)&src, &kGUID_WICPixelFormat8bppIndexed, NULL, WICBitmapPaletteTypeMedianCut };
        CHECK(unwinds(wic_init_call, &ic), "wic: Converter::Initialize MedianCut CopyPixels unwind");
        CHECK(src.refs == 1, "wic: Converter::Initialize MedianCut leaked src ref (%ld)", (long)src.refs);
        IWICFormatConverter_Release(conv);
    }

    /* 4. WICMatchMetadataContent SEH unwind */
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    pfn_WICMatchMetadataContent pMatch = hwic ? (pfn_WICMatchMetadataContent)(void *)GetProcAddress(hwic, "WICMatchMetadataContent") : NULL;
    CHECK(pMatch != NULL, "wic: GetProcAddress WICMatchMetadataContent");
    if (pMatch) {
        for (int i = 0; i < 4; i++) {
            MockStream ms = { g_ms_vt, 1, 0, 3 };
            WicMatchCtx mc = { pMatch, (IStream *)&ms, { 0 } };
            CHECK(unwinds(wic_match_call, &mc), "wic: WICMatchMetadataContent unwind #%d", i);
        }
        MockStream ms = { g_ms_vt, 1, 0, 0 };
        GUID out = { 0 };
        HRESULT hr = pMatch(&kGUID_ContainerFormatJpeg, NULL, (IStream *)&ms, &out);
        CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "wic: WICMatchMetadataContent empty stream hr=0x%08lx", (unsigned long)hr);
    }
    if (hwic) FreeLibrary(hwic);
}

/* ================================================================== 3. WIC Metadata QueryReader */
typedef struct {
    void **vt;
    LONG refs;
    int raise_get_fmt;
    int raise_get_val;
} MockMetaReader;
static HRESULT WINAPI mmr_qi(MockMetaReader *m, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IWICMetadataReader)) {
        InterlockedIncrement(&m->refs); *o = m; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mmr_addref(MockMetaReader *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mmr_release(MockMetaReader *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mmr_getfmt(MockMetaReader *m, GUID *g)
{
    if (m->raise_get_fmt) raise_it();
    *g = kGUID_MetadataFormatIfd;
    return S_OK;
}
static HRESULT WINAPI mmr_getinfo(MockMetaReader *m, void **o) { (void)m; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mmr_getcnt(MockMetaReader *m, UINT *n) { (void)m; *n = 1; return S_OK; }
static HRESULT WINAPI mmr_getbyidx(MockMetaReader *m, UINT i, PROPVARIANT *s, PROPVARIANT *id, PROPVARIANT *v)
{
    (void)m; (void)i;
    if (s) memset(s, 0, sizeof(*s));
    if (id) { memset(id, 0, sizeof(*id)); id->vt = VT_UI2; id->uiVal = 274; }
    if (v) { memset(v, 0, sizeof(*v)); v->vt = VT_UI2; v->uiVal = 1; }
    return S_OK;
}
static HRESULT WINAPI mmr_getval(MockMetaReader *m, const PROPVARIANT *s, const PROPVARIANT *id, PROPVARIANT *v)
{
    (void)s; (void)id;
    if (m->raise_get_val) raise_it();
    memset(v, 0, sizeof(*v));
    v->vt = VT_UI2;
    v->uiVal = 42;
    return S_OK;
}
static HRESULT WINAPI mmr_getenum(MockMetaReader *m, void **o) { (void)m; *o = NULL; return E_NOTIMPL; }
static void *g_mmr_vt[9] = {
    (void *)mmr_qi, (void *)mmr_addref, (void *)mmr_release,
    (void *)mmr_getfmt, (void *)mmr_getinfo, (void *)mmr_getcnt,
    (void *)mmr_getbyidx, (void *)mmr_getval, (void *)mmr_getenum
};

typedef struct {
    void **vt;
    LONG refs;
    MockMetaReader *r0, *r1;
} MockBlockReader;
static HRESULT WINAPI mbr_qi(MockBlockReader *b, REFIID r, void **o) { (void)r; InterlockedIncrement(&b->refs); *o = b; return S_OK; }
static ULONG WINAPI mbr_addref(MockBlockReader *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI mbr_release(MockBlockReader *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static HRESULT WINAPI mbr_getcf(MockBlockReader *b, GUID *g) { (void)b; *g = kGUID_ContainerFormatJpeg; return S_OK; }
static HRESULT WINAPI mbr_getcnt(MockBlockReader *b, UINT *n) { (void)b; *n = 2; return S_OK; }
static HRESULT WINAPI mbr_getidx(MockBlockReader *b, UINT i, void **out)
{
    MockMetaReader *r = (i == 0) ? b->r0 : b->r1;
    InterlockedIncrement(&r->refs);
    *out = r;
    return S_OK;
}
static HRESULT WINAPI mbr_getenum(MockBlockReader *b, void **o) { (void)b; *o = NULL; return E_NOTIMPL; }
static void *g_mbr_vt[7] = {
    (void *)mbr_qi, (void *)mbr_addref, (void *)mbr_release,
    (void *)mbr_getcf, (void *)mbr_getcnt, (void *)mbr_getidx, (void *)mbr_getenum
};

typedef struct { IWICMetadataQueryReader *qr; const WCHAR *q; PROPVARIANT pv; IEnumString *en; } QrCallCtx;
static void qr_get_call(void *p) { QrCallCtx *c = (QrCallCtx *)p; IWICMetadataQueryReader_GetMetadataByName(c->qr, c->q, &c->pv); }
static void qr_enum_call(void *p) { QrCallCtx *c = (QrCallCtx *)p; IWICMetadataQueryReader_GetEnumerator(c->qr, &c->en); }

static void test_wic_meta_query_reader(IWICImagingFactory *fac)
{
    void *cf = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)fac, &kIID_IWICComponentFactory, &cf);
    CHECK(hr == S_OK && cf, "wic_meta: QI IWICComponentFactory hr=0x%08lx", (unsigned long)hr);
    if (!cf) return;

    MockMetaReader r0 = { g_mmr_vt, 1, 0, 1 };
    MockMetaReader r1 = { g_mmr_vt, 1, 0, 0 };
    MockBlockReader br = { g_mbr_vt, 1, &r0, &r1 };
    typedef HRESULT (WINAPI *cqr_t)(void *, void *, IWICMetadataQueryReader **);
    /* IWICComponentFactory::CreateQueryReaderFromBlockReader: IWICImagingFactory has 28 slots (0..27),
     * ComponentFactory adds 4 metadata reader/writer methods (28..31), slot 32 = CreateQueryReaderFromBlockReader. */
    IWICMetadataQueryReader *qr = NULL;
    hr = ((cqr_t)SLOT(cf, 32))(cf, &br, &qr);
    CHECK(hr == S_OK && qr, "wic_meta: CreateQueryReaderFromBlockReader hr=0x%08lx", (unsigned long)hr);
    if (qr) {
        QrCallCtx qc;
        memset(&qc, 0, sizeof(qc));
        qc.qr = qr;
        qc.q = L"/ifd/{ushort=274}";
        CHECK(unwinds(qr_get_call, &qc), "wic_meta: GetMetadataByName unwind");
        CHECK(r0.refs == 1 && r1.refs == 1, "wic_meta: GetMetadataByName leaked reader refs (%ld, %ld)",
              (long)r0.refs, (long)r1.refs);

        r0.raise_get_val = 0;
        r1.raise_get_fmt = 1;
        CHECK(unwinds(qr_enum_call, &qc), "wic_meta: GetEnumerator unwind");
        CHECK(r0.refs == 1 && r1.refs == 1, "wic_meta: GetEnumerator leaked reader refs (%ld, %ld)",
              (long)r0.refs, (long)r1.refs);

        r1.raise_get_fmt = 0;
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        CHECK(IWICMetadataQueryReader_GetMetadataByName(qr, L"/ifd/{ushort=274}", &pv) == S_OK && pv.vt == VT_UI2 && pv.uiVal == 42,
              "wic_meta: normal GetMetadataByName");
        PropVariantClear(&pv);
        IEnumString *en = NULL;
        CHECK(IWICMetadataQueryReader_GetEnumerator(qr, &en) == S_OK && en, "wic_meta: normal GetEnumerator");
        if (en) IEnumString_Release(en);
        IWICMetadataQueryReader_Release(qr);
        CHECK(br.refs == 1 && r0.refs == 1 && r1.refs == 1, "wic_meta: final refs (%ld,%ld,%ld)",
              (long)br.refs, (long)r0.refs, (long)r1.refs);
    }
    IUnknown_Release((IUnknown *)cf);
}

/* ================================================================== 4. D2D1 Geom + Target */
static const GUID kIID_ID2D1Factory1       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
static const GUID kIID_ID2D1DeviceContext4 = { 0x8c427831, 0x3d90, 0x4476, { 0xb6,0x47,0xc4,0xfa,0xe3,0x49,0xe4,0xdb } };
static const GUID kIID_IDWriteFontFace4    = { 0x27f2a904, 0x4eb8, 0x441d, { 0x96,0x78,0x05,0x63,0xf5,0x3e,0x3e,0x2f } };

typedef struct { void **vt; int do_raise; int lines; int figs; } MockD2DSink;
static HRESULT WINAPI ds_qi(MockD2DSink *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ds_ref(MockD2DSink *s) { (void)s; return 1; }
static void WINAPI ds_mode(MockD2DSink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void WINAPI ds_flags(MockD2DSink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void WINAPI ds_begin(MockD2DSink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)p; (void)b; s->figs++; }
static void WINAPI ds_lines(MockD2DSink *s, const D2D1_POINT_2F *pts, UINT32 n)
{ (void)pts; s->lines += (int)n; if (s->do_raise) raise_it(); }
static void WINAPI ds_beziers(MockD2DSink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)s; (void)b; (void)n; }
static void WINAPI ds_end(MockD2DSink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT WINAPI ds_close(MockD2DSink *s) { (void)s; return S_OK; }
static void *g_ds_vt[10] = {
    (void *)ds_qi, (void *)ds_ref, (void *)ds_ref,
    (void *)ds_mode, (void *)ds_flags, (void *)ds_begin, (void *)ds_lines, (void *)ds_beziers, (void *)ds_end, (void *)ds_close
};

typedef struct { void **vt; int do_raise; int tris; } MockTessSink;
static HRESULT WINAPI ts_qi(MockTessSink *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ts_ref(MockTessSink *s) { (void)s; return 1; }
static void WINAPI ts_add(MockTessSink *s, const D2D1_TRIANGLE *t, UINT32 n)
{ (void)t; s->tris += (int)n; if (s->do_raise) raise_it(); }
static HRESULT WINAPI ts_close(MockTessSink *s) { (void)s; return S_OK; }
static void *g_ts_vt[5] = { (void *)ts_qi, (void *)ts_ref, (void *)ts_ref, (void *)ts_add, (void *)ts_close };

typedef struct { ID2D1Geometry *g; ID2D1Geometry *g2; void *sink; int op; } D2DGeomCall;
static void d2d_geom_call(void *p)
{
    D2DGeomCall *c = (D2DGeomCall *)p;
    if (c->op == 0) ID2D1Geometry_Simplify(c->g, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)c->sink);
    else if (c->op == 1) ID2D1Geometry_Tessellate(c->g, NULL, 0.25f, (ID2D1TessellationSink *)c->sink);
    else if (c->op == 2) ID2D1Geometry_Widen(c->g, 4.0f, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)c->sink);
    else if (c->op == 3) ID2D1Geometry_CombineWithGeometry(c->g, c->g2, D2D1_COMBINE_MODE_UNION, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)c->sink);
    else if (c->op == 4) ID2D1Geometry_Outline(c->g, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)c->sink);
}

/* Mock IDWriteFontFace4 for d2d1_target query_glyph_image_data unwind */
typedef struct { void **vt; LONG refs; } MockFF4;
static HRESULT WINAPI ff4_qi(MockFF4 *f, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IDWriteFontFace4)) {
        InterlockedIncrement(&f->refs); *o = f; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ff4_addref(MockFF4 *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI ff4_release(MockFF4 *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI ff4_stub(MockFF4 *f) { (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ff4_get_gid(MockFF4 *f, UINT16 glyph, UINT32 ppem, UINT32 fmt, void *data, void **ctx)
{
    (void)f; (void)glyph; (void)ppem; (void)fmt; (void)data; (void)ctx;
    raise_it();
    return E_FAIL;
}
static void WINAPI ff4_rel_gid(MockFF4 *f, void *ctx) { (void)f; (void)ctx; }
static void *g_ff4_vt[54];

typedef HRESULT (WINAPI *glyph_img_t)(void *, UINT32, D2D1_POINT_2F, void *, FLOAT, UINT16, BOOL,
                                      const D2D1_MATRIX_3X2_F *, FLOAT, FLOAT, D2D1_MATRIX_3X2_F *, void **);
typedef struct { void *dc4; MockFF4 *ff4; } GidCallCtx;
static void gid_call(void *p)
{
    GidCallCtx *c = (GidCallCtx *)p;
    D2D1_POINT_2F orig = { 0, 0 };
    D2D1_MATRIX_3X2_F gxf = { { { 1, 0, 0, 1, 0, 0 } } };
    void *img = NULL;
    /* ID2D1DeviceContext4::GetColorBitmapGlyphImage = DC6_BASE(92) + 21 = 113 */
    ((glyph_img_t)SLOT(c->dc4, 113))(c->dc4, 0x80u, orig, c->ff4, 16.0f, 1, FALSE, NULL, 96.0f, 96.0f, &gxf, &img);
}

static void test_d2d1_geom_and_target(IWICImagingFactory *wic)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "d2d1: LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_cf_t pCf = (d2d_cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    ID2D1Factory *f = NULL;
    CHECK(pCf && pCf(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&f) == S_OK && f,
          "d2d1: D2D1CreateFactory");
    if (!f) { FreeLibrary(hd2d); return; }

    ID2D1PathGeometry *pg = NULL;
    ID2D1RectangleGeometry *rg = NULL;
    CHECK(ID2D1Factory_CreatePathGeometry(f, &pg) == S_OK && pg, "d2d1: CreatePathGeometry");
    D2D1_RECT_F rc = { 5, 5, 25, 25 };
    CHECK(ID2D1Factory_CreateRectangleGeometry(f, &rc, &rg) == S_OK && rg, "d2d1: CreateRectangleGeometry");
    if (pg && rg) {
        ID2D1GeometrySink *gs = NULL;
        CHECK(ID2D1PathGeometry_Open(pg, &gs) == S_OK && gs, "d2d1: PathGeometry::Open");
        if (gs) {
            D2D1_POINT_2F p0 = { 0, 0 };
            D2D1_BEZIER_SEGMENT bz = { { 0, 30 }, { 30, 30 }, { 30, 0 } };
            ID2D1GeometrySink_BeginFigure(gs, p0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddBezier(gs, &bz);
            ID2D1GeometrySink_EndFigure(gs, D2D1_FIGURE_END_CLOSED);
            CHECK(ID2D1GeometrySink_Close(gs) == S_OK, "d2d1: PathGeometry::Close");
            ID2D1GeometrySink_Release(gs);
        }
        MockD2DSink ms = { g_ds_vt, 1, 0, 0 };
        MockTessSink ts = { g_ts_vt, 1, 0 };
        D2DGeomCall c0 = { (ID2D1Geometry *)pg, NULL, &ms, 0 };
        D2DGeomCall c1 = { (ID2D1Geometry *)pg, NULL, &ts, 1 };
        D2DGeomCall c2 = { (ID2D1Geometry *)pg, NULL, &ms, 2 };
        D2DGeomCall c3 = { (ID2D1Geometry *)pg, (ID2D1Geometry *)rg, &ms, 3 };
        D2DGeomCall c4 = { (ID2D1Geometry *)pg, NULL, &ms, 4 };
        CHECK(unwinds(d2d_geom_call, &c0), "d2d1_geom: Simplify unwind");
        CHECK(unwinds(d2d_geom_call, &c1), "d2d1_geom: Tessellate unwind");
        CHECK(unwinds(d2d_geom_call, &c2), "d2d1_geom: Widen unwind");
        CHECK(unwinds(d2d_geom_call, &c3), "d2d1_geom: CombineWithGeometry unwind");
        CHECK(unwinds(d2d_geom_call, &c4), "d2d1_geom: Outline unwind");

        /* Normal contracts after unwinds */
        ms.do_raise = 0; ms.lines = 0; ms.figs = 0;
        CHECK(ID2D1Geometry_Simplify((ID2D1Geometry *)pg, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&ms) == S_OK && ms.lines > 0,
              "d2d1_geom: normal Simplify lines=%d", ms.lines);
        ts.do_raise = 0; ts.tris = 0;
        CHECK(ID2D1Geometry_Tessellate((ID2D1Geometry *)pg, NULL, 0.25f, (ID2D1TessellationSink *)&ts) == S_OK && ts.tris > 0,
              "d2d1_geom: normal Tessellate tris=%d", ts.tris);
        ms.lines = 0;
        CHECK(ID2D1Geometry_Widen((ID2D1Geometry *)pg, 4.0f, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&ms) == S_OK && ms.lines > 0,
              "d2d1_geom: normal Widen lines=%d", ms.lines);
    }
    if (pg) ID2D1PathGeometry_Release(pg);
    if (rg) ID2D1RectangleGeometry_Release(rg);

    /* d2d1_target query_glyph_image_data ff4 COM ref unwind */
    for (int i = 0; i < 54; i++) g_ff4_vt[i] = (void *)ff4_stub;
    g_ff4_vt[0] = (void *)ff4_qi;
    g_ff4_vt[1] = (void *)ff4_addref;
    g_ff4_vt[2] = (void *)ff4_release;
    g_ff4_vt[51] = (void *)ff4_get_gid;
    g_ff4_vt[52] = (void *)ff4_rel_gid;

    IWICBitmap *wb = NULL;
    if (wic && IWICImagingFactory_CreateBitmap(wic, 16, 16, &kGUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnDemand, &wb) == S_OK && wb) {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof(rtp));
        rtp.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        ID2D1RenderTarget *rt = NULL;
        HRESULT hr = ID2D1Factory_CreateWicBitmapRenderTarget(f, wb, &rtp, &rt);
        if (hr != (HRESULT)0x8899000Bu /* D2DERR_NO_HARDWARE_DEVICE when DXVK d3d11.dll is absent */) {
            CHECK(hr == S_OK && rt, "d2d1_target: CreateWicBitmapRenderTarget hr=0x%08lx", (unsigned long)hr);
            if (rt) {
                void *dc4 = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceContext4, &dc4);
                CHECK(hr == S_OK && dc4, "d2d1_target: QI ID2D1DeviceContext4 hr=0x%08lx", (unsigned long)hr);
                if (dc4) {
                    MockFF4 ff4 = { g_ff4_vt, 1 };
                    GidCallCtx gc = { dc4, &ff4 };
                    CHECK(unwinds(gid_call, &gc), "d2d1_target: GetColorBitmapGlyphImage unwind");
                    CHECK(ff4.refs == 1, "d2d1_target: query_glyph_image_data leaked ff4 ref (%ld)", (long)ff4.refs);
                    IUnknown_Release((IUnknown *)dc4);
                }
                ID2D1RenderTarget_Release(rt);
            }
        }
        IWICBitmap_Release(wb);
    }

    ID2D1Factory_Release(f);
    FreeLibrary(hd2d);
}

/* ================================================================== 5. d3dcompiler_link D3DAssemble */
typedef struct { void **vt; int raise_b; int a_closed; int b_closed; } MockD3DInc;
static const char kIncA[] = "#ifdef FOO\n#include \"b.inc\"\n#endif\n";
static const char kIncB[] = "mov r0, v0\n";
static HRESULT WINAPI inc_open(MockD3DInc *inc, UINT type, LPCSTR fname, LPCVOID parent, LPCVOID *data, UINT *bytes)
{
    (void)type; (void)parent;
    if (strcmp(fname, "a.inc") == 0) { *data = kIncA; *bytes = (UINT)sizeof(kIncA) - 1; return S_OK; }
    if (strcmp(fname, "b.inc") == 0) {
        if (inc->raise_b) raise_it();
        *data = kIncB; *bytes = (UINT)sizeof(kIncB) - 1; return S_OK;
    }
    return E_FAIL;
}
static HRESULT WINAPI inc_close(MockD3DInc *inc, LPCVOID data)
{
    if (data == kIncA) inc->a_closed++;
    else if (data == kIncB) inc->b_closed++;
    return S_OK;
}
static void *g_inc_vt[2] = { (void *)inc_open, (void *)inc_close };

typedef struct { const char *Name; const char *Definition; } D3D_MACRO_;
typedef HRESULT (WINAPI *pfn_D3DAssemble)(LPCVOID, SIZE_T, LPCSTR, const D3D_MACRO_ *, void *, UINT, void **, void **);
typedef struct { pfn_D3DAssemble fn; const char *src; const D3D_MACRO_ *defs; MockD3DInc *inc; } AsmCallCtx;
static void asm_call(void *p)
{
    AsmCallCtx *c = (AsmCallCtx *)p;
    void *sh = NULL, *err = NULL;
    c->fn(c->src, strlen(c->src), "top.asm", c->defs, c->inc, 0, &sh, &err);
}

static void test_d3dcompiler_assemble(void)
{
    HMODULE hdc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hdc != NULL, "d3dcompiler: LoadLibrary d3dcompiler_47.dll");
    if (!hdc) return;
    pfn_D3DAssemble pAsm = (pfn_D3DAssemble)(void *)GetProcAddress(hdc, "D3DAssemble");
    CHECK(pAsm != NULL, "d3dcompiler: GetProcAddress D3DAssemble");
    if (pAsm) {
        /* >256 bytes so sbuf_heap path in preprocess_asm_impl is also exercised! */
        static const char kSrc[] =
            "; padding comment to exceed 256 bytes so heap-boxed sbuf is exercised cleanly during unwind\n"
            "; 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "; 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "vs_2_0\n"
            "dcl_position v0\n"
            "#ifdef FOO\n"
            "#include \"a.inc\"\n"
            "#endif\n"
            "mov oPos, r0\n";
        D3D_MACRO_ defs[2] = { { "FOO", "1" }, { NULL, NULL } };
        for (int i = 0; i < 4; i++) {
            MockD3DInc inc = { g_inc_vt, 1, 0, 0 };
            AsmCallCtx ac = { pAsm, kSrc, defs, &inc };
            CHECK(unwinds(asm_call, &ac), "d3dcompiler: D3DAssemble nested include unwind #%d", i);
            CHECK(inc.a_closed == 1 && inc.b_closed == 0, "d3dcompiler: outer include Close ran on unwind (a=%d b=%d)",
                  inc.a_closed, inc.b_closed);
        }
        MockD3DInc inc = { g_inc_vt, 0, 0, 0 };
        void *sh = NULL, *err = NULL;
        HRESULT hr = pAsm(kSrc, strlen(kSrc), "top.asm", defs, &inc, 0, &sh, &err);
        CHECK(hr == S_OK && sh && inc.a_closed == 1 && inc.b_closed == 1,
              "d3dcompiler: normal nested D3DAssemble hr=0x%08lx a=%d b=%d", (unsigned long)hr, inc.a_closed, inc.b_closed);
        if (sh) IUnknown_Release((IUnknown *)sh);
        if (err) IUnknown_Release((IUnknown *)err);
    }
    FreeLibrary(hdc);
}

/* ================================================================== 6. dwrite_fontset */
static const GUID kIID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87,0xfc,0xfe,0x67,0x55,0x6a,0x3b,0x65 } };

typedef struct { void **vt; LONG refs; int raise_addref; } MockDwFile;
static HRESULT WINAPI dwf_qi(MockDwFile *f, REFIID r, void **o) { (void)r; InterlockedIncrement(&f->refs); *o = f; return S_OK; }
static ULONG WINAPI dwf_addref(MockDwFile *f) { if (f->raise_addref) raise_it(); return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI dwf_release(MockDwFile *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI dwf_stub(MockDwFile *f) { (void)f; return E_NOTIMPL; }
static void *g_dwf_vt[6] = { (void *)dwf_qi, (void *)dwf_addref, (void *)dwf_release, (void *)dwf_stub, (void *)dwf_stub, (void *)dwf_stub };

typedef struct { void **vt; LONG refs; int raise_get_str; const WCHAR *val; } MockDwStrs;
static HRESULT WINAPI dws_qi(MockDwStrs *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI dws_addref(MockDwStrs *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dws_release(MockDwStrs *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static UINT32 WINAPI dws_cnt(MockDwStrs *s) { (void)s; return 1; }
static HRESULT WINAPI dws_find(MockDwStrs *s, const WCHAR *loc, UINT32 *idx, BOOL *ex) { (void)s; (void)loc; *idx = 0; *ex = TRUE; return S_OK; }
static HRESULT WINAPI dws_llen(MockDwStrs *s, UINT32 i, UINT32 *len) { (void)s; (void)i; *len = 5; return S_OK; }
static HRESULT WINAPI dws_loc(MockDwStrs *s, UINT32 i, WCHAR *buf, UINT32 sz) { (void)s; (void)i; if (sz >= 6) wcscpy(buf, L"en-US"); return S_OK; }
static HRESULT WINAPI dws_slen(MockDwStrs *s, UINT32 i, UINT32 *len) { (void)i; *len = (UINT32)wcslen(s->val); return S_OK; }
static HRESULT WINAPI dws_str(MockDwStrs *s, UINT32 i, WCHAR *buf, UINT32 sz)
{
    (void)i;
    if (s->raise_get_str) raise_it();
    size_t n = wcslen(s->val);
    if (sz > n) wcscpy(buf, s->val);
    return S_OK;
}
static void *g_dws_vt[9] = {
    (void *)dws_qi, (void *)dws_addref, (void *)dws_release,
    (void *)dws_cnt, (void *)dws_find, (void *)dws_llen, (void *)dws_loc, (void *)dws_slen, (void *)dws_str
};

typedef struct { void **vt; LONG refs; MockDwFile *file; } MockDwRef;
static HRESULT WINAPI dwr_qi(MockDwRef *r, REFIID id, void **o) { (void)id; InterlockedIncrement(&r->refs); *o = r; return S_OK; }
static ULONG WINAPI dwr_addref(MockDwRef *r) { return (ULONG)InterlockedIncrement(&r->refs); }
static ULONG WINAPI dwr_release(MockDwRef *r) { return (ULONG)InterlockedDecrement(&r->refs); }
static HRESULT WINAPI dwr_stub(MockDwRef *r) { (void)r; return E_NOTIMPL; }
static BOOL WINAPI dwr_eq(MockDwRef *r, void *o) { return r == o; }
static UINT32 WINAPI dwr_idx(MockDwRef *r) { (void)r; return 0; }
static int WINAPI dwr_sims(MockDwRef *r) { (void)r; return 0; }
static HRESULT WINAPI dwr_file(MockDwRef *r, IDWriteFontFile **out)
{
    InterlockedIncrement(&r->file->refs);
    *out = (IDWriteFontFile *)r->file;
    return S_OK;
}
static void *g_dwr_vt[9] = {
    (void *)dwr_qi, (void *)dwr_addref, (void *)dwr_release,
    (void *)dwr_stub, (void *)dwr_stub, (void *)dwr_eq, (void *)dwr_idx, (void *)dwr_sims, (void *)dwr_file
};

typedef struct { void **vt; LONG refs; MockDwRef *r0, *r1; MockDwStrs *s0, *s1; } MockDwSet;
static HRESULT WINAPI dwfs_qi(MockDwSet *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI dwfs_addref(MockDwSet *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dwfs_release(MockDwSet *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static UINT32 WINAPI dwfs_cnt(MockDwSet *s) { (void)s; return 2; }
static HRESULT WINAPI dwfs_ref(MockDwSet *s, UINT32 i, IDWriteFontFaceReference **out)
{
    MockDwRef *r = (i == 0) ? s->r0 : s->r1;
    InterlockedIncrement(&r->refs);
    *out = (IDWriteFontFaceReference *)r;
    return S_OK;
}
static HRESULT WINAPI dwfs_stub(MockDwSet *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dwfs_prop(MockDwSet *s, UINT32 i, int pid, BOOL *ex, IDWriteLocalizedStrings **out)
{
    if (pid == DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME) {
        MockDwStrs *ls = (i == 0) ? s->s0 : s->s1;
        InterlockedIncrement(&ls->refs);
        *ex = TRUE;
        *out = (IDWriteLocalizedStrings *)ls;
        return S_OK;
    }
    *ex = FALSE;
    *out = NULL;
    return S_OK;
}
static void *g_dwfs_vt[10] = {
    (void *)dwfs_qi, (void *)dwfs_addref, (void *)dwfs_release,
    (void *)dwfs_cnt, (void *)dwfs_ref, (void *)dwfs_stub, (void *)dwfs_stub,
    (void *)dwfs_stub, (void *)dwfs_stub, (void *)dwfs_prop
};

typedef struct { IDWriteFactory3 *f; MockDwFile *file; MockDwSet *fs; } DwCallCtx;
static void dw_ref_call(void *p)
{
    DwCallCtx *c = (DwCallCtx *)p;
    IDWriteFontFaceReference *out = NULL;
    IDWriteFactory3_CreateFontFaceReference_(c->f, (IDWriteFontFile *)c->file, 0, DWRITE_FONT_SIMULATIONS_NONE, &out);
}
static void dw_coll_call(void *p)
{
    DwCallCtx *c = (DwCallCtx *)p;
    IDWriteFontCollection1 *coll = NULL;
    IDWriteFactory3_CreateFontCollectionFromFontSet(c->f, (IDWriteFontSet *)c->fs, &coll);
}

static void test_dwrite_fontset(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "dwrite: LoadLibrary dwrite.dll");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_cf_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_cf_t pCf = (dw_cf_t)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    IDWriteFactory3 *f = NULL;
    CHECK(pCf && pCf(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory3, (IUnknown **)&f) == S_OK && f,
          "dwrite: DWriteCreateFactory");
    if (!f) { FreeLibrary(hdw); return; }

    /* 1. CreateFontFaceReference AddRef unwind */
    MockDwFile fbad = { g_dwf_vt, 1, 1 };
    DwCallCtx rc = { f, &fbad, NULL };
    CHECK(unwinds(dw_ref_call, &rc), "dwrite_fontset: CreateFontFaceReference AddRef unwind");
    CHECK(fbad.refs == 1, "dwrite_fontset: CreateFontFaceReference refs=%ld", (long)fbad.refs);

    /* 2. CreateFontCollectionFromFontSet external IDWriteFontSet SEH unwind */
    MockDwFile f0 = { g_dwf_vt, 1, 0 }, f1 = { g_dwf_vt, 1, 0 };
    MockDwRef r0 = { g_dwr_vt, 1, &f0 }, r1 = { g_dwr_vt, 1, &f1 };
    MockDwStrs s0 = { g_dws_vt, 1, 0, L"H23FamA" }, s1 = { g_dws_vt, 1, 1, L"H23FamB" };
    MockDwSet fs = { g_dwfs_vt, 1, &r0, &r1, &s0, &s1 };
    DwCallCtx cc = { f, NULL, &fs };
    CHECK(unwinds(dw_coll_call, &cc), "dwrite_fontset: CreateFontCollectionFromFontSet unwind");
    CHECK(f0.refs == 1 && f1.refs == 1 && r0.refs == 1 && r1.refs == 1 && s0.refs == 1 && s1.refs == 1,
          "dwrite_fontset: unwind leaked refs (f0=%ld f1=%ld r0=%ld r1=%ld s0=%ld s1=%ld)",
          (long)f0.refs, (long)f1.refs, (long)r0.refs, (long)r1.refs, (long)s0.refs, (long)s1.refs);

    /* 3. Normal CreateFontCollectionFromFontSet */
    s1.raise_get_str = 0;
    IDWriteFontCollection1 *coll = NULL;
    HRESULT hr = IDWriteFactory3_CreateFontCollectionFromFontSet(f, (IDWriteFontSet *)&fs, &coll);
    CHECK(hr == S_OK && coll && IDWriteFontCollection1_GetFontFamilyCount(coll) >= 2,
          "dwrite_fontset: normal CreateFontCollectionFromFontSet hr=0x%08lx", (unsigned long)hr);
    if (coll) IDWriteFontCollection1_Release(coll);
    CHECK(f0.refs == 1 && f1.refs == 1 && r0.refs == 1 && r1.refs == 1 && s0.refs == 1 && s1.refs == 1,
          "dwrite_fontset: post-release refs (%ld,%ld,%ld,%ld,%ld,%ld)",
          (long)f0.refs, (long)f1.refs, (long)r0.refs, (long)r1.refs, (long)s0.refs, (long)s1.refs);

    IDWriteFactory3_Release(f);
    FreeLibrary(hdw);
}

/* ================================================================== 7. mfdxgi SetUnknown > 1024 */
static const GUID kIID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID kIID_IMFDXGIBuffer   = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };

typedef struct { void **vt; LONG refs; } MockTex2D;
static HRESULT WINAPI mt_qi(MockTex2D *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ID3D11Texture2D)) {
        InterlockedIncrement(&t->refs); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mt_addref(MockTex2D *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mt_release(MockTex2D *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mt_stub(MockTex2D *t) { (void)t; return E_NOTIMPL; }
static void WINAPI mt_getdesc(MockTex2D *t, D3D11_TEXTURE2D_DESC *d)
{
    (void)t;
    memset(d, 0, sizeof(*d));
    d->Width = 16; d->Height = 16; d->MipLevels = 1; d->ArraySize = 1;
    d->Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    d->SampleDesc.Count = 1;
}
static void *g_mt_vt[11] = {
    (void *)mt_qi, (void *)mt_addref, (void *)mt_release,
    (void *)mt_stub, (void *)mt_stub, (void *)mt_stub, (void *)mt_stub,
    (void *)mt_stub, (void *)mt_stub, (void *)mt_stub, (void *)mt_getdesc
};

typedef struct { void **vt; LONG refs; } MockUnk;
static HRESULT WINAPI mu_qi(MockUnk *u, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown)) { InterlockedIncrement(&u->refs); *o = u; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(MockUnk *u) { return (ULONG)InterlockedIncrement(&u->refs); }
static ULONG WINAPI mu_release(MockUnk *u) { return (ULONG)InterlockedDecrement(&u->refs); }
static void *g_mu_vt[3] = { (void *)mu_qi, (void *)mu_addref, (void *)mu_release };

static void test_mfdxgi_setunknown(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "mfdxgi: LoadLibrary mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *cxb_t)(REFIID, IUnknown *, UINT, BOOL, IUnknown **);
    cxb_t pCreate = (cxb_t)(void *)GetProcAddress(hmf, "MFCreateDXGISurfaceBuffer");
    CHECK(pCreate != NULL, "mfdxgi: GetProcAddress MFCreateDXGISurfaceBuffer");
    if (pCreate) {
        MockTex2D tex = { g_mt_vt, 1 };
        IUnknown *mb = NULL;
        HRESULT hr = pCreate(&kIID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &mb);
        CHECK(hr == S_OK && mb, "mfdxgi: MFCreateDXGISurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        if (mb) {
            void *db = NULL;
            hr = IUnknown_QueryInterface(mb, &kIID_IMFDXGIBuffer, &db);
            CHECK(hr == S_OK && db, "mfdxgi: QI IMFDXGIBuffer hr=0x%08lx", (unsigned long)hr);
            if (db) {
                typedef HRESULT (WINAPI *getu_t)(void *, REFIID, REFIID, void **);
                typedef HRESULT (WINAPI *setu_t)(void *, REFIID, IUnknown *);
                getu_t pGet = (getu_t)SLOT(db, 5);
                setu_t pSet = (setu_t)SLOT(db, 6);
                MockUnk u = { g_mu_vt, 1 };
                const UINT N = 1200;
                int set_ok = 0;
                for (UINT i = 0; i < N; i++) {
                    GUID k = { 0x14400000u + i, 0x2302, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
                    if (pSet(db, &k, (IUnknown *)&u) == S_OK) set_ok++;
                }
                CHECK(set_ok == (int)N, "mfdxgi: SetUnknown > 1024 entries (ok=%d/%u)", set_ok, N);
                CHECK(u.refs == 1 + (LONG)N, "mfdxgi: refcount after 1200 SetUnknown (%ld)", (long)u.refs);

                GUID k0 = { 0x14400000u, 0x2302, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
                GUID kLast = { 0x14400000u + N - 1, 0x2302, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
                /* Duplicate key returns HRESULT_FROM_WIN32(ERROR_OBJECT_ALREADY_EXISTS) = 0x80071392 */
                CHECK(pSet(db, &kLast, (IUnknown *)&u) == (HRESULT)0x80071392u, "mfdxgi: duplicate SetUnknown");
                CHECK(u.refs == 1 + (LONG)N, "mfdxgi: duplicate changed refs (%ld)", (long)u.refs);

                void *got0 = NULL, *gotLast = NULL;
                CHECK(pGet(db, &k0, &IID_IUnknown, &got0) == S_OK && got0 == &u, "mfdxgi: GetUnknown #0");
                CHECK(pGet(db, &kLast, &IID_IUnknown, &gotLast) == S_OK && gotLast == &u, "mfdxgi: GetUnknown #1199");
                if (got0) IUnknown_Release((IUnknown *)got0);
                if (gotLast) IUnknown_Release((IUnknown *)gotLast);

                /* Remove one entry */
                CHECK(pSet(db, &kLast, NULL) == S_OK && u.refs == (LONG)N, "mfdxgi: SetUnknown(NULL) remove (%ld)", (long)u.refs);
                IUnknown_Release((IUnknown *)db);
                IUnknown_Release(mb);
                CHECK(u.refs == 1 && tex.refs == 1, "mfdxgi: final refs (u=%ld tex=%ld)", (long)u.refs, (long)tex.refs);
            } else {
                IUnknown_Release(mb);
            }
        }
    }
    FreeLibrary(hmf);
}

/* ================================================================== 8. d3d10 create unwind */
typedef struct { void **vt; LONG refs; } MockDxgiFac;
static HRESULT WINAPI mdf_qi(MockDxgiFac *f, REFIID r, void **o) { (void)r; InterlockedIncrement(&f->refs); *o = f; return S_OK; }
static ULONG WINAPI mdf_addref(MockDxgiFac *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI mdf_release(MockDxgiFac *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI mdf_stub(MockDxgiFac *f) { (void)f; return E_NOTIMPL; }
static void *g_mdf_vt[11] = {
    (void *)mdf_qi, (void *)mdf_addref, (void *)mdf_release,
    (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub,
    (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub, (void *)mdf_stub
};

typedef struct { void **vt; LONG refs; MockDxgiFac *fac; int given; } MockDxgiAdp;
static HRESULT WINAPI mda_qi(MockDxgiAdp *a, REFIID r, void **o) { (void)r; InterlockedIncrement(&a->refs); *o = a; return S_OK; }
static ULONG WINAPI mda_addref(MockDxgiAdp *a) { raise_it(); return (ULONG)InterlockedIncrement(&a->refs); }
static ULONG WINAPI mda_release(MockDxgiAdp *a) { return (ULONG)InterlockedDecrement(&a->refs); }
static HRESULT WINAPI mda_stub(MockDxgiAdp *a) { (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mda_getparent(MockDxgiAdp *a, REFIID r, void **o)
{
    (void)r;
    InterlockedIncrement(&a->fac->refs);
    a->given = 1;
    *o = a->fac;
    return S_OK;
}
static void *g_mda_vt[7] = {
    (void *)mda_qi, (void *)mda_addref, (void *)mda_release,
    (void *)mda_stub, (void *)mda_stub, (void *)mda_stub, (void *)mda_getparent
};

typedef HRESULT (WINAPI *pfn_D3D10CreateDevice)(void *, UINT, HMODULE, UINT, UINT, void **);
typedef struct { pfn_D3D10CreateDevice fn; MockDxgiAdp *adp; } D3d10CallCtx;
static void d3d10_call(void *p)
{
    D3d10CallCtx *c = (D3d10CallCtx *)p;
    void *dev = NULL;
    c->fn(c->adp, 0 /* HARDWARE */, NULL, 0, 29 /* D3D10_SDK_VERSION */, &dev);
}

static void test_d3d10_unwind(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "d3d10: LoadLibrary d3d10.dll");
    if (!h10) return;
    pfn_D3D10CreateDevice pCreate = (pfn_D3D10CreateDevice)(void *)GetProcAddress(h10, "D3D10CreateDevice");
    CHECK(pCreate != NULL, "d3d10: GetProcAddress D3D10CreateDevice");
    if (pCreate) {
        MockDxgiFac fac = { g_mdf_vt, 1 };
        MockDxgiAdp adp = { g_mda_vt, 1, &fac, 0 };
        D3d10CallCtx dc = { pCreate, &adp };
        int caught = unwinds(d3d10_call, &dc);
        if (adp.given) {
            CHECK(caught && fac.refs == 1, "d3d10: create unwind leaked factory ref (caught=%d fac=%ld)", caught, (long)fac.refs);
        }
    }
    FreeLibrary(h10);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IWICImagingFactory *wic = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic, "CoCreateInstance WICImagingFactory hr=0x%08lx", (unsigned long)hr);

    test_dinput_enum_effects();
    if (wic) {
        test_wic_converter_and_match(wic);
        test_wic_meta_query_reader(wic);
    }
    test_d2d1_geom_and_target(wic);
    test_d3dcompiler_assemble();
    test_dwrite_fontset();
    test_mfdxgi_setunknown();
    test_d3d10_unwind();

    if (wic) IWICImagingFactory_Release(wic);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H23_S2_P1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_S2_P1_1440 OK\n");
    return 0;
}
