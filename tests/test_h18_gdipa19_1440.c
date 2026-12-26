/* Bug Hunt 18 regression test (w1440-h18-gdiplus-pa19):
 *  - H18F-12: gdiplus_image.cpp host .rodata IID_* passed directly to guest COM QueryInterface
 *  - H18F-14: wic_codecs.cpp kMaxMetaBlocks=65536, PropBag 65536 count/name caps, fallible allocs
 *  - H18F-14: p2_inst_ext.cpp kMaxAsmPropBytes=65536, probe_wstr 32768 cap, PA19 ic > 65536 cap
 *  - H10G-13-P4-LOC + H18F-14: dwrite_analysis.cpp tt_peek_len/tt_peek_copy locale >256 chars + DWRITE_MAX_GLYPHS/TEXT caps
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <oleauto.h>
#include <wincodec.h>
#include <initguid.h>
#include <wincodecsdk.h>
#include <dwrite_2.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static int ptr_on_current_stack(const void *p)
{
    const NT_TIB *tib = (const NT_TIB *)NtCurrentTeb();
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)tib->StackLimit;
    uintptr_t hi = (uintptr_t)tib->StackBase;
    return a >= lo && a < hi;
}

/* ============================================================================
 * 1. H18F-12: gdiplus_image.cpp — GdipCreateBitmapFromDirectDrawSurface
 *    must pass a guest-stack IID copy (not host .rodata) to guest QueryInterface.
 * ============================================================================ */
DEFINE_GUID(MY_IID_IDirectDrawSurface7, 0x06675a80, 0x3b9b, 0x11d2, 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b);

typedef struct MyDDPF {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} MyDDPF;
typedef struct MyDDSD2 {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ckDestOverlay[2], ckDestBlt[2], ckSrcOverlay[2], ckSrcBlt[2];
    MyDDPF ddpf;
    DWORD caps[4];
    DWORD dwTextureStage;
} MyDDSD2;

typedef struct MyDDS7 MyDDS7;
typedef struct MyDDS7Vtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MyDDS7 *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MyDDS7 *);
    ULONG   (STDMETHODCALLTYPE *Release)(MyDDS7 *);
    HRESULT (STDMETHODCALLTYPE *Stub3)(MyDDS7 *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub4)(MyDDS7 *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub5)(MyDDS7 *, void *, void *, void *, DWORD, void *);
    HRESULT (STDMETHODCALLTYPE *Stub6)(MyDDS7 *, void *, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub7)(MyDDS7 *, DWORD, DWORD, void *, void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub8)(MyDDS7 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub9)(MyDDS7 *, void *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub10)(MyDDS7 *, void *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub11)(MyDDS7 *, void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub12)(MyDDS7 *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *Stub13)(MyDDS7 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub14)(MyDDS7 *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub15)(MyDDS7 *, void **);
    HRESULT (STDMETHODCALLTYPE *Stub16)(MyDDS7 *, DWORD, void *);
    HRESULT (STDMETHODCALLTYPE *Stub17)(MyDDS7 *, HDC *);
    HRESULT (STDMETHODCALLTYPE *Stub18)(MyDDS7 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Stub19)(MyDDS7 *, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *Stub20)(MyDDS7 *, void **);
    HRESULT (STDMETHODCALLTYPE *Stub21)(MyDDS7 *, MyDDPF *);
    HRESULT (STDMETHODCALLTYPE *Stub22)(MyDDS7 *, MyDDSD2 *);
    HRESULT (STDMETHODCALLTYPE *Stub23)(MyDDS7 *, void *, MyDDSD2 *);
    HRESULT (STDMETHODCALLTYPE *Stub24)(MyDDS7 *);
    HRESULT (STDMETHODCALLTYPE *Lock)(MyDDS7 *, void *, MyDDSD2 *, DWORD, HANDLE);
    HRESULT (STDMETHODCALLTYPE *Stub26)(MyDDS7 *, HDC);
    HRESULT (STDMETHODCALLTYPE *Stub27)(MyDDS7 *);
    HRESULT (STDMETHODCALLTYPE *Stub28)(MyDDS7 *, void *);
    HRESULT (STDMETHODCALLTYPE *Stub29)(MyDDS7 *, DWORD, void *);
    HRESULT (STDMETHODCALLTYPE *Stub30)(MyDDS7 *, LONG, LONG);
    HRESULT (STDMETHODCALLTYPE *Stub31)(MyDDS7 *, void *);
    HRESULT (STDMETHODCALLTYPE *Unlock)(MyDDS7 *, void *);
} MyDDS7Vtbl;

struct MyDDS7 {
    const MyDDS7Vtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int qi_iid_on_stack;
    int qi_iid_matched;
    int locks;
    int unlocks;
    DWORD pixels[4];
};

static HRESULT STDMETHODCALLTYPE dds7_qi(MyDDS7 *s, REFIID riid, void **out)
{
    s->qi_calls++;
    if (riid) {
        s->qi_iid_on_stack = ptr_on_current_stack(riid);
        if (IsEqualGUID(riid, &MY_IID_IDirectDrawSurface7)) {
            s->qi_iid_matched = 1;
            s->refs++;
            *out = s;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dds7_addref(MyDDS7 *s) { return (ULONG)++s->refs; }
static ULONG STDMETHODCALLTYPE dds7_release(MyDDS7 *s) { return (ULONG)--s->refs; }
static HRESULT STDMETHODCALLTYPE dds7_stub(MyDDS7 *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dds7_lock(MyDDS7 *s, void *rc, MyDDSD2 *d, DWORD flags, HANDLE ev)
{
    (void)rc; (void)flags; (void)ev;
    s->locks++;
    memset(d, 0, sizeof(*d));
    d->dwSize = sizeof(*d);
    d->dwWidth = 2;
    d->dwHeight = 2;
    d->lPitch = 8;
    d->lpSurface = s->pixels;
    d->ddpf.dwSize = sizeof(d->ddpf);
    d->ddpf.dwFlags = 0x41; /* DDPF_RGB | DDPF_ALPHAPIXELS */
    d->ddpf.dwRGBBitCount = 32;
    d->ddpf.dwRBitMask = 0x00ff0000u;
    d->ddpf.dwGBitMask = 0x0000ff00u;
    d->ddpf.dwBBitMask = 0x000000ffu;
    d->ddpf.dwRGBAlphaBitMask = 0xff000000u;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dds7_unlock(MyDDS7 *s, void *rc) { (void)rc; s->unlocks++; return S_OK; }

static const MyDDS7Vtbl g_dds7_vtbl = {
    dds7_qi, dds7_addref, dds7_release,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub,
    dds7_lock,
    (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub, (void *)dds7_stub,
    (void *)dds7_stub, (void *)dds7_stub,
    dds7_unlock
};

typedef struct GpStartupIn { UINT32 ver; void *cb; BOOL no_thread; BOOL no_codecs; } GpStartupIn;

static void test_gdiplus_rodata_iid(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL);
    if (!hgp) return;
    int (WINAPI *pStartup)(ULONG_PTR *, const GpStartupIn *, void *) =
        (void *)GetProcAddress(hgp, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) =
        (void *)GetProcAddress(hgp, "GdiplusShutdown");
    int (WINAPI *pCreateFromDDS)(IUnknown *, void **) =
        (void *)GetProcAddress(hgp, "GdipCreateBitmapFromDirectDrawSurface");
    int (WINAPI *pGetPixel)(void *, int, int, DWORD *) =
        (void *)GetProcAddress(hgp, "GdipBitmapGetPixel");
    int (WINAPI *pDispose)(void *) =
        (void *)GetProcAddress(hgp, "GdipDisposeImage");
    CHECK(pStartup && pShutdown && pCreateFromDDS && pGetPixel && pDispose);
    if (!pStartup || !pShutdown || !pCreateFromDDS || !pGetPixel || !pDispose) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0);

    MyDDS7 surf;
    memset(&surf, 0, sizeof(surf));
    surf.lpVtbl = &g_dds7_vtbl;
    surf.refs = 1;
    surf.pixels[0] = 0xFF112233u;
    surf.pixels[1] = 0xFF445566u;
    surf.pixels[2] = 0xFF778899u;
    surf.pixels[3] = 0xFFAABBCCu;

    void *bmp = NULL;
    CHECK(pCreateFromDDS((IUnknown *)&surf, &bmp) == 0 && bmp != NULL);
    CHECK(surf.qi_calls == 1);
    CHECK(surf.qi_iid_matched == 1);
    CHECK(surf.qi_iid_on_stack == 1);
    CHECK(surf.locks == 1 && surf.unlocks == 1 && surf.refs == 1);
    if (bmp) {
        DWORD px = 0;
        CHECK(pGetPixel(bmp, 0, 0, &px) == 0 && px == 0xFF112233u);
        CHECK(pGetPixel(bmp, 1, 1, &px) == 0 && px == 0xFFAABBCCu);
        pDispose(bmp);
    }
    pShutdown(tok);
}

/* ============================================================================
 * 2. H18F-14: wic_codecs.cpp — kMaxMetaBlocks=65536 removal, PropBag >65536
 * ============================================================================ */
typedef struct MockMW {
    IWICMetadataWriter iface;
    LONG refs;
    GUID fmt;
    UINT count;
    UINT val_calls;
} MockMW;

static HRESULT STDMETHODCALLTYPE mw_qi(IWICMetadataWriter *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataReader) || IsEqualIID(riid, &IID_IWICMetadataWriter)) {
        ((MockMW *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mw_addref(IWICMetadataWriter *s) { return (ULONG)++((MockMW *)s)->refs; }
static ULONG STDMETHODCALLTYPE mw_release(IWICMetadataWriter *s) { return (ULONG)--((MockMW *)s)->refs; }
static HRESULT STDMETHODCALLTYPE mw_getfmt(IWICMetadataWriter *s, GUID *g) { *g = ((MockMW *)s)->fmt; return S_OK; }
static HRESULT STDMETHODCALLTYPE mw_getinfo(IWICMetadataWriter *s, IWICMetadataHandlerInfo **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mw_getcnt(IWICMetadataWriter *s, UINT *c) { *c = ((MockMW *)s)->count; return S_OK; }
static HRESULT STDMETHODCALLTYPE mw_getvalbyidx(IWICMetadataWriter *s, UINT i, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockMW *m = (MockMW *)s;
    m->val_calls++;
    if (sc) memset(sc, 0, sizeof(*sc));
    if (id) { memset(id, 0, sizeof(*id)); id->vt = VT_UI2; id->uiVal = (USHORT)(i & 0xFFFFu); }
    if (val) { memset(val, 0, sizeof(*val)); val->vt = VT_UI4; val->ulVal = i; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mw_getval(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{ (void)s; (void)sc; (void)id; (void)val; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mw_getenum(IWICMetadataWriter *s, IWICEnumMetadataItem **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mw_setval(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id, const PROPVARIANT *val)
{ (void)s; (void)sc; (void)id; (void)val; return S_OK; }
static HRESULT STDMETHODCALLTYPE mw_setvalbyidx(IWICMetadataWriter *s, UINT i, const PROPVARIANT *sc, const PROPVARIANT *id, const PROPVARIANT *val)
{ (void)s; (void)i; (void)sc; (void)id; (void)val; return S_OK; }
static HRESULT STDMETHODCALLTYPE mw_remval(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id)
{ (void)s; (void)sc; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE mw_remvalbyidx(IWICMetadataWriter *s, UINT i) { (void)s; (void)i; return S_OK; }

static IWICMetadataWriterVtbl g_mw_vtbl = {
    mw_qi, mw_addref, mw_release, mw_getfmt, mw_getinfo, mw_getcnt,
    mw_getvalbyidx, mw_getval, mw_getenum, mw_setval, mw_setvalbyidx, mw_remval, mw_remvalbyidx
};

typedef struct MockBR {
    IWICMetadataBlockReader iface;
    LONG refs;
    UINT count;
    UINT get_calls;
    IWICMetadataReader *child;
} MockBR;

static HRESULT STDMETHODCALLTYPE br_qi(IWICMetadataBlockReader *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataBlockReader)) {
        ((MockBR *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE br_addref(IWICMetadataBlockReader *s) { return (ULONG)++((MockBR *)s)->refs; }
static ULONG STDMETHODCALLTYPE br_release(IWICMetadataBlockReader *s) { return (ULONG)--((MockBR *)s)->refs; }
static HRESULT STDMETHODCALLTYPE br_getfmt(IWICMetadataBlockReader *s, GUID *g) { (void)s; *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT STDMETHODCALLTYPE br_getcnt(IWICMetadataBlockReader *s, UINT *c) { *c = ((MockBR *)s)->count; return S_OK; }
static HRESULT STDMETHODCALLTYPE br_getbyidx(IWICMetadataBlockReader *s, UINT i, IWICMetadataReader **r)
{
    MockBR *m = (MockBR *)s;
    (void)i;
    m->get_calls++;
    if (m->child) {
        IWICMetadataReader_AddRef(m->child);
        *r = m->child;
        return S_OK;
    }
    *r = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE br_getenum(IWICMetadataBlockReader *s, IEnumUnknown **e) { (void)s; *e = NULL; return E_NOTIMPL; }

static IWICMetadataBlockReaderVtbl g_br_vtbl = {
    br_qi, br_addref, br_release, br_getfmt, br_getcnt, br_getbyidx, br_getenum
};

static void test_wic_codecs_limits(void)
{
    IWICComponentFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory, (void **)&cf);
    CHECKHR(hr, S_OK);
    if (!cf) return;

    /* 2a. FrameEncodeBlockWriter AddWriter + GetEnumerator past old kMaxMetaBlocks=65536 */
    IWICBitmapEncoder *enc = NULL;
    CHECKHR(IWICComponentFactory_CreateEncoder(cf, &GUID_ContainerFormatPng, NULL, &enc), S_OK);
    if (enc) {
        IStream *stm = NULL;
        CHECKHR(CreateStreamOnHGlobal(NULL, TRUE, &stm), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache), S_OK);
        IWICBitmapFrameEncode *fe = NULL;
        IPropertyBag2 *bag = NULL;
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag), S_OK);
        if (bag) IPropertyBag2_Release(bag);
        if (fe) {
            IWICMetadataBlockWriter *bw = NULL;
            CHECKHR(IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)&bw), S_OK);
            if (bw) {
                MockMW mw = { { &g_mw_vtbl }, 1, GUID_MetadataFormatIfd, 0, 0 };
                const UINT total_w = 65537u;
                HRESULT last_hr = S_OK;
                for (UINT i = 0; i < total_w; i++) {
                    last_hr = IWICMetadataBlockWriter_AddWriter(bw, &mw.iface);
                    if (FAILED(last_hr)) break;
                }
                CHECKHR(last_hr, S_OK);
                UINT cnt = 0;
                CHECKHR(IWICMetadataBlockWriter_GetCount(bw, &cnt), S_OK);
                CHECK(cnt == total_w);

                IEnumUnknown *en = NULL;
                CHECKHR(IWICMetadataBlockWriter_GetEnumerator(bw, &en), S_OK);
                if (en) {
                    CHECKHR(IEnumUnknown_Skip(en, 65536u), S_OK);
                    IUnknown *u = NULL;
                    ULONG got = 0;
                    CHECKHR(IEnumUnknown_Next(en, 1, &u, &got), S_OK);
                    CHECK(got == 1 && u == (IUnknown *)&mw.iface);
                    if (u) IUnknown_Release(u);
                    IEnumUnknown_Release(en);
                }

                /* 2b. InitializeFromBlockReader past 65536 items (100 blocks x 1000 items) */
                MockMW blk = { { &g_mw_vtbl }, 1, GUID_MetadataFormatIfd, 1000u, 0 };
                MockBR br = { { &g_br_vtbl }, 1, 100u, 0, (IWICMetadataReader *)&blk.iface };
                CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, &br.iface), S_OK);
                cnt = 0;
                CHECKHR(IWICMetadataBlockWriter_GetCount(bw, &cnt), S_OK);
                CHECK(cnt == 100u && blk.val_calls == 100000u && blk.refs == 1);

                /* Huge 0xFFFFFFFFu count must still fail fast with E_OUTOFMEMORY and 0 GetReaderByIndex calls */
                MockBR huge_br = { { &g_br_vtbl }, 1, 0xFFFFFFFFu, 0, NULL };
                CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, &huge_br.iface), E_OUTOFMEMORY);
                CHECK(huge_br.get_calls == 0);

                IWICMetadataBlockWriter_Release(bw);
                CHECK(mw.refs == 1);
            }
            IWICBitmapFrameEncode_Release(fe);
        }
        if (stm) IStream_Release(stm);
        IWICBitmapEncoder_Release(enc);
    }

    /* 2c. CreateEncoderPropertyBag past 65536 properties and >65536-char property name */
    {
        const UINT nprops = 65537u;
        const size_t long_len = 70000u;
        WCHAR *long_name = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (long_len + 1) * sizeof(WCHAR));
        PROPBAG2 *opts = (PROPBAG2 *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, nprops * sizeof(PROPBAG2));
        CHECK(long_name && opts);
        if (long_name && opts) {
            for (size_t i = 0; i < long_len; i++) long_name[i] = L'P';
            long_name[long_len] = 0;
            static WCHAR short_name[] = L"X";
            for (UINT i = 0; i + 1 < nprops; i++) {
                opts[i].pstrName = short_name;
                opts[i].vt = VT_UI4;
            }
            opts[nprops - 1].pstrName = long_name;
            opts[nprops - 1].vt = VT_UI4;

            IPropertyBag2 *pbag = NULL;
            CHECKHR(IWICComponentFactory_CreateEncoderPropertyBag(cf, opts, nprops, &pbag), S_OK);
            if (pbag) {
                ULONG cprops = 0;
                CHECKHR(IPropertyBag2_CountProperties(pbag, &cprops), S_OK);
                CHECK(cprops == nprops);

                PROPBAG2 q;
                memset(&q, 0, sizeof(q));
                q.pstrName = long_name;
                VARIANT vw, vr;
                VariantInit(&vw);
                VariantInit(&vr);
                vw.vt = VT_UI4;
                vw.ulVal = 0x12345678u;
                HRESULT rerr = E_FAIL;
                CHECKHR(IPropertyBag2_Write(pbag, 1, &q, &vw), S_OK);
                CHECKHR(IPropertyBag2_Read(pbag, 1, &q, NULL, &vr, &rerr), S_OK);
                CHECK(rerr == S_OK && vr.vt == VT_UI4 && vr.ulVal == 0x12345678u);
                IPropertyBag2_Release(pbag);
            }
        }
        if (opts) HeapFree(GetProcessHeap(), 0, opts);
        if (long_name) HeapFree(GetProcessHeap(), 0, long_name);
    }

    IWICComponentFactory_Release(cf);
}

/* ============================================================================
 * 3. H18F-14: p2_inst_ext.cpp — SxsName >65536B / >32768 chars + PA19 ic >65536
 * ============================================================================ */
typedef struct MyAsmName MyAsmName;
typedef struct MyAsmNameVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MyAsmName *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MyAsmName *);
    ULONG   (STDMETHODCALLTYPE *Release)(MyAsmName *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(MyAsmName *, DWORD, const void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(MyAsmName *, DWORD, void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Finalize)(MyAsmName *);
    HRESULT (STDMETHODCALLTYPE *GetDisplayName)(MyAsmName *, WCHAR *, DWORD *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Reserved)(MyAsmName *, REFIID, IUnknown *, IUnknown *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *GetName)(MyAsmName *, DWORD *, WCHAR *);
    HRESULT (STDMETHODCALLTYPE *GetVersion)(MyAsmName *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *IsEqual)(MyAsmName *, MyAsmName *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Clone)(MyAsmName *, MyAsmName **);
} MyAsmNameVtbl;
struct MyAsmName { const MyAsmNameVtbl *lpVtbl; };

static uint32_t g_crc_tab[256];
static void crc32_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        g_crc_tab[i] = c;
    }
}
static uint32_t crc32_calc(const uint8_t *p, size_t n)
{
    uint32_t c = ~0u;
    for (size_t i = 0; i < n; i++) c = g_crc_tab[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    return ~c;
}
static void pa19_append_crc_fixup(uint8_t *buf, size_t body_len)
{
    /* Compute 4 trailing bytes so crc32_calc(buf, body_len + 4) == 0xFFFFFFFFu (internal state == 0). */
    uint32_t state = ~crc32_calc(buf, body_len);
    uint32_t target = 0u;
    uint8_t idx[4];
    for (int j = 3; j >= 0; j--) {
        uint8_t top = (uint8_t)(target >> 24);
        int found = 0;
        for (int i = 0; i < 256; i++) {
            if ((uint8_t)(g_crc_tab[i] >> 24) == top) {
                idx[j] = (uint8_t)i;
                target = (target ^ g_crc_tab[i]) << 8;
                found = 1;
                break;
            }
        }
        CHECK(found);
    }
    uint32_t s = state;
    for (int j = 0; j < 4; j++) {
        uint8_t b = (uint8_t)((s ^ idx[j]) & 0xFFu);
        buf[body_len + j] = b;
        s = g_crc_tab[(s ^ b) & 0xFFu] ^ (s >> 8);
    }
    CHECK(crc32_calc(buf, body_len + 4) == 0xFFFFFFFFu);
}

static size_t put_uvli(uint8_t *dst, uint64_t v)
{
    size_t n = 0;
    for (;;) {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (!v) { dst[n++] = (uint8_t)(b | 0x80u); return n; }
        dst[n++] = b;
    }
}

static void test_p2_inst_limits(void)
{
    /* 3a & 3b: Sxs CreateAssemblyNameObject (>32768 chars) + SetProperty (>65536 bytes) */
    HMODULE hsxs = LoadLibraryA("sxs.dll");
    CHECK(hsxs != NULL);
    if (hsxs) {
        HRESULT (WINAPI *pCreateAsm)(MyAsmName **, const WCHAR *, DWORD, void *) =
            (void *)GetProcAddress(hsxs, "CreateAssemblyNameObject");
        CHECK(pCreateAsm != NULL);
        if (pCreateAsm) {
            const size_t big_chars = 70000u;
            WCHAR *big_w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (big_chars + 1) * sizeof(WCHAR));
            WCHAR *got_w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (big_chars + 2) * sizeof(WCHAR));
            CHECK(big_w && got_w);
            if (big_w && got_w) {
                for (size_t i = 0; i < big_chars; i++) big_w[i] = (WCHAR)(L'A' + (i % 26));
                big_w[big_chars] = 0;

                /* >32768-char display name into probe_wstr */
                MyAsmName *an = NULL;
                CHECKHR(pCreateAsm(&an, big_w, 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL), S_OK);
                if (an) {
                    DWORD cc = (DWORD)(big_chars + 2);
                    CHECKHR(an->lpVtbl->GetName(an, &cc, got_w), S_OK);
                    CHECK(cc == (DWORD)(big_chars + 1) && memcmp(got_w, big_w, big_chars * sizeof(WCHAR)) == 0);
                    an->lpVtbl->Release(an);
                    an = NULL;
                }

                /* SetProperty ASM_NAME_NAME (3) & ASM_NAME_CULTURE (8) > 65536 bytes */
                CHECKHR(pCreateAsm(&an, L"ShortName", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL), S_OK);
                if (an) {
                    big_w[0] = L'Z';
                    CHECKHR(an->lpVtbl->SetProperty(an, 3, big_w, (DWORD)((big_chars + 1) * sizeof(WCHAR))), S_OK);
                    CHECKHR(an->lpVtbl->SetProperty(an, 8, big_w, (DWORD)((big_chars + 1) * sizeof(WCHAR))), S_OK);

                    DWORD cb = (DWORD)((big_chars + 2) * sizeof(WCHAR));
                    CHECKHR(an->lpVtbl->GetProperty(an, 3, got_w, &cb), S_OK);
                    CHECK(cb == (DWORD)((big_chars + 1) * sizeof(WCHAR)) && got_w[0] == L'Z' && got_w[big_chars - 1] == big_w[big_chars - 1]);

                    cb = (DWORD)((big_chars + 2) * sizeof(WCHAR));
                    CHECKHR(an->lpVtbl->GetProperty(an, 8, got_w, &cb), S_OK);
                    CHECK(cb == (DWORD)((big_chars + 1) * sizeof(WCHAR)) && got_w[0] == L'Z');

                    /* R1 #1: GetDisplayName, IsEqual (self & clone), and Clone on >65536-byte IAssemblyName */
                    DWORD dcc = 0;
                    CHECKHR(an->lpVtbl->GetDisplayName(an, NULL, &dcc, 0), 0x8007007Au);
                    CHECK(dcc > big_chars * 2);
                    WCHAR *disp_w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (size_t)dcc * sizeof(WCHAR));
                    CHECK(disp_w != NULL);
                    if (disp_w) {
                        DWORD dcc2 = dcc;
                        CHECKHR(an->lpVtbl->GetDisplayName(an, disp_w, &dcc2, 0), S_OK);
                        CHECK(dcc2 == dcc && disp_w[0] == L'Z');
                        HeapFree(GetProcessHeap(), 0, disp_w);
                    }
                    CHECKHR(an->lpVtbl->IsEqual(an, an, 0), S_OK);
                    MyAsmName *an2 = NULL;
                    CHECKHR(an->lpVtbl->Clone(an, &an2), S_OK);
                    if (an2) {
                        CHECKHR(an->lpVtbl->IsEqual(an, an2, 0), S_OK);
                        DWORD cc2 = (DWORD)(big_chars + 2);
                        CHECKHR(an2->lpVtbl->GetName(an2, &cc2, got_w), S_OK);
                        CHECK(cc2 == (DWORD)(big_chars + 1) && got_w[0] == L'Z');
                        an2->lpVtbl->Release(an2);
                    }

                    an->lpVtbl->Release(an);
                }
            }
            if (got_w) HeapFree(GetProcessHeap(), 0, got_w);
            if (big_w) HeapFree(GetProcessHeap(), 0, big_w);
        }
    }

    /* 3d (R1 #3): wimgapi WIMSetImageInformation / WIMGetImageInformation > 16 MiB */
    HMODULE hwim = LoadLibraryA("wimgapi.dll");
    CHECK(hwim != NULL);
    if (hwim) {
        HANDLE (WINAPI *pWimCreate)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *) =
            (void *)GetProcAddress(hwim, "WIMCreateFile");
        BOOL (WINAPI *pWimClose)(HANDLE) = (void *)GetProcAddress(hwim, "WIMCloseHandle");
        BOOL (WINAPI *pWimSetInfo)(HANDLE, void *, DWORD) = (void *)GetProcAddress(hwim, "WIMSetImageInformation");
        BOOL (WINAPI *pWimGetInfo)(HANDLE, void **, DWORD *) = (void *)GetProcAddress(hwim, "WIMGetImageInformation");
        CHECK(pWimCreate && pWimClose && pWimSetInfo && pWimGetInfo);
        if (pWimCreate && pWimClose && pWimSetInfo && pWimGetInfo) {
            WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
            DWORD tlen = GetTempPathW(MAX_PATH, tdir);
            CHECK(tlen > 0 && tlen < MAX_PATH - 40);
            if (tlen > 0 && tlen < MAX_PATH - 40) {
                wsprintfW(tpath, L"%sh18_wim_%lu.wim", tdir, (unsigned long)GetCurrentProcessId());
                DWORD cres = 0;
                HANDLE hw = pWimCreate(tpath, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, &cres);
                CHECK(hw != NULL && hw != INVALID_HANDLE_VALUE);
                if (hw && hw != INVALID_HANDLE_VALUE) {
                    const DWORD big_xml_bytes = 17u * 1024u * 1024u; /* 17 MiB > old 16 MiB cap */
                    const size_t nchars = big_xml_bytes / sizeof(WCHAR);
                    WCHAR *xml_in = (WCHAR *)VirtualAlloc(NULL, big_xml_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    CHECK(xml_in != NULL);
                    if (xml_in) {
                        xml_in[0] = 0xFEFF;
                        memcpy(xml_in + 1, L"<WIM>", 5 * sizeof(WCHAR));
                        for (size_t i = 6; i < nchars - 7; i++) xml_in[i] = L'A';
                        memcpy(xml_in + nchars - 7, L"</WIM>", 6 * sizeof(WCHAR));
                        xml_in[nchars - 1] = 0;

                        CHECK(pWimSetInfo(hw, xml_in, big_xml_bytes) == TRUE);
                        void *xml_out = NULL;
                        DWORD out_sz = 0;
                        CHECK(pWimGetInfo(hw, &xml_out, &out_sz) == TRUE);
                        CHECK(xml_out != NULL && out_sz == big_xml_bytes);
                        if (xml_out && out_sz == big_xml_bytes) {
                            const WCHAR *ow = (const WCHAR *)xml_out;
                            CHECK(ow[0] == 0xFEFF && ow[1] == L'<' && ow[nchars - 2] == L'>' && ow[nchars - 1] == 0);
                        }
                        if (xml_out) LocalFree(xml_out);
                        VirtualFree(xml_in, 0, MEM_RELEASE);
                    }
                    CHECK(pWimClose(hw) == TRUE);
                }
                DeleteFileW(tpath);
            }
        }
    }

    /* 3c: PA19 TestApplyPatchToFileByBuffers with PATCH_OPT_INTERLEAVE_ and ic = 65537 */
    HMODULE hpa = LoadLibraryA("mspatcha.dll");
    CHECK(hpa != NULL);
    if (hpa) {
        BOOL (WINAPI *pTestBuf)(BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG) =
            (void *)GetProcAddress(hpa, "TestApplyPatchToFileByBuffers");
        CHECK(pTestBuf != NULL);
        if (pTestBuf) {
            crc32_init();
            uint8_t old_file[4] = { 'A', 'B', 'C', 'D' };
            uint32_t old_crc = crc32_calc(old_file, 4);
            const uint32_t ic = 65537u;
            const size_t interleave_vals = (size_t)ic * 3u - 1u;
            const size_t max_sz = 128u + interleave_vals;
            uint8_t *patch = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, max_sz);
            CHECK(patch != NULL);
            if (patch) {
                size_t p = 0;
                uint32_t magic = 0x39314150u; /* "PA19" */
                uint32_t opts = 0x00040000u | 0x40000000u; /* NO_REBASE | INTERLEAVE */
                memcpy(patch + p, &magic, 4); p += 4;
                memcpy(patch + p, &opts, 4); p += 4;
                p += put_uvli(patch + p, 4);          /* patched_size = 4 */
                memcpy(patch + p, &old_crc, 4); p += 4; /* patched_crc == old_crc (exact match!) */
                patch[p++] = 1;                       /* input_count = 1 */
                patch[p++] = 0x80u;                   /* svli delta = 0 */
                memcpy(patch + p, &old_crc, 4); p += 4; /* old_crc */
                patch[p++] = 0;                       /* n_ig = 0 */
                patch[p++] = 0;                       /* n_ret = 0 */
                patch[p++] = 0x80u;                   /* unknown_count = 0 */
                p += put_uvli(patch + p, ic);         /* ic = 65537 */
                memset(patch + p, 0x80, interleave_vals); p += interleave_vals;
                patch[p++] = 0x80u;                   /* ssz = 0 */
                pa19_append_crc_fixup(patch, p);
                p += 4;

                SetLastError(0);
                ULONG new_sz = 0;
                BOOL ok = pTestBuf(patch, (ULONG)p, old_file, 4, &new_sz, 0);
                DWORD le = GetLastError();
                CHECK(ok == TRUE && le == 0 && new_sz == 4);

                /* Corrupt truncated ic = 0xFFFFFFFF must fail fast with ERR_PATCH_CORRUPT_ */
                uint8_t bad[64];
                size_t q = 0;
                memcpy(bad + q, &magic, 4); q += 4;
                memcpy(bad + q, &opts, 4); q += 4;
                q += put_uvli(bad + q, 4);
                memcpy(bad + q, &old_crc, 4); q += 4;
                bad[q++] = 1;
                bad[q++] = 0x80u;
                memcpy(bad + q, &old_crc, 4); q += 4;
                bad[q++] = 0; bad[q++] = 0; bad[q++] = 0x80u;
                q += put_uvli(bad + q, 0xFFFFFFFFu);
                pa19_append_crc_fixup(bad, q);
                q += 4;

                SetLastError(0);
                ULONG new_sz2 = 0;
                BOOL ok2 = pTestBuf(bad, (ULONG)q, old_file, 4, &new_sz2, 0);
                DWORD le2 = GetLastError();
                CHECK(ok2 == FALSE && le2 == 0xC00E4102u);

                HeapFree(GetProcessHeap(), 0, patch);
            }
        }
    }
}

/* ============================================================================
 * 4. H10G-13-P4-LOC + H18F-14: dwrite_analysis.cpp
 *    - Long locale (>256 chars) via tt_peek_len/tt_peek_copy + bad-ptr rejection
 *    - DWRITE_MAX_GLYPHS (1M) removed in GetJustificationOpportunities & ApplyCharacterSpacing
 * ============================================================================ */
static void test_dwrite_analysis_limits(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL);
    if (!hdw) return;
    HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **) =
        (void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pDWriteCreateFactory != NULL);
    if (!pDWriteCreateFactory) return;

    IDWriteFactory *fac = NULL;
    CHECKHR(pDWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac), S_OK);
    if (!fac) return;

    IDWriteTextAnalyzer *a0 = NULL;
    IDWriteTextAnalyzer2 *an = NULL;
    CHECKHR(IDWriteFactory_CreateTextAnalyzer(fac, &a0), S_OK);
    if (a0) {
        CHECKHR(IDWriteTextAnalyzer_QueryInterface(a0, &IID_IDWriteTextAnalyzer2, (void **)&an), S_OK);
        IDWriteTextAnalyzer_Release(a0);
    }

    /* Obtain any system font face for GetBaseline / GetTypographicFeatures / CheckTypographicFeature */
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFace *face = NULL;
    if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE)) && coll) {
        UINT32 fc = IDWriteFontCollection_GetFontFamilyCount(coll);
        if (fc > 0) {
            IDWriteFontFamily *fam = NULL;
            if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
                IDWriteFont *font = NULL;
                if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font) {
                    (void)IDWriteFont_CreateFontFace(font, &face);
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(coll);
    }
    CHECK(an != NULL && face != NULL);

    if (an && face) {
        DWRITE_SCRIPT_ANALYSIS sa = { 25 /* Latin */, DWRITE_SCRIPT_SHAPES_DEFAULT };

        /* 4a. Long locale (>256 WCHARs, e.g. 320-char BCP-47 private-use tag) must succeed,
         * and an unreadable page-boundary locale must return E_INVALIDARG without crashing. */
        WCHAR long_loc[322];
        memcpy(long_loc, L"en-US-x-", 8 * sizeof(WCHAR));
        for (int i = 8; i < 320; i++) long_loc[i] = L'a';
        long_loc[320] = 0;

        INT32 coord = 0;
        BOOL exists = FALSE;
        CHECKHR(IDWriteTextAnalyzer2_GetBaseline(an, face, DWRITE_BASELINE_MINIMUM, FALSE, TRUE, sa, long_loc, &coord, &exists), S_OK);

        UINT32 actual_tags = 0;
        DWRITE_FONT_FEATURE_TAG tags[16];
        HRESULT hr_feat = IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, sa, long_loc, 16, &actual_tags, tags);
        CHECK(hr_feat == S_OK || hr_feat == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));

        UINT16 g1 = 0;
        UINT8 app1 = 0;
        CHECKHR(IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, sa, long_loc, DWRITE_FONT_FEATURE_TAG_KERNING, 1, &g1, &app1), S_OK);

        /* Page-boundary unterminated locale -> E_INVALIDARG (no crash!) */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            WCHAR *bad_loc = (WCHAR *)(pages + 4096 - 8);
            bad_loc[0] = L'e'; bad_loc[1] = L'n'; bad_loc[2] = L'-'; bad_loc[3] = L'U';
            CHECKHR(IDWriteTextAnalyzer2_GetBaseline(an, face, DWRITE_BASELINE_MINIMUM, FALSE, TRUE, sa, bad_loc, &coord, &exists), E_INVALIDARG);
            CHECKHR(IDWriteTextAnalyzer2_GetTypographicFeatures(an, face, sa, bad_loc, 16, &actual_tags, tags), E_INVALIDARG);
            CHECKHR(IDWriteTextAnalyzer2_CheckTypographicFeature(an, face, sa, bad_loc, DWRITE_FONT_FEATURE_TAG_KERNING, 1, &g1, &app1), E_INVALIDARG);
            VirtualFree(pages, 0, MEM_RELEASE);
        }

        /* 4b. > DWRITE_MAX_GLYPHS (1u << 20) in GetJustificationOpportunities & ApplyCharacterSpacing */
        const UINT32 big_g = (1u << 20) + 16u;
        DWRITE_SHAPING_GLYPH_PROPERTIES *gp = (DWRITE_SHAPING_GLYPH_PROPERTIES *)VirtualAlloc(
            NULL, (SIZE_T)big_g * sizeof(*gp), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWRITE_JUSTIFICATION_OPPORTUNITY *jo = (DWRITE_JUSTIFICATION_OPPORTUNITY *)VirtualAlloc(
            NULL, (SIZE_T)big_g * sizeof(*jo), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        FLOAT *adv = (FLOAT *)VirtualAlloc(NULL, (SIZE_T)big_g * sizeof(FLOAT), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWRITE_GLYPH_OFFSET *off = (DWRITE_GLYPH_OFFSET *)VirtualAlloc(
            NULL, (SIZE_T)big_g * sizeof(*off), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gp && jo && adv && off);
        if (gp && jo && adv && off) {
            gp[big_g - 1].isClusterStart = 1;
            gp[big_g - 1].justification = 1; /* BLANK */
            CHECKHR(IDWriteTextAnalyzer2_GetJustificationOpportunities(an, face, 16.0f, sa, 0, big_g, NULL, NULL, gp, jo), S_OK);
            CHECK(jo[big_g - 1].expansionMaximum == 16.0f);

            /* ApplyCharacterSpacing in-place with len = 1, glyph_count = big_g */
            UINT16 cl = 0;
            adv[big_g - 1] = 10.0f;
            CHECKHR(IDWriteTextAnalyzer2_ApplyCharacterSpacing(an, 1.0f, 1.0f, 0.0f, 1, big_g, &cl, adv, off, gp, adv, off), S_OK);
        }
        if (off) VirtualFree(off, 0, MEM_RELEASE);
        if (adv) VirtualFree(adv, 0, MEM_RELEASE);
        if (jo) VirtualFree(jo, 0, MEM_RELEASE);
        if (gp) VirtualFree(gp, 0, MEM_RELEASE);
    }

    if (face) IDWriteFontFace_Release(face);
    if (an) IDWriteTextAnalyzer2_Release(an);
    IDWriteFactory_Release(fac);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_gdiplus_rodata_iid();
    test_wic_codecs_limits();
    test_p2_inst_limits();
    test_dwrite_analysis_limits();
    CoUninitialize();
    if (fails) {
        printf("TEST_H18_GDIPA19_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H18_GDIPA19_1440 OK\n");
    return 0;
}
