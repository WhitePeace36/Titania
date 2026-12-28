/*
 * test_fuzz_f18_1440: Regression tests for Pass-1 Wave F18 Win11 26100 Parity & P0 ABI Fixes:
 *   - Bug #74: comdlg32!Ssync_ANSI_UNICODE_Struct_For_WOW returns void and preserves LastError (i386 12B stdcall)
 *   - Bug #75: GetOpenFileNameW/A & GetSaveFileNameW/A CDERR_NOHOOK (11) & CDERR_FINDRESFAILURE (6) + headless hook E2E
 *   - Bug #76: D2D1 EffectContext::GetDpi (96 in Initialize -> live DC DPI in PrepareForRender),
 *              LookupTable3D Win11 axis order (extents[0]=B,[1]=G,[2]=R),
 *              ColorManagement D2D1_PROPERTY_TYPE_COLOR_CONTEXT (18)
 *   - Bug #77: ID3D11Linker::Link library-profile validation (E_FAIL on standalone shader, S_OK on LIBH+LIBF),
 *              D3DLoadModule DXBC MD5 checksum & version validation,
 *              IDCompositionVisual::SetTransformParent (S_OK on self/cycle/non-ancestor, E_INVALIDARG cross-device, safe Commit)
 */
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef CINTERFACE
#define CINTERFACE
#endif
#ifndef INITGUID
#define INITGUID
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <commdlg.h>
#include <cderr.h>
#include <objbase.h>
#include <shlwapi.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
typedef struct ID2D1Image ID2D1Image;
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dxbc_test_util.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])
#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

/* ============================================================================
 * 1. Bug #74: comdlg32!Ssync_ANSI_UNICODE_Struct_For_WOW
 * ============================================================================ */
static void test_bug74_ssync(void)
{
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(hcd != NULL, "LoadLibrary(comdlg32.dll)");
    if (!hcd) return;

    typedef void (WINAPI *ssync_t)(HWND, BOOL, UINT);
    ssync_t pByName = (ssync_t)(void *)GetProcAddress(hcd, "Ssync_ANSI_UNICODE_Struct_For_WOW");
    ssync_t pByOrd  = (ssync_t)(void *)GetProcAddress(hcd, MAKEINTRESOURCEA(126));
    CHECK(pByName != NULL && pByName == pByOrd, "Ssync export & ordinal #126 match");

    HWND hw = CreateWindowExW(0, L"STATIC", L"f18", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (pByName && hw) {
        volatile DWORD guard = 0xCAFEBABEu;
        SetLastError(0x55AA1234u);
        pByName(NULL, TRUE, 0);
        CHECK(GetLastError() == 0x55AA1234u, "Ssync(NULL) clobbered GLE: 0x%lx", GetLastError());

        SetLastError(0x55AA1234u);
        pByName(hw, TRUE, 99);
        CHECK(GetLastError() == 0x55AA1234u, "Ssync(badtype=99) clobbered GLE: 0x%lx", GetLastError());

        for (UINT t = 0; t <= 5; t++) {
            SetLastError(0x55AA1234u);
            pByName(hw, (t & 1u) ? TRUE : FALSE, t);
            CHECK(GetLastError() == 0x55AA1234u, "Ssync(valid, type=%u) clobbered GLE: 0x%lx", t, GetLastError());
        }
        CHECK(guard == 0xCAFEBABEu, "stack guard corrupted (i386 stdcall pop mismatch)");
    }
    if (hw) DestroyWindow(hw);
    FreeLibrary(hcd);
}

/* ============================================================================
 * 2. Bug #75: GetOpenFileNameW/A & GetSaveFileNameW/A error codes + E2E hook
 * ============================================================================ */
static volatile int g_ofn_hook_seen = 0;
static UINT_PTR CALLBACK f18_ofn_cancel_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        g_ofn_hook_seen |= 1;
        HWND par = GetParent(hdlg);
        PostMessageW(par ? par : hdlg, WM_COMMAND, IDCANCEL, 0);
        return 1;
    }
    if (msg == WM_NOTIFY) {
        g_ofn_hook_seen |= 2;
        HWND par = GetParent(hdlg);
        PostMessageW(par ? par : hdlg, WM_COMMAND, IDCANCEL, 0);
    }
    return 0;
}

static void test_bug75_comdlg_ofn(void)
{
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(hcd != NULL, "LoadLibrary(comdlg32.dll)");
    if (!hcd) return;

    typedef BOOL (WINAPI *gofnw_t)(LPOPENFILENAMEW);
    typedef BOOL (WINAPI *gofna_t)(LPOPENFILENAMEA);
    typedef DWORD (WINAPI *cdee_t)(void);
    gofnw_t pOpenW = (gofnw_t)(void *)GetProcAddress(hcd, "GetOpenFileNameW");
    gofnw_t pSaveW = (gofnw_t)(void *)GetProcAddress(hcd, "GetSaveFileNameW");
    gofna_t pOpenA = (gofna_t)(void *)GetProcAddress(hcd, "GetOpenFileNameA");
    gofna_t pSaveA = (gofna_t)(void *)GetProcAddress(hcd, "GetSaveFileNameA");
    cdee_t  pCdee  = (cdee_t)(void *)GetProcAddress(hcd, "CommDlgExtendedError");
    CHECK(pOpenW && pSaveW && pOpenA && pSaveA && pCdee, "comdlg32 file dialog exports");
    if (!pOpenW || !pSaveW || !pOpenA || !pSaveA || !pCdee) { FreeLibrary(hcd); return; }

    HINSTANCE hinst = GetModuleHandleW(NULL);
    WCHAR fbW[MAX_PATH] = { 0 };
    char  fbA[MAX_PATH] = { 0 };

    gofnw_t fnsW[2] = { pOpenW, pSaveW };
    for (int i = 0; i < 2; i++) {
        OPENFILENAMEW ofn;
        memset(&ofn, 0, sizeof(ofn));
        ofn.lStructSize = sizeof(ofn);
        ofn.lpstrFile = fbW;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
        ofn.lpfnHook = NULL;
        CHECK(!fnsW[i](&ofn) && pCdee() == CDERR_NOHOOK,
              "W[%d] legacy OFN_ENABLEHOOK NULL hook -> cderr=%lu want %u", i, pCdee(), (unsigned)CDERR_NOHOOK);

        ofn.Flags = OFN_ENABLETEMPLATE | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
        ofn.hInstance = hinst;
        ofn.lpfnHook = f18_ofn_cancel_hook;
        ofn.lpTemplateName = NULL;
        CHECK(!fnsW[i](&ofn) && pCdee() == CDERR_FINDRESFAILURE,
              "W[%d] OFN_ENABLETEMPLATE NULL name -> cderr=%lu want %u", i, pCdee(), (unsigned)CDERR_FINDRESFAILURE);

        ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATE;
        ofn.hInstance = hinst;
        ofn.lpfnHook = NULL;
        ofn.lpTemplateName = NULL;
        CHECK(!fnsW[i](&ofn) && pCdee() == CDERR_FINDRESFAILURE,
              "W[%d] OFN_EXPLORER|OFN_ENABLETEMPLATE NULL name -> cderr=%lu want %u", i, pCdee(), (unsigned)CDERR_FINDRESFAILURE);

        ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE | OFN_ENABLEHOOK;
        ofn.hInstance = NULL;
        ofn.lpfnHook = NULL;
        CHECK(!fnsW[i](&ofn) && pCdee() == CDERR_NOHOOK,
              "W[%d] OFN_EXPLORER|OFN_ENABLETEMPLATEHANDLE|OFN_ENABLEHOOK NULL hook -> cderr=%lu want %u", i, pCdee(), (unsigned)CDERR_NOHOOK);

        ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE;
        ofn.hInstance = NULL;
        CHECK(!fnsW[i](&ofn) && pCdee() == CDERR_NOHINSTANCE,
              "W[%d] OFN_ENABLETEMPLATEHANDLE NULL hInstance -> cderr=%lu want %u", i, pCdee(), (unsigned)CDERR_NOHINSTANCE);
    }

    gofna_t fnsA[2] = { pOpenA, pSaveA };
    for (int i = 0; i < 2; i++) {
        OPENFILENAMEA ofn;
        memset(&ofn, 0, sizeof(ofn));
        ofn.lStructSize = sizeof(ofn);
        ofn.lpstrFile = fbA;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
        CHECK(!fnsA[i](&ofn) && pCdee() == CDERR_NOHOOK,
              "A[%d] legacy OFN_ENABLEHOOK NULL hook -> cderr=%lu", i, pCdee());

        ofn.Flags = OFN_ENABLETEMPLATE | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
        ofn.hInstance = hinst;
        ofn.lpfnHook = f18_ofn_cancel_hook;
        ofn.lpTemplateName = NULL;
        CHECK(!fnsA[i](&ofn) && pCdee() == CDERR_FINDRESFAILURE,
              "A[%d] OFN_ENABLETEMPLATE NULL name -> cderr=%lu", i, pCdee());
    }

    /* End-to-end headless OFN_ENABLETEMPLATEHANDLE + OFN_ENABLEHOOK auto-cancel on both Open & Save */
    {
#pragma pack(push, 2)
        struct {
            DLGTEMPLATE hdr;
            WORD menu, cls, title;
            DLGITEMTEMPLATE item;
            WORD icls_ff, icls_static, ititle, iextra;
        } tmpl;
#pragma pack(pop)
        memset(&tmpl, 0, sizeof(tmpl));
        tmpl.hdr.style = WS_CHILD | DS_CONTROL;
        tmpl.hdr.cdit = 1; tmpl.hdr.cx = 80; tmpl.hdr.cy = 20;
        tmpl.item.style = WS_CHILD | WS_VISIBLE;
        tmpl.item.x = 2; tmpl.item.y = 2; tmpl.item.cx = 40; tmpl.item.cy = 10;
        tmpl.item.id = 7777;
        tmpl.icls_ff = 0xFFFF; tmpl.icls_static = 0x0082;
        for (int i = 0; i < 2; i++) {
            OPENFILENAMEW ofn;
            memset(&ofn, 0, sizeof(ofn));
            ofn.lStructSize = sizeof(ofn);
            ofn.hInstance = (HINSTANCE)&tmpl;
            ofn.lpstrFile = fbW;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
            ofn.lpfnHook = f18_ofn_cancel_hook;
            g_ofn_hook_seen = 0;
            BOOL ok = fnsW[i](&ofn);
            CHECK(!ok && pCdee() == 0 && g_ofn_hook_seen != 0,
                  "W[%d] headless hook cancel ok=%d cderr=%lu seen=%d", i, ok, pCdee(), g_ofn_hook_seen);
        }
    }
    FreeLibrary(hcd);
}

/* ============================================================================
 * 3. Bug #76: D2D1 EffectContext::GetDpi + LookupTable3D + ColorManagement
 * ============================================================================ */
static const GUID kIID_ID2D1Factory1_F      = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1DeviceContext5_F = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID kIID_ID2D1EffectImpl_F    = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID kFX_Flood_F               = { 0x61c23c20, 0xae69, 0x4d8e, { 0x94, 0xcf, 0x50, 0x07, 0x8d, 0xf6, 0x38, 0xf2 } };
static const GUID kFX_LookupTable3D_F       = { 0x349e0eda, 0x0088, 0x4a79, { 0x9c, 0xa3, 0xc7, 0xe3, 0x00, 0x20, 0x20, 0x20 } };
static const GUID kFX_ColorManagement_F     = { 0x1a28524c, 0xfdd6, 0x4aa4, { 0xae, 0x8f, 0x83, 0x7e, 0xb8, 0x26, 0x7b, 0x37 } };

#define DC_BASE_F ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    F_DC_CREATE_BMP1 = 57, F_DC_CREATE_CC = 59, F_DC_CREATE_EFFECT = 63,
    F_DC_SET_TARGET = 74, F_DC_SET_UNIT_MODE = 80, F_DC_DRAW_IMAGE = 83,
    F_DC2_CREATE_LUT3D = DC_BASE_F + 7,
    F_FX_GET_TYPE = 6, F_FX_SET_VAL = 9, F_FX_GET_VAL = 11, F_FX_SET_IN = 14, F_FX_GET_OUT = 18
};

static float g_f18_init_dx, g_f18_init_dy, g_f18_prep_dx, g_f18_prep_dy;
static UINT32 g_f18_prep_ct;
static HRESULT g_f18_tn_hr;

typedef struct { const void *vtbl; LONG refs; void *ectx; } F18CustomFx;
static HRESULT WINAPI f18_fx_qi(void *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID2D1EffectImpl_F)) {
        InterlockedIncrement(&((F18CustomFx *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI f18_fx_ar(void *s) { return (ULONG)InterlockedIncrement(&((F18CustomFx *)s)->refs); }
static ULONG WINAPI f18_fx_rel(void *s)
{
    F18CustomFx *m = (F18CustomFx *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (!r) { if (m->ectx) IUnknown_Release((IUnknown *)m->ectx); free(m); }
    return r;
}
static HRESULT WINAPI f18_fx_init(void *s, void *ectx, void *graph)
{
    F18CustomFx *m = (F18CustomFx *)s;
    m->ectx = ectx;
    if (ectx) IUnknown_AddRef((IUnknown *)ectx);
    ((void (WINAPI *)(void *, float *, float *))SLOT(ectx, 3))(ectx, &g_f18_init_dx, &g_f18_init_dy);
    void *sub = NULL;
    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(ectx, 4))(ectx, &kFX_Flood_F, &sub)) && sub) {
        void *tn = NULL;
        g_f18_tn_hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(ectx, 6))(ectx, sub, &tn);
        if (SUCCEEDED(g_f18_tn_hr) && tn) {
            ((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 4))(graph, tn);
            REL(tn);
        }
        REL(sub);
    }
    return S_OK;
}
static HRESULT WINAPI f18_fx_prep(void *s, UINT32 ct)
{
    F18CustomFx *m = (F18CustomFx *)s;
    g_f18_prep_ct = ct;
    if (m->ectx) ((void (WINAPI *)(void *, float *, float *))SLOT(m->ectx, 3))(m->ectx, &g_f18_prep_dx, &g_f18_prep_dy);
    return S_OK;
}
static HRESULT WINAPI f18_fx_setg(void *s, void *g) { (void)s; (void)g; return S_OK; }
static const void *const g_f18_fx_vtbl[6] = {
    (void *)f18_fx_qi, (void *)f18_fx_ar, (void *)f18_fx_rel,
    (void *)f18_fx_init, (void *)f18_fx_prep, (void *)f18_fx_setg
};
static HRESULT WINAPI f18_fx_factory(IUnknown **out)
{
    F18CustomFx *m = (F18CustomFx *)calloc(1, sizeof(*m));
    if (!m) return E_OUTOFMEMORY;
    m->vtbl = g_f18_fx_vtbl; m->refs = 1;
    *out = (IUnknown *)m;
    return S_OK;
}

static void wr16_be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static void build_rb_swap_icc_f18(uint8_t p[368])
{
    memset(p, 0, 368);
    wr32_be(p + 0, 368);
    wr32_be(p + 8, 0x02100000u);
    memcpy(p + 12, "mntrRGB XYZ ", 12);
    memcpy(p + 36, "acsp", 4);
    wr32_be(p + 68, 0x0000F6D6u); wr32_be(p + 72, 0x00010000u); wr32_be(p + 76, 0x0000D32Du);
    wr32_be(p + 128, 7);
    static const struct { const char *t; uint32_t off, sz; } tags[7] = {
        { "wtpt", 216, 20 }, { "rXYZ", 236, 20 }, { "gXYZ", 256, 20 }, { "bXYZ", 276, 20 },
        { "rTRC", 296, 14 }, { "gTRC", 296, 14 }, { "bTRC", 296, 14 },
    };
    for (int i = 0; i < 7; i++) {
        uint8_t *e = p + 132 + i * 12;
        memcpy(e, tags[i].t, 4); wr32_be(e + 4, tags[i].off); wr32_be(e + 8, tags[i].sz);
    }
    memcpy(p + 216, "XYZ ", 4); wr32_be(p + 224, 0x0000F351u); wr32_be(p + 228, 0x00010000u); wr32_be(p + 232, 0x000116CCu);
    memcpy(p + 236, "XYZ ", 4); wr32_be(p + 244, 0x000024A0u); wr32_be(p + 248, 0x00000F84u); wr32_be(p + 252, 0x0000B6CFu);
    memcpy(p + 256, "XYZ ", 4); wr32_be(p + 264, 0x00006299u); wr32_be(p + 268, 0x0000B785u); wr32_be(p + 272, 0x000018DAu);
    memcpy(p + 276, "XYZ ", 4); wr32_be(p + 284, 0x00006FA2u); wr32_be(p + 288, 0x000038F5u); wr32_be(p + 292, 0x00000390u);
    memcpy(p + 296, "curv", 4); wr32_be(p + 304, 1); wr16_be(p + 308, 0x0233u);
}

static int read_px_f18(ID2D1DeviceContext *dc, ID2D1Bitmap1 *tgt, uint32_t *out, UINT32 w, UINT32 h)
{
    D2D1_BITMAP_PROPERTIES1 sp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f,
                                   D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    ID2D1Bitmap1 *cpu = NULL;
    D2D1_SIZE_U sz = { w, h };
    typedef HRESULT (WINAPI *cb1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
    if (FAILED(((cb1_t)SLOT(dc, F_DC_CREATE_BMP1))(dc, sz, NULL, 0, &sp, &cpu)) || !cpu) return 0;
    D2D1_POINT_2U pt = { 0, 0 };
    D2D1_RECT_U rc = { 0, 0, w, h };
    HRESULT hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)cpu, &pt, (ID2D1Bitmap *)tgt, &rc);
    if (FAILED(hr)) { REL(cpu); return 0; }
    D2D1_MAPPED_RECT mr = { 0, NULL };
    hr = ID2D1Bitmap1_Map(cpu, D2D1_MAP_OPTIONS_READ, &mr);
    if (FAILED(hr)) { REL(cpu); return 0; }
    for (UINT32 y = 0; y < h; y++) memcpy(out + y * w, mr.bits + y * mr.pitch, w * 4);
    ID2D1Bitmap1_Unmap(cpu);
    REL(cpu);
    return 1;
}

static void test_bug76_d2d1_effects(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    CHECK(hd2d && hd3d, "load d2d1.dll + d3d11.dll");
    if (!hd2d || !hd3d) return;

    typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    typedef HRESULT (WINAPI *d3d_cd_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    d2d_cf_t pD2D = (d2d_cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    d3d_cd_t pD3D = (d3d_cd_t)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    ID2D1Factory1 *fac = NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    void *dc5 = NULL;
    ID2D1Bitmap1 *tgt = NULL, *bmp_red = NULL, *bmp_blue = NULL;

    HRESULT hr = pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1_F, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=%#lx", hr);
    hr = pD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx);
    if (FAILED(hr) || !d3d)
        hr = pD3D(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx);
    CHECK(SUCCEEDED(hr) && d3d, "D3D11CreateDevice hr=%#lx", hr);
    if (d3d) ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi);
    if (fac && dxgi) ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    if (dev) ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    if (dc) IUnknown_QueryInterface((IUnknown *)dc, &kIID_ID2D1DeviceContext5_F, &dc5);
    CHECK(dc && dc5, "D2D1DeviceContext + DC5");
    if (!dc || !dc5) goto done;

    typedef HRESULT (WINAPI *cb1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
    typedef HRESULT (WINAPI *ce_t)(void *, const GUID *, ID2D1Effect **);
    typedef UINT32  (WINAPI *gt_t)(void *, UINT32);
    typedef HRESULT (WINAPI *sv_t)(void *, UINT32, UINT32, const BYTE *, UINT32);
    typedef HRESULT (WINAPI *gv_t)(void *, UINT32, UINT32, BYTE *, UINT32);
    typedef void    (WINAPI *si_t)(void *, UINT32, ID2D1Image *, BOOL);
    typedef void    (WINAPI *go_t)(void *, ID2D1Image **);
    typedef void    (WINAPI *di_t)(void *, ID2D1Image *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32);

    D2D1_BITMAP_PROPERTIES1 tp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
    D2D1_BITMAP_PROPERTIES1 ip = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
    D2D1_SIZE_U sz32 = { 32, 32 };
    uint32_t red[32 * 32], blue[32 * 32], px[32 * 32];
    for (int i = 0; i < 32 * 32; i++) { red[i] = 0xFFFF0000u; blue[i] = 0xFF0000FFu; }
    ((cb1_t)SLOT(dc, F_DC_CREATE_BMP1))(dc, sz32, NULL, 0, &tp, &tgt);
    ((cb1_t)SLOT(dc, F_DC_CREATE_BMP1))(dc, sz32, red, 32 * 4, &ip, &bmp_red);
    ((cb1_t)SLOT(dc, F_DC_CREATE_BMP1))(dc, sz32, blue, 32 * 4, &ip, &bmp_blue);
    ((void (WINAPI *)(void *, ID2D1Image *))SLOT(dc, F_DC_SET_TARGET))(dc, (ID2D1Image *)tgt);
    CHECK(tgt && bmp_red && bmp_blue, "D2D1 target & input bitmaps");

    /* 76a: EffectContext::GetDpi returns (96,96) in Initialize(), live DC DPI in PrepareForRender, and (96,96) in PIXELS mode */
    {
        static const GUID kClsid = { 0x11223344, 0x5566, 0x7799, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x18, 0x01 } };
        static const char xml[] = "\xEF\xBB\xBF<?xml version='1.0'?><Effect>"
            "<Property name='DisplayName' type='string' value='F18FX'/>"
            "<Property name='Author' type='string' value='T'/>"
            "<Property name='Category' type='string' value='T'/>"
            "<Property name='Description' type='string' value='T'/>"
            "<Inputs></Inputs></Effect>";
        IStream *st = SHCreateMemStream((const BYTE *)xml, (UINT)(sizeof(xml) - 1));
        typedef HRESULT (WINAPI *rfs_t)(void *, const GUID *, IStream *, const void *, UINT32, void *);
        hr = st ? ((rfs_t)SLOT(fac, 22))(fac, &kClsid, st, NULL, 0, (void *)f18_fx_factory) : E_FAIL;
        REL(st);
        CHECK(hr == S_OK, "RegisterEffectFromStream hr=%#lx", hr);
        if (SUCCEEDED(hr)) {
            ID2D1RenderTarget_SetDpi((ID2D1RenderTarget *)dc, 144.0f, 192.0f);
            g_f18_init_dx = g_f18_init_dy = g_f18_prep_dx = g_f18_prep_dy = 0.0f;
            g_f18_prep_ct = 0; g_f18_tn_hr = E_FAIL;
            ID2D1Effect *ce = NULL;
            hr = ((ce_t)SLOT(dc, F_DC_CREATE_EFFECT))(dc, &kClsid, &ce);
            CHECK(hr == S_OK && ce && g_f18_tn_hr == S_OK, "CreateEffect + TransformNodeFromEffect hr=%#lx tn=%#lx", hr, g_f18_tn_hr);
            CHECK(fabsf(g_f18_init_dx - 96.0f) < 0.01f && fabsf(g_f18_init_dy - 96.0f) < 0.01f,
                  "Initialize GetDpi=(%.1f,%.1f) want (96,96)", g_f18_init_dx, g_f18_init_dy);
            if (ce) {
                ID2D1Image *oi = NULL; ((go_t)SLOT(ce, F_FX_GET_OUT))(ce, &oi);
                D2D1_RECT_F bnd = { 0, 0, 0, 0 };
                ID2D1DeviceContext_GetImageLocalBounds(dc, oi, &bnd);
                CHECK(fabsf(g_f18_prep_dx - 144.0f) < 0.01f && fabsf(g_f18_prep_dy - 192.0f) < 0.01f && (g_f18_prep_ct & 2u) != 0,
                      "PrepareForRender DIPS GetDpi=(%.1f,%.1f) ct=%#x want (144,192)", g_f18_prep_dx, g_f18_prep_dy, g_f18_prep_ct);

                ((void (WINAPI *)(void *, UINT32))SLOT(dc, F_DC_SET_UNIT_MODE))(dc, 1 /* D2D1_UNIT_MODE_PIXELS */);
                g_f18_prep_dx = g_f18_prep_dy = 0.0f; g_f18_prep_ct = 0;
                ID2D1DeviceContext_GetImageLocalBounds(dc, oi, &bnd);
                CHECK(fabsf(g_f18_prep_dx - 96.0f) < 0.01f && fabsf(g_f18_prep_dy - 96.0f) < 0.01f && (g_f18_prep_ct & 2u) != 0,
                      "PrepareForRender PIXELS GetDpi=(%.1f,%.1f) ct=%#x want (96,96)", g_f18_prep_dx, g_f18_prep_dy, g_f18_prep_ct);
                ((void (WINAPI *)(void *, UINT32))SLOT(dc, F_DC_SET_UNIT_MODE))(dc, 0 /* D2D1_UNIT_MODE_DIPS */);
                REL(oi);
                REL(ce);
            }
            ID2D1Factory1_UnregisterEffect(fac, &kClsid);
            ID2D1RenderTarget_SetDpi((ID2D1RenderTarget *)dc, 96.0f, 96.0f);
        }
    }

    /* 76b: LookupTable3D Win11 axis order (extents[0]=B, [1]=G, [2]=R) with asymmetric non-cubic extents {3,2,4}:
     * map R -> B, G -> R, B -> G (cyclic permutation uniquely verifies all 3 axes!). */
    {
        UINT32 ext[3] = { 3, 2, 4 }; /* ex=B(3), ey=G(2), ez=R(4) */
        UINT32 str[2] = { 3 * 4, 3 * 2 * 4 };
        BYTE lut_d[4 * 2 * 3 * 4];
        for (UINT32 ir = 0; ir < ext[2]; ir++) {
            float rf = (float)ir / (float)(ext[2] - 1);
            for (UINT32 ig = 0; ig < ext[1]; ig++) {
                float gf = (float)ig / (float)(ext[1] - 1);
                for (UINT32 ib = 0; ib < ext[0]; ib++) {
                    float bf = (float)ib / (float)(ext[0] - 1);
                    size_t idx = ((size_t)ir * ext[1] * ext[0] + (size_t)ig * ext[0] + ib) * 4u;
                    lut_d[idx + 0] = (BYTE)lrintf(gf * 255.f); /* out R = in G */
                    lut_d[idx + 1] = (BYTE)lrintf(bf * 255.f); /* out G = in B */
                    lut_d[idx + 2] = (BYTE)lrintf(rf * 255.f); /* out B = in R */
                    lut_d[idx + 3] = 255;
                }
            }
        }
        typedef HRESULT (WINAPI *clut_t)(void *, UINT32, const UINT32 *, const BYTE *, UINT32, const UINT32 *, void **);
        void *lut = NULL;
        hr = ((clut_t)SLOT(dc5, F_DC2_CREATE_LUT3D))(dc5, 1, ext, lut_d, sizeof(lut_d), str, &lut);
        CHECK(hr == S_OK && lut, "CreateLookupTable3D({3,2,4}) hr=%#lx", hr);
        if (lut) {
            ID2D1Effect *fx = NULL;
            if (SUCCEEDED(((ce_t)SLOT(dc, F_DC_CREATE_EFFECT))(dc, &kFX_LookupTable3D_F, &fx)) && fx) {
                CHECK(((sv_t)SLOT(fx, F_FX_SET_VAL))(fx, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&lut, sizeof(lut)) == S_OK, "LUT3D SetValue");
                /* Input RED (R=1,G=0,B=0) -> expect BLUE (B>200, G<40, R<40) */
                ((si_t)SLOT(fx, F_FX_SET_IN))(fx, 0, (ID2D1Image *)bmp_red, TRUE);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &cl);
                ID2D1Image *oi = NULL; ((go_t)SLOT(fx, F_FX_GET_OUT))(fx, &oi);
                ((di_t)SLOT(dc, F_DC_DRAW_IMAGE))(dc, oi, NULL, NULL, 0, 0);
                REL(oi);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(hr == S_OK && read_px_f18(dc, tgt, px, 32, 32), "LUT3D red->blue draw");
                uint32_t c0 = px[16 * 32 + 16];
                CHECK((c0 & 0xFFu) > 200 && ((c0 >> 8) & 0xFFu) < 40 && ((c0 >> 16) & 0xFFu) < 40,
                      "LUT3D red->blue got 0x%08x", c0);

                /* Input BLUE (R=0,G=0,B=1) -> expect GREEN (G>200, R<40, B<40) */
                ((si_t)SLOT(fx, F_FX_SET_IN))(fx, 0, (ID2D1Image *)bmp_blue, TRUE);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &cl);
                ((go_t)SLOT(fx, F_FX_GET_OUT))(fx, &oi);
                ((di_t)SLOT(dc, F_DC_DRAW_IMAGE))(dc, oi, NULL, NULL, 0, 0);
                REL(oi);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(hr == S_OK && read_px_f18(dc, tgt, px, 32, 32), "LUT3D blue->green draw");
                uint32_t c1 = px[16 * 32 + 16];
                CHECK(((c1 >> 8) & 0xFFu) > 200 && (c1 & 0xFFu) < 40 && ((c1 >> 16) & 0xFFu) < 40,
                      "LUT3D blue->green got 0x%08x", c1);
                REL(fx);
            }
            REL(lut);
        }
    }

    /* 76c: ColorManagement property type is D2D1_PROPERTY_TYPE_COLOR_CONTEXT (18), rejecting T_IUNKNOWN (10) */
    {
        uint8_t icc[368];
        build_rb_swap_icc_f18(icc);
        typedef HRESULT (WINAPI *ccc_t)(void *, UINT32, const BYTE *, UINT32, ID2D1ColorContext **);
        ID2D1ColorContext *scc = NULL, *dcc = NULL, *got = NULL;
        ((ccc_t)SLOT(dc, F_DC_CREATE_CC))(dc, D2D1_COLOR_SPACE_CUSTOM, icc, sizeof(icc), &scc);
        ((ccc_t)SLOT(dc, F_DC_CREATE_CC))(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &dcc);
        ID2D1Effect *cm = NULL;
        if (scc && dcc && SUCCEEDED(((ce_t)SLOT(dc, F_DC_CREATE_EFFECT))(dc, &kFX_ColorManagement_F, &cm)) && cm) {
            CHECK(((gt_t)SLOT(cm, F_FX_GET_TYPE))(cm, 0) == D2D1_PROPERTY_TYPE_COLOR_CONTEXT,
                  "ColorManagement prop 0 type=%u want %u", ((gt_t)SLOT(cm, F_FX_GET_TYPE))(cm, 0), (unsigned)D2D1_PROPERTY_TYPE_COLOR_CONTEXT);
            CHECK(((gt_t)SLOT(cm, F_FX_GET_TYPE))(cm, 2) == D2D1_PROPERTY_TYPE_COLOR_CONTEXT,
                  "ColorManagement prop 2 type=%u want %u", ((gt_t)SLOT(cm, F_FX_GET_TYPE))(cm, 2), (unsigned)D2D1_PROPERTY_TYPE_COLOR_CONTEXT);

            /* Passing T_IUNKNOWN (10) MUST fail with E_INVALIDARG (Win11 26100 p8s3 d2d_fx_render sub=2) */
            CHECK(((sv_t)SLOT(cm, F_FX_SET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&scc, sizeof(scc)) == E_INVALIDARG,
                  "ColorManagement SetValue(T_IUNKNOWN) -> E_INVALIDARG");
            CHECK(((gv_t)SLOT(cm, F_FX_GET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (BYTE *)&got, sizeof(got)) == E_INVALIDARG && !got,
                  "ColorManagement GetValue(T_IUNKNOWN) -> E_INVALIDARG");

            /* Passing T_COLOR_CONTEXT (18) and T_UNKNOWN (0) MUST succeed and swap R->B */
            CHECK(((sv_t)SLOT(cm, F_FX_SET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (const BYTE *)&scc, sizeof(scc)) == S_OK,
                  "ColorManagement SetValue(T_COLOR_CONTEXT) -> S_OK");
            CHECK(((sv_t)SLOT(cm, F_FX_SET_VAL))(cm, 2, D2D1_PROPERTY_TYPE_UNKNOWN, (const BYTE *)&dcc, sizeof(dcc)) == S_OK,
                  "ColorManagement SetValue(T_UNKNOWN) -> S_OK");
            CHECK(((gv_t)SLOT(cm, F_FX_GET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (BYTE *)&got, sizeof(got)) == S_OK && got == scc,
                  "ColorManagement GetValue(T_COLOR_CONTEXT) round-trip");
            REL(got);

            ((si_t)SLOT(cm, F_FX_SET_IN))(cm, 0, (ID2D1Image *)bmp_red, TRUE);
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
            D2D1_COLOR_F cl = { 0, 0, 0, 0 }; ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &cl);
            ID2D1Image *oi = NULL; ((go_t)SLOT(cm, F_FX_GET_OUT))(cm, &oi);
            ((di_t)SLOT(dc, F_DC_DRAW_IMAGE))(dc, oi, NULL, NULL, 0, 0);
            REL(oi);
            hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
            CHECK(hr == S_OK && read_px_f18(dc, tgt, px, 32, 32), "ColorManagement render");
            CHECK((px[16 * 32 + 16] & 0xFFu) > 190 && ((px[16 * 32 + 16] >> 16) & 0xFFu) < 50,
                  "ColorManagement R->B pixel=0x%08x", px[16 * 32 + 16]);
            REL(cm);
        }
        REL(scc); REL(dcc);
    }

done:
    REL(bmp_blue); REL(bmp_red); REL(tgt);
    REL(dc5); REL(dc); REL(dev); REL(dxgi); REL(d3dctx); REL(d3d); REL(fac);
    FreeLibrary(hd2d);
    FreeLibrary(hd3d);
}

/* ============================================================================
 * 4. Bug #77: d3dcompiler_link (D3DLoadModule + Linker::Link) & dcomp SetTransformParent
 * ============================================================================ */
static const unsigned char kPs40Dxbc[] = {
    0x44,0x58,0x42,0x43, 0x4b,0xd0,0xdb,0x3a, 0xd1,0x43,0x89,0xa3, 0x82,0xe0,0x06,0x97,
    0xb8,0xbb,0xd8,0x2b, 0x01,0x00,0x00,0x00, 0xe4,0x00,0x00,0x00, 0x03,0x00,0x00,0x00,
    0x2c,0x00,0x00,0x00, 0x5c,0x00,0x00,0x00, 0x90,0x00,0x00,0x00, 0x49,0x53,0x47,0x4e,
    0x28,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x08,0x00,0x00,0x00, 0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x03,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x0f,0x0f,0x00,0x00, 0x43,0x4f,0x4c,0x4f, 0x52,0x00,0xab,0xab, 0x4f,0x53,0x47,0x4e,
    0x2c,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x08,0x00,0x00,0x00, 0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x03,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x0f,0x00,0x00,0x00, 0x53,0x56,0x5f,0x54, 0x61,0x72,0x67,0x65, 0x74,0x00,0xab,0xab,
    0x53,0x48,0x44,0x52, 0x4c,0x00,0x00,0x00, 0x40,0x00,0x00,0x00, 0x13,0x00,0x00,0x00,
    0x65,0x00,0x00,0x03, 0xf2,0x20,0x10,0x00, 0x00,0x00,0x00,0x00, 0x62,0x10,0x00,0x03,
    0xf2,0x10,0x10,0x00, 0x00,0x00,0x00,0x00, 0x38,0x00,0x00,0x0a, 0xf2,0x20,0x10,0x00,
    0x00,0x00,0x00,0x00, 0x46,0x1e,0x10,0x00, 0x00,0x00,0x00,0x00, 0x02,0x40,0x00,0x00,
    0x00,0x00,0x00,0x40, 0x00,0x00,0x00,0x40, 0x00,0x00,0x00,0x40, 0x00,0x00,0x00,0x40,
    0x3e,0x00,0x00,0x01
};

static void test_bug77_d3dcompiler_and_dcomp(void)
{
    /* 77a & 77b: d3dcompiler_47 D3DLoadModule & ID3D11Linker::Link */
    HMODULE hd3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hd3dc != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (hd3dc) {
        typedef HRESULT (WINAPI *lm_t)(const void *, SIZE_T, void **);
        typedef HRESULT (WINAPI *cl_t)(void **);
        typedef HRESULT (WINAPI *comp_t)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
        lm_t pLoad = (lm_t)(void *)GetProcAddress(hd3dc, "D3DLoadModule");
        cl_t pLink = (cl_t)(void *)GetProcAddress(hd3dc, "D3DCreateLinker");
        comp_t pComp = (comp_t)(void *)GetProcAddress(hd3dc, "D3DCompile");
        CHECK(pLoad && pLink, "d3dcompiler_47 D3DLoadModule/D3DCreateLinker");
        if (pLoad && pLink) {
            void *mod = NULL, *inst = NULL, *lnk = NULL, *out = NULL, *err = NULL;

            /* Corrupt checksum (zeroed & single-bit flip in payload) and invalid DXBC version rejected */
            unsigned char bad[sizeof(kPs40Dxbc)];
            memcpy(bad, kPs40Dxbc, sizeof(bad));
            memset(bad + 4, 0, 16);
            CHECK(pLoad(bad, sizeof(bad), &mod) == E_FAIL && !mod, "D3DLoadModule zero MD5 -> E_FAIL");

            memcpy(bad, kPs40Dxbc, sizeof(bad));
            bad[sizeof(bad) - 8] ^= 0x01;
            CHECK(pLoad(bad, sizeof(bad), &mod) == E_FAIL && !mod, "D3DLoadModule payload bitflip -> E_FAIL");

            memcpy(bad, kPs40Dxbc, sizeof(bad));
            dxbc_test_wr32(bad + 20, 2); /* bad DXBC version even with valid MD5 */
            dxbc_test_stamp_md5(bad, sizeof(bad));
            CHECK(pLoad(bad, sizeof(bad), &mod) == E_FAIL && !mod, "D3DLoadModule version=2 -> E_FAIL");

            CHECK(pLoad(kPs40Dxbc, sizeof(kPs40Dxbc) - 1, &mod) == E_FAIL && !mod, "D3DLoadModule truncated -> E_FAIL");

            /* Standalone non-library shader fails Link with E_FAIL (Win11 26100 p8s3 d3d_link flg=0) */
            CHECK(pLoad(kPs40Dxbc, sizeof(kPs40Dxbc), &mod) == S_OK && mod, "D3DLoadModule valid ps_4_0");
            if (mod && SUCCEEDED(((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(mod, 3))(mod, "", &inst)) && inst &&
                SUCCEEDED(pLink(&lnk)) && lnk) {
                HRESULT hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(
                    lnk, inst, "main", "ps_4_0", 0, &out, &err);
                CHECK(hr == E_FAIL && !out, "Linker::Link standalone ps_4_0 -> E_FAIL (got %#lx)", hr);
            }
            REL(out); REL(err); REL(lnk); REL(inst); REL(mod);

            /* Valid-MD5 LIBH+LIBF library succeeds Link (and zero-MD5 library fails D3DLoadModule) */
            size_t lib_len = 0;
            unsigned char *lib_buf = dxbc_test_wrap_lib(kPs40Dxbc, sizeof(kPs40Dxbc), "main", &lib_len);
            CHECK(lib_buf != NULL, "dxbc_test_wrap_lib");
            if (lib_buf) {
                unsigned char *zero_lib = (unsigned char *)malloc(lib_len);
                if (zero_lib) {
                    memcpy(zero_lib, lib_buf, lib_len);
                    memset(zero_lib + 4, 0, 16);
                    CHECK(pLoad(zero_lib, lib_len, &mod) == E_FAIL && !mod, "D3DLoadModule zero-MD5 library -> E_FAIL");
                    free(zero_lib);
                }
                CHECK(pLoad(lib_buf, lib_len, &mod) == S_OK && mod, "D3DLoadModule valid-MD5 library");
                if (mod && SUCCEEDED(((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(mod, 3))(mod, "", &inst)) && inst &&
                    SUCCEEDED(pLink(&lnk)) && lnk) {
                    HRESULT hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(
                        lnk, inst, "main", "ps_4_0", 0, &out, &err);
                    CHECK(hr == S_OK && out != NULL, "Linker::Link LIBH+LIBF ps_4_0 -> S_OK (got %#lx)", hr);
                }
                REL(out); REL(err); REL(lnk); REL(inst); REL(mod);
                free(lib_buf);
            }

            /* When vkd3d D3DCompile is available, verify compiled vs_5_0 standalone fails Link while LIBH+LIBF succeeds */
            if (pComp) {
                static const char vs_src[] =
                    "cbuffer C0 : register(b0) { float4 scale; };\n"
                    "float4 main(float4 pos : POSITION) : SV_Position { return pos * scale; }\n";
                void *vsb = NULL, *verr = NULL;
                if (pComp(vs_src, sizeof(vs_src) - 1, "vs.hlsl", NULL, NULL, "main", "vs_5_0", 0, 0, &vsb, &verr) == S_OK && vsb) {
                    const void *vp = ((void *(WINAPI *)(void *))SLOT(vsb, 3))(vsb);
                    SIZE_T vs = ((SIZE_T (WINAPI *)(void *))SLOT(vsb, 4))(vsb);
                    if (pLoad(vp, vs, &mod) == S_OK && mod &&
                        ((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(mod, 3))(mod, "", &inst) == S_OK && inst &&
                        pLink(&lnk) == S_OK && lnk) {
                        ((HRESULT (WINAPI *)(void *, UINT, UINT))SLOT(lnk, 5))(lnk, 0, 0);
                        HRESULT hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(
                            lnk, inst, "main", "vs_5_0", 0, &out, &err);
                        CHECK(hr == E_FAIL && !out, "Linker::Link standalone compiled vs_5_0 -> E_FAIL (got %#lx)", hr);
                    }
                    REL(out); REL(err); REL(lnk); REL(inst); REL(mod);

                    size_t vlib_len = 0;
                    unsigned char *vlib = dxbc_test_wrap_lib(vp, vs, "main", &vlib_len);
                    if (vlib && pLoad(vlib, vlib_len, &mod) == S_OK && mod &&
                        ((HRESULT (WINAPI *)(void *, const char *, void **))SLOT(mod, 3))(mod, "", &inst) == S_OK && inst &&
                        pLink(&lnk) == S_OK && lnk) {
                        ((HRESULT (WINAPI *)(void *, UINT, UINT))SLOT(lnk, 5))(lnk, 0, 0);
                        HRESULT hr = ((HRESULT (WINAPI *)(void *, void *, const char *, const char *, UINT, void **, void **))SLOT(lnk, 3))(
                            lnk, inst, "main", "vs_5_0", 0, &out, &err);
                        CHECK(hr == S_OK && out != NULL, "Linker::Link wrapped vs_5_0 lib + clip plane -> S_OK (got %#lx)", hr);
                    }
                    REL(out); REL(err); REL(lnk); REL(inst); REL(mod);
                    free(vlib);
                    REL(vsb);
                }
                REL(verr);
            }
        }
        FreeLibrary(hd3dc);
    }

    /* 77c: dcomp IDCompositionVisual::SetTransformParent Win11 parity + visual tree Commit E2E */
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    CHECK(hdc != NULL, "LoadLibrary(dcomp.dll)");
    if (hdc) {
        static const GUID kIID_DCompDev1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
        typedef HRESULT (WINAPI *dcc_t)(void *, const GUID *, void **);
        dcc_t pCreate = (dcc_t)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
        void *d1 = NULL, *d2 = NULL;
        void *v0 = NULL, *v1 = NULL, *v2 = NULL, *vOther = NULL, *tgt = NULL;
        HWND hw = CreateWindowExA(0, "STATIC", "f18dc", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        if (pCreate && SUCCEEDED(pCreate(NULL, &kIID_DCompDev1, &d1)) && d1) {
            typedef HRESULT (WINAPI *cv_t)(void *, void **);
            typedef HRESULT (WINAPI *stp_t)(void *, void *);
            typedef HRESULT (WINAPI *av_t)(void *, void *, BOOL, void *);
            typedef HRESULT (WINAPI *cth_t)(void *, HWND, BOOL, void **);
            typedef HRESULT (WINAPI *sr_t)(void *, void *);
            ((cv_t)SLOT(d1, 7))(d1, &v0);
            ((cv_t)SLOT(d1, 7))(d1, &v1);
            ((cv_t)SLOT(d1, 7))(d1, &v2);
            if (SUCCEEDED(pCreate(NULL, &kIID_DCompDev1, &d2)) && d2)
                ((cv_t)SLOT(d2, 7))(d2, &vOther);
            CHECK(v0 && v1 && v2, "DComp visuals created");
            if (v0 && v1 && v2) {
                /* Self-parent returns S_OK on Win11 26100 (p8s3 dcomp_op sub=0 x6) */
                CHECK(((stp_t)SLOT(v0, 9))(v0, v0) == S_OK, "SetTransformParent(self) -> S_OK");
                /* Indirect cycle returns S_OK on Win11 26100 */
                CHECK(((stp_t)SLOT(v1, 9))(v1, v0) == S_OK, "v1->SetTransformParent(v0) -> S_OK");
                CHECK(((stp_t)SLOT(v2, 9))(v2, v1) == S_OK, "v2->SetTransformParent(v1) -> S_OK");
                CHECK(((stp_t)SLOT(v0, 9))(v0, v2) == S_OK, "v0->SetTransformParent(v2) cycle -> S_OK");
                /* Cross-device still rejected with E_INVALIDARG */
                if (vOther)
                    CHECK(((stp_t)SLOT(v0, 9))(v0, vOther) == E_INVALIDARG, "SetTransformParent(other dev) -> E_INVALIDARG");
                /* Build real tree v0 -> v1 -> v2 while v0 has non-ancestor transform_parent v2, Commit must succeed cleanly */
                CHECK(((av_t)SLOT(v0, 16))(v0, v1, FALSE, NULL) == S_OK, "v0->AddVisual(v1)");
                CHECK(((av_t)SLOT(v1, 16))(v1, v2, FALSE, NULL) == S_OK, "v1->AddVisual(v2)");
                /* Valid ancestor transform_parent v2 -> v0 + self-parent v1 -> v1 */
                CHECK(((stp_t)SLOT(v2, 9))(v2, v0) == S_OK, "v2->SetTransformParent(v0 ancestor)");
                CHECK(((stp_t)SLOT(v1, 9))(v1, v1) == S_OK, "v1->SetTransformParent(v1 self)");
                if (hw && SUCCEEDED(((cth_t)SLOT(d1, 6))(d1, hw, TRUE, &tgt)) && tgt)
                    CHECK(((sr_t)SLOT(tgt, 3))(tgt, v0) == S_OK, "target->SetRoot(v0)");
                CHECK(((HRESULT (WINAPI *)(void *))SLOT(d1, 3))(d1) == S_OK, "Commit with self/non-ancestor/ancestor TransformParent");
                /* Reset to NULL & Commit */
                CHECK(((stp_t)SLOT(v0, 9))(v0, NULL) == S_OK && ((stp_t)SLOT(v1, 9))(v1, NULL) == S_OK, "SetTransformParent(NULL)");
                CHECK(((HRESULT (WINAPI *)(void *))SLOT(d1, 3))(d1) == S_OK, "Commit after reset");
            }
        }
        REL(tgt); REL(vOther); REL(v2); REL(v1); REL(v0); REL(d2); REL(d1);
        if (hw) DestroyWindow(hw);
        FreeLibrary(hdc);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_bug74_ssync();
    test_bug75_comdlg_ofn();
    test_bug76_d2d1_effects();
    test_bug77_d3dcompiler_and_dcomp();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F18_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F18_1440 OK\n");
    return 0;
}
