/*
 * Regression test for Win11 26100 Wineism burn-down across oleaut32, gdi32, ddraw, shell32, jscript, user32.
 * Ground truth: tests/conformance/windows-26100-{x86_64,i386}.tsv.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <shlobj.h>
#include <shldisp.h>
#include <shellapi.h>
#include <activscp.h>
#include <dispex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. oleaut32 */

static VARIANT WINAPI disp_bool_fn(int a0, BOOL a1)
{
    VARIANT r;
    VariantInit(&r);
    CHECK(a0 == 2233, "disp_bool_fn a0=%d", a0);
#ifdef _WIN64
    CHECK((DWORD)a1 == 0x55550001u, "x64 DispCallFunc VT_BOOL raw slot: got 0x%lx", (unsigned long)a1);
#else
    CHECK(a1 == 1, "i386 DispCallFunc VT_BOOL: got 0x%lx", (unsigned long)a1);
#endif
    V_VT(&r) = VT_I4;
    V_I4(&r) = 777;
    return r;
}

static void WINAPI disp_hidden_ret_fn(void *inst, VARIANT *ret, VARIANT v1)
{
    (void)inst;
#ifdef _WIN64
    CHECK(V_VT(ret) == VT_VARIANT, "x64 DispCallFunc hidden VARIANT vt=%u", V_VT(ret));
#else
    CHECK(V_VT(ret) == VT_I4, "i386 DispCallFunc hidden VARIANT vt=%u", V_VT(ret));
#endif
    CHECK(V_I4(ret) == 1234, "DispCallFunc hidden VARIANT preserved lVal=%ld", (long)V_I4(ret));
    CHECK(V_VT(&v1) == VT_I4 && V_I4(&v1) == 9, "DispCallFunc v1 vt=%u val=%ld", V_VT(&v1), (long)V_I4(&v1));
    V_VT(ret) = VT_UI4;
    V_UI4(ret) = 4321;
}

static void *g_disp_vtbl[4] = { NULL, NULL, NULL, (void *)disp_hidden_ret_fn };

static void test_oleaut32(void)
{
    /* 1a. VARIANT_UserMarshal zero-fills alignment padding bytes (usrmarshal.c:1122,1178,1265,1589,1592) */
    {
        ULONG flags = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
        VARIANT v, v2;
        VariantInit(&v);
        V_VT(&v) = VT_I8;
        V_I8(&v) = 0x1122334455667788LL;
        ULONG sz = VARIANT_UserSize(&flags, 0, &v);
        CHECK(sz >= 32, "VARIANT_UserSize(VT_I8)=%lu", (unsigned long)sz);
        BYTE *raw = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz + 16);
        BYTE *buf = (BYTE *)(((ULONG_PTR)raw + 7) & ~(ULONG_PTR)7);
        memset(buf, 0xCC, sz);
        BYTE *end = VARIANT_UserMarshal(&flags, buf, &v);
        CHECK(end == buf + sz, "VARIANT_UserMarshal VT_I8 end mismatch");
        /* Wire header is 5 DWORDs (20 bytes), followed by 4-byte align pad before 8-byte payload */
        DWORD pad = *(DWORD *)(buf + 20);
        CHECK(pad == 0, "VARIANT_UserMarshal VT_I8 pad=0x%08lx expected 0", (unsigned long)pad);
        VariantInit(&v2);
        BYTE *uend = VARIANT_UserUnmarshal(&flags, buf, &v2);
        CHECK(uend == buf + sz && V_VT(&v2) == VT_I8 && V_I8(&v2) == V_I8(&v), "VT_I8 roundtrip");
        VARIANT_UserFree(&flags, &v2);

        /* VT_R8 padding zero-fill */
        VariantInit(&v);
        V_VT(&v) = VT_R8;
        V_R8(&v) = 3.25;
        sz = VARIANT_UserSize(&flags, 0, &v);
        memset(buf, 0xCC, sz);
        end = VARIANT_UserMarshal(&flags, buf, &v);
        CHECK(end == buf + sz && *(DWORD *)(buf + 20) == 0, "VT_R8 pad=0x%08lx", (unsigned long)*(DWORD *)(buf + 20));
        VariantInit(&v2);
        VARIANT_UserUnmarshal(&flags, buf, &v2);
        CHECK(V_VT(&v2) == VT_R8 && V_R8(&v2) == 3.25, "VT_R8 roundtrip");
        VARIANT_UserFree(&flags, &v2);
        HeapFree(GetProcessHeap(), 0, raw);
    }

    /* 1b. VarParseNumFromStr fr-FR (0x040C): ASCII space aliases NNBSP (U+202F), NBSP (U+00A0) does not (vartest.c:1881..2017) */
    {
        LCID fr = MAKELCID(MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH), SORT_DEFAULT);
        NUMPARSE np;
        BYTE digs[32];
        WCHAR s_sp[8] = { L'3', L' ', 0 };
        WCHAR s_nbsp[8] = { L'3', 0x00A0, 0 };
        WCHAR s_1sp[8] = { L'1', L' ', L'0', L'0', L'0', 0 };
        WCHAR s_1nbsp[8] = { L'1', 0x00A0, L'0', L'0', L'0', 0 };
        WCHAR s_1nnbsp[8] = { L'1', 0x202F, L'0', L'0', L'0', 0 };

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_TRAILING_WHITE | NUMPRS_USE_ALL;
        CHECK(FAILED(VarParseNumFromStr(s_sp, fr, 0, &np, digs)), "fr '3 ' must fail TRAILING_WHITE");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_TRAILING_WHITE | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_nbsp, fr, 0, &np, digs) == S_OK && np.cchUsed == 2,
              "fr '3\\xA0' must succeed TRAILING_WHITE (cchUsed=%d)", np.cchUsed);

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_1sp, fr, 0, &np, digs) == S_OK && np.cchUsed == 5, "fr '1 000' THOUSANDS");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(FAILED(VarParseNumFromStr(s_1nbsp, fr, 0, &np, digs)), "fr '1\\xA0000' must fail THOUSANDS");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_1nnbsp, fr, 0, &np, digs) == S_OK && np.cchUsed == 5, "fr '1\\x202F000' THOUSANDS");
    }

    /* 1c. DispCallFunc x64 VT_BOOL raw slot and hidden VT_VARIANT return tagging (typelib.c:1458,1534) */
    {
        VARIANT args[2], res;
        VARIANTARG *pargs[2] = { &args[0], &args[1] };
        VARTYPE vts[2] = { VT_I4, VT_BOOL };
        memset(args, 0x55, sizeof args);
        V_I4(&args[0]) = 2233;
        V_BOOL(&args[1]) = 1;
        memset(&res, 0xCC, sizeof res);
        HRESULT hr = DispCallFunc(NULL, (ULONG_PTR)disp_bool_fn, CC_STDCALL, VT_VARIANT, 2, vts, pargs, &res);
        CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 777, "DispCallFunc bool fn hr=0x%lx", (unsigned long)hr);

        void **inst = g_disp_vtbl;
        VARTYPE vt1[1] = { VT_VARIANT };
        VariantInit(&args[0]);
        V_VT(&args[0]) = VT_I4;
        V_I4(&args[0]) = 9;
        V_VT(&res) = VT_I4;
        V_I4(&res) = 1234;
        hr = DispCallFunc(&inst, 3 * sizeof(void *), CC_STDCALL, VT_VARIANT, 1, vt1, pargs, &res);
        CHECK(hr == S_OK && V_VT(&res) == VT_UI4 && V_UI4(&res) == 4321, "DispCallFunc hidden ret hr=0x%lx", (unsigned long)hr);
    }
}

/* ------------------------------------------------------------------ 2. gdi32 */

static void test_gdi32(void)
{
    /* 2a. GetClipRgn / GetRandomRgn with NULL hrgn returns -1 even without clip region (clipping.c:46,291,343) */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    CHECK(GetClipRgn(dc, NULL) == -1, "GetClipRgn(dc, NULL) expected -1, got %d", GetClipRgn(dc, NULL));
    CHECK(GetRandomRgn(dc, NULL, 1) == -1, "GetRandomRgn(dc, NULL, 1) expected -1");
    CHECK(GetRandomRgn(dc, NULL, 2) == -1, "GetRandomRgn(dc, NULL, 2) expected -1");
    CHECK(GetRandomRgn(dc, NULL, 3) == -1, "GetRandomRgn(dc, NULL, 3) expected -1");
    HRGN rgn = CreateRectRgn(0, 0, 10, 10);
    CHECK(GetClipRgn(dc, rgn) == 0, "GetClipRgn(dc, valid) expected 0");
    SelectClipRgn(dc, rgn);
    CHECK(GetClipRgn(dc, NULL) == -1, "GetClipRgn(dc, NULL) with clip expected -1");
    CHECK(GetClipRgn(dc, rgn) == 1, "GetClipRgn(dc, valid) with clip expected 1");
    SelectClipRgn(dc, NULL);
    CHECK(GetClipRgn(dc, NULL) == -1, "GetClipRgn(dc, NULL) after unset expected -1");
    DeleteObject(rgn);
    DeleteDC(dc);

    /* 2b. CloseMetaFile leaves GetObjectType(hdcMeta) == OBJ_METADC (metafile.c:3573,4116,4224), CloseEnhMetaFile -> 0 */
    HDC mfdc = CreateMetaFileW(NULL);
    CHECK(mfdc != NULL && GetObjectType(mfdc) == OBJ_METADC, "CreateMetaFileW");
    HMETAFILE hmf = CloseMetaFile(mfdc);
    CHECK(hmf != NULL && GetObjectType(hmf) == OBJ_METAFILE, "CloseMetaFile");
    CHECK(GetObjectType(mfdc) == OBJ_METADC, "GetObjectType(closed WMF dc)=%lu expected OBJ_METADC", (unsigned long)GetObjectType(mfdc));
    DeleteMetaFile(hmf);

    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emfdc != NULL && GetObjectType(emfdc) == OBJ_ENHMETADC, "CreateEnhMetaFileW");
    HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
    CHECK(hemf != NULL && GetObjectType(emfdc) == 0, "GetObjectType(closed EMF dc)=%lu expected 0", (unsigned long)GetObjectType(emfdc));
    DeleteEnhMetaFile(hemf);

    /* 2c. GetDeviceGammaRamp invalid DC -> ERROR_INVALID_PARAMETER; printer DC -> NO_ERROR (dc.c:571) */
    WORD ramp[3][256];
    SetLastError(0xdeadbeef);
    CHECK(!GetDeviceGammaRamp(NULL, ramp) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDeviceGammaRamp(NULL) gle=%lu", (unsigned long)GetLastError());
    HDC pdc = CreateDCW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, NULL);
    CHECK(pdc != NULL, "CreateDCW(Microsoft Print to PDF) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    BOOL gr = GetDeviceGammaRamp(pdc, ramp);
    DWORD ggle = GetLastError();
    CHECK(!gr && ggle == 0, "GetDeviceGammaRamp(printerDC) ret=%d gle=%lu expected 0/0", gr, (unsigned long)ggle);
    DeleteDC(pdc);
}

/* ------------------------------------------------------------------ 3. ddraw */

typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } TT_DDPF;
typedef struct { DWORD dwCaps; } TT_DDSCAPS;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ckDestLo, ckDestHi, ckBltLo, ckBltHi, ckSrcOverlayLo, ckSrcOverlayHi, ckSrcBltLo, ckSrcBltHi;
    TT_DDPF ddpfPixelFormat;
    TT_DDSCAPS ddsCaps;
} TT_DDSD;
typedef struct {
    DWORD dwSize;
    DWORD pad[32];
    DWORD ddsOldCaps;
    DWORD pad2[57];
    DWORD ddsCaps[4];
} TT_DDCAPS;

typedef struct TT_IDD TT_IDD;
typedef struct TT_IDDS TT_IDDS;
typedef struct {
    HRESULT (WINAPI *QI)(TT_IDD *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TT_IDD *);
    ULONG (WINAPI *Release)(TT_IDD *);
    HRESULT (WINAPI *Compact)(TT_IDD *);
    HRESULT (WINAPI *CreateClipper)(TT_IDD *, DWORD, void **, IUnknown *);
    HRESULT (WINAPI *CreatePalette)(TT_IDD *, DWORD, PALETTEENTRY *, void **, IUnknown *);
    HRESULT (WINAPI *CreateSurface)(TT_IDD *, TT_DDSD *, TT_IDDS **, IUnknown *);
    HRESULT (WINAPI *DuplicateSurface)(TT_IDD *, TT_IDDS *, TT_IDDS **);
    HRESULT (WINAPI *EnumDisplayModes)(TT_IDD *, DWORD, TT_DDSD *, void *, void *);
    HRESULT (WINAPI *EnumSurfaces)(TT_IDD *, DWORD, TT_DDSD *, void *, void *);
    HRESULT (WINAPI *FlipToGDISurface)(TT_IDD *);
    HRESULT (WINAPI *GetCaps)(TT_IDD *, TT_DDCAPS *, TT_DDCAPS *);
    HRESULT (WINAPI *GetDisplayMode)(TT_IDD *, TT_DDSD *);
    HRESULT (WINAPI *GetFourCCCodes)(TT_IDD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetGDISurface)(TT_IDD *, TT_IDDS **);
    HRESULT (WINAPI *GetMonitorFrequency)(TT_IDD *, DWORD *);
    HRESULT (WINAPI *GetScanLine)(TT_IDD *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(TT_IDD *, BOOL *);
    HRESULT (WINAPI *Initialize)(TT_IDD *, GUID *);
    HRESULT (WINAPI *RestoreDisplayMode)(TT_IDD *);
    HRESULT (WINAPI *SetCooperativeLevel)(TT_IDD *, HWND, DWORD);
} TT_IDDVtbl;
struct TT_IDD { TT_IDDVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(TT_IDDS *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TT_IDDS *);
    ULONG (WINAPI *Release)(TT_IDDS *);
    void *pad[14];
    HRESULT (WINAPI *GetDC)(TT_IDDS *, HDC *);
    void *pad2[8];
    HRESULT (WINAPI *ReleaseDC)(TT_IDDS *, HDC);
} TT_IDDSVtbl;
struct TT_IDDS { TT_IDDSVtbl *lpVtbl; };

static void test_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary(ddraw.dll)");
    if (!hdd) return;
    typedef HRESULT (WINAPI *ddc_t)(GUID *, TT_IDD **, IUnknown *);
    ddc_t pDDC = (ddc_t)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    CHECK(pDDC != NULL, "GetProcAddress(DirectDrawCreate)");
    if (!pDDC) return;

    /* 3a. DDCREATE_HARDWAREONLY still populates HEL caps (ddraw1:15221, ddraw2:15499) */
    TT_IDD *dd = NULL;
    HRESULT hr = pDDC((GUID *)(ULONG_PTR)1 /* DDCREATE_HARDWAREONLY */, &dd, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate(HARDWAREONLY) hr=0x%lx", (unsigned long)hr);
    if (dd) {
        TT_DDCAPS hal, hel;
        memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
        memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
        hr = dd->lpVtbl->GetCaps(dd, &hal, &hel);
        CHECK(hr == S_OK, "GetCaps hr=0x%lx", (unsigned long)hr);
#ifdef _WIN64
        DWORD want_hel = 0x10u | 0x40u | 0x100u | 0x200u | 0x1000u | 0x20000u | 0x400000u; /* caps_hel (Win11 x64 v1/v2) */
#else
        DWORD want_hel = 0u; /* Win11 26100 WOW64 i386 zeroes HEL caps on DDCREATE_HARDWAREONLY */
#endif
        CHECK(hel.ddsCaps[0] == want_hel && hel.ddsOldCaps == want_hel,
              "HARDWAREONLY hel caps=0x%lx old=0x%lx expected 0x%lx",
              (unsigned long)hel.ddsCaps[0], (unsigned long)hel.ddsOldCaps, (unsigned long)want_hel);
        dd->lpVtbl->Release(dd);
    }

    /* 3b. GetDC returns DDERR_CANTCREATEDC on A4R4G4B4/X4R4G4B4/A8B8G8R8/X8B8G8R8 (ddraw1:11610..) */
    dd = NULL;
    hr = pDDC(NULL, &dd, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate(NULL) hr=0x%lx", (unsigned long)hr);
    if (dd) {
        HWND w = CreateWindowExA(0, "STATIC", "dd", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        hr = dd->lpVtbl->SetCooperativeLevel(dd, w, 0x8 /* DDSCL_NORMAL */);
        CHECK(hr == S_OK, "SetCooperativeLevel hr=0x%lx", (unsigned long)hr);
        struct { DWORD flags, bpp, r, g, b, a; BOOL expect_ok; const char *name; } fmts[] = {
            { 0x41, 16, 0x0f00, 0x00f0, 0x000f, 0xf000, FALSE, "A4R4G4B4" },
            { 0x40, 16, 0x0f00, 0x00f0, 0x000f, 0x0000, FALSE, "X4R4G4B4" },
            { 0x41, 32, 0x000000ff, 0x0000ff00, 0x00ff0000, 0xff000000, FALSE, "A8B8G8R8" },
            { 0x40, 32, 0x000000ff, 0x0000ff00, 0x00ff0000, 0x00000000, FALSE, "X8B8G8R8" },
            { 0x41, 32, 0x00ff0000, 0x0000ff00, 0x000000ff, 0xff000000, TRUE,  "A8R8G8B8" },
            { 0x40, 16, 0x0000f800, 0x000007e0, 0x0000001f, 0x00000000, TRUE,  "R5G6B5" },
        };
        for (int i = 0; i < (int)(sizeof fmts / sizeof fmts[0]); i++) {
            TT_DDSD d;
            memset(&d, 0, sizeof d);
            d.dwSize = sizeof d;
            d.dwFlags = 0x1 | 0x2 | 0x4 | 0x1000; /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
            d.dwWidth = 16; d.dwHeight = 16;
            d.ddsCaps.dwCaps = 0x40; /* DDSCAPS_OFFSCREENPLAIN */
            d.ddpfPixelFormat.dwSize = sizeof(TT_DDPF);
            d.ddpfPixelFormat.dwFlags = fmts[i].flags;
            d.ddpfPixelFormat.dwRGBBitCount = fmts[i].bpp;
            d.ddpfPixelFormat.dwRBitMask = fmts[i].r;
            d.ddpfPixelFormat.dwGBitMask = fmts[i].g;
            d.ddpfPixelFormat.dwBBitMask = fmts[i].b;
            d.ddpfPixelFormat.dwRGBAlphaBitMask = fmts[i].a;
            TT_IDDS *s = NULL;
            hr = dd->lpVtbl->CreateSurface(dd, &d, &s, NULL);
            CHECK(hr == S_OK && s != NULL, "CreateSurface(%s) hr=0x%lx", fmts[i].name, (unsigned long)hr);
            if (s) {
                HDC hdc = NULL;
                hr = s->lpVtbl->GetDC(s, &hdc);
                if (fmts[i].expect_ok) {
                    CHECK(hr == S_OK && hdc != NULL, "GetDC(%s) expected S_OK got 0x%lx", fmts[i].name, (unsigned long)hr);
                    if (hr == S_OK) s->lpVtbl->ReleaseDC(s, hdc);
                } else {
                    CHECK(hr == (HRESULT)0x88760249u /* DDERR_CANTCREATEDC */,
                          "GetDC(%s) expected DDERR_CANTCREATEDC got 0x%lx", fmts[i].name, (unsigned long)hr);
                }
                s->lpVtbl->Release(s);
            }
        }
        DestroyWindow(w);
        dd->lpVtbl->Release(dd);
    }
}

/* ------------------------------------------------------------------ 4. shell32 */

static void test_shell32(void)
{
    /* 4a. FolderItems QI(IID_FolderItems2) == E_NOINTERFACE, QI(IID_FolderItems3) == S_OK (shelldispatch.c:509) */
    {
        IShellDispatch *sd = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch, (void **)&sd);
        CHECK(hr == S_OK && sd != NULL, "CoCreateInstance(CLSID_Shell) hr=0x%lx", (unsigned long)hr);
        if (sd) {
            VARIANT dir;
            VariantInit(&dir);
            V_VT(&dir) = VT_I4;
            V_I4(&dir) = CSIDL_WINDOWS;
            Folder *folder = NULL;
            hr = IShellDispatch_NameSpace(sd, dir, &folder);
            CHECK(hr == S_OK && folder != NULL, "NameSpace(CSIDL_WINDOWS) hr=0x%lx", (unsigned long)hr);
            if (folder) {
                FolderItems *items = NULL;
                hr = Folder_Items(folder, &items);
                CHECK(hr == S_OK && items != NULL, "Folder::Items hr=0x%lx", (unsigned long)hr);
                if (items) {
                    void *p2 = (void *)0xdeadbeef, *p3 = NULL;
                    hr = FolderItems_QueryInterface(items, &IID_FolderItems2, &p2);
                    CHECK(hr == E_NOINTERFACE && p2 == NULL, "FolderItems QI(FolderItems2) hr=0x%lx", (unsigned long)hr);
                    hr = FolderItems_QueryInterface(items, &IID_FolderItems3, &p3);
                    CHECK(hr == S_OK && p3 != NULL, "FolderItems QI(FolderItems3) hr=0x%lx", (unsigned long)hr);
                    if (p3) IUnknown_Release((IUnknown *)p3);
                    FolderItems_Release(items);
                }
                Folder_Release(folder);
            }
            IShellDispatch_Release(sd);
        }
    }

    /* 4b. IFolderView before window creation & invalid SetCurrentViewMode (shlview.c:746,750,1125,1147) */
    {
        IShellFolder *desktop = NULL;
        HRESULT hr = SHGetDesktopFolder(&desktop);
        CHECK(hr == S_OK && desktop != NULL, "SHGetDesktopFolder hr=0x%lx", (unsigned long)hr);
        if (desktop) {
            IShellView *sv = NULL;
            hr = IShellFolder_CreateViewObject(desktop, NULL, &IID_IShellView, (void **)&sv);
            CHECK(hr == S_OK && sv != NULL, "CreateViewObject hr=0x%lx", (unsigned long)hr);
            if (sv) {
                IFolderView *fv = NULL;
                hr = IShellView_QueryInterface(sv, &IID_IFolderView, (void **)&fv);
                CHECK(hr == S_OK && fv != NULL, "QI(IFolderView) hr=0x%lx", (unsigned long)hr);
                if (fv) {
                    hr = IFolderView_GetSpacing(fv, NULL);
                    CHECK(hr == S_OK, "IFolderView::GetSpacing(NULL) before window hr=0x%lx", (unsigned long)hr);
                    LPITEMIDLIST pidl = (LPITEMIDLIST)0xdeadbeef;
                    hr = IFolderView_Item(fv, 0, &pidl);
                    CHECK(hr == E_FAIL && pidl == NULL, "IFolderView::Item before window hr=0x%lx pidl=%p", (unsigned long)hr, pidl);
                    CHECK(IFolderView_SetCurrentViewMode(fv, FVM_LIST) == S_OK, "SetCurrentViewMode(FVM_LIST)");
                    CHECK(IFolderView_SetCurrentViewMode(fv, 0) == E_INVALIDARG, "SetCurrentViewMode(0) expected E_INVALIDARG");
                    CHECK(IFolderView_SetCurrentViewMode(fv, 9) == E_INVALIDARG, "SetCurrentViewMode(9) expected E_INVALIDARG");
                    UINT vm = 0;
                    CHECK(IFolderView_GetCurrentViewMode(fv, &vm) == S_OK && vm == FVM_LIST, "ViewMode preserved=%u", vm);
                    IFolderView_Release(fv);
                }
                IShellView_Release(sv);
            }
            IShellFolder_Release(desktop);
        }
    }

    /* 4c. ExtractAssociatedIconA fallback points to imageres.dll (shelllink.c:1354,1366) */
    {
        char path[MAX_PATH];
        WORD idx = 5000;
        strcpy(path, "user32.dll");
        HICON hi = ExtractAssociatedIconA(NULL, path, &idx);
        CharLowerBuffA(path, (DWORD)strlen(path));
        CHECK(hi != NULL && idx != 5000 && strstr(path, "imageres.dll") != NULL,
              "ExtractAssociatedIcon(user32.dll,5000) hi=%p idx=%u path=%s", hi, idx, path);
        if (hi) DestroyIcon(hi);

        idx = 0xcaca;
        strcpy(path, "dummy.exe");
        hi = ExtractAssociatedIconA(NULL, path, &idx);
        CharLowerBuffA(path, (DWORD)strlen(path));
        CHECK(hi != NULL && idx != 0xcaca && strstr(path, "imageres.dll") != NULL,
              "ExtractAssociatedIcon(dummy.exe) hi=%p idx=%u path=%s", hi, idx, path);
        if (hi) DestroyIcon(hi);
    }
}

/* ------------------------------------------------------------------ 5. jscript */

static const GUID kCLSID_JScript = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58 } };
static const GUID kIID_IVCT = { 0xA6EF9862, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse = { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97, 0xea, 0xd5, 0x2c, 0xb4, 0xd7, 0x6d, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse = { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
#endif
static int g_js_enter, g_js_leave, g_js_nested_ran;
static IActiveScriptParse *g_js_parse;
static IDispatch *g_js_obj;

static HRESULT WINAPI js_host_QI(IDispatch *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) { *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI js_host_AR(IDispatch *iface) { (void)iface; return 2; }
static HRESULT WINAPI js_host_GTIC(IDispatch *iface, UINT *n) { (void)iface; *n = 0; return S_OK; }
static HRESULT WINAPI js_host_GTI(IDispatch *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface;(void)i;(void)l;*t=NULL; return E_NOTIMPL; }
static HRESULT WINAPI js_host_GIDs(IDispatch *iface, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)iface;(void)r;(void)c;(void)l;
    if (!wcscmp(names[0], L"runNested")) { ids[0] = 1; return S_OK; }
    if (!wcscmp(names[0], L"nestedDone")) { ids[0] = 2; return S_OK; }
    if (!wcscmp(names[0], L"stashObj")) { ids[0] = 3; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI js_host_Invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface;(void)r;(void)l;(void)f;(void)res;(void)ei;(void)ae;
    if (id == 1 && g_js_parse) {
        int e0 = g_js_enter, l0 = g_js_leave;
        HRESULT hr = g_js_parse->lpVtbl->ParseScriptText(g_js_parse, L"nestedDone()", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(hr == S_OK && g_js_nested_ran == 1, "nested ParseScriptText hr=0x%lx ran=%d", (unsigned long)hr, g_js_nested_ran);
        CHECK(g_js_enter == e0 && g_js_leave == l0, "nested ParseScriptText fired enter/leave (%d->%d, %d->%d)", e0, g_js_enter, l0, g_js_leave);
    } else if (id == 2) {
        g_js_nested_ran++;
    } else if (id == 3 && dp && dp->cArgs == 1 && V_VT(&dp->rgvarg[0]) == VT_DISPATCH) {
        g_js_obj = V_DISPATCH(&dp->rgvarg[0]);
        if (g_js_obj) IDispatch_AddRef(g_js_obj);
    }
    return S_OK;
}
static IDispatchVtbl g_js_host_vtbl = { js_host_QI, js_host_AR, js_host_AR, js_host_GTIC, js_host_GTI, js_host_GIDs, js_host_Invoke };
static IDispatch g_js_host = { &g_js_host_vtbl };

static HRESULT WINAPI js_site_QI(IActiveScriptSite *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite)) { *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI js_site_AR(IActiveScriptSite *iface) { (void)iface; return 2; }
static HRESULT WINAPI js_site_GetLCID(IActiveScriptSite *iface, LCID *l) { (void)iface; *l = 0; return E_NOTIMPL; }
static HRESULT WINAPI js_site_GetItemInfo(IActiveScriptSite *iface, LPCOLESTR name, DWORD mask, IUnknown **unk, ITypeInfo **ti)
{
    (void)iface;(void)ti;
    if (mask & SCRIPTINFO_IUNKNOWN) *unk = NULL;
    if (!wcscmp(name, L"host") && (mask & SCRIPTINFO_IUNKNOWN)) { *unk = (IUnknown *)&g_js_host; return S_OK; }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI js_site_GDVS(IActiveScriptSite *iface, BSTR *v) { (void)iface; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI js_site_OST(IActiveScriptSite *iface, const VARIANT *r, const EXCEPINFO *e) { (void)iface;(void)r;(void)e; return S_OK; }
static HRESULT WINAPI js_site_OSC(IActiveScriptSite *iface, SCRIPTSTATE s) { (void)iface;(void)s; return S_OK; }
static HRESULT WINAPI js_site_OSE(IActiveScriptSite *iface, IActiveScriptError *e) { (void)iface;(void)e; return S_OK; }
static HRESULT WINAPI js_site_Enter(IActiveScriptSite *iface) { (void)iface; g_js_enter++; return S_OK; }
static HRESULT WINAPI js_site_Leave(IActiveScriptSite *iface) { (void)iface; g_js_leave++; return S_OK; }
static IActiveScriptSiteVtbl g_js_site_vtbl = {
    js_site_QI, js_site_AR, js_site_AR, js_site_GetLCID, js_site_GetItemInfo,
    js_site_GDVS, js_site_OST, js_site_OSC, js_site_OSE, js_site_Enter, js_site_Leave
};
static IActiveScriptSite g_js_site = { &g_js_site_vtbl };

static void test_jscript(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(JScript) hr=0x%lx", (unsigned long)hr);
    if (!as) return;
    IActiveScriptParse *asp = NULL;
    IVariantChangeType *vct = NULL;
    CHECK(IActiveScript_QueryInterface(as, &kIID_IActiveScriptParse, (void **)&asp) == S_OK, "QI Parse");
    CHECK(IActiveScript_QueryInterface(as, &kIID_IVCT, (void **)&vct) == S_OK, "QI IVCT");
    g_js_parse = asp;
    g_js_enter = g_js_leave = g_js_nested_ran = 0;
    CHECK(IActiveScript_SetScriptSite(as, &g_js_site) == S_OK, "SetScriptSite");
    CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "InitNew");
    CHECK(IActiveScript_AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS) == S_OK, "AddNamedItem");
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK, "SetScriptState");
    hr = asp->lpVtbl->ParseScriptText(asp,
        L"var o = { toString: function(){ return 'strval'; }, valueOf: function(){ return 10; } };"
        L"stashObj(o); runNested();",
        NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    CHECK(hr == S_OK, "ParseScriptText hr=0x%lx", (unsigned long)hr);
    CHECK(g_js_enter == 1 && g_js_leave == 1, "outer script enter=%d leave=%d expected 1/1", g_js_enter, g_js_leave);

    /* ChangeType on script object does not fire OnEnterScript/OnLeaveScript (caller.c:118,119) */
    if (vct && g_js_obj) {
        int e0 = g_js_enter, l0 = g_js_leave;
        VARIANT src, dst;
        VariantInit(&src); VariantInit(&dst);
        V_VT(&src) = VT_DISPATCH; V_DISPATCH(&src) = g_js_obj;
        hr = IVariantChangeType_ChangeType(vct, &dst, &src, 0, VT_BSTR);
        CHECK(hr == S_OK && V_VT(&dst) == VT_BSTR && !wcscmp(V_BSTR(&dst), L"strval"), "ChangeType(obj->BSTR)");
        CHECK(g_js_enter == e0 && g_js_leave == l0, "ChangeType(obj) fired enter/leave (%d->%d)", e0, g_js_enter);
        VariantClear(&dst);

        /* dst.vt == 0xdead is overwritten cleanly (caller.c:241,242) */
        V_VT(&src) = VT_BOOL; V_BOOL(&src) = VARIANT_FALSE;
        V_VT(&dst) = 0xdead;
        hr = IVariantChangeType_ChangeType(vct, &dst, &src, 0, VT_I4);
        CHECK(hr == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 0, "ChangeType(0xdead) hr=0x%lx vt=0x%x", (unsigned long)hr, V_VT(&dst));

        /* in-place VT_BSTR -> VT_BSTR is a no-op (caller.c:250) */
        BSTR orig = SysAllocString(L"inplace");
        V_VT(&src) = VT_BSTR; V_BSTR(&src) = orig;
        hr = IVariantChangeType_ChangeType(vct, &src, &src, 0, VT_BSTR);
        CHECK(hr == S_OK && V_VT(&src) == VT_BSTR && V_BSTR(&src) == orig, "in-place BSTR reallocated");
        VariantClear(&src);
    }
    if (g_js_obj) { IDispatch_Release(g_js_obj); g_js_obj = NULL; }
    if (vct) IVariantChangeType_Release(vct);
    if (asp) asp->lpVtbl->Release(asp);
    g_js_parse = NULL;
    IActiveScript_Close(as);
    IActiveScript_Release(as);
}

/* ------------------------------------------------------------------ 6. user32 */

static INT_PTR CALLBACK dummy_dlgproc(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h;(void)m;(void)w;(void)l; return FALSE; }

static void test_user32(void)
{
    /* 6a. Clipboard CF_DIBV5 with bV5CSType==0 fails CF_DIB synthesis (clipboard.c:829), LCS_sRGB succeeds */
    {
        HWND w = CreateWindowExA(0, "STATIC", "clip", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(OpenClipboard(w), "OpenClipboard");
        EmptyClipboard();
        HGLOBAL h0 = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPV5HEADER) + 16 * 16 * 4);
        BITMAPV5HEADER *v5 = (BITMAPV5HEADER *)GlobalLock(h0);
        v5->bV5Size = sizeof(BITMAPV5HEADER); v5->bV5Width = 16; v5->bV5Height = 16;
        v5->bV5Planes = 1; v5->bV5BitCount = 32; v5->bV5Compression = BI_RGB;
        v5->bV5RedMask = 0x0000ff; v5->bV5GreenMask = 0x00ff00; v5->bV5BlueMask = 0xff0000; v5->bV5AlphaMask = 0xff000000;
        v5->bV5CSType = 0;
        GlobalUnlock(h0);
        SetClipboardData(CF_DIBV5, h0);
        CloseClipboard();
        CHECK(IsClipboardFormatAvailable(CF_DIB), "CF_DIB available");
        CHECK(OpenClipboard(w), "OpenClipboard 2");
        CHECK(GetClipboardData(CF_BITMAP) != NULL, "CF_BITMAP synthesized from CF_DIBV5");
        CHECK(GetClipboardData(CF_DIB) == NULL, "CF_DIB from bV5CSType==0 must be NULL (Win11)");
        EmptyClipboard();

        HGLOBAL h1 = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPV5HEADER) + 4 * 4 * 4);
        v5 = (BITMAPV5HEADER *)GlobalLock(h1);
        v5->bV5Size = sizeof(BITMAPV5HEADER); v5->bV5Width = 4; v5->bV5Height = 4;
        v5->bV5Planes = 1; v5->bV5BitCount = 32; v5->bV5Compression = BI_RGB;
        v5->bV5CSType = 0x73524742u; /* LCS_sRGB */
        GlobalUnlock(h1);
        SetClipboardData(CF_DIBV5, h1);
        CloseClipboard();
        CHECK(OpenClipboard(w), "OpenClipboard 3");
        CHECK(GetClipboardData(CF_DIB) != NULL, "CF_DIB from LCS_sRGB CF_DIBV5 should succeed");
        EmptyClipboard();
        CloseClipboard();
        DestroyWindow(w);
    }

    /* 6b. Modal DialogBoxIndirectParamW invalid control leaves LastError 0, modeless leaves ERROR_CANNOT_FIND_WND_CLASS (dialog.c:1949) */
    {
        BYTE tpl[128];
        memset(tpl, 0, sizeof tpl);
        DLGTEMPLATE *dt = (DLGTEMPLATE *)tpl;
        dt->style = WS_POPUP | WS_CAPTION;
        dt->cdit = 1;
        dt->cx = 60; dt->cy = 30;
        WORD *p = (WORD *)(dt + 1);
        *p++ = 0; *p++ = 0; *p++ = 0; /* menu, class, title */
        if (((ULONG_PTR)p & 3) != 0) p++;
        DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
        it->style = WS_CHILD; it->cx = 20; it->cy = 10; it->id = 1;
        WORD *ip = (WORD *)(it + 1);
        const WCHAR *bad = L"NoSuchClass1223";
        memcpy(ip, bad, (wcslen(bad) + 1) * sizeof(WCHAR));
        ip += wcslen(bad) + 1;
        *ip++ = 0; *ip++ = 0; /* title, extra */

        SetLastError(0xdeadbeef);
        HWND md = CreateDialogIndirectParamW(GetModuleHandleW(NULL), dt, NULL, dummy_dlgproc, 0);
        CHECK(md == NULL && GetLastError() == ERROR_CANNOT_FIND_WND_CLASS,
              "modeless bad class md=%p gle=%lu", md, (unsigned long)GetLastError());

        SetLastError(0xdeadbeef);
        INT_PTR mr = DialogBoxIndirectParamW(GetModuleHandleW(NULL), dt, NULL, dummy_dlgproc, 0);
        CHECK(mr == -1 && GetLastError() == ERROR_SUCCESS,
              "modal bad class mr=%ld gle=%lu", (long)mr, (unsigned long)GetLastError());
    }

    /* 6c. TrackPopupMenuEx on empty menu preserves LastError (menu.c:3529) */
    {
        HWND w = CreateWindowExA(0, "STATIC", "tpm", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        HMENU hm = CreatePopupMenu();
        SetLastError(0xdeadbeef);
        BOOL r = TrackPopupMenuEx(hm, TPM_RETURNCMD, 0, 0, w, NULL);
        CHECK(!r && GetLastError() == 0xdeadbeef, "empty TrackPopupMenuEx r=%d gle=0x%lx", r, (unsigned long)GetLastError());
        DestroyMenu(hm);
        DestroyWindow(w);
    }

    /* 6d. SPI_SETMOUSE clamps mi[2] to 1 in memory while writing raw value to registry (sysparams.c:675,682) */
    {
        int orig[3] = { 6, 10, 1 }, setv[3] = { 6, 10, 2 }, got[3] = { 0, 0, 0 };
        SystemParametersInfoA(SPI_GETMOUSE, 0, orig, 0);
        CHECK(SystemParametersInfoA(SPI_SETMOUSE, 0, setv, SPIF_UPDATEINIFILE), "SPI_SETMOUSE");
        CHECK(SystemParametersInfoA(SPI_GETMOUSE, 0, got, 0), "SPI_GETMOUSE");
        CHECK(got[0] == 6 && got[1] == 10 && got[2] == 1, "SPI_GETMOUSE got {%d,%d,%d} expected {6,10,1}", got[0], got[1], got[2]);
        char rbuf[32] = ""; DWORD rsz = sizeof rbuf, rtype = 0;
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Control Panel\\Mouse", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            CHECK(RegQueryValueExA(hk, "MouseSpeed", NULL, &rtype, (BYTE *)rbuf, &rsz) == ERROR_SUCCESS && !strcmp(rbuf, "2"),
                  "MouseSpeed registry='%s' expected '2'", rbuf);
            RegCloseKey(hk);
        }
        SystemParametersInfoA(SPI_SETMOUSE, 0, orig, SPIF_UPDATEINIFILE);
    }

    /* 6e. SPI_GETSCREENSAVEACTIVE returns FALSE without SCRNSAVE.EXE, TRUE with SCRNSAVE.EXE (sysparams.c:1019) */
    {
        HKEY hk = NULL;
        BOOL had_old = FALSE;
        char old_exe[MAX_PATH] = ""; DWORD old_sz = sizeof old_exe, old_type = 0;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, "Control Panel\\Desktop", 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "SCRNSAVE.EXE", NULL, &old_type, (BYTE *)old_exe, &old_sz) == ERROR_SUCCESS)
                had_old = TRUE;
            RegDeleteValueA(hk, "SCRNSAVE.EXE");

            UINT v = 99;
            CHECK(SystemParametersInfoA(SPI_SETSCREENSAVEACTIVE, TRUE, NULL, SPIF_UPDATEINIFILE), "SPI_SETSCREENSAVEACTIVE(TRUE)");
            CHECK(SystemParametersInfoA(SPI_GETSCREENSAVEACTIVE, 0, &v, 0) && v == 0,
                  "SPI_GETSCREENSAVEACTIVE without SCRNSAVE.EXE got %u expected 0", v);

            const char *scr = "scrnsave.scr";
            RegSetValueExA(hk, "SCRNSAVE.EXE", 0, REG_SZ, (const BYTE *)scr, (DWORD)strlen(scr) + 1);
            CHECK(SystemParametersInfoA(SPI_GETSCREENSAVEACTIVE, 0, &v, 0) && v == 1,
                  "SPI_GETSCREENSAVEACTIVE with SCRNSAVE.EXE got %u expected 1", v);

            CHECK(SystemParametersInfoA(SPI_SETSCREENSAVEACTIVE, FALSE, NULL, SPIF_UPDATEINIFILE), "SPI_SETSCREENSAVEACTIVE(FALSE)");
            CHECK(SystemParametersInfoA(SPI_GETSCREENSAVEACTIVE, 0, &v, 0) && v == 0, "SPI_GETSCREENSAVEACTIVE after FALSE=%u", v);

            if (had_old) RegSetValueExA(hk, "SCRNSAVE.EXE", 0, old_type, (const BYTE *)old_exe, old_sz);
            else RegDeleteValueA(hk, "SCRNSAVE.EXE");
            RegCloseKey(hk);
        }
    }

    /* 6f. GetRawInputBuffer does not advance GetMessageTime (input.c:2612,2673) */
    {
        HWND w = CreateWindowExA(0, "STATIC", "raw", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, w };
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices");
        LONG t1 = GetMessageTime();
        Sleep(25);
        mouse_event(MOUSEEVENTF_MOVE, 3, 0, 0, 0);
        BYTE buf[256];
        UINT sz = sizeof buf;
        UINT cnt = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
        (void)cnt;
        LONG t3 = GetMessageTime();
        CHECK(t3 == t1, "GetRawInputBuffer advanced GetMessageTime: %ld -> %ld", (long)t1, (long)t3);
        rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
        RegisterRawInputDevices(&rid, 1, sizeof rid);
        DestroyWindow(w);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_oleaut32();
    test_gdi32();
    test_ddraw();
    test_shell32();
    test_jscript();
    test_user32();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1223 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1223 OK\n");
    return 0;
}
