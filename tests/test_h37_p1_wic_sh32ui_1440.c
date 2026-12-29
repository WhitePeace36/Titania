/*
 * Bug Hunt 35/36/37 P1/P2 WIC + Shell32 UI + User32 Display regression test:
 *   1. src/wic.cpp:
 *      - H36-AV-05: WICMapGuidToShortName / WICMapShortNameToGuid / WICMapSchemaToName
 *        fault-safe probing of unmapped/RO guest pointers + short-buffer semantics.
 *      - H36-UNIFY-05: IWICStream::Seek (and Read/Write/Stat) fault-safe probing of
 *        unmapped/RO out-pointers without corrupting stream position.
 *      - H37-PERF-13: CreateBitmap, Bitmap/BitmapLock/Palette getters with valid & RO/NULL
 *        out-pointers after 0-XMM/0-canary inline poke conversion.
 *   2. src/shell32_ui.cpp:
 *      - H35-AV-05: SHUpdateImageW / SHUpdateImageA with long strings & PAGE_NOACCESS.
 *      - H35-SC-09: ExtractAssociatedIconW / ExtractAssociatedIconExW dynamic GetSystemDirectoryW
 *        imageres.dll fallback & bad-pointer safety.
 *   3. src/user32_display.cpp:
 *      - H36-UNIFY-01 #13: EnumDisplaySettingsW/A & ChangeDisplaySettingsExW/A with PAGE_NOACCESS
 *        device names.
 *      - H35-SC-10: Orientation set/reset pruning & DisplayConfig flag set/reset.
 *      - H36-PERF-07: Behavioral parity for LogicalToPhysicalPoint*, SystemParametersInfoW/A,
 *        DPI awareness context queries, DialogDpiChangeBehavior, InheritWindowMonitor.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal WIC COM definitions (avoid MinGW wincodec.h version drift) ---- */
static const GUID CLSID_WICImagingFactory_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_WICPixelFormat32bppBGRA_ = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID GUID_MetadataFormatIfd_  = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID GUID_MetadataFormatXMP_  = { 0xbb5acc38, 0xf216, 0x4cec, { 0xa6, 0xc5, 0x5f, 0x6e, 0x73, 0x97, 0x63, 0xa9 } };
static const GUID GUID_Unknown_            = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } };

typedef struct WICRect_ { INT X, Y, Width, Height; } WICRect_;

typedef struct IWICStream_ IWICStream_;
typedef struct IWICStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICStream_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICStream_ *);
    ULONG   (WINAPI *Release)(IWICStream_ *);
    HRESULT (WINAPI *Read)(IWICStream_ *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(IWICStream_ *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(IWICStream_ *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(IWICStream_ *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(IWICStream_ *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(IWICStream_ *, DWORD);
    HRESULT (WINAPI *Revert)(IWICStream_ *);
    HRESULT (WINAPI *LockRegion)(IWICStream_ *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(IWICStream_ *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(IWICStream_ *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(IWICStream_ *, void **);
    HRESULT (WINAPI *InitializeFromIStream)(IWICStream_ *, void *);
    HRESULT (WINAPI *InitializeFromFilename)(IWICStream_ *, LPCWSTR, DWORD);
    HRESULT (WINAPI *InitializeFromMemory)(IWICStream_ *, BYTE *, DWORD);
    HRESULT (WINAPI *InitializeFromIStreamRegion)(IWICStream_ *, void *, ULARGE_INTEGER, ULARGE_INTEGER);
} IWICStreamVtbl_;
struct IWICStream_ { const IWICStreamVtbl_ *lpVtbl; };

typedef struct IWICPalette_ IWICPalette_;
typedef struct IWICPaletteVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICPalette_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICPalette_ *);
    ULONG   (WINAPI *Release)(IWICPalette_ *);
    HRESULT (WINAPI *InitializePredefined)(IWICPalette_ *, DWORD, BOOL);
    HRESULT (WINAPI *InitializeCustom)(IWICPalette_ *, DWORD *, UINT);
    HRESULT (WINAPI *InitializeFromBitmap)(IWICPalette_ *, void *, UINT, BOOL);
    HRESULT (WINAPI *InitializeFromPalette)(IWICPalette_ *, IWICPalette_ *);
    HRESULT (WINAPI *GetType)(IWICPalette_ *, DWORD *);
    HRESULT (WINAPI *GetColorCount)(IWICPalette_ *, UINT *);
    HRESULT (WINAPI *GetColors)(IWICPalette_ *, UINT, DWORD *, UINT *);
    HRESULT (WINAPI *IsBlackWhite)(IWICPalette_ *, BOOL *);
    HRESULT (WINAPI *IsGrayscale)(IWICPalette_ *, BOOL *);
    HRESULT (WINAPI *HasAlpha)(IWICPalette_ *, BOOL *);
} IWICPaletteVtbl_;
struct IWICPalette_ { const IWICPaletteVtbl_ *lpVtbl; };

typedef struct IWICBitmapLock_ IWICBitmapLock_;
typedef struct IWICBitmapLockVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICBitmapLock_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICBitmapLock_ *);
    ULONG   (WINAPI *Release)(IWICBitmapLock_ *);
    HRESULT (WINAPI *GetSize)(IWICBitmapLock_ *, UINT *, UINT *);
    HRESULT (WINAPI *GetStride)(IWICBitmapLock_ *, UINT *);
    HRESULT (WINAPI *GetDataPointer)(IWICBitmapLock_ *, UINT *, BYTE **);
    HRESULT (WINAPI *GetPixelFormat)(IWICBitmapLock_ *, GUID *);
} IWICBitmapLockVtbl_;
struct IWICBitmapLock_ { const IWICBitmapLockVtbl_ *lpVtbl; };

typedef struct IWICBitmap_ IWICBitmap_;
typedef struct IWICBitmapVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICBitmap_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICBitmap_ *);
    ULONG   (WINAPI *Release)(IWICBitmap_ *);
    HRESULT (WINAPI *GetSize)(IWICBitmap_ *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(IWICBitmap_ *, GUID *);
    HRESULT (WINAPI *GetResolution)(IWICBitmap_ *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(IWICBitmap_ *, IWICPalette_ *);
    HRESULT (WINAPI *CopyPixels)(IWICBitmap_ *, const WICRect_ *, UINT, UINT, BYTE *);
    HRESULT (WINAPI *Lock)(IWICBitmap_ *, const WICRect_ *, DWORD, IWICBitmapLock_ **);
    HRESULT (WINAPI *SetPalette)(IWICBitmap_ *, IWICPalette_ *);
    HRESULT (WINAPI *SetResolution)(IWICBitmap_ *, double, double);
} IWICBitmapVtbl_;
struct IWICBitmap_ { const IWICBitmapVtbl_ *lpVtbl; };

typedef struct IWICImagingFactory_ IWICImagingFactory_;
typedef struct IWICImagingFactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICImagingFactory_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICImagingFactory_ *);
    ULONG   (WINAPI *Release)(IWICImagingFactory_ *);
    void   *CreateDecoderFromFilename;
    void   *CreateDecoderFromStream;
    void   *CreateDecoderFromFileHandle;
    void   *CreateComponentInfo;
    void   *CreateDecoder;
    void   *CreateEncoder;
    HRESULT (WINAPI *CreatePalette)(IWICImagingFactory_ *, IWICPalette_ **);
    void   *CreateFormatConverter;
    void   *CreateBitmapScaler;
    void   *CreateBitmapClipper;
    void   *CreateBitmapFlipRotator;
    HRESULT (WINAPI *CreateStream)(IWICImagingFactory_ *, IWICStream_ **);
    void   *CreateColorContext;
    void   *CreateColorTransformer;
    HRESULT (WINAPI *CreateBitmap)(IWICImagingFactory_ *, UINT, UINT, const GUID *, DWORD, IWICBitmap_ **);
} IWICImagingFactoryVtbl_;
struct IWICImagingFactory_ { const IWICImagingFactoryVtbl_ *lpVtbl; };

static void test_wic(void *noaccess, void *ro)
{
    HMODULE wic = LoadLibraryA("windowscodecs.dll");
    CHECK(wic != NULL, "load windowscodecs.dll");
    if (!wic) return;

    typedef HRESULT (WINAPI *pWICMapGuidToShortName)(const GUID *, UINT, WCHAR *, UINT *);
    typedef HRESULT (WINAPI *pWICMapShortNameToGuid)(const WCHAR *, GUID *);
    typedef HRESULT (WINAPI *pWICMapSchemaToName)(const GUID *, const WCHAR *, UINT, WCHAR *, UINT *);
    pWICMapGuidToShortName fn_g2s = (pWICMapGuidToShortName)GetProcAddress(wic, "WICMapGuidToShortName");
    pWICMapShortNameToGuid fn_s2g = (pWICMapShortNameToGuid)GetProcAddress(wic, "WICMapShortNameToGuid");
    pWICMapSchemaToName    fn_sch = (pWICMapSchemaToName)GetProcAddress(wic, "WICMapSchemaToName");
    CHECK(fn_g2s && fn_s2g && fn_sch, "resolve WICMap* exports");

    if (fn_g2s) {
        UINT act = 0;
        WCHAR buf[32] = { 0 };
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 0, NULL, &act) == S_OK && act == 4, "WICMapGuidToShortName size query");
        act = 0;
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 32, buf, &act) == S_OK && act == 4 && wcscmp(buf, L"ifd") == 0,
              "WICMapGuidToShortName full copy");
        WCHAR tiny[2] = { L'X', L'Y' };
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 2, tiny, &act) == (HRESULT)0x8007007Au && tiny[0] == L'i' && tiny[1] == 0,
              "WICMapGuidToShortName short buffer");
        CHECK(fn_g2s(&GUID_Unknown_, 32, buf, &act) == (HRESULT)0x88982F40u, "WICMapGuidToShortName unknown GUID");
        /* H36-AV-05: fault-safe probes */
        CHECK(fn_g2s((const GUID *)noaccess, 32, buf, &act) == E_INVALIDARG, "WICMapGuidToShortName NOACCESS guid");
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 0, NULL, (UINT *)ro) == E_INVALIDARG, "WICMapGuidToShortName RO actual");
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 32, (WCHAR *)ro, &act) == E_INVALIDARG, "WICMapGuidToShortName RO name");
        CHECK(fn_g2s(&GUID_MetadataFormatIfd_, 2, (WCHAR *)ro, &act) == E_INVALIDARG, "WICMapGuidToShortName RO short name");
    }

    if (fn_s2g) {
        GUID g = { 0 };
        CHECK(fn_s2g(L"IFD", &g) == S_OK && memcmp(&g, &GUID_MetadataFormatIfd_, sizeof(g)) == 0,
              "WICMapShortNameToGuid valid");
        CHECK(fn_s2g(L"no_such_short_name", &g) == (HRESULT)0x88982F40u, "WICMapShortNameToGuid unknown");
        /* H36-AV-05: fault-safe probes */
        CHECK(fn_s2g((const WCHAR *)noaccess, &g) == E_INVALIDARG, "WICMapShortNameToGuid NOACCESS name");
        CHECK(fn_s2g(L"ifd", (GUID *)ro) == E_INVALIDARG, "WICMapShortNameToGuid RO guid");
        CHECK(fn_s2g(L"ifd", (GUID *)noaccess) == E_INVALIDARG, "WICMapShortNameToGuid NOACCESS guid");
    }

    if (fn_sch) {
        UINT act = 0;
        WCHAR buf[32] = { 0 };
        CHECK(fn_sch(&GUID_MetadataFormatXMP_, L"http://ns.adobe.com/xap/1.0/", 0, NULL, &act) == S_OK && act == 4,
              "WICMapSchemaToName size query");
        CHECK(fn_sch(&GUID_MetadataFormatXMP_, L"http://ns.adobe.com/xap/1.0/", 32, buf, &act) == S_OK && wcscmp(buf, L"xmp") == 0,
              "WICMapSchemaToName valid");
        CHECK(fn_sch((const GUID *)noaccess, L"http://ns.adobe.com/xap/1.0/", 32, buf, &act) == E_INVALIDARG,
              "WICMapSchemaToName NOACCESS fmt");
        CHECK(fn_sch(&GUID_MetadataFormatXMP_, (const WCHAR *)noaccess, 32, buf, &act) == E_INVALIDARG,
              "WICMapSchemaToName NOACCESS schema");
        CHECK(fn_sch(&GUID_MetadataFormatXMP_, L"http://ns.adobe.com/xap/1.0/", 32, (WCHAR *)ro, &act) == E_INVALIDARG,
              "WICMapSchemaToName RO name");
        CHECK(fn_sch(&GUID_MetadataFormatXMP_, L"http://ns.adobe.com/xap/1.0/", 0, NULL, (UINT *)ro) == E_INVALIDARG,
              "WICMapSchemaToName RO actual");
    }

    /* H36-UNIFY-05 + H37-PERF-13: IWICStream::Seek/Read/Write/Stat & Bitmap/Palette getters */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");
    IWICImagingFactory_ *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance IWICImagingFactory");
    if (fac) {
        IWICStream_ *st = NULL;
        hr = fac->lpVtbl->CreateStream(fac, &st);
        CHECK(SUCCEEDED(hr) && st != NULL, "CreateStream");
        if (st) {
            BYTE mem[64];
            for (int i = 0; i < 64; i++) mem[i] = (BYTE)(i + 1);
            CHECK(st->lpVtbl->InitializeFromMemory(st, mem, sizeof(mem)) == S_OK, "InitializeFromMemory");

            LARGE_INTEGER mv;
            ULARGE_INTEGER pos;
            mv.QuadPart = 16;
            CHECK(st->lpVtbl->Seek(st, mv, STREAM_SEEK_SET, (ULARGE_INTEGER *)ro) == E_INVALIDARG,
                  "WicStream::Seek RO newpos");
            CHECK(st->lpVtbl->Seek(st, mv, STREAM_SEEK_SET, (ULARGE_INTEGER *)noaccess) == E_INVALIDARG,
                  "WicStream::Seek NOACCESS newpos");
            mv.QuadPart = 0;
            pos.QuadPart = 999;
            CHECK(st->lpVtbl->Seek(st, mv, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 0,
                  "WicStream::Seek failed poke preserves pos");

            mv.QuadPart = 16;
            CHECK(st->lpVtbl->Seek(st, mv, STREAM_SEEK_SET, &pos) == S_OK && pos.QuadPart == 16,
                  "WicStream::Seek valid");

            BYTE rbuf[8] = { 0 };
            ULONG got = 0;
            CHECK(st->lpVtbl->Read(st, ro, 8, &got) == E_INVALIDARG, "WicStream::Read RO buf");
            CHECK(st->lpVtbl->Read(st, rbuf, 8, (ULONG *)ro) == E_INVALIDARG, "WicStream::Read RO got");
            CHECK(st->lpVtbl->Read(st, rbuf, 8, &got) == S_OK && got == 8 && rbuf[0] == 17 && rbuf[7] == 24,
                  "WicStream::Read valid after failed probes");

            CHECK(st->lpVtbl->Write(st, noaccess, 4, &got) == E_INVALIDARG, "WicStream::Write NOACCESS buf");
            CHECK(st->lpVtbl->Write(st, rbuf, 4, (ULONG *)ro) == E_INVALIDARG, "WicStream::Write RO done");
            CHECK(st->lpVtbl->Write(st, rbuf, 4, &got) == S_OK && got == 4, "WicStream::Write valid");

            STATSTG stat_out;
            memset(&stat_out, 0, sizeof(stat_out));
            CHECK(st->lpVtbl->Stat(st, (STATSTG *)ro, STATFLAG_NONAME) == E_INVALIDARG, "WicStream::Stat RO");
            CHECK(st->lpVtbl->Stat(st, &stat_out, STATFLAG_NONAME) == S_OK && stat_out.cbSize.QuadPart == 64,
                  "WicStream::Stat valid");

            st->lpVtbl->Release(st);
        }

        IWICBitmap_ *bmp = NULL;
        CHECK(fac->lpVtbl->CreateBitmap(fac, 4, 4, (const GUID *)noaccess, 2, &bmp) == E_INVALIDARG,
              "CreateBitmap NOACCESS fmt");
        CHECK(fac->lpVtbl->CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA_, 2, (IWICBitmap_ **)ro) == E_INVALIDARG,
              "CreateBitmap RO out");
        hr = fac->lpVtbl->CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA_, 2 /* WICBitmapCacheOnLoad */, &bmp);
        CHECK(SUCCEEDED(hr) && bmp != NULL, "CreateBitmap valid");
        if (bmp) {
            UINT w = 0, h = 0;
            GUID pf = { 0 };
            double dx = -1.0, dy = -1.0;
            CHECK(bmp->lpVtbl->GetSize(bmp, (UINT *)ro, &h) == E_INVALIDARG, "Bitmap::GetSize RO");
            CHECK(bmp->lpVtbl->GetSize(bmp, &w, &h) == S_OK && w == 4 && h == 4, "Bitmap::GetSize valid");
            CHECK(bmp->lpVtbl->GetPixelFormat(bmp, (GUID *)ro) == E_INVALIDARG, "Bitmap::GetPixelFormat RO");
            CHECK(bmp->lpVtbl->GetPixelFormat(bmp, &pf) == S_OK && memcmp(&pf, &GUID_WICPixelFormat32bppBGRA_, sizeof(pf)) == 0,
                  "Bitmap::GetPixelFormat valid");
            CHECK(bmp->lpVtbl->SetResolution(bmp, 144.0, 96.0) == S_OK, "Bitmap::SetResolution");
            CHECK(bmp->lpVtbl->GetResolution(bmp, &dx, &dy) == S_OK && dx == 144.0 && dy == 96.0, "Bitmap::GetResolution valid");

            IWICBitmapLock_ *lk = NULL;
            WICRect_ rc = { 0, 0, 4, 4 };
            CHECK(bmp->lpVtbl->Lock(bmp, &rc, 1 /* Read */, &lk) == S_OK && lk != NULL, "Bitmap::Lock");
            if (lk) {
                UINT lw = 0, lh = 0, lstride = 0, lsz = 0;
                BYTE *lptr = NULL;
                CHECK(lk->lpVtbl->GetSize(lk, &lw, &lh) == S_OK && lw == 4 && lh == 4, "BitmapLock::GetSize");
                CHECK(lk->lpVtbl->GetStride(lk, &lstride) == S_OK && lstride >= 16, "BitmapLock::GetStride");
                CHECK(lk->lpVtbl->GetDataPointer(lk, &lsz, &lptr) == S_OK && lsz >= 64 && lptr != NULL,
                      "BitmapLock::GetDataPointer");
                CHECK(lk->lpVtbl->GetStride(lk, (UINT *)ro) == E_INVALIDARG, "BitmapLock::GetStride RO");
                lk->lpVtbl->Release(lk);
            }
            bmp->lpVtbl->Release(bmp);
        }

        IWICPalette_ *pal = NULL;
        hr = fac->lpVtbl->CreatePalette(fac, &pal);
        CHECK(SUCCEEDED(hr) && pal != NULL, "CreatePalette");
        if (pal) {
            CHECK(pal->lpVtbl->InitializePredefined(pal, 2 /* FixedBW */, FALSE) == S_OK, "Palette::InitializePredefined");
            DWORD pt = 0;
            UINT pc = 0;
            BOOL bw = FALSE, gr = FALSE;
            CHECK(pal->lpVtbl->GetType(pal, &pt) == S_OK && pt == 2, "Palette::GetType");
            CHECK(pal->lpVtbl->GetColorCount(pal, &pc) == S_OK && pc == 2, "Palette::GetColorCount");
            CHECK(pal->lpVtbl->IsBlackWhite(pal, &bw) == S_OK && bw == TRUE, "Palette::IsBlackWhite");
            CHECK(pal->lpVtbl->IsGrayscale(pal, &gr) == S_OK && gr == TRUE, "Palette::IsGrayscale");
            CHECK(pal->lpVtbl->GetType(pal, (DWORD *)ro) == E_INVALIDARG, "Palette::GetType RO");
            CHECK(pal->lpVtbl->GetColorCount(pal, (UINT *)ro) == E_INVALIDARG, "Palette::GetColorCount RO");
            pal->lpVtbl->Release(pal);
        }

        fac->lpVtbl->Release(fac);
    }
    CoUninitialize();
}

static void test_shell32_ui(void *noaccess, void *ro)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32.dll");
    if (!sh32) return;

    typedef void   (WINAPI *pSHUpdateImageW)(LPCWSTR, int, UINT, int);
    typedef void   (WINAPI *pSHUpdateImageA)(LPCSTR, int, UINT, int);
    typedef HICON  (WINAPI *pExtractAssociatedIconW)(HINSTANCE, LPWSTR, LPWORD);
    typedef HICON  (WINAPI *pExtractAssociatedIconExW)(HINSTANCE, LPWSTR, LPWORD, LPWORD);

    pSHUpdateImageW fn_upw = (pSHUpdateImageW)GetProcAddress(sh32, "SHUpdateImageW");
    pSHUpdateImageA fn_upa = (pSHUpdateImageA)GetProcAddress(sh32, "SHUpdateImageA");
    pExtractAssociatedIconW fn_eai = (pExtractAssociatedIconW)GetProcAddress(sh32, "ExtractAssociatedIconW");
    pExtractAssociatedIconExW fn_eaix = (pExtractAssociatedIconExW)GetProcAddress(sh32, "ExtractAssociatedIconExW");
    CHECK(fn_upw && fn_upa && fn_eai && fn_eaix, "resolve shell32_ui exports");

    /* H35-AV-05: SHUpdateImageW/A with bad pointers and long strings */
    if (fn_upw && fn_upa) {
        fn_upw((LPCWSTR)noaccess, 0, 0, 1);
        fn_upa((LPCSTR)noaccess, 0, 0, 1);
        WCHAR longw[1024];
        char longa[1024];
        for (int i = 0; i < 1000; i++) { longw[i] = L'a'; longa[i] = 'b'; }
        longw[1000] = 0; longa[1000] = 0;
        fn_upw(longw, 3, 1, 7);
        fn_upa(longa, 4, 2, 8);
        CHECK(1, "SHUpdateImageW/A long & NOACCESS did not crash");
    }

    /* H35-SC-09: ExtractAssociatedIconW/ExW fallback + bad pointers */
    if (fn_eai && fn_eaix) {
        CHECK(fn_eai(NULL, (LPWSTR)noaccess, (LPWORD)ro) == NULL, "ExtractAssociatedIconW NOACCESS/RO");
        WCHAR path[MAX_PATH];
        wcscpy(path, L"C:\\no_such_h37_file_1440.xyz999");
        WORD idx = 7;
        HICON ic = fn_eai(NULL, path, &idx);
        CHECK(ic != NULL, "ExtractAssociatedIconW fallback icon");
        CHECK(idx == 0, "ExtractAssociatedIconW resets idx to 0");
        CHECK(wcsstr(path, L"imageres.dll") != NULL, "ExtractAssociatedIconW writes imageres.dll path");
        if (ic) DestroyIcon(ic);
    }

    /* H38-UI-06: netaddr_wndproc NCM_GETADDRESS with valid text & RO pAddrInfo */
    typedef BOOL (WINAPI *pInitNetAddr)(void);
    pInitNetAddr fn_ina = (pInitNetAddr)GetProcAddress(sh32, "InitNetworkAddressControl");
    if (fn_ina && fn_ina()) {
        HWND na = CreateWindowExW(0, L"msctls_netaddress", L"127.0.0.1", WS_POPUP, 0, 0, 100, 24, NULL, NULL, NULL, NULL);
        CHECK(na != NULL, "CreateWindowExW msctls_netaddress");
        if (na) {
            struct { void *pAddrInfo; USHORT PortNumber; BYTE PrefixLength; } nca;
            BYTE info[528];
            memset(&nca, 0, sizeof(nca));
            memset(info, 0, sizeof(info));
            nca.pAddrInfo = info;
            HRESULT hr = (HRESULT)SendMessageW(na, 0x0401 /* NCM_GETADDRESS */, 0, (LPARAM)&nca);
            CHECK(SUCCEEDED(hr), "NCM_GETADDRESS valid IPv4");
            nca.pAddrInfo = ro;
            hr = (HRESULT)SendMessageW(na, 0x0401, 0, (LPARAM)&nca);
            CHECK(hr == E_INVALIDARG, "NCM_GETADDRESS RO pAddrInfo");
            DestroyWindow(na);
        }
    }

    /* H38-UI-07: Printers_RegisterWindowW / Printers_UnregisterWindow */
    typedef BOOL (WINAPI *pPrReg)(LPCWSTR, DWORD, HANDLE *, HWND *);
    typedef void (WINAPI *pPrUnreg)(HANDLE, HWND);
    pPrReg fn_pr = (pPrReg)GetProcAddress(sh32, "Printers_RegisterWindowW");
    pPrUnreg fn_pu = (pPrUnreg)GetProcAddress(sh32, "Printers_UnregisterWindow");
    if (fn_pr && fn_pu) {
        HWND pw = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (pw) {
            HWND hw_io = pw;
            HANDLE pidl = (HANDLE)(intptr_t)1;
            CHECK(fn_pr(L"H38Printer1440", 0, &pidl, &hw_io) == TRUE && pidl == NULL, "Printers_RegisterWindowW");
            fn_pu(NULL, pw);
            DestroyWindow(pw);
        }
    }
}

static void test_user32_display(void *noaccess, void *ro)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "load user32.dll");
    if (!u32) return;

    /* H36-UNIFY-01 #13: device_monitor & read_disp_dev_a fault safety */
    DEVMODEW dmw;
    memset(&dmw, 0, sizeof(dmw));
    dmw.dmSize = sizeof(dmw);
    SetLastError(0);
    CHECK(!EnumDisplaySettingsW((LPCWSTR)noaccess, ENUM_CURRENT_SETTINGS, &dmw) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsW NOACCESS device");

    DEVMODEA dma;
    memset(&dma, 0, sizeof(dma));
    dma.dmSize = sizeof(dma);
    SetLastError(0);
    CHECK(!EnumDisplaySettingsA((LPCSTR)noaccess, ENUM_CURRENT_SETTINGS, &dma) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsA NOACCESS device");

    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dmw) != FALSE, "EnumDisplaySettingsW primary");
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dma) != FALSE, "EnumDisplaySettingsA primary");

    /* H38-UI-09: ChangeDisplaySettingsW page-straddling RW->RO dmDriverExtra must not clobber byte 0 */
    {
        BYTE *twopg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(twopg != NULL, "alloc 2-page straddle buffer");
        if (twopg) {
            DWORD old = 0;
            CHECK(VirtualProtect(twopg + 4096, 4096, PAGE_READONLY, &old) != FALSE, "protect second page RO");
            size_t off_extra = offsetof(DEVMODEW, dmDriverExtra);
            DEVMODEW *sdm = (DEVMODEW *)(twopg + 4095 - off_extra);
            twopg[4095] = 0xAB;
            SetLastError(0);
            LONG sr = ChangeDisplaySettingsW(sdm, CDS_TEST);
            CHECK(sr == DISP_CHANGE_BADMODE && GetLastError() == ERROR_NOACCESS, "ChangeDisplaySettingsW straddle fails cleanly");
            CHECK(twopg[4095] == 0xAB, "ChangeDisplaySettingsW straddle does not clobber RW byte 0");
            VirtualFree(twopg, 0, MEM_RELEASE);
        }
    }

    /* H35-SC-10: orientation set -> verify -> reset to 0 (prunes default entry) */
    DEVMODEW rot;
    memset(&rot, 0, sizeof(rot));
    rot.dmSize = sizeof(rot);
    rot.dmFields = DM_DISPLAYORIENTATION;
    rot.dmDisplayOrientation = DMDO_90;
    LONG r1 = ChangeDisplaySettingsExW(NULL, &rot, NULL, 0, NULL);
    CHECK(r1 == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsExW DMDO_90");
    DEVMODEW cur;
    memset(&cur, 0, sizeof(cur));
    cur.dmSize = sizeof(cur);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur) && cur.dmDisplayOrientation == DMDO_90,
          "EnumDisplaySettingsW sees DMDO_90");
    rot.dmDisplayOrientation = DMDO_DEFAULT;
    LONG r2 = ChangeDisplaySettingsExW(NULL, &rot, NULL, 0, NULL);
    CHECK(r2 == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsExW DMDO_DEFAULT reset");
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur) && cur.dmDisplayOrientation == DMDO_DEFAULT,
          "EnumDisplaySettingsW sees DMDO_DEFAULT after prune");

    /* H36-PERF-07: parity across 0-XMM-spill exports */
    BOOL beep = FALSE;
    CHECK(SystemParametersInfoW(SPI_GETBEEP, 0, &beep, 0) != FALSE, "SystemParametersInfoW SPI_GETBEEP");
    CHECK(SystemParametersInfoA(SPI_GETBEEP, 0, &beep, 0) != FALSE, "SystemParametersInfoA SPI_GETBEEP");
    NONCLIENTMETRICSA ncma;
    memset(&ncma, 0, sizeof(ncma));
    ncma.cbSize = sizeof(ncma);
    CHECK(SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof(ncma), &ncma, 0) != FALSE,
          "SystemParametersInfoA SPI_GETNONCLIENTMETRICS");

    typedef BOOL   (WINAPI *pIsValidDpi)(HANDLE);
    typedef int    (WINAPI *pGetAware)(HANDLE);
    typedef UINT   (WINAPI *pGetDpi)(HANDLE);
    typedef BOOL   (WINAPI *pAreEq)(HANDLE, HANDLE);
    typedef HANDLE (WINAPI *pSetThDpi)(HANDLE);
    typedef HANDLE (WINAPI *pGetProcCtx)(HANDLE);
    typedef UINT   (WINAPI *pGetSysDpiProc)(HANDLE);
    typedef BOOL   (WINAPI *pGetProcAwareInt)(HANDLE, int *);
    typedef BOOL   (WINAPI *pPhysPt)(HWND, LPPOINT);
    typedef BOOL   (WINAPI *pSetDlgBeh)(HWND, UINT, UINT);
    typedef UINT   (WINAPI *pGetDlgBeh)(HWND);

    pIsValidDpi fn_valid = (pIsValidDpi)GetProcAddress(u32, "IsValidDpiAwarenessContext");
    pGetAware   fn_aware = (pGetAware)GetProcAddress(u32, "GetAwarenessFromDpiAwarenessContext");
    pGetDpi     fn_gdpi  = (pGetDpi)GetProcAddress(u32, "GetDpiFromDpiAwarenessContext");
    pAreEq      fn_eq    = (pAreEq)GetProcAddress(u32, "AreDpiAwarenessContextsEqual");
    pSetThDpi   fn_setth = (pSetThDpi)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    pGetProcCtx fn_pctx  = (pGetProcCtx)GetProcAddress(u32, "GetDpiAwarenessContextForProcess");
    pGetSysDpiProc fn_sp = (pGetSysDpiProc)GetProcAddress(u32, "GetSystemDpiForProcess");
    pGetProcAwareInt fn_pai = (pGetProcAwareInt)GetProcAddress(u32, "GetProcessDpiAwarenessInternal");
    pPhysPt     fn_l2p   = (pPhysPt)GetProcAddress(u32, "LogicalToPhysicalPointForPerMonitorDPI");
    pPhysPt     fn_p2l   = (pPhysPt)GetProcAddress(u32, "PhysicalToLogicalPointForPerMonitorDPI");
    pSetDlgBeh  fn_sdlg  = (pSetDlgBeh)GetProcAddress(u32, "SetDialogDpiChangeBehavior");
    pGetDlgBeh  fn_gdlg  = (pGetDlgBeh)GetProcAddress(u32, "GetDialogDpiChangeBehavior");

    CHECK(fn_valid && fn_valid((HANDLE)(intptr_t)-4) && !fn_valid((HANDLE)(intptr_t)0xdeadbeef),
          "IsValidDpiAwarenessContext");
    CHECK(fn_aware && fn_aware((HANDLE)(intptr_t)-4) == 2 && fn_aware((HANDLE)(intptr_t)-1) == 0,
          "GetAwarenessFromDpiAwarenessContext");
    CHECK(fn_gdpi && fn_gdpi((HANDLE)(intptr_t)-1) == 96 && fn_gdpi((HANDLE)(intptr_t)-4) == 0,
          "GetDpiFromDpiAwarenessContext");
    CHECK(fn_eq && fn_eq((HANDLE)(intptr_t)-4, (HANDLE)(intptr_t)-4) && !fn_eq((HANDLE)(intptr_t)-1, (HANDLE)(intptr_t)-4),
          "AreDpiAwarenessContextsEqual");
    if (fn_setth) {
        HANDLE prev = fn_setth((HANDLE)(intptr_t)-4);
        CHECK(prev != NULL, "SetThreadDpiAwarenessContext PMV2");
        HANDLE back = fn_setth(prev);
        CHECK(back != NULL && fn_eq && fn_eq(back, (HANDLE)(intptr_t)-4), "SetThreadDpiAwarenessContext restore");
    }
    CHECK(fn_pctx && fn_pctx(GetCurrentProcess()) != NULL, "GetDpiAwarenessContextForProcess");
    CHECK(fn_sp && fn_sp(GetCurrentProcess()) >= 96, "GetSystemDpiForProcess");
    if (fn_pai) {
        int aw = -99;
        CHECK(fn_pai(GetCurrentProcess(), &aw) && aw >= 0 && aw <= 2, "GetProcessDpiAwarenessInternal valid");
        SetLastError(0);
        CHECK(!fn_pai(GetCurrentProcess(), (int *)ro) && GetLastError() == ERROR_NOACCESS,
              "GetProcessDpiAwarenessInternal RO out");
    }

    HWND hw = CreateWindowExW(0, L"STATIC", L"h37", WS_POPUP, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for display tests");
    if (hw) {
        if (fn_l2p && fn_p2l) {
            POINT pt = { 20, 20 };
            CHECK(fn_l2p(hw, &pt) != FALSE, "LogicalToPhysicalPointForPerMonitorDPI");
            CHECK(fn_p2l(hw, &pt) != FALSE, "PhysicalToLogicalPointForPerMonitorDPI");
            CHECK(!fn_l2p(hw, (LPPOINT)ro) && GetLastError() == ERROR_NOACCESS, "LogicalToPhysicalPoint RO");
        }
        if (fn_sdlg && fn_gdlg) {
            CHECK(fn_sdlg(hw, 3, 2) != FALSE && (fn_gdlg(hw) & 3) == 2, "Set/GetDialogDpiChangeBehavior");
            SetLastError(0);
            CHECK(!fn_sdlg((HWND)(intptr_t)0x123456, 1, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
                  "SetDialogDpiChangeBehavior invalid HWND");
        }
        DestroyWindow(hw);
    }
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noaccess != NULL && ro != NULL, "alloc guard pages");
    if (ro) {
        DWORD old = 0;
        memset(ro, 0x5A, 4096);
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &old) != FALSE, "protect RO page");
    }

    test_wic(noaccess, ro);
    test_shell32_ui(noaccess, ro);
    test_user32_display(noaccess, ro);

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H37_P1_WIC_SH32UI_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H37_P1_WIC_SH32UI_1440 FAILED (%d)\n", g_fails);
    return 1;
}
