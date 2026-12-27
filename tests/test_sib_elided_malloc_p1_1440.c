/*
 * Regression test for SIB-ELIDED-MALLOC part 1 (w1440-sib-elided-malloc-p1):
 * Verifies non-elidable tt::try_alloc_probe + exact-size std::basic_string
 * allocation across SSO boundaries and oversized OOM paths without aborting:
 *   - dwrite.h (dwrite_copy_text): CreateTextLayout / SetFontFamilyName across
 *     0, 1, 7, 8..13, 14, >65536 lengths + oversized count -> error not abort
 *   - dwrite_fontset.cpp (FontSet::GetFilteredFonts): valid + oversized count
 *   - d2d1_effect.cpp (try_build_input_names + Effect::SetInputCount): normal
 *     growing/shrinking counts + huge count -> E_OUTOFMEMORY, state preserved
 *   - imm.cpp (set_comp): ImmSetCompositionStringW across SSO boundary 8..13
 *     and reused growing/shrinking lengths
 *   - cfb.cpp (cfb::can_alloc): valid docfile round-trip + corrupt huge FAT
 *     ILockBytes -> STG_E_INSUFFICIENTMEMORY/CORRUPT, not abort
 *   - msxml_http.cpp (get_responseXML): SSO boundary 16..29 byte XML bodies
 *   - mshtml_location.cpp / mshtml_style.cpp: SSO boundary 8..13 + reuse
 *   - crypt_cmsg_encode.cpp (bytes_reserve_checked): first empty append + chunks
 *   - webservices_xml.cpp (reader_parse_raw_bytes): RAW encoding round-trip
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <dwrite_3.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
typedef struct ID2D1Image ID2D1Image;
#include <imm.h>
#include <mshtml.h>
#include <msxml6.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

/* =========================================================================
 * 1. dwrite.h (dwrite_copy_text) + dwrite_fontset.cpp (GetFilteredFonts)
 * ========================================================================= */
static const GUID MY_IID_IDWriteFactory  = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID MY_IID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID MY_IID_IDWriteFontSet1 = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };

static void test_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary dwrite.dll");
    if (!dw) return;
    typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &MY_IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_REGULAR,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         16.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (fmt) {
        /* Exercise dwrite_copy_text across SSO boundary (0, 1, 7, 8..13, 14, 15, 64, 70000) */
        static const UINT32 lens[] = { 0, 1, 7, 8, 9, 10, 12, 13, 14, 15, 32, 70000 };
        WCHAR *big = (WCHAR *)malloc(70001 * sizeof(WCHAR));
        CHECK(big != NULL, "malloc 70001 WCHAR");
        if (big) {
            for (UINT32 i = 0; i < 70000; i++) big[i] = (WCHAR)(L'A' + (i % 26));
            big[70000] = 0;
            for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
                IDWriteTextLayout *lay = NULL;
                hr = IDWriteFactory_CreateTextLayout(fac, big, lens[i], fmt, 400.0f, 400.0f, &lay);
                CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout(len=%u) hr=0x%08lx", lens[i], (unsigned long)hr);
                if (lay) {
                    /* Also exercise reused/family string copies across SSO boundary 7..14 */
                    if (lens[i] == 13) {
                        static const WCHAR *fams[] = {
                            L"1234567", L"12345678", L"1234567890", L"1234567890123",
                            L"12345678901234", L"12345678901234567890"
                        };
                        DWRITE_TEXT_RANGE rng = { 0, 13 };
                        for (size_t k = 0; k < sizeof(fams) / sizeof(fams[0]); k++) {
                            hr = IDWriteTextLayout_SetFontFamilyName(lay, fams[k], rng);
                            CHECK(SUCCEEDED(hr), "SetFontFamilyName(k=%zu) hr=0x%08lx", k, (unsigned long)hr);
                        }
                    }
                    IDWriteTextLayout_Release(lay);
                }
            }
            /* On i386, len=0x7fffffffu overflows (n+1)*2 -> E_OUTOFMEMORY without reading big.
             * Also verify NULL text -> E_INVALIDARG on both architectures. */
            {
                IDWriteTextLayout *lay = NULL;
                hr = IDWriteFactory_CreateTextLayout(fac, NULL, 16, fmt, 100.0f, 100.0f, &lay);
                CHECK(hr == E_INVALIDARG && lay == NULL, "CreateTextLayout(NULL,16) hr=0x%08lx", (unsigned long)hr);
                if (sizeof(void *) == 4) {
                    hr = IDWriteFactory_CreateTextLayout(fac, big, 0x7fffffffu, fmt, 100.0f, 100.0f, &lay);
                    CHECK(hr == E_OUTOFMEMORY && lay == NULL, "CreateTextLayout(i386 0x7fffffff) hr=0x%08lx", (unsigned long)hr);
                }
            }
            free(big);
        }
        IDWriteTextFormat_Release(fmt);
    }

    /* IDWriteFontSet1::GetFilteredFonts (slot 15): valid + oversized count */
    void *f3 = NULL;
    hr = IDWriteFactory_QueryInterface(fac, &MY_IID_IDWriteFactory3, &f3);
    CHECK(SUCCEEDED(hr) && f3 != NULL, "QI IDWriteFactory3 hr=0x%08lx", (unsigned long)hr);
    if (f3) {
        typedef HRESULT (WINAPI *pfn_GetSysFontSet)(void *, void **);
        typedef UINT32  (WINAPI *pfn_GetFontCount)(void *);
        typedef HRESULT (WINAPI *pfn_GetFilteredIdx)(void *, const UINT32 *, UINT32, void **);
        void *sys_fs = NULL;
        /* IDWriteFactory3 slot 35 = GetSystemFontSet */
        hr = ((pfn_GetSysFontSet)SLOT(f3, 35))(f3, &sys_fs);
        CHECK(SUCCEEDED(hr) && sys_fs != NULL, "GetSystemFontSet hr=0x%08lx", (unsigned long)hr);
        if (sys_fs) {
            void *fs1 = NULL;
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(sys_fs, 0))(sys_fs, &MY_IID_IDWriteFontSet1, &fs1);
            CHECK(SUCCEEDED(hr) && fs1 != NULL, "QI IDWriteFontSet1 hr=0x%08lx", (unsigned long)hr);
            if (fs1) {
                UINT32 cnt = ((pfn_GetFontCount)SLOT(fs1, 3))(fs1);
                if (cnt > 0) {
                    UINT32 idx = 0;
                    void *sub = NULL;
                    hr = ((pfn_GetFilteredIdx)SLOT(fs1, 15))(fs1, &idx, 1, &sub);
                    CHECK(hr == S_OK && sub != NULL && ((pfn_GetFontCount)SLOT(sub, 3))(sub) == 1,
                          "GetFilteredFonts(1) hr=0x%08lx", (unsigned long)hr);
                    if (sub) ((ULONG (WINAPI *)(void *))SLOT(sub, 2))(sub);

                    /* 0 indices -> empty fontset */
                    sub = NULL;
                    hr = ((pfn_GetFilteredIdx)SLOT(fs1, 15))(fs1, NULL, 0, &sub);
                    CHECK(hr == S_OK && sub != NULL && ((pfn_GetFontCount)SLOT(sub, 3))(sub) == 0,
                          "GetFilteredFonts(0) hr=0x%08lx", (unsigned long)hr);
                    if (sub) ((ULONG (WINAPI *)(void *))SLOT(sub, 2))(sub);

                    /* Oversized count -> E_INVALIDARG or E_OUTOFMEMORY, never abort */
                    sub = (void *)(uintptr_t)0xdead;
                    hr = ((pfn_GetFilteredIdx)SLOT(fs1, 15))(fs1, &idx, 0x40000000u, &sub);
                    CHECK((hr == E_INVALIDARG || hr == E_OUTOFMEMORY) && sub == NULL,
                          "GetFilteredFonts(0x40000000) hr=0x%08lx sub=%p", (unsigned long)hr, sub);
                }
                ((ULONG (WINAPI *)(void *))SLOT(fs1, 2))(fs1);
            }
            ((ULONG (WINAPI *)(void *))SLOT(sys_fs, 2))(sys_fs);
        }
        ((ULONG (WINAPI *)(void *))SLOT(f3, 2))(f3);
    }
    IDWriteFactory_Release(fac);
}

/* =========================================================================
 * 2. d2d1_effect.cpp (try_build_input_names + Effect::SetInputCount)
 * ========================================================================= */
typedef struct Fx Fx;
struct Fx {
    struct {
        HRESULT (WINAPI *QueryInterface)(Fx *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(Fx *);
        ULONG   (WINAPI *Release)(Fx *);
        UINT32  (WINAPI *GetPropertyCount)(Fx *);
        HRESULT (WINAPI *GetPropertyName)(Fx *, UINT32, WCHAR *, UINT32);
        UINT32  (WINAPI *GetPropertyNameLength)(Fx *, UINT32);
        UINT32  (WINAPI *GetType)(Fx *, UINT32);
        UINT32  (WINAPI *GetPropertyIndex)(Fx *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(Fx *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(Fx *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(Fx *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(Fx *, UINT32, UINT32, BYTE *, UINT32);
        UINT32  (WINAPI *GetValueSize)(Fx *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(Fx *, UINT32, Fx **);
        void    (WINAPI *SetInput)(Fx *, UINT32, ID2D1Image *, BOOL);
        HRESULT (WINAPI *SetInputCount)(Fx *, UINT32);
        void    (WINAPI *GetInput)(Fx *, UINT32, ID2D1Image **);
        UINT32  (WINAPI *GetInputCount)(Fx *);
        void    (WINAPI *GetOutput)(Fx *, ID2D1Image **);
    } *v;
};

static void test_d2d1_effect(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    CHECK(hd2d != NULL && hd3d != NULL, "LoadLibrary d2d1/d3d11");
    if (!hd2d || !hd3d) return;

    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pfn_D2D1CreateFactory pD2D = (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    PFN_D3D11_CREATE_DEVICE pD3D = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    CHECK(pD2D != NULL && pD3D != NULL, "GetProcAddress D2D1CreateFactory/D3D11CreateDevice");
    if (!pD2D || !pD3D) return;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pD2D(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dc = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = pD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0,
              D3D11_SDK_VERSION, &d3d, &fl, &d3dc);
    if (FAILED(hr)) {
        hr = pD3D(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0,
                  D3D11_SDK_VERSION, &d3d, &fl, &d3dc);
    }
    CHECK(SUCCEEDED(hr) && d3d != NULL, "D3D11CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (d3d) {
        IDXGIDevice *dxgi = NULL;
        hr = ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi);
        CHECK(SUCCEEDED(hr) && dxgi != NULL, "QI IDXGIDevice hr=0x%08lx", (unsigned long)hr);
        if (dxgi) {
            ID2D1Device *d2d = NULL;
            hr = ID2D1Factory1_CreateDevice(fac, dxgi, &d2d);
            CHECK(SUCCEEDED(hr) && d2d != NULL, "CreateDevice hr=0x%08lx", (unsigned long)hr);
            if (d2d) {
                ID2D1DeviceContext *dc = NULL;
                hr = ID2D1Device_CreateDeviceContext(d2d, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
                if (dc) {
                    Fx *fx = NULL;
                    hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Composite, (ID2D1Effect **)&fx);
                    CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect(Composite) hr=0x%08lx", (unsigned long)hr);
                    if (fx) {
                        /* Normal counts across small/SSO/larger input-name string sizes */
                        static const UINT32 counts[] = { 1, 2, 3, 4, 16, 32, 128, 2 };
                        for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
                            hr = fx->v->SetInputCount(fx, counts[i]);
                            CHECK(hr == S_OK && fx->v->GetInputCount(fx) == counts[i],
                                  "SetInputCount(%u) hr=0x%08lx got=%u",
                                  counts[i], (unsigned long)hr, fx->v->GetInputCount(fx));
                        }
                        /* Huge counts -> E_OUTOFMEMORY, not crash/abort; count preserved */
                        hr = fx->v->SetInputCount(fx, 0x7fffffffu);
                        CHECK(hr == E_OUTOFMEMORY && fx->v->GetInputCount(fx) == 2,
                              "SetInputCount(0x7fffffff) hr=0x%08lx got=%u",
                              (unsigned long)hr, fx->v->GetInputCount(fx));
                        hr = fx->v->SetInputCount(fx, 0x40000000u);
                        CHECK(hr == E_OUTOFMEMORY && fx->v->GetInputCount(fx) == 2,
                              "SetInputCount(0x40000000) hr=0x%08lx got=%u",
                              (unsigned long)hr, fx->v->GetInputCount(fx));
                        fx->v->Release(fx);
                    }
                    IUnknown_Release((IUnknown *)dc);
                }
                IUnknown_Release((IUnknown *)d2d);
            }
            IDXGIDevice_Release(dxgi);
        }
        if (d3dc) ID3D11DeviceContext_Release(d3dc);
        ID3D11Device_Release(d3d);
    }
    ID2D1Factory1_Release(fac);
}

/* =========================================================================
 * 3. imm.cpp (set_comp): ImmSetCompositionStringW across SSO boundary 8..13
 * ========================================================================= */
static void test_imm(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibrary imm32.dll");
    if (!himm) return;
    typedef HIMC (WINAPI *pfn_Create)(void);
    typedef BOOL (WINAPI *pfn_Destroy)(HIMC);
    typedef BOOL (WINAPI *pfn_SetCompW)(HIMC, DWORD, LPCVOID, DWORD, LPCVOID, DWORD);
    typedef LONG (WINAPI *pfn_GetCompW)(HIMC, DWORD, LPVOID, DWORD);
    pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(himm, "ImmCreateContext");
    pfn_Destroy pDestroy = (pfn_Destroy)(void *)GetProcAddress(himm, "ImmDestroyContext");
    pfn_SetCompW pSetW = (pfn_SetCompW)(void *)GetProcAddress(himm, "ImmSetCompositionStringW");
    pfn_GetCompW pGetW = (pfn_GetCompW)(void *)GetProcAddress(himm, "ImmGetCompositionStringW");
    CHECK(pCreate && pDestroy && pSetW && pGetW, "imm32 exports");
    if (!pCreate || !pDestroy || !pSetW || !pGetW) return;

    HIMC c = pCreate();
    CHECK(c != NULL, "ImmCreateContext");
    if (!c) return;

    static const DWORD lens[] = { 1, 7, 8, 9, 10, 12, 13, 14, 15, 32, 128, 11, 8, 7, 0 };
    WCHAR src[130], got[130];
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        DWORD n = lens[i];
        for (DWORD j = 0; j < n; j++) src[j] = (WCHAR)(0x3042 + (j % 40));
        src[n] = 0;
        BOOL ok = pSetW(c, SCS_SETSTR, src, n * sizeof(WCHAR), NULL, 0);
        CHECK(ok == TRUE, "ImmSetCompositionStringW(len=%lu) failed err=%lu",
              (unsigned long)n, (unsigned long)GetLastError());
        memset(got, 0, sizeof(got));
        LONG bytes = pGetW(c, GCS_COMPSTR, got, sizeof(got));
        CHECK(bytes == (LONG)(n * sizeof(WCHAR)) && memcmp(got, src, n * sizeof(WCHAR)) == 0,
              "ImmGetCompositionStringW(len=%lu) bytes=%ld", (unsigned long)n, (long)bytes);
    }
    pDestroy(c);
}

/* =========================================================================
 * 4. cfb.cpp (cfb::can_alloc): valid docfile + corrupt huge FAT ILockBytes
 * ========================================================================= */
typedef struct HugeCfbLockBytes {
    ILockBytes iface;
    LONG refs;
    BYTE hdr[512];
    ULONGLONG fake_size;
} HugeCfbLockBytes;

static HRESULT STDMETHODCALLTYPE hlb_qi(ILockBytes *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ILockBytes)) {
        *out = iface;
        InterlockedIncrement(&((HugeCfbLockBytes *)iface)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hlb_addref(ILockBytes *iface)
{
    return (ULONG)InterlockedIncrement(&((HugeCfbLockBytes *)iface)->refs);
}
static ULONG STDMETHODCALLTYPE hlb_release(ILockBytes *iface)
{
    return (ULONG)InterlockedDecrement(&((HugeCfbLockBytes *)iface)->refs);
}
static HRESULT STDMETHODCALLTYPE hlb_readat(ILockBytes *iface, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    HugeCfbLockBytes *self = (HugeCfbLockBytes *)iface;
    memset(pv, 0, cb);
    if (off.QuadPart < sizeof(self->hdr)) {
        ULONG avail = (ULONG)(sizeof(self->hdr) - off.QuadPart);
        ULONG n = cb < avail ? cb : avail;
        memcpy(pv, self->hdr + off.QuadPart, n);
    }
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hlb_writeat(ILockBytes *iface, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)iface; (void)off; (void)pv; (void)cb; (void)pcbWritten;
    return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE hlb_flush(ILockBytes *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE hlb_setsize(ILockBytes *iface, ULARGE_INTEGER cb) { (void)iface; (void)cb; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE hlb_lock(ILockBytes *iface, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)iface; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE hlb_unlock(ILockBytes *iface, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)iface; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE hlb_stat(ILockBytes *iface, STATSTG *pstat, DWORD flags)
{
    (void)flags;
    HugeCfbLockBytes *self = (HugeCfbLockBytes *)iface;
    memset(pstat, 0, sizeof(*pstat));
    pstat->type = STGTY_LOCKBYTES;
    pstat->cbSize.QuadPart = self->fake_size;
    return S_OK;
}
static ILockBytesVtbl g_hlb_vtbl = {
    hlb_qi, hlb_addref, hlb_release, hlb_readat, hlb_writeat,
    hlb_flush, hlb_setsize, hlb_lock, hlb_unlock, hlb_stat
};

static void test_cfb(void)
{
    /* 4a. Valid docfile round-trip */
    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (lb) {
        IStorage *stg = NULL;
        hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
        if (stg) {
            IStream *stm = NULL;
            hr = IStorage_CreateStream(stg, L"Data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
            if (stm) {
                BYTE payload[2048];
                for (int i = 0; i < 2048; i++) payload[i] = (BYTE)(i * 7 + 3);
                ULONG wr = 0;
                hr = IStream_Write(stm, payload, sizeof(payload), &wr);
                CHECK(hr == S_OK && wr == sizeof(payload), "Stream Write hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
                IStream_Release(stm);
            }
            IStorage_Release(stg);

            /* Reopen and read back */
            stg = NULL;
            hr = StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
            CHECK(hr == S_OK && stg != NULL, "StgOpenStorageOnILockBytes valid hr=0x%08lx", (unsigned long)hr);
            if (stg) {
                IStream *r = NULL;
                hr = IStorage_OpenStream(stg, L"Data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &r);
                CHECK(hr == S_OK && r != NULL, "OpenStream hr=0x%08lx", (unsigned long)hr);
                if (r) {
                    BYTE buf[2048] = { 0 };
                    ULONG rd = 0;
                    hr = IStream_Read(r, buf, sizeof(buf), &rd);
                    CHECK(hr == S_OK && rd == sizeof(buf) && buf[0] == 3 && buf[2047] == (BYTE)(2047 * 7 + 3),
                          "Stream Read hr=0x%08lx rd=%lu", (unsigned long)hr, (unsigned long)rd);
                    IStream_Release(r);
                }
                IStorage_Release(stg);
            }
        }
        ILockBytes_Release(lb);
    }

    /* 4b. Corrupt v4 CFB header claiming massive FAT (exceeds RAM / VA) -> error, never abort */
    HugeCfbLockBytes huge;
    memset(&huge, 0, sizeof(huge));
    huge.iface.lpVtbl = &g_hlb_vtbl;
    huge.refs = 1;
    static const BYTE sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(huge.hdr, sig, 8);
    huge.hdr[0x1A] = 4;     /* major = 4 (4096-byte sectors) */
    huge.hdr[0x1C] = 0xFE; huge.hdr[0x1D] = 0xFF; /* byte order */
    huge.hdr[0x1E] = 12;    /* sector shift = 12 */
    huge.hdr[0x20] = 6;     /* mini sector shift = 6 */
    /* nfat = 0x00400000 (4M FAT sectors -> 16 GiB FAT bytes) */
    huge.hdr[0x2C] = 0x00; huge.hdr[0x2D] = 0x00; huge.hdr[0x2E] = 0x40; huge.hdr[0x2F] = 0x00;
    /* mini_cutoff = 4096 (0x1000) */
    huge.hdr[0x38] = 0x00; huge.hdr[0x39] = 0x10;
    huge.fake_size = 0x800000000ULL; /* 32 GiB sparse claim */

    IStorage *bad_stg = (IStorage *)(uintptr_t)0xdead;
    hr = StgOpenStorageOnILockBytes(&huge.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &bad_stg);
    CHECK(FAILED(hr) && bad_stg == NULL, "StgOpenStorageOnILockBytes huge FAT hr=0x%08lx stg=%p",
          (unsigned long)hr, (void *)bad_stg);
}

/* =========================================================================
 * 5. msxml_http.cpp (get_responseXML): SSO boundary 16..29 byte XML bodies
 * ========================================================================= */
static const char *const g_xml_bodies[] = {
    "<r/>",                                                  /*  4 B (< 15) */
    "<r>12345678</r>",                                       /* 15 B (= SSO) */
    "<r>123456789</r>",                                      /* 16 B (SSO+1) */
    "<r>0123456789abc</r>",                                  /* 20 B (in 16..29) */
    "<r>0123456789abcdefghijkl</r>",                         /* 29 B (upper SSO 2x) */
    "<r>0123456789abcdefghijklm</r>",                        /* 30 B */
    "<r>0123456789abcdefghijklmnopqrstuvwxyz0123456789</r>"  /* 53 B */
};
#define NUM_XML_BODIES ((int)(sizeof(g_xml_bodies) / sizeof(g_xml_bodies[0])))

typedef struct HttpSrvCtx {
    SOCKET listen_fd;
    int port;
} HttpSrvCtx;

static DWORD WINAPI xml_http_server(LPVOID arg)
{
    HttpSrvCtx *ctx = (HttpSrvCtx *)arg;
    for (int i = 0; i < NUM_XML_BODIES; i++) {
        SOCKET c = accept(ctx->listen_fd, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[512];
        int r = recv(c, req, sizeof(req) - 1, 0);
        int idx = i;
        if (r > 0) {
            req[r] = 0;
            char *p = strstr(req, "GET /");
            if (p) {
                int v = atoi(p + 5);
                if (v >= 0 && v < NUM_XML_BODIES) idx = v;
            }
        }
        const char *body = g_xml_bodies[idx];
        int blen = (int)strlen(body);
        char resp[512];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                         blen, body);
        send(c, resp, n, 0);
        closesocket(c);
    }
    return 0;
}

static void test_msxml_http(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "socket");
    if (s == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(s, 8) == 0, "bind+listen");
    int salen = sizeof(sa);
    getsockname(s, (struct sockaddr *)&sa, &salen);
    HttpSrvCtx ctx = { s, (int)ntohs(sa.sin_port) };
    HANDLE th = CreateThread(NULL, 0, xml_http_server, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread xml_http_server");
    if (!th) { closesocket(s); return; }

    VARIANT vf, ve;
    VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE;
    VariantInit(&ve);
    BSTR meth = SysAllocString(L"GET");
    for (int i = 0; i < NUM_XML_BODIES; i++) {
        IXMLHTTPRequest *req = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req);
        CHECK(hr == S_OK && req != NULL, "CoCreateInstance XMLHTTP60(%d) hr=0x%08lx", i, (unsigned long)hr);
        if (!req) continue;
        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%d/%d", ctx.port, i);
        BSTR bu = SysAllocString(url);
        hr = IXMLHTTPRequest_open(req, meth, bu, vf, ve, ve);
        SysFreeString(bu);
        CHECK(hr == S_OK, "XMLHTTP open(%d) hr=0x%08lx", i, (unsigned long)hr);
        hr = IXMLHTTPRequest_send(req, ve);
        CHECK(hr == S_OK, "XMLHTTP send(%d) hr=0x%08lx", i, (unsigned long)hr);
        IDispatch *disp = NULL;
        hr = IXMLHTTPRequest_get_responseXML(req, &disp);
        CHECK(hr == S_OK && disp != NULL, "get_responseXML(%d len=%zu) hr=0x%08lx",
              i, strlen(g_xml_bodies[i]), (unsigned long)hr);
        if (disp) {
            IXMLDOMDocument *doc = NULL;
            hr = IDispatch_QueryInterface(disp, &IID_IXMLDOMDocument, (void **)&doc);
            CHECK(hr == S_OK && doc != NULL, "QI IXMLDOMDocument(%d) hr=0x%08lx", i, (unsigned long)hr);
            if (doc) {
                IXMLDOMElement *root = NULL;
                hr = IXMLDOMDocument_get_documentElement(doc, &root);
                CHECK(hr == S_OK && root != NULL, "get_documentElement(%d) hr=0x%08lx", i, (unsigned long)hr);
                if (root) {
                    BSTR tag = NULL;
                    hr = IXMLDOMElement_get_tagName(root, &tag);
                    CHECK(hr == S_OK && tag != NULL && wcscmp(tag, L"r") == 0,
                          "root tagName(%d) got='%ls'", i, tag ? tag : L"(null)");
                    if (tag) SysFreeString(tag);
                    IXMLDOMElement_Release(root);
                }
                IXMLDOMDocument_Release(doc);
            }
            IDispatch_Release(disp);
        }
        IXMLHTTPRequest_Release(req);
    }
    SysFreeString(meth);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(s);
    WSACleanup();
}

/* =========================================================================
 * 6. mshtml_location.cpp + mshtml_style.cpp: SSO boundary 8..13 + reuse
 * ========================================================================= */
static const GUID MY_CLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const GUID MY_IID_IHTMLDocument2 = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
static const GUID MY_IID_IHTMLStyle     = { 0x3050F25E, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IHTMLLocation  = { 0x163BB1E0, 0x6E00, 0x11CF, { 0x83, 0x7A, 0x48, 0xDC, 0x04, 0xC1, 0x00, 0x00 } };

static const GUID MY_IID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

static HRESULT disp_get_prop(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &MY_IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &MY_IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}

static HRESULT disp_call1_bstr(IDispatch *d, const WCHAR *name, BSTR arg_s, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &MY_IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = arg_s;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    if (out) VariantInit(out);
    return IDispatch_Invoke(d, id, &MY_IID_NULL, 0, DISPATCH_METHOD, &dp, out, NULL, NULL);
}

static void test_mshtml(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 6a. mshtml_style.cpp read_guest_wstr_s across SSO boundary 8..13 and reuse */
    BSTR tag = SysAllocString(L"div");
    VARIANT vel;
    hr = disp_call1_bstr(doc, L"createElement", tag, &vel);
    SysFreeString(tag);
    CHECK(SUCCEEDED(hr) && vel.pdispVal != NULL, "createElement hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vel.pdispVal) {
        VARIANT vst;
        hr = disp_get_prop(vel.pdispVal, L"style", &vst);
        CHECK(SUCCEEDED(hr) && vst.vt == VT_DISPATCH && vst.pdispVal != NULL, "get style hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vst.pdispVal) {
            IHTMLStyle *st = NULL;
            hr = IDispatch_QueryInterface(vst.pdispVal, &MY_IID_IHTMLStyle, (void **)&st);
            CHECK(SUCCEEDED(hr) && st != NULL, "QI IHTMLStyle hr=0x%08lx", (unsigned long)hr);
            if (st) {
                static const struct { const WCHAR *css; const WCHAR *want; } cases[] = {
                    { L"color:red",              L"red"   }, /*  9 chars (in 8..13) */
                    { L"color:blue;",            L"blue"  }, /* 11 chars */
                    { L"color:green;",           L"green" }, /* 12 chars */
                    { L"color: purple;",         L"purple"}, /* 14 chars */
                    { L"margin:0; color:navy;",  L"navy"  }, /* 21 chars */
                    { L"color:tan",              L"tan"   }  /*  9 chars (shrink) */
                };
                for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                    BSTR b = SysAllocString(cases[i].css);
                    hr = IHTMLStyle_put_cssText(st, b);
                    SysFreeString(b);
                    VARIANT vc; VariantInit(&vc);
                    HRESULT hr2 = IHTMLStyle_get_color(st, &vc);
                    CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && vc.vt == VT_BSTR && vc.bstrVal &&
                          _wcsicmp(vc.bstrVal, cases[i].want) == 0,
                          "IHTMLStyle case %zu hr=0x%08lx got='%ls'",
                          i, (unsigned long)hr, (vc.vt == VT_BSTR && vc.bstrVal) ? vc.bstrVal : L"(null)");
                    VariantClear(&vc);
                }
                IHTMLStyle_Release(st);
            }
            VariantClear(&vst);
        }
        VariantClear(&vel);
    }

    /* 6b. mshtml_location.cpp read_guest_wstr_loc across SSO boundary 8..13 and reuse */
    VARIANT vloc;
    hr = disp_get_prop(doc, L"location", &vloc);
    CHECK(SUCCEEDED(hr) && vloc.vt == VT_DISPATCH && vloc.pdispVal != NULL, "get location hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vloc.pdispVal) {
        IHTMLLocation *loc = NULL;
        hr = IDispatch_QueryInterface(vloc.pdispVal, &MY_IID_IHTMLLocation, (void **)&loc);
        CHECK(SUCCEEDED(hr) && loc != NULL, "QI IHTMLLocation hr=0x%08lx", (unsigned long)hr);
        if (loc) {
            static const WCHAR *urls[] = {
                L"http://a/",                      /*  9 chars (in 8..13) */
                L"http://ab.c/",                   /* 12 chars (in 8..13) */
                L"http://example.com/a?x=1#top",   /* 28 chars */
                L"http://b/"                       /*  9 chars */
            };
            for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
                BSTR u = SysAllocString(urls[i]);
                hr = IHTMLLocation_put_href(loc, u);
                SysFreeString(u);
                BSTR got = NULL;
                HRESULT hr2 = IHTMLLocation_get_href(loc, &got);
                CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && got != NULL && wcscmp(got, urls[i]) == 0,
                      "IHTMLLocation case %zu hr=0x%08lx got='%ls'",
                      i, (unsigned long)hr, got ? got : L"(null)");
                if (got) SysFreeString(got);
            }
            IHTMLLocation_Release(loc);
        }
        VariantClear(&vloc);
    }
    IDispatch_Release(doc);
}

/* =========================================================================
 * 7. crypt_cmsg_encode.cpp (bytes_reserve_checked): empty append + growth
 * ========================================================================= */
typedef struct StreamAcc {
    BYTE buf[128];
    DWORD len;
} StreamAcc;

static BOOL WINAPI cmsg_stream_cb(const void *pvArg, BYTE *pbData, DWORD cbData, BOOL fFinal)
{
    (void)fFinal;
    StreamAcc *acc = (StreamAcc *)pvArg;
    if (cbData && acc->len + cbData <= sizeof(acc->buf)) {
        memcpy(acc->buf + acc->len, pbData, cbData);
        acc->len += cbData;
    }
    return TRUE;
}

static void test_crypt_cmsg(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary crypt32.dll");
    if (!hc) return;
    typedef HCRYPTMSG (WINAPI *pfn_OpenEnc)(DWORD, DWORD, DWORD, const void *, LPSTR, PCMSG_STREAM_INFO);
    typedef HCRYPTMSG (WINAPI *pfn_OpenDec)(DWORD, DWORD, DWORD, HCRYPTPROV_LEGACY, PCERT_INFO, PCMSG_STREAM_INFO);
    typedef BOOL (WINAPI *pfn_Update)(HCRYPTMSG, const BYTE *, DWORD, BOOL);
    typedef BOOL (WINAPI *pfn_GetParam)(HCRYPTMSG, DWORD, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *pfn_Close)(HCRYPTMSG);
    pfn_OpenEnc pOpen = (pfn_OpenEnc)(void *)GetProcAddress(hc, "CryptMsgOpenToEncode");
    pfn_OpenDec pDec = (pfn_OpenDec)(void *)GetProcAddress(hc, "CryptMsgOpenToDecode");
    pfn_Update pUpd = (pfn_Update)(void *)GetProcAddress(hc, "CryptMsgUpdate");
    pfn_GetParam pGet = (pfn_GetParam)(void *)GetProcAddress(hc, "CryptMsgGetParam");
    pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(hc, "CryptMsgClose");
    CHECK(pOpen && pDec && pUpd && pGet && pClose, "crypt32 cmsg exports");
    if (!pOpen || !pDec || !pUpd || !pGet || !pClose) return;

    /* Encode CMSG_DATA (exercises bytes_assign_checked) */
    HCRYPTMSG h = pOpen(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECK(h != NULL, "CryptMsgOpenToEncode");
    if (!h) return;

    const BYTE payload[] = "Hello-First-Chunk-Second-Chunk-Payload";
    CHECK(pUpd(h, payload, (DWORD)(sizeof(payload) - 1), TRUE) == TRUE, "CryptMsgUpdate encode");
    DWORD cb = 0;
    CHECK(pGet(h, CMSG_CONTENT_PARAM, 0, NULL, &cb) == TRUE && cb > 4, "CryptMsgGetParam size=%lu", (unsigned long)cb);
    if (cb > 4) {
        BYTE *der = (BYTE *)malloc(cb);
        CHECK(der != NULL && pGet(h, CMSG_CONTENT_PARAM, 0, der, &cb) == TRUE, "CryptMsgGetParam data");
        if (der) {
            /* Streamed decode in 2 chunks: chunk 1 hits bytes_append_checked(cap==0, grow==true),
             * chunk 2 hits bytes_append_checked(cap>0, grow==true). */
            StreamAcc acc;
            memset(&acc, 0, sizeof(acc));
            CMSG_STREAM_INFO si;
            si.cbContent = CMSG_INDEFINITE_LENGTH;
            si.pfnStreamOutput = cmsg_stream_cb;
            si.pvArg = &acc;
            HCRYPTMSG hd = pDec(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, &si);
            CHECK(hd != NULL, "CryptMsgOpenToDecode(streamed)");
            if (hd) {
                DWORD half = cb / 2;
                CHECK(pUpd(hd, der, half, FALSE) == TRUE, "CryptMsgUpdate decode chunk 1");
                CHECK(pUpd(hd, der + half, cb - half, TRUE) == TRUE, "CryptMsgUpdate decode chunk 2 final");
                CHECK(acc.len == sizeof(payload) - 1 && memcmp(acc.buf, payload, acc.len) == 0,
                      "CryptMsg streamed decode len=%lu", (unsigned long)acc.len);
                pClose(hd);
            }
            free(der);
        }
    }
    pClose(h);
}

/* =========================================================================
 * 8. webservices_xml.cpp (reader_parse_raw_bytes): RAW encoding round-trip
 * ========================================================================= */
static void test_webservices_raw(void)
{
    HMODULE hw = LoadLibraryA("webservices.dll");
    CHECK(hw != NULL, "LoadLibrary webservices.dll");
    if (!hw) return;
    typedef HRESULT (WINAPI *pfn_CreateReader)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pfn_SetInput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *pfn_ReadStart)(void *, void *);
    typedef HRESULT (WINAPI *pfn_ReadBytes)(void *, void *, ULONG, ULONG *, void *);
    typedef void    (WINAPI *pfn_FreeReader)(void *);
    pfn_CreateReader pCr = (pfn_CreateReader)(void *)GetProcAddress(hw, "WsCreateReader");
    pfn_SetInput pSet = (pfn_SetInput)(void *)GetProcAddress(hw, "WsSetInput");
    pfn_ReadStart pStart = (pfn_ReadStart)(void *)GetProcAddress(hw, "WsReadStartElement");
    pfn_ReadBytes pBytes = (pfn_ReadBytes)(void *)GetProcAddress(hw, "WsReadBytes");
    pfn_FreeReader pFree = (pfn_FreeReader)(void *)GetProcAddress(hw, "WsFreeReader");
    CHECK(pCr && pSet && pStart && pBytes && pFree, "webservices exports");
    if (!pCr || !pSet || !pStart || !pBytes || !pFree) return;

    void *rdr = NULL;
    HRESULT hr = pCr(NULL, 0, &rdr, NULL);
    CHECK(hr == S_OK && rdr != NULL, "WsCreateReader hr=0x%08lx", (unsigned long)hr);
    if (!rdr) return;

    BYTE raw_in[64];
    for (int i = 0; i < 64; i++) raw_in[i] = (BYTE)(0xA0 ^ i);
    struct { uint32_t encodingType; } enc = { 4 /* WS_XML_READER_ENCODING_TYPE_RAW */ };
    struct { uint32_t inputType; void *encodedData; ULONG encodedDataSize; } inp = {
        1 /* WS_XML_READER_INPUT_TYPE_BUFFER */, raw_in, sizeof(raw_in)
    };
    hr = pSet(rdr, &enc, &inp, NULL, 0, NULL);
    CHECK(hr == S_OK, "WsSetInput(RAW) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        hr = pStart(rdr, NULL);
        CHECK(hr == S_OK, "WsReadStartElement(RAW) hr=0x%08lx", (unsigned long)hr);
        BYTE out[64] = { 0 };
        ULONG got = 0;
        hr = pBytes(rdr, out, sizeof(out), &got, NULL);
        CHECK(hr == S_OK && got == sizeof(raw_in) && memcmp(out, raw_in, sizeof(raw_in)) == 0,
              "WsReadBytes(RAW) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
    }
    pFree(rdr);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dwrite();
    test_d2d1_effect();
    test_imm();
    test_cfb();
    test_msxml_http();
    test_mshtml();
    test_crypt_cmsg();
    test_webservices_raw();

    CoUninitialize();
    printf("test_sib_elided_malloc_p1_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_SIB_ELIDED_MALLOC_P1_1440 OK\n");
        return 0;
    }
    return 1;
}
