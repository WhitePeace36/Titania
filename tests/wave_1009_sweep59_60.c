/* Wave 1009: Windows 11 26100 parity for Sweep Packs 59 and 60 (tools/win_probe/sweep{59,60}_oracle.c).
 * Every expectation below is a live Win11 26100 observation (x64 and x86) or follows from the model that
 * reproduces the sweep rows of its domain:
 *   - ws2_io: WSAPoll on INVALID_SOCKET alone is SOCKET_ERROR / WSAENOTSOCK with revents POLLNVAL.
 *   - oleaut_var: SafeArrayGetElement of a never-set BSTR cell is an empty BSTR, not NULL.
 *   - wmi_q: a class object (GetObject of a class name) has VT_NULL values, flavor LOCAL for the class's own
 *     properties and PROPAGATED for its CIM superclasses'; Win32_Process has HandleCount (uint32);
 *     __SUPERCLASS / InheritsFrom follow the CIM derivation; GetObject with a key the class does not have is
 *     WBEM_E_INVALID_OBJECT_PATH, with an unknown namespace WBEM_E_INVALID_NAMESPACE; ExecQuery with a WHERE
 *     on a real but unmodelled property (WorkingSetSize) still succeeds.
 *   - dwrite_lay: HitTestPoint past a line's hard break hits the break, not trailing, length 1 (CR of CRLF
 *     too); HitTestTextRange of an empty range is one caret metric of length 0.
 *   - wic_codec: NearestNeighbor takes source pixel ceil((x + 1) * sw / dw) - 1; colour -> 8bppGray is
 *     Rec.709 Y of the linearised colour, sRGB-encoded and rounded; a BMP whose header size is no known
 *     BITMAPINFOHEADER version is WINCODEC_ERR_UNKNOWNIMAGEFORMAT.
 *   - mf_pipe: IMFMediaType::IsEqual sets FORMAT_DATA when one type's items are a subset of the other's.
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wincodec.h>
#include <dwrite.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ ws2_io */
static void test_wsapoll(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) { CHECK(0, "WSAStartup"); return; }
    WSAPOLLFD pf = { INVALID_SOCKET, POLLRDNORM | POLLWRNORM, 0 };
    WSASetLastError(0);
    int r = WSAPoll(&pf, 1, 0);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK && pf.revents == POLLNVAL,
          "WSAPoll(INVALID_SOCKET) r=%d err=%d revents=%x", r, WSAGetLastError(), pf.revents);
    WSACleanup();
}

/* ------------------------------------------------------------------ oleaut_var */
static void test_safearray_bstr(void)
{
    SAFEARRAY *sa = SafeArrayCreateVector(VT_BSTR, 0, 2);
    CHECK(sa != NULL, "SafeArrayCreateVector");
    if (!sa) return;
    LONG i = 1;
    BSTR b = (BSTR)(ULONG_PTR)1;
    HRESULT hr = SafeArrayGetElement(sa, &i, &b);
    CHECK(hr == S_OK && b && SysStringByteLen(b) == 0 && b[0] == 0, "GetElement(NULL cell) hr=%08lx b=%p", (unsigned long)hr, (void *)b);
    if (hr == S_OK && b != (BSTR)(ULONG_PTR)1) SysFreeString(b);
    i = 2;
    CHECK(SafeArrayGetElement(sa, &i, &b) == DISP_E_BADINDEX, "GetElement out of range");
    CHECK(SafeArrayGetElement(NULL, &i, &b) == E_INVALIDARG, "GetElement(NULL)");
    SafeArrayDestroy(sa);
}

/* ------------------------------------------------------------------ wmi_q */
static IWbemClassObject *wmi_get(IWbemServices *svc, const WCHAR *path, HRESULT *phr)
{
    BSTR p = SysAllocString(path);
    IWbemClassObject *o = NULL;
    *phr = IWbemServices_GetObject(svc, p, 0, NULL, &o, NULL);
    SysFreeString(p);
    return o;
}
static void test_wmi(void)
{
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "WbemLocator hr=%08lx", (unsigned long)hr);
    if (!loc) return;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "ConnectServer hr=%08lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    IWbemClassObject *cls = wmi_get(svc, L"Win32_Process", &hr);
    CHECK(hr == S_OK && cls, "GetObject(Win32_Process) hr=%08lx", (unsigned long)hr);
    if (cls) {
        VARIANT v; CIMTYPE ct = -1; LONG fl = -1;
        VariantInit(&v);
        hr = IWbemClassObject_Get(cls, L"ProcessId", 0, &v, &ct, &fl);
        CHECK(hr == S_OK && v.vt == VT_NULL && ct == CIM_UINT32 && fl == WBEM_FLAVOR_ORIGIN_LOCAL,
              "class ProcessId hr=%08lx vt=%u ct=%ld fl=%lx", (unsigned long)hr, v.vt, (long)ct, (unsigned long)fl);
        VariantClear(&v);
        hr = IWbemClassObject_Get(cls, L"Name", 0, &v, &ct, &fl);
        CHECK(hr == S_OK && v.vt == VT_NULL && ct == CIM_STRING && fl == WBEM_FLAVOR_ORIGIN_PROPAGATED,
              "class Name hr=%08lx vt=%u ct=%ld fl=%lx", (unsigned long)hr, v.vt, (long)ct, (unsigned long)fl);
        VariantClear(&v);
        hr = IWbemClassObject_Get(cls, L"HandleCount", 0, &v, &ct, &fl);
        CHECK(hr == S_OK && v.vt == VT_NULL && ct == CIM_UINT32 && fl == WBEM_FLAVOR_ORIGIN_LOCAL,
              "class HandleCount hr=%08lx ct=%ld fl=%lx", (unsigned long)hr, (long)ct, (unsigned long)fl);
        VariantClear(&v);
        CHECK(IWbemClassObject_Get(cls, L"NoSuchProperty59", 0, &v, &ct, &fl) == WBEM_E_NOT_FOUND, "missing property");
        CHECK(IWbemClassObject_Get(cls, NULL, 0, &v, &ct, &fl) == WBEM_E_INVALID_PARAMETER, "NULL name");

        SAFEARRAY *names = NULL;
        hr = IWbemClassObject_GetNames(cls, NULL, WBEM_FLAG_NONSYSTEM_ONLY, NULL, &names);
        int has_hc = 0;
        if (hr == S_OK && names) {
            LONG lb = 0, ub = -1;
            SafeArrayGetLBound(names, 1, &lb); SafeArrayGetUBound(names, 1, &ub);
            for (LONG i = lb; i <= ub; i++) {
                BSTR nm = NULL;
                if (SafeArrayGetElement(names, &i, &nm) == S_OK && nm) { if (!lstrcmpiW(nm, L"HandleCount")) has_hc = 1; SysFreeString(nm); }
            }
            SafeArrayDestroy(names);
        }
        CHECK(hr == S_OK && has_hc, "GetNames has HandleCount hr=%08lx", (unsigned long)hr);

        hr = IWbemClassObject_Get(cls, L"__SUPERCLASS", 0, &v, NULL, NULL);
        CHECK(hr == S_OK && v.vt == VT_BSTR && !lstrcmpW(v.bstrVal, L"CIM_Process"), "__SUPERCLASS hr=%08lx", (unsigned long)hr);
        VariantClear(&v);
        hr = IWbemClassObject_Get(cls, L"__DYNASTY", 0, &v, NULL, NULL);
        CHECK(hr == S_OK && v.vt == VT_BSTR && !lstrcmpW(v.bstrVal, L"CIM_ManagedSystemElement"), "__DYNASTY hr=%08lx", (unsigned long)hr);
        VariantClear(&v);
        hr = IWbemClassObject_Get(cls, L"__DERIVATION", 0, &v, NULL, NULL);
        LONG ub = -1;
        if (hr == S_OK && v.vt == (VT_ARRAY | VT_BSTR)) SafeArrayGetUBound(v.parray, 1, &ub);
        CHECK(hr == S_OK && ub == 2, "__DERIVATION hr=%08lx ub=%ld", (unsigned long)hr, (long)ub);
        VariantClear(&v);
        CHECK(IWbemClassObject_InheritsFrom(cls, L"CIM_Process") == S_OK, "InheritsFrom(CIM_Process)");
        CHECK(IWbemClassObject_InheritsFrom(cls, L"CIM_ManagedSystemElement") == S_OK, "InheritsFrom(root)");
        CHECK(IWbemClassObject_InheritsFrom(cls, L"CIM_Processor") == WBEM_S_FALSE, "InheritsFrom(CIM_Processor)");
        CHECK(IWbemClassObject_InheritsFrom(cls, NULL) == WBEM_E_INVALID_PARAMETER, "InheritsFrom(NULL)");
        IWbemClassObject_Release(cls);
    }
    /* the class's own properties are local, CIM ones propagated (Win32_Processor.Architecture / Name) */
    cls = wmi_get(svc, L"Win32_Processor", &hr);
    if (cls) {
        VARIANT v; LONG fl = -1;
        VariantInit(&v);
        CHECK(IWbemClassObject_Get(cls, L"Architecture", 0, &v, NULL, &fl) == S_OK && fl == WBEM_FLAVOR_ORIGIN_LOCAL && v.vt == VT_NULL, "Architecture fl=%lx", (unsigned long)fl);
        VariantClear(&v);
        CHECK(IWbemClassObject_InheritsFrom(cls, L"CIM_Processor") == S_OK, "Processor InheritsFrom(CIM_Processor)");
        IWbemClassObject_Release(cls);
    }

    IWbemClassObject *o = wmi_get(svc, L"Win32_Process.NoKey=\"1\"", &hr);
    CHECK(hr == (HRESULT)0x8004103A && !o, "unknown key hr=%08lx", (unsigned long)hr);
    if (o) IWbemClassObject_Release(o);
    o = wmi_get(svc, L"\\\\.\\ROOT\\NOSUCHNS:Win32_Process", &hr);
    CHECK(hr == WBEM_E_INVALID_NAMESPACE && !o, "unknown namespace hr=%08lx", (unsigned long)hr);
    if (o) IWbemClassObject_Release(o);
    o = wmi_get(svc, L"\\\\.\\root\\cimv2:Win32_Process", &hr);
    CHECK(hr == S_OK && o, "full class path hr=%08lx", (unsigned long)hr);
    if (o) IWbemClassObject_Release(o);

    BSTR wql = SysAllocString(L"WQL");
    /* a WHERE on a real (CIM_Process) property must not fail the query */
    BSTR q = SysAllocString(L"SELECT * FROM Win32_Process WHERE WorkingSetSize > 0");
    IEnumWbemClassObject *en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    CHECK(hr == S_OK && en, "WHERE WorkingSetSize hr=%08lx", (unsigned long)hr);
    if (en) IEnumWbemClassObject_Release(en);
    SysFreeString(q);
    WCHAR qs[128];
    wsprintfW(qs, L"SELECT Name,ProcessId,HandleCount FROM Win32_Process WHERE ProcessId = %lu", GetCurrentProcessId());
    q = SysAllocString(qs);
    en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    CHECK(hr == S_OK && en, "own process query hr=%08lx", (unsigned long)hr);
    if (en) {
        IWbemClassObject *inst = NULL;
        ULONG got = 0;
        hr = IEnumWbemClassObject_Next(en, 10000, 1, &inst, &got);
        CHECK(hr == S_OK && got == 1 && inst, "Next hr=%08lx", (unsigned long)hr);
        if (inst) {
            VARIANT v; CIMTYPE ct = -1;
            VariantInit(&v);
            hr = IWbemClassObject_Get(inst, L"HandleCount", 0, &v, &ct, NULL);
            CHECK(hr == S_OK && ct == CIM_UINT32 && v.vt == VT_I4 && v.lVal > 0, "instance HandleCount hr=%08lx ct=%ld vt=%u", (unsigned long)hr, (long)ct, v.vt);
            VariantClear(&v);
            IWbemClassObject_Release(inst);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q);
    SysFreeString(wql);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ------------------------------------------------------------------ dwrite_lay */
static const IID k_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static IDWriteTextLayout *dw_layout(IDWriteFactory *f, IDWriteTextFormat *tf, const WCHAR *s)
{
    IDWriteTextLayout *l = NULL;
    IDWriteFactory_CreateTextLayout(f, s, (UINT32)wcslen(s), tf, 300.0f, 100.0f, &l);
    if (l) IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_NO_WRAP);
    return l;
}
static void test_dwrite(void)
{
    IDWriteFactory *f = NULL;
    IDWriteTextFormat *tf = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &k_IID_IDWriteFactory, (IUnknown **)&f);
    CHECK(hr == S_OK && f, "DWriteCreateFactory hr=%08lx", (unsigned long)hr);
    if (!f) return;
    IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                    DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &tf);
    CHECK(tf != NULL, "CreateTextFormat");
    if (!tf) { IDWriteFactory_Release(f); return; }
    static const struct { const WCHAR *s; UINT32 pos; } hard[] = { { L"a\nb\nc", 1 }, { L"line1\r\nline2", 5 } };
    for (int i = 0; i < 2; i++) {
        IDWriteTextLayout *l = dw_layout(f, tf, hard[i].s);
        CHECK(l != NULL, "layout %d", i);
        if (!l) continue;
        BOOL tr = 9, in = 9;
        DWRITE_HIT_TEST_METRICS m;
        memset(&m, 0, sizeof(m));
        hr = IDWriteTextLayout_HitTestPoint(l, 100000.0f, 1.0f, &tr, &in, &m);
        CHECK(hr == S_OK && m.textPosition == hard[i].pos && !tr && !in && m.length == 1,
              "past hard break %d: pos=%u tr=%d in=%d len=%u", i, m.textPosition, tr, in, m.length);
        IDWriteTextLayout_Release(l);
    }
    IDWriteTextLayout *l = dw_layout(f, tf, L"Hello world");
    if (l) {   /* the last line has no break: past its end stays a trailing hit */
        BOOL tr = 9, in = 9;
        DWRITE_HIT_TEST_METRICS m;
        hr = IDWriteTextLayout_HitTestPoint(l, 100000.0f, 1.0f, &tr, &in, &m);
        CHECK(hr == S_OK && m.textPosition == 10 && tr && !in && m.length == 1, "past text end pos=%u tr=%d", m.textPosition, tr);
        IDWriteTextLayout_Release(l);
    }
    l = dw_layout(f, tf, L"The quick brown fox jumps over the lazy dog");
    if (l) {
        DWRITE_HIT_TEST_METRICS m[8];
        UINT32 cnt = 0;
        memset(m, 0xcc, sizeof(m));
        hr = IDWriteTextLayout_HitTestTextRange(l, 8, 0, 0.0f, 0.0f, m, 8, &cnt);
        CHECK(hr == S_OK && cnt == 1 && m[0].textPosition == 8 && m[0].length == 0 && m[0].width == 0.0f,
              "empty range hr=%08lx cnt=%u pos=%u len=%u", (unsigned long)hr, cnt, m[0].textPosition, m[0].length);
        CHECK(IDWriteTextLayout_HitTestTextRange(l, 8, 0, 0.0f, 0.0f, NULL, 0, &cnt) == E_NOT_SUFFICIENT_BUFFER && cnt == 1, "empty range, no buffer");
        CHECK(IDWriteTextLayout_HitTestTextRange(l, 8, 0, 0.0f, 0.0f, m, 8, NULL) == E_INVALIDARG, "NULL count");
        IDWriteTextLayout_Release(l);
    }
    IDWriteTextFormat_Release(tf);
    IDWriteFactory_Release(f);
}

/* ------------------------------------------------------------------ wic_codec */
static IWICBitmap *wic_bgra(IWICImagingFactory *fac, UINT w, UINT h, BYTE *px)
{
    IWICBitmap *b = NULL;
    IWICImagingFactory_CreateBitmapFromMemory(fac, w, h, &GUID_WICPixelFormat32bppBGRA, w * 4, w * h * 4, px, &b);
    return b;
}
static void test_wic(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "WICImagingFactory hr=%08lx", (unsigned long)hr);
    if (!fac) return;

    /* NearestNeighbor: 10 -> 4 takes 2,4,7,9; 7 -> 5 takes 1,2,4,5,6 */
    static const struct { UINT sw, dw; BYTE want[5]; } nn[] = { { 10, 4, { 2, 4, 7, 9 } }, { 7, 5, { 1, 2, 4, 5, 6 } } };
    for (int t = 0; t < 2; t++) {
        BYTE px[40], out[20];
        for (UINT i = 0; i < nn[t].sw; i++) { px[4 * i] = px[4 * i + 1] = px[4 * i + 2] = (BYTE)i; px[4 * i + 3] = 255; }
        IWICBitmap *src = wic_bgra(fac, nn[t].sw, 1, px);
        IWICBitmapScaler *sc = NULL;
        CHECK(src && IWICImagingFactory_CreateBitmapScaler(fac, &sc) == S_OK && sc, "scaler %d", t);
        if (src && sc) {
            hr = IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)src, nn[t].dw, 1, WICBitmapInterpolationModeNearestNeighbor);
            memset(out, 0xee, sizeof(out));
            if (hr == S_OK) hr = IWICBitmapScaler_CopyPixels(sc, NULL, nn[t].dw * 4, nn[t].dw * 4, out);
            int ok = hr == S_OK;
            for (UINT x = 0; x < nn[t].dw; x++) if (out[4 * x] != nn[t].want[x]) ok = 0;
            CHECK(ok, "NN %u->%u hr=%08lx got %u,%u,%u,%u", nn[t].sw, nn[t].dw, (unsigned long)hr, out[0], out[4], out[8], out[12]);
        }
        if (sc) IWICBitmapScaler_Release(sc);
        if (src) IWICBitmap_Release(src);
    }

    /* colour -> 8bppGray (B,G,R): pure red, and Win11-observed mixed colours */
    BYTE px[5 * 4] = { 0, 0, 255, 255,   53, 65, 138, 255,   42, 142, 181, 255,   139, 64, 118, 255,   110, 204, 76, 255 };
    static const BYTE want_gray[5] = { 127, 87, 147, 86, 180 };
    IWICBitmap *src = wic_bgra(fac, 5, 1, px);
    IWICFormatConverter *cv = NULL;
    CHECK(src && IWICImagingFactory_CreateFormatConverter(fac, &cv) == S_OK && cv, "converter");
    if (src && cv) {
        BYTE g[8];
        memset(g, 0, sizeof(g));
        hr = IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)src, &GUID_WICPixelFormat8bppGray, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        if (hr == S_OK) hr = IWICFormatConverter_CopyPixels(cv, NULL, 8, 8, g);
        CHECK(hr == S_OK && !memcmp(g, want_gray, 5), "gray hr=%08lx got %u,%u,%u,%u,%u", (unsigned long)hr, g[0], g[1], g[2], g[3], g[4]);
    }
    if (cv) IWICFormatConverter_Release(cv);
    if (src) IWICBitmap_Release(src);

    /* "BM" with an impossible header size: no decoder recognises it */
    BYTE bmp[40];
    memset(bmp, 0x5a, sizeof(bmp));
    bmp[0] = 'B'; bmp[1] = 'M';
    bmp[14] = 0x85; bmp[15] = 0x0f; bmp[16] = 0x1e; bmp[17] = 0x9e;
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "stream");
    if (stm) {
        LARGE_INTEGER zero; zero.QuadPart = 0;
        IWICBitmapDecoder *dec = (IWICBitmapDecoder *)(ULONG_PTR)1;
        IStream_Write(stm, bmp, sizeof(bmp), NULL);
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
        CHECK(hr == WINCODEC_ERR_UNKNOWNIMAGEFORMAT && !dec, "garbage BMP hr=%08lx", (unsigned long)hr);
        if (hr == S_OK && dec) IWICBitmapDecoder_Release(dec);
        IStream_Release(stm);
    }
    IWICImagingFactory_Release(fac);
}

/* ------------------------------------------------------------------ mf_pipe */
static const GUID k_MT_MAJOR = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID k_MF_AUDIO = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static void test_mf(void)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *create_t)(IMFMediaType **);
    typedef HRESULT (WINAPI *wfx_t)(IMFMediaType *, const WAVEFORMATEX *, UINT32);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    startup_t pStart = h ? (startup_t)(void *)GetProcAddress(h, "MFStartup") : NULL;
    create_t pCreate = h ? (create_t)(void *)GetProcAddress(h, "MFCreateMediaType") : NULL;
    wfx_t pWfx = h ? (wfx_t)(void *)GetProcAddress(h, "MFInitMediaTypeFromWaveFormatEx") : NULL;
    shutdown_t pStop = h ? (shutdown_t)(void *)GetProcAddress(h, "MFShutdown") : NULL;
    CHECK(pStart && pCreate && pWfx && pStop, "mfplat exports");
    if (!pStart || !pCreate || !pWfx || !pStop) return;
    pStart(0x20070 /* MF_VERSION */, 0);
    IMFMediaType *mt = NULL, *mt2 = NULL;
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    CHECK(pCreate(&mt) == S_OK && pCreate(&mt2) == S_OK && mt && mt2, "MFCreateMediaType");
    if (mt && mt2) {
        CHECK(pWfx(mt, &w, sizeof(w)) == S_OK, "MFInitMediaTypeFromWaveFormatEx");
        IMFMediaType_SetGUID(mt2, &k_MT_MAJOR, &k_MF_AUDIO);
        DWORD fl = 0;
        HRESULT hr = IMFMediaType_IsEqual(mt, mt2, &fl);
        CHECK(hr == S_FALSE && fl == (MF_MEDIATYPE_EQUAL_MAJOR_TYPES | MF_MEDIATYPE_EQUAL_FORMAT_DATA | MF_MEDIATYPE_EQUAL_FORMAT_USER_DATA),
              "IsEqual(full, major only) hr=%08lx flags=%lx", (unsigned long)hr, (unsigned long)fl);
        WAVEFORMATEX w2 = w;
        w2.nChannels = 1; w2.nBlockAlign = 2; w2.nAvgBytesPerSec = 96000;
        pWfx(mt2, &w2, sizeof(w2));
        hr = IMFMediaType_IsEqual(mt, mt2, &fl);
        CHECK(hr == S_FALSE && !(fl & MF_MEDIATYPE_EQUAL_FORMAT_DATA) && (fl & MF_MEDIATYPE_EQUAL_FORMAT_TYPES),
              "IsEqual(other channels) hr=%08lx flags=%lx", (unsigned long)hr, (unsigned long)fl);
        CHECK(IMFMediaType_IsEqual(mt, NULL, &fl) == E_POINTER, "IsEqual(NULL)");
    }
    if (mt2) IMFMediaType_Release(mt2);
    if (mt) IMFMediaType_Release(mt);
    pStop();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    test_wsapoll();
    test_safearray_bstr();
    test_wmi();
    test_dwrite();
    test_wic();
    test_mf();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1009 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1009 OK\n");
    return 0;
}
