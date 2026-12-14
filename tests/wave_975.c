/*
 * Wave 975: Deep Audit #8 Workstream C + review polish.
 *   1. quartz PullSplitter (WAVE Parser) IMediaSeeking: ConvertTimeFormat / SetPositions reject unreadable
 *      GUIDs and unreadable / read-only LONGLONGs with E_POINTER; concurrent Pause/Stop vs SetPositions
 *      leaves no zombie stream thread behind (no UAF on Disconnect).
 *   2. Direct2D: a 1-stop gradient collection whose sole stop is NaN renders (no OOB ramp read).
 *   3. WinHTTP smoke: started-state queries on an unsent request.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <dshow.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <winhttp.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { g_checks++; if (!(cond)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

DEFINE_GUID(T_CLSID_WAVEParser,   0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);
DEFINE_GUID(T_CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);

static void *g_noaccess, *g_readonly;

/* ================================================================== 1. PullSplitter seeking */
typedef struct { IMediaSeeking *ms; volatile LONG stop; LONG calls; } SeekRace;

static DWORD WINAPI seek_race_proc(void *arg)
{
    SeekRace *r = (SeekRace *)arg;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        LONGLONG cur = 0;
        IMediaSeeking_SetPositions(r->ms, &cur, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
        r->calls++;
    }
    return 0;
}

static IPin *find_pin(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *e = NULL;
    IPin *p = NULL, *hit = NULL;
    if (IBaseFilter_EnumPins(f, &e) != S_OK) return NULL;
    while (!hit && IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d;
        if (IPin_QueryDirection(p, &d) == S_OK && d == want) hit = p;
        else IPin_Release(p);
    }
    IEnumPins_Release(e);
    return hit;
}

static void test_pull_splitter(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w975", 0, path);
    /* 2 s of 44.1 kHz 16-bit mono silence */
    DWORD data_len = 44100 * 2 * 2;
    BYTE hdr[44] = { 'R','I','F','F', 0,0,0,0, 'W','A','V','E', 'f','m','t',' ', 16,0,0,0, 1,0, 1,0,
                     0x44,0xac,0,0, 0x88,0x58,1,0, 2,0, 16,0, 'd','a','t','a', 0,0,0,0 };
    *(DWORD *)(hdr + 4) = 36 + data_len;
    *(DWORD *)(hdr + 40) = data_len;
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFile wav");
    if (fh == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    BYTE *zero = (BYTE *)calloc(1, data_len);
    WriteFile(fh, hdr, sizeof hdr, &wr, NULL);
    WriteFile(fh, zero, data_len, &wr, NULL);
    CloseHandle(fh);
    free(zero);

    IGraphBuilder *g = NULL;
    IBaseFilter *src = NULL, *wp = NULL, *nr = NULL;
    IPin *sout = NULL, *win = NULL, *wout = NULL, *nin = NULL;
    IMediaSeeking *ms = NULL;
    IMediaControl *mc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g, "FilterGraph hr=%#lx", (unsigned long)hr);
    if (!g) goto out;
    CHECK(IGraphBuilder_AddSourceFilter(g, path, L"src", &src) == S_OK && src, "AddSourceFilter");
    CoCreateInstance(&T_CLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&wp);
    CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr);
    CHECK(wp && nr, "WAVEParser %p NullRenderer %p", (void *)wp, (void *)nr);
    if (!src || !wp || !nr) goto out;
    IGraphBuilder_AddFilter(g, wp, L"wp");
    IGraphBuilder_AddFilter(g, nr, L"nr");
    sout = find_pin(src, PINDIR_OUTPUT);
    win = find_pin(wp, PINDIR_INPUT);
    nin = find_pin(nr, PINDIR_INPUT);
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Stream;
    mt.subtype = MEDIASUBTYPE_WAVE;
    hr = sout && win ? IGraphBuilder_ConnectDirect(g, sout, win, &mt) : E_FAIL;
    CHECK(hr == S_OK, "src -> WAVEParser hr=%#lx", (unsigned long)hr);
    wout = find_pin(wp, PINDIR_OUTPUT);
    hr = wout && nin ? IGraphBuilder_ConnectDirect(g, wout, nin, NULL) : E_FAIL;
    CHECK(hr == S_OK, "WAVEParser -> NullRenderer hr=%#lx", (unsigned long)hr);
    if (!wout || IPin_QueryInterface(wout, &IID_IMediaSeeking, (void **)&ms) != S_OK) { CHECK(0, "IMediaSeeking"); goto out; }

    /* bad pointers: E_POINTER, never a fault */
    LONGLONG t = 0, cur = 0;
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, (const GUID *)g_noaccess, 0, NULL) == E_POINTER, "Convert bad tf");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, NULL, 0, (const GUID *)g_noaccess) == E_POINTER, "Convert bad sf");
    CHECK(IMediaSeeking_ConvertTimeFormat(ms, &t, &TIME_FORMAT_MEDIA_TIME, 5, NULL) == S_OK && t == 5, "Convert ok");
    CHECK(IMediaSeeking_SetPositions(ms, (LONGLONG *)g_noaccess, AM_SEEKING_AbsolutePositioning, NULL, 0) == E_POINTER, "SetPositions bad cur");
    CHECK(IMediaSeeking_SetPositions(ms, NULL, 0, (LONGLONG *)g_noaccess, AM_SEEKING_AbsolutePositioning) == E_POINTER, "SetPositions bad stop");
    CHECK(IMediaSeeking_SetPositions(ms, (LONGLONG *)g_readonly, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime, NULL, 0) == E_POINTER, "SetPositions RO cur ReturnTime");
    CHECK(IMediaSeeking_SetPositions(ms, (LONGLONG *)g_readonly, AM_SEEKING_AbsolutePositioning, NULL, 0) == S_OK, "SetPositions RO cur");
    CHECK(IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime, NULL, 0) == S_OK && cur == 0, "SetPositions ok");

    /* Stop must not race a seek into respawning the stream thread */
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    SeekRace race = { ms, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, seek_race_proc, &race, 0, NULL);
    for (int i = 0; i < 150; i++) {
        IBaseFilter_Pause(nr);
        IBaseFilter_Pause(wp);
        IBaseFilter_Stop(wp);
        IBaseFilter_Stop(nr);
    }
    InterlockedExchange(&race.stop, 1);
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    CHECK(race.calls > 0, "seek race ran");
    FILTER_STATE fs = State_Running;
    CHECK(IBaseFilter_GetState(wp, 0, &fs) == S_OK && fs == State_Stopped, "WAVEParser stopped (%d)", (int)fs);
    CHECK(IGraphBuilder_Disconnect(g, wout) == S_OK && IGraphBuilder_Disconnect(g, nin) == S_OK, "Disconnect after race");
out:
    if (mc) IMediaControl_Release(mc);
    if (ms) IMediaSeeking_Release(ms);
    if (sout) IPin_Release(sout);
    if (win) IPin_Release(win);
    if (wout) IPin_Release(wout);
    if (nin) IPin_Release(nin);
    if (nr) IBaseFilter_Release(nr);
    if (wp) IBaseFilter_Release(wp);
    if (src) IBaseFilter_Release(src);
    if (g) IGraphBuilder_Release(g);
    DeleteFileW(path);
}

/* ================================================================== 2. Direct2D (needs a D3D11 device: DXVK) */
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);

static void test_d2d1_nan_stop(void)
{
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    pfn_D3D11CreateDevice pcd = hd3d ? (pfn_D3D11CreateDevice)GetProcAddress(hd3d, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d = NULL;
    if (!pcd || FAILED(pcd(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, NULL))) {
        printf("skip d2d1 1-stop NaN draw: no D3D11 device\n");
        return;
    }
    IDXGIDevice *dxgi = NULL;
    ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi);
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    pfn_D2D1CreateFactory pcf = hd2d ? (pfn_D2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
    CHECK(pcf != NULL, "D2D1CreateFactory");
    if (!pcf) { if (dxgi) IDXGIDevice_Release(dxgi); ID3D11Device_Release(d3d); return; }
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    CHECK(pcf(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac) == S_OK && fac, "Factory1");
    if (fac && dxgi) ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    if (dev) ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(dc != NULL, "DeviceContext");
    if (dc) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
        D2D1_GRADIENT_STOP stop = { strtof("NAN", NULL), { 0, 1, 0, 1 } };
        ID2D1GradientStopCollection *gsc = NULL;
        HRESULT hr = rt->lpVtbl->CreateGradientStopCollection(rt, &stop, 1, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(hr == S_OK && gsc, "1-stop NaN collection hr=%#lx", (unsigned long)hr);
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        D2D1_SIZE_U sz = { 16, 16 };
        ID2D1Bitmap1 *bmp = NULL;
        dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bmp);
        if (gsc && bmp) {
            D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0, 0 }, { 16, 0 } };
            D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 8, 8 }, { 0, 0 }, 8, 8 };
            ID2D1LinearGradientBrush *lb = NULL;
            ID2D1RadialGradientBrush *rb = NULL;
            ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gsc, &lb);
            ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, gsc, &rb);
            CHECK(lb && rb, "gradient brushes");
            ID2D1DeviceContext_SetTarget(dc, (void *)bmp);
            ID2D1RenderTarget_BeginDraw(rt);
            D2D1_RECT_F r = { 0, 0, 16, 16 };
            if (lb) ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)lb);
            if (rb) ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)rb);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK, "EndDraw 1-stop NaN gradient hr=%#lx", (unsigned long)hr);
            ID2D1DeviceContext_SetTarget(dc, NULL);
            if (lb) ID2D1LinearGradientBrush_Release(lb);
            if (rb) ID2D1RadialGradientBrush_Release(rb);
        }
        if (bmp) IUnknown_Release((IUnknown *)bmp);
        if (gsc) ID2D1GradientStopCollection_Release(gsc);
        IUnknown_Release((IUnknown *)dc);
    }
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgi) IDXGIDevice_Release(dxgi);
    ID3D11Device_Release(d3d);
}

/* ================================================================== 3. WinHTTP smoke */
static void test_winhttp_smoke(void)
{
    HINTERNET ses = WinHttpOpen(L"Wave975/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"127.0.0.1", 9, 0) : NULL;
    HINTERNET req = con ? WinHttpOpenRequest(con, L"GET", L"/w975", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL, "WinHttpOpenRequest");
    if (req) {
        WCHAR url[128];
        DWORD len = sizeof url;
        CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_URL, url, &len) && wcsstr(url, L"/w975"), "unsent URL");
        DWORD s = 0, f = 0, t = 0;
        CHECK(!WinHttpQueryAuthSchemes(req, &s, &f, &t) && GetLastError() == 4317, "unsent QueryAuthSchemes err=%lu", GetLastError());
        DWORD dw = 0;
        len = sizeof dw;
        CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &dw, &len), "unsent SECURITY_FLAGS");
        WinHttpCloseHandle(req);
    }
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(g_readonly, 4096, PAGE_READONLY, &old);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_pull_splitter();
    test_d2d1_nan_stop();
    test_winhttp_smoke();
    CoUninitialize();
    if (g_fails) { printf("WAVE_975 FAILED (%d/%d)\n", g_fails, g_checks); return 1; }
    printf("WAVE_975 OK (%d checks)\n", g_checks);
    return 0;
}
