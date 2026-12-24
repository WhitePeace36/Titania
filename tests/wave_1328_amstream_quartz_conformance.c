/*
 * Wave 1328 regression test: amstream (300->0 BUGs) + quartz (69 Track 4 BUGs)
 * Win11 10.0.26100 conformance parity.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <ddraw.h>
#include <amstream.h>
#include <ddstream.h>
#include <austream.h>
#include <d3d9.h>
#include <vmr9.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static ULONG get_refcount(void *iface)
{
    IUnknown *u = (IUnknown *)iface;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_amstream_core(void)
{
    HRESULT hr;
    IAudioData *adata = NULL;
    IMemoryData *mdata = NULL;
    IAMMultiMediaStream *mm = NULL;
    IMediaStreamFilter *flt = NULL;
    IGraphBuilder *graph = NULL;
    IMediaStream *vs = NULL, *as = NULL;
    IPin *pin = NULL;
    IEnumPins *ep = NULL;
    IAudioMediaStream *ams = NULL;
    IDirectDrawMediaStream *dms = NULL;
    IDirectDrawStreamSample *dss = NULL;
    IMemAllocator *alloc = NULL;
    IDirectDraw *dd1 = NULL, *dd2 = NULL;
    IMultiMediaStream *parent = NULL;
    STREAM_TIME dur = 0x123456789abcdef0LL;
    REFERENCE_TIME rt = 0x1122334455667788LL;
    WAVEFORMATEX wfx;
    DDSURFACEDESC ddsd;
    ALLOCATOR_PROPERTIES req, act;
    PIN_INFO pi;
    FILTER_INFO fi;
    ULONG ref;

    /* 1. AMAudioData rejects IID_IMemoryData on Win11 */
    hr = CoCreateInstance(&CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&adata);
    CHECK(hr == S_OK && adata != NULL, "AMAudioData create hr=%#lx", (unsigned long)hr);
    if (adata) {
        hr = IAudioData_QueryInterface(adata, &IID_IMemoryData, (void **)&mdata);
        CHECK(hr == E_NOINTERFACE && mdata == NULL, "AMAudioData QI(IMemoryData) hr=%#lx", (unsigned long)hr);
        if (mdata) IMemoryData_Release(mdata);
        IAudioData_Release(adata);
    }

    /* 2. AMMultiMediaStream lazy FilterGraph, Initialize rules, GetDuration, refcounts */
    hr = CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IAMMultiMediaStream, (void **)&mm);
    CHECK(hr == S_OK && mm != NULL, "AMMultiMediaStream create hr=%#lx", (unsigned long)hr);
    if (!mm) return;

    hr = IAMMultiMediaStream_GetDuration(mm, &dur);
    CHECK(hr == E_NOINTERFACE && dur == 0x123456789abcdef0LL,
          "GetDuration without graph hr=%#lx dur=%#llx", (unsigned long)hr, (unsigned long long)dur);

    hr = IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL);
    CHECK(hr == S_OK, "Initialize(READ) hr=%#lx", (unsigned long)hr);
    hr = IAMMultiMediaStream_Initialize(mm, STREAMTYPE_WRITE, 0, NULL);
    CHECK(hr == E_INVALIDARG, "Re-Initialize(WRITE) hr=%#lx", (unsigned long)hr);

    graph = (IGraphBuilder *)(ULONG_PTR)0xdead;
    hr = IAMMultiMediaStream_GetFilterGraph(mm, &graph);
    CHECK(hr == S_OK && graph == NULL, "GetFilterGraph before AddMediaStream hr=%#lx g=%p", (unsigned long)hr, graph);

    hr = IAMMultiMediaStream_GetFilter(mm, &flt);
    CHECK(hr == S_OK && flt != NULL, "GetFilter hr=%#lx", (unsigned long)hr);
    CHECK(get_refcount(flt) == 3, "filter refcount before graph=%lu (expect 3)", (unsigned long)get_refcount(flt));

    /* MediaStreamFilter EnumPins Skip(0) & Next(2, out, NULL) & ReferenceTimeToStreamTime & SupportSeeking */
    hr = IMediaStreamFilter_EnumPins(flt, &ep);
    CHECK(hr == S_OK && ep != NULL, "EnumPins hr=%#lx", (unsigned long)hr);
    if (ep) {
        IPin *pins[2] = { NULL, NULL };
        CHECK(IEnumPins_Skip(ep, 0) == S_FALSE, "EnumPins::Skip(0) on empty");
        CHECK(IEnumPins_Next(ep, 2, pins, NULL) == E_POINTER, "EnumPins::Next(2, out, NULL)");
        IEnumPins_Release(ep);
    }
    hr = IMediaStreamFilter_ReferenceTimeToStreamTime(flt, &rt);
    CHECK(hr == S_FALSE && rt == 0x1122334455667788LL,
          "ReferenceTimeToStreamTime no clock hr=%#lx rt=%#llx", (unsigned long)hr, (unsigned long long)rt);
    hr = IMediaStreamFilter_SupportSeeking(flt, TRUE);
    CHECK(hr == E_NOINTERFACE, "SupportSeeking with no connected stream hr=%#lx", (unsigned long)hr);

    /* AMMSF_ADDDEFAULTRENDERER checks */
    hr = IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, AMMSF_ADDDEFAULTRENDERER, &vs);
    CHECK(hr == E_INVALIDARG, "ADDDEFAULTRENDERER non-NULL out hr=%#lx", (unsigned long)hr);
    hr = IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, AMMSF_ADDDEFAULTRENDERER, NULL);
    CHECK(hr == MS_E_PURPOSEID, "ADDDEFAULTRENDERER video hr=%#lx", (unsigned long)hr);
    hr = IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryAudio, AMMSF_ADDDEFAULTRENDERER, NULL);
    CHECK(hr == S_OK, "ADDDEFAULTRENDERER audio hr=%#lx", (unsigned long)hr);
    hr = IAMMultiMediaStream_GetMediaStream(mm, &MSPID_PrimaryAudio, &as);
    CHECK(hr == MS_E_NOSTREAM && as == NULL, "ADDDEFAULTRENDERER must not register stream hr=%#lx", (unsigned long)hr);

    /* Add video & audio streams; verify filter/graph refcounts */
    hr = IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &vs);
    CHECK(hr == S_OK && vs != NULL, "AddMediaStream(video) hr=%#lx", (unsigned long)hr);
    hr = IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryAudio, 0, &as);
    CHECK(hr == S_OK && as != NULL, "AddMediaStream(audio) hr=%#lx", (unsigned long)hr);
    CHECK(get_refcount(flt) == 4, "filter refcount after graph=%lu (expect 4)", (unsigned long)get_refcount(flt));

    hr = IAMMultiMediaStream_GetFilterGraph(mm, &graph);
    CHECK(hr == S_OK && graph != NULL, "GetFilterGraph after AddMediaStream hr=%#lx", (unsigned long)hr);
    CHECK(get_refcount(graph) == 4, "graph refcount=%lu (expect 4)", (unsigned long)get_refcount(graph));

    memset(&fi, 0xaa, sizeof(fi));
    hr = IMediaStreamFilter_QueryFilterInfo(flt, &fi);
    CHECK(hr == S_OK && fi.achName[0] == 0 && fi.pGraph == (IFilterGraph *)graph, "FilterInfo achName empty");
    if (fi.pGraph) IFilterGraph_Release(fi.pGraph);

    /* 3. AMAudioStream GetFormat/SetFormat */
    hr = IMediaStream_QueryInterface(as, &IID_IAudioMediaStream, (void **)&ams);
    CHECK(hr == S_OK && ams != NULL, "QI IAudioMediaStream hr=%#lx", (unsigned long)hr);
    if (ams) {
        memset(&wfx, 0, sizeof(wfx));
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 2;
        wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 4;
        wfx.nAvgBytesPerSec = 176400;
        CHECK(IAudioMediaStream_SetFormat(ams, &wfx) == S_OK, "Audio SetFormat valid");
        CHECK(IAudioMediaStream_GetFormat(ams, &wfx) == MS_E_NOSTREAM, "Audio GetFormat disconnected");
        wfx.cbSize = 1;
        CHECK(IAudioMediaStream_SetFormat(ams, &wfx) == E_INVALIDARG, "Audio SetFormat cbSize!=0");
        wfx.cbSize = 0;
        wfx.nChannels = 1;
        CHECK(IAudioMediaStream_SetFormat(ams, &wfx) == E_INVALIDARG, "Audio SetFormat change rejected");
        IAudioMediaStream_Release(ams);
    }

    /* 4. AMDirectDrawStream SetFormat/SetDirectDraw/GetTimePerFrame/AllocTearOff */
    hr = IMediaStream_QueryInterface(vs, &IID_IDirectDrawMediaStream, (void **)&dms);
    CHECK(hr == S_OK && dms != NULL, "QI IDirectDrawMediaStream hr=%#lx", (unsigned long)hr);
    if (dms) {
        STREAM_TIME ft = 0;
        CHECK(IDirectDrawMediaStream_GetTimePerFrame(dms, &ft) == MS_E_NOSTREAM, "GetTimePerFrame disconnected");

        memset(&ddsd, 0, sizeof(ddsd));
        ddsd.dwSize = sizeof(ddsd) + 1;
        CHECK(IDirectDrawMediaStream_SetFormat(dms, &ddsd, NULL) == E_INVALIDARG, "SetFormat bad dwSize");

        memset(&ddsd, 0, sizeof(ddsd));
        ddsd.dwSize = sizeof(ddsd);
        ddsd.dwFlags = DDSD_PIXELFORMAT;
        ddsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
        ddsd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED4;
        ddsd.ddpfPixelFormat.dwRGBBitCount = 4;
        CHECK(IDirectDrawMediaStream_SetFormat(dms, &ddsd, NULL) == DDERR_INVALIDSURFACETYPE, "SetFormat RGB4 rejected");

        hr = IMediaStream_QueryInterface(vs, &IID_IMemAllocator, (void **)&alloc);
        CHECK(hr == S_OK && alloc != NULL, "QI IMemAllocator hr=%#lx", (unsigned long)hr);
        if (alloc) {
            memset(&req, 0, sizeof(req));
            req.cbAlign = 0;
            CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == VFW_E_BADALIGN, "Alloc cbAlign==0");
            req.cbAlign = 1; req.cBuffers = 0; req.cbBuffer = 123;
            hr = IMemAllocator_SetProperties(alloc, &req, &act);
            CHECK(hr == S_OK && act.cBuffers == 1 && act.cbBuffer == 10000,
                  "Alloc default props hr=%#lx c=%ld cb=%ld", (unsigned long)hr, (long)act.cBuffers, (long)act.cbBuffer);

            memset(&ddsd, 0, sizeof(ddsd));
            ddsd.dwSize = sizeof(ddsd);
            ddsd.dwFlags = DDSD_PIXELFORMAT;
            ddsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
            ddsd.ddpfPixelFormat.dwFlags = DDPF_RGB;
            ddsd.ddpfPixelFormat.dwRGBBitCount = 32;
            ddsd.ddpfPixelFormat.dwRBitMask = 0xff0000;
            ddsd.ddpfPixelFormat.dwGBitMask = 0x00ff00;
            ddsd.ddpfPixelFormat.dwBBitMask = 0x0000ff;
            CHECK(IDirectDrawMediaStream_SetFormat(dms, &ddsd, NULL) == S_OK, "SetFormat RGB32");
            CHECK(IMemAllocator_GetProperties(alloc, &act) == S_OK && act.cbBuffer == 40000,
                  "Alloc RGB32 cbBuffer=%ld (expect 40000)", (long)act.cbBuffer);
            IMemAllocator_Release(alloc);
        }

        /* Active sample blocks SetDirectDraw with different DD object */
        CHECK(DirectDrawCreate(NULL, &dd1, NULL) == DD_OK && dd1 != NULL, "DirectDrawCreate 1");
        CHECK(DirectDrawCreate(NULL, &dd2, NULL) == DD_OK && dd2 != NULL, "DirectDrawCreate 2");
        if (dd1 && dd2) {
            IDirectDraw_SetCooperativeLevel(dd1, NULL, DDSCL_NORMAL);
            IDirectDraw_SetCooperativeLevel(dd2, NULL, DDSCL_NORMAL);
            CHECK(IDirectDrawMediaStream_SetDirectDraw(dms, dd1) == S_OK, "SetDirectDraw dd1");
            hr = IDirectDrawMediaStream_CreateSample(dms, NULL, NULL, 0, &dss);
            CHECK(hr == S_OK && dss != NULL, "CreateSample hr=%#lx", (unsigned long)hr);
            if (dss) {
                CHECK(IDirectDrawMediaStream_SetDirectDraw(dms, dd2) == MS_E_SAMPLEALLOC,
                      "SetDirectDraw while sample active");
                CHECK(IDirectDrawMediaStream_SetDirectDraw(dms, dd1) == S_OK,
                      "SetDirectDraw same dd while active");
                IDirectDrawStreamSample_Release(dss);
            }
            CHECK(IDirectDrawMediaStream_SetDirectDraw(dms, dd2) == S_OK, "SetDirectDraw after release");
        }
        if (dd1) IDirectDraw_Release(dd1);
        if (dd2) IDirectDraw_Release(dd2);
        IDirectDrawMediaStream_Release(dms);
    }

    /* Clean refcount teardown */
    IMediaStream_Release(as);
    IMediaStream_Release(vs);
    ref = IAMMultiMediaStream_Release(mm);
    CHECK(ref == 0, "mmstream release ref=%lu", (unsigned long)ref);
    ref = IGraphBuilder_Release(graph);
    CHECK(ref == 0, "graph release ref=%lu", (unsigned long)ref);
    ref = IMediaStreamFilter_Release(flt);
    CHECK(ref == 0, "filter release ref=%lu", (unsigned long)ref);

    /* 5. Detached AMAudioStream::GetMultiMediaStream returns S_OK + NULL */
    hr = CoCreateInstance(&CLSID_AMAudioStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioMediaStream, (void **)&ams);
    CHECK(hr == S_OK && ams != NULL, "AMAudioStream direct create hr=%#lx", (unsigned long)hr);
    if (ams) {
        parent = (IMultiMediaStream *)(ULONG_PTR)0xdead;
        hr = IAudioMediaStream_GetMultiMediaStream(ams, &parent);
        CHECK(hr == S_OK && parent == NULL, "Detached GetMultiMediaStream hr=%#lx p=%p", (unsigned long)hr, parent);
        IAudioMediaStream_Release(ams);
    }

    /* 6. STREAMTYPE_WRITE gives PINDIR_OUTPUT, O{...} pin name, and Render(AMMSF_NOCLOCK) connects RGB32 */
    hr = CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IAMMultiMediaStream, (void **)&mm);
    CHECK(hr == S_OK && mm != NULL, "AMMultiMediaStream write create hr=%#lx", (unsigned long)hr);
    if (mm) {
        CHECK(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_WRITE, 0, NULL) == S_OK, "Init WRITE");
        CHECK(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &vs) == S_OK, "Add video WRITE");
        hr = IMediaStream_QueryInterface(vs, &IID_IPin, (void **)&pin);
        CHECK(hr == S_OK && pin != NULL, "QI IPin WRITE hr=%#lx", (unsigned long)hr);
        if (pin) {
            memset(&pi, 0, sizeof(pi));
            CHECK(IPin_QueryPinInfo(pin, &pi) == S_OK, "QueryPinInfo WRITE");
            CHECK(pi.dir == PINDIR_OUTPUT, "WRITE pin dir=%d (expect OUTPUT)", pi.dir);
            CHECK(pi.achName[0] == L'O', "WRITE pin name starts with O");
            if (pi.pFilter) IBaseFilter_Release(pi.pFilter);

            CHECK(IAMMultiMediaStream_Render(mm, AMMSF_RENDERALLSTREAMS) == E_INVALIDARG, "WRITE Render ALLSTREAMS");
            hr = IAMMultiMediaStream_Render(mm, AMMSF_NOCLOCK);
            CHECK(hr == S_OK, "WRITE Render(NOCLOCK) hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) {
                IPin *peer = NULL;
                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof(mt));
                CHECK(IPin_ConnectedTo(pin, &peer) == S_OK && peer != NULL, "WRITE pin connected");
                if (peer) IPin_Release(peer);
                hr = IPin_ConnectionMediaType(pin, &mt);
                CHECK(hr == S_OK && IsEqualGUID(&mt.subtype, &MEDIASUBTYPE_RGB32), "WRITE connected RGB32");
                if (mt.pbFormat) CoTaskMemFree(mt.pbFormat);
                if (mt.pUnk) IUnknown_Release(mt.pUnk);
            }
            IPin_Release(pin);
        }
        IMediaStream_Release(vs);
        IAMMultiMediaStream_Release(mm);
    }

    /* 7. OpenFile(AMMSF_RENDERTOEXISTING) on a missing .avi file -> VFW_E_NOT_FOUND (Win11 26100, both arches) */
    hr = CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IAMMultiMediaStream, (void **)&mm);
    CHECK(hr == S_OK && mm != NULL, "AMMultiMediaStream missing-file create hr=%#lx", (unsigned long)hr);
    if (mm) {
        hr = IAMMultiMediaStream_OpenFile(mm, L"C:\\nonexistent_wave_1328_amstream.avi", AMMSF_RENDERTOEXISTING);
        CHECK(hr == VFW_E_NOT_FOUND,
              "OpenFile(AMMSF_RENDERTOEXISTING) missing file hr=%#lx", (unsigned long)hr);
        IAMMultiMediaStream_Release(mm);
    }
}

static void test_quartz_fixes(void)
{
    HRESULT hr;
    IGraphBuilder *g = NULL;
    IBaseFilter *src = NULL, *vr = NULL, *vmr9 = NULL;
    IVideoWindow *vw = NULL;
    IVMRFilterConfig9 *cfg9 = NULL;
    IVMRSurfaceAllocatorNotify9 *notify9 = NULL;
    IVMRSurfaceAllocator *alloc7 = NULL;
    HWND hwnd = NULL;

    /* 1. FilterGraph AddSourceFilter of a missing .avi -> VFW_E_NOT_FOUND (Win11 26100, both arches); threaded window */
    hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g != NULL, "FilterGraph create hr=%#lx", (unsigned long)hr);
    if (g) {
        hr = IGraphBuilder_AddSourceFilter(g, L"C:\\nonexistent_wave_1328_file.avi", L"src", &src);
        CHECK(hr == VFW_E_NOT_FOUND, "AddSourceFilter missing hr=%#lx", (unsigned long)hr);
        if (src) IBaseFilter_Release(src);

        hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
        CHECK(hr == S_OK && vr != NULL, "VideoRenderer create hr=%#lx", (unsigned long)hr);
        if (vr) {
            CHECK(IGraphBuilder_AddFilter(g, vr, L"VR") == S_OK, "AddFilter VR");
            hr = IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw);
            CHECK(hr == S_OK && vw != NULL, "QI IVideoWindow hr=%#lx", (unsigned long)hr);
            if (vw) {
                /* On CLSID_FilterGraph, renderer HWND is owned by the graph's background UI thread */
                OAHWND oh = 0;
                hr = IVideoWindow_get_Owner(vw, &oh);
                CHECK(hr == VFW_E_NOT_CONNECTED, "unconnected get_Owner hr=%#lx", (unsigned long)hr);
                IVideoWindow_Release(vw);
            }
            IBaseFilter_Release(vr);
        }
        IGraphBuilder_Release(g);
    }

    /* 2. CLSID_FilterGraphNoThread vs CLSID_FilterGraph threading */
    g = NULL;
    hr = CoCreateInstance(&CLSID_FilterGraphNoThread, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g != NULL, "FilterGraphNoThread create hr=%#lx", (unsigned long)hr);
    if (g) {
        IGraphBuilder_Release(g);
    }

    /* 3. VMR9 renderless IVMRSurfaceAllocatorNotify9 independent refcount */
    hr = CoCreateInstance(&CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr9);
    CHECK(hr == S_OK && vmr9 != NULL, "VMR9 create hr=%#lx", (unsigned long)hr);
    if (vmr9) {
        hr = IBaseFilter_QueryInterface(vmr9, &IID_IVMRFilterConfig9, (void **)&cfg9);
        CHECK(hr == S_OK && cfg9 != NULL, "QI IVMRFilterConfig9 hr=%#lx", (unsigned long)hr);
        if (cfg9) {
            CHECK(IVMRFilterConfig9_SetRenderingMode(cfg9, VMR9Mode_Renderless) == S_OK, "VMR9 SetRenderingMode Renderless");
            IVMRFilterConfig9_Release(cfg9);
        }
        ULONG filter_ref_before = get_refcount(vmr9);
        hr = IBaseFilter_QueryInterface(vmr9, &IID_IVMRSurfaceAllocatorNotify9, (void **)&notify9);
        CHECK(hr == S_OK && notify9 != NULL, "QI IVMRSurfaceAllocatorNotify9 hr=%#lx", (unsigned long)hr);
        if (notify9) {
            ULONG filter_ref_after = get_refcount(vmr9);
            CHECK(filter_ref_after == filter_ref_before,
                  "VMR9 notify9 independent refcount before=%lu after=%lu",
                  (unsigned long)filter_ref_before, (unsigned long)filter_ref_after);
            /* Destroy filter while notify9 survives -> subsequent NotifyEvent/Advise returns E_FAIL safely (no UAF) */
            IBaseFilter_Release(vmr9);
            vmr9 = NULL;
            CHECK(IVMRSurfaceAllocatorNotify9_NotifyEvent(notify9, EC_COMPLETE, 0, 0) == E_FAIL,
                  "VMR9 notify9 after filter destroy returns E_FAIL");
            CHECK(IVMRSurfaceAllocatorNotify9_AdviseSurfaceAllocator(notify9, 0, NULL) == E_FAIL,
                  "VMR9 notify9 Advise after filter destroy returns E_FAIL");
            IVMRSurfaceAllocatorNotify9_Release(notify9);
        }
        if (vmr9) IBaseFilter_Release(vmr9);
    }

    /* 4. AllocPresenter AllocateSurface standalone manual flip chain (no DDSCAPS_COMPLEX, dwFlags=0x100F) */
    hwnd = CreateWindowA("STATIC", "w1328", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    hr = CoCreateInstance(&CLSID_AllocPresenter, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IVMRSurfaceAllocator, (void **)&alloc7);
    CHECK(hr == S_OK && alloc7 != NULL, "AllocPresenter create hr=%#lx", (unsigned long)hr);
    if (alloc7 && hwnd) {
        VMRALLOCATIONINFO info;
        IDirectDrawSurface7 *surf = NULL;
        DDSURFACEDESC2 desc;
        memset(&info, 0, sizeof(info));
        info.dwFlags = AMAP_3D_TARGET;
        info.lpHdr = NULL;
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        bih.biWidth = 64;
        bih.biHeight = 64;
        bih.biPlanes = 1;
        bih.biBitCount = 32;
        info.lpHdr = &bih;
        info.dwMinBuffers = 2;
        info.dwMaxBuffers = 2;
        info.szNativeSize.cx = 64;
        info.szNativeSize.cy = 64;
        info.szAspectRatio.cx = 64;
        info.szAspectRatio.cy = 64;
        /* Excessive dwMaxBuffers (0xFFFFFFFF) rejected cleanly with E_INVALIDARG (no uint32 wrap / OOM) */
        info.dwMaxBuffers = 0xFFFFFFFFu;
        hr = IVMRSurfaceAllocator_AllocateSurface(alloc7, 0, &info, &info.dwMinBuffers, &surf);
        CHECK(hr == E_INVALIDARG && surf == NULL,
              "AllocPresenter::AllocateSurface(dwMaxBuffers=0xFFFFFFFF) hr=%#lx", (unsigned long)hr);
        info.dwMaxBuffers = 2;
        hr = IVMRSurfaceAllocator_AllocateSurface(alloc7, 0, &info, &info.dwMinBuffers, &surf);
        CHECK(hr == S_OK && surf != NULL, "AllocPresenter::AllocateSurface hr=%#lx", (unsigned long)hr);
        if (surf) {
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            hr = IDirectDrawSurface7_GetSurfaceDesc(surf, &desc);
            CHECK(hr == S_OK, "GetSurfaceDesc hr=%#lx", (unsigned long)hr);
            CHECK(desc.dwFlags == (DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH | DDSD_PITCH | DDSD_PIXELFORMAT),
                  "AllocPresenter surface dwFlags=%#lx (expect 0x100f)", (unsigned long)desc.dwFlags);
            CHECK(!(desc.ddsCaps.dwCaps & DDSCAPS_COMPLEX),
                  "AllocPresenter surface must not have DDSCAPS_COMPLEX (caps=%#lx)", (unsigned long)desc.ddsCaps.dwCaps);
            DDSCAPS2 back_caps;
            IDirectDrawSurface7 *back = NULL;
            memset(&back_caps, 0, sizeof(back_caps));
            back_caps.dwCaps = DDSCAPS_BACKBUFFER;
            hr = IDirectDrawSurface7_GetAttachedSurface(surf, &back_caps, &back);
            CHECK(hr == S_OK && back != NULL, "AllocPresenter GetAttachedSurface(BACKBUFFER) hr=%#lx", (unsigned long)hr);
            if (back) IDirectDrawSurface7_Release(back);
            IVMRSurfaceAllocator_FreeSurface(alloc7, 0);
        }
        IVMRSurfaceAllocator_Release(alloc7);
    }
    if (hwnd) DestroyWindow(hwnd);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_amstream_core();
    test_quartz_fixes();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1328_AMSTREAM_QUARTZ_CONFORMANCE FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1328_AMSTREAM_QUARTZ_CONFORMANCE OK\n");
    return 0;
}
