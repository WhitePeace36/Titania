/*
 * Pass-1 Win11 26100 Differential Fuzzer Wave F9 Regression & Contract Test
 *
 * Covers all Wave F9 Win11 26100 parity fixes + end-to-end positive/negative contracts:
 *   - #37  cfgmgr32_ext  : CM_Import_PowerScheme / CM_Duplicate_PowerScheme / CM_Move_DevNode -> CR_CALL_NOT_IMPLEMENTED (52)
 *   - #38  p3_kernel_sat : WofSetFileDataLocation(WOF_PROVIDER_FILE) <4KB -> 0x80070158 + >=4KB roundtrip
 *   - #39a qedit         : ISampleGrabber::GetCurrentSample -> E_NOTIMPL pre/post Receive + GetCurrentBuffer roundtrip
 *   - #39b dshow_render  : VideoRenderer/VMR7/VMR9 IVideoWindow::put_FullScreenMode -> E_NOTIMPL + FilterGraph fallback
 *   - #39d mfplay        : IMFPMediaPlayer::SetRate(-9.0f/-1.0f/2.0f -> S_OK, 0.0f -> MF_E_OUT_OF_RANGE)
 *   - #40a mfplat/mf_ext : MFWrapSocket MFSTARTUP_NOSOCKET -> 0xC00D36B0, MFSTARTUP_FULL loopback I/O + shutdown reset
 *   - #40b mf_ext        : MFCreateStagingSurfaceWrapper IDXGISurface QI (E_NOINTERFACE on Tex2D-only, S_OK with IDXGISurface)
 *   - #40c p4_com_classes: CColorControlDmo IMFTransform ProcessInput/ProcessOutput MF_E_TRANSFORM_TYPE_NOT_SET + full roundtrip
 *   - #41a wmvcore       : IWMMetadataEditor::Open ASF strictness (0xC00D0019/0xC00D0026/0xC00D07D1/0xC00D07E2) + Flush roundtrip
 *   - #41b mfsource      : MFSourceResolver WAV PCM strictness (bps=144 -> 0xC00D36C4, sr>=2^31 -> S_OK + exact MF_MT_AUDIO_SAMPLES_PER_SECOND)
 *   - #41c p3_zero_empty : msdelta GetDeltaInfoB rejects legacy 128B PA30_HDR_ (FALSE/13), accepts PA19 & real CreateDeltaB PA30
 *   - #41d setupapi_inf  : pSetupGetDriverDate/Version non-NULL Section requirement, [Version] fallback, 4-part "1.2.3.4." acceptance
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <wmsdk.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static WCHAR g_tmp[MAX_PATH];

static int write_all_w(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, buf, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* ---- Local GUIDs ---- */
static const GUID kCLSID_VideoRenderer    = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID kCLSID_VMR7             = { 0xb87beb7b, 0x8d29, 0x423f, { 0xae,0x4d,0x65,0x82,0xc1,0x01,0x75,0xac } };
static const GUID kCLSID_VMR9             = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID kCLSID_SampleGrabber    = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID kIID_ISampleGrabber     = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92,0xad,0x02,0x66,0xb5,0xd7,0xc7,0x8f } };
static const GUID kMEDIATYPE_Video_f9     = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMEDIASUBTYPE_RGB32_f9  = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kFORMAT_VideoInfo_f9    = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID kIID_ID3D11Texture2D    = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID kIID_IDXGISurface       = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf,0x47,0x9e,0x23,0xbb,0xd2,0x60,0xec } };
static const GUID kIID_IMFDXGIBuffer      = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const GUID kIID_IMFNetProxyLocator = { 0xe9cd0383, 0xa268, 0x4bb4, { 0x82,0xde,0x65,0x8d,0x53,0x57,0x4d,0x41 } };
static const GUID kIID_IMFTransform_f9    = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kCLSID_CColorControlDmo = { 0x798059f0, 0x89ca, 0x4160, { 0xb3,0x25,0xae,0xb4,0x8e,0xfe,0x4f,0x9a } };
static const GUID kBalancedPowerGuid      = { 0x381b4222, 0xf694, 0x41f0, { 0x96,0x85,0xff,0x5b,0xb2,0x60,0xdf,0x2e } };

/* ================================================================== #37 cfgmgr32 retired */
static void test_cfgmgr32_retired(void)
{
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL, "#37 load cfgmgr32.dll");
    if (!hcm) return;
    typedef DWORD (WINAPI *dup_t)(const GUID *, GUID **, void *);
    typedef DWORD (WINAPI *imp_t)(LPCWSTR, GUID **, void *);
    typedef DWORD (WINAPI *mv_t)(DWORD, DWORD, ULONG);
    dup_t pDup = (dup_t)(void *)GetProcAddress(hcm, "CM_Duplicate_PowerScheme");
    imp_t pImp = (imp_t)(void *)GetProcAddress(hcm, "CM_Import_PowerScheme");
    mv_t  pMv  = (mv_t)(void *)GetProcAddress(hcm, "CM_Move_DevNode");
    CHECK(pDup && pImp && pMv, "#37 cfgmgr32 retired exports");
    if (pDup && pImp && pMv) {
        GUID *g1 = NULL, *g2 = NULL;
        CHECK(pDup(&kBalancedPowerGuid, &g1, NULL) == 52u && g1 == NULL, "#37 CM_Duplicate_PowerScheme valid -> 52");
        CHECK(pDup(NULL, NULL, NULL) == 52u, "#37 CM_Duplicate_PowerScheme(NULL) -> 52");
        CHECK(pMv(0, 0, 0) == 52u, "#37 CM_Move_DevNode -> 52");
        WCHAR powp[MAX_PATH];
        _snwprintf(powp, MAX_PATH, L"%ls\\missing_f9.pow", g_tmp);
        CHECK(pImp(powp, &g2, NULL) == 52u && g2 == NULL, "#37 CM_Import_PowerScheme missing -> 52");
        CHECK(pImp(NULL, NULL, NULL) == 52u, "#37 CM_Import_PowerScheme(NULL) -> 52");
    }
    FreeLibrary(hcm);
}

/* ================================================================== #38 wofutil */
static void test_wof_set_data_location(void)
{
    HMODULE hw = LoadLibraryA("wofutil.dll");
    CHECK(hw != NULL, "#38 load wofutil.dll");
    if (!hw) return;
    typedef HRESULT (WINAPI *set_dl_t)(HANDLE, ULONG, void *, ULONG);
    typedef HRESULT (WINAPI *is_ext_t)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
    set_dl_t pSet = (set_dl_t)(void *)GetProcAddress(hw, "WofSetFileDataLocation");
    is_ext_t pExt = (is_ext_t)(void *)GetProcAddress(hw, "WofIsExternalFile");
    CHECK(pSet && pExt, "#38 wofutil exports");
    if (pSet && pExt) {
        WCHAR p_small[MAX_PATH], p_big[MAX_PATH];
        _snwprintf(p_small, MAX_PATH, L"%ls\\wof_small.bin", g_tmp);
        _snwprintf(p_big, MAX_PATH, L"%ls\\wof_big.bin", g_tmp);
        DWORD ci[2] = { 1, 0 }; /* WOF_FILE_COMPRESSION_INFO_V1: Version=1, Algorithm=XPRESS4K */

        HANDLE hs = CreateFileW(p_small, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE, "#38 create small file");
        if (hs != INVALID_HANDLE_VALUE) {
            CHECK(pSet(hs, 2, ci, 0xFFFFFFFCu) == (HRESULT)0x80070158L,
                  "#38 WofSetFileDataLocation(0B, len=0xFFFFFFFC) -> 0x80070158");
            CHECK(pSet(hs, 2, ci, 4u) == E_INVALIDARG, "#38 WofSetFileDataLocation(len=4) -> E_INVALIDARG");
            CloseHandle(hs);
        }
        BYTE bigbuf[8192];
        memset(bigbuf, 0x5A, sizeof(bigbuf));
        write_all_w(p_big, bigbuf, sizeof(bigbuf));
        HANDLE hb = CreateFileW(p_big, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            CHECK(pSet(hb, 2, ci, sizeof(ci)) == S_OK, "#38 WofSetFileDataLocation(8KB) -> S_OK");
            CloseHandle(hb);
            BOOL is_ext = FALSE;
            ULONG prov = 0;
            CHECK(pExt(p_big, &is_ext, &prov, NULL, NULL) == S_OK && is_ext && prov == 2u,
                  "#38 WofIsExternalFile roundtrip ext=%d prov=%lu", is_ext, (unsigned long)prov);
        }
        DeleteFileW(p_small);
        DeleteFileW(p_big);
    }
    FreeLibrary(hw);
}

/* ================================================================== #39a qedit */
typedef struct F9ISampleGrabber F9ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QI)(F9ISampleGrabber *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F9ISampleGrabber *);
    ULONG   (WINAPI *Release)(F9ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(F9ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(F9ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(F9ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(F9ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(F9ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(F9ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(F9ISampleGrabber *, void *, LONG);
} F9ISampleGrabberVtbl;
struct F9ISampleGrabber { const F9ISampleGrabberVtbl *v; };

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE data[32];
    LONG actual;
    REFERENCE_TIME t0, t1;
} F9Sample;

static HRESULT WINAPI f9s_qi(IMediaSample *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaSample)) {
        *o = t; InterlockedIncrement(&((F9Sample *)t)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI f9s_ar(IMediaSample *t) { return (ULONG)InterlockedIncrement(&((F9Sample *)t)->ref); }
static ULONG WINAPI f9s_rl(IMediaSample *t) { return (ULONG)InterlockedDecrement(&((F9Sample *)t)->ref); }
static HRESULT WINAPI f9s_gp(IMediaSample *t, BYTE **p) { *p = ((F9Sample *)t)->data; return S_OK; }
static LONG WINAPI f9s_gsz(IMediaSample *t) { (void)t; return 32; }
static HRESULT WINAPI f9s_gt(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { *a = ((F9Sample *)t)->t0; *b = ((F9Sample *)t)->t1; return S_OK; }
static HRESULT WINAPI f9s_st(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI f9s_isp(IMediaSample *t) { (void)t; return S_OK; }
static HRESULT WINAPI f9s_ssp(IMediaSample *t, BOOL v) { (void)t;(void)v; return S_OK; }
static HRESULT WINAPI f9s_ipr(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI f9s_spr(IMediaSample *t, BOOL v) { (void)t;(void)v; return S_OK; }
static LONG WINAPI f9s_gal(IMediaSample *t) { return ((F9Sample *)t)->actual; }
static HRESULT WINAPI f9s_sal(IMediaSample *t, LONG n) { ((F9Sample *)t)->actual = n; return S_OK; }
static HRESULT WINAPI f9s_gmt(IMediaSample *t, AM_MEDIA_TYPE **m) { (void)t; *m = NULL; return S_FALSE; }
static HRESULT WINAPI f9s_smt(IMediaSample *t, AM_MEDIA_TYPE *m) { (void)t;(void)m; return S_OK; }
static HRESULT WINAPI f9s_id(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI f9s_sd(IMediaSample *t, BOOL v) { (void)t;(void)v; return S_OK; }
static HRESULT WINAPI f9s_gmtime(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI f9s_smtime(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t;(void)a;(void)b; return S_OK; }

static IMediaSampleVtbl g_f9s_vtbl = {
    f9s_qi, f9s_ar, f9s_rl, f9s_gp, f9s_gsz, f9s_gt, f9s_st, f9s_isp, f9s_ssp,
    f9s_ipr, f9s_spr, f9s_gal, f9s_sal, f9s_gmt, f9s_smt, f9s_id, f9s_sd, f9s_gmtime, f9s_smtime
};

static void test_qedit_grabber(void)
{
    IBaseFilter *gf = NULL;
    CHECK(CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&gf) == S_OK && gf,
          "#39a create SampleGrabber");
    if (!gf) return;
    F9ISampleGrabber *sg = NULL;
    if (IBaseFilter_QueryInterface(gf, &kIID_ISampleGrabber, (void **)&sg) == S_OK && sg) {
        CHECK(sg->v->SetBufferSamples(sg, TRUE) == S_OK, "#39a SetBufferSamples(TRUE)");
        CHECK(sg->v->GetCurrentSample(sg, NULL) == E_POINTER, "#39a GetCurrentSample(NULL) -> E_POINTER");
        IMediaSample *cur = (IMediaSample *)(uintptr_t)1;
        CHECK(sg->v->GetCurrentSample(sg, &cur) == E_NOTIMPL && cur == NULL, "#39a GetCurrentSample pre-Receive -> E_NOTIMPL");
        IPin *inpin = NULL;
        if (IBaseFilter_FindPin(gf, L"In", &inpin) == S_OK && inpin) {
            IMemInputPin *mip = NULL;
            if (IPin_QueryInterface(inpin, &IID_IMemInputPin, (void **)&mip) == S_OK && mip) {
                F9Sample fs;
                memset(&fs, 0, sizeof(fs));
                fs.iface.lpVtbl = &g_f9s_vtbl; fs.ref = 1;
                memcpy(fs.data, "WAVEF9GRAB!!", 12); fs.actual = 12;
                fs.t0 = 1000; fs.t1 = 2000;
                CHECK(IMemInputPin_Receive(mip, &fs.iface) == S_OK, "#39a Receive");
                memset(fs.data, 0xCC, 12);
                cur = (IMediaSample *)(uintptr_t)1;
                CHECK(sg->v->GetCurrentSample(sg, &cur) == E_NOTIMPL && cur == NULL,
                      "#39a GetCurrentSample post-Receive -> E_NOTIMPL");
                LONG sz = 0;
                BYTE buf[16] = {0};
                CHECK(sg->v->GetCurrentBuffer(sg, &sz, NULL) == S_OK && sz == 12, "#39a GetCurrentBuffer size=12");
                CHECK(sg->v->GetCurrentBuffer(sg, &sz, (LONG *)buf) == S_OK && memcmp(buf, "WAVEF9GRAB!!", 12) == 0,
                      "#39a GetCurrentBuffer payload intact");
                IMemInputPin_Release(mip);
            }
            IPin_Release(inpin);
        }
        sg->v->Release(sg);
    }
    IBaseFilter_Release(gf);
}

/* ================================================================== #39b dshow_render fullscreen */
typedef struct {
    IPin iface;
    LONG ref;
    IPin *peer;
} F9Pin;
static HRESULT WINAPI f9p_qi(IPin *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = t; InterlockedIncrement(&((F9Pin *)t)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI f9p_ar(IPin *t) { return (ULONG)InterlockedIncrement(&((F9Pin *)t)->ref); }
static ULONG WINAPI f9p_rl(IPin *t) { return (ULONG)InterlockedDecrement(&((F9Pin *)t)->ref); }
static HRESULT WINAPI f9p_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI f9p_rconn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI f9p_disc(IPin *t) { ((F9Pin *)t)->peer = NULL; return S_OK; }
static HRESULT WINAPI f9p_cto(IPin *t, IPin **p) { *p = ((F9Pin *)t)->peer; if (*p) IPin_AddRef(*p); return *p ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI f9p_cmt(IPin *t, AM_MEDIA_TYPE *m) { (void)t;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI f9p_qpi(IPin *t, PIN_INFO *pi) { (void)t; memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_OUTPUT; wcscpy(pi->achName, L"Out"); return S_OK; }
static HRESULT WINAPI f9p_qd(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI f9p_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI f9p_qa(IPin *t, const AM_MEDIA_TYPE *m) { (void)t;(void)m; return S_OK; }
static HRESULT WINAPI f9p_emt(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI f9p_qic(IPin *t, IPin **p, ULONG *n) { (void)t;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI f9p_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI f9p_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI f9p_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI f9p_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t;(void)a;(void)b;(void)r; return S_OK; }
static IPinVtbl g_f9p_vtbl = {
    f9p_qi, f9p_ar, f9p_rl, f9p_conn, f9p_rconn, f9p_disc, f9p_cto, f9p_cmt,
    f9p_qpi, f9p_qd, f9p_qid, f9p_qa, f9p_emt, f9p_qic, f9p_eos, f9p_bf, f9p_ef, f9p_ns
};
typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    REFERENCE_TIME AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} F9_VIH;

static void test_dshow_fullscreen(void)
{
    const GUID *cls[3] = { &kCLSID_VideoRenderer, &kCLSID_VMR7, &kCLSID_VMR9 };
    for (int i = 0; i < 3; i++) {
        IBaseFilter *f = NULL;
        CHECK(CoCreateInstance(cls[i], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f) == S_OK && f,
              "#39b create renderer %d", i);
        if (!f) continue;
        IVideoWindow *vw = NULL;
        if (IBaseFilter_QueryInterface(f, &IID_IVideoWindow, (void **)&vw) == S_OK && vw) {
            LONG v = 99;
            CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == VFW_E_NOT_CONNECTED, "#39b unconnected get %d", i);
            CHECK(IVideoWindow_put_FullScreenMode(vw, 0) == E_NOTIMPL, "#39b unconnected put(0) %d", i);
            CHECK(IVideoWindow_put_FullScreenMode(vw, 7) == E_NOTIMPL, "#39b unconnected put(7) %d", i);
            if (i == 0) {
                IEnumPins *ep = NULL; IPin *inpin = NULL;
                if (SUCCEEDED(IBaseFilter_EnumPins(f, &ep)) && ep) {
                    IEnumPins_Next(ep, 1, &inpin, NULL);
                    IEnumPins_Release(ep);
                }
                if (inpin) {
                    F9Pin dp = { { &g_f9p_vtbl }, 1, inpin };
                    F9_VIH vih; memset(&vih, 0, sizeof(vih));
                    vih.rcSource.right = vih.rcTarget.right = 64;
                    vih.rcSource.bottom = vih.rcTarget.bottom = 48;
                    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    vih.bmiHeader.biWidth = 64; vih.bmiHeader.biHeight = 48;
                    vih.bmiHeader.biPlanes = 1; vih.bmiHeader.biBitCount = 32;
                    vih.bmiHeader.biSizeImage = 64 * 48 * 4;
                    AM_MEDIA_TYPE mt; memset(&mt, 0, sizeof(mt));
                    mt.majortype = kMEDIATYPE_Video_f9; mt.subtype = kMEDIASUBTYPE_RGB32_f9;
                    mt.bFixedSizeSamples = TRUE; mt.lSampleSize = 64 * 48 * 4;
                    mt.formattype = kFORMAT_VideoInfo_f9; mt.cbFormat = sizeof(vih); mt.pbFormat = (BYTE *)&vih;
                    CHECK(IPin_ReceiveConnection(inpin, &dp.iface, &mt) == S_OK, "#39b VR ReceiveConnection");
                    CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == S_OK && v == OAFALSE, "#39b connected get -> OAFALSE");
                    CHECK(IVideoWindow_put_FullScreenMode(vw, 7) == E_NOTIMPL, "#39b connected VR put(7) -> E_NOTIMPL");
                    CHECK(IVideoWindow_put_FullScreenMode(vw, OATRUE) == E_NOTIMPL, "#39b connected VR put(OATRUE) -> E_NOTIMPL");
                    CHECK(IVideoWindow_put_FullScreenMode(vw, OAFALSE) == E_NOTIMPL, "#39b connected VR put(OAFALSE) -> E_NOTIMPL");

                    /* FilterGraph IVideoWindow delegates then falls through on E_NOTIMPL */
                    IGraphBuilder *gb = NULL;
                    if (CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb) == S_OK && gb) {
                        IGraphBuilder_AddFilter(gb, f, L"VR");
                        IVideoWindow *gvw = NULL;
                        if (IGraphBuilder_QueryInterface(gb, &IID_IVideoWindow, (void **)&gvw) == S_OK && gvw) {
                            LONG gv = 99;
                            CHECK(IVideoWindow_get_FullScreenMode(gvw, &gv) == S_OK && gv == OAFALSE, "#39b graph get -> OAFALSE");
                            CHECK(IVideoWindow_put_FullScreenMode(gvw, 7) == E_INVALIDARG, "#39b graph put(7) -> E_INVALIDARG");
                            CHECK(IVideoWindow_put_FullScreenMode(gvw, OAFALSE) == S_FALSE, "#39b graph put(OAFALSE) -> S_FALSE");
                            CHECK(IVideoWindow_put_FullScreenMode(gvw, OATRUE) == S_OK, "#39b graph put(OATRUE) -> S_OK");
                            CHECK(IVideoWindow_get_FullScreenMode(gvw, &gv) == S_OK && gv == OATRUE, "#39b graph get -> OATRUE");
                            CHECK(IVideoWindow_put_FullScreenMode(gvw, OAFALSE) == S_OK, "#39b graph restore -> S_OK");
                            IVideoWindow_Release(gvw);
                        }
                        IGraphBuilder_RemoveFilter(gb, f);
                        IGraphBuilder_Release(gb);
                    }
                    IPin_Disconnect(inpin);
                    IPin_Release(inpin);
                }
            }
            IVideoWindow_Release(vw);
        }
        IBaseFilter_Release(f);
    }
}

/* ================================================================== #39d mfplay SetRate */
static void test_mfplay_rate(void)
{
    HMODULE hmp = LoadLibraryA("mfplay.dll");
    CHECK(hmp != NULL, "#39d load mfplay.dll");
    if (!hmp) return;
    typedef HRESULT (WINAPI *mfp_c_t)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    mfp_c_t pC = (mfp_c_t)(void *)GetProcAddress(hmp, "MFPCreateMediaPlayer");
    void *pl = NULL;
    if (pC && pC(NULL, FALSE, 0, NULL, NULL, &pl) == S_OK && pl) {
        void **vt = *(void ***)pl;
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -1.0f) == S_OK, "#39d SetRate(-1.0f) -> S_OK");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, -9.0f) == S_OK, "#39d SetRate(-9.0f) -> S_OK");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 2.0f) == S_OK, "#39d SetRate(2.0f) -> S_OK");
        CHECK(((HRESULT (WINAPI *)(void *, float))vt[10])(pl, 0.0f) == (HRESULT)0xC00D3702L, "#39d SetRate(0.0f) -> MF_E_OUT_OF_RANGE");
        ((HRESULT (WINAPI *)(void *))vt[38])(pl);
        ((ULONG (WINAPI *)(void *))vt[2])(pl);
    } else {
        CHECK(0, "#39d MFPCreateMediaPlayer");
    }
    FreeLibrary(hmp);
}

/* ================================================================== #40a & #40b mfplat helpers */
typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} F9_TEX2D_DESC;

typedef struct F9Tex2D F9Tex2D;
typedef struct {
    HRESULT (WINAPI *QI)(F9Tex2D *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F9Tex2D *);
    ULONG   (WINAPI *Release)(F9Tex2D *);
    void    (WINAPI *GetDevice)(F9Tex2D *, void **);
    HRESULT (WINAPI *GetPrivateData)(F9Tex2D *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(F9Tex2D *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(F9Tex2D *, REFGUID, const IUnknown *);
    void    (WINAPI *GetType)(F9Tex2D *, UINT *);
    void    (WINAPI *SetEvictionPriority)(F9Tex2D *, UINT);
    UINT    (WINAPI *GetEvictionPriority)(F9Tex2D *);
    void    (WINAPI *GetDesc)(F9Tex2D *, F9_TEX2D_DESC *);
} F9Tex2DVtbl;
struct F9Tex2D { const F9Tex2DVtbl *v; LONG ref; int has_dxgi_surface; F9_TEX2D_DESC desc; };

static HRESULT WINAPI f9t_qi(F9Tex2D *t, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D11Texture2D) ||
        (t->has_dxgi_surface && IsEqualIID(r, &kIID_IDXGISurface))) {
        *o = t; InterlockedIncrement(&t->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI f9t_ar(F9Tex2D *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI f9t_rl(F9Tex2D *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static void WINAPI f9t_gdev(F9Tex2D *t, void **d) { (void)t; if (d) *d = NULL; }
static HRESULT WINAPI f9t_gpd(F9Tex2D *t, REFGUID g, UINT *s, void *d) { (void)t;(void)g;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI f9t_spd(F9Tex2D *t, REFGUID g, UINT s, const void *d) { (void)t;(void)g;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI f9t_spdi(F9Tex2D *t, REFGUID g, const IUnknown *u) { (void)t;(void)g;(void)u; return E_NOTIMPL; }
static void WINAPI f9t_gty(F9Tex2D *t, UINT *ty) { (void)t; if (ty) *ty = 3; }
static void WINAPI f9t_sep(F9Tex2D *t, UINT p) { (void)t;(void)p; }
static UINT WINAPI f9t_gep(F9Tex2D *t) { (void)t; return 0; }
static void WINAPI f9t_gdesc(F9Tex2D *t, F9_TEX2D_DESC *d) { if (d) *d = t->desc; }
static const F9Tex2DVtbl g_f9t_vtbl = {
    f9t_qi, f9t_ar, f9t_rl, f9t_gdev, f9t_gpd, f9t_spd, f9t_spdi, f9t_gty, f9t_sep, f9t_gep, f9t_gdesc
};

typedef struct F9DXGIBuf F9DXGIBuf;
typedef struct {
    HRESULT (WINAPI *QI)(F9DXGIBuf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F9DXGIBuf *);
    ULONG   (WINAPI *Release)(F9DXGIBuf *);
    HRESULT (WINAPI *GetResource)(F9DXGIBuf *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(F9DXGIBuf *, UINT *);
    HRESULT (WINAPI *GetUnknown)(F9DXGIBuf *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(F9DXGIBuf *, REFIID, IUnknown *);
} F9DXGIBufVtbl;
struct F9DXGIBuf { const F9DXGIBufVtbl *v; };

static void test_mf_helpers(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "#40 load mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *stg_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *ws_t)(void *, void *, void *, void *, void *, void *, void **);
    stg_t pStg = (stg_t)(void *)GetProcAddress(hmf, "MFCreateStagingSurfaceWrapper");
    ws_t  pWs  = (ws_t)(void *)GetProcAddress(hmf, "MFWrapSocket");
    CHECK(pStg && pWs, "#40 mfplat helper exports");

    /* #40b: MFCreateStagingSurfaceWrapper */
    if (pStg) {
        void *outp = (void *)(uintptr_t)1;
        CHECK(pStg(NULL, NULL, NULL) == E_POINTER, "#40b NULL out -> E_POINTER");
        CHECK(pStg(NULL, NULL, &outp) == E_POINTER && outp == NULL, "#40b NULL surf -> E_POINTER");

        F9Tex2D t_no = { &g_f9t_vtbl, 1, 0, { 16, 8, 1, 1, 87, 1, 0, 3, 0, 0, 0 } };
        IMFMediaBuffer *mb = (IMFMediaBuffer *)(uintptr_t)1;
        CHECK(pStg(&t_no, NULL, (void **)&mb) == E_NOINTERFACE && mb == NULL && t_no.ref == 1,
              "#40b Tex2D without IDXGISurface -> E_NOINTERFACE ref=%ld", (long)t_no.ref);

        F9Tex2D t_ok = { &g_f9t_vtbl, 1, 1, { 16, 8, 1, 1, 87, 1, 0, 3, 0, 0, 0 } };
        mb = NULL;
        CHECK(pStg(&t_ok, NULL, (void **)&mb) == S_OK && mb != NULL, "#40b Tex2D+IDXGISurface -> S_OK");
        if (mb) {
            DWORD maxl = 0;
            CHECK(IMFMediaBuffer_GetMaxLength(mb, &maxl) == S_OK && maxl == 16u * 8u * 4u, "#40b GetMaxLength=%lu", (unsigned long)maxl);
            F9DXGIBuf *dx = NULL;
            if (IMFMediaBuffer_QueryInterface(mb, &kIID_IMFDXGIBuffer, (void **)&dx) == S_OK && dx) {
                void *res = NULL;
                CHECK(dx->v->GetResource(dx, &kIID_ID3D11Texture2D, &res) == S_OK && res == &t_ok, "#40b GetResource matches");
                if (res) ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
                dx->v->Release(dx);
            }
            IMFMediaBuffer_Release(mb);
        }
        CHECK(t_ok.ref == 1, "#40b texture ref restored (%ld)", (long)t_ok.ref);
    }

    /* #40a: MFWrapSocket (currently under MFSTARTUP_NOSOCKET from main!) */
    if (pWs) {
        void *outp = NULL;
        CHECK(pWs(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == (HRESULT)0xC00D36B0L, "#40a NOSOCKET NULL -> 0xC00D36B0");
        CHECK(pWs((void *)(uintptr_t)INVALID_SOCKET, NULL, NULL, NULL, NULL, NULL, &outp) == (HRESULT)0xC00D36B0L,
              "#40a NOSOCKET INVALID_SOCKET -> 0xC00D36B0");

        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
        int slen = (int)sizeof(sa);
        if (srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            getsockname(srv, (struct sockaddr *)&sa, &slen) == 0 && listen(srv, 1) == 0) {
            SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                SOCKET acc = accept(srv, NULL, NULL);
                if (acc != INVALID_SOCKET) {
                    IMFByteStream *bs = NULL;
                    CHECK(pWs((void *)(uintptr_t)cli, NULL, NULL, NULL, NULL, NULL, (void **)&bs) == (HRESULT)0xC00D36B0L && bs == NULL,
                          "#40a NOSOCKET valid socket -> 0xC00D36B0");

                    /* Now elevate to MFSTARTUP_FULL -> full wrap & loopback I/O */
                    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "#40a MFStartup(FULL)");
                    CHECK(pWs(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "#40a FULL NULL out -> E_POINTER");
                    CHECK(pWs((void *)(uintptr_t)INVALID_SOCKET, NULL, NULL, NULL, NULL, NULL, &outp) == E_INVALIDARG,
                          "#40a FULL INVALID_SOCKET -> E_INVALIDARG");
                    CHECK(pWs((void *)(uintptr_t)cli, NULL, NULL, NULL, NULL, NULL, (void **)&bs) == S_OK && bs != NULL,
                          "#40a FULL valid socket -> S_OK");
                    if (bs) {
                        ULONG wr = 0, rd = 0;
                        char pbuf[16] = {0}; BYTE rbuf[16] = {0};
                        CHECK(IMFByteStream_Write(bs, (const BYTE *)"F9WRAP_OK", 9, &wr) == S_OK && wr == 9, "#40a Write");
                        CHECK(recv(acc, pbuf, 9, 0) == 9 && memcmp(pbuf, "F9WRAP_OK", 9) == 0, "#40a peer recv");
                        send(acc, "PONG_F9", 7, 0);
                        CHECK(IMFByteStream_Read(bs, rbuf, 7, &rd) == S_OK && rd == 7 && memcmp(rbuf, "PONG_F9", 7) == 0,
                              "#40a Read");
                        IUnknown *pl = NULL;
                        CHECK(IMFByteStream_QueryInterface(bs, &kIID_IMFNetProxyLocator, (void **)&pl) == S_OK && pl != NULL,
                              "#40a QI IMFNetProxyLocator");
                        if (pl) IUnknown_Release(pl);
                        IMFByteStream_Close(bs);
                        IMFByteStream_Release(bs);
                    }
                    CHECK(MFShutdown() == S_OK, "#40a MFShutdown(FULL)");
                    bs = NULL;
                    CHECK(pWs((void *)(uintptr_t)cli, NULL, NULL, NULL, NULL, NULL, (void **)&bs) == (HRESULT)0xC00D36B0L && bs == NULL,
                          "#40a post-shutdown back to NOSOCKET -> 0xC00D36B0");
                    closesocket(acc);
                }
                closesocket(cli);
            }
        }
        if (srv != INVALID_SOCKET) closesocket(srv);
    }
    FreeLibrary(hmf);
}

/* ================================================================== #40c GenericDmoMft */
typedef struct { DWORD id; void *pSample; DWORD dwStatus; void *pEvents; } F9_MFT_OUT;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad0[12];
    HRESULT (WINAPI *SetInputType)(void *, DWORD, IMFMediaType *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, IMFMediaType *, DWORD);
    void   *pad1[7];
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, IMFSample *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, F9_MFT_OUT *, DWORD *);
} F9MftVtbl;

static void test_dmo_mft_types(void)
{
    void *mft = NULL;
    CHECK(CoCreateInstance(&kCLSID_CColorControlDmo, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform_f9, &mft) == S_OK && mft,
          "#40c create CColorControlDmo");
    if (!mft) return;
    const F9MftVtbl *mv = *(const F9MftVtbl **)mft;
    IMFSample *ins = NULL, *outs = NULL;
    IMFMediaBuffer *inb = NULL, *outb = NULL;
    IMFMediaType *mt = NULL;
    if (SUCCEEDED(MFCreateSample(&ins)) && SUCCEEDED(MFCreateMemoryBuffer(32, &inb)) &&
        SUCCEEDED(MFCreateSample(&outs)) && SUCCEEDED(MFCreateMemoryBuffer(32, &outb)) &&
        SUCCEEDED(MFCreateMediaType(&mt))) {
        BYTE *p = NULL;
        if (IMFMediaBuffer_Lock(inb, &p, NULL, NULL) == S_OK && p) {
            memcpy(p, "DMO_F9_OK!", 10);
            IMFMediaBuffer_Unlock(inb);
            IMFMediaBuffer_SetCurrentLength(inb, 10);
        }
        IMFSample_AddBuffer(ins, inb);
        IMFSample_AddBuffer(outs, outb);
        F9_MFT_OUT odb = { 0, outs, 0, NULL };
        DWORD st = 0;

        CHECK(mv->ProcessInput(mft, 99, NULL, 0) == E_POINTER, "#40c NULL sample -> E_POINTER");
        CHECK(mv->ProcessInput(mft, 99, ins, 0) == (HRESULT)0xC00D36B3L, "#40c bad stream -> MF_E_INVALIDSTREAMNUMBER");
        CHECK(mv->ProcessInput(mft, 0, ins, 0) == (HRESULT)0xC00D6D60L, "#40c ProcessInput no types -> MF_E_TRANSFORM_TYPE_NOT_SET");
        CHECK(mv->ProcessOutput(mft, 0, 1, &odb, &st) == (HRESULT)0xC00D6D60L, "#40c ProcessOutput no types -> MF_E_TRANSFORM_TYPE_NOT_SET");

        /* Only input type set -> still MF_E_TRANSFORM_TYPE_NOT_SET */
        CHECK(mv->SetInputType(mft, 0, mt, 0) == S_OK, "#40c SetInputType");
        CHECK(mv->ProcessInput(mft, 0, ins, 0) == (HRESULT)0xC00D6D60L, "#40c ProcessInput only input type -> MF_E_TRANSFORM_TYPE_NOT_SET");

        /* Both input + output types set -> roundtrip succeeds */
        CHECK(mv->SetOutputType(mft, 0, mt, 0) == S_OK, "#40c SetOutputType");
        CHECK(mv->ProcessInput(mft, 0, ins, 0) == S_OK, "#40c ProcessInput both types -> S_OK");
        CHECK(mv->ProcessOutput(mft, 0, 1, &odb, &st) == S_OK, "#40c ProcessOutput -> S_OK");
        BYTE *op = NULL; DWORD olen = 0;
        if (IMFMediaBuffer_Lock(outb, &op, NULL, &olen) == S_OK && op) {
            CHECK(olen == 10 && memcmp(op, "DMO_F9_OK!", 10) == 0, "#40c output payload matches (len=%lu)", (unsigned long)olen);
            IMFMediaBuffer_Unlock(outb);
        }

        /* Clearing output type restores MF_E_TRANSFORM_TYPE_NOT_SET */
        CHECK(mv->SetOutputType(mft, 0, NULL, 0) == S_OK, "#40c clear output type");
        CHECK(mv->ProcessInput(mft, 0, ins, 0) == (HRESULT)0xC00D6D60L, "#40c ProcessInput after clear -> MF_E_TRANSFORM_TYPE_NOT_SET");
    }
    if (mt) IMFMediaType_Release(mt);
    if (inb) IMFMediaBuffer_Release(inb);
    if (ins) IMFSample_Release(ins);
    if (outb) IMFMediaBuffer_Release(outb);
    if (outs) IMFSample_Release(outs);
    ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
}

/* ================================================================== #41a wmvcore ASF strictness */
static const uint8_t kValidAsf[] = {
    /* Header Object (30B), hdr_sz = 178 */
    0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    178,0,0,0,0,0,0,0, 2,0,0,0, 1,2,
    /* File Properties Object (104B) */
    0xA1,0xDC,0xAB,0x8C,0x47,0xA9,0xCF,0x11,0x8E,0xE4,0x00,0xC0,0x0C,0x20,0x53,0x65,
    104,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    244,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 1,0,0,0,0,0,0,0,
    0x80,0x96,0x98,0x00,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0, 0,4,0,0, 0,4,0,0, 0x00,0xFA,0x00,0x00,
    /* Content Description Object (44B: L"Seed\0") */
    0x33,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    44,0,0,0,0,0,0,0, 10,0, 0,0, 0,0, 0,0, 0,0,
    'S',0,'e',0,'e',0,'d',0,0,0,
    /* Data Object (66B) */
    0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    66,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 1,0,0,0,0,0,0,0, 1,1,
    1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
};

static HRESULT open_asf_once(HRESULT (WINAPI *pEd)(IWMMetadataEditor **), const WCHAR *path)
{
    IWMMetadataEditor *ed = NULL;
    if (pEd(&ed) != S_OK || !ed) return E_FAIL;
    HRESULT hr = IWMMetadataEditor_Open(ed, path);
    if (SUCCEEDED(hr)) IWMMetadataEditor_Close(ed);
    IWMMetadataEditor_Release(ed);
    return hr;
}

static void test_wmvcore_asf(void)
{
    HMODULE hw = LoadLibraryA("wmvcore.dll");
    CHECK(hw != NULL, "#41a load wmvcore.dll");
    if (!hw) return;
    typedef HRESULT (WINAPI *ed_t)(IWMMetadataEditor **);
    ed_t pEd = (ed_t)(void *)GetProcAddress(hw, "WMCreateEditor");
    if (!pEd) { FreeLibrary(hw); return; }

    WCHAR p[MAX_PATH];
    _snwprintf(p, MAX_PATH, L"%ls\\f9_test.asf", g_tmp);

    /* 1. <16B truncated -> NS_E_FILE_READ (0xC00D0019) */
    write_all_w(p, kValidAsf, 5);
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D0019L, "#41a 5B file -> NS_E_FILE_READ");

    /* 2. Bad top-level GUID -> NS_E_UNRECOGNIZED_STREAM_TYPE (0xC00D0026) */
    uint8_t buf[300];
    memcpy(buf, kValidAsf, sizeof(kValidAsf));
    buf[3] = 0x01;
    write_all_w(p, buf, sizeof(kValidAsf));
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D0026L, "#41a bad GUID -> NS_E_UNRECOGNIZED_STREAM_TYPE");

    /* 3. Corrupt Header sub-object size -> ASF_E_BUFFERTOOSMALL (0xC00D07D1) */
    memcpy(buf, kValidAsf, sizeof(kValidAsf));
    buf[53] = 0xFF;
    write_all_w(p, buf, sizeof(kValidAsf));
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D07D1L, "#41a corrupt sub-obj size -> ASF_E_BUFFERTOOSMALL");

    /* 4. Truncated file (hdr_sz > file_sz) -> ASF_E_INVALIDHEADER (0xC00D07E2) */
    write_all_w(p, kValidAsf, 53);
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D07E2L, "#41a truncated header -> 0xC00D07E2");

    /* 5. Corrupt Data Object GUID -> ASF_E_INVALIDHEADER (0xC00D07E2) */
    memcpy(buf, kValidAsf, sizeof(kValidAsf));
    buf[178] ^= 0xFF;
    write_all_w(p, buf, sizeof(kValidAsf));
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D07E2L, "#41a corrupt Data GUID -> 0xC00D07E2");

    /* 6. Trailing garbage after Data Object -> ASF_E_INVALIDHEADER (0xC00D07E2) */
    memcpy(buf, kValidAsf, sizeof(kValidAsf));
    memset(buf + sizeof(kValidAsf), 0xAB, 40);
    write_all_w(p, buf, sizeof(kValidAsf) + 40);
    CHECK(open_asf_once(pEd, p) == (HRESULT)0xC00D07E2L, "#41a trailing garbage -> 0xC00D07E2");

    /* 7. Valid ASF Open -> read Title -> modify -> Flush -> re-Open roundtrip */
    write_all_w(p, kValidAsf, sizeof(kValidAsf));
    IWMMetadataEditor *ed = NULL;
    if (pEd(&ed) == S_OK && ed) {
        CHECK(IWMMetadataEditor_Open(ed, p) == S_OK, "#41a valid ASF Open");
        IWMHeaderInfo3 *hi = NULL;
        if (IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi) {
            WCHAR title[64] = {0}; WORD strm = 0, cb = sizeof(title); WMT_ATTR_DATATYPE dt = 0;
            CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &strm, L"Title", &dt, (BYTE *)title, &cb) == S_OK &&
                  wcscmp(title, L"Seed") == 0, "#41a initial Title == Seed");
            const WCHAR *nt = L"WaveF9";
            CHECK(IWMHeaderInfo3_SetAttribute(hi, 0, L"Title", WMT_TYPE_STRING, (const BYTE *)nt,
                  (WORD)((wcslen(nt) + 1) * sizeof(WCHAR))) == S_OK, "#41a SetAttribute Title");
            IWMHeaderInfo3_Release(hi);
        }
        CHECK(IWMMetadataEditor_Flush(ed) == S_OK, "#41a Flush");
        CHECK(IWMMetadataEditor_Close(ed) == S_OK, "#41a Close");
        IWMMetadataEditor_Release(ed);
    }
    ed = NULL;
    if (pEd(&ed) == S_OK && ed) {
        CHECK(IWMMetadataEditor_Open(ed, p) == S_OK, "#41a re-Open flushed ASF");
        IWMHeaderInfo3 *hi = NULL;
        if (IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi) {
            WCHAR title[64] = {0}; WORD strm = 0, cb = sizeof(title); WMT_ATTR_DATATYPE dt = 0;
            CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &strm, L"Title", &dt, (BYTE *)title, &cb) == S_OK &&
                  wcscmp(title, L"WaveF9") == 0, "#41a persisted Title == WaveF9");
            IWMHeaderInfo3_Release(hi);
        }
        IWMMetadataEditor_Close(ed);
        IWMMetadataEditor_Release(ed);
    }
    DeleteFileW(p);
    FreeLibrary(hw);
}

/* ================================================================== #41b mfsource WAV strictness */
static const uint8_t kValidWav[] = {
    'R','I','F','F', 68,0,0,0, 'W','A','V','E',
    'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1F,0,0, 0x40,0x1F,0,0, 1,0, 8,0,
    'd','a','t','a', 32,0,0,0,
    0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80, 0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80,
    0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80, 0x80,0x80,0x90,0xA0,0x80,0x60,0x70,0x80
};

static HRESULT resolve_wav_bytes(const WCHAR *path, const uint8_t *data, DWORD len, UINT32 *out_sr)
{
    if (out_sr) *out_sr = 0;
    write_all_w(path, data, len);
    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, 0, path, &bs);
    if (SUCCEEDED(hr) && bs) {
        IMFSourceResolver *sr = NULL;
        if (SUCCEEDED(MFCreateSourceResolver(&sr)) && sr) {
            MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
            IUnknown *obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(sr, bs, path, MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
            if (SUCCEEDED(hr) && obj) {
                CHECK(ot == MF_OBJECT_MEDIASOURCE, "#41b ot == MEDIASOURCE");
                if (out_sr) {
                    IMFMediaSource *ms = NULL;
                    if (IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms) {
                        IMFPresentationDescriptor *pd = NULL;
                        if (IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd) {
                            BOOL sel = FALSE; IMFStreamDescriptor *sd = NULL;
                            if (IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd) == S_OK && sd) {
                                IMFMediaTypeHandler *mth = NULL;
                                if (IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth) == S_OK && mth) {
                                    IMFMediaType *mt = NULL;
                                    if (IMFMediaTypeHandler_GetCurrentMediaType(mth, &mt) == S_OK && mt) {
                                        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, out_sr);
                                        IMFMediaType_Release(mt);
                                    }
                                    IMFMediaTypeHandler_Release(mth);
                                }
                                IMFStreamDescriptor_Release(sd);
                            }
                            IMFPresentationDescriptor_Release(pd);
                        }
                        IMFMediaSource_Shutdown(ms);
                        IMFMediaSource_Release(ms);
                    }
                }
                IUnknown_Release(obj);
            }
            IMFSourceResolver_Release(sr);
        }
        IMFByteStream_Close(bs);
        IMFByteStream_Release(bs);
    }
    DeleteFileW(path);
    return hr;
}

typedef struct {
    IMFByteStream iface;
    LONG ref;
    const BYTE *data;
    QWORD len;
    QWORD pos;
    int read_calls;
    int fail_get_pos_after;
    int overreport_got_after;
} F9MemBS;

static HRESULT STDMETHODCALLTYPE f9mbs_qi(IMFByteStream *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        *out = self;
        InterlockedIncrement(&((F9MemBS *)self)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE f9mbs_addref(IMFByteStream *self)
{
    return (ULONG)InterlockedIncrement(&((F9MemBS *)self)->ref);
}
static ULONG STDMETHODCALLTYPE f9mbs_release(IMFByteStream *self)
{
    return (ULONG)InterlockedDecrement(&((F9MemBS *)self)->ref);
}
static HRESULT STDMETHODCALLTYPE f9mbs_caps(IMFByteStream *self, DWORD *caps)
{
    (void)self;
    if (!caps) return E_POINTER;
    *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_get_len(IMFByteStream *self, QWORD *len)
{
    if (!len) return E_POINTER;
    *len = ((F9MemBS *)self)->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_set_len(IMFByteStream *self, QWORD len)
{
    (void)self; (void)len;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_get_pos(IMFByteStream *self, QWORD *pos)
{
    F9MemBS *s = (F9MemBS *)self;
    if (!pos) return E_POINTER;
    if (s->fail_get_pos_after > 0 && s->read_calls >= s->fail_get_pos_after) {
        *pos = 0xFFFFFFFFFFFFFF00ULL;
        return E_FAIL;
    }
    *pos = s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_set_pos(IMFByteStream *self, QWORD pos)
{
    F9MemBS *s = (F9MemBS *)self;
    s->pos = pos <= s->len ? pos : s->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_is_eos(IMFByteStream *self, BOOL *eos)
{
    F9MemBS *s = (F9MemBS *)self;
    if (!eos) return E_POINTER;
    *eos = (s->pos >= s->len) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_read(IMFByteStream *self, BYTE *buf, ULONG cb, ULONG *got)
{
    F9MemBS *s = (F9MemBS *)self;
    s->read_calls++;
    if (!got) return E_POINTER;
    QWORD avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = (ULONG)(avail < cb ? avail : cb);
    if (buf && take > 0) memcpy(buf, s->data + s->pos, take);
    s->pos += take;
    if (s->overreport_got_after > 0 && s->read_calls >= s->overreport_got_after)
        *got = cb + 1024u;
    else
        *got = take;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_begin_read(IMFByteStream *self, BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *st)
{
    (void)self; (void)b; (void)cb; (void)c; (void)st;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_end_read(IMFByteStream *self, IMFAsyncResult *r, ULONG *got)
{
    (void)self; (void)r; (void)got;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_write(IMFByteStream *self, const BYTE *b, ULONG cb, ULONG *w)
{
    (void)self; (void)b; (void)cb; (void)w;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_begin_write(IMFByteStream *self, const BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *st)
{
    (void)self; (void)b; (void)cb; (void)c; (void)st;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_end_write(IMFByteStream *self, IMFAsyncResult *r, ULONG *w)
{
    (void)self; (void)r; (void)w;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE f9mbs_seek(IMFByteStream *self, MFBYTESTREAM_SEEK_ORIGIN orig, LONGLONG off, DWORD fl, QWORD *pos)
{
    F9MemBS *s = (F9MemBS *)self;
    (void)fl;
    LONGLONG base = (orig == msoBegin) ? 0 : (LONGLONG)s->pos;
    LONGLONG np = base + off;
    if (np < 0) np = 0;
    if ((QWORD)np > s->len) np = (LONGLONG)s->len;
    s->pos = (QWORD)np;
    if (pos) *pos = s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE f9mbs_flush(IMFByteStream *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE f9mbs_close(IMFByteStream *self) { (void)self; return S_OK; }

static IMFByteStreamVtbl g_f9mbs_vtbl = {
    f9mbs_qi, f9mbs_addref, f9mbs_release,
    f9mbs_caps, f9mbs_get_len, f9mbs_set_len,
    f9mbs_get_pos, f9mbs_set_pos, f9mbs_is_eos,
    f9mbs_read, f9mbs_begin_read, f9mbs_end_read,
    f9mbs_write, f9mbs_begin_write, f9mbs_end_write,
    f9mbs_seek, f9mbs_flush, f9mbs_close
};

static void test_mfsource_wav(void)
{
    WCHAR wp[MAX_PATH];
    _snwprintf(wp, MAX_PATH, L"%ls\\f9_wav.wav", g_tmp);

    /* 1. Valid PCM WAV */
    UINT32 sr = 0;
    CHECK(resolve_wav_bytes(wp, kValidWav, sizeof(kValidWav), &sr) == S_OK && sr == 8000u,
          "#41b valid WAV sr=%u", (unsigned)sr);

    /* 2. Invalid PCM wBitsPerSample = 144 -> MF_E_UNSUPPORTED_BYTESTREAM_TYPE */
    uint8_t bad_bps[sizeof(kValidWav)];
    memcpy(bad_bps, kValidWav, sizeof(kValidWav));
    bad_bps[34] = 144; bad_bps[35] = 0;
    CHECK(resolve_wav_bytes(wp, bad_bps, sizeof(bad_bps), NULL) == (HRESULT)0xC00D36C4L,
          "#41b PCM bps=144 -> MF_E_UNSUPPORTED_BYTESTREAM_TYPE");

    /* 3. Valid PCM with unsigned sample rate >= 2^31 (0x90808080) -> S_OK & preserves exact rate */
    uint8_t high_sr[sizeof(kValidWav)];
    memcpy(high_sr, kValidWav, sizeof(kValidWav));
    high_sr[24] = 0x80; high_sr[25] = 0x80; high_sr[26] = 0x80; high_sr[27] = 0x90;
    sr = 0;
    CHECK(resolve_wav_bytes(wp, high_sr, sizeof(high_sr), &sr) == S_OK && sr == 0x90808080u,
          "#41b PCM high unsigned sr -> S_OK sr=0x%08x", (unsigned)sr);

    /* 4. Corrupt RIFF magic -> MF_E_UNSUPPORTED_BYTESTREAM_TYPE */
    uint8_t bad_magic[sizeof(kValidWav)];
    memcpy(bad_magic, kValidWav, sizeof(kValidWav));
    bad_magic[3] = 'N';
    CHECK(resolve_wav_bytes(wp, bad_magic, sizeof(bad_magic), NULL) == (HRESULT)0xC00D36C4L,
          "#41b bad RIFF magic -> MF_E_UNSUPPORTED_BYTESTREAM_TYPE");

    /* 5. Review regressions (#6767 Findings 2 & 3):
     *    - High-SR WAV MediaSource::Shutdown() must immediately drop io_bytes_/guest IMFByteStream ref before Release()
     *    - WavSrPatchStream::Read must clamp *got > n (no OOB) and skip patching if GetCurrentPosition fails */
    {
        F9MemBS mbs;
        memset(&mbs, 0, sizeof(mbs));
        mbs.iface.lpVtbl = &g_f9mbs_vtbl;
        mbs.ref = 1;
        mbs.data = high_sr;
        mbs.len = sizeof(high_sr);

        IMFSourceResolver *sres = NULL;
        if (SUCCEEDED(MFCreateSourceResolver(&sres)) && sres) {
            MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
            IUnknown *obj = NULL;
            HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(sres, &mbs.iface, L"mem.wav",
                                                                      MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
            CHECK(hr == S_OK && obj != NULL, "#41b-rev2 custom BS high-SR WAV open hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && obj) {
                CHECK(mbs.ref > 1, "#41b-rev2 source holds BS ref (%ld)", (long)mbs.ref);
                IMFMediaSource *ms = NULL;
                if (IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms) {
                    CHECK(IMFMediaSource_Shutdown(ms) == S_OK, "#41b-rev2 Shutdown");
                    /* Must drop both bytes_ and io_bytes_ immediately on Shutdown(), before Release()! */
                    CHECK(mbs.ref == 1, "#41b-rev2 BS ref dropped to 1 on Shutdown (got %ld)", (long)mbs.ref);
                    IMFMediaSource_Release(ms);
                }
                IUnknown_Release(obj);
            }
            CHECK(mbs.ref == 1, "#41b-rev2 final BS ref == 1 (%ld)", (long)mbs.ref);

            /* Hostile *got > n (overreport) inside WavSrPatchStream::Read must clamp without OOB or ref leak */
            memset(&mbs, 0, sizeof(mbs));
            mbs.iface.lpVtbl = &g_f9mbs_vtbl;
            mbs.ref = 1;
            mbs.data = high_sr;
            mbs.len = sizeof(high_sr);
            mbs.overreport_got_after = 3; /* fires on WavSrPatchStream::Read (after hdr probe + initial tt_av_open) */
            obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(sres, &mbs.iface, L"mem_ovf.wav",
                                                              MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
            if (SUCCEEDED(hr) && obj) {
                IMFMediaSource *ms = NULL;
                if (IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms) {
                    IMFMediaSource_Shutdown(ms);
                    IMFMediaSource_Release(ms);
                }
                IUnknown_Release(obj);
            }
            CHECK(mbs.read_calls >= 3 && mbs.ref == 1,
                  "#41b-rev3a overreport *got>n hit patch stream & survived (reads=%d ref=%ld)",
                  mbs.read_calls, (long)mbs.ref);

            /* Failing GetCurrentPosition on WavSrPatchStream::Read must skip patching -> high_sr rejected cleanly */
            memset(&mbs, 0, sizeof(mbs));
            mbs.iface.lpVtbl = &g_f9mbs_vtbl;
            mbs.ref = 1;
            mbs.data = high_sr;
            mbs.len = sizeof(high_sr);
            mbs.fail_get_pos_after = 2; /* fails on WavSrPatchStream::Read GetCurrentPosition after 2 reads */
            obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(sres, &mbs.iface, L"mem_nopos.wav",
                                                              MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
            CHECK(hr == (HRESULT)0xC00D36C4L && obj == NULL && mbs.read_calls >= 3 && mbs.ref == 1,
                  "#41b-rev3b failing GetCurrentPosition skips patch (hr=0x%lx reads=%d ref=%ld)",
                  (unsigned long)hr, mbs.read_calls, (long)mbs.ref);

            IMFSourceResolver_Release(sres);
        }
    }
}

/* ================================================================== #41c msdelta GetDeltaInfoB */
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } F9_DIN;
typedef struct { void *lpStart; SIZE_T uSize; } F9_DOUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } F9_DHASH;
typedef struct {
    int64_t FileTypeSet, FileType, Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    F9_DHASH TargetHash;
} F9_DHDR;

static void test_msdelta_pa30(void)
{
    HMODULE hm = LoadLibraryA("msdelta.dll");
    CHECK(hm != NULL, "#41c load msdelta.dll");
    if (!hm) return;
    typedef BOOL (WINAPI *create_t)(int64_t, int64_t, int64_t, F9_DIN, F9_DIN, F9_DIN, F9_DIN, F9_DIN, const FILETIME *, DWORD, F9_DOUT *);
    typedef BOOL (WINAPI *info_t)(F9_DIN, F9_DHDR *);
    typedef BOOL (WINAPI *apply_t)(int64_t, F9_DIN, F9_DIN, F9_DOUT *);
    typedef BOOL (WINAPI *free_t)(LPVOID);
    create_t pCreate = (create_t)(void *)GetProcAddress(hm, "CreateDeltaB");
    info_t   pInfo   = (info_t)(void *)GetProcAddress(hm, "GetDeltaInfoB");
    apply_t  pApply  = (apply_t)(void *)GetProcAddress(hm, "ApplyDeltaB");
    free_t   pFree   = (free_t)(void *)GetProcAddress(hm, "DeltaFree");
    CHECK(pCreate && pInfo && pApply && pFree, "#41c msdelta exports");
    if (!pCreate || !pInfo || !pApply || !pFree) { FreeLibrary(hm); return; }

    /* 1. Legacy synthetic 128B PA30_HDR_ must fail with ERROR_INVALID_DATA (13) */
    uint8_t leg[135];
    memset(leg, 0, sizeof(leg));
    memcpy(leg, "PA30", 4);
    leg[4] = 1; leg[8] = 1; leg[16] = 1; leg[32] = 2;
    leg[48] = 0x03; leg[49] = 0x80; leg[52] = 16; leg[96] = 1;
    leg[128] = 1; leg[129] = 2; leg[133] = 'h'; leg[134] = 'i';
    F9_DIN in_leg = { leg, sizeof(leg), FALSE };
    F9_DHDR hdr; memset(&hdr, 0, sizeof(hdr));
    SetLastError(0);
    CHECK(!pInfo(in_leg, &hdr) && GetLastError() == ERROR_INVALID_DATA && hdr.TargetSize == 0,
          "#41c legacy 128B PA30 rejected gle=%lu", (unsigned long)GetLastError());

    /* 2. PA19 header accepted */
    static const uint8_t kPa19[36] = {
        'P','A','1','9', 0,0,1,0, 4,0,0,0, 1,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 16,0,0,0, 't','e','s','t'
    };
    F9_DIN in19 = { kPa19, sizeof(kPa19), FALSE };
    memset(&hdr, 0, sizeof(hdr));
    CHECK(pInfo(in19, &hdr) == TRUE, "#41c PA19 GetDeltaInfoB -> TRUE");

    /* 3. Real CreateDeltaB PA30 -> GetDeltaInfoB -> ApplyDeltaB roundtrip */
    static const char kSrc[] = "MSDELTA_WAVE_F9_SOURCE_DATA_000111222333";
    static const char kTgt[] = "MSDELTA_WAVE_F9_TARGET_DATA_999888777666_OK!";
    F9_DIN sin = { kSrc, sizeof(kSrc) - 1, FALSE };
    F9_DIN tin = { kTgt, sizeof(kTgt) - 1, FALSE };
    F9_DIN ein = { NULL, 0, FALSE };
    FILETIME ft = { 0xCAFE0001u, 0x01DB0002u };
    F9_DOUT dout = { NULL, 0 };
    CHECK(pCreate(1, 0, 0, sin, tin, ein, ein, ein, &ft, 0x8003u /* MD5 */, &dout) && dout.lpStart != NULL,
          "#41c CreateDeltaB real PA30");
    if (dout.lpStart) {
        F9_DIN din = { dout.lpStart, dout.uSize, FALSE };
        memset(&hdr, 0, sizeof(hdr));
        CHECK(pInfo(din, &hdr) && hdr.TargetSize == sizeof(kTgt) - 1 && hdr.TargetHash.HashSize == 16 &&
              hdr.TargetFileTime.dwLowDateTime == 0xCAFE0001u, "#41c GetDeltaInfoB real PA30");
        F9_DOUT aout = { NULL, 0 };
        CHECK(pApply(0, sin, din, &aout) && aout.lpStart && aout.uSize == sizeof(kTgt) - 1 &&
              memcmp(aout.lpStart, kTgt, aout.uSize) == 0, "#41c ApplyDeltaB real PA30 roundtrip");
        if (aout.lpStart) pFree(aout.lpStart);
        pFree(dout.lpStart);
    }
    FreeLibrary(hm);
}

/* ================================================================== #41d setupapi_inf */
static void test_setupapi_driver_ver(void)
{
    HMODULE hsp = LoadLibraryA("setupapi.dll");
    CHECK(hsp != NULL, "#41d load setupapi.dll");
    if (!hsp) return;
    typedef HANDLE (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
    typedef void   (WINAPI *close_t)(HANDLE);
    typedef BOOL   (WINAPI *date_t)(HANDLE, LPCWSTR, FILETIME *);
    typedef BOOL   (WINAPI *ver_t)(HANDLE, LPCWSTR, uint64_t *);
    open_t  pOpen  = (open_t)(void *)GetProcAddress(hsp, "SetupOpenInfFileW");
    close_t pClose = (close_t)(void *)GetProcAddress(hsp, "SetupCloseInfFile");
    date_t  pDate  = (date_t)(void *)GetProcAddress(hsp, "pSetupGetDriverDate");
    ver_t   pVer   = (ver_t)(void *)GetProcAddress(hsp, "pSetupGetDriverVersion");
    CHECK(pOpen && pClose && pDate && pVer, "#41d setupapi exports");
    if (!pOpen || !pClose || !pDate || !pVer) { FreeLibrary(hsp); return; }

    static const char kInf[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n"
        "DriverVer=06/15/2024,10.20.30.40\r\n"
        "[DefaultInstall]\r\n"
        "[BadVer]\r\nDriverVer=01/15/2025,1.2.3.4.\r\n"
        "[BadJunk]\r\nDriverVer=01/15/2025,1.bad\r\n";
    WCHAR ip[MAX_PATH];
    _snwprintf(ip, MAX_PATH, L"%ls\\f9_drv.inf", g_tmp);
    write_all_w(ip, kInf, (DWORD)(sizeof(kInf) - 1));

    /* INVALID_HANDLE_VALUE -> FALSE, GLE=0 */
    FILETIME ft = { 1, 1 };
    SetLastError(0x12345678u);
    CHECK(!pDate(INVALID_HANDLE_VALUE, NULL, &ft) && GetLastError() == 0 && ft.dwLowDateTime == 0,
          "#41d INVALID_HANDLE_VALUE -> FALSE, GLE=0");

    HANDLE hinf = pOpen(ip, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE, "#41d SetupOpenInfFileW");
    if (hinf != INVALID_HANDLE_VALUE) {
        uint64_t ver = 0xDEAD;
        CHECK(!pDate(hinf, NULL, &ft), "#41d pSetupGetDriverDate(NULL sec) -> FALSE");
        CHECK(!pVer(hinf, NULL, &ver) && ver == 0, "#41d pSetupGetDriverVersion(NULL sec) -> FALSE");

        /* Explicit [Version] and [DefaultInstall] fallback */
        CHECK(pDate(hinf, L"Version", &ft), "#41d pSetupGetDriverDate(Version) -> TRUE");
        SYSTEMTIME st = {0};
        FileTimeToSystemTime(&ft, &st);
        CHECK(st.wYear == 2024 && st.wMonth == 6 && st.wDay == 15, "#41d Date=2024-06-15");
        CHECK(pVer(hinf, L"Version", &ver) && ver == 0x000A0014001E0028ULL, "#41d Version=10.20.30.40");
        ver = 0;
        CHECK(pVer(hinf, L"DefaultInstall", &ver) && ver == 0x000A0014001E0028ULL, "#41d DefaultInstall fallback");

        /* 4-component "1.2.3.4." accepted on Win11 26100; "1.bad" rejected */
        uint64_t vb = 0;
        CHECK(pVer(hinf, L"BadVer", &vb) && vb == 0x0001000200030004ULL,
              "#41d BadVer '1.2.3.4.' -> TRUE ver=0x%016llx", (unsigned long long)vb);
        SetLastError(0);
        CHECK(!pVer(hinf, L"BadJunk", &vb) && GetLastError() == ERROR_INVALID_DATA,
              "#41d BadJunk '1.bad' -> FALSE/ERROR_INVALID_DATA");
        pClose(hinf);
    }
    DeleteFileW(ip);
    FreeLibrary(hsp);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    WCHAR base[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    _snwprintf(g_tmp, MAX_PATH, L"%ls\\tt_fuzz_f9_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);

    test_cfgmgr32_retired();
    test_wof_set_data_location();
    test_qedit_grabber();
    test_dshow_fullscreen();
    test_mfplay_rate();
    test_mf_helpers();
    test_dmo_mft_types();
    test_wmvcore_asf();
    test_mfsource_wav();
    test_msdelta_pa30();
    test_setupapi_driver_ver();

    RemoveDirectoryW(g_tmp);
    MFShutdown();
    CoUninitialize();
    WSACleanup();

    if (g_fails == 0) {
        printf("TEST_FUZZ_F9_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_FUZZ_F9_1440 FAILED (%d)\n", g_fails);
    return 1;
}
