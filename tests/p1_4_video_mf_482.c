/*
 * Unit tests for Topic 482: P1-4 Video Playback & Cutscenes Part 1
 *   - All 16 Media Foundation / EVR COM classes via CoCreateInstance & DllGetClassObject
 *   - IMFReadWriteClassFactory, IMFSchemeHandler, IMFByteStreamHandler, IMFSinkClassFactory
 *   - MFVideoMixer9 / MFVideoPresenter9 COM identity & interfaces
 *   - CMSH264EncoderMFT (IMFTransform)
 *   - msmpeg2vdec.dll, mp3dmod.dll, wmasf.dll (35/35), wmvcore.dll (WMValidateData),
 *     mf.dll (19+ missing), evr.dll, mfplat.dll (LFGetGlobalPool), mfplay.dll
 *   - Invalid/NULL pointer & unknown CLSID edge cases
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <evr.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "raises.h"

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- Local GUID definitions (avoids missing mingw uuid symbols) ---- */
static const GUID T_IID_IUnknown             = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID T_IID_IClassFactory        = {0x00000001,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID T_IID_IMFAttributes        = {0x2cd2d921,0xc447,0x44a7,{0xa1,0x3c,0x4a,0xda,0xbf,0xc2,0x47,0xe3}};
static const GUID T_IID_IMFTransform         = {0xbf94c121,0x5b05,0x4e6f,{0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d}};
static const GUID T_IID_IMFVideoMixerControl = {0xa5c6c53f,0xc202,0x4aa5,{0x96,0x95,0x17,0x5b,0xa8,0xc5,0x08,0xa5}};
static const GUID T_IID_IMFVideoPresenter    = {0x29aff080,0x182a,0x4a5d,{0xaf,0x3b,0x44,0x8f,0x3a,0x63,0x46,0xcb}};
static const GUID T_IID_IMFClockStateSink    = {0xf6696e82,0x74f7,0x4f3d,{0xa1,0x78,0x8a,0x5e,0x09,0xc3,0x65,0x9f}};
static const GUID T_IID_IMFVideoDisplayCtrl  = {0xa490b1e4,0xab84,0x4d31,{0xa1,0xb2,0x18,0x1e,0x03,0xb1,0x07,0x7a}};
static const GUID T_IID_IMFGetService        = {0xfa993888,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID T_IID_IMFTopoSvcLookupCli  = {0xfa99388a,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID T_IID_IMFSchemeHandler     = {0x6d4c7b74,0x52a0,0x4bb7,{0xb0,0xdb,0x55,0xf2,0x9f,0x47,0xa6,0x68}};
static const GUID T_IID_IMFByteStreamHandler = {0xbb420aa4,0x765b,0x4a1f,{0x91,0xfe,0xd6,0xa8,0xa1,0x43,0x92,0x4c}};
static const GUID T_IID_IMFSinkClassFactory  = {0x37aa1c3b,0x620f,0x477e,{0xbe,0xf9,0xac,0x4a,0xa8,0x5b,0xe9,0x5d}};
static const GUID T_IID_IMFRWClassFactory    = {0xe7fe2e12,0x661c,0x40da,{0x92,0xf9,0x4f,0x00,0x2a,0xb6,0x76,0x27}};
static const GUID T_IID_IMFRemoteDesktopPlug = {0x1cde6309,0xcae0,0x4940,{0x90,0x7e,0xc1,0xec,0x9c,0x3d,0x1d,0x4a}};
static const GUID T_IID_IMFByteStream        = {0xad4c1b00,0x4bf7,0x422f,{0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0d}};
static const GUID T_IID_IMFMediaSink         = {0x6ef2a660,0x47c0,0x4666,{0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c}};
static const GUID T_IID_IDirect3DDevice9     = {0xd0223b96,0xbf7a,0x43fd,{0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb}};
static const GUID T_IID_Bogus                = {0xdeadbeef,0x1234,0x5678,{0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44}};

static const GUID T_CLSID_MFVideoMixer9         = {0xe474e05a,0xab65,0x4f6a,{0x82,0x7c,0x21,0x8b,0x1b,0xaa,0xf3,0x1f}};
static const GUID T_CLSID_MFVideoPresenter9     = {0x98455561,0x5136,0x4d28,{0xab,0x08,0x4c,0xee,0x40,0xea,0x27,0x81}};
static const GUID T_CLSID_FileSchemePlugin      = {0x477ec299,0x1421,0x4bdd,{0x97,0x1f,0x7c,0xcb,0x93,0x3f,0x21,0xad}};
static const GUID T_CLSID_HttpSchemePlugin      = {0x44cb442b,0x9da9,0x49df,{0xb3,0xfd,0x02,0x37,0x77,0xb1,0x6e,0x50}};
static const GUID T_CLSID_SecureHttpSchemePlug  = {0x37a61c8b,0x7f8e,0x4d08,{0xb1,0x2b,0x24,0x8d,0x73,0xe9,0xab,0x4f}};
static const GUID T_CLSID_UrlmonSchemePlugin    = {0x9ec4b4f9,0x3029,0x45ad,{0x94,0x7b,0x34,0x4d,0xe2,0xa2,0x49,0xe2}};
static const GUID T_CLSID_AsfByteStreamPlugin   = {0x41457294,0x644c,0x4298,{0xa2,0x8a,0xbd,0x69,0xf2,0xc0,0xcf,0x3b}};
static const GUID T_CLSID_CMSH264EncoderMFT     = {0x6ca50344,0x051a,0x4ded,{0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35}};
static const GUID T_CLSID_MFMP3SinkClassFactory = {0x11275a82,0x5e5a,0x47fd,{0xa0,0x1c,0x36,0x83,0xc1,0x2f,0xb1,0x96}};
static const GUID T_CLSID_MFMPEG4SinkFactory    = {0xa22c4fc7,0x6e91,0x4e1d,{0x89,0xe9,0x53,0xb2,0x66,0x7b,0x72,0xba}};
static const GUID T_CLSID_MPEG4ByteStreamPlugin = {0x271c3902,0x6095,0x4c45,{0xa2,0x2f,0x20,0x09,0x18,0x16,0xee,0x9e}};
static const GUID T_CLSID_MFReadWriteFactory    = {0x48e2ed0f,0x98c2,0x4a37,{0xbe,0xd5,0x16,0x63,0x12,0xdd,0xd8,0x3f}};
static const GUID T_CLSID_AVIByteStreamPlugin   = {0x7afa253e,0xf823,0x42f6,{0xa5,0xd9,0x71,0x4b,0xde,0x46,0x74,0x12}};
static const GUID T_CLSID_MFWAVESinkFactory     = {0x36f99745,0x23c9,0x4c9c,{0x8d,0xd5,0xcc,0x31,0xce,0x96,0x43,0x90}};
static const GUID T_CLSID_MP3ByteStreamPlugin   = {0xa82e50ba,0x8e92,0x41eb,{0x9d,0xf2,0x43,0x3f,0x50,0xec,0x29,0x93}};
static const GUID T_CLSID_WAVByteStreamPlugin   = {0x42c9b9f5,0x16fc,0x47ef,{0xaf,0x22,0xda,0x05,0xf7,0xc8,0x42,0xe3}};
static const GUID T_CLSID_MSH264DecoderMFT      = {0x62ce7e72,0x4c71,0x4d20,{0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d}};
static const GUID T_CLSID_CMP3DecMediaObject    = {0xbbeea841,0x0a63,0x4f52,{0xa7,0xab,0xa9,0xb3,0xa8,0x4e,0xd3,0x8a}};
static const GUID T_CLSID_MFSourceReader        = {0x1777133c,0x0881,0x411b,{0xa5,0x77,0xad,0x54,0x5f,0x07,0x14,0xc4}};
static const GUID T_CLSID_MFSinkWriter          = {0xa3bbfb17,0x8273,0x4e52,{0x9e,0x0e,0x97,0x39,0xdc,0x88,0x79,0x90}};

static const GUID T_MFMediaType_Video    = {0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID T_MFMediaType_Audio    = {0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID T_MFAudioFormat_PCM    = {0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID T_MFVideoFormat_NV12   = {0x3231564e,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID T_MFVideoFormat_H264   = {0x34363248,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID T_MF_MT_MAJOR_TYPE     = {0x48eba18e,0xf8c9,0x4687,{0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f}};
static const GUID T_MF_MT_SUBTYPE        = {0xf7e34c9a,0x42e8,0x4714,{0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5}};

/* Minimal C vtables for interfaces absent or incomplete in mingw-w64 headers */
typedef struct IMFSchemeHandler_C IMFSchemeHandler_C;
typedef struct IMFSchemeHandler_CVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFSchemeHandler_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSchemeHandler_C *);
    ULONG   (WINAPI *Release)(IMFSchemeHandler_C *);
    HRESULT (WINAPI *BeginCreateObject)(IMFSchemeHandler_C *, LPCWSTR, DWORD, IPropertyStore *, IUnknown **, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndCreateObject)(IMFSchemeHandler_C *, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **);
    HRESULT (WINAPI *CancelObjectCreation)(IMFSchemeHandler_C *, IUnknown *);
} IMFSchemeHandler_CVtbl;
struct IMFSchemeHandler_C { const IMFSchemeHandler_CVtbl *lpVtbl; };

typedef struct IMFByteStreamHandler_C IMFByteStreamHandler_C;
typedef struct IMFByteStreamHandler_CVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFByteStreamHandler_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStreamHandler_C *);
    ULONG   (WINAPI *Release)(IMFByteStreamHandler_C *);
    HRESULT (WINAPI *BeginCreateObject)(IMFByteStreamHandler_C *, IMFByteStream *, LPCWSTR, DWORD, IPropertyStore *, IUnknown **, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndCreateObject)(IMFByteStreamHandler_C *, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **);
    HRESULT (WINAPI *CancelObjectCreation)(IMFByteStreamHandler_C *, IUnknown *);
    HRESULT (WINAPI *GetMaxNumberOfBytesRequiredForResolution)(IMFByteStreamHandler_C *, QWORD *);
} IMFByteStreamHandler_CVtbl;
struct IMFByteStreamHandler_C { const IMFByteStreamHandler_CVtbl *lpVtbl; };

typedef struct IMFSinkClassFactory_C IMFSinkClassFactory_C;
typedef struct IMFSinkClassFactory_CVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFSinkClassFactory_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSinkClassFactory_C *);
    ULONG   (WINAPI *Release)(IMFSinkClassFactory_C *);
    HRESULT (WINAPI *CreateMediaSink)(IMFSinkClassFactory_C *, IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
} IMFSinkClassFactory_CVtbl;
struct IMFSinkClassFactory_C { const IMFSinkClassFactory_CVtbl *lpVtbl; };

typedef struct IMFRemoteDesktopPlugin_C IMFRemoteDesktopPlugin_C;
typedef struct IMFRemoteDesktopPlugin_CVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFRemoteDesktopPlugin_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFRemoteDesktopPlugin_C *);
    ULONG   (WINAPI *Release)(IMFRemoteDesktopPlugin_C *);
    HRESULT (WINAPI *UpdateTopology)(IMFRemoteDesktopPlugin_C *, IMFTopology *);
} IMFRemoteDesktopPlugin_CVtbl;
struct IMFRemoteDesktopPlugin_C { const IMFRemoteDesktopPlugin_CVtbl *lpVtbl; };

typedef HRESULT (WINAPI *DllGetClassObject_t)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *DllCanUnloadNow_t)(void);
typedef HRESULT (WINAPI *DllReg_t)(void);

/* ---- Simple synchronous IMFAsyncCallback for IMFSchemeHandler test ---- */
typedef struct TestAsyncCb {
    const IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    IMFAsyncResult *result;
} TestAsyncCb;

static HRESULT WINAPI cb_qi(IMFAsyncCallback *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &T_IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *ppv = self;
        IMFAsyncCallback_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(IMFAsyncCallback *self)
{
    TestAsyncCb *c = (TestAsyncCb *)self;
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI cb_release(IMFAsyncCallback *self)
{
    TestAsyncCb *c = (TestAsyncCb *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 0) {
        if (c->result) IMFAsyncResult_Release(c->result);
        if (c->ev) CloseHandle(c->ev);
        HeapFree(GetProcessHeap(), 0, c);
    }
    return (ULONG)r;
}
static HRESULT WINAPI cb_getparams(IMFAsyncCallback *self, DWORD *flags, DWORD *queue)
{
    (void)self;
    if (flags) *flags = 0;
    if (queue) *queue = 0;
    return S_OK;
}
static HRESULT WINAPI cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *res)
{
    TestAsyncCb *c = (TestAsyncCb *)self;
    if (res) {
        IMFAsyncResult_AddRef(res);
        c->result = res;
    }
    SetEvent(c->ev);
    return S_OK;
}
static const IMFAsyncCallbackVtbl g_cb_vtbl = { cb_qi, cb_addref, cb_release, cb_getparams, cb_invoke };

static TestAsyncCb *make_async_cb(void)
{
    TestAsyncCb *c = (TestAsyncCb *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*c));
    c->lpVtbl = &g_cb_vtbl;
    c->refs = 1;
    c->ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    return c;
}

/* ---- Faulty guest IUnknown whose QueryInterface returns S_OK with *ppv = NULL (H1 regression) ---- */
typedef struct NullQiUnk {
    const IUnknownVtbl *lpVtbl;
} NullQiUnk;
static HRESULT WINAPI nullqi_qi(IUnknown *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return S_OK;
}
static ULONG WINAPI nullqi_addref(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI nullqi_release(IUnknown *self) { (void)self; return 1; }
static const IUnknownVtbl g_nullqi_vtbl = { nullqi_qi, nullqi_addref, nullqi_release };

/* ---- Verify COM class via both CoCreateInstance and DllGetClassObject ---- */
static void test_com_class_both(const char *dll_name, const char *cls_name,
                                const GUID *clsid, const GUID *iid)
{
    IUnknown *obj = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, iid, (void **)&obj);
    CHECK(SUCCEEDED(hr) && obj != NULL, "%s: CoCreateInstance failed hr=0x%08lx", cls_name, (unsigned long)hr);
    if (obj) {
        void *bad = (void *)0x1234;
        HRESULT hr_no = IUnknown_QueryInterface(obj, &T_IID_Bogus, &bad);
        CHECK(hr_no == E_NOINTERFACE && bad == NULL, "%s: QI bogus returned hr=0x%08lx bad=%p", cls_name, (unsigned long)hr_no, bad);
        HRESULT hr_null = IUnknown_QueryInterface(obj, &T_IID_IUnknown, NULL);
        CHECK(hr_null == E_POINTER, "%s: QI NULL ppv returned hr=0x%08lx", cls_name, (unsigned long)hr_null);
        IUnknown_Release(obj);
    }

    HMODULE hm = LoadLibraryA(dll_name);
    CHECK(hm != NULL, "%s: LoadLibrary(%s) failed", cls_name, dll_name);
    if (!hm) return;
    DllGetClassObject_t gco = (DllGetClassObject_t)GetProcAddress(hm, "DllGetClassObject");
    CHECK(gco != NULL, "%s: GetProcAddress(%s, DllGetClassObject) NULL", cls_name, dll_name);
    if (gco) {
        IClassFactory *cf = NULL;
        hr = gco(clsid, &T_IID_IClassFactory, (void **)&cf);
        CHECK(SUCCEEDED(hr) && cf != NULL, "%s: %s!DllGetClassObject failed hr=0x%08lx", cls_name, dll_name, (unsigned long)hr);
        if (cf) {
            IUnknown *inst = NULL;
            hr = IClassFactory_CreateInstance(cf, NULL, iid, (void **)&inst);
            CHECK(SUCCEEDED(hr) && inst != NULL, "%s: IClassFactory::CreateInstance failed hr=0x%08lx", cls_name, (unsigned long)hr);
            if (inst) IUnknown_Release(inst);
            IClassFactory_Release(cf);
        }
        /* Negative checks: unknown CLSID, NULL ppv */
        void *tmp = (void *)0x1234;
        hr = gco(&T_IID_Bogus, &T_IID_IClassFactory, &tmp);
        CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && tmp == NULL, "%s!DllGetClassObject bogus CLSID hr=0x%08lx", dll_name, (unsigned long)hr);
        hr = gco(clsid, &T_IID_IClassFactory, NULL);
        CHECK(hr == E_POINTER, "%s!DllGetClassObject NULL out hr=0x%08lx", dll_name, (unsigned long)hr);
    }
}

static void test_evr_classes_and_exports(void)
{
    /* MFVideoMixer9 interfaces & COM identity */
    IUnknown *unk1 = NULL, *unk2 = NULL;
    IMFTransform *mft = NULL;
    void *vmc = NULL, *gs = NULL, *tlc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MFVideoMixer9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "MFVideoMixer9 CoCreateInstance(IMFTransform) hr=0x%08lx", (unsigned long)hr);
    if (mft) {
        CHECK(SUCCEEDED(IMFTransform_QueryInterface(mft, &T_IID_IUnknown, (void **)&unk1)), "Mixer QI IUnknown");
        CHECK(SUCCEEDED(IMFTransform_QueryInterface(mft, &T_IID_IMFVideoMixerControl, &vmc)) && vmc, "Mixer QI IMFVideoMixerControl");
        CHECK(SUCCEEDED(IMFTransform_QueryInterface(mft, &T_IID_IMFGetService, &gs)) && gs, "Mixer QI IMFGetService");
        CHECK(SUCCEEDED(IMFTransform_QueryInterface(mft, &T_IID_IMFTopoSvcLookupCli, &tlc)) && tlc, "Mixer QI IMFTopologyServiceLookupClient");
        if (vmc) {
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)vmc, &T_IID_IUnknown, (void **)&unk2)), "Mixer tear-off QI IUnknown");
            CHECK(unk1 == unk2, "Mixer COM IUnknown identity violated (%p vs %p)", unk1, unk2);
            if (unk2) IUnknown_Release(unk2);
            IUnknown_Release((IUnknown *)vmc);
        }
        if (gs) IUnknown_Release((IUnknown *)gs);
        if (tlc) IUnknown_Release((IUnknown *)tlc);
        if (unk1) IUnknown_Release(unk1);
        IMFTransform_Release(mft);
    }

    /* MFVideoPresenter9 interfaces & COM identity */
    IUnknown *p_unk1 = NULL, *p_unk2 = NULL;
    void *pres = NULL, *css = NULL, *vdc = NULL, *pgs = NULL, *ptlc = NULL;
    hr = CoCreateInstance(&T_CLSID_MFVideoPresenter9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFVideoPresenter, &pres);
    CHECK(SUCCEEDED(hr) && pres != NULL, "MFVideoPresenter9 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (pres) {
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pres, &T_IID_IUnknown, (void **)&p_unk1)), "Presenter QI IUnknown");
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pres, &T_IID_IMFClockStateSink, &css)) && css, "Presenter QI IMFClockStateSink");
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pres, &T_IID_IMFVideoDisplayCtrl, &vdc)) && vdc, "Presenter QI IMFVideoDisplayControl");
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pres, &T_IID_IMFGetService, &pgs)) && pgs, "Presenter QI IMFGetService");
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pres, &T_IID_IMFTopoSvcLookupCli, &ptlc)) && ptlc, "Presenter QI IMFTopologyServiceLookupClient");
        if (vdc) {
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)vdc, &T_IID_IUnknown, (void **)&p_unk2)), "Presenter tear-off QI IUnknown");
            CHECK(p_unk1 == p_unk2, "Presenter COM IUnknown identity violated");
            if (p_unk2) IUnknown_Release(p_unk2);
            IUnknown_Release((IUnknown *)vdc);
        }
        if (css) IUnknown_Release((IUnknown *)css);
        if (pgs) IUnknown_Release((IUnknown *)pgs);
        if (ptlc) IUnknown_Release((IUnknown *)ptlc);
        if (p_unk1) IUnknown_Release(p_unk1);
        IUnknown_Release((IUnknown *)pres);
    }

    /* evr.dll missing exports: MFCreateVideoPresenter2, MFCreateVideoOTA, DllRegisterServer, etc. */
    HMODULE hevr = LoadLibraryA("evr.dll");
    CHECK(hevr != NULL, "LoadLibrary(evr.dll)");
    if (hevr) {
        typedef HRESULT (WINAPI *pres2_t)(IUnknown *, REFIID, REFIID, void **);
        typedef HRESULT (WINAPI *ota_t)(REFIID, void **);
        pres2_t p2 = (pres2_t)GetProcAddress(hevr, "MFCreateVideoPresenter2");
        ota_t ota = (ota_t)GetProcAddress(hevr, "MFCreateVideoOTA");
        DllReg_t dreg = (DllReg_t)GetProcAddress(hevr, "DllRegisterServer");
        DllReg_t dunreg = (DllReg_t)GetProcAddress(hevr, "DllUnregisterServer");
        DllCanUnloadNow_t dcun = (DllCanUnloadNow_t)GetProcAddress(hevr, "DllCanUnloadNow");
        CHECK(p2 && ota && dreg && dunreg && dcun, "evr exports missing");
        if (p2) {
            void *pobj = NULL;
            hr = p2(NULL, &T_IID_IDirect3DDevice9, &T_IID_IMFVideoPresenter, &pobj);
            CHECK(SUCCEEDED(hr) && pobj != NULL, "MFCreateVideoPresenter2 failed hr=0x%08lx", (unsigned long)hr);
            if (pobj) IUnknown_Release((IUnknown *)pobj);
            CHECK(p2(NULL, &T_IID_IDirect3DDevice9, &T_IID_IMFVideoPresenter, NULL) == E_POINTER, "MFCreateVideoPresenter2 NULL out");
        }
        if (ota) {
            /* C1 regression: evr!MFCreateVideoOTA@8. Windows 11 26100 raises for both, both arches (own-tests run, these lines) */
            void *tmp = (void *)0x55;
            CHECK(RAISES_AV(ota(&T_IID_IUnknown, &tmp)), "MFCreateVideoOTA@8 raises");
            CHECK(RAISES_AV(ota(&T_IID_IUnknown, NULL)), "MFCreateVideoOTA@8 NULL out raises");
        }
        if (dreg) CHECK(dreg() == S_OK, "evr!DllRegisterServer");
        if (dunreg) CHECK(dunreg() == S_OK, "evr!DllUnregisterServer");
        if (dcun) CHECK(dcun() == S_FALSE, "evr!DllCanUnloadNow");
    }
}

static void test_scheme_and_bsh_handlers(void)
{
    /* FileSchemePlugin: test scheme mismatch + opening real temp file as IMFByteStream */
    IMFSchemeHandler_C *fsh = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FileSchemePlugin, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFSchemeHandler, (void **)&fsh);
    CHECK(SUCCEEDED(hr) && fsh != NULL, "FileSchemePlugin CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (fsh) {
        TestAsyncCb *cb = make_async_cb();
        /* Wrong scheme -> MF_E_UNSUPPORTED_SCHEME */
        hr = fsh->lpVtbl->BeginCreateObject(fsh, L"http://example.com/a.mp4", MF_RESOLUTION_BYTESTREAM, NULL, NULL, (IMFAsyncCallback *)cb, NULL);
        CHECK(hr == MF_E_UNSUPPORTED_SCHEME, "FileSchemePlugin rejected http:// expected MF_E_UNSUPPORTED_SCHEME got 0x%08lx", (unsigned long)hr);
        /* L2 regression: colon after path separator must not be rejected as unsupported URL scheme */
        hr = fsh->lpVtbl->BeginCreateObject(fsh, L"\\\\server\\share\\file:stream", MF_RESOLUTION_BYTESTREAM, NULL, NULL, (IMFAsyncCallback *)cb, NULL);
        CHECK(hr != MF_E_UNSUPPORTED_SCHEME, "FileSchemePlugin UNC path with colon misclassified as scheme");
        if (SUCCEEDED(hr)) {
            WaitForSingleObject(cb->ev, 5000);
            if (cb->result) {
                IMFAsyncResult_Release(cb->result);
                cb->result = NULL;
            }
            ResetEvent(cb->ev);
        }
        /* NULL pointers */
        CHECK(fsh->lpVtbl->BeginCreateObject(fsh, NULL, MF_RESOLUTION_BYTESTREAM, NULL, NULL, (IMFAsyncCallback *)cb, NULL) == E_POINTER, "FileSchemePlugin NULL url");
        CHECK(fsh->lpVtbl->BeginCreateObject(fsh, L"C:\\test.bin", MF_RESOLUTION_BYTESTREAM, NULL, NULL, NULL, NULL) == E_POINTER, "FileSchemePlugin NULL cb");

        /* Create a temp file and resolve it via FileSchemePlugin -> IMFByteStream */
        WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"mf4", 0, tmp_path);
        HANDLE hf = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            const char msg[] = "TITANIA_MF_TEST_PAYLOAD";
            WriteFile(hf, msg, sizeof(msg) - 1, &wr, NULL);
            CloseHandle(hf);
        }
        IUnknown *cancel = NULL;
        hr = fsh->lpVtbl->BeginCreateObject(fsh, tmp_path, MF_RESOLUTION_BYTESTREAM, NULL, &cancel, (IMFAsyncCallback *)cb, NULL);
        CHECK(SUCCEEDED(hr), "FileSchemePlugin BeginCreateObject(tmp_path) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            DWORD w = WaitForSingleObject(cb->ev, 5000);
            CHECK(w == WAIT_OBJECT_0 && cb->result != NULL, "FileSchemePlugin async callback timed out");
            if (cb->result) {
                MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                IUnknown *obj = NULL;
                hr = fsh->lpVtbl->EndCreateObject(fsh, cb->result, &otype, &obj);
                CHECK(SUCCEEDED(hr) && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
                      "FileSchemePlugin EndCreateObject hr=0x%08lx type=%d obj=%p", (unsigned long)hr, (int)otype, obj);
                if (obj) {
                    IMFByteStream *bs = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface(obj, &T_IID_IMFByteStream, (void **)&bs)) && bs, "Resolved object QI IMFByteStream");
                    if (bs) {
                        QWORD len = 0;
                        CHECK(SUCCEEDED(IMFByteStream_GetLength(bs, &len)) && len == 23, "ByteStream length=%llu", (unsigned long long)len);
                        IMFByteStream_Release(bs);
                    }
                    IUnknown_Release(obj);
                }
            }
        }
        if (cancel) IUnknown_Release(cancel);
        DeleteFileW(tmp_path);
        IMFAsyncCallback_Release((IMFAsyncCallback *)cb);
        fsh->lpVtbl->Release(fsh);
    }

    /* ByteStreamHandler: GetMaxNumberOfBytesRequiredForResolution + NULL check */
    const GUID *bsh_clsids[] = {
        &T_CLSID_AsfByteStreamPlugin, &T_CLSID_MPEG4ByteStreamPlugin,
        &T_CLSID_AVIByteStreamPlugin, &T_CLSID_MP3ByteStreamPlugin, &T_CLSID_WAVByteStreamPlugin
    };
    for (int i = 0; i < 5; i++) {
        IMFByteStreamHandler_C *bsh = NULL;
        hr = CoCreateInstance(bsh_clsids[i], NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFByteStreamHandler, (void **)&bsh);
        CHECK(SUCCEEDED(hr) && bsh != NULL, "BSH[%d] CoCreateInstance hr=0x%08lx", i, (unsigned long)hr);
        if (bsh) {
            QWORD maxb = 0;
            hr = bsh->lpVtbl->GetMaxNumberOfBytesRequiredForResolution(bsh, &maxb);
            CHECK(SUCCEEDED(hr) && maxb >= 4096, "BSH[%d] GetMaxBytes hr=0x%08lx maxb=%llu", i, (unsigned long)hr, (unsigned long long)maxb);
            CHECK(bsh->lpVtbl->GetMaxNumberOfBytesRequiredForResolution(bsh, NULL) == E_POINTER, "BSH[%d] NULL bytes", i);
            CHECK(bsh->lpVtbl->BeginCreateObject(bsh, NULL, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, NULL, NULL, NULL) == E_POINTER, "BSH[%d] NULL args", i);
            bsh->lpVtbl->Release(bsh);
        }
    }
}

static void test_h264_encoder_mft(void)
{
    IMFTransform *enc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFTransform, (void **)&enc);
    CHECK(SUCCEEDED(hr) && enc != NULL, "CMSH264EncoderMFT CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!enc) return;

    DWORD in_min = 0, in_max = 0, out_min = 0, out_max = 0;
    CHECK(SUCCEEDED(IMFTransform_GetStreamLimits(enc, &in_min, &in_max, &out_min, &out_max)) &&
          in_min == 1 && in_max == 1 && out_min == 1 && out_max == 1, "H264Enc GetStreamLimits");
    DWORD cin = 0, cout = 0;
    CHECK(SUCCEEDED(IMFTransform_GetStreamCount(enc, &cin, &cout)) && cin == 1 && cout == 1, "H264Enc GetStreamCount");
    CHECK(IMFTransform_GetStreamLimits(enc, NULL, &in_max, &out_min, &out_max) == E_POINTER, "H264Enc GetStreamLimits NULL");

    IMFMediaType *in_mt = NULL, *out_mt = NULL, *out_mt2 = NULL;
    CHECK(SUCCEEDED(IMFTransform_GetInputAvailableType(enc, 0, 0, &in_mt)) && in_mt != NULL, "H264Enc GetInputAvailableType(0)");
    CHECK(SUCCEEDED(IMFTransform_GetOutputAvailableType(enc, 0, 0, &out_mt)) && out_mt != NULL, "H264Enc GetOutputAvailableType(0)");
    CHECK(IMFTransform_GetOutputAvailableType(enc, 0, 1, &out_mt2) == MF_E_NO_MORE_TYPES && out_mt2 == NULL, "H264Enc GetOutputAvailableType(1)");
    if (in_mt) {
        CHECK(SUCCEEDED(IMFTransform_SetInputType(enc, 0, in_mt, MFT_SET_TYPE_TEST_ONLY)), "H264Enc SetInputType TEST_ONLY");
        CHECK(SUCCEEDED(IMFTransform_SetInputType(enc, 0, in_mt, 0)), "H264Enc SetInputType");
        IMFMediaType *cur = NULL;
        CHECK(SUCCEEDED(IMFTransform_GetInputCurrentType(enc, 0, &cur)) && cur != NULL, "H264Enc GetInputCurrentType");
        if (cur) IMFMediaType_Release(cur);
        IMFMediaType_Release(in_mt);
    }
    if (out_mt) {
        CHECK(SUCCEEDED(IMFTransform_SetOutputType(enc, 0, out_mt, 0)), "H264Enc SetOutputType");
        IMFMediaType *cur = NULL;
        CHECK(SUCCEEDED(IMFTransform_GetOutputCurrentType(enc, 0, &cur)) && cur != NULL, "H264Enc GetOutputCurrentType");
        if (cur) IMFMediaType_Release(cur);
        IMFMediaType_Release(out_mt);
    }

    /* ProcessInput -> ProcessOutput round-trip */
    IMFSample *in_s = NULL;
    CHECK(SUCCEEDED(MFCreateSample(&in_s)) && in_s != NULL, "MFCreateSample");
    if (in_s) {
        IMFSample_SetSampleTime(in_s, 123456);
        IMFSample_SetSampleDuration(in_s, 333333);
        CHECK(SUCCEEDED(IMFTransform_ProcessInput(enc, 0, in_s, 0)), "H264Enc ProcessInput");
        CHECK(IMFTransform_ProcessInput(enc, 0, in_s, 0) == MF_E_NOTACCEPTING, "H264Enc ProcessInput full");
        MFT_OUTPUT_DATA_BUFFER odb;
        memset(&odb, 0, sizeof(odb));
        DWORD status = 0;
        hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
        CHECK(SUCCEEDED(hr) && odb.pSample != NULL, "H264Enc ProcessOutput hr=0x%08lx", (unsigned long)hr);
        if (odb.pSample) {
            LONGLONG ts = 0;
            CHECK(SUCCEEDED(IMFSample_GetSampleTime(odb.pSample, &ts)) && ts == 123456, "H264Enc output timestamp");
            IMFSample_Release(odb.pSample);
        }

        /* M2 regression: ProcessOutput with caller-provided sample & pre-allocated buffer 0 */
        CHECK(SUCCEEDED(IMFTransform_ProcessInput(enc, 0, in_s, 0)), "H264Enc ProcessInput #2");
        IMFSample *tiny_s = NULL;
        IMFMediaBuffer *tiny_b = NULL;
        if (SUCCEEDED(MFCreateSample(&tiny_s)) && SUCCEEDED(MFCreateMemoryBuffer(2, &tiny_b))) {
            IMFSample_AddBuffer(tiny_s, tiny_b);
            memset(&odb, 0, sizeof(odb));
            odb.pSample = tiny_s;
            hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
            CHECK(hr == MF_E_BUFFERTOOSMALL, "H264Enc ProcessOutput tiny buffer expected MF_E_BUFFERTOOSMALL got 0x%08lx", (unsigned long)hr);
            IMFMediaBuffer_Release(tiny_b);
            IMFSample_Release(tiny_s);
        }
        IMFSample *caller_s = NULL;
        IMFMediaBuffer *caller_b = NULL;
        if (SUCCEEDED(MFCreateSample(&caller_s)) && SUCCEEDED(MFCreateMemoryBuffer(64, &caller_b))) {
            IMFSample_AddBuffer(caller_s, caller_b);
            memset(&odb, 0, sizeof(odb));
            odb.pSample = caller_s;
            hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
            CHECK(SUCCEEDED(hr), "H264Enc ProcessOutput caller buffer hr=0x%08lx", (unsigned long)hr);
            DWORD bc = 0, cur_len = 0;
            CHECK(SUCCEEDED(IMFSample_GetBufferCount(caller_s, &bc)) && bc == 1, "H264Enc caller buffer count=%lu (expected 1)", (unsigned long)bc);
            CHECK(SUCCEEDED(IMFMediaBuffer_GetCurrentLength(caller_b, &cur_len)) && cur_len == 6, "H264Enc caller buffer0 len=%lu (expected 6)", (unsigned long)cur_len);
            BYTE *data = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(caller_b, &data, NULL, &cur_len)) && data) {
                static const BYTE expect_aud[6] = { 0x00, 0x00, 0x00, 0x01, 0x09, 0x10 };
                CHECK(cur_len == 6 && memcmp(data, expect_aud, 6) == 0, "H264Enc caller buffer0 AUD NAL bytes");
                IMFMediaBuffer_Unlock(caller_b);
            }
            IMFMediaBuffer_Release(caller_b);
            IMFSample_Release(caller_s);
        }
        IMFSample_Release(in_s);
    }
    CHECK(SUCCEEDED(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_COMMAND_FLUSH, 0)), "H264Enc FLUSH");
    IMFTransform_Release(enc);
}

static void test_sink_factories_and_rw_factory(void)
{
    /* Create a temp IMFByteStream for sink class factories */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"mfs", 0, tmp_path);
    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, tmp_path, &bs);
    CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateFile for sink factory hr=0x%08lx", (unsigned long)hr);

    IMFMediaType *pcm = NULL;
    if (SUCCEEDED(MFCreateMediaType(&pcm)) && pcm) {
        IMFMediaType_SetGUID(pcm, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
        IMFMediaType_SetGUID(pcm, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    }
    IMFMediaType *h264 = NULL;
    if (SUCCEEDED(MFCreateMediaType(&h264)) && h264) {
        IMFMediaType_SetGUID(h264, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        IMFMediaType_SetGUID(h264, &T_MF_MT_SUBTYPE, &T_MFVideoFormat_H264);
        IMFMediaType_SetUINT64(h264, &MF_MT_FRAME_SIZE, ((UINT64)320 << 32) | 240);
    }

    if (bs) {
        /* MFMP3SinkClassFactory */
        IMFSinkClassFactory_C *mp3f = NULL;
        hr = CoCreateInstance(&T_CLSID_MFMP3SinkClassFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFSinkClassFactory, (void **)&mp3f);
        CHECK(SUCCEEDED(hr) && mp3f != NULL, "MFMP3SinkClassFactory hr=0x%08lx", (unsigned long)hr);
        if (mp3f) {
            IMFMediaSink *sink = NULL;
            hr = mp3f->lpVtbl->CreateMediaSink(mp3f, bs, NULL, NULL, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "MFMP3SinkClassFactory::CreateMediaSink hr=0x%08lx", (unsigned long)hr);
            if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
            CHECK(mp3f->lpVtbl->CreateMediaSink(mp3f, bs, NULL, NULL, NULL) == E_POINTER, "MP3SinkFactory NULL out");
            mp3f->lpVtbl->Release(mp3f);
        }

        /* MFMPEG4SinkClassFactory */
        IMFSinkClassFactory_C *mp4f = NULL;
        hr = CoCreateInstance(&T_CLSID_MFMPEG4SinkFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFSinkClassFactory, (void **)&mp4f);
        CHECK(SUCCEEDED(hr) && mp4f != NULL, "MFMPEG4SinkClassFactory hr=0x%08lx", (unsigned long)hr);
        if (mp4f) {
            IMFMediaSink *sink = NULL;
            hr = mp4f->lpVtbl->CreateMediaSink(mp4f, bs, h264, NULL, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "MFMPEG4SinkClassFactory::CreateMediaSink hr=0x%08lx", (unsigned long)hr);
            if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
            sink = NULL;
            hr = mp4f->lpVtbl->CreateMediaSink(mp4f, bs, NULL, NULL, &sink);   /* no types: AddStreamSink brings them */
            CHECK(SUCCEEDED(hr) && sink != NULL, "MFMPEG4SinkClassFactory::CreateMediaSink without types hr=0x%08lx", (unsigned long)hr);
            if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
            mp4f->lpVtbl->Release(mp4f);
        }

        /* MFWAVESinkClassFactory */
        IMFSinkClassFactory_C *wavf = NULL;
        hr = CoCreateInstance(&T_CLSID_MFWAVESinkFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFSinkClassFactory, (void **)&wavf);
        CHECK(SUCCEEDED(hr) && wavf != NULL, "MFWAVESinkClassFactory hr=0x%08lx", (unsigned long)hr);
        if (wavf) {
            IMFMediaSink *sink = NULL;
            hr = wavf->lpVtbl->CreateMediaSink(wavf, bs, NULL, pcm, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "MFWAVESinkClassFactory::CreateMediaSink hr=0x%08lx", (unsigned long)hr);
            if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
            wavf->lpVtbl->Release(wavf);
        }

        /* MFReadWriteClassFactory */
        IMFReadWriteClassFactory *rwf = NULL;
        hr = CoCreateInstance(&T_CLSID_MFReadWriteFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFRWClassFactory, (void **)&rwf);
        CHECK(SUCCEEDED(hr) && rwf != NULL, "MFReadWriteClassFactory CoCreateInstance hr=0x%08lx", (unsigned long)hr);
        if (rwf) {
            void *out = (void *)0x1234;
            hr = IMFReadWriteClassFactory_CreateInstanceFromURL(rwf, &T_IID_Bogus, L"C:\\nope.mp4", NULL, &T_IID_IUnknown, &out);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && out == NULL, "RWFactory bogus CLSID URL hr=0x%08lx", (unsigned long)hr);
            hr = IMFReadWriteClassFactory_CreateInstanceFromURL(rwf, &T_CLSID_MFSourceReader, NULL, NULL, &T_IID_IUnknown, &out);
            CHECK(hr == E_POINTER && out == NULL, "RWFactory NULL URL hr=0x%08lx", (unsigned long)hr);
            hr = IMFReadWriteClassFactory_CreateInstanceFromURL(rwf, &T_CLSID_MFSourceReader, L"C:\\nope.mp4", NULL, &T_IID_IUnknown, NULL);
            CHECK(hr == E_POINTER, "RWFactory NULL out hr=0x%08lx", (unsigned long)hr);

            out = (void *)0x1234;
            hr = IMFReadWriteClassFactory_CreateInstanceFromObject(rwf, &T_IID_Bogus, (IUnknown *)bs, NULL, &T_IID_IUnknown, &out);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && out == NULL, "RWFactory bogus CLSID Obj hr=0x%08lx", (unsigned long)hr);
            hr = IMFReadWriteClassFactory_CreateInstanceFromObject(rwf, &T_CLSID_MFSinkWriter, NULL, NULL, &T_IID_IUnknown, &out);
            CHECK(hr == E_POINTER && out == NULL, "RWFactory NULL unk hr=0x%08lx", (unsigned long)hr);

            /* H1 regression: faulty guest IUnknown returning S_OK with NULL out-pointer from QI */
            NullQiUnk bad_unk = { &g_nullqi_vtbl };
            out = (void *)0x1234;
            hr = IMFReadWriteClassFactory_CreateInstanceFromObject(rwf, &T_CLSID_MFSourceReader, (IUnknown *)&bad_unk, NULL, &T_IID_IUnknown, &out);
            CHECK(hr == E_NOINTERFACE && out == NULL, "RWFactory SourceReader faulty QI hr=0x%08lx", (unsigned long)hr);
            out = (void *)0x1234;
            hr = IMFReadWriteClassFactory_CreateInstanceFromObject(rwf, &T_CLSID_MFSinkWriter, (IUnknown *)&bad_unk, NULL, &T_IID_IUnknown, &out);
            CHECK(hr == E_NOINTERFACE && out == NULL, "RWFactory SinkWriter faulty QI hr=0x%08lx", (unsigned long)hr);
            IMFReadWriteClassFactory_Release(rwf);
        }

        IMFByteStream_Close(bs);
        IMFByteStream_Release(bs);
    }
    if (pcm) IMFMediaType_Release(pcm);
    if (h264) IMFMediaType_Release(h264);
    DeleteFileW(tmp_path);
}

static void test_mf_and_mfplat_and_mfplay_exports(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (hmf) {
        typedef HRESULT (WINAPI *plugin_fn_t)(REFIID, void **);
        const char *scheme_fns[] = {
            "MFCreateFileSchemePlugin", "MFCreateHttpSchemePlugin",
            "MFCreateSecureHttpSchemePlugin", "MFCreateUrlmonSchemePlugin",
            "MFCreateNetSchemePlugin", "MFCreateDrmNetNDSchemePlugin"
        };
        for (int i = 0; i < 6; i++) {
            plugin_fn_t fn = (plugin_fn_t)GetProcAddress(hmf, scheme_fns[i]);
            CHECK(fn != NULL, "mf!%s missing", scheme_fns[i]);
            if (fn) {
                void *obj = NULL;
                HRESULT hr = fn(&T_IID_IMFSchemeHandler, &obj);
                CHECK(SUCCEEDED(hr) && obj != NULL, "mf!%s failed hr=0x%08lx", scheme_fns[i], (unsigned long)hr);
                if (obj) IUnknown_Release((IUnknown *)obj);
                CHECK(fn(&T_IID_IMFSchemeHandler, NULL) == E_POINTER, "mf!%s NULL out", scheme_fns[i]);
            }
        }
        const char *bsh_fns[] = {
            "MFCreateASFByteStreamPlugin", "MFCreateMP3ByteStreamPlugin",
            "MFCreateLPCMByteStreamPlugin", "MFCreateNSCByteStreamPlugin",
            "MFCreateSAMIByteStreamPlugin"
        };
        for (int i = 0; i < 5; i++) {
            plugin_fn_t fn = (plugin_fn_t)GetProcAddress(hmf, bsh_fns[i]);
            CHECK(fn != NULL, "mf!%s missing", bsh_fns[i]);
            if (fn) {
                void *obj = NULL;
                HRESULT hr = fn(&T_IID_IMFByteStreamHandler, &obj);
                CHECK(SUCCEEDED(hr) && obj != NULL, "mf!%s failed hr=0x%08lx", bsh_fns[i], (unsigned long)hr);
                if (obj) IUnknown_Release((IUnknown *)obj);
            }
        }

        typedef HRESULT (WINAPI *rdp_fn_t)(IMFRemoteDesktopPlugin_C **);
        rdp_fn_t rdp_fn = (rdp_fn_t)GetProcAddress(hmf, "MFCreateRemoteDesktopPlugin");
        CHECK(rdp_fn != NULL, "mf!MFCreateRemoteDesktopPlugin missing");
        if (rdp_fn) {
            IMFRemoteDesktopPlugin_C *rdp = NULL;
            HRESULT hr = rdp_fn(&rdp);
            CHECK(SUCCEEDED(hr) && rdp != NULL, "MFCreateRemoteDesktopPlugin hr=0x%08lx", (unsigned long)hr);
            if (rdp) {
                IMFTopology *topo = NULL;
                if (SUCCEEDED(MFCreateTopology(&topo)) && topo) {
                    CHECK(rdp->lpVtbl->UpdateTopology(rdp, topo) == S_OK, "RemoteDesktopPlugin::UpdateTopology");
                    IMFTopology_Release(topo);
                }
                CHECK(rdp->lpVtbl->UpdateTopology(rdp, NULL) == E_POINTER, "RemoteDesktopPlugin::UpdateTopology NULL");
                rdp->lpVtbl->Release(rdp);
            }
        }

        typedef HRESULT (WINAPI *mp_fn_t)(IUnknown **);
        mp_fn_t mp_fn = (mp_fn_t)GetProcAddress(hmf, "MFCreateMediaProcessor");
        CHECK(mp_fn != NULL, "mf!MFCreateMediaProcessor missing");
        if (mp_fn) {
            IUnknown *mp = NULL;
            CHECK(SUCCEEDED(mp_fn(&mp)) && mp != NULL, "MFCreateMediaProcessor");
            if (mp) IUnknown_Release(mp);
            CHECK(mp_fn(NULL) == E_POINTER, "MFCreateMediaProcessor NULL");
        }

        typedef HRESULT (WINAPI *asp_fn_t)(IUnknown *, REFIID, void **);
        asp_fn_t asp = (asp_fn_t)GetProcAddress(hmf, "MFCreateAppSourceProxy");
        CHECK(asp != NULL, "mf!MFCreateAppSourceProxy missing");
        if (asp) {
            IMFAttributes *a = NULL;
            if (SUCCEEDED(MFCreateAttributes(&a, 1)) && a) {
                void *p = NULL;
                CHECK(SUCCEEDED(asp((IUnknown *)a, &T_IID_IMFAttributes, &p)) && p != NULL, "MFCreateAppSourceProxy");
                if (p) IUnknown_Release((IUnknown *)p);
                IMFAttributes_Release(a);
            }
        }

        /* C1 regression: mf!MFCreateByteCacheFile@8 and mf!MFCreateFileBlockMap@32 */
        typedef HRESULT (WINAPI *bcf_t)(LPCWSTR, IMFByteStream **);
        typedef HRESULT (WINAPI *fbm_t)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
        bcf_t bcf = (bcf_t)GetProcAddress(hmf, "MFCreateByteCacheFile");
        fbm_t fbm = (fbm_t)GetProcAddress(hmf, "MFCreateFileBlockMap");
        CHECK(bcf != NULL, "mf!MFCreateByteCacheFile");
        CHECK(fbm != NULL, "mf!MFCreateFileBlockMap");
        if (bcf) {
            CHECK(bcf(L"C:\\nope.bin", NULL) == E_POINTER, "MFCreateByteCacheFile@8 NULL out");
            WCHAR td[MAX_PATH], tp[MAX_PATH];
            GetTempPathW(MAX_PATH, td);
            GetTempFileNameW(td, L"bcf", 0, tp);
            IMFByteStream *cbs = NULL;
            HRESULT bhr = bcf(tp, &cbs);
            CHECK(SUCCEEDED(bhr) && cbs != NULL, "MFCreateByteCacheFile@8 open temp hr=0x%08lx", (unsigned long)bhr);
            if (cbs) { IMFByteStream_Close(cbs); IMFByteStream_Release(cbs); }
            DeleteFileW(tp);
        }
        if (fbm) {
            CHECK(fbm(0, 0, 0, 0, 0, 0, 0, 0) == E_NOTIMPL, "MFCreateFileBlockMap@32");
        }
        CHECK(GetProcAddress(hmf, "MFCreateCacheManager") != NULL, "mf!MFCreateCacheManager");
        CHECK(GetProcAddress(hmf, "MFCreateSequencerSourceRemoteStream") != NULL, "mf!MFCreateSequencerSourceRemoteStream");
        CHECK(GetProcAddress(hmf, "MFCreateSourceResolver") != NULL, "mf!MFCreateSourceResolver");

        typedef HRESULT (WINAPI *gmsp_t)(IUnknown *, DWORD, const GUID *, IUnknown **);
        gmsp_t gmsp = (gmsp_t)GetProcAddress(hmf, "MFGetMultipleServiceProviders");
        CHECK(gmsp != NULL, "mf!MFGetMultipleServiceProviders missing");
        if (gmsp) {
            void *pres = NULL;
            if (SUCCEEDED(CoCreateInstance(&T_CLSID_MFVideoPresenter9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFVideoPresenter, &pres)) && pres) {
                IUnknown *provs[2] = { (IUnknown *)0x1, (IUnknown *)0x1 };
                GUID svcs[2] = { T_IID_Bogus, T_IID_Bogus };
                HRESULT hr = gmsp((IUnknown *)pres, 2, svcs, provs);
                CHECK(hr == MF_E_UNSUPPORTED_SERVICE && provs[0] == NULL && provs[1] == NULL,
                      "MFGetMultipleServiceProviders unsupported hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)pres);
            }
        }
    }

    HMODULE hplat = LoadLibraryA("mfplat.dll");
    CHECK(hplat != NULL, "LoadLibrary(mfplat.dll)");
    if (hplat) {
        typedef HRESULT (WINAPI *pool_t)(REFIID, void **);
        pool_t gp = (pool_t)GetProcAddress(hplat, "LFGetGlobalPool");
        CHECK(gp != NULL, "mfplat!LFGetGlobalPool missing");
        if (gp) {
            void *pool = NULL;
            CHECK(SUCCEEDED(gp(&T_IID_IMFAttributes, &pool)) && pool != NULL, "LFGetGlobalPool");
            if (pool) IUnknown_Release((IUnknown *)pool);
            CHECK(gp(&T_IID_IMFAttributes, NULL) == E_POINTER, "LFGetGlobalPool NULL");
        }
        CHECK(GetProcAddress(hplat, "MFIsFeatureEnabled") != NULL, "mfplat!MFIsFeatureEnabled");
        CHECK(GetProcAddress(hplat, "MFIsQueueThread") != NULL, "mfplat!MFIsQueueThread");
    }

    HMODULE hplay = LoadLibraryA("mfplay.dll");
    CHECK(hplay != NULL, "LoadLibrary(mfplay.dll)");
    if (hplay) {
        CHECK(GetProcAddress(hplay, "MFPCreateMediaPlayerEx") != NULL, "mfplay!MFPCreateMediaPlayerEx");
        CHECK(GetProcAddress(hplay, "DllCanUnloadNow") != NULL, "mfplay!DllCanUnloadNow");
        CHECK(GetProcAddress(hplay, "DllGetClassObject") != NULL, "mfplay!DllGetClassObject");
        CHECK(GetProcAddress(hplay, "DllRegisterServer") != NULL, "mfplay!DllRegisterServer");
        CHECK(GetProcAddress(hplay, "DllUnregisterServer") != NULL, "mfplay!DllUnregisterServer");
    }
}

static void test_decoder_dlls(void)
{
    /* msmpeg2vdec.dll */
    HMODULE hdec = LoadLibraryA("msmpeg2vdec.dll");
    CHECK(hdec != NULL, "LoadLibrary(msmpeg2vdec.dll)");
    if (hdec) {
        DllGetClassObject_t gco = (DllGetClassObject_t)GetProcAddress(hdec, "DllGetClassObject");
        CHECK(gco != NULL, "msmpeg2vdec!DllGetClassObject");
        if (gco) {
            IClassFactory *cf = NULL;
            HRESULT hr = gco(&T_CLSID_MSH264DecoderMFT, &T_IID_IClassFactory, (void **)&cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "msmpeg2vdec!DllGetClassObject(MSH264DecoderMFT) hr=0x%08lx", (unsigned long)hr);
            if (cf) IClassFactory_Release(cf);
        }
        typedef HRESULT (WINAPI *ft_t)(void **);
        ft_t ft = (ft_t)GetProcAddress(hdec, "GetH264DecoderFunctionTable");
        CHECK(ft != NULL, "msmpeg2vdec!GetH264DecoderFunctionTable");
        if (ft) {
            void *tbl = (void *)0x99;
            CHECK(ft(&tbl) == E_NOTIMPL && tbl == NULL, "GetH264DecoderFunctionTable");
            CHECK(ft(NULL) == E_POINTER, "GetH264DecoderFunctionTable NULL");
        }
#ifdef _WIN64
        CHECK(GetProcAddress(hdec, "?GetSurface@CVIDEOfilter@@QEAAJHPEAEJ@Z") != NULL, "msmpeg2vdec GetSurface x64");
        CHECK(GetProcAddress(hdec, "?GetSurfaceSize@CVIDEOfilter@@QEAAJHPEAJ@Z") != NULL, "msmpeg2vdec GetSurfaceSize x64");
        CHECK(GetProcAddress(hdec, "?LoadSurface@CVIDEOfilter@@QEAAJHPEAEK@Z") != NULL, "msmpeg2vdec LoadSurface x64");
#else
        CHECK(GetProcAddress(hdec, "?GetSurface@CVIDEOfilter@@QAEJHPAEJ@Z") != NULL, "msmpeg2vdec GetSurface i386");
        CHECK(GetProcAddress(hdec, "?GetSurfaceSize@CVIDEOfilter@@QAEJHPAJ@Z") != NULL, "msmpeg2vdec GetSurfaceSize i386");
        CHECK(GetProcAddress(hdec, "?LoadSurface@CVIDEOfilter@@QAEJHPAEK@Z") != NULL, "msmpeg2vdec LoadSurface i386");
#endif
    }

    /* mp3dmod.dll */
    HMODULE hmp3 = LoadLibraryA("mp3dmod.dll");
    CHECK(hmp3 != NULL, "LoadLibrary(mp3dmod.dll)");
    if (hmp3) {
        DllGetClassObject_t gco = (DllGetClassObject_t)GetProcAddress(hmp3, "DllGetClassObject");
        CHECK(gco != NULL, "mp3dmod!DllGetClassObject");
        if (gco) {
            IClassFactory *cf = NULL;
            HRESULT hr = gco(&T_CLSID_CMP3DecMediaObject, &T_IID_IClassFactory, (void **)&cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "mp3dmod!DllGetClassObject(CMP3DecMediaObject) hr=0x%08lx", (unsigned long)hr);
            if (cf) IClassFactory_Release(cf);
        }
        typedef HRESULT (WINAPI *ci_t)(IUnknown *, REFIID, void **);
        ci_t ci = (ci_t)GetProcAddress(hmp3, "CreateInstance");
        CHECK(ci != NULL, "mp3dmod!CreateInstance");
        if (ci) {
            CHECK(ci(NULL, &T_IID_IUnknown, NULL) == E_POINTER, "mp3dmod!CreateInstance NULL out");
            void *tmp = (void *)0x1;
            CHECK(ci((IUnknown *)0x1, &T_IID_IClassFactory, &tmp) == E_NOINTERFACE && tmp == NULL, "mp3dmod!CreateInstance aggregation");
        }
    }
}

static void test_wmvcore_and_wmasf(void)
{
    /* wmvcore!WMValidateData + DllRegisterServer */
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibrary(wmvcore.dll)");
    if (hwmv) {
        typedef HRESULT (WINAPI *val_t)(BYTE *, DWORD *);
        val_t val = (val_t)GetProcAddress(hwmv, "WMValidateData");
        DllReg_t dreg = (DllReg_t)GetProcAddress(hwmv, "DllRegisterServer");
        CHECK(val != NULL && dreg != NULL, "wmvcore exports missing");
        if (dreg) CHECK(dreg() == S_OK, "wmvcore!DllRegisterServer");
        if (val) {
            DWORD sz = 0;
            CHECK(val(NULL, NULL) == E_INVALIDARG, "WMValidateData NULL size");
            CHECK(val(NULL, &sz) == S_OK && sz >= 30, "WMValidateData size query sz=%lu", (unsigned long)sz);

            /* Build a valid 108-byte ASF Header Object with one 78-byte Stream Properties sub-object */
            BYTE asf[108];
            memset(asf, 0, sizeof(asf));
            static const BYTE asf_hdr_guid[16] = {
                0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C
            };
            static const BYTE sp_guid[16] = {
                0x91,0x07,0xDC,0xB7,0xB7,0xA9,0xCF,0x11,0x8E,0xE6,0x00,0xC0,0x0C,0x20,0x53,0x65
            };
            uint64_t hdr_sz = sizeof(asf);
            uint32_t sub_cnt = 1;
            memcpy(asf, asf_hdr_guid, 16);
            memcpy(asf + 16, &hdr_sz, 8);
            memcpy(asf + 24, &sub_cnt, 4);
            asf[28] = 1; asf[29] = 2;
            uint64_t sp_sz = 78;
            uint16_t sp_flags = 3; /* stream number 3 */
            memcpy(asf + 30, sp_guid, 16);
            memcpy(asf + 46, &sp_sz, 8);
            memcpy(asf + 30 + 72, &sp_flags, 2);

            DWORD asf_len = sizeof(asf);
            CHECK(val(asf, &asf_len) == S_OK, "WMValidateData valid ASF");
            BYTE id3[16] = { 'I','D','3',3,0,0,0,0,0,0 };
            DWORD id3_len = sizeof(id3);
            CHECK(val(id3, &id3_len) == S_OK, "WMValidateData valid ID3");
            BYTE bad[64] = { 'N','O','P','E' };
            DWORD bad_len = sizeof(bad);
            CHECK(FAILED(val(bad, &bad_len)), "WMValidateData rejects garbage");

            /* Now test wmasf.dll (all 35 exports + functional parsing/math) */
            HMODULE hasf = LoadLibraryA("wmasf.dll");
            CHECK(hasf != NULL, "LoadLibrary(wmasf.dll)");
            if (hasf) {
                const char *all35[] = {
                    "ASFCreateLibrary","ASFGetHeaderObject","ASFGetRootObject","ASFGetStreamPropertiesObject",
                    "ASFFindHeaderObject","ASFFindRootObject","ASFFindStreamPropertiesObject","CreateAsfCellPoolAllocator",
                    "ASFCreateIndexMaker","ASFCreateIndexMakerFileSink","ASFAddPresDelta","ASFAddSendDelta",
                    "ASFGUIDFromCodecID","ASFGUIDToCodecID","ASFReadHeaderFromFile","ASFCalculatePresDelta",
                    "ASFCreateBitrateTracker","ASFWriteHeaderToFile","ASFCreateIOMonitor","ASFGetDataUnitInfo",
                    "ASFCreateMediaObjectIndexMaker","ASFCreateStreamSelector","ASFGetTimeBase","ASFPresDeltaTimeToTime",
                    "ASFPresDeltaToFull","ASFPresFullToDelta","ASFPresTimeToSendTime","ASFPresTimeToTime",
                    "ASFReadHeaderFromFileHandle","ASFSendTimeToPresTime","ASFSendTimeToTime","ASFSetDataUnitInfo",
                    "ASFTimeToPresDeltaTime","ASFTimeToPresTime","ASFTimeToSendTime"
                };
                for (int i = 0; i < 35; i++)
                    CHECK(GetProcAddress(hasf, all35[i]) != NULL, "wmasf!%s missing", all35[i]);

                /* Functional checks: timestamp math, codec GUID round-trip, ASF header parsing */
                typedef uint64_t (WINAPI *tb_t)(void);
                typedef DWORD    (WINAPI *t2p_t)(uint64_t);
                typedef uint64_t (WINAPI *p2t_t)(DWORD);
                typedef DWORD    (WINAPI *p2s_t)(DWORD, uint64_t);
                typedef int32_t  (WINAPI *calc_t)(DWORD, DWORD);
                typedef HRESULT  (WINAPI *gfrom_t)(DWORD, GUID *);
                typedef HRESULT  (WINAPI *gto_t)(const GUID *, DWORD *);
                typedef HRESULT  (WINAPI *find_hdr_t)(const BYTE *, DWORD, const GUID *, const BYTE **, DWORD *);
                typedef HRESULT  (WINAPI *find_sp_t)(const BYTE *, DWORD, WORD, const BYTE **, DWORD *);
                typedef HRESULT  (WINAPI *clib_t)(void **);
                typedef HRESULT  (WINAPI *css_t)(void *, void **);
                typedef DWORD    (WINAPI *s2p_t)(DWORD, uint64_t);
                typedef HRESULT  (WINAPI *wr_hdr_t)(LPCWSTR, const BYTE *, DWORD);
                typedef HRESULT  (WINAPI *rd_hdr_t)(LPCWSTR, BYTE **, DWORD *);
                typedef HRESULT  (WINAPI *rd_hnd_t)(HANDLE, BYTE **, DWORD *);

                tb_t tb = (tb_t)GetProcAddress(hasf, "ASFGetTimeBase");
                t2p_t t2p = (t2p_t)GetProcAddress(hasf, "ASFTimeToPresTime");
                p2t_t p2t = (p2t_t)GetProcAddress(hasf, "ASFPresTimeToTime");
                p2s_t p2s = (p2s_t)GetProcAddress(hasf, "ASFPresTimeToSendTime");
                s2p_t s2p = (s2p_t)GetProcAddress(hasf, "ASFSendTimeToPresTime");
                calc_t cd = (calc_t)GetProcAddress(hasf, "ASFCalculatePresDelta");
                gfrom_t gf = (gfrom_t)GetProcAddress(hasf, "ASFGUIDFromCodecID");
                gto_t gt = (gto_t)GetProcAddress(hasf, "ASFGUIDToCodecID");
                find_hdr_t fh = (find_hdr_t)GetProcAddress(hasf, "ASFGetHeaderObject");
                find_sp_t fsp = (find_sp_t)GetProcAddress(hasf, "ASFGetStreamPropertiesObject");
                clib_t clib = (clib_t)GetProcAddress(hasf, "ASFCreateLibrary");
                css_t css = (css_t)GetProcAddress(hasf, "ASFCreateStreamSelector");
                wr_hdr_t wrh = (wr_hdr_t)GetProcAddress(hasf, "ASFWriteHeaderToFile");
                rd_hdr_t rdh = (rd_hdr_t)GetProcAddress(hasf, "ASFReadHeaderFromFile");
                rd_hnd_t rdhnd = (rd_hnd_t)GetProcAddress(hasf, "ASFReadHeaderFromFileHandle");

                CHECK(tb() == 10000000ULL, "ASFGetTimeBase");
                CHECK(t2p(5000000ULL) == 500, "ASFTimeToPresTime");
                CHECK(p2t(500) == 5000000ULL, "ASFPresTimeToTime");
                CHECK(p2s(3000, 1000) == 2000, "ASFPresTimeToSendTime");
                /* M1 regression: ASFSendTimeToPresTime 64-bit saturation */
                CHECK(s2p(100, UINT64_MAX) == UINT32_MAX, "ASFSendTimeToPresTime UINT64_MAX saturation");
                CHECK(s2p(UINT32_MAX, 1) == UINT32_MAX, "ASFSendTimeToPresTime UINT32_MAX+1 saturation");
                CHECK(s2p(2000, 1000) == 3000, "ASFSendTimeToPresTime normal");
                CHECK(cd(1500, 1000) == 500, "ASFCalculatePresDelta");

                GUID cg;
                DWORD cid = 0;
                CHECK(gf(0x32564D57u, &cg) == S_OK && gt(&cg, &cid) == S_OK && cid == 0x32564D57u, "ASFGUIDFrom/ToCodecID");
                CHECK(gf(1, NULL) == E_POINTER, "ASFGUIDFromCodecID NULL");

                GUID sp_g;
                memcpy(&sp_g, sp_guid, 16);
                const BYTE *found = NULL;
                DWORD found_sz = 0;
                CHECK(fh(asf, sizeof(asf), &sp_g, &found, &found_sz) == S_OK && found == asf + 30 && found_sz == 78,
                      "ASFGetHeaderObject found=%p sz=%lu", found, (unsigned long)found_sz);
                /* H2 regression: exact ASF_E_INVALIDHEADER (0xC00D07E2) */
                CHECK(fh(bad, sizeof(bad), &sp_g, &found, &found_sz) == (HRESULT)0xC00D07E2,
                      "ASFGetHeaderObject invalid header exact ASF_E_INVALIDHEADER=0xC00D07E2");
                found = NULL; found_sz = 0;
                CHECK(fsp(asf, sizeof(asf), 3, &found, &found_sz) == S_OK && found == asf + 30 && found_sz == 78,
                      "ASFGetStreamPropertiesObject(3)");
                CHECK(fsp(asf, sizeof(asf), 9, &found, &found_sz) == (HRESULT)0xC00D07F0,
                      "ASFGetStreamPropertiesObject(9) exact ASF_E_NOTFOUND");

                /* M4 + L3 regression: ASFWriteHeaderToFile + ASFReadHeaderFromFileHandle (with non-zero cursor) + missing file error */
                WCHAR td[MAX_PATH], tp[MAX_PATH];
                GetTempPathW(MAX_PATH, td);
                GetTempFileNameW(td, L"asf", 0, tp);
                CHECK(wrh(tp, asf, sizeof(asf)) == S_OK, "ASFWriteHeaderToFile");
                BYTE *rd_buf = NULL;
                DWORD rd_sz = 0;
                CHECK(rdh(tp, &rd_buf, &rd_sz) == S_OK && rd_buf && rd_sz == sizeof(asf) && memcmp(rd_buf, asf, sizeof(asf)) == 0,
                      "ASFReadHeaderFromFile round-trip");
                if (rd_buf) CoTaskMemFree(rd_buf);
                HANDLE h_asf = CreateFileW(tp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h_asf != INVALID_HANDLE_VALUE) {
                    SetFilePointer(h_asf, 20, NULL, FILE_BEGIN);
                    rd_buf = NULL; rd_sz = 0;
                    CHECK(rdhnd(h_asf, &rd_buf, &rd_sz) == S_OK && rd_buf && rd_sz == sizeof(asf),
                          "ASFReadHeaderFromFileHandle seeks to 0");
                    if (rd_buf) CoTaskMemFree(rd_buf);
                    CloseHandle(h_asf);
                }
                DeleteFileW(tp);
                rd_buf = NULL; rd_sz = 0;
                CHECK(rdh(L"C:\\nonexistent_asf_482_test_dir\\missing.asf", &rd_buf, &rd_sz) == (HRESULT)0x80070003,
                      "ASFReadHeaderFromFile propagates ERROR_PATH_NOT_FOUND");

                /* C2 regression: ASFCreateStreamSelector invalid pointer & non-IMFASFProfile COM object */
                void *sel = (void *)0x1;
                CHECK(css((void *)0x1234, &sel) == E_INVALIDARG && sel == NULL, "ASFCreateStreamSelector invalid ptr");
                IMFAttributes *non_prof = NULL;
                if (SUCCEEDED(MFCreateAttributes(&non_prof, 1)) && non_prof) {
                    sel = NULL;
                    CHECK(css(non_prof, &sel) == S_OK && sel != NULL, "ASFCreateStreamSelector non-IMFASFProfile COM obj");
                    if (sel) IUnknown_Release((IUnknown *)sel);
                    IMFAttributes_Release(non_prof);
                }

                void *lib = NULL;
                CHECK(clib(&lib) == S_OK && lib != NULL, "ASFCreateLibrary");
                if (lib) IUnknown_Release((IUnknown *)lib);
                CHECK(clib(NULL) == E_POINTER, "ASFCreateLibrary NULL");
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%08lx", (unsigned long)hr);

    /* 1. All 16 COM classes via both CoCreateInstance AND DllGetClassObject */
    test_com_class_both("evr.dll",         "MFVideoMixer9",                &T_CLSID_MFVideoMixer9,         &T_IID_IMFTransform);
    test_com_class_both("evr.dll",         "MFVideoPresenter9",            &T_CLSID_MFVideoPresenter9,     &T_IID_IMFVideoPresenter);
    test_com_class_both("mf.dll",          "FileSchemePlugin",             &T_CLSID_FileSchemePlugin,      &T_IID_IMFSchemeHandler);
    test_com_class_both("mf.dll",          "HttpSchemePlugin",             &T_CLSID_HttpSchemePlugin,      &T_IID_IMFSchemeHandler);
    test_com_class_both("mf.dll",          "SecureHttpSchemePlugin",       &T_CLSID_SecureHttpSchemePlug,  &T_IID_IMFSchemeHandler);
    test_com_class_both("mf.dll",          "UrlmonSchemePlugin",           &T_CLSID_UrlmonSchemePlugin,    &T_IID_IMFSchemeHandler);
    test_com_class_both("mfasfsrcsnk.dll", "AsfByteStreamPlugin",          &T_CLSID_AsfByteStreamPlugin,   &T_IID_IMFByteStreamHandler);
    test_com_class_both("mfh264enc.dll",   "CMSH264EncoderMFT",            &T_CLSID_CMSH264EncoderMFT,     &T_IID_IMFTransform);
    test_com_class_both("mfmp4srcsnk.dll", "MFMP3SinkClassFactory",        &T_CLSID_MFMP3SinkClassFactory, &T_IID_IMFSinkClassFactory);
    test_com_class_both("mfmp4srcsnk.dll", "MFMPEG4SinkClassFactory",      &T_CLSID_MFMPEG4SinkFactory,    &T_IID_IMFSinkClassFactory);
    test_com_class_both("mfmp4srcsnk.dll", "MPEG4ByteStreamHandlerPlugin", &T_CLSID_MPEG4ByteStreamPlugin, &T_IID_IMFByteStreamHandler);
    test_com_class_both("mfreadwrite.dll", "MFReadWriteClassFactory",      &T_CLSID_MFReadWriteFactory,    &T_IID_IMFRWClassFactory);
    test_com_class_both("mfsrcsnk.dll",    "AVIByteStreamPlugin",          &T_CLSID_AVIByteStreamPlugin,   &T_IID_IMFByteStreamHandler);
    test_com_class_both("mfsrcsnk.dll",    "MFWAVESinkClassFactory",       &T_CLSID_MFWAVESinkFactory,     &T_IID_IMFSinkClassFactory);
    test_com_class_both("mfsrcsnk.dll",    "MP3ByteStreamPlugin",          &T_CLSID_MP3ByteStreamPlugin,   &T_IID_IMFByteStreamHandler);
    test_com_class_both("mfsrcsnk.dll",    "WAVByteStreamPlugin",          &T_CLSID_WAVByteStreamPlugin,   &T_IID_IMFByteStreamHandler);

    /* 2. Deep functional tests */
    test_evr_classes_and_exports();
    test_scheme_and_bsh_handlers();
    test_h264_encoder_mft();
    test_sink_factories_and_rw_factory();
    test_mf_and_mfplat_and_mfplay_exports();
    test_decoder_dlls();
    test_wmvcore_and_wmasf();

    MFShutdown();
    CoUninitialize();

    if (g_failures) {
        fprintf(stderr, "P1_4_VIDEO_MF_482 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("P1_4_VIDEO_MF_482 OK\n");
    return 0;
}
