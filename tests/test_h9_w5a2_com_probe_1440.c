/*
 * test_h9_w5a2_com_probe_1440.c — Regression test for H9C-12 Part 2:
 * Verifies tt_probe_com_iface + tt::AppCall on guest COM interface parameters
 * across all 8 Part 2 files:
 *   mf_dxva_ifaces.cpp, mfplat.cpp, mf_video_classes.cpp, mfbuffer.cpp,
 *   mfsession.cpp, oleaut32_ext.cpp, dshow_classes.cpp, mf_ext.cpp
 * plus Win11 26100 stopped-clock parity check (MF-1).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { void **vtbl; LONG refs; LONG calls; } FakeCom;

static HRESULT STDMETHODCALLTYPE fake_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fake_addref(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE fake_release(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE fake_pin_qdir(void *self, DWORD *dir)
{
    (void)self;
    if (dir) *dir = 1 /* PINDIR_OUTPUT */;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fake_method(void *self)
{
    FakeCom *f = (FakeCom *)self;
    InterlockedIncrement(&f->calls);
    return E_FAIL;
}

typedef struct {
    BYTE *base;
    FakeCom obj;
} GuardedIface;

static void *g_noaccess;

static void init_guarded(GuardedIface *g, size_t nslots, int bad_slot)
{
    g->base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g->base) { fprintf(stderr, "VirtualAlloc failed\n"); exit(2); }
    DWORD old = 0;
    if (!VirtualProtect(g->base + 4096, 4096, PAGE_NOACCESS, &old)) {
        fprintf(stderr, "VirtualProtect failed\n"); exit(2);
    }
    void **vtbl = (void **)(g->base + 4096) - nslots;
    for (size_t i = 0; i < nslots; i++) {
        if (i == 0) vtbl[i] = (void *)fake_qi;
        else if (i == 1) vtbl[i] = (void *)fake_addref;
        else if (i == 2) vtbl[i] = (void *)fake_release;
        else vtbl[i] = (void *)fake_method;
    }
    if (bad_slot >= 0 && (size_t)bad_slot < nslots) vtbl[bad_slot] = g_noaccess;
    else if (bad_slot == -2 && nslots > 0) vtbl[nslots - 1] = NULL;
    g->obj.vtbl = vtbl;
    g->obj.refs = 1;
    g->obj.calls = 0;
}

static void free_guarded(GuardedIface *g)
{
    if (g->base) { VirtualFree(g->base, 0, MEM_RELEASE); g->base = NULL; }
}

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);
#define VT(o, idx, ty) ((ty)(((void ***)(o))[0][(idx)]))
static void rel(void *o) { if (o) VT(o, 2, FnRelease)(o); }

/* ---- GUIDs ---- */
static const GUID IID_IUnknown_              = { 0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID IID_IFont_                 = { 0xBEF6E002,0xA874,0x101A,{0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB} };
static const GUID CLSID_StdFont_             = { 0x0BE35203,0x8F91,0x11CE,{0x9D,0xE3,0x00,0xAA,0x00,0x4B,0xB8,0x51} };
static const GUID IID_IMFTransform_          = { 0xBF94C121,0x5B05,0x4E6F,{0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D} };
static const GUID CLSID_CMSH264EncoderMFT_   = { 0x6CA50344,0x051A,0x4DED,{0x97,0x79,0xA4,0x33,0x05,0x16,0x5E,0x35} };
static const GUID CLSID_MFReadWriteFactory_  = { 0x48E2ED0F,0x98C2,0x4A37,{0xBE,0xD5,0x16,0x63,0x12,0xDD,0xD8,0x3F} };
static const GUID IID_IMFReadWriteFactory_   = { 0xE7FE2E12,0x661C,0x40DA,{0x92,0xF9,0x4F,0x00,0x2A,0xB6,0x76,0x27} };
static const GUID CLSID_MFSourceReader_      = { 0x1777133C,0x0881,0x411B,{0xA5,0x77,0xAD,0x54,0x5F,0x07,0x14,0xC4} };
static const GUID IID_IMF2DBuffer2_          = { 0x33AE5EA6,0x4316,0x436F,{0x8D,0xDD,0xD7,0x3D,0x22,0xF8,0x29,0xEC} };
static const GUID IID_IMFVideoSampleAlloc_   = { 0x86CBC910,0xE533,0x4751,{0x8E,0x3B,0xF1,0x9B,0x5B,0x80,0x6A,0x03} };
static const GUID IID_IMFVideoSampleAllocEx_ = { 0x545B3A48,0x3283,0x4F62,{0x86,0x6F,0xA6,0x2D,0x8F,0x59,0x8F,0x9F} };
static const GUID IID_IDirect3DSurface9_     = { 0x0CFBAF3A,0x9FF6,0x429A,{0x99,0xB3,0xA2,0x79,0x6A,0xF8,0xB8,0x9B} };
static const GUID IID_IMFWorkQueueServices_  = { 0x35FE1BB8,0xA3A9,0x40FE,{0xBB,0xEC,0xEB,0x56,0x9C,0x9C,0xC1,0xC1} };
static const GUID MF_WORKQUEUE_SERVICES_     = { 0x8027C55D,0x10B6,0x4CE2,{0xBA,0x89,0xD5,0xCE,0xF0,0x38,0x3E,0xB1} };
static const GUID IID_IMFGetService_         = { 0xFA993888,0x4383,0x415A,{0xA9,0x30,0xDD,0x47,0x2A,0x8C,0xF6,0xF7} };
static const GUID IID_IMFClock_              = { 0x2EB1E945,0x18B8,0x4139,{0x9B,0x1A,0xD5,0xD5,0x84,0x81,0x85,0x30} };
static const GUID IID_IMFPresentationClock_  = { 0x868CE85C,0x8EA9,0x4F55,{0xAB,0x82,0xB0,0x09,0xA9,0x10,0xA8,0x05} };
static const GUID CLSID_MediaStreamFilter_   = { 0x49C47CE0,0x9BA4,0x11D0,{0x82,0x12,0x00,0xC0,0x4F,0xC3,0x2C,0x45} };
static const GUID CLSID_AviDest_             = { 0xE2510970,0xF137,0x11CE,{0x8B,0x67,0x00,0xAA,0x00,0xA3,0xF1,0xA6} };
static const GUID CLSID_CaptureGraphBuilder2_= { 0xBF87B6E1,0x8C27,0x11D0,{0xB3,0xF0,0x00,0xAA,0x00,0x37,0x61,0xC5} };
static const GUID IID_IBaseFilter_           = { 0x56A86895,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_IPin_                  = { 0x56A86891,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_IMemInputPin_          = { 0x56A8689D,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_ICaptureGraphBuilder2_ = { 0x93E5A4E0,0x2D50,0x11D2,{0xAB,0xFA,0x00,0xA0,0xC9,0xC6,0xE3,0x8D} };
static const GUID MF_MT_MAJOR_TYPE_          = { 0x48EBA18E,0xF8C9,0x4687,{0xBF,0x11,0x0A,0x74,0xC9,0xF9,0x6A,0x8F} };
static const GUID MF_MT_SUBTYPE_             = { 0xF7E34C9A,0x42E8,0x4714,{0xB7,0x4B,0xCB,0x29,0xD7,0x2C,0x35,0xE5} };
static const GUID MFMediaType_Audio_         = { 0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFAudioFormat_PCM_         = { 0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFMediaType_Video_         = { 0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFVideoFormat_NV12_        = { 0x3231564E,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };

typedef struct {
    DWORD dwStreamID;
    void *pSample;
    DWORD dwStatus;
    void *pEvents;
} MFT_OUT_BUF;

/* 1. mfplat.cpp */
static void test_mfplat(HMODULE hmfp)
{
    typedef HRESULT (WINAPI *FnCreateMT)(void **);
    typedef HRESULT (WINAPI *FnCreateSample)(void **);
    typedef HRESULT (WINAPI *FnCreateEQ)(void **);
    typedef HRESULT (WINAPI *FnCreateCol)(void **);
    typedef HRESULT (WINAPI *FnCreateWfx)(void *, void **, UINT *, UINT);
    typedef HRESULT (WINAPI *FnCreateLeg)(void *, void *, DWORD, void **);
    typedef HRESULT (WINAPI *FnCreateWrap)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *FnSerAttr)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *FnDeserAttr)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *FnCreateD3D12Sync)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *FnCreateAttr)(void **, UINT);

    FnCreateMT fn_mt = (FnCreateMT)GetProcAddress(hmfp, "MFCreateMediaType");
    FnCreateSample fn_samp = (FnCreateSample)GetProcAddress(hmfp, "MFCreateSample");
    FnCreateEQ fn_eq = (FnCreateEQ)GetProcAddress(hmfp, "MFCreateEventQueue");
    FnCreateCol fn_col = (FnCreateCol)GetProcAddress(hmfp, "MFCreateCollection");
    FnCreateWfx fn_wfx = (FnCreateWfx)GetProcAddress(hmfp, "MFCreateWaveFormatExFromMFMediaType");
    FnCreateLeg fn_leg = (FnCreateLeg)GetProcAddress(hmfp, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    FnCreateWrap fn_wrap = (FnCreateWrap)GetProcAddress(hmfp, "MFCreateMediaBufferWrapper");
    FnSerAttr fn_ser = (FnSerAttr)GetProcAddress(hmfp, "MFSerializeAttributesToStream");
    FnDeserAttr fn_deser = (FnDeserAttr)GetProcAddress(hmfp, "MFDeserializeAttributesFromStream");
    FnCreateD3D12Sync fn_d12 = (FnCreateD3D12Sync)GetProcAddress(hmfp, "MFCreateD3D12SynchronizationObject");
    FnCreateAttr fn_attr = (FnCreateAttr)GetProcAddress(hmfp, "MFCreateAttributes");

    CHECK(fn_mt && fn_samp && fn_eq && fn_col && fn_wfx && fn_leg && fn_wrap && fn_ser && fn_deser && fn_d12 && fn_attr,
          "mfplat exports missing");
    if (!fn_mt || !fn_samp || !fn_eq || !fn_col) return;

    GuardedIface g2, g3, g4, g6, g7, g15, g29, g31;
    init_guarded(&g2, 2, -1);
    init_guarded(&g3, 3, -1);
    init_guarded(&g4, 4, -1);
    init_guarded(&g6, 6, -1);
    init_guarded(&g7, 7, -1);
    init_guarded(&g15, 15, -1);
    init_guarded(&g29, 29, -1);
    init_guarded(&g31, 31, -1);

    /* MediaType::IsEqual (slot 35) */
    void *mt = NULL;
    CHECK(fn_mt(&mt) == S_OK && mt, "MFCreateMediaType");
    if (mt) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetGUID)(void *, const GUID *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *FnIsEqual)(void *, void *, DWORD *);
        DWORD fl = 0;
        /* Precedence: unset major type + non-null -> S_FALSE; unset + NULL -> E_INVALIDARG */
        CHECK(VT(mt, 35, FnIsEqual)(mt, &g2.obj, &fl) == S_FALSE, "IsEqual unset+nonnull");
        CHECK(VT(mt, 35, FnIsEqual)(mt, NULL, &fl) == E_INVALIDARG, "IsEqual unset+NULL");
        VT(mt, 24, FnSetGUID)(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
        CHECK(VT(mt, 35, FnIsEqual)(mt, NULL, &fl) == E_POINTER, "IsEqual set+NULL");
        CHECK(VT(mt, 35, FnIsEqual)(mt, g_noaccess, &fl) == E_INVALIDARG, "IsEqual unmapped");
        CHECK(VT(mt, 35, FnIsEqual)(mt, &g31.obj, &fl) == E_INVALIDARG, "IsEqual 31-slot truncated");
        rel(mt);
    }

    /* Sample::AddBuffer (slot 42) and CopyToBuffer (slot 46) */
    void *samp = NULL;
    CHECK(fn_samp(&samp) == S_OK && samp, "MFCreateSample");
    if (samp) {
        typedef HRESULT (STDMETHODCALLTYPE *FnAddBuf)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnCopyBuf)(void *, void *);
        CHECK(VT(samp, 42, FnAddBuf)(samp, g_noaccess) == E_INVALIDARG, "Sample::AddBuffer unmapped");
        CHECK(VT(samp, 42, FnAddBuf)(samp, &g2.obj) == E_INVALIDARG, "Sample::AddBuffer 2-slot");
        CHECK(VT(samp, 46, FnCopyBuf)(samp, g_noaccess) == E_INVALIDARG, "Sample::CopyToBuffer unmapped");
        CHECK(VT(samp, 46, FnCopyBuf)(samp, &g6.obj) == E_INVALIDARG, "Sample::CopyToBuffer 6-slot");
        rel(samp);
    }

    /* EventQueue::QueueEvent (slot 6), EndGetEvent (slot 5), QueueEventParamUnk (slot 8) */
    void *eq = NULL;
    CHECK(fn_eq(&eq) == S_OK && eq, "MFCreateEventQueue");
    if (eq) {
        typedef HRESULT (STDMETHODCALLTYPE *FnQueueEv)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnEndGet)(void *, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnQueueUnk)(void *, DWORD, const GUID *, HRESULT, void *);
        void *ev = NULL;
        CHECK(VT(eq, 6, FnQueueEv)(eq, g_noaccess) == E_INVALIDARG, "QueueEvent unmapped");
        CHECK(VT(eq, 6, FnQueueEv)(eq, &g2.obj) == E_INVALIDARG, "QueueEvent 2-slot");
        CHECK(VT(eq, 6, FnQueueEv)(eq, NULL) == S_OK, "QueueEvent(NULL) must stay S_OK");
        CHECK(VT(eq, 5, FnEndGet)(eq, &g6.obj, &ev) == E_INVALIDARG, "EndGetEvent 6-slot");
        CHECK(VT(eq, 8, FnQueueUnk)(eq, 1, &IID_IUnknown_, S_OK, g_noaccess) == E_INVALIDARG, "QueueEventParamUnk unmapped");
        rel(eq);
    }

    /* Collection::AddElement (slot 5), InsertElementAt (slot 7) */
    void *col = NULL;
    CHECK(fn_col(&col) == S_OK && col, "MFCreateCollection");
    if (col) {
        typedef HRESULT (STDMETHODCALLTYPE *FnAddEl)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnInsEl)(void *, DWORD, void *);
        CHECK(VT(col, 5, FnAddEl)(col, g_noaccess) == E_INVALIDARG, "Collection::AddElement unmapped");
        CHECK(VT(col, 5, FnAddEl)(col, &g2.obj) == E_INVALIDARG, "Collection::AddElement 2-slot");
        CHECK(VT(col, 7, FnInsEl)(col, 0, g_noaccess) == E_INVALIDARG, "Collection::InsertElementAt unmapped");
        rel(col);
    }

    /* MFCreateWaveFormatExFromMFMediaType, LegacyBuffer, BufferWrapper */
    void *wfx = NULL; UINT wfx_sz = 0;
    CHECK(fn_wfx(g_noaccess, &wfx, &wfx_sz, 0) == E_INVALIDARG, "CreateWfxFromMT unmapped");
    CHECK(fn_wfx(&g15.obj, &wfx, &wfx_sz, 0) == E_INVALIDARG, "CreateWfxFromMT 15-slot");

    void *out_buf = NULL;
    CHECK(fn_leg(NULL, g_noaccess, 0, &out_buf) == E_INVALIDARG, "LegacyMediaBuffer unmapped");
    CHECK(fn_leg(NULL, &g7.obj, 0, &out_buf) == E_INVALIDARG, "LegacyMediaBuffer 7-slot");
    CHECK(fn_wrap(g_noaccess, 0, 0, &out_buf) == E_INVALIDARG, "BufferWrapper unmapped");
    CHECK(fn_wrap(&g7.obj, 0, 0, &out_buf) == E_INVALIDARG, "BufferWrapper 7-slot");

    /* MFSerializeAttributesToStream / MFDeserializeAttributesFromStream */
    void *attrs = NULL;
    fn_attr(&attrs, 0);
    if (attrs) {
        CHECK(fn_ser(&g31.obj, 0, &g4.obj) == E_INVALIDARG, "SerAttr 31-slot attr");
        CHECK(fn_ser(attrs, 0, &g4.obj) == E_INVALIDARG, "SerAttr 4-slot stm");
        CHECK(fn_deser(&g29.obj, 0, &g4.obj) == E_INVALIDARG, "DeserAttr 29-slot attr");
        CHECK(fn_deser(attrs, 0, &g3.obj) == E_INVALIDARG, "DeserAttr 3-slot stm");
        rel(attrs);
    }

    /* MFCreateD3D12SynchronizationObject */
    void *sync_obj = NULL;
    CHECK(fn_d12(g_noaccess, &IID_IUnknown_, &sync_obj) == E_INVALIDARG, "CreateD3D12Sync unmapped");
    CHECK(fn_d12(&g2.obj, &IID_IUnknown_, &sync_obj) == E_INVALIDARG, "CreateD3D12Sync 2-slot");

    free_guarded(&g2); free_guarded(&g3); free_guarded(&g4); free_guarded(&g6);
    free_guarded(&g7); free_guarded(&g15); free_guarded(&g29); free_guarded(&g31);
}

/* 2. mf_dxva_ifaces.cpp */
static void test_mf_dxva_ifaces(HMODULE hmf)
{
    typedef HRESULT (WINAPI *FnCreateSession)(void *, void **);
    FnCreateSession fn_sess = (FnCreateSession)GetProcAddress(hmf, "MFCreateMediaSession");
    CHECK(fn_sess != NULL, "MFCreateMediaSession missing");
    if (!fn_sess) return;

    void *sess = NULL;
    if (fn_sess(NULL, &sess) != S_OK || !sess) { CHECK(0, "MFCreateMediaSession failed"); return; }

    void *gs = NULL;
    if (VT(sess, 0, FnQI)(sess, &IID_IMFGetService_, &gs) == S_OK && gs) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetSvc)(void *, const GUID *, const GUID *, void **);
        void *wqs = NULL;
        if (VT(gs, 3, FnGetSvc)(gs, &MF_WORKQUEUE_SERVICES_, &IID_IMFWorkQueueServices_, &wqs) == S_OK && wqs) {
            /* Non-readable fn ptr in slot 4 (GetStatus): old probe_vtable only checked non-null! */
            GuardedIface g_badfn;
            init_guarded(&g_badfn, 8, 4);
            typedef HRESULT (STDMETHODCALLTYPE *FnEndReg)(void *, void *);
            HRESULT hr = VT(wqs, 4, FnEndReg)(wqs, &g_badfn.obj);
            CHECK(hr == E_INVALIDARG, "WorkQueueServices::EndReg bad fn ptr hr=%#lx", (unsigned long)hr);
            free_guarded(&g_badfn);
            rel(wqs);
        }
        rel(gs);
    }
    typedef HRESULT (STDMETHODCALLTYPE *FnShutdown)(void *);
    VT(sess, 12, FnShutdown)(sess);
    rel(sess);
}

/* 3. mf_video_classes.cpp */
static void test_mf_video_classes(HMODULE hmf)
{
    typedef HRESULT (WINAPI *FnAppProxy)(void *, const GUID *, void **);
    FnAppProxy fn_proxy = (FnAppProxy)GetProcAddress(hmf, "MFCreateAppSourceProxy");
    CHECK(fn_proxy != NULL, "MFCreateAppSourceProxy missing");
    GuardedIface g2, g3;
    init_guarded(&g2, 2, -1);
    init_guarded(&g3, 3, -1);

    if (fn_proxy) {
        void *out = NULL;
        CHECK(fn_proxy(&g2.obj, &IID_IUnknown_, &out) == E_INVALIDARG, "MFCreateAppSourceProxy 2-slot");
    }

    void *mft = NULL;
    if (CoCreateInstance(&CLSID_CMSH264EncoderMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_, &mft) == S_OK && mft) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetType)(void *, DWORD, void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *FnProcIn)(void *, DWORD, void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *FnProcOut)(void *, DWORD, DWORD, MFT_OUT_BUF *, DWORD *);
        /* 3-slot vtable passed old probe_obj(p) which only probed sizeof(void*)! */
        CHECK(VT(mft, 15, FnSetType)(mft, 0, &g3.obj, 0) == E_INVALIDARG, "H264::SetInputType 3-slot");
        CHECK(VT(mft, 16, FnSetType)(mft, 0, &g3.obj, 0) == E_INVALIDARG, "H264::SetOutputType 3-slot");
        CHECK(VT(mft, 24, FnProcIn)(mft, 0, &g3.obj, 0) == E_POINTER ||
              VT(mft, 24, FnProcIn)(mft, 0, &g3.obj, 0) == E_INVALIDARG ||
              VT(mft, 24, FnProcIn)(mft, 0, &g3.obj, 0) == (HRESULT)0xC00D6D60,
              "H264::ProcessInput 3-slot safe");
        MFT_OUT_BUF ob = { 0, &g3.obj, 0, NULL };
        DWORD st = 0;
        CHECK(VT(mft, 25, FnProcOut)(mft, 0, 1, &ob, &st) == E_INVALIDARG, "H264::ProcessOutput 3-slot");
        rel(mft);
    } else {
        CHECK(0, "CoCreateInstance(CMSH264EncoderMFT) failed");
    }

    void *rwf = NULL;
    if (CoCreateInstance(&CLSID_MFReadWriteFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFReadWriteFactory_, &rwf) == S_OK && rwf) {
        typedef HRESULT (STDMETHODCALLTYPE *FnFromObj)(void *, const GUID *, void *, void *, const GUID *, void **);
        void *out = NULL;
        CHECK(VT(rwf, 4, FnFromObj)(rwf, &CLSID_MFSourceReader_, &g2.obj, NULL, &IID_IUnknown_, &out) == E_POINTER,
              "ReadWriteClassFactory::CreateInstanceFromObject 2-slot");
        rel(rwf);
    }

    free_guarded(&g2); free_guarded(&g3);
}

/* 4. mfbuffer.cpp */
static void test_mfbuffer(HMODULE hmfp)
{
    typedef HRESULT (WINAPI *FnCreate2D)(DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *FnFromMT)(void *, LONGLONG, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *FnCreateAllocEx)(const GUID *, void **);
    typedef HRESULT (WINAPI *FnCreateDXSurf)(const GUID *, void *, BOOL, void **);

    FnCreate2D fn_2d = (FnCreate2D)GetProcAddress(hmfp, "MFCreate2DMediaBuffer");
    FnFromMT fn_fmt = (FnFromMT)GetProcAddress(hmfp, "MFCreateMediaBufferFromMediaType");
    FnCreateAllocEx fn_alloc = (FnCreateAllocEx)GetProcAddress(hmfp, "MFCreateVideoSampleAllocatorEx");
    FnCreateDXSurf fn_dx = (FnCreateDXSurf)GetProcAddress(hmfp, "MFCreateDXSurfaceBuffer");
    CHECK(fn_2d && fn_fmt && fn_alloc && fn_dx, "mfbuffer exports missing");

    GuardedIface g2, g7, g10, g33;
    init_guarded(&g2, 2, -1);
    init_guarded(&g7, 7, -1);
    init_guarded(&g10, 10, -1);
    init_guarded(&g33, 33, -1);

    if (fn_2d) {
        void *mb = NULL;
        if (fn_2d(16, 16, 0x3231564E /* NV12 */, FALSE, &mb) == S_OK && mb) {
            void *b2 = NULL;
            if (VT(mb, 0, FnQI)(mb, &IID_IMF2DBuffer2_, &b2) == S_OK && b2) {
                typedef HRESULT (STDMETHODCALLTYPE *FnCopy2D)(void *, void *);
                CHECK(VT(b2, 11, FnCopy2D)(b2, g_noaccess) == E_INVALIDARG, "TwoD::Copy2DTo unmapped");
                CHECK(VT(b2, 11, FnCopy2D)(b2, &g10.obj) == E_INVALIDARG, "TwoD::Copy2DTo 10-slot");
                rel(b2);
            }
            rel(mb);
        }
    }

    if (fn_fmt) {
        void *out = NULL;
        CHECK(fn_fmt(g_noaccess, 0, 0, 0, &out) == E_INVALIDARG, "CreateMediaBufferFromMT unmapped");
        CHECK(fn_fmt(&g33.obj, 0, 0, 0, &out) == E_INVALIDARG, "CreateMediaBufferFromMT 33-slot");
    }

    if (fn_alloc) {
        void *ax = NULL;
        if (fn_alloc(&IID_IMFVideoSampleAllocEx_, &ax) == S_OK && ax) {
            typedef HRESULT (STDMETHODCALLTYPE *FnInit)(void *, DWORD, void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnInitEx)(void *, DWORD, DWORD, void *, void *);
            CHECK(VT(ax, 5, FnInit)(ax, 1, &g33.obj) == E_INVALIDARG, "VideoSampleAllocator::Init 33-slot");
            CHECK(VT(ax, 7, FnInitEx)(ax, 1, 2, &g7.obj, &g33.obj) == E_INVALIDARG, "VideoSampleAllocator::InitEx 33-slot");
            rel(ax);
        }
    }

    if (fn_dx) {
        void *out = NULL;
        CHECK(fn_dx(&IID_IDirect3DSurface9_, g_noaccess, FALSE, &out) == E_INVALIDARG, "CreateDXSurfaceBuffer unmapped");
        CHECK(fn_dx(&IID_IDirect3DSurface9_, &g2.obj, FALSE, &out) == E_INVALIDARG, "CreateDXSurfaceBuffer 2-slot");
    }

    free_guarded(&g2); free_guarded(&g7); free_guarded(&g10); free_guarded(&g33);
}

/* 5. mfsession.cpp */
static void test_mfsession(HMODULE hmf, HMODULE hmfp)
{
    typedef HRESULT (WINAPI *FnSimpleTH)(void **);
    typedef HRESULT (WINAPI *FnCopier)(void **);
    typedef HRESULT (WINAPI *FnSeq)(void *, void **);
    typedef HRESULT (WINAPI *FnCreateMT)(void **);
    typedef HRESULT (WINAPI *FnCreatePresClock)(void **);
    typedef HRESULT (WINAPI *FnCreateSysTS)(void **);

    FnSimpleTH fn_th = (FnSimpleTH)GetProcAddress(hmf, "MFCreateSimpleTypeHandler");
    FnCopier fn_cp = (FnCopier)GetProcAddress(hmf, "MFCreateSampleCopierMFT");
    FnSeq fn_seq = (FnSeq)GetProcAddress(hmf, "MFCreateSequencerSource");
    FnCreateMT fn_mt = (FnCreateMT)GetProcAddress(hmfp, "MFCreateMediaType");
    FnCreatePresClock fn_pc = (FnCreatePresClock)GetProcAddress(hmf, "MFCreatePresentationClock");
    FnCreateSysTS fn_ts = (FnCreateSysTS)GetProcAddress(hmfp, "MFCreateSystemTimeSource");
    CHECK(fn_th && fn_cp && fn_seq && fn_mt, "mfsession exports missing");

    GuardedIface g2, g7, g10, g31, g33, g40;
    init_guarded(&g2, 2, -1);
    init_guarded(&g7, 7, -1);
    init_guarded(&g10, 10, -1);
    init_guarded(&g31, 31, -1);
    init_guarded(&g33, 33, -1);
    init_guarded(&g40, 40, -1);

    /* SimpleTypeHandler */
    if (fn_th && fn_mt) {
        void *th = NULL, *mt = NULL;
        fn_th(&th); fn_mt(&mt);
        if (th && mt) {
            typedef HRESULT (STDMETHODCALLTYPE *FnSetGUID)(void *, const GUID *, const GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetCur)(void *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnIsSup)(void *, void *, void **);
            VT(mt, 24, FnSetGUID)(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
            CHECK(VT(th, 6, FnSetCur)(th, &g10.obj) == E_INVALIDARG, "SimpleTypeHandler::SetCurrentMediaType 10-slot");
            CHECK(VT(th, 6, FnSetCur)(th, mt) == S_OK, "SimpleTypeHandler::SetCurrentMediaType valid");
            CHECK(VT(th, 3, FnIsSup)(th, &g31.obj, NULL) == E_INVALIDARG, "SimpleTypeHandler::IsMediaTypeSupported 31-slot");
        }
        rel(mt); rel(th);
    }

    /* SampleCopierMFT */
    if (fn_cp && fn_mt) {
        void *cp = NULL, *mt = NULL;
        fn_cp(&cp); fn_mt(&mt);
        if (cp && mt) {
            typedef HRESULT (STDMETHODCALLTYPE *FnSetGUID)(void *, const GUID *, const GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetType)(void *, DWORD, void *, DWORD);
            typedef HRESULT (STDMETHODCALLTYPE *FnProcIn)(void *, DWORD, void *, DWORD);
            /* State precedence: MF_E_TRANSFORM_TYPE_NOT_SET before probing bad sample */
            CHECK(VT(cp, 24, FnProcIn)(cp, 0, &g2.obj, 0) == (HRESULT)0xC00D6D60,
                  "SampleCopierMFT::ProcessInput state precedence");
            CHECK(VT(cp, 15, FnSetType)(cp, 0, &g33.obj, 0) == E_INVALIDARG, "SampleCopierMFT::SetInputType 33-slot");
            VT(mt, 24, FnSetGUID)(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
            VT(mt, 24, FnSetGUID)(mt, &MF_MT_SUBTYPE_, &MFAudioFormat_PCM_);
            CHECK(VT(cp, 15, FnSetType)(cp, 0, mt, 0) == S_OK, "SampleCopierMFT::SetInputType valid");
            CHECK(VT(cp, 24, FnProcIn)(cp, 0, &g40.obj, 0) == E_INVALIDARG, "SampleCopierMFT::ProcessInput 40-slot");
        }
        rel(mt); rel(cp);
    }

    /* SequencerSource */
    if (fn_seq) {
        void *seq = NULL;
        if (fn_seq(NULL, &seq) == S_OK && seq) {
            typedef HRESULT (STDMETHODCALLTYPE *FnAppend)(void *, void *, DWORD, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetCtx)(void *, void *, DWORD *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *FnUpdate)(void *, DWORD, void *);
            DWORD id = 0;
            void *topo = NULL;
            CHECK(VT(seq, 3, FnAppend)(seq, &g2.obj, 0, &id) == E_INVALIDARG, "Sequencer::AppendTopology 2-slot");
            CHECK(VT(seq, 5, FnGetCtx)(seq, &g7.obj, &id, &topo) == E_INVALIDARG, "Sequencer::GetPresentationContext 7-slot");
            CHECK(VT(seq, 6, FnUpdate)(seq, 1, &g2.obj) == E_INVALIDARG, "Sequencer::UpdateTopology 2-slot");
            rel(seq);
        }
    }

    /* Win11 26100 stopped clock parity (MF-1): Stop() -> GetTime == 0 */
    if (fn_pc && fn_ts) {
        void *pc = NULL, *ts = NULL;
        if (fn_pc(&pc) == S_OK && fn_ts(&ts) == S_OK && pc && ts) {
            typedef HRESULT (STDMETHODCALLTYPE *FnSetTS)(void *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnStart)(void *, LONGLONG);
            typedef HRESULT (STDMETHODCALLTYPE *FnStop)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetTime)(void *, LONGLONG *);
            VT(pc, 8, FnSetTS)(pc, ts);
            VT(pc, 13, FnStart)(pc, 5000000LL);
            VT(pc, 14, FnStop)(pc);
            LONGLONG t = -1;
            CHECK(VT(pc, 10, FnGetTime)(pc, &t) == S_OK && t == 0,
                  "Win11 stopped clock must read 0, got %lld", t);
        }
        rel(ts); rel(pc);
    }

    free_guarded(&g2); free_guarded(&g7); free_guarded(&g10);
    free_guarded(&g31); free_guarded(&g33); free_guarded(&g40);
}

/* 6. oleaut32_ext.cpp */
static void test_oleaut32_ext(HMODULE holeaut)
{
    GuardedIface g3, g17, g19;
    init_guarded(&g3, 3, -1);
    init_guarded(&g17, 17, -1);
    init_guarded(&g19, 19, -1);

    /* IFont::IsEqual (slot 21) */
    void *font = NULL;
    if (CoCreateInstance(&CLSID_StdFont_, NULL, CLSCTX_INPROC_SERVER, &IID_IFont_, &font) == S_OK && font) {
        typedef HRESULT (STDMETHODCALLTYPE *FnIsEq)(void *, void *);
        CHECK(VT(font, 21, FnIsEq)(font, NULL) == E_POINTER, "IFont::IsEqual(NULL)");
        CHECK(VT(font, 21, FnIsEq)(font, g_noaccess) == E_INVALIDARG, "IFont::IsEqual unmapped");
        CHECK(VT(font, 21, FnIsEq)(font, &g17.obj) == E_INVALIDARG, "IFont::IsEqual 17-slot");
        rel(font);
    } else {
        CHECK(0, "CoCreateInstance(StdFont) failed");
    }

    /* ICreateTypeInfo2::AddRefTypeInfo (slot 15 on ICreateTypeInfo) */
    typedef HRESULT (WINAPI *FnCreateTL2)(DWORD, const WCHAR *, void **);
    FnCreateTL2 fn_ctl2 = (FnCreateTL2)GetProcAddress(holeaut, "CreateTypeLib2");
    if (fn_ctl2) {
        WCHAR tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        lstrcatW(tmp, L"h9_w5a2_test.tlb");
        void *ctl = NULL;
        if (fn_ctl2(1 /* SYS_WIN32 */, tmp, &ctl) == S_OK && ctl) {
            typedef HRESULT (STDMETHODCALLTYPE *FnCreateTI)(void *, const WCHAR *, DWORD, void **);
            typedef HRESULT (STDMETHODCALLTYPE *FnAddRefTI)(void *, void *, DWORD *);
            void *cti = NULL;
            if (VT(ctl, 3, FnCreateTI)(ctl, L"Dummy", 3 /* TKIND_INTERFACE */, &cti) == S_OK && cti) {
                DWORD href = 0;
                /* 3-slot & 19-slot truncated ITypeInfo (GetContainingTypeLib=18, ReleaseTypeAttr=19) */
                CHECK(VT(cti, 8, FnAddRefTI)(cti, &g3.obj, &href) == E_INVALIDARG, "AddRefTypeInfo 3-slot");
                CHECK(VT(cti, 8, FnAddRefTI)(cti, &g19.obj, &href) == E_INVALIDARG, "AddRefTypeInfo 19-slot");
                rel(cti);
            }
            rel(ctl);
        }
        DeleteFileW(tmp);
    }

    free_guarded(&g3); free_guarded(&g17); free_guarded(&g19);
}

/* 7. dshow_classes.cpp */
static void test_dshow_classes(void)
{
    GuardedIface g2, g3, g4, g11;
    init_guarded(&g2, 2, -1);
    init_guarded(&g3, 3, -1);
    init_guarded(&g4, 4, -1);
    init_guarded(&g11, 11, -1);

    /* MediaStreamFilter::JoinFilterGraph (slot 16 on IBaseFilter) — H9C-12 dshow_classes.cpp:11279 */
    void *msf = NULL;
    if (CoCreateInstance(&CLSID_MediaStreamFilter_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, &msf) == S_OK && msf) {
        typedef HRESULT (STDMETHODCALLTYPE *FnJoin)(void *, void *, const WCHAR *);
        CHECK(VT(msf, 13, FnJoin)(msf, g_noaccess, L"f") == E_INVALIDARG, "MediaStreamFilter::JoinFilterGraph unmapped");
        CHECK(VT(msf, 13, FnJoin)(msf, &g2.obj, L"f") == E_INVALIDARG, "MediaStreamFilter::JoinFilterGraph 2-slot");
        rel(msf);
    } else {
        CHECK(0, "CoCreateInstance(MediaStreamFilter) failed");
    }

    /* AviDestFilter Input 01: IMemInputPin::NotifyAllocator (slot 4) & Receive (slot 6) */
    void *avi = NULL;
    if (CoCreateInstance(&CLSID_AviDest_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, &avi) == S_OK && avi) {
        typedef HRESULT (STDMETHODCALLTYPE *FnFindPin)(void *, const WCHAR *, void **);
        void *pin = NULL;
        if (VT(avi, 11, FnFindPin)(avi, L"Input 01", &pin) == S_OK && pin) {
            void *mip = NULL;
            if (VT(pin, 0, FnQI)(pin, &IID_IMemInputPin_, &mip) == S_OK && mip) {
                typedef HRESULT (STDMETHODCALLTYPE *FnPause)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnStop)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnRecvConn)(void *, void *, const void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnNotifyAlloc)(void *, void *, BOOL);
                typedef HRESULT (STDMETHODCALLTYPE *FnReceive)(void *, void *);
                CHECK(VT(mip, 4, FnNotifyAlloc)(mip, &g4.obj, FALSE) == E_POINTER, "AviDest::NotifyAllocator 4-slot");
                /* Connect pin via ReceiveConnection so MemInput::Receive reaches AviDestFilter::receive */
                GuardedIface gpeer;
                init_guarded(&gpeer, 14, -1);
                gpeer.obj.vtbl[9] = (void *)fake_pin_qdir;
                static const GUID FORMAT_WaveFormatEx_ = { 0x05589F81,0xC356,0x11CE,{0xBF,0x01,0x00,0xAA,0x00,0x55,0x59,0x5A} };
                BYTE wfx_buf[18];
                memset(wfx_buf, 0, sizeof(wfx_buf));
                struct { GUID major, sub; BOOL fixed, comp; ULONG sz; GUID fmt; void *unk; ULONG cb; void *pb; } mt;
                memset(&mt, 0, sizeof(mt));
                mt.major = MFMediaType_Audio_;
                mt.fmt = FORMAT_WaveFormatEx_;
                mt.cb = sizeof(wfx_buf);
                mt.pb = wfx_buf;
                if (VT(pin, 4, FnRecvConn)(pin, &gpeer.obj, &mt) == S_OK) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnDisconn)(void *);
                    VT(avi, 5, FnPause)(avi);
                    CHECK(VT(mip, 6, FnReceive)(mip, &g11.obj) == E_POINTER, "AviDest::Receive 11-slot");
                    VT(avi, 4, FnStop)(avi);
                    VT(pin, 5, FnDisconn)(pin);
                } else {
                    CHECK(0, "AviDest Input 01 ReceiveConnection failed");
                }
                free_guarded(&gpeer);
                rel(mip);
            }
            rel(pin);
        }
        rel(avi);
    } else {
        CHECK(0, "CoCreateInstance(AviDest) failed");
    }

    /* CaptureGraphBuilder2::FindInterface (slot 6) with bad fn ptr */
    void *cgb = NULL;
    if (CoCreateInstance(&CLSID_CaptureGraphBuilder2_, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2_, &cgb) == S_OK && cgb) {
        GuardedIface g_badqi;
        init_guarded(&g_badqi, 3, 0);
        typedef HRESULT (STDMETHODCALLTYPE *FnFindIface)(void *, const GUID *, const GUID *, void *, const GUID *, void **);
        void *out = NULL;
        CHECK(VT(cgb, 6, FnFindIface)(cgb, NULL, NULL, &g_badqi.obj, &IID_IUnknown_, &out) == E_POINTER,
              "CaptureGraphBuilder2::FindInterface bad QI ptr");
        free_guarded(&g_badqi);
        rel(cgb);
    }

    free_guarded(&g2); free_guarded(&g3); free_guarded(&g4); free_guarded(&g11);
}

/* 8. mf_ext.cpp */
static void test_mf_ext(HMODULE hmfp, HMODULE hmf)
{
    typedef HRESULT (WINAPI *FnPvToStm)(const void *, void *);
    typedef HRESULT (WINAPI *FnPvFromStm)(void *, void *);
    typedef HRESULT (WINAPI *FnSerEv)(void *, DWORD *, BYTE **);
    typedef HRESULT (WINAPI *FnSerPD)(void *, DWORD *, BYTE **);
    typedef HRESULT (WINAPI *FnMerit)(void *, UINT, const BYTE *, DWORD *);
    typedef HRESULT (WINAPI *FnAppendCol)(void *, void *);
    typedef HRESULT (WINAPI *FnProtectSD)(void *, BOOL);
    typedef HRESULT (WINAPI *FnCopyPS)(void *, void *, DWORD);
    typedef HRESULT (WINAPI *FnWmaAct)(void *, void *, void **);
    typedef HRESULT (WINAPI *FnDevAct)(void *, void **);
    typedef HRESULT (WINAPI *FnAggSrc)(void *, void **);
    typedef HRESULT (WINAPI *FnCreateCol)(void **);

    FnPvToStm fn_pv2s = (FnPvToStm)GetProcAddress(hmfp, "PropVariantToStream");
    FnPvFromStm fn_pvf = (FnPvFromStm)GetProcAddress(hmfp, "PropVariantFromStream");
    FnSerEv fn_serev = (FnSerEv)GetProcAddress(hmfp, "MFSerializeEvent");
    FnSerPD fn_serpd = (FnSerPD)GetProcAddress(hmfp, "MFSerializePresentationDescriptor");
    FnMerit fn_merit = (FnMerit)GetProcAddress(hmfp, "MFGetMFTMerit");
    FnAppendCol fn_appcol = (FnAppendCol)GetProcAddress(hmfp, "MFAppendCollection");
    FnProtectSD fn_protsd = (FnProtectSD)GetProcAddress(hmfp, "MFStreamDescriptorProtectMediaType");
    FnCopyPS fn_copyps = (FnCopyPS)GetProcAddress(hmf, "CopyPropertyStore");
    FnWmaAct fn_wma = (FnWmaAct)GetProcAddress(hmf, "MFCreateWMAEncoderActivate");
    FnDevAct fn_dev = (FnDevAct)GetProcAddress(hmf, "MFCreateDeviceSourceActivate");
    FnAggSrc fn_agg = (FnAggSrc)GetProcAddress(hmf, "MFCreateAggregateSource");
    FnCreateCol fn_col = (FnCreateCol)GetProcAddress(hmfp, "MFCreateCollection");

    CHECK(fn_pv2s && fn_pvf && fn_serev && fn_serpd && fn_merit && fn_appcol &&
          fn_protsd && fn_copyps && fn_wma && fn_dev && fn_agg && fn_col, "mf_ext exports missing");

    GuardedIface g2, g3, g4, g5, g10, g21, g32, g34, g36;
    init_guarded(&g2, 2, -1);
    init_guarded(&g3, 3, -1);
    init_guarded(&g4, 4, -1);
    init_guarded(&g5, 5, -1);
    init_guarded(&g10, 10, -1);
    init_guarded(&g21, 21, -1);
    init_guarded(&g32, 32, -1);
    init_guarded(&g34, 34, -1);
    init_guarded(&g36, 36, -1);

    BYTE pv[24]; memset(pv, 0, sizeof(pv));
    if (fn_pv2s) CHECK(fn_pv2s(pv, &g4.obj) == E_INVALIDARG, "PropVariantToStream 4-slot");
    if (fn_pvf)  CHECK(fn_pvf(&g3.obj, pv) == E_INVALIDARG, "PropVariantFromStream 3-slot");

    DWORD cb = 0; BYTE *data = NULL;
    if (fn_serev) CHECK(fn_serev(&g36.obj, &cb, &data) == E_INVALIDARG, "MFSerializeEvent 36-slot");
    if (fn_serpd) CHECK(fn_serpd(&g34.obj, &cb, &data) == E_INVALIDARG, "MFSerializePD 34-slot");

    DWORD merit = 0;
    if (fn_merit) CHECK(fn_merit(&g2.obj, 0, NULL, &merit) == E_INVALIDARG, "MFGetMFTMerit 2-slot");

    void *col = NULL;
    if (fn_col) fn_col(&col);
    if (fn_appcol && col) {
        CHECK(fn_appcol(col, &g4.obj) == E_INVALIDARG, "MFAppendCollection 4-slot src");
        CHECK(fn_appcol(&g5.obj, col) == E_INVALIDARG, "MFAppendCollection 5-slot dst");
    }
    rel(col);

    if (fn_protsd) CHECK(fn_protsd(&g21.obj, TRUE) == E_INVALIDARG, "MFStreamDescriptorProtectMediaType 21-slot");
    if (fn_copyps) CHECK(fn_copyps(&g5.obj, &g5.obj, 0) == E_INVALIDARG, "CopyPropertyStore 5-slot");

    void *act = NULL;
    if (fn_wma) CHECK(fn_wma(&g10.obj, NULL, &act) == E_INVALIDARG, "MFCreateWMAEncoderActivate 10-slot");
    if (fn_dev) CHECK(fn_dev(&g32.obj, &act) == E_INVALIDARG, "MFCreateDeviceSourceActivate 32-slot");
    if (fn_agg) CHECK(fn_agg(&g4.obj, &act) == E_INVALIDARG, "MFCreateAggregateSource 4-slot");

    free_guarded(&g2); free_guarded(&g3); free_guarded(&g4); free_guarded(&g5);
    free_guarded(&g10); free_guarded(&g21); free_guarded(&g32); free_guarded(&g34); free_guarded(&g36);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_noaccess) { fprintf(stderr, "VirtualAlloc NOACCESS failed\n"); return 2; }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE holeaut = LoadLibraryA("oleaut32.dll");
    CHECK(hmfp && hmf && holeaut, "LoadLibrary failed");

    typedef HRESULT (WINAPI *FnMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *FnMFShutdown)(void);
    FnMFStartup fn_start = (FnMFStartup)GetProcAddress(hmfp, "MFStartup");
    FnMFShutdown fn_shut = (FnMFShutdown)GetProcAddress(hmfp, "MFShutdown");
    CHECK(fn_start && fn_start(0x00020070, 0) == S_OK, "MFStartup failed");

    test_mfplat(hmfp);
    test_mf_dxva_ifaces(hmf);
    test_mf_video_classes(hmf);
    test_mfbuffer(hmfp);
    test_mfsession(hmf, hmfp);
    test_oleaut32_ext(holeaut);
    test_dshow_classes();
    test_mf_ext(hmfp, hmf);

    if (fn_shut) fn_shut();
    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H9_W5A2_COM_PROBE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W5A2_COM_PROBE_1440 OK\n");
    return 0;
}
