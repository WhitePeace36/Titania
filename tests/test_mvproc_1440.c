/*
 * Focused regression test for MV-1 (msvproc.dll) and VideoProcessorMFT (VIDPAL-9):
 *   - LoadLibraryW(L"msvproc.dll") and recorded Win11 26100 exports (DllCanUnloadNow,
 *     DllGetActivationFactory, DllGetClassObject — ordinals not pinned)
 *   - DllGetClassObject / CoCreateInstance(CLSID_VideoProcessorMFT) & MFTEnumEx
 *   - IMFTransform stream/type negotiation and invalid-argument error codes
 *   - Real CPU frame conversion/scaling/copy (NV12->RGB32, YUY2->RGB32 scaled,
 *     RGB32->NV12, NV12->NV12) on both x64 and i386
 *   - D3D11 DXGI device manager (MFT_MESSAGE_SET_D3D_MANAGER) and D3D11 texture I/O
 *     via MFCreateDXGISurfaceBuffer with GPU-padded RowPitch (both MFT-provided and
 *     caller-provided output textures, verifying top-down orientation)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); g_fails++; } \
} while (0)
#define CHECK_HR(hr, exp) do { \
    HRESULT _h = (hr); \
    if (_h != (exp)) { printf("FAIL %d: %s = 0x%08lx (want 0x%08lx)\n", __LINE__, #hr, (unsigned long)_h, (unsigned long)(exp)); g_fails++; } \
} while (0)

DEFINE_GUID(MY_CLSID_VideoProcessorMFT, 0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(MY_CLSID_Unknown,           0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);
DEFINE_GUID(MY_MFT_CATEGORY_VIDEO_PROC, 0x302ea3fc, 0xaa5f, 0x47f9, 0x9f, 0x7a, 0xc2, 0x18, 0x8b, 0xb1, 0x63, 0x02);
DEFINE_GUID(MY_MF_SA_D3D11_AWARE,       0x206b4fc8, 0xfcf9, 0x4c51, 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0);
DEFINE_GUID(MY_MFT_DYNAMIC_FMT,         0x53476a11, 0x3f13, 0x49fb, 0xac, 0x42, 0xee, 0x27, 0x33, 0xc9, 0x67, 0x41);
DEFINE_GUID(MY_IID_IMFDXGIDeviceMgr,    0xeb533d5d, 0x2db6, 0x40f8, 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07);
DEFINE_GUID(MY_IID_IMFDXGIBuffer,       0xe7174cfa, 0x1c9e, 0x48b1, 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58);
DEFINE_GUID(MY_IID_IMF2DBuffer2,        0x33ae5ea6, 0x4316, 0x436f, 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec);
DEFINE_GUID(MY_IID_ID3D11Device,        0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
DEFINE_GUID(MY_IID_ID3D11Texture2D,     0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
DEFINE_GUID(MY_MFVideoFormat_AYUV,      0x56555941, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

#define DXGI_FMT_B8G8R8A8_UNORM 87u
#define DXGI_FMT_NV12           103u
#define D3D11_USAGE_DEFAULT_M   0u
#define D3D11_USAGE_STAGING_M   3u
#define MFT_MSG_SET_D3D_MANAGER 2u
#define MFT_OUT_PROVIDES_SMP    0x100u

/* ---- Lightweight mock ID3D11Device / Context / Texture2D with padded GPU RowPitch ---- */
typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags;
} MockTexDesc;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } MockMapped;
typedef struct { UINT left, top, front, right, bottom, back; } MockBox;

typedef struct MockDevice MockDevice;
typedef struct MockContext MockContext;
typedef struct MockTex MockTex;

struct MockTex {
    void **vtbl;
    LONG refs;
    MockDevice *dev;
    MockTexDesc desc;
    UINT row_bytes, rows, pitch;
    BYTE *data;
};
struct MockContext {
    void **vtbl;
    LONG refs;
    MockDevice *dev;
};
struct MockDevice {
    void **vtbl;
    LONG refs;
    MockContext ctx;
};

static UINT mock_row_bytes(UINT fmt, UINT w)
{
    if (fmt == DXGI_FMT_NV12) return (w + 1u) & ~1u;
    if (fmt == DXGI_FMT_B8G8R8A8_UNORM || fmt == 88u || fmt == 28u) return w * 4u;
    if (fmt == 107u) return ((w + 1u) / 2u) * 4u;
    return 0;
}
static UINT mock_rows(UINT fmt, UINT h)
{
    if (fmt == DXGI_FMT_NV12) return h + (h + 1u) / 2u;
    return h;
}

static void *g_dev_vtbl[44];
static void *g_ctx_vtbl[52];
static void *g_tex_vtbl[14];

static ULONG WINAPI mock_dev_addref(MockDevice *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI mock_dev_release(MockDevice *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static HRESULT WINAPI mock_dev_qi(MockDevice *d, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_ID3D11Device)) {
        mock_dev_addref(d); *out = d; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_tex_addref(MockTex *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mock_tex_release(MockTex *t)
{
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->dev) mock_dev_release(t->dev);
        free(t->data);
        free(t);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mock_tex_qi(MockTex *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_ID3D11Texture2D)) {
        mock_tex_addref(t); *out = t; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void WINAPI mock_tex_get_dev(MockTex *t, void **out)
{
    if (!out) return;
    mock_dev_addref(t->dev);
    *out = t->dev;
}
static void WINAPI mock_tex_get_desc(MockTex *t, MockTexDesc *d) { if (d) *d = t->desc; }

static MockTex *mock_tex_new(MockDevice *d, const MockTexDesc *desc, UINT min_pitch)
{
    UINT rb = mock_row_bytes(desc->Format, desc->Width);
    UINT rows = mock_rows(desc->Format, desc->Height);
    if (!rb || !rows) return NULL;
    /* Intentionally pad RowPitch > row_bytes (like DXVK/Vulkan 256B alignment) */
    UINT pitch = (rb + 255u) & ~255u;
    if (pitch < min_pitch) pitch = min_pitch;
    MockTex *t = (MockTex *)calloc(1, sizeof(*t));
    if (!t) return NULL;
    t->vtbl = g_tex_vtbl;
    t->refs = 1;
    t->dev = d;
    mock_dev_addref(d);
    t->desc = *desc;
    t->row_bytes = rb;
    t->rows = rows;
    t->pitch = pitch;
    t->data = (BYTE *)calloc(1, (size_t)pitch * rows);
    if (!t->data) { mock_dev_release(d); free(t); return NULL; }
    return t;
}

static HRESULT WINAPI mock_dev_create_tex2d(MockDevice *d, const MockTexDesc *desc, const void *init, void **out)
{
    (void)init;
    if (!desc || !out) return E_INVALIDARG;
    MockTex *t = mock_tex_new(d, desc, 0);
    if (!t) return E_OUTOFMEMORY;
    *out = t;
    return S_OK;
}
static void WINAPI mock_dev_get_ctx(MockDevice *d, void **out)
{
    if (!out) return;
    InterlockedIncrement(&d->ctx.refs);
    *out = &d->ctx;
}

static ULONG WINAPI mock_ctx_addref(MockContext *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI mock_ctx_release(MockContext *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI mock_ctx_qi(MockContext *c, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { mock_ctx_addref(c); *out = c; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_ctx_map(MockContext *c, void *res, UINT sub, UINT mode, UINT flags, MockMapped *m)
{
    (void)c; (void)sub; (void)mode; (void)flags;
    MockTex *t = (MockTex *)res;
    if (!t || !m) return E_INVALIDARG;
    m->pData = t->data;
    m->RowPitch = t->pitch;
    m->DepthPitch = t->pitch * t->rows;
    return S_OK;
}
static void WINAPI mock_ctx_unmap(MockContext *c, void *res, UINT sub) { (void)c; (void)res; (void)sub; }
static void WINAPI mock_ctx_copy_region(MockContext *c, void *dst, UINT dsub, UINT dx, UINT dy, UINT dz,
                                        void *src, UINT ssub, const MockBox *box)
{
    (void)c; (void)dsub; (void)dx; (void)dy; (void)dz; (void)ssub; (void)box;
    MockTex *dt = (MockTex *)dst, *st = (MockTex *)src;
    if (!dt || !st) return;
    UINT rows = dt->rows < st->rows ? dt->rows : st->rows;
    UINT rb = dt->row_bytes < st->row_bytes ? dt->row_bytes : st->row_bytes;
    for (UINT y = 0; y < rows; y++)
        memcpy(dt->data + (size_t)y * dt->pitch, st->data + (size_t)y * st->pitch, rb);
}
static void WINAPI mock_ctx_update(MockContext *c, void *dst, UINT sub, const MockBox *box,
                                   const void *data, UINT pitch, UINT depth)
{
    (void)c; (void)sub; (void)box; (void)depth;
    MockTex *dt = (MockTex *)dst;
    if (!dt || !data) return;
    const BYTE *sp = (const BYTE *)data;
    for (UINT y = 0; y < dt->rows; y++)
        memcpy(dt->data + (size_t)y * dt->pitch, sp + (size_t)y * pitch, dt->row_bytes);
}

static void init_mock_device(MockDevice *d)
{
    memset(d, 0, sizeof(*d));
    g_dev_vtbl[0] = (void *)mock_dev_qi;
    g_dev_vtbl[1] = (void *)mock_dev_addref;
    g_dev_vtbl[2] = (void *)mock_dev_release;
    g_dev_vtbl[5] = (void *)mock_dev_create_tex2d;
    g_dev_vtbl[40] = (void *)mock_dev_get_ctx;

    g_ctx_vtbl[0] = (void *)mock_ctx_qi;
    g_ctx_vtbl[1] = (void *)mock_ctx_addref;
    g_ctx_vtbl[2] = (void *)mock_ctx_release;
    g_ctx_vtbl[14] = (void *)mock_ctx_map;
    g_ctx_vtbl[15] = (void *)mock_ctx_unmap;
    g_ctx_vtbl[46] = (void *)mock_ctx_copy_region;
    g_ctx_vtbl[48] = (void *)mock_ctx_update;

    g_tex_vtbl[0] = (void *)mock_tex_qi;
    g_tex_vtbl[1] = (void *)mock_tex_addref;
    g_tex_vtbl[2] = (void *)mock_tex_release;
    g_tex_vtbl[3] = (void *)mock_tex_get_dev;
    g_tex_vtbl[10] = (void *)mock_tex_get_desc;

    d->vtbl = g_dev_vtbl;
    d->refs = 1;
    d->ctx.vtbl = g_ctx_vtbl;
    d->ctx.refs = 1;
    d->ctx.dev = d;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(void *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(void *, HANDLE, BOOL);
} DxgiMgrVtbl;
typedef struct { DxgiMgrVtbl *lpVtbl; } DxgiMgr;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetResource)(void *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(void *, UINT *);
    HRESULT (WINAPI *GetUnknown)(void *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(void *, REFIID, IUnknown *);
} DxgiBufVtbl;
typedef struct { DxgiBufVtbl *lpVtbl; } DxgiBuf;

static IMFMediaType *make_vtype(const GUID *sub, UINT32 w, UINT32 h, LONG stride)
{
    IMFMediaType *t = NULL;
    CHECK_HR(MFCreateMediaType(&t), S_OK);
    if (!t) return NULL;
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (30ull << 32) | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (stride != 0) IMFMediaType_SetUINT32(t, &MF_MT_DEFAULT_STRIDE, (UINT32)stride);
    return t;
}

static void test_dll_and_registration(IMFTransform **out_mft)
{
    *out_mft = NULL;
    /* Finding 6: pre-load on-disk presence in System32 (and SysWOW64 on x64) BEFORE LoadLibraryW */
    WCHAR sys_dir[MAX_PATH], dll_path[MAX_PATH];
    UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH - 16);
    if (n > 0 && n < MAX_PATH - 16) {
        swprintf(dll_path, MAX_PATH, L"%ls\\msvproc.dll", sys_dir);
        CHECK(GetFileAttributesW(dll_path) != INVALID_FILE_ATTRIBUTES);
    }
    HMODULE m = LoadLibraryW(L"msvproc.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef HRESULT (WINAPI *fn_gco)(REFCLSID, REFIID, void **);
    typedef HRESULT (WINAPI *fn_gaf)(void *, void **);
    typedef HRESULT (WINAPI *fn_cun)(void);

    fn_gco pGCO = (fn_gco)GetProcAddress(m, "DllGetClassObject");
    fn_gaf pGAF = (fn_gaf)GetProcAddress(m, "DllGetActivationFactory");
    fn_cun pCUN = (fn_cun)GetProcAddress(m, "DllCanUnloadNow");
    CHECK(pGCO != NULL && pGAF != NULL && pCUN != NULL);
    if (!pGCO || !pGAF || !pCUN) { FreeLibrary(m); return; }

    CHECK_HR(pCUN(), S_FALSE);

    /* DllGetActivationFactory invalid args & unimplemented WinRT class */
    void *af = (void *)(uintptr_t)0xdeadbeef;
    CHECK_HR(pGAF(NULL, NULL), E_POINTER);
    CHECK_HR(pGAF(NULL, (void **)(uintptr_t)0x1234), E_POINTER);
    CHECK_HR(pGAF(NULL, &af), CLASS_E_CLASSNOTAVAILABLE);
    CHECK(af == NULL);

    /* DllGetClassObject invalid args & unknown CLSID */
    IClassFactory *cf = (IClassFactory *)(uintptr_t)0xdeadbeef;
    CHECK_HR(pGCO(&MY_CLSID_VideoProcessorMFT, &IID_IClassFactory, NULL), E_POINTER);
    CHECK_HR(pGCO(NULL, &IID_IClassFactory, (void **)&cf), E_INVALIDARG);
    CHECK(cf == NULL);
    cf = (IClassFactory *)(uintptr_t)0xdeadbeef;
    CHECK_HR(pGCO(&MY_CLSID_VideoProcessorMFT, NULL, (void **)&cf), E_INVALIDARG);
    CHECK(cf == NULL);
    cf = (IClassFactory *)(uintptr_t)0xdeadbeef;
    CHECK_HR(pGCO(&MY_CLSID_Unknown, &IID_IClassFactory, (void **)&cf), CLASS_E_CLASSNOTAVAILABLE);
    CHECK(cf == NULL);

    /* Valid CLSID_VideoProcessorMFT creation through msvproc.dll */
    CHECK_HR(pGCO(&MY_CLSID_VideoProcessorMFT, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf != NULL);
    if (cf) {
        IMFTransform *t = NULL;
        CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IMFTransform, (void **)&t), S_OK);
        IClassFactory_Release(cf);
        CHECK(t != NULL);
        *out_mft = t;
    }

    /* CoCreateInstance & MFTEnumEx registration */
    IMFTransform *t2 = NULL;
    CHECK_HR(CoCreateInstance(&MY_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t2), S_OK);
    if (t2) IMFTransform_Release(t2);

    IMFActivate **acts = NULL;
    UINT32 count = 0;
    CHECK_HR(MFTEnumEx(MY_MFT_CATEGORY_VIDEO_PROC,
                       MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                       NULL, NULL, &acts, &count), S_OK);
    int found = 0;
    for (UINT32 i = 0; i < count; i++) {
        GUID clsid;
        if (IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &clsid) == S_OK &&
            IsEqualGUID(&clsid, &MY_CLSID_VideoProcessorMFT))
            found = 1;
        IMFActivate_Release(acts[i]);
    }
    CoTaskMemFree(acts);
    CHECK(found == 1);

    FreeLibrary(m);
}

static void test_negotiation_and_errors(IMFTransform *t)
{
    DWORD imin = 0, imax = 0, omin = 0, omax = 0;
    CHECK_HR(IMFTransform_GetStreamLimits(t, &imin, &imax, &omin, &omax), S_OK);
    CHECK(imin == 1 && imax == 1 && omin == 1 && omax == 1);

    DWORD ic = 0, oc = 0;
    CHECK_HR(IMFTransform_GetStreamCount(t, &ic, &oc), S_OK);
    CHECK(ic == 1 && oc == 1);

    IMFAttributes *attrs = NULL;
    UINT32 d3d11 = 0, dyn = 0;
    CHECK_HR(IMFTransform_GetAttributes(t, &attrs), S_OK);
    if (attrs) {
        CHECK_HR(IMFAttributes_GetUINT32(attrs, &MY_MF_SA_D3D11_AWARE, &d3d11), S_OK);
        CHECK(d3d11 == 1);
        CHECK_HR(IMFAttributes_GetUINT32(attrs, &MY_MFT_DYNAMIC_FMT, &dyn), S_OK);
        CHECK(dyn == 1);
        IMFAttributes_Release(attrs);
    }

    /* Stream ID validation & missing attributes */
    IMFMediaType *mt = NULL;
    CHECK_HR(IMFTransform_GetInputAvailableType(t, 1, 0, &mt), MF_E_INVALIDSTREAMNUMBER);
    CHECK_HR(IMFTransform_GetOutputAvailableType(t, 1, 0, &mt), MF_E_INVALIDSTREAMNUMBER);
    CHECK_HR(IMFTransform_GetOutputAvailableType(t, 0, 0, &mt), MF_E_NO_MORE_TYPES);

    IMFMediaType *nosize = NULL;
    CHECK_HR(MFCreateMediaType(&nosize), S_OK);
    IMFMediaType_SetGUID(nosize, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nosize, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK_HR(IMFTransform_SetInputType(t, 0, nosize, 0), MF_E_ATTRIBUTENOTFOUND);
    IMFMediaType_Release(nosize);

    /* ProcessInput/Output before types set */
    CHECK_HR(IMFTransform_ProcessInput(t, 0, NULL, 0), E_POINTER);
    IMFSample *dummy = NULL;
    CHECK_HR(MFCreateSample(&dummy), S_OK);
    CHECK_HR(IMFTransform_ProcessInput(t, 1, dummy, 0), MF_E_INVALIDSTREAMNUMBER);
    CHECK_HR(IMFTransform_ProcessInput(t, 0, dummy, 0), MF_E_TRANSFORM_TYPE_NOT_SET);
    MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
    DWORD st = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &ob, &st), MF_E_TRANSFORM_TYPE_NOT_SET);
    IMFSample_Release(dummy);

    /* Enumerate available output types after setting input type */
    IMFMediaType *in_mt = make_vtype(&MFVideoFormat_NV12, 64, 64, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_GetOutputAvailableType(t, 0, 0, &mt), S_OK);
    if (mt) {
        GUID sub = {0};
        CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFVideoFormat_NV12));
        IMFMediaType_Release(mt);
    }
    IMFMediaType_Release(in_mt);
}

static void test_cpu_conversions(IMFTransform *t)
{
    /* 1. NV12 64x64 (left white, right black) -> RGB32 64x64 (positive stride = top-down) */
    IMFMediaType *in_mt = make_vtype(&MFVideoFormat_NV12, 64, 64, 0);
    IMFMediaType *out_mt = make_vtype(&MFVideoFormat_RGB32, 64, 64, 64 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);

    /* Missing timestamp -> MF_E_NO_SAMPLE_TIMESTAMP */
    IMFSample *si = NULL, *so = NULL;
    IMFMediaBuffer *bi = NULL, *bo = NULL;
    CHECK_HR(MFCreateSample(&si), S_OK);
    CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(64 * 96, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(64 * 64 * 4, &bo), S_OK);
    BYTE *p = NULL;
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 64; y++)
        for (int x = 0; x < 64; x++)
            p[y * 64 + x] = (x < 32) ? 235 : 16;
    memset(p + 64 * 64, 128, 64 * 32);
    IMFMediaBuffer_Unlock(bi);
    IMFMediaBuffer_SetCurrentLength(bi, 64 * 96);
    IMFSample_AddBuffer(si, bi);
    IMFSample_AddBuffer(so, bo);

    MFT_OUTPUT_DATA_BUFFER o = { 0, so, 0, NULL };
    DWORD st = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), MF_E_TRANSFORM_NEED_MORE_INPUT);
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), MF_E_NO_SAMPLE_TIMESTAMP);
    IMFTransform_ProcessMessage(t, MFT_MESSAGE_COMMAND_FLUSH, 0);

    /* Output buffer too small -> MF_E_BUFFERTOOSMALL */
    IMFSample_SetSampleTime(si, 123456);
    IMFSample_SetSampleDuration(si, 333333);
    IMFSample *small_so = NULL; IMFMediaBuffer *small_bo = NULL;
    CHECK_HR(MFCreateSample(&small_so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(64, &small_bo), S_OK);
    IMFSample_AddBuffer(small_so, small_bo);
    MFT_OUTPUT_DATA_BUFFER os = { 0, small_so, 0, NULL };
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &os, &st), MF_E_BUFFERTOOSMALL);
    IMFMediaBuffer_Release(small_bo);
    IMFSample_Release(small_so);

    /* Good NV12 -> RGB32 conversion */
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    LONGLONG ts = -1, dur = -1;
    CHECK(IMFSample_GetSampleTime(so, &ts) == S_OK && ts == 123456);
    CHECK(IMFSample_GetSampleDuration(so, &dur) == S_OK && dur == 333333);
    DWORD len = 0;
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 64 * 64 * 4);
    const BYTE *lp = p + (32 * 64 + 8) * 4;
    const BYTE *rp = p + (32 * 64 + 56) * 4;
    CHECK(lp[0] > 245 && lp[1] > 245 && lp[2] > 245);
    CHECK(rp[0] < 10 && rp[1] < 10 && rp[2] < 10);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo);
    IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 2. YUY2 64x64 (top white, bottom black) -> RGB32 32x32 scaled (positive stride = top-down) */
    in_mt = make_vtype(&MFVideoFormat_YUY2, 64, 64, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 32, 32, 32 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK);
    CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(64 * 64 * 2, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(32 * 32 * 4, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 64; y++) {
        BYTE yv = (y < 32) ? 235 : 16;
        for (int x = 0; x < 64; x += 2) {
            BYTE *q = p + y * 128 + x * 2;
            q[0] = yv; q[1] = 128; q[2] = yv; q[3] = 128;
        }
    }
    IMFMediaBuffer_Unlock(bi);
    IMFMediaBuffer_SetCurrentLength(bi, 64 * 64 * 2);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 200000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 32 * 32 * 4);
    const BYTE *tp = p + (4 * 32 + 16) * 4;
    const BYTE *bp = p + (27 * 32 + 16) * 4;
    CHECK(tp[0] > 245 && tp[1] > 245 && tp[2] > 245);
    CHECK(bp[0] < 10 && bp[1] < 10 && bp[2] < 10);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo);
    IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 3. RGB32 32x32 (top-down, left white / right black) -> NV12 32x32 */
    in_mt = make_vtype(&MFVideoFormat_RGB32, 32, 32, 32 * 4);
    out_mt = make_vtype(&MFVideoFormat_NV12, 32, 32, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK);
    CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(32 * 32 * 4, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(32 * 48, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 32; y++) {
        for (int x = 0; x < 32; x++) {
            BYTE v = (x < 16) ? 255 : 0;
            BYTE *q = p + (y * 32 + x) * 4;
            q[0] = v; q[1] = v; q[2] = v; q[3] = 255;
        }
    }
    IMFMediaBuffer_Unlock(bi);
    IMFMediaBuffer_SetCurrentLength(bi, 32 * 32 * 4);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 300000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 32 * 48);
    CHECK(p[16 * 32 + 4] > 220 && p[16 * 32 + 28] < 30);
    CHECK(p[32 * 32 + 8 * 32 + 4] >= 120 && p[32 * 32 + 8 * 32 + 4] <= 136);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo);
    IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 4. Same-format NV12 32x32 -> NV12 32x32 copy */
    in_mt = make_vtype(&MFVideoFormat_NV12, 32, 32, 0);
    out_mt = make_vtype(&MFVideoFormat_NV12, 32, 32, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK);
    CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(32 * 48, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(32 * 48, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int i = 0; i < 32 * 32; i++) p[i] = (BYTE)(32 + (i & 63));
    for (int i = 0; i < 32 * 16; i++) p[32 * 32 + i] = (BYTE)(110 + (i & 31));
    IMFMediaBuffer_Unlock(bi);
    IMFMediaBuffer_SetCurrentLength(bi, 32 * 48);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 400000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 32 * 48);
    CHECK(p[0] == 32 && p[17] == 49 && p[32 * 32 + 5] == 115);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo);
    IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 5. Odd-width 4:2:2 YUY2 (3x2, stride ((3+1)/2)*4 = 8B -> 16B) -> RGB32 (3x2) & RGB32 (3x2) -> YUY2 (3x2) (Finding 1) */
    in_mt = make_vtype(&MFVideoFormat_YUY2, 3, 2, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 3, 2, 3 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(16, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(3 * 2 * 4, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 2; y++) { BYTE *r = p + y * 8; r[0] = 235; r[1] = 128; r[2] = 16; r[3] = 128; r[4] = 16; r[5] = 128; r[6] = 16; r[7] = 128; }
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 16);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 410000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 24 && p[0] > 245 && p[1] > 245 && p[2] > 245);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* RGB32 (3x2) -> YUY2 (3x2, 16B buffer) must not overflow heap buffer */
    in_mt = make_vtype(&MFVideoFormat_RGB32, 3, 2, 3 * 4);
    out_mt = make_vtype(&MFVideoFormat_YUY2, 3, 2, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(24, &bi), S_OK); CHECK_HR(MFCreateMemoryBuffer(16, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    memset(p, 255, 24);
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 24);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 420000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 16 && p[0] > 220 && p[1] >= 120 && p[1] <= 136);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 6. Odd-width planar NV12 (3x4) and I420 (3x4) linear input -> RGB32 (3x4) (Finding 2) */
    in_mt = make_vtype(&MFVideoFormat_NV12, 3, 4, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 3, 4, 3 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(3 * 4 + 4 * 2, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(3 * 4 * 4, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 4; y++) { p[y * 3 + 0] = 235; p[y * 3 + 1] = 235; p[y * 3 + 2] = 16; }
    memset(p + 12, 128, 8);
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 20);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 430000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 48);
    for (int y = 0; y < 4; y++) {
        const BYTE *wpx = p + (y * 3 + 0) * 4, *bpx = p + (y * 3 + 2) * 4;
        CHECK(wpx[0] > 245 && wpx[1] > 245 && wpx[2] > 245 && bpx[0] < 10 && bpx[1] < 10 && bpx[2] < 10);
    }
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    in_mt = make_vtype(&MFVideoFormat_I420, 3, 4, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 3, 4, 3 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(3 * 4 + 2 * 2 * 2, &bi), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(3 * 4 * 4, &bo), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    for (int y = 0; y < 4; y++) { p[y * 3 + 0] = 235; p[y * 3 + 1] = 235; p[y * 3 + 2] = 16; }
    memset(p + 12, 128, 8);
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 20);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 440000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK_HR(IMFMediaBuffer_Lock(bo, &p, NULL, &len), S_OK);
    CHECK(len == 48);
    for (int y = 0; y < 4; y++) {
        const BYTE *wpx = p + (y * 3 + 0) * 4, *bpx = p + (y * 3 + 2) * 4;
        CHECK(wpx[0] > 245 && wpx[1] > 245 && wpx[2] > 245 && bpx[0] < 10 && bpx[1] < 10 && bpx[2] < 10);
    }
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    /* 7. Error-path recovery: AYUV (unsupported in i386 fallback) or 1x2 YUY2 must NOT leave MFT stuck in MF_E_NOTACCEPTING (Finding 5) */
    in_mt = make_vtype(&MFVideoFormat_YUY2, 1, 2, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 1, 2, 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(4, &bi), S_OK); CHECK_HR(MFCreateMemoryBuffer(8, &bo), S_OK);
    IMFMediaBuffer_SetCurrentLength(bi, 4);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 450000);
    IMFSample_AddBuffer(so, bo);
    o.pSample = so; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    CHECK(FAILED(IMFTransform_ProcessOutput(t, 0, 1, &o, &st)));
    /* Immediately feed another sample without FLUSH: must NOT return MF_E_NOTACCEPTING */
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    IMFTransform_ProcessMessage(t, MFT_MESSAGE_COMMAND_FLUSH, 0);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);

    in_mt = make_vtype(&MY_MFVideoFormat_AYUV, 4, 4, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB32, 4, 4, 16);
    if (IMFTransform_SetInputType(t, 0, in_mt, 0) == S_OK && IMFTransform_SetOutputType(t, 0, out_mt, 0) == S_OK) {
        CHECK_HR(MFCreateSample(&si), S_OK); CHECK_HR(MFCreateSample(&so), S_OK);
        CHECK_HR(MFCreateMemoryBuffer(64, &bi), S_OK); CHECK_HR(MFCreateMemoryBuffer(64, &bo), S_OK);
        IMFMediaBuffer_SetCurrentLength(bi, 64);
        IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 460000);
        IMFSample_AddBuffer(so, bo);
        o.pSample = so; o.dwStatus = 0;
        CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
        (void)IMFTransform_ProcessOutput(t, 0, 1, &o, &st); /* S_OK on x64 FFmpeg, E_NOTIMPL on i386 fallback */
        /* Either way, MFT must accept the next input without MF_E_NOTACCEPTING */
        CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
        IMFTransform_ProcessMessage(t, MFT_MESSAGE_COMMAND_FLUSH, 0);
        IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so);
    }
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);
}

/* ---- Mock IMFMediaBuffer + IMF2DBuffer2 for Lock2DSize bounds checks (Finding 3) ---- */
typedef struct Bad2DBuf Bad2DBuf;
typedef struct {
    void **vtbl;
    Bad2DBuf *owner;
} Bad2DIface;
struct Bad2DBuf {
    void **vtbl;
    Bad2DIface twod;
    LONG refs;
    BYTE *buf, *scan0, *start;
    LONG pitch;
    DWORD len;
    int unlocked;
};
static ULONG WINAPI bad2d_addref(Bad2DBuf *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI bad2d_release(Bad2DBuf *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static HRESULT WINAPI bad2d_qi(Bad2DBuf *b, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaBuffer)) { bad2d_addref(b); *out = b; return S_OK; }
    if (IsEqualGUID(iid, &IID_IMF2DBuffer) || IsEqualGUID(iid, &MY_IID_IMF2DBuffer2)) { bad2d_addref(b); *out = &b->twod; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI bad2d_lock(Bad2DBuf *b, BYTE **p, DWORD *mx, DWORD *cur) { (void)b; (void)p; (void)mx; (void)cur; return E_NOTIMPL; }
static HRESULT WINAPI bad2d_unlock(Bad2DBuf *b) { (void)b; return E_NOTIMPL; }
static HRESULT WINAPI bad2d_get_cur(Bad2DBuf *b, DWORD *l) { (void)b; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI bad2d_set_cur(Bad2DBuf *b, DWORD l) { (void)b; (void)l; return S_OK; }
static HRESULT WINAPI bad2d_get_max(Bad2DBuf *b, DWORD *l) { if (l) *l = b->len; return S_OK; }
static HRESULT WINAPI bad2d_2_qi(Bad2DIface *i, REFIID iid, void **out) { return bad2d_qi(i->owner, iid, out); }
static ULONG WINAPI bad2d_2_addref(Bad2DIface *i) { return bad2d_addref(i->owner); }
static ULONG WINAPI bad2d_2_release(Bad2DIface *i) { return bad2d_release(i->owner); }
static HRESULT WINAPI bad2d_2_lock2d(Bad2DIface *i, BYTE **s0, LONG *p) { *s0 = i->owner->scan0; *p = i->owner->pitch; return S_OK; }
static HRESULT WINAPI bad2d_2_unlock2d(Bad2DIface *i) { i->owner->unlocked++; return S_OK; }
static HRESULT WINAPI bad2d_2_getsp(Bad2DIface *i, BYTE **s0, LONG *p) { *s0 = i->owner->scan0; *p = i->owner->pitch; return S_OK; }
static HRESULT WINAPI bad2d_2_iscontig(Bad2DIface *i, BOOL *c) { (void)i; *c = FALSE; return S_OK; }
static HRESULT WINAPI bad2d_2_getclen(Bad2DIface *i, DWORD *l) { *l = i->owner->len; return S_OK; }
static HRESULT WINAPI bad2d_2_copyto(Bad2DIface *i, BYTE *d, DWORD l) { (void)i; (void)d; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI bad2d_2_copyfrom(Bad2DIface *i, const BYTE *s, DWORD l) { (void)i; (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI bad2d_2_lock2dsize(Bad2DIface *i, DWORD f, BYTE **s0, LONG *p, BYTE **st, DWORD *l)
{
    (void)f;
    *s0 = i->owner->scan0; *p = i->owner->pitch; *st = i->owner->start; *l = i->owner->len;
    return S_OK;
}
static HRESULT WINAPI bad2d_2_copy2dto(Bad2DIface *i, void *d) { (void)i; (void)d; return E_NOTIMPL; }
static void *g_bad2d_mb_vtbl[] = { bad2d_qi, bad2d_addref, bad2d_release, bad2d_lock, bad2d_unlock, bad2d_get_cur, bad2d_set_cur, bad2d_get_max };
static void *g_bad2d_2d_vtbl[] = { bad2d_2_qi, bad2d_2_addref, bad2d_2_release, bad2d_2_lock2d, bad2d_2_unlock2d, bad2d_2_getsp, bad2d_2_iscontig, bad2d_2_getclen, bad2d_2_copyto, bad2d_2_copyfrom, bad2d_2_lock2dsize, bad2d_2_copy2dto };

static void test_lock2dsize_bounds(IMFTransform *t)
{
    IMFMediaType *in_mt = make_vtype(&MFVideoFormat_NV12, 16, 16, 0);
    IMFMediaType *out_mt = make_vtype(&MFVideoFormat_RGB32, 16, 16, 16 * 4);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    IMFSample *si = NULL; IMFMediaBuffer *bi = NULL;
    CHECK_HR(MFCreateSample(&si), S_OK);
    CHECK_HR(MFCreateMemoryBuffer(16 * 24, &bi), S_OK);
    BYTE *p = NULL;
    CHECK_HR(IMFMediaBuffer_Lock(bi, &p, NULL, NULL), S_OK);
    memset(p, 235, 256); memset(p + 256, 128, 128);
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 384);
    IMFSample_AddBuffer(si, bi); IMFSample_SetSampleTime(si, 470000);

    BYTE mem[4096];
    for (int mode = 0; mode < 3; mode++) {
        memset(mem, 0xCC, sizeof(mem));
        Bad2DBuf b = { g_bad2d_mb_vtbl, { g_bad2d_2d_vtbl, &b }, 1, mem, NULL, NULL, 0, 0, 0 };
        if (mode == 0) {
            /* Lock2DSize len == 0 must NOT be treated as unbounded */
            b.start = mem + 512; b.scan0 = mem + 512; b.pitch = 64; b.len = 0;
        } else if (mode == 1) {
            /* scan0 > start so scan0 + span exceeds start + len by 64B */
            b.start = mem + 512; b.scan0 = mem + 576; b.pitch = 64; b.len = 16 * 64;
        } else {
            /* bottom-up pitch < 0 where scan0 - 15*64 < start */
            b.start = mem + 512; b.scan0 = mem + 512 + 10 * 64; b.pitch = -64; b.len = 16 * 64;
        }
        IMFSample *so = NULL;
        CHECK_HR(MFCreateSample(&so), S_OK);
        IMFSample_AddBuffer(so, (IMFMediaBuffer *)&b);
        CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
        MFT_OUTPUT_DATA_BUFFER o = { 0, so, 0, NULL };
        DWORD st = 0;
        CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), MF_E_BUFFERTOOSMALL);
        CHECK(b.unlocked == 1);
        int untouched = 1;
        for (size_t k = 0; k < sizeof(mem); k++) if (mem[k] != 0xCC) { untouched = 0; break; }
        CHECK(untouched == 1);
        IMFSample_Release(so);
    }
    IMFMediaBuffer_Release(bi); IMFSample_Release(si);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);
}

static void test_d3d11_videoproc(IMFTransform *t)
{
    HMODULE hmf = GetModuleHandleW(L"mfplat.dll");
    CHECK(hmf != NULL);
    typedef HRESULT (WINAPI *fn_create_mgr)(UINT *, IUnknown **);
    typedef HRESULT (WINAPI *fn_create_dxgi_buf)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
    fn_create_mgr pCreateMgr = (fn_create_mgr)GetProcAddress(hmf, "MFCreateDXGIDeviceManager");
    fn_create_dxgi_buf pCreateDxgiBuf = (fn_create_dxgi_buf)GetProcAddress(hmf, "MFCreateDXGISurfaceBuffer");
    CHECK(pCreateMgr != NULL && pCreateDxgiBuf != NULL);
    if (!pCreateMgr || !pCreateDxgiBuf) return;

    MockDevice dev;
    init_mock_device(&dev);

    UINT tok = 0;
    DxgiMgr *mgr = NULL;
    CHECK_HR(pCreateMgr(&tok, (IUnknown **)&mgr), S_OK);
    CHECK(mgr != NULL);
    if (!mgr) return;
    CHECK_HR(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, tok), S_OK);

    /* Invalid COM object -> E_NOINTERFACE; valid IMFDXGIDeviceManager -> S_OK (VIDPAL-9) */
    CHECK_HR(IMFTransform_ProcessMessage(t, MFT_MSG_SET_D3D_MANAGER, (ULONG_PTR)t), E_NOINTERFACE);
    CHECK_HR(IMFTransform_ProcessMessage(t, MFT_MSG_SET_D3D_MANAGER, (ULONG_PTR)mgr), S_OK);

    MFT_OUTPUT_STREAM_INFO osi = { 0 };
    CHECK_HR(IMFTransform_GetOutputStreamInfo(t, 0, &osi), S_OK);
    CHECK((osi.dwFlags & MFT_OUT_PROVIDES_SMP) != 0);

    /* 5a. MFT-allocated D3D11 output texture (pSample == NULL):
     * Input: 64x64 NV12 D3D11 texture with padded RowPitch (256), top white / bottom black.
     * Output: 64x64 ARGB32 with NO explicit stride -> must be top-down in D3D11 texture! */
    IMFMediaType *in_mt = make_vtype(&MFVideoFormat_NV12, 64, 64, 0);
    IMFMediaType *out_mt = make_vtype(&MFVideoFormat_ARGB32, 64, 64, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);

    MockTexDesc nv12_desc = { 64, 64, 1, 1, DXGI_FMT_NV12, 1, 0, D3D11_USAGE_DEFAULT_M, 0x8, 0, 0 };
    MockTex *in_tex = mock_tex_new(&dev, &nv12_desc, 256);
    CHECK(in_tex != NULL && in_tex->pitch == 256);
    for (UINT y = 0; y < 64; y++)
        memset(in_tex->data + (size_t)y * in_tex->pitch, (y < 32) ? 235 : 16, 64);
    for (UINT y = 0; y < 32; y++)
        memset(in_tex->data + (size_t)(64 + y) * in_tex->pitch, 128, 64);

    IMFMediaBuffer *in_buf = NULL;
    CHECK_HR(pCreateDxgiBuf(&MY_IID_ID3D11Texture2D, (IUnknown *)in_tex, 0, FALSE, &in_buf), S_OK);
    IMFSample *si = NULL;
    CHECK_HR(MFCreateSample(&si), S_OK);
    IMFSample_AddBuffer(si, in_buf);
    IMFSample_SetSampleTime(si, 500000);

    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    MFT_OUTPUT_DATA_BUFFER o = { 0, NULL, 0, NULL };
    DWORD st = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK(o.pSample != NULL);
    if (o.pSample) {
        IMFMediaBuffer *ob = NULL;
        CHECK_HR(IMFSample_GetBufferByIndex(o.pSample, 0, &ob), S_OK);
        DxgiBuf *db = NULL;
        CHECK(ob && IMFMediaBuffer_QueryInterface(ob, &MY_IID_IMFDXGIBuffer, (void **)&db) == S_OK && db != NULL);
        if (db) {
            MockTex *out_tex = NULL;
            CHECK_HR(db->lpVtbl->GetResource(db, &MY_IID_ID3D11Texture2D, (void **)&out_tex), S_OK);
            CHECK(out_tex != NULL);
            if (out_tex) {
                CHECK(out_tex->desc.Width == 64 && out_tex->desc.Height == 64 && out_tex->desc.Format == DXGI_FMT_B8G8R8A8_UNORM);
                /* Verify top-down orientation: row 8 white, row 56 black */
                const BYTE *top = out_tex->data + (size_t)8 * out_tex->pitch + 32 * 4;
                const BYTE *bot = out_tex->data + (size_t)56 * out_tex->pitch + 32 * 4;
                CHECK(top[0] > 245 && top[1] > 245 && top[2] > 245);
                CHECK(bot[0] < 10 && bot[1] < 10 && bot[2] < 10);
                mock_tex_release(out_tex);
            }
            db->lpVtbl->Release(db);
        }
        if (ob) IMFMediaBuffer_Release(ob);
        IMFSample_Release(o.pSample);
    }

    /* 5b. Caller-provided D3D11 ARGB32 output texture with padded RowPitch = 512 (> 64*4 = 256) */
    MockTexDesc argb_desc = { 64, 64, 1, 1, DXGI_FMT_B8G8R8A8_UNORM, 1, 0, D3D11_USAGE_DEFAULT_M, 0x28, 0, 0 };
    MockTex *caller_out = mock_tex_new(&dev, &argb_desc, 512);
    CHECK(caller_out != NULL && caller_out->pitch == 512);
    IMFMediaBuffer *caller_buf = NULL;
    CHECK_HR(pCreateDxgiBuf(&MY_IID_ID3D11Texture2D, (IUnknown *)caller_out, 0, FALSE, &caller_buf), S_OK);
    IMFSample *caller_s = NULL;
    CHECK_HR(MFCreateSample(&caller_s), S_OK);
    IMFSample_AddBuffer(caller_s, caller_buf);

    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    o.pSample = caller_s; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    {
        const BYTE *top = caller_out->data + (size_t)8 * caller_out->pitch + 32 * 4;
        const BYTE *bot = caller_out->data + (size_t)56 * caller_out->pitch + 32 * 4;
        CHECK(top[0] > 245 && top[1] > 245 && top[2] > 245);
        CHECK(bot[0] < 10 && bot[1] < 10 && bot[2] < 10);
    }

    /* 5c. Caller-provided D3D11 NV12 output texture with padded RowPitch = 256 (> 64) */
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);
    in_mt = make_vtype(&MFVideoFormat_ARGB32, 64, 64, 0);
    out_mt = make_vtype(&MFVideoFormat_NV12, 64, 64, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    MockTex *nv12_out = mock_tex_new(&dev, &nv12_desc, 256);
    CHECK(nv12_out != NULL && nv12_out->pitch == 256);
    IMFMediaBuffer *nv12_buf = NULL;
    CHECK_HR(pCreateDxgiBuf(&MY_IID_ID3D11Texture2D, (IUnknown *)nv12_out, 0, FALSE, &nv12_buf), S_OK);
    IMFSample *nv12_s = NULL;
    CHECK_HR(MFCreateSample(&nv12_s), S_OK);
    IMFSample_AddBuffer(nv12_s, nv12_buf);
    IMFSample_SetSampleTime(caller_s, 600000);

    CHECK_HR(IMFTransform_ProcessInput(t, 0, caller_s, 0), S_OK);
    o.pSample = nv12_s; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK(nv12_out->data[8 * nv12_out->pitch + 32] > 220);
    CHECK(nv12_out->data[56 * nv12_out->pitch + 32] < 30);
    CHECK(nv12_out->data[(64 + 4) * nv12_out->pitch + 32] >= 120 && nv12_out->data[(64 + 4) * nv12_out->pitch + 32] <= 136);

    /* 5d. D3D11 manager set + non-DXGI RGB24 output (pSample == NULL) -> CPU fallback MUST keep bottom-up DIB orientation (Finding 4) */
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);
    in_mt = make_vtype(&MFVideoFormat_NV12, 64, 64, 0);
    out_mt = make_vtype(&MFVideoFormat_RGB24, 64, 64, 0);
    CHECK_HR(IMFTransform_SetInputType(t, 0, in_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetOutputType(t, 0, out_mt, 0), S_OK);
    CHECK_HR(IMFTransform_ProcessInput(t, 0, si, 0), S_OK);
    o.pSample = NULL; o.dwStatus = 0;
    CHECK_HR(IMFTransform_ProcessOutput(t, 0, 1, &o, &st), S_OK);
    CHECK(o.pSample != NULL);
    if (o.pSample) {
        IMFMediaBuffer *rb = NULL; BYTE *rp = NULL; DWORD rlen = 0;
        CHECK_HR(IMFSample_ConvertToContiguousBuffer(o.pSample, &rb), S_OK);
        if (rb) {
            CHECK_HR(IMFMediaBuffer_Lock(rb, &rp, NULL, &rlen), S_OK);
            CHECK(rlen == 64 * 64 * 3);
            /* Input in_tex is top white / bottom black -> bottom-up RGB24 has black at row 8 and white at row 56 */
            if (rp && rlen == 64 * 64 * 3) {
                const BYTE *low = rp + (8 * 64 + 32) * 3;
                const BYTE *high = rp + (56 * 64 + 32) * 3;
                CHECK(low[0] < 10 && low[1] < 10 && low[2] < 10);
                CHECK(high[0] > 245 && high[1] > 245 && high[2] > 245);
            }
            IMFMediaBuffer_Unlock(rb);
            IMFMediaBuffer_Release(rb);
        }
        IMFSample_Release(o.pSample);
    }

    /* Clear D3D manager -> MFT_OUTPUT_STREAM_PROVIDES_SAMPLES cleared */
    CHECK_HR(IMFTransform_ProcessMessage(t, MFT_MSG_SET_D3D_MANAGER, 0), S_OK);
    CHECK_HR(IMFTransform_GetOutputStreamInfo(t, 0, &osi), S_OK);
    CHECK((osi.dwFlags & MFT_OUT_PROVIDES_SMP) == 0);

    IMFMediaBuffer_Release(nv12_buf); IMFSample_Release(nv12_s); mock_tex_release(nv12_out);
    IMFMediaBuffer_Release(caller_buf); IMFSample_Release(caller_s); mock_tex_release(caller_out);
    IMFMediaBuffer_Release(in_buf); IMFSample_Release(si); mock_tex_release(in_tex);
    IMFMediaType_Release(in_mt); IMFMediaType_Release(out_mt);
    mgr->lpVtbl->Release(mgr);
    CHECK(dev.refs == 1);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK_HR(MFStartup(MF_VERSION, 0), S_OK);

    IMFTransform *t = NULL;
    test_dll_and_registration(&t);
    if (t) {
        test_negotiation_and_errors(t);
        test_cpu_conversions(t);
        test_lock2dsize_bounds(t);
        test_d3d11_videoproc(t);
        CHECK(IMFTransform_Release(t) == 0);
    }

    MFShutdown();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_MVPROC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_MVPROC_1440 OK\n");
    return 0;
}
