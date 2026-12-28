/*
 * Regression test for Hunt 22 media COM vtable-slot under-probe fixes:
 *  1. src/mfformat.cpp:3986,3992 — PresenterDisplay::SetVideoPosition
 *     IMFTransform::GetAttributes (slot 8) & IMFAttributes::SetBlob (slot 26)
 *  2. src/dshow_render.cpp:5209 — AudioRenderer::PersistPropBagTearOff::Load
 *     IPropertyBag::Read (slot 3)
 *  3. src/mfsinks.cpp:1996,2029 — create_grabber
 *     IMFMediaType::GetGUID (slot 10)
 *  4. src/quartz.cpp:4161,4162,4179,4190,4198 — GraphConfigImpl::Reconnect
 *     IPin::Disconnect (slot 5) & IPin::ConnectedTo (slot 6)
 *  5. src/quartz.cpp:4240 — GraphConfigImpl::Reconfigure
 *     IGraphConfigCallback::Reconfigure (slot 3)
 *  6. src/quartz.cpp:4327,4339 — GraphConfigImpl::PushThroughData
 *     IPin::QueryDirection (slot 9), ConnectedTo (slot 6), EndOfStream (slot 14)
 *  7. src/quartz.cpp:4384 — GraphConfigImpl::RemoveFilterEx
 *     IBaseFilter::JoinFilterGraph (slot 13)
 *
 * Tests BOTH truncated/unmapped vtables (guard page immediately after K slots)
 * and NULL target slots, PLUS valid-vtable happy paths and COM ref balance.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <dshow.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Allocate a vtable of exactly `n_slots` pointers ending at a page boundary,
 * followed immediately by an uncommitted (inaccessible) guard page. */
typedef struct {
    void *region;
    void **vtbl;
} TruncVtbl;

static TruncVtbl make_trunc_vtbl(size_t n_slots, void *const *src)
{
    TruncVtbl tv = { NULL, NULL };
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t ps = si.dwPageSize ? (size_t)si.dwPageSize : 4096;
    size_t bytes = n_slots * sizeof(void *);
    size_t commit_sz = ((bytes + ps - 1) / ps) * ps;
    void *reg = VirtualAlloc(NULL, commit_sz + ps, MEM_RESERVE, PAGE_NOACCESS);
    if (!reg) return tv;
    if (!VirtualAlloc(reg, commit_sz, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(reg, 0, MEM_RELEASE);
        return tv;
    }
    void **vt = (void **)((char *)reg + commit_sz - bytes);
    memcpy(vt, src, bytes);
    tv.region = reg;
    tv.vtbl = vt;
    return tv;
}

static void free_trunc_vtbl(TruncVtbl *tv)
{
    if (tv->region) {
        VirtualFree(tv->region, 0, MEM_RELEASE);
        tv->region = NULL;
        tv->vtbl = NULL;
    }
}

/* Generic callable dummy for unused intermediate slots in full-length vtables */
static HRESULT WINAPI dummy_slot0(void *self) { (void)self; return E_NOTIMPL; }

/* ---- GUIDs ---- */
static const GUID G_IID_IDirect3DDevice9 =
    { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID G_IID_IMFVideoDisplayControl =
    { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1, 0xb2, 0x18, 0x1e, 0x03, 0xb1, 0x07, 0x7a } };
static const GUID G_IID_IMFTopologyServiceLookupClient =
    { 0xfa99388a, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID G_MR_VIDEO_RENDER_SERVICE =
    { 0x1092a86c, 0xab1a, 0x459a, { 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff } };
static const GUID G_MR_VIDEO_MIXER_SERVICE =
    { 0x073cd2fc, 0x6cf4, 0x40b7, { 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8 } };
static const GUID G_IID_IMediaEventSink =
    { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID G_VIDEO_ZOOM_RECT =
    { 0x7aaa1638, 0x1b7f, 0x4c93, { 0xbd, 0x89, 0x5b, 0x9c, 0x9f, 0xb6, 0xfc, 0xf0 } };
static const GUID G_IID_IMFMediaSink =
    { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
static const GUID G_MF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID G_MFMediaType_Video =
    { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_CLSID_DSoundRender =
    { 0x79376820, 0x07d0, 0x11cf, { 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67 } };
static const GUID G_IID_IGraphConfig =
    { 0x03a1eb8e, 0x32bf, 0x4245, { 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88 } };

/* ============================================================================
 * 1. EVR PresenterDisplay::SetVideoPosition (src/mfformat.cpp:3986,3992)
 * ============================================================================ */
typedef struct { float left, top, right, bottom; } T_MFNormRect;

typedef struct T_EvrAttr {
    void **lpVtbl;
    LONG refs;
    int set_blob_calls;
    T_MFNormRect got_rect;
} T_EvrAttr;

static HRESULT WINAPI evr_attr_qi(T_EvrAttr *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI evr_attr_addref(T_EvrAttr *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI evr_attr_release(T_EvrAttr *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI evr_attr_setblob(T_EvrAttr *s, REFGUID key, const BYTE *buf, UINT32 sz)
{
    if (IsEqualGUID(key, &G_VIDEO_ZOOM_RECT) && buf && sz == sizeof(T_MFNormRect)) {
        memcpy(&s->got_rect, buf, sizeof(T_MFNormRect));
        s->set_blob_calls++;
    }
    return S_OK;
}

typedef struct T_EvrMixer {
    void **lpVtbl;
    LONG refs;
    int get_attrs_calls;
    T_EvrAttr *attrs_to_return;
} T_EvrMixer;

static HRESULT WINAPI evr_mix_qi(T_EvrMixer *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI evr_mix_addref(T_EvrMixer *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI evr_mix_release(T_EvrMixer *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI evr_mix_getattrs(T_EvrMixer *s, void **out)
{
    s->get_attrs_calls++;
    if (!out) return E_POINTER;
    if (!s->attrs_to_return) { *out = NULL; return E_NOTIMPL; }
    InterlockedIncrement(&s->attrs_to_return->refs);
    *out = s->attrs_to_return;
    return S_OK;
}

typedef struct T_EventSink {
    void **lpVtbl;
    LONG refs;
} T_EventSink;
static HRESULT WINAPI es_qi(T_EventSink *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI es_addref(T_EventSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI es_release(T_EventSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }

typedef struct T_EvrLookup {
    void **lpVtbl;
    LONG refs;
    T_EventSink *ev;
    T_EvrMixer *mixer;
} T_EvrLookup;

static HRESULT WINAPI lk_qi(T_EvrLookup *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI lk_addref(T_EvrLookup *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI lk_release(T_EvrLookup *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI lk_lookup(T_EvrLookup *s, DWORD type, DWORD idx, REFGUID svc, REFIID iid, void **objs, DWORD *cnt)
{
    (void)type; (void)idx;
    if (!objs || !cnt || *cnt < 1) return E_INVALIDARG;
    if (IsEqualGUID(svc, &G_MR_VIDEO_RENDER_SERVICE) && IsEqualGUID(iid, &G_IID_IMediaEventSink)) {
        InterlockedIncrement(&s->ev->refs);
        objs[0] = s->ev;
        *cnt = 1;
        return S_OK;
    }
    if (IsEqualGUID(svc, &G_MR_VIDEO_MIXER_SERVICE) && IsEqualGUID(iid, &G_IID_IMFTransform) && s->mixer) {
        InterlockedIncrement(&s->mixer->refs);
        objs[0] = s->mixer;
        *cnt = 1;
        return S_OK;
    }
    *cnt = 0;
    return E_NOINTERFACE;
}

typedef HRESULT (WINAPI *PFN_MFCreateVideoPresenter)(IUnknown *, REFIID, REFIID, void **);

static void test_mfformat_evr_slots(void)
{
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL, "LoadLibraryA(evr.dll)");
    if (!evr) return;
    PFN_MFCreateVideoPresenter pCreate =
        (PFN_MFCreateVideoPresenter)GetProcAddress(evr, "MFCreateVideoPresenter");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateVideoPresenter)");
    if (!pCreate) { FreeLibrary(evr); return; }

    IUnknown *pres = NULL;
    HRESULT hr = pCreate(NULL, &G_IID_IDirect3DDevice9, &IID_IUnknown, (void **)&pres);
    CHECK(hr == S_OK && pres != NULL, "MFCreateVideoPresenter hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !pres) { FreeLibrary(evr); return; }

    void **lookup_client = NULL;
    void **display_ctrl = NULL;
    hr = IUnknown_QueryInterface(pres, &G_IID_IMFTopologyServiceLookupClient, (void **)&lookup_client);
    CHECK(hr == S_OK && lookup_client != NULL, "QI IMFTopologyServiceLookupClient hr=0x%lx", (unsigned long)hr);
    hr = IUnknown_QueryInterface(pres, &G_IID_IMFVideoDisplayControl, (void **)&display_ctrl);
    CHECK(hr == S_OK && display_ctrl != NULL, "QI IMFVideoDisplayControl hr=0x%lx", (unsigned long)hr);
    if (!lookup_client || !display_ctrl) {
        if (lookup_client) IUnknown_Release((IUnknown *)lookup_client);
        if (display_ctrl) IUnknown_Release((IUnknown *)display_ctrl);
        IUnknown_Release(pres);
        FreeLibrary(evr);
        return;
    }

    typedef HRESULT (WINAPI *PFN_InitServicePointers)(void *, void *);
    typedef HRESULT (WINAPI *PFN_ReleaseServicePointers)(void *);
    typedef HRESULT (WINAPI *PFN_SetVideoPosition)(void *, const T_MFNormRect *, const RECT *);
    typedef HRESULT (WINAPI *PFN_GetVideoPosition)(void *, T_MFNormRect *, RECT *);

    PFN_InitServicePointers pInitSvc = (PFN_InitServicePointers)(*(void ***)lookup_client)[3];
    PFN_ReleaseServicePointers pRelSvc = (PFN_ReleaseServicePointers)(*(void ***)lookup_client)[4];
    PFN_SetVideoPosition pSetPos = (PFN_SetVideoPosition)(*(void ***)display_ctrl)[5];
    PFN_GetVideoPosition pGetPos = (PFN_GetVideoPosition)(*(void ***)display_ctrl)[6];

    void *es_vt[] = { (void *)es_qi, (void *)es_addref, (void *)es_release };
    void *lk_vt[] = { (void *)lk_qi, (void *)lk_addref, (void *)lk_release, (void *)lk_lookup };
    T_EventSink ev = { es_vt, 1 };

    /* Case 1A: 5-slot truncated IMFTransform vtable (old probe K=5 passed, slot 8 unmapped!) */
    void *mix_raw[9];
    mix_raw[0] = (void *)evr_mix_qi;
    mix_raw[1] = (void *)evr_mix_addref;
    mix_raw[2] = (void *)evr_mix_release;
    for (int i = 3; i < 8; i++) mix_raw[i] = (void *)dummy_slot0;
    mix_raw[8] = (void *)evr_mix_getattrs;

    TruncVtbl tv_mix5 = make_trunc_vtbl(5, mix_raw);
    TruncVtbl tv_mix9 = make_trunc_vtbl(9, mix_raw);
    CHECK(tv_mix5.vtbl != NULL && tv_mix9.vtbl != NULL, "alloc trunc mixer vtbls");
    T_EvrMixer mix = { tv_mix5.vtbl, 1, 0, NULL };
    T_EvrLookup lk = { lk_vt, 1, &ev, &mix };

    hr = pInitSvc(lookup_client, &lk);
    CHECK(hr == S_OK, "InitServicePointers(5-slot mixer) hr=0x%lx", (unsigned long)hr);
    T_MFNormRect src = { 0.1f, 0.2f, 0.8f, 0.9f };
    hr = pSetPos(display_ctrl, &src, NULL);
    CHECK(hr == S_OK && mix.get_attrs_calls == 0,
          "SetVideoPosition(5-slot mixer) hr=0x%lx calls=%d", (unsigned long)hr, mix.get_attrs_calls);
    T_MFNormRect got = { 0, 0, 0, 0 };
    RECT dst_out = { 0, 0, 0, 0 };
    CHECK(pGetPos(display_ctrl, &got, &dst_out) == S_OK && got.left == 0.1f && got.right == 0.8f,
          "GetVideoPosition updated after 5-slot mixer");
    pRelSvc(lookup_client);
    CHECK(mix.refs == 1, "5-slot mixer refcount balanced (%ld)", mix.refs);

    /* Case 1B: valid 9-slot IMFTransform + 25-slot truncated IMFAttributes (old probe K=25 passed, slot 26 unmapped!) */
    void *attr_raw[27];
    attr_raw[0] = (void *)evr_attr_qi;
    attr_raw[1] = (void *)evr_attr_addref;
    attr_raw[2] = (void *)evr_attr_release;
    for (int i = 3; i < 26; i++) attr_raw[i] = (void *)dummy_slot0;
    attr_raw[26] = (void *)evr_attr_setblob;

    TruncVtbl tv_attr25 = make_trunc_vtbl(25, attr_raw);
    TruncVtbl tv_attr27 = make_trunc_vtbl(27, attr_raw);
    CHECK(tv_attr25.vtbl != NULL && tv_attr27.vtbl != NULL, "alloc trunc attr vtbls");
    T_EvrAttr bad_attr = { tv_attr25.vtbl, 1, 0, { 0, 0, 0, 0 } };
    mix.lpVtbl = tv_mix9.vtbl;
    mix.get_attrs_calls = 0;
    mix.attrs_to_return = &bad_attr;

    hr = pInitSvc(lookup_client, &lk);
    CHECK(hr == S_OK, "InitServicePointers(9-slot mixer, 25-slot attr) hr=0x%lx", (unsigned long)hr);
    T_MFNormRect src2 = { 0.25f, 0.25f, 0.75f, 0.75f };
    hr = pSetPos(display_ctrl, &src2, NULL);
    CHECK(hr == S_OK && mix.get_attrs_calls == 1 && bad_attr.set_blob_calls == 0 && bad_attr.refs == 1,
          "SetVideoPosition(25-slot attr) hr=0x%lx get_attrs=%d set_blob=%d refs=%ld",
          (unsigned long)hr, mix.get_attrs_calls, bad_attr.set_blob_calls, bad_attr.refs);
    pRelSvc(lookup_client);

    /* Case 1C: valid 9-slot IMFTransform + valid 27-slot IMFAttributes -> SetBlob called! */
    T_EvrAttr good_attr = { tv_attr27.vtbl, 1, 0, { 0, 0, 0, 0 } };
    mix.get_attrs_calls = 0;
    mix.attrs_to_return = &good_attr;
    hr = pInitSvc(lookup_client, &lk);
    CHECK(hr == S_OK, "InitServicePointers(valid mixer+attr) hr=0x%lx", (unsigned long)hr);
    T_MFNormRect src3 = { 0.0f, 0.1f, 0.5f, 0.6f };
    hr = pSetPos(display_ctrl, &src3, NULL);
    CHECK(hr == S_OK && mix.get_attrs_calls == 1 && good_attr.set_blob_calls == 1 &&
          good_attr.got_rect.left == 0.0f && good_attr.got_rect.top == 0.1f &&
          good_attr.got_rect.right == 0.5f && good_attr.got_rect.bottom == 0.6f &&
          good_attr.refs == 1,
          "SetVideoPosition(valid) hr=0x%lx get_attrs=%d set_blob=%d refs=%ld",
          (unsigned long)hr, mix.get_attrs_calls, good_attr.set_blob_calls, good_attr.refs);
    pRelSvc(lookup_client);

    CHECK(mix.refs == 1 && ev.refs == 1, "EVR cleanup refcounts mix=%ld ev=%ld", mix.refs, ev.refs);
    free_trunc_vtbl(&tv_attr27);
    free_trunc_vtbl(&tv_attr25);
    free_trunc_vtbl(&tv_mix9);
    free_trunc_vtbl(&tv_mix5);
    IUnknown_Release((IUnknown *)display_ctrl);
    IUnknown_Release((IUnknown *)lookup_client);
    IUnknown_Release(pres);
    FreeLibrary(evr);
}

/* ============================================================================
 * 2. AudioRenderer::PersistPropBagTearOff::Load (src/dshow_render.cpp:5209)
 * ============================================================================ */
typedef struct T_PropBag {
    void **lpVtbl;
    LONG refs;
    int read_calls;
    WCHAR last_name[32];
} T_PropBag;

static HRESULT WINAPI pb_qi(T_PropBag *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pb_addref(T_PropBag *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pb_release(T_PropBag *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pb_read(T_PropBag *s, LPCOLESTR name, VARIANT *v, void *log)
{
    (void)log;
    s->read_calls++;
    if (name) {
        size_t i = 0;
        for (; i < 31 && name[i]; i++) s->last_name[i] = name[i];
        s->last_name[i] = 0;
    }
    if (v) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"{00000000-0000-0000-0000-000000000000}");
    }
    return S_OK;
}
static HRESULT WINAPI pb_write(T_PropBag *s, LPCOLESTR name, VARIANT *v) { (void)s; (void)name; (void)v; return S_OK; }

static void test_dshow_propbag_load(void)
{
    IPersistPropertyBag *ppb = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IPersistPropertyBag, (void **)&ppb);
    CHECK(hr == S_OK && ppb != NULL, "CoCreateInstance(DSoundRender, IPersistPropertyBag) hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !ppb) return;

    void *pb_raw[5] = { (void *)pb_qi, (void *)pb_addref, (void *)pb_release, (void *)pb_read, (void *)pb_write };

    /* Case 2A: 3-slot truncated IPropertyBag (slot 3 Read unmapped!) */
    TruncVtbl tv_pb3 = make_trunc_vtbl(3, pb_raw);
    CHECK(tv_pb3.vtbl != NULL, "alloc trunc 3-slot propbag vtbl");
    T_PropBag bag = { tv_pb3.vtbl, 1, 0, { 0 } };
    hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
    CHECK(hr == E_POINTER && bag.read_calls == 0,
          "Load(3-slot bag) hr=0x%lx calls=%d", (unsigned long)hr, bag.read_calls);

    /* Case 2B: 4-slot IPropertyBag with NULL slot 3 */
    void *pb_null3[4] = { (void *)pb_qi, (void *)pb_addref, (void *)pb_release, NULL };
    bag.lpVtbl = pb_null3;
    hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
    CHECK(hr == E_POINTER && bag.read_calls == 0,
          "Load(NULL-slot3 bag) hr=0x%lx calls=%d", (unsigned long)hr, bag.read_calls);

    /* Case 2C: valid IPropertyBag with Read at slot 3 */
    bag.lpVtbl = pb_raw;
    hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
    CHECK(hr == S_OK && bag.read_calls == 1 && wcscmp(bag.last_name, L"DSGuid") == 0,
          "Load(valid bag) hr=0x%lx calls=%d", (unsigned long)hr, bag.read_calls);

    free_trunc_vtbl(&tv_pb3);
    IPersistPropertyBag_Release(ppb);
}

/* ============================================================================
 * 3. mfsinks create_grabber (src/mfsinks.cpp:1996,2029)
 * ============================================================================ */
typedef struct T_MockMT {
    void **lpVtbl;
    LONG refs;
    int get_guid_calls;
} T_MockMT;

static HRESULT WINAPI mt_qi(T_MockMT *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt_addref(T_MockMT *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mt_release(T_MockMT *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mt_getguid(T_MockMT *s, REFGUID key, GUID *out)
{
    s->get_guid_calls++;
    if (out && IsEqualGUID(key, &G_MF_MT_MAJOR_TYPE)) *out = G_MFMediaType_Video;
    return S_OK;
}
static HRESULT WINAPI mt_getcount(T_MockMT *s, UINT32 *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mt_copyall(T_MockMT *s, void *dst) { (void)s; (void)dst; return S_OK; }

typedef struct T_MockGrabCb {
    void **lpVtbl;
    LONG refs;
    T_MockMT *corrupt_target;
    void **corrupt_vtbl;
} T_MockGrabCb;

static HRESULT WINAPI gcb_qi(T_MockGrabCb *s, REFIID r, void **o)
{
    (void)r;
    if (s->corrupt_target && s->corrupt_vtbl) {
        s->corrupt_target->lpVtbl = s->corrupt_vtbl;
    }
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(T_MockGrabCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gcb_release(T_MockGrabCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }

typedef HRESULT (WINAPI *PFN_MFCreateSampleGrabberSinkActivate)(void *, void *, void **);

static void test_mfsinks_grabber_slots(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mf != NULL, "LoadLibraryA(mf.dll)");
    if (!mf) return;
    PFN_MFCreateSampleGrabberSinkActivate pCreate =
        (PFN_MFCreateSampleGrabberSinkActivate)GetProcAddress(mf, "MFCreateSampleGrabberSinkActivate");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateSampleGrabberSinkActivate)");
    if (!pCreate) { FreeLibrary(mf); return; }

    void *mt_full[33];
    mt_full[0] = (void *)mt_qi;
    mt_full[1] = (void *)mt_addref;
    mt_full[2] = (void *)mt_release;
    for (int i = 3; i < 33; i++) mt_full[i] = (void *)dummy_slot0;
    mt_full[10] = (void *)mt_getguid;
    mt_full[30] = (void *)mt_getcount;
    mt_full[32] = (void *)mt_copyall;

    void *cb_full[11];
    cb_full[0] = (void *)gcb_qi;
    cb_full[1] = (void *)gcb_addref;
    cb_full[2] = (void *)gcb_release;
    for (int i = 3; i < 11; i++) cb_full[i] = (void *)dummy_slot0;

    TruncVtbl tv_mt10 = make_trunc_vtbl(10, mt_full);
    CHECK(tv_mt10.vtbl != NULL, "alloc trunc 10-slot MT vtbl");

    typedef HRESULT (WINAPI *PFN_ActivateObject)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *PFN_ShutdownObject)(void *);

    /* Case 3A: swap MT vtable to 10-slot (slot 10 GetGUID unmapped!) before ActivateObject */
    T_MockMT mt = { mt_full, 1, 0 };
    T_MockGrabCb cb = { cb_full, 1, NULL, NULL };
    void *act = NULL;
    HRESULT hr = pCreate(&mt, &cb, &act);
    CHECK(hr == S_OK && act != NULL, "MFCreateSampleGrabberSinkActivate hr=0x%lx", (unsigned long)hr);
    if (act) {
        PFN_ActivateObject pAct = (PFN_ActivateObject)(*(void ***)act)[33];
        PFN_ShutdownObject pShut = (PFN_ShutdownObject)(*(void ***)act)[34];
        mt.lpVtbl = tv_mt10.vtbl;
        void *sink = (void *)(uintptr_t)0xdeadbeef;
        hr = pAct(act, &G_IID_IMFMediaSink, &sink);
        CHECK(hr == E_UNEXPECTED && mt.get_guid_calls == 0,
              "ActivateObject(pre-corrupt 10-slot MT) hr=0x%lx calls=%d", (unsigned long)hr, mt.get_guid_calls);

        /* Case 3B: swap MT vtable to 10-slot INSIDE cb->QueryInterface during ActivateObject */
        mt.lpVtbl = mt_full;
        cb.corrupt_target = &mt;
        cb.corrupt_vtbl = tv_mt10.vtbl;
        sink = NULL;
        hr = pAct(act, &G_IID_IMFMediaSink, &sink);
        CHECK(hr == E_UNEXPECTED && mt.get_guid_calls == 0,
              "ActivateObject(QI-corrupt 10-slot MT) hr=0x%lx calls=%d", (unsigned long)hr, mt.get_guid_calls);

        /* Case 3C: valid 33-slot MT -> ActivateObject succeeds & calls GetGUID */
        cb.corrupt_target = NULL;
        cb.corrupt_vtbl = NULL;
        mt.lpVtbl = mt_full;
        sink = NULL;
        hr = pAct(act, &G_IID_IMFMediaSink, &sink);
        CHECK(hr == S_OK && sink != NULL && mt.get_guid_calls == 1,
              "ActivateObject(valid MT) hr=0x%lx sink=%p calls=%d", (unsigned long)hr, sink, mt.get_guid_calls);
        if (sink) {
            pShut(act);
            IUnknown_Release((IUnknown *)sink);
        }
        IUnknown_Release((IUnknown *)act);
    }
    CHECK(mt.refs == 1 && cb.refs == 1, "grabber cleanup refs mt=%ld cb=%ld", mt.refs, cb.refs);
    free_trunc_vtbl(&tv_mt10);
    FreeLibrary(mf);
}

/* ============================================================================
 * 4-7. quartz GraphConfigImpl (src/quartz.cpp:4161-4384)
 * ============================================================================ */
typedef struct T_IGraphConfig T_IGraphConfig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGraphConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGraphConfig *);
    ULONG   (WINAPI *Release)(T_IGraphConfig *);
    HRESULT (WINAPI *Reconnect)(T_IGraphConfig *, IPin *, IPin *, const AM_MEDIA_TYPE *, IBaseFilter *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(T_IGraphConfig *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(T_IGraphConfig *, IEnumFilters **);
    HRESULT (WINAPI *RemoveFilterFromCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *GetStartTime)(T_IGraphConfig *, REFERENCE_TIME *);
    HRESULT (WINAPI *PushThroughData)(T_IGraphConfig *, IPin *, void *, HANDLE);
    HRESULT (WINAPI *SetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD);
    HRESULT (WINAPI *GetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD *);
    HRESULT (WINAPI *RemoveFilterEx)(T_IGraphConfig *, IBaseFilter *, DWORD);
} T_IGraphConfigVtbl;
struct T_IGraphConfig { const T_IGraphConfigVtbl *lpVtbl; };

/* Mock IPin */
typedef struct T_MockFilter T_MockFilter;
typedef struct T_MockPin T_MockPin;
struct T_MockPin {
    void **lpVtbl;
    LONG refs;
    PIN_DIRECTION dir;
    T_MockPin *peer;
    T_MockFilter *owner;
    int disc_calls;
    int connto_calls;
    int qdir_calls;
    int eos_calls;
};

static HRESULT WINAPI pin_qi(T_MockPin *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pin_addref(T_MockPin *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pin_release(T_MockPin *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pin_connect(T_MockPin *s, IPin *rx, const AM_MEDIA_TYPE *mt) { (void)s; (void)rx; (void)mt; return S_OK; }
static HRESULT WINAPI pin_rxconn(T_MockPin *s, IPin *c, const AM_MEDIA_TYPE *mt) { (void)s; (void)c; (void)mt; return S_OK; }
static HRESULT WINAPI pin_disc(T_MockPin *s) { s->disc_calls++; s->peer = NULL; return S_OK; }
static HRESULT WINAPI pin_connto(T_MockPin *s, IPin **pp)
{
    s->connto_calls++;
    if (!pp) return E_POINTER;
    if (!s->peer) { *pp = NULL; return VFW_E_NOT_CONNECTED; }
    InterlockedIncrement(&s->peer->refs);
    *pp = (IPin *)s->peer;
    return S_OK;
}
static HRESULT WINAPI pin_qdir(T_MockPin *s, PIN_DIRECTION *d)
{
    s->qdir_calls++;
    if (!d) return E_POINTER;
    *d = s->dir;
    return S_OK;
}
static HRESULT WINAPI pin_qinfo(T_MockPin *s, PIN_INFO *pi)
{
    if (!pi) return E_POINTER;
    memset(pi, 0, sizeof(*pi));
    pi->dir = s->dir;
    if (s->owner) {
        IUnknown_AddRef((IUnknown *)s->owner);
        pi->pFilter = (IBaseFilter *)s->owner;
    }
    return S_OK;
}
static HRESULT WINAPI pin_eos(T_MockPin *s) { s->eos_calls++; return S_OK; }

/* Mock IGraphConfigCallback */
typedef struct T_MockReconfCb {
    void **lpVtbl;
    LONG refs;
    int called;
    void *got_ctx;
    DWORD got_flags;
} T_MockReconfCb;
static HRESULT WINAPI rcb_qi(T_MockReconfCb *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rcb_addref(T_MockReconfCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rcb_release(T_MockReconfCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rcb_reconf(T_MockReconfCb *s, void *ctx, DWORD flags)
{
    s->called++;
    s->got_ctx = ctx;
    s->got_flags = flags;
    return S_OK;
}

/* Mock IBaseFilter */
struct T_MockFilter {
    void **lpVtbl;
    LONG refs;
    int join_calls;
    void *last_graph;
};
static HRESULT WINAPI flt_qi(T_MockFilter *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI flt_addref(T_MockFilter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI flt_release(T_MockFilter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI flt_join(T_MockFilter *s, void *graph, LPCWSTR name)
{
    (void)name;
    s->join_calls++;
    s->last_graph = graph;
    return S_OK;
}

static void test_quartz_graphconfig_slots(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !gb) return;

    T_IGraphConfig *gc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &G_IID_IGraphConfig, (void **)&gc);
    CHECK(hr == S_OK && gc != NULL, "QI IGraphConfig hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !gc) { IGraphBuilder_Release(gb); return; }

    void *pin_full[18];
    pin_full[0] = (void *)pin_qi;
    pin_full[1] = (void *)pin_addref;
    pin_full[2] = (void *)pin_release;
    pin_full[3] = (void *)pin_connect;
    pin_full[4] = (void *)pin_rxconn;
    pin_full[5] = (void *)pin_disc;
    pin_full[6] = (void *)pin_connto;
    pin_full[7] = (void *)dummy_slot0;
    pin_full[8] = (void *)pin_qinfo;
    pin_full[9] = (void *)pin_qdir;
    for (int i = 10; i < 18; i++) pin_full[i] = (void *)dummy_slot0;
    pin_full[14] = (void *)pin_eos;

    TruncVtbl tv_pin3 = make_trunc_vtbl(3, pin_full);
    TruncVtbl tv_pin10 = make_trunc_vtbl(10, pin_full);
    CHECK(tv_pin3.vtbl != NULL && tv_pin10.vtbl != NULL, "alloc trunc pin vtbls");

    /* --- 4. GraphConfigImpl::Reconnect (slots 5, 6 at :4161,:4162,:4179,:4190,:4198) --- */
    void *flt_full[15];
    flt_full[0] = (void *)flt_qi;
    flt_full[1] = (void *)flt_addref;
    flt_full[2] = (void *)flt_release;
    for (int i = 3; i < 15; i++) flt_full[i] = (void *)dummy_slot0;
    flt_full[13] = (void *)flt_join;

    T_MockFilter flt_out = { flt_full, 1, 0, NULL };
    T_MockFilter flt_in = { flt_full, 1, 0, NULL };
    CHECK(IGraphBuilder_AddFilter(gb, (IBaseFilter *)&flt_out, L"OutFlt") == S_OK, "AddFilter(OutFlt)");
    CHECK(IGraphBuilder_AddFilter(gb, (IBaseFilter *)&flt_in, L"InFlt") == S_OK, "AddFilter(InFlt)");

    T_MockPin trunc_pin = { tv_pin3.vtbl, 1, PINDIR_OUTPUT, NULL, NULL, 0, 0, 0, 0 };
    hr = gc->lpVtbl->Reconnect(gc, (IPin *)&trunc_pin, NULL, NULL, NULL, NULL, 0);
    CHECK(hr == E_POINTER, "Reconnect(3-slot pOut) hr=0x%lx", (unsigned long)hr);
    hr = gc->lpVtbl->Reconnect(gc, NULL, (IPin *)&trunc_pin, NULL, NULL, NULL, 0);
    CHECK(hr == E_POINTER, "Reconnect(3-slot pIn) hr=0x%lx", (unsigned long)hr);

    /* :4179 — pIn valid, pIn->ConnectedTo(&out) returns 3-slot out */
    T_MockPin good_in = { pin_full, 1, PINDIR_INPUT, &trunc_pin, &flt_in, 0, 0, 0, 0 };
    hr = gc->lpVtbl->Reconnect(gc, NULL, (IPin *)&good_in, NULL, NULL, NULL, 0);
    CHECK(hr == VFW_E_NOT_CONNECTED && trunc_pin.refs == 1 && good_in.refs == 1,
          "Reconnect(3-slot peer out) hr=0x%lx refs=%ld/%ld", (unsigned long)hr, trunc_pin.refs, good_in.refs);

    /* :4190 — pOut valid, pOut->ConnectedTo(&in) returns 3-slot in */
    T_MockPin good_out = { pin_full, 1, PINDIR_OUTPUT, &trunc_pin, &flt_out, 0, 0, 0, 0 };
    hr = gc->lpVtbl->Reconnect(gc, (IPin *)&good_out, NULL, NULL, NULL, NULL, 0);
    CHECK(hr == VFW_E_NOT_CONNECTED && trunc_pin.refs == 1 && good_out.refs == 1,
          "Reconnect(3-slot peer in) hr=0x%lx refs=%ld/%ld", (unsigned long)hr, trunc_pin.refs, good_out.refs);

    /* :4198 — both pOut & pIn valid, disc_pin(out) sees 3-slot peer -> skips peer->Disconnect without crash */
    good_out.peer = &trunc_pin;
    good_out.disc_calls = 0;
    good_in.peer = NULL;
    good_in.disc_calls = 0;
    hr = gc->lpVtbl->Reconnect(gc, (IPin *)&good_out, (IPin *)&good_in, NULL, NULL, NULL, 1 /* DIRECTCONNECT */);
    CHECK(hr == S_OK && good_out.disc_calls == 1 && good_in.disc_calls == 1 && trunc_pin.refs == 1 &&
          good_out.refs == 1 && good_in.refs == 1,
          "Reconnect(disc_pin 3-slot peer) hr=0x%lx disc=%d/%d refs=%ld/%ld/%ld",
          (unsigned long)hr, good_out.disc_calls, good_in.disc_calls, trunc_pin.refs, good_out.refs, good_in.refs);

    /* Valid Reconnect happy path: peer, out, in all disconnected cleanly */
    T_MockPin good_peer = { pin_full, 1, PINDIR_INPUT, NULL, NULL, 0, 0, 0, 0 };
    good_out.peer = &good_peer;
    good_out.disc_calls = 0;
    good_in.peer = NULL;
    good_in.disc_calls = 0;
    hr = gc->lpVtbl->Reconnect(gc, (IPin *)&good_out, (IPin *)&good_in, NULL, NULL, NULL, 1);
    CHECK(hr == S_OK && good_peer.disc_calls == 1 && good_out.disc_calls == 1 && good_in.disc_calls == 1 &&
          good_peer.refs == 1 && good_out.refs == 1 && good_in.refs == 1,
          "Reconnect(valid) hr=0x%lx disc=%d/%d/%d refs=%ld/%ld/%ld",
          (unsigned long)hr, good_peer.disc_calls, good_out.disc_calls, good_in.disc_calls,
          good_peer.refs, good_out.refs, good_in.refs);

    /* --- 5. GraphConfigImpl::Reconfigure (slot 3 at :4240) --- */
    void *rcb_raw[4] = { (void *)rcb_qi, (void *)rcb_addref, (void *)rcb_release, (void *)rcb_reconf };
    TruncVtbl tv_rcb3 = make_trunc_vtbl(3, rcb_raw);
    CHECK(tv_rcb3.vtbl != NULL, "alloc trunc 3-slot reconf vtbl");

    T_MockReconfCb rcb = { tv_rcb3.vtbl, 1, 0, NULL, 0 };
    hr = gc->lpVtbl->Reconfigure(gc, &rcb, (void *)(uintptr_t)0x55, 3, NULL);
    CHECK(hr == E_POINTER && rcb.called == 0, "Reconfigure(3-slot) hr=0x%lx", (unsigned long)hr);

    void *rcb_null3[4] = { (void *)rcb_qi, (void *)rcb_addref, (void *)rcb_release, NULL };
    rcb.lpVtbl = rcb_null3;
    hr = gc->lpVtbl->Reconfigure(gc, &rcb, (void *)(uintptr_t)0x55, 3, NULL);
    CHECK(hr == E_POINTER && rcb.called == 0, "Reconfigure(NULL slot 3) hr=0x%lx", (unsigned long)hr);

    rcb.lpVtbl = rcb_raw;
    hr = gc->lpVtbl->Reconfigure(gc, &rcb, (void *)(uintptr_t)0x55, 3, NULL);
    CHECK(hr == S_OK && rcb.called == 1 && rcb.got_ctx == (void *)(uintptr_t)0x55 && rcb.got_flags == 3,
          "Reconfigure(valid) hr=0x%lx called=%d flags=%lu", (unsigned long)hr, rcb.called, (unsigned long)rcb.got_flags);

    /* --- 6. GraphConfigImpl::PushThroughData (slots 6,9 at :4327; slot 14 at :4339) --- */
    hr = gc->lpVtbl->PushThroughData(gc, (IPin *)&trunc_pin, NULL, NULL);
    CHECK(hr == E_POINTER, "PushThroughData(3-slot pOut) hr=0x%lx", (unsigned long)hr);

    /* :4339 — valid pOut connected to 10-slot peer (slot 14 EndOfStream unmapped!) */
    T_MockPin peer10 = { tv_pin10.vtbl, 1, PINDIR_INPUT, NULL, NULL, 0, 0, 0, 0 };
    good_out.peer = &peer10;
    good_out.qdir_calls = 0;
    good_out.connto_calls = 0;
    hr = gc->lpVtbl->PushThroughData(gc, (IPin *)&good_out, NULL, NULL);
    CHECK(hr == VFW_E_NOT_CONNECTED && peer10.refs == 1 && good_out.qdir_calls == 1 && good_out.connto_calls == 1,
          "PushThroughData(10-slot peer) hr=0x%lx refs=%ld", (unsigned long)hr, peer10.refs);

    /* Valid PushThroughData happy path */
    good_peer.eos_calls = 0;
    good_out.peer = &good_peer;
    hr = gc->lpVtbl->PushThroughData(gc, (IPin *)&good_out, NULL, NULL);
    CHECK(hr == S_OK && good_peer.eos_calls == 1 && good_peer.refs == 1,
          "PushThroughData(valid) hr=0x%lx eos=%d refs=%ld", (unsigned long)hr, good_peer.eos_calls, good_peer.refs);

    /* --- 7. GraphConfigImpl::RemoveFilterEx (slot 13 at :4384) --- */
    TruncVtbl tv_flt3 = make_trunc_vtbl(3, flt_full);
    CHECK(tv_flt3.vtbl != NULL, "alloc trunc 3-slot filter vtbl");

    T_MockFilter trunc_flt = { tv_flt3.vtbl, 1, 0, NULL };
    hr = gc->lpVtbl->RemoveFilterEx(gc, (IBaseFilter *)&trunc_flt, 1 /* REMFILTERF_LEAVECONNECTED */);
    CHECK(hr == E_POINTER && trunc_flt.join_calls == 0,
          "RemoveFilterEx(3-slot filter) hr=0x%lx", (unsigned long)hr);

    /* Valid filter added to graph, then vtable truncated before RemoveFilterEx(LEAVECONNECTED) */
    T_MockFilter flt = { flt_full, 1, 0, NULL };
    hr = IGraphBuilder_AddFilter(gb, (IBaseFilter *)&flt, L"TestFlt");
    CHECK(hr == S_OK && flt.join_calls == 1, "AddFilter hr=0x%lx join=%d", (unsigned long)hr, flt.join_calls);
    flt.lpVtbl = tv_flt3.vtbl;
    hr = gc->lpVtbl->RemoveFilterEx(gc, (IBaseFilter *)&flt, 1);
    CHECK(hr == E_POINTER && flt.join_calls == 1,
          "RemoveFilterEx(in-graph truncated filter) hr=0x%lx join=%d", (unsigned long)hr, flt.join_calls);

    /* Restore valid vtable -> RemoveFilterEx succeeds and calls JoinFilterGraph(NULL, NULL) */
    flt.lpVtbl = flt_full;
    hr = gc->lpVtbl->RemoveFilterEx(gc, (IBaseFilter *)&flt, 1);
    CHECK(hr == S_OK && flt.join_calls == 2 && flt.last_graph == NULL && flt.refs == 1,
          "RemoveFilterEx(valid) hr=0x%lx join=%d graph=%p refs=%ld",
          (unsigned long)hr, flt.join_calls, flt.last_graph, flt.refs);

    free_trunc_vtbl(&tv_flt3);
    free_trunc_vtbl(&tv_rcb3);
    free_trunc_vtbl(&tv_pin10);
    free_trunc_vtbl(&tv_pin3);
    gc->lpVtbl->Release(gc);
    IGraphBuilder_Release(gb);
    CHECK(flt_out.refs == 1 && flt_in.refs == 1, "OutFlt/InFlt cleanup refs=%ld/%ld", flt_out.refs, flt_in.refs);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_mfformat_evr_slots();
    test_dshow_propbag_load();
    test_mfsinks_grabber_slots();
    test_quartz_graphconfig_slots();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H22_MEDIA_SLOTS_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H22_MEDIA_SLOTS_1440 OK\n");
    return 0;
}
