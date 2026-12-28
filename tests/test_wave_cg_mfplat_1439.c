/*
 * Wave CG (1439) regression test: IMFVideoSampleAllocator(Ex) D3D12 resource allocation
 * (fixes Phase 1 Closure Gate regression mfplat:mfplat:13824 E_NOINTERFACE & 13861 heap flags,
 * plus Wave CG review findings 1-6).
 *
 * Uses lightweight COM mock ID3D12Device / ID3D12Resource / IMFDXGIDeviceManager objects so this
 * test verifies exact dual-arch (x86_64 + i386) struct layout, __stdcall ABI, off-lock COM calls,
 * short-vtable probing, atomic error rollback, and zero leaks inside headless bwrap without GPU:
 *  1. IMFDXGIDeviceManager::ResetDevice accepts ID3D12Device; default D3D11 resource version ->
 *     E_NOINTERFACE; invalid version > 1 -> E_INVALIDARG.
 *  2. MF_MT_D3D_RESOURCE_VERSION = MF_D3D12_RESOURCE (1), RGB32 64x64: InitializeSampleAllocator
 *     passes exact Win11 D3D12_HEAP_PROPERTIES (DEFAULT), heap_flags 0x44 (NON_RT_DS),
 *     D3D12_RESOURCE_DESC (TEXTURE2D 64x64 B8G8R8X8_UNORM, layout=0, flags=0), COMMON state.
 *  3. Allocated sample buffer exposes IMFMediaBuffer, IMF2DBuffer, IMF2DBuffer2, IMFDXGIBuffer,
 *     rejects IMFGetService, GetResource returns ID3D12Resource with exact refcounts, rejects
 *     NULL and invalid non-null out/riid pointers with E_POINTER, supports Get/SetUnknown,
 *     reports MaxLength/ContiguousLength = 64*64*4, returns E_NOTIMPL on Lock/Lock2D with 0
 *     D3D11 vtable poison hits.
 *  4. Cold allocation, RT flags (0x1 -> heap_flags 0x84), heap type/flags overrides, recycling,
 *     failed cold AllocateSample preserving cold_ + 0 leaks, failed InitializeSampleAllocator
 *     leaving MF_E_NOT_INITIALIZED + 0 leaks.
 *  5. Cross-thread GetFreeSampleCount from inside CreateCommittedResource AND ID3D12Resource::Release
 *     proving Allocator::lock_ is dropped around guest COM calls (zero deadlock).
 *  6. Short-vtable ID3D12Device (<28 slots), short-vtable ID3D12Resource (<3 slots), custom
 *     IMFDXGIDeviceManager returning S_OK + NULL device -> clean errors, zero crashes/leaks.
 *  7. D3D12 -> SetDirectXManager(NULL) (CPU 2D buffer) -> D3D12 re-init with 0 leaked refs.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kIID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_ID3D12Resource = { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID kIID_IMFDXGIDeviceManager = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID kIID_IMFDXGIBuffer = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };
static const GUID kIID_IMF2DBuffer2 = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec } };
static const GUID kIID_IMFVideoSampleAllocatorEx = { 0x545b3a48, 0x3283, 0x4f62, { 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f } };
static const GUID kIID_IMFVideoSampleAllocatorCallback = { 0x992388b4, 0x3372, 0x4f67, { 0x8b, 0x6f, 0xc8, 0x4c, 0x07, 0x1f, 0x47, 0x51 } };

static const GUID kMF_MT_D3D_RESOURCE_VERSION = { 0x174f1e85, 0xfe26, 0x453d, { 0xb5, 0x2e, 0x5b, 0xdd, 0x4e, 0x55, 0xb9, 0x44 } };
static const GUID kMF_MT_D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET = { 0xeeac2585, 0x3430, 0x498c, { 0x84, 0xa2, 0x77, 0xb1, 0xbb, 0xa5, 0x70, 0xf6 } };
static const GUID kMF_SA_D3D12_HEAP_FLAGS = { 0x496b3266, 0xd28f, 0x4f8c, { 0x93, 0xa7, 0x4a, 0x59, 0x6b, 0x1a, 0x31, 0xa1 } };
static const GUID kMF_SA_D3D12_HEAP_TYPE = { 0x56f26a76, 0xbbc1, 0x4ce0, { 0xbb, 0x11, 0xe2, 0x23, 0x68, 0xd8, 0x74, 0xed } };
static const GUID kCustomKey = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef struct {
    UINT Type;
    UINT CPUPageProperty;
    UINT MemoryPoolPreference;
    UINT CreationNodeMask;
    UINT VisibleNodeMask;
} MyHeapProps;

typedef struct {
    UINT Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT Height;
    UINT16 DepthOrArraySize;
    UINT16 MipLevels;
    UINT Format;
    UINT SampleCount;
    UINT SampleQuality;
    UINT Layout;
    UINT Flags;
} MyResDesc;

static volatile LONG g_live_resources = 0;
static volatile LONG g_poison_hits = 0;

/* Cross-thread GetFreeSampleCount probe hook (proves Allocator::lock_ is not held during guest COM) */
static IMFVideoSampleAllocatorCallback *g_probe_cb = NULL;
static volatile LONG g_probe_on_create = 0;
static volatile LONG g_probe_on_release = 0;
static volatile LONG g_probe_create_ok = 0;
static volatile LONG g_probe_release_ok = 0;

static DWORD WINAPI probe_free_count_thread(LPVOID param)
{
    IMFVideoSampleAllocatorCallback *cb = (IMFVideoSampleAllocatorCallback *)param;
    LONG n = -1;
    HRESULT hr = IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n);
    return (hr == S_OK && n >= 0) ? 1u : 0u;
}

static BOOL run_cross_thread_free_count_probe(void)
{
    if (!g_probe_cb) return FALSE;
    HANDLE th = CreateThread(NULL, 0, probe_free_count_thread, g_probe_cb, 0, NULL);
    if (!th) return FALSE;
    DWORD wr = WaitForSingleObject(th, 2000);
    DWORD code = 0;
    if (wr == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    CloseHandle(th);
    return wr == WAIT_OBJECT_0 && code == 1u;
}

typedef struct MockResource {
    void **lpVtbl;
    LONG refs;
    MyHeapProps hp;
    UINT heap_flags;
    MyResDesc desc;
    UINT initial_state;
} MockResource;

static HRESULT WINAPI res_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ID3D12Resource)) {
        MockResource *r = (MockResource *)iface;
        InterlockedIncrement(&r->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI res_addref(void *iface)
{
    MockResource *r = (MockResource *)iface;
    return (ULONG)InterlockedIncrement(&r->refs);
}
static ULONG WINAPI res_release(void *iface)
{
    MockResource *r = (MockResource *)iface;
    LONG n = InterlockedDecrement(&r->refs);
    if (n == 0) {
        if (InterlockedCompareExchange(&g_probe_on_release, 0, 1) == 1) {
            if (run_cross_thread_free_count_probe())
                InterlockedIncrement(&g_probe_release_ok);
        }
        InterlockedDecrement(&g_live_resources);
        HeapFree(GetProcessHeap(), 0, r);
    }
    return (ULONG)n;
}
static HRESULT WINAPI res_get_device(void *iface, REFIID riid, void **out)
{
    (void)iface; (void)riid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}
static MyResDesc *WINAPI res_get_desc(void *iface, MyResDesc *out)
{
    MockResource *r = (MockResource *)iface;
    if (out) *out = r->desc;
    return out;
}
static HRESULT WINAPI res_get_heap_properties(void *iface, MyHeapProps *hp, UINT *flags)
{
    MockResource *r = (MockResource *)iface;
    if (hp) *hp = r->hp;
    if (flags) *flags = r->heap_flags;
    return S_OK;
}
static HRESULT WINAPI res_poison(void *iface)
{
    (void)iface;
    InterlockedIncrement(&g_poison_hits);
    return E_UNEXPECTED;
}

static void *g_res_vtbl[16] = {
    (void *)res_qi, (void *)res_addref, (void *)res_release,
    (void *)res_poison, (void *)res_poison, (void *)res_poison, (void *)res_poison,
    (void *)res_get_device, (void *)res_poison, (void *)res_poison, (void *)res_get_desc,
    (void *)res_poison, (void *)res_poison, (void *)res_poison, (void *)res_get_heap_properties,
    (void *)res_poison,
};

typedef struct MockDevice {
    void **lpVtbl;
    LONG refs;
    int create_count;
    MyHeapProps last_hp;
    UINT last_heap_flags;
    MyResDesc last_desc;
    UINT last_initial_state;
    const void *last_clear;
    GUID last_riid;
    BOOL fail_create;
    int fail_after; /* >0: fail once create_count reaches fail_after */
    void *bad_res_override;
} MockDevice;

static HRESULT WINAPI dev_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ID3D12Device)) {
        MockDevice *d = (MockDevice *)iface;
        InterlockedIncrement(&d->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dev_addref(void *iface)
{
    MockDevice *d = (MockDevice *)iface;
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI dev_release(void *iface)
{
    MockDevice *d = (MockDevice *)iface;
    return (ULONG)InterlockedDecrement(&d->refs);
}
static HRESULT WINAPI dev_unexpected(void *iface)
{
    (void)iface;
    return E_NOTIMPL;
}
static HRESULT WINAPI dev_create_committed_resource(void *iface, const MyHeapProps *hp, UINT heap_flags,
                                                    const MyResDesc *desc, UINT initial_state,
                                                    const void *clear_val, REFIID riid, void **out)
{
    MockDevice *d = (MockDevice *)iface;
    if (!hp || !desc || !riid || !out) return E_INVALIDARG;
    *out = NULL;
    if (InterlockedCompareExchange(&g_probe_on_create, 0, 1) == 1) {
        if (run_cross_thread_free_count_probe())
            InterlockedIncrement(&g_probe_create_ok);
    }
    d->create_count++;
    d->last_hp = *hp;
    d->last_heap_flags = heap_flags;
    d->last_desc = *desc;
    d->last_initial_state = initial_state;
    d->last_clear = clear_val;
    d->last_riid = *riid;
    if (d->fail_create || (d->fail_after > 0 && d->create_count >= d->fail_after))
        return E_OUTOFMEMORY;
    if (!IsEqualGUID(riid, &kIID_ID3D12Resource)) return E_NOINTERFACE;
    if (d->bad_res_override) {
        *out = d->bad_res_override;
        return S_OK;
    }
    MockResource *r = (MockResource *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*r));
    if (!r) return E_OUTOFMEMORY;
    r->lpVtbl = g_res_vtbl;
    r->refs = 1;
    r->hp = *hp;
    r->heap_flags = heap_flags;
    r->desc = *desc;
    r->initial_state = initial_state;
    InterlockedIncrement(&g_live_resources);
    *out = r;
    return S_OK;
}

static void *g_dev_vtbl[28];

/* Custom IMFDXGIDeviceManager whose LockDevice returns S_OK with *device == NULL (Finding #5) */
typedef struct NullDevMgr {
    void **lpVtbl;
    LONG refs;
    LONG opens, closes, locks, unlocks;
} NullDevMgr;

static HRESULT WINAPI nm_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IMFDXGIDeviceManager)) {
        NullDevMgr *m = (NullDevMgr *)iface;
        InterlockedIncrement(&m->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI nm_addref(void *iface) { return (ULONG)InterlockedIncrement(&((NullDevMgr *)iface)->refs); }
static ULONG WINAPI nm_release(void *iface) { return (ULONG)InterlockedDecrement(&((NullDevMgr *)iface)->refs); }
static HRESULT WINAPI nm_close(void *iface, HANDLE h)
{
    (void)h;
    InterlockedIncrement(&((NullDevMgr *)iface)->closes);
    return S_OK;
}
static HRESULT WINAPI nm_getvs(void *iface, HANDLE h, REFIID riid, void **out) { (void)iface; (void)h; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI nm_lock(void *iface, HANDLE h, REFIID riid, void **out, BOOL block)
{
    (void)h; (void)riid; (void)block;
    InterlockedIncrement(&((NullDevMgr *)iface)->locks);
    if (out) *out = NULL; /* buggy manager returns S_OK with NULL device */
    return S_OK;
}
static HRESULT WINAPI nm_open(void *iface, HANDLE *h)
{
    InterlockedIncrement(&((NullDevMgr *)iface)->opens);
    *h = (HANDLE)(uintptr_t)0x1234;
    return S_OK;
}
static HRESULT WINAPI nm_reset(void *iface, IUnknown *dev, UINT tok) { (void)iface; (void)dev; (void)tok; return S_OK; }
static HRESULT WINAPI nm_test(void *iface, HANDLE h) { (void)iface; (void)h; return S_OK; }
static HRESULT WINAPI nm_unlock(void *iface, HANDLE h, BOOL save)
{
    (void)h; (void)save;
    InterlockedIncrement(&((NullDevMgr *)iface)->unlocks);
    return S_OK;
}
static void *g_nm_vtbl[10] = {
    (void *)nm_qi, (void *)nm_addref, (void *)nm_release,
    (void *)nm_close, (void *)nm_getvs, (void *)nm_lock,
    (void *)nm_open, (void *)nm_reset, (void *)nm_test, (void *)nm_unlock
};

typedef HRESULT (WINAPI *pMFCreateDXGIDeviceManager_t)(UINT *, IMFDXGIDeviceManager **);
typedef HRESULT (WINAPI *pMFCreateVideoSampleAllocatorEx_t)(REFIID, void **);

static IMFMediaType *make_rgb32_type(UINT w, UINT h)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    return mt;
}

static LONG wait_free_count(IMFVideoSampleAllocatorCallback *cb, LONG want)
{
    LONG n = -1;
    DWORD deadline = GetTickCount() + 2000;
    while ((LONG)(deadline - GetTickCount()) > 0) {
        if (SUCCEEDED(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n)) && n == want)
            return n;
        Sleep(2);
    }
    return n;
}

int main(void)
{
    int i;
    for (i = 0; i < 28; i++) g_dev_vtbl[i] = (void *)dev_unexpected;
    g_dev_vtbl[0] = (void *)dev_qi;
    g_dev_vtbl[1] = (void *)dev_addref;
    g_dev_vtbl[2] = (void *)dev_release;
    g_dev_vtbl[27] = (void *)dev_create_committed_resource;

    CHECK(sizeof(MyHeapProps) == 20, "MyHeapProps size %u", (unsigned)sizeof(MyHeapProps));
    CHECK(sizeof(MyResDesc) == 56, "MyResDesc size %u", (unsigned)sizeof(MyResDesc));
    CHECK(offsetof(MyResDesc, Alignment) == 8 && offsetof(MyResDesc, Width) == 16 &&
          offsetof(MyResDesc, Height) == 24 && offsetof(MyResDesc, Flags) == 48,
          "MyResDesc offsets %u/%u/%u/%u",
          (unsigned)offsetof(MyResDesc, Alignment), (unsigned)offsetof(MyResDesc, Width),
          (unsigned)offsetof(MyResDesc, Height), (unsigned)offsetof(MyResDesc, Flags));

    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibrary mfplat.dll");
    pMFCreateDXGIDeviceManager_t pCreateMgr = (pMFCreateDXGIDeviceManager_t)GetProcAddress(mfplat, "MFCreateDXGIDeviceManager");
    pMFCreateVideoSampleAllocatorEx_t pCreateAlloc = (pMFCreateVideoSampleAllocatorEx_t)GetProcAddress(mfplat, "MFCreateVideoSampleAllocatorEx");
    CHECK(pCreateMgr && pCreateAlloc, "GetProcAddress mfplat exports");
    if (!pCreateMgr || !pCreateAlloc) return 1;

    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=0x%lx", (unsigned long)hr);

    MockDevice dev;
    memset(&dev, 0, sizeof(dev));
    dev.lpVtbl = g_dev_vtbl;
    dev.refs = 1;

    UINT token = 0;
    IMFDXGIDeviceManager *mgr = NULL;
    hr = pCreateMgr(&token, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "MFCreateDXGIDeviceManager hr=0x%lx", (unsigned long)hr);

    hr = IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)&dev, token);
    CHECK(hr == S_OK, "ResetDevice(D3D12) hr=0x%lx", (unsigned long)hr);

    IMFVideoSampleAllocatorEx *alloc = NULL;
    hr = pCreateAlloc(&kIID_IMFVideoSampleAllocatorEx, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "MFCreateVideoSampleAllocatorEx hr=0x%lx", (unsigned long)hr);

    IMFVideoSampleAllocatorCallback *alloc_cb = NULL;
    hr = IMFVideoSampleAllocatorEx_QueryInterface(alloc, &kIID_IMFVideoSampleAllocatorCallback, (void **)&alloc_cb);
    CHECK(hr == S_OK && alloc_cb != NULL, "QI IMFVideoSampleAllocatorCallback hr=0x%lx", (unsigned long)hr);
    g_probe_cb = alloc_cb;

    hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc, (IUnknown *)mgr);
    CHECK(hr == S_OK, "SetDirectXManager hr=0x%lx", (unsigned long)hr);

    /* 1. Default resource version (D3D11) against D3D12 manager -> E_NOINTERFACE; version 2 -> E_INVALIDARG */
    IMFMediaType *mt = make_rgb32_type(64, 64);
    CHECK(mt != NULL, "make_rgb32_type");
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 1, mt);
    CHECK(hr == E_NOINTERFACE, "D3D11 type on D3D12 manager expected E_NOINTERFACE got 0x%lx", (unsigned long)hr);

    IMFMediaType_SetUINT32(mt, &kMF_MT_D3D_RESOURCE_VERSION, 2);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 1, mt);
    CHECK(hr == E_INVALIDARG, "invalid resource version expected E_INVALIDARG got 0x%lx", (unsigned long)hr);

    /* 2. Failed InitializeSampleAllocator leaves MF_E_NOT_INITIALIZED + 0 leaked resources (Finding #3) */
    IMFMediaType_SetUINT32(mt, &kMF_MT_D3D_RESOURCE_VERSION, 1);
    dev.fail_after = 2; /* 1st sample succeeds, 2nd fails -> partial rollback */
    dev.create_count = 0;
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 2, mt);
    CHECK(hr == E_OUTOFMEMORY, "failed init expected E_OUTOFMEMORY got 0x%lx", (unsigned long)hr);
    CHECK(g_live_resources == 0, "leaked resources after failed partial init=%ld", (long)g_live_resources);
    IMFSample *sample = NULL;
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &sample);
    CHECK(hr == MF_E_NOT_INITIALIZED && sample == NULL,
          "AllocateSample after failed init expected MF_E_NOT_INITIALIZED got 0x%lx", (unsigned long)hr);
    dev.fail_after = 0;
    dev.create_count = 0;

    /* 3. MF_D3D12_RESOURCE (1) -> S_OK + cross-thread GetFreeSampleCount inside CreateCommittedResource (Finding #2) */
    InterlockedExchange(&g_probe_on_create, 1);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 1, mt);
    CHECK(hr == S_OK, "InitializeSampleAllocator(D3D12) hr=0x%lx", (unsigned long)hr);
    CHECK(g_probe_create_ok == 1, "cross-thread GetFreeSampleCount inside CreateCommittedResource failed/deadlocked");
    CHECK(dev.create_count == 1, "create_count=%d expected 1", dev.create_count);
    CHECK(dev.last_hp.Type == 1 && dev.last_hp.CPUPageProperty == 0 && dev.last_hp.MemoryPoolPreference == 0,
          "heap_props Type=%u CPU=%u Pool=%u", dev.last_hp.Type, dev.last_hp.CPUPageProperty, dev.last_hp.MemoryPoolPreference);
    CHECK(dev.last_heap_flags == 0x44u, "heap_flags=0x%x expected 0x44", dev.last_heap_flags);
    CHECK(dev.last_desc.Dimension == 3 && dev.last_desc.Alignment == 0 &&
          dev.last_desc.Width == 64 && dev.last_desc.Height == 64 &&
          dev.last_desc.DepthOrArraySize == 1 && dev.last_desc.MipLevels == 1 &&
          dev.last_desc.Format == 88 /* DXGI_FORMAT_B8G8R8X8_UNORM */ &&
          dev.last_desc.SampleCount == 1 && dev.last_desc.SampleQuality == 0 &&
          dev.last_desc.Layout == 0 && dev.last_desc.Flags == 0,
          "desc dim=%u w=%llu h=%u fmt=%u flags=0x%x",
          dev.last_desc.Dimension, (unsigned long long)dev.last_desc.Width,
          dev.last_desc.Height, dev.last_desc.Format, dev.last_desc.Flags);
    CHECK(dev.last_initial_state == 0 && dev.last_clear == NULL && IsEqualGUID(&dev.last_riid, &kIID_ID3D12Resource),
          "initial_state=%u clear=%p", dev.last_initial_state, dev.last_clear);

    /* 4. AllocateSample + interface / buffer / GetResource / bad-ptr / Lock2D safety checks (Findings #1 & #4) */
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &sample);
    CHECK(hr == S_OK && sample != NULL, "AllocateSample hr=0x%lx", (unsigned long)hr);

    IMFMediaBuffer *buf = NULL;
    hr = IMFSample_GetBufferByIndex(sample, 0, &buf);
    CHECK(hr == S_OK && buf != NULL, "GetBufferByIndex hr=0x%lx", (unsigned long)hr);

    void *iface = NULL;
    hr = IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer, &iface);
    CHECK(hr == S_OK && iface != NULL, "QI IMF2DBuffer hr=0x%lx", (unsigned long)hr);
    if (iface) IUnknown_Release((IUnknown *)iface);

    iface = NULL;
    hr = IMFMediaBuffer_QueryInterface(buf, &kIID_IMF2DBuffer2, &iface);
    CHECK(hr == S_OK && iface != NULL, "QI IMF2DBuffer2 hr=0x%lx", (unsigned long)hr);
    IMF2DBuffer2 *buf2d = (IMF2DBuffer2 *)iface;

    iface = NULL;
    hr = IMFMediaBuffer_QueryInterface(buf, &IID_IMFGetService, &iface);
    CHECK(hr == E_NOINTERFACE && iface == NULL, "QI IMFGetService expected E_NOINTERFACE got 0x%lx", (unsigned long)hr);

    IMFDXGIBuffer *dxgi_buf = NULL;
    hr = IMFMediaBuffer_QueryInterface(buf, &kIID_IMFDXGIBuffer, (void **)&dxgi_buf);
    CHECK(hr == S_OK && dxgi_buf != NULL, "QI IMFDXGIBuffer hr=0x%lx", (unsigned long)hr);

    MockResource *res = NULL;
    hr = IMFDXGIBuffer_GetResource(dxgi_buf, &kIID_ID3D12Resource, (void **)&res);
    CHECK(hr == S_OK && res != NULL && res->refs == 2, "GetResource hr=0x%lx refs=%ld",
          (unsigned long)hr, res ? res->refs : -1L);
    if (res) res_release(res);

    /* NULL and unmapped non-null pointer guards on GetResource (Finding #4) */
    void *bad_res = (void *)0xdeadbeef;
    hr = IMFDXGIBuffer_GetResource(dxgi_buf, NULL, &bad_res);
    CHECK(hr == E_POINTER && bad_res == NULL, "GetResource(NULL riid) hr=0x%lx", (unsigned long)hr);
    bad_res = (void *)0xdeadbeef;
    hr = IMFDXGIBuffer_GetResource(dxgi_buf, (REFIID)(uintptr_t)0x1000, &bad_res);
    CHECK(hr == E_POINTER && bad_res == NULL, "GetResource(unmapped riid) hr=0x%lx", (unsigned long)hr);
    hr = IMFDXGIBuffer_GetResource(dxgi_buf, &kIID_ID3D12Resource, (void **)(uintptr_t)0x1000);
    CHECK(hr == E_POINTER, "GetResource(unmapped out) hr=0x%lx", (unsigned long)hr);

    UINT sub = 99;
    hr = IMFDXGIBuffer_GetSubresourceIndex(dxgi_buf, &sub);
    CHECK(hr == S_OK && sub == 0, "GetSubresourceIndex hr=0x%lx sub=%u", (unsigned long)hr, sub);

    /* SetUnknown / GetUnknown round-trip */
    hr = IMFDXGIBuffer_SetUnknown(dxgi_buf, &kCustomKey, (IUnknown *)&dev);
    CHECK(hr == S_OK, "SetUnknown hr=0x%lx", (unsigned long)hr);
    IUnknown *got_unk = NULL;
    hr = IMFDXGIBuffer_GetUnknown(dxgi_buf, &kCustomKey, &kIID_ID3D12Device, (void **)&got_unk);
    CHECK(hr == S_OK && got_unk == (IUnknown *)&dev, "GetUnknown hr=0x%lx", (unsigned long)hr);
    if (got_unk) IUnknown_Release(got_unk);
    hr = IMFDXGIBuffer_SetUnknown(dxgi_buf, &kCustomKey, NULL);
    CHECK(hr == S_OK, "SetUnknown(NULL) hr=0x%lx", (unsigned long)hr);

    DWORD max_len = 0, contig_len = 0;
    hr = IMFMediaBuffer_GetMaxLength(buf, &max_len);
    CHECK(hr == S_OK && max_len == 64u * 64u * 4u, "GetMaxLength hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)max_len);
    hr = IMF2DBuffer2_GetContiguousLength(buf2d, &contig_len);
    CHECK(hr == S_OK && contig_len == 64u * 64u * 4u, "GetContiguousLength hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)contig_len);

    /* Lock / Lock2D must invoke only ID3D12Resource slots (GetDesc/GetHeapProperties/GetDevice) without hitting D3D11/unused poison slots */
    BYTE *ptr = NULL;
    LONG pitch = 0;
    hr = IMFMediaBuffer_Lock(buf, &ptr, NULL, NULL);
    CHECK(hr == E_NOTIMPL, "Lock(D3D12) expected E_NOTIMPL got 0x%lx", (unsigned long)hr);
    hr = IMF2DBuffer2_Lock2D(buf2d, &ptr, &pitch);
    CHECK(hr == E_NOTIMPL, "Lock2D(D3D12) expected E_NOTIMPL got 0x%lx", (unsigned long)hr);
    CHECK(g_poison_hits == 0, "D3D11/unused vtable poison hit %ld times!", (long)g_poison_hits);

    IMFDXGIBuffer_Release(dxgi_buf);
    IMF2DBuffer2_Release(buf2d);
    IMFMediaBuffer_Release(buf);
    IMFSample_Release(sample);
    CHECK(wait_free_count(alloc_cb, 1) == 1, "free count after releasing initial sample");

    /* 5. Cold on-demand allocation, RT flags (0x84), failed cold AllocateSample preserving cold_, and off-lock Release (Findings #2 & #3) */
    IMFMediaType_SetUINT32(mt, &kMF_MT_D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET, 1);
    dev.create_count = 0;
    /* Re-init releases the previous sample off-lock: verify cross-thread GetFreeSampleCount inside Release! */
    InterlockedExchange(&g_probe_on_release, 1);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc, 1, 3, NULL, mt);
    CHECK(hr == S_OK && dev.create_count == 1, "InitEx(RT) hr=0x%lx cnt=%d", (unsigned long)hr, dev.create_count);
    CHECK(g_probe_release_ok == 1, "cross-thread GetFreeSampleCount inside Release failed/deadlocked");
    CHECK(dev.last_desc.Flags == 0x1u && dev.last_heap_flags == 0x84u,
          "RT flags=0x%x heap_flags=0x%x", dev.last_desc.Flags, dev.last_heap_flags);

    IMFSample *s1 = NULL, *s2 = NULL, *s3 = NULL, *s4 = NULL;
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s1);
    CHECK(hr == S_OK && dev.create_count == 1, "Alloc #1 (warm) hr=0x%lx cnt=%d", (unsigned long)hr, dev.create_count);

    /* Fail cold allocation once -> must preserve cold_ so retry succeeds! */
    dev.fail_create = TRUE;
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s2);
    CHECK(hr == E_OUTOFMEMORY && s2 == NULL, "failed cold Alloc #2 expected OOM got 0x%lx", (unsigned long)hr);
    dev.fail_create = FALSE;

    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s2);
    CHECK(hr == S_OK && s2 != NULL, "retry cold Alloc #2 hr=0x%lx", (unsigned long)hr);
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s3);
    CHECK(hr == S_OK && s3 != NULL, "cold Alloc #3 hr=0x%lx", (unsigned long)hr);
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s4);
    CHECK(hr == (HRESULT)0xC00D4A3E && s4 == NULL, "Alloc #4 expected EMPTY got 0x%lx", (unsigned long)hr);

    int cnt_before_recycle = dev.create_count;
    IMFSample_Release(s1);
    CHECK(wait_free_count(alloc_cb, 1) == 1, "free count after releasing s1");
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s4);
    CHECK(hr == S_OK && s4 == s1 && dev.create_count == cnt_before_recycle,
          "Alloc recycled hr=0x%lx cnt=%d/%d", (unsigned long)hr, dev.create_count, cnt_before_recycle);
    IMFSample_Release(s4);
    IMFSample_Release(s2);
    IMFSample_Release(s3);
    CHECK(wait_free_count(alloc_cb, 3) == 3, "free count after releasing all 3 samples");

    /* Explicit MF_SA_D3D12_HEAP_TYPE / MF_SA_D3D12_HEAP_FLAGS override */
    IMFAttributes *attrs = NULL;
    hr = MFCreateAttributes(&attrs, 2);
    CHECK(hr == S_OK, "MFCreateAttributes hr=0x%lx", (unsigned long)hr);
    IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D12_HEAP_TYPE, 2 /* UPLOAD */);
    IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D12_HEAP_FLAGS, 0x1 /* SHARED */);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc, 1, 1, attrs, mt);
    CHECK(hr == S_OK && dev.last_hp.Type == 2 && dev.last_heap_flags == 0x1u,
          "Attr override hr=0x%lx type=%u flags=0x%x", (unsigned long)hr, dev.last_hp.Type, dev.last_heap_flags);
    IMFAttributes_Release(attrs);

    /* 6. D3D12 -> SetDirectXManager(NULL) (system memory 2D buffer) -> D3D12 re-init (Finding #6e) */
    hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc, NULL);
    CHECK(hr == S_OK && g_live_resources == 0, "SetDirectXManager(NULL) hr=0x%lx live=%ld",
          (unsigned long)hr, (long)g_live_resources);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 1, mt);
    CHECK(hr == S_OK, "Init CPU fallback after SetDirectXManager(NULL) hr=0x%lx", (unsigned long)hr);
    IMFSample *cpu_s = NULL;
    hr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &cpu_s);
    CHECK(hr == S_OK && cpu_s != NULL, "AllocateSample CPU hr=0x%lx", (unsigned long)hr);
    IMFMediaBuffer *cpu_b = NULL;
    hr = IMFSample_GetBufferByIndex(cpu_s, 0, &cpu_b);
    CHECK(hr == S_OK && cpu_b != NULL, "CPU GetBufferByIndex hr=0x%lx", (unsigned long)hr);
    void *no_dxgi = NULL;
    hr = IMFMediaBuffer_QueryInterface(cpu_b, &kIID_IMFDXGIBuffer, &no_dxgi);
    CHECK(hr == E_NOINTERFACE && no_dxgi == NULL, "CPU buffer should not expose IMFDXGIBuffer hr=0x%lx", (unsigned long)hr);
    IMFMediaBuffer_Release(cpu_b);
    IMFSample_Release(cpu_s);
    CHECK(wait_free_count(alloc_cb, 1) == 1, "CPU sample recycled");
    hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc, (IUnknown *)mgr);
    CHECK(hr == S_OK, "re-attach D3D12 manager hr=0x%lx", (unsigned long)hr);
    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 1, mt);
    CHECK(hr == S_OK && g_live_resources == 1, "re-init D3D12 hr=0x%lx live=%ld", (unsigned long)hr, (long)g_live_resources);

    /* 7. Short-vtable ID3D12Device (<28 slots) and short-vtable ID3D12Resource (<3 slots) (Finding #1) */
    {
        /* Place 3-slot vtable at end of a committed page followed by PAGE_NOACCESS guard page */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            void **short_dev_vtbl = (void **)(pages + 4096 - 3 * sizeof(void *));
            short_dev_vtbl[0] = (void *)dev_qi;
            short_dev_vtbl[1] = (void *)dev_addref;
            short_dev_vtbl[2] = (void *)dev_release;

            MockDevice short_dev;
            memset(&short_dev, 0, sizeof(short_dev));
            short_dev.lpVtbl = short_dev_vtbl;
            short_dev.refs = 1;

            UINT tok2 = 0;
            IMFDXGIDeviceManager *mgr2 = NULL;
            hr = pCreateMgr(&tok2, &mgr2);
            CHECK(hr == S_OK, "create mgr2 hr=0x%lx", (unsigned long)hr);
            hr = IMFDXGIDeviceManager_ResetDevice(mgr2, (IUnknown *)&short_dev, tok2);
            CHECK(hr == S_OK, "ResetDevice(short_dev) hr=0x%lx", (unsigned long)hr);

            IMFVideoSampleAllocatorEx *alloc2 = NULL;
            hr = pCreateAlloc(&kIID_IMFVideoSampleAllocatorEx, (void **)&alloc2);
            CHECK(hr == S_OK, "create alloc2 hr=0x%lx", (unsigned long)hr);
            hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc2, (IUnknown *)mgr2);
            CHECK(hr == S_OK, "alloc2 SetDirectXManager hr=0x%lx", (unsigned long)hr);
            hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc2, 1, mt);
            CHECK(hr == E_INVALIDARG, "short-vtable ID3D12Device expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
            /* Detach and release mgr2 while short_dev_vtbl is still intact */
            hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc2, (IUnknown *)mgr);
            CHECK(hr == S_OK, "alloc2 SetDirectXManager(mgr) hr=0x%lx", (unsigned long)hr);
            IMFDXGIDeviceManager_Release(mgr2);
            CHECK(short_dev.refs == 1, "short_dev refs=%ld", (long)short_dev.refs);

            /* Short-vtable ID3D12Resource (only 2 slots readable before guard page) */
            void **short_res_vtbl = (void **)(pages + 4096 - 2 * sizeof(void *));
            short_res_vtbl[0] = (void *)res_qi;
            short_res_vtbl[1] = (void *)res_addref;
            MockResource short_res;
            memset(&short_res, 0, sizeof(short_res));
            short_res.lpVtbl = short_res_vtbl;
            short_res.refs = 1;

            dev.bad_res_override = &short_res;
            hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc2, 1, mt);
            CHECK(hr == E_NOINTERFACE, "short-vtable ID3D12Resource expected E_NOINTERFACE got 0x%lx", (unsigned long)hr);
            dev.bad_res_override = NULL;

            /* Custom IMFDXGIDeviceManager returning S_OK with NULL *device (Finding #5) */
            NullDevMgr nm;
            memset(&nm, 0, sizeof(nm));
            nm.lpVtbl = g_nm_vtbl;
            nm.refs = 1;
            hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc2, (IUnknown *)&nm);
            CHECK(hr == S_OK, "alloc2 SetDirectXManager(NullDevMgr) hr=0x%lx", (unsigned long)hr);
            hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc2, 1, mt);
            CHECK(hr == E_NOINTERFACE, "NullDevMgr expected E_NOINTERFACE got 0x%lx", (unsigned long)hr);
            CHECK(nm.opens == 1 && nm.locks == 1 && nm.unlocks == 1 && nm.closes == 1,
                  "NullDevMgr open=%ld lock=%ld unlock=%ld close=%ld",
                  (long)nm.opens, (long)nm.locks, (long)nm.unlocks, (long)nm.closes);

            IMFVideoSampleAllocatorEx_Release(alloc2);
            CHECK(nm.refs == 1, "NullDevMgr refs=%ld", (long)nm.refs);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc);

    IMFMediaType_Release(mt);
    IMFVideoSampleAllocatorCallback_Release(alloc_cb);
    IMFVideoSampleAllocatorEx_Release(alloc);
    IMFDXGIDeviceManager_Release(mgr);
    MFShutdown();
    CHECK(g_live_resources == 0, "live resources after Uninitialize+MFShutdown=%ld", (long)g_live_resources);
    CHECK(dev.refs == 1, "mock device refs=%ld expected 1", (long)dev.refs);
    FreeLibrary(mfplat);

    printf("TEST_WAVE_CG_MFPLAT_1439 %s (%d passed, %d failed)\n", g_fail == 0 ? "OK" : "FAIL", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
