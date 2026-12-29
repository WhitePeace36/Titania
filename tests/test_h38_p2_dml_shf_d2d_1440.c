/*
 * Regression test for Bug Hunt 37+38 P2 DirectML + ShellFileOp + D2D1Clip + AmdGpu + ComDlgExtra batch:
 *   1. src/directml.cpp (H37-UNIFY-10 + H38-PU-07):
 *      - StackGuid stack-resident REFIID in DMLCreateDevice / DMLCreateDevice1 / DMLCreateDeviceFromD3D12CommandQueue
 *      - QueryInterface / PrivateData / GetBindingProperties / CheckFeatureSupport / BindingTable (0-spill WINAPI + RW->RO probes)
 *   2. src/shell_fileop.cpp (H37-UNIFY-06 + H38-UI-09):
 *      - GetDiskFreeSpaceW multi-outparam & RW->RO page-straddling no-partial-clobber
 *      - SHFileOperationW/A RW->RO page-straddling no-partial-clobber
 *      - --trash-delete mode for mkdirs_host symlink/EEXIST-on-file hardening (driven by run_tests.sh)
 *   3. src/d2d1_clip.cpp (H38-GFX-11):
 *      - SmallBuf SBO fast path (<=32 edges) AND heap fallback path (>64 edges) across CombineWithGeometry,
 *        CompareWithGeometry, Outline, and Tessellate with exact area/relation checks
 *   4. src/comdlg_extra.cpp (H37-SC-07):
 *      - LoadAlterBitmap with width > 16384 (20000x1 1bpp DIB via UpdateResourceW) succeeds & swaps palette color;
 *        overflowing dimensions rejected cleanly with NULL
 *   5. src/amd_gpu.cpp (H37-CIO-05):
 *      - --vk-probe mode for vk_yes_file O_NONBLOCK|O_NOFOLLOW + S_ISREG FIFO non-hang check (driven by run_tests.sh)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ==================================================================
 *  1. DirectML (H37-UNIFY-10 + H38-PU-07)
 * ================================================================== */

static const GUID kIID_IUnknown_dml = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const GUID kIID_IDMLObject = { 0xc8263aac, 0x9e0c, 0x4a2d, { 0x9b,0x8e,0x00,0x75,0x21,0xa3,0x31,0x7c } };
static const GUID kIID_IDMLDevice = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9,0x8c,0xae,0x5e,0x7c,0x2a,0x57,0x3f } };
static const GUID kIID_IDMLDevice1 = { 0xa0884f9a, 0xd2be, 0x4355, { 0xaa,0x5d,0x59,0x01,0x28,0x1a,0xd1,0xd2 } };
static const GUID kIID_IDMLDebugDevice = { 0x7d6f3ac9, 0x394a, 0x4ac3, { 0x92,0xa7,0x39,0x0c,0xc5,0x7a,0x82,0x17 } };
static const GUID kIID_IDMLOperator = { 0x26caae7a, 0x3081, 0x4633, { 0x95,0x81,0x22,0x6f,0xbe,0x57,0x69,0x4d } };
static const GUID kIID_IDMLCompiledOperator = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92,0xd8,0xda,0x3a,0x65,0x0a,0xfe,0xa4 } };
static const GUID kIID_IDMLOperatorInitializer = { 0x427c1113, 0x435c, 0x469c, { 0x86,0x76,0x4d,0x5d,0xd0,0x72,0xf8,0x13 } };
static const GUID kIID_IDMLBindingTable = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab,0x00,0x11,0x68,0xf2,0xfc,0x3c,0xfc } };
static const GUID kIID_IDMLCommandRecorder = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf,0xf4,0x5d,0x2b,0xa1,0x0f,0xb4,0x53 } };
static const GUID kIID_Bogus = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };
static const GUID kGUID_PrivData = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };
static const GUID kGUID_PrivIface = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x02 } };

static int is_stack_ptr(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t b = (uintptr_t)p;
    uintptr_t diff = (a > b) ? (a - b) : (b - a);
    return diff < (256u * 1024u);
}

typedef struct MockD12Dev MockD12Dev;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
} MockUnkVtbl;

struct MockD12Dev {
    const MockUnkVtbl *vtbl;
    LONG refs;
    int qi_calls;
    int qi_on_stack;
};

static HRESULT WINAPI mock_d12_qi(void *self, const GUID *riid, void **ppv)
{
    MockD12Dev *d = (MockD12Dev *)self;
    d->qi_calls++;
    if (riid && is_stack_ptr(riid)) d->qi_on_stack++;
    if (!ppv || !riid) return E_POINTER;
    if (memcmp(riid, &kIID_ID3D12Device, sizeof(GUID)) == 0 ||
        memcmp(riid, &kIID_IUnknown_dml, sizeof(GUID)) == 0) {
        InterlockedIncrement(&d->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d12_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD12Dev *)self)->refs); }
static ULONG WINAPI mock_d12_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD12Dev *)self)->refs); }
static const MockUnkVtbl g_mock_d12_vtbl = { mock_d12_qi, mock_d12_addref, mock_d12_release };

typedef struct MockD12Queue MockD12Queue;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
    void   *(WINAPI *slot3)(void *);
    void   *(WINAPI *slot4)(void *);
    void   *(WINAPI *slot5)(void *);
    void   *(WINAPI *slot6)(void *);
    HRESULT (WINAPI *GetDevice)(void *self, const GUID *riid, void **ppv);
} MockQueueVtbl;

struct MockD12Queue {
    const MockQueueVtbl *vtbl;
    MockD12Dev *dev;
    LONG refs;
    int getdev_calls;
    int getdev_on_stack;
};

static HRESULT WINAPI mock_q_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_q_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD12Queue *)self)->refs); }
static ULONG WINAPI mock_q_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD12Queue *)self)->refs); }
static void *WINAPI mock_q_dummy(void *self) { (void)self; return NULL; }
static HRESULT WINAPI mock_q_getdev(void *self, const GUID *riid, void **ppv)
{
    MockD12Queue *q = (MockD12Queue *)self;
    q->getdev_calls++;
    if (riid && is_stack_ptr(riid)) q->getdev_on_stack++;
    if (!ppv || !riid) return E_POINTER;
    if (memcmp(riid, &kIID_ID3D12Device, sizeof(GUID)) == 0) {
        InterlockedIncrement(&q->dev->refs);
        *ppv = q->dev;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static const MockQueueVtbl g_mock_q_vtbl = {
    mock_q_qi, mock_q_addref, mock_q_release,
    mock_q_dummy, mock_q_dummy, mock_q_dummy, mock_q_dummy,
    mock_q_getdev
};

typedef struct {
    UINT32 DataType;
    UINT32 Flags;
    UINT32 DimensionCount;
    const UINT32 *Sizes;
    const UINT32 *Strides;
    UINT64 TotalTensorSizeInBytes;
    UINT32 GuaranteedBaseOffsetAlignment;
} DmlBufTensorDesc;

typedef struct {
    UINT32 Type;
    const void *Desc;
} DmlTensorDesc;

typedef struct {
    UINT32 Type;
    const void *Desc;
} DmlOpDesc;

typedef struct {
    const DmlTensorDesc *InputTensor;
    const DmlTensorDesc *OutputTensor;
    const void *ScaleBias;
} DmlIdOpDesc;

typedef struct {
    UINT32 RequiredDescriptorCount;
    UINT64 TemporaryResourceSize;
    UINT64 PersistentResourceSize;
} DmlBindingProps;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DmlOpDesc *, const GUID *, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, UINT32, const GUID *, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, UINT32, void *const *, const GUID *, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, const GUID *, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const void *, const GUID *, void **);
} DmlDeviceVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    DmlBindingProps *(WINAPI *GetBindingProperties)(void *, DmlBindingProps *);
} DmlDispatchableVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *BindInputs)(void *, UINT32, const void *);
    void    (WINAPI *BindOutputs)(void *, UINT32, const void *);
    void    (WINAPI *BindTemporaryResource)(void *, const void *);
    void    (WINAPI *BindPersistentResource)(void *, const void *);
    HRESULT (WINAPI *Reset)(void *, const void *);
} DmlBindingTableVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetMuteDebugOutput)(void *, BOOL);
} DmlDebugVtbl;

typedef HRESULT (WINAPI *pfn_DMLCreateDevice)(void *, UINT32, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_DMLCreateDevice1)(void *, UINT32, UINT32, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_DMLCreateDeviceFromCQ)(void *, UINT32, const GUID *, void **);

static void test_directml(BYTE *rw_page, BYTE *ro_page)
{
    HMODULE mod = LoadLibraryA("DirectML.dll");
    CHECK(mod != NULL, "LoadLibraryA(DirectML.dll)");
    if (!mod) return;

    pfn_DMLCreateDevice fn_dev = (pfn_DMLCreateDevice)(void *)GetProcAddress(mod, "DMLCreateDevice");
    pfn_DMLCreateDevice1 fn_dev1 = (pfn_DMLCreateDevice1)(void *)GetProcAddress(mod, "DMLCreateDevice1");
    pfn_DMLCreateDeviceFromCQ fn_cq = (pfn_DMLCreateDeviceFromCQ)(void *)GetProcAddress(mod, "DMLCreateDeviceFromD3D12CommandQueue");
    CHECK(fn_dev && fn_dev1 && fn_cq, "DirectML exports resolved");
    if (!fn_dev || !fn_dev1 || !fn_cq) return;

    MockD12Dev d12 = { &g_mock_d12_vtbl, 1, 0, 0 };
    void *dev = NULL;
    HRESULT hr = fn_dev(&d12, 1 /* DEBUG */, &kIID_IDMLDevice1, &dev);
    CHECK(hr == S_OK && dev != NULL, "DMLCreateDevice hr=0x%08lx", (unsigned long)hr);
    CHECK(d12.qi_calls == 1 && d12.qi_on_stack == 1,
          "DMLCreateDevice StackGuid stack-resident (calls=%d on_stack=%d)", d12.qi_calls, d12.qi_on_stack);

    void *dev1 = NULL;
    hr = fn_dev1(&d12, 0, 0x1000u, &kIID_IDMLDevice, &dev1);
    CHECK(hr == S_OK && dev1 != NULL, "DMLCreateDevice1 hr=0x%08lx", (unsigned long)hr);
    CHECK(d12.qi_calls == 2 && d12.qi_on_stack == 2,
          "DMLCreateDevice1 StackGuid stack-resident (calls=%d on_stack=%d)", d12.qi_calls, d12.qi_on_stack);
    if (dev1) (*(const DmlDeviceVtbl **)dev1)->Release(dev1);

    void *dev_bad = (void *)(uintptr_t)0x1234;
    hr = fn_dev1(&d12, 0, 0xFFFFu, &kIID_IDMLDevice, &dev_bad);
    CHECK(hr == (HRESULT)0x887A0004u && dev_bad == NULL, "DMLCreateDevice1 unsupported FL hr=0x%08lx", (unsigned long)hr);

    MockD12Queue cq = { &g_mock_q_vtbl, &d12, 1, 0, 0 };
    void *dev_cq = NULL;
    hr = fn_cq(&cq, 0, &kIID_IDMLDevice, &dev_cq);
    CHECK(hr == S_OK && dev_cq != NULL, "DMLCreateDeviceFromD3D12CommandQueue hr=0x%08lx", (unsigned long)hr);
    CHECK(cq.getdev_calls == 1 && cq.getdev_on_stack == 1 && d12.qi_on_stack == 3,
          "DMLCreateDeviceFromCQ StackGuid stack-resident (q=%d/%d d=%d)",
          cq.getdev_calls, cq.getdev_on_stack, d12.qi_on_stack);
    if (dev_cq) (*(const DmlDeviceVtbl **)dev_cq)->Release(dev_cq);

    if (!dev) return;
    const DmlDeviceVtbl *dv = *(const DmlDeviceVtbl **)dev;

    /* QI probes: valid, unknown, NULL, RO, and RW->RO straddling (no partial clobber) */
    void *dbg = NULL;
    hr = dv->QueryInterface(dev, &kIID_IDMLDebugDevice, &dbg);
    CHECK(hr == S_OK && dbg != NULL, "DmlDevice QI(IDMLDebugDevice) hr=0x%08lx", (unsigned long)hr);
    if (dbg) {
        const DmlDebugVtbl *dbgv = *(const DmlDebugVtbl **)dbg;
        dbgv->SetMuteDebugOutput(dbg, TRUE);
        void *back = NULL;
        hr = dbgv->QueryInterface(dbg, &kIID_IDMLDevice, &back);
        CHECK(hr == S_OK && back != NULL, "DmlDebugTearoff QI(IDMLDevice) hr=0x%08lx", (unsigned long)hr);
        if (back) (*(const DmlDeviceVtbl **)back)->Release(back);
        CHECK(dbgv->QueryInterface(dbg, &kIID_IDMLDebugDevice, (void **)ro_page) == E_POINTER,
              "DmlDebugTearoff QI RO out -> E_POINTER");
        dbgv->Release(dbg);
    }

    rw_page[4094] = 0x5Au;
    rw_page[4095] = 0xA5u;
    void **straddle_ppv = (void **)(rw_page + 4094);
    hr = dv->QueryInterface(dev, &kIID_IDMLDevice, straddle_ppv);
    CHECK(hr == E_POINTER && rw_page[4094] == 0x5Au && rw_page[4095] == 0xA5u,
          "DmlDevice QI straddling RW->RO hr=0x%08lx bytes=%02x,%02x",
          (unsigned long)hr, rw_page[4094], rw_page[4095]);
    CHECK(dv->QueryInterface(dev, NULL, &dbg) == E_POINTER, "DmlDevice QI NULL riid -> E_POINTER");
    CHECK(dv->QueryInterface(dev, &kIID_Bogus, &dbg) == E_NOINTERFACE && dbg == NULL,
          "DmlDevice QI bogus -> E_NOINTERFACE");

    /* PrivateDataStore: bytes, interface refcount, SetName */
    const uint32_t payload = 0xCAFEBABEu;
    CHECK(dv->SetPrivateData(dev, &kGUID_PrivData, sizeof(payload), &payload) == S_OK, "SetPrivateData");
    uint32_t got = 0; UINT32 got_sz = sizeof(got);
    CHECK(dv->GetPrivateData(dev, &kGUID_PrivData, &got_sz, &got) == S_OK && got == payload && got_sz == 4,
          "GetPrivateData round-trip");
    CHECK(dv->SetName(dev, L"TestDmlDevice") == S_OK, "SetName");

    MockD12Dev priv_obj = { &g_mock_d12_vtbl, 1, 0, 0 };
    CHECK(dv->SetPrivateDataInterface(dev, &kGUID_PrivIface, &priv_obj) == S_OK && priv_obj.refs == 2,
          "SetPrivateDataInterface retains (refs=%ld)", (long)priv_obj.refs);
    void *got_if = NULL; UINT32 if_sz = (UINT32)sizeof(got_if);
    CHECK(dv->GetPrivateData(dev, &kGUID_PrivIface, &if_sz, &got_if) == S_OK && got_if == &priv_obj && priv_obj.refs == 3,
          "GetPrivateData(iface) addrefs (refs=%ld)", (long)priv_obj.refs);
    if (got_if) mock_d12_release(got_if);
    CHECK(dv->SetPrivateDataInterface(dev, &kGUID_PrivIface, NULL) == S_OK && priv_obj.refs == 1,
          "SetPrivateDataInterface(NULL) clears (refs=%ld)", (long)priv_obj.refs);

    /* CheckFeatureSupport: valid + RO rejection */
    UINT32 q_dt = 1 /* FLOAT32 */; BOOL sup = FALSE;
    CHECK(dv->CheckFeatureSupport(dev, 0, sizeof(q_dt), &q_dt, sizeof(sup), &sup) == S_OK && sup == TRUE,
          "CheckFeatureSupport(FLOAT32)");
    CHECK(dv->CheckFeatureSupport(dev, 0, sizeof(q_dt), &q_dt, sizeof(sup), ro_page) == E_INVALIDARG,
          "CheckFeatureSupport(RO out)");

    /* CreateOperator + CompileOperator + Initializer + BindingTable + CommandRecorder */
    UINT32 sizes[4] = { 1, 1, 1, 4 };
    DmlBufTensorDesc bt_desc = { 1 /* FLOAT32 */, 0, 4, sizes, NULL, 16, 0 };
    DmlTensorDesc td = { 1 /* BUFFER */, &bt_desc };
    DmlIdOpDesc id_desc = { &td, &td, NULL };
    DmlOpDesc op_desc = { 1 /* IDENTITY */, &id_desc };

    void *op = NULL, *co = NULL, *init = NULL, *bt = NULL, *rec = NULL;
    CHECK(dv->CreateOperator(dev, &op_desc, &kIID_IDMLOperator, &op) == S_OK && op, "CreateOperator");
    if (op) {
        CHECK(dv->CompileOperator(dev, op, 0, &kIID_IDMLCompiledOperator, &co) == S_OK && co, "CompileOperator");
        (*(const DmlDispatchableVtbl **)op)->Release(op);
    }
    if (co) {
        const DmlDispatchableVtbl *cov = *(const DmlDispatchableVtbl **)co;
        void *qi_p = NULL;
        CHECK(cov->QueryInterface(co, &kIID_IDMLCompiledOperator, &qi_p) == S_OK && qi_p == co, "LiveCom::qi(CompiledOp)");
        if (qi_p) cov->Release(qi_p);
        CHECK(cov->QueryInterface(co, &kIID_IDMLCompiledOperator, (void **)ro_page) == E_POINTER, "LiveCom::qi RO out");
        DmlBindingProps bp = { 0, 99, 99 };
        DmlBindingProps *ret = cov->GetBindingProperties(co, &bp);
        CHECK(ret == &bp && bp.RequiredDescriptorCount >= 3 && bp.TemporaryResourceSize == 0,
              "CompiledOp::GetBindingProperties (req=%u)", bp.RequiredDescriptorCount);
        CHECK(cov->GetBindingProperties(co, (DmlBindingProps *)ro_page) == (DmlBindingProps *)ro_page,
              "CompiledOp::GetBindingProperties(RO) safe");

        CHECK(dv->CreateOperatorInitializer(dev, 1, &co, &kIID_IDMLOperatorInitializer, &init) == S_OK && init,
              "CreateOperatorInitializer");
        if (init) {
            const DmlDispatchableVtbl *iv = *(const DmlDispatchableVtbl **)init;
            DmlBindingProps ibp = { 0, 99, 99 };
            CHECK(iv->GetBindingProperties(init, &ibp) == &ibp && ibp.RequiredDescriptorCount == 2,
                  "Initializer::GetBindingProperties (req=%u)", ibp.RequiredDescriptorCount);
            iv->Release(init);
        }
        cov->Release(co);
    }
    CHECK(dv->CreateBindingTable(dev, NULL, &kIID_IDMLBindingTable, &bt) == S_OK && bt, "CreateBindingTable");
    if (bt) {
        const DmlBindingTableVtbl *btv = *(const DmlBindingTableVtbl **)bt;
        btv->BindInputs(bt, 0, NULL);
        btv->BindOutputs(bt, 0, NULL);
        btv->BindTemporaryResource(bt, NULL);
        btv->BindPersistentResource(bt, NULL);
        btv->Release(bt);
    }
    CHECK(dv->CreateCommandRecorder(dev, &kIID_IDMLCommandRecorder, &rec) == S_OK && rec, "CreateCommandRecorder");
    if (rec) (*(const DmlDispatchableVtbl **)rec)->Release(rec);

    dv->Release(dev);
    CHECK(d12.refs == 1, "MockD12Dev refs back to 1 (got %ld)", (long)d12.refs);
}

/* ==================================================================
 *  2. shell_fileop (H38-UI-09 + H37-UNIFY-06)
 * ================================================================== */

static void test_shell_fileop(BYTE *rw_page, BYTE *ro_page)
{
    /* H38-UI-09a: GetDiskFreeSpaceW straddling RW->RO on bps must NOT clobber spc or leading bytes of bps */
    DWORD *spc = (DWORD *)(rw_page + 64);
    DWORD *free_cl = (DWORD *)(rw_page + 68);
    DWORD *tot_cl = (DWORD *)(rw_page + 72);
    *spc = 0xA5A5A5A5u;
    *free_cl = 0x11223344u;
    *tot_cl = 0x55667788u;
    rw_page[4094] = 0x5Au;
    rw_page[4095] = 0x3Cu;
    DWORD *straddle_bps = (DWORD *)(rw_page + 4094);

    SetLastError(0);
    BOOL ok = GetDiskFreeSpaceW(L"C:\\", spc, straddle_bps, free_cl, tot_cl);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetDiskFreeSpaceW straddle bps: ok=%d gle=%lu", (int)ok, (unsigned long)gle);
    CHECK(*spc == 0xA5A5A5A5u && rw_page[4094] == 0x5Au && rw_page[4095] == 0x3Cu &&
          *free_cl == 0x11223344u && *tot_cl == 0x55667788u,
          "GetDiskFreeSpaceW no partial clobber (spc=%08lx bytes=%02x,%02x)",
          (unsigned long)*spc, rw_page[4094], rw_page[4095]);

    /* H38-UI-09b: total_clusters in RO while spc/bps/free in RW must NOT clobber earlier out-params */
    DWORD *bps = (DWORD *)(rw_page + 76);
    *spc = 0x11111111u; *bps = 0x22222222u; *free_cl = 0x33333333u;
    SetLastError(0);
    ok = GetDiskFreeSpaceW(L"C:\\", spc, bps, free_cl, (DWORD *)ro_page);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetDiskFreeSpaceW RO tot_cl: ok=%d gle=%lu", (int)ok, (unsigned long)gle);
    CHECK(*spc == 0x11111111u && *bps == 0x22222222u && *free_cl == 0x33333333u,
          "GetDiskFreeSpaceW earlier out-params untouched");

    /* Valid GetDiskFreeSpaceW works */
    DWORD v_spc = 0, v_bps = 0, v_fc = 0, v_tc = 0;
    CHECK(GetDiskFreeSpaceW(L"C:\\", &v_spc, &v_bps, &v_fc, &v_tc) && v_spc == 8 && v_bps == 512,
          "GetDiskFreeSpaceW(C:\\) valid (spc=%lu bps=%lu)", (unsigned long)v_spc, (unsigned long)v_bps);

    /* SHFileOperationW/A straddling RW->RO struct */
    memset(rw_page + 4080, 0xCC, 16);
    SHFILEOPSTRUCTW *bad_w = (SHFILEOPSTRUCTW *)(rw_page + 4096 - 16);
    int rc = SHFileOperationW(bad_w);
    CHECK(rc == ERROR_INVALID_PARAMETER && rw_page[4080] == 0xCC && rw_page[4095] == 0xCC,
          "SHFileOperationW straddle RW->RO rc=%d", rc);
    SHFILEOPSTRUCTA *bad_a = (SHFILEOPSTRUCTA *)(rw_page + 4096 - 16);
    rc = SHFileOperationA(bad_a);
    CHECK(rc == ERROR_INVALID_PARAMETER && rw_page[4080] == 0xCC && rw_page[4095] == 0xCC,
          "SHFileOperationA straddle RW->RO rc=%d", rc);

    /* Uninitialized garbage hNameMappings + FOF_WANTMAPPINGHANDLE + early invalid wFunc must never deref/free garbage */
    SHFILEOPSTRUCTA bad_map;
    memset(&bad_map, 0, sizeof(bad_map));
    bad_map.wFunc = 99;
    bad_map.pFrom = "nonexistent\0";
    bad_map.fFlags = FOF_WANTMAPPINGHANDLE | FOF_NOERRORUI | FOF_SILENT;
    bad_map.hNameMappings = (void *)(uintptr_t)0xdeadbeefu;
    rc = SHFileOperationA(&bad_map);
    CHECK(rc == ERROR_INVALID_PARAMETER && bad_map.hNameMappings == NULL,
          "SHFileOperationA invalid wFunc + garbage hNameMappings rc=%d", rc);
}

/* ==================================================================
 *  3. d2d1_clip (H38-GFX-11: SmallBuf SBO + heap fallback + OOM safety)
 * ================================================================== */

typedef struct { float x, y; } D2D_PT;
typedef struct { D2D_PT p1, p2, p3; } D2D_TRI;
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT;

static const GUID kIID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };

typedef struct D2D1SinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetFillMode)(void *, UINT32);
    void    (WINAPI *SetSegmentFlags)(void *, UINT32);
    void    (WINAPI *BeginFigure)(void *, D2D_PT, UINT32);
    void    (WINAPI *AddLines)(void *, const D2D_PT *, UINT32);
    void    (WINAPI *AddBeziers)(void *, const void *, UINT32);
    void    (WINAPI *EndFigure)(void *, UINT32);
    HRESULT (WINAPI *Close)(void *);
} D2D1SinkVtbl;

typedef struct D2D1GeomVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *GetFactory)(void *, void **);
    HRESULT (WINAPI *GetBounds)(void *, const D2D_MAT *, void *);
    HRESULT (WINAPI *GetWidenedBounds)(void *, float, void *, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *StrokeContainsPoint)(void *, D2D_PT, float, void *, const D2D_MAT *, float, BOOL *);
    HRESULT (WINAPI *FillContainsPoint)(void *, D2D_PT, const D2D_MAT *, float, BOOL *);
    HRESULT (WINAPI *CompareWithGeometry)(void *, void *, const D2D_MAT *, float, UINT32 *);
    HRESULT (WINAPI *Simplify)(void *, UINT32, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *Tessellate)(void *, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *CombineWithGeometry)(void *, void *, UINT32, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *Outline)(void *, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *ComputeArea)(void *, const D2D_MAT *, float, float *);
} D2D1GeomVtbl;

typedef struct D2D1PathGeomVtbl {
    D2D1GeomVtbl base;
    HRESULT (WINAPI *ComputeLength)(void *, const D2D_MAT *, float, float *);
    HRESULT (WINAPI *ComputePointAtLength)(void *, float, const D2D_MAT *, float, D2D_PT *, D2D_PT *);
    HRESULT (WINAPI *Widen)(void *, float, void *, const D2D_MAT *, float, void *);
    HRESULT (WINAPI *Open)(void *, void **);
} D2D1PathGeomVtbl;

typedef struct D2D1FactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ReloadSystemMetrics)(void *);
    void    (WINAPI *GetDesktopDpi)(void *, float *, float *);
    HRESULT (WINAPI *CreateRectangleGeometry)(void *, const void *, void **);
    HRESULT (WINAPI *CreateRoundedRectangleGeometry)(void *, const void *, void **);
    HRESULT (WINAPI *CreateEllipseGeometry)(void *, const void *, void **);
    HRESULT (WINAPI *CreateGeometryGroup)(void *, UINT32, void **, UINT32, void **);
    HRESULT (WINAPI *CreateTransformedGeometry)(void *, void *, const D2D_MAT *, void **);
    HRESULT (WINAPI *CreatePathGeometry)(void *, void **);
} D2D1FactoryVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *AddTriangles)(void *, const D2D_TRI *, UINT32);
    HRESULT (WINAPI *Close)(void *);
} TessSinkVtbl;

typedef struct {
    const TessSinkVtbl *vtbl;
    UINT32 tri_count;
    double area;
} TestTessSink;

static HRESULT WINAPI tess_qi(void *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI tess_ref(void *s) { (void)s; return 1; }
static void    WINAPI tess_add(void *s, const D2D_TRI *tris, UINT32 n)
{
    TestTessSink *ts = (TestTessSink *)s;
    for (UINT32 i = 0; i < n; i++) {
        double a = fabs(((double)tris[i].p2.x - tris[i].p1.x) * ((double)tris[i].p3.y - tris[i].p1.y) -
                        ((double)tris[i].p2.y - tris[i].p1.y) * ((double)tris[i].p3.x - tris[i].p1.x)) * 0.5;
        ts->area += a;
        ts->tri_count++;
    }
}
static HRESULT WINAPI tess_close(void *s) { (void)s; return S_OK; }
static const TessSinkVtbl g_tess_vtbl = { tess_qi, tess_ref, tess_ref, tess_add, tess_close };

typedef struct {
    const D2D1SinkVtbl *vtbl;
    UINT32 figures;
    UINT32 lines;
} CountSink;

static void WINAPI cs_u32(void *s, UINT32 v) { (void)s; (void)v; }
static void WINAPI cs_begin(void *s, D2D_PT p, UINT32 b) { (void)p; (void)b; ((CountSink *)s)->figures++; }
static void WINAPI cs_lines(void *s, const D2D_PT *pts, UINT32 n) { (void)pts; ((CountSink *)s)->lines += n; }
static void WINAPI cs_bez(void *s, const void *b, UINT32 n) { (void)s; (void)b; (void)n; }
static HRESULT WINAPI cs_close(void *s) { (void)s; return S_OK; }
static const D2D1SinkVtbl g_count_sink_vtbl = { tess_qi, tess_ref, tess_ref, cs_u32, cs_u32, cs_begin, cs_lines, cs_bez, cs_u32, cs_close };

static void *make_poly_geom(void *fac, const D2D_PT *pts, UINT32 n)
{
    const D2D1FactoryVtbl *fv = *(const D2D1FactoryVtbl **)fac;
    void *pg = NULL, *sink = NULL;
    if (FAILED(fv->CreatePathGeometry(fac, &pg)) || !pg) return NULL;
    const D2D1PathGeomVtbl *pv = *(const D2D1PathGeomVtbl **)pg;
    if (FAILED(pv->Open(pg, &sink)) || !sink) { pv->base.Release(pg); return NULL; }
    const D2D1SinkVtbl *sv = *(const D2D1SinkVtbl **)sink;
    sv->BeginFigure(sink, pts[0], 0 /* FILLED */);
    sv->AddLines(sink, pts + 1, n - 1);
    sv->EndFigure(sink, 1 /* CLOSED */);
    sv->Close(sink);
    sv->Release(sink);
    return pg;
}

static void test_d2d1_clip(void)
{
    HMODULE mod = LoadLibraryA("d2d1.dll");
    CHECK(mod != NULL, "LoadLibraryA(d2d1.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create_t)(UINT32, const GUID *, const void *, void **);
    pfn_create_t fn_create = (pfn_create_t)(void *)GetProcAddress(mod, "D2D1CreateFactory");
    CHECK(fn_create != NULL, "D2D1CreateFactory");
    if (!fn_create) return;

    void *fac = NULL;
    HRESULT hr = fn_create(0 /* SINGLE_THREADED */, &kIID_ID2D1Factory, NULL, &fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;
    const D2D1FactoryVtbl *fv = *(const D2D1FactoryVtbl **)fac;

    /* 1. Small SBO path (<= 32 edges): two overlapping 10x10 squares [0..10]x[0..10] and [5..15]x[0..10] */
    D2D_PT sq_a[4] = { {0,0}, {10,0}, {10,10}, {0,10} };
    D2D_PT sq_b[4] = { {5,0}, {15,0}, {15,10}, {5,10} };
    D2D_PT sq_in[4] = { {2,2}, {8,2}, {8,8}, {2,8} };
    D2D_PT sq_far[4] = { {100,100}, {110,100}, {110,110}, {100,110} };
    void *ga = make_poly_geom(fac, sq_a, 4);
    void *gb = make_poly_geom(fac, sq_b, 4);
    void *gin = make_poly_geom(fac, sq_in, 4);
    void *gfar = make_poly_geom(fac, sq_far, 4);
    CHECK(ga && gb && gin && gfar, "small PathGeometries created");
    if (ga && gb && gin && gfar) {
        const D2D1GeomVtbl *gv = *(const D2D1GeomVtbl **)ga;
        UINT32 rel = 0;
        CHECK(gv->CompareWithGeometry(ga, gb, NULL, 0.25f, &rel) == S_OK && rel == 4 /* OVERLAP */,
              "SBO Compare OVERLAP rel=%u", rel);
        CHECK(gv->CompareWithGeometry(ga, gin, NULL, 0.25f, &rel) == S_OK && rel == 3 /* CONTAINS */,
              "SBO Compare CONTAINS rel=%u", rel);
        CHECK(gv->CompareWithGeometry(gin, ga, NULL, 0.25f, &rel) == S_OK && rel == 2 /* IS_CONTAINED */,
              "SBO Compare IS_CONTAINED rel=%u", rel);
        CHECK(gv->CompareWithGeometry(ga, gfar, NULL, 0.25f, &rel) == S_OK && rel == 1 /* DISJOINT */,
              "SBO Compare DISJOINT rel=%u", rel);

        /* Combine INTERSECT (expected area 50), UNION (150), XOR (100), EXCLUDE (50) */
        const double expected_area[4] = { 150.0, 50.0, 100.0, 50.0 };
        for (UINT32 mode = 0; mode < 4; mode++) {
            void *res = NULL, *sink = NULL;
            CHECK(fv->CreatePathGeometry(fac, &res) == S_OK && res, "CreatePathGeometry combine %u", mode);
            const D2D1PathGeomVtbl *rv = *(const D2D1PathGeomVtbl **)res;
            CHECK(rv->Open(res, &sink) == S_OK && sink, "Open combine sink %u", mode);
            CHECK(gv->CombineWithGeometry(ga, gb, mode, NULL, 0.25f, sink) == S_OK, "SBO Combine mode=%u", mode);
            (*(const D2D1SinkVtbl **)sink)->Close(sink);
            (*(const D2D1SinkVtbl **)sink)->Release(sink);

            TestTessSink ts = { &g_tess_vtbl, 0, 0.0 };
            CHECK(rv->base.Tessellate(res, NULL, 0.25f, &ts) == S_OK, "SBO Tessellate mode=%u", mode);
            CHECK(ts.tri_count > 0 && fabs(ts.area - expected_area[mode]) < 0.5,
                  "SBO mode=%u area=%.2f expected=%.2f tris=%u", mode, ts.area, expected_area[mode], ts.tri_count);
            rv->base.Release(res);
        }

        /* Outline on small concave L-shape */
        D2D_PT lshape[6] = { {0,0}, {10,0}, {10,4}, {4,4}, {4,10}, {0,10} };
        void *gl = make_poly_geom(fac, lshape, 6);
        if (gl) {
            CountSink cs = { &g_count_sink_vtbl, 0, 0 };
            CHECK((*(const D2D1GeomVtbl **)gl)->Outline(gl, NULL, 0.25f, &cs) == S_OK && cs.figures == 1,
                  "SBO Outline L-shape figs=%u", cs.figures);
            TestTessSink ts = { &g_tess_vtbl, 0, 0.0 };
            CHECK((*(const D2D1GeomVtbl **)gl)->Tessellate(gl, NULL, 0.25f, &ts) == S_OK &&
                  fabs(ts.area - 64.0) < 0.5,
                  "SBO Tessellate L-shape area=%.2f (expected 64)", ts.area);
            (*(const D2D1GeomVtbl **)gl)->Release(gl);
        }
    }
    if (ga) (*(const D2D1GeomVtbl **)ga)->Release(ga);
    if (gb) (*(const D2D1GeomVtbl **)gb)->Release(gb);
    if (gin) (*(const D2D1GeomVtbl **)gin)->Release(gin);
    if (gfar) (*(const D2D1GeomVtbl **)gfar)->Release(gfar);

    /* 2. Large heap-fallback path (> 64 edges): two 80-vertex star polygons (160 edges total -> triggers SmallBuf heap + std::set sweep) */
    D2D_PT star_a[80], star_b[80];
    for (int i = 0; i < 80; i++) {
        double ang = (double)i * (6.283185307179586 / 80.0);
        double rad = (i & 1) ? 40.0 : 20.0;
        star_a[i].x = (float)(50.0 + rad * cos(ang));
        star_a[i].y = (float)(50.0 + rad * sin(ang));
        star_b[i].x = (float)(70.0 + rad * cos(ang));
        star_b[i].y = (float)(50.0 + rad * sin(ang));
    }
    void *gsa = make_poly_geom(fac, star_a, 80);
    void *gsb = make_poly_geom(fac, star_b, 80);
    CHECK(gsa && gsb, "80-vertex star PathGeometries created");
    if (gsa && gsb) {
        const D2D1GeomVtbl *gv = *(const D2D1GeomVtbl **)gsa;
        UINT32 rel = 0;
        CHECK(gv->CompareWithGeometry(gsa, gsb, NULL, 0.25f, &rel) == S_OK && rel == 4 /* OVERLAP */,
              "Heap-fallback 80v Compare OVERLAP rel=%u", rel);

        void *res = NULL, *sink = NULL;
        CHECK(fv->CreatePathGeometry(fac, &res) == S_OK && res, "CreatePathGeometry 80v union");
        const D2D1PathGeomVtbl *rv = *(const D2D1PathGeomVtbl **)res;
        CHECK(rv->Open(res, &sink) == S_OK && sink, "Open 80v sink");
        CHECK(gv->CombineWithGeometry(gsa, gsb, 0 /* UNION */, NULL, 0.25f, sink) == S_OK,
              "Heap-fallback 80v Combine UNION");
        (*(const D2D1SinkVtbl **)sink)->Close(sink);
        (*(const D2D1SinkVtbl **)sink)->Release(sink);

        TestTessSink ts_a = { &g_tess_vtbl, 0, 0.0 };
        TestTessSink ts_u = { &g_tess_vtbl, 0, 0.0 };
        CHECK(gv->Tessellate(gsa, NULL, 0.25f, &ts_a) == S_OK && ts_a.tri_count >= 78 && ts_a.area > 2000.0,
              "Heap-fallback 80v Tessellate star_a (tris=%u area=%.1f)", ts_a.tri_count, ts_a.area);
        CHECK(rv->base.Tessellate(res, NULL, 0.25f, &ts_u) == S_OK &&
              ts_u.area > ts_a.area && ts_u.area < ts_a.area * 2.0,
              "Heap-fallback 80v Tessellate union (tris=%u area=%.1f single=%.1f)",
              ts_u.tri_count, ts_u.area, ts_a.area);
        rv->base.Release(res);
    }
    if (gsa) (*(const D2D1GeomVtbl **)gsa)->Release(gsa);
    if (gsb) (*(const D2D1GeomVtbl **)gsb)->Release(gsb);
    fv->Release(fac);
}

/* ==================================================================
 *  4. comdlg_extra (H37-SC-07: LoadAlterBitmap > 16384 width)
 * ================================================================== */

typedef HANDLE (WINAPI *pfn_LoadAlterBitmap)(int, DWORD, DWORD);

static int run_alter_bmp_child(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    pfn_LoadAlterBitmap fn = cd ? (pfn_LoadAlterBitmap)(void *)GetProcAddress(cd, "LoadAlterBitmap") : NULL;
    CHECK(fn != NULL, "child LoadAlterBitmap resolved");
    if (!fn) return 1;

    /* Resource 42: 20000 x 1 1-bpp DIB (width > 16384 artificial cap removed) */
    HBITMAP hbmp = (HBITMAP)fn(42, RGB(255, 0, 0), RGB(0, 255, 0));
    CHECK(hbmp != NULL, "LoadAlterBitmap(20000x1) succeeded");
    if (hbmp) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(hbmp, sizeof(bm), &bm) > 0 && bm.bmWidth == 20000 && bm.bmHeight == 1,
              "LoadAlterBitmap(20000x1) dims=%ldx%ld", (long)bm.bmWidth, (long)bm.bmHeight);
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            HGDIOBJ old = SelectObject(dc, hbmp);
            RGBQUAD pal[2] = {};
            UINT nc = GetDIBColorTable(dc, 0, 2, pal);
            CHECK(nc == 2 && pal[0].rgbRed == 0 && pal[0].rgbGreen == 255 && pal[0].rgbBlue == 0,
                  "LoadAlterBitmap(20000x1) palette replaced (nc=%u rgb=%u,%u,%u)",
                  nc, pal[0].rgbRed, pal[0].rgbGreen, pal[0].rgbBlue);
            SelectObject(dc, old);
            DeleteDC(dc);
        }
        DeleteObject(hbmp);
    }

    /* Resource 43: overflowing 0x40000001 x 0x40000001 32-bpp DIB -> safely NULL */
    HBITMAP bad = (HBITMAP)fn(43, 0, 0);
    CHECK(bad == NULL, "LoadAlterBitmap(overflowing dims) safely NULL");

    /* Resource 44: BITMAPV4HEADER (biSize=108 > 40) 20000x1 1-bpp DIB (tests tail-only peek + >16384 width) */
    HBITMAP hbmp_v4 = (HBITMAP)fn(44, RGB(255, 0, 0), RGB(0, 255, 0));
    CHECK(hbmp_v4 != NULL, "LoadAlterBitmap(V4 20000x1) succeeded");
    if (hbmp_v4) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(hbmp_v4, sizeof(bm), &bm) > 0 && bm.bmWidth == 20000 && bm.bmHeight == 1,
              "LoadAlterBitmap(V4 20000x1) dims=%ldx%ld", (long)bm.bmWidth, (long)bm.bmHeight);
        DeleteObject(hbmp_v4);
    }
    return g_fail != 0;
}

static void test_comdlg_alter_bitmap(void)
{
    WCHAR self_path[MAX_PATH] = {}, tmp_dir[MAX_PATH] = {}, child_exe[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    DWORD td = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH && td > 0 && td < MAX_PATH, "GetModuleFileNameW/GetTempPathW");
    if (!n || !td) return;

    wsprintfW(child_exe, L"%sh38_alter_bmp_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileW(self_path, child_exe, FALSE), "CopyFileW self -> temp exe");

    /* Build 20000 x 1 1bpp DIB: 40 B header + 8 B palette + 2500 B scanline */
    const DWORD width = 20000, height = 1;
    const DWORD stride = ((width + 31u) / 32u) * 4u; /* 2500 */
    const DWORD dib_sz = 40 + 8 + stride;
    BYTE *dib = (BYTE *)calloc(1, dib_sz);
    CHECK(dib != NULL, "alloc 20000x1 DIB");
    if (!dib) { DeleteFileW(child_exe); return; }

    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)dib;
    bih->biSize = sizeof(BITMAPINFOHEADER);
    bih->biWidth = (LONG)width;
    bih->biHeight = (LONG)height;
    bih->biPlanes = 1;
    bih->biBitCount = 1;
    bih->biCompression = BI_RGB;
    bih->biClrUsed = 2;
    /* Palette entry 0 = RGB(255, 0, 0) (BGR = 0,0,255), entry 1 = RGB(0, 0, 255) */
    dib[40] = 0; dib[41] = 0; dib[42] = 255; dib[43] = 0;
    dib[44] = 255; dib[45] = 0; dib[46] = 0; dib[47] = 0;

    /* Overflowing DIB header (40 B) */
    BITMAPINFOHEADER bad_bih;
    memset(&bad_bih, 0, sizeof(bad_bih));
    bad_bih.biSize = sizeof(BITMAPINFOHEADER);
    bad_bih.biWidth = 0x40000001;
    bad_bih.biHeight = 0x40000001;
    bad_bih.biPlanes = 1;
    bad_bih.biBitCount = 32;
    bad_bih.biCompression = BI_RGB;

    /* Resource 44: BITMAPV4HEADER (108 B) + 8 B palette + 2500 B scanline */
    const DWORD dib_v4_sz = 108 + 8 + stride;
    BYTE *dib_v4 = (BYTE *)calloc(1, dib_v4_sz);
    CHECK(dib_v4 != NULL, "alloc V4 20000x1 DIB");
    if (dib_v4) {
        BITMAPINFOHEADER *v4 = (BITMAPINFOHEADER *)dib_v4;
        v4->biSize = 108;
        v4->biWidth = (LONG)width;
        v4->biHeight = (LONG)height;
        v4->biPlanes = 1;
        v4->biBitCount = 1;
        v4->biCompression = BI_RGB;
        v4->biClrUsed = 2;
        dib_v4[108] = 0; dib_v4[109] = 0; dib_v4[110] = 255; dib_v4[111] = 0;
        dib_v4[112] = 255; dib_v4[113] = 0; dib_v4[114] = 0; dib_v4[115] = 0;
    }

    HANDLE hupd = BeginUpdateResourceW(child_exe, FALSE);
    CHECK(hupd != NULL, "BeginUpdateResourceW");
    if (hupd) {
        BOOL u1 = UpdateResourceW(hupd, MAKEINTRESOURCEW(2), MAKEINTRESOURCEW(42), 0x0409, dib, dib_sz);
        BOOL u2 = UpdateResourceW(hupd, MAKEINTRESOURCEW(2), MAKEINTRESOURCEW(43), 0x0409, &bad_bih, sizeof(bad_bih));
        BOOL u3 = dib_v4 && UpdateResourceW(hupd, MAKEINTRESOURCEW(2), MAKEINTRESOURCEW(44), 0x0409, dib_v4, dib_v4_sz);
        BOOL end_ok = EndUpdateResourceW(hupd, FALSE);
        CHECK(u1 && u2 && u3 && end_ok, "UpdateResourceW(42,43,44) + EndUpdateResourceW");
        if (u1 && u2 && u3 && end_ok) {
            WCHAR cmd[MAX_PATH + 32];
            wsprintfW(cmd, L"\"%s\" --alter-bmp", child_exe);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            BOOL sp = CreateProcessW(child_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(sp != FALSE, "CreateProcessW(--alter-bmp)");
            if (sp) {
                DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
                DWORD code = 99;
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(wr == WAIT_OBJECT_0 && code == 0, "--alter-bmp child wr=%lu code=%lu",
                      (unsigned long)wr, (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    free(dib_v4);
    free(dib);
    DeleteFileW(child_exe);
}

/* ==================================================================
 *  Helper modes invoked by run_tests.sh (shell_fileop mkdirs_host + amd_gpu FIFO)
 * ================================================================== */

static int run_trash_delete(const char *path_a)
{
    WCHAR wpath[MAX_PATH + 2] = {};
    int n = MultiByteToWideChar(CP_UTF8, 0, path_a, -1, wpath, MAX_PATH);
    if (n <= 0) return 2;
    wpath[n] = 0; /* double-NUL */
    SHFILEOPSTRUCTW op;
    memset(&op, 0, sizeof(op));
    op.wFunc = FO_DELETE;
    op.pFrom = wpath;
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    int rc = SHFileOperationW(&op);
    printf("TRASH_DELETE rc=%d aborted=%d\n", rc, (int)op.fAnyOperationsAborted);
    return rc == 0 ? 0 : 1;
}

static int run_vk_probe(void)
{
    HMODULE d9 = LoadLibraryA("d3d9.dll");
    if (d9) {
        typedef void *(WINAPI *pfn_d3d9_t)(UINT);
        pfn_d3d9_t fn = (pfn_d3d9_t)(void *)GetProcAddress(d9, "Direct3DCreate9");
        if (fn) {
            void *o = fn(32 /* D3D_SDK_VERSION */);
            if (o) {
                typedef ULONG (WINAPI *rel_t)(void *);
                rel_t rel = ((rel_t *)(*(void ***)o))[2];
                rel(o);
            }
        }
    }
    printf("VK_PROBE OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && strcmp(argv[1], "--alter-bmp") == 0)
        return run_alter_bmp_child();
    if (argc >= 3 && strcmp(argv[1], "--trash-delete") == 0)
        return run_trash_delete(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "--vk-probe") == 0)
        return run_vk_probe();

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect second page RO");

    test_directml(pages, pages + 4096);
    test_shell_fileop(pages, pages + 4096);
    test_d2d1_clip();
    test_comdlg_alter_bitmap();

    VirtualFree(pages, 0, MEM_RELEASE);
    printf("test_h38_p2_dml_shf_d2d_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H38_P2_DML_SHF_D2D_1440 OK\n");
    return g_fail != 0;
}
