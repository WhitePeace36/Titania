/* Regression test for Bug Hunt 34 P0 + P1 fixes:
 *   1. H34-AV-01 [P0] src/dxva2.cpp: DxvahdVideoProcessor / DxvahdDevice SelfPin across guest
 *      plugin AppCalls (SetVideoProcessBltState, SetVideoProcessStreamState, GetVideoProcessorDeviceCaps,
 *      GetVideoProcessBltStatePrivate re-entrant last-ref Release).
 *   2. H34-AV-02 [P0] src/mf_attr.h: IMFAttributes GetAllocatedString / GetAllocatedBlob TOCTOU &
 *      unwritable out-ptrs, SetString / SetBlob unmapped/huge OOM guards, SetUnknown / GetUnknown /
 *      GetItem / SetItem bad COM vtables, re-entrant self-release, and SEH unwind refcount safety.
 *   3. H34-AV-05 [P1] src/crypto_ncrypt.inc & src/wpcap.cpp: BCrypt/NCrypt notify event fault
 *      rollbacks & handle-slot ABA identity checks, and wpcap pcap_getevent / pcap_close ABA safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0003402u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_ro = NULL;
static void *g_na = NULL;

/* ================================================================== 1. DXVA2 (H34-AV-01) */

static const GUID IID_IDirect3DDevice9Ex_t = { 0xb18b10ce, 0x2649, 0x405a, { 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a } };
static const GUID TEST_SW_VP_GUID = { 0x34011122, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef struct { UINT Numerator, Denominator; } DXVAHD_RATIONAL_t;
typedef struct {
    UINT InputFrameFormat;
    DXVAHD_RATIONAL_t InputFrameRate;
    UINT InputWidth, InputHeight;
    DXVAHD_RATIONAL_t OutputFrameRate;
    UINT OutputWidth, OutputHeight;
} DXVAHD_CONTENT_DESC_t;
typedef struct {
    UINT DeviceType, DeviceCaps, FeatureCaps, FilterCaps, InputFormatCaps, InputPool;
    UINT OutputFormatCount, InputFormatCount, VideoProcessorCount, MaxInputStreams, MaxStreamStates;
} DXVAHD_VPDEVCAPS_t;
typedef struct { GUID VPGuid; UINT PastFrames, FutureFrames, ProcessorCaps, ITelecineCaps, CustomRateCount; } DXVAHD_VPCAPS_t;
typedef struct { BOOL Enable; RECT TargetRect; } DXVAHD_BLT_TARGET_RECT_t;
typedef struct { GUID Guid; UINT DataSize; void *pData; } DXVAHD_PRIVATE_DATA_t;
typedef struct { BOOL Enable; float Alpha; } DXVAHD_STREAM_ALPHA_t;

typedef struct IDXVAHD_VideoProcessor_t IDXVAHD_VideoProcessor_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXVAHD_VideoProcessor_t *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IDXVAHD_VideoProcessor_t *);
    ULONG (WINAPI *Release)(IDXVAHD_VideoProcessor_t *);
    HRESULT (WINAPI *SetVideoProcessBltState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessBltState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, void *);
    HRESULT (WINAPI *SetVideoProcessStreamState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessStreamState)(IDXVAHD_VideoProcessor_t *, UINT, UINT, UINT, void *);
    HRESULT (WINAPI *VideoProcessBltHD)(IDXVAHD_VideoProcessor_t *, void *, UINT, UINT, const void *);
} IDXVAHD_VideoProcessorV_t;
struct IDXVAHD_VideoProcessor_t { const IDXVAHD_VideoProcessorV_t *vtbl; };

typedef struct IDXVAHD_Device_t IDXVAHD_Device_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXVAHD_Device_t *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IDXVAHD_Device_t *);
    ULONG (WINAPI *Release)(IDXVAHD_Device_t *);
    HRESULT (WINAPI *CreateVideoSurface)(IDXVAHD_Device_t *, UINT, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(IDXVAHD_Device_t *, DXVAHD_VPDEVCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IDXVAHD_Device_t *, UINT, DXVAHD_VPCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(IDXVAHD_Device_t *, const GUID *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(IDXVAHD_Device_t *, UINT, void *);
    HRESULT (WINAPI *CreateVideoProcessor)(IDXVAHD_Device_t *, const GUID *, IDXVAHD_VideoProcessor_t **);
} IDXVAHD_DeviceV_t;
struct IDXVAHD_Device_t { const IDXVAHD_DeviceV_t *vtbl; };

typedef struct {
    HRESULT (WINAPI *CreateDevice)(void *, HANDLE *);
    HRESULT (WINAPI *ProposeVideoPrivateFormat)(HANDLE, UINT *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, DXVAHD_VPDEVCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, DXVAHD_VPCAPS_t *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(HANDLE, const GUID *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(HANDLE, UINT, void *);
    HRESULT (WINAPI *DestroyDevice)(HANDLE);
    HRESULT (WINAPI *CreateVideoProcessor)(HANDLE, const GUID *, HANDLE *);
    HRESULT (WINAPI *SetVideoProcessBltState)(HANDLE, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessBltStatePrivate)(HANDLE, DXVAHD_PRIVATE_DATA_t *);
    HRESULT (WINAPI *SetVideoProcessStreamState)(HANDLE, UINT, UINT, UINT, const void *);
    HRESULT (WINAPI *GetVideoProcessStreamStatePrivate)(HANDLE, UINT, DXVAHD_PRIVATE_DATA_t *);
    HRESULT (WINAPI *VideoProcessBltHD)(HANDLE, void *, UINT, UINT, const void *);
    HRESULT (WINAPI *DestroyVideoProcessor)(HANDLE);
} DXVAHDSW_CALLBACKS_t;

typedef struct {
    const void *vtbl;
    LONG refs;
} MockD3D9;

static HRESULT WINAPI mock_d3d9_qi(void *self, const GUID *riid, void **out)
{
    MockD3D9 *m = (MockD3D9 *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDirect3DDevice9Ex_t)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d9_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D9 *)self)->refs); }
static ULONG WINAPI mock_d3d9_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D9 *)self)->refs); }
static const void *mock_d3d9_vtbl[3] = { (const void *)mock_d3d9_qi, (const void *)mock_d3d9_addref, (const void *)mock_d3d9_release };

static IDXVAHD_VideoProcessor_t *g_reent_vp = NULL;
static IDXVAHD_Device_t *g_reent_dev = NULL;
static int g_sw_vp_destroyed = 0;
static int g_sw_dev_destroyed = 0;
static int g_sw_blt_saw_alive = 0;
static int g_sw_stream_saw_alive = 0;
static int g_sw_priv_saw_alive = 0;
static int g_sw_caps_saw_alive = 0;

static HRESULT WINAPI sw_create_dev(void *d, HANDLE *h) { (void)d; *h = (HANDLE)(uintptr_t)0x101; return S_OK; }
static HRESULT WINAPI sw_destroy_dev(HANDLE h) { (void)h; g_sw_dev_destroyed++; return S_OK; }
static HRESULT WINAPI sw_get_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, DXVAHD_VPDEVCAPS_t *c)
{
    (void)h; (void)u;
    if (g_reent_dev) {
        IDXVAHD_Device_t *tmp = g_reent_dev;
        g_reent_dev = NULL;
        int before = g_sw_dev_destroyed;
        tmp->vtbl->Release(tmp);
        /* SelfPin must keep device alive until GetVideoProcessorDeviceCaps returns. */
        if (g_sw_dev_destroyed == before && d && d->InputWidth == 640 && d->InputHeight == 480)
            g_sw_caps_saw_alive = 1;
    }
    memset(c, 0, sizeof(*c));
    c->DeviceType = 2;
    c->OutputFormatCount = 1;
    c->InputFormatCount = 1;
    c->VideoProcessorCount = 1;
    c->MaxInputStreams = 4;
    c->MaxStreamStates = 4;
    return S_OK;
}
static HRESULT WINAPI sw_get_fmts(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, UINT *f)
{ (void)h; (void)d; (void)u; if (n) f[0] = 21; return S_OK; }
static HRESULT WINAPI sw_get_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, DXVAHD_VPCAPS_t *c)
{ (void)h; (void)d; (void)u; if (n) { memset(c, 0, sizeof(*c)); c[0].VPGuid = TEST_SW_VP_GUID; } return S_OK; }
static HRESULT WINAPI sw_get_rates(HANDLE h, const GUID *g, UINT n, void *r) { (void)h; (void)g; (void)n; (void)r; return E_INVALIDARG; }
static HRESULT WINAPI sw_get_filter(HANDLE h, UINT f, void *r) { (void)h; (void)f; (void)r; return E_INVALIDARG; }
static HRESULT WINAPI sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp)
{ (void)h; if (!IsEqualGUID(g, &TEST_SW_VP_GUID)) return E_INVALIDARG; *vp = (HANDLE)(uintptr_t)0x202; return S_OK; }
static HRESULT WINAPI sw_destroy_vp(HANDLE vp) { (void)vp; g_sw_vp_destroyed++; return S_OK; }
static HRESULT WINAPI sw_set_blt(HANDLE vp, UINT s, UINT sz, const void *d)
{
    (void)vp; (void)s; (void)sz; (void)d;
    if (g_reent_vp) {
        IDXVAHD_VideoProcessor_t *tmp = g_reent_vp;
        g_reent_vp = NULL;
        int before = g_sw_vp_destroyed;
        tmp->vtbl->Release(tmp);
        if (g_sw_vp_destroyed == before) g_sw_blt_saw_alive = 1;
    }
    return S_OK;
}
static HRESULT WINAPI sw_get_blt_priv(HANDLE vp, DXVAHD_PRIVATE_DATA_t *d)
{
    (void)vp; (void)d;
    if (g_reent_vp) {
        IDXVAHD_VideoProcessor_t *tmp = g_reent_vp;
        g_reent_vp = NULL;
        int before = g_sw_vp_destroyed;
        tmp->vtbl->Release(tmp);
        if (g_sw_vp_destroyed == before) g_sw_priv_saw_alive = 1;
    }
    return S_OK;
}
static HRESULT WINAPI sw_set_stream(HANDLE vp, UINT st, UINT s, UINT sz, const void *d)
{
    (void)vp; (void)st; (void)s; (void)sz; (void)d;
    if (g_reent_vp) {
        IDXVAHD_VideoProcessor_t *tmp = g_reent_vp;
        g_reent_vp = NULL;
        int before = g_sw_vp_destroyed;
        tmp->vtbl->Release(tmp);
        if (g_sw_vp_destroyed == before) g_sw_stream_saw_alive = 1;
    }
    return S_OK;
}
static HRESULT WINAPI sw_blt(HANDLE vp, void *out, UINT frame, UINT cnt, const void *s)
{ (void)vp; (void)out; (void)frame; (void)cnt; (void)s; return S_OK; }

static HRESULT WINAPI sw_plugin(UINT size, void *p)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS_t)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS_t *c = (DXVAHDSW_CALLBACKS_t *)p;
    memset(c, 0, sizeof(*c));
    c->CreateDevice = sw_create_dev;
    c->DestroyDevice = sw_destroy_dev;
    c->GetVideoProcessorDeviceCaps = sw_get_dev_caps;
    c->GetVideoProcessorOutputFormats = sw_get_fmts;
    c->GetVideoProcessorInputFormats = sw_get_fmts;
    c->GetVideoProcessorCaps = sw_get_vp_caps;
    c->GetVideoProcessorCustomRates = sw_get_rates;
    c->GetVideoProcessorFilterRange = sw_get_filter;
    c->CreateVideoProcessor = sw_create_vp;
    c->DestroyVideoProcessor = sw_destroy_vp;
    c->SetVideoProcessBltState = sw_set_blt;
    c->GetVideoProcessBltStatePrivate = sw_get_blt_priv;
    c->SetVideoProcessStreamState = sw_set_stream;
    c->VideoProcessBltHD = sw_blt;
    return S_OK;
}

static void test_dxva2_selfpin(void)
{
    HMODULE h = LoadLibraryA("dxva2.dll");
    CHECK(h != NULL, "load dxva2.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_DXVAHD_CreateDevice)(void *, const DXVAHD_CONTENT_DESC_t *, UINT, HRESULT (WINAPI *)(UINT, void *), IDXVAHD_Device_t **);
    fn_DXVAHD_CreateDevice pCreate = (fn_DXVAHD_CreateDevice)(void *)GetProcAddress(h, "DXVAHD_CreateDevice");
    CHECK(pCreate != NULL, "DXVAHD_CreateDevice export");
    if (!pCreate) return;

    MockD3D9 d3d = { mock_d3d9_vtbl, 1 };
    DXVAHD_CONTENT_DESC_t desc = { 0, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480 };
    IDXVAHD_Device_t *dev = NULL;
    CHECK(pCreate(&d3d, &desc, 0, sw_plugin, &dev) == S_OK && dev != NULL, "DXVAHD_CreateDevice plugin");
    if (!dev) return;

    /* 1a. SetVideoProcessBltState re-entrant last-ref Release */
    IDXVAHD_VideoProcessor_t *vp = NULL;
    CHECK(dev->vtbl->CreateVideoProcessor(dev, &TEST_SW_VP_GUID, &vp) == S_OK && vp != NULL, "CreateVideoProcessor #1");
    if (vp) {
        DXVAHD_BLT_TARGET_RECT_t tr = { TRUE, { 0, 0, 320, 240 } };
        g_sw_blt_saw_alive = 0;
        int d_before = g_sw_vp_destroyed;
        g_reent_vp = vp;
        HRESULT hr = vp->vtbl->SetVideoProcessBltState(vp, 0, sizeof(tr), &tr);
        CHECK(hr == S_OK, "SetVideoProcessBltState reentrant hr=0x%lx", (unsigned long)hr);
        CHECK(g_sw_blt_saw_alive == 1, "SetVideoProcessBltState kept this alive across callback");
        CHECK(g_sw_vp_destroyed == d_before + 1, "SetVideoProcessBltState destroyed after return");
    }

    /* 1b. SetVideoProcessStreamState re-entrant last-ref Release */
    vp = NULL;
    CHECK(dev->vtbl->CreateVideoProcessor(dev, &TEST_SW_VP_GUID, &vp) == S_OK && vp != NULL, "CreateVideoProcessor #2");
    if (vp) {
        DXVAHD_STREAM_ALPHA_t al = { TRUE, 0.5f };
        g_sw_stream_saw_alive = 0;
        int d_before = g_sw_vp_destroyed;
        g_reent_vp = vp;
        HRESULT hr = vp->vtbl->SetVideoProcessStreamState(vp, 0, 6, sizeof(al), &al);
        CHECK(hr == S_OK, "SetVideoProcessStreamState reentrant hr=0x%lx", (unsigned long)hr);
        CHECK(g_sw_stream_saw_alive == 1, "SetVideoProcessStreamState kept this alive across callback");
        CHECK(g_sw_vp_destroyed == d_before + 1, "SetVideoProcessStreamState destroyed after return");
    }

    /* 1c. GetVideoProcessBltState(PRIVATE) re-entrant last-ref Release */
    vp = NULL;
    CHECK(dev->vtbl->CreateVideoProcessor(dev, &TEST_SW_VP_GUID, &vp) == S_OK && vp != NULL, "CreateVideoProcessor #3");
    if (vp) {
        DXVAHD_PRIVATE_DATA_t pd;
        memset(&pd, 0, sizeof(pd));
        g_sw_priv_saw_alive = 0;
        int d_before = g_sw_vp_destroyed;
        g_reent_vp = vp;
        HRESULT hr = vp->vtbl->GetVideoProcessBltState(vp, 1000, sizeof(pd), &pd);
        CHECK(hr == S_OK, "GetVideoProcessBltState PRIVATE reentrant hr=0x%lx", (unsigned long)hr);
        CHECK(g_sw_priv_saw_alive == 1, "GetVideoProcessBltState PRIVATE kept this alive");
        CHECK(g_sw_vp_destroyed == d_before + 1, "GetVideoProcessBltState PRIVATE destroyed after return");
    }

    /* 1d. DxvahdDevice::GetVideoProcessorDeviceCaps re-entrant last-ref Release (protects &desc_) */
    DXVAHD_VPDEVCAPS_t caps;
    g_sw_caps_saw_alive = 0;
    int dev_d_before = g_sw_dev_destroyed;
    g_reent_dev = dev;
    HRESULT hr = dev->vtbl->GetVideoProcessorDeviceCaps(dev, &caps);
    CHECK(hr == S_OK, "GetVideoProcessorDeviceCaps reentrant hr=0x%lx", (unsigned long)hr);
    CHECK(g_sw_caps_saw_alive == 1, "GetVideoProcessorDeviceCaps kept dev & desc_ alive");
    CHECK(g_sw_dev_destroyed == dev_d_before + 1, "GetVideoProcessorDeviceCaps destroyed dev after return");
    CHECK(d3d.refs == 1, "d3d9 refs restored (%ld)", (long)d3d.refs);
}

/* ================================================================== 2. IMFAttributes (H34-AV-02) */

typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_t *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG (WINAPI *Release)(IMFAttributes_t *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_t *, const GUID *, DWORD *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_t *, const GUID *, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_t *, IMFAttributes_t *, int, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_t *, const GUID *, UINT *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_t *, const GUID *, ULONGLONG *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_t *, const GUID *, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_t *, const GUID *, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_t *, const GUID *, UINT *);
    HRESULT (WINAPI *GetString)(IMFAttributes_t *, const GUID *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_t *, const GUID *, WCHAR **, UINT *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_t *, const GUID *, UINT *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_t *, const GUID *, BYTE *, UINT, UINT *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_t *, const GUID *, BYTE **, UINT *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_t *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_t *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_t *, const GUID *);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_t *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_t *, const GUID *, UINT);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_t *, const GUID *, ULONGLONG);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_t *, const GUID *, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_t *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetString)(IMFAttributes_t *, const GUID *, const WCHAR *);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_t *, const GUID *, const BYTE *, UINT);
    HRESULT (WINAPI *SetUnknown)(IMFAttributes_t *, const GUID *, void *);
    HRESULT (WINAPI *LockStore)(IMFAttributes_t *);
    HRESULT (WINAPI *UnlockStore)(IMFAttributes_t *);
    HRESULT (WINAPI *GetCount)(IMFAttributes_t *, UINT *);
    HRESULT (WINAPI *GetItemByIndex)(IMFAttributes_t *, UINT, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *CopyAllItems)(IMFAttributes_t *, IMFAttributes_t *);
} IMFAttributesV_t;
struct IMFAttributes_t { const IMFAttributesV_t *vtbl; };

typedef struct {
    const void *vtbl;
    LONG refs;
    int throw_on_qi;
    int throw_on_addref;
    IMFAttributes_t *release_attr_on_addref;
} MockUnk;

static HRESULT WINAPI mock_unk_qi(void *self, const GUID *riid, void **out)
{
    MockUnk *u = (MockUnk *)self;
    if (u->throw_on_qi) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&u->refs);
        *out = u;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_unk_addref(void *self)
{
    MockUnk *u = (MockUnk *)self;
    if (u->throw_on_addref) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (u->release_attr_on_addref) {
        IMFAttributes_t *a = u->release_attr_on_addref;
        u->release_attr_on_addref = NULL;
        a->vtbl->Release(a);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI mock_unk_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((MockUnk *)self)->refs);
}
static const void *mock_unk_vtbl[3] = { (const void *)mock_unk_qi, (const void *)mock_unk_addref, (const void *)mock_unk_release };

static const GUID KEY_STR = { 0x34020001, 1, 1, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID KEY_BLOB = { 0x34020002, 1, 1, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID KEY_UNK = { 0x34020003, 1, 1, { 1, 2, 3, 4, 5, 6, 7, 8 } };

struct mf_seh_ctx {
    IMFAttributes_t *attrs;
    MockUnk *unk;
    int mode; /* 0 = GetUnknown throw, 1 = SetUnknown throw, 2 = GetItem throw */
};

static void mf_seh_run(void *arg)
{
    struct mf_seh_ctx *c = (struct mf_seh_ctx *)arg;
    if (c->mode == 0) {
        void *out = NULL;
        c->attrs->vtbl->GetUnknown(c->attrs, &KEY_UNK, &IID_IUnknown, &out);
    } else if (c->mode == 1) {
        c->attrs->vtbl->SetUnknown(c->attrs, &KEY_UNK, c->unk);
    } else {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        c->attrs->vtbl->GetItem(c->attrs, &KEY_UNK, &pv);
    }
}

static void test_mf_attr(void)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    CHECK(h != NULL, "load mfplat.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_MFCreateAttributes)(IMFAttributes_t **, UINT32);
    fn_MFCreateAttributes pCreate = (fn_MFCreateAttributes)(void *)GetProcAddress(h, "MFCreateAttributes");
    CHECK(pCreate != NULL, "MFCreateAttributes export");
    if (!pCreate) return;

    IMFAttributes_t *a = NULL;
    CHECK(pCreate(&a, 4) == S_OK && a != NULL, "MFCreateAttributes");
    if (!a) return;

    /* 2a. SetString / GetAllocatedString */
    CHECK(a->vtbl->SetString(a, &KEY_STR, NULL) == E_INVALIDARG, "SetString NULL");
    CHECK(a->vtbl->SetString(a, &KEY_STR, (const WCHAR *)g_na) == E_POINTER, "SetString PAGE_NOACCESS");
    CHECK(a->vtbl->SetString(a, &KEY_STR, L"hello-h34") == S_OK, "SetString valid");

    WCHAR *s_out = NULL;
    UINT s_len = 0;
    CHECK(a->vtbl->GetAllocatedString(a, &KEY_STR, (WCHAR **)g_ro, &s_len) == E_POINTER, "GetAllocatedString RO out");
    CHECK(a->vtbl->GetAllocatedString(a, &KEY_STR, &s_out, (UINT *)g_ro) == E_POINTER, "GetAllocatedString RO len");
    CHECK(a->vtbl->GetAllocatedString(a, &KEY_STR, (WCHAR **)g_na, &s_len) == E_POINTER, "GetAllocatedString NA out");
    CHECK(a->vtbl->GetAllocatedString(a, &KEY_STR, &s_out, &s_len) == S_OK && s_out != NULL && s_len == 9 && wcscmp(s_out, L"hello-h34") == 0,
          "GetAllocatedString valid");
    if (s_out) CoTaskMemFree(s_out);

    /* 2b. SetBlob / GetAllocatedBlob */
    static const BYTE blob_in[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    CHECK(a->vtbl->SetBlob(a, &KEY_BLOB, NULL, 16) == E_INVALIDARG, "SetBlob NULL nonzero");
    CHECK(a->vtbl->SetBlob(a, &KEY_BLOB, (const BYTE *)g_na, 32) == E_POINTER, "SetBlob PAGE_NOACCESS");
    HRESULT hr_huge = a->vtbl->SetBlob(a, &KEY_BLOB, blob_in, 0xF0000000u);
    CHECK(hr_huge == E_POINTER || hr_huge == E_OUTOFMEMORY, "SetBlob huge size rejected (0x%lx)", (unsigned long)hr_huge);
    CHECK(a->vtbl->SetBlob(a, &KEY_BLOB, blob_in, sizeof(blob_in)) == S_OK, "SetBlob valid");

    BYTE *b_out = NULL;
    UINT b_sz = 0;
    CHECK(a->vtbl->GetAllocatedBlob(a, &KEY_BLOB, (BYTE **)g_ro, &b_sz) == E_POINTER, "GetAllocatedBlob RO out");
    CHECK(a->vtbl->GetAllocatedBlob(a, &KEY_BLOB, &b_out, (UINT *)g_ro) == E_POINTER, "GetAllocatedBlob RO size");
    CHECK(a->vtbl->GetAllocatedBlob(a, &KEY_BLOB, (BYTE **)g_na, &b_sz) == E_POINTER, "GetAllocatedBlob NA out");
    CHECK(a->vtbl->GetAllocatedBlob(a, &KEY_BLOB, &b_out, &b_sz) == S_OK && b_out != NULL && b_sz == 5 && memcmp(b_out, blob_in, 5) == 0,
          "GetAllocatedBlob valid");
    if (b_out) CoTaskMemFree(b_out);

    /* 2c. SetUnknown / GetUnknown bad COM pointers */
    CHECK(a->vtbl->SetUnknown(a, &KEY_UNK, g_na) == E_INVALIDARG, "SetUnknown PAGE_NOACCESS");
    void *bad_obj_null_vtbl = NULL;
    CHECK(a->vtbl->SetUnknown(a, &KEY_UNK, &bad_obj_null_vtbl) == E_INVALIDARG, "SetUnknown NULL vtbl");
    void *bad_vtbl[3] = { (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678, (void *)(uintptr_t)0x9abc };
    void *bad_obj = bad_vtbl;
    CHECK(a->vtbl->SetUnknown(a, &KEY_UNK, &bad_obj) == E_INVALIDARG, "SetUnknown non-callable vtbl");

    /* 2d. Valid SetUnknown / GetUnknown + unwritable out + SEH unwind refcount integrity */
    MockUnk unk = { mock_unk_vtbl, 1, 0, 0, NULL };
    CHECK(a->vtbl->SetUnknown(a, &KEY_UNK, &unk) == S_OK, "SetUnknown valid");
    CHECK(unk.refs == 2, "SetUnknown AddRef'd (%ld)", (long)unk.refs);
    CHECK(a->vtbl->GetUnknown(a, &KEY_UNK, &IID_IUnknown, (void **)g_ro) == E_POINTER, "GetUnknown RO out");
    CHECK(a->vtbl->GetUnknown(a, &KEY_UNK, &IID_IUnknown, (void **)g_na) == E_POINTER, "GetUnknown NA out");
    CHECK(unk.refs == 2, "GetUnknown bad out leaked no ref (%ld)", (long)unk.refs);

    void *got_u = NULL;
    CHECK(a->vtbl->GetUnknown(a, &KEY_UNK, &IID_IUnknown, &got_u) == S_OK && got_u == &unk, "GetUnknown valid");
    CHECK(unk.refs == 3, "GetUnknown QI AddRef'd (%ld)", (long)unk.refs);
    if (got_u) ((IUnknown *)got_u)->lpVtbl->Release((IUnknown *)got_u);
    CHECK(unk.refs == 2, "after Release refs==2 (%ld)", (long)unk.refs);

    /* SEH unwind inside GetUnknown::QueryInterface must release UnkBox pin without leaking */
    unk.throw_on_qi = 1;
    struct seh_node sn = { 0, 0 };
    struct mf_seh_ctx sctx = { a, &unk, 0 };
    int caught = seh_call(mf_seh_run, &sctx, &sn);
    unk.throw_on_qi = 0;
    CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "GetUnknown SEH caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    /* SEH unwind inside GetItem(T_UNKNOWN)::AddRef must release UnkBox pin without leaking */
    unk.throw_on_addref = 1;
    sn.asked = 0; sn.code = 0;
    sctx.mode = 2;
    caught = seh_call(mf_seh_run, &sctx, &sn);
    unk.throw_on_addref = 0;
    CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "GetItem SEH caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    /* Delete item -> if any UnkBox pin leaked during SEH unwinds, unk.refs would stay > 1! */
    CHECK(a->vtbl->DeleteItem(a, &KEY_UNK) == S_OK, "DeleteItem KEY_UNK");
    CHECK(unk.refs == 1, "no UnkBox pin leak across SEH unwinds (refs=%ld)", (long)unk.refs);

    /* SEH unwind inside SetUnknown::AddRef must free UnkBox without calling Release */
    unk.throw_on_addref = 1;
    sn.asked = 0; sn.code = 0;
    sctx.mode = 1;
    caught = seh_call(mf_seh_run, &sctx, &sn);
    unk.throw_on_addref = 0;
    CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "SetUnknown SEH caught");
    CHECK(unk.refs == 1, "SetUnknown SEH unwind left refs==1 (%ld)", (long)unk.refs);

    /* Re-entrant self-release of IMFAttributes during SetUnknown::AddRef */
    IMFAttributes_t *a2 = NULL;
    CHECK(pCreate(&a2, 2) == S_OK && a2 != NULL, "MFCreateAttributes #2");
    if (a2) {
        MockUnk unk2 = { mock_unk_vtbl, 1, 0, 0, a2 };
        HRESULT hr2 = a2->vtbl->SetUnknown(a2, &KEY_UNK, &unk2);
        CHECK(hr2 == S_OK, "SetUnknown reentrant self-release hr=0x%lx", (unsigned long)hr2);
        /* a2 was destroyed cleanly on return from SetUnknown, releasing unk2 back to refs==1 */
        CHECK(unk2.refs == 1, "SetUnknown reentrant destroyed a2 and released unk2 (refs=%ld)", (long)unk2.refs);
    }

    a->vtbl->Release(a);
}

/* ================================================================== 3. ncrypt / bcrypt / wpcap (H34-AV-05) */

static void test_crypto_aba(void)
{
    /* 3a. BCryptRegisterConfigChangeNotify / Unregister ABA & bad out-ptr */
    HMODULE hbc = LoadLibraryA("bcrypt.dll");
    CHECK(hbc != NULL, "load bcrypt.dll");
    if (hbc) {
        typedef LONG (WINAPI *fn_Reg)(HANDLE *);
        typedef LONG (WINAPI *fn_Unreg)(HANDLE);
        fn_Reg pReg = (fn_Reg)(void *)GetProcAddress(hbc, "BCryptRegisterConfigChangeNotify");
        fn_Unreg pUnreg = (fn_Unreg)(void *)GetProcAddress(hbc, "BCryptUnregisterConfigChangeNotify");
        CHECK(pReg && pUnreg, "bcrypt notify exports");
        if (pReg && pUnreg) {
            CHECK(pReg((HANDLE *)g_ro) == (LONG)0xC000000D, "BCryptRegister RO -> STATUS_INVALID_PARAMETER");
            CHECK(pReg((HANDLE *)g_na) == (LONG)0xC000000D, "BCryptRegister NA -> STATUS_INVALID_PARAMETER");
            HANDLE ev = NULL;
            CHECK(pReg(&ev) == 0 && ev != NULL, "BCryptRegister valid");
            if (ev) {
                CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "BCrypt notify event initially nonsignaled");
                /* Simulate handle-slot ABA: close ev, allocate sentinel events to recycle slot, then unregister */
                CHECK(CloseHandle(ev), "CloseHandle(bcrypt ev)");
                HANDLE sentinels[16];
                int reused = 0;
                for (int i = 0; i < 16; i++) {
                    sentinels[i] = CreateEventW(NULL, TRUE, TRUE, NULL);
                    if (sentinels[i] == ev) reused = 1;
                }
                CHECK(pUnreg(ev) == 0, "BCryptUnregister after guest close");
                for (int i = 0; i < 16; i++) {
                    CHECK(sentinels[i] != NULL && WaitForSingleObject(sentinels[i], 0) == WAIT_OBJECT_0,
                          "BCryptUnregister did not close recycled sentinel[%d] (reused=%d)", i, reused);
                    if (sentinels[i]) CloseHandle(sentinels[i]);
                }
            }
        }
    }

    /* 3b. NCryptNotifyChangeKey bad out-ptr & ABA */
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    CHECK(hnc != NULL, "load ncrypt.dll");
    if (hnc) {
        typedef LONG (WINAPI *fn_OpenProv)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *fn_FreeObj)(ULONG_PTR);
        typedef LONG (WINAPI *fn_Notify)(ULONG_PTR, HANDLE *, DWORD);
        fn_OpenProv pOpen = (fn_OpenProv)(void *)GetProcAddress(hnc, "NCryptOpenStorageProvider");
        fn_FreeObj pFree = (fn_FreeObj)(void *)GetProcAddress(hnc, "NCryptFreeObject");
        fn_Notify pNotify = (fn_Notify)(void *)GetProcAddress(hnc, "NCryptNotifyChangeKey");
        CHECK(pOpen && pFree && pNotify, "ncrypt notify exports");
        if (pOpen && pFree && pNotify) {
            ULONG_PTR prov = 0;
            CHECK(pOpen(&prov, NULL, 0) == 0 && prov != 0, "NCryptOpenStorageProvider");
            if (prov) {
                CHECK(pNotify(prov, (HANDLE *)g_ro, 1) != 0, "NCryptNotifyChangeKey RO rejected");
                CHECK(pNotify(prov, (HANDLE *)g_na, 1) != 0, "NCryptNotifyChangeKey NA rejected");
                HANDLE ev = NULL;
                LONG r = pNotify(prov, &ev, 1 /* NCRYPT_REGISTER_NOTIFY_FLAG */);
                CHECK(r == 0 && ev != NULL, "NCryptNotifyChangeKey register (0x%lx)", (unsigned long)r);
                if (r == 0 && ev) {
                    CHECK(CloseHandle(ev), "CloseHandle(ncrypt ev)");
                    HANDLE sentinels[16];
                    for (int i = 0; i < 16; i++) sentinels[i] = CreateEventW(NULL, TRUE, TRUE, NULL);
                    HANDLE tmp = ev;
                    CHECK(pNotify(prov, &tmp, 2 /* NCRYPT_UNREGISTER_NOTIFY_FLAG */) == 0, "NCryptNotifyChangeKey unregister");
                    for (int i = 0; i < 16; i++) {
                        CHECK(sentinels[i] != NULL && WaitForSingleObject(sentinels[i], 0) == WAIT_OBJECT_0,
                              "NCryptNotifyChangeKey unregister did not close recycled sentinel[%d]", i);
                        if (sentinels[i]) CloseHandle(sentinels[i]);
                    }
                }
                pFree(prov);
            }
        }
    }
}

typedef void *(__cdecl *fn_pcap_open_dead)(int, int);
typedef void *(__cdecl *fn_pcap_dump_open)(void *, const char *);
typedef void (__cdecl *fn_pcap_dump_close)(void *);
typedef void *(__cdecl *fn_pcap_open_offline)(const char *, char *);
typedef HANDLE (__cdecl *fn_pcap_getevent)(void *);
typedef void (__cdecl *fn_pcap_close)(void *);

struct wpcap_race_ctx {
    fn_pcap_getevent getevent;
    void *p;
    HANDLE start;
    HANDLE got;
};

static DWORD WINAPI wpcap_race_thr(void *arg)
{
    struct wpcap_race_ctx *c = (struct wpcap_race_ctx *)arg;
    WaitForSingleObject(c->start, INFINITE);
    c->got = c->getevent(c->p);
    return 0;
}

static void test_wpcap_aba(void)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "load wpcap.dll");
    if (!h) return;
    fn_pcap_open_dead pDead = (fn_pcap_open_dead)(void *)GetProcAddress(h, "pcap_open_dead");
    fn_pcap_dump_open pDumpOpen = (fn_pcap_dump_open)(void *)GetProcAddress(h, "pcap_dump_open");
    fn_pcap_dump_close pDumpClose = (fn_pcap_dump_close)(void *)GetProcAddress(h, "pcap_dump_close");
    fn_pcap_open_offline pOff = (fn_pcap_open_offline)(void *)GetProcAddress(h, "pcap_open_offline");
    fn_pcap_getevent pGetEv = (fn_pcap_getevent)(void *)GetProcAddress(h, "pcap_getevent");
    fn_pcap_close pClose = (fn_pcap_close)(void *)GetProcAddress(h, "pcap_close");
    CHECK(pDead && pDumpOpen && pDumpClose && pOff && pGetEv && pClose, "wpcap exports");
    if (!pDead || !pDumpOpen || !pDumpClose || !pOff || !pGetEv || !pClose) return;

    char tdir[MAX_PATH], path[MAX_PATH], errbuf[256];
    CHECK(GetTempPathA(MAX_PATH, tdir) > 0, "GetTempPathA");
    snprintf(path, sizeof(path), "%sh34_wpcap_%lu.pcap", tdir, (unsigned long)GetCurrentProcessId());

    void *dead = pDead(1, 65535);
    CHECK(dead != NULL, "pcap_open_dead");
    if (!dead) return;
    void *dmp = pDumpOpen(dead, path);
    CHECK(dmp != NULL, "pcap_dump_open");
    if (dmp) pDumpClose(dmp);
    pClose(dead);

    /* 3c. Multi-threaded pcap_getevent race (discard rollback uses tt_handle_close_if) + close ABA */
    void *off = pOff(path, errbuf);
    CHECK(off != NULL, "pcap_open_offline");
    if (off) {
        HANDLE start = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct wpcap_race_ctx ctx[4];
        HANDLE thrs[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].getevent = pGetEv;
            ctx[i].p = off;
            ctx[i].start = start;
            ctx[i].got = NULL;
            thrs[i] = CreateThread(NULL, 0, wpcap_race_thr, &ctx[i], 0, NULL);
        }
        SetEvent(start);
        WaitForMultipleObjects(4, thrs, TRUE, 10000);
        for (int i = 0; i < 4; i++) if (thrs[i]) CloseHandle(thrs[i]);
        CloseHandle(start);

        HANDLE ev = ctx[0].got;
        CHECK(ev != NULL, "pcap_getevent non-null");
        for (int i = 1; i < 4; i++)
            CHECK(ctx[i].got == ev, "all racing pcap_getevent threads got same handle");
        if (ev) {
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "offline pcap event initially signaled");
            /* Close ev early and recycle slot before pcap_close */
            CHECK(CloseHandle(ev), "CloseHandle(pcap ev)");
            HANDLE sentinels[16];
            for (int i = 0; i < 16; i++) sentinels[i] = CreateEventW(NULL, TRUE, TRUE, NULL);
            pClose(off);
            for (int i = 0; i < 16; i++) {
                CHECK(sentinels[i] != NULL && WaitForSingleObject(sentinels[i], 0) == WAIT_OBJECT_0,
                      "pcap_close did not close recycled sentinel[%d]", i);
                if (sentinels[i]) CloseHandle(sentinels[i]);
            }
        } else {
            pClose(off);
        }
    }
    DeleteFileA(path);
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    CHECK(g_ro != NULL && g_na != NULL, "guard pages allocated");
    if (!g_ro || !g_na) return 1;

    test_dxva2_selfpin();
    test_mf_attr();
    test_crypto_aba();
    test_wpcap_aba();

    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H34_P0_DXVA_MFATTR_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P0_DXVA_MFATTR_1440 OK\n");
    return 0;
}
