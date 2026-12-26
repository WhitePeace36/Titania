/*
 * Regression test for BattleBit P1 MF D3D11 SRV regression + 5 post-Push-108 sibling fixes:
 *   1. BattleBit P1 (src/mftransform.cpp:660): MSH264DecoderMFT::wrap_d3d11_sample requests
 *      D3D11_BIND_DECODER | D3D11_BIND_SHADER_RESOURCE (fallback SHADER_RESOURCE -> 0),
 *      so CreateShaderResourceView succeeds on direct MFT D3D11 output textures.
 *   2. SIB-PRES-4 (src/gdi_region.cpp): CS_CLASSDC rebinding flushes Window A's dirty rect
 *      without leaking it onto Window B, and destroying a dirty child window flushes its
 *      damage onto the surviving parent toplevel surface.
 *   3. LT-C1-02 (src/audio.cpp): GetSharedModeEnginePeriod & InitializeSharedAudioStream
 *      snapshot WAVEFORMATEX/WAVEFORMATEXTENSIBLE once (no OOB/div0 TOCTOU on concurrent flip).
 *   4. SIB-BA-28 (src/rtworkq.cpp): drain_queue & window_queue unwind handlers clear draining
 *      and drop the queue reference when handover (queue_work / start_window_thread) fails.
 *   5. LT-C3-03 + SIB-OOM-3 (src/urlmon.cpp): FormatEnumerator::Next does not crash with
 *      tt_host_fault_fatal on concurrent rgelt unmap/NOACCESS and preserves pos_ on fault;
 *      SetZoneCustomPolicy caps oversized cbPolicy with E_OUTOFMEMORY.
 *   6. SIB-IO-4 + SIB-COM-8 (src/mfsource.cpp): ByteStreamWrapper does not Release dirty *out
 *      after FAILED QI or double-Release on unwind; MediaSource::open does not hang on FIFO
 *      URLs; HTTP byte-stream connect survives SIGUSR1 (EINTR).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mferror.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static const char *volatile g_step = "init";
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d (%s): ", __FILE__, __LINE__, g_step); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int bbit_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char bbit_seh_land[];
__asm__(
    ".text\n.globl bbit_seh_call\n.def bbit_seh_call; .scl 2; .type 32; .endef\n.seh_proc bbit_seh_call\nbbit_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler bbit_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl bbit_seh_land\nbbit_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION bbit_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, bbit_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct bbit_seh_frame {
    struct bbit_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl bbit_seh_handler(
    EXCEPTION_RECORD *r, struct bbit_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int bbit_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct bbit_seh_frame f;
    f.prev = (struct bbit_seh_frame *)__readfsdword(0);
    f.handler = (void *)bbit_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static DWORD WINAPI watchdog_proc(void *ev)
{
    if (WaitForSingleObject((HANDLE)ev, 4500) == WAIT_OBJECT_0) return 0;
    printf("FAIL: timeout/hang in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

/* ============================================================================
 * 1. BattleBit P1 MF D3D11 SRV Regression (src/mftransform.cpp:660)
 * ============================================================================ */

static const GUID kCLSID_MSH264DecoderMFT = { 0x62ce7e72, 0x4c71, 0x4d20, { 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d } };
static const GUID kIID_ID3D11Device       = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Texture2D    = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID kIID_IMFDXGIDeviceMgr   = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID kIID_IMFDXGIBuffer      = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };
static const GUID kIID_IPropertyStore     = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };

#define T_D3D11_BIND_SHADER_RESOURCE 0x8u
#define T_D3D11_BIND_DECODER         0x200u
#define T_DXGI_FORMAT_R8_UNORM       61u

typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; } T_TEX2D_DESC;
typedef struct { UINT Format; UINT ViewDimension; UINT MostDetailedMip; UINT MipLevels; } T_SRV_DESC;

typedef struct MockD3DDev MockD3DDev;
typedef struct MockD3DCtx MockD3DCtx;
typedef struct MockD3DTex MockD3DTex;

struct MockD3DCtx {
    void **lpVtbl;
    LONG refs;
    int updates;
};
struct MockD3DTex {
    void **lpVtbl;
    LONG refs;
    MockD3DDev *dev;
    T_TEX2D_DESC desc;
};
struct MockD3DDev {
    void **lpVtbl;
    LONG refs;
    MockD3DCtx *ctx;
    int mode; /* 0: accept DECODER|SRV; 1: reject DECODER (accept SRV); 2: accept only 0 */
    UINT tried[8];
    int tried_n;
    UINT created_bind;
};

static HRESULT WINAPI mctx_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = self; InterlockedIncrement(&((MockD3DCtx *)self)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mctx_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3DCtx *)self)->refs); }
static ULONG WINAPI mctx_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3DCtx *)self)->refs); }
static HRESULT WINAPI mctx_map(void *s, void *r, UINT sub, UINT t, UINT f, void *m) { (void)s;(void)r;(void)sub;(void)t;(void)f;(void)m; return E_FAIL; }
static void WINAPI mctx_unmap(void *s, void *r, UINT sub) { (void)s;(void)r;(void)sub; }
static void WINAPI mctx_copy(void *s, void *d, UINT ds, UINT x, UINT y, UINT z, void *sr, UINT ss, const void *b)
{ (void)s;(void)d;(void)ds;(void)x;(void)y;(void)z;(void)sr;(void)ss;(void)b; }
static void WINAPI mctx_update(void *s, void *d, UINT sub, const void *b, const void *data, UINT pitch, UINT depth)
{ (void)d;(void)sub;(void)b;(void)data;(void)pitch;(void)depth; ((MockD3DCtx *)s)->updates++; }
static HRESULT WINAPI mstub_fail(void *s) { (void)s; return E_NOTIMPL; }

static void *g_mctx_vtbl[64];
static void *g_mtex_vtbl[16];
static void *g_mdev_vtbl[48];

static HRESULT WINAPI mtex_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID3D11Texture2D)) {
        *out = self; InterlockedIncrement(&((MockD3DTex *)self)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mtex_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3DTex *)self)->refs); }
static ULONG WINAPI mtex_release(void *self)
{
    MockD3DTex *t = (MockD3DTex *)self;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->dev) InterlockedDecrement(&t->dev->refs);
        free(t);
    }
    return r;
}
static void WINAPI mtex_getdev(void *self, void **out)
{
    MockD3DTex *t = (MockD3DTex *)self;
    if (out) { InterlockedIncrement(&t->dev->refs); *out = t->dev; }
}
static void WINAPI mtex_getdesc(void *self, T_TEX2D_DESC *d)
{
    if (d) *d = ((MockD3DTex *)self)->desc;
}

static HRESULT WINAPI mdev_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID3D11Device)) {
        *out = self; InterlockedIncrement(&((MockD3DDev *)self)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdev_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3DDev *)self)->refs); }
static ULONG WINAPI mdev_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3DDev *)self)->refs); }
static HRESULT WINAPI mdev_create_tex2d(void *self, const T_TEX2D_DESC *desc, const void *init, void **out)
{
    (void)init;
    MockD3DDev *d = (MockD3DDev *)self;
    if (!desc || !out) return E_INVALIDARG;
    *out = NULL;
    if (d->tried_n < 8) d->tried[d->tried_n++] = desc->BindFlags;
    if (d->mode == 1 && (desc->BindFlags & T_D3D11_BIND_DECODER)) return E_INVALIDARG;
    if (d->mode == 2 && desc->BindFlags != 0) return E_INVALIDARG;
    MockD3DTex *t = (MockD3DTex *)calloc(1, sizeof(*t));
    if (!t) return E_OUTOFMEMORY;
    t->lpVtbl = g_mtex_vtbl;
    t->refs = 1;
    t->dev = d;
    InterlockedIncrement(&d->refs);
    t->desc = *desc;
    d->created_bind = desc->BindFlags;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI mdev_create_srv(void *self, void *res, const T_SRV_DESC *desc, void **out)
{
    (void)self; (void)desc;
    if (!res) return E_INVALIDARG;
    MockD3DTex *t = (MockD3DTex *)res;
    if (!(t->desc.BindFlags & T_D3D11_BIND_SHADER_RESOURCE)) return E_INVALIDARG;
    if (out) *out = NULL;
    return S_OK;
}
static void WINAPI mdev_get_imm_ctx(void *self, void **out)
{
    MockD3DDev *d = (MockD3DDev *)self;
    if (out) { InterlockedIncrement(&d->ctx->refs); *out = d->ctx; }
}

/* Minimal valid 32x32 H.264 Annex-B keyframe (SPS + PPS + IDR) */
static const BYTE kH264KeyFrame[] = {
    0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xc0, 0x0a, 0xda, 0x25, 0xb0, 0x11, 0x00, 0x00, 0x03, 0x00,
    0x01, 0x00, 0x00, 0x03, 0x00, 0x14, 0x0f, 0x12, 0x26, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x68, 0xce,
    0x0f, 0xc8, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x3a, 0x11, 0x8a, 0x00, 0x02, 0x18, 0xf1,
    0xc0, 0x00, 0x40, 0xf6, 0x38, 0x00, 0x08, 0x79, 0x49, 0xd7, 0x5e,
};

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *pfn_MFCreateDXGIDeviceManager)(UINT *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateSourceResolver)(IMFSourceResolver **);
typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamWrapper)(IMFByteStream *, IMFByteStream **);

static pfn_MFStartup fn_MFStartup;
static pfn_MFShutdown fn_MFShutdown;
static pfn_MFCreateMediaType fn_MFCreateMediaType;
static pfn_MFCreateSample fn_MFCreateSample;
static pfn_MFCreateMemoryBuffer fn_MFCreateMemoryBuffer;
static pfn_MFCreateDXGIDeviceManager fn_MFCreateDXGIDeviceManager;
static pfn_MFCreateSourceResolver fn_MFCreateSourceResolver;
static pfn_MFCreateMFByteStreamWrapper fn_MFCreateMFByteStreamWrapper;

typedef struct T_DXGIMgrVtbl {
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
} T_DXGIMgrVtbl;
typedef struct { T_DXGIMgrVtbl *lpVtbl; } T_DXGIMgr;

typedef struct T_DXGIBufVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetResource)(void *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(void *, UINT *);
    HRESULT (WINAPI *GetUnknown)(void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(void *, REFGUID, IUnknown *);
} T_DXGIBufVtbl;
typedef struct { T_DXGIBufVtbl *lpVtbl; } T_DXGIBuf;

static int decode_one_h264_d3d11(IMFTransform *mft, T_DXGIMgr *mgr, void **out_tex)
{
    *out_tex = NULL;
    HRESULT hr = IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)mgr);
    if (hr != S_OK) { CHECK(0, "SET_D3D_MANAGER hr=0x%08lx", (unsigned long)hr); return 0; }
    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0);

    IMFSample *in_s = NULL;
    IMFMediaBuffer *in_b = NULL;
    CHECK(fn_MFCreateSample(&in_s) == S_OK && fn_MFCreateMemoryBuffer(sizeof(kH264KeyFrame), &in_b) == S_OK, "create input sample");
    if (!in_s || !in_b) { if (in_b) IMFMediaBuffer_Release(in_b); if (in_s) IMFSample_Release(in_s); return 0; }
    BYTE *p = NULL;
    if (IMFMediaBuffer_Lock(in_b, &p, NULL, NULL) == S_OK && p) {
        memcpy(p, kH264KeyFrame, sizeof(kH264KeyFrame));
        IMFMediaBuffer_Unlock(in_b);
        IMFMediaBuffer_SetCurrentLength(in_b, sizeof(kH264KeyFrame));
    }
    IMFSample_AddBuffer(in_s, in_b);
    IMFMediaBuffer_Release(in_b);

    hr = IMFTransform_ProcessInput(mft, 0, in_s, 0);
    IMFSample_Release(in_s);
    if (hr == E_NOTIMPL) return -1; /* no FFmpeg in build */
    CHECK(hr == S_OK, "ProcessInput hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK) return 0;

    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_DRAIN, 0);

    MFT_OUTPUT_DATA_BUFFER odb;
    memset(&odb, 0, sizeof(odb));
    DWORD st = 0;
    hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
    if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
        IMFMediaType *ot = NULL;
        if (IMFTransform_GetOutputAvailableType(mft, 0, 0, &ot) == S_OK && ot) {
            IMFTransform_SetOutputType(mft, 0, ot, 0);
            IMFMediaType_Release(ot);
        }
        memset(&odb, 0, sizeof(odb));
        hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
    }
    CHECK(hr == S_OK && odb.pSample != NULL, "ProcessOutput hr=0x%08lx sample=%p", (unsigned long)hr, (void *)odb.pSample);
    if (odb.pEvents) IMFCollection_Release(odb.pEvents);
    if (hr != S_OK || !odb.pSample) return 0;

    IMFMediaBuffer *ob = NULL;
    hr = IMFSample_GetBufferByIndex(odb.pSample, 0, &ob);
    IMFSample_Release(odb.pSample);
    CHECK(hr == S_OK && ob != NULL, "GetBufferByIndex hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !ob) return 0;

    T_DXGIBuf *dxgi = NULL;
    hr = IMFMediaBuffer_QueryInterface(ob, &kIID_IMFDXGIBuffer, (void **)&dxgi);
    IMFMediaBuffer_Release(ob);
    CHECK(hr == S_OK && dxgi != NULL, "QI IMFDXGIBuffer hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !dxgi) return 0;

    hr = dxgi->lpVtbl->GetResource(dxgi, &kIID_ID3D11Texture2D, out_tex);
    dxgi->lpVtbl->Release(dxgi);
    CHECK(hr == S_OK && *out_tex != NULL, "GetResource ID3D11Texture2D hr=0x%08lx", (unsigned long)hr);
    return hr == S_OK && *out_tex != NULL;
}

static void test_battlebit_mft_d3d11_srv(void)
{
    g_step = "bbit_mft_srv";
    for (int i = 0; i < 64; i++) g_mctx_vtbl[i] = (void *)mstub_fail;
    g_mctx_vtbl[0] = (void *)mctx_qi; g_mctx_vtbl[1] = (void *)mctx_addref; g_mctx_vtbl[2] = (void *)mctx_release;
    g_mctx_vtbl[14] = (void *)mctx_map; g_mctx_vtbl[15] = (void *)mctx_unmap;
    g_mctx_vtbl[46] = (void *)mctx_copy; g_mctx_vtbl[48] = (void *)mctx_update;

    for (int i = 0; i < 16; i++) g_mtex_vtbl[i] = (void *)mstub_fail;
    g_mtex_vtbl[0] = (void *)mtex_qi; g_mtex_vtbl[1] = (void *)mtex_addref; g_mtex_vtbl[2] = (void *)mtex_release;
    g_mtex_vtbl[3] = (void *)mtex_getdev; g_mtex_vtbl[10] = (void *)mtex_getdesc;

    for (int i = 0; i < 48; i++) g_mdev_vtbl[i] = (void *)mstub_fail;
    g_mdev_vtbl[0] = (void *)mdev_qi; g_mdev_vtbl[1] = (void *)mdev_addref; g_mdev_vtbl[2] = (void *)mdev_release;
    g_mdev_vtbl[5] = (void *)mdev_create_tex2d; g_mdev_vtbl[7] = (void *)mdev_create_srv;
    g_mdev_vtbl[40] = (void *)mdev_get_imm_ctx;

    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance MSH264DecoderMFT hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    IMFMediaType *in_t = NULL, *out_t = NULL;
    CHECK(fn_MFCreateMediaType(&in_t) == S_OK && fn_MFCreateMediaType(&out_t) == S_OK, "MFCreateMediaType");
    if (!in_t || !out_t) { IMFTransform_Release(mft); return; }
    IMFMediaType_SetGUID(in_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(in_t, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
    CHECK(IMFTransform_SetInputType(mft, 0, in_t, 0) == S_OK, "SetInputType H264");

    IMFMediaType_SetGUID(out_t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(out_t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFMediaType_SetUINT64(out_t, &MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
    CHECK(IMFTransform_SetOutputType(mft, 0, out_t, 0) == S_OK, "SetOutputType NV12");
    IMFMediaType_Release(in_t);
    IMFMediaType_Release(out_t);

    UINT token = 0;
    T_DXGIMgr *mgr = NULL;
    CHECK(fn_MFCreateDXGIDeviceManager(&token, (void **)&mgr) == S_OK && mgr != NULL, "MFCreateDXGIDeviceManager");
    if (!mgr) { IMFTransform_Release(mft); return; }

    MockD3DCtx ctx = { g_mctx_vtbl, 1, 0 };
    MockD3DDev dev = { g_mdev_vtbl, 1, &ctx, 0, { 0 }, 0, 0 };
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, token) == S_OK, "ResetDevice mock");

    /* Mode 0: driver accepts D3D11_BIND_DECODER | D3D11_BIND_SHADER_RESOURCE */
    void *tex = NULL;
    int r = decode_one_h264_d3d11(mft, mgr, &tex);
    if (r == -1) {
        /* No FFmpeg in this build */
        mgr->lpVtbl->Release(mgr);
        IMFTransform_Release(mft);
        return;
    }
    if (r > 0 && tex) {
        CHECK(dev.tried_n == 1 && dev.tried[0] == (T_D3D11_BIND_DECODER | T_D3D11_BIND_SHADER_RESOURCE),
              "mode 0 bind flags: tried_n=%d tried[0]=0x%x want=0x%x",
              dev.tried_n, dev.tried[0], (unsigned)(T_D3D11_BIND_DECODER | T_D3D11_BIND_SHADER_RESOURCE));
        T_SRV_DESC sd = { T_DXGI_FORMAT_R8_UNORM, 4 /* TEXTURE2D */, 0, 1 };
        CHECK(mdev_create_srv(&dev, tex, &sd, NULL) == S_OK, "CreateShaderResourceView on mode 0 texture failed");
        ((IUnknown *)tex)->lpVtbl->Release((IUnknown *)tex);
    }

    /* Mode 1: driver rejects D3D11_BIND_DECODER -> must fall back to D3D11_BIND_SHADER_RESOURCE before 0 */
    dev.mode = 1;
    dev.tried_n = 0;
    dev.created_bind = 0xFFFFFFFFu;
    tex = NULL;
    if (decode_one_h264_d3d11(mft, mgr, &tex) > 0 && tex) {
        CHECK(dev.tried_n == 2 &&
              dev.tried[0] == (T_D3D11_BIND_DECODER | T_D3D11_BIND_SHADER_RESOURCE) &&
              dev.tried[1] == T_D3D11_BIND_SHADER_RESOURCE &&
              dev.created_bind == T_D3D11_BIND_SHADER_RESOURCE,
              "mode 1 fallback: tried_n=%d [0]=0x%x [1]=0x%x created=0x%x",
              dev.tried_n, dev.tried[0], dev.tried[1], dev.created_bind);
        T_SRV_DESC sd = { T_DXGI_FORMAT_R8_UNORM, 4, 0, 1 };
        CHECK(mdev_create_srv(&dev, tex, &sd, NULL) == S_OK, "CreateShaderResourceView on mode 1 fallback texture failed");
        ((IUnknown *)tex)->lpVtbl->Release((IUnknown *)tex);
    }

    /* Mode 2: driver rejects both DECODER and SHADER_RESOURCE -> falls back cleanly to 0 */
    dev.mode = 2;
    dev.tried_n = 0;
    dev.created_bind = 0xFFFFFFFFu;
    tex = NULL;
    if (decode_one_h264_d3d11(mft, mgr, &tex) > 0 && tex) {
        CHECK(dev.tried_n == 3 &&
              dev.tried[0] == (T_D3D11_BIND_DECODER | T_D3D11_BIND_SHADER_RESOURCE) &&
              dev.tried[1] == T_D3D11_BIND_SHADER_RESOURCE &&
              dev.tried[2] == 0u &&
              dev.created_bind == 0u,
              "mode 2 fallback: tried_n=%d [0]=0x%x [1]=0x%x [2]=0x%x created=0x%x",
              dev.tried_n, dev.tried[0], dev.tried[1], dev.tried[2], dev.created_bind);
        ((IUnknown *)tex)->lpVtbl->Release((IUnknown *)tex);
    }

    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, 0);
    mgr->lpVtbl->Release(mgr);
    IMFTransform_Release(mft);
}

/* ============================================================================
 * 2. SIB-PRES-4: CS_CLASSDC rebind & dirty child destruction (src/gdi_region.cpp)
 * ============================================================================ */

typedef int (WINAPI *test_msg_fn)(int what, HWND h);

static LRESULT CALLBACK simple_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static void pump_all(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void test_sib_pres4_gdi_region(void)
{
    g_step = "sib_pres4_gdi";
    HMODULE u = GetModuleHandleW(L"user32.dll");
    test_msg_fn test_msg = (test_msg_fn)(void *)GetProcAddress(u, "TitaniaTestMsg");
    CHECK(test_msg != NULL && test_msg(2, NULL) >= 0, "TITANIA_TEST_HOOKS=1 required for SIB-PRES-4");
    if (!test_msg || test_msg(2, NULL) < 0) return;

    /* 2A: CS_CLASSDC rebind flushes Window A without leaking dirty rect onto Window B */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = simple_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BbitSibPres4ClassDC";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW CS_CLASSDC");

    HWND wA = CreateWindowExW(0, wc.lpszClassName, L"clsA", WS_POPUP | WS_VISIBLE,
                              10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND wB = CreateWindowExW(0, wc.lpszClassName, L"clsB", WS_POPUP | WS_VISIBLE,
                              150, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(wA && wB, "CreateWindowExW CS_CLASSDC pair");
    if (wA && wB) {
        pump_all();
        HDC dcA = GetDC(wA);
        CHECK(dcA != NULL, "GetDC(wA)");
        int seqA0 = test_msg(2, wA);
        int seqB0 = test_msg(2, wB);
        RECT r = { 0, 0, 120, 80 };
        HBRUSH br = CreateSolidBrush(RGB(0x10, 0xE0, 0x20));
        FillRect(dcA, &r, br);
        DeleteObject(br);
        /* Primitive draw stays queued until switch/pump */
        CHECK(test_msg(2, wA) == seqA0, "wA presented prematurely before switch");

        /* Switch shared CS_CLASSDC from wA to wB without ReleaseDC(wA) */
        HDC dcB = GetDC(wB);
        CHECK(dcB == dcA, "CS_CLASSDC returned distinct HDC (%p vs %p)", (void *)dcB, (void *)dcA);
        int seqA1 = test_msg(2, wA);
        CHECK(seqA1 > seqA0, "CS_CLASSDC switch dropped wA dirty rect (%d -> %d)", seqA0, seqA1);

        /* Releasing/pumping wB without drawing on wB must NOT present wB (no leaked dirty flag) */
        ReleaseDC(wB, dcB);
        pump_all();
        int seqB1 = test_msg(2, wB);
        CHECK(seqB1 == seqB0, "CS_CLASSDC switch leaked wA dirty rect onto wB (%d -> %d)", seqB0, seqB1);
    }
    if (wA) DestroyWindow(wA);
    if (wB) DestroyWindow(wB);

    /* 2B: Destroying a dirty child window (plain, CS_OWNDC, CS_CLASSDC) flushes damage to surviving parent */
    WNDCLASSW pwc, cwc_own, cwc_cls;
    memset(&pwc, 0, sizeof(pwc));
    pwc.lpfnWndProc = simple_proc;
    pwc.hInstance = GetModuleHandleW(NULL);
    pwc.lpszClassName = L"BbitSibPres4Parent";
    CHECK(RegisterClassW(&pwc) != 0, "RegisterClassW parent");

    cwc_own = pwc; cwc_own.style = CS_OWNDC; cwc_own.lpszClassName = L"BbitSibPres4ChildOwn";
    cwc_cls = pwc; cwc_cls.style = CS_CLASSDC; cwc_cls.lpszClassName = L"BbitSibPres4ChildCls";
    CHECK(RegisterClassW(&cwc_own) != 0 && RegisterClassW(&cwc_cls) != 0, "RegisterClassW children");

    HWND parent = CreateWindowExW(0, pwc.lpszClassName, L"parent", WS_POPUP | WS_VISIBLE,
                                  10, 120, 200, 120, NULL, NULL, pwc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    if (parent) {
        const WCHAR *classes[3] = { pwc.lpszClassName, cwc_own.lpszClassName, cwc_cls.lpszClassName };
        const char *names[3] = { "cache", "CS_OWNDC", "CS_CLASSDC" };
        for (int i = 0; i < 3; i++) {
            HWND child = CreateWindowExW(0, classes[i], L"c", WS_CHILD | WS_VISIBLE,
                                         10 + i * 50, 10, 40, 40, parent, NULL, pwc.hInstance, NULL);
            CHECK(child != NULL, "CreateWindowExW child %s", names[i]);
            if (!child) continue;
            pump_all();
            HDC cdc = GetDC(child);
            CHECK(cdc != NULL, "GetDC child %s", names[i]);
            int seqP0 = test_msg(2, parent);
            RECT cr = { 0, 0, 40, 40 };
            HBRUSH br = CreateSolidBrush(RGB(0xE0, 0x20, 0x20));
            FillRect(cdc, &cr, br);
            DeleteObject(br);
            DestroyWindow(child);
            int seqP1 = test_msg(2, parent);
            CHECK(seqP1 > seqP0, "DestroyWindow(%s child) dropped dirty damage on parent (%d -> %d)", names[i], seqP0, seqP1);
        }
        DestroyWindow(parent);
    }
}

/* ============================================================================
 * 3. LT-C1-02: AudioClient::GetSharedModeEnginePeriod / InitializeSharedAudioStream TOCTOU
 * ============================================================================ */

typedef struct {
    volatile LONG stop;
    WAVEFORMATEX *wf;
} AudioFlipCtx;

static DWORD WINAPI audio_flip_thread(void *p)
{
    AudioFlipCtx *c = (AudioFlipCtx *)p;
    volatile WORD *tag = &c->wf->wFormatTag;
    volatile DWORD *rate = &c->wf->nSamplesPerSec;
    while (!c->stop) {
        for (int i = 0; i < 64; i++) {
            *tag = 0xFFFEu;
            *rate = 0;
            *tag = WAVE_FORMAT_PCM;
            *rate = 48000;
        }
    }
    return 0;
}

static void test_lt_c1_02_audio_toctou(void)
{
    g_step = "lt_c1_02_audio";
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    IMMDeviceEnumerator_Release(en);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) return;

    IAudioClient3 *ac3 = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3);
    IMMDevice_Release(dev);
    CHECK(hr == S_OK && ac3 != NULL, "Activate IAudioClient3 hr=0x%08lx", (unsigned long)hr);
    if (!ac3) return;

    /* 2 pages: page 1 RW, page 2 NOACCESS. Place 18-byte WAVEFORMATEX right at end of page 1. */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 8192");
    if (!mem) { IAudioClient3_Release(ac3); return; }
    DWORD old_p = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &old_p), "VirtualProtect NOACCESS");

    WAVEFORMATEX *wf = (WAVEFORMATEX *)(mem + 4096 - sizeof(WAVEFORMATEX));
    memset(wf, 0, sizeof(*wf));
    wf->wFormatTag = WAVE_FORMAT_PCM;
    wf->nChannels = 2;
    wf->nSamplesPerSec = 48000;
    wf->wBitsPerSample = 16;
    wf->nBlockAlign = 4;
    wf->nAvgBytesPerSec = 48000 * 4;
    wf->cbSize = 22; /* tail (bytes 18..39) sits on PAGE_NOACCESS! */

    /* Sanity: static EXTENSIBLE straddling PAGE_NOACCESS returns E_POINTER */
    UINT32 d = 0, f = 0, mn = 0, mx = 0;
    wf->wFormatTag = 0xFFFEu;
    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, wf, &d, &f, &mn, &mx) == E_POINTER,
          "truncated WAVEFORMATEXTENSIBLE did not return E_POINTER");
    wf->wFormatTag = WAVE_FORMAT_PCM;
    CHECK(IAudioClient3_GetSharedModeEnginePeriod(ac3, wf, &d, &f, &mn, &mx) == S_OK && d > 0,
          "valid PCM at page boundary failed");

    AudioFlipCtx fc = { 0, wf };
    HANDLE th = CreateThread(NULL, 0, audio_flip_thread, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread audio_flip");
    if (th) {
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 120 || iters < 4000) {
            hr = IAudioClient3_GetSharedModeEnginePeriod(ac3, wf, &d, &f, &mn, &mx);
            CHECK(hr == S_OK || hr == E_POINTER || hr == E_INVALIDARG || hr == AUDCLNT_E_UNSUPPORTED_FORMAT,
                  "unexpected GetSharedModeEnginePeriod hr=0x%08lx", (unsigned long)hr);
            /* Also exercise InitializeSharedAudioStream with invalid period=1 so it never initializes,
             * still hitting validate_format + shared_period_bounds + division path if rate=0 leaks! */
            hr = IAudioClient3_InitializeSharedAudioStream(ac3, 0, 1, wf, NULL);
            CHECK(hr == E_POINTER || hr == E_INVALIDARG || hr == AUDCLNT_E_UNSUPPORTED_FORMAT ||
                  hr == AUDCLNT_E_INVALID_DEVICE_PERIOD,
                  "unexpected InitializeSharedAudioStream hr=0x%08lx", (unsigned long)hr);
            iters++;
            if (iters > 40000) break;
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }

    VirtualFree(mem, 0, MEM_RELEASE);
    IAudioClient3_Release(ac3);
}

/* ============================================================================
 * 4. SIB-BA-28: rtworkq drain_queue & window_queue unwind handover OOM
 * ============================================================================ */

typedef HRESULT (WINAPI *pfn_RtwqStartup)(void);
typedef HRESULT (WINAPI *pfn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *pfn_RtwqAllocateWorkQueue)(DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_RtwqUnlockWorkQueue)(DWORD);
typedef HRESULT (WINAPI *pfn_RtwqCreateAsyncResult)(IUnknown *, IMFAsyncCallback *, IUnknown *, IMFAsyncResult **);
typedef HRESULT (WINAPI *pfn_RtwqPutWorkItem)(DWORD, LONG, IMFAsyncResult *);

typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    int do_exit;
    HANDLE ev_go;
    HANDLE ev_done;
    HANDLE *out_thr;
} RtwqCb;

static HRESULT WINAPI rcb_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) {
        *out = i; IMFAsyncCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rcb_addref(IMFAsyncCallback *i) { return (ULONG)InterlockedIncrement(&((RtwqCb *)i)->refs); }
static ULONG WINAPI rcb_release(IMFAsyncCallback *i) { return (ULONG)InterlockedDecrement(&((RtwqCb *)i)->refs); }
static HRESULT WINAPI rcb_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI rcb_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    (void)r;
    RtwqCb *c = (RtwqCb *)i;
    if (c->ev_go) WaitForSingleObject(c->ev_go, 2000);
    if (c->out_thr) {
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                        c->out_thr, SYNCHRONIZE, FALSE, 0);
    }
    if (c->ev_done) SetEvent(c->ev_done);
    if (c->do_exit) ExitThread(0);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_rcb_vtbl = { rcb_qi, rcb_addref, rcb_release, rcb_params, rcb_invoke };

/* Custom IUnknown state object that signals ev_released when its final Release() runs */
typedef struct {
    IUnknown iface;
    LONG refs;
    HANDLE ev_released;
} TrackedState;

static HRESULT WINAPI ts_qi(IUnknown *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        *out = i; IUnknown_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IUnknown *i) { return (ULONG)InterlockedIncrement(&((TrackedState *)i)->refs); }
static ULONG WINAPI ts_release(IUnknown *i)
{
    TrackedState *t = (TrackedState *)i;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (r == 0 && t->ev_released) SetEvent(t->ev_released);
    return r;
}
static IUnknownVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release };

static void test_sib_ba28_rtworkq(void)
{
    g_step = "sib_ba28_rtworkq";
    HMODULE h_rt = LoadLibraryA("rtworkq.dll");
    CHECK(h_rt != NULL, "LoadLibrary rtworkq.dll");
    if (!h_rt) return;
    pfn_RtwqStartup fn_start = (pfn_RtwqStartup)(void *)GetProcAddress(h_rt, "RtwqStartup");
    pfn_RtwqShutdown fn_shut = (pfn_RtwqShutdown)(void *)GetProcAddress(h_rt, "RtwqShutdown");
    pfn_RtwqAllocateWorkQueue fn_alloc = (pfn_RtwqAllocateWorkQueue)(void *)GetProcAddress(h_rt, "RtwqAllocateWorkQueue");
    pfn_RtwqUnlockWorkQueue fn_unlock = (pfn_RtwqUnlockWorkQueue)(void *)GetProcAddress(h_rt, "RtwqUnlockWorkQueue");
    pfn_RtwqCreateAsyncResult fn_res = (pfn_RtwqCreateAsyncResult)(void *)GetProcAddress(h_rt, "RtwqCreateAsyncResult");
    pfn_RtwqPutWorkItem fn_put = (pfn_RtwqPutWorkItem)(void *)GetProcAddress(h_rt, "RtwqPutWorkItem");
    CHECK(fn_start && fn_shut && fn_alloc && fn_unlock && fn_res && fn_put, "rtworkq exports missing");
    if (!fn_start || !fn_shut || !fn_alloc || !fn_unlock || !fn_res || !fn_put) return;

    CHECK(fn_start() == S_OK, "RtwqStartup");

    /* 4A: WQ_STANDARD (type=0): ExitThread in callback + failed handover must clear q->draining and drop ref */
    {
        DWORD qid = 0;
        CHECK(fn_alloc(0 /* RTWQ_STANDARD_WORKQUEUE */, &qid) == S_OK && qid != 0, "RtwqAllocateWorkQueue STANDARD");
        HANDLE ev_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_item2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE thr1 = NULL;
        RtwqCb cb1 = { { &g_rcb_vtbl }, 1, 1, NULL, ev_started, &thr1 };
        RtwqCb cb2 = { { &g_rcb_vtbl }, 1, 0, NULL, ev_item2, NULL };
        IMFAsyncResult *r1 = NULL, *r2 = NULL;
        CHECK(fn_res(NULL, &cb1.iface, NULL, &r1) == S_OK, "create r1");
        CHECK(fn_res(NULL, &cb2.iface, NULL, &r2) == S_OK, "create r2");
        CHECK(fn_put(qid, 0, r1) == S_OK, "put r1");
        IMFAsyncResult_Release(r1);
        CHECK(WaitForSingleObject(ev_started, 1500) == WAIT_OBJECT_0, "standard item 1 started");
        if (thr1) {
            CHECK(WaitForSingleObject(thr1, 1500) == WAIT_OBJECT_0, "standard worker exited");
            CloseHandle(thr1);
        }
        /* Queue item 2: if q->draining stayed stuck true, item 2 will NEVER run! */
        CHECK(fn_put(qid, 0, r2) == S_OK, "put r2");
        IMFAsyncResult_Release(r2);
        CHECK(WaitForSingleObject(ev_item2, 1500) == WAIT_OBJECT_0,
              "standard item 2 deadlocked (q->draining stuck true after failed handover)");
        CHECK(fn_unlock(qid) == S_OK, "unlock standard queue");
        CloseHandle(ev_started);
        CloseHandle(ev_item2);
    }

    /* 4B: WQ_WINDOW (type=1): ExitThread in callback + failed handover must unref_queue so UnlockWorkQueue frees queued items */
    {
        DWORD wq = 0;
        CHECK(fn_alloc(1 /* RTWQ_WINDOW_WORKQUEUE */, &wq) == S_OK && wq != 0, "RtwqAllocateWorkQueue WINDOW");
        HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_item2_rel = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE thr_w = NULL;
        RtwqCb cb1 = { { &g_rcb_vtbl }, 1, 1, ev_go, ev_started, &thr_w };
        RtwqCb cb2 = { { &g_rcb_vtbl }, 1, 0, NULL, NULL, NULL };
        TrackedState ts2 = { { &g_ts_vtbl }, 1, ev_item2_rel };
        IMFAsyncResult *r1 = NULL, *r2 = NULL;
        CHECK(fn_res(NULL, &cb1.iface, NULL, &r1) == S_OK, "create window r1");
        CHECK(fn_res(NULL, &cb2.iface, &ts2.iface, &r2) == S_OK, "create window r2");
        IUnknown_Release(&ts2.iface); /* now only r2 owns ts2 */

        /* Enqueue r1 (blocks on ev_go), then enqueue r2 behind it in q->items */
        CHECK(fn_put(wq, 0, r1) == S_OK, "put window r1");
        IMFAsyncResult_Release(r1);
        CHECK(fn_put(wq, 0, r2) == S_OK, "put window r2");
        IMFAsyncResult_Release(r2); /* now only q->items owns r2 -> ts2 */

        SetEvent(ev_go);
        CHECK(WaitForSingleObject(ev_started, 1500) == WAIT_OBJECT_0, "window item 1 started");
        if (thr_w) {
            CHECK(WaitForSingleObject(thr_w, 1500) == WAIT_OBJECT_0, "window thread exited");
            CloseHandle(thr_w);
        }
        /* UnlockWorkQueue drops the table ref (2->1 if leaked, 1->0 if fixed -> frees q & releases tr2!) */
        CHECK(fn_unlock(wq) == S_OK, "unlock window queue");
        CHECK(WaitForSingleObject(ev_item2_rel, 1500) == WAIT_OBJECT_0,
              "window queue leaked refcount after failed handover (tr2 never released)");
        CloseHandle(ev_go);
        CloseHandle(ev_started);
        CloseHandle(ev_item2_rel);
    }

    fn_shut();
}

/* ============================================================================
 * 5. LT-C3-03 + SIB-OOM-3 (src/urlmon.cpp:6650-6656, 4766)
 * ============================================================================ */

typedef struct {
    volatile LONG stop;
    void *page;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_thread(void *p)
{
    ProtFlipCtx *c = (ProtFlipCtx *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef struct {
    IInternetZoneManager *zm;
    const GUID *key;
    HRESULT hr0;
    HRESULT hr8k;
} FreshStackPolArgs;

static DWORD WINAPI fresh_stack_set_policy_thread(void *p)
{
    FreshStackPolArgs *a = (FreshStackPolArgs *)p;
    /* Fresh thread with 4 KiB initial stack commit: an unprobed 64 KiB stack frame in
     * SetZoneCustomPolicy would jump past PAGE_GUARD into uncommitted stack and SIGSEGV! */
    a->hr0 = IInternetZoneManager_SetZoneCustomPolicy(a->zm, URLZONE_INTERNET, a->key, NULL, 0, 0);
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 8192);
    if (!buf) { a->hr8k = E_OUTOFMEMORY; return 0; }
    for (int i = 0; i < 8192; i++) buf[i] = (BYTE)(i ^ 0x5A);
    a->hr8k = IInternetZoneManager_SetZoneCustomPolicy(a->zm, URLZONE_INTERNET, a->key, buf, 8192, 0);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}

static void test_urlmon_siblings(void)
{
    g_step = "urlmon_sibs";
    HMODULE h_um = LoadLibraryA("urlmon.dll");
    CHECK(h_um != NULL, "LoadLibrary urlmon.dll");
    if (!h_um) return;

    typedef HRESULT (WINAPI *pfn_CreateZoneMgr)(IServiceProvider *, IInternetZoneManager **, DWORD);
    typedef HRESULT (WINAPI *pfn_CreateFmtEnum)(UINT, FORMATETC *, IEnumFORMATETC **);
    pfn_CreateZoneMgr fn_zm = (pfn_CreateZoneMgr)(void *)GetProcAddress(h_um, "CoInternetCreateZoneManager");
    pfn_CreateFmtEnum fn_fe = (pfn_CreateFmtEnum)(void *)GetProcAddress(h_um, "CreateFormatEnumerator");
    CHECK(fn_zm && fn_fe, "urlmon exports missing");
    if (!fn_zm || !fn_fe) return;

    /* 5A: SetZoneCustomPolicy accepts >16 MiB policy without artificial cap (#4827) */
    IInternetZoneManager *zm = NULL;
    CHECK(fn_zm(NULL, &zm, 0) == S_OK && zm != NULL, "CoInternetCreateZoneManager");
    if (zm) {
        static const GUID kPol = { 0xdeadbeef, 0x1440, 0x4000, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
        const DWORD big_sz = (17u << 20);
        BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc 17 MiB");
        if (big) {
            big[0] = 0x5A;
            big[big_sz - 1] = 0xA5;
            HRESULT hr = IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, big, big_sz, 0);
            CHECK(hr == S_OK, "SetZoneCustomPolicy(17 MiB) hr=0x%08lx want S_OK", (unsigned long)hr);
            if (hr == S_OK) {
                BYTE *got17 = NULL;
                DWORD got17_sz = 0;
                CHECK(IInternetZoneManager_GetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, &got17, &got17_sz, 0) == S_OK &&
                      got17 != NULL && got17_sz == big_sz && got17[0] == 0x5A && got17[big_sz - 1] == 0xA5,
                      "GetZoneCustomPolicy(17 MiB) round-trip mismatch");
                if (got17) CoTaskMemFree(got17);
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
        /* Unreadable pointer with huge size still returns E_POINTER */
        CHECK(IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, (BYTE *)(uintptr_t)0x1000, 0x7FFFFFFFu, 0) == E_POINTER,
              "SetZoneCustomPolicy(bad ptr, huge) want E_POINTER");

        /* Normal small policy round-trip still works */
        BYTE small_in[32];
        for (int i = 0; i < 32; i++) small_in[i] = (BYTE)(0xA0 + i);
        CHECK(IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, small_in, sizeof(small_in), 0) == S_OK,
              "SetZoneCustomPolicy(32B)");
        BYTE *got = NULL;
        DWORD got_sz = 0;
        CHECK(IInternetZoneManager_GetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, &got, &got_sz, 0) == S_OK &&
              got != NULL && got_sz == sizeof(small_in) && memcmp(got, small_in, sizeof(small_in)) == 0,
              "GetZoneCustomPolicy round-trip mismatch");
        if (got) CoTaskMemFree(got);

        /* R1 #1 regression: fresh thread with minimal 4 KiB initial stack commit must not skip PAGE_GUARD */
        {
            static const GUID kPolFresh = { 0xdeadbeef, 0x1440, 0x4001, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08 } };
            FreshStackPolArgs fa = { zm, &kPolFresh, E_FAIL, E_FAIL };
            HANDLE ft = CreateThread(NULL, 4096, fresh_stack_set_policy_thread, &fa, 0, NULL);
            CHECK(ft != NULL, "CreateThread fresh_stack_set_policy");
            if (ft) {
                CHECK(WaitForSingleObject(ft, 2000) == WAIT_OBJECT_0, "fresh stack thread hung/crashed");
                CloseHandle(ft);
            }
            CHECK(fa.hr0 == S_OK && fa.hr8k == S_OK, "fresh stack SetZoneCustomPolicy hr0=0x%08lx hr8k=0x%08lx",
                  (unsigned long)fa.hr0, (unsigned long)fa.hr8k);
            BYTE *g8 = NULL;
            DWORD g8_sz = 0;
            CHECK(IInternetZoneManager_GetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPolFresh, &g8, &g8_sz, 0) == S_OK &&
                  g8 != NULL && g8_sz == 8192 && g8[0] == 0x5A && g8[8191] == (BYTE)(8191 ^ 0x5A),
                  "fresh stack 8 KiB GetZoneCustomPolicy round-trip mismatch");
            if (g8) CoTaskMemFree(g8);
        }
        IInternetZoneManager_Release(zm);
    }

    /* 5B: LT-C3-03: FormatEnumerator::Next under concurrent PAGE_NOACCESS toggle on rgelt */
    FORMATETC fmts[4];
    memset(fmts, 0, sizeof(fmts));
    for (int i = 0; i < 4; i++) {
        fmts[i].cfFormat = (CLIPFORMAT)(CF_TEXT + i);
        fmts[i].dwAspect = DVASPECT_CONTENT;
        fmts[i].lindex = -1;
        fmts[i].tymed = TYMED_HGLOBAL;
    }
    IEnumFORMATETC *en = NULL;
    CHECK(fn_fe(4, fmts, &en) == S_OK && en != NULL, "CreateFormatEnumerator");
    if (en) {
        FORMATETC *rgelt = (FORMATETC *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(rgelt != NULL, "VirtualAlloc rgelt");
        if (rgelt) {
            ProtFlipCtx pc = { 0, rgelt };
            HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &pc, 0, NULL);
            CHECK(th != NULL, "CreateThread prot_flip");
            if (th) {
                DWORD t0 = GetTickCount();
                int iters = 0, saw_ep = 0, saw_ok = 0;
                while (GetTickCount() - t0 < 120 || iters < 2000) {
                    IEnumFORMATETC_Reset(en);
                    ULONG fetched = 99;
                    HRESULT hr = IEnumFORMATETC_Next(en, 4, rgelt, &fetched);
                    if (hr == S_OK) { saw_ok++; CHECK(fetched == 4, "fetched=%lu", (unsigned long)fetched); }
                    else if (hr == E_POINTER) { saw_ep++; }
                    else { CHECK(0, "unexpected FormatEnumerator::Next hr=0x%08lx", (unsigned long)hr); }
                    iters++;
                    if (iters > 20000) break;
                }
                InterlockedExchange(&pc.stop, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
                CHECK(saw_ok > 0 || saw_ep > 0, "FormatEnumerator race ran 0 iterations");
            }
            /* Verify enumerator still clean and functional after race */
            IEnumFORMATETC_Reset(en);
            ULONG fetched = 0;
            CHECK(IEnumFORMATETC_Next(en, 4, rgelt, &fetched) == S_OK && fetched == 4 &&
                  rgelt[0].cfFormat == CF_TEXT && rgelt[3].cfFormat == (CF_TEXT + 3),
                  "FormatEnumerator post-race sanity failed");
            VirtualFree(rgelt, 0, MEM_RELEASE);
        }
        IEnumFORMATETC_Release(en);
    }
}

/* ============================================================================
 * 6. SIB-COM-8 + SIB-IO-4 (src/mfsource.cpp:1238-1259, 1644, 2994)
 * ============================================================================ */

typedef struct {
    IUnknown iface;
    LONG rel_calls;
    int raise_on_rel;
} SentinelObj;

static HRESULT WINAPI sent_qi(IUnknown *i, REFIID iid, void **out) { (void)i;(void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sent_addref(IUnknown *i) { (void)i; return 2; }
static ULONG WINAPI sent_release(IUnknown *i)
{
    SentinelObj *s = (SentinelObj *)i;
    InterlockedIncrement(&s->rel_calls);
    if (s->raise_on_rel) RaiseException(0xE0001440u, 0, 0, NULL);
    return 1;
}
static IUnknownVtbl g_sent_vtbl = { sent_qi, sent_addref, sent_release };

typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG rel_calls;
} FakeFullAttrs;

static void *g_fattrs_vtbl[33];
static BYTE g_nx_dummy[16];
static HRESULT WINAPI fattrs_qi(void *i, REFIID iid, void **out) { (void)i;(void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fattrs_addref(void *i) { return (ULONG)InterlockedIncrement(&((FakeFullAttrs *)i)->refs); }
static ULONG WINAPI fattrs_release(void *i)
{
    FakeFullAttrs *a = (FakeFullAttrs *)i;
    InterlockedIncrement(&a->rel_calls);
    return (ULONG)InterlockedDecrement(&a->refs);
}
static HRESULT WINAPI fattrs_stub(void *i) { (void)i; return E_NOTIMPL; }

/* Bad interface with only 3 vtable slots (passes IUnknown probe, fails 33-slot IMFAttributes probe) */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    int mode; /* 0: dirty *out on E_NOINTERFACE; 1: S_OK short vtable whose Release raises SEH; 2: S_OK full attrs, then QI(Events) corrupts attrs vtable[2] to NX and raises SEH */
    SentinelObj *dirty;
    FakeFullAttrs *fattrs;
} HostileBS;

static HRESULT WINAPI hbs_qi(IMFByteStream *i, REFIID iid, void **out)
{
    HostileBS *b = (HostileBS *)i;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFByteStream)) {
        *out = i; IMFByteStream_AddRef(i); return S_OK;
    }
    if (b->mode == 0) {
        /* Deliberately write dirty unowned object into *out while returning E_NOINTERFACE! */
        *out = &b->dirty->iface;
        return E_NOINTERFACE;
    }
    if (b->mode == 1 && IsEqualGUID(iid, &IID_IMFAttributes)) {
        /* Returns S_OK with a 3-slot vtable object (fails 33-slot IMFAttributes probe) whose Release raises SEH */
        *out = &b->dirty->iface;
        return S_OK;
    }
    if (b->mode == 2 && b->fattrs) {
        if (IsEqualGUID(iid, &IID_IMFAttributes)) {
            InterlockedIncrement(&b->fattrs->refs);
            *out = b->fattrs;
            return S_OK;
        }
        if (IsEqualGUID(iid, &IID_IMFMediaEventGenerator)) {
            /* Corrupt attrs vtable slot 2 to readable non-executable data, then raise SEH so
             * CallRefs unwinds: com_release_safe must skip the NX slot cleanly without DEP AV! */
            b->fattrs->lpVtbl[2] = (void *)g_nx_dummy;
            RaiseException(0xE0001441u, 0, 0, NULL);
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hbs_addref(IMFByteStream *i) { return (ULONG)InterlockedIncrement(&((HostileBS *)i)->refs); }
static ULONG WINAPI hbs_release(IMFByteStream *i) { return (ULONG)InterlockedDecrement(&((HostileBS *)i)->refs); }
static HRESULT WINAPI hbs_caps(IMFByteStream *i, DWORD *c) { (void)i; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI hbs_len(IMFByteStream *i, QWORD *l) { (void)i; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI hbs_setlen(IMFByteStream *i, QWORD l) { (void)i;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI hbs_getpos(IMFByteStream *i, QWORD *p) { (void)i; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI hbs_setpos(IMFByteStream *i, QWORD p) { (void)i;(void)p; return S_OK; }
static HRESULT WINAPI hbs_eos(IMFByteStream *i, BOOL *e) { (void)i; if (e) *e = TRUE; return S_OK; }
static HRESULT WINAPI hbs_read(IMFByteStream *i, BYTE *b, ULONG n, ULONG *g) { (void)i;(void)b;(void)n; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI hbs_bread(IMFByteStream *i, BYTE *b, ULONG n, IMFAsyncCallback *cb, IUnknown *st) { (void)i;(void)b;(void)n;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI hbs_eread(IMFByteStream *i, IMFAsyncResult *r, ULONG *g) { (void)i;(void)r; if (g) *g = 0; return E_NOTIMPL; }
static HRESULT WINAPI hbs_write(IMFByteStream *i, const BYTE *b, ULONG n, ULONG *w) { (void)i;(void)b;(void)n; if (w) *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI hbs_bwrite(IMFByteStream *i, const BYTE *b, ULONG n, IMFAsyncCallback *cb, IUnknown *st) { (void)i;(void)b;(void)n;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI hbs_ewrite(IMFByteStream *i, IMFAsyncResult *r, ULONG *w) { (void)i;(void)r; if (w) *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI hbs_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)i;(void)o;(void)off;(void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI hbs_flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI hbs_close(IMFByteStream *i) { (void)i; return S_OK; }

static IMFByteStreamVtbl g_hbs_vtbl = {
    hbs_qi, hbs_addref, hbs_release, hbs_caps, hbs_len, hbs_setlen, hbs_getpos, hbs_setpos,
    hbs_eos, hbs_read, hbs_bread, hbs_eread, hbs_write, hbs_bwrite, hbs_ewrite, hbs_seek, hbs_flush, hbs_close
};

typedef struct {
    IMFByteStream *in_bs;
    IMFByteStream *out_wrap;
    HRESULT hr;
} WrapCallArgs;

static void call_create_wrapper(void *p)
{
    WrapCallArgs *a = (WrapCallArgs *)p;
    a->hr = fn_MFCreateMFByteStreamWrapper(a->in_bs, &a->out_wrap);
}

/* Loopback HTTP server for SIB-IO-4 connect() EINTR test */
typedef struct {
    SOCKET lsock;
    volatile LONG stop;
} HttpSrvCtx;

static DWORD WINAPI http_srv_thread(void *p)
{
    HttpSrvCtx *s = (HttpSrvCtx *)p;
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\nTEST";
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[512];
        recv(c, buf, sizeof(buf), 0);
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}

typedef struct {
    HANDLE target;
    volatile LONG stop;
} SigSpamCtx;

static DWORD WINAPI sig_spam_thread(void *p)
{
    SigSpamCtx *s = (SigSpamCtx *)p;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        if (SuspendThread(s->target) != (DWORD)-1) ResumeThread(s->target);
        Sleep(1);
    }
    return 0;
}

static void test_mfsource_siblings(void)
{
    /* 6A: SIB-COM-8: ByteStreamWrapper must not Release dirty *out on FAILED QI or double-Release on unwind */
    g_step = "sib_com8_mfsource";
    {
        SentinelObj dirty = { { &g_sent_vtbl }, 0, 0 };
        HostileBS hbs = { { &g_hbs_vtbl }, 1, 0, &dirty, NULL };
        IMFByteStream *wrap = NULL;
        HRESULT hr = fn_MFCreateMFByteStreamWrapper(&hbs.iface, &wrap);
        CHECK(hr == S_OK && wrap != NULL, "MFCreateMFByteStreamWrapper dirty-QI hr=0x%08lx", (unsigned long)hr);
        CHECK(dirty.rel_calls == 0, "ByteStreamWrapper called Release() %ld times on dirty *out after FAILED QI!", (long)dirty.rel_calls);
        if (wrap) {
            /* Wrapper should NOT expose IMFAttributes/IMFMediaEventGenerator/IPropertyStore */
            void *p = NULL;
            CHECK(IMFByteStream_QueryInterface(wrap, &IID_IMFAttributes, &p) == E_NOINTERFACE, "unexpected IMFAttributes");
            CHECK(IMFByteStream_QueryInterface(wrap, &kIID_IPropertyStore, &p) == E_NOINTERFACE, "unexpected IPropertyStore");
            IMFByteStream_Release(wrap);
        }
        CHECK(hbs.refs == 1, "HostileBS refcount leak (%ld)", (long)hbs.refs);
    }
    {
        /* Mode 1: QI(IMFAttributes) returns S_OK with invalid short vtable whose Release raises SEH;
         * must unwind cleanly without double-Release and without leaking HostileBS refcount */
        SentinelObj bad = { { &g_sent_vtbl }, 0, 1 };
        HostileBS hbs = { { &g_hbs_vtbl }, 1, 1, &bad, NULL };
        WrapCallArgs args = { &hbs.iface, NULL, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = bbit_seh_call(call_create_wrapper, &args, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u, "expected SEH unwind from bad attrs Release (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
        CHECK(bad.rel_calls == 1, "bad attrs Release called %ld times (want 1, no double-Release)", (long)bad.rel_calls);
        CHECK(hbs.refs == 1, "HostileBS refcount after SEH unwind=%ld (want 1)", (long)hbs.refs);
    }
    {
        /* R1 #2 regression: CallRefs unwind must use tt::com_release_safe (AppCall + tt_code_callable):
         * if attrs vtable[2] becomes NX before a subsequent QI raises SEH, unwind skips NX jump cleanly
         * and still releases HostileBS cleanly without DEP AV. */
        for (int i = 0; i < 33; i++) g_fattrs_vtbl[i] = (void *)fattrs_stub;
        g_fattrs_vtbl[0] = (void *)fattrs_qi;
        g_fattrs_vtbl[1] = (void *)fattrs_addref;
        g_fattrs_vtbl[2] = (void *)fattrs_release;
        FakeFullAttrs fattrs = { g_fattrs_vtbl, 1, 0 };
        HostileBS hbs = { { &g_hbs_vtbl }, 1, 2, NULL, &fattrs };
        WrapCallArgs args = { &hbs.iface, NULL, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = bbit_seh_call(call_create_wrapper, &args, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u, "R1 #2 NX unwind caught=%d code=0x%lx (want 0xE0001441)", caught, (unsigned long)sn.code);
        CHECK(fattrs.rel_calls == 0, "R1 #2 NX attrs Release should not have run");
        CHECK(hbs.refs == 1, "R1 #2 HostileBS refcount after NX unwind=%ld (want 1)", (long)hbs.refs);
    }

    /* 6B: SIB-IO-4: MediaSource::open must not hang on FIFO URL */
    g_step = "sib_io4_fifo";
    const char *fifo_cwd = getenv("BBIT_FIFO_CWD");
    if (fifo_cwd && fifo_cwd[0]) {
        char old_cwd[MAX_PATH];
        DWORD cl = GetCurrentDirectoryA(sizeof(old_cwd), old_cwd);
        CHECK(SetCurrentDirectoryA(fifo_cwd), "SetCurrentDirectoryA(%s) failed", fifo_cwd);
        IMFSourceResolver *sr = NULL;
        CHECK(fn_MFCreateSourceResolver(&sr) == S_OK && sr != NULL, "MFCreateSourceResolver");
        if (sr) {
            MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
            IUnknown *obj = NULL;
            DWORD t0 = GetTickCount();
            HRESULT hr = IMFSourceResolver_CreateObjectFromURL(sr, L"http://fifo", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj);
            DWORD dt = GetTickCount() - t0;
            CHECK(FAILED(hr) && dt < 1500, "CreateObjectFromURL(http://fifo) hr=0x%08lx dt=%lu ms", (unsigned long)hr, (unsigned long)dt);
            if (obj) IUnknown_Release(obj);
            IMFSourceResolver_Release(sr);
        }
        if (cl > 0 && cl < sizeof(old_cwd)) SetCurrentDirectoryA(old_cwd);
    }

    /* 6C: SIB-IO-4: HTTP byte-stream connect() under SIGUSR1 (EINTR) */
    g_step = "sib_io4_http_eintr";
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            int slen = sizeof(sa);
            if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(ls, 16) == 0 &&
                getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
                unsigned port = ntohs(sa.sin_port);
                HttpSrvCtx srv = { ls, 0 };
                HANDLE hs = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

                HANDLE self_h = NULL;
                DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                &self_h, THREAD_SUSPEND_RESUME, FALSE, 0);
                SigSpamCtx spam = { self_h, 0 };
                HANDLE hsp = self_h ? CreateThread(NULL, 0, sig_spam_thread, &spam, 0, NULL) : NULL;

                IMFSourceResolver *sr = NULL;
                if (fn_MFCreateSourceResolver(&sr) == S_OK && sr) {
                    WCHAR url[128];
                    swprintf(url, 128, L"http://127.0.0.1:%u/test.bin", port);
                    for (int i = 0; i < 6; i++) {
                        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                        IUnknown *obj = NULL;
                        HRESULT hr = IMFSourceResolver_CreateObjectFromURL(sr, url, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
                        CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
                              "HTTP BYTESTREAM iter %d under SIGUSR1 failed: hr=0x%08lx", i, (unsigned long)hr);
                        if (obj) IUnknown_Release(obj);
                    }
                    IMFSourceResolver_Release(sr);
                }

                if (hsp) { InterlockedExchange(&spam.stop, 1); WaitForSingleObject(hsp, 2000); CloseHandle(hsp); }
                if (self_h) CloseHandle(self_h);
                InterlockedExchange(&srv.stop, 1);
                closesocket(ls);
                if (hs) { WaitForSingleObject(hs, 2000); CloseHandle(hs); }
            } else {
                closesocket(ls);
            }
        }
        WSACleanup();
    }
}

int main(void)
{
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, ev_done, 0, NULL);

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    CHECK(h_mfplat != NULL, "LoadLibrary mfplat.dll");
    if (h_mfplat) {
        fn_MFStartup = (pfn_MFStartup)(void *)GetProcAddress(h_mfplat, "MFStartup");
        fn_MFShutdown = (pfn_MFShutdown)(void *)GetProcAddress(h_mfplat, "MFShutdown");
        fn_MFCreateMediaType = (pfn_MFCreateMediaType)(void *)GetProcAddress(h_mfplat, "MFCreateMediaType");
        fn_MFCreateSample = (pfn_MFCreateSample)(void *)GetProcAddress(h_mfplat, "MFCreateSample");
        fn_MFCreateMemoryBuffer = (pfn_MFCreateMemoryBuffer)(void *)GetProcAddress(h_mfplat, "MFCreateMemoryBuffer");
        fn_MFCreateDXGIDeviceManager = (pfn_MFCreateDXGIDeviceManager)(void *)GetProcAddress(h_mfplat, "MFCreateDXGIDeviceManager");
        fn_MFCreateSourceResolver = (pfn_MFCreateSourceResolver)(void *)GetProcAddress(h_mfplat, "MFCreateSourceResolver");
        fn_MFCreateMFByteStreamWrapper = (pfn_MFCreateMFByteStreamWrapper)(void *)GetProcAddress(h_mfplat, "MFCreateMFByteStreamWrapper");
        if (fn_MFStartup) fn_MFStartup(MF_VERSION, MFSTARTUP_FULL);
    }

    test_battlebit_mft_d3d11_srv();
    test_sib_pres4_gdi_region();
    test_lt_c1_02_audio_toctou();
    test_sib_ba28_rtworkq();
    test_urlmon_siblings();
    test_mfsource_siblings();

    if (fn_MFShutdown) fn_MFShutdown();
    CoUninitialize();

    SetEvent(ev_done);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(ev_done);

    if (!g_fails) printf("TEST_BBIT_MFT_SIBS_1440 OK\n");
    return g_fails ? 1 : 0;
}
