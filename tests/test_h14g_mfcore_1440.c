/*
 * Hunt-14 P4A Media Foundation Core regression test (w1440-h14g-mfcore):
 *  - H14G-9  (mfdxgi.cpp): non-LAA i386 host-stack pointers in DxgiBuffer lock2d / ContiguousCopyTo/From / Copy2DTo
 *  - H14G-10 (mfsession.cpp): PresentationClock::poll_proc UnwindUndo(at_end=true) prevents stop_poll() deadlock
 *  - H14G-11 (mfsession.cpp): StandardQualityManager::sync_clock_sink pins this across re-entrant final Release()
 *  - H14G-12 (mfbuffer.cpp): Allocator::init/AllocateSample DXGI device-lock SEH UnwindUndo + uncapped initial/buffers
 *  - H14G-13 (mfbuffer/mfdxgi/mfplay/mfsinks/mfsession): dirty *out not adopted/released on FAILED(hr)
 *  - H14G-14 (mfbuffer/mfsinks/mfsession): Buffer2D/D3D9SurfaceBuffer/Grabber/SampleCopierMFT SEH unlock & probes
 *  - H14G-30 (mfengine.cpp): CanPlayType in_ext TLS UnwindUndo + TransferVideoFrame bad ptr probes
 *  - H14G-31 (mfplay/mfsinks/mfsession): mfplay 37-slot pd probe + Sink::schedule_timer timer_active_ SEH wedge + probes
 *  - H14G-34 (mfplat.cpp): PropVariantToInt64 NaN/ERANGE, PropVariantToUInt64 VT_VECTOR|VT_UI8 & large string, MFTRegister
 *  - H14G-49 (mfplat/mfbuffer/mfsinks): LegacyBuffer GetMaxLength check + MFCreate2D/DXSurface/Allocator/VideoRenderer probes
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>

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

#define MF_E_UNEXPECTED           ((HRESULT)0xC00D36BB)
#define MF_E_INVALIDREQUEST       ((HRESULT)0xC00D36B2)
#define MF_E_CLOCK_NO_TIME_SOURCE ((HRESULT)0xC00D9C41)
#define DXVA2_E_DEVICE_LOCKED     ((HRESULT)0xC00D4A38)
#define HR_ARITH_OVERFLOW         ((HRESULT)0x80070216)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int mf14_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char mf14_seh_land[];
__asm__(
    ".text\n.globl mf14_seh_call\n.def mf14_seh_call; .scl 2; .type 32; .endef\n.seh_proc mf14_seh_call\nmf14_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler mf14_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl mf14_seh_land\nmf14_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION mf14_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, mf14_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct mf14_seh_frame {
    struct mf14_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl mf14_seh_handler(
    EXCEPTION_RECORD *r, struct mf14_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int mf14_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct mf14_seh_frame f;
    f.prev = (struct mf14_seh_frame *)__readfsdword(0);
    f.handler = (void *)mf14_seh_handler;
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
    printf("FAIL: timeout/deadlock in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

static void *g_noaccess;

/* ---- GUIDs ---- */
static const GUID G_IUnknown         = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_ID3D11Device     = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_ID3D12Device     = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID G_ID3D11Texture2D  = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID G_IDirect3DSurface9 = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b } };
static const GUID G_IMFDXGIDeviceManager = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID G_IDirect3DDeviceManager9 = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
static const GUID G_IMFMediaBuffer   = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
static const GUID G_IMF2DBuffer      = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID G_IMF2DBuffer2     = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec } };
static const GUID G_IMFDXGIBuffer    = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };
static const GUID G_IMFVideoSampleAllocatorEx = { 0x545b3a48, 0x3283, 0x4f62, { 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f } };
static const GUID G_IMFPresentationClock = { 0x868ce85c, 0x8ea9, 0x4f55, { 0xab, 0x82, 0xb0, 0x09, 0xa9, 0x10, 0xa8, 0x05 } };
static const GUID G_IMFTimer         = { 0xe56e4cbd, 0x8f70, 0x49d8, { 0xa0, 0xf8, 0xed, 0xb3, 0xd6, 0xab, 0x9b, 0xf2 } };
static const GUID G_IMFMediaSource   = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID G_IMFMediaSink     = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
static const GUID G_IMFClockStateSink = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1, 0x78, 0x8a, 0x5e, 0x09, 0xc3, 0x65, 0x9f } };
static const GUID G_IMFSampleGrabberSinkCallback = { 0x8c7b80bf, 0xee42, 0x4b59, { 0xb1, 0xdf, 0x55, 0x66, 0x8e, 0x1b, 0xdc, 0xa8 } };
static const GUID G_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID G_IID_IMFMediaEngineClassFactory  = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID G_IID_IMFMediaEngineNotify        = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID G_IID_IMFMediaEngineExtension     = { 0x2f69d622, 0x20b5, 0x41e9, { 0xaf, 0xdf, 0x89, 0xce, 0xd1, 0xdd, 0xa0, 0x4e } };
static const GUID G_MF_MEDIA_ENGINE_CALLBACK        = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };
static const GUID G_MF_MEDIA_ENGINE_EXTENSION       = { 0x3109fd46, 0x060d, 0x4b62, { 0x8d, 0xcf, 0xfa, 0xff, 0x81, 0x13, 0x18, 0xd2 } };
static const GUID G_MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT = { 0x5066893c, 0x8cf9, 0x42bc, { 0x8b, 0x8a, 0x47, 0x22, 0x12, 0xe5, 0x27, 0x26 } };
static const GUID G_MF_SAMPLEGRABBERSINK_IGNORE_CLOCK = { 0x0efda2c0, 0x2b69, 0x4e2e, { 0xab, 0x8d, 0x46, 0xdc, 0xbf, 0xf7, 0xd2, 0x5d } };
static const GUID G_MF_SA_BUFFERS_PER_SAMPLE        = { 0x873c5171, 0x1e3d, 0x4e25, { 0x98, 0x8d, 0xb4, 0x33, 0xce, 0x04, 0x19, 0x83 } };
static const GUID G_MF_MT_MAJOR_TYPE                = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID G_MF_MT_SUBTYPE                   = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID G_MF_MT_FRAME_SIZE                = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID G_MFMediaType_Video               = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFVideoFormat_RGB32             = { 0x00000016, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFAudioFormat_PCM               = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static int guid_eq(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(GUID)) == 0; }

/* ---- Generic COM call helper ---- */
#define VT(obj) (*(void ***)(obj))
static ULONG com_addref(void *o) { return ((ULONG (WINAPI *)(void *))VT(o)[1])(o); }
static ULONG com_release(void *o) { return ((ULONG (WINAPI *)(void *))VT(o)[2])(o); }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(o)[0])(o, iid, out); }

/* ---- Loaded MF functions ---- */
static HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
static HRESULT (WINAPI *pMFShutdown)(void);
static HRESULT (WINAPI *pMFCreateAttributes)(void **, UINT32);
static HRESULT (WINAPI *pMFCreateMediaType)(void **);
static HRESULT (WINAPI *pMFCreateSample)(void **);
static HRESULT (WINAPI *pMFCreateMemoryBuffer)(DWORD, void **);
static HRESULT (WINAPI *pMFCreate2DMediaBuffer)(DWORD, DWORD, DWORD, BOOL, void **);
static HRESULT (WINAPI *pMFCreateMediaBufferFromMediaType)(void *, LONGLONG, DWORD, DWORD, void **);
static HRESULT (WINAPI *pMFCreateDXGIDeviceManager)(UINT *, void **);
static HRESULT (WINAPI *pMFCreateDXGISurfaceBuffer)(const GUID *, void *, UINT, BOOL, void **);
static HRESULT (WINAPI *pMFCreateDXSurfaceBuffer)(const GUID *, void *, BOOL, void **);
static HRESULT (WINAPI *pMFCreateVideoSampleAllocatorEx)(const GUID *, void **);
static HRESULT (WINAPI *pMFCreateLegacyMediaBufferOnMFMediaBuffer)(void *, void *, DWORD, void **);
static HRESULT (WINAPI *pMFTRegister)(GUID, GUID, const WCHAR *, UINT, UINT, const void *, UINT, const void *, void *);
static HRESULT (WINAPI *pMFCreatePresentationClock)(void **);
static HRESULT (WINAPI *pMFCreateStandardQualityManager)(void **);
static HRESULT (WINAPI *pMFCreateSampleGrabberSinkActivate)(void *, void *, void **);
static HRESULT (WINAPI *pMFCreateAudioRenderer)(void *, void **);
static HRESULT (WINAPI *pMFCreateVideoRenderer)(const GUID *, void **);
static HRESULT (WINAPI *pMFCreateSampleCopierMFT)(void **);
static HRESULT (WINAPI *pMFTranscodeGetAudioOutputAvailableTypes)(const GUID *, DWORD, void *, void **);
static HRESULT (WINAPI *pMFCreateSequencerSource)(void *, void **);
static HRESULT (WINAPI *pMFPCreateMediaPlayer)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
static HRESULT (WINAPI *pPropVariantToInt64)(const void *, LONGLONG *);
static HRESULT (WINAPI *pPropVariantToUInt64)(const void *, ULONGLONG *);
static HRESULT (WINAPI *pPropVariantToDouble)(const void *, double *);
static HRESULT (WINAPI *pCoInitializeEx)(void *, DWORD);
static void    (WINAPI *pCoUninitialize)(void);
static HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static WCHAR * (WINAPI *pSysAllocString)(const WCHAR *);
static void    (WINAPI *pSysFreeString)(WCHAR *);

/* ==================================================================
 * 1. H14G-9 & H14G-13 (mfdxgi.cpp): DxgiBuffer ContiguousCopyTo/From
 *    + ResetDevice / map dirty *out
 * ================================================================== */
typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; } M_TEX_DESC;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } M_MAPPED;

typedef struct M_D3D11Ctx { void **vt; LONG refs; void *buf; UINT pitch; int mapped; } M_D3D11Ctx;
typedef struct M_D3D11Dev { void **vt; LONG refs; M_D3D11Ctx *ctx; int fail_create_dirty; int raise_create; int raise_release; } M_D3D11Dev;
typedef struct M_D3D11Tex { void **vt; LONG refs; M_D3D11Dev *dev; M_TEX_DESC desc; } M_D3D11Tex;

static HRESULT WINAPI m_unk_qi_self(void *self, const GUID *iid, void **out) {
    (void)iid; *out = self; com_addref(self); return S_OK;
}
static ULONG WINAPI m_ctx_addref(M_D3D11Ctx *c) { return InterlockedIncrement(&c->refs); }
static ULONG WINAPI m_ctx_release(M_D3D11Ctx *c) { return InterlockedDecrement(&c->refs); }
static HRESULT WINAPI m_ctx_map(M_D3D11Ctx *c, void *res, UINT sub, UINT mode, UINT flags, M_MAPPED *out) {
    (void)res; (void)sub; (void)mode; (void)flags;
    out->pData = c->buf; out->RowPitch = c->pitch; out->DepthPitch = c->pitch * 4;
    c->mapped++;
    return S_OK;
}
static void WINAPI m_ctx_unmap(M_D3D11Ctx *c, void *res, UINT sub) { (void)res; (void)sub; c->mapped--; }
static void WINAPI m_ctx_copy_sub(M_D3D11Ctx *c, void *d, UINT ds, UINT x, UINT y, UINT z, void *s, UINT ss, const void *box) {
    (void)c; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)s; (void)ss; (void)box;
}
static void WINAPI m_noop(void) {}

static void *g_ctx_vt[64];
static void init_ctx_vt(void) {
    for (int i = 0; i < 64; i++) g_ctx_vt[i] = (void *)m_noop;
    g_ctx_vt[0] = (void *)m_unk_qi_self; g_ctx_vt[1] = (void *)m_ctx_addref; g_ctx_vt[2] = (void *)m_ctx_release;
    g_ctx_vt[14] = (void *)m_ctx_map; g_ctx_vt[15] = (void *)m_ctx_unmap; g_ctx_vt[46] = (void *)m_ctx_copy_sub;
}

static HRESULT WINAPI m_dev_qi(M_D3D11Dev *d, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_ID3D11Device)) {
        *out = d; InterlockedIncrement(&d->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI m_dev_addref(M_D3D11Dev *d) { return InterlockedIncrement(&d->refs); }
static ULONG WINAPI m_dev_release(M_D3D11Dev *d) {
    ULONG r = InterlockedDecrement(&d->refs);
    if (d->raise_release) { d->raise_release = 0; RaiseException(0xE0001413u, 0, 0, NULL); }
    return r;
}
static HRESULT WINAPI m_dev_create_tex2d(M_D3D11Dev *d, const M_TEX_DESC *desc, const void *init, void **out) {
    (void)desc; (void)init;
    if (d->raise_create) RaiseException(0xE0001412u, 0, 0, NULL);
    if (d->fail_create_dirty) { *out = (void *)(uintptr_t)0xDEAD0001u; return E_FAIL; }
    *out = NULL; return E_FAIL;
}
static void WINAPI m_dev_get_ctx(M_D3D11Dev *d, void **out) {
    *out = d->ctx; InterlockedIncrement(&d->ctx->refs);
}
static void *g_dev_vt[48];
static void init_dev_vt(void) {
    for (int i = 0; i < 48; i++) g_dev_vt[i] = (void *)m_noop;
    g_dev_vt[0] = (void *)m_dev_qi; g_dev_vt[1] = (void *)m_dev_addref; g_dev_vt[2] = (void *)m_dev_release;
    g_dev_vt[5] = (void *)m_dev_create_tex2d; g_dev_vt[40] = (void *)m_dev_get_ctx;
}

static HRESULT WINAPI m_tex_qi(M_D3D11Tex *t, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_ID3D11Texture2D)) {
        *out = t; InterlockedIncrement(&t->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_tex_addref(M_D3D11Tex *t) { return InterlockedIncrement(&t->refs); }
static ULONG WINAPI m_tex_release(M_D3D11Tex *t) { return InterlockedDecrement(&t->refs); }
static void WINAPI m_tex_get_dev(M_D3D11Tex *t, void **out) { *out = t->dev; InterlockedIncrement(&t->dev->refs); }
static void WINAPI m_tex_get_desc(M_D3D11Tex *t, M_TEX_DESC *d) { *d = t->desc; }
static void *g_tex_vt[16];
static void init_tex_vt(void) {
    for (int i = 0; i < 16; i++) g_tex_vt[i] = (void *)m_noop;
    g_tex_vt[0] = (void *)m_tex_qi; g_tex_vt[1] = (void *)m_tex_addref; g_tex_vt[2] = (void *)m_tex_release;
    g_tex_vt[3] = (void *)m_tex_get_dev; g_tex_vt[10] = (void *)m_tex_get_desc;
}

/* Dirty-out QI object for ResetDevice (H14G-13) and SetDirectXManager (H14G-13) */
typedef struct M_DirtyQi { void **vt; LONG refs; int d3d12_ok; int d3d9_mgr_ok; } M_DirtyQi;
static HRESULT WINAPI m_dirty_qi(M_DirtyQi *o, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_ID3D11Device) || guid_eq(iid, &G_IMFDXGIDeviceManager)) {
        *out = (void *)(uintptr_t)0xDEAD0001u;
        return E_NOINTERFACE;
    }
    if ((o->d3d12_ok && guid_eq(iid, &G_ID3D12Device)) ||
        (o->d3d9_mgr_ok && guid_eq(iid, &G_IDirect3DDeviceManager9))) {
        *out = o; InterlockedIncrement(&o->refs); return S_OK;
    }
    *out = (void *)(uintptr_t)0xDEAD0002u;
    return E_NOINTERFACE;
}
static ULONG WINAPI m_dirty_addref(M_DirtyQi *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI m_dirty_release(M_DirtyQi *o) { return InterlockedDecrement(&o->refs); }
static void *g_dirty_vt[12];

static void test_h14g9_13_mfdxgi(void)
{
    g_step = "H14G-9/13 mfdxgi";
    init_ctx_vt(); init_dev_vt(); init_tex_vt();
    for (int i = 0; i < 12; i++) g_dirty_vt[i] = (void *)m_noop;
    g_dirty_vt[0] = (void *)m_dirty_qi; g_dirty_vt[1] = (void *)m_dirty_addref; g_dirty_vt[2] = (void *)m_dirty_release;

    BYTE pixels[4 * 16];
    memset(pixels, 0x5A, sizeof pixels);
    M_D3D11Ctx ctx = { g_ctx_vt, 1, pixels, 16, 0 };
    M_D3D11Dev dev = { g_dev_vt, 1, &ctx, 0, 0, 0 };
    M_D3D11Tex tex = { g_tex_vt, 1, &dev, { 4, 4, 1, 1, 28 /* R8G8B8A8 */, 1, 0, 3 /* STAGING */, 0, 0x30000u, 0 } };

    void *buf = NULL, *b2d = NULL;
    HRESULT hr = pMFCreateDXGISurfaceBuffer(&G_ID3D11Texture2D, &tex, 0, FALSE, &buf);
    CHECK(hr == S_OK && buf, "MFCreateDXGISurfaceBuffer hr=0x%lx", (unsigned long)hr);
    if (buf) {
        hr = com_qi(buf, &G_IMF2DBuffer2, &b2d);
        CHECK(hr == S_OK && b2d, "QI IMF2DBuffer2 hr=0x%lx", (unsigned long)hr);
        if (b2d) {
            BYTE out_px[64];
            memset(out_px, 0, sizeof out_px);
            /* ContiguousCopyTo calls b->lock2d with host-stack &p, &pitch (H14G-9 on non-LAA i386!) */
            hr = ((HRESULT (WINAPI *)(void *, BYTE *, DWORD))VT(b2d)[8])(b2d, out_px, sizeof out_px);
            CHECK(hr == S_OK && out_px[0] == 0x5A && out_px[63] == 0x5A,
                  "H14G-9 ContiguousCopyTo hr=0x%lx b0=0x%02x", (unsigned long)hr, out_px[0]);
            BYTE in_px[64];
            memset(in_px, 0xA5, sizeof in_px);
            hr = ((HRESULT (WINAPI *)(void *, const BYTE *, DWORD))VT(b2d)[9])(b2d, in_px, sizeof in_px);
            CHECK(hr == S_OK && pixels[0] == 0xA5, "H14G-9 ContiguousCopyFrom hr=0x%lx", (unsigned long)hr);
            com_release(b2d);
        }
        com_release(buf);
    }

    /* H14G-13: DxgiBuffer::map CreateTexture2D fails with dirty *out -> must not release garbage in ~DxgiBuffer */
    M_D3D11Dev dev2 = { g_dev_vt, 1, &ctx, 1, 0 };
    M_D3D11Tex tex2 = { g_tex_vt, 1, &dev2, { 4, 4, 1, 1, 28, 1, 0, 0 /* DEFAULT */, 0, 0, 0 } };
    buf = NULL;
    hr = pMFCreateDXGISurfaceBuffer(&G_ID3D11Texture2D, &tex2, 0, FALSE, &buf);
    CHECK(hr == S_OK && buf, "MFCreateDXGISurfaceBuffer default tex hr=0x%lx", (unsigned long)hr);
    if (buf) {
        BYTE *p = NULL;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(buf)[3])(buf, &p, NULL, NULL);
        CHECK(FAILED(hr), "Lock expected failure on failing CreateTexture2D, got 0x%lx", (unsigned long)hr);
        com_release(buf); /* would crash on dirty staging_ */
    }

    /* H14G-13: DeviceManager::ResetDevice with dirty *out on failed D3D11 + failed D3D12 */
    UINT tok = 0; void *dm = NULL;
    hr = pMFCreateDXGIDeviceManager(&tok, &dm);
    CHECK(hr == S_OK && dm, "MFCreateDXGIDeviceManager hr=0x%lx", (unsigned long)hr);
    if (dm) {
        M_DirtyQi dqi = { g_dirty_vt, 1, 0, 0 };
        hr = ((HRESULT (WINAPI *)(void *, void *, UINT))VT(dm)[7])(dm, &dqi, tok);
        CHECK(hr == E_INVALIDARG, "H14G-13 ResetDevice dirty-fail hr=0x%lx", (unsigned long)hr);
        com_release(dm);
    }
}

/* ==================================================================
 * 2. H14G-10 (mfsession.cpp): PresentationClock::poll_proc ExitThread
 *    must not deadlock stop_poll()
 * ================================================================== */
typedef struct M_TimeSrc { void **vt; LONG refs; HANDLE hit_ev; int exit_on_call; } M_TimeSrc;
static HRESULT WINAPI m_ts_qi(M_TimeSrc *s, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IMFClockStateSink)) { *out = NULL; return E_NOINTERFACE; }
    *out = s; InterlockedIncrement(&s->refs); return S_OK;
}
static ULONG WINAPI m_ts_addref(M_TimeSrc *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI m_ts_release(M_TimeSrc *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI m_ts_caps(M_TimeSrc *s, DWORD *c) { (void)s; *c = 2; return S_OK; }
static HRESULT WINAPI m_ts_corr(M_TimeSrc *s, DWORD r, LONGLONG *clk, LONGLONG *sys) {
    (void)r;
    *clk = 0; *sys = 0;
    if (s->exit_on_call) {
        s->exit_on_call = 0;
        SetEvent(s->hit_ev);
        ExitThread(0);
    }
    return S_OK;
}
static HRESULT WINAPI m_ts_ck(M_TimeSrc *s, DWORD *k) { (void)s; *k = 0; return S_OK; }
static HRESULT WINAPI m_ts_state(M_TimeSrc *s, DWORD r, DWORD *st) { (void)s; (void)r; *st = 1; return S_OK; }
static HRESULT WINAPI m_ts_props(M_TimeSrc *s, void *p) { (void)s; memset(p, 0, 48); return S_OK; }
static HRESULT WINAPI m_ts_under(M_TimeSrc *s, void **u) { (void)s; *u = NULL; return E_NOINTERFACE; }
static void *g_ts_vt[9] = {
    (void *)m_ts_qi, (void *)m_ts_addref, (void *)m_ts_release,
    (void *)m_ts_caps, (void *)m_ts_corr, (void *)m_ts_ck,
    (void *)m_ts_state, (void *)m_ts_props, (void *)m_ts_under
};

typedef struct M_AsyncCb { void **vt; LONG refs; } M_AsyncCb;
static HRESULT WINAPI m_cb_qi(M_AsyncCb *c, const GUID *iid, void **out) { (void)iid; *out = c; InterlockedIncrement(&c->refs); return S_OK; }
static ULONG WINAPI m_cb_addref(M_AsyncCb *c) { return InterlockedIncrement(&c->refs); }
static ULONG WINAPI m_cb_release(M_AsyncCb *c) { return InterlockedDecrement(&c->refs); }
static HRESULT WINAPI m_cb_getp(M_AsyncCb *c, DWORD *f, DWORD *q) { (void)c; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI m_cb_invoke(M_AsyncCb *c, void *r) { (void)c; (void)r; return S_OK; }
static void *g_cb_vt[5] = { (void *)m_cb_qi, (void *)m_cb_addref, (void *)m_cb_release, (void *)m_cb_getp, (void *)m_cb_invoke };

static void test_h14g10_clock_poll_unwind(void)
{
    g_step = "H14G-10 PresentationClock::poll_proc";
    void *clk = NULL, *tmr = NULL;
    HRESULT hr = pMFCreatePresentationClock(&clk);
    CHECK(hr == S_OK && clk, "MFCreatePresentationClock hr=0x%lx", (unsigned long)hr);
    if (!clk) return;

    M_TimeSrc ts = { g_ts_vt, 1, CreateEventA(NULL, TRUE, FALSE, NULL), 1 };
    M_AsyncCb cb = { g_cb_vt, 1 };
    hr = ((HRESULT (WINAPI *)(void *, void *))VT(clk)[8])(clk, &ts); /* SetTimeSource */
    CHECK(hr == S_OK, "SetTimeSource hr=0x%lx", (unsigned long)hr);

    hr = ((HRESULT (WINAPI *)(void *, LONGLONG))VT(clk)[13])(clk, 0); /* Start */
    CHECK(hr == S_OK, "Clock Start hr=0x%lx", (unsigned long)hr);

    hr = com_qi(clk, &G_IMFTimer, &tmr);
    CHECK(hr == S_OK && tmr, "QI IMFTimer hr=0x%lx", (unsigned long)hr);
    void *key = NULL;
    if (tmr) {
        hr = ((HRESULT (WINAPI *)(void *, DWORD, LONGLONG, void *, void *, void **))VT(tmr)[3])(tmr, 0, 100000000LL, &cb, NULL, &key);
        CHECK(hr == S_OK, "SetTimer hr=0x%lx", (unsigned long)hr);
    }

    DWORD w = WaitForSingleObject(ts.hit_ev, 2000);
    CHECK(w == WAIT_OBJECT_0, "poll_proc did not invoke GetCorrelatedTime");
    Sleep(30); /* let poll_proc ExitThread finish unwinding */

    /* On golden, Stop() -> stop_poll() deadlocks forever here (watchdog kills test). */
    hr = ((HRESULT (WINAPI *)(void *))VT(clk)[14])(clk); /* Stop */
    CHECK(hr == S_OK, "H14G-10 Clock Stop after poll_proc ExitThread hr=0x%lx", (unsigned long)hr);

    if (key) com_release(key);
    if (tmr) com_release(tmr);
    com_release(clk);
    CHECK(cb.refs == 1, "H14G-10 PresentationClock leaked timer callback ref (%ld)", (long)cb.refs);
    CloseHandle(ts.hit_ev);
}

/* ==================================================================
 * 3. H14G-11 (mfsession.cpp): StandardQualityManager::sync_clock_sink
 *    unpinned `this` UAF on re-entrant final Release()
 * ================================================================== */
typedef struct M_ReentClock { void **vt; LONG refs; void *qm; int drop_in_add; int added; } M_ReentClock;
static HRESULT WINAPI m_rc_qi(M_ReentClock *c, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IMFPresentationClock)) {
        *out = c; InterlockedIncrement(&c->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_rc_addref(M_ReentClock *c) { return InterlockedIncrement(&c->refs); }
static ULONG WINAPI m_rc_release(M_ReentClock *c) { return InterlockedDecrement(&c->refs); }
static HRESULT WINAPI m_rc_add_sink(M_ReentClock *c, void *sink) {
    (void)sink;
    c->added++;
    if (c->drop_in_add && c->qm) {
        void *q = c->qm;
        c->qm = NULL;
        c->drop_in_add = 0;
        /* Drop the caller's last reference to StandardQualityManager inside AddClockStateSink! */
        ULONG r = com_release(q);
        CHECK(r >= 1, "H14G-11 sync_clock_sink did not pin this (Release returned %lu)", (unsigned long)r);
    }
    return S_OK;
}
static HRESULT WINAPI m_rc_rem_sink(M_ReentClock *c, void *sink) { (void)c; (void)sink; return S_OK; }
static HRESULT WINAPI m_rc_ok(void *self) { (void)self; return S_OK; }
static void *g_rc_vt[16];

static void test_h14g11_quality_mgr_uaf(void)
{
    g_step = "H14G-11 StandardQualityManager::sync_clock_sink";
    for (int i = 0; i < 16; i++) g_rc_vt[i] = (void *)m_rc_ok;
    g_rc_vt[0] = (void *)m_rc_qi; g_rc_vt[1] = (void *)m_rc_addref; g_rc_vt[2] = (void *)m_rc_release;
    g_rc_vt[11] = (void *)m_rc_add_sink; g_rc_vt[12] = (void *)m_rc_rem_sink;

    void *qm = NULL;
    HRESULT hr = pMFCreateStandardQualityManager(&qm);
    CHECK(hr == S_OK && qm, "MFCreateStandardQualityManager hr=0x%lx", (unsigned long)hr);
    if (!qm) return;

    M_ReentClock clk = { g_rc_vt, 1, qm, 1, 0 };
    hr = ((HRESULT (WINAPI *)(void *, void *))VT(qm)[4])(qm, &clk); /* NotifyPresentationClock */
    CHECK(hr == S_OK && clk.added == 1, "NotifyPresentationClock hr=0x%lx added=%d", (unsigned long)hr, clk.added);
    CHECK(clk.refs == 1, "H14G-11 clock refs leaked after QM destroyed (%ld)", (long)clk.refs);
}

/* ==================================================================
 * 4. H14G-12 & H14G-13 (mfbuffer.cpp): Allocator uncapped counts,
 *    dirty SetDirectXManager, DXGI device-lock SEH UnwindUndo
 * ================================================================== */
struct alloc_seh_ctx { void *alloc; void *mt; };
static void alloc_init_seh_fn(void *p) {
    struct alloc_seh_ctx *c = (struct alloc_seh_ctx *)p;
    ((HRESULT (WINAPI *)(void *, DWORD, DWORD, void *, void *))VT(c->alloc)[7])(c->alloc, 1, 2, NULL, c->mt);
}

static void test_h14g12_13_allocator(void)
{
    g_step = "H14G-12/13 Allocator";
    void *alloc = NULL, *mt = NULL, *attrs = NULL;
    HRESULT hr = pMFCreateVideoSampleAllocatorEx(&G_IMFVideoSampleAllocatorEx, &alloc);
    CHECK(hr == S_OK && alloc, "MFCreateVideoSampleAllocatorEx hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateMediaType(&mt);
    CHECK(hr == S_OK && mt, "MFCreateMediaType hr=0x%lx", (unsigned long)hr);
    if (!alloc || !mt) return;

    ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Video);
    ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_SUBTYPE, &G_MFVideoFormat_RGB32);
    ((HRESULT (WINAPI *)(void *, const GUID *, ULONGLONG))VT(mt)[22])(mt, &G_MF_MT_FRAME_SIZE, ((ULONGLONG)4 << 32) | 4);

    /* H14G-12: uncapped initial count must fail cleanly (not OOM-abort / hang) */
    hr = ((HRESULT (WINAPI *)(void *, DWORD, DWORD, void *, void *))VT(alloc)[7])(alloc, 0x10000000u, 0x10000000u, NULL, mt);
    CHECK(hr == E_OUTOFMEMORY, "H14G-12 huge initial hr=0x%lx", (unsigned long)hr);

    /* H14G-12: uncapped MF_SA_BUFFERS_PER_SAMPLE must fail cleanly */
    hr = pMFCreateAttributes(&attrs, 1);
    if (hr == S_OK && attrs) {
        ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))VT(attrs)[21])(attrs, &G_MF_SA_BUFFERS_PER_SAMPLE, 0x10000000u);
        hr = ((HRESULT (WINAPI *)(void *, DWORD, DWORD, void *, void *))VT(alloc)[7])(alloc, 1, 1, attrs, mt);
        CHECK(hr == E_OUTOFMEMORY, "H14G-12 huge buffers_per_sample hr=0x%lx", (unsigned long)hr);
        com_release(attrs);
    }

    /* H14G-13: SetDirectXManager with failed DXGI QI writing dirty *out + succeeding D3D9 QI */
    M_DirtyQi dqi = { g_dirty_vt, 1, 0, 1 };
    hr = ((HRESULT (WINAPI *)(void *, void *))VT(alloc)[3])(alloc, &dqi);
    CHECK(hr == S_OK, "H14G-13 SetDirectXManager d3d9 fallback hr=0x%lx", (unsigned long)hr);
    hr = ((HRESULT (WINAPI *)(void *, void *))VT(alloc)[3])(alloc, NULL); /* clears dxgi_/d3d9_: crashes if dirty m adopted! */
    CHECK(hr == S_OK, "H14G-13 SetDirectXManager(NULL) hr=0x%lx", (unsigned long)hr);

    /* H14G-12: SEH inside CreateTexture2D must NOT permanently lock DXGI device manager */
    UINT tok = 0; void *dm = NULL;
    hr = pMFCreateDXGIDeviceManager(&tok, &dm);
    CHECK(hr == S_OK && dm, "MFCreateDXGIDeviceManager hr=0x%lx", (unsigned long)hr);
    if (dm) {
        BYTE px[64];
        M_D3D11Ctx ctx = { g_ctx_vt, 1, px, 16, 0 };
        M_D3D11Dev dev = { g_dev_vt, 1, &ctx, 0, 1 /* raise_create */, 0 };
        hr = ((HRESULT (WINAPI *)(void *, void *, UINT))VT(dm)[7])(dm, &dev, tok);
        CHECK(hr == S_OK, "ResetDevice hr=0x%lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, void *))VT(alloc)[3])(alloc, dm);
        CHECK(hr == S_OK, "SetDirectXManager(dm) hr=0x%lx", (unsigned long)hr);

        struct alloc_seh_ctx sctx = { alloc, mt };
        struct seh_node sn = { 0, 0 };
        int caught = mf14_seh_call(alloc_init_seh_fn, &sctx, &sn);
        CHECK(caught && sn.code == 0xE0001412u, "H14G-12 expected SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);

        /* Verify DXGI device manager is NOT deadlocked: OpenDeviceHandle + LockDevice(block=FALSE) must succeed! */
        HANDLE dh = NULL;
        hr = ((HRESULT (WINAPI *)(void *, HANDLE *))VT(dm)[6])(dm, &dh);
        CHECK(hr == S_OK && dh, "OpenDeviceHandle after SEH hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && dh) {
            void *ldev = NULL;
            hr = ((HRESULT (WINAPI *)(void *, HANDLE, const GUID *, void **, BOOL))VT(dm)[5])(dm, dh, &G_ID3D11Device, &ldev, FALSE);
            CHECK(hr == S_OK && ldev, "H14G-12 LockDevice(non-blocking) deadlocked! hr=0x%lx", (unsigned long)hr);
            if (ldev) com_release(ldev);
            if (hr == S_OK) ((HRESULT (WINAPI *)(void *, HANDLE, BOOL))VT(dm)[9])(dm, dh, FALSE);
            ((HRESULT (WINAPI *)(void *, HANDLE))VT(dm)[3])(dm, dh);
        }

        /* Review #5: SEH inside device->Release() during unlock_device must NOT deadlock DXGI LockDevice! */
        dev.raise_create = 0;
        dev.fail_create_dirty = 1;
        dev.raise_release = 1;
        sn.code = 0; sn.caught = 0;
        caught = mf14_seh_call(alloc_init_seh_fn, &sctx, &sn);
        CHECK(caught && sn.code == 0xE0001413u, "H14G-12 device->Release SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        dh = NULL;
        hr = ((HRESULT (WINAPI *)(void *, HANDLE *))VT(dm)[6])(dm, &dh);
        CHECK(hr == S_OK && dh, "OpenDeviceHandle after device->Release SEH hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && dh) {
            void *ldev = NULL;
            hr = ((HRESULT (WINAPI *)(void *, HANDLE, const GUID *, void **, BOOL))VT(dm)[5])(dm, dh, &G_ID3D11Device, &ldev, FALSE);
            CHECK(hr == S_OK && ldev, "H14G-12 LockDevice deadlocked after device->Release SEH! hr=0x%lx", (unsigned long)hr);
            if (ldev) com_release(ldev);
            if (hr == S_OK) ((HRESULT (WINAPI *)(void *, HANDLE, BOOL))VT(dm)[9])(dm, dh, FALSE);
            ((HRESULT (WINAPI *)(void *, HANDLE))VT(dm)[3])(dm, dh);
        }
        com_release(dm);
    }

    com_release(mt);
    com_release(alloc);
}

/* ==================================================================
 * 5. H14G-14 (mfbuffer/mfsinks/mfsession): Buffer2D/D3D9SurfaceBuffer/
 *    Grabber/SampleCopierMFT SEH unlock & bad-pointer probes
 * ================================================================== */
typedef struct { DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality, Width, Height; } M_D3D9_DESC;
typedef struct { INT Pitch; void *pBits; } M_D3D9_LRECT;
typedef struct M_D3D9Surf {
    void **vt; LONG refs; void *bits; int unlocked;
    INT pitch;
    void *parent_buf;
    void *parent_b2d;
    int drop_ext_in_lock;
    int check_in_unlock;
    LONG refs_in_unlock;
    HRESULT reent_lock_hr;
    HRESULT reent_lock2d_hr;
} M_D3D9Surf;
static HRESULT WINAPI m_s9_qi(M_D3D9Surf *s, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IDirect3DSurface9)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_s9_addref(M_D3D9Surf *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI m_s9_release(M_D3D9Surf *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI m_s9_desc(M_D3D9Surf *s, M_D3D9_DESC *d) {
    (void)s; memset(d, 0, sizeof *d); d->Format = 21 /* D3DFMT_A8R8G8B8 */; d->Width = 4; d->Height = 4; return S_OK;
}
static HRESULT WINAPI m_s9_lock(M_D3D9Surf *s, M_D3D9_LRECT *r, const RECT *rc, DWORD fl) {
    (void)rc; (void)fl;
    if (s->drop_ext_in_lock && s->parent_buf) {
        s->drop_ext_in_lock = 0;
        com_release(s->parent_buf);
    }
    r->Pitch = s->pitch; r->pBits = s->bits; return S_OK;
}
static HRESULT WINAPI m_s9_unlock(M_D3D9Surf *s) {
    s->unlocked++;
    if (s->check_in_unlock) {
        s->refs_in_unlock = s->refs;
        if (s->parent_buf) {
            BYTE *lp = NULL;
            s->reent_lock_hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(s->parent_buf)[3])(s->parent_buf, &lp, NULL, NULL);
        }
        if (s->parent_b2d) {
            BYTE *s0 = NULL; LONG p = 0;
            s->reent_lock2d_hr = ((HRESULT (WINAPI *)(void *, BYTE **, LONG *))VT(s->parent_b2d)[3])(s->parent_b2d, &s0, &p);
        }
    }
    return S_OK;
}
static void *g_s9_vt[16];

typedef struct M_Bad2D { void **vt; LONG refs; } M_Bad2D;
static HRESULT WINAPI m_b2d_qi(M_Bad2D *b, const GUID *iid, void **out) { (void)iid; *out = b; InterlockedIncrement(&b->refs); return S_OK; }
static ULONG WINAPI m_b2d_addref(M_Bad2D *b) { return InterlockedIncrement(&b->refs); }
static ULONG WINAPI m_b2d_release(M_Bad2D *b) { return InterlockedDecrement(&b->refs); }
static HRESULT WINAPI m_b2d_contig_len(M_Bad2D *b, DWORD *len) { (void)b; *len = 64; return S_OK; }
static HRESULT WINAPI m_b2d_lock2dsize(M_Bad2D *b, DWORD fl, BYTE **s0, LONG *p, BYTE **st, DWORD *l) {
    (void)b; (void)fl; (void)s0; (void)p; (void)st; (void)l;
    RaiseException(0xE0001414u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI m_b2d_unlock2d(M_Bad2D *b) { (void)b; return S_OK; }
static void *g_b2d_vt[12];

struct copy2d_ctx { void *src2d; void *dst2d; };
static void copy2d_seh_fn(void *p) {
    struct copy2d_ctx *c = (struct copy2d_ctx *)p;
    ((HRESULT (WINAPI *)(void *, void *))VT(c->src2d)[11])(c->src2d, c->dst2d);
}

/* Grabber callback that raises SEH in OnProcessSample */
typedef struct M_GrabCb { void **vt; LONG refs; int calls; } M_GrabCb;
static HRESULT WINAPI m_gcb_qi(M_GrabCb *c, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IMFClockStateSink) || guid_eq(iid, &G_IMFSampleGrabberSinkCallback)) {
        *out = c; InterlockedIncrement(&c->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_gcb_addref(M_GrabCb *c) { return InterlockedIncrement(&c->refs); }
static ULONG WINAPI m_gcb_release(M_GrabCb *c) { return InterlockedDecrement(&c->refs); }
static HRESULT WINAPI m_gcb_ok(void *c) { (void)c; return S_OK; }
static HRESULT WINAPI m_gcb_proc(M_GrabCb *c, const GUID *maj, DWORD fl, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz) {
    (void)maj; (void)fl; (void)t; (void)d; (void)b; (void)sz;
    c->calls++;
    RaiseException(0xE0001415u, 0, 0, NULL);
    return S_OK;
}
static void *g_gcb_vt[11];

/* Tracked IMFMediaBuffer for verifying Unlock/Release on SEH */
typedef struct M_TrackBuf { void **vt; LONG refs; int locks; int unlocks; BYTE data[64]; int fail_max; } M_TrackBuf;
static HRESULT WINAPI m_tb_qi(M_TrackBuf *b, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IMFMediaBuffer)) { *out = b; InterlockedIncrement(&b->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_tb_addref(M_TrackBuf *b) { return InterlockedIncrement(&b->refs); }
static ULONG WINAPI m_tb_release(M_TrackBuf *b) { return InterlockedDecrement(&b->refs); }
static HRESULT WINAPI m_tb_lock(M_TrackBuf *b, BYTE **p, DWORD *mx, DWORD *cur) {
    b->locks++; *p = b->data; if (mx) *mx = 64; if (cur) *cur = 64; return S_OK;
}
static HRESULT WINAPI m_tb_unlock(M_TrackBuf *b) { b->unlocks++; return S_OK; }
static HRESULT WINAPI m_tb_getcur(M_TrackBuf *b, DWORD *l) { (void)b; *l = 64; return S_OK; }
static HRESULT WINAPI m_tb_setcur(M_TrackBuf *b, DWORD l) { (void)b; (void)l; return S_OK; }
static HRESULT WINAPI m_tb_getmax(M_TrackBuf *b, DWORD *l) { if (b->fail_max) return E_FAIL; *l = 64; return S_OK; }
static void *g_tb_vt[8] = {
    (void *)m_tb_qi, (void *)m_tb_addref, (void *)m_tb_release,
    (void *)m_tb_lock, (void *)m_tb_unlock, (void *)m_tb_getcur, (void *)m_tb_setcur, (void *)m_tb_getmax
};

struct grab_proc_ctx { void *ss; void *smp; };
static void grab_proc_seh_fn(void *p) {
    struct grab_proc_ctx *c = (struct grab_proc_ctx *)p;
    ((HRESULT (WINAPI *)(void *, void *))VT(c->ss)[10])(c->ss, c->smp); /* ProcessSample */
}

struct d3d9_lock_ctx { void *buf; BYTE *lp; HRESULT hr; };
static void d3d9_lock_seh_fn(void *p) {
    struct d3d9_lock_ctx *c = (struct d3d9_lock_ctx *)p;
    c->hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(c->buf)[3])(c->buf, &c->lp, NULL, NULL);
}
static void d3d9_unlock_seh_fn(void *p) {
    struct d3d9_lock_ctx *c = (struct d3d9_lock_ctx *)p;
    c->hr = ((HRESULT (WINAPI *)(void *))VT(c->buf)[4])(c->buf);
}

static void test_h14g14_buffers_and_grabber(void)
{
    g_step = "H14G-14 Buffer2D/D3D9/Grabber";
    /* Buffer2D ContiguousCopyTo bad ptr + Copy2DTo SEH unlock */
    void *b = NULL, *b2d = NULL;
    HRESULT hr = pMFCreate2DMediaBuffer(4, 4, 21 /* RGB32 */, FALSE, &b);
    CHECK(hr == S_OK && b, "MFCreate2DMediaBuffer hr=0x%lx", (unsigned long)hr);
    if (b) {
        hr = com_qi(b, &G_IMF2DBuffer2, &b2d);
        if (hr == S_OK && b2d) {
            hr = ((HRESULT (WINAPI *)(void *, BYTE *, DWORD))VT(b2d)[8])(b2d, (BYTE *)g_noaccess, 64);
            CHECK(hr == E_POINTER, "H14G-14 Buffer2D ContiguousCopyTo(NOACCESS) hr=0x%lx", (unsigned long)hr);
            hr = ((HRESULT (WINAPI *)(void *, const BYTE *, DWORD))VT(b2d)[9])(b2d, (const BYTE *)g_noaccess, 64);
            CHECK(hr == E_POINTER, "H14G-14 Buffer2D ContiguousCopyFrom(NOACCESS) hr=0x%lx", (unsigned long)hr);

            for (int i = 0; i < 12; i++) g_b2d_vt[i] = (void *)m_noop;
            g_b2d_vt[0] = (void *)m_b2d_qi; g_b2d_vt[1] = (void *)m_b2d_addref; g_b2d_vt[2] = (void *)m_b2d_release;
            g_b2d_vt[4] = (void *)m_b2d_unlock2d; g_b2d_vt[7] = (void *)m_b2d_contig_len; g_b2d_vt[10] = (void *)m_b2d_lock2dsize;
            M_Bad2D bad2d = { g_b2d_vt, 1 };
            struct copy2d_ctx cctx = { b2d, &bad2d };
            struct seh_node sn = { 0, 0 };
            int caught = mf14_seh_call(copy2d_seh_fn, &cctx, &sn);
            CHECK(caught && sn.code == 0xE0001414u, "H14G-14 Copy2DTo SEH caught=%d", caught);
            /* If Buffer2D leaked its 2D lock, IMFMediaBuffer::Lock fails with MF_E_INVALIDREQUEST! */
            BYTE *lp = NULL;
            hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(b)[3])(b, &lp, NULL, NULL);
            CHECK(hr == S_OK && lp, "H14G-14 Buffer2D lock leaked after Copy2DTo SEH! hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) ((HRESULT (WINAPI *)(void *))VT(b)[4])(b);
            com_release(b2d);
        }
        com_release(b);
    }

    /* D3D9SurfaceBuffer Lock/Unlock with NOACCESS r.pBits: Win11 AV off lock_, strict LIFO unwind, bounds checks */
    for (int i = 0; i < 16; i++) g_s9_vt[i] = (void *)m_noop;
    g_s9_vt[0] = (void *)m_s9_qi; g_s9_vt[1] = (void *)m_s9_addref; g_s9_vt[2] = (void *)m_s9_release;
    g_s9_vt[12] = (void *)m_s9_desc; g_s9_vt[13] = (void *)m_s9_lock; g_s9_vt[14] = (void *)m_s9_unlock;
    M_D3D9Surf s9 = { g_s9_vt, 1, g_noaccess, 0, 16, NULL, NULL, 0, 1, 0, S_OK, S_OK };
    void *d9b = NULL, *d9b2d = NULL;
    hr = pMFCreateDXSurfaceBuffer(&G_IDirect3DSurface9, &s9, FALSE, &d9b);
    CHECK(hr == S_OK && d9b, "MFCreateDXSurfaceBuffer hr=0x%lx", (unsigned long)hr);
    if (d9b) {
        com_qi(d9b, &G_IMF2DBuffer2, &d9b2d);
        s9.parent_buf = d9b;
        s9.parent_b2d = d9b2d;
        struct d3d9_lock_ctx lctx = { d9b, NULL, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = mf14_seh_call(d3d9_lock_seh_fn, &lctx, &sn);
        CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION && s9.unlocked == 1,
              "H14G-14 D3D9SurfaceBuffer Lock(NOACCESS pBits) caught=%d code=0x%lx unlocked=%d",
              caught, (unsigned long)sn.code, s9.unlocked);
        CHECK(s9.reent_lock_hr == MF_E_UNEXPECTED && s9.reent_lock2d_hr == MF_E_UNEXPECTED,
              "H14G-14 Lock AV unwind cleared mapping_ before UnlockRect! lock=0x%lx lock2d=0x%lx",
              (unsigned long)s9.reent_lock_hr, (unsigned long)s9.reent_lock2d_hr);

        /* Valid Lock -> Unlock(NOACCESS pBits): verify Unlock AV unwind ordering too */
        BYTE s9_buf[64];
        memset(s9_buf, 0x5A, sizeof s9_buf);
        s9.bits = s9_buf;
        s9.check_in_unlock = 0;
        BYTE *lp = NULL;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(d9b)[3])(d9b, &lp, NULL, NULL);
        CHECK(hr == S_OK && lp && lp[0] == 0x5A,
              "H14G-14 D3D9SurfaceBuffer Lock after AV wedged! hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            s9.bits = g_noaccess;
            s9.check_in_unlock = 1;
            s9.reent_lock_hr = S_OK;
            s9.reent_lock2d_hr = S_OK;
            sn.code = 0; sn.caught = 0;
            caught = mf14_seh_call(d3d9_unlock_seh_fn, &lctx, &sn);
            CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION && s9.unlocked == 3,
                  "H14G-14 D3D9SurfaceBuffer Unlock(NOACCESS pBits) caught=%d code=0x%lx unlocked=%d",
                  caught, (unsigned long)sn.code, s9.unlocked);
            CHECK(s9.reent_lock_hr == MF_E_UNEXPECTED && s9.reent_lock2d_hr == MF_E_UNEXPECTED,
                  "H14G-14 Unlock AV unwind cleared mapping_ before UnlockRect! lock=0x%lx lock2d=0x%lx",
                  (unsigned long)s9.reent_lock_hr, (unsigned long)s9.reent_lock2d_hr);
        }

        /* bits_bounds_ok: reject negative pitch, pitch < width_, and pointer wraparound (E_FAIL, surface unlocked) */
        s9.check_in_unlock = 0;
        int u0 = s9.unlocked;
        s9.bits = s9_buf; s9.pitch = -16;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(d9b)[3])(d9b, &lp, NULL, NULL);
        CHECK(hr == E_FAIL && s9.unlocked == u0 + 1, "H14G-14 Lock(neg pitch) hr=0x%lx unlocked=%d", (unsigned long)hr, s9.unlocked - u0);
        s9.bits = s9_buf; s9.pitch = 8;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(d9b)[3])(d9b, &lp, NULL, NULL);
        CHECK(hr == E_FAIL && s9.unlocked == u0 + 2, "H14G-14 Lock(small pitch) hr=0x%lx unlocked=%d", (unsigned long)hr, s9.unlocked - u0);
        s9.bits = (void *)(uintptr_t)(UINTPTR_MAX - 31u); s9.pitch = 16;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(d9b)[3])(d9b, &lp, NULL, NULL);
        CHECK(hr == E_FAIL && s9.unlocked == u0 + 3, "H14G-14 Lock(wrap pitch) hr=0x%lx unlocked=%d", (unsigned long)hr, s9.unlocked - u0);

        /* Follow-up valid Lock + Unlock still succeeds */
        s9.bits = s9_buf; s9.pitch = 16;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(d9b)[3])(d9b, &lp, NULL, NULL);
        CHECK(hr == S_OK && lp && lp[0] == 0x5A, "H14G-14 D3D9SurfaceBuffer final Lock hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            hr = ((HRESULT (WINAPI *)(void *))VT(d9b)[4])(d9b);
            CHECK(hr == S_OK, "H14G-14 D3D9SurfaceBuffer final Unlock hr=0x%lx", (unsigned long)hr);
        }
        if (d9b2d) com_release(d9b2d);
        com_release(d9b);
    }

    /* External ref drop inside LockRect before AV: surface_ stays alive during UnlockRect, then destroyed after */
    for (int mode = 0; mode < 2; mode++) {
        BYTE ok_buf[64];
        memset(ok_buf, 0x33, sizeof ok_buf);
        M_D3D9Surf sd = { g_s9_vt, 1, ok_buf, 0, 16, NULL, NULL, 0, 0, 0, S_OK, S_OK };
        void *db = NULL;
        hr = pMFCreateDXSurfaceBuffer(&G_IDirect3DSurface9, &sd, FALSE, &db);
        CHECK(hr == S_OK && db && sd.refs == 2, "H14G-14 drop-ref[%d] create hr=0x%lx refs=%ld", mode, (unsigned long)hr, (long)sd.refs);
        if (hr == S_OK && db) {
            if (mode == 1) {
                BYTE *lp = NULL;
                hr = ((HRESULT (WINAPI *)(void *, BYTE **, DWORD *, DWORD *))VT(db)[3])(db, &lp, NULL, NULL);
                CHECK(hr == S_OK, "H14G-14 drop-ref[1] pre-Lock hr=0x%lx", (unsigned long)hr);
            }
            sd.bits = g_noaccess;
            sd.parent_buf = db;
            sd.drop_ext_in_lock = 1;
            sd.check_in_unlock = 1;
            sd.unlocked = 0;
            struct d3d9_lock_ctx dctx = { db, NULL, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = mf14_seh_call(mode == 0 ? d3d9_lock_seh_fn : d3d9_unlock_seh_fn, &dctx, &sn);
            CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION && sd.unlocked == 1,
                  "H14G-14 drop-ref[%d] AV caught=%d code=0x%lx unlocked=%d", mode, caught, (unsigned long)sn.code, sd.unlocked);
            CHECK(sd.refs_in_unlock == 2 && sd.reent_lock_hr == MF_E_UNEXPECTED,
                  "H14G-14 drop-ref[%d] released surface_ before UnlockRect! refs_in_unlock=%ld reent=0x%lx",
                  mode, (long)sd.refs_in_unlock, (unsigned long)sd.reent_lock_hr);
            CHECK(sd.refs == 1, "H14G-14 drop-ref[%d] leaked surface_ ref after unwind! refs=%ld", mode, (long)sd.refs);
        }
    }

    /* Grabber::render SEH inside OnProcessSample must still Unlock() and Release() buffer */
    for (int i = 0; i < 11; i++) g_gcb_vt[i] = (void *)m_gcb_ok;
    g_gcb_vt[0] = (void *)m_gcb_qi; g_gcb_vt[1] = (void *)m_gcb_addref; g_gcb_vt[2] = (void *)m_gcb_release;
    g_gcb_vt[9] = (void *)m_gcb_proc;
    M_GrabCb gcb = { g_gcb_vt, 1, 0 };
    void *mt = NULL, *act = NULL, *sink = NULL, *ss = NULL, *cs = NULL, *smp = NULL;
    hr = pMFCreateMediaType(&mt);
    if (hr == S_OK && mt) {
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Video);
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_SUBTYPE, &G_MFVideoFormat_RGB32);
        hr = pMFCreateSampleGrabberSinkActivate(mt, &gcb, &act);
        if (hr == S_OK && act) {
            ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))VT(act)[21])(act, &G_MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(act)[33])(act, &G_IMFMediaSink, &sink); /* ActivateObject */
            if (hr == S_OK && sink) {
                com_qi(sink, &G_IMFClockStateSink, &cs);
                ((HRESULT (WINAPI *)(void *, DWORD, void **))VT(sink)[7])(sink, 0, &ss); /* GetStreamSinkByIndex */
                if (cs && ss) {
                    ((HRESULT (WINAPI *)(void *, LONGLONG, LONGLONG))VT(cs)[3])(cs, 0, 0); /* OnClockStart */
                    M_TrackBuf tb = { g_tb_vt, 1, 0, 0, { 0 }, 0 };
                    pMFCreateSample(&smp);
                    if (smp) {
                        ((HRESULT (WINAPI *)(void *, void *))VT(smp)[42])(smp, &tb); /* AddBuffer */
                        struct grab_proc_ctx gctx = { ss, smp };
                        struct seh_node sn = { 0, 0 };
                        int caught = mf14_seh_call(grab_proc_seh_fn, &gctx, &sn);
                        CHECK(caught && sn.code == 0xE0001415u && gcb.calls == 1,
                              "H14G-14 Grabber SEH caught=%d calls=%d", caught, gcb.calls);
                        CHECK(tb.locks == 1 && tb.unlocks == 1,
                              "H14G-14 Grabber leaked buffer Unlock! locks=%d unlocks=%d", tb.locks, tb.unlocks);
                        com_release(smp);
                        CHECK(tb.refs == 1, "H14G-14 Grabber leaked buffer ref! refs=%ld", (long)tb.refs);
                    }
                }
                if (cs) com_release(cs);
                if (ss) com_release(ss);
                ((HRESULT (WINAPI *)(void *))VT(sink)[11])(sink); /* Shutdown */
                com_release(sink);
            }
            com_release(act);
        }
        com_release(mt);
    }
}

/* ==================================================================
 * 6. H14G-30 (mfengine.cpp): CanPlayType in_ext TLS lockout +
 *    TransferVideoFrame bad pointer probes
 * ================================================================== */
typedef struct M_EngNotify { void **vt; LONG refs; } M_EngNotify;
static HRESULT WINAPI m_en_qi(M_EngNotify *n, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IID_IMFMediaEngineNotify)) { *out = n; InterlockedIncrement(&n->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_en_addref(M_EngNotify *n) { return InterlockedIncrement(&n->refs); }
static ULONG WINAPI m_en_release(M_EngNotify *n) { return InterlockedDecrement(&n->refs); }
static HRESULT WINAPI m_en_notify(M_EngNotify *n, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)n; (void)ev; (void)p1; (void)p2; return S_OK; }
static void *g_en_vt[4] = { (void *)m_en_qi, (void *)m_en_addref, (void *)m_en_release, (void *)m_en_notify };

typedef struct M_EngExt { void **vt; LONG refs; int calls; } M_EngExt;
static HRESULT WINAPI m_ee_qi(M_EngExt *e, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IID_IMFMediaEngineExtension)) { *out = e; InterlockedIncrement(&e->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_ee_addref(M_EngExt *e) { return InterlockedIncrement(&e->refs); }
static ULONG WINAPI m_ee_release(M_EngExt *e) { return InterlockedDecrement(&e->refs); }
static HRESULT WINAPI m_ee_canplay(M_EngExt *e, BOOL ao, BSTR type, DWORD *ans) {
    (void)ao; (void)type;
    e->calls++;
    if (e->calls == 1) RaiseException(0xE0001430u, 0, 0, NULL);
    *ans = 2; /* MF_MEDIA_ENGINE_CANPLAY_PROBABLY */
    return S_OK;
}
static void *g_ee_vt[7] = { (void *)m_ee_qi, (void *)m_ee_addref, (void *)m_ee_release, (void *)m_ee_canplay, (void *)m_noop, (void *)m_noop, (void *)m_noop };

struct canplay_ctx { void *eng; BSTR mime; DWORD ans; };
static void canplay_seh_fn(void *p) {
    struct canplay_ctx *c = (struct canplay_ctx *)p;
    ((HRESULT (WINAPI *)(void *, BSTR, DWORD *))VT(c->eng)[13])(c->eng, c->mime, &c->ans);
}

struct tvf_ctx { void *eng; void *surf; const void *src; };
static void tvf_seh_fn(void *p) {
    struct tvf_ctx *c = (struct tvf_ctx *)p;
    ((HRESULT (WINAPI *)(void *, void *, const void *, const void *, const void *))VT(c->eng)[43])(
        c->eng, c->surf, c->src, NULL, NULL);
}

static void test_h14g30_mfengine(void)
{
    g_step = "H14G-30 mfengine";
    void *cf = NULL, *attrs = NULL, *eng = NULL;
    HRESULT hr = pCoCreateInstance(&G_CLSID_MFMediaEngineClassFactory, NULL, 1 /* CLSCTX_INPROC_SERVER */, &G_IID_IMFMediaEngineClassFactory, &cf);
    CHECK(hr == S_OK && cf, "CoCreateInstance MFMediaEngineClassFactory hr=0x%lx", (unsigned long)hr);
    if (!cf) return;

    M_EngNotify notify = { g_en_vt, 1 };
    M_EngExt ext = { g_ee_vt, 1, 0 };
    hr = pMFCreateAttributes(&attrs, 4);
    if (hr == S_OK && attrs) {
        ((HRESULT (WINAPI *)(void *, const GUID *, void *))VT(attrs)[27])(attrs, &G_MF_MEDIA_ENGINE_CALLBACK, &notify);
        ((HRESULT (WINAPI *)(void *, const GUID *, void *))VT(attrs)[27])(attrs, &G_MF_MEDIA_ENGINE_EXTENSION, &ext);
        ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))VT(attrs)[21])(attrs, &G_MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 28 /* DXGI_FORMAT_R8G8B8A8 */);
        hr = ((HRESULT (WINAPI *)(void *, DWORD, void *, void **))VT(cf)[3])(cf, 0, attrs, &eng);
        CHECK(hr == S_OK && eng, "CreateInstance MediaEngine hr=0x%lx", (unsigned long)hr);
        com_release(attrs);
    }
    if (eng) {
        BSTR mime = pSysAllocString(L"video/x-titania-custom");
        struct canplay_ctx cctx = { eng, mime, 0 };
        struct seh_node sn = { 0, 0 };
        int caught = mf14_seh_call(canplay_seh_fn, &cctx, &sn);
        CHECK(caught && sn.code == 0xE0001430u && ext.calls == 1, "H14G-30 CanPlayType #1 SEH caught=%d calls=%d", caught, ext.calls);

        /* Call #2: on golden, static thread_local in_ext stays true forever so ext is skipped and ans==0! */
        DWORD ans = 0;
        hr = ((HRESULT (WINAPI *)(void *, BSTR, DWORD *))VT(eng)[13])(eng, mime, &ans);
        CHECK(hr == S_OK && ext.calls == 2 && ans == 2,
              "H14G-30 CanPlayType #2 locked out! hr=0x%lx calls=%d ans=%lu", (unsigned long)hr, ext.calls, (unsigned long)ans);
        pSysFreeString(mime);

        /* TransferVideoFrame with NOACCESS src raises Win11 AV off lock_ (d96171a16 parity) */
        struct tvf_ctx tctx = { eng, &notify, g_noaccess };
        sn.code = 0; sn.caught = 0;
        caught = mf14_seh_call(tvf_seh_fn, &tctx, &sn);
        CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION,
              "H14G-30 TransferVideoFrame(NOACCESS src) caught=%d code=0x%lx", caught, (unsigned long)sn.code);

        /* Review #3: SetSourceFromByteStream(valid_bs, NOACCESS url) must return E_POINTER and NOT leak bs ref */
        M_EngNotify fake_bs = { g_en_vt, 1 };
        hr = ((HRESULT (WINAPI *)(void *, void *, BSTR))VT(eng)[45])(eng, &fake_bs, (BSTR)g_noaccess);
        CHECK(hr == E_POINTER && fake_bs.refs == 1,
              "H14G-30 SetSourceFromByteStream(NOACCESS url) hr=0x%lx bs.refs=%ld", (unsigned long)hr, (long)fake_bs.refs);

        ((HRESULT (WINAPI *)(void *))VT(eng)[42])(eng); /* Shutdown */
        com_release(eng);
    }
    com_release(cf);
}

/* ==================================================================
 * 7. H14G-31 & H14G-13 (mfplay/mfsinks/mfsession):
 *    - mfplay 35-slot pd guard-page under-probe + GetStreamSelection dirty sd
 *    - mfsinks SetPresentationClock dirty ts + schedule_timer SEH wedge
 *    - mfsession MFTranscodeGetAudioOutputAvailableTypes / SequencerSource / VideoRenderer probes
 * ================================================================== */
typedef struct M_SrcPd { void **vt; LONG refs; void *pd; } M_SrcPd;
static HRESULT WINAPI m_sp_qi(M_SrcPd *s, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IMFMediaSource)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_sp_addref(M_SrcPd *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI m_sp_release(M_SrcPd *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI m_sp_caps(M_SrcPd *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI m_sp_cpd(M_SrcPd *s, void **pd) { *pd = s->pd; com_addref(s->pd); return S_OK; }
static HRESULT WINAPI m_sp_ok(void *s) { (void)s; return S_OK; }
static void *g_sp_vt[16];

typedef struct M_PdMock { void **vt; LONG refs; } M_PdMock;
static ULONG WINAPI m_pd_addref(M_PdMock *p) { return InterlockedIncrement(&p->refs); }
static ULONG WINAPI m_pd_release(M_PdMock *p) { return InterlockedDecrement(&p->refs); }
static HRESULT WINAPI m_pd_count(M_PdMock *p, DWORD *n) { (void)p; *n = 1; return S_OK; }
static HRESULT WINAPI m_pd_byidx_dirty(M_PdMock *p, DWORD i, BOOL *sel, void **sd) {
    (void)p; (void)i; *sel = FALSE; *sd = (void *)(uintptr_t)0xDEAD0001u; return E_INVALIDARG;
}
static HRESULT WINAPI m_pd_fail(void *p) { (void)p; return E_NOTIMPL; }

/* Mock IMFPresentationClock + IMFTimer for mfsinks H14G-13 & H14G-31 */
typedef struct M_SinkClk { void **vt; LONG refs; int set_timer_calls; int dirty_ts; int raise_set_timer; } M_SinkClk;
static HRESULT WINAPI m_sc_qi(M_SinkClk *c, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IUnknown) || guid_eq(iid, &G_IMFPresentationClock) || guid_eq(iid, &G_IMFTimer)) {
        *out = c; InterlockedIncrement(&c->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_sc_addref(M_SinkClk *c) { return InterlockedIncrement(&c->refs); }
static ULONG WINAPI m_sc_release(M_SinkClk *c) { return InterlockedDecrement(&c->refs); }
static HRESULT WINAPI m_sc_get_ts(M_SinkClk *c, void **ts) {
    if (c->dirty_ts) { *ts = (void *)(uintptr_t)0xDEAD0001u; return MF_E_CLOCK_NO_TIME_SOURCE; }
    *ts = NULL; return MF_E_CLOCK_NO_TIME_SOURCE;
}
static HRESULT WINAPI m_sc_set_timer(M_SinkClk *c, DWORD fl, LONGLONG t, void *cb, void *st, void **key) {
    (void)fl; (void)t; (void)cb; (void)st;
    c->set_timer_calls++;
    if (c->raise_set_timer) {
        c->raise_set_timer = 0;
        RaiseException(0xE0001431u, 0, 0, NULL);
    }
    *key = NULL;
    return S_OK;
}
static HRESULT WINAPI m_sc_ok(void *c) { (void)c; return S_OK; }
static void *g_sc_vt[16];
static void *g_sc_timer_vt[6];

/* Separate IMFTimer tearoff so vtable slots match IMFTimer (slot 3 = SetTimer, slot 4 = CancelTimer) */
typedef struct M_SinkTimer { void **vt; M_SinkClk *owner; } M_SinkTimer;
static M_SinkTimer g_sink_timer;
static HRESULT WINAPI m_sc2_qi(M_SinkClk *c, const GUID *iid, void **out) {
    if (guid_eq(iid, &G_IMFTimer)) { *out = &g_sink_timer; InterlockedIncrement(&c->refs); return S_OK; }
    return m_sc_qi(c, iid, out);
}
static HRESULT WINAPI m_st_qi(M_SinkTimer *t, const GUID *iid, void **out) { return m_sc2_qi(t->owner, iid, out); }
static ULONG WINAPI m_st_addref(M_SinkTimer *t) { return m_sc_addref(t->owner); }
static ULONG WINAPI m_st_release(M_SinkTimer *t) { return m_sc_release(t->owner); }
static HRESULT WINAPI m_st_set_timer(M_SinkTimer *t, DWORD fl, LONGLONG due, void *cb, void *st, void **key) {
    return m_sc_set_timer(t->owner, fl, due, cb, st, key);
}
static HRESULT WINAPI m_st_cancel(M_SinkTimer *t, void *key) { (void)t; (void)key; return S_OK; }

struct sink_proc_ctx { void *ss; void *smp; };
static void sink_proc_seh_fn(void *p) {
    struct sink_proc_ctx *c = (struct sink_proc_ctx *)p;
    ((HRESULT (WINAPI *)(void *, void *))VT(c->ss)[10])(c->ss, c->smp);
}

static void test_h14g31_mfplay_mfsinks_mfsession(void)
{
    g_step = "H14G-31 mfplay/mfsinks/mfsession";
    /* mfplay: 35-slot PD vtable right before a NOACCESS guard page */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        void **pd35_vt = (void **)(pages + 4096 - 35 * sizeof(void *));
        for (int i = 0; i < 35; i++) pd35_vt[i] = (void *)m_pd_fail;
        pd35_vt[0] = (void *)m_unk_qi_self; pd35_vt[1] = (void *)m_pd_addref; pd35_vt[2] = (void *)m_pd_release;
        pd35_vt[33] = (void *)m_pd_count; pd35_vt[34] = (void *)m_pd_byidx_dirty;
        M_PdMock pd35 = { pd35_vt, 1 };

        for (int i = 0; i < 16; i++) g_sp_vt[i] = (void *)m_sp_ok;
        g_sp_vt[0] = (void *)m_sp_qi; g_sp_vt[1] = (void *)m_sp_addref; g_sp_vt[2] = (void *)m_sp_release;
        g_sp_vt[7] = (void *)m_sp_caps; g_sp_vt[8] = (void *)m_sp_cpd;
        M_SrcPd src = { g_sp_vt, 1, &pd35 };

        void *player = NULL;
        HRESULT hr = pMFPCreateMediaPlayer(NULL, FALSE, 0, NULL, NULL, &player);
        CHECK(hr == S_OK && player, "MFPCreateMediaPlayer hr=0x%lx", (unsigned long)hr);
        if (player) {
            void *item = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void *, BOOL, DWORD_PTR, void **))VT(player)[15])(player, &src, TRUE, 0, &item);
            CHECK(hr == E_INVALIDARG && !item, "H14G-31 35-slot pd must be rejected with E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            if (item) com_release(item);

            /* 37-slot PD whose GetStreamDescriptorByIndex fails leaving dirty *sd -> GetStreamSelection must not crash */
            void *pd37_vt[38];
            for (int i = 0; i < 38; i++) pd37_vt[i] = (void *)m_pd_fail;
            pd37_vt[0] = (void *)m_unk_qi_self; pd37_vt[1] = (void *)m_pd_addref; pd37_vt[2] = (void *)m_pd_release;
            pd37_vt[33] = (void *)m_pd_count; pd37_vt[34] = (void *)m_pd_byidx_dirty;
            M_PdMock pd37 = { pd37_vt, 1 };
            src.pd = &pd37;
            item = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void *, BOOL, DWORD_PTR, void **))VT(player)[15])(player, &src, TRUE, 0, &item);
            CHECK(hr == S_OK && item, "CreateMediaItemFromObject 37-slot pd hr=0x%lx", (unsigned long)hr);
            if (item) {
                BOOL enabled = TRUE;
                hr = ((HRESULT (WINAPI *)(void *, DWORD, BOOL *))VT(item)[15])(item, 0, &enabled); /* GetStreamSelection */
                CHECK(hr == E_INVALIDARG, "H14G-13 GetStreamSelection dirty sd hr=0x%lx", (unsigned long)hr);
                com_release(item);
            }
            ((HRESULT (WINAPI *)(void *))VT(player)[38])(player); /* Shutdown */
            com_release(player);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* mfsinks: H14G-13 SetPresentationClock dirty ts + H14G-31 schedule_timer SEH wedge */
    for (int i = 0; i < 16; i++) g_sc_vt[i] = (void *)m_sc_ok;
    g_sc_vt[0] = (void *)m_sc2_qi; g_sc_vt[1] = (void *)m_sc_addref; g_sc_vt[2] = (void *)m_sc_release;
    g_sc_vt[9] = (void *)m_sc_get_ts;
    g_sc_timer_vt[0] = (void *)m_st_qi; g_sc_timer_vt[1] = (void *)m_st_addref; g_sc_timer_vt[2] = (void *)m_st_release;
    g_sc_timer_vt[3] = (void *)m_st_set_timer; g_sc_timer_vt[4] = (void *)m_st_cancel;

    void *ar = NULL;
    HRESULT hr = pMFCreateAudioRenderer(NULL, &ar);
    CHECK(hr == S_OK && ar, "MFCreateAudioRenderer hr=0x%lx", (unsigned long)hr);
    if (ar) {
        M_SinkClk dclk = { g_sc_vt, 1, 0, 1, 0 };
        g_sink_timer.vt = g_sc_timer_vt; g_sink_timer.owner = &dclk;
        hr = ((HRESULT (WINAPI *)(void *, void *))VT(ar)[9])(ar, &dclk); /* SetPresentationClock */
        CHECK(hr == MF_E_CLOCK_NO_TIME_SOURCE, "H14G-13 SetPresentationClock dirty ts hr=0x%lx", (unsigned long)hr);
        ((HRESULT (WINAPI *)(void *))VT(ar)[11])(ar);
        com_release(ar);
    }

    /* SampleGrabber (with clock timer enabled) SEH inside SetTimer must NOT wedge timer_active_ */
    M_GrabCb gcb = { g_gcb_vt, 1, 0 };
    void *mt = NULL, *act = NULL, *sink = NULL, *ss = NULL, *cs = NULL, *smp1 = NULL, *smp2 = NULL;
    hr = pMFCreateMediaType(&mt);
    if (hr == S_OK && mt) {
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Video);
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &G_MF_MT_SUBTYPE, &G_MFVideoFormat_RGB32);
        hr = pMFCreateSampleGrabberSinkActivate(mt, &gcb, &act);
        if (hr == S_OK && act) {
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(act)[33])(act, &G_IMFMediaSink, &sink);
            if (hr == S_OK && sink) {
                M_SinkClk tclk = { g_sc_vt, 1, 0, 0, 1 /* raise_set_timer on call 1 */ };
                g_sink_timer.vt = g_sc_timer_vt; g_sink_timer.owner = &tclk;
                hr = ((HRESULT (WINAPI *)(void *, void *))VT(sink)[9])(sink, &tclk);
                CHECK(hr == S_OK, "Grabber SetPresentationClock hr=0x%lx", (unsigned long)hr);
                com_qi(sink, &G_IMFClockStateSink, &cs);
                ((HRESULT (WINAPI *)(void *, DWORD, void **))VT(sink)[7])(sink, 0, &ss);
                if (cs && ss) {
                    ((HRESULT (WINAPI *)(void *, LONGLONG, LONGLONG))VT(cs)[3])(cs, 0, 0); /* OnClockStart */
                    pMFCreateSample(&smp1); pMFCreateSample(&smp2);
                    if (smp1 && smp2) {
                        struct sink_proc_ctx pctx = { ss, smp1 };
                        struct seh_node sn = { 0, 0 };
                        int caught = mf14_seh_call(sink_proc_seh_fn, &pctx, &sn);
                        CHECK(caught && sn.code == 0xE0001431u && tclk.set_timer_calls == 1,
                              "H14G-31 SetTimer #1 SEH caught=%d calls=%d", caught, tclk.set_timer_calls);
                        /* Flush & ProcessSample #2: on golden timer_active_ stays true -> SetTimer never called again! */
                        hr = ((HRESULT (WINAPI *)(void *, void *))VT(ss)[10])(ss, smp2);
                        CHECK(hr == S_OK && tclk.set_timer_calls == 2,
                              "H14G-31 timer_active_ wedged after SEH! hr=0x%lx calls=%d", (unsigned long)hr, tclk.set_timer_calls);
                        com_release(smp1); com_release(smp2);
                    }
                }
                if (cs) com_release(cs);
                if (ss) com_release(ss);
                ((HRESULT (WINAPI *)(void *))VT(sink)[11])(sink);
                com_release(sink);
                /* Review #2: SEH in SetTimer must NOT leak IMFTimer or Sink refs! */
                com_release(act);
                act = NULL;
                CHECK(tclk.refs == 1, "H14G-31 schedule_timer SEH leaked timer/sink ref! tclk.refs=%ld", (long)tclk.refs);
            }
            if (act) com_release(act);
        }
        com_release(mt);
    }

    /* mfsession / mfsinks unprobed pointer checks */
    void *col = NULL;
    hr = pMFTranscodeGetAudioOutputAvailableTypes((const GUID *)g_noaccess, 1, NULL, &col);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H14G-31 Transcode(NOACCESS subtype) hr=0x%lx", (unsigned long)hr);
    hr = pMFTranscodeGetAudioOutputAvailableTypes(&G_MFAudioFormat_PCM, 1, NULL, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "H14G-31 Transcode(NOACCESS out) hr=0x%lx", (unsigned long)hr);

    void *vr = NULL;
    hr = pMFCreateVideoRenderer((const GUID *)g_noaccess, &vr);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H14G-32 MFCreateVideoRenderer(NOACCESS iid) hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateVideoRenderer(&G_IMFMediaSink, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "H14G-32 MFCreateVideoRenderer(NOACCESS out) hr=0x%lx", (unsigned long)hr);

    void *seq = NULL;
    hr = pMFCreateSequencerSource(NULL, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "H14G-31 MFCreateSequencerSource(NOACCESS out) hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateSequencerSource(NULL, &seq);
    if (hr == S_OK && seq) {
        void *ms = NULL;
        if (com_qi(seq, &G_IMFMediaSource, &ms) == S_OK && ms) {
            hr = ((HRESULT (WINAPI *)(void *, void *, const GUID *, const void *))VT(ms)[9])(ms, &gcb, (const GUID *)g_noaccess, g_noaccess);
            CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H14G-31 SequencerSource::Start(NOACCESS) hr=0x%lx", (unsigned long)hr);
            com_release(ms);
        }
        com_release(seq);
    }
}

/* ==================================================================
 * 8. H14G-34 & H14G-49 (mfplat/mfbuffer): PropVariantTo*, MFTRegister,
 *    LegacyBuffer, unprobed MFCreate* outputs
 * ================================================================== */
typedef struct {
    USHORT vt, r1, r2, r3;
    union {
        double dblVal;
        ULONGLONG uhVal;
        const WCHAR *pwszVal;
        struct { ULONG cElems; void *pElems; } ca;
    };
} M_PROPVAR;

static void test_h14g34_49_mfplat_mfbuffer(void)
{
    g_step = "H14G-34/49 mfplat & mfbuffer";
    M_PROPVAR pv;
    LONGLONG i64 = 123;
    ULONGLONG u64 = 123;

    /* PropVariantToInt64(NaN) -> 0x80070216 */
    memset(&pv, 0, sizeof pv);
    pv.vt = 5 /* VT_R8 */;
    pv.dblVal = NAN;
    HRESULT hr = pPropVariantToInt64(&pv, &i64);
    CHECK(hr == HR_ARITH_OVERFLOW, "H14G-34 PropVariantToInt64(NaN) hr=0x%lx", (unsigned long)hr);

    /* PropVariantToInt64(ERANGE string) -> 0x80070216 */
    memset(&pv, 0, sizeof pv);
    pv.vt = 31 /* VT_LPWSTR */;
    pv.pwszVal = L"99999999999999999999999999";
    hr = pPropVariantToInt64(&pv, &i64);
    CHECK(hr == HR_ARITH_OVERFLOW, "H14G-34 PropVariantToInt64(ERANGE) hr=0x%lx", (unsigned long)hr);

    /* PropVariantToUInt64(VT_VECTOR | VT_UI8, 0xFFFFFFFFFFFFFFFF) -> S_OK */
    ULONGLONG bigv = 0xFFFFFFFFFFFFFFFFULL;
    memset(&pv, 0, sizeof pv);
    pv.vt = 0x1000 | 21 /* VT_VECTOR | VT_UI8 */;
    pv.ca.cElems = 1;
    pv.ca.pElems = &bigv;
    hr = pPropVariantToUInt64(&pv, &u64);
    CHECK(hr == S_OK && u64 == bigv, "H14G-34 PropVariantToUInt64(VT_VECTOR|VT_UI8) hr=0x%lx val=0x%llx",
          (unsigned long)hr, (unsigned long long)u64);

    /* PropVariantToUInt64(VT_LPWSTR, "18446744073709551615") -> S_OK */
    memset(&pv, 0, sizeof pv);
    pv.vt = 31 /* VT_LPWSTR */;
    pv.pwszVal = L"18446744073709551615";
    u64 = 0;
    hr = pPropVariantToUInt64(&pv, &u64);
    CHECK(hr == S_OK && u64 == bigv, "H14G-34 PropVariantToUInt64(big str) hr=0x%lx val=0x%llx",
          (unsigned long)hr, (unsigned long long)u64);

    /* PropVariantToDouble(NOACCESS pwszVal) -> error, no crash */
    double dv = 0;
    memset(&pv, 0, sizeof pv);
    pv.vt = 31 /* VT_LPWSTR */;
    pv.pwszVal = (const WCHAR *)g_noaccess;
    hr = pPropVariantToDouble(&pv, &dv);
    CHECK(FAILED(hr), "H14G-32 PropVariantToDouble(NOACCESS pwszVal) hr=0x%lx", (unsigned long)hr);

    /* MFTRegister(NOACCESS name) & overflow nin -> error, no crash */
    hr = pMFTRegister(G_MF_MT_MAJOR_TYPE, G_MF_MT_SUBTYPE, (const WCHAR *)g_noaccess, 0, 0, NULL, 0, NULL, NULL);
    CHECK(FAILED(hr), "H14G-34 MFTRegister(NOACCESS name) hr=0x%lx", (unsigned long)hr);
    hr = pMFTRegister(G_MF_MT_MAJOR_TYPE, G_MF_MT_SUBTYPE, L"test", 0, 0x20000000u, (const void *)g_noaccess, 0, NULL, NULL);
    CHECK(FAILED(hr), "H14G-34 MFTRegister(overflow nin) hr=0x%lx", (unsigned long)hr);

    /* H14G-49: MFCreateLegacyMediaBufferOnMFMediaBuffer must propagate GetMaxLength failure */
    M_TrackBuf bad_mb = { g_tb_vt, 1, 0, 0, { 0 }, 1 /* fail_max */ };
    void *lb = NULL;
    hr = pMFCreateLegacyMediaBufferOnMFMediaBuffer(NULL, &bad_mb, 0, &lb);
    CHECK(hr == E_FAIL && !lb, "H14G-49 LegacyBuffer ignored GetMaxLength failure! hr=0x%lx", (unsigned long)hr);
    if (lb) com_release(lb);

    /* H14G-49: unprobed out/riid in mfbuffer.cpp */
    hr = pMFCreate2DMediaBuffer(4, 4, 21, FALSE, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "H14G-49 MFCreate2DMediaBuffer(NOACCESS out) hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateMediaBufferFromMediaType(NULL, 0, 0, 0, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "H14G-49 MFCreateMediaBufferFromMediaType(NOACCESS out) hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateDXSurfaceBuffer((const GUID *)g_noaccess, &bad_mb, FALSE, &lb);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H14G-49 MFCreateDXSurfaceBuffer(NOACCESS riid) hr=0x%lx", (unsigned long)hr);
    hr = pMFCreateVideoSampleAllocatorEx((const GUID *)g_noaccess, &lb);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H14G-49 MFCreateVideoSampleAllocatorEx(NOACCESS iid) hr=0x%lx", (unsigned long)hr);
}

int main(void)
{
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done_ev, 0, NULL);

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfplay = LoadLibraryA("mfplay.dll");
    HMODULE hpropsys = LoadLibraryA("propsys.dll");
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    HMODULE holeaut = LoadLibraryA("oleaut32.dll");

    CHECK(hmfplat && hmf && hmfplay && hpropsys && hole32 && holeaut, "LoadLibrary failed");
    if (!hmfplat || !hmf || !hmfplay || !hpropsys || !hole32 || !holeaut) return 1;

    pMFStartup = (void *)GetProcAddress(hmfplat, "MFStartup");
    pMFShutdown = (void *)GetProcAddress(hmfplat, "MFShutdown");
    pMFCreateAttributes = (void *)GetProcAddress(hmfplat, "MFCreateAttributes");
    pMFCreateMediaType = (void *)GetProcAddress(hmfplat, "MFCreateMediaType");
    pMFCreateSample = (void *)GetProcAddress(hmfplat, "MFCreateSample");
    pMFCreateMemoryBuffer = (void *)GetProcAddress(hmfplat, "MFCreateMemoryBuffer");
    pMFCreate2DMediaBuffer = (void *)GetProcAddress(hmfplat, "MFCreate2DMediaBuffer");
    pMFCreateMediaBufferFromMediaType = (void *)GetProcAddress(hmfplat, "MFCreateMediaBufferFromMediaType");
    pMFCreateDXGIDeviceManager = (void *)GetProcAddress(hmfplat, "MFCreateDXGIDeviceManager");
    pMFCreateDXGISurfaceBuffer = (void *)GetProcAddress(hmfplat, "MFCreateDXGISurfaceBuffer");
    pMFCreateDXSurfaceBuffer = (void *)GetProcAddress(hmfplat, "MFCreateDXSurfaceBuffer");
    pMFCreateVideoSampleAllocatorEx = (void *)GetProcAddress(hmfplat, "MFCreateVideoSampleAllocatorEx");
    pMFCreateLegacyMediaBufferOnMFMediaBuffer = (void *)GetProcAddress(hmfplat, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    pMFTRegister = (void *)GetProcAddress(hmfplat, "MFTRegister");
    pMFCreatePresentationClock = (void *)GetProcAddress(hmf, "MFCreatePresentationClock");
    pMFCreateStandardQualityManager = (void *)GetProcAddress(hmf, "MFCreateStandardQualityManager");
    pMFCreateSampleGrabberSinkActivate = (void *)GetProcAddress(hmf, "MFCreateSampleGrabberSinkActivate");
    pMFCreateAudioRenderer = (void *)GetProcAddress(hmf, "MFCreateAudioRenderer");
    pMFCreateVideoRenderer = (void *)GetProcAddress(hmf, "MFCreateVideoRenderer");
    pMFCreateSampleCopierMFT = (void *)GetProcAddress(hmf, "MFCreateSampleCopierMFT");
    pMFTranscodeGetAudioOutputAvailableTypes = (void *)GetProcAddress(hmf, "MFTranscodeGetAudioOutputAvailableTypes");
    pMFCreateSequencerSource = (void *)GetProcAddress(hmf, "MFCreateSequencerSource");
    pMFPCreateMediaPlayer = (void *)GetProcAddress(hmfplay, "MFPCreateMediaPlayer");
    pPropVariantToInt64 = (void *)GetProcAddress(hpropsys, "PropVariantToInt64");
    pPropVariantToUInt64 = (void *)GetProcAddress(hpropsys, "PropVariantToUInt64");
    pPropVariantToDouble = (void *)GetProcAddress(hpropsys, "PropVariantToDouble");
    pCoInitializeEx = (void *)GetProcAddress(hole32, "CoInitializeEx");
    pCoUninitialize = (void *)GetProcAddress(hole32, "CoUninitialize");
    pCoCreateInstance = (void *)GetProcAddress(hole32, "CoCreateInstance");
    pSysAllocString = (void *)GetProcAddress(holeaut, "SysAllocString");
    pSysFreeString = (void *)GetProcAddress(holeaut, "SysFreeString");

    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(pMFStartup(0x00020070u, 0) == S_OK, "MFStartup failed");

    test_h14g9_13_mfdxgi();
    test_h14g10_clock_poll_unwind();
    test_h14g11_quality_mgr_uaf();
    test_h14g12_13_allocator();
    test_h14g14_buffers_and_grabber();
    test_h14g30_mfengine();
    test_h14g31_mfplay_mfsinks_mfsession();
    test_h14g34_49_mfplat_mfbuffer();

    pMFShutdown();
    pCoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    SetEvent(done_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done_ev);

    if (g_fails) {
        printf("TEST_H14G_MFCORE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14G_MFCORE_1440 OK\n");
    return 0;
}
