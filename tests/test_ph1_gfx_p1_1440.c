/* Regression tests for PerfHunt 1 Graphics/WSI/DStorage/GDI/D2D1/DWrite/DDraw/D3DKMT (PH1-GFX-01..11) */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================
 * PH1-GFX-01: OpenGL wglMakeCurrent same-context rebind with 2+ non-peer contexts
 * ================================================================ */
static const PIXELFORMATDESCRIPTOR g_pfd = {
    sizeof(PIXELFORMATDESCRIPTOR), 1,
    PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
    PFD_TYPE_RGBA, 32, 0,0,0,0,0,0, 0,0, 0,0,0,0,0, 24, 8, 0,
    PFD_MAIN_PLANE, 0, 0, 0, 0
};

typedef struct {
    HDC dc;
    HGLRC rc;
    DWORD seen_rgb;
    BOOL ok;
} GlPeerArg;

static DWORD WINAPI gl_peer_thread(void *p)
{
    GlPeerArg *a = (GlPeerArg *)p;
    HGLRC rc = a->rc ? a->rc : wglCreateContext(a->dc);
    if (!rc || !wglMakeCurrent(a->dc, rc)) { a->ok = FALSE; return 1; }
    BYTE px[4] = {0};
    glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    a->seen_rgb = ((DWORD)px[0] << 16) | ((DWORD)px[1] << 8) | (DWORD)px[2];
    glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glFinish();
    a->ok = (glGetError() == 0) && wglMakeCurrent(NULL, NULL);
    if (!a->rc) wglDeleteContext(rc);
    return 0;
}

static void test_ph1_gfx_01_opengl(void)
{
    WNDCLASSW wc = {0};
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ph1_gl_cls";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, L"ph1_gl_cls", L"gl1", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"ph1_gl_cls", L"gl2", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HDC dc1 = GetDC(w1), dc2 = GetDC(w2);
    int pf1 = ChoosePixelFormat(dc1, &g_pfd);
    int pf2 = ChoosePixelFormat(dc2, &g_pfd);
    if (!pf1 || !pf2 || !SetPixelFormat(dc1, pf1, &g_pfd) || !SetPixelFormat(dc2, pf2, &g_pfd)) {
        DestroyWindow(w1); DestroyWindow(w2);
        return;
    }
    HGLRC rc1 = wglCreateContext(dc1);
    HGLRC rc2 = wglCreateContext(dc2); /* second non-peer context (loader / 2nd window) */
    if (!rc1 || !rc2) {
        if (rc1) wglDeleteContext(rc1);
        if (rc2) wglDeleteContext(rc2);
        DestroyWindow(w1); DestroyWindow(w2);
        return;
    }
    CHECK(wglMakeCurrent(dc1, rc1), "PH1-GFX-01: initial make current");
    glClearColor(1.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    /* 40 rapid same-context rebinds while rc2 exists (zero is_peer contexts) */
    for (int i = 0; i < 40; i++)
        CHECK(wglMakeCurrent(dc1, rc1), "PH1-GFX-01: same-ctx rebind %d", i);
    BYTE px[4] = {0};
    glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    CHECK(px[0] == 255 && px[1] == 0 && px[2] == 0, "PH1-GFX-01: red preserved (%u,%u,%u)", px[0], px[1], px[2]);

    /* Now create an unused unshared peer context, draw blue, and do rapid same-context rebinds
     * (<100ms): peer handoff MUST still see fresh blue (not stale red or blank sentinel). */
    HGLRC rc_peer = wglCreateContext(dc1);
    CHECK(rc_peer != NULL, "PH1-GFX-01: create peer rc");
    glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    for (int i = 0; i < 4; i++)
        CHECK(wglMakeCurrent(dc1, rc1), "PH1-GFX-01: pre-peer same-ctx rebind %d", i);
    GlPeerArg pa = { dc1, rc_peer, 0, FALSE };
    HANDLE th = CreateThread(NULL, 0, gl_peer_thread, &pa, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "PH1-GFX-01: peer thread");
    CloseHandle(th);
    CHECK(pa.ok, "PH1-GFX-01: peer drew ok");
    CHECK(pa.seen_rgb == 0x0000ffu, "PH1-GFX-01: peer saw blue got %06lx", (unsigned long)pa.seen_rgb);
    CHECK(wglMakeCurrent(NULL, NULL) && wglMakeCurrent(dc1, rc1), "PH1-GFX-01: rebind after peer");
    glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    CHECK(px[0] == 0 && px[1] == 255 && px[2] == 0, "PH1-GFX-01: saw peer green (%u,%u,%u)", px[0], px[1], px[2]);
    CHECK(wglDeleteContext(rc_peer), "PH1-GFX-01: delete peer");
    /* After peer deletion, peer_ctx_count returns to 0 and rebinds stay clean */
    for (int i = 0; i < 10; i++)
        CHECK(wglMakeCurrent(dc1, rc1), "PH1-GFX-01: post-peer rebind %d", i);

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc2);
    wglDeleteContext(rc1);
    ReleaseDC(w1, dc1); ReleaseDC(w2, dc2);
    DestroyWindow(w1); DestroyWindow(w2);
}

/* ================================================================
 * PH1-GFX-02, 03, 04: DirectStorage (staging ring + SetStagingBufferSize + row coalesce +
 *                     custom decomp depth > 1 + GDeflate > 4 threads pool)
 * ================================================================ */
#define DS_SOURCE_FILE   0
#define DS_SOURCE_MEMORY 1
#define DS_DST_MEMORY    0
#define DS_DST_BUFFER    1
#define DS_DST_TEXTURE_REGION 2
#define DS_DST_MULTIPLE_SUBRESOURCES 3
#define DS_COMP_NONE     0
#define DS_COMP_GDEFLATE 1
#define DS_COMP_CUSTOM_0 0x80
#define DS_GET_REQ_SELECT_CUSTOM 1u

typedef struct { UINT64 Options; UINT64 Source[3]; UINT64 Destination[6]; UINT32 UncompressedSize; UINT32 _pad; UINT64 CancellationTag; const char *Name; } DS_REQ_RAW;

#pragma pack(push, 8)
typedef struct { UINT8 CompressionFormat; UINT8 Reserved1[7]; UINT64 Types; } DS_OPTS;
typedef struct {
    UINT32 Left, Top, Front, Right, Bottom, Back;
} DS_BOX;
typedef struct {
    DS_OPTS Options;
    union {
        struct { const void *Source; UINT32 Size; } Memory;
        struct { void *File; UINT64 Offset; UINT32 Size; } File;
    } Source;
    union {
        struct { void *Buffer; UINT32 Size; } Memory;
        struct { void *Resource; UINT64 Offset; UINT32 Size; } Buffer;
        struct { void *Resource; UINT32 SubresourceIndex; DS_BOX Region; } Texture;
        struct { void *Resource; UINT32 FirstSubresource; } MultipleSubresources;
        BYTE _union_size[40];
    } Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} DS_REQUEST;

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8 Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC;

typedef struct {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer;
    BOOL   DisableBypassIO;
    BOOL   DisableTelemetry;
    BOOL   DisableGpuDecompressionMetacommand;
    BOOL   DisableGpuDecompression;
} DS_CONFIG;

typedef struct {
    UINT64 Id;
    UINT8  CompressionFormat;
    UINT8  Reserved[3];
    UINT32 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void  *DstBuffer;
} DS_CUSTOM_REQ;

typedef struct {
    UINT64 Id;
    HRESULT Result;
} DS_CUSTOM_RES;

typedef struct {
    INT32 Dimension;
    UINT64 Alignment;
    UINT64 Width;
    UINT32 Height;
    UINT16 DepthOrArraySize;
    UINT16 MipLevels;
    INT32  Format;
    struct { UINT32 Count; UINT32 Quality; } SampleDesc;
    INT32  Layout;
    INT32  Flags;
} DS_D3D12_RES_DESC;

typedef struct {
    UINT64 Offset;
    struct {
        INT32  Format;
        UINT32 Width;
        UINT32 Height;
        UINT32 Depth;
        UINT32 RowPitch;
    } Footprint;
} DS_D3D12_PLACED_FP;

typedef struct {
    void  *pResource;
    INT32  Type;
    union {
        DS_D3D12_PLACED_FP PlacedFootprint;
        UINT32 SubresourceIndex;
    };
} DS_D3D12_TEX_COPY_LOC;
#pragma pack(pop)

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageFile { const struct { IUNK(struct IDStorageFile)
    void (WINAPI *Close)(struct IDStorageFile *);
    HRESULT (WINAPI *GetFileInformation)(struct IDStorageFile *, BY_HANDLE_FILE_INFORMATION *);
} *lpVtbl; } IDStorageFile;

typedef struct IDStorageStatusArray { const struct { IUNK(struct IDStorageStatusArray)
    BOOL (WINAPI *IsComplete)(struct IDStorageStatusArray *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArray *, UINT32);
} *lpVtbl; } IDStorageStatusArray;

typedef struct IDStorageQueue { const struct { IUNK(struct IDStorageQueue)
    void (WINAPI *EnqueueRequest)(struct IDStorageQueue *, const DS_REQUEST *);
    void (WINAPI *EnqueueStatus)(struct IDStorageQueue *, IDStorageStatusArray *, UINT32);
    void (WINAPI *EnqueueSignal)(struct IDStorageQueue *, void *, UINT64);
    void (WINAPI *Submit)(struct IDStorageQueue *);
    void (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue *, UINT64, UINT64);
    void (WINAPI *Close)(struct IDStorageQueue *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue *);
    void (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue *, void *);
    void (WINAPI *Query)(struct IDStorageQueue *, void *);
} *lpVtbl; } IDStorageQueue;

typedef struct IDStorageFactory { const struct { IUNK(struct IDStorageFactory)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactory *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory *, UINT32);
} *lpVtbl; } IDStorageFactory;

typedef struct IDStorageCustomDecompQueue1 { const struct { IUNK(struct IDStorageCustomDecompQueue1)
    HANDLE  (WINAPI *GetEvent)(struct IDStorageCustomDecompQueue1 *);
    HRESULT (WINAPI *GetRequests)(struct IDStorageCustomDecompQueue1 *, UINT32, DS_CUSTOM_REQ *, UINT32 *);
    HRESULT (WINAPI *SetRequestResults)(struct IDStorageCustomDecompQueue1 *, UINT32, const DS_CUSTOM_RES *);
    HRESULT (WINAPI *GetRequests1)(struct IDStorageCustomDecompQueue1 *, UINT32, UINT32, DS_CUSTOM_REQ *, UINT32 *);
} *lpVtbl; } IDStorageCustomDecompQueue1;

typedef struct IDStorageCompressionCodec { const struct { IUNK(struct IDStorageCompressionCodec)
    HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec *, const void *, SIZE_T, INT32, void *, SIZE_T, SIZE_T *);
    HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    SIZE_T  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec *, SIZE_T);
} *lpVtbl; } IDStorageCompressionCodec;

DEFINE_GUID(IID_DSFactory, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_DSQueue,   0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);
DEFINE_GUID(IID_DSFile,    0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);
DEFINE_GUID(IID_DSStatus,  0x82397587, 0x7cd5, 0x453b, 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56);
DEFINE_GUID(IID_DSCustom1, 0x0d47c6c9, 0xe61a, 0x4706, 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a);
DEFINE_GUID(IID_DSCodec,   0x84ef5121, 0x9b43, 0x4d03, 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d);

/* Mock D3D12 objects for PH1-GFX-02 */
typedef struct { const void *vtbl; LONG refs; UINT64 val; HANDLE ev; LONG cpu_sig_calls; LONG gpu_sig_calls; } DsMockFence;
static HRESULT WINAPI dmf_qi(DsMockFence *t, REFIID r, void **p) { (void)t;(void)r; *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmf_ar(DsMockFence *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI dmf_rl(DsMockFence *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI dmf_stub(DsMockFence *t, ...) { (void)t; return E_NOTIMPL; }
static UINT64 WINAPI dmf_get(DsMockFence *t) { return t->val; }
static HRESULT WINAPI dmf_ev(DsMockFence *t, UINT64 v, HANDLE h) { if (t->val >= v && h) SetEvent(h); return S_OK; }
static HRESULT WINAPI dmf_sig(DsMockFence *t, UINT64 v) { InterlockedIncrement(&t->cpu_sig_calls); t->val = v; if (t->ev) SetEvent(t->ev); return S_OK; }
static const void *const g_dmf_vtbl[11] = {
    (void*)dmf_qi, (void*)dmf_ar, (void*)dmf_rl, (void*)dmf_stub, (void*)dmf_stub,
    (void*)dmf_stub, (void*)dmf_stub, (void*)dmf_stub, (void*)dmf_get, (void*)dmf_ev, (void*)dmf_sig
};

typedef struct {
    const void *vtbl;
    LONG refs;
    uint8_t *buf;
    size_t size;
    DS_D3D12_RES_DESC desc;
    UINT32 row_pitch;
    UINT32 row_bytes;
    UINT32 num_rows;
    UINT32 mip1_off;
    UINT32 mip1_pitch;
    UINT32 mip1_rbytes;
    UINT32 mip1_rows;
} DsMockRes;

static HRESULT WINAPI dmr_qi(DsMockRes *t, REFIID r, void **p) { (void)t;(void)r; *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmr_ar(DsMockRes *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI dmr_rl(DsMockRes *t) {
    LONG r = InterlockedDecrement(&t->refs);
    if (!r) {
        if (t->buf) {
            if (t->row_pitch == 0xDEADu) VirtualFree(t->buf, 0, MEM_RELEASE);
            else free(t->buf);
            t->buf = NULL;
        }
        free(t);
    }
    return (ULONG)r;
}
static HRESULT WINAPI dmr_stub(DsMockRes *t, ...) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI dmr_map(DsMockRes *t, UINT sub, const void *rng, void **pp) { (void)sub;(void)rng; *pp = t->buf; return S_OK; }
static void WINAPI dmr_unmap(DsMockRes *t, UINT sub, const void *rng) { (void)t;(void)sub;(void)rng; }
static DS_D3D12_RES_DESC *WINAPI dmr_desc(DsMockRes *t, DS_D3D12_RES_DESC *out) { *out = t->desc; return out; }
static const void *const g_dmr_vtbl[15] = {
    (void*)dmr_qi, (void*)dmr_ar, (void*)dmr_rl, (void*)dmr_stub, (void*)dmr_stub,
    (void*)dmr_stub, (void*)dmr_stub, (void*)dmr_stub, (void*)dmr_map, (void*)dmr_unmap, (void*)dmr_desc,
    (void*)dmr_stub, (void*)dmr_stub, (void*)dmr_stub, (void*)dmr_stub
};

typedef struct { const void *vtbl; LONG refs; } DsMockObj;
static LONG g_ds_ca_created = 0;
static LONG g_ds_stg_created = 0;
static UINT64 g_ds_stg_sizes[8] = {0};
static LONG g_ds_exec_calls = 0;
static LONG g_ds_tex_copies = 0;
static UINT32 g_ds_fp_pitch_override = 0;
static int g_ds_stg_ro_mode = 0; /* 1: allocate staging as PAGE_READONLY to verify SIB-PH1-ALC-10 fault recovery */
static DsMockFence g_ds_int_fence = { g_dmf_vtbl, 1, 0, NULL, 0, 0 };

static HRESULT WINAPI dmo_qi(DsMockObj *t, REFIID r, void **p) { (void)t;(void)r; *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmo_ar(DsMockObj *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI dmo_rl(DsMockObj *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI dmo_ok(DsMockObj *t) { (void)t; return S_OK; }
static HRESULT WINAPI dmo_reset2(DsMockObj *t, void *a, void *b) { (void)t;(void)a;(void)b; return S_OK; }
static void WINAPI dmo_exec(DsMockObj *t, UINT n, void **l) { (void)t;(void)n;(void)l; InterlockedIncrement(&g_ds_exec_calls); }
static HRESULT WINAPI dmo_cq_sig(DsMockObj *t, DsMockFence *f, UINT64 v)
{
    (void)t;
    InterlockedIncrement(&f->gpu_sig_calls);
    f->val = v;
    if (f->ev) SetEvent(f->ev);
    return S_OK;
}
static void WINAPI dmo_copy_buf(DsMockObj *t, DsMockRes *dst, UINT64 doff, DsMockRes *src, UINT64 soff, UINT64 n)
{
    (void)t;
    if (dst && src && doff + n <= dst->size && soff + n <= src->size)
        memcpy(dst->buf + doff, src->buf + soff, (size_t)n);
}
static void WINAPI dmo_copy_tex(DsMockObj *t, const DS_D3D12_TEX_COPY_LOC *dst, UINT32 dx, UINT32 dy, UINT32 dz,
                                const DS_D3D12_TEX_COPY_LOC *src, const DS_BOX *sbox)
{
    (void)t;(void)dx;(void)dy;(void)dz;(void)sbox;
    InterlockedIncrement(&g_ds_tex_copies);
    DsMockRes *dr = (DsMockRes *)dst->pResource;
    DsMockRes *sr = (DsMockRes *)src->pResource;
    if (!dr || !sr) return;
    UINT64 off = src->PlacedFootprint.Offset;
    UINT32 pitch = src->PlacedFootprint.Footprint.RowPitch;
    UINT32 h = src->PlacedFootprint.Footprint.Height;
    UINT32 sub = dst->SubresourceIndex;
    UINT32 dst_off = (sub == 0) ? 0u : dr->mip1_off;
    UINT32 rbytes = (sub == 0) ? dr->row_bytes : dr->mip1_rbytes;
    for (UINT32 y = 0; y < h; y++) {
        UINT64 so = off + (UINT64)y * pitch;
        UINT64 doff = (UINT64)dst_off + (UINT64)y * rbytes;
        if (so + rbytes <= sr->size && doff + rbytes <= dr->size)
            memcpy(dr->buf + doff, sr->buf + so, rbytes);
    }
}

static const void *const g_dm_cq_vtbl[19] = {
    (void*)dmo_qi, (void*)dmo_ar, (void*)dmo_rl, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_exec, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_cq_sig,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok
};
static const void *const g_dm_ca_vtbl[9] = {
    (void*)dmo_qi, (void*)dmo_ar, (void*)dmo_rl, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok
};
static const void *const g_dm_cl_vtbl[20] = {
    (void*)dmo_qi, (void*)dmo_ar, (void*)dmo_rl, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_reset2, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_copy_buf, (void*)dmo_copy_tex, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok
};
static DsMockObj g_dm_cq = { g_dm_cq_vtbl, 1 }, g_dm_ca = { g_dm_ca_vtbl, 1 }, g_dm_cl = { g_dm_cl_vtbl, 1 };

static HRESULT WINAPI dmd_cq(DsMockObj *t, const void *d, REFIID r, void **p) { (void)t;(void)d;(void)r; dmo_ar(&g_dm_cq); *p=&g_dm_cq; return S_OK; }
static HRESULT WINAPI dmd_ca(DsMockObj *t, INT32 ty, REFIID r, void **p) { (void)t;(void)ty;(void)r; InterlockedIncrement(&g_ds_ca_created); dmo_ar(&g_dm_ca); *p=&g_dm_ca; return S_OK; }
static HRESULT WINAPI dmd_cl(DsMockObj *t, UINT32 m, INT32 ty, void *ca, void *pso, REFIID r, void **p) { (void)t;(void)m;(void)ty;(void)ca;(void)pso;(void)r; dmo_ar(&g_dm_cl); *p=&g_dm_cl; return S_OK; }
static HRESULT WINAPI dmd_res(DsMockObj *t, const void *hp, INT32 hf, const DS_D3D12_RES_DESC *rd, INT32 st, const void *cv, REFIID r, void **p)
{
    (void)t;(void)hp;(void)hf;(void)st;(void)cv;(void)r;
    LONG idx = InterlockedIncrement(&g_ds_stg_created) - 1;
    if (idx < 8) g_ds_stg_sizes[idx] = rd->Width;
    DsMockRes *res = (DsMockRes *)calloc(1, sizeof *res);
    res->vtbl = g_dmr_vtbl;
    res->refs = 1;
    res->size = (size_t)rd->Width;
    if (g_ds_stg_ro_mode) {
        res->row_pitch = 0xDEADu;
        res->buf = (uint8_t *)VirtualAlloc(NULL, res->size ? res->size : 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    } else {
        res->buf = (uint8_t *)calloc(1, res->size ? res->size : 1);
    }
    *p = res;
    return S_OK;
}
static HRESULT WINAPI dmd_fe(DsMockObj *t, UINT64 v, INT32 f, REFIID r, void **p) { (void)t;(void)v;(void)f;(void)r; dmf_ar(&g_ds_int_fence); *p=&g_ds_int_fence; return S_OK; }
static void WINAPI dmd_fp(DsMockObj *t, const DS_D3D12_RES_DESC *rd, UINT32 first, UINT32 num, UINT64 base,
                          DS_D3D12_PLACED_FP *fps, UINT32 *rows, UINT64 *rbytes, UINT64 *total)
{
    (void)t;
    UINT64 off = base;
    for (UINT32 i = 0; i < num; i++) {
        UINT32 mip = first + i;
        UINT32 w = (UINT32)(rd->Width >> mip); if (!w) w = 1;
        UINT32 h = rd->Height >> mip; if (!h) h = 1;
        UINT32 rb = w * 4u;
        UINT32 pitch = (g_ds_fp_pitch_override && mip == 0) ? g_ds_fp_pitch_override : ((rb + 255u) & ~255u);
        if (fps) {
            fps[i].Offset = off;
            fps[i].Footprint.Format = rd->Format;
            fps[i].Footprint.Width = w;
            fps[i].Footprint.Height = h;
            fps[i].Footprint.Depth = 1;
            fps[i].Footprint.RowPitch = pitch;
        }
        if (rows) rows[i] = h;
        if (rbytes) rbytes[i] = rb;
        off += (UINT64)pitch * h;
        off = (off + 511ull) & ~511ull;
    }
    if (total) *total = off - base;
}
static const void *const g_dm_dev_vtbl[40] = {
    (void*)dmo_qi, (void*)dmo_ar, (void*)dmo_rl, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmd_cq, (void*)dmd_ca,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmd_cl, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmd_res, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok, (void*)dmo_ok,
    (void*)dmo_ok, (void*)dmd_fe, (void*)dmo_ok, (void*)dmd_fp, (void*)dmo_ok
};

typedef struct {
    IDStorageCustomDecompQueue1 *cq;
    HANDLE stop_ev;
    LONG max_batch_seen;
    LONG total_served;
    LONG fail_next_first;
} CustomDecompCtx;

static DWORD WINAPI custom_decomp_worker(void *arg)
{
    CustomDecompCtx *ctx = (CustomDecompCtx *)arg;
    HANDLE qev = ctx->cq->lpVtbl->GetEvent(ctx->cq);
    HANDLE hs[2] = { ctx->stop_ev, qev };
    for (;;) {
        DWORD w = WaitForMultipleObjects(2, hs, FALSE, 5000);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        DS_CUSTOM_REQ reqs[16];
        UINT32 n = 0;
        if (ctx->cq->lpVtbl->GetRequests1(ctx->cq, DS_GET_REQ_SELECT_CUSTOM, 16, reqs, &n) != S_OK || n == 0)
            continue;
        if ((LONG)n > ctx->max_batch_seen) ctx->max_batch_seen = (LONG)n;
        DS_CUSTOM_RES res[16];
        for (UINT32 i = 0; i < n; i++) {
            res[i].Id = reqs[i].Id;
            if (i == 0 && InterlockedCompareExchange(&ctx->fail_next_first, 0, 1) == 1) {
                res[i].Result = E_FAIL;
                continue;
            }
            const uint8_t *s = (const uint8_t *)reqs[i].SrcBuffer;
            uint8_t *d = (uint8_t *)reqs[i].DstBuffer;
            for (UINT64 k = 0; k < reqs[i].DstSize && k < reqs[i].SrcSize; k++)
                d[k] = (uint8_t)(s[k] ^ 0x5Au);
            res[i].Result = S_OK;
        }
        ctx->cq->lpVtbl->SetRequestResults(ctx->cq, n, res);
        InterlockedAdd(&ctx->total_served, (LONG)n);
    }
    CloseHandle(qev);
    return 0;
}

static void test_ph1_gfx_02_03_04_dstorage(void)
{
    HMODULE hds = LoadLibraryA("dstorage.dll");
    CHECK(hds != NULL, "PH1-GFX-02..04: LoadLibrary dstorage.dll");
    if (!hds) return;
    typedef HRESULT (WINAPI *fn_get_fac)(REFIID, void **);
    typedef HRESULT (WINAPI *fn_set_cfg)(const DS_CONFIG *);
    typedef HRESULT (WINAPI *fn_mk_codec)(UINT8, UINT32, REFIID, void **);
    fn_get_fac pGetFactory = (fn_get_fac)GetProcAddress(hds, "DStorageGetFactory");
    fn_set_cfg pSetConfig = (fn_set_cfg)GetProcAddress(hds, "DStorageSetConfiguration");
    fn_mk_codec pCreateCodec = (fn_mk_codec)GetProcAddress(hds, "DStorageCreateCompressionCodec");
    CHECK(pGetFactory && pSetConfig && pCreateCodec, "PH1-GFX-02..04: exports present");

    /* PH1-GFX-04: NumBuiltInCpuDecompressionThreads > 4 + reusable GDeflate worker pool */
    DS_CONFIG cfg = {0};
    cfg.NumBuiltInCpuDecompressionThreads = 8;
    CHECK(pSetConfig(&cfg) == S_OK, "PH1-GFX-04: DStorageSetConfiguration(8 threads)");

    IDStorageCompressionCodec *codec = NULL;
    CHECK(pCreateCodec(DS_COMP_GDEFLATE, 8, &IID_DSCodec, (void **)&codec) == S_OK && codec, "PH1-GFX-04: codec(8)");
    if (codec) {
        const size_t raw_sz = 16u * 65536u; /* 16 tiles = 1 MiB */
        uint8_t *raw = (uint8_t *)malloc(raw_sz);
        for (size_t i = 0; i < raw_sz; i++) raw[i] = (uint8_t)((i * 37u + (i >> 9)) & 0xFFu);
        SIZE_T bound = codec->lpVtbl->CompressBufferBound(codec, raw_sz);
        uint8_t *comp = (uint8_t *)malloc(bound);
        uint8_t *out = (uint8_t *)malloc(raw_sz);
        SIZE_T csz = 0, usz = 0;
        CHECK(codec->lpVtbl->CompressBuffer(codec, raw, raw_sz, 1, comp, bound, &csz) == S_OK && csz > 0, "PH1-GFX-04: compress 16 tiles");
        for (int iter = 0; iter < 4; iter++) {
            memset(out, 0, raw_sz);
            usz = 0;
            CHECK(codec->lpVtbl->DecompressBuffer(codec, comp, csz, out, raw_sz, &usz) == S_OK && usz == raw_sz &&
                  memcmp(raw, out, raw_sz) == 0, "PH1-GFX-04: decompress iter %d", iter);
        }
        free(out); free(comp); free(raw);
        codec->lpVtbl->Release(codec);
    }

    IDStorageFactory *fac = NULL;
    CHECK(pGetFactory(&IID_DSFactory, (void **)&fac) == S_OK && fac, "PH1-GFX-02: GetFactory");
    if (!fac) { FreeLibrary(hds); return; }

    /* PH1-GFX-02: SetStagingBufferSize(12 MiB) -> 2 ring slots of 6 MiB each (NOT hardcoded 4 MiB!) */
    const UINT32 cfg_stg = 12u * 1024u * 1024u;
    CHECK(fac->lpVtbl->SetStagingBufferSize(fac, cfg_stg) == S_OK, "PH1-GFX-02: SetStagingBufferSize(12M)");

    DsMockObj mock_dev = { g_dm_dev_vtbl, 1 };
    DS_QUEUE_DESC qd = { DS_SOURCE_MEMORY, 128, 0, "ph1_gpu_q", &mock_dev };
    IDStorageQueue *q = NULL;
    CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &IID_DSQueue, (void **)&q) == S_OK && q, "PH1-GFX-02: CreateQueue");
    IDStorageStatusArray *sa = NULL;
    CHECK(fac->lpVtbl->CreateStatusArray(fac, 4, "sa", &IID_DSStatus, (void **)&sa) == S_OK && sa, "PH1-GFX-02: CreateStatusArray");

    /* Upload 3 x 3 MiB buffers (9 MiB > 6 MiB single ring slot -> forces ring slot 0 + ring slot 1!) */
    const UINT32 chunk_sz = 3u * 1024u * 1024u;
    uint8_t *src_data = (uint8_t *)malloc(chunk_sz * 3u);
    for (size_t i = 0; i < chunk_sz * 3u; i++) src_data[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
    DsMockRes *dst_buf = (DsMockRes *)calloc(1, sizeof *dst_buf);
    dst_buf->vtbl = g_dmr_vtbl; dst_buf->refs = 1; dst_buf->size = chunk_sz * 3u;
    dst_buf->buf = (uint8_t *)calloc(1, dst_buf->size);

    for (UINT32 c = 0; c < 3u; c++) {
        DS_REQUEST r = {0};
        r.Options.CompressionFormat = DS_COMP_NONE;
        r.Options.Types = DS_SOURCE_MEMORY | (DS_DST_BUFFER << 1);
        r.Source.Memory.Source = src_data + (size_t)c * chunk_sz;
        r.Source.Memory.Size = chunk_sz;
        r.Destination.Buffer.Resource = dst_buf;
        r.Destination.Buffer.Offset = (UINT64)c * chunk_sz;
        r.Destination.Buffer.Size = chunk_sz;
        r.UncompressedSize = chunk_sz;
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    DsMockFence user_fe = { g_dmf_vtbl, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
    q->lpVtbl->EnqueueSignal(q, &user_fe, 0xCAFEu);
    q->lpVtbl->EnqueueStatus(q, sa, 0);
    q->lpVtbl->Submit(q);
    for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 0); i++) Sleep(1);
    CHECK(sa->lpVtbl->IsComplete(sa, 0) && sa->lpVtbl->GetHResult(sa, 0) == S_OK, "PH1-GFX-02: 9 MiB upload status hr=0x%08lx", (unsigned long)sa->lpVtbl->GetHResult(sa, 0));
    CHECK(memcmp(dst_buf->buf, src_data, chunk_sz * 3u) == 0, "PH1-GFX-02: 9 MiB ring buffer contents exact");
    CHECK(g_ds_ca_created == 2, "PH1-GFX-02: 2 ring command allocators created (got %ld)", g_ds_ca_created);
    CHECK(g_ds_stg_created == 2 && g_ds_stg_sizes[0] == 6u * 1024u * 1024u && g_ds_stg_sizes[1] == 6u * 1024u * 1024u,
          "PH1-GFX-02: honored 12 MiB staging budget as 2x6 MiB (created=%ld sz0=%llu sz1=%llu)",
          g_ds_stg_created, (unsigned long long)g_ds_stg_sizes[0], (unsigned long long)g_ds_stg_sizes[1]);
    CHECK(user_fe.val == 0xCAFEu && user_fe.gpu_sig_calls >= 1 && user_fe.cpu_sig_calls == 0,
          "PH1-GFX-02: EnqueueSignal used copy-queue Signal (gpu=%ld cpu=%ld val=%#llx)",
          user_fe.gpu_sig_calls, user_fe.cpu_sig_calls, (unsigned long long)user_fe.val);

    /* PH1-GFX-02: Coalesced & padded texture region + multiple subresources uploads */
    for (int mode = 0; mode < 2; mode++) {
        /* mode 0: RowPitch == row_bytes (256B = 64px*4, coalesced memcpy); mode 1: RowPitch = 512 > 256 (padded per-row memcpy) */
        g_ds_fp_pitch_override = mode == 0 ? 256u : 512u;
        DsMockRes *tex = (DsMockRes *)calloc(1, sizeof *tex);
        tex->vtbl = g_dmr_vtbl; tex->refs = 1;
        tex->desc.Dimension = 3; tex->desc.Width = 64; tex->desc.Height = 16; tex->desc.DepthOrArraySize = 1; tex->desc.MipLevels = 2; tex->desc.Format = 28;
        tex->row_bytes = 64 * 4; tex->num_rows = 16;
        tex->mip1_off = 64 * 4 * 16; tex->mip1_rbytes = 32 * 4; tex->mip1_rows = 8;
        tex->size = tex->mip1_off + tex->mip1_rbytes * tex->mip1_rows;
        tex->buf = (uint8_t *)calloc(1, tex->size);

        uint8_t *tex_src = (uint8_t *)malloc(tex->size);
        for (size_t i = 0; i < tex->size; i++) tex_src[i] = (uint8_t)((i * 29u + (size_t)mode * 17u + 3u) & 0xFFu);

        DS_REQUEST tr = {0};
        tr.Options.CompressionFormat = DS_COMP_NONE;
        tr.Options.Types = DS_SOURCE_MEMORY | (DS_DST_TEXTURE_REGION << 1);
        tr.Source.Memory.Source = tex_src;
        tr.Source.Memory.Size = tex->mip1_off;
        tr.Destination.Texture.Resource = tex;
        tr.Destination.Texture.SubresourceIndex = 0;
        tr.Destination.Texture.Region = (DS_BOX){ 0, 0, 0, 64, 16, 1 };
        tr.UncompressedSize = tex->mip1_off;
        q->lpVtbl->EnqueueRequest(q, &tr);
        q->lpVtbl->EnqueueStatus(q, sa, 1);
        q->lpVtbl->Submit(q);
        for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 1); i++) Sleep(1);
        CHECK(sa->lpVtbl->GetHResult(sa, 1) == S_OK && memcmp(tex->buf, tex_src, tex->mip1_off) == 0,
              "PH1-GFX-02: texture region mode %d exact", mode);

        memset(tex->buf, 0, tex->size);
        DS_REQUEST mr = {0};
        mr.Options.CompressionFormat = DS_COMP_NONE;
        mr.Options.Types = DS_SOURCE_MEMORY | (DS_DST_MULTIPLE_SUBRESOURCES << 1);
        mr.Source.Memory.Source = tex_src;
        mr.Source.Memory.Size = (UINT32)tex->size;
        mr.Destination.MultipleSubresources.Resource = tex;
        mr.Destination.MultipleSubresources.FirstSubresource = 0;
        mr.UncompressedSize = (UINT32)tex->size;
        q->lpVtbl->EnqueueRequest(q, &mr);
        q->lpVtbl->EnqueueStatus(q, sa, 2);
        q->lpVtbl->Submit(q);
        for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 2); i++) Sleep(1);
        CHECK(sa->lpVtbl->GetHResult(sa, 2) == S_OK && memcmp(tex->buf, tex_src, tex->size) == 0,
              "PH1-GFX-02: multiple subresources mode %d exact", mode);

        free(tex_src);
        dmr_rl(tex);
    }
    g_ds_fp_pitch_override = 0;

    /* PH1-GFX-03: Custom decompression queue depth > 1 (both MEMORY and FILE queues) + Job pool reuse */
    IDStorageCustomDecompQueue1 *cq = NULL;
    CHECK(fac->lpVtbl->QueryInterface(fac, &IID_DSCustom1, (void **)&cq) == S_OK && cq, "PH1-GFX-03: QI custom queue");
    if (cq) {
        CustomDecompCtx cctx = { cq, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0, 0 };
        HANDLE cth = CreateThread(NULL, 0, custom_decomp_worker, &cctx, 0, NULL);
        const int N = 8;
        uint8_t c_in[8][256], c_out[8][256];
        for (int i = 0; i < N; i++)
            for (int j = 0; j < 256; j++) c_in[i][j] = (uint8_t)((i * 31 + j) ^ 0x5A);

        /* Wave 1 & Wave 2 on MEMORY queue (exercises depth > 1 AND pooled Job reuse) */
        for (int wave = 0; wave < 2; wave++) {
            memset(c_out, 0, sizeof c_out);
            for (int i = 0; i < N; i++) {
                DS_REQUEST cr = {0};
                cr.Options.CompressionFormat = DS_COMP_CUSTOM_0;
                cr.Options.Types = DS_SOURCE_MEMORY | (DS_DST_MEMORY << 1);
                cr.Source.Memory.Source = c_in[i];
                cr.Source.Memory.Size = 256;
                cr.Destination.Memory.Buffer = c_out[i];
                cr.Destination.Memory.Size = 256;
                cr.UncompressedSize = 256;
                q->lpVtbl->EnqueueRequest(q, &cr);
            }
            q->lpVtbl->EnqueueStatus(q, sa, 3);
            q->lpVtbl->Submit(q);
            for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 3); i++) Sleep(1);
            CHECK(sa->lpVtbl->GetHResult(sa, 3) == S_OK, "PH1-GFX-03: mem custom wave %d ok", wave);
            for (int i = 0; i < N; i++)
                for (int j = 0; j < 256; j++)
                    if (c_out[i][j] != (uint8_t)(i * 31 + j)) { CHECK(0, "PH1-GFX-03: mem data mismatch"); goto done_mem_chk; }
        done_mem_chk:;
        }
        CHECK(cctx.max_batch_seen > 1, "PH1-GFX-03: mem custom queue depth > 1 (max_batch=%ld)", cctx.max_batch_seen);

        /* Review item 4: submission-order FirstFailure on MEMORY custom batch with mid-batch prep error */
        InterlockedExchange(&cctx.fail_next_first, 1);
        for (int i = 0; i < 3; i++) {
            DS_REQUEST cr = {0};
            cr.Options.CompressionFormat = DS_COMP_CUSTOM_0;
            cr.Options.Types = DS_SOURCE_MEMORY | (DS_DST_MEMORY << 1);
            cr.Source.Memory.Source = c_in[i];
            cr.Source.Memory.Size = 256;
            cr.Destination.Memory.Buffer = c_out[i];
            cr.Destination.Memory.Size = (i == 1) ? 128u : 256u; /* item 1 fails prep */
            cr.UncompressedSize = 256;
            q->lpVtbl->EnqueueRequest(q, &cr);
        }
        q->lpVtbl->EnqueueStatus(q, sa, 3);
        q->lpVtbl->Submit(q);
        for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 3); i++) Sleep(1);
        CHECK(sa->lpVtbl->GetHResult(sa, 3) == E_FAIL,
              "PH1-GFX-03: mem batch preserves item 0 E_FAIL before item 1 prep err (got 0x%08lx)",
              (unsigned long)sa->lpVtbl->GetHResult(sa, 3));

        /* Wave 3 on FILE queue */
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"ph1", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, c_in, sizeof c_in, &wr, NULL);
        CloseHandle(hf);

        IDStorageFile *dsf = NULL;
        CHECK(fac->lpVtbl->OpenFile(fac, tmpfile, &IID_DSFile, (void **)&dsf) == S_OK && dsf, "PH1-GFX-03: OpenFile");
        DS_QUEUE_DESC fqd = { DS_SOURCE_FILE, 128, 0, "ph1_file_q", NULL };
        IDStorageQueue *fq = NULL;
        CHECK(fac->lpVtbl->CreateQueue(fac, &fqd, &IID_DSQueue, (void **)&fq) == S_OK && fq, "PH1-GFX-03: CreateQueue FILE");
        if (dsf && fq) {
            cctx.max_batch_seen = 0;
            memset(c_out, 0, sizeof c_out);
            for (int i = 0; i < N; i++) {
                DS_REQUEST cr = {0};
                cr.Options.CompressionFormat = DS_COMP_CUSTOM_0;
                cr.Options.Types = DS_SOURCE_FILE | (DS_DST_MEMORY << 1);
                cr.Source.File.File = dsf;
                cr.Source.File.Offset = (UINT64)i * 256u;
                cr.Source.File.Size = 256;
                cr.Destination.Memory.Buffer = c_out[i];
                cr.Destination.Memory.Size = 256;
                cr.UncompressedSize = 256;
                fq->lpVtbl->EnqueueRequest(fq, &cr);
            }
            fq->lpVtbl->EnqueueStatus(fq, sa, 3);
            fq->lpVtbl->Submit(fq);
            for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 3); i++) Sleep(1);
            CHECK(sa->lpVtbl->GetHResult(sa, 3) == S_OK, "PH1-GFX-03: file custom ok");
            CHECK(cctx.max_batch_seen > 1, "PH1-GFX-03: file custom queue depth > 1 (max_batch=%ld)", cctx.max_batch_seen);
            for (int i = 0; i < N; i++)
                for (int j = 0; j < 256; j++)
                    if (c_out[i][j] != (uint8_t)(i * 31 + j)) { CHECK(0, "PH1-GFX-03: file data mismatch"); goto done_file_chk; }
        done_file_chk:;
            /* Review item 4: submission-order FirstFailure on FILE custom batch with mid-batch prep error */
            InterlockedExchange(&cctx.fail_next_first, 1);
            for (int i = 0; i < 3; i++) {
                DS_REQUEST cr = {0};
                cr.Options.CompressionFormat = DS_COMP_CUSTOM_0;
                cr.Options.Types = DS_SOURCE_FILE | (DS_DST_MEMORY << 1);
                cr.Source.File.File = dsf;
                cr.Source.File.Offset = (UINT64)i * 256u;
                cr.Source.File.Size = 256;
                cr.Destination.Memory.Buffer = (i == 1) ? (void *)(uintptr_t)0x1000u : c_out[i];
                cr.Destination.Memory.Size = 256;
                cr.UncompressedSize = 256;
                fq->lpVtbl->EnqueueRequest(fq, &cr);
            }
            fq->lpVtbl->EnqueueStatus(fq, sa, 3);
            fq->lpVtbl->Submit(fq);
            for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 3); i++) Sleep(1);
            CHECK(sa->lpVtbl->GetHResult(sa, 3) == E_FAIL,
                  "PH1-GFX-03: file batch preserves item 0 E_FAIL before item 1 prep err (got 0x%08lx)",
                  (unsigned long)sa->lpVtbl->GetHResult(sa, 3));
            fq->lpVtbl->Close(fq);
            fq->lpVtbl->Release(fq);
            dsf->lpVtbl->Close(dsf);
            dsf->lpVtbl->Release(dsf);
        }
        DeleteFileW(tmpfile);
        SetEvent(cctx.stop_ev);
        WaitForSingleObject(cth, 5000);
        CloseHandle(cth);
        CloseHandle(cctx.stop_ev);
        cq->lpVtbl->Release(cq);
    }

    q->lpVtbl->Close(q);
    q->lpVtbl->Release(q);

    /* SIB-PH1-ALC-10: PAGE_READONLY staging pointer caught cleanly via tt_poke_copy_raw without crashing */
    g_ds_stg_ro_mode = 1;
    IDStorageQueue *q_ro = NULL;
    CHECK(fac->lpVtbl->CreateQueue(fac, &qd, &IID_DSQueue, (void **)&q_ro) == S_OK && q_ro, "SIB-PH1-ALC-10: CreateQueue RO");
    if (q_ro) {
        DS_REQUEST r = {0};
        r.Options.CompressionFormat = DS_COMP_NONE;
        r.Options.Types = DS_SOURCE_MEMORY | (DS_DST_BUFFER << 1);
        r.Source.Memory.Source = src_data;
        r.Source.Memory.Size = 4096;
        r.Destination.Buffer.Resource = dst_buf;
        r.Destination.Buffer.Offset = 0;
        r.Destination.Buffer.Size = 4096;
        r.UncompressedSize = 4096;
        q_ro->lpVtbl->EnqueueRequest(q_ro, &r);
        q_ro->lpVtbl->EnqueueStatus(q_ro, sa, 0);
        q_ro->lpVtbl->Submit(q_ro);
        for (int i = 0; i < 5000 && !sa->lpVtbl->IsComplete(sa, 0); i++) Sleep(1);
        CHECK(sa->lpVtbl->IsComplete(sa, 0) && sa->lpVtbl->GetHResult(sa, 0) == (HRESULT)0x89240038u,
              "SIB-PH1-ALC-10: RO staging returns E_DS_ACCESS_VIOLATION (hr=0x%08lx)", (unsigned long)sa->lpVtbl->GetHResult(sa, 0));
        q_ro->lpVtbl->Close(q_ro);
        q_ro->lpVtbl->Release(q_ro);
    }
    g_ds_stg_ro_mode = 0;

    CloseHandle(user_fe.ev);
    dmr_rl(dst_buf);
    free(src_data);
    sa->lpVtbl->Release(sa);
    fac->lpVtbl->Release(fac);
    FreeLibrary(hds);
}

/* ================================================================
 * PH1-GFX-05: DirectDraw color-keyed BltFast / Blt fast path & 1:1 complex blit
 * ================================================================ */
#define DDSD_CAPS        0x00000001u
#define DDSD_HEIGHT      0x00000002u
#define DDSD_WIDTH       0x00000004u
#define DDSD_PIXELFORMAT 0x00001000u
#define DDSCAPS_OFFSCREENPLAIN 0x00000040u
#define DDSCAPS_SYSTEMMEMORY   0x00000800u
#define DDPF_RGB               0x00000040u
#define DDPF_PALETTEINDEXED8   0x00000020u
#define DDCKEY_SRCBLT          0x00000008u
#define DDBLT_KEYSRC           0x00008000u
#define DDBLT_KEYSRCOVERRIDE   0x00010000u
#define DDBLT_WAIT             0x01000000u
#define DDBLTFAST_SRCCOLORKEY  0x00000001u
#define DDBLTFAST_WAIT         0x00000010u
#define DDLOCK_WAIT            0x00000001u

typedef struct { DWORD dwColorSpaceLowValue; DWORD dwColorSpaceHighValue; } DD_CKEY;
typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount;
    DWORD dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} DD_PF;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DD_CKEY ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    DD_PF ddpfPixelFormat;
    DWORD ddsCaps;
} DD_SDESC;
typedef struct {
    DWORD dwSize, dwDDFX, dwROP, dwDDROP, dwRotationAngle, dwZBufferOpCode;
    DWORD dwZBufferLow, dwZBufferHigh, dwZBufferBaseDest, dwZDestConstBitDepth;
    union { DWORD dwZDestConst; void *p1; };
    DWORD dwZSrcConstBitDepth;
    union { DWORD dwZSrcConst; void *p2; };
    DWORD dwAlphaEdgeBlendBitDepth, dwAlphaEdgeBlend, dwReserved, dwAlphaDestConstBitDepth;
    union { DWORD dwAlphaDestConst; void *p3; };
    DWORD dwAlphaSrcConstBitDepth;
    union { DWORD dwAlphaSrcConst; void *p4; };
    union { DWORD dwFillColor; DWORD dwFillDepth; void *p5; };
    DD_CKEY ddckDestColorkey, ddckSrcColorkey;
} DD_BLTFX;

typedef struct IDDrawClipper { const struct { IUNK(struct IDDrawClipper)
    HRESULT (WINAPI *GetClipList)(struct IDDrawClipper *, RECT *, RGNDATA *, DWORD *);
    HRESULT (WINAPI *GetHWnd)(struct IDDrawClipper *, HWND *);
    HRESULT (WINAPI *Initialize)(struct IDDrawClipper *, void *, DWORD);
    HRESULT (WINAPI *IsClipListChanged)(struct IDDrawClipper *, BOOL *);
    HRESULT (WINAPI *SetClipList)(struct IDDrawClipper *, RGNDATA *, DWORD);
    HRESULT (WINAPI *SetHWnd)(struct IDDrawClipper *, DWORD, HWND);
} *lpVtbl; } IDDrawClipper;

typedef struct IDDrawSurf { const struct { IUNK(struct IDDrawSurf)
    void *m[2];
    HRESULT (WINAPI *Blt)(struct IDDrawSurf *, RECT *, struct IDDrawSurf *, RECT *, DWORD, DD_BLTFX *);
    void *m2[1];
    HRESULT (WINAPI *BltFast)(struct IDDrawSurf *, DWORD, DWORD, struct IDDrawSurf *, RECT *, DWORD);
    void *m3[17];
    HRESULT (WINAPI *Lock)(struct IDDrawSurf *, RECT *, DD_SDESC *, DWORD, HANDLE);
    void *m4[2];
    HRESULT (WINAPI *SetClipper)(struct IDDrawSurf *, IDDrawClipper *);
    HRESULT (WINAPI *SetColorKey)(struct IDDrawSurf *, DWORD, DD_CKEY *);
    void *m5[2];
    HRESULT (WINAPI *Unlock)(struct IDDrawSurf *, void *);
} *lpVtbl; } IDDrawSurf;

typedef struct IDDraw { const struct { IUNK(struct IDDraw)
    void *m[1];
    HRESULT (WINAPI *CreateClipper)(struct IDDraw *, DWORD, IDDrawClipper **, void *);
    void *m2[1];
    HRESULT (WINAPI *CreateSurface)(struct IDDraw *, DD_SDESC *, IDDrawSurf **, void *);
    void *m3[13];
    HRESULT (WINAPI *SetCooperativeLevel)(struct IDDraw *, HWND, DWORD);
} *lpVtbl; } IDDraw;

static void test_ph1_gfx_05_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "PH1-GFX-05: LoadLibrary ddraw.dll");
    if (!hdd) return;
    typedef HRESULT (WINAPI *fn_ddc)(GUID *, IDDraw **, void *);
    fn_ddc pCreate = (fn_ddc)GetProcAddress(hdd, "DirectDrawCreate");
    IDDraw *dd = NULL;
    CHECK(pCreate && pCreate(NULL, &dd, NULL) == 0 && dd, "PH1-GFX-05: DirectDrawCreate");
    if (!dd) { FreeLibrary(hdd); return; }
    CHECK(dd->lpVtbl->SetCooperativeLevel(dd, NULL, 8 /* DDSCL_NORMAL */) == 0, "PH1-GFX-05: SetCooperativeLevel");

    const DWORD bpps[3] = { 8, 16, 32 };
    for (int bi = 0; bi < 3; bi++) {
        DWORD bpp = bpps[bi];
        DD_SDESC sd = {0};
        sd.dwSize = sizeof sd;
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        sd.dwWidth = 32; sd.dwHeight = 16;
        sd.ddsCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        sd.ddpfPixelFormat.dwSize = sizeof(DD_PF);
        sd.ddpfPixelFormat.dwRGBBitCount = bpp;
        if (bpp == 8) sd.ddpfPixelFormat.dwFlags = DDPF_PALETTEINDEXED8 | DDPF_RGB;
        else if (bpp == 16) {
            sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
            sd.ddpfPixelFormat.dwRBitMask = 0xF800; sd.ddpfPixelFormat.dwGBitMask = 0x07E0; sd.ddpfPixelFormat.dwBBitMask = 0x001F;
        } else {
            sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
            sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000; sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00; sd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
        }
        IDDrawSurf *src = NULL, *dst = NULL;
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &src, NULL) == 0 && src, "PH1-GFX-05: src bpp=%lu", (unsigned long)bpp);
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &dst, NULL) == 0 && dst, "PH1-GFX-05: dst bpp=%lu", (unsigned long)bpp);
        if (!src || !dst) continue;

        DWORD bg = (bpp == 8) ? 0x11u : (bpp == 16) ? 0x1234u : 0x00112233u;
        DWORD fg = (bpp == 8) ? 0xAAu : (bpp == 16) ? 0xF800u : 0x00AABBCCu;
        DWORD key_lo = (bpp == 8) ? 0x20u : (bpp == 16) ? 0x07E0u : 0x0000FF00u;
        DWORD key_hi = (bpp == 8) ? 0x22u : (bpp == 16) ? 0x07E2u : 0x0000FF02u;

        DD_SDESC ls = { sizeof ls }, ld = { sizeof ld };
        CHECK(src->lpVtbl->Lock(src, NULL, &ls, DDLOCK_WAIT, NULL) == 0, "PH1-GFX-05: lock src");
        CHECK(dst->lpVtbl->Lock(dst, NULL, &ld, DDLOCK_WAIT, NULL) == 0, "PH1-GFX-05: lock dst");
        for (int y = 0; y < 16; y++) {
            uint8_t *sr = (uint8_t *)ls.lpSurface + y * ls.lPitch;
            uint8_t *dr = (uint8_t *)ld.lpSurface + y * ld.lPitch;
            for (int x = 0; x < 32; x++) {
                DWORD sv = (x % 3 == 0) ? key_lo : (x % 3 == 1) ? key_hi : fg;
                if (bpp == 8) { sr[x] = (uint8_t)sv; dr[x] = (uint8_t)bg; }
                else if (bpp == 16) { ((uint16_t *)sr)[x] = (uint16_t)sv; ((uint16_t *)dr)[x] = (uint16_t)bg; }
                else { ((uint32_t *)sr)[x] = sv; ((uint32_t *)dr)[x] = bg; }
            }
        }
        src->lpVtbl->Unlock(src, NULL);
        dst->lpVtbl->Unlock(dst, NULL);

        /* Single-value source color key via BltFast (fast path) */
        DD_CKEY ck = { key_lo, key_lo };
        CHECK(src->lpVtbl->SetColorKey(src, DDCKEY_SRCBLT, &ck) == 0, "PH1-GFX-05: SetColorKey");
        RECT r = { 0, 0, 32, 16 };
        CHECK(dst->lpVtbl->BltFast(dst, 0, 0, src, &r, DDBLTFAST_SRCCOLORKEY | DDBLTFAST_WAIT) == 0, "PH1-GFX-05: BltFast single key");
        CHECK(dst->lpVtbl->Lock(dst, NULL, &ld, DDLOCK_WAIT, NULL) == 0, "PH1-GFX-05: lock verify1");
        for (int x = 0; x < 32; x++) {
            uint8_t *dr = (uint8_t *)ld.lpSurface;
            DWORD got = (bpp == 8) ? dr[x] : (bpp == 16) ? ((uint16_t *)dr)[x] : ((uint32_t *)dr)[x];
            DWORD exp = (x % 3 == 0) ? bg : (x % 3 == 1) ? key_hi : fg;
            if (got != exp) { CHECK(0, "PH1-GFX-05: bpp=%lu single x=%d got=%#lx exp=%#lx", (unsigned long)bpp, x, (unsigned long)got, (unsigned long)exp); break; }
        }
        /* Reset dst to bg and test range key via DDBLT_KEYSRCOVERRIDE (fast path) */
        for (int y = 0; y < 16; y++) {
            uint8_t *dr = (uint8_t *)ld.lpSurface + y * ld.lPitch;
            for (int x = 0; x < 32; x++) {
                if (bpp == 8) dr[x] = (uint8_t)bg;
                else if (bpp == 16) ((uint16_t *)dr)[x] = (uint16_t)bg;
                else ((uint32_t *)dr)[x] = bg;
            }
        }
        dst->lpVtbl->Unlock(dst, NULL);

        DD_BLTFX fx = {0};
        fx.dwSize = sizeof fx;
        fx.ddckSrcColorkey.dwColorSpaceLowValue = key_lo;
        fx.ddckSrcColorkey.dwColorSpaceHighValue = key_hi;
        CHECK(dst->lpVtbl->Blt(dst, &r, src, &r, DDBLT_KEYSRCOVERRIDE | DDBLT_WAIT, &fx) == 0, "PH1-GFX-05: Blt range key");
        CHECK(dst->lpVtbl->Lock(dst, NULL, &ld, DDLOCK_WAIT, NULL) == 0, "PH1-GFX-05: lock verify2");
        for (int x = 0; x < 32; x++) {
            uint8_t *dr = (uint8_t *)ld.lpSurface;
            DWORD got = (bpp == 8) ? dr[x] : (bpp == 16) ? ((uint16_t *)dr)[x] : ((uint32_t *)dr)[x];
            DWORD exp = (x % 3 == 2) ? fg : bg;
            if (got != exp) { CHECK(0, "PH1-GFX-05: bpp=%lu range x=%d got=%#lx exp=%#lx", (unsigned long)bpp, x, (unsigned long)got, (unsigned long)exp); break; }
        }
        dst->lpVtbl->Unlock(dst, NULL);

        /* Clipped 1:1 blit via clipper (exercises do_blt_complex + blit 1:1 division-free path) */
        IDDrawClipper *clip = NULL;
        CHECK(dd->lpVtbl->CreateClipper(dd, 0, &clip, NULL) == 0 && clip, "PH1-GFX-05: CreateClipper");
        if (clip) {
            struct { RGNDATAHEADER hdr; RECT rc; } rgn = { { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 1, sizeof(RECT), { 4, 2, 20, 10 } }, { 4, 2, 20, 10 } };
            CHECK(clip->lpVtbl->SetClipList(clip, (RGNDATA *)&rgn, 0) == 0, "PH1-GFX-05: SetClipList");
            CHECK(dst->lpVtbl->SetClipper(dst, clip) == 0, "PH1-GFX-05: SetClipper");
            CHECK(dst->lpVtbl->Blt(dst, &r, src, &r, DDBLT_KEYSRC | DDBLT_WAIT, NULL) == 0, "PH1-GFX-05: clipped 1:1 Blt");
            dst->lpVtbl->SetClipper(dst, NULL);
            clip->lpVtbl->Release(clip);
        }

        src->lpVtbl->Release(src);
        dst->lpVtbl->Release(dst);
    }
    dd->lpVtbl->Release(dd);
    FreeLibrary(hdd);
}

/* ================================================================
 * PH1-GFX-07: GDI BitBlt memdc_shared_lock / memdc_shared_pair
 * ================================================================ */
static DWORD WINAPI gdi_blt_thread(void *arg)
{
    int id = (int)(INT_PTR)arg;
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    DWORD *sb = NULL, *db = NULL;
    HBITMAP sbm = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, (void **)&sb, NULL, 0);
    HBITMAP dbm = CreateDIBSection(ddc, &bi, DIB_RGB_COLORS, (void **)&db, NULL, 0);
    HGDIOBJ so = SelectObject(sdc, sbm), do_ = SelectObject(ddc, dbm);
    HBRUSH br = CreateSolidBrush(RGB(0x10 + id * 16, 0x20, 0x30));
    HGDIOBJ bo = SelectObject(ddc, br);

    for (int i = 0; i < 32 * 32; i++) { sb[i] = 0x00AA5500u; db[i] = 0x0000FF0Fu; }
    for (int iter = 0; iter < 100; iter++) {
        /* PATCOPY (!rop_uses_src -> memdc_shared_lock) */
        CHECK(BitBlt(ddc, 0, 0, 16, 16, NULL, 0, 0, PATCOPY), "PH1-GFX-07: PATCOPY");
        /* SRCPAINT (rop_uses_src -> memdc_shared_pair) */
        CHECK(BitBlt(ddc, 16, 0, 16, 16, sdc, 0, 0, SRCPAINT), "PH1-GFX-07: SRCPAINT");
        /* Viewport-shifted SRCCOPY (misses bitblt_fast_srccopy -> hits bitblt_slow memdc_shared_pair!) */
        SetViewportOrgEx(ddc, 2, 2, NULL);
        CHECK(BitBlt(ddc, 0, 16, 12, 12, sdc, 0, 0, SRCCOPY), "PH1-GFX-07: shifted SRCCOPY");
        SetViewportOrgEx(ddc, 0, 0, NULL);
    }
    CHECK((db[0] & 0x00FFFFFFu) == ((DWORD)(0x10 + id * 16) << 16 | 0x2000u | 0x30u),
          "PH1-GFX-07: PATCOPY pixel=%#lx", (unsigned long)db[0]);
    CHECK((db[16] & 0x00FFFFFFu) == (0x00AA5500u | 0x0000FF0Fu),
          "PH1-GFX-07: SRCPAINT pixel=%#lx", (unsigned long)db[16]);
    CHECK((db[18 * 32 + 2] & 0x00FFFFFFu) == 0x00AA5500u,
          "PH1-GFX-07: shifted SRCCOPY pixel=%#lx", (unsigned long)db[18 * 32 + 2]);

    SelectObject(ddc, bo); DeleteObject(br);
    SelectObject(sdc, so); SelectObject(ddc, do_);
    DeleteObject(sbm); DeleteObject(dbm);
    DeleteDC(sdc); DeleteDC(ddc);
    return 0;
}

static void test_ph1_gfx_07_gdi_bitblt(void)
{
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, gdi_blt_thread, (void *)(INT_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 10000) == WAIT_OBJECT_0, "PH1-GFX-07: 4 concurrent GDI threads");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ================================================================
 * PH1-GFX-08 & 09: DirectWrite GetGlyphs ThreadShapeCache & GetDesignGlyphAdvances cache
 * ================================================================ */
typedef struct { UINT16 script; UINT32 shapes; } DW_SCRIPT_ANALYSIS;
typedef struct { UINT16 isShapedAlone:1; UINT16 reserved:15; } DW_TEXT_PROPS;
typedef struct { UINT16 justification:4; UINT16 isClusterStart:1; UINT16 isDiacritic:1; UINT16 isZeroWidthSpace:1; UINT16 reserved:9; } DW_GLYPH_PROPS;
typedef struct { FLOAT advanceOffset; FLOAT ascenderOffset; } DW_GLYPH_OFFSET;
typedef struct {
    INT32 leftSideBearing; UINT32 advanceWidth; INT32 rightSideBearing;
    INT32 topSideBearing; UINT32 advanceHeight; INT32 bottomSideBearing; INT32 verticalOriginY;
} DW_GLYPH_METRICS;

typedef struct IDWriteFontFace1 { const struct { IUNK(struct IDWriteFontFace1)
    UINT32 (WINAPI *GetType)(struct IDWriteFontFace1 *);
    HRESULT (WINAPI *GetFiles)(struct IDWriteFontFace1 *, UINT32 *, void **);
    UINT32 (WINAPI *GetIndex)(struct IDWriteFontFace1 *);
    UINT32 (WINAPI *GetSimulations)(struct IDWriteFontFace1 *);
    BOOL (WINAPI *IsSymbolFont)(struct IDWriteFontFace1 *);
    void (WINAPI *GetMetrics)(struct IDWriteFontFace1 *, void *);
    UINT16 (WINAPI *GetGlyphCount)(struct IDWriteFontFace1 *);
    HRESULT (WINAPI *GetDesignGlyphMetrics)(struct IDWriteFontFace1 *, const UINT16 *, UINT32, DW_GLYPH_METRICS *, BOOL);
    HRESULT (WINAPI *GetGlyphIndices)(struct IDWriteFontFace1 *, const UINT32 *, UINT32, UINT16 *);
    void *m[11];
    HRESULT (WINAPI *GetDesignGlyphAdvances)(struct IDWriteFontFace1 *, UINT32, const UINT16 *, INT32 *, BOOL);
    HRESULT (WINAPI *GetGdiCompatibleGlyphAdvances)(struct IDWriteFontFace1 *, FLOAT, FLOAT, const void *, BOOL, BOOL, UINT32, const UINT16 *, INT32 *);
} *lpVtbl; } IDWriteFontFace1;

typedef struct IDWriteFont { const struct { IUNK(struct IDWriteFont)
    void *m[9];
    HRESULT (WINAPI *HasCharacter)(struct IDWriteFont *, UINT32, BOOL *);
    HRESULT (WINAPI *CreateFontFace)(struct IDWriteFont *, void **);
} *lpVtbl; } IDWriteFont;

typedef struct IDWriteFontFamily { const struct { IUNK(struct IDWriteFontFamily)
    void *m[2];
    HRESULT (WINAPI *GetFont)(struct IDWriteFontFamily *, UINT32, IDWriteFont **);
} *lpVtbl; } IDWriteFontFamily;

typedef struct IDWriteFontCollection { const struct { IUNK(struct IDWriteFontCollection)
    UINT32 (WINAPI *GetFontFamilyCount)(struct IDWriteFontCollection *);
    HRESULT (WINAPI *GetFontFamily)(struct IDWriteFontCollection *, UINT32, IDWriteFontFamily **);
} *lpVtbl; } IDWriteFontCollection;

typedef struct IDWriteTextAnalyzer { const struct { IUNK(struct IDWriteTextAnalyzer)
    void *m[4];
    HRESULT (WINAPI *GetGlyphs)(struct IDWriteTextAnalyzer *, const WCHAR *, UINT32, void *, BOOL, BOOL,
                                const DW_SCRIPT_ANALYSIS *, const WCHAR *, void *, const void **, const UINT32 *, UINT32,
                                UINT32, UINT16 *, DW_TEXT_PROPS *, UINT16 *, DW_GLYPH_PROPS *, UINT32 *);
    HRESULT (WINAPI *GetGlyphPlacements)(struct IDWriteTextAnalyzer *, const WCHAR *, const UINT16 *, DW_TEXT_PROPS *, UINT32,
                                         const UINT16 *, const DW_GLYPH_PROPS *, UINT32, void *, FLOAT, BOOL, BOOL,
                                         const DW_SCRIPT_ANALYSIS *, const WCHAR *, const void **, const UINT32 *, UINT32,
                                         FLOAT *, DW_GLYPH_OFFSET *);
} *lpVtbl; } IDWriteTextAnalyzer;

typedef struct IDWriteFactory { const struct { IUNK(struct IDWriteFactory)
    HRESULT (WINAPI *GetSystemFontCollection)(struct IDWriteFactory *, IDWriteFontCollection **, BOOL);
    void *m[17];
    HRESULT (WINAPI *CreateTextAnalyzer)(struct IDWriteFactory *, IDWriteTextAnalyzer **);
} *lpVtbl; } IDWriteFactory;

DEFINE_GUID(IID_DWFactory,  0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
DEFINE_GUID(IID_DWFontFace1, 0xa71efdb4, 0x9fdb, 0x4838, 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf);

typedef struct { IDWriteFontFace1 *ff1; UINT16 gids[12]; INT32 exp_h[12]; INT32 exp_v[12]; } DwAdvThrArg;

static DWORD WINAPI dwrite_adv_thread(void *p)
{
    DwAdvThrArg *a = (DwAdvThrArg *)p;
    INT32 h[12], v[12];
    for (int iter = 0; iter < 50; iter++) {
        CHECK(a->ff1->lpVtbl->GetDesignGlyphAdvances(a->ff1, 12, a->gids, h, FALSE) == S_OK, "PH1-GFX-09: mt hadv");
        CHECK(a->ff1->lpVtbl->GetDesignGlyphAdvances(a->ff1, 12, a->gids, v, TRUE) == S_OK, "PH1-GFX-09: mt vadv");
        if (memcmp(h, a->exp_h, sizeof h) != 0 || memcmp(v, a->exp_v, sizeof v) != 0) {
            CHECK(0, "PH1-GFX-09: mt advance mismatch");
            break;
        }
    }
    return 0;
}

static void test_ph1_gfx_08_09_dwrite(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "PH1-GFX-08..09: LoadLibrary dwrite.dll");
    if (!hdw) return;
    typedef HRESULT (WINAPI *fn_dwcf)(INT32, REFIID, void **);
    fn_dwcf pCreate = (fn_dwcf)GetProcAddress(hdw, "DWriteCreateFactory");
    IDWriteFactory *fac = NULL;
    CHECK(pCreate && pCreate(0, &IID_DWFactory, (void **)&fac) == S_OK && fac, "PH1-GFX-08..09: DWriteCreateFactory");
    if (!fac) { FreeLibrary(hdw); return; }

    IDWriteFontCollection *fc = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    void *ff_raw = NULL;
    IDWriteFontFace1 *ff1 = NULL;
    IDWriteTextAnalyzer *ta = NULL;
    CHECK(fac->lpVtbl->GetSystemFontCollection(fac, &fc, FALSE) == S_OK && fc && fc->lpVtbl->GetFontFamilyCount(fc) > 0, "PH1-GFX-08..09: sys fonts");
    UINT32 fcnt = fc ? fc->lpVtbl->GetFontFamilyCount(fc) : 0;
    for (UINT32 fi = 0; fi < fcnt && !font; fi++) {
        IDWriteFontFamily *cand_fam = NULL;
        IDWriteFont *cand_font = NULL;
        if (fc->lpVtbl->GetFontFamily(fc, fi, &cand_fam) == S_OK && cand_fam) {
            if (cand_fam->lpVtbl->GetFont(cand_fam, 0, &cand_font) == S_OK && cand_font) {
                BOOL h1 = FALSE, h2 = FALSE;
                if (cand_font->lpVtbl->HasCharacter(cand_font, '1', &h1) == S_OK && h1 &&
                    cand_font->lpVtbl->HasCharacter(cand_font, '2', &h2) == S_OK && h2) {
                    fam = cand_fam; font = cand_font;
                    break;
                }
                cand_font->lpVtbl->Release(cand_font);
            }
            cand_fam->lpVtbl->Release(cand_fam);
        }
    }
    CHECK(fam && font, "PH1-GFX-08..09: found Latin font");
    if (font) CHECK(font->lpVtbl->CreateFontFace(font, &ff_raw) == S_OK && ff_raw, "PH1-GFX-08..09: CreateFontFace");
    CHECK(((IDWriteFontFace1 *)ff_raw)->lpVtbl->QueryInterface((IDWriteFontFace1 *)ff_raw, &IID_DWFontFace1, (void **)&ff1) == S_OK && ff1, "PH1-GFX-09: QI FontFace1");
    CHECK(fac->lpVtbl->CreateTextAnalyzer(fac, &ta) == S_OK && ta, "PH1-GFX-08: CreateTextAnalyzer");

    if (ta && ff1) {
        /* PH1-GFX-08: GetGlyphs cache hit parity + key discrimination + buffer-too-small on hit */
        const WCHAR *s1 = L"FPS: 144.0";
        const WCHAR *s2 = L"FPS: 240.0";
        UINT32 len = 10;
        DW_SCRIPT_ANALYSIS sa = { 25 /* Latin */, 0 };
        UINT16 cl1[16], gl1[32], cl2[16], gl2[32], gl_s2[32];
        DW_TEXT_PROPS tp1[16], tp2[16];
        DW_GLYPH_PROPS gp1[32], gp2[32];
        UINT32 n1 = 0, n2 = 0, ns2 = 0;
        FLOAT adv1[32], adv2[32];
        DW_GLYPH_OFFSET off1[32], off2[32];

        CHECK(ta->lpVtbl->GetGlyphs(ta, s1, len, ff1, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0, 32, cl1, tp1, gl1, gp1, &n1) == S_OK && n1 > 0, "PH1-GFX-08: cold GetGlyphs");
        CHECK(ta->lpVtbl->GetGlyphPlacements(ta, s1, cl1, tp1, len, gl1, gp1, n1, ff1, 16.0f, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, adv1, off1) == S_OK, "PH1-GFX-08: cold placements");

        /* Warm cache hit must match bit-for-bit */
        CHECK(ta->lpVtbl->GetGlyphs(ta, s1, len, ff1, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0, 32, cl2, tp2, gl2, gp2, &n2) == S_OK, "PH1-GFX-08: warm GetGlyphs");
        CHECK(n1 == n2 && memcmp(cl1, cl2, len * sizeof(UINT16)) == 0 && memcmp(gl1, gl2, n1 * sizeof(UINT16)) == 0 &&
              memcmp(tp1, tp2, len * sizeof(DW_TEXT_PROPS)) == 0 && memcmp(gp1, gp2, n1 * sizeof(DW_GLYPH_PROPS)) == 0,
              "PH1-GFX-08: cached GetGlyphs matches cold exactly");
        CHECK(ta->lpVtbl->GetGlyphPlacements(ta, s1, cl2, tp2, len, gl2, gp2, n2, ff1, 16.0f, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, adv2, off2) == S_OK &&
              memcmp(adv1, adv2, n1 * sizeof(FLOAT)) == 0 && memcmp(off1, off2, n1 * sizeof(DW_GLYPH_OFFSET)) == 0,
              "PH1-GFX-08: placements after cached GetGlyphs match");

        /* E_NOT_SUFFICIENT_BUFFER on cache hit */
        CHECK(ta->lpVtbl->GetGlyphs(ta, s1, len, ff1, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0, 2, cl2, tp2, gl2, gp2, &n2) == (HRESULT)0x8007007Au,
              "PH1-GFX-08: small buffer on cache hit returns E_NOT_SUFFICIENT_BUFFER");

        /* Different string of same length must NOT collide with cached entry */
        CHECK(ta->lpVtbl->GetGlyphs(ta, s2, len, ff1, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0, 32, cl2, tp2, gl_s2, gp2, &ns2) == S_OK, "PH1-GFX-08: s2 GetGlyphs");
        CHECK(ns2 != n1 || memcmp(gl_s2, gl1, n1 * sizeof(UINT16)) != 0, "PH1-GFX-08: distinct text does not collide");

        /* PH1-GFX-09: GetDesignGlyphAdvances (low <256 lock-free + high >=256 map + sideways + GDI compat + MT) */
        UINT16 gcount = ff1->lpVtbl->GetGlyphCount(ff1);
        UINT16 gids[12];
        for (int i = 0; i < 8; i++) gids[i] = (UINT16)(i < gcount ? i : 0);
        for (int i = 8; i < 12; i++) gids[i] = (UINT16)((260 + i) < gcount ? (260 + i) : (gcount > 1 ? gcount - 1 : 0));

        INT32 h1[12], h2[12], v1[12], v2[12], gdi1[12], gdi2[12];
        DW_GLYPH_METRICS gm[12];
        CHECK(ff1->lpVtbl->GetDesignGlyphMetrics(ff1, gids, 12, gm, FALSE) == S_OK, "PH1-GFX-09: GetDesignGlyphMetrics");
        CHECK(ff1->lpVtbl->GetDesignGlyphAdvances(ff1, 12, gids, h1, FALSE) == S_OK, "PH1-GFX-09: cold hadv");
        CHECK(ff1->lpVtbl->GetDesignGlyphAdvances(ff1, 12, gids, h2, FALSE) == S_OK, "PH1-GFX-09: warm hadv");
        CHECK(memcmp(h1, h2, sizeof h1) == 0, "PH1-GFX-09: warm hadv matches cold");
        for (int i = 0; i < 12; i++)
            CHECK(h1[i] == (INT32)gm[i].advanceWidth, "PH1-GFX-09: hadv[%d]=%d != gm=%u", i, h1[i], gm[i].advanceWidth);
        CHECK(ff1->lpVtbl->GetDesignGlyphAdvances(ff1, 12, gids, v1, TRUE) == S_OK, "PH1-GFX-09: cold vadv");
        CHECK(ff1->lpVtbl->GetDesignGlyphAdvances(ff1, 12, gids, v2, TRUE) == S_OK, "PH1-GFX-09: warm vadv");
        CHECK(memcmp(v1, v2, sizeof v1) == 0, "PH1-GFX-09: warm vadv matches cold");
        CHECK(ff1->lpVtbl->GetGdiCompatibleGlyphAdvances(ff1, 16.0f, 1.0f, NULL, TRUE, FALSE, 12, gids, gdi1) == S_OK, "PH1-GFX-09: cold gdi adv");
        CHECK(ff1->lpVtbl->GetGdiCompatibleGlyphAdvances(ff1, 16.0f, 1.0f, NULL, TRUE, FALSE, 12, gids, gdi2) == S_OK &&
              memcmp(gdi1, gdi2, sizeof gdi1) == 0, "PH1-GFX-09: warm gdi adv matches cold");

        DwAdvThrArg arg;
        arg.ff1 = ff1;
        memcpy(arg.gids, gids, sizeof gids);
        memcpy(arg.exp_h, h1, sizeof h1);
        memcpy(arg.exp_v, v1, sizeof v1);
        HANDLE ths[4];
        for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, dwrite_adv_thread, &arg, 0, NULL);
        CHECK(WaitForMultipleObjects(4, ths, TRUE, 10000) == WAIT_OBJECT_0, "PH1-GFX-09: MT advance stress");
        for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    }
    if (ta) ta->lpVtbl->Release(ta);
    if (ff1) ff1->lpVtbl->Release(ff1);
    if (ff_raw) ((IDWriteFontFace1 *)ff_raw)->lpVtbl->Release((IDWriteFontFace1 *)ff_raw);
    if (font) font->lpVtbl->Release(font);
    if (fam) fam->lpVtbl->Release(fam);
    if (fc) fc->lpVtbl->Release(fc);
    fac->lpVtbl->Release(fac);
    FreeLibrary(hdw);
}

/* ================================================================
 * PH1-GFX-10: D3DKMT KMTQAITYPE_ADAPTERPERFDATA TTL seqlock cache
 * ================================================================ */
typedef struct { UINT32 hAdapter; LUID AdapterLuid; UINT32 NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { UINT32 NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT32 hAdapter; UINT32 Type; void *pPrivateDriverData; UINT32 PrivateDriverDataSize; } KMT_QAI;
typedef struct {
    UINT32 PhysicalAdapterIndex; UINT32 _pad0;
    UINT64 MemoryFrequency, MaxMemoryFrequency, MaxMemoryFrequencyOC, MemoryBandwidth, PCIEBandwidth;
    UINT32 FanRPM, Power, Temperature;
    BYTE PowerStateOverride, _pad1[3];
} KMT_PERFDATA;

static void test_ph1_gfx_10_d3dkmt(void)
{
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *fn_enum)(KMT_ENUMADAPTERS *);
    typedef LONG (WINAPI *fn_qai)(const KMT_QAI *);
    typedef LONG (WINAPI *fn_close)(const UINT32 *);
    fn_enum pEnum = (fn_enum)GetProcAddress(hgdi, "D3DKMTEnumAdapters");
    fn_qai pQai = (fn_qai)GetProcAddress(hgdi, "D3DKMTQueryAdapterInfo");
    fn_close pClose = (fn_close)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    CHECK(pEnum && pQai && pClose, "PH1-GFX-10: D3DKMT exports");
    if (!pEnum || !pQai || !pClose) return;

    KMT_ENUMADAPTERS ea = {0};
    LONG st = pEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters > 0, "PH1-GFX-10: EnumAdapters st=%ld n=%u", st, ea.NumAdapters);
    if (st != 0 || ea.NumAdapters == 0) return;

    UINT32 hAd = ea.Adapters[0].hAdapter;
    KMT_PERFDATA pd0 = {0}, pd1 = {0};
    KMT_QAI q = { hAd, 62 /* KMTQAITYPE_ADAPTERPERFDATA */, &pd0, sizeof pd0 };
    CHECK(pQai(&q) == 0, "PH1-GFX-10: cold ADAPTERPERFDATA");
    CHECK(pd0.MemoryFrequency == 1000000000ULL && pd0.Temperature > 0, "PH1-GFX-10: valid perfdata temp=%u", pd0.Temperature);

    /* 100 rapid queries hit the seqlock TTL cache (zero sysfs opens) */
    for (int i = 0; i < 100; i++) {
        memset(&pd1, 0, sizeof pd1);
        q.pPrivateDriverData = &pd1;
        CHECK(pQai(&q) == 0, "PH1-GFX-10: warm query %d", i);
        if (pd1.MemoryFrequency != pd0.MemoryFrequency || pd1.Temperature != pd0.Temperature || pd1.FanRPM != pd0.FanRPM) {
            CHECK(0, "PH1-GFX-10: cached perfdata diverged at %d", i);
            break;
        }
    }
    /* Validation still enforced on fast path */
    pd1.PhysicalAdapterIndex = 1;
    CHECK(pQai(&q) != 0, "PH1-GFX-10: PhysicalAdapterIndex=1 rejected");
    q.PrivateDriverDataSize = 16;
    pd1.PhysicalAdapterIndex = 0;
    CHECK(pQai(&q) != 0, "PH1-GFX-10: short buffer rejected");

    for (UINT32 i = 0; i < ea.NumAdapters; i++) pClose(&ea.Adapters[i].hAdapter);
}

/* ================================================================
 * PH1-GFX-11: GDI+ HDC fast path (direct 32bpp top-down & bottom-up DIB,
 *             deselected DIB fallback, cached mono DDB, overwrite skip-readback)
 * ================================================================ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_START;

static void test_ph1_gfx_11_gdiplus(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "PH1-GFX-11: LoadLibrary gdiplus.dll");
    if (!hgp) return;
    typedef int (WINAPI *fn_start)(ULONG_PTR *, const GP_START *, void *);
    typedef void (WINAPI *fn_stop)(ULONG_PTR);
    typedef int (WINAPI *fn_from_hdc)(HDC, void **);
    typedef int (WINAPI *fn_del_g)(void *);
    typedef int (WINAPI *fn_clear)(void *, DWORD);
    typedef int (WINAPI *fn_mk_br)(DWORD, void **);
    typedef int (WINAPI *fn_del_br)(void *);
    typedef int (WINAPI *fn_fill_r)(void *, void *, INT, INT, INT, INT);

    fn_start pStart = (fn_start)GetProcAddress(hgp, "GdiplusStartup");
    fn_stop pStop = (fn_stop)GetProcAddress(hgp, "GdiplusShutdown");
    fn_from_hdc pFromHdc = (fn_from_hdc)GetProcAddress(hgp, "GdipCreateFromHDC");
    fn_del_g pDelG = (fn_del_g)GetProcAddress(hgp, "GdipDeleteGraphics");
    fn_clear pClear = (fn_clear)GetProcAddress(hgp, "GdipGraphicsClear");
    fn_mk_br pMkBr = (fn_mk_br)GetProcAddress(hgp, "GdipCreateSolidFill");
    fn_del_br pDelBr = (fn_del_br)GetProcAddress(hgp, "GdipDeleteBrush");
    fn_fill_r pFillR = (fn_fill_r)GetProcAddress(hgp, "GdipFillRectangleI");
    CHECK(pStart && pStop && pFromHdc && pDelG && pClear && pMkBr && pDelBr && pFillR, "PH1-GFX-11: exports");

    ULONG_PTR tok = 0;
    GP_START st = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &st, NULL) == 0, "PH1-GFX-11: GdiplusStartup");

    void *br_red = NULL, *br_semi_blue = NULL, *br_white = NULL;
    pMkBr(0xFFFF0000u, &br_red);
    pMkBr(0x800000FFu, &br_semi_blue);
    pMkBr(0xFFFFFFFFu, &br_white);

    /* 1. Top-down 32bpp DIB section (direct DIB fast path) */
    for (int bottom_up = 0; bottom_up < 2; bottom_up++) {
        HDC hdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi = {0};
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = 32;
        bi.bmiHeader.biHeight = bottom_up ? 32 : -32;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        DWORD *bits = NULL;
        HBITMAP dib = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        HGDIOBJ old = SelectObject(hdc, dib);
        void *g = NULL;
        CHECK(pFromHdc(hdc, &g) == 0 && g, "PH1-GFX-11: CreateFromHDC bu=%d", bottom_up);
        CHECK(pClear(g, 0xFF00FF00u) == 0, "PH1-GFX-11: clear green bu=%d", bottom_up);
        CHECK(pFillR(g, br_red, 2, 1, 8, 4) == 0, "PH1-GFX-11: opaque red rect bu=%d", bottom_up);
        CHECK(pFillR(g, br_semi_blue, 2, 1, 4, 2) == 0, "PH1-GFX-11: semi blue blend bu=%d", bottom_up);

        int row1 = bottom_up ? (31 - 1) : 1;
        int row3 = bottom_up ? (31 - 3) : 3;
        int row10 = bottom_up ? (31 - 10) : 10;
        CHECK(bits[row10 * 32 + 0] == 0xFF00FF00u, "PH1-GFX-11: bu=%d bg green got=%#lx", bottom_up, (unsigned long)bits[row10 * 32 + 0]);
        CHECK(bits[row3 * 32 + 6] == 0xFFFF0000u, "PH1-GFX-11: bu=%d red rect got=%#lx", bottom_up, (unsigned long)bits[row3 * 32 + 6]);
        DWORD blended = bits[row1 * 32 + 2];
        CHECK(((blended >> 16) & 0xFFu) > 100 && (blended & 0xFFu) > 100, "PH1-GFX-11: bu=%d semi-blue over red got=%#lx", bottom_up, (unsigned long)blended);

        /* Deselect DIB from HDC and verify fallback still draws into original DIB */
        SelectObject(hdc, old);
        CHECK(pFillR(g, br_white, 20, 20, 4, 4) == 0, "PH1-GFX-11: deselected DIB draw bu=%d", bottom_up);
        int row20 = bottom_up ? (31 - 20) : 20;
        CHECK(bits[row20 * 32 + 20] == 0xFFFFFFFFu, "PH1-GFX-11: bu=%d deselected pixel=%#lx", bottom_up, (unsigned long)bits[row20 * 32 + 20]);

        pDelG(g);
        DeleteObject(dib);
        DeleteDC(hdc);
    }

    /* 2. 1bpp monochrome DDB (cached last_bm_mono path) */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP mono = CreateBitmap(16, 16, 1, 1, NULL);
        HGDIOBJ old = SelectObject(hdc, mono);
        void *g = NULL;
        CHECK(pFromHdc(hdc, &g) == 0 && g, "PH1-GFX-11: mono DDB CreateFromHDC");
        CHECK(pClear(g, 0xFF000000u) == 0, "PH1-GFX-11: mono clear black");
        CHECK(pFillR(g, br_white, 2, 2, 6, 6) == 0, "PH1-GFX-11: mono fill white");
        CHECK(GetPixel(hdc, 0, 0) == 0x00000000u, "PH1-GFX-11: mono black px=%#lx", (unsigned long)GetPixel(hdc, 0, 0));
        CHECK(GetPixel(hdc, 4, 4) == 0x00FFFFFFu, "PH1-GFX-11: mono white px=%#lx", (unsigned long)GetPixel(hdc, 4, 4));
        pDelG(g);
        SelectObject(hdc, old);
        DeleteObject(mono);
        DeleteDC(hdc);
    }

    /* 3. 24bpp DIB (non-32bpp -> overwrite skip-readback path + readback blend path) */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi = {0};
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
        BYTE *bits = NULL;
        HBITMAP dib24 = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        HGDIOBJ old = SelectObject(hdc, dib24);
        void *g = NULL;
        CHECK(pFromHdc(hdc, &g) == 0 && g, "PH1-GFX-11: 24bpp CreateFromHDC");
        CHECK(pClear(g, 0xFF00FF00u) == 0, "PH1-GFX-11: 24bpp clear");
        CHECK(pFillR(g, br_red, 0, 0, 8, 8) == 0, "PH1-GFX-11: 24bpp opaque rect");
        CHECK(pFillR(g, br_semi_blue, 0, 0, 4, 4) == 0, "PH1-GFX-11: 24bpp blended rect");
        CHECK(GetPixel(hdc, 10, 10) == RGB(0, 255, 0), "PH1-GFX-11: 24bpp bg green");
        CHECK(GetPixel(hdc, 6, 6) == RGB(255, 0, 0), "PH1-GFX-11: 24bpp opaque red");
        COLORREF bl = GetPixel(hdc, 1, 1);
        CHECK(GetRValue(bl) > 100 && GetBValue(bl) > 100, "PH1-GFX-11: 24bpp blended (%u,%u,%u)", GetRValue(bl), GetGValue(bl), GetBValue(bl));
        pDelG(g);
        SelectObject(hdc, old);
        DeleteObject(dib24);
        DeleteDC(hdc);
    }

    /* 4. Review item 9: DIB deselected + deleted + 8-bit handle-gen wrap + smaller DIB selected */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi = {0};
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = 64; bi.bmiHeader.biHeight = -64;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        DWORD *bits1 = NULL;
        HBITMAP dib1 = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&bits1, NULL, 0);
        HGDIOBJ old = SelectObject(hdc, dib1);
        void *g = NULL;
        CHECK(pFromHdc(hdc, &g) == 0 && g, "PH1-GFX-11: wrap CreateFromHDC");
        CHECK(pClear(g, 0xFF00FF00u) == 0, "PH1-GFX-11: wrap initial clear");
        SelectObject(hdc, old);
        DeleteObject(dib1);
        bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16;
        for (int i = 0; i < 260; i++) {
            DWORD *tmp_bits = NULL;
            HBITMAP tmp = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&tmp_bits, NULL, 0);
            if (tmp) DeleteObject(tmp);
        }
        DWORD *bits2 = NULL;
        HBITMAP dib2 = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&bits2, NULL, 0);
        SelectObject(hdc, dib2);
        CHECK(pFillR(g, br_red, 0, 0, 64, 64) == 0, "PH1-GFX-11: draw after DIB delete+gen wrap");
        CHECK(bits2[0] == 0xFFFF0000u && bits2[15 * 16 + 15] == 0xFFFF0000u,
              "PH1-GFX-11: live smaller DIB drawn safely (%#lx,%#lx)",
              (unsigned long)bits2[0], (unsigned long)bits2[15 * 16 + 15]);
        pDelG(g);
        SelectObject(hdc, old);
        DeleteObject(dib2);
        DeleteDC(hdc);
    }

    pDelBr(br_red); pDelBr(br_semi_blue); pDelBr(br_white);
    pStop(tok);
    FreeLibrary(hgp);
}

int main(void)
{
    test_ph1_gfx_01_opengl();
    test_ph1_gfx_02_03_04_dstorage();
    test_ph1_gfx_05_ddraw();
    test_ph1_gfx_07_gdi_bitblt();
    test_ph1_gfx_08_09_dwrite();
    test_ph1_gfx_10_d3dkmt();
    test_ph1_gfx_11_gdiplus();
    if (g_fails) {
        fprintf(stderr, "TEST_PH1_GFX_P1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_GFX_P1_1440 OK\n");
    return 0;
}
