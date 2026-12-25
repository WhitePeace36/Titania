/*
 * Hunt-13 Wave 1C regression test (H13G-9, H13G-10):
 *  - H13G-9 (src/mfdxgi.cpp, src/mf_d3d.h):
 *      * DxgiBuffer/IMFDXGIBuffer/IMF2DBuffer/MFCreateDXGISurfaceBuffer pointer/GUID probes
 *      * ContiguousCopyTo/ContiguousCopyFrom probe before lock2d + UnwindUndo on Copy2DTo SEH
 *      * DxgiBuffer::lock_ dropped around map()/unmap() with AppCall, mapping_ flag & UnwindUndo
 *        (SEH inside map/unmap does not deadlock another thread, same-thread re-entry returns
 *        MF_E_UNEXPECTED, null dev/ctx return E_FAIL cleanly)
 *  - H13G-10 (src/opengl.cpp):
 *      * glGenFramebuffers / glDeleteFramebuffers capped & probed (0x7fffffff / guard-page ids)
 *      * glImportMemoryWin32HandleEXT / glImportSemaphoreWin32HandleEXT close host FD on driver error
 *        and preserve pre-existing GL errors
 */
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <vulkan/vulkan.h>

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

/* ---- Dual-arch SEH __try/__except helper (matches callback_exceptions_1440.c) ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int h13_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h13_seh_land[];
__asm__(
    ".text\n.globl h13_seh_call\n.def h13_seh_call; .scl 2; .type 32; .endef\n.seh_proc h13_seh_call\nh13_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h13_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h13_seh_land\nh13_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h13_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, h13_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h13_seh_frame {
    struct h13_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h13_seh_handler(
    EXCEPTION_RECORD *r, struct h13_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h13_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h13_seh_frame f;
    f.prev = (struct h13_seh_frame *)__readfsdword(0);
    f.handler = (void *)h13_seh_handler;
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

/* ================================================================== H13G-9: MF-DXGI */

#define H13_MF_E_UNEXPECTED           ((HRESULT)0xC00D36BB)
#define H13_MF_E_INVALIDREQUEST       ((HRESULT)0xC00D36B2)
#define H13_MF_E_NOT_FOUND            ((HRESULT)0xC00D36D5)
#define H13_HRESULT_WAS_UNLOCKED      ((HRESULT)0x800702CB)
#define H13_DXGI_FORMAT_R8G8B8A8      28u
#define H13_D3D11_USAGE_DEFAULT       0u
#define H13_D3D11_USAGE_STAGING       3u
#define H13_D3D11_CPU_WRITE           0x10000u
#define H13_D3D11_CPU_READ            0x20000u

static const GUID H13_IID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID H13_IID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID H13_IID_IMFMediaBuffer  = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
static const GUID H13_IID_IMF2DBuffer     = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID H13_IID_IMF2DBuffer2    = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec } };
static const GUID H13_IID_IMFDXGIBuffer   = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };
static const GUID H13_KEY_TEST            = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; } M_TEX_DESC;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } M_MAPPED;

typedef struct M_MBufVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} M_MBufVtbl;
typedef struct { M_MBufVtbl *lpVtbl; } M_MBuf;

typedef struct M_2DVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock2D)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(void *);
    HRESULT (WINAPI *GetScanline0AndPitch)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *IsContiguousFormat)(void *, BOOL *);
    HRESULT (WINAPI *GetContiguousLength)(void *, DWORD *);
    HRESULT (WINAPI *ContiguousCopyTo)(void *, BYTE *, DWORD);
    HRESULT (WINAPI *ContiguousCopyFrom)(void *, const BYTE *, DWORD);
    HRESULT (WINAPI *Lock2DSize)(void *, DWORD, BYTE **, LONG *, BYTE **, DWORD *);
    HRESULT (WINAPI *Copy2DTo)(void *, void *);
} M_2DVtbl;
typedef struct { M_2DVtbl *lpVtbl; } M_2DBuf;

typedef struct M_DxgiVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetResource)(void *, const GUID *, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(void *, UINT *);
    HRESULT (WINAPI *GetUnknown)(void *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *SetUnknown)(void *, const GUID *, void *);
} M_DxgiVtbl;
typedef struct { M_DxgiVtbl *lpVtbl; } M_DxgiBuf;

typedef struct MockTex MockTex;
typedef struct MockCtx MockCtx;
typedef struct MockDev MockDev;

struct MockTex {
    void **vtbl;
    LONG refs;
    MockDev *dev;
    M_TEX_DESC desc;
    UINT pitch;
    int mapped;
    int owned_heap;
    int return_null_dev;
    BYTE pixels[512];
};
struct MockCtx {
    void **vtbl;
    LONG refs;
    int map_calls;
    int unmap_calls;
    int copy_calls;
    int raise_in_map;
    int raise_in_unmap;
    M_MBuf *reenter_mb;
    M_2DBuf *reenter_2d;
    HRESULT reenter_hr_2d;
    HRESULT reenter_hr_mb;
    MockTex *primary;
};
struct MockDev {
    void **vtbl;
    LONG refs;
    MockCtx *ctx;
    int return_null_ctx;
    int create_tex_calls;
};

static void *g_tex_vtbl[16];
static void *g_dev_vtbl[48];
static void *g_ctx_vtbl[56];

static HRESULT WINAPI m_tex_qi(void *self, const GUID *iid, void **out)
{
    MockTex *t = (MockTex *)self;
    if (memcmp(iid, &H13_IID_ID3D11Texture2D, sizeof(GUID)) == 0 ||
        memcmp(iid, &H13_IID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&t->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI m_tex_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockTex *)self)->refs); }
static ULONG WINAPI m_tex_release(void *self)
{
    MockTex *t = (MockTex *)self;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (!r && t->owned_heap) free(t);
    return r;
}
static void WINAPI m_tex_getdev(void *self, void **out)
{
    MockTex *t = (MockTex *)self;
    if (t->return_null_dev) { *out = NULL; return; }
    InterlockedIncrement(&t->dev->refs);
    *out = t->dev;
}
static void WINAPI m_tex_getdesc(void *self, M_TEX_DESC *d) { *d = ((MockTex *)self)->desc; }

static HRESULT WINAPI m_dev_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_dev_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDev *)self)->refs); }
static ULONG WINAPI m_dev_release(void *self) { return (ULONG)InterlockedDecrement(&((MockDev *)self)->refs); }
static HRESULT WINAPI m_dev_createtex(void *self, const M_TEX_DESC *d, const void *init, void **out)
{
    (void)init;
    MockDev *dev = (MockDev *)self;
    dev->create_tex_calls++;
    MockTex *nt = (MockTex *)calloc(1, sizeof *nt);
    nt->vtbl = g_tex_vtbl;
    nt->refs = 1;
    nt->dev = dev;
    nt->desc = *d;
    nt->pitch = dev->ctx->primary->pitch;
    nt->owned_heap = 1;
    *out = nt;
    return S_OK;
}
static void WINAPI m_dev_getctx(void *self, void **out)
{
    MockDev *dev = (MockDev *)self;
    if (dev->return_null_ctx) { *out = NULL; return; }
    InterlockedIncrement(&dev->ctx->refs);
    *out = dev->ctx;
}

static HRESULT WINAPI m_ctx_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_ctx_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockCtx *)self)->refs); }
static ULONG WINAPI m_ctx_release(void *self) { return (ULONG)InterlockedDecrement(&((MockCtx *)self)->refs); }
static HRESULT WINAPI m_ctx_map(void *self, void *res, UINT sub, UINT mode, UINT flags, M_MAPPED *m)
{
    (void)sub; (void)mode; (void)flags;
    MockCtx *c = (MockCtx *)self;
    MockTex *t = (MockTex *)res;
    c->map_calls++;
    if (c->raise_in_map) {
        c->raise_in_map = 0;
        RaiseException(0xE0001111u, 0, 0, NULL);
    }
    if (c->reenter_2d) {
        M_2DBuf *b2 = c->reenter_2d;
        M_MBuf *mb = c->reenter_mb;
        c->reenter_2d = NULL;
        c->reenter_mb = NULL;
        BYTE *p = NULL; LONG pitch = 0;
        c->reenter_hr_2d = b2->lpVtbl->Lock2D(b2, &p, &pitch);
        if (mb) c->reenter_hr_mb = mb->lpVtbl->Lock(mb, &p, NULL, NULL);
    }
    t->mapped++;
    m->pData = t->pixels;
    m->RowPitch = t->pitch;
    m->DepthPitch = t->pitch * t->desc.Height;
    return S_OK;
}
static void WINAPI m_ctx_unmap(void *self, void *res, UINT sub)
{
    (void)sub;
    MockCtx *c = (MockCtx *)self;
    MockTex *t = (MockTex *)res;
    c->unmap_calls++;
    t->mapped--;
    if (c->raise_in_unmap) {
        c->raise_in_unmap = 0;
        RaiseException(0xE0002222u, 0, 0, NULL);
    }
}
static void WINAPI m_ctx_copy_region(void *self, void *dst, UINT dsub, UINT dx, UINT dy, UINT dz,
                                     void *src, UINT ssub, const void *box)
{
    (void)dsub; (void)dx; (void)dy; (void)dz; (void)ssub; (void)box;
    MockCtx *c = (MockCtx *)self;
    MockTex *dt = (MockTex *)dst, *st = (MockTex *)src;
    c->copy_calls++;
    memcpy(dt->pixels, st->pixels, sizeof dt->pixels);
}

/* Mock faulting IMF2DBuffer2 destination for Copy2DTo SEH unwind test */
static HRESULT WINAPI f2d_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI f2d_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI f2d_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI f2d_lock2d(void *s, BYTE **p, LONG *pt) { (void)s; (void)p; (void)pt; return E_NOTIMPL; }
static HRESULT WINAPI f2d_unlock2d(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI f2d_getscan(void *s, BYTE **p, LONG *pt) { (void)s; (void)p; (void)pt; return E_NOTIMPL; }
static HRESULT WINAPI f2d_iscontig(void *s, BOOL *b) { (void)s; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI f2d_getlen(void *s, DWORD *l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI f2d_copyto(void *s, BYTE *d, DWORD l) { (void)s; (void)d; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI f2d_copyfrom(void *s, const BYTE *d, DWORD l) { (void)s; (void)d; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI f2d_lock2dsize(void *s, DWORD f, BYTE **p, LONG *pt, BYTE **st, DWORD *l)
{
    (void)s; (void)f; (void)p; (void)pt; (void)st; (void)l;
    RaiseException(0xE0001234u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI f2d_copy2dto(void *s, void *d) { (void)s; (void)d; return E_NOTIMPL; }

typedef struct {
    M_MBuf *mb;
    M_2DBuf *b2;
    M_DxgiBuf *dx;
    void *bad;
    DWORD sz;
    HRESULT hr;
} CallArg;

static void call_qi_bad_out(void *a) { CallArg *c = (CallArg *)a; c->hr = c->mb->lpVtbl->QueryInterface(c->mb, &H13_IID_IMFMediaBuffer, (void **)c->bad); }
static void call_qi_bad_iid(void *a) { CallArg *c = (CallArg *)a; void *o = (void *)1; c->hr = c->mb->lpVtbl->QueryInterface(c->mb, (const GUID *)c->bad, &o); }
static void call_getunk_bad_key(void *a) { CallArg *c = (CallArg *)a; void *o = (void *)1; c->hr = c->dx->lpVtbl->GetUnknown(c->dx, (const GUID *)c->bad, &H13_IID_IUnknown, &o); }
static void call_getunk_bad_iid(void *a) { CallArg *c = (CallArg *)a; void *o = (void *)1; c->hr = c->dx->lpVtbl->GetUnknown(c->dx, &H13_KEY_TEST, (const GUID *)c->bad, &o); }
static void call_setunk_bad_key(void *a) { CallArg *c = (CallArg *)a; c->hr = c->dx->lpVtbl->SetUnknown(c->dx, (const GUID *)c->bad, NULL); }
static void call_copyto(void *a) { CallArg *c = (CallArg *)a; c->hr = c->b2->lpVtbl->ContiguousCopyTo(c->b2, (BYTE *)c->bad, c->sz); }
static void call_copyfrom(void *a) { CallArg *c = (CallArg *)a; c->hr = c->b2->lpVtbl->ContiguousCopyFrom(c->b2, (const BYTE *)c->bad, c->sz); }
static void call_copy2dto(void *a) { CallArg *c = (CallArg *)a; c->hr = c->b2->lpVtbl->Copy2DTo(c->b2, c->bad); }
static void call_lock2d(void *a) { CallArg *c = (CallArg *)a; BYTE *p = NULL; LONG pt = 0; c->hr = c->b2->lpVtbl->Lock2D(c->b2, &p, &pt); }
static void call_unlock2d(void *a) { CallArg *c = (CallArg *)a; c->hr = c->b2->lpVtbl->Unlock2D(c->b2); }

static DWORD WINAPI peer_lock_thread(void *arg)
{
    CallArg *c = (CallArg *)arg;
    BYTE *p = NULL; LONG pt = 0;
    HRESULT hr = c->b2->lpVtbl->Lock2D(c->b2, &p, &pt);
    if (hr != S_OK || !p) { c->hr = hr ? hr : E_FAIL; return 1; }
    hr = c->b2->lpVtbl->Unlock2D(c->b2);
    if (hr != S_OK) { c->hr = hr; return 2; }
    DWORD mx = 0, cu = 0;
    hr = c->mb->lpVtbl->Lock(c->mb, &p, &mx, &cu);
    if (hr != S_OK || !p) { c->hr = hr ? hr : E_FAIL; return 3; }
    hr = c->mb->lpVtbl->Unlock(c->mb);
    c->hr = hr;
    return hr == S_OK ? 0 : 4;
}

static void test_h13g9_mfdxgi(void)
{
    g_step = "h13g9:load";
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pCreateDxgiBuf)(const GUID *, void *, UINT, BOOL, M_MBuf **);
    pCreateDxgiBuf fn_create = mfp ? (pCreateDxgiBuf)(void *)GetProcAddress(mfp, "MFCreateDXGISurfaceBuffer") : NULL;
    CHECK(fn_create != NULL, "MFCreateDXGISurfaceBuffer export");
    if (!fn_create) return;

    memset(g_tex_vtbl, 0, sizeof g_tex_vtbl);
    g_tex_vtbl[0] = (void *)m_tex_qi; g_tex_vtbl[1] = (void *)m_tex_addref; g_tex_vtbl[2] = (void *)m_tex_release;
    g_tex_vtbl[3] = (void *)m_tex_getdev; g_tex_vtbl[10] = (void *)m_tex_getdesc;

    memset(g_dev_vtbl, 0, sizeof g_dev_vtbl);
    g_dev_vtbl[0] = (void *)m_dev_qi; g_dev_vtbl[1] = (void *)m_dev_addref; g_dev_vtbl[2] = (void *)m_dev_release;
    g_dev_vtbl[5] = (void *)m_dev_createtex; g_dev_vtbl[40] = (void *)m_dev_getctx;

    memset(g_ctx_vtbl, 0, sizeof g_ctx_vtbl);
    g_ctx_vtbl[0] = (void *)m_ctx_qi; g_ctx_vtbl[1] = (void *)m_ctx_addref; g_ctx_vtbl[2] = (void *)m_ctx_release;
    g_ctx_vtbl[14] = (void *)m_ctx_map; g_ctx_vtbl[15] = (void *)m_ctx_unmap; g_ctx_vtbl[46] = (void *)m_ctx_copy_region;

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noaccess) return;

    MockCtx ctx; memset(&ctx, 0, sizeof ctx); ctx.vtbl = g_ctx_vtbl; ctx.refs = 1;
    MockDev dev; memset(&dev, 0, sizeof dev); dev.vtbl = g_dev_vtbl; dev.refs = 1; dev.ctx = &ctx;
    MockTex tex; memset(&tex, 0, sizeof tex); tex.vtbl = g_tex_vtbl; tex.refs = 1; tex.dev = &dev;
    tex.desc.Width = 4; tex.desc.Height = 4; tex.desc.MipLevels = 1; tex.desc.ArraySize = 1;
    tex.desc.Format = H13_DXGI_FORMAT_R8G8B8A8; tex.desc.SampleCount = 1;
    tex.desc.Usage = H13_D3D11_USAGE_STAGING;
    tex.desc.CPUAccessFlags = H13_D3D11_CPU_READ | H13_D3D11_CPU_WRITE;
    tex.pitch = 32; /* padded pitch > row_bytes (16) to exercise linear_buf_ too */
    ctx.primary = &tex;

    M_MBuf *mb = NULL;
    CHECK(fn_create((const GUID *)noaccess, &tex, 0, FALSE, &mb) == E_INVALIDARG && mb == NULL,
          "MFCreateDXGISurfaceBuffer bad iid");
    CHECK(fn_create(&H13_IID_ID3D11Texture2D, &tex, 0, FALSE, (M_MBuf **)noaccess) == E_POINTER,
          "MFCreateDXGISurfaceBuffer bad out");
    CHECK(fn_create(&H13_IID_ID3D11Texture2D, &tex, 0, FALSE, &mb) == S_OK && mb != NULL,
          "MFCreateDXGISurfaceBuffer ok");
    if (!mb) { VirtualFree(noaccess, 0, MEM_RELEASE); return; }

    M_2DBuf *b2 = NULL;
    M_DxgiBuf *dx = NULL;
    CHECK(mb->lpVtbl->QueryInterface(mb, &H13_IID_IMF2DBuffer2, (void **)&b2) == S_OK && b2 != NULL, "QI IMF2DBuffer2");
    CHECK(mb->lpVtbl->QueryInterface(mb, &H13_IID_IMFDXGIBuffer, (void **)&dx) == S_OK && dx != NULL, "QI IMFDXGIBuffer");

    /* 1a: pointer/GUID probes on QueryInterface, GetUnknown, SetUnknown, and scalar out params */
    g_step = "h13g9:probes";
    {
        struct seh_node sn;
        CallArg ca = { mb, b2, dx, noaccess, 64, S_OK };

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_qi_bad_out, &ca, &sn) && ca.hr == E_POINTER,
              "QI bad out: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_qi_bad_iid, &ca, &sn) && ca.hr == E_POINTER,
              "QI bad iid: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);

        /* Store a valid unknown under H13_KEY_TEST so GetUnknown reaches iid handling too */
        CHECK(dx->lpVtbl->SetUnknown(dx, &H13_KEY_TEST, &tex) == S_OK, "SetUnknown ok");

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_getunk_bad_key, &ca, &sn) && ca.hr == E_POINTER,
              "GetUnknown bad key: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_getunk_bad_iid, &ca, &sn) && ca.hr == E_POINTER,
              "GetUnknown bad iid: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_setunk_bad_key, &ca, &sn) && ca.hr == E_POINTER,
              "SetUnknown bad key: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);

        CHECK(dx->lpVtbl->SetUnknown(dx, &H13_KEY_TEST, NULL) == S_OK, "SetUnknown clear");
        CHECK(dx->lpVtbl->GetSubresourceIndex(dx, (UINT *)noaccess) == E_POINTER, "GetSubresourceIndex bad out");
        CHECK(mb->lpVtbl->GetCurrentLength(mb, (DWORD *)noaccess) == E_POINTER, "GetCurrentLength bad out");
        CHECK(mb->lpVtbl->GetMaxLength(mb, (DWORD *)noaccess) == E_POINTER, "GetMaxLength bad out");
        CHECK(b2->lpVtbl->IsContiguousFormat(b2, (BOOL *)noaccess) == E_POINTER, "IsContiguousFormat bad out");
        CHECK(b2->lpVtbl->GetContiguousLength(b2, (DWORD *)noaccess) == E_POINTER, "GetContiguousLength bad out");
    }

    /* 1b: ContiguousCopyTo / ContiguousCopyFrom bad buffers must fail before mapping (no stranded lock) */
    g_step = "h13g9:contiguous_probe";
    {
        struct seh_node sn;
        CallArg ca = { mb, b2, dx, noaccess, 64, S_OK };
        ctx.map_calls = 0;

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_copyto, &ca, &sn) && ca.hr == E_POINTER,
              "ContiguousCopyTo noaccess: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);
        CHECK(tex.mapped == 0 && ctx.map_calls == 0,
              "ContiguousCopyTo no leak: mapped=%d map_calls=%d", tex.mapped, ctx.map_calls);

        memset(&sn, 0, sizeof sn);
        CHECK(!h13_seh_call(call_copyfrom, &ca, &sn) && ca.hr == E_POINTER,
              "ContiguousCopyFrom noaccess: caught=%ld hr=0x%08lx", (long)sn.caught, (unsigned long)ca.hr);
        CHECK(tex.mapped == 0 && ctx.map_calls == 0,
              "ContiguousCopyFrom no leak: mapped=%d map_calls=%d", tex.mapped, ctx.map_calls);

        /* Copy2DTo where dst->Lock2DSize throws SEH must unwind b->unlock2d() */
        static M_2DVtbl f2d_vtbl = {
            f2d_qi, f2d_ar, f2d_rel, f2d_lock2d, f2d_unlock2d, f2d_getscan,
            f2d_iscontig, f2d_getlen, f2d_copyto, f2d_copyfrom, f2d_lock2dsize, f2d_copy2dto
        };
        M_2DBuf fdst = { &f2d_vtbl };
        ca.bad = &fdst;
        memset(&sn, 0, sizeof sn);
        CHECK(h13_seh_call(call_copy2dto, &ca, &sn) && sn.code == 0xE0001234u,
              "Copy2DTo SEH propagated: caught=%ld code=0x%08lx", (long)sn.caught, (unsigned long)sn.code);
        CHECK(tex.mapped == 0, "Copy2DTo SEH unwound lock2d: mapped=%d", tex.mapped);

        /* Valid ContiguousCopyFrom -> ContiguousCopyTo round-trip */
        BYTE src[64], dst[64];
        for (int i = 0; i < 64; i++) src[i] = (BYTE)(0x30 + i);
        memset(dst, 0, sizeof dst);
        CHECK(b2->lpVtbl->ContiguousCopyFrom(b2, src, 64) == S_OK, "ContiguousCopyFrom ok");
        CHECK(b2->lpVtbl->ContiguousCopyTo(b2, dst, 64) == S_OK, "ContiguousCopyTo ok");
        CHECK(memcmp(src, dst, 64) == 0 && tex.mapped == 0, "ContiguousCopy round-trip");
    }

    /* 1c: null dev / null ctx, same-thread re-entry, SEH inside map() & unmap() off-lock */
    g_step = "h13g9:null_dev_ctx";
    {
        BYTE *p = NULL; LONG pt = 0;
        LONG dev_refs_before = dev.refs;

        tex.return_null_dev = 1;
        CHECK(b2->lpVtbl->Lock2D(b2, &p, &pt) == E_FAIL, "Lock2D null dev -> E_FAIL");
        CHECK(mb->lpVtbl->Lock(mb, &p, NULL, NULL) == E_FAIL, "Lock null dev -> E_FAIL");
        tex.return_null_dev = 0;

        dev.return_null_ctx = 1;
        CHECK(b2->lpVtbl->Lock2D(b2, &p, &pt) == E_FAIL, "Lock2D null ctx -> E_FAIL");
        CHECK(mb->lpVtbl->Lock(mb, &p, NULL, NULL) == E_FAIL, "Lock null ctx -> E_FAIL");
        dev.return_null_ctx = 0;
        CHECK(dev.refs == dev_refs_before, "dev refs balanced after null ctx (%ld vs %ld)",
              (long)dev.refs, (long)dev_refs_before);
    }

    g_step = "h13g9:reentry";
    {
        BYTE *p = NULL; LONG pt = 0;
        ctx.reenter_2d = b2;
        ctx.reenter_mb = mb;
        ctx.reenter_hr_2d = S_OK;
        ctx.reenter_hr_mb = S_OK;
        CHECK(b2->lpVtbl->Lock2D(b2, &p, &pt) == S_OK && p != NULL, "Lock2D with re-entry");
        CHECK(ctx.reenter_hr_2d == H13_MF_E_UNEXPECTED, "re-entrant Lock2D -> MF_E_UNEXPECTED (got 0x%08lx)", (unsigned long)ctx.reenter_hr_2d);
        CHECK(ctx.reenter_hr_mb == H13_MF_E_UNEXPECTED, "re-entrant Lock -> MF_E_UNEXPECTED (got 0x%08lx)", (unsigned long)ctx.reenter_hr_mb);
        CHECK(b2->lpVtbl->Unlock2D(b2) == S_OK && tex.mapped == 0, "Unlock2D after re-entry");
    }

    g_step = "h13g9:seh_map_peer";
    {
        struct seh_node sn;
        CallArg ca = { mb, b2, dx, NULL, 0, S_OK };
        ctx.raise_in_map = 1;
        memset(&sn, 0, sizeof sn);
        CHECK(h13_seh_call(call_lock2d, &ca, &sn) && sn.code == 0xE0001111u,
              "Lock2D map() SEH caught: caught=%ld code=0x%08lx", (long)sn.caught, (unsigned long)sn.code);
        CHECK(tex.mapped == 0, "mapped==0 after map() SEH");

        /* Another thread MUST acquire DxgiBuffer::lock_ without deadlocking */
        CallArg pa = { mb, b2, dx, NULL, 0, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, peer_lock_thread, &pa, 0, NULL);
        CHECK(th != NULL, "CreateThread peer after map SEH");
        if (th) {
            DWORD w = WaitForSingleObject(th, 2000);
            CHECK(w == WAIT_OBJECT_0 && pa.hr == S_OK,
                  "peer lock after map() SEH: wait=%lu hr=0x%08lx", (unsigned long)w, (unsigned long)pa.hr);
            CloseHandle(th);
        }
    }

    g_step = "h13g9:seh_unmap_peer";
    {
        BYTE *p = NULL; LONG pt = 0;
        CHECK(b2->lpVtbl->Lock2D(b2, &p, &pt) == S_OK && tex.mapped == 1, "Lock2D before unmap SEH");
        struct seh_node sn;
        CallArg ca = { mb, b2, dx, NULL, 0, S_OK };
        ctx.raise_in_unmap = 1;
        memset(&sn, 0, sizeof sn);
        CHECK(h13_seh_call(call_unlock2d, &ca, &sn) && sn.code == 0xE0002222u,
              "Unlock2D unmap() SEH caught: caught=%ld code=0x%08lx", (long)sn.caught, (unsigned long)sn.code);
        CHECK(tex.mapped == 0, "mapped==0 after unmap() SEH");

        CallArg pa = { mb, b2, dx, NULL, 0, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, peer_lock_thread, &pa, 0, NULL);
        CHECK(th != NULL, "CreateThread peer after unmap SEH");
        if (th) {
            DWORD w = WaitForSingleObject(th, 2000);
            CHECK(w == WAIT_OBJECT_0 && pa.hr == S_OK,
                  "peer lock after unmap() SEH: wait=%lu hr=0x%08lx", (unsigned long)w, (unsigned long)pa.hr);
            CloseHandle(th);
        }
    }

    /* Padded Lock/Unlock round-trip (off-lock linear_buf_ dirty upload) */
    g_step = "h13g9:linear_lock";
    {
        BYTE *p = NULL; DWORD mx = 0, cu = 0;
        CHECK(mb->lpVtbl->Lock(mb, &p, &mx, &cu) == S_OK && p != NULL && mx == 64 && cu == 64, "Lock padded");
        if (p) {
            p[0] = 0xAA; p[16] = 0xBB;
            CHECK(mb->lpVtbl->Unlock(mb) == S_OK && tex.mapped == 0, "Unlock padded");
            CHECK(tex.pixels[0] == 0xAA && tex.pixels[32] == 0xBB, "padded row upload landed");
        }
    }

    dx->lpVtbl->Release(dx);
    b2->lpVtbl->Release(b2);
    mb->lpVtbl->Release(mb);
    CHECK(tex.refs == 1 && dev.refs == 1 && ctx.refs == 1,
          "mock refs balanced: tex=%ld dev=%ld ctx=%ld", (long)tex.refs, (long)dev.refs, (long)ctx.refs);
    VirtualFree(noaccess, 0, MEM_RELEASE);
}

/* ================================================================== H13G-10: OpenGL */

typedef unsigned int GLenum;
typedef unsigned int GLuint;
typedef int GLsizei;
typedef unsigned char GLboolean;
typedef unsigned long long GLuint64;
#define GL_NO_ERROR                         0x0000
#define GL_INVALID_ENUM                     0x0500
#define GL_INVALID_VALUE                    0x0501
#define GL_OUT_OF_MEMORY                    0x0505
#define GL_FRAMEBUFFER                      0x8D40
#define GL_EXTENSIONS                       0x1F03
#define GL_HANDLE_TYPE_OPAQUE_WIN32_EXT     0x9587

static int count_self_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] != '.') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

typedef void (WINAPI *pGenFB)(GLsizei, GLuint *);
typedef void (WINAPI *pDelFB)(GLsizei, const GLuint *);
typedef void (WINAPI *pBindFB)(GLenum, GLuint);
typedef void (WINAPI *pCreateMemObj)(GLsizei, GLuint *);
typedef void (WINAPI *pDelMemObj)(GLsizei, const GLuint *);
typedef void (WINAPI *pImpMemH)(GLuint, GLuint64, GLenum, void *);
typedef void (WINAPI *pImpSemH)(GLuint, GLenum, void *);
typedef GLenum (WINAPI *pGlGetError)(void);
typedef void (WINAPI *pGlEnable)(GLenum);
typedef const char *(WINAPI *pGlGetString)(GLenum);
typedef PROC (WINAPI *pWglGetProcAddress)(LPCSTR);
typedef HGLRC (WINAPI *pWglCreateContext)(HDC);
typedef BOOL (WINAPI *pWglMakeCurrent)(HDC, HGLRC);
typedef BOOL (WINAPI *pWglDeleteContext)(HGLRC);

typedef struct {
    pGenFB gen;
    pDelFB del;
    GLsizei n;
    GLuint *ids;
} GlFboArg;

static void call_gen_fbos(void *a) { GlFboArg *g = (GlFboArg *)a; g->gen(g->n, g->ids); }
static void call_del_fbos(void *a) { GlFboArg *g = (GlFboArg *)a; g->del(g->n, g->ids); }

static HANDLE create_vk_export_mem_handle(VkInstance *out_inst, VkDevice *out_dev, VkDeviceMemory *out_mem,
                                          PFN_vkDestroyInstance *out_di, PFN_vkDestroyDevice *out_dd, PFN_vkFreeMemory *out_fm)
{
    *out_inst = VK_NULL_HANDLE; *out_dev = VK_NULL_HANDLE; *out_mem = VK_NULL_HANDLE;
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return NULL;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!gipa) return NULL;
    PFN_vkCreateInstance ci = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!ci) return NULL;
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h13", 1, "h13", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (ci(&ici, NULL, &inst) != VK_SUCCESS) return NULL;
    PFN_vkDestroyInstance di = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices epd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDevice cd = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    VkPhysicalDevice pd = VK_NULL_HANDLE; uint32_t npd = 1;
    if (!epd || epd(inst, &npd, &pd) < 0 || !pd) { di(inst, NULL); return NULL; }
    const char *exts[] = { "VK_KHR_external_memory_win32" };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (!cd || cd(pd, &dci, NULL, &dev) != VK_SUCCESS) { di(inst, NULL); return NULL; }
    PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
    PFN_vkAllocateMemory am = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
    PFN_vkFreeMemory fm = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
    PFN_vkGetMemoryWin32HandleKHR gmh = (PFN_vkGetMemoryWin32HandleKHR)gdpa(dev, "vkGetMemoryWin32HandleKHR");
    if (!am || !fm || !gmh) { dd(dev, NULL); di(inst, NULL); return NULL; }
    VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 4096, 0 };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    if (am(dev, &mai, NULL, &mem) != VK_SUCCESS) { dd(dev, NULL); di(inst, NULL); return NULL; }
    VkMemoryGetWin32HandleInfoKHR ghi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    HANDLE h = NULL;
    if (gmh(dev, &ghi, &h) != VK_SUCCESS || !h) { fm(dev, mem, NULL); dd(dev, NULL); di(inst, NULL); return NULL; }
    *out_inst = inst; *out_dev = dev; *out_mem = mem;
    *out_di = di; *out_dd = dd; *out_fm = fm;
    return h;
}

static void test_h13g10_opengl(void)
{
    g_step = "h13g10:wgl_init";
    HMODULE gl = LoadLibraryA("opengl32.dll");
    CHECK(gl != NULL, "LoadLibrary opengl32.dll");
    if (!gl) return;
    pWglCreateContext fn_create = (pWglCreateContext)(void *)GetProcAddress(gl, "wglCreateContext");
    pWglMakeCurrent fn_cur = (pWglMakeCurrent)(void *)GetProcAddress(gl, "wglMakeCurrent");
    pWglDeleteContext fn_del = (pWglDeleteContext)(void *)GetProcAddress(gl, "wglDeleteContext");
    pWglGetProcAddress fn_gpa = (pWglGetProcAddress)(void *)GetProcAddress(gl, "wglGetProcAddress");
    pGlGetError fn_err = (pGlGetError)(void *)GetProcAddress(gl, "glGetError");
    pGlEnable fn_enable = (pGlEnable)(void *)GetProcAddress(gl, "glEnable");
    pGlGetString fn_getstr = (pGlGetString)(void *)GetProcAddress(gl, "glGetString");
    CHECK(fn_create && fn_cur && fn_del && fn_gpa && fn_err && fn_enable && fn_getstr, "opengl32 exports");
    if (!fn_create || !fn_cur || !fn_del || !fn_gpa || !fn_err || !fn_enable || !fn_getstr) return;

    WNDCLASSA wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H13GLCls";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA("H13GLCls", "h13gl", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowA");
    if (!hwnd) return;
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd; memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd; pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(hdc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(hdc, pf, &pfd), "Choose/SetPixelFormat");
    HGLRC rc = fn_create(hdc);
    CHECK(rc && fn_cur(hdc, rc), "wglCreateContext/MakeCurrent");
    if (!rc) { ReleaseDC(hwnd, hdc); DestroyWindow(hwnd); return; }

    /* 2a: glGenFramebuffers / glDeleteFramebuffers unbounded/unprobed guest reads */
    g_step = "h13g10:fbo_bounds";
    pGenFB fn_genfb = (pGenFB)(void *)fn_gpa("glGenFramebuffers");
    pDelFB fn_delfb = (pDelFB)(void *)fn_gpa("glDeleteFramebuffers");
    pBindFB fn_bindfb = (pBindFB)(void *)fn_gpa("glBindFramebuffer");
    CHECK(fn_genfb && fn_delfb && fn_bindfb, "FBO procs");
    if (fn_genfb && fn_delfb && fn_bindfb) {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages");
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "PAGE_NOACCESS guard page");
            /* Only 16 bytes (4 GLuints) readable right before the PAGE_NOACCESS guard page */
            GLuint *edge = (GLuint *)(pages + 4096 - 16);
            edge[0] = 1; edge[1] = 2; edge[2] = 3; edge[3] = 4;

            while (fn_err() != GL_NO_ERROR) {}
            struct seh_node sn;
            GlFboArg ga = { fn_genfb, fn_delfb, 0x7fffffff, edge };

            memset(&sn, 0, sizeof sn);
            CHECK(!h13_seh_call(call_gen_fbos, &ga, &sn),
                  "glGenFramebuffers(0x7fffffff, edge) no fault (caught=%ld code=0x%08lx)",
                  (long)sn.caught, (unsigned long)sn.code);
            GLenum e1 = fn_err();
            CHECK(e1 != GL_NO_ERROR, "glGenFramebuffers(0x7fffffff) error=0x%x", e1);

            while (fn_err() != GL_NO_ERROR) {}
            memset(&sn, 0, sizeof sn);
            CHECK(!h13_seh_call(call_del_fbos, &ga, &sn),
                  "glDeleteFramebuffers(0x7fffffff, edge) no fault (caught=%ld code=0x%08lx)",
                  (long)sn.caught, (unsigned long)sn.code);
            GLenum e2 = fn_err();
            CHECK(e2 == GL_INVALID_VALUE, "glDeleteFramebuffers(0x7fffffff) err=0x%x", e2);

            /* Also small n > readable tail (64 > 4 GLuints before PAGE_NOACCESS) */
            while (fn_err() != GL_NO_ERROR) {}
            ga.n = 64;
            memset(&sn, 0, sizeof sn);
            CHECK(!h13_seh_call(call_del_fbos, &ga, &sn),
                  "glDeleteFramebuffers(64, edge) no fault (caught=%ld code=0x%08lx)",
                  (long)sn.caught, (unsigned long)sn.code);
            GLenum e3 = fn_err();
            CHECK(e3 == GL_INVALID_VALUE, "glDeleteFramebuffers(64, edge) err=0x%x", e3);

            /* Normal FBO gen/bind/delete still works cleanly */
            while (fn_err() != GL_NO_ERROR) {}
            GLuint fb = 0;
            fn_genfb(1, &fb);
            CHECK(fb != 0 && fn_err() == GL_NO_ERROR, "normal glGenFramebuffers fb=%u", fb);
            if (fb) {
                fn_bindfb(GL_FRAMEBUFFER, fb);
                CHECK(fn_err() == GL_NO_ERROR, "normal glBindFramebuffer");
                fn_bindfb(GL_FRAMEBUFFER, 0);
                fn_delfb(1, &fb);
                CHECK(fn_err() == GL_NO_ERROR, "normal glDeleteFramebuffers");
            }
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* 2b: glImportMemoryWin32HandleEXT FD leak on driver error + pre-existing GL error preservation */
    g_step = "h13g10:import_fd_leak";
    const char *exts = fn_getstr(GL_EXTENSIONS);
    pImpMemH fn_impmem = (pImpMemH)(void *)fn_gpa("glImportMemoryWin32HandleEXT");
    pCreateMemObj fn_crmem = (pCreateMemObj)(void *)fn_gpa("glCreateMemoryObjectsEXT");
    pDelMemObj fn_delmem = (pDelMemObj)(void *)fn_gpa("glDeleteMemoryObjectsEXT");
    if (exts && strstr(exts, "GL_EXT_memory_object_win32") && fn_impmem && fn_crmem && fn_delmem) {
        VkInstance vi; VkDevice vd; VkDeviceMemory vm;
        PFN_vkDestroyInstance di = NULL; PFN_vkDestroyDevice dd = NULL; PFN_vkFreeMemory fm = NULL;
        HANDLE h_nt = create_vk_export_mem_handle(&vi, &vd, &vm, &di, &dd, &fm);
        CHECK(h_nt != NULL, "Vulkan export Win32 memory handle");
        if (h_nt) {
            while (fn_err() != GL_NO_ERROR) {}
            int fd_before = count_self_fds();
            CHECK(fd_before > 0, "count_self_fds before=%d", fd_before);
            for (int i = 0; i < 64; i++) {
                /* Uncreated memory object ID: must fail with GL_INVALID_OPERATION and leak 0 FDs */
                fn_impmem(0x777777u, 4096, GL_HANDLE_TYPE_OPAQUE_WIN32_EXT, h_nt);
                GLenum e = fn_err();
                CHECK(e != GL_NO_ERROR, "glImportMemoryWin32HandleEXT uncreated iter %d err=0x%x", i, e);
            }
            int fd_after = count_self_fds();
            CHECK(fd_after == fd_before,
                  "glImportMemoryWin32HandleEXT uncreated FD leak: before=%d after=%d (leaked=%d)",
                  fd_before, fd_after, fd_after - fd_before);

            /* Created memory object: valid import succeeds cleanly and deletes cleanly with 0 FD leak */
            GLuint mem_id = 0;
            fn_crmem(1, &mem_id);
            CHECK(mem_id != 0 && fn_err() == GL_NO_ERROR, "glCreateMemoryObjectsEXT id=%u", mem_id);
            if (mem_id) {
                fn_impmem(mem_id, 4096, GL_HANDLE_TYPE_OPAQUE_WIN32_EXT, h_nt);
                GLenum ok_e = fn_err();
                CHECK(ok_e == GL_NO_ERROR, "valid glImportMemoryWin32HandleEXT err=0x%x", ok_e);
                fn_delmem(1, &mem_id);
                CHECK(fn_err() == GL_NO_ERROR, "glDeleteMemoryObjectsEXT err");
                int fd_after_del = count_self_fds();
                CHECK(fd_after_del == fd_before,
                      "glImportMemoryWin32HandleEXT valid+delete FD balance: before=%d after=%d",
                      fd_before, fd_after_del);
            }

            /* Pre-existing GL error must be preserved across both failing and succeeding imports with 0 FD leak */
            while (fn_err() != GL_NO_ERROR) {}
            fn_enable(0x1234u); /* queues GL_INVALID_ENUM */
            fn_impmem(0x777777u, 4096, GL_HANDLE_TYPE_OPAQUE_WIN32_EXT, h_nt);
            GLenum pe1 = fn_err();
            CHECK(pe1 == GL_INVALID_ENUM, "pre-existing GL_INVALID_ENUM preserved on uncreated import (got 0x%x)", pe1);
            while (fn_err() != GL_NO_ERROR) {}
            GLuint mem_id2 = 0;
            fn_crmem(1, &mem_id2);
            if (mem_id2) {
                fn_enable(0x1234u); /* queues GL_INVALID_ENUM */
                fn_impmem(mem_id2, 4096, GL_HANDLE_TYPE_OPAQUE_WIN32_EXT, h_nt);
                GLenum pe2 = fn_err();
                CHECK(pe2 == GL_INVALID_ENUM, "pre-existing GL_INVALID_ENUM preserved on valid import (got 0x%x)", pe2);
                CHECK(fn_err() == GL_NO_ERROR, "no spurious extra error after valid import");
                fn_delmem(1, &mem_id2);
            }
            int fd_after2 = count_self_fds();
            CHECK(fd_after2 == fd_before,
                  "glImportMemoryWin32HandleEXT FD balance with pre-existing err: before=%d after=%d",
                  fd_before, fd_after2);

            CloseHandle(h_nt);
            fm(vd, vm, NULL);
            dd(vd, NULL);
            di(vi, NULL);
        }
    } else {
        printf("NOTE: GL_EXT_memory_object_win32 unavailable, skipping import FD leak check\n");
    }

    fn_cur(NULL, NULL);
    fn_del(rc);
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done, 0, NULL);

    if (argc < 2 || strcmp(argv[1], "gl") != 0) test_h13g9_mfdxgi();
    if (argc < 2 || strcmp(argv[1], "mf") != 0) test_h13g10_opengl();

    SetEvent(done);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done);

    if (g_fails) {
        printf("TEST_H13_W1C_GL_MFDXGI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W1C_GL_MFDXGI_1440 OK\n");
    return 0;
}
