/*
 * Focused regression tests for Bug Hunt 31 GFX findings (H31-GFX-02, 03, 05, 06, 07-WIC, 08-dxva2, 09, 10):
 *   1. H31-GFX-02 (d3d10.cpp): StateBlock::{Capture, Apply, ReleaseAllDeviceObjects} and FX10
 *      EffectPassImpl::Apply / CbView::GetConstantBuffer / SrvView::SetResourceArray COM owner pins
 *      against reentrant Release() + SEH unwind COM ref cleanup.
 *   2. H31-GFX-09 (d3d10.cpp): EffectImpl/Technique/Var Get*ByName/BySemantic probe guest C-strings.
 *   3. H31-GFX-03 (dwrite_fontset.cpp): FontSet::CreateFontFace / CreateFontResource pin `this` across
 *      guest IDWriteFontFile CallOuts and probe read-only output pointers.
 *   4. H31-GFX-06 (d3dkmt.cpp): D3DKMTGetProcessList uses tt_poke_copy with OpenProcess handle rollback
 *      on read-only output without leaking process handles.
 *   5. H31-GFX-10 & H31-GFX-07 (wic.cpp, wic_codecs.cpp): wic_copy_string preserves *actual on E_INVALIDARG
 *      and probes out; PinCom::qi and WIC QueryInterface overrides probe out & iid.
 *   6. H31-GFX-05 (d3dcompiler.cpp): D3DDisassemble11Trace sanity after try_vec_grow guard.
 *   7. H31-GFX-08 (dxva2.cpp): DXVA-HD plugin with MaxStreamStates > 64 (128) supports stream >= 64.
 *   8. H31-GFX-02 (d3drm.cpp): D3DRMViewport::render_impl self-pin against reentrant Release() in Lock/Unlock
 *      and SEH unwind refcount cleanup.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d3d9.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <d3dcompiler.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <dxvahd.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0003140u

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

static void *g_noaccess_page;
static void *g_ro_page;

/* ===================================================================== 1. D3D10 (H31-GFX-02 & H31-GFX-09) */
typedef struct { unsigned char buf[2048]; UINT len; } FxBuf;
static void b_bytes(FxBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void b_u32(FxBuf *b, UINT v) { b_bytes(b, &v, 4); }
static UINT b_str(FxBuf *b, const char *s) { UINT off = b->len; b_bytes(b, s, (UINT)strlen(s) + 1); return off; }

static size_t build_dxbc_1(unsigned char *out, DWORD tag, const unsigned char *data, DWORD sz)
{
    memset(out, 0, 36);
    memcpy(out, "DXBC", 4);
    UINT total = 36u + 8u + sz;
    UINT one = 1u, off = 36u;
    memcpy(out + 20, &one, 4);
    memcpy(out + 24, &total, 4);
    memcpy(out + 28, &one, 4);
    memcpy(out + 32, &off, 4);
    memcpy(out + 36, &tag, 4);
    memcpy(out + 40, &sz, 4);
    memcpy(out + 44, data, sz);
    return total;
}

static size_t build_test_fx10(unsigned char *out_dxbc)
{
    FxBuf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    b_u32(&u, 0);
    UINT n_glob = b_str(&u, "$Globals");
    UINT n_float = b_str(&u, "float");
    UINT n_f1 = b_str(&u, "f1");
    UINT n_sem = b_str(&u, "MYSEM");
    UINT n_t2d = b_str(&u, "Texture2D");
    UINT n_tex = b_str(&u, "tex_arr");
    UINT n_bs = b_str(&u, "BlendState");
    UINT n_bs0 = b_str(&u, "bs0");
    UINT n_t0 = b_str(&u, "t0");
    UINT n_p0 = b_str(&u, "p0");

    UINT ty_f = u.len;
    b_u32(&u, n_float); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 4); b_u32(&u, 16); b_u32(&u, 4);
    b_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11));
    UINT ty_tex2 = u.len;
    b_u32(&u, n_t2d); b_u32(&u, 2); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 12);
    UINT ty_bs = u.len;
    b_u32(&u, n_bs); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 2);

    UINT off_c3 = u.len;
    b_u32(&u, 1); b_u32(&u, 2); b_u32(&u, 3);

    /* cbuffer $Globals (1 var: f1 : MYSEM) */
    b_u32(&s, n_glob); b_u32(&s, 16); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, 0xffffffffu); b_u32(&s, 0);
    b_u32(&s, n_f1); b_u32(&s, ty_f); b_u32(&s, n_sem); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);

    /* Global object vars: tex_arr, bs0 */
    b_u32(&s, n_tex); b_u32(&s, ty_tex2); b_u32(&s, 0); b_u32(&s, 0xffffffffu); b_u32(&s, 0);
    b_u32(&s, n_bs0); b_u32(&s, ty_bs); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 1); b_u32(&s, 0x26); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, off_c3);
    b_u32(&s, 0);

    /* Technique t0 -> pass p0 -> SetBlendState(bs0) */
    b_u32(&s, n_t0); b_u32(&s, 1); b_u32(&s, 0);
    b_u32(&s, n_p0); b_u32(&s, 1); b_u32(&s, 0);
    b_u32(&s, 2); b_u32(&s, 0); b_u32(&s, 2); b_u32(&s, n_bs0);

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u; hdr[1] = 1; hdr[2] = 1; hdr[3] = 2; hdr[7] = 1; hdr[8] = u.len;
    b_bytes(&fx10, hdr, sizeof hdr);
    b_bytes(&fx10, u.buf, u.len);
    b_bytes(&fx10, s.buf, s.len);
    return build_dxbc_1(out_dxbc, 0x30315846u /* FX10 */, fx10.buf, fx10.len);
}

typedef struct D10Obj {
    void **vtbl;
    LONG refs;
    IUnknown *drop_on_addref;
    IUnknown *drop_on_release;
} D10Obj;

static void *g_d10_obj_vt[4];
static HRESULT WINAPI d10_obj_qi(D10Obj *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_obj_addref(D10Obj *o)
{
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->drop_on_addref) {
        IUnknown *u = o->drop_on_addref;
        o->drop_on_addref = NULL;
        IUnknown_Release(u);
    }
    return r;
}
static ULONG WINAPI d10_obj_release(D10Obj *o)
{
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->drop_on_release) {
        IUnknown *u = o->drop_on_release;
        o->drop_on_release = NULL;
        IUnknown_Release(u);
    }
    return r;
}

typedef struct D10Dev {
    void **vtbl;
    LONG refs;
    IUnknown *drop_on_vs_get;
    IUnknown *drop_on_vs_set;
    IUnknown *drop_on_om_set_bs;
    IUnknown *drop_on_create_buf;
    int raise_on_om_set_bs;
    D10Obj captured_vs;
    D10Obj bs_obj;
    D10Obj buf_obj;
    int vs_set_calls;
    int om_set_bs_calls;
} D10Dev;

static void *g_d10_dev_vt[102];
static HRESULT WINAPI d10_dev_qi(D10Dev *d, REFIID r, void **p) { (void)d; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_dev_addref(D10Dev *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI d10_dev_release(D10Dev *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static void WINAPI d10_dev_noop(void *d) { (void)d; }
static void WINAPI d10_dev_vs_set(D10Dev *d, void *sh)
{
    (void)sh;
    d->vs_set_calls++;
    if (d->drop_on_vs_set) {
        IUnknown *u = d->drop_on_vs_set;
        d->drop_on_vs_set = NULL;
        IUnknown_Release(u);
    }
}
static void WINAPI d10_dev_vs_get(D10Dev *d, void **out)
{
    InterlockedIncrement(&d->captured_vs.refs);
    *out = &d->captured_vs;
    if (d->drop_on_vs_get) {
        IUnknown *u = d->drop_on_vs_get;
        d->drop_on_vs_get = NULL;
        IUnknown_Release(u);
    }
}
static void WINAPI d10_dev_om_set_bs(D10Dev *d, void *bs, const float bf[4], UINT mask)
{
    (void)bs; (void)bf; (void)mask;
    d->om_set_bs_calls++;
    if (d->drop_on_om_set_bs) {
        IUnknown *u = d->drop_on_om_set_bs;
        d->drop_on_om_set_bs = NULL;
        IUnknown_Release(u);
    }
    if (d->raise_on_om_set_bs) {
        d->raise_on_om_set_bs = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
}
static HRESULT WINAPI d10_dev_create_buf(D10Dev *d, const void *desc, const void *init, void **out)
{
    (void)desc; (void)init;
    InterlockedIncrement(&d->buf_obj.refs);
    *out = &d->buf_obj;
    if (d->drop_on_create_buf) {
        IUnknown *u = d->drop_on_create_buf;
        d->drop_on_create_buf = NULL;
        IUnknown_Release(u);
    }
    return S_OK;
}
static HRESULT WINAPI d10_dev_create_bs(D10Dev *d, const void *desc, void **out)
{
    (void)desc;
    InterlockedIncrement(&d->bs_obj.refs);
    *out = &d->bs_obj;
    return S_OK;
}

static void init_d10_dev(D10Dev *d)
{
    memset(d, 0, sizeof *d);
    g_d10_obj_vt[0] = (void *)d10_obj_qi;
    g_d10_obj_vt[1] = (void *)d10_obj_addref;
    g_d10_obj_vt[2] = (void *)d10_obj_release;
    for (int i = 0; i < 102; i++) g_d10_dev_vt[i] = (void *)d10_dev_noop;
    g_d10_dev_vt[0] = (void *)d10_dev_qi;
    g_d10_dev_vt[1] = (void *)d10_dev_addref;
    g_d10_dev_vt[2] = (void *)d10_dev_release;
    g_d10_dev_vt[7] = (void *)d10_dev_vs_set;
    g_d10_dev_vt[25] = (void *)d10_dev_om_set_bs;
    g_d10_dev_vt[43] = (void *)d10_dev_vs_get;
    g_d10_dev_vt[71] = (void *)d10_dev_create_buf;
    g_d10_dev_vt[83] = (void *)d10_dev_create_bs;
    d->vtbl = g_d10_dev_vt;
    d->refs = 1;
    d->captured_vs.vtbl = g_d10_obj_vt; d->captured_vs.refs = 1;
    d->bs_obj.vtbl = g_d10_obj_vt; d->bs_obj.refs = 1;
    d->buf_obj.vtbl = g_d10_obj_vt; d->buf_obj.refs = 1;
}

static void pass_apply_thunk(void *arg)
{
    ID3D10EffectPass *pass = (ID3D10EffectPass *)arg;
    pass->lpVtbl->Apply(pass, 0);
}

static void test_d3d10(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "LoadLibraryA(d3d10.dll)");
    if (!h10) return;

    typedef HRESULT (WINAPI *pfn_CreateSB)(void *, D3D10_STATE_BLOCK_MASK *, ID3D10StateBlock **);
    typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, void *, void *, ID3D10Effect **);
    pfn_CreateSB pCreateSB = (pfn_CreateSB)(void *)GetProcAddress(h10, "D3D10CreateStateBlock");
    pfn_CreateFx pCreateFx = (pfn_CreateFx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(pCreateSB && pCreateFx, "d3d10 exports");
    if (!pCreateSB || !pCreateFx) return;

    /* 1a. StateBlock::Capture reentrant Release() */
    D10Dev dev;
    init_d10_dev(&dev);
    D3D10_STATE_BLOCK_MASK mask;
    memset(&mask, 0, sizeof mask);
    mask.VS = 1;
    mask.PS = 1; /* keep loop running after VS */
    ID3D10StateBlock *sb = NULL;
    CHECK(pCreateSB(&dev, &mask, &sb) == S_OK && sb != NULL, "CreateStateBlock(Capture)");
    if (sb) {
        dev.drop_on_vs_get = (IUnknown *)sb;
        CHECK(sb->lpVtbl->Capture(sb) == S_OK, "StateBlock::Capture reentrant Release");
        CHECK(dev.drop_on_vs_get == NULL && dev.captured_vs.refs == 1 && dev.refs == 1,
              "StateBlock destroyed cleanly after Capture (vs=%ld dev=%ld)", dev.captured_vs.refs, dev.refs);
    }

    /* 1b. StateBlock::Apply reentrant Release() */
    init_d10_dev(&dev);
    sb = NULL;
    CHECK(pCreateSB(&dev, &mask, &sb) == S_OK && sb != NULL, "CreateStateBlock(Apply)");
    if (sb) {
        CHECK(sb->lpVtbl->Capture(sb) == S_OK, "Capture before Apply");
        dev.drop_on_vs_set = (IUnknown *)sb;
        CHECK(sb->lpVtbl->Apply(sb) == S_OK, "StateBlock::Apply reentrant Release");
        CHECK(dev.drop_on_vs_set == NULL && dev.vs_set_calls == 1 && dev.refs == 1,
              "StateBlock destroyed cleanly after Apply (dev=%ld)", dev.refs);
    }

    /* 1c. StateBlock::ReleaseAllDeviceObjects reentrant Release() */
    init_d10_dev(&dev);
    sb = NULL;
    CHECK(pCreateSB(&dev, &mask, &sb) == S_OK && sb != NULL, "CreateStateBlock(ReleaseAll)");
    if (sb) {
        CHECK(sb->lpVtbl->Capture(sb) == S_OK, "Capture before ReleaseAll");
        dev.captured_vs.drop_on_release = (IUnknown *)sb;
        CHECK(sb->lpVtbl->ReleaseAllDeviceObjects(sb) == S_OK, "ReleaseAllDeviceObjects reentrant Release");
        CHECK(dev.captured_vs.drop_on_release == NULL && dev.refs == 1,
              "StateBlock destroyed cleanly after ReleaseAll (dev=%ld)", dev.refs);
    }

    /* 1d. FX10: H31-GFX-09 bad C-string lookups + H31-GFX-02 EffectPass::Apply reentrant Release & SEH */
    unsigned char fx_buf[4096];
    size_t fx_len = build_test_fx10(fx_buf);

    init_d10_dev(&dev);
    ID3D10Effect *fx = NULL;
    CHECK(pCreateFx(fx_buf, fx_len, 0, &dev, NULL, &fx) == S_OK && fx != NULL, "CreateEffectFromMemory");
    if (fx) {
        const char *bad_s = (const char *)g_noaccess_page;
        ID3D10EffectConstantBuffer *bad_cb = fx->lpVtbl->GetConstantBufferByName(fx, bad_s);
        ID3D10EffectVariable *bad_v1 = fx->lpVtbl->GetVariableByName(fx, bad_s);
        ID3D10EffectVariable *bad_v2 = fx->lpVtbl->GetVariableBySemantic(fx, bad_s);
        ID3D10EffectTechnique *bad_t = fx->lpVtbl->GetTechniqueByName(fx, bad_s);
        CHECK(bad_cb && !bad_cb->lpVtbl->IsValid(bad_cb), "H31-GFX-09 GetConstantBufferByName(noaccess)");
        CHECK(bad_v1 && !bad_v1->lpVtbl->IsValid(bad_v1), "H31-GFX-09 GetVariableByName(noaccess)");
        CHECK(bad_v2 && !bad_v2->lpVtbl->IsValid(bad_v2), "H31-GFX-09 GetVariableBySemantic(noaccess)");
        CHECK(bad_t && !bad_t->lpVtbl->IsValid(bad_t), "H31-GFX-09 GetTechniqueByName(noaccess)");

        ID3D10EffectTechnique *t0 = fx->lpVtbl->GetTechniqueByName(fx, "t0");
        CHECK(t0 && t0->lpVtbl->IsValid(t0), "GetTechniqueByName(t0)");
        ID3D10EffectPass *bad_p = t0->lpVtbl->GetPassByName(t0, bad_s);
        CHECK(bad_p && !bad_p->lpVtbl->IsValid(bad_p), "H31-GFX-09 GetPassByName(noaccess)");
        ID3D10EffectVariable *vf = fx->lpVtbl->GetVariableBySemantic(fx, "mysem");
        CHECK(vf && vf->lpVtbl->IsValid(vf), "GetVariableBySemantic(mysem)");
        ID3D10EffectVariable *bad_m = vf->lpVtbl->GetMemberByName(vf, bad_s);
        CHECK(bad_m && !bad_m->lpVtbl->IsValid(bad_m), "H31-GFX-09 GetMemberByName(noaccess)");

        /* SEH unwind inside EffectPass::Apply must release temporary bs ref without leaking */
        ID3D10EffectPass *p0 = t0->lpVtbl->GetPassByName(t0, "p0");
        CHECK(p0 && p0->lpVtbl->IsValid(p0), "GetPassByName(p0)");
        dev.raise_on_om_set_bs = 1;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(pass_apply_thunk, p0, &sn);
        CHECK(caught && sn.code == TEST_EXC_CODE, "H31-GFX-02 Apply SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        /* bs_obj has 1 base ref + 1 cached in EffectImpl (temporary Apply ref must be released!) */
        CHECK(dev.bs_obj.refs == 2, "H31-GFX-02 bs_obj refs after Apply SEH = %ld (expect 2)", dev.bs_obj.refs);

        /* Reentrant Release of Effect inside EffectPass::Apply */
        dev.drop_on_om_set_bs = (IUnknown *)fx;
        CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK, "H31-GFX-02 EffectPass::Apply reentrant Release");
        CHECK(dev.drop_on_om_set_bs == NULL && dev.bs_obj.refs == 1 && dev.refs == 1,
              "H31-GFX-02 Effect freed cleanly after Apply (bs=%ld dev=%ld)", dev.bs_obj.refs, dev.refs);
    }

    /* 1e. CbView::GetConstantBuffer reentrant Release() */
    init_d10_dev(&dev);
    fx = NULL;
    CHECK(pCreateFx(fx_buf, fx_len, 0, &dev, NULL, &fx) == S_OK && fx != NULL, "CreateEffectFromMemory(CB)");
    if (fx) {
        ID3D10EffectConstantBuffer *cb = fx->lpVtbl->GetConstantBufferByName(fx, "$Globals");
        dev.drop_on_create_buf = (IUnknown *)fx;
        ID3D10Buffer *got_buf = NULL;
        CHECK(cb->lpVtbl->GetConstantBuffer(cb, &got_buf) == S_OK && got_buf == (ID3D10Buffer *)&dev.buf_obj,
              "H31-GFX-02 CbView::GetConstantBuffer reentrant Release");
        if (got_buf) got_buf->lpVtbl->Release(got_buf);
        CHECK(dev.drop_on_create_buf == NULL && dev.buf_obj.refs == 1 && dev.refs == 1,
              "H31-GFX-02 Effect freed cleanly after GetConstantBuffer (buf=%ld dev=%ld)", dev.buf_obj.refs, dev.refs);
    }

    /* 1f. SrvView::SetResourceArray reentrant Release() */
    init_d10_dev(&dev);
    fx = NULL;
    CHECK(pCreateFx(fx_buf, fx_len, 0, &dev, NULL, &fx) == S_OK && fx != NULL, "CreateEffectFromMemory(SRV)");
    if (fx) {
        ID3D10EffectVariable *vt = fx->lpVtbl->GetVariableByName(fx, "tex_arr");
        ID3D10EffectShaderResourceVariable *sv = vt->lpVtbl->AsShaderResource(vt);
        D10Obj res0 = { g_d10_obj_vt, 1, (IUnknown *)fx, NULL };
        ID3D10ShaderResourceView *arr[1] = { (ID3D10ShaderResourceView *)&res0 };
        CHECK(sv->lpVtbl->SetResourceArray(sv, arr, 0, 1) == S_OK, "H31-GFX-02 SetResourceArray reentrant Release");
        CHECK(res0.drop_on_addref == NULL && res0.refs == 1 && dev.refs == 1,
              "H31-GFX-02 Effect freed cleanly after SetResourceArray (res0=%ld dev=%ld)", res0.refs, dev.refs);
    }
}

/* ===================================================================== 2. DirectWrite FontSet (H31-GFX-03) */
typedef struct CustomFontFile {
    IDWriteFontFile iface;
    LONG refs;
    IDWriteFontSet1 *drop_fs;
    IDWriteFontSet *drop_fs_on_addref;
    int get_loader_calls;
} CustomFontFile;

static HRESULT STDMETHODCALLTYPE cff_qi(IDWriteFontFile *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFile)) {
        s->lpVtbl->AddRef(s); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cff_addref(IDWriteFontFile *s)
{
    CustomFontFile *m = (CustomFontFile *)s;
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->drop_fs_on_addref) {
        IDWriteFontSet *fs = m->drop_fs_on_addref;
        m->drop_fs_on_addref = NULL;
        IDWriteFontSet_Release(fs);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE cff_release(IDWriteFontFile *s) { return (ULONG)InterlockedDecrement(&((CustomFontFile *)s)->refs); }
static HRESULT STDMETHODCALLTYPE cff_get_key(IDWriteFontFile *s, const void **key, UINT32 *sz)
{
    (void)s;
    static const DWORD k = 0x3140u;
    *key = &k; *sz = sizeof k;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cff_get_loader(IDWriteFontFile *s, IDWriteFontFileLoader **ldr)
{
    CustomFontFile *m = (CustomFontFile *)s;
    m->get_loader_calls++;
    if (m->drop_fs) {
        IDWriteFontSet1 *fs = m->drop_fs;
        m->drop_fs = NULL;
        IDWriteFontSet1_Release(fs);
    }
    *ldr = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE cff_analyze(IDWriteFontFile *s, BOOL *sup, DWRITE_FONT_FILE_TYPE *ft, DWRITE_FONT_FACE_TYPE *fft, UINT32 *n)
{
    (void)s;
    *sup = TRUE; *ft = DWRITE_FONT_FILE_TYPE_TRUETYPE;
    if (fft) *fft = DWRITE_FONT_FACE_TYPE_TRUETYPE;
    *n = 1;
    return S_OK;
}
static IDWriteFontFileVtbl g_cff_vtbl = { cff_qi, cff_addref, cff_release, cff_get_key, cff_get_loader, cff_analyze };

static void test_dwrite_fontset(void)
{
    IDWriteFactory *f0 = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&f0) == S_OK && f0, "DWriteCreateFactory");
    if (!f0) return;
    IDWriteFactory3 *f3 = NULL;
    IDWriteFactory6 *f6 = NULL;
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory3, (void **)&f3) == S_OK && f3, "QI IDWriteFactory3");
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory6, (void **)&f6) == S_OK && f6, "QI IDWriteFactory6");
    if (f3 && f6) {
        for (int mode = 0; mode < 3; mode++) {
            CustomFontFile cff = { { &g_cff_vtbl }, 1, NULL, NULL, 0 };
            IDWriteFontFaceReference *ref = NULL;
            HRESULT hr = IDWriteFactory3_CreateFontFaceReference_(f3, &cff.iface, 0, DWRITE_FONT_SIMULATIONS_NONE, &ref);
            CHECK(hr == S_OK && ref != NULL, "CreateFontFaceReference(mode=%d) hr=%#lx", mode, (unsigned long)hr);
            if (!ref) continue;

            IDWriteFontSetBuilder *b = NULL;
            CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, &b) == S_OK && b, "CreateFontSetBuilder");
            if (b) {
                static const DWRITE_FONT_PROPERTY props[3] = {
                    { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"400", L"" },
                    { DWRITE_FONT_PROPERTY_ID_STRETCH, L"5", L"" },
                    { DWRITE_FONT_PROPERTY_ID_STYLE, L"0", L"" },
                };
                CHECK(IDWriteFontSetBuilder_AddFontFaceReference_(b, ref, props, 3) == S_OK, "AddFontFaceReference_");
                IDWriteFontSet *fs = NULL;
                CHECK(IDWriteFontSetBuilder_CreateFontSet(b, &fs) == S_OK && fs, "CreateFontSet");
                IDWriteFontSetBuilder_Release(b);
                if (fs) {
                    if (mode == 2) {
                        CHECK(IDWriteFontSet_GetFontFaceReference(fs, 0, (IDWriteFontFaceReference **)g_ro_page) == E_INVALIDARG,
                              "H31-GFX-03 IDWriteFontSet::GetFontFaceReference(ro)");
                        cff.drop_fs_on_addref = fs;
                        IDWriteFontFaceReference *got_ref = NULL;
                        hr = IDWriteFontSet_GetFontFaceReference(fs, 0, &got_ref);
                        CHECK(hr == S_OK && got_ref != NULL && cff.drop_fs_on_addref == NULL,
                              "H31-GFX-03 IDWriteFontSet::GetFontFaceReference reentrant Release hr=%#lx", (unsigned long)hr);
                        if (got_ref) IDWriteFontFaceReference_Release(got_ref);
                    } else {
                        IDWriteFontSet1 *fs1 = NULL;
                        CHECK(IDWriteFontSet_QueryInterface(fs, &IID_IDWriteFontSet1, (void **)&fs1) == S_OK && fs1, "QI FontSet1");
                        IDWriteFontSet_Release(fs);
                        if (fs1) {
                            /* Probe read-only output pointers before reentrant release */
                            if (mode == 0) {
                                UINT32 nr = 0;
                                CHECK(IDWriteFontSet1_CreateFontFace(fs1, 0, (IDWriteFontFace5 **)g_ro_page) == E_INVALIDARG,
                                      "H31-GFX-03 CreateFontFace(ro)");
                                CHECK(IDWriteFontSet1_CreateFontResource(fs1, 0, (IDWriteFontResource **)g_ro_page) == E_INVALIDARG,
                                      "H31-GFX-03 CreateFontResource(ro)");
                                CHECK(IDWriteFontSet1_GetFontFaceReference(fs1, 0, (IDWriteFontFaceReference1 **)g_ro_page) == E_INVALIDARG,
                                      "H31-GFX-03 GetFontFaceReference(ro)");
                                CHECK(IDWriteFontSet1_GetFontAxisRanges_(fs1, 0, (DWRITE_FONT_AXIS_RANGE *)g_ro_page, 4, &nr) == E_INVALIDARG,
                                      "H31-GFX-03 GetFontAxisRanges(ro)");
                            }
                            cff.drop_fs = fs1;
                            if (mode == 0) {
                                IDWriteFontFace5 *ff = NULL;
                                hr = IDWriteFontSet1_CreateFontFace(fs1, 0, &ff);
                                CHECK(FAILED(hr) && ff == NULL && cff.drop_fs == NULL && cff.get_loader_calls >= 1,
                                      "H31-GFX-03 FontSet::CreateFontFace reentrant Release hr=%#lx calls=%d", (unsigned long)hr, cff.get_loader_calls);
                            } else {
                                IDWriteFontResource *fr = NULL;
                                hr = IDWriteFontSet1_CreateFontResource(fs1, 0, &fr);
                                CHECK(FAILED(hr) && fr == NULL && cff.drop_fs == NULL && cff.get_loader_calls >= 1,
                                      "H31-GFX-03 FontSet::CreateFontResource reentrant Release hr=%#lx calls=%d", (unsigned long)hr, cff.get_loader_calls);
                            }
                        }
                    }
                }
            }
            IDWriteFontFaceReference_Release(ref);
            CHECK(cff.refs == 1, "H31-GFX-03 CustomFontFile refcount balanced mode=%d refs=%ld", mode, cff.refs);
        }
    }
    if (f6) IDWriteFactory6_Release(f6);
    if (f3) IDWriteFactory3_Release(f3);
    IDWriteFactory_Release(f0);
}

/* ===================================================================== 3. D3DKMTGetProcessList (H31-GFX-06) */
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_AD_INFO;
typedef struct { ULONG NumAdapters; KMT_AD_INFO Adapters[16]; } KMT_ENUM_ADS;
typedef struct { UINT hAdapter; } KMT_CLOSE_AD;
typedef struct { LUID AdapterLuid; UINT Flags; HANDLE *pProcessList; UINT ProcessCount; } KMT_GET_PROC_LIST;

typedef struct {
    void *page;
    volatile LONG stop;
} KmtRaceArg;

static DWORD WINAPI kmt_prot_racer(void *arg)
{
    KmtRaceArg *ra = (KmtRaceArg *)arg;
    DWORD oldp = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&ra->stop, 0, 0)) {
        VirtualProtect(ra->page, 4096, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ra->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_d3dkmt_process_list(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *pfn_kmt)(void *);
    pfn_kmt pEnum = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_kmt pClose = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_kmt pGetPL = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTGetProcessList");
    CHECK(pEnum && pClose && pGetPL, "D3DKMT exports");
    if (!pEnum || !pClose || !pGetPL) return;

    KMT_ENUM_ADS ea;
    memset(&ea, 0, sizeof ea);
    LONG st = pEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters st=%#lx n=%lu", (unsigned long)st, ea.NumAdapters);
    if (st != 0 || ea.NumAdapters == 0) return;

    LUID luid = ea.Adapters[0].AdapterLuid;

    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &hc_before);

    /* Immediate read-only pProcessList / struct must fail cleanly without leaking handles */
    for (int i = 0; i < 8; i++) {
        KMT_GET_PROC_LIST pl = { luid, 0, (HANDLE *)g_ro_page, 1 };
        st = pGetPL(&pl);
        CHECK(st == (LONG)0xC000000DL || st == (LONG)0xC0000005L, "H31-GFX-06 GetProcessList(ro out) st=%#lx", (unsigned long)st);
    }
    st = pGetPL(g_ro_page);
    CHECK(st == (LONG)0xC000000DL || st == (LONG)0xC0000005L, "H31-GFX-06 GetProcessList(ro struct) st=%#lx", (unsigned long)st);

    /* Concurrent VirtualProtect race on pProcessList exercises post-OpenProcess tt_poke_copy rollback */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc(race_page)");
    if (race_page) {
        KmtRaceArg ra = { race_page, 0 };
        HANDLE th = CreateThread(NULL, 0, kmt_prot_racer, &ra, 0, NULL);
        for (int i = 0; i < 128; i++) {
            KMT_GET_PROC_LIST pl = { luid, 0, (HANDLE *)race_page, 1 };
            st = pGetPL(&pl);
            CHECK(st == 0 || st == (LONG)0xC000000DL || st == (LONG)0xC0000005L,
                  "H31-GFX-06 race GetProcessList st=%#lx", (unsigned long)st);
            if (st == 0) {
                HANDLE h = *(HANDLE *)race_page;
                if (h) CloseHandle(h);
            }
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    GetProcessHandleCount(GetCurrentProcess(), &hc_after);
    CHECK(hc_after == hc_before, "H31-GFX-06 no handle leak on RO fault/race (before=%lu after=%lu)", hc_before, hc_after);

    /* Valid path still succeeds and returns a closable handle */
    HANDLE hlist[4] = { 0 };
    KMT_GET_PROC_LIST pl_ok = { luid, 0, hlist, 4 };
    st = pGetPL(&pl_ok);
    CHECK(st == 0 && pl_ok.ProcessCount == 1 && hlist[0] != NULL, "GetProcessList valid st=%#lx cnt=%u", (unsigned long)st, pl_ok.ProcessCount);
    if (hlist[0]) CloseHandle(hlist[0]);

    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSE_AD ca = { ea.Adapters[i].hAdapter };
        pClose(&ca);
    }
}

/* ===================================================================== 4. WIC (H31-GFX-10 & H31-GFX-07) */
static void test_wic(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    IWICComponentInfo *ci = NULL;
    hr = IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat32bppBGRA, &ci);
    CHECK(hr == S_OK && ci != NULL, "CreateComponentInfo(BGRA) hr=%#lx", (unsigned long)hr);
    if (ci) {
        /* H31-GFX-10: Win11 parity sets *actual = len on (cch != 0, out == NULL) and probes ro actual/out */
        UINT actual = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 16, NULL, &actual);
        CHECK(hr == E_INVALIDARG && actual > 1,
              "H31-GFX-10 GetFriendlyName(16, NULL) hr=%#lx actual=%u", (unsigned long)hr, actual);

        /* H31-GFX-10: read-only out must fail E_INVALIDARG cleanly without faulting */
        UINT actual_ro = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 64, (WCHAR *)g_ro_page, &actual_ro);
        CHECK(hr == E_INVALIDARG && actual_ro == actual,
              "H31-GFX-10 GetFriendlyName(64, ro) hr=%#lx actual=%u", (unsigned long)hr, actual_ro);

        /* H31-GFX-10: read-only actual must fail E_INVALIDARG without faulting */
        hr = IWICComponentInfo_GetFriendlyName(ci, 0, NULL, (UINT *)g_ro_page);
        CHECK(hr == E_INVALIDARG, "H31-GFX-10 GetFriendlyName(0, NULL, ro_actual) hr=%#lx", (unsigned long)hr);

        /* Valid query + copy */
        actual = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 0, NULL, &actual);
        CHECK(hr == S_OK && actual > 1 && actual < 128, "GetFriendlyName size hr=%#lx actual=%u", (unsigned long)hr, actual);
        WCHAR buf[128] = { 0 };
        UINT actual2 = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 128, buf, &actual2);
        CHECK(hr == S_OK && actual2 == actual && buf[0] != 0, "GetFriendlyName copy hr=%#lx", (unsigned long)hr);

        /* Sibling WIC QI probes on IWICComponentInfo */
        CHECK(IWICComponentInfo_QueryInterface(ci, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 ComponentInfo QI(ro out)");
        void *ci_out = (void *)1;
        CHECK(IWICComponentInfo_QueryInterface(ci, (REFIID)g_noaccess_page, &ci_out) == E_POINTER && ci_out == NULL,
              "H31-GFX-07 ComponentInfo QI(noaccess iid)");
        IWICComponentInfo_Release(ci);
    }

    /* H31-GFX-07: IWICImagingFactory QI probes (including custom IWICImagingFactory2 branch) */
    {
        static const GUID kIID_Fac2 = { 0x7b816b45, 0x1996, 0x4476, { 0xb1, 0x32, 0xde, 0x9e, 0x24, 0x7c, 0x8a, 0xf0 } };
        CHECK(IWICImagingFactory_QueryInterface(fac, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Factory QI(IUnknown, ro out)");
        CHECK(IWICImagingFactory_QueryInterface(fac, &kIID_Fac2, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Factory QI(Factory2, ro out)");
        void *qi_out = (void *)1;
        CHECK(IWICImagingFactory_QueryInterface(fac, (REFIID)g_noaccess_page, &qi_out) == E_INVALIDARG && qi_out == NULL,
              "H31-GFX-07 Factory QI(noaccess iid)");
    }

    /* H31-GFX-07: IWICBitmap, IWICBitmapLock, IWICBitmapScaler, IWICPalette QI probes */
    IWICBitmap *bmp = NULL;
    hr = IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
    CHECK(hr == S_OK && bmp != NULL, "CreateBitmap hr=%#lx", (unsigned long)hr);
    if (bmp) {
        static const GUID kIID_IMILBitmap = { 0xc54c0d21, 0xc787, 0x4e29, { 0x85, 0x70, 0xc8, 0xbe, 0x24, 0x62, 0x99, 0xaf } };
        CHECK(IWICBitmap_QueryInterface(bmp, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Bitmap QI(IUnknown, ro out)");
        CHECK(IWICBitmap_QueryInterface(bmp, &kIID_IMILBitmap, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Bitmap QI(IMILBitmap, ro out)");
        void *qi_out = (void *)1;
        CHECK(IWICBitmap_QueryInterface(bmp, (REFIID)g_noaccess_page, &qi_out) == E_INVALIDARG && qi_out == NULL,
              "H31-GFX-07 Bitmap QI(noaccess iid)");

        IWICBitmapLock *blk = NULL;
        WICRect rc = { 0, 0, 4, 4 };
        if (IWICBitmap_Lock(bmp, &rc, WICBitmapLockRead, &blk) == S_OK && blk) {
            CHECK(IWICBitmapLock_QueryInterface(blk, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                  "H31-GFX-07 BitmapLock QI(ro out)");
            qi_out = (void *)1;
            CHECK(IWICBitmapLock_QueryInterface(blk, (REFIID)g_noaccess_page, &qi_out) == E_INVALIDARG && qi_out == NULL,
                  "H31-GFX-07 BitmapLock QI(noaccess iid)");
            IWICBitmapLock_Release(blk);
        }
        IWICBitmap_Release(bmp);
    }

    IWICBitmapScaler *scaler = NULL;
    if (IWICImagingFactory_CreateBitmapScaler(fac, &scaler) == S_OK && scaler) {
        CHECK(IWICBitmapScaler_QueryInterface(scaler, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Scaler QI(ro out)");
        void *qi_out = (void *)1;
        CHECK(IWICBitmapScaler_QueryInterface(scaler, (REFIID)g_noaccess_page, &qi_out) == E_INVALIDARG && qi_out == NULL,
              "H31-GFX-07 Scaler QI(noaccess iid)");
        IWICBitmapScaler_Release(scaler);
    }

    IWICPalette *pal = NULL;
    if (IWICImagingFactory_CreatePalette(fac, &pal) == S_OK && pal) {
        CHECK(IWICPalette_QueryInterface(pal, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 Palette QI(ro out)");
        void *qi_out = (void *)1;
        CHECK(IWICPalette_QueryInterface(pal, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
              "H31-GFX-07 Palette QI(noaccess iid)");
        IWICPalette_Release(pal);
    }

    /* H31-GFX-07: Encode 2x2 PNG to test IWICBitmapFrameEncode + IWICBitmapFrameDecode QI probes */
    {
        static const GUID kIID_MetaBlockWriter = { 0x08fb9676, 0xb444, 0x41e8, { 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1 } };
        static const GUID kIID_MetaBlockReader = { 0xfeaa2a8d, 0xb3f3, 0x43e4, { 0xb2, 0x5c, 0xd1, 0xde, 0x99, 0x0a, 0x1a, 0xe1 } };
        IStream *mem_s = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &mem_s);
        CHECK(hr == S_OK && mem_s != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
        if (mem_s) {
            IWICBitmapEncoder *enc = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
            CHECK(hr == S_OK && enc != NULL, "CreateEncoder(PNG) hr=%#lx", (unsigned long)hr);
            if (enc) {
                CHECK(IWICBitmapEncoder_Initialize(enc, mem_s, WICBitmapEncoderNoCache) == S_OK, "Encoder::Initialize");
                IWICBitmapFrameEncode *fe = NULL;
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
                CHECK(hr == S_OK && fe != NULL, "Encoder::CreateNewFrame hr=%#lx", (unsigned long)hr);
                if (fe) {
                    CHECK(IWICBitmapFrameEncode_QueryInterface(fe, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                          "H31-GFX-07 FrameEncode QI(IUnknown, ro out)");
                    CHECK(IWICBitmapFrameEncode_QueryInterface(fe, &kIID_MetaBlockWriter, (void **)g_ro_page) == E_POINTER,
                          "H31-GFX-07 FrameEncode QI(MetaBlockWriter, ro out)");
                    void *qi_out = (void *)1;
                    CHECK(IWICBitmapFrameEncode_QueryInterface(fe, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                          "H31-GFX-07 FrameEncode QI(noaccess iid)");

                    GUID pf = GUID_WICPixelFormat32bppBGRA;
                    BYTE px[16] = { 0 };
                    CHECK(IWICBitmapFrameEncode_Initialize(fe, NULL) == S_OK, "FrameEncode::Initialize");
                    CHECK(IWICBitmapFrameEncode_SetSize(fe, 2, 2) == S_OK, "FrameEncode::SetSize");
                    CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf) == S_OK, "FrameEncode::SetPixelFormat");
                    CHECK(IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof px, px) == S_OK, "FrameEncode::WritePixels");
                    CHECK(IWICBitmapFrameEncode_Commit(fe) == S_OK, "FrameEncode::Commit");
                    IWICBitmapFrameEncode_Release(fe);
                }
                CHECK(IWICBitmapEncoder_Commit(enc) == S_OK, "Encoder::Commit");
                IWICBitmapEncoder_Release(enc);

                LARGE_INTEGER z = { { 0, 0 } };
                IStream_Seek(mem_s, z, STREAM_SEEK_SET, NULL);
                IWICBitmapDecoder *dec = NULL;
                hr = CoCreateInstance(&CLSID_WICPngDecoder, NULL, CLSCTX_INPROC_SERVER, &IID_IWICBitmapDecoder, (void **)&dec);
                CHECK(hr == S_OK && dec != NULL, "CoCreateInstance(WICPngDecoder) hr=%#lx", (unsigned long)hr);
                if (dec) {
                    CHECK(IWICBitmapDecoder_QueryInterface(dec, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                          "H31-GFX-07 Decoder QI(ro out)");
                    void *qi_out = (void *)1;
                    CHECK(IWICBitmapDecoder_QueryInterface(dec, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                          "H31-GFX-07 Decoder QI(noaccess iid)");
                    CHECK(IWICBitmapDecoder_Initialize(dec, mem_s, WICDecodeMetadataCacheOnLoad) == S_OK, "Decoder::Initialize");
                    IWICBitmapFrameDecode *fr = NULL;
                    hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
                    CHECK(hr == S_OK && fr != NULL, "Decoder::GetFrame(0) hr=%#lx", (unsigned long)hr);
                    if (fr) {
                        CHECK(IWICBitmapFrameDecode_QueryInterface(fr, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                              "H31-GFX-07 FrameDecode QI(IUnknown, ro out)");
                        CHECK(IWICBitmapFrameDecode_QueryInterface(fr, &kIID_MetaBlockReader, (void **)g_ro_page) == E_POINTER,
                              "H31-GFX-07 FrameDecode QI(MetaBlockReader, ro out)");
                        qi_out = (void *)1;
                        CHECK(IWICBitmapFrameDecode_QueryInterface(fr, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                              "H31-GFX-07 FrameDecode QI(noaccess iid)");
                        IWICBitmapFrameDecode_Release(fr);
                    }
                    IWICBitmapDecoder_Release(dec);
                }
            }
            IStream_Release(mem_s);
        }
    }

    /* H31-GFX-07: DDS decoder + DDS frame tearoff QI probes */
    {
        static const GUID kCLSID_WICDdsDecoder = { 0x9053699f, 0xa341, 0x429d, { 0x9e, 0x4e, 0x5e, 0xdc, 0x48, 0xbe, 0x5d, 0x6e } };
        static const GUID kIID_IWICDdsDecoder = { 0x409cd537, 0x8532, 0x40cb, { 0x97, 0x74, 0xe2, 0xfe, 0xb2, 0xdf, 0x4e, 0x9c } };
        static const GUID kIID_IWICDdsFrameDecode = { 0x3d4c0c61, 0x18a4, 0x41e4, { 0xbd, 0x80, 0x48, 0x1a, 0x4f, 0xc9, 0xf4, 0x64 } };
        BYTE dds[128 + 8];
        memset(dds, 0, sizeof dds);
        memcpy(dds, "DDS ", 4);
        DWORD dw;
        dw = 124; memcpy(dds + 4, &dw, 4);           /* dwSize */
        dw = 0x1007u; memcpy(dds + 8, &dw, 4);       /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
        dw = 4; memcpy(dds + 12, &dw, 4);            /* dwHeight */
        dw = 4; memcpy(dds + 16, &dw, 4);            /* dwWidth */
        dw = 32; memcpy(dds + 76, &dw, 4);           /* ddspf.dwSize */
        dw = 4; memcpy(dds + 80, &dw, 4);            /* DDPF_FOURCC */
        memcpy(dds + 84, "DXT1", 4);
        dw = 0x1000u; memcpy(dds + 108, &dw, 4);     /* DDSCAPS_TEXTURE */

        IWICStream *ds = NULL;
        IWICBitmapDecoder *ddec = NULL;
        if (IWICImagingFactory_CreateStream(fac, &ds) == S_OK && ds) {
            if (IWICStream_InitializeFromMemory(ds, dds, sizeof dds) == S_OK &&
                CoCreateInstance(&kCLSID_WICDdsDecoder, NULL, CLSCTX_INPROC_SERVER, &IID_IWICBitmapDecoder, (void **)&ddec) == S_OK && ddec) {
                CHECK(IWICBitmapDecoder_Initialize(ddec, (IStream *)ds, WICDecodeMetadataCacheOnLoad) == S_OK, "DdsDecoder::Initialize");
                IUnknown *dd = NULL;
                if (IWICBitmapDecoder_QueryInterface(ddec, &kIID_IWICDdsDecoder, (void **)&dd) == S_OK && dd) {
                    CHECK(IUnknown_QueryInterface(dd, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                          "H31-GFX-07 DdsDecoderTearoff QI(ro out)");
                    void *qi_out = (void *)1;
                    CHECK(IUnknown_QueryInterface(dd, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                          "H31-GFX-07 DdsDecoderTearoff QI(noaccess iid)");
                    IUnknown_Release(dd);
                }
                IWICBitmapFrameDecode *dfr = NULL;
                if (IWICBitmapDecoder_GetFrame(ddec, 0, &dfr) == S_OK && dfr) {
                    CHECK(IWICBitmapFrameDecode_QueryInterface(dfr, &kIID_IWICDdsFrameDecode, (void **)g_ro_page) == E_POINTER,
                          "H31-GFX-07 DdsFrame tearoff QI(ro out)");
                    IUnknown *df = NULL;
                    if (IWICBitmapFrameDecode_QueryInterface(dfr, &kIID_IWICDdsFrameDecode, (void **)&df) == S_OK && df) {
                        CHECK(IUnknown_QueryInterface(df, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                              "H31-GFX-07 DdsFrame QI(ro out)");
                        void *qi_out = (void *)1;
                        CHECK(IUnknown_QueryInterface(df, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                              "H31-GFX-07 DdsFrame QI(noaccess iid)");
                        IUnknown_Release(df);
                    }
                    IWICBitmapFrameDecode_Release(dfr);
                }
                IWICBitmapDecoder_Release(ddec);
            }
            IWICStream_Release(ds);
        }
    }

    /* H31-GFX-07: PinCom::qi probes in wic.cpp (WicStream) */
    IWICStream *ws = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &ws);
    CHECK(hr == S_OK && ws != NULL, "CreateStream hr=%#lx", (unsigned long)hr);
    if (ws) {
        CHECK(IWICStream_QueryInterface(ws, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
              "H31-GFX-07 WicStream QI(ro out)");
        void *qi_out = (void *)1;
        CHECK(IWICStream_QueryInterface(ws, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
              "H31-GFX-07 WicStream QI(noaccess iid)");
        IWICStream_Release(ws);
    }

    IWICImagingFactory_Release(fac);
}

/* ===================================================================== 5. D3DDisassemble11Trace (H31-GFX-05) */
typedef struct { void **vtbl; } MockTrace;
static HRESULT WINAPI mt_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI mt_ready(void *s, UINT64 *n) { (void)s; *n = 1; return S_OK; }
static HRESULT WINAPI mt_fail(void *s) { (void)s; return E_FAIL; }
static void *g_mt_vt[16] = {
    (void *)mt_qi, (void *)mt_ref, (void *)mt_ref, (void *)mt_ready,
    (void *)mt_fail, (void *)mt_fail, (void *)mt_fail, (void *)mt_fail,
    (void *)mt_fail, (void *)mt_fail, (void *)mt_fail, (void *)mt_fail,
    (void *)mt_fail, (void *)mt_fail, (void *)mt_fail, (void *)mt_fail
};

static void test_d3dcompiler_trace(void)
{
    HMODULE h47 = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h47 != NULL, "LoadLibraryA(d3dcompiler_47.dll)");
    if (!h47) return;
    typedef HRESULT (WINAPI *pfn_DisTrace)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3DBlob **);
    pfn_DisTrace pDisTrace = (pfn_DisTrace)(void *)GetProcAddress(h47, "D3DDisassemble11Trace");
    CHECK(pDisTrace != NULL, "D3DDisassemble11Trace export");
    if (!pDisTrace) return;

    static const DWORD ps_shdr[] = {
        0x00000040u, 3u, /* ps_4_0, 3 dwords */
        0x0100003eu      /* ret (1 dword, exec) */
    };
    unsigned char dxbc[256];
    size_t dxbc_len = build_dxbc_1(dxbc, 0x52444853u /* SHDR */, (const unsigned char *)ps_shdr, sizeof ps_shdr);
    MockTrace mt = { g_mt_vt };
    ID3DBlob *out = NULL;
    HRESULT hr = pDisTrace(dxbc, dxbc_len, &mt, 0, 0, 0, &out);
    CHECK(hr == S_OK && out != NULL, "H31-GFX-05 D3DDisassemble11Trace sanity hr=%#lx", (unsigned long)hr);
    if (out) out->lpVtbl->Release(out);
}

/* ===================================================================== 6. DXVA-HD > 64 streams (H31-GFX-08) */
typedef struct { void **vtbl; LONG refs; } MiniD3D9;
static void *g_d9_vt[16];
static HRESULT WINAPI d9_qi(MiniD3D9 *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9) || IsEqualGUID(iid, &IID_IDirect3DDevice9Ex)) {
        InterlockedIncrement(&o->refs); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d9_addref(MiniD3D9 *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI d9_release(MiniD3D9 *o) { return (ULONG)InterlockedDecrement(&o->refs); }

static const GUID H31_SW_VP_GUID = { 0x31400001, 0x1440, 0x4031, { 0x81, 0x31, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 } };
static HRESULT CALLBACK h31_sw_create_dev(IDirect3DDevice9Ex *d, HANDLE *h) { (void)d; *h = (HANDLE)0x101; return S_OK; }
static HRESULT CALLBACK h31_sw_destroy_dev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK h31_sw_get_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{
    (void)h; (void)d; (void)u;
    memset(c, 0, sizeof *c);
    c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER;
    c->OutputFormatCount = 1; c->InputFormatCount = 1; c->VideoProcessorCount = 1;
    c->MaxInputStreams = 128; c->MaxStreamStates = 128;
    return S_OK;
}
static HRESULT CALLBACK h31_sw_get_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK h31_sw_get_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof *c); c[0].VPGuid = H31_SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK h31_sw_get_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { (void)h; (void)g; (void)n; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK h31_sw_get_filter(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { (void)h; (void)f; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK h31_sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h; (void)g; *vp = (HANDLE)0x202; return S_OK; }
static HRESULT CALLBACK h31_sw_destroy_vp(HANDLE vp) { (void)vp; return S_OK; }
static HRESULT CALLBACK h31_sw_set_blt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d) { (void)vp; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK h31_sw_set_stream(HANDLE vp, UINT n, DXVAHD_STREAM_STATE s, UINT sz, const void *d) { (void)vp; (void)n; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK h31_sw_blt(HANDLE vp, IDirect3DSurface9 *out, UINT frame, UINT count, const DXVAHD_STREAM_DATA *s) { (void)vp; (void)out; (void)frame; (void)count; (void)s; return S_OK; }
static HRESULT CALLBACK h31_sw_plugin(UINT size, void *p)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = (DXVAHDSW_CALLBACKS *)p;
    memset(c, 0, sizeof *c);
    c->CreateDevice = h31_sw_create_dev;
    c->DestroyDevice = h31_sw_destroy_dev;
    c->GetVideoProcessorDeviceCaps = h31_sw_get_dev_caps;
    c->GetVideoProcessorOutputFormats = h31_sw_get_fmts;
    c->GetVideoProcessorInputFormats = h31_sw_get_fmts;
    c->GetVideoProcessorCaps = h31_sw_get_vp_caps;
    c->GetVideoProcessorCustomRates = h31_sw_get_rates;
    c->GetVideoProcessorFilterRange = h31_sw_get_filter;
    c->CreateVideoProcessor = h31_sw_create_vp;
    c->DestroyVideoProcessor = h31_sw_destroy_vp;
    c->SetVideoProcessBltState = h31_sw_set_blt;
    c->SetVideoProcessStreamState = h31_sw_set_stream;
    c->VideoProcessBltHD = h31_sw_blt;
    return S_OK;
}

static void test_dxva2_uncapped(void)
{
    HMODULE hdx = LoadLibraryA("dxva2.dll");
    CHECK(hdx != NULL, "LoadLibraryA(dxva2.dll)");
    if (!hdx) return;
    typedef HRESULT (WINAPI *pfn_Create)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(hdx, "DXVAHD_CreateDevice");
    CHECK(pCreate != NULL, "DXVAHD_CreateDevice export");
    if (!pCreate) return;

    g_d9_vt[0] = (void *)d9_qi; g_d9_vt[1] = (void *)d9_addref; g_d9_vt[2] = (void *)d9_release;
    MiniD3D9 dev = { g_d9_vt, 1 };
    DXVAHD_CONTENT_DESC desc = { DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480 };
    IDXVAHD_Device *hd = NULL;
    HRESULT hr = pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, h31_sw_plugin, &hd);
    CHECK(hr == S_OK && hd != NULL, "DXVAHD_CreateDevice(plugin 128) hr=%#lx", (unsigned long)hr);
    if (!hd) return;

    IDXVAHD_VideoProcessor *vp = NULL;
    hr = IDXVAHD_Device_CreateVideoProcessor(hd, &H31_SW_VP_GUID, &vp);
    CHECK(hr == S_OK && vp != NULL, "CreateVideoProcessor(plugin 128) hr=%#lx", (unsigned long)hr);
    if (vp) {
        /* Stream 80 (>= 64) must succeed, not fail E_INVALIDARG */
        DXVAHD_STREAM_STATE_ALPHA_DATA al = { TRUE, 0.75f }, al_out = { 0 };
        hr = IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 80, DXVAHD_STREAM_STATE_ALPHA, sizeof al, &al);
        CHECK(hr == S_OK, "H31-GFX-08 SetVideoProcessStreamState(stream=80) hr=%#lx", (unsigned long)hr);
        hr = IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 80, DXVAHD_STREAM_STATE_ALPHA, sizeof al_out, &al_out);
        CHECK(hr == S_OK && al_out.Enable == TRUE && al_out.Alpha == 0.75f,
              "H31-GFX-08 GetVideoProcessStreamState(stream=80) hr=%#lx alpha=%.2f", (unsigned long)hr, al_out.Alpha);
        /* Unwritten stream 100 within [0, 128) must still read default state cleanly */
        DXVAHD_STREAM_STATE_ALPHA_DATA def_out = { TRUE, 0.0f };
        hr = IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 100, DXVAHD_STREAM_STATE_ALPHA, sizeof def_out, &def_out);
        CHECK(hr == S_OK && def_out.Enable == FALSE && def_out.Alpha == 1.0f,
              "H31-GFX-08 GetVideoProcessStreamState(default stream=100) hr=%#lx", (unsigned long)hr);
        /* Out-of-range stream 128 must still be rejected */
        hr = IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 128, DXVAHD_STREAM_STATE_ALPHA, sizeof al, &al);
        CHECK(hr == E_INVALIDARG, "H31-GFX-08 SetVideoProcessStreamState(stream=128) hr=%#lx", (unsigned long)hr);
        IDXVAHD_VideoProcessor_Release(vp);
    }
    IDXVAHD_Device_Release(hd);
    CHECK(dev.refs == 1, "DXVAHD MiniD3D9 refcount balanced (%ld)", dev.refs);
}

/* ===================================================================== 7. D3DRMViewport::render_impl pin */
typedef struct DrmDdsd1 {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DWORD pf[8];
    DWORD caps[4];
    DWORD dwTextureStage;
} DrmDdsd1;

typedef struct MockDrmDD {
    void **vtbl;
    LONG refs;
} MockDrmDD;

typedef struct MockDrmSurf {
    void **vtbl;
    LONG refs;
    IUnknown *drop_vp_on_lock;
    IUnknown *drop_vp_on_unlock;
    int raise_on_lock;
    int lock_calls;
    int unlock_calls;
    int destroyed_during_cb;
    volatile LONG *vp_destroyed_ptr;
    DWORD pixels[16 * 16];
} MockDrmSurf;

static void *g_drm_dd_vt[24];
static void *g_drm_surf_vt[36];

static HRESULT WINAPI drm_dd_qi(MockDrmDD *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI drm_dd_addref(MockDrmDD *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI drm_dd_release(MockDrmDD *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI drm_dd_fail(void *o) { (void)o; return E_FAIL; }

static HRESULT WINAPI drm_surf_qi(MockDrmSurf *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI drm_surf_addref(MockDrmSurf *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI drm_surf_release(MockDrmSurf *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI drm_surf_get_attached(MockDrmSurf *o, void *caps, void **out)
{
    (void)o; (void)caps;
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI drm_surf_get_desc(MockDrmSurf *o, DrmDdsd1 *sd)
{
    (void)o;
    if (!sd) return E_INVALIDARG;
    sd->dwFlags = 1u | 2u | 4u | 0x1000u;
    sd->dwWidth = 16;
    sd->dwHeight = 16;
    sd->lPitch = 16 * 4;
    sd->pf[0] = 32;
    sd->pf[1] = 0x40u;
    sd->pf[3] = 32;
    sd->pf[4] = 0x00FF0000u;
    sd->pf[5] = 0x0000FF00u;
    sd->pf[6] = 0x000000FFu;
    sd->caps[0] = 0x00002000u /* DDSCAPS_3DDEVICE */;
    return S_OK;
}
static HRESULT WINAPI drm_surf_lock(MockDrmSurf *o, void *rect, DrmDdsd1 *sd, DWORD flags, HANDLE ev)
{
    (void)rect; (void)flags; (void)ev;
    o->lock_calls++;
    if (sd) {
        sd->dwWidth = 16;
        sd->dwHeight = 16;
        sd->lPitch = 16 * 4;
        sd->lpSurface = o->pixels;
        sd->pf[3] = 32;
        sd->pf[4] = 0x00FF0000u;
        sd->pf[5] = 0x0000FF00u;
        sd->pf[6] = 0x000000FFu;
    }
    if (o->drop_vp_on_lock) {
        IUnknown *vp = o->drop_vp_on_lock;
        o->drop_vp_on_lock = NULL;
        IUnknown_Release(vp);
        if (o->vp_destroyed_ptr && *o->vp_destroyed_ptr) o->destroyed_during_cb++;
    }
    if (o->raise_on_lock) {
        o->raise_on_lock = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI drm_surf_unlock(MockDrmSurf *o, void *ptr)
{
    (void)ptr;
    o->unlock_calls++;
    if (o->drop_vp_on_unlock) {
        IUnknown *vp = o->drop_vp_on_unlock;
        o->drop_vp_on_unlock = NULL;
        IUnknown_Release(vp);
        if (o->vp_destroyed_ptr && *o->vp_destroyed_ptr) o->destroyed_during_cb++;
    }
    return S_OK;
}

static void __cdecl drm_vp_on_destroy(void *obj, void *arg)
{
    (void)obj;
    InterlockedIncrement((volatile LONG *)arg);
}

typedef struct DrmRenderCtx {
    void *vp;
    void *scene;
} DrmRenderCtx;

static void drm_render_thunk(void *arg)
{
    DrmRenderCtx *c = (DrmRenderCtx *)arg;
    typedef HRESULT (WINAPI *pfn_Render)(void *, void *);
    ((pfn_Render)(*(void ***)c->vp)[13])(c->vp, c->scene);
}

static void test_d3drm_viewport(void)
{
    HMODULE hdrm = LoadLibraryA("d3drm.dll");
    CHECK(hdrm != NULL, "LoadLibraryA(d3drm.dll)");
    if (!hdrm) return;

    typedef HRESULT (WINAPI *pfn_D3DRMCreate)(void **);
    pfn_D3DRMCreate pCreate = (pfn_D3DRMCreate)(void *)GetProcAddress(hdrm, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    for (int i = 0; i < 24; i++) g_drm_dd_vt[i] = (void *)drm_dd_fail;
    g_drm_dd_vt[0] = (void *)drm_dd_qi;
    g_drm_dd_vt[1] = (void *)drm_dd_addref;
    g_drm_dd_vt[2] = (void *)drm_dd_release;

    for (int i = 0; i < 36; i++) g_drm_surf_vt[i] = (void *)drm_dd_fail;
    g_drm_surf_vt[0] = (void *)drm_surf_qi;
    g_drm_surf_vt[1] = (void *)drm_surf_addref;
    g_drm_surf_vt[2] = (void *)drm_surf_release;
    g_drm_surf_vt[12] = (void *)drm_surf_get_attached;
    g_drm_surf_vt[22] = (void *)drm_surf_get_desc;
    g_drm_surf_vt[25] = (void *)drm_surf_lock;
    g_drm_surf_vt[32] = (void *)drm_surf_unlock;

    MockDrmDD dd = { g_drm_dd_vt, 1 };
    MockDrmSurf surf;
    memset(&surf, 0, sizeof surf);
    surf.vtbl = g_drm_surf_vt;
    surf.refs = 1;

    void *rm = NULL;
    CHECK(pCreate(&rm) == 0 && rm != NULL, "Direct3DRMCreate");
    if (!rm) return;
    void **rmvt = *(void ***)rm;
    typedef HRESULT (WINAPI *pfn_CreateFrame)(void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_CreateDevSurf)(void *, GUID *, void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_CreateVP)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_AddDestroyCb)(void *, void (__cdecl *)(void *, void *), void *);
    typedef HRESULT (WINAPI *pfn_Clear)(void *);
    typedef HRESULT (WINAPI *pfn_Render)(void *, void *);

    void *dev = NULL, *scene = NULL, *cam = NULL;
    CHECK(((pfn_CreateDevSurf)rmvt[15])(rm, NULL, &dd, &surf, &dev) == 0 && dev != NULL, "D3DRM CreateDeviceFromSurface");
    CHECK(((pfn_CreateFrame)rmvt[4])(rm, NULL, &scene) == 0 && scene != NULL, "D3DRM CreateFrame(scene)");
    CHECK(((pfn_CreateFrame)rmvt[4])(rm, scene, &cam) == 0 && cam != NULL, "D3DRM CreateFrame(cam)");

    if (dev && scene && cam) {
        /* 7a. Reentrant Release() of viewport inside target surface Lock() during Render() */
        void *vp = NULL;
        CHECK(((pfn_CreateVP)rmvt[20])(rm, dev, cam, 0, 0, 16, 16, &vp) == 0 && vp != NULL, "D3DRM CreateViewport(lock)");
        if (vp) {
            void **vpvt = *(void ***)vp;
            volatile LONG destroyed = 0;
            CHECK(((pfn_AddDestroyCb)vpvt[4])(vp, drm_vp_on_destroy, (void *)&destroyed) == 0, "AddDestroyCallback(lock)");
            /* Clear once so zbuf_ is populated and swapped under st_.mu after Lock() */
            CHECK(((pfn_Clear)vpvt[12])(vp) == 0, "Viewport::Clear(lock)");
            surf.lock_calls = 0;
            surf.unlock_calls = 0;
            surf.destroyed_during_cb = 0;
            surf.vp_destroyed_ptr = &destroyed;
            surf.drop_vp_on_lock = (IUnknown *)vp;
            CHECK(((pfn_Render)vpvt[13])(vp, scene) == 0, "D3DRMViewport::Render reentrant Release in Lock");
            CHECK(surf.drop_vp_on_lock == NULL && surf.lock_calls == 1 && surf.unlock_calls == 1 &&
                  surf.destroyed_during_cb == 0 && destroyed == 1,
                  "D3DRMViewport pinned across Lock->Unlock then freed (locks=%d unlocks=%d early=%d dead=%ld)",
                  surf.lock_calls, surf.unlock_calls, surf.destroyed_during_cb, destroyed);
        }

        /* 7b. Reentrant Release() of viewport inside target surface Unlock() during Render() */
        vp = NULL;
        CHECK(((pfn_CreateVP)rmvt[20])(rm, dev, cam, 0, 0, 16, 16, &vp) == 0 && vp != NULL, "D3DRM CreateViewport(unlock)");
        if (vp) {
            void **vpvt = *(void ***)vp;
            volatile LONG destroyed = 0;
            CHECK(((pfn_AddDestroyCb)vpvt[4])(vp, drm_vp_on_destroy, (void *)&destroyed) == 0, "AddDestroyCallback(unlock)");
            CHECK(((pfn_Clear)vpvt[12])(vp) == 0, "Viewport::Clear(unlock)");
            surf.lock_calls = 0;
            surf.unlock_calls = 0;
            surf.destroyed_during_cb = 0;
            surf.vp_destroyed_ptr = &destroyed;
            surf.drop_vp_on_unlock = (IUnknown *)vp;
            CHECK(((pfn_Render)vpvt[13])(vp, scene) == 0, "D3DRMViewport::Render reentrant Release in Unlock");
            CHECK(surf.drop_vp_on_unlock == NULL && surf.lock_calls == 1 && surf.unlock_calls == 1 &&
                  surf.destroyed_during_cb == 0 && destroyed == 1,
                  "D3DRMViewport pinned across Unlock then freed (locks=%d unlocks=%d early=%d dead=%ld)",
                  surf.lock_calls, surf.unlock_calls, surf.destroyed_during_cb, destroyed);
        }

        /* 7c. SEH unwind inside Lock() after reentrant Release() frees viewport & held refs cleanly */
        vp = NULL;
        CHECK(((pfn_CreateVP)rmvt[20])(rm, dev, cam, 0, 0, 16, 16, &vp) == 0 && vp != NULL, "D3DRM CreateViewport(SEH)");
        if (vp) {
            void **vpvt = *(void ***)vp;
            volatile LONG destroyed = 0;
            CHECK(((pfn_AddDestroyCb)vpvt[4])(vp, drm_vp_on_destroy, (void *)&destroyed) == 0, "AddDestroyCallback(SEH)");
            surf.lock_calls = 0;
            surf.destroyed_during_cb = 0;
            surf.vp_destroyed_ptr = &destroyed;
            surf.drop_vp_on_lock = (IUnknown *)vp;
            surf.raise_on_lock = 1;
            DrmRenderCtx rctx = { vp, scene };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(drm_render_thunk, &rctx, &sn);
            CHECK(caught && sn.code == TEST_EXC_CODE && surf.destroyed_during_cb == 0 && destroyed == 1,
                  "D3DRMViewport::Render SEH unwind balanced (caught=%d code=%#lx early=%d dead=%ld)",
                  caught, (unsigned long)sn.code, surf.destroyed_during_cb, destroyed);
        }
    }

    if (cam) IUnknown_Release((IUnknown *)cam);
    if (scene) IUnknown_Release((IUnknown *)scene);
    if (dev) IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)rm);
    CHECK(dd.refs == 1 && surf.refs == 1, "D3DRM mock DD/Surface refcounts balanced (dd=%ld surf=%ld)", dd.refs, surf.refs);
}

int main(void)
{
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess_page && g_ro_page, "VirtualAlloc guard pages");
    if (!g_noaccess_page || !g_ro_page) return 1;

    test_d3d10();
    test_dwrite_fontset();
    test_d3dkmt_process_list();
    test_wic();
    test_d3dcompiler_trace();
    test_dxva2_uncapped();
    test_d3drm_viewport();

    if (g_fails) {
        printf("TEST_H31_D3D10_WIC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H31_D3D10_WIC_1440 OK\n");
    return 0;
}
