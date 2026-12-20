/*
 * Wave 1311 regression test: Win11 10.0.26100 d3d10:effect & d3d10_1 conformance parity.
 *
 * Covers (dual-arch headless with mock ID3D10Device1):
 *   1. D3D10CompileEffectFromMemory empty $Globals and empty cbuffer preservation,
 *      ExplicitBindPoint/Flags, array element PackedSize/UnpackedSize, RTV/DSV/Buffer/Sampler types
 *   2. Packed default value unpacking (arrays + row-major & col-major matrices)
 *   3. Scalar UINT::GetFloat signed conversion and scalar *Array ignoring Offset
 *   4. Canonical shared $Anonymous NULL shaders, minimal 88-byte ISGN pIAInputSignature,
 *      D3DERR_INVALIDCALL on NULL-shader signature desc, and Optimize() stripping
 *   5. Effect pool & child effect: NULL/0 -> E_INVALIDARG, Win11 QueryInterface quirks,
 *      local vs shared desc counts, $Anonymous unpooled
 *   6. Default SamplerState/BlendState/Pass values, StencilRef float-to-int, fx_4_0 vs fx_4_1
 *      BlendState dispatch (d3d10 E_FAIL vs d3d10_1 FL10.1/FL10.0)
 *   7. Dynamic pass/state assignments (aty 2/3/5/6), OOB index clamp -> 0, and FXLC VM opcodes
 */
#define COBJMACROS
#include <windows.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } \
} while (0)

/* ---- Minimal mock ID3D10Device1 / state / shader objects ---- */
typedef struct {
    ID3D10BufferVtbl *lpVtbl;
    LONG ref;
    UINT kind;
    D3D10_BLEND_DESC1 bd1;
} MockObj;

static ULONG WINAPI mo_addref(ID3D10Buffer *s) { return InterlockedIncrement(&((MockObj *)s)->ref); }
static ULONG WINAPI mo_release(ID3D10Buffer *s)
{
    LONG r = InterlockedDecrement(&((MockObj *)s)->ref);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI mo_qi(ID3D10Buffer *s, REFIID iid, void **out)
{
    (void)s; (void)iid;
    if (!out) return E_POINTER;
    *out = NULL;
    return E_NOINTERFACE;
}
static void WINAPI mo_getdesc(ID3D10Buffer *s, D3D10_BUFFER_DESC *d) { (void)s; memset(d, 0, sizeof(*d)); d->ByteWidth = 64; }
static ID3D10BufferVtbl g_mo_vtbl;

static MockObj *mk_obj(UINT kind)
{
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    o->lpVtbl = &g_mo_vtbl;
    o->ref = 1;
    o->kind = kind;
    return o;
}

typedef struct {
    ID3D10Device1Vtbl *lpVtbl;
    LONG ref;
    D3D10_FEATURE_LEVEL1 fl;
    int bs0_calls, bs1_calls, vs_calls, ps_calls, vs_cb_calls;
    ID3D10BlendState *bound_bs;
    float bound_bf[4];
    UINT bound_smask;
    ID3D10DepthStencilState *bound_ds;
    UINT bound_sref;
    ID3D10VertexShader *bound_vs;
    ID3D10PixelShader *bound_ps;
} MockDev;

static HRESULT WINAPI md_qi(ID3D10Device1 *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_ID3D10Device1) || IsEqualGUID(iid, &IID_ID3D10Device) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&((MockDev *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md_addref(ID3D10Device1 *s) { return InterlockedIncrement(&((MockDev *)s)->ref); }
static ULONG WINAPI md_release(ID3D10Device1 *s) { return InterlockedDecrement(&((MockDev *)s)->ref); }
static void WINAPI md_noop(void) {}
static void WINAPI md_om_set_bs(ID3D10Device1 *s, ID3D10BlendState *bs, const float bf[4], UINT sm)
{
    MockDev *m = (MockDev *)s;
    m->bound_bs = bs;
    if (bf) memcpy(m->bound_bf, bf, sizeof(m->bound_bf));
    m->bound_smask = sm;
}
static void WINAPI md_om_set_ds(ID3D10Device1 *s, ID3D10DepthStencilState *ds, UINT sr)
{
    MockDev *m = (MockDev *)s;
    m->bound_ds = ds;
    m->bound_sref = sr;
}
static void WINAPI md_vs_set(ID3D10Device1 *s, ID3D10VertexShader *vs) { ((MockDev *)s)->bound_vs = vs; }
static void WINAPI md_vs_set_cb(ID3D10Device1 *s, UINT start, UINT n, ID3D10Buffer *const *bufs)
{
    (void)start;
    if (n && bufs && bufs[0]) ((MockDev *)s)->vs_cb_calls++;
}
static void WINAPI md_ps_set(ID3D10Device1 *s, ID3D10PixelShader *ps) { ((MockDev *)s)->bound_ps = ps; }
static HRESULT WINAPI md_create_vs(ID3D10Device1 *s, const void *bc, SIZE_T sz, ID3D10VertexShader **out)
{
    (void)bc; (void)sz;
    ((MockDev *)s)->vs_calls++;
    *out = (ID3D10VertexShader *)mk_obj(1);
    return S_OK;
}
static HRESULT WINAPI md_create_ps(ID3D10Device1 *s, const void *bc, SIZE_T sz, ID3D10PixelShader **out)
{
    (void)bc; (void)sz;
    ((MockDev *)s)->ps_calls++;
    *out = (ID3D10PixelShader *)mk_obj(2);
    return S_OK;
}
static HRESULT WINAPI md_create_bs0(ID3D10Device1 *s, const D3D10_BLEND_DESC *d, ID3D10BlendState **out)
{
    MockObj *o = mk_obj(3);
    ((MockDev *)s)->bs0_calls++;
    o->bd1.AlphaToCoverageEnable = d->AlphaToCoverageEnable;
    for (int i = 0; i < 8; i++) {
        o->bd1.RenderTarget[i].BlendEnable = d->BlendEnable[i];
        o->bd1.RenderTarget[i].SrcBlend = d->SrcBlend;
        o->bd1.RenderTarget[i].DestBlend = d->DestBlend;
        o->bd1.RenderTarget[i].RenderTargetWriteMask = d->RenderTargetWriteMask[i];
    }
    *out = (ID3D10BlendState *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_bs1(ID3D10Device1 *s, const D3D10_BLEND_DESC1 *d, ID3D10BlendState1 **out)
{
    MockObj *o = mk_obj(4);
    ((MockDev *)s)->bs1_calls++;
    o->bd1 = *d;
    *out = (ID3D10BlendState1 *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_ds(ID3D10Device1 *s, const D3D10_DEPTH_STENCIL_DESC *d, ID3D10DepthStencilState **out)
{
    (void)s; (void)d;
    *out = (ID3D10DepthStencilState *)mk_obj(5);
    return S_OK;
}
static HRESULT WINAPI md_create_rs(ID3D10Device1 *s, const D3D10_RASTERIZER_DESC *d, ID3D10RasterizerState **out)
{
    (void)s; (void)d;
    *out = (ID3D10RasterizerState *)mk_obj(6);
    return S_OK;
}
static HRESULT WINAPI md_create_smp(ID3D10Device1 *s, const D3D10_SAMPLER_DESC *d, ID3D10SamplerState **out)
{
    (void)s; (void)d;
    *out = (ID3D10SamplerState *)mk_obj(7);
    return S_OK;
}
static HRESULT WINAPI md_create_buf(ID3D10Device1 *s, const D3D10_BUFFER_DESC *d, const D3D10_SUBRESOURCE_DATA *init, ID3D10Buffer **out)
{
    (void)s; (void)d; (void)init;
    *out = (ID3D10Buffer *)mk_obj(8);
    return S_OK;
}
static D3D10_FEATURE_LEVEL1 WINAPI md_get_fl(ID3D10Device1 *s) { return ((MockDev *)s)->fl; }

static ID3D10Device1Vtbl g_md_vtbl;
static void init_mock_dev(MockDev *m, D3D10_FEATURE_LEVEL1 fl)
{
    if (!g_mo_vtbl.AddRef) {
        void **p = (void **)&g_mo_vtbl;
        for (size_t i = 0; i < sizeof(g_mo_vtbl) / sizeof(void *); i++) p[i] = (void *)md_noop;
        g_mo_vtbl.QueryInterface = mo_qi;
        g_mo_vtbl.AddRef = mo_addref;
        g_mo_vtbl.Release = mo_release;
        g_mo_vtbl.GetDesc = mo_getdesc;
    }
    if (!g_md_vtbl.AddRef) {
        void **p = (void **)&g_md_vtbl;
        for (size_t i = 0; i < sizeof(g_md_vtbl) / sizeof(void *); i++) p[i] = (void *)md_noop;
        g_md_vtbl.QueryInterface = md_qi;
        g_md_vtbl.AddRef = md_addref;
        g_md_vtbl.Release = md_release;
        g_md_vtbl.OMSetBlendState = md_om_set_bs;
        g_md_vtbl.OMSetDepthStencilState = md_om_set_ds;
        g_md_vtbl.VSSetShader = md_vs_set;
        g_md_vtbl.VSSetConstantBuffers = md_vs_set_cb;
        g_md_vtbl.PSSetShader = md_ps_set;
        g_md_vtbl.CreateBuffer = md_create_buf;
        g_md_vtbl.CreateVertexShader = md_create_vs;
        g_md_vtbl.CreatePixelShader = md_create_ps;
        g_md_vtbl.CreateBlendState = md_create_bs0;
        g_md_vtbl.CreateBlendState1 = md_create_bs1;
        g_md_vtbl.CreateDepthStencilState = md_create_ds;
        g_md_vtbl.CreateRasterizerState = md_create_rs;
        g_md_vtbl.CreateSamplerState = md_create_smp;
        g_md_vtbl.GetFeatureLevel = md_get_fl;
    }
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_md_vtbl;
    m->ref = 1;
    m->fl = fl;
}

typedef HRESULT (WINAPI *pfn_CompileFx)(void *, SIZE_T, const char *, const D3D10_SHADER_MACRO *, ID3D10Include *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);
typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
typedef HRESULT (WINAPI *pfn_CreatePool)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool **);
typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const D3D10_SHADER_MACRO *, ID3D10Include *, const char *, const char *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);

/* ---- Synthetic FX10 / FXLC builder for deterministic VM & dynamic assignment tests ---- */
typedef struct { BYTE buf[4096]; UINT len; } Buf;
static void b_u32(Buf *b, UINT v) { memcpy(b->buf + b->len, &v, 4); b->len += 4; }
static void b_bytes(Buf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static UINT b_str(Buf *b, const char *s)
{
    UINT off = b->len;
    UINT n = (UINT)strlen(s) + 1;
    b_bytes(b, s, n);
    while (b->len & 3u) b->buf[b->len++] = 0;
    return off;
}
static void wrap_dxbc_1(Buf *out, const char tag[4], const void *payload, UINT psz)
{
    out->len = 0;
    b_bytes(out, "DXBC", 4);
    UINT z[4] = { 0, 0, 0, 0 };
    b_bytes(out, z, 16);
    b_u32(out, 1);
    b_u32(out, 36 + 8 + psz);
    b_u32(out, 1);
    b_u32(out, 36);
    b_bytes(out, tag, 4);
    b_u32(out, psz);
    b_bytes(out, payload, psz);
}

/* Build a minimal DXBC containing CTAB + CLI4 + FXLC for one expression on global "g" (float4) and "gi" (int4). */
static void build_fxlc_dxbc(Buf *out, const UINT *cli4, UINT cli4_n, const UINT *ins, UINT ins_dwords, UINT nins)
{
    Buf ctab = { {0}, 0 };
    b_u32(&ctab, 28); /* sz */
    b_u32(&ctab, 0);  /* creator */
    b_u32(&ctab, 0x46580400u);
    b_u32(&ctab, 2);  /* nconst: g @ c0, gi @ c1 */
    b_u32(&ctab, 28); /* const_off */
    b_u32(&ctab, 0);
    b_u32(&ctab, 0);
    UINT off_g = 28 + 40;
    UINT off_gi = off_g + 4;
    /* entry 0: g -> ridx 0, rcnt 1 */
    b_u32(&ctab, off_g); b_u32(&ctab, 0x00000002u); b_u32(&ctab, 0x00000001u); b_u32(&ctab, 0); b_u32(&ctab, 0);
    /* entry 1: gi -> ridx 1, rcnt 1 */
    b_u32(&ctab, off_gi); b_u32(&ctab, 0x00010002u); b_u32(&ctab, 0x00000001u); b_u32(&ctab, 0); b_u32(&ctab, 0);
    b_bytes(&ctab, "g\0\0\0", 4);
    b_bytes(&ctab, "gi\0\0", 4);

    Buf c4 = { {0}, 0 };
    b_u32(&c4, cli4_n);
    for (UINT i = 0; i < cli4_n; i++) b_u32(&c4, cli4[i]);

    Buf fx = { {0}, 0 };
    b_u32(&fx, nins);
    for (UINT i = 0; i < ins_dwords; i++) b_u32(&fx, ins[i]);
    b_u32(&fx, 0xf0f0f0f0u); b_u32(&fx, 0x0f0f0f0fu); b_u32(&fx, 0xffffu);

    UINT off0 = 32 + 12;
    UINT off1 = off0 + 8 + ctab.len;
    UINT off2 = off1 + 8 + c4.len;
    UINT total = off2 + 8 + fx.len;
    out->len = 0;
    b_bytes(out, "DXBC", 4);
    UINT z[4] = { 0, 0, 0, 0 };
    b_bytes(out, z, 16);
    b_u32(out, 1); b_u32(out, total); b_u32(out, 3);
    b_u32(out, off0); b_u32(out, off1); b_u32(out, off2);
    b_bytes(out, "CTAB", 4); b_u32(out, ctab.len); b_bytes(out, ctab.buf, ctab.len);
    b_bytes(out, "CLI4", 4); b_u32(out, c4.len);   b_bytes(out, c4.buf, c4.len);
    b_bytes(out, "FXLC", 4); b_u32(out, fx.len);   b_bytes(out, fx.buf, fx.len);
}

static void test_fx_4_1_and_fxlc(pfn_CreateFx create_fx0, pfn_CreateFx create_fx1)
{
    /* 1. Build a minimal fx_4_1 effect with 2 BlendStates:
     *    bs_diff: RT[0].SrcBlend=ZERO, RT[1..7].SrcBlend=ONE (fails on FL 10.0, valid on FL 10.1)
     *    bs_def:  default {} (ONE/ZERO across all RTs; valid on FL 10.0 and FL 10.1, fails on d3d10.dll!)
     */
    Buf u = { {0}, 0 }, s = { {0}, 0 };
    b_u32(&u, 0); /* reserve offset 0 */
    UINT tn = b_str(&u, "BlendState");
    UINT ty_bs = u.len;
    b_u32(&u, tn); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 2);
    UINT n_diff = b_str(&u, "bs_diff");
    UINT n_def  = b_str(&u, "bs_def");
    UINT c_zero = u.len; b_u32(&u, 1); b_u32(&u, 2); b_u32(&u, 1); /* ZERO */

    /* obj 0: bs_diff with srcblend[0] = zero */
    b_u32(&s, n_diff); b_u32(&s, ty_bs); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 1); /* 1 assignment */
    b_u32(&s, 0x26); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, c_zero);
    b_u32(&s, 0); /* 0 anns */
    /* obj 1: bs_def {} */
    b_u32(&s, n_def); b_u32(&s, ty_bs); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 0); /* 0 assignments */
    b_u32(&s, 0); /* 0 anns */

    Buf fx10 = { {0}, 0 };
    UINT hdr[19]; memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0xfeff1011u; /* fx_4_1 */
    hdr[3] = 2;           /* obj_count */
    hdr[8] = u.len;       /* unstruct_sz */
    b_bytes(&fx10, hdr, sizeof(hdr));
    b_bytes(&fx10, u.buf, u.len);
    b_bytes(&fx10, s.buf, s.len);
    Buf dxbc;
    wrap_dxbc_1(&dxbc, "FX10", fx10.buf, fx10.len);

    MockDev dev10, dev101;
    init_mock_dev(&dev10, D3D10_FEATURE_LEVEL_10_0);
    init_mock_dev(&dev101, D3D10_FEATURE_LEVEL_10_1);

    /* d3d10.dll rejects fx_4_1 BlendState with E_FAIL */
    ID3D10Effect *fx = NULL;
    HRESULT hr = create_fx0(dxbc.buf, dxbc.len, 0, (ID3D10Device *)&dev10, NULL, &fx);
    CHECK(hr == E_FAIL && fx == NULL, "d3d10 fx_4_1 BlendState hr=%#lx", (unsigned long)hr);

    /* d3d10_1.dll on FL 10.0 succeeds, skips bs_diff, keeps bs_def (ONE/ZERO) */
    hr = create_fx1(dxbc.buf, dxbc.len, 0, (ID3D10Device *)&dev10, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "d3d10_1 FL10.0 fx_4_1 hr=%#lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVariable *v0 = fx->lpVtbl->GetVariableByName(fx, "bs_diff");
        ID3D10EffectVariable *v1 = fx->lpVtbl->GetVariableByName(fx, "bs_def");
        CHECK(!v0->lpVtbl->IsValid(v0), "FL10.0 bs_diff must be skipped");
        CHECK(v1->lpVtbl->IsValid(v1), "FL10.0 bs_def must be valid");
        D3D10_BLEND_DESC bd;
        CHECK(v1->lpVtbl->AsBlend(v1)->lpVtbl->GetBackingStore(v1->lpVtbl->AsBlend(v1), 0, &bd) == S_OK, "bs_def backing store");
        CHECK(bd.SrcBlend == D3D10_BLEND_ONE && bd.DestBlend == D3D10_BLEND_ZERO,
              "fx_4_1 default blend Src=%u Dest=%u", bd.SrcBlend, bd.DestBlend);
        fx->lpVtbl->Release(fx);
    }

    /* d3d10_1.dll on FL 10.1 keeps both bs_diff & bs_def and uses CreateBlendState1 */
    fx = NULL;
    hr = create_fx1(dxbc.buf, dxbc.len, 0, (ID3D10Device *)&dev101, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "d3d10_1 FL10.1 fx_4_1 hr=%#lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVariable *v0 = fx->lpVtbl->GetVariableByName(fx, "bs_diff");
        CHECK(v0->lpVtbl->IsValid(v0), "FL10.1 bs_diff must be valid");
        ID3D10BlendState *bs = NULL;
        CHECK(v0->lpVtbl->AsBlend(v0)->lpVtbl->GetBlendState(v0->lpVtbl->AsBlend(v0), 0, &bs) == S_OK && bs, "GetBlendState1");
        CHECK(dev101.bs1_calls == 1 && dev101.bs0_calls == 0, "fx_4_1 used CreateBlendState1 (%d/%d)", dev101.bs1_calls, dev101.bs0_calls);
        if (bs) bs->lpVtbl->Release(bs);
        fx->lpVtbl->Release(fx);
    }

    /* 2. Build fx_4_0 effect testing:
     *    - Mutable DepthStencilState { StencilEnable = g.x; } (FXLC ftob 0x137 -> 0xffffffff / 0)
     *    - BlendState bs_arr[2] indexed dynamically by FXLC ftoi(g.w) (aty 5, OOB clamps to 0)
     *    - Pass p0: BlendFactor = ceil(g) (FXLC 0x13a lane-0 broadcast!), StencilRef = gi.x (aty 2), SampleMask = gi[1] (aty 3, dword_off=1)
     *    - Pass p1: BlendFactor = dot(g, float4(1,2,3,4)) via FXLC 0x500 + mov
     */
    u.len = 0; s.len = 0; b_u32(&u, 0);
    UINT n_glob = b_str(&u, "$Globals");
    UINT n_f4   = b_str(&u, "float4");
    UINT n_i4   = b_str(&u, "int4");
    UINT n_ds   = b_str(&u, "DepthStencilState");
    UINT n_bs   = b_str(&u, "BlendState");
    UINT n_g    = b_str(&u, "g");
    UINT n_gi   = b_str(&u, "gi");
    UINT n_dsv  = b_str(&u, "ds_dyn");
    UINT n_bsa  = b_str(&u, "bs_arr");
    UINT n_t    = b_str(&u, "tech");
    UINT n_p0   = b_str(&u, "p0");
    UINT n_p1   = b_str(&u, "p1");

    UINT ty_f4 = u.len;
    b_u32(&u, n_f4); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 16); b_u32(&u, 16); b_u32(&u, 16);
    b_u32(&u, 2u | (1u << 3) | (1u << 8) | (4u << 11)); /* vector float 1x4 */
    UINT ty_i4 = u.len;
    b_u32(&u, n_i4); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 16); b_u32(&u, 16); b_u32(&u, 16);
    b_u32(&u, 2u | (2u << 3) | (1u << 8) | (4u << 11)); /* vector int 1x4 */
    UINT ty_ds = u.len;
    b_u32(&u, n_ds); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 3);
    UINT ty_bs2 = u.len;
    b_u32(&u, n_bs); b_u32(&u, 2); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 2);

    /* FXLC blobs in unstruct: */
    /* A: ftob c[0] -> o[0] */
    UINT ins_ftob[] = { 0x13700001u, 1, 0, 2, 0, 0, 4, 0 };
    Buf b_ftob; build_fxlc_dxbc(&b_ftob, NULL, 0, ins_ftob, 8, 1);
    UINT off_ftob = u.len; b_u32(&u, b_ftob.len); b_bytes(&u, b_ftob.buf, b_ftob.len);

    /* B: ftoi c[3] -> o[0] (for bs_arr[g.w]) */
    UINT ins_idx[] = { 0x13300001u, 1, 0, 2, 3, 0, 4, 0 };
    Buf b_idx; build_fxlc_dxbc(&b_idx, NULL, 0, ins_idx, 8, 1);
    UINT off_idx_blob = u.len; b_u32(&u, b_idx.len); b_bytes(&u, b_idx.buf, b_idx.len);
    UINT off_idx_pair = u.len; b_u32(&u, n_bsa); b_u32(&u, off_idx_blob);

    /* C: ceil comp=4 c[0] -> o[0] (Win11 lane-0 broadcast!) */
    UINT ins_ceil[] = { 0x13a00004u, 1, 0, 2, 0, 0, 4, 0 };
    Buf b_ceil; build_fxlc_dxbc(&b_ceil, NULL, 0, ins_ceil, 8, 1);
    UINT off_ceil = u.len; b_u32(&u, b_ceil.len); b_bytes(&u, b_ceil.buf, b_ceil.len);

    /* D: dot4(c[0..3], l[0..3]) -> r[0], mov r[0] -> o[0..3] */
    float w_f[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    UINT w_u[4]; memcpy(w_u, w_f, sizeof(w_u));
    UINT ins_dot[] = {
        0x50000004u, 2, 0, 2, 0, 0, 1, 0, 0, 7, 0,
        0x10000001u, 1, 0, 7, 0, 0, 4, 0,
        0x10000001u, 1, 0, 7, 0, 0, 4, 1,
        0x10000001u, 1, 0, 7, 0, 0, 4, 2,
        0x10000001u, 1, 0, 7, 0, 0, 4, 3,
    };
    Buf b_dot; build_fxlc_dxbc(&b_dot, w_u, 4, ins_dot, (UINT)(sizeof(ins_dot) / 4), 5);
    UINT off_dot = u.len; b_u32(&u, b_dot.len); b_bytes(&u, b_dot.buf, b_dot.len);

    /* Var elem pair for gi[1]: { n_gi, dword_off=1 } */
    UINT off_gi_elem = u.len; b_u32(&u, n_gi); b_u32(&u, 1);
    UINT c_src_inv = u.len; b_u32(&u, 1); b_u32(&u, 2); b_u32(&u, 4); /* INV_SRC_COLOR */
    UINT c_src_col = u.len; b_u32(&u, 1); b_u32(&u, 2); b_u32(&u, 3); /* SRC_COLOR */

    /* Structured section: 1 cbuffer ($Globals: g @ 0, gi @ 16), 2 objects (ds_dyn, bs_arr[2]), 1 tech (p0, p1) */
    b_u32(&s, n_glob); b_u32(&s, 32); b_u32(&s, 0); b_u32(&s, 2); b_u32(&s, 0xffffffffu); b_u32(&s, 0);
    b_u32(&s, n_g);  b_u32(&s, ty_f4); b_u32(&s, 0); b_u32(&s, 0);  b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);
    b_u32(&s, n_gi); b_u32(&s, ty_i4); b_u32(&s, 0); b_u32(&s, 16); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);
    /* obj 0: ds_dyn */
    b_u32(&s, n_dsv); b_u32(&s, ty_ds); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 1); b_u32(&s, 0x19); b_u32(&s, 0); b_u32(&s, 6); b_u32(&s, off_ftob);
    b_u32(&s, 0);
    /* obj 1: bs_arr[2] */
    b_u32(&s, n_bsa); b_u32(&s, ty_bs2); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
    b_u32(&s, 1); b_u32(&s, 0x26); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, c_src_inv);
    b_u32(&s, 1); b_u32(&s, 0x26); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, c_src_col);
    b_u32(&s, 0);
    /* tech: 2 passes */
    b_u32(&s, n_t); b_u32(&s, 2); b_u32(&s, 0);
    /* p0: 4 assigns (blend=bs_arr[g.w], bf=ceil(g), sref=gi, smask=gi[1]) */
    b_u32(&s, n_p0); b_u32(&s, 4); b_u32(&s, 0);
    b_u32(&s, 2);  b_u32(&s, 0); b_u32(&s, 5); b_u32(&s, off_idx_pair);
    b_u32(&s, 10); b_u32(&s, 0); b_u32(&s, 6); b_u32(&s, off_ceil);
    b_u32(&s, 9);  b_u32(&s, 0); b_u32(&s, 2); b_u32(&s, n_gi);
    b_u32(&s, 11); b_u32(&s, 0); b_u32(&s, 3); b_u32(&s, off_gi_elem);
    /* p1: 1 assign (bf=dot4(g, {1,2,3,4})) */
    b_u32(&s, n_p1); b_u32(&s, 1); b_u32(&s, 0);
    b_u32(&s, 10); b_u32(&s, 0); b_u32(&s, 6); b_u32(&s, off_dot);

    fx10.len = 0; memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0xfeff1001u; hdr[1] = 1; hdr[2] = 2; hdr[3] = 2; hdr[7] = 1; hdr[8] = u.len;
    b_bytes(&fx10, hdr, sizeof(hdr));
    b_bytes(&fx10, u.buf, u.len);
    b_bytes(&fx10, s.buf, s.len);
    wrap_dxbc_1(&dxbc, "FX10", fx10.buf, fx10.len);

    init_mock_dev(&dev10, D3D10_FEATURE_LEVEL_10_0);
    fx = NULL;
    hr = create_fx0(dxbc.buf, dxbc.len, 0, (ID3D10Device *)&dev10, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "synthetic FXLC fx_4_0 hr=%#lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVectorVariable *vg  = fx->lpVtbl->GetVariableByName(fx, "g")->lpVtbl->AsVector(fx->lpVtbl->GetVariableByName(fx, "g"));
        ID3D10EffectVectorVariable *vgi = fx->lpVtbl->GetVariableByName(fx, "gi")->lpVtbl->AsVector(fx->lpVtbl->GetVariableByName(fx, "gi"));
        ID3D10EffectDepthStencilVariable *vds = fx->lpVtbl->GetVariableByName(fx, "ds_dyn")->lpVtbl->AsDepthStencil(fx->lpVtbl->GetVariableByName(fx, "ds_dyn"));
        ID3D10EffectTechnique *t = fx->lpVtbl->GetTechniqueByName(fx, "tech");
        ID3D10EffectPass *p0 = t->lpVtbl->GetPassByName(t, "p0");
        ID3D10EffectPass *p1 = t->lpVtbl->GetPassByName(t, "p1");

        /* Mutable DS StencilEnable via ftob: 1.0 -> 0xffffffff, 0.0 -> 0, NAN -> 0xffffffff */
        float fv[4] = { 1.2f, -2.3f, 3.5f, 1.0f };
        int iv[4] = { 7, 0x55aa, 0, 0 };
        D3D10_DEPTH_STENCIL_DESC dsd;
        vg->lpVtbl->SetFloatVector(vg, fv);
        vgi->lpVtbl->SetIntVector(vgi, iv);
        vds->lpVtbl->GetBackingStore(vds, 0, &dsd);
        CHECK((UINT)dsd.StencilEnable == 0xffffffffu, "ftob(1.2) StencilEnable=%#x", dsd.StencilEnable);
        fv[0] = 0.0f; vg->lpVtbl->SetFloatVector(vg, fv);
        vds->lpVtbl->GetBackingStore(vds, 0, &dsd);
        CHECK(dsd.StencilEnable == 0, "ftob(0.0) StencilEnable=%#x", dsd.StencilEnable);
        fv[0] = NAN; vg->lpVtbl->SetFloatVector(vg, fv);
        vds->lpVtbl->GetBackingStore(vds, 0, &dsd);
        CHECK((UINT)dsd.StencilEnable == 0xffffffffu, "ftob(NAN) StencilEnable=%#x", dsd.StencilEnable);

        /* Pass p0: ceil(1.2) -> {2,2,2,2}, sref=7, smask=0x55aa, bs_arr[1] (SRC_COLOR) + D3D10.0 CreateBlendState */
        fv[0] = 1.2f; vg->lpVtbl->SetFloatVector(vg, fv);
        D3D10_PASS_DESC pd;
        CHECK(p0->lpVtbl->GetDesc(p0, &pd) == S_OK, "p0 GetDesc");
        CHECK(pd.StencilRef == 7 && pd.SampleMask == 0x55aa, "dyn sref=%u smask=%#x", pd.StencilRef, pd.SampleMask);
        CHECK(pd.BlendFactor[0] == 2.0f && pd.BlendFactor[1] == 2.0f && pd.BlendFactor[2] == 2.0f && pd.BlendFactor[3] == 2.0f,
              "ceil lane-0 broadcast %.1f %.1f %.1f %.1f", pd.BlendFactor[0], pd.BlendFactor[1], pd.BlendFactor[2], pd.BlendFactor[3]);
        CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK, "p0 Apply");
        CHECK(dev10.bs0_calls == 1 && dev10.bs1_calls == 0, "fx_4_0 uses CreateBlendState (%d/%d)", dev10.bs0_calls, dev10.bs1_calls);
        CHECK(dev10.bound_bs && ((MockObj *)dev10.bound_bs)->bd1.RenderTarget[0].SrcBlend == D3D10_BLEND_SRC_COLOR,
              "bs_arr[1] SrcBlend=%u", dev10.bound_bs ? ((MockObj *)dev10.bound_bs)->bd1.RenderTarget[0].SrcBlend : 0u);
        CHECK(dev10.bound_sref == 7 && dev10.bound_smask == 0x55aa, "Apply sref=%u smask=%#x", dev10.bound_sref, dev10.bound_smask);

        /* OOB index g.w = -5 -> clamps to bs_arr[0] (INV_SRC_COLOR) */
        fv[3] = -5.0f; vg->lpVtbl->SetFloatVector(vg, fv);
        CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK, "p0 Apply OOB");
        CHECK(dev10.bound_bs && ((MockObj *)dev10.bound_bs)->bd1.RenderTarget[0].SrcBlend == D3D10_BLEND_INV_SRC_COLOR,
              "bs_arr[-5->0] SrcBlend=%u", dev10.bound_bs ? ((MockObj *)dev10.bound_bs)->bd1.RenderTarget[0].SrcBlend : 0u);

        /* Pass p1: dot4({1,2,3,4}, {1,2,3,4}) = 30.0f */
        fv[0] = 1.0f; fv[1] = 2.0f; fv[2] = 3.0f; fv[3] = 4.0f;
        vg->lpVtbl->SetFloatVector(vg, fv);
        CHECK(p1->lpVtbl->Apply(p1, 0) == S_OK, "p1 Apply");
        CHECK(dev10.bound_bf[0] == 30.0f && dev10.bound_bf[3] == 30.0f, "dot4=%.1f", dev10.bound_bf[0]);

        /* Review #8: idx = 0xffffffffu must not wrap on i386 when state_base > 0 */
        ID3D10EffectBlendVariable *vbs = fx->lpVtbl->GetVariableByName(fx, "bs_arr")->lpVtbl->AsBlend(fx->lpVtbl->GetVariableByName(fx, "bs_arr"));
        ID3D10EffectVariable *vbs1 = fx->lpVtbl->GetVariableByName(fx, "bs_arr")->lpVtbl->GetElement(fx->lpVtbl->GetVariableByName(fx, "bs_arr"), 1);
        D3D10_BLEND_DESC bd_bad;
        ID3D10BlendState *bs_bad = (ID3D10BlendState *)(uintptr_t)0xdead;
        CHECK(vbs1->lpVtbl->AsBlend(vbs1)->lpVtbl->GetBackingStore(vbs1->lpVtbl->AsBlend(vbs1), 0xffffffffu, &bd_bad) == E_INVALIDARG,
              "GetBackingStore(0xffffffffu) must fail (no i386 wrap)");
        CHECK(vbs->lpVtbl->GetBlendState(vbs, 0xffffffffu, &bs_bad) == E_INVALIDARG && bs_bad == NULL,
              "GetBlendState(0xffffffffu) must fail");

        fx->lpVtbl->Release(fx);
    }

    /* Review #6: child effect dynamic state assignment referencing shared pool variable (aty == 2) */
    HMODULE h10 = GetModuleHandleA("d3d10.dll");
    pfn_CreatePool create_pool = (pfn_CreatePool)(void *)GetProcAddress(h10, "D3D10CreateEffectPoolFromMemory");
    if (create_pool) {
        /* Pool effect with shared int s_flag in $Globals */
        u.len = 0; s.len = 0; b_u32(&u, 0);
        UINT p_glob = b_str(&u, "$Globals");
        UINT p_int  = b_str(&u, "int");
        UINT p_flag = b_str(&u, "s_flag");
        UINT p_ty_i = u.len;
        b_u32(&u, p_int); b_u32(&u, 1); b_u32(&u, 0); b_u32(&u, 4); b_u32(&u, 16); b_u32(&u, 4);
        b_u32(&u, 1u | (2u << 3) | (1u << 8) | (1u << 11));
        b_u32(&s, p_glob); b_u32(&s, 16); b_u32(&s, 0); b_u32(&s, 1); b_u32(&s, 0xffffffffu); b_u32(&s, 0);
        b_u32(&s, p_flag); b_u32(&s, p_ty_i); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0); b_u32(&s, 0);
        fx10.len = 0; memset(hdr, 0, sizeof(hdr));
        hdr[0] = 0xfeff1001u; hdr[1] = 1; hdr[2] = 1; hdr[8] = u.len;
        b_bytes(&fx10, hdr, sizeof(hdr)); b_bytes(&fx10, u.buf, u.len); b_bytes(&fx10, s.buf, s.len);
        Buf pdxbc; wrap_dxbc_1(&pdxbc, "FX10", fx10.buf, fx10.len);

        /* Child effect with DepthStencilState ds_child { StencilEnable = s_flag; } (aty == 2) */
        u.len = 0; s.len = 0; b_u32(&u, 0);
        UINT c_dsn = b_str(&u, "DepthStencilState");
        UINT c_ty_ds = u.len;
        b_u32(&u, c_dsn); b_u32(&u, 2); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 0); b_u32(&u, 3);
        UINT c_var = b_str(&u, "ds_child");
        UINT c_ref = b_str(&u, "s_flag");
        b_u32(&s, c_var); b_u32(&s, c_ty_ds); b_u32(&s, 0); b_u32(&s, 0xffffffffu);
        b_u32(&s, 1); b_u32(&s, 0x19); b_u32(&s, 0); b_u32(&s, 2); b_u32(&s, c_ref);
        b_u32(&s, 0);
        fx10.len = 0; memset(hdr, 0, sizeof(hdr));
        hdr[0] = 0xfeff1001u; hdr[3] = 1; hdr[8] = u.len;
        b_bytes(&fx10, hdr, sizeof(hdr)); b_bytes(&fx10, u.buf, u.len); b_bytes(&fx10, s.buf, s.len);
        Buf cdxbc; wrap_dxbc_1(&cdxbc, "FX10", fx10.buf, fx10.len);

        ID3D10EffectPool *ep = NULL;
        ID3D10Effect *cfx = NULL;
        CHECK(create_pool(pdxbc.buf, pdxbc.len, 0, (ID3D10Device *)&dev10, &ep) == S_OK && ep, "child-dyn pool");
        if (ep) {
            CHECK(create_fx0(cdxbc.buf, cdxbc.len, D3D10_EFFECT_COMPILE_CHILD_EFFECT, (ID3D10Device *)&dev10, ep, &cfx) == S_OK && cfx, "child-dyn effect");
            if (cfx) {
                ID3D10Effect *pfx = ep->lpVtbl->AsEffect(ep);
                ID3D10EffectVariable *vsf = pfx->lpVtbl->GetVariableByName(pfx, "s_flag");
                ID3D10EffectDepthStencilVariable *vds = cfx->lpVtbl->GetVariableByName(cfx, "ds_child")->lpVtbl->AsDepthStencil(cfx->lpVtbl->GetVariableByName(cfx, "ds_child"));
                D3D10_DEPTH_STENCIL_DESC dsd;
                vsf->lpVtbl->AsScalar(vsf)->lpVtbl->SetInt(vsf->lpVtbl->AsScalar(vsf), 1);
                CHECK(vds->lpVtbl->GetBackingStore(vds, 0, &dsd) == S_OK && dsd.StencilEnable == 1,
                      "child ds_child refs pool s_flag=1 (got %u)", dsd.StencilEnable);
                vsf->lpVtbl->AsScalar(vsf)->lpVtbl->SetInt(vsf->lpVtbl->AsScalar(vsf), 0);
                CHECK(vds->lpVtbl->GetBackingStore(vds, 0, &dsd) == S_OK && dsd.StencilEnable == 0,
                      "child ds_child refs pool s_flag=0 (got %u)", dsd.StencilEnable);
                cfx->lpVtbl->Release(cfx);
            }
            ep->lpVtbl->Release(ep);
        }
    }
}

int main(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    HMODULE h101 = LoadLibraryA("d3d10_1.dll");
    CHECK(h10 && h101, "LoadLibrary d3d10/d3d10_1");
    if (!h10 || !h101) return 1;

    pfn_CompileFx compile_fx = (pfn_CompileFx)(void *)GetProcAddress(h10, "D3D10CompileEffectFromMemory");
    pfn_CreateFx  create_fx0 = (pfn_CreateFx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    pfn_CreateFx  create_fx1 = (pfn_CreateFx)(void *)GetProcAddress(h101, "D3D10CreateEffectFromMemory");
    pfn_CreatePool create_pool = (pfn_CreatePool)(void *)GetProcAddress(h10, "D3D10CreateEffectPoolFromMemory");
    CHECK(compile_fx && create_fx0 && create_fx1 && create_pool, "d3d10 effect exports");

    /* Pool arg precedence: NULL/0 -> E_INVALIDARG before NULL dev check */
    ID3D10EffectPool *pool = (ID3D10EffectPool *)(uintptr_t)0xdead;
    HRESULT hr = create_pool(NULL, 0, 0, NULL, &pool);
    CHECK(hr == E_INVALIDARG && pool == NULL, "Pool(NULL,0) hr=%#lx", (unsigned long)hr);

    /* Test fx_4_1 & FXLC VM (always runs without vkd3d) */
    test_fx_4_1_and_fxlc(create_fx0, create_fx1);

    /* Compiled fx_4_0 tests (uses vkd3d-shader via D3D10CompileEffectFromMemory) */
    static const char hlsl[] =
        "cbuffer cb_empty {}\n"
        "cbuffer cb_vals : register(b2) {\n"
        "    uint u1 = 0xffffffff;\n"
        "    float arr[3] = { 1.0, 2.0, 3.0 };\n"
        "    row_major float2x3 rm = { 1, 2, 3, 4, 5, 6 };\n"
        "    column_major float2x3 cm = { 10, 20, 30, 40, 50, 60 };\n"
        "};\n"
        "SamplerState s_def {};\n"
        "BlendState b_def {};\n"
        "float4 vs_main(float4 p : POSITION) : SV_POSITION { return p + arr[0]; }\n"
        "technique10 t0 < string a = \"ok\"; > {\n"
        "    pass p0 < string pa = \"x\"; > {\n"
        "        SetVertexShader(CompileShader(vs_4_0, vs_main()));\n"
        "        SetPixelShader(NULL);\n"
        "        SetDepthStencilState(NULL, 3.0f);\n"
        "    }\n"
        "    pass p1 {\n"
        "        SetVertexShader(NULL);\n"
        "        SetPixelShader(NULL);\n"
        "    }\n"
        "}\n";

    ID3D10Blob *blob = NULL, *err = NULL;
    hr = compile_fx((void *)hlsl, sizeof(hlsl) - 1, "w1311.fx", NULL, NULL, 0, 0, &blob, &err);
    if (err) err->lpVtbl->Release(err);
    if (SUCCEEDED(hr) && blob) {
        MockDev dev;
        init_mock_dev(&dev, D3D10_FEATURE_LEVEL_10_0);

        /* Pool & child effect + QueryInterface parity */
        ID3D10EffectPool *ep = NULL;
        hr = create_pool(blob->lpVtbl->GetBufferPointer(blob), blob->lpVtbl->GetBufferSize(blob), 0, (ID3D10Device *)&dev, &ep);
        CHECK(hr == S_OK && ep != NULL, "CreateEffectPool hr=%#lx", (unsigned long)hr);
        if (ep) {
            ID3D10Effect *pfx = ep->lpVtbl->AsEffect(ep);
            IUnknown *unk = NULL;
            CHECK(pfx->lpVtbl->QueryInterface(pfx, &IID_IUnknown, (void **)&unk) == E_NOINTERFACE, "Pool QI IUnknown");
            CHECK(pfx->lpVtbl->QueryInterface(pfx, &IID_ID3D10Effect, (void **)&unk) == E_NOINTERFACE, "Pool QI Effect");
            CHECK(pfx->lpVtbl->QueryInterface(pfx, &IID_ID3D10EffectPool, (void **)&unk) == S_OK && unk == (IUnknown *)ep, "Pool QI Pool");
            if (unk) unk->lpVtbl->Release(unk);

            /* $Anonymous inline shader must NOT have POOLED flag */
            ID3D10EffectPass *pp0 = pfx->lpVtbl->GetTechniqueByIndex(pfx, 0)->lpVtbl->GetPassByIndex(pfx->lpVtbl->GetTechniqueByIndex(pfx, 0), 0);
            D3D10_PASS_SHADER_DESC psd;
            D3D10_EFFECT_VARIABLE_DESC vd;
            CHECK(pp0->lpVtbl->GetVertexShaderDesc(pp0, &psd) == S_OK, "pool GetVertexShaderDesc");
            CHECK(psd.pShaderVariable->lpVtbl->GetDesc(psd.pShaderVariable, &vd) == S_OK && vd.Flags == 0,
                  "pool $Anonymous Flags=%#x", vd.Flags);

            /* Child effect counts exclude shared pool entries */
            static const char child_hlsl[] = "cbuffer c_local { float lf; }; technique10 ct { pass cp {} }\n";
            ID3D10Blob *cblob = NULL;
            if (SUCCEEDED(compile_fx((void *)child_hlsl, sizeof(child_hlsl) - 1, "c.fx", NULL, NULL, 0, D3D10_EFFECT_COMPILE_CHILD_EFFECT, &cblob, NULL)) && cblob) {
                ID3D10Effect *cfx = NULL;
                hr = create_fx0(cblob->lpVtbl->GetBufferPointer(cblob), cblob->lpVtbl->GetBufferSize(cblob),
                                D3D10_EFFECT_COMPILE_CHILD_EFFECT, (ID3D10Device *)&dev, ep, &cfx);
                CHECK(hr == S_OK && cfx != NULL, "child effect hr=%#lx", (unsigned long)hr);
                if (cfx) {
                    D3D10_EFFECT_DESC ed;
                    cfx->lpVtbl->GetDesc(cfx, &ed);
                    CHECK(ed.IsChildEffect && ed.ConstantBuffers == 1 && ed.SharedConstantBuffers == 3,
                          "child cb=%u shared=%u", ed.ConstantBuffers, ed.SharedConstantBuffers);
                    CHECK(ed.GlobalVariables == 1 && ed.SharedGlobalVariables >= 4,
                          "child gv=%u shared=%u", ed.GlobalVariables, ed.SharedGlobalVariables);
                    cfx->lpVtbl->Release(cfx);
                }
                cblob->lpVtbl->Release(cblob);
            }
            ep->lpVtbl->Release(ep);
        }

        /* Standalone effect checks */
        ID3D10Effect *fx = NULL;
        hr = create_fx0(blob->lpVtbl->GetBufferPointer(blob), blob->lpVtbl->GetBufferSize(blob), 0, (ID3D10Device *)&dev, NULL, &fx);
        CHECK(hr == S_OK && fx != NULL, "CreateEffect hr=%#lx", (unsigned long)hr);
        if (fx) {
            /* Regular effect Win11 QI quirks */
            IUnknown *unk = NULL;
            CHECK(fx->lpVtbl->QueryInterface(fx, &IID_IUnknown, (void **)&unk) == E_NOINTERFACE, "Effect QI IUnknown");
            CHECK(fx->lpVtbl->QueryInterface(fx, &IID_ID3D10Effect, (void **)&unk) == E_NOINTERFACE, "Effect QI Effect");
            CHECK(fx->lpVtbl->QueryInterface(fx, &IID_ID3D10EffectPool, (void **)&unk) == S_OK && unk == (IUnknown *)fx, "Effect QI Pool");
            if (unk) unk->lpVtbl->Release(unk);

            /* $Globals + cb_empty + cb_vals preserved in order */
            D3D10_EFFECT_DESC ed;
            fx->lpVtbl->GetDesc(fx, &ed);
            CHECK(ed.ConstantBuffers == 3, "ConstantBuffers=%u (expected 3: $Globals, cb_empty, cb_vals)", ed.ConstantBuffers);
            D3D10_EFFECT_VARIABLE_DESC vd;
            fx->lpVtbl->GetConstantBufferByIndex(fx, 0)->lpVtbl->GetDesc(fx->lpVtbl->GetConstantBufferByIndex(fx, 0), &vd);
            CHECK(strcmp(vd.Name, "$Globals") == 0 && vd.ExplicitBindPoint == 0 && vd.Flags == 0,
                  "cb0=%s bp=%u fl=%#x", vd.Name, vd.ExplicitBindPoint, vd.Flags);
            fx->lpVtbl->GetConstantBufferByIndex(fx, 1)->lpVtbl->GetDesc(fx->lpVtbl->GetConstantBufferByIndex(fx, 1), &vd);
            CHECK(strcmp(vd.Name, "cb_empty") == 0, "cb1=%s", vd.Name);
            fx->lpVtbl->GetConstantBufferByIndex(fx, 2)->lpVtbl->GetDesc(fx->lpVtbl->GetConstantBufferByIndex(fx, 2), &vd);
            CHECK(strcmp(vd.Name, "cb_vals") == 0 && vd.ExplicitBindPoint == 2 && vd.Flags == 4,
                  "cb2=%s bp=%u fl=%#x", vd.Name, vd.ExplicitBindPoint, vd.Flags);

            /* Scalar UINT GetFloat -> -1.0f & Scalar GetFloatArray ignores Offset */
            ID3D10EffectVariable *vu = fx->lpVtbl->GetVariableByName(fx, "u1");
            float uf = 0.0f;
            CHECK(vu->lpVtbl->AsScalar(vu)->lpVtbl->GetFloat(vu->lpVtbl->AsScalar(vu), &uf) == S_OK && uf == -1.0f,
                  "UINT 0xffffffff GetFloat=%.2f", uf);
            ID3D10EffectVariable *va = fx->lpVtbl->GetVariableByName(fx, "arr");
            D3D10_EFFECT_TYPE_DESC td;
            va->lpVtbl->GetElement(va, 0)->lpVtbl->GetType(va->lpVtbl->GetElement(va, 0))->lpVtbl->GetDesc(
                va->lpVtbl->GetElement(va, 0)->lpVtbl->GetType(va->lpVtbl->GetElement(va, 0)), &td);
            CHECK(td.PackedSize == 4 && td.UnpackedSize == 4, "arr[0] Packed=%u Unpacked=%u", td.PackedSize, td.UnpackedSize);
            float aout[3] = { 0 };
            CHECK(va->lpVtbl->AsScalar(va)->lpVtbl->GetFloatArray(va->lpVtbl->AsScalar(va), aout, 99, 3) == S_OK, "Scalar GetFloatArray(off=99)");
            CHECK(aout[0] == 1.0f && aout[1] == 2.0f && aout[2] == 3.0f, "arr unpacked=%.1f %.1f %.1f", aout[0], aout[1], aout[2]);

            /* Packed row-major & col-major default matrices */
            float m_out[16] = { 0 };
            ID3D10EffectVariable *vrm = fx->lpVtbl->GetVariableByName(fx, "rm");
            CHECK(vrm->lpVtbl->AsMatrix(vrm)->lpVtbl->GetMatrix(vrm->lpVtbl->AsMatrix(vrm), m_out) == S_OK, "rm GetMatrix");
            CHECK(m_out[0] == 1.0f && m_out[1] == 2.0f && m_out[2] == 3.0f &&
                  m_out[4] == 4.0f && m_out[5] == 5.0f && m_out[6] == 6.0f, "rm values");
            memset(m_out, 0, sizeof(m_out));
            ID3D10EffectVariable *vcm = fx->lpVtbl->GetVariableByName(fx, "cm");
            CHECK(vcm->lpVtbl->AsMatrix(vcm)->lpVtbl->GetMatrix(vcm->lpVtbl->AsMatrix(vcm), m_out) == S_OK, "cm GetMatrix");
            CHECK(m_out[0] == 10.0f && m_out[1] == 20.0f && m_out[2] == 30.0f &&
                  m_out[4] == 40.0f && m_out[5] == 50.0f && m_out[6] == 60.0f, "cm values");

            /* Default SamplerState & fx_4_0 BlendState */
            D3D10_SAMPLER_DESC sd;
            ID3D10EffectVariable *vsmp = fx->lpVtbl->GetVariableByName(fx, "s_def");
            CHECK(vsmp->lpVtbl->AsSampler(vsmp)->lpVtbl->GetBackingStore(vsmp->lpVtbl->AsSampler(vsmp), 0, &sd) == S_OK, "s_def");
            CHECK(sd.Filter == D3D10_FILTER_MIN_MAG_MIP_POINT && sd.AddressU == D3D10_TEXTURE_ADDRESS_WRAP &&
                  sd.MaxAnisotropy == 16 && sd.MinLOD == 0.0f, "sampler defaults");
            D3D10_BLEND_DESC bd;
            ID3D10EffectVariable *vb = fx->lpVtbl->GetVariableByName(fx, "b_def");
            CHECK(vb->lpVtbl->AsBlend(vb)->lpVtbl->GetBackingStore(vb->lpVtbl->AsBlend(vb), 0, &bd) == S_OK, "b_def");
            CHECK(bd.SrcBlend == D3D10_BLEND_SRC_ALPHA && bd.DestBlend == D3D10_BLEND_INV_SRC_ALPHA, "fx_4_0 blend defaults");

            /* Pass p0/p1: minimal 88B ISGN, StencilRef float->int (3), SampleMask 0 in GetDesc, canonical NULL PS */
            ID3D10EffectTechnique *t0 = fx->lpVtbl->GetTechniqueByName(fx, "t0");
            ID3D10EffectPass *p0 = t0->lpVtbl->GetPassByName(t0, "p0");
            ID3D10EffectPass *p1 = t0->lpVtbl->GetPassByName(t0, "p1");
            D3D10_PASS_DESC pd;
            CHECK(p0->lpVtbl->GetDesc(p0, &pd) == S_OK, "p0 GetDesc");
            CHECK(pd.pIAInputSignature != NULL && pd.IAInputSignatureSize == 88, "IAInputSignatureSize=%u", (unsigned)pd.IAInputSignatureSize);
            CHECK(pd.StencilRef == 3 && pd.SampleMask == 0, "StencilRef=%u SampleMask=%#x", pd.StencilRef, pd.SampleMask);

            D3D10_PASS_SHADER_DESC ps0, ps1, vs0;
            p0->lpVtbl->GetPixelShaderDesc(p0, &ps0);
            p1->lpVtbl->GetPixelShaderDesc(p1, &ps1);
            CHECK(ps0.pShaderVariable == ps1.pShaderVariable, "canonical shared NULL PS $Anonymous");
            D3D10_SIGNATURE_PARAMETER_DESC sig;
            CHECK(ps0.pShaderVariable->lpVtbl->GetInputSignatureElementDesc(ps0.pShaderVariable, 0, 0, &sig) == (HRESULT)0x8876086cu,
                  "NULL shader GetInputSignatureElementDesc -> D3DERR_INVALIDCALL");

            /* Optimize(): pre-creates VS, strips bytecode/names/annotations, preserves pInputSignature */
            p0->lpVtbl->GetVertexShaderDesc(p0, &vs0);
            CHECK(fx->lpVtbl->Optimize(fx) == S_OK && fx->lpVtbl->IsOptimized(fx), "Optimize");
            CHECK(dev.vs_calls == 1, "Optimize pre-created VS");
            D3D10_EFFECT_SHADER_DESC esd;
            CHECK(vs0.pShaderVariable->lpVtbl->GetShaderDesc(vs0.pShaderVariable, 0, &esd) == S_OK, "post-Optimize GetShaderDesc");
            CHECK(esd.pBytecode == NULL && esd.BytecodeLength == 0 && esd.pInputSignature != NULL &&
                  esd.NumInputSignatureEntries == 0 && esd.NumOutputSignatureEntries == 0, "post-Optimize shader desc");
            D3D10_TECHNIQUE_DESC td0;
            t0->lpVtbl->GetDesc(t0, &td0);
            CHECK(td0.Name == NULL && td0.Annotations == 0, "post-Optimize tech name/anns stripped");
            CHECK(!fx->lpVtbl->GetTechniqueByName(fx, "t0")->lpVtbl->IsValid(fx->lpVtbl->GetTechniqueByName(fx, "t0")), "post-Optimize GetTechniqueByName invalid");
            p0->lpVtbl->GetDesc(p0, &pd);
            CHECK(pd.Name == NULL && pd.Annotations == 0, "post-Optimize pass name/anns stripped");
            CHECK(!t0->lpVtbl->GetPassByName(t0, "p0")->lpVtbl->IsValid(t0->lpVtbl->GetPassByName(t0, "p0")), "post-Optimize GetPassByName invalid");

            /* Review #1: Apply() must STILL bind cbuffers from cached RDEF after Optimize() */
            dev.vs_cb_calls = 0;
            CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK && dev.vs_cb_calls == 1,
                  "post-Optimize Apply() still binds cb_vals (vs_cb_calls=%d)", dev.vs_cb_calls);

            /* Review #8: shader idx = 0xffffffffu -> E_INVALIDARG */
            CHECK(vs0.pShaderVariable->lpVtbl->GetShaderDesc(vs0.pShaderVariable, 0xffffffffu, &esd) == E_INVALIDARG,
                  "GetShaderDesc(0xffffffffu) -> E_INVALIDARG");
            ID3D10VertexShader *vs_bad = (ID3D10VertexShader *)(uintptr_t)0xdead;
            CHECK(vs0.pShaderVariable->lpVtbl->GetVertexShader(vs0.pShaderVariable, 0xffffffffu, &vs_bad) == E_INVALIDARG && vs_bad == NULL,
                  "GetVertexShader(0xffffffffu) -> E_INVALIDARG");

            fx->lpVtbl->Release(fx);
        }
        blob->lpVtbl->Release(blob);
    }

    /* Review #4: empty effect (empty unstruct) compiles with valid "$Globals" (not noff==0) */
    static const char empty_fx[] = "technique10 {};";
    blob = NULL;
    if (SUCCEEDED(compile_fx((void *)empty_fx, sizeof(empty_fx) - 1, "e.fx", NULL, NULL, 0, 0, &blob, NULL)) && blob) {
        MockDev dev_e;
        init_mock_dev(&dev_e, D3D10_FEATURE_LEVEL_10_0);
        ID3D10Effect *efx = NULL;
        CHECK(create_fx0(blob->lpVtbl->GetBufferPointer(blob), blob->lpVtbl->GetBufferSize(blob), 0, (ID3D10Device *)&dev_e, NULL, &efx) == S_OK && efx,
              "empty effect create");
        if (efx) {
            D3D10_EFFECT_DESC ed;
            D3D10_EFFECT_VARIABLE_DESC vd;
            efx->lpVtbl->GetDesc(efx, &ed);
            efx->lpVtbl->GetConstantBufferByIndex(efx, 0)->lpVtbl->GetDesc(efx->lpVtbl->GetConstantBufferByIndex(efx, 0), &vd);
            CHECK(ed.ConstantBuffers == 1 && vd.Name && strcmp(vd.Name, "$Globals") == 0,
                  "empty effect cb0=%s (cnt=%u)", vd.Name ? vd.Name : "(null)", ed.ConstantBuffers);
            efx->lpVtbl->Release(efx);
        }
        blob->lpVtbl->Release(blob);
    }

    FreeLibrary(h101);
    FreeLibrary(h10);
    if (g_fail) {
        fprintf(stderr, "WAVE_1311_D3D_VULKAN_CONFORMANCE FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1311_D3D_VULKAN_CONFORMANCE OK (%d checks)\n", g_pass);
    return 0;
}
