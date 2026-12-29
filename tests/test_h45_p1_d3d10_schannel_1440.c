/*
 * Dual-arch regression test for Hunt 45 P1 fixes:
 *   1. H45-SIW-02 (src/d3d10.cpp): non-LAA i386 < 2 GiB guest-low pointers across
 *      D3D10Get*ShaderProfile, StateBlock::transfer, ID3D10Effect* (GetDesc, GetString*,
 *      GetShaderDesc, GetMember*, read_sig_elem, Apply/upload_cb), and D3D10ReflectShader.
 *   2. H45-SIW-04 (src/d3d10.cpp): fault-safe RO output checks + rollback across Effect*,
 *      StateBlock, and D3D10ReflectShader/Refl10/CB10/Var10/Type10.
 *   3. H45-SIW-03 (src/schannel.cpp): non-LAA i386 < 2 GiB guest-low pointers from
 *      InitSecurityInterfaceW/A, SpLsaModeInitialize, SpUserModeInitialize, and SpGetInfo*.
 *   4. H45-SIW-05 (src/schannel.cpp): fault-safe RO output checks + rollback across
 *      Acquire/Query/FreeCredentialsHandle, SpLsaModeInitialize/SpUserModeInitialize/SpGetInfo,
 *      SslDeserializeCertificateStore, Sspi*AuthIdentity, plus HandleTable FIFO reuse churn.
 */
#define CINTERFACE
#define COBJMACROS
#define SECURITY_WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <d3d10shader.h>
#include <wincrypt.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_is_guest_low(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ============================================================================
 * Mock ID3D10Device + ID3D10Buffer / shader objects for StateBlock & Effect::Apply
 * ============================================================================ */
typedef struct MockObj {
    void **lpVtbl;
    LONG refs;
    D3D10_BUFFER_DESC bdesc;
} MockObj;

static HRESULT WINAPI mobj_qi(void *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mobj_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockObj *)self)->refs); }
static ULONG WINAPI mobj_release(void *self)
{
    MockObj *o = (MockObj *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, o);
    return r;
}
static void WINAPI mobj_getdesc(void *self, D3D10_BUFFER_DESC *d)
{
    MockObj *o = (MockObj *)self;
    if (d) *d = o->bdesc;
}
static void *g_mobj_vtbl[16];

static MockObj *mock_obj_new(UINT byte_width)
{
    MockObj *o = (MockObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MockObj));
    if (!o) return NULL;
    o->lpVtbl = g_mobj_vtbl;
    o->refs = 1;
    o->bdesc.ByteWidth = byte_width;
    o->bdesc.Usage = D3D10_USAGE_DEFAULT;
    o->bdesc.BindFlags = D3D10_BIND_CONSTANT_BUFFER;
    return o;
}

typedef struct MockDev {
    void **lpVtbl;
    LONG refs;
    int ptr_checks;
    int ptr_low_ok;
    int create_vs_calls;
    int create_buf_calls;
    int update_sub_calls;
    int sb_get_calls;
    int sb_set_calls;
} MockDev;

static void mdev_check_ptr(MockDev *d, const void *p)
{
    d->ptr_checks++;
    if (ptr_is_guest_low(p)) d->ptr_low_ok++;
}

static HRESULT WINAPI mdev_qi(void *self, REFIID riid, void **out)
{
    MockDev *d = (MockDev *)self;
    mdev_check_ptr(d, riid);
    mdev_check_ptr(d, out);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdev_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDev *)self)->refs); }
static ULONG WINAPI mdev_release(void *self) { return (ULONG)InterlockedDecrement(&((MockDev *)self)->refs); }

/* Slot 3: VSSetConstantBuffers(UINT start, UINT n, ID3D10Buffer *const *bufs) */
static void WINAPI mdev_vs_set_cb(void *self, UINT s, UINT n, void **bufs)
{ (void)s; (void)n; MockDev *d = (MockDev *)self; d->sb_set_calls++; mdev_check_ptr(d, bufs); }
/* Slot 7: VSSetShader(ID3D10VertexShader *) */
static void WINAPI mdev_vs_set_sh(void *self, void *sh) { (void)sh; ((MockDev *)self)->sb_set_calls++; }
/* Slot 12: IASetVertexBuffers(UINT s, UINT n, void **vb, const UINT *str, const UINT *off) */
static void WINAPI mdev_ia_set_vb(void *self, UINT s, UINT n, void **vb, const UINT *st, const UINT *of)
{ (void)s; (void)n; MockDev *d = (MockDev *)self; d->sb_set_calls++; mdev_check_ptr(d, vb); mdev_check_ptr(d, st); mdev_check_ptr(d, of); }
/* Slot 18: IASetPrimitiveTopology */
static void WINAPI mdev_ia_set_topo(void *self, UINT t) { (void)t; ((MockDev *)self)->sb_set_calls++; }
/* Slot 24: OMSetRenderTargets(UINT n, void **rtv, void *dsv) */
static void WINAPI mdev_om_set_rt(void *self, UINT n, void **rtv, void *dsv)
{ (void)n; (void)dsv; MockDev *d = (MockDev *)self; d->sb_set_calls++; mdev_check_ptr(d, rtv); }
/* Slot 25: OMSetBlendState(void *bs, const float bf[4], UINT mask) */
static void WINAPI mdev_om_set_blend(void *self, void *bs, const float *bf, UINT mask)
{ (void)bs; (void)mask; MockDev *d = (MockDev *)self; d->sb_set_calls++; mdev_check_ptr(d, bf); }
/* Slot 30: RSSetViewports(UINT n, const D3D10_VIEWPORT *vp) */
static void WINAPI mdev_rs_set_vp(void *self, UINT n, const void *vp)
{ (void)n; MockDev *d = (MockDev *)self; d->sb_set_calls++; mdev_check_ptr(d, vp); }
/* Slot 34: UpdateSubresource(void *res, UINT sub, const void *box, const void *data, UINT rp, UINT dp) */
static void WINAPI mdev_update_sub(void *self, void *res, UINT sub, const void *box, const void *data, UINT rp, UINT dp)
{ (void)res; (void)sub; (void)box; (void)rp; (void)dp; MockDev *d = (MockDev *)self; d->update_sub_calls++; mdev_check_ptr(d, data); }
/* Slot 39: VSGetConstantBuffers(UINT s, UINT n, void **bufs) */
static void WINAPI mdev_vs_get_cb(void *self, UINT s, UINT n, void **bufs)
{ (void)s; (void)n; MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, bufs); if (bufs) *bufs = NULL; }
/* Slot 43: VSGetShader(void **sh) */
static void WINAPI mdev_vs_get_sh(void *self, void **sh)
{ MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, sh); if (sh) *sh = NULL; }
/* Slot 46: IAGetVertexBuffers(UINT s, UINT n, void **vb, UINT *st, UINT *of) */
static void WINAPI mdev_ia_get_vb(void *self, UINT s, UINT n, void **vb, UINT *st, UINT *of)
{ (void)s; (void)n; MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, vb); mdev_check_ptr(d, st); mdev_check_ptr(d, of); if (vb) *vb = NULL; if (st) *st = 16; if (of) *of = 0; }
/* Slot 50: IAGetPrimitiveTopology(UINT *t) */
static void WINAPI mdev_ia_get_topo(void *self, UINT *t)
{ MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, t); if (t) *t = 4; }
/* Slot 56: OMGetRenderTargets(UINT n, void **rtv, void **dsv) */
static void WINAPI mdev_om_get_rt(void *self, UINT n, void **rtv, void **dsv)
{ MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, rtv); mdev_check_ptr(d, dsv); if (rtv) memset(rtv, 0, n * sizeof(void *)); if (dsv) *dsv = NULL; }
/* Slot 57: OMGetBlendState(void **bs, float bf[4], UINT *mask) */
static void WINAPI mdev_om_get_blend(void *self, void **bs, float *bf, UINT *mask)
{ MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, bs); mdev_check_ptr(d, bf); mdev_check_ptr(d, mask); if (bs) *bs = NULL; if (bf) memset(bf, 0, 16); if (mask) *mask = 0xffffffffu; }
/* Slot 61: RSGetViewports(UINT *n, void *vp) */
static void WINAPI mdev_rs_get_vp(void *self, UINT *n, void *vp)
{ MockDev *d = (MockDev *)self; d->sb_get_calls++; mdev_check_ptr(d, n); if (vp) mdev_check_ptr(d, vp); if (n) *n = 1; }
/* Slot 71: CreateBuffer(const D3D10_BUFFER_DESC *desc, const void *init, void **out) */
static HRESULT WINAPI mdev_create_buf(void *self, const D3D10_BUFFER_DESC *desc, const void *init, void **out)
{
    (void)init;
    MockDev *d = (MockDev *)self;
    d->create_buf_calls++;
    mdev_check_ptr(d, desc);
    mdev_check_ptr(d, out);
    MockObj *o = mock_obj_new(desc ? desc->ByteWidth : 16);
    if (!o) return E_OUTOFMEMORY;
    if (out) *out = o;
    return S_OK;
}
/* Slot 79: CreateVertexShader(const void *bc, SIZE_T len, void **out) */
static HRESULT WINAPI mdev_create_vs(void *self, const void *bc, SIZE_T len, void **out)
{
    (void)len;
    MockDev *d = (MockDev *)self;
    d->create_vs_calls++;
    mdev_check_ptr(d, bc);
    mdev_check_ptr(d, out);
    MockObj *o = mock_obj_new(0);
    if (!o) return E_OUTOFMEMORY;
    if (out) *out = o;
    return S_OK;
}
/* Slot 82: CreatePixelShader(const void *bc, SIZE_T len, void **out) */
static HRESULT WINAPI mdev_create_ps(void *self, const void *bc, SIZE_T len, void **out)
{
    (void)len;
    MockDev *d = (MockDev *)self;
    mdev_check_ptr(d, bc);
    mdev_check_ptr(d, out);
    MockObj *o = mock_obj_new(0);
    if (!o) return E_OUTOFMEMORY;
    if (out) *out = o;
    return S_OK;
}

static void *g_mdev_vtbl[104];

static void init_mock_vtbls(void)
{
    memset(g_mobj_vtbl, 0, sizeof g_mobj_vtbl);
    g_mobj_vtbl[0] = (void *)mobj_qi;
    g_mobj_vtbl[1] = (void *)mobj_addref;
    g_mobj_vtbl[2] = (void *)mobj_release;
    g_mobj_vtbl[12] = (void *)mobj_getdesc;

    memset(g_mdev_vtbl, 0, sizeof g_mdev_vtbl);
    g_mdev_vtbl[0] = (void *)mdev_qi;
    g_mdev_vtbl[1] = (void *)mdev_addref;
    g_mdev_vtbl[2] = (void *)mdev_release;
    g_mdev_vtbl[3] = (void *)mdev_vs_set_cb;
    g_mdev_vtbl[7] = (void *)mdev_vs_set_sh;
    g_mdev_vtbl[12] = (void *)mdev_ia_set_vb;
    g_mdev_vtbl[18] = (void *)mdev_ia_set_topo;
    g_mdev_vtbl[24] = (void *)mdev_om_set_rt;
    g_mdev_vtbl[25] = (void *)mdev_om_set_blend;
    g_mdev_vtbl[30] = (void *)mdev_rs_set_vp;
    g_mdev_vtbl[34] = (void *)mdev_update_sub;
    g_mdev_vtbl[39] = (void *)mdev_vs_get_cb;
    g_mdev_vtbl[43] = (void *)mdev_vs_get_sh;
    g_mdev_vtbl[46] = (void *)mdev_ia_get_vb;
    g_mdev_vtbl[50] = (void *)mdev_ia_get_topo;
    g_mdev_vtbl[56] = (void *)mdev_om_get_rt;
    g_mdev_vtbl[57] = (void *)mdev_om_get_blend;
    g_mdev_vtbl[61] = (void *)mdev_rs_get_vp;
    g_mdev_vtbl[71] = (void *)mdev_create_buf;
    g_mdev_vtbl[79] = (void *)mdev_create_vs;
    g_mdev_vtbl[82] = (void *)mdev_create_ps;
}

/* ============================================================================
 * 1 & 2. H45-SIW-02 + H45-SIW-04: d3d10.dll guest-low ptrs + RO fault safety
 * ============================================================================ */
typedef LPCSTR  (WINAPI *PFN_D3D10GetProfile)(ID3D10Device *);
typedef HRESULT (WINAPI *PFN_D3D10CreateStateBlock)(ID3D10Device *, D3D10_STATE_BLOCK_MASK *, ID3D10StateBlock **);
typedef HRESULT (WINAPI *PFN_D3D10CompileEffectFromMemory)(void *, SIZE_T, LPCSTR, const D3D10_SHADER_MACRO *, ID3D10Include *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);
typedef HRESULT (WINAPI *PFN_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
typedef HRESULT (WINAPI *PFN_D3D10CompileShader)(LPCSTR, SIZE_T, LPCSTR, const D3D10_SHADER_MACRO *, ID3D10Include *, LPCSTR, LPCSTR, UINT, ID3D10Blob **, ID3D10Blob **);
typedef HRESULT (WINAPI *PFN_D3D10ReflectShader)(const void *, SIZE_T, ID3D10ShaderReflection **);

static void test_d3d10_fixes(void *ro)
{
    HMODULE d3d10 = LoadLibraryA("d3d10.dll");
    CHECK(d3d10 != NULL, "LoadLibrary(d3d10.dll) failed");
    if (!d3d10) return;

    init_mock_vtbls();
    MockDev dev;
    memset(&dev, 0, sizeof dev);
    dev.lpVtbl = g_mdev_vtbl;
    dev.refs = 1;

    /* 1a. Shader profile strings must be guest-low */
    PFN_D3D10GetProfile pVS = (PFN_D3D10GetProfile)GetProcAddress(d3d10, "D3D10GetVertexShaderProfile");
    PFN_D3D10GetProfile pPS = (PFN_D3D10GetProfile)GetProcAddress(d3d10, "D3D10GetPixelShaderProfile");
    PFN_D3D10GetProfile pGS = (PFN_D3D10GetProfile)GetProcAddress(d3d10, "D3D10GetGeometryShaderProfile");
    CHECK(pVS && pPS && pGS, "Profile exports missing");
    if (pVS && pPS && pGS) {
        const char *vs = pVS((ID3D10Device *)&dev);
        const char *ps = pPS((ID3D10Device *)&dev);
        const char *gs = pGS((ID3D10Device *)&dev);
        CHECK(ptr_is_guest_low(vs) && strcmp(vs, "vs_4_0") == 0, "vs profile=%p '%s'", vs, vs ? vs : "");
        CHECK(ptr_is_guest_low(ps) && strcmp(ps, "ps_4_0") == 0, "ps profile=%p '%s'", ps, ps ? ps : "");
        CHECK(ptr_is_guest_low(gs) && strcmp(gs, "gs_4_0") == 0, "gs profile=%p '%s'", gs, gs ? gs : "");
    }

    /* 1b. StateBlock::transfer guest-low staging + RO GetDevice */
    PFN_D3D10CreateStateBlock pCreateSB = (PFN_D3D10CreateStateBlock)GetProcAddress(d3d10, "D3D10CreateStateBlock");
    CHECK(pCreateSB != NULL, "D3D10CreateStateBlock missing");
    if (pCreateSB) {
        D3D10_STATE_BLOCK_MASK mask;
        memset(&mask, 0, sizeof mask);
        mask.VS = 1;
        mask.VSConstantBuffers[0] = 1;
        mask.IAVertexBuffers[0] = 1;
        mask.IAPrimitiveTopology = 1;
        mask.OMRenderTargets = 1;
        mask.OMBlendState = 1;
        mask.RSViewports = 1;

        /* RO *out must fail cleanly */
        HRESULT hr_ro = pCreateSB((ID3D10Device *)&dev, &mask, (ID3D10StateBlock **)ro);
        CHECK(hr_ro == E_POINTER, "D3D10CreateStateBlock(RO) hr=0x%lx", (unsigned long)hr_ro);

        ID3D10StateBlock *sb = NULL;
        HRESULT hr = pCreateSB((ID3D10Device *)&dev, &mask, &sb);
        CHECK(hr == S_OK && sb != NULL, "D3D10CreateStateBlock hr=0x%lx", (unsigned long)hr);
        if (sb) {
            int before_chk = dev.ptr_checks, before_ok = dev.ptr_low_ok;
            hr = ID3D10StateBlock_Capture(sb);
            CHECK(hr == S_OK, "StateBlock::Capture hr=0x%lx", (unsigned long)hr);
            hr = ID3D10StateBlock_Apply(sb);
            CHECK(hr == S_OK, "StateBlock::Apply hr=0x%lx", (unsigned long)hr);
            CHECK(dev.sb_get_calls >= 7 && dev.sb_set_calls >= 7, "StateBlock get=%d set=%d", dev.sb_get_calls, dev.sb_set_calls);
            CHECK(dev.ptr_checks > before_chk && (dev.ptr_low_ok - before_ok) == (dev.ptr_checks - before_chk),
                  "StateBlock::transfer non-low ptrs: %d/%d", dev.ptr_low_ok - before_ok, dev.ptr_checks - before_chk);

            hr_ro = ID3D10StateBlock_GetDevice(sb, (ID3D10Device **)ro);
            CHECK(hr_ro == E_POINTER, "StateBlock::GetDevice(RO) hr=0x%lx", (unsigned long)hr_ro);
            ID3D10StateBlock_Release(sb);
        }
    }

    /* 1c. Effect runtime guest-low strings/blobs/cbuffer + RO fault checks */
    PFN_D3D10CompileEffectFromMemory pCompFx = (PFN_D3D10CompileEffectFromMemory)GetProcAddress(d3d10, "D3D10CompileEffectFromMemory");
    PFN_D3D10CreateEffectFromMemory pCreateFx = (PFN_D3D10CreateEffectFromMemory)GetProcAddress(d3d10, "D3D10CreateEffectFromMemory");
    CHECK(pCompFx && pCreateFx, "Effect exports missing");
    if (pCompFx && pCreateFx) {
        static const char fx_src[] =
            "struct S { float4 a : MYSEM; };\n"
            "cbuffer MyCB { float4 g_val : VALSEM = float4(1,2,3,4); S g_s; };\n"
            "string g_str = \"hello_fx\";\n"
            "string g_empty = \"\";\n"
            "float4 VS(float4 pos : POSITION) : SV_POSITION { return pos + g_val + g_s.a; }\n"
            "float4 PS(float4 pos : SV_POSITION) : SV_Target { return pos; }\n"
            "technique10 Tech0 { pass Pass0 { SetVertexShader(CompileShader(vs_4_0, VS())); SetPixelShader(CompileShader(ps_4_0, PS())); } }\n";

        ID3D10Blob *fx_blob = NULL, *err_blob = NULL;
        HRESULT hr = pCompFx((void *)fx_src, sizeof(fx_src) - 1, "test.fx", NULL, NULL, 0, 0, &fx_blob, &err_blob);
        if (err_blob) ID3D10Blob_Release(err_blob);
        CHECK(hr == S_OK && fx_blob != NULL, "D3D10CompileEffectFromMemory hr=0x%lx", (unsigned long)hr);
        if (fx_blob) {
            void *fx_data = ID3D10Blob_GetBufferPointer(fx_blob);
            SIZE_T fx_len = ID3D10Blob_GetBufferSize(fx_blob);

            HRESULT hr_ro = pCreateFx(fx_data, fx_len, 0, (ID3D10Device *)&dev, NULL, (ID3D10Effect **)ro);
            CHECK(hr_ro == E_POINTER, "D3D10CreateEffectFromMemory(RO) hr=0x%lx", (unsigned long)hr_ro);

            ID3D10Effect *fx = NULL;
            hr = pCreateFx(fx_data, fx_len, 0, (ID3D10Device *)&dev, NULL, &fx);
            CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%lx", (unsigned long)hr);
            if (fx) {
                /* Effect::GetDesc + RO */
                D3D10_EFFECT_DESC ed;
                memset(&ed, 0, sizeof ed);
                CHECK(ID3D10Effect_GetDesc(fx, &ed) == S_OK && ed.Techniques == 1, "Effect::GetDesc");
                CHECK(ID3D10Effect_GetDesc(fx, (D3D10_EFFECT_DESC *)ro) == E_INVALIDARG, "Effect::GetDesc(RO)");
                CHECK(ID3D10Effect_GetDevice(fx, (ID3D10Device **)ro) == E_INVALIDARG, "Effect::GetDevice(RO)");

                /* Variable + Type + Member names/semantics guest-low + RO */
                ID3D10EffectVariable *v_s = ID3D10Effect_GetVariableByName(fx, "g_s");
                CHECK(v_s && ID3D10EffectVariable_IsValid(v_s), "GetVariableByName(g_s)");
                D3D10_EFFECT_VARIABLE_DESC vd;
                memset(&vd, 0, sizeof vd);
                CHECK(ID3D10EffectVariable_GetDesc(v_s, &vd) == S_OK, "Var::GetDesc");
                CHECK(ptr_is_guest_low(vd.Name) && strcmp(vd.Name, "g_s") == 0, "Var::Name=%p not low", vd.Name);
                CHECK(ID3D10EffectVariable_GetDesc(v_s, (D3D10_EFFECT_VARIABLE_DESC *)ro) == E_INVALIDARG, "Var::GetDesc(RO)");
                CHECK(ID3D10EffectVariable_GetRawValue(v_s, ro, 0, 16) == E_INVALIDARG, "Var::GetRawValue(RO)");

                ID3D10EffectType *ty = ID3D10EffectVariable_GetType(v_s);
                CHECK(ty && ID3D10EffectType_IsValid(ty), "Var::GetType");
                D3D10_EFFECT_TYPE_DESC td;
                memset(&td, 0, sizeof td);
                CHECK(ID3D10EffectType_GetDesc(ty, &td) == S_OK, "Type::GetDesc");
                CHECK(ptr_is_guest_low(td.TypeName), "Type::TypeName=%p not low", td.TypeName);
                CHECK(ID3D10EffectType_GetDesc(ty, (D3D10_EFFECT_TYPE_DESC *)ro) == E_INVALIDARG, "Type::GetDesc(RO)");
                const char *mname = ID3D10EffectType_GetMemberName(ty, 0);
                const char *msem = ID3D10EffectType_GetMemberSemantic(ty, 0);
                CHECK(ptr_is_guest_low(mname) && strcmp(mname, "a") == 0, "MemberName=%p not low", mname);
                CHECK(ptr_is_guest_low(msem) && strcmp(msem, "MYSEM") == 0, "MemberSem=%p not low", msem);

                /* Variable with semantic */
                ID3D10EffectVariable *v_val = ID3D10Effect_GetVariableByName(fx, "g_val");
                if (v_val && ID3D10EffectVariable_IsValid(v_val)) {
                    memset(&vd, 0, sizeof vd);
                    CHECK(ID3D10EffectVariable_GetDesc(v_val, &vd) == S_OK, "g_val GetDesc");
                    CHECK(ptr_is_guest_low(vd.Name) && ptr_is_guest_low(vd.Semantic), "g_val Name=%p Sem=%p", vd.Name, vd.Semantic);
                    float f4[4] = { 5.f, 6.f, 7.f, 8.f };
                    ID3D10EffectVectorVariable *vv = ID3D10EffectVariable_AsVector(v_val);
                    CHECK(ID3D10EffectVectorVariable_SetFloatVector(vv, f4) == S_OK, "SetFloatVector");
                    CHECK(ID3D10EffectVectorVariable_GetFloatVector(vv, (float *)ro) == E_INVALIDARG, "GetFloatVector(RO)");
                }

                /* String variables (non-empty and empty) guest-low + RO */
                ID3D10EffectVariable *v_str = ID3D10Effect_GetVariableByName(fx, "g_str");
                ID3D10EffectVariable *v_emp = ID3D10Effect_GetVariableByName(fx, "g_empty");
                if (v_str && ID3D10EffectVariable_IsValid(v_str)) {
                    ID3D10EffectStringVariable *sv = ID3D10EffectVariable_AsString(v_str);
                    const char *s = NULL;
                    CHECK(ID3D10EffectStringVariable_GetString(sv, &s) == S_OK, "GetString(g_str)");
                    CHECK(ptr_is_guest_low(s) && strcmp(s, "hello_fx") == 0, "g_str=%p not low", s);
                    CHECK(ID3D10EffectStringVariable_GetString(sv, (LPCSTR *)ro) == E_INVALIDARG, "GetString(RO)");
                }
                if (v_emp && ID3D10EffectVariable_IsValid(v_emp)) {
                    ID3D10EffectStringVariable *sv = ID3D10EffectVariable_AsString(v_emp);
                    const char *s = NULL;
                    CHECK(ID3D10EffectStringVariable_GetString(sv, &s) == S_OK, "GetString(g_empty)");
                    CHECK(ptr_is_guest_low(s) && s[0] == 0, "g_empty=%p not low", s);
                }

                /* Technique + Pass + ShaderDesc + Signature + Apply guest-low + RO */
                ID3D10EffectTechnique *tech = ID3D10Effect_GetTechniqueByIndex(fx, 0);
                D3D10_TECHNIQUE_DESC tkd;
                memset(&tkd, 0, sizeof tkd);
                CHECK(ID3D10EffectTechnique_GetDesc(tech, &tkd) == S_OK, "Tech::GetDesc");
                CHECK(ptr_is_guest_low(tkd.Name) && strcmp(tkd.Name, "Tech0") == 0, "Tech::Name=%p not low", tkd.Name);
                CHECK(ID3D10EffectTechnique_GetDesc(tech, (D3D10_TECHNIQUE_DESC *)ro) == E_INVALIDARG, "Tech::GetDesc(RO)");

                ID3D10EffectPass *pass = ID3D10EffectTechnique_GetPassByIndex(tech, 0);
                D3D10_PASS_DESC pd;
                memset(&pd, 0, sizeof pd);
                CHECK(ID3D10EffectPass_GetDesc(pass, &pd) == S_OK, "Pass::GetDesc");
                CHECK(ptr_is_guest_low(pd.Name) && strcmp(pd.Name, "Pass0") == 0, "Pass::Name=%p not low", pd.Name);
                if (pd.pIAInputSignature) {
                    CHECK(ptr_is_guest_low(pd.pIAInputSignature), "Pass::pIAInputSignature=%p not low", pd.pIAInputSignature);
                }
                CHECK(ID3D10EffectPass_GetDesc(pass, (D3D10_PASS_DESC *)ro) == E_INVALIDARG, "Pass::GetDesc(RO)");
                CHECK(ID3D10EffectPass_GetVertexShaderDesc(pass, (D3D10_PASS_SHADER_DESC *)ro) == E_INVALIDARG, "Pass::GetVSDesc(RO)");

                D3D10_PASS_SHADER_DESC psd;
                memset(&psd, 0, sizeof psd);
                CHECK(ID3D10EffectPass_GetVertexShaderDesc(pass, &psd) == S_OK && psd.pShaderVariable, "Pass::GetVSDesc");
                if (psd.pShaderVariable) {
                    D3D10_EFFECT_SHADER_DESC sd;
                    memset(&sd, 0, sizeof sd);
                    CHECK(ID3D10EffectShaderVariable_GetShaderDesc(psd.pShaderVariable, psd.ShaderIndex, &sd) == S_OK, "ShaderVar::GetShaderDesc");
                    CHECK(ptr_is_guest_low(sd.pBytecode) && sd.BytecodeLength > 0, "ShaderDesc::pBytecode=%p not low", sd.pBytecode);
                    if (sd.pInputSignature) {
                        CHECK(ptr_is_guest_low(sd.pInputSignature), "ShaderDesc::pInputSignature=%p not low", sd.pInputSignature);
                    }
                    CHECK(ID3D10EffectShaderVariable_GetShaderDesc(psd.pShaderVariable, psd.ShaderIndex, (D3D10_EFFECT_SHADER_DESC *)ro) == E_INVALIDARG,
                          "ShaderVar::GetShaderDesc(RO)");

                    D3D10_SIGNATURE_PARAMETER_DESC sig;
                    memset(&sig, 0, sizeof sig);
                    CHECK(ID3D10EffectShaderVariable_GetInputSignatureElementDesc(psd.pShaderVariable, psd.ShaderIndex, 0, &sig) == S_OK,
                          "GetInputSignatureElementDesc");
                    CHECK(ptr_is_guest_low(sig.SemanticName) && strcmp(sig.SemanticName, "POSITION") == 0,
                          "Sig::SemanticName=%p not low", sig.SemanticName);
                    CHECK(ID3D10EffectShaderVariable_GetInputSignatureElementDesc(psd.pShaderVariable, psd.ShaderIndex, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)ro) == E_INVALIDARG,
                          "GetInputSignatureElementDesc(RO)");
                }

                /* Pass::Apply exercises create_shader_entry + CreateBuffer + upload_cb(UpdateSubresource) */
                int before_chk = dev.ptr_checks, before_ok = dev.ptr_low_ok;
                hr = ID3D10EffectPass_Apply(pass, 0);
                CHECK(hr == S_OK, "EffectPass::Apply hr=0x%lx", (unsigned long)hr);
                CHECK(dev.create_vs_calls >= 1 && dev.create_buf_calls >= 1 && dev.update_sub_calls >= 1,
                      "Apply calls vs=%d buf=%d upd=%d", dev.create_vs_calls, dev.create_buf_calls, dev.update_sub_calls);
                CHECK(dev.ptr_checks > before_chk && (dev.ptr_low_ok - before_ok) == (dev.ptr_checks - before_chk),
                      "EffectPass::Apply non-low ptrs: %d/%d", dev.ptr_low_ok - before_ok, dev.ptr_checks - before_chk);

                ID3D10Effect_Release(fx);
            }
            ID3D10Blob_Release(fx_blob);
        }
    }

    /* 1d. D3D10ReflectShader guest-low strings + RO rollback */
    PFN_D3D10CompileShader pCompSh = (PFN_D3D10CompileShader)GetProcAddress(d3d10, "D3D10CompileShader");
    PFN_D3D10ReflectShader pRefl = (PFN_D3D10ReflectShader)GetProcAddress(d3d10, "D3D10ReflectShader");
    CHECK(pCompSh && pRefl, "CompileShader/ReflectShader missing");
    if (pCompSh && pRefl) {
        static const char vs_src[] =
            "cbuffer CB0 { float4 u_color = float4(1.0, 2.0, 3.0, 4.0); };\n"
            "float4 main(float4 p : POSITION) : SV_POSITION { return p + u_color; }\n";
        ID3D10Blob *sh_blob = NULL, *err_blob = NULL;
        HRESULT hr = pCompSh(vs_src, sizeof(vs_src) - 1, "vs.hlsl", NULL, NULL, "main", "vs_4_0", 0, &sh_blob, &err_blob);
        if (err_blob) ID3D10Blob_Release(err_blob);
        CHECK(hr == S_OK && sh_blob != NULL, "D3D10CompileShader hr=0x%lx", (unsigned long)hr);
        if (sh_blob) {
            const void *bc = ID3D10Blob_GetBufferPointer(sh_blob);
            SIZE_T bclen = ID3D10Blob_GetBufferSize(sh_blob);

            /* RO *out must fail cleanly without leaking Refl10/Refl11 */
            CHECK(pRefl(bc, bclen, (ID3D10ShaderReflection **)ro) == E_INVALIDARG, "D3D10ReflectShader(RO)");

            ID3D10ShaderReflection *refl = NULL;
            hr = pRefl(bc, bclen, &refl);
            CHECK(hr == S_OK && refl != NULL, "D3D10ReflectShader hr=0x%lx", (unsigned long)hr);
            if (refl) {
                D3D10_SHADER_DESC sd;
                memset(&sd, 0, sizeof sd);
                CHECK(ID3D10ShaderReflection_GetDesc(refl, &sd) == S_OK, "Refl10::GetDesc");
                CHECK(sd.Creator != NULL && ptr_is_guest_low(sd.Creator) && sd.Creator[0] != '\0',
                      "Refl10::Creator=%p not valid low str", sd.Creator);
                CHECK(ID3D10ShaderReflection_GetDesc(refl, (D3D10_SHADER_DESC *)ro) == E_FAIL, "Refl10::GetDesc(RO)");

                D3D10_SIGNATURE_PARAMETER_DESC sig;
                memset(&sig, 0, sizeof sig);
                CHECK(ID3D10ShaderReflection_GetInputParameterDesc(refl, 0, &sig) == S_OK, "Refl10::GetInputParam");
                CHECK(sig.SemanticName != NULL && ptr_is_guest_low(sig.SemanticName) &&
                      strcmp(sig.SemanticName, "POSITION") == 0,
                      "Refl10::Input SemanticName=%p", sig.SemanticName);
                CHECK(ID3D10ShaderReflection_GetInputParameterDesc(refl, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)ro) == E_INVALIDARG, "Refl10::GetInputParam(RO)");

                memset(&sig, 0, sizeof sig);
                CHECK(ID3D10ShaderReflection_GetOutputParameterDesc(refl, 0, &sig) == S_OK, "Refl10::GetOutputParam");
                CHECK(sig.SemanticName != NULL && ptr_is_guest_low(sig.SemanticName) &&
                      strcmp(sig.SemanticName, "SV_POSITION") == 0,
                      "Refl10::Output SemanticName=%p", sig.SemanticName);
                CHECK(ID3D10ShaderReflection_GetOutputParameterDesc(refl, 0, (D3D10_SIGNATURE_PARAMETER_DESC *)ro) == E_INVALIDARG, "Refl10::GetOutputParam(RO)");

                if (sd.BoundResources > 0) {
                    D3D10_SHADER_INPUT_BIND_DESC bd;
                    memset(&bd, 0, sizeof bd);
                    CHECK(ID3D10ShaderReflection_GetResourceBindingDesc(refl, 0, &bd) == S_OK, "Refl10::GetResourceBindingDesc");
                    CHECK(bd.Name != NULL && ptr_is_guest_low(bd.Name) && strcmp(bd.Name, "CB0") == 0,
                          "Refl10::Bind Name=%p", bd.Name);
                    CHECK(ID3D10ShaderReflection_GetResourceBindingDesc(refl, 0, (D3D10_SHADER_INPUT_BIND_DESC *)ro) == E_INVALIDARG, "Refl10::GetResourceBindingDesc(RO)");
                }

                if (sd.ConstantBuffers > 0) {
                    ID3D10ShaderReflectionConstantBuffer *cb = ID3D10ShaderReflection_GetConstantBufferByIndex(refl, 0);
                    CHECK(cb != NULL, "Refl10::GetCBByIndex(0)");
                    if (cb) {
                        D3D10_SHADER_BUFFER_DESC cbd;
                        memset(&cbd, 0, sizeof cbd);
                        CHECK(ID3D10ShaderReflectionConstantBuffer_GetDesc(cb, &cbd) == S_OK, "CB10::GetDesc");
                        CHECK(cbd.Name != NULL && ptr_is_guest_low(cbd.Name) && strcmp(cbd.Name, "CB0") == 0,
                              "CB10::Name=%p", cbd.Name);
                        CHECK(ID3D10ShaderReflectionConstantBuffer_GetDesc(cb, (D3D10_SHADER_BUFFER_DESC *)ro) == E_FAIL, "CB10::GetDesc(RO)");

                        ID3D10ShaderReflectionConstantBuffer *cb_n = ID3D10ShaderReflection_GetConstantBufferByName(refl, "CB0");
                        CHECK(cb_n == cb, "Refl10::GetCBByName(CB0)");

                        ID3D10ShaderReflectionVariable *vr = ID3D10ShaderReflectionConstantBuffer_GetVariableByIndex(cb, 0);
                        CHECK(vr != NULL, "CB10::GetVarByIndex(0)");
                        if (vr) {
                            D3D10_SHADER_VARIABLE_DESC vrd;
                            memset(&vrd, 0, sizeof vrd);
                            CHECK(ID3D10ShaderReflectionVariable_GetDesc(vr, &vrd) == S_OK, "Var10::GetDesc");
                            CHECK(vrd.Name != NULL && ptr_is_guest_low(vrd.Name) && strcmp(vrd.Name, "u_color") == 0,
                                  "Var10::Name=%p", vrd.Name);
                            if (vrd.DefaultValue) {
                                CHECK(ptr_is_guest_low(vrd.DefaultValue) && vrd.Size == 16,
                                      "Var10::DefaultValue=%p sz=%u", vrd.DefaultValue, vrd.Size);
                            }
                            CHECK(ID3D10ShaderReflectionVariable_GetDesc(vr, (D3D10_SHADER_VARIABLE_DESC *)ro) == E_FAIL, "Var10::GetDesc(RO)");

                            ID3D10ShaderReflectionType *vt = ID3D10ShaderReflectionVariable_GetType(vr);
                            if (vt) {
                                D3D10_SHADER_TYPE_DESC vtd;
                                memset(&vtd, 0, sizeof vtd);
                                CHECK(ID3D10ShaderReflectionType_GetDesc(vt, &vtd) == S_OK, "Type10::GetDesc");
                                CHECK(ID3D10ShaderReflectionType_GetDesc(vt, (D3D10_SHADER_TYPE_DESC *)ro) == E_FAIL, "Type10::GetDesc(RO)");
                            }
                        }
                    }
                }
                ID3D10ShaderReflection_Release(refl);
            }
            ID3D10Blob_Release(sh_blob);
        }
    }

    FreeLibrary(d3d10);
}

/* ============================================================================
 * 3 & 4. H45-SIW-03 + H45-SIW-05: schannel.dll guest-low tables + RO fault safety
 * ============================================================================ */
typedef struct { void *fn[38]; } TEST_LSA_TABLE;
typedef struct { void *fn[14]; } TEST_USER_TABLE;
typedef LONG (WINAPI *PFN_SpLsaModeInitialize)(ULONG, ULONG *, TEST_LSA_TABLE **, ULONG *);
typedef LONG (WINAPI *PFN_SpUserModeInitialize)(ULONG, ULONG *, TEST_USER_TABLE **, ULONG *);
typedef LONG (WINAPI *PFN_SpGetInfo)(SecPkgInfoW *);
typedef LONG (WINAPI *PFN_SpInstanceInit)(ULONG, void *, void **);
typedef SECURITY_STATUS (WINAPI *PFN_SslDeserializeCertificateStore)(CRYPT_DATA_BLOB, PCCERT_CONTEXT *);
typedef SECURITY_STATUS (WINAPI *PFN_SspiEncodeStringsAsAuthIdentity)(PCWSTR, PCWSTR, PCWSTR, void **);
typedef SECURITY_STATUS (WINAPI *PFN_SspiEncodeAuthIdentityAsStrings)(void *, PWSTR *, PWSTR *, PWSTR *);
typedef void (WINAPI *PFN_SspiFreeAuthIdentity)(void *);
typedef void (WINAPI *PFN_SspiLocalFree)(void *);
typedef SECURITY_STATUS (WINAPI *PFN_SspiMarshalAuthIdentity)(void *, ULONG *, char **);
typedef SECURITY_STATUS (WINAPI *PFN_SspiUnmarshalAuthIdentity)(ULONG, char *, void **);
typedef SECURITY_STATUS (WINAPI *PFN_SspiPrepareForCredWrite)(void *, PCWSTR, ULONG *, PCWSTR *, PCWSTR *, BYTE **, ULONG *);

static void test_schannel_fixes(void *ro)
{
    /* 3a. InitSecurityInterfaceW / InitSecurityInterfaceA must return guest-low tables */
    PSecurityFunctionTableW tw1 = InitSecurityInterfaceW();
    PSecurityFunctionTableW tw2 = InitSecurityInterfaceW();
    PSecurityFunctionTableA ta1 = InitSecurityInterfaceA();
    PSecurityFunctionTableA ta2 = InitSecurityInterfaceA();
    CHECK(tw1 != NULL && tw1 == tw2 && ptr_is_guest_low(tw1), "InitSecurityInterfaceW=%p not guest-low", tw1);
    CHECK(ta1 != NULL && ta1 == ta2 && ptr_is_guest_low(ta1), "InitSecurityInterfaceA=%p not guest-low", ta1);
    if (tw1) CHECK(tw1->dwVersion == 1 && tw1->AcquireCredentialsHandleW != NULL, "table_w content invalid");
    if (ta1) CHECK(ta1->dwVersion == 1 && ta1->AcquireCredentialsHandleA != NULL, "table_a content invalid");

    /* 3b. SpLsaModeInitialize, SpUserModeInitialize, and SpGetInfo* must return guest-low tables & strings */
    HMODULE sch = LoadLibraryA("schannel.dll");
    CHECK(sch != NULL, "LoadLibrary(schannel.dll) failed");
    if (sch) {
        PFN_SpLsaModeInitialize pLsa = (PFN_SpLsaModeInitialize)GetProcAddress(sch, "SpLsaModeInitialize");
        PFN_SpUserModeInitialize pUsr = (PFN_SpUserModeInitialize)GetProcAddress(sch, "SpUserModeInitialize");
        CHECK(pLsa && pUsr, "SpLsaModeInitialize / SpUserModeInitialize missing");
        if (pLsa) {
            ULONG ver = 0, cnt = 0;
            TEST_LSA_TABLE *tbls = NULL;
            LONG st = pLsa(0x00010000u, &ver, &tbls, &cnt);
            CHECK(st == 0 && cnt == 2 && ptr_is_guest_low(tbls), "SpLsaModeInitialize st=0x%lx tbls=%p cnt=%lu", (unsigned long)st, tbls, (unsigned long)cnt);
            if (st == 0 && tbls) {
                PFN_SpGetInfo get0 = (PFN_SpGetInfo)tbls[0].fn[10];
                PFN_SpGetInfo get1 = (PFN_SpGetInfo)tbls[1].fn[10];
                CHECK(get0 && get1, "SpGetInfo pointers missing");
                if (get0 && get1) {
                    SecPkgInfoW info0, info1;
                    memset(&info0, 0, sizeof info0);
                    memset(&info1, 0, sizeof info1);
                    CHECK(get0(&info0) == 0 && ptr_is_guest_low(info0.Name) && ptr_is_guest_low(info0.Comment),
                          "SpGetInfoUnified Name=%p Comment=%p not low", info0.Name, info0.Comment);
                    CHECK(get1(&info1) == 0 && ptr_is_guest_low(info1.Name) && ptr_is_guest_low(info1.Comment),
                          "SpGetInfoSchannel Name=%p Comment=%p not low", info1.Name, info1.Comment);
                    if (info1.Name) CHECK(wcscmp(info1.Name, L"Schannel") == 0, "SpGetInfoSchannel Name mismatch");
                    /* RO output must fail cleanly */
                    CHECK(get0((SecPkgInfoW *)ro) == (LONG)0xC000000Du, "SpGetInfoUnified(RO)");
                    CHECK(get1((SecPkgInfoW *)ro) == (LONG)0xC000000Du, "SpGetInfoSchannel(RO)");
                }
            }
            /* RO outputs to SpLsaModeInitialize */
            CHECK(pLsa(0x00010000u, (ULONG *)ro, &tbls, &cnt) == (LONG)0xC000000Du, "SpLsaModeInitialize(RO ver)");
            CHECK(pLsa(0x00010000u, &ver, (TEST_LSA_TABLE **)ro, &cnt) == (LONG)0xC000000Du, "SpLsaModeInitialize(RO tbls)");
            CHECK(pLsa(0x00010000u, &ver, &tbls, (ULONG *)ro) == (LONG)0xC000000Du, "SpLsaModeInitialize(RO cnt)");
        }
        if (pUsr) {
            ULONG ver = 0, cnt = 0;
            TEST_USER_TABLE *utbls = NULL;
            LONG st = pUsr(0x00010000u, &ver, &utbls, &cnt);
            CHECK(st == 0 && cnt == 2 && ptr_is_guest_low(utbls), "SpUserModeInitialize st=0x%lx utbls=%p cnt=%lu", (unsigned long)st, utbls, (unsigned long)cnt);
            if (st == 0 && utbls && utbls[0].fn[0]) {
                PFN_SpInstanceInit inst = (PFN_SpInstanceInit)utbls[0].fn[0];
                void *ufn = (void *)0x1234;
                CHECK(inst(0x00010000u, NULL, &ufn) == 0 && ufn == NULL, "SpInstanceInit");
                CHECK(inst(0x00010000u, NULL, (void **)ro) == 0, "SpInstanceInit(RO)");
            }
            CHECK(pUsr(0x00010000u, &ver, (TEST_USER_TABLE **)ro, &cnt) == (LONG)0xC000000Du, "SpUserModeInitialize(RO tbls)");
        }

        /* 4a. SslDeserializeCertificateStore RO output fault check */
        PFN_SslDeserializeCertificateStore pDeser = (PFN_SslDeserializeCertificateStore)GetProcAddress(sch, "SslDeserializeCertificateStore");
        CHECK(pDeser != NULL, "SslDeserializeCertificateStore missing");
        if (pDeser) {
            BYTE dummy[16] = { 1, 2, 3, 4 };
            CRYPT_DATA_BLOB blob = { sizeof(dummy), dummy };
            CHECK(pDeser(blob, (PCCERT_CONTEXT *)ro) == SEC_E_INVALID_TOKEN, "SslDeserializeCertificateStore(RO)");
        }
        FreeLibrary(sch);
    }

    /* 4b. Acquire/Query/FreeCredentialsHandle RO outputs + HandleTable intrusive FIFO churn (> 2 chunks) */
    {
        TimeStamp ts;
        SCHANNEL_CRED sc;
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;

        CHECK(AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, (PCredHandle)ro, &ts) == SEC_E_INVALID_PARAMETER,
              "AcquireCredentialsHandleW(RO out)");

        CredHandle h;
        memset(&h, 0, sizeof h);
        SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &h, &ts);
        CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW Schannel st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            CHECK(QueryCredentialsAttributesW(&h, 0x56 /* SUPPORTED_ALGS */, ro) == SEC_E_INTERNAL_ERROR, "QCA(SUPPORTED_ALGS, RO)");
            CHECK(QueryCredentialsAttributesW(&h, 0x57 /* CIPHER_STRENGTHS */, ro) == SEC_E_INTERNAL_ERROR, "QCA(CIPHER_STRENGTHS, RO)");
            CHECK(QueryCredentialsAttributesW(&h, 0x58 /* SUPPORTED_PROTOCOLS */, ro) == SEC_E_INTERNAL_ERROR, "QCA(SUPPORTED_PROTOCOLS, RO)");
            CHECK(FreeCredentialsHandle((PCredHandle)ro) == SEC_E_INVALID_HANDLE, "FreeCredentialsHandle(RO)");
            CHECK(FreeCredentialsHandle(&h) == SEC_E_OK, "FreeCredentialsHandle");
        }

        /* NTLM cred QueryCredentialsAttributesW(NAMES, RO) */
        CredHandle nh;
        memset(&nh, 0, sizeof nh);
        st = AcquireCredentialsHandleW(NULL, (LPWSTR)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &nh, &ts);
        CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW NTLM st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            CHECK(QueryCredentialsAttributesW(&nh, SECPKG_CRED_ATTR_NAMES, ro) == SEC_E_INVALID_PARAMETER, "QCA(NTLM NAMES, RO)");
            CHECK(FreeCredentialsHandle(&nh) == SEC_E_OK, "FreeCredentialsHandle NTLM");
        }

        /* HandleTable intrusive FIFO free-list churn across > 2 chunks (300 live + 300 reused) */
        CredHandle handles[300];
        int ok_alloc = 0, ok_free = 0;
        for (int i = 0; i < 300; i++) {
            if (AcquireCredentialsHandleW(NULL, (LPWSTR)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &handles[i], &ts) == SEC_E_OK)
                ok_alloc++;
        }
        for (int i = 0; i < 300; i++) {
            if (FreeCredentialsHandle(&handles[i]) == SEC_E_OK) ok_free++;
        }
        int ok_reuse = 0;
        for (int i = 0; i < 300; i++) {
            CredHandle ch;
            if (AcquireCredentialsHandleW(NULL, (LPWSTR)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ch, &ts) == SEC_E_OK &&
                FreeCredentialsHandle(&ch) == SEC_E_OK)
                ok_reuse++;
        }
        CHECK(ok_alloc == 300 && ok_free == 300 && ok_reuse == 300,
              "HandleTable churn alloc=%d free=%d reuse=%d", ok_alloc, ok_free, ok_reuse);
    }

    /* 4c. Sspi*AuthIdentity RO output checks */
    HMODULE sec = LoadLibraryA("secur32.dll");
    if (sec) {
        PFN_SspiEncodeStringsAsAuthIdentity pEnc = (PFN_SspiEncodeStringsAsAuthIdentity)GetProcAddress(sec, "SspiEncodeStringsAsAuthIdentity");
        PFN_SspiEncodeAuthIdentityAsStrings pDec = (PFN_SspiEncodeAuthIdentityAsStrings)GetProcAddress(sec, "SspiEncodeAuthIdentityAsStrings");
        PFN_SspiFreeAuthIdentity pFreeId = (PFN_SspiFreeAuthIdentity)GetProcAddress(sec, "SspiFreeAuthIdentity");
        PFN_SspiLocalFree pLocalFree = (PFN_SspiLocalFree)GetProcAddress(sec, "SspiLocalFree");
        PFN_SspiMarshalAuthIdentity pMar = (PFN_SspiMarshalAuthIdentity)GetProcAddress(sec, "SspiMarshalAuthIdentity");
        PFN_SspiUnmarshalAuthIdentity pUnmar = (PFN_SspiUnmarshalAuthIdentity)GetProcAddress(sec, "SspiUnmarshalAuthIdentity");
        PFN_SspiPrepareForCredWrite pPrep = (PFN_SspiPrepareForCredWrite)GetProcAddress(sec, "SspiPrepareForCredWrite");
        if (pEnc && pDec && pFreeId && pLocalFree && pMar && pUnmar && pPrep) {
            CHECK(pEnc(L"alice", L"dom", L"secret", (void **)ro) == SEC_E_INVALID_TOKEN, "SspiEncodeStrings(RO)");
            void *id = NULL;
            CHECK(pEnc(L"alice", L"dom", L"secret", &id) == SEC_E_OK && id != NULL, "SspiEncodeStrings");
            if (id) {
                CHECK(pDec(id, (PWSTR *)ro, NULL, NULL) == SEC_E_INVALID_PARAMETER, "SspiEncodeAsStrings(RO)");
                ULONG mlen = 0; char *mbytes = NULL;
                CHECK(pMar(id, (ULONG *)ro, &mbytes) == SEC_E_INVALID_PARAMETER, "SspiMarshal(RO len)");
                CHECK(pMar(id, &mlen, (char **)ro) == SEC_E_INVALID_PARAMETER, "SspiMarshal(RO bytes)");
                CHECK(pMar(id, &mlen, &mbytes) == SEC_E_OK && mbytes != NULL, "SspiMarshal");
                if (mbytes) {
                    CHECK(pUnmar(mlen, mbytes, (void **)ro) == SEC_E_INVALID_PARAMETER, "SspiUnmarshal(RO)");
                    pLocalFree(mbytes);
                }
                ULONG ctype = 0, bsz = 0;
                PCWSTR ot = NULL, ou = NULL;
                BYTE *ob = NULL;
                CHECK(pPrep(id, L"tgt", (ULONG *)ro, &ot, &ou, &ob, &bsz) == SEC_E_INVALID_PARAMETER, "SspiPrepare(RO)");
                pFreeId(id);
            }
        }
        FreeLibrary(sec);
    }

    /* 4d. Loopback TLS 1.2: escalating record sizes (tls_scratch_grow wipe-before-malloc)
     * + repeated handshake on same CredHandle (sess_cache_put under sess_cache_lock). */
    {
        BYTE name[128];
        DWORD nlen = sizeof name;
        HCRYPTPROV prov = 0;
        HCRYPTKEY key = 0;
        WCHAR cont[64];
        swprintf(cont, 64, L"h45_tls_%lu", GetCurrentProcessId());
        PCCERT_CONTEXT cert = NULL;
        if (CertStrToNameW(X509_ASN_ENCODING, L"CN=h45.local", CERT_X500_NAME_STR, NULL, name, &nlen, NULL) &&
            CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) &&
            CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
            CryptDestroyKey(key);
            CERT_NAME_BLOB subj = { nlen, name };
            CRYPT_KEY_PROV_INFO kpi = { cont, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
            cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
            CryptReleaseContext(prov, 0);
        }
        CHECK(cert != NULL, "self-signed cert creation failed");
        if (cert) {
            TimeStamp ttl;
            SCHANNEL_CRED cc_desc, sc_desc;
            memset(&cc_desc, 0, sizeof cc_desc);
            memset(&sc_desc, 0, sizeof sc_desc);
            cc_desc.dwVersion = SCHANNEL_CRED_VERSION;
            cc_desc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
            cc_desc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
            sc_desc.dwVersion = SCHANNEL_CRED_VERSION;
            sc_desc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
            sc_desc.cCreds = 1;
            sc_desc.paCred = &cert;
            CredHandle ccred = {0}, scred = {0};
            SECURITY_STATUS cst = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc_desc, NULL, NULL, &ccred, &ttl);
            SECURITY_STATUS sst = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_desc, NULL, NULL, &scred, &ttl);
            CHECK(cst == SEC_E_OK && sst == SEC_E_OK, "TLS creds 0x%lx 0x%lx", (unsigned long)cst, (unsigned long)sst);
            if (cst == SEC_E_OK && sst == SEC_E_OK) {
                static BYTE ta[16384], tb[16384], rec[16384];
                for (int round = 0; round < 2; round++) {
                    CtxtHandle cctx = {0}, sctx = {0};
                    BOOL hc = FALSE, hs = FALSE;
                    ULONG al = 0, bl = 0, attr = 0;
                    SECURITY_STATUS cs = SEC_I_CONTINUE_NEEDED, ss = SEC_I_CONTINUE_NEEDED;
                    for (int step = 0; step < 12 && (cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED); step++) {
                        if (cs == SEC_I_CONTINUE_NEEDED) {
                            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, tb }, { 0, SECBUFFER_EMPTY, NULL } };
                            SecBuffer out = { sizeof ta, SECBUFFER_TOKEN, ta };
                            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
                            cs = InitializeSecurityContextW(&ccred, hc ? &cctx : NULL, (WCHAR *)L"h45.local",
                                ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_STREAM, 0, SECURITY_NATIVE_DREP,
                                hc ? &di : NULL, 0, &cctx, &dn, &attr, &ttl);
                            if (FAILED(cs)) break;
                            hc = TRUE;
                            al = out.cbBuffer;
                        }
                        if (ss == SEC_I_CONTINUE_NEEDED) {
                            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, ta }, { 0, SECBUFFER_EMPTY, NULL } };
                            SecBuffer out = { sizeof tb, SECBUFFER_TOKEN, tb };
                            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
                            ss = AcceptSecurityContext(&scred, hs ? &sctx : NULL, &di,
                                ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_STREAM,
                                SECURITY_NATIVE_DREP, &sctx, &dn, &attr, &ttl);
                            if (FAILED(ss)) break;
                            hs = TRUE;
                            bl = out.cbBuffer;
                        }
                    }
                    CHECK(cs == SEC_E_OK && ss == SEC_E_OK, "TLS round %d handshake cs=0x%lx ss=0x%lx", round, (unsigned long)cs, (unsigned long)ss);
                    if (cs == SEC_E_OK && ss == SEC_E_OK) {
                        SecPkgContext_StreamSizes sz;
                        memset(&sz, 0, sizeof sz);
                        CHECK(QueryContextAttributesW(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz) == SEC_E_OK, "QCA STREAM_SIZES");
                        CHECK(QueryContextAttributesW(&cctx, SECPKG_ATTR_STREAM_SIZES, ro) != SEC_E_OK, "QCA STREAM_SIZES(RO)");
                        const ULONG lens[3] = { 32u, 2048u, 12288u };
                        for (int k = 0; k < 3; k++) {
                            ULONG n = lens[k];
                            memset(rec, 0, sz.cbHeader + n + sz.cbTrailer);
                            for (ULONG j = 0; j < n; j++) rec[sz.cbHeader + j] = (BYTE)((j * 13u + (ULONG)k + (ULONG)round) & 0xffu);
                            SecBuffer eb[4] = {
                                { sz.cbHeader, SECBUFFER_STREAM_HEADER, rec },
                                { n, SECBUFFER_DATA, rec + sz.cbHeader },
                                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + sz.cbHeader + n },
                                { 0, SECBUFFER_EMPTY, NULL }
                            };
                            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                            SECURITY_STATUS est = EncryptMessage(&cctx, 0, &ed, 0);
                            CHECK(est == SEC_E_OK, "EncryptMessage r=%d k=%d st=0x%lx", round, k, (unsigned long)est);
                            ULONG tot = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
                            SecBuffer db[4] = {
                                { tot, SECBUFFER_DATA, rec },
                                { 0, SECBUFFER_EMPTY, NULL },
                                { 0, SECBUFFER_EMPTY, NULL },
                                { 0, SECBUFFER_EMPTY, NULL }
                            };
                            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                            SECURITY_STATUS dst = DecryptMessage(&sctx, &dd, 0, NULL);
                            CHECK(dst == SEC_E_OK && db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer == n,
                                  "DecryptMessage r=%d k=%d st=0x%lx len=%lu", round, k, (unsigned long)dst, (unsigned long)db[1].cbBuffer);
                            if (dst == SEC_E_OK && db[1].cbBuffer == n) {
                                int match = 1;
                                const BYTE *p = (const BYTE *)db[1].pvBuffer;
                                for (ULONG j = 0; j < n; j++) {
                                    if (p[j] != (BYTE)((j * 13u + (ULONG)k + (ULONG)round) & 0xffu)) { match = 0; break; }
                                }
                                CHECK(match, "TLS round=%d grow=%lu payload mismatch", round, (unsigned long)n);
                            }
                        }
                    }
                    if (hc) DeleteSecurityContext(&cctx);
                    if (hs) DeleteSecurityContext(&sctx);
                }
                FreeCredentialsHandle(&ccred);
                FreeCredentialsHandle(&scred);
            }
            CertFreeCertificateContext(cert);
        }
    }
}

int main(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO failed");
    if (!ro) return 1;

    test_d3d10_fixes(ro);
    test_schannel_fixes(ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    printf("test_h45_p1_d3d10_schannel_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail != 0) return 1;
    printf("TEST_H45_P1_D3D10_SCHANNEL_1440 OK\n");
    return 0;
}
