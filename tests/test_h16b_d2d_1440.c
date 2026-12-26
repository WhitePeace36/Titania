/*
 * Hunt-16 P1B D2D1 / DComp / D3D10 / D3DCompiler regression tests:
 *   - H16B-1  (dcomp.cpp):      hook_glass_d3d validates tt_code_callable + AppCall + GuestScratch + safe_rel + UnwindUndo
 *   - H16B-3  (d2d1_target/ink): ComPin across guest COM AppCalls in 6 creation paths + AppCall/UnwindUndo/tt_poke in image_source_from_dxgi
 *   - H16B-4  (d2d1_target.cpp): CreateSharedBitmap(IID_IWICBitmapLock) UnwindUndo on lock + post-AppCall tt_poke(*out)
 *   - H16B-5  (d2d1_effect.cpp): UnwindUndo on guest/host COM refs across AppCalls in custom effect & transform graph + tt_poke(*out)
 *   - H16B-6  (d3dcompiler.cpp): Post-AppCall tt_poke & local out-blob staging in D3DCompile/D3DPreprocess/D3DDisassemble10Effect/D3DDisassemble11Trace
 *   - H16B-8  (d3d10.cpp):      EffectPassImpl::ComputeStateBlockMask marks VS/GS/PS CB, SRV, and sampler bits
 *   - H16B-9  (d3d10.cpp):      CbView::SetConstantBuffer(non-null) marks cbuffer user-managed so Apply does not overwrite USAGE_DEFAULT buffer
 *   - H16B-11 (dcomp_xform.inc): Animation Curve COW edit()/Reset() via non-throwing try_make_shared
 *   - H16B-12 (d2d1_target/dcomp): Clamped float-to-int in D2D1 fast rounded-rect & DComp d12_present/bounds
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwmapi.h>

typedef ID3D10Blob ID3DBlob;
typedef struct ID3DInclude ID3DInclude;
typedef struct ID2D1Image ID2D1Image;

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])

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

static void set_page_rw(void *p) { DWORD old = 0; VirtualProtect(p, 4096, PAGE_READWRITE, &old); }
static void set_page_ro(void *p) { DWORD old = 0; VirtualProtect(p, 4096, PAGE_READONLY, &old); }

DEFINE_GUID(IID_ID2D1Factory1_L,      0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1DeviceContext2_L,0x394ea6a3, 0x0c34, 0x4321, 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7);
DEFINE_GUID(IID_ID2D1EffectImpl_L,    0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);
DEFINE_GUID(IID_ID2D1TransformNode_L, 0xb2efe1e7, 0x729f, 0x4102, 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66);
DEFINE_GUID(IID_ID2D1Transform_L,     0xef1a287d, 0x342a, 0x4f76, 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b);
DEFINE_GUID(IID_ID2D1DrawTransform_L, 0x36bfdcb6, 0x9739, 0x435d, 0xa3, 0x0d, 0xa6, 0x53, 0xbe, 0xff, 0x6a, 0x6f);
DEFINE_GUID(IID_ID2D1SourceTransform_L,0xdb1800dd,0x0c34, 0x4cf9, 0xbe, 0x90, 0x31, 0xcc, 0x0a, 0x56, 0x53, 0xe1);
DEFINE_GUID(IID_IWICBitmapLock_L,     0x00000123, 0xa8f2, 0x4877, 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94);
DEFINE_GUID(GUID_WIC_PBGRA_L,         0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10);
DEFINE_GUID(IID_ID3D11Texture2D_L,    0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
DEFINE_GUID(IID_ID3D11Device_L,       0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
DEFINE_GUID(CLSID_H16B_CustomFx,      0x9916b005, 0x1440, 0x4d2d, 0x9b, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05);
DEFINE_GUID(IID_IDCompDevice_L,       0xc37ea93a, 0xe7aa, 0x450d, 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3);

/* =========================================================================
 * 1. H16B-8 & H16B-9: D3D10 EffectPassImpl::ComputeStateBlockMask & SetConstantBuffer
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    D3D10_BUFFER_DESC desc;
} MockBuf10;

static HRESULT WINAPI mb10_qi(MockBuf10 *b, REFIID r, void **p) { (void)b; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb10_addref(MockBuf10 *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI mb10_release(MockBuf10 *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static void WINAPI mb10_noop(void) {}
static void WINAPI mb10_getdesc(MockBuf10 *b, D3D10_BUFFER_DESC *d) { *d = b->desc; }

static void *g_mb10_vtbl[16];

typedef struct {
    void **vtbl;
    LONG refs;
    int update_calls;
    int create_buf_calls;
    void *last_update_dst;
    float last_update_data[4];
    MockBuf10 created_buf;
    void *dummy_obj;
} MockDev10;

static HRESULT WINAPI md10_qi(MockDev10 *d, REFIID r, void **p) { (void)d; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI md10_addref(MockDev10 *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI md10_release(MockDev10 *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static void WINAPI md10_noop(MockDev10 *d) { (void)d; }
static void WINAPI md10_set1(MockDev10 *d, void *a) { (void)d; (void)a; }
static void WINAPI md10_set3(MockDev10 *d, UINT a, UINT b, void *c) { (void)d; (void)a; (void)b; (void)c; }
static void WINAPI md10_setbs(MockDev10 *d, void *a, const float *b, UINT c) { (void)d; (void)a; (void)b; (void)c; }
static void WINAPI md10_setds(MockDev10 *d, void *a, UINT b) { (void)d; (void)a; (void)b; }
static void WINAPI md10_update_subres(MockDev10 *d, void *dst, UINT sub, const void *box, const void *src, UINT rp, UINT dp)
{
    (void)sub; (void)box; (void)rp; (void)dp;
    d->update_calls++;
    d->last_update_dst = dst;
    if (src) memcpy(d->last_update_data, src, sizeof(d->last_update_data));
}
static HRESULT WINAPI md10_create_buf(MockDev10 *d, const D3D10_BUFFER_DESC *bd, const void *init, void **out)
{
    (void)init;
    d->create_buf_calls++;
    d->created_buf.vtbl = g_mb10_vtbl;
    d->created_buf.refs = 1;
    d->created_buf.desc = *bd;
    *out = &d->created_buf;
    return S_OK;
}
static HRESULT WINAPI md10_create_sh(MockDev10 *d, const void *bc, SIZE_T sz, void **out)
{
    (void)bc; (void)sz;
    InterlockedIncrement(&d->created_buf.refs);
    *out = d->dummy_obj;
    if (d->dummy_obj) IUnknown_AddRef((IUnknown *)d->dummy_obj);
    return S_OK;
}
static HRESULT WINAPI md10_create_st(MockDev10 *d, const void *desc, void **out)
{
    (void)desc;
    *out = d->dummy_obj;
    if (d->dummy_obj) IUnknown_AddRef((IUnknown *)d->dummy_obj);
    return S_OK;
}

static void *g_md10_vtbl[100];

static void test_h16b_8_9_d3d10(HMODULE hd3dc)
{
    HMODULE hd10 = LoadLibraryA("d3d10.dll");
    CHECK(hd10 != NULL, "H16B-8/9 LoadLibrary d3d10.dll");
    if (!hd10 || !hd3dc) return;

    typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *,
                                             ID3DInclude *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
    typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, void *, void *, ID3D10Effect **);
    typedef BOOL    (WINAPI *pfn_MaskGet)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);

    pfn_D3DCompile pCompile = (pfn_D3DCompile)(void *)GetProcAddress(hd3dc, "D3DCompile");
    pfn_CreateFx pCreateFx = (pfn_CreateFx)(void *)GetProcAddress(hd10, "D3D10CreateEffectFromMemory");
    pfn_MaskGet pMaskGet = (pfn_MaskGet)(void *)GetProcAddress(hd10, "D3D10StateBlockMaskGetSetting");
    CHECK(pCompile && pCreateFx && pMaskGet, "H16B-8/9 exports");
    if (!pCompile || !pCreateFx || !pMaskGet) return;

    static const char fx_src[] =
        "cbuffer cb0 : register(b2) { float4 v; };\n"
        "Texture2D tex0 : register(t3);\n"
        "SamplerState smp0 : register(s1);\n"
        "float4 vs_main(float4 p : POSITION) : SV_Position { return p + v; }\n"
        "float4 ps_main() : SV_Target { return tex0.Sample(smp0, float2(0.5, 0.5)) + v; }\n"
        "technique10 T {\n"
        "    pass P {\n"
        "        SetVertexShader(CompileShader(vs_4_0, vs_main()));\n"
        "        SetPixelShader(CompileShader(ps_4_0, ps_main()));\n"
        "    }\n"
        "}\n";

    ID3DBlob *fx_blob = NULL, *err_blob = NULL;
    HRESULT hr = pCompile(fx_src, sizeof(fx_src) - 1, "h16b.fx", NULL, NULL, NULL, "fx_4_0", 0, 0, &fx_blob, &err_blob);
    CHECK(SUCCEEDED(hr) && fx_blob != NULL, "H16B-8/9 compile fx_4_0 hr=%#lx err=%s",
          (unsigned long)hr, err_blob ? (const char *)ID3D10Blob_GetBufferPointer(err_blob) : "");
    REL(err_blob);
    if (FAILED(hr) || !fx_blob) return;

    for (int i = 0; i < 16; i++) g_mb10_vtbl[i] = (void *)mb10_noop;
    g_mb10_vtbl[0] = (void *)mb10_qi;
    g_mb10_vtbl[1] = (void *)mb10_addref;
    g_mb10_vtbl[2] = (void *)mb10_release;
    g_mb10_vtbl[12] = (void *)mb10_getdesc;

    for (int i = 0; i < 100; i++) g_md10_vtbl[i] = (void *)md10_noop;
    g_md10_vtbl[0] = (void *)md10_qi;
    g_md10_vtbl[1] = (void *)md10_addref;
    g_md10_vtbl[2] = (void *)md10_release;
    g_md10_vtbl[3] = (void *)md10_set3;   /* VSSetConstantBuffers */
    g_md10_vtbl[4] = (void *)md10_set3;   /* PSSetShaderResources */
    g_md10_vtbl[5] = (void *)md10_set1;   /* PSSetShader */
    g_md10_vtbl[6] = (void *)md10_set3;   /* PSSetSamplers */
    g_md10_vtbl[7] = (void *)md10_set1;   /* VSSetShader */
    g_md10_vtbl[10] = (void *)md10_set3;  /* PSSetConstantBuffers */
    g_md10_vtbl[16] = (void *)md10_set3;  /* GSSetConstantBuffers */
    g_md10_vtbl[17] = (void *)md10_set1;  /* GSSetShader */
    g_md10_vtbl[19] = (void *)md10_set3;  /* VSSetShaderResources */
    g_md10_vtbl[20] = (void *)md10_set3;  /* VSSetSamplers */
    g_md10_vtbl[22] = (void *)md10_set3;  /* GSSetShaderResources */
    g_md10_vtbl[23] = (void *)md10_set3;  /* GSSetSamplers */
    g_md10_vtbl[25] = (void *)md10_setbs;
    g_md10_vtbl[26] = (void *)md10_setds;
    g_md10_vtbl[34] = (void *)md10_update_subres;
    g_md10_vtbl[71] = (void *)md10_create_buf;
    g_md10_vtbl[79] = (void *)md10_create_sh;
    g_md10_vtbl[80] = (void *)md10_create_sh;
    g_md10_vtbl[82] = (void *)md10_create_sh;
    g_md10_vtbl[85] = (void *)md10_create_st;
    g_md10_vtbl[86] = (void *)md10_create_st;
    g_md10_vtbl[87] = (void *)md10_create_st;
    g_md10_vtbl[88] = (void *)md10_create_st;

    MockBuf10 dummy_sh = { g_mb10_vtbl, 1, { 0 } };
    MockDev10 dev;
    memset(&dev, 0, sizeof dev);
    dev.vtbl = g_md10_vtbl;
    dev.refs = 1;
    dev.dummy_obj = &dummy_sh;

    ID3D10Effect *fx = NULL;
    hr = pCreateFx(ID3D10Blob_GetBufferPointer(fx_blob), ID3D10Blob_GetBufferSize(fx_blob), 0, &dev, NULL, &fx);
    CHECK(SUCCEEDED(hr) && fx != NULL, "H16B-8/9 D3D10CreateEffectFromMemory hr=%#lx", (unsigned long)hr);
    REL(fx_blob);
    if (FAILED(hr) || !fx) return;

    ID3D10EffectTechnique *tech = ID3D10Effect_GetTechniqueByName(fx, "T");
    ID3D10EffectPass *pass = tech ? ID3D10EffectTechnique_GetPassByName(tech, "P") : NULL;
    CHECK(pass && ID3D10EffectPass_IsValid(pass), "H16B-8/9 valid pass");

    /* H16B-8: ComputeStateBlockMask must mark VS/PS CB, SRV, sampler bindings */
    D3D10_STATE_BLOCK_MASK mask;
    memset(&mask, 0, sizeof mask);
    hr = ID3D10EffectPass_ComputeStateBlockMask(pass, &mask);
    CHECK(hr == S_OK, "H16B-8 pass ComputeStateBlockMask hr=%#lx", (unsigned long)hr);
    CHECK(mask.VS == 1 && mask.PS == 1 && mask.GS == 0, "H16B-8 shaders VS=%u PS=%u GS=%u", mask.VS, mask.PS, mask.GS);
    CHECK(pMaskGet(&mask, D3D10_DST_VS_CONSTANT_BUFFERS, 2) == (1 << 2), "H16B-8 VS CB slot 2");
    CHECK(pMaskGet(&mask, D3D10_DST_PS_CONSTANT_BUFFERS, 2) == (1 << 2), "H16B-8 PS CB slot 2");
    CHECK(pMaskGet(&mask, D3D10_DST_PS_SHADER_RESOURCES, 3) == (1 << 3), "H16B-8 PS SRV slot 3");
    CHECK(pMaskGet(&mask, D3D10_DST_PS_SAMPLERS, 1) == (1 << 1), "H16B-8 PS Sampler slot 1");
    CHECK(pMaskGet(&mask, D3D10_DST_VS_CONSTANT_BUFFERS, 0) == FALSE, "H16B-8 VS CB slot 0 unset");
    CHECK(pMaskGet(&mask, D3D10_DST_PS_SHADER_RESOURCES, 0) == FALSE, "H16B-8 PS SRV slot 0 unset");
    CHECK(pMaskGet(&mask, D3D10_DST_PS_SAMPLERS, 0) == FALSE, "H16B-8 PS Sampler slot 0 unset");

    D3D10_STATE_BLOCK_MASK tmask;
    memset(&tmask, 0, sizeof tmask);
    CHECK(ID3D10EffectTechnique_ComputeStateBlockMask(tech, &tmask) == S_OK &&
          pMaskGet(&tmask, D3D10_DST_PS_SHADER_RESOURCES, 3) == (1 << 3) &&
          pMaskGet(&tmask, D3D10_DST_PS_SAMPLERS, 1) == (1 << 1),
          "H16B-8 technique ComputeStateBlockMask propagates bindings");

    /* H16B-9: SetConstantBuffer(app_buf) must not overwrite app's USAGE_DEFAULT buffer on Apply() */
    MockBuf10 app_buf = { g_mb10_vtbl, 1, { 16, D3D10_USAGE_DEFAULT, D3D10_BIND_CONSTANT_BUFFER, 0, 0 } };
    ID3D10EffectConstantBuffer *cb = ID3D10Effect_GetConstantBufferByName(fx, "cb0");
    CHECK(cb && ID3D10EffectConstantBuffer_IsValid(cb), "H16B-9 valid cb0");
    hr = ID3D10EffectConstantBuffer_SetConstantBuffer(cb, (ID3D10Buffer *)&app_buf);
    CHECK(hr == S_OK, "H16B-9 SetConstantBuffer(app_buf) hr=%#lx", (unsigned long)hr);
    hr = ID3D10EffectPass_Apply(pass, 0);
    CHECK(hr == S_OK, "H16B-9 Apply with app_buf hr=%#lx", (unsigned long)hr);
    CHECK(dev.update_calls == 0, "H16B-9 Apply must NOT overwrite user-managed USAGE_DEFAULT cbuffer (got %d UpdateSubresource calls)", dev.update_calls);

    float vec[4] = { 1.5f, 2.5f, 3.5f, 4.5f };
    ID3D10EffectVariable *vvar = ID3D10Effect_GetVariableByName(fx, "v");
    CHECK(vvar && ID3D10EffectVectorVariable_SetFloatVector(ID3D10EffectVariable_AsVector(vvar), vec) == S_OK, "H16B-9 SetFloatVector");
    hr = ID3D10EffectPass_Apply(pass, 0);
    CHECK(hr == S_OK && dev.update_calls == 0, "H16B-9 Apply after SetFloatVector must still not overwrite user-managed cbuffer (calls=%d)", dev.update_calls);

    /* Unsetting app buffer restores effect-managed uploading */
    hr = ID3D10EffectConstantBuffer_SetConstantBuffer(cb, NULL);
    CHECK(hr == S_OK, "H16B-9 SetConstantBuffer(NULL) hr=%#lx", (unsigned long)hr);
    hr = ID3D10EffectPass_Apply(pass, 0);
    CHECK(hr == S_OK && dev.create_buf_calls >= 1 && dev.update_calls == 1 &&
          dev.last_update_dst == &dev.created_buf && dev.last_update_data[0] == 1.5f && dev.last_update_data[3] == 4.5f,
          "H16B-9 SetConstantBuffer(NULL) resumes upload (create=%d upd=%d v0=%g)",
          dev.create_buf_calls, dev.update_calls, dev.last_update_data[0]);

    ID3D10Effect_Release(fx);
}

/* =========================================================================
 * 2. H16B-6: D3DCompiler post-AppCall raw guest out-pointer writes
 * ========================================================================= */
typedef struct {
    void **vtbl;
    void *page_to_ro;
} ProtectInc;

static const char g_inc_body[] = "#define H16B_OK 1\n";
static HRESULT WINAPI pinc_open(ProtectInc *self, D3D_INCLUDE_TYPE t, LPCSTR name, LPCVOID parent, LPCVOID *data, UINT *bytes)
{
    (void)t; (void)name; (void)parent;
    if (self->page_to_ro) set_page_ro(self->page_to_ro);
    *data = g_inc_body;
    *bytes = (UINT)(sizeof(g_inc_body) - 1);
    return S_OK;
}
static HRESULT WINAPI pinc_close(ProtectInc *self, LPCVOID data) { (void)self; (void)data; return S_OK; }
static void *g_pinc_vtbl[2] = { (void *)pinc_open, (void *)pinc_close };

typedef struct {
    void **vtbl;
    void *page_to_ro;
} ProtectFx10;
static BOOL WINAPI pfx10_isvalid(ProtectFx10 *s) { (void)s; return TRUE; }
static HRESULT WINAPI pfx10_getdesc(ProtectFx10 *s, D3D10_EFFECT_DESC *d)
{
    memset(d, 0, sizeof *d);
    if (s->page_to_ro) set_page_ro(s->page_to_ro);
    return S_OK;
}
static void *g_pfx10_vtbl[16];

typedef struct {
    void **vtbl;
    void *page_to_ro;
} ProtectTrace11;
static HRESULT WINAPI pt11_ready(ProtectTrace11 *s, UINT64 *cnt)
{
    *cnt = 0;
    if (s->page_to_ro) set_page_ro(s->page_to_ro);
    return S_OK;
}
static HRESULT WINAPI pt11_dummy(void) { return E_FAIL; }
static void *g_pt11_vtbl[12];

/* Valid minimal ps_4_0 DXBC */
static const unsigned char g_min_ps_dxbc[] = {
    0x44,0x58,0x42,0x43,0x4b,0xd0,0xdb,0x3a,0xd1,0x43,0x89,0xa3,0x82,0xe0,0x06,0x97,
    0xb8,0xbb,0xd8,0x2b,0x01,0x00,0x00,0x00,0xe4,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
    0x2c,0x00,0x00,0x00,0x5c,0x00,0x00,0x00,0x90,0x00,0x00,0x00,0x49,0x53,0x47,0x4e,
    0x28,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0f,0x0f,0x00,0x00,0x43,0x4f,0x4c,0x4f,0x52,0x00,0xab,0xab,0x4f,0x53,0x47,0x4e,
    0x2c,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x20,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x0f,0x00,0x00,0x00,0x53,0x56,0x5f,0x54,0x61,0x72,0x67,0x65,0x74,0x00,0xab,0xab,
    0x53,0x48,0x44,0x52,0x4c,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x13,0x00,0x00,0x00,
    0x65,0x00,0x00,0x03,0xf2,0x20,0x10,0x00,0x00,0x00,0x00,0x00,0x62,0x10,0x00,0x03,
    0xf2,0x10,0x10,0x00,0x00,0x00,0x00,0x00,0x38,0x00,0x00,0x0a,0xf2,0x20,0x10,0x00,
    0x00,0x00,0x00,0x00,0x46,0x1e,0x10,0x00,0x00,0x00,0x00,0x00,0x02,0x40,0x00,0x00,
    0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x40,
    0x3e,0x00,0x00,0x01
};

typedef struct {
    HMODULE hd3dc;
    void *out_page;
    int which;
    HRESULT hr;
} H16B6Args;

static void run_h16b6_call(void *arg)
{
    H16B6Args *a = (H16B6Args *)arg;
    static const char hlsl[] = "#include \"h.h\"\nfloat4 main() : SV_Target { return float4(1,0,0,1); }\n";
    if (a->which == 0) {
        typedef HRESULT (WINAPI *fn_t)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *,
                                       ID3DInclude *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
        fn_t fn = (fn_t)(void *)GetProcAddress(a->hd3dc, "D3DCompile");
        ProtectInc inc = { g_pinc_vtbl, a->out_page };
        a->hr = fn(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, (ID3DInclude *)&inc, "main", "ps_4_0", 0, 0, (ID3DBlob **)a->out_page, NULL);
    } else if (a->which == 1) {
        typedef HRESULT (WINAPI *fn_t)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *,
                                       ID3DInclude *, ID3DBlob **, ID3DBlob **);
        fn_t fn = (fn_t)(void *)GetProcAddress(a->hd3dc, "D3DPreprocess");
        ProtectInc inc = { g_pinc_vtbl, a->out_page };
        a->hr = fn(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, (ID3DInclude *)&inc, (ID3DBlob **)a->out_page, NULL);
    } else if (a->which == 2) {
        typedef HRESULT (WINAPI *fn_t)(void *, UINT, ID3DBlob **);
        fn_t fn = (fn_t)(void *)GetProcAddress(a->hd3dc, "D3DDisassemble10Effect");
        ProtectFx10 fx = { g_pfx10_vtbl, a->out_page };
        a->hr = fn(&fx, 0, (ID3DBlob **)a->out_page);
    } else {
        typedef HRESULT (WINAPI *fn_t)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3DBlob **);
        fn_t fn = (fn_t)(void *)GetProcAddress(a->hd3dc, "D3DDisassemble11Trace");
        ProtectTrace11 tr = { g_pt11_vtbl, a->out_page };
        a->hr = fn(g_min_ps_dxbc, sizeof(g_min_ps_dxbc), &tr, 0, 0, 0, (ID3DBlob **)a->out_page);
    }
}

static void test_h16b_6_d3dcompiler(HMODULE hd3dc, void *out_page)
{
    if (!hd3dc) return;
    memset(g_pfx10_vtbl, 0, sizeof g_pfx10_vtbl);
    g_pfx10_vtbl[3] = (void *)pfx10_isvalid;
    g_pfx10_vtbl[6] = (void *)pfx10_getdesc;
    for (int i = 0; i < 12; i++) g_pt11_vtbl[i] = (void *)pt11_dummy;
    g_pt11_vtbl[3] = (void *)pt11_ready;

    const char *names[4] = { "D3DCompile", "D3DPreprocess", "D3DDisassemble10Effect", "D3DDisassemble11Trace" };
    for (int i = 0; i < 4; i++) {
        set_page_rw(out_page);
        *(void **)out_page = (void *)(uintptr_t)0xdeadbeef;
        H16B6Args a = { hd3dc, out_page, i, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_h16b6_call, &a, &sn);
        CHECK(!caught && FAILED(a.hr), "H16B-6 %s RO out after AppCall: caught=%d code=%#lx hr=%#lx",
              names[i], caught, (unsigned long)sn.code, (unsigned long)a.hr);
    }
    set_page_rw(out_page);
}

/* =========================================================================
 * 3. H16B-3, H16B-4, H16B-5, H16B-12: Direct2D 1
 * ========================================================================= */
/* ---- H16B-4 mock IWICBitmapLock ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0 = raise in GetSize, 1 = flip out_page RO in GetPixelFormat */
    void *page_to_ro;
    BYTE pixels[16];
} MockWicLock;

static HRESULT WINAPI mwl_qi(MockWicLock *s, REFIID r, void **out)
{
    if (IsEqualGUID(r, &IID_IWICBitmapLock_L) || IsEqualGUID(r, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mwl_addref(MockWicLock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mwl_release(MockWicLock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mwl_getsize(MockWicLock *s, UINT *w, UINT *h)
{
    if (s->mode == 0) RaiseException(0xE0001604u, 0, 0, NULL);
    *w = 2; *h = 2;
    return S_OK;
}
static HRESULT WINAPI mwl_getstride(MockWicLock *s, UINT *st) { (void)s; *st = 8; return S_OK; }
static HRESULT WINAPI mwl_getdata(MockWicLock *s, UINT *sz, BYTE **p) { *sz = 16; *p = s->pixels; return S_OK; }
static HRESULT WINAPI mwl_getfmt(MockWicLock *s, GUID *g)
{
    *g = GUID_WIC_PBGRA_L;
    if (s->mode == 1 && s->page_to_ro) set_page_ro(s->page_to_ro);
    return S_OK;
}
static void *g_mwl_vtbl[7] = {
    (void *)mwl_qi, (void *)mwl_addref, (void *)mwl_release,
    (void *)mwl_getsize, (void *)mwl_getstride, (void *)mwl_getdata, (void *)mwl_getfmt
};

typedef struct {
    ID2D1RenderTarget *rt;
    MockWicLock *lock;
    void *out_page;
    HRESULT hr;
} H16B4Args;

static void run_h16b4(void *arg)
{
    H16B4Args *a = (H16B4Args *)arg;
    a->hr = ID2D1RenderTarget_CreateSharedBitmap(a->rt, &IID_IWICBitmapLock_L, a->lock, NULL, (ID2D1Bitmap **)a->out_page);
}

/* ---- H16B-3 mock DXGI surface / device / WIC source ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *target_obj;   /* returned from QI (AddRef'd) */
    const GUID *want_iid;
    IUnknown *release_on_qi;/* caller receiver released inside QI to test ComPin */
    ULONG rem_after_rel;
    void *page_to_ro;
    int call_win32;
    int raise_in_qi;
} MockQiObj;

static HRESULT WINAPI mq_qi(MockQiObj *s, REFIID r, void **out)
{
    if (s->call_win32) {
        HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
        if (ev) { WaitForSingleObject(ev, 0); CloseHandle(ev); }
    }
    if (s->release_on_qi) {
        IUnknown *t = s->release_on_qi;
        s->release_on_qi = NULL;
        s->rem_after_rel = IUnknown_Release(t);
    }
    if (s->page_to_ro) set_page_ro(s->page_to_ro);
    if (s->raise_in_qi) RaiseException(0xE0001603u, 0, 0, NULL);
    if (s->target_obj && IsEqualGUID(r, s->want_iid)) {
        IUnknown_AddRef(s->target_obj);
        *out = s->target_obj;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mq_addref(MockQiObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mq_release(MockQiObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_mq_vtbl[4] = { (void *)mq_qi, (void *)mq_addref, (void *)mq_release, NULL };

/* Mock ID3D11Texture2D for H16B-3e & R1 SEH unwind / AppCall / NULL device tests */
typedef struct {
    void **vtbl;
    LONG refs;
    void *d3d_dev;
    int call_win32_in_getdev;
    int raise_in_getdesc;
} MockTex2D;

static HRESULT WINAPI mt2_qi(MockTex2D *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt2_addref(MockTex2D *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mt2_release(MockTex2D *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static void WINAPI mt2_getdev(MockTex2D *t, void **out)
{
    if (t->call_win32_in_getdev) {
        HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
        if (ev) { WaitForSingleObject(ev, 0); CloseHandle(ev); }
    }
    *out = t->d3d_dev;
    if (t->d3d_dev) IUnknown_AddRef((IUnknown *)t->d3d_dev);
}
static void WINAPI mt2_noop(void) {}
static void WINAPI mt2_getdesc(MockTex2D *t, D3D11_TEXTURE2D_DESC *d)
{
    if (t->raise_in_getdesc) RaiseException(0xE0001611u, 0, 0, NULL);
    memset(d, 0, sizeof *d);
    d->Width = 4; d->Height = 4; d->MipLevels = 1; d->ArraySize = 1;
    d->Format = DXGI_FORMAT_R8_UNORM;
    d->SampleDesc.Count = 1;
    d->BindFlags = D3D11_BIND_SHADER_RESOURCE;
}
static void *g_mt2_vtbl[12];
static void *g_mt2_short_vtbl[12]; /* slots 0..2 valid, slots 3..11 NULL -> fails tt_probe_com_iface(11) */

/* Mock IWICBitmapSource for H16B-3d and H16B-3f */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *rel_on_addref;
    ULONG rem_addref;
    IUnknown *rel_on_getsize;
    ULONG rem_getsize;
    void *page_to_ro_getsize;
} MockWicSrc;

static HRESULT WINAPI mws_qi(MockWicSrc *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mws_addref(MockWicSrc *s)
{
    if (s->rel_on_addref) {
        IUnknown *t = s->rel_on_addref;
        s->rel_on_addref = NULL;
        s->rem_addref = IUnknown_Release(t);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mws_release(MockWicSrc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mws_getsize(MockWicSrc *s, UINT *w, UINT *h)
{
    if (s->rel_on_getsize) {
        IUnknown *t = s->rel_on_getsize;
        s->rel_on_getsize = NULL;
        s->rem_getsize = IUnknown_Release(t);
    }
    if (s->page_to_ro_getsize) set_page_ro(s->page_to_ro_getsize);
    *w = 8; *h = 8;
    return S_OK;
}
static HRESULT WINAPI mws_getfmt(MockWicSrc *s, GUID *g) { (void)s; *g = GUID_WIC_PBGRA_L; return S_OK; }
static HRESULT WINAPI mws_getres(MockWicSrc *s, double *x, double *y) { (void)s; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI mws_copypal(MockWicSrc *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mws_copypx(MockWicSrc *s, const void *r, UINT st, UINT sz, BYTE *buf)
{ (void)s; (void)r; (void)st; if (buf && sz) memset(buf, 0, sz); return S_OK; }
static void *g_mws_vtbl[8] = {
    (void *)mws_qi, (void *)mws_addref, (void *)mws_release,
    (void *)mws_getsize, (void *)mws_getfmt, (void *)mws_getres, (void *)mws_copypal, (void *)mws_copypx
};

/* DC2 slot helpers */
#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
#define DC2_SLOT(i) (DC_BASE + 3 + (i))
enum {
    S_CREATE_IMG_WIC   = DC2_SLOT(3),
    S_CREATE_IMG_DXGI  = DC2_SLOT(5),
    S_CREATE_XFORM_IMG = DC2_SLOT(10),
    S_FAC1_CREATE_DEV  = 17,
    S_FAC1_REG_FX      = 23,
    S_FAC1_UNREG_FX    = 24
};

typedef struct {
    int op;
    void *obj;
    void *a1;
    void *a2;
    void *out_page;
    HRESULT hr;
} H16B3Args;

static void run_h16b3(void *arg)
{
    H16B3Args *a = (H16B3Args *)arg;
    if (a->op == 0) {
        ID2D1DeviceContext *dc = (ID2D1DeviceContext *)a->obj;
        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
        a->hr = dc->lpVtbl->CreateBitmapFromDxgiSurface(dc, (IDXGISurface *)a->a1, &bp, (ID2D1Bitmap1 **)a->out_page);
    } else if (a->op == 1) {
        ID2D1Factory *fac = (ID2D1Factory *)a->obj;
        D2D1_RENDER_TARGET_PROPERTIES rp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, 0, D2D1_FEATURE_LEVEL_DEFAULT };
        a->hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(fac, (IDXGISurface *)a->a1, &rp, (ID2D1RenderTarget **)a->out_page);
    } else if (a->op == 2) {
        typedef HRESULT (WINAPI *fn_t)(void *, void *, void **);
        a->hr = ((fn_t)SLOT(a->obj, S_FAC1_CREATE_DEV))(a->obj, a->a1, (void **)a->out_page);
    } else if (a->op == 3) {
        typedef HRESULT (WINAPI *fn_t)(void *, void **, UINT32, UINT32, UINT32, void **);
        IUnknown *arr[1] = { (IUnknown *)a->a1 };
        a->hr = ((fn_t)SLOT(a->obj, S_CREATE_IMG_DXGI))(a->obj, (void **)arr, 1, 0, 0, (void **)a->out_page);
    } else if (a->op == 4) {
        typedef HRESULT (WINAPI *fn_t)(void *, void **, UINT32, UINT32, UINT32, void **);
        IUnknown *arr[2] = { (IUnknown *)a->a1, (IUnknown *)a->a2 };
        a->hr = ((fn_t)SLOT(a->obj, S_CREATE_IMG_DXGI))(a->obj, (void **)arr, 2, 0, 0, (void **)a->out_page);
    } else if (a->op == 5) {
        typedef HRESULT (WINAPI *fn_t)(void *, void *, const void *, void **);
        struct { UINT32 ori; float sx, sy; UINT32 interp, opt; } props = { 1, 1.f, 1.f, 0, 0 };
        a->hr = ((fn_t)SLOT(a->obj, S_CREATE_XFORM_IMG))(a->obj, a->a1, &props, (void **)a->out_page);
    } else if (a->op == 6) {
        ID2D1Factory *fac = (ID2D1Factory *)a->obj;
        D2D1_RENDER_TARGET_PROPERTIES rp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE, D2D1_FEATURE_LEVEL_DEFAULT };
        a->hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(fac, (IDXGISurface *)a->a1, &rp, (ID2D1RenderTarget **)a->out_page);
    }
}

/* ---- H16B-5 custom effect + transform mock with configurable SEH triggers ---- */
enum {
    H5_NONE = 0,
    H5_RAISE_UNK_QI,
    H5_RAISE_INIT,
    H5_RO_OUT_INIT,
    H5_RAISE_TN_GETINPUT,
    H5_RAISE_DT_SETDRAWINFO,
    H5_RAISE_TR_MAP_IN_TO_OUT,
    H5_RAISE_TR_MAP_INVALID,
    H5_RAISE_TR_MAP_OUT_TO_IN,
    H5_RAISE_ST_DRAW
};

typedef struct {
    void **vtbl;
    LONG refs;
    int is_source_node;
    int trig;
    void *page_to_ro;
    void *saved_graph;
    void *clear_graph_on_qi;
    int raise_on_rel;
} H5Node;

static H5Node *g_h5_impl = NULL;
static H5Node *g_h5_node1 = NULL;
static H5Node *g_h5_node2 = NULL;
static int g_h5_factory_trig = H5_NONE;
static void *g_h5_factory_ro = NULL;

static HRESULT WINAPI h5_qi(H5Node *s, REFIID r, void **out)
{
    if (s->trig == H5_RAISE_UNK_QI) RaiseException(0xE0001605u, 0, 0, NULL);
    if (IsEqualGUID(r, &IID_IUnknown) ||
        IsEqualGUID(r, &IID_ID2D1EffectImpl_L) ||
        IsEqualGUID(r, &IID_ID2D1TransformNode_L) ||
        IsEqualGUID(r, &IID_ID2D1Transform_L) ||
        (!s->is_source_node && IsEqualGUID(r, &IID_ID2D1DrawTransform_L)) ||
        (s->is_source_node && IsEqualGUID(r, &IID_ID2D1SourceTransform_L))) {
        if (s->clear_graph_on_qi && IsEqualGUID(r, &IID_ID2D1Transform_L)) {
            void *g = s->clear_graph_on_qi;
            s->clear_graph_on_qi = NULL;
            ((void (WINAPI *)(void *))SLOT(g, 10))(g); /* Clear: nr_pin now holds last NodeRef ref */
            s->raise_on_rel = 1;
        }
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h5_addref(H5Node *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI h5_release(H5Node *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) {
        s->raise_on_rel = 0;
        RaiseException(0xE0001612u, 0, 0, NULL);
    }
    return r;
}

/* EffectImpl vtable (slots 3..5) */
static HRESULT WINAPI h5_init(H5Node *s, void *ectx, void *graph)
{
    (void)ectx;
    if (s->trig == H5_RAISE_INIT) RaiseException(0xE0001605u, 0, 0, NULL);
    if (s->trig == H5_RO_OUT_INIT && s->page_to_ro) set_page_ro(s->page_to_ro);
    s->saved_graph = graph;
    if (graph) IUnknown_AddRef((IUnknown *)graph);
    /* SetPassthroughGraph(0) by default unless caller manipulates saved_graph */
    typedef HRESULT (WINAPI *pt_t)(void *, UINT32);
    return ((pt_t)SLOT(graph, 11))(graph, 0);
}
static HRESULT WINAPI h5_prepare(H5Node *s, UINT32 ch) { (void)s; (void)ch; return S_OK; }
static HRESULT WINAPI h5_setgraph(H5Node *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_h5_impl_vtbl[6] = {
    (void *)h5_qi, (void *)h5_addref, (void *)h5_release,
    (void *)h5_init, (void *)h5_prepare, (void *)h5_setgraph
};

/* Transform / DrawTransform / SourceTransform vtable (slots 3..8) */
static UINT32 WINAPI h5_get_in_cnt(H5Node *s)
{
    if (s->trig == H5_RAISE_TN_GETINPUT) RaiseException(0xE0001605u, 0, 0, NULL);
    return 1;
}
static HRESULT WINAPI h5_map_out_to_in(H5Node *s, const D2D1_RECT_L *o, D2D1_RECT_L *in, UINT32 n)
{
    if (s->trig == H5_RAISE_TR_MAP_OUT_TO_IN) RaiseException(0xE0001605u, 0, 0, NULL);
    for (UINT32 i = 0; i < n; i++) in[i] = *o;
    return S_OK;
}
static HRESULT WINAPI h5_map_in_to_out(H5Node *s, const D2D1_RECT_L *in, const D2D1_RECT_L *op, UINT32 n, D2D1_RECT_L *out, D2D1_RECT_L *out_op)
{
    (void)in; (void)op; (void)n;
    if (s->trig == H5_RAISE_TR_MAP_IN_TO_OUT) RaiseException(0xE0001605u, 0, 0, NULL);
    out->left = 0; out->top = 0; out->right = 8; out->bottom = 8;
    *out_op = *out;
    return S_OK;
}
static HRESULT WINAPI h5_map_invalid(H5Node *s, UINT32 idx, D2D1_RECT_L in, D2D1_RECT_L *out)
{
    (void)idx;
    if (s->trig == H5_RAISE_TR_MAP_INVALID) RaiseException(0xE0001605u, 0, 0, NULL);
    *out = in;
    return S_OK;
}
static HRESULT WINAPI h5_set_info(H5Node *s, void *info)
{
    (void)info;
    if (s->trig == H5_RAISE_DT_SETDRAWINFO) RaiseException(0xE0001605u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI h5_st_draw(H5Node *s, void *tgt, const D2D1_RECT_L *dr, D2D1_POINT_2U org)
{
    (void)tgt; (void)dr; (void)org;
    if (s->trig == H5_RAISE_ST_DRAW) RaiseException(0xE0001605u, 0, 0, NULL);
    return S_OK;
}
static void *g_h5_node_vtbl[9] = {
    (void *)h5_qi, (void *)h5_addref, (void *)h5_release,
    (void *)h5_get_in_cnt, (void *)h5_map_out_to_in, (void *)h5_map_in_to_out,
    (void *)h5_map_invalid, (void *)h5_set_info, (void *)h5_st_draw
};

static H5Node g_h5_impl_storage;
static HRESULT WINAPI h5_factory(IUnknown **out)
{
    memset(&g_h5_impl_storage, 0, sizeof g_h5_impl_storage);
    g_h5_impl_storage.vtbl = g_h5_impl_vtbl;
    g_h5_impl_storage.refs = 1;
    g_h5_impl_storage.trig = g_h5_factory_trig;
    g_h5_impl_storage.page_to_ro = g_h5_factory_ro;
    g_h5_impl = &g_h5_impl_storage;
    *out = (IUnknown *)&g_h5_impl_storage;
    return S_OK;
}

typedef struct {
    int op;
    ID2D1DeviceContext *dc;
    void *graph;
    void *fx;
    void *n1;
    void *n2;
    void *out_page;
    HRESULT hr;
} H16B5Args;

static void run_h16b5(void *arg)
{
    H16B5Args *a = (H16B5Args *)arg;
    typedef HRESULT (WINAPI *set_single_t)(void *, void *);
    typedef HRESULT (WINAPI *add_node_t)(void *, void *);
    typedef HRESULT (WINAPI *conn_node_t)(void *, void *, void *, UINT32);
    typedef HRESULT (WINAPI *conn_in_t)(void *, UINT32, void *, UINT32);
    if (a->op == 0) {
        a->hr = a->dc->lpVtbl->CreateEffect(a->dc, &CLSID_H16B_CustomFx, (ID2D1Effect **)a->out_page);
    } else if (a->op == 1) {
        a->hr = ((set_single_t)SLOT(a->graph, 4))(a->graph, a->n1);
    } else if (a->op == 2) {
        a->hr = ((add_node_t)SLOT(a->graph, 5))(a->graph, a->n1);
    } else if (a->op == 3) {
        a->hr = ((conn_node_t)SLOT(a->graph, 8))(a->graph, a->n1, a->n2, 0);
    } else if (a->op == 4) {
        a->hr = ((conn_in_t)SLOT(a->graph, 9))(a->graph, 0, a->n1, 0);
    } else if (a->op == 5) {
        D2D1_RECT_F b;
        a->hr = a->dc->lpVtbl->GetImageLocalBounds(a->dc, (ID2D1Image *)a->fx, &b);
    } else if (a->op == 6) {
        D2D1_RECT_F r = { 0, 0, 8, 8 };
        a->hr = a->dc->lpVtbl->InvalidateEffectInputRectangle(a->dc, (ID2D1Effect *)a->fx, 0, &r);
    } else if (a->op == 7) {
        D2D1_RECT_F r = { 0, 0, 8, 8 }, out_r = { 0 };
        D2D1_EFFECT_INPUT_DESCRIPTION desc = { (ID2D1Effect *)a->fx, 0, { 0, 0, 8, 8 } };
        a->hr = a->dc->lpVtbl->GetEffectRequiredInputRectangles(a->dc, (ID2D1Effect *)a->fx, &r, &desc, &out_r, 1);
    } else if (a->op == 8) {
        D2D1_POINT_2F pt = { 0, 0 };
        a->dc->lpVtbl->DrawImage(a->dc, (ID2D1Image *)a->fx, &pt, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    } else if (a->op == 9) {
        a->hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(a->graph, 6))(a->graph, a->n1); /* RemoveNode */
    } else if (a->op == 10) {
        a->hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(a->graph, 7))(a->graph, a->n1); /* SetOutputNode */
    }
}

static void test_h16b_3_4_5_12_d2d1(void *out_page)
{
    HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                    const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pfn_D3D11CreateDevice pD3D11Create = hd3d11 ? (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    HRESULT hr = pD3D11Create ? pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                             NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx) : E_FAIL;
    CHECK(SUCCEEDED(hr) && d3d != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !d3d) return;

    IDXGIDevice *dxgidev = NULL;
    hr = ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgidev);
    CHECK(SUCCEEDED(hr) && dxgidev != NULL, "QI IDXGIDevice hr=%#lx", (unsigned long)hr);

    ID2D1Factory1 *fac = NULL;
    D2D1_FACTORY_OPTIONS fopt = { D2D1_DEBUG_LEVEL_NONE };
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, &fopt, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory1 hr=%#lx", (unsigned long)hr);

    ID2D1Device *d2dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(fac, S_FAC1_CREATE_DEV))(fac, dxgidev, (void **)&d2dev);
    CHECK(SUCCEEDED(hr) && d2dev != NULL, "CreateDevice1 hr=%#lx", (unsigned long)hr);

    ID2D1DeviceContext *dc = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);

    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof td);
    td.Width = 32; td.Height = 32; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    ID3D11Texture2D *tex = NULL;
    hr = ID3D11Device_CreateTexture2D(d3d, &td, NULL, &tex);
    CHECK(SUCCEEDED(hr) && tex != NULL, "CreateTexture2D hr=%#lx", (unsigned long)hr);

    /* ---- H16B-4: CreateSharedBitmap(IID_IWICBitmapLock) ---- */
    {
        MockWicLock lock;
        memset(&lock, 0, sizeof lock);
        lock.vtbl = g_mwl_vtbl;
        lock.refs = 1;
        lock.mode = 0; /* raise in GetSize */
        set_page_rw(out_page);
        H16B4Args a = { (ID2D1RenderTarget *)dc, &lock, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_h16b4, &a, &sn);
        CHECK(caught && sn.code == 0xE0001604u, "H16B-4a SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(lock.refs == 1, "H16B-4a IWICBitmapLock ref leaked on unwind: refs=%ld (want 1)", (long)lock.refs);

        lock.refs = 1;
        lock.mode = 1; /* flip out_page RO in GetPixelFormat */
        lock.page_to_ro = out_page;
        set_page_rw(out_page);
        a.hr = S_OK;
        memset(&sn, 0, sizeof sn);
        caught = seh_call(run_h16b4, &a, &sn);
        CHECK(!caught && a.hr == E_POINTER, "H16B-4b RO out after AppCall: caught=%d hr=%#lx", caught, (unsigned long)a.hr);
        CHECK(lock.refs == 1, "H16B-4b IWICBitmapLock ref leaked on RO out: refs=%ld (want 1)", (long)lock.refs);
        set_page_rw(out_page);
    }

    /* ---- H16B-3a: DCFront::CreateBitmapFromDxgiSurface ComPin + tt_poke ---- */
    {
        ID2D1DeviceContext *tmp_dc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&tmp_dc);
        CHECK(SUCCEEDED(hr) && tmp_dc != NULL, "H16B-3a tmp_dc");
        MockQiObj mq = { g_mq_vtbl, 1, (IUnknown *)tex, &IID_ID3D11Texture2D_L, (IUnknown *)tmp_dc, 0, out_page, 0, 0 };
        set_page_rw(out_page);
        H16B3Args a = { 0, tmp_dc, &mq, NULL, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_h16b3, &a, &sn);
        CHECK(!caught && a.hr == E_POINTER && mq.rem_after_rel >= 1,
              "H16B-3a CreateBitmapFromDxgiSurface: caught=%d hr=%#lx rem=%lu", caught, (unsigned long)a.hr, (unsigned long)mq.rem_after_rel);
        set_page_rw(out_page);
    }

    /* ---- H16B-3b: Factory::CreateDxgiSurfaceRenderTarget ComPin + tt_poke ---- */
    {
        ID2D1Factory1 *tmp_fac = NULL;
        hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, &fopt, (void **)&tmp_fac);
        CHECK(SUCCEEDED(hr) && tmp_fac != NULL, "H16B-3b tmp_fac");
        MockQiObj mq = { g_mq_vtbl, 1, (IUnknown *)tex, &IID_ID3D11Texture2D_L, (IUnknown *)tmp_fac, 0, out_page, 0, 0 };
        set_page_rw(out_page);
        H16B3Args a = { 1, tmp_fac, &mq, NULL, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_h16b3, &a, &sn);
        CHECK(!caught && a.hr == E_POINTER && mq.rem_after_rel >= 1,
              "H16B-3b CreateDxgiSurfaceRenderTarget: caught=%d hr=%#lx rem=%lu", caught, (unsigned long)a.hr, (unsigned long)mq.rem_after_rel);
        set_page_rw(out_page);
    }

    /* ---- H16B-3c: Factory::CreateDevice1 ComPin + tt_poke ---- */
    {
        ID2D1Factory1 *tmp_fac = NULL;
        hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, &fopt, (void **)&tmp_fac);
        CHECK(SUCCEEDED(hr) && tmp_fac != NULL, "H16B-3c tmp_fac");
        MockQiObj mq = { g_mq_vtbl, 1, (IUnknown *)d3d, &IID_ID3D11Device_L, (IUnknown *)tmp_fac, 0, out_page, 0, 0 };
        set_page_rw(out_page);
        H16B3Args a = { 2, tmp_fac, &mq, NULL, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_h16b3, &a, &sn);
        CHECK(!caught && a.hr == E_POINTER && mq.rem_after_rel >= 1,
              "H16B-3c CreateDevice1: caught=%d hr=%#lx rem=%lu", caught, (unsigned long)a.hr, (unsigned long)mq.rem_after_rel);
        set_page_rw(out_page);
    }

    /* ---- H16B-3d: DCFront::CreateImageSourceFromWic ComPin ---- */
    {
        ID2D1DeviceContext *tmp_dc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&tmp_dc);
        IUnknown *dc2 = NULL;
        if (tmp_dc) {
            IUnknown_QueryInterface((IUnknown *)tmp_dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2);
            IUnknown_Release((IUnknown *)tmp_dc);
        }
        CHECK(dc2 != NULL, "H16B-3d dc2");
        if (dc2) {
            MockWicSrc mws = { g_mws_vtbl, 1, dc2, 0, NULL, 0, NULL };
            IUnknown *img = NULL;
            typedef HRESULT (WINAPI *fn_t)(void *, void *, UINT32, UINT32, void **);
            hr = ((fn_t)SLOT(dc2, S_CREATE_IMG_WIC))(dc2, &mws, 2 /* CACHE_ON_DEMAND */, D2D1_ALPHA_MODE_PREMULTIPLIED, (void **)&img);
            CHECK(SUCCEEDED(hr) && img != NULL && mws.rem_addref >= 1,
                  "H16B-3d CreateImageSourceFromWic: hr=%#lx rem=%lu", (unsigned long)hr, (unsigned long)mws.rem_addref);
            REL(img);
        }
    }

    /* ---- H16B-3e: DCFront::CreateImageSourceFromDxgi ComPin + AppCall + UnwindUndo + tt_poke ---- */
    {
        ID2D1DeviceContext *tmp_dc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&tmp_dc);
        IUnknown *dc2 = NULL;
        if (tmp_dc) {
            IUnknown_QueryInterface((IUnknown *)tmp_dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2);
            IUnknown_Release((IUnknown *)tmp_dc);
        }
        CHECK(dc2 != NULL, "H16B-3e dc2");
        if (dc2) {
            MockQiObj mq = { g_mq_vtbl, 1, (IUnknown *)tex, &IID_ID3D11Texture2D_L, dc2, 0, out_page, 1, 0 };
            set_page_rw(out_page);
            H16B3Args a = { 3, dc2, &mq, NULL, out_page, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(run_h16b3, &a, &sn);
            CHECK(!caught && a.hr == E_POINTER && mq.rem_after_rel >= 1,
                  "H16B-3e(i) CreateImageSourceFromDxgi: caught=%d hr=%#lx rem=%lu", caught, (unsigned long)a.hr, (unsigned long)mq.rem_after_rel);
            set_page_rw(out_page);
        }

        /* 3e(ii): 2 surfaces, second raises SEH -> first texture must be released on unwind */
        for (int i = 0; i < 12; i++) g_mt2_vtbl[i] = (void *)mt2_noop;
        g_mt2_vtbl[0] = (void *)mt2_qi;
        g_mt2_vtbl[1] = (void *)mt2_addref;
        g_mt2_vtbl[2] = (void *)mt2_release;
        g_mt2_vtbl[3] = (void *)mt2_getdev;
        g_mt2_vtbl[10] = (void *)mt2_getdesc;
        MockTex2D mt2 = { g_mt2_vtbl, 1, d3d, 0, 0 };
        MockQiObj mq0 = { g_mq_vtbl, 1, (IUnknown *)&mt2, &IID_ID3D11Texture2D_L, NULL, 0, NULL, 0, 0 };
        MockQiObj mq1 = { g_mq_vtbl, 1, NULL, &IID_ID3D11Texture2D_L, NULL, 0, NULL, 0, 1 };
        IUnknown *dc2_live = NULL;
        IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2_live);
        if (dc2_live) {
            H16B3Args a = { 4, dc2_live, &mq0, &mq1, out_page, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(run_h16b3, &a, &sn);
            CHECK(caught && sn.code == 0xE0001603u && mt2.refs == 1,
                  "H16B-3e(ii) unwind tex[0] release: caught=%d code=%#lx mt2.refs=%ld (want 1)",
                  caught, (unsigned long)sn.code, (long)mt2.refs);
            REL(dc2_live);
        }

        /* R1: short-vtable tex, NULL dd in CreateDxgiSurfaceRenderTarget, and AppCall+SEH unwind in tex_desc/device_of */
        memset(g_mt2_short_vtbl, 0, sizeof g_mt2_short_vtbl);
        g_mt2_short_vtbl[0] = (void *)mt2_qi;
        g_mt2_short_vtbl[1] = (void *)mt2_addref;
        g_mt2_short_vtbl[2] = (void *)mt2_release;
        MockTex2D short_tex = { g_mt2_short_vtbl, 1, NULL, 0, 0 };
        MockQiObj mq_short = { g_mq_vtbl, 1, (IUnknown *)&short_tex, &IID_ID3D11Texture2D_L, NULL, 0, NULL, 0, 0 };
        ID2D1Bitmap *sh_bm = NULL;
        static const GUID IID_IDXGISurface_L = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
        hr = ID2D1RenderTarget_CreateSharedBitmap((ID2D1RenderTarget *)dc, &IID_IDXGISurface_L, &mq_short, NULL, &sh_bm);
        CHECK(hr == E_INVALIDARG && short_tex.refs == 1, "R1a CreateSharedBitmap short tex vtable: hr=%#lx refs=%ld", (unsigned long)hr, (long)short_tex.refs);
        ID2D1Bitmap1 *bm1 = NULL;
        hr = dc->lpVtbl->CreateBitmapFromDxgiSurface(dc, (IDXGISurface *)&mq_short, NULL, &bm1);
        CHECK(hr == E_INVALIDARG && short_tex.refs == 1, "R1a CreateBitmapFromDxgiSurface short tex vtable: hr=%#lx refs=%ld", (unsigned long)hr, (long)short_tex.refs);
        D2D1_RENDER_TARGET_PROPERTIES rp_r1 = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, 0, D2D1_FEATURE_LEVEL_DEFAULT };
        ID2D1RenderTarget *dx_rt = NULL;
        hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget((ID2D1Factory *)fac, (IDXGISurface *)&mq_short, &rp_r1, &dx_rt);
        CHECK(hr == E_INVALIDARG && short_tex.refs == 1, "R1a CreateDxgiSurfaceRenderTarget short tex vtable: hr=%#lx refs=%ld", (unsigned long)hr, (long)short_tex.refs);

        /* R1b: NULL device from GetDevice in CreateDxgiSurfaceRenderTarget must return E_INVALIDARG (no NULL deref) + AppCall Win32 in GetDevice */
        MockTex2D null_dev_tex = { g_mt2_vtbl, 1, NULL, 1, 0 };
        MockQiObj mq_nulldev = { g_mq_vtbl, 1, (IUnknown *)&null_dev_tex, &IID_ID3D11Texture2D_L, NULL, 0, NULL, 0, 0 };
        hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget((ID2D1Factory *)fac, (IDXGISurface *)&mq_nulldev, &rp_r1, &dx_rt);
        CHECK(hr == E_INVALIDARG && null_dev_tex.refs == 1, "R1b CreateDxgiSurfaceRenderTarget NULL dd: hr=%#lx refs=%ld", (unsigned long)hr, (long)null_dev_tex.refs);

        /* R1c: SEH unwind in GetDesc (GDI_COMPATIBLE) releases tex without leak */
        MockTex2D raise_desc_tex = { g_mt2_vtbl, 1, d3d, 1, 1 };
        MockQiObj mq_rdesc = { g_mq_vtbl, 1, (IUnknown *)&raise_desc_tex, &IID_ID3D11Texture2D_L, NULL, 0, NULL, 0, 0 };
        set_page_rw(out_page);
        H16B3Args a_r1c = { 6, fac, &mq_rdesc, NULL, out_page, S_OK };
        struct seh_node sn_r1c = { 0, 0 };
        int caught_r1c = seh_call(run_h16b3, &a_r1c, &sn_r1c);
        CHECK(caught_r1c && sn_r1c.code == 0xE0001611u && raise_desc_tex.refs == 1,
              "R1c CreateDxgiSurfaceRenderTarget GDI GetDesc unwind: caught=%d code=%#lx refs=%ld",
              caught_r1c, (unsigned long)sn_r1c.code, (long)raise_desc_tex.refs);
        hr = ID2D1RenderTarget_CreateSharedBitmap((ID2D1RenderTarget *)dc, &IID_IDXGISurface_L, &mq_nulldev, NULL, &sh_bm);
        CHECK(FAILED(hr) && null_dev_tex.refs == 1, "R1c CreateSharedBitmap AppCall device_of: hr=%#lx refs=%ld", (unsigned long)hr, (long)null_dev_tex.refs);
        hr = dc->lpVtbl->CreateBitmapFromDxgiSurface(dc, (IDXGISurface *)&mq_nulldev, NULL, &bm1);
        CHECK(FAILED(hr) && null_dev_tex.refs == 1, "R1c CreateBitmapFromDxgiSurface AppCall device_of: hr=%#lx refs=%ld", (unsigned long)hr, (long)null_dev_tex.refs);
    }

    /* ---- H16B-3f: DCFront::CreateTransformedImageSource ComPin + tt_poke ---- */
    {
        IUnknown *dc2_live = NULL;
        IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2_live);
        ID2D1DeviceContext *tmp_dc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&tmp_dc);
        IUnknown *dc2_tmp = NULL;
        if (tmp_dc) {
            IUnknown_QueryInterface((IUnknown *)tmp_dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2_tmp);
            IUnknown_Release((IUnknown *)tmp_dc);
        }
        if (dc2_live && dc2_tmp) {
            MockWicSrc mws = { g_mws_vtbl, 1, NULL, 0, NULL, 0, NULL };
            IUnknown *img = NULL;
            typedef HRESULT (WINAPI *fn_t)(void *, void *, UINT32, UINT32, void **);
            hr = ((fn_t)SLOT(dc2_live, S_CREATE_IMG_WIC))(dc2_live, &mws, 2 /* CACHE_ON_DEMAND */, D2D1_ALPHA_MODE_PREMULTIPLIED, (void **)&img);
            CHECK(SUCCEEDED(hr) && img != NULL, "H16B-3f base WIC image source hr=%#lx", (unsigned long)hr);
            if (img) {
                mws.rel_on_getsize = dc2_tmp;
                mws.page_to_ro_getsize = out_page;
                set_page_rw(out_page);
                H16B3Args a = { 5, dc2_tmp, img, NULL, out_page, S_OK };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(run_h16b3, &a, &sn);
                CHECK(!caught && a.hr == E_POINTER && mws.rem_getsize >= 1,
                      "H16B-3f CreateTransformedImageSource: caught=%d hr=%#lx rem=%lu",
                      caught, (unsigned long)a.hr, (unsigned long)mws.rem_getsize);
                set_page_rw(out_page);
                REL(img);
            }
        }
        REL(dc2_live);
    }

    /* ---- H16B-5: Custom effect & transform graph SEH unwind ref leaks + tt_poke ---- */
    {
        static const WCHAR xml[] =
            L"<?xml version='1.0'?><Effect>"
            L"<Property name='DisplayName' type='string' value='H16B5'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='T'/>"
            L"<Property name='Description' type='string' value='T'/>"
            L"<Inputs><Input name='Source'/></Inputs>"
            L"</Effect>";
        typedef HRESULT (WINAPI *reg_t)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
        typedef HRESULT (WINAPI *unreg_t)(void *, const GUID *);
        hr = ((reg_t)SLOT(fac, S_FAC1_REG_FX))(fac, &CLSID_H16B_CustomFx, xml, NULL, 0, (void *)h5_factory);
        CHECK(hr == S_OK, "H16B-5 RegisterEffectFromString hr=%#lx", (unsigned long)hr);
        if (hr == S_OK) {
            /* 5a: raise in unk->QI -> unk must be released (refs == 0) */
            g_h5_factory_trig = H5_RAISE_UNK_QI;
            g_h5_factory_ro = NULL;
            set_page_rw(out_page);
            H16B5Args a = { 0, dc, NULL, NULL, NULL, NULL, out_page, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(run_h16b5, &a, &sn);
            CHECK(caught && g_h5_impl && g_h5_impl->refs == 0,
                  "H16B-5a unwind in unk->QI: caught=%d refs=%ld (want 0)", caught, g_h5_impl ? (long)g_h5_impl->refs : -1L);

            /* 5b: raise in impl->Initialize -> ce + impl must be released (refs == 0) */
            g_h5_factory_trig = H5_RAISE_INIT;
            memset(&sn, 0, sizeof sn);
            caught = seh_call(run_h16b5, &a, &sn);
            CHECK(caught && g_h5_impl && g_h5_impl->refs == 0,
                  "H16B-5b unwind in impl->Initialize: caught=%d refs=%ld (want 0)", caught, g_h5_impl ? (long)g_h5_impl->refs : -1L);

            /* 5c: impl->Initialize flips out_page RO -> E_POINTER, no crash, impl refs == 0 */
            g_h5_factory_trig = H5_RO_OUT_INIT;
            g_h5_factory_ro = out_page;
            set_page_rw(out_page);
            a.hr = S_OK;
            memset(&sn, 0, sizeof sn);
            caught = seh_call(run_h16b5, &a, &sn);
            if (g_h5_impl && g_h5_impl->saved_graph) { REL(g_h5_impl->saved_graph); }
            CHECK(!caught && a.hr == E_POINTER && g_h5_impl && g_h5_impl->refs == 0,
                  "H16B-5c RO out in CreateEffect: caught=%d hr=%#lx refs=%ld (want 0)",
                  caught, (unsigned long)a.hr, g_h5_impl ? (long)g_h5_impl->refs : -1L);
            set_page_rw(out_page);

            /* Create live custom effect for graph & render tests */
            g_h5_factory_trig = H5_NONE;
            g_h5_factory_ro = NULL;
            ID2D1Effect *fx = NULL;
            hr = dc->lpVtbl->CreateEffect(dc, &CLSID_H16B_CustomFx, &fx);
            CHECK(SUCCEEDED(hr) && fx && g_h5_impl && g_h5_impl->saved_graph, "H16B-5 live effect hr=%#lx", (unsigned long)hr);
            if (fx && g_h5_impl && g_h5_impl->saved_graph) {
                void *graph = g_h5_impl->saved_graph;
                H5Node n1 = { g_h5_node_vtbl, 1, 0, H5_NONE, NULL, NULL, NULL, 0 };
                H5Node n2 = { g_h5_node_vtbl, 1, 0, H5_NONE, NULL, NULL, NULL, 0 };
                H5Node ns = { g_h5_node_vtbl, 1, 1, H5_NONE, NULL, NULL, NULL, 0 };
                g_h5_node1 = &n1; g_h5_node2 = &n2;

                /* 5d: SetSingleTransformNode unwinds in GetInputCount & SetDrawInfo */
                n1.trig = H5_RAISE_TN_GETINPUT;
                a = (H16B5Args){ 1, dc, graph, fx, &n1, NULL, out_page, S_OK };
                caught = seh_call(run_h16b5, &a, &sn);
                CHECK(caught && n1.refs == 1, "H16B-5d(i) SetSingleTransformNode GetInputCount unwind: caught=%d refs=%ld", caught, (long)n1.refs);

                n1.trig = H5_RAISE_DT_SETDRAWINFO;
                caught = seh_call(run_h16b5, &a, &sn);
                CHECK(caught && n1.refs == 1, "H16B-5d(ii) SetSingleTransformNode SetDrawInfo unwind: caught=%d refs=%ld", caught, (long)n1.refs);

                /* 5e: AddNode unwinds in SetDrawInfo */
                ((void (WINAPI *)(void *))SLOT(graph, 10))(graph); /* Clear */
                n1.trig = H5_RAISE_DT_SETDRAWINFO;
                a.op = 2;
                caught = seh_call(run_h16b5, &a, &sn);
                CHECK(caught && n1.refs == 1, "H16B-5e AddNode SetDrawInfo unwind: caught=%d refs=%ld", caught, (long)n1.refs);

                /* Add n1 and n2 cleanly, then test ConnectNode & ConnectToEffectInput unwinds */
                n1.trig = H5_NONE; n2.trig = H5_NONE;
                CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 5))(graph, &n1) == S_OK, "H16B-5 add n1");
                CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 5))(graph, &n2) == S_OK, "H16B-5 add n2");
                LONG n1_base = n1.refs, n2_base = n2.refs;

                /* 5f: ConnectNode unwind in n2->GetInputCount */
                n2.trig = H5_RAISE_TN_GETINPUT;
                a = (H16B5Args){ 3, dc, graph, fx, &n1, &n2, out_page, S_OK };
                caught = seh_call(run_h16b5, &a, &sn);
                CHECK(caught && n1.refs == n1_base && n2.refs == n2_base,
                      "H16B-5f ConnectNode unwind: caught=%d n1=%ld(want %ld) n2=%ld(want %ld)",
                      caught, (long)n1.refs, (long)n1_base, (long)n2.refs, (long)n2_base);

                /* 5g: ConnectToEffectInput unwind in n1->GetInputCount */
                n2.trig = H5_NONE; n1.trig = H5_RAISE_TN_GETINPUT;
                a = (H16B5Args){ 4, dc, graph, fx, &n1, NULL, out_page, S_OK };
                caught = seh_call(run_h16b5, &a, &sn);
                CHECK(caught && n1.refs == n1_base,
                      "H16B-5g ConnectToEffectInput unwind: caught=%d n1=%ld(want %ld)", caught, (long)n1.refs, (long)n1_base);

                /* Set ns (SourceTransform) as single node and test bounds / invalidate / required / draw unwinds */
                n1.trig = H5_NONE;
                CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 4))(graph, &ns) == S_OK, "H16B-5 set single ns");
                LONG ns_base = ns.refs;

                /* Set target bitmap on dc for DrawImage & bounds */
                ID2D1Bitmap1 *rt_bmp = NULL;
                D2D1_BITMAP_PROPERTIES1 rbp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
                hr = dc->lpVtbl->CreateBitmap(dc, (D2D1_SIZE_U){ 16, 16 }, NULL, 0, &rbp, &rt_bmp);
                CHECK(SUCCEEDED(hr) && rt_bmp, "H16B-5 rt_bmp");
                if (rt_bmp) {
                    dc->lpVtbl->SetTarget(dc, (ID2D1Image *)rt_bmp);

                    /* 5h: custom_effect_bounds unwind */
                    ns.trig = H5_RAISE_TR_MAP_IN_TO_OUT;
                    a = (H16B5Args){ 5, dc, graph, fx, NULL, NULL, out_page, S_OK };
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && ns.refs == ns_base, "H16B-5h bounds unwind: caught=%d refs=%ld(want %ld)", caught, (long)ns.refs, (long)ns_base);

                    /* 5i: custom_effect_invalidate unwind */
                    ns.trig = H5_RAISE_TR_MAP_INVALID;
                    a.op = 6;
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && ns.refs == ns_base, "H16B-5i invalidate unwind: caught=%d refs=%ld(want %ld)", caught, (long)ns.refs, (long)ns_base);

                    /* 5j: custom_effect_required unwind */
                    ns.trig = H5_RAISE_TR_MAP_OUT_TO_IN;
                    a.op = 7;
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && ns.refs == ns_base, "H16B-5j required unwind: caught=%d refs=%ld(want %ld)", caught, (long)ns.refs, (long)ns_base);

                    /* 5k: custom_effect_draw unwind in MapOutputRectToInputRects & SourceTransform::Draw */
                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                    ns.trig = H5_RAISE_TR_MAP_OUT_TO_IN;
                    a.op = 8;
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && ns.refs == ns_base, "H16B-5k(i) draw MapOutToIn unwind: caught=%d refs=%ld(want %ld)", caught, (long)ns.refs, (long)ns_base);

                    ns.trig = H5_RAISE_ST_DRAW;
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && ns.refs == ns_base, "H16B-5k(ii) draw SourceTransform::Draw unwind: caught=%d refs=%ld(want %ld)", caught, (long)ns.refs, (long)ns_base);
                    (void)ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);

                    /* R2: SEH unwind during nr_pin.reset() (graph cleared inside QI) must NOT leak tr */
                    for (int op = 5; op <= 7; op++) {
                        ns.trig = H5_NONE;
                        ns.raise_on_rel = 0;
                        ns.clear_graph_on_qi = NULL;
                        CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 4))(graph, &ns) == S_OK, "R2 set single ns op=%d", op);
                        ns.clear_graph_on_qi = graph;
                        a = (H16B5Args){ op, dc, graph, fx, NULL, NULL, out_page, S_OK };
                        memset(&sn, 0, sizeof sn);
                        caught = seh_call(run_h16b5, &a, &sn);
                        CHECK(caught && sn.code == 0xE0001612u && ns.refs == 1,
                              "R2 nr_pin.reset() unwind tr leak op=%d: caught=%d code=%#lx ns.refs=%ld (want 1)",
                              op, caught, (unsigned long)sn.code, (long)ns.refs);
                    }
                    /* R3: SEH unwind during tn->Release() in RemoveNode & SetOutputNode must NOT leak NodeRef */
                    ((void (WINAPI *)(void *))SLOT(graph, 10))(graph); /* Clear */
                    n1.trig = H5_NONE; n2.trig = H5_NONE;
                    CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 5))(graph, &n1) == S_OK, "R3 add n1");
                    CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 7))(graph, &n1) == S_OK, "R3 set output n1");
                    n1.raise_on_rel = 1;
                    a = (H16B5Args){ 9, dc, graph, fx, &n1, NULL, out_page, S_OK };
                    memset(&sn, 0, sizeof sn);
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && sn.code == 0xE0001612u && n1.refs == 1,
                          "R3 RemoveNode unwind dead_node/dead_out leak: caught=%d code=%#lx n1.refs=%ld (want 1)",
                          caught, (unsigned long)sn.code, (long)n1.refs);

                    CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 5))(graph, &n1) == S_OK, "R3b add n1");
                    CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 5))(graph, &n2) == S_OK, "R3b add n2");
                    CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(graph, 7))(graph, &n1) == S_OK, "R3b set output n1");
                    n2.raise_on_rel = 1;
                    a = (H16B5Args){ 10, dc, graph, fx, &n2, NULL, out_page, S_OK };
                    memset(&sn, 0, sizeof sn);
                    caught = seh_call(run_h16b5, &a, &sn);
                    CHECK(caught && sn.code == 0xE0001612u && n1.refs == 2,
                          "R3b SetOutputNode unwind old_out leak: caught=%d code=%#lx n1.refs=%ld (want 2)",
                          caught, (unsigned long)sn.code, (long)n1.refs);

                    /* ---- H16B-12 (D2D1): fast rounded-rect huge center & infinite hw ---- */
                    ID2D1SolidColorBrush *br = NULL;
                    D2D1_COLOR_F col = { 1.f, 0.f, 0.f, 1.f };
                    if (SUCCEEDED(ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &br)) && br) {
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                        D2D1_MATRIX_3X2_F huge_xf = { { { 1.f, 0.f, 0.f, 1.f, 1e20f, 1e20f } } };
                        ID2D1RenderTarget_SetTransform((ID2D1RenderTarget *)dc, &huge_xf);
                        D2D1_ROUNDED_RECT rr = { { 0.f, 0.f, 10.f, 10.f }, 2.f, 2.f };
                        ID2D1RenderTarget_FillRoundedRectangle((ID2D1RenderTarget *)dc, &rr, (ID2D1Brush *)br);
                        ID2D1RenderTarget_DrawRoundedRectangle((ID2D1RenderTarget *)dc, &rr, (ID2D1Brush *)br, 2.f, NULL);
                        D2D1_MATRIX_3X2_F scale_xf = { { { 10.f, 0.f, 0.f, 10.f, 0.f, 0.f } } };
                        ID2D1RenderTarget_SetTransform((ID2D1RenderTarget *)dc, &scale_xf);
                        ID2D1RenderTarget_DrawRoundedRectangle((ID2D1RenderTarget *)dc, &rr, (ID2D1Brush *)br, 1e38f, NULL);
                        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                        CHECK(hr == S_OK, "H16B-12 D2D1 extreme rounded-rect EndDraw hr=%#lx", (unsigned long)hr);
                        REL(br);
                    }
                    dc->lpVtbl->SetTarget(dc, NULL);
                    REL(rt_bmp);
                }
                ((void (WINAPI *)(void *))SLOT(graph, 10))(graph); /* Clear */
                REL(g_h5_impl->saved_graph);
                REL(fx);
                CHECK(n1.refs == 1 && n2.refs == 1 && ns.refs == 1,
                      "H16B-5 cleanup node refs: n1=%ld n2=%ld ns=%ld", (long)n1.refs, (long)n2.refs, (long)ns.refs);
            }
            ((unreg_t)SLOT(fac, S_FAC1_UNREG_FX))(fac, &CLSID_H16B_CustomFx);
        }
    }

    REL(tex);
    REL(dc);
    REL(d2dev);
    REL(fac);
    REL(dxgidev);
    REL(d3dctx);
    REL(d3d);
}

/* =========================================================================
 * 4. H16B-11: DComp Animation Curve COW edit()/Reset()
 * ========================================================================= */
static void test_h16b_11_dcomp(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    if (!hdc) return;
    typedef HRESULT (WINAPI *create_t)(void *, const GUID *, void **);
    create_t pCreate = (create_t)(void *)GetProcAddress(hdc, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "H16B-11 DCompositionCreateDevice export");
    if (!pCreate) return;
    void *dev = NULL;
    HRESULT hr = pCreate(NULL, &IID_IDCompDevice_L, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "H16B-11 DCompositionCreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) return;

    /* IDCompositionDevice: slot 3 Commit, slot 7 CreateVisual, slot 25 CreateAnimation */
    void *vis = NULL, *anim = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))SLOT(dev, 7))(dev, &vis);
    CHECK(SUCCEEDED(hr) && vis, "H16B-11 CreateVisual hr=%#lx", (unsigned long)hr);
    hr = ((HRESULT (WINAPI *)(void *, void **))SLOT(dev, 25))(dev, &anim);
    CHECK(SUCCEEDED(hr) && anim, "H16B-11 CreateAnimation hr=%#lx", (unsigned long)hr);
    if (vis && anim) {
        /* IDCompositionAnimation: slot 3 Reset, 4 SetAbsoluteBeginTime, 5 AddCubic */
        CHECK(((HRESULT (WINAPI *)(void *, double, float, float, float, float))SLOT(anim, 5))(anim, 0.0, 1.0f, 0.0f, 0.0f, 0.0f) == S_OK, "H16B-11 AddCubic 1");
        /* IDCompositionVisual: slot 3 SetOffsetX(animation) shares Curve (use_count > 1) */
        CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(vis, 3))(vis, anim) == S_OK, "H16B-11 SetOffsetX(anim)");
        /* Now edit() COW runs via try_make_shared */
        CHECK(((HRESULT (WINAPI *)(void *, double, float, float, float, float))SLOT(anim, 5))(anim, 1.0, 2.0f, 0.0f, 0.0f, 0.0f) == S_OK, "H16B-11 AddCubic COW");
        CHECK(((HRESULT (WINAPI *)(void *, void *))SLOT(vis, 3))(vis, anim) == S_OK, "H16B-11 SetOffsetX(anim) 2");
        CHECK(((HRESULT (WINAPI *)(void *, INT64))SLOT(anim, 4))(anim, 12345) == S_OK, "H16B-11 SetAbsoluteBeginTime COW");
        CHECK(((HRESULT (WINAPI *)(void *))SLOT(anim, 3))(anim) == S_OK, "H16B-11 Reset");
        CHECK(((HRESULT (WINAPI *)(void *))SLOT(dev, 3))(dev) == S_OK, "H16B-11 Commit");
    }
    REL(anim);
    REL(vis);
    REL(dev);
}

/* =========================================================================
 * 5. H16B-1: hook_glass_d3d (run via "glass" mode under Wayland)
 * ========================================================================= */
static BOOL write_synth_d3d9_dll(const WCHAR *path, BOOL nx_export)
{
    unsigned char buf[0x600];
    memset(buf, 0, sizeof buf);
    buf[0] = 'M'; buf[1] = 'Z';
    *(DWORD *)(buf + 0x3C) = 0x80;
    memcpy(buf + 0x80, "PE\0\0", 4);
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(buf + 0x84);
#ifdef _WIN64
    fh->Machine = 0x8664;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    IMAGE_OPTIONAL_HEADER64 *oh = (IMAGE_OPTIONAL_HEADER64 *)(fh + 1);
    oh->Magic = 0x020B;
    oh->ImageBase = 0x181000000ULL;
#else
    fh->Machine = 0x014C;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(fh + 1);
    oh->Magic = 0x010B;
    oh->ImageBase = 0x11000000u;
#endif
    fh->NumberOfSections = 2;
    oh->AddressOfEntryPoint = 0x1000;
    oh->SectionAlignment = 0x1000;
    oh->FileAlignment = 0x200;
    oh->MajorOperatingSystemVersion = 6;
    oh->MajorSubsystemVersion = 6;
    oh->SizeOfImage = 0x3000;
    oh->SizeOfHeaders = 0x200;
    oh->Subsystem = 3;
    oh->DllCharacteristics = 0x0140;
    oh->NumberOfRvaAndSizes = 16;
    oh->DataDirectory[0].VirtualAddress = 0x2000;
    oh->DataDirectory[0].Size = 0xA4;

    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((unsigned char *)oh + fh->SizeOfOptionalHeader);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x100;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x200;
    sec[0].Characteristics = 0x60000020u;

    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x400;
    sec[1].Characteristics = 0xC0000040u;

    /* .text @ 0x200: DllMain (0x1000), Direct3DCreate9Ex tail-jump via [0x2100] (0x1020), Direct3DCreate9 returns NULL (0x1040) */
#ifdef _WIN64
    static const unsigned char dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    /* jmp qword ptr [rip + (0x2100 - 0x1026)] = [rip + 0x10DA] */
    static const unsigned char c9ex[] = { 0xFF, 0x25, 0xDA, 0x10, 0x00, 0x00 };
    static const unsigned char c9[]   = { 0x31, 0xC0, 0xC3 };
#else
    static const unsigned char dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
    /* call +0; pop eax; jmp dword ptr [eax + (0x2100 - 0x1025)] = [eax + 0x10DB] */
    static const unsigned char c9ex[] = { 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xFF, 0xA0, 0xDB, 0x10, 0x00, 0x00 };
    static const unsigned char c9[]   = { 0x31, 0xC0, 0xC2, 0x04, 0x00 };
#endif
    memcpy(buf + 0x200, dm, sizeof dm);
    memcpy(buf + 0x220, c9ex, sizeof c9ex);
    memcpy(buf + 0x240, c9, sizeof c9);

    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(buf + 0x400);
    ed->Name = 0x2060;
    ed->Base = 1;
    ed->NumberOfFunctions = 3;
    ed->NumberOfNames = 3;
    ed->AddressOfFunctions = 0x2030;
    ed->AddressOfNames = 0x2040;
    ed->AddressOfNameOrdinals = 0x2050;
    DWORD *eats = (DWORD *)(buf + 0x430);
    eats[0] = nx_export ? 0x20B0u : 0x1040u; /* Direct3DCreate9 */
    eats[1] = nx_export ? 0x20B0u : 0x1020u; /* Direct3DCreate9Ex */
    eats[2] = 0x2100u;                       /* g_cb */
    DWORD *names = (DWORD *)(buf + 0x440);
    names[0] = 0x2070u;
    names[1] = 0x2084u;
    names[2] = 0x209Cu;
    WORD *ords = (WORD *)(buf + 0x450);
    ords[0] = 0; ords[1] = 1; ords[2] = 2;
    memcpy(buf + 0x460, "d3d9.dll", 9);
    memcpy(buf + 0x470, "Direct3DCreate9", 16);
    memcpy(buf + 0x484, "Direct3DCreate9Ex", 18);
    memcpy(buf + 0x49C, "g_cb", 5);
    buf[0x4B0] = 0xC3; /* NX ret in .data */

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof buf, &wr, NULL) && wr == sizeof buf;
    CloseHandle(hf);
    return ok;
}

static volatile int g_glass_cb_calls = 0;
static volatile uintptr_t g_glass_seen_out = 0;
static volatile int g_glass_raise = 0;

static HRESULT WINAPI glass_c9ex_cb(UINT sdk, void **out)
{
    (void)sdk;
    g_glass_cb_calls++;
    g_glass_seen_out = (uintptr_t)out;
    /* Exercise Win32 call inside tt::AppCall */
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    if (ev) { WaitForSingleObject(ev, 0); CloseHandle(ev); }
    SetLastError(0xDEADu);
    if (g_glass_raise) RaiseException(0xE0001601u, 0, 0, NULL);
    if (out) *out = NULL;
    return E_FAIL;
}

typedef HRESULT (WINAPI *pfn_DwmExtend)(HWND, const MARGINS *);
static pfn_DwmExtend g_pDwmExtend = NULL;
typedef struct { HWND hwnd; MARGINS m; HRESULT hr; } GlassCallArgs;
static void run_glass_call(void *arg)
{
    GlassCallArgs *a = (GlassCallArgs *)arg;
    a->hr = g_pDwmExtend(a->hwnd, &a->m);
}

static void pump_glass(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    MSG msg;
    while ((LONG)(end - GetTickCount()) > 0) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(1);
    }
}

static void test_h16b_1_glass(void)
{
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    g_pDwmExtend = hdwm ? (pfn_DwmExtend)(void *)GetProcAddress(hdwm, "DwmExtendFrameIntoClientArea") : NULL;
    CHECK(g_pDwmExtend != NULL, "H16B-1 DwmExtendFrameIntoClientArea export");
    if (!g_pDwmExtend) return;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16B1GlassWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H16B1GlassWnd", L"H16B1", WS_POPUP | WS_VISIBLE,
                                10, 10, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H16B-1 CreateWindowExW");
    if (!hwnd) return;
    pump_glass(20);

    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dir, L"%sh16b1_d3d9_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(path, L"%s\\d3d9.dll", dir);

    /* 1a: NX exports must be skipped cleanly by tt_code_callable */
    CHECK(write_synth_d3d9_dll(path, TRUE), "H16B-1a write NX d3d9.dll");
    HMODULE h1 = LoadLibraryW(path);
    CHECK(h1 != NULL, "H16B-1a LoadLibraryW NX d3d9.dll");
    if (h1) {
        SetLastError(0x16B1u);
        GlassCallArgs a = { hwnd, { 1, 1, 1, 1 }, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(run_glass_call, &a, &sn);
        DWORD gle = GetLastError();
        CHECK(!caught && a.hr == S_OK && gle == 0x16B1u,
              "H16B-1a NX d3d9.dll glass: caught=%d hr=%#lx gle=%#lx", caught, (unsigned long)a.hr, (unsigned long)gle);
        FreeLibrary(h1);
        CHECK(GetModuleHandleW(L"d3d9.dll") == NULL, "H16B-1a d3d9.dll unloaded cleanly");
    }
    DeleteFileW(path);

    /* 1b: Executable export -> AppCall + GuestScratch + SEH unwind restores LastError, glass_hooking, & module ref */
    CHECK(write_synth_d3d9_dll(path, FALSE), "H16B-1b write exec d3d9.dll");
    HMODULE h2 = LoadLibraryW(path);
    CHECK(h2 != NULL, "H16B-1b LoadLibraryW exec d3d9.dll");
    if (h2) {
        void **slot = (void **)(void *)GetProcAddress(h2, "g_cb");
        CHECK(slot != NULL, "H16B-1b g_cb export");
        if (slot) {
            *slot = (void *)glass_c9ex_cb;
            g_glass_cb_calls = 0;
            g_glass_seen_out = 0;
            g_glass_raise = 1;
            SetLastError(0x16B2u);
            GlassCallArgs a = { hwnd, { -1, -1, -1, -1 }, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(run_glass_call, &a, &sn);
            DWORD gle = GetLastError();
            CHECK(caught && sn.code == 0xE0001601u && g_glass_cb_calls == 1,
                  "H16B-1b SEH unwind: caught=%d code=%#lx calls=%d", caught, (unsigned long)sn.code, g_glass_cb_calls);
            CHECK(gle == 0x16B2u, "H16B-1b LastError restored on SEH unwind: gle=%#lx (want 0x16B2)", (unsigned long)gle);
#ifdef __i386__
            CHECK(g_glass_seen_out != 0 && g_glass_seen_out <= 0x7FFEFFFFu,
                  "H16B-1b GuestScratch out-ptr <= 0x7FFEFFFF on non-LAA i386: %#lx", (unsigned long)g_glass_seen_out);
#endif
        }
        FreeLibrary(h2);
        CHECK(GetModuleHandleW(L"d3d9.dll") == NULL, "H16B-1b d3d9.dll ref NOT leaked on SEH unwind");
    }
    DeleteFileW(path);
    RemoveDirectoryW(dir);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "glass") == 0) {
        test_h16b_1_glass();
        if (!g_fail) printf("TEST_H16B_D2D_1440 GLASS OK (%ld checks)\n", (long)g_pass);
        return g_fail ? 1 : 0;
    }

    void *out_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (!out_page) return 1;

    HMODULE hd3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hd3dc != NULL, "LoadLibrary d3dcompiler_47.dll");

    test_h16b_8_9_d3d10(hd3dc);
    test_h16b_6_d3dcompiler(hd3dc, out_page);
    test_h16b_3_4_5_12_d2d1(out_page);
    test_h16b_11_dcomp();

    VirtualFree(out_page, 0, MEM_RELEASE);
    if (!g_fail) printf("TEST_H16B_D2D_1440 OK (%ld checks)\n", (long)g_pass);
    return g_fail ? 1 : 0;
}
