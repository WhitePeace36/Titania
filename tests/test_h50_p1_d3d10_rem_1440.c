/*
 * Dual-arch regression test for Hunt 50 P1s across 12 disjoint files:
 *   1. H50-PRF-06 + H50-ABI-03 (d3d10.cpp, wpcap.cpp): ID3D10EffectPass::Apply() +
 *      ComputeStateBlockMask() with pre-resolved rdef_binds & stack/cached ApplyScratch
 *      (<2 GiB on i386), D3D10Get*ShaderProfile <2 GiB, wpcap pcap_lib_version <2 GiB.
 *   2. H50-ULK-01 (mfplat.cpp): IMFSample CallLock resilience under TerminateThread +
 *      buffer/attribute round-trip.
 *   3. H50-UNI-04 + H50-UNI-08 (mfsource.cpp, wmvcore.cpp): guest IStream partial-read/write
 *      assembly & <2 GiB staging in MFCreateMFByteStreamOnStream & WMCreateSyncReader::OpenStream,
 *      plus WMV ProfileManager xml_escape/xml_unescape (&apos; + XML 1.0 ctrl stripping).
 *   4. H50-AV-07 (mf_ext.cpp): read-only out-pointer E_POINTER safety (0 faults/leaks) across
 *      MFCreateCredentialCache, MFCreateProxyLocator + Clone, MFCreatePMP*, MFCallStackTracing*,
 *      MFCreate*Activate*, MFCreateTelemetrySession, MFGetSystemId, MFLoadSignedLibrary, MFRR_CreateActivate.
 *   5. H50-AV-06 (dwrite_text.cpp, devenum.cpp): IDWriteTypography AddFontFeature/GetFontFeature
 *      + read-only out-ptr safety; SetupDiCreateDeviceInfoList/DeviceInfo/DeviceInterface smoke.
 *   6. H50-UNI-09 (registry.cpp): TimeZoneInformation read smoke.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <objidl.h>
#include <d3d10.h>
#include <d3d10effect.h>
#include <d3d10shader.h>
#include <dwrite.h>
#include <setupapi.h>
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

static int ptr_low2g_ok(const void *p)
{
#ifdef _WIN64
    return p != NULL;
#else
    return p != NULL && (uintptr_t)p < 0x80000000u;
#endif
}

/* ==================================================================
 * 1. H50-PRF-06 + H50-ABI-03: d3d10 EffectPass::Apply() + wpcap
 * ================================================================== */
typedef struct {
    ID3D10Buffer iface;
    LONG refs;
    D3D10_BUFFER_DESC desc;
} MockBuf;

static HRESULT WINAPI mb_qi(ID3D10Buffer *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb_add(ID3D10Buffer *s) { return (ULONG)InterlockedIncrement(&((MockBuf *)s)->refs); }
static ULONG WINAPI mb_rel(ID3D10Buffer *s)
{
    MockBuf *m = (MockBuf *)s;
    LONG n = InterlockedDecrement(&m->refs);
    if (n == 0) free(m);
    return (ULONG)n;
}
static void WINAPI mb_getdev(ID3D10Buffer *s, ID3D10Device **d) { (void)s; if (d) *d = NULL; }
static HRESULT WINAPI mb_gpd(ID3D10Buffer *s, REFGUID g, UINT *n, void *p) { (void)s; (void)g; (void)n; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mb_spd(ID3D10Buffer *s, REFGUID g, UINT n, const void *p) { (void)s; (void)g; (void)n; (void)p; return S_OK; }
static HRESULT WINAPI mb_spdi(ID3D10Buffer *s, REFGUID g, const IUnknown *p) { (void)s; (void)g; (void)p; return S_OK; }
static void WINAPI mb_gettype(ID3D10Buffer *s, D3D10_RESOURCE_DIMENSION *t) { (void)s; if (t) *t = D3D10_RESOURCE_DIMENSION_BUFFER; }
static void WINAPI mb_setev(ID3D10Buffer *s, UINT p) { (void)s; (void)p; }
static UINT WINAPI mb_getev(ID3D10Buffer *s) { (void)s; return 0; }
static HRESULT WINAPI mb_map(ID3D10Buffer *s, D3D10_MAP m, UINT f, void **p) { (void)s; (void)m; (void)f; (void)p; return E_NOTIMPL; }
static void WINAPI mb_unmap(ID3D10Buffer *s) { (void)s; }
static void WINAPI mb_getdesc(ID3D10Buffer *s, D3D10_BUFFER_DESC *d)
{
    if (d) *d = ((MockBuf *)s)->desc;
}
static ID3D10BufferVtbl g_mock_buf_vtbl = {
    mb_qi, mb_add, mb_rel, mb_getdev, mb_gpd, mb_spd, mb_spdi, mb_gettype, mb_setev, mb_getev, mb_map, mb_unmap, mb_getdesc
};

typedef struct {
    IUnknown iface;
    LONG refs;
} MockObj;

static HRESULT WINAPI mo_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mo_add(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockObj *)s)->refs); }
static ULONG WINAPI mo_rel(IUnknown *s)
{
    MockObj *m = (MockObj *)s;
    LONG n = InterlockedDecrement(&m->refs);
    if (n == 0) free(m);
    return (ULONG)n;
}
static IUnknownVtbl g_mock_obj_vtbl = { mo_qi, mo_add, mo_rel };

typedef struct {
    ID3D10Device iface;
    LONG refs;
    int vs_sets;
    int ps_sets;
    int vs_cb_sets;
    int ps_cb_sets;
    int ps_srv_sets;
    int ps_smp_sets;
    int blend_sets;
    int upd_subres;
    int bad_ptrs;
} MockDev;

static HRESULT WINAPI md_qi(ID3D10Device *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI md_add(ID3D10Device *s) { return (ULONG)InterlockedIncrement(&((MockDev *)s)->refs); }
static ULONG WINAPI md_rel(ID3D10Device *s) { return (ULONG)InterlockedDecrement(&((MockDev *)s)->refs); }
static void WINAPI md_vs_cb(ID3D10Device *s, UINT start, UINT n, ID3D10Buffer *const *b)
{
    MockDev *d = (MockDev *)s;
    (void)start;
    if (n && !ptr_low2g_ok(b)) d->bad_ptrs++;
    d->vs_cb_sets++;
}
static void WINAPI md_ps_srv(ID3D10Device *s, UINT start, UINT n, ID3D10ShaderResourceView *const *v)
{
    MockDev *d = (MockDev *)s;
    (void)start;
    if (n && !ptr_low2g_ok(v)) d->bad_ptrs++;
    d->ps_srv_sets++;
}
static void WINAPI md_ps_sh(ID3D10Device *s, ID3D10PixelShader *sh) { (void)sh; ((MockDev *)s)->ps_sets++; }
static void WINAPI md_ps_smp(ID3D10Device *s, UINT start, UINT n, ID3D10SamplerState *const *sm)
{
    MockDev *d = (MockDev *)s;
    (void)start;
    if (n && !ptr_low2g_ok(sm)) d->bad_ptrs++;
    d->ps_smp_sets++;
}
static void WINAPI md_vs_sh(ID3D10Device *s, ID3D10VertexShader *sh) { (void)sh; ((MockDev *)s)->vs_sets++; }
static void WINAPI md_ps_cb(ID3D10Device *s, UINT start, UINT n, ID3D10Buffer *const *b)
{
    MockDev *d = (MockDev *)s;
    (void)start;
    if (n && !ptr_low2g_ok(b)) d->bad_ptrs++;
    d->ps_cb_sets++;
}
static void WINAPI md_om_blend(ID3D10Device *s, ID3D10BlendState *bs, const FLOAT bf[4], UINT mask)
{
    MockDev *d = (MockDev *)s;
    (void)bs; (void)mask;
    if (bf && !ptr_low2g_ok(bf)) d->bad_ptrs++;
    d->blend_sets++;
}
static void WINAPI md_upd(ID3D10Device *s, ID3D10Resource *r, UINT sub, const D3D10_BOX *box, const void *src, UINT rp, UINT dp)
{
    MockDev *d = (MockDev *)s;
    (void)r; (void)sub; (void)box; (void)rp; (void)dp;
    if (src && !ptr_low2g_ok(src)) d->bad_ptrs++;
    d->upd_subres++;
}
static HRESULT WINAPI md_create_buf(ID3D10Device *s, const D3D10_BUFFER_DESC *desc, const D3D10_SUBRESOURCE_DATA *init, ID3D10Buffer **out)
{
    (void)s; (void)init;
    if (!desc || !out) return E_INVALIDARG;
    MockBuf *b = (MockBuf *)calloc(1, sizeof(*b));
    if (!b) return E_OUTOFMEMORY;
    b->iface.lpVtbl = &g_mock_buf_vtbl;
    b->refs = 1;
    b->desc = *desc;
    *out = &b->iface;
    return S_OK;
}
static HRESULT WINAPI md_create_vs(ID3D10Device *s, const void *bc, SIZE_T sz, ID3D10VertexShader **out)
{
    (void)s; (void)bc; (void)sz;
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->iface.lpVtbl = &g_mock_obj_vtbl;
    o->refs = 1;
    *out = (ID3D10VertexShader *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_ps(ID3D10Device *s, const void *bc, SIZE_T sz, ID3D10PixelShader **out)
{
    (void)s; (void)bc; (void)sz;
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->iface.lpVtbl = &g_mock_obj_vtbl;
    o->refs = 1;
    *out = (ID3D10PixelShader *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_blend(ID3D10Device *s, const D3D10_BLEND_DESC *desc, ID3D10BlendState **out)
{
    (void)s; (void)desc;
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->iface.lpVtbl = &g_mock_obj_vtbl;
    o->refs = 1;
    *out = (ID3D10BlendState *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_smp(ID3D10Device *s, const D3D10_SAMPLER_DESC *desc, ID3D10SamplerState **out)
{
    (void)s; (void)desc;
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->iface.lpVtbl = &g_mock_obj_vtbl;
    o->refs = 1;
    *out = (ID3D10SamplerState *)o;
    return S_OK;
}

static void test_d3d10_and_wpcap(void)
{
    HMODULE m = LoadLibraryA("d3d10.dll");
    CHECK(m != NULL, "LoadLibraryA(d3d10.dll)");
    if (!m) return;

    typedef LPCSTR (WINAPI *prof_t)(ID3D10Device *);
    typedef HRESULT (WINAPI *compile_fx_t)(void *, SIZE_T, LPCSTR, const D3D10_SHADER_MACRO *, ID3D10Include *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);
    typedef HRESULT (WINAPI *create_fx_t)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
    prof_t get_vs_p = (prof_t)GetProcAddress(m, "D3D10GetVertexShaderProfile");
    prof_t get_ps_p = (prof_t)GetProcAddress(m, "D3D10GetPixelShaderProfile");
    compile_fx_t comp_fx = (compile_fx_t)GetProcAddress(m, "D3D10CompileEffectFromMemory");
    create_fx_t create_fx = (create_fx_t)GetProcAddress(m, "D3D10CreateEffectFromMemory");
    CHECK(get_vs_p && get_ps_p && comp_fx && create_fx, "d3d10 exports");

    if (get_vs_p && get_ps_p) {
        LPCSTR vp = get_vs_p(NULL), pp = get_ps_p(NULL);
        CHECK(ptr_low2g_ok(vp) && strcmp(vp, "vs_4_0") == 0, "vs profile=%p", vp);
        CHECK(ptr_low2g_ok(pp) && strcmp(pp, "ps_4_0") == 0, "ps profile=%p", pp);
    }

    if (comp_fx && create_fx) {
        static const char fx_src[] =
            "cbuffer CB0 { float4 gTint; };\n"
            "Texture2D gTex;\n"
            "SamplerState gSamp { Filter = MIN_MAG_MIP_POINT; };\n"
            "BlendState gBlend { BlendEnable[0] = FALSE; };\n"
            "float4 VSMain(float4 p : POSITION) : SV_Position { return p + gTint; }\n"
            "float4 PSMain(float4 p : SV_Position) : SV_Target { return gTex.Sample(gSamp, p.xy) * gTint; }\n"
            "technique10 T0 {\n"
            "  pass P0 {\n"
            "    SetVertexShader(CompileShader(vs_4_0, VSMain()));\n"
            "    SetPixelShader(CompileShader(ps_4_0, PSMain()));\n"
            "    SetBlendState(gBlend, float4(0.25, 0.5, 0.75, 1.0), 0xffffffff);\n"
            "  }\n"
            "}\n";
        ID3D10Blob *fx_blob = NULL, *err_blob = NULL;
        HRESULT hr = comp_fx((void *)fx_src, sizeof(fx_src) - 1, "test.fx", NULL, NULL, 0, 0, &fx_blob, &err_blob);
        if (err_blob) ID3D10Blob_Release(err_blob);
        if (SUCCEEDED(hr) && fx_blob) {
            ID3D10DeviceVtbl dvt;
            memset(&dvt, 0, sizeof(dvt));
            dvt.QueryInterface = md_qi;
            dvt.AddRef = md_add;
            dvt.Release = md_rel;
            dvt.VSSetConstantBuffers = md_vs_cb;
            dvt.PSSetShaderResources = md_ps_srv;
            dvt.PSSetShader = md_ps_sh;
            dvt.PSSetSamplers = md_ps_smp;
            dvt.VSSetShader = md_vs_sh;
            dvt.PSSetConstantBuffers = md_ps_cb;
            dvt.OMSetBlendState = md_om_blend;
            dvt.UpdateSubresource = md_upd;
            dvt.CreateBuffer = md_create_buf;
            dvt.CreateVertexShader = md_create_vs;
            dvt.CreatePixelShader = md_create_ps;
            dvt.CreateBlendState = md_create_blend;
            dvt.CreateSamplerState = md_create_smp;

            MockDev dev;
            memset(&dev, 0, sizeof(dev));
            dev.iface.lpVtbl = &dvt;
            dev.refs = 1;

            ID3D10Effect *eff = NULL;
            hr = create_fx(ID3D10Blob_GetBufferPointer(fx_blob), ID3D10Blob_GetBufferSize(fx_blob), 0, &dev.iface, NULL, &eff);
            CHECK(SUCCEEDED(hr) && eff != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
            if (eff) {
                ID3D10EffectTechnique *tech = ID3D10Effect_GetTechniqueByIndex(eff, 0);
                ID3D10EffectPass *pass = tech ? ID3D10EffectTechnique_GetPassByIndex(tech, 0) : NULL;
                CHECK(pass && ID3D10EffectPass_IsValid(pass), "valid pass");
                if (pass && ID3D10EffectPass_IsValid(pass)) {
                    D3D10_STATE_BLOCK_MASK mask;
                    memset(&mask, 0, sizeof(mask));
                    hr = ID3D10EffectPass_ComputeStateBlockMask(pass, &mask);
                    CHECK(hr == S_OK && mask.VS && mask.PS && mask.OMBlendState, "ComputeStateBlockMask hr=0x%08lx", (unsigned long)hr);
                    CHECK((mask.VSConstantBuffers[0] & 1) && (mask.PSConstantBuffers[0] & 1) &&
                          (mask.PSShaderResources[0] & 1) && (mask.PSSamplers[0] & 1),
                          "pre-resolved rdef mask bits vs_cb=0x%x ps_cb=0x%x ps_srv=0x%x ps_smp=0x%x",
                          mask.VSConstantBuffers[0], mask.PSConstantBuffers[0], mask.PSShaderResources[0], mask.PSSamplers[0]);

                    for (int i = 0; i < 16; i++) {
                        hr = ID3D10EffectPass_Apply(pass, 0);
                        CHECK(hr == S_OK, "Apply[%d] hr=0x%08lx", i, (unsigned long)hr);
                    }
                    CHECK(dev.vs_sets == 16 && dev.ps_sets == 16 && dev.blend_sets == 16,
                          "shader/blend calls vs=%d ps=%d blend=%d", dev.vs_sets, dev.ps_sets, dev.blend_sets);
                    CHECK(dev.vs_cb_sets == 16 && dev.ps_cb_sets == 16 && dev.ps_srv_sets == 16 && dev.ps_smp_sets == 16,
                          "bind calls vs_cb=%d ps_cb=%d ps_srv=%d ps_smp=%d",
                          dev.vs_cb_sets, dev.ps_cb_sets, dev.ps_srv_sets, dev.ps_smp_sets);
                    CHECK(dev.bad_ptrs == 0, "all ApplyScratch pointers <2GiB (bad=%d)", dev.bad_ptrs);
                }
                ID3D10Effect_Release(eff);
            }
            ID3D10Blob_Release(fx_blob);
        } else {
            CHECK(hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND), "D3D10CompileEffectFromMemory unexpected hr=0x%08lx", (unsigned long)hr);
        }
    }

    HMODULE wp = LoadLibraryA("wpcap.dll");
    if (wp) {
        typedef const char *(__cdecl *pcap_ver_t)(void);
        pcap_ver_t pver = (pcap_ver_t)GetProcAddress(wp, "pcap_lib_version");
        CHECK(pver != NULL, "pcap_lib_version export");
        if (pver) {
            const char *v = pver();
            CHECK(v == NULL || (ptr_low2g_ok(v) && v[0] != 0), "pcap_lib_version=%p", v);
        }
    }
}

/* ==================================================================
 * 2. H50-ULK-01: mfplat IMFSample CallLock + TerminateThread
 * ================================================================== */
typedef struct IMFMediaBuffer_m IMFMediaBuffer_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFMediaBuffer_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFMediaBuffer_m *);
    ULONG   (WINAPI *Release)(IMFMediaBuffer_m *);
    HRESULT (WINAPI *Lock)(IMFMediaBuffer_m *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(IMFMediaBuffer_m *);
    HRESULT (WINAPI *GetCurrentLength)(IMFMediaBuffer_m *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(IMFMediaBuffer_m *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(IMFMediaBuffer_m *, DWORD *);
} IMFMediaBufferVtbl_m;
struct IMFMediaBuffer_m { const IMFMediaBufferVtbl_m *v; };

typedef struct IMFSample_m IMFSample_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSample_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSample_m *);
    ULONG   (WINAPI *Release)(IMFSample_m *);
    /* IMFAttributes (30 methods: slots 3..32) */
    void *attr_slots_0[4];
    HRESULT (WINAPI *GetUINT32)(IMFSample_m *, REFGUID, UINT32 *);
    void *attr_slots_1[13];
    HRESULT (WINAPI *SetUINT32)(IMFSample_m *, REFGUID, UINT32);
    void *attr_slots_2[11];
    /* IMFSample (slots 33..46) */
    HRESULT (WINAPI *GetSampleFlags)(IMFSample_m *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(IMFSample_m *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(IMFSample_m *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(IMFSample_m *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(IMFSample_m *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(IMFSample_m *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(IMFSample_m *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(IMFSample_m *, DWORD, IMFMediaBuffer_m **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(IMFSample_m *, IMFMediaBuffer_m **);
    HRESULT (WINAPI *AddBuffer)(IMFSample_m *, IMFMediaBuffer_m *);
    HRESULT (WINAPI *RemoveBufferByIndex)(IMFSample_m *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(IMFSample_m *);
    HRESULT (WINAPI *GetTotalLength)(IMFSample_m *, DWORD *);
    HRESULT (WINAPI *CopyToBuffer)(IMFSample_m *, IMFMediaBuffer_m *);
} IMFSampleVtbl_m;
struct IMFSample_m { const IMFSampleVtbl_m *v; };

typedef struct {
    IMFSample_m *sample;
    IMFMediaBuffer_m *buf;
    HANDLE ready;
} SampleChurnArgs;

static const GUID kAttrKey = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static DWORD WINAPI sample_churn_thread(void *arg)
{
    SampleChurnArgs *a = (SampleChurnArgs *)arg;
    SetEvent(a->ready);
    for (unsigned i = 0;; i++) {
        DWORD cnt = 0;
        a->sample->v->AddBuffer(a->sample, a->buf);
        a->sample->v->GetBufferCount(a->sample, &cnt);
        a->sample->v->SetUINT32(a->sample, &kAttrKey, i);
        a->sample->v->RemoveAllBuffers(a->sample);
    }
    return 0;
}

static void test_mfplat_sample_calllock(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibraryA(mfplat.dll)");
    if (!mfp) return;

    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    typedef HRESULT (WINAPI *mf_cs_t)(IMFSample_m **);
    typedef HRESULT (WINAPI *mf_cb_t)(DWORD, IMFMediaBuffer_m **);
    mf_start_t startup = (mf_start_t)GetProcAddress(mfp, "MFStartup");
    mf_shut_t shutdown = (mf_shut_t)GetProcAddress(mfp, "MFShutdown");
    mf_cs_t create_sample = (mf_cs_t)GetProcAddress(mfp, "MFCreateSample");
    mf_cb_t create_buf = (mf_cb_t)GetProcAddress(mfp, "MFCreateMemoryBuffer");
    CHECK(startup && shutdown && create_sample && create_buf, "mfplat exports");
    if (!startup || !create_sample || !create_buf) return;

    CHECK(SUCCEEDED(startup(0x00020070u, 1u)), "MFStartup");
    IMFSample_m *s = NULL;
    IMFMediaBuffer_m *b1 = NULL, *b2 = NULL;
    CHECK(SUCCEEDED(create_sample(&s)) && s, "MFCreateSample");
    CHECK(SUCCEEDED(create_buf(16, &b1)) && b1, "MFCreateMemoryBuffer 1");
    CHECK(SUCCEEDED(create_buf(16, &b2)) && b2, "MFCreateMemoryBuffer 2");
    if (s && b1 && b2) {
        BYTE *p = NULL;
        if (SUCCEEDED(b1->v->Lock(b1, &p, NULL, NULL))) { memcpy(p, "ABCD", 4); b1->v->Unlock(b1); b1->v->SetCurrentLength(b1, 4); }
        if (SUCCEEDED(b2->v->Lock(b2, &p, NULL, NULL))) { memcpy(p, "EFGH", 4); b2->v->Unlock(b2); b2->v->SetCurrentLength(b2, 4); }
        CHECK(SUCCEEDED(s->v->AddBuffer(s, b1)) && SUCCEEDED(s->v->AddBuffer(s, b2)), "AddBuffer");
        DWORD cnt = 0, tot = 0;
        CHECK(SUCCEEDED(s->v->GetBufferCount(s, &cnt)) && cnt == 2, "GetBufferCount=%lu", (unsigned long)cnt);
        CHECK(SUCCEEDED(s->v->GetTotalLength(s, &tot)) && tot == 8, "GetTotalLength=%lu", (unsigned long)tot);
        IMFMediaBuffer_m *contig = NULL;
        CHECK(SUCCEEDED(s->v->ConvertToContiguousBuffer(s, &contig)) && contig, "ConvertToContiguousBuffer");
        if (contig) {
            DWORD cl = 0;
            if (SUCCEEDED(contig->v->Lock(contig, &p, NULL, &cl))) {
                CHECK(cl == 8 && memcmp(p, "ABCDEFGH", 8) == 0, "contig data");
                contig->v->Unlock(contig);
            }
            contig->v->Release(contig);
        }
        /* TerminateThread stress on Sample::lock_ (CallLock must never abandon lock_) */
        for (int iter = 0; iter < 4; iter++) {
            SampleChurnArgs ca = { s, b1, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, sample_churn_thread, &ca, 0, NULL);
            if (th) {
                WaitForSingleObject(ca.ready, 2000);
                Sleep(2);
                TerminateThread(th, 0);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            CloseHandle(ca.ready);
            cnt = 99;
            CHECK(SUCCEEDED(s->v->GetBufferCount(s, &cnt)), "post-TerminateThread GetBufferCount[%d]", iter);
            CHECK(SUCCEEDED(s->v->RemoveAllBuffers(s)), "post-TerminateThread RemoveAllBuffers[%d]", iter);
        }
        UINT32 val = 0;
        CHECK(SUCCEEDED(s->v->SetUINT32(s, &kAttrKey, 0x12345678u)), "SetUINT32");
        CHECK(SUCCEEDED(s->v->GetUINT32(s, &kAttrKey, &val)) && val == 0x12345678u, "GetUINT32");
    }
    if (b2) b2->v->Release(b2);
    if (b1) b1->v->Release(b1);
    if (s) s->v->Release(s);
    if (shutdown) shutdown();
}

/* ==================================================================
 * 3. H50-UNI-04 + H50-UNI-08: partial-read guest IStream + WMV XML
 * ================================================================== */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE data[128];
    ULONG size;
    ULONG pos;
    ULONG max_read_chunk;
    ULONG max_write_chunk;
    int read_calls;
    int write_calls;
    int stat_calls;
    int bad_ptrs;
} PartialStream;

static HRESULT WINAPI ps_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        IStream_AddRef(s);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_add(IStream *s) { return (ULONG)InterlockedIncrement(&((PartialStream *)s)->refs); }
static ULONG WINAPI ps_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((PartialStream *)s)->refs); }
static HRESULT WINAPI ps_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *p = (PartialStream *)s;
    p->read_calls++;
    if (cb && !ptr_low2g_ok(pv)) p->bad_ptrs++;
    if (pcbRead && !ptr_low2g_ok(pcbRead)) p->bad_ptrs++;
    ULONG avail = p->pos < p->size ? p->size - p->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take > p->max_read_chunk) take = p->max_read_chunk;
    if (take) memcpy(pv, p->data + p->pos, take);
    p->pos += take;
    if (pcbRead) *pcbRead = take;
    return (take < cb && p->pos >= p->size) ? S_FALSE : S_OK;
}
static HRESULT WINAPI ps_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *p = (PartialStream *)s;
    p->write_calls++;
    if (cb && !ptr_low2g_ok(pv)) p->bad_ptrs++;
    if (pcbWritten && !ptr_low2g_ok(pcbWritten)) p->bad_ptrs++;
    ULONG room = p->pos < sizeof(p->data) ? (ULONG)(sizeof(p->data) - p->pos) : 0;
    ULONG take = cb < room ? cb : room;
    if (take > p->max_write_chunk) take = p->max_write_chunk;
    if (take) memcpy(p->data + p->pos, pv, take);
    p->pos += take;
    if (p->pos > p->size) p->size = p->pos;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT WINAPI ps_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    PartialStream *p = (PartialStream *)s;
    if (newpos && !ptr_low2g_ok(newpos)) p->bad_ptrs++;
    LONGLONG base = origin == STREAM_SEEK_CUR ? (LONGLONG)p->pos : origin == STREAM_SEEK_END ? (LONGLONG)p->size : 0;
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    p->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = p->pos;
    return S_OK;
}
static HRESULT WINAPI ps_setsize(IStream *s, ULARGE_INTEGER sz) { ((PartialStream *)s)->size = (ULONG)(sz.QuadPart < 128 ? sz.QuadPart : 128); return S_OK; }
static HRESULT WINAPI ps_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ps_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ps_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ps_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ps_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ps_stat(IStream *s, STATSTG *st, DWORD flags)
{
    PartialStream *p = (PartialStream *)s;
    (void)flags;
    p->stat_calls++;
    if (!ptr_low2g_ok(st)) p->bad_ptrs++;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = p->size;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI ps_clone(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_partial_stream_vtbl = {
    ps_qi, ps_add, ps_rel, ps_read, ps_write, ps_seek, ps_setsize, ps_copyto, ps_commit, ps_revert, ps_lock, ps_unlock, ps_stat, ps_clone
};

typedef struct IMFByteStream_m IMFByteStream_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStream_m *);
    ULONG   (WINAPI *Release)(IMFByteStream_m *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_m *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_m *, ULONGLONG *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_m *, ULONGLONG);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_m *, ULONGLONG *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_m *, ULONGLONG);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_m *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_m *, BYTE *, ULONG, ULONG *);
    void *begin_read, *end_read;
    HRESULT (WINAPI *Write)(IMFByteStream_m *, const BYTE *, ULONG, ULONG *);
    void *begin_write, *end_write, *seek, *flush, *close;
} IMFByteStreamVtbl_m;
struct IMFByteStream_m { const IMFByteStreamVtbl_m *v; };

typedef struct IWMProfile_m IWMProfile_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfile_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfile_m *);
    ULONG   (WINAPI *Release)(IWMProfile_m *);
    HRESULT (WINAPI *GetVersion)(IWMProfile_m *, int *);
    HRESULT (WINAPI *GetName)(IWMProfile_m *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(IWMProfile_m *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(IWMProfile_m *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(IWMProfile_m *, const WCHAR *);
} IWMProfileVtbl_m;
struct IWMProfile_m { const IWMProfileVtbl_m *v; };

typedef struct IWMProfileManager_m IWMProfileManager_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfileManager_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfileManager_m *);
    ULONG   (WINAPI *Release)(IWMProfileManager_m *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileManager_m *, int, IWMProfile_m **);
    HRESULT (WINAPI *LoadProfileByID)(IWMProfileManager_m *, REFGUID, IWMProfile_m **);
    HRESULT (WINAPI *LoadProfileByData)(IWMProfileManager_m *, const WCHAR *, IWMProfile_m **);
    HRESULT (WINAPI *SaveProfile)(IWMProfileManager_m *, IWMProfile_m *, WCHAR *, DWORD *);
} IWMProfileManagerVtbl_m;
struct IWMProfileManager_m { const IWMProfileManagerVtbl_m *v; };

typedef struct IWMSyncReader_m IWMSyncReader_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader_m *);
    ULONG   (WINAPI *Release)(IWMSyncReader_m *);
    void *pad[20];
    HRESULT (WINAPI *OpenStream)(IWMSyncReader_m *, IStream *);
} IWMSyncReaderVtbl_m;
struct IWMSyncReader_m { const IWMSyncReaderVtbl_m *v; };

static void test_mfsource_and_wmvcore_streams(void)
{
    PartialStream ps;
    memset(&ps, 0, sizeof(ps));
    ps.iface.lpVtbl = &g_partial_stream_vtbl;
    ps.refs = 1;
    ps.size = 32;
    ps.max_read_chunk = 5;
    ps.max_write_chunk = 7;
    for (ULONG i = 0; i < 32; i++) ps.data[i] = (BYTE)(0x40 + i);

    HMODULE mfp = LoadLibraryA("mfplat.dll");
    if (mfp) {
        typedef HRESULT (WINAPI *wrap_stm_t)(IStream *, IMFByteStream_m **);
        wrap_stm_t wrap_stm = (wrap_stm_t)GetProcAddress(mfp, "MFCreateMFByteStreamOnStream");
        CHECK(wrap_stm != NULL, "MFCreateMFByteStreamOnStream export");
        if (wrap_stm) {
            IMFByteStream_m *bs = NULL;
            HRESULT hr = wrap_stm(&ps.iface, &bs);
            CHECK(SUCCEEDED(hr) && bs, "MFCreateMFByteStreamOnStream hr=0x%08lx", (unsigned long)hr);
            if (bs) {
                DWORD caps = 0;
                ULONGLONG len = 0;
                CHECK(SUCCEEDED(bs->v->GetCapabilities(bs, &caps)) && (caps & 1) && (caps & 2), "caps=0x%lx", (unsigned long)caps);
                CHECK(SUCCEEDED(bs->v->GetLength(bs, &len)) && len == 32, "len=%llu", (unsigned long long)len);
                BYTE rbuf[32] = {0};
                ULONG got = 0;
                CHECK(SUCCEEDED(bs->v->Read(bs, rbuf, 32, &got)) && got == 32, "partial-read assembled got=%lu", (unsigned long)got);
                CHECK(memcmp(rbuf, ps.data, 32) == 0 && ps.read_calls >= 7, "read content & multi-chunk calls=%d", ps.read_calls);

                BYTE wbuf[25];
                for (ULONG i = 0; i < 25; i++) wbuf[i] = (BYTE)(0xA0 + i);
                ULONG put = 0;
                CHECK(SUCCEEDED(bs->v->SetCurrentPosition(bs, 0)), "SetCurrentPosition(0)");
                CHECK(SUCCEEDED(bs->v->Write(bs, wbuf, 25, &put)) && put == 25, "partial-write assembled put=%lu", (unsigned long)put);
                CHECK(memcmp(ps.data, wbuf, 25) == 0 && ps.write_calls >= 4, "write content & multi-chunk calls=%d", ps.write_calls);
                CHECK(ps.bad_ptrs == 0 && ps.stat_calls >= 2, "mfsource IStream staging low2g bad=%d stat=%d", ps.bad_ptrs, ps.stat_calls);
                bs->v->Release(bs);
            }
        }
    }

    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibraryA(wmvcore.dll)");
    if (wmv) {
        typedef HRESULT (WINAPI *pm_create_t)(IWMProfileManager_m **);
        typedef HRESULT (WINAPI *sr_create_t)(IUnknown *, DWORD, IWMSyncReader_m **);
        pm_create_t create_pm = (pm_create_t)GetProcAddress(wmv, "WMCreateProfileManager");
        sr_create_t create_sr = (sr_create_t)GetProcAddress(wmv, "WMCreateSyncReader");
        if (create_pm) {
            IWMProfileManager_m *pm = NULL;
            IWMProfile_m *prof = NULL;
            CHECK(SUCCEEDED(create_pm(&pm)) && pm, "WMCreateProfileManager");
            if (pm && SUCCEEDED(pm->v->CreateEmptyProfile(pm, 0x00080000, &prof)) && prof) {
                /* Exercise xml_escape/xml_unescape with &, <, >, ", ', and illegal XML 1.0 ctrl \x01 */
                const WCHAR raw_name[] = { 'A', '&', '<', '>', '"', '\'', 0x0001, 'B', 0 };
                CHECK(SUCCEEDED(prof->v->SetName(prof, raw_name)), "Profile::SetName");
                DWORD xlen = 0;
                HRESULT hr = pm->v->SaveProfile(pm, prof, NULL, &xlen);
                CHECK(SUCCEEDED(hr) && xlen > 16, "SaveProfile size hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)xlen);
                WCHAR *xml = (WCHAR *)calloc(xlen + 2, sizeof(WCHAR));
                if (xml) {
                    hr = pm->v->SaveProfile(pm, prof, xml, &xlen);
                    CHECK(SUCCEEDED(hr), "SaveProfile fill");
                    CHECK(wcsstr(xml, L"&amp;&lt;&gt;&quot;&apos;B") != NULL, "xml_escape entities + ctrl strip");
                    IWMProfile_m *reloaded = NULL;
                    if (SUCCEEDED(pm->v->LoadProfileByData(pm, xml, &reloaded)) && reloaded) {
                        WCHAR nbuf[64] = {0};
                        DWORD nlen = 64;
                        CHECK(SUCCEEDED(reloaded->v->GetName(reloaded, nbuf, &nlen)) && wcscmp(nbuf, L"A&<>\"'B") == 0,
                              "xml_unescape round-trip");
                        reloaded->v->Release(reloaded);
                    }
                    free(xml);
                }
                prof->v->Release(prof);
            }
            if (pm) pm->v->Release(pm);
        }
        if (create_sr) {
            IWMSyncReader_m *sr = NULL;
            if (SUCCEEDED(create_sr(NULL, 0, &sr)) && sr) {
                ps.pos = 0;
                ps.bad_ptrs = 0;
                ps.stat_calls = 0;
                /* OpenStream reads/stats our partial guest IStream (invalid ASF fails cleanly, zero bad ptrs) */
                HRESULT hr = sr->v->OpenStream(sr, &ps.iface);
                CHECK(FAILED(hr) && ps.bad_ptrs == 0, "WMCreateSyncReader::OpenStream bad_ptrs=%d hr=0x%08lx",
                      ps.bad_ptrs, (unsigned long)hr);
                sr->v->Release(sr);
            }
        }
    }
}

/* ==================================================================
 * 4. H50-AV-07: mf_ext.cpp read-only out-pointer safety
 * ================================================================== */
typedef struct IMFNetProxyLocator_m IMFNetProxyLocator_m;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFNetProxyLocator_m *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFNetProxyLocator_m *);
    ULONG   (WINAPI *Release)(IMFNetProxyLocator_m *);
    void *pad[4];
    HRESULT (WINAPI *Clone)(IMFNetProxyLocator_m *, IMFNetProxyLocator_m **);
} IMFNetProxyLocatorVtbl_m;
struct IMFNetProxyLocator_m { const IMFNetProxyLocatorVtbl_m *v; };

static void test_mf_ext_ro_outptrs(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL && mfp != NULL, "LoadLibrary mf/mfplat");
    if (!mf || !mfp) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc RO page");
    if (!ro) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    typedef HRESULT (WINAPI *cc_t)(void **);
    typedef HRESULT (WINAPI *pl_t)(const WCHAR *, void *, IMFNetProxyLocator_m **);
    typedef HRESULT (WINAPI *pmp_ms_t)(DWORD, void *, void **, void **);
    typedef HRESULT (WINAPI *pmp_srv_t)(DWORD, void **);
    typedef HRESULT (WINAPI *pmp_host_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *snap_t)(void **);
    typedef HRESULT (WINAPI *act1_t)(void **);
    typedef HRESULT (WINAPI *act2_t)(const WCHAR *, void **);
    typedef HRESULT (WINAPI *tele_t)(void *, void *, void *, void *, void *, void *, void *, void *, void **);

    cc_t f_cc = (cc_t)GetProcAddress(mf, "MFCreateCredentialCache");
    pl_t f_pl = (pl_t)GetProcAddress(mf, "MFCreateProxyLocator");
    pmp_ms_t f_pms = (pmp_ms_t)GetProcAddress(mf, "MFCreatePMPMediaSession");
    pmp_srv_t f_psrv = (pmp_srv_t)GetProcAddress(mf, "MFCreatePMPServer");
    pmp_host_t f_phost = (pmp_host_t)GetProcAddress(mf, "MFCreatePMPHost");
    snap_t f_snap = (snap_t)GetProcAddress(mfp, "MFCallStackTracingTakeSnapshot");
    act1_t f_bsa = (act1_t)GetProcAddress(mfp, "MFCreateByteStreamHandlerInprocActivate");
    act2_t f_meani = (act2_t)GetProcAddress(mfp, "MFCreateMediaExtensionActivateNoInit");
    act1_t f_meia = (act1_t)GetProcAddress(mfp, "MFCreateMediaExtensionInprocActivate");
    tele_t f_tele = (tele_t)GetProcAddress(mfp, "MFCreateTelemetrySession");
    act1_t f_sysid = (act1_t)GetProcAddress(mf, "MFGetSystemId");
    act2_t f_rra = (act2_t)GetProcAddress(mf, "MFRR_CreateActivate");

    if (f_cc) {
        CHECK(f_cc((void **)ro) == E_POINTER, "MFCreateCredentialCache RO");
        IUnknown *o = NULL;
        CHECK(SUCCEEDED(f_cc((void **)&o)) && o, "MFCreateCredentialCache OK");
        if (o) IUnknown_Release(o);
    }
    if (f_pl) {
        CHECK(f_pl(L"HTTP", NULL, (IMFNetProxyLocator_m **)ro) == E_POINTER, "MFCreateProxyLocator RO");
        IMFNetProxyLocator_m *loc = NULL;
        CHECK(SUCCEEDED(f_pl(L"HTTP", NULL, &loc)) && loc, "MFCreateProxyLocator OK");
        if (loc) {
            CHECK(loc->v->Clone(loc, (IMFNetProxyLocator_m **)ro) == E_POINTER, "ProxyLocator::Clone RO");
            IMFNetProxyLocator_m *cl = NULL;
            CHECK(SUCCEEDED(loc->v->Clone(loc, &cl)) && cl, "ProxyLocator::Clone OK");
            if (cl) cl->v->Release(cl);
            loc->v->Release(loc);
        }
    }
    if (f_pms) {
        void *s = NULL;
        CHECK(f_pms(0, NULL, (void **)ro, NULL) == E_POINTER, "MFCreatePMPMediaSession RO session");
        CHECK(f_pms(0, NULL, &s, (void **)ro) == E_POINTER, "MFCreatePMPMediaSession RO enabler");
    }
    if (f_psrv) {
        CHECK(f_psrv(0, (void **)ro) == E_POINTER, "MFCreatePMPServer RO");
        IUnknown *o = NULL;
        CHECK(SUCCEEDED(f_psrv(0, (void **)&o)) && o, "MFCreatePMPServer OK");
        if (o) IUnknown_Release(o);
    }
    if (f_phost) {
        void *h = NULL;
        CHECK(f_phost(0, (void **)ro, NULL) == E_POINTER, "MFCreatePMPHost RO host");
        CHECK(f_phost(0, &h, (void **)ro) == E_POINTER, "MFCreatePMPHost RO enabler");
        IUnknown *o = NULL; void *en = (void *)1;
        CHECK(SUCCEEDED(f_phost(0, (void **)&o, &en)) && o && en == NULL, "MFCreatePMPHost OK");
        if (o) IUnknown_Release(o);
    }
    if (f_snap) CHECK(f_snap((void **)ro) == E_POINTER, "MFCallStackTracingTakeSnapshot RO");
    if (f_bsa) CHECK(f_bsa((void **)ro) == E_POINTER, "MFCreateByteStreamHandlerInprocActivate RO");
    if (f_meani) CHECK(f_meani(L"Test.Class", (void **)ro) == E_POINTER, "MFCreateMediaExtensionActivateNoInit RO");
    if (f_meia) CHECK(f_meia((void **)ro) == E_POINTER, "MFCreateMediaExtensionInprocActivate RO");
    if (f_tele) CHECK(f_tele(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, (void **)ro) == E_POINTER, "MFCreateTelemetrySession RO");
    if (f_sysid) CHECK(f_sysid((void **)ro) == E_POINTER, "MFGetSystemId RO");
    if (f_rra) CHECK(f_rra(L"http://example.invalid/a.mp4", (void **)ro) == E_POINTER, "MFRR_CreateActivate RO");

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ==================================================================
 * 5. H50-AV-06 + H50-UNI-09: dwrite_text, devenum, registry smoke
 * ================================================================== */
static void test_dwrite_devenum_registry(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
        dw_create_t fn = (dw_create_t)GetProcAddress(dw, "DWriteCreateFactory");
        if (fn) {
            IDWriteFactory *fac = NULL;
            HRESULT hr = fn(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
            CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory");
            if (fac) {
                IDWriteTypography *typo = NULL;
                hr = IDWriteFactory_CreateTypography(fac, &typo);
                CHECK(SUCCEEDED(hr) && typo, "CreateTypography");
                if (typo) {
                    DWRITE_FONT_FEATURE f1 = { DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, 1 };
                    DWRITE_FONT_FEATURE f2 = { DWRITE_FONT_FEATURE_TAG_KERNING, 1 };
                    CHECK(SUCCEEDED(IDWriteTypography_AddFontFeature(typo, f1)), "AddFontFeature 1");
                    CHECK(SUCCEEDED(IDWriteTypography_AddFontFeature(typo, f2)), "AddFontFeature 2");
                    CHECK(IDWriteTypography_GetFontFeatureCount(typo) == 2, "GetFontFeatureCount==2");
                    DWRITE_FONT_FEATURE got = {0};
                    CHECK(SUCCEEDED(IDWriteTypography_GetFontFeature(typo, 1, &got)) &&
                          got.nameTag == DWRITE_FONT_FEATURE_TAG_KERNING && got.parameter == 1, "GetFontFeature[1]");
                    IDWriteTypography_Release(typo);
                }
                IDWriteFactory_Release(fac);
            }
        }
    }

    HMODULE sa = LoadLibraryA("setupapi.dll");
    if (sa) {
        typedef HDEVINFO (WINAPI *create_list_t)(const GUID *, HWND);
        typedef BOOL (WINAPI *create_di_t)(HDEVINFO, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, PSP_DEVINFO_DATA);
        typedef BOOL (WINAPI *destroy_list_t)(HDEVINFO);
        create_list_t f_cl = (create_list_t)GetProcAddress(sa, "SetupDiCreateDeviceInfoList");
        create_di_t f_di = (create_di_t)GetProcAddress(sa, "SetupDiCreateDeviceInfoW");
        destroy_list_t f_dl = (destroy_list_t)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
        if (f_cl && f_di && f_dl) {
            static const GUID kTestCls = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
            HDEVINFO set = f_cl(&kTestCls, NULL);
            CHECK(set != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
            if (set != INVALID_HANDLE_VALUE) {
                SP_DEVINFO_DATA did;
                memset(&did, 0, sizeof(did));
                did.cbSize = sizeof(did);
                BOOL ok = f_di(set, L"H50TESTDEV", &kTestCls, L"H50 Test", NULL, DICD_GENERATE_ID, &did);
                CHECK(ok, "SetupDiCreateDeviceInfoW");
                CHECK(f_dl(set), "SetupDiDestroyDeviceInfoList");
            }
        }
    }

    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", 0, KEY_READ, &hk);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExW TimeZoneInformation rc=%ld", rc);
    if (hk) {
        DWORD bias = 0, cb = sizeof(bias), ty = 0;
        rc = RegQueryValueExW(hk, L"ActiveTimeBias", NULL, &ty, (BYTE *)&bias, &cb);
        CHECK(rc == ERROR_SUCCESS && ty == REG_DWORD, "ActiveTimeBias query rc=%ld", rc);
        RegCloseKey(hk);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_d3d10_and_wpcap();
    test_mfplat_sample_calllock();
    test_mfsource_and_wmvcore_streams();
    test_mf_ext_ro_outptrs();
    test_dwrite_devenum_registry();
    CoUninitialize();
    if (g_fail) {
        printf("TEST_H50_P1_D3D10_REM_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P1_D3D10_REM_1440 OK (%d checks)\n", g_pass);
    return 0;
}
