/* d3d10.dll / d3d10_1.dll helpers that need no device (src/d3d10.cpp): the D3D10StateBlockMask*
 * functions in both DLLs, success and failure cases. Expected values are Windows' (Wine's
 * d3d10 device tests were run against it). The shader helpers (compile, preprocess, disassemble,
 * signature blobs) are d3dcompiler's: with vkd3d they work, without it they fail with
 * HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) as Titania's d3dcompiler does; misuse fails either way. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3d10effect.h>
#include <d3d10shader.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d (%s): %s\n", __LINE__, dll, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *combine_t)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *all_t)(D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *capture_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
typedef BOOL (WINAPI *setting_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);

static void test_masks(const char *dll)
{
    static const struct { UINT start, count; BYTE off[5], on[5]; } ranges[] = {
        { 8, 4, {0xff, 0xf0, 0xff, 0xff, 0xff}, {0x00, 0x0f, 0x00, 0x00, 0x00} },
        { 13, 4, {0xff, 0x1f, 0xfe, 0xff, 0xff}, {0x00, 0xe0, 0x01, 0x00, 0x00} },
        { 15, 4, {0xff, 0x7f, 0xf8, 0xff, 0xff}, {0x00, 0x80, 0x07, 0x00, 0x00} },
        { 8, 12, {0xff, 0x00, 0xf0, 0xff, 0xff}, {0x00, 0xff, 0x0f, 0x00, 0x00} },
        { 15, 12, {0xff, 0x7f, 0x00, 0xf8, 0xff}, {0x00, 0x80, 0xff, 0x07, 0x00} },
    };
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL);
    if (!m) return;
    combine_t diff = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskDifference");
    combine_t isect = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskIntersect");
    combine_t uni = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskUnion");
    all_t disable_all = (all_t)GetProcAddress(m, "D3D10StateBlockMaskDisableAll");
    all_t enable_all = (all_t)GetProcAddress(m, "D3D10StateBlockMaskEnableAll");
    capture_t disable = (capture_t)GetProcAddress(m, "D3D10StateBlockMaskDisableCapture");
    capture_t enable = (capture_t)GetProcAddress(m, "D3D10StateBlockMaskEnableCapture");
    setting_t get = (setting_t)GetProcAddress(m, "D3D10StateBlockMaskGetSetting");
    CHECK(diff && isect && uni && disable_all && enable_all && disable && enable && get);
    if (!diff || !isect || !uni || !disable_all || !enable_all || !disable || !enable || !get) return;

    D3D10_STATE_BLOCK_MASK x, y, r;
    memset(&x, 0, sizeof(x)); memset(&y, 0, sizeof(y));
    x.VS = 0x33; y.VS = 0x55; x.Predication = 0x99; y.Predication = 0xaa;
    x.PSShaderResources[7] = 0xf0; y.PSShaderResources[7] = 0x3c;
    memset(&r, 0xcc, sizeof(r));
    CHECK(diff(&x, &y, &r) == S_OK && r.VS == 0x66 && r.Predication == 0x33 && r.PSShaderResources[7] == 0xcc && r.GS == 0);
    CHECK(isect(&x, &y, &r) == S_OK && r.VS == 0x11 && r.Predication == 0x88 && r.PSShaderResources[7] == 0x30);
    CHECK(uni(&x, &y, &r) == S_OK && r.VS == 0x77 && r.Predication == 0xbb && r.PSShaderResources[7] == 0xfc);
    CHECK(uni(&x, &x, &x) == S_OK && x.VS == 0x33);   /* in place */
    combine_t ops[3] = { diff, isect, uni };
    for (int i = 0; i < 3; i++) {
        CHECK(ops[i](NULL, &y, &r) == E_INVALIDARG);
        CHECK(ops[i](&x, NULL, &r) == E_INVALIDARG);
        CHECK(ops[i](&x, &y, NULL) == E_INVALIDARG);
    }

    memset(&r, 0xff, sizeof(r));
    CHECK(disable_all(&r) == S_OK && !r.VS && !r.Predication && !r.IAVertexBuffers[1]);
    CHECK(disable_all(NULL) == E_INVALIDARG);
    memset(&r, 0, sizeof(r));
    CHECK(enable_all(&r) == S_OK && r.VS == 0xff && r.Predication == 0xff && r.VSConstantBuffers[1] == 0xff);
    CHECK(enable_all(NULL) == E_INVALIDARG);

    /* single-slot states: only slot 0 exists */
    r.VS = 0xff;
    CHECK(disable(&r, D3D10_DST_VS, 0, 1) == S_OK && r.VS == 0xfe);
    CHECK(disable(&r, D3D10_DST_VS, 0, 4) == E_INVALIDARG);
    CHECK(disable(&r, D3D10_DST_VS, 1, 1) == E_INVALIDARG);
    CHECK(disable(NULL, D3D10_DST_VS, 0, 1) == E_INVALIDARG);
    CHECK(disable(&r, (D3D10_DEVICE_STATE_TYPES)0, 0, 1) == E_INVALIDARG);
    CHECK(disable(&r, (D3D10_DEVICE_STATE_TYPES)25, 0, 1) == E_INVALIDARG);
    r.VS = 0;
    CHECK(enable(&r, D3D10_DST_VS, 0, 1) == S_OK && r.VS == 0x01);
    CHECK(enable(&r, D3D10_DST_VS, 0, 4) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_VS, 1, 1) == E_INVALIDARG);
    CHECK(enable(NULL, D3D10_DST_VS, 0, 1) == E_INVALIDARG);
    CHECK(enable(&r, (D3D10_DEVICE_STATE_TYPES)25, 0, 1) == E_INVALIDARG);
    memset(&r, 0, sizeof(r));
    CHECK(enable(&r, D3D10_DST_PREDICATION, 0, 1) == S_OK && r.Predication == 1);
    CHECK(enable(&r, D3D10_DST_SO_BUFFERS, 0, 1) == S_OK && r.SOBuffers == 1);
    CHECK(enable(&r, D3D10_DST_OM_RENDER_TARGETS, 0, 1) == S_OK && r.OMRenderTargets == 1);
    CHECK(enable(&r, D3D10_DST_RS_VIEWPORTS, 0, 1) == S_OK && r.RSViewports == 1);

    /* slot ranges inside the 128 shader-resource slots, crossing byte borders */
    for (UINT i = 0; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
        memset(&r, 0xff, sizeof(r));
        CHECK(disable(&r, D3D10_DST_VS_SHADER_RESOURCES, ranges[i].start, ranges[i].count) == S_OK);
        CHECK(!memcmp(r.VSShaderResources, ranges[i].off, 5) && r.VS == 0xff && r.VSConstantBuffers[0] == 0xff);
        memset(&r, 0, sizeof(r));
        CHECK(enable(&r, D3D10_DST_VS_SHADER_RESOURCES, ranges[i].start, ranges[i].count) == S_OK);
        CHECK(!memcmp(r.VSShaderResources, ranges[i].on, 5) && !r.VS && !r.VSConstantBuffers[0]);
    }
    /* the slot counts: 128 resources, 16 samplers, 14 constant buffers, 16 vertex buffers */
    memset(&r, 0, sizeof(r));
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 0, 128) == S_OK && r.PSShaderResources[15] == 0xff && !r.PSConstantBuffers[0]);
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 0, 129) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 128, 0) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_GS_SAMPLERS, 15, 1) == S_OK && r.GSSamplers[1] == 0x80);
    CHECK(enable(&r, D3D10_DST_GS_SAMPLERS, 15, 2) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 0, 14) == S_OK && r.VSConstantBuffers[0] == 0xff && r.VSConstantBuffers[1] == 0x3f);
    CHECK(enable(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 14, 1) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_IA_VERTEX_BUFFERS, 8, 8) == S_OK && r.IAVertexBuffers[1] == 0xff && !r.IAVertexBuffers[0]);
    CHECK(enable(&r, D3D10_DST_VS_SAMPLERS, 2, 0xffffffffu) == E_INVALIDARG);   /* start + count wraps */

    r.VS = 0xff;
    CHECK(get(&r, D3D10_DST_VS, 0) == 1);
    CHECK(!get(&r, D3D10_DST_VS, 1));
    r.VS = 0xfe;
    CHECK(!get(&r, D3D10_DST_VS, 0));
    memset(&r, 0xff, sizeof(r));
    CHECK(get(&r, D3D10_DST_VS_SHADER_RESOURCES, 3) == 8);   /* the bit itself, not TRUE */
    CHECK(!get(&r, D3D10_DST_VS_SHADER_RESOURCES, 128));
    CHECK(!get(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 14));   /* past the slot count, though the byte bit is set */
    CHECK(!get(&r, (D3D10_DEVICE_STATE_TYPES)25, 0));
    CHECK(!get(NULL, D3D10_DST_VS, 0));
    memset(&r, 0, sizeof(r));
    CHECK(!get(&r, D3D10_DST_VS_SHADER_RESOURCES, 3));
    r.IAIndexBuffer = 1;
    CHECK(get(&r, D3D10_DST_IA_INDEX_BUFFER, 0) == 1 && !get(&r, D3D10_DST_IA_INPUT_LAYOUT, 0));
}

/* ps_4_0 "return c * 2" with only ISGN, OSGN and SHDR (tests/d3dcompiler_dxbc.c) */
static const unsigned char ps[] = {
0x44, 0x58, 0x42, 0x43, 0x4b, 0xd0, 0xdb, 0x3a, 0xd1, 0x43, 0x89, 0xa3, 0x82, 0xe0, 0x06, 0x97,
0xb8, 0xbb, 0xd8, 0x2b, 0x01, 0x00, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
0x2c, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x49, 0x53, 0x47, 0x4e,
0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x0f, 0x00, 0x00, 0x43, 0x4f, 0x4c, 0x4f, 0x52, 0x00, 0xab, 0xab, 0x4f, 0x53, 0x47, 0x4e,
0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x00, 0x00, 0x00, 0x53, 0x56, 0x5f, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0xab, 0xab,
0x53, 0x48, 0x44, 0x52, 0x4c, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
0x65, 0x00, 0x00, 0x03, 0xf2, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x10, 0x00, 0x03,
0xf2, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x0a, 0xf2, 0x20, 0x10, 0x00,
0x00, 0x00, 0x00, 0x00, 0x46, 0x1e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x40, 0x00, 0x00,
0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
0x3e, 0x00, 0x00, 0x01
};
#define NO_VKD3D ((HRESULT)0x8007007E)
#define BUF(b) ((const char *)(b)->lpVtbl->GetBufferPointer(b))
#define RELEASE(b) do { if (b) { (b)->lpVtbl->Release(b); (b) = NULL; } } while (0)
static BOOL has_chunk(ID3D10Blob *b, const char *tag)
{
    SIZE_T n = b->lpVtbl->GetBufferSize(b);
    for (SIZE_T i = 0; i + 4 <= n; i++) if (!memcmp(BUF(b) + i, tag, 4)) return TRUE;
    return FALSE;
}

typedef HRESULT (WINAPI *compile_t)(const char *, SIZE_T, const char *, const D3D10_SHADER_MACRO *, ID3D10Include *, const char *,
                                    const char *, UINT, ID3D10Blob **, ID3D10Blob **);
typedef HRESULT (WINAPI *preprocess_t)(const char *, SIZE_T, const char *, const D3D10_SHADER_MACRO *, ID3D10Include *, ID3D10Blob **, ID3D10Blob **);
typedef HRESULT (WINAPI *disasm_t)(const void *, SIZE_T, BOOL, const char *, ID3D10Blob **);
typedef HRESULT (WINAPI *part_t)(const void *, SIZE_T, ID3D10Blob **);
typedef HRESULT (WINAPI *effect_t)(void *, SIZE_T, UINT, void *, void *, void **);

static void test_shader_helpers(const char *dll)
{
    HMODULE m = LoadLibraryA(dll);
    compile_t compile = (compile_t)GetProcAddress(m, "D3D10CompileShader");
    preprocess_t pre = (preprocess_t)GetProcAddress(m, "D3D10PreprocessShader");
    disasm_t disasm = (disasm_t)GetProcAddress(m, "D3D10DisassembleShader");
    part_t in_sig = (part_t)GetProcAddress(m, "D3D10GetInputSignatureBlob"), out_sig = (part_t)GetProcAddress(m, "D3D10GetOutputSignatureBlob");
    part_t io_sig = (part_t)GetProcAddress(m, "D3D10GetInputAndOutputSignatureBlob"), dbg = (part_t)GetProcAddress(m, "D3D10GetShaderDebugInfo");
    effect_t effect = (effect_t)GetProcAddress(m, "D3D10CreateEffectFromMemory");
    CHECK(compile && pre && disasm && in_sig && out_sig && io_sig && dbg && effect);
    if (!compile || !pre || !disasm || !in_sig || !out_sig || !io_sig || !dbg || !effect) return;

    static const char src[] = "float4 main(float4 c : COLOR) : SV_Target { return c * K; }";
    D3D10_SHADER_MACRO defs[] = { { "K", "2" }, { NULL, NULL } };
    ID3D10Blob *code = NULL, *err = NULL, *b = NULL;
    HRESULT hr = compile(src, sizeof src - 1, "t.hlsl", defs, NULL, "main", "ps_4_0", D3D10_SHADER_OPTIMIZATION_LEVEL3, &code, &err);
    BOOL vk = hr == S_OK;
    CHECK(hr == S_OK || hr == NO_VKD3D);
    if (vk) {
        CHECK(code && !memcmp(BUF(code), "DXBC", 4) && has_chunk(code, "ISGN") && (has_chunk(code, "SHDR") || has_chunk(code, "SHEX")));
        RELEASE(err);
        /* a compile error: the messages blob names the file */
        static const char bad[] = "float4 main() : SV_Target { return nope; }";
        hr = compile(bad, sizeof bad - 1, "bad.hlsl", NULL, NULL, "main", "ps_4_0", 0, &b, &err);
        CHECK(FAILED(hr) && !b && err && strstr(BUF(err), "bad.hlsl"));
        RELEASE(err);
        CHECK(disasm(BUF(code), code->lpVtbl->GetBufferSize(code), FALSE, NULL, &b) == S_OK && b && strstr(BUF(b), "ps_4_0"));
        RELEASE(b);
        /* reflection: D3D10's shorter descriptions are filled up to their end, not past it */
        static const char csrc[] = "struct S { float2 a; int b; };\ncbuffer Params : register(b1) { float4 tint; S s; };\n"
                                   "float4 main(float4 c : COLOR, float2 uv : TEXCOORD3) : SV_Target { return c * tint + s.a.x + uv.y; }";
        typedef HRESULT (WINAPI *reflect_t)(const void *, SIZE_T, ID3D10ShaderReflection **);
        reflect_t reflect = (reflect_t)GetProcAddress(m, "D3D10ReflectShader");
        ID3D10ShaderReflection *r = NULL;
        CHECK(reflect && compile(csrc, sizeof csrc - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, &b, &err) == S_OK);
        if (reflect && b && reflect(BUF(b), b->lpVtbl->GetBufferSize(b), &r) == S_OK && r) {
            struct { D3D10_SHADER_DESC d; DWORD canary; } sd; memset(&sd, 0xcc, sizeof sd);
            CHECK(r->lpVtbl->GetDesc(r, &sd.d) == S_OK && sd.canary == 0xcccccccc);
            CHECK(sd.d.ConstantBuffers == 1 && sd.d.InputParameters == 2 && sd.d.OutputParameters == 1 && ((sd.d.Version >> 4) & 0xf) == 4 && (sd.d.Version >> 16) == 0 /* D3D10_SHVER_PIXEL_SHADER */);
            struct { D3D10_SIGNATURE_PARAMETER_DESC d; DWORD canary; } pd; memset(&pd, 0xcc, sizeof pd);
            CHECK(r->lpVtbl->GetInputParameterDesc(r, 1, &pd.d) == S_OK && pd.canary == 0xcccccccc);
            CHECK(!strcmp(pd.d.SemanticName, "TEXCOORD") && pd.d.SemanticIndex == 3);
            CHECK(r->lpVtbl->GetOutputParameterDesc(r, 0, &pd.d) == S_OK && !strcmp(pd.d.SemanticName, "SV_Target"));
            CHECK(FAILED(r->lpVtbl->GetInputParameterDesc(r, 5, &pd.d)) && FAILED(r->lpVtbl->GetDesc(r, NULL)));
            ID3D10ShaderReflectionConstantBuffer *cb = r->lpVtbl->GetConstantBufferByIndex(r, 0);
            D3D10_SHADER_BUFFER_DESC bd;
            CHECK(cb && cb->lpVtbl->GetDesc(cb, &bd) == S_OK && !strcmp(bd.Name, "Params") && bd.Variables == 2);
            CHECK(r->lpVtbl->GetConstantBufferByName(r, "Params") == cb && r->lpVtbl->GetConstantBufferByIndex(r, 0) == cb);   /* one object */
            ID3D10ShaderReflectionConstantBuffer *nocb = r->lpVtbl->GetConstantBufferByIndex(r, 9);
            CHECK(nocb && FAILED(nocb->lpVtbl->GetDesc(nocb, &bd)));   /* Windows: an invalid object whose calls fail */
            ID3D10ShaderReflectionVariable *v = cb->lpVtbl->GetVariableByName(cb, "s");
            struct { D3D10_SHADER_VARIABLE_DESC d; DWORD canary; } vd; memset(&vd, 0xcc, sizeof vd);
            CHECK(v && v->lpVtbl->GetDesc(v, &vd.d) == S_OK && vd.canary == 0xcccccccc && !strcmp(vd.d.Name, "s") && vd.d.StartOffset == 16);
            ID3D10ShaderReflectionType *t = v ? v->lpVtbl->GetType(v) : NULL;
            struct { D3D10_SHADER_TYPE_DESC d; DWORD canary; } td; memset(&td, 0xcc, sizeof td);
            CHECK(t && t->lpVtbl->GetDesc(t, &td.d) == S_OK && td.canary == 0xcccccccc && td.d.Class == D3D10_SVC_STRUCT && td.d.Members == 2);
            ID3D10ShaderReflectionType *mt = t ? t->lpVtbl->GetMemberTypeByIndex(t, 1) : NULL;
            CHECK(mt && mt->lpVtbl->GetDesc(mt, &td.d) == S_OK && td.d.Type == D3D10_SVT_INT && t->lpVtbl->GetMemberTypeByName(t, "b") == mt);
            CHECK(t && !strcmp(t->lpVtbl->GetMemberTypeName(t, 0), "a"));
            D3D10_SHADER_INPUT_BIND_DESC bind;
            CHECK(r->lpVtbl->GetResourceBindingDesc(r, 0, &bind) == S_OK && !strcmp(bind.Name, "Params") && bind.BindPoint == 1);
            IUnknown *u = NULL;
            CHECK(r->lpVtbl->QueryInterface(r, &IID_ID3D10ShaderReflection, (void **)&u) == S_OK && u == (IUnknown *)r);
            if (u) u->lpVtbl->Release(u);
            CHECK(r->lpVtbl->Release(r) == 0);
        } else CHECK(!"D3D10ReflectShader");
        RELEASE(b); RELEASE(err);
        CHECK(reflect && reflect(ps, sizeof ps, NULL) == E_INVALIDARG);
        r = (ID3D10ShaderReflection *)1;
        CHECK(reflect && FAILED(reflect("DXBCnope", 8, &r)) && !r);
        static const char text[] = "#define X 7\nint a = X;";
        CHECK(pre(text, sizeof text - 1, NULL, NULL, NULL, &b, &err) == S_OK && b && strstr(BUF(b), "7"));
        RELEASE(b); RELEASE(err);
    } else printf("    %s: vkd3d absent, the shader helpers fail with ERROR_MOD_NOT_FOUND\n", dll);
    RELEASE(code); RELEASE(err);
    /* signature blobs of a ready shader */
    hr = in_sig(ps, sizeof ps, &b);
    CHECK(vk ? hr == S_OK && b && has_chunk(b, "ISGN") && !has_chunk(b, "OSGN") : hr == NO_VKD3D && !b);
    RELEASE(b);
    hr = out_sig(ps, sizeof ps, &b);
    CHECK(vk ? hr == S_OK && b && has_chunk(b, "OSGN") && !has_chunk(b, "ISGN") : hr == NO_VKD3D);
    RELEASE(b);
    hr = io_sig(ps, sizeof ps, &b);
    CHECK(vk ? hr == S_OK && b && has_chunk(b, "OSGN") && has_chunk(b, "ISGN") : hr == NO_VKD3D);
    RELEASE(b);
    CHECK(FAILED(dbg(ps, sizeof ps, &b)) && !b);   /* no debug info in it */
    /* misuse */
    b = (ID3D10Blob *)1;
    CHECK(in_sig(NULL, 0, &b) == E_FAIL && !b);
    CHECK(in_sig(ps, sizeof ps, NULL) == E_INVALIDARG);
    CHECK(FAILED(disasm(NULL, 0, FALSE, NULL, &b)));
    CHECK(FAILED(compile(NULL, 0, NULL, NULL, NULL, "main", "ps_4_0", 0, &b, NULL)));
    /* the effects framework is not there and says so (NULL device is D3DERR_INVALIDCALL; non-NULL device is E_NOTIMPL) */
    void *fx = (void *)1;
    CHECK(effect((void *)ps, sizeof ps, 0, NULL, NULL, &fx) == (HRESULT)0x8876086c && !fx);
    fx = (void *)1;
    CHECK(effect((void *)ps, sizeof ps, 0, (void *)1, NULL, &fx) == E_NOTIMPL && !fx);
}

/* ---- Minimal ID3D10Effect C implementation for D3D10DisassembleEffect & D3DDisassemble10Effect ---- */
typedef struct { ID3D10EffectType iface; const char *tname; UINT members; UINT unpacked; } MockEffType;
typedef struct { ID3D10EffectVariable iface; const char *name; const char *sem; UINT offset; MockEffType *ty; ID3D10EffectConstantBuffer *parent_cb; } MockEffVar;
typedef struct { ID3D10EffectConstantBuffer iface; const char *name; MockEffType *ty; MockEffVar *member0; } MockEffCB;
typedef struct { ID3D10EffectShaderVariable iface; const BYTE *bc; UINT bc_len; } MockEffShaderVar;
typedef struct { ID3D10EffectPass iface; const char *name; MockEffShaderVar *ps_var; } MockEffPass;
typedef struct { ID3D10EffectTechnique iface; const char *name; MockEffPass *pass0; } MockEffTech;
typedef struct { ID3D10Effect iface; BOOL valid; MockEffCB *cb0; MockEffVar *glob0; MockEffTech *tech0; } MockEff;

static BOOL WINAPI met_valid(ID3D10EffectType *t) { (void)t; return TRUE; }
static HRESULT WINAPI met_desc(ID3D10EffectType *t, D3D10_EFFECT_TYPE_DESC *d)
{
    MockEffType *m = (MockEffType *)t;
    memset(d, 0, sizeof *d);
    d->TypeName = m->tname; d->Members = m->members; d->UnpackedSize = m->unpacked;
    return S_OK;
}
static ID3D10EffectType *WINAPI met_mbi(ID3D10EffectType *t, UINT i) { (void)t; (void)i; return NULL; }
static ID3D10EffectType *WINAPI met_mbn(ID3D10EffectType *t, LPCSTR n) { (void)t; (void)n; return NULL; }
static ID3D10EffectType *WINAPI met_mbs(ID3D10EffectType *t, LPCSTR s) { (void)t; (void)s; return NULL; }
static LPCSTR WINAPI met_mname(ID3D10EffectType *t, UINT i) { (void)t; (void)i; return NULL; }
static LPCSTR WINAPI met_msem(ID3D10EffectType *t, UINT i) { (void)t; (void)i; return NULL; }
static ID3D10EffectTypeVtbl mock_eff_type_vtbl = {
    met_valid, met_desc, met_mbi, met_mbn, met_mbs, met_mname, met_msem
};

static BOOL WINAPI mev_valid(ID3D10EffectVariable *v) { (void)v; return TRUE; }
static ID3D10EffectType *WINAPI mev_type(ID3D10EffectVariable *v) { return &((MockEffVar *)v)->ty->iface; }
static HRESULT WINAPI mev_desc(ID3D10EffectVariable *v, D3D10_EFFECT_VARIABLE_DESC *d)
{
    MockEffVar *m = (MockEffVar *)v;
    memset(d, 0, sizeof *d);
    d->Name = m->name; d->Semantic = m->sem; d->BufferOffset = m->offset;
    return S_OK;
}
static ID3D10EffectVariable *WINAPI mev_null_u(ID3D10EffectVariable *v, UINT i) { (void)v; (void)i; return NULL; }
static ID3D10EffectVariable *WINAPI mev_null_s(ID3D10EffectVariable *v, LPCSTR s) { (void)v; (void)s; return NULL; }
static ID3D10EffectConstantBuffer *WINAPI mev_parent(ID3D10EffectVariable *v) { return ((MockEffVar *)v)->parent_cb; }
static HRESULT WINAPI mev_raw(ID3D10EffectVariable *v, void *d, UINT o, UINT c) { (void)v; (void)d; (void)o; (void)c; return E_NOTIMPL; }
static ID3D10EffectVariableVtbl mock_eff_var_vtbl = {
    mev_valid, mev_type, mev_desc, mev_null_u, mev_null_s, mev_null_u, mev_null_s, mev_null_s, mev_null_u, mev_parent,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, mev_raw, mev_raw
};

static BOOL WINAPI mecb_valid(ID3D10EffectConstantBuffer *c) { (void)c; return TRUE; }
static ID3D10EffectType *WINAPI mecb_type(ID3D10EffectConstantBuffer *c) { return &((MockEffCB *)c)->ty->iface; }
static HRESULT WINAPI mecb_desc(ID3D10EffectConstantBuffer *c, D3D10_EFFECT_VARIABLE_DESC *d)
{
    MockEffCB *m = (MockEffCB *)c;
    memset(d, 0, sizeof *d);
    d->Name = m->name;
    return S_OK;
}
static ID3D10EffectVariable *WINAPI mecb_mbi(ID3D10EffectConstantBuffer *c, UINT i)
{
    MockEffCB *m = (MockEffCB *)c;
    return i == 0 ? &m->member0->iface : NULL;
}
static ID3D10EffectVariable *WINAPI mecb_null_u(ID3D10EffectConstantBuffer *c, UINT i) { (void)c; (void)i; return NULL; }
static ID3D10EffectVariable *WINAPI mecb_null_s(ID3D10EffectConstantBuffer *c, LPCSTR s) { (void)c; (void)s; return NULL; }
static ID3D10EffectConstantBuffer *WINAPI mecb_parent(ID3D10EffectConstantBuffer *c) { (void)c; return NULL; }
static HRESULT WINAPI mecb_raw(ID3D10EffectConstantBuffer *c, void *d, UINT o, UINT n) { (void)c; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static ID3D10EffectConstantBufferVtbl mock_eff_cb_vtbl = {
    mecb_valid, mecb_type, mecb_desc, mecb_null_u, mecb_null_s, mecb_mbi, mecb_null_s, mecb_null_s, mecb_null_u, mecb_parent,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, mecb_raw, mecb_raw,
    NULL, NULL, NULL, NULL
};

static BOOL WINAPI mesv_valid(ID3D10EffectShaderVariable *s) { (void)s; return TRUE; }
static HRESULT WINAPI mesv_sdesc(ID3D10EffectShaderVariable *s, UINT i, D3D10_EFFECT_SHADER_DESC *d)
{
    MockEffShaderVar *m = (MockEffShaderVar *)s;
    if (i != 0) return E_INVALIDARG;
    memset(d, 0, sizeof *d);
    d->pBytecode = m->bc; d->BytecodeLength = m->bc_len;
    return S_OK;
}
static ID3D10EffectShaderVariableVtbl mock_eff_svar_vtbl = {
    mesv_valid, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    mesv_sdesc, NULL, NULL, NULL, NULL, NULL
};

static BOOL WINAPI mep_valid(ID3D10EffectPass *p) { (void)p; return TRUE; }
static HRESULT WINAPI mep_desc(ID3D10EffectPass *p, D3D10_PASS_DESC *d)
{
    MockEffPass *m = (MockEffPass *)p;
    memset(d, 0, sizeof *d);
    d->Name = m->name;
    return S_OK;
}
static HRESULT WINAPI mep_nosh(ID3D10EffectPass *p, D3D10_PASS_SHADER_DESC *d) { (void)p; memset(d, 0, sizeof *d); return S_OK; }
static HRESULT WINAPI mep_ps(ID3D10EffectPass *p, D3D10_PASS_SHADER_DESC *d)
{
    MockEffPass *m = (MockEffPass *)p;
    d->pShaderVariable = &m->ps_var->iface;
    d->ShaderIndex = 0;
    return S_OK;
}
static ID3D10EffectPassVtbl mock_eff_pass_vtbl = {
    mep_valid, mep_desc, mep_nosh, mep_nosh, mep_ps, NULL, NULL, NULL, NULL
};

static BOOL WINAPI metech_valid(ID3D10EffectTechnique *t) { (void)t; return TRUE; }
static HRESULT WINAPI metech_desc(ID3D10EffectTechnique *t, D3D10_TECHNIQUE_DESC *d)
{
    MockEffTech *m = (MockEffTech *)t;
    memset(d, 0, sizeof *d);
    d->Name = m->name; d->Passes = 1;
    return S_OK;
}
static ID3D10EffectPass *WINAPI metech_pbi(ID3D10EffectTechnique *t, UINT i)
{
    MockEffTech *m = (MockEffTech *)t;
    return i == 0 ? &m->pass0->iface : NULL;
}
static ID3D10EffectTechniqueVtbl mock_eff_tech_vtbl = {
    metech_valid, metech_desc, NULL, NULL, metech_pbi, NULL, NULL
};

static HRESULT WINAPI me_qi(ID3D10Effect *e, REFIID riid, void **out) { (void)e; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI me_ref(ID3D10Effect *e) { (void)e; return 1; }
static BOOL WINAPI me_valid(ID3D10Effect *e) { return ((MockEff *)e)->valid; }
static BOOL WINAPI me_pool(ID3D10Effect *e) { (void)e; return FALSE; }
static HRESULT WINAPI me_dev(ID3D10Effect *e, ID3D10Device **d) { (void)e; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI me_desc(ID3D10Effect *e, D3D10_EFFECT_DESC *d)
{
    (void)e;
    memset(d, 0, sizeof *d);
    d->ConstantBuffers = 1; d->GlobalVariables = 1; d->Techniques = 1;
    return S_OK;
}
static ID3D10EffectConstantBuffer *WINAPI me_cbi(ID3D10Effect *e, UINT i) { return i == 0 ? &((MockEff *)e)->cb0->iface : NULL; }
static ID3D10EffectConstantBuffer *WINAPI me_cbn(ID3D10Effect *e, LPCSTR n) { (void)e; (void)n; return NULL; }
static ID3D10EffectVariable *WINAPI me_vbi(ID3D10Effect *e, UINT i) { return i == 0 ? &((MockEff *)e)->glob0->iface : NULL; }
static ID3D10EffectVariable *WINAPI me_vbn(ID3D10Effect *e, LPCSTR n) { (void)e; (void)n; return NULL; }
static ID3D10EffectVariable *WINAPI me_vbs(ID3D10Effect *e, LPCSTR s) { (void)e; (void)s; return NULL; }
static ID3D10EffectTechnique *WINAPI me_tbi(ID3D10Effect *e, UINT i) { return i == 0 ? &((MockEff *)e)->tech0->iface : NULL; }
static ID3D10EffectTechnique *WINAPI me_tbn(ID3D10Effect *e, LPCSTR n) { (void)e; (void)n; return NULL; }
static HRESULT WINAPI me_opt(ID3D10Effect *e) { (void)e; return S_OK; }
static BOOL WINAPI me_isopt(ID3D10Effect *e) { (void)e; return FALSE; }
static ID3D10EffectVtbl mock_eff_vtbl = {
    me_qi, me_ref, me_ref, me_valid, me_pool, me_dev, me_desc, me_cbi, me_cbn, me_vbi, me_vbn, me_vbs, me_tbi, me_tbn, me_opt, me_isopt
};

static void test_disassemble_effect(const char *dll)
{
    typedef HRESULT (WINAPI *disasm_fx10_t)(ID3D10Effect *, BOOL, ID3D10Blob **);
    typedef HRESULT (WINAPI *disasm_fx47_t)(ID3D10Effect *, UINT, ID3D10Blob **);
    HMODULE m = LoadLibraryA(dll);
    disasm_fx10_t dis10 = (disasm_fx10_t)GetProcAddress(m, "D3D10DisassembleEffect");
    CHECK(dis10 != NULL);
    if (!dis10) return;

    MockEffType cb_ty = { { &mock_eff_type_vtbl }, "cbuffer", 1, 16 };
    MockEffType f4_ty = { { &mock_eff_type_vtbl }, "float4", 0, 16 };
    MockEffType tex_ty = { { &mock_eff_type_vtbl }, "Texture2D", 0, 0 };
    MockEffVar member0 = { { &mock_eff_var_vtbl }, "gTint", NULL, 0, &f4_ty, NULL };
    MockEffCB cb0 = { { &mock_eff_cb_vtbl }, "Globals", &cb_ty, &member0 };
    member0.parent_cb = &cb0.iface;
    MockEffVar glob0 = { { &mock_eff_var_vtbl }, "gTex", "TEX0", 0, &tex_ty, NULL };
    MockEffShaderVar ps_var = { { &mock_eff_svar_vtbl }, ps, sizeof ps };
    MockEffPass pass0 = { { &mock_eff_pass_vtbl }, "P0", &ps_var };
    MockEffTech tech0 = { { &mock_eff_tech_vtbl }, "RenderTech", &pass0 };
    MockEff eff = { { &mock_eff_vtbl }, TRUE, &cb0, &glob0, &tech0 };

    ID3D10Blob *b = (ID3D10Blob *)1;
    CHECK(dis10(NULL, FALSE, &b) == E_INVALIDARG && !b);
    CHECK(dis10(&eff.iface, FALSE, NULL) == E_INVALIDARG);
    eff.valid = FALSE;
    b = (ID3D10Blob *)1;
    CHECK(dis10(&eff.iface, FALSE, &b) == E_INVALIDARG && !b);
    eff.valid = TRUE;

    CHECK(dis10(&eff.iface, FALSE, &b) == S_OK && b);
    if (b) {
        const char *s = BUF(b);
        CHECK(strstr(s, "fx_4_0") && strstr(s, "cbuffer Globals") && strstr(s, "float4 gTint"));
        CHECK(strstr(s, "Texture2D gTex") && strstr(s, "technique10 RenderTech") && strstr(s, "pass P0"));
        CHECK(strstr(s, "SetPixelShader") && strstr(s, "mul") && strstr(s, "ret"));
        RELEASE(b);
    }

    /* Also check D3DDisassemble10Effect from d3dcompiler_47 & d3dcompiler_46 directly */
    HMODULE c47 = LoadLibraryA("d3dcompiler_47.dll"), c46 = LoadLibraryA("d3dcompiler_46.dll");
    disasm_fx47_t d47 = c47 ? (disasm_fx47_t)GetProcAddress(c47, "D3DDisassemble10Effect") : NULL;
    disasm_fx47_t d46 = c46 ? (disasm_fx47_t)GetProcAddress(c46, "D3DDisassemble10Effect") : NULL;
    CHECK(d47 != NULL && d46 != NULL);
    if (d47) {
        CHECK(d47(&eff.iface, 0, &b) == S_OK && b && strstr(BUF(b), "technique10 RenderTech"));
        RELEASE(b);
        /* Long (>260 char) identifiers must not be truncated by a fixed snprintf buffer */
        char long_name[301];
        memset(long_name, 'A', 296);
        memcpy(long_name + 296, "_END", 5);
        cb0.name = long_name;
        member0.name = long_name;
        tech0.name = long_name;
        pass0.name = long_name;
        CHECK(d47(&eff.iface, 0, &b) == S_OK && b);
        if (b) {
            const char *s = BUF(b);
            CHECK(strstr(s, "_END\n{\n") != NULL && strstr(s, "_END; // Offset: 0, size: 16\n") != NULL);
            RELEASE(b);
        }
    }
}

int main(void)
{
    test_masks("d3d10.dll");
    test_masks("d3d10_1.dll");
    test_shader_helpers("d3d10.dll");
    test_shader_helpers("d3d10_1.dll");
    test_disassemble_effect("d3d10.dll");
    test_disassemble_effect("d3d10_1.dll");
    printf(fails ? "D3D10 FAIL (%d)\n" : "D3D10 OK\n", fails);
    return fails != 0;
}
