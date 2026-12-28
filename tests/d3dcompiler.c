/* d3dcompiler_47/_46 on vkd3d-shader (src/d3dcompiler.cpp): at least one successful and one failing
 * case per function, #include through D3D_COMPILE_STANDARD_FILE_INCLUDE, and the file helpers. d3dcompiler_33..43
 * are the DirectX runtime's (tests/redist_dx_native.sh on Microsoft's d3dcompiler_43). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3dcompiler.h>
#include <d3d11shader.h>
#include "dxbc_test_util.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const GUID IID_Refl47 = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };
static const GUID IID_Refl12 = { 0x5a58797d, 0xa72c, 0x478d, { 0x8b, 0xa2, 0xef, 0xc6, 0xb0, 0xef, 0xe8, 0x8e } };
/* vkd3d before 2.1 (Arch's multilib lib32-vkd3d 2.0) reflects into ID3D12ShaderReflection only: Titania wraps that
 * as ID3D11ShaderReflection, so every check below runs on both. */

typedef HRESULT (WINAPI *compile_t)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *, ID3DInclude *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *compile2_t)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *, ID3DInclude *, const char *, const char *, UINT, UINT, UINT, const void *, SIZE_T, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *preprocess_t)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *, ID3DInclude *, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *reflect_t)(const void *, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *fromfile_t)(const WCHAR *, const D3D_SHADER_MACRO *, ID3DInclude *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *createblob_t)(SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *blobpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *blob1_t)(const void *, SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *disasm_t)(const void *, SIZE_T, UINT, const char *, ID3DBlob **);
typedef HRESULT (WINAPI *readblob_t)(const WCHAR *, ID3DBlob **);
typedef HRESULT (WINAPI *writeblob_t)(ID3DBlob *, const WCHAR *, BOOL);
typedef HRESULT (WINAPI *assemble_t)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *trace_offs_t)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
typedef HRESULT (WINAPI *disasm_reg_t)(const void *, SIZE_T, UINT, LPCSTR, SIZE_T, SIZE_T, SIZE_T *, ID3DBlob **);
typedef HRESULT (WINAPI *loadmod_t)(const void *, SIZE_T, ID3D11Module **);
typedef HRESULT (WINAPI *createlinker_t)(ID3D11Linker **);
typedef HRESULT (WINAPI *createflg_t)(UINT, ID3D11FunctionLinkingGraph **);
typedef HRESULT (WINAPI *reflectlib_t)(const void *, SIZE_T, REFIID, void **);

static HRESULT reflect11(reflect_t f, const void *d, SIZE_T n, ID3D11ShaderReflection **r) { return f(d, n, &IID_Refl47, (void **)r); }

static const char vs[] =
    "float4x4 mvp;\n"
    "struct VSIn { float3 pos : POSITION; float2 uv : TEXCOORD0; };\n"
    "struct VSOut { float4 pos : SV_Position; float2 uv : TEXCOORD0; };\n"
    "VSOut main(VSIn i) { VSOut o; o.pos = mul(float4(i.pos, 1.0), mvp); o.uv = i.uv; return o; }\n";

static void write_text(const char *path, const char *text) { FILE *f = fopen(path, "wb"); fputs(text, f); fclose(f); }

/* Dear ImGui's Direct3D 11 backend shaders (imgui_impl_dx11.cpp), byte for byte what the 32-bit Plutonium
 * launcher compiles at start: without a 32-bit vkd3d its window stayed blank. */
static const char imgui_vs[] =
    "cbuffer vertexBuffer : register(b0) { float4x4 ProjectionMatrix; };\n"
    "struct VS_INPUT { float2 pos : POSITION; float4 col : COLOR0; float2 uv : TEXCOORD0; };\n"
    "struct PS_INPUT { float4 pos : SV_POSITION; float4 col : COLOR0; float2 uv : TEXCOORD0; };\n"
    "PS_INPUT main(VS_INPUT input) { PS_INPUT output;\n"
    "  output.pos = mul(ProjectionMatrix, float4(input.pos.xy, 0.f, 1.f));\n"
    "  output.col = input.col; output.uv = input.uv; return output; }\n";
static const char imgui_ps[] =
    "struct PS_INPUT { float4 pos : SV_POSITION; float4 col : COLOR0; float2 uv : TEXCOORD0; };\n"
    "sampler sampler0; Texture2D texture0;\n"
    "float4 main(PS_INPUT input) : SV_Target { float4 out_col = input.col * texture0.Sample(sampler0, input.uv); return out_col; }\n";
/* Shader model 5: a structured buffer and an unordered-access view in a pixel shader */
static const char sm5_ps[] =
    "struct L { float3 c; float i; };\n"
    "StructuredBuffer<L> lights : register(t1); RWTexture2D<float4> outp : register(u1);\n"
    "cbuffer cb : register(b2) { uint count; };\n"
    "float4 main(float4 p : SV_Position) : SV_Target { float3 a = 0; for (uint k = 0; k < count; k++) a += lights[k].c * lights[k].i;\n"
    "  outp[uint2(p.xy)] = float4(a, 1); return float4(a, 1); }\n";

/* An application ID3DInclude (C vtable, called back by the compiler) */
static int inc_opens, inc_closes;
static const void *inc_last;
static HRESULT WINAPI inc_open(ID3DInclude *This, D3D_INCLUDE_TYPE type, const char *name, const void *parent, const void **data, UINT *bytes)
{
    static const char body[] = "#define TINT float4(0.25, 0.5, 0.75, 1)\n";
    (void)This; (void)parent;
    inc_opens++;
    if (type != D3D_INCLUDE_LOCAL || strcmp(name, "tint.hlsli")) return E_FAIL;
    *data = inc_last = body;
    *bytes = sizeof body - 1;
    return S_OK;
}
static HRESULT WINAPI inc_close(ID3DInclude *This, const void *data) { (void)This; if (data == inc_last) inc_closes++; return S_OK; }
static ID3DIncludeVtbl inc_vtbl = { inc_open, inc_close };

#ifdef __i386__
/* call_misaligned(f, args, n, off): the stdcall f(args[0..n-1]) entered with esp = off mod 16 at the call
 * instruction (Windows code only keeps 4-byte alignment; i386 Linux libraries assume 16) */
ULONG_PTR __cdecl call_misaligned(void *f, const ULONG_PTR *args, int n, int off);
__asm__(".globl _call_misaligned\n_call_misaligned:\n"
        "push %ebp\nmov %esp,%ebp\npush %esi\npush %edi\n"
        "mov 16(%ebp),%ecx\nlea 64(,%ecx,4),%eax\nmov %esp,%edx\nsub %eax,%edx\nand $-16,%edx\nadd 20(%ebp),%edx\n"
        "mov %edx,%esp\nmov 12(%ebp),%esi\nmov %esp,%edi\ncld\nrep movsl\n"
        "call *8(%ebp)\n"
        "lea -8(%ebp),%esp\npop %edi\npop %esi\npop %ebp\nret\n");
#endif

#define BAD ((ID3DBlob *)(ULONG_PTR)0xdeadbeef)
/* D3D11_SHADER_DESC.Version (mingw has no D3D11_SHVER_* macros): type 0 pixel, 1 vertex; major version */
#define SHVER_TYPE(v) (((v) >> 16) & 0xffff)
#define SHVER_MAJOR(v) (((v) >> 4) & 0xf)
/* Without a compiler library (TITANIA_VKD3D_PATH=0 or a directory without vkd3d; the 32-bit runtime without
 * lib32-vkd3d): what needs vkd3d fails with HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) and clears its outputs,
 * argument errors still come first, and what needs no compiler works. A compile or preprocess error blob says why
 * (games print errors->GetBufferPointer() on failure). */
static int nolib_err(ID3DBlob *e)
{
    int ok = e && e != BAD && e->lpVtbl->GetBufferSize(e) > 1 && strstr((const char *)e->lpVtbl->GetBufferPointer(e), "libvkd3d-utils");
    if (e && e != BAD) e->lpVtbl->Release(e);
    return ok;
}
static int nolib_tests(HMODULE m, HMODULE m46)
{
    const HRESULT nf = HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
    compile_t c = (compile_t)GetProcAddress(m, "D3DCompile"), c46 = (compile_t)GetProcAddress(m46, "D3DCompile");
    compile2_t c2 = (compile2_t)GetProcAddress(m, "D3DCompile2");
    preprocess_t pp = (preprocess_t)GetProcAddress(m, "D3DPreprocess");
    reflect_t rf = (reflect_t)GetProcAddress(m, "D3DReflect");
    disasm_t da = (disasm_t)GetProcAddress(m, "D3DDisassemble");
    fromfile_t ff = (fromfile_t)GetProcAddress(m, "D3DCompileFromFile");
    createblob_t cb = (createblob_t)GetProcAddress(m, "D3DCreateBlob");
    strip_t st = (strip_t)GetProcAddress(m, "D3DStripShader");
    CHECK(c && c46 && c2 && pp && rf && da && ff && cb && st);
    if (fails) return fails;
    ID3DBlob *code = BAD, *err = BAD;
    for (int i = 0; i < 3; i++) {   /* every call, not only the first (the library is looked up once) */
        code = err = BAD;
        CHECK(c(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, &err) == nf && !code && nolib_err(err));
    }
    code = err = BAD;
    CHECK(c46(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err) == nf && !code && nolib_err(err));
    code = BAD;
    CHECK(c(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &code, NULL) == nf && !code);
    code = err = BAD;
    CHECK(c(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", NULL, 0, 0, &code, &err) == E_INVALIDARG && !code && !err); /* no target */
    CHECK(c(NULL, 0, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, NULL) == E_FAIL);   /* golden p4.gfx.d3dcompiler.Compile.null_src */
    code = err = BAD;
    CHECK(c2(sm5_ps, sizeof sm5_ps - 1, "sm5.hlsl", NULL, D3D_COMPILE_STANDARD_FILE_INCLUDE, "main", "ps_5_0", 0, 0, 0, NULL, 0, &code, &err) == nf
          && !code && nolib_err(err));
    code = err = BAD;
    CHECK(pp(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, &code, &err) == nf && !code && nolib_err(err));
    CHECK(pp(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG);
    {   unsigned char dxbc[64] = "DXBC";
        void *r = (void *)BAD;
        /* a malformed container or one shorter than a DXBC header: D3DERR_INVALIDCALL before any library (Wine
         * d3dcompiler_43 reflection.c test_reflection_references, D3D_COMPILER_VERSION 47) */
        CHECK(rf(dxbc, sizeof dxbc, &IID_Refl47, &r) == (HRESULT)0x8876086c && !r);
        r = (void *)BAD;
        CHECK(rf(dxbc, 31, &IID_Refl47, &r) == (HRESULT)0x8876086c && !r);
        code = BAD;
        CHECK(da(dxbc, sizeof dxbc, 0, NULL, &code) == nf && !code);
        CHECK(da(dxbc, sizeof dxbc, 0, NULL, NULL) == E_INVALIDARG); }
    write_text("nolib.hlsl", imgui_ps);
    code = err = BAD;
    CHECK(ff(L"nolib.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err) == nf && !code && nolib_err(err));
    CHECK(ff(L"no such dir\\x.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, NULL) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)); /* the file first */
    DeleteFileA("nolib.hlsl");
    code = BAD;
    CHECK(cb(4, &code) == S_OK && code && code != BAD && code->lpVtbl->GetBufferSize(code) == 4);   /* no compiler needed */
    if (code && code != BAD) code->lpVtbl->Release(code);
    if (!fails) printf("D3DCOMPILER NOLIB OK\n");
    return fails;
}

int main(int argc, char **argv)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll"), m46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(m && m46);
    if (!m || !m46) { printf("D3DCOMPILER FAIL\n"); return 1; }
    if (argc > 1 && !strcmp(argv[1], "nolib")) return nolib_tests(m, m46);
    /* the DirectX runtime's compilers: no builtin (TITANIA_VCREDIST=0: nothing installs them) */
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("d3dcompiler_43.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(!LoadLibraryA("d3dcompiler_33.dll"));
#define GET(t, n) t p##n = (t)GetProcAddress(m, #n); CHECK(p##n != NULL)
    GET(compile_t, D3DCompile); GET(compile2_t, D3DCompile2); GET(preprocess_t, D3DPreprocess); GET(reflect_t, D3DReflect);
    GET(fromfile_t, D3DCompileFromFile); GET(createblob_t, D3DCreateBlob); GET(blobpart_t, D3DGetBlobPart); GET(blob1_t, D3DGetInputSignatureBlob);
    GET(blob1_t, D3DGetOutputSignatureBlob); GET(strip_t, D3DStripShader); GET(disasm_t, D3DDisassemble); GET(readblob_t, D3DReadFileToBlob);
    GET(writeblob_t, D3DWriteBlobToFile);
    compile_t compile46 = (compile_t)GetProcAddress(m46, "D3DCompile");
    CHECK(compile46 != NULL);
    if (fails) { printf("D3DCOMPILER FAIL\n"); return 1; }

    ID3DBlob *code = NULL, *err = NULL, *b = NULL;
    HRESULT hr;

    /* ---- D3DCompile ---- */
    hr = pD3DCompile(vs, strlen(vs), "vs.hlsl", NULL, NULL, "main", NULL, 0, 0, &code, &err);
    CHECK(hr == E_INVALIDARG && !code);                                                /* no target */
    hr = pD3DCompile("float4 main( : SV_Target { return 1; }", 37, "bad.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err);
    CHECK(FAILED(hr) && !code && err && err->lpVtbl->GetBufferSize(err) > 1);              /* a syntax error with messages */
    if (err) { CHECK(strstr((const char *)err->lpVtbl->GetBufferPointer(err), "bad.hlsl") != NULL); err->lpVtbl->Release(err); err = NULL; }
    hr = pD3DCompile(vs, strlen(vs), "vs.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &code, &err);
    CHECK(hr == S_OK && code && code->lpVtbl->GetBufferSize(code) > 32 && !memcmp(code->lpVtbl->GetBufferPointer(code), "DXBC", 4));
    if (err) { err->lpVtbl->Release(err); err = NULL; }
    {   ID3DBlob *c46 = NULL;
        CHECK(compile46(vs, strlen(vs), "vs.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &c46, NULL) == S_OK && c46);
        if (c46) c46->lpVtbl->Release(c46); }

    /* ---- D3DCompile2 with defines ---- */
    {
        static const char ps[] = "float4 main() : SV_Target { return COLOR; }";
        D3D_SHADER_MACRO defs[] = { { "COLOR", "float4(1, 0, 0, 1)" }, { NULL, NULL } };
        ID3DBlob *p = NULL;
        CHECK(FAILED(pD3DCompile2(ps, sizeof ps - 1, "ps.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, 0, NULL, 0, &p, NULL)) && !p);   /* COLOR undefined */
        CHECK(pD3DCompile2(ps, sizeof ps - 1, "ps.hlsl", defs, NULL, "main", "ps_4_0", 0, 0, 0, NULL, 0, &p, NULL) == S_OK && p);
        if (p) p->lpVtbl->Release(p);
    }

    /* ---- the ImGui Direct3D 11 shaders (Plutonium launcher) and shader model 5, compiled and reflected ---- */
    {
        ID3DBlob *v = NULL, *p = NULL, *p5 = NULL;
        CHECK(pD3DCompile(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &v, NULL) == S_OK && v);
        CHECK(pD3DCompile(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &p, NULL) == S_OK && p);
        CHECK(pD3DCompile(sm5_ps, sizeof sm5_ps - 1, "sm5.hlsl", NULL, NULL, "main", "ps_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &p5, &err) == S_OK && p5);
        if (err) { printf("    %s\n", (const char *)err->lpVtbl->GetBufferPointer(err)); err->lpVtbl->Release(err); err = NULL; }
        ID3D11ShaderReflection *r = NULL;
        D3D11_SHADER_DESC d;
        /* a canary right after the D3D11 binding description: nothing writes D3D12's longer one (BindSpace, uID) */
        struct { D3D11_SHADER_INPUT_BIND_DESC d; UINT canary[2]; } bdc;
        D3D11_SHADER_INPUT_BIND_DESC *bd = &bdc.d;
        bdc.canary[0] = bdc.canary[1] = 0xabababab;
        if (v && reflect11(pD3DReflect, v->lpVtbl->GetBufferPointer(v), v->lpVtbl->GetBufferSize(v), &r) == S_OK && r) {
            CHECK(r->lpVtbl->GetDesc(r, &d) == S_OK && d.InputParameters == 3 && d.OutputParameters == 3 && d.ConstantBuffers == 1
                  && SHVER_TYPE(d.Version) == 1 && SHVER_MAJOR(d.Version) == 4);
            D3D11_SIGNATURE_PARAMETER_DESC sp;
            CHECK(r->lpVtbl->GetInputParameterDesc(r, 1, &sp) == S_OK && !strcmp(sp.SemanticName, "COLOR") && sp.Mask == 0xf);
            r->lpVtbl->Release(r); r = NULL;
        } else CHECK(!"D3DReflect(ImGui VS)");
        if (p && reflect11(pD3DReflect, p->lpVtbl->GetBufferPointer(p), p->lpVtbl->GetBufferSize(p), &r) == S_OK && r) {
            CHECK(r->lpVtbl->GetDesc(r, &d) == S_OK && d.BoundResources == 2 && SHVER_TYPE(d.Version) == 0);
            CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "texture0", bd) == S_OK && bd->Type == D3D_SIT_TEXTURE && bd->BindPoint == 0);
            CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "sampler0", bd) == S_OK && bd->Type == D3D_SIT_SAMPLER);
            CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "nothing", bd) == E_INVALIDARG);
            r->lpVtbl->Release(r); r = NULL;
        } else CHECK(!"D3DReflect(ImGui PS)");
        if (p5) {
            const void *x = p5->lpVtbl->GetBufferPointer(p5); SIZE_T xn = p5->lpVtbl->GetBufferSize(p5);
            if (reflect11(pD3DReflect, x, xn, &r) == S_OK && r) {
                /* the structured buffer counts as a constant buffer too (D3D_CT_RESOURCE_BIND_INFO), like on Windows */
                CHECK(r->lpVtbl->GetDesc(r, &d) == S_OK && SHVER_MAJOR(d.Version) == 5 && d.ConstantBuffers == 2 && d.BoundResources == 3);
                CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "lights", bd) == S_OK && bd->Type == D3D_SIT_STRUCTURED && bd->BindPoint == 1);
                CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "outp", bd) == S_OK && bd->Type == D3D_SIT_UAV_RWTYPED && bd->BindPoint == 1);
                CHECK(bdc.canary[0] == 0xabababab && bdc.canary[1] == 0xabababab);
                CHECK(r->lpVtbl->GetResourceBindingDesc(r, 0, bd) == S_OK && bd->Name && bdc.canary[0] == 0xabababab && bdc.canary[1] == 0xabababab);
                CHECK(r->lpVtbl->GetResourceBindingDesc(r, 3, bd) == E_INVALIDARG);   /* past the last of 3 */
                CHECK(r->lpVtbl->GetResourceBindingDesc(r, 0, NULL) == E_INVALIDARG);
                CHECK(r->lpVtbl->GetResourceBindingDescByName(r, "lights", NULL) == E_INVALIDARG);
                CHECK(r->lpVtbl->GetResourceBindingDescByName(r, NULL, bd) == E_INVALIDARG);
                /* the constant buffer of the structured buffer and its variable, through the D3D11 interfaces */
                ID3D11ShaderReflectionConstantBuffer *cb = r->lpVtbl->GetConstantBufferByName(r, "cb");
                D3D11_SHADER_BUFFER_DESC cbd;
                CHECK(cb && cb->lpVtbl->GetDesc(cb, &cbd) == S_OK && !strcmp(cbd.Name, "cb") && cbd.Variables == 1 && cbd.Size == 16);
                ID3D11ShaderReflectionVariable *var = r->lpVtbl->GetVariableByName(r, "count");
                D3D11_SHADER_VARIABLE_DESC vd;
                CHECK(var && var->lpVtbl->GetDesc(var, &vd) == S_OK && !strcmp(vd.Name, "count") && vd.Size == 4 && vd.StartOffset == 0);
                ID3D11ShaderReflectionType *ty = var ? var->lpVtbl->GetType(var) : NULL;
                D3D11_SHADER_TYPE_DESC td;
                CHECK(ty && ty->lpVtbl->GetDesc(ty, &td) == S_OK && td.Class == D3D_SVC_SCALAR && td.Type == D3D_SVT_UINT);
                CHECK(r->lpVtbl->GetMovInstructionCount(r) < 1000 && r->lpVtbl->IsSampleFrequencyShader(r) == FALSE);
                /* COM identity and reference counting */
                void *q = NULL;
                CHECK(r->lpVtbl->QueryInterface(r, &IID_Refl47, &q) == S_OK && q == r);
                if (q) r->lpVtbl->Release(r);
                q = NULL;
                CHECK(r->lpVtbl->QueryInterface(r, &IID_IUnknown, &q) == S_OK && q == r);
                if (q) r->lpVtbl->Release(r);
                q = (void *)BAD;
                CHECK(r->lpVtbl->QueryInterface(r, &IID_ID3D10Blob, &q) == E_NOINTERFACE && !q);
                CHECK(r->lpVtbl->AddRef(r) == 2 && r->lpVtbl->Release(r) == 1);
                r->lpVtbl->Release(r); r = NULL;
            } else CHECK(!"D3DReflect(SM5 PS)");
            /* a container cut short by one byte or to its header: rejected, no object */
            r = (ID3D11ShaderReflection *)BAD;
            CHECK(FAILED(pD3DReflect(x, xn - 1, &IID_Refl47, (void **)&r)) && !r);
            r = (ID3D11ShaderReflection *)BAD;
            CHECK(FAILED(pD3DReflect(x, 32, &IID_Refl47, (void **)&r)) && !r);
            ID3DBlob *t = NULL;
            CHECK(pD3DDisassemble(x, xn, 0, NULL, &t) == S_OK && t && strstr((const char *)t->lpVtbl->GetBufferPointer(t), "ps_5_0"));
            if (t) t->lpVtbl->Release(t);
        }
        /* the source ends exactly at the end of committed memory (no NUL after it): nothing reads past it */
        {
            SYSTEM_INFO si; GetSystemInfo(&si);
            char *pg = VirtualAlloc(NULL, 2 * si.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            DWORD old;
            CHECK(pg && VirtualProtect(pg + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old));
            if (pg) {
                char *src = pg + si.dwPageSize - (sizeof imgui_ps - 1);
                memcpy(src, imgui_ps, sizeof imgui_ps - 1);
                ID3DBlob *e = NULL;
                CHECK(pD3DCompile(src, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &e, NULL) == S_OK && e);
                if (e) e->lpVtbl->Release(e);
                e = NULL;
                CHECK(pD3DPreprocess(src, sizeof imgui_ps - 1, NULL, NULL, NULL, &e, NULL) == S_OK && e);
                if (e) e->lpVtbl->Release(e);
                if (p) {   /* a DXBC container at the end of memory */
                    char *dx = pg + si.dwPageSize - p->lpVtbl->GetBufferSize(p);
                    memcpy(dx, p->lpVtbl->GetBufferPointer(p), p->lpVtbl->GetBufferSize(p));
                    CHECK(reflect11(pD3DReflect, dx, p->lpVtbl->GetBufferSize(p), &r) == S_OK && r);
                    if (r) { r->lpVtbl->Release(r); r = NULL; }
                }
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
        /* an empty source or a missing entry point: an error, no code */
        {
            ID3DBlob *e = BAD, *m2 = NULL;
            CHECK(FAILED(pD3DCompile("", 0, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &e, &m2)) && !e);
            if (m2) m2->lpVtbl->Release(m2);
            e = BAD; m2 = NULL;
            CHECK(FAILED(pD3DCompile(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "nomain", "ps_4_0", 0, 0, &e, &m2)) && !e && m2);
            if (m2) m2->lpVtbl->Release(m2);
            e = BAD;
            CHECK(FAILED(pD3DCompile(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_9_9", 0, 0, &e, NULL)) && !e); /* unknown target */
        }
        /* the application's ID3DInclude, called back by the compiler; Close gets what Open returned */
        {
            static const char src[] = "#include \"tint.hlsli\"\nfloat4 main() : SV_Target { return TINT; }\n";
            static const char bad[] = "#include \"missing.hlsli\"\nfloat4 main() : SV_Target { return 0; }\n";
            ID3DInclude inc = { &inc_vtbl };
            ID3DBlob *e = NULL, *m2 = NULL;
            inc_opens = inc_closes = 0;
            CHECK(pD3DCompile(src, sizeof src - 1, "i.hlsl", NULL, &inc, "main", "ps_4_0", 0, 0, &e, NULL) == S_OK && e);
            CHECK(inc_opens == 1 && inc_closes == 1);
            if (e) e->lpVtbl->Release(e);
            e = BAD;
            CHECK(FAILED(pD3DCompile(bad, sizeof bad - 1, "i.hlsl", NULL, &inc, "main", "ps_4_0", 0, 0, &e, &m2)) && !e && m2);
            CHECK(inc_opens == 2 && inc_closes == 1);   /* a failed Open is not closed */
            if (m2) m2->lpVtbl->Release(m2);
        }
#ifdef __i386__
        /* i386: D3DCompile and D3DReflect entered with a stack aligned to 4 only, like Windows code may call them */
        for (int off = 4; off < 16; off += 4) {
            ID3DBlob *e = NULL;
            ULONG_PTR a[11] = { (ULONG_PTR)imgui_ps, sizeof imgui_ps - 1, 0, 0, 0, (ULONG_PTR)"main", (ULONG_PTR)"ps_4_0", 0, 0, (ULONG_PTR)&e, 0 };
            CHECK(call_misaligned((void *)pD3DCompile, a, 11, off) == S_OK && e);
            if (e) {
                ULONG_PTR ra[4] = { (ULONG_PTR)e->lpVtbl->GetBufferPointer(e), e->lpVtbl->GetBufferSize(e), (ULONG_PTR)&IID_Refl47, (ULONG_PTR)&r };
                CHECK(call_misaligned((void *)pD3DReflect, ra, 4, off) == S_OK && r);
                if (r) {
                    ULONG_PTR ga[2] = { (ULONG_PTR)r, (ULONG_PTR)&d };
                    CHECK(call_misaligned((void *)r->lpVtbl->GetDesc, ga, 2, off) == S_OK && d.BoundResources == 2);
                    r->lpVtbl->Release(r); r = NULL;
                }
                e->lpVtbl->Release(e);
            }
        }
#endif
        if (v) v->lpVtbl->Release(v);
        if (p) p->lpVtbl->Release(p);
        if (p5) p5->lpVtbl->Release(p5);
    }

    /* ---- D3DPreprocess ---- */
    {
        static const char src[] = "#define X 42\nint v = X;\n#error stop\n";
        CHECK(pD3DPreprocess(src, sizeof src - 1, "pp.hlsl", NULL, NULL, NULL, NULL) == E_INVALIDARG);
        CHECK(FAILED(pD3DPreprocess(src, sizeof src - 1, "pp.hlsl", NULL, NULL, &b, &err)));      /* #error */
        if (b) { b->lpVtbl->Release(b); b = NULL; }
        if (err) { err->lpVtbl->Release(err); err = NULL; }
        CHECK(pD3DPreprocess(src, sizeof src - 13, "pp.hlsl", NULL, NULL, &b, NULL) == S_OK && b);
        if (b) { CHECK(strstr((const char *)b->lpVtbl->GetBufferPointer(b), "42") != NULL); b->lpVtbl->Release(b); b = NULL; }
    }

    /* ---- #include through the standard handler, relative to the including file ---- */
    {
        CreateDirectoryA("hlsl", NULL); CreateDirectoryA("hlsl\\sub", NULL);
        write_text("hlsl\\main.hlsl", "#include \"sub/common.hlsli\"\nfloat4 main() : SV_Target { return VALUE; }\n");
        write_text("hlsl\\sub\\common.hlsli", "#include \"inner.hlsli\"\n");                /* relative to sub/ */
        write_text("hlsl\\sub\\inner.hlsli", "#define VALUE float4(0, 1, 0, 1)\n");
        ID3DBlob *p = NULL;
        CHECK(pD3DCompileFromFile(L"hlsl\\missing.hlsl", NULL, D3D_COMPILE_STANDARD_FILE_INCLUDE, "main", "ps_4_0", 0, 0, &p, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
        CHECK(FAILED(pD3DCompileFromFile(L"hlsl\\main.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &p, &err)));   /* no include handler */
        if (err) { err->lpVtbl->Release(err); err = NULL; }
        CHECK(pD3DCompileFromFile(L"hlsl\\main.hlsl", NULL, D3D_COMPILE_STANDARD_FILE_INCLUDE, "main", "ps_4_0", 0, 0, &p, &err) == S_OK && p);
        if (err) { printf("    %s\n", (const char *)err->lpVtbl->GetBufferPointer(err)); err->lpVtbl->Release(err); err = NULL; }
        if (p) p->lpVtbl->Release(p);
    }

    /* ---- D3DReflect ---- */
    {
        ID3D11ShaderReflection *r = NULL;
        CHECK(pD3DReflect("junk", 4, &IID_Refl47, (void **)&r) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */ && !r);
        {   /* an interface the compiler cannot reflect into: E_INVALIDARG on d3dcompiler_47 (Windows/Wine parity) */
            void *q = (void *)BAD;
            CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_ID3D10Blob, &q) == E_INVALIDARG && !q);
            q = (void *)BAD;
            CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_IUnknown, &q) == E_INVALIDARG && !q);
            q = NULL;   /* ID3D12ShaderReflection: what vkd3d reflects into */
            CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_Refl12, &q) == S_OK && q);
            if (q) ((IUnknown *)q)->lpVtbl->Release((IUnknown *)q);
        }
        CHECK(reflect11(pD3DReflect, code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &r) == S_OK && r);
        if (r) {
            D3D11_SHADER_DESC d;
            CHECK(r->lpVtbl->GetDesc(r, &d) == S_OK && d.InputParameters == 2 && d.OutputParameters == 2 && d.ConstantBuffers == 1);
            D3D11_SIGNATURE_PARAMETER_DESC sp;
            CHECK(r->lpVtbl->GetInputParameterDesc(r, 0, &sp) == S_OK && !strcmp(sp.SemanticName, "POSITION"));
            CHECK(r->lpVtbl->GetInputParameterDesc(r, 9, &sp) == E_INVALIDARG);
            r->lpVtbl->Release(r);
        }
    }

    /* ---- blob helpers ---- */
    const void *dx = code->lpVtbl->GetBufferPointer(code); SIZE_T dn = code->lpVtbl->GetBufferSize(code);
    CHECK(pD3DCreateBlob(16, NULL) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */);
    CHECK(pD3DCreateBlob(16, &b) == S_OK && b && b->lpVtbl->GetBufferSize(b) == 16);
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(FAILED(pD3DGetBlobPart("not dxbc", 8, D3D_BLOB_INPUT_SIGNATURE_BLOB, 0, &b)) && !b);
    CHECK(pD3DGetBlobPart(dx, dn, D3D_BLOB_INPUT_SIGNATURE_BLOB, 0, &b) == S_OK && b && !memcmp(b->lpVtbl->GetBufferPointer(b), "DXBC", 4));
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(FAILED(pD3DGetInputSignatureBlob(NULL, 0, &b)) && !b);
    CHECK(pD3DGetInputSignatureBlob(dx, dn, &b) == S_OK && b);
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(pD3DGetOutputSignatureBlob(dx, dn, &b) == S_OK && b);
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(pD3DStripShader(NULL, 0, 0, &b) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */);
    CHECK(pD3DStripShader(dx, dn, D3DCOMPILER_STRIP_REFLECTION_DATA, &b) == S_OK && b && b->lpVtbl->GetBufferSize(b) < dn);
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(pD3DDisassemble(NULL, 0, 0, NULL, &b) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */);
    CHECK(pD3DDisassemble(dx, 0, 0, NULL, &b) == E_INVALIDARG);
    CHECK(pD3DDisassemble(dx, dn, 0, NULL, &b) == S_OK && b && strstr((const char *)b->lpVtbl->GetBufferPointer(b), "vs_4_0"));
    if (b) { b->lpVtbl->Release(b); b = NULL; }

    /* ---- D3DWriteBlobToFile / D3DReadFileToBlob ---- */
    DeleteFileA("shader.cso");
    CHECK(pD3DReadFileToBlob(L"no\\such\\file.cso", &b) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) || pD3DReadFileToBlob(L"no\\such\\file.cso", &b) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(pD3DWriteBlobToFile(code, L"shader.cso", FALSE) == S_OK);
    CHECK(pD3DWriteBlobToFile(code, L"shader.cso", FALSE) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS));   /* no overwrite */
    CHECK(pD3DWriteBlobToFile(code, L"shader.cso", TRUE) == S_OK);
    CHECK(pD3DReadFileToBlob(L"shader.cso", &b) == S_OK && b && b->lpVtbl->GetBufferSize(b) == dn && !memcmp(b->lpVtbl->GetBufferPointer(b), dx, dn));
    if (b) b->lpVtbl->Release(b);
    DeleteFileA("shader.cso");

    /* ---- D3DAssemble cross-checked with vkd3d D3DDisassemble ---- */
    {
        GET(assemble_t, D3DAssemble);
        if (pD3DAssemble) {
            static const char ps20[] =
                "ps_2_0\n"
                "def c0, 0.5, 0.25, 1.0, 1.0\n"
                "dcl v0\n"
                "mul r0, v0, c0\n"
                "mov oC0, r0\n";
            ID3DBlob *ab = NULL, *ae = NULL, *dis = NULL;
            CHECK(pD3DAssemble(ps20, sizeof ps20 - 1, "ps20.psh", NULL, NULL, 0, &ab, &ae) == S_OK && ab && !ae);
            if (ab) {
                CHECK(pD3DDisassemble(ab->lpVtbl->GetBufferPointer(ab), ab->lpVtbl->GetBufferSize(ab), 0, NULL, &dis) == S_OK && dis);
                if (dis) {
                    const char *ds = (const char *)dis->lpVtbl->GetBufferPointer(dis);
                    CHECK(strstr(ds, "ps_2_0") && strstr(ds, "mul"));
                    dis->lpVtbl->Release(dis);
                }
                ab->lpVtbl->Release(ab);
            }
            if (ae) ae->lpVtbl->Release(ae);
        }
    }

    /* ---- D3DGetTraceInstructionOffsets & D3DDisassembleRegion on compiled HLSL ---- */
    {
        GET(trace_offs_t, D3DGetTraceInstructionOffsets);
        GET(disasm_reg_t, D3DDisassembleRegion);
        if (pD3DGetTraceInstructionOffsets && pD3DDisassembleRegion) {
            SIZE_T total_exec = 0, total_all = 0;
            SIZE_T offs[32] = { 0 };
            CHECK(pD3DGetTraceInstructionOffsets(dx, dn, 0, 0, 32, offs, &total_exec) == S_OK && total_exec >= 2);
            CHECK(pD3DGetTraceInstructionOffsets(dx, dn, 1 /* INCLUDE_NON_EXEC */, 0, 0, NULL, &total_all) == S_OK && total_all > total_exec);
            for (SIZE_T i = 1; i < total_exec && i < 32; i++) CHECK(offs[i] > offs[i - 1]);
            SIZE_T finish = 0;
            ID3DBlob *reg = NULL;
            CHECK(pD3DDisassembleRegion(dx, dn, 0, "vs_region", offs[0], 1, &finish, &reg) == S_OK && reg);
            if (reg) {
                CHECK(strstr((const char *)reg->lpVtbl->GetBufferPointer(reg), "vs_region") != NULL);
                if (total_exec >= 2) CHECK(finish == offs[1]);
                reg->lpVtbl->Release(reg);
            }
            /* D3D_DISASM_ENABLE_COLOR_CODE (0x1) must not degrade output to operand-less fallback */
            reg = NULL;
            CHECK(pD3DDisassembleRegion(dx, dn, 0x1, NULL, offs[0], 1, &finish, &reg) == S_OK && reg);
            if (reg) {
                const char *rs = (const char *)reg->lpVtbl->GetBufferPointer(reg);
                CHECK(strchr(rs, ',') != NULL);
                reg->lpVtbl->Release(reg);
            }
        }
    }

    /* ---- D3DLoadModule + Bind*ByName + D3DCreateLinker + Link -> D3DReflect verifies rebound slots ---- */
    {
        GET(loadmod_t, D3DLoadModule);
        GET(createlinker_t, D3DCreateLinker);
        GET(createflg_t, D3DCreateFunctionLinkingGraph);
        if (pD3DLoadModule && pD3DCreateLinker && pD3DCreateFunctionLinkingGraph) {
            ID3DBlob *ivs = NULL, *ips = NULL;
            CHECK(pD3DCompile(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &ivs, NULL) == S_OK && ivs);
            CHECK(pD3DCompile(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &ips, NULL) == S_OK && ips);
            ID3D11Linker *lnk = NULL;
            CHECK(pD3DCreateLinker(&lnk) == S_OK && lnk);
            if (ivs && lnk) {
                /* Standalone non-library vs_4_0 shader fails Link with E_FAIL (Win11 26100 parity). */
                {
                    ID3D11Module *rmod = NULL;
                    ID3D11ModuleInstance *rinst = NULL;
                    ID3DBlob *rout = NULL, *rerr = NULL;
                    CHECK(pD3DLoadModule(ivs->lpVtbl->GetBufferPointer(ivs), ivs->lpVtbl->GetBufferSize(ivs), &rmod) == S_OK && rmod);
                    if (rmod && rmod->lpVtbl->CreateInstance(rmod, "", &rinst) == S_OK && rinst) {
                        CHECK(lnk->lpVtbl->Link(lnk, rinst, "main", "vs_4_0", 0, &rout, &rerr) == E_FAIL && !rout && rerr);
                        if (rerr) rerr->lpVtbl->Release(rerr);
                        rinst->lpVtbl->Release(rinst);
                    }
                    if (rmod) rmod->lpVtbl->Release(rmod);
                }
                size_t lib_len = 0;
                unsigned char *lib_buf = dxbc_test_wrap_lib(ivs->lpVtbl->GetBufferPointer(ivs), ivs->lpVtbl->GetBufferSize(ivs), "main", &lib_len);
                ID3D11Module *mod = NULL;
                ID3D11ModuleInstance *inst = NULL;
                CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &mod) == S_OK && mod);
                free(lib_buf);
                if (mod) {
                    CHECK(mod->lpVtbl->CreateInstance(mod, "", &inst) == S_OK && inst);
                    if (inst) {
                        CHECK(inst->lpVtbl->BindConstantBufferByName(inst, "vertexBuffer", 3, 0) == S_OK);
                        CHECK(inst->lpVtbl->BindConstantBufferByName(inst, "noSuchCB", 4, 0) == S_FALSE);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, inst, "main", "vs_4_0", 0, &linked, &lerr) == S_OK && linked && !lerr);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_INPUT_BIND_DESC bd;
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "vertexBuffer", &bd) == S_OK && bd.BindPoint == 3);
                                rr->lpVtbl->Release(rr);
                            }
                            ID3DBlob *dis = NULL;
                            CHECK(pD3DDisassemble(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), 0, NULL, &dis) == S_OK && dis);
                            if (dis) {
                                CHECK(strstr((const char *)dis->lpVtbl->GetBufferPointer(dis), "cb3") != NULL);
                                dis->lpVtbl->Release(dis);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        inst->lpVtbl->Release(inst);
                    }
                    mod->lpVtbl->Release(mod);
                }
            }
            if (ips && lnk) {
                size_t lib_len = 0;
                unsigned char *lib_buf = dxbc_test_wrap_lib(ips->lpVtbl->GetBufferPointer(ips), ips->lpVtbl->GetBufferSize(ips), "main", &lib_len);
                ID3D11Module *mod = NULL;
                ID3D11ModuleInstance *inst = NULL;
                CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &mod) == S_OK && mod);
                free(lib_buf);
                if (mod) {
                    CHECK(mod->lpVtbl->CreateInstance(mod, "", &inst) == S_OK && inst);
                    if (inst) {
                        CHECK(inst->lpVtbl->BindResourceByName(inst, "texture0", 5, 1) == S_OK);
                        CHECK(inst->lpVtbl->BindSamplerByName(inst, "sampler0", 2, 1) == S_OK);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, inst, "main", "ps_4_0", 0, &linked, &lerr) == S_OK && linked && !lerr);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_INPUT_BIND_DESC bd;
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "texture0", &bd) == S_OK && bd.BindPoint == 5);
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "sampler0", &bd) == S_OK && bd.BindPoint == 2);
                                rr->lpVtbl->Release(rr);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        inst->lpVtbl->Release(inst);
                    }
                    mod->lpVtbl->Release(mod);
                }
            }
            /* SM5 compute shader UAV rebinding + BindResourceAsUnorderedAccessViewByName end-to-end */
            if (lnk) {
                static const char cs_src[] =
                    "ByteAddressBuffer b0 : register(t0);\n"
                    "RWByteAddressBuffer u0 : register(u0);\n"
                    "[numthreads(1, 1, 1)]\n"
                    "void main(uint3 id : SV_DispatchThreadID) {\n"
                    "    uint v = b0.Load(0);\n"
                    "    u0.Store(0, v);\n"
                    "}\n";
                ID3DBlob *csb = NULL;
                CHECK(pD3DCompile(cs_src, sizeof cs_src - 1, NULL, NULL, NULL, "main", "cs_5_0", 0, 0, &csb, NULL) == S_OK && csb);
                if (csb) {
                    size_t lib_len = 0;
                    unsigned char *lib_buf = dxbc_test_wrap_lib(csb->lpVtbl->GetBufferPointer(csb), csb->lpVtbl->GetBufferSize(csb), "main", &lib_len);
                    ID3D11Module *cmod = NULL;
                    ID3D11ModuleInstance *cinst = NULL;
                    CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &cmod) == S_OK && cmod);
                    free(lib_buf);
                    if (cmod && cmod->lpVtbl->CreateInstance(cmod, "", &cinst) == S_OK && cinst) {
                        CHECK(cinst->lpVtbl->BindUnorderedAccessViewByName(cinst, "u0", 3, 1) == S_OK);
                        CHECK(cinst->lpVtbl->BindResourceAsUnorderedAccessViewByName(cinst, "b0", 2, 1) == S_OK);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, cinst, "main", "cs_5_0", 0, &linked, &lerr) == S_OK && linked && !lerr);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_INPUT_BIND_DESC bd;
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "u0", &bd) == S_OK && bd.BindPoint == 3);
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "b0", &bd) == S_OK && bd.BindPoint == 2 &&
                                      (bd.Type == D3D_SIT_UAV_RWBYTEADDRESS || bd.Type == D3D_SIT_UAV_RWTYPED));
                                rr->lpVtbl->Release(rr);
                            }
                            ID3DBlob *dis = NULL;
                            CHECK(pD3DDisassemble(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), 0, NULL, &dis) == S_OK && dis);
                            if (dis) {
                                const char *ds = (const char *)dis->lpVtbl->GetBufferPointer(dis);
                                CHECK(strstr(ds, "dcl_uav_raw u2") != NULL && strstr(ds, "dcl_uav_raw u3") != NULL &&
                                      strstr(ds, "ld_raw") != NULL && strstr(ds, "store_raw") != NULL);
                                dis->lpVtbl->Release(dis);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        cinst->lpVtbl->Release(cinst);
                    }
                    if (cmod) cmod->lpVtbl->Release(cmod);
                    csb->lpVtbl->Release(csb);
                }

                /* H1: real ps_5_0 shader using ddx() (deriv_rtx, opcode 11) + immediate cbuffer (CUSTOMDATA, opcode 53) */
                static const char ddx_ps_src[] =
                    "cbuffer C : register(b0) { float4 k; };\n"
                    "static const float4 lut[4] = { float4(1,0,0,1), float4(0,1,0,1), float4(0,0,1,1), float4(1,1,1,1) };\n"
                    "float4 main(float4 p : TEXCOORD0, uint idx : TEXCOORD1) : SV_Target {\n"
                    "    return ddx(p) * k + lut[idx & 3];\n"
                    "}\n";
                ID3DBlob *ddxb = NULL;
                CHECK(pD3DCompile(ddx_ps_src, sizeof ddx_ps_src - 1, NULL, NULL, NULL, "main", "ps_5_0", 0, 0, &ddxb, NULL) == S_OK && ddxb);
                if (ddxb) {
                    GET(trace_offs_t, D3DGetTraceInstructionOffsets);
                    SIZE_T ddx_exec = 0, ddx_all = 0;
                    if (pD3DGetTraceInstructionOffsets) {
                        CHECK(pD3DGetTraceInstructionOffsets(ddxb->lpVtbl->GetBufferPointer(ddxb), ddxb->lpVtbl->GetBufferSize(ddxb), 0, 0, 0, NULL, &ddx_exec) == S_OK && ddx_exec >= 2);
                        CHECK(pD3DGetTraceInstructionOffsets(ddxb->lpVtbl->GetBufferPointer(ddxb), ddxb->lpVtbl->GetBufferSize(ddxb), 1, 0, 0, NULL, &ddx_all) == S_OK && ddx_all > ddx_exec);
                    }
                    size_t lib_len = 0;
                    unsigned char *lib_buf = dxbc_test_wrap_lib(ddxb->lpVtbl->GetBufferPointer(ddxb), ddxb->lpVtbl->GetBufferSize(ddxb), "main", &lib_len);
                    ID3D11Module *dmod = NULL;
                    ID3D11ModuleInstance *dinst = NULL;
                    CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &dmod) == S_OK && dmod);
                    free(lib_buf);
                    if (dmod && dmod->lpVtbl->CreateInstance(dmod, "", &dinst) == S_OK && dinst) {
                        CHECK(dinst->lpVtbl->BindConstantBufferByName(dinst, "C", 2, 0) == S_OK);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, dinst, "main", "ps_5_0", 0, &linked, &lerr) == S_OK && linked && !lerr);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_INPUT_BIND_DESC bd;
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "C", &bd) == S_OK && bd.BindPoint == 2);
                                rr->lpVtbl->Release(rr);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        dinst->lpVtbl->Release(dinst);
                    }
                    if (dmod) dmod->lpVtbl->Release(dmod);
                    ddxb->lpVtbl->Release(ddxb);
                }

                /* H2: typed Buffer<float4> & Texture2DArray<float4> .Load() (ld=45, dim=1/8) UAV rebind + Texture2DMSArray (ld2dms=46, dim=9) rejection */
                static const char typed_cs_src[] =
                    "Buffer<float4> buf : register(t0);\n"
                    "Texture2DArray<float4> arr : register(t1);\n"
                    "RWTexture2D<float4> outu : register(u0);\n"
                    "[numthreads(1, 1, 1)]\n"
                    "void main(uint3 id : SV_DispatchThreadID) {\n"
                    "    outu[id.xy] = buf.Load(0) + arr.Load(int4(0, 0, 0, 0));\n"
                    "}\n";
                ID3DBlob *tcsb = NULL;
                CHECK(pD3DCompile(typed_cs_src, sizeof typed_cs_src - 1, NULL, NULL, NULL, "main", "cs_5_0", 0, 0, &tcsb, NULL) == S_OK && tcsb);
                if (tcsb) {
                    size_t lib_len = 0;
                    unsigned char *lib_buf = dxbc_test_wrap_lib(tcsb->lpVtbl->GetBufferPointer(tcsb), tcsb->lpVtbl->GetBufferSize(tcsb), "main", &lib_len);
                    ID3D11Module *tmod = NULL;
                    ID3D11ModuleInstance *tinst = NULL;
                    CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &tmod) == S_OK && tmod);
                    free(lib_buf);
                    if (tmod && tmod->lpVtbl->CreateInstance(tmod, "", &tinst) == S_OK && tinst) {
                        CHECK(tinst->lpVtbl->BindResourceAsUnorderedAccessViewByName(tinst, "buf", 1, 1) == S_OK);
                        CHECK(tinst->lpVtbl->BindResourceAsUnorderedAccessViewByName(tinst, "arr", 2, 1) == S_OK);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, tinst, "main", "cs_5_0", 0, &linked, &lerr) == S_OK && linked && !lerr);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_INPUT_BIND_DESC bd;
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "buf", &bd) == S_OK && bd.BindPoint == 1 && bd.Type == D3D_SIT_UAV_RWTYPED);
                                CHECK(rr->lpVtbl->GetResourceBindingDescByName(rr, "arr", &bd) == S_OK && bd.BindPoint == 2 && bd.Type == D3D_SIT_UAV_RWTYPED);
                                rr->lpVtbl->Release(rr);
                            }
                            ID3DBlob *dis = NULL;
                            CHECK(pD3DDisassemble(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), 0, NULL, &dis) == S_OK && dis);
                            if (dis) {
                                const char *ds = (const char *)dis->lpVtbl->GetBufferPointer(dis);
                                CHECK(strstr(ds, "ld_uav_typed") != NULL && strstr(ds, "u1") != NULL && strstr(ds, "u2") != NULL);
                                dis->lpVtbl->Release(dis);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        tinst->lpVtbl->Release(tinst);
                    }
                    if (tmod) tmod->lpVtbl->Release(tmod);
                    tcsb->lpVtbl->Release(tcsb);
                }
                static const char ms_cs_src[] =
                    "Texture2DMSArray<float4> ms : register(t0);\n"
                    "RWTexture2D<float4> outu : register(u0);\n"
                    "[numthreads(1, 1, 1)]\n"
                    "void main(uint3 id : SV_DispatchThreadID) {\n"
                    "    outu[id.xy] = ms.Load(int3(0, 0, 0), 0);\n"
                    "}\n";
                ID3DBlob *mscsb = NULL;
                CHECK(pD3DCompile(ms_cs_src, sizeof ms_cs_src - 1, NULL, NULL, NULL, "main", "cs_5_0", 0, 0, &mscsb, NULL) == S_OK && mscsb);
                if (mscsb) {
                    size_t lib_len = 0;
                    unsigned char *lib_buf = dxbc_test_wrap_lib(mscsb->lpVtbl->GetBufferPointer(mscsb), mscsb->lpVtbl->GetBufferSize(mscsb), "main", &lib_len);
                    ID3D11Module *mmod = NULL;
                    ID3D11ModuleInstance *minst = NULL;
                    CHECK(lib_buf && pD3DLoadModule(lib_buf, lib_len, &mmod) == S_OK && mmod);
                    free(lib_buf);
                    if (mmod && mmod->lpVtbl->CreateInstance(mmod, "", &minst) == S_OK && minst) {
                        CHECK(minst->lpVtbl->BindResourceAsUnorderedAccessViewByName(minst, "ms", 1, 1) == S_OK);
                        ID3DBlob *linked = NULL, *lerr = NULL;
                        CHECK(lnk->lpVtbl->Link(lnk, minst, "main", "cs_5_0", 0, &linked, &lerr) == E_FAIL && !linked && lerr);
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        minst->lpVtbl->Release(minst);
                    }
                    if (mmod) mmod->lpVtbl->Release(mmod);
                    mscsb->lpVtbl->Release(mscsb);
                }
            }
            /* FunctionLinkingGraph -> CreateModuleInstance -> Link("main", "vs_5_0") -> D3DReflect (+ clip plane + CB rebind + empty input) */
            if (lnk) {
                ID3D11FunctionLinkingGraph *flg = NULL;
                CHECK(pD3DCreateFunctionLinkingGraph(0, &flg) == S_OK && flg);
                if (flg) {
                    D3D11_PARAMETER_DESC in_p[2] = {
                        { "pos", "POSITION", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_IN, 0, 0, 0, 0 },
                        { "col", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_IN, 0, 0, 0, 0 },
                    };
                    D3D11_PARAMETER_DESC out_p[2] = {
                        { "outPos", "SV_Position", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_OUT, 0, 0, 0, 0 },
                        { "outCol", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_OUT, 0, 0, 0, 0 },
                    };
                    ID3D11LinkingNode *in_n = NULL, *out_n = NULL;
                    ID3D11ModuleInstance *fmi = NULL;
                    ID3DBlob *linked = NULL, *lerr = NULL;
                    CHECK(flg->lpVtbl->SetInputSignature(flg, in_p, 2, &in_n) == S_OK && in_n);
                    CHECK(flg->lpVtbl->SetOutputSignature(flg, out_p, 2, &out_n) == S_OK && out_n);
                    CHECK(flg->lpVtbl->PassValue(flg, in_n, 0, out_n, 0) == S_OK);
                    CHECK(flg->lpVtbl->PassValueWithSwizzle(flg, in_n, 1, "bgra", out_n, 1, "rgba") == S_OK);
                    CHECK(flg->lpVtbl->CreateModuleInstance(flg, &fmi, &lerr) == S_OK && fmi && !lerr);
                    if (fmi) {
                        CHECK(lnk->lpVtbl->Link(lnk, fmi, "main", "vs_5_0", 0, &linked, &lerr) == S_OK && linked);
                        if (linked) {
                            ID3D11ShaderReflection *rr = NULL;
                            CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                            if (rr) {
                                D3D11_SHADER_DESC sd;
                                CHECK(rr->lpVtbl->GetDesc(rr, &sd) == S_OK && sd.InputParameters == 2 && sd.OutputParameters == 2 && SHVER_MAJOR(sd.Version) == 5);
                                rr->lpVtbl->Release(rr);
                            }
                            linked->lpVtbl->Release(linked);
                        }
                        if (lerr) lerr->lpVtbl->Release(lerr);

                        /* FLG VS with AddClipPlaneFromCBuffer + BindConstantBuffer rebind */
                        ID3D11Linker *clnk = NULL;
                        if (pD3DCreateLinker(&clnk) == S_OK && clnk) {
                            CHECK(clnk->lpVtbl->AddClipPlaneFromCBuffer(clnk, 0, 1) == S_OK);
                            fmi->lpVtbl->BindConstantBuffer(fmi, 0, 4, 0);
                            linked = NULL; lerr = NULL;
                            CHECK(clnk->lpVtbl->Link(clnk, fmi, "main", "vs_5_0", 0, &linked, &lerr) == S_OK && linked);
                            if (linked) {
                                ID3D11ShaderReflection *rr = NULL;
                                CHECK(reflect11(pD3DReflect, linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), &rr) == S_OK && rr);
                                if (rr) {
                                    D3D11_SHADER_DESC sd;
                                    D3D11_SHADER_INPUT_BIND_DESC bd;
                                    CHECK(rr->lpVtbl->GetDesc(rr, &sd) == S_OK && sd.OutputParameters == 3 && sd.ConstantBuffers == 1);
                                    CHECK(rr->lpVtbl->GetResourceBindingDesc(rr, 0, &bd) == S_OK && bd.BindPoint == 4);
                                    rr->lpVtbl->Release(rr);
                                }
                                linked->lpVtbl->Release(linked);
                            }
                            if (lerr) lerr->lpVtbl->Release(lerr);
                            clnk->lpVtbl->Release(clnk);
                        }
                        fmi->lpVtbl->Release(fmi);
                    }
                    if (in_n) in_n->lpVtbl->Release(in_n);
                    if (out_n) out_n->lpVtbl->Release(out_n);
                    flg->lpVtbl->Release(flg);
                }
                /* Empty input signature FLG compiles cleanly via vkd3d */
                ID3D11FunctionLinkingGraph *flg0 = NULL;
                if (pD3DCreateFunctionLinkingGraph(0, &flg0) == S_OK && flg0) {
                    D3D11_PARAMETER_DESC out0 = { "col", "SV_Target", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, 0, D3D_PF_OUT, 0, 0, 0, 0 };
                    ID3D11LinkingNode *in_n = NULL, *out_n = NULL;
                    ID3D11ModuleInstance *fmi = NULL;
                    ID3DBlob *linked = NULL, *lerr = NULL;
                    CHECK(flg0->lpVtbl->SetInputSignature(flg0, NULL, 0, &in_n) == S_OK && in_n);
                    CHECK(flg0->lpVtbl->SetOutputSignature(flg0, &out0, 1, &out_n) == S_OK && out_n);
                    CHECK(flg0->lpVtbl->CreateModuleInstance(flg0, &fmi, &lerr) == S_OK && fmi);
                    if (fmi) {
                        CHECK(lnk->lpVtbl->Link(lnk, fmi, "main", "ps_5_0", 0, &linked, &lerr) == S_OK && linked);
                        if (linked) linked->lpVtbl->Release(linked);
                        if (lerr) lerr->lpVtbl->Release(lerr);
                        fmi->lpVtbl->Release(fmi);
                    }
                    if (in_n) in_n->lpVtbl->Release(in_n);
                    if (out_n) out_n->lpVtbl->Release(out_n);
                    flg0->lpVtbl->Release(flg0);
                }
                lnk->lpVtbl->Release(lnk);
            }
            if (ivs) ivs->lpVtbl->Release(ivs);
            if (ips) ips->lpVtbl->Release(ips);
        }
    }

    /* ---- D3DReflectLibrary wrapping a real compiled shader DXBC (RDEF CB/var/type/binding reflection) ---- */
    {
        GET(reflectlib_t, D3DReflectLibrary);
        if (pD3DReflectLibrary) {
            static const GUID IID_LibRefl = { 0x54384f1b, 0x5b3e, 0x4bb7, { 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6 } };
            typedef struct { const char *Creator; UINT Flags, FunctionCount; } TLibDesc;
            typedef struct TFuncRefl TFuncRefl;
            typedef struct {
                HRESULT (WINAPI *GetDesc)(TFuncRefl *, void *);
                ID3D11ShaderReflectionConstantBuffer *(WINAPI *GetConstantBufferByIndex)(TFuncRefl *, UINT);
                ID3D11ShaderReflectionConstantBuffer *(WINAPI *GetConstantBufferByName)(TFuncRefl *, const char *);
                HRESULT (WINAPI *GetResourceBindingDesc)(TFuncRefl *, UINT, D3D11_SHADER_INPUT_BIND_DESC *);
                ID3D11ShaderReflectionVariable *(WINAPI *GetVariableByName)(TFuncRefl *, const char *);
                HRESULT (WINAPI *GetResourceBindingDescByName)(TFuncRefl *, const char *, D3D11_SHADER_INPUT_BIND_DESC *);
                void *(WINAPI *GetFunctionParameter)(TFuncRefl *, INT);
            } TFuncReflVtbl;
            struct TFuncRefl { const TFuncReflVtbl *lpVtbl; };
            typedef struct TLibRefl TLibRefl;
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(TLibRefl *, REFIID, void **);
                ULONG (WINAPI *AddRef)(TLibRefl *);
                ULONG (WINAPI *Release)(TLibRefl *);
                HRESULT (WINAPI *GetDesc)(TLibRefl *, TLibDesc *);
                TFuncRefl *(WINAPI *GetFunctionByIndex)(TLibRefl *, INT);
            } TLibReflVtbl;
            struct TLibRefl { const TLibReflVtbl *lpVtbl; };

            /* Wrap compiled `vs` DXBC (dx, dn) inside a LIBF chunk */
            SIZE_T lib_sz = 36 + 8 + dn;
            unsigned char *lib = (unsigned char *)calloc(1, lib_sz);
            if (lib) {
                DWORD total = (DWORD)lib_sz, cnt = 1, off0 = 36, tag_libf = 0x4642494Cu, sub_sz = (DWORD)dn, ver1 = 1;
                memcpy(lib, "DXBC", 4);
                memcpy(lib + 20, &ver1, 4); memcpy(lib + 24, &total, 4); memcpy(lib + 28, &cnt, 4); memcpy(lib + 32, &off0, 4);
                memcpy(lib + 36, &tag_libf, 4); memcpy(lib + 40, &sub_sz, 4); memcpy(lib + 44, dx, dn);
                TLibRefl *lr = NULL;
                CHECK(pD3DReflectLibrary(lib, lib_sz, &IID_LibRefl, (void **)&lr) == S_OK && lr);
                if (lr) {
                    TLibDesc ld = { 0 };
                    CHECK(lr->lpVtbl->GetDesc(lr, &ld) == S_OK && ld.FunctionCount == 1);
                    TFuncRefl *fn = lr->lpVtbl->GetFunctionByIndex(lr, 0);
                    CHECK(fn != NULL);
                    if (fn) {
                        ID3D11ShaderReflectionConstantBuffer *cb = fn->lpVtbl->GetConstantBufferByIndex(fn, 0);
                        D3D11_SHADER_BUFFER_DESC cbd;
                        CHECK(cb && cb->lpVtbl->GetDesc(cb, &cbd) == S_OK && cbd.Variables >= 1);
                        ID3D11ShaderReflectionVariable *v = fn->lpVtbl->GetVariableByName(fn, "mvp");
                        D3D11_SHADER_VARIABLE_DESC vd;
                        CHECK(v && v->lpVtbl->GetDesc(v, &vd) == S_OK && !strcmp(vd.Name, "mvp") && vd.Size == 64);
                        ID3D11ShaderReflectionType *t = v->lpVtbl->GetType(v);
                        D3D11_SHADER_TYPE_DESC td;
                        CHECK(t && t->lpVtbl->GetDesc(t, &td) == S_OK && td.Rows == 4 && td.Columns == 4);
                        D3D11_SHADER_INPUT_BIND_DESC bd;
                        CHECK(fn->lpVtbl->GetResourceBindingDesc(fn, 0, &bd) == S_OK && bd.Name != NULL);
                        CHECK(fn->lpVtbl->GetResourceBindingDescByName(fn, bd.Name, &bd) == S_OK);
                    }
                    lr->lpVtbl->Release(lr);
                }
                free(lib);
            }
        }
    }

    code->lpVtbl->Release(code);
    if (!fails) printf("D3DCOMPILER OK\n");
    return fails;
}
