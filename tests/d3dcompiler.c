/* d3dcompiler_47/_46 on vkd3d-shader (src/d3dcompiler.cpp): at least one successful and one failing
 * case per function, #include through D3D_COMPILE_STANDARD_FILE_INCLUDE, and the file helpers. d3dcompiler_33..43
 * are the DirectX runtime's (tests/redist_dx_native.sh on Microsoft's d3dcompiler_43). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3dcompiler.h>
#include <d3d11shader.h>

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
 * argument errors still come first, and what needs no compiler works. */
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
        CHECK(c(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, &err) == nf && !code && !err);
    }
    code = err = BAD;
    CHECK(c46(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err) == nf && !code && !err);
    code = BAD;
    CHECK(c(imgui_ps, sizeof imgui_ps - 1, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &code, NULL) == nf && !code);
    code = err = BAD;
    CHECK(c(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, "main", NULL, 0, 0, &code, &err) == E_INVALIDARG && !code && !err); /* no target */
    CHECK(c(NULL, 0, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, NULL) == E_INVALIDARG);
    code = err = BAD;
    CHECK(c2(sm5_ps, sizeof sm5_ps - 1, "sm5.hlsl", NULL, D3D_COMPILE_STANDARD_FILE_INCLUDE, "main", "ps_5_0", 0, 0, 0, NULL, 0, &code, &err) == nf
          && !code && !err);
    code = err = BAD;
    CHECK(pp(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, &code, &err) == nf && !code && !err);
    CHECK(pp(imgui_vs, sizeof imgui_vs - 1, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG);
    {   unsigned char dxbc[64] = "DXBC";
        void *r = (void *)BAD;
        CHECK(rf(dxbc, sizeof dxbc, &IID_Refl47, &r) == nf && !r);
        r = (void *)BAD;
        CHECK(rf(dxbc, 31, &IID_Refl47, &r) == E_INVALIDARG && !r);   /* shorter than a DXBC header */
        code = BAD;
        CHECK(da(dxbc, sizeof dxbc, 0, NULL, &code) == nf && !code);
        CHECK(da(dxbc, sizeof dxbc, 0, NULL, NULL) == E_INVALIDARG); }
    write_text("nolib.hlsl", imgui_ps);
    code = err = BAD;
    CHECK(ff(L"nolib.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &err) == nf && !code && !err);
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
        CHECK(pD3DReflect("junk", 4, &IID_Refl47, (void **)&r) == E_INVALIDARG && !r);
        {   /* an interface the compiler cannot reflect into: E_NOINTERFACE, nothing returned (bug: vkd3d 2.0 gave
             * E_INVALIDARG for ID3D11ShaderReflection, which programs that probe the IID do not expect) */
            void *q = (void *)BAD;
            CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_ID3D10Blob, &q) == E_NOINTERFACE && !q);
            q = (void *)BAD;
            CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_IUnknown, &q) == E_NOINTERFACE && !q);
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
    CHECK(pD3DCreateBlob(16, NULL) == E_INVALIDARG);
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
    CHECK(pD3DStripShader(NULL, 0, 0, &b) == E_INVALIDARG);
    CHECK(pD3DStripShader(dx, dn, D3DCOMPILER_STRIP_REFLECTION_DATA, &b) == S_OK && b && b->lpVtbl->GetBufferSize(b) < dn);
    if (b) { b->lpVtbl->Release(b); b = NULL; }
    CHECK(pD3DDisassemble(NULL, 0, 0, NULL, &b) == E_INVALIDARG);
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

    code->lpVtbl->Release(code);
    if (!fails) printf("D3DCOMPILER OK\n");
    return fails;
}
