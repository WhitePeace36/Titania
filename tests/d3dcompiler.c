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

static const char vs[] =
    "float4x4 mvp;\n"
    "struct VSIn { float3 pos : POSITION; float2 uv : TEXCOORD0; };\n"
    "struct VSOut { float4 pos : SV_Position; float2 uv : TEXCOORD0; };\n"
    "VSOut main(VSIn i) { VSOut o; o.pos = mul(float4(i.pos, 1.0), mvp); o.uv = i.uv; return o; }\n";

static void write_text(const char *path, const char *text) { FILE *f = fopen(path, "wb"); fputs(text, f); fclose(f); }

int main(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll"), m46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(m && m46);
    if (!m || !m46) { printf("D3DCOMPILER FAIL\n"); return 1; }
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
        CHECK(pD3DReflect(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), &IID_Refl47, (void **)&r) == S_OK && r);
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
