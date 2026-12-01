/* tests/redist_dx_native.sh: a program on Microsoft's DirectX End-User Runtime (June 2010) as the redistributable
 * installs it. It imports d3dx9_43.dll and d3dcompiler_43.dll (both must be Microsoft's files in the system
 * directory, not Titania's builtin d3dcompiler or Wine's d3dx9), computes with D3DX's math, compiles a small
 * HLSL shader with D3DCompile, and creates XAudio2 2.7 through COM: in a 32-bit process Microsoft's xaudio2_7.dll
 * must serve it; in a 64-bit one Titania's builtin does by design (Microsoft's 64-bit 2.7 packs pointers into 43
 * bits, src/loader.cpp). Prints REDIST DX OK. */
#define COBJMACROS
#include <windows.h>
#include <d3dx9.h>
#include <d3dcompiler.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* the module is a file in the system directory (native), not a builtin */
static int system_file(const char *dll, char *path)
{
    HMODULE m = GetModuleHandleA(dll);
    char sys[MAX_PATH];
    path[0] = 0;
    if (!m || !GetModuleFileNameA(m, path, MAX_PATH)) return 0;
    GetSystemDirectoryA(sys, MAX_PATH);   /* system32 for both: a 32-bit process reaches SysWOW64 through it */
    size_t l = strlen(sys);
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES &&
           (!_strnicmp(path, sys, l) || !_strnicmp(path, "C:\\windows\\SysWOW64\\", 20));
}

static const GUID CLSID_XAudio2_27 = { 0x5a508685, 0xa254, 0x4fba, { 0x9b, 0x82, 0x9a, 0x24, 0xb0, 0x03, 0x06, 0xaf } };
static const GUID IID_IXAudio2_27 = { 0x8bcf1f58, 0x9fe7, 0x4583, { 0x8a, 0xc6, 0xe2, 0xad, 0xc4, 0x65, 0xc8, 0xbb } };
typedef struct IXAudio2_27 { struct IXAudio2_27Vtbl *lpVtbl; } IXAudio2_27;
struct IXAudio2_27Vtbl {
    HRESULT (WINAPI *QueryInterface)(IXAudio2_27 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXAudio2_27 *);
    ULONG (WINAPI *Release)(IXAudio2_27 *);
    HRESULT (WINAPI *GetDeviceCount)(IXAudio2_27 *, UINT32 *);
    void *GetDeviceDetails;
    HRESULT (WINAPI *Initialize)(IXAudio2_27 *, UINT32, UINT32);
};

int main(void)
{
    char path[MAX_PATH];

    /* D3DX math: rotate (1,0,0) by 90 degrees about Y, then scale by 2 */
    D3DXMATRIX rot, scale, m;
    D3DXVECTOR3 v = { 1, 0, 0 }, r;
    D3DXMatrixRotationY(&rot, (float)(M_PI / 2));
    D3DXMatrixScaling(&scale, 2, 2, 2);
    D3DXMatrixMultiply(&m, &rot, &scale);
    D3DXVec3TransformCoord(&r, &v, &m);
    CHECK(fabsf(r.x) < 1e-5f && fabsf(r.y) < 1e-5f && fabsf(r.z + 2) < 1e-5f);
    CHECK(fabsf(D3DXVec3Length(&r) - 2) < 1e-5f);
    float det = D3DXMatrixDeterminant(&m);
    CHECK(fabsf(det - 8) < 1e-4f);
    CHECK(system_file("d3dx9_43.dll", path));
    printf("d3dx9_43: %s\n", path);

    /* D3DCompile: a pixel shader, then its reflection */
    static const char src[] = "float4 color; float4 main(float2 uv : TEXCOORD0) : SV_Target { return color * uv.x; }";
    ID3DBlob *code = NULL, *errs = NULL;
    HRESULT hr = D3DCompile(src, sizeof src - 1, "t.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &errs);
    CHECK(hr == S_OK && code);
    if (errs) { printf("compiler: %s\n", (char *)ID3D10Blob_GetBufferPointer(errs)); ID3D10Blob_Release(errs); }
    if (code) {
        const DWORD *dxbc = ID3D10Blob_GetBufferPointer(code);
        CHECK(ID3D10Blob_GetBufferSize(code) > 32 && dxbc[0] == 0x43425844 /* "DXBC" */);
        ID3D10Blob_Release(code);
    }
    /* a syntax error: E_FAIL and a message naming the line */
    errs = NULL; code = NULL;
    hr = D3DCompile("float4 main( : SV_Target {", 26, "bad.hlsl", NULL, NULL, "main", "ps_4_0", 0, 0, &code, &errs);
    CHECK(hr == E_FAIL && !code && errs && strstr((char *)ID3D10Blob_GetBufferPointer(errs), "bad.hlsl(1"));
    if (errs) ID3D10Blob_Release(errs);
    CHECK(system_file("d3dcompiler_43.dll", path));
    printf("d3dcompiler_43: %s\n", path);

    /* XAudio2 2.7 through COM: Microsoft's xaudio2_7.dll makes the object */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXAudio2_27 *xa = NULL;
    hr = CoCreateInstance(&CLSID_XAudio2_27, NULL, CLSCTX_INPROC_SERVER, &IID_IXAudio2_27, (void **)&xa);
    CHECK(hr == S_OK && xa);
    if (xa) {
        UINT32 n = 0xdead;
        hr = xa->lpVtbl->Initialize(xa, 0, 1 /* XAUDIO2_DEFAULT_PROCESSOR */);
        CHECK(hr == S_OK);
        hr = xa->lpVtbl->GetDeviceCount(xa, &n);
        CHECK(hr == S_OK && n != 0xdead);
        printf("xaudio2_7: %u audio device(s)\n", n);
        xa->lpVtbl->Release(xa);
    }
#ifdef _WIN64
    printf("xaudio2_7: Titania's builtin (64-bit)\n");
#else
    CHECK(system_file("xaudio2_7.dll", path));
    printf("xaudio2_7: %s\n", path);
#endif
    CoUninitialize();

    if (!fails) printf("REDIST DX OK\n");
    return fails != 0;
}
