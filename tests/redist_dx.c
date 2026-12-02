/* tests/redist_dx_native.sh: a program on Microsoft's DirectX End-User Runtime (June 2010) as the redistributable
 * installs it. It imports d3dx9_43.dll and d3dcompiler_43.dll (both must be Microsoft's files in the system
 * directory, not Titania's builtin d3dcompiler or Wine's d3dx9), computes with D3DX's math, compiles a small
 * HLSL shader with D3DCompile, and plays a buffer through XAudio2 2.7 made through COM: Microsoft's xaudio2_7.dll
 * in both architectures (Titania has no builtin of it). Its 64-bit DLL keeps heap pointers in 43 bits in its
 * lock-free voice lists (Windows 7's 8 TB user space): mastering voice, source voice, a queued buffer and the
 * engine thread playing it are where that crashed while Titania's 64-bit heap lay above 8 TB. Prints REDIST DX OK. */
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
    HRESULT (WINAPI *RegisterForCallbacks)(IXAudio2_27 *, void *);
    void *UnregisterForCallbacks;
    HRESULT (WINAPI *CreateSourceVoice)(IXAudio2_27 *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    void *CreateSubmixVoice;
    HRESULT (WINAPI *CreateMasteringVoice)(IXAudio2_27 *, void **, UINT32, UINT32, UINT32, UINT32, const void *);
    HRESULT (WINAPI *StartEngine)(IXAudio2_27 *);
};
/* XAudio2 2.7's voices: no IUnknown; IXAudio2Voice has 19 methods (DestroyVoice last), then the source voice's */
#pragma pack(push, 1)   /* xaudio2.h packs its structures */
typedef struct { UINT32 Flags, AudioBytes; const BYTE *pAudioData; UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount; void *pContext; } XA27_BUFFER;
typedef struct { void *pCurrentBufferContext; UINT32 BuffersQueued; UINT64 SamplesPlayed; } XA27_STATE;
#pragma pack(pop)
#define VOICE_FN(v, i) ((*(void ***)(v))[i])
#define XA27_DESTROY 18
#define XA27_START 19
#define XA27_SUBMIT 21
#define XA27_GETSTATE 25

/* engine callbacks: passes counted, a critical error reported */
static volatile LONG passes, crit;
static void WINAPI ecb_start(void *t) { (void)t; InterlockedIncrement(&passes); }
static void WINAPI ecb_end(void *t) { (void)t; }
static void WINAPI ecb_err(void *t, HRESULT e) { (void)t; crit = e; }
static void *ecb_vtbl[3] = { (void *)ecb_start, (void *)ecb_end, (void *)ecb_err };
static void *ecb = ecb_vtbl;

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
        CHECK(xa->lpVtbl->RegisterForCallbacks(xa, &ecb) == S_OK);
        /* a mastering voice, a source voice, 200 ms of a 440 Hz tone queued and played */
        void *master = NULL, *src = NULL;
        hr = xa->lpVtbl->CreateMasteringVoice(xa, &master, 2, 48000, 0, 0, NULL);
        CHECK(hr == S_OK && master);
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0 };
        hr = xa->lpVtbl->CreateSourceVoice(xa, &src, &wf, 0, 2.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK && src);
        static short pcm[9600];
        for (int i = 0; i < 9600; i++) pcm[i] = (short)(3000 * sin(2 * M_PI * 440 * i / 48000.0));
        if (src) {
            XA27_BUFFER b = { 0 /* no XAUDIO2_END_OF_STREAM: that resets SamplesPlayed */, sizeof pcm, (const BYTE *)pcm, 0, 0, 0, 0, 0, NULL };
            hr = ((HRESULT (WINAPI *)(void *, const XA27_BUFFER *, const void *))VOICE_FN(src, XA27_SUBMIT))(src, &b, NULL);
            CHECK(hr == S_OK);
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32))VOICE_FN(src, XA27_START))(src, 0, 0);
            CHECK(hr == S_OK);
            XA27_STATE st = { 0 };
            for (int t = 0; t < 100; t++) {   /* the engine thread plays it (at most 2 s) */
                Sleep(20);
                ((void (WINAPI *)(void *, XA27_STATE *))VOICE_FN(src, XA27_GETSTATE))(src, &st);
                if (!st.BuffersQueued) break;
            }
            printf("xaudio2_7: played %llu samples, %u buffer(s) left, %ld passes, critical error %#lx\n", (unsigned long long)st.SamplesPlayed,
                   st.BuffersQueued, passes, (unsigned long)crit);
            CHECK(st.SamplesPlayed == 9600 && !st.BuffersQueued && passes >= 15 && !crit);
            ((void (WINAPI *)(void *))VOICE_FN(src, XA27_DESTROY))(src);
        }
        if (master) ((void (WINAPI *)(void *))VOICE_FN(master, XA27_DESTROY))(master);
        xa->lpVtbl->Release(xa);
    }
    CHECK(system_file("xaudio2_7.dll", path));
    printf("xaudio2_7: %s\n", path);
    CoUninitialize();

    if (!fails) printf("REDIST DX OK\n");
    return fails != 0;
}
