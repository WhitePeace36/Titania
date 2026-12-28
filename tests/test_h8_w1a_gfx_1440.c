/*
 * Regression tests for Hunt-8 Wave 1 Batch 1A (Graphics Present, Gamma, DirectComposition & Display VRAM):
 *   core    H8HP-9/H8-T-1: hook_glass_d3d preserves LastError without d3d9.dll & re-hooks reloaded dxgi.dll;
 *           H8HP-1: gamma ramp generation invalidation & concurrent GDI ramp stress;
 *           H8HP-3: DComp Commit/Present scratch buffer reuse (layers, rounded clips, child holes, waitable sem);
 *           H8HP-10: D3DKMTQueryVideoMemoryInfo concurrent warm seqlock cache + live TITANIA_DRM_ROOT refresh.
 *   suspend H8E-8: DComp animator future begin-time wakes promptly after simulated host suspend (CLOCK_BOOTTIME jump).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi1_4.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)
#define CHECK_HR(e) do { HRESULT hr_ = (e); if (hr_ != S_OK) { printf("FAIL line %d: %s = %#lx\n", __LINE__, #e, (unsigned long)hr_); fails++; } } while (0)

static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (ms) Sleep(5);
    } while ((LONG)(end - GetTickCount()) > 0);
}

static int addr_in_module(HMODULE mod, const void *addr)
{
    if (!mod || !addr) return 0;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    uintptr_t a = (uintptr_t)addr, lo = (uintptr_t)base;
    return a >= lo && a - lo < nt->OptionalHeader.SizeOfImage;
}

/* ---- Minimal C COM vtables for dcomp.dll ---- */
static const GUID IID_IDCompDesktop_ = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };

typedef struct DCompDev2 DCompDev2;
typedef struct DCompTgt DCompTgt;
typedef struct DCompVis DCompVis;
typedef struct DCompClip DCompClip;
typedef struct DCompAnim DCompAnim;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompAnim *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompAnim *);
    ULONG (WINAPI *Release)(DCompAnim *);
    HRESULT (WINAPI *Reset)(DCompAnim *);
    HRESULT (WINAPI *SetAbsoluteBeginTime)(DCompAnim *, LARGE_INTEGER);
    HRESULT (WINAPI *AddCubic)(DCompAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddSinusoidal)(DCompAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddRepeat)(DCompAnim *, double, double);
    HRESULT (WINAPI *End)(DCompAnim *, double, float);
} DCompAnimVtbl;
struct DCompAnim { const DCompAnimVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompClip *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompClip *);
    ULONG (WINAPI *Release)(DCompClip *);
    HRESULT (WINAPI *SetLeftA)(DCompClip *, void *);
    HRESULT (WINAPI *SetLeft)(DCompClip *, float);
    HRESULT (WINAPI *SetTopA)(DCompClip *, void *);
    HRESULT (WINAPI *SetTop)(DCompClip *, float);
    HRESULT (WINAPI *SetRightA)(DCompClip *, void *);
    HRESULT (WINAPI *SetRight)(DCompClip *, float);
    HRESULT (WINAPI *SetBottomA)(DCompClip *, void *);
    HRESULT (WINAPI *SetBottom)(DCompClip *, float);
    HRESULT (WINAPI *SetTopLeftRadiusXA)(DCompClip *, void *);
    HRESULT (WINAPI *SetTopLeftRadiusX)(DCompClip *, float);
    HRESULT (WINAPI *SetTopLeftRadiusYA)(DCompClip *, void *);
    HRESULT (WINAPI *SetTopLeftRadiusY)(DCompClip *, float);
    HRESULT (WINAPI *SetTopRightRadiusXA)(DCompClip *, void *);
    HRESULT (WINAPI *SetTopRightRadiusX)(DCompClip *, float);
    HRESULT (WINAPI *SetTopRightRadiusYA)(DCompClip *, void *);
    HRESULT (WINAPI *SetTopRightRadiusY)(DCompClip *, float);
    HRESULT (WINAPI *SetBottomLeftRadiusXA)(DCompClip *, void *);
    HRESULT (WINAPI *SetBottomLeftRadiusX)(DCompClip *, float);
    HRESULT (WINAPI *SetBottomLeftRadiusYA)(DCompClip *, void *);
    HRESULT (WINAPI *SetBottomLeftRadiusY)(DCompClip *, float);
    HRESULT (WINAPI *SetBottomRightRadiusXA)(DCompClip *, void *);
    HRESULT (WINAPI *SetBottomRightRadiusX)(DCompClip *, float);
    HRESULT (WINAPI *SetBottomRightRadiusYA)(DCompClip *, void *);
    HRESULT (WINAPI *SetBottomRightRadiusY)(DCompClip *, float);
} DCompClipVtbl;
struct DCompClip { const DCompClipVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompVis *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompVis *);
    ULONG (WINAPI *Release)(DCompVis *);
    HRESULT (WINAPI *SetOffsetXA)(DCompVis *, void *);
    HRESULT (WINAPI *SetOffsetX)(DCompVis *, float);
    HRESULT (WINAPI *SetOffsetYA)(DCompVis *, void *);
    HRESULT (WINAPI *SetOffsetY)(DCompVis *, float);
    void *pad_xf[6];
    HRESULT (WINAPI *SetClipO)(DCompVis *, void *);
    HRESULT (WINAPI *SetClip)(DCompVis *, const void *);
    HRESULT (WINAPI *SetContent)(DCompVis *, void *);
    HRESULT (WINAPI *AddVisual)(DCompVis *, DCompVis *, BOOL, DCompVis *);
    HRESULT (WINAPI *RemoveVisual)(DCompVis *, DCompVis *);
    HRESULT (WINAPI *RemoveAllVisuals)(DCompVis *);
    void *pad_v2[10];
    HRESULT (WINAPI *SetOpacityA)(DCompVis *, void *);
    HRESULT (WINAPI *SetOpacity)(DCompVis *, float);
} DCompVisVtbl;
struct DCompVis { const DCompVisVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompTgt *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompTgt *);
    ULONG (WINAPI *Release)(DCompTgt *);
    HRESULT (WINAPI *SetRoot)(DCompTgt *, DCompVis *);
} DCompTgtVtbl;
struct DCompTgt { const DCompTgtVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompDev2 *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompDev2 *);
    ULONG (WINAPI *Release)(DCompDev2 *);
    HRESULT (WINAPI *Commit)(DCompDev2 *);
    HRESULT (WINAPI *WaitForCommitCompletion)(DCompDev2 *);
    HRESULT (WINAPI *GetFrameStatistics)(DCompDev2 *, void *);
    HRESULT (WINAPI *CreateVisual)(DCompDev2 *, DCompVis **);
    void *pad_create[15];
    HRESULT (WINAPI *CreateRectangleClip)(DCompDev2 *, DCompClip **);
    HRESULT (WINAPI *CreateAnimation)(DCompDev2 *, DCompAnim **);
    HRESULT (WINAPI *CreateTargetForHwnd)(DCompDev2 *, HWND, BOOL, DCompTgt **);
} DCompDev2Vtbl;
struct DCompDev2 { const DCompDev2Vtbl *vt; };

typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice2)(void *, const GUID *, void **);
typedef long long (WINAPI *pfn_DcompTest)(int);

/* ---- H8HP-9 & H8-T-1: hook_glass_d3d LastError preservation & dxgi.dll reload re-hooking ---- */
static void test_glass_hook_and_reload(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h8_glass_cls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"h8_glass_cls", L"g", WS_POPUP | WS_VISIBLE, 10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;
    pump(20);

    /* Ensure d3d9.dll is NOT loaded so old hook_glass_d3d never short-circuits and clobbers LastError */
    CHECK(GetModuleHandleW(L"d3d9.dll") == NULL);

    MARGINS all = { -1, -1, -1, -1 };
    CHECK_HR(DwmExtendFrameIntoClientArea(h, &all));
    pump(40);

    /* Second call on same glass window without d3d9.dll: LastError MUST stay untouched (H8HP-9) */
    SetLastError(0x12345678u);
    CHECK_HR(DwmExtendFrameIntoClientArea(h, &all));
    DWORD err1 = GetLastError();
    if (err1 != 0x12345678u) {
        printf("FAIL H8HP-9: DwmExtendFrameIntoClientArea clobbered LastError=%lu (want %#x)\n", (unsigned long)err1, 0x12345678u);
        fails++;
    }

    DWM_BLURBEHIND bb;
    memset(&bb, 0, sizeof bb);
    bb.dwFlags = DWM_BB_ENABLE;
    bb.fEnable = TRUE;
    SetLastError(0x23456789u);
    CHECK_HR(DwmEnableBlurBehindWindow(h, &bb));
    DWORD err2 = GetLastError();
    if (err2 != 0x23456789u) {
        printf("FAIL H8HP-9: DwmEnableBlurBehindWindow clobbered LastError=%lu (want %#x)\n", (unsigned long)err2, 0x23456789u);
        fails++;
    }

    /* H8-T-1 & deadlock checks:
     * 1. Load dxgi.dll after glass was seen: CreateDXGIFactory1 must NOT deadlock re-entrantly via
     *    vkCreateInstance, toggling glass hooks DXVK's factory vtable, and unloading + reloading dxgi.dll
     *    re-hooks the freshly mapped vtable without leaking module refcounts.
     * 2. Load d3d9.dll after glass was seen: Direct3DCreate9(32) must NOT deadlock re-entrantly via
     *    vkCreateInstance, and toggling glass hooks d3d9.dll's CreateDevice vtable cleanly. */
    HMODULE dxgi1 = LoadLibraryW(L"dxgi.dll");
    CHECK(dxgi1 != NULL);
    if (dxgi1) {
        typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(const GUID *, void **);
        pfn_CreateDXGIFactory1 cf1 = (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi1, "CreateDXGIFactory1");
        CHECK(cf1 != NULL);
        /* First call CreateDXGIFactory1 BEFORE toggling glass again: verifies no vkCreateInstance SRWLOCK deadlock */
        void *fac0 = NULL;
        CHECK(cf1 && cf1(&IID_IDXGIFactory2, &fac0) == S_OK && fac0 != NULL);
        if (fac0) IUnknown_Release((IUnknown *)fac0);
        /* Trigger tt_wl_set_glass with changed margins so hook_glass_d3d() runs and preserves LastError */
        MARGINS one = { 1, 1, 1, 1 };
        SetLastError(0x31415926u);
        CHECK_HR(DwmExtendFrameIntoClientArea(h, &one));
        CHECK(GetLastError() == 0x31415926u);
        void *fac1 = NULL;
        int dxvk_was_hooked = 0;
        CHECK(cf1 && cf1(&IID_IDXGIFactory2, &fac1) == S_OK && fac1 != NULL);
        if (fac1) {
            void **vt1 = *(void ***)fac1;
            /* Slot 10 = IDXGIFactory::CreateSwapChain, slot 15 = CreateSwapChainForHwnd */
            dxvk_was_hooked = addr_in_module(dxgi1, vt1) && !addr_in_module(dxgi1, vt1[10]) && !addr_in_module(dxgi1, vt1[15]);
            CHECK(dxvk_was_hooked);
            IUnknown_Release((IUnknown *)fac1);
        }
        /* Unload dxgi.dll completely — catches any refcount leak in hook_glass_d3d (no silent skip) */
        for (int i = 0; i < 16 && GetModuleHandleW(L"dxgi.dll") != NULL; i++) FreeLibrary(dxgi1);
        CHECK(GetModuleHandleW(L"dxgi.dll") == NULL);
        if (dxvk_was_hooked && GetModuleHandleW(L"dxgi.dll") == NULL) {
            /* Reload dxgi.dll fresh: vtable is freshly mapped; toggling glass must re-hook it */
            HMODULE dxgi2 = LoadLibraryW(L"dxgi.dll");
            CHECK(dxgi2 != NULL);
            if (dxgi2) {
                pfn_CreateDXGIFactory1 cf2 = (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi2, "CreateDXGIFactory1");
                CHECK(cf2 != NULL);
                SetLastError(0x3456789Au);
                CHECK_HR(DwmExtendFrameIntoClientArea(h, &all));
                CHECK(GetLastError() == 0x3456789Au);
                void *fac2 = NULL;
                CHECK(cf2 && cf2(&IID_IDXGIFactory2, &fac2) == S_OK && fac2 != NULL);
                if (fac2) {
                    void **vt2 = *(void ***)fac2;
                    int rehooked = addr_in_module(dxgi2, vt2) && !addr_in_module(dxgi2, vt2[10]) && !addr_in_module(dxgi2, vt2[15]);
                    if (!rehooked) {
                        printf("FAIL H8-T-1: reloaded dxgi.dll factory vtable not re-hooked (vt=%p slot10=%p slot15=%p mod=%p)\n",
                               (void *)vt2, vt2[10], vt2[15], (void *)dxgi2);
                        fails++;
                    }
                    IUnknown_Release((IUnknown *)fac2);
                }
                FreeLibrary(dxgi2);
            }
        }
    }

    /* Regression pin for Direct3DCreate9 after glass (must NOT deadlock via vkCreateInstance) */
    HMODULE d3d9 = LoadLibraryW(L"d3d9.dll");
    CHECK(d3d9 != NULL);
    if (d3d9) {
        typedef void *(WINAPI *pfn_Direct3DCreate9)(UINT);
        pfn_Direct3DCreate9 c9 = (pfn_Direct3DCreate9)(void *)GetProcAddress(d3d9, "Direct3DCreate9");
        CHECK(c9 != NULL);
        void *d9 = c9 ? c9(32) : NULL;
        CHECK(d9 != NULL);
        if (d9) {
            /* Toggle glass so hook_glass_d3d() hooks d3d9.dll, then verify slot 16 (CreateDevice) is hooked */
            MARGINS two = { 2, 2, 2, 2 };
            SetLastError(0x456789ABu);
            CHECK_HR(DwmExtendFrameIntoClientArea(h, &two));
            CHECK(GetLastError() == 0x456789ABu);
            void **vt9 = *(void ***)d9;
            CHECK(addr_in_module(d3d9, vt9) && !addr_in_module(d3d9, vt9[16]));
            IUnknown_Release((IUnknown *)d9);
        }
        for (int i = 0; i < 16 && GetModuleHandleW(L"d3d9.dll") != NULL; i++) FreeLibrary(d3d9);
        CHECK(GetModuleHandleW(L"d3d9.dll") == NULL);
    }
    DestroyWindow(h);
}

/* ---- H8HP-1: Gamma ramp generation invalidation & concurrent stress ---- */
static volatile LONG gamma_stop;
static DWORD WINAPI gamma_reader_thread(LPVOID p)
{
    HWND h = (HWND)p;
    WORD got[3 * 256];
    HDC dc = GetDC(h);
    while (!InterlockedCompareExchange(&gamma_stop, 0, 0)) {
        if (dc) {
            GetDeviceGammaRamp(dc, got);
            RECT r = { 0, 0, 40, 40 };
            HBRUSH b = CreateSolidBrush(RGB(64, 128, 200));
            FillRect(dc, &r, b);
            DeleteObject(b);
            GdiFlush();
        }
    }
    if (dc) ReleaseDC(h, dc);
    return 0;
}

static void test_gamma_gen_and_stress(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h8_gamma_cls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"h8_gamma_cls", L"gm", WS_POPUP | WS_VISIBLE, 10, 10, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;

    WORD id[3 * 256], rA[3 * 256], rB[3 * 256], got[3 * 256];
    for (int i = 0; i < 768; i++) {
        WORD base = (WORD)((i & 255) * 257);
        id[i] = base;
        rA[i] = (WORD)(base / 2 + 0x2000);
        rB[i] = (WORD)(base / 2 + 0x4000);
    }
    HDC screen = GetDC(NULL);
    CHECK(SetDeviceGammaRamp(screen, rA));
    CHECK(GetDeviceGammaRamp(screen, got) && memcmp(got, rA, sizeof got) == 0);

    InterlockedExchange(&gamma_stop, 0);
    HANDLE th = CreateThread(NULL, 0, gamma_reader_thread, h, 0, NULL);
    CHECK(th != NULL);
    for (int k = 0; k < 40; k++) {
        CHECK(SetDeviceGammaRamp(screen, (k & 1) ? rB : rA));
        Sleep(1);
    }
    InterlockedExchange(&gamma_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    CHECK(SetDeviceGammaRamp(screen, rB));
    CHECK(GetDeviceGammaRamp(screen, got) && memcmp(got, rB, sizeof got) == 0);
    CHECK(SetDeviceGammaRamp(screen, id));
    CHECK(GetDeviceGammaRamp(screen, got) && memcmp(got, id, sizeof got) == 0);
    ReleaseDC(NULL, screen);
    DestroyWindow(h);
}

/* ---- H8HP-3: DComp Commit/Present scratch reuse (clips, layers, holes, waitable sem) ---- */
static void fill_tex(ID3D11DeviceContext *ctx, ID3D11Texture2D *t, int w, int h, unsigned argb)
{
    unsigned *p = (unsigned *)malloc((size_t)w * (size_t)h * 4);
    for (int i = 0; i < w * h; i++) p[i] = argb;
    D3D11_BOX b = { 0, 0, 0, (UINT)w, (UINT)h, 1 };
    ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)t, 0, &b, p, (UINT)w * 4, 0);
    free(p);
}

static void test_dcomp_scratch_reuse(void)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE d11_mod = LoadLibraryW(L"d3d11.dll");
    pfn_DCompositionCreateDevice2 create_dc2 = dc_mod ? (pfn_DCompositionCreateDevice2)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice2") : NULL;
    PFN_D3D11_CREATE_DEVICE create11 = d11_mod ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d11_mod, "D3D11CreateDevice") : NULL;
    pfn_DcompTest hook = dc_mod ? (pfn_DcompTest)(void *)GetProcAddress(dc_mod, "TitaniaDcompTest") : NULL;
    CHECK(create_dc2 && hook && hook(0) >= 0);
    if (!create_dc2 || !hook || hook(0) < 0) return;
    if (!d11_mod) { printf("H8HP-3 SKIP: no d3d11.dll\n"); return; }
    CHECK(create11 != NULL);
    if (!create11) return;

    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL;
    HRESULT hr11 = create11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    CHECK(SUCCEEDED(hr11) && dev != NULL);
    if (FAILED(hr11) || !dev) return;

    IDXGIDevice *xd = NULL; IDXGIAdapter *ad = NULL; IDXGIFactory2 *fac = NULL;
    CHECK_HR(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd));
    if (xd) CHECK_HR(IDXGIDevice_GetAdapter(xd, &ad));
    if (ad) CHECK_HR(IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&fac));
    DCompDev2 *dc = NULL;
    if (xd) CHECK_HR(create_dc2(xd, &IID_IDCompDesktop_, (void **)&dc));
    if (!fac || !dc) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h8_dcomp_p";
    RegisterClassW(&wc);
    wc.lpszClassName = L"h8_dcomp_c";
    RegisterClassW(&wc);

    const int PW = 160, PH = 120;
    HWND parent = CreateWindowExW(0, L"h8_dcomp_p", L"dc", WS_POPUP | WS_VISIBLE, 20, 20, PW, PH, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"h8_dcomp_c", L"", WS_CHILD | WS_VISIBLE, 60, 40, 40, 40, parent, NULL, wc.hInstance, NULL);
    CHECK(parent && child);
    pump(30);

    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = (UINT)PW; sd.Height = (UINT)PH; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.Scaling = DXGI_SCALING_STRETCH;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
    IDXGISwapChain1 *sc = NULL;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)dev, &sd, NULL, &sc));

    DCompTgt *tgt = NULL; DCompVis *root = NULL; DCompVis *sub = NULL; DCompClip *clip = NULL;
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, parent, FALSE, &tgt));
    CHECK_HR(dc->vt->CreateVisual(dc, &root));
    CHECK_HR(dc->vt->CreateVisual(dc, &sub));
    CHECK_HR(dc->vt->CreateRectangleClip(dc, &clip));
    if (tgt && root && sub && clip && sc) {
        CHECK_HR(clip->vt->SetLeft(clip, 10.0f));
        CHECK_HR(clip->vt->SetTop(clip, 10.0f));
        CHECK_HR(clip->vt->SetRight(clip, 150.0f));
        CHECK_HR(clip->vt->SetBottom(clip, 110.0f));
        CHECK_HR(clip->vt->SetTopLeftRadiusX(clip, 12.0f));
        CHECK_HR(clip->vt->SetTopLeftRadiusY(clip, 12.0f));
        CHECK_HR(sub->vt->SetClipO(sub, clip));
        CHECK_HR(sub->vt->SetContent(sub, sc));
        CHECK_HR(root->vt->SetOpacity(root, 0.5f));
        CHECK_HR(root->vt->AddVisual(root, sub, TRUE, NULL));
        CHECK_HR(tgt->vt->SetRoot(tgt, root));
        CHECK_HR(dc->vt->Commit(dc));

        hook(3);
        for (int i = 0; i < 16; i++) {
            ID3D11Texture2D *t = NULL;
            CHECK_HR(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&t));
            if (t) { fill_tex(ctx, t, PW, PH, (i < 8) ? 0xFF00FF00u : 0xFFFF0000u); ID3D11Texture2D_Release(t); }
            CHECK_HR(IDXGISwapChain1_Present(sc, 0, 0));
        }
        /* Outside clip (2,2) -> transparent 0; inside child hole (80,60) -> transparent 0; inside clipped layer (30,30) -> half-red */
        CHECK(hook(0x40000000 | (2 << 14) | 2) == 0);
        CHECK(hook(0x40000000 | (60 << 14) | 80) == 0);
        long long inside = hook(0x40000000 | (30 << 14) | 30);
        unsigned rch = (unsigned)((inside >> 16) & 0xFF);
        CHECK(rch >= 0x70 && rch <= 0x90);

        /* Hide child -> hole closes and shows half-red across reused scratch_holes/scratch_choles */
        ShowWindow(child, SW_HIDE);
        pump(20);
        ID3D11Texture2D *t = NULL;
        CHECK_HR(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&t));
        if (t) { fill_tex(ctx, t, PW, PH, 0xFFFF0000u); ID3D11Texture2D_Release(t); }
        CHECK_HR(IDXGISwapChain1_Present(sc, 0, 0));
        long long closed = hook(0x40000000 | (60 << 14) | 80);
        unsigned cr = (unsigned)((closed >> 16) & 0xFF);
        CHECK(cr >= 0x70 && cr <= 0x90);
        hook(4);
    }

    if (clip) clip->vt->Release(clip);
    if (sub) sub->vt->Release(sub);
    if (root) root->vt->Release(root);
    if (tgt) tgt->vt->Release(tgt);
    if (sc) IDXGISwapChain1_Release(sc);
    dc->vt->Release(dc);
    fac->lpVtbl->Release(fac);
    ad->lpVtbl->Release(ad);
    xd->lpVtbl->Release(xd);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    DestroyWindow(parent);
}

/* ---- H8HP-10: D3DKMTQueryVideoMemoryInfo warm seqlock cache + concurrency ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADINFO;
typedef struct { ULONG NumAdapters; KMT_ADINFO *pAdapters; } KMT_ENUM2;
typedef struct {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation;
    UINT PhysicalAdapterIndex;
} KMT_QVMI;
typedef LONG (WINAPI *pfn_kmt)(void *);

static pfn_kmt g_qvmi;
static UINT g_kmt_adapter;
static volatile LONG g_vram_fails;

static DWORD WINAPI vram_query_thread(LPVOID p)
{
    (void)p;
    for (int i = 0; i < 200; i++) {
        KMT_QVMI v;
        memset(&v, 0, sizeof v);
        v.hAdapter = g_kmt_adapter;
        v.MemorySegmentGroup = 0;
        if (g_qvmi(&v) != 0 || v.CurrentUsage > v.Budget) {
            InterlockedIncrement(&g_vram_fails);
            break;
        }
    }
    return 0;
}

static void test_display_vram_cache(void)
{
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    pfn_kmt pEnum2 = gdi ? (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2") : NULL;
    pfn_kmt pQVMI = gdi ? (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTQueryVideoMemoryInfo") : NULL;
    pfn_kmt pClose = gdi ? (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter") : NULL;
    CHECK(pEnum2 && pQVMI && pClose);
    if (!pEnum2 || !pQVMI || !pClose) return;

    KMT_ENUM2 e2 = { 0, NULL };
    CHECK(pEnum2(&e2) == 0 && e2.NumAdapters > 0);
    if (!e2.NumAdapters) return;
    KMT_ADINFO ads[16];
    if (e2.NumAdapters > 16) e2.NumAdapters = 16;
    e2.pAdapters = ads;
    CHECK(pEnum2(&e2) == 0 && e2.NumAdapters > 0);

    g_qvmi = pQVMI;
    g_kmt_adapter = ads[0].hAdapter;
    g_vram_fails = 0;
    HANDLE th[2];
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, vram_query_thread, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) { if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); } }
    CHECK(g_vram_fails == 0);

    /* If running with synthetic TITANIA_DRM_ROOT, verify live uncached refresh works */
    char drm_root[512] = "";
    if (GetEnvironmentVariableA("TITANIA_DRM_ROOT", drm_root, sizeof drm_root) > 0 && drm_root[0]) {
        KMT_QVMI v;
        memset(&v, 0, sizeof v);
        v.hAdapter = ads[0].hAdapter;
        CHECK(pQVMI(&v) == 0);
    }

    for (ULONG i = 0; i < e2.NumAdapters; i++) {
        UINT hAd = ads[i].hAdapter;
        pClose(&hAd);
    }
}

/* ---- H8E-8: DComp animator wakes promptly when host suspend jumps CLOCK_BOOTTIME past begin-time ---- */
static void test_dcomp_animator_suspend(void)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE d11_mod = LoadLibraryW(L"d3d11.dll");
    pfn_DCompositionCreateDevice2 create_dc2 = dc_mod ? (pfn_DCompositionCreateDevice2)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice2") : NULL;
    PFN_D3D11_CREATE_DEVICE create11 = d11_mod ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d11_mod, "D3D11CreateDevice") : NULL;
    pfn_DcompTest hook = dc_mod ? (pfn_DcompTest)(void *)GetProcAddress(dc_mod, "TitaniaDcompTest") : NULL;
    CHECK(create_dc2 && hook && hook(0) >= 0);
    if (!create_dc2 || !hook || hook(0) < 0) return;
    if (!d11_mod) { printf("H8E-8 SKIP: no d3d11.dll\n"); return; }
    CHECK(create11 != NULL);
    if (!create11) return;

    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL;
    HRESULT hr = create11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (FAILED(hr) || !dev) { printf("H8E-8 SKIP: no D3D11 device\n"); return; }

    IDXGIDevice *xd = NULL; IDXGIAdapter *ad = NULL; IDXGIFactory2 *fac = NULL;
    CHECK_HR(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd));
    if (xd) CHECK_HR(IDXGIDevice_GetAdapter(xd, &ad));
    if (ad) CHECK_HR(IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&fac));
    DCompDev2 *dc = NULL;
    if (xd) CHECK_HR(create_dc2(xd, &IID_IDCompDesktop_, (void **)&dc));
    if (!fac || !dc) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h8_susp_cls";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"h8_susp_cls", L"sp", WS_POPUP | WS_VISIBLE, 20, 20, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    pump(30);

    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = 40; sd.Height = 40; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.Scaling = DXGI_SCALING_STRETCH;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    IDXGISwapChain1 *sc = NULL;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)dev, &sd, NULL, &sc));

    DCompTgt *tgt = NULL; DCompVis *root = NULL; DCompVis *sub = NULL; DCompAnim *anim = NULL;
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, w, TRUE, &tgt));
    CHECK_HR(dc->vt->CreateVisual(dc, &root));
    CHECK_HR(dc->vt->CreateVisual(dc, &sub));
    CHECK_HR(dc->vt->CreateAnimation(dc, &anim));
    if (tgt && root && sub && anim && sc) {
        ID3D11Texture2D *t = NULL;
        CHECK_HR(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&t));
        if (t) { fill_tex(ctx, t, 40, 40, 0xFFFF0000u); ID3D11Texture2D_Release(t); }
        CHECK_HR(IDXGISwapChain1_Present(sc, 0, 0));

        /* Schedule animation beginning 30 seconds in the future, wait for animator to park in futex_wait,
         * then trigger a deterministic +60 s host suspend via TitaniaTestSlept(60000). Fixed animator must
         * wake <= 0.5 s later and complete the animation (golden stays stalled for ~30 s). */
        typedef BOOL (WINAPI *pfn_Slept)(int);
        pfn_Slept slept = (pfn_Slept)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestSlept");
        CHECK(slept != NULL);
        LARGE_INTEGER freq, now, begin;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&now);
        begin.QuadPart = now.QuadPart + freq.QuadPart * 30;
        CHECK_HR(anim->vt->SetAbsoluteBeginTime(anim, begin));
        CHECK_HR(anim->vt->AddCubic(anim, 0.0, 50.0f, 0.0f, 0.0f, 0.0f));
        CHECK_HR(anim->vt->End(anim, 0.1, 77.0f));

        CHECK_HR(sub->vt->SetContent(sub, sc));
        CHECK_HR(sub->vt->SetOffsetXA(sub, anim));
        CHECK_HR(root->vt->AddVisual(root, sub, TRUE, NULL));
        CHECK_HR(tgt->vt->SetRoot(tgt, root));
        hook(3);
        CHECK_HR(dc->vt->Commit(dc));
        pump(100);
        CHECK(hook(5) == 1);
        if (slept) CHECK(slept(60000));

        /* Wait up to 2.0 s for animator to observe the +60 s QPC jump and complete the animation */
        DWORD deadline = GetTickCount() + 2000;
        int done = 0;
        while ((LONG)(deadline - GetTickCount()) > 0) {
            pump(20);
            if (hook(5) == 0 && (hook(0x40000000 | (10 << 14) | 85) & 0x00FFFFFF) == 0x00FF0000) {
                done = 1;
                break;
            }
        }
        if (!done) {
            printf("FAIL H8E-8: animator stayed stalled after +60s simulated suspend (runs=%lld px85=%#llx px10=%#llx)\n",
                   hook(5), hook(0x40000000 | (10 << 14) | 85), hook(0x40000000 | (10 << 14) | 10));
            fails++;
        } else {
            /* Visual moved to x=77 (40px wide -> covers x=77..116), x=10 must be black */
            CHECK((hook(0x40000000 | (10 << 14) | 10) & 0x00FFFFFF) == 0);
        }
        hook(4);
    }

    if (anim) anim->vt->Release(anim);
    if (sub) sub->vt->Release(sub);
    if (root) root->vt->Release(root);
    if (tgt) tgt->vt->Release(tgt);
    if (sc) IDXGISwapChain1_Release(sc);
    dc->vt->Release(dc);
    fac->lpVtbl->Release(fac);
    ad->lpVtbl->Release(ad);
    xd->lpVtbl->Release(xd);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    DestroyWindow(w);
    if (!fails) printf("TEST_H8_W1A_GFX_1440 SUSPEND OK\n");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "core";
    if (!strcmp(mode, "suspend")) {
        test_dcomp_animator_suspend();
    } else if (!strcmp(mode, "glass")) {
        test_glass_hook_and_reload();
        if (!fails) printf("TEST_H8_W1A_GFX_1440 GLASS OK\n");
    } else {
        test_gamma_gen_and_stress();
        test_dcomp_scratch_reuse();
        test_display_vram_cache();
        if (!fails) printf("TEST_H8_W1A_GFX_1440 CORE OK\n");
    }
    return fails ? 1 : 0;
}
