#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef struct IUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;
typedef struct IUnk { const IUnkVtbl *lpVtbl; } IUnk;

static const GUID IID_IXAudio2Extension_t = { 0x84AC29BB, 0xD619, 0x44D2, { 0xB1, 0x97, 0xE4, 0xAC, 0xF7, 0xDF, 0x3E, 0xD6 } };
static const GUID IID_IXAPOParameters_t   = { 0x26D95C66, 0x80F2, 0x499A, { 0xAD, 0x54, 0x5A, 0xE7, 0xF0, 0x1C, 0x6D, 0x98 } };
static const GUID CLSID_FXEQ_t            = { 0xF5E01117, 0xD6C4, 0x485A, { 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA } };

static volatile LONG g_flip_stop = 0;
static void *g_flip_page = NULL;

static LONG CALLBACK flip_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        g_flip_page) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)g_flip_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI flip_thread(LPVOID arg)
{
    (void)arg;
    DWORD old;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &old);
        SwitchToThread();
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* 1. H30-GUM-10: CharLowerBuffW / CharUpperBuffW NULL buffer */
static void test_char_buff_w(void)
{
    CHECK(CharLowerBuffW(NULL, 5) == 0, "CharLowerBuffW(NULL, 5) == 0");
    CHECK(CharUpperBuffW(NULL, 5) == 0, "CharUpperBuffW(NULL, 5) == 0");
    CHECK(CharLowerBuffW(NULL, 0) == 0, "CharLowerBuffW(NULL, 0) == 0");
    CHECK(CharUpperBuffW(NULL, 0) == 0, "CharUpperBuffW(NULL, 0) == 0");

    WCHAR buf[4] = { L'A', L'b', L'Z', 0 };
    CHECK(CharLowerBuffW(buf, 3) == 3 && buf[0] == L'a' && buf[1] == L'b' && buf[2] == L'z', "CharLowerBuffW sanity");
    CHECK(CharUpperBuffW(buf, 3) == 3 && buf[0] == L'A' && buf[1] == L'B' && buf[2] == L'Z', "CharUpperBuffW sanity");
}

/* 2. H30-GUM-11: SetDIBColorTable clamp + no over-probe */
static void test_set_dib_color_table(BYTE *rw_page, BYTE *noacc_page)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    struct { BITMAPINFOHEADER h; RGBQUAD c[16]; } bi4;
    memset(&bi4, 0, sizeof(bi4));
    bi4.h.biSize = sizeof(BITMAPINFOHEADER);
    bi4.h.biWidth = 4;
    bi4.h.biHeight = 4;
    bi4.h.biPlanes = 1;
    bi4.h.biBitCount = 4;
    bi4.h.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp4 = CreateDIBSection(dc, (BITMAPINFO *)&bi4, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp4 != NULL, "CreateDIBSection 4-bpp");
    if (bmp4) {
        HGDIOBJ old = SelectObject(dc, bmp4);
        /* Place exactly 16 RGBQUADs immediately before PAGE_NOACCESS */
        RGBQUAD *edge16 = (RGBQUAD *)(noacc_page - 16 * sizeof(RGBQUAD));
        for (int i = 0; i < 16; i++) {
            edge16[i].rgbRed = (BYTE)(i * 10);
            edge16[i].rgbGreen = (BYTE)(i * 5);
            edge16[i].rgbBlue = (BYTE)(255 - i);
            edge16[i].rgbReserved = 0;
        }
        UINT set = SetDIBColorTable(dc, 0, 300, edge16);
        CHECK(set == 16, "SetDIBColorTable 4-bpp cEntries=300 clamps to 16 without over-probing");

        RGBQUAD got[16];
        memset(got, 0, sizeof(got));
        CHECK(GetDIBColorTable(dc, 0, 16, got) == 16 && got[15].rgbRed == 150 && got[15].rgbBlue == 240,
              "GetDIBColorTable matches clamped 4-bpp entries");

        /* start=10, cEntries=300 -> clamps to 6 entries */
        RGBQUAD *edge6 = (RGBQUAD *)(noacc_page - 6 * sizeof(RGBQUAD));
        for (int i = 0; i < 6; i++) { edge6[i].rgbRed = (BYTE)(100 + i); edge6[i].rgbGreen = 1; edge6[i].rgbBlue = 2; edge6[i].rgbReserved = 0; }
        CHECK(SetDIBColorTable(dc, 10, 300, edge6) == 6, "SetDIBColorTable 4-bpp start=10 cEntries=300 == 6");

        /* start >= max must return 0 without faulting */
        CHECK(SetDIBColorTable(dc, 16, 4, (const RGBQUAD *)noacc_page) == 0, "SetDIBColorTable start>=max == 0");

        /* partial bad buffer (only 1 RGBQUAD readable before NOACCESS, requesting 4) */
        RGBQUAD *edge1 = (RGBQUAD *)(noacc_page - sizeof(RGBQUAD));
        CHECK(SetDIBColorTable(dc, 0, 4, edge1) == 0, "SetDIBColorTable partial bad buffer == 0");

        SelectObject(dc, old);
        DeleteObject(bmp4);
    }

    /* 8-bpp DIB with cEntries = 512 clamped to 256 */
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi8;
    memset(&bi8, 0, sizeof(bi8));
    bi8.h.biSize = sizeof(BITMAPINFOHEADER);
    bi8.h.biWidth = 4;
    bi8.h.biHeight = 4;
    bi8.h.biPlanes = 1;
    bi8.h.biBitCount = 8;
    bi8.h.biCompression = BI_RGB;
    HBITMAP bmp8 = CreateDIBSection(dc, (BITMAPINFO *)&bi8, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp8 != NULL, "CreateDIBSection 8-bpp");
    if (bmp8) {
        HGDIOBJ old = SelectObject(dc, bmp8);
        RGBQUAD *edge256 = (RGBQUAD *)(noacc_page - 256 * sizeof(RGBQUAD));
        memset(edge256, 0x33, 256 * sizeof(RGBQUAD));
        CHECK(SetDIBColorTable(dc, 0, 512, edge256) == 256, "SetDIBColorTable 8-bpp cEntries=512 clamps to 256");
        SelectObject(dc, old);
        DeleteObject(bmp8);
    }
    (void)rw_page;
    DeleteDC(dc);
}

/* 3. H30-GUM-09: ResizePalette > 1024 entries */
static void test_resize_palette(void)
{
    struct { WORD ver, n; PALETTEENTRY e[4]; } lp = { 0x300, 4, { { 1,2,3,0 }, { 4,5,6,0 }, { 7,8,9,0 }, { 10,11,12,0 } } };
    HPALETTE pal = CreatePalette((const LOGPALETTE *)&lp);
    CHECK(pal != NULL, "CreatePalette");
    if (!pal) return;

    CHECK(ResizePalette(pal, 2048), "ResizePalette(2048) succeeds");
    CHECK(GetPaletteEntries(pal, 0, 0, NULL) == 2048, "GetPaletteEntries count == 2048");

    PALETTEENTRY in = { 0xAA, 0xBB, 0xCC, 0 }, out = { 0, 0, 0, 0 };
    CHECK(SetPaletteEntries(pal, 2000, 1, &in) == 1, "SetPaletteEntries at 2000");
    CHECK(GetPaletteEntries(pal, 2000, 1, &out) == 1 && out.peRed == 0xAA && out.peGreen == 0xBB && out.peBlue == 0xCC,
          "GetPaletteEntries at 2000 round-trip");

    CHECK(ResizePalette(pal, 65535), "ResizePalette(65535) succeeds");
    CHECK(GetPaletteEntries(pal, 0, 0, NULL) == 65535, "GetPaletteEntries count == 65535");
    CHECK(!ResizePalette(pal, 65536), "ResizePalette(65536) rejected");

    SetLastError(0x12345678);
    CHECK(!ResizePalette(pal, 0) && GetLastError() == 0x12345678, "ResizePalette(0) preserves last error");
    DeleteObject(pal);
}

/* 4. H30-GUM-08 & H30-GUM-12: DwmGetTransportAttributes atomicity & DwmRegisterThumbnail rollback */
static void test_dwmapi(BYTE *noacc_page)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibraryA(dwmapi.dll)");
    if (!dwm) return;

    typedef HRESULT (WINAPI *fn_gta)(BOOL *, BOOL *, DWORD *);
    typedef HRESULT (WINAPI *fn_reg)(HWND, HWND, HANDLE *);
    typedef HRESULT (WINAPI *fn_unreg)(HANDLE);
    fn_gta pGta = (fn_gta)GetProcAddress(dwm, "DwmGetTransportAttributes");
    fn_reg pReg = (fn_reg)GetProcAddress(dwm, "DwmRegisterThumbnail");
    fn_unreg pUnreg = (fn_unreg)GetProcAddress(dwm, "DwmUnregisterThumbnail");
    CHECK(pGta && pReg && pUnreg, "dwmapi exports resolved");

    if (pGta) {
        BOOL rem = 123, conn = 456;
        DWORD gen = 789;
        CHECK(pGta(&rem, (BOOL *)noacc_page, &gen) == E_INVALIDARG && rem == 123 && gen == 789,
              "DwmGetTransportAttributes partial bad pfIsConnected must not mutate rem/gen");
        CHECK(pGta(&rem, &conn, (DWORD *)noacc_page) == E_INVALIDARG && rem == 123 && conn == 456,
              "DwmGetTransportAttributes partial bad pDwGeneration must not mutate rem/conn");
        CHECK(pGta(&rem, &conn, &gen) == S_OK && rem == FALSE && conn == TRUE && gen >= 1,
              "DwmGetTransportAttributes valid call succeeds");
    }

    if (pReg && pUnreg) {
        HWND dst = CreateWindowExA(0, "STATIC", "dst", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HWND src = CreateWindowExA(0, "STATIC", "src", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        CHECK(dst && src, "CreateWindowExA for DwmRegisterThumbnail");
        if (dst && src) {
            CHECK(pReg(dst, src, (HANDLE *)noacc_page) == E_INVALIDARG, "DwmRegisterThumbnail bad out -> E_INVALIDARG");
            g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (g_flip_page) {
                InterlockedExchange(&g_flip_stop, 0);
                HANDLE th = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
                for (int i = 0; i < 150; i++) {
                    HANDLE *pht = (HANDLE *)g_flip_page;
                    HRESULT hr = pReg(dst, src, pht);
                    if (hr == S_OK) {
                        DWORD old;
                        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
                        HANDLE h = *pht;
                        if (h) pUnreg(h);
                    }
                }
                InterlockedExchange(&g_flip_stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                VirtualFree(g_flip_page, 0, MEM_RELEASE);
                g_flip_page = NULL;
            }
        }
        if (dst) DestroyWindow(dst);
        if (src) DestroyWindow(src);
    }
    FreeLibrary(dwm);
}

/* 5. H30-GUM-08 & H30-GUM-09: >64 mixerOpen handles + concurrent bad-out rollback */
static void test_winmm_mixer(void)
{
    if (mixerGetNumDevs() == 0) {
        CHECK(1, "mixerGetNumDevs == 0 (skipped handle count check)");
        return;
    }
    enum { NMIX = 80 };
    HMIXER hs[NMIX];
    memset(hs, 0, sizeof(hs));
    int opened = 0;
    for (int i = 0; i < NMIX; i++) {
        MMRESULT r = mixerOpen(&hs[i], 0, 0, 0, 0);
        if (r == MMSYSERR_NOERROR && hs[i]) opened++;
    }
    CHECK(opened == NMIX, "mixerOpen opens >64 handles (80 handles)");
    if (hs[NMIX - 1]) {
        UINT id = 999;
        CHECK(mixerGetID((HMIXEROBJ)hs[NMIX - 1], &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && id == 0,
              "mixerGetID works for 80th handle");
    }
    for (int i = 0; i < NMIX; i++) {
        if (hs[i]) CHECK(mixerClose(hs[i]) == MMSYSERR_NOERROR, "mixerClose succeeds");
    }

    /* Concurrent VirtualProtect flip on mixerOpen out pointer: zero crash, zero leak */
    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_flip_page) {
        PVOID vh = AddVectoredExceptionHandler(1, flip_veh);
        InterlockedExchange(&g_flip_stop, 0);
        HANDLE th = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
        for (int i = 0; i < 150; i++) {
            HMIXER *pm = (HMIXER *)g_flip_page;
            MMRESULT r = mixerOpen(pm, 0, 0, 0, 0);
            if (r == MMSYSERR_NOERROR) {
                DWORD old;
                VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
                HMIXER h = *pm;
                if (h) mixerClose(h);
            }
        }
        InterlockedExchange(&g_flip_stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        if (vh) RemoveVectoredExceptionHandler(vh);
        VirtualFree(g_flip_page, 0, MEM_RELEASE);
        g_flip_page = NULL;
    }
}

/* 6. H30-GUM-07: xinput, dsound_capture, xaudio2, gdiplus_image bad pointers */
static void test_bad_ptrs_audio_input_img(BYTE *noacc_page)
{
    /* XInput */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibraryA(xinput1_4.dll)");
    if (xi) {
        typedef DWORD (WINAPI *fn_capex)(DWORD, DWORD, DWORD, void *);
        typedef DWORD (WINAPI *fn_bat)(DWORD, BYTE, void *);
        typedef DWORD (WINAPI *fn_dsg)(DWORD, void *, void *);
        typedef DWORD (WINAPI *fn_aids)(DWORD, LPWSTR, UINT *, LPWSTR, UINT *);
        fn_capex pCapEx = (fn_capex)GetProcAddress(xi, (LPCSTR)(uintptr_t)108);
        fn_bat   pBat   = (fn_bat)GetProcAddress(xi, "XInputGetBatteryInformation");
        fn_dsg   pDsg   = (fn_dsg)GetProcAddress(xi, "XInputGetDSoundAudioDeviceGuids");
        fn_aids  pAids  = (fn_aids)GetProcAddress(xi, "XInputGetAudioDeviceIds");
        if (pCapEx) CHECK(pCapEx(1, 0, 0, noacc_page) == ERROR_BAD_ARGUMENTS, "XInputGetCapabilitiesEx bad out");
        if (pBat)   CHECK(pBat(0, 0, noacc_page) == ERROR_BAD_ARGUMENTS, "XInputGetBatteryInformation bad out");
        if (pDsg)   CHECK(pDsg(0, noacc_page, noacc_page) == ERROR_BAD_ARGUMENTS, "XInputGetDSoundAudioDeviceGuids bad out");
        if (pAids)  CHECK(pAids(0, NULL, (UINT *)noacc_page, NULL, NULL) == ERROR_BAD_ARGUMENTS, "XInputGetAudioDeviceIds bad rn");
        if (pAids)  CHECK(pAids(0, NULL, NULL, NULL, (UINT *)noacc_page) == ERROR_BAD_ARGUMENTS, "XInputGetAudioDeviceIds bad cn");
        FreeLibrary(xi);
    }

    /* DirectSound */
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "LoadLibraryA(dsound.dll)");
    if (ds) {
        typedef HRESULT (WINAPI *fn_dsc)(const GUID *, void **, void *);
        typedef HRESULT (WINAPI *fn_dsfd)(const GUID *, const GUID *, const void *, const void *, HWND, DWORD, void **, void **, void **, void *);
        fn_dsc  pDs   = (fn_dsc)GetProcAddress(ds, "DirectSoundCreate");
        fn_dsc  pDs8  = (fn_dsc)GetProcAddress(ds, "DirectSoundCreate8");
        fn_dsc  pDsc  = (fn_dsc)GetProcAddress(ds, "DirectSoundCaptureCreate");
        fn_dsc  pDsc8 = (fn_dsc)GetProcAddress(ds, "DirectSoundCaptureCreate8");
        fn_dsfd pFd   = (fn_dsfd)GetProcAddress(ds, "DirectSoundFullDuplexCreate");
        const HRESULT DSERR_INV = (HRESULT)0x80070057;
        if (pDs)   CHECK(pDs(NULL, (void **)noacc_page, NULL) == DSERR_INV, "DirectSoundCreate bad out");
        if (pDs8)  CHECK(pDs8(NULL, (void **)noacc_page, NULL) == DSERR_INV, "DirectSoundCreate8 bad out");
        if (pDsc)  CHECK(pDsc(NULL, (void **)noacc_page, NULL) == DSERR_INV, "DirectSoundCaptureCreate bad out");
        if (pDsc8) CHECK(pDsc8(NULL, (void **)noacc_page, NULL) == DSERR_INV, "DirectSoundCaptureCreate8 bad out");
        if (pFd)   CHECK(pFd(NULL, NULL, NULL, NULL, NULL, 0, (void **)noacc_page, NULL, NULL, NULL) == DSERR_INV,
                         "DirectSoundFullDuplexCreate bad out");
        FreeLibrary(ds);
    }

    /* XAudio2 & XAPO FX */
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (xa) {
        typedef HRESULT (WINAPI *fn_xa2)(void **, UINT32, UINT32);
        typedef HRESULT (WINAPI *fn_fx1)(void **);
        typedef HRESULT (__cdecl *fn_cfx)(const GUID *, void **, const void *, UINT32);
        fn_xa2 pXa2 = (fn_xa2)GetProcAddress(xa, "XAudio2Create");
        fn_fx1 pVm  = (fn_fx1)GetProcAddress(xa, "CreateAudioVolumeMeter");
        fn_fx1 pRev = (fn_fx1)GetProcAddress(xa, "CreateAudioReverb");
        fn_cfx pCfx = (fn_cfx)GetProcAddress(xa, "CreateFX");
        if (pXa2) {
            CHECK(pXa2((void **)noacc_page, 0, 0) == (HRESULT)0x88960001, "XAudio2Create bad out");
            IUnk *eng = NULL;
            if (pXa2((void **)&eng, 0, 0) == S_OK && eng) {
                void *out = NULL;
                CHECK(eng->lpVtbl->QueryInterface(eng, &IID_IXAudio2Extension_t, (void **)noacc_page) == E_POINTER,
                      "XAudio2::QI bad out");
                CHECK(eng->lpVtbl->QueryInterface(eng, (const GUID *)noacc_page, &out) == E_POINTER && out == NULL,
                      "XAudio2::QI bad iid");
                IUnk *ext = NULL;
                if (eng->lpVtbl->QueryInterface(eng, &IID_IXAudio2Extension_t, (void **)&ext) == S_OK && ext) {
                    CHECK(ext->lpVtbl->QueryInterface(ext, &IID_IXAudio2Extension_t, (void **)noacc_page) == E_POINTER,
                          "XAudio2Ext::QI bad out");
                    CHECK(ext->lpVtbl->QueryInterface(ext, (const GUID *)noacc_page, &out) == E_POINTER && out == NULL,
                          "XAudio2Ext::QI bad iid");
                    ext->lpVtbl->Release(ext);
                }
                eng->lpVtbl->Release(eng);
            }
        }
        if (pVm) {
            IUnk *vm = NULL;
            if (pVm((void **)&vm) == S_OK && vm) {
                void *out = NULL;
                CHECK(vm->lpVtbl->QueryInterface(vm, &IID_IXAPOParameters_t, (void **)noacc_page) == E_POINTER,
                      "VolumeMeter::QI bad out");
                CHECK(vm->lpVtbl->QueryInterface(vm, (const GUID *)noacc_page, &out) == E_POINTER,
                      "VolumeMeter::QI bad iid");
                IUnk *par = NULL;
                if (vm->lpVtbl->QueryInterface(vm, &IID_IXAPOParameters_t, (void **)&par) == S_OK && par) {
                    CHECK(par->lpVtbl->QueryInterface(par, &IID_IXAPOParameters_t, (void **)noacc_page) == E_POINTER,
                          "XapoParams::QI bad out");
                    CHECK(par->lpVtbl->QueryInterface(par, (const GUID *)noacc_page, &out) == E_POINTER,
                          "XapoParams::QI bad iid");
                    par->lpVtbl->Release(par);
                }
                vm->lpVtbl->Release(vm);
            }
        }
        if (pRev) {
            IUnk *rev = NULL;
            if (pRev((void **)&rev) == S_OK && rev) {
                void *out = NULL;
                CHECK(rev->lpVtbl->QueryInterface(rev, &IID_IXAPOParameters_t, (void **)noacc_page) == E_POINTER,
                      "Reverb::QI bad out");
                CHECK(rev->lpVtbl->QueryInterface(rev, (const GUID *)noacc_page, &out) == E_POINTER,
                      "Reverb::QI bad iid");
                rev->lpVtbl->Release(rev);
            }
        }
        if (pCfx) {
            IUnk *eq = NULL;
            if (pCfx(&CLSID_FXEQ_t, (void **)&eq, NULL, 0) == S_OK && eq) {
                void *out = NULL;
                CHECK(eq->lpVtbl->QueryInterface(eq, &IID_IXAPOParameters_t, (void **)noacc_page) == E_POINTER,
                      "FxXapo::QI bad out");
                CHECK(eq->lpVtbl->QueryInterface(eq, (const GUID *)noacc_page, &out) == E_POINTER,
                      "FxXapo::QI bad iid");
                eq->lpVtbl->Release(eq);
            }
        }
        FreeLibrary(xa);
    }

    /* GDI+ GdipBitmapConvertFormat */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } GpIn;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const GpIn *, void *);
        typedef void (WINAPI *fn_stop)(ULONG_PTR);
        typedef int (WINAPI *fn_bmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *fn_conv)(void *, INT, INT, INT, void *, float);
        typedef int (WINAPI *fn_disp)(void *);
        fn_start pStart = (fn_start)GetProcAddress(gp, "GdiplusStartup");
        fn_stop  pStop  = (fn_stop)GetProcAddress(gp, "GdiplusShutdown");
        fn_bmp   pBmp   = (fn_bmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
        fn_conv  pConv  = (fn_conv)GetProcAddress(gp, "GdipBitmapConvertFormat");
        fn_disp  pDisp  = (fn_disp)GetProcAddress(gp, "GdipDisposeImage");
        ULONG_PTR tok = 0;
        GpIn in = { 1, NULL, FALSE, FALSE };
        if (pStart && pStop && pBmp && pConv && pDisp && pStart(&tok, &in, NULL) == 0) {
            void *bmp = NULL;
            if (pBmp(4, 4, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp) {
                /* Bad palette pointer */
                CHECK(pConv(bmp, 0x030803 /* 8bppIndexed */, 0, 0, noacc_page, 0.0f) == 2 /* InvalidParameter */,
                      "GdipBitmapConvertFormat bad pal -> InvalidParameter");
                /* Short palette: header at end of RW page, entries in NOACCESS page */
                UINT *edge_pal = (UINT *)(noacc_page - 8);
                edge_pal[0] = 0;
                edge_pal[1] = 256;
                CHECK(pConv(bmp, 0x030803, 0, 0, edge_pal, 0.0f) == 2,
                      "GdipBitmapConvertFormat short pal -> InvalidParameter");
                /* Valid 4-entry palette */
                UINT good_pal[6] = { 0, 4, 0xFF000000, 0xFFFF0000, 0xFF00FF00, 0xFF0000FF };
                CHECK(pConv(bmp, 0x030803, 0, 0, good_pal, 0.0f) == 0 /* Ok */,
                      "GdipBitmapConvertFormat valid pal -> Ok");
                pDisp(bmp);
            }
            pStop(tok);
        }
        FreeLibrary(gp);
    }
}

/* 7. H30-GUM-06: usp10 ScriptStringAnalyse sanity + i386 OOM guard */
static void test_usp10(void)
{
    HMODULE u = LoadLibraryA("usp10.dll");
    CHECK(u != NULL, "LoadLibraryA(usp10.dll)");
    if (!u) return;

    typedef struct { int cTabStops; int iScale; int *pTabStops; int iTabOrigin; } TABDEF;
    typedef HRESULT (WINAPI *fn_ssa)(HDC, const void *, int, int, int, DWORD, int, void *, void *, const int *, TABDEF *, const BYTE *, void **);
    typedef HRESULT (WINAPI *fn_ssf)(void **);
    fn_ssa pSsa = (fn_ssa)GetProcAddress(u, "ScriptStringAnalyse");
    fn_ssf pSsf = (fn_ssf)GetProcAddress(u, "ScriptStringFree");
    CHECK(pSsa && pSsf, "usp10 ScriptStringAnalyse/Free resolved");

    HDC dc = CreateCompatibleDC(NULL);
    if (pSsa && pSsf && dc) {
        int stops[2] = { 40, 80 };
        TABDEF td = { 2, 1, stops, 0 };
        void *ssa = NULL;
        HRESULT hr = pSsa(dc, L"Hello\tWorld", 11, 0, -1, 0x00000080u /* SSA_GLYPHS */ | 0x00000002u /* SSA_TAB */,
                          0, NULL, NULL, NULL, &td, NULL, &ssa);
        CHECK(hr == S_OK && ssa != NULL, "ScriptStringAnalyse sanity");
        if (ssa) CHECK(pSsf(&ssa) == S_OK && ssa == NULL, "ScriptStringFree");

        WCHAR pw = L'*';
        ssa = NULL;
        hr = pSsa(dc, &pw, 8, 0, -1, 0x00000080u /* SSA_GLYPHS */ | 0x00000001u /* SSA_PASSWORD */,
                  0, NULL, NULL, NULL, NULL, NULL, &ssa);
        CHECK(hr == S_OK && ssa != NULL, "ScriptStringAnalyse SSA_PASSWORD sanity");
        if (ssa) pSsf(&ssa);

#ifndef _WIN64
        /* On i386, 0x40000000 WCHARs = 2 GiB > PTRDIFF_MAX -> O(1) E_OUTOFMEMORY without abort */
        ssa = NULL;
        hr = pSsa(dc, &pw, 0x40000000, 0, -1, 0x00000001u /* SSA_PASSWORD */,
                  0, NULL, NULL, NULL, NULL, NULL, &ssa);
        CHECK(hr == E_OUTOFMEMORY && ssa == NULL, "ScriptStringAnalyse SSA_PASSWORD huge cString -> E_OUTOFMEMORY");
#endif
    }
    if (dc) DeleteDC(dc);
    FreeLibrary(u);
}

int main(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return 1;
    DWORD old = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect PAGE_NOACCESS");
    BYTE *noacc = pages + 4096;

    test_char_buff_w();
    test_set_dib_color_table(pages, noacc);
    test_resize_palette();
    test_dwmapi(noacc);
    test_winmm_mixer();
    test_bad_ptrs_audio_input_img(noacc);
    test_usp10();

    VirtualFree(pages, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H30_USP_AUDIO_UI_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H30_USP_AUDIO_UI_1440 OK\n");
    return 0;
}
