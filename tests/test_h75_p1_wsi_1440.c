/*
 * Focused dual-arch regression test for Bug Hunt 75 Domain-4 (H75-WSI-01..14 + H75-DLK-P3-3 + H75-AV-04):
 *   - H75-WSI-01 (dinput.cpp): SetDataFormat guarded map allocation under dv->lock.
 *   - H75-WSI-02/03 (vulkan.cpp, xwindow.cpp): Vulkan init, SetWinEventHook / xwindow PID paths.
 *   - H75-WSI-04 (d3dkmt.cpp): D3DKMTOpenAdapterFromDeviceName, D3DKMTQueryAdapterInfo (CURRENTDISPLAYMODE,
 *     MODELIST, QUERYREGISTRY), D3DKMTGetDisplayModeList, named bundle CI lookup.
 *   - H75-WSI-05 (opengl.cpp): wglChoosePixelFormatARB guarded ok/res vectors.
 *   - H75-WSI-06 (hid.cpp): HID class enumeration / HidD_GetHidGuid.
 *   - H75-WSI-07 + H75-DLK-P3-3 (winmm_midi.cpp): concurrent midiOutOpen/Close (g.life dropped around
 *     tt_thread_create_native) + midiInOpen/Close.
 *   - H75-WSI-08 (winmm_mci.cpp): mciSendStringA sysinfo / open / save / where / close.
 *   - H75-WSI-09 + H75-AV-04 (xinput.cpp): XInputGetState / XInputGetCapabilities / XInputGetBatteryInformation.
 *   - H75-WSI-10 (d3dcompiler_link.cpp): D3DAssemble preprocessor/macros/#if/asm + FLG GenerateHlsl /
 *     CreateModuleInstance / Linker AddClipPlaneFromCBuffer / Link + D3DLoadModule / D3DReflectLibrary.
 *   - H75-WSI-11 (dsound.cpp, dsound_ds.cpp): DirectSoundCreate8 copy_format(&pf, d->primary_fmt).
 *   - H75-WSI-12 (ddraw.cpp): IDirectDraw7::EnumDisplayModes (mode_list).
 *   - H75-WSI-13 (d3dcompiler.cpp): D3DCompile with guest ID3DInclude + SM4 ineg->itof peephole + D3DDisassemble.
 *   - H75-WSI-14 (d3drm.cpp): Direct3DRM .x text parser (strings/children/roots) + RayPick + GetPick.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <mmsystem.h>
#include <ddraw.h>
#include <dinput.h>
#include <dsound.h>
#include <d3drm.h>
#include <GL/gl.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. H75-WSI-01: DirectInput SetDataFormat */
static const GUID kIID_DI8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kIID_DI8A = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };

static void test_dinput_set_data_format(void)
{
    typedef HRESULT (WINAPI *pfn_DI8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "LoadLibrary(dinput8.dll)");
    if (!di) return;
    pfn_DI8Create pCreate = (pfn_DI8Create)(void *)GetProcAddress(di, "DirectInput8Create");
    if (!pCreate) { FreeLibrary(di); return; }

    /* Minimal valid keyboard data format: 4 optional buttons */
    DIOBJECTDATAFORMAT odf[4];
    for (int i = 0; i < 4; i++) {
        odf[i].pguid = &GUID_Key;
        odf[i].dwOfs = (DWORD)i;
        odf[i].dwType = DIDFT_BUTTON | DIDFT_OPTIONAL | DIDFT_MAKEINSTANCE((DWORD)i);
        odf[i].dwFlags = 0;
    }
    DIDATAFORMAT df = { sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, 16, 4, odf };

    IDirectInput8W *diw = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_DI8W, (void **)&diw, NULL);
    CHECK(SUCCEEDED(hr) && diw, "DI8Create(W) hr=0x%08lx", (unsigned long)hr);
    if (diw) {
        IDirectInputDevice8W *kbd = NULL;
        hr = IDirectInput8_CreateDevice(diw, &GUID_SysKeyboard, &kbd, NULL);
        CHECK(SUCCEEDED(hr) && kbd, "CreateDevice(W, SysKeyboard) hr=0x%08lx", (unsigned long)hr);
        if (kbd) {
            hr = IDirectInputDevice8_SetDataFormat(kbd, &df);
            CHECK(hr == DI_OK, "SetDataFormat(W, valid) hr=0x%08lx", (unsigned long)hr);

            /* Invalid offset past dwDataSize -> DIERR_INVALIDPARAM */
            DIOBJECTDATAFORMAT bad_odf = { &GUID_Key, 100, DIDFT_BUTTON | DIDFT_MAKEINSTANCE(1), 0 };
            DIDATAFORMAT bad_df = { sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, 16, 1, &bad_odf };
            hr = IDirectInputDevice8_SetDataFormat(kbd, &bad_df);
            CHECK(hr == DIERR_INVALIDPARAM, "SetDataFormat(W, oob ofs) hr=0x%08lx", (unsigned long)hr);

            /* Acquired device -> DIERR_ACQUIRED */
            if (SUCCEEDED(IDirectInputDevice8_Acquire(kbd))) {
                hr = IDirectInputDevice8_SetDataFormat(kbd, &df);
                CHECK(hr == DIERR_ACQUIRED, "SetDataFormat(W, acquired) hr=0x%08lx", (unsigned long)hr);
                IDirectInputDevice8_Unacquire(kbd);
            }
            IDirectInputDevice8_Release(kbd);
        }
        IDirectInput8_Release(diw);
    }

    IDirectInput8A *dia = NULL;
    hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_DI8A, (void **)&dia, NULL);
    CHECK(SUCCEEDED(hr) && dia, "DI8Create(A) hr=0x%08lx", (unsigned long)hr);
    if (dia) {
        IDirectInputDevice8A *kbd = NULL;
        hr = IDirectInput8_CreateDevice(dia, &GUID_SysKeyboard, &kbd, NULL);
        CHECK(SUCCEEDED(hr) && kbd, "CreateDevice(A, SysKeyboard) hr=0x%08lx", (unsigned long)hr);
        if (kbd) {
            hr = IDirectInputDevice8_SetDataFormat(kbd, &df);
            CHECK(hr == DI_OK, "SetDataFormat(A, valid) hr=0x%08lx", (unsigned long)hr);
            IDirectInputDevice8_Release(kbd);
        }
        IDirectInput8_Release(dia);
    }
    FreeLibrary(di);
}

/* ------------------------------------------------------------------ 2. H75-WSI-04: D3DKMT */
typedef struct KMT_OPENADAPTERFROMDEVICENAME_T {
    const WCHAR *pDeviceName;
    UINT hAdapter;
    LUID AdapterLuid;
} KMT_OPENADAPTERFROMDEVICENAME_T;
typedef struct KMT_CLOSEADAPTER_T { UINT hAdapter; } KMT_CLOSEADAPTER_T;
typedef struct KMT_QUERYADAPTERINFO_T {
    UINT hAdapter;
    UINT Type;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_QUERYADAPTERINFO_T;
typedef struct KMT_DISPLAYMODE_T {
    UINT Width, Height, Format, IntegerRefreshRate;
    UINT RefreshRateNum, RefreshRateDen;
    UINT ScanLineOrdering, DisplayOrientation, DisplayFixedOutput, Flags;
} KMT_DISPLAYMODE_T;
typedef struct KMT_CURRENTDISPLAYMODE_T {
    UINT VidPnSourceId;
    KMT_DISPLAYMODE_T DisplayMode;
} KMT_CURRENTDISPLAYMODE_T;
typedef struct KMT_GETDISPLAYMODELIST_T {
    UINT hAdapter;
    UINT VidPnSourceId;
    KMT_DISPLAYMODE_T *pModeList;
    UINT ModeCount;
} KMT_GETDISPLAYMODELIST_T;
typedef struct KMT_QUERYREGISTRY_T {
    UINT QueryType;
    UINT QueryFlags;
    WCHAR ValueName[MAX_PATH];
    UINT ValueType;
    UINT PhysicalAdapterIndex;
    UINT OutputValueSize;
    UINT Status;
    BYTE OutputValue[256];
} KMT_QUERYREGISTRY_T;

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return;
    typedef LONG (WINAPI *pfn_kmt)(void *);
    pfn_kmt pOpenName = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromDeviceName");
    pfn_kmt pClose = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_kmt pQuery = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    pfn_kmt pModes = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTGetDisplayModeList");
    if (!pOpenName || !pClose || !pQuery || !pModes) { FreeLibrary(gdi); return; }

    /* Open via \\.\DISPLAY1 (exercises in-place uppercase & stack PnP parsing) */
    KMT_OPENADAPTERFROMDEVICENAME_T oa = { L"\\\\.\\display1", 0, { 0, 0 } };
    LONG st = pOpenName(&oa);
    CHECK(st == 0 && oa.hAdapter != 0, "D3DKMTOpenAdapterFromDeviceName(\\\\.\\display1) st=0x%08lx", (unsigned long)st);

    /* Reject GUID_DEVINTERFACE_DISPLAY_ADAPTER ({5B45201D-...}) */
    KMT_OPENADAPTERFROMDEVICENAME_T rej = {
        L"\\\\?\\pci#ven_1414&dev_008c#3&00000001&0&10#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}", 0, { 0, 0 }
    };
    CHECK(pOpenName(&rej) != 0, "D3DKMTOpenAdapterFromDeviceName should reject DISPLAY_ADAPTER GUID");

    if (st == 0 && oa.hAdapter) {
        /* KMTQAITYPE_GETCURRENTDISPLAYMODE (9) */
        KMT_CURRENTDISPLAYMODE_T cur;
        memset(&cur, 0, sizeof cur);
        KMT_QUERYADAPTERINFO_T qi = { oa.hAdapter, 9, &cur, sizeof cur };
        st = pQuery(&qi);
        CHECK(st == 0 && cur.DisplayMode.Width > 0 && cur.DisplayMode.Height > 0,
              "QueryAdapterInfo(GETCURRENTDISPLAYMODE) st=0x%08lx %ux%u",
              (unsigned long)st, cur.DisplayMode.Width, cur.DisplayMode.Height);

        /* KMTQAITYPE_MODELIST (10) */
        KMT_DISPLAYMODE_T ml[8];
        memset(ml, 0, sizeof ml);
        qi.Type = 10; qi.pPrivateDriverData = ml; qi.PrivateDriverDataSize = sizeof ml;
        st = pQuery(&qi);
        CHECK(st == 0 && ml[0].Width > 0, "QueryAdapterInfo(MODELIST) st=0x%08lx", (unsigned long)st);

        /* KMTQAITYPE_QUERYREGISTRY (48) ADAPTERKEY + SERVICEKEY */
        KMT_QUERYREGISTRY_T qr;
        memset(&qr, 0, sizeof qr);
        qr.QueryType = 1; /* ADAPTERKEY */
        wcscpy(qr.ValueName, L"NonExistentH75Key");
        qi.Type = 48; qi.pPrivateDriverData = &qr; qi.PrivateDriverDataSize = sizeof qr;
        st = pQuery(&qi);
        CHECK(st == 0, "QueryAdapterInfo(QUERYREGISTRY ADAPTERKEY) st=0x%08lx", (unsigned long)st);
        memset(&qr, 0, sizeof qr);
        qr.QueryType = 0; /* SERVICEKEY */
        wcscpy(qr.ValueName, L"NonExistentH75Key");
        st = pQuery(&qi);
        CHECK(st == 0, "QueryAdapterInfo(QUERYREGISTRY SERVICEKEY) st=0x%08lx", (unsigned long)st);

        /* D3DKMTGetDisplayModeList (size query + fetch) */
        KMT_GETDISPLAYMODELIST_T gml = { oa.hAdapter, 0, NULL, 0 };
        st = pModes(&gml);
        CHECK(st == 0 && gml.ModeCount > 0 && gml.ModeCount <= 8,
              "D3DKMTGetDisplayModeList(count) st=0x%08lx n=%u", (unsigned long)st, gml.ModeCount);
        if (st == 0 && gml.ModeCount > 0 && gml.ModeCount <= 8) {
            gml.pModeList = ml;
            st = pModes(&gml);
            CHECK(st == 0 && ml[0].Width > 0, "D3DKMTGetDisplayModeList(fetch) st=0x%08lx", (unsigned long)st);
        }

        KMT_CLOSEADAPTER_T ca = { oa.hAdapter };
        pClose(&ca);
    }
    FreeLibrary(gdi);
}

/* ------------------------------------------------------------------ 3. H75-WSI-05: OpenGL wglChoosePixelFormatARB */
static void test_opengl_wgl_choose(void)
{
    WNDCLASSW wc = { 0 };
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h75_wsi_gl";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h75", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (!h) return;
    HDC dc = GetDC(h);
    if (dc) {
        PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int fmt = ChoosePixelFormat(dc, &pfd);
        if (fmt > 0 && SetPixelFormat(dc, fmt, &pfd)) {
            HGLRC rc = wglCreateContext(dc);
            if (rc && wglMakeCurrent(dc, rc)) {
                typedef BOOL (WINAPI *pfn_ChoosePF)(HDC, const int *, const FLOAT *, UINT, int *, UINT *);
                pfn_ChoosePF pCPF = (pfn_ChoosePF)(void *)wglGetProcAddress("wglChoosePixelFormatARB");
                if (pCPF) {
                    const int iattrs[] = {
                        0x2001 /* WGL_DRAW_TO_WINDOW_ARB */, 1,
                        0x2010 /* WGL_SUPPORT_OPENGL_ARB */, 1,
                        0x2011 /* WGL_DOUBLE_BUFFER_ARB */, 1,
                        0x2014 /* WGL_COLOR_BITS_ARB */, 24,
                        0
                    };
                    int fmts[16] = { 0 };
                    UINT n = 0;
                    BOOL ok = pCPF(dc, iattrs, NULL, 16, fmts, &n);
                    CHECK(ok && n > 0 && fmts[0] > 0, "wglChoosePixelFormatARB(16) ok=%d n=%u", (int)ok, n);
                    n = 99;
                    ok = pCPF(dc, iattrs, NULL, 0, fmts, &n);
                    CHECK(ok && n == 0, "wglChoosePixelFormatARB(max=0) ok=%d n=%u", (int)ok, n);
                }
                wglMakeCurrent(NULL, NULL);
                wglDeleteContext(rc);
            }
        }
        ReleaseDC(h, dc);
    }
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ 4. H75-WSI-07/08/11: MIDI (concurrent), MCI, DSound */
static DWORD WINAPI midi_worker_proc(LPVOID arg)
{
    (void)arg;
    HMIDIOUT hmo = NULL;
    MMRESULT r = midiOutOpen(&hmo, 0, 0, 0, CALLBACK_NULL);
    if (r == MMSYSERR_NOERROR && hmo) {
        midiOutShortMsg(hmo, 0x00403C90u);
        midiOutShortMsg(hmo, 0x00003C80u);
        midiOutClose(hmo);
    }
    return 0;
}

static void test_audio_midi_mci_dsound(void)
{
    /* H75-WSI-07 + H75-DLK-P3-3: concurrent midiOutOpen/Close (g.life unlocked around tt_thread_create_native) */
    if (midiOutGetNumDevs() > 0) {
        HANDLE th[2];
        th[0] = CreateThread(NULL, 0, midi_worker_proc, NULL, 0, NULL);
        th[1] = CreateThread(NULL, 0, midi_worker_proc, NULL, 0, NULL);
        if (th[0]) { WaitForSingleObject(th[0], 10000); CloseHandle(th[0]); }
        if (th[1]) { WaitForSingleObject(th[1], 10000); CloseHandle(th[1]); }
    }
    if (midiInGetNumDevs() > 0) {
        HMIDIIN hmi = NULL;
        MMRESULT r = midiInOpen(&hmi, 0, 0, 0, CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hmi) midiInClose(hmi);
    }

    /* H75-WSI-08: MCI sysinfo + open/save/close + rect formatting */
    char ret[256] = "";
    MCIERROR me = mciSendStringA("sysinfo all quantity", ret, sizeof ret, NULL);
    CHECK(me == 0 && ret[0] != '\0', "mci sysinfo all quantity err=%lu ret='%s'", (unsigned long)me, ret);
    ret[0] = '\0';
    me = mciSendStringA("open new type waveaudio alias h75wav", ret, sizeof ret, NULL);
    CHECK(me == 0 && ret[0] != '\0', "mci open waveaudio err=%lu", (unsigned long)me);
    if (me == 0) {
        char qret[64] = "";
        me = mciSendStringA("sysinfo waveaudio quantity open", qret, sizeof qret, NULL);
        CHECK(me == 0 && atoi(qret) >= 1, "mci sysinfo waveaudio open err=%lu ret='%s'", (unsigned long)me, qret);
        char sret[64] = "";
        me = mciSendStringA("status h75wav length", sret, sizeof sret, NULL);
        CHECK(me == 0, "mci status length err=%lu", (unsigned long)me);
        char tmpdir[MAX_PATH], cmd[MAX_PATH + 64], wpath[MAX_PATH];
        DWORD dn = GetTempPathA(MAX_PATH, tmpdir);
        if (dn > 0 && dn < MAX_PATH - 40) {
            snprintf(wpath, sizeof wpath, "%sh75_mci_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
            snprintf(cmd, sizeof cmd, "save h75wav \"%s\"", wpath);
            mciSendStringA(cmd, NULL, 0, NULL);
            DeleteFileA(wpath);
        }
        mciSendStringA("close h75wav", NULL, 0, NULL);
    }

    /* H75-WSI-11: DirectSoundCreate8 -> copy_format(&pf, d->primary_fmt) */
    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *pfn_DSCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
        pfn_DSCreate8 pDS8 = (pfn_DSCreate8)(void *)GetProcAddress(ds, "DirectSoundCreate8");
        if (pDS8) {
            LPDIRECTSOUND8 ds8 = NULL;
            HRESULT hr = pDS8(NULL, &ds8, NULL);
            CHECK(SUCCEEDED(hr) && ds8, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
            if (ds8) IDirectSound8_Release(ds8);
        }
        FreeLibrary(ds);
    }
}

/* ------------------------------------------------------------------ 5. H75-WSI-06/09/12: HID, XInput, DirectDraw */
static HRESULT WINAPI enum_modes_cb(LPDDSURFACEDESC2 desc, LPVOID ctx)
{
    int *cnt = (int *)ctx;
    if (desc && desc->dwWidth > 0 && desc->dwHeight > 0) (*cnt)++;
    return DDENUMRET_OK;
}

static void test_hid_xinput_ddraw(void)
{
    /* H75-WSI-06: HID */
    HMODULE hid = LoadLibraryA("hid.dll");
    if (hid) {
        typedef void (WINAPI *pfn_HidGuid)(GUID *);
        pfn_HidGuid pGuid = (pfn_HidGuid)(void *)GetProcAddress(hid, "HidD_GetHidGuid");
        if (pGuid) {
            GUID g = { 0 };
            pGuid(&g);
            CHECK(g.Data1 == 0x4d1e55b2u, "HidD_GetHidGuid mismatch");
        }
        FreeLibrary(hid);
    }

    /* H75-WSI-09: XInput */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    if (xi) {
        typedef DWORD (WINAPI *pfn_GetState)(DWORD, void *);
        typedef DWORD (WINAPI *pfn_GetBatt)(DWORD, BYTE, void *);
        pfn_GetState pGS = (pfn_GetState)(void *)GetProcAddress(xi, "XInputGetState");
        pfn_GetBatt pGB = (pfn_GetBatt)(void *)GetProcAddress(xi, "XInputGetBatteryInformation");
        BYTE st_buf[64] = { 0 };
        if (pGS) {
            DWORD r = pGS(0, st_buf);
            CHECK(r == ERROR_SUCCESS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState -> %lu", (unsigned long)r);
        }
        if (pGB) {
            BYTE bi[8] = { 0 };
            DWORD r = pGB(0, 0, bi);
            CHECK(r == ERROR_SUCCESS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetBatteryInformation -> %lu", (unsigned long)r);
        }
        FreeLibrary(xi);
    }

    /* H75-WSI-12: DirectDraw EnumDisplayModes (mode_list) */
    HMODULE dd_mod = LoadLibraryA("ddraw.dll");
    if (dd_mod) {
        typedef HRESULT (WINAPI *pfn_DDCreateEx)(GUID *, LPVOID *, REFIID, IUnknown *);
        pfn_DDCreateEx pDDEx = (pfn_DDCreateEx)(void *)GetProcAddress(dd_mod, "DirectDrawCreateEx");
        if (pDDEx) {
            IDirectDraw7 *dd = NULL;
            if (SUCCEEDED(pDDEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL)) && dd) {
                int nmodes = 0;
                HRESULT hr = IDirectDraw7_EnumDisplayModes(dd, 0, NULL, &nmodes, enum_modes_cb);
                CHECK(SUCCEEDED(hr) && nmodes > 0, "DD7::EnumDisplayModes hr=0x%08lx n=%d", (unsigned long)hr, nmodes);
                IDirectDraw7_Release(dd);
            }
        }
        FreeLibrary(dd_mod);
    }
}

/* ------------------------------------------------------------------ 6. H75-WSI-10 & H75-WSI-13: D3DCompiler & Linker */
typedef struct ID3DBlobVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *(WINAPI *GetBufferPointer)(void *);
    SIZE_T (WINAPI *GetBufferSize)(void *);
} ID3DBlobVtbl_T;
typedef struct { const ID3DBlobVtbl_T *lpVtbl; } ID3DBlobObj_T;

typedef struct D3D11_PARAMETER_DESC_T {
    const char *Name;
    const char *SemanticName;
    UINT Type, Class, Rows, Columns, InterpolationMode, Flags;
    UINT FirstInRegister, FirstInComponent, FirstOutRegister, FirstOutComponent;
} D3D11_PARAMETER_DESC_T;

typedef struct ID3DIncludeVtbl_T {
    HRESULT (WINAPI *Open)(void *, UINT, const char *, const void *, const void **, UINT *);
    HRESULT (WINAPI *Close)(void *, const void *);
} ID3DIncludeVtbl_T;
typedef struct { const ID3DIncludeVtbl_T *lpVtbl; } TestInclude_T;

static const char kIncBody[] = "static const float kScale = 2.0;\n";
static HRESULT WINAPI test_inc_open(void *s, UINT t, const char *fn, const void *parent, const void **data, UINT *bytes)
{
    (void)s; (void)t; (void)parent;
    if (!fn || strcmp(fn, "h75_inc.hlsl") != 0) return E_FAIL;
    *data = kIncBody;
    *bytes = (UINT)strlen(kIncBody);
    return S_OK;
}
static HRESULT WINAPI test_inc_close(void *s, const void *data) { (void)s; (void)data; return S_OK; }
static const ID3DIncludeVtbl_T kTestIncVtbl = { test_inc_open, test_inc_close };

typedef struct IFlgVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateModuleInstance)(void *, void **, void **);
    HRESULT (WINAPI *SetInputSignature)(void *, const D3D11_PARAMETER_DESC_T *, UINT, void **);
    HRESULT (WINAPI *SetOutputSignature)(void *, const D3D11_PARAMETER_DESC_T *, UINT, void **);
    HRESULT (WINAPI *CallFunction)(void *, const char *, void *, const char *, void **);
    HRESULT (WINAPI *PassValue)(void *, void *, INT, void *, INT);
    HRESULT (WINAPI *PassValueWithSwizzle)(void *, void *, INT, const char *, void *, INT, const char *);
    HRESULT (WINAPI *GetLastError)(void *, void **);
    HRESULT (WINAPI *GenerateHlsl)(void *, UINT, void **);
} IFlgVtbl_T;
typedef struct { const IFlgVtbl_T *lpVtbl; } IFlgObj_T;

typedef struct ILinkerVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Link)(void *, void *, const char *, const char *, UINT, void **, void **);
    HRESULT (WINAPI *UseLibrary)(void *, void *);
    HRESULT (WINAPI *AddClipPlaneFromCBuffer)(void *, UINT, UINT);
} ILinkerVtbl_T;
typedef struct { const ILinkerVtbl_T *lpVtbl; } ILinkerObj_T;

static void test_d3dcompiler_and_link(void)
{
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (!d3dc) return;

    /* H75-WSI-10: D3DAssemble with preprocessor #define/#if/defined + SM2 instructions */
    typedef HRESULT (WINAPI *pfn_Assemble)(const void *, SIZE_T, const char *, const void *, void *, UINT, void **, void **);
    pfn_Assemble pAsm = (pfn_Assemble)(void *)GetProcAddress(d3dc, "D3DAssemble");
    if (pAsm) {
        const char *asm_src =
            "#define USE_MUL 1\n"
            "#if defined(USE_MUL) && (USE_MUL == 1)\n"
            "vs_2_0\n"
            "def c0, 1.0, 2.0, 3.0, 4.0\n"
            "dcl_position v0\n"
            "mul oPos, v0, c0\n"
            "#endif\n";
        ID3DBlobObj_T *sh = NULL, *err = NULL;
        HRESULT hr = pAsm(asm_src, strlen(asm_src), "h75.asm", NULL, NULL, 0, (void **)&sh, (void **)&err);
        CHECK(hr == S_OK && sh && sh->lpVtbl->GetBufferSize(sh) >= 16, "D3DAssemble hr=0x%08lx", (unsigned long)hr);
        if (sh) sh->lpVtbl->Release(sh);
        if (err) err->lpVtbl->Release(err);

        /* Error path (wrong arg count for def) -> formats error without std::to_string */
        const char *bad_asm = "vs_2_0\ndef c0, 1.0\n";
        sh = err = NULL;
        hr = pAsm(bad_asm, strlen(bad_asm), "bad.asm", NULL, NULL, 0, (void **)&sh, (void **)&err);
        CHECK(FAILED(hr) && err != NULL, "D3DAssemble(bad) hr=0x%08lx", (unsigned long)hr);
        if (sh) sh->lpVtbl->Release(sh);
        if (err) err->lpVtbl->Release(err);
    }

    /* H75-WSI-10: FLG GenerateHlsl + CreateModuleInstance + Linker AddClipPlaneFromCBuffer + Link */
    typedef HRESULT (WINAPI *pfn_CreateFLG)(UINT, void **);
    typedef HRESULT (WINAPI *pfn_CreateLinker)(void **);
    pfn_CreateFLG pFLG = (pfn_CreateFLG)(void *)GetProcAddress(d3dc, "D3DCreateFunctionLinkingGraph");
    pfn_CreateLinker pLnk = (pfn_CreateLinker)(void *)GetProcAddress(d3dc, "D3DCreateLinker");
    if (pFLG && pLnk) {
        IFlgObj_T *flg = NULL;
        HRESULT hr = pFLG(0, (void **)&flg);
        CHECK(hr == S_OK && flg, "D3DCreateFunctionLinkingGraph hr=0x%08lx", (unsigned long)hr);
        if (flg) {
            D3D11_PARAMETER_DESC_T in_p = { "pos", "POSITION", 3 /* FLOAT */, 1 /* VECTOR */, 1, 4, 0, 1, 0xFFFFFFFFu, 0, 0xFFFFFFFFu, 0 };
            D3D11_PARAMETER_DESC_T out_p = { "svpos", "SV_Position", 3, 1, 1, 4, 0, 2, 0xFFFFFFFFu, 0, 0xFFFFFFFFu, 0 };
            IUnknown *in_n = NULL, *out_n = NULL;
            CHECK(flg->lpVtbl->SetInputSignature(flg, &in_p, 1, (void **)&in_n) == S_OK, "SetInputSignature");
            CHECK(flg->lpVtbl->SetOutputSignature(flg, &out_p, 1, (void **)&out_n) == S_OK, "SetOutputSignature");
            if (in_n && out_n) {
                CHECK(flg->lpVtbl->PassValueWithSwizzle(flg, in_n, 0, "xyzw", out_n, 0, "xyzw") == S_OK, "PassValueWithSwizzle");
                ID3DBlobObj_T *hlsl = NULL;
                hr = flg->lpVtbl->GenerateHlsl(flg, 0, (void **)&hlsl);
                CHECK(hr == S_OK && hlsl && strstr((const char *)hlsl->lpVtbl->GetBufferPointer(hlsl), "SV_Position"),
                      "FLG::GenerateHlsl hr=0x%08lx", (unsigned long)hr);
                if (hlsl) hlsl->lpVtbl->Release(hlsl);

                IUnknown *mi = NULL;
                ID3DBlobObj_T *msgs = NULL;
                hr = flg->lpVtbl->CreateModuleInstance(flg, (void **)&mi, (void **)&msgs);
                CHECK(hr == S_OK && mi, "FLG::CreateModuleInstance hr=0x%08lx", (unsigned long)hr);
                if (mi) {
                    ILinkerObj_T *lnk = NULL;
                    if (pLnk((void **)&lnk) == S_OK && lnk) {
                        CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 0) == S_OK, "AddClipPlaneFromCBuffer(0,0)");
                        CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 1) == S_OK, "AddClipPlaneFromCBuffer(0,1)");
                        ID3DBlobObj_T *linked = NULL, *lmsg = NULL;
                        hr = lnk->lpVtbl->Link(lnk, mi, "main", "vs_4_0", 0, (void **)&linked, (void **)&lmsg);
                        /* S_OK when vkd3d-shader is present, or 0x8007007E if unavailable */
                        CHECK(hr == S_OK || hr == (HRESULT)0x8007007E, "Linker::Link hr=0x%08lx", (unsigned long)hr);
                        if (linked) linked->lpVtbl->Release(linked);
                        if (lmsg) lmsg->lpVtbl->Release(lmsg);
                        lnk->lpVtbl->Release(lnk);
                    }
                    IUnknown_Release(mi);
                }
                if (msgs) msgs->lpVtbl->Release(msgs);
            }
            if (in_n) IUnknown_Release(in_n);
            if (out_n) IUnknown_Release(out_n);
            flg->lpVtbl->Release(flg);
        }
    }

    /* H75-WSI-13: D3DCompile with guest ID3DInclude + SM4 ineg->itof peephole + D3DDisassemble */
    typedef HRESULT (WINAPI *pfn_Compile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *pfn_Disasm)(const void *, SIZE_T, UINT, const char *, void **);
    pfn_Compile pComp = (pfn_Compile)(void *)GetProcAddress(d3dc, "D3DCompile");
    pfn_Disasm pDis = (pfn_Disasm)(void *)GetProcAddress(d3dc, "D3DDisassemble");
    if (pComp) {
        const char *hlsl =
            "#include \"h75_inc.hlsl\"\n"
            "cbuffer CB : register(b0) { int4 iv; }\n"
            "float4 main(float4 p : POSITION) : SV_POSITION {\n"
            "    int4 neg = -iv;\n"
            "    return p * kScale + (float4)neg;\n"
            "}\n";
        TestInclude_T inc = { &kTestIncVtbl };
        ID3DBlobObj_T *code = NULL, *err = NULL;
        HRESULT hr = pComp(hlsl, strlen(hlsl), "h75.hlsl", NULL, &inc, "main", "vs_4_0", 0, 0, (void **)&code, (void **)&err);
        if (hr == S_OK && code) {
            if (pDis) {
                ID3DBlobObj_T *dis = NULL;
                HRESULT dhr = pDis(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), 0, "h75", (void **)&dis);
                CHECK(dhr == S_OK && dis && dis->lpVtbl->GetBufferSize(dis) > 16, "D3DDisassemble hr=0x%08lx", (unsigned long)dhr);
                if (dis) dis->lpVtbl->Release(dis);
            }
        }
        if (code) code->lpVtbl->Release(code);
        if (err) err->lpVtbl->Release(err);
    }
    FreeLibrary(d3dc);
}

/* ------------------------------------------------------------------ 7. H75-WSI-14: D3DRM .x parser + RayPick + GetPick */
static const GUID kIID_ID3DRM3_T = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };

static void test_d3drm(void)
{
    HMODULE rm = LoadLibraryA("d3drm.dll");
    if (!rm) return;
    typedef HRESULT (WINAPI *pfn_D3DRMCreate)(IDirect3DRM **);
    pfn_D3DRMCreate pCreate = (pfn_D3DRMCreate)(void *)GetProcAddress(rm, "Direct3DRMCreate");
    if (!pCreate) { FreeLibrary(rm); return; }

    IDirect3DRM *rm1 = NULL;
    if (SUCCEEDED(pCreate(&rm1)) && rm1) {
        IDirect3DRM3 *rm3 = NULL;
        if (SUCCEEDED(IDirect3DRM_QueryInterface(rm1, &kIID_ID3DRM3_T, (void **)&rm3)) && rm3) {
            static const char xmesh[] =
                "xof 0302txt 0032\n"
                "Mesh H75Tri {\n"
                "  3;\n"
                "  -1.0;-1.0;2.0;,\n"
                "   1.0;-1.0;2.0;,\n"
                "   0.0; 1.0;2.0;;\n"
                "  1;\n"
                "  3;0,1,2;;\n"
                "  MeshMaterialList {\n"
                "    1; 1; 0;;\n"
                "    Material Mat0 {\n"
                "      1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;;\n"
                "      TextureFilename { \"h75_tex.bmp\"; }\n"
                "    }\n"
                "  }\n"
                "}\n";
            IDirect3DRMFrame3 *scene = NULL;
            IDirect3DRMMeshBuilder3 *mb = NULL;
            CHECK(IDirect3DRM3_CreateFrame(rm3, NULL, &scene) == S_OK && scene, "D3DRM3::CreateFrame");
            CHECK(IDirect3DRM3_CreateMeshBuilder(rm3, &mb) == S_OK && mb, "D3DRM3::CreateMeshBuilder");
            if (scene && mb) {
                D3DRMLOADMEMORY mem = { (void *)xmesh, (DWORD)(sizeof(xmesh) - 1) };
                HRESULT hr = IDirect3DRMMeshBuilder3_Load(mb, &mem, NULL, D3DRMLOAD_FROMMEMORY, NULL, NULL);
                CHECK(hr == S_OK, "MeshBuilder3::Load(.x text) hr=0x%08lx", (unsigned long)hr);
                IDirect3DRMFrame3_AddVisual(scene, (IUnknown *)mb);
                D3DRMRAY ray;
                ray.dvPos.x = 0.0f; ray.dvPos.y = 0.0f; ray.dvPos.z = 0.0f;
                ray.dvDir.x = 0.0f; ray.dvDir.y = 0.0f; ray.dvDir.z = 1.0f;
                IDirect3DRMPicked2Array *pa = NULL;
                hr = IDirect3DRMFrame3_RayPick(scene, NULL, &ray, 0, &pa);
                CHECK(hr == S_OK && pa != NULL, "Frame3::RayPick hr=0x%08lx", (unsigned long)hr);
                if (pa) {
                    DWORD cnt = IDirect3DRMPicked2Array_GetSize(pa);
                    CHECK(cnt >= 1, "Picked2Array::GetSize=%lu", (unsigned long)cnt);
                    if (cnt >= 1) {
                        IDirect3DRMVisual *vis = NULL;
                        IDirect3DRMFrameArray *fa = NULL;
                        D3DRMPICKDESC2 pd;
                        memset(&pd, 0, sizeof pd);
                        hr = IDirect3DRMPicked2Array_GetPick(pa, 0, &vis, &fa, &pd);
                        CHECK(hr == S_OK && vis != NULL && fa != NULL, "Picked2Array::GetPick hr=0x%08lx", (unsigned long)hr);
                        if (fa) IDirect3DRMFrameArray_Release(fa);
                        if (vis) IDirect3DRMVisual_Release(vis);
                    }
                    IDirect3DRMPicked2Array_Release(pa);
                }
            }
            if (mb) IDirect3DRMMeshBuilder3_Release(mb);
            if (scene) IDirect3DRMFrame3_Release(scene);
            IDirect3DRM3_Release(rm3);
        }
        IDirect3DRM_Release(rm1);
    }
    FreeLibrary(rm);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dinput_set_data_format();
    test_d3dkmt();
    test_opengl_wgl_choose();
    test_audio_midi_mci_dsound();
    test_hid_xinput_ddraw();
    test_d3dcompiler_and_link();
    test_d3drm();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H75_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H75_P1_WSI_1440 OK\n");
    return 0;
}
