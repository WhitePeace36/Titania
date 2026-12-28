/*
 * Pass 2 Differential Fuzzer Suite 5 (p8r5) — 3-Stage Win11 26100 vs Titania
 * Differential Fuzzer for User32 Extended / Win32u / GDI / GDI+ / Controls (34 src/ files).
 *
 * Pools:
 *   u32_ext  (12 files): user32_dwm_band_ext, user32_ext, user32_input, user32_mag_desk_ime_ext,
 *                        user32_more, user32_pointer, user32_rawinput, user32_rim_inject_ext,
 *                        user32_shell_legacy_ext, cursoricon, ninput, ui_satellites
 *   w32u_gdi (12 files): win32u_ext, gdi_ext, gdi_font_emf_ext, gdi_misc, gdi_opm_icm_dpi,
 *                        gdi_text, gdiplus_brush, gdiplus_text, wing32, msls31, t2embed, wic_proxy
 *   ctl_ui   (10 files): dpa, combobox, dialog, msgbox, stdctrls, scrollbar, statusbar,
 *                        toolbar, updown, propsheet
 *
 * Stages:
 *   Stage 1 (seed=0): deterministic boundary & parameter sweeps (all NULL/undoc probes in SF_TRY)
 *   Stage 2 (seeds=16, steps=24): stateful multi-step lifecycles with clean teardown
 *   Stage 3A: mutated structured blobs via sf_mutate_blob (ICO/CUR, EMF/WMF, EOT, DLGTEMPLATE)
 *   Stage 3B (step=9999): <=150ms multi-threaded concurrency stress per pool
 *
 * Strictly headless-safe: NEVER opens blocking modal MessageBox/DialogBox/PropertySheet loops.
 * Compiles with 0 warnings on x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc, and MSVC.
 */

#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <objbase.h>
#include <commctrl.h>
#include <prsht.h>
#include <wchar.h>
#include <math.h>

/* ============================================================================
 * Portable constants, structs, and shared helpers
 * ============================================================================ */

static const GUID kCLSID_WICImagingFactory_ = {
    0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a }
};
static const GUID kIID_IClassFactory_ = {
    0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 }
};
static const GUID kCLSID_BogusWic_ = {
    0x77665544, 0x3322, 0x1100, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02 }
};

#ifndef ZBID_DEFAULT
#define ZBID_DEFAULT 0u
#define ZBID_DESKTOP 1u
#endif
#ifndef FEEDBACK_TOUCH_CONTACTVISUALIZATION
#define FEEDBACK_TOUCH_CONTACTVISUALIZATION 1u
#endif
#ifndef PT_POINTER
#define PT_POINTER 1u
#define PT_TOUCH   2u
#define PT_PEN     3u
#define PT_MOUSE   4u
#endif
#ifndef SHTDN_REASON_MAJOR_APPLICATION
#define SHTDN_REASON_MAJOR_APPLICATION 0x00040000u
#endif

typedef struct P8UnicodeStr {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} P8UnicodeStr;

typedef struct P8MagColorEffect {
    float transform[5][5];
} P8MagColorEffect;

typedef struct P8InterCfg {
    UINT32 interactionId;
    UINT32 enable;
} P8InterCfg;

typedef struct P8PointUV {
    LONG u;
    LONG v;
} P8PointUV;

typedef float GpReal;
typedef int   GpStatus;
typedef DWORD GpARGB;
typedef struct { GpReal X, Y; } GpPointF;
typedef struct { GpReal X, Y, Width, Height; } GpRectF;
typedef struct { INT First, Length; } GpCharRange;
typedef struct {
    UINT32 GdiplusVersion;
    void  *DebugEventCallback;
    BOOL   SuppressBackgroundThread;
    BOOL   SuppressExternalCodecs;
} GpStartupIn;

typedef struct P8IUnknown P8IUnknown;
typedef struct P8IUnknownVtbl {
    HRESULT (WINAPI *QueryInterface)(P8IUnknown *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(P8IUnknown *);
    ULONG   (WINAPI *Release)(P8IUnknown *);
} P8IUnknownVtbl;
struct P8IUnknown { const P8IUnknownVtbl *lpVtbl; };

static LRESULT CALLBACK p8r5_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_APP + 55) return (LRESULT)(wp ^ 0x55AAu);
    return DefWindowProcW(h, m, wp, lp);
}

static INT_PTR CALLBACK p8r5_dlgproc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp) {
    (void)hdlg; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static const WCHAR *kWndClass = L"TitP8R5FuzzCls";

static void register_fuzz_class(void) {
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = p8r5_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = kWndClass;
    RegisterClassW(&wc);
}

static HWND make_hidden_wnd(void) {
    return CreateWindowExW(0, kWndClass, L"p8r5", WS_OVERLAPPEDWINDOW,
                           0, 0, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static HBITMAP make_dib_4x4(HDC hdc, void **out_bits) {
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 4;
    bmi.bmiHeader.biHeight = -4;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_bits) *out_bits = bits;
    return hb;
}

/* ============================================================================
 * POOL 1: u32_ext (12 target files)
 * ============================================================================ */

typedef struct U32ExtApi {
    /* user32_dwm_band_ext */
    HWND (WINAPI *CreateWindowInBand)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                                      HWND, HMENU, HINSTANCE, void *, DWORD);
    BOOL (WINAPI *GetWindowBand)(HWND, DWORD *);
    BOOL (WINAPI *IsTopLevelWindow)(HWND);
    HWND (WINAPI *GetTopLevelWindow)(HWND);
    BOOL (WINAPI *IsInDesktopWindowBand)(HWND);
    BOOL (WINAPI *IsWindowInDestroy)(HWND);
    int  (WINAPI *GetWindowRgnEx)(HWND, HRGN, UINT);
    /* user32_mag_desk_ime_ext */
    BOOL (WINAPI *GetMagnificationDesktopColorEffect)(P8MagColorEffect *);
    BOOL (WINAPI *GetMagnificationDesktopSamplingMode)(DWORD *);
    BOOL (WINAPI *GetDesktopID)(HDESK, ULONG_PTR *);
    BOOL (WINAPI *CheckWindowThreadDesktop)(HWND, DWORD);
    BOOL (WINAPI *ReasonCodeNeedsBugID)(DWORD);
    BOOL (WINAPI *ReasonCodeNeedsComment)(DWORD);
    BOOL (WINAPI *GetReasonTitleFromReasonCode)(DWORD, LPWSTR, DWORD);
    /* user32_pointer */
    BOOL (WINAPI *SetWindowFeedbackSetting)(HWND, UINT32, DWORD, UINT32, const void *);
    BOOL (WINAPI *GetWindowFeedbackSetting)(HWND, UINT32, DWORD, UINT32 *, void *);
    BOOL (WINAPI *IsMouseInPointerEnabled)(void);
    BOOL (WINAPI *GetPointerType)(UINT32, UINT32 *);
    BOOL (WINAPI *GetPointerInfo)(UINT32, void *);
    BOOL (WINAPI *GetPointerTouchInfo)(UINT32, void *);
    BOOL (WINAPI *GetPointerPenInfo)(UINT32, void *);
    BOOL (WINAPI *RegisterPointerInputTarget)(HWND, DWORD);
    BOOL (WINAPI *UnregisterPointerInputTarget)(HWND, DWORD);
    /* user32_rim_inject_ext */
    LONG (WINAPI *RIMAreSiblingDevices)(HANDLE, HANDLE, BOOL *);
    LONG (WINAPI *RIMGetDevicePreparsedData)(HANDLE, HANDLE, void *, DWORD *);
    LONG (WINAPI *RIMGetDeviceProperties)(HANDLE, HANDLE, void *);
    LONG (WINAPI *RIMQueryDevicePath)(HANDLE, P8UnicodeStr *);
    LONG (WINAPI *RIMUnregisterForInput)(HANDLE);
    BOOL (WINAPI *RemoveInjectionDevice)(HANDLE);
    BOOL (WINAPI *GetInputLocaleInfo)(HKL, LPWSTR);
    /* user32_shell_legacy_ext */
    HWND (WINAPI *GhostWindowFromHungWindow)(HWND);
    HWND (WINAPI *HungWindowFromGhostWindow)(HWND);
    BOOL (WINAPI *CheckProcessForClipboardAccess)(DWORD, BOOL *);
    /* ninput.dll */
    HMODULE hNinput;
    HRESULT (WINAPI *CreateInteractionContext)(HANDLE *);
    HRESULT (WINAPI *DestroyInteractionContext)(HANDLE);
    HRESULT (WINAPI *SetPropertyInteractionContext)(HANDLE, UINT32, UINT32);
    HRESULT (WINAPI *GetPropertyInteractionContext)(HANDLE, UINT32, UINT32 *);
    HRESULT (WINAPI *SetInteractionConfigurationInteractionContext)(HANDLE, UINT32, const P8InterCfg *);
    HRESULT (WINAPI *GetInteractionConfigurationInteractionContext)(HANDLE, UINT32, P8InterCfg *);
    HRESULT (WINAPI *ResetInteractionContext)(HANDLE);
    HRESULT (WINAPI *StopInteractionContext)(HANDLE);
    /* ui_satellites: dciman32, compstui, magnification */
    HMODULE hDci;
    HDC    (WINAPI *DCIOpenProvider)(void);
    void   (WINAPI *DCICloseProvider)(HDC);
    HANDLE (WINAPI *WinWatchOpen)(HWND);
    void   (WINAPI *WinWatchClose)(HANDLE);
    BOOL   (WINAPI *WinWatchDidStatusChange)(HANDLE);
    HMODULE hCpsui;
    ULONG_PTR (WINAPI *GetCPSUIUserData)(HWND);
    BOOL      (WINAPI *SetCPSUIUserData)(HWND, ULONG_PTR);
    HMODULE hMag;
    BOOL (WINAPI *MagInitialize)(void);
    BOOL (WINAPI *MagUninitialize)(void);
    BOOL (WINAPI *MagGetColorEffect)(HWND, P8MagColorEffect *);
} U32ExtApi;

static U32ExtApi g_u32;

static void u32_api_init(void) {
    memset(&g_u32, 0, sizeof(g_u32));
    HMODULE hu = GetModuleHandleA("user32.dll");
    if (hu) {
#define USYM(f) g_u32.f = (void *)GetProcAddress(hu, #f)
        USYM(CreateWindowInBand);
        USYM(GetWindowBand);
        USYM(IsTopLevelWindow);
        USYM(GetTopLevelWindow);
        USYM(IsInDesktopWindowBand);
        USYM(IsWindowInDestroy);
        USYM(GetWindowRgnEx);
        USYM(GetMagnificationDesktopColorEffect);
        USYM(GetMagnificationDesktopSamplingMode);
        USYM(GetDesktopID);
        USYM(CheckWindowThreadDesktop);
        USYM(ReasonCodeNeedsBugID);
        USYM(ReasonCodeNeedsComment);
        USYM(GetReasonTitleFromReasonCode);
        USYM(SetWindowFeedbackSetting);
        USYM(GetWindowFeedbackSetting);
        USYM(IsMouseInPointerEnabled);
        USYM(GetPointerType);
        USYM(GetPointerInfo);
        USYM(GetPointerTouchInfo);
        USYM(GetPointerPenInfo);
        USYM(RegisterPointerInputTarget);
        USYM(UnregisterPointerInputTarget);
        USYM(RIMAreSiblingDevices);
        USYM(RIMGetDevicePreparsedData);
        USYM(RIMGetDeviceProperties);
        USYM(RIMQueryDevicePath);
        USYM(RIMUnregisterForInput);
        USYM(RemoveInjectionDevice);
        USYM(GetInputLocaleInfo);
        USYM(GhostWindowFromHungWindow);
        USYM(HungWindowFromGhostWindow);
        USYM(CheckProcessForClipboardAccess);
#undef USYM
    }
    g_u32.hNinput = LoadLibraryA("ninput.dll");
    if (g_u32.hNinput) {
#define NSYM(f) g_u32.f = (void *)GetProcAddress(g_u32.hNinput, #f)
        NSYM(CreateInteractionContext);
        NSYM(DestroyInteractionContext);
        NSYM(SetPropertyInteractionContext);
        NSYM(GetPropertyInteractionContext);
        NSYM(SetInteractionConfigurationInteractionContext);
        NSYM(GetInteractionConfigurationInteractionContext);
        NSYM(ResetInteractionContext);
        NSYM(StopInteractionContext);
#undef NSYM
    }
    g_u32.hDci = LoadLibraryA("dciman32.dll");
    if (g_u32.hDci) {
        g_u32.DCIOpenProvider         = (void *)GetProcAddress(g_u32.hDci, "DCIOpenProvider");
        g_u32.DCICloseProvider        = (void *)GetProcAddress(g_u32.hDci, "DCICloseProvider");
        g_u32.WinWatchOpen            = (void *)GetProcAddress(g_u32.hDci, "WinWatchOpen");
        g_u32.WinWatchClose           = (void *)GetProcAddress(g_u32.hDci, "WinWatchClose");
        g_u32.WinWatchDidStatusChange = (void *)GetProcAddress(g_u32.hDci, "WinWatchDidStatusChange");
    }
    g_u32.hCpsui = LoadLibraryA("compstui.dll");
    if (g_u32.hCpsui) {
        g_u32.GetCPSUIUserData = (void *)GetProcAddress(g_u32.hCpsui, "GetCPSUIUserData");
        g_u32.SetCPSUIUserData = (void *)GetProcAddress(g_u32.hCpsui, "SetCPSUIUserData");
    }
    g_u32.hMag = LoadLibraryA("magnification.dll");
    if (g_u32.hMag) {
        g_u32.MagInitialize     = (void *)GetProcAddress(g_u32.hMag, "MagInitialize");
        g_u32.MagUninitialize   = (void *)GetProcAddress(g_u32.hMag, "MagUninitialize");
        g_u32.MagGetColorEffect = (void *)GetProcAddress(g_u32.hMag, "MagGetColorEffect");
    }
}

static void u32_api_fini(void) {
    if (g_u32.hMag)    FreeLibrary(g_u32.hMag);
    if (g_u32.hCpsui)  FreeLibrary(g_u32.hCpsui);
    if (g_u32.hDci)    FreeLibrary(g_u32.hDci);
    if (g_u32.hNinput) FreeLibrary(g_u32.hNinput);
    memset(&g_u32, 0, sizeof(g_u32));
}

static HICON make_test_icon(void) {
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hColor = make_dib_4x4(hdc, NULL);
    HBITMAP hMask = CreateBitmap(4, 4, 1, 1, NULL);
    ICONINFO ii;
    memset(&ii, 0, sizeof(ii));
    ii.fIcon = TRUE;
    ii.hbmColor = hColor;
    ii.hbmMask = hMask;
    HICON hi = (hColor && hMask) ? CreateIconIndirect(&ii) : NULL;
    if (hColor) DeleteObject(hColor);
    if (hMask) DeleteObject(hMask);
    if (hdc) DeleteDC(hdc);
    return hi;
}

static void u32_ext_stage1(sf_config_t *cfg) {
    const char *P = "u32_ext";
    uint32_t st = 0;
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND hw = make_hidden_wnd();
    HWND ch = hw ? CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 20, 20, hw, (HMENU)1, hi, NULL) : NULL;

    /* 1. user32_dwm_band_ext */
    if (g_u32.CreateWindowInBand && g_u32.GetWindowBand) {
        DWORD band = 0xAA, exc = 0;
        volatile HWND hb = NULL;
        sf_gle_arm();
        SF_TRY {
            hb = g_u32.CreateWindowInBand(0, kWndClass, L"b0", WS_OVERLAPPED,
                                          0, 0, 40, 40, NULL, NULL, hi, NULL, ZBID_DESKTOP);
        } SF_CATCH(exc) { hb = NULL; } SF_TRY_END;
        DWORD g1 = sf_gle_read();
        BOOL gb = (hb != NULL) ? g_u32.GetWindowBand(hb, &band) : FALSE;
        sf_log_step(cfg, P, 0, st++, "band_create_desk", hb != NULL, g1,
                    "gb=%d,b=%lu,seh=%lx", gb, (unsigned long)band, (unsigned long)exc);
        if (hb) DestroyWindow(hb);

        exc = 0; hb = NULL;
        sf_gle_arm();
        SF_TRY {
            hb = g_u32.CreateWindowInBand(0, kWndClass, L"b99", WS_OVERLAPPED,
                                          0, 0, 40, 40, NULL, NULL, hi, NULL, 99u);
        } SF_CATCH(exc) { hb = NULL; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "band_create_bad", hb != NULL, sf_gle_read(), "seh=%lx", (unsigned long)exc);
        if (hb) DestroyWindow(hb);

        exc = 0; band = 0;
        volatile BOOL rnull = FALSE;
        sf_gle_arm();
        SF_TRY { rnull = g_u32.GetWindowBand(NULL, &band); } SF_CATCH(exc) { rnull = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "band_get_null", rnull, sf_gle_read(), "seh=%lx", (unsigned long)exc);
    } else {
        sf_log_step(cfg, P, 0, st++, "band_create_desk", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "band_create_bad", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "band_get_null", 0, 0, "skip=1");
    }

    if (g_u32.IsTopLevelWindow && g_u32.GetTopLevelWindow && g_u32.IsInDesktopWindowBand && g_u32.IsWindowInDestroy) {
        BOOL t1 = g_u32.IsTopLevelWindow(hw);
        BOOL t2 = g_u32.IsTopLevelWindow(ch);
        BOOL t3 = g_u32.IsTopLevelWindow(NULL);
        HWND top = g_u32.GetTopLevelWindow(ch);
        BOOL idb = g_u32.IsInDesktopWindowBand(hw);
        BOOL ides = g_u32.IsWindowInDestroy(hw);
        sf_log_step(cfg, P, 0, st++, "band_toplevel", t1, 0,
                    "ch=%d,n=%d,same=%d,idb=%d,des=%d", t2, t3, top == hw, idb, ides);
    } else {
        sf_log_step(cfg, P, 0, st++, "band_toplevel", 0, 0, "skip=1");
    }

    if (g_u32.GetWindowRgnEx) {
        HRGN rgn = CreateRectRgn(0, 0, 10, 10);
        sf_gle_arm();
        int r1 = g_u32.GetWindowRgnEx(hw, rgn, 0);
        sf_log_step(cfg, P, 0, st++, "wnd_rgn_ex", r1, sf_gle_read(), "");
        if (rgn) DeleteObject(rgn);
    } else {
        sf_log_step(cfg, P, 0, st++, "wnd_rgn_ex", 0, 0, "skip=1");
    }

    /* 2. user32_ext: Accelerators + LoadString + LockWindowUpdate(NULL) */
    {
        ACCEL ac[2] = {
            { FVIRTKEY | FCONTROL, 'A', 101 },
            { FVIRTKEY | FALT,     'B', 102 }
        };
        sf_gle_arm();
        HACCEL ha = CreateAcceleratorTableW(ac, 2);
        ACCEL out[2];
        memset(out, 0, sizeof(out));
        int cnt = ha ? CopyAcceleratorTableW(ha, out, 2) : -1;
        BOOL dest = ha ? DestroyAcceleratorTable(ha) : FALSE;
        sf_log_step(cfg, P, 0, st++, "accel_roundtrip", cnt, sf_gle_read(),
                    "dest=%d,a0=%u:%u:%u,a1=%u:%u:%u", dest,
                    (unsigned)out[0].fVirt, (unsigned)out[0].key, (unsigned)out[0].cmd,
                    (unsigned)out[1].fVirt, (unsigned)out[1].key, (unsigned)out[1].cmd);

        sf_gle_arm();
        HACCEL hbad = CreateAcceleratorTableW(NULL, 0);
        sf_log_step(cfg, P, 0, st++, "accel_null_zero", hbad != NULL, sf_gle_read(), "");

        WCHAR sbuf[16] = { 0 };
        sf_gle_arm();
        int ls = LoadStringW(hi, 65001u, sbuf, 16);
        sf_log_step(cfg, P, 0, st++, "loadstr_miss", ls, sf_gle_read(), "");

        sf_gle_arm();
        BOOL lwu = LockWindowUpdate(NULL);
        sf_log_step(cfg, P, 0, st++, "lock_wnd_null", lwu, sf_gle_read(), "");
    }

    /* 3. user32_input: MapVirtualKey / VkKeyScan / CopyImage */
    {
        UINT sc = MapVirtualKeyW('A', MAPVK_VK_TO_VSC);
        UINT vk = MapVirtualKeyW(sc, MAPVK_VSC_TO_VK);
        UINT chv = MapVirtualKeyA('Z', MAPVK_VK_TO_CHAR);
        SHORT vks = VkKeyScanW(L'a');
        sf_log_step(cfg, P, 0, st++, "input_mapvk", (int64_t)vk, 0,
                    "sc=%u,ch=%u,vks=%d", sc, chv, (int)vks);

        BYTE ks[256];
        memset(ks, 0, sizeof(ks));
        sf_gle_arm();
        BOOL gks = GetKeyboardState(ks);
        sf_log_step(cfg, P, 0, st++, "input_kbdstate", gks, sf_gle_read(), "");

        HICON ic = make_test_icon();
        sf_gle_arm();
        HANDLE ci = ic ? CopyImage(ic, IMAGE_ICON, 4, 4, 0) : NULL;
        sf_log_step(cfg, P, 0, st++, "input_copyimg", ci != NULL, sf_gle_read(), "");
        if (ci) DestroyIcon((HICON)ci);
        if (ic) DestroyIcon(ic);
    }

    /* 4. user32_more: SetLastErrorEx, ShutdownBlockReason*, OpenDesktopA bad, EnumDesktopWindows NULL */
    {
        SetLastErrorEx(0x1234u, 0);
        DWORD gle = GetLastError();
        sf_log_step(cfg, P, 0, st++, "more_setlasterrex", (int64_t)gle, 0, "");

        sf_gle_arm();
        BOOL c1 = ShutdownBlockReasonCreate(hw, L"p8r5 busy");
        DWORD cch = 32;
        WCHAR rbuf[32] = { 0 };
        BOOL q1 = ShutdownBlockReasonQuery(hw, rbuf, &cch);
        BOOL d1 = ShutdownBlockReasonDestroy(hw);
        sf_log_step(cfg, P, 0, st++, "more_shutdown_reason", c1 && q1 && d1, sf_gle_read(),
                    "cch=%lu,h=%016llx", (unsigned long)cch, (unsigned long long)sf_hash_bytes(rbuf, cch * sizeof(WCHAR)));

        sf_gle_arm();
        HDESK hd = OpenDesktopA("NoSuchDesktop_P8R5_1440", 0, FALSE, DESKTOP_READOBJECTS);
        sf_log_step(cfg, P, 0, st++, "more_opendesk_bad", hd != NULL, sf_gle_read(), "");
        if (hd) CloseDesktop(hd);

        sf_gle_arm();
        BOOL ed = EnumDesktopWindows((HDESK)(uintptr_t)0xDEADBEEFu, NULL, 0);
        sf_log_step(cfg, P, 0, st++, "more_enumdesk_bad", ed, sf_gle_read(), "");
    }

    /* 5. user32_pointer */
    if (g_u32.SetWindowFeedbackSetting && g_u32.GetWindowFeedbackSetting) {
        BOOL val = FALSE;
        sf_gle_arm();
        BOOL s1 = g_u32.SetWindowFeedbackSetting(hw, FEEDBACK_TOUCH_CONTACTVISUALIZATION, 0, sizeof(val), &val);
        BOOL got = TRUE;
        UINT32 sz = sizeof(got);
        BOOL g1 = g_u32.GetWindowFeedbackSetting(hw, FEEDBACK_TOUCH_CONTACTVISUALIZATION, 0, &sz, &got);
        BOOL sbad = g_u32.SetWindowFeedbackSetting(NULL, FEEDBACK_TOUCH_CONTACTVISUALIZATION, 0, sizeof(val), &val);
        sf_log_step(cfg, P, 0, st++, "ptr_feedback", s1 && g1, sf_gle_read(),
                    "got=%d,sz=%u,sbad=%d", got, sz, sbad);
    } else {
        sf_log_step(cfg, P, 0, st++, "ptr_feedback", 0, 0, "skip=1");
    }

    if (g_u32.GetPointerType && g_u32.GetPointerInfo && g_u32.GetPointerTouchInfo && g_u32.GetPointerPenInfo) {
        UINT32 pt = 0;
        sf_gle_arm();
        BOOL r0 = g_u32.GetPointerType(0, &pt);
        DWORD g0 = sf_gle_read();
        BYTE pbuf[256];
        memset(pbuf, 0, sizeof(pbuf));
        sf_gle_arm();
        BOOL r1 = g_u32.GetPointerInfo(99999u, pbuf);
        DWORD g1 = sf_gle_read();
        BOOL r2 = g_u32.GetPointerTouchInfo(99999u, pbuf);
        BOOL r3 = g_u32.GetPointerPenInfo(99999u, pbuf);
        BOOL mip = g_u32.IsMouseInPointerEnabled ? g_u32.IsMouseInPointerEnabled() : FALSE;
        sf_log_step(cfg, P, 0, st++, "ptr_queries", r0, g0,
                    "r1=%d,g1=%lu,r2=%d,r3=%d,mip=%d", r1, (unsigned long)g1, r2, r3, mip);
    } else {
        sf_log_step(cfg, P, 0, st++, "ptr_queries", 0, 0, "skip=1");
    }

    if (g_u32.RegisterPointerInputTarget && g_u32.UnregisterPointerInputTarget) {
        sf_gle_arm();
        BOOL rn = g_u32.RegisterPointerInputTarget(NULL, PT_TOUCH);
        DWORD gn = sf_gle_read();
        BOOL un = g_u32.UnregisterPointerInputTarget(NULL, PT_TOUCH);
        sf_log_step(cfg, P, 0, st++, "ptr_target_null", rn, gn, "un=%d", un);
    } else {
        sf_log_step(cfg, P, 0, st++, "ptr_target_null", 0, 0, "skip=1");
    }

    /* 6. user32_rawinput */
    {
        UINT sz = 0;
        sf_gle_arm();
        UINT r1 = GetRawInputData(NULL, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER));
        sf_log_step(cfg, P, 0, st++, "raw_data_null", (int64_t)(int)r1, sf_gle_read(), "");

        sf_gle_arm();
        UINT r2 = GetRawInputDeviceInfoW(NULL, RIDI_DEVICENAME, NULL, &sz);
        sf_log_step(cfg, P, 0, st++, "raw_devinfo_null", (int64_t)(int)r2, sf_gle_read(), "");

        TRACKMOUSEEVENT tme;
        memset(&tme, 0, sizeof(tme));
        sf_gle_arm();
        BOOL tm0 = TrackMouseEvent(&tme);
        DWORD gtm0 = sf_gle_read();
        tme.cbSize = sizeof(tme);
        tme.dwFlags = TME_QUERY;
        tme.hwndTrack = hw;
        sf_gle_arm();
        BOOL tm1 = TrackMouseEvent(&tme);
        sf_log_step(cfg, P, 0, st++, "raw_tme", tm0, gtm0, "q=%d", tm1);
    }

    /* 7. user32_rim_inject_ext (all wrapped in SF_TRY for Win11 safety) */
    if (g_u32.RIMAreSiblingDevices && g_u32.RIMGetDevicePreparsedData &&
        g_u32.RIMGetDeviceProperties && g_u32.RIMQueryDevicePath &&
        g_u32.RIMUnregisterForInput && g_u32.RemoveInjectionDevice && g_u32.GetInputLocaleInfo) {
        DWORD exc = 0;
        volatile LONG r_sib = 0, r_pp = 0, r_pr = 0, r_qp = 0, r_un = 0;
        BOOL sib = FALSE;
        DWORD cb = 0;
        BYTE prop[64];
        memset(prop, 0, sizeof(prop));
        WCHAR pathbuf[64] = { 0 };
        P8UnicodeStr us = { 0, sizeof(pathbuf), pathbuf };

        SF_TRY { r_sib = g_u32.RIMAreSiblingDevices(NULL, NULL, &sib); } SF_CATCH(exc) { r_sib = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_sibling_null", r_sib < 0 ? -1 : (r_sib > 0 ? 1 : 0), 0, "seh=%lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { r_pp = g_u32.RIMGetDevicePreparsedData(NULL, NULL, NULL, &cb); } SF_CATCH(exc) { r_pp = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_preparsed_null", r_pp < 0 ? -1 : (r_pp > 0 ? 1 : 0), 0, "seh=%lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { r_pr = g_u32.RIMGetDeviceProperties(NULL, NULL, prop); } SF_CATCH(exc) { r_pr = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_props_null", r_pr < 0 ? -1 : (r_pr > 0 ? 1 : 0), 0, "seh=%lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { r_qp = g_u32.RIMQueryDevicePath(NULL, &us); } SF_CATCH(exc) { r_qp = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_path_null", r_qp < 0 ? -1 : (r_qp > 0 ? 1 : 0), 0, "seh=%lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { r_un = g_u32.RIMUnregisterForInput(NULL); } SF_CATCH(exc) { r_un = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_unreg_null", r_un < 0 ? -1 : (r_un > 0 ? 1 : 0), 0, "seh=%lx", (unsigned long)exc);

        exc = 0;
        volatile BOOL r_rem = FALSE, r_loc = FALSE;
        WCHAR loc[64] = { 0 };
        sf_gle_arm();
        SF_TRY { r_rem = g_u32.RemoveInjectionDevice(NULL); } SF_CATCH(exc) { r_rem = -1; } SF_TRY_END;
        DWORD g_rem = sf_gle_read();
        DWORD exc2 = 0;
        SF_TRY { r_loc = g_u32.GetInputLocaleInfo(NULL, loc); } SF_CATCH(exc2) { r_loc = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "rim_inject_misc", r_rem, g_rem,
                    "loc=%d,s1=%lx,s2=%lx", r_loc, (unsigned long)exc, (unsigned long)exc2);
    } else {
        for (int k = 0; k < 6; k++)
            sf_log_step(cfg, P, 0, st++, "rim_skip", 0, 0, "skip=1,k=%d", k);
    }

    /* 8. user32_mag_desk_ime_ext */
    if (g_u32.GetMagnificationDesktopColorEffect && g_u32.GetMagnificationDesktopSamplingMode &&
        g_u32.GetDesktopID && g_u32.CheckWindowThreadDesktop &&
        g_u32.ReasonCodeNeedsBugID && g_u32.ReasonCodeNeedsComment && g_u32.GetReasonTitleFromReasonCode) {
        DWORD exc = 0;
        volatile BOOL m1 = FALSE, m2 = FALSE;
        P8MagColorEffect mce;
        memset(&mce, 0, sizeof(mce));
        SF_TRY { m1 = g_u32.GetMagnificationDesktopColorEffect(NULL); } SF_CATCH(exc) { m1 = -1; } SF_TRY_END;
        DWORD sm = 0, exc2 = 0;
        SF_TRY { m2 = g_u32.GetMagnificationDesktopSamplingMode(&sm); } SF_CATCH(exc2) { m2 = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "mag_desk_queries", m1, 0,
                    "m2=%d,s1=%lx,s2=%lx", m2, (unsigned long)exc, (unsigned long)exc2);

        ULONG_PTR did = 0;
        DWORD exc_d0 = 0, exc_d1 = 0, exc_cw = 0;
        volatile BOOL d0 = FALSE, d1 = FALSE, cw0 = FALSE, cw1 = FALSE, cw2 = FALSE;
        SF_TRY { d0 = g_u32.GetDesktopID(NULL, &did); } SF_CATCH(exc_d0) { d0 = -1; } SF_TRY_END;
        SF_TRY { d1 = g_u32.GetDesktopID(GetThreadDesktop(GetCurrentThreadId()), &did); } SF_CATCH(exc_d1) { d1 = -1; } SF_TRY_END;
        SF_TRY {
            cw0 = g_u32.CheckWindowThreadDesktop(NULL, 0);
            cw1 = g_u32.CheckWindowThreadDesktop(hw, GetCurrentThreadId());
            cw2 = g_u32.CheckWindowThreadDesktop(hw, 0x7FFFFFFEu);
        } SF_CATCH(exc_cw) { cw0 = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "desk_id_check", d0, 0,
                    "d1=%d,cw=%d/%d/%d,s=%lx/%lx/%lx", d1, cw0, cw1, cw2,
                    (unsigned long)exc_d0, (unsigned long)exc_d1, (unsigned long)exc_cw);

        BOOL nb = g_u32.ReasonCodeNeedsBugID(SHTDN_REASON_MAJOR_APPLICATION);
        BOOL nc = g_u32.ReasonCodeNeedsComment(SHTDN_REASON_MAJOR_APPLICATION);
        WCHAR title[64] = { 0 };
        BOOL rt = g_u32.GetReasonTitleFromReasonCode(SHTDN_REASON_MAJOR_APPLICATION, title, 64);
        sf_log_step(cfg, P, 0, st++, "reason_code", nb, 0, "nc=%d,rt=%d,has=%d", nc, rt, title[0] != 0);
    } else {
        sf_log_step(cfg, P, 0, st++, "mag_desk_queries", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "desk_id_check", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "reason_code", 0, 0, "skip=1");
    }

    /* 9. user32_shell_legacy_ext */
    if (g_u32.GhostWindowFromHungWindow && g_u32.HungWindowFromGhostWindow && g_u32.CheckProcessForClipboardAccess) {
        HWND gh0 = g_u32.GhostWindowFromHungWindow(NULL);
        HWND gh1 = g_u32.GhostWindowFromHungWindow(hw);
        HWND hu0 = g_u32.HungWindowFromGhostWindow(NULL);
        HWND hu1 = g_u32.HungWindowFromGhostWindow(hw);
        BOOL allow = FALSE;
        DWORD exc1 = 0, exc2 = 0;
        volatile BOOL cpa0 = FALSE, cpa1 = FALSE;
        SF_TRY { cpa0 = g_u32.CheckProcessForClipboardAccess(0, &allow); } SF_CATCH(exc1) { cpa0 = -1; } SF_TRY_END;
        SF_TRY { cpa1 = g_u32.CheckProcessForClipboardAccess(GetCurrentProcessId(), &allow); } SF_CATCH(exc2) { cpa1 = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "shell_leg_ghost", gh0 != NULL, 0,
                    "gh1=%d,hu0=%d,hu1=%d,cpa=%d/%d,al=%d,s=%lx/%lx",
                    gh1 != NULL, hu0 != NULL, hu1 != NULL, cpa0, cpa1, allow,
                    (unsigned long)exc1, (unsigned long)exc2);
    } else {
        sf_log_step(cfg, P, 0, st++, "shell_leg_ghost", 0, 0, "skip=1");
    }

    /* 10. cursoricon */
    {
        sf_gle_arm();
        HICON bad = CreateIconFromResourceEx(NULL, 0, TRUE, 0x00030000, 16, 16, 0);
        sf_log_step(cfg, P, 0, st++, "icon_from_res_null", bad != NULL, sf_gle_read(), "");

        HICON ic = make_test_icon();
        ICONINFO ii;
        memset(&ii, 0, sizeof(ii));
        sf_gle_arm();
        BOOL gi = ic ? GetIconInfo(ic, &ii) : FALSE;
        sf_log_step(cfg, P, 0, st++, "icon_info", gi, sf_gle_read(),
                    "fi=%d,hx=%lu,hy=%lu,hm=%d,hc=%d", ii.fIcon, (unsigned long)ii.xHotspot,
                    (unsigned long)ii.yHotspot, ii.hbmMask != NULL, ii.hbmColor != NULL);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ic) DestroyIcon(ic);
    }

    /* 11. ninput */
    if (g_u32.CreateInteractionContext && g_u32.DestroyInteractionContext &&
        g_u32.SetPropertyInteractionContext && g_u32.GetPropertyInteractionContext) {
        DWORD exc0 = 0, exc5 = 0;
        volatile HRESULT hr0 = E_FAIL, hr5 = E_FAIL;
        SF_TRY { hr0 = g_u32.CreateInteractionContext(NULL); } SF_CATCH(exc0) { hr0 = E_FAIL; } SF_TRY_END;
        HANDLE ctx = NULL;
        HRESULT hr1 = g_u32.CreateInteractionContext(&ctx);
        UINT32 pv = 0;
        HRESULT hr2 = ctx ? g_u32.SetPropertyInteractionContext(ctx, 1u, 1u) : E_FAIL;
        HRESULT hr3 = ctx ? g_u32.GetPropertyInteractionContext(ctx, 1u, &pv) : E_FAIL;
        HRESULT hr4 = ctx ? g_u32.DestroyInteractionContext(ctx) : E_FAIL;
        SF_TRY { hr5 = g_u32.DestroyInteractionContext(NULL); } SF_CATCH(exc5) { hr5 = E_FAIL; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "ninput_basic", (int64_t)hr1, 0,
                    "null=%lx,sp=%lx,gp=%lx,v=%u,d=%lx,dn=%lx,s=%lx/%lx",
                    (unsigned long)hr0, (unsigned long)hr2, (unsigned long)hr3, pv,
                    (unsigned long)hr4, (unsigned long)hr5, (unsigned long)exc0, (unsigned long)exc5);
    } else {
        sf_log_step(cfg, P, 0, st++, "ninput_basic", 0, 0, "skip=1");
    }

    /* 12. ui_satellites (dciman32, compstui, magnification) */
    if (g_u32.WinWatchOpen && g_u32.WinWatchClose && g_u32.WinWatchDidStatusChange) {
        HANDLE ww = g_u32.WinWatchOpen(hw);
        BOOL chg = ww ? g_u32.WinWatchDidStatusChange(ww) : FALSE;
        if (ww) g_u32.WinWatchClose(ww);
        HDC dci = g_u32.DCIOpenProvider ? g_u32.DCIOpenProvider() : NULL;
        if (dci && g_u32.DCICloseProvider) g_u32.DCICloseProvider(dci);
        sf_log_step(cfg, P, 0, st++, "sat_dciman", ww != NULL, 0, "chg=%d,dci=%d", chg, dci != NULL);
    } else {
        sf_log_step(cfg, P, 0, st++, "sat_dciman", 0, 0, "skip=1");
    }

    if (g_u32.SetCPSUIUserData && g_u32.GetCPSUIUserData) {
        BOOL s = g_u32.SetCPSUIUserData(hw, 0x13579Bu);
        ULONG_PTR g = g_u32.GetCPSUIUserData(hw);
        DWORD exc = 0;
        volatile BOOL sn = FALSE;
        SF_TRY { sn = g_u32.SetCPSUIUserData(NULL, 1u); } SF_CATCH(exc) { sn = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "sat_compstui", s, 0, "match=%d,sn=%d,seh=%lx",
                    g == 0x13579Bu, sn, (unsigned long)exc);
    } else {
        sf_log_step(cfg, P, 0, st++, "sat_compstui", 0, 0, "skip=1");
    }

    if (g_u32.MagInitialize && g_u32.MagUninitialize && g_u32.MagGetColorEffect) {
        BOOL mi = g_u32.MagInitialize();
        P8MagColorEffect eff;
        memset(&eff, 0, sizeof(eff));
        DWORD exc = 0;
        volatile BOOL mc = FALSE;
        SF_TRY { mc = g_u32.MagGetColorEffect(NULL, &eff); } SF_CATCH(exc) { mc = -1; } SF_TRY_END;
        BOOL mu = mi ? g_u32.MagUninitialize() : FALSE;
        sf_log_step(cfg, P, 0, st++, "sat_mag", mi, 0, "mc=%d,mu=%d,seh=%lx", mc, mu, (unsigned long)exc);
    } else {
        sf_log_step(cfg, P, 0, st++, "sat_mag", 0, 0, "skip=1");
    }

    if (ch) DestroyWindow(ch);
    if (hw) DestroyWindow(hw);
}

static void u32_ext_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "u32_ext";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x55320001ULL);

    HWND wnds[4] = { 0 };
    HICON icons[4] = { 0 };
    HACCEL accels[4] = { 0 };
    HANDLE nctxs[4] = { 0 };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 8u;
        uint32_t s = sf_rng_u32(&r) % 4u;
        sf_set_ctx(cfg, P, seed, step, "u32_s2");

        switch (op) {
        case 0: { /* create/destroy window in band */
            if (wnds[s]) {
                BOOL ok = DestroyWindow(wnds[s]);
                wnds[s] = NULL;
                sf_log_step(cfg, P, seed, step, "wnd_destroy", ok, 0, "s=%u", s);
            } else if (g_u32.CreateWindowInBand) {
                DWORD band = (sf_rng_u32(&r) & 1u) ? ZBID_DESKTOP : ZBID_DEFAULT;
                sf_gle_arm();
                wnds[s] = g_u32.CreateWindowInBand(0, kWndClass, L"s2", WS_OVERLAPPED,
                                                   0, 0, 50, 40, NULL, NULL,
                                                   GetModuleHandleW(NULL), NULL, band);
                sf_log_step(cfg, P, seed, step, "wnd_band_new", wnds[s] != NULL, sf_gle_read(), "s=%u,b=%lu", s, (unsigned long)band);
            } else {
                (void)sf_rng_u32(&r);
                wnds[s] = make_hidden_wnd();
                sf_log_step(cfg, P, seed, step, "wnd_band_new", wnds[s] != NULL, 0, "s=%u,skip=1", s);
            }
            break;
        }
        case 1: { /* query band + feedback + shutdown reason */
            DWORD fval = sf_rng_u32(&r) & 1u;
            if (!wnds[s]) {
                sf_log_step(cfg, P, seed, step, "wnd_ops_empty", 0, 0, "s=%u", s);
            } else {
                DWORD b = 0;
                BOOL gb = g_u32.GetWindowBand ? g_u32.GetWindowBand(wnds[s], &b) : FALSE;
                BOOL fbk = g_u32.SetWindowFeedbackSetting
                    ? g_u32.SetWindowFeedbackSetting(wnds[s], FEEDBACK_TOUCH_CONTACTVISUALIZATION, 0, sizeof(fval), &fval)
                    : FALSE;
                BOOL sr = fval ? ShutdownBlockReasonCreate(wnds[s], L"busy")
                               : ShutdownBlockReasonDestroy(wnds[s]);
                sf_log_step(cfg, P, seed, step, "wnd_ops", gb, 0, "s=%u,b=%lu,fb=%d,sr=%d", s, (unsigned long)b, fbk, sr);
            }
            break;
        }
        case 2: { /* icon create / copy / destroy */
            if (icons[s]) {
                HICON dup = CopyIcon(icons[s]);
                BOOL d1 = DestroyIcon(icons[s]);
                BOOL d2 = dup ? DestroyIcon(dup) : FALSE;
                icons[s] = NULL;
                sf_log_step(cfg, P, seed, step, "icon_dup_del", d1 && d2, 0, "s=%u", s);
            } else {
                icons[s] = make_test_icon();
                sf_log_step(cfg, P, seed, step, "icon_new", icons[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 3: { /* accelerator create / copy / destroy */
            WORD key = (WORD)('A' + (sf_rng_u32(&r) % 26u));
            if (accels[s]) {
                ACCEL out[2];
                int n = CopyAcceleratorTableW(accels[s], out, 2);
                BOOL d = DestroyAcceleratorTable(accels[s]);
                accels[s] = NULL;
                sf_log_step(cfg, P, seed, step, "accel_del", n, 0, "s=%u,d=%d", s, d);
            } else {
                ACCEL ac = { FVIRTKEY | FCONTROL, key, (WORD)(200u + s) };
                accels[s] = CreateAcceleratorTableW(&ac, 1);
                sf_log_step(cfg, P, seed, step, "accel_new", accels[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 4: { /* ninput interaction context lifecycle */
            UINT32 prop = 1u + (sf_rng_u32(&r) % 3u);
            UINT32 val  = sf_rng_u32(&r) & 1u;
            if (!g_u32.CreateInteractionContext || !g_u32.DestroyInteractionContext ||
                !g_u32.SetPropertyInteractionContext || !g_u32.GetPropertyInteractionContext) {
                sf_log_step(cfg, P, seed, step, "ninput_op", 0, 0, "skip=1");
            } else if (!nctxs[s]) {
                HRESULT hr = g_u32.CreateInteractionContext(&nctxs[s]);
                sf_log_step(cfg, P, seed, step, "ninput_new", (int64_t)hr, 0, "s=%u,ok=%d", s, nctxs[s] != NULL);
            } else if (val == 0) {
                HRESULT hr = g_u32.SetPropertyInteractionContext(nctxs[s], prop, 1u);
                UINT32 got = 0;
                HRESULT hr2 = g_u32.GetPropertyInteractionContext(nctxs[s], prop, &got);
                sf_log_step(cfg, P, seed, step, "ninput_prop", (int64_t)hr, 0, "hr2=%lx,v=%u", (unsigned long)hr2, got);
            } else {
                HRESULT hrr = g_u32.ResetInteractionContext ? g_u32.ResetInteractionContext(nctxs[s]) : S_OK;
                HRESULT hrd = g_u32.DestroyInteractionContext(nctxs[s]);
                nctxs[s] = NULL;
                sf_log_step(cfg, P, seed, step, "ninput_del", (int64_t)hrd, 0, "r=%lx", (unsigned long)hrr);
            }
            break;
        }
        case 5: { /* ninput configuration roundtrip */
            UINT32 flags = (sf_rng_u32(&r) & 1u) ? 0x01u : 0x03u;
            int missing_cfg = (!g_u32.SetInteractionConfigurationInteractionContext ||
                               !g_u32.GetInteractionConfigurationInteractionContext);
            if (missing_cfg || !nctxs[s]) {
                sf_log_step(cfg, P, seed, step, "ninput_cfg", 0, 0, "skip=%d", missing_cfg);
            } else {
                P8InterCfg c = { 1u /* INTERACTION_ID_MANIPULATION */, flags };
                HRESULT hr1 = g_u32.SetInteractionConfigurationInteractionContext(nctxs[s], 1, &c);
                P8InterCfg g = { 1u, 0 };
                HRESULT hr2 = g_u32.GetInteractionConfigurationInteractionContext(nctxs[s], 1, &g);
                if (g_u32.StopInteractionContext) g_u32.StopInteractionContext(nctxs[s]);
                sf_log_step(cfg, P, seed, step, "ninput_cfg", (int64_t)hr1, 0, "hr2=%lx,en=%u", (unsigned long)hr2, g.enable);
            }
            break;
        }
        case 6: { /* rawinput register / query / remove */
            USHORT usage = (USHORT)((sf_rng_u32(&r) & 1u) ? 4u : 5u);
            if (!wnds[s]) {
                sf_log_step(cfg, P, seed, step, "raw_reg_empty", 0, 0, "s=%u", s);
            } else {
                RAWINPUTDEVICE rid = { 1, usage, 0, wnds[s] };
                sf_gle_arm();
                BOOL r1 = RegisterRawInputDevices(&rid, 1, sizeof(rid));
                UINT cnt = 0;
                GetRegisteredRawInputDevices(NULL, &cnt, sizeof(RAWINPUTDEVICE));
                RAWINPUTDEVICE rem = { 1, usage, RIDEV_REMOVE, NULL };
                BOOL r2 = RegisterRawInputDevices(&rem, 1, sizeof(rem));
                sf_log_step(cfg, P, seed, step, "raw_reg", r1, sf_gle_read(), "cnt=%u,r2=%d", cnt, r2);
            }
            break;
        }
        default: { /* compstui user data + mapvk */
            ULONG_PTR val = (ULONG_PTR)(sf_rng_u32(&r) & 0xFFFFu);
            if (wnds[s] && g_u32.SetCPSUIUserData && g_u32.GetCPSUIUserData) {
                BOOL ok = g_u32.SetCPSUIUserData(wnds[s], val);
                ULONG_PTR got = g_u32.GetCPSUIUserData(wnds[s]);
                sf_log_step(cfg, P, seed, step, "cpsui_data", ok, 0, "eq=%d", got == val);
            } else {
                UINT vk = 'A' + (UINT)(val % 26u);
                UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
                sf_log_step(cfg, P, seed, step, "mapvk_step", (int64_t)sc, 0, "vk=%u", vk);
            }
            break;
        }
        }
    }

    for (int i = 0; i < 4; i++) {
        if (nctxs[i] && g_u32.DestroyInteractionContext) g_u32.DestroyInteractionContext(nctxs[i]);
        if (accels[i]) DestroyAcceleratorTable(accels[i]);
        if (icons[i]) DestroyIcon(icons[i]);
        if (wnds[i]) DestroyWindow(wnds[i]);
    }
}

/* Minimal valid 1x1 32bpp ICO/DIB resource for Stage 3A cursoricon mutation */
static const uint8_t kSeedIcoDir[] = {
    0x00,0x00, 0x01,0x00, 0x01,0x00, /* NEWHEADER: reserved=0, type=1(ICO), count=1 */
    0x04, 0x04, 0x00, 0x00,          /* 4x4, colors=0 */
    0x01,0x00, 0x20,0x00,            /* planes=1, bitcount=32 */
    0x78,0x00,0x00,0x00,             /* bytesInRes=120 */
    0x01,0x00                        /* nID=1 */
};

static const uint8_t kSeedIcoDib[] = {
    /* BITMAPINFOHEADER (40 bytes): 4x8 (4x4 XOR + 4x4 AND), 32bpp */
    0x28,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x08,0x00,0x00,0x00,
    0x01,0x00, 0x20,0x00, 0x00,0x00,0x00,0x00, 0x40,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,
    /* 16 BGRA pixels (64 bytes) */
    0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
    0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
    0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
    0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
    /* 4 rows of 1bpp AND mask padded to DWORD (16 bytes) */
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
};

static void u32_ext_stage3a(sf_config_t *cfg) {
    const char *P = "u32_ext";
    sf_rng_t r;
    sf_rng_seed(&r, 0x3A000001ULL ^ cfg->seed_start);
    uint32_t st = 1000;

    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        /* Mutated ICO directory -> LookupIconIdFromDirectoryEx */
        uint8_t dbuf[64];
        memset(dbuf, 0, sizeof(dbuf));
        memcpy(dbuf, kSeedIcoDir, sizeof(kSeedIcoDir));
        size_t mlen = (i == 0) ? sizeof(kSeedIcoDir)
                               : sf_mutate_blob(&r, dbuf, sizeof(kSeedIcoDir), sizeof(dbuf));
        if (mlen < sizeof(dbuf)) memset(dbuf + mlen, 0, sizeof(dbuf) - mlen);
        /* Clamp idCount so LookupIconIdFromDirectoryEx never walks past our 64-byte buffer */
        uint16_t cnt = 0;
        memcpy(&cnt, dbuf + 4, 2);
        if (cnt > 2) { cnt = 2; memcpy(dbuf + 4, &cnt, 2); }

        DWORD exc = 0;
        volatile int lid = -1;
        sf_gle_arm();
        SF_TRY {
            lid = LookupIconIdFromDirectoryEx(dbuf, (i & 1u) == 0, 16, 16, 0);
        } SF_CATCH(exc) { lid = -2; } SF_TRY_END;
        sf_log_step(cfg, P, i + 1, st++, "mut_ico_dir", lid, sf_gle_read(), "ml=%u,seh=%lx", (unsigned)mlen, (unsigned long)exc);

        /* Mutated ICO/CUR DIB -> CreateIconFromResourceEx */
        union { DWORD d[64]; uint8_t b[256]; } iu;
        memset(&iu, 0, sizeof(iu));
        BOOL is_icon = (i & 1u) == 0;
        size_t hoff = is_icon ? 0u : 4u;
        if (!is_icon) {
            /* Cursor resources prepend 4-byte (xHotspot, yHotspot) before BITMAPINFOHEADER */
            iu.b[0] = 1; iu.b[1] = 0; iu.b[2] = 1; iu.b[3] = 0;
        }
        memcpy(iu.b + hoff, kSeedIcoDib, sizeof(kSeedIcoDib));
        size_t base_ilen = hoff + sizeof(kSeedIcoDib);
        size_t ilen = (i == 0) ? base_ilen
                               : sf_mutate_blob(&r, iu.b, base_ilen, sizeof(iu.b));
        if (ilen < sizeof(iu.b)) memset(iu.b + ilen, 0, sizeof(iu.b) - ilen);
        /* Clamp biWidth/biHeight at hoff+4 / hoff+8 so Win11 GDI never attempts a huge alloc */
        if (ilen >= hoff + 12) {
            int32_t bw = 0, bh = 0;
            memcpy(&bw, iu.b + hoff + 4, 4);
            memcpy(&bh, iu.b + hoff + 8, 4);
            if (bw < -32 || bw > 32) { bw = 4; memcpy(iu.b + hoff + 4, &bw, 4); }
            if (bh < -64 || bh > 64) { bh = 8; memcpy(iu.b + hoff + 8, &bh, 4); }
        }
        exc = 0;
        volatile HICON hic = NULL;
        sf_gle_arm();
        SF_TRY {
            hic = CreateIconFromResourceEx(iu.b, (DWORD)ilen, is_icon, 0x00030000, 0, 0, 0);
        } SF_CATCH(exc) { hic = NULL; } SF_TRY_END;
        DWORD gic = sf_gle_read();
        int has_info = 0;
        if (hic) {
            ICONINFO ii;
            memset(&ii, 0, sizeof(ii));
            if (GetIconInfo(hic, &ii)) {
                has_info = 1;
                if (ii.hbmMask) DeleteObject(ii.hbmMask);
                if (ii.hbmColor) DeleteObject(ii.hbmColor);
            }
            DestroyIcon(hic);
        }
        sf_log_step(cfg, P, i + 1, st++, "mut_ico_dib", hic != NULL, gic,
                    "il=%u,inf=%d,seh=%lx", (unsigned)ilen, has_info, (unsigned long)exc);
    }
}

typedef struct MtStopCtx {
    volatile LONG stop;
    volatile LONG ops;
} MtStopCtx;

static DWORD WINAPI u32_mt_worker(LPVOID arg) {
    MtStopCtx *c = (MtStopCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HWND h = make_hidden_wnd();
        if (h) {
            if (g_u32.GetWindowBand) { DWORD b = 0; g_u32.GetWindowBand(h, &b); }
            ShutdownBlockReasonCreate(h, L"mt");
            ShutdownBlockReasonDestroy(h);
            DestroyWindow(h);
        }
        HICON ic = make_test_icon();
        if (ic) {
            HICON cp = CopyIcon(ic);
            if (cp) DestroyIcon(cp);
            DestroyIcon(ic);
        }
        if (g_u32.CreateInteractionContext && g_u32.DestroyInteractionContext) {
            HANDLE nc = NULL;
            if (SUCCEEDED(g_u32.CreateInteractionContext(&nc)) && nc)
                g_u32.DestroyInteractionContext(nc);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void u32_ext_stage3b(sf_config_t *cfg) {
    MtStopCtx ctx = { 0, 0 };
    HANDLE th[3] = { 0 };
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, u32_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 3000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "u32_ext", 0, 9999, "mt_stress", 0, 0, "ok=%d", ctx.ops > 0);
}

/* ============================================================================
 * POOL 2: w32u_gdi (12 target files)
 * ============================================================================ */

typedef struct W32uGdiApi {
    /* win32u.dll */
    HMODULE hW32u;
    HDC     (WINAPI *NtGdiCreateCompatibleDC)(HDC);
    BOOL    (WINAPI *NtGdiDeleteObjectApp)(HANDLE);
    HRGN    (WINAPI *NtGdiCreateRectRgn)(int, int, int, int);
    int     (WINAPI *NtGdiCombineRgn)(HRGN, HRGN, HRGN, int);
    HBRUSH  (WINAPI *NtGdiCreateSolidBrush)(COLORREF, HBRUSH);
    HPEN    (WINAPI *NtGdiCreatePen)(int, int, COLORREF, HBRUSH);
    int     (WINAPI *NtGdiSaveDC)(HDC);
    BOOL    (WINAPI *NtGdiRestoreDC)(HDC, int);
    int     (WINAPI *NtGdiGetRgnBox)(HRGN, RECT *);
    BOOL    (WINAPI *NtGdiPtInRegion)(HRGN, int, int);
    BOOL    (WINAPI *NtGdiRectInRegion)(HRGN, const RECT *);
    BOOL    (WINAPI *NtGdiEqualRgn)(HRGN, HRGN);
    COLORREF(WINAPI *NtGdiSetPixel)(HDC, int, int, COLORREF);
    COLORREF(WINAPI *NtGdiGetPixel)(HDC, int, int);
    BOOL    (WINAPI *NtUserValidateRect)(HWND, const RECT *);
    HWINSTA (WINAPI *NtUserGetProcessWindowStation)(void);
    UINT    (WINAPI *NtUserGetDoubleClickTime)(void);
    UINT    (WINAPI *NtUserGetCaretBlinkTime)(void);
    /* gdi32 extended (gdi_ext, gdi_font_emf_ext, gdi_opm_icm_dpi) */
    DWORD   (WINAPI *GdiGetCodePage)(HDC);
    BOOL    (WINAPI *FontIsLinked)(HDC);
    BOOL    (WINAPI *MirrorRgn)(HWND, HRGN);
    BOOL    (WINAPI *GetETM)(HDC, void *);
    DWORD   (WINAPI *GetFontAssocStatus)(HDC);
    BOOL    (WINAPI *IsValidEnhMetaRecord)(const void *, const void *);
    UINT    (WINAPI *GetStringBitmapW)(HDC, LPCWSTR, BOOL, UINT, BYTE *);
    int     (WINAPI *GetTextFaceAliasW)(HDC, int, LPWSTR);
    BOOL    (WINAPI *AnyLinkedFonts)(void);
    DWORD   (WINAPI *GetBitmapAttributes)(HBITMAP);
    DWORD   (WINAPI *GetBrushAttributes)(HBRUSH);
    LONG    (WINAPI *GetNumberOfPhysicalMonitors)(const P8UnicodeStr *, DWORD *);
    LONG    (WINAPI *GetSuggestedOPMProtectedOutputArraySize)(const void *, DWORD *);
    LONG    (WINAPI *GetCertificateSize)(const void *, DWORD, DWORD *);
    /* gdiplus.dll */
    HMODULE hGp;
    GpStatus (WINAPI *GdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
    void     (WINAPI *GdiplusShutdown)(ULONG_PTR);
    GpStatus (WINAPI *GdipCreateFromHDC)(HDC, void **);
    GpStatus (WINAPI *GdipDeleteGraphics)(void *);
    GpStatus (WINAPI *GdipCreateLineBrush)(const GpPointF *, const GpPointF *, GpARGB, GpARGB, INT, void **);
    GpStatus (WINAPI *GdipGetLineRect)(void *, GpRectF *);
    GpStatus (WINAPI *GdipSetLineWrapMode)(void *, INT);
    GpStatus (WINAPI *GdipGetLineWrapMode)(void *, INT *);
    GpStatus (WINAPI *GdipSetLineGammaCorrection)(void *, BOOL);
    GpStatus (WINAPI *GdipGetLineGammaCorrection)(void *, BOOL *);
    GpStatus (WINAPI *GdipCreatePathGradient)(const GpPointF *, INT, INT, void **);
    GpStatus (WINAPI *GdipGetPathGradientPointCount)(void *, INT *);
    GpStatus (WINAPI *GdipSetPathGradientCenterColor)(void *, GpARGB);
    GpStatus (WINAPI *GdipGetPathGradientCenterColor)(void *, GpARGB *);
    GpStatus (WINAPI *GdipSetPathGradientFocusScales)(void *, GpReal, GpReal);
    GpStatus (WINAPI *GdipGetPathGradientFocusScales)(void *, GpReal *, GpReal *);
    GpStatus (WINAPI *GdipGetPathGradientRect)(void *, GpRectF *);
    GpStatus (WINAPI *GdipDeleteBrush)(void *);
    GpStatus (WINAPI *GdipNewInstalledFontCollection)(void **);
    GpStatus (WINAPI *GdipNewPrivateFontCollection)(void **);
    GpStatus (WINAPI *GdipDeletePrivateFontCollection)(void **);
    GpStatus (WINAPI *GdipGetFontCollectionFamilyCount)(void *, INT *);
    GpStatus (WINAPI *GdipGetGenericFontFamilySansSerif)(void **);
    GpStatus (WINAPI *GdipDeleteFontFamily)(void *);
    GpStatus (WINAPI *GdipGetEmHeight)(const void *, INT, WORD *);
    GpStatus (WINAPI *GdipGetCellAscent)(const void *, INT, WORD *);
    GpStatus (WINAPI *GdipGetCellDescent)(const void *, INT, WORD *);
    GpStatus (WINAPI *GdipGetLineSpacing)(const void *, INT, WORD *);
    GpStatus (WINAPI *GdipIsStyleAvailable)(const void *, INT, BOOL *);
    GpStatus (WINAPI *GdipCreateFont)(const void *, GpReal, INT, INT, void **);
    GpStatus (WINAPI *GdipDeleteFont)(void *);
    GpStatus (WINAPI *GdipCreateStringFormat)(INT, WORD, void **);
    GpStatus (WINAPI *GdipDeleteStringFormat)(void *);
    GpStatus (WINAPI *GdipSetStringFormatTabStops)(void *, GpReal, INT, const GpReal *);
    GpStatus (WINAPI *GdipGetStringFormatTabStopCount)(void *, INT *);
    GpStatus (WINAPI *GdipSetStringFormatMeasurableCharacterRanges)(void *, INT, const GpCharRange *);
    GpStatus (WINAPI *GdipGetStringFormatMeasurableCharacterRangeCount)(void *, INT *);
    GpStatus (WINAPI *GdipMeasureString)(void *, const WCHAR *, INT, const void *, const GpRectF *, const void *, GpRectF *, INT *, INT *);
    GpStatus (WINAPI *GdipMeasureCharacterRanges)(void *, const WCHAR *, INT, const void *, const GpRectF *, const void *, INT, void **);
    GpStatus (WINAPI *GdipCreateRegion)(void **);
    GpStatus (WINAPI *GdipDeleteRegion)(void *);
    /* wing32.dll */
    HMODULE hWing;
    HDC     (WINAPI *WinGCreateDC)(void);
    BOOL    (WINAPI *WinGRecommendDIBFormat)(BITMAPINFO *);
    HBITMAP (WINAPI *WinGCreateBitmap)(HDC, const BITMAPINFO *, void **);
    void   *(WINAPI *WinGGetDIBPointer)(HBITMAP, BITMAPINFO *);
    HPALETTE(WINAPI *WinGCreateHalftonePalette)(void);
    HBRUSH  (WINAPI *WinGCreateHalftoneBrush)(HDC, COLORREF, INT);
    UINT    (WINAPI *WinGGetDIBColorTable)(HDC, UINT, UINT, RGBQUAD *);
    UINT    (WINAPI *WinGSetDIBColorTable)(HDC, UINT, UINT, const RGBQUAD *);
    BOOL    (WINAPI *WinGBitBlt)(HDC, INT, INT, INT, INT, HDC, INT, INT);
    /* msls31.dll */
    HMODULE hMsls;
    LONG    (WINAPI *LsLwMultDivR)(LONG, LONG, LONG);
    LONG    (WINAPI *LsPointXYFromPointUV)(const POINT *, DWORD, const P8PointUV *, POINT *);
    LONG    (WINAPI *LsPointUV2FromPointUV1)(DWORD, const P8PointUV *, const P8PointUV *, DWORD, P8PointUV *);
    LONG    (WINAPI *LsGetHihLsimethods)(void *);
    LONG    (WINAPI *LsGetReverseLsimethods)(void *);
    LONG    (WINAPI *LsCreateContext)(const void *, void **);
    LONG    (WINAPI *LsDestroyContext)(void *);
    /* t2embed.dll */
    HMODULE hT2;
    LONG    (WINAPI *TTIsEmbeddingEnabled)(HDC, BOOL *);
    LONG    (WINAPI *TTIsEmbeddingEnabledForFacename)(LPCSTR, BOOL *);
    LONG    (WINAPI *TTGetEmbeddingType)(HDC, ULONG *);
    LONG    (WINAPI *TTLoadEmbeddedFont)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *, void *, void *, LPWSTR, LPSTR, void *);
    LONG    (WINAPI *TTDeleteEmbeddedFont)(HANDLE, ULONG, ULONG *);
    /* windowscodecs / windowscodecsext */
    HMODULE hWic;
    HMODULE hWicExt;
    HRESULT (WINAPI *WICCreateColorContext_Proxy)(void *, void **);
    HRESULT (WINAPI *IWICColorContext_InitializeFromMemory_Proxy)(void *, const BYTE *, UINT);
    HRESULT (WINAPI *IWICBitmapCodecInfo_DoesSupportAnimation_Proxy)(void *, BOOL *);
    HRESULT (WINAPI *WICCreateColorTransform_Proxy)(void **);
    HRESULT (WINAPI *WicExtDllGetClassObject)(const GUID *, const GUID *, void **);
} W32uGdiApi;

static W32uGdiApi g_g;

static void gdi_api_init(void) {
    memset(&g_g, 0, sizeof(g_g));
    g_g.hW32u = LoadLibraryA("win32u.dll");
    if (g_g.hW32u) {
#define WSYM(f) g_g.f = (void *)GetProcAddress(g_g.hW32u, #f)
        WSYM(NtGdiCreateCompatibleDC);
        WSYM(NtGdiDeleteObjectApp);
        WSYM(NtGdiCreateRectRgn);
        WSYM(NtGdiCombineRgn);
        WSYM(NtGdiCreateSolidBrush);
        WSYM(NtGdiCreatePen);
        WSYM(NtGdiSaveDC);
        WSYM(NtGdiRestoreDC);
        WSYM(NtGdiGetRgnBox);
        WSYM(NtGdiPtInRegion);
        WSYM(NtGdiRectInRegion);
        WSYM(NtGdiEqualRgn);
        WSYM(NtGdiSetPixel);
        WSYM(NtGdiGetPixel);
        WSYM(NtUserValidateRect);
        WSYM(NtUserGetProcessWindowStation);
        WSYM(NtUserGetDoubleClickTime);
        WSYM(NtUserGetCaretBlinkTime);
#undef WSYM
    }
    HMODULE hg = GetModuleHandleA("gdi32.dll");
    if (hg) {
#define GSYM(f) g_g.f = (void *)GetProcAddress(hg, #f)
        GSYM(GdiGetCodePage);
        GSYM(FontIsLinked);
        GSYM(MirrorRgn);
        GSYM(GetETM);
        GSYM(GetFontAssocStatus);
        GSYM(IsValidEnhMetaRecord);
        GSYM(GetStringBitmapW);
        GSYM(GetTextFaceAliasW);
        GSYM(AnyLinkedFonts);
        GSYM(GetBitmapAttributes);
        GSYM(GetBrushAttributes);
        GSYM(GetNumberOfPhysicalMonitors);
        GSYM(GetSuggestedOPMProtectedOutputArraySize);
        GSYM(GetCertificateSize);
#undef GSYM
    }
    g_g.hGp = LoadLibraryA("gdiplus.dll");
    if (g_g.hGp) {
#define GPSYM(f) g_g.f = (void *)GetProcAddress(g_g.hGp, #f)
        GPSYM(GdiplusStartup);
        GPSYM(GdiplusShutdown);
        GPSYM(GdipCreateFromHDC);
        GPSYM(GdipDeleteGraphics);
        GPSYM(GdipCreateLineBrush);
        GPSYM(GdipGetLineRect);
        GPSYM(GdipSetLineWrapMode);
        GPSYM(GdipGetLineWrapMode);
        GPSYM(GdipSetLineGammaCorrection);
        GPSYM(GdipGetLineGammaCorrection);
        GPSYM(GdipCreatePathGradient);
        GPSYM(GdipGetPathGradientPointCount);
        GPSYM(GdipSetPathGradientCenterColor);
        GPSYM(GdipGetPathGradientCenterColor);
        GPSYM(GdipSetPathGradientFocusScales);
        GPSYM(GdipGetPathGradientFocusScales);
        GPSYM(GdipGetPathGradientRect);
        GPSYM(GdipDeleteBrush);
        GPSYM(GdipNewInstalledFontCollection);
        GPSYM(GdipNewPrivateFontCollection);
        GPSYM(GdipDeletePrivateFontCollection);
        GPSYM(GdipGetFontCollectionFamilyCount);
        GPSYM(GdipGetGenericFontFamilySansSerif);
        GPSYM(GdipDeleteFontFamily);
        GPSYM(GdipGetEmHeight);
        GPSYM(GdipGetCellAscent);
        GPSYM(GdipGetCellDescent);
        GPSYM(GdipGetLineSpacing);
        GPSYM(GdipIsStyleAvailable);
        GPSYM(GdipCreateFont);
        GPSYM(GdipDeleteFont);
        GPSYM(GdipCreateStringFormat);
        GPSYM(GdipDeleteStringFormat);
        GPSYM(GdipSetStringFormatTabStops);
        GPSYM(GdipGetStringFormatTabStopCount);
        GPSYM(GdipSetStringFormatMeasurableCharacterRanges);
        GPSYM(GdipGetStringFormatMeasurableCharacterRangeCount);
        GPSYM(GdipMeasureString);
        GPSYM(GdipMeasureCharacterRanges);
        GPSYM(GdipCreateRegion);
        GPSYM(GdipDeleteRegion);
#undef GPSYM
    }
    g_g.hWing = LoadLibraryA("wing32.dll");
    if (g_g.hWing) {
#define WGSYM(f) g_g.f = (void *)GetProcAddress(g_g.hWing, #f)
        WGSYM(WinGCreateDC);
        WGSYM(WinGRecommendDIBFormat);
        WGSYM(WinGCreateBitmap);
        WGSYM(WinGGetDIBPointer);
        WGSYM(WinGCreateHalftonePalette);
        WGSYM(WinGCreateHalftoneBrush);
        WGSYM(WinGGetDIBColorTable);
        WGSYM(WinGSetDIBColorTable);
        WGSYM(WinGBitBlt);
#undef WGSYM
    }
    g_g.hMsls = LoadLibraryA("msls31.dll");
    if (g_g.hMsls) {
#define LSYM(f) g_g.f = (void *)GetProcAddress(g_g.hMsls, #f)
        LSYM(LsLwMultDivR);
        LSYM(LsPointXYFromPointUV);
        LSYM(LsPointUV2FromPointUV1);
        LSYM(LsGetHihLsimethods);
        LSYM(LsGetReverseLsimethods);
        LSYM(LsCreateContext);
        LSYM(LsDestroyContext);
#undef LSYM
    }
    g_g.hT2 = LoadLibraryA("t2embed.dll");
    if (g_g.hT2) {
#define T2SYM(f) g_g.f = (void *)GetProcAddress(g_g.hT2, #f)
        T2SYM(TTIsEmbeddingEnabled);
        T2SYM(TTIsEmbeddingEnabledForFacename);
        T2SYM(TTGetEmbeddingType);
        T2SYM(TTLoadEmbeddedFont);
        T2SYM(TTDeleteEmbeddedFont);
#undef T2SYM
    }
    g_g.hWic = LoadLibraryA("windowscodecs.dll");
    if (g_g.hWic) {
        g_g.WICCreateColorContext_Proxy                    = (void *)GetProcAddress(g_g.hWic, "WICCreateColorContext_Proxy");
        g_g.IWICColorContext_InitializeFromMemory_Proxy    = (void *)GetProcAddress(g_g.hWic, "IWICColorContext_InitializeFromMemory_Proxy");
        g_g.IWICBitmapCodecInfo_DoesSupportAnimation_Proxy = (void *)GetProcAddress(g_g.hWic, "IWICBitmapCodecInfo_DoesSupportAnimation_Proxy");
    }
    g_g.hWicExt = LoadLibraryA("windowscodecsext.dll");
    if (g_g.hWicExt) {
        g_g.WICCreateColorTransform_Proxy = (void *)GetProcAddress(g_g.hWicExt, "WICCreateColorTransform_Proxy");
        g_g.WicExtDllGetClassObject       = (void *)GetProcAddress(g_g.hWicExt, "DllGetClassObject");
    }
}

static void gdi_api_fini(void) {
    if (g_g.hWicExt) FreeLibrary(g_g.hWicExt);
    if (g_g.hWic)    FreeLibrary(g_g.hWic);
    if (g_g.hT2)     FreeLibrary(g_g.hT2);
    if (g_g.hMsls)   FreeLibrary(g_g.hMsls);
    if (g_g.hWing)   FreeLibrary(g_g.hWing);
    if (g_g.hGp)     FreeLibrary(g_g.hGp);
    if (g_g.hW32u)   FreeLibrary(g_g.hW32u);
    memset(&g_g, 0, sizeof(g_g));
}

typedef struct T2MemStream {
    const uint8_t *data;
    size_t len;
    size_t pos;
} T2MemStream;

static ULONG __cdecl p8r5_t2_read_cb(void *pv, void *buf, ULONG cb) {
    T2MemStream *s = (T2MemStream *)pv;
    if (!s || !buf || cb == 0 || s->pos >= s->len) return 0;
    size_t rem = s->len - s->pos;
    size_t take = (cb < rem) ? cb : rem;
    memcpy(buf, s->data + s->pos, take);
    s->pos += take;
    return (ULONG)take;
}

static int CALLBACK p8r5_emf_enum_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp) {
    (void)hdc; (void)ht; (void)nobj;
    int *cnt = (int *)(uintptr_t)lp;
    if (cnt && rec) {
        (*cnt)++;
        if (*cnt >= 32) return 0;
    }
    return 1;
}

static int CALLBACK p8r5_wmf_enum_cb(HDC hdc, HANDLETABLE *ht, METARECORD *rec, int nobj, LPARAM lp) {
    (void)hdc; (void)ht; (void)nobj;
    int *cnt = (int *)(uintptr_t)lp;
    if (cnt && rec) {
        (*cnt)++;
        if (*cnt >= 32) return 0;
    }
    return 1;
}

static void w32u_gdi_stage1(sf_config_t *cfg) {
    const char *P = "w32u_gdi";
    uint32_t st = 0;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbmp = make_dib_4x4(hdc, NULL);
    HGDIOBJ oldb = hbmp ? SelectObject(hdc, hbmp) : NULL;

    /* 1. win32u_ext: NtGdi* + NtUser* */
    if (g_g.NtGdiCreateCompatibleDC && g_g.NtGdiDeleteObjectApp && g_g.NtGdiCreateRectRgn &&
        g_g.NtGdiCombineRgn && g_g.NtGdiCreateSolidBrush && g_g.NtGdiCreatePen &&
        g_g.NtGdiSaveDC && g_g.NtGdiRestoreDC && g_g.NtGdiGetRgnBox &&
        g_g.NtGdiPtInRegion && g_g.NtGdiRectInRegion && g_g.NtGdiEqualRgn &&
        g_g.NtGdiSetPixel && g_g.NtGdiGetPixel) {
        HDC ndc = g_g.NtGdiCreateCompatibleDC(NULL);
        HBRUSH nbr = g_g.NtGdiCreateSolidBrush(RGB(10, 20, 30), NULL);
        HPEN npn = g_g.NtGdiCreatePen(PS_SOLID, 1, RGB(40, 50, 60), NULL);
        int sv = ndc ? g_g.NtGdiSaveDC(ndc) : 0;
        BOOL rs = (ndc && sv) ? g_g.NtGdiRestoreDC(ndc, sv) : FALSE;
        sf_log_step(cfg, P, 0, st++, "w32u_gdi_objs", ndc != NULL && nbr != NULL && npn != NULL, 0,
                    "sv=%d,rs=%d", sv > 0, rs);

        HRGN r1 = g_g.NtGdiCreateRectRgn(0, 0, 20, 20);
        HRGN r2 = g_g.NtGdiCreateRectRgn(10, 10, 30, 30);
        HRGN r3 = g_g.NtGdiCreateRectRgn(0, 0, 1, 1);
        int comb = (r1 && r2 && r3) ? g_g.NtGdiCombineRgn(r3, r1, r2, RGN_AND) : ERROR;
        RECT bx = { 0, 0, 0, 0 };
        int gbx = r3 ? g_g.NtGdiGetRgnBox(r3, &bx) : ERROR;
        BOOL pin = r3 ? g_g.NtGdiPtInRegion(r3, 15, 15) : FALSE;
        BOOL pout = r3 ? g_g.NtGdiPtInRegion(r3, 5, 5) : FALSE;
        RECT probe = { 12, 12, 18, 18 };
        BOOL rin = r3 ? g_g.NtGdiRectInRegion(r3, &probe) : FALSE;
        BOOL eq = (r1 && r3) ? g_g.NtGdiEqualRgn(r1, r3) : FALSE;
        sf_log_step(cfg, P, 0, st++, "w32u_rgn", comb, 0,
                    "gbx=%d,bx=%ld:%ld:%ld:%ld,p=%d/%d,ri=%d,eq=%d",
                    gbx, (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom, pin, pout, rin, eq);

        COLORREF sp = g_g.NtGdiSetPixel(hdc, 1, 1, RGB(0x11, 0x22, 0x33));
        COLORREF gp = g_g.NtGdiGetPixel(hdc, 1, 1);
        COLORREF spb = g_g.NtGdiSetPixel(NULL, 0, 0, 0);
        sf_log_step(cfg, P, 0, st++, "w32u_pixel", sp != CLR_INVALID && gp == sp, 0,
                    "gp=%06lx,bad=%d", (unsigned long)gp, spb == CLR_INVALID);

        if (r1) g_g.NtGdiDeleteObjectApp(r1);
        if (r2) g_g.NtGdiDeleteObjectApp(r2);
        if (r3) g_g.NtGdiDeleteObjectApp(r3);
        if (nbr) g_g.NtGdiDeleteObjectApp(nbr);
        if (npn) g_g.NtGdiDeleteObjectApp(npn);
        if (ndc) g_g.NtGdiDeleteObjectApp(ndc);
    } else {
        sf_log_step(cfg, P, 0, st++, "w32u_gdi_objs", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "w32u_rgn", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "w32u_pixel", 0, 0, "skip=1");
    }

    if (g_g.NtUserValidateRect && g_g.NtUserGetProcessWindowStation &&
        g_g.NtUserGetDoubleClickTime && g_g.NtUserGetCaretBlinkTime) {
        BOOL vr = g_g.NtUserValidateRect(NULL, NULL);
        HWINSTA ws = g_g.NtUserGetProcessWindowStation();
        UINT dct = g_g.NtUserGetDoubleClickTime();
        UINT cbt = g_g.NtUserGetCaretBlinkTime();
        sf_log_step(cfg, P, 0, st++, "w32u_user", ws != NULL, 0, "vr=%d,dct=%d,cbt=%d", vr, dct > 0, cbt > 0);
    } else {
        sf_log_step(cfg, P, 0, st++, "w32u_user", 0, 0, "skip=1");
    }

    /* 2. gdi_ext: ColorSpace, AspectRatioFilter, GdiGetCodePage, FontIsLinked, MirrorRgn */
    {
        LOGCOLORSPACEW lcs;
        memset(&lcs, 0, sizeof(lcs));
        lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE */
        lcs.lcsVersion = 0x400;
        lcs.lcsSize = sizeof(lcs);
        lcs.lcsCSType = 0x73524742u;    /* LCS_sRGB */
        lcs.lcsIntent = LCS_GM_IMAGES;
        sf_gle_arm();
        HCOLORSPACE hcs = CreateColorSpaceW(&lcs);
        LOGCOLORSPACEW got;
        memset(&got, 0, sizeof(got));
        BOOL gl = hcs ? GetLogColorSpaceW(hcs, &got, sizeof(got)) : FALSE;
        HCOLORSPACE prev = hcs ? SetColorSpace(hdc, hcs) : NULL;
        HCOLORSPACE cur = GetColorSpace(hdc);
        if (prev) SetColorSpace(hdc, prev);
        BOOL del = hcs ? DeleteColorSpace(hcs) : FALSE;
        sf_log_step(cfg, P, 0, st++, "gdi_ext_cs", hcs != NULL && gl && del, sf_gle_read(),
                    "cur=%d,cst=%lu", cur == hcs, (unsigned long)got.lcsCSType);

        SIZE asp = { 0, 0 };
        BOOL ga = GetAspectRatioFilterEx(hdc, &asp);
        DWORD cp = g_g.GdiGetCodePage ? g_g.GdiGetCodePage(hdc) : 0;
        BOOL fl = g_g.FontIsLinked ? g_g.FontIsLinked(hdc) : FALSE;
        HRGN mrgn = CreateRectRgn(0, 0, 10, 10);
        DWORD exc_mr = 0;
        volatile BOOL mr = FALSE;
        if (g_g.MirrorRgn && mrgn) {
            SF_TRY { mr = g_g.MirrorRgn(NULL, mrgn); } SF_CATCH(exc_mr) { mr = -1; } SF_TRY_END;
        }
        if (mrgn) DeleteObject(mrgn);
        sf_log_step(cfg, P, 0, st++, "gdi_ext_misc", ga, 0, "cp=%d,fl=%d,mr=%d,s=%lx",
                    cp != 0, fl, mr, (unsigned long)exc_mr);
    }

    /* 3. gdi_misc: BoundsRect, ColorAdjustment, SetICMMode, SetPixel/GetPixel, DIBColorTable */
    {
        RECT br = { 0, 0, 0, 0 };
        UINT sb = SetBoundsRect(hdc, NULL, DCB_ENABLE | DCB_RESET);
        SetPixel(hdc, 2, 2, RGB(0x44, 0x55, 0x66));
        COLORREF px = GetPixel(hdc, 2, 2);
        UINT gb = GetBoundsRect(hdc, &br, 0);
        COLORADJUSTMENT ca;
        memset(&ca, 0, sizeof(ca));
        ca.caSize = sizeof(ca);
        BOOL gca = GetColorAdjustment(hdc, &ca);
        int icm = SetICMMode(hdc, ICM_QUERY);
        POINT pt = { 0, 0 };
        BOOL fbo = FixBrushOrgEx(hdc, 0, 0, &pt);
        sf_log_step(cfg, P, 0, st++, "gdi_misc_dc", px == RGB(0x44, 0x55, 0x66), 0,
                    "sb=%u,gb=%u,gca=%d,icm=%d,fbo=%d", sb, gb, gca, icm, fbo);
    }

    /* 4. gdi_opm_icm_dpi */
    {
        DWORD ba = g_g.GetBitmapAttributes ? g_g.GetBitmapAttributes(hbmp) : 0;
        DWORD br = g_g.GetBrushAttributes ? g_g.GetBrushAttributes((HBRUSH)GetStockObject(WHITE_BRUSH)) : 0;
        DWORD nmon = 0, exc1 = 0, exc2 = 0, exc3 = 0;
        volatile LONG gm = 0, opm1 = 0, opm2 = 0;
        if (g_g.GetNumberOfPhysicalMonitors) {
            SF_TRY { gm = g_g.GetNumberOfPhysicalMonitors(NULL, &nmon); } SF_CATCH(exc1) { gm = -1; } SF_TRY_END;
        }
        if (g_g.GetSuggestedOPMProtectedOutputArraySize) {
            DWORD cnt = 0;
            SF_TRY { opm1 = g_g.GetSuggestedOPMProtectedOutputArraySize(NULL, &cnt); } SF_CATCH(exc2) { opm1 = -1; } SF_TRY_END;
        }
        if (g_g.GetCertificateSize) {
            DWORD csz = 0;
            SF_TRY { opm2 = g_g.GetCertificateSize(NULL, 0, &csz); } SF_CATCH(exc3) { opm2 = -1; } SF_TRY_END;
        }
        sf_log_step(cfg, P, 0, st++, "gdi_opm_dpi", gm < 0, 0,
                    "ba=%lu,br=%lu,o1=%d,o2=%d,s=%lx/%lx/%lx",
                    (unsigned long)ba, (unsigned long)br, opm1 < 0, opm2 < 0,
                    (unsigned long)exc1, (unsigned long)exc2, (unsigned long)exc3);
    }

    /* 5. gdi_text + gdi_font_emf_ext */
    {
        LOGFONTW lf;
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -16;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        lstrcpynW(lf.lfFaceName, L"Arial", LF_FACESIZE);
        HFONT hf = CreateFontIndirectW(&lf);
        HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;

        TEXTMETRICW tm;
        memset(&tm, 0, sizeof(tm));
        BOOL gtm = GetTextMetricsW(hdc, &tm);
        SIZE sz = { 0, 0 };
        BOOL gte = GetTextExtentPoint32W(hdc, L"Hello", 5, &sz);
        ABC abc[3];
        memset(abc, 0, sizeof(abc));
        BOOL gabc = GetCharABCWidthsW(hdc, 'A', 'C', abc);
        INT widths[3] = { 0, 0, 0 };
        BOOL gcw = GetCharWidth32W(hdc, 'A', 'C', widths);
        GLYPHMETRICS gm;
        MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
        memset(&gm, 0, sizeof(gm));
        DWORD ggo = GetGlyphOutlineW(hdc, 'A', GGO_METRICS, &gm, 0, NULL, &mat);
        DWORD gfd = GetFontData(hdc, 0, 0, NULL, 0);
        DWORD gfd_bad = GetFontData(hdc, 0x5A5A5A5Au, 0, NULL, 0);
        DWORD ur = GetFontUnicodeRanges(hdc, NULL);
        sf_log_step(cfg, P, 0, st++, "gdi_text_metrics", gtm && gte, 0,
                    "abc=%d,cw=%d,ggo=%d,gfd=%d,bad=%d,ur=%d",
                    gabc, gcw, ggo != GDI_ERROR, gfd != GDI_ERROR, gfd_bad == GDI_ERROR, ur > 0);

        BYTE etm[64];
        memset(etm, 0, sizeof(etm));
        DWORD exc_etm = 0, exc_iv = 0, exc_sb = 0;
        volatile BOOL getm = FALSE, iv0 = FALSE;
        volatile UINT sbw = 0;
        if (g_g.GetETM) {
            SF_TRY { getm = g_g.GetETM(hdc, etm); } SF_CATCH(exc_etm) { getm = -1; } SF_TRY_END;
        }
        DWORD fas = g_g.GetFontAssocStatus ? g_g.GetFontAssocStatus(hdc) : 0;
        WCHAR alias[32] = { 0 };
        int al = g_g.GetTextFaceAliasW ? g_g.GetTextFaceAliasW(hdc, 32, alias) : 0;
        BOOL anyl = g_g.AnyLinkedFonts ? g_g.AnyLinkedFonts() : FALSE;
        if (g_g.IsValidEnhMetaRecord) {
            SF_TRY { iv0 = g_g.IsValidEnhMetaRecord(NULL, NULL); } SF_CATCH(exc_iv) { iv0 = -1; } SF_TRY_END;
        }
        BYTE sbbuf[64];
        memset(sbbuf, 0, sizeof(sbbuf));
        if (g_g.GetStringBitmapW) {
            SF_TRY { sbw = g_g.GetStringBitmapW(hdc, L"A", TRUE, sizeof(sbbuf), sbbuf); } SF_CATCH(exc_sb) { sbw = 0; } SF_TRY_END;
        }
        sf_log_step(cfg, P, 0, st++, "gdi_font_emf_ext", getm, 0,
                    "fas=%d,al=%d,any=%d,iv0=%d,sb=%d,s=%lx/%lx/%lx",
                    fas != 0, al > 0, anyl, iv0, sbw > 0,
                    (unsigned long)exc_etm, (unsigned long)exc_iv, (unsigned long)exc_sb);

        if (oldf) SelectObject(hdc, oldf);
        if (hf) DeleteObject(hf);
    }

    /* 6. gdiplus_brush + gdiplus_text */
    if (g_g.GdiplusStartup && g_g.GdiplusShutdown && g_g.GdipCreateFromHDC &&
        g_g.GdipDeleteGraphics && g_g.GdipCreateLineBrush && g_g.GdipCreatePathGradient &&
        g_g.GdipDeleteBrush && g_g.GdipGetGenericFontFamilySansSerif && g_g.GdipCreateFont &&
        g_g.GdipCreateStringFormat && g_g.GdipMeasureString && g_g.GdipMeasureCharacterRanges &&
        g_g.GdipCreateRegion && g_g.GdipDeleteRegion) {
        GpStartupIn si = { 1, NULL, FALSE, FALSE };
        ULONG_PTR tok = 0;
        GpStatus st0 = g_g.GdiplusStartup(&tok, &si, NULL);
        if (st0 == 0) {
            GpPointF p1 = { 0.0f, 0.0f }, p2 = { 10.0f, 20.0f };
            void *lb = NULL;
            GpStatus slb = g_g.GdipCreateLineBrush(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 0, &lb);
            INT wm = -1;
            BOOL gc = FALSE;
            GpRectF lr = { 0, 0, 0, 0 };
            if (lb) {
                if (g_g.GdipSetLineWrapMode) g_g.GdipSetLineWrapMode(lb, 1);
                if (g_g.GdipGetLineWrapMode) g_g.GdipGetLineWrapMode(lb, &wm);
                if (g_g.GdipSetLineGammaCorrection) g_g.GdipSetLineGammaCorrection(lb, TRUE);
                if (g_g.GdipGetLineGammaCorrection) g_g.GdipGetLineGammaCorrection(lb, &gc);
                if (g_g.GdipGetLineRect) g_g.GdipGetLineRect(lb, &lr);
                g_g.GdipDeleteBrush(lb);
            }
            GpPointF tri[3] = { {0.0f, 0.0f}, {20.0f, 0.0f}, {10.0f, 20.0f} };
            void *pg = NULL;
            GpStatus spg = g_g.GdipCreatePathGradient(tri, 3, 0, &pg);
            INT pcnt = 0;
            GpARGB cc = 0;
            GpReal fx = 0.0f, fy = 0.0f;
            GpRectF pr = { 0, 0, 0, 0 };
            if (pg) {
                if (g_g.GdipGetPathGradientPointCount) g_g.GdipGetPathGradientPointCount(pg, &pcnt);
                if (g_g.GdipSetPathGradientCenterColor) g_g.GdipSetPathGradientCenterColor(pg, 0xFF112233u);
                if (g_g.GdipGetPathGradientCenterColor) g_g.GdipGetPathGradientCenterColor(pg, &cc);
                if (g_g.GdipSetPathGradientFocusScales) g_g.GdipSetPathGradientFocusScales(pg, 0.5f, 0.25f);
                if (g_g.GdipGetPathGradientFocusScales) g_g.GdipGetPathGradientFocusScales(pg, &fx, &fy);
                if (g_g.GdipGetPathGradientRect) g_g.GdipGetPathGradientRect(pg, &pr);
                g_g.GdipDeleteBrush(pg);
            }
            GpStatus spg_bad = g_g.GdipCreatePathGradient(tri, 1, 0, &pg);
            sf_log_step(cfg, P, 0, st++, "gp_brushes", slb == 0 && spg == 0, 0,
                        "wm=%d,gc=%d,pc=%d,cc=%08lx,fx=%d,bad=%d",
                        wm, gc, pcnt, (unsigned long)cc, (int)(fx * 100.0f), spg_bad);

            void *gfx = NULL, *fam = NULL, *fnt = NULL, *fmt = NULL, *rgn = NULL;
            void *ifc = NULL, *pfc = NULL;
            INT ifc_n = 0, pfc_n = -1;
            if (g_g.GdipNewInstalledFontCollection && g_g.GdipGetFontCollectionFamilyCount) {
                if (g_g.GdipNewInstalledFontCollection(&ifc) == 0 && ifc)
                    g_g.GdipGetFontCollectionFamilyCount(ifc, &ifc_n);
            }
            if (g_g.GdipNewPrivateFontCollection && g_g.GdipDeletePrivateFontCollection) {
                if (g_g.GdipNewPrivateFontCollection(&pfc) == 0 && pfc) {
                    if (g_g.GdipGetFontCollectionFamilyCount)
                        g_g.GdipGetFontCollectionFamilyCount(pfc, &pfc_n);
                    g_g.GdipDeletePrivateFontCollection(&pfc);
                }
            }
            GpStatus sg = g_g.GdipCreateFromHDC(hdc, &gfx);
            GpStatus sf = g_g.GdipGetGenericFontFamilySansSerif(&fam);
            WORD em = 0, asc = 0, dsc = 0, lsp = 0;
            BOOL av = FALSE;
            if (fam) {
                if (g_g.GdipGetEmHeight) g_g.GdipGetEmHeight(fam, 0, &em);
                if (g_g.GdipGetCellAscent) g_g.GdipGetCellAscent(fam, 0, &asc);
                if (g_g.GdipGetCellDescent) g_g.GdipGetCellDescent(fam, 0, &dsc);
                if (g_g.GdipGetLineSpacing) g_g.GdipGetLineSpacing(fam, 0, &lsp);
                if (g_g.GdipIsStyleAvailable) g_g.GdipIsStyleAvailable(fam, 0, &av);
                g_g.GdipCreateFont(fam, 12.0f, 0, 2 /* UnitPixel */, &fnt);
            }
            g_g.GdipCreateStringFormat(0, 0, &fmt);
            INT tcnt = 0, rcnt = 0;
            if (fmt) {
                GpReal tabs[2] = { 16.0f, 32.0f };
                if (g_g.GdipSetStringFormatTabStops) g_g.GdipSetStringFormatTabStops(fmt, 0.0f, 2, tabs);
                if (g_g.GdipGetStringFormatTabStopCount) g_g.GdipGetStringFormatTabStopCount(fmt, &tcnt);
                GpCharRange cr = { 0, 3 };
                if (g_g.GdipSetStringFormatMeasurableCharacterRanges)
                    g_g.GdipSetStringFormatMeasurableCharacterRanges(fmt, 1, &cr);
                if (g_g.GdipGetStringFormatMeasurableCharacterRangeCount)
                    g_g.GdipGetStringFormatMeasurableCharacterRangeCount(fmt, &rcnt);
            }
            GpRectF lay = { 0.0f, 0.0f, 200.0f, 50.0f }, bnd = { 0, 0, 0, 0 };
            INT fit = 0, lines = 0;
            GpStatus sms = (gfx && fnt && fmt)
                ? g_g.GdipMeasureString(gfx, L"Hello", 5, fnt, &lay, fmt, &bnd, &fit, &lines)
                : -1;
            g_g.GdipCreateRegion(&rgn);
            GpStatus smr = (gfx && fnt && fmt && rgn)
                ? g_g.GdipMeasureCharacterRanges(gfx, L"Hello", 5, fnt, &lay, fmt, 1, &rgn)
                : -1;
            sf_log_step(cfg, P, 0, st++, "gp_text", sg == 0 && sf == 0 && sms == 0 && smr == 0, 0,
                        "ifc=%d,pfc=%d,em=%d,av=%d,tc=%d,rc=%d,fit=%d,ln=%d",
                        ifc_n > 0, pfc_n, em > 0 && asc > 0 && dsc > 0 && lsp > 0, av, tcnt, rcnt, fit, lines);
            if (rgn) g_g.GdipDeleteRegion(rgn);
            if (fmt && g_g.GdipDeleteStringFormat) g_g.GdipDeleteStringFormat(fmt);
            if (fnt && g_g.GdipDeleteFont) g_g.GdipDeleteFont(fnt);
            if (fam && g_g.GdipDeleteFontFamily) g_g.GdipDeleteFontFamily(fam);
            if (gfx) g_g.GdipDeleteGraphics(gfx);
            g_g.GdiplusShutdown(tok);
        } else {
            sf_log_step(cfg, P, 0, st++, "gp_brushes", st0, 0, "init_fail=1");
            sf_log_step(cfg, P, 0, st++, "gp_text", st0, 0, "init_fail=1");
        }
    } else {
        sf_log_step(cfg, P, 0, st++, "gp_brushes", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, st++, "gp_text", 0, 0, "skip=1");
    }

    /* 7. wing32 (optional on Win11 CI -> fixed skip=1) */
    if (g_g.WinGCreateDC && g_g.WinGRecommendDIBFormat && g_g.WinGCreateBitmap &&
        g_g.WinGGetDIBPointer && g_g.WinGCreateHalftonePalette && g_g.WinGCreateHalftoneBrush) {
        HDC wdc = g_g.WinGCreateDC();
        struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi;
        memset(&bi, 0, sizeof(bi));
        bi.h.biSize = sizeof(BITMAPINFOHEADER);
        BOOL rec = g_g.WinGRecommendDIBFormat((BITMAPINFO *)&bi);
        bi.h.biWidth = 8;
        bi.h.biHeight = -8;
        void *bits = NULL;
        HBITMAP wbm = wdc ? g_g.WinGCreateBitmap(wdc, (const BITMAPINFO *)&bi, &bits) : NULL;
        void *bits2 = wbm ? g_g.WinGGetDIBPointer(wbm, NULL) : NULL;
        HPALETTE hpal = g_g.WinGCreateHalftonePalette();
        HBRUSH hbr = wdc ? g_g.WinGCreateHalftoneBrush(wdc, RGB(128, 64, 32), 0) : NULL;
        if (wbm && wdc) {
            HGDIOBJ ob = SelectObject(wdc, wbm);
            RGBQUAD q = { 10, 20, 30, 0 };
            if (g_g.WinGSetDIBColorTable) g_g.WinGSetDIBColorTable(wdc, 0, 1, &q);
            if (g_g.WinGGetDIBColorTable) g_g.WinGGetDIBColorTable(wdc, 0, 1, &q);
            if (g_g.WinGBitBlt) g_g.WinGBitBlt(hdc, 0, 0, 4, 4, wdc, 0, 0);
            SelectObject(wdc, ob);
        }
        sf_log_step(cfg, P, 0, st++, "wing32_basic", wdc != NULL && rec && wbm != NULL, 0,
                    "eq=%d,pal=%d,br=%d", bits != NULL && bits == bits2, hpal != NULL, hbr != NULL);
        if (hbr) DeleteObject(hbr);
        if (hpal) DeleteObject(hpal);
        if (wbm) DeleteObject(wbm);
        if (wdc) DeleteDC(wdc);
    } else {
        sf_log_step(cfg, P, 0, st++, "wing32_basic", 0, 0, "skip=1");
    }

    /* 8. msls31 (optional on Win11 CI -> fixed skip=1) */
    if (g_g.LsLwMultDivR && g_g.LsPointXYFromPointUV && g_g.LsPointUV2FromPointUV1 &&
        g_g.LsGetHihLsimethods && g_g.LsCreateContext && g_g.LsDestroyContext) {
        LONG md = g_g.LsLwMultDivR(10, 3, 2);
        POINT org = { 100, 200 }, out = { 0, 0 };
        P8PointUV uv = { 30, 10 }, uv0 = { 0, 0 }, uv2 = { 0, 0 };
        LONG rxy = g_g.LsPointXYFromPointUV(&org, 0, &uv, &out);
        LONG ruv = g_g.LsPointUV2FromPointUV1(0, &uv0, &uv, 2, &uv2);
        void *tbl[32];
        memset(tbl, 0, sizeof(tbl));
        LONG rhih = g_g.LsGetHihLsimethods(tbl);
        LONG rrev = g_g.LsGetReverseLsimethods ? g_g.LsGetReverseLsimethods(tbl) : 0;
        void *lctx = NULL;
        DWORD exc = 0;
        volatile LONG rcn = 0, rdn = 0;
        SF_TRY { rcn = g_g.LsCreateContext(NULL, &lctx); } SF_CATCH(exc) { rcn = -99; } SF_TRY_END;
        DWORD exc2 = 0;
        SF_TRY { rdn = g_g.LsDestroyContext(NULL); } SF_CATCH(exc2) { rdn = -99; } SF_TRY_END;
        if (lctx) g_g.LsDestroyContext(lctx);
        sf_log_step(cfg, P, 0, st++, "msls31_basic", md, 0,
                    "xy=%ld:%ld:%ld,uv=%ld:%ld,hih=%ld,rev=%ld,cn=%ld,dn=%ld,s=%lx/%lx",
                    (long)rxy, (long)out.x, (long)out.y, (long)ruv, (long)uv2.u,
                    (long)rhih, (long)rrev, (long)rcn, (long)rdn, (unsigned long)exc, (unsigned long)exc2);
    } else {
        sf_log_step(cfg, P, 0, st++, "msls31_basic", 0, 0, "skip=1");
    }

    /* 9. t2embed (optional -> fixed skip=1) */
    if (g_g.TTIsEmbeddingEnabled && g_g.TTIsEmbeddingEnabledForFacename &&
        g_g.TTGetEmbeddingType && g_g.TTLoadEmbeddedFont && g_g.TTDeleteEmbeddedFont) {
        BOOL en1 = FALSE, en2 = FALSE;
        ULONG etype = 0;
        LONG r1 = g_g.TTIsEmbeddingEnabled(hdc, &en1);
        LONG r2 = g_g.TTIsEmbeddingEnabledForFacename("Arial", &en2);
        LONG r3 = g_g.TTGetEmbeddingType(hdc, &etype);
        ULONG priv = 0, fstat = 0;
        DWORD exc4 = 0, exc5 = 0;
        volatile LONG r4 = -1, r5 = -1;
        SF_TRY { r4 = g_g.TTLoadEmbeddedFont(NULL, 0, &priv, 0, &fstat, (void *)p8r5_t2_read_cb, NULL, NULL, NULL, NULL); } SF_CATCH(exc4) { r4 = -99; } SF_TRY_END;
        SF_TRY { r5 = g_g.TTDeleteEmbeddedFont(NULL, 0, &fstat); } SF_CATCH(exc5) { r5 = -99; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "t2embed_basic", r1, 0,
                    "en=%d/%d,r2=%ld,r3=%ld,r4=%ld,r5=%ld,s=%lx/%lx",
                    en1, en2, (long)r2, (long)r3, (long)r4, (long)r5,
                    (unsigned long)exc4, (unsigned long)exc5);
    } else {
        sf_log_step(cfg, P, 0, st++, "t2embed_basic", 0, 0, "skip=1");
    }

    /* 10. wic_proxy (safe QI / factory / proxy NULL probes) */
    if (g_g.WICCreateColorContext_Proxy && g_g.IWICColorContext_InitializeFromMemory_Proxy &&
        g_g.IWICBitmapCodecInfo_DoesSupportAnimation_Proxy) {
        static const GUID kIID_WICFactory_ = {
            0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 }
        };
        void *fac = NULL, *cc = NULL;
        CoCreateInstance(&kCLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &kIID_WICFactory_, &fac);
        DWORD exc0 = 0, exc1 = 0, exc2 = 0, exc3 = 0;
        volatile HRESULT hr0 = E_FAIL, hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
        SF_TRY { hr0 = g_g.WICCreateColorContext_Proxy(NULL, &cc); } SF_CATCH(exc0) { hr0 = E_FAIL; } SF_TRY_END;
        if (cc) { ((P8IUnknown *)cc)->lpVtbl->Release((P8IUnknown *)cc); cc = NULL; }
        if (fac) {
            SF_TRY { hr1 = g_g.WICCreateColorContext_Proxy(fac, &cc); } SF_CATCH(exc1) { hr1 = E_FAIL; } SF_TRY_END;
            if (cc) { ((P8IUnknown *)cc)->lpVtbl->Release((P8IUnknown *)cc); cc = NULL; }
            ((P8IUnknown *)fac)->lpVtbl->Release((P8IUnknown *)fac);
        }
        BOOL anim = FALSE;
        SF_TRY { hr2 = g_g.IWICColorContext_InitializeFromMemory_Proxy(NULL, NULL, 0); } SF_CATCH(exc2) { hr2 = E_FAIL; } SF_TRY_END;
        SF_TRY { hr3 = g_g.IWICBitmapCodecInfo_DoesSupportAnimation_Proxy(NULL, &anim); } SF_CATCH(exc3) { hr3 = E_FAIL; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "wic_proxy_cc", (int64_t)hr1, 0,
                    "n=%lx,m=%lx,a=%lx,s=%lx/%lx/%lx/%lx",
                    (unsigned long)hr0, (unsigned long)hr2, (unsigned long)hr3,
                    (unsigned long)exc0, (unsigned long)exc1, (unsigned long)exc2, (unsigned long)exc3);
    } else {
        sf_log_step(cfg, P, 0, st++, "wic_proxy_cc", 0, 0, "skip=1");
    }

    if (g_g.WICCreateColorTransform_Proxy && g_g.WicExtDllGetClassObject) {
        void *ct = NULL, *cf = NULL;
        HRESULT h0 = g_g.WICCreateColorTransform_Proxy(&ct);
        if (ct) ((P8IUnknown *)ct)->lpVtbl->Release((P8IUnknown *)ct);
        HRESULT h1 = g_g.WicExtDllGetClassObject(&kCLSID_BogusWic_, &kIID_IClassFactory_, &cf);
        if (cf) { ((P8IUnknown *)cf)->lpVtbl->Release((P8IUnknown *)cf); cf = NULL; }
        HRESULT h2 = g_g.WicExtDllGetClassObject(&kCLSID_WICImagingFactory_, &kIID_IClassFactory_, &cf);
        if (cf) ((P8IUnknown *)cf)->lpVtbl->Release((P8IUnknown *)cf);
        sf_log_step(cfg, P, 0, st++, "wic_proxy_ext", (int64_t)h0, 0,
                    "bog=%lx,fac=%lx", (unsigned long)h1, (unsigned long)h2);
    } else {
        sf_log_step(cfg, P, 0, st++, "wic_proxy_ext", 0, 0, "skip=1");
    }

    if (oldb) SelectObject(hdc, oldb);
    if (hbmp) DeleteObject(hbmp);
    if (hdc) DeleteDC(hdc);
}

static void w32u_gdi_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "w32u_gdi";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x6D100002ULL);

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbmp = make_dib_4x4(hdc, NULL);
    HGDIOBJ oldb = hbmp ? SelectObject(hdc, hbmp) : NULL;
    HRGN rgns[4] = { 0 };
    HCOLORSPACE css[4] = { 0 };
    HFONT fonts[4] = { 0 };
    HENHMETAFILE emfs[4] = { 0 };

    ULONG_PTR gp_tok = 0;
    int gp_ok = 0;
    void *gp_brushes[4] = { 0 };
    if (g_g.GdiplusStartup && g_g.GdiplusShutdown && g_g.GdipCreateLineBrush && g_g.GdipDeleteBrush) {
        GpStartupIn si = { 1, NULL, FALSE, FALSE };
        gp_ok = (g_g.GdiplusStartup(&gp_tok, &si, NULL) == 0);
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 7u;
        uint32_t s = sf_rng_u32(&r) % 4u;
        sf_set_ctx(cfg, P, seed, step, "gdi_s2");

        switch (op) {
        case 0: { /* win32u region create/combine/delete */
            int x1 = (int)(sf_rng_u32(&r) % 16u);
            int y1 = (int)(sf_rng_u32(&r) % 16u);
            if (!g_g.NtGdiCreateRectRgn || !g_g.NtGdiDeleteObjectApp) {
                sf_log_step(cfg, P, seed, step, "w32u_rgn_op", 0, 0, "skip=1");
            } else if (rgns[s]) {
                RECT bx = { 0, 0, 0, 0 };
                int t = g_g.NtGdiGetRgnBox ? g_g.NtGdiGetRgnBox(rgns[s], &bx) : 0;
                BOOL d = g_g.NtGdiDeleteObjectApp(rgns[s]);
                rgns[s] = NULL;
                sf_log_step(cfg, P, seed, step, "w32u_rgn_del", t, 0, "d=%d", d);
            } else {
                rgns[s] = g_g.NtGdiCreateRectRgn(x1, y1, x1 + 10, y1 + 10);
                sf_log_step(cfg, P, seed, step, "w32u_rgn_new", rgns[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 1: { /* color space lifecycle */
            DWORD intent = 1u + (sf_rng_u32(&r) % 4u);
            if (css[s]) {
                BOOL d = DeleteColorSpace(css[s]);
                css[s] = NULL;
                sf_log_step(cfg, P, seed, step, "cs_del", d, 0, "s=%u", s);
            } else {
                LOGCOLORSPACEW lcs;
                memset(&lcs, 0, sizeof(lcs));
                lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE */
                lcs.lcsVersion = 0x400;
                lcs.lcsSize = sizeof(lcs);
                lcs.lcsCSType = 0x73524742u;    /* LCS_sRGB */
                lcs.lcsIntent = intent;
                css[s] = CreateColorSpaceW(&lcs);
                sf_log_step(cfg, P, seed, step, "cs_new", css[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 2: { /* GDI font + glyph/ABC query */
            int h = -8 - (int)(sf_rng_u32(&r) % 16u);
            if (fonts[s]) {
                HGDIOBJ of = SelectObject(hdc, fonts[s]);
                INT w = 0;
                BOOL cw = GetCharWidth32W(hdc, 'M', 'M', &w);
                SelectObject(hdc, of);
                BOOL d = DeleteObject(fonts[s]);
                fonts[s] = NULL;
                sf_log_step(cfg, P, seed, step, "font_del", cw && d, 0, "w=%d", w > 0);
            } else {
                LOGFONTW lf;
                memset(&lf, 0, sizeof(lf));
                lf.lfHeight = h;
                lf.lfCharSet = DEFAULT_CHARSET;
                lstrcpynW(lf.lfFaceName, (s & 1u) ? L"Courier New" : L"Arial", LF_FACESIZE);
                fonts[s] = CreateFontIndirectW(&lf);
                sf_log_step(cfg, P, seed, step, "font_new", fonts[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 3: { /* EMF create / enum / delete */
            int sz = 10 + (int)(sf_rng_u32(&r) % 40u);
            if (emfs[s]) {
                int cnt = 0;
                RECT rc = { 0, 0, 50, 50 };
                BOOL en = EnumEnhMetaFile(hdc, emfs[s], p8r5_emf_enum_cb, &cnt, &rc);
                BOOL d = DeleteEnhMetaFile(emfs[s]);
                emfs[s] = NULL;
                sf_log_step(cfg, P, seed, step, "emf_enum_del", en && d, 0, "cnt=%d", cnt);
            } else {
                RECT rc = { 0, 0, 1000, 1000 };
                HDC mdc = CreateEnhMetaFileW(hdc, NULL, &rc, NULL);
                if (mdc) {
                    Rectangle(mdc, 0, 0, sz, sz);
                    emfs[s] = CloseEnhMetaFile(mdc);
                }
                sf_log_step(cfg, P, seed, step, "emf_new", emfs[s] != NULL, 0, "s=%u", s);
            }
            break;
        }
        case 4: { /* GDI+ LineBrush / PathGradient lifecycle */
            uint32_t kind = sf_rng_u32(&r) & 1u;
            if (!gp_ok) {
                sf_log_step(cfg, P, seed, step, "gp_brush_op", 0, 0, "skip=1");
            } else if (gp_brushes[s]) {
                GpStatus d = g_g.GdipDeleteBrush(gp_brushes[s]);
                gp_brushes[s] = NULL;
                sf_log_step(cfg, P, seed, step, "gp_brush_del", d, 0, "s=%u", s);
            } else if (kind == 0) {
                GpPointF a = { 0.0f, 0.0f }, b = { 16.0f, 16.0f };
                GpStatus st = g_g.GdipCreateLineBrush(&a, &b, 0xFF102030u, 0xFF405060u, 0, &gp_brushes[s]);
                sf_log_step(cfg, P, seed, step, "gp_line_new", st, 0, "s=%u", s);
            } else if (g_g.GdipCreatePathGradient) {
                GpPointF pts[3] = { {0, 0}, {12, 0}, {6, 12} };
                GpStatus st = g_g.GdipCreatePathGradient(pts, 3, 0, &gp_brushes[s]);
                sf_log_step(cfg, P, seed, step, "gp_pg_new", st, 0, "s=%u", s);
            } else {
                sf_log_step(cfg, P, seed, step, "gp_pg_new", 0, 0, "skip=1");
            }
            break;
        }
        case 5: { /* DIB pixel + bounds rect */
            int x = (int)(sf_rng_u32(&r) % 4u);
            int y = (int)(sf_rng_u32(&r) % 4u);
            COLORREF c = RGB((x * 50) & 0xFF, (y * 60) & 0xFF, (s * 40) & 0xFF);
            SetPixelV(hdc, x, y, c);
            COLORREF got = GetPixel(hdc, x, y);
            sf_log_step(cfg, P, seed, step, "gdi_pix_rw", got == c, 0, "c=%06lx", (unsigned long)got);
            break;
        }
        default: { /* msls31 geometry math step */
            LONG a = (LONG)(sf_rng_u32(&r) % 100u) - 50;
            LONG b = 1 + (LONG)(sf_rng_u32(&r) % 20u);
            LONG c = 1 + (LONG)(sf_rng_u32(&r) % 10u);
            if (!g_g.LsLwMultDivR) {
                sf_log_step(cfg, P, seed, step, "msls_math", 0, 0, "skip=1");
            } else {
                LONG res = g_g.LsLwMultDivR(a, b, c);
                sf_log_step(cfg, P, seed, step, "msls_math", res, 0, "");
            }
            break;
        }
        }
    }

    for (int i = 0; i < 4; i++) {
        if (gp_brushes[i] && g_g.GdipDeleteBrush) g_g.GdipDeleteBrush(gp_brushes[i]);
        if (emfs[i]) DeleteEnhMetaFile(emfs[i]);
        if (fonts[i]) DeleteObject(fonts[i]);
        if (css[i]) DeleteColorSpace(css[i]);
        if (rgns[i] && g_g.NtGdiDeleteObjectApp) g_g.NtGdiDeleteObjectApp(rgns[i]);
    }
    if (gp_ok && g_g.GdiplusShutdown) g_g.GdiplusShutdown(gp_tok);
    if (oldb) SelectObject(hdc, oldb);
    if (hbmp) DeleteObject(hbmp);
    if (hdc) DeleteDC(hdc);
}

/* Minimal valid WMF: METAHEADER (18 bytes) + META_EOF (6 bytes) */
static const uint8_t kSeedWmf[] = {
    0x01,0x00, 0x09,0x00, 0x00,0x03, /* mtType=1(mem), mtHeaderSize=9 words, mtVersion=0x0300 */
    0x0C,0x00,0x00,0x00,             /* mtSize=12 words (24 bytes) */
    0x00,0x00,                       /* mtNoObjects=0 */
    0x03,0x00,0x00,0x00,             /* mtMaxRecord=3 words */
    0x00,0x00,                       /* mtNoParameters=0 */
    0x03,0x00,0x00,0x00, 0x00,0x00   /* META_EOF: rdSize=3 words, rdFunction=0 */
};

/* Minimal valid static EMF: 88B EMR_HEADER + 24B EMR_RECTANGLE + 20B EMR_EOF = 132 bytes */
static const uint8_t kSeedEmf[132] = {
    /* EMR_HEADER (88 bytes) */
    0x01,0x00,0x00,0x00, 0x58,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x64,0x00,0x00,0x00, 0x64,0x00,0x00,0x00,
    0x20,0x45,0x4D,0x46, 0x00,0x00,0x01,0x00,
    0x84,0x00,0x00,0x00, 0x03,0x00,0x00,0x00,
    0x01,0x00, 0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x04,0x00,0x00, 0x00,0x03,0x00,0x00, 0x40,0x01,0x00,0x00, 0xF0,0x00,0x00,0x00,
    /* EMR_RECTANGLE (24 bytes) */
    0x2B,0x00,0x00,0x00, 0x18,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
    /* EMR_EOF (20 bytes) */
    0x0E,0x00,0x00,0x00, 0x14,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x14,0x00,0x00,0x00
};

/* Minimal EOT header (version 0x00020001, magic 0x504C) + minimal SFNT header (128 bytes) */
static const uint8_t kSeedEot[] = {
    0x80,0x00,0x00,0x00, /* EOTSize = 128 (sizeof(kSeedEot)) */
    0x1C,0x00,0x00,0x00, /* FontDataSize = 28 */
    0x01,0x00,0x02,0x00, /* Version = 0x00020001 */
    0x00,0x00,0x00,0x00, /* Flags = 0 */
    0,0,0,0,0,0,0,0,0,0, /* FontPANOSE[10] */
    0x01, 0x00,          /* Charset, Italic */
    0x90,0x01,0x00,0x00, /* Weight = 400 */
    0x00,0x00,           /* fsType = 0 (installable) */
    0x4C,0x50,           /* MagicNumber = 0x504C */
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, /* UnicodeRange1..4 */
    0,0,0,0, 0,0,0,0,    /* CodePageRange1..2 */
    0,0,0,0,             /* CheckSumAdjustment */
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, /* Reserved1..4 */
    0x00,0x00,           /* Padding1 */
    0x00,0x00, 0x00,0x00,/* FamilyNameSize=0, Pad2 */
    0x00,0x00, 0x00,0x00,/* StyleNameSize=0, Pad3 */
    0x00,0x00, 0x00,0x00,/* VersionNameSize=0, Pad4 */
    0x00,0x00, 0x00,0x00,/* FullNameSize=0, Pad5 */
    0x00,0x00,           /* RootStringSize=0 */
    /* Minimal 28-byte SFNT header (offsettable + 1 bogus table dir entry) */
    0x00,0x01,0x00,0x00, 0x00,0x01, 0x00,0x10, 0x00,0x00, 0x00,0x00,
    'h','e','a','d', 0,0,0,0, 0,0,0,0x1C, 0,0,0,0
};

static void w32u_gdi_stage3a(sf_config_t *cfg) {
    const char *P = "w32u_gdi";
    sf_rng_t r;
    sf_rng_seed(&r, 0x3A000002ULL ^ cfg->seed_start);
    uint32_t st = 1000;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbmp = make_dib_4x4(hdc, NULL);
    HGDIOBJ oldb = hbmp ? SelectObject(hdc, hbmp) : NULL;

    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        /* 1. Mutated EMF -> SetEnhMetaFileBits -> EnumEnhMetaFile */
        union { DWORD d[128]; uint8_t b[512]; } eu;
        memset(&eu, 0, sizeof(eu));
        memcpy(eu.b, kSeedEmf, sizeof(kSeedEmf));
        size_t elen = (i == 0) ? sizeof(kSeedEmf)
                               : sf_mutate_blob(&r, eu.b, sizeof(kSeedEmf), sizeof(eu.b));
        if (elen < sizeof(eu.b)) memset(eu.b + elen, 0, sizeof(eu.b) - elen);
        /* Clamp EMR_HEADER.nBytes / nRecords if present */
        if (elen >= 56) {
            uint32_t nbytes = 0, nrecs = 0;
            memcpy(&nbytes, eu.b + 48, 4);
            memcpy(&nrecs, eu.b + 52, 4);
            if (nbytes > elen) { nbytes = (uint32_t)elen; memcpy(eu.b + 48, &nbytes, 4); }
            if (nrecs > 32) { nrecs = 32; memcpy(eu.b + 52, &nrecs, 4); }
        }
        DWORD exc = 0;
        volatile HENHMETAFILE hemf = NULL;
        int ecnt = 0;
        sf_gle_arm();
        SF_TRY {
            hemf = SetEnhMetaFileBits((UINT)elen, eu.b);
            if (hemf) {
                RECT rc = { 0, 0, 16, 16 };
                EnumEnhMetaFile(hdc, hemf, p8r5_emf_enum_cb, &ecnt, &rc);
            }
        } SF_CATCH(exc) { hemf = NULL; } SF_TRY_END;
        DWORD ge = sf_gle_read();
        if (hemf) DeleteEnhMetaFile(hemf);
        sf_log_step(cfg, P, i + 1, st++, "mut_emf", hemf != NULL, ge, "el=%u,c=%d,seh=%lx", (unsigned)elen, ecnt, (unsigned long)exc);

        /* 2. Mutated WMF -> SetMetaFileBitsEx -> EnumMetaFile */
        uint8_t wbuf[128];
        memset(wbuf, 0, sizeof(wbuf));
        memcpy(wbuf, kSeedWmf, sizeof(kSeedWmf));
        size_t wlen = (i == 0) ? sizeof(kSeedWmf)
                               : sf_mutate_blob(&r, wbuf, sizeof(kSeedWmf), sizeof(wbuf));
        if (wlen < sizeof(wbuf)) memset(wbuf + wlen, 0, sizeof(wbuf) - wlen);
        if (wlen >= 10) {
            uint32_t mtsz = 0;
            memcpy(&mtsz, wbuf + 6, 4);
            if (mtsz > wlen / 2) { mtsz = (uint32_t)(wlen / 2); memcpy(wbuf + 6, &mtsz, 4); }
        }
        exc = 0;
        volatile HMETAFILE hwmf = NULL;
        int wcnt = 0;
        sf_gle_arm();
        SF_TRY {
            hwmf = SetMetaFileBitsEx((UINT)wlen, wbuf);
            if (hwmf) EnumMetaFile(hdc, hwmf, p8r5_wmf_enum_cb, (LPARAM)&wcnt);
        } SF_CATCH(exc) { hwmf = NULL; } SF_TRY_END;
        DWORD gw = sf_gle_read();
        if (hwmf) DeleteMetaFile(hwmf);
        sf_log_step(cfg, P, i + 1, st++, "mut_wmf", hwmf != NULL, gw, "wl=%u,c=%d,seh=%lx", (unsigned)wlen, wcnt, (unsigned long)exc);

        /* 3. Mutated EOT -> TTLoadEmbeddedFont */
        uint8_t tbuf[256];
        memset(tbuf, 0, sizeof(tbuf));
        memcpy(tbuf, kSeedEot, sizeof(kSeedEot));
        size_t tlen = (i == 0) ? sizeof(kSeedEot)
                               : sf_mutate_blob(&r, tbuf, sizeof(kSeedEot), sizeof(tbuf));
        if (tlen < sizeof(tbuf)) memset(tbuf + tlen, 0, sizeof(tbuf) - tlen);
        if (tlen >= 8) {
            uint32_t esz = 0, fsz = 0;
            memcpy(&esz, tbuf, 4);
            memcpy(&fsz, tbuf + 4, 4);
            if (esz > tlen) { esz = (uint32_t)tlen; memcpy(tbuf, &esz, 4); }
            if (fsz > tlen) { fsz = (uint32_t)tlen; memcpy(tbuf + 4, &fsz, 4); }
        }
        if (g_g.TTLoadEmbeddedFont && g_g.TTDeleteEmbeddedFont) {
            T2MemStream ms = { tbuf, tlen, 0 };
            HANDLE hfref = NULL;
            ULONG priv = 0, fstat = 0;
            exc = 0;
            volatile LONG tr = -1;
            SF_TRY {
                tr = g_g.TTLoadEmbeddedFont(&hfref, 0, &priv, 0, &fstat,
                                            (void *)p8r5_t2_read_cb, &ms,
                                            L"P8R5FuzzFont", NULL, NULL);
            } SF_CATCH(exc) { tr = -99; } SF_TRY_END;
            if (tr == 0 && hfref) g_g.TTDeleteEmbeddedFont(hfref, 0, &fstat);
            sf_log_step(cfg, P, i + 1, st++, "mut_eot", tr == 0 ? 0 : 1, 0,
                        "tl=%u,tr=%ld,seh=%lx", (unsigned)tlen, (long)tr, (unsigned long)exc);
        } else {
            sf_log_step(cfg, P, i + 1, st++, "mut_eot", 0, 0, "skip=1");
        }
    }

    if (oldb) SelectObject(hdc, oldb);
    if (hbmp) DeleteObject(hbmp);
    if (hdc) DeleteDC(hdc);
}

static DWORD WINAPI gdi_mt_worker(LPVOID arg) {
    MtStopCtx *c = (MtStopCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            HBITMAP bm = make_dib_4x4(dc, NULL);
            if (bm) {
                HGDIOBJ ob = SelectObject(dc, bm);
                SetPixel(dc, 1, 1, RGB(1, 2, 3));
                GetPixel(dc, 1, 1);
                SelectObject(dc, ob);
                DeleteObject(bm);
            }
            if (g_g.NtGdiCreateRectRgn && g_g.NtGdiDeleteObjectApp) {
                HRGN rg = g_g.NtGdiCreateRectRgn(0, 0, 8, 8);
                if (rg) g_g.NtGdiDeleteObjectApp(rg);
            }
            DeleteDC(dc);
        }
        if (g_g.LsLwMultDivR) g_g.LsLwMultDivR(7, 11, 3);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void w32u_gdi_stage3b(sf_config_t *cfg) {
    MtStopCtx ctx = { 0, 0 };
    HANDLE th[3] = { 0 };
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, gdi_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 3000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "w32u_gdi", 0, 9999, "mt_stress", 0, 0, "ok=%d", ctx.ops > 0);
}

/* ============================================================================
 * POOL 3: ctl_ui (10 target files)
 * ============================================================================ */

typedef int  (CALLBACK *P8DpaCmp)(void *, void *, LPARAM);
typedef int  (CALLBACK *P8DpaEnum)(void *, void *);
typedef void *(CALLBACK *P8DpaMerge)(UINT, void *, void *, LPARAM);

typedef struct CtlUiApi {
    /* comctl32 DPA/DSA/Str/FlatSB */
    void *(WINAPI *DPA_Create)(int);
    void *(WINAPI *DPA_CreateEx)(int, HANDLE);
    BOOL  (WINAPI *DPA_Destroy)(void *);
    BOOL  (WINAPI *DPA_Grow)(void *, int);
    void *(WINAPI *DPA_Clone)(void *, void *);
    void *(WINAPI *DPA_GetPtr)(void *, INT_PTR);
    int   (WINAPI *DPA_GetPtrIndex)(void *, const void *);
    int   (WINAPI *DPA_InsertPtr)(void *, int, void *);
    BOOL  (WINAPI *DPA_SetPtr)(void *, int, void *);
    void *(WINAPI *DPA_DeletePtr)(void *, int);
    BOOL  (WINAPI *DPA_DeleteAllPtrs)(void *);
    BOOL  (WINAPI *DPA_Sort)(void *, P8DpaCmp, LPARAM);
    int   (WINAPI *DPA_Search)(void *, void *, int, P8DpaCmp, LPARAM, UINT);
    void  (WINAPI *DPA_EnumCallback)(void *, P8DpaEnum, void *);
    BOOL  (WINAPI *DPA_Merge)(void *, void *, DWORD, P8DpaCmp, P8DpaMerge, LPARAM);
    void *(WINAPI *DSA_Create)(int, int);
    BOOL  (WINAPI *DSA_Destroy)(void *);
    BOOL  (WINAPI *DSA_GetItem)(void *, int, void *);
    void *(WINAPI *DSA_GetItemPtr)(void *, int);
    int   (WINAPI *DSA_InsertItem)(void *, int, void *);
    BOOL  (WINAPI *DSA_SetItem)(void *, int, void *);
    BOOL  (WINAPI *DSA_DeleteItem)(void *, int);
    BOOL  (WINAPI *DSA_DeleteAllItems)(void *);
    BOOL  (WINAPI *Str_SetPtrW)(LPWSTR *, LPCWSTR);
    BOOL  (WINAPI *InitializeFlatSB)(HWND);
    LONG  (WINAPI *UninitializeFlatSB)(HWND);
    int   (WINAPI *FlatSB_SetScrollInfo)(HWND, int, const SCROLLINFO *, BOOL);
    BOOL  (WINAPI *FlatSB_GetScrollInfo)(HWND, int, SCROLLINFO *);
    /* user32 msgbox timeout */
    int   (WINAPI *MessageBoxTimeoutW)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
} CtlUiApi;

static CtlUiApi g_ctl;

static void ctl_api_init(void) {
    memset(&g_ctl, 0, sizeof(g_ctl));
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES | ICC_UPDOWN_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    HMODULE hc = GetModuleHandleA("comctl32.dll");
    if (hc) {
#define CSYM(f) g_ctl.f = (void *)GetProcAddress(hc, #f)
        CSYM(DPA_Create);
        CSYM(DPA_CreateEx);
        CSYM(DPA_Destroy);
        CSYM(DPA_Grow);
        CSYM(DPA_Clone);
        CSYM(DPA_GetPtr);
        CSYM(DPA_GetPtrIndex);
        CSYM(DPA_InsertPtr);
        CSYM(DPA_SetPtr);
        CSYM(DPA_DeletePtr);
        CSYM(DPA_DeleteAllPtrs);
        CSYM(DPA_Sort);
        CSYM(DPA_Search);
        CSYM(DPA_EnumCallback);
        CSYM(DPA_Merge);
        CSYM(DSA_Create);
        CSYM(DSA_Destroy);
        CSYM(DSA_GetItem);
        CSYM(DSA_GetItemPtr);
        CSYM(DSA_InsertItem);
        CSYM(DSA_SetItem);
        CSYM(DSA_DeleteItem);
        CSYM(DSA_DeleteAllItems);
        CSYM(Str_SetPtrW);
        CSYM(InitializeFlatSB);
        CSYM(UninitializeFlatSB);
        CSYM(FlatSB_SetScrollInfo);
        CSYM(FlatSB_GetScrollInfo);
#undef CSYM
    }
    HMODULE hu = GetModuleHandleA("user32.dll");
    if (hu) g_ctl.MessageBoxTimeoutW = (void *)GetProcAddress(hu, "MessageBoxTimeoutW");
}

static int CALLBACK p8r5_dpa_cmp(void *a, void *b, LPARAM lp) {
    (void)lp;
    uintptr_t ua = (uintptr_t)a, ub = (uintptr_t)b;
    return (ua < ub) ? -1 : ((ua > ub) ? 1 : 0);
}

static int CALLBACK p8r5_dpa_enum(void *p, void *data) {
    uint32_t *acc = (uint32_t *)data;
    *acc = (*acc * 33u) ^ (uint32_t)(uintptr_t)p;
    return 1;
}

static void *CALLBACK p8r5_dpa_merge(UINT msg, void *p1, void *p2, LPARAM lp) {
    (void)lp;
    return (msg == DPAMM_INSERT) ? p2 : p1;
}

/* Minimal valid in-memory DLGTEMPLATE (non-visible WS_POPUP with 2 child controls: button id=101, static id=102) */
#pragma pack(push, 2)
typedef struct P8DlgTpl {
    DLGTEMPLATE hdr;
    WORD menu;
    WORD cls;
    WORD title;
    /* Item 1 (aligned to DWORD: hdr=18 + 6 = 24, already DWORD aligned) */
    DLGITEMTEMPLATE it1;
    WORD it1_cls_ff;
    WORD it1_cls_atom;
    WORD it1_txt;
    WORD it1_extra;
    /* Item 2 (it1=18 + 8 = 26 -> pad 2 bytes to DWORD align) */
    WORD pad1;
    DLGITEMTEMPLATE it2;
    WORD it2_cls_ff;
    WORD it2_cls_atom;
    WORD it2_txt;
    WORD it2_extra;
} P8DlgTpl;
#pragma pack(pop)

typedef union P8DlgTplAligned {
    DWORD    _align;
    P8DlgTpl t;
} P8DlgTplAligned;

static void init_seed_dlgtpl(P8DlgTplAligned *u) {
    memset(u, 0, sizeof(*u));
    P8DlgTpl *t = &u->t;
    t->hdr.style = WS_POPUP | WS_CAPTION; /* NEVER WS_VISIBLE */
    t->hdr.cdit = 2;
    t->hdr.cx = 120;
    t->hdr.cy = 80;
    t->it1.style = WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX;
    t->it1.x = 5; t->it1.y = 5; t->it1.cx = 50; t->it1.cy = 14;
    t->it1.id = 101;
    t->it1_cls_ff = 0xFFFF; t->it1_cls_atom = 0x0080; /* Button */
    t->it2.style = WS_CHILD;
    t->it2.x = 5; t->it2.y = 25; t->it2.cx = 60; t->it2.cy = 14;
    t->it2.id = 102;
    t->it2_cls_ff = 0xFFFF; t->it2_cls_atom = 0x0082; /* Static */
}

static size_t dlg_skip_sz_or_ord(const uint8_t *b, size_t pos, size_t limit) {
    if (pos + 2 > limit) return limit;
    uint16_t w = 0;
    memcpy(&w, b + pos, 2);
    if (w == 0xFFFFu) return (pos + 4 <= limit) ? pos + 4 : limit;
    while (pos + 2 <= limit) {
        memcpy(&w, b + pos, 2);
        pos += 2;
        if (w == 0) return pos;
    }
    return limit;
}

/* Bound mutated DLGTEMPLATE/DLGTEMPLATEEX inside b[cap] so CreateDialogIndirectParamW never reads OOB */
static void sanitize_mut_dlgtpl(uint8_t *b, size_t cap) {
    size_t limit = cap - 32;
    memset(b + limit, 0, 32);
    uint16_t sig = 0;
    memcpy(&sig, b + 2, 2);
    int is_ex = (sig == 0xFFFFu);
    size_t sty_off = is_ex ? 12u : 0u;
    size_t cdit_off = is_ex ? 16u : 8u;
    uint32_t sty = 0;
    uint16_t cdit = 0;
    memcpy(&sty, b + sty_off, 4);
    sty &= ~WS_VISIBLE;
    memcpy(b + sty_off, &sty, 4);
    memcpy(&cdit, b + cdit_off, 2);
    if (cdit > 4) cdit = 4;

    size_t pos = is_ex ? 26u : 18u;
    pos = dlg_skip_sz_or_ord(b, pos, limit); /* menu */
    pos = dlg_skip_sz_or_ord(b, pos, limit); /* class */
    pos = dlg_skip_sz_or_ord(b, pos, limit); /* title */
    if (sty & (DS_SETFONT | DS_SHELLFONT)) {
        pos += is_ex ? 6u : 2u;
        if (pos > limit) pos = limit;
        pos = dlg_skip_sz_or_ord(b, pos, limit); /* typeface */
    }

    uint16_t safe_items = 0;
    size_t item_hdr = is_ex ? 24u : 18u;
    for (uint16_t k = 0; k < cdit; k++) {
        pos = (pos + 3u) & ~3u;
        if (pos + item_hdr + 8u > limit) break;
        /* Strip WS_VISIBLE from child item style too */
        size_t isty_off = is_ex ? (pos + 8u) : pos;
        uint32_t isty = 0;
        memcpy(&isty, b + isty_off, 4);
        isty &= ~WS_VISIBLE;
        memcpy(b + isty_off, &isty, 4);
        pos += item_hdr;
        pos = dlg_skip_sz_or_ord(b, pos, limit); /* class */
        pos = dlg_skip_sz_or_ord(b, pos, limit); /* title */
        if (pos + 2u > limit) break;
        uint16_t extra = 0;
        memcpy(&extra, b + pos, 2);
        if (extra > 16u || pos + 2u + extra > limit) {
            extra = 0;
            memcpy(b + pos, &extra, 2);
        }
        pos += 2u + extra;
        safe_items++;
    }
    memcpy(b + cdit_off, &safe_items, 2);
}

static void ctl_ui_stage1(sf_config_t *cfg) {
    const char *P = "ctl_ui";
    uint32_t st = 0;
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND par = make_hidden_wnd();

    /* 1. dpa.cpp: DPA_* + DSA_* + Str_SetPtrW */
    if (g_ctl.DPA_Create && g_ctl.DPA_InsertPtr && g_ctl.DPA_GetPtr && g_ctl.DPA_SetPtr &&
        g_ctl.DPA_Sort && g_ctl.DPA_Search && g_ctl.DPA_DeletePtr && g_ctl.DPA_Clone &&
        g_ctl.DPA_EnumCallback && g_ctl.DPA_Merge && g_ctl.DPA_Destroy) {
        void *d = g_ctl.DPA_CreateEx ? g_ctl.DPA_CreateEx(4, NULL) : g_ctl.DPA_Create(4);
        BOOL gr = g_ctl.DPA_Grow ? g_ctl.DPA_Grow(d, 8) : TRUE;
        int i0 = g_ctl.DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)30);
        int i1 = g_ctl.DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)10);
        int i2 = g_ctl.DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)20);
        BOOL sp0 = g_ctl.DPA_SetPtr(d, 2, (void *)(uintptr_t)25);
        void *gp0 = g_ctl.DPA_GetPtr(d, 2);
        BOOL so = g_ctl.DPA_Sort(d, p8r5_dpa_cmp, 0);
        int f = g_ctl.DPA_Search(d, (void *)(uintptr_t)25, 0, p8r5_dpa_cmp, 0, DPAS_SORTED);
        int idx = g_ctl.DPA_GetPtrIndex ? g_ctl.DPA_GetPtrIndex(d, (void *)(uintptr_t)30) : -1;
        uint32_t acc = 0;
        g_ctl.DPA_EnumCallback(d, p8r5_dpa_enum, &acc);
        void *cl = g_ctl.DPA_Clone(d, NULL);
        BOOL mg = cl ? g_ctl.DPA_Merge(d, cl, DPAM_NORMAL, p8r5_dpa_cmp, p8r5_dpa_merge, 0) : FALSE;
        void *delp = g_ctl.DPA_DeletePtr(d, 1);
        BOOL da = g_ctl.DPA_DeleteAllPtrs ? g_ctl.DPA_DeleteAllPtrs(d) : TRUE;
        BOOL d1 = g_ctl.DPA_Destroy(d);
        BOOL d2 = cl ? g_ctl.DPA_Destroy(cl) : FALSE;
        BOOL dn = g_ctl.DPA_Destroy(NULL);
        sf_log_step(cfg, P, 0, st++, "dpa_basic", gr && sp0 && so && da && d1 && d2, 0,
                    "i=%d/%d/%d,gp=%lu,f=%d,idx=%d,acc=%lu,mg=%d,dp=%lu,dn=%d",
                    i0, i1, i2, (unsigned long)(uintptr_t)gp0, f, idx, (unsigned long)acc, mg,
                    (unsigned long)(uintptr_t)delp, dn);
    } else {
        sf_log_step(cfg, P, 0, st++, "dpa_basic", 0, 0, "skip=1");
    }

    if (g_ctl.DSA_Create && g_ctl.DSA_InsertItem && g_ctl.DSA_GetItem &&
        g_ctl.DSA_SetItem && g_ctl.DSA_DeleteItem && g_ctl.DSA_Destroy) {
        void *dsa = g_ctl.DSA_Create(sizeof(DWORD), 4);
        DWORD v1 = 0x1111u, v2 = 0x2222u, v3 = 0x3333u, got = 0;
        int a0 = g_ctl.DSA_InsertItem(dsa, 0x7FFFFFFF, &v1);
        int a1 = g_ctl.DSA_InsertItem(dsa, 0x7FFFFFFF, &v2);
        BOOL s0 = g_ctl.DSA_SetItem(dsa, 0, &v3);
        BOOL g0 = g_ctl.DSA_GetItem(dsa, 0, &got);
        void *ip = g_ctl.DSA_GetItemPtr ? g_ctl.DSA_GetItemPtr(dsa, 1) : NULL;
        DWORD got1 = ip ? *(DWORD *)ip : 0;
        BOOL del = g_ctl.DSA_DeleteItem(dsa, 0);
        BOOL da = g_ctl.DSA_DeleteAllItems ? g_ctl.DSA_DeleteAllItems(dsa) : TRUE;
        BOOL dd = g_ctl.DSA_Destroy(dsa);
        BOOL ddn = g_ctl.DSA_Destroy(NULL);
        sf_log_step(cfg, P, 0, st++, "dsa_basic", s0 && g0 && del && da && dd, 0,
                    "a=%d/%d,g=%lx/%lx,dn=%d", a0, a1, (unsigned long)got, (unsigned long)got1, ddn);
    } else {
        sf_log_step(cfg, P, 0, st++, "dsa_basic", 0, 0, "skip=1");
    }

    if (g_ctl.Str_SetPtrW) {
        LPWSTR sp = NULL;
        BOOL r1 = g_ctl.Str_SetPtrW(&sp, L"hello");
        uint64_t h = sp ? sf_hash_bytes(sp, 5 * sizeof(WCHAR)) : 0;
        BOOL r2 = g_ctl.Str_SetPtrW(&sp, NULL);
        sf_log_step(cfg, P, 0, st++, "dpa_strset", r1 && r2, 0, "null=%d,h=%016llx", sp == NULL, (unsigned long long)h);
    } else {
        sf_log_step(cfg, P, 0, st++, "dpa_strset", 0, 0, "skip=1");
    }

    /* 2. msgbox.cpp: strictly NON-BLOCKING invalid-arg / invalid-style probes ONLY! */
    {
        sf_gle_arm();
        int m1 = MessageBoxW(NULL, L"t", L"c", 0x00000007u); /* invalid MB_TYPEMASK */
        DWORD g1 = sf_gle_read();
        sf_gle_arm();
        int m2 = MessageBoxA(NULL, "t", "c", 0x0000000Fu); /* invalid MB_TYPEMASK */
        DWORD g2 = sf_gle_read();
        sf_gle_arm();
        int m3 = MessageBoxExW(NULL, L"t", L"c", 0x00000008u, 0);
        DWORD g3 = sf_gle_read();
        sf_gle_arm();
        int m4 = MessageBoxW((HWND)(uintptr_t)0xDEAD1234u, L"t", L"c", MB_OK);
        DWORD g4 = sf_gle_read();
        sf_gle_arm();
        volatile int m5 = -1;
        DWORD exc = 0;
        SF_TRY { m5 = MessageBoxIndirectW(NULL); } SF_CATCH(exc) { m5 = -2; } SF_TRY_END;
        DWORD g5 = sf_gle_read();
        MSGBOXPARAMSW badp;
        memset(&badp, 0, sizeof(badp));
        badp.cbSize = 4;
        badp.dwStyle = 0x00000007u;
        sf_gle_arm();
        int m6 = MessageBoxIndirectW(&badp);
        DWORD g6 = sf_gle_read();
        int m7 = g_ctl.MessageBoxTimeoutW ? g_ctl.MessageBoxTimeoutW(NULL, L"t", L"c", 0x0000000Au, 0, 10) : 0;
        sf_log_step(cfg, P, 0, st++, "msgbox_invalid", m1 | m2 | m3 | m4 | m6 | m7, g1,
                    "g=%lu/%lu/%lu/%lu/%lu,m5=%d,s=%lx",
                    (unsigned long)g2, (unsigned long)g3, (unsigned long)g4,
                    (unsigned long)g5, (unsigned long)g6, m5, (unsigned long)exc);
    }

    /* 3. dialog.cpp: modeless CreateDialogIndirectParamW ONLY */
    {
        P8DlgTplAligned tpl;
        init_seed_dlgtpl(&tpl);
        sf_gle_arm();
        HWND dlg = CreateDialogIndirectParamW(hi, &tpl.t.hdr, par, p8r5_dlgproc, 0);
        DWORD gd = sf_gle_read();
        BOOL stx = dlg ? SetDlgItemTextW(dlg, 102, L"42") : FALSE;
        BOOL ok_int = FALSE;
        UINT iv = dlg ? GetDlgItemInt(dlg, 102, &ok_int, FALSE) : 0;
        BOOL chk = dlg ? CheckDlgButton(dlg, 101, BST_CHECKED) : FALSE;
        UINT isc = dlg ? IsDlgButtonChecked(dlg, 101) : 0;
        RECT mr = { 0, 0, 10, 10 };
        BOOL mdr = dlg ? MapDialogRect(dlg, &mr) : FALSE;
        MSG msg;
        memset(&msg, 0, sizeof(msg));
        msg.hwnd = dlg;
        msg.message = WM_NULL;
        BOOL idm = dlg ? IsDialogMessageW(dlg, &msg) : FALSE;
        sf_log_step(cfg, P, 0, st++, "dlg_modeless", dlg != NULL, gd,
                    "stx=%d,iv=%u,ok=%d,chk=%d/%u,mdr=%d,idm=%d",
                    stx, iv, ok_int, chk, isc, mdr, idm);
        if (dlg) DestroyWindow(dlg);
    }

    /* 4. combobox.cpp */
    {
        HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST | CBS_SORT,
                                  0, 0, 100, 100, par, (HMENU)10, hi, NULL);
        LRESULT a1 = cb ? SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"Beta") : -1;
        LRESULT a2 = cb ? SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"Alpha") : -1;
        LRESULT cnt = cb ? SendMessageW(cb, CB_GETCOUNT, 0, 0) : -1;
        LRESULT sel = cb ? SendMessageW(cb, CB_SETCURSEL, 0, 0) : -1;
        WCHAR buf[32] = { 0 };
        LRESULT len = cb ? SendMessageW(cb, CB_GETLBTEXT, 0, (LPARAM)buf) : -1;
        COMBOBOXINFO cbi;
        memset(&cbi, 0, sizeof(cbi));
        cbi.cbSize = sizeof(cbi);
        BOOL gcbi = cb ? GetComboBoxInfo(cb, &cbi) : FALSE;
        sf_log_step(cfg, P, 0, st++, "combo_basic", cb != NULL && gcbi, 0,
                    "a=%lld/%lld,c=%lld,s=%lld,l=%lld,h=%016llx",
                    (long long)a1, (long long)a2, (long long)cnt, (long long)sel, (long long)len,
                    (unsigned long long)sf_hash_bytes(buf, (len > 0 ? (size_t)len : 0) * sizeof(WCHAR)));
        if (cb) DestroyWindow(cb);
    }

    /* 5. stdctrls.cpp: EDIT, LISTBOX, BUTTON, Caret */
    {
        HWND ed = CreateWindowExW(0, L"EDIT", L"Hello", WS_CHILD | ES_MULTILINE, 0, 0, 100, 40, par, (HMENU)11, hi, NULL);
        SendMessageW(ed, EM_SETSEL, 0, 5);
        SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"World!");
        DWORD s0 = 0, s1 = 0;
        SendMessageW(ed, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
        WCHAR eb[32] = { 0 };
        int gl = GetWindowTextW(ed, eb, 32);
        LRESULT mod = SendMessageW(ed, EM_GETMODIFY, 0, 0);

        HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_SORT, 0, 0, 80, 60, par, (HMENU)12, hi, NULL);
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"Two");
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"One");
        SendMessageW(lb, LB_SETCURSEL, 0, 0);
        LRESULT lcnt = SendMessageW(lb, LB_GETCOUNT, 0, 0);

        HWND bn = CreateWindowExW(0, L"BUTTON", L"Chk", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 60, 20, par, (HMENU)13, hi, NULL);
        SendMessageW(bn, BM_SETCHECK, BST_CHECKED, 0);
        LRESULT bchk = SendMessageW(bn, BM_GETCHECK, 0, 0);

        BOOL cc = CreateCaret(par, NULL, 2, 12);
        BOOL scp = cc ? SetCaretPos(7, 9) : FALSE;
        POINT cp = { -1, -1 };
        BOOL gcp = cc ? GetCaretPos(&cp) : FALSE;
        BOOL dc = cc ? DestroyCaret() : FALSE;

        sf_log_step(cfg, P, 0, st++, "stdctrls_basic", gl, 0,
                    "sel=%lu:%lu,mod=%lld,lb=%lld,b=%lld,car=%d/%d/%d/%d:%ld,%ld,h=%016llx",
                    (unsigned long)s0, (unsigned long)s1, (long long)mod, (long long)lcnt, (long long)bchk,
                    cc, scp, gcp, dc, (long)cp.x, (long)cp.y,
                    (unsigned long long)sf_hash_bytes(eb, (size_t)gl * sizeof(WCHAR)));
        if (bn) DestroyWindow(bn);
        if (lb) DestroyWindow(lb);
        if (ed) DestroyWindow(ed);
    }

    /* 6. scrollbar.cpp: SCROLLBAR + FlatSB */
    {
        HWND sb = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_HORZ, 0, 0, 100, 16, par, (HMENU)14, hi, NULL);
        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0; si.nMax = 100; si.nPage = 10; si.nPos = 25;
        SendMessageW(sb, SBM_SETSCROLLINFO, FALSE, (LPARAM)&si);
        SCROLLINFO got;
        memset(&got, 0, sizeof(got));
        got.cbSize = sizeof(got);
        got.fMask = SIF_ALL;
        BOOL gs = (BOOL)SendMessageW(sb, SBM_GETSCROLLINFO, 0, (LPARAM)&got);
        int fsb_ok = 0;
        if (g_ctl.InitializeFlatSB && g_ctl.FlatSB_SetScrollInfo && g_ctl.FlatSB_GetScrollInfo && g_ctl.UninitializeFlatSB) {
            if (g_ctl.InitializeFlatSB(par)) {
                g_ctl.FlatSB_SetScrollInfo(par, SB_HORZ, &si, FALSE);
                SCROLLINFO fg;
                memset(&fg, 0, sizeof(fg));
                fg.cbSize = sizeof(fg);
                fg.fMask = SIF_POS;
                if (g_ctl.FlatSB_GetScrollInfo(par, SB_HORZ, &fg) && fg.nPos == 25) fsb_ok = 1;
                g_ctl.UninitializeFlatSB(par);
            }
        }
        sf_log_step(cfg, P, 0, st++, "scrollbar_basic", gs, 0,
                    "min=%d,max=%d,pg=%u,pos=%d,fsb=%d", got.nMin, got.nMax, got.nPage, got.nPos, fsb_ok);
        if (sb) DestroyWindow(sb);
    }

    /* 7. statusbar.cpp */
    {
        HWND stb = CreateStatusWindowW(WS_CHILD, L"Ready", par, 15);
        int parts[2] = { 50, -1 };
        BOOL sp = stb ? (BOOL)SendMessageW(stb, SB_SETPARTS, 2, (LPARAM)parts) : FALSE;
        BOOL st1 = stb ? (BOOL)SendMessageW(stb, SB_SETTEXTW, 1, (LPARAM)L"Part1") : FALSE;
        WCHAR txt[32] = { 0 };
        LRESULT tl = stb ? SendMessageW(stb, SB_GETTEXTW, 1, (LPARAM)txt) : 0;
        SendMessageW(stb, SB_SIMPLE, TRUE, 0);
        LRESULT simp = stb ? SendMessageW(stb, SB_ISSIMPLE, 0, 0) : 0;
        SendMessageW(stb, SB_SIMPLE, FALSE, 0);
        sf_log_step(cfg, P, 0, st++, "statusbar_basic", stb != NULL && sp && st1, 0,
                    "len=%u,simp=%lld,h=%016llx", (unsigned)(tl & 0xFFFFu), (long long)simp,
                    (unsigned long long)sf_hash_bytes(txt, (size_t)(tl & 0xFFFFu) * sizeof(WCHAR)));
        if (stb) DestroyWindow(stb);
    }

    /* 8. toolbar.cpp */
    {
        HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL, WS_CHILD, 0, 0, 120, 28, par, (HMENU)16, hi, NULL);
        LRESULT cnt = -1, c2i = -1, en = -1, chk = -1;
        if (tb) {
            SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
            TBBUTTON btns[2];
            memset(btns, 0, sizeof(btns));
            btns[0].idCommand = 201; btns[0].fsState = TBSTATE_ENABLED; btns[0].fsStyle = TBSTYLE_BUTTON;
            btns[1].idCommand = 202; btns[1].fsState = TBSTATE_ENABLED; btns[1].fsStyle = TBSTYLE_CHECK;
            SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)btns);
            cnt = SendMessageW(tb, TB_BUTTONCOUNT, 0, 0);
            c2i = SendMessageW(tb, TB_COMMANDTOINDEX, 202, 0);
            SendMessageW(tb, TB_CHECKBUTTON, 202, TRUE);
            chk = SendMessageW(tb, TB_ISBUTTONCHECKED, 202, 0);
            SendMessageW(tb, TB_ENABLEBUTTON, 201, FALSE);
            en = SendMessageW(tb, TB_ISBUTTONENABLED, 201, 0);
        }
        sf_log_step(cfg, P, 0, st++, "toolbar_basic", tb != NULL, 0,
                    "cnt=%lld,idx=%lld,chk=%lld,en=%lld",
                    (long long)cnt, (long long)c2i, (long long)chk, (long long)en);
        if (tb) DestroyWindow(tb);
    }

    /* 9. updown.cpp */
    {
        HWND ud = CreateUpDownControl(WS_CHILD | UDS_SETBUDDYINT, 0, 0, 20, 20, par, 17, hi, NULL, 100, 0, 42);
        LRESULT p0 = ud ? SendMessageW(ud, UDM_GETPOS32, 0, 0) : -1;
        if (ud) {
            SendMessageW(ud, UDM_SETRANGE32, -50, 500);
            SendMessageW(ud, UDM_SETPOS32, 0, 123);
            SendMessageW(ud, UDM_SETBASE, 16, 0);
        }
        LRESULT p1 = ud ? SendMessageW(ud, UDM_GETPOS32, 0, 0) : -1;
        LRESULT base = ud ? SendMessageW(ud, UDM_GETBASE, 0, 0) : -1;
        int lo = 0, hi_r = 0;
        if (ud) SendMessageW(ud, UDM_GETRANGE32, (WPARAM)&lo, (LPARAM)&hi_r);
        sf_log_step(cfg, P, 0, st++, "updown_basic", ud != NULL, 0,
                    "p0=%lld,p1=%lld,b=%lld,r=%d:%d", (long long)p0, (long long)p1, (long long)base, lo, hi_r);
        if (ud) DestroyWindow(ud);
    }

    /* 10. propsheet.cpp: page create/destroy + NULL PropertySheetW only (NEVER modal UI!) */
    {
        P8DlgTplAligned tpl;
        init_seed_dlgtpl(&tpl);
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
        psp.hInstance = hi;
        psp.pResource = &tpl.t.hdr;
        psp.pszTitle = L"Page1";
        psp.pfnDlgProc = p8r5_dlgproc;
        HPROPSHEETPAGE hp = CreatePropertySheetPageW(&psp);
        BOOL dp = hp ? DestroyPropertySheetPage(hp) : FALSE;
        DWORD exc0 = 0, exc1 = 0;
        volatile HPROPSHEETPAGE hbad = NULL;
        volatile INT_PTR psn = 0;
        SF_TRY { hbad = CreatePropertySheetPageW(NULL); } SF_CATCH(exc0) { hbad = NULL; } SF_TRY_END;
        SF_TRY { psn = PropertySheetW(NULL); } SF_CATCH(exc1) { psn = -2; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "propsheet_page", hp != NULL && dp, 0,
                    "bad=%d,psn=%lld,s=%lx/%lx", hbad != NULL, (long long)psn,
                    (unsigned long)exc0, (unsigned long)exc1);
    }

    if (par) DestroyWindow(par);
}

static void ctl_ui_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "ctl_ui";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0xC7100003ULL);

    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND par = make_hidden_wnd();
    HWND cb  = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 80, 80, par, (HMENU)20, hi, NULL);
    HWND ed  = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_MULTILINE, 0, 0, 80, 40, par, (HMENU)21, hi, NULL);
    HWND lb  = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 80, 60, par, (HMENU)22, hi, NULL);
    HWND sb  = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_HORZ, 0, 0, 80, 16, par, (HMENU)23, hi, NULL);
    HWND stb = CreateStatusWindowW(WS_CHILD, L"", par, 24);
    HWND tb  = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL, WS_CHILD, 0, 0, 100, 24, par, (HMENU)25, hi, NULL);
    HWND ud  = CreateUpDownControl(WS_CHILD, 0, 0, 20, 20, par, 26, hi, NULL, 100, 0, 10);
    if (tb) SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);

    void *dpa = g_ctl.DPA_Create ? g_ctl.DPA_Create(4) : NULL;
    void *dsa = g_ctl.DSA_Create ? g_ctl.DSA_Create(sizeof(DWORD), 4) : NULL;
    HPROPSHEETPAGE pages[2] = { 0, 0 };
    P8DlgTplAligned tpl;
    init_seed_dlgtpl(&tpl);

    static const WCHAR *const kWords[4] = { L"alpha", L"beta", L"gamma", L"delta" };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 9u;
        uint32_t v  = sf_rng_u32(&r);
        sf_set_ctx(cfg, P, seed, step, "ctl_s2");

        switch (op) {
        case 0: { /* DPA ops */
            if (!dpa || !g_ctl.DPA_InsertPtr || !g_ctl.DPA_DeletePtr || !g_ctl.DPA_Sort) {
                sf_log_step(cfg, P, seed, step, "dpa_s2", 0, 0, "skip=1");
            } else if ((v & 3u) == 0) {
                int idx = g_ctl.DPA_InsertPtr(dpa, 0x7FFFFFFF, (void *)(uintptr_t)(1u + (v % 100u)));
                sf_log_step(cfg, P, seed, step, "dpa_ins", idx, 0, "");
            } else if ((v & 3u) == 1) {
                BOOL so = g_ctl.DPA_Sort(dpa, p8r5_dpa_cmp, 0);
                sf_log_step(cfg, P, seed, step, "dpa_sort", so, 0, "");
            } else {
                void *dp = g_ctl.DPA_DeletePtr(dpa, 0);
                sf_log_step(cfg, P, seed, step, "dpa_del", dp != NULL, 0, "");
            }
            break;
        }
        case 1: { /* DSA ops */
            if (!dsa || !g_ctl.DSA_InsertItem || !g_ctl.DSA_DeleteItem || !g_ctl.DSA_GetItem) {
                sf_log_step(cfg, P, seed, step, "dsa_s2", 0, 0, "skip=1");
            } else if (v & 1u) {
                DWORD item = v & 0xFFFFu;
                int idx = g_ctl.DSA_InsertItem(dsa, 0x7FFFFFFF, &item);
                sf_log_step(cfg, P, seed, step, "dsa_ins", idx, 0, "");
            } else {
                DWORD got = 0;
                BOOL g = g_ctl.DSA_GetItem(dsa, 0, &got);
                BOOL d = g_ctl.DSA_DeleteItem(dsa, 0);
                sf_log_step(cfg, P, seed, step, "dsa_pop", g && d, 0, "v=%lu", (unsigned long)got);
            }
            break;
        }
        case 2: { /* ComboBox state machine */
            LRESULT cnt = SendMessageW(cb, CB_GETCOUNT, 0, 0);
            if ((v & 1u) || cnt == 0) {
                LRESULT idx = SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)kWords[v & 3u]);
                SendMessageW(cb, CB_SETITEMDATA, (WPARAM)idx, (LPARAM)(v & 0xFFu));
                sf_log_step(cfg, P, seed, step, "cb_add", (int64_t)idx, 0, "");
            } else {
                LRESULT sel = SendMessageW(cb, CB_SETCURSEL, (WPARAM)(v % (uint32_t)cnt), 0);
                LRESULT dat = SendMessageW(cb, CB_GETITEMDATA, (WPARAM)sel, 0);
                LRESULT rem = SendMessageW(cb, CB_DELETESTRING, 0, 0);
                sf_log_step(cfg, P, seed, step, "cb_del", (int64_t)rem, 0, "d=%lld", (long long)dat);
            }
            break;
        }
        case 3: { /* Edit state machine */
            if (v & 1u) {
                SendMessageW(ed, EM_SETSEL, 0, -1);
                SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)kWords[v & 3u]);
            } else {
                SendMessageW(ed, EM_UNDO, 0, 0);
            }
            LRESULT lc = SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
            int len = GetWindowTextLengthW(ed);
            sf_log_step(cfg, P, seed, step, "ed_op", len, 0, "lc=%lld", (long long)lc);
            break;
        }
        case 4: { /* ListBox state machine */
            LRESULT cnt = SendMessageW(lb, LB_GETCOUNT, 0, 0);
            if ((v & 1u) || cnt == 0) {
                LRESULT idx = SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)kWords[v & 3u]);
                sf_log_step(cfg, P, seed, step, "lb_add", (int64_t)idx, 0, "");
            } else {
                LRESULT rem = SendMessageW(lb, LB_DELETESTRING, 0, 0);
                sf_log_step(cfg, P, seed, step, "lb_del", (int64_t)rem, 0, "");
            }
            break;
        }
        case 5: { /* ScrollBar state machine */
            int pos = (int)(v % 101u);
            SendMessageW(sb, SBM_SETRANGE, 0, 100);
            SendMessageW(sb, SBM_SETPOS, (WPARAM)pos, FALSE);
            LRESULT gp = SendMessageW(sb, SBM_GETPOS, 0, 0);
            sf_log_step(cfg, P, seed, step, "sb_pos", (int64_t)gp, 0, "");
            break;
        }
        case 6: { /* StatusBar + Toolbar state machine */
            if (v & 1u) {
                int parts[2] = { 40, -1 };
                SendMessageW(stb, SB_SETPARTS, 2, (LPARAM)parts);
                SendMessageW(stb, SB_SETTEXTW, v & 1u, (LPARAM)kWords[(v >> 2) & 3u]);
                LRESULT tl = SendMessageW(stb, SB_GETTEXTLENGTHW, v & 1u, 0);
                sf_log_step(cfg, P, seed, step, "stb_set", (int64_t)(tl & 0xFFFFu), 0, "");
            } else {
                LRESULT cnt = SendMessageW(tb, TB_BUTTONCOUNT, 0, 0);
                if (cnt < 4) {
                    TBBUTTON b;
                    memset(&b, 0, sizeof(b));
                    b.idCommand = 300 + (int)cnt;
                    b.fsState = TBSTATE_ENABLED;
                    b.fsStyle = TBSTYLE_BUTTON;
                    SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
                } else {
                    SendMessageW(tb, TB_DELETEBUTTON, 0, 0);
                }
                sf_log_step(cfg, P, seed, step, "tb_op", (int64_t)SendMessageW(tb, TB_BUTTONCOUNT, 0, 0), 0, "");
            }
            break;
        }
        case 7: { /* UpDown state machine */
            int pos = (int)(v % 101u);
            SendMessageW(ud, UDM_SETPOS32, 0, pos);
            LRESULT gp = SendMessageW(ud, UDM_GETPOS32, 0, 0);
            sf_log_step(cfg, P, seed, step, "ud_pos", (int64_t)gp, 0, "");
            break;
        }
        default: { /* PropSheetPage create / destroy */
            uint32_t slot = v & 1u;
            if (pages[slot]) {
                BOOL d = DestroyPropertySheetPage(pages[slot]);
                pages[slot] = NULL;
                sf_log_step(cfg, P, seed, step, "psp_del", d, 0, "s=%u", slot);
            } else {
                PROPSHEETPAGEW psp;
                memset(&psp, 0, sizeof(psp));
                psp.dwSize = sizeof(psp);
                psp.dwFlags = PSP_DLGINDIRECT;
                psp.hInstance = hi;
                psp.pResource = &tpl.t.hdr;
                psp.pfnDlgProc = p8r5_dlgproc;
                pages[slot] = CreatePropertySheetPageW(&psp);
                sf_log_step(cfg, P, seed, step, "psp_new", pages[slot] != NULL, 0, "s=%u", slot);
            }
            break;
        }
        }
    }

    for (int i = 0; i < 2; i++)
        if (pages[i]) DestroyPropertySheetPage(pages[i]);
    if (dsa && g_ctl.DSA_Destroy) g_ctl.DSA_Destroy(dsa);
    if (dpa && g_ctl.DPA_Destroy) g_ctl.DPA_Destroy(dpa);
    if (ud) DestroyWindow(ud);
    if (tb) DestroyWindow(tb);
    if (stb) DestroyWindow(stb);
    if (sb) DestroyWindow(sb);
    if (lb) DestroyWindow(lb);
    if (ed) DestroyWindow(ed);
    if (cb) DestroyWindow(cb);
    if (par) DestroyWindow(par);
}

static void ctl_ui_stage3a(sf_config_t *cfg) {
    const char *P = "ctl_ui";
    sf_rng_t r;
    sf_rng_seed(&r, 0x3A000003ULL ^ cfg->seed_start);
    uint32_t st = 1000;
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND par = make_hidden_wnd();

    P8DlgTplAligned seed_tpl;
    init_seed_dlgtpl(&seed_tpl);

    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        union { DWORD d[64]; uint8_t b[256]; } du;
        memset(&du, 0, sizeof(du));
        memcpy(du.b, &seed_tpl.t, sizeof(seed_tpl.t));
        size_t mlen = (i == 0) ? sizeof(seed_tpl.t)
                               : sf_mutate_blob(&r, du.b, sizeof(seed_tpl.t), sizeof(du.b) - 32);
        if (mlen < sizeof(du.b)) memset(du.b + mlen, 0, sizeof(du.b) - mlen);
        sanitize_mut_dlgtpl(du.b, sizeof(du.b));

        DWORD exc = 0;
        volatile HWND hdlg = NULL;
        sf_gle_arm();
        SF_TRY {
            hdlg = CreateDialogIndirectParamW(hi, (const DLGTEMPLATE *)du.b, par, p8r5_dlgproc, 0);
        } SF_CATCH(exc) { hdlg = NULL; } SF_TRY_END;
        DWORD gd = sf_gle_read();
        if (hdlg) DestroyWindow(hdlg);
        sf_log_step(cfg, P, i + 1, st++, "mut_dlgtpl", hdlg != NULL, gd,
                    "ml=%u,seh=%lx", (unsigned)mlen, (unsigned long)exc);
    }

    if (par) DestroyWindow(par);
}

static DWORD WINAPI ctl_mt_worker(LPVOID arg) {
    MtStopCtx *c = (MtStopCtx *)arg;
    HINSTANCE hi = GetModuleHandleW(NULL);
    P8DlgTplAligned tpl;
    init_seed_dlgtpl(&tpl);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_ctl.DPA_Create && g_ctl.DPA_InsertPtr && g_ctl.DPA_Sort && g_ctl.DPA_Destroy) {
            void *d = g_ctl.DPA_Create(4);
            if (d) {
                g_ctl.DPA_InsertPtr(d, 0, (void *)(uintptr_t)2);
                g_ctl.DPA_InsertPtr(d, 0, (void *)(uintptr_t)1);
                g_ctl.DPA_Sort(d, p8r5_dpa_cmp, 0);
                g_ctl.DPA_Destroy(d);
            }
        }
        HWND h = make_hidden_wnd();
        if (h) {
            HWND dlg = CreateDialogIndirectParamW(hi, &tpl.t.hdr, h, p8r5_dlgproc, 0);
            if (dlg) DestroyWindow(dlg);
            DestroyWindow(h);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void ctl_ui_stage3b(sf_config_t *cfg) {
    MtStopCtx ctx = { 0, 0 };
    HANDLE th[3] = { 0 };
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, ctl_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 3000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "ctl_ui", 0, 9999, "mt_stress", 0, 0, "ok=%d", ctx.ops > 0);
}

/* ============================================================================
 * Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    HANDLE wd = sf_watchdog_start(&cfg);
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    register_fuzz_class();
    u32_api_init();
    gdi_api_init();
    ctl_api_init();

    /* Pool 1: u32_ext */
    if (sf_pool_enabled(&cfg, "u32_ext")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) u32_ext_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                u32_ext_stage2_seed(&cfg, cfg.seed_start + i);
                cfg.total_seeds++;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            u32_ext_stage3a(&cfg);
            u32_ext_stage3b(&cfg);
        }
    }

    /* Pool 2: w32u_gdi */
    if (sf_pool_enabled(&cfg, "w32u_gdi")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) w32u_gdi_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                w32u_gdi_stage2_seed(&cfg, cfg.seed_start + i);
                cfg.total_seeds++;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            w32u_gdi_stage3a(&cfg);
            w32u_gdi_stage3b(&cfg);
        }
    }

    /* Pool 3: ctl_ui */
    if (sf_pool_enabled(&cfg, "ctl_ui")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) ctl_ui_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                ctl_ui_stage2_seed(&cfg, cfg.seed_start + i);
                cfg.total_seeds++;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            ctl_ui_stage3a(&cfg);
            ctl_ui_stage3b(&cfg);
        }
    }

    gdi_api_fini();
    u32_api_fini();
    if (SUCCEEDED(co_hr)) CoUninitialize();
    sf_veh_end();
    sf_watchdog_stop(wd);

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R5_FUZZ_USER_GDI_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds,
                   (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R5_FUZZ_USER_GDI_1440 FAILED (%u failures)\n", cfg.failures);
    return 1;
}
