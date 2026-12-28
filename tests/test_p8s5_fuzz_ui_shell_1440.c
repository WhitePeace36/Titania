/*
 * Pass 1 Differential Fuzzer Suite 5 (p8s5) — 3-Stage Win11 26100 vs Titania
 * Differential Fuzzer for Newly Implemented UI / ComDlg / Shell / RichEdit /
 * UIA / UxTheme / MSCTF / Hooks / Input Stubs (34 src/ files).
 *
 * Pools:
 *   win_ui     (13 files): user32_display, user32_hooks, user32_misc, user32_ui_ext,
 *                          user32_events, user32_xlate, comdlg, comdlg_print,
 *                          comdlg_extra, comctl32, controls, richedit, oledlg
 *   shell_shlw (11 files): shell_ext, shell32_ui, shell32_menu, shell32_pidl,
 *                          shell32_folder, shell32_fs, shlwapi_stream, shlwapi_assoc,
 *                          shlwapi_misc, shlwapi_ext, explorer (+ launcher shell auto)
 *   uia_tsf    (10 files): uiautomation, uxtheme_ext, imm, msctf,
 *                          p2_launcher_ui_classes, coremessaging, xinput, hid, wgi, dinput
 *
 * Stages:
 *   Stage 1 (seed=0): deterministic boundary & parameter sweeps
 *   Stage 2 (seeds=16, steps=24): stateful multi-step lifecycles
 *   Stage 3A: mutated structured blobs via sf_mutate_blob (.ffe, .library-ms, RTF, PIDL, netaddr)
 *   Stage 3B (step=9999): 150ms multi-threaded concurrency stress per pool
 *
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
#include <ole2.h>
#include <oleauto.h>
#include <commctrl.h>
#include <commdlg.h>
#include <cderr.h>
#include <richedit.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <propsys.h>
#include <oleacc.h>
#include <uxtheme.h>
#include <imm.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <wchar.h>
#include <ctype.h>

#if defined(_M_X64) || defined(__x86_64__)
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

/* ============================================================================
 * Portable constants, GUIDs, and local typedefs (MinGW x64/i386 + MSVC safe)
 * ============================================================================ */

static const GUID kIID_IUnknown_            = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleUndoUnit_        = { 0x894ad3b0, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IOleParentUndoUnit_  = { 0xa1faf330, 0xef97, 0x11ce, { 0x9b,0xc9,0x00,0xaa,0x00,0x60,0x8e,0x01 } };
static const GUID kIID_IShellExtInit_       = { 0x000214e8, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu3_       = { 0xbcfce0a0, 0xec17, 0x11d0, { 0x8d,0x10,0x00,0xa0,0xc9,0x0f,0x27,0x19 } };
static const GUID kIID_IPersistFolder3_     = { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87,0xa5,0x00,0xc0,0x4f,0x68,0x37,0xcf } };
static const GUID kIID_IShellFolder2_       = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3,0x0e,0x00,0xc0,0x4f,0x79,0xab,0xd1 } };
static const GUID kIID_IQueryAssociations_  = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe,0xe6,0x00,0x00,0xf8,0x05,0xca,0x57 } };
static const GUID kCLSID_Shell_             = { 0x13709620, 0xc279, 0x11ce, { 0xa4,0x9e,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kIID_IShellDispatch_      = { 0xd8f015c0, 0xc278, 0x11ce, { 0xa4,0x9e,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kIID_FolderItems3_        = { 0xeaa7c309, 0xbbec, 0x49d5, { 0x82,0x1d,0x64,0xd9,0x66,0xcb,0x66,0x7f } };
static const GUID kCLSID_ShellWindows_      = { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4,0x42,0x00,0xa0,0xc9,0x0a,0x8f,0x39 } };
static const GUID kIID_IShellWindows_       = { 0x85cb6900, 0x4d95, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0xf4,0xee,0x85 } };
static const GUID kIID_IServiceProvider_    = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa } };
static const GUID kSID_STopLevelBrowser_    = { 0x4c96be40, 0x915c, 0x11cf, { 0x99,0xd3,0x00,0xaa,0x00,0x4a,0xe8,0x37 } };
static const GUID kIID_IShellBrowser_       = { 0x000214e2, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject_         = { 0x0000010e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_CompCatCacheDaemon_= { 0x8c7461ef, 0x2b13, 0x11d2, { 0xbe,0x35,0x30,0x78,0x30,0x2c,0x20,0x30 } };
static const GUID kIID_IRunnableTask_       = { 0x85788d00, 0x6807, 0x11d0, { 0xb8,0x10,0x00,0xc0,0x4f,0xd7,0x06,0xec } };
static const GUID kCLSID_CActiveIMM_        = { 0x4955dd33, 0xb159, 0x11d0, { 0x8f,0xcf,0x00,0xaa,0x00,0x6b,0xcc,0x59 } };
static const GUID kIID_IActiveIMMApp_       = { 0x08c0e040, 0x62d1, 0x11d1, { 0x93,0x26,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const GUID kCLSID_BogusOle_          = { 0x99887766, 0x5544, 0x3322, { 0x11,0x00,0xaa,0xbb,0xcc,0xdd,0xee,0xff } };

/* UIA provider IIDs */
static const GUID kIID_IRawElProvSimple_    = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };
static const GUID kIID_IRawElProvFrag_      = { 0xf7063da8, 0x8359, 0x439c, { 0x92,0x97,0xbb,0xc5,0x29,0x9a,0x7d,0x87 } };
static const GUID kIID_IInvokeProv_         = { 0x54fcb24b, 0xe18e, 0x47a2, { 0xb4,0xd3,0xec,0xcb,0xe7,0x75,0x99,0xa2 } };
static const GUID kIID_IToggleProv_         = { 0x56d00bd0, 0xc4f4, 0x433c, { 0xa8,0x36,0x1a,0x52,0xa5,0x7e,0x08,0x92 } };
static const GUID kIID_IValueProv_          = { 0xc7935180, 0x6fb3, 0x4201, { 0xb1,0x74,0x7d,0xf7,0x3a,0xdb,0xf6,0x4a } };
static const GUID kIID_IRangeValueProv_     = { 0x36dc7aef, 0x33e6, 0x4691, { 0xaf,0xe1,0x2b,0xe7,0x27,0x4b,0x3d,0x33 } };
static const GUID kIID_IGridProv_           = { 0xb17d6187, 0x0907, 0x464b, { 0xa1,0x68,0x0e,0xf1,0x7a,0x15,0x72,0xb1 } };
static const GUID kIID_ITextProv_           = { 0x3589c92c, 0x63f3, 0x4367, { 0x99,0xbb,0xad,0xa6,0x53,0xb7,0x7c,0xf2 } };
static const GUID kIID_ITextRangeProv_      = { 0x5347ad7b, 0xc355, 0x46f8, { 0xaf,0xf5,0x90,0x90,0x33,0x58,0x2f,0x63 } };

/* MSCTF / TSF IIDs */
static const GUID kIID_ITfEditSession_      = { 0xaa80e803, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const GUID kIID_ITextStoreACP_       = { 0x28888fe3, 0xc2a0, 0x483a, { 0xa3,0xea,0x8c,0xb1,0xce,0x51,0xff,0x3d } };
static const GUID kIID_ITfLangBarItem_      = { 0x73540d69, 0xedeb, 0x4ee9, { 0x96,0xc9,0x23,0xaa,0x30,0xb2,0x59,0x16 } };
static const GUID kGUID_P8S5_LangBarItem_   = { 0x44332211, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x05 } };

/* WGI WinRT IIDs */
static const GUID kIID_IGameCtrlFacMgrStat_ = { 0x36cb66e3, 0xd0a1, 0x4986, { 0xa2,0x4c,0x40,0xb1,0x37,0xde,0xba,0x9e } };
static const GUID kIID_ICustomGameCtrlFac_  = { 0x69a0ae5e, 0x758e, 0x4cbe, { 0xac,0xe6,0x62,0x15,0x5f,0xe9,0x12,0x6f } };

/* DirectInput8 IIDs & GUIDs */
static const GUID kIID_IDirectInput8W_      = { 0xbf798031, 0x483a, 0x4da2, { 0xaa,0x99,0x5d,0x64,0xed,0x36,0x97,0x00 } };
static const GUID kGUID_SysKeyboard_        = { 0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf,0xc7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID kGUID_ConstantForce_      = { 0x13541c20, 0x8e33, 0x11d0, { 0x9a,0xd0,0x00,0xa0,0xc9,0xa0,0x6e,0x35 } };
static const GUID kGUID_Sine_               = { 0x13541c23, 0x8e33, 0x11d0, { 0x9a,0xd0,0x00,0xa0,0xc9,0xa0,0x6e,0x35 } };

#ifndef NCM_GETADDRESS
#define NCM_GETADDRESS      (WM_USER + 1)
#define NCM_SETALLOWTYPE    (WM_USER + 2)
#define NCM_GETALLOWTYPE    (WM_USER + 3)
#define NCM_DISPLAYERRORTIP (WM_USER + 4)
#endif
#ifndef NET_STRING_IPV4_ADDRESS
#define NET_STRING_IPV4_ADDRESS  0x00000001u
#define NET_STRING_IPV4_SERVICE  0x00000002u
#define NET_STRING_IPV4_NETWORK  0x00000004u
#define NET_STRING_IPV6_ADDRESS  0x00000008u
#define NET_STRING_IPV6_SERVICE  0x00000020u
#define NET_STRING_IPV6_NETWORK  0x00000080u
#define NET_STRING_NAMED_ADDRESS 0x00000100u
#define NET_STRING_NAMED_SERVICE 0x00000200u
#endif
#ifndef ICC_NATIVEFNTCTL_CLASS
#define ICC_NATIVEFNTCTL_CLASS 0x00002000u
#endif
#ifndef NFS_EDIT
#define NFS_EDIT      0x0001u
#define NFS_STATIC    0x0002u
#define NFS_LISTCOMBO 0x0004u
#define NFS_BUTTON    0x0008u
#define NFS_ALL       0x0010u
#endif
#ifndef RIDEV_EXINPUTSINK
#define RIDEV_EXINPUTSINK 0x00001000u
#endif

static WCHAR g_tmp_dir[MAX_PATH];

static uint64_t hash_wstr_lower(const WCHAR *s) {
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!s) return h;
    for (size_t i = 0; s[i]; i++) {
        WCHAR c = s[i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + (L'a' - L'A'));
        h ^= (uint64_t)(c & 0xFFu);
        h *= 0x100000001B3ULL;
        h ^= (uint64_t)((c >> 8) & 0xFFu);
        h *= 0x100000001B3ULL;
    }
    return h;
}

static uint64_t hash_astr_lower(const char *s) {
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!s) return h;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        h ^= (uint64_t)c;
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ============================================================================
 * POOL 1: win_ui
 * ============================================================================ */

/* --- Hooks --- */
static volatile int g_wh_dbg_calls = 0;
static volatile int g_wh_cwp_calls = 0;
static volatile int g_wh_dbg_order = 0;
static volatile int g_wh_dbg_suppress = 0;

static LRESULT CALLBACK p8s5_dbg_hook(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && lp) {
        const DEBUGHOOKINFO *dhi = (const DEBUGHOOKINFO *)lp;
        if ((int)wp == WH_CALLWNDPROC && dhi->code == HC_ACTION && dhi->lParam) {
            const CWPSTRUCT *c = (const CWPSTRUCT *)(uintptr_t)dhi->lParam;
            if (c->message == WM_APP + 77) {
                g_wh_dbg_calls++;
                if (g_wh_cwp_calls == 0) g_wh_dbg_order = 1;
                if (g_wh_dbg_suppress) return 1;
            }
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK p8s5_cwp_hook(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && lp) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c->message == WM_APP + 77) g_wh_cwp_calls++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK p8s5_noop_hook(int code, WPARAM wp, LPARAM lp) {
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK p8s5_ui_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_APP + 77) return 0x55AA;
    return DefWindowProcW(h, m, wp, lp);
}

/* --- Cross-thread SendMessageTimeout worker --- */
typedef struct XlateWorker {
    HANDLE ready;
    HANDLE release_slow;
    HANDLE done_slow;
    HANDLE th;
    volatile HWND hwnd;
    volatile int slow;
    volatile LONG entered;
    volatile DWORD cd_val;
} XlateWorker;

static XlateWorker * volatile g_xw_cur = NULL;

static LRESULT CALLBACK p8s5_xlate_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    XlateWorker *xw = g_xw_cur;
    if (m == WM_GETTEXT) {
        if (xw && xw->slow) {
            InterlockedExchange(&xw->entered, 1);
            WaitForSingleObject(xw->release_slow, 2000);
            if (lp && wp >= 6) lstrcpynW((LPWSTR)lp, L"LATE!", (int)wp);
            SetEvent(xw->done_slow);
            return 5;
        }
        if (lp && wp >= 6) lstrcpynW((LPWSTR)lp, L"FAST!", (int)wp);
        return 5;
    }
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        if (xw && xw->slow) {
            InterlockedExchange(&xw->entered, 1);
            WaitForSingleObject(xw->release_slow, 2000);
            if (cds && cds->cbData == 4 && cds->lpData) xw->cd_val = *(const DWORD *)cds->lpData;
            SetEvent(xw->done_slow);
            return 77;
        }
        if (xw && cds && cds->cbData == 4 && cds->lpData) xw->cd_val = *(const DWORD *)cds->lpData;
        return 42;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI p8s5_xlate_thread(LPVOID arg) {
    XlateWorker *xw = (XlateWorker *)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = p8s5_xlate_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitP8S5XlateCls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"xl", WS_OVERLAPPED,
                             0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    xw->hwnd = h;
    SetEvent(xw->ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (h) DestroyWindow(h);
    return 0;
}

static int xw_start(XlateWorker *xw) {
    memset(xw, 0, sizeof(*xw));
    xw->ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    xw->release_slow = CreateEventW(NULL, TRUE, FALSE, NULL);
    xw->done_slow = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_xw_cur = xw;
    xw->th = CreateThread(NULL, 0, p8s5_xlate_thread, xw, 0, NULL);
    if (!xw->th || WaitForSingleObject(xw->ready, 3000) != WAIT_OBJECT_0 || !xw->hwnd)
        return 0;
    return 1;
}

static void xw_stop(XlateWorker *xw) {
    if (xw->release_slow) SetEvent(xw->release_slow);
    if (xw->hwnd) PostMessageW(xw->hwnd, WM_QUIT, 0, 0);
    if (xw->th) { WaitForSingleObject(xw->th, 2000); CloseHandle(xw->th); }
    if (xw->ready) CloseHandle(xw->ready);
    if (xw->release_slow) CloseHandle(xw->release_slow);
    if (xw->done_slow) CloseHandle(xw->done_slow);
    g_xw_cur = NULL;
}

/* --- RichEdit ITextHost / ITextServices / IDataObject / EM_STREAMIN --- */
typedef struct P8ReHost P8ReHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8ReHost *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(P8ReHost *);
    ULONG   (WINAPI *Release)(P8ReHost *);
    HDC     (RE_TC *TxGetDC)(P8ReHost *);
    INT     (RE_TC *TxReleaseDC)(P8ReHost *, HDC);
    BOOL    (RE_TC *TxShowScrollBar)(P8ReHost *, INT, BOOL);
    BOOL    (RE_TC *TxEnableScrollBar)(P8ReHost *, INT, INT);
    BOOL    (RE_TC *TxSetScrollRange)(P8ReHost *, INT, LONG, INT, BOOL);
    BOOL    (RE_TC *TxSetScrollPos)(P8ReHost *, INT, INT, BOOL);
    void    (RE_TC *TxInvalidateRect)(P8ReHost *, const RECT *, BOOL);
    void    (RE_TC *TxViewChange)(P8ReHost *, BOOL);
    BOOL    (RE_TC *TxCreateCaret)(P8ReHost *, HBITMAP, INT, INT);
    BOOL    (RE_TC *TxShowCaret)(P8ReHost *, BOOL);
    BOOL    (RE_TC *TxSetCaretPos)(P8ReHost *, INT, INT);
    BOOL    (RE_TC *TxSetTimer)(P8ReHost *, UINT, UINT);
    void    (RE_TC *TxKillTimer)(P8ReHost *, UINT);
    void    (RE_TC *TxScrollWindowEx)(P8ReHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void    (RE_TC *TxSetCapture)(P8ReHost *, BOOL);
    void    (RE_TC *TxSetFocus)(P8ReHost *);
    void    (RE_TC *TxSetCursor)(P8ReHost *, HCURSOR, BOOL);
    BOOL    (RE_TC *TxScreenToClient)(P8ReHost *, POINT *);
    BOOL    (RE_TC *TxClientToScreen)(P8ReHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(P8ReHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(P8ReHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(P8ReHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(P8ReHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(P8ReHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(P8ReHost *, const void **);
    COLORREF(RE_TC *TxGetSysColor)(P8ReHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(P8ReHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(P8ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(P8ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(P8ReHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(P8ReHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(P8ReHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(P8ReHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(P8ReHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(P8ReHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(P8ReHost *, DWORD, void *);
    HANDLE  (RE_TC *TxImmGetContext)(P8ReHost *);
    void    (RE_TC *TxImmReleaseContext)(P8ReHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(P8ReHost *, LONG *);
} P8ReHostVtbl;
struct P8ReHost { const P8ReHostVtbl *lpVtbl; LONG ref; RECT rc; };

static const GUID kIID_ITextHost_ = { 0x13e670f4, 0x1a5a, 0x11cf, { 0xab, 0xeb, 0x00, 0xaa, 0x00, 0xb6, 0x5e, 0xa1 } };
static HRESULT WINAPI p8rh_qi(P8ReHost *s, const IID *i, void **o) {
    if (!o) return E_POINTER;
    if (i && (IsEqualGUID(i, &kIID_IUnknown_) || IsEqualGUID(i, &kIID_ITextHost_))) {
        *o = s; s->ref++; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI p8rh_ar(P8ReHost *s) { return (ULONG)++s->ref; }
static ULONG   WINAPI p8rh_rl(P8ReHost *s) { return (ULONG)--s->ref; }
static HDC     RE_TC p8rh_gdc(P8ReHost *s) { (void)s; return NULL; }
static INT     RE_TC p8rh_rdc(P8ReHost *s, HDC d) { (void)s; (void)d; return 1; }
static BOOL    RE_TC p8rh_ssb(P8ReHost *s, INT b, BOOL v) { (void)s; (void)b; (void)v; return TRUE; }
static BOOL    RE_TC p8rh_esb(P8ReHost *s, INT b, INT a) { (void)s; (void)b; (void)a; return TRUE; }
static BOOL    RE_TC p8rh_ssr(P8ReHost *s, INT b, LONG mn, INT mx, BOOL r) { (void)s; (void)b; (void)mn; (void)mx; (void)r; return TRUE; }
static BOOL    RE_TC p8rh_ssp(P8ReHost *s, INT b, INT p, BOOL r) { (void)s; (void)b; (void)p; (void)r; return TRUE; }
static void    RE_TC p8rh_inv(P8ReHost *s, const RECT *r, BOOL e) { (void)s; (void)r; (void)e; }
static void    RE_TC p8rh_vc(P8ReHost *s, BOOL u) { (void)s; (void)u; }
static BOOL    RE_TC p8rh_cc(P8ReHost *s, HBITMAP b, INT w, INT h) { (void)s; (void)b; (void)w; (void)h; return TRUE; }
static BOOL    RE_TC p8rh_sc(P8ReHost *s, BOOL v) { (void)s; (void)v; return TRUE; }
static BOOL    RE_TC p8rh_scp(P8ReHost *s, INT x, INT y) { (void)s; (void)x; (void)y; return TRUE; }
static BOOL    RE_TC p8rh_st(P8ReHost *s, UINT i, UINT t) { (void)s; (void)i; (void)t; return TRUE; }
static void    RE_TC p8rh_kt(P8ReHost *s, UINT i) { (void)s; (void)i; }
static void    RE_TC p8rh_sw(P8ReHost *s, INT dx, INT dy, const RECT *a, const RECT *b, HRGN r, RECT *c, UINT f) { (void)s; (void)dx; (void)dy; (void)a; (void)b; (void)r; (void)c; (void)f; }
static void    RE_TC p8rh_cap(P8ReHost *s, BOOL c) { (void)s; (void)c; }
static void    RE_TC p8rh_foc(P8ReHost *s) { (void)s; }
static void    RE_TC p8rh_cur(P8ReHost *s, HCURSOR c, BOOL t) { (void)s; (void)c; (void)t; }
static BOOL    RE_TC p8rh_s2c(P8ReHost *s, POINT *p) { (void)s; (void)p; return TRUE; }
static BOOL    RE_TC p8rh_c2s(P8ReHost *s, POINT *p) { (void)s; (void)p; return TRUE; }
static HRESULT RE_TC p8rh_act(P8ReHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC p8rh_deact(P8ReHost *s, LONG n) { (void)s; (void)n; return S_OK; }
static HRESULT RE_TC p8rh_gcr(P8ReHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC p8rh_gvi(P8ReHost *s, RECT *r) { (void)s; memset(r, 0, sizeof(*r)); return S_OK; }
static HRESULT RE_TC p8rh_gcf(P8ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC p8rh_gpf(P8ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC p8rh_gsc(P8ReHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC p8rh_gbs(P8ReHost *s, int *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC p8rh_gml(P8ReHost *s, DWORD *p) { (void)s; *p = 65536; return S_OK; }
static HRESULT RE_TC p8rh_gsb(P8ReHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC p8rh_gpwd(P8ReHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC p8rh_gacc(P8ReHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC p8rh_gext(P8ReHost *s, SIZEL *p) { (void)s; p->cx = 3000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC p8rh_ocf(P8ReHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC p8rh_opf(P8ReHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC p8rh_gpb(P8ReHost *s, DWORD m, DWORD *b) { (void)s; *b = m & 0x3u; return S_OK; }
static HRESULT RE_TC p8rh_ntf(P8ReHost *s, DWORD n, void *p) { (void)s; (void)n; (void)p; return S_OK; }
static HANDLE  RE_TC p8rh_igc(P8ReHost *s) { (void)s; return NULL; }
static void    RE_TC p8rh_irc(P8ReHost *s, HANDLE h) { (void)s; (void)h; }
static HRESULT RE_TC p8rh_gsbw(P8ReHost *s, LONG *p) { (void)s; *p = 0; return S_OK; }
static const P8ReHostVtbl g_p8rh_vtbl = {
    p8rh_qi, p8rh_ar, p8rh_rl, p8rh_gdc, p8rh_rdc, p8rh_ssb, p8rh_esb, p8rh_ssr, p8rh_ssp,
    p8rh_inv, p8rh_vc, p8rh_cc, p8rh_sc, p8rh_scp, p8rh_st, p8rh_kt, p8rh_sw, p8rh_cap,
    p8rh_foc, p8rh_cur, p8rh_s2c, p8rh_c2s, p8rh_act, p8rh_deact, p8rh_gcr, p8rh_gvi,
    p8rh_gcf, p8rh_gpf, p8rh_gsc, p8rh_gbs, p8rh_gml, p8rh_gsb, p8rh_gpwd, p8rh_gacc,
    p8rh_gext, p8rh_ocf, p8rh_opf, p8rh_gpb, p8rh_ntf, p8rh_igc, p8rh_irc, p8rh_gsbw
};

typedef struct P8ReTS P8ReTS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8ReTS *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(P8ReTS *);
    ULONG   (WINAPI *Release)(P8ReTS *);
    HRESULT (RE_TC *TxSendMessage)(P8ReTS *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(P8ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(P8ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(P8ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(P8ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(P8ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(P8ReTS *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(P8ReTS *);
    HRESULT (RE_TC *OnTxUIActivate)(P8ReTS *);
    HRESULT (RE_TC *OnTxUIDeactivate)(P8ReTS *);
    HRESULT (RE_TC *TxGetText)(P8ReTS *, BSTR *);
    HRESULT (RE_TC *TxSetText)(P8ReTS *, LPCWSTR);
    HRESULT (RE_TC *TxGetCurTargetX)(P8ReTS *, LONG *);
    HRESULT (RE_TC *TxGetBaseLinePos)(P8ReTS *, LONG *);
    HRESULT (RE_TC *TxGetNaturalSize)(P8ReTS *, DWORD, HDC, HDC, void *, DWORD, const SIZEL *, LONG *, LONG *);
    HRESULT (RE_TC *TxGetDropTarget)(P8ReTS *, IDropTarget **);
    HRESULT (RE_TC *OnTxPropertyBitsChange)(P8ReTS *, DWORD, DWORD);
    HRESULT (RE_TC *TxGetCachedSize)(P8ReTS *, DWORD *, DWORD *);
} P8ReTSVtbl;
struct P8ReTS { const P8ReTSVtbl *lpVtbl; };

typedef struct P8RichEditOleVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClientSite)(void *, void **);
    LONG    (WINAPI *GetObjectCount)(void *);
    LONG    (WINAPI *GetLinkCount)(void *);
    HRESULT (WINAPI *GetObject)(void *, LONG, void *, DWORD);
    HRESULT (WINAPI *InsertObject)(void *, void *);
    HRESULT (WINAPI *ConvertObject)(void *, LONG, const GUID *, const char *);
    HRESULT (WINAPI *ActivateAs)(void *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetHostNames)(void *, const char *, const char *);
    HRESULT (WINAPI *SetLinkAvailable)(void *, LONG, BOOL);
    HRESULT (WINAPI *SetDvaspect)(void *, LONG, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(void *, LONG);
    HRESULT (WINAPI *SaveCompleted)(void *, LONG, void *);
    HRESULT (WINAPI *InPlaceDeactivate)(void *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *GetClipboardData)(void *, CHARRANGE *, DWORD, void **);
    HRESULT (WINAPI *ImportDataObject)(void *, void *, WORD, HANDLE);
} P8RichEditOleVtbl;

typedef struct P8TextDataObj {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    const WCHAR *text;
} P8TextDataObj;

static HRESULT WINAPI p8td_qi(IDataObject *i, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown_) || IsEqualIID(iid, &IID_IDataObject)) {
        i->lpVtbl->AddRef(i);
        *out = i;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p8td_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((P8TextDataObj *)i)->refs); }
static ULONG WINAPI p8td_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((P8TextDataObj *)i)->refs); }
static HRESULT WINAPI p8td_qgd(IDataObject *i, FORMATETC *f) {
    (void)i;
    if (!f) return E_INVALIDARG;
    return (f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL)) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI p8td_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m) {
    P8TextDataObj *t = (P8TextDataObj *)i;
    if (!f || !m) return E_INVALIDARG;
    if (f->cfFormat != CF_UNICODETEXT || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    size_t bytes = (wcslen(t->text) + 1) * sizeof(WCHAR);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!g) return E_OUTOFMEMORY;
    void *p = GlobalLock(g);
    memcpy(p, t->text, bytes);
    GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = g;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI p8td_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI p8td_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI p8td_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI p8td_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o) { (void)i; (void)d; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8td_da(IDataObject *i, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)i; (void)f; (void)a; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI p8td_dua(IDataObject *i, DWORD c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI p8td_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_p8td_vtbl = {
    p8td_qi, p8td_ar, p8td_rl, p8td_gd, p8td_gdh, p8td_qgd, p8td_gcfe, p8td_sd, p8td_efe, p8td_da, p8td_dua, p8td_eda
};

typedef struct RtfStreamCtx {
    const uint8_t *data;
    size_t len;
    size_t pos;
} RtfStreamCtx;

static DWORD CALLBACK p8_editstream_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb) {
    RtfStreamCtx *c = (RtfStreamCtx *)(uintptr_t)cookie;
    if (!c || !buf || !pcb || cb <= 0) { if (pcb) *pcb = 0; return 0; }
    size_t rem = (c->pos < c->len) ? (c->len - c->pos) : 0;
    size_t take = ((size_t)cb < rem) ? (size_t)cb : rem;
    if (take) {
        memcpy(buf, c->data + c->pos, take);
        c->pos += take;
    }
    *pcb = (LONG)take;
    return 0;
}

/* --- comdlg OFN_ENABLEHOOK headless auto-cancel hook --- */
static volatile int g_ofn_hook_events = 0;
static UINT_PTR CALLBACK p8s5_ofn_autocancel_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp) {
    (void)wp;
    if (msg == WM_INITDIALOG) {
        g_ofn_hook_events |= 1;
        SetTimer(hdlg, 99, 50, NULL);
        return 1;
    }
    if (msg == WM_NOTIFY && lp) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm->code == CDN_INITDONE) {
            g_ofn_hook_events |= 2;
            HWND par = GetParent(hdlg);
            PostMessageW(par ? par : hdlg, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
        }
    }
    if (msg == WM_TIMER && wp == 99) {
        KillTimer(hdlg, 99);
        HWND par = GetParent(hdlg);
        HWND tgt = par ? par : hdlg;
        PostMessageW(tgt, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
        PostMessageW(tgt, WM_CLOSE, 0, 0);
        EndDialog(tgt, IDCANCEL);
    }
    return 0;
}

static void win_ui_stage1(sf_config_t *cfg) {
    const char *P = "win_ui";
    uint32_t st = 0;
    HMODULE hu = GetModuleHandleA("user32.dll");
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    HMODULE hold = LoadLibraryA("oledlg.dll");
    HMODULE hre = LoadLibraryA("riched20.dll");
    HMODULE hms = LoadLibraryA("msftedit.dll");
    HINSTANCE hinst = GetModuleHandleW(NULL);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = p8s5_ui_wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"TitP8S5UiCls";
    RegisterClassW(&wc);

    /* 1. EnableNonClientDpiScaling (NULL, child, unaware, PMv1, PMv2) */
    {
        typedef HANDLE (WINAPI *fn_SetThrDpi)(HANDLE);
        typedef BOOL (WINAPI *fn_EnNC)(HWND);
        fn_SetThrDpi pSetThr = hu ? (fn_SetThrDpi)(void *)GetProcAddress(hu, "SetThreadDpiAwarenessContext") : NULL;
        fn_EnNC pEnNC = hu ? (fn_EnNC)(void *)GetProcAddress(hu, "EnableNonClientDpiScaling") : NULL;
        if (pEnNC) {
            sf_gle_arm();
            BOOL r0 = pEnNC(NULL);
            sf_log_step(cfg, P, 0, st++, "dpi_nc_null", r0, sf_gle_read(), "");

            if (pSetThr) {
                static const intptr_t ctxs[3] = { -1, -3, -4 };
                static const char *names[3] = { "dpi_nc_unaware", "dpi_nc_pmv1", "dpi_nc_pmv2" };
                for (int i = 0; i < 3; i++) {
                    HANDLE prev = pSetThr((HANDLE)ctxs[i]);
                    HWND top = CreateWindowExW(0, wc.lpszClassName, L"d", WS_OVERLAPPEDWINDOW,
                                               0, 0, 80, 60, NULL, NULL, hinst, NULL);
                    sf_gle_arm();
                    BOOL rt = top ? pEnNC(top) : FALSE;
                    sf_log_step(cfg, P, 0, st++, names[i], rt, sf_gle_read(), "ok=%d", top != NULL);
                    if (i == 1 && top) {
                        HWND ch = CreateWindowExW(0, wc.lpszClassName, L"c", WS_CHILD,
                                                  0, 0, 20, 20, top, NULL, hinst, NULL);
                        sf_gle_arm();
                        BOOL rc = ch ? pEnNC(ch) : FALSE;
                        sf_log_step(cfg, P, 0, st++, "dpi_nc_child", rc, sf_gle_read(), "");
                        if (ch) DestroyWindow(ch);
                    }
                    if (top) DestroyWindow(top);
                    if (prev) pSetThr(prev);
                }
            }
        }
    }

    /* 2. EnumDisplayDevicesW / A (cb=0, 4, sizeof, NULL, out-of-range) */
    {
        DISPLAY_DEVICEW dw;
        DISPLAY_DEVICEA da;
        static const DWORD cbsW[3] = { 0, 4, (DWORD)sizeof(DISPLAY_DEVICEW) };
        for (int i = 0; i < 3; i++) {
            memset(&dw, 0, sizeof(dw));
            dw.cb = cbsW[i];
            sf_gle_arm();
            BOOL r = EnumDisplayDevicesW(NULL, 0, &dw, 0);
            sf_log_step(cfg, P, 0, st++, "enum_disp_w_cb", r, sf_gle_read(),
                        "cb=%lu,has=%d", (unsigned long)cbsW[i], dw.DeviceName[0] != 0);
        }
        sf_gle_arm();
        volatile BOOL rn = FALSE;
        DWORD exc_ed = 0;
        SF_TRY { rn = EnumDisplayDevicesW(NULL, 0, NULL, 0); } SF_CATCH(exc_ed) { (void)exc_ed; rn = -1; } SF_TRY_END;
        sf_log_step(cfg, P, 0, st++, "enum_disp_w_null", rn, sf_gle_read(), "");

        memset(&dw, 0, sizeof(dw)); dw.cb = sizeof(dw);
        sf_gle_arm();
        BOOL ro = EnumDisplayDevicesW(NULL, 9999, &dw, 0);
        sf_log_step(cfg, P, 0, st++, "enum_disp_w_oor", ro, sf_gle_read(), "");

        memset(&dw, 0, sizeof(dw)); dw.cb = sizeof(dw);
        sf_gle_arm();
        BOOL rbad = EnumDisplayDevicesW(L"\\\\.\\NO_SUCH_DISPLAY_P8S5", 0, &dw, 0);
        sf_log_step(cfg, P, 0, st++, "enum_disp_w_baddev", rbad, sf_gle_read(), "");

        static const DWORD cbsA[3] = { 0, 4, (DWORD)sizeof(DISPLAY_DEVICEA) };
        for (int i = 0; i < 3; i++) {
            memset(&da, 0, sizeof(da));
            da.cb = cbsA[i];
            sf_gle_arm();
            BOOL r = EnumDisplayDevicesA(NULL, 0, &da, 0);
            sf_log_step(cfg, P, 0, st++, "enum_disp_a_cb", r, sf_gle_read(),
                        "cb=%lu,has=%d", (unsigned long)cbsA[i], da.DeviceName[0] != 0);
        }
    }

    /* 3. SoundSentry + HDESK DuplicateHandle */
    {
        typedef BOOL (WINAPI *fn_ss)(void);
        fn_ss pSS = hu ? (fn_ss)(void *)GetProcAddress(hu, "SoundSentry") : NULL;
        if (pSS) {
            sf_gle_arm();
            BOOL r = pSS();
            sf_log_step(cfg, P, 0, st++, "sound_sentry", r, sf_gle_read(), "");
        }
        HDESK cur = GetThreadDesktop(GetCurrentThreadId());
        HANDLE dup = NULL;
        sf_gle_arm();
        BOOL dr = DuplicateHandle(GetCurrentProcess(), (HANDLE)cur, GetCurrentProcess(), &dup,
                                  0, FALSE, DUPLICATE_SAME_ACCESS);
        WCHAR tname[32] = { 0 };
        DWORD need = 0;
        BOOL uoi = (dr && dup) ? GetUserObjectInformationW(dup, UOI_TYPE, tname, sizeof(tname), &need) : FALSE;
        sf_log_step(cfg, P, 0, st++, "hdesk_dup", dr, sf_gle_read(),
                    "uoi=%d,h=%016llx", uoi, (unsigned long long)hash_wstr_lower(tname));
        if (dup) CloseDesktop((HDESK)dup);
    }

    /* 4. UserHandleGrantAccess & SetWindowStationUser & EnterMoveSizeLoop (invalid args) */
    {
        HWND hw = CreateWindowExW(0, wc.lpszClassName, L"ug", WS_OVERLAPPEDWINDOW,
                                  0, 0, 80, 60, NULL, NULL, hinst, NULL);
        HANDLE job = CreateJobObjectW(NULL, NULL);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (hw && job && ev) {
            sf_gle_arm();
            BOOL r1 = UserHandleGrantAccess(NULL, job, TRUE);
            sf_log_step(cfg, P, 0, st++, "uhga_null_h", r1, sf_gle_read(), "");

            sf_gle_arm();
            BOOL r2 = UserHandleGrantAccess(hw, NULL, TRUE);
            sf_log_step(cfg, P, 0, st++, "uhga_null_job", r2, sf_gle_read(), "");

            sf_gle_arm();
            BOOL r3 = UserHandleGrantAccess(hw, ev, TRUE);
            sf_log_step(cfg, P, 0, st++, "uhga_non_job", r3, sf_gle_read(), "");

            sf_gle_arm();
            BOOL r4 = UserHandleGrantAccess(hw, job, TRUE);
            sf_log_step(cfg, P, 0, st++, "uhga_no_uilim", r4, sf_gle_read(), "");

            JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
            uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES;
            SetInformationJobObject(job, JobObjectBasicUIRestrictions, &uir, sizeof(uir));

            sf_gle_arm();
            BOOL r5 = UserHandleGrantAccess(hw, job, TRUE);
            sf_log_step(cfg, P, 0, st++, "uhga_grant", r5, sf_gle_read(), "");

            sf_gle_arm();
            BOOL r6 = UserHandleGrantAccess(hw, job, FALSE);
            sf_log_step(cfg, P, 0, st++, "uhga_revoke", r6, sf_gle_read(), "");

            HMENU hm = CreateMenu();
            if (hm) {
                sf_gle_arm();
                BOOL r7 = UserHandleGrantAccess(hm, job, TRUE);
                sf_log_step(cfg, P, 0, st++, "uhga_hmenu", r7, sf_gle_read(), "");
                UserHandleGrantAccess(hm, job, FALSE);
                DestroyMenu(hm);
            }
        }
        if (ev) CloseHandle(ev);
        if (job) CloseHandle(job);

        typedef BOOL (WINAPI *fn_swsu)(HWINSTA, LUID *, PSID, DWORD);
        fn_swsu pSwsu = hu ? (fn_swsu)(void *)GetProcAddress(hu, "SetWindowStationUser") : NULL;
        if (pSwsu) {
            LUID luid = { 0x1234, 0 };
            BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
            sf_gle_arm();
            BOOL s1 = pSwsu(NULL, &luid, sid, sizeof(sid));
            sf_log_step(cfg, P, 0, st++, "swsu_null", s1, sf_gle_read(), "");

            sf_gle_arm();
            BOOL s2 = pSwsu(GetProcessWindowStation(), &luid, sid, sizeof(sid));
            sf_log_step(cfg, P, 0, st++, "swsu_nonlogon", s2, sf_gle_read(), "");
        }

        typedef BOOL (WINAPI *fn_emsl)(HWND, POINT, UINT);
        fn_emsl pEmsl = hu ? (fn_emsl)(void *)GetProcAddress(hu, "EnterMoveSizeLoop") : NULL;
        if (pEmsl && hw) {
            POINT pt = { 10, 10 };
            sf_gle_arm();
            BOOL e1 = pEmsl(NULL, pt, HTCAPTION);
            sf_log_step(cfg, P, 0, st++, "emsl_null", e1, sf_gle_read(), "");

            sf_gle_arm();
            BOOL e2 = pEmsl(hw, pt, 99);
            sf_log_step(cfg, P, 0, st++, "emsl_bad_ht", e2, sf_gle_read(), "");
        }

        /* 5. user32_events: RegisterRawInputDevices RIDEV_EXINPUTSINK validation */
        if (hw) {
            RAWINPUTDEVICE bad = { 1, 5, RIDEV_EXINPUTSINK, NULL };
            sf_gle_arm();
            BOOL ri1 = RegisterRawInputDevices(&bad, 1, sizeof(bad));
            sf_log_step(cfg, P, 0, st++, "rid_exin_null", ri1, sf_gle_read(), "");

            RAWINPUTDEVICE good = { 1, 5, RIDEV_EXINPUTSINK, hw };
            sf_gle_arm();
            BOOL ri2 = RegisterRawInputDevices(&good, 1, sizeof(good));
            sf_log_step(cfg, P, 0, st++, "rid_exin_reg", ri2, sf_gle_read(), "");

            RAWINPUTDEVICE rem = { 1, 5, RIDEV_REMOVE, NULL };
            sf_gle_arm();
            BOOL ri3 = RegisterRawInputDevices(&rem, 1, sizeof(rem));
            sf_log_step(cfg, P, 0, st++, "rid_exin_rem", ri3, sf_gle_read(), "");
            DestroyWindow(hw);
        }
    }

    /* 6. NativeFontCtl (comctl32.cpp) */
    {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_NATIVEFNTCTL_CLASS | ICC_STANDARD_CLASSES };
        BOOL ic_ok = InitCommonControlsEx(&icc);
        WNDCLASSW nwc;
        memset(&nwc, 0, sizeof(nwc));
        BOOL ci_ok = GetClassInfoW(NULL, L"NativeFontCtl", &nwc);
        sf_log_step(cfg, P, 0, st++, "nfc_class", ic_ok && ci_ok, 0,
                    "custom=%d", nwc.lpfnWndProc != NULL && nwc.lpfnWndProc != DefWindowProcW);

        HFONT gui_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        static const DWORD nfc_styles[3] = { NFS_EDIT | NFS_BUTTON, NFS_STATIC | NFS_LISTCOMBO, NFS_ALL };
        for (int i = 0; i < 3; i++) {
            HWND par = CreateWindowExW(0, L"STATIC", L"np", WS_OVERLAPPEDWINDOW, 0, 0, 160, 120, NULL, NULL, hinst, NULL);
            if (par) {
                HWND hE = CreateWindowExW(0, L"EDIT", L"e", WS_CHILD, 0, 0, 40, 20, par, (HMENU)1, hinst, NULL);
                HWND hS = CreateWindowExW(0, L"STATIC", L"s", WS_CHILD, 0, 20, 40, 20, par, (HMENU)2, hinst, NULL);
                HWND hB = CreateWindowExW(0, L"BUTTON", L"b", WS_CHILD, 0, 40, 40, 20, par, (HMENU)3, hinst, NULL);
                HWND hL = CreateWindowExW(0, L"LISTBOX", L"l", WS_CHILD, 0, 60, 40, 20, par, (HMENU)4, hinst, NULL);
                HWND hC = CreateWindowExW(0, L"COMBOBOX", L"c", WS_CHILD, 0, 80, 40, 20, par, (HMENU)5, hinst, NULL);
                HWND nfc = CreateWindowExW(0, L"NativeFontCtl", L"", WS_CHILD | nfc_styles[i],
                                           0, 0, 0, 0, par, (HMENU)9, hinst, NULL);
                if (nfc && i == 2) SendMessageW(nfc, WM_SHOWWINDOW, TRUE, 0);
                unsigned mask = 0;
                if (hE && (HFONT)SendMessageW(hE, WM_GETFONT, 0, 0) == gui_font) mask |= 1u;
                if (hS && (HFONT)SendMessageW(hS, WM_GETFONT, 0, 0) == gui_font) mask |= 2u;
                if (hB && (HFONT)SendMessageW(hB, WM_GETFONT, 0, 0) == gui_font) mask |= 4u;
                if (hL && (HFONT)SendMessageW(hL, WM_GETFONT, 0, 0) == gui_font) mask |= 8u;
                if (hC && (HFONT)SendMessageW(hC, WM_GETFONT, 0, 0) == gui_font) mask |= 16u;
                sf_log_step(cfg, P, 0, st++, "nfc_apply", nfc != NULL, 0, "idx=%d,mask=%u", i, mask);
                DestroyWindow(par);
            }
        }
    }

    /* 7. controls.cpp: MDI Window menu "&More Windows..." (non-modal!) */
    {
        WNDCLASSW mfc, mcc;
        memset(&mfc, 0, sizeof(mfc)); memset(&mcc, 0, sizeof(mcc));
        mfc.lpfnWndProc = DefWindowProcW; mfc.hInstance = hinst; mfc.lpszClassName = L"TitP8S5MdiF";
        mcc.lpfnWndProc = DefMDIChildProcW; mcc.hInstance = hinst; mcc.lpszClassName = L"TitP8S5MdiC";
        RegisterClassW(&mfc); RegisterClassW(&mcc);
        HMENU bar = CreateMenu();
        HMENU winm = CreatePopupMenu();
        AppendMenuW(bar, MF_POPUP, (UINT_PTR)winm, L"&Window");
        HWND frame = CreateWindowExW(0, mfc.lpszClassName, L"F", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, bar, hinst, NULL);
        if (frame) {
            CLIENTCREATESTRUCT ccs = { winm, 5000 };
            HWND cli = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN, 0, 0, 280, 160, frame, (HMENU)1, hinst, &ccs);
            int created = 0;
            if (cli) {
                for (int i = 0; i < 10; i++) {
                    WCHAR ttl[24];
                    _snwprintf(ttl, 24, L"C%d", i);
                    MDICREATESTRUCTW mcs;
                    memset(&mcs, 0, sizeof(mcs));
                    mcs.szClass = mcc.lpszClassName; mcs.szTitle = ttl; mcs.hOwner = hinst;
                    mcs.cx = 80; mcs.cy = 60;
                    if (SendMessageW(cli, WM_MDICREATE, 0, (LPARAM)&mcs)) created++;
                }
            }
            WCHAR mtext[64] = { 0 };
            int mlen = GetMenuStringW(winm, 5009, mtext, 64, MF_BYCOMMAND);
            sf_log_step(cfg, P, 0, st++, "mdi_more_menu", created, 0,
                        "mlen=%d,h=%016llx", mlen, (unsigned long long)hash_wstr_lower(mtext));
            DestroyWindow(frame);
        }
        UnregisterClassW(mcc.lpszClassName, hinst);
        UnregisterClassW(mfc.lpszClassName, hinst);
    }

    /* 8. comdlg.cpp + comdlg_print.cpp + comdlg_extra.cpp (strictly non-UI validation + IFileSaveDialog) */
    if (hcd) {
        typedef BOOL (WINAPI *fn_gofnw)(LPOPENFILENAMEW);
        typedef DWORD (WINAPI *fn_cdee)(void);
        typedef BOOL (WINAPI *fn_pdw)(LPPRINTDLGW);
        typedef BOOL (WINAPI *fn_psdw)(LPPAGESETUPDLGW);
        typedef void (WINAPI *fn_ssync)(HWND, BOOL, UINT);
        typedef INT_PTR (WINAPI *fn_ord100)(HWND, UINT, WPARAM, LPARAM);
        typedef HBITMAP (WINAPI *fn_ord101)(int, DWORD, DWORD);
        fn_gofnw pGofnW = (fn_gofnw)(void *)GetProcAddress(hcd, "GetOpenFileNameW");
        fn_cdee pCdee = (fn_cdee)(void *)GetProcAddress(hcd, "CommDlgExtendedError");
        fn_pdw pPdW = (fn_pdw)(void *)GetProcAddress(hcd, "PrintDlgW");
        fn_psdw pPsdW = (fn_psdw)(void *)GetProcAddress(hcd, "PageSetupDlgW");
        fn_ssync pSsync = (fn_ssync)(void *)GetProcAddress(hcd, "Ssync_ANSI_UNICODE_Struct_For_WOW");
        fn_ord100 pOrd100 = (fn_ord100)(void *)GetProcAddress(hcd, MAKEINTRESOURCEA(100));
        fn_ord101 pOrd101 = (fn_ord101)(void *)GetProcAddress(hcd, MAKEINTRESOURCEA(101));

        if (pGofnW && pCdee) {
            WCHAR fb[MAX_PATH] = { 0 };
            OPENFILENAMEW bad;
            memset(&bad, 0, sizeof(bad));
            BOOL r0 = pGofnW(&bad);
            sf_log_step(cfg, P, 0, st++, "ofn_bad_size", r0, pCdee(), "");

            /* Win11 26100 opens a modal Vista+ dialog if OFN_EXPLORER is set with lpfnHook=NULL;
             * omit OFN_EXPLORER so legacy validation returns CDERR_NOHOOK/CDERR_NOTEMPLATE non-modally. */
            bad.lStructSize = sizeof(bad);
            bad.lpstrFile = fb; bad.nMaxFile = MAX_PATH;
            bad.Flags = OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
            bad.lpfnHook = NULL;
            BOOL r1 = pGofnW(&bad);
            sf_log_step(cfg, P, 0, st++, "ofn_hook_nohook", r1, pCdee(), "");

            bad.Flags = OFN_ENABLETEMPLATE | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
            bad.hInstance = hinst;
            bad.lpfnHook = p8s5_ofn_autocancel_hook;
            BOOL r2 = pGofnW(&bad);
            sf_log_step(cfg, P, 0, st++, "ofn_tmpl_noname", r2, pCdee(), "");

            /* Single headless OFN_ENABLETEMPLATEHANDLE + OFN_ENABLEHOOK auto-cancel check */
            {
#pragma pack(push, 2)
                struct {
                    DLGTEMPLATE hdr;
                    WORD menu, cls, title;
                    DLGITEMTEMPLATE item;
                    WORD icls_ff, icls_static, ititle, iextra;
                } tmpl;
#pragma pack(pop)
                memset(&tmpl, 0, sizeof(tmpl));
                tmpl.hdr.style = WS_CHILD | DS_CONTROL;
                tmpl.hdr.cdit = 1; tmpl.hdr.cx = 80; tmpl.hdr.cy = 20;
                tmpl.item.style = WS_CHILD | WS_VISIBLE;
                tmpl.item.x = 2; tmpl.item.y = 2; tmpl.item.cx = 40; tmpl.item.cy = 10;
                tmpl.item.id = 7777;
                tmpl.icls_ff = 0xFFFF; tmpl.icls_static = 0x0082;
                OPENFILENAMEW ofn;
                memset(&ofn, 0, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hInstance = (HINSTANCE)&tmpl;
                ofn.lpstrFile = fb; ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_EXPLORER | OFN_ENABLETEMPLATEHANDLE | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
                ofn.lpfnHook = p8s5_ofn_autocancel_hook;
                g_ofn_hook_events = 0;
                BOOL r3 = pGofnW(&ofn);
                sf_log_step(cfg, P, 0, st++, "ofn_hook_cancel", r3, pCdee(), "ev=%d", g_ofn_hook_events != 0);
            }
        }
        if (pPdW && pCdee) {
            PRINTDLGW pd;
            memset(&pd, 0, sizeof(pd));
            BOOL r0 = pPdW(&pd);
            sf_log_step(cfg, P, 0, st++, "pdlg_bad_size", r0, pCdee(), "");

            pd.lStructSize = sizeof(pd);
            pd.Flags = PD_ENABLEPRINTHOOK;
            BOOL r1 = pPdW(&pd);
            sf_log_step(cfg, P, 0, st++, "pdlg_no_hook", r1, pCdee(), "");
        }
        if (pPsdW && pCdee) {
            PAGESETUPDLGW psd;
            memset(&psd, 0, sizeof(psd));
            BOOL r0 = pPsdW(&psd);
            sf_log_step(cfg, P, 0, st++, "psdlg_bad_size", r0, pCdee(), "");
        }
        HWND hw = CreateWindowExW(0, L"STATIC", L"c", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
        if (pSsync && hw) {
            DWORD exc_ss = 0;
            sf_gle_arm();
            SF_TRY { pSsync(NULL, TRUE, 0); } SF_CATCH(exc_ss) { } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "ssync_null", (int64_t)(uint32_t)exc_ss, exc_ss ? 0 : sf_gle_read(), "");

            exc_ss = 0;
            sf_gle_arm();
            SF_TRY { pSsync(hw, TRUE, 99); } SF_CATCH(exc_ss) { } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "ssync_badtype", (int64_t)(uint32_t)exc_ss, exc_ss ? 0 : sf_gle_read(), "");

            exc_ss = 0;
            sf_gle_arm();
            SF_TRY { pSsync(hw, TRUE, 2); } SF_CATCH(exc_ss) { } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "ssync_valid", (int64_t)(uint32_t)exc_ss, exc_ss ? 0 : sf_gle_read(), "");
        }
        if (pOrd100 && hw) {
            volatile INT_PTR r0 = 0, r1 = 0;
            DWORD exc_100 = 0;
            SF_TRY { r0 = pOrd100(hw, WM_INITDIALOG, 0, 0); } SF_CATCH(exc_100) { r0 = (INT_PTR)(int32_t)exc_100; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "cd_ord100_init", r0, 0, "seh=0x%lx", (unsigned long)exc_100);
            exc_100 = 0;
            SF_TRY { r1 = pOrd100(hw, WM_USER + 1, 0, 0); } SF_CATCH(exc_100) { r1 = (INT_PTR)(int32_t)exc_100; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "cd_ord100_user", r1, 0, "seh=0x%lx", (unsigned long)exc_100);
        }
        if (pOrd101) {
            volatile HBITMAP bm = NULL;
            DWORD exc_101 = 0;
            sf_gle_arm();
            SF_TRY { bm = pOrd101(9999, 0, 0); } SF_CATCH(exc_101) { bm = NULL; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "cd_ord101_miss",
                        exc_101 ? (int64_t)(int32_t)exc_101 : (int64_t)(bm != NULL),
                        exc_101 ? 0 : sf_gle_read(), "seh=0x%lx", (unsigned long)exc_101);
            if (bm) DeleteObject(bm);
        }
        if (hw) DestroyWindow(hw);
    }

    /* 9. IFileSaveDialog Set/GetProperties & IFileDialogCustomize::RemoveAllControlItems */
    {
        IFileSaveDialog *fsd = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IFileSaveDialog, (void **)&fsd);
        sf_log_step(cfg, P, 0, st++, "fsd_create", hr, 0, "ok=%d", fsd != NULL);
        if (fsd) {
            IPropertyStore *ps = NULL;
            hr = IFileSaveDialog_GetProperties(fsd, &ps);
            sf_log_step(cfg, P, 0, st++, "fsd_getprop_init", hr, 0, "p=%d", ps != NULL);
            if (ps) IPropertyStore_Release(ps);

            hr = IFileSaveDialog_SetCollectedProperties(fsd, NULL, FALSE);
            sf_log_step(cfg, P, 0, st++, "fsd_setcoll", hr, 0, "");

            ps = NULL;
            hr = IFileSaveDialog_GetProperties(fsd, &ps);
            sf_log_step(cfg, P, 0, st++, "fsd_getprop_coll", hr, 0, "p=%d", ps != NULL);
            if (ps) IPropertyStore_Release(ps);

            HMODULE hps = LoadLibraryA("propsys.dll");
            typedef HRESULT (WINAPI *fn_pscm)(REFIID, void **);
            fn_pscm pPscm = hps ? (fn_pscm)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
            IPropertyStore *psin = NULL;
            if (pPscm && SUCCEEDED(pPscm(&IID_IPropertyStore, (void **)&psin)) && psin) {
                PROPERTYKEY pk = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } }, 2 };
                PROPVARIANT v;
                PropVariantInit(&v);
                v.vt = VT_LPWSTR;
                v.pwszVal = (LPWSTR)L"P8S5Title";
                IPropertyStore_SetValue(psin, &pk, &v);
                hr = IFileSaveDialog_SetProperties(fsd, psin);
                IPropertyStore *psout = NULL;
                HRESULT hr2 = IFileSaveDialog_GetProperties(fsd, &psout);
                PROPVARIANT got;
                PropVariantInit(&got);
                if (SUCCEEDED(hr2) && psout) {
                    IPropertyStore_GetValue(psout, &pk, &got);
                    IPropertyStore_Release(psout);
                }
                sf_log_step(cfg, P, 0, st++, "fsd_prop_rt", hr, 0, "hr2=0x%lx,vt=%u,h=%016llx",
                            (unsigned long)hr2, (unsigned)got.vt,
                            (unsigned long long)hash_wstr_lower(got.vt == VT_LPWSTR ? got.pwszVal : L""));
                PropVariantClear(&got);
                IPropertyStore_Release(psin);
            }
            if (hps) FreeLibrary(hps);

            hr = IFileSaveDialog_SetFileNameLabel(fsd, L"SaveAsLabel:");
            sf_log_step(cfg, P, 0, st++, "fsd_setlabel", hr, 0, "");

            IFileDialogCustomize *fdc = NULL;
            if (SUCCEEDED(IFileSaveDialog_QueryInterface(fsd, &IID_IFileDialogCustomize, (void **)&fdc)) && fdc) {
                HRESULT hadd = IFileDialogCustomize_AddComboBox(fdc, 20);
                HRESULT hrem = IFileDialogCustomize_RemoveAllControlItems(fdc, 20);
                sf_log_step(cfg, P, 0, st++, "fdc_remall", hrem, 0, "add=0x%lx", (unsigned long)hadd);
                IFileDialogCustomize_Release(fdc);
            }
            IFileSaveDialog_Release(fsd);
        }
    }

    /* 10. oledlg.cpp: OleUICanConvertOrActivateAs & OleUIUpdateLinksW(NULL) */
    if (hold) {
        typedef BOOL (WINAPI *fn_ccan)(const GUID *, BOOL, WORD);
        typedef BOOL (WINAPI *fn_updW)(void *, HWND, LPWSTR, int);
        typedef BOOL (WINAPI *fn_updA)(void *, HWND, LPSTR, int);
        typedef UINT (WINAPI *fn_insW)(void *);
        fn_ccan pCan = (fn_ccan)(void *)GetProcAddress(hold, "OleUICanConvertOrActivateAs");
        fn_updW pUpdW = (fn_updW)(void *)GetProcAddress(hold, "OleUIUpdateLinksW");
        fn_updA pUpdA = (fn_updA)(void *)GetProcAddress(hold, "OleUIUpdateLinksA");
        fn_insW pInsW = (fn_insW)(void *)GetProcAddress(hold, "OleUIInsertObjectW");
        if (pCan) {
            volatile BOOL r_n = FALSE, r_0 = FALSE, r_1 = FALSE;
            DWORD exc_ol = 0;
            SF_TRY { r_n = pCan(NULL, FALSE, CF_TEXT); } SF_CATCH(exc_ol) { r_n = (BOOL)exc_ol; } SF_TRY_END;
            SF_TRY { r_0 = pCan(&kCLSID_BogusOle_, FALSE, CF_TEXT); } SF_CATCH(exc_ol) { r_0 = (BOOL)exc_ol; } SF_TRY_END;
            SF_TRY { r_1 = pCan(&kCLSID_BogusOle_, TRUE, CF_UNICODETEXT); } SF_CATCH(exc_ol) { r_1 = (BOOL)exc_ol; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "oleui_can_null", (int64_t)(uint32_t)r_n, 0, "");
            sf_log_step(cfg, P, 0, st++, "oleui_can_bogus0", (int64_t)(uint32_t)r_0, 0, "");
            sf_log_step(cfg, P, 0, st++, "oleui_can_bogus1", (int64_t)(uint32_t)r_1, 0, "");
        }
        if (pUpdW) {
            volatile BOOL u0 = FALSE, u1 = FALSE;
            DWORD exc_ol = 0;
            SF_TRY { u0 = pUpdW(NULL, NULL, NULL, 0); } SF_CATCH(exc_ol) { u0 = (BOOL)exc_ol; } SF_TRY_END;
            SF_TRY { u1 = pUpdW(NULL, NULL, NULL, 1); } SF_CATCH(exc_ol) { u1 = (BOOL)exc_ol; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "oleui_updw_null0", (int64_t)(uint32_t)u0, 0, "");
            sf_log_step(cfg, P, 0, st++, "oleui_updw_null1", (int64_t)(uint32_t)u1, 0, "");
        }
        if (pUpdA) {
            volatile BOOL ua = FALSE;
            DWORD exc_ol = 0;
            SF_TRY { ua = pUpdA(NULL, NULL, NULL, 1); } SF_CATCH(exc_ol) { ua = (BOOL)exc_ol; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "oleui_upda_null", (int64_t)(uint32_t)ua, 0, "");
        }
        if (pInsW) {
            DWORD bad_hdr[4] = { 0, 0, 0, 0 };
            volatile UINT in0 = 0, in1 = 0;
            DWORD exc_ol = 0;
            SF_TRY { in0 = pInsW(NULL); } SF_CATCH(exc_ol) { in0 = exc_ol; } SF_TRY_END;
            SF_TRY { in1 = pInsW(bad_hdr); } SF_CATCH(exc_ol) { in1 = exc_ol; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "oleui_ins_null", in0, 0, "");
            sf_log_step(cfg, P, 0, st++, "oleui_ins_badcb", in1, 0, "");
        }
    }

    /* 11. richedit.cpp: EM_DISPLAYBAND(NULL) & Math* boundary probes */
    if (hre) {
        HWND re = CreateWindowExW(0, L"RichEdit20W", L"P8S5Init", WS_POPUP | ES_MULTILINE,
                                  0, 0, 120, 60, NULL, NULL, hinst, NULL);
        if (re) {
            LRESULT r0 = SendMessageW(re, EM_DISPLAYBAND, 0, 0);
            RECT b = { 0, 0, 1200, 600 };
            LRESULT r1 = SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&b);
            sf_log_step(cfg, P, 0, st++, "re_dispband_init", r0, 0, "pre=%lld", (long long)r1);
            DestroyWindow(re);
        }
    }
    if (hms) {
        typedef LONG (WINAPI *fn_mbu)(void *, void *, LONG);
        typedef LONG (WINAPI *fn_mtr)(void *, DWORD);
        fn_mbu pMbu = (fn_mbu)(void *)GetProcAddress(hms, "MathBuildUp");
        fn_mbu pMbd = (fn_mbu)(void *)GetProcAddress(hms, "MathBuildDown");
        fn_mtr pMtr = (fn_mtr)(void *)GetProcAddress(hms, "MathTranslate");
        if (pMbu) {
            volatile LONG rm = 0; DWORD exc_m = 0;
            SF_TRY { rm = pMbu(NULL, NULL, 0); } SF_CATCH(exc_m) { rm = (LONG)exc_m; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "re_math_bu_null", (int64_t)(uint32_t)rm, 0, "");
        }
        if (pMbd) {
            volatile LONG rm = 0; DWORD exc_m = 0;
            SF_TRY { rm = pMbd(NULL, NULL, 0); } SF_CATCH(exc_m) { rm = (LONG)exc_m; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "re_math_bd_null", (int64_t)(uint32_t)rm, 0, "");
        }
        if (pMtr) {
            volatile LONG rm = 0; DWORD exc_m = 0;
            SF_TRY { rm = pMtr(NULL, 0); } SF_CATCH(exc_m) { rm = (LONG)exc_m; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "re_math_tr_null", (int64_t)(uint32_t)rm, 0, "");
        }
    }

    if (hms) FreeLibrary(hms);
    if (hre) FreeLibrary(hre);
    if (hold) FreeLibrary(hold);
    if (hcd) FreeLibrary(hcd);
    UnregisterClassW(wc.lpszClassName, hinst);
}

static void win_ui_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "win_ui";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xA11CE001ULL);
    HINSTANCE hinst = GetModuleHandleW(NULL);

    HMODULE hre = LoadLibraryA("riched20.dll");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = p8s5_ui_wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"TitP8S5S2UiCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"s2", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, hinst, NULL);
    HWND re = hre ? CreateWindowExW(0, L"RichEdit20W", L"SeedText", WS_POPUP | ES_MULTILINE, 0, 0, 160, 64, NULL, NULL, hinst, NULL) : NULL;

    HDC memdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 128;
    bmi.bmiHeader.biHeight = -48;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HBITMAP dib = memdc ? CreateDIBSection(memdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) : NULL;
    HGDIOBJ old_bm = (memdc && dib) ? SelectObject(memdc, dib) : NULL;

    XlateWorker xw;
    int xw_ok = xw_start(&xw);

    HHOOK hooks[4] = { NULL, NULL, NULL, NULL };
    static const int hook_ids[4] = { WH_SHELL, WH_FOREGROUNDIDLE, WH_DEBUG, WH_CALLWNDPROC };
    static const HOOKPROC hook_fns[4] = { p8s5_noop_hook, p8s5_noop_hook, p8s5_dbg_hook, p8s5_cwp_hook };
    DWORD tid = GetCurrentThreadId();

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        sf_set_ctx(cfg, P, seed, step, "win_ui_s2");

        if (op == 0) {
            /* Install or unhook WH_SHELL / WH_FOREGROUNDIDLE / WH_DEBUG / WH_CALLWNDPROC */
            uint32_t slot = sf_rng_u32(&rng) % 4u;
            if (!hooks[slot]) {
                sf_gle_arm();
                hooks[slot] = SetWindowsHookExW(hook_ids[slot], hook_fns[slot], NULL, tid);
                sf_log_step(cfg, P, seed, step, "hook_set", hooks[slot] != NULL, sf_gle_read(), "id=%d", hook_ids[slot]);
            } else {
                sf_gle_arm();
                BOOL u = UnhookWindowsHookEx(hooks[slot]);
                hooks[slot] = NULL;
                sf_log_step(cfg, P, seed, step, "hook_unhook", u, sf_gle_read(), "id=%d", hook_ids[slot]);
            }
        } else if (op == 1 && hw) {
            /* Trigger hook chain with WH_DEBUG pass-through or suppression */
            g_wh_dbg_calls = g_wh_cwp_calls = g_wh_dbg_order = 0;
            int sup = (int)(sf_rng_u32(&rng) & 1u);
            g_wh_dbg_suppress = sup;
            LRESULT r = SendMessageW(hw, WM_APP + 77, step, (LPARAM)sup);
            g_wh_dbg_suppress = 0;
            MSG pm;
            PeekMessageW(&pm, NULL, 0, 0, PM_NOREMOVE);
            sf_log_step(cfg, P, seed, step, "hook_trigger", r, 0,
                        "sup=%d,dbg=%d,cwp=%d,ord=%d",
                        sup, g_wh_dbg_calls, g_wh_cwp_calls, g_wh_dbg_order);
        } else if (op == 2 && re && memdc && bits) {
            /* RichEdit EM_FORMATRANGE -> EM_DISPLAYBAND */
            WCHAR txt[48];
            _snwprintf(txt, 48, L"Line %u\r\nMMMM%u", (unsigned)step, (unsigned)(sf_rng_u32(&rng) % 100u));
            SetWindowTextW(re, txt);
            for (int i = 0; i < 128 * 48; i++) bits[i] = 0x00FFFFFFu;
            FORMATRANGE fr;
            memset(&fr, 0, sizeof(fr));
            fr.hdc = memdc; fr.hdcTarget = memdc;
            fr.rc.right = 128 * 15; fr.rc.bottom = 48 * 15;
            fr.rcPage = fr.rc;
            fr.chrg.cpMin = 0; fr.chrg.cpMax = -1;
            LRESULT cp = SendMessageW(re, EM_FORMATRANGE, 0, (LPARAM)&fr);
            RECT band = fr.rc;
            LRESULT ok = SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&band);
            int ink = 0;
            for (int i = 0; i < 128 * 48; i++) if ((bits[i] & 0x00FFFFFFu) != 0x00FFFFFFu) { ink = 1; break; }
            SendMessageW(re, EM_FORMATRANGE, 0, 0);
            sf_log_step(cfg, P, seed, step, "re_fmt_band", ok, 0, "cp_pos=%d,ink=%d", cp > 0, ink);
        } else if (op == 3 && re) {
            /* RichEdit IRichEditOle + EM_GETOLEINTERFACE */
            struct { const P8RichEditOleVtbl *lpVtbl; } *ole = NULL;
            LRESULT got = SendMessageW(re, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
            LONG oc = -1, lc = -1;
            HRESULT hcs = E_FAIL;
            if (got && ole) {
                oc = ole->lpVtbl->GetObjectCount(ole);
                lc = ole->lpVtbl->GetLinkCount(ole);
                IUnknown *cs = NULL;
                hcs = ole->lpVtbl->GetClientSite(ole, (void **)&cs);
                if (cs) IUnknown_Release(cs);
                ole->lpVtbl->Release(ole);
            }
            sf_log_step(cfg, P, seed, step, "re_ole_iface", got != 0, 0,
                        "oc=%ld,lc=%ld,cs=0x%lx", (long)oc, (long)lc, (unsigned long)hcs);
        } else if (op == 4 && hre) {
            /* RichEdit CreateTextServices + TxGetDropTarget + DragEnter/Over/Drop */
            const IID *pTS = (const IID *)(void *)GetProcAddress(hre, "IID_ITextServices");
            typedef HRESULT (WINAPI *fn_cts)(IUnknown *, void *, IUnknown **);
            fn_cts pCTS = (fn_cts)(void *)GetProcAddress(hre, "CreateTextServices");
            HRESULT hr = E_FAIL;
            uint64_t thash = 0;
            if (pTS && pCTS) {
                P8ReHost host = { &g_p8rh_vtbl, 1, { 0, 0, 160, 60 } };
                IUnknown *unk = NULL;
                hr = pCTS(NULL, &host, &unk);
                if (SUCCEEDED(hr) && unk) {
                    P8ReTS *ts = NULL;
                    if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts)) && ts) {
                        IDropTarget *dt = NULL;
                        hr = ts->lpVtbl->TxGetDropTarget(ts, &dt);
                        if (SUCCEEDED(hr) && dt) {
                            P8TextDataObj dobj = { &g_p8td_vtbl, 1, L"DropP8S5" };
                            POINTL pt = { 8, 8 };
                            DWORD eff = DROPEFFECT_COPY;
                            IDropTarget_DragEnter(dt, (IDataObject *)&dobj, 0, pt, &eff);
                            eff = DROPEFFECT_COPY;
                            IDropTarget_DragOver(dt, 0, pt, &eff);
                            eff = DROPEFFECT_COPY;
                            hr = IDropTarget_Drop(dt, (IDataObject *)&dobj, 0, pt, &eff);
                            BSTR bt = NULL;
                            if (SUCCEEDED(ts->lpVtbl->TxGetText(ts, &bt)) && bt) {
                                thash = hash_wstr_lower(bt);
                                SysFreeString(bt);
                            }
                            IDropTarget_Release(dt);
                        }
                        ts->lpVtbl->Release(ts);
                    }
                    unk->lpVtbl->Release(unk);
                }
            }
            sf_log_step(cfg, P, seed, step, "re_tx_drop", hr, 0, "h=%016llx", (unsigned long long)thash);
        } else if (op == 5 && xw_ok) {
            /* SendMessageTimeoutW pointer-msg fast roundtrip & timeout deadline */
            int mode = (int)(sf_rng_u32(&rng) % 3u);
            DWORD_PTR res = 0;
            if (mode == 0) {
                xw.slow = 0;
                WCHAR buf[32] = { 0 };
                sf_gle_arm();
                LRESULT ok = SendMessageTimeoutW(xw.hwnd, WM_GETTEXT, 32, (LPARAM)buf, SMTO_NORMAL, 1000, &res);
                sf_log_step(cfg, P, seed, step, "smto_gettext", ok != 0, sf_gle_read(),
                            "res=%llu,h=%016llx", (unsigned long long)res, (unsigned long long)hash_wstr_lower(buf));
            } else if (mode == 1) {
                xw.slow = 0;
                DWORD pay = 0xCAFE0000u | step;
                COPYDATASTRUCT cds = { 1, 4, &pay };
                xw.cd_val = 0;
                sf_gle_arm();
                LRESULT ok = SendMessageTimeoutW(xw.hwnd, WM_COPYDATA, 0, (LPARAM)&cds, SMTO_NORMAL, 1000, &res);
                sf_log_step(cfg, P, seed, step, "smto_copydata", ok != 0, sf_gle_read(),
                            "res=%llu,val=%lu", (unsigned long long)res, (unsigned long)xw.cd_val);
            } else {
                xw.slow = 1;
                InterlockedExchange(&xw.entered, 0);
                ResetEvent(xw.release_slow);
                ResetEvent(xw.done_slow);
                WCHAR sbuf[32];
                memset(sbuf, 0x41, sizeof(sbuf));
                sf_gle_arm();
                LRESULT ok = SendMessageTimeoutW(xw.hwnd, WM_GETTEXT, 32, (LPARAM)sbuf, SMTO_NORMAL, 50, &res);
                DWORD gle = sf_gle_read();
                memset(sbuf, 0x55, sizeof(sbuf));
                SetEvent(xw.release_slow);
                if (InterlockedCompareExchange(&xw.entered, 0, 0) != 0)
                    WaitForSingleObject(xw.done_slow, 2000);
                int intact = 1;
                for (size_t i = 0; i < sizeof(sbuf); i++) if (((const BYTE *)sbuf)[i] != 0x55) intact = 0;
                sf_log_step(cfg, P, seed, step, "smto_timeout", ok != 0, gle, "intact=%d", intact);
            }
        } else {
            /* RichEdit EM_STREAMIN SF_TEXT roundtrip */
            const char *msg = "StepStreamText";
            RtfStreamCtx rsc = { (const uint8_t *)msg, strlen(msg), 0 };
            EDITSTREAM es;
            es.dwCookie = (DWORD_PTR)(uintptr_t)&rsc;
            es.dwError = 0;
            es.pfnCallback = p8_editstream_cb;
            LRESULT nr = re ? SendMessageW(re, EM_STREAMIN, SF_TEXT, (LPARAM)&es) : 0;
            sf_log_step(cfg, P, seed, step, "re_stream_txt", nr, es.dwError, "");
        }
    }

    for (int i = 0; i < 4; i++) if (hooks[i]) UnhookWindowsHookEx(hooks[i]);
    if (xw_ok) xw_stop(&xw);
    if (memdc && old_bm) SelectObject(memdc, old_bm);
    if (dib) DeleteObject(dib);
    if (memdc) DeleteDC(memdc);
    if (re) DestroyWindow(re);
    if (hw) DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, hinst);
    if (hre) FreeLibrary(hre);
}

static void win_ui_stage3a(sf_config_t *cfg) {
    const char *P = "win_ui";
    static const char kRtfSeed1[] =
        "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\pard\\f0 Hello {\\b World} \\u945?\\par}";
    static const char kRtfSeed2[] =
        "{\\rtf1\\ansi{\\colortbl;\\red255\\green0\\blue0;}\\cf1\\i Math {\\mmath x+y}\\par}";

    HMODULE hre = LoadLibraryA("riched20.dll");
    if (!hre) return;
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                              0, 0, 160, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!re) { FreeLibrary(hre); return; }

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A010001ULL);
        for (uint32_t m = 0; m < 4; m++) {
            uint8_t buf[256];
            const char *src = (m & 1) ? kRtfSeed2 : kRtfSeed1;
            size_t slen = strlen(src);
            memcpy(buf, src, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, sizeof(buf) - 1);
            buf[mlen] = 0;

            SetWindowTextW(re, L"");
            RtfStreamCtx rsc = { buf, mlen, 0 };
            EDITSTREAM es;
            es.dwCookie = (DWORD_PTR)(uintptr_t)&rsc;
            es.dwError = 0;
            es.pfnCallback = p8_editstream_cb;
            LRESULT r = SendMessageW(re, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            WCHAR out[128] = { 0 };
            LRESULT gl = SendMessageW(re, WM_GETTEXT, 128, (LPARAM)out);
            sf_log_step(cfg, P, seed, 3000u + m, "mut_rtf", r >= 0, es.dwError,
                        "gl=%lld,h=%016llx", (long long)gl, (unsigned long long)sf_hash_bytes(out, (size_t)(gl > 0 ? gl : 0) * sizeof(WCHAR)));
        }
    }
    DestroyWindow(re);
    FreeLibrary(hre);
}

static DWORD WINAPI win_ui_mt_worker(LPVOID arg) {
    DWORD end = *(DWORD *)arg;
    DWORD tid = GetCurrentThreadId();
    HMODULE hre = LoadLibraryA("riched20.dll");
    while ((int)(GetTickCount() - end) < 0) {
        HHOOK h1 = SetWindowsHookExW(WH_DEBUG, p8s5_noop_hook, NULL, tid);
        HHOOK h2 = SetWindowsHookExW(WH_SHELL, p8s5_noop_hook, NULL, tid);
        HHOOK h3 = SetWindowsHookExW(WH_FOREGROUNDIDLE, p8s5_noop_hook, NULL, tid);
        if (hre) {
            HWND re = CreateWindowExW(0, L"RichEdit20W", L"MT", WS_POPUP | ES_MULTILINE,
                                      0, 0, 64, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
            if (re) {
                SendMessageW(re, EM_DISPLAYBAND, 0, 0);
                DestroyWindow(re);
            }
        }
        if (h3) UnhookWindowsHookEx(h3);
        if (h2) UnhookWindowsHookEx(h2);
        if (h1) UnhookWindowsHookEx(h1);
    }
    if (hre) FreeLibrary(hre);
    return 0;
}

static void win_ui_stage3b(sf_config_t *cfg) {
    DWORD end = GetTickCount() + 150;
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, win_ui_mt_worker, &end, 0, NULL);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    sf_log_step(cfg, "win_ui", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: shell_shlw
 * ============================================================================ */

typedef struct P8NetAddrInfo {
    int Format;
    union {
        struct { WCHAR Address[256]; WCHAR Port[6]; } NamedAddress;
        SOCKADDR_IN Ipv4Address;
        SOCKADDR_IN6 Ipv6Address;
        BYTE raw[524];
    };
} P8NetAddrInfo;

typedef struct P8NcAddr {
    P8NetAddrInfo *pAddrInfo;
    USHORT PortNumber;
    BYTE PrefixLength;
} P8NcAddr;

typedef struct P8AssocElem {
    int ac;
    HKEY hkClass;
    const WCHAR *pszClass;
} P8AssocElem;

/* ThreadUndoManager COM interfaces */
typedef struct P8UndoMgr P8UndoMgr;
typedef struct P8EnumUndo P8EnumUndo;
typedef struct P8UndoUnit P8UndoUnit;

struct P8EnumUndoVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8EnumUndo *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8EnumUndo *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8EnumUndo *);
    HRESULT (STDMETHODCALLTYPE *Next)(P8EnumUndo *, ULONG, void **, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Skip)(P8EnumUndo *, ULONG);
    HRESULT (STDMETHODCALLTYPE *Reset)(P8EnumUndo *);
    HRESULT (STDMETHODCALLTYPE *Clone)(P8EnumUndo *, P8EnumUndo **);
};
struct P8EnumUndo { const struct P8EnumUndoVtbl *lpVtbl; };

struct P8UndoMgrVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8UndoMgr *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8UndoMgr *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8UndoMgr *);
    HRESULT (STDMETHODCALLTYPE *Open)(P8UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(P8UndoMgr *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(P8UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *GetOpenParentState)(P8UndoMgr *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *DiscardFrom)(P8UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *UndoTo)(P8UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *RedoTo)(P8UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *EnumUndoable)(P8UndoMgr *, P8EnumUndo **);
    HRESULT (STDMETHODCALLTYPE *EnumRedoable)(P8UndoMgr *, P8EnumUndo **);
    HRESULT (STDMETHODCALLTYPE *GetLastUndoDescription)(P8UndoMgr *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetLastRedoDescription)(P8UndoMgr *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *Enable)(P8UndoMgr *, BOOL);
};
struct P8UndoMgr { const struct P8UndoMgrVtbl *lpVtbl; };

struct P8UndoUnitVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8UndoUnit *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8UndoUnit *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8UndoUnit *);
    HRESULT (STDMETHODCALLTYPE *Do)(P8UndoUnit *, P8UndoMgr *);
    HRESULT (STDMETHODCALLTYPE *GetDescription)(P8UndoUnit *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetUnitType)(P8UndoUnit *, CLSID *, LONG *);
    HRESULT (STDMETHODCALLTYPE *OnNextAdd)(P8UndoUnit *);
    HRESULT (STDMETHODCALLTYPE *Open)(P8UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(P8UndoUnit *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(P8UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *FindUnit)(P8UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *GetParentState)(P8UndoUnit *, DWORD *);
};
struct P8UndoUnit {
    const struct P8UndoUnitVtbl *lpVtbl;
    LONG refs;
    const WCHAR *desc;
    volatile LONG do_count;
    volatile LONG child_adds;
    P8UndoUnit *inverse;
};

static HRESULT STDMETHODCALLTYPE p8uu_qi(P8UndoUnit *s, REFIID r, void **o) {
    if (IsEqualIID(r, &kIID_IUnknown_) || IsEqualIID(r, &kIID_IOleUndoUnit_) || IsEqualIID(r, &kIID_IOleParentUndoUnit_)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE p8uu_ar(P8UndoUnit *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE p8uu_rl(P8UndoUnit *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE p8uu_do(P8UndoUnit *s, P8UndoMgr *mgr) {
    InterlockedIncrement(&s->do_count);
    if (mgr && s->inverse) mgr->lpVtbl->Add(mgr, s->inverse);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE p8uu_desc(P8UndoUnit *s, BSTR *out) {
    *out = SysAllocString(s->desc);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE p8uu_type(P8UndoUnit *s, CLSID *c, LONG *id) { (void)s; if (c) memset(c, 0, sizeof(*c)); if (id) *id = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE p8uu_ona(P8UndoUnit *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE p8uu_open(P8UndoUnit *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE p8uu_close(P8UndoUnit *s, void *p, BOOL f) { (void)s; (void)p; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE p8uu_add(P8UndoUnit *s, void *u) { (void)u; InterlockedIncrement(&s->child_adds); return S_OK; }
static HRESULT STDMETHODCALLTYPE p8uu_find(P8UndoUnit *s, void *u) { (void)s; (void)u; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE p8uu_state(P8UndoUnit *s, DWORD *st) { (void)s; *st = 0; return S_OK; }
static const struct P8UndoUnitVtbl g_p8uu_vtbl = {
    p8uu_qi, p8uu_ar, p8uu_rl, p8uu_do, p8uu_desc, p8uu_type, p8uu_ona,
    p8uu_open, p8uu_close, p8uu_add, p8uu_find, p8uu_state
};

/* Mock DFM callback for CDefFolderMenu_Create2 */
static UINT g_p8_dfm_cch = 0;
static HRESULT CALLBACK p8_dfm_cb(IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT uMsg, WPARAM wp, LPARAM lp) {
    (void)psf; (void)hwnd; (void)pdtobj;
    if (uMsg == 1 /* DFM_MERGECONTEXTMENU */) {
        QCMINFO *q = (QCMINFO *)lp;
        if (q && q->idCmdFirst <= q->idCmdLast) q->idCmdFirst += 2;
        return S_OK;
    }
    if (uMsg == 5 /* DFM_GETHELPTEXT */ || uMsg == 11 /* DFM_GETHELPTEXTW */) {
        g_p8_dfm_cch = (UINT)((wp >> 16) & 0xFFFFu);
        if (lp && g_p8_dfm_cch > 0) {
            if (uMsg == 5) lstrcpynA((char *)lp, "p8help", (int)g_p8_dfm_cch);
            else lstrcpynW((WCHAR *)lp, L"p8help", (int)g_p8_dfm_cch);
        }
        return S_OK;
    }
    return E_NOTIMPL;
}

static void shell_shlw_stage1(sf_config_t *cfg) {
    const char *P = "shell_shlw";
    uint32_t st = 0;
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");

    /* 1. InitNetworkAddressControl + msctls_netaddress */
    if (sh32) {
        typedef BOOL (WINAPI *fn_initnet)(void);
        fn_initnet pInitNet = (fn_initnet)(void *)GetProcAddress(sh32, "InitNetworkAddressControl");
        if (pInitNet) {
            BOOL r1 = pInitNet();
            BOOL r2 = pInitNet();
            sf_log_step(cfg, P, 0, st++, "netaddr_init", r1 && r2, 0, "");
            HWND par = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
            HWND na = par ? CreateWindowExW(0, L"msctls_netaddress", L"", WS_CHILD, 0, 0, 180, 24, par, NULL, GetModuleHandleW(NULL), NULL) : NULL;
            if (na) {
                LRESULT def_allow = SendMessageW(na, NCM_GETALLOWTYPE, 0, 0);
                sf_log_step(cfg, P, 0, st++, "netaddr_defallow", def_allow, 0, "");
                DWORD allow = NET_STRING_IPV4_ADDRESS | NET_STRING_IPV4_SERVICE | NET_STRING_IPV6_ADDRESS | NET_STRING_NAMED_ADDRESS;
                LRESULT sret = SendMessageW(na, NCM_SETALLOWTYPE, allow, 0);
                LRESULT gret = SendMessageW(na, NCM_GETALLOWTYPE, 0, 0);
                sf_log_step(cfg, P, 0, st++, "netaddr_setallow", sret, 0, "got=%lu", (unsigned long)gret);

                static const WCHAR *addrs[5] = {
                    L"192.168.1.42", L"10.20.30.40:8080", L"::1", L"example.com", L"bad host!!!"
                };
                for (int i = 0; i < 5; i++) {
                    P8NetAddrInfo info;
                    P8NcAddr nc;
                    memset(&info, 0, sizeof(info));
                    memset(&nc, 0, sizeof(nc));
                    nc.pAddrInfo = &info;
                    SetWindowTextW(na, addrs[i]);
                    LRESULT gr = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
                    sf_log_step(cfg, P, 0, st++, "netaddr_parse", gr, 0,
                                "i=%d,fmt=%d,port=%u", i, info.Format, (unsigned)nc.PortNumber);
                }
                LRESULT gnull = SendMessageW(na, NCM_GETADDRESS, 0, 0);
                sf_log_step(cfg, P, 0, st++, "netaddr_null", gnull, 0, "");
                DestroyWindow(na);
            }
            if (par) DestroyWindow(par);
        }
    }

    /* 2. IShellFolder2::GetDefaultColumn/SearchGUID + IPersistFolder3::GetFolderTargetInfo */
    {
        IShellFolder *desk = NULL;
        HRESULT hr = SHGetDesktopFolder(&desk);
        sf_log_step(cfg, P, 0, st++, "sh_desktop", hr, 0, "ok=%d", desk != NULL);
        if (desk) {
            IShellFolder2 *sf2 = NULL;
            if (SUCCEEDED(IShellFolder_QueryInterface(desk, &kIID_IShellFolder2_, (void **)&sf2)) && sf2) {
                ULONG sort = 55, disp = 66;
                GUID g = kIID_IShellFolder2_;
                HRESULT h1 = IShellFolder2_GetDefaultColumn(sf2, 0, &sort, &disp);
                HRESULT h2 = IShellFolder2_GetDefaultSearchGUID(sf2, &g);
                sf_log_step(cfg, P, 0, st++, "sf2_defaults", h1, 0, "h2=0x%lx,s=%lu,d=%lu",
                            (unsigned long)h2, (unsigned long)sort, (unsigned long)disp);
                IShellFolder2_Release(sf2);
            }
            LPITEMIDLIST pidlWin = NULL;
            WCHAR wpath[MAX_PATH] = L"C:\\Windows";
            if (SUCCEEDED(IShellFolder_ParseDisplayName(desk, NULL, NULL, wpath, NULL, &pidlWin, NULL)) && pidlWin) {
                /* SHOpenFolderAndSelectItems invalid args */
                volatile HRESULT hsel = E_FAIL;
                DWORD exc_sh = 0;
                SF_TRY { hsel = SHOpenFolderAndSelectItems(pidlWin, 1, NULL, 0); } SF_CATCH(exc_sh) { hsel = (HRESULT)exc_sh; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "sh_ofasi_null", hsel, 0, "");

                IShellFolder *fsf = NULL;
                if (SUCCEEDED(IShellFolder_BindToObject(desk, pidlWin, NULL, &IID_IShellFolder, (void **)&fsf)) && fsf) {
                    IPersistFolder3 *pf3 = NULL;
                    if (SUCCEEDED(IShellFolder_QueryInterface(fsf, &kIID_IPersistFolder3_, (void **)&pf3)) && pf3) {
                        volatile HRESULT hnull = E_FAIL;
                        SF_TRY { hnull = IPersistFolder3_GetFolderTargetInfo(pf3, NULL); } SF_CATCH(exc_sh) { hnull = (HRESULT)exc_sh; } SF_TRY_END;
                        sf_log_step(cfg, P, 0, st++, "pf3_gfti_null", hnull, 0, "");

                        PERSIST_FOLDER_TARGET_INFO ti, out0;
                        memset(&out0, 0, sizeof(out0));
                        HRESULT hd = IPersistFolder3_GetFolderTargetInfo(pf3, &out0);
                        sf_log_step(cfg, P, 0, st++, "pf3_gfti_def", hd, 0, "h=%016llx",
                                    (unsigned long long)hash_wstr_lower(out0.szTargetParsingName));
                        if (out0.pidlTargetFolder) CoTaskMemFree(out0.pidlTargetFolder);

                        memset(&ti, 0, sizeof(ti));
                        ti.pidlTargetFolder = pidlWin;
                        lstrcpyW(ti.szTargetParsingName, L"C:\\Windows\\System32");
                        ti.dwAttributes = FILE_ATTRIBUTE_DIRECTORY;
                        ti.csidl = CSIDL_SYSTEM;
                        HRESULT hi = IPersistFolder3_InitializeEx(pf3, NULL, pidlWin, &ti);
                        memset(&out0, 0, sizeof(out0));
                        HRESULT hg = IPersistFolder3_GetFolderTargetInfo(pf3, &out0);
                        sf_log_step(cfg, P, 0, st++, "pf3_initex_rt", hi, 0, "hg=0x%lx,csidl=%d,h=%016llx",
                                    (unsigned long)hg, out0.csidl,
                                    (unsigned long long)hash_wstr_lower(out0.szTargetParsingName));
                        if (out0.pidlTargetFolder) CoTaskMemFree(out0.pidlTargetFolder);
                        IPersistFolder3_Initialize(pf3, pidlWin);
                        IPersistFolder3_Release(pf3);
                    }
                    IShellFolder_Release(fsf);
                }
                CoTaskMemFree(pidlWin);
            }
            IShellFolder_Release(desk);
        }
    }

    /* 3. AssocCreateForClasses + IQueryAssociations::GetString/GetKey/GetData/GetEnum */
    if (sh32) {
        typedef HRESULT (WINAPI *fn_assoc)(const P8AssocElem *, ULONG, REFIID, void **);
        fn_assoc pAssoc = (fn_assoc)(void *)GetProcAddress(sh32, "AssocCreateForClasses");
        if (pAssoc) {
            void *dummy = NULL;
            volatile HRESULT hnull = E_FAIL;
            DWORD exc_ac = 0;
            SF_TRY { hnull = pAssoc(NULL, 0, &kIID_IQueryAssociations_, &dummy); } SF_CATCH(exc_ac) { hnull = (HRESULT)exc_ac; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "assoc_null", hnull, 0, "ok=%d", dummy != NULL);
            if (dummy) IUnknown_Release((IUnknown *)dummy);

            DWORD pid = GetCurrentProcessId();
            WCHAR kA[128], pA[64];
            _snwprintf(pA, 64, L"TitP8S5AssocA_%lu", (unsigned long)pid);
            _snwprintf(kA, 128, L"Software\\Classes\\%ls\\shell\\open\\command", pA);
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, kA, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
                const WCHAR *cmd = L"\"C:\\p8s5_viewer.exe\" \"%1\"";
                RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)));
                RegCloseKey(hk);
            }

            P8AssocElem els[3] = {
                { 2, NULL, L"TitP8S5MissingProgId_XYZ" },
                { 2, NULL, pA },
                { 9, NULL, NULL }
            };
            IQueryAssociations *qa = NULL;
            HRESULT hr = pAssoc(els, 3, &kIID_IQueryAssociations_, (void **)&qa);
            sf_log_step(cfg, P, 0, st++, "assoc_create3", hr, 0, "ok=%d", qa != NULL);
            if (qa) {
                DWORD sz = 0;
                HRESULT hsz = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", NULL, &sz);
                WCHAR buf[128] = { 0 };
                DWORD blen = 128;
                HRESULT hstr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", buf, &blen);
                sf_log_step(cfg, P, 0, st++, "assoc_getstr", hstr, 0, "hsz=0x%lx,sz=%lu,h=%016llx",
                            (unsigned long)hsz, (unsigned long)sz, (unsigned long long)hash_wstr_lower(buf));

                WCHAR tiny[4] = { 0 };
                DWORD tlen = 4;
                HRESULT hsm = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", tiny, &tlen);
                sf_log_step(cfg, P, 0, st++, "assoc_smallbuf", hsm, 0, "need=%lu", (unsigned long)tlen);

                volatile HRESULT hda = E_FAIL;
                DWORD exc_as = 0;
                SF_TRY { hda = qa->lpVtbl->GetData(qa, 0, 4 /* ASSOCDATA_HASPERUSERASSOC */, NULL, NULL, NULL); } SF_CATCH(exc_as) { hda = (HRESULT)exc_as; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "assoc_getdata", hda, 0, "");

                volatile HRESULT he0 = E_FAIL;
                SF_TRY { he0 = qa->lpVtbl->GetEnum(qa, 0, 0, NULL, &kIID_IUnknown_, NULL); } SF_CATCH(exc_as) { he0 = (HRESULT)exc_as; } SF_TRY_END;
                void *enu = (void *)(uintptr_t)0x1234;
                HRESULT he1 = qa->lpVtbl->GetEnum(qa, 0, 0, NULL, &kIID_IUnknown_, &enu);
                sf_log_step(cfg, P, 0, st++, "assoc_getenum", he1, 0, "he0=0x%lx,zero=%d",
                            (unsigned long)he0, enu == NULL);
                if (SUCCEEDED(he1) && enu) IUnknown_Release((IUnknown *)enu);
                qa->lpVtbl->Release(qa);
            }
            WCHAR delA[96];
            _snwprintf(delA, 96, L"Software\\Classes\\%ls", pA);
            RegDeleteTreeW(HKEY_CURRENT_USER, delA);
        }
    }

    /* 4. SHExpandEnvironmentStringsForUserW/A */
    if (shlw) {
        typedef DWORD (WINAPI *fn_expW)(HANDLE, LPCWSTR, LPWSTR, DWORD);
        typedef DWORD (WINAPI *fn_expA)(HANDLE, LPCSTR, LPSTR, DWORD);
        fn_expW pExpW = (fn_expW)(void *)GetProcAddress(shlw, "SHExpandEnvironmentStringsForUserW");
        fn_expA pExpA = (fn_expA)(void *)GetProcAddress(shlw, "SHExpandEnvironmentStringsForUserA");
        HANDLE hTok = NULL;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hTok);
        if (pExpW) {
            WCHAR wbuf[256] = { 0 };
            sf_gle_arm();
            DWORD n = pExpW(hTok, L"%SystemRoot%\\p8s5\\%NO_SUCH_P8S5%", wbuf, 256);
            WCHAR sm[4] = { 0 };
            DWORD req = pExpW(hTok, L"%SystemRoot%\\p8s5\\%NO_SUCH_P8S5%", sm, 4);
            sf_log_step(cfg, P, 0, st++, "shexp_user_w", n, 0, "req_eq=%d,h=%016llx",
                        req == n, (unsigned long long)hash_wstr_lower(wbuf));

            volatile DWORD nb = 0;
            DWORD exc_ex = 0;
            sf_gle_arm();
            SF_TRY { nb = pExpW((HANDLE)(uintptr_t)0x0BADF00D, L"%SystemRoot%", wbuf, 256); } SF_CATCH(exc_ex) { nb = exc_ex; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "shexp_user_badtok", nb, exc_ex ? 0 : sf_gle_read(), "");

            sf_gle_arm();
            DWORD nn = pExpW(NULL, L"%SystemRoot%", wbuf, 256);
            sf_log_step(cfg, P, 0, st++, "shexp_user_nulltok", nn > 0, 0, "h=%016llx",
                        (unsigned long long)hash_wstr_lower(wbuf));
        } else {
            sf_log_step(cfg, P, 0, st++, "shexp_user_w", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, st++, "shexp_user_badtok", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, st++, "shexp_user_nulltok", 0, 0, "skip=1");
        }
        if (pExpA) {
            char abuf[256] = { 0 };
            DWORD na = pExpA(hTok, "%SystemRoot%\\p8s5\\%NO_SUCH_P8S5%", abuf, 256);
            char sma[4] = { 0 };
            DWORD reqa = pExpA(hTok, "%SystemRoot%\\p8s5\\%NO_SUCH_P8S5%", sma, 4);
            sf_log_step(cfg, P, 0, st++, "shexp_user_a", na, 0, "req_eq=%d,h=%016llx",
                        reqa == na, (unsigned long long)hash_astr_lower(abuf));
        } else {
            sf_log_step(cfg, P, 0, st++, "shexp_user_a", 0, 0, "skip=1");
        }
        if (hTok) CloseHandle(hTok);

        /* 5. SHCreateMemStream + SHCreateStreamWrapper (Revert / LockRegion / UnlockRegion) */
        typedef IStream *(WINAPI *fn_mem)(const BYTE *, UINT);
        typedef HRESULT (WINAPI *fn_wrap)(BYTE *, DWORD, DWORD, IStream **);
        fn_mem pMem = (fn_mem)(void *)GetProcAddress(shlw, "SHCreateMemStream");
        fn_wrap pWrap = (fn_wrap)(void *)GetProcAddress(shlw, "SHCreateStreamWrapper");
        ULARGE_INTEGER off, cb;
        off.QuadPart = 0; cb.QuadPart = 4;
        if (pMem) {
            static const BYTE init[4] = { 0x11, 0x22, 0x33, 0x44 };
            IStream *ms = pMem(init, sizeof(init));
            if (ms) {
                HRESULT hr_rev = IStream_Revert(ms);
                HRESULT hr_lk  = IStream_LockRegion(ms, off, cb, LOCK_EXCLUSIVE);
                HRESULT hr_ulk = IStream_UnlockRegion(ms, off, cb, LOCK_EXCLUSIVE);
                sf_log_step(cfg, P, 0, st++, "memstm_ops", hr_rev, 0, "lk=0x%lx,ulk=0x%lx",
                            (unsigned long)hr_lk, (unsigned long)hr_ulk);
                IStream_Release(ms);
            }
        }
        if (pWrap) {
            BYTE init[4] = { 1, 2, 3, 4 };
            IStream *ws = NULL;
            HRESULT hr = pWrap(init, sizeof(init), 0, &ws);
            if (SUCCEEDED(hr) && ws) {
                HRESULT hr_rev = IStream_Revert(ws);
                HRESULT hr_lk  = IStream_LockRegion(ws, off, cb, LOCK_EXCLUSIVE);
                HRESULT hr_ulk = IStream_UnlockRegion(ws, off, cb, LOCK_EXCLUSIVE);
                sf_log_step(cfg, P, 0, st++, "wrapstm_ops", hr_rev, 0, "lk=0x%lx,ulk=0x%lx",
                            (unsigned long)hr_lk, (unsigned long)hr_ulk);
                IStream_Release(ws);
            } else {
                sf_log_step(cfg, P, 0, st++, "wrapstm_ops", hr, 0, "skip=1");
            }
        } else {
            sf_log_step(cfg, P, 0, st++, "wrapstm_ops", 0, 0, "skip=1");
        }
    }

    /* 6. shell32_pidl: SHResolveLibrary(NULL), SHELL32_SHLogILFromFSIL */
    if (sh32) {
        typedef HRESULT (WINAPI *fn_reslib)(IShellItem *);
        typedef HRESULT (WINAPI *fn_logil)(const void *, void **);
        fn_reslib pResLib = (fn_reslib)(void *)GetProcAddress(sh32, "SHResolveLibrary");
        fn_logil pLogIl = (fn_logil)(void *)GetProcAddress(sh32, "SHELL32_SHLogILFromFSIL");
        if (pResLib) {
            volatile HRESULT hr_rl = E_FAIL; DWORD exc_rl = 0;
            SF_TRY { hr_rl = pResLib(NULL); } SF_CATCH(exc_rl) { hr_rl = (HRESULT)exc_rl; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "sh_reslib_null", hr_rl, 0, "");
        } else {
            sf_log_step(cfg, P, 0, st++, "sh_reslib_null", 0, 0, "skip=1");
        }
        if (pLogIl) {
            void *outp = NULL;
            volatile HRESULT hr_li = E_FAIL; DWORD exc_li = 0;
            SF_TRY { hr_li = pLogIl(NULL, &outp); } SF_CATCH(exc_li) { hr_li = (HRESULT)exc_li; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "sh_logil_null", hr_li, 0, "");
        } else {
            sf_log_step(cfg, P, 0, st++, "sh_logil_null", 0, 0, "skip=1");
        }
    }

    /* 7. explorer.cpp: CLSID_ShellWindows -> FindWindowSW -> IShellBrowser -> IShellView::GetItemObject */
    {
        void *sw = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ShellWindows_, NULL, CLSCTX_LOCAL_SERVER,
                                      &kIID_IShellWindows_, &sw);
        HRESULT hfw = E_FAIL, hsel = E_FAIL, hall = E_FAIL, hbg = E_FAIL;
        if (SUCCEEDED(hr) && sw) {
            void **swvt = *(void ***)sw;
            VARIANT loc, empty;
            VariantInit(&loc); VariantInit(&empty);
            loc.vt = VT_I4; loc.lVal = 0 /* CSIDL_DESKTOP */;
            LONG hwnd_out = 0;
            IDispatch *desk_disp = NULL;
            hfw = ((HRESULT (WINAPI *)(void *, VARIANT *, VARIANT *, int, LONG *, int, IDispatch **))swvt[15])(
                sw, &loc, &empty, 8 /* SWC_DESKTOP */, &hwnd_out, 1 /* SWFO_NEEDDISPATCH */, &desk_disp);
            if (SUCCEEDED(hfw) && desk_disp) {
                void *sp = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(desk_disp, &kIID_IServiceProvider_, &sp)) && sp) {
                    void *sb = NULL;
                    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, const GUID *, void **))(*(void ***)sp)[3])(
                            sp, &kSID_STopLevelBrowser_, &kIID_IShellBrowser_, &sb)) && sb) {
                        void **sbvt = *(void ***)sb;
                        void *sv = NULL;
                        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))sbvt[15])(sb, &sv)) && sv) {
                            void **svvt = *(void ***)sv;
                            void *o1 = NULL, *o2 = NULL, *o3 = NULL;
                            hsel = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 1, &kIID_IDataObject_, &o1);
                            if (o1) ((ULONG (WINAPI *)(void *))(*(void ***)o1)[2])(o1);
                            hall = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 2, &kIID_IDataObject_, &o2);
                            if (o2) ((ULONG (WINAPI *)(void *))(*(void ***)o2)[2])(o2);
                            hbg  = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 0, &IID_IDispatch, &o3);
                            if (o3) ((ULONG (WINAPI *)(void *))(*(void ***)o3)[2])(o3);
                            ((ULONG (WINAPI *)(void *))svvt[2])(sv);
                        }
                        ((ULONG (WINAPI *)(void *))sbvt[2])(sb);
                    }
                    ((ULONG (WINAPI *)(void *))(*(void ***)sp)[2])(sp);
                }
                IDispatch_Release(desk_disp);
            }
            ((ULONG (WINAPI *)(void *))swvt[2])(sw);
        }
        sf_log_step(cfg, P, 0, st++, "explorer_sw", SUCCEEDED(hr), 0, "fw=%d,sel=%d,all=%d,bg=%d",
                    SUCCEEDED(hfw), SUCCEEDED(hsel), SUCCEEDED(hall), SUCCEEDED(hbg));
    }

    /* 8. CompCatCacheDaemon IRunnableTask */
    {
        void *rt = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_CompCatCacheDaemon_, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IRunnableTask_, &rt);
        if (SUCCEEDED(hr) && rt) {
            void **vt = *(void ***)rt;
            HRESULT hs = ((HRESULT (WINAPI *)(void *))vt[5])(rt);
            ULONG st1  = ((ULONG (WINAPI *)(void *))vt[7])(rt);
            HRESULT hr1 = ((HRESULT (WINAPI *)(void *))vt[6])(rt);
            ULONG st2  = ((ULONG (WINAPI *)(void *))vt[7])(rt);
            HRESULT hr2 = ((HRESULT (WINAPI *)(void *))vt[6])(rt);
            sf_log_step(cfg, P, 0, st++, "runnable_task", hs, 0, "st1=%lu,hr1=0x%lx,st2=%lu,hr2=0x%lx",
                        (unsigned long)st1, (unsigned long)hr1, (unsigned long)st2, (unsigned long)hr2);
            ((ULONG (WINAPI *)(void *))vt[2])(rt);
        } else {
            sf_log_step(cfg, P, 0, st++, "runnable_task", hr, 0, "");
        }
    }

    if (shlw) FreeLibrary(shlw);
    if (sh32) FreeLibrary(sh32);
}

static void shell_shlw_stage2_seed(sf_config_t *cfg, uint64_t seed, HMODULE hMenuRes) {
    const char *P = "shell_shlw";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x54E11002ULL);

    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    typedef HRESULT (WINAPI *fn_gum)(void **, BOOL);
    typedef UINT (WINAPI *fn_merge)(HINSTANCE, UINT, UINT, QCMINFO *);
    typedef HRESULT (WINAPI *fn_csofe)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
    fn_gum pGum = sh32 ? (fn_gum)(void *)GetProcAddress(sh32, "SHELL32_SHGetThreadUndoManager") : NULL;
    fn_merge pMerge = sh32 ? (fn_merge)(void *)GetProcAddress(sh32, "SHELL32_CDefFolderMenu_MergeMenu") : NULL;
    fn_csofe pCsofe = shlw ? (fn_csofe)(void *)GetProcAddress(shlw, "SHCreateStreamOnFileEx") : NULL;

    P8UndoMgr *um = NULL;
    if (pGum) pGum((void **)&um, TRUE);
    if (um) um->lpVtbl->DiscardFrom(um, NULL);
    P8UndoUnit u_redo = { &g_p8uu_vtbl, 1, L"RedoP8", 0, 0, NULL };
    P8UndoUnit u_a    = { &g_p8uu_vtbl, 1, L"UndoA",  0, 0, &u_redo };
    P8UndoUnit u_par  = { &g_p8uu_vtbl, 1, L"ParP8",  0, 0, NULL };
    u_redo.inverse = &u_a;
    int parent_open = 0;

    BYTE empty_pidl[2] = { 0, 0 };
    IDataObject *dto = NULL;
    CIDLData_CreateFromIDArray((LPCITEMIDLIST)empty_pidl, 0, NULL, &dto);
    WORD cf_hg   = (WORD)RegisterClipboardFormatW(L"TT_P8S5_HG");
    WORD cf_stm  = (WORD)RegisterClipboardFormatW(L"TT_P8S5_STM");
    WORD cf_file = (WORD)RegisterClipboardFormatW(L"TT_P8S5_FILE");

    WCHAR stmf[MAX_PATH];
    _snwprintf(stmf, MAX_PATH, L"%ls\\s2_%llu.bin", g_tmp_dir, (unsigned long long)seed);
    DeleteFileW(stmf);
    IStream *fstm = NULL;
    IStream *fcln = NULL;
    if (pCsofe) pCsofe(stmf, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE, 0, FALSE, NULL, &fstm);

    IShellFolder *desk = NULL;
    LPITEMIDLIST pidlWin = NULL;
    if (SUCCEEDED(SHGetDesktopFolder(&desk)) && desk) {
        WCHAR wp[] = L"C:\\Windows";
        IShellFolder_ParseDisplayName(desk, NULL, NULL, wp, NULL, &pidlWin, NULL);
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        sf_set_ctx(cfg, P, seed, step, "shell_s2");

        if (op == 0 && um) {
            /* ThreadUndoManager lifecycle */
            uint32_t sub = sf_rng_u32(&rng) % 6u;
            if (sub == 0 && !parent_open) {
                HRESULT hr = um->lpVtbl->Open(um, &u_par);
                if (SUCCEEDED(hr)) parent_open = 1;
                sf_log_step(cfg, P, seed, step, "undo_open", hr, 0, "");
            } else if (sub == 1 && parent_open) {
                BOOL commit = (sf_rng_u32(&rng) & 1u) != 0;
                HRESULT hr = um->lpVtbl->Close(um, &u_par, commit);
                parent_open = 0;
                sf_log_step(cfg, P, seed, step, "undo_close", hr, 0, "c=%d", commit);
            } else if (sub == 2) {
                HRESULT hr = um->lpVtbl->Add(um, &u_a);
                sf_log_step(cfg, P, seed, step, "undo_add", hr, 0, "po=%d", parent_open);
            } else if (sub == 3 && !parent_open) {
                HRESULT hr = um->lpVtbl->UndoTo(um, NULL);
                BSTR d = NULL;
                HRESULT hd = um->lpVtbl->GetLastRedoDescription(um, &d);
                uint64_t dh = d ? hash_wstr_lower(d) : 0;
                if (d) SysFreeString(d);
                sf_log_step(cfg, P, seed, step, "undo_do", hr, 0, "hd=0x%lx,h=%016llx",
                            (unsigned long)hd, (unsigned long long)dh);
            } else if (sub == 4 && !parent_open) {
                HRESULT hr = um->lpVtbl->RedoTo(um, NULL);
                sf_log_step(cfg, P, seed, step, "undo_redo", hr, 0, "");
            } else {
                P8EnumUndo *eu = NULL;
                HRESULT hr = um->lpVtbl->EnumUndoable(um, &eu);
                ULONG got = 0;
                if (SUCCEEDED(hr) && eu) {
                    void *arr[4] = { 0 };
                    eu->lpVtbl->Next(eu, 4, arr, &got);
                    for (ULONG i = 0; i < got; i++) ((IUnknown *)arr[i])->lpVtbl->Release((IUnknown *)arr[i]);
                    eu->lpVtbl->Release(eu);
                }
                sf_log_step(cfg, P, seed, step, "undo_enum", hr, 0, "n=%lu", (unsigned long)got);
            }
        } else if (op == 1 && dto) {
            /* ShellDataObject::SetData + GetData (HGLOBAL fRelease=FALSE/TRUE, ISTREAM, FILE) */
            uint32_t kind = sf_rng_u32(&rng) % 4u;
            if (kind == 0) {
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
                if (hg) {
                    char *p = (char *)GlobalLock(hg);
                    snprintf(p, 16, "P8_%u", (unsigned)step);
                    GlobalUnlock(hg);
                    FORMATETC fe = { cf_hg, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                    STGMEDIUM sm; memset(&sm, 0, sizeof(sm));
                    sm.tymed = TYMED_HGLOBAL; sm.hGlobal = hg;
                    HRESULT hrf = IDataObject_SetData(dto, &fe, &sm, FALSE);
                    HRESULT hrt = IDataObject_SetData(dto, &fe, &sm, TRUE);
                    if (FAILED(hrt)) GlobalFree(hg);
                    STGMEDIUM out; memset(&out, 0, sizeof(out));
                    HRESULT hrg = IDataObject_GetData(dto, &fe, &out);
                    uint64_t gh = 0;
                    if (SUCCEEDED(hrg) && out.tymed == TYMED_HGLOBAL && out.hGlobal) {
                        const char *s = (const char *)GlobalLock(out.hGlobal);
                        if (s) gh = hash_astr_lower(s);
                        GlobalUnlock(out.hGlobal);
                        ReleaseStgMedium(&out);
                    }
                    sf_log_step(cfg, P, seed, step, "dto_hglobal", hrt, 0, "frel0=0x%lx,g=0x%lx,h=%016llx",
                                (unsigned long)hrf, (unsigned long)hrg, (unsigned long long)gh);
                }
            } else if (kind == 1) {
                IStream *s = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s) {
                    ULONG wr = 0;
                    IStream_Write(s, "STM_P8", 6, &wr);
                    FORMATETC fe = { cf_stm, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
                    STGMEDIUM sm; memset(&sm, 0, sizeof(sm));
                    sm.tymed = TYMED_ISTREAM; sm.pstm = s;
                    HRESULT hrt = IDataObject_SetData(dto, &fe, &sm, TRUE);
                    if (FAILED(hrt)) IStream_Release(s);
                    HRESULT hq = IDataObject_QueryGetData(dto, &fe);
                    sf_log_step(cfg, P, seed, step, "dto_istream", hrt, 0, "q=0x%lx", (unsigned long)hq);
                }
            } else if (kind == 2) {
                LPOLESTR fn = (LPOLESTR)CoTaskMemAlloc(64);
                if (fn) {
                    lstrcpyW(fn, L"C:\\Windows\\notepad.exe");
                    FORMATETC fe = { cf_file, NULL, DVASPECT_CONTENT, -1, TYMED_FILE };
                    STGMEDIUM sm; memset(&sm, 0, sizeof(sm));
                    sm.tymed = TYMED_FILE; sm.lpszFileName = fn;
                    HRESULT hrt = IDataObject_SetData(dto, &fe, &sm, TRUE);
                    if (FAILED(hrt)) CoTaskMemFree(fn);
                    STGMEDIUM out; memset(&out, 0, sizeof(out));
                    HRESULT hrg = IDataObject_GetData(dto, &fe, &out);
                    uint64_t fh = 0;
                    if (SUCCEEDED(hrg) && out.tymed == TYMED_FILE && out.lpszFileName) {
                        fh = hash_wstr_lower(out.lpszFileName);
                        ReleaseStgMedium(&out);
                    }
                    sf_log_step(cfg, P, seed, step, "dto_file", hrt, 0, "g=0x%lx,h=%016llx",
                                (unsigned long)hrg, (unsigned long long)fh);
                }
            } else {
                IEnumFORMATETC *efe = NULL;
                HRESULT hr = IDataObject_EnumFormatEtc(dto, DATADIR_GET, &efe);
                if (efe) IEnumFORMATETC_Release(efe);
                sf_log_step(cfg, P, seed, step, "dto_enum", hr, 0, "");
            }
        } else if (op == 2) {
            /* ClassMonikerImpl Save -> Load -> GetSizeMax -> IsEqual -> RelativePathTo */
            IMoniker *mk1 = NULL, *mk2 = NULL;
            HRESULT hr = SHCreateQueryCancelAutoPlayMoniker(&mk1);
            if (SUCCEEDED(hr) && mk1) {
                IStream *ms = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &ms) == S_OK && ms) {
                    HRESULT hs = IMoniker_Save(mk1, ms, TRUE);
                    LARGE_INTEGER z; z.QuadPart = 0;
                    IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
                    HRESULT hl = E_FAIL, heq = E_FAIL;
                    ULARGE_INTEGER smax; smax.QuadPart = 0;
                    if (SUCCEEDED(SHCreateQueryCancelAutoPlayMoniker(&mk2)) && mk2) {
                        hl = IMoniker_Load(mk2, ms);
                        heq = IMoniker_IsEqual(mk1, mk2);
                        IMoniker_GetSizeMax(mk2, &smax);
                        IMoniker *rel = NULL;
                        IMoniker_RelativePathTo(mk1, mk2, &rel);
                        if (rel) IMoniker_Release(rel);
                        IMoniker_Release(mk2);
                    }
                    IStream_Release(ms);
                    sf_log_step(cfg, P, seed, step, "clsmk_rt", hs, 0, "hl=0x%lx,eq=0x%lx,sz=%llu",
                                (unsigned long)hl, (unsigned long)heq, (unsigned long long)smax.QuadPart);
                }
                IMoniker_Release(mk1);
            }
        } else if (op == 3 && fstm) {
            /* SHCreateStreamOnFileEx Write / Seek / Clone / Read */
            uint32_t sub = sf_rng_u32(&rng) % 4u;
            if (sub == 0) {
                BYTE pay[8];
                for (int i = 0; i < 8; i++) pay[i] = (BYTE)((step * 13u + (uint32_t)i) & 0xFFu);
                ULONG wr = 0;
                HRESULT hr = IStream_Write(fstm, pay, sizeof(pay), &wr);
                sf_log_step(cfg, P, seed, step, "fstm_write", hr, 0, "wr=%lu", (unsigned long)wr);
            } else if (sub == 1) {
                if (fcln) { IStream_Release(fcln); fcln = NULL; }
                HRESULT hr = IStream_Clone(fstm, &fcln);
                sf_log_step(cfg, P, seed, step, "fstm_clone", hr, 0, "ok=%d", fcln != NULL);
            } else if (sub == 2) {
                IStream *tgt = fcln ? fcln : fstm;
                LARGE_INTEGER li; li.QuadPart = (sf_rng_u32(&rng) & 1u) ? -1 : 0;
                ULARGE_INTEGER np; np.QuadPart = 0;
                HRESULT hr = IStream_Seek(tgt, li, STREAM_SEEK_SET, &np);
                sf_log_step(cfg, P, seed, step, "fstm_seek", hr, 0, "neg=%d,p=%llu",
                            li.QuadPart < 0, (unsigned long long)np.QuadPart);
            } else {
                IStream *tgt = fcln ? fcln : fstm;
                LARGE_INTEGER z; z.QuadPart = 0;
                IStream_Seek(tgt, z, STREAM_SEEK_SET, NULL);
                BYTE rbuf[16] = { 0 };
                ULONG rd = 0;
                HRESULT hr = IStream_Read(tgt, rbuf, sizeof(rbuf), &rd);
                sf_log_step(cfg, P, seed, step, "fstm_read", hr, 0, "rd=%lu,h=%016llx",
                            (unsigned long)rd, (unsigned long long)sf_hash_bytes(rbuf, rd));
            }
        } else if (op == 4 && desk && pidlWin) {
            /* CDefFolderMenu_Create2 + IShellExtInit + GetCommandString + HandleMenuMsg2 */
            IContextMenu *cm = NULL;
            HRESULT hr = CDefFolderMenu_Create2(pidlWin, NULL, 0, NULL, desk, p8_dfm_cb, 0, NULL, &cm);
            if (SUCCEEDED(hr) && cm) {
                HMENU hm = CreatePopupMenu();
                IContextMenu_QueryContextMenu(cm, hm, 0, 1, 1000, 0);
                IShellExtInit *sei = NULL;
                HRESULT hsei = E_NOINTERFACE;
                if (SUCCEEDED(IContextMenu_QueryInterface(cm, &kIID_IShellExtInit_, (void **)&sei)) && sei) {
                    hsei = IShellExtInit_Initialize(sei, pidlWin, dto, NULL);
                    IShellExtInit_Release(sei);
                }
                static char hbuf[0x10000];
                hbuf[0] = 0;
                g_p8_dfm_cch = 0;
                HRESULT hcmd = IContextMenu_GetCommandString(cm, 64, GCS_HELPTEXTA, NULL, hbuf, (UINT)sizeof(hbuf));
                IContextMenu3 *cm3 = NULL;
                LRESULT lres = 0;
                HRESULT hm3 = E_NOINTERFACE;
                if (SUCCEEDED(IContextMenu_QueryInterface(cm, &kIID_IContextMenu3_, (void **)&cm3)) && cm3) {
                    hm3 = IContextMenu3_HandleMenuMsg2(cm3, WM_MENUCHAR, 0, 0, &lres);
                    IContextMenu3_Release(cm3);
                }
                DestroyMenu(hm);
                IContextMenu_Release(cm);
                sf_log_step(cfg, P, seed, step, "dfm_menu", hcmd, 0,
                            "sei=0x%lx,cch=0x%x,m3=0x%lx,h=%016llx",
                            (unsigned long)hsei, g_p8_dfm_cch, (unsigned long)hm3,
                            (unsigned long long)hash_astr_lower(hbuf));
            } else {
                sf_log_step(cfg, P, seed, step, "dfm_menu", hr, 0, "");
            }
        } else if (pMerge && hMenuRes) {
            /* SHELL32_CDefFolderMenu_MergeMenu */
            HMENU dst = CreatePopupMenu();
            QCMINFO q;
            memset(&q, 0, sizeof(q));
            q.hmenu = dst;
            q.idCmdFirst = 100;
            q.idCmdLast = (sf_rng_u32(&rng) & 1u) ? 0xFFFFFFFFu : 200u;
            UINT r = pMerge(hMenuRes, 777, 0, &q);
            int cnt = GetMenuItemCount(dst);
            DestroyMenu(dst);
            sf_log_step(cfg, P, seed, step, "dfm_merge", r != 0, 0, "cnt=%d,next=%u", cnt, q.idCmdFirst);
        } else {
            /* Shell automation CLSID_Shell NameSpace + FolderItems */
            void *sh = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_Shell_, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellDispatch_, &sh);
            LONG cnt = -1;
            if (SUCCEEDED(hr) && sh) {
                void **svt = *(void ***)sh;
                VARIANT vd; VariantInit(&vd);
                vd.vt = VT_BSTR; vd.bstrVal = SysAllocString(g_tmp_dir);
                void *fld = NULL;
                if (SUCCEEDED(((HRESULT (WINAPI *)(void *, VARIANT, void **))svt[9])(sh, vd, &fld)) && fld) {
                    void **fvt = *(void ***)fld;
                    void *items = NULL;
                    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))fvt[11])(fld, &items)) && items) {
                        void **ivt = *(void ***)items;
                        void *items3 = NULL;
                        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, REFIID, void **))ivt[0])(items, &kIID_FolderItems3_, &items3)) && items3) {
                            void **i3vt = *(void ***)items3;
                            BSTR spec = SysAllocString(L"*.no_such_p8s5");
                            ((HRESULT (WINAPI *)(void *, LONG, BSTR))i3vt[13])(items3, 0x40, spec);
                            SysFreeString(spec);
                            ((HRESULT (WINAPI *)(void *, LONG *))i3vt[7])(items3, &cnt);
                            ((ULONG (WINAPI *)(void *))i3vt[2])(items3);
                        } else {
                            ((HRESULT (WINAPI *)(void *, LONG *))ivt[7])(items, &cnt);
                        }
                        ((ULONG (WINAPI *)(void *))ivt[2])(items);
                    }
                    ((ULONG (WINAPI *)(void *))fvt[2])(fld);
                }
                VariantClear(&vd);
                ((ULONG (WINAPI *)(void *))svt[2])(sh);
            }
            sf_log_step(cfg, P, seed, step, "shell_auto", hr, 0, "cnt=%ld", (long)cnt);
        }
    }

    if (parent_open && um) um->lpVtbl->Close(um, &u_par, FALSE);
    if (um) { um->lpVtbl->DiscardFrom(um, NULL); um->lpVtbl->Release(um); }
    if (fcln) IStream_Release(fcln);
    if (fstm) IStream_Release(fstm);
    DeleteFileW(stmf);
    if (dto) IDataObject_Release(dto);
    if (pidlWin) CoTaskMemFree(pidlWin);
    if (desk) IShellFolder_Release(desk);
    if (shlw) FreeLibrary(shlw);
    if (sh32) FreeLibrary(sh32);
}

static void shell_shlw_stage3a(sf_config_t *cfg) {
    const char *P = "shell_shlw";
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *fn_reslib)(IShellItem *);
    typedef HRESULT (WINAPI *fn_logil)(const void *, void **);
    typedef BOOL (WINAPI *fn_initnet)(void);
    fn_reslib pResLib = sh32 ? (fn_reslib)(void *)GetProcAddress(sh32, "SHResolveLibrary") : NULL;
    fn_logil pLogIl = sh32 ? (fn_logil)(void *)GetProcAddress(sh32, "SHELL32_SHLogILFromFSIL") : NULL;
    fn_initnet pInitNet = sh32 ? (fn_initnet)(void *)GetProcAddress(sh32, "InitNetworkAddressControl") : NULL;

    static const char kLibXmlSeed[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">\n"
        "<name>P8Lib</name><version>1</version>"
        "<searchConnectorDescriptionList><searchConnectorDescription>"
        "<simpleLocation><url>C:\\Windows</url></simpleLocation>"
        "</searchConnectorDescription></searchConnectorDescriptionList>"
        "</libraryDescription>\n";

    static const BYTE kPidlSeed[] = {
        0x14, 0x00, 0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A,
        0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D,
        0x0C, 0x00, 0x31, 0x00, 't', 0, 'e', 0, 's', 0, 't', 0,
        0x00, 0x00
    };

    static const char *kNetSeeds[4] = {
        "192.168.0.1:443", "[2001:db8::1]:80", "sub.example.org", "10.0.0.0/24"
    };

    if (pInitNet) pInitNet();
    HWND par = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND na = par ? CreateWindowExW(0, L"msctls_netaddress", L"", WS_CHILD, 0, 0, 180, 24, par, NULL, GetModuleHandleW(NULL), NULL) : NULL;
    if (na) {
        DWORD allow = NET_STRING_IPV4_ADDRESS | NET_STRING_IPV4_SERVICE | NET_STRING_IPV4_NETWORK |
                      NET_STRING_IPV6_ADDRESS | NET_STRING_IPV6_SERVICE | NET_STRING_IPV6_NETWORK |
                      NET_STRING_NAMED_ADDRESS | NET_STRING_NAMED_SERVICE;
        SendMessageW(na, NCM_SETALLOWTYPE, allow, 0);
    }

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A020002ULL);

        /* 3A.1 Mutated .library-ms XML -> SHResolveLibrary */
        {
            uint8_t buf[512];
            size_t slen = strlen(kLibXmlSeed);
            memcpy(buf, kLibXmlSeed, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, sizeof(buf));
            WCHAR lp[MAX_PATH];
            _snwprintf(lp, MAX_PATH, L"%ls\\lib_%llu.library-ms", g_tmp_dir, (unsigned long long)seed);
            HANDLE fh = CreateFileW(lp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(fh, buf, (DWORD)mlen, &wr, NULL);
                CloseHandle(fh);
            }
            IShellItem * volatile si = NULL;
            volatile HRESULT hr_it = E_FAIL, hr_rl = E_FAIL;
            DWORD exc_lm = 0;
            SF_TRY {
                IShellItem *tmp = NULL;
                hr_it = SHCreateItemFromParsingName(lp, NULL, &IID_IShellItem, (void **)&tmp);
                si = tmp;
                hr_rl = (SUCCEEDED(hr_it) && tmp && pResLib) ? pResLib(tmp) : hr_it;
            } SF_CATCH(exc_lm) { hr_rl = (HRESULT)exc_lm; } SF_TRY_END;
            if (si) IShellItem_Release(si);
            DeleteFileW(lp);
            sf_log_step(cfg, P, seed, 3100, "mut_libms", SUCCEEDED(hr_rl), 0, "it=%d", SUCCEEDED(hr_it));
        }

        /* 3A.2 Mutated PIDLs (bounded with trailing zero sentinel so ILGetSize never overreads) */
        for (uint32_t m = 0; m < 2; m++) {
            uint8_t pbuf[128];
            memset(pbuf, 0, sizeof(pbuf));
            memcpy(pbuf, kPidlSeed, sizeof(kPidlSeed));
            size_t mlen = sf_mutate_blob(&rng, pbuf, sizeof(kPidlSeed), 64);
            /* Sanitize cb lengths so every SHITEMID terminates inside pbuf[0..125] */
            size_t off = 0;
            while (off + 2 <= 124) {
                uint16_t cb = (uint16_t)(pbuf[off] | ((uint16_t)pbuf[off + 1] << 8));
                if (cb == 0) break;
                if (cb < 2 || off + cb > 124) {
                    pbuf[off] = 0; pbuf[off + 1] = 0;
                    break;
                }
                off += cb;
            }
            pbuf[124] = 0; pbuf[125] = 0; (void)mlen;
            UINT sz = ILGetSize((LPCITEMIDLIST)pbuf);
            LPITEMIDLIST cl = ILClone((LPCITEMIDLIST)pbuf);
            BOOL eq = cl ? ILIsEqual((LPCITEMIDLIST)pbuf, cl) : FALSE;
            void * volatile logp = NULL;
            volatile HRESULT hlog = E_NOTIMPL;
            DWORD exc_pl = 0;
            if (pLogIl) {
                SF_TRY {
                    void *tmp = NULL;
                    hlog = pLogIl(pbuf, &tmp);
                    logp = tmp;
                } SF_CATCH(exc_pl) { hlog = (HRESULT)exc_pl; logp = NULL; } SF_TRY_END;
            }
            if (logp) CoTaskMemFree(logp);
            if (cl) ILFree(cl);
            sf_log_step(cfg, P, seed, 3110u + m, "mut_pidl", sz, 0, "eq=%d,hl=0x%lx", eq, (unsigned long)hlog);
        }

        /* 3A.3 Mutated msctls_netaddress strings */
        if (na) {
            for (uint32_t m = 0; m < 2; m++) {
                uint8_t abuf[96];
                const char *src = kNetSeeds[(seed + m) % 4u];
                size_t slen = strlen(src);
                memcpy(abuf, src, slen);
                size_t mlen = sf_mutate_blob(&rng, abuf, slen, 64);
                WCHAR wbuf[68];
                size_t k = 0;
                for (size_t i = 0; i < mlen && k < 64; i++) {
                    uint8_t c = abuf[i];
                    if (c >= 0x20 && c < 0x7F) wbuf[k++] = (WCHAR)c;
                }
                wbuf[k] = 0;
                SetWindowTextW(na, wbuf);
                P8NetAddrInfo info;
                P8NcAddr nc;
                memset(&info, 0, sizeof(info));
                memset(&nc, 0, sizeof(nc));
                nc.pAddrInfo = &info;
                LRESULT gr = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
                sf_log_step(cfg, P, seed, 3120u + m, "mut_netaddr", SUCCEEDED((HRESULT)gr), 0,
                            "fmt=%d,p=%u,pfx=%u", info.Format, (unsigned)nc.PortNumber, (unsigned)nc.PrefixLength);
            }
        }
    }

    if (na) DestroyWindow(na);
    if (par) DestroyWindow(par);
    if (sh32) FreeLibrary(sh32);
}

typedef struct ShellMtCtx {
    DWORD end_tick;
    WCHAR stmf[MAX_PATH];
} ShellMtCtx;

static DWORD WINAPI shell_mt_worker(LPVOID arg) {
    ShellMtCtx *c = (ShellMtCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    typedef HRESULT (WINAPI *fn_gum)(void **, BOOL);
    typedef HRESULT (WINAPI *fn_csofe)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
    fn_gum pGum = sh32 ? (fn_gum)(void *)GetProcAddress(sh32, "SHELL32_SHGetThreadUndoManager") : NULL;
    fn_csofe pCsofe = shlw ? (fn_csofe)(void *)GetProcAddress(shlw, "SHCreateStreamOnFileEx") : NULL;

    P8UndoMgr *um = NULL;
    if (pGum) pGum((void **)&um, TRUE);
    P8UndoUnit uu = { &g_p8uu_vtbl, 1, L"MTUnit", 0, 0, NULL };

    IStream *fstm = NULL;
    if (pCsofe) pCsofe(c->stmf, STGM_READ | STGM_SHARE_DENY_NONE, 0, FALSE, NULL, &fstm);

    while ((int)(GetTickCount() - c->end_tick) < 0) {
        if (um) {
            um->lpVtbl->Add(um, &uu);
            P8EnumUndo *eu = NULL;
            if (SUCCEEDED(um->lpVtbl->EnumUndoable(um, &eu)) && eu) {
                void *got[2] = { 0 };
                ULONG n = 0;
                if (SUCCEEDED(eu->lpVtbl->Next(eu, 2, got, &n))) {
                    for (ULONG i = 0; i < n; i++) ((IUnknown *)got[i])->lpVtbl->Release((IUnknown *)got[i]);
                }
                eu->lpVtbl->Release(eu);
            }
            um->lpVtbl->UndoTo(um, NULL);
            um->lpVtbl->DiscardFrom(um, NULL);
        }
        if (fstm) {
            IStream *cl = NULL;
            if (SUCCEEDED(IStream_Clone(fstm, &cl)) && cl) {
                BYTE b[4] = { 0 };
                ULONG rd = 0;
                LARGE_INTEGER z; z.QuadPart = 0;
                IStream_Seek(cl, z, STREAM_SEEK_SET, NULL);
                IStream_Read(cl, b, 4, &rd);
                IStream_Release(cl);
            }
        }
    }

    if (um) { um->lpVtbl->DiscardFrom(um, NULL); um->lpVtbl->Release(um); }
    if (fstm) IStream_Release(fstm);
    if (shlw) FreeLibrary(shlw);
    if (sh32) FreeLibrary(sh32);
    CoUninitialize();
    return 0;
}

static void shell_shlw_stage3b(sf_config_t *cfg) {
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    typedef HRESULT (WINAPI *fn_csofe)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
    fn_csofe pCsofe = shlw ? (fn_csofe)(void *)GetProcAddress(shlw, "SHCreateStreamOnFileEx") : NULL;

    ShellMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    _snwprintf(ctx.stmf, MAX_PATH, L"%ls\\mt_stm.bin", g_tmp_dir);
    IStream *fstm = NULL;
    if (pCsofe && SUCCEEDED(pCsofe(ctx.stmf, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE, 0, FALSE, NULL, &fstm)) && fstm) {
        ULONG wr = 0;
        IStream_Write(fstm, "MTSTREAM", 8, &wr);
        IStream_Release(fstm);
    }

    ctx.end_tick = GetTickCount() + 150;
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, shell_mt_worker, &ctx, 0, NULL);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }

    DeleteFileW(ctx.stmf);
    if (shlw) FreeLibrary(shlw);
    sf_log_step(cfg, "shell_shlw", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: uia_tsf
 * ============================================================================ */

/* --- UIA Mock Provider & Mock TextRange --- */
typedef struct P8UiaTR {
    const void *vtbl;
    LONG refs;
    int pos;
    void *enclosing;
} P8UiaTR;

typedef struct P8UiaProv {
    const void *vtbl_simple;
    const void *vtbl_frag;
    const void *vtbl_invoke;
    const void *vtbl_toggle;
    const void *vtbl_value;
    const void *vtbl_range;
    const void *vtbl_grid;
    const void *vtbl_text;
    LONG refs;
    volatile LONG invoked;
    volatile LONG toggled;
    WCHAR value_buf[64];
    double range_val;
    int grid_r, grid_c;
} P8UiaProv;

typedef struct P8UiaPoint {
    double x;
    double y;
} P8UiaPoint;

static P8UiaTR *p8_mk_tr(void *enc, int pos);

static HRESULT WINAPI p8tr_qi(P8UiaTR *t, REFIID iid, void **out) {
    if (IsEqualGUID(iid, &kIID_IUnknown_) || IsEqualGUID(iid, &kIID_ITextRangeProv_)) {
        InterlockedIncrement(&t->refs); *out = t; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8tr_ar(P8UiaTR *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI p8tr_rl(P8UiaTR *t) {
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) free(t);
    return (ULONG)r;
}
static HRESULT WINAPI p8tr_clone(P8UiaTR *t, void **o) { *o = p8_mk_tr(t->enclosing, t->pos); return S_OK; }
static HRESULT WINAPI p8tr_cmp(P8UiaTR *t, P8UiaTR *x, BOOL *o) { *o = (x && t->pos == x->pos) ? TRUE : FALSE; return S_OK; }
static HRESULT WINAPI p8tr_cmpep(P8UiaTR *t, int e1, P8UiaTR *x, int e2, int *o) { (void)e1; (void)e2; *o = x ? (t->pos - x->pos) : 0; return S_OK; }
static HRESULT WINAPI p8tr_exp(P8UiaTR *t, int u) { (void)t; (void)u; return S_OK; }
static HRESULT WINAPI p8tr_fattr(P8UiaTR *t, int a, VARIANT v, BOOL b, void **o) { (void)t; (void)a; (void)v; (void)b; *o = NULL; return S_OK; }
static HRESULT WINAPI p8tr_ftxt(P8UiaTR *t, BSTR s, BOOL b, BOOL ic, void **o) { (void)s; (void)b; (void)ic; *o = p8_mk_tr(t->enclosing, t->pos + 1); return S_OK; }
static HRESULT WINAPI p8tr_gattr(P8UiaTR *t, int a, VARIANT *o) { (void)t; (void)a; o->vt = VT_I4; o->lVal = 42; return S_OK; }
static HRESULT WINAPI p8tr_grects(P8UiaTR *t, SAFEARRAY **o) { (void)t; *o = NULL; return S_OK; }
static HRESULT WINAPI p8tr_genc(P8UiaTR *t, void **o) { IUnknown_AddRef((IUnknown *)t->enclosing); *o = t->enclosing; return S_OK; }
static HRESULT WINAPI p8tr_gtxt(P8UiaTR *t, int ml, BSTR *o) { (void)t; (void)ml; *o = SysAllocString(L"P8UiaText"); return S_OK; }
static HRESULT WINAPI p8tr_move(P8UiaTR *t, int u, int cnt, int *o) { (void)u; t->pos += cnt; *o = cnt; return S_OK; }
static HRESULT WINAPI p8tr_mepu(P8UiaTR *t, int e, int u, int cnt, int *o) { (void)t; (void)e; (void)u; *o = cnt; return S_OK; }
static HRESULT WINAPI p8tr_mepr(P8UiaTR *t, int e, P8UiaTR *x, int e2) { (void)e; (void)e2; if (x) t->pos = x->pos; return S_OK; }
static HRESULT WINAPI p8tr_nop(P8UiaTR *t) { (void)t; return S_OK; }
static HRESULT WINAPI p8tr_scr(P8UiaTR *t, BOOL top) { (void)t; (void)top; return S_OK; }
static HRESULT WINAPI p8tr_gch(P8UiaTR *t, SAFEARRAY **o) { (void)t; *o = NULL; return S_OK; }

static const void *const g_p8tr_vtbl[] = {
    (void *)p8tr_qi, (void *)p8tr_ar, (void *)p8tr_rl,
    (void *)p8tr_clone, (void *)p8tr_cmp, (void *)p8tr_cmpep,
    (void *)p8tr_exp, (void *)p8tr_fattr, (void *)p8tr_ftxt,
    (void *)p8tr_gattr, (void *)p8tr_grects, (void *)p8tr_genc,
    (void *)p8tr_gtxt, (void *)p8tr_move, (void *)p8tr_mepu,
    (void *)p8tr_mepr, (void *)p8tr_nop, (void *)p8tr_nop,
    (void *)p8tr_nop, (void *)p8tr_scr, (void *)p8tr_gch
};

static P8UiaTR *p8_mk_tr(void *enc, int pos) {
    P8UiaTR *r = (P8UiaTR *)calloc(1, sizeof(*r));
    if (r) { r->vtbl = g_p8tr_vtbl; r->refs = 1; r->pos = pos; r->enclosing = enc; }
    return r;
}

#define P8U_FROM(f, p) ((P8UiaProv *)((char *)(p) - offsetof(P8UiaProv, f)))
static HRESULT WINAPI p8u_qi(P8UiaProv *m, REFIID iid, void **out) {
    if (IsEqualGUID(iid, &kIID_IUnknown_) || IsEqualGUID(iid, &kIID_IRawElProvSimple_)) *out = &m->vtbl_simple;
    else if (IsEqualGUID(iid, &kIID_IRawElProvFrag_))   *out = &m->vtbl_frag;
    else if (IsEqualGUID(iid, &kIID_IInvokeProv_))      *out = &m->vtbl_invoke;
    else if (IsEqualGUID(iid, &kIID_IToggleProv_))      *out = &m->vtbl_toggle;
    else if (IsEqualGUID(iid, &kIID_IValueProv_))       *out = &m->vtbl_value;
    else if (IsEqualGUID(iid, &kIID_IRangeValueProv_))  *out = &m->vtbl_range;
    else if (IsEqualGUID(iid, &kIID_IGridProv_))        *out = &m->vtbl_grid;
    else if (IsEqualGUID(iid, &kIID_ITextProv_))        *out = &m->vtbl_text;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&m->refs);
    return S_OK;
}
static ULONG WINAPI p8u_ar(P8UiaProv *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI p8u_rl(P8UiaProv *m) { return (ULONG)InterlockedDecrement(&m->refs); }

static HRESULT WINAPI p8u_f_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_frag, p), i, o); }
static ULONG   WINAPI p8u_f_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_frag, p)); }
static ULONG   WINAPI p8u_f_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_frag, p)); }
static HRESULT WINAPI p8u_f_nav(void *p, int dir, void **o) { (void)p; (void)dir; *o = NULL; return S_OK; }
static HRESULT WINAPI p8u_f_rid(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI p8u_f_bb(void *p, double *o) { (void)p; o[0] = 0; o[1] = 0; o[2] = 20; o[3] = 20; return S_OK; }
static HRESULT WINAPI p8u_f_emb(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI p8u_f_foc(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI p8u_f_root(void *p, void **o) { (void)p; *o = NULL; return S_OK; }

static HRESULT WINAPI p8u_i_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_invoke, p), i, o); }
static ULONG   WINAPI p8u_i_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_invoke, p)); }
static ULONG   WINAPI p8u_i_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_invoke, p)); }
static HRESULT WINAPI p8u_i_inv(void *p) { InterlockedIncrement(&P8U_FROM(vtbl_invoke, p)->invoked); return S_OK; }

static HRESULT WINAPI p8u_t_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_toggle, p), i, o); }
static ULONG   WINAPI p8u_t_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_toggle, p)); }
static ULONG   WINAPI p8u_t_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_toggle, p)); }
static HRESULT WINAPI p8u_t_tog(void *p) { InterlockedIncrement(&P8U_FROM(vtbl_toggle, p)->toggled); return S_OK; }
static HRESULT WINAPI p8u_t_st(void *p, int *o) { *o = (int)(P8U_FROM(vtbl_toggle, p)->toggled & 1); return S_OK; }

static HRESULT WINAPI p8u_v_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_value, p), i, o); }
static ULONG   WINAPI p8u_v_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_value, p)); }
static ULONG   WINAPI p8u_v_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_value, p)); }
static HRESULT WINAPI p8u_v_set(void *p, const WCHAR *v) { lstrcpynW(P8U_FROM(vtbl_value, p)->value_buf, v ? v : L"", 64); return S_OK; }
static HRESULT WINAPI p8u_v_get(void *p, BSTR *o) { *o = SysAllocString(P8U_FROM(vtbl_value, p)->value_buf); return S_OK; }
static HRESULT WINAPI p8u_v_ro(void *p, BOOL *o) { (void)p; *o = FALSE; return S_OK; }

static HRESULT WINAPI p8u_r_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_range, p), i, o); }
static ULONG   WINAPI p8u_r_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_range, p)); }
static ULONG   WINAPI p8u_r_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_range, p)); }
static HRESULT WINAPI p8u_r_set(void *p, double v) { P8U_FROM(vtbl_range, p)->range_val = v; return S_OK; }
static HRESULT WINAPI p8u_r_get(void *p, double *o) { if (o) *o = P8U_FROM(vtbl_range, p)->range_val; return S_OK; }
static HRESULT WINAPI p8u_r_ro(void *p, BOOL *o) { (void)p; if (o) *o = FALSE; return S_OK; }
static HRESULT WINAPI p8u_r_max(void *p, double *o) { (void)p; if (o) *o = 100.0; return S_OK; }
static HRESULT WINAPI p8u_r_min(void *p, double *o) { (void)p; if (o) *o = 0.0; return S_OK; }
static HRESULT WINAPI p8u_r_lg(void *p, double *o) { (void)p; if (o) *o = 10.0; return S_OK; }
static HRESULT WINAPI p8u_r_sm(void *p, double *o) { (void)p; if (o) *o = 1.0; return S_OK; }

static HRESULT WINAPI p8u_g_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_grid, p), i, o); }
static ULONG   WINAPI p8u_g_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_grid, p)); }
static ULONG   WINAPI p8u_g_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_grid, p)); }
static HRESULT WINAPI p8u_g_item(void *p, int r, int c, void **o) {
    P8UiaProv *m = P8U_FROM(vtbl_grid, p);
    m->grid_r = r; m->grid_c = c;
    p8u_ar(m);
    *o = &m->vtbl_simple;
    return S_OK;
}
static HRESULT WINAPI p8u_g_rc(void *p, int *o) { (void)p; if (o) *o = 8; return S_OK; }
static HRESULT WINAPI p8u_g_cc(void *p, int *o) { (void)p; if (o) *o = 8; return S_OK; }

static HRESULT WINAPI p8u_x_qi(void *p, REFIID i, void **o) { return p8u_qi(P8U_FROM(vtbl_text, p), i, o); }
static ULONG   WINAPI p8u_x_ar(void *p) { return p8u_ar(P8U_FROM(vtbl_text, p)); }
static ULONG   WINAPI p8u_x_rl(void *p) { return p8u_rl(P8U_FROM(vtbl_text, p)); }
static HRESULT WINAPI p8u_x_sel(void *p, SAFEARRAY **o) {
    P8UiaProv *m = P8U_FROM(vtbl_text, p);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    LONG idx = 0;
    P8UiaTR *tr = p8_mk_tr(&m->vtbl_simple, 2);
    SafeArrayPutElement(sa, &idx, tr);
    p8tr_rl(tr);
    *o = sa;
    return S_OK;
}
static HRESULT WINAPI p8u_x_fc(void *p, void *ch, void **o) { (void)ch; *o = p8_mk_tr(&P8U_FROM(vtbl_text, p)->vtbl_simple, 3); return S_OK; }
static HRESULT WINAPI p8u_x_fp(void *p, P8UiaPoint pt, void **o) { (void)pt; *o = p8_mk_tr(&P8U_FROM(vtbl_text, p)->vtbl_simple, 4); return S_OK; }
static HRESULT WINAPI p8u_x_doc(void *p, void **o) { *o = p8_mk_tr(&P8U_FROM(vtbl_text, p)->vtbl_simple, 0); return S_OK; }
static HRESULT WINAPI p8u_x_sup(void *p, int *o) { (void)p; *o = 1; return S_OK; }

static HRESULT WINAPI p8u_opts(P8UiaProv *m, int *o) { (void)m; *o = 2; return S_OK; }
static HRESULT WINAPI p8u_pat(P8UiaProv *m, int pid, IUnknown **o) {
    *o = NULL;
    if (pid == 10000) return p8u_qi(m, &kIID_IInvokeProv_, (void **)o);
    if (pid == 10015) return p8u_qi(m, &kIID_IToggleProv_, (void **)o);
    if (pid == 10002) return p8u_qi(m, &kIID_IValueProv_, (void **)o);
    if (pid == 10003) return p8u_qi(m, &kIID_IRangeValueProv_, (void **)o);
    if (pid == 10006) return p8u_qi(m, &kIID_IGridProv_, (void **)o);
    if (pid == 10014) return p8u_qi(m, &kIID_ITextProv_, (void **)o);
    return S_OK;
}
static HRESULT WINAPI p8u_prop(P8UiaProv *m, int pid, VARIANT *o) {
    VariantInit(o);
    if (pid == 30005) { o->vt = VT_BSTR; o->bstrVal = SysAllocString(L"P8Button"); }
    else if (pid == 30003) { o->vt = VT_I4; o->lVal = 50000; }
    else if (pid == 30045) { o->vt = VT_BSTR; o->bstrVal = SysAllocString(m->value_buf); }
    return S_OK;
}
static HRESULT WINAPI p8u_host(P8UiaProv *m, void **o) { (void)m; *o = NULL; return S_OK; }

static const void *const g_p8u_simple[] = { (void *)p8u_qi, (void *)p8u_ar, (void *)p8u_rl, (void *)p8u_opts, (void *)p8u_pat, (void *)p8u_prop, (void *)p8u_host };
static const void *const g_p8u_frag[]   = { (void *)p8u_f_qi, (void *)p8u_f_ar, (void *)p8u_f_rl, (void *)p8u_f_nav, (void *)p8u_f_rid, (void *)p8u_f_bb, (void *)p8u_f_emb, (void *)p8u_f_foc, (void *)p8u_f_root };
static const void *const g_p8u_invoke[] = { (void *)p8u_i_qi, (void *)p8u_i_ar, (void *)p8u_i_rl, (void *)p8u_i_inv };
static const void *const g_p8u_toggle[] = { (void *)p8u_t_qi, (void *)p8u_t_ar, (void *)p8u_t_rl, (void *)p8u_t_tog, (void *)p8u_t_st };
static const void *const g_p8u_value[]  = { (void *)p8u_v_qi, (void *)p8u_v_ar, (void *)p8u_v_rl, (void *)p8u_v_set, (void *)p8u_v_get, (void *)p8u_v_ro };
static const void *const g_p8u_range[]  = { (void *)p8u_r_qi, (void *)p8u_r_ar, (void *)p8u_r_rl, (void *)p8u_r_set, (void *)p8u_r_get, (void *)p8u_r_ro, (void *)p8u_r_max, (void *)p8u_r_min, (void *)p8u_r_lg, (void *)p8u_r_sm };
static const void *const g_p8u_grid[]   = { (void *)p8u_g_qi, (void *)p8u_g_ar, (void *)p8u_g_rl, (void *)p8u_g_item, (void *)p8u_g_rc, (void *)p8u_g_cc };
static const void *const g_p8u_text[]   = { (void *)p8u_x_qi, (void *)p8u_x_ar, (void *)p8u_x_rl, (void *)p8u_x_sel, (void *)p8u_x_sel, (void *)p8u_x_fc, (void *)p8u_x_fp, (void *)p8u_x_doc, (void *)p8u_x_sup };

static void p8u_init(P8UiaProv *mp) {
    memset(mp, 0, sizeof(*mp));
    mp->vtbl_simple = g_p8u_simple;
    mp->vtbl_frag   = g_p8u_frag;
    mp->vtbl_invoke = g_p8u_invoke;
    mp->vtbl_toggle = g_p8u_toggle;
    mp->vtbl_value  = g_p8u_value;
    mp->vtbl_range  = g_p8u_range;
    mp->vtbl_grid   = g_p8u_grid;
    mp->vtbl_text   = g_p8u_text;
    mp->refs = 1;
}

/* --- MSCTF / TSF Mock ITextStoreACP & EditSession & LangBarItem --- */
typedef struct { LONG acpStart, acpOldEnd, acpNewEnd; } P8_TS_TEXTCHANGE;
typedef struct { DWORD dwDynamicFlags, dwStaticFlags; } P8_TS_STATUS;
typedef struct P8MockAcp P8MockAcp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8MockAcp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8MockAcp *);
    ULONG   (WINAPI *Release)(P8MockAcp *);
    HRESULT (WINAPI *AdviseSink)(P8MockAcp *, REFIID, IUnknown *, DWORD);
    HRESULT (WINAPI *UnadviseSink)(P8MockAcp *, IUnknown *);
    HRESULT (WINAPI *RequestLock)(P8MockAcp *, DWORD, HRESULT *);
    HRESULT (WINAPI *GetStatus)(P8MockAcp *, P8_TS_STATUS *);
    HRESULT (WINAPI *QueryInsert)(P8MockAcp *, LONG, LONG, ULONG, LONG *, LONG *);
    HRESULT (WINAPI *GetSelection)(P8MockAcp *, ULONG, ULONG, void *, ULONG *);
    HRESULT (WINAPI *SetSelection)(P8MockAcp *, ULONG, const void *);
    HRESULT (WINAPI *GetText)(P8MockAcp *, LONG, LONG, WCHAR *, ULONG, ULONG *, void *, ULONG, ULONG *, LONG *);
    HRESULT (WINAPI *SetText)(P8MockAcp *, DWORD, LONG, LONG, const WCHAR *, ULONG, P8_TS_TEXTCHANGE *);
    HRESULT (WINAPI *GetFormattedText)(P8MockAcp *, LONG, LONG, IDataObject **);
    HRESULT (WINAPI *GetEmbedded)(P8MockAcp *, LONG, REFGUID, REFIID, IUnknown **);
    HRESULT (WINAPI *QueryInsertEmbedded)(P8MockAcp *, const GUID *, const FORMATETC *, BOOL *);
    HRESULT (WINAPI *InsertEmbedded)(P8MockAcp *, DWORD, LONG, LONG, IDataObject *, P8_TS_TEXTCHANGE *);
    HRESULT (WINAPI *InsertTextAtSelection)(P8MockAcp *, DWORD, const WCHAR *, ULONG, LONG *, LONG *, P8_TS_TEXTCHANGE *);
    HRESULT (WINAPI *InsertEmbeddedAtSelection)(P8MockAcp *, DWORD, IDataObject *, LONG *, LONG *, P8_TS_TEXTCHANGE *);
    HRESULT (WINAPI *RequestSupportedAttrs)(P8MockAcp *, DWORD, ULONG, const GUID *);
    HRESULT (WINAPI *RequestAttrsAtPosition)(P8MockAcp *, LONG, ULONG, const GUID *, DWORD);
    HRESULT (WINAPI *RequestAttrsTransitioningAtPosition)(P8MockAcp *, LONG, ULONG, const GUID *, DWORD);
    HRESULT (WINAPI *FindNextAttrTransition)(P8MockAcp *, LONG, LONG, ULONG, const GUID *, DWORD, LONG *, BOOL *, LONG *);
    HRESULT (WINAPI *RetrieveRequestedAttrs)(P8MockAcp *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *GetEndACP)(P8MockAcp *, LONG *);
    HRESULT (WINAPI *GetActiveView)(P8MockAcp *, DWORD *);
    HRESULT (WINAPI *GetACPFromPoint)(P8MockAcp *, DWORD, const POINT *, DWORD, LONG *);
    HRESULT (WINAPI *GetTextExt)(P8MockAcp *, DWORD, LONG, LONG, RECT *, BOOL *);
    HRESULT (WINAPI *GetScreenExt)(P8MockAcp *, DWORD, RECT *);
    HRESULT (WINAPI *GetWnd)(P8MockAcp *, DWORD, HWND *);
} P8MockAcpVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *a, *b, *c, *d, *e;
    HRESULT (WINAPI *OnLockGranted)(void *, DWORD);
} P8SinkVtbl;

struct P8MockAcp {
    const P8MockAcpVtbl *lpVtbl;
    struct { const P8SinkVtbl *lpVtbl; } *sink;
    WCHAR text[128];
    LONG len;
};

static HRESULT WINAPI p8ma_qi(P8MockAcp *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &kIID_IUnknown_) || IsEqualGUID(r, &kIID_ITextStoreACP_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI p8ma_ar(P8MockAcp *t) { (void)t; return 1; }
static HRESULT WINAPI p8ma_adv(P8MockAcp *t, REFIID r, IUnknown *p, DWORD m) {
    (void)m;
    if (!p) return E_INVALIDARG;
    void *sk = NULL;
    HRESULT hr = p->lpVtbl->QueryInterface(p, r, &sk);
    if (FAILED(hr) || !sk) return E_NOINTERFACE;
    if (t->sink) ((IUnknown *)t->sink)->lpVtbl->Release((IUnknown *)t->sink);
    t->sink = sk;
    return S_OK;
}
static HRESULT WINAPI p8ma_unadv(P8MockAcp *t, IUnknown *p) {
    (void)p;
    if (t->sink) { ((IUnknown *)t->sink)->lpVtbl->Release((IUnknown *)t->sink); t->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI p8ma_lock(P8MockAcp *t, DWORD f, HRESULT *phr) {
    *phr = t->sink ? t->sink->lpVtbl->OnLockGranted(t->sink, f) : S_OK;
    return S_OK;
}
static HRESULT WINAPI p8ma_stat(P8MockAcp *t, P8_TS_STATUS *s) { (void)t; s->dwDynamicFlags = 0; s->dwStaticFlags = 0; return S_OK; }
static HRESULT WINAPI p8ma_get(P8MockAcp *t, LONG s, LONG e, WCHAR *out, ULONG cchMax, ULONG *pcch,
                               void *ri, ULONG cRi, ULONG *pcRi, LONG *pNext) {
    (void)ri; (void)cRi;
    if (pcRi) *pcRi = 0;
    if (e < 0 || e > t->len) e = t->len;
    if (s < 0) s = 0;
    if (s > e) s = e;
    ULONG avail = (ULONG)(e - s);
    ULONG take = avail < cchMax ? avail : cchMax;
    if (out && take) memcpy(out, t->text + s, take * sizeof(WCHAR));
    if (pcch) *pcch = take;
    if (pNext) *pNext = s + (LONG)take;
    return S_OK;
}
static HRESULT WINAPI p8ma_set(P8MockAcp *t, DWORD f, LONG s, LONG e, const WCHAR *in, ULONG cch, P8_TS_TEXTCHANGE *tc) {
    (void)f;
    if (s < 0) s = 0;
    if (e > t->len) e = t->len;
    if (s > e) s = e;
    LONG tail = t->len - e;
    if (s + (LONG)cch + tail >= 127) return E_OUTOFMEMORY;
    memmove(t->text + s + cch, t->text + e, (size_t)(tail + 1) * sizeof(WCHAR));
    if (cch) memcpy(t->text + s, in, cch * sizeof(WCHAR));
    t->len = s + (LONG)cch + tail;
    t->text[t->len] = 0;
    if (tc) { tc->acpStart = s; tc->acpOldEnd = e; tc->acpNewEnd = s + (LONG)cch; }
    return S_OK;
}
static HRESULT WINAPI p8ma_end(P8MockAcp *t, LONG *p) { *p = t->len; return S_OK; }
static HRESULT WINAPI p8ma_qins(P8MockAcp *t, LONG s, LONG e, ULONG c, LONG *rs, LONG *re) { (void)t; (void)c; if (rs) *rs = s; if (re) *re = e; return S_OK; }
static HRESULT WINAPI p8ma_gsel(P8MockAcp *t, ULONG i, ULONG c, void *sel, ULONG *f) { (void)t; (void)i; (void)c; (void)sel; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI p8ma_ssel(P8MockAcp *t, ULONG c, const void *sel) { (void)t; (void)c; (void)sel; return S_OK; }
static HRESULT WINAPI p8ma_gft(P8MockAcp *t, LONG s, LONG e, IDataObject **o) { (void)t; (void)s; (void)e; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_gemb(P8MockAcp *t, LONG p, REFGUID s, REFIID r, IUnknown **o) { (void)t; (void)p; (void)s; (void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_qie(P8MockAcp *t, const GUID *s, const FORMATETC *f, BOOL *o) { (void)t; (void)s; (void)f; if (o) *o = FALSE; return S_OK; }
static HRESULT WINAPI p8ma_ie(P8MockAcp *t, DWORD f, LONG s, LONG e, IDataObject *d, P8_TS_TEXTCHANGE *tc) { (void)t; (void)f; (void)s; (void)e; (void)d; (void)tc; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_itas(P8MockAcp *t, DWORD f, const WCHAR *p, ULONG c, LONG *s, LONG *e, P8_TS_TEXTCHANGE *tc) { (void)t; (void)f; (void)p; (void)c; (void)s; (void)e; (void)tc; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_ieas(P8MockAcp *t, DWORD f, IDataObject *d, LONG *s, LONG *e, P8_TS_TEXTCHANGE *tc) { (void)t; (void)f; (void)d; (void)s; (void)e; (void)tc; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_rsa(P8MockAcp *t, DWORD f, ULONG c, const GUID *g) { (void)t; (void)f; (void)c; (void)g; return S_OK; }
static HRESULT WINAPI p8ma_rap(P8MockAcp *t, LONG p, ULONG c, const GUID *g, DWORD f) { (void)t; (void)p; (void)c; (void)g; (void)f; return S_OK; }
static HRESULT WINAPI p8ma_fnat(P8MockAcp *t, LONG s, LONG h, ULONG c, const GUID *g, DWORD f, LONG *n, BOOL *fd, LONG *off) { (void)t; (void)s; (void)h; (void)c; (void)g; (void)f; if (n) *n = 0; if (fd) *fd = FALSE; if (off) *off = 0; return S_OK; }
static HRESULT WINAPI p8ma_rra(P8MockAcp *t, ULONG c, void *a, ULONG *f) { (void)t; (void)c; (void)a; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI p8ma_gav(P8MockAcp *t, DWORD *v) { (void)t; if (v) *v = 1; return S_OK; }
static HRESULT WINAPI p8ma_afp(P8MockAcp *t, DWORD v, const POINT *pt, DWORD f, LONG *p) { (void)t; (void)v; (void)pt; (void)f; if (p) *p = 0; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_gte(P8MockAcp *t, DWORD v, LONG s, LONG e, RECT *rc, BOOL *cl) { (void)t; (void)v; (void)s; (void)e; if (rc) memset(rc, 0, sizeof(*rc)); if (cl) *cl = FALSE; return E_NOTIMPL; }
static HRESULT WINAPI p8ma_gse(P8MockAcp *t, DWORD v, RECT *rc) { (void)t; (void)v; if (rc) memset(rc, 0, sizeof(*rc)); return S_OK; }
static HRESULT WINAPI p8ma_gwnd(P8MockAcp *t, DWORD v, HWND *hw) { (void)t; (void)v; if (hw) *hw = NULL; return S_OK; }
static const P8MockAcpVtbl g_p8ma_vtbl = {
    p8ma_qi, p8ma_ar, p8ma_ar, p8ma_adv, p8ma_unadv, p8ma_lock, p8ma_stat,
    p8ma_qins, p8ma_gsel, p8ma_ssel, p8ma_get, p8ma_set,
    p8ma_gft, p8ma_gemb, p8ma_qie, p8ma_ie, p8ma_itas, p8ma_ieas,
    p8ma_rsa, p8ma_rap, p8ma_rap, p8ma_fnat, p8ma_rra, p8ma_end,
    p8ma_gav, p8ma_afp, p8ma_gte, p8ma_gse, p8ma_gwnd
};

typedef struct P8TfRangeVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetText)(void *, DWORD, DWORD, WCHAR *, ULONG, ULONG *);
    HRESULT (WINAPI *SetText)(void *, DWORD, DWORD, const WCHAR *, LONG);
    void *a, *b, *c;
    HRESULT (WINAPI *ShiftStart)(void *, DWORD, LONG, LONG *, const void *);
    HRESULT (WINAPI *ShiftEnd)(void *, DWORD, LONG, LONG *, const void *);
    HRESULT (WINAPI *ShiftStartToRange)(void *, DWORD, void *, int);
    HRESULT (WINAPI *ShiftEndToRange)(void *, DWORD, void *, int);
    void *d, *e, *f, *g;
    HRESULT (WINAPI *IsEqualStart)(void *, DWORD, void *, int, BOOL *);
    HRESULT (WINAPI *IsEqualEnd)(void *, DWORD, void *, int, BOOL *);
    HRESULT (WINAPI *CompareStart)(void *, DWORD, void *, int, LONG *);
    HRESULT (WINAPI *CompareEnd)(void *, DWORD, void *, int, LONG *);
    void *h, *i, *j;
    HRESULT (WINAPI *Clone)(void *, void **);
    void *k;
    HRESULT (WINAPI *GetExtent)(void *, LONG *, LONG *);
    HRESULT (WINAPI *SetExtent)(void *, LONG, LONG);
} P8TfRangeVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RequestEditSession)(void *, DWORD, void *, DWORD, HRESULT *);
    void *a, *b, *c;
    HRESULT (WINAPI *GetStart)(void *, DWORD, void **);
    HRESULT (WINAPI *GetEnd)(void *, DWORD, void **);
} P8TfCtxVtbl;
typedef struct P8TfCtx { const P8TfCtxVtbl *lpVtbl; } P8TfCtx;

typedef struct P8EditSess P8EditSess;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8EditSess *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8EditSess *);
    ULONG   (WINAPI *Release)(P8EditSess *);
    HRESULT (WINAPI *DoEditSession)(P8EditSess *, DWORD);
} P8EditSessVtbl;

struct P8EditSess {
    const P8EditSessVtbl *lpVtbl;
    P8TfCtx *ctx;
    P8MockAcp *acp;
    uint32_t shift_e;
    uint32_t shift_s;
    uint64_t out_hash;
    HRESULT  last_hr;
};

static HRESULT WINAPI p8es_qi(P8EditSess *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &kIID_IUnknown_) || IsEqualGUID(r, &kIID_ITfEditSession_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8es_ar(P8EditSess *t) { (void)t; return 1; }
static HRESULT WINAPI p8es_do(P8EditSess *t, DWORD ec) {
    struct { const P8TfRangeVtbl *lpVtbl; } *r = NULL, *r2 = NULL;
    t->last_hr = t->ctx->lpVtbl->GetStart(t->ctx, ec, (void **)&r);
    if (FAILED(t->last_hr) || !r) return t->last_hr;
    LONG sh = 0;
    r->lpVtbl->ShiftEnd(r, ec, (LONG)t->shift_e, &sh, NULL);
    r->lpVtbl->ShiftStart(r, ec, (LONG)t->shift_s, &sh, NULL);
    WCHAR buf[32] = { 0 };
    ULONG got = 0;
    t->last_hr = r->lpVtbl->GetText(r, ec, 0, buf, 32, &got);
    r->lpVtbl->SetText(r, ec, 0, L"AB", 2);
    if (SUCCEEDED(r->lpVtbl->Clone(r, (void **)&r2)) && r2) {
        r2->lpVtbl->ShiftStartToRange(r2, ec, r, 1);
        BOOL eq = FALSE;
        r2->lpVtbl->IsEqualStart(r2, ec, r, 1, &eq);
        LONG cmp = 0;
        r2->lpVtbl->CompareStart(r2, ec, r, 0, &cmp);
        r2->lpVtbl->ShiftEndToRange(r2, ec, r, 0);
        r2->lpVtbl->Release(r2);
    }
    t->out_hash = hash_wstr_lower(t->acp->text);
    r->lpVtbl->Release(r);
    return S_OK;
}
static const P8EditSessVtbl g_p8es_vtbl = { p8es_qi, p8es_ar, p8es_ar, p8es_do };

typedef struct { GUID clsidService, guidItem; DWORD dwStyle, ulSort; WCHAR szDescription[32]; } P8LbInfo;
typedef struct P8LbItem P8LbItem;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8LbItem *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8LbItem *);
    ULONG   (WINAPI *Release)(P8LbItem *);
    HRESULT (WINAPI *GetInfo)(P8LbItem *, P8LbInfo *);
    HRESULT (WINAPI *GetStatus)(P8LbItem *, DWORD *);
    HRESULT (WINAPI *Show)(P8LbItem *, BOOL);
    HRESULT (WINAPI *GetTooltipString)(P8LbItem *, BSTR *);
} P8LbItemVtbl;
struct P8LbItem { const P8LbItemVtbl *lpVtbl; };
static HRESULT WINAPI p8lb_qi(P8LbItem *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &kIID_IUnknown_) || IsEqualGUID(r, &kIID_ITfLangBarItem_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8lb_ar(P8LbItem *t) { (void)t; return 1; }
static HRESULT WINAPI p8lb_info(P8LbItem *t, P8LbInfo *i) {
    (void)t; memset(i, 0, sizeof(*i)); i->guidItem = kGUID_P8S5_LangBarItem_; return S_OK;
}
static HRESULT WINAPI p8lb_stat(P8LbItem *t, DWORD *s) { (void)t; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI p8lb_show(P8LbItem *t, BOOL f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI p8lb_tip(P8LbItem *t, BSTR *o) { (void)t; if (o) *o = SysAllocString(L"P8Tip"); return S_OK; }
static const P8LbItemVtbl g_p8lb_vtbl = { p8lb_qi, p8lb_ar, p8lb_ar, p8lb_info, p8lb_stat, p8lb_show, p8lb_tip };

/* --- DirectInput8 FFE callback accumulator --- */
typedef struct P8FfeAcc {
    int count;
    int stop_after;
    uint64_t hash;
} P8FfeAcc;

static BOOL CALLBACK p8_ffe_cb(LPCDIFILEEFFECT fe, LPVOID ref) {
    P8FfeAcc *a = (P8FfeAcc *)ref;
    if (!a) return DIENUM_STOP;
    a->count++;
    if (fe) {
        a->hash ^= sf_hash_bytes(&fe->GuidEffect, sizeof(fe->GuidEffect));
        a->hash ^= hash_astr_lower(fe->szFriendlyName);
        if (fe->lpDiEffect) {
            DWORD vals[4] = { fe->lpDiEffect->dwDuration, fe->lpDiEffect->dwGain,
                              fe->lpDiEffect->cAxes, fe->lpDiEffect->cbTypeSpecificParams };
            a->hash ^= sf_hash_bytes(vals, sizeof(vals));
        }
    }
    return (a->stop_after > 0 && a->count >= a->stop_after) ? DIENUM_STOP : DIENUM_CONTINUE;
}

/* --- WGI custom factory mock --- */
typedef struct P8WgiFac P8WgiFac;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8WgiFac *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8WgiFac *);
    ULONG   (WINAPI *Release)(P8WgiFac *);
    HRESULT (WINAPI *GetIids)(P8WgiFac *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(P8WgiFac *, void **);
    HRESULT (WINAPI *GetTrustLevel)(P8WgiFac *, int *);
    HRESULT (WINAPI *CreateGameController)(P8WgiFac *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *OnGameControllerAdded)(P8WgiFac *, IUnknown *);
    HRESULT (WINAPI *OnGameControllerRemoved)(P8WgiFac *, IUnknown *);
} P8WgiFacVtbl;
struct P8WgiFac { const P8WgiFacVtbl *lpVtbl; };
static HRESULT WINAPI p8wf_qi(P8WgiFac *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &kIID_IUnknown_) || IsEqualGUID(r, &kIID_ICustomGameCtrlFac_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI p8wf_ar(P8WgiFac *t) { (void)t; return 1; }
static HRESULT WINAPI p8wf_iids(P8WgiFac *t, ULONG *c, IID **g) { (void)t; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI p8wf_rcn(P8WgiFac *t, void **n) { (void)t; *n = NULL; return S_OK; }
static HRESULT WINAPI p8wf_tl(P8WgiFac *t, int *tl) { (void)t; *tl = 0; return S_OK; }
static HRESULT WINAPI p8wf_cr(P8WgiFac *t, IUnknown *p, IUnknown **o) { (void)t; (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI p8wf_ev(P8WgiFac *t, IUnknown *c) { (void)t; (void)c; return S_OK; }
static const P8WgiFacVtbl g_p8wf_vtbl = { p8wf_qi, p8wf_ar, p8wf_ar, p8wf_iids, p8wf_rcn, p8wf_tl, p8wf_cr, p8wf_ev, p8wf_ev };

/* --- UxTheme parent background helper --- */
static HBRUSH g_ux_brush = NULL;
static LRESULT CALLBACK p8_ux_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_CTLCOLORSTATIC) return (LRESULT)g_ux_brush;
    if (m == WM_ERASEBKGND) return 1;
    return DefWindowProcW(h, m, wp, lp);
}

#define P8_HID_CTL(id, m) ((0x0bu << 16) | ((id) << 2) | (m))
#define P8_IOCTL_HID_GET_POLL_FREQ P8_HID_CTL(102, 0)
#define P8_IOCTL_HID_SET_POLL_FREQ P8_HID_CTL(103, 0)
#define P8_IOCTL_HID_GET_HWID      P8_HID_CTL(103, 2)
#define P8_IOCTL_HID_GET_IDX_STR   P8_HID_CTL(120, 2)

typedef struct { DWORD dwSize; int32_t threadType; int32_t apartmentType; } P8DQOptions;

static void uia_tsf_stage1(sf_config_t *cfg) {
    const char *P = "uia_tsf";
    uint32_t st = 0;
    HINSTANCE hinst = GetModuleHandleW(NULL);

    /* 1. UxTheme timing/animation + DrawThemeParentBackgroundEx + dark-mode ordinals #104/#132/#133/#135/#136/#138 */
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    if (hUx) {
        typedef HANDLE  (WINAPI *fn_otd)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *fn_ctd)(HANDLE);
        typedef HRESULT (WINAPI *fn_dtpb)(HWND, HDC, DWORD, const RECT *);
        typedef HRESULT (WINAPI *fn_gttf)(HANDLE, int, void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_gtap)(HANDLE, int, int, int, void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_gtat)(HANDLE, int, int, DWORD, void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_swta)(HWND, DWORD, void *, DWORD);
        typedef void    (WINAPI *fn_v)(void);
        typedef BOOL    (WINAPI *fn_b)(void);
        typedef BOOL    (WINAPI *fn_allow)(HWND, BOOL);
        typedef int     (WINAPI *fn_pref)(int);
        fn_otd pOtd = (fn_otd)(void *)GetProcAddress(hUx, "OpenThemeData");
        fn_ctd pCtd = (fn_ctd)(void *)GetProcAddress(hUx, "CloseThemeData");
        fn_dtpb pDtpb = (fn_dtpb)(void *)GetProcAddress(hUx, "DrawThemeParentBackgroundEx");
        fn_gttf pGttf = (fn_gttf)(void *)GetProcAddress(hUx, "GetThemeTimingFunction");
        fn_gtap pGtap = (fn_gtap)(void *)GetProcAddress(hUx, "GetThemeAnimationProperty");
        fn_gtat pGtat = (fn_gtat)(void *)GetProcAddress(hUx, "GetThemeAnimationTransform");
        fn_swta pSwta = (fn_swta)(void *)GetProcAddress(hUx, "SetWindowThemeAttribute");
        fn_v p104 = (fn_v)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(104));
        fn_b p132 = (fn_b)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(132));
        fn_allow p133 = (fn_allow)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(133));
        fn_pref p135 = (fn_pref)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(135));
        fn_v p136 = (fn_v)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(136));
        fn_b p138 = (fn_b)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(138));

        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = p8_ux_wndproc; wc.hInstance = hinst; wc.lpszClassName = L"TitP8S5UxCls";
        RegisterClassW(&wc);
        HWND par = CreateWindowExW(0, wc.lpszClassName, L"u", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, hinst, NULL);
        HWND ch = par ? CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 40, 30, par, NULL, hinst, NULL) : NULL;
        HANDLE ht = (par && pOtd) ? pOtd(par, L"BUTTON") : NULL;
        if (ht && pGttf && pGtap && pGtat) {
            DWORD sz = 0;
            HRESULT h0 = pGttf(ht, 2, NULL, 0, &sz);
            struct { DWORD type; float x0, y0, x1, y1; } tf;
            memset(&tf, 0, sizeof(tf));
            HRESULT h1 = pGttf(ht, 2, &tf, sizeof(tf), &sz);
            sf_log_step(cfg, P, 0, st++, "ux_timing", h1, 0, "q=0x%lx,sz=%lu,t=%lu",
                        (unsigned long)h0, (unsigned long)sz, (unsigned long)tf.type);

            DWORD tc = 0;
            HRESULT hp = pGtap(ht, 1, 1, 1, &tc, sizeof(tc), &sz);
            sf_log_step(cfg, P, 0, st++, "ux_anim_prop", hp, 0, "sz=%lu,tc=%lu",
                        (unsigned long)sz, (unsigned long)tc);

            BYTE tr[64] = { 0 };
            DWORD sz1 = 0, sz2 = 0;
            HRESULT ht1 = pGtat(ht, 1, 1, 0, tr, sizeof(tr), &sz1);
            HRESULT ht2 = pGtat(ht, 1, 1, 99, tr, sizeof(tr), &sz2);
            sf_log_step(cfg, P, 0, st++, "ux_anim_xform", ht1, 0, "oor=0x%lx,sz=%lu",
                        (unsigned long)ht2, (unsigned long)sz1);
            pCtd(ht);
        }
        if (pDtpb && ch) {
            HDC mdc = CreateCompatibleDC(NULL);
            BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
            bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
            bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -24;
            bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
            DWORD *px = NULL;
            HBITMAP dib = mdc ? CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0) : NULL;
            HGDIOBJ old = (mdc && dib) ? SelectObject(mdc, dib) : NULL;
            if (mdc && dib && px) {
                RECT rc = { 0, 0, 32, 24 };
                g_ux_brush = CreateSolidBrush(RGB(0x11, 0x22, 0xCC));
                HRESULT h1 = pDtpb(ch, mdc, 0x2 /* DTPB_USECTLCOLORSTATIC */, &rc);
                DWORD c0 = px[0] & 0xFFFFFFu;
                DeleteObject(g_ux_brush); g_ux_brush = NULL;
                HRESULT h2 = pDtpb(ch, mdc, 0x4 /* DTPB_USEERASEBKGND */, &rc);
                sf_log_step(cfg, P, 0, st++, "ux_dtpb_ex", h1, 0, "c0=0x%lx,h2=0x%lx",
                            (unsigned long)c0, (unsigned long)h2);
                SelectObject(mdc, old);
            }
            if (dib) DeleteObject(dib);
            if (mdc) DeleteDC(mdc);
        }
        if (pSwta) {
            DWORD wta[2] = { 0, 0 };
            volatile HRESULT hr_sw = E_FAIL; DWORD exc_sw = 0;
            SF_TRY { hr_sw = pSwta(NULL, 1, wta, sizeof(wta)); } SF_CATCH(exc_sw) { hr_sw = (HRESULT)exc_sw; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "ux_swta_null", hr_sw, 0, "");
        }
        if (p104 && p132 && p133 && p135 && p136 && p138 && par) {
            int prev = p135(2 /* ForceDark */);
            BOOL a1 = p132();
            BOOL a2 = p133(par, TRUE);
            p104();
            p136();
            (void)p138();
            p135(prev);
            sf_log_step(cfg, P, 0, st++, "ux_dark_ords", a1 && a2, 0, "a1=%d,a2=%d", a1 != 0, a2 != 0);
        }
        if (ch) DestroyWindow(ch);
        if (par) DestroyWindow(par);
        UnregisterClassW(wc.lpszClassName, hinst);
        FreeLibrary(hUx);
    }

    /* 2. XInput ordinals #101, #102, #104, #109 */
    HMODULE hXi = LoadLibraryA("xinput1_4.dll");
    if (hXi) {
        typedef DWORD (WINAPI *fn_x101)(DWORD, DWORD, void *);
        typedef DWORD (WINAPI *fn_x102)(DWORD);
        typedef DWORD (WINAPI *fn_x104)(DWORD, void *);
        typedef DWORD (WINAPI *fn_x109)(DWORD, void *);
        fn_x101 p101 = (fn_x101)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(101));
        fn_x102 p102 = (fn_x102)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(102));
        fn_x104 p104 = (fn_x104)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(104));
        fn_x109 p109 = (fn_x109)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(109));
        if (p101) {
            volatile DWORD x0 = 0, x1 = 0, x2 = 0; DWORD exc_xi = 0;
            SF_TRY { x0 = p101(4, 1, NULL); } SF_CATCH(exc_xi) { x0 = exc_xi; } SF_TRY_END;
            SF_TRY { x1 = p101(0, 2, NULL); } SF_CATCH(exc_xi) { x1 = exc_xi; } SF_TRY_END;
            SF_TRY { x2 = p101(3, 1, NULL); } SF_CATCH(exc_xi) { x2 = exc_xi; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "xi_101_badidx", x0, 0, "");
            sf_log_step(cfg, P, 0, st++, "xi_101_badflg", x1, 0, "");
            sf_log_step(cfg, P, 0, st++, "xi_101_slot3",  x2, 0, "");
        }
        if (p102) {
            sf_log_step(cfg, P, 0, st++, "xi_102_badidx", p102(4), 0, "");
            sf_log_step(cfg, P, 0, st++, "xi_102_slot3",  p102(3), 0, "");
        }
        if (p104) {
            BYTE info[16] = { 0 };
            volatile DWORD x_n = 0; DWORD exc_xi = 0;
            sf_log_step(cfg, P, 0, st++, "xi_104_badidx", p104(4, info), 0, "");
            SF_TRY { x_n = p104(3, NULL); } SF_CATCH(exc_xi) { x_n = exc_xi; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "xi_104_null",   x_n, 0, "");
            sf_log_step(cfg, P, 0, st++, "xi_104_slot3",  p104(3, info), 0, "");
        }
        if (p109) {
            volatile DWORD x9 = 0; DWORD exc_xi = 0;
            SF_TRY { x9 = p109(0, NULL); } SF_CATCH(exc_xi) { x9 = exc_xi; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "xi_109", x9, 0, "");
        }
        FreeLibrary(hXi);
    }

    /* 3. HID IOCTLs (HARDWARE_ID / POLL_FREQUENCY / INDEXED_STRING) on non-HID / invalid handles */
    HMODULE hHid = LoadLibraryA("hid.dll");
    if (hHid) {
        typedef void (WINAPI *fn_guid)(GUID *);
        typedef BOOL (WINAPI *fn_idx)(HANDLE, ULONG, PVOID, ULONG);
        typedef BOOL (WINAPI *fn_phy)(HANDLE, PVOID, ULONG);
        fn_guid pGuid = (fn_guid)(void *)GetProcAddress(hHid, "HidD_GetHidGuid");
        fn_idx  pIdx  = (fn_idx)(void *)GetProcAddress(hHid, "HidD_GetIndexedString");
        fn_phy  pPhy  = (fn_phy)(void *)GetProcAddress(hHid, "HidD_GetPhysicalDescriptor");
        if (pGuid) {
            GUID g; memset(&g, 0, sizeof(g));
            pGuid(&g);
            sf_log_step(cfg, P, 0, st++, "hid_guid", 1, 0, "h=%016llx",
                        (unsigned long long)sf_hash_bytes(&g, sizeof(g)));
        }
        WCHAR tf[MAX_PATH];
        _snwprintf(tf, MAX_PATH, L"%ls\\hid_probe.tmp", g_tmp_dir);
        HANDLE fh = CreateFileW(tf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            BYTE outb[64] = { 0 };
            DWORD ret = 0;
            ULONG pf = 25;
            static const DWORD ioctls[4] = {
                P8_IOCTL_HID_GET_HWID, P8_IOCTL_HID_GET_POLL_FREQ,
                P8_IOCTL_HID_SET_POLL_FREQ, P8_IOCTL_HID_GET_IDX_STR
            };
            for (int i = 0; i < 4; i++) {
                sf_gle_arm();
                BOOL ok = DeviceIoControl(fh, ioctls[i], (i == 2) ? &pf : NULL, (i == 2) ? sizeof(pf) : 0,
                                          outb, sizeof(outb), &ret, NULL);
                sf_log_step(cfg, P, 0, st++, "hid_ioctl_file", ok, sf_gle_read(), "i=%d", i);
            }
            if (pIdx) {
                sf_gle_arm();
                BOOL ok = pIdx(fh, 1, outb, sizeof(outb));
                sf_log_step(cfg, P, 0, st++, "hid_idxstr_file", ok, sf_gle_read(), "");
            }
            if (pPhy) {
                sf_gle_arm();
                BOOL ok = pPhy(fh, outb, sizeof(outb));
                sf_log_step(cfg, P, 0, st++, "hid_phys_file", ok, sf_gle_read(), "");
            }
            CloseHandle(fh);
            DeleteFileW(tf);
        }
        FreeLibrary(hHid);
    }

    /* 4. CoreMessaging: CoreUICreate(Ex), CoreUIOpenExisting, CoreUICreateAnonymousStream, CoreUICall* */
    HMODULE hCm = LoadLibraryA("coremessaging.dll");
    if (hCm) {
        typedef HRESULT (WINAPI *fn_cuc)(void **);
        typedef HRESULT (WINAPI *fn_cuce)(DWORD, void **);
        typedef HRESULT (WINAPI *fn_cdqc)(P8DQOptions, void **);
        typedef HRESULT (__cdecl *fn_send)(void *, const void *, DWORD);
        fn_cuc  pCreate = (fn_cuc)(void *)GetProcAddress(hCm, "CoreUICreate");
        fn_cuce pCreateEx = (fn_cuce)(void *)GetProcAddress(hCm, "CoreUICreateEx");
        fn_cuc  pStream = (fn_cuc)(void *)GetProcAddress(hCm, "CoreUICreateAnonymousStream");
        fn_send pSend = (fn_send)(void *)GetProcAddress(hCm, "CoreUICallSend");
        fn_cdqc pCdqc = (fn_cdqc)(void *)GetProcAddress(hCm, "CreateDispatcherQueueController");

        if (pCreate) {
            IUnknown *s = NULL;
            HRESULT hr = pCreate((void **)&s);
            sf_log_step(cfg, P, 0, st++, "coreui_create", hr, 0, "ok=%d", s != NULL);
            if (s) IUnknown_Release(s);
        }
        if (pCreateEx) {
            IUnknown *s = NULL;
            HRESULT hbad = pCreateEx(0x80000000u, (void **)&s);
            sf_log_step(cfg, P, 0, st++, "coreui_ex_bad", hbad, 0, "");
            if (s) IUnknown_Release(s);
        }
        if (pStream) {
            IStream *stm = NULL;
            HRESULT hr = pStream((void **)&stm);
            sf_log_step(cfg, P, 0, st++, "coreui_stream", hr, 0, "ok=%d", stm != NULL);
            if (stm) IStream_Release(stm);
        }
        if (pSend) {
            volatile HRESULT hs = E_FAIL; DWORD exc_cs = 0;
            SF_TRY { hs = pSend(NULL, "hi", 2); } SF_CATCH(exc_cs) { hs = (HRESULT)exc_cs; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "coreui_send_null", hs, 0, "");
        }
        if (pCdqc) {
            P8DQOptions bad = { 4, 1, 2 };
            IUnknown *ctrl = NULL;
            HRESULT hb = pCdqc(bad, (void **)&ctrl);
            sf_log_step(cfg, P, 0, st++, "dq_bad_size", hb, 0, "");
            P8DQOptions good = { sizeof(P8DQOptions), 1, 2 };
            HRESULT hg = pCdqc(good, (void **)&ctrl);
            sf_log_step(cfg, P, 0, st++, "dq_create", hg, 0, "ok=%d", ctrl != NULL);
            if (ctrl) IUnknown_Release(ctrl);
        }
        FreeLibrary(hCm);
    }

    /* 5. WGI: Windows.Gaming.Input.Custom.GameControllerFactoryManager */
    {
        HMODULE hCb = LoadLibraryA("combase.dll");
        typedef HRESULT (WINAPI *fn_wcs)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *fn_wds)(void *);
        typedef HRESULT (WINAPI *fn_roaf)(void *, REFIID, void **);
        fn_wcs  pWcs  = hCb ? (fn_wcs)(void *)GetProcAddress(hCb, "WindowsCreateString") : NULL;
        fn_wds  pWds  = hCb ? (fn_wds)(void *)GetProcAddress(hCb, "WindowsDeleteString") : NULL;
        fn_roaf pRoaf = hCb ? (fn_roaf)(void *)GetProcAddress(hCb, "RoGetActivationFactory") : NULL;
        if (pWcs && pWds && pRoaf) {
            void *hs = NULL;
            const WCHAR *cls = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
            if (SUCCEEDED(pWcs(cls, (UINT32)wcslen(cls), &hs)) && hs) {
                void *fm = NULL;
                HRESULT hr = pRoaf(hs, &kIID_IGameCtrlFacMgrStat_, &fm);
                HRESULT hreg = E_FAIL;
                if (SUCCEEDED(hr) && fm) {
                    void **vt = *(void ***)fm;
                    static P8WgiFac fac = { &g_p8wf_vtbl };
                    hreg = ((HRESULT (WINAPI *)(void *, void *, UINT16, UINT16))vt[7])(fm, &fac, 0xFFFF, 0xFFFE);
                    ((ULONG (WINAPI *)(void *))vt[2])(fm);
                }
                pWds(hs);
                sf_log_step(cfg, P, 0, st++, "wgi_reg_vidpid", hr, 0, "reg=0x%lx", (unsigned long)hreg);
            }
        }
        if (hCb) FreeLibrary(hCb);
    }

    /* 6. DirectInput8: ConfigureDevices, GetImageInfo, Escape, SendDeviceData, EnumEffectsInFile(NULL/missing) */
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    if (hDi) {
        typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
        fn_di8c pDi8c = (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create");
        IDirectInput8W *di = NULL;
        if (pDi8c && SUCCEEDED(pDi8c(hinst, DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL)) && di) {
            volatile HRESULT hdi = E_FAIL; DWORD exc_di = 0;
            SF_TRY { hdi = IDirectInput8_ConfigureDevices(di, NULL, NULL, 0, NULL); } SF_CATCH(exc_di) { hdi = (HRESULT)exc_di; } SF_TRY_END;
            sf_log_step(cfg, P, 0, st++, "di_cfg_null", hdi, 0, "");
            IDirectInputDevice8W *kb = NULL;
            if (SUCCEEDED(IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL)) && kb) {
                SF_TRY { hdi = IDirectInputDevice8_GetImageInfo(kb, NULL); } SF_CATCH(exc_di) { hdi = (HRESULT)exc_di; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "di_img_null", hdi, 0, "");
                SF_TRY { hdi = IDirectInputDevice8_Escape(kb, NULL); } SF_CATCH(exc_di) { hdi = (HRESULT)exc_di; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "di_esc_null", hdi, 0, "");
                DIEFFESCAPE esc;
                memset(&esc, 0, sizeof(esc)); esc.dwSize = sizeof(esc);
                sf_log_step(cfg, P, 0, st++, "di_esc_valid", IDirectInputDevice8_Escape(kb, &esc), 0, "");
                P8FfeAcc acc = { 0, 0, 0 };
                SF_TRY { hdi = IDirectInputDevice8_EnumEffectsInFile(kb, NULL, p8_ffe_cb, &acc, 0); } SF_CATCH(exc_di) { hdi = (HRESULT)exc_di; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "di_ffe_null", hdi, 0, "");
                sf_log_step(cfg, P, 0, st++, "di_ffe_miss", IDirectInputDevice8_EnumEffectsInFile(kb, L"Z:\\no_such_p8s5_999.ffe", p8_ffe_cb, &acc, 0), 0, "");
                IDirectInputDevice8_Release(kb);
            }
            IDirectInput8_Release(di);
        }
        FreeLibrary(hDi);
    }

    /* 7. IMM + ActiveIMM boundary probes */
    {
        HMODULE hImm = LoadLibraryA("imm32.dll");
        if (hImm) {
            typedef BOOL (WINAPI *fn_con)(HWND, UINT, WPARAM, LPARAM, UINT *);
            typedef DWORD (WINAPI *fn_putm)(HIMC);
            typedef BOOL (WINAPI *fn_gme)(HIMC);
            fn_con pCon = (fn_con)(void *)GetProcAddress(hImm, "ImmCallImeConsoleIME");
            fn_putm pPutM = (fn_putm)(void *)GetProcAddress(hImm, "ImmPutImeMenuItemsIntoMappedFile");
            fn_gme pGme = (fn_gme)(void *)GetProcAddress(hImm, "CtfImmIsGuidMapEnable");
            HIMC himc = ImmCreateContext();
            if (himc) {
                DWORD mw = ImmGetImeMenuItemsW(himc, 0, 0, NULL, NULL, 0);
                DWORD ma = ImmGetImeMenuItemsA(himc, 0, 0, NULL, NULL, 0);
                DWORD pm = pPutM ? pPutM(himc) : 0;
                BOOL gm = pGme ? pGme(himc) : FALSE;
                sf_log_step(cfg, P, 0, st++, "imm_ctx_ops", mw == 0 && ma == 0 && pm == 0, 0, "gm=%d", gm != 0);
                ImmDestroyContext(himc);
            }
            if (pCon) {
                UINT vk = 0;
                volatile BOOL r = FALSE; DWORD exc_im = 0;
                sf_gle_arm();
                SF_TRY { r = pCon(NULL, WM_KEYDOWN, 'A', 0, &vk); } SF_CATCH(exc_im) { r = (BOOL)exc_im; } SF_TRY_END;
                sf_log_step(cfg, P, 0, st++, "imm_con_null", (int64_t)(uint32_t)r, sf_gle_read(), "");
            }
            FreeLibrary(hImm);
        }
        void *aimm = NULL;
        HRESULT ha = CoCreateInstance(&kCLSID_CActiveIMM_, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveIMMApp_, &aimm);
        sf_log_step(cfg, P, 0, st++, "active_imm_cocreate", ha, 0, "ok=%d", aimm != NULL);
        if (aimm) ((ULONG (WINAPI *)(void *))(*(void ***)aimm)[2])(aimm);
    }
}

static void uia_tsf_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "uia_tsf";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x01A75F03ULL);
    HINSTANCE hinst = GetModuleHandleW(NULL);

    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    HMODULE hImm = LoadLibraryA("imm32.dll");
    HMODULE hDi  = LoadLibraryA("dinput8.dll");

    typedef HRESULT (WINAPI *fn_nfp)(void *, void **);
    typedef BOOL    (WINAPI *fn_nrel)(void *);
    typedef HRESULT (WINAPI *fn_gpat)(void *, int, void **);
    typedef BOOL    (WINAPI *fn_prel)(void *);
    typedef BOOL    (WINAPI *fn_trel)(void *);
    typedef HRESULT (WINAPI *fn_inv)(void *);
    typedef HRESULT (WINAPI *fn_tog)(void *);
    typedef HRESULT (WINAPI *fn_vset)(void *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_rset)(void *, double);
    typedef HRESULT (WINAPI *fn_gget)(void *, int, int, void **);
    typedef HRESULT (WINAPI *fn_tdoc)(void *, void **);
    typedef HRESULT (WINAPI *fn_ttxt)(void *, int, BSTR *);
    typedef HRESULT (WINAPI *fn_tcln)(void *, void **);
    typedef HRESULT (WINAPI *fn_tcmp)(void *, void *, BOOL *);
    typedef HRESULT (WINAPI *fn_tmov)(void *, int, int, int *);
    typedef HRESULT (WINAPI *fn_iacc)(void *, DWORD, IAccessible **, VARIANT *);

    fn_nfp  pNfp  = hUia ? (fn_nfp)(void *)GetProcAddress(hUia, "UiaNodeFromProvider") : NULL;
    fn_nrel pNrel = hUia ? (fn_nrel)(void *)GetProcAddress(hUia, "UiaNodeRelease") : NULL;
    fn_gpat pGpat = hUia ? (fn_gpat)(void *)GetProcAddress(hUia, "UiaGetPatternProvider") : NULL;
    fn_prel pPrel = hUia ? (fn_prel)(void *)GetProcAddress(hUia, "UiaPatternRelease") : NULL;
    fn_trel pTrel = hUia ? (fn_trel)(void *)GetProcAddress(hUia, "UiaTextRangeRelease") : NULL;
    fn_inv  pInv  = hUia ? (fn_inv)(void *)GetProcAddress(hUia, "InvokePattern_Invoke") : NULL;
    fn_tog  pTog  = hUia ? (fn_tog)(void *)GetProcAddress(hUia, "TogglePattern_Toggle") : NULL;
    fn_vset pVset = hUia ? (fn_vset)(void *)GetProcAddress(hUia, "ValuePattern_SetValue") : NULL;
    fn_rset pRset = hUia ? (fn_rset)(void *)GetProcAddress(hUia, "RangeValuePattern_SetValue") : NULL;
    fn_gget pGget = hUia ? (fn_gget)(void *)GetProcAddress(hUia, "GridPattern_GetItem") : NULL;
    fn_tdoc pTdoc = hUia ? (fn_tdoc)(void *)GetProcAddress(hUia, "TextPattern_get_DocumentRange") : NULL;
    fn_ttxt pTtxt = hUia ? (fn_ttxt)(void *)GetProcAddress(hUia, "TextRange_GetText") : NULL;
    fn_tcln pTcln = hUia ? (fn_tcln)(void *)GetProcAddress(hUia, "TextRange_Clone") : NULL;
    fn_tcmp pTcmp = hUia ? (fn_tcmp)(void *)GetProcAddress(hUia, "TextRange_Compare") : NULL;
    fn_tmov pTmov = hUia ? (fn_tmov)(void *)GetProcAddress(hUia, "TextRange_Move") : NULL;
    fn_iacc pIacc = hUia ? (fn_iacc)(void *)GetProcAddress(hUia, "UiaIAccessibleFromProvider") : NULL;

    P8UiaProv mp;
    p8u_init(&mp);
    void *hnode = NULL;
    if (pNfp) pNfp(&mp.vtbl_simple, &hnode);

    /* TSF ThreadMgr + DocumentMgr + Context */
    typedef HRESULT (WINAPI *fn_ctm)(void **);
    typedef HRESULT (WINAPI *fn_ccm)(void **);
    typedef HRESULT (WINAPI *fn_clbim)(void **);
    typedef HRESULT (WINAPI *fn_clbm)(void **);
    typedef LONG    (WINAPI *fn_ga)(HIMC, BYTE, DWORD *);
    typedef BOOL    (WINAPI *fn_gme)(HIMC);
    fn_ctm   pCtm   = hCtf ? (fn_ctm)(void *)GetProcAddress(hCtf, "TF_CreateThreadMgr") : NULL;
    fn_ccm   pCcm   = hCtf ? (fn_ccm)(void *)GetProcAddress(hCtf, "TF_CreateCategoryMgr") : NULL;
    fn_clbim pClbim = hCtf ? (fn_clbim)(void *)GetProcAddress(hCtf, "TF_CreateLangBarItemMgr") : NULL;
    fn_clbm  pClbm  = hCtf ? (fn_clbm)(void *)GetProcAddress(hCtf, "TF_CreateLangBarMgr") : NULL;
    fn_ga    pGa    = hImm ? (fn_ga)(void *)GetProcAddress(hImm, "CtfImmGetGuidAtom") : NULL;
    fn_gme   pGme   = hImm ? (fn_gme)(void *)GetProcAddress(hImm, "CtfImmIsGuidMapEnable") : NULL;

    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *Activate)(void *, DWORD *);
        HRESULT (WINAPI *Deactivate)(void *);
        HRESULT (WINAPI *CreateDocumentMgr)(void *, void **);
    } P8TmVtbl;
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateContext)(void *, DWORD, DWORD, IUnknown *, void **, DWORD *);
        HRESULT (WINAPI *Push)(void *, void *);
        HRESULT (WINAPI *Pop)(void *, DWORD);
    } P8DmVtbl;

    struct { const P8TmVtbl *lpVtbl; } *tm = NULL;
    struct { const P8DmVtbl *lpVtbl; } *dm = NULL;
    P8TfCtx *tctx = NULL;
    P8MockAcp acp = { &g_p8ma_vtbl, NULL, L"Hello TSF World", 15 };
    DWORD tsf_tid = 0;
    if (pCtm && SUCCEEDED(pCtm((void **)&tm)) && tm) {
        if (SUCCEEDED(tm->lpVtbl->Activate(tm, &tsf_tid))) {
            if (SUCCEEDED(tm->lpVtbl->CreateDocumentMgr(tm, (void **)&dm)) && dm) {
                DWORD ec0 = 0;
                if (SUCCEEDED(dm->lpVtbl->CreateContext(dm, tsf_tid, 0, (IUnknown *)&acp, (void **)&tctx, &ec0)) && tctx) {
                    dm->lpVtbl->Push(dm, tctx);
                }
            }
        }
    }

    /* DirectInput8 keyboard device for .ffe roundtrips */
    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_di8c pDi8c = hDi ? (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create") : NULL;
    IDirectInput8W *di = NULL;
    IDirectInputDevice8W *kb = NULL;
    if (pDi8c && SUCCEEDED(pDi8c(hinst, DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL)) && di) {
        IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL);
    }

    HIMC himc = ImmCreateContext();

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        sf_set_ctx(cfg, P, seed, step, "uia_tsf_s2");

        if (op == 0 && hnode && pGpat && pPrel) {
            /* UIA C Pattern calls */
            uint32_t sub = sf_rng_u32(&rng) % 5u;
            void *hpat = NULL;
            if (sub == 0 && pInv) {
                HRESULT h1 = pGpat(hnode, 10000, &hpat);
                HRESULT h2 = hpat ? pInv(hpat) : h1;
                if (hpat) pPrel(hpat);
                sf_log_step(cfg, P, seed, step, "uia_invoke", h2, 0, "n=%ld", (long)mp.invoked);
            } else if (sub == 1 && pTog) {
                HRESULT h1 = pGpat(hnode, 10015, &hpat);
                HRESULT h2 = hpat ? pTog(hpat) : h1;
                if (hpat) pPrel(hpat);
                sf_log_step(cfg, P, seed, step, "uia_toggle", h2, 0, "n=%ld", (long)mp.toggled);
            } else if (sub == 2 && pVset) {
                HRESULT h1 = pGpat(hnode, 10002, &hpat);
                WCHAR val[24]; _snwprintf(val, 24, L"V%u", (unsigned)step);
                HRESULT h2 = hpat ? pVset(hpat, val) : h1;
                if (hpat) pPrel(hpat);
                sf_log_step(cfg, P, seed, step, "uia_value", h2, 0, "h=%016llx", (unsigned long long)hash_wstr_lower(mp.value_buf));
            } else if (sub == 3 && pRset) {
                HRESULT h1 = pGpat(hnode, 10003, &hpat);
                HRESULT h2 = hpat ? pRset(hpat, (double)(step + 1) * 1.5) : h1;
                if (hpat) pPrel(hpat);
                sf_log_step(cfg, P, seed, step, "uia_range", h2, 0, "v=%d", (int)(mp.range_val * 2.0));
            } else if (pGget && pNrel) {
                HRESULT h1 = pGpat(hnode, 10006, &hpat);
                void *hitem = NULL;
                HRESULT h2 = hpat ? pGget(hpat, (int)(step & 3u), (int)(step & 7u), &hitem) : h1;
                if (hitem) pNrel(hitem);
                if (hpat) pPrel(hpat);
                sf_log_step(cfg, P, seed, step, "uia_grid", h2, 0, "r=%d,c=%d", mp.grid_r, mp.grid_c);
            }
        } else if (op == 1 && hnode && pGpat && pPrel && pTdoc && pTrel && pTtxt && pTcln && pTcmp && pTmov) {
            /* UIA TextPattern + TextRange handles */
            void *htxt = NULL;
            HRESULT h1 = pGpat(hnode, 10014, &htxt);
            void *tr1 = NULL, *tr2 = NULL;
            BOOL same1 = FALSE, same2 = TRUE;
            int moved = 0;
            uint64_t th = 0;
            if (SUCCEEDED(h1) && htxt) {
                if (SUCCEEDED(pTdoc(htxt, &tr1)) && tr1) {
                    BSTR bs = NULL;
                    if (SUCCEEDED(pTtxt(tr1, -1, &bs)) && bs) { th = hash_wstr_lower(bs); SysFreeString(bs); }
                    if (SUCCEEDED(pTcln(tr1, &tr2)) && tr2) {
                        pTcmp(tr1, tr2, &same1);
                        pTmov(tr2, 0, 1 + (int)(sf_rng_u32(&rng) % 5u), &moved);
                        pTcmp(tr1, tr2, &same2);
                        pTrel(tr2);
                    }
                    pTrel(tr1);
                }
                pPrel(htxt);
            }
            sf_log_step(cfg, P, seed, step, "uia_textrange", h1, 0, "s1=%d,s2=%d,mv=%d,h=%016llx",
                        same1 != 0, same2 != 0, moved, (unsigned long long)th);
        } else if (op == 2 && pIacc) {
            /* UIA UiaIAccessibleFromProvider */
            IAccessible *acc = NULL;
            VARIANT vc; VariantInit(&vc);
            HRESULT hr = pIacc(&mp.vtbl_simple, 0, &acc, &vc);
            LONG role_val = -1;
            uint64_t nh = 0;
            if (SUCCEEDED(hr) && acc) {
                BSTR nm = NULL;
                if (SUCCEEDED(acc->lpVtbl->get_accName(acc, vc, &nm)) && nm) {
                    nh = hash_wstr_lower(nm);
                    SysFreeString(nm);
                }
                VARIANT rv; VariantInit(&rv);
                if (SUCCEEDED(acc->lpVtbl->get_accRole(acc, vc, &rv)) && rv.vt == VT_I4) role_val = rv.lVal;
                acc->lpVtbl->accDoDefaultAction(acc, vc);
                acc->lpVtbl->Release(acc);
            }
            sf_log_step(cfg, P, seed, step, "uia_iacc", hr, 0, "role=%ld,h=%016llx",
                        (long)role_val, (unsigned long long)nh);
        } else if (op == 3 && tctx) {
            /* MSCTF ITfRange EditSession: ShiftStart/End, GetText, SetText, Clone */
            lstrcpyW(acp.text, L"Hello TSF World");
            acp.len = 15;
            uint32_t se = 3u + (sf_rng_u32(&rng) % 8u);
            uint32_t ss = sf_rng_u32(&rng) % se;
            P8EditSess es = { &g_p8es_vtbl, tctx, &acp, se, ss, 0, E_FAIL };
            HRESULT shr = E_FAIL;
            HRESULT hr = tctx->lpVtbl->RequestEditSession(tctx, tsf_tid, &es, 0x7 /* SYNC|RW */, &shr);
            sf_log_step(cfg, P, seed, step, "tsf_range", hr, 0, "shr=0x%lx,h=%016llx",
                        (unsigned long)shr, (unsigned long long)es.out_hash);
        } else if (op == 4 && kb) {
            /* DirectInput8 WriteEffectToFile -> EnumEffectsInFile */
            DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
            DIENVELOPE env = { sizeof(env), 1000 + step * 10u, 50000, 200, 25000 };
            DICONSTANTFORCE cf = { (LONG)(1000 + (sf_rng_u32(&rng) % 8000u)) };
            DIPERIODIC per = { 4000, 0, 0, 80000 };
            DIEFFECT e0 = { sizeof(e0), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 300000, 0, 8000, DIEB_NOTRIGGER, 0, 1, ax, dir, &env, sizeof(cf), &cf, 0 };
            DIEFFECT e1 = { sizeof(e1), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 200000, 0, 9000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof(per), &per, 0 };
            DIFILEEFFECT fes[2];
            memset(fes, 0, sizeof(fes));
            fes[0].dwSize = sizeof(DIFILEEFFECT); fes[0].GuidEffect = kGUID_ConstantForce_; fes[0].lpDiEffect = &e0; strcpy(fes[0].szFriendlyName, "Kick");
            fes[1].dwSize = sizeof(DIFILEEFFECT); fes[1].GuidEffect = kGUID_Sine_;          fes[1].lpDiEffect = &e1; strcpy(fes[1].szFriendlyName, "Wave");
            DWORD cnt = 1u + (sf_rng_u32(&rng) & 1u);
            WCHAR fp[MAX_PATH];
            _snwprintf(fp, MAX_PATH, L"%ls\\eff_%llu_%u.ffe", g_tmp_dir, (unsigned long long)seed, (unsigned)step);
            HRESULT hw = IDirectInputDevice8_WriteEffectToFile(kb, fp, cnt, fes, 0);
            P8FfeAcc acc = { 0, (int)(sf_rng_u32(&rng) % 3u), 0 };
            HRESULT he = SUCCEEDED(hw) ? IDirectInputDevice8_EnumEffectsInFile(kb, fp, p8_ffe_cb, &acc, 0) : hw;
            DeleteFileW(fp);
            sf_log_step(cfg, P, seed, step, "di_ffe_rt", hw, 0, "he=0x%lx,n=%d,h=%016llx",
                        (unsigned long)he, acc.count, (unsigned long long)acc.hash);
        } else {
            /* IMM + MSCTF LangBar / CategoryMgr / CtfImm bridge */
            BOOL gme = (himc && pGme) ? pGme(himc) : FALSE;
            DWORD atom = 0;
            LONG ga = (himc && pGa) ? pGa(himc, 1, &atom) : E_FAIL;
            int cat_ok = 0;
            if (SUCCEEDED(ga) && atom != 0 && pCcm) {
                void *cat = NULL;
                if (SUCCEEDED(pCcm(&cat)) && cat) {
                    GUID g, z; memset(&g, 0, sizeof(g)); memset(&z, 0, sizeof(z));
                    void **cvt = *(void ***)cat;
                    HRESULT hg = ((HRESULT (WINAPI *)(void *, DWORD, GUID *))cvt[15])(cat, atom, &g);
                    cat_ok = (SUCCEEDED(hg) && !IsEqualGUID(&g, &z));
                    ((ULONG (WINAPI *)(void *))cvt[2])(cat);
                }
            }
            int lb_ok = 0;
            if (pClbim && pClbm) {
                void *lbim = NULL;
                if (SUCCEEDED(pClbim(&lbim)) && lbim) {
                    void **lvt = *(void ***)lbim;
                    P8LbItem it = { &g_p8lb_vtbl };
                    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void *))lvt[5])(lbim, &it))) {
                        RECT rc = { 0, 0, 0, 0 };
                        HRESULT hrc = ((HRESULT (WINAPI *)(void *, DWORD, REFGUID, RECT *))lvt[9])(lbim, 0, &kGUID_P8S5_LangBarItem_, &rc);
                        lb_ok = SUCCEEDED(hrc) && rc.right > 0;
                        ((HRESULT (WINAPI *)(void *, void *))lvt[6])(lbim, &it);
                    }
                    ((ULONG (WINAPI *)(void *))lvt[2])(lbim);
                }
            }
            sf_log_step(cfg, P, seed, step, "tsf_imm_bridge", ga, 0, "gme=%d,cat=%d,lb=%d",
                        gme != 0, cat_ok, lb_ok);
        }
    }

    if (himc) ImmDestroyContext(himc);
    if (kb) IDirectInputDevice8_Release(kb);
    if (di) IDirectInput8_Release(di);
    if (tctx) { dm->lpVtbl->Pop(dm, 1); tctx->lpVtbl->Release(tctx); }
    if (dm) dm->lpVtbl->Release(dm);
    if (tm) { tm->lpVtbl->Deactivate(tm); tm->lpVtbl->Release(tm); }
    if (acp.sink) { ((IUnknown *)acp.sink)->lpVtbl->Release((IUnknown *)acp.sink); acp.sink = NULL; }
    if (hnode && pNrel) pNrel(hnode);
    if (hDi) FreeLibrary(hDi);
    if (hImm) FreeLibrary(hImm);
    if (hCtf) FreeLibrary(hCtf);
    if (hUia) FreeLibrary(hUia);
}

static void uia_tsf_stage3a(sf_config_t *cfg) {
    const char *P = "uia_tsf";
    HINSTANCE hinst = GetModuleHandleW(NULL);
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    if (!hDi) return;
    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_di8c pDi8c = (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create");
    IDirectInput8W *di = NULL;
    IDirectInputDevice8W *kb = NULL;
    if (!pDi8c || FAILED(pDi8c(hinst, DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL)) || !di) {
        FreeLibrary(hDi);
        return;
    }
    if (FAILED(IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL)) || !kb) {
        IDirectInput8_Release(di);
        FreeLibrary(hDi);
        return;
    }

    /* Generate a valid baseline .ffe RIFF blob once, then mutate copies with sf_mutate_blob */
    uint8_t base_ffe[1024];
    size_t base_len = 0;
    {
        DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
        DICONSTANTFORCE cf = { 5000 };
        DIEFFECT e0 = { sizeof(e0), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 250000, 0, 8000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof(cf), &cf, 0 };
        DIFILEEFFECT fe; memset(&fe, 0, sizeof(fe));
        fe.dwSize = sizeof(fe); fe.GuidEffect = kGUID_ConstantForce_; fe.lpDiEffect = &e0; strcpy(fe.szFriendlyName, "Seed");
        WCHAR bp[MAX_PATH];
        _snwprintf(bp, MAX_PATH, L"%ls\\base.ffe", g_tmp_dir);
        if (SUCCEEDED(IDirectInputDevice8_WriteEffectToFile(kb, bp, 1, &fe, 0))) {
            HANDLE fh = CreateFileW(bp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD rd = 0;
                if (ReadFile(fh, base_ffe, sizeof(base_ffe), &rd, NULL)) base_len = rd;
                CloseHandle(fh);
            }
            DeleteFileW(bp);
        }
    }
    if (base_len == 0) {
        static const uint8_t kMinRiff[12] = { 'R','I','F','F', 4, 0, 0, 0, 'F','O','R','C' };
        memcpy(base_ffe, kMinRiff, sizeof(kMinRiff));
        base_len = sizeof(kMinRiff);
    }

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A030003ULL);
        for (uint32_t m = 0; m < 4; m++) {
            uint8_t buf[1024];
            memcpy(buf, base_ffe, base_len);
            size_t mlen = sf_mutate_blob(&rng, buf, base_len, sizeof(buf));
            WCHAR mp[MAX_PATH];
            _snwprintf(mp, MAX_PATH, L"%ls\\mut_%llu_%u.ffe", g_tmp_dir, (unsigned long long)seed, (unsigned)m);
            HANDLE fh = CreateFileW(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(fh, buf, (DWORD)mlen, &wr, NULL);
                CloseHandle(fh);
            }
            P8FfeAcc acc = { 0, 16, 0 };
            volatile HRESULT hr = E_FAIL;
            DWORD exc_ff = 0;
            SF_TRY { hr = IDirectInputDevice8_EnumEffectsInFile(kb, mp, p8_ffe_cb, &acc, 0); } SF_CATCH(exc_ff) { hr = (HRESULT)exc_ff; } SF_TRY_END;
            DeleteFileW(mp);
            sf_log_step(cfg, P, seed, 3200u + m, "mut_ffe", SUCCEEDED(hr), 0,
                        "n=%d,h=%016llx", acc.count, (unsigned long long)acc.hash);
        }
    }

    IDirectInputDevice8_Release(kb);
    IDirectInput8_Release(di);
    FreeLibrary(hDi);
}

typedef struct UiaMtCtx {
    DWORD end_tick;
    P8UiaProv *mp;
} UiaMtCtx;

static DWORD WINAPI uia_mt_worker(LPVOID arg) {
    UiaMtCtx *c = (UiaMtCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    HMODULE hCm  = LoadLibraryA("coremessaging.dll");
    typedef HRESULT (WINAPI *fn_nfp)(void *, void **);
    typedef BOOL    (WINAPI *fn_nrel)(void *);
    typedef HRESULT (WINAPI *fn_gpat)(void *, int, void **);
    typedef BOOL    (WINAPI *fn_prel)(void *);
    typedef HRESULT (WINAPI *fn_inv)(void *);
    typedef HRESULT (WINAPI *fn_cdqc)(P8DQOptions, void **);
    fn_nfp  pNfp  = hUia ? (fn_nfp)(void *)GetProcAddress(hUia, "UiaNodeFromProvider") : NULL;
    fn_nrel pNrel = hUia ? (fn_nrel)(void *)GetProcAddress(hUia, "UiaNodeRelease") : NULL;
    fn_gpat pGpat = hUia ? (fn_gpat)(void *)GetProcAddress(hUia, "UiaGetPatternProvider") : NULL;
    fn_prel pPrel = hUia ? (fn_prel)(void *)GetProcAddress(hUia, "UiaPatternRelease") : NULL;
    fn_inv  pInv  = hUia ? (fn_inv)(void *)GetProcAddress(hUia, "InvokePattern_Invoke") : NULL;
    fn_cdqc pCdqc = hCm  ? (fn_cdqc)(void *)GetProcAddress(hCm, "CreateDispatcherQueueController") : NULL;

    int iter = 0;
    while ((int)(GetTickCount() - c->end_tick) < 0) {
        if (pNfp && pNrel && pGpat && pPrel && pInv) {
            void *hn = NULL;
            if (SUCCEEDED(pNfp(&c->mp->vtbl_simple, &hn)) && hn) {
                void *hp = NULL;
                if (SUCCEEDED(pGpat(hn, 10000, &hp)) && hp) {
                    pInv(hp);
                    pPrel(hp);
                }
                pNrel(hn);
            }
        }
        if (pCdqc && (iter & 31) == 0 && iter < 256) {
            P8DQOptions opt = { sizeof(opt), 1, 2 };
            IUnknown *ctrl = NULL;
            if (SUCCEEDED(pCdqc(opt, (void **)&ctrl)) && ctrl) IUnknown_Release(ctrl);
        }
        iter++;
    }
    if (hCm) FreeLibrary(hCm);
    if (hUia) FreeLibrary(hUia);
    CoUninitialize();
    return 0;
}

static void uia_tsf_stage3b(sf_config_t *cfg) {
    P8UiaProv mp;
    p8u_init(&mp);
    UiaMtCtx ctx = { GetTickCount() + 150, &mp };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, uia_mt_worker, &ctx, 0, NULL);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    sf_log_step(cfg, "uia_tsf", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * Resource helper for SHELL32_CDefFolderMenu_MergeMenu (created once per run)
 * ============================================================================ */

static HMODULE create_menu_res_module(WCHAR *out_path, DWORD cap) {
    WCHAR exe[MAX_PATH] = { 0 };
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return NULL;
    if (_snwprintf(out_path, cap, L"%ls\\p8_menu_res.exe", g_tmp_dir) <= 0) return NULL;
    if (!CopyFileW(exe, out_path, FALSE)) return NULL;
    static const WORD kMenuRes[] = {
        0, 0,
        0x0000, 1, 'A', 'l', 'p', 'h', 'a', 0,
        0x0080, 2, 'B', 'e', 't', 'a', 0
    };
    HANDLE hUpd = BeginUpdateResourceW(out_path, FALSE);
    if (hUpd) {
        UpdateResourceW(hUpd, MAKEINTRESOURCEW(4), MAKEINTRESOURCEW(777),
                        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                        (void *)kMenuRes, sizeof(kMenuRes));
        EndUpdateResourceW(hUpd, FALSE);
    }
    return LoadLibraryExW(out_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
}

/* ============================================================================
 * Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    HANDLE wd = sf_watchdog_start(&cfg);
    HRESULT co_hr = OleInitialize(NULL);
    if (FAILED(co_hr)) {
        fprintf(stderr, "OleInitialize failed hr=0x%08lx\n", (unsigned long)co_hr);
        sf_watchdog_stop(wd);
        return 1;
    }

    if (!sf_make_temp_dir(g_tmp_dir, MAX_PATH, L"p8s5_ui")) {
        fprintf(stderr, "sf_make_temp_dir failed\n");
        OleUninitialize();
        sf_watchdog_stop(wd);
        return 1;
    }

    /* Pool 1: win_ui */
    if (sf_pool_enabled(&cfg, "win_ui")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) win_ui_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                win_ui_stage2_seed(&cfg, cfg.seed_start + i);
                cfg.total_seeds++;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            win_ui_stage3a(&cfg);
            win_ui_stage3b(&cfg);
        }
    }

    /* Pool 2: shell_shlw */
    if (sf_pool_enabled(&cfg, "shell_shlw")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) shell_shlw_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            WCHAR res_path[MAX_PATH] = { 0 };
            HMODULE hMenuRes = create_menu_res_module(res_path, MAX_PATH);
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                shell_shlw_stage2_seed(&cfg, cfg.seed_start + i, hMenuRes);
                cfg.total_seeds++;
            }
            if (hMenuRes) FreeLibrary(hMenuRes);
            if (res_path[0]) DeleteFileW(res_path);
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            shell_shlw_stage3a(&cfg);
            shell_shlw_stage3b(&cfg);
        }
    }

    /* Pool 3: uia_tsf */
    if (sf_pool_enabled(&cfg, "uia_tsf")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) uia_tsf_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                uia_tsf_stage2_seed(&cfg, cfg.seed_start + i);
                cfg.total_seeds++;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            uia_tsf_stage3a(&cfg);
            uia_tsf_stage3b(&cfg);
        }
    }

    sf_rm_tree(g_tmp_dir);
    OleUninitialize();
    sf_veh_end();
    sf_watchdog_stop(wd);

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8S5_FUZZ_UI_SHELL_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds,
                   (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8S5_FUZZ_UI_SHELL_1440 FAILED (%u failures)\n", cfg.failures);
    return 1;
}
