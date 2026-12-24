/*
 * Regression tests for Aion 2 live fixes + TT_IMAGE_PROCS siblings (wave 1440):
 *  1. AION2-IME-WNDPROC-1 (+ #607/#608 siblings): ime_default_wndproc ("IME"), wb_wndproc
 *     ("IEFrame" / "Shell Embedding"), AutoCompleteImpl::ac_edit_wndproc, mshtml_msg_wndproc
 *     ("Internet Explorer_Server"), and browse_dlg_wndproc (SHBrowseForFolderW) all expose
 *     MEM_IMAGE thunks (never host ELF / MEM_FREE), even when COM-instantiated before the
 *     owning DLL was explicitly loaded.
 *  2. AION2-DRV-1: Future-proof TT_DISPLAY_DRIVER_VERSION (35.0.65535.65535, matching DXVK)
 *     across registry, DeviceKey, D3DKMT, DXCore, and WMI; dynamic current-year DriverDate
 *     preserved across SetupDiGetClassDevsW; and AMD Adrenalin registry keys
 *     (RadeonSoftwareEdition="Adrenalin", RadeonSoftwareVersion="99.x", ReleaseVersion="99.x")
 *     seeded for ven=0x1002.
 *  3. AION2-SPATIAL-192K-1: ISpatialAudioClient / ISpatialAudioClient2 stays at 48 kHz / 480
 *     frames (never 96 kHz / 960 or 192 kHz / 1920) on 96 kHz and 192 kHz endpoints, and
 *     activates/renders cleanly via AUTOCONVERTPCM.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <oleidl.h>
#include <shlobj.h>
#include <setupapi.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d] " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BOOL is_exec_image_addr(const void *p, HMODULE expected_mod)
{
    MEMORY_BASIC_INFORMATION mi;
    HMODULE at = NULL;
    if (!p || ((ULONG_PTR)p >> 16) == 0xFFFF) return FALSE;
    if (VirtualQuery(p, &mi, sizeof mi) != sizeof mi) return FALSE;
    if (mi.State != MEM_COMMIT || mi.Type != MEM_IMAGE) return FALSE;
    if (mi.Protect != PAGE_EXECUTE_READ && mi.Protect != PAGE_EXECUTE) return FALSE;
    if (expected_mod && mi.AllocationBase != (void *)expected_mod) return FALSE;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)p, &at))
        return FALSE;
    return !expected_mod || at == expected_mod;
}

/* ------------------------------------------------------------------ 1. AION2-IME-WNDPROC-1 + siblings */

typedef HWND (WINAPI *pfn_ImmGetDefaultIMEWnd)(HWND);

struct ime_thr_res {
    HWND ime;
    LONG_PTR proc;
    BOOL ok_image;
};

static DWORD WINAPI ime_worker_thread(LPVOID param)
{
    struct ime_thr_res *r = (struct ime_thr_res *)param;
    HWND w = CreateWindowExW(0, L"STATIC", L"ime-thr", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    HMODULE himm = GetModuleHandleA("imm32.dll");
    pfn_ImmGetDefaultIMEWnd pGetIme = himm ? (pfn_ImmGetDefaultIMEWnd)GetProcAddress(himm, "ImmGetDefaultIMEWnd") : NULL;
    if (w && pGetIme) {
        r->ime = pGetIme(w);
        if (r->ime) {
            r->proc = GetWindowLongPtrW(r->ime, GWLP_WNDPROC);
            r->ok_image = is_exec_image_addr((const void *)r->proc, NULL);
            SendMessageW(r->ime, WM_NULL, 0, 0);
        }
    }
    if (w) DestroyWindow(w);
    return 0;
}

static const GUID kCLSID_InternetExplorer = { 0x0002df01, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IWebBrowserApp     = { 0x0002df05, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_AutoComplete     = { 0x00bb2763, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kIID_IAutoComplete      = { 0x00bb2762, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kCLSID_HTMLDocument     = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };

typedef struct IWebBrowserApp_min_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_idisp_and_wb[29]; /* IDispatch [3..6], IWebBrowser [7..31] */
    HRESULT (WINAPI *Quit)(void *); /* 32 */
    void *pad_wba[4];               /* ClientToWindow..get_Name [33..36] */
    HRESULT (WINAPI *get_HWND)(void *, INT_PTR *); /* 37 */
} IWebBrowserApp_min_Vtbl;
typedef struct IWebBrowserApp_min { IWebBrowserApp_min_Vtbl *lpVtbl; } IWebBrowserApp_min;

typedef struct IAutoComplete_min_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, HWND, IUnknown *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *Enable)(void *, BOOL);
} IAutoComplete_min_Vtbl;
typedef struct IAutoComplete_min { IAutoComplete_min_Vtbl *lpVtbl; } IAutoComplete_min;

/* Dummy IEnumString for IAutoComplete::Init */
static HRESULT WINAPI es_qi(IEnumString *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumString)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI es_ref(IEnumString *s) { (void)s; return 1; }
static HRESULT WINAPI es_next(IEnumString *s, ULONG c, LPOLESTR *rg, ULONG *f) { (void)s; (void)c; (void)rg; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI es_skip(IEnumString *s, ULONG c) { (void)s; (void)c; return S_FALSE; }
static HRESULT WINAPI es_reset(IEnumString *s) { (void)s; return S_OK; }
static HRESULT WINAPI es_clone(IEnumString *s, IEnumString **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static IEnumStringVtbl g_es_vtbl = { es_qi, es_ref, es_ref, es_next, es_skip, es_reset, es_clone };
static IEnumString g_dummy_es = { &g_es_vtbl };

static int g_browse_cb_seen;
static LONG_PTR g_browse_wp;
static BOOL g_browse_wp_ok;

static int CALLBACK browse_cb(HWND hwnd, UINT uMsg, LPARAM lParam, LPARAM lpData)
{
    (void)lParam; (void)lpData;
    if (uMsg == BFFM_INITIALIZED) {
        g_browse_cb_seen++;
        g_browse_wp = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        g_browse_wp_ok = is_exec_image_addr((const void *)g_browse_wp, NULL);
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    return 0;
}

typedef LPITEMIDLIST (WINAPI *pfn_SHBrowseForFolderW)(LPBROWSEINFOW);

static void test_wndproc_image(void)
{
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    CHECK(hu32 != NULL, "user32.dll loaded");

    /* 1a. Default IME window ("IME") — check before and after explicit imm32.dll load */
    HWND hw = CreateWindowExW(0, L"STATIC", L"aion2-ime", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW STATIC");

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    BOOL have_ime_cls = GetClassInfoExW(NULL, L"IME", &wc);
    CHECK(have_ime_cls, "GetClassInfoExW(IME)");
    if (have_ime_cls) {
        CHECK(is_exec_image_addr((const void *)wc.lpfnWndProc, NULL),
              "IME class lpfnWndProc=%p is MEM_IMAGE", (void *)wc.lpfnWndProc);
    }

    HWND ime_pre = FindWindowExW(NULL, NULL, L"IME", L"Default IME");
    CHECK(ime_pre != NULL, "FindWindowExW Default IME");
    if (ime_pre) {
        LONG_PTR wp = GetWindowLongPtrW(ime_pre, GWLP_WNDPROC);
        CHECK(is_exec_image_addr((const void *)wp, NULL),
              "Default IME GWLP_WNDPROC=%p is MEM_IMAGE", (void *)wp);
        SendMessageW(ime_pre, WM_NULL, 0, 0);
    }

    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibraryA(imm32.dll)");
    if (himm && hw) {
        pfn_ImmGetDefaultIMEWnd pGetIme = (pfn_ImmGetDefaultIMEWnd)GetProcAddress(himm, "ImmGetDefaultIMEWnd");
        CHECK(pGetIme != NULL, "GetProcAddress(ImmGetDefaultIMEWnd)");
        if (pGetIme) {
            HWND ime = pGetIme(hw);
            CHECK(ime != NULL, "ImmGetDefaultIMEWnd(hw)");
            if (ime) {
                LONG_PTR wp = GetWindowLongPtrW(ime, GWLP_WNDPROC);
                CHECK(is_exec_image_addr((const void *)wp, NULL),
                      "ImmGetDefaultIMEWnd GWLP_WNDPROC=%p is MEM_IMAGE", (void *)wp);
                SendMessageW(ime, WM_NULL, 0, 0);
            }
        }
        struct ime_thr_res tr = { 0 };
        HANDLE th = CreateThread(NULL, 0, ime_worker_thread, &tr, 0, NULL);
        CHECK(th != NULL, "CreateThread ime_worker_thread");
        if (th) {
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CHECK(tr.ime != NULL && tr.ok_image,
                  "worker thread ImmGetDefaultIMEWnd=%p proc=%p is MEM_IMAGE", (void *)tr.ime, (void *)tr.proc);
        }
    }

    /* 1b. WebBrowser / IEFrame wb_wndproc (COM-instantiated before ieframe.dll explicitly loaded) */
    CHECK(GetModuleHandleA("ieframe.dll") == NULL, "ieframe.dll not loaded before CoCreateInstance");
    IWebBrowserApp_min *ie = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetExplorer, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                                  &kIID_IWebBrowserApp, (void **)&ie);
    CHECK(hr == S_OK && ie != NULL, "CoCreateInstance InternetExplorer hr=0x%08lx", (unsigned long)hr);
    if (ie) {
        INT_PTR ie_hwnd_val = 0;
        hr = ie->lpVtbl->get_HWND(ie, &ie_hwnd_val);
        HWND ie_hwnd = (HWND)ie_hwnd_val;
        CHECK(hr == S_OK && ie_hwnd != NULL, "IWebBrowserApp::get_HWND hr=0x%08lx hwnd=%p", (unsigned long)hr, (void *)ie_hwnd);
        if (ie_hwnd) {
            LONG_PTR wp = GetWindowLongPtrW(ie_hwnd, GWLP_WNDPROC);
            LONG_PTR cp = GetClassLongPtrW(ie_hwnd, GCLP_WNDPROC);
            HMODULE hief = GetModuleHandleA("ieframe.dll");
            CHECK(hief != NULL, "ieframe.dll auto-loaded for wb_wndproc");
            CHECK(is_exec_image_addr((const void *)wp, hief),
                  "IEFrame GWLP_WNDPROC=%p is MEM_IMAGE in ieframe", (void *)wp);
            CHECK(is_exec_image_addr((const void *)cp, hief),
                  "IEFrame GCLP_WNDPROC=%p is MEM_IMAGE in ieframe", (void *)cp);
            SendMessageW(ie_hwnd, WM_NULL, 0, 0);
        }
        ie->lpVtbl->Quit(ie);
        ie->lpVtbl->Release(ie);
    }

    /* 1c. AutoComplete ac_edit_wndproc (COM-instantiated before shell32.dll explicitly loaded) */
    CHECK(GetModuleHandleA("shell32.dll") == NULL, "shell32.dll not loaded before AutoComplete");
    HWND hedit = CreateWindowExW(0, L"EDIT", L"ac", WS_CHILD, 0, 0, 40, 20, hw, NULL, NULL, NULL);
    CHECK(hedit != NULL, "CreateWindowExW EDIT");
    IAutoComplete_min *ac = NULL;
    hr = CoCreateInstance(&kCLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &kIID_IAutoComplete, (void **)&ac);
    CHECK(hr == S_OK && ac != NULL, "CoCreateInstance AutoComplete hr=0x%08lx", (unsigned long)hr);
    if (ac && hedit) {
        hr = ac->lpVtbl->Init(ac, hedit, (IUnknown *)&g_dummy_es, NULL, NULL);
        CHECK(hr == S_OK, "IAutoComplete::Init hr=0x%08lx", (unsigned long)hr);
        LONG_PTR wp = GetWindowLongPtrW(hedit, GWLP_WNDPROC);
        HMODULE hsh = GetModuleHandleA("shell32.dll");
        CHECK(hsh != NULL, "shell32.dll auto-loaded for AutoComplete");
        CHECK(is_exec_image_addr((const void *)wp, hsh),
              "AutoComplete GWLP_WNDPROC=%p is MEM_IMAGE in shell32", (void *)wp);
        ac->lpVtbl->Release(ac);
    }
    if (hedit) DestroyWindow(hedit);

    /* 1d. MSHTML "Internet Explorer_Server" mshtml_msg_wndproc (before mshtml.dll explicitly loaded) */
    CHECK(GetModuleHandleA("mshtml.dll") == NULL, "mshtml.dll not loaded before HTMLDocument");
    {
        static const GUID kIID_IOleDocumentView = { 0xb722bcc6, 0x4e68, 0x101b, { 0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70 } };
        typedef struct IOleDocView_min_Vtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *pad[6]; /* SetInPlaceSite..SetRectComplex [3..8] */
            HRESULT (WINAPI *Show)(void *, BOOL); /* 9 */
            HRESULT (WINAPI *UIActivate)(void *, BOOL); /* 10 */
            void *pad2[1];
            HRESULT (WINAPI *CloseView)(void *, DWORD); /* 12 */
        } IOleDocView_min_Vtbl;
        typedef struct IOleDocView_min { IOleDocView_min_Vtbl *lpVtbl; } IOleDocView_min;

        IOleDocView_min *dv = NULL;
        hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleDocumentView, (void **)&dv);
        CHECK(hr == S_OK && dv != NULL, "CoCreateInstance HTMLDocument IOleDocumentView hr=0x%08lx", (unsigned long)hr);
        if (dv) {
            CHECK(dv->lpVtbl->Show(dv, TRUE) == S_OK, "IOleDocumentView::Show(TRUE)");
            IOleWindow *ow = NULL;
            if (dv->lpVtbl->QueryInterface(dv, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
                HWND srv = NULL;
                if (IOleWindow_GetWindow(ow, &srv) == S_OK && srv) {
                    HMODULE hms = GetModuleHandleA("mshtml.dll");
                    LONG_PTR wp = GetWindowLongPtrW(srv, GWLP_WNDPROC);
                    CHECK(hms != NULL, "mshtml.dll auto-loaded for Internet Explorer_Server");
                    CHECK(is_exec_image_addr((const void *)wp, hms),
                          "Internet Explorer_Server GWLP_WNDPROC=%p is MEM_IMAGE in mshtml", (void *)wp);
                } else {
                    CHECK(0, "MSHTML IOleWindow::GetWindow failed");
                }
                IOleWindow_Release(ow);
            }
            dv->lpVtbl->CloseView(dv, 0);
            dv->lpVtbl->Release(dv);
        }
    }

    /* 1e. SHBrowseForFolderW browse_dlg_wndproc (shell32 export without comdlg32.dll loaded) */
    CHECK(GetModuleHandleA("comdlg32.dll") == NULL, "comdlg32.dll not loaded before SHBrowseForFolderW");
    HMODULE hsh32 = LoadLibraryA("shell32.dll");
    pfn_SHBrowseForFolderW pBrowse = hsh32 ? (pfn_SHBrowseForFolderW)GetProcAddress(hsh32, "SHBrowseForFolderW") : NULL;
    CHECK(pBrowse != NULL, "GetProcAddress(SHBrowseForFolderW)");
    if (pBrowse) {
        BROWSEINFOW bi;
        memset(&bi, 0, sizeof bi);
        bi.hwndOwner = hw;
        bi.lpszTitle = L"aion2-browse";
        bi.lpfn = browse_cb;
        g_browse_cb_seen = 0; g_browse_wp = 0; g_browse_wp_ok = FALSE;
        LPITEMIDLIST pidl = pBrowse(&bi);
        if (pidl) CoTaskMemFree(pidl);
        CHECK(g_browse_cb_seen == 1 && g_browse_wp_ok,
              "SHBrowseForFolderW cb=%d GWLP_WNDPROC=%p is MEM_IMAGE", g_browse_cb_seen, (void *)g_browse_wp);
    }

    if (hw) DestroyWindow(hw);
}

/* ------------------------------------------------------------------ 2. AION2-DRV-1 */

static LONG reg_read_sz(HKEY k, LPCWSTR name, WCHAR *buf, DWORD cch)
{
    DWORD type = 0, cb = cch * sizeof(WCHAR);
    buf[0] = 0;
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)buf, &cb);
    if (r == ERROR_SUCCESS && type != REG_SZ) return ERROR_INVALID_DATATYPE;
    buf[cch - 1] = 0;
    return r;
}

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO;
typedef LONG (WINAPI *pfn_D3DKMTEnumAdapters)(KMT_ENUMADAPTERS *);
typedef LONG (WINAPI *pfn_D3DKMTQueryAdapterInfo)(KMT_QUERYADAPTERINFO *);
typedef LONG (WINAPI *pfn_D3DKMTCloseAdapter)(const UINT *);

static const GUID kIID_IDXCoreAdapterFactory = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6,0x69,0x00,0x5d,0xd1,0x1c,0x0f,0x06 } };
static const GUID kIID_IDXCoreAdapterList    = { 0x526c7776, 0x40e9, 0x459b, { 0xb7,0x11,0xf3,0x2a,0xd7,0x6d,0xfc,0x28 } };
static const GUID kIID_IDXCoreAdapter        = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd,0x62,0xf2,0xa6,0xcf,0x6f,0xc8,0x3e } };
static const GUID kDXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS = { 0x0c9ece4d, 0x2f6e, 0x4f01, { 0x8c,0x96,0xe8,0x9e,0x33,0x1b,0x47,0xb1 } };

typedef struct IDXCoreAdapter_t IDXCoreAdapter_t;
typedef struct IDXCoreAdapterList_t IDXCoreAdapterList_t;
typedef struct IDXCoreAdapterFactory_t IDXCoreAdapterFactory_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    BOOL    (WINAPI *IsValid)(void *);
    BOOL    (WINAPI *IsAttributeSupported)(void *, REFGUID);
    BOOL    (WINAPI *IsPropertySupported)(void *, UINT);
    HRESULT (WINAPI *GetProperty)(void *, UINT, SIZE_T, void *);
    HRESULT (WINAPI *GetPropertySize)(void *, UINT, SIZE_T *);
} IDXCoreAdapter_Vtbl;
struct IDXCoreAdapter_t { IDXCoreAdapter_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAdapter)(void *, UINT, REFIID, void **);
    UINT    (WINAPI *GetAdapterCount)(void *);
} IDXCoreAdapterList_Vtbl;
struct IDXCoreAdapterList_t { IDXCoreAdapterList_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAdapterList)(void *, UINT, const GUID *, REFIID, void **);
} IDXCoreAdapterFactory_Vtbl;
struct IDXCoreAdapterFactory_t { IDXCoreAdapterFactory_Vtbl *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DXCoreCreateAdapterFactory)(REFIID, void **);
typedef HDEVINFO (WINAPI *pfn_SetupDiGetClassDevsW)(const GUID *, PCWSTR, HWND, DWORD);
typedef BOOL (WINAPI *pfn_SetupDiDestroyDeviceInfoList)(HDEVINFO);

static void test_amd_driver_version(void)
{
    static const WCHAR cls_path[] = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000";
    static const ULONGLONG kWantVer = (35ULL << 48) | (0ULL << 32) | (65535ULL << 16) | 65535ULL;
    SYSTEMTIME st;
    GetSystemTime(&st);
    unsigned want_year = st.wYear >= 2026 ? st.wYear : 2026;

    HKEY k = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_path, 0, KEY_READ, &k);
    CHECK(r == ERROR_SUCCESS, "open display class 0000: %ld", r);
    WCHAR reg_ver[128] = { 0 }, reg_date[128] = { 0 }, ed[128] = { 0 }, swv[128] = { 0 }, relv[256] = { 0 };
    if (r == ERROR_SUCCESS) {
        CHECK(reg_read_sz(k, L"DriverVersion", reg_ver, 128) == 0 && !wcscmp(reg_ver, L"35.0.65535.65535"),
              "Control\\Class DriverVersion='%ls' (want '35.0.65535.65535')", reg_ver);
        CHECK(reg_read_sz(k, L"DriverDate", reg_date, 128) == 0 && reg_date[0], "DriverDate missing");
        unsigned dm = 0, dd_day = 0, dy = 0;
        CHECK(swscanf(reg_date, L"%u-%u-%u", &dm, &dd_day, &dy) == 3 &&
              dm >= 1 && dm <= 12 && dd_day >= 1 && dd_day <= 31 && dy == want_year,
              "Control\\Class DriverDate='%ls' (want current year %u)", reg_date, want_year);
        CHECK(reg_read_sz(k, L"RadeonSoftwareEdition", ed, 128) == 0 && !wcscmp(ed, L"Adrenalin"),
              "RadeonSoftwareEdition='%ls' (want 'Adrenalin')", ed);
        CHECK(reg_read_sz(k, L"RadeonSoftwareVersion", swv, 128) == 0 && !wcsncmp(swv, L"99.", 3),
              "RadeonSoftwareVersion='%ls' (want '99.x')", swv);
        CHECK(reg_read_sz(k, L"ReleaseVersion", relv, 256) == 0 && !wcsncmp(relv, L"99.", 3),
              "ReleaseVersion='%ls' (want '99.x')", relv);
        RegCloseKey(k);
    }

    /* DeviceKey (Control\Video\{guid}\0000) must match Control\Class\0000 */
    DISPLAY_DEVICEW dd = { sizeof dd };
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0), "EnumDisplayDevicesW(0)");
    if (!_wcsnicmp(dd.DeviceKey, L"\\Registry\\Machine\\", 18)) {
        HKEY dk = NULL;
        r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, dd.DeviceKey + 18, 0, KEY_READ, &dk);
        CHECK(r == ERROR_SUCCESS, "open DeviceKey %ls: %ld", dd.DeviceKey, r);
        if (r == ERROR_SUCCESS) {
            WCHAR b[256] = { 0 };
            CHECK(reg_read_sz(dk, L"DriverVersion", b, 256) == 0 && !wcscmp(b, reg_ver),
                  "DeviceKey DriverVersion='%ls' vs '%ls'", b, reg_ver);
            CHECK(reg_read_sz(dk, L"DriverDate", b, 256) == 0 && !wcscmp(b, reg_date),
                  "DeviceKey DriverDate='%ls' vs '%ls'", b, reg_date);
            CHECK(reg_read_sz(dk, L"RadeonSoftwareEdition", b, 256) == 0 && !wcscmp(b, L"Adrenalin"),
                  "DeviceKey RadeonSoftwareEdition='%ls'", b);
            CHECK(reg_read_sz(dk, L"RadeonSoftwareVersion", b, 256) == 0 && !wcscmp(b, swv),
                  "DeviceKey RadeonSoftwareVersion='%ls'", b);
            CHECK(reg_read_sz(dk, L"ReleaseVersion", b, 256) == 0 && !wcscmp(b, relv),
                  "DeviceKey ReleaseVersion='%ls'", b);
            RegCloseKey(dk);
        }
    }

    /* Calling SetupDiGetClassDevsW must preserve DriverVersion, DriverDate, and Adrenalin keys */
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    pfn_SetupDiGetClassDevsW pDevs = hsetup ? (pfn_SetupDiGetClassDevsW)GetProcAddress(hsetup, "SetupDiGetClassDevsW") : NULL;
    pfn_SetupDiDestroyDeviceInfoList pDest = hsetup ? (pfn_SetupDiDestroyDeviceInfoList)GetProcAddress(hsetup, "SetupDiDestroyDeviceInfoList") : NULL;
    if (pDevs && pDest) {
        static const GUID disp_guid = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf,0xc1,0x08,0x00,0x2b,0xe1,0x03,0x18 } };
        HDEVINFO di = pDevs(&disp_guid, NULL, NULL, DIGCF_PRESENT);
        CHECK(di != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW");
        if (di != INVALID_HANDLE_VALUE) pDest(di);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_path, 0, KEY_READ, &k) == ERROR_SUCCESS) {
            WCHAR b[256] = { 0 };
            CHECK(reg_read_sz(k, L"DriverDate", b, 256) == 0 && !wcscmp(b, reg_date),
                  "DriverDate after SetupAPI='%ls' vs '%ls'", b, reg_date);
            CHECK(reg_read_sz(k, L"RadeonSoftwareEdition", b, 256) == 0 && !wcscmp(b, L"Adrenalin"),
                  "RadeonSoftwareEdition after SetupAPI='%ls'", b);
            RegCloseKey(k);
        }
    }

    /* D3DKMT UMD/KMD driver version */
    ULONGLONG kmt_ver = 0;
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    pfn_D3DKMTEnumAdapters pEnum = hgdi ? (pfn_D3DKMTEnumAdapters)GetProcAddress(hgdi, "D3DKMTEnumAdapters") : NULL;
    pfn_D3DKMTQueryAdapterInfo pQuery = hgdi ? (pfn_D3DKMTQueryAdapterInfo)GetProcAddress(hgdi, "D3DKMTQueryAdapterInfo") : NULL;
    pfn_D3DKMTCloseAdapter pClose = hgdi ? (pfn_D3DKMTCloseAdapter)GetProcAddress(hgdi, "D3DKMTCloseAdapter") : NULL;
    CHECK(pEnum && pQuery && pClose, "D3DKMT exports in gdi32");
    if (pEnum && pQuery && pClose) {
        KMT_ENUMADAPTERS ea = { 0 };
        CHECK(pEnum(&ea) == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters n=%lu", (unsigned long)ea.NumAdapters);
        if (ea.NumAdapters >= 1) {
            ULONGLONG umd = 0, kmd = 0;
            KMT_QUERYADAPTERINFO qi = { ea.Adapters[0].hAdapter, 18 /* UMD */, &umd, sizeof umd };
            CHECK(pQuery(&qi) == 0 && umd >= kWantVer, "D3DKMT UMD ver=%#llx (want >= %#llx)",
                  (unsigned long long)umd, (unsigned long long)kWantVer);
            qi.Type = 49 /* KMD */; qi.pPrivateDriverData = &kmd;
            CHECK(pQuery(&qi) == 0 && kmd == umd, "D3DKMT KMD ver=%#llx matches UMD=%#llx",
                  (unsigned long long)kmd, (unsigned long long)umd);
            kmt_ver = umd;
            WCHAR fmt_ver[128];
            swprintf(fmt_ver, 128, L"%u.%u.%u.%u",
                     (unsigned)(kmt_ver >> 48), (unsigned)((kmt_ver >> 32) & 0xFFFF),
                     (unsigned)((kmt_ver >> 16) & 0xFFFF), (unsigned)(kmt_ver & 0xFFFF));
            CHECK(!wcscmp(fmt_ver, reg_ver), "D3DKMT '%ls' matches registry '%ls'", fmt_ver, reg_ver);
            for (ULONG i = 0; i < ea.NumAdapters; i++) pClose(&ea.Adapters[i].hAdapter);
        }
    }

    /* DXCore DriverVersion */
    HMODULE hdx = LoadLibraryA("dxcore.dll");
    CHECK(hdx != NULL, "LoadLibraryA(dxcore.dll)");
    if (hdx) {
        pfn_DXCoreCreateAdapterFactory pFac = (pfn_DXCoreCreateAdapterFactory)GetProcAddress(hdx, "DXCoreCreateAdapterFactory");
        IDXCoreAdapterFactory_t *fac = NULL;
        CHECK(pFac && pFac(&kIID_IDXCoreAdapterFactory, (void **)&fac) == S_OK && fac, "DXCoreCreateAdapterFactory");
        if (fac) {
            IDXCoreAdapterList_t *list = NULL;
            if (fac->lpVtbl->CreateAdapterList(fac, 1, &kDXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS, &kIID_IDXCoreAdapterList, (void **)&list) == S_OK && list) {
                IDXCoreAdapter_t *ad = NULL;
                if (list->lpVtbl->GetAdapterCount(list) >= 1 &&
                    list->lpVtbl->GetAdapter(list, 0, &kIID_IDXCoreAdapter, (void **)&ad) == S_OK && ad) {
                    ULONGLONG dxv = 0;
                    CHECK(ad->lpVtbl->GetProperty(ad, 1 /* DriverVersion */, sizeof dxv, &dxv) == S_OK && dxv == kmt_ver && dxv >= kWantVer,
                          "DXCore DriverVersion=%#llx matches D3DKMT=%#llx", (unsigned long long)dxv, (unsigned long long)kmt_ver);
                    ad->lpVtbl->Release(ad);
                } else {
                    CHECK(0, "DXCore GetAdapter(0) failed");
                }
                list->lpVtbl->Release(list);
            } else {
                CHECK(0, "DXCore CreateAdapterList failed");
            }
            fac->lpVtbl->Release(fac);
        }
    }

    /* WMI Win32_VideoController.DriverVersion & DriverDate */
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc, "WMI ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (svc) {
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT DriverVersion, DriverDate FROM Win32_VideoController");
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            SysFreeString(lang); SysFreeString(q);
            CHECK(hr == S_OK && en, "WMI ExecQuery hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *obj = NULL;
                ULONG ret = 0;
                hr = IEnumWbemClassObject_Next(en, 5000, 1, &obj, &ret);
                CHECK(hr == S_OK && ret == 1 && obj, "WMI VideoController row");
                if (obj) {
                    VARIANT v;
                    VariantInit(&v);
                    CHECK(IWbemClassObject_Get(obj, L"DriverVersion", 0, &v, NULL, NULL) == S_OK &&
                          V_VT(&v) == VT_BSTR && V_BSTR(&v) && !wcscmp(V_BSTR(&v), reg_ver),
                          "WMI DriverVersion='%ls' matches registry '%ls'",
                          (V_VT(&v) == VT_BSTR && V_BSTR(&v)) ? V_BSTR(&v) : L"<none>", reg_ver);
                    VariantClear(&v);
                    WCHAR y_pfx[16];
                    swprintf(y_pfx, 16, L"%04u", want_year);
                    CHECK(IWbemClassObject_Get(obj, L"DriverDate", 0, &v, NULL, NULL) == S_OK &&
                          V_VT(&v) == VT_BSTR && V_BSTR(&v) && !wcsncmp(V_BSTR(&v), y_pfx, 4),
                          "WMI DriverDate='%ls' starts with '%ls'",
                          (V_VT(&v) == VT_BSTR && V_BSTR(&v)) ? V_BSTR(&v) : L"<none>", y_pfx);
                    VariantClear(&v);
                    IWbemClassObject_Release(obj);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
        IWbemLocator_Release(loc);
    }
}

/* ------------------------------------------------------------------ 3. AION2-SPATIAL-192K-1 */

DEFINE_GUID(kIID_ISpatialAudioClient2, 0xcaabe452, 0xa66a, 0x4bee, 0xa9, 0x3e, 0xe3, 0x20, 0x46, 0x3f, 0x6a, 0x53);

typedef struct ISpatialAudioClient2_Vtbl_m {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStaticObjectPosition)(void *, AudioObjectType, float *, float *, float *);
    HRESULT (WINAPI *GetNativeStaticObjectTypeMask)(void *, AudioObjectType *);
    HRESULT (WINAPI *GetMaxDynamicObjectCount)(void *, UINT32 *);
    HRESULT (WINAPI *GetSupportedAudioObjectFormatEnumerator)(void *, IAudioFormatEnumerator **);
    HRESULT (WINAPI *GetMaxFrameCount)(void *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (WINAPI *IsAudioObjectFormatSupported)(void *, const WAVEFORMATEX *);
    HRESULT (WINAPI *IsSpatialAudioStreamAvailable)(void *, REFIID, const PROPVARIANT *);
    HRESULT (WINAPI *ActivateSpatialAudioStream)(void *, const PROPVARIANT *, REFIID, void **);
    HRESULT (WINAPI *IsOffloadCapable)(void *, AUDIO_STREAM_CATEGORY, BOOL *);
    HRESULT (WINAPI *GetMaxFrameCountForCategory)(void *, AUDIO_STREAM_CATEGORY, BOOL, const WAVEFORMATEX *, UINT32 *);
} ISpatialAudioClient2_Vtbl_m;
typedef struct ISpatialAudioClient2_m { ISpatialAudioClient2_Vtbl_m *lpVtbl; } ISpatialAudioClient2_m;

typedef int64_t (WINAPI *pfn_TitaniaAudioTest)(int);

static void check_spatial_at_endpoint_rate(IMMDeviceEnumerator *en, unsigned expected_ep_rate)
{
    IMMDevice *dev = NULL;
    HRESULT hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev, "[%u Hz] GetDefaultAudioEndpoint hr=0x%08lx", expected_ep_rate, (unsigned long)hr);
    if (!dev) return;

    /* Confirm endpoint mix format is indeed at expected_ep_rate (96 kHz / 192 kHz) */
    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    CHECK(hr == S_OK && ac, "[%u Hz] Activate IAudioClient", expected_ep_rate);
    if (ac) {
        WAVEFORMATEX *mix = NULL;
        hr = IAudioClient_GetMixFormat(ac, &mix);
        CHECK(hr == S_OK && mix && mix->nSamplesPerSec == expected_ep_rate,
              "[%u Hz] endpoint GetMixFormat rate=%lu", expected_ep_rate, mix ? (unsigned long)mix->nSamplesPerSec : 0ul);
        if (mix) CoTaskMemFree(mix);
        IAudioClient_Release(ac);
    }

    /* SpatialAudioClient must operate at 48 kHz / 480 frames regardless of 96/192 kHz DAC */
    ISpatialAudioClient *sac = NULL;
    hr = IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
    CHECK(hr == S_OK && sac, "[%u Hz] Activate ISpatialAudioClient", expected_ep_rate);
    if (sac) {
        IAudioFormatEnumerator *afe = NULL;
        UINT32 fcnt = 0;
        WAVEFORMATEX *fmt = NULL;
        CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe) == S_OK && afe,
              "[%u Hz] GetSupportedAudioObjectFormatEnumerator", expected_ep_rate);
        if (afe) {
            CHECK(IAudioFormatEnumerator_GetCount(afe, &fcnt) == S_OK && fcnt == 1,
                  "[%u Hz] FormatCount=%u", expected_ep_rate, fcnt);
            CHECK(IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK && fmt &&
                  fmt->wFormatTag == WAVE_FORMAT_IEEE_FLOAT && fmt->nChannels == 1 &&
                  fmt->wBitsPerSample == 32 && fmt->nSamplesPerSec == 48000,
                  "[%u Hz] Spatial Format[0] rate=%lu (want 48000)", expected_ep_rate, fmt ? (unsigned long)fmt->nSamplesPerSec : 0ul);
        }

        if (fmt) {
            CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, fmt) == S_OK,
                  "[%u Hz] IsSupported(48k) -> S_OK", expected_ep_rate);
            WAVEFORMATEX ep_fmt = *fmt;
            ep_fmt.nSamplesPerSec = expected_ep_rate;
            ep_fmt.nAvgBytesPerSec = expected_ep_rate * 4;
            CHECK(ISpatialAudioClient_IsAudioObjectFormatSupported(sac, &ep_fmt) == AUDCLNT_E_UNSUPPORTED_FORMAT,
                  "[%u Hz] IsSupported(%uk) -> AUDCLNT_E_UNSUPPORTED_FORMAT", expected_ep_rate, expected_ep_rate / 1000);

            UINT32 max_frames = 0;
            CHECK(ISpatialAudioClient_GetMaxFrameCount(sac, fmt, &max_frames) == S_OK && max_frames == 480,
                  "[%u Hz] GetMaxFrameCount=%u (want 480)", expected_ep_rate, max_frames);

            ISpatialAudioClient2_m *sac2 = NULL;
            if (ISpatialAudioClient_QueryInterface(sac, &kIID_ISpatialAudioClient2, (void **)&sac2) == S_OK && sac2) {
                UINT32 fc2 = 0;
                CHECK(sac2->lpVtbl->GetMaxFrameCountForCategory(sac2, AudioCategory_GameEffects, FALSE, fmt, &fc2) == S_OK && fc2 == 480,
                      "[%u Hz] GetMaxFrameCountForCategory=%u (want 480)", expected_ep_rate, fc2);
                sac2->lpVtbl->Release(sac2);
            }

            /* ActivateSpatialAudioStream must open 48 kHz / 480 frames cleanly via AUTOCONVERTPCM */
            HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
            SpatialAudioObjectRenderStreamActivationParams ap;
            memset(&ap, 0, sizeof ap);
            ap.ObjectFormat = fmt;
            ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
            ap.MinDynamicObjectCount = 0;
            ap.MaxDynamicObjectCount = 2;
            ap.Category = AudioCategory_GameEffects;
            ap.EventHandle = ev;

            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_BLOB;
            pv.blob.cbSize = sizeof ap;
            pv.blob.pBlobData = (BYTE *)&ap;

            ISpatialAudioObjectRenderStream *sas = NULL;
            hr = ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&sas);
            CHECK(hr == S_OK && sas != NULL, "[%u Hz] ActivateSpatialAudioStream hr=0x%08lx", expected_ep_rate, (unsigned long)hr);
            if (sas) {
                ISpatialAudioObject *dyn = NULL;
                CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(sas, AudioObjectType_Dynamic, &dyn) == S_OK && dyn,
                      "[%u Hz] ActivateSpatialAudioObject Dynamic", expected_ep_rate);
                CHECK(ISpatialAudioObjectRenderStream_Start(sas) == S_OK, "[%u Hz] Spatial Start", expected_ep_rate);
                CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "[%u Hz] Spatial event signaled", expected_ep_rate);
                UINT32 avail_dyn = 0, frames = 0;
                CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(sas, &avail_dyn, &frames) == S_OK && frames == 480,
                      "[%u Hz] BeginUpdatingAudioObjects frames=%u (want 480)", expected_ep_rate, frames);
                if (dyn && frames == 480) {
                    BYTE *buf = NULL;
                    UINT32 blen = 0;
                    CHECK(ISpatialAudioObject_GetBuffer(dyn, &buf, &blen) == S_OK && buf && blen == 480 * sizeof(float),
                          "[%u Hz] GetBuffer len=%u (want %u)", expected_ep_rate, blen, (unsigned)(480 * sizeof(float)));
                    if (buf && blen == 480 * sizeof(float)) memset(buf, 0, blen);
                }
                CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(sas) == S_OK, "[%u Hz] EndUpdating", expected_ep_rate);
                CHECK(ISpatialAudioObjectRenderStream_Stop(sas) == S_OK, "[%u Hz] Spatial Stop", expected_ep_rate);
                if (dyn) ISpatialAudioObject_Release(dyn);
                ISpatialAudioObjectRenderStream_Release(sas);
            }
            CloseHandle(ev);
        }
        if (afe) IAudioFormatEnumerator_Release(afe);
        ISpatialAudioClient_Release(sac);
    }
    IMMDevice_Release(dev);
}

static void test_spatial_high_rate(void)
{
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    CHECK(hmm != NULL, "LoadLibraryA(mmdevapi.dll)");
    pfn_TitaniaAudioTest pHook = hmm ? (pfn_TitaniaAudioTest)GetProcAddress(hmm, "TitaniaAudioTest") : NULL;
    CHECK(pHook != NULL, "GetProcAddress(TitaniaAudioTest)");
    if (!pHook) return;

    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    CHECK(pHook(5) == 0, "TitaniaAudioTest(5) hotplug sink");
    CHECK(pHook(8) == 0, "TitaniaAudioTest(8) 96 kHz sink");
    check_spatial_at_endpoint_rate(en, 96000);

    CHECK(pHook(27) == 0, "TitaniaAudioTest(27) 192 kHz sink");
    if (pHook(27) == 0)
        check_spatial_at_endpoint_rate(en, 192000);

    pHook(7);
    IMMDeviceEnumerator_Release(en);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_wndproc_image();
    test_amd_driver_version();
    test_spatial_high_rate();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_AION2_LIVE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_AION2_LIVE_1440 OK\n");
    return 0;
}
