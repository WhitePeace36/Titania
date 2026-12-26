/*
 * sweep119_oracle.c - suite "q1440imp": Windows 11 implicit cross-library behaviors (frame and rows: q1440.h).
 *
 *   imp_env          the machine
 *   mta_holds        implicit COM MTA holds on STA creation (19 APIs + RoGetActivationFactory implicit-MTA check)
 *   cb_apts          implicit apartment states on callback threads (SHCreateThread, TP, MF, WinMM, DispatcherQueue)
 *   com_sidefx       implicit COM/OLE/GDI+/MF cross-library side effects (MF WSA, CoInitSec, OleClip, Gdiplus, MFSession, MTA cookies)
 *   core_loader      implicit Core/Loader/Sync/Socket behaviors (socket IOCP/TP, ActCtx, LastError, DLL window classes)
 *   ui_gdi           implicit Windowing/UI/GDI behaviors (IsGUIThread, PostThreadMessage, EnableWindow, Caret, DialogBox, WM_PRINT)
 *   shell_net_crypto implicit Shell/Net/Crypto behaviors (KnownFolder, ShellExecuteEx App Paths, WinHTTP/WinINet decomp, CryptSetProviderEx)
 */
#define COBJMACROS
#include "q1440.h"
#include <objbase.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <wininet.h>
#include <mmsystem.h>
#include <ws2tcpip.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "uuid.lib")
#endif

/* ==== Shared GUIDs (defined locally so MSVC and MinGW compile identically without optional SDK libs) ==== */
static const GUID G_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_WIC2 = { 0x317d06e8, 0x5f24, 0x433d, { 0xbd, 0xf7, 0x79, 0xce, 0x68, 0xd8, 0xab, 0xc2 } };
static const GUID G_CLSID_MMDevEnum = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID G_IID_IMMDevEnum = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID G_IID_IAudioClient = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
static const GUID G_CLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_CLSID_FilterGraphNT = { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_CLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID G_CLSID_BITS = { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } };
static const GUID G_CLSID_NetListMgr = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID G_IID_NetListMgrEvents = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID G_IID_IConnectionPointContainer = { 0xb196b284, 0xbab4, 0x101a, { 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07 } };
static const GUID G_IID_IEnumFORMATETC = { 0x00000103, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID G_CLSID_SpVoice = { 0x96749377, 0x3391, 0x11d2, { 0x9e, 0xe3, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96 } };
static const GUID G_IID_IDirectInput8W = { 0xbf798031, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 } };
static const GUID G_IID_IDXGIFactory1 = { 0x770aae78, 0xf26f, 0x4dba, { 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87 } };
static const GUID G_IID_IMFAsyncCallback = { 0xa27003cf, 0x2354, 0x4f2a, { 0x8d, 0x6a, 0xab, 0x7c, 0xff, 0x15, 0x43, 0x7e } };
static const GUID G_KF_System = { 0x1ac14e77, 0x02e7, 0x4e5d, { 0xb7, 0x44, 0x2e, 0xb1, 0xae, 0x51, 0x98, 0xb7 } };
static const GUID G_KF_Desktop = { 0xb4bfcc3a, 0xdb2c, 0x424c, { 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41 } };
static const GUID G_KF_SavedGames = { 0x4c5c32ff, 0xbb9d, 0x43b0, { 0xb5, 0xb4, 0x2d, 0x72, 0xe5, 0x4e, 0xaa, 0xa4 } };
static const GUID G_KF_Playlists = { 0xde92c1c7, 0x837f, 0x4f69, { 0xa3, 0xbb, 0x86, 0xe6, 0x31, 0x20, 0x4a, 0x23 } };
static const GUID G_KF_GameTasks = { 0x054fae61, 0x4dd8, 0x4787, { 0x80, 0xb6, 0x09, 0x02, 0x20, 0xc4, 0xb7, 0x00 } };

static int guid_eq(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(GUID)) == 0; }

/* ==== Dynamic COM MTA/Apartment helpers ==== */
typedef HRESULT (WINAPI *pfn_CoGetAptType)(int *, int *);
typedef HRESULT (WINAPI *pfn_CoIncMTA)(void **);
typedef HRESULT (WINAPI *pfn_CoDecMTA)(void *);

static pfn_CoGetAptType get_cogetapttype(void)
{
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    pfn_CoGetAptType f = m ? (pfn_CoGetAptType)GET(m, "CoGetApartmentType") : NULL;
    if (!f) { m = LoadLibraryW(L"combase.dll"); f = m ? (pfn_CoGetAptType)GET(m, "CoGetApartmentType") : NULL; }
    return f;
}
static pfn_CoIncMTA get_coincmta(void)
{
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    pfn_CoIncMTA f = m ? (pfn_CoIncMTA)GET(m, "CoIncrementMTAUsage") : NULL;
    if (!f) { m = LoadLibraryW(L"combase.dll"); f = m ? (pfn_CoIncMTA)GET(m, "CoIncrementMTAUsage") : NULL; }
    return f;
}
static pfn_CoDecMTA get_codecmta(void)
{
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    pfn_CoDecMTA f = m ? (pfn_CoDecMTA)GET(m, "CoDecrementMTAUsage") : NULL;
    if (!f) { m = LoadLibraryW(L"combase.dll"); f = m ? (pfn_CoDecMTA)GET(m, "CoDecrementMTAUsage") : NULL; }
    return f;
}

typedef struct {
    HRESULT apt_hr;
    int apt_type;
    int apt_qual;
    HRESULT wic_hr;
} MtaSnap;

static void snap_current_thread(MtaSnap *s)
{
    pfn_CoGetAptType fn = get_cogetapttype();
    IUnknown *u = NULL;
    s->apt_hr = (HRESULT)0x80004001L;
    s->apt_type = -9;
    s->apt_qual = -9;
    if (fn) s->apt_hr = fn(&s->apt_type, &s->apt_qual);
    s->wic_hr = CoCreateInstance(&G_CLSID_WIC2, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u);
    if (u) IUnknown_Release(u);
}

static DWORD WINAPI snap_worker_proc(void *p)
{
    snap_current_thread((MtaSnap *)p);
    return 0;
}

static void probe_worker_mta(MtaSnap *s)
{
    HANDLE t = CreateThread(NULL, 0, snap_worker_proc, s, 0, NULL);
    if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
    else { memset(s, 0, sizeof *s); s->apt_hr = E_FAIL; s->wic_hr = E_FAIL; }
}

static const char *fmt_snap(char *buf, size_t sz, const MtaSnap *s)
{
    snprintf(buf, sz, "%08lX/%d/%d/%08lX", (unsigned long)s->apt_hr, s->apt_type, s->apt_qual, (unsigned long)s->wic_hr);
    return buf;
}

/* =========================================================================
 * GROUP 1: mta_holds — Implicit COM MTA Holds (each case in fresh process)
 * ========================================================================= */
typedef struct { void *const *vtbl; } ComRaw;
typedef ULONG (WINAPI *pfn_Rel)(void *);
static void raw_release(void *p)
{
    if (!p) return;
    ((pfn_Rel)((ComRaw *)p)->vtbl[2])(p);
}

/* Minimal INetworkListManagerEvents sink for Advise probe */
static HRESULT WINAPI nlm_qi(void *s, const GUID *riid, void **out)
{
    if (guid_eq(riid, &G_IUnknown) || guid_eq(riid, &G_IID_NetListMgrEvents)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nlm_addref(void *s) { (void)s; return 2; }
static ULONG WINAPI nlm_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI nlm_conn(void *s, DWORD c) { (void)s; (void)c; return S_OK; }
static void *const g_nlm_vtbl[4] = { (void *)nlm_qi, (void *)nlm_addref, (void *)nlm_rel, (void *)nlm_conn };

static void grp_mta_holds(int arg)
{
    char b1[48], b2[48], b3[48], b4[48];
    (void)arg;

    /* 1. XAudio2Create + CreateMasteringVoice */
    if (CASE("xaudio2_9")) {
        HMODULE m;
        void *xa = NULL, *mv = NULL;
        MtaSnap before, after_create, after_mv, after_rel;
        HRESULT hr_create = E_FAIL, hr_mv = E_NOTIMPL;
        PF(HRESULT, (WINAPI *fn))(void **, UINT32, UINT32);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"xaudio2_9.dll");
        fn = m ? (HRESULT (WINAPI *)(void **, UINT32, UINT32))GET(m, "XAudio2Create") : NULL;
        if (fn) {
            CALL(fn(&xa, 0, 1));
            hr_create = (HRESULT)g_ret;
        } else { g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND); hr_create = (HRESULT)g_ret; }
        probe_worker_mta(&after_create);
        if (xa) {
            typedef HRESULT (WINAPI *pfn_CMV)(void *, void **, UINT32, UINT32, UINT32, const WCHAR *, const void *, int);
            typedef void (WINAPI *pfn_DV)(void *);
            hr_mv = ((pfn_CMV)((ComRaw *)xa)->vtbl[7])(xa, &mv, 0, 0, 0, NULL, NULL, 6);
            probe_worker_mta(&after_mv);
            if (mv) ((pfn_DV)((ComRaw *)mv)->vtbl[18])(mv);
            raw_release(xa);
        } else {
            after_mv = after_create;
        }
        probe_worker_mta(&after_rel);
        g_ret = hr_create;
        ROWST("mv=%08lX before=%s create=%s mv_snap=%s after=%s",
              (unsigned long)hr_mv, fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &after_create),
              fmt_snap(b3, sizeof b3, &after_mv), fmt_snap(b4, sizeof b4, &after_rel));
        NEXT_PROCESS();
    }

    /* 2. DirectSoundCreate8 */
    if (CASE("dsound8")) {
        HMODULE m;
        void *ds = NULL;
        MtaSnap before, during, after;
        PF(HRESULT, (WINAPI *fn))(const GUID *, void **, void *);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"dsound.dll");
        fn = m ? (HRESULT (WINAPI *)(const GUID *, void **, void *))GET(m, "DirectSoundCreate8") : NULL;
        if (fn) CALL(fn(NULL, &ds, NULL));
        else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        raw_release(ds);
        probe_worker_mta(&after);
        ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 3. DirectSoundCaptureCreate8 */
    if (CASE("dsound_capture8")) {
        HMODULE m;
        void *dsc = NULL;
        MtaSnap before, during, after;
        PF(HRESULT, (WINAPI *fn))(const GUID *, void **, void *);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"dsound.dll");
        fn = m ? (HRESULT (WINAPI *)(const GUID *, void **, void *))GET(m, "DirectSoundCaptureCreate8") : NULL;
        if (fn) CALL(fn(NULL, &dsc, NULL));
        else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        raw_release(dsc);
        probe_worker_mta(&after);
        ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 4. CLSID_MMDeviceEnumerator + IAudioClient::Initialize */
    if (CASE("mmdev_audioclient")) {
        void *en = NULL, *dev = NULL, *ac = NULL;
        WAVEFORMATEX *wf = NULL;
        HRESULT hr_en, hr_ep = E_NOTIMPL, hr_act = E_NOTIMPL, hr_init = E_NOTIMPL;
        MtaSnap before, s_enum, s_init, after;
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        CALL(CoCreateInstance(&G_CLSID_MMDevEnum, NULL, CLSCTX_ALL, &G_IID_IMMDevEnum, &en));
        hr_en = (HRESULT)g_ret;
        probe_worker_mta(&s_enum);
        if (en) {
            typedef HRESULT (WINAPI *pfn_GetDef)(void *, int, int, void **);
            typedef HRESULT (WINAPI *pfn_Act)(void *, const GUID *, DWORD, void *, void **);
            typedef HRESULT (WINAPI *pfn_Mix)(void *, WAVEFORMATEX **);
            typedef HRESULT (WINAPI *pfn_Init)(void *, int, DWORD, LONGLONG, LONGLONG, const WAVEFORMATEX *, const GUID *);
            hr_ep = ((pfn_GetDef)((ComRaw *)en)->vtbl[4])(en, 0 /* eRender */, 0 /* eConsole */, &dev);
            if (SUCCEEDED(hr_ep) && dev) {
                hr_act = ((pfn_Act)((ComRaw *)dev)->vtbl[3])(dev, &G_IID_IAudioClient, CLSCTX_ALL, NULL, &ac);
                if (SUCCEEDED(hr_act) && ac) {
                    if (SUCCEEDED(((pfn_Mix)((ComRaw *)ac)->vtbl[8])(ac, &wf)) && wf) {
                        hr_init = ((pfn_Init)((ComRaw *)ac)->vtbl[3])(ac, 0 /* SHARED */, 0, 1000000LL, 0, wf, NULL);
                        CoTaskMemFree(wf);
                    }
                }
            }
        }
        probe_worker_mta(&s_init);
        raw_release(ac);
        raw_release(dev);
        raw_release(en);
        probe_worker_mta(&after);
        g_ret = hr_en;
        ROWST("ep=%08lX act=%08lX init=%08lX before=%s enum=%s init_snap=%s after=%s",
              (unsigned long)hr_ep, (unsigned long)hr_act, (unsigned long)hr_init,
              fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &s_enum),
              fmt_snap(b3, sizeof b3, &s_init), fmt_snap(b4, sizeof b4, &after));
        NEXT_PROCESS();
    }

    /* 5 & 6. MFStartup(FULL) & MFStartup(LITE) */
    {
        int lite;
        for (lite = 0; lite < 2; lite++) {
            if (CASE(lite ? "mf_startup_lite" : "mf_startup_full")) {
                HMODULE m;
                MtaSnap before, during, after;
                PF(HRESULT, (WINAPI *fn_up))(ULONG, DWORD);
                PF(HRESULT, (WINAPI *fn_dn))(void);
                CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
                probe_worker_mta(&before);
                m = LoadLibraryW(L"mfplat.dll");
                fn_up = m ? (HRESULT (WINAPI *)(ULONG, DWORD))GET(m, "MFStartup") : NULL;
                fn_dn = m ? (HRESULT (WINAPI *)(void))GET(m, "MFShutdown") : NULL;
                if (fn_up) CALL(fn_up(0x00020070u, lite ? 1u : 0u));
                else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
                probe_worker_mta(&during);
                if (SUCCEEDED((HRESULT)g_ret) && fn_dn) fn_dn();
                probe_worker_mta(&after);
                ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
                NEXT_PROCESS();
            }
        }
    }

    /* 7..14. Standard COM CoCreateInstance MTA-hold candidates */
    {
        static const struct { const char *name; const GUID *clsid; DWORD ctx; } cocls[] = {
            { "filter_graph", &G_CLSID_FilterGraph, CLSCTX_INPROC_SERVER },
            { "filter_graph_nothread", &G_CLSID_FilterGraphNT, CLSCTX_INPROC_SERVER },
            { "wbem_locator", &G_CLSID_WbemLocator, CLSCTX_INPROC_SERVER },
            { "bits_mgr", &G_CLSID_BITS, CLSCTX_LOCAL_SERVER },
            { "net_list_mgr", &G_CLSID_NetListMgr, CLSCTX_ALL },
            { "uiautomation", &G_CLSID_CUIAutomation, CLSCTX_INPROC_SERVER },
            { "sp_voice", &G_CLSID_SpVoice, CLSCTX_ALL },
        };
        int i;
        for (i = 0; i < (int)(sizeof cocls / sizeof *cocls); i++) {
            if (CASE("%s", cocls[i].name)) {
                IUnknown *u = NULL;
                MtaSnap before, during, after;
                CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
                probe_worker_mta(&before);
                CALL(CoCreateInstance(cocls[i].clsid, NULL, cocls[i].ctx, &G_IUnknown, (void **)&u));
                probe_worker_mta(&during);
                if (u) IUnknown_Release(u);
                probe_worker_mta(&after);
                ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
                NEXT_PROCESS();
            }
        }
    }

    /* 14b. INetworkListManager + IConnectionPoint::Advise (sink MTA check) */
    if (CASE("net_list_mgr_advise")) {
        ComRaw sink = { g_nlm_vtbl };
        IUnknown *u = NULL;
        void *cpc = NULL, *cp = NULL;
        DWORD cookie = 0;
        HRESULT hr_ci, hr_adv = E_NOTIMPL;
        MtaSnap before, during, after;
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        CALL(CoCreateInstance(&G_CLSID_NetListMgr, NULL, CLSCTX_ALL, &G_IUnknown, (void **)&u));
        hr_ci = (HRESULT)g_ret;
        if (SUCCEEDED(hr_ci) && u) {
            if (SUCCEEDED(IUnknown_QueryInterface(u, &G_IID_IConnectionPointContainer, &cpc)) && cpc) {
                typedef HRESULT (WINAPI *pfn_FCP)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *pfn_Adv)(void *, void *, DWORD *);
                typedef HRESULT (WINAPI *pfn_Unadv)(void *, DWORD);
                if (SUCCEEDED(((pfn_FCP)((ComRaw *)cpc)->vtbl[4])(cpc, &G_IID_NetListMgrEvents, &cp)) && cp) {
                    hr_adv = ((pfn_Adv)((ComRaw *)cp)->vtbl[5])(cp, &sink, &cookie);
                    probe_worker_mta(&during);
                    if (SUCCEEDED(hr_adv)) ((pfn_Unadv)((ComRaw *)cp)->vtbl[6])(cp, cookie);
                    raw_release(cp);
                } else probe_worker_mta(&during);
                raw_release(cpc);
            } else probe_worker_mta(&during);
            IUnknown_Release(u);
        } else probe_worker_mta(&during);
        probe_worker_mta(&after);
        g_ret = hr_ci;
        ROWST("adv=%08lX before=%s during=%s after=%s", (unsigned long)hr_adv,
              fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 15. RoInitialize(RO_INIT_MULTITHREADED) */
    if (CASE("ro_init_mta")) {
        HMODULE m = LoadLibraryW(L"combase.dll");
        PF(HRESULT, (WINAPI *fn_in))(int) = m ? (HRESULT (WINAPI *)(int))GET(m, "RoInitialize") : NULL;
        PF(void, (WINAPI *fn_un))(void) = m ? (void (WINAPI *)(void))GET(m, "RoUninitialize") : NULL;
        MtaSnap before, during, after;
        probe_worker_mta(&before);
        if (fn_in) CALL(fn_in(1 /* RO_INIT_MULTITHREADED */));
        else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        if (SUCCEEDED((HRESULT)g_ret) && fn_un) fn_un();
        probe_worker_mta(&after);
        ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 16. DirectInput8Create */
    if (CASE("dinput8")) {
        HMODULE m;
        void *di = NULL;
        MtaSnap before, during, after;
        PF(HRESULT, (WINAPI *fn))(HINSTANCE, DWORD, const GUID *, void **, void *);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"dinput8.dll");
        fn = m ? (HRESULT (WINAPI *)(HINSTANCE, DWORD, const GUID *, void **, void *))GET(m, "DirectInput8Create") : NULL;
        if (fn) CALL(fn(GetModuleHandleW(NULL), 0x0800u, &G_IID_IDirectInput8W, &di, NULL));
        else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        raw_release(di);
        probe_worker_mta(&after);
        ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 17. GdiplusStartup */
    if (CASE("gdiplus")) {
        typedef struct { UINT32 ver; void *dbg; BOOL suppress_bg; BOOL suppress_ext; } GdipIn;
        HMODULE m;
        ULONG_PTR tok = 0;
        GdipIn in = { 1, NULL, FALSE, FALSE };
        MtaSnap before, during, after;
        PF(int, (WINAPI *fn_up))(ULONG_PTR *, const GdipIn *, void *);
        PF(void, (WINAPI *fn_dn))(ULONG_PTR);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"gdiplus.dll");
        fn_up = m ? (int (WINAPI *)(ULONG_PTR *, const GdipIn *, void *))GET(m, "GdiplusStartup") : NULL;
        fn_dn = m ? (void (WINAPI *)(ULONG_PTR))GET(m, "GdiplusShutdown") : NULL;
        if (fn_up) CALL(fn_up(&tok, &in, NULL));
        else g_ret = -1;
        probe_worker_mta(&during);
        if (g_ret == 0 && fn_dn) fn_dn(tok);
        probe_worker_mta(&after);
        ROW("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 18. D3D11CreateDevice (try HW, fallback WARP) */
    if (CASE("d3d11")) {
        HMODULE m;
        void *dev = NULL, *ctx = NULL;
        UINT fl = 0;
        const char *drv = "none";
        MtaSnap before, during, after;
        PF(HRESULT, (WINAPI *fn))(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"d3d11.dll");
        fn = m ? (HRESULT (WINAPI *)(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **))GET(m, "D3D11CreateDevice") : NULL;
        if (fn) {
            CALL(fn(NULL, 1 /* HARDWARE */, NULL, 0, NULL, 0, 7 /* D3D11_SDK_VERSION */, &dev, &fl, &ctx));
            if (SUCCEEDED((HRESULT)g_ret)) drv = "hw";
            else {
                CALL(fn(NULL, 5 /* WARP */, NULL, 0, NULL, 0, 7, &dev, &fl, &ctx));
                if (SUCCEEDED((HRESULT)g_ret)) drv = "warp";
            }
        } else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        raw_release(ctx);
        raw_release(dev);
        probe_worker_mta(&after);
        ROWST("drv=%s before=%s during=%s after=%s", drv, fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 19. CreateDXGIFactory1 */
    if (CASE("dxgi_factory1")) {
        HMODULE m;
        void *fac = NULL;
        MtaSnap before, during, after;
        PF(HRESULT, (WINAPI *fn))(const GUID *, void **);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_worker_mta(&before);
        m = LoadLibraryW(L"dxgi.dll");
        fn = m ? (HRESULT (WINAPI *)(const GUID *, void **))GET(m, "CreateDXGIFactory1") : NULL;
        if (fn) CALL(fn(&G_IID_IDXGIFactory1, &fac));
        else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        probe_worker_mta(&during);
        raw_release(fac);
        probe_worker_mta(&after);
        ROWST("before=%s during=%s after=%s", fmt_snap(b1, sizeof b1, &before), fmt_snap(b2, sizeof b2, &during), fmt_snap(b3, sizeof b3, &after));
        NEXT_PROCESS();
    }

    /* 20. SIB-MTA-2: RoGetActivationFactory called on implicit-MTA thread must NOT extend MTA past CoDecrementMTAUsage */
    if (CASE("ro_implicit_mta_leak")) {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        pfn_CoIncMTA inc = get_coincmta();
        pfn_CoDecMTA dec = get_codecmta();
        PF(HRESULT, (WINAPI *mk_hs))(const WCHAR *, UINT32, void **) = cb ? (HRESULT (WINAPI *)(const WCHAR *, UINT32, void **))GET(cb, "WindowsCreateString") : NULL;
        PF(HRESULT, (WINAPI *del_hs))(void *) = cb ? (HRESULT (WINAPI *)(void *))GET(cb, "WindowsDeleteString") : NULL;
        PF(HRESULT, (WINAPI *ro_af))(void *, const GUID *, void **) = cb ? (HRESULT (WINAPI *)(void *, const GUID *, void **))GET(cb, "RoGetActivationFactory") : NULL;
        void *cookie = NULL, *hs = NULL, *af = NULL;
        HRESULT hr_inc = E_NOTIMPL, hr_af = E_NOTIMPL;
        MtaSnap during, after;
        if (inc && dec && mk_hs && del_hs && ro_af) {
            hr_inc = inc(&cookie);
            if (SUCCEEDED(hr_inc)) {
                /* Call RoGetActivationFactory directly on this uninitialized (implicit-MTA) thread! */
                if (SUCCEEDED(mk_hs(L"Windows.Foundation.Uri", 22, &hs))) {
                    hr_af = ro_af(hs, &G_IActivationFactory, &af);
                    raw_release(af);
                    del_hs(hs);
                }
                probe_worker_mta(&during);
                dec(cookie);
                probe_worker_mta(&after);
            } else { memset(&during, 0, sizeof during); memset(&after, 0, sizeof after); }
        } else { memset(&during, 0, sizeof during); memset(&after, 0, sizeof after); }
        g_ret = hr_af;
        ROWST("inc=%08lX during=%s after=%s", (unsigned long)hr_inc, fmt_snap(b1, sizeof b1, &during), fmt_snap(b2, sizeof b2, &after));
        NEXT_PROCESS();
    }
}

/* =========================================================================
 * GROUP 2: cb_apts — Callback Thread Implicit Apartment States
 * ========================================================================= */
typedef struct {
    HANDLE done;
    MtaSnap snap;
    HRESULT ole_get;
    HRESULT ole_set;
    BOOL is_gui;
} CbResult;

static DWORD WINAPI shct_proc(void *p)
{
    CbResult *r = (CbResult *)p;
    IDataObject *d = NULL;
    snap_current_thread(&r->snap);
    r->ole_get = OleGetClipboard(&d);
    if (d) IDataObject_Release(d);
    r->ole_set = OleSetClipboard(NULL);
    r->is_gui = IsGUIThread(FALSE);
    SetEvent(r->done);
    return 0;
}

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    CbResult *r = (CbResult *)ctx;
    (void)inst; (void)work;
    snap_current_thread(&r->snap);
    SetEvent(r->done);
}

/* Minimal C IMFAsyncCallback for MFPutWorkItem */
typedef struct {
    void *const *vtbl;
    HANDLE done;
    MtaSnap snap;
    BOOL is_gui;
    DWORD queue_id;
} MfCb;
static HRESULT WINAPI mfcb_qi(void *self, const GUID *riid, void **out)
{
    if (guid_eq(riid, &G_IUnknown) || guid_eq(riid, &G_IID_IMFAsyncCallback)) { *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfcb_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI mfcb_rel(void *self) { (void)self; return 1; }
static HRESULT WINAPI mfcb_getparams(void *self, DWORD *flags, DWORD *queue)
{
    MfCb *c = (MfCb *)self;
    *flags = 0;
    *queue = c->queue_id;
    return S_OK;
}
static HRESULT WINAPI mfcb_invoke(void *self, void *res)
{
    MfCb *c = (MfCb *)self;
    (void)res;
    snap_current_thread(&c->snap);
    c->is_gui = IsGUIThread(FALSE);
    SetEvent(c->done);
    return S_OK;
}
static void *const g_mfcb_vtbl[5] = { (void *)mfcb_qi, (void *)mfcb_addref, (void *)mfcb_rel, (void *)mfcb_getparams, (void *)mfcb_invoke };

static void CALLBACK mm_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    CbResult *r = (CbResult *)(ULONG_PTR)user;
    (void)id; (void)msg; (void)d1; (void)d2;
    snap_current_thread(&r->snap);
    SetEvent(r->done);
}

/* Minimal C IDispatcherQueueHandler for IDispatcherQueue::TryEnqueue */
typedef struct {
    void *const *vtbl;
    HANDLE done;
    MtaSnap snap;
    BOOL is_gui;
} DqCb;
static HRESULT WINAPI dqcb_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    return S_OK;
}
static ULONG WINAPI dqcb_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI dqcb_rel(void *self) { (void)self; return 1; }
static HRESULT WINAPI dqcb_invoke(void *self)
{
    DqCb *c = (DqCb *)self;
    snap_current_thread(&c->snap);
    c->is_gui = IsGUIThread(FALSE);
    SetEvent(c->done);
    return S_OK;
}
static void *const g_dqcb_vtbl[4] = { (void *)dqcb_qi, (void *)dqcb_addref, (void *)dqcb_rel, (void *)dqcb_invoke };

static void grp_cb_apts(int arg)
{
    char b1[48], b2[48];
    (void)arg;

    /* 1. SHCreateThread flags */
    {
        static const struct { const char *name; DWORD flags; } sh[] = {
            { "none", 0x0000 },
            { "coinit_sta", 0x0008 },
            { "coinit_mta", 0x1000 },
            { "oleinitialize", 0x0800 },
            { "freelibandexit", 0x0010 },
        };
        int i;
        for (i = 0; i < (int)(sizeof sh / sizeof *sh); i++) {
            if (CASE("shcreatethread.%s", sh[i].name)) {
                HMODULE m = LoadLibraryW(L"shlwapi.dll");
                PF(BOOL, (WINAPI *fn))(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE) =
                    m ? (BOOL (WINAPI *)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE))GET(m, "SHCreateThread") : NULL;
                CbResult r;
                DWORD w = WAIT_FAILED;
                memset(&r, 0, sizeof r);
                r.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (fn) {
                    CALL(fn(shct_proc, &r, sh[i].flags, NULL));
                    if (g_ret) w = WaitForSingleObject(r.done, 5000);
                } else g_ret = -1;
                CloseHandle(r.done);
                ROW("ran=%d snap=%s ole_get=%08lX ole_set=%08lX gui=%d",
                    w == WAIT_OBJECT_0, fmt_snap(b1, sizeof b1, &r.snap),
                    (unsigned long)r.ole_get, (unsigned long)r.ole_set, r.is_gui);
                NEXT_PROCESS();
            }
        }
    }

    /* 2. CreateThreadpoolWork without & with MTA alive */
    if (CASE("tp_work.no_mta")) {
        CbResult r;
        PTP_WORK wk;
        memset(&r, 0, sizeof r);
        r.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        wk = CreateThreadpoolWork(tp_work_cb, &r, NULL);
        CALL(wk != NULL);
        if (wk) {
            SubmitThreadpoolWork(wk);
            WaitForSingleObject(r.done, 5000);
            WaitForThreadpoolWorkCallbacks(wk, FALSE);
            CloseThreadpoolWork(wk);
        }
        CloseHandle(r.done);
        ROW("snap=%s", fmt_snap(b1, sizeof b1, &r.snap));
        NEXT_PROCESS();
    }
    if (CASE("tp_work.with_mta")) {
        pfn_CoIncMTA inc = get_coincmta();
        pfn_CoDecMTA dec = get_codecmta();
        void *cookie = NULL;
        CbResult r1, r2;
        PTP_WORK wk;
        memset(&r1, 0, sizeof r1); memset(&r2, 0, sizeof r2);
        r1.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        r2.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (inc && dec) {
            CALL(inc(&cookie));
            wk = CreateThreadpoolWork(tp_work_cb, &r1, NULL);
            if (wk) { SubmitThreadpoolWork(wk); WaitForSingleObject(r1.done, 5000); WaitForThreadpoolWorkCallbacks(wk, FALSE); CloseThreadpoolWork(wk); }
            dec(cookie);
            wk = CreateThreadpoolWork(tp_work_cb, &r2, NULL);
            if (wk) { SubmitThreadpoolWork(wk); WaitForSingleObject(r2.done, 5000); WaitForThreadpoolWorkCallbacks(wk, FALSE); CloseThreadpoolWork(wk); }
        } else g_ret = (LONGLONG)E_NOTIMPL;
        CloseHandle(r1.done); CloseHandle(r2.done);
        ROWST("during=%s after=%s", fmt_snap(b1, sizeof b1, &r1.snap), fmt_snap(b2, sizeof b2, &r2.snap));
        NEXT_PROCESS();
    }

    /* 3. MFPutWorkItem (STANDARD, MULTITHREADED, MF_WINDOW_WORKQUEUE) */
    {
        static const struct { const char *name; DWORD q; int alloc_win; } mfq[] = {
            { "standard", 0x0001u, 0 },
            { "multithreaded", 0x0005u, 0 },
            { "window_wq", 0u, 1 },
        };
        int i;
        for (i = 0; i < 3; i++) {
            if (CASE("mf_workitem.%s", mfq[i].name)) {
                HMODULE m = LoadLibraryW(L"mfplat.dll");
                PF(HRESULT, (WINAPI *fn_up))(ULONG, DWORD) = m ? (HRESULT (WINAPI *)(ULONG, DWORD))GET(m, "MFStartup") : NULL;
                PF(HRESULT, (WINAPI *fn_dn))(void) = m ? (HRESULT (WINAPI *)(void))GET(m, "MFShutdown") : NULL;
                PF(HRESULT, (WINAPI *fn_put))(DWORD, void *, void *) = m ? (HRESULT (WINAPI *)(DWORD, void *, void *))GET(m, "MFPutWorkItem") : NULL;
                PF(HRESULT, (WINAPI *fn_alloc))(int, DWORD *) = m ? (HRESULT (WINAPI *)(int, DWORD *))GET(m, "MFAllocateWorkQueueEx") : NULL;
                PF(HRESULT, (WINAPI *fn_unlock))(DWORD) = m ? (HRESULT (WINAPI *)(DWORD))GET(m, "MFUnlockWorkQueue") : NULL;
                MfCb cb;
                DWORD qid = mfq[i].q, w = WAIT_FAILED;
                HRESULT hr_up = E_NOTIMPL, hr_al = S_OK;
                memset(&cb, 0, sizeof cb);
                cb.vtbl = g_mfcb_vtbl;
                cb.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (fn_up && fn_put) {
                    hr_up = fn_up(0x00020070u, 0);
                    if (SUCCEEDED(hr_up)) {
                        if (mfq[i].alloc_win) hr_al = fn_alloc ? fn_alloc(1 /* MF_WINDOW_WORKQUEUE */, &qid) : E_NOTIMPL;
                        cb.queue_id = qid;
                        if (SUCCEEDED(hr_al)) {
                            CALL(fn_put(qid, &cb, NULL));
                            if (SUCCEEDED((HRESULT)g_ret)) w = WaitForSingleObject(cb.done, 5000);
                            if (mfq[i].alloc_win && fn_unlock) fn_unlock(qid);
                        } else g_ret = hr_al;
                        if (fn_dn) fn_dn();
                    } else g_ret = hr_up;
                } else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
                CloseHandle(cb.done);
                ROWST("up=%08lX alloc=%08lX ran=%d snap=%s gui=%d",
                      (unsigned long)hr_up, (unsigned long)hr_al, w == WAIT_OBJECT_0,
                      fmt_snap(b1, sizeof b1, &cb.snap), cb.is_gui);
                NEXT_PROCESS();
            }
        }
    }

    /* 4. timeSetEvent MM timer (without & with MTA) */
    {
        int with_mta;
        for (with_mta = 0; with_mta < 2; with_mta++) {
            if (CASE(with_mta ? "timesetevent.with_mta" : "timesetevent.no_mta")) {
                pfn_CoIncMTA inc = get_coincmta();
                pfn_CoDecMTA dec = get_codecmta();
                void *cookie = NULL;
                CbResult r;
                DWORD w = WAIT_FAILED;
                memset(&r, 0, sizeof r);
                r.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (with_mta && inc) inc(&cookie);
                CALL(timeSetEvent(10, 1, mm_timer_cb, (DWORD_PTR)(ULONG_PTR)&r, TIME_ONESHOT | TIME_CALLBACK_FUNCTION) != 0);
                if (g_ret) w = WaitForSingleObject(r.done, 5000);
                if (cookie && dec) dec(cookie);
                CloseHandle(r.done);
                ROW("ran=%d snap=%s", w == WAIT_OBJECT_0, fmt_snap(b1, sizeof b1, &r.snap));
                NEXT_PROCESS();
            }
        }
    }

    /* 5. CreateDispatcherQueueController (DQTYPE_THREAD_CURRENT & DQTYPE_THREAD_DEDICATED) */
    {
        typedef struct { DWORD dwSize; int threadType; int apartmentType; } DqOpts;
        static const struct { const char *name; int ttype; int atype; int init_sta; } dq[] = {
            { "current.none", 2, 0, 0 },
            { "current.asta", 2, 1, 0 },
            { "current.sta", 2, 2, 0 },
            { "current.sta_on_sta_thread", 2, 2, 1 },
            { "current.invalid3", 2, 3, 0 },
            { "dedicated.none", 1, 0, 0 },
            { "dedicated.asta", 1, 1, 0 },
            { "dedicated.sta", 1, 2, 0 },
        };
        int i;
        for (i = 0; i < (int)(sizeof dq / sizeof *dq); i++) {
            if (CASE("dispatcher_queue.%s", dq[i].name)) {
                HMODULE m = LoadLibraryW(L"coremessaging.dll");
                PF(HRESULT, (WINAPI *fn))(DqOpts, void **) = m ? (HRESULT (WINAPI *)(DqOpts, void **))GET(m, "CreateDispatcherQueueController") : NULL;
                DqOpts opt;
                void *ctrl = NULL, *q = NULL;
                DqCb cb;
                BYTE enq = 0;
                DWORD w = WAIT_FAILED;
                HRESULT hr_getq = E_NOTIMPL, hr_enq = E_NOTIMPL;
                memset(&cb, 0, sizeof cb);
                cb.vtbl = g_dqcb_vtbl;
                cb.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (dq[i].init_sta) CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
                opt.dwSize = sizeof opt;
                opt.threadType = dq[i].ttype;
                opt.apartmentType = dq[i].atype;
                if (fn) {
                    CALL(fn(opt, &ctrl));
                    if (SUCCEEDED((HRESULT)g_ret) && ctrl && dq[i].ttype == 1) {
                        typedef HRESULT (WINAPI *pfn_GetQ)(void *, void **);
                        typedef HRESULT (WINAPI *pfn_TryEnq)(void *, void *, BYTE *);
                        hr_getq = ((pfn_GetQ)((ComRaw *)ctrl)->vtbl[6])(ctrl, &q);
                        if (SUCCEEDED(hr_getq) && q) {
                            hr_enq = ((pfn_TryEnq)((ComRaw *)q)->vtbl[7])(q, &cb, &enq);
                            if (SUCCEEDED(hr_enq) && enq) w = WaitForSingleObject(cb.done, 5000);
                            raw_release(q);
                        }
                    }
                    raw_release(ctrl);
                } else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
                CloseHandle(cb.done);
                if (dq[i].ttype == 1)
                    ROWST("getq=%08lX enq=%08lX/%d ran=%d snap=%s gui=%d",
                          (unsigned long)hr_getq, (unsigned long)hr_enq, (int)enq,
                          w == WAIT_OBJECT_0, fmt_snap(b1, sizeof b1, &cb.snap), cb.is_gui);
                else
                    ROWST("ctrl=%d", ctrl != NULL);
                NEXT_PROCESS();
            }
        }
    }
}

/* =========================================================================
 * GROUP 3: com_sidefx — Implicit COM / OLE / GDI+ / MF Side Effects
 * ========================================================================= */
/* Minimal C IDataObject with refcount tracking for OleSetClipboard / OleUninitialize test */
typedef struct {
    void *const *vtbl;
    volatile LONG refs;
} ClipObj;
static HRESULT WINAPI co_qi(void *self, const GUID *riid, void **out)
{
    ClipObj *o = (ClipObj *)self;
    if (guid_eq(riid, &G_IUnknown) || guid_eq(riid, &G_IDataObject)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI co_addref(void *self) { return (ULONG)InterlockedIncrement(&((ClipObj *)self)->refs); }
static ULONG WINAPI co_rel(void *self) { return (ULONG)InterlockedDecrement(&((ClipObj *)self)->refs); }
static HRESULT WINAPI co_getdata(void *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI co_getdatahere(void *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI co_qgd(void *s, FORMATETC *f) { (void)s; (void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI co_canon(void *s, FORMATETC *a, FORMATETC *b) { (void)s; (void)a; if (b) b->ptd = NULL; return E_NOTIMPL; }
static HRESULT WINAPI co_setdata(void *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
/* Minimal empty IEnumFORMATETC so OleSetClipboard succeeds on both Win11 and Titania */
typedef struct { void *const *vtbl; } EmptyEnumFmt;
static HRESULT WINAPI ef_qi(void *self, const GUID *riid, void **out)
{
    if (guid_eq(riid, &G_IUnknown) || guid_eq(riid, &G_IID_IEnumFORMATETC)) { *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ef_addref(void *s) { (void)s; return 2; }
static ULONG WINAPI ef_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI ef_next(void *s, ULONG c, FORMATETC *rg, ULONG *f) { (void)s; (void)c; (void)rg; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI ef_skip(void *s, ULONG c) { (void)s; (void)c; return S_FALSE; }
static HRESULT WINAPI ef_reset(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ef_clone(void *s, void **o) { *o = s; return S_OK; }
static void *const g_ef_vtbl[7] = { (void *)ef_qi, (void *)ef_addref, (void *)ef_rel, (void *)ef_next, (void *)ef_skip, (void *)ef_reset, (void *)ef_clone };
static EmptyEnumFmt g_empty_ef = { g_ef_vtbl };

static HRESULT WINAPI co_enumfmt(void *s, DWORD d, void **o) { (void)s; (void)d; if (!o) return E_POINTER; *o = &g_empty_ef; return S_OK; }
static HRESULT WINAPI co_dadv(void *s, FORMATETC *f, DWORD a, void *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI co_dunadv(void *s, DWORD c) { (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI co_enumadv(void *s, void **o) { (void)s; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static void *const g_clip_vtbl[12] = {
    (void *)co_qi, (void *)co_addref, (void *)co_rel, (void *)co_getdata, (void *)co_getdatahere,
    (void *)co_qgd, (void *)co_canon, (void *)co_setdata, (void *)co_enumfmt,
    (void *)co_dadv, (void *)co_dunadv, (void *)co_enumadv
};

static int probe_socket_wsa(int *wsa_err)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s != INVALID_SOCKET) { closesocket(s); *wsa_err = 0; return 1; }
    *wsa_err = WSAGetLastError();
    return 0;
}

static void grp_com_sidefx(int arg)
{
    char b1[48], b2[48];
    (void)arg;

    /* 1. MFStartup(FULL) vs MFStartup(LITE) implicit WSAStartup */
    {
        int lite;
        for (lite = 0; lite < 2; lite++) {
            if (CASE(lite ? "mf_wsa.lite" : "mf_wsa.full")) {
                HMODULE m = LoadLibraryW(L"mfplat.dll");
                PF(HRESULT, (WINAPI *fn_up))(ULONG, DWORD) = m ? (HRESULT (WINAPI *)(ULONG, DWORD))GET(m, "MFStartup") : NULL;
                PF(HRESULT, (WINAPI *fn_dn))(void) = m ? (HRESULT (WINAPI *)(void))GET(m, "MFShutdown") : NULL;
                int s0, e0, s1, e1, s2, e2;
                s0 = probe_socket_wsa(&e0);
                if (fn_up) CALL(fn_up(0x00020070u, lite ? 1u : 0u));
                else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
                s1 = probe_socket_wsa(&e1);
                if (SUCCEEDED((HRESULT)g_ret) && fn_dn) fn_dn();
                s2 = probe_socket_wsa(&e2);
                ROWST("before=%d/%d during=%d/%d after=%d/%d", s0, e0, s1, e1, s2, e2);
                NEXT_PROCESS();
            }
        }
    }

    /* 2. CoInitializeSecurity: before COM, twice, after marshal, reset after STA exit, reset after MTA cookie exit */
    if (CASE("coinitsec.before_com")) {
        CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
        ROWST("-");
        NEXT_PROCESS();
    }
    if (CASE("coinitsec.explicit_twice")) {
        HRESULT hr1;
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hr1 = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
        CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
        CoUninitialize();
        ROWST("first=%08lX", (unsigned long)hr1);
        NEXT_PROCESS();
    }
    if (CASE("coinitsec.after_marshal")) {
        IStream *stm = NULL;
        HRESULT hr_stm, hr_m = E_NOTIMPL;
        LARGE_INTEGER z = { { 0, 0 } };
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hr_stm = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        if (SUCCEEDED(hr_stm) && stm) {
            hr_m = CoMarshalInterface(stm, &G_IUnknown, (IUnknown *)stm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        }
        CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
        if (stm) {
            if (SUCCEEDED(hr_m)) { IStream_Seek(stm, z, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(stm); }
            IStream_Release(stm);
        }
        CoUninitialize();
        ROWST("marshal=%08lX", (unsigned long)hr_m);
        NEXT_PROCESS();
    }
    if (CASE("coinitsec.reset_after_sta_exit")) {
        HRESULT hr1;
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hr1 = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
        CoUninitialize();
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
        CoUninitialize();
        ROWST("first=%08lX", (unsigned long)hr1);
        NEXT_PROCESS();
    }
    if (CASE("coinitsec.reset_after_mta_cookie")) {
        pfn_CoIncMTA inc = get_coincmta();
        pfn_CoDecMTA dec = get_codecmta();
        void *c1 = NULL, *c2 = NULL;
        HRESULT hr1 = E_NOTIMPL;
        if (inc && dec) {
            inc(&c1);
            hr1 = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
            dec(c1);
            inc(&c2);
            CALL(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
            dec(c2);
        } else g_ret = (LONGLONG)E_NOTIMPL;
        ROWST("first=%08lX", (unsigned long)hr1);
        NEXT_PROCESS();
    }

    /* 3. OleGetClipboard / OleSetClipboard apartment requirements & OleUninitialize with outer CoInitialize */
    {
        int mode;
        static const char *const mn[] = { "uninit", "mta", "sta_only" };
        for (mode = 0; mode < 3; mode++) {
            if (CASE("ole_clip.%s", mn[mode])) {
                IDataObject *d = NULL;
                HRESULT hr_set;
                if (mode == 1) CoInitializeEx(NULL, COINIT_MULTITHREADED);
                if (mode == 2) CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
                CALL(OleGetClipboard(&d));
                if (d) IDataObject_Release(d);
                hr_set = OleSetClipboard(NULL);
                if (mode) CoUninitialize();
                ROWST("set_null=%08lX", (unsigned long)hr_set);
                NEXT_PROCESS();
            }
        }
    }
    if (CASE("ole_clip.outer_coinit_uninit")) {
        ClipObj obj = { g_clip_vtbl, 1 };
        HRESULT hr_co, hr_ole, hr_set, hr_cur1, hr_cur2;
        LONG rc_set, rc_after_ole, rc_after_co;
        hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hr_ole = OleInitialize(NULL);
        CALL(OleSetClipboard((IDataObject *)&obj));
        hr_set = (HRESULT)g_ret;
        rc_set = obj.refs;
        hr_cur1 = OleIsCurrentClipboard((IDataObject *)&obj);
        OleUninitialize();
        rc_after_ole = obj.refs;
        hr_cur2 = OleIsCurrentClipboard((IDataObject *)&obj);
        CoUninitialize();
        rc_after_co = obj.refs;
        g_ret = hr_set;
        ROWST("co=%08lX ole=%08lX cur1=%08lX cur2=%08lX refs=%ld/%ld/%ld",
              (unsigned long)hr_co, (unsigned long)hr_ole, (unsigned long)hr_cur1, (unsigned long)hr_cur2,
              rc_set, rc_after_ole, rc_after_co);
        NEXT_PROCESS();
    }

    /* 4. GdiplusShutdown(0 / bogus / double) with active second caller */
    {
        typedef struct { UINT32 ver; void *dbg; BOOL suppress_bg; BOOL suppress_ext; } GdipIn;
        static const char *const gn[] = { "zero", "bogus", "double_with_second" };
        int k;
        for (k = 0; k < 3; k++) {
            if (CASE("gdip_shutdown.%s", gn[k])) {
                HMODULE m = LoadLibraryW(L"gdiplus.dll");
                PF(int, (WINAPI *fn_up))(ULONG_PTR *, const GdipIn *, void *) = m ? (int (WINAPI *)(ULONG_PTR *, const GdipIn *, void *))GET(m, "GdiplusStartup") : NULL;
                PF(void, (WINAPI *fn_dn))(ULONG_PTR) = m ? (void (WINAPI *)(ULONG_PTR))GET(m, "GdiplusShutdown") : NULL;
                PF(int, (WINAPI *fn_br))(DWORD, void **) = m ? (int (WINAPI *)(DWORD, void **))GET(m, "GdipCreateSolidFill") : NULL;
                PF(int, (WINAPI *fn_del))(void *) = m ? (int (WINAPI *)(void *))GET(m, "GdipDeleteBrush") : NULL;
                GdipIn in = { 1, NULL, FALSE, FALSE };
                ULONG_PTR t1 = 0, t2 = 0;
                void *br = NULL;
                int s1 = -1, s2 = -1, st_mid = -1, st_end = -1;
                if (fn_up && fn_dn && fn_br && fn_del) {
                    s1 = fn_up(&t1, &in, NULL);
                    if (k == 2) s2 = fn_up(&t2, &in, NULL);
                    if (k == 0) CALL((fn_dn(0), 0));
                    else if (k == 1) CALL((fn_dn((ULONG_PTR)0x12345678u), 0));
                    else { fn_dn(t1); CALL((fn_dn(t1), 0)); }
                    st_mid = fn_br(0xFF000000u, &br);
                    if (st_mid == 0 && br) { fn_del(br); br = NULL; }
                    if (k == 2) fn_dn(t2);
                    else fn_dn(t1);
                    st_end = fn_br(0xFF000000u, &br);
                    if (st_end == 0 && br) { fn_del(br); br = NULL; }
                } else g_ret = -1;
                ROW("up=%d/%d brush_mid=%d brush_after_all=%d", s1, s2, st_mid, st_end);
                NEXT_PROCESS();
            }
        }
    }

    /* 5. MFCreateMediaSession before vs after MFStartup */
    {
        int started;
        for (started = 0; started < 2; started++) {
            if (CASE(started ? "mf_session.after_startup" : "mf_session.before_startup")) {
                HMODULE mfp = LoadLibraryW(L"mfplat.dll");
                HMODULE mf = LoadLibraryW(L"mf.dll");
                PF(HRESULT, (WINAPI *fn_up))(ULONG, DWORD) = mfp ? (HRESULT (WINAPI *)(ULONG, DWORD))GET(mfp, "MFStartup") : NULL;
                PF(HRESULT, (WINAPI *fn_dn))(void) = mfp ? (HRESULT (WINAPI *)(void))GET(mfp, "MFShutdown") : NULL;
                PF(HRESULT, (WINAPI *fn_clk))(void **) = mf ? (HRESULT (WINAPI *)(void **))GET(mf, "MFCreatePresentationClock") : NULL;
                PF(HRESULT, (WINAPI *fn_ses))(void *, void **) = mf ? (HRESULT (WINAPI *)(void *, void **))GET(mf, "MFCreateMediaSession") : NULL;
                void *sess = NULL, *clk = NULL;
                HRESULT hr_clk = E_NOTIMPL;
                if (started && fn_up) fn_up(0x00020070u, 0);
                if (fn_ses) CALL(fn_ses(NULL, &sess));
                else g_ret = (LONGLONG)HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
                if (fn_clk) hr_clk = fn_clk(&clk);
                raw_release(clk);
                raw_release(sess);
                if (started && fn_dn) fn_dn();
                ROWST("clock=%08lX", (unsigned long)hr_clk);
                NEXT_PROCESS();
            }
        }
    }

    /* 6. CoDecrementMTAUsage invalid cookies (NULL, forged magic, double dec) */
    if (CASE("mta_cookie.null")) {
        pfn_CoDecMTA dec = get_codecmta();
        if (dec) CALL(dec(NULL));
        else g_ret = (LONGLONG)E_NOTIMPL;
        ROWST("-");
        NEXT_PROCESS();
    }
    if (CASE("mta_cookie.forged_magic")) {
        pfn_CoIncMTA inc = get_coincmta();
        pfn_CoDecMTA dec = get_codecmta();
        void *real = NULL;
        DWORD fake[4] = { 0x4d544143u, 0, 0, 0 };
        MtaSnap during, after;
        if (inc && dec) {
            inc(&real);
            CALL(dec((void *)fake));
            probe_worker_mta(&during);
            dec(real);
            probe_worker_mta(&after);
        } else { g_ret = (LONGLONG)E_NOTIMPL; memset(&during, 0, sizeof during); memset(&after, 0, sizeof after); }
        ROWST("during=%s after=%s", fmt_snap(b1, sizeof b1, &during), fmt_snap(b2, sizeof b2, &after));
        NEXT_PROCESS();
    }
    if (CASE("mta_cookie.double_dec")) {
        pfn_CoIncMTA inc = get_coincmta();
        pfn_CoDecMTA dec = get_codecmta();
        void *c1 = NULL, *c2 = NULL;
        MtaSnap mid, after;
        if (inc && dec) {
            inc(&c1); inc(&c2);
            dec(c1);
            CALL(dec(c1));
            probe_worker_mta(&mid);
            dec(c2);
            probe_worker_mta(&after);
        } else { g_ret = (LONGLONG)E_NOTIMPL; memset(&mid, 0, sizeof mid); memset(&after, 0, sizeof after); }
        ROWST("mid=%s after=%s", fmt_snap(b1, sizeof b1, &mid), fmt_snap(b2, sizeof b2, &after));
        NEXT_PROCESS();
    }
}

/* =========================================================================
 * GROUP 4: core_loader — Sockets/IOCP, ActCtx, SetLastError, DLL Classes
 * ========================================================================= */
static VOID CALLBACK dummy_tpio_cb(PTP_CALLBACK_INSTANCE i, void *c, void *o, ULONG r, ULONG_PTR n, PTP_IO io)
{
    (void)i; (void)c; (void)o; (void)r; (void)n; (void)io;
}

typedef struct { HANDLE expect; HANDLE done; volatile LONG match; } ActCtxJob;
static DWORD WINAPI actctx_thread_proc(void *p)
{
    ActCtxJob *j = (ActCtxJob *)p;
    HANDLE cur = NULL;
    if (GetCurrentActCtx(&cur)) {
        j->match = (cur == j->expect) ? 1 : 0;
        if (cur) ReleaseActCtx(cur);
    } else j->match = -1;
    if (j->done) SetEvent(j->done);
    return 0;
}
static VOID CALLBACK actctx_tp_cb(PTP_CALLBACK_INSTANCE i, void *p, PTP_WORK w)
{
    (void)i; (void)w;
    actctx_thread_proc(p);
}

static void grp_core_loader(int arg)
{
    (void)arg;

    /* 1. socket() vs WSASocket(..., 0) + CreateIoCompletionPort / CreateThreadpoolIo */
    {
        WSADATA wd;
        int k;
        static const char *const skn[] = { "socket_default", "wsasocket_sync", "wsasocket_overlapped", "so_opentype_sync" };
        WSAStartup(MAKEWORD(2, 2), &wd);
        for (k = 0; k < 4; k++) {
            if (CASE("sock_iocp.%s", skn[k])) {
                SOCKET s1, s2;
                HANDLE iocp;
                PTP_IO tpio;
                DWORD e_iocp, e_tp;
                int ot = 0x20 /* SO_SYNCHRONOUS_NONALERT */, ot0 = 0;
                if (k == 3) setsockopt(INVALID_SOCKET, SOL_SOCKET, 0x7008 /* SO_OPENTYPE */, (const char *)&ot, sizeof ot);
                if (k == 0 || k == 3) { s1 = socket(AF_INET, SOCK_STREAM, 0); s2 = socket(AF_INET, SOCK_STREAM, 0); }
                else if (k == 1) { s1 = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0); s2 = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0); }
                else { s1 = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); s2 = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED); }
                if (k == 3) setsockopt(INVALID_SOCKET, SOL_SOCKET, 0x7008, (const char *)&ot0, sizeof ot0);
                CALL((iocp = CreateIoCompletionPort((HANDLE)s1, NULL, 1, 0)) != NULL);
                e_iocp = g_err;
                if (iocp) CloseHandle(iocp);
                SetLastError(SEED);
                tpio = CreateThreadpoolIo((HANDLE)s2, dummy_tpio_cb, NULL, NULL);
                e_tp = GetLastError();
                if (tpio) CloseThreadpoolIo(tpio);
                closesocket(s1);
                closesocket(s2);
                g_err = e_iocp;
                ROW("iocp_ok=%d tpio_ok=%d tpio_err=%ld", iocp != NULL, tpio != NULL, e_tp == SEED ? -1L : (long)e_tp);
            }
        }
        WSACleanup();
    }

    /* 2. ActCtx inheritance across CreateThread, QueueUserWorkItem, CreateThreadpoolWork */
    {
        WCHAR mpath[MAX_PATH];
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"Sweep119.ActCtx\" version=\"1.0.0.0\"/>\r\n"
            "</assembly>\r\n";
        HANDLE f, ac = INVALID_HANDLE_VALUE;
        DWORD n;
        ACTCTXW act;
        path_in(mpath, L"sweep119.manifest");
        f = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, xml, (DWORD)(sizeof xml - 1), &n, NULL); CloseHandle(f); }
        memset(&act, 0, sizeof act);
        act.cbSize = sizeof act;
        act.lpSource = mpath;
        ac = CreateActCtxW(&act);

        if (CASE("actctx.inheritance")) {
            ULONG_PTR ck = 0;
            ActCtxJob j_ct = { ac, NULL, -2 }, j_qu = { ac, NULL, -2 }, j_tp1 = { ac, NULL, -2 }, j_tp2 = { ac, NULL, -2 }, j_tp3 = { ac, NULL, -2 };
            int act_ok = 0;
            if (ac != INVALID_HANDLE_VALUE && ActivateActCtx(ac, &ck)) {
                HANDLE t;
                PTP_WORK w1, w2, w3;
                act_ok = 1;
                t = CreateThread(NULL, 0, actctx_thread_proc, &j_ct, 0, NULL);
                if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }

                j_qu.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (QueueUserWorkItem(actctx_thread_proc, &j_qu, WT_EXECUTEDEFAULT)) WaitForSingleObject(j_qu.done, 5000);
                CloseHandle(j_qu.done);

                j_tp1.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                w1 = CreateThreadpoolWork(actctx_tp_cb, &j_tp1, NULL);
                if (w1) { SubmitThreadpoolWork(w1); WaitForSingleObject(j_tp1.done, 5000); WaitForThreadpoolWorkCallbacks(w1, FALSE); CloseThreadpoolWork(w1); }
                CloseHandle(j_tp1.done);

                /* Create while active, submit after deactivate */
                j_tp2.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                w2 = CreateThreadpoolWork(actctx_tp_cb, &j_tp2, NULL);
                DeactivateActCtx(0, ck);
                if (w2) { SubmitThreadpoolWork(w2); WaitForSingleObject(j_tp2.done, 5000); WaitForThreadpoolWorkCallbacks(w2, FALSE); CloseThreadpoolWork(w2); }
                CloseHandle(j_tp2.done);

                /* Create while inactive, submit after re-activate */
                j_tp3.done = CreateEventW(NULL, TRUE, FALSE, NULL);
                w3 = CreateThreadpoolWork(actctx_tp_cb, &j_tp3, NULL);
                if (ActivateActCtx(ac, &ck)) {
                    if (w3) { SubmitThreadpoolWork(w3); WaitForSingleObject(j_tp3.done, 5000); WaitForThreadpoolWorkCallbacks(w3, FALSE); CloseThreadpoolWork(w3); }
                    DeactivateActCtx(0, ck);
                } else if (w3) CloseThreadpoolWork(w3);
                CloseHandle(j_tp3.done);
            }
            if (ac != INVALID_HANDLE_VALUE) ReleaseActCtx(ac);
            g_ret = act_ok; g_err = SEED;
            ROW("ct=%ld quwi=%ld tp_both=%ld tp_create_only=%ld tp_submit_only=%ld",
                j_ct.match, j_qu.match, j_tp1.match, j_tp2.match, j_tp3.match);
        }
    }

    /* 3. SetLastError preserve/clear contracts */
    {
        DWORD idx = TlsAlloc();
        PF(void *, (WINAPI *tls2))(DWORD) = (void *(WINAPI *)(DWORD))GET(g_k32, "TlsGetValue2");
        if (!tls2) { HMODULE kb = GetModuleHandleW(L"kernelbase.dll"); if (kb) tls2 = (void *(WINAPI *)(DWORD))GET(kb, "TlsGetValue2"); }
        if (CASE("lasterr.tls_get_value_null")) { TlsSetValue(idx, NULL); PCALL(TlsGetValue(idx)); ROW("-"); }
        if (CASE("lasterr.tls_get_value_nonnull")) { TlsSetValue(idx, (void *)(ULONG_PTR)0x1234); PCALL(TlsGetValue(idx)); ROW("-"); }
        if (CASE("lasterr.tls_get_value2")) {
            if (tls2) { TlsSetValue(idx, (void *)(ULONG_PTR)0x1234); PCALL(tls2(idx)); ROW("-"); }
            else SKIPROW("no_TlsGetValue2");
        }
        TlsFree(idx);

        if (CASE("lasterr.heap_alloc_ok")) {
            void *p;
            CALL((p = HeapAlloc(GetProcessHeap(), 0, 16)) != NULL);
            if (p) HeapFree(GetProcessHeap(), 0, p);
            ROW("-");
        }
        if (CASE("lasterr.reg_open_key_ok")) {
            HKEY hk = NULL;
            CALL(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &hk));
            if (hk) RegCloseKey(hk);
            ROW("-");
        }
        if (CASE("lasterr.reg_open_key_missing")) {
            HKEY hk = NULL;
            CALL(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\NoSuchKey_Sweep119_XYZ", 0, KEY_READ, &hk));
            if (hk) RegCloseKey(hk);
            ROW("-");
        }
        if (CASE("lasterr.create_event_new_and_existing")) {
            HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, L"Local\\Sweep119_Ev_Check");
            DWORD er1 = GetLastError();
            HANDLE e2;
            CALL((e2 = CreateEventW(NULL, TRUE, FALSE, L"Local\\Sweep119_Ev_Check")) != NULL);
            if (e2) CloseHandle(e2);
            if (e1) CloseHandle(e1);
            ROW("first_ok=%d first_err=%lu", e1 != NULL, (unsigned long)er1);
        }
        if (CASE("lasterr.get_module_handle_ok")) { CALL(GetModuleHandleW(L"kernel32.dll") != NULL); ROW("-"); }
        if (CASE("lasterr.get_module_handle_missing")) { CALL(GetModuleHandleW(L"no_such_dll_sweep119.dll") != NULL); ROW("-"); }
    }

    /* 4. LoadLibrary implicit window class registration (each DLL in a fresh child!) */
    if (CASE("dll_class.riched20")) {
        WNDCLASSEXW wc;
        int b_w, b_a, a_w, a_a, u_w, u_a;
        HMODULE h;
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        b_w = GetClassInfoExW(NULL, L"RichEdit20W", &wc) != 0;
        b_a = GetClassInfoExW(NULL, L"RichEdit20A", &wc) != 0;
        CALL((h = LoadLibraryW(L"riched20.dll")) != NULL);
        a_w = GetClassInfoExW(NULL, L"RichEdit20W", &wc) != 0;
        a_a = GetClassInfoExW(NULL, L"RichEdit20A", &wc) != 0;
        if (h) FreeLibrary(h);
        u_w = GetClassInfoExW(NULL, L"RichEdit20W", &wc) != 0;
        u_a = GetClassInfoExW(NULL, L"RichEdit20A", &wc) != 0;
        ROW("before=%d/%d after=%d/%d unload=%d/%d", b_w, b_a, a_w, a_a, u_w, u_a);
        NEXT_PROCESS();
    }
    if (CASE("dll_class.msftedit")) {
        WNDCLASSEXW wc;
        int b_50, a_50, u_50;
        HMODULE h;
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        b_50 = GetClassInfoExW(NULL, L"RICHEDIT50W", &wc) != 0;
        CALL((h = LoadLibraryW(L"msftedit.dll")) != NULL);
        a_50 = GetClassInfoExW(NULL, L"RICHEDIT50W", &wc) != 0;
        if (h) FreeLibrary(h);
        u_50 = GetClassInfoExW(NULL, L"RICHEDIT50W", &wc) != 0;
        ROW("before=%d after=%d unload=%d", b_50, a_50, u_50);
        NEXT_PROCESS();
    }
    if (CASE("dll_class.comctl32")) {
        WNDCLASSEXW wc;
        int pre_mod, b_lv, b_tv, b_pr, b_dt, a_lv, a_tv, a_pr, a_dt, i_dt;
        HMODULE h;
        typedef struct { DWORD dwSize; DWORD dwICC; } IccEx;
        PF(BOOL, (WINAPI *fn_icc))(const IccEx *);
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        pre_mod = GetModuleHandleW(L"comctl32.dll") != NULL;
        b_lv = GetClassInfoExW(NULL, L"SysListView32", &wc) != 0;
        b_tv = GetClassInfoExW(NULL, L"SysTreeView32", &wc) != 0;
        b_pr = GetClassInfoExW(NULL, L"msctls_progress32", &wc) != 0;
        b_dt = GetClassInfoExW(NULL, L"SysDateTimePick32", &wc) != 0;
        CALL((h = LoadLibraryW(L"comctl32.dll")) != NULL);
        a_lv = GetClassInfoExW(NULL, L"SysListView32", &wc) != 0;
        a_tv = GetClassInfoExW(NULL, L"SysTreeView32", &wc) != 0;
        a_pr = GetClassInfoExW(NULL, L"msctls_progress32", &wc) != 0;
        a_dt = GetClassInfoExW(NULL, L"SysDateTimePick32", &wc) != 0;
        fn_icc = h ? (BOOL (WINAPI *)(const IccEx *))GET(h, "InitCommonControlsEx") : NULL;
        if (fn_icc) { IccEx icc = { sizeof icc, 0x00000100u /* ICC_DATE_CLASSES */ }; fn_icc(&icc); }
        i_dt = GetClassInfoExW(NULL, L"SysDateTimePick32", &wc) != 0;
        if (h) FreeLibrary(h);
        ROW("pre_mod=%d before=%d/%d/%d/%d after=%d/%d/%d/%d icc_dt=%d",
            pre_mod, b_lv, b_tv, b_pr, b_dt, a_lv, a_tv, a_pr, a_dt, i_dt);
        NEXT_PROCESS();
    }
}

/* =========================================================================
 * GROUP 5: ui_gdi — Windowing, UI, Caret, DialogBox, WM_PRINT
 * ========================================================================= */
typedef struct { int kind; BOOL before; BOOL after; } GuiJob;
static DWORD WINAPI gui_thread_proc(void *p)
{
    GuiJob *j = (GuiJob *)p;
    j->before = IsGUIThread(FALSE);
    if (j->kind == 0) { HDC dc = CreateCompatibleDC(NULL); if (dc) DeleteDC(dc); }
    else if (j->kind == 1) { HBRUSH br = CreateSolidBrush(0); if (br) DeleteObject(br); }
    else if (j->kind == 2) { MSG m; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); }
    else if (j->kind == 3) { IsGUIThread(TRUE); }
    j->after = IsGUIThread(FALSE);
    return 0;
}

typedef struct {
    HANDLE ev_ready1, ev_go1, ev_ready2, ev_go2;
    BOOL gui_after_failed_post;
    int got_msg;
} PtmJob;
static DWORD WINAPI ptm_thread_proc(void *p)
{
    PtmJob *j = (PtmJob *)p;
    MSG m;
    SetEvent(j->ev_ready1);
    WaitForSingleObject(j->ev_go1, 5000);
    j->gui_after_failed_post = IsGUIThread(FALSE);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(j->ev_ready2);
    WaitForSingleObject(j->ev_go2, 5000);
    if (PeekMessageW(&m, NULL, WM_APP + 1, WM_APP + 1, PM_REMOVE)) j->got_msg = 1;
    return 0;
}

static volatile LONG g_child_killfocus;
static LRESULT CALLBACK test_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_KILLFOCUS) InterlockedIncrement(&g_child_killfocus);
    if (m == WM_PRINTCLIENT) {
        RECT rc;
        HBRUSH br = CreateSolidBrush(RGB(0, 255, 0));
        GetClientRect(h, &rc);
        FillRect((HDC)w, &rc, br);
        DeleteObject(br);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

typedef struct {
    HWND owner;
    HWND child;
    int owner_en_init;
    int focus_is_child_init;
    int owner_en_destroy;
} DlgObs;
static INT_PTR CALLBACK test_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    static DlgObs *s_o;
    (void)w;
    if (m == WM_INITDIALOG) {
        s_o = (DlgObs *)l;
        s_o->owner_en_init = IsWindowEnabled(s_o->owner) != 0;
        s_o->focus_is_child_init = (GetFocus() == s_o->child);
        PostMessageW(h, WM_USER + 1, 0, 0);
        return TRUE;
    }
    if (m == WM_USER + 1) { EndDialog(h, 42); return TRUE; }
    if (m == WM_DESTROY && s_o) { s_o->owner_en_destroy = IsWindowEnabled(s_o->owner) != 0; }
    return FALSE;
}

static void grp_ui_gdi(int arg)
{
    WNDCLASSW wc;
    (void)arg;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Sweep119Wnd";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);

    /* 1. IsGUIThread(FALSE) before/after GDI vs USER */
    {
        static const char *const gn[] = { "gdi_compatdc", "gdi_brush", "user_peekmsg", "isgui_true" };
        int k;
        for (k = 0; k < 4; k++) {
            if (CASE("isguithread.%s", gn[k])) {
                GuiJob j = { k, -1, -1 };
                HANDLE t = CreateThread(NULL, 0, gui_thread_proc, &j, 0, NULL);
                if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
                g_ret = j.after; g_err = SEED;
                ROW("before=%d after=%d", j.before, j.after);
            }
        }
    }

    /* 2. PostThreadMessage to non-GUI thread */
    if (CASE("postthreadmsg.non_gui")) {
        PtmJob j;
        DWORD tid = 0;
        HANDLE t;
        BOOL ok2;
        memset(&j, 0, sizeof j);
        j.ev_ready1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_go1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_ready2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        j.ev_go2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        t = CreateThread(NULL, 0, ptm_thread_proc, &j, 0, &tid);
        WaitForSingleObject(j.ev_ready1, 5000);
        CALL(PostThreadMessageW(tid, WM_APP + 1, 0, 0));
        SetEvent(j.ev_go1);
        WaitForSingleObject(j.ev_ready2, 5000);
        ok2 = PostThreadMessageW(tid, WM_APP + 1, 0, 0);
        SetEvent(j.ev_go2);
        WaitForSingleObject(t, 5000);
        CloseHandle(t);
        CloseHandle(j.ev_ready1); CloseHandle(j.ev_go1); CloseHandle(j.ev_ready2); CloseHandle(j.ev_go2);
        ROW("gui_after_fail=%d post2_ok=%d got_msg=%d", j.gui_after_failed_post, ok2 != 0, j.got_msg);
    }

    /* 3. EnableWindow(FALSE) with focused child window */
    if (CASE("enablewindow.focused_child")) {
        HWND parent = CreateWindowExW(0, L"Sweep119Wnd", L"P", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
        HWND child = CreateWindowExW(0, L"Sweep119Wnd", L"C", WS_CHILD | WS_VISIBLE, 10, 10, 80, 40, parent, NULL, wc.hInstance, NULL);
        int f_before, f_after_dis, kf_dis, en_child_dis, f_after_en, en_child_en;
        SetForegroundWindow(parent);
        SetFocus(child);
        f_before = (GetFocus() == child);
        g_child_killfocus = 0;
        CALL(EnableWindow(parent, FALSE));
        f_after_dis = (GetFocus() == NULL);
        kf_dis = (int)g_child_killfocus;
        en_child_dis = IsWindowEnabled(child) != 0;
        EnableWindow(parent, TRUE);
        f_after_en = (GetFocus() == child);
        en_child_en = IsWindowEnabled(child) != 0;
        DestroyWindow(parent);
        ROW("focus_before=%d focus_null_after_dis=%d killfocus=%d child_en_dis=%d focus_restored=%d child_en_en=%d",
            f_before, f_after_dis, kf_dis, en_child_dis, f_after_en, en_child_en);
    }

    /* 4. BeginPaint/EndPaint caret hiding + DestroyWindow caret cleanup */
    if (CASE("caret.paint_and_destroy")) {
        HWND w = CreateWindowExW(0, L"Sweep119Wnd", L"Caret", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 180, 120, NULL, NULL, wc.hInstance, NULL);
        GUITHREADINFO g0, g1, g2, g3;
        PAINTSTRUCT ps;
        BOOL c_ok, s_ok;
        DWORD tid = GetCurrentThreadId();
        SetFocus(w);
        c_ok = CreateCaret(w, NULL, 2, 16);
        s_ok = ShowCaret(w);
        memset(&g0, 0, sizeof g0); g0.cbSize = sizeof g0; GetGUIThreadInfo(tid, &g0);
        InvalidateRect(w, NULL, FALSE);
        CALL(BeginPaint(w, &ps) != NULL);
        memset(&g1, 0, sizeof g1); g1.cbSize = sizeof g1; GetGUIThreadInfo(tid, &g1);
        EndPaint(w, &ps);
        memset(&g2, 0, sizeof g2); g2.cbSize = sizeof g2; GetGUIThreadInfo(tid, &g2);
        DestroyWindow(w);
        memset(&g3, 0, sizeof g3); g3.cbSize = sizeof g3; GetGUIThreadInfo(tid, &g3);
        ROW("create=%d show=%d hwnd=%d/%d/%d/%d blink=%d/%d/%d/%d",
            c_ok != 0, s_ok != 0,
            g0.hwndCaret == w, g1.hwndCaret == w, g2.hwndCaret == w, g3.hwndCaret != NULL,
            (g0.flags & GUI_CARETBLINKING) != 0, (g1.flags & GUI_CARETBLINKING) != 0,
            (g2.flags & GUI_CARETBLINKING) != 0, (g3.flags & GUI_CARETBLINKING) != 0);
    }

    /* 5. DialogBox owner enable/disable order */
    if (CASE("dialogbox.owner_order")) {
        struct { DLGTEMPLATE dt; WORD menu; WORD cls; WORD title; } tmpl;
        HWND owner = CreateWindowExW(0, L"Sweep119Wnd", L"Own", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 30, 30, 200, 150, NULL, NULL, wc.hInstance, NULL);
        HWND child = CreateWindowExW(0, L"Sweep119Wnd", L"Ch", WS_CHILD | WS_VISIBLE, 10, 10, 60, 30, owner, NULL, wc.hInstance, NULL);
        DlgObs obs = { owner, child, -1, -1, -1 };
        int en_after;
        memset(&tmpl, 0, sizeof tmpl);
        tmpl.dt.style = WS_POPUP | WS_CAPTION | WS_VISIBLE;
        tmpl.dt.x = 10; tmpl.dt.y = 10; tmpl.dt.cx = 80; tmpl.dt.cy = 40;
        SetFocus(child);
        CALL(DialogBoxIndirectParamW(wc.hInstance, &tmpl.dt, owner, test_dlg_proc, (LPARAM)&obs));
        en_after = IsWindowEnabled(owner) != 0;
        DestroyWindow(owner);
        ROW("en_init=%d child_focus_init=%d en_destroy=%d en_after=%d",
            obs.owner_en_init, obs.focus_is_child_init, obs.owner_en_destroy, en_after);
    }

    /* 6. DefWindowProc(WM_PRINT, PRF_NONCLIENT) */
    if (CASE("wm_print.prf_nonclient")) {
        HWND w = CreateWindowExW(0, L"Sweep119Wnd", L"Pr", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 160, 120, NULL, NULL, wc.hInstance, NULL);
        BITMAPINFO bi;
        DWORD *px = NULL;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm;
        int i, nc_changed = 0, cl_green_nc = 0, cl_green_both = 0, top_y_green = -1;
        POINT pt = { 0, 0 };
        RECT wr;
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = 160; bi.bmiHeader.biHeight = -120;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        SelectObject(dc, bm);
        for (i = 0; i < 160 * 120; i++) px[i] = 0x00123456u;
        CALL(SendMessageW(w, WM_PRINT, (WPARAM)dc, PRF_NONCLIENT));
        GdiFlush();
        for (i = 0; i < 160 * 120; i++) {
            DWORD c = px[i] & 0xFFFFFFu;
            if (c != 0x123456u) nc_changed++;
            if (c == 0x00FF00u) cl_green_nc++;
        }
        for (i = 0; i < 160 * 120; i++) px[i] = 0x00123456u;
        SendMessageW(w, WM_PRINT, (WPARAM)dc, PRF_NONCLIENT | PRF_CLIENT);
        GdiFlush();
        for (i = 0; i < 160 * 120; i++) {
            if ((px[i] & 0xFFFFFFu) == 0x00FF00u) {
                if (top_y_green < 0) top_y_green = i / 160;
                cl_green_both++;
            }
        }
        GetWindowRect(w, &wr);
        ClientToScreen(w, &pt);
        DeleteDC(dc); DeleteObject(bm); DestroyWindow(w);
        ROW("nc_drawn=%d green_nc_only=%d green_both=%d client_offset_y=%d top_green_y=%d",
            nc_changed > 0, cl_green_nc > 0, cl_green_both > 0, (int)(pt.y - wr.top), top_y_green);
    }
}

/* =========================================================================
 * GROUP 6: shell_net_crypto — KnownFolder, App Paths, WinHTTP/WinINet, Crypto
 * ========================================================================= */
/* Loopback HTTP server for WinHTTP/WinINet decompression probes */
static const BYTE g_gz_hello[34] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7,
    0x2d, 0x2e, 0x4f, 0x4d, 0x2d, 0x30, 0x34, 0xb4, 0x04, 0x00, 0x69, 0x20, 0x12, 0x8c, 0x0e, 0x00, 0x00, 0x00
};
static const BYTE g_df_hello[22] = {
    0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x2d, 0x2e, 0x4f, 0x4d, 0x2d, 0x30, 0x34, 0xb4,
    0x04, 0x00, 0x28, 0x9c, 0x05, 0x01
};
static SOCKET g_hsrv = INVALID_SOCKET;
static int g_hport;
static char g_last_ae[128];

static void find_ae_header(const char *req, char *out, size_t sz)
{
    const char *p = req;
    strcpy(out, "<none>");
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol == p) break;
        if (_strnicmp(p, "Accept-Encoding:", 16) == 0) {
            const char *v = p + 16;
            size_t len;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            len = (size_t)(eol - v);
            if (len >= sz) len = sz - 1;
            memcpy(out, v, len);
            out[len] = 0;
            return;
        }
        p = eol + 2;
    }
}

static DWORD WINAPI hsrv_conn(void *arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    char req[2048], hdr[256];
    int n = 0, r, is_df, hn;
    const BYTE *body;
    int blen;
    while (n < (int)sizeof req - 1 && (r = recv(s, req + n, (int)sizeof req - 1 - n, 0)) > 0) {
        n += r; req[n] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    req[n] = 0;
    find_ae_header(req, g_last_ae, sizeof g_last_ae);
    is_df = strstr(req, "GET /df") != NULL;
    body = is_df ? g_df_hello : g_gz_hello;
    blen = is_df ? (int)sizeof g_df_hello : (int)sizeof g_gz_hello;
    hn = snprintf(hdr, sizeof hdr,
                  "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                  is_df ? "deflate" : "gzip", blen);
    send(s, hdr, hn, 0);
    send(s, (const char *)body, blen, 0);
    shutdown(s, SD_SEND);
    recv(s, req, sizeof req, 0);
    closesocket(s);
    return 0;
}

static DWORD WINAPI hsrv_main(void *arg)
{
    SOCKET s;
    (void)arg;
    while ((s = accept(g_hsrv, NULL, NULL)) != INVALID_SOCKET)
        CloseHandle(CreateThread(NULL, 0, hsrv_conn, (void *)(ULONG_PTR)s, 0, NULL));
    return 0;
}

static void start_http_srv(void)
{
    WSADATA wd;
    struct sockaddr_in a;
    int len = sizeof a;
    WSAStartup(MAKEWORD(2, 2), &wd);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_hsrv = socket(AF_INET, SOCK_STREAM, 0);
    bind(g_hsrv, (struct sockaddr *)&a, sizeof a);
    listen(g_hsrv, 16);
    getsockname(g_hsrv, (struct sockaddr *)&a, &len);
    g_hport = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, hsrv_main, NULL, 0, NULL));
}

static void grp_shell_net_crypto(int arg)
{
    (void)arg;

    /* 1. SHGetKnownFolderPath (0 vs KF_FLAG_DONT_VERIFY vs KF_FLAG_CREATE) */
    {
        HMODULE sh = GetModuleHandleW(L"shell32.dll");
        PF(HRESULT, (WINAPI *fn_kf))(const GUID *, DWORD, HANDLE, WCHAR **) =
            sh ? (HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **))GET(sh, "SHGetKnownFolderPath") : NULL;
        static const struct { const char *name; const GUID *id; } kfs[] = {
            { "system", &G_KF_System },
            { "desktop", &G_KF_Desktop },
            { "saved_games", &G_KF_SavedGames },
            { "playlists", &G_KF_Playlists },
            { "game_tasks", &G_KF_GameTasks },
        };
        int i;
        for (i = 0; i < 5; i++) {
            if (CASE("knownfolder.%s", kfs[i].name)) {
                WCHAR *p_dv = NULL, *p0 = NULL, *p_cr = NULL;
                HRESULT hr_dv = E_NOTIMPL, hr_0 = E_NOTIMPL, hr_cr = E_NOTIMPL;
                int ex_before = -1, ex_after_0 = -1, ex_after_cr = -1;
                if (fn_kf) {
                    hr_dv = fn_kf(kfs[i].id, 0x4000u /* KF_FLAG_DONT_VERIFY */, NULL, &p_dv);
                    if (SUCCEEDED(hr_dv) && p_dv) ex_before = (GetFileAttributesW(p_dv) != INVALID_FILE_ATTRIBUTES);
                    CALL(fn_kf(kfs[i].id, 0, NULL, &p0));
                    hr_0 = (HRESULT)g_ret;
                    if (p_dv) ex_after_0 = (GetFileAttributesW(p_dv) != INVALID_FILE_ATTRIBUTES);
                    if (ex_before == 0 && p_dv) {
                        hr_cr = fn_kf(kfs[i].id, 0x8000u /* KF_FLAG_CREATE */, NULL, &p_cr);
                        ex_after_cr = (GetFileAttributesW(p_dv) != INVALID_FILE_ATTRIBUTES);
                        if (ex_after_cr == 1) RemoveDirectoryW(p_dv); /* keep run2 deterministic */
                    }
                    if (p_cr) CoTaskMemFree(p_cr);
                    if (p0) CoTaskMemFree(p0);
                    if (p_dv) CoTaskMemFree(p_dv);
                } else g_ret = (LONGLONG)E_NOTIMPL;
                g_ret = hr_0;
                ROWST("dv=%08lX ex_before=%d ex_after0=%d create=%08lX ex_after_cr=%d",
                      (unsigned long)hr_dv, ex_before, ex_after_0, (unsigned long)hr_cr, ex_after_cr);
            }
        }
    }

    /* 2. ShellExecuteEx App Paths lookup & Path env injection */
    {
        static const WCHAR *const ap_key = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\sweep119_ap_fake.exe";
        WCHAR ap_dir[MAX_PATH], ap_exe[MAX_PATH], ap_extra[MAX_PATH], ap_out[MAX_PATH], self_exe[MAX_PATH];
        HKEY hk = NULL;
        int with_ext;
        GetModuleFileNameW(NULL, self_exe, MAX_PATH);
        path_in(ap_dir, L"ap_bin");
        CreateDirectoryW(ap_dir, NULL);
        _snwprintf(ap_exe, MAX_PATH, L"%ls\\sweep119_ap_helper.exe", ap_dir);
        CopyFileW(self_exe, ap_exe, FALSE);
        path_in(ap_extra, L"ap_extra_dir_119");
        CreateDirectoryW(ap_extra, NULL);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, ap_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)ap_exe, (DWORD)((wcslen(ap_exe) + 1) * sizeof(WCHAR)));
            RegSetValueExW(hk, L"Path", 0, REG_SZ, (const BYTE *)ap_extra, (DWORD)((wcslen(ap_extra) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);
        }
        for (with_ext = 1; with_ext >= 0; with_ext--) {
            if (CASE(with_ext ? "shellexec.app_paths_with_ext" : "shellexec.app_paths_no_ext")) {
                SHELLEXECUTEINFOW sei;
                WCHAR params[MAX_PATH + 32];
                char buf[64] = "missing";
                HANDLE f;
                DWORD n = 0;
                path_in(ap_out, with_ext ? L"ap_out1.txt" : L"ap_out2.txt");
                DeleteFileW(ap_out);
                _snwprintf(params, sizeof params / sizeof *params, L"apcheck \"%ls\"", ap_out);
                memset(&sei, 0, sizeof sei);
                sei.cbSize = sizeof sei;
                sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                sei.lpFile = with_ext ? L"sweep119_ap_fake.exe" : L"sweep119_ap_fake";
                sei.lpParameters = params;
                sei.nShow = SW_HIDE;
                CALL(ShellExecuteExW(&sei));
                if (g_ret && sei.hProcess) {
                    WaitForSingleObject(sei.hProcess, 5000);
                    CloseHandle(sei.hProcess);
                }
                f = CreateFileW(ap_out, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (f != INVALID_HANDLE_VALUE) {
                    if (ReadFile(f, buf, sizeof buf - 1, &n, NULL)) buf[n] = 0;
                    CloseHandle(f);
                }
                ROW("child=%s", buf);
            }
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, ap_key);
    }

    /* 3. WINHTTP_OPTION_DECOMPRESSION & INTERNET_OPTION_HTTP_DECODING */
    start_http_srv();
    {
        HMODULE wh = LoadLibraryW(L"winhttp.dll");
        PF(void *, (WINAPI *wh_open))(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD) = wh ? (void *(WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD))GET(wh, "WinHttpOpen") : NULL;
        PF(void *, (WINAPI *wh_conn))(void *, const WCHAR *, WORD, DWORD) = wh ? (void *(WINAPI *)(void *, const WCHAR *, WORD, DWORD))GET(wh, "WinHttpConnect") : NULL;
        PF(void *, (WINAPI *wh_req))(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD) = wh ? (void *(WINAPI *)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD))GET(wh, "WinHttpOpenRequest") : NULL;
        PF(BOOL, (WINAPI *wh_set))(void *, DWORD, void *, DWORD) = wh ? (BOOL (WINAPI *)(void *, DWORD, void *, DWORD))GET(wh, "WinHttpSetOption") : NULL;
        PF(BOOL, (WINAPI *wh_send))(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR) = wh ? (BOOL (WINAPI *)(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR))GET(wh, "WinHttpSendRequest") : NULL;
        PF(BOOL, (WINAPI *wh_recv))(void *, void *) = wh ? (BOOL (WINAPI *)(void *, void *))GET(wh, "WinHttpReceiveResponse") : NULL;
        PF(BOOL, (WINAPI *wh_hdr))(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *) = wh ? (BOOL (WINAPI *)(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *))GET(wh, "WinHttpQueryHeaders") : NULL;
        PF(BOOL, (WINAPI *wh_read))(void *, void *, DWORD, DWORD *) = wh ? (BOOL (WINAPI *)(void *, void *, DWORD, DWORD *))GET(wh, "WinHttpReadData") : NULL;
        PF(BOOL, (WINAPI *wh_close))(void *) = wh ? (BOOL (WINAPI *)(void *))GET(wh, "WinHttpCloseHandle") : NULL;

        if (wh_open && wh_conn && wh_req && wh_set && wh_send && wh_recv && wh_hdr && wh_read && wh_close) {
            if (CASE("winhttp_decomp.invalid_flag")) {
                void *s = wh_open(L"s119", 1, NULL, NULL, 0);
                DWORD bad = 0x4u;
                CALL(wh_set(s, 118 /* WINHTTP_OPTION_DECOMPRESSION */, &bad, sizeof bad));
                wh_close(s);
                ROW("-");
            }
            {
                static const struct { const char *name; DWORD mask; const WCHAR *path; const WCHAR *extra_hdr; } wc[] = {
                    { "gzip_only", 1u, L"/gz", NULL },
                    { "deflate_only", 2u, L"/df", NULL },
                    { "both", 3u, L"/gz", NULL },
                    { "override_manual_ae", 1u, L"/gz", L"Accept-Encoding: br, identity\r\n" },
                };
                int i;
                for (i = 0; i < 4; i++) {
                    if (CASE("winhttp_decomp.%s", wc[i].name)) {
                        void *s = wh_open(L"s119", 1, NULL, NULL, 0);
                        void *c = wh_conn(s, L"127.0.0.1", (WORD)g_hport, 0);
                        void *r = wh_req(c, L"GET", wc[i].path, NULL, NULL, NULL, 0);
                        DWORD mask = wc[i].mask, sz_ce = 128, sz_cl = 128, nr = 0;
                        WCHAR ce[64] = L"", cl[64] = L"";
                        char body[64] = "";
                        BOOL ok_ce = FALSE, ok_cl = FALSE;
                        DWORD e_ce = 0, e_cl = 0;
                        g_last_ae[0] = 0;
                        wh_set(r, 118 /* WINHTTP_OPTION_DECOMPRESSION */, &mask, sizeof mask);
                        CALL(wh_send(r, wc[i].extra_hdr, wc[i].extra_hdr ? (DWORD)-1L : 0, NULL, 0, 0, 0) && wh_recv(r, NULL));
                        if (g_ret) {
                            SetLastError(0); ok_ce = wh_hdr(r, 29 /* CONTENT_ENCODING */, NULL, ce, &sz_ce, NULL); e_ce = GetLastError();
                            SetLastError(0); ok_cl = wh_hdr(r, 5 /* CONTENT_LENGTH */, NULL, cl, &sz_cl, NULL); e_cl = GetLastError();
                            wh_read(r, body, sizeof body - 1, &nr);
                            body[nr] = 0;
                        }
                        wh_close(r); wh_close(c); wh_close(s);
                        ROW("ae=%s decoded=%d ce=%d/%lu cl=%d/%lu",
                            g_last_ae, strcmp(body, "hello-sweep119") == 0,
                            ok_ce != 0, (unsigned long)(ok_ce ? 0 : e_ce),
                            ok_cl != 0, (unsigned long)(ok_cl ? 0 : e_cl));
                    }
                }
            }
        }

        /* WinINet INTERNET_OPTION_HTTP_DECODING (65) */
        {
            int manual;
            for (manual = 0; manual < 2; manual++) {
                if (CASE(manual ? "wininet_decoding.with_manual_ae" : "wininet_decoding.no_manual_ae")) {
                    HINTERNET is = InternetOpenW(L"s119", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
                    HINTERNET ic = InternetConnectW(is, L"127.0.0.1", (INTERNET_PORT)g_hport, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
                    HINTERNET ir = HttpOpenRequestW(ic, L"GET", L"/gz", NULL, NULL, NULL, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
                    BOOL one = TRUE;
                    WCHAR ce[64] = L"", cl[64] = L"", raw[512] = L"";
                    DWORD sz_ce = sizeof ce, sz_cl = sizeof cl, sz_raw = sizeof raw, nr = 0;
                    char body[64] = "";
                    BOOL ok_ce = FALSE, ok_cl = FALSE, raw_has_ce = FALSE;
                    DWORD e_ce = 0, e_cl = 0;
                    g_last_ae[0] = 0;
                    InternetSetOptionW(ir, 65 /* INTERNET_OPTION_HTTP_DECODING */, &one, sizeof one);
                    CALL(HttpSendRequestW(ir, manual ? L"Accept-Encoding: gzip\r\n" : NULL, manual ? (DWORD)-1L : 0, NULL, 0));
                    if (g_ret) {
                        SetLastError(0); ok_ce = HttpQueryInfoW(ir, HTTP_QUERY_CONTENT_ENCODING, ce, &sz_ce, NULL); e_ce = GetLastError();
                        SetLastError(0); ok_cl = HttpQueryInfoW(ir, HTTP_QUERY_CONTENT_LENGTH, cl, &sz_cl, NULL); e_cl = GetLastError();
                        if (HttpQueryInfoW(ir, HTTP_QUERY_RAW_HEADERS_CRLF, raw, &sz_raw, NULL))
                            raw_has_ce = (wcsstr(raw, L"Content-Encoding") != NULL || wcsstr(raw, L"content-encoding") != NULL);
                        InternetReadFile(ir, body, sizeof body - 1, &nr);
                        body[nr] = 0;
                    }
                    InternetCloseHandle(ir); InternetCloseHandle(ic); InternetCloseHandle(is);
                    ROW("ae=%s decoded=%d ce=%d/%lu cl=%d/%lu raw_ce=%d",
                        g_last_ae, strcmp(body, "hello-sweep119") == 0,
                        ok_ce != 0, (unsigned long)(ok_ce ? 0 : e_ce),
                        ok_cl != 0, (unsigned long)(ok_cl ? 0 : e_cl), raw_has_ce != 0);
                }
            }
        }
    }

    /* 4. CryptAcquireContext(NULL) vs CryptSetProviderEx */
    if (CASE("crypto.default_provider_override")) {
        WCHAR saved[256] = L"";
        DWORD saved_sz = sizeof saved;
        BOOL had_user = CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, saved, &saved_sz);
        char p_enh[128] = "-", p_base[128] = "-";
        HCRYPTPROV h = 0;
        DWORD n;
        BOOL s_enh, s_base, a_enh = FALSE, a_base = FALSE;

        s_enh = CryptSetProviderExW(L"Microsoft Enhanced Cryptographic Provider v1.0", PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);
        if (CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            a_enh = TRUE;
            n = sizeof p_enh;
            CryptGetProvParam(h, PP_NAME, (BYTE *)p_enh, &n, 0);
            CryptReleaseContext(h, 0);
        }

        s_base = CryptSetProviderExW(L"Microsoft Base Cryptographic Provider v1.0", PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);
        CALL(CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
        if (g_ret) {
            a_base = TRUE;
            n = sizeof p_base;
            CryptGetProvParam(h, PP_NAME, (BYTE *)p_base, &n, 0);
            CryptReleaseContext(h, 0);
        }

        /* Restore HKCU default so run2 starts clean */
        if (had_user) CryptSetProviderExW(saved, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);
        else CryptSetProviderExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT);

        ROW("set=%d/%d acq=%d/%d enh=%s base=%s",
            s_enh != 0, s_base != 0, a_enh != 0, a_base != 0, p_enh, p_base);
    }
}

static const Group groups[] = {
    { "imp_env", grp_env, 0, 0, 5000 },
    { "mta_holds", grp_mta_holds, 0, 0, 35000 },
    { "cb_apts", grp_cb_apts, 0, 0, 25000 },
    { "com_sidefx", grp_com_sidefx, 0, 0, 25000 },
    { "core_loader", grp_core_loader, 0, 0, 15000 },
    { "ui_gdi", grp_ui_gdi, 0, 0, 15000 },
    { "shell_net_crypto", grp_shell_net_crypto, 0, 0, 20000 },
};

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "apcheck")) {
        WCHAR path_env[32768];
        DWORD len = GetEnvironmentVariableW(L"PATH", path_env, (DWORD)(sizeof path_env / sizeof *path_env));
        int has = (len > 0 && wcsstr(path_env, L"ap_extra_dir_119") != NULL);
        char msg[32];
        HANDLE f;
        DWORD nw;
        int n = snprintf(msg, sizeof msg, "ok=1 path=%d", has);
        f = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, msg, (DWORD)n, &nw, NULL); CloseHandle(f); }
        return 0;
    }
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440imp");
}
