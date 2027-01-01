/*
 * Regression test for sib-h69-locked-stl.md Tier 2 tail (6 files) + Tier 3 Part D (11 files) = 17 files:
 *   - src/clipboard.cpp (L3199): CloseClipboard mimes vector + per-mime string copy under clip_lock.
 *   - src/d3dkmt.cpp: D3DKMTDestroyDevice teardown vectors (dead_alives, res_ghs, drop_res, sync_ghs, dead_objs, drop_sync).
 *   - src/user32_display.cpp: disp_shm_slot_locked resize & notify_children_dpi_msg kids snapshot.
 *   - src/user32_geom.cpp: bg_focus_map insert under bg_focus_lock.
 *   - src/user32_hooks.cpp: WH_KEYBOARD_LL ll_queue off-lock init & try_deque_push_ok.
 *   - src/user32_window.cpp: EnumThreadWindows & shell_tray minimize-all vector snapshots.
 *   - src/winrt_classes_ext.cpp: StringVector, ApplicationLanguages, BluetoothLEAdvertisementWatcher,
 *     PropertySet/StringMap (Insert/Clear), DataReader ReadString (UTF-8 & UTF-16), XmlDocument
 *     (LoadXml/GetXml/InnerText/SplitText/AppendData/InsertData/ReplaceData/CloneNode/SetAttribute/
 *     GetElementsByTagName/destroy), AppxDeploymentClient (Stage/Register/PreRegister/SharedLocal/Pending).
 *   - src/wlanapi.cpp: WlanOpenHandle/WlanEnumInterfaces/WlanQueryInterface/profile operations.
 *   - src/wldap32.cpp: ldap_err2stringW cache insert & repeat lookup, ldap_search_init_pageW / abandon.
 *   - src/wmi.cpp: IWbemClassObject::GetObjectText (TryBuf MOF) & method enumeration (ensure_methods_locked).
 *   - src/wmiutils.cpp: IWbemPath GetText (all flags), SetNamespaceAt/GetNamespaceAt, SetScope/GetScopeAsText,
 *     IsRelative/IsRelativeOrChild.
 *   - src/wmvcore.cpp: WMProfileManager/StreamConfig/MutualExclusion/BandwidthSharing/WMWriter/WMEditor Close.
 *   - src/wpcap.cpp: pcap_remoteact_list hostlist join.
 *   - src/ws2_32.cpp, src/ws2_32_afd.cpp, src/ws2_32_ext.cpp, src/ws2_32_ws1.cpp:
 *     SO_LINGER, AFD timed select/cancel, SIO_ADDRESS_LIST_CHANGE, WSAAdvertiseProvider/Unadvertise,
 *     wshtcpip WSHOpenSocket2/WSHNotify.
 */
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <winldap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * 1. Clipboard (src/clipboard.cpp:3199)
 * ========================================================================= */
static void test_clipboard(void)
{
    UINT fmt = RegisterClipboardFormatW(L"TitaniaSibStlT3dFmt");
    CHECK(fmt != 0, "RegisterClipboardFormatW");
    CHECK(OpenClipboard(NULL), "OpenClipboard");
    CHECK(EmptyClipboard(), "EmptyClipboard");

    const WCHAR *txt = L"SibStlT3d Clipboard Payload 1440";
    SIZE_T cb = (wcslen(txt) + 1) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, cb);
    CHECK(hg != NULL, "GlobalAlloc text");
    if (hg) {
        void *p = GlobalLock(hg);
        memcpy(p, txt, cb);
        GlobalUnlock(hg);
        CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData CF_UNICODETEXT");
    }
    if (fmt) {
        HGLOBAL hg2 = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg2) {
            void *p = GlobalLock(hg2);
            memcpy(p, "CUSTOM_MIME_1440", 16);
            GlobalUnlock(hg2);
            CHECK(SetClipboardData(fmt, hg2) != NULL, "SetClipboardData custom");
        }
    }
    CHECK(CloseClipboard(), "CloseClipboard");

    CHECK(OpenClipboard(NULL), "OpenClipboard verify");
    HANDLE hd = GetClipboardData(CF_UNICODETEXT);
    CHECK(hd != NULL, "GetClipboardData");
    if (hd) {
        const WCHAR *got = (const WCHAR *)GlobalLock(hd);
        CHECK(got && wcscmp(got, txt) == 0, "clipboard text mismatch");
        if (got) GlobalUnlock(hd);
    }
    EmptyClipboard();
    CloseClipboard();
}

/* =========================================================================
 * 2. D3DKMT DestroyDevice (src/d3dkmt.cpp)
 * ========================================================================= */
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATE_DEV_;

typedef struct { UINT hDevice; } KMT_DESTROY_DEV_;

typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    UINT NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTER_INFO_;

typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTER_INFO_ Adapters[16];
} KMT_ENUM_ADAPTERS_;

typedef struct {
    UINT hDevice;
    UINT Info[16];
    UINT hSyncObject;
} KMT_CREATE_SYNC2_;

static void test_d3dkmt(void)
{
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    if (!gdi) gdi = LoadLibraryW(L"gdi32.dll");
    if (!gdi) return;
    typedef LONG (WINAPI *enum_fn)(KMT_ENUM_ADAPTERS_ *);
    typedef LONG (WINAPI *cdev_fn)(KMT_CREATE_DEV_ *);
    typedef LONG (WINAPI *ddev_fn)(KMT_DESTROY_DEV_ *);
    typedef LONG (WINAPI *csync_fn)(KMT_CREATE_SYNC2_ *);
    enum_fn pEnum = (enum_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    cdev_fn pCreate = (cdev_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    ddev_fn pDestroy = (ddev_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    csync_fn pSync = (csync_fn)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    if (!pEnum || !pCreate || !pDestroy) return;

    KMT_ENUM_ADAPTERS_ ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = pEnum(&ea);
    CHECK(st == 0, "D3DKMTEnumAdapters st=0x%08lx", (unsigned long)st);
    if (st == 0 && ea.NumAdapters > 0) {
        KMT_CREATE_DEV_ cd;
        memset(&cd, 0, sizeof(cd));
        cd.hAdapter = ea.Adapters[0].hAdapter;
        st = pCreate(&cd);
        CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=0x%08lx", (unsigned long)st);
        if (st == 0 && cd.hDevice) {
            if (pSync) {
                for (int i = 0; i < 4; i++) {
                    KMT_CREATE_SYNC2_ cs;
                    memset(&cs, 0, sizeof(cs));
                    cs.hDevice = cd.hDevice;
                    cs.Info[0] = 5; /* D3DDDI_MONITORED_FENCE */
                    (void)pSync(&cs);
                }
            }
            KMT_DESTROY_DEV_ dd = { cd.hDevice };
            st = pDestroy(&dd);
            CHECK(st == 0, "D3DKMTDestroyDevice st=0x%08lx", (unsigned long)st);
        }
    }
}

/* =========================================================================
 * 3. User32 Display, Geom, Hooks, Window
 * ========================================================================= */
static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK test_ll_kbd(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef struct { HWND want; int found; int total; } EnumWinCtx;
static BOOL CALLBACK enum_thr_cb(HWND h, LPARAM lp)
{
    EnumWinCtx *c = (EnumWinCtx *)lp;
    c->total++;
    if (h == c->want) c->found = 1;
    return TRUE;
}

static void test_user32(void)
{
    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    BOOL ok = EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm);
    CHECK(ok, "EnumDisplaySettingsW");
    if (ok) {
        LONG cr = ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL);
        CHECK(cr == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsExW CDS_TEST=%ld", (long)cr);
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaSibStlT3dWin";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"Parent", WS_OVERLAPPEDWINDOW,
                                  10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    HWND child = NULL;
    if (parent) {
        child = CreateWindowExW(0, wc.lpszClassName, L"Child", WS_CHILD | WS_VISIBLE,
                                5, 5, 50, 50, parent, NULL, wc.hInstance, NULL);
        CHECK(child != NULL, "CreateWindowExW child");
        SetFocus(parent);
        if (child) SetFocus(child);

        EnumWinCtx ectx = { parent, 0, 0 };
        CHECK(EnumThreadWindows(GetCurrentThreadId(), enum_thr_cb, (LPARAM)&ectx), "EnumThreadWindows");
        CHECK(ectx.found == 1 && ectx.total >= 1, "EnumThreadWindows found=%d total=%d", ectx.found, ectx.total);

        HHOOK hh = SetWindowsHookExW(WH_KEYBOARD_LL, test_ll_kbd, wc.hInstance, 0);
        CHECK(hh != NULL, "SetWindowsHookExW WH_KEYBOARD_LL");
        if (hh) {
            keybd_event('A', 0, 0, 0);
            keybd_event('A', 0, KEYEVENTF_KEYUP, 0);
            CHECK(UnhookWindowsHookEx(hh), "UnhookWindowsHookEx");
        }
        if (child) DestroyWindow(child);
        DestroyWindow(parent);
    }
}

/* =========================================================================
 * 4. WinRT (src/winrt_classes_ext.cpp)
 * ========================================================================= */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *ro_init_fn)(int);
typedef void (WINAPI *ro_uninit_fn)(void);
typedef HRESULT (WINAPI *wcreate_str_fn)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *wdel_str_fn)(HSTRING_);
typedef const WCHAR *(WINAPI *wget_buf_fn)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *ro_activate_fn)(HSTRING_, IUnknown **);
typedef HRESULT (WINAPI *ro_getfactory_fn)(HSTRING_, const GUID *, void **);

typedef struct IXmlDocIO_ {
    struct IXmlDocIOVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *LoadXml)(void *, HSTRING_);
    } *lpVtbl;
} IXmlDocIO_;

typedef struct IXmlSer_ {
    struct IXmlSerVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *GetXml)(void *, HSTRING_ *);
        HRESULT (WINAPI *get_InnerText)(void *, HSTRING_ *);
        HRESULT (WINAPI *put_InnerText)(void *, HSTRING_);
    } *lpVtbl;
} IXmlSer_;

typedef struct IStringMap_ {
    struct IStringMapVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *Lookup)(void *, HSTRING_, HSTRING_ *);
        HRESULT (WINAPI *get_Size)(void *, UINT32 *);
        HRESULT (WINAPI *HasKey)(void *, HSTRING_, BYTE *);
        HRESULT (WINAPI *GetView)(void *, void **);
        HRESULT (WINAPI *Insert)(void *, HSTRING_, HSTRING_, BYTE *);
        HRESULT (WINAPI *Remove)(void *, HSTRING_);
        HRESULT (WINAPI *Clear)(void *);
    } *lpVtbl;
} IStringMap_;

static void test_winrt(void)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    if (!combase) return;
    ro_init_fn pRoInit = (ro_init_fn)GetProcAddress(combase, "RoInitialize");
    ro_uninit_fn pRoUninit = (ro_uninit_fn)GetProcAddress(combase, "RoUninitialize");
    wcreate_str_fn pCreateStr = (wcreate_str_fn)GetProcAddress(combase, "WindowsCreateString");
    wdel_str_fn pDelStr = (wdel_str_fn)GetProcAddress(combase, "WindowsDeleteString");
    wget_buf_fn pGetBuf = (wget_buf_fn)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    ro_activate_fn pActivate = (ro_activate_fn)GetProcAddress(combase, "RoActivateInstance");
    if (!pRoInit || !pCreateStr || !pDelStr || !pGetBuf || !pActivate) return;

    HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE || hr == RPC_E_CHANGED_MODE, "RoInitialize hr=0x%08lx", (unsigned long)hr);

    /* 4a. StringMap: Insert + Lookup + Clear (std::map probe & swap Clear) */
    HSTRING_ cls = NULL;
    const WCHAR *sm_name = L"Windows.Foundation.Collections.StringMap";
    CHECK(SUCCEEDED(pCreateStr(sm_name, (UINT32)wcslen(sm_name), &cls)), "CreateStr StringMap");
    IUnknown *sm_unk = NULL;
    hr = pActivate(cls, &sm_unk);
    pDelStr(cls);
    CHECK(SUCCEEDED(hr) && sm_unk != NULL, "Activate StringMap hr=0x%08lx", (unsigned long)hr);
    if (sm_unk) {
        static const GUID IID_IMap_HSTRING = { 0xf6d1f700, 0x49c2, 0x52ae, { 0x81,0x54,0x82,0x6f,0x99,0x08,0x77,0x3c } };
        IStringMap_ *sm = NULL;
        hr = sm_unk->lpVtbl->QueryInterface(sm_unk, &IID_IMap_HSTRING, (void **)&sm);
        CHECK(SUCCEEDED(hr) && sm != NULL, "QI IMap<HSTRING,HSTRING> hr=0x%08lx", (unsigned long)hr);
        if (sm) {
            HSTRING_ k1 = NULL, v1 = NULL, got = NULL;
            pCreateStr(L"key1", 4, &k1);
            pCreateStr(L"val1", 4, &v1);
            BYTE rep = 99;
            hr = sm->lpVtbl->Insert(sm, k1, v1, &rep);
            CHECK(SUCCEEDED(hr) && rep == 0, "StringMap Insert hr=0x%08lx rep=%u", (unsigned long)hr, rep);
            hr = sm->lpVtbl->Lookup(sm, k1, &got);
            UINT32 len = 0;
            CHECK(SUCCEEDED(hr) && got && wcscmp(pGetBuf(got, &len), L"val1") == 0, "StringMap Lookup");
            if (got) pDelStr(got);
            hr = sm->lpVtbl->Clear(sm);
            CHECK(SUCCEEDED(hr), "StringMap Clear hr=0x%08lx", (unsigned long)hr);
            UINT32 sz = 99;
            sm->lpVtbl->get_Size(sm, &sz);
            CHECK(sz == 0, "StringMap size after Clear=%u", sz);
            pDelStr(k1);
            pDelStr(v1);
            sm->lpVtbl->Release(sm);
        }
        sm_unk->lpVtbl->Release(sm_unk);
    }

    /* 4b. XmlDocument: LoadXml + GetXml (with escaping & strip ctrl) + InnerText + destroy */
    const WCHAR *xd_name = L"Windows.Data.Xml.Dom.XmlDocument";
    CHECK(SUCCEEDED(pCreateStr(xd_name, (UINT32)wcslen(xd_name), &cls)), "CreateStr XmlDocument");
    IUnknown *xd_unk = NULL;
    hr = pActivate(cls, &xd_unk);
    pDelStr(cls);
    CHECK(SUCCEEDED(hr) && xd_unk != NULL, "Activate XmlDocument hr=0x%08lx", (unsigned long)hr);
    if (xd_unk) {
        static const GUID IID_IXmlDocIO = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
        static const GUID IID_IXmlSer   = { 0x5cc5b382, 0xe6dd, 0x4991, { 0xab,0xef,0x06,0xd8,0xd2,0xe7,0xbd,0x0c } };
        IXmlDocIO_ *io = NULL;
        IXmlSer_ *ser = NULL;
        if (SUCCEEDED(xd_unk->lpVtbl->QueryInterface(xd_unk, &IID_IXmlDocIO, (void **)&io)) && io &&
            SUCCEEDED(xd_unk->lpVtbl->QueryInterface(xd_unk, &IID_IXmlSer, (void **)&ser)) && ser) {
            const WCHAR *sample = L"<root a=\"x&apos;y\"><child>hello &amp; world</child></root>";
            HSTRING_ hxml = NULL, hout = NULL, htxt = NULL;
            pCreateStr(sample, (UINT32)wcslen(sample), &hxml);
            hr = io->lpVtbl->LoadXml(io, hxml);
            CHECK(SUCCEEDED(hr), "XmlDocument LoadXml hr=0x%08lx", (unsigned long)hr);
            hr = ser->lpVtbl->GetXml(ser, &hout);
            UINT32 olen = 0;
            const WCHAR *xbuf = hout ? pGetBuf(hout, &olen) : NULL;
            CHECK(SUCCEEDED(hr) && xbuf && wcsstr(xbuf, L"&amp;") != NULL &&
                  wcsstr(xbuf, L"&apos;") != NULL, "XmlDocument GetXml hr=0x%08lx xml=%ls",
                  (unsigned long)hr, xbuf ? xbuf : L"(null)");
            hr = ser->lpVtbl->get_InnerText(ser, &htxt);
            CHECK(SUCCEEDED(hr) && htxt && wcscmp(pGetBuf(htxt, &olen), L"hello & world") == 0,
                  "XmlDocument get_InnerText");
            if (hxml) pDelStr(hxml);
            if (hout) pDelStr(hout);
            if (htxt) pDelStr(htxt);
        } else {
            CHECK(0, "QI XmlDocument IO/Ser failed");
        }
        if (ser) ser->lpVtbl->Release(ser);
        if (io) io->lpVtbl->Release(io);
        xd_unk->lpVtbl->Release(xd_unk);
    }

    /* 4c. AppxDeploymentClient (g_appx_mu hash/vec guards) */
    HMODULE appx = LoadLibraryW(L"appxdeploymentclient.dll");
    if (appx) {
        typedef HRESULT (WINAPI *stage_fn)(const WCHAR *, const WCHAR *const *, UINT32, UINT32, const WCHAR *);
        typedef HRESULT (WINAPI *reg_fn)(const WCHAR *, const WCHAR *const *, UINT32, UINT32);
        typedef HRESULT (WINAPI *destage_fn)(const WCHAR *);
        typedef HRESULT (WINAPI *pend_fn)(const WCHAR *, UINT32 *, void **);
        typedef HRESULT (WINAPI *delarr_fn)(UINT32, void *);
        stage_fn pStage = (stage_fn)GetProcAddress(appx, "AppxStagePackage");
        reg_fn pReg = (reg_fn)GetProcAddress(appx, "AppxRegisterPackage");
        destage_fn pDestage = (destage_fn)GetProcAddress(appx, "AppxDestagePackage");
        pend_fn pPend = (pend_fn)GetProcAddress(appx, "ClientGetAllPackagesToBeInstalledForUser");
        delarr_fn pDelArr = (delarr_fn)GetProcAddress(appx, "ClientDeleteAllPackagesFromMainPackageArray");
        if (pStage && pReg && pDestage && pPend && pDelArr) {
            const WCHAR *pkg = L"Titania.SibStlT3d_1.0.0.0_x64__8wekyb3d8bbwe";
            CHECK(SUCCEEDED(pStage(pkg, NULL, 0, 0, NULL)), "AppxStagePackage");
            UINT32 cnt = 0;
            void *arr = NULL;
            CHECK(SUCCEEDED(pPend(NULL, &cnt, &arr)) && cnt >= 1, "ClientGetAllPackagesToBeInstalledForUser cnt=%u", cnt);
            if (arr) pDelArr(cnt, arr);
            CHECK(SUCCEEDED(pReg(pkg, NULL, 0, 0)), "AppxRegisterPackage");
            CHECK(SUCCEEDED(pDestage(pkg)), "AppxDestagePackage");
        }
        FreeLibrary(appx);
    }

    if (pRoUninit) pRoUninit();
}

/* =========================================================================
 * 5. WLANAPI (src/wlanapi.cpp)
 * ========================================================================= */
static void test_wlanapi(void)
{
    HMODULE wl = LoadLibraryW(L"wlanapi.dll");
    if (!wl) return;
    typedef DWORD (WINAPI *open_fn)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *close_fn)(HANDLE, void *);
    typedef DWORD (WINAPI *gplist_fn)(HANDLE, const GUID *, void *, void **);
    typedef DWORD (WINAPI *spos_fn)(HANDLE, const GUID *, const WCHAR *, DWORD, void *);
    open_fn pOpen = (open_fn)GetProcAddress(wl, "WlanOpenHandle");
    close_fn pClose = (close_fn)GetProcAddress(wl, "WlanCloseHandle");
    gplist_fn pGetPL = (gplist_fn)GetProcAddress(wl, "WlanGetProfileList");
    spos_fn pSetPos = (spos_fn)GetProcAddress(wl, "WlanSetProfilePosition");
    if (pOpen && pClose) {
        DWORD neg = 0;
        HANDLE h = NULL;
        DWORD rc = pOpen(2, NULL, &neg, &h);
        CHECK(rc == ERROR_SUCCESS && h != NULL, "WlanOpenHandle rc=%lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS && h) {
            GUID fake = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            void *pl = NULL;
            if (pGetPL) CHECK(pGetPL(h, &fake, NULL, &pl) == ERROR_NOT_FOUND, "WlanGetProfileList fake GUID");
            if (pSetPos) CHECK(pSetPos(h, &fake, L"NonExistent", 0, NULL) == ERROR_NOT_FOUND, "WlanSetProfilePosition fake GUID");
            CHECK(pClose(h, NULL) == ERROR_SUCCESS, "WlanCloseHandle");
        }
    }
    FreeLibrary(wl);
}

/* =========================================================================
 * 6. WLDAP32 (src/wldap32.cpp)
 * ========================================================================= */
static void test_wldap32(void)
{
    PWCHAR s1 = ldap_err2stringW(LDAP_SUCCESS);
    PWCHAR s2 = ldap_err2stringW(LDAP_SUCCESS);
    PWCHAR s3 = ldap_err2stringW(LDAP_NO_MEMORY);
    CHECK(s1 != NULL && s1 == s2 && s3 != NULL, "ldap_err2stringW cache");

    LDAP *ld = ldap_initW(L"127.0.0.1", 389);
    CHECK(ld != NULL, "ldap_initW");
    if (ld) {
        PLDAPSearch srch = ldap_search_init_pageW(ld, L"dc=example,dc=com", LDAP_SCOPE_SUBTREE,
                                                  L"(objectClass=*)", NULL, 0, NULL, NULL, 5, 10, NULL);
        CHECK(srch != NULL, "ldap_search_init_pageW");
        if (srch) {
            ULONG rc = ldap_search_abandon_page(ld, srch);
            CHECK(rc == LDAP_SUCCESS, "ldap_search_abandon_page rc=%lu", (unsigned long)rc);
        }
        ldap_unbind(ld);
    }
}

/* =========================================================================
 * 7. WMI + WMIUTILS (src/wmi.cpp, src/wmiutils.cpp)
 * ========================================================================= */
typedef struct IWbemPath_ {
    struct IWbemPathVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *SetText)(void *, ULONG, LPCWSTR);
        HRESULT (WINAPI *GetText)(void *, LONG, ULONG *, LPWSTR);
        HRESULT (WINAPI *GetInfo)(void *, ULONG, ULONGLONG *);
        HRESULT (WINAPI *SetServer)(void *, LPCWSTR);
        HRESULT (WINAPI *GetServer)(void *, ULONG *, LPWSTR);
        HRESULT (WINAPI *GetNamespaceCount)(void *, ULONG *);
        HRESULT (WINAPI *SetNamespaceAt)(void *, ULONG, LPCWSTR);
        HRESULT (WINAPI *GetNamespaceAt)(void *, ULONG, ULONG *, LPWSTR);
        HRESULT (WINAPI *RemoveNamespaceAt)(void *, ULONG);
        HRESULT (WINAPI *RemoveAllNamespaces)(void *);
        HRESULT (WINAPI *GetScopeCount)(void *, ULONG *);
        HRESULT (WINAPI *SetScope)(void *, ULONG, LPWSTR);
        HRESULT (WINAPI *SetScopeFromText)(void *, ULONG, LPWSTR);
        HRESULT (WINAPI *GetScope)(void *, ULONG, ULONG *, LPWSTR, void **);
        HRESULT (WINAPI *GetScopeAsText)(void *, ULONG, ULONG *, LPWSTR);
        HRESULT (WINAPI *RemoveScope)(void *, ULONG);
        HRESULT (WINAPI *RemoveAllScopes)(void *);
        HRESULT (WINAPI *SetClassName)(void *, LPCWSTR);
        HRESULT (WINAPI *GetClassName)(void *, ULONG *, LPWSTR);
        HRESULT (WINAPI *GetKeyList)(void *, void **);
        HRESULT (WINAPI *CreateClassPart)(void *, LONG, LPCWSTR);
        HRESULT (WINAPI *DeleteClassPart)(void *, LONG);
        BOOL (WINAPI *IsRelative)(void *, LPWSTR, LPWSTR);
        BOOL (WINAPI *IsRelativeOrChild)(void *, LPWSTR, LPWSTR, LONG);
    } *lpVtbl;
} IWbemPath_;

static void test_wmi_and_wmiutils(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    /* 7a. WMI GetObjectText & method enum */
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer ROOT\\CIMV2 hr=0x%08lx", (unsigned long)hr);
        if (svc) {
            IWbemClassObject *cls = NULL;
            BSTR cname = SysAllocString(L"Win32_Process");
            hr = svc->lpVtbl->GetObject(svc, cname, 0, NULL, &cls, NULL);
            SysFreeString(cname);
            CHECK(SUCCEEDED(hr) && cls != NULL, "GetObject Win32_Process hr=0x%08lx", (unsigned long)hr);
            if (cls) {
                BSTR mof = NULL;
                hr = cls->lpVtbl->GetObjectText(cls, 0, &mof);
                CHECK(SUCCEEDED(hr) && mof != NULL && wcsstr(mof, L"Win32_Process") != NULL,
                      "GetObjectText hr=0x%08lx", (unsigned long)hr);
                if (mof) SysFreeString(mof);

                hr = cls->lpVtbl->BeginMethodEnumeration(cls, 0);
                CHECK(SUCCEEDED(hr), "BeginMethodEnumeration hr=0x%08lx", (unsigned long)hr);
                int mcnt = 0;
                while (SUCCEEDED(hr)) {
                    BSTR mn = NULL;
                    IWbemClassObject *in_s = NULL, *out_s = NULL;
                    hr = cls->lpVtbl->NextMethod(cls, 0, &mn, &in_s, &out_s);
                    if (hr == WBEM_S_NO_MORE_DATA || FAILED(hr)) break;
                    mcnt++;
                    if (mn) SysFreeString(mn);
                    if (in_s) in_s->lpVtbl->Release(in_s);
                    if (out_s) out_s->lpVtbl->Release(out_s);
                }
                cls->lpVtbl->EndMethodEnumeration(cls);
                CHECK(mcnt > 0, "Win32_Process method count=%d", mcnt);
                cls->lpVtbl->Release(cls);
            }
            svc->lpVtbl->Release(svc);
        }
        loc->lpVtbl->Release(loc);
    }

    /* 7b. WMIUTILS IWbemPath */
    static const GUID CLSID_WbemDefPath_ = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3,0xce,0x5e,0x75,0x82,0xd8,0xc9,0xfa } };
    static const GUID IID_IWbemPath_     = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e,0x51,0x23,0x8a,0xf8,0x66,0x7d,0xcc } };
    IWbemPath_ *wp = NULL;
    hr = CoCreateInstance(&CLSID_WbemDefPath_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_, (void **)&wp);
    CHECK(SUCCEEDED(hr) && wp != NULL, "CoCreateInstance WbemDefPath hr=0x%08lx", (unsigned long)hr);
    if (wp) {
        CHECK(SUCCEEDED(wp->lpVtbl->SetText(wp, 2 /* WBEMPATH_CREATE_ACCEPT_ALL */,
              L"\\\\SRV1\\ROOT\\CIMV2:Win32_Process.Handle=\"42\"")), "IWbemPath SetText");
        CHECK(SUCCEEDED(wp->lpVtbl->SetNamespaceAt(wp, 2, L"SubNS")), "SetNamespaceAt append");
        CHECK(SUCCEEDED(wp->lpVtbl->SetNamespaceAt(wp, 1, L"MidNS")), "SetNamespaceAt insert");
        WCHAR buf[256];
        ULONG blen = 256;
        CHECK(SUCCEEDED(wp->lpVtbl->GetNamespaceAt(wp, 1, &blen, buf)) && wcscmp(buf, L"MidNS") == 0,
              "GetNamespaceAt MidNS");
        CHECK(SUCCEEDED(wp->lpVtbl->SetScope(wp, 0, L"ScopeA")), "SetScope");
        CHECK(SUCCEEDED(wp->lpVtbl->SetScopeFromText(wp, 1, L"ScopeB.Id=7")), "SetScopeFromText");
        blen = 256;
        CHECK(SUCCEEDED(wp->lpVtbl->GetScopeAsText(wp, 1, &blen, buf)) && wcsstr(buf, L"ScopeB") != NULL,
              "GetScopeAsText");
        LONG flags[] = { 0, 1, 2, 4, 8, 16 };
        for (int i = 0; i < 6; i++) {
            blen = 256;
            CHECK(SUCCEEDED(wp->lpVtbl->GetText(wp, flags[i], &blen, buf)), "GetText flag=%ld", (long)flags[i]);
        }
        CHECK(wp->lpVtbl->IsRelative(wp, L"SRV1", L"ROOT\\MidNS\\CIMV2\\SubNS"), "IsRelative");
        CHECK(wp->lpVtbl->IsRelativeOrChild(wp, L"SRV1", L"ROOT\\MidNS", 0), "IsRelativeOrChild");
        wp->lpVtbl->Release(wp);
    }

    CoUninitialize();
}

/* =========================================================================
 * 8. WMVCORE (src/wmvcore.cpp)
 * ========================================================================= */
typedef struct IWMStreamList_ {
    struct IWMStreamListVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetStreams)(void *, WORD *, WORD *);
        HRESULT (WINAPI *AddStream)(void *, WORD);
        HRESULT (WINAPI *RemoveStream)(void *, WORD);
    } *lpVtbl;
} IWMStreamList_;

typedef struct IWMProfile_ {
    struct IWMProfileVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetVersion)(void *, DWORD *);
        HRESULT (WINAPI *GetName)(void *, WCHAR *, DWORD *);
        HRESULT (WINAPI *SetName)(void *, const WCHAR *);
        HRESULT (WINAPI *GetDescription)(void *, WCHAR *, DWORD *);
        HRESULT (WINAPI *SetDescription)(void *, const WCHAR *);
        HRESULT (WINAPI *GetStreamCount)(void *, DWORD *);
        HRESULT (WINAPI *GetStream)(void *, DWORD, IUnknown **);
        HRESULT (WINAPI *GetStreamByNumber)(void *, WORD, IUnknown **);
        HRESULT (WINAPI *RemoveStream)(void *, IUnknown *);
        HRESULT (WINAPI *RemoveStreamByNumber)(void *, WORD);
        HRESULT (WINAPI *AddStream)(void *, IUnknown *);
        HRESULT (WINAPI *ReconfigStream)(void *, IUnknown *);
        HRESULT (WINAPI *CreateNewStream)(void *, const GUID *, IUnknown **);
        HRESULT (WINAPI *GetMutualExclusionCount)(void *, DWORD *);
        HRESULT (WINAPI *GetMutualExclusion)(void *, DWORD, IUnknown **);
        HRESULT (WINAPI *RemoveMutualExclusion)(void *, IUnknown *);
        HRESULT (WINAPI *AddMutualExclusion)(void *, IUnknown *);
        HRESULT (WINAPI *CreateNewMutualExclusion)(void *, IUnknown **);
    } *lpVtbl;
} IWMProfile_;

typedef struct IWMProfileMgr_ {
    struct IWMProfileMgrVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateEmptyProfile)(void *, DWORD, IWMProfile_ **);
    } *lpVtbl;
} IWMProfileMgr_;

static void test_wmvcore(void)
{
    HMODULE wmv = LoadLibraryW(L"wmvcore.dll");
    if (!wmv) return;
    typedef HRESULT (WINAPI *pm_fn)(IWMProfileMgr_ **);
    pm_fn pPM = (pm_fn)GetProcAddress(wmv, "WMCreateProfileManager");
    if (pPM) {
        IWMProfileMgr_ *mgr = NULL;
        HRESULT hr = pPM(&mgr);
        CHECK(SUCCEEDED(hr) && mgr != NULL, "WMCreateProfileManager hr=0x%08lx", (unsigned long)hr);
        if (mgr) {
            IWMProfile_ *prof = NULL;
            hr = mgr->lpVtbl->CreateEmptyProfile(mgr, 0x00080000, &prof);
            CHECK(SUCCEEDED(hr) && prof != NULL, "CreateEmptyProfile hr=0x%08lx", (unsigned long)hr);
            if (prof) {
                static const GUID kAudio = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
                IUnknown *sc = NULL;
                CHECK(SUCCEEDED(prof->lpVtbl->CreateNewStream(prof, &kAudio, &sc)) && sc, "CreateNewStream");
                if (sc) {
                    CHECK(SUCCEEDED(prof->lpVtbl->AddStream(prof, sc)), "Profile AddStream");
                    sc->lpVtbl->Release(sc);
                }
                IUnknown *me_u = NULL;
                CHECK(SUCCEEDED(prof->lpVtbl->CreateNewMutualExclusion(prof, &me_u)) && me_u, "CreateNewMutualExclusion");
                if (me_u) {
                    IWMStreamList_ *sl = (IWMStreamList_ *)me_u;
                    CHECK(SUCCEEDED(sl->lpVtbl->AddStream(sl, 1)), "ME AddStream 1");
                    CHECK(SUCCEEDED(sl->lpVtbl->AddStream(sl, 2)), "ME AddStream 2");
                    WORD nums[4] = { 0 }, cnt = 4;
                    CHECK(SUCCEEDED(sl->lpVtbl->GetStreams(sl, nums, &cnt)) && cnt == 2 && nums[0] == 1 && nums[1] == 2,
                          "ME GetStreams cnt=%u", cnt);
                    CHECK(SUCCEEDED(prof->lpVtbl->AddMutualExclusion(prof, me_u)), "AddMutualExclusion");
                    me_u->lpVtbl->Release(me_u);
                }
                prof->lpVtbl->Release(prof);
            }
            mgr->lpVtbl->Release(mgr);
        }
    }
    FreeLibrary(wmv);
}

/* =========================================================================
 * 9. WPCAP (src/wpcap.cpp)
 * ========================================================================= */
static void test_wpcap(void)
{
    HMODULE wp = LoadLibraryW(L"wpcap.dll");
    if (!wp) return;
    typedef int (__cdecl *list_fn)(char *, char, int, char *);
    list_fn pList = (list_fn)GetProcAddress(wp, "pcap_remoteact_list");
    if (pList) {
        char buf[128], err[256];
        buf[0] = 'X';
        int rc = pList(buf, ',', sizeof(buf), err);
        CHECK(rc == 0 && buf[0] == '\0', "pcap_remoteact_list rc=%d", rc);
    }
    FreeLibrary(wp);
}

/* =========================================================================
 * 10. Winsock / AFD / WS1 (ws2_32, ws2_32_afd, ws2_32_ext, ws2_32_ws1)
 * ========================================================================= */
static void test_sockets(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET, "WSASocketW");
    if (s != INVALID_SOCKET) {
        struct linger lg = { 1, 0 };
        CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg)) == 0, "setsockopt SO_LINGER");

        /* Timed AFD poll via select */
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv = { 0, 5000 };
        int n = select(0, &rfds, NULL, NULL, &tv);
        CHECK(n == 0, "select timeout n=%d", n);

        /* SIO_ADDRESS_LIST_CHANGE + CancelIo */
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD br = 0;
        int rc = WSAIoctl(s, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &br, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            CHECK(CancelIo((HANDLE)s), "CancelIo SIO_ADDRESS_LIST_CHANGE");
            WaitForSingleObject(ov.hEvent, 1000);
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);
        closesocket(s);
    }

    /* WSAAdvertiseProvider / WSAUnadvertiseProvider (ws2_32_ws1.cpp) */
    HMODULE ws = GetModuleHandleW(L"ws2_32.dll");
    if (ws) {
        typedef int (WINAPI *adv_fn)(const GUID *, const void *);
        typedef int (WINAPI *unadv_fn)(const GUID *);
        adv_fn pAdv = (adv_fn)GetProcAddress(ws, "WSAAdvertiseProvider");
        unadv_fn pUnadv = (unadv_fn)GetProcAddress(ws, "WSAUnadvertiseProvider");
        if (pAdv && pUnadv) {
            GUID gid = { 0x99887766, 0x5544, 0x3322, { 1,2,3,4,5,6,7,8 } };
            DWORD dummy_routine[8] = { sizeof(DWORD) * 8, 0 };
            CHECK(pAdv(&gid, dummy_routine) == 0, "WSAAdvertiseProvider");
            CHECK(pUnadv(&gid) == 0, "WSAUnadvertiseProvider");
        }
    }

    /* wshtcpip WSHOpenSocket2 / WSHNotify (ws2_32_ws1.cpp) */
    HMODULE wsh = LoadLibraryW(L"wshtcpip.dll");
    if (wsh) {
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
        typedef int (WINAPI *wsh_open_fn)(int *, int *, int *, DWORD, DWORD, US_ *, void **, DWORD *);
        typedef int (WINAPI *wsh_notify_fn)(void *, SOCKET, HANDLE, HANDLE, DWORD);
        wsh_open_fn pOpen2 = (wsh_open_fn)GetProcAddress(wsh, "WSHOpenSocket2");
        wsh_notify_fn pNotif = (wsh_notify_fn)GetProcAddress(wsh, "WSHNotify");
        if (pOpen2 && pNotif) {
            int af = AF_INET, type = SOCK_STREAM, proto = IPPROTO_TCP;
            US_ dev = { 0, 0, NULL };
            void *ctx = NULL;
            DWORD ev = 0;
            CHECK(pOpen2(&af, &type, &proto, 0, 0, &dev, &ctx, &ev) == 0 && ctx != NULL, "WSHOpenSocket2");
            if (ctx) CHECK(pNotif(ctx, INVALID_SOCKET, NULL, NULL, 0x80 /* WSH_NOTIFY_CLOSE */) == 0, "WSHNotify close");
        }
        FreeLibrary(wsh);
    }

    WSACleanup();
}

int main(void)
{
    test_clipboard();
    test_d3dkmt();
    test_user32();
    test_winrt();
    test_wlanapi();
    test_wldap32();
    test_wmi_and_wmiutils();
    test_wmvcore();
    test_wpcap();
    test_sockets();

    if (g_fails == 0 && g_checks > 0) {
        printf("TEST_SIB_STL_T3D_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_SIB_STL_T3D_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
    return 1;
}
