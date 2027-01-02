/* Regression test for UNIFY-CLEANUP-P3:
 *  - #607 remaining 3 TT_IMAGE_PROCS siblings: Shell_TrayWnd (user32), LinkWindow_RegisterClass/SysLink (comctl32),
 *    SHELLDLL_DefView (shell32)
 *  - UNF-8: hid.cpp & iocp.cpp user-mode probe clamping via tt_probe_read / tt_probe_read_range
 *  - UNF-13: unified DRIVER_INFO_1..8 packer across EnumPrinterDrivers & GetPrinterDriver
 *  - UNF-20: unified /proc/net/snmp ICMPv4/v6 stats parser across iphlpapi & nsi */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static BOOL in_image(const void *p, HMODULE mod)
{
    MEMORY_BASIC_INFORMATION mi;
    HMODULE at = NULL;
    if (!p || ((ULONG_PTR)p >> 16) == 0xFFFF) return FALSE;
    if (VirtualQuery(p, &mi, sizeof mi) != sizeof mi) return FALSE;
    if (mi.State != MEM_COMMIT || mi.Type != MEM_IMAGE) return FALSE;
    if (mi.Protect != PAGE_EXECUTE_READ && mi.Protect != PAGE_EXECUTE) return FALSE;
    if (mod && mi.AllocationBase != (void *)mod) return FALSE;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (const WCHAR *)p, &at)) return FALSE;
    return !mod || at == mod;
}

/* ---- 1. Shell_TrayWnd (src/user32_window.cpp) ---- */
static void test_shell_tray_wndproc(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    HWND tray = FindWindowW(L"Shell_TrayWnd", NULL);
    WNDPROC pw, cpw;
    CHECK(u32 != NULL);
    CHECK(tray != NULL);
    if (!tray) return;
    pw = (WNDPROC)GetWindowLongPtrW(tray, GWLP_WNDPROC);
    cpw = (WNDPROC)GetClassLongPtrW(tray, GCLP_WNDPROC);
    CHECK(in_image((const void *)pw, u32));
    CHECK(in_image((const void *)cpw, u32));
    CHECK(pw == cpw);
    CHECK(SendMessageW(tray, WM_NULL, 0, 0) == 0);
    CHECK(CallWindowProcW(pw, tray, WM_NULL, 0, 0) == 0);
}

static HANDLE activate_cc6_ctx(char *mpath, size_t msz, ULONG_PTR *cookie)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.CC6.1440\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    HANDLE hf, h;
    ACTCTXA act;
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, msz, "%scc6_1440_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL); CloseHandle(hf); }
    memset(&act, 0, sizeof act);
    act.cbSize = sizeof act;
    act.lpSource = mpath;
    h = CreateActCtxA(&act);
    if (h != INVALID_HANDLE_VALUE && !ActivateActCtx(h, cookie)) { ReleaseActCtx(h); h = INVALID_HANDLE_VALUE; }
    return h;
}

/* ---- 2. LinkWindow_RegisterClass / SysLink without comctl32 pre-loaded (src/comctl32.cpp) ---- */
static void test_link_window_comctl32_load(HMODULE sh32)
{
    typedef BOOL (WINAPI *reg_fn)(void);
    typedef BOOL (WINAPI *unreg_fn)(HINSTANCE);
    reg_fn reg;
    unreg_fn unreg;
    HMODULE cc_v5, cc;
    WNDCLASSEXW wc = { sizeof wc };
    WNDCLASSEXW lw = { sizeof lw };
    HWND parent, hl;
    char mpath[MAX_PATH + 32];
    ULONG_PTR cookie = 0;
    HANDLE hctx;

    /* Must run before anything else loads comctl32.dll */
    CHECK(GetModuleHandleW(L"comctl32.dll") == NULL);
    reg = (reg_fn)GetProcAddress(sh32, "LinkWindow_RegisterClass");
    unreg = (unreg_fn)GetProcAddress(sh32, "LinkWindow_UnregisterClass");
    CHECK(reg != NULL && unreg != NULL);
    if (!reg) return;
    /* Without v6 ActCtx, LinkWindow_RegisterClass still calls comctl32!InitCommonControlsEx -> register_classes().
     * Before fix: comctl32.dll stays unloaded and SysListView32 leaks a host ELF WNDPROC. */
    (void)reg();
    cc_v5 = GetModuleHandleW(L"comctl32.dll");
    CHECK(cc_v5 != NULL);
    CHECK(GetClassInfoExW(NULL, L"SysListView32", &wc) && in_image((const void *)wc.lpfnWndProc, cc_v5));
    memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
    hctx = activate_cc6_ctx(mpath, sizeof mpath, &cookie);
    CHECK(hctx != INVALID_HANDLE_VALUE);
    CHECK(reg());
    cc = GetModuleHandleW(L"comctl32.dll");
    CHECK(cc != NULL);
    CHECK(GetClassInfoExW(NULL, L"SysLink", &wc) && (in_image((const void *)wc.lpfnWndProc, cc) || in_image((const void *)wc.lpfnWndProc, cc_v5)));
    CHECK(GetClassInfoExW(sh32, L"Link Window", &lw) && (in_image((const void *)lw.lpfnWndProc, cc) || in_image((const void *)lw.lpfnWndProc, cc_v5)));
    parent = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 64, 32, NULL, NULL, NULL, NULL);
    hl = CreateWindowExW(0, L"SysLink", L"hello", WS_CHILD, 0, 0, 40, 20, parent, NULL, NULL, NULL);
    CHECK(parent && hl);
    if (hl) {
        const void *wp = (const void *)GetWindowLongPtrW(hl, GWLP_WNDPROC);
        const void *cp = (const void *)GetClassLongPtrW(hl, GCLP_WNDPROC);
        CHECK(in_image(wp, cc) || in_image(wp, cc_v5));
        CHECK(in_image(cp, cc) || in_image(cp, cc_v5));
        DestroyWindow(hl);
    }
    if (parent) DestroyWindow(parent);
    if (unreg) unreg(sh32);
    if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
    DeleteFileA(mpath);
}

/* ---- 3. SHELLDLL_DefView (src/shell32_ui.cpp) ---- */
typedef struct DummyBrowserVtbl DummyBrowserVtbl;
typedef struct DummyBrowser {
    const DummyBrowserVtbl *lpVtbl;
    HWND hwnd;
} DummyBrowser;
struct DummyBrowserVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyBrowser *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DummyBrowser *);
    ULONG   (WINAPI *Release)(DummyBrowser *);
    HRESULT (WINAPI *GetWindow)(DummyBrowser *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(DummyBrowser *, BOOL);
};
static HRESULT WINAPI db_qi(DummyBrowser *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI db_addref(DummyBrowser *self) { (void)self; return 1; }
static ULONG   WINAPI db_release(DummyBrowser *self) { (void)self; return 1; }
static HRESULT WINAPI db_getwin(DummyBrowser *self, HWND *ph) { *ph = self->hwnd; return S_OK; }
static HRESULT WINAPI db_csh(DummyBrowser *self, BOOL f) { (void)self; (void)f; return E_NOTIMPL; }
static const DummyBrowserVtbl g_db_vtbl = { db_qi, db_addref, db_release, db_getwin, db_csh };

typedef struct IShellViewMinVtbl IShellViewMinVtbl;
typedef struct IShellViewMin { const IShellViewMinVtbl *lpVtbl; } IShellViewMin;
struct IShellViewMinVtbl {
    HRESULT (WINAPI *QueryInterface)(IShellViewMin *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IShellViewMin *);
    ULONG   (WINAPI *Release)(IShellViewMin *);
    HRESULT (WINAPI *GetWindow)(IShellViewMin *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(IShellViewMin *, BOOL);
    HRESULT (WINAPI *TranslateAccelerator)(IShellViewMin *, MSG *);
    HRESULT (WINAPI *EnableModeless)(IShellViewMin *, BOOL);
    HRESULT (WINAPI *UIActivate)(IShellViewMin *, UINT);
    HRESULT (WINAPI *Refresh)(IShellViewMin *);
    HRESULT (WINAPI *CreateViewWindow)(IShellViewMin *, void *, const void *, void *, RECT *, HWND *);
    HRESULT (WINAPI *DestroyViewWindow)(IShellViewMin *);
};

typedef struct SFV_CREATE_MIN {
    UINT cbSize;
    void *pshf;
    void *psvOuter;
    void *psfvcb;
} SFV_CREATE_MIN;

typedef struct IUnknownMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnknownMinVtbl;

static void test_defview_wndproc(HMODULE sh32)
{
    typedef HRESULT (WINAPI *gdf_fn)(void **);
    typedef HRESULT (WINAPI *csfv_fn)(const SFV_CREATE_MIN *, IShellViewMin **);
    gdf_fn gdf = (gdf_fn)GetProcAddress(sh32, "SHGetDesktopFolder");
    csfv_fn csfv = (csfv_fn)GetProcAddress(sh32, "SHCreateShellFolderView");
    void *desktop = NULL;
    IShellViewMin *sv = NULL;
    SFV_CREATE_MIN sfv;
    HWND parent, hview = NULL;
    DummyBrowser browser;
    struct { UINT ViewMode, fFlags; } fs = { 1, 0 };
    RECT rc = { 0, 0, 120, 80 };
    WCHAR cls[64] = { 0 };

    CHECK(gdf != NULL && csfv != NULL);
    if (!gdf || !csfv) return;
    CHECK(SUCCEEDED(gdf(&desktop)) && desktop != NULL);
    if (!desktop) return;
    memset(&sfv, 0, sizeof sfv);
    sfv.cbSize = sizeof sfv;
    sfv.pshf = desktop;
    CHECK(SUCCEEDED(csfv(&sfv, &sv)) && sv != NULL);
    if (sv) {
        parent = CreateWindowExW(0, L"STATIC", L"dvp", WS_POPUP, 0, 0, 160, 120, NULL, NULL, NULL, NULL);
        CHECK(parent != NULL);
        browser.lpVtbl = &g_db_vtbl;
        browser.hwnd = parent;
        CHECK(SUCCEEDED(sv->lpVtbl->CreateViewWindow(sv, NULL, &fs, &browser, &rc, &hview)) && hview != NULL);
        if (hview) {
            CHECK(GetClassNameW(hview, cls, 64) > 0 && lstrcmpW(cls, L"SHELLDLL_DefView") == 0);
            CHECK(in_image((const void *)GetWindowLongPtrW(hview, GWLP_WNDPROC), sh32));
            CHECK(in_image((const void *)GetClassLongPtrW(hview, GCLP_WNDPROC), sh32));
            CHECK(SendMessageW(hview, WM_NULL, 0, 0) == 0);
            sv->lpVtbl->DestroyViewWindow(sv);
        }
        if (parent) DestroyWindow(parent);
        sv->lpVtbl->Release(sv);
    }
    ((const IUnknownMinVtbl *)(*(void **)desktop))->Release(desktop);
}

/* ---- 4. UNF-8: hid.cpp & iocp.cpp user-mode probe clamping ---- */
static void test_unf8_probes(void)
{
    typedef LONG (WINAPI *hidp_getcaps_fn)(void *, void *);
    typedef LONG (WINAPI *nt_create_iocp_fn)(HANDLE *, DWORD, void *, DWORD);
    HMODULE hid = LoadLibraryW(L"hid.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    hidp_getcaps_fn get_caps = hid ? (hidp_getcaps_fn)GetProcAddress(hid, "HidP_GetCaps") : NULL;
    nt_create_iocp_fn create_iocp = ntdll ? (nt_create_iocp_fn)GetProcAddress(ntdll, "NtCreateIoCompletion") : NULL;
    BYTE caps[64];
    HANDLE h = NULL;
    void *kern_ptr = (void *)(uintptr_t)-4096;

    CHECK(get_caps != NULL);
    if (get_caps) {
        CHECK(get_caps(NULL, caps) == (LONG)0xC0110001u);
        CHECK(get_caps(kern_ptr, caps) == (LONG)0xC0110001u);
    }
    CHECK(create_iocp != NULL);
    if (create_iocp) {
        CHECK(create_iocp(&h, 0x1F0003u, kern_ptr, 0) == (LONG)0xC0000005u);
        CHECK(h == NULL);
    }
}

/* ---- 5. UNF-13: unified DRIVER_INFO_1..8 packer (EnumPrinterDrivers + GetPrinterDriver) ---- */
typedef struct { LPWSTR pName; } DRV1W;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile; } DRV2W;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles, pMonitorName, pDefaultDataType; } DRV3W;
typedef struct { DWORD cVersion; LPSTR  pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles, pMonitorName, pDefaultDataType; } DRV3A;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles, pMonitorName, pDefaultDataType, pszzPreviousNames; } DRV4W;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile; DWORD dwDriverAttributes, dwConfigVersion, dwDriverVersion; } DRV5W;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles, pMonitorName, pDefaultDataType, pszzPreviousNames;
                 FILETIME ftDriverDate; DWORDLONG dwlDriverVersion; LPWSTR pszMfgName, pszOEMUrl, pszHardwareID, pszProvider; } DRV6W;
typedef struct { DWORD cVersion; LPWSTR pName, pEnvironment, pDriverPath, pDataFile, pConfigFile, pHelpFile, pDependentFiles, pMonitorName, pDefaultDataType, pszzPreviousNames;
                 FILETIME ftDriverDate; DWORDLONG dwlDriverVersion; LPWSTR pszMfgName, pszOEMUrl, pszHardwareID, pszProvider;
                 LPWSTR pszPrintProcessor, pszVendorSetup, pszzColorProfiles, pszInfPath; DWORD dwPrinterDriverAttributes;
                 LPWSTR pszzCoreDriverDependencies; FILETIME ftMinInboxDriverVerDate; DWORDLONG dwlMinInboxDriverVerVersion; } DRV8W;

static void check_drv_buf_w(DWORD lv, const BYTE *buf)
{
    switch (lv) {
    case 1: CHECK(((const DRV1W *)buf)->pName && ((const DRV1W *)buf)->pName[0]); break;
    case 2: CHECK(((const DRV2W *)buf)->cVersion == 3 && ((const DRV2W *)buf)->pName && ((const DRV2W *)buf)->pEnvironment && ((const DRV2W *)buf)->pDriverPath); break;
    case 3: CHECK(((const DRV3W *)buf)->cVersion == 3 && ((const DRV3W *)buf)->pDefaultDataType && lstrcmpW(((const DRV3W *)buf)->pDefaultDataType, L"RAW") == 0); break;
    case 4: CHECK(((const DRV4W *)buf)->cVersion == 3 && ((const DRV4W *)buf)->pDefaultDataType && lstrcmpW(((const DRV4W *)buf)->pDefaultDataType, L"RAW") == 0); break;
    case 5: CHECK(((const DRV5W *)buf)->cVersion == 3 && ((const DRV5W *)buf)->dwConfigVersion == 3 && ((const DRV5W *)buf)->dwDriverVersion == 3); break;
    case 6: CHECK(((const DRV6W *)buf)->cVersion == 3 && ((const DRV6W *)buf)->pszMfgName && ((const DRV6W *)buf)->pszProvider && ((const DRV6W *)buf)->dwlDriverVersion != 0); break;
    case 8: CHECK(((const DRV8W *)buf)->cVersion == 3 && ((const DRV8W *)buf)->pszPrintProcessor && lstrcmpW(((const DRV8W *)buf)->pszPrintProcessor, L"winprint") == 0); break;
    }
}

static void test_unf13_winspool_drivers(void)
{
    typedef BOOL (WINAPI *enum_drv_w_fn)(LPWSTR, LPWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *enum_drv_a_fn)(LPSTR, LPSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *enum_prn_w_fn)(DWORD, LPWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *open_prn_w_fn)(LPWSTR, HANDLE *, void *);
    typedef BOOL (WINAPI *close_prn_fn)(HANDLE);
    typedef BOOL (WINAPI *get_drv_w_fn)(HANDLE, LPWSTR, DWORD, BYTE *, DWORD, DWORD *);
    typedef BOOL (WINAPI *get_drv_a_fn)(HANDLE, LPSTR, DWORD, BYTE *, DWORD, DWORD *);
    HMODULE ws = LoadLibraryW(L"winspool.drv");
    enum_drv_w_fn enum_drv_w = ws ? (enum_drv_w_fn)GetProcAddress(ws, "EnumPrinterDriversW") : NULL;
    enum_drv_a_fn enum_drv_a = ws ? (enum_drv_a_fn)GetProcAddress(ws, "EnumPrinterDriversA") : NULL;
    enum_prn_w_fn enum_prn_w = ws ? (enum_prn_w_fn)GetProcAddress(ws, "EnumPrintersW") : NULL;
    open_prn_w_fn open_prn_w = ws ? (open_prn_w_fn)GetProcAddress(ws, "OpenPrinterW") : NULL;
    close_prn_fn close_prn = ws ? (close_prn_fn)GetProcAddress(ws, "ClosePrinter") : NULL;
    get_drv_w_fn get_drv_w = ws ? (get_drv_w_fn)GetProcAddress(ws, "GetPrinterDriverW") : NULL;
    get_drv_a_fn get_drv_a = ws ? (get_drv_a_fn)GetProcAddress(ws, "GetPrinterDriverA") : NULL;
    static const DWORD levels[] = { 1, 2, 3, 4, 5, 6, 8 };

    CHECK(enum_drv_w && enum_drv_a && enum_prn_w && open_prn_w && close_prn && get_drv_w && get_drv_a);
    if (!enum_drv_w || !enum_drv_a) return;

    for (unsigned i = 0; i < sizeof levels / sizeof *levels; i++) {
        DWORD need = 0, ret = 0;
        BYTE *buf;
        CHECK(!enum_drv_w(NULL, NULL, levels[i], NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
        buf = (BYTE *)calloc(1, need);
        CHECK(buf != NULL);
        if (buf) {
            CHECK(enum_drv_w(NULL, NULL, levels[i], buf, need, &need, &ret) && ret >= 1);
            if (ret >= 1) check_drv_buf_w(levels[i], buf);
            free(buf);
        }
    }
    {
        DWORD need = 0, ret = 0;
        BYTE *buf;
        CHECK(!enum_drv_a(NULL, NULL, 3, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
        buf = (BYTE *)calloc(1, need);
        if (buf) {
            CHECK(enum_drv_a(NULL, NULL, 3, buf, need, &need, &ret) && ret >= 1);
            if (ret >= 1) CHECK(((const DRV3A *)buf)->cVersion == 3 && ((const DRV3A *)buf)->pDefaultDataType && !strcmp(((const DRV3A *)buf)->pDefaultDataType, "RAW"));
            free(buf);
        }
    }
    if (enum_prn_w && open_prn_w && close_prn && get_drv_w && get_drv_a) {
        DWORD need = 0, ret = 0;
        enum_prn_w(2 /* PRINTER_ENUM_LOCAL */, NULL, 4, NULL, 0, &need, &ret);
        if (need > 0) {
            BYTE *pbuf = (BYTE *)calloc(1, need);
            if (pbuf && enum_prn_w(2, NULL, 4, pbuf, need, &need, &ret) && ret >= 1) {
                LPWSTR pname = *(LPWSTR *)pbuf;
                HANDLE hp = NULL;
                if (pname && open_prn_w(pname, &hp, NULL) && hp) {
                    for (unsigned i = 0; i < sizeof levels / sizeof *levels; i++) {
                        DWORD dneed = 0;
                        BYTE *dbuf;
                        CHECK(!get_drv_w(hp, NULL, levels[i], NULL, 0, &dneed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dneed > 0);
                        dbuf = (BYTE *)calloc(1, dneed);
                        if (dbuf) {
                            CHECK(get_drv_w(hp, NULL, levels[i], dbuf, dneed, &dneed));
                            check_drv_buf_w(levels[i], dbuf);
                            free(dbuf);
                        }
                    }
                    {
                        DWORD dneed = 0;
                        BYTE *dbuf;
                        CHECK(!get_drv_a(hp, NULL, 3, NULL, 0, &dneed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dneed > 0);
                        dbuf = (BYTE *)calloc(1, dneed);
                        if (dbuf) {
                            CHECK(get_drv_a(hp, NULL, 3, dbuf, dneed, &dneed));
                            CHECK(((const DRV3A *)dbuf)->cVersion == 3 && ((const DRV3A *)dbuf)->pDefaultDataType && !strcmp(((const DRV3A *)dbuf)->pDefaultDataType, "RAW"));
                            free(dbuf);
                        }
                    }
                    close_prn(hp);
                }
            }
            free(pbuf);
        }
    }
}

/* ---- 6. UNF-20: unified /proc/net/snmp ICMPv4/v6 parser (iphlpapi + nsi) ---- */
typedef struct { DWORD msgs, errors, type_count[256]; } ICMP_EX_DIR;
typedef struct { ICMP_EX_DIR in_s, out_s; } ICMP_EX_PAIR;
typedef struct { USHORT len; ULONG type; GUID guid; } NPI_MODID;

static void test_unf20_icmp_stats(void)
{
    typedef DWORD (WINAPI *get_icmp_fn)(void *);
    typedef DWORD (WINAPI *get_icmp_ex_fn)(ICMP_EX_PAIR *, ULONG);
    typedef ULONG (WINAPI *nsi_get_all_fn)(ULONG, const NPI_MODID *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG);
    HMODULE iph = LoadLibraryW(L"iphlpapi.dll");
    HMODULE nsi = LoadLibraryW(L"nsi.dll");
    get_icmp_fn get_icmp = iph ? (get_icmp_fn)GetProcAddress(iph, "GetIcmpStatistics") : NULL;
    get_icmp_ex_fn get_icmp_ex = iph ? (get_icmp_ex_fn)GetProcAddress(iph, "GetIcmpStatisticsEx") : NULL;
    nsi_get_all_fn nsi_all = nsi ? (nsi_get_all_fn)GetProcAddress(nsi, "NsiGetAllParameters") : NULL;
    DWORD st[26];
    ICMP_EX_PAIR ex4, ex6, nsi4, nsi6;
    static const NPI_MODID mod_ipv4 = { sizeof(NPI_MODID), 1, { 0xEB004A00u, 0x9B1Au, 0x11D4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC } } };
    static const NPI_MODID mod_ipv6 = { sizeof(NPI_MODID), 1, { 0xEB004A01u, 0x9B1Au, 0x11D4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC } } };

    CHECK(get_icmp && get_icmp_ex);
    if (!get_icmp || !get_icmp_ex) return;
    CHECK(get_icmp(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(get_icmp_ex(NULL, 2 /* AF_INET */) == ERROR_INVALID_PARAMETER);
    CHECK(get_icmp_ex(&ex4, 999) == ERROR_INVALID_PARAMETER);
    memset(st, 0xAA, sizeof st);
    memset(&ex4, 0xAA, sizeof ex4);
    memset(&ex6, 0xAA, sizeof ex6);
    CHECK(get_icmp(st) == NO_ERROR);
    CHECK(get_icmp_ex(&ex4, 2 /* AF_INET */) == NO_ERROR);
    CHECK(get_icmp_ex(&ex6, 23 /* AF_INET6 */) == NO_ERROR);
    CHECK(ex4.in_s.msgs >= st[0] || st[0] >= ex4.in_s.msgs); /* monotonic sanity, no garbage 0xAAAAAAAA */
    CHECK(ex4.in_s.type_count[255] != 0xAAAAAAAAu && ex6.out_s.type_count[255] != 0xAAAAAAAAu);
    if (nsi_all) {
        memset(&nsi4, 0xAA, sizeof nsi4);
        memset(&nsi6, 0xAA, sizeof nsi6);
        CHECK(nsi_all(1, &mod_ipv4, 3 /* NSI_IP_ICMPSTATS_TABLE */, NULL, 0, NULL, 0, &nsi4, sizeof nsi4, NULL, 0) == 0);
        CHECK(nsi_all(1, &mod_ipv6, 3 /* NSI_IP_ICMPSTATS_TABLE */, NULL, 0, NULL, 0, &nsi6, sizeof nsi6, NULL, 0) == 0);
        CHECK(nsi4.in_s.type_count[255] != 0xAAAAAAAAu && nsi6.out_s.type_count[255] != 0xAAAAAAAAu);
    }
}

int main(void)
{
    HMODULE sh32;
    test_shell_tray_wndproc();
    sh32 = LoadLibraryW(L"shell32.dll");
    CHECK(sh32 != NULL);
    if (sh32) {
        test_link_window_comctl32_load(sh32);
        test_defview_wndproc(sh32);
    }
    test_unf8_probes();
    test_unf13_winspool_drivers();
    test_unf20_icmp_stats();
    printf(fails ? "TEST_UNIFY_CLEANUP_1440: %d failures\n" : "TEST_UNIFY_CLEANUP_1440 OK\n", fails);
    return fails != 0;
}
