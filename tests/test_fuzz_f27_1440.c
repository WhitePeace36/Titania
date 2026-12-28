/*
 * Wave F27 Win11 26100 parity regression test (p8s5/shell_shlw Bugs #101-#105):
 *   #101: msctls_netaddress default allowtype (0x109), NCM_SETALLOWTYPE returning TRUE (1),
 *         NCM_GETADDRESS empty text (S_OK, Format=0, Port=0, Prefix=0), and ParseNetworkString
 *         shorthand IPv4 CIDR networks ("10.0.0/24") vs leading-zero rejection ("10.00.0/24").
 *   #102: CDefFolderMenu_Create2 / SHCreateDefaultContextMenu: IShellExtInit::Initialize resets
 *         stale callback command mappings, HandleMenuMsg2(WM_MENUCHAR) returns E_FAIL, and
 *         SHELL32_CDefFolderMenu_MergeMenu requires a real MF_POPUP submenu (rejects flat menus).
 *   #103: CIDLDataObject::SetData(TYMED_FILE) returns E_OUTOFMEMORY without taking ownership,
 *         SHResolveLibrary validates .library-ms XML (tolerating trailing bytes after root close),
 *         and SHELL32_SHLogILFromFSIL(NULL, &out) returns S_OK with out == NULL.
 *   #104: ThreadUndoManager (IOleUndoManager) UndoTo(NULL)/RedoTo(NULL) returns E_UNEXPECTED
 *         on empty stacks plus full Add/Undo/Redo/Parent/DiscardFrom lifecycle.
 *   #105: IQueryAssociations::GetData(ASSOCDATA_HASPERUSERASSOC) reflects HKCU\Software\Classes
 *         and FileExts UserChoice (including MultiQueryAssociations fallback), and
 *         CLSID_ShellWindows desktop IShellView::GetItemObject(SVGIO_SELECTION) fails when
 *         empty and succeeds once an item is selected.
 *
 * Prints TEST_FUZZ_F27_1440 OK on pass.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <iphlpapi.h>
#include <windows.h>
#include <ole2.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#ifndef NCM_GETADDRESS
#define NCM_GETADDRESS      (WM_USER + 1)
#define NCM_SETALLOWTYPE    (WM_USER + 2)
#define NCM_GETALLOWTYPE    (WM_USER + 3)
#define NCM_DISPLAYERRORTIP (WM_USER + 4)
#endif

static const GUID kIID_IShellExtInit_    = { 0x000214e8, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu3_    = { 0xbcfce0a0, 0xec17, 0x11d0, { 0x8d,0x10,0x00,0xa0,0xc9,0x0f,0x27,0x19 } };
static const GUID kIID_IQueryAssoc_      = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe,0xe6,0x00,0x00,0xf8,0x05,0xca,0x57 } };
static const GUID kCLSID_ShellWindows_   = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } };
static const GUID kIID_IShellWindows_    = { 0x85CB6900, 0x4D95, 0x11CF, { 0x96,0x0C,0x00,0x80,0xC7,0xF4,0xEE,0x85 } };
static const GUID kIID_IServiceProvider_ = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };
static const GUID kSID_STopLevelBrowser_ = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99,0xD3,0x00,0xAA,0x00,0x4A,0xE8,0x37 } };
static const GUID kIID_IShellBrowser_    = { 0x000214E2, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject_      = { 0x0000010E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* =========================================================================
 * #101: msctls_netaddress + ParseNetworkString shorthand IPv4 CIDR
 * ========================================================================= */
typedef struct F27NetAddrInfo {
    int Format;
    union {
        struct {
            WCHAR Address[256];
            WCHAR Port[6];
        } NamedAddress;
        SOCKADDR_IN Ipv4Address;
        SOCKADDR_IN6 Ipv6Address;
        BYTE raw[524];
    };
} F27NetAddrInfo;

typedef struct F27NcAddr {
    F27NetAddrInfo *pAddrInfo;
    USHORT PortNumber;
    BYTE PrefixLength;
} F27NcAddr;

static void test_bug101_netaddress(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(sh32 != NULL && hip != NULL, "101: load shell32 & iphlpapi");
    if (!sh32 || !hip) return;

    typedef BOOL (WINAPI *fn_initnet)(void);
    typedef DWORD (WINAPI *fn_pns)(const WCHAR *, DWORD, F27NetAddrInfo *, USHORT *, BYTE *);
    fn_initnet pInit = (fn_initnet)(void *)GetProcAddress(sh32, "InitNetworkAddressControl");
    fn_pns pPns = (fn_pns)(void *)GetProcAddress(hip, "ParseNetworkString");
    CHECK(pInit != NULL && pPns != NULL, "101: exports resolved");
    if (!pInit || !pPns) { FreeLibrary(hip); FreeLibrary(sh32); return; }

    CHECK(pInit() == TRUE && pInit() == TRUE, "101: InitNetworkAddressControl idempotent");

    HWND par = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND na = par ? CreateWindowExW(0, L"msctls_netaddress", L"", WS_CHILD, 0, 0, 180, 24, par, NULL, GetModuleHandleW(NULL), NULL) : NULL;
    CHECK(na != NULL, "101: CreateWindowExW(msctls_netaddress)");
    if (na) {
        /* Default allow type == 0x109 (IPV4_ADDRESS | IPV6_ADDRESS | NAMED_ADDRESS) */
        LRESULT def_allow = SendMessageW(na, NCM_GETALLOWTYPE, 0, 0);
        CHECK(def_allow == 0x109, "101: default allowtype=%ld (expected 0x109)", (long)def_allow);

        F27NetAddrInfo info;
        F27NcAddr nc;
        memset(&info, 0xCC, sizeof(info));
        memset(&nc, 0xAA, sizeof(nc));
        nc.pAddrInfo = &info;

        /* Empty text -> S_OK, Format=0, Port=0, Prefix=0 (even with dirty struct) */
        SetWindowTextW(na, L"");
        LRESULT r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == 0 && nc.PortNumber == 0 && nc.PrefixLength == 0,
              "101: empty NCM_GETADDRESS r=0x%lx fmt=%d port=%u pfx=%u",
              (unsigned long)r, info.Format, (unsigned)nc.PortNumber, (unsigned)nc.PrefixLength);

        /* Default allowtype parses IPv4, IPv6, DNS, and rejects IPv4:port */
        SetWindowTextW(na, L"192.168.1.42");
        memset(&info, 0, sizeof(info));
        r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_IPV4 && nc.PortNumber == 0,
              "101: default allow IPv4 r=0x%lx fmt=%d", (unsigned long)r, info.Format);

        SetWindowTextW(na, L"::1");
        memset(&info, 0, sizeof(info));
        r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_IPV6,
              "101: default allow IPv6 r=0x%lx fmt=%d", (unsigned long)r, info.Format);

        SetWindowTextW(na, L"10.20.30.40:8080");
        r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(FAILED((HRESULT)r), "101: default allow rejects IPv4:port r=0x%lx", (unsigned long)r);

        /* NCM_SETALLOWTYPE returns TRUE (1) */
        DWORD all_allow = NET_STRING_IPV4_ADDRESS | NET_STRING_IPV4_SERVICE | NET_STRING_IPV4_NETWORK |
                          NET_STRING_IPV6_ADDRESS | NET_STRING_IPV6_SERVICE | NET_STRING_IPV6_NETWORK |
                          NET_STRING_NAMED_ADDRESS | NET_STRING_NAMED_SERVICE;
        LRESULT sr = SendMessageW(na, NCM_SETALLOWTYPE, all_allow, 0);
        CHECK(sr == TRUE && (DWORD)SendMessageW(na, NCM_GETALLOWTYPE, 0, 0) == all_allow,
              "101: NCM_SETALLOWTYPE sr=%ld got=0x%lx", (long)sr, (unsigned long)SendMessageW(na, NCM_GETALLOWTYPE, 0, 0));

        /* Shorthand IPv4 CIDR "10.0.0/24" -> IPV4, pfx=24, addr=10.0.0.0 */
        SetWindowTextW(na, L"10.0.0/24");
        memset(&info, 0, sizeof(info));
        nc.PortNumber = 99; nc.PrefixLength = 0;
        r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_IPV4 && nc.PortNumber == 0 && nc.PrefixLength == 24 &&
              ntohl(info.Ipv4Address.sin_addr.s_addr) == 0x0A000000u,
              "101: 10.0.0/24 r=0x%lx fmt=%d pfx=%u addr=0x%08lx",
              (unsigned long)r, info.Format, (unsigned)nc.PrefixLength,
              (unsigned long)ntohl(info.Ipv4Address.sin_addr.s_addr));

        /* Leading-zero CIDR "10.00.0/24" and leading-dot ".0.0.0/24" rejected */
        SetWindowTextW(na, L"10.00.0/24");
        CHECK(FAILED((HRESULT)SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc)), "101: 10.00.0/24 rejected");
        SetWindowTextW(na, L".0.0.0/24");
        CHECK(FAILED((HRESULT)SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc)), "101: .0.0.0/24 rejected");

        /* Bare "10.0.0" without slash parses as DNS name (fmt=1), not IPv4 */
        SetWindowTextW(na, L"10.0.0");
        memset(&info, 0, sizeof(info));
        r = SendMessageW(na, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_DNS_NAME && nc.PrefixLength == 255,
              "101: bare 10.0.0 -> DNS r=0x%lx fmt=%d pfx=%u", (unsigned long)r, info.Format, (unsigned)nc.PrefixLength);

        /* Direct ParseNetworkString shorthand CIDR checks */
        USHORT port = 0xFFFFu;
        BYTE pfx = 0xFFu;
        memset(&info, 0, sizeof(info));
        CHECK(pPns(L"10.1/16", NET_STRING_IPV4_NETWORK, &info, &port, &pfx) == NO_ERROR &&
              info.Format == NET_ADDRESS_IPV4 && port == 0 && pfx == 16 &&
              ntohl(info.Ipv4Address.sin_addr.s_addr) == 0x0A010000u,
              "101: ParseNetworkString(10.1/16) pfx=%u", (unsigned)pfx);
        CHECK(pPns(L"10/8", NET_STRING_IPV4_NETWORK, &info, &port, &pfx) == NO_ERROR &&
              info.Format == NET_ADDRESS_IPV4 && pfx == 8 &&
              ntohl(info.Ipv4Address.sin_addr.s_addr) == 0x0A000000u,
              "101: ParseNetworkString(10/8) pfx=%u", (unsigned)pfx);
        CHECK(pPns(L"10.0.0/24", NET_STRING_IPV4_ADDRESS, &info, &port, &pfx) == ERROR_INVALID_PARAMETER,
              "101: ParseNetworkString(10.0.0/24, IPV4_ADDRESS only) rejected");

        /* NULL lParam returns E_INVALIDARG */
        CHECK(SendMessageW(na, NCM_GETADDRESS, 0, 0) == (LRESULT)E_INVALIDARG, "101: NULL lParam -> E_INVALIDARG");
        DestroyWindow(na);
    }
    if (par) DestroyWindow(par);
    FreeLibrary(hip);
    FreeLibrary(sh32);
}

/* =========================================================================
 * #102: CDefFolderMenu_Create2 + HandleMenuMsg2 + CDefFolderMenu_MergeMenu
 * ========================================================================= */
static UINT g_f27_dfm_cch = 0;
static HRESULT CALLBACK f27_dfm_cb(IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT uMsg, WPARAM wp, LPARAM lp)
{
    (void)psf; (void)hwnd; (void)pdtobj;
    if (uMsg == 1 /* DFM_MERGECONTEXTMENU */) {
        QCMINFO *q = (QCMINFO *)lp;
        if (q && q->idCmdFirst <= q->idCmdLast) q->idCmdFirst += 2;
        return S_OK;
    }
    if (uMsg == 5 /* DFM_GETHELPTEXT */ || uMsg == 11 /* DFM_GETHELPTEXTW */) {
        g_f27_dfm_cch = (UINT)((wp >> 16) & 0xFFFFu);
        if (lp && g_f27_dfm_cch > 0) {
            if (uMsg == 5) lstrcpynA((char *)lp, "f27help", (int)g_f27_dfm_cch);
            else lstrcpynW((WCHAR *)lp, L"f27help", (int)g_f27_dfm_cch);
        }
        return S_OK;
    }
    return E_NOTIMPL;
}

static void test_bug102_context_menu(void)
{
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "102: SHGetDesktopFolder");
    if (!desk) return;

    LPITEMIDLIST pidlWin = NULL;
    WCHAR wp[MAX_PATH] = L"C:\\Windows";
    CHECK(SUCCEEDED(IShellFolder_ParseDisplayName(desk, NULL, NULL, wp, NULL, &pidlWin, NULL)) && pidlWin != NULL,
          "102: ParseDisplayName(C:\\Windows)");
    if (!pidlWin) { IShellFolder_Release(desk); return; }

    IContextMenu *cm = NULL;
    HRESULT hr = CDefFolderMenu_Create2(pidlWin, NULL, 0, NULL, desk, f27_dfm_cb, 0, NULL, &cm);
    CHECK(hr == S_OK && cm != NULL, "102: CDefFolderMenu_Create2 hr=0x%lx", (unsigned long)hr);
    if (cm) {
        HMENU hm = CreatePopupMenu();
        IContextMenu_QueryContextMenu(cm, hm, 0, 1, 1000, 0);

        /* Before IShellExtInit::Initialize, callback ID 64 works and clamps cch=0x10000 -> 0xFFFF */
        static char hbuf[0x10000];
        hbuf[0] = 0;
        g_f27_dfm_cch = 0;
        hr = IContextMenu_GetCommandString(cm, 64, GCS_HELPTEXTA, NULL, hbuf, (UINT)sizeof(hbuf));
        CHECK(hr == S_OK && g_f27_dfm_cch == 0xFFFFu && strcmp(hbuf, "f27help") == 0,
              "102: pre-init GetCommandString(64) hr=0x%lx cch=0x%x '%s'", (unsigned long)hr, g_f27_dfm_cch, hbuf);

        /* After IShellExtInit::Initialize, stale callback mapping is cleared -> E_INVALIDARG without callback */
        IShellExtInit *sei = NULL;
        hr = IContextMenu_QueryInterface(cm, &kIID_IShellExtInit_, (void **)&sei);
        CHECK(hr == S_OK && sei != NULL, "102: QI IShellExtInit");
        if (sei) {
            BYTE empty_pidl[2] = { 0, 0 };
            IDataObject *dto = NULL;
            CIDLData_CreateFromIDArray((LPCITEMIDLIST)empty_pidl, 0, NULL, &dto);
            hr = IShellExtInit_Initialize(sei, pidlWin, dto, NULL);
            CHECK(hr == S_OK, "102: IShellExtInit::Initialize hr=0x%lx", (unsigned long)hr);
            if (dto) IDataObject_Release(dto);
            IShellExtInit_Release(sei);
        }

        hbuf[0] = 0;
        g_f27_dfm_cch = 0;
        hr = IContextMenu_GetCommandString(cm, 64, GCS_HELPTEXTA, NULL, hbuf, (UINT)sizeof(hbuf));
        CHECK(hr == E_INVALIDARG && g_f27_dfm_cch == 0 && hbuf[0] == 0,
              "102: post-init GetCommandString(64) hr=0x%lx cch=0x%x", (unsigned long)hr, g_f27_dfm_cch);

        /* Built-in verb still resolves cleanly */
        char vbuf[64] = { 0 };
        CHECK(IContextMenu_GetCommandString(cm, 25 /* ID_COPY */, GCS_VERBA, NULL, vbuf, sizeof(vbuf)) == S_OK &&
              strcmp(vbuf, "copy") == 0, "102: built-in ID_COPY verb='%s'", vbuf);

        /* Re-running QueryContextMenu restores callback items; CMF_DEFAULTONLY clears them */
        IContextMenu_QueryContextMenu(cm, hm, 0, 1, 1000, 0);
        g_f27_dfm_cch = 0;
        hr = IContextMenu_GetCommandString(cm, 64, GCS_HELPTEXTA, NULL, hbuf, 64);
        CHECK(hr == S_OK && g_f27_dfm_cch == 64 && strcmp(hbuf, "f27help") == 0,
              "102: re-queried GetCommandString(64) hr=0x%lx cch=%u", (unsigned long)hr, g_f27_dfm_cch);

        IContextMenu_QueryContextMenu(cm, hm, 0, 1, 1000, CMF_DEFAULTONLY);
        hbuf[0] = 0;
        g_f27_dfm_cch = 0;
        hr = IContextMenu_GetCommandString(cm, 64, GCS_HELPTEXTA, NULL, hbuf, 64);
        CHECK(hr == E_INVALIDARG && g_f27_dfm_cch == 0 && hbuf[0] == 0,
              "102: CMF_DEFAULTONLY clears stale callback IDs hr=0x%lx cch=%u", (unsigned long)hr, g_f27_dfm_cch);

        /* IContextMenu3::HandleMenuMsg2(WM_MENUCHAR) -> E_FAIL with *pres=0; WM_INITMENUPOPUP -> S_OK */
        IContextMenu3 *cm3 = NULL;
        hr = IContextMenu_QueryInterface(cm, &kIID_IContextMenu3_, (void **)&cm3);
        CHECK(hr == S_OK && cm3 != NULL, "102: QI IContextMenu3");
        if (cm3) {
            LRESULT lr = 123;
            hr = IContextMenu3_HandleMenuMsg2(cm3, WM_MENUCHAR, 0, 0, &lr);
            CHECK(hr == E_FAIL && lr == 0, "102: HandleMenuMsg2(WM_MENUCHAR) hr=0x%lx lr=%ld", (unsigned long)hr, (long)lr);
            lr = 456;
            hr = IContextMenu3_HandleMenuMsg2(cm3, WM_INITMENUPOPUP, 0, 0, &lr);
            CHECK(hr == S_OK && lr == 0, "102: HandleMenuMsg2(WM_INITMENUPOPUP) hr=0x%lx lr=%ld", (unsigned long)hr, (long)lr);
            hr = IContextMenu3_HandleMenuMsg2(cm3, WM_NULL, 0, 0, &lr);
            CHECK(hr == E_NOTIMPL, "102: HandleMenuMsg2(WM_NULL) hr=0x%lx", (unsigned long)hr);
            IContextMenu3_Release(cm3);
        }

        DestroyMenu(hm);
        IContextMenu_Release(cm);
    }

    /* SHELL32_CDefFolderMenu_MergeMenu: popup resource merges, flat non-popup resource rejected */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef UINT (WINAPI *fn_merge)(HINSTANCE, UINT, UINT, QCMINFO *);
    fn_merge pMerge = sh32 ? (fn_merge)(void *)GetProcAddress(sh32, "SHELL32_CDefFolderMenu_MergeMenu") : NULL;
    CHECK(pMerge != NULL, "102: SHELL32_CDefFolderMenu_MergeMenu export");
    if (pMerge) {
        WCHAR exe[MAX_PATH] = { 0 }, tmp[MAX_PATH] = { 0 }, res_path[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp);
        _snwprintf(res_path, MAX_PATH, L"%lsf27_menu_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
        if (CopyFileW(exe, res_path, FALSE)) {
            static const WORD kFlatRes[] = {
                0, 0,
                0x0000, 1, 'A','l','p','h','a', 0,
                0x0080, 2, 'B','e','t','a', 0
            };
            static const WORD kPopupRes[] = {
                0, 0,
                0x0090, 'P', 0, /* MF_POPUP | MF_END */
                0x0000, 1, 'A','l','p','h','a', 0,
                0x0080, 2, 'B','e','t','a', 0
            };
            HANDLE hUpd = BeginUpdateResourceW(res_path, FALSE);
            if (hUpd) {
                UpdateResourceW(hUpd, MAKEINTRESOURCEW(4), MAKEINTRESOURCEW(777),
                                MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), (void *)kFlatRes, sizeof(kFlatRes));
                UpdateResourceW(hUpd, MAKEINTRESOURCEW(4), MAKEINTRESOURCEW(778),
                                MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), (void *)kPopupRes, sizeof(kPopupRes));
                EndUpdateResourceW(hUpd, FALSE);
            }
            HMODULE hRes = LoadLibraryExW(res_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
            CHECK(hRes != NULL, "102: LoadLibraryExW menu resource module");
            if (hRes) {
                HMENU dst = CreatePopupMenu();
                QCMINFO q;
                memset(&q, 0, sizeof(q));
                q.hmenu = dst; q.idCmdFirst = 100; q.idCmdLast = 200;
                UINT r = pMerge(hRes, 777, 0, &q);
                CHECK(r == 0 && GetMenuItemCount(dst) == 0 && q.idCmdFirst == 100,
                      "102: MergeMenu(flat) r=%u cnt=%d next=%u", r, GetMenuItemCount(dst), q.idCmdFirst);
                DestroyMenu(dst);

                dst = CreatePopupMenu();
                memset(&q, 0, sizeof(q));
                q.hmenu = dst; q.idCmdFirst = 100; q.idCmdLast = 200;
                r = pMerge(hRes, 778, 0, &q);
                int cnt = GetMenuItemCount(dst);
                WCHAR txt[32] = { 0 };
                GetMenuStringW(dst, 101, txt, 32, MF_BYCOMMAND);
                CHECK(r == 1 && cnt >= 2 && q.idCmdFirst >= 103 && wcscmp(txt, L"Alpha") == 0,
                      "102: MergeMenu(popup) r=%u cnt=%d next=%u txt='%ls'", r, cnt, q.idCmdFirst, txt);
                DestroyMenu(dst);

                FreeLibrary(hRes);
            }
            DeleteFileW(res_path);
        }
    }
    if (sh32) FreeLibrary(sh32);
    CoTaskMemFree(pidlWin);
    IShellFolder_Release(desk);
}

/* =========================================================================
 * #103: CIDLData(TYMED_FILE) + SHResolveLibrary XML + SHLogILFromFSIL(NULL)
 * ========================================================================= */
static HRESULT write_and_resolve_lib(HRESULT (WINAPI *pResLib)(IShellItem *), const WCHAR *path,
                                     const void *data, DWORD len)
{
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return E_FAIL;
    DWORD wr = 0;
    if (len > 0) WriteFile(fh, data, len, &wr, NULL);
    CloseHandle(fh);
    IShellItem *si = NULL;
    HRESULT hr = SHCreateItemFromParsingName(path, NULL, &IID_IShellItem, (void **)&si);
    if (SUCCEEDED(hr) && si) {
        hr = pResLib(si);
        IShellItem_Release(si);
    }
    DeleteFileW(path);
    return hr;
}

static void test_bug103_pidl_and_library(void)
{
    /* 103a: CIDLDataObject::SetData(TYMED_FILE) -> E_OUTOFMEMORY, GetData -> DV_E_FORMATETC */
    BYTE empty_pidl[2] = { 0, 0 };
    IDataObject *dto = NULL;
    CHECK(CIDLData_CreateFromIDArray((LPCITEMIDLIST)empty_pidl, 0, NULL, &dto) == S_OK && dto != NULL,
          "103a: CIDLData_CreateFromIDArray");
    if (dto) {
        WORD cf_file = (WORD)RegisterClipboardFormatW(L"TT_F27_FILE");
        LPOLESTR fn = (LPOLESTR)CoTaskMemAlloc(64);
        lstrcpyW(fn, L"C:\\Windows\\notepad.exe");
        FORMATETC fef = { cf_file, NULL, DVASPECT_CONTENT, -1, TYMED_FILE };
        STGMEDIUM smf = { 0 };
        smf.tymed = TYMED_FILE;
        smf.lpszFileName = fn;
        HRESULT hr = IDataObject_SetData(dto, &fef, &smf, TRUE);
        CHECK(hr == E_OUTOFMEMORY, "103a: SetData(TYMED_FILE) hr=0x%lx", (unsigned long)hr);
        /* Caller still owns fn since SetData failed */
        CHECK(wcscmp(fn, L"C:\\Windows\\notepad.exe") == 0, "103a: caller retains lpszFileName");
        CoTaskMemFree(fn);
        STGMEDIUM outf = { 0 };
        CHECK(IDataObject_GetData(dto, &fef, &outf) == DV_E_FORMATETC, "103a: GetData(TYMED_FILE) -> DV_E_FORMATETC");

        /* HGLOBAL and ISTREAM round-trips still work */
        WORD cf_hg = (WORD)RegisterClipboardFormatW(L"TT_F27_HG");
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        strcpy((char *)GlobalLock(hg), "F27_OK");
        GlobalUnlock(hg);
        FORMATETC feh = { cf_hg, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM smh = { 0 };
        smh.tymed = TYMED_HGLOBAL; smh.hGlobal = hg;
        CHECK(IDataObject_SetData(dto, &feh, &smh, FALSE) == E_NOTIMPL, "103a: SetData(fRelease=FALSE) -> E_NOTIMPL");
        CHECK(IDataObject_SetData(dto, &feh, &smh, TRUE) == S_OK, "103a: SetData(HGLOBAL, TRUE) -> S_OK");
        STGMEDIUM outh = { 0 };
        hr = IDataObject_GetData(dto, &feh, &outh);
        if (SUCCEEDED(hr) && outh.tymed == TYMED_HGLOBAL && outh.hGlobal) {
            const char *s = (const char *)GlobalLock(outh.hGlobal);
            CHECK(s && strcmp(s, "F27_OK") == 0, "103a: GetData(HGLOBAL)='%s'", s ? s : "(null)");
            GlobalUnlock(outh.hGlobal);
            ReleaseStgMedium(&outh);
        } else {
            CHECK(0, "103a: GetData(HGLOBAL) hr=0x%lx", (unsigned long)hr);
        }
        IDataObject_Release(dto);
    }

    /* 103b: SHResolveLibrary XML validation */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *fn_reslib)(IShellItem *);
    typedef HRESULT (WINAPI *fn_logil)(const void *, void **);
    typedef LPITEMIDLIST (WINAPI *fn_ord95)(LPCITEMIDLIST);
    fn_reslib pResLib = sh32 ? (fn_reslib)(void *)GetProcAddress(sh32, "SHResolveLibrary") : NULL;
    fn_logil pLogIl = sh32 ? (fn_logil)(void *)GetProcAddress(sh32, "SHELL32_SHLogILFromFSIL") : NULL;
    fn_ord95 pOrd95 = sh32 ? (fn_ord95)(void *)GetProcAddress(sh32, MAKEINTRESOURCEA(95)) : NULL;
    CHECK(pResLib != NULL && pLogIl != NULL && pOrd95 != NULL, "103bc: exports resolved");

    if (pResLib) {
        CHECK(pResLib(NULL) == E_INVALIDARG, "103b: SHResolveLibrary(NULL) -> E_INVALIDARG");
        WCHAR tmp[MAX_PATH] = { 0 }, lp[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmp);
        _snwprintf(lp, MAX_PATH, L"%lsf27_%lu.library-ms", tmp, (unsigned long)GetCurrentProcessId());

        static const char kValid[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">\n"
            "<name>F27</name><version>1</version>"
            "<searchConnectorDescriptionList><searchConnectorDescription>"
            "<simpleLocation><url>C:\\Windows</url></simpleLocation>"
            "</searchConnectorDescription></searchConnectorDescriptionList>"
            "</libraryDescription>\n";
        CHECK(write_and_resolve_lib(pResLib, lp, kValid, (DWORD)strlen(kValid)) == S_OK, "103b: valid UTF-8 library-ms");

        /* Trailing garbage & non-UTF8 bytes after </libraryDescription> succeed (Win11 26100 seeds 9 & 13) */
        BYTE with_junk[512];
        size_t vlen = strlen(kValid);
        memcpy(with_junk, kValid, vlen);
        static const BYTE kJunk[] = { 0xE4, 0x33, 0xE0, 0x14, 0xFF, 0x00, '`', '+' };
        memcpy(with_junk + vlen, kJunk, sizeof(kJunk));
        CHECK(write_and_resolve_lib(pResLib, lp, with_junk, (DWORD)(vlen + sizeof(kJunk))) == S_OK,
              "103b: valid XML + trailing binary junk succeeds");

        /* Comments and CDATA containing "</libraryDescription>" must not truncate valid XML */
        static const char kWithCommentCdata[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!-- </libraryDescription> -->\n"
            "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">\n"
            "<name><![CDATA[</libraryDescription>]]></name>"
            "</libraryDescription>\n";
        CHECK(write_and_resolve_lib(pResLib, lp, kWithCommentCdata, (DWORD)strlen(kWithCommentCdata)) == S_OK,
              "103b: comment + CDATA containing </libraryDescription> succeeds");

        /* Comment/CDATA + trailing non-UTF-8 junk after real </libraryDescription> also succeeds */
        BYTE comment_junk[512];
        size_t clen = strlen(kWithCommentCdata);
        memcpy(comment_junk, kWithCommentCdata, clen);
        memcpy(comment_junk + clen, kJunk, sizeof(kJunk));
        CHECK(write_and_resolve_lib(pResLib, lp, comment_junk, (DWORD)(clen + sizeof(kJunk))) == S_OK,
              "103b: comment + CDATA + trailing binary junk succeeds");

        /* Valid UTF-16LE BOM library-ms */
        static const WCHAR kValidW[] =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
            L"<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">"
            L"<name>W</name></libraryDescription>\n";
        BYTE u16buf[512];
        u16buf[0] = 0xFF; u16buf[1] = 0xFE;
        size_t wbytes = wcslen(kValidW) * sizeof(WCHAR);
        memcpy(u16buf + 2, kValidW, wbytes);
        CHECK(write_and_resolve_lib(pResLib, lp, u16buf, (DWORD)(2 + wbytes)) == S_OK, "103b: valid UTF-16LE library-ms");

        /* Corruptions must fail */
        static const char kBadNs[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009olibrary\"></libraryDescription>";
        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, kBadNs, (DWORD)strlen(kBadNs))), "103b: bad xmlns rejected");

        static const char kMismatch[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\"><name>x</nam></libraryDescription>";
        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, kMismatch, (DWORD)strlen(kMismatch))), "103b: mismatched tag rejected");

        static const char kTrunc[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\"><name>x";
        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, kTrunc, (DWORD)strlen(kTrunc))), "103b: truncated XML rejected");

        static const char kBadRoot[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><other/>";
        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, kBadRoot, (DWORD)strlen(kBadRoot))), "103b: wrong root rejected");

        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, "", 0)), "103b: empty file rejected");

        /* Invalid UTF-8 byte inside XML body rejected */
        char bad_utf8[512];
        memcpy(bad_utf8, kValid, vlen);
        bad_utf8[130] = (char)0xCC;
        CHECK(FAILED(write_and_resolve_lib(pResLib, lp, bad_utf8, (DWORD)vlen)), "103b: invalid UTF-8 inside XML rejected");
    }

    /* 103c: SHELL32_SHLogILFromFSIL(NULL, &out) -> S_OK + out==NULL */
    if (pLogIl && pOrd95) {
        void *outp = (void *)(uintptr_t)0x1234;
        HRESULT hr = pLogIl(NULL, &outp);
        CHECK(hr == S_OK && outp == NULL, "103c: SHLogILFromFSIL(NULL) hr=0x%lx out=%p", (unsigned long)hr, outp);
        CHECK(pLogIl(NULL, NULL) == E_POINTER, "103c: SHLogILFromFSIL(NULL, NULL) -> E_POINTER");
        CHECK(pOrd95(NULL) == NULL, "103c: ord #95 SHLogILFromFSIL(NULL) -> NULL");

        LPITEMIDLIST win_il = ILCreateFromPathW(L"C:\\Windows");
        CHECK(win_il != NULL, "103c: ILCreateFromPathW(C:\\Windows)");
        if (win_il) {
            void *log_il = NULL;
            hr = pLogIl(win_il, &log_il);
            CHECK(hr == S_OK && log_il != NULL && log_il != win_il && ILIsEqual(win_il, (LPCITEMIDLIST)log_il),
                  "103c: SHLogILFromFSIL(valid) hr=0x%lx", (unsigned long)hr);
            if (log_il) CoTaskMemFree(log_il);
            ILFree(win_il);
        }
    }
    if (sh32) FreeLibrary(sh32);
}

/* =========================================================================
 * #104: ThreadUndoManager UndoTo(NULL)/RedoTo(NULL) on empty stack
 * ========================================================================= */
typedef struct F27UndoMgr F27UndoMgr;
typedef struct F27UndoUnit F27UndoUnit;

struct F27UndoMgrVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(F27UndoMgr *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F27UndoMgr *);
    ULONG   (STDMETHODCALLTYPE *Release)(F27UndoMgr *);
    HRESULT (STDMETHODCALLTYPE *Open)(F27UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(F27UndoMgr *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(F27UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *GetOpenParentState)(F27UndoMgr *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *DiscardFrom)(F27UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *UndoTo)(F27UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *RedoTo)(F27UndoMgr *, void *);
    HRESULT (STDMETHODCALLTYPE *EnumUndoable)(F27UndoMgr *, void **);
    HRESULT (STDMETHODCALLTYPE *EnumRedoable)(F27UndoMgr *, void **);
    HRESULT (STDMETHODCALLTYPE *GetLastUndoDescription)(F27UndoMgr *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetLastRedoDescription)(F27UndoMgr *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *Enable)(F27UndoMgr *, BOOL);
};
struct F27UndoMgr { const struct F27UndoMgrVtbl *lpVtbl; };

struct F27UndoUnitVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(F27UndoUnit *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F27UndoUnit *);
    ULONG   (STDMETHODCALLTYPE *Release)(F27UndoUnit *);
    HRESULT (STDMETHODCALLTYPE *Do)(F27UndoUnit *, F27UndoMgr *);
    HRESULT (STDMETHODCALLTYPE *GetDescription)(F27UndoUnit *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetUnitType)(F27UndoUnit *, CLSID *, LONG *);
    HRESULT (STDMETHODCALLTYPE *OnNextAdd)(F27UndoUnit *);
    HRESULT (STDMETHODCALLTYPE *Open)(F27UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *Close)(F27UndoUnit *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Add)(F27UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *FindUnit)(F27UndoUnit *, void *);
    HRESULT (STDMETHODCALLTYPE *GetParentState)(F27UndoUnit *, DWORD *);
};
struct F27UndoUnit {
    const struct F27UndoUnitVtbl *lpVtbl;
    LONG refs;
    const WCHAR *desc;
    int do_cnt;
    int next_cnt;
    F27UndoUnit *inv;
};

static HRESULT STDMETHODCALLTYPE uu_qi(F27UndoUnit *s, REFIID r, void **p) {
    (void)r; if (!p) return E_POINTER; InterlockedIncrement(&s->refs); *p = s; return S_OK;
}
static ULONG STDMETHODCALLTYPE uu_ar(F27UndoUnit *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE uu_rl(F27UndoUnit *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE uu_do(F27UndoUnit *s, F27UndoMgr *m) {
    s->do_cnt++;
    if (s->inv && m) m->lpVtbl->Add(m, s->inv);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE uu_desc(F27UndoUnit *s, BSTR *out) {
    *out = SysAllocString(s->desc);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE uu_type(F27UndoUnit *s, CLSID *c, LONG *id) {
    (void)s; if (c) memset(c, 0, sizeof(*c)); if (id) *id = 1; return S_OK;
}
static HRESULT STDMETHODCALLTYPE uu_ona(F27UndoUnit *s) { s->next_cnt++; return S_OK; }
static HRESULT STDMETHODCALLTYPE uu_open(F27UndoUnit *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE uu_close(F27UndoUnit *s, void *p, BOOL f) { (void)s; (void)p; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE uu_add(F27UndoUnit *s, void *u) { (void)s; (void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE uu_find(F27UndoUnit *s, void *u) { (void)s; (void)u; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE uu_state(F27UndoUnit *s, DWORD *st) { (void)s; *st = 0; return S_OK; }

static const struct F27UndoUnitVtbl g_f27_uu_vt = {
    uu_qi, uu_ar, uu_rl, uu_do, uu_desc, uu_type, uu_ona, uu_open, uu_close, uu_add, uu_find, uu_state
};

static void test_bug104_undo_manager(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *fn_gum)(void **, BOOL);
    fn_gum pGum = sh32 ? (fn_gum)(void *)GetProcAddress(sh32, "SHELL32_SHGetThreadUndoManager") : NULL;
    CHECK(pGum != NULL, "104: SHELL32_SHGetThreadUndoManager export");
    if (!pGum) { if (sh32) FreeLibrary(sh32); return; }

    F27UndoMgr *um = NULL;
    CHECK(pGum((void **)&um, TRUE) == S_OK && um != NULL, "104: SHGetThreadUndoManager");
    if (um) {
        CHECK(um->lpVtbl->DiscardFrom(um, NULL) == S_OK, "104: DiscardFrom(NULL)");
        F27UndoUnit r1 = { &g_f27_uu_vt, 1, L"Redo1", 0, 0, NULL };
        F27UndoUnit u1 = { &g_f27_uu_vt, 1, L"Undo1", 0, 0, NULL };
        F27UndoUnit u2 = { &g_f27_uu_vt, 1, L"Undo2", 0, 0, &r1 };
        r1.inv = &u2;

        /* Empty stacks: UndoTo(NULL)/RedoTo(NULL) -> E_UNEXPECTED; non-NULL unknown -> E_INVALIDARG */
        CHECK(um->lpVtbl->UndoTo(um, NULL) == E_UNEXPECTED, "104: empty UndoTo(NULL) -> E_UNEXPECTED");
        CHECK(um->lpVtbl->RedoTo(um, NULL) == E_UNEXPECTED, "104: empty RedoTo(NULL) -> E_UNEXPECTED");
        CHECK(um->lpVtbl->UndoTo(um, &u1) == E_INVALIDARG, "104: empty UndoTo(u1) -> E_INVALIDARG");
        CHECK(um->lpVtbl->RedoTo(um, &r1) == E_INVALIDARG, "104: empty RedoTo(r1) -> E_INVALIDARG");

        /* Add u1, u2 -> undo both -> 3rd undo returns E_UNEXPECTED */
        CHECK(um->lpVtbl->Add(um, &u1) == S_OK, "104: Add(u1)");
        CHECK(um->lpVtbl->Add(um, &u2) == S_OK && u1.next_cnt == 1, "104: Add(u2) OnNextAdd");
        CHECK(um->lpVtbl->UndoTo(um, NULL) == S_OK && u2.do_cnt == 1, "104: UndoTo(NULL) #1");
        CHECK(um->lpVtbl->UndoTo(um, NULL) == S_OK && u1.do_cnt == 1, "104: UndoTo(NULL) #2");
        CHECK(um->lpVtbl->UndoTo(um, NULL) == E_UNEXPECTED, "104: UndoTo(NULL) #3 empty -> E_UNEXPECTED");

        /* Redo r1 -> 2nd redo returns E_UNEXPECTED */
        CHECK(um->lpVtbl->RedoTo(um, NULL) == S_OK && r1.do_cnt == 1, "104: RedoTo(NULL) #1");
        CHECK(um->lpVtbl->RedoTo(um, NULL) == E_UNEXPECTED, "104: RedoTo(NULL) #2 empty -> E_UNEXPECTED");

        /* Open parent blocks UndoTo/RedoTo with E_UNEXPECTED; Close commits */
        F27UndoUnit par = { &g_f27_uu_vt, 1, L"Par", 0, 0, NULL };
        CHECK(um->lpVtbl->Open(um, &par) == S_OK, "104: Open(par)");
        CHECK(um->lpVtbl->UndoTo(um, NULL) == E_UNEXPECTED, "104: UndoTo while parent open -> E_UNEXPECTED");
        CHECK(um->lpVtbl->Close(um, &par, TRUE) == S_OK, "104: Close(par, TRUE)");
        CHECK(um->lpVtbl->DiscardFrom(um, NULL) == S_OK, "104: final DiscardFrom");
        CHECK(um->lpVtbl->UndoTo(um, NULL) == E_UNEXPECTED, "104: UndoTo after DiscardFrom -> E_UNEXPECTED");
        um->lpVtbl->Release(um);
    }
    if (sh32) FreeLibrary(sh32);
}

/* =========================================================================
 * #105: ASSOCDATA_HASPERUSERASSOC + CLSID_ShellWindows empty selection
 * ========================================================================= */
typedef struct F27AssocElem {
    int ac;
    HKEY hkClass;
    const WCHAR *pszClass;
} F27AssocElem;

static void test_bug105_assoc_and_shellwindows(void)
{
    /* 105a: IQueryAssociations::GetData(ASSOCDATA_HASPERUSERASSOC) */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *fn_assoc)(const F27AssocElem *, ULONG, REFIID, void **);
    fn_assoc pAssoc = sh32 ? (fn_assoc)(void *)GetProcAddress(sh32, "AssocCreateForClasses") : NULL;
    CHECK(pAssoc != NULL, "105a: AssocCreateForClasses export");
    if (pAssoc) {
        DWORD pid = GetCurrentProcessId();
        WCHAR progid[64], cmd_key[160], del_key[128];
        _snwprintf(progid, 64, L"TitF27Assoc_%lu", (unsigned long)pid);
        _snwprintf(cmd_key, 160, L"Software\\Classes\\%ls\\shell\\open\\command", progid);
        _snwprintf(del_key, 128, L"Software\\Classes\\%ls", progid);

        HKEY hk = NULL;
        LONG rr = RegCreateKeyExW(HKEY_CURRENT_USER, cmd_key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        CHECK(rr == ERROR_SUCCESS && hk != NULL, "105a: create HKCU progid");
        if (hk) {
            const WCHAR *cmd = L"\"C:\\f27_app.exe\" \"%1\"";
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);
        }

        /* Multi-class array with MissingProgId -> HKCU progid -> '*' */
        F27AssocElem els[3] = {
            { 2, NULL, L"TitF27MissingProgId_XYZ" },
            { 2, NULL, progid },
            { 9, NULL, NULL }
        };
        IQueryAssociations *qa = NULL;
        HRESULT hr = pAssoc(els, 3, &kIID_IQueryAssoc_, (void **)&qa);
        CHECK(hr == S_OK && qa != NULL, "105a: AssocCreateForClasses(3)");
        if (qa) {
            hr = qa->lpVtbl->GetData(qa, 0, 4 /* ASSOCDATA_HASPERUSERASSOC */, NULL, NULL, NULL);
            CHECK(hr == S_OK, "105a: MultiQA GetData(HASPERUSERASSOC) hr=0x%lx (expected S_OK)", (unsigned long)hr);
            WCHAR buf[128] = { 0 };
            DWORD blen = 128;
            hr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", buf, &blen);
            CHECK(hr == S_OK && wcsstr(buf, L"f27_app.exe") != NULL, "105a: MultiQA GetString='%ls'", buf);
            qa->lpVtbl->Release(qa);
        }

        /* Direct single-class HKCU ProgID -> S_OK */
        F27AssocElem single = { 2, NULL, progid };
        qa = NULL;
        if (pAssoc(&single, 1, &kIID_IQueryAssoc_, (void **)&qa) == S_OK && qa) {
            CHECK(qa->lpVtbl->GetData(qa, 0, 4, NULL, NULL, NULL) == S_OK, "105a: single HKCU HASPERUSERASSOC == S_OK");
            qa->lpVtbl->Release(qa);
        }

        RegDeleteTreeW(HKEY_CURRENT_USER, del_key);

        /* System-only '*' when not overridden in HKCU -> S_FALSE (or E_NO_ASSOC if '*' absent) */
        HKEY hkStar = NULL;
        BOOL has_hkcu_star = (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\*", 0, KEY_READ, &hkStar) == ERROR_SUCCESS);
        if (hkStar) RegCloseKey(hkStar);
        if (!has_hkcu_star) {
            F27AssocElem star = { 9, NULL, NULL };
            qa = NULL;
            if (pAssoc(&star, 1, &kIID_IQueryAssoc_, (void **)&qa) == S_OK && qa) {
                hr = qa->lpVtbl->GetData(qa, 0, 4, NULL, NULL, NULL);
                CHECK(hr == S_FALSE || hr == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION),
                      "105a: system-only '*' HASPERUSERASSOC hr=0x%lx", (unsigned long)hr);
                qa->lpVtbl->Release(qa);
            }
        }

        /* Explorer FileExts UserChoice per-user detection */
        WCHAR ext[64], uc_key[192], fe_del[160], ext_cls[128];
        _snwprintf(ext, 64, L".titf27_%lu", (unsigned long)pid);
        _snwprintf(uc_key, 192, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\%ls\\UserChoice", ext);
        _snwprintf(fe_del, 160, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\%ls", ext);
        _snwprintf(ext_cls, 128, L"Software\\Classes\\%ls", ext);
        hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, uc_key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            RegCloseKey(hk);
        }
        hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, ext_cls, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            RegCloseKey(hk);
        }
        F27AssocElem ext_el = { 2, NULL, ext };
        qa = NULL;
        if (pAssoc(&ext_el, 1, &kIID_IQueryAssoc_, (void **)&qa) == S_OK && qa) {
            CHECK(qa->lpVtbl->GetData(qa, 0, 4, NULL, NULL, NULL) == S_OK, "105a: FileExts UserChoice HASPERUSERASSOC == S_OK");
            qa->lpVtbl->Release(qa);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, fe_del);
        RegDeleteTreeW(HKEY_CURRENT_USER, ext_cls);
    }
    if (sh32) FreeLibrary(sh32);

    /* 105b: CLSID_ShellWindows desktop IShellView::GetItemObject(SVGIO_SELECTION) */
    void *sw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellWindows_, NULL, CLSCTX_LOCAL_SERVER, &kIID_IShellWindows_, &sw);
    CHECK(hr == S_OK && sw != NULL, "105b: CoCreateInstance(CLSID_ShellWindows) hr=0x%lx", (unsigned long)hr);
    if (!sw) return;

    void **swvt = *(void ***)sw;
    VARIANT loc, empty;
    VariantInit(&loc); VariantInit(&empty);
    loc.vt = VT_I4; loc.lVal = 0 /* CSIDL_DESKTOP */;
    LONG hwnd_out = 0;
    IDispatch *desk_disp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, VARIANT *, VARIANT *, int, LONG *, int, IDispatch **))swvt[15])(
        sw, &loc, &empty, 8 /* SWC_DESKTOP */, &hwnd_out, 1 /* SWFO_NEEDDISPATCH */, &desk_disp);
    CHECK(hr == S_OK && desk_disp != NULL, "105b: FindWindowSW(DESKTOP) hr=0x%lx", (unsigned long)hr);
    if (desk_disp) {
        void *sp = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(desk_disp, &kIID_IServiceProvider_, &sp)) && sp) {
            void *sb = NULL;
            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, const GUID *, void **))(*(void ***)sp)[3])(
                    sp, &kSID_STopLevelBrowser_, &kIID_IShellBrowser_, &sb)) && sb) {
                void **sbvt = *(void ***)sb;
                void *sv = NULL;
                if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))sbvt[15])(sb, &sv)) && sv) {
                    void **svvt = *(void ***)sv;
                    void *o_sel = (void *)(uintptr_t)0x1234, *o_all = NULL, *o_bg = NULL;

                    /* Empty selection: SVGIO_SELECTION fails, SVGIO_ALLVIEW & SVGIO_BACKGROUND succeed */
                    HRESULT hsel = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 1, &kIID_IDataObject_, &o_sel);
                    CHECK(hsel == E_FAIL && o_sel == NULL, "105b: empty SVGIO_SELECTION hr=0x%lx o=%p", (unsigned long)hsel, o_sel);
                    if (o_sel) ((ULONG (WINAPI *)(void *))(*(void ***)o_sel)[2])(o_sel);

                    HRESULT hall = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 2, &kIID_IDataObject_, &o_all);
                    CHECK(hall == S_OK && o_all != NULL, "105b: SVGIO_ALLVIEW hr=0x%lx", (unsigned long)hall);
                    if (o_all) ((ULONG (WINAPI *)(void *))(*(void ***)o_all)[2])(o_all);

                    HRESULT hbg = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 0, &IID_IDispatch, &o_bg);
                    CHECK(hbg == S_OK && o_bg != NULL, "105b: SVGIO_BACKGROUND hr=0x%lx", (unsigned long)hbg);
                    if (o_bg) ((ULONG (WINAPI *)(void *))(*(void ***)o_bg)[2])(o_bg);

                    void *o_bad = (void *)(uintptr_t)0x1234;
                    HRESULT hbad = ((HRESULT (WINAPI *)(void *, UINT, const GUID *, void **))svvt[15])(sv, 7, &kIID_IDataObject_, &o_bad);
                    CHECK(hbad == E_INVALIDARG && o_bad == NULL, "105b: invalid SVGIO kind hr=0x%lx", (unsigned long)hbad);
                    ((ULONG (WINAPI *)(void *))svvt[2])(sv);
                }
                ((ULONG (WINAPI *)(void *))sbvt[2])(sb);
            }
            ((ULONG (WINAPI *)(void *))(*(void ***)sp)[2])(sp);
        }
        IDispatch_Release(desk_disp);
    }
    ((ULONG (WINAPI *)(void *))swvt[2])(sw);

    /* In-process SHCreateShellFolderView full selection lifecycle (empty -> E_FAIL, selected -> S_OK, deselected -> E_FAIL) */
    IShellFolder *desk_sf = NULL;
    if (SHGetDesktopFolder(&desk_sf) == S_OK && desk_sf) {
        SFV_CREATE sfvc;
        memset(&sfvc, 0, sizeof(sfvc));
        sfvc.cbSize = sizeof(sfvc);
        sfvc.pshf = desk_sf;
        IShellView *lsv = NULL;
        if (SHCreateShellFolderView(&sfvc, &lsv) == S_OK && lsv) {
            static const GUID kIID_IShellFolderView_ = { 0x37A378C0, 0xF82D, 0x11CE, { 0xAE,0x65,0x08,0x00,0x2B,0x2E,0x12,0x62 } };
            void *sfv = NULL;
            void *o_sel = (void *)(uintptr_t)0x1234;
            CHECK(IShellView_GetItemObject(lsv, SVGIO_SELECTION, &kIID_IDataObject_, &o_sel) == E_FAIL && o_sel == NULL,
                  "105b: local ShellView empty SVGIO_SELECTION -> E_FAIL");
            if (SUCCEEDED(IShellView_QueryInterface(lsv, &kIID_IShellFolderView_, &sfv)) && sfv) {
                LPITEMIDLIST item_il = ILCreateFromPathW(L"C:\\Windows");
                if (item_il) {
                    UINT idx = 99;
                    void **sfvvt = *(void ***)sfv;
                    /* IShellFolderView::AddObject = slot 8 */
                    HRESULT ha = ((HRESULT (WINAPI *)(void *, void *, UINT *))sfvvt[8])(sfv, item_il, &idx);
                    CHECK(ha == S_OK && idx == 0, "105b: local AddObject hr=0x%lx idx=%u", (unsigned long)ha, idx);
                    CHECK(IShellView_SelectItem(lsv, item_il, SVSI_SELECT) == S_OK, "105b: local SelectItem(SELECT)");
                    o_sel = NULL;
                    CHECK(IShellView_GetItemObject(lsv, SVGIO_SELECTION, &kIID_IDataObject_, &o_sel) == S_OK && o_sel != NULL,
                          "105b: local non-empty SVGIO_SELECTION -> S_OK");
                    if (o_sel) ((ULONG (WINAPI *)(void *))(*(void ***)o_sel)[2])(o_sel);
                    CHECK(IShellView_SelectItem(lsv, item_il, SVSI_DESELECT) == S_OK, "105b: local SelectItem(DESELECT)");
                    o_sel = (void *)(uintptr_t)0x1234;
                    CHECK(IShellView_GetItemObject(lsv, SVGIO_SELECTION, &kIID_IDataObject_, &o_sel) == E_FAIL && o_sel == NULL,
                          "105b: local deselected SVGIO_SELECTION -> E_FAIL");
                    ILFree(item_il);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)sfv)[2])(sfv);
            }
            IShellView_Release(lsv);
        }
        IShellFolder_Release(desk_sf);
    }
}

int main(void)
{
    OleInitialize(NULL);
    test_bug101_netaddress();
    test_bug102_context_menu();
    test_bug103_pidl_and_library();
    test_bug104_undo_manager();
    test_bug105_assoc_and_shellwindows();
    OleUninitialize();

    if (g_fail == 0) {
        printf("TEST_FUZZ_F27_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_FUZZ_F27_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
