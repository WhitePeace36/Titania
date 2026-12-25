/* Wave 1433: Win11 10.0.26100 shell32 ordinal-only closure (#76, #160, #177, #187, #197, #206, #211, #212, #643,
 * #646, #648), verification of already-implemented Win11 ordinals (#54, #84, #91, #185, #200-#204), Win11-absent
 * legacy export checks, and i386 stdcall argument pop verification.
 * Prints TEST_P3_SHELL_1433 OK. */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HMODULE hShell32, hShlwapi;
static FARPROC ord(HMODULE m, int n) { return GetProcAddress(m, MAKEINTRESOURCEA(n)); }

typedef struct {
    UINT uSize;
    POINT pt;
    BOOL fNC;
    LPWSTR lpFileList;
    DWORD grfKeyState;
} DRAGINFOW_;

static HDROP make_hdrop_w(int x, int y, BOOL fNC, const WCHAR *f1, const WCHAR *f2)
{
    size_t l1 = wcslen(f1) + 1, l2 = wcslen(f2) + 1;
    size_t bytes = sizeof(DROPFILES) + (l1 + l2 + 1) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
    if (!hg) return NULL;
    BYTE *p = (BYTE *)GlobalLock(hg);
    DROPFILES *df = (DROPFILES *)p;
    df->pFiles = sizeof(DROPFILES);
    df->pt.x = x;
    df->pt.y = y;
    df->fNC = fNC;
    df->fWide = TRUE;
    WCHAR *w = (WCHAR *)(p + sizeof(DROPFILES));
    memcpy(w, f1, l1 * sizeof(WCHAR));
    memcpy(w + l1, f2, l2 * sizeof(WCHAR));
    w[l1 + l2] = 0;
    GlobalUnlock(hg);
    return (HDROP)hg;
}

static HDROP make_hdrop_a(int x, int y, BOOL fNC, const char *f1, const char *f2)
{
    size_t l1 = strlen(f1) + 1, l2 = strlen(f2) + 1;
    size_t bytes = sizeof(DROPFILES) + l1 + l2 + 1;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
    if (!hg) return NULL;
    BYTE *p = (BYTE *)GlobalLock(hg);
    DROPFILES *df = (DROPFILES *)p;
    df->pFiles = sizeof(DROPFILES);
    df->pt.x = x;
    df->pt.y = y;
    df->fNC = fNC;
    df->fWide = FALSE;
    char *s = (char *)(p + sizeof(DROPFILES));
    memcpy(s, f1, l1);
    memcpy(s + l1, f2, l2);
    s[l1 + l2] = 0;
    GlobalUnlock(hg);
    return (HDROP)hg;
}

static void test_drag_query_info(void)
{
    BOOL (WINAPI *pDragQueryInfo)(HDROP, DRAGINFOW_ *) = (void *)ord(hShell32, 76);
    void (WINAPI *pSHFree)(void *) = (void *)GetProcAddress(hShell32, "SHFree");
    CHECK(pDragQueryInfo && pSHFree);
    if (!pDragQueryInfo || !pSHFree) return;

    DRAGINFOW_ di;
    memset(&di, 0, sizeof di);
    CHECK(!pDragQueryInfo(NULL, &di));
    CHECK(!pDragQueryInfo(NULL, NULL));

    HDROP hw = make_hdrop_w(12, 34, TRUE, L"C:\\alpha.txt", L"C:\\beta.txt");
    CHECK(hw != NULL);
    if (hw) {
        di.uSize = 4; /* wrong size */
        CHECK(!pDragQueryInfo(hw, &di));
        CHECK(!pDragQueryInfo(hw, (DRAGINFOW_ *)(ULONG_PTR)16));
        di.uSize = sizeof(di);
        CHECK(pDragQueryInfo(hw, &di));
        CHECK(di.pt.x == 12 && di.pt.y == 34 && di.fNC == TRUE);
        CHECK(di.lpFileList != NULL);
        if (di.lpFileList) {
            CHECK(wcscmp(di.lpFileList, L"C:\\alpha.txt") == 0);
            const WCHAR *second = di.lpFileList + wcslen(di.lpFileList) + 1;
            CHECK(wcscmp(second, L"C:\\beta.txt") == 0);
            CHECK(second[wcslen(second) + 1] == 0);
            pSHFree(di.lpFileList);
        }
        GlobalFree(hw);
    }

    HDROP ha = make_hdrop_a(56, 78, FALSE, "C:\\one.bin", "C:\\two.bin");
    CHECK(ha != NULL);
    if (ha) {
        memset(&di, 0, sizeof di);
        di.uSize = sizeof(di);
        CHECK(pDragQueryInfo(ha, &di));
        CHECK(di.pt.x == 56 && di.pt.y == 78 && di.fNC == FALSE);
        CHECK(di.lpFileList != NULL);
        if (di.lpFileList) {
            CHECK(wcscmp(di.lpFileList, L"C:\\one.bin") == 0);
            const WCHAR *second = di.lpFileList + wcslen(di.lpFileList) + 1;
            CHECK(wcscmp(second, L"C:\\two.bin") == 0);
            CHECK(second[wcslen(second) + 1] == 0);
            pSHFree(di.lpFileList);
        }
        GlobalFree(ha);
    }

    /* Wide HDROP starting with {0, 'A', 0, 0}: leading NUL terminates list immediately */
    {
        size_t bytes = sizeof(DROPFILES) + 4 * sizeof(WCHAR);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
        CHECK(hg != NULL);
        if (hg) {
            BYTE *p = (BYTE *)GlobalLock(hg);
            DROPFILES *df = (DROPFILES *)p;
            df->pFiles = sizeof(DROPFILES);
            df->pt.x = 7; df->pt.y = 8; df->fNC = FALSE; df->fWide = TRUE;
            WCHAR *w = (WCHAR *)(p + sizeof(DROPFILES));
            w[0] = 0; w[1] = L'A'; w[2] = 0; w[3] = 0;
            GlobalUnlock(hg);
            memset(&di, 0, sizeof di);
            di.uSize = sizeof(di);
            CHECK(pDragQueryInfo((HDROP)hg, &di));
            CHECK(di.lpFileList != NULL);
            if (di.lpFileList) {
                CHECK(di.lpFileList[0] == 0 && di.lpFileList[1] == 0);
                pSHFree(di.lpFileList);
            }
            GlobalFree(hg);
        }
    }
}

static void test_net_connection_dialog(void)
{
    DWORD (WINAPI *pNetDlg)(HWND, LPCWSTR, DWORD) = (void *)ord(hShell32, 160);
    CHECK(pNetDlg != NULL);
    if (!pNetDlg) return;
    CHECK(pNetDlg(NULL, NULL, 99) == ERROR_INVALID_PARAMETER);
    CHECK(pNetDlg(NULL, (LPCWSTR)(ULONG_PTR)16, 1) == ERROR_INVALID_PARAMETER);
    CHECK(pNetDlg(NULL, L"\\\\server\\share", 1 /* RESOURCETYPE_DISK */) == 0xFFFFFFFFu);
    CHECK(pNetDlg(NULL, NULL, 2 /* RESOURCETYPE_PRINT */) == 0xFFFFFFFFu);
}

static void test_dad_listview(void)
{
    BOOL (WINAPI *pDadLV)(HWND, POINT) = (void *)ord(hShell32, 177);
    BOOL (WINAPI *pDadSet)(HIMAGELIST, LPPOINT) = (void *)GetProcAddress(hShell32, "DAD_SetDragImage");
    BOOL (WINAPI *pDadEnter)(HWND, POINT) = (void *)GetProcAddress(hShell32, "DAD_DragEnterEx");
    BOOL (WINAPI *pDadMove)(POINT) = (void *)GetProcAddress(hShell32, "DAD_DragMove");
    BOOL (WINAPI *pDadLeave)(void) = (void *)GetProcAddress(hShell32, "DAD_DragLeave");
    CHECK(pDadLV && pDadSet && pDadEnter && pDadMove && pDadLeave);
    if (!pDadLV || !pDadSet || !pDadEnter || !pDadMove || !pDadLeave) return;

    POINT pt = { 5, 6 };
    CHECK(!pDadLV(NULL, pt));
    CHECK(!pDadLV((HWND)(ULONG_PTR)0xdead0, pt));

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(lv != NULL);
    if (lv) {
        CHECK(!pDadLV(lv, pt)); /* empty listview -> FALSE */
        LVITEMW item = { 0 };
        item.mask = LVIF_TEXT | LVIF_STATE;
        item.pszText = L"Item0";
        item.state = LVIS_SELECTED | LVIS_FOCUSED;
        item.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&item) == 0);
        CHECK(pDadLV(lv, pt));
        CHECK(pDadEnter(lv, pt));
        POINT pt2 = { 20, 25 };
        CHECK(pDadMove(pt2));
        CHECK(pDadLeave());
        pDadSet(NULL, NULL); /* end drag cleanly */

        /* Extreme ptOffset must not trigger signed overflow UB */
        POINT ptExtreme = { (LONG)0x80000000u, (LONG)0x7FFFFFFFu };
        CHECK(pDadLV(lv, ptExtreme));
        pDadSet(NULL, NULL);
        DestroyWindow(lv);
    }
}

static void test_il_pseudo_name(void)
{
    BOOL (WINAPI *pPseudo)(LPCITEMIDLIST, LPCITEMIDLIST, LPWSTR, int) = (void *)ord(hShell32, 187);
    CHECK(pPseudo != NULL);
    if (!pPseudo) return;

    WCHAR name[MAX_PATH];
    CHECK(!pPseudo(NULL, NULL, name, 0));
    CHECK(!pPseudo(NULL, NULL, NULL, 0));
    CHECK(!pPseudo((LPCITEMIDLIST)(ULONG_PTR)16, NULL, name, 0));

    LPITEMIDLIST pidl = NULL;
    HRESULT hr = SHGetSpecialFolderLocation(NULL, CSIDL_WINDOWS, &pidl);
    CHECK(SUCCEEDED(hr) && pidl != NULL);
    if (pidl) {
        name[0] = 0;
        CHECK(pPseudo(pidl, NULL, name, 0) && name[0] != 0);
        name[0] = 0;
        CHECK(pPseudo(NULL, pidl, name, 1) && name[0] != 0);
        CHECK(!pPseudo(pidl, NULL, (LPWSTR)(ULONG_PTR)16, 0));
        ILFree(pidl);
    }
}

static void test_link_extra_data(void)
{
    BOOL (WINAPI *pAdd)(void **, const void *) = (void *)ord(hShell32, 206);
    void *(WINAPI *pFind)(void *, DWORD) = (void *)ord(hShlwapi, 22); /* SHFindDataBlock */
    void (WINAPI *pFreeList)(void *) = (void *)ord(hShlwapi, 19);    /* SHFreeDataBlockList */
    CHECK(pAdd && pFind && pFreeList);
    if (!pAdd || !pFind || !pFreeList) return;

    struct { DWORD cbSize; DWORD dwSignature; DWORD payload; } blk1 = { 12, 0xA0001433u, 0xCAFEBABEu };
    struct { DWORD cbSize; DWORD dwSignature; DWORD p1; DWORD p2; } blk2 = { 16, 0xA0001434u, 11, 22 };
    struct { DWORD cbSize; DWORD dwSignature; } bad_small = { 4, 0xA0001435u };

    void *list = NULL;
    CHECK(!pAdd(NULL, &blk1));
    CHECK(!pAdd(&list, NULL));
    CHECK(!pAdd(&list, (const void *)(ULONG_PTR)16));
    CHECK(!pAdd(&list, &bad_small));
    CHECK(pAdd(&list, &blk1) && list != NULL);
    CHECK(pAdd(&list, &blk2));

    DWORD *found1 = (DWORD *)pFind(list, 0xA0001433u);
    DWORD *found2 = (DWORD *)pFind(list, 0xA0001434u);
    CHECK(found1 && found1[0] == 12 && found1[2] == 0xCAFEBABEu);
    CHECK(found2 && found2[0] == 16 && found2[2] == 11 && found2[3] == 22);
    pFreeList(list);

    /* Corrupt *ppData whose cbSize jumps into a PAGE_NOACCESS guard page must return FALSE without faulting */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages) {
        DWORD oldProt = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldProt));
        DWORD *corrupt = (DWORD *)(pages + 4096 - 16);
        corrupt[0] = 64; /* jumps into the PAGE_NOACCESS guard page */
        corrupt[1] = 0xA0001439u;
        void *bad_list = corrupt;
        CHECK(!pAdd(&bad_list, &blk1));
        CHECK(bad_list == corrupt);
        /* Also test cbSize < 8 in existing list */
        corrupt[0] = 4;
        CHECK(!pAdd(&bad_list, &blk1));
        CHECK(bad_list == corrupt);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

static void test_printers_ordinals(void)
{
    /* Win11 26100 (tests/conformance/windows-26100-i386-pops.tsv): shell32 #211 pops 16 bytes (4 stdcall args). */
    LPITEMIDLIST (WINAPI *pGetPidl)(LPCITEMIDLIST, LPCWSTR, ULONG_PTR, ULONG_PTR) = (void *)ord(hShell32, 211);
    LONG (WINAPI *pAddPages)(const void *, void *) = (void *)ord(hShell32, 212);
    CHECK(pGetPidl && pAddPages);
    if (!pGetPidl || !pAddPages) return;

    CHECK(pGetPidl((LPCITEMIDLIST)(ULONG_PTR)16, NULL, 0, 0) == NULL);
    CHECK(pGetPidl(NULL, (LPCWSTR)(ULONG_PTR)16, 0, 0) == NULL);

    LPITEMIDLIST root = pGetPidl(NULL, NULL, 0, 0);
    CHECK(root != NULL);
    LPITEMIDLIST child = pGetPidl(NULL, L"TitaniaPrinter", 0, 0);
    CHECK(child != NULL);
    if (root && child) {
        CHECK(ILGetSize(child) > ILGetSize(root));
        LPITEMIDLIST cloned = pGetPidl(root, NULL, 0, 0);
        CHECK(cloned != NULL && ILIsEqual(root, cloned));
        if (cloned) ILFree(cloned);
    }
    if (root) ILFree(root);
    if (child) ILFree(child);

    HPROPSHEETPAGE pages[8];
    memset(pages, 0, sizeof pages);
    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    CHECK(pAddPages(L"TitaniaPrinter", NULL) == 0);
    CHECK(pAddPages(L"TitaniaPrinter", &psh) == 0); /* dwSize == 0 */
    psh.dwSize = sizeof(psh);
    psh.phpage = pages;
    CHECK(pAddPages(L"TitaniaPrinter", &psh) == 0);
    CHECK(pAddPages((const void *)(ULONG_PTR)16, &psh) == 0);
}

#define WM_TEST_SHCN (WM_APP + 43)
static int g_shcn_got;
static LONG g_shcn_ev;
static HANDLE (WINAPI *pLock)(HANDLE, DWORD, LPITEMIDLIST **, LONG *);
static BOOL (WINAPI *pUnlock)(HANDLE);

static LRESULT CALLBACK shcn_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_TEST_SHCN) {
        g_shcn_got++;
        if (pLock && pUnlock) {
            LPITEMIDLIST *pidls = NULL;
            LONG ev = 0;
            HANDLE lk = pLock((HANDLE)wp, (DWORD)lp, &pidls, &ev);
            if (lk) {
                g_shcn_ev = ev;
                pUnlock(lk);
            }
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_changenotify_and_waitop(void)
{
    void (WINAPI *pRecv)(LONG, UINT, const void *, const void *) = (void *)ord(hShell32, 643);
    BOOL (WINAPI *pRegRecv)(HANDLE, DWORD) = (void *)ord(hShell32, 646);
    void (WINAPI *pWaitOp)(HANDLE, DWORD) = (void *)ord(hShell32, 648);
    void (WINAPI *pDefect)(DWORD) = (void *)ord(hShell32, 197);
    HANDLE (WINAPI *pAllocShared)(const void *, DWORD, DWORD) = (void *)GetProcAddress(hShlwapi, "SHAllocShared");
    BOOL (WINAPI *pFreeShared)(HANDLE, DWORD) = (void *)GetProcAddress(hShlwapi, "SHFreeShared");
    pLock = (void *)GetProcAddress(hShell32, "SHChangeNotification_Lock");
    pUnlock = (void *)GetProcAddress(hShell32, "SHChangeNotification_Unlock");
    CHECK(pRecv && pRegRecv && pWaitOp && pDefect && pAllocShared && pFreeShared && pLock && pUnlock);
    if (!pRecv || !pRegRecv || !pWaitOp || !pDefect || !pAllocShared || !pFreeShared) return;

    pDefect(0);
    pDefect(42);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = shcn_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"p3_shell_1433_shcn";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(L"p3_shell_1433_shcn", L"", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL);
    if (hwnd) {
        SHChangeNotifyEntry ent = { NULL, TRUE };
        ULONG regId = SHChangeNotifyRegister(hwnd, SHCNRF_ShellLevel | SHCNRF_NewDelivery, SHCNE_ASSOCCHANGED, WM_TEST_SHCN, 1, &ent);
        CHECK(regId != 0);
        g_shcn_got = 0;
        g_shcn_ev = 0;
        pRecv(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
        MSG msg;
        for (int i = 0; i < 40 && !g_shcn_got; i++) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            if (!g_shcn_got) Sleep(5);
        }
        CHECK(g_shcn_got == 1 && g_shcn_ev == SHCNE_ASSOCCHANGED);
        CHECK(SHChangeNotifyDeregister(regId));
        DestroyWindow(hwnd);
    }

    DWORD pid = GetCurrentProcessId();
    CHECK(!pRegRecv(NULL, pid));
    pWaitOp(NULL, pid);
    DWORD payload = 0x12345678u;
    HANDLE hs = pAllocShared(&payload, sizeof payload, pid);
    CHECK(hs != NULL);
    if (hs) {
        CHECK(pRegRecv(hs, pid));
        pWaitOp(hs, pid);
        CHECK(pFreeShared(hs, pid));
    }
}

static void test_existing_ordinals_and_win11_absent(void)
{
    /* Verify the 9 already-real Win11 ordinals stay ordinal-only and functional */
    CHECK(ord(hShell32, 54) != NULL && !GetProcAddress(hShell32, "LogoffWindowsDialog"));
    CHECK(ord(hShell32, 84) != NULL && !GetProcAddress(hShell32, "SHIsBadInterfacePtr"));
    CHECK(ord(hShell32, 91) != NULL && !GetProcAddress(hShell32, "SHFindComputer"));
    CHECK(ord(hShell32, 185) != NULL && !GetProcAddress(hShell32, "SHHandleDiskFull"));
    CHECK(ord(hShell32, 200) != NULL && !GetProcAddress(hShell32, "SHLocalAlloc"));
    CHECK(ord(hShell32, 201) != NULL && !GetProcAddress(hShell32, "SHLocalFree"));
    CHECK(ord(hShell32, 202) != NULL && !GetProcAddress(hShell32, "SHLocalReAlloc"));
    CHECK(ord(hShell32, 203) != NULL && !GetProcAddress(hShell32, "AddCommasW"));
    CHECK(ord(hShell32, 204) != NULL && !GetProcAddress(hShell32, "ShortSizeFormatW"));

    /* Verify all 11 newly implemented Win11 ordinals are ordinal-only (not leaked as named exports) */
    static const char *const ord_only_names[] = {
        "DragQueryInfo", "SHNetConnectionDialog", "DAD_SetDragImageFromListView", "ILGetPseudoNameW",
        "SHGlobalDefect", "Link_AddExtraDataSection", "Printers_GetPidl", "Printers_AddPrinterPropPages",
        "SHChangeNotifyReceive", "SHChangeRegistrationReceive", "SHWaitOp_Operate"
    };
    for (unsigned i = 0; i < sizeof ord_only_names / sizeof *ord_only_names; i++)
        CHECK(!GetProcAddress(hShell32, ord_only_names[i]));

    /* Verify Win11-absent legacy exports stay absent */
    static const char *const win11_absent[] = {
        "SheRemoveQuotesA", "SheRemoveQuotesW", "SheShortenPathA", "SheShortenPathW",
        "SheConvertPathW", "SheFullPathA", "SheFullPathW", "SheGetDirExW", "SheGetPathOffsetW",
        "ExtractIconResInfoA", "ExtractIconResInfoW", "FindExeDlgProc", "FixupOptionalComponents",
        "OCInstall", "SHGetFreeDiskSpace", "Shl1632_ThunkData32", "Shl3216_ThunkData32"
    };
    for (unsigned i = 0; i < sizeof win11_absent / sizeof *win11_absent; i++)
        CHECK(!GetProcAddress(hShell32, win11_absent[i]));

    /* Win11 26100 (run13/q1440_exports_{x64,x86}.tsv): #139/#199/#207/#208 are present named exports; #647/#1217 are absent. */
    static const struct { int ord; const char *name; } present_named_ords[] = {
        { 139, "PrintersGetCommand_RunDLLA" },
        { 199, "RealShellExecuteA" },
        { 207, "RealShellExecuteExA" },
        { 208, "RealShellExecuteExW" },
    };
    for (unsigned i = 0; i < sizeof present_named_ords / sizeof *present_named_ords; i++) {
        FARPROC by_ord = ord(hShell32, present_named_ords[i].ord);
        FARPROC by_name = GetProcAddress(hShell32, present_named_ords[i].name);
        CHECK(by_ord != NULL && by_ord == by_name);
    }

    static const int absent_ords[] = { 647, 1217 };
    for (unsigned i = 0; i < sizeof absent_ords / sizeof *absent_ords; i++)
        CHECK(!ord(hShell32, absent_ords[i]));
}

#ifdef __i386__
static void test_i386_arity(void)
{
    unsigned z[4] = { 0, 0, 0, 0 };
    unsigned eax = 0;
    CHECK(abi32_esp_drift(ord(hShell32, 76), z, 2, 0, &eax) == 0 && eax == 0);   /* DragQueryInfo @8 */
    CHECK(abi32_esp_drift(ord(hShell32, 160), z, 3, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER); /* SHNetConnectionDialog @12 */
    CHECK(abi32_esp_drift(ord(hShell32, 177), z, 3, 0, &eax) == 0 && eax == 0);  /* DAD_SetDragImageFromListView(HWND, POINT) @12 */
    CHECK(abi32_esp_drift(ord(hShell32, 187), z, 4, 0, &eax) == 0 && eax == 0);  /* ILGetPseudoNameW @16 */
    CHECK(abi32_esp_drift(ord(hShell32, 197), z, 1, 0, NULL) == 0);              /* SHGlobalDefect @4 */
    CHECK(abi32_esp_drift(ord(hShell32, 206), z, 2, 0, &eax) == 0 && eax == 0);  /* Link_AddExtraDataSection @8 */
    unsigned a211[4] = { 16, 0, 0, 0 };
    CHECK(abi32_esp_drift(ord(hShell32, 211), a211, 4, 0, &eax) == 0 && eax == 0); /* Printers_GetPidl @16 (Win11 26100 pops.tsv) */
    CHECK(abi32_esp_drift(ord(hShell32, 212), z, 2, 0, &eax) == 0 && eax == 0);  /* Printers_AddPrinterPropPages @8 */
    CHECK(abi32_esp_drift(ord(hShell32, 643), z, 4, 0, NULL) == 0);              /* SHChangeNotifyReceive @16 */
    CHECK(abi32_esp_drift(ord(hShell32, 646), z, 2, 0, &eax) == 0 && eax == 0);  /* SHChangeRegistrationReceive @8 */
    CHECK(abi32_esp_drift(ord(hShell32, 648), z, 2, 0, NULL) == 0);              /* SHWaitOp_Operate @8 */
}
#endif

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    hShell32 = LoadLibraryA("shell32.dll");
    hShlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(hShell32 && hShlwapi);
    if (hShell32 && hShlwapi) {
        test_drag_query_info();
        test_net_connection_dialog();
        test_dad_listview();
        test_il_pseudo_name();
        test_link_extra_data();
        test_printers_ordinals();
        test_changenotify_and_waitop();
        test_existing_ordinals_and_win11_absent();
#ifdef __i386__
        test_i386_arity();
#endif
    }
    CoUninitialize();
    if (fails) {
        printf("TEST_P3_SHELL_1433 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_SHELL_1433 OK\n");
    return 0;
}
