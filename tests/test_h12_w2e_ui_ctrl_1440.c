/*
 * Hunt-12 Wave 2E regression tests (H12G-1, H12G-2, H12G-3, H12G-5, H12G-16,
 * H12G-17, H12G-18, H12G-23, H12G-24, H12G-26):
 *   - H12G-1:  SysLink lone '\r' must not infinite-loop in layout
 *   - H12G-17: SysLink LM_SETITEM / LM_GETITEM must bound reads to szID[48] / szUrl[2084]
 *   - H12G-2:  PathCchStripPrefix must not over-read past tight guard-page buffers
 *   - H12G-3:  Trackbar 64-bit span math and bounded auto-ticks (no signed overflow UB / OOM)
 *   - H12G-5:  HtmlHelpW/A HH_SET_WIN_TYPE / HH_GET_WIN_TYPE off-lock guest I/O
 *   - H12G-24: HtmlHelpW concurrent HH_DISPLAY_TOPIC duplicate-HWND cleanup & HtmlHelpA empty file
 *   - H12G-16: SHGetFileInfoW one-time HIMAGELIST pin (no refcount leak), synchronized read,
 *              small/large count parity, and ExtractIconExW checked index addition
 *   - H12G-18: nonclient WM_NCRBUTTONDOWN -> WM_CONTEXTMENU unsigned MAKELPARAM on negative y
 *   - H12G-23: MonthCal MCM_SETFIRSTDAYOFWEEK handles negative values < -1
 *   - H12G-26: MessageBox copy_text clipboard path
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <htmlhelp.h>
#include <pathcch.h>
#include <shellapi.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    int cbStruct;
    BOOL fUniCodeStrings;
    LPCWSTR pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    LPCWSTR pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    DWORD *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    LPCWSTR pszToc;
    LPCWSTR pszIndex;
    LPCWSTR pszFile;
    LPCWSTR pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[HH_MAX_TABS + 1];
    int cHistory;
    LPCWSTR pszJump1;
    LPCWSTR pszJump2;
    LPCWSTR pszUrlJump1;
    LPCWSTR pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    LPCWSTR pszCustomTabs;
} HH_WINTYPEW_T;
_Static_assert(sizeof(HH_WINTYPEW_T) == sizeof(HH_WINTYPE), "HH_WINTYPEW_T ABI");

static HANDLE activate_cc6(ULONG_PTR *cookie, char *mp_out, size_t mp_cap)
{
    static const char mf_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    char td[MAX_PATH];
    mp_out[0] = 0;
    DWORD tn = GetTempPathA(sizeof(td), td);
    if (tn == 0 || tn >= sizeof(td) - 48) return INVALID_HANDLE_VALUE;
    snprintf(mp_out, mp_cap, "%sh12_w2e_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mp_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    DWORD wr = 0;
    WriteFile(hf, mf_xml, (DWORD)(sizeof(mf_xml) - 1), &wr, NULL);
    CloseHandle(hf);
    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mp_out;
    HANDLE hctx = CreateActCtxA(&ac);
    if (hctx != INVALID_HANDLE_VALUE && !ActivateActCtx(hctx, cookie)) {
        ReleaseActCtx(hctx);
        return INVALID_HANDLE_VALUE;
    }
    return hctx;
}

static char *alloc_guard_pair(void)
{
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return NULL;
    }
    return mem;
}

/* ---- H12G-1 & H12G-17: SysLink lone '\r' and bounded LITEM szID/szUrl ---- */
typedef struct {
    HWND parent;
    int h_single;
    int h_cr;
    int h_tail_cr;
} syslink_cr_ctx;

static DWORD WINAPI syslink_cr_thread(LPVOID p)
{
    syslink_cr_ctx *ctx = (syslink_cr_ctx *)p;
    HWND lp = CreateWindowExW(0, L"STATIC", L"slp", WS_OVERLAPPEDWINDOW,
                              0, 0, 240, 120, NULL, NULL, NULL, NULL);
    if (!lp) return 1;
    HWND sl = CreateWindowExW(0, WC_LINK, L"Line1", WS_CHILD | WS_VISIBLE,
                              0, 0, 200, 60, lp, (HMENU)101, NULL, NULL);
    if (!sl) { DestroyWindow(lp); return 1; }
    ctx->h_single = (int)SendMessageW(sl, LM_GETIDEALHEIGHT, 200, 0);
    SetWindowTextW(sl, L"Line1\rLine2");
    ctx->h_cr = (int)SendMessageW(sl, LM_GETIDEALHEIGHT, 200, 0);
    SetWindowTextW(sl, L"Tail\r");
    ctx->h_tail_cr = (int)SendMessageW(sl, LM_GETIDEALHEIGHT, 200, 0);
    DestroyWindow(sl);
    DestroyWindow(lp);
    return 0;
}

static void test_syslink_h12g1(HWND parent)
{
    syslink_cr_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.parent = parent;
    HANDLE th = CreateThread(NULL, 0, syslink_cr_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread syslink_cr");
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 1500);
    CHECK(w == WAIT_OBJECT_0, "H12G-1 SysLink lone '\\r' hung (wait=%lu)", (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        CHECK(ctx.h_single > 0 && ctx.h_cr > ctx.h_single && ctx.h_tail_cr >= ctx.h_single,
              "H12G-1 SysLink ideal heights single=%d cr=%d tail_cr=%d",
              ctx.h_single, ctx.h_cr, ctx.h_tail_cr);
        CloseHandle(th);
    }
}

static void test_syslink_h12g17(HWND parent)
{
    HWND sl = CreateWindowExW(0, WC_LINK, L"<a href=\"https://a.test\" id=\"x\">link</a>",
                              WS_CHILD | WS_VISIBLE, 0, 0, 200, 40, parent, (HMENU)102, NULL, NULL);
    CHECK(sl != NULL, "CreateWindowExW SysLink H12G-17");
    if (!sl) return;

    char *mem = alloc_guard_pair();
    CHECK(mem != NULL, "alloc_guard_pair H12G-17");
    if (mem) {
        LITEM *it = (LITEM *)(mem + 4096 - sizeof(LITEM));
        memset(it, 0, sizeof(*it));
        it->mask = LIF_ITEMINDEX | LIF_ITEMID | LIF_URL;
        it->iLink = 0;
        for (int i = 0; i < MAX_LINKID_TEXT; i++) it->szID[i] = L'I';
        for (int i = 0; i < L_MAX_URL_LENGTH; i++) it->szUrl[i] = L'U';
        BOOL ok = (BOOL)SendMessageW(sl, LM_SETITEM, 0, (LPARAM)it);
        CHECK(ok == TRUE, "H12G-17 LM_SETITEM full non-NUL szID/szUrl before guard page");

        /* Lookup by 48-char non-NUL szID must NOT bleed into szUrl */
        LITEM q;
        memset(&q, 0, sizeof(q));
        q.mask = LIF_ITEMID | LIF_ITEMINDEX;
        q.iLink = -1;
        for (int i = 0; i < MAX_LINKID_TEXT; i++) q.szID[i] = L'I';
        q.szUrl[0] = L'Z';
        q.szUrl[1] = 0;
        /* Only LIF_ITEMID (no LIF_ITEMINDEX) exercises find() by szID */
        q.mask = LIF_ITEMID | LIF_URL;
        ok = (BOOL)SendMessageW(sl, LM_GETITEM, 0, (LPARAM)&q);
        CHECK(ok == TRUE && q.szUrl[0] == L'U' && q.szUrl[L_MAX_URL_LENGTH - 2] == L'U' &&
              q.szUrl[L_MAX_URL_LENGTH - 1] == 0,
              "H12G-17 LM_GETITEM by full non-NUL szID (ok=%d)", ok);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
    DestroyWindow(sl);
}

/* ---- H12G-2: PathCchStripPrefix tight guard-page bounds + Win11 parity ---- */
static void test_pathcch_h12g2(void)
{
    char *mem = alloc_guard_pair();
    CHECK(mem != NULL, "alloc_guard_pair H12G-2");
    if (mem) {
        /* 2 WCHARs "\\" right before guard page, cch=2 */
        WCHAR *p2 = (WCHAR *)(mem + 4096 - 2 * sizeof(WCHAR));
        p2[0] = L'\\'; p2[1] = L'\\';
        HRESULT hr = PathCchStripPrefix(p2, 2);
        CHECK(hr == S_FALSE, "H12G-2 tight \"\\\\\" cch=2 got 0x%08lx", (unsigned long)hr);

        /* 6 WCHARs "\\?\C:" right before guard page, no NUL, cch=6 */
        WCHAR *p6 = (WCHAR *)(mem + 4096 - 6 * sizeof(WCHAR));
        memcpy(p6, L"\\\\?\\C:", 6 * sizeof(WCHAR));
        hr = PathCchStripPrefix(p6, 6);
        CHECK(hr == E_INVALIDARG, "H12G-2 tight \"\\\\?\\C:\" cch=6 got 0x%08lx", (unsigned long)hr);

        /* 8 WCHARs "\\?\UNC\" right before guard page, no NUL, cch=8 */
        WCHAR *p8 = (WCHAR *)(mem + 4096 - 8 * sizeof(WCHAR));
        memcpy(p8, L"\\\\?\\UNC\\", 8 * sizeof(WCHAR));
        hr = PathCchStripPrefix(p8, 8);
        CHECK(hr == E_INVALIDARG, "H12G-2 tight \"\\\\?\\UNC\\\" cch=8 got 0x%08lx", (unsigned long)hr);

        /* 10 WCHARs "\\?\UNC\ab" right before guard page, no NUL, cch=10 */
        WCHAR *p10 = (WCHAR *)(mem + 4096 - 10 * sizeof(WCHAR));
        memcpy(p10, L"\\\\?\\UNC\\ab", 10 * sizeof(WCHAR));
        hr = PathCchStripPrefix(p10, 10);
        CHECK(hr == E_INVALIDARG, "H12G-2 tight \"\\\\?\\UNC\\ab\" cch=10 got 0x%08lx", (unsigned long)hr);

        /* Valid NUL-terminated "\\?\C:\" (8 WCHARs incl NUL) right before guard page, cch=7 (Win11 wave_1290) */
        WCHAR *p7z = (WCHAR *)(mem + 4096 - 8 * sizeof(WCHAR));
        memcpy(p7z, L"\\\\?\\C:\\", 8 * sizeof(WCHAR));
        hr = PathCchStripPrefix(p7z, 7);
        CHECK(hr == S_OK && wcscmp(p7z, L"C:\\") == 0, "H12G-2 NUL-term cch=7 got 0x%08lx", (unsigned long)hr);

        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* Preserve Win11 wave_1290 & wave_1027 contracts */
    WCHAR buf[MAX_PATH];
    wcscpy(buf, L"\\\\?\\C:\\");
    CHECK(PathCchStripPrefix(buf, 3) == E_INVALIDARG, "H12G-2 wave_1290 cch=3");
    wcscpy(buf, L"\\\\?\\UNC\\");
    CHECK(PathCchStripPrefix(buf, 2) == E_INVALIDARG, "H12G-2 wave_1290 UNC cch=2");
    wcscpy(buf, L"\\\\?\\UNC\\srv\\x");
    CHECK(PathCchStripPrefix(buf, 8) == S_OK && wcscmp(buf, L"\\\\srv\\x") == 0, "H12G-2 UNC exact cch=8");
    wcscpy(buf, L"ab");
    CHECK(SUCCEEDED(PathCchRemoveFileSpec(buf, 2)), "H12G-2 preserve wave_1027 RemoveFileSpec");
}

/* ---- H12G-23: MonthCal MCM_SETFIRSTDAYOFWEEK negative < -1 ---- */
static void test_monthcal_h12g23(HWND parent)
{
    HWND mc = CreateWindowExW(0, MONTHCAL_CLASSW, L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 220, 180, parent, (HMENU)103, NULL, NULL);
    CHECK(mc != NULL, "CreateWindowExW MonthCal");
    if (!mc) return;

    SendMessageW(mc, MCM_SETFIRSTDAYOFWEEK, 0, 3);
    LRESULT r = SendMessageW(mc, MCM_GETFIRSTDAYOFWEEK, 0, 0);
    CHECK(LOWORD(r) == 3 && HIWORD(r) == 1, "H12G-23 set=3 got lo=%u hi=%u", LOWORD(r), HIWORD(r));

    SendMessageW(mc, MCM_SETFIRSTDAYOFWEEK, 0, -2);
    r = SendMessageW(mc, MCM_GETFIRSTDAYOFWEEK, 0, 0);
    CHECK(LOWORD(r) <= 6 && HIWORD(r) == 0, "H12G-23 set=-2 got lo=%u hi=%u", LOWORD(r), HIWORD(r));

    SendMessageW(mc, MCM_SETFIRSTDAYOFWEEK, 0, 2);
    SendMessageW(mc, MCM_SETFIRSTDAYOFWEEK, 0, INT_MIN);
    r = SendMessageW(mc, MCM_GETFIRSTDAYOFWEEK, 0, 0);
    CHECK(LOWORD(r) <= 6 && HIWORD(r) == 0, "H12G-23 set=INT_MIN got lo=%u hi=%u", LOWORD(r), HIWORD(r));

    SendMessageW(mc, MCM_SETFIRSTDAYOFWEEK, 0, 32768);
    r = SendMessageW(mc, MCM_GETFIRSTDAYOFWEEK, 0, 0);
    CHECK(LOWORD(r) == 6 && HIWORD(r) == 1, "H12G-23 set=32768 clamps to 6");

    DestroyWindow(mc);
}

/* ---- H12G-18: nonclient WM_NCRBUTTONDOWN -> WM_CONTEXTMENU unsigned MAKELPARAM ---- */
static int g_nc_ctx_count = 0;
static LPARAM g_nc_ctx_lp = 0;
static HHOOK g_nc_getmsg_hook = NULL;
static POINT g_nc_override_pt = { 0, 0 };
static LRESULT CALLBACK nc_getmsg_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && wp == PM_REMOVE) {
        MSG *m = (MSG *)lp;
        if (m->message == WM_RBUTTONUP || m->message == WM_NCRBUTTONUP)
            m->pt = g_nc_override_pt;
    }
    return CallNextHookEx(g_nc_getmsg_hook, code, wp, lp);
}
static LRESULT CALLBACK nc_neg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) return HTCLIENT;
    if (m == WM_CONTEXTMENU) { g_nc_ctx_count++; g_nc_ctx_lp = lp; return 0; }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_nonclient_h12g18(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = nc_neg_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H12G18NcNeg";
    RegisterClassA(&wc);

    HWND w = CreateWindowExA(0, "H12G18NcNeg", "neg", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, -100, 200, 160, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindowExA H12G-18");
    if (!w) return;

    RECT wr;
    GetWindowRect(w, &wr);
    int cx = (wr.left + wr.right) / 2;
    int cy = wr.top + GetSystemMetrics(SM_CYFRAME) + 2;
    CHECK(cy < 0, "H12G-18 expected negative caption cy, got %d (top=%ld)", cy, (long)wr.top);

    g_nc_override_pt.x = cx;
    g_nc_override_pt.y = cy;
    g_nc_getmsg_hook = SetWindowsHookExA(WH_GETMESSAGE, nc_getmsg_proc, NULL, GetCurrentThreadId());
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    g_nc_ctx_count = 0;
    g_nc_ctx_lp = 0;
    mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);
    DefWindowProcA(w, WM_NCRBUTTONDOWN, HTCAPTION, MAKELPARAM(cx, cy));
    if (g_nc_getmsg_hook) { UnhookWindowsHookEx(g_nc_getmsg_hook); g_nc_getmsg_hook = NULL; }

    LPARAM expect = (LPARAM)(uint32_t)(((uint32_t)(uint16_t)cy << 16) | (uint32_t)(uint16_t)cx);
    CHECK(g_nc_ctx_count == 1 && g_nc_ctx_lp == expect,
          "H12G-18 WM_CONTEXTMENU count=%d lp=0x%llx expect=0x%llx",
          g_nc_ctx_count, (unsigned long long)(uintptr_t)g_nc_ctx_lp, (unsigned long long)(uintptr_t)expect);
    DestroyWindow(w);
}

/* ---- H12G-16: shfileinfo HIMAGELIST pin, small/large parity, ExtractIconExW ---- */
typedef HRESULT (WINAPI *pfn_HimlQI)(HIMAGELIST, const GUID *, void **);
static DWORD WINAPI shfi_worker(LPVOID p)
{
    int idx = (int)(intptr_t)p;
    WCHAR path[64];
    swprintf(path, 64, L"C:\\fake_h12g16_%d.txt", idx);
    for (int i = 0; i < 8; i++) {
        SHFILEINFOW fi;
        memset(&fi, 0, sizeof(fi));
        HIMAGELIST il = (HIMAGELIST)SHGetFileInfoW(path, FILE_ATTRIBUTE_NORMAL, &fi, sizeof(fi),
                                                   SHGFI_SYSICONINDEX | ((i & 1) ? SHGFI_SMALLICON : 0) | SHGFI_USEFILEATTRIBUTES);
        if (!il || fi.iIcon < 0) return 1;
    }
    return 0;
}

static void test_shfileinfo_h12g16(void)
{
    SHFILEINFOW fi;
    memset(&fi, 0, sizeof(fi));
    HIMAGELIST il_s = (HIMAGELIST)SHGetFileInfoW(L"C:\\Windows\\notepad.exe", FILE_ATTRIBUTE_NORMAL, &fi, sizeof(fi),
                                                 SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES);
    HIMAGELIST il_l = (HIMAGELIST)SHGetFileInfoW(L"C:\\Windows\\notepad.exe", FILE_ATTRIBUTE_NORMAL, &fi, sizeof(fi),
                                                 SHGFI_SYSICONINDEX | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES);
    CHECK(il_s != NULL && il_l != NULL, "H12G-16 system image lists");

    HMODULE cc = GetModuleHandleA("comctl32.dll");
    pfn_HimlQI pQI = cc ? (pfn_HimlQI)GetProcAddress(cc, "HIMAGELIST_QueryInterface") : NULL;
    CHECK(pQI != NULL, "H12G-16 HIMAGELIST_QueryInterface export");
    if (il_s && pQI) {
        static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        IUnknown *u1 = NULL, *u2 = NULL;
        HRESULT hr1 = pQI(il_s, &kIUnk, (void **)&u1);
        ULONG r1 = (hr1 == S_OK && u1) ? IUnknown_Release(u1) : 0;
        for (int i = 0; i < 20; i++) {
            SHGetFileInfoW(L"C:\\Windows\\notepad.exe", FILE_ATTRIBUTE_NORMAL, &fi, sizeof(fi),
                           SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES);
        }
        HRESULT hr2 = pQI(il_s, &kIUnk, (void **)&u2);
        ULONG r2 = (hr2 == S_OK && u2) ? IUnknown_Release(u2) : 0;
        CHECK(hr1 == S_OK && hr2 == S_OK && r2 == r1,
              "H12G-16 HIMAGELIST refcount leaked: r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
    }

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, shfi_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 1;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "H12G-16 worker %d failed", i);
        CloseHandle(th[i]);
    }
    if (il_s && il_l) {
        int cs = ImageList_GetImageCount(il_s);
        int cl = ImageList_GetImageCount(il_l);
        CHECK(cs > 0 && cs == cl, "H12G-16 small/large count mismatch: %d vs %d", cs, cl);
    }

    HICON hl[2] = { NULL, NULL }, hs[2] = { NULL, NULL };
    UINT got = ExtractIconExW(L"C:\\Windows\\System32\\shell32.dll", INT_MAX, hl, hs, 2);
    CHECK(got == 0, "H12G-16 ExtractIconExW(INT_MAX, n=2) got %u", got);
}

/* ---- H12G-5 & H12G-24: hhctrl off-lock guest I/O & concurrent HH_DISPLAY_TOPIC ---- */
typedef HWND (WINAPI *pfnHtmlHelpA_t)(HWND, LPCSTR, UINT, DWORD_PTR);
typedef HWND (WINAPI *pfnHtmlHelpW_t)(HWND, LPCWSTR, UINT, DWORD_PTR);

static BOOL CALLBACK count_thread_wins_cb(HWND h, LPARAM lp)
{
    WCHAR cls[32] = { 0 };
    if (GetClassNameW(h, cls, 32) > 0 && _wcsicmp(cls, L"IME") == 0)
        return TRUE;
    (*(int *)lp)++;
    return TRUE;
}

typedef struct {
    pfnHtmlHelpW_t pHelpW;
    HANDLE go_ev;
    HANDLE got_ev;
    HANDLE release_ev;
    WCHAR spec[64];
    HWND out;
    int live_on_thread;
} hh_race_ctx;

static DWORD WINAPI hh_race_thread(LPVOID p)
{
    hh_race_ctx *c = (hh_race_ctx *)p;
    WaitForSingleObject(c->go_ev, 5000);
    c->out = c->pHelpW(NULL, c->spec, HH_DISPLAY_TOPIC, 0);
    c->live_on_thread = 0;
    EnumThreadWindows(GetCurrentThreadId(), count_thread_wins_cb, (LPARAM)&c->live_on_thread);
    SetEvent(c->got_ev);
    /* Stay alive until main inspects results (thread exit auto-destroys thread-owned HWNDs). */
    WaitForSingleObject(c->release_ev, 5000);
    return 0;
}

static void test_hhctrl_h12g5_h12g24(void)
{
    HMODULE hhh = LoadLibraryA("hhctrl.ocx");
    CHECK(hhh != NULL, "LoadLibraryA(hhctrl.ocx)");
    if (!hhh) return;
    pfnHtmlHelpA_t pHelpA = (pfnHtmlHelpA_t)GetProcAddress(hhh, "HtmlHelpA");
    pfnHtmlHelpW_t pHelpW = (pfnHtmlHelpW_t)GetProcAddress(hhh, "HtmlHelpW");
    CHECK(pHelpA && pHelpW, "hhctrl exports");
    if (!pHelpA || !pHelpW) return;

    /* H12G-5: HH_SET_WIN_TYPE W + A with bad string pointer & valid fields, then HH_GET_WIN_TYPE */
    HH_WINTYPEW_T wt;
    memset(&wt, 0, sizeof(wt));
    wt.cbStruct = sizeof(wt);
    wt.fUniCodeStrings = TRUE;
    wt.pszType = L"H12WinW";
    wt.pszCaption = L"SnapCapW";
    wt.pszHome = (LPCWSTR)(uintptr_t)0x1234; /* unreadable guest pointer must be safely handled */
    wt.fsValidMembers = HHWIN_PARAM_NAV_WIDTH;
    wt.iNavWidth = 175;
    pHelpW(NULL, L"test.chm>H12WinW", HH_SET_WIN_TYPE, (DWORD_PTR)&wt);

    HH_WINTYPEW_T *gotW = NULL;
    HWND r = pHelpW(NULL, L"test.chm>H12WinW", HH_GET_WIN_TYPE, (DWORD_PTR)&gotW);
    CHECK(r != (HWND)(INT_PTR)-1 && gotW != NULL && gotW->iNavWidth == 175 &&
          gotW->pszCaption && wcscmp(gotW->pszCaption, L"SnapCapW") == 0,
          "H12G-5 HH_SET/GET_WIN_TYPE W");

    HH_WINTYPE wtA;
    memset(&wtA, 0, sizeof(wtA));
    wtA.cbStruct = sizeof(wtA);
    wtA.pszType = "H12WinA";
    wtA.pszCaption = "SnapCapA";
    wtA.pszHome = (LPCSTR)(uintptr_t)0x1234;
    wtA.fsValidMembers = HHWIN_PARAM_NAV_WIDTH;
    wtA.iNavWidth = 188;
    pHelpA(NULL, "test.chm>H12WinA", HH_SET_WIN_TYPE, (DWORD_PTR)&wtA);

    HH_WINTYPE *gotA = NULL;
    r = pHelpA(NULL, "test.chm>H12WinA", HH_GET_WIN_TYPE, (DWORD_PTR)&gotA);
    CHECK(r != (HWND)(INT_PTR)-1 && gotA != NULL && gotA->iNavWidth == 188 &&
          gotA->pszCaption && strcmp(gotA->pszCaption, "SnapCapA") == 0,
          "H12G-5 HH_SET/GET_WIN_TYPE A");

    /* H12G-24: concurrent HH_DISPLAY_TOPIC must not leak duplicate HWNDs */
    int leaked = 0, distinct_mismatch = 0;
    for (int round = 0; round < 12; round++) {
        HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE rel_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE got_ev[4];
        hh_race_ctx rc[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            got_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
            rc[i].pHelpW = pHelpW;
            rc[i].go_ev = go_ev;
            rc[i].got_ev = got_ev[i];
            rc[i].release_ev = rel_ev;
            swprintf(rc[i].spec, 64, L"test.chm>H12Race%d", round);
            rc[i].out = NULL;
            rc[i].live_on_thread = 0;
            th[i] = CreateThread(NULL, 0, hh_race_thread, &rc[i], 0, NULL);
        }
        Sleep(2);
        SetEvent(go_ev);
        WaitForMultipleObjects(4, got_ev, TRUE, 5000);

        int total_live = 0;
        for (int i = 0; i < 4; i++) {
            CHECK(rc[i].out != NULL, "H12G-24 round %d thread %d got NULL", round, i);
            total_live += rc[i].live_on_thread;
            if (i > 0 && rc[i].out && rc[0].out && rc[i].out != rc[0].out) distinct_mismatch++;
        }
        if (total_live > 1) leaked += (total_live - 1);
        SetEvent(rel_ev);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CloseHandle(got_ev[i]); }
        CloseHandle(go_ev);
        CloseHandle(rel_ev);
        pHelpW(NULL, NULL, HH_CLOSE_ALL, 0);
    }
    CHECK(leaked == 0 && distinct_mismatch == 0,
          "H12G-24 concurrent HH_DISPLAY_TOPIC leaked=%d distinct_mismatch=%d", leaked, distinct_mismatch);
}

/* ---- H12G-26: MessageBox copy_text clipboard path ---- */
static HHOOK g_mb_hook = NULL;
static LRESULT CALLBACK mb_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE) {
        HWND dlg = (HWND)wp;
        SendMessageW(dlg, WM_COPY, 0, 0);
        PostMessageW(dlg, WM_COMMAND, IDOK, 0);
    }
    return CallNextHookEx(g_mb_hook, code, wp, lp);
}

static void test_msgbox_h12g26(void)
{
    SetEnvironmentVariableA("TITANIA_MSGBOX", "dialog");
    g_mb_hook = SetWindowsHookExW(WH_CBT, mb_cbt_proc, NULL, GetCurrentThreadId());
    int r = MessageBoxW(NULL, L"BodyText", L"CapTitle", MB_OK);
    if (g_mb_hook) { UnhookWindowsHookEx(g_mb_hook); g_mb_hook = NULL; }
    SetEnvironmentVariableA("TITANIA_MSGBOX", "auto");
    CHECK(r == IDOK, "H12G-26 MessageBoxW returned %d", r);
    if (OpenClipboard(NULL)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        WCHAR *s = h ? (WCHAR *)GlobalLock(h) : NULL;
        CHECK(s != NULL && wcsstr(s, L"CapTitle") && wcsstr(s, L"BodyText"),
              "H12G-26 WM_COPY clipboard text");
        if (s) GlobalUnlock(h);
        CloseClipboard();
    } else {
        CHECK(0, "H12G-26 OpenClipboard failed");
    }
}

/* ---- H12G-3: Trackbar 64-bit span & bounded auto-ticks ---- */
static void test_trackbar_h12g3(HWND parent)
{
    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"",
                              WS_CHILD | WS_VISIBLE | TBS_AUTOTICKS,
                              0, 0, 220, 30, parent, (HMENU)104, NULL, NULL);
    CHECK(tb != NULL, "CreateWindowExW Trackbar");
    if (!tb) return;

    /* Wide 32-bit span (INT_MIN..INT_MAX) must not signed-overflow or OOM-abort */
    SendMessageW(tb, TBM_SETRANGEMIN, FALSE, (LPARAM)INT_MIN);
    SendMessageW(tb, TBM_SETRANGEMAX, FALSE, (LPARAM)INT_MAX);
    CHECK((LONG)SendMessageW(tb, TBM_GETRANGEMIN, 0, 0) == INT_MIN, "H12G-3 min");
    CHECK((LONG)SendMessageW(tb, TBM_GETRANGEMAX, 0, 0) == INT_MAX, "H12G-3 max");

    LONG expect_page = (LONG)(((int64_t)INT_MAX - (int64_t)INT_MIN) / 5);
    LONG got_page = (LONG)SendMessageW(tb, TBM_GETPAGESIZE, 0, 0);
    CHECK(got_page == expect_page, "H12G-3 page=%ld expect=%ld", (long)got_page, (long)expect_page);

    LRESULT ntics = SendMessageW(tb, TBM_GETNUMTICS, 0, 0);
    CHECK(ntics >= 2 && ntics <= 65538, "H12G-3 bounded ntics=%ld", (long)ntics);

    SendMessageW(tb, TBM_SETPOS, TRUE, 0);
    CHECK((LONG)SendMessageW(tb, TBM_GETPOS, 0, 0) == 0, "H12G-3 pos=0");
    RECT ch = { 0 }, th = { 0 };
    SendMessageW(tb, TBM_GETCHANNELRECT, 0, (LPARAM)&ch);
    SendMessageW(tb, TBM_GETTHUMBRECT, 0, (LPARAM)&th);
    int ch_mid = (ch.left + ch.right) / 2;
    int th_mid = (th.left + th.right) / 2;
    CHECK(abs(th_mid - ch_mid) <= 6, "H12G-3 thumb centered at pos=0: th_mid=%d ch_mid=%d", th_mid, ch_mid);

    /* Verify normal small range still generates exact auto-ticks */
    SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(0, 10));
    SendMessageW(tb, TBM_SETTICFREQ, 2, 0);
    CHECK(SendMessageW(tb, TBM_GETNUMTICS, 0, 0) == 6 &&
          SendMessageW(tb, TBM_GETTIC, 0, 0) == 2 &&
          SendMessageW(tb, TBM_GETTIC, 3, 0) == 8,
          "H12G-3 small range auto-ticks");

    DestroyWindow(tb);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    ULONG_PTR cookie = 0;
    char mp[MAX_PATH];
    HANDLE hctx = activate_cc6(&cookie, mp, sizeof(mp));

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_DATE_CLASSES | ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);

    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW,
                                  0, 0, 320, 240, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "parent window");

    if (!only || !strcmp(only, "h12g23")) test_monthcal_h12g23(parent);
    if (!only || !strcmp(only, "h12g18")) test_nonclient_h12g18();
    if (!only || !strcmp(only, "h12g16")) test_shfileinfo_h12g16();
    if (!only || !strcmp(only, "h12g5") || !strcmp(only, "h12g24")) test_hhctrl_h12g5_h12g24();
    if (!only || !strcmp(only, "h12g26")) test_msgbox_h12g26();
    if (!only || !strcmp(only, "h12g1"))  test_syslink_h12g1(parent);
    if (!only || !strcmp(only, "h12g17")) test_syslink_h12g17(parent);
    if (!only || !strcmp(only, "h12g2"))  test_pathcch_h12g2();
    if (!only || !strcmp(only, "h12g3"))  test_trackbar_h12g3(parent);

    if (parent) DestroyWindow(parent);
    if (hctx != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    if (mp[0]) DeleteFileA(mp);

    if (g_fail == 0) {
        printf("TEST_H12_W2E_UI_CTRL_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H12_W2E_UI_CTRL_1440 FAILED (%d)\n", g_fail);
    fflush(stdout);
    ExitProcess(1);
}
