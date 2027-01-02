/* Regression test for Hunt 46/47 P1/P2 i386 non-LAA <2 GiB pointers, probes & WINDOWPOS padding:
 *   H46-ALC-07: comctl32 pager_state::ret_buf / notify thunk & propsheet page::psp_buf + title_a
 *   H46-ALC-08: urlmon Uri::GetPropertyRaw & version VerQueryValueA fallback/empty
 *   H47-ABI-02: comdlg WM_GETISHELLBROWSER & ntdll RtlGetFunctionTableListHead (<2 GiB singletons)
 *   H47-ABI-03: comdlg/propsheet/tab/user32_window <2 GiB staged SendMessage structs & strings
 *   H47-ABI-04: ntdll RtlConnectToSm / RtlReportExceptionEx / RtlWerpReportException / RtlGuardCheckLongJumpTarget probes
 *   H46-ALC-09: user32_xproc MK_WINDOWPOS & MK_NCCALC zeroed WINDOWPOS tail padding
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <prsht.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---- 1. H46-ALC-08: urlmon IUriPriv::GetPropertyRaw ---- */
typedef struct IUriPrivRawVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *iuri_slots[25];
    HRESULT (WINAPI *GetPropertyRaw)(void *, DWORD, const WCHAR **, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertyLengthRaw)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertyDWORDPriv)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertiesEffect)(void *, DWORD *);
    HRESULT (WINAPI *GetDomainName)(void *, const WCHAR **, DWORD *);
} IUriPrivRawVtbl;

typedef struct IUriPrivRaw { const IUriPrivRawVtbl *lpVtbl; } IUriPrivRaw;

static void test_urlmon_raw(void)
{
    HMODULE mod = LoadLibraryA("urlmon.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    typedef HRESULT (WINAPI *CreateUri_t)(LPCWSTR, DWORD, DWORD_PTR, void **);
    CreateUri_t pCreateUri = (CreateUri_t)GetProcAddress(mod, "CreateUri");
    CHECK(pCreateUri != NULL);
    if (!pCreateUri) return;

    void *uri = NULL;
    HRESULT hr = pCreateUri(L"https://user:pass@example.com:8080/path?q=1#frag", 0x00000001u /* Uri_CREATE_CANONICALIZE */, 0, &uri);
    CHECK(hr == S_OK && ptr_guest_ok(uri));
    if (hr != S_OK || !uri) return;

    static const GUID kIID_IUriPriv = { 0x50295B0C, 0x6B79, 0x4935, { 0xAE, 0xD8, 0x05, 0xD8, 0x0E, 0xC8, 0x6A, 0x60 } };
    IUriPrivRaw *priv = NULL;
    IUriPrivRaw *u = (IUriPrivRaw *)uri;
    hr = u->lpVtbl->QueryInterface(u, &kIID_IUriPriv, (void **)&priv);
    CHECK(hr == S_OK && ptr_guest_ok(priv));
    if (hr == S_OK && priv) {
        const WCHAR *host = NULL;
        DWORD cch = 0;
        hr = priv->lpVtbl->GetPropertyRaw(priv, 6 /* Uri_PROPERTY_HOST */, &host, &cch, 0);
        CHECK(hr == S_OK && ptr_guest_ok(host) && cch == 11 && wcscmp(host, L"example.com") == 0);

        const WCHAR *disp = NULL;
        DWORD disp_len = 0;
        hr = priv->lpVtbl->GetPropertyRaw(priv, 2 /* Uri_PROPERTY_DISPLAY_URI */, &disp, &disp_len, 0x00000001u /* Uri_DISPLAY_NO_FRAGMENT */);
        CHECK(hr == S_OK && ptr_guest_ok(disp) && disp_len > 0 && wcsstr(disp, L"#frag") == NULL);

        const WCHAR *dom = NULL;
        DWORD dom_len = 0;
        hr = priv->lpVtbl->GetDomainName(priv, &dom, &dom_len);
        CHECK(hr == S_OK && ptr_guest_ok(dom) && dom_len == 11 && wcscmp(dom, L"example.com") == 0);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        if (ro) {
            DWORD out_cch = 0;
            const WCHAR *out_p = NULL;
            CHECK(priv->lpVtbl->GetPropertyRaw(priv, 6, (const WCHAR **)ro, &out_cch, 0) == E_POINTER);
            CHECK(priv->lpVtbl->GetPropertyRaw(priv, 6, &out_p, (DWORD *)ro, 0) == E_POINTER);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        priv->lpVtbl->Release(priv);
    }
    u->lpVtbl->Release(u);
}

/* ---- 2. H46-ALC-08: version VerQueryValueA synthetic fallback (no FE2X tail) & empty value ---- */
static size_t align4(size_t n) { return (n + 3u) & ~3u; }

static size_t write_ver_node(uint8_t *buf, size_t off, const WCHAR *key, WORD wType, const WCHAR *val_str, int has_val)
{
    size_t start = off;
    size_t klen = wcslen(key) + 1u;
    WORD vlen = 0;
    if (has_val) vlen = (WORD)(wcslen(val_str) + 1u);
    off += 6;
    memcpy(buf + off, key, klen * sizeof(WCHAR));
    off = align4(off + klen * sizeof(WCHAR));
    if (has_val && vlen) {
        memcpy(buf + off, val_str, vlen * sizeof(WCHAR));
        off += vlen * sizeof(WCHAR);
    }
    WORD total = (WORD)(off - start);
    memcpy(buf + start + 0, &total, 2);
    memcpy(buf + start + 2, &vlen, 2);
    memcpy(buf + start + 4, &wType, 2);
    return off;
}

static void test_version_fallback(void)
{
    HMODULE mod = LoadLibraryA("version.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    typedef BOOL (WINAPI *VerQueryValueA_t)(LPCVOID, LPCSTR, LPVOID *, PUINT);
    VerQueryValueA_t pVerQueryValueA = (VerQueryValueA_t)GetProcAddress(mod, "VerQueryValueA");
    CHECK(pVerQueryValueA != NULL);
    if (!pVerQueryValueA) return;

    /* Build a synthetic UTF-16 VS_VERSIONINFO without an FE2X scratch tail. */
    uint8_t blk[1024];
    memset(blk, 0, sizeof blk);
    size_t root_key_off = 6;
    const WCHAR *k_root = L"VS_VERSION_INFO";
    memcpy(blk + root_key_off, k_root, (wcslen(k_root) + 1u) * 2u);
    size_t sfi_start = align4(root_key_off + (wcslen(k_root) + 1u) * 2u);

    const WCHAR *k_sfi = L"StringFileInfo";
    memcpy(blk + sfi_start + 6, k_sfi, (wcslen(k_sfi) + 1u) * 2u);
    size_t st_start = align4(sfi_start + 6 + (wcslen(k_sfi) + 1u) * 2u);

    const WCHAR *k_st = L"040904b0";
    memcpy(blk + st_start + 6, k_st, (wcslen(k_st) + 1u) * 2u);
    size_t cur = align4(st_start + 6 + (wcslen(k_st) + 1u) * 2u);

    cur = write_ver_node(blk, cur, L"FileDescription", 1, L"GuestSafeVersionValue", 1);
    cur = align4(cur);
    cur = write_ver_node(blk, cur, L"Comments", 1, L"", 0); /* wValueLength == 0 */

    WORD st_len = (WORD)(cur - st_start), zero = 0, one = 1;
    memcpy(blk + st_start + 0, &st_len, 2);
    memcpy(blk + st_start + 2, &zero, 2);
    memcpy(blk + st_start + 4, &one, 2);

    WORD sfi_len = (WORD)(cur - sfi_start);
    memcpy(blk + sfi_start + 0, &sfi_len, 2);
    memcpy(blk + sfi_start + 2, &zero, 2);
    memcpy(blk + sfi_start + 4, &one, 2);

    WORD root_len = (WORD)cur;
    memcpy(blk + 0, &root_len, 2);
    memcpy(blk + 2, &zero, 2);
    memcpy(blk + 4, &zero, 2);

    void *val = NULL;
    UINT len = 0;
    BOOL ok = pVerQueryValueA(blk, "\\StringFileInfo\\040904b0\\FileDescription", &val, &len);
    CHECK(ok && ptr_guest_ok(val) && len == 22 && strcmp((const char *)val, "GuestSafeVersionValue") == 0);

    void *empty1 = NULL, *empty2 = NULL;
    len = 99;
    ok = pVerQueryValueA(blk, "\\StringFileInfo\\040904b0\\Comments", &empty1, &len);
    CHECK(ok && ptr_guest_ok(empty1) && len == 0 && ((const char *)empty1)[0] == '\0');
    /* Verify empty-string singleton survives >8 subsequent fallback queries without overwriting/UAF. */
    for (int i = 0; i < 12; i++) {
        void *v2 = NULL; UINT l2 = 0;
        CHECK(pVerQueryValueA(blk, "\\StringFileInfo\\040904b0\\FileDescription", &v2, &l2) && ptr_guest_ok(v2) && strcmp((const char *)v2, "GuestSafeVersionValue") == 0);
    }
    CHECK(((const char *)empty1)[0] == '\0');
    len = 99;
    ok = pVerQueryValueA(blk, "\\StringFileInfo\\040904b0\\Comments", &empty2, &len);
    CHECK(ok && empty2 == empty1 && len == 0);
}

/* ---- 3. H47-ABI-02 & H47-ABI-04: ntdll RtlGetFunctionTableListHead + faulting out-pointer probes ---- */
static void test_ntdll_rtl(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    if (!nt) return;

    typedef LIST_ENTRY *(WINAPI *RtlGetFunctionTableListHead_t)(void);
    typedef LONG (WINAPI *RtlConnectToSm_t)(const void *, HANDLE, ULONG, HANDLE *);
    typedef LONG (WINAPI *RtlReportExceptionEx_t)(const void *, const void *, ULONG, ULONG64 *, void *);
    typedef LONG (WINAPI *RtlWerpReportException_t)(ULONG, HANDLE, ULONG, HANDLE *, void *, void *);
    typedef void (WINAPI *RtlGuardCheckLongJumpTarget_t)(void *, BOOLEAN, LONG *);

    RtlGetFunctionTableListHead_t pGetFt = (RtlGetFunctionTableListHead_t)GetProcAddress(nt, "RtlGetFunctionTableListHead");
    CHECK(pGetFt != NULL);
    if (pGetFt) {
        LIST_ENTRY *h1 = pGetFt();
        LIST_ENTRY *h2 = pGetFt();
        CHECK(ptr_guest_ok(h1) && h1 == h2);
        if (h1) {
            CHECK(ptr_guest_ok(h1->Flink) && ptr_guest_ok(h1->Blink));
            CHECK(h1->Flink == h1 && h1->Blink == h1);
        }
    }

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && na != NULL);

    RtlConnectToSm_t pSm = (RtlConnectToSm_t)GetProcAddress(nt, "RtlConnectToSm");
    CHECK(pSm != NULL);
    if (pSm && ro && na) {
        CHECK(pSm(NULL, NULL, 0, (HANDLE *)ro) == (LONG)0xC0000005u);
        CHECK(pSm(NULL, NULL, 0, (HANDLE *)na) == (LONG)0xC0000005u);
        HANDLE out_h = (HANDLE)(uintptr_t)0x1234;
        CHECK(pSm(NULL, NULL, 0, &out_h) == (LONG)0xC00000BBu && out_h == NULL);
        CHECK(pSm(NULL, NULL, 0, NULL) == (LONG)0xC00000BBu);
    }

    RtlReportExceptionEx_t pRep = (RtlReportExceptionEx_t)GetProcAddress(nt, "RtlReportExceptionEx");
    CHECK(pRep != NULL);
    if (pRep && ro && na) {
        CHECK(pRep(NULL, NULL, 0, (ULONG64 *)ro, NULL) == (LONG)0xC0000005u);
        CHECK(pRep(NULL, NULL, 0, (ULONG64 *)na, NULL) == (LONG)0xC0000005u);
        ULONG64 id = 0x55555555ULL;
        CHECK(pRep(NULL, NULL, 0, &id, NULL) == 0 && id == 0);
    }

    RtlWerpReportException_t pWerp = (RtlWerpReportException_t)GetProcAddress(nt, "RtlWerpReportException");
    CHECK(pWerp != NULL);
    if (pWerp && ro && na) {
        CHECK(pWerp(0, NULL, 0, (HANDLE *)ro, NULL, NULL) == (LONG)0xC0000005u);
        CHECK(pWerp(0, NULL, 0, (HANDLE *)na, NULL, NULL) == (LONG)0xC0000005u);
        HANDLE ev = (HANDLE)(uintptr_t)0x1234;
        CHECK(pWerp(0, NULL, 0, &ev, NULL, NULL) == 0 && ev == NULL);
    }

    RtlGuardCheckLongJumpTarget_t pGuard = (RtlGuardCheckLongJumpTarget_t)GetProcAddress(nt, "RtlGuardCheckLongJumpTarget");
    CHECK(pGuard != NULL);
    if (pGuard && ro && na) {
        pGuard(NULL, FALSE, (LONG *)ro);
        pGuard(NULL, FALSE, (LONG *)na);
        LONG st = (LONG)0xC0000001u;
        pGuard(NULL, FALSE, &st);
        CHECK(st == 0);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (na) VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 4. H46-ALC-07 + H47-ABI-03: propsheet, pager, tab, comdlg, user32_window ---- */
static int g_psp_addref_ok = 0, g_psp_release_ok = 0, g_psn_ok = 0;

static UINT CALLBACK test_psp_cb(HWND hwnd, UINT uMsg, LPPROPSHEETPAGEA ppsp)
{
    (void)hwnd;
    int ok = ptr_guest_ok(ppsp) && ptr_guest_ok(ppsp->pszTitle) && strcmp(ppsp->pszTitle, "AnsiPageTitle") == 0;
    if (uMsg == PSPCB_ADDREF) g_psp_addref_ok = ok;
    else if (uMsg == PSPCB_RELEASE) g_psp_release_ok = ok;
    return 1;
}

static INT_PTR CALLBACK test_psp_dlgproc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp;
    if (msg == WM_NOTIFY) {
        NMHDR *hdr = (NMHDR *)lp;
        if (ptr_guest_ok(hdr) && hdr->code == (UINT)PSN_SETACTIVE) g_psn_ok = 1;
    }
    return FALSE;
}

#pragma pack(push, 2)
typedef struct MinDlgTmpl {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} MinDlgTmpl;
#pragma pack(pop)

static void test_propsheet(void)
{
    MinDlgTmpl tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.dt.style = WS_CHILD | DS_CONTROL;
    tmpl.dt.cx = 80; tmpl.dt.cy = 40;

    PROPSHEETPAGEA psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE | PSP_USECALLBACK;
    psp.pResource = &tmpl.dt;
    psp.pszTitle = "AnsiPageTitle";
    psp.pfnDlgProc = test_psp_dlgproc;
    psp.pfnCallback = test_psp_cb;

    HPROPSHEETPAGE hpage = CreatePropertySheetPageA(&psp);
    CHECK(hpage != NULL && g_psp_addref_ok);
    if (!hpage) return;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_MODELESS;
    psh.pszCaption = L"TestSheet";
    psh.nPages = 1;
    psh.phpage = &hpage;

    HWND sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL && g_psn_ok);
    if (sheet) DestroyWindow(sheet);
    CHECK(g_psp_release_ok);
}

static int g_pager_calc_ok = 0, g_pager_dtn_ok = 0, g_pager_ttn_ok = 0;
static const char kPagerLongA[] = "PagerLongTooltipText_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_ABCDEFGHIJKLMNO";

static LRESULT CALLBACK pager_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFYFORMAT) return NFR_ANSI;
    if (m == WM_NOTIFY) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr->code == (UINT)-902 /* PGN_CALCSIZE */) {
            if (ptr_guest_ok(hdr)) g_pager_calc_ok = 1;
            return 0;
        }
        if (hdr->code == (UINT)-756 /* DTN_FORMATA */) {
            /* offset of pszFormat & pszDisplay in NMDATETIMEFORMATA */
            size_t fmt_off = sizeof(void *) == 8 ? 24u : 12u;
            size_t disp_off = sizeof(void *) == 8 ? 48u : 32u;
            const char *fmt_a = NULL;
            memcpy(&fmt_a, (const uint8_t *)hdr + fmt_off, sizeof fmt_a);
            if (ptr_guest_ok(fmt_a) && strcmp(fmt_a, "FmtW") == 0) g_pager_dtn_ok = 1;
            const char *ret_a = "DtnAnsiResult";
            memcpy((uint8_t *)hdr + disp_off, &ret_a, sizeof ret_a);
            return 0;
        }
        if (hdr->code == (UINT)-520 /* TTN_GETDISPINFOA */) {
            size_t lp_off = sizeof(void *) == 8 ? 24u : 12u;
            if (ptr_guest_ok(hdr)) g_pager_ttn_ok = 1;
            const char *p = kPagerLongA;
            memcpy((uint8_t *)hdr + lp_off, &p, sizeof p);
            return 0;
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_pager(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = pager_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H46PagerParA";
    RegisterClassA(&wc);
    HWND par = CreateWindowExA(0, "H46PagerParA", "p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL);
    if (!par) return;
    HWND pager = CreateWindowExW(0, L"SysPager", L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 30, par, (HMENU)10, wc.hInstance, NULL);
    CHECK(pager != NULL);
    if (pager) {
        SetWindowPos(pager, NULL, 0, 0, 120, 30, SWP_NOMOVE | SWP_NOZORDER | SWP_FRAMECHANGED);
        CHECK(g_pager_calc_ok);

        /* DTN_FORMATW -> DTN_FORMATA -> ps->ret_buf (<2 GiB) */
        uint8_t dtn[192];
        memset(dtn, 0, sizeof dtn);
        NMHDR *dh = (NMHDR *)dtn;
        dh->hwndFrom = pager; dh->idFrom = 10; dh->code = (UINT)-743;
        size_t fmt_off = sizeof(void *) == 8 ? 24u : 12u;
        size_t disp_off = sizeof(void *) == 8 ? 48u : 32u;
        const WCHAR *wfmt = L"FmtW";
        memcpy(dtn + fmt_off, &wfmt, sizeof wfmt);
        SendMessageW(pager, WM_NOTIFY, 10, (LPARAM)dtn);
        const WCHAR *ret_w = NULL;
        memcpy(&ret_w, dtn + disp_off, sizeof ret_w);
        CHECK(g_pager_dtn_ok && ptr_guest_ok(ret_w) && wcscmp(ret_w, L"DtnAnsiResult") == 0);

        /* TTN_GETDISPINFOW -> TTN_GETDISPINFOA (>80 chars -> ps->ret_buf <2 GiB) */
        uint8_t ttn[224];
        memset(ttn, 0, sizeof ttn);
        NMHDR *th = (NMHDR *)ttn;
        th->hwndFrom = pager; th->idFrom = 10; th->code = (UINT)-530;
        size_t lp_off = sizeof(void *) == 8 ? 24u : 12u;
        SendMessageW(pager, WM_NOTIFY, 10, (LPARAM)ttn);
        const WCHAR *tt_w = NULL;
        memcpy(&tt_w, ttn + lp_off, sizeof tt_w);
        CHECK(g_pager_ttn_ok && ptr_guest_ok(tt_w) && wcslen(tt_w) == strlen(kPagerLongA));

        DestroyWindow(pager);
    }
    DestroyWindow(par);
}

static int g_tab_nm_ok = 0, g_tab_draw_ok = 0, g_tab_key_ok = 0;

static LRESULT CALLBACK tab_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr->code == (UINT)TCN_SELCHANGE && ptr_guest_ok(hdr)) g_tab_nm_ok = 1;
        if (hdr->code == (UINT)TCN_KEYDOWN && ptr_guest_ok(hdr)) g_tab_key_ok = 1;
    } else if (m == WM_DRAWITEM) {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
        if (ptr_guest_ok(di) && di->CtlType == ODT_TAB && ptr_guest_ok((void *)di->itemData)) {
            DWORD v = 0;
            memcpy(&v, (const void *)di->itemData, sizeof v);
            if (v == 0x13572468u) g_tab_draw_ok = 1;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_tab(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = tab_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H46TabParW";
    RegisterClassW(&wc);
    HWND par = CreateWindowExW(0, L"H46TabParW", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 240, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL);
    if (!par) return;
    HWND tab = CreateWindowExW(0, L"SysTabControl32", L"", WS_CHILD | WS_VISIBLE | TCS_OWNERDRAWFIXED | TCS_TOOLTIPS,
                               0, 0, 200, 80, par, (HMENU)20, wc.hInstance, NULL);
    CHECK(tab != NULL);
    if (tab) {
        CHECK(SendMessageW(tab, TCM_SETITEMEXTRA, 16, 0));
        struct { TCITEMHEADERW hdr; DWORD extra[4]; } it;
        memset(&it, 0, sizeof it);
        it.hdr.mask = TCIF_TEXT | TCIF_PARAM;
        it.hdr.pszText = (LPWSTR)L"Tab0";
        it.extra[0] = 0x13572468u;
        CHECK(SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)&it) == 0);
        it.hdr.pszText = (LPWSTR)L"Tab1";
        CHECK(SendMessageW(tab, TCM_INSERTITEMW, 1, (LPARAM)&it) == 1);

        SendMessageW(tab, WM_KEYDOWN, VK_RIGHT, 0);
        CHECK(g_tab_key_ok && g_tab_nm_ok);

        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 200, 80);
        HGDIOBJ old = SelectObject(dc, bmp);
        SendMessageW(tab, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        CHECK(g_tab_draw_ok);

        DestroyWindow(tab);
    }
    DestroyWindow(par);
}

static int g_ofn_nm_ok = 0, g_ofn_sb_ok = 0;

static UINT_PTR CALLBACK test_ofn_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_NOTIFY) {
        OFNOTIFYW *ofn = (OFNOTIFYW *)lp;
        if (ptr_guest_ok(ofn) && ofn->hdr.code == CDN_INITDONE) {
            g_ofn_nm_ok = 1;
            HWND host = GetParent(hdlg);
            if (host) {
                IUriPrivRaw *sb = (IUriPrivRaw *)SendMessageW(host, WM_USER + 7 /* WM_GETISHELLBROWSER */, 0, 0);
                if (ptr_guest_ok(sb)) {
                    static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                    void *unk = NULL;
                    if (sb->lpVtbl->QueryInterface(sb, &kIID_IUnknown, &unk) == S_OK && ptr_guest_ok(unk))
                        g_ofn_sb_ok = 1;
                }
                PostMessageW(host, WM_COMMAND, IDCANCEL, 0);
            }
        }
    }
    return 0;
}

static void test_comdlg(void)
{
    MinDlgTmpl tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.dt.style = WS_CHILD | DS_CONTROL | DS_3DLOOK;
    tmpl.dt.cx = 40; tmpl.dt.cy = 20;

    WCHAR file[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_EXPLORER | OFN_ENABLEHOOK | OFN_ENABLETEMPLATEHANDLE | OFN_NOCHANGEDIR;
    ofn.lpfnHook = test_ofn_hook;
    ofn.hInstance = (HINSTANCE)&tmpl;

    (void)GetOpenFileNameW(&ofn);
    CHECK(g_ofn_nm_ok && g_ofn_sb_ok);
}

static int g_sw_wpc_ok = 0;

static LRESULT CALLBACK sw_test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING) {
        if (ptr_guest_ok((const void *)lp)) g_sw_wpc_ok++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_showwindow_wpc(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sw_test_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H46SwWpcW";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"H46SwWpcW", L"sw", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;
    g_sw_wpc_ok = 0;
    ShowWindow(h, SW_SHOWNA);
    CHECK(g_sw_wpc_ok >= 1);
    DestroyWindow(h);
}

/* ---- 5. H46-ALC-09: cross-process MK_WINDOWPOS & MK_NCCALC zeroed tail padding ---- */
static LRESULT CALLBACK xproc_srv_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING && lp) {
        WINDOWPOS *p = (WINDOWPOS *)lp;
        p->cx = 321;
        return 0;
    }
    if (m == WM_NCCALCSIZE && wp && lp) {
        NCCALCSIZE_PARAMS *ncp = (NCCALCSIZE_PARAMS *)lp;
        if (ncp->lppos) ncp->lppos->cy = 432;
        return 0;
    }
    if (m == WM_APP + 9) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(HWND target)
{
    WINDOWPOS wp;
    memset(&wp, 0xCC, sizeof wp);
    wp.hwnd = target; wp.hwndInsertAfter = NULL;
    wp.x = 1; wp.y = 2; wp.cx = 3; wp.cy = 4; wp.flags = SWP_NOZORDER;
    SendMessageW(target, WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
    CHECK(wp.cx == 321);
    if (sizeof(WINDOWPOS) > offsetof(WINDOWPOS, flags) + sizeof(UINT)) {
        const uint8_t *tail = (const uint8_t *)&wp + offsetof(WINDOWPOS, flags) + sizeof(UINT);
        size_t tlen = sizeof(WINDOWPOS) - (offsetof(WINDOWPOS, flags) + sizeof(UINT));
        for (size_t i = 0; i < tlen; i++) CHECK(tail[i] == 0);
    }

    NCCALCSIZE_PARAMS ncp;
    memset(&ncp, 0, sizeof ncp);
    WINDOWPOS wp2;
    memset(&wp2, 0xCC, sizeof wp2);
    wp2.hwnd = target; wp2.cx = 10; wp2.cy = 20; wp2.flags = 0;
    ncp.lppos = &wp2;
    SendMessageW(target, WM_NCCALCSIZE, TRUE, (LPARAM)&ncp);
    CHECK(wp2.cy == 432);
    if (sizeof(WINDOWPOS) > offsetof(WINDOWPOS, flags) + sizeof(UINT)) {
        const uint8_t *tail = (const uint8_t *)&wp2 + offsetof(WINDOWPOS, flags) + sizeof(UINT);
        size_t tlen = sizeof(WINDOWPOS) - (offsetof(WINDOWPOS, flags) + sizeof(UINT));
        for (size_t i = 0; i < tlen; i++) CHECK(tail[i] == 0);
    }

    PostMessageW(target, WM_APP + 9, 0, 0);
    return g_fails ? 1 : 0;
}

static void test_xproc_windowpos_padding(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = xproc_srv_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H46XprocSrvW";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"H46XprocSrvW", L"srv", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" xproc %llx", exe, (unsigned long long)(uintptr_t)h);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        MSG msg;
        DWORD deadline = GetTickCount() + 15000;
        while (GetTickCount() < deadline) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_QUIT) goto done_pump;
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (WaitForSingleObject(pi.hProcess, 20) == WAIT_OBJECT_0) break;
        }
    done_pump:
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "xproc") == 0) {
        HWND target = (HWND)(uintptr_t)strtoull(argv[2], NULL, 16);
        return run_xproc_child(target);
    }
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_TAB_CLASSES | ICC_PAGESCROLLER_CLASS };
    InitCommonControlsEx(&icc);

    test_urlmon_raw();
    test_version_fallback();
    test_ntdll_rtl();
    test_propsheet();
    test_pager();
    test_tab();
    test_comdlg();
    test_showwindow_wpc();
    test_xproc_windowpos_padding();

    if (g_fails == 0) {
        printf("TEST_H46_P1_ALC_I386_B_1440 OK\n");
        return 0;
    }
    printf("TEST_H46_P1_ALC_I386_B_1440 FAILED (%d)\n", g_fails);
    return 1;
}
