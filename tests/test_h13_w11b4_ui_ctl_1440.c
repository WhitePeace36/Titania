/*
 * Regression tests for Hunt-13 Wave 11B-4:
 *   - H13V-8  (src/propsheet.cpp): WM_INITDIALOG bogus lParam, SEH UnwindUndo for
 *             busy/creating/owner/tmpl_buf, non-executable pfnCallback, nPages cap,
 *             PSM_ISDIALOGMESSAGE / WM_NOTIFY lParam probing.
 *   - H13V-13 (src/wintab32.cpp): WTSave / WTGetW / WTSetW / WTMgrCsrButtonMap /
 *             WTMgrCsrPressureBtnMarksEx / WTMgrCsrPressureResponse off-lock probing.
 *   - H13V-22 (src/trayicon.cpp): Shell_NotifyIconGetRect readable/writable probing.
 *   - H13V-23 (src/gamingtcui.cpp, src/ninput.cpp, src/msgbox.cpp): non-executable
 *             callback rejection/guard, gamingtcui queue cap, msgbox WM_INITDIALOG/p probe.
 *   - H13V-25 (src/statusbar.cpp, src/tab.cpp, src/tooltips.cpp): lParam struct/array
 *             probing in SB_*, DrawStatusText*, TCM_HITTEST/TCM_ADJUSTRECT, TTM_*.
 *   - H13V-26 (src/syslink.cpp): SysLinkAccessible::QueryInterface pointer probes & refcount.
 *   - H13V-27 (src/kbdlayout.cpp): LoadKeyboardLayoutW sanity (nothrow make_layout).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define _WIN32_IE 0x0600
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <shellapi.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SB_SETBORDERS
#define SB_SETBORDERS (WM_USER + 5)
#endif

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper (same pattern as tests/callback_exceptions_1440.c) ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG hits;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->hits);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->hits);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *alloc_page(DWORD prot)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0xCC, 4096);
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, prot, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ---- Minimal in-memory dialog template for PropertySheet pages ---- */
static const WORD g_page_tmpl[] = {
    /* DLGTEMPLATE: style (WS_CHILD|DS_CONTROL), dwExtendedStyle, cdit, x, y, cx, cy, menu, class, title */
    0x0400, 0x4000, 0x0000, 0x0000,
    0, 0, 0, 120, 80,
    0, 0, 'P', 0
};

static INT_PTR CALLBACK dummy_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)m; (void)wp; (void)lp;
    return FALSE;
}

static volatile LONG g_psp_create_calls;
static volatile LONG g_psp_raise_once;
static UINT CALLBACK raising_page_cb(HWND hwnd, UINT msg, LPPROPSHEETPAGEW psp)
{
    (void)hwnd; (void)psp;
    if (msg == PSPCB_CREATE) {
        InterlockedIncrement(&g_psp_create_calls);
        if (InterlockedExchange(&g_psp_raise_once, 0))
            RaiseException(0xE0001440u, 0, 0, NULL);
        return 1;
    }
    return 1;
}

static int CALLBACK raising_sheet_cb(HWND hwnd, UINT msg, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (msg == PSCB_INITIALIZED)
        RaiseException(0xE0001441u, 0, 0, NULL);
    return 0;
}

struct psm_sel_arg { HWND sheet; int idx; };
static void do_psm_setcursel(void *p)
{
    struct psm_sel_arg *a = (struct psm_sel_arg *)p;
    SendMessageW(a->sheet, PSM_SETCURSEL, (WPARAM)a->idx, 0);
}

static void do_modal_propsheet(void *p)
{
    PropertySheetW((const PROPSHEETHEADERW *)p);
}

static volatile LONG g_owner_raise_on_enable;
static LRESULT CALLBACK raise_on_enable_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENABLE && wp == TRUE && InterlockedExchange(&g_owner_raise_on_enable, 0))
        RaiseException(0xE0001443u, 0, 0, NULL);
    return DefWindowProcW(h, m, wp, lp);
}

static volatile LONG g_release_raise_once;
static UINT CALLBACK release_raising_page_cb(HWND hwnd, UINT msg, LPPROPSHEETPAGEW psp)
{
    (void)hwnd; (void)psp;
    if (msg == PSPCB_RELEASE && InterlockedExchange(&g_release_raise_once, 0))
        RaiseException(0xE0001444u, 0, 0, NULL);
    return 1;
}

static void CALLBACK close_modal_sheet_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    HWND d = FindWindowW(L"#32770", L"H13V-8 Modal Exit SEH");
    if (!d) return;
    KillTimer(NULL, id);
    PostMessageW(d, PSM_PRESSBUTTON, PSBTN_OK, 0);
}

static LRESULT CALLBACK cbt_reject_dialog(int code, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (code == HCBT_CREATEWND) {
        WCHAR cls[32] = { 0 };
        if (GetClassNameW((HWND)wp, cls, 32) && !wcscmp(cls, L"#32770"))
            return 1;   /* refuse dialog creation -> property_sheet takes cleanup_dead_sheet path */
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

/* ==== 1. H13V-8: propsheet.cpp ==== */
static void test_propsheet(void *noaccess, void *ro_page, void *rw_data)
{
    /* 1a. Uncapped nPages must fail cleanly with -1 */
    PROPSHEETHEADERW hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.dwSize = sizeof hdr;
    hdr.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
    hdr.nPages = 0x10000000u;
    hdr.ppsp = (const PROPSHEETPAGEW *)noaccess;
    INT_PTR r = PropertySheetW(&hdr);
    CHECK(r == -1, "H13V-8 PropertySheetW uncapped nPages returned %Id (expected -1)", r);

    /* 1b. Non-executable page pfnCallback must be rejected without jumping to NX memory */
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USECALLBACK;
    psp.pResource = (LPCDLGTEMPLATEW)g_page_tmpl;
    psp.pfnDlgProc = dummy_dlgproc;
    psp.pfnCallback = (LPFNPSPCALLBACKW)rw_data;
    HPROPSHEETPAGE hBadPg = CreatePropertySheetPageW(&psp);
    CHECK(hBadPg == NULL, "H13V-8 CreatePropertySheetPageW with non-exec pfnCallback should fail");
    if (hBadPg) DestroyPropertySheetPage(hBadPg);

    /* 1c. Non-executable sheet pfnCallback must be rejected */
    psp.dwFlags = PSP_DLGINDIRECT;
    psp.pfnCallback = NULL;
    HPROPSHEETPAGE hGoodPg = CreatePropertySheetPageW(&psp);
    CHECK(hGoodPg != NULL, "H13V-8 CreatePropertySheetPageW valid");
    if (hGoodPg) {
        memset(&hdr, 0, sizeof hdr);
        hdr.dwSize = sizeof hdr;
        hdr.dwFlags = PSH_MODELESS | PSH_USECALLBACK;
        hdr.nPages = 1;
        hdr.phpage = &hGoodPg;
        hdr.pfnCallback = (PFNPROPSHEETCALLBACK)rw_data;
        r = PropertySheetW(&hdr);
        CHECK(r == -1, "H13V-8 PropertySheetW non-exec pfnCallback returned %Id (expected -1)", r);
        DestroyPropertySheetPage(hGoodPg);
    }

    /* 1d. Modeless sheet: bogus WM_INITDIALOG, PSM_ISDIALOGMESSAGE/WM_NOTIFY probe, SEH creating unwind */
    PROPSHEETPAGEW pages[2];
    memset(pages, 0, sizeof pages);
    pages[0].dwSize = sizeof pages[0];
    pages[0].dwFlags = PSP_DLGINDIRECT;
    pages[0].pResource = (LPCDLGTEMPLATEW)g_page_tmpl;
    pages[0].pfnDlgProc = dummy_dlgproc;

    pages[1].dwSize = sizeof pages[1];
    pages[1].dwFlags = PSP_DLGINDIRECT | PSP_USECALLBACK;
    pages[1].pResource = (LPCDLGTEMPLATEW)g_page_tmpl;
    pages[1].pfnDlgProc = dummy_dlgproc;
    pages[1].pfnCallback = raising_page_cb;

    g_psp_create_calls = 0;
    g_psp_raise_once = 0;

    memset(&hdr, 0, sizeof hdr);
    hdr.dwSize = sizeof hdr;
    hdr.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
    hdr.pszCaption = L"H13V-8 Sheet";
    hdr.nPages = 2;
    hdr.ppsp = pages;
    HWND hSheet = (HWND)PropertySheetW(&hdr);
    CHECK(hSheet != NULL && IsWindow(hSheet), "H13V-8 modeless PropertySheetW created");
    if (hSheet && IsWindow(hSheet)) {
        /* Bogus WM_INITDIALOG lParam must not crash or corrupt */
        LRESULT lr = SendMessageW(hSheet, WM_INITDIALOG, 0, (LPARAM)0x1234);
        CHECK(lr == 0, "H13V-8 bogus WM_INITDIALOG returned %Id", lr);

        /* PSM_ISDIALOGMESSAGE with PAGE_NOACCESS MSG* must return FALSE without crash */
        lr = SendMessageW(hSheet, PSM_ISDIALOGMESSAGE, 0, (LPARAM)noaccess);
        CHECK(lr == 0, "H13V-8 PSM_ISDIALOGMESSAGE noaccess returned %Id", lr);

        /* WM_NOTIFY with PAGE_NOACCESS NMHDR* must not crash */
        lr = SendMessageW(hSheet, WM_NOTIFY, 0, (LPARAM)noaccess);
        CHECK(lr == 0, "H13V-8 WM_NOTIFY noaccess returned %Id", lr);

        /* SEH unwind inside PSPCB_CREATE: must clean s->creating and s->busy so page 1 can still be created */
        g_psp_raise_once = 1;
        struct seh_node sn = { 0, 0 };
        struct psm_sel_arg sel = { hSheet, 1 };
        int caught = seh_call(do_psm_setcursel, &sel, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u,
              "H13V-8 SEH from PSPCB_CREATE caught=%d code=0x%lx", caught, (unsigned long)sn.code);

        /* Retry selecting page 1: must succeed (not wedged in s->creating!) */
        SendMessageW(hSheet, PSM_SETCURSEL, 1, 0);
        HWND curPg = (HWND)SendMessageW(hSheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        HWND pg1 = (HWND)SendMessageW(hSheet, PSM_INDEXTOHWND, 1, 0);
        CHECK(pg1 != NULL && curPg == pg1 && g_psp_create_calls == 2,
              "H13V-8 page 1 created after SEH unwind (pg1=%p cur=%p calls=%ld)",
              (void *)pg1, (void *)curPg, (long)g_psp_create_calls);

        DestroyWindow(hSheet);
        CHECK(!IsWindow(hSheet), "H13V-8 modeless sheet destroyed cleanly");
    }

    /* 1e. Modal sheet SEH unwind during PSCB_INITIALIZED must re-enable owner window */
    HWND hOwner = CreateWindowExW(0, L"STATIC", L"H13V-8 Owner", WS_OVERLAPPEDWINDOW,
                                  0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hOwner != NULL && IsWindowEnabled(hOwner), "H13V-8 owner created enabled");
    if (hOwner) {
        memset(&hdr, 0, sizeof hdr);
        hdr.dwSize = sizeof hdr;
        hdr.dwFlags = PSH_PROPSHEETPAGE | PSH_USECALLBACK;
        hdr.hwndParent = hOwner;
        hdr.pszCaption = L"H13V-8 Modal";
        hdr.nPages = 1;
        hdr.ppsp = &pages[0];
        hdr.pfnCallback = raising_sheet_cb;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(do_modal_propsheet, &hdr, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u,
              "H13V-8 modal PSCB_INITIALIZED SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(IsWindowEnabled(hOwner), "H13V-8 modal owner re-enabled after SEH unwind");
        DestroyWindow(hOwner);
    }

    /* 1f. R1 review F2: modal exit SEH in owner WM_ENABLE(TRUE) keeps u_sheet armed; surviving HWND tears down cleanly */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = raise_on_enable_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"H13V8EnableRaiseOwner";
        RegisterClassW(&wc);
        HWND hOwn2 = CreateWindowExW(0, wc.lpszClassName, L"Own2", WS_OVERLAPPEDWINDOW,
                                     0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        CHECK(hOwn2 != NULL, "H13V-8 F2 owner created");
        if (hOwn2) {
            g_owner_raise_on_enable = 1;
            memset(&hdr, 0, sizeof hdr);
            hdr.dwSize = sizeof hdr;
            hdr.dwFlags = PSH_PROPSHEETPAGE;
            hdr.hwndParent = hOwn2;
            hdr.pszCaption = L"H13V-8 Modal Exit SEH";
            hdr.nPages = 1;
            hdr.ppsp = &pages[0];
            UINT_PTR tid = SetTimer(NULL, 0, 20, close_modal_sheet_timer);
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(do_modal_propsheet, &hdr, &sn);
            if (tid) KillTimer(NULL, tid);
            CHECK(caught == 1 && sn.code == 0xE0001443u,
                  "H13V-8 F2 WM_ENABLE SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            HWND surv = FindWindowW(L"#32770", L"H13V-8 Modal Exit SEH");
            if (surv) {
                DestroyWindow(surv);
                CHECK(!IsWindow(surv), "H13V-8 F2 surviving modal sheet destroyed cleanly");
            }
            DestroyWindow(hOwn2);
        }
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
    }

    /* 1g. R1 review F2: cleanup_dead_sheet SEH in PSPCB_RELEASE (when dialog creation is refused)
     * deletes s & header_bmp BEFORE destroy_page runs, with u_sheet ended cleanly. */
    {
        PROPSHEETPAGEW rel_pg;
        memset(&rel_pg, 0, sizeof rel_pg);
        rel_pg.dwSize = sizeof rel_pg;
        rel_pg.dwFlags = PSP_DLGINDIRECT | PSP_USECALLBACK;
        rel_pg.pResource = (LPCDLGTEMPLATEW)g_page_tmpl;
        rel_pg.pfnDlgProc = dummy_dlgproc;
        rel_pg.pfnCallback = release_raising_page_cb;
        g_release_raise_once = 1;
        memset(&hdr, 0, sizeof hdr);
        hdr.dwSize = sizeof hdr;
        hdr.dwFlags = PSH_PROPSHEETPAGE;
        hdr.pszCaption = L"H13V-8 CBT Reject";
        hdr.nPages = 1;
        hdr.ppsp = &rel_pg;
        HHOOK hh = SetWindowsHookExW(WH_CBT, cbt_reject_dialog, NULL, GetCurrentThreadId());
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(do_modal_propsheet, &hdr, &sn);
        if (hh) UnhookWindowsHookEx(hh);
        CHECK(caught == 1 && sn.code == 0xE0001444u,
              "H13V-8 F2 cleanup_dead_sheet PSPCB_RELEASE SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    }
    (void)ro_page;
}

/* ==== 2. H13V-13: wintab32.cpp ==== */
typedef HANDLE HCTX_;
typedef HANDLE HMGR_;
typedef struct {
    WCHAR lcName[40];
    UINT lcOptions, lcStatus, lcLocks, lcMsgBase, lcDevice, lcPktRate;
    DWORD lcPktData, lcPktMode, lcMoveMask, lcBtnDnMask, lcBtnUpMask;
    LONG lcInOrgX, lcInOrgY, lcInOrgZ, lcInExtX, lcInExtY, lcInExtZ;
    LONG lcOutOrgX, lcOutOrgY, lcOutOrgZ, lcOutExtX, lcOutExtY, lcOutExtZ;
    DWORD lcSensX, lcSensY, lcSensZ;
    BOOL lcSysMode;
    int lcSysOrgX, lcSysOrgY, lcSysExtX, lcSysExtY;
    DWORD lcSysSensX, lcSysSensY;
} LOGCONTEXTW_;

static void test_wintab32(void *noaccess, void *ro_page)
{
    HMODULE wt = LoadLibraryW(L"wintab32.dll");
    CHECK(wt != NULL, "LoadLibraryW wintab32.dll");
    if (!wt) return;
    UINT (WINAPI *pWTInfoW)(UINT, UINT, LPVOID) = (void *)GetProcAddress(wt, "WTInfoW");
    HCTX_ (WINAPI *pWTOpenW)(HWND, LOGCONTEXTW_ *, BOOL) = (void *)GetProcAddress(wt, "WTOpenW");
    BOOL (WINAPI *pWTClose)(HCTX_) = (void *)GetProcAddress(wt, "WTClose");
    BOOL (WINAPI *pWTSave)(HCTX_, LPVOID) = (void *)GetProcAddress(wt, "WTSave");
    BOOL (WINAPI *pWTGetW)(HCTX_, LOGCONTEXTW_ *) = (void *)GetProcAddress(wt, "WTGetW");
    BOOL (WINAPI *pWTSetW)(HCTX_, LOGCONTEXTW_ *) = (void *)GetProcAddress(wt, "WTSetW");
    HMGR_ (WINAPI *pWTMgrOpen)(HWND, UINT) = (void *)GetProcAddress(wt, "WTMgrOpen");
    BOOL (WINAPI *pWTMgrClose)(HMGR_) = (void *)GetProcAddress(wt, "WTMgrClose");
    BOOL (WINAPI *pBtnMap)(HMGR_, UINT, BYTE *, BYTE *) = (void *)GetProcAddress(wt, "WTMgrCsrButtonMap");
    BOOL (WINAPI *pMarksEx)(HMGR_, UINT, UINT *, UINT *) = (void *)GetProcAddress(wt, "WTMgrCsrPressureBtnMarksEx");
    BOOL (WINAPI *pResp)(HMGR_, UINT, UINT *, UINT *) = (void *)GetProcAddress(wt, "WTMgrCsrPressureResponse");
    CHECK(pWTInfoW && pWTOpenW && pWTClose && pWTSave && pWTGetW && pWTSetW &&
          pWTMgrOpen && pWTMgrClose && pBtnMap && pMarksEx && pResp, "wintab32 exports");
    if (!pWTInfoW || !pWTOpenW || !pWTSave || !pBtnMap || !pMarksEx || !pResp) return;

    LOGCONTEXTW_ lc;
    memset(&lc, 0, sizeof lc);
    pWTInfoW(3 /* WTI_DEFCONTEXT */, 0, &lc);
    HCTX_ hctx = pWTOpenW(NULL, &lc, TRUE);
    CHECK(hctx != NULL, "WTOpenW");
    if (hctx) {
        CHECK(!pWTSave(hctx, ro_page), "H13V-13 WTSave PAGE_READONLY -> FALSE");
        CHECK(!pWTSave(hctx, noaccess), "H13V-13 WTSave PAGE_NOACCESS -> FALSE");
        CHECK(!pWTGetW(hctx, (LOGCONTEXTW_ *)ro_page), "H13V-13 WTGetW PAGE_READONLY -> FALSE");
        CHECK(!pWTSetW(hctx, (LOGCONTEXTW_ *)noaccess), "H13V-13 WTSetW PAGE_NOACCESS -> FALSE");
        BYTE blob[512];
        memset(blob, 0, sizeof blob);
        CHECK(pWTSave(hctx, blob), "H13V-13 WTSave valid buffer -> TRUE");
        pWTClose(hctx);
    }

    HMGR_ hmgr = pWTMgrOpen(NULL, 0);
    CHECK(hmgr != NULL, "WTMgrOpen");
    if (hmgr) {
        CHECK(!pBtnMap(hmgr, 0, (BYTE *)noaccess, NULL), "H13V-13 WTMgrCsrButtonMap noaccess log -> FALSE");
        CHECK(!pBtnMap(hmgr, 0, NULL, (BYTE *)noaccess), "H13V-13 WTMgrCsrButtonMap noaccess sys -> FALSE");
        CHECK(!pMarksEx(hmgr, 0, (UINT *)noaccess, NULL), "H13V-13 WTMgrCsrPressureBtnMarksEx noaccess N -> FALSE");
        CHECK(!pMarksEx(hmgr, 0, NULL, (UINT *)noaccess), "H13V-13 WTMgrCsrPressureBtnMarksEx noaccess T -> FALSE");
        CHECK(!pResp(hmgr, 0, (UINT *)noaccess, NULL), "H13V-13 WTMgrCsrPressureResponse noaccess N -> FALSE");
        CHECK(!pResp(hmgr, 0, NULL, (UINT *)noaccess), "H13V-13 WTMgrCsrPressureResponse noaccess T -> FALSE");

        BYTE lmap[32], smap[32];
        for (int i = 0; i < 32; i++) { lmap[i] = (BYTE)i; smap[i] = (BYTE)(31 - i); }
        UINT nm[2] = { 10, 20 }, tm[2] = { 30, 40 };
        UINT nr[32], tr[32];
        for (int i = 0; i < 32; i++) { nr[i] = (UINT)(i * 3); tr[i] = (UINT)(i * 5); }
        CHECK(pBtnMap(hmgr, 0, lmap, smap), "H13V-13 WTMgrCsrButtonMap valid -> TRUE");
        CHECK(pMarksEx(hmgr, 0, nm, tm), "H13V-13 WTMgrCsrPressureBtnMarksEx valid -> TRUE");
        CHECK(pResp(hmgr, 0, nr, tr), "H13V-13 WTMgrCsrPressureResponse valid -> TRUE");
        pWTMgrClose(hmgr);
    }
    FreeLibrary(wt);
}

/* ==== 3. H13V-22: trayicon.cpp ==== */
static void test_trayicon(void *noaccess, void *ro_page)
{
    NOTIFYICONIDENTIFIER id;
    memset(&id, 0, sizeof id);
    id.cbSize = sizeof id;
    RECT rc = { 1, 2, 3, 4 };
    HRESULT hr = Shell_NotifyIconGetRect((const NOTIFYICONIDENTIFIER *)noaccess, &rc);
    CHECK(hr == E_INVALIDARG, "H13V-22 Shell_NotifyIconGetRect noaccess id -> 0x%lx", (unsigned long)hr);
    hr = Shell_NotifyIconGetRect(&id, (RECT *)ro_page);
    CHECK(hr == E_INVALIDARG, "H13V-22 Shell_NotifyIconGetRect ro rect -> 0x%lx", (unsigned long)hr);

    /* Struct with full cbSize straddling into guard page must return E_INVALIDARG */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc trayicon guard pair");
    if (pair) {
        DWORD old = 0;
        VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &old);
        DWORD *tail = (DWORD *)(pair + 4096 - sizeof(DWORD));
        *tail = sizeof(NOTIFYICONIDENTIFIER);
        hr = Shell_NotifyIconGetRect((const NOTIFYICONIDENTIFIER *)tail, &rc);
        CHECK(hr == E_INVALIDARG, "H13V-22 Shell_NotifyIconGetRect truncated struct -> 0x%lx", (unsigned long)hr);
        VirtualFree(pair, 0, MEM_RELEASE);
    }
}

/* ==== 4. H13V-23: gamingtcui.cpp, ninput.cpp, msgbox.cpp ==== */
static volatile LONG g_gameui_hits;
static void WINAPI valid_game_cb(HRESULT hr, void *ctx)
{
    (void)hr; (void)ctx;
    InterlockedIncrement(&g_gameui_hits);
}
static void WINAPI valid_picker_cb(HRESULT hr, void *ctx, const void *xuids, size_t count)
{
    (void)hr; (void)ctx; (void)xuids; (void)count;
    InterlockedIncrement(&g_gameui_hits);
}

static void test_gamingtcui(void *rw_data)
{
    HMODULE m = LoadLibraryW(L"gamingtcui.dll");
    CHECK(m != NULL, "LoadLibraryW gamingtcui.dll");
    if (!m) return;
    HRESULT (WINAPI *pPicker)(void *, const void *, size_t, const void *, size_t, size_t, size_t, void *, void *) =
        (void *)GetProcAddress(m, "ShowPlayerPickerUI");
    HRESULT (WINAPI *pProfile)(void *, void *, void *) =
        (void *)GetProcAddress(m, "ShowProfileCardUI");
    HRESULT (WINAPI *pPrivUI)(UINT32, void *, void *, void *, void *, void *) =
        (void *)GetProcAddress(m, "CheckGamingPrivilegeWithUI");
    HRESULT (WINAPI *pProc)(BOOL) = (void *)GetProcAddress(m, "ProcessPendingGameUI");
    HRESULT (WINAPI *pCancel)(void) = (void *)GetProcAddress(m, "TryCancelPendingGameUI");
    CHECK(pPicker && pProfile && pPrivUI && pProc && pCancel, "gamingtcui exports");
    if (!pPicker || !pProfile || !pPrivUI || !pProc || !pCancel) return;

    /* Non-executable callback pointers must be rejected with E_INVALIDARG */
    HRESULT hr = pPicker(NULL, NULL, 0, NULL, 0, 0, 0, rw_data, NULL);
    CHECK(hr == E_INVALIDARG, "H13V-23 ShowPlayerPickerUI non-exec cb -> 0x%lx", (unsigned long)hr);
    hr = pProfile(NULL, rw_data, NULL);
    CHECK(hr == E_INVALIDARG, "H13V-23 ShowProfileCardUI non-exec cb -> 0x%lx", (unsigned long)hr);
    hr = pPrivUI(1, NULL, NULL, NULL, rw_data, NULL);
    CHECK(hr == E_INVALIDARG, "H13V-23 CheckGamingPrivilegeWithUI non-exec cb -> 0x%lx", (unsigned long)hr);

    /* Valid callback still runs */
    g_gameui_hits = 0;
    CHECK(pPicker(NULL, NULL, 0, NULL, 0, 0, 0, (void *)valid_picker_cb, NULL) == S_OK, "gamingtcui valid picker");
    CHECK(pProfile(NULL, (void *)valid_game_cb, NULL) == S_OK, "gamingtcui valid profile");
    CHECK(pProc(TRUE) == S_OK && g_gameui_hits == 2, "gamingtcui callbacks ran (%ld)", (long)g_gameui_hits);

    /* Uncapped pending UI queue (b50c67e5d): >4096 items enqueue cleanly and cancel drains all */
    int queued = 0;
    for (int i = 0; i < 4097; i++) {
        HRESULT qhr = pProfile(NULL, (void *)valid_game_cb, NULL);
        if (qhr != S_OK) {
            CHECK(0, "H13V-23 gamingtcui uncapped queue item %d -> 0x%lx", i, (unsigned long)qhr);
            break;
        }
        queued++;
    }
    CHECK(queued == 4097, "H13V-23 gamingtcui uncapped queue count (%d)", queued);
    g_gameui_hits = 0;
    CHECK(pCancel() == S_OK && g_gameui_hits == 4097, "gamingtcui cancel drained (%ld)", (long)g_gameui_hits);
    FreeLibrary(m);
}

static void CALLBACK valid_ninput_cb(void *ctx, const void *out) { (void)ctx; (void)out; }

static void test_ninput(void *rw_data)
{
    HMODULE m = LoadLibraryW(L"ninput.dll");
    CHECK(m != NULL, "LoadLibraryW ninput.dll");
    if (!m) return;
    HRESULT (WINAPI *pCreate)(HANDLE *) = (void *)GetProcAddress(m, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(m, "DestroyInteractionContext");
    HRESULT (WINAPI *pRegCb)(HANDLE, void *, void *) =
        (void *)GetProcAddress(m, "RegisterOutputCallbackInteractionContext");
    CHECK(pCreate && pDestroy && pRegCb, "ninput exports");
    if (!pCreate || !pDestroy || !pRegCb) return;

    HANDLE ic = NULL;
    CHECK(pCreate(&ic) == S_OK && ic != NULL, "CreateInteractionContext");
    if (ic) {
        HRESULT hr = pRegCb(ic, rw_data, NULL);
        CHECK(hr == E_INVALIDARG, "H13V-23 RegisterOutputCallback non-exec -> 0x%lx", (unsigned long)hr);
        hr = pRegCb(ic, (void *)valid_ninput_cb, NULL);
        CHECK(hr == S_OK, "H13V-23 RegisterOutputCallback valid -> 0x%lx", (unsigned long)hr);
        pDestroy(ic);
    }
    FreeLibrary(m);
}

static volatile LONG g_mb_timer_ran;
static void CALLBACK msgbox_drive_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    HWND d = FindWindowW(L"#32770", L"H13V-23 MsgBox");
    if (!d) return;
    KillTimer(NULL, id);
    InterlockedIncrement(&g_mb_timer_ran);
    /* Bogus WM_INITDIALOG on open msgbox must not crash */
    SendMessageW(d, WM_INITDIALOG, 0, (LPARAM)0x1234);
    /* Trigger IDHELP with non-executable lpfnMsgBoxCallback: must not crash! */
    SendMessageW(d, WM_COMMAND, MAKEWPARAM(IDHELP, BN_CLICKED), (LPARAM)GetDlgItem(d, IDHELP));
    /* Close dialog with IDOK */
    SendMessageW(d, WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED), (LPARAM)GetDlgItem(d, IDOK));
}

static void CALLBACK raising_msgbox_help_cb(LPHELPINFO hi)
{
    (void)hi;
    RaiseException(0xE0001442u, 0, 0, NULL);
}

static void CALLBACK msgbox_seh_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    HWND d = FindWindowW(L"#32770", L"H13V-23 MsgBox SEH");
    if (!d) return;
    KillTimer(NULL, id);
    /* Post WM_COMMAND so it runs outside WM_TIMER's DispatchMessageW exception swallow guard */
    PostMessageW(d, WM_COMMAND, MAKEWPARAM(IDHELP, BN_CLICKED), (LPARAM)GetDlgItem(d, IDHELP));
}

static void do_msgbox_indirect(void *p)
{
    MessageBoxIndirectW((const MSGBOXPARAMSW *)p);
}

static void test_msgbox(void *noaccess, void *rw_data)
{
    /* Unreadable MSGBOXPARAMSW* must return 0 cleanly */
    CHECK(MessageBoxIndirectW((const MSGBOXPARAMSW *)noaccess) == 0,
          "H13V-23 MessageBoxIndirectW noaccess -> 0");
    CHECK(MessageBoxIndirectA((const MSGBOXPARAMSA *)noaccess) == 0,
          "H13V-23 MessageBoxIndirectA noaccess -> 0");

    /* Real dialog with non-executable lpfnMsgBoxCallback + WM_COMMAND(IDHELP) */
    MSGBOXPARAMSW p;
    memset(&p, 0, sizeof p);
    p.cbSize = sizeof p;
    p.lpszText = L"Help test";
    p.lpszCaption = L"H13V-23 MsgBox";
    p.dwStyle = MB_OK | MB_HELP;
    p.lpfnMsgBoxCallback = (MSGBOXCALLBACK)rw_data;
    g_mb_timer_ran = 0;
    UINT_PTR tid = SetTimer(NULL, 0, 20, msgbox_drive_timer);
    int ans = MessageBoxIndirectW(&p);
    if (tid) KillTimer(NULL, tid);
    CHECK(g_mb_timer_ran == 1 && ans == IDOK,
          "H13V-23 MessageBoxIndirectW non-exec lpfnMsgBoxCallback (ran=%ld ans=%d)",
          (long)g_mb_timer_ran, ans);

    /* R1 review F1: SEH unwind from lpfnMsgBoxCallback with MB_TASKMODAL must detach BOX_PROP,
     * re-enable disabled thread windows, and allow clean DestroyWindow of any surviving #32770. */
    HWND hTaskWin = CreateWindowExW(0, L"STATIC", L"H13V-23 TaskWin", WS_OVERLAPPEDWINDOW,
                                    0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hTaskWin != NULL && IsWindowEnabled(hTaskWin), "H13V-23 F1 task window created enabled");
    if (hTaskWin) {
        memset(&p, 0, sizeof p);
        p.cbSize = sizeof p;
        p.lpszText = L"Help SEH test";
        p.lpszCaption = L"H13V-23 MsgBox SEH";
        p.dwStyle = MB_OK | MB_HELP | MB_TASKMODAL;
        p.lpfnMsgBoxCallback = raising_msgbox_help_cb;
        tid = SetTimer(NULL, 0, 20, msgbox_seh_timer);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(do_msgbox_indirect, &p, &sn);
        if (tid) KillTimer(NULL, tid);
        CHECK(caught == 1 && sn.code == 0xE0001442u,
              "H13V-23 F1 msgbox help SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(IsWindowEnabled(hTaskWin), "H13V-23 F1 MB_TASKMODAL window re-enabled after SEH unwind");
        HWND surv = FindWindowW(L"#32770", L"H13V-23 MsgBox SEH");
        if (surv) {
            DestroyWindow(surv);
            CHECK(!IsWindow(surv), "H13V-23 F1 surviving msgbox destroyed cleanly (no BOX_PROP UAF)");
        }
        DestroyWindow(hTaskWin);
    }
}

/* ==== 5. H13V-25: statusbar.cpp, tab.cpp, tooltips.cpp ==== */
static void test_comctl_probing(void *noaccess, void *ro_page)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES | ICC_TAB_CLASSES | ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);
    HWND parent = CreateWindowExW(0, L"STATIC", L"H13V-25 Parent", WS_OVERLAPPEDWINDOW,
                                  0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "H13V-25 parent window");
    if (!parent) return;

    /* StatusBar */
    HWND sb = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE,
                              0, 0, 300, 24, parent, (HMENU)201, GetModuleHandleW(NULL), NULL);
    CHECK(sb != NULL, "StatusBar created");
    if (sb) {
        int parts[2] = { 100, -1 };
        CHECK(SendMessageW(sb, SB_SETPARTS, 2, (LPARAM)parts) == TRUE, "SB_SETPARTS valid");
        CHECK(SendMessageW(sb, SB_SETPARTS, 2, (LPARAM)noaccess) == FALSE, "H13V-25 SB_SETPARTS noaccess");
        CHECK(SendMessageW(sb, SB_GETPARTS, 2, (LPARAM)ro_page) == 0, "H13V-25 SB_GETPARTS ro_page");
        CHECK(SendMessageW(sb, SB_GETBORDERS, 0, (LPARAM)ro_page) == FALSE, "H13V-25 SB_GETBORDERS ro_page");
        CHECK(SendMessageW(sb, SB_SETBORDERS, 0, (LPARAM)noaccess) == FALSE, "H13V-25 SB_SETBORDERS noaccess");
        CHECK(SendMessageW(sb, SB_GETRECT, 0, (LPARAM)ro_page) == FALSE, "H13V-25 SB_GETRECT ro_page");
        CHECK(SendMessageW(sb, SB_SETTEXTW, 0, (LPARAM)L"hi") == TRUE, "SB_SETTEXTW valid");
        CHECK(SendMessageW(sb, SB_GETTEXTW, 0, (LPARAM)ro_page) == 0, "H13V-25 SB_GETTEXTW ro_page");

        HDC dc = GetDC(sb);
        RECT rc = { 0, 0, 100, 20 };
        DrawStatusTextW(dc, (const RECT *)noaccess, L"ok", 0);
        DrawStatusTextW(dc, &rc, (const WCHAR *)noaccess, 0);
        DrawStatusTextA(dc, &rc, (const char *)noaccess, 0);
        ReleaseDC(sb, dc);
        DestroyWindow(sb);
    }

    /* Tab control */
    HWND tab = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE,
                               0, 0, 200, 100, parent, (HMENU)202, GetModuleHandleW(NULL), NULL);
    CHECK(tab != NULL, "Tab created");
    if (tab) {
        CHECK(SendMessageW(tab, TCM_HITTEST, 0, (LPARAM)noaccess) == -1, "H13V-25 TCM_HITTEST noaccess");
        CHECK(SendMessageW(tab, TCM_HITTEST, 0, (LPARAM)ro_page) == -1, "H13V-25 TCM_HITTEST ro_page");
        CHECK(SendMessageW(tab, TCM_ADJUSTRECT, TRUE, (LPARAM)ro_page) == -1, "H13V-25 TCM_ADJUSTRECT ro_page");
        CHECK(SendMessageW(tab, TCM_ADJUSTRECT, FALSE, (LPARAM)noaccess) == -1, "H13V-25 TCM_ADJUSTRECT noaccess");
        DestroyWindow(tab);
    }

    /* Tooltips */
    HWND tip = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP,
                               0, 0, 0, 0, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tip != NULL, "Tooltip created");
    if (tip) {
        SendMessageW(tip, TTM_SETTITLEW, 1, (LPARAM)L"TipTitle");
        CHECK(SendMessageW(tip, TTM_SETMARGIN, 0, (LPARAM)noaccess) == 0, "H13V-25 TTM_SETMARGIN noaccess");
        CHECK(SendMessageW(tip, TTM_GETMARGIN, 0, (LPARAM)ro_page) == 0, "H13V-25 TTM_GETMARGIN ro_page");
        CHECK(SendMessageW(tip, TTM_GETTITLE, 0, (LPARAM)ro_page) == 0, "H13V-25 TTM_GETTITLE ro_page");
        TTGETTITLE gt;
        memset(&gt, 0, sizeof gt);
        gt.dwSize = sizeof gt;
        gt.cch = 64;
        gt.pszTitle = (WCHAR *)ro_page;
        CHECK(SendMessageW(tip, TTM_GETTITLE, 0, (LPARAM)&gt) == 0, "H13V-25 TTM_GETTITLE ro pszTitle");
        CHECK(SendMessageW(tip, TTM_WINDOWFROMPOINT, 0, (LPARAM)noaccess) == 0, "H13V-25 TTM_WINDOWFROMPOINT noaccess");
        CHECK(SendMessageW(tip, TTM_NEWTOOLRECTW, 0, (LPARAM)noaccess) == 0, "H13V-25 TTM_NEWTOOLRECTW noaccess");
        CHECK(SendMessageW(tip, TTM_UPDATETIPTEXTW, 0, (LPARAM)noaccess) == 0, "H13V-25 TTM_UPDATETIPTEXTW noaccess");
        CHECK(SendMessageW(tip, TTM_GETTEXTW, 32, (LPARAM)noaccess) == 0, "H13V-25 TTM_GETTEXTW noaccess");
        CHECK(SendMessageW(tip, TTM_RELAYEVENT, 0, (LPARAM)noaccess) == 0, "H13V-25 TTM_RELAYEVENT noaccess");
        DestroyWindow(tip);
    }

    DestroyWindow(parent);
}

/* ==== 6. H13V-26: syslink.cpp (SysLinkAccessible::QueryInterface) ==== */
static const GUID IID_IAccessible_t = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID IID_IOleWindow_t  = { 0x00000114, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_syslink_qi(void *noaccess, void *ro_page)
{
    /* Activate ComCtl32 v6 manifest so SysLink class is registered */
    WCHAR tmp_dir[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(man_path, L"%s\\h13_w11b4_v6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    HANDLE mf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    if (mf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(mf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(mf);
        ACTCTXW ac;
        memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.lpSource = man_path;
        act = CreateActCtxW(&ac);
        if (act != INVALID_HANDLE_VALUE) ActivateActCtx(act, &cookie);
    }

    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);
    HWND parent = CreateWindowExW(0, L"STATIC", L"SLParent", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND sl = parent ? CreateWindowExW(0, L"SysLink", L"<a href=\"https://example.com\">click</a>",
                                       WS_CHILD | WS_VISIBLE, 0, 0, 180, 30, parent, (HMENU)301,
                                       GetModuleHandleW(NULL), NULL) : NULL;
    CHECK(sl != NULL, "H13V-26 SysLink created");
    if (sl) {
        HMODULE oleacc = LoadLibraryW(L"oleacc.dll");
        HRESULT (WINAPI *pObjFromLr)(LRESULT, const GUID *, WPARAM, void **) =
            oleacc ? (void *)GetProcAddress(oleacc, "ObjectFromLresult") : NULL;
        LRESULT lr = SendMessageW(sl, WM_GETOBJECT, 0, (LPARAM)OBJID_CLIENT);
        IUnknown *unk = NULL;
        if (pObjFromLr && lr > 0) {
            HRESULT hr = pObjFromLr(lr, &IID_IAccessible_t, 0, (void **)&unk);
            CHECK(hr == S_OK && unk != NULL, "H13V-26 ObjectFromLresult hr=0x%lx", (unsigned long)hr);
        }
        if (unk) {
            CHECK(IUnknown_QueryInterface(unk, &IID_IAccessible_t, (void **)ro_page) == E_POINTER,
                  "H13V-26 SysLinkAccessible::QI ro out -> E_POINTER");
            CHECK(IUnknown_QueryInterface(unk, (const IID *)noaccess, (void **)&lr) == E_POINTER,
                  "H13V-26 SysLinkAccessible::QI noaccess iid -> E_POINTER");
            void *ow = NULL;
            CHECK(IUnknown_QueryInterface(unk, &IID_IOleWindow_t, &ow) == S_OK && ow != NULL,
                  "H13V-26 SysLinkAccessible::QI IOleWindow -> S_OK");
            if (ow) IUnknown_Release((IUnknown *)ow);
            IUnknown_Release(unk);
        }
        if (oleacc) FreeLibrary(oleacc);
        DestroyWindow(sl);
    }
    if (parent) DestroyWindow(parent);
    if (act != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(act);
    }
    DeleteFileW(man_path);
}

/* ==== 7. H13V-27: kbdlayout.cpp ==== */
static void test_kbdlayout(void)
{
    HKL hkl = LoadKeyboardLayoutW(L"00000409", 0);
    CHECK(hkl != NULL, "H13V-27 LoadKeyboardLayoutW 00000409");
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    void *noaccess = alloc_page(PAGE_NOACCESS);
    void *ro_page = alloc_page(PAGE_READONLY);
    void *rw_data = alloc_page(PAGE_READWRITE);
    CHECK(noaccess && ro_page && rw_data, "alloc test pages");
    if (!noaccess || !ro_page || !rw_data) return 1;

    if (!only || !strcmp(only, "propsheet")) test_propsheet(noaccess, ro_page, rw_data);
    if (!only || !strcmp(only, "wintab32"))  test_wintab32(noaccess, ro_page);
    if (!only || !strcmp(only, "trayicon"))  test_trayicon(noaccess, ro_page);
    if (!only || !strcmp(only, "gamingtcui")) test_gamingtcui(rw_data);
    if (!only || !strcmp(only, "ninput"))    test_ninput(rw_data);
    if (!only || !strcmp(only, "msgbox"))    test_msgbox(noaccess, rw_data);
    if (!only || !strcmp(only, "comctl"))    test_comctl_probing(noaccess, ro_page);
    if (!only || !strcmp(only, "syslink"))   test_syslink_qi(noaccess, ro_page);
    if (!only || !strcmp(only, "kbdlayout")) test_kbdlayout();

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(rw_data, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W11B4_UI_CTL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W11B4_UI_CTL_1440 OK\n");
    return 0;
}
