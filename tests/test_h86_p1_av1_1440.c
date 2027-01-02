/* Regression test for Bug Hunt 86 Domain 2 P1/P2 Part 1:
 *   - H86-AV-01: <2 GiB guest-staged callback structs (+ UnwindUndo on SEH/longjmp unwind) across
 *     WM_NCCREATE, WM_CREATE, WM_GETMINMAXINFO, WM_NCCALCSIZE (wParam=0/1 + lppos),
 *     WM_WINDOWPOSCHANGING, WM_WINDOWPOSCHANGED, WM_STYLECHANGING, WM_STYLECHANGED, WM_HELP,
 *     WH_CALLWNDPROC, WH_CALLWNDPROCRET, WH_CBT (HCBT_CREATEWND + lpcs, HCBT_ACTIVATE),
 *     WH_MSGFILTER, and comctl32 SendNotify/SendNotifyEx (fallback NMHDR + fault-safe peek/poke).
 *   - H86-AV-05: monthcal MCM_GETMONTHRANGE / MCM_SETDAYSTATE / MCM_GETMINREQRECT fault-safety
 *     and ntdll NtQueryMultipleValueKey guarded container allocation.
 *   - H86-AV-07: crypt32 CertFindCertificateInStore CERT_FIND_SUBJECT_NAME (>1 MiB cap removed).
 *   - H86-DLK-10: controls ExitWindowsEx BoxVec unwind safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na;
static BYTE *g_ro;

static int ptr_is_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---------------- H86-AV-01: user32 callbacks + hooks + SendNotify + SEH unwind ---------------- */

static int g_nccreate_seen, g_nccreate_ok;
static int g_create_seen, g_create_ok;
static int g_minmax_seen, g_minmax_ok;
static int g_nccalc_false_seen, g_nccalc_false_ok;
static int g_nccalc_true_seen, g_nccalc_true_ok;
static int g_wp_changing_seen, g_wp_changing_ok;
static int g_wp_changed_seen, g_wp_changed_ok;
static int g_style_changing_seen, g_style_changing_ok;
static int g_style_changed_seen, g_style_changed_ok;
static int g_exstyle_changing_seen, g_exstyle_changing_ok;
static int g_exstyle_changed_seen, g_exstyle_changed_ok;
static int g_help_seen, g_help_ok;
static int g_notify_seen, g_notify_ok;
static int g_mdi_seen, g_mdi_ok;

static int g_cwp_seen, g_cwp_ok;
static int g_cwpret_seen, g_cwpret_ok;
static int g_cbt_create_seen, g_cbt_create_ok;
static int g_cbt_activate_seen, g_cbt_activate_ok;
static int g_msgfilter_seen, g_msgfilter_ok;

static int g_unwind_msg;
static int g_unwind_cwp;
static jmp_buf g_jb;

static HHOOK g_hh_cwp, g_hh_cwpret, g_hh_cbt, g_hh_msgf;

static LRESULT CALLBACK test_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_unwind_msg && msg == (UINT)g_unwind_msg) {
        g_unwind_msg = 0;
        longjmp(g_jb, 1);
    }
    switch (msg) {
    case WM_NCCREATE:
        g_nccreate_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_nccreate_ok++;
        break;
    case WM_CREATE:
        g_create_seen++;
        if (ptr_is_guest_ok((const void *)lp)) {
            const CREATESTRUCTW *cs = (const CREATESTRUCTW *)lp;
            g_create_ok++;
            if (cs->dwExStyle & WS_EX_MDICHILD) {
                g_mdi_seen++;
                if (ptr_is_guest_ok(cs->lpCreateParams)) {
                    const MDICREATESTRUCTW *mdi = (const MDICREATESTRUCTW *)cs->lpCreateParams;
                    if (mdi->lParam == (LPARAM)0x12345) g_mdi_ok++;
                }
            }
        }
        break;
    case WM_GETMINMAXINFO:
        g_minmax_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_minmax_ok++;
        break;
    case WM_NCCALCSIZE:
        if (wp) {
            g_nccalc_true_seen++;
            const NCCALCSIZE_PARAMS *ncp = (const NCCALCSIZE_PARAMS *)lp;
            if (ptr_is_guest_ok(ncp) && ptr_is_guest_ok(ncp->lppos)) g_nccalc_true_ok++;
        } else {
            g_nccalc_false_seen++;
            if (ptr_is_guest_ok((const void *)lp)) g_nccalc_false_ok++;
        }
        break;
    case WM_WINDOWPOSCHANGING:
        g_wp_changing_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_wp_changing_ok++;
        break;
    case WM_WINDOWPOSCHANGED:
        g_wp_changed_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_wp_changed_ok++;
        break;
    case WM_STYLECHANGING:
        if ((int)wp == GWL_STYLE) {
            g_style_changing_seen++;
            if (ptr_is_guest_ok((const void *)lp)) g_style_changing_ok++;
        } else if ((int)wp == GWL_EXSTYLE) {
            g_exstyle_changing_seen++;
            if (ptr_is_guest_ok((const void *)lp)) g_exstyle_changing_ok++;
        }
        break;
    case WM_STYLECHANGED:
        if ((int)wp == GWL_STYLE) {
            g_style_changed_seen++;
            if (ptr_is_guest_ok((const void *)lp)) g_style_changed_ok++;
        } else if ((int)wp == GWL_EXSTYLE) {
            g_exstyle_changed_seen++;
            if (ptr_is_guest_ok((const void *)lp)) g_exstyle_changed_ok++;
        }
        break;
    case WM_HELP:
        g_help_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_help_ok++;
        return TRUE;
    case WM_NOTIFY:
        g_notify_seen++;
        if (ptr_is_guest_ok((const void *)lp)) {
            const NMHDR *nm = (const NMHDR *)lp;
            if (nm->code == 0x7777u || nm->code == 0x8888u) g_notify_ok++;
        }
        return 42;
    case WM_QUERYENDSESSION:
        return 0; /* veto ExitWindowsEx cleanly */
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static LRESULT CALLBACK hook_cwp(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        g_cwp_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_cwp_ok++;
        if (g_unwind_cwp) {
            g_unwind_cwp = 0;
            longjmp(g_jb, 1);
        }
    }
    return CallNextHookEx(g_hh_cwp, code, wp, lp);
}

static LRESULT CALLBACK hook_cwpret(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        g_cwpret_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_cwpret_ok++;
    }
    return CallNextHookEx(g_hh_cwpret, code, wp, lp);
}

static LRESULT CALLBACK hook_cbt(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) {
        g_cbt_create_seen++;
        const CBT_CREATEWNDW *c = (const CBT_CREATEWNDW *)lp;
        if (ptr_is_guest_ok(c) && ptr_is_guest_ok(c->lpcs)) g_cbt_create_ok++;
    } else if (code == HCBT_ACTIVATE) {
        g_cbt_activate_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_cbt_activate_ok++;
    }
    return CallNextHookEx(g_hh_cbt, code, wp, lp);
}

static LRESULT CALLBACK hook_msgf(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        g_msgfilter_seen++;
        if (ptr_is_guest_ok((const void *)lp)) g_msgfilter_ok++;
        return 1;
    }
    return CallNextHookEx(g_hh_msgf, code, wp, lp);
}

static __attribute__((noinline)) int run_unwind_swp(HWND hw)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_msg = WM_WINDOWPOSCHANGING;
    SetWindowPos(hw, NULL, 15, 25, 220, 180, SWP_NOZORDER | SWP_NOACTIVATE);
    return 0;
}

static __attribute__((noinline)) int run_unwind_nccalc(HWND hw)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_msg = WM_NCCALCSIZE;
    SetWindowPos(hw, NULL, 0, 0, 230, 190, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    return 0;
}

static __attribute__((noinline)) int run_unwind_style(HWND hw)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_msg = WM_STYLECHANGING;
    SetWindowLongW(hw, GWL_STYLE, GetWindowLongW(hw, GWL_STYLE) ^ WS_BORDER);
    return 0;
}

static __attribute__((noinline)) int run_unwind_create(HINSTANCE inst)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_msg = WM_CREATE;
    HWND tmp = CreateWindowExW(0, L"H86Av1Wnd", L"Unwind", WS_OVERLAPPEDWINDOW,
                               0, 0, 100, 100, NULL, NULL, inst, NULL);
    if (tmp) DestroyWindow(tmp);
    return 0;
}

static __attribute__((noinline)) int run_unwind_cwp(HWND hw)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_cwp = 1;
    SendMessageW(hw, WM_USER + 1, 0, 0);
    return 0;
}

typedef LRESULT (WINAPI *PFN_SendNotify)(HWND, HWND, UINT, NMHDR *);
typedef LRESULT (WINAPI *PFN_SendNotifyEx)(HWND, HWND, UINT, NMHDR *, BOOL);

static __attribute__((noinline)) int run_unwind_sendnotify(PFN_SendNotify pSN, HWND hw)
{
    if (setjmp(g_jb) != 0) return 1;
    g_unwind_msg = WM_NOTIFY;
    pSN(hw, hw, 0x7777u, NULL);
    return 0;
}

static void test_user32_and_hooks(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = inst;
    wc.lpszClassName = L"H86Av1Wnd";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    DWORD tid = GetCurrentThreadId();
    g_hh_cwp = SetWindowsHookExW(WH_CALLWNDPROC, hook_cwp, NULL, tid);
    g_hh_cwpret = SetWindowsHookExW(WH_CALLWNDPROCRET, hook_cwpret, NULL, tid);
    g_hh_cbt = SetWindowsHookExW(WH_CBT, hook_cbt, NULL, tid);
    g_hh_msgf = SetWindowsHookExW(WH_MSGFILTER, hook_msgf, NULL, tid);
    CHECK(g_hh_cwp && g_hh_cwpret && g_hh_cbt && g_hh_msgf, "SetWindowsHookExW");

    HWND hw = CreateWindowExW(0, L"H86Av1Wnd", L"Main", WS_OVERLAPPEDWINDOW,
                              10, 10, 200, 150, NULL, NULL, inst, NULL);
    CHECK(hw != NULL, "CreateWindowExW main");
    if (!hw) goto cleanup_hooks;

    /* Trigger WS_EX_MDICHILD MDICREATESTRUCT staging via an MDICLIENT parent */
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND mdicli = CreateWindowExW(0, L"MDICLIENT", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
                                  0, 0, 180, 120, hw, (HMENU)(uintptr_t)1, inst, &ccs);
    CHECK(mdicli != NULL, "CreateWindowExW MDICLIENT");
    if (mdicli) {
        HWND mdi = CreateWindowExW(WS_EX_MDICHILD, L"H86Av1Wnd", L"MdiChild", WS_CHILD,
                                   0, 0, 80, 60, mdicli, NULL, inst, (LPVOID)(uintptr_t)0x12345);
        CHECK(mdi != NULL, "CreateWindowExW MDICHILD");
        if (mdi) DestroyWindow(mdi);
        DestroyWindow(mdicli);
    }

    /* Trigger WM_WINDOWPOSCHANGING / WM_NCCALCSIZE(TRUE) / WM_WINDOWPOSCHANGED / WM_GETMINMAXINFO */
    SetWindowPos(hw, NULL, 20, 30, 240, 180, SWP_NOZORDER | SWP_FRAMECHANGED);
    ShowWindow(hw, SW_SHOW);
    ShowWindow(hw, SW_MAXIMIZE);
    ShowWindow(hw, SW_RESTORE);

    /* Trigger WM_STYLECHANGING / WM_STYLECHANGED for both GWL_STYLE and GWL_EXSTYLE */
    LONG st = GetWindowLongW(hw, GWL_STYLE);
    SetWindowLongW(hw, GWL_STYLE, st | WS_MINIMIZEBOX);
    LONG ex = GetWindowLongW(hw, GWL_EXSTYLE);
    SetWindowLongW(hw, GWL_EXSTYLE, ex | WS_EX_APPWINDOW);

    /* Trigger WM_HELP via DefWindowProc WM_KEYF1 (0x004D) */
    SendMessageW(hw, 0x004D, 0, 0);

    /* Trigger WH_MSGFILTER via CallMsgFilterW */
    MSG msg = {0};
    msg.hwnd = hw;
    msg.message = WM_USER + 2;
    CHECK(CallMsgFilterW(&msg, 0) != 0, "CallMsgFilterW handled");

    /* Trigger comctl32 SendNotify / SendNotifyEx (#341 / #342) */
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibrary(comctl32.dll)");
    if (hcc) {
        PFN_SendNotify pSN = (PFN_SendNotify)(void *)GetProcAddress(hcc, (LPCSTR)(uintptr_t)341);
        PFN_SendNotifyEx pSNEx = (PFN_SendNotifyEx)(void *)GetProcAddress(hcc, (LPCSTR)(uintptr_t)342);
        CHECK(pSN != NULL && pSNEx != NULL, "SendNotify/SendNotifyEx ordinals");
        if (pSN && pSNEx) {
            /* hdr == NULL -> fallback guest-staged NMHDR */
            CHECK(pSN(hw, hw, 0x7777u, NULL) == 42, "SendNotify(hdr=NULL)");
            /* caller-supplied valid hdr */
            NMHDR hdr = {0};
            CHECK(pSNEx(hw, hw, 0x8888u, &hdr, TRUE) == 42 && hdr.code == 0x8888u, "SendNotifyEx(valid hdr)");
            /* from == -1 with valid hdr */
            hdr.idFrom = 99;
            CHECK(pSN(hw, (HWND)(LONG_PTR)-1, 0, &hdr) == 42, "SendNotify(from=-1, valid)");
            /* fault-safe bad pointers */
            CHECK(pSN(hw, (HWND)(LONG_PTR)-1, 0, (NMHDR *)g_na) == 0, "SendNotify(from=-1, NOACCESS)");
            CHECK(pSN(hw, hw, 0x7777u, (NMHDR *)g_ro) == 0, "SendNotify(RO hdr)");
            CHECK(pSN(hw, hw, 0x7777u, (NMHDR *)g_na) == 0, "SendNotify(NOACCESS hdr)");

            /* SEH/longjmp unwind out of SendNotify(hdr=NULL) */
            for (int i = 0; i < 4; i++)
                CHECK(run_unwind_sendnotify(pSN, hw) == 1, "SendNotify unwind iter %d", i);
        }
        FreeLibrary(hcc);
    }

    /* Check all observed callbacks saw <2 GiB guest-addressable pointers */
    CHECK(g_nccreate_seen > 0 && g_nccreate_ok == g_nccreate_seen,
          "WM_NCCREATE guest ptr %d/%d", g_nccreate_ok, g_nccreate_seen);
    CHECK(g_create_seen > 0 && g_create_ok == g_create_seen,
          "WM_CREATE guest ptr %d/%d", g_create_ok, g_create_seen);
    CHECK(g_mdi_seen > 0 && g_mdi_ok == g_mdi_seen,
          "MDICREATESTRUCT guest ptr %d/%d", g_mdi_ok, g_mdi_seen);
    CHECK(g_minmax_seen > 0 && g_minmax_ok == g_minmax_seen,
          "WM_GETMINMAXINFO guest ptr %d/%d", g_minmax_ok, g_minmax_seen);
    CHECK(g_nccalc_false_seen > 0 && g_nccalc_false_ok == g_nccalc_false_seen,
          "WM_NCCALCSIZE(FALSE) guest ptr %d/%d", g_nccalc_false_ok, g_nccalc_false_seen);
    CHECK(g_nccalc_true_seen > 0 && g_nccalc_true_ok == g_nccalc_true_seen,
          "WM_NCCALCSIZE(TRUE)+lppos guest ptr %d/%d", g_nccalc_true_ok, g_nccalc_true_seen);
    CHECK(g_wp_changing_seen > 0 && g_wp_changing_ok == g_wp_changing_seen,
          "WM_WINDOWPOSCHANGING guest ptr %d/%d", g_wp_changing_ok, g_wp_changing_seen);
    CHECK(g_wp_changed_seen > 0 && g_wp_changed_ok == g_wp_changed_seen,
          "WM_WINDOWPOSCHANGED guest ptr %d/%d", g_wp_changed_ok, g_wp_changed_seen);
    CHECK(g_style_changing_seen > 0 && g_style_changing_ok == g_style_changing_seen,
          "WM_STYLECHANGING(STYLE) guest ptr %d/%d", g_style_changing_ok, g_style_changing_seen);
    CHECK(g_style_changed_seen > 0 && g_style_changed_ok == g_style_changed_seen,
          "WM_STYLECHANGED(STYLE) guest ptr %d/%d", g_style_changed_ok, g_style_changed_seen);
    CHECK(g_exstyle_changing_seen > 0 && g_exstyle_changing_ok == g_exstyle_changing_seen,
          "WM_STYLECHANGING(EXSTYLE) guest ptr %d/%d", g_exstyle_changing_ok, g_exstyle_changing_seen);
    CHECK(g_exstyle_changed_seen > 0 && g_exstyle_changed_ok == g_exstyle_changed_seen,
          "WM_STYLECHANGED(EXSTYLE) guest ptr %d/%d", g_exstyle_changed_ok, g_exstyle_changed_seen);
    CHECK(g_help_seen > 0 && g_help_ok == g_help_seen,
          "WM_HELP guest ptr %d/%d", g_help_ok, g_help_seen);
    CHECK(g_notify_seen >= 3 && g_notify_ok >= 3,
          "SendNotify WM_NOTIFY guest ptr %d/%d", g_notify_ok, g_notify_seen);
    CHECK(g_cwp_seen > 0 && g_cwp_ok == g_cwp_seen,
          "WH_CALLWNDPROC guest ptr %d/%d", g_cwp_ok, g_cwp_seen);
    CHECK(g_cwpret_seen > 0 && g_cwpret_ok == g_cwpret_seen,
          "WH_CALLWNDPROCRET guest ptr %d/%d", g_cwpret_ok, g_cwpret_seen);
    CHECK(g_cbt_create_seen > 0 && g_cbt_create_ok == g_cbt_create_seen,
          "HCBT_CREATEWND+lpcs guest ptr %d/%d", g_cbt_create_ok, g_cbt_create_seen);
    CHECK(g_cbt_activate_seen > 0 && g_cbt_activate_ok == g_cbt_activate_seen,
          "HCBT_ACTIVATE guest ptr %d/%d", g_cbt_activate_ok, g_cbt_activate_seen);
    CHECK(g_msgfilter_seen > 0 && g_msgfilter_ok == g_msgfilter_seen,
          "WH_MSGFILTER guest ptr %d/%d", g_msgfilter_ok, g_msgfilter_seen);

    /* SEH/longjmp unwinds across GuestScratch + UnwindUndo sites */
    for (int i = 0; i < 4; i++) {
        CHECK(run_unwind_swp(hw) == 1, "SWP unwind iter %d", i);
        CHECK(run_unwind_nccalc(hw) == 1, "NCCALCSIZE unwind iter %d", i);
        CHECK(run_unwind_style(hw) == 1, "STYLECHANGING unwind iter %d", i);
        CHECK(run_unwind_create(inst) == 1, "CreateWindow unwind iter %d", i);
        CHECK(run_unwind_cwp(hw) == 1, "WH_CALLWNDPROC unwind iter %d", i);
    }

    /* H86-DLK-10: ExitWindowsEx BoxVec veto + invalid flags + unwind safety */
    SetLastError(0);
    CHECK(!ExitWindowsEx(0xFFFFFFFFu, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ExitWindowsEx invalid flags");
    SetLastError(0);
    CHECK(!ExitWindowsEx(EWX_LOGOFF, 0) && GetLastError() == ERROR_CANCELLED,
          "ExitWindowsEx vetoed by WM_QUERYENDSESSION");
    if (setjmp(g_jb) == 0) {
        g_unwind_msg = WM_QUERYENDSESSION;
        ExitWindowsEx(EWX_LOGOFF, 0);
        CHECK(0, "ExitWindowsEx should have unwound via longjmp");
    }

    DestroyWindow(hw);

cleanup_hooks:
    if (g_hh_cwp) UnhookWindowsHookEx(g_hh_cwp);
    if (g_hh_cwpret) UnhookWindowsHookEx(g_hh_cwpret);
    if (g_hh_cbt) UnhookWindowsHookEx(g_hh_cbt);
    if (g_hh_msgf) UnhookWindowsHookEx(g_hh_msgf);
}

/* ---------------- H86-AV-05: monthcal & NtQueryMultipleValueKey ---------------- */

static void test_monthcal(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_DATE_CLASSES };
    InitCommonControlsEx(&icc);

    HWND mc = CreateWindowExW(0, L"SysMonthCal32", L"", WS_POPUP | MCS_DAYSTATE,
                              0, 0, 260, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(mc != NULL, "CreateWindowExW SysMonthCal32");
    if (!mc) return;

    /* MCM_GETMONTHRANGE: valid + fault-safe RO/NOACCESS */
    SYSTEMTIME st[2] = {{0}};
    LRESULT cnt_vis = SendMessageW(mc, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)st);
    CHECK(cnt_vis >= 1 && st[0].wYear >= 1900, "MCM_GETMONTHRANGE GMR_VISIBLE cnt=%ld", (long)cnt_vis);
    LRESULT cnt_ds = SendMessageW(mc, MCM_GETMONTHRANGE, GMR_DAYSTATE, (LPARAM)st);
    CHECK(cnt_ds == cnt_vis + 2, "MCM_GETMONTHRANGE GMR_DAYSTATE cnt=%ld", (long)cnt_ds);
    CHECK(SendMessageW(mc, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)g_ro) == 0, "MCM_GETMONTHRANGE RO -> 0");
    CHECK(SendMessageW(mc, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)g_na) == 0, "MCM_GETMONTHRANGE NOACCESS -> 0");

    /* MCM_SETDAYSTATE: valid + fault-safe NOACCESS + wrong count */
    MONTHDAYSTATE states[16] = {0};
    for (int i = 0; i < 16; i++) states[i] = 0x5555u;
    CHECK(SendMessageW(mc, MCM_SETDAYSTATE, (WPARAM)cnt_ds, (LPARAM)states) == TRUE, "MCM_SETDAYSTATE valid");
    CHECK(SendMessageW(mc, MCM_SETDAYSTATE, (WPARAM)cnt_ds, (LPARAM)g_na) == FALSE, "MCM_SETDAYSTATE NOACCESS -> FALSE");
    CHECK(SendMessageW(mc, MCM_SETDAYSTATE, (WPARAM)(cnt_ds + 5), (LPARAM)states) == FALSE, "MCM_SETDAYSTATE bad count -> FALSE");

    /* MCM_GETMINREQRECT: valid + fault-safe RO/NOACCESS */
    RECT mr = {0};
    CHECK(SendMessageW(mc, MCM_GETMINREQRECT, 0, (LPARAM)&mr) == TRUE && mr.right > 0 && mr.bottom > 0,
          "MCM_GETMINREQRECT valid (%ldx%ld)", (long)mr.right, (long)mr.bottom);
    CHECK(SendMessageW(mc, MCM_GETMINREQRECT, 0, (LPARAM)g_ro) == FALSE, "MCM_GETMINREQRECT RO -> FALSE");
    CHECK(SendMessageW(mc, MCM_GETMINREQRECT, 0, (LPARAM)g_na) == FALSE, "MCM_GETMINREQRECT NOACCESS -> FALSE");

    DestroyWindow(mc);
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TT_UNICODE_STRING;

typedef struct {
    TT_UNICODE_STRING *ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
} TT_KEY_VALUE_ENTRY;

typedef LONG (NTAPI *PFN_NtQueryMultipleValueKey)(HANDLE, TT_KEY_VALUE_ENTRY *, ULONG, PVOID, PULONG, PULONG);

static void test_nt_query_multiple_value_key(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    PFN_NtQueryMultipleValueKey pQMV = hnt ? (PFN_NtQueryMultipleValueKey)(void *)GetProcAddress(hnt, "NtQueryMultipleValueKey") : NULL;
    CHECK(pQMV != NULL, "NtQueryMultipleValueKey export");
    if (!pQMV) return;

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H86_P1_AV1",
                              0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
    if (!hk) return;

    DWORD v1 = 0x11223344u;
    const WCHAR v2[] = L"hello";
    RegSetValueExW(hk, L"A", 0, REG_DWORD, (const BYTE *)&v1, sizeof v1);
    RegSetValueExW(hk, L"B", 0, REG_SZ, (const BYTE *)v2, sizeof v2);

    TT_UNICODE_STRING u1 = { 2, 4, (PWSTR)L"A" };
    TT_UNICODE_STRING u2 = { 2, 4, (PWSTR)L"B" };
    TT_KEY_VALUE_ENTRY ents[2] = { { &u1, 0, 0, 0 }, { &u2, 0, 0, 0 } };
    BYTE buf[128] = {0};
    ULONG len = sizeof buf, req = 0;
    LONG st = pQMV(hk, ents, 2, buf, &len, &req);
    CHECK(st == 0 && ents[0].Type == REG_DWORD && ents[0].DataLength == 4 &&
          ents[1].Type == REG_SZ && ents[1].DataLength == sizeof v2,
          "NtQueryMultipleValueKey valid st=0x%lx", (unsigned long)st);

    /* Fault-safe bad list/buf and huge count (no abort under -fno-exceptions) */
    len = sizeof buf;
    st = pQMV(hk, (TT_KEY_VALUE_ENTRY *)g_na, 1, buf, &len, &req);
    CHECK(st == (LONG)0xC0000005L, "NtQueryMultipleValueKey NOACCESS list st=0x%lx", (unsigned long)st);
    len = sizeof buf;
    st = pQMV(hk, (TT_KEY_VALUE_ENTRY *)g_na, 0x40000000u, buf, &len, &req);
    CHECK(st == (LONG)0xC0000005L || st == (LONG)0xC0000017L || st == (LONG)0xC000000DL,
          "NtQueryMultipleValueKey huge count st=0x%lx", (unsigned long)st);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H86_P1_AV1");
}

/* ---------------- H86-AV-07: CertFindCertificateInStore subject cap removal ---------------- */

static void test_crypt_subject_find(void)
{
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore memory");
    if (!st) return;

    BYTE enc[256];
    DWORD cb = sizeof enc;
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=H86SubjectTest", CERT_X500_NAME_STR, NULL, enc, &cb, NULL),
          "CertStrToNameA");

    /* Normal subject search on empty store -> CRYPT_E_NOT_FOUND */
    CERT_NAME_BLOB nb = { cb, enc };
    SetLastError(0);
    PCCERT_CONTEXT found = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_NAME, &nb, NULL);
    CHECK(found == NULL && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
          "CertFindCertificateInStore normal subject err=0x%lx", (unsigned long)GetLastError());

    /* Oversized (> 1 MiB) subject blob must not hit arbitrary cap or crash */
    DWORD big_sz = 0x110000u;
    BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big subject");
    if (big) {
        big[0] = 0x30;
        CERT_NAME_BLOB big_b = { big_sz, big };
        SetLastError(0);
        found = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_NAME, &big_b, NULL);
        CHECK(found == NULL && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
              "CertFindCertificateInStore >1MiB subject err=0x%lx", (unsigned long)GetLastError());
        VirtualFree(big, 0, MEM_RELEASE);
    }

    CertCloseStore(st, 0);
}

int main(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    CHECK(g_na && g_ro, "guard pages allocated");

    test_user32_and_hooks();
    test_monthcal();
    test_nt_query_multiple_value_key();
    test_crypt_subject_find();

    if (g_fail) {
        fprintf(stderr, "TEST_H86_P1_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H86_P1_AV1_1440 OK\n");
    return 0;
}
