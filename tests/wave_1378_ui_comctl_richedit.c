/* Wave 1378: UI, ComCtl32 WM_NCDESTROY refcounting, RichEdit EM_GETTEXTEX TOCTOU,
 * PropSheet header TOCTOU, User32 PostMessageW fast path, xproc WM_COPYDATA probes,
 * and live TEB->Peb reads in padded_border & ShowWindow(SW_SHOWDEFAULT).
 * Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#ifndef EM_GETTEXTEX
#define EM_GETTEXTEX (WM_USER + 94)
#endif
#ifndef GT_DEFAULT
#define GT_DEFAULT 0
#endif
#ifndef GT_USECRLF
#define GT_USECRLF 1
#endif
#ifndef GT_SELECTION
#define GT_SELECTION 2
#endif
#ifndef SM_CXPADDEDBORDER
#define SM_CXPADDEDBORDER 92
#endif
#ifndef ERROR_MESSAGE_SYNC_ONLY
#define ERROR_MESSAGE_SYNC_ONLY 1159
#endif
#ifndef PGM_RECALCSIZE
#define PGM_RECALCSIZE 0x1402
#endif
#ifndef PGN_CALCSIZE
#define PGN_CALCSIZE ((UINT)-902)
#endif
#ifndef SBN_SIMPLEMODECHANGE
#define SBN_SIMPLEMODECHANGE ((UINT)-880)
#endif
#ifndef HKM_SETHOTKEY
#define HKM_SETHOTKEY (WM_USER + 1)
#endif
#ifndef HKM_GETHOTKEY
#define HKM_GETHOTKEY (WM_USER + 2)
#endif
#ifndef PBM_SETSTATE
#define PBM_SETSTATE (WM_USER + 16)
#endif
#ifndef PBST_PAUSED
#define PBST_PAUSED 3
#endif
#ifndef TTS_ALWAYSTIP
#define TTS_ALWAYSTIP 1
#endif
#ifndef TTF_TRACK
#define TTF_TRACK 0x0020
#endif
#ifndef TTF_DI_SETITEM
#define TTF_DI_SETITEM 0x8000
#endif
#ifndef TTM_TRACKACTIVATE
#define TTM_TRACKACTIVATE (WM_USER + 17)
#endif
#ifndef TTM_TRACKPOSITION
#define TTM_TRACKPOSITION (WM_USER + 18)
#endif
#ifndef TTM_GETBUBBLESIZE
#define TTM_GETBUBBLESIZE (WM_USER + 30)
#endif
#ifndef TTM_POP
#define TTM_POP (WM_USER + 28)
#endif

#pragma pack(push, 4)
typedef struct {
    DWORD cb;
    DWORD flags;
    UINT codepage;
    LPCSTR lpDefaultChar;
    LPBOOL lpUsedDefChar;
} MY_GETTEXTEX;
#pragma pack(pop)

#ifndef TTTOOLINFOW_V2_SIZE
#define TTTOOLINFOW_V2_SIZE CCSIZEOF_STRUCT(TTTOOLINFOW, lParam)
#endif

/* =====================================================================
 * 1. Cross-process WM_COPYDATA child helper (exercises user32_xproc.cpp)
 * ===================================================================== */
static int run_copydata_child(const char *arg)
{
    HWND target = (HWND)(uintptr_t)_strtoui64(arg, NULL, 16);
    if (!target) return 2;

    /* 1a. Unreadable COPYDATASTRUCT pointer -> fails with ERROR_NOACCESS */
    SetLastError(0);
    LRESULT r1 = SendMessageW(target, WM_COPYDATA, 0, (LPARAM)0x1000);
    DWORD e1 = GetLastError();
    if (r1 != 0 || e1 != ERROR_NOACCESS) { printf("child 1a: r=%Id gle=%lu\n", (intptr_t)r1, e1); return 3; }

    /* 1b. Unreadable lpData pointer with non-zero cbData -> ERROR_NOACCESS */
    COPYDATASTRUCT bad_data;
    bad_data.dwData = 0x55;
    bad_data.cbData = 64;
    bad_data.lpData = (void *)(uintptr_t)0x1000;
    SetLastError(0);
    LRESULT r2 = SendMessageW(target, WM_COPYDATA, 0, (LPARAM)&bad_data);
    DWORD e2 = GetLastError();
    if (r2 != 0 || e2 != ERROR_NOACCESS) { printf("child 1b: r=%Id gle=%lu\n", (intptr_t)r2, e2); return 4; }

    /* 1c. Large cbData (70 MiB) pointing at undersized stack buffer -> ERROR_NOACCESS (uncapped since 7a3b2c4ba) */
    COPYDATASTRUCT big_data;
    big_data.dwData = 0x66;
    big_data.cbData = 70u * 1024u * 1024u;
    big_data.lpData = &big_data;
    SetLastError(0);
    LRESULT r3 = SendMessageW(target, WM_COPYDATA, 0, (LPARAM)&big_data);
    DWORD e3 = GetLastError();
    if (r3 != 0 || e3 != ERROR_NOACCESS) { printf("child 1c: r=%Id gle=%lu\n", (intptr_t)r3, e3); return 5; }

    /* 1d. Valid payload -> parent returns 0x1378 */
    const char payload[] = "Wave1378-CopyData-OK";
    COPYDATASTRUCT good;
    good.dwData = 0x1378A5A5u;
    good.cbData = (DWORD)sizeof(payload);
    good.lpData = (void *)payload;
    LRESULT r4 = SendMessageW(target, WM_COPYDATA, 0, (LPARAM)&good);
    if (r4 != 0x1378) { printf("child 1d: r=%Id\n", (intptr_t)r4); return 6; }

    return 0;
}

static int g_cd_got = 0;
static ULONG_PTR g_cd_dw = 0;
static char g_cd_buf[64];

static LRESULT CALLBACK copydata_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COPYDATA && lp) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        g_cd_dw = cds->dwData;
        if (cds->lpData && cds->cbData > 0 && cds->cbData < sizeof(g_cd_buf)) {
            memcpy(g_cd_buf, cds->lpData, cds->cbData);
            g_cd_buf[cds->cbData] = 0;
            g_cd_got = 1;
        }
        return 0x1378;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_xproc_copydata(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = copydata_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1378CopyDataHost";
    RegisterClassW(&wc);
    HWND host = CreateWindowExW(0, wc.lpszClassName, L"cd", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL);

    WCHAR self[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    wsprintfW(cmd, L"\"%ls\" --copydata-child %I64x", self, (unsigned long long)(uintptr_t)host);

    STARTUPINFOW si = {0}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        DWORD start = GetTickCount();
        while (WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && GetTickCount() - start < 10000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
        }
        DWORD ec = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CHECK(g_cd_got == 1);
    CHECK(g_cd_dw == 0x1378A5A5u);
    CHECK(strcmp(g_cd_buf, "Wave1378-CopyData-OK") == 0);
    DestroyWindow(host);
}

/* =====================================================================
 * 2. ComCtl32 WM_NCDESTROY re-entrancy tests across ALL 10 controls
 * ===================================================================== */
static HWND g_kill_target = NULL;
static UINT g_kill_notify_code = 0;
static int g_kill_on_hscroll = 0;
static int g_kill_on_vscroll = 0;
static int g_kill_on_drawitem = 0;
static int g_kill_on_command = 0;
static int g_kill_on_getfont = 0;
static int g_kill_on_notifyformat = 0;
static int g_tt_mutate_on_dispinfo = 0;
static int g_cb_hits = 0;

static void reset_kill_state(HWND target)
{
    g_kill_target = target;
    g_kill_notify_code = 0;
    g_kill_on_hscroll = 0;
    g_kill_on_vscroll = 0;
    g_kill_on_drawitem = 0;
    g_kill_on_command = 0;
    g_kill_on_getfont = 0;
    g_kill_on_notifyformat = 0;
    g_tt_mutate_on_dispinfo = 0;
    g_cb_hits = 0;
}

static LRESULT CALLBACK parent_reentrant_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        NMHDR *nm = (NMHDR *)lp;
        if (g_tt_mutate_on_dispinfo && nm->code == (UINT)TTN_GETDISPINFOW) {
            NMTTDISPINFOW *di = (NMTTDISPINFOW *)lp;
            g_cb_hits++;
            /* Force t->tools std::vector reallocation while inside text_of()! */
            for (int i = 0; i < 32; i++) {
                TTTOOLINFOW extra = {0};
                extra.cbSize = TTTOOLINFOW_V2_SIZE;
                extra.hwnd = h;
                extra.uId = (UINT_PTR)(1000 + i);
                extra.lpszText = L"extra";
                SendMessageW(nm->hwndFrom, TTM_ADDTOOLW, 0, (LPARAM)&extra);
            }
            lstrcpyW(di->szText, L"MutatedOK");
            di->lpszText = di->szText;
            di->uFlags |= TTF_DI_SETITEM;
            return 0;
        }
        if (g_kill_target && g_kill_notify_code && nm->code == g_kill_notify_code) {
            HWND k = g_kill_target;
            g_kill_target = NULL;
            g_cb_hits++;
            DestroyWindow(k);
            return 0;
        }
        if (nm->code == (UINT)TTN_GETDISPINFOW) {
            NMTTDISPINFOW *di = (NMTTDISPINFOW *)lp;
            lstrcpyW(di->szText, L"TipText");
            di->lpszText = di->szText;
            return 0;
        }
    }
    if (m == WM_HSCROLL && g_kill_on_hscroll && g_kill_target) {
        HWND k = g_kill_target; g_kill_target = NULL; g_cb_hits++;
        DestroyWindow(k);
        return 0;
    }
    if (m == WM_VSCROLL && g_kill_on_vscroll && g_kill_target) {
        HWND k = g_kill_target; g_kill_target = NULL; g_cb_hits++;
        DestroyWindow(k);
        return 0;
    }
    if (m == WM_DRAWITEM && g_kill_on_drawitem && g_kill_target) {
        HWND k = g_kill_target; g_kill_target = NULL; g_cb_hits++;
        DestroyWindow(k);
        return TRUE;
    }
    if (m == WM_COMMAND && g_kill_on_command && g_kill_target) {
        HWND k = g_kill_target; g_kill_target = NULL; g_cb_hits++;
        DestroyWindow(k);
        return 0;
    }
    if (m == WM_GETFONT && g_kill_on_getfont && g_kill_target) {
        HWND k = g_kill_target; g_kill_target = NULL; g_cb_hits++;
        DestroyWindow(k);
        return 0;
    }
    if (m == WM_NOTIFYFORMAT && g_kill_on_notifyformat && wp) {
        HWND k = (HWND)wp;
        g_kill_on_notifyformat = 0;
        g_cb_hits++;
        DestroyWindow(k);
        return NFR_UNICODE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static WNDPROC g_orig_prog_proc = NULL;
static int g_prog_paint_kill = 0;
static LRESULT CALLBACK prog_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT && g_prog_paint_kill) {
        g_prog_paint_kill = 0;
        g_cb_hits++;
        DestroyWindow(h);
        return 0;
    }
    return CallWindowProcW(g_orig_prog_proc, h, m, wp, lp);
}

static void test_comctl_reentrancy(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), 0xFFFFu };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = parent_reentrant_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1378Parent";
    RegisterClassW(&wc);
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL);

    /* 2a. Tooltips: TTN_GETDISPINFOW reallocation + TTF_DI_SETITEM */
    {
        HWND tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP,
                                  0, 0, 0, 0, par, NULL, wc.hInstance, NULL);
        CHECK(tt != NULL);
        TTTOOLINFOW ti = {0};
        ti.cbSize = TTTOOLINFOW_V2_SIZE;
        ti.uFlags = TTF_TRACK;
        ti.hwnd = par;
        ti.uId = 42;
        ti.lpszText = LPSTR_TEXTCALLBACKW;
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti) == TRUE);

        /* Bad pointers & oversized cbSize in TTM_ADDTOOLW */
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)0x1000) == FALSE);
        TTTOOLINFOW bad = {0}; bad.cbSize = 9999; bad.hwnd = par; bad.uId = 99;
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&bad) == FALSE);

        reset_kill_state(NULL);
        g_tt_mutate_on_dispinfo = 1;
        LRESULT bsz = SendMessageW(tt, TTM_GETBUBBLESIZE, 0, (LPARAM)&ti);
        CHECK(g_cb_hits == 1);
        CHECK(bsz != 0);
        WCHAR txt[64] = {0};
        ti.lpszText = txt;
        SendMessageW(tt, TTM_GETTEXTW, 64, (LPARAM)&ti);
        CHECK(lstrcmpW(txt, L"MutatedOK") == 0);

        /* fill_info read-only / unmapped struct probes across GETTOOLINFO/ENUMTOOLS/GETCURRENTTOOL/HITTEST */
        {
            TTTOOLINFOW rtool = {0};
            rtool.cbSize = TTTOOLINFOW_V2_SIZE;
            rtool.hwnd = par;
            rtool.uId = 77;
            rtool.rect.left = 0; rtool.rect.top = 0; rtool.rect.right = 100; rtool.rect.bottom = 100;
            rtool.lpszText = (LPWSTR)L"ROTip";
            CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&rtool) == TRUE);

            uint8_t *ro = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(ro != NULL);
            if (ro) {
                TTTOOLINFOW *ro_ti = (TTTOOLINFOW *)ro;
                ro_ti->cbSize = TTTOOLINFOW_V2_SIZE;
                ro_ti->hwnd = par;
                ro_ti->uId = 77;
                ro_ti->lpszText = NULL;
                TTHITTESTINFOW *ro_hi = (TTHITTESTINFOW *)(ro + 256);
                ro_hi->hwnd = par;
                ro_hi->pt.x = 5; ro_hi->pt.y = 5;
                ro_hi->ti.cbSize = TTTOOLINFOW_V2_SIZE;
                DWORD oldp = 0;
                CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));

                /* Show tool so TTM_GETCURRENTTOOLW exercises fill_info too */
                reset_kill_state(NULL);
                SendMessageW(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(20, 20));
                SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti);

                /* Must not fault on read-only or unmapped ti/hi buffers */
                SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)ro_ti);
                SendMessageW(tt, TTM_ENUMTOOLSW, 0, (LPARAM)ro_ti);
                SendMessageW(tt, TTM_GETCURRENTTOOLW, 0, (LPARAM)ro_ti);
                SendMessageW(tt, TTM_HITTESTW, 0, (LPARAM)ro_hi);
                CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)0x1000) == FALSE);
                CHECK(SendMessageW(tt, TTM_ENUMTOOLSW, 0, (LPARAM)0x1000) == FALSE);
                CHECK(SendMessageW(tt, TTM_HITTESTW, 0, (LPARAM)0x1000) == FALSE);
                SendMessageW(tt, TTM_GETCURRENTTOOLW, 0, (LPARAM)0x1000);

                VirtualFree(ro, 0, MEM_RELEASE);
            }
        }
        DestroyWindow(tt);
    }

    /* 2b. Tooltips: destroy inside TTN_GETDISPINFOW, TTN_SHOW, TTN_POP */
    {
        UINT codes[3] = { (UINT)TTN_GETDISPINFOW, (UINT)TTN_SHOW, (UINT)TTN_POP };
        for (int c = 0; c < 3; c++) {
            HWND tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP,
                                      0, 0, 0, 0, par, NULL, wc.hInstance, NULL);
            CHECK(tt != NULL);
            TTTOOLINFOW ti = {0};
            ti.cbSize = TTTOOLINFOW_V2_SIZE;
            ti.uFlags = TTF_TRACK;
            ti.hwnd = par;
            ti.uId = (UINT_PTR)(10 + c);
            ti.lpszText = (c == 0) ? LPSTR_TEXTCALLBACKW : (LPWSTR)L"HelloTip";
            CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti) == TRUE);
            if (c == 2) {
                /* Show first, then destroy on TTN_POP */
                reset_kill_state(NULL);
                SendMessageW(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(20, 20));
                SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti);
                reset_kill_state(tt);
                g_kill_notify_code = codes[c];
                SendMessageW(tt, TTM_POP, 0, 0);
            } else {
                reset_kill_state(tt);
                g_kill_notify_code = codes[c];
                SendMessageW(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(20, 20));
                SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti);
            }
            CHECK(g_cb_hits == 1);
            CHECK(!IsWindow(tt));
        }
    }

    /* 2c. UpDown: destroy inside UDN_DELTAPOS during WM_KEYDOWN */
    {
        HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, NULL, WS_CHILD | WS_VISIBLE | UDS_ARROWKEYS,
                                  10, 10, 20, 40, par, (HMENU)201, wc.hInstance, NULL);
        CHECK(ud != NULL);
        SendMessageW(ud, UDM_SETRANGE32, 0, 100);
        SendMessageW(ud, UDM_SETPOS32, 0, 10);
        reset_kill_state(ud);
        g_kill_notify_code = (UINT)UDN_DELTAPOS;
        SendMessageW(ud, WM_KEYDOWN, VK_UP, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(ud));
    }

    /* 2d. Trackbar: destroy inside WM_HSCROLL and NM_CUSTOMDRAW */
    {
        HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                                  10, 60, 120, 30, par, (HMENU)202, wc.hInstance, NULL);
        CHECK(tb != NULL);
        reset_kill_state(tb);
        g_kill_on_hscroll = 1;
        SendMessageW(tb, WM_KEYDOWN, VK_RIGHT, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(tb));

        tb = CreateWindowExW(0, TRACKBAR_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                             10, 60, 120, 30, par, (HMENU)203, wc.hInstance, NULL);
        CHECK(tb != NULL);
        HDC dc = GetDC(tb);
        reset_kill_state(tb);
        g_kill_notify_code = (UINT)NM_CUSTOMDRAW;
        SendMessageW(tb, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        ReleaseDC(par, dc);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(tb));
    }

    /* 2e. Tab: destroy inside TCN_SELCHANGING, TCN_SELCHANGE, TCN_KEYDOWN, WM_DRAWITEM */
    {
        UINT tcodes[3] = { (UINT)TCN_SELCHANGING, (UINT)TCN_SELCHANGE, (UINT)TCN_KEYDOWN };
        for (int c = 0; c < 3; c++) {
            HWND tab = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE,
                                       10, 100, 180, 40, par, (HMENU)(INT_PTR)(210 + c), wc.hInstance, NULL);
            CHECK(tab != NULL);
            TCITEMW it = {0}; it.mask = TCIF_TEXT;
            it.pszText = L"Tab0"; SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)&it);
            it.pszText = L"Tab1"; SendMessageW(tab, TCM_INSERTITEMW, 1, (LPARAM)&it);
            reset_kill_state(tab);
            g_kill_notify_code = tcodes[c];
            if (c == 2) SendMessageW(tab, WM_KEYDOWN, VK_RIGHT, 0);
            else SendMessageW(tab, TCM_SETCURFOCUS, 1, 0);
            CHECK(g_cb_hits == 1);
            CHECK(!IsWindow(tab));
        }
        HWND tab = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE | TCS_OWNERDRAWFIXED,
                                   10, 100, 180, 40, par, (HMENU)213, wc.hInstance, NULL);
        CHECK(tab != NULL);
        TCITEMW it = {0}; it.mask = TCIF_TEXT; it.pszText = L"OD";
        SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)&it);
        HDC dc = CreateCompatibleDC(NULL);
        reset_kill_state(tab);
        g_kill_on_drawitem = 1;
        SendMessageW(tab, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        DeleteDC(dc);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(tab));
    }

    /* 2f. MonthCal: destroy inside MCN_SELCHANGE on today-link click */
    {
        HWND mc = CreateWindowExW(0, MONTHCAL_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                                  10, 10, 220, 200, par, (HMENU)220, wc.hInstance, NULL);
        CHECK(mc != NULL);
        RECT rc = {0}; GetClientRect(mc, &rc);
        reset_kill_state(mc);
        g_kill_notify_code = (UINT)MCN_SELCHANGE;
        SendMessageW(mc, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM((rc.right - rc.left) / 2, rc.bottom - 4));
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(mc));
    }

    /* 2g. StatusBar: destroy inside SBN_SIMPLEMODECHANGE, NM_CLICK, WM_DRAWITEM */
    {
        HWND sb = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE,
                                  0, 0, 200, 24, par, (HMENU)230, wc.hInstance, NULL);
        CHECK(sb != NULL);
        reset_kill_state(sb);
        g_kill_notify_code = (UINT)SBN_SIMPLEMODECHANGE;
        SendMessageW(sb, SB_SIMPLE, TRUE, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(sb));

        sb = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE,
                             0, 0, 200, 24, par, (HMENU)231, wc.hInstance, NULL);
        CHECK(sb != NULL);
        reset_kill_state(sb);
        g_kill_notify_code = (UINT)NM_CLICK;
        SendMessageW(sb, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(sb));

        sb = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE,
                             0, 0, 200, 24, par, (HMENU)232, wc.hInstance, NULL);
        CHECK(sb != NULL);
        SendMessageW(sb, SB_SETTEXTW, 0 | SBT_OWNERDRAW, (LPARAM)0x1234);
        HDC dc = CreateCompatibleDC(NULL);
        reset_kill_state(sb);
        g_kill_on_drawitem = 1;
        SendMessageW(sb, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        DeleteDC(dc);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(sb));
    }

    /* 2h. SysLink (v6 class on Win11): destroy inside NM_RETURN and NM_CUSTOMDRAW */
    {
        static const char mf_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <dependency><dependentAssembly>\r\n"
            "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
            "  </dependentAssembly></dependency>\r\n"
            "</assembly>\r\n";
        char td[MAX_PATH], mp[MAX_PATH];
        HANDLE hctx = INVALID_HANDLE_VALUE;
        ULONG_PTR cookie = 0;
        DWORD tn = GetTempPathA(sizeof(td), td);
        if (tn > 0 && tn < sizeof(td) - 40) {
            snprintf(mp, sizeof(mp), "%sw1378_syslink_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, mf_xml, (DWORD)(sizeof(mf_xml) - 1), &wr, NULL);
                CloseHandle(hf);
                ACTCTXA ac = {0}; ac.cbSize = sizeof(ac); ac.lpSource = mp;
                hctx = CreateActCtxA(&ac);
                if (hctx != INVALID_HANDLE_VALUE && !ActivateActCtx(hctx, &cookie)) {
                    ReleaseActCtx(hctx);
                    hctx = INVALID_HANDLE_VALUE;
                }
            }
        }
        INITCOMMONCONTROLSEX icc_link = { sizeof(icc_link), ICC_LINK_CLASS };
        InitCommonControlsEx(&icc_link);

        HWND sl = CreateWindowExW(0, L"SysLink", L"Click <a href=\"x\">here</a>", WS_CHILD | WS_VISIBLE,
                                  10, 10, 200, 30, par, (HMENU)240, wc.hInstance, NULL);
        CHECK(sl != NULL);
        SendMessageW(sl, WM_SETFOCUS, 0, 0);
        reset_kill_state(sl);
        g_kill_notify_code = (UINT)NM_RETURN;
        SendMessageW(sl, WM_KEYDOWN, VK_RETURN, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(sl));

        sl = CreateWindowExW(0, L"SysLink", L"Click <a href=\"x\">here</a>", WS_CHILD | WS_VISIBLE,
                             10, 10, 200, 30, par, (HMENU)241, wc.hInstance, NULL);
        CHECK(sl != NULL);
        HDC dc = CreateCompatibleDC(NULL);
        reset_kill_state(sl);
        g_kill_notify_code = (UINT)NM_CUSTOMDRAW;
        SendMessageW(sl, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        DeleteDC(dc);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(sl));

        if (hctx != INVALID_HANDLE_VALUE) {
            DeactivateActCtx(0, cookie);
            ReleaseActCtx(hctx);
            DeleteFileA(mp);
        }
    }

    /* 2i. Pager: destroy inside PGN_CALCSIZE and WM_NOTIFYFORMAT(NF_REQUERY) */
    {
        HWND pg = CreateWindowExW(0, L"SysPager", NULL, WS_CHILD | WS_VISIBLE,
                                  10, 10, 120, 30, par, (HMENU)250, wc.hInstance, NULL);
        CHECK(pg != NULL);
        reset_kill_state(pg);
        g_kill_notify_code = PGN_CALCSIZE;
        SendMessageW(pg, PGM_RECALCSIZE, 0, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(pg));

        pg = CreateWindowExW(0, L"SysPager", NULL, WS_CHILD | WS_VISIBLE,
                             10, 10, 120, 30, par, (HMENU)251, wc.hInstance, NULL);
        CHECK(pg != NULL);
        reset_kill_state(pg);
        g_kill_on_notifyformat = 1;
        SendMessageW(pg, WM_NOTIFYFORMAT, (WPARAM)par, NF_REQUERY);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(pg));
    }

    /* 2j. Hotkey & Progress: destroy inside EN_CHANGE / WM_PAINT */
    {
        HWND hk = CreateWindowExW(0, HOTKEY_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                                  10, 10, 120, 24, par, (HMENU)260, wc.hInstance, NULL);
        CHECK(hk != NULL);
        SendMessageW(hk, HKM_SETHOTKEY, MAKEWORD('A', 2), 0);
        CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == MAKEWORD('A', 2));
        reset_kill_state(hk);
        g_kill_on_command = 1;
        SendMessageW(hk, WM_KEYDOWN, 'B', 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(hk));

        HWND pr = CreateWindowExW(0, PROGRESS_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                                  10, 10, 120, 20, par, (HMENU)261, wc.hInstance, NULL);
        CHECK(pr != NULL);
        CHECK(SendMessageW(pr, PBM_SETSTATE, PBST_PAUSED, 0) != 0);
        reset_kill_state(pr);
        g_orig_prog_proc = (WNDPROC)SetWindowLongPtrW(pr, GWLP_WNDPROC, (LONG_PTR)prog_sub_proc);
        g_prog_paint_kill = 1;
        SendMessageW(pr, PBM_SETPOS, 50, 0);
        CHECK(g_cb_hits == 1);
        CHECK(!IsWindow(pr));
    }

    DestroyWindow(par);
}

/* =====================================================================
 * 3. RichEdit EM_GETTEXTEX probes & TOCTOU stress
 * ===================================================================== */
static volatile int g_re_stop = 0;
static volatile DWORD *g_re_cb_ptr = NULL;

static DWORD WINAPI richedit_toctou_flipper(LPVOID arg)
{
    (void)arg;
    while (!g_re_stop) {
        *g_re_cb_ptr = 0;
        *g_re_cb_ptr = 32;
    }
    return 0;
}

#ifdef _WIN64
#define W1378_TC WINAPI
#else
#define W1378_TC __thiscall
#endif

typedef struct W1378Host W1378Host;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(W1378Host *, const IID *, void **);
    ULONG (WINAPI *AddRef)(W1378Host *);
    ULONG (WINAPI *Release)(W1378Host *);
    HDC (W1378_TC *TxGetDC)(W1378Host *);
    INT (W1378_TC *TxReleaseDC)(W1378Host *, HDC);
    BOOL (W1378_TC *TxShowScrollBar)(W1378Host *, INT, BOOL);
    BOOL (W1378_TC *TxEnableScrollBar)(W1378Host *, INT, INT);
    BOOL (W1378_TC *TxSetScrollRange)(W1378Host *, INT, LONG, INT, BOOL);
    BOOL (W1378_TC *TxSetScrollPos)(W1378Host *, INT, INT, BOOL);
    void (W1378_TC *TxInvalidateRect)(W1378Host *, const RECT *, BOOL);
    void (W1378_TC *TxViewChange)(W1378Host *, BOOL);
    BOOL (W1378_TC *TxCreateCaret)(W1378Host *, HBITMAP, INT, INT);
    BOOL (W1378_TC *TxShowCaret)(W1378Host *, BOOL);
    BOOL (W1378_TC *TxSetCaretPos)(W1378Host *, INT, INT);
    BOOL (W1378_TC *TxSetTimer)(W1378Host *, UINT, UINT);
    void (W1378_TC *TxKillTimer)(W1378Host *, UINT);
    void (W1378_TC *TxScrollWindowEx)(W1378Host *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void (W1378_TC *TxSetCapture)(W1378Host *, BOOL);
    void (W1378_TC *TxSetFocus)(W1378Host *);
    void (W1378_TC *TxSetCursor)(W1378Host *, HCURSOR, BOOL);
    BOOL (W1378_TC *TxScreenToClient)(W1378Host *, POINT *);
    BOOL (W1378_TC *TxClientToScreen)(W1378Host *, POINT *);
    HRESULT (W1378_TC *TxActivate)(W1378Host *, LONG *);
    HRESULT (W1378_TC *TxDeactivate)(W1378Host *, LONG);
    HRESULT (W1378_TC *TxGetClientRect)(W1378Host *, RECT *);
    HRESULT (W1378_TC *TxGetViewInset)(W1378Host *, RECT *);
    HRESULT (W1378_TC *TxGetCharFormat)(W1378Host *, const void **);
    HRESULT (W1378_TC *TxGetParaFormat)(W1378Host *, const void **);
    COLORREF (W1378_TC *TxGetSysColor)(W1378Host *, int);
    HRESULT (W1378_TC *TxGetBackStyle)(W1378Host *, int *);
    HRESULT (W1378_TC *TxGetMaxLength)(W1378Host *, DWORD *);
    HRESULT (W1378_TC *TxGetScrollBars)(W1378Host *, DWORD *);
    HRESULT (W1378_TC *TxGetPasswordChar)(W1378Host *, WCHAR *);
    HRESULT (W1378_TC *TxGetAcceleratorPos)(W1378Host *, LONG *);
    HRESULT (W1378_TC *TxGetExtent)(W1378Host *, SIZEL *);
    HRESULT (W1378_TC *OnTxCharFormatChange)(W1378Host *, const void *);
    HRESULT (W1378_TC *OnTxParaFormatChange)(W1378Host *, const void *);
    HRESULT (W1378_TC *TxGetPropertyBits)(W1378Host *, DWORD, DWORD *);
    HRESULT (W1378_TC *TxNotify)(W1378Host *, DWORD, void *);
    HANDLE (W1378_TC *TxImmGetContext)(W1378Host *);
    void (W1378_TC *TxImmReleaseContext)(W1378Host *, HANDLE);
    HRESULT (W1378_TC *TxGetSelectionBarWidth)(W1378Host *, LONG *);
} W1378HostVtbl;

struct W1378Host { const W1378HostVtbl *lpVtbl; LONG ref; RECT rc; };

static HRESULT WINAPI w1378_th_qi(W1378Host *s, const IID *iid, void **out) { (void)iid; if (!out) return E_POINTER; *out = s; s->ref++; return S_OK; }
static ULONG WINAPI w1378_th_add(W1378Host *s) { return ++s->ref; }
static ULONG WINAPI w1378_th_rel(W1378Host *s) { return --s->ref; }
static HDC W1378_TC w1378_th_dc(W1378Host *s) { (void)s; return GetDC(NULL); }
static INT W1378_TC w1378_th_rdc(W1378Host *s, HDC d) { (void)s; return ReleaseDC(NULL, d); }
static BOOL W1378_TC w1378_th_b2(W1378Host *s, INT a, BOOL b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL W1378_TC w1378_th_b2i(W1378Host *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL W1378_TC w1378_th_sr(W1378Host *s, INT a, LONG b, INT c, BOOL d) { (void)s;(void)a;(void)b;(void)c;(void)d; return TRUE; }
static BOOL W1378_TC w1378_th_sp(W1378Host *s, INT a, INT b, BOOL c) { (void)s;(void)a;(void)b;(void)c; return TRUE; }
static void W1378_TC w1378_th_inv(W1378Host *s, const RECT *r, BOOL f) { (void)s;(void)r;(void)f; }
static void W1378_TC w1378_th_vc(W1378Host *s, BOOL u) { (void)s;(void)u; }
static BOOL W1378_TC w1378_th_cc(W1378Host *s, HBITMAP b, INT w, INT h) { (void)s;(void)b;(void)w;(void)h; return TRUE; }
static BOOL W1378_TC w1378_th_sc(W1378Host *s, BOOL f) { (void)s;(void)f; return TRUE; }
static BOOL W1378_TC w1378_th_st(W1378Host *s, UINT i, UINT t) { (void)s;(void)i;(void)t; return TRUE; }
static void W1378_TC w1378_th_kt(W1378Host *s, UINT i) { (void)s;(void)i; }
static void W1378_TC w1378_th_scr(W1378Host *s, INT a, INT b, const RECT *c, const RECT *d, HRGN e, RECT *f, UINT g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; }
static void W1378_TC w1378_th_vf(W1378Host *s) { (void)s; }
static void W1378_TC w1378_th_cur(W1378Host *s, HCURSOR c, BOOL f) { (void)s;(void)c;(void)f; }
static BOOL W1378_TC w1378_th_pt(W1378Host *s, POINT *p) { (void)s;(void)p; return TRUE; }
static HRESULT W1378_TC w1378_th_act(W1378Host *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT W1378_TC w1378_th_deact(W1378Host *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT W1378_TC w1378_th_cr(W1378Host *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT W1378_TC w1378_th_in(W1378Host *s, RECT *r) { memset(r, 0, sizeof *r); return S_OK; }
static HRESULT W1378_TC w1378_th_fmt(W1378Host *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF W1378_TC w1378_th_col(W1378Host *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT W1378_TC w1378_th_bs(W1378Host *s, int *p) { (void)s; *p = 1; return S_OK; }
static HRESULT W1378_TC w1378_th_ml(W1378Host *s, DWORD *p) { (void)s; *p = 32767; return S_OK; }
static HRESULT W1378_TC w1378_th_sb(W1378Host *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT W1378_TC w1378_th_pw(W1378Host *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT W1378_TC w1378_th_ac(W1378Host *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT W1378_TC w1378_th_ex(W1378Host *s, SIZEL *p) { (void)s; p->cx = 2000; p->cy = 1000; return S_OK; }
static HRESULT W1378_TC w1378_th_onf(W1378Host *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT W1378_TC w1378_th_pb(W1378Host *s, DWORD m, DWORD *b) { (void)s; *b = m & 3u; return S_OK; }
static HRESULT W1378_TC w1378_th_nt(W1378Host *s, DWORD n, void *p) { (void)s;(void)n;(void)p; return S_OK; }
static HANDLE W1378_TC w1378_th_ig(W1378Host *s) { (void)s; return NULL; }
static void W1378_TC w1378_th_ir(W1378Host *s, HANDLE h) { (void)s;(void)h; }
static HRESULT W1378_TC w1378_th_sw(W1378Host *s, LONG *w) { (void)s; *w = 0; return S_OK; }

static const W1378HostVtbl g_w1378_th_vtbl = {
    w1378_th_qi, w1378_th_add, w1378_th_rel, w1378_th_dc, w1378_th_rdc, w1378_th_b2, w1378_th_b2i,
    w1378_th_sr, w1378_th_sp, w1378_th_inv, w1378_th_vc, w1378_th_cc, w1378_th_sc, w1378_th_b2i,
    w1378_th_st, w1378_th_kt, w1378_th_scr, w1378_th_vc, w1378_th_vf, w1378_th_cur, w1378_th_pt,
    w1378_th_pt, w1378_th_act, w1378_th_deact, w1378_th_cr, w1378_th_in, w1378_th_fmt, w1378_th_fmt,
    w1378_th_col, w1378_th_bs, w1378_th_ml, w1378_th_sb, w1378_th_pw, w1378_th_ac, w1378_th_ex,
    w1378_th_onf, w1378_th_onf, w1378_th_pb, w1378_th_nt, w1378_th_ig, w1378_th_ir, w1378_th_sw
};

typedef struct W1378TS W1378TS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(W1378TS *, const IID *, void **);
    ULONG (WINAPI *AddRef)(W1378TS *);
    ULONG (WINAPI *Release)(W1378TS *);
    HRESULT (W1378_TC *TxSendMessage)(W1378TS *, UINT, WPARAM, LPARAM, LRESULT *);
    void *pad[9];
    HRESULT (W1378_TC *TxGetText)(W1378TS *, BSTR *);
    HRESULT (W1378_TC *TxSetText)(W1378TS *, LPCWSTR);
} W1378TSVtbl;
struct W1378TS { const W1378TSVtbl *lpVtbl; };

static void test_richedit_gettextex(void)
{
    HMODULE re_mod = LoadLibraryW(L"msftedit.dll");
    if (!re_mod) re_mod = LoadLibraryW(L"riched20.dll");
    CHECK(re_mod != NULL);

    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"Hello\r\nRichEdit", WS_POPUP,
                              0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!hw) hw = CreateWindowExW(0, L"RichEdit20W", L"Hello\r\nRichEdit", WS_POPUP,
                                  0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    if (!hw) return;

    WCHAR wbuf[64] = {0};
    char abuf[64] = {0};
    BOOL used_def = TRUE;

    /* Bad pointers & cb==0 */
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)0x1000, (LPARAM)wbuf) == 0);
    MY_GETTEXTEX gt = {0};
    gt.cb = 0; gt.codepage = 1200;
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf) == 0);
    gt.cb = 0; gt.codepage = CP_ACP;
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)abuf) == 0);
    /* cb == 1 for ANSI/UTF-8 -> only NUL fits, 0 chars returned */
    gt.cb = 1; gt.codepage = CP_ACP; gt.lpUsedDefChar = &used_def;
    abuf[0] = 'X';
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)abuf) == 0);
    CHECK(abuf[0] == 0);
    CHECK(used_def == FALSE);
    /* cb == 1 for UTF-16 -> 0 chars */
    gt.cb = 1; gt.codepage = 1200; gt.lpUsedDefChar = NULL;
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf) == 0);
    /* lpDefaultChar != NULL with codepage 1200 -> 0 */
    gt.cb = sizeof(wbuf); gt.codepage = 1200; gt.lpDefaultChar = "?";
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf) == 0);
    /* Unwritable output buffer -> 0, no crash */
    gt.cb = 32; gt.codepage = CP_ACP; gt.lpDefaultChar = NULL;
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)0x1000) == 0);
    /* Normal UTF-16 & ANSI retrieval + ANSI CRLF boundary protection */
    gt.cb = sizeof(wbuf); gt.codepage = 1200; gt.flags = GT_DEFAULT;
    LRESULT n = SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf);
    CHECK(n > 0 && wcsstr(wbuf, L"Hello") != NULL);

    gt.cb = 7; gt.codepage = CP_ACP; gt.flags = GT_USECRLF; gt.lpUsedDefChar = &used_def;
    used_def = TRUE;
    memset(abuf, 'Z', sizeof(abuf));
    n = SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)abuf);
    CHECK(n == 5 && strcmp(abuf, "Hello") == 0 && used_def == FALSE);

    /* Windowless ITextServices::TxSendMessage(EM_GETTEXTEX) delegates to get_text_ex (ANSI CRLF truncation + defchar/cb=0) */
    {
        typedef HRESULT (WINAPI *cts_t)(IUnknown *, void *, IUnknown **);
        cts_t pCTS = re_mod ? (cts_t)(void *)GetProcAddress(re_mod, "CreateTextServices") : NULL;
        const IID *pTS = re_mod ? (const IID *)GetProcAddress(re_mod, "IID_ITextServices") : NULL;
        CHECK(pCTS != NULL && pTS != NULL);
        if (pCTS && pTS) {
            W1378Host host = { &g_w1378_th_vtbl, 1, { 0, 0, 200, 100 } };
            IUnknown *unk = NULL;
            if (pCTS(NULL, &host, &unk) == S_OK && unk) {
                W1378TS *ts = NULL;
                if (unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts) == S_OK && ts) {
                    CHECK(ts->lpVtbl->TxSetText(ts, L"Hello\r\nRichEdit") == S_OK);
                    LRESULT lr = -1;
                    used_def = TRUE;
                    memset(abuf, 'Z', sizeof(abuf));
                    gt.cb = 7; gt.codepage = CP_ACP; gt.flags = GT_USECRLF; gt.lpDefaultChar = NULL; gt.lpUsedDefChar = &used_def;
                    CHECK(ts->lpVtbl->TxSendMessage(ts, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)abuf, &lr) == S_OK);
                    CHECK(lr == 5 && strcmp(abuf, "Hello") == 0 && used_def == FALSE);
                    gt.cb = 0;
                    CHECK(ts->lpVtbl->TxSendMessage(ts, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)abuf, &lr) == S_OK && lr == 0);
                    gt.cb = sizeof(wbuf); gt.codepage = 1200; gt.lpDefaultChar = "?";
                    CHECK(ts->lpVtbl->TxSendMessage(ts, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf, &lr) == S_OK && lr == 0);
                    ts->lpVtbl->Release(ts);
                }
                unk->lpVtbl->Release(unk);
            }
        }
    }

    /* Concurrent TOCTOU race flipping gt.cb between 0 and 32 */
    MY_GETTEXTEX race = {0};
    race.cb = 32; race.codepage = CP_ACP; race.flags = GT_DEFAULT; race.lpUsedDefChar = &used_def;
    g_re_cb_ptr = (volatile DWORD *)&race.cb;
    g_re_stop = 0;
    HANDLE th = CreateThread(NULL, 0, richedit_toctou_flipper, NULL, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < 4000; i++) {
        race.codepage = (i & 1) ? CP_ACP : 1200;
        LRESULT r = SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&race, (LPARAM)abuf);
        CHECK(r >= 0 && r < 32);
    }
    g_re_stop = 1;
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    DestroyWindow(hw);
}

/* =====================================================================
 * 4. PropSheet CreatePropertySheetPage / PropertySheet header probes & TOCTOU
 * ===================================================================== */
static volatile int g_ps_stop = 0;
static volatile DWORD *g_ps_sz_ptr = NULL;
static DWORD g_ps_good_sz = 0;

static DWORD WINAPI propsheet_toctou_flipper(LPVOID arg)
{
    (void)arg;
    while (!g_ps_stop) {
        *g_ps_sz_ptr = g_ps_good_sz;
        *g_ps_sz_ptr = 0x7FFF0000u;
    }
    return 0;
}

static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_propsheet_probes(void)
{
    /* Bad pointers & sizes */
    CHECK(CreatePropertySheetPageW(NULL) == NULL);
    CHECK(CreatePropertySheetPageW((const PROPSHEETPAGEW *)(uintptr_t)0x1000) == NULL);
    PROPSHEETPAGEW psp = {0};
    psp.dwSize = 8;
    CHECK(CreatePropertySheetPageW(&psp) == NULL);
    psp.dwSize = 70000;
    CHECK(CreatePropertySheetPageW(&psp) == NULL);

    CHECK(PropertySheetW(NULL) == -1);
    CHECK(PropertySheetW((const PROPSHEETHEADERW *)(uintptr_t)0x1000) == -1);
    PROPSHEETHEADERW psh = {0};
    psh.dwSize = 8;
    CHECK(PropertySheetW(&psh) == -1);
    psh.dwSize = 70000;
    CHECK(PropertySheetW(&psh) == -1);

    /* Minimal valid in-memory dialog template */
    struct { DLGTEMPLATE d; WORD menu, cls, title; } tmpl = {0};
    tmpl.d.style = DS_CONTROL | WS_CHILD;
    tmpl.d.cx = 80; tmpl.d.cy = 40;

    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(PROPSHEETPAGEW);
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = (LPCDLGTEMPLATEW)&tmpl;
    psp.pszTitle = L"Page1";
    psp.pfnDlgProc = dummy_dlg_proc;

    HPROPSHEETPAGE hpage = CreatePropertySheetPageW(&psp);
    CHECK(hpage != NULL);

    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(PROPSHEETHEADERW);
    psh.dwFlags = PSH_MODELESS;
    psh.pszCaption = L"Sheet1378";
    psh.nPages = 1;
    psh.phpage = &hpage;
    HWND hs = (HWND)PropertySheetW(&psh);
    CHECK(hs != NULL && hs != (HWND)(INT_PTR)-1 && IsWindow(hs));
    if (hs && hs != (HWND)(INT_PTR)-1) DestroyWindow(hs);

    /* Concurrent TOCTOU race flipping psp.dwSize between valid and 0x7FFF0000 */
    g_ps_good_sz = sizeof(PROPSHEETPAGEW);
    g_ps_sz_ptr = (volatile DWORD *)&psp.dwSize;
    g_ps_stop = 0;
    HANDLE th = CreateThread(NULL, 0, propsheet_toctou_flipper, NULL, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < 2000; i++) {
        HPROPSHEETPAGE hp = CreatePropertySheetPageW(&psp);
        if (hp) DestroyPropertySheetPage(hp);
    }
    g_ps_stop = 1;
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* =====================================================================
 * 5. PostMessageW fast path & error codes
 * ===================================================================== */
static void test_postmessage_fastpath(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"pm", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);

    /* Pointer message refused with ERROR_MESSAGE_SYNC_ONLY */
    SetLastError(0);
    CHECK(!PostMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"nope"));
    CHECK(GetLastError() == ERROR_MESSAGE_SYNC_ONLY);

    /* Invalid HWND refused with ERROR_INVALID_WINDOW_HANDLE */
    SetLastError(0);
    CHECK(!PostMessageW((HWND)(uintptr_t)0x12345, WM_USER + 7, 1, 2));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* Valid window post + thread post (NULL hwnd) */
    CHECK(PostMessageW(hw, WM_USER + 77, 0x11, 0x22));
    CHECK(PostMessageW(NULL, WM_USER + 78, 0x33, 0x44));
    MSG msg = {0};
    CHECK(PeekMessageW(&msg, hw, WM_USER + 77, WM_USER + 77, PM_REMOVE));
    CHECK(msg.wParam == 0x11 && msg.lParam == 0x22);
    CHECK(PeekMessageW(&msg, (HWND)-1, WM_USER + 78, WM_USER + 78, PM_REMOVE));
    CHECK(msg.wParam == 0x33 && msg.lParam == 0x44);

    DestroyWindow(hw);
}

/* =====================================================================
 * 6. Live TEB->Peb reads in padded_border & ShowWindow(SW_SHOWDEFAULT)
 * ===================================================================== */
static uint8_t *get_teb(void)
{
    uint8_t *teb = NULL;
#if defined(__x86_64__)
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
#elif defined(__i386__)
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(teb));
#endif
    return teb;
}

static void test_live_teb_peb(void)
{
#if defined(__x86_64__)
    const size_t teb_peb_off = 0x60;
    const size_t peb_pp_off = 0x20;
    const size_t peb_sub_maj_off = 0x118 + 0x14;
    const size_t pp_winflags_off = 0xA4;
    const size_t pp_showwin_off = 0xA8;
#else
    const size_t teb_peb_off = 0x30;
    const size_t peb_pp_off = 0x10;
    const size_t peb_sub_maj_off = 0xA4 + 0x14;
    const size_t pp_winflags_off = 0x68;
    const size_t pp_showwin_off = 0x6C;
#endif
    uint8_t *teb = get_teb();
    CHECK(teb != NULL);
    if (!teb) return;

    uint8_t *orig_peb = *(uint8_t **)(teb + teb_peb_off);
    CHECK(orig_peb != NULL);

    /* Allocate a fake PEB + fake ProcessParameters */
    uint8_t *fake_peb = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *fake_pp = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(fake_peb != NULL && fake_pp != NULL);
    memcpy(fake_peb, orig_peb, 0x200);
    *(void **)(fake_peb + peb_pp_off) = fake_pp;

    /* Redirect TEB->Peb to fake_peb */
    *(uint8_t **)(teb + teb_peb_off) = fake_peb;

    /* 6a. padded_border reads live TEB->Peb ImageSubsystemMajorVersion (reflected in AdjustWindowRectEx frame insets) */
    *(ULONG *)(fake_peb + peb_sub_maj_off) = 5;
    RECT r5 = { 0, 0, 100, 100 };
    CHECK(AdjustWindowRectEx(&r5, WS_CAPTION, FALSE, 0));   /* the only frame that differs: 3 and 8 (Win11 26100, sweep136) */
    *(ULONG *)(fake_peb + peb_sub_maj_off) = 6;
    RECT r6 = { 0, 0, 100, 100 };
    CHECK(AdjustWindowRectEx(&r6, WS_CAPTION, FALSE, 0));
    CHECK(r5.left == -3 && r6.left == -8);
    CHECK(r5.right == 103 && r6.right == 108);

    /* 6b. ShowWindow(SW_SHOWDEFAULT) neither uses nor clears STARTF_USESHOWWINDOW of a copied PEB (Win11 26100, sweep284 show.changed_in_a_copied_PEB*) */
    *(ULONG *)(fake_pp + pp_winflags_off) = STARTF_USESHOWWINDOW;
    *(ULONG *)(fake_pp + pp_showwin_off) = SW_SHOWMAXIMIZED;
    HWND hw = CreateWindowExW(0, L"STATIC", L"pebwin", WS_OVERLAPPEDWINDOW, 10, 10, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    ShowWindow(hw, SW_SHOWDEFAULT);
    CHECK(*(ULONG *)(fake_pp + pp_winflags_off) == STARTF_USESHOWWINDOW);
    CHECK(!IsZoomed(hw) && !IsIconic(hw) && IsWindowVisible(hw));

    /* Restore original TEB->Peb before cleanup */
    *(uint8_t **)(teb + teb_peb_off) = orig_peb;
    DestroyWindow(hw);
    VirtualFree(fake_pp, 0, MEM_RELEASE);
    VirtualFree(fake_peb, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--copydata-child") == 0)
        return run_copydata_child(argv[2]);

    test_comctl_reentrancy();
    test_richedit_gettextex();
    test_propsheet_probes();
    test_postmessage_fastpath();
    test_xproc_copydata();
    test_live_teb_peb();

    if (fails) {
        printf("WAVE_1378_UI_COMCTL_RICHEDIT FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1378_UI_COMCTL_RICHEDIT OK (%d checks)\n", checks);
    return 0;
}
