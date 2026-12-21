/* Wave 1435: Win11 26100 Wine conformance regression tests for user32:dde, user32:input, and display orientation. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddeml.h>
#include <dde.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. Display orientation & EDS_ROTATEDMODE & QueryDisplayConfig rotation ---- */
static void test_display_orientation(void)
{
    DEVMODEW orig, dm, cur;
    DEVMODEA dma;
    LONG res;
    UINT32 np = 0, nm = 0;
    DISPLAYCONFIG_PATH_INFO *pi = NULL;
    DISPLAYCONFIG_MODE_INFO *mi = NULL;
    DWORD i;
    int saw_90 = 0, saw_180 = 0, saw_270 = 0;

    memset(&orig, 0, sizeof(orig));
    orig.dmSize = sizeof(orig);
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &orig, 0), "EnumDisplaySettingsExW current failed");
    CHECK(orig.dmDisplayOrientation == DMDO_DEFAULT, "initial orient=%lu", (unsigned long)orig.dmDisplayOrientation);

    /* Invalid orientation rejected with DISP_CHANGE_BADMODE */
    dm = orig;
    dm.dmFields = DM_DISPLAYORIENTATION | DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmDisplayOrientation = 4;
    res = ChangeDisplaySettingsExW(NULL, &dm, NULL, 0, NULL);
    CHECK(res == DISP_CHANGE_BADMODE, "invalid orient returned %ld", (long)res);

    /* Set DMDO_180 */
    dm = orig;
    dm.dmFields = DM_DISPLAYORIENTATION | DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmDisplayOrientation = DMDO_180;
    res = ChangeDisplaySettingsExW(NULL, &dm, NULL, 0, NULL);
    CHECK(res == DISP_CHANGE_SUCCESSFUL, "DMDO_180 change returned %ld", (long)res);

    memset(&cur, 0, sizeof(cur));
    cur.dmSize = sizeof(cur);
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &cur, EDS_ROTATEDMODE), "EnumDisplaySettingsExW rotated failed");
    CHECK(cur.dmDisplayOrientation == DMDO_180, "expected DMDO_180 got %lu", (unsigned long)cur.dmDisplayOrientation);

    /* Enum without EDS_ROTATEDMODE reports current orientation */
    memset(&cur, 0, sizeof(cur));
    cur.dmSize = sizeof(cur);
    CHECK(EnumDisplaySettingsExW(NULL, 0, &cur, 0), "EnumDisplaySettingsExW mode 0 failed");
    CHECK(cur.dmDisplayOrientation == DMDO_180, "mode 0 orient=%lu", (unsigned long)cur.dmDisplayOrientation);

    /* QueryDisplayConfig reports DISPLAYCONFIG_ROTATION_ROTATE180 (3) */
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) == ERROR_SUCCESS && np > 0 && nm > 0) {
        pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        CHECK(pi && mi, "alloc dc");
        if (pi && mi) {
            CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS, "QDC failed");
            CHECK(pi[0].targetInfo.rotation == DISPLAYCONFIG_ROTATION_ROTATE180,
                  "QDC rotation=%u expected 3", (unsigned)pi[0].targetInfo.rotation);
        }
        free(pi);
        free(mi);
    }

    /* Set DMDO_90 with swapped dimensions: QueryDisplayConfig must sync mode BEFORE monitor_rect (Finding 5) */
    dm = orig;
    dm.dmFields = DM_DISPLAYORIENTATION | DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmDisplayOrientation = DMDO_90;
    dm.dmPelsWidth = orig.dmPelsHeight;
    dm.dmPelsHeight = orig.dmPelsWidth;
    res = ChangeDisplaySettingsExW(NULL, &dm, NULL, 0, NULL);
    CHECK(res == DISP_CHANGE_SUCCESSFUL, "DMDO_90 change returned %ld", (long)res);
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) == ERROR_SUCCESS && np > 0 && nm > 0) {
        pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        CHECK(pi && mi, "alloc dc 90");
        if (pi && mi) {
            UINT32 si;
            CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS, "QDC 90 failed");
            CHECK(pi[0].targetInfo.rotation == DISPLAYCONFIG_ROTATION_ROTATE90,
                  "QDC 90 rotation=%u expected 2", (unsigned)pi[0].targetInfo.rotation);
            si = pi[0].sourceInfo.modeInfoIdx;
            CHECK(si < nm && mi[si].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE, "QDC 90 bad source idx %u", (unsigned)si);
            if (si < nm) {
                CHECK(mi[si].sourceMode.width == orig.dmPelsHeight && mi[si].sourceMode.height == orig.dmPelsWidth,
                      "QDC 90 sourceMode %ux%u expected %lux%lu",
                      (unsigned)mi[si].sourceMode.width, (unsigned)mi[si].sourceMode.height,
                      (unsigned long)orig.dmPelsHeight, (unsigned long)orig.dmPelsWidth);
            }
        }
        free(pi);
        free(mi);
    }

    /* EDS_ROTATEDMODE enumerates all 4 orientations with w/h swapped on 90/270 */
    memset(&dma, 0, sizeof(dma));
    dma.dmSize = sizeof(dma);
    for (i = 0; EnumDisplaySettingsExA(NULL, i, &dma, EDS_ROTATEDMODE); i++) {
        if (dma.dmDisplayOrientation == DMDO_90 && dma.dmPelsWidth == orig.dmPelsHeight && dma.dmPelsHeight == orig.dmPelsWidth)
            saw_90 = 1;
        if (dma.dmDisplayOrientation == DMDO_180 && dma.dmPelsWidth == orig.dmPelsWidth && dma.dmPelsHeight == orig.dmPelsHeight)
            saw_180 = 1;
        if (dma.dmDisplayOrientation == DMDO_270 && dma.dmPelsWidth == orig.dmPelsHeight && dma.dmPelsHeight == orig.dmPelsWidth)
            saw_270 = 1;
    }
    CHECK(saw_90 && saw_180 && saw_270, "EDS_ROTATEDMODE missing orientations: 90=%d 180=%d 270=%d", saw_90, saw_180, saw_270);

    /* Restore default */
    res = ChangeDisplaySettingsExW(NULL, NULL, NULL, 0, NULL);
    CHECK(res == DISP_CHANGE_SUCCESSFUL, "restore returned %ld", (long)res);
    memset(&cur, 0, sizeof(cur));
    cur.dmSize = sizeof(cur);
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &cur, 0), "Enum current after restore failed");
    CHECK(cur.dmDisplayOrientation == DMDO_DEFAULT, "restored orient=%lu", (unsigned long)cur.dmDisplayOrientation);
}

/* ---- 2. Input: MAPVK_VK_TO_VSC_EX(VK_CANCEL), GetKeyboardState vs GetKeyState, RIDEV_NOLEGACY ---- */
struct ks_sync_ctx {
    HANDLE ev_ready;
    HANDLE ev_pressed;
    HANDLE ev_checked_press;
    HANDLE ev_released;
    int ok_before_press;
    int ok_key_press;
    int ok_after_press;
    int ok_before_rel;
    int ok_key_rel;
    int ok_after_rel;
};

static DWORD WINAPI ks_worker_thread(void *arg)
{
    struct ks_sync_ctx *c = (struct ks_sync_ctx *)arg;
    MSG msg;
    BYTE ks[256];

    PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(c->ev_ready);
    WaitForSingleObject(c->ev_pressed, 5000);

    memset(ks, 0, sizeof(ks));
    GetKeyboardState(ks);
    c->ok_before_press = !(ks['X'] & 0x80);
    c->ok_key_press = (GetKeyState('X') & 0x8000) != 0;
    memset(ks, 0, sizeof(ks));
    GetKeyboardState(ks);
    c->ok_after_press = (ks['X'] & 0x80) != 0;

    SetEvent(c->ev_checked_press);
    WaitForSingleObject(c->ev_released, 5000);

    memset(ks, 0, sizeof(ks));
    GetKeyboardState(ks);
    c->ok_before_rel = (ks['X'] & 0x80) != 0;
    c->ok_key_rel = !(GetKeyState('X') & 0x8000);
    memset(ks, 0, sizeof(ks));
    GetKeyboardState(ks);
    c->ok_after_rel = !(ks['X'] & 0x80);
    return 0;
}

static int g_got_legacy_mm = 0;
static LRESULT CALLBACK raw_mm_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MOUSEMOVE) g_got_legacy_mm++;
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_input_fixes(void)
{
    HKL kl = GetKeyboardLayout(0);
    UINT scA = MapVirtualKeyExA(VK_CANCEL, MAPVK_VK_TO_VSC_EX, kl);
    UINT scW = MapVirtualKeyExW(VK_CANCEL, MAPVK_VK_TO_VSC_EX, kl);
    CHECK(scA == 0xe046, "MAPVK_VK_TO_VSC_EX A VK_CANCEL got 0x%x", scA);
    CHECK(scW == 0xe046, "MAPVK_VK_TO_VSC_EX W VK_CANCEL got 0x%x", scW);

    /* GetKeyboardState must not pull async state until GetKeyState syncs */
    {
        struct ks_sync_ctx ctx;
        HWND hwnd;
        HANDLE th;
        MSG msg;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ev_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
        ctx.ev_pressed = CreateEventA(NULL, FALSE, FALSE, NULL);
        ctx.ev_checked_press = CreateEventA(NULL, FALSE, FALSE, NULL);
        ctx.ev_released = CreateEventA(NULL, FALSE, FALSE, NULL);
        hwnd = CreateWindowA("static", "ks", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);

        th = CreateThread(NULL, 0, ks_worker_thread, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ev_ready, 5000);

        keybd_event('X', 0, 0, 0);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        SetEvent(ctx.ev_pressed);
        WaitForSingleObject(ctx.ev_checked_press, 5000);

        keybd_event('X', 0, KEYEVENTF_KEYUP, 0);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        SetEvent(ctx.ev_released);
        WaitForSingleObject(th, 5000);

        CHECK(ctx.ok_before_press, "GetKeyboardState pulled async press before GetKeyState");
        CHECK(ctx.ok_key_press, "GetKeyState missed async press");
        CHECK(ctx.ok_after_press, "GetKeyboardState missed synced press");
        CHECK(ctx.ok_before_rel, "GetKeyboardState pulled async release before GetKeyState");
        CHECK(ctx.ok_key_rel, "GetKeyState missed async release");
        CHECK(ctx.ok_after_rel, "GetKeyboardState missed synced release");

        CloseHandle(th);
        DestroyWindow(hwnd);
        CloseHandle(ctx.ev_ready);
        CloseHandle(ctx.ev_pressed);
        CloseHandle(ctx.ev_checked_press);
        CloseHandle(ctx.ev_released);
    }

    /* RIDEV_NOLEGACY discards pending coalescible WM_MOUSEMOVE */
    {
        HWND hwnd = CreateWindowA("static", "mm", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        RAWINPUTDEVICE rid;
        INPUT inp;
        MSG msg;
        SetWindowLongPtrA(hwnd, GWLP_WNDPROC, (LONG_PTR)raw_mm_wndproc);
        SetCursorPos(50, 50);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);

        g_got_legacy_mm = 0;
        SetCursorPos(55, 55);
        rid.usUsagePage = 0x01;
        rid.usUsage = 0x02;
        rid.dwFlags = RIDEV_NOLEGACY;
        rid.hwndTarget = hwnd;
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "RegisterRawInputDevices NOLEGACY failed");
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        CHECK(g_got_legacy_mm == 0, "expected 0 WM_MOUSEMOVE after SetCursorPos+NOLEGACY, got %d", g_got_legacy_mm);

        rid.dwFlags = RIDEV_REMOVE;
        rid.hwndTarget = NULL;
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "RegisterRawInputDevices REMOVE failed");
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);

        g_got_legacy_mm = 0;
        memset(&inp, 0, sizeof(inp));
        inp.type = INPUT_MOUSE;
        inp.mi.dwFlags = MOUSEEVENTF_MOVE;
        inp.mi.dx = 4;
        inp.mi.dy = 4;
        CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "SendInput move failed");
        rid.dwFlags = RIDEV_NOLEGACY;
        rid.hwndTarget = hwnd;
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "RegisterRawInputDevices NOLEGACY 2 failed");
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        CHECK(g_got_legacy_mm == 0, "expected 0 WM_MOUSEMOVE after SendInput+NOLEGACY, got %d", g_got_legacy_mm);

        rid.dwFlags = RIDEV_REMOVE;
        rid.hwndTarget = NULL;
        RegisterRawInputDevices(&rid, 1, sizeof(rid));
        DestroyWindow(hwnd);
    }
}

/* ---- 3. DDE: XTYP_REGISTER self + instance HSZ, fAckReq, raw server REQUEST/POKE/EXECUTE, A/W execute, errors ---- */
static int g_raw_srv_ack_count = 0;
static char g_raw_srv_exec_got[64];
static LRESULT CALLBACK raw_dde_srv_a_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DDE_INITIATE) {
        ATOM svc = GlobalAddAtomA("T1435RawSrv");
        if (LOWORD(lp) == svc) {
            SendMessageA((HWND)wp, WM_DDE_ACK, (WPARAM)hwnd, lp);
        }
        GlobalDeleteAtom(svc);
        return 0;
    }
    if (msg == WM_DDE_REQUEST) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(DDEDATA) + 10);
        DDEDATA *d = (DDEDATA *)GlobalLock(hg);
        memset(d, 0, sizeof(DDEDATA) + 10);
        d->fResponse = TRUE;
        d->fAckReq = TRUE;
        d->fRelease = TRUE;
        d->cfFormat = CF_TEXT;
        strcpy((char *)d->Value, "hello");
        GlobalUnlock(hg);
        PostMessageA((HWND)wp, WM_DDE_DATA, (WPARAM)hwnd, PackDDElParam(WM_DDE_DATA, (UINT_PTR)hg, HIWORD(lp)));
        return 0;
    }
    if (msg == WM_DDE_EXECUTE) {
        UINT_PTR lo = 0, hi = 0;
        UnpackDDElParam(WM_DDE_EXECUTE, lp, &lo, &hi);
        char *p = (char *)GlobalLock((HGLOBAL)hi);
        if (p) {
            strncpy(g_raw_srv_exec_got, p, sizeof(g_raw_srv_exec_got) - 1);
            g_raw_srv_exec_got[sizeof(g_raw_srv_exec_got) - 1] = 0;
            GlobalUnlock((HGLOBAL)hi);
        }
        PostMessageA((HWND)wp, WM_DDE_ACK, (WPARAM)hwnd, ReuseDDElParam(lp, WM_DDE_EXECUTE, WM_DDE_ACK, DDE_FACK, hi));
        return 0;
    }
    if (msg == WM_DDE_ACK) {
        g_raw_srv_ack_count++;
        return 0;
    }
    if (msg == WM_DDE_TERMINATE) {
        PostMessageA((HWND)wp, WM_DDE_TERMINATE, (WPARAM)hwnd, 0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static HDDEDATA CALLBACK dummy_cli_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                      HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uType; (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)d1; (void)d2;
    return NULL;
}

static DWORD g_ddeml_srv_inst = 0;
static HCONV g_ddeml_srv_conv = NULL;
static int g_reg_seen = 0, g_conn_seen = 0, g_req_seen = 0, g_poke_seen = 0, g_exec_seen = 0;
static ULONG_PTR g_conn_d1 = 0xdeadbeef;
static char g_exec_srv_got[64];

static HDDEDATA CALLBACK ddeml_srv_a_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                        HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    char buf[128] = {0};
    DWORD sz = 0;
    (void)hsz1; (void)d2;
    switch (uType) {
    case XTYP_REGISTER:
        g_reg_seen++;
        sz = DdeQueryStringA(g_ddeml_srv_inst, hsz2, buf, sizeof(buf), CP_WINANSI);
        CHECK(strncmp(buf, "T1435DdemlSrv(0x", 16) == 0 && buf[sz - 1] == ')' &&
              sz == 13 + 4 + 2 * sizeof(ULONG_PTR),
              "XTYP_REGISTER hsz2='%s' len=%lu", buf, (unsigned long)sz);
        return (HDDEDATA)TRUE;
    case XTYP_CONNECT:
        g_conn_seen++;
        g_conn_d1 = d1;
        return (HDDEDATA)TRUE;
    case XTYP_CONNECT_CONFIRM:
        g_ddeml_srv_conv = hconv;
        return (HDDEDATA)TRUE;
    case XTYP_REQUEST:
        g_req_seen++;
        if (uFmt == CF_TEXT && hsz2) {
            DdeQueryStringA(g_ddeml_srv_inst, hsz2, buf, sizeof(buf), CP_WINANSI);
            if (!strcmp(buf, "okitem"))
                return DdeCreateDataHandle(g_ddeml_srv_inst, (LPBYTE)"reply1435", 10, 0, hsz2, CF_TEXT, 0);
        }
        return NULL;
    case XTYP_POKE:
        g_poke_seen++;
        return (HDDEDATA)DDE_FACK;
    case XTYP_EXECUTE:
        g_exec_seen++;
        memset(g_exec_srv_got, 0, sizeof(g_exec_srv_got));
        DdeGetData(hdata, (LPBYTE)g_exec_srv_got, sizeof(g_exec_srv_got) - 1, 0);
        return (HDDEDATA)DDE_FACK;
    default:
        return NULL;
    }
}

static HWND g_raw_cli_srv = NULL;
static int g_raw_cli_acks = 0, g_raw_cli_datas = 0, g_raw_cli_terms = 0;
static UINT_PTR g_last_ack_lo = 0, g_last_ack_hi = 0;
static char g_last_data_val[64];

static LRESULT CALLBACK raw_dde_cli_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    UINT_PTR lo = 0, hi = 0;
    if (msg == WM_DDE_ACK) {
        if (!g_raw_cli_srv) {
            g_raw_cli_srv = (HWND)wp;
        } else {
            UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi);
            FreeDDElParam(WM_DDE_ACK, lp);
            g_last_ack_lo = lo;
            g_last_ack_hi = hi;
            g_raw_cli_acks++;
        }
        return 0;
    }
    if (msg == WM_DDE_DATA) {
        UnpackDDElParam(WM_DDE_DATA, lp, &lo, &hi);
        FreeDDElParam(WM_DDE_DATA, lp);
        DDEDATA *d = (DDEDATA *)GlobalLock((HGLOBAL)lo);
        if (d) {
            strncpy(g_last_data_val, (const char *)d->Value, sizeof(g_last_data_val) - 1);
            GlobalUnlock((HGLOBAL)lo);
        }
        GlobalFree((HGLOBAL)lo);
        g_raw_cli_datas++;
        return 0;
    }
    if (msg == WM_DDE_TERMINATE) {
        g_raw_cli_terms++;
        if (g_raw_cli_terms <= 3 && wp)
            PostMessageA((HWND)wp, WM_DDE_TERMINATE, (WPARAM)hwnd, 0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void pump_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    MSG msg;
    while ((LONG)(end - GetTickCount()) > 0) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        Sleep(5);
    }
}

static void test_dde_fixes(void)
{
    /* Part A: Unicode DDEML client -> ANSI raw server (fAckReq, W->A execute, CONVINFO, error codes) */
    {
        WNDCLASSA wc;
        HWND srv_hwnd;
        DWORD inst = 0, res = 0;
        HSZ hSvc, hTop, hItem;
        HCONV hConv;
        CONVINFO ci;
        HDDEDATA hd;
        static const WCHAR wcmd[] = L"cmd_from_unicode";

        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = raw_dde_srv_a_proc;
        wc.lpszClassName = "T1435RawSrvCls";
        wc.hInstance = GetModuleHandleA(NULL);
        RegisterClassA(&wc);
        srv_hwnd = CreateWindowA("T1435RawSrvCls", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
        CHECK(srv_hwnd != NULL, "CreateWindowA raw srv failed");

        CHECK(DdeInitializeW(&inst, dummy_cli_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitializeW failed");

        /* NULL HCONV -> DMLERR_INVALIDPARAMETER */
        DdeGetLastError(inst);
        hd = DdeClientTransaction(NULL, 0, NULL, NULL, CF_TEXT, XTYP_REQUEST, 1000, &res);
        CHECK(hd == NULL && DdeGetLastError(inst) == DMLERR_INVALIDPARAMETER, "NULL hconv did not set INVALIDPARAMETER");

        hSvc = DdeCreateStringHandleW(inst, L"T1435RawSrv", CP_WINUNICODE);
        hTop = DdeCreateStringHandleW(inst, L"Topic", CP_WINUNICODE);
        hItem = DdeCreateStringHandleW(inst, L"Item", CP_WINUNICODE);

        hConv = DdeConnect(inst, hSvc, hTop, NULL);
        CHECK(hConv != NULL, "DdeConnect to raw ANSI server failed");

        memset(&ci, 0, sizeof(ci));
        ci.cb = sizeof(ci);
        CHECK(DdeQueryConvInfo(hConv, QID_SYNC, &ci) == sizeof(ci), "DdeQueryConvInfo failed");
        CHECK((ci.wStatus & DDE_FACK) != 0, "CONVINFO wStatus missing DDE_FACK: 0x%x", ci.wStatus);
        CHECK(ci.hwnd != NULL && IsWindowUnicode(ci.hwnd), "CONVINFO hwnd not Unicode");
        CHECK(ci.hwndPartner == srv_hwnd, "CONVINFO hwndPartner mismatch");

        /* XTYP_REQUEST with fAckReq=TRUE -> DMLERR_MEMORY_ERROR and NO WM_DDE_ACK sent */
        g_raw_srv_ack_count = 0;
        DdeGetLastError(inst);
        hd = DdeClientTransaction(NULL, 0, hConv, hItem, CF_TEXT, XTYP_REQUEST, 2000, &res);
        CHECK(hd != NULL, "fAckReq request returned NULL");
        CHECK(DdeGetLastError(inst) == DMLERR_MEMORY_ERROR, "fAckReq expected DMLERR_MEMORY_ERROR");
        pump_ms(30);
        CHECK(g_raw_srv_ack_count == 0, "unexpected WM_DDE_ACK sent on fAckReq REQUEST: %d", g_raw_srv_ack_count);
        if (hd) DdeFreeDataHandle(hd);

        /* XTYP_EXECUTE W client -> A server must convert W->A */
        memset(g_raw_srv_exec_got, 0, sizeof(g_raw_srv_exec_got));
        hd = DdeClientTransaction((LPBYTE)wcmd, sizeof(wcmd), hConv, NULL, 0, XTYP_EXECUTE, 2000, &res);
        CHECK(hd != NULL && res == DDE_FACK, "W->A execute failed");
        CHECK(strcmp(g_raw_srv_exec_got, "cmd_from_unicode") == 0, "W->A execute got '%s'", g_raw_srv_exec_got);

        CHECK(DdeDisconnect(hConv), "DdeDisconnect failed");
        DdeGetLastError(inst);
        CHECK(DdeQueryConvInfo(hConv, QID_SYNC, &ci) == 0, "DdeQueryConvInfo after disconnect succeeded");
        CHECK(DdeGetLastError(inst) == DMLERR_INVALIDPARAMETER, "DdeQueryConvInfo after disconnect wrong err");

        DdeFreeStringHandle(inst, hSvc);
        DdeFreeStringHandle(inst, hTop);
        DdeFreeStringHandle(inst, hItem);
        DdeUninitialize(inst);
        DestroyWindow(srv_hwnd);
    }

    /* Part B: Raw WM_DDE client -> ANSI DDEML server (XTYP_REGISTER, dwData1==0, REQUEST, POKE, EXECUTE W->A heuristic) */
    {
        WNDCLASSA wc;
        HWND cli_hwnd;
        HSZ hSvc;
        ATOM aSvc, aTop, aItem, aBadItem;
        HGLOBAL hg;
        DDEPOKE *pk;
        static const WCHAR wide_exec[] = L"wide_to_ansi_exec";

        g_ddeml_srv_inst = 0;
        g_reg_seen = g_conn_seen = g_req_seen = g_poke_seen = g_exec_seen = 0;
        g_conn_d1 = 0xdeadbeef;
        CHECK(DdeInitializeA(&g_ddeml_srv_inst, ddeml_srv_a_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR, "DdeInitializeA srv failed");
        hSvc = DdeCreateStringHandleA(g_ddeml_srv_inst, "T1435DdemlSrv", CP_WINANSI);
        CHECK(DdeNameService(g_ddeml_srv_inst, hSvc, NULL, DNS_REGISTER) != NULL, "DdeNameService failed");
        CHECK(g_reg_seen == 1, "registering server did not receive XTYP_REGISTER: %d", g_reg_seen);

        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = raw_dde_cli_proc;
        wc.lpszClassName = "T1435RawCliCls";
        wc.hInstance = GetModuleHandleA(NULL);
        RegisterClassA(&wc);
        cli_hwnd = CreateWindowA("T1435RawCliCls", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
        CHECK(cli_hwnd != NULL, "CreateWindowA raw cli failed");

        aSvc = GlobalAddAtomA("T1435DdemlSrv");
        aTop = GlobalAddAtomA("Topic");
        g_raw_cli_srv = NULL;
        SendMessageA(HWND_BROADCAST, WM_DDE_INITIATE, (WPARAM)cli_hwnd, MAKELONG(aSvc, aTop));
        CHECK(g_raw_cli_srv != NULL && g_conn_seen == 1, "raw initiate to DDEML server failed");
        CHECK(g_conn_d1 == 0, "raw WM_DDE_INITIATE expected dwData1==0, got %p", (void *)g_conn_d1);

        /* WM_DDE_REQUEST negative -> ACK preserves item atom */
        aBadItem = GlobalAddAtomA("baditem");
        g_raw_cli_acks = 0;
        PostMessageA(g_raw_cli_srv, WM_DDE_REQUEST, (WPARAM)cli_hwnd, PackDDElParam(WM_DDE_REQUEST, CF_TEXT, aBadItem));
        pump_ms(50);
        CHECK(g_raw_cli_acks == 1 && (g_last_ack_lo & DDE_FACK) == 0 && g_last_ack_hi == aBadItem,
              "rejected REQUEST ACK mismatch: cnt=%d lo=0x%Ix hi=0x%Ix exp=0x%x",
              g_raw_cli_acks, g_last_ack_lo, g_last_ack_hi, (unsigned)aBadItem);

        /* WM_DDE_REQUEST positive -> WM_DDE_DATA */
        aItem = GlobalAddAtomA("okitem");
        g_raw_cli_datas = 0;
        memset(g_last_data_val, 0, sizeof(g_last_data_val));
        PostMessageA(g_raw_cli_srv, WM_DDE_REQUEST, (WPARAM)cli_hwnd, PackDDElParam(WM_DDE_REQUEST, CF_TEXT, aItem));
        pump_ms(50);
        CHECK(g_raw_cli_datas == 1 && strcmp(g_last_data_val, "reply1435") == 0,
              "accepted REQUEST DATA mismatch: cnt=%d val='%s'", g_raw_cli_datas, g_last_data_val);

        /* WM_DDE_POKE with NULL hPoke -> negative ACK preserving item atom, no XTYP_POKE */
        g_raw_cli_acks = 0;
        PostMessageA(g_raw_cli_srv, WM_DDE_POKE, (WPARAM)cli_hwnd, PackDDElParam(WM_DDE_POKE, 0, aItem));
        pump_ms(50);
        CHECK(g_poke_seen == 0 && g_raw_cli_acks == 1 && (g_last_ack_lo & DDE_FACK) == 0 && g_last_ack_hi == aItem,
              "NULL POKE mismatch: seen=%d acks=%d lo=0x%Ix hi=0x%Ix", g_poke_seen, g_raw_cli_acks, g_last_ack_lo, g_last_ack_hi);

        /* WM_DDE_POKE valid -> positive ACK preserving item atom */
        hg = GlobalAlloc(GMEM_DDESHARE, sizeof(DDEPOKE) + 8);
        pk = (DDEPOKE *)GlobalLock(hg);
        memset(pk, 0, sizeof(DDEPOKE) + 8);
        pk->fRelease = TRUE;
        pk->cfFormat = CF_TEXT;
        strcpy((char *)pk->Value, "pk1435");
        GlobalUnlock(hg);
        g_raw_cli_acks = 0;
        PostMessageA(g_raw_cli_srv, WM_DDE_POKE, (WPARAM)cli_hwnd, PackDDElParam(WM_DDE_POKE, (UINT_PTR)hg, aItem));
        pump_ms(50);
        CHECK(g_poke_seen == 1 && g_raw_cli_acks == 1 && (g_last_ack_lo & DDE_FACK) != 0 && g_last_ack_hi == aItem,
              "valid POKE mismatch: seen=%d acks=%d lo=0x%Ix hi=0x%Ix", g_poke_seen, g_raw_cli_acks, g_last_ack_lo, g_last_ack_hi);

        /* WM_DDE_POKE with wParam == 0 must leave same-process caller HGLOBAL intact (Finding 2) */
        {
            HGLOBAL hg_nullcli = GlobalAlloc(GMEM_MOVEABLE, sizeof(DDEPOKE) + 8);
            DDEPOKE *pk0 = (DDEPOKE *)GlobalLock(hg_nullcli);
            memset(pk0, 0, sizeof(DDEPOKE) + 8);
            pk0->fRelease = TRUE;
            pk0->cfFormat = CF_TEXT;
            strcpy((char *)pk0->Value, "keep_pk");
            GlobalUnlock(hg_nullcli);
            PostMessageA(g_raw_cli_srv, WM_DDE_POKE, 0, PackDDElParam(WM_DDE_POKE, (UINT_PTR)hg_nullcli, aItem));
            pump_ms(30);
            CHECK(g_poke_seen == 1, "NULL-cli POKE should not invoke callback: %d", g_poke_seen);
            CHECK(GlobalSize(hg_nullcli) >= sizeof(DDEPOKE) + 8, "NULL-cli POKE freed caller HGLOBAL");
            pk0 = (DDEPOKE *)GlobalLock(hg_nullcli);
            CHECK(pk0 != NULL && strcmp((char *)pk0->Value, "keep_pk") == 0, "NULL-cli POKE corrupted caller HGLOBAL");
            if (pk0) GlobalUnlock(hg_nullcli);
            CHECK(GlobalFree(hg_nullcli) == NULL, "NULL-cli POKE GlobalFree failed");
        }

        /* WM_DDE_EXECUTE with NULL lParam or NULL hwnd ignored, leaving caller HGLOBAL intact (Finding 2) */
        {
            HGLOBAL hg_nullcli = GlobalAlloc(GMEM_MOVEABLE, 16);
            char *p0 = (char *)GlobalLock(hg_nullcli);
            strcpy(p0, "keep_exec");
            GlobalUnlock(hg_nullcli);
            g_raw_cli_acks = 0;
            PostMessageA(g_raw_cli_srv, WM_DDE_EXECUTE, (WPARAM)cli_hwnd, 0);
            PostMessageA(g_raw_cli_srv, WM_DDE_EXECUTE, 0, (LPARAM)hg_nullcli);
            pump_ms(30);
            CHECK(g_exec_seen == 0 && g_raw_cli_acks == 0, "NULL EXECUTE should be ignored: seen=%d acks=%d", g_exec_seen, g_raw_cli_acks);
            CHECK(GlobalSize(hg_nullcli) >= 16, "NULL-cli EXECUTE freed caller HGLOBAL");
            p0 = (char *)GlobalLock(hg_nullcli);
            CHECK(p0 != NULL && strcmp(p0, "keep_exec") == 0, "NULL-cli EXECUTE corrupted caller HGLOBAL");
            if (p0) GlobalUnlock(hg_nullcli);
            CHECK(GlobalFree(hg_nullcli) == NULL, "NULL-cli EXECUTE GlobalFree failed");
        }

        /* WM_DDE_EXECUTE with UTF-16 ASCII command to ANSI DDEML server -> heuristic converts W->A */
        hg = GlobalAlloc(GMEM_DDESHARE, sizeof(wide_exec));
        memcpy(GlobalLock(hg), wide_exec, sizeof(wide_exec));
        GlobalUnlock(hg);
        g_raw_cli_acks = 0;
        PostMessageA(g_raw_cli_srv, WM_DDE_EXECUTE, (WPARAM)cli_hwnd, (LPARAM)hg);
        pump_ms(50);
        CHECK(g_exec_seen == 1 && g_raw_cli_acks == 1 && g_last_ack_hi == (UINT_PTR)hg,
              "EXECUTE mismatch: seen=%d acks=%d hi=%p exp=%p", g_exec_seen, g_raw_cli_acks, (void *)g_last_ack_hi, (void *)hg);
        CHECK(strcmp(g_exec_srv_got, "wide_to_ansi_exec") == 0, "server A exec heuristic got '%s'", g_exec_srv_got);
        GlobalFree(hg);

        /* Server-initiated DdeDisconnect + client WM_DDE_TERMINATE reply must NOT ping-pong (Finding 3) */
        g_raw_cli_terms = 0;
        CHECK(g_ddeml_srv_conv != NULL, "missing server HCONV");
        CHECK(DdeDisconnect(g_ddeml_srv_conv), "server DdeDisconnect failed");
        pump_ms(60);
        CHECK(g_raw_cli_terms == 1, "expected exactly 1 WM_DDE_TERMINATE on server DdeDisconnect, got %d", g_raw_cli_terms);

        GlobalDeleteAtom(aSvc);
        GlobalDeleteAtom(aTop);
        GlobalDeleteAtom(aItem);
        GlobalDeleteAtom(aBadItem);
        DestroyWindow(cli_hwnd);
        DdeFreeStringHandle(g_ddeml_srv_inst, hSvc);
        DdeUninitialize(g_ddeml_srv_inst);
    }
}

int main(void)
{
    test_display_orientation();
    test_input_fixes();
    test_dde_fixes();
    if (g_fail) {
        fprintf(stderr, "CONF_U32_DDE_INP_MON_1435 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("CONF_U32_DDE_INP_MON_1435 OK\n");
    return 0;
}
