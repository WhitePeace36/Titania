/*
 * Regression test for Wave CD (1439):
 *   1. kbdus.dll builtin + KbdLayerDescriptor (dual-arch x64/WOW64 64-bit KBDTABLES ABI,
 *      Layout File registry lookup, fLocaleFlags KBD_VERSION=1 / no KLLF_ALTGR, scan table).
 *   2. 2-pass EndDeferWindowPos (WM_WINDOWPOSCHANGING for every window before z-order,
 *      single EVENT_OBJECT_REORDER, WM_WINDOWPOSCHANGED, and preserving WM_WINDOWPOSCHANGING edits).
 *   3. ShowWindow SW_NORMALNA (0xCC): no-op on normal hidden window, HCBT_MINMAX(0xCC) +
 *      SWP_SHOWWINDOW preserved on WM_SETREDRAW(0) restore, plus full MDI maximized switch
 *      (WM_MDIACTIVATE) and close (SC_CLOSE / WM_MDIDESTROY) sequences.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

#ifndef SW_NORMALNA
#define SW_NORMALNA 0xCC
#endif
#ifndef SWP_STATECHANGED
#define SWP_STATECHANGED 0x8000
#endif
#ifndef EVENT_OBJECT_REORDER
#define EVENT_OBJECT_REORDER 0x8004
#endif
#ifndef EVENT_OBJECT_LOCATIONCHANGE
#define EVENT_OBJECT_LOCATIONCHANGE 0x800B
#endif

/* ---- 1. KBDUS.DLL + KbdLayerDescriptor ---- */
typedef struct {
    UINT64 pCharModifiers;
    UINT64 pVkToWcharTable;
    UINT64 pDeadKey;
    UINT64 pKeyNames;
    UINT64 pKeyNamesExt;
    UINT64 pKeyNamesDead;
    UINT64 pusVSCtoVK;
    BYTE   bMaxVSCtoVK;
    UINT64 pVSCtoVK_E0;
    UINT64 pVSCtoVK_E1;
    DWORD  fLocaleFlags;
    BYTE   nLgMax;
    BYTE   cbLgEntry;
    UINT64 pLigature;
    DWORD  dwType;
    DWORD  dwSubType;
} KBDTABLES64_TEST;

typedef struct {
    UINT64 pVkToBit;
    WORD   wMaxModBits;
    BYTE   ModNumber[8];
} MODIFIERS64_TEST;

static void test_kbdus_descriptor(void)
{
    WCHAR reg_path[MAX_PATH] = L"System\\CurrentControlSet\\Control\\Keyboard Layouts\\";
    WCHAR layout_file[MAX_PATH] = {0};
    DWORD cb = sizeof(layout_file);
    BOOL ok = GetKeyboardLayoutNameW(reg_path + lstrlenW(reg_path));
    CHECK(ok, "GetKeyboardLayoutNameW failed");
    LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE, reg_path, L"Layout File",
                           RRF_RT_REG_SZ, NULL, layout_file, &cb);
    CHECK(rc == ERROR_SUCCESS, "RegGetValueW(Layout File) failed: %ld", rc);

    HMODULE mod = LoadLibraryW(L"KBDUS.DLL");
    CHECK(mod != NULL, "LoadLibraryW(KBDUS.DLL) failed: %lu", GetLastError());
    if (!mod) return;

    typedef void *(__cdecl *kbd_desc_fn)(void);
    kbd_desc_fn pDesc = (kbd_desc_fn)(void *)GetProcAddress(mod, "KbdLayerDescriptor");
    CHECK(pDesc != NULL, "GetProcAddress(KbdLayerDescriptor) failed: %lu", GetLastError());
    if (pDesc) {
        const KBDTABLES64_TEST *t = (const KBDTABLES64_TEST *)pDesc();
        CHECK(t != NULL, "KbdLayerDescriptor() returned NULL");
        if (t) {
            CHECK(HIWORD(t->fLocaleFlags) == 1, "expected KBD_VERSION 1, got %u", (unsigned)HIWORD(t->fLocaleFlags));
            CHECK((t->fLocaleFlags & 0x0001u /* KLLF_ALTGR */) == 0, "US layout must not set KLLF_ALTGR (flags=%#lx)", t->fLocaleFlags);
            CHECK(t->dwType == 4 && t->dwSubType == 0, "unexpected dwType/dwSubType %lu/%lu", t->dwType, t->dwSubType);
            CHECK(t->pCharModifiers != 0, "pCharModifiers is NULL");
            CHECK(t->pVkToWcharTable != 0, "pVkToWcharTable is NULL");
            CHECK(t->pDeadKey == 0, "US layout pDeadKey should be NULL");
            CHECK(t->pKeyNames != 0 && t->pKeyNamesExt != 0, "key names tables NULL");
            CHECK(t->pusVSCtoVK != 0 && t->bMaxVSCtoVK >= 0x58, "pusVSCtoVK invalid (%u)", (unsigned)t->bMaxVSCtoVK);
            CHECK(t->pVSCtoVK_E0 != 0 && t->pVSCtoVK_E1 != 0, "E0/E1 tables NULL");
            if (t->pusVSCtoVK) {
                const USHORT *vsc = (const USHORT *)(uintptr_t)t->pusVSCtoVK;
                CHECK(vsc[0x01] == VK_ESCAPE, "scan 0x01 expected VK_ESCAPE, got %#x", vsc[0x01]);
                CHECK(vsc[0x1E] == 'A', "scan 0x1E expected 'A', got %#x", vsc[0x1E]);
                CHECK(vsc[0x39] == VK_SPACE, "scan 0x39 expected VK_SPACE, got %#x", vsc[0x39]);
            }
            if (t->pCharModifiers) {
                const MODIFIERS64_TEST *m = (const MODIFIERS64_TEST *)(uintptr_t)t->pCharModifiers;
                CHECK(m->pVkToBit != 0 && m->wMaxModBits >= 3, "invalid MODIFIERS");
            }
        }
    }
    CHECK(FreeLibrary(mod), "FreeLibrary(KBDUS.DLL) failed");

    /* Case-insensitive reload */
    HMODULE mod2 = LoadLibraryW(L"kbdus.dll");
    CHECK(mod2 != NULL, "LoadLibraryW(kbdus.dll) reload failed");
    if (mod2) {
        CHECK(GetProcAddress(mod2, "KbdLayerDescriptor") != NULL, "reload KbdLayerDescriptor missing");
        CHECK(FreeLibrary(mod2), "FreeLibrary reload failed");
    }
}

/* ---- Event recorder shared by DWP and MDI tests ---- */
enum ev_kind {
    EV_CHANGING = 1,
    EV_CHANGED = 2,
    EV_CHILDACT = 3,
    EV_REORDER = 4,
    EV_LOCCHANGE = 5,
    EV_HCBT_MINMAX = 6,
};

typedef struct {
    int kind;
    HWND hwnd;
    UINT flags;
    LPARAM lparam;
} log_ev;

static log_ev g_log[256];
static int g_log_n = 0;
static int g_recording = 0;
static HWND g_track_a = NULL, g_track_b = NULL, g_track_parent = NULL;
static int g_adjust_cx_on_a = 0;
static HWND g_set_after_on_a = NULL;
static HWND g_reparent_b_to = NULL;
static HWND g_track_parent2 = NULL;
static int g_owner_changing_cnt = 0;

static void log_reset(HWND parent, HWND a, HWND b)
{
    g_log_n = 0;
    g_track_parent = parent;
    g_track_parent2 = NULL;
    g_track_a = a;
    g_track_b = b;
    g_recording = 1;
}
static void log_push(int kind, HWND hwnd, UINT flags, LPARAM lp)
{
    if (!g_recording || g_log_n >= 256) return;
    g_log[g_log_n].kind = kind;
    g_log[g_log_n].hwnd = hwnd;
    g_log[g_log_n].flags = flags;
    g_log[g_log_n].lparam = lp;
    g_log_n++;
}

static void CALLBACK winevent_cb(HWINEVENTHOOK hook, DWORD event, HWND hwnd,
                                 LONG idObject, LONG idChild, DWORD tid, DWORD time)
{
    (void)hook; (void)idObject; (void)idChild; (void)tid; (void)time;
    if (event == EVENT_OBJECT_REORDER && (hwnd == g_track_parent || (g_track_parent2 && hwnd == g_track_parent2)))
        log_push(EV_REORDER, hwnd, 0, 0);
    else if (event == EVENT_OBJECT_LOCATIONCHANGE && (hwnd == g_track_a || hwnd == g_track_b))
        log_push(EV_LOCCHANGE, hwnd, 0, 0);
}

static HHOOK g_cbt_hook = NULL;
static LRESULT CALLBACK cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_MINMAX && ((HWND)wp == g_track_a || (HWND)wp == g_track_b))
        log_push(EV_HCBT_MINMAX, (HWND)wp, 0, lp);
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

/* ---- 2. 2-pass EndDeferWindowPos ---- */
static LRESULT CALLBACK dwp_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == g_track_a || h == g_track_b) {
        if (m == WM_WINDOWPOSCHANGING) {
            WINDOWPOS *p = (WINDOWPOS *)lp;
            log_push(EV_CHANGING, h, p->flags, 0);
            if (g_adjust_cx_on_a && h == g_track_a) p->cx = 77;
            if (g_set_after_on_a && h == g_track_a) {
                p->flags &= ~(UINT)SWP_NOZORDER;
                p->hwndInsertAfter = g_set_after_on_a;
            }
            if (g_reparent_b_to && h == g_track_b) {
                HWND dst = g_reparent_b_to;
                g_reparent_b_to = NULL;
                SetParent(h, dst);
            }
        } else if (m == WM_WINDOWPOSCHANGED) {
            WINDOWPOS *p = (WINDOWPOS *)lp;
            log_push(EV_CHANGED, h, p->flags, 0);
        } else if (m == WM_CHILDACTIVATE) {
            log_push(EV_CHILDACT, h, 0, 0);
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK dwp_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING) g_owner_changing_cnt++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_dwp_two_pass(void)
{
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = dwp_child_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveCDDwpChild";
    RegisterClassA(&wc);

    HWND parent = CreateWindowExA(0, "Static", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  40, 40, 320, 240, NULL, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowExA(0, "WaveCDDwpChild", "", WS_CHILD | WS_VISIBLE,
                              10, 10, 60, 40, parent, NULL, wc.hInstance, NULL);
    HWND c2 = CreateWindowExA(0, "WaveCDDwpChild", "", WS_CHILD | WS_VISIBLE,
                              20, 20, 60, 40, parent, NULL, wc.hInstance, NULL);
    /* Put c2 on top, c1 on bottom */
    SetWindowPos(c2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

    HWINEVENTHOOK weh = SetWinEventHook(EVENT_OBJECT_REORDER, EVENT_OBJECT_LOCATIONCHANGE,
                                        GetModuleHandleA(NULL), winevent_cb, GetCurrentProcessId(),
                                        GetCurrentThreadId(), WINEVENT_INCONTEXT);

    /* Case A: z-order swap (c1 -> TOP, c2 -> BOTTOM) */
    log_reset(parent, c1, c2);
    HDWP d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, c1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    d = DeferWindowPos(d, c2, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos z-order swap failed");
    g_recording = 0;

    int idx_chg1 = -1, idx_chg2 = -1, idx_reord = -1, idx_act1 = -1, idx_chgd1 = -1, chgd2_cnt = 0, reord_cnt = 0;
    for (int i = 0; i < g_log_n; i++) {
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == c1 && idx_chg1 < 0) idx_chg1 = i;
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == c2 && idx_chg2 < 0) idx_chg2 = i;
        if (g_log[i].kind == EV_REORDER) { if (idx_reord < 0) idx_reord = i; reord_cnt++; }
        if (g_log[i].kind == EV_CHILDACT && g_log[i].hwnd == c1 && idx_act1 < 0) idx_act1 = i;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == c1 && idx_chgd1 < 0) idx_chgd1 = i;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == c2) chgd2_cnt++;
    }
    CHECK(idx_chg1 >= 0 && idx_chg2 > idx_chg1, "WM_WINDOWPOSCHANGING order c1->c2 broken (%d, %d)", idx_chg1, idx_chg2);
    CHECK(idx_reord > idx_chg2 && reord_cnt == 1, "expected 1 EVENT_OBJECT_REORDER after both CHANGING (idx=%d cnt=%d)", idx_reord, reord_cnt);
    CHECK(idx_act1 > idx_reord && idx_chgd1 > idx_act1, "expected CHILDACTIVATE then CHANGED after REORDER (%d, %d)", idx_act1, idx_chgd1);
    CHECK(chgd2_cnt == 0, "c2 already at bottom should not receive redundant WM_WINDOWPOSCHANGED (cnt=%d)", chgd2_cnt);

    /* Case B: 2-window move/resize where c1's WM_WINDOWPOSCHANGING overrides cx to 77 */
    g_adjust_cx_on_a = 1;
    log_reset(parent, c1, c2);
    d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, c1, NULL, 15, 16, 120, 45, SWP_NOZORDER | SWP_NOACTIVATE);
    d = DeferWindowPos(d, c2, NULL, 35, 36, 90, 55, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos move/resize failed");
    g_recording = 0;
    g_adjust_cx_on_a = 0;

    int b_chg1 = -1, b_chg2 = -1, b_chgd1 = -1, b_chgd2 = -1;
    for (int i = 0; i < g_log_n; i++) {
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == c1 && b_chg1 < 0) b_chg1 = i;
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == c2 && b_chg2 < 0) b_chg2 = i;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == c1 && b_chgd1 < 0) b_chgd1 = i;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == c2 && b_chgd2 < 0) b_chgd2 = i;
    }
    CHECK(b_chg1 >= 0 && b_chg2 > b_chg1 && b_chgd1 > b_chg2 && b_chgd2 > b_chgd1,
          "expected CHANGING(c1), CHANGING(c2), CHANGED(c1), CHANGED(c2), got %d,%d,%d,%d",
          b_chg1, b_chg2, b_chgd1, b_chgd2);
    RECT rc1 = {0};
    GetWindowRect(c1, &rc1);
    CHECK(rc1.right - rc1.left == 77, "WM_WINDOWPOSCHANGING cx override lost: got %ld", rc1.right - rc1.left);

    /* Case C (review-cd #1a): child WM_WINDOWPOSCHANGING clearing SWP_NOZORDER + setting HWND_TOPMOST/NOTOPMOST must NOT reorder child */
    SetWindowPos(c2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(GetWindow(parent, GW_CHILD) == c2, "precondition: c2 must be top child");
    g_set_after_on_a = HWND_TOPMOST;
    log_reset(parent, c1, c2);
    d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, c1, NULL, 12, 13, 0, 0, SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE);
    d = DeferWindowPos(d, c2, NULL, 22, 23, 0, 0, SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos child HWND_TOPMOST edit failed");
    g_recording = 0;
    g_set_after_on_a = NULL;
    CHECK(GetWindow(parent, GW_CHILD) == c2, "child HWND_TOPMOST in WM_WINDOWPOSCHANGING must not move c1 to top");

    g_set_after_on_a = HWND_NOTOPMOST;
    log_reset(parent, c1, c2);
    d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, c1, NULL, 14, 15, 0, 0, SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE);
    d = DeferWindowPos(d, c2, NULL, 24, 25, 0, 0, SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos child HWND_NOTOPMOST edit failed");
    g_recording = 0;
    g_set_after_on_a = NULL;
    CHECK(GetWindow(parent, GW_CHILD) == c2, "child HWND_NOTOPMOST in WM_WINDOWPOSCHANGING must not move c1 to top");

    /* Case D (review-cd #1b): Pass 1 reparenting sibling to parent2 must still emit EVENT_OBJECT_REORDER on BOTH parent and parent2 */
    HWND parent2 = CreateWindowExA(0, "Static", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   80, 80, 240, 180, NULL, NULL, wc.hInstance, NULL);
    HWND c3 = CreateWindowExA(0, "Static", "", WS_CHILD | WS_VISIBLE,
                              5, 5, 40, 30, parent2, NULL, wc.hInstance, NULL);
    HWND c1_sib = CreateWindowExA(0, "Static", "", WS_CHILD | WS_VISIBLE,
                                  5, 5, 40, 30, parent, NULL, wc.hInstance, NULL);
    SetWindowPos(c1_sib, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    log_reset(parent, c1, c2);
    g_track_parent2 = parent2;
    g_reparent_b_to = parent2;
    d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, c1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    d = DeferWindowPos(d, c2, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos reparent batch failed");
    g_recording = 0;
    g_reparent_b_to = NULL;
    int reord_p1 = 0, reord_p2 = 0;
    for (int i = 0; i < g_log_n; i++) {
        if (g_log[i].kind == EV_REORDER && g_log[i].hwnd == parent) reord_p1++;
        if (g_log[i].kind == EV_REORDER && g_log[i].hwnd == parent2) reord_p2++;
    }
    CHECK(reord_p1 >= 1, "reparented DWP batch lost EVENT_OBJECT_REORDER on original parent (%d)", reord_p1);
    CHECK(reord_p2 >= 1, "reparented DWP batch missed EVENT_OBJECT_REORDER on new parent (%d)", reord_p2);
    (void)c3;
    DestroyWindow(parent2);

    /* Case E (review-cd #2): 2-window top-level DWP raising an activating owned window must notify w->owner with WM_WINDOWPOSCHANGING */
    WNDCLASSA wco = {0};
    wco.lpfnWndProc = dwp_owner_proc;
    wco.hInstance = wc.hInstance;
    wco.lpszClassName = "WaveCDOwner";
    RegisterClassA(&wco);
    HWND owner = CreateWindowExA(0, "WaveCDOwner", "Owner", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 20, 20, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND owned = CreateWindowExA(0, "Static", "Owned", WS_POPUP | WS_VISIBLE,
                                 30, 30, 120, 90, owner, NULL, wc.hInstance, NULL);
    HWND other = CreateWindowExA(0, "Static", "Other", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 60, 60, 160, 120, NULL, NULL, wc.hInstance, NULL);
    SetWindowPos(other, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    g_owner_changing_cnt = 0;
    d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, owned, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    d = DeferWindowPos(d, other, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(d != NULL && EndDeferWindowPos(d), "EndDeferWindowPos owned top-level batch failed");
    CHECK(g_owner_changing_cnt >= 1, "2-window DWP raising owned window must send WM_WINDOWPOSCHANGING to owner (cnt=%d)", g_owner_changing_cnt);
    DestroyWindow(other);
    DestroyWindow(owned);
    DestroyWindow(owner);
    UnregisterClassA("WaveCDOwner", wc.hInstance);

    if (weh) UnhookWinEvent(weh);
    DestroyWindow(parent);
    UnregisterClassA("WaveCDDwpChild", wc.hInstance);
}

/* ---- 3. SW_NORMALNA (0xCC) + MDI maximized switch & SC_CLOSE ---- */
static HWND g_mdi_client = NULL;
static LRESULT CALLBACK mdi_frame_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefFrameProcA(h, g_mdi_client, m, wp, lp);
}
static LRESULT CALLBACK mdi_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == g_track_a || h == g_track_b) {
        if (m == WM_WINDOWPOSCHANGING) log_push(EV_CHANGING, h, ((WINDOWPOS *)lp)->flags, 0);
        else if (m == WM_WINDOWPOSCHANGED) log_push(EV_CHANGED, h, ((WINDOWPOS *)lp)->flags, 0);
        else if (m == WM_CHILDACTIVATE) log_push(EV_CHILDACT, h, 0, 0);
    }
    return DefMDIChildProcA(h, m, wp, lp);
}

static int g_normalna_msgs = 0;
static LRESULT CALLBACK normalna_noop_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    g_normalna_msgs++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_sw_normalna_and_mdi(void)
{
    HINSTANCE inst = GetModuleHandleA(NULL);

    /* 3a. SW_NORMALNA (0xCC) on a hidden normal top-level window is a no-op */
    WNDCLASSA wc0 = {0};
    wc0.lpfnWndProc = normalna_noop_proc;
    wc0.hInstance = inst;
    wc0.lpszClassName = "WaveCDNormalNA";
    RegisterClassA(&wc0);
    HWND hw = CreateWindowExA(0, "WaveCDNormalNA", "", WS_OVERLAPPEDWINDOW,
                              50, 50, 120, 100, NULL, NULL, inst, NULL);
    g_normalna_msgs = 0;
    BOOL ret = ShowWindow(hw, SW_NORMALNA);
    CHECK(!ret, "ShowWindow(hidden normal, SW_NORMALNA) expected FALSE");
    CHECK(!IsWindowVisible(hw), "SW_NORMALNA must not show a normal hidden window");
    CHECK(g_normalna_msgs == 0, "SW_NORMALNA on normal hidden window must send 0 msgs, got %d", g_normalna_msgs);
    DestroyWindow(hw);
    UnregisterClassA("WaveCDNormalNA", inst);

    /* 3b. MDI frame + client + 2 maximized children: switch & SC_CLOSE */
    WNDCLASSA wcf = {0}, wcc = {0};
    wcf.lpfnWndProc = mdi_frame_proc;
    wcf.hInstance = inst;
    wcf.lpszClassName = "WaveCDMdiFrame";
    RegisterClassA(&wcf);
    wcc.lpfnWndProc = mdi_child_proc;
    wcc.hInstance = inst;
    wcc.lpszClassName = "WaveCDMdiChild";
    RegisterClassA(&wcc);

    HMENU frame_menu = CreateMenu();
    HMENU win_menu = CreatePopupMenu();
    AppendMenuA(frame_menu, MF_POPUP, (UINT_PTR)win_menu, "&Window");

    HWND frame = CreateWindowExA(0, "WaveCDMdiFrame", "MDI Frame", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 50, 50, 480, 320, NULL, frame_menu, inst, NULL);
    CLIENTCREATESTRUCT ccs = { win_menu, 1000 };
    g_mdi_client = CreateWindowExA(0, "MDICLIENT", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
                                   0, 0, 440, 260, frame, NULL, inst, &ccs);
    HWND m1 = CreateWindowExA(WS_EX_MDICHILD, "WaveCDMdiChild", "Child 1",
                              WS_CHILD | WS_VISIBLE | WS_MAXIMIZEBOX | WS_MAXIMIZE,
                              0, 0, CW_USEDEFAULT, CW_USEDEFAULT, g_mdi_client, NULL, inst, NULL);
    HWND m2 = CreateWindowExA(WS_EX_MDICHILD, "WaveCDMdiChild", "Child 2",
                              WS_CHILD | WS_VISIBLE | WS_MAXIMIZEBOX | WS_MAXIMIZE,
                              0, 0, CW_USEDEFAULT, CW_USEDEFAULT, g_mdi_client, NULL, inst, NULL);
    CHECK(m1 && m2 && IsZoomed(m2) && !IsZoomed(m1), "initial MDI maximized state wrong");

    HWINEVENTHOOK weh = SetWinEventHook(EVENT_OBJECT_REORDER, EVENT_OBJECT_LOCATIONCHANGE,
                                        GetModuleHandleA(NULL), winevent_cb, GetCurrentProcessId(),
                                        GetCurrentThreadId(), WINEVENT_INCONTEXT);
    g_cbt_hook = SetWindowsHookExA(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());

    /* Switch from maximized m2 -> m1 via WM_MDIACTIVATE (msg.c:4769) */
    log_reset(g_mdi_client, m1, m2);
    SendMessageA(g_mdi_client, WM_MDIACTIVATE, (WPARAM)m1, 0);
    g_recording = 0;

    CHECK(IsZoomed(m1) && !IsZoomed(m2), "after WM_MDIACTIVATE(m1), m1 must be zoomed and m2 restored");
    int saw_normalna_m2 = 0, saw_show_in_changed_m2 = 0, last_chgd_m1 = -1, trailing_loc_m1 = 0;
    for (int i = 0; i < g_log_n; i++) {
        if (g_log[i].kind == EV_HCBT_MINMAX && g_log[i].hwnd == m2 && g_log[i].lparam == SW_NORMALNA)
            saw_normalna_m2 = 1;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == m2 && (g_log[i].flags & SWP_SHOWWINDOW))
            saw_show_in_changed_m2 = 1;
        if (g_log[i].kind == EV_CHANGED && g_log[i].hwnd == m1)
            last_chgd_m1 = i;
    }
    if (last_chgd_m1 >= 0) {
        for (int i = last_chgd_m1 + 1; i < g_log_n; i++)
            if (g_log[i].kind == EV_LOCCHANGE && g_log[i].hwnd == m1) trailing_loc_m1++;
    }
    CHECK(saw_normalna_m2, "expected HCBT_MINMAX(m2, SW_NORMALNA=0xCC) during MDI switch");
    CHECK(saw_show_in_changed_m2, "expected SWP_SHOWWINDOW in m2 restore WM_WINDOWPOSCHANGED");
    CHECK(trailing_loc_m1 == 0, "unexpected trailing EVENT_OBJECT_LOCATIONCHANGE after outer WM_WINDOWPOSCHANGED (%d)", trailing_loc_m1);

    /* Close active maximized m1 via WM_SYSCOMMAND/SC_CLOSE (msg.c:4664) */
    log_reset(g_mdi_client, m2, m1);
    SendMessageA(m1, WM_SYSCOMMAND, SC_CLOSE, 0);
    g_recording = 0;

    CHECK(!IsWindow(m1), "SC_CLOSE must destroy m1");
    CHECK(IsZoomed(m2), "SC_CLOSE on maximized m1 must maximize m2");
    CHECK(IsWindowVisible(g_mdi_client), "MDICLIENT must remain visible after SC_CLOSE");

    int c_chg_m2 = -1, c_chg_m1 = -1, c_reord = -1, c_act_m2 = -1, c_normalna_m1 = 0;
    for (int i = 0; i < g_log_n; i++) {
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == m2 && c_chg_m2 < 0) c_chg_m2 = i;
        if (g_log[i].kind == EV_CHANGING && g_log[i].hwnd == m1 && c_chg_m1 < 0) c_chg_m1 = i;
        if (g_log[i].kind == EV_REORDER && c_reord < 0) c_reord = i;
        if (g_log[i].kind == EV_CHILDACT && g_log[i].hwnd == m2 && c_act_m2 < 0) c_act_m2 = i;
        if (g_log[i].kind == EV_HCBT_MINMAX && g_log[i].hwnd == m1 && g_log[i].lparam == SW_NORMALNA)
            c_normalna_m1 = 1;
    }
    CHECK(c_chg_m2 >= 0 && c_chg_m1 > c_chg_m2 && c_reord > c_chg_m1 && c_act_m2 > c_reord,
          "SC_CLOSE expected 2-pass CHANGING(m2)->CHANGING(m1)->REORDER->CHILDACT(m2), got %d,%d,%d,%d",
          c_chg_m2, c_chg_m1, c_reord, c_act_m2);
    CHECK(c_normalna_m1, "SC_CLOSE expected HCBT_MINMAX(m1, SW_NORMALNA=0xCC)");

    if (g_cbt_hook) UnhookWindowsHookEx(g_cbt_hook);
    if (weh) UnhookWinEvent(weh);
    DestroyWindow(frame);
    g_mdi_client = NULL;
    UnregisterClassA("WaveCDMdiChild", inst);
    UnregisterClassA("WaveCDMdiFrame", inst);
}

int main(void)
{
    test_kbdus_descriptor();
    test_dwp_two_pass();
    test_sw_normalna_and_mdi();
    if (g_failures) {
        fprintf(stderr, "TEST_WAVE_CD_DWP_KBDUS_1439 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_WAVE_CD_DWP_KBDUS_1439 OK\n");
    return 0;
}
