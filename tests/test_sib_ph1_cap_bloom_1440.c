/*
 * Regression test for SIB-PH1-CAP-02 & SIB-PH1-CAP-06:
 *  - Counting Bloom filters across UI controls (LISTBOX, MDICLIENT, SCROLLBAR/FlatSB,
 *    dialog, menu/sysmenu, COMBOBOX), A/W subclass table (user32_xlate), and IMM thread
 *    table (imm): exercise >64 live entries (past the old 32-entry latch / 64-bit
 *    saturation threshold), partial erase leaving 1 survivor + churn, duplicate overwrite
 *    paths, and full cleanup.
 *  - UrlMon IInternetSecurityManager::securl_cache_ LRU (SIB-PH1-CAP-06): exercise >64
 *    and >1024 distinct URLs (past the old 64-entry clear-all cliff and past the 1024
 *    LRU cap), hot-entry retention, and SetZoneMapping invalidation.
 */
#define COBJMACROS
#define _WIN32_IE 0x0600
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static LRESULT CALLBACK plain_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK frame_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    HWND client = (HWND)GetWindowLongPtrW(h, GWLP_USERDATA);
    return DefFrameProcW(h, client, m, wp, lp);
}

static WNDPROC g_orig_sub_proc;
static LONG g_sub_hits;
static LRESULT CALLBACK sub_wndproc_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 77) {
        InterlockedIncrement(&g_sub_hits);
        return 0x51B2;
    }
    return CallWindowProcA(g_orig_sub_proc, h, m, wp, lp);
}

static INT_PTR CALLBACK modeless_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG) return TRUE;
    return FALSE;
}

/* 1. LISTBOX (controls.cpp lb_bloom): >32 live, destroy all but 1, verify survivor + churn */
static void test_listbox_bloom(HWND parent)
{
    enum { N = 80 };
    HWND lb[N];
    for (int i = 0; i < N; i++) {
        lb[i] = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS,
                                0, 0, 60, 40, parent, (HMENU)(UINT_PTR)(1000 + i), NULL, NULL);
        CHECK(lb[i] != NULL);
        if (lb[i]) {
            CHECK(SendMessageW(lb[i], LB_ADDSTRING, 0, (LPARAM)L"itemA") == 0);
            CHECK(SendMessageW(lb[i], LB_ADDSTRING, 0, (LPARAM)L"itemB") == 1);
            CHECK(SendMessageW(lb[i], LB_GETCOUNT, 0, 0) == 2);
        }
    }
    for (int i = 1; i < N; i++) {
        if (lb[i]) CHECK(DestroyWindow(lb[i]));
    }
    /* Survivor must still be tracked cleanly after 79 removals */
    CHECK(SendMessageW(lb[0], LB_GETCOUNT, 0, 0) == 2);
    CHECK(SendMessageW(lb[0], LB_ADDSTRING, 0, (LPARAM)L"itemC") == 2);
    CHECK(SendMessageW(lb[0], LB_GETCOUNT, 0, 0) == 3);
    /* Non-listbox churn exercises negative bloom fast path on destroy */
    for (int i = 0; i < 64; i++) {
        HWND w = CreateWindowExW(0, L"SIB1440Plain", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w != NULL);
        if (w) CHECK(DestroyWindow(w));
    }
    CHECK(DestroyWindow(lb[0]));
}

/* 2. MDICLIENT (controls.cpp mdi_bloom): >32 live, destroy all but 1, verify survivor */
static void test_mdi_bloom(void)
{
    enum { N = 40 };
    HWND frames[N], clients[N];
    for (int i = 0; i < N; i++) {
        frames[i] = CreateWindowExW(0, L"SIB1440Frame", L"F", WS_OVERLAPPEDWINDOW,
                                    0, 0, 120, 100, NULL, NULL, NULL, NULL);
        CHECK(frames[i] != NULL);
        CLIENTCREATESTRUCT ccs = { NULL, 500 };
        clients[i] = CreateWindowExW(0, L"MDICLIENT", L"", WS_CHILD | WS_CLIPCHILDREN,
                                     0, 0, 100, 80, frames[i], (HMENU)(UINT_PTR)1, NULL, &ccs);
        CHECK(clients[i] != NULL);
        if (frames[i]) SetWindowLongPtrW(frames[i], GWLP_USERDATA, (LONG_PTR)clients[i]);
    }
    for (int i = 1; i < N; i++) {
        if (frames[i]) CHECK(DestroyWindow(frames[i]));
    }
    /* Survivor MDI client still answers WM_MDIGETACTIVE cleanly */
    CHECK(SendMessageW(clients[0], WM_MDIGETACTIVE, 0, 0) == 0);
    CHECK(DestroyWindow(frames[0]));
}

/* 3. SCROLLBAR + FlatSB (scrollbar.cpp sb_bloom / flat_bloom): >32 live, overwrite & cleanup */
static void test_scrollbar_bloom(HWND parent)
{
    enum { N = 72 };
    HWND sb[N], wins[N];
    for (int i = 0; i < N; i++) {
        sb[i] = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_VERT,
                                0, 0, 16, 80, parent, (HMENU)(UINT_PTR)(2000 + i), NULL, NULL);
        CHECK(sb[i] != NULL);
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_POS, 0, 100 + i, 0, i % 50, 0 };
        SetScrollInfo(sb[i], SB_CTL, &si, FALSE);

        wins[i] = CreateWindowExW(0, L"SIB1440Plain", L"", WS_POPUP | WS_VSCROLL,
                                  0, 0, 40, 40, NULL, NULL, NULL, NULL);
        CHECK(wins[i] != NULL);
        CHECK(InitializeFlatSB(wins[i]));
        CHECK(FlatSB_SetScrollProp(wins[i], WSB_PROP_CXVSCROLL, 18 + (i & 7), FALSE));
    }
    for (int i = 1; i < N; i++) {
        if (sb[i]) CHECK(DestroyWindow(sb[i]));
        if (wins[i]) {
            if (i & 1) CHECK(UninitializeFlatSB(wins[i]) == S_OK);
            CHECK(DestroyWindow(wins[i]));
        }
    }
    /* Verify surviving SCROLLBAR and FlatSB state */
    SCROLLINFO got = { sizeof(got), SIF_RANGE | SIF_POS, 0, 0, 0, 0, 0 };
    CHECK(GetScrollInfo(sb[0], SB_CTL, &got));
    CHECK(got.nMax == 100 && got.nPos == 0);
    int prop = 0;
    CHECK(FlatSB_GetScrollProp(wins[0], WSB_PROP_CXVSCROLL, &prop));
    CHECK(prop == 18);
    CHECK(UninitializeFlatSB(wins[0]) == S_OK);
    CHECK(!FlatSB_GetScrollProp(wins[0], WSB_PROP_CXVSCROLL, &prop));
    CHECK(DestroyWindow(sb[0]));
    CHECK(DestroyWindow(wins[0]));
}

/* 4. Dialogs (dialog.cpp dlg_bloom): >32 modeless dialogs, partial destroy + survivor */
static void test_dialog_bloom(HWND parent)
{
    enum { N = 64 };
    #pragma pack(push, 2)
    struct {
        DLGTEMPLATE tpl;
        WORD menu, cls, title;
    } dt;
    #pragma pack(pop)
    memset(&dt, 0, sizeof(dt));
    dt.tpl.style = WS_POPUP | WS_CAPTION;
    dt.tpl.cx = 80;
    dt.tpl.cy = 40;

    HWND dlgs[N];
    for (int i = 0; i < N; i++) {
        dlgs[i] = CreateDialogIndirectParamW(NULL, &dt.tpl, parent, modeless_dlgproc, 0);
        CHECK(dlgs[i] != NULL);
        if (dlgs[i]) SendMessageW(dlgs[i], DM_SETDEFID, 42 + i, 0);
    }
    for (int i = 1; i < N; i++) {
        if (dlgs[i]) CHECK(DestroyWindow(dlgs[i]));
    }
    LRESULT defid = SendMessageW(dlgs[0], DM_GETDEFID, 0, 0);
    CHECK(HIWORD(defid) == DC_HASDEFID && LOWORD(defid) == 42);
    CHECK(DestroyWindow(dlgs[0]));
}

/* 5. Menus & System Menus (menu.cpp win_menus_bloom / sys_bloom): >32 live + overwrite SetMenu + revert */
static void test_menu_bloom(void)
{
    enum { N = 64 };
    HWND wins[N];
    HMENU menus[N];
    for (int i = 0; i < N; i++) {
        wins[i] = CreateWindowExW(0, L"SIB1440Plain", L"M", WS_OVERLAPPEDWINDOW,
                                  0, 0, 80, 60, NULL, NULL, NULL, NULL);
        CHECK(wins[i] != NULL);
        HMENU m1 = CreateMenu();
        HMENU m2 = CreateMenu();
        CHECK(m1 != NULL && m2 != NULL);
        AppendMenuW(m1, MF_STRING, 100 + i, L"First");
        AppendMenuW(m2, MF_STRING, 200 + i, L"Second");
        CHECK(SetMenu(wins[i], m1));
        /* Overwrite existing window menu to verify counting bloom does not double-count */
        CHECK(SetMenu(wins[i], m2));
        DestroyMenu(m1);
        menus[i] = m2;
        CHECK(GetMenu(wins[i]) == m2);
        HMENU sm = GetSystemMenu(wins[i], FALSE);
        CHECK(sm != NULL);
    }
    for (int i = 1; i < N; i++) {
        if (i & 1) CHECK(GetSystemMenu(wins[i], TRUE) == NULL); /* revert path */
        if (i % 3 == 0) {
            CHECK(SetMenu(wins[i], NULL));
            DestroyMenu(menus[i]);
            menus[i] = NULL;
        }
        CHECK(DestroyWindow(wins[i]));
    }
    CHECK(GetMenu(wins[0]) == menus[0]);
    CHECK(GetSystemMenu(wins[0], FALSE) != NULL);
    CHECK(DestroyWindow(wins[0]));
}

/* 6. ComboBox (combobox.cpp combos_bloom): >32 live, partial destroy + GetComboBoxInfo survivor */
static void test_combobox_bloom(HWND parent)
{
    enum { N = 64 };
    HWND cbs[N];
    for (int i = 0; i < N; i++) {
        cbs[i] = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST,
                                 0, 0, 100, 120, parent, (HMENU)(UINT_PTR)(3000 + i), NULL, NULL);
        CHECK(cbs[i] != NULL);
        if (cbs[i]) {
            CHECK(SendMessageW(cbs[i], CB_ADDSTRING, 0, (LPARAM)L"opt1") == 0);
            COMBOBOXINFO cbi = { sizeof(cbi) };
            CHECK(GetComboBoxInfo(cbs[i], &cbi) && cbi.hwndCombo == cbs[i]);
        }
    }
    for (int i = 1; i < N; i++) {
        if (cbs[i]) CHECK(DestroyWindow(cbs[i]));
    }
    COMBOBOXINFO cbi = { sizeof(cbi) };
    CHECK(GetComboBoxInfo(cbs[0], &cbi) && cbi.hwndCombo == cbs[0]);
    CHECK(SendMessageW(cbs[0], CB_GETCOUNT, 0, 0) == 1);
    CHECK(DestroyWindow(cbs[0]));
}

/* 7. Cross A/W Subclass Bloom (user32_xlate.cpp subproc_bloom): >64 subclassed windows */
static void test_subproc_bloom(void)
{
    enum { N = 96 };
    HWND wins[N];
    g_sub_hits = 0;
    for (int i = 0; i < N; i++) {
        wins[i] = CreateWindowExW(0, L"SIB1440Plain", L"", WS_POPUP,
                                  0, 0, 20, 20, NULL, NULL, NULL, NULL);
        CHECK(wins[i] != NULL);
        WNDPROC prev = (WNDPROC)SetWindowLongPtrA(wins[i], GWLP_WNDPROC, (LONG_PTR)sub_wndproc_a);
        CHECK(prev != NULL);
        if (i == 0) g_orig_sub_proc = prev;
        CHECK(SendMessageW(wins[i], WM_APP + 77, 0, 0) == 0x51B2);
    }
    CHECK(g_sub_hits == N);
    for (int i = 1; i < N; i++) {
        CHECK(DestroyWindow(wins[i]));
    }
    CHECK(SendMessageW(wins[0], WM_APP + 77, 0, 0) == 0x51B2);
    CHECK(g_sub_hits == N + 1);
    CHECK(DestroyWindow(wins[0]));
}

/* 8. IMM Thread Bloom (imm.cpp g_imm_thr_bloom): >64 IME threads churn with 1 live survivor */
struct imm_thr_arg {
    HANDLE ready;
    HANDLE release;
};
static DWORD WINAPI imm_survivor_thread(LPVOID p)
{
    struct imm_thr_arg *a = (struct imm_thr_arg *)p;
    HIMC h = ImmCreateContext();
    SetEvent(a->ready);
    WaitForSingleObject(a->release, 10000);
    if (h) ImmDestroyContext(h);
    return h ? 0 : 1;
}
static DWORD WINAPI imm_churn_thread(LPVOID p)
{
    (void)p;
    HIMC h = ImmCreateContext();
    if (!h) return 1;
    HWND def = ImmGetDefaultIMEWnd(NULL);
    (void)def;
    ImmDestroyContext(h);
    return 0;
}
static void test_imm_bloom(void)
{
    struct imm_thr_arg arg;
    arg.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    arg.release = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(arg.ready && arg.release);
    HANDLE surv = CreateThread(NULL, 0, imm_survivor_thread, &arg, 0, NULL);
    CHECK(surv != NULL);
    CHECK(WaitForSingleObject(arg.ready, 5000) == WAIT_OBJECT_0);

    enum { N = 64 };
    HANDLE th[8];
    for (int base = 0; base < N; base += 8) {
        for (int i = 0; i < 8; i++) {
            th[i] = CreateThread(NULL, 0, imm_churn_thread, NULL, 0, NULL);
            CHECK(th[i] != NULL);
        }
        for (int i = 0; i < 8; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0);
                DWORD ec = 99;
                CHECK(GetExitCodeThread(th[i], &ec) && ec == 0);
                CloseHandle(th[i]);
            }
        }
    }
    SetEvent(arg.release);
    CHECK(WaitForSingleObject(surv, 5000) == WAIT_OBJECT_0);
    DWORD ec = 99;
    CHECK(GetExitCodeThread(surv, &ec) && ec == 0);
    CloseHandle(surv);
    CloseHandle(arg.ready);
    CloseHandle(arg.release);
}

/* 9. UrlMon SecurityManager::securl_cache_ LRU (SIB-PH1-CAP-06): >64 & >1024 URLs + invalidation */
typedef HRESULT (WINAPI *pfn_CoInternetCreateSecurityManager)(IServiceProvider *, IInternetSecurityManager **, DWORD);
static void test_urlmon_securl_lru(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));
    HMODULE mod = LoadLibraryA("urlmon.dll");
    CHECK(mod != NULL);
    pfn_CoInternetCreateSecurityManager create_sm =
        mod ? (pfn_CoInternetCreateSecurityManager)(void *)GetProcAddress(mod, "CoInternetCreateSecurityManager") : NULL;
    CHECK(create_sm != NULL);
    if (!create_sm) { CoUninitialize(); return; }

    IInternetSecurityManager *sm = NULL;
    HRESULT hr = create_sm(NULL, &sm, 0);
    CHECK(SUCCEEDED(hr) && sm != NULL);
    if (!sm) { FreeLibrary(mod); CoUninitialize(); return; }

    /* Populate 1100 distinct URLs (> old 64 clear-all cliff AND > new 1024 LRU capacity) */
    WCHAR url[128];
    DWORD zone = 0xFFFFFFFFu;
    for (int i = 0; i < 1100; i++) {
        wsprintfW(url, L"https://host%d.example.test/path/%d", i, i);
        zone = 0xFFFFFFFFu;
        hr = IInternetSecurityManager_MapUrlToZone(sm, url, &zone, 0);
        CHECK(hr == S_OK && zone == URLZONE_INTERNET);
        /* Keep url 0 hot across eviction boundary */
        if (i == 900) {
            zone = 0xFFFFFFFFu;
            hr = IInternetSecurityManager_MapUrlToZone(sm, L"https://host0.example.test/path/0", &zone, 0);
            CHECK(hr == S_OK && zone == URLZONE_INTERNET);
        }
    }
    /* Re-query hot URL 0, mid URL 500, and recent URL 1099 */
    int check_ids[] = { 0, 1, 500, 1023, 1099 };
    for (int k = 0; k < 5; k++) {
        wsprintfW(url, L"https://host%d.example.test/path/%d", check_ids[k], check_ids[k]);
        zone = 0xFFFFFFFFu;
        hr = IInternetSecurityManager_MapUrlToZone(sm, url, &zone, 0);
        CHECK(hr == S_OK && zone == URLZONE_INTERNET);
        BYTE secid[512];
        DWORD cb = sizeof(secid);
        hr = IInternetSecurityManager_GetSecurityId(sm, url, secid, &cb, 0);
        CHECK(hr == S_OK && cb > 0);
    }
    /* Verify SetZoneMapping invalidates cached resolution cleanly */
    CHECK(SUCCEEDED(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"https://host0.example.test", SZM_CREATE)));
    zone = 0xFFFFFFFFu;
    hr = IInternetSecurityManager_MapUrlToZone(sm, L"https://host0.example.test/path/0", &zone, 0);
    CHECK(hr == S_OK && zone == URLZONE_TRUSTED);
    CHECK(SUCCEEDED(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"https://host0.example.test", SZM_DELETE)));
    zone = 0xFFFFFFFFu;
    hr = IInternetSecurityManager_MapUrlToZone(sm, L"https://host0.example.test/path/0", &zone, 0);
    CHECK(hr == S_OK && zone == URLZONE_INTERNET);

    /* Long URL (>8 KiB): exercises try_put overflow-checked payload probe + try_str_reserve hit copy */
    {
        WCHAR *big_url = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 10000 * sizeof(WCHAR));
        CHECK(big_url != NULL);
        if (big_url) {
            const WCHAR prefix[] = L"https://longhost.example.test/";
            int plen = (int)(sizeof(prefix) / sizeof(prefix[0]) - 1);
            memcpy(big_url, prefix, (size_t)plen * sizeof(WCHAR));
            for (int i = plen; i < 9000; i++) big_url[i] = (WCHAR)(L'a' + (i % 26));
            big_url[9000] = 0;
            for (int rep = 0; rep < 3; rep++) {
                zone = 0xFFFFFFFFu;
                hr = IInternetSecurityManager_MapUrlToZone(sm, big_url, &zone, 0);
                CHECK(hr == S_OK && zone == URLZONE_INTERNET);
            }
            HeapFree(GetProcessHeap(), 0, big_url);
        }
    }

    IInternetSecurityManager_Release(sm);
    FreeLibrary(mod);
    CoUninitialize();
}

int main(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_wndproc;
    wc.lpszClassName = L"SIB1440Plain";
    CHECK(RegisterClassW(&wc) != 0);

    WNDCLASSW fc = { 0 };
    fc.lpfnWndProc = frame_wndproc;
    fc.lpszClassName = L"SIB1440Frame";
    CHECK(RegisterClassW(&fc) != 0);

    HWND parent = CreateWindowExW(0, L"SIB1440Plain", L"Host", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL);

    if (parent) {
        test_listbox_bloom(parent);
        test_mdi_bloom();
        test_scrollbar_bloom(parent);
        test_dialog_bloom(parent);
        test_menu_bloom();
        test_combobox_bloom(parent);
        test_subproc_bloom();
        test_imm_bloom();
        test_urlmon_securl_lru();
        CHECK(DestroyWindow(parent));
    }

    if (fails) {
        printf("TEST_SIB_PH1_CAP_BLOOM_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_SIB_PH1_CAP_BLOOM_1440 OK\n");
    return 0;
}
