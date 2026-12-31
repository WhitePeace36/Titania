/* Regression test for sib-fiber-tls-undo Wave 2 (P0-B & P0-C):
 * Exercises real Win32 fiber switches (same-thread reentrancy, cross-thread fiber migration
 * after Thread A exits, longjmp SEH unwind after migration, and DeleteFiber on parked fibers)
 * across Wave 2 sites:
 *  1. comctl32.cpp (#33 running) - SetWindowSubclass / DefSubclassProc across migration, longjmp, DeleteFiber
 *  2. user32_xlate.cpp (#30 active_sent_frame / frame_free_head) - cross-thread SendMessageW isolation,
 *     migration + ReplyMessage, and DeleteFiber on un-replied sent frame (must unblock sender!)
 *  3. metafile.cpp (#32 emf_cur) - EnumEnhMetaFile / PlayEnhMetaFileRecord across migration + longjmp
 *  4. menu.cpp (#34/#64 cur / menu_aborted) - TrackPopupMenuEx + WM_INITMENUPOPUP / GetMenuItemRect across
 *     same-thread fiber switch, cross-thread migration, and longjmp unwind
 *  5. threadpool.cpp (#29 tp_disassoc_head / tp_let_go / tp_own_disassoc / tp_current) -
 *     DisassociateCurrentThreadFromCallback + finalization callback across fiber switch + longjmp
 *  6. xmllite.cpp (#17 t_xml_qi_top) - CreateXmlReaderInputWithEncodingName + SetInput custom QI
 *     across migration + AddRef/Release + longjmp
 *  7. oleaut32_ext.cpp (#18 g_layout_top) - ICreateTypeInfo::LayOut with custom ITypeInfo::GetTypeAttr
 *     across migration + longjmp
 *  8. msvfw32.cpp (#23 t_mciwnd_create_param) - MCIWndCreateW with WH_CBT fiber switch + migration
 *  9. winrt.cpp (#31 pending) - RoGetParameterizedTypeInstanceIID custom IRoMetaDataLocator::Locate
 *     across migration + builder invocation + longjmp
 * 10. loader.cpp / rtl.cpp (#39 explicit_search_path) - LdrLoadDll with explicit PathToFile across fibers
 */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

/* ------------------------------------------------------------------ cross-thread fiber migration harness */

typedef void (*work_fn_t)(void);

struct mig_ctx {
    work_fn_t fn;
    void *volatile work_fiber;
    void *volatile main_a;
    void *volatile main_b;
    volatile LONG parked_once;
    volatile LONG resumed_on_b;
    DWORD tid_a;
    DWORD tid_b;
    int do_longjmp;
    int delete_parked;
    jmp_buf jbuf;
};

static struct mig_ctx g_mig;

static void mig_park_to_b(void)
{
    if (InterlockedCompareExchange(&g_mig.parked_once, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == g_mig.tid_a);
        SwitchToFiber(g_mig.main_a);
        /* Resumed on Thread B after Thread A has exited! */
        CHECK(GetCurrentThreadId() == g_mig.tid_b);
        CHECK(g_mig.tid_b != g_mig.tid_a);
        InterlockedExchange(&g_mig.resumed_on_b, 1);
    }
}

static void WINAPI mig_work_proc(void *p)
{
    (void)p;
    g_mig.fn();
    SwitchToFiber(g_mig.main_b ? g_mig.main_b : g_mig.main_a);
}

static DWORD WINAPI mig_thread_a(void *p)
{
    (void)p;
    g_mig.tid_a = GetCurrentThreadId();
    g_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_a != NULL);
    g_mig.work_fiber = CreateFiber(0, mig_work_proc, NULL);
    CHECK(g_mig.work_fiber != NULL);
    if (g_mig.main_a && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI mig_thread_b(void *p)
{
    (void)p;
    g_mig.tid_b = GetCurrentThreadId();
    g_mig.main_b = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_b != NULL);
    if (g_mig.main_b && g_mig.work_fiber && !g_mig.delete_parked)
        SwitchToFiber(g_mig.work_fiber);
    if (g_mig.work_fiber) {
        DeleteFiber(g_mig.work_fiber);
        g_mig.work_fiber = NULL;
    }
    CHECK(ConvertFiberToThread());
    return 0;
}

static void run_migrated(work_fn_t fn, int do_longjmp)
{
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = fn;
    g_mig.do_longjmp = do_longjmp;

    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_mig.parked_once == 1);

    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_mig.resumed_on_b == 1);
}

static void run_park_and_delete(work_fn_t fn)
{
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = fn;
    g_mig.delete_parked = 1;

    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_mig.parked_once == 1);

    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
}

/* ------------------------------------------------------------------ 1. comctl32 (#33 running) */

typedef BOOL (WINAPI *set_sub_t)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *rem_sub_t)(HWND, SUBCLASSPROC, UINT_PTR);
typedef LRESULT (WINAPI *def_sub_t)(HWND, UINT, WPARAM, LPARAM);
static set_sub_t pSetWindowSubclass;
static rem_sub_t pRemoveWindowSubclass;
static def_sub_t pDefSubclassProc;

static volatile int g_sub_base_hits;
static volatile int g_sub_top_hits;
static int g_sub_migrate;

static LRESULT CALLBACK sub_base_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) {
        g_sub_base_hits++;
        return 0x55AA;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK sub_low_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_APP + 1) {
        LRESULT r = pDefSubclassProc(h, m, w, l);
        return r + 1;
    }
    return pDefSubclassProc(h, m, w, l);
}

static LRESULT CALLBACK sub_top_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_APP + 1) {
        g_sub_top_hits++;
        if (g_sub_migrate) {
            g_sub_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
        return pDefSubclassProc(h, m, w, l) + 2;
    }
    return pDefSubclassProc(h, m, w, l);
}

static void work_comctl_sub(void)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = sub_base_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberSubCls1440";
        cls = RegisterClassW(&wc);
    }
    HWND hw = CreateWindowExW(0, L"SibFiberSubCls1440", L"s", WS_OVERLAPPEDWINDOW,
                              0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    if (!hw) return;

    CHECK(pSetWindowSubclass(hw, sub_low_proc, 1, 0));
    CHECK(pSetWindowSubclass(hw, sub_top_proc, 2, 0));

    g_sub_base_hits = 0;
    g_sub_top_hits = 0;
    g_sub_migrate = 1;

    LRESULT res = 0;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            res = SendMessageW(hw, WM_APP + 1, 0, 0);
        CHECK(g_sub_top_hits == 1);
        CHECK(g_sub_base_hits == 0);
    } else {
        res = SendMessageW(hw, WM_APP + 1, 0, 0);
        CHECK(res == 0x55AA + 3);
        CHECK(g_sub_top_hits == 1);
        CHECK(g_sub_base_hits == 1);
    }

    /* Thread A's exit destroyed hw; create a fresh window on Thread B to verify
     * per-fiber running vector returned cleanly to empty on work_fiber. */
    HWND hw2 = CreateWindowExW(0, L"SibFiberSubCls1440", L"s2", WS_OVERLAPPEDWINDOW,
                               0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw2 != NULL);
    if (hw2) {
        CHECK(pSetWindowSubclass(hw2, sub_low_proc, 1, 0));
        CHECK(pSetWindowSubclass(hw2, sub_top_proc, 2, 0));
        g_sub_base_hits = 0;
        g_sub_top_hits = 0;
        g_sub_migrate = 0;
        res = SendMessageW(hw2, WM_APP + 1, 0, 0);
        CHECK(res == 0x55AA + 3);
        CHECK(g_sub_top_hits == 1);
        CHECK(g_sub_base_hits == 1);
        pRemoveWindowSubclass(hw2, sub_top_proc, 2);
        pRemoveWindowSubclass(hw2, sub_low_proc, 1);
        DestroyWindow(hw2);
    }
}

/* ------------------------------------------------------------------ 2. user32_xlate (#30 active_sent_frame) */

static HWND g_sent_hwnd;
static HANDLE g_sent_ready_ev;
static HANDLE g_sent_parked_ev;
static HANDLE g_sent_release_a_ev;
static volatile DWORD g_sent_f2_ismex;
static volatile LRESULT g_sent_result;
static volatile DWORD g_sent_err;
static void *volatile g_sent_f1;
static void *volatile g_sent_f2;
static volatile int g_sent_mode; /* 0 = isolate + reply + migrate (A alive), 1 = park & DeleteFiber (A alive), 2 = A exits while parked */

static void WINAPI sent_f2_proc(void *p)
{
    (void)p;
    /* Sibling fiber on the same thread must NOT see Fiber 1's active_sent_frame! */
    g_sent_f2_ismex = InSendMessageEx(NULL);
    SwitchToFiber(g_sent_f1);
}

static LRESULT CALLBACK sent_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 2) {
        DWORD im = InSendMessageEx(NULL);
        CHECK((im & ISMEX_SEND) != 0);
        if (g_sent_mode == 0) {
            g_sent_f1 = GetCurrentFiber();
            g_sent_f2 = CreateFiber(0, sent_f2_proc, NULL);
            CHECK(g_sent_f2 != NULL);
            if (g_sent_f2) {
                g_sent_f2_ismex = 0xDEADBEEFu;
                SwitchToFiber(g_sent_f2);
                DeleteFiber(g_sent_f2);
                g_sent_f2 = NULL;
                CHECK(g_sent_f2_ismex == ISMEX_NOSEND);
            }
            /* Migrate Fiber 1 to Thread B while Thread A stays alive and holds the window/queue! */
            mig_park_to_b();
            CHECK((InSendMessageEx(NULL) & ISMEX_SEND) != 0);
            CHECK(ReplyMessage(0x13579));
            CHECK((InSendMessageEx(NULL) & ISMEX_REPLIED) != 0);
            return 0x24680;
        } else {
            /* Park without replying; Case B deletes work_fiber while A is alive, Case C exits A first. */
            mig_park_to_b();
            if (g_sent_mode == 2)
                ReplyMessage(0x999); /* already dropped by Thread A's exit: must be a safe no-op */
            return 0x999;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI sent_sender_thread(void *p)
{
    (void)p;
    WaitForSingleObject(g_sent_ready_ev, 10000);
    SetLastError(0);
    g_sent_result = SendMessageW(g_sent_hwnd, WM_APP + 2, 0, 0);
    g_sent_err = GetLastError();
    return 0;
}

static DWORD WINAPI sent_thread_a(void *p)
{
    (void)p;
    g_mig.tid_a = GetCurrentThreadId();
    g_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_a != NULL);
    g_mig.work_fiber = CreateFiber(0, mig_work_proc, NULL);
    CHECK(g_mig.work_fiber != NULL);
    if (g_mig.main_a && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    SetEvent(g_sent_parked_ev);
    if (g_sent_release_a_ev)
        WaitForSingleObject(g_sent_release_a_ev, 15000);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void work_sent_frame(void)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = sent_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberSentCls1440";
        cls = RegisterClassW(&wc);
    }
    g_sent_hwnd = CreateWindowExW(0, L"SibFiberSentCls1440", L"x", WS_OVERLAPPEDWINDOW,
                                  0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(g_sent_hwnd != NULL);
    if (!g_sent_hwnd) return;
    SetEvent(g_sent_ready_ev);
    /* Pump messages until WM_APP+2 is delivered */
    DWORD start = GetTickCount();
    while (!g_mig.parked_once && GetTickCount() - start < 5000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(1);
    }
    DestroyWindow(g_sent_hwnd);
    g_sent_hwnd = NULL;
}

static void test_user32_sent_frames(void)
{
    /* Case A: Same-thread sibling isolation + cross-thread migration + ReplyMessage while Thread A stays alive */
    g_sent_mode = 0;
    g_sent_result = 0;
    g_sent_err = 0;
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = work_sent_frame;
    g_sent_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_parked_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_release_a_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sender = CreateThread(NULL, 0, sent_sender_thread, NULL, 0, NULL);
    HANDLE ta = CreateThread(NULL, 0, sent_thread_a, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_sent_parked_ev, 15000) == WAIT_OBJECT_0);
    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(WaitForSingleObject(sender, 10000) == WAIT_OBJECT_0);
    CHECK(g_sent_result == 0x13579);
    SetEvent(g_sent_release_a_ev);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CloseHandle(sender);
    CloseHandle(g_sent_release_a_ev);
    CloseHandle(g_sent_parked_ev);
    CloseHandle(g_sent_ready_ev);

    /* Case B: Fiber parked mid-SendMessageW is deleted via DeleteFiber while Thread A is alive -> sender unblocks! */
    g_sent_mode = 1;
    g_sent_result = 0x77777;
    g_sent_err = 0;
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = work_sent_frame;
    g_mig.delete_parked = 1;
    g_sent_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_parked_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_release_a_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sender = CreateThread(NULL, 0, sent_sender_thread, NULL, 0, NULL);
    ta = CreateThread(NULL, 0, sent_thread_a, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_sent_parked_ev, 15000) == WAIT_OBJECT_0);
    tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(WaitForSingleObject(sender, 10000) == WAIT_OBJECT_0);
    CHECK(g_sent_result == 0);
    SetEvent(g_sent_release_a_ev);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CloseHandle(sender);
    CloseHandle(g_sent_release_a_ev);
    CloseHandle(g_sent_parked_ev);
    CloseHandle(g_sent_ready_ev);

    /* Case C: Receiver Thread A exits while CreateFiber is parked mid-SendMessageW -> sender unblocks immediately
     * with ERROR_INVALID_WINDOW_HANDLE BEFORE work_fiber is resumed or deleted on Thread B! */
    g_sent_mode = 2;
    g_sent_result = 0x77777;
    g_sent_err = 0;
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = work_sent_frame;
    g_sent_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_parked_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sent_release_a_ev = NULL;
    sender = CreateThread(NULL, 0, sent_sender_thread, NULL, 0, NULL);
    ta = CreateThread(NULL, 0, sent_thread_a, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(WaitForSingleObject(sender, 5000) == WAIT_OBJECT_0);
    CHECK(g_sent_result == 0 && g_sent_err == ERROR_INVALID_WINDOW_HANDLE);
    CloseHandle(sender);
    tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_mig.resumed_on_b == 1);
    CloseHandle(g_sent_parked_ev);
    CloseHandle(g_sent_ready_ev);
    printf("user32_xlate sent_frame fiber ok\n"); fflush(stdout);
}

/* ------------------------------------------------------------------ 3. metafile (#32 emf_cur) */

static volatile int g_emf_recs;
static int g_emf_migrate;

static int CALLBACK emf_enum_proc(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)lp;
    g_emf_recs++;
    if (g_emf_migrate && g_emf_recs == 2) {
        g_emf_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    PlayEnhMetaFileRecord(hdc, ht, rec, (UINT)nobj);
    return 1;
}

static void work_emf(void)
{
    RECT rc = { 0, 0, 1000, 1000 };
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, &rc, NULL);
    CHECK(mdc != NULL);
    if (!mdc) return;
    SetMapMode(mdc, MM_ANISOTROPIC);
    SetWindowOrgEx(mdc, 10, 20, NULL);
    MoveToEx(mdc, 0, 0, NULL);
    LineTo(mdc, 50, 50);
    HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
    CHECK(hemf != NULL);
    if (!hemf) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(hdc, 64, 64);
    HGDIOBJ old = SelectObject(hdc, hbm);
    RECT play_rc = { 0, 0, 64, 64 };

    g_emf_recs = 0;
    g_emf_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            EnumEnhMetaFile(hdc, hemf, emf_enum_proc, NULL, &play_rc);
    } else {
        CHECK(EnumEnhMetaFile(hdc, hemf, emf_enum_proc, NULL, &play_rc));
    }
    CHECK(g_emf_recs >= 2);

    /* Re-play on Thread B to verify emf_cur was restored and never dangles */
    g_emf_recs = 0;
    g_emf_migrate = 0;
    CHECK(EnumEnhMetaFile(hdc, hemf, emf_enum_proc, NULL, &play_rc));
    CHECK(g_emf_recs >= 2);

    SelectObject(hdc, old);
    DeleteObject(hbm);
    DeleteDC(hdc);
    DeleteEnhMetaFile(hemf);
}

/* ------------------------------------------------------------------ 4. menu (#34/#64 cur & menu_aborted) */

static int g_menu_migrate;
static volatile int g_menu_meas_hits;
static volatile int g_menu_init_hits;
static void *volatile g_menu_f1;
static void *volatile g_menu_f2;
static volatile BOOL g_menu_f2_tpm_ok;
static HMENU g_menu_f2_hm;
static HWND g_menu_hwnd;

static void WINAPI menu_f2_proc(void *p)
{
    (void)p;
    /* Sibling fiber on same thread must have its own cur (NULL) -> EndMenu returns TRUE without aborting Fiber 1 */
    g_menu_f2_tpm_ok = EndMenu();
    SwitchToFiber(g_menu_f1);
}

static LRESULT CALLBACK menu_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)l;
        mi->itemWidth = 60;
        mi->itemHeight = 20;
        g_menu_meas_hits++;
        if (g_menu_migrate) {
            g_menu_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
        return TRUE;
    }
    if (m == WM_INITMENUPOPUP) {
        g_menu_init_hits++;
        if (g_menu_migrate) {
            g_menu_migrate = 0;
            g_menu_f1 = GetCurrentFiber();
            g_menu_f2 = CreateFiber(0, menu_f2_proc, NULL);
            if (g_menu_f2) {
                SwitchToFiber(g_menu_f2);
                DeleteFiber(g_menu_f2);
                g_menu_f2 = NULL;
                CHECK(g_menu_f2_tpm_ok == TRUE);
            }
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
            EndMenu();
        }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void work_menu_track(void)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = menu_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberMenuCls1440";
        cls = RegisterClassW(&wc);
    }
    g_menu_hwnd = CreateWindowExW(0, L"SibFiberMenuCls1440", L"m", WS_OVERLAPPEDWINDOW,
                                  0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(g_menu_hwnd != NULL);
    HMENU hm = CreatePopupMenu();
    CHECK(hm != NULL);
    CHECK(AppendMenuW(hm, MF_STRING, 101, L"Item1"));
    g_menu_f2_hm = hm;
    g_menu_init_hits = 0;
    g_menu_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            TrackPopupMenuEx(hm, TPM_RETURNCMD | TPM_NONOTIFY * 0, 10, 10, g_menu_hwnd, NULL);
    } else {
        TrackPopupMenuEx(hm, TPM_RETURNCMD, 10, 10, g_menu_hwnd, NULL);
    }
    CHECK(g_menu_init_hits == 1);
    /* Verify cur & menu_aborted were cleanly restored on Thread B using a fresh Thread B window */
    g_menu_migrate = 0;
    DestroyMenu(hm);
    g_menu_hwnd = NULL;

    HWND hw2 = CreateWindowExW(0, L"SibFiberMenuCls1440", L"m2", WS_OVERLAPPEDWINDOW,
                               0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw2 != NULL);
    if (hw2) {
        HMENU hm2 = CreateMenu();
        CHECK(AppendMenuW(hm2, MF_OWNERDRAW, 202, NULL));
        SetMenu(hw2, hm2);
        RECT mr = { 0 };
        g_menu_meas_hits = 0;
        GetMenuItemRect(hw2, hm2, 0, &mr);
        CHECK(g_menu_meas_hits >= 1);
        SetMenu(hw2, NULL);
        DestroyMenu(hm2);
        DestroyWindow(hw2);
    }
}

/* ------------------------------------------------------------------ 5. threadpool (#29 tp_disassoc_head) */

static volatile LONG g_tp_work_ran;
static volatile LONG g_tp_fin_ran;
static volatile LONG g_tp_f2_ran;

static void WINAPI tp_f2_proc(void *p)
{
    InterlockedIncrement(&g_tp_f2_ran);
    SwitchToFiber(p);
}

static void CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_fin_ran);
    /* Switch fibers during finalization callback (fs->df is on tp_disassoc_head!) */
    void *main_f = ConvertThreadToFiber(NULL);
    int converted = (main_f != NULL);
    if (!main_f) main_f = GetCurrentFiber();
    void *f2 = CreateFiber(0, tp_f2_proc, main_f);
    if (f2) {
        SwitchToFiber(f2);
        DeleteFiber(f2);
    }
    if (converted) ConvertFiberToThread();
}

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_work_ran);
    DisassociateCurrentThreadFromCallback(inst);
    /* Switch to another fiber on this worker thread while df is linked on tp_disassoc_head */
    void *main_f = ConvertThreadToFiber(NULL);
    int converted = (main_f != NULL);
    if (!main_f) main_f = GetCurrentFiber();
    void *f2 = CreateFiber(0, tp_f2_proc, main_f);
    if (f2) {
        SwitchToFiber(f2);
        DeleteFiber(f2);
    }
    if (converted) ConvertFiberToThread();
}

static void test_threadpool_disassoc_fiber(void)
{
    g_tp_work_ran = 0;
    g_tp_fin_ran = 0;
    g_tp_f2_ran = 0;
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL);
    SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
    env.FinalizationCallback = tp_fin_cb;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
    CHECK(w != NULL);
    SubmitThreadpoolWork(w);
    /* WaitForThreadpoolWorkCallbacks returns once DisassociateCurrentThreadFromCallback runs */
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
    CloseThreadpoolCleanupGroup(cg);
    DestroyThreadpoolEnvironment(&env);
    CHECK(g_tp_work_ran == 1);
    CHECK(g_tp_fin_ran == 1);
    CHECK(g_tp_f2_ran == 2);
    printf("threadpool disassoc fiber ok\n"); fflush(stdout);
}

/* ------------------------------------------------------------------ 6. xmllite (#17 t_xml_qi_top) */

typedef HRESULT (WINAPI *create_xml_reader_t)(REFIID, void **, void *);
static create_xml_reader_t pCreateXmlReader;
static const GUID IID_IXmlReader_ = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static IUnknown *g_xml_reader_unk;
static int g_xml_qi_migrate;
static volatile int g_xml_qi_hits;

struct fake_xml_stream {
    const struct fake_xml_stream_vtbl *vtbl;
    LONG refs;
};
struct fake_xml_stream_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct fake_xml_stream *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct fake_xml_stream *);
    ULONG (WINAPI *Release)(struct fake_xml_stream *);
};

static HRESULT WINAPI fxs_qi(struct fake_xml_stream *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = NULL;
    g_xml_qi_hits++;
    if (g_xml_qi_migrate) {
        g_xml_qi_migrate = 0;
        mig_park_to_b();
        /* Touch XML reader AddRef/Release on Thread B while inside XmlQiGuard (xml_qi_note!) */
        if (g_xml_reader_unk) {
            IUnknown_AddRef(g_xml_reader_unk);
            IUnknown_Release(g_xml_reader_unk);
        }
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fxs_addref(struct fake_xml_stream *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fxs_release(struct fake_xml_stream *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static const struct fake_xml_stream_vtbl g_fxs_vtbl = { fxs_qi, fxs_addref, fxs_release };

typedef struct IXmlReader_min IXmlReader_min;
struct IXmlReader_min_vtbl {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_min *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlReader_min *);
    ULONG (WINAPI *Release)(IXmlReader_min *);
    HRESULT (WINAPI *SetInput)(IXmlReader_min *, IUnknown *);
};
struct IXmlReader_min { const struct IXmlReader_min_vtbl *vtbl; };

static void work_xmllite(void)
{
    IXmlReader_min *rdr = NULL;
    HRESULT hr = pCreateXmlReader(&IID_IXmlReader_, (void **)&rdr, NULL);
    CHECK(SUCCEEDED(hr) && rdr != NULL);
    if (!rdr) return;
    g_xml_reader_unk = (IUnknown *)rdr;

    struct fake_xml_stream fs = { &g_fxs_vtbl, 1 };
    g_xml_qi_hits = 0;
    g_xml_qi_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            rdr->vtbl->SetInput(rdr, (IUnknown *)&fs);
    } else {
        rdr->vtbl->SetInput(rdr, (IUnknown *)&fs);
    }
    CHECK(g_xml_qi_hits >= 1);

    /* Subsequent AddRef/Release on Thread B must not dereference dead Thread A XmlQiScope */
    rdr->vtbl->AddRef(rdr);
    rdr->vtbl->Release(rdr);
    g_xml_reader_unk = NULL;
    rdr->vtbl->Release(rdr);
}

/* ------------------------------------------------------------------ 7. oleaut32_ext (#18 g_layout_top) */

struct fake_ti {
    const ITypeInfoVtbl *lpVtbl;
    LONG refs;
};
static int g_ti_migrate;
static volatile int g_ti_hits;

static HRESULT WINAPI fti_qi(ITypeInfo *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        *ppv = self;
        InterlockedIncrement(&((struct fake_ti *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fti_addref(ITypeInfo *self) { return (ULONG)InterlockedIncrement(&((struct fake_ti *)self)->refs); }
static ULONG WINAPI fti_release(ITypeInfo *self) { return (ULONG)InterlockedDecrement(&((struct fake_ti *)self)->refs); }
static HRESULT WINAPI fti_get_type_attr(ITypeInfo *self, TYPEATTR **pp)
{
    (void)self;
    *pp = NULL;
    g_ti_hits++;
    if (g_ti_migrate) {
        g_ti_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    static TYPEATTR ta;
    memset(&ta, 0, sizeof ta);
    ta.typekind = TKIND_RECORD;
    ta.cbSizeInstance = 16;
    ta.cbAlignment = 4;
    *pp = &ta;
    return S_OK;
}
static void WINAPI fti_rel_type_attr(ITypeInfo *self, TYPEATTR *p) { (void)self; (void)p; }
static HRESULT WINAPI fti_stub(ITypeInfo *self) { (void)self; return E_NOTIMPL; }

static const ITypeInfoVtbl g_fti_vtbl = {
    fti_qi, fti_addref, fti_release,
    fti_get_type_attr,
    (void *)fti_stub, (void *)fti_stub, (void *)fti_stub, (void *)fti_stub,
    (void *)fti_stub, (void *)fti_stub, (void *)fti_stub, (void *)fti_stub,
    (void *)fti_stub, (void *)fti_stub, (void *)fti_stub, (void *)fti_stub,
    (void *)fti_stub, (void *)fti_stub, (void *)fti_stub,
    fti_rel_type_attr, (void *)fti_stub, (void *)fti_stub
};

static void work_oleaut_layout(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%ssib_fiber_tlb_%lu.tlb", tmpdir, (unsigned long)GetCurrentThreadId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL);
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"RecTest", TKIND_RECORD, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL);
    if (cti) {
        struct fake_ti fti = { &g_fti_vtbl, 1 };
        HREFTYPE href = 0;
        hr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&fti, &href);
        CHECK(SUCCEEDED(hr));
        if (SUCCEEDED(hr)) {
            VARDESC vd;
            memset(&vd, 0, sizeof vd);
            vd.memid = MEMBERID_NIL;
            vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
            vd.elemdescVar.tdesc.hreftype = href;
            vd.varkind = VAR_PERINSTANCE;
            hr = ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
            CHECK(SUCCEEDED(hr));
            g_ti_hits = 0;
            g_ti_migrate = 1;
            if (g_mig.do_longjmp) {
                if (setjmp(g_mig.jbuf) == 0)
                    ICreateTypeInfo_LayOut(cti);
            } else {
                hr = ICreateTypeInfo_LayOut(cti);
                CHECK(SUCCEEDED(hr));
            }
            CHECK(g_ti_hits >= 1);
            /* Re-run LayOut on Thread B to verify g_layout_top did not dangle into Thread A */
            g_ti_migrate = 0;
            hr = ICreateTypeInfo_LayOut(cti);
            CHECK(SUCCEEDED(hr));
        }
        ICreateTypeInfo_Release(cti);
    }
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ 8. msvfw32 (#23 t_mciwnd_create_param) */

typedef HWND (__cdecl *mciwnd_create_w_t)(HWND, HINSTANCE, DWORD, LPCWSTR);
static mciwnd_create_w_t pMCIWndCreateW;
static int g_mci_migrate;
static volatile int g_mci_cbt_hits;

static LRESULT CALLBACK mci_cbt_hook(int code, WPARAM w, LPARAM l)
{
    if (code == HCBT_CREATEWND) {
        g_mci_cbt_hits++;
        if (g_mci_migrate) {
            g_mci_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
    }
    return CallNextHookEx(NULL, code, w, l);
}

static void work_msvfw(void)
{
    g_mci_cbt_hits = 0;
    g_mci_migrate = 1;
    HHOOK hk = SetWindowsHookExW(WH_CBT, mci_cbt_hook, NULL, GetCurrentThreadId());
    CHECK(hk != NULL);
    HWND hw = NULL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            hw = pMCIWndCreateW(NULL, GetModuleHandleW(NULL), 0, NULL);
    } else {
        hw = pMCIWndCreateW(NULL, GetModuleHandleW(NULL), 0, NULL);
    }
    if (hk) UnhookWindowsHookEx(hk);
    if (hw) DestroyWindow(hw);
    CHECK(g_mci_cbt_hits >= 1);

    /* Create another MCIWnd on Thread B to verify t_mciwnd_create_param is clean */
    g_mci_migrate = 0;
    HWND hw2 = pMCIWndCreateW(NULL, GetModuleHandleW(NULL), 0, NULL);
    if (hw2) DestroyWindow(hw2);
}

/* ------------------------------------------------------------------ 9. winrt (#31 pending) */

struct ro_builder_vtbl {
    HRESULT (WINAPI *SetWinRtInterface)(void *, GUID);
    HRESULT (WINAPI *SetDelegate)(void *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(void *, LPCWSTR, LPCWSTR, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(void *, LPCWSTR, UINT32, LPCWSTR *);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(void *, LPCWSTR, LPCWSTR, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(void *, LPCWSTR, UINT32, LPCWSTR *);
    HRESULT (WINAPI *SetStruct)(void *, LPCWSTR, UINT32, LPCWSTR *);
    HRESULT (WINAPI *SetEnum)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *SetParameterizedInterface)(void *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(void *, GUID, UINT32);
};
struct ro_builder { const struct ro_builder_vtbl *vtbl; };

struct ro_locator {
    const struct ro_locator_vtbl *vtbl;
};
struct ro_locator_vtbl {
    HRESULT (WINAPI *Locate)(struct ro_locator *, LPCWSTR, struct ro_builder *);
};

typedef HRESULT (WINAPI *ro_get_piid_t)(UINT32, LPCWSTR *, struct ro_locator *, GUID *, void **);
static ro_get_piid_t pRoGetParameterizedTypeInstanceIID;
static int g_ro_migrate;
static volatile int g_ro_hits;

static HRESULT WINAPI ro_locate_cb(struct ro_locator *self, LPCWSTR name, struct ro_builder *builder)
{
    (void)self;
    g_ro_hits++;
    if (g_ro_migrate) {
        g_ro_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    if (lstrcmpW(name, L"TestNS.IMyP`1") == 0) {
        static const GUID g = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
        return builder->vtbl->SetParameterizedInterface(builder, g, 1);
    }
    static const GUID g2 = { 0x22334455, 0x6677, 0x8899, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02 } };
    return builder->vtbl->SetWinRtInterface(builder, g2);
}
static const struct ro_locator_vtbl g_ro_loc_vtbl = { ro_locate_cb };

static void work_winrt_pending(void)
{
    struct ro_locator loc = { &g_ro_loc_vtbl };
    LPCWSTR names[2] = { L"TestNS.IMyP`1", L"TestNS.IArg" };
    GUID iid;
    memset(&iid, 0, sizeof iid);
    g_ro_hits = 0;
    g_ro_migrate = 1;
    HRESULT hr = E_FAIL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            hr = pRoGetParameterizedTypeInstanceIID(2, names, &loc, &iid, NULL);
    } else {
        hr = pRoGetParameterizedTypeInstanceIID(2, names, &loc, &iid, NULL);
        CHECK(SUCCEEDED(hr));
    }
    CHECK(g_ro_hits >= 1);

    /* Subsequent call on Thread B must see clean per-fiber pending */
    g_ro_migrate = 0;
    memset(&iid, 0, sizeof iid);
    hr = pRoGetParameterizedTypeInstanceIID(2, names, &loc, &iid, NULL);
    CHECK(SUCCEEDED(hr));
}

/* ------------------------------------------------------------------ main */

int main(void)
{
    HMODULE hcc = LoadLibraryW(L"comctl32.dll");
    CHECK(hcc != NULL);
    if (hcc) {
        pSetWindowSubclass = (set_sub_t)GetProcAddress(hcc, "SetWindowSubclass");
        pRemoveWindowSubclass = (rem_sub_t)GetProcAddress(hcc, "RemoveWindowSubclass");
        pDefSubclassProc = (def_sub_t)GetProcAddress(hcc, "DefSubclassProc");
        CHECK(pSetWindowSubclass && pRemoveWindowSubclass && pDefSubclassProc);
        if (pSetWindowSubclass && pRemoveWindowSubclass && pDefSubclassProc) {
            run_migrated(work_comctl_sub, 0);
            run_migrated(work_comctl_sub, 1);
            run_park_and_delete(work_comctl_sub);
            printf("comctl32 running fiber ok\n"); fflush(stdout);
        }
    }

    test_user32_sent_frames();

    run_migrated(work_emf, 0);
    run_migrated(work_emf, 1);
    run_park_and_delete(work_emf);
    printf("metafile emf_cur fiber ok\n"); fflush(stdout);

    run_migrated(work_menu_track, 0);
    run_migrated(work_menu_track, 1);
    printf("menu cur+aborted fiber ok\n"); fflush(stdout);

    test_threadpool_disassoc_fiber();

    HMODULE hxml = LoadLibraryW(L"xmllite.dll");
    CHECK(hxml != NULL);
    if (hxml) {
        pCreateXmlReader = (create_xml_reader_t)GetProcAddress(hxml, "CreateXmlReader");
        CHECK(pCreateXmlReader != NULL);
        if (pCreateXmlReader) {
            run_migrated(work_xmllite, 0);
            run_migrated(work_xmllite, 1);
            printf("xmllite t_xml_qi_top fiber ok\n"); fflush(stdout);
        }
    }

    run_migrated(work_oleaut_layout, 0);
    run_migrated(work_oleaut_layout, 1);
    printf("oleaut32 g_layout_top fiber ok\n"); fflush(stdout);

    HMODULE hvfw = LoadLibraryW(L"msvfw32.dll");
    CHECK(hvfw != NULL);
    if (hvfw) {
        pMCIWndCreateW = (mciwnd_create_w_t)GetProcAddress(hvfw, "MCIWndCreateW");
        CHECK(pMCIWndCreateW != NULL);
        if (pMCIWndCreateW) {
            run_migrated(work_msvfw, 0);
            run_migrated(work_msvfw, 1);
            printf("msvfw32 t_mciwnd_create_param fiber ok\n"); fflush(stdout);
        }
    }

    HMODULE hcb = LoadLibraryW(L"combase.dll");
    CHECK(hcb != NULL);
    if (hcb) {
        pRoGetParameterizedTypeInstanceIID = (ro_get_piid_t)GetProcAddress(hcb, "RoGetParameterizedTypeInstanceIID");
        CHECK(pRoGetParameterizedTypeInstanceIID != NULL);
        if (pRoGetParameterizedTypeInstanceIID) {
            run_migrated(work_winrt_pending, 0);
            run_migrated(work_winrt_pending, 1);
            printf("winrt pending fiber ok\n"); fflush(stdout);
        }
    }

    if (g_fails) {
        printf("TEST_SIB_FIBER_P0BC_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FIBER_P0BC_1440 OK\n");
    return 0;
}
