/* Regression tests for Hunt-13 Wave 5B (Menu, User32 Windowing & Clipboard):
 *   H13U-1  [P0]: menu_hold + menu_mode_guard SEH/longjmp unwind (no stack UAF on cur,
 *                 no stuck GUI_INMENUMODE/capture/popups, menu_graveyard drained)
 *   H13U-9  [P1]: destroy_window atomic CAS on active_hwnd / wl_focus_hwnd
 *   H13U-10 [P1]: TranslateAcceleratorW snapshots m->message before accel_lock
 *   H13U-11 [P1]: OpenClipboard(NULL) preserves >64 MiB GMEM_MOVEABLE data (no 0-byte wipe)
 *   H13U-14 [P2]: destroy_window UnwindUndo clears w->destroying (and ncdestroying) on unwind
 *   H13U-16 [P2]: xm_send_one_peer UnwindUndo + xproc_callback deferred thread pin */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef MN_GETHMENU
#define MN_GETHMENU 0x01E1
#endif
#ifndef ERROR_POPUP_ALREADY_ACTIVE
#define ERROR_POPUP_ALREADY_ACTIVE 1446
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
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
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static __attribute__((noinline)) void clobber_stack(void)
{
    volatile unsigned char junk[16384];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = 0xDD;
}

/* ============================================================================
 * H13U-1: Menu tracking & menu_hold longjmp unwind
 * ============================================================================ */
static jmp_buf g_menu_jb;
static int g_menu_mode; /* 1=jump in WM_INITMENUPOPUP, 2=post for WH_MSGFILTER, 3=normal close, 4=jump in MN_GETHMENU, 5=close then jump in WM_UNINITMENUPOPUP */
static HMENU g_destroy_in_init;
static HMENU g_destroy_in_uninit;
static HWND g_popup_seen;
static int g_cap_jump;
static DWORD g_gui_flags_in_cb;
static HWND g_cap_in_cb;

struct enum_pop_ctx {
    int count;
    HWND first;
};
static BOOL CALLBACK enum_pop_cb(HWND h, LPARAM lp)
{
    WCHAR cls[32] = {};
    if (GetClassNameW(h, cls, 32) > 0 && wcscmp(cls, L"#32768") == 0) {
        struct enum_pop_ctx *c = (struct enum_pop_ctx *)lp;
        if (!c->first) c->first = h;
        c->count++;
    }
    return TRUE;
}
static struct enum_pop_ctx find_thread_popups(void)
{
    struct enum_pop_ctx c = { 0, NULL };
    EnumThreadWindows(GetCurrentThreadId(), enum_pop_cb, (LPARAM)&c);
    return c;
}
static DWORD cur_gui_flags(void)
{
    GUITHREADINFO gi = { sizeof gi };
    if (!GetGUIThreadInfo(GetCurrentThreadId(), &gi)) return 0xFFFFFFFFu;
    return gi.flags;
}

static LRESULT CALLBACK menu_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITMENUPOPUP) {
        g_gui_flags_in_cb = cur_gui_flags();
        g_cap_in_cb = GetCapture();
        if (g_menu_mode == 1) {
            if (g_destroy_in_init) {
                DestroyMenu(g_destroy_in_init);
                g_destroy_in_init = NULL;
            }
            longjmp(g_menu_jb, 1);
        } else if (g_menu_mode == 2) {
            PostMessageW(h, WM_APP + 1, 0, 0);
        } else if (g_menu_mode == 3 || g_menu_mode == 5) {
            PostMessageW(h, WM_CANCELMODE, 0, 0);
        }
        return 0;
    }
    if (m == WM_UNINITMENUPOPUP && g_menu_mode == 5) {
        if (g_destroy_in_uninit) {
            DestroyMenu(g_destroy_in_uninit);
            g_destroy_in_uninit = NULL;
        }
        longjmp(g_menu_jb, 6);
    }
    if (m == MN_GETHMENU && g_menu_mode == 4) {
        longjmp(g_menu_jb, 4);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK cap_holder_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CAPTURECHANGED && g_cap_jump) {
        g_cap_jump = 0;
        longjmp(g_menu_jb, 5);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK menu_msgfilter_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == MSGF_MENU && g_menu_mode == 2) {
        const MSG *msg = (const MSG *)lp;
        if (msg && msg->message == WM_APP + 1) {
            struct enum_pop_ctx p = find_thread_popups();
            g_popup_seen = p.first;
            g_gui_flags_in_cb = cur_gui_flags();
            g_cap_in_cb = GetCapture();
            longjmp(g_menu_jb, 2);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_h13u_1_menu_unwind(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = menu_owner_proc;
    wc.lpszClassName = L"H13U1MenuOwner";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    WNDCLASSW wc2 = {};
    wc2.lpfnWndProc = cap_holder_proc;
    wc2.lpszClassName = L"H13U1CapHolder";
    wc2.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc2);

    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"m", WS_OVERLAPPEDWINDOW,
                                 20, 20, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL, "H13U-1 owner window");
    if (!owner) return;

    /* 1a: longjmp out of WM_INITMENUPOPUP (with DestroyMenu inside callback + submenu drain probe) */
    HMENU hm1 = CreatePopupMenu();
    HMENU hsub1 = CreatePopupMenu();
    AppendMenuW(hsub1, MF_STRING, 111, L"Sub1");
    AppendMenuW(hm1, MF_POPUP, (UINT_PTR)hsub1, L"Item1");
    g_menu_mode = 1;
    g_destroy_in_init = hm1;
    g_gui_flags_in_cb = 0;
    g_cap_in_cb = NULL;
    if (setjmp(g_menu_jb) == 0) {
        TrackPopupMenuEx(hm1, 0, 30, 30, owner, NULL);
        CHECK(0, "H13U-1a expected longjmp from WM_INITMENUPOPUP");
    }
    clobber_stack();
    CHECK((g_gui_flags_in_cb & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == (GUI_INMENUMODE | GUI_POPUPMENUMODE),
          "H13U-1a menu mode flags active in WM_INITMENUPOPUP (got 0x%lx)", (unsigned long)g_gui_flags_in_cb);
    CHECK(g_cap_in_cb == owner, "H13U-1a capture held in WM_INITMENUPOPUP");
    CHECK(!IsMenu(hsub1), "H13U-1a submenu destroyed after unwind (no leaked MenuRef lock_refs)");
    DWORD fl1 = cur_gui_flags();
    CHECK((fl1 & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0,
          "H13U-1a menu mode flags cleared after unwind (got 0x%lx)", (unsigned long)fl1);
    CHECK(GetCapture() == NULL, "H13U-1a capture released after unwind (got %p)", (void *)GetCapture());
    struct enum_pop_ctx p1 = find_thread_popups();
    CHECK(p1.count == 0, "H13U-1a pre_wnd popup destroyed after unwind (count=%d)", p1.count);
    CHECK(EndMenu(), "H13U-1a EndMenu safe after unwind");

    /* Follow-up TrackPopupMenuEx must succeed (not fail with ERROR_POPUP_ALREADY_ACTIVE or UAF cur) */
    HMENU hm_ok = CreatePopupMenu();
    AppendMenuW(hm_ok, MF_STRING, 102, L"Item2");
    g_menu_mode = 3;
    SetLastError(0);
    BOOL ok1 = TrackPopupMenuEx(hm_ok, 0, 30, 30, owner, NULL);
    CHECK(ok1, "H13U-1a follow-up TrackPopupMenuEx failed gle=%lu", (unsigned long)GetLastError());
    DestroyMenu(hm_ok);

    /* 1b: longjmp out of WH_MSGFILTER after open_popup pushed and showed #32768 popup */
    HMENU hm2 = CreatePopupMenu();
    AppendMenuW(hm2, MF_STRING, 201, L"PopItem");
    HHOOK hh = SetWindowsHookExW(WH_MSGFILTER, menu_msgfilter_proc, NULL, GetCurrentThreadId());
    CHECK(hh != NULL, "H13U-1b WH_MSGFILTER hook");
    g_menu_mode = 2;
    g_popup_seen = NULL;
    g_gui_flags_in_cb = 0;
    g_cap_in_cb = NULL;
    if (setjmp(g_menu_jb) == 0) {
        TrackPopupMenuEx(hm2, 0, 40, 40, owner, NULL);
        CHECK(0, "H13U-1b expected longjmp from WH_MSGFILTER");
    }
    UnhookWindowsHookEx(hh);
    clobber_stack();
    CHECK(g_popup_seen != NULL, "H13U-1b saw live #32768 popup inside WH_MSGFILTER");
    CHECK(!IsWindow(g_popup_seen), "H13U-1b popup window destroyed on unwind");
    struct enum_pop_ctx p2 = find_thread_popups();
    CHECK(p2.count == 0, "H13U-1b zero #32768 popups left (count=%d)", p2.count);
    DWORD fl2 = cur_gui_flags();
    CHECK((fl2 & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0,
          "H13U-1b menu mode flags cleared after WH_MSGFILTER unwind (got 0x%lx)", (unsigned long)fl2);
    CHECK(GetCapture() == NULL, "H13U-1b capture released after WH_MSGFILTER unwind");
    DestroyMenu(hm2);

    /* Follow-up TrackPopupMenuEx must succeed cleanly */
    HMENU hm_ok2 = CreatePopupMenu();
    AppendMenuW(hm_ok2, MF_STRING, 202, L"PopItem2");
    g_menu_mode = 3;
    SetLastError(0);
    BOOL ok2 = TrackPopupMenuEx(hm_ok2, 0, 40, 40, owner, NULL);
    CHECK(ok2, "H13U-1b follow-up TrackPopupMenuEx failed gle=%lu", (unsigned long)GetLastError());
    DestroyMenu(hm_ok2);

    /* 1c: longjmp out of MN_GETHMENU inside GetMenuBarInfo (exercises menu_hold unwind directly) */
    g_menu_mode = 4;
    if (setjmp(g_menu_jb) == 0) {
        MENUBARINFO mbi = { sizeof mbi };
        GetMenuBarInfo(owner, OBJID_CLIENT, 0, &mbi);
        CHECK(0, "H13U-1c expected longjmp from MN_GETHMENU");
    }
    g_menu_mode = 0;
    clobber_stack();
    /* Create & destroy a menu to verify menu_hold did not leave menu_trackers wedged */
    HMENU hm3 = CreatePopupMenu();
    CHECK(hm3 != NULL && DestroyMenu(hm3), "H13U-1c menu lifecycle after menu_hold unwind");

    /* 1d: longjmp out of WM_CAPTURECHANGED during begin() -> tt_user_menu_capture(owner, true) */
    HWND cap_h = CreateWindowExW(0, wc2.lpszClassName, L"c", WS_OVERLAPPEDWINDOW,
                                 20, 20, 100, 100, NULL, NULL, wc2.hInstance, NULL);
    CHECK(cap_h != NULL, "H13U-1d cap holder window");
    if (cap_h) {
        HMENU hm4 = CreatePopupMenu();
        AppendMenuW(hm4, MF_STRING, 301, L"CapItem");
        SetCapture(cap_h);
        g_cap_jump = 1;
        g_menu_mode = 3;
        if (setjmp(g_menu_jb) == 0) {
            TrackPopupMenuEx(hm4, 0, 50, 50, owner, NULL);
            CHECK(0, "H13U-1d expected longjmp from WM_CAPTURECHANGED");
        }
        clobber_stack();
        CHECK(GetCapture() == NULL, "H13U-1d capture released on WM_CAPTURECHANGED unwind (got %p)", (void *)GetCapture());
        DWORD fl4 = cur_gui_flags();
        CHECK((fl4 & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0,
              "H13U-1d menu mode flags cleared after WM_CAPTURECHANGED unwind (got 0x%lx)", (unsigned long)fl4);
        struct enum_pop_ctx p4 = find_thread_popups();
        CHECK(p4.count == 0, "H13U-1d popup destroyed after WM_CAPTURECHANGED unwind (count=%d)", p4.count);

        /* 1d-nonotify: TPM_NONOTIFY acquires capture in run() -> WM_CAPTURECHANGED unwind must also release capture */
        SetCapture(cap_h);
        g_cap_jump = 1;
        g_menu_mode = 3;
        if (setjmp(g_menu_jb) == 0) {
            TrackPopupMenuEx(hm4, TPM_NONOTIFY, 50, 50, owner, NULL);
            CHECK(0, "H13U-1d-nonotify expected longjmp from WM_CAPTURECHANGED");
        }
        clobber_stack();
        CHECK(GetCapture() == NULL, "H13U-1d-nonotify capture released on WM_CAPTURECHANGED unwind (got %p)", (void *)GetCapture());
        DWORD fl4n = cur_gui_flags();
        CHECK((fl4n & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0,
              "H13U-1d-nonotify menu mode flags cleared after unwind (got 0x%lx)", (unsigned long)fl4n);
        struct enum_pop_ctx p4n = find_thread_popups();
        CHECK(p4n.count == 0, "H13U-1d-nonotify popup destroyed after unwind (count=%d)", p4n.count);

        DestroyMenu(hm4);
        DestroyWindow(cap_h);
    }

    /* 1e: longjmp out of WM_UNINITMENUPOPUP (close_from) must drop lock_refs to 0 and destroy child submenu */
    HMENU hm5 = CreatePopupMenu();
    HMENU hsub5 = CreatePopupMenu();
    AppendMenuW(hsub5, MF_STRING, 511, L"Sub5");
    AppendMenuW(hm5, MF_POPUP, (UINT_PTR)hsub5, L"Item5");
    g_menu_mode = 5;
    g_destroy_in_uninit = hm5;
    if (setjmp(g_menu_jb) == 0) {
        TrackPopupMenuEx(hm5, 0, 30, 30, owner, NULL);
        CHECK(0, "H13U-1e expected longjmp from WM_UNINITMENUPOPUP");
    }
    clobber_stack();
    CHECK(!IsMenu(hsub5), "H13U-1e submenu destroyed after WM_UNINITMENUPOPUP unwind (no leaked MenuRef)");
    DWORD fl5 = cur_gui_flags();
    CHECK((fl5 & (GUI_INMENUMODE | GUI_POPUPMENUMODE)) == 0,
          "H13U-1e menu mode flags cleared after WM_UNINITMENUPOPUP unwind (got 0x%lx)", (unsigned long)fl5);
    CHECK(GetCapture() == NULL, "H13U-1e capture released after WM_UNINITMENUPOPUP unwind");

    DestroyWindow(owner);
}

/* ============================================================================
 * H13U-14: destroy_window UnwindUndo clears w->destroying / w->ncdestroying
 * ============================================================================ */
static jmp_buf g_destroy_jb;
static int g_jump_on_destroy;
static int g_jump_on_ncdestroy;

static LRESULT CALLBACK destroy_unwind_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY && g_jump_on_destroy) {
        g_jump_on_destroy = 0;
        longjmp(g_destroy_jb, 1);
    }
    if (m == WM_NCDESTROY && g_jump_on_ncdestroy) {
        g_jump_on_ncdestroy = 0;
        longjmp(g_destroy_jb, 2);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h13u_14_destroy_unwind(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = destroy_unwind_proc;
    wc.lpszClassName = L"H13U14DestroyUnwind";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    /* 2a: longjmp out of WM_DESTROY; subsequent DestroyWindow must actually destroy window + child */
    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"d1", WS_OVERLAPPEDWINDOW,
                              10, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowExW(0, L"STATIC", L"child", WS_CHILD,
                              0, 0, 40, 20, w1, NULL, wc.hInstance, NULL);
    CHECK(w1 != NULL && c1 != NULL, "H13U-14a windows created");
    if (w1 && c1) {
        g_jump_on_destroy = 1;
        g_jump_on_ncdestroy = 0;
        if (setjmp(g_destroy_jb) == 0) {
            DestroyWindow(w1);
            CHECK(0, "H13U-14a expected longjmp from WM_DESTROY");
        }
        CHECK(IsWindow(w1), "H13U-14a w1 still alive after WM_DESTROY unwind");
        CHECK(DestroyWindow(w1), "H13U-14a second DestroyWindow(w1) returns TRUE");
        CHECK(!IsWindow(w1), "H13U-14a w1 actually destroyed on second DestroyWindow");
        CHECK(!IsWindow(c1), "H13U-14a child c1 destroyed with w1");
    }

    /* 2b: longjmp out of WM_NCDESTROY; subsequent DestroyWindow must actually destroy window */
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"d2", WS_OVERLAPPEDWINDOW,
                              10, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w2 != NULL, "H13U-14b window created");
    if (w2) {
        g_jump_on_destroy = 0;
        g_jump_on_ncdestroy = 1;
        if (setjmp(g_destroy_jb) == 0) {
            DestroyWindow(w2);
            CHECK(0, "H13U-14b expected longjmp from WM_NCDESTROY");
        }
        CHECK(IsWindow(w2), "H13U-14b w2 still alive after WM_NCDESTROY unwind");
        CHECK(DestroyWindow(w2), "H13U-14b second DestroyWindow(w2) returns TRUE");
        CHECK(!IsWindow(w2), "H13U-14b w2 actually destroyed on second DestroyWindow");
    }
}

/* ============================================================================
 * H13U-11: OpenClipboard(NULL) preserves >64 MiB GMEM_MOVEABLE clipboard handle
 * ============================================================================ */
static void test_h13u_11_clipboard_large(void)
{
    UINT cf_big = RegisterClipboardFormatW(L"H13U11_BIG_FMT");
    UINT cf_small = RegisterClipboardFormatW(L"H13U11_SMALL_FMT");
    CHECK(cf_big != 0 && cf_small != 0, "H13U-11 RegisterClipboardFormatW");
    if (!cf_big || !cf_small) return;

    const SIZE_T big_sz = (SIZE_T)(64u * 1024u * 1024u + 4096u);
    HGLOBAL h_big = GlobalAlloc(GMEM_MOVEABLE, big_sz);
    CHECK(h_big != NULL, "H13U-11 GlobalAlloc >64MiB");
    if (h_big) {
        unsigned char *p = (unsigned char *)GlobalLock(h_big);
        CHECK(p != NULL, "H13U-11 GlobalLock >64MiB");
        if (p) {
            uint32_t head = 0xDEADBEEFu, tail = 0xCAFEBABEu;
            memcpy(p, &head, 4);
            memcpy(p + big_sz - 4, &tail, 4);
            GlobalUnlock(h_big);
        }
    }

    HGLOBAL h_small = GlobalAlloc(GMEM_MOVEABLE, 16);
    if (h_small) {
        char *p = (char *)GlobalLock(h_small);
        if (p) { memcpy(p, "HelloClip123456", 16); GlobalUnlock(h_small); }
    }

    CHECK(OpenClipboard(NULL), "H13U-11 OpenClipboard(NULL) #1");
    EmptyClipboard();
    if (h_big) CHECK(SetClipboardData(cf_big, h_big) != NULL, "H13U-11 SetClipboardData big");
    if (h_small) CHECK(SetClipboardData(cf_small, h_small) != NULL, "H13U-11 SetClipboardData small");
    CloseClipboard();

    /* Re-open with NULL (own_proc == false): triggers moveable->fixed pass */
    CHECK(OpenClipboard(NULL), "H13U-11 OpenClipboard(NULL) #2");
    if (h_big) {
        HGLOBAL got_big = GetClipboardData(cf_big);
        CHECK(got_big != NULL, "H13U-11 GetClipboardData big");
        if (got_big) {
            SIZE_T got_sz = GlobalSize(got_big);
            CHECK(got_sz >= big_sz, "H13U-11 >64MiB handle not wiped (got size=%llu, want >=%llu)",
                  (unsigned long long)got_sz, (unsigned long long)big_sz);
            if (got_sz >= big_sz) {
                const unsigned char *p = (const unsigned char *)GlobalLock(got_big);
                CHECK(p != NULL, "H13U-11 GlobalLock got_big");
                if (p) {
                    uint32_t head = 0, tail = 0;
                    memcpy(&head, p, 4);
                    memcpy(&tail, p + big_sz - 4, 4);
                    CHECK(head == 0xDEADBEEFu && tail == 0xCAFEBABEu,
                          "H13U-11 >64MiB sentinels intact (0x%08x, 0x%08x)", head, tail);
                    GlobalUnlock(got_big);
                }
            }
        }
    }
    if (h_small) {
        HGLOBAL got_small = GetClipboardData(cf_small);
        CHECK(got_small != NULL && GlobalSize(got_small) >= 16, "H13U-11 small handle preserved");
        if (got_small) {
            const char *p = (const char *)GlobalLock(got_small);
            CHECK(p != NULL && memcmp(p, "HelloClip123456", 16) == 0, "H13U-11 small data intact");
            if (p) GlobalUnlock(got_small);
        }
    }
    EmptyClipboard();
    CloseClipboard();
}

/* ============================================================================
 * H13U-10: TranslateAcceleratorW snapshots m->message before accel_lock
 * ============================================================================ */
static int g_accel_cmd;
static LRESULT CALLBACK accel_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND) { g_accel_cmd = LOWORD(wp); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

struct accel_race_arg {
    MSG *m;
    volatile LONG stop;
};
static DWORD WINAPI accel_prot_thread(void *arg)
{
    struct accel_race_arg *a = (struct accel_race_arg *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->m, 4096, PAGE_NOACCESS, &old);
        SwitchToThread();
        VirtualProtect(a->m, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

struct accel_call_arg {
    HWND h;
    HACCEL ha;
    MSG *m;
};
static void call_translate_accel(void *arg)
{
    struct accel_call_arg *c = (struct accel_call_arg *)arg;
    TranslateAcceleratorW(c->h, c->ha, c->m);
}

static void test_h13u_10_translate_accel(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = accel_wnd_proc;
    wc.lpszClassName = L"H13U10AccelWnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"a", WS_OVERLAPPEDWINDOW,
                             0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    ACCEL entries[2] = {
        { 0, 'a', 42 },
        { FALT, 'a', 43 },
    };
    HACCEL ha = CreateAcceleratorTableW(entries, 2);
    CHECK(h != NULL && ha != NULL, "H13U-10 window + accel table");
    if (!h || !ha) return;

    MSG *m = (MSG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(m != NULL, "H13U-10 VirtualAlloc MSG");
    if (m) {
        memset(m, 0, sizeof *m);
        m->hwnd = h;
        m->message = WM_CHAR;
        m->wParam = 'a';
        g_accel_cmd = 0;
        CHECK(TranslateAcceleratorW(h, ha, m) == 1 && g_accel_cmd == 42,
              "H13U-10 WM_CHAR matches non-alt accel (cmd=%d)", g_accel_cmd);

        m->message = WM_SYSCHAR;
        g_accel_cmd = 0;
        CHECK(TranslateAcceleratorW(h, ha, m) == 1 && g_accel_cmd == 43,
              "H13U-10 WM_SYSCHAR matches alt accel (cmd=%d)", g_accel_cmd);

        /* Concurrent VirtualProtect toggling must fault cleanly outside accel_lock (never fatal) */
        struct accel_race_arg ra = { m, 0 };
        HANDLE th = CreateThread(NULL, 0, accel_prot_thread, &ra, 0, NULL);
        struct accel_call_arg ca = { h, ha, m };
        for (int i = 0; i < 300; i++) {
            struct seh_node sn = { 0, 0 };
            seh_call(call_translate_accel, &ca, &sn);
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        DWORD old = 0;
        VirtualProtect(m, 4096, PAGE_READWRITE, &old);
        VirtualFree(m, 0, MEM_RELEASE);
    }

    DestroyAcceleratorTable(ha);
    DestroyWindow(h);
}

/* ============================================================================
 * H13U-9: destroy_window atomic CAS on active_hwnd / wl_focus_hwnd
 * ============================================================================ */
struct active_race_ctx {
    HWND w2;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
};
static DWORD WINAPI active_race_thread(void *arg)
{
    struct active_race_ctx *c = (struct active_race_ctx *)arg;
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"H13U9RaceWnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"r1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
        if (w1) {
            SetForegroundWindow(w1);
            SetEvent(c->go_ev);
            DestroyWindow(w1);
            WaitForSingleObject(c->done_ev, 1000);
        }
    }
    return 0;
}

static void test_h13u_9_active_cas(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"H13U9MainWnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    /* Single-threaded active teardown clears active/foreground cleanly */
    HWND solo = CreateWindowExW(0, wc.lpszClassName, L"solo", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(solo != NULL, "H13U-9 solo window");
    if (solo) {
        SetForegroundWindow(solo);
        DestroyWindow(solo);
        CHECK(GetActiveWindow() != solo && GetForegroundWindow() != solo,
              "H13U-9 solo destroyed window cleared from active/foreground");
    }

    /* Concurrent destroy + foreground switch must not corrupt or hang */
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"w2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w2 != NULL, "H13U-9 w2 created");
    if (w2) {
        struct active_race_ctx ctx = { w2, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), 0 };
        HANDLE th = CreateThread(NULL, 0, active_race_thread, &ctx, 0, NULL);
        for (int i = 0; i < 40; i++) {
            if (WaitForSingleObject(ctx.go_ev, 1000) == WAIT_OBJECT_0) {
                SetForegroundWindow(w2);
                SetEvent(ctx.done_ev);
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        SetEvent(ctx.done_ev);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CloseHandle(ctx.go_ev);
        CloseHandle(ctx.done_ev);
        SetForegroundWindow(w2);
        CHECK(GetForegroundWindow() == w2, "H13U-9 w2 foreground intact after race");
        DestroyWindow(w2);
    }
}

/* ============================================================================
 * H13U-16: xm_send_one_peer UnwindUndo + xproc_callback deferred thread pin
 * ============================================================================ */
static HWND g_peer_parent;
static LRESULT CALLBACK peer_ll_kbd(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        if (k && k->vkCode == 'Q' && k->dwExtraInfo == 0x13572468u && g_peer_parent) {
            SendMessageW(g_peer_parent, WM_APP + 7, 0, 0);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static int run_peer(const WCHAR *parent_hex, const WCHAR *ev_name)
{
    g_peer_parent = (HWND)(uintptr_t)_wcstoui64(parent_hex, NULL, 16);
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"H13U16PeerWnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND pw = CreateWindowExW(0, wc.lpszClassName, L"H13U16PeerTitle", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HHOOK hh = SetWindowsHookExW(WH_KEYBOARD_LL, peer_ll_kbd, GetModuleHandleW(NULL), 0);
    /* Tell parent our peer HWND via WM_APP + 6 */
    if (g_peer_parent) PostMessageW(g_peer_parent, WM_APP + 6, (WPARAM)pw, 0);
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }

    MSG msg;
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 4000) {
        DWORD r = MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_ALLINPUT);
        (void)r;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto done;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (pw && !IsWindow(pw)) break;
    }
done:
    if (hh) UnhookWindowsHookEx(hh);
    if (pw && IsWindow(pw)) DestroyWindow(pw);
    return 0;
}

static jmp_buf g_xproc_jb;
static volatile int g_xproc_cb_fired;
static volatile HWND g_peer_hwnd;
static int g_xproc_jump_armed;

static void CALLBACK xproc_async_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m; (void)res;
    if (data == 0x55) g_xproc_cb_fired = 1;
}

static LRESULT CALLBACK xproc_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 6) {
        g_peer_hwnd = (HWND)wp;
        return 0;
    }
    if (m == WM_APP + 7 && g_xproc_jump_armed) {
        g_xproc_jump_armed = 0;
        longjmp(g_xproc_jb, 1);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI xproc_worker_thread(void *arg)
{
    (void)arg;
    WNDCLASSW wc = {};
    wc.lpfnWndProc = xproc_parent_proc;
    wc.lpszClassName = L"H13U16ParentWnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"p", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (!hw) return 1;

    WCHAR ev_name[64];
    _snwprintf(ev_name, 64, L"Local\\H13U16Ready_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, ev_name);

    WCHAR self[MAX_PATH], cmd[1024];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    _snwprintf(cmd, 1024, L"\"%ls\" --peer %llx %ls",
               self, (unsigned long long)(uintptr_t)hw, ev_name);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H13U-16 spawn peer process");
    if (!ok) { CloseHandle(ev); DestroyWindow(hw); return 1; }

    DWORD wr = WaitForSingleObject(ev, 4000);
    CHECK(wr == WAIT_OBJECT_0, "H13U-16 peer ready event");

    /* Pump WM_APP + 6 so we have g_peer_hwnd */
    DWORD t0 = GetTickCount();
    while (!g_peer_hwnd && GetTickCount() - t0 < 2000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (!g_peer_hwnd) Sleep(5);
    }
    CHECK(g_peer_hwnd != NULL, "H13U-16 received peer HWND");

    if (g_peer_hwnd) {
        /* Exercise xproc_callback with NULL cb (no pin needed) and non-NULL cb */
        CHECK(SendMessageCallbackW(g_peer_hwnd, WM_NULL, 0, 0, NULL, 0),
              "H13U-16 SendMessageCallbackW NULL cb");
        g_xproc_cb_fired = 0;
        CHECK(SendMessageCallbackW(g_peer_hwnd, WM_NULL, 0, 0, xproc_async_cb, 0x55),
              "H13U-16 SendMessageCallbackW non-NULL cb");
        t0 = GetTickCount();
        while (!g_xproc_cb_fired && GetTickCount() - t0 < 2000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            if (!g_xproc_cb_fired) Sleep(5);
        }
        CHECK(g_xproc_cb_fired == 1, "H13U-16 SendMessageCallbackW callback delivered");

        /* Exercise xm_send_one_peer -> xm_wait_reply -> pumped WM_APP+7 -> longjmp unwind */
        INPUT ki = {};
        ki.type = INPUT_KEYBOARD;
        ki.ki.wVk = 'Q';
        ki.ki.dwExtraInfo = 0x13572468u;
        g_xproc_jump_armed = 1;
        if (setjmp(g_xproc_jb) == 0) {
            SendInput(1, &ki, sizeof ki);
        }
        CHECK(g_xproc_jump_armed == 0, "H13U-16 unwound out of xm_send_one_peer via WM_APP+7");

        /* Follow-up cross-process SendMessageCallbackW must still work cleanly after unwind */
        g_xproc_cb_fired = 0;
        CHECK(SendMessageCallbackW(g_peer_hwnd, WM_NULL, 0, 0, xproc_async_cb, 0x55),
              "H13U-16 follow-up SendMessageCallbackW after unwind");
        t0 = GetTickCount();
        while (!g_xproc_cb_fired && GetTickCount() - t0 < 2000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            if (!g_xproc_cb_fired) Sleep(5);
        }
        CHECK(g_xproc_cb_fired == 1, "H13U-16 follow-up callback delivered after unwind");

        PostMessageW(g_peer_hwnd, WM_QUIT, 0, 0);
    }

    WaitForSingleObject(pi.hProcess, 4000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
    DestroyWindow(hw);
    return 0;
}

static void test_h13u_16_xproc_unwind(void)
{
    HANDLE th = CreateThread(NULL, 0, xproc_worker_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H13U-16 worker thread");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 8000);
        CHECK(wr == WAIT_OBJECT_0, "H13U-16 worker finished cleanly");
        CloseHandle(th);
    }
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 4 && wcscmp(argv[1], L"--peer") == 0) {
        int rc = run_peer(argv[2], argv[3]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    test_h13u_1_menu_unwind();
    test_h13u_14_destroy_unwind();
    test_h13u_11_clipboard_large();
    test_h13u_10_translate_accel();
    test_h13u_9_active_cas();
    test_h13u_16_xproc_unwind();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W5B_MENU_U32_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W5B_MENU_U32_1440 OK\n");
    return 0;
}
