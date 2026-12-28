/*
 * Focused regression tests for Bug Hunt 24 UI/Win32u/IMM/Menu P1/P2 + UnwindUndo at_end=true:
 *   1. win32u_ext.cpp (#5): NtUserGetClipboardData / NtUserSetCursorIconData / NtUserThunkedMenuItemInfo
 *      guest struct TOCTOU snapshot safety.
 *   2. imm.cpp (#6 + 10 at_end=true unwind sites): ImmGetConversionStatus SEH fault must not leak
 *      IMC refcount; TerminateThread during ImmEnumInputContext must not deadlock glibc malloc.
 *   3. user32_misc.cpp (#8) + sync.cpp + security_objects.cpp: dynamic WindowStation/Desktop objects
 *      and open handles beyond old 64-handle / 128-object caps, with CloseHandle/DuplicateHandle/
 *      GetHandleInformation/SetHandleInformation/GetSecurityInfo/EnumDesktops/EnumWindowStations.
 *   4. menu.cpp (8 at_end=true unwind sites): SEH unwind & TerminateThread inside WM_MEASUREITEM /
 *      TrackPopupMenu must not deadlock or leave menu_mode_tid/menu_trackers wedged.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <imm.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH + setjmp helper for SEH access-violation tests (works on both x64 & i386 mingw) ---- */
static volatile LONG g_expect_av = 0;
static volatile DWORD g_last_exc = 0;
static jmp_buf g_av_jb;

static LONG CALLBACK av_veh(PEXCEPTION_POINTERS ep)
{
    if (InterlockedCompareExchange(&g_expect_av, 0, 1) == 1) {
        g_last_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * 1. win32u_ext.cpp TOCTOU snapshot tests
 * ============================================================================ */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} W32_UNICODE_STRING;

typedef struct {
    void *data;
    size_t size;
    size_t data_size;
    UINT seqno;
    BOOL data_only;
} W32_GET_CLIPBOARD_PARAMS;

typedef struct {
    UINT width, height;
    HANDLE color, alpha, mask;
    POINT hotspot;
} W32_CURSORICON_FRAME;

typedef struct {
    UINT flags, num_steps, num_frames, delay;
    W32_CURSORICON_FRAME *frames;
    DWORD *frame_seq;
    DWORD *frame_rates;
    HANDLE rsrc;
} W32_CURSORICON_DESC;

typedef HANDLE (WINAPI *pNtUserGetClipboardData)(UINT, W32_GET_CLIPBOARD_PARAMS *);
typedef BOOL (WINAPI *pNtUserSetCursorIconData)(HANDLE, W32_UNICODE_STRING *, W32_UNICODE_STRING *, W32_CURSORICON_DESC *);
typedef UINT (WINAPI *pNtUserThunkedMenuItemInfo)(HMENU, UINT, UINT, UINT, MENUITEMINFOW *, W32_UNICODE_STRING *);

typedef struct {
    W32_GET_CLIPBOARD_PARAMS *params;
    void *good_buf;
    void *ro_buf;
    volatile LONG stop;
} ClipRaceCtx;

static DWORD WINAPI clip_race_thread(LPVOID arg)
{
    ClipRaceCtx *c = (ClipRaceCtx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *p = (k % 3 == 0) ? c->good_buf : (k % 3 == 1 ? c->ro_buf : (void *)(uintptr_t)0x10);
        InterlockedExchangePointer(&c->params->data, p);
        if ((++k & 15u) == 0) SwitchToThread();
    }
    return 0;
}

typedef struct {
    W32_CURSORICON_DESC *desc;
    W32_CURSORICON_FRAME *good_frame;
    volatile LONG stop;
} IconRaceCtx;

static DWORD WINAPI icon_race_thread(LPVOID arg)
{
    IconRaceCtx *c = (IconRaceCtx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *p = (k & 1) ? (void *)c->good_frame : (void *)(uintptr_t)0x10;
        InterlockedExchangePointer((PVOID *)&c->desc->frames, p);
        if ((++k & 15u) == 0) SwitchToThread();
    }
    return 0;
}

static void test_win32u_toctou(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryA(win32u.dll) failed (%lu)", GetLastError());
    if (!w32) return;

    pNtUserGetClipboardData fn_getclip = (pNtUserGetClipboardData)(void *)GetProcAddress(w32, "NtUserGetClipboardData");
    pNtUserSetCursorIconData fn_seticon = (pNtUserSetCursorIconData)(void *)GetProcAddress(w32, "NtUserSetCursorIconData");
    pNtUserThunkedMenuItemInfo fn_mii = (pNtUserThunkedMenuItemInfo)(void *)GetProcAddress(w32, "NtUserThunkedMenuItemInfo");
    CHECK(fn_getclip != NULL, "NtUserGetClipboardData missing");
    CHECK(fn_seticon != NULL, "NtUserSetCursorIconData missing");
    CHECK(fn_mii != NULL, "NtUserThunkedMenuItemInfo missing");

    if (fn_getclip) {
        const char msg[] = "H24_CLIP_TOCTOU_CHECK";
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(msg));
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, msg, sizeof(msg)); GlobalUnlock(hg); }
                SetClipboardData(CF_TEXT, hg);
            }
            char out[64];
            memset(out, 0, sizeof(out));
            W32_GET_CLIPBOARD_PARAMS params;
            memset(&params, 0, sizeof(params));
            params.data = out;
            params.size = sizeof(out);
            HANDLE ch = fn_getclip(CF_TEXT, &params);
            CHECK(ch != NULL, "NtUserGetClipboardData returned NULL");
            CHECK(params.data_size >= sizeof(msg), "NtUserGetClipboardData data_size=%u", (unsigned)params.data_size);
            CHECK(memcmp(out, msg, sizeof(msg)) == 0, "NtUserGetClipboardData payload mismatch");

            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY failed");
            ClipRaceCtx rc = { &params, out, ro, 0 };
            HANDLE th = CreateThread(NULL, 0, clip_race_thread, &rc, 0, NULL);
            CHECK(th != NULL, "clip_race_thread CreateThread failed");
            if (th) {
                for (int i = 0; i < 64; i++) {
                    HANDLE r = fn_getclip(CF_TEXT, &params);
                    CHECK(r != NULL, "NtUserGetClipboardData failed under race iter %d", i);
                }
                InterlockedExchange(&rc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            if (ro) VirtualFree(ro, 0, MEM_RELEASE);
            CloseClipboard();
        } else {
            CHECK(0, "OpenClipboard failed (%lu)", GetLastError());
        }
    }

    if (fn_seticon) {
        HCURSOR hcur = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        CHECK(hcur != NULL, "LoadCursorW failed");
        if (hcur) {
            W32_CURSORICON_FRAME frame;
            memset(&frame, 0, sizeof(frame));
            frame.width = 32;
            frame.height = 32;
            W32_CURSORICON_DESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.num_steps = 1;
            desc.num_frames = 1;
            desc.frames = &frame;
            BOOL ok = fn_seticon(hcur, NULL, NULL, &desc);
            CHECK(ok, "NtUserSetCursorIconData baseline failed (%lu)", GetLastError());

            IconRaceCtx ic = { &desc, &frame, 0 };
            HANDLE th = CreateThread(NULL, 0, icon_race_thread, &ic, 0, NULL);
            CHECK(th != NULL, "icon_race_thread CreateThread failed");
            if (th) {
                for (int i = 0; i < 64; i++) {
                    (void)fn_seticon(hcur, NULL, NULL, &desc);
                }
                InterlockedExchange(&ic.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
    }

    if (fn_mii) {
        HMENU hm = CreatePopupMenu();
        CHECK(hm != NULL, "CreatePopupMenu failed");
        if (hm) {
            AppendMenuW(hm, MF_STRING, 101, L"One");
            AppendMenuW(hm, MF_STRING, 102, L"Two");
            AppendMenuW(hm, MF_STRING, 103, L"Three");
            MENUITEMINFOW mii;
            memset(&mii, 0, sizeof(mii));
            mii.cbSize = sizeof(mii);
            mii.cch = 103;   /* idLast */
            mii.fMask = 102; /* idCheck */
            UINT ok = fn_mii(hm, 101, MF_BYCOMMAND, 2, &mii, NULL);
            CHECK(ok == 1, "NtUserThunkedMenuItemInfo(case 2 CheckMenuRadioItem) failed");
            UINT st = GetMenuState(hm, 102, MF_BYCOMMAND);
            CHECK((st & MF_CHECKED) != 0, "CheckMenuRadioItem via win32u did not check item 102 (state=%#x)", st);
            UINT bad = fn_mii(hm, 101, MF_BYCOMMAND, 2, (MENUITEMINFOW *)(uintptr_t)0x10, NULL);
            CHECK(bad == 0, "NtUserThunkedMenuItemInfo(case 2) should fail on invalid info pointer");
            DestroyMenu(hm);
        }
    }
    FreeLibrary(w32);
}

/* ============================================================================
 * 2. imm.cpp ImmGetConversionStatus SEH ref-leak + TerminateThread at_end unwind
 * ============================================================================ */
typedef struct {
    HANDLE ready;
} ImmTermCtx;

static BOOL CALLBACK imm_enum_block_cb(HIMC himc, LPARAM lp)
{
    (void)himc;
    ImmTermCtx *c = (ImmTermCtx *)lp;
    SetEvent(c->ready);
    Sleep(5000);
    return TRUE;
}

static DWORD WINAPI imm_term_worker(LPVOID arg)
{
    ImmTermCtx *c = (ImmTermCtx *)arg;
    HIMC h = ImmCreateContext();
    ImmEnumInputContext(0, imm_enum_block_cb, (LPARAM)c);
    if (h) ImmDestroyContext(h);
    return 0;
}

static void test_imm_seh_and_terminate(void)
{
    /* 2a. ImmGetConversionStatus SEH fault on *conv and *sent must not leak IMC refcount. */
    for (int i = 0; i < 8; i++) {
        HIMC himc = ImmCreateContext();
        CHECK(himc != NULL, "ImmCreateContext failed iter %d", i);
        if (!himc) break;
        CHECK(ImmSetConversionStatus(himc, 1, 2), "ImmSetConversionStatus failed iter %d", i);

        DWORD conv = 0, sent = 0;
        int caught_conv = 0, caught_sent = 0;
        if (setjmp(g_av_jb) == 0) {
            InterlockedExchange(&g_expect_av, 1);
            ImmGetConversionStatus(himc, (DWORD *)(uintptr_t)0x10, &sent);
            InterlockedExchange(&g_expect_av, 0);
        } else {
            caught_conv = (g_last_exc == EXCEPTION_ACCESS_VIOLATION);
        }
        CHECK(caught_conv, "ImmGetConversionStatus invalid conv did not raise AV (exc=%#lx)", g_last_exc);

        if (setjmp(g_av_jb) == 0) {
            InterlockedExchange(&g_expect_av, 1);
            ImmGetConversionStatus(himc, &conv, (DWORD *)(uintptr_t)0x10);
            InterlockedExchange(&g_expect_av, 0);
        } else {
            caught_sent = (g_last_exc == EXCEPTION_ACCESS_VIOLATION);
        }
        CHECK(caught_sent, "ImmGetConversionStatus invalid sent did not raise AV (exc=%#lx)", g_last_exc);

        CHECK(ImmGetConversionStatus(himc, &conv, &sent), "ImmGetConversionStatus valid call failed");
        CHECK(conv == 1 && sent == 2, "ImmGetConversionStatus values mismatch (%lu, %lu)", conv, sent);
        CHECK(ImmDestroyContext(himc), "ImmDestroyContext failed iter %d", i);
        CHECK(!ImmGetConversionStatus(himc, &conv, &sent), "Destroyed IMC still accepted after SEH fault");
    }

    /* 2b. TerminateThread while ImmEnumInputContext holds drop_imc_snap_unwind (at_end=true). */
    for (int i = 0; i < 3; i++) {
        ImmTermCtx tc;
        tc.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(tc.ready != NULL, "CreateEventW failed");
        HANDLE th = CreateThread(NULL, 0, imm_term_worker, &tc, 0, NULL);
        CHECK(th != NULL, "imm_term_worker CreateThread failed");
        if (th && tc.ready) {
            DWORD wr = WaitForSingleObject(tc.ready, 3000);
            CHECK(wr == WAIT_OBJECT_0, "imm_term_worker did not enter ImmEnumInputContext cb");
            CHECK(TerminateThread(th, 0), "TerminateThread(imm_term_worker) failed");
            DWORD wr2 = WaitForSingleObject(th, 3000);
            CHECK(wr2 == WAIT_OBJECT_0, "imm_term_worker hung on TerminateThread");
        }
        if (th) CloseHandle(th);
        if (tc.ready) CloseHandle(tc.ready);
        /* Trigger drain_deferred_imm() on main thread and verify heap + imm_lock stay healthy. */
        HIMC h2 = ImmCreateContext();
        CHECK(h2 != NULL, "ImmCreateContext after TerminateThread failed iter %d", i);
        if (h2) CHECK(ImmDestroyContext(h2), "ImmDestroyContext after TerminateThread failed iter %d", i);
    }
}

/* ============================================================================
 * 3. user32_misc.cpp uncapped WindowStation/Desktop objects & handles (>64, >128)
 * ============================================================================ */
static int g_enum_desk_w_hits = 0;
static int g_enum_desk_a_hits = 0;
static int g_enum_ws_w_hits = 0;
static int g_enum_ws_a_hits = 0;

static BOOL CALLBACK enum_desk_w_cb(LPWSTR name, LPARAM lp)
{
    (void)lp;
    if (wcsncmp(name, L"h24_desk_", 9) == 0) g_enum_desk_w_hits++;
    return TRUE;
}
static BOOL CALLBACK enum_desk_a_cb(LPSTR name, LPARAM lp)
{
    (void)lp;
    if (strncmp(name, "h24_desk_", 9) == 0) g_enum_desk_a_hits++;
    return TRUE;
}
static BOOL CALLBACK enum_ws_w_cb(LPWSTR name, LPARAM lp)
{
    (void)lp;
    if (wcsncmp(name, L"h24_ws_", 7) == 0) g_enum_ws_w_hits++;
    return TRUE;
}
static BOOL CALLBACK enum_ws_a_cb(LPSTR name, LPARAM lp)
{
    (void)lp;
    if (strncmp(name, "h24_ws_", 7) == 0) g_enum_ws_a_hits++;
    return TRUE;
}

static void test_user_objects_uncapped(void)
{
    enum { N_DESKS = 136, N_WINSTAS = 4 };
    HDESK desks[N_DESKS];
    HWINSTA winstas[N_WINSTAS];
    memset(desks, 0, sizeof(desks));
    memset(winstas, 0, sizeof(winstas));

    DWORD desk_acc = DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_ENUMERATE |
                     DESKTOP_CREATEWINDOW | READ_CONTROL | WRITE_DAC;
    for (int i = 0; i < N_DESKS; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"h24_desk_%d", i);
        desks[i] = CreateDesktopW(name, NULL, NULL, 0, desk_acc, NULL);
        CHECK(desks[i] != NULL, "CreateDesktopW(%d) failed (%lu)", i, GetLastError());
    }

    /* Verify names, handle info, DuplicateHandle, GetSecurityInfo on legacy and extended handles. */
    const int probes[] = { 0, 61, 62, 63, 64, 65, 127, 128, 135 };
    for (size_t k = 0; k < sizeof(probes) / sizeof(probes[0]); k++) {
        int idx = probes[k];
        if (!desks[idx]) continue;
        WCHAR got[128], exp[64];
        DWORD need = 0;
        memset(got, 0, sizeof(got));
        swprintf(exp, 64, L"h24_desk_%d", idx);
        CHECK(GetUserObjectInformationW(desks[idx], UOI_NAME, got, sizeof(got), &need),
              "GetUserObjectInformationW(%d, %p) failed (%lu)", idx, (void *)desks[idx], GetLastError());
        CHECK(wcscmp(got, exp) == 0, "Desktop %d name mismatch", idx);

        DWORD flags = 0;
        CHECK(SetHandleInformation(desks[idx], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
              "SetHandleInformation(%d, %p) failed (%lu)", idx, (void *)desks[idx], GetLastError());
        CHECK(GetHandleInformation(desks[idx], &flags) && (flags & HANDLE_FLAG_INHERIT),
              "GetHandleInformation(%d) mismatch (%#lx)", idx, flags);
        CHECK(SetHandleInformation(desks[idx], HANDLE_FLAG_INHERIT, 0),
              "SetHandleInformation clear(%d) failed", idx);

        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), desks[idx], GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
              "DuplicateHandle(%d, %p) failed (%lu)", idx, (void *)desks[idx], GetLastError());
        if (dup) {
            memset(got, 0, sizeof(got));
            CHECK(GetUserObjectInformationW(dup, UOI_NAME, got, sizeof(got), &need) && wcscmp(got, exp) == 0,
                  "Dup desktop %d UOI_NAME failed", idx);
            PSID owner = NULL;
            PSECURITY_DESCRIPTOR sd = NULL;
            DWORD se = GetSecurityInfo(dup, SE_WINDOW_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd);
            CHECK(se == ERROR_SUCCESS && sd != NULL, "GetSecurityInfo(dup %d, %p) failed (%lu)", idx, (void *)dup, se);
            if (sd) LocalFree(sd);
            CHECK(CloseHandle(dup), "CloseHandle(dup %d, %p) failed (%lu)", idx, (void *)dup, GetLastError());
            CHECK(!CloseHandle(dup), "Double CloseHandle(dup %d) unexpectedly succeeded", idx);
            if (idx >= 64) {
                PSECURITY_DESCRIPTOR sd2 = NULL;
                DWORD se2 = GetSecurityInfo(dup, SE_WINDOW_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd2);
                CHECK(se2 != ERROR_SUCCESS, "GetSecurityInfo on closed extended handle %p unexpectedly succeeded", (void *)dup);
                if (sd2) LocalFree(sd2);
            }
        }
    }

    /* Test DuplicateHandle with DUPLICATE_CLOSE_SOURCE on an extended handle (slot >= 64). */
    if (desks[N_DESKS - 1]) {
        HANDLE moved = NULL;
        HDESK old_h = desks[N_DESKS - 1];
        CHECK(DuplicateHandle(GetCurrentProcess(), old_h, GetCurrentProcess(), &moved, 0, FALSE,
                              DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE),
              "DuplicateHandle(DUPLICATE_CLOSE_SOURCE, %p) failed (%lu)", (void *)old_h, GetLastError());
        if (moved) {
            CHECK(!CloseDesktop(old_h), "Old handle still valid after DUPLICATE_CLOSE_SOURCE");
            desks[N_DESKS - 1] = (HDESK)moved;
        }
    }

    g_enum_desk_w_hits = 0;
    g_enum_desk_a_hits = 0;
    CHECK(EnumDesktopsW(GetProcessWindowStation(), enum_desk_w_cb, 0), "EnumDesktopsW failed");
    CHECK(EnumDesktopsA(GetProcessWindowStation(), enum_desk_a_cb, 0), "EnumDesktopsA failed");
    CHECK(g_enum_desk_w_hits == N_DESKS, "EnumDesktopsW saw %d, expected %d", g_enum_desk_w_hits, N_DESKS);
    CHECK(g_enum_desk_a_hits == N_DESKS, "EnumDesktopsA saw %d, expected %d", g_enum_desk_a_hits, N_DESKS);

    for (int i = 0; i < N_WINSTAS; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"h24_ws_%d", i);
        winstas[i] = CreateWindowStationW(name, 0, WINSTA_ALL_ACCESS, NULL);
        CHECK(winstas[i] != NULL, "CreateWindowStationW(%d) failed (%lu)", i, GetLastError());
    }
    g_enum_ws_w_hits = 0;
    g_enum_ws_a_hits = 0;
    CHECK(EnumWindowStationsW(enum_ws_w_cb, 0), "EnumWindowStationsW failed");
    CHECK(EnumWindowStationsA(enum_ws_a_cb, 0), "EnumWindowStationsA failed");
    CHECK(g_enum_ws_w_hits == N_WINSTAS, "EnumWindowStationsW saw %d, expected %d", g_enum_ws_w_hits, N_WINSTAS);
    CHECK(g_enum_ws_a_hits == N_WINSTAS, "EnumWindowStationsA saw %d, expected %d", g_enum_ws_a_hits, N_WINSTAS);

    for (int i = 0; i < N_DESKS; i++) {
        if (!desks[i]) continue;
        BOOL ok = (i < 75) ? CloseDesktop(desks[i]) : CloseHandle(desks[i]);
        CHECK(ok, "Close desktop %d (%p) failed (%lu)", i, (void *)desks[i], GetLastError());
    }
    for (int i = 0; i < N_WINSTAS; i++) {
        if (!winstas[i]) continue;
        CHECK(CloseWindowStation(winstas[i]), "CloseWindowStation(%d) failed (%lu)", i, GetLastError());
    }
}

/* ============================================================================
 * 4. menu.cpp SEH unwind & TerminateThread at_end=true tests
 * ============================================================================ */
typedef struct {
    HMENU menu_to_destroy;
    HANDLE ready_ev;
    int mode; /* 1 = SEH fault in WM_MEASUREITEM, 2 = block for TerminateThread in WM_MEASUREITEM, 3 = block in WM_ENTERMENULOOP */
} MenuTestState;

static LRESULT CALLBACK menu_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    MenuTestState *st = (MenuTestState *)(LONG_PTR)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (st && msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lp;
        mis->itemWidth = 60;
        mis->itemHeight = 20;
        if (st->mode == 1) {
            if (st->menu_to_destroy) { DestroyMenu(st->menu_to_destroy); st->menu_to_destroy = NULL; }
            *(volatile int *)(uintptr_t)0x10 = 1; /* trigger SEH unwind through menu_ref_unwind + menu_hold_release */
        } else if (st->mode == 2) {
            if (st->menu_to_destroy) { DestroyMenu(st->menu_to_destroy); st->menu_to_destroy = NULL; }
            SetEvent(st->ready_ev);
            Sleep(5000);
        }
        return TRUE;
    }
    if (st && msg == WM_ENTERMENULOOP) {
        if (st->mode == 3) {
            SetEvent(st->ready_ev);
            Sleep(5000);
        } else if (st->mode == 4) {
            *(volatile int *)(uintptr_t)0x10 = 1; /* SEH unwind out of TrackPopupMenu through menu_tracker_end_undo + menu_hold_release */
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI menu_term_worker(LPVOID arg)
{
    MenuTestState *st = (MenuTestState *)arg;
    HWND hwnd = CreateWindowExW(0, L"H24MenuTestCls", L"MenuTerm", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!hwnd) { SetEvent(st->ready_ev); return 1; }
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)st);
    if (st->mode == 2) {
        HMENU hm = CreateMenu();
        AppendMenuW(hm, MF_OWNERDRAW, 201, L"OD");
        st->mode = 0;
        SetMenu(hwnd, hm);
        st->menu_to_destroy = hm;
        st->mode = 2;
        RECT rc;
        GetMenuItemRect(hwnd, hm, 0, &rc);
    } else if (st->mode == 3) {
        HMENU hm = CreatePopupMenu();
        AppendMenuW(hm, MF_OWNERDRAW, 201, L"OD");
        st->menu_to_destroy = hm;
        TrackPopupMenu(hm, TPM_LEFTALIGN | TPM_RETURNCMD, 10, 10, 0, hwnd, NULL);
    }
    if (st->menu_to_destroy) DestroyMenu(st->menu_to_destroy);
    DestroyWindow(hwnd);
    return 0;
}

static void test_menu_unwind_and_terminate(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = menu_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H24MenuTestCls";
    RegisterClassW(&wc);

    /* 4a. SEH unwind out of GetMenuItemRect and TrackPopupMenu while menu_hold / menu_ref_unwind / menu_tracker_end_undo are armed. */
    HWND hwnd = CreateWindowExW(0, L"H24MenuTestCls", L"MenuSEH", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        MenuTestState st = { NULL, NULL, 0 };
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)&st);
        for (int i = 0; i < 2; i++) {
            HMENU hm = CreateMenu();
            AppendMenuW(hm, MF_OWNERDRAW, 301, L"OD");
            st.mode = 0;
            SetMenu(hwnd, hm);
            st.menu_to_destroy = hm;
            st.mode = 1;
            int caught = 0;
            if (setjmp(g_av_jb) == 0) {
                RECT rc;
                InterlockedExchange(&g_expect_av, 1);
                GetMenuItemRect(hwnd, hm, 0, &rc);
                InterlockedExchange(&g_expect_av, 0);
            } else {
                caught = (g_last_exc == EXCEPTION_ACCESS_VIOLATION);
            }
            st.mode = 0;
            CHECK(caught, "Menu SEH unwind (GetMenuItemRect) did not catch AV iter %d", i);
        }
        for (int i = 0; i < 2; i++) {
            HMENU hm = CreatePopupMenu();
            AppendMenuW(hm, MF_STRING, 302, L"Item");
            st.mode = 4;
            int caught = 0;
            if (setjmp(g_av_jb) == 0) {
                InterlockedExchange(&g_expect_av, 1);
                TrackPopupMenu(hm, TPM_LEFTALIGN | TPM_RETURNCMD, 10, 10, 0, hwnd, NULL);
                InterlockedExchange(&g_expect_av, 0);
            } else {
                caught = (g_last_exc == EXCEPTION_ACCESS_VIOLATION);
            }
            st.mode = 0;
            CHECK(caught, "Menu SEH unwind (TrackPopupMenu) did not catch AV iter %d", i);
            CHECK(DestroyMenu(hm), "DestroyMenu after TrackPopupMenu SEH unwind failed iter %d", i);
        }
        DestroyWindow(hwnd);
    }

    /* 4b. TerminateThread inside GetMenuItemRect (menu_ref_unwind + menu_hold_release) & TrackPopupMenu (menu_tracker_end_undo). */
    for (int mode = 2; mode <= 3; mode++) {
        for (int i = 0; i < 2; i++) {
            MenuTestState st = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), mode };
            HANDLE th = CreateThread(NULL, 0, menu_term_worker, &st, 0, NULL);
            CHECK(th != NULL, "menu_term_worker CreateThread failed (mode=%d)", mode);
            if (th && st.ready_ev) {
                DWORD wr = WaitForSingleObject(st.ready_ev, 3000);
                CHECK(wr == WAIT_OBJECT_0, "menu_term_worker did not reach callback (mode=%d, iter=%d)", mode, i);
                CHECK(TerminateThread(th, 0), "TerminateThread(menu_term_worker) failed (mode=%d)", mode);
                DWORD wr2 = WaitForSingleObject(th, 3000);
                CHECK(wr2 == WAIT_OBJECT_0, "menu_term_worker hung on TerminateThread (mode=%d, iter=%d)", mode, i);
            }
            if (th) CloseHandle(th);
            if (st.ready_ev) CloseHandle(st.ready_ev);
            /* Trigger menu_reap_retired() and verify menu subsystem & GUI_INMENUMODE are clean. */
            HMENU probe = CreatePopupMenu();
            CHECK(probe != NULL, "CreatePopupMenu after TerminateThread failed (mode=%d, iter=%d)", mode, i);
            if (probe) {
                AppendMenuW(probe, MF_STRING, 1, L"ok");
                CHECK(DestroyMenu(probe), "DestroyMenu after TerminateThread failed");
            }
        }
    }

    GUITHREADINFO gti;
    memset(&gti, 0, sizeof(gti));
    gti.cbSize = sizeof(gti);
    if (GetGUIThreadInfo(0, &gti)) {
        CHECK((gti.flags & GUI_INMENUMODE) == 0, "GUI_INMENUMODE stuck after TerminateThread (flags=%#lx)", gti.flags);
    }
}

int main(void)
{
    void *vh = AddVectoredExceptionHandler(1, av_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    test_win32u_toctou();
    test_imm_seh_and_terminate();
    test_user_objects_uncapped();
    test_menu_unwind_and_terminate();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        fprintf(stderr, "TEST_H24_UI_P1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_UI_P1_1440 OK\n");
    return 0;
}
