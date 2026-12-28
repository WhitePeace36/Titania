/* The cursor APIs and the optional Wayland hints (src/wlhints.cpp, src/wayland.cpp):
 *  - GetCursorPos/SetCursorPos/SetPhysicalCursorPos/ClipCursor as Windows has them: the new place is
 *    read back at once, clamped to the virtual screen and the clip rectangle, ClipCursor pulls the
 *    cursor in, a real move posts one WM_MOUSEMOVE to the window under it and no raw input.
 *  - "wayland" (TITANIA_TEST_HOOKS=1, KWin): the pointer follows through wp_pointer_warp_v1. Pointer
 *    input comes through the compositor (KWin's fake input, TitaniaWlTestFakePointer): after a warp
 *    the compositor's pointer is where SetCursorPos put it, its echo and older motion do not move the
 *    cursor back, a mouse-look loop (move, recentre) loses and invents no motion, and the locked
 *    pointer (hidden cursor) reappears where the application left the cursor. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <limits.h>
#include <wchar.h>
#include <GL/gl.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef BOOL (WINAPI *fake_t)(int, int, int);
typedef int (WINAPI *warps_t)(int *, int *);
typedef int (WINAPI *hints_t)(HWND, int);
static fake_t fake;
static warps_t warps;
static hints_t hints;

static HWND win;
static int moves, inputs;
static POINT last_move;
static HWND last_move_hwnd;
static LONG raw_dx, raw_dy;
static HWND child_activated; static int child_activates;
static BOOL keep_cursor;
static HWND last_size_hwnd; static int last_size_w, last_size_h, size_msgs;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETCURSOR && keep_cursor) return TRUE;
    if (m == WM_SIZE) { last_size_hwnd = h; last_size_w = LOWORD(lp); last_size_h = HIWORD(lp); size_msgs++; }
    if (m == WM_CHILDACTIVATE) { child_activated = h; child_activates++; }
    if (m == WM_MOUSEMOVE) { moves++; last_move.x = (short)LOWORD(lp); last_move.y = (short)HIWORD(lp); last_move_hwnd = h; }
    if (m == WM_INPUT) {
        RAWINPUT ri; UINT n = sizeof ri;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &n, sizeof(RAWINPUTHEADER)) != (UINT)-1 && ri.header.dwType == RIM_TYPEMOUSE) {
            inputs++; raw_dx += ri.data.mouse.lLastX; raw_dy += ri.data.mouse.lLastY;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump_for(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    do { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(1); } while ((LONG)(end - GetTickCount()) > 0);
}
static BOOL pos_is(LONG x, LONG y) { POINT p; return GetCursorPos(&p) && p.x == x && p.y == y; }
/* pump until the cursor is at (x, y), at most ms */
static BOOL wait_pos(LONG x, LONG y, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (pos_is(x, y)) return TRUE;
        if ((LONG)(end - GetTickCount()) <= 0) return FALSE;
        Sleep(1);
    }
}
/* pump until no warp waits for its sync */
static BOOL wait_warps_done(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        int p = -1; warps(NULL, &p);
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (p == 0) return TRUE;
        if ((LONG)(end - GetTickCount()) <= 0) return FALSE;
        Sleep(1);
    }
}
static void reset_counts(void) { pump_for(50); moves = inputs = 0; raw_dx = raw_dy = 0; last_move.x = last_move.y = -1; last_move_hwnd = NULL; }

static void test_cursor_api(void)
{
    POINT p;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    /* GetCursorPos: no buffer is ERROR_NOACCESS (it crashed) */
    SetLastError(0xdeadbeef);
    CHECK(!GetCursorPos(NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!GetPhysicalCursorPos(NULL) && GetLastError() == ERROR_NOACCESS);
    /* the new place is read back at once */
    CHECK(SetCursorPos(50, 50) && GetCursorPos(&p) && p.x == 50 && p.y == 50);
    CHECK(SetPhysicalCursorPos(60, 40) && GetPhysicalCursorPos(&p) && p.x == 60 && p.y == 40);
    CHECK(GetCursorPos(&p) && p.x == 60 && p.y == 40);
    /* off the screen: clamped to the virtual screen, never a failure (the cursor went anywhere) */
    CHECK(SetCursorPos(-100000, -100000) && GetCursorPos(&p) && p.x == vx && p.y == vy);
    CHECK(SetCursorPos(0x7FFFFFFF, 0x7FFFFFFF) && GetCursorPos(&p) && p.x == vx + vw - 1 && p.y == vy + vh - 1);
    CHECK(SetCursorPos(sw / 2, sh / 2) && pos_is(sw / 2, sh / 2));
    /* ClipCursor pulls a cursor outside the rectangle in at once and holds it there (Wine's
     * test_SetCursorPos sequence; the cursor stayed outside) */
    RECT clip = { 50, 50, 51, 51 }, got;
    CHECK(SetCursorPos(49, 51));
    CHECK(ClipCursor(&clip) && pos_is(50, 50));
    CHECK(GetClipCursor(&got) && EqualRect(&got, &clip));
    CHECK(SetCursorPos(49, 49) && pos_is(50, 50));
    CHECK(SetCursorPos(52, 52) && pos_is(50, 50));
    CHECK(SetCursorPos(51, 49) && pos_is(50, 50));
    RECT big = { 100, 100, 300, 200 };
    CHECK(ClipCursor(&big) && pos_is(100, 100));
    CHECK(SetCursorPos(1000, 1000) && pos_is(299, 199));
    CHECK(SetCursorPos(150, 150) && pos_is(150, 150));
    /* Inverted rects succeed on Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-OSS-32) and preserve existing clip */
    RECT inv = { 300, 100, 100, 200 }, inv2 = { 100, 200, 300, 100 };
    CHECK(ClipCursor(&inv) && ClipCursor(&inv2) && GetClipCursor(&got) && EqualRect(&got, &big));
    /* extreme clip rects must not overflow 32-bit signed arithmetic or drop clamping */
    RECT ext1 = { INT_MIN, INT_MIN, INT_MAX, INT_MAX }, ext2 = { 0, 0, INT_MAX, INT_MAX }, ext0 = { INT_MIN, INT_MIN, INT_MIN, INT_MIN };
    CHECK(ClipCursor(&ext1) && SetCursorPos(100, 100) && pos_is(100, 100));
    CHECK(ClipCursor(&ext2) && SetCursorPos(50, 50) && pos_is(50, 50));
    CHECK(ClipCursor(&ext0));
    CHECK(ClipCursor(NULL));
    CHECK(SetCursorPos(1000, 700) && pos_is(1000, 700));   /* free again */
}

/* SetWindowLongPtr(GWLP_HWNDPARENT): a new owner that is the window or owned by it is refused (0,
 * ERROR_INVALID_PARAMETER, the owner stays: Windows, Wine's server); on a child window it is SetParent */
static void test_owner_api(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND a = CreateWindowExW(0, L"WlHints", L"oa", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, hi, NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"ob", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, a, NULL, hi, NULL);
    HWND c = CreateWindowExW(0, L"WlHints", L"oc", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, b, NULL, hi, NULL);
    CHECK(GetWindow(b, GW_OWNER) == a && GetWindow(c, GW_OWNER) == b);
    SetLastError(0xdeadbeef);
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, (LONG_PTR)a) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && GetWindow(a, GW_OWNER) == NULL);
    SetLastError(0xdeadbeef);
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, (LONG_PTR)b) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && GetWindow(a, GW_OWNER) == NULL);
    SetLastError(0xdeadbeef);
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, (LONG_PTR)c) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && GetWindow(a, GW_OWNER) == NULL);
    SetLastError(0xdeadbeef);
    CHECK(SetWindowLongPtrA(b, GWLP_HWNDPARENT, (LONG_PTR)c) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && GetWindow(b, GW_OWNER) == a);
    CHECK(SetWindowLongPtrW(c, GWLP_HWNDPARENT, (LONG_PTR)a) == (LONG_PTR)b && GetWindow(c, GW_OWNER) == a);   /* allowed: the old owner */
    CHECK(SetWindowLongPtrW(c, GWLP_HWNDPARENT, (LONG_PTR)b) == (LONG_PTR)a && GetWindow(c, GW_OWNER) == b);
    CHECK(SetWindowLongPtrW(b, GWLP_HWNDPARENT, 0) == (LONG_PTR)a && GetWindow(b, GW_OWNER) == NULL);
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, (LONG_PTR)b) == 0 && GetWindow(a, GW_OWNER) == b);   /* no longer a cycle */
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, 0) == (LONG_PTR)b && GetWindow(a, GW_OWNER) == NULL);
    /* a child window: the index is SetParent (the old parent back, no owner) */
    HWND ch = CreateWindowExW(0, L"WlHints", L"", WS_CHILD, 0, 0, 10, 10, a, NULL, hi, NULL);
    CHECK(SetWindowLongPtrW(ch, GWLP_HWNDPARENT, (LONG_PTR)c) == (LONG_PTR)a);
    CHECK(GetParent(ch) == c && GetWindow(ch, GW_OWNER) == NULL);
    DestroyWindow(c);
    CHECK(!IsWindow(ch));                                    /* it went with its new parent */
    DestroyWindow(b); DestroyWindow(a);
}

/* the window the pointer is on is destroyed and SetCursorPos comes before any other window reports the
 * pointer: the move goes to the live window under the cursor (it went to the dead one). Headless: the
 * pointer's entering is the test hook's, nothing else can report one */
static void test_dead_pointer_window(void)
{
    RECT r; GetWindowRect(win, &r);
    HWND cover = CreateWindowExW(0, L"WlHints", L"cover", WS_POPUP | WS_VISIBLE, r.left, r.top, r.right - r.left, r.bottom - r.top, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(50);
    CHECK(hints(cover, 0x30) == 0);
    SetCursorPos(r.left + 5, r.top + 5);
    reset_counts();
    DestroyWindow(cover);
    CHECK(SetCursorPos(r.left + 20, r.top + 15));
    pump_for(100);
    CHECK(moves == 1 && last_move_hwnd == win && last_move.x == 20 && last_move.y == 15);
}

/* WM_MOUSEMOVE: one per real move, to the window under the cursor; none for the same place; no raw
 * input (SetCursorPos never did post one) */
static void test_mousemove(void)
{
    RECT r; GetWindowRect(win, &r);
    LONG cx = r.left + 40, cy = r.top + 30;
    RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, win };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    SetCursorPos(r.left + 10, r.top + 10);
    reset_counts();
    CHECK(SetCursorPos(cx, cy));
    pump_for(100);
    CHECK(moves == 1 && last_move.x == 40 && last_move.y == 30);
    CHECK(inputs == 0);
    reset_counts();
    CHECK(SetCursorPos(cx, cy));   /* not moved: nothing */
    pump_for(100);
    CHECK(moves == 0 && inputs == 0);
    /* ClipCursor moving the cursor is a move too */
    RECT clip = { cx + 5, cy + 5, cx + 20, cy + 20 };
    reset_counts();
    CHECK(ClipCursor(&clip) && pos_is(cx + 5, cy + 5));
    pump_for(100);
    CHECK(moves == 1 && last_move.x == 45 && last_move.y == 35);
    reset_counts();
    CHECK(ClipCursor(&clip));       /* already inside: nothing */
    pump_for(100);
    CHECK(moves == 0);
    ClipCursor(NULL);
    /* outside every window of ours: nothing posted to us */
    if (r.right + 50 < GetSystemMetrics(SM_CXSCREEN)) {
        reset_counts();
        CHECK(SetCursorPos(r.right + 50, r.top + 5));
        pump_for(100);
        CHECK(moves == 0);
    }
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
}

static double now_us(void) { LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return (double)c.QuadPart * 1e6 / (double)f.QuadPart; }

/* the real pointer follows SetCursorPos (KWin, fake input; win covers the whole screen) */
static void test_warp(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    LONG cx = sw / 2, cy = sh / 2;
    int h0 = 0, w0, w1, h1;
    if (!fake(0, 100, 100)) { printf("SKIP pointer warp: the compositor has no fake input (KWin)\n"); return; }
    CHECK(wait_pos(100, 100, 3000));            /* the compositor's pointer is over our window */
    RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, win };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    reset_counts();
    w0 = warps(&h0, NULL);
    CHECK(SetCursorPos(cx, cy) && pos_is(cx, cy));   /* GetCursorPos has it at once */
    w1 = warps(NULL, NULL);
    CHECK(w1 == w0 + 1);                          /* one wp_pointer_warp_v1.warp_pointer */
    CHECK(wait_warps_done(2000));
    pump_for(200);
    /* the compositor's answer to the warp is no move of its own: one WM_MOUSEMOVE (SetCursorPos's),
     * no raw input, the cursor stays */
    CHECK(moves == 1 && last_move.x == cx && last_move.y == cy);
    CHECK(inputs == 0);
    CHECK(pos_is(cx, cy));
    /* the compositor's pointer really is there: a relative move continues from the new place */
    reset_counts();
    CHECK(fake(1, 10, 5));
    CHECK(wait_pos(cx + 10, cy + 5, 2000));
    pump_for(50);
    CHECK(inputs >= 1 && raw_dx == 10 && raw_dy == 5);
    /* mouse-look: move, read the delta, recentre; nothing lost, nothing invented */
    CHECK(SetCursorPos(cx, cy) && wait_warps_done(2000));
    reset_counts();
    LONG total = 0; int got = 0;
    for (int i = 0; i < 40; i++) {
        CHECK(fake(1, 4, -2));
        if (wait_pos(cx + 4, cy - 2, 1000)) got++;
        POINT p; GetCursorPos(&p);
        total += p.x - cx;
        SetCursorPos(cx, cy);
        wait_warps_done(1000);
    }
    pump_for(200);
    CHECK(got == 40 && total == 160);
    CHECK(raw_dx == 160 && raw_dy == -80);        /* raw input: the user's motion only */
    CHECK(pos_is(cx, cy));                        /* no late echo moves the cursor away */
    /* cost per call: a warp (moved) and nothing to do (same place) */
    double t = now_us();
    for (int i = 0; i < 2000; i++) SetCursorPos(cx + (i & 1), cy);
    double warp_us = (now_us() - t) / 2000;
    CHECK(wait_warps_done(3000));                 /* the 2000 warps' syncs and echoes are through */
    pump_for(100);
    CHECK(pos_is(cx + 1, cy));                    /* the last one's place: no older echo moved it back */
    t = now_us();
    for (int i = 0; i < 100000; i++) SetCursorPos(cx, cy);
    double same_ns = (now_us() - t) * 1000 / 100000;
    printf("SetCursorPos with a warp: %.2f us/call; at the same place: %.1f ns/call\n", warp_us, same_ns);
    CHECK(wait_warps_done(3000));
    pump_for(100);
    CHECK(pos_is(cx, cy));
    /* a warp outside our surface is not sent (the compositor would refuse it) */
    w0 = warps(NULL, NULL);
    CHECK(SetCursorPos(cx, cy));
    CHECK(warps(NULL, NULL) == w0);               /* same place: nothing */
    /* hidden cursor: SetCursorPos locks the pointer (mouse-look); moves while locked are the locked
     * pointer's position hint, and the pointer reappears there when the cursor shows again */
    ShowCursor(FALSE);
    CHECK(SetCursorPos(cx - 100, cy - 50) && pos_is(cx - 100, cy - 50));   /* warp, then lock */
    pump_for(100);
    warps(&h0, NULL);
    w0 = warps(NULL, NULL);
    CHECK(SetCursorPos(cx + 100, cy + 50) && pos_is(cx + 100, cy + 50));
    CHECK(warps(&h1, NULL) == w0 && h1 == h0 + 1);  /* a hint, no warp */
    pump_for(100);
    ShowCursor(TRUE);                             /* unlocked: warped to the hint */
    CHECK(warps(NULL, NULL) == w0 + 1);
    CHECK(wait_warps_done(2000));
    pump_for(100);
    CHECK(fake(1, 1, 1));
    CHECK(wait_pos(cx + 101, cy + 51, 2000));
    /* the user moves while locked (the virtual cursor follows): the pointer comes back where the
     * cursor is now, not where it was locked or last set (it jumped back on the first motion) */
    ShowCursor(FALSE);
    CHECK(SetCursorPos(cx, cy) && pos_is(cx, cy));   /* warp, then lock */
    CHECK(wait_warps_done(2000));
    pump_for(100);
    CHECK(fake(1, 60, 40));
    CHECK(wait_pos(cx + 60, cy + 40, 2000));         /* the virtual cursor */
    ShowCursor(TRUE);
    CHECK(wait_warps_done(2000));
    pump_for(100);
    CHECK(pos_is(cx + 60, cy + 40));
    CHECK(fake(1, 1, 1));
    CHECK(wait_pos(cx + 61, cy + 41, 2000));
    /* the relative part of a motion the program already got as a position does not move the cursor once
     * more when it is dispatched after the program locked the pointer (bug, topic 108: hide the cursor and
     * SetCursorPos right after a motion, and the cursor was that motion off the place set). The event
     * thread holds each relative motion back 300 ms so the lock comes in between. */
    {
        BOOL (WINAPI *ptr)(HWND, int, int, UINT, BOOL, UINT) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPointer");
        CHECK(ptr && ptr(win, 300, 0, 4, FALSE, 0));
        CHECK(fake(1, 7, 3));
        CHECK(wait_pos(cx + 68, cy + 44, 2000));     /* the position came, its relative part is held */
        ShowCursor(FALSE);
        CHECK(SetCursorPos(cx, cy) && pos_is(cx, cy));   /* warp, then lock */
        pump_for(600);                                    /* the relative part is dispatched while locked */
        CHECK(pos_is(cx, cy));
        CHECK(ptr && ptr(win, 0, 0, 4, FALSE, 0));
        ShowCursor(TRUE);
        CHECK(wait_warps_done(2000));
        pump_for(100);
        CHECK(fake(1, 1, 1));                             /* the pointer is where the cursor is */
        CHECK(wait_pos(cx + 1, cy + 1, 2000));
    }
    /* the same with a clip-based mouse-look (hidden cursor + ClipCursor, no SetCursorPos while locked) */
    RECT all = { 0, 0, sw, sh };
    CHECK(SetCursorPos(400, 300) && wait_warps_done(2000));
    ShowCursor(FALSE);
    CHECK(ClipCursor(&all));
    pump_for(200);
    CHECK(fake(1, 150, 80));
    CHECK(wait_pos(550, 380, 2000));
    ClipCursor(NULL);                                /* clip ended: releases clip-initiated lock even while hidden */
    ShowCursor(TRUE);
    CHECK(wait_warps_done(2000));
    pump_for(100);
    CHECK(pos_is(550, 380));
    CHECK(fake(1, 1, 1));
    CHECK(wait_pos(551, 381, 2000));
    /* ClipCursor + SetCursor(NULL) -> SetCursor(arrow) with ZERO locked motion must NOT send an
     * unlock warp (GW2 map-drag 2 FPS amplifier fix) */
    {
        HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        CHECK(ClipCursor(&all));
        pump_for(100);
        w0 = warps(NULL, NULL);
        SetCursor(NULL);
        pump_for(50);
        SetCursor(arrow);
        pump_for(50);
        CHECK(warps(NULL, NULL) == w0);
        ClipCursor(NULL);
        pump_for(50);
    }
    /* cost per call while locked (mouse-look recentring: a hint, no warp) */
    ShowCursor(FALSE);
    CHECK(SetCursorPos(cx - 5, cy) && wait_warps_done(2000));
    pump_for(100);
    t = now_us();
    for (int i = 0; i < 2000; i++) SetCursorPos(cx + (i & 1), cy);
    printf("SetCursorPos while locked: %.2f us/call\n", (now_us() - t) / 2000);
    pump_for(50);
    ShowCursor(TRUE);
    CHECK(wait_warps_done(2000));
    pump_for(100);
    /* ClipCursor pulling the cursor in moves the real pointer too */
    RECT clip = { 200, 200, 300, 300 };
    CHECK(SetCursorPos(100, 100) && wait_warps_done(2000));
    CHECK(ClipCursor(&clip) && pos_is(200, 200));
    CHECK(wait_warps_done(2000));
    CHECK(fake(1, 3, 3));
    CHECK(wait_pos(203, 203, 2000));
    ClipCursor(NULL);
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
}

/* content-type-v1: a window with a swapchain (here an OpenGL window surface) is "game" (3), or what
 * TITANIA_CONTENT_TYPE says (none 0, photo 1, video 2); GDI windows carry nothing */
static void test_content_type(void)
{
    char env[32] = "";
    GetEnvironmentVariableA("TITANIA_CONTENT_TYPE", env, sizeof env);
    int want = !strcmp(env, "none") ? 0 : !strcmp(env, "photo") ? 1 : !strcmp(env, "video") ? 2 : 3;
    CHECK(hints(win, 0) == 0);                          /* GDI only */
    CHECK(hints(NULL, 0) == -1 && hints((HWND)0x7654, 0) == -1);
    HWND gl = CreateWindowExW(0, L"WlHints", L"gl", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 320, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND child = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, gl, NULL, NULL, NULL);
    CHECK(hints(child, 0) == -1);                       /* no toplevel of its own */
    pump_for(300);
    CHECK(hints(gl, 0) == 0);                           /* nothing before the swapchain */
    HDC dc = GetDC(gl);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(dc, pf, &pfd));
    HGLRC rc = wglCreateContext(dc);
    if (!rc || !wglMakeCurrent(dc, rc)) { printf("SKIP content type: no OpenGL (err %lu)\n", GetLastError()); ReleaseDC(gl, dc); DestroyWindow(gl); return; }
    glClearColor(0, 0.5f, 1, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);
    pump_for(200);
    CHECK(hints(gl, 0) == want);
    CHECK(hints(win, 0) == 0);                          /* the other window stays without */
    glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);      /* a second frame: still one object, same type */
    CHECK(hints(gl, 0) == want);
    ShowWindow(gl, SW_HIDE); pump_for(100); ShowWindow(gl, SW_SHOW); pump_for(200);
    CHECK(hints(gl, 0) == want);                        /* kept across hide/show (the surface stays) */
    /* replace_surface hide/show: toplevel ctype moves to the fresh surface while vk_ctype stays valid on vk_surface */
    {
        int (WINAPI *pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *) =
            (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPace");
        LONGLONG dummy = 0;
        CHECK(pace || !test_hooks_on());
        if (pace && pace(gl, 3, &dummy, 1, NULL, NULL) == 0) {
            ShowWindow(gl, SW_HIDE); pump_for(100); ShowWindow(gl, SW_SHOW); pump_for(200);
            CHECK(hints(gl, 0) == want);
            glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);
            pump_for(100);
        }
    }
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); ReleaseDC(gl, dc);
    DestroyWindow(gl);
    CHECK(hints(gl, 0) == -1);
    /* child GL window also propagates content type to its toplevel and child subsurface */
    HWND pgl = CreateWindowExW(0, L"WlHints", L"glchildct", WS_POPUP | WS_VISIBLE, 50, 50, 200, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND cgl = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 0, 0, 200, 160, pgl, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(200);
    CHECK(hints(pgl, 0) == 0);
    HDC cdc = GetDC(cgl);
    int cpf = ChoosePixelFormat(cdc, &pfd);
    if (cpf > 0 && SetPixelFormat(cdc, cpf, &pfd)) {
        HGLRC crc = wglCreateContext(cdc);
        if (crc && wglMakeCurrent(cdc, crc)) {
            glClearColor(0, 0.5f, 1, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            pump_for(150);
            CHECK(hints(pgl, 0) == want);
            wglMakeCurrent(NULL, NULL); wglDeleteContext(crc);
        } else if (crc) wglDeleteContext(crc);
    }
    ReleaseDC(cgl, cdc);
    DestroyWindow(pgl);
    pump_for(100);
}

/* a window with a content subsurface (an OpenGL window surface; Vulkan alike): the warp and the place
 * after an unlock (the lock is on the content surface). nowarp (TITANIA_TEST_NO_POINTER_WARP=1, as on
 * compositors without pointer-warp): only the locked pointer's hint can put the pointer back, it must
 * reach the content surface before the lock goes */
static void test_cursor_constraints(HWND h, BOOL content);
static void test_cursor_focus_and_resize(void);
static void test_gl_pointer(BOOL nowarp)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND g = CreateWindowExW(0, L"WlHints", L"glwin", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HDC dc = GetDC(g);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    SetPixelFormat(dc, pf, &pfd);
    HGLRC rc = wglCreateContext(dc);
    if (!rc || !wglMakeCurrent(dc, rc)) { printf("SKIP content-surface pointer: no OpenGL (err %lu)\n", GetLastError()); ReleaseDC(g, dc); DestroyWindow(g); return; }
    glClearColor(0, 0.5f, 1, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);
    pump_for(300);
    SetForegroundWindow(g);
    CHECK(fake(0, 100, 100));
    CHECK(wait_pos(100, 100, 3000));
    if (!nowarp) {   /* a plain warp onto the window */
        CHECK(SetCursorPos(300, 200) && wait_warps_done(2000));
        pump_for(100);
        CHECK(fake(1, 5, 5));
        CHECK(wait_pos(305, 205, 2000));
        CHECK(SetCursorPos(300, 200) && wait_warps_done(2000));
        pump_for(100);
    } else {
        CHECK(fake(0, 300, 200));
        CHECK(wait_pos(300, 200, 2000));
    }
    /* hidden cursor + ClipCursor: locked on the content surface; the user moves; shown again */
    RECT all = { 0, 0, sw, sh };
    ShowCursor(FALSE);
    CHECK(ClipCursor(&all));
    pump_for(200);
    CHECK(fake(1, 150, 80));
    CHECK(wait_pos(450, 280, 2000));
    glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);   /* frames go on while locked */
    ClipCursor(NULL);
    ShowCursor(TRUE);
    if (!nowarp) CHECK(wait_warps_done(2000));
    pump_for(200);
    CHECK(pos_is(450, 280));
    CHECK(fake(1, 1, 1));
    CHECK(wait_pos(451, 281, 2000));
    test_cursor_constraints(g, TRUE);
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); ReleaseDC(g, dc);
    DestroyWindow(g);
    pump_for(100);
    /* BDO Run 8 sibling: map_pointer + app_to_surface with non-zero content_y (menu bar + GL vk_surface) */
    if (!nowarp) {
        HMENU mb = CreateMenu();
        AppendMenuW(mb, MF_STRING, 1, L"File");
        HWND mw = CreateWindowExW(0, L"WlHints", L"glmenu", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, mb, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        SetForegroundWindow(mw);
        HDC mdc = GetDC(mw);
        int mpf = ChoosePixelFormat(mdc, &pfd);
        SetPixelFormat(mdc, mpf, &pfd);
        HGLRC mrc = wglCreateContext(mdc);
        if (mrc && wglMakeCurrent(mdc, mrc)) {
            glClearColor(0.1f, 0.3f, 0.6f, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(mdc);
            pump_for(200);
            POINT co = { 0, 0 }; ClientToScreen(mw, &co);
            RECT wr; GetWindowRect(mw, &wr);
            int menu_h = (int)(co.y - wr.top);
            CHECK(menu_h > 0);
            if (menu_h > 0) {
                /* Over the menu bar (ww->surface, y < menu_h): must NOT subtract vk_y into negative coords */
                CHECK(fake(0, wr.left + 80, wr.top + menu_h / 2));
                CHECK(wait_pos(wr.left + 80, wr.top + menu_h / 2, 2000));
                /* Over the GL client area (ww->vk_surface, y >= menu_h): must ADD vk_y so screen & client coords match */
                reset_counts();
                CHECK(fake(0, wr.left + 100, wr.top + menu_h + 40));
                CHECK(wait_pos(wr.left + 100, wr.top + menu_h + 40, 2000));
                pump_for(50);
                CHECK(last_move_hwnd == mw && last_move.x == 100 && last_move.y == 40);
                /* SetCursorPos warp inside the client area lands at exact pixel and relative motion continues from there */
                CHECK(SetCursorPos(wr.left + 150, wr.top + menu_h + 60) && wait_warps_done(2000));
                pump_for(100);
                CHECK(fake(1, 5, 5));
                CHECK(wait_pos(wr.left + 155, wr.top + menu_h + 65, 2000));
            }
            wglMakeCurrent(NULL, NULL); wglDeleteContext(mrc);
        } else if (mrc) wglDeleteContext(mrc);
        ReleaseDC(mw, mdc);
        DestroyWindow(mw);
        pump_for(100);

        /* BDO Run 8 P1: child GL window with WS_BORDER has empty input region on its subsurface, so pointer
         * events pass through to parent ww->surface and hit-test cleanly at exact child client coords (even after move). */
        HWND cp = CreateWindowExW(0, L"WlHints", L"glchildptr", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND cc = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 20, 30, 120, 80, cp, NULL, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        SetForegroundWindow(cp);
        HDC cdc = GetDC(cc);
        int cpf = ChoosePixelFormat(cdc, &pfd);
        SetPixelFormat(cdc, cpf, &pfd);
        HGLRC crc = wglCreateContext(cdc);
        if (crc && wglMakeCurrent(cdc, crc)) {
            glClearColor(0.0f, 0.5f, 1.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            pump_for(200);
            RECT pr; GetWindowRect(cp, &pr);
            reset_counts();
            CHECK(fake(0, pr.left + 21, pr.top + 31));   /* child (20,30) + 1px WS_BORDER -> client (0,0) */
            CHECK(wait_pos(pr.left + 21, pr.top + 31, 2000));
            pump_for(50);
            CHECK(last_move_hwnd == cc && last_move.x == 0 && last_move.y == 0);
            /* Move child to (50, 60) -> client origin (51, 61) */
            CHECK(MoveWindow(cc, 50, 60, 120, 80, TRUE));
            glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            pump_for(150);
            reset_counts();
            CHECK(fake(0, pr.left + 51, pr.top + 61));
            CHECK(wait_pos(pr.left + 51, pr.top + 61, 2000));
            pump_for(50);
            CHECK(last_move_hwnd == cc && last_move.x == 0 && last_move.y == 0);
            wglMakeCurrent(NULL, NULL); wglDeleteContext(crc);
        } else if (crc) wglDeleteContext(crc);
        ReleaseDC(cc, cdc);
        DestroyWindow(cp);
        pump_for(100);
    }
    if (!nowarp) test_cursor_focus_and_resize();
}

/* the constraints made for h's surfaces (TitaniaWlTestPace value 13): 1 confinement, 4 pointer lock, 8 on the content
 * subsurface, 16 the confinement has a region; pumps up to ms for (v & mask) == want, returns v */
static LONGLONG constraints_until(HWND h, LONGLONG mask, LONGLONG want, DWORD ms)
{
    static int (WINAPI *pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
    if (!pace) pace = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPace");
    LONGLONG v[17] = { 0 };
    DWORD end = GetTickCount() + ms;
    for (;;) {
        CHECK(pace && pace(h, 0, v, 17, NULL, NULL) == 17);
        if ((v[13] & mask) == want || (LONG)(end - GetTickCount()) <= 0) return v[13];
        pump_for(10);
    }
}
/* ClipCursor, a hidden cursor (SetCursor(NULL), a fully transparent custom cursor) and a one-pixel clip (SDL's relative
 * mouse mode) in every order on h (active, the pointer over it): one constraint at most, locked or confined, never both
 * (already_constrained ends the connection); ClipCursor(NULL) while hidden ends the confinement (bug: kept, the pointer
 * stuck on the border); content: h has a content subsurface, which gets them (bug: the confinement went on the
 * toplevel's surface, which a Vulkan window never has the pointer over) */
static void test_cursor_constraints(HWND h, BOOL content)
{
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    BYTE and_bits[32 * 4], xor_bits[32 * 4];
    memset(and_bits, 0xff, sizeof and_bits); memset(xor_bits, 0, sizeof xor_bits);   /* AND 1, XOR 0: transparent */
    HCURSOR blank = CreateCursor(GetModuleHandleW(NULL), 0, 0, 32, 32, and_bits, xor_bits);
    CHECK(blank != NULL);
    /* a 32-bpp cursor with every pixel transparent */
    BITMAPINFO bi; memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void *px = NULL;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0), mask = CreateBitmap(32, 32, 1, 1, and_bits);
    CHECK(color && px && mask);
    if (px) memset(px, 0, 32 * 32 * 4);
    ICONINFO ii = { FALSE, 0, 0, mask, color };
    HCURSOR blank32 = CreateIconIndirect(&ii);
    CHECK(blank32 != NULL);
    DeleteObject(color); DeleteObject(mask);
    LONGLONG on = content ? 8 : 0;
    RECT wr; GetWindowRect(h, &wr);
    RECT inner = { wr.left + 20, wr.top + 20, wr.right - 20, wr.bottom - 20 };
    RECT inner2 = { wr.left + 40, wr.top + 40, wr.right - 40, wr.bottom - 40 };
    RECT all = { -100000, -100000, 100000, 100000 };
    RECT huge = { 0, 0, INT_MAX, INT_MAX }, huge2 = { INT_MIN, INT_MIN, INT_MAX, INT_MAX };
    SetCursor(arrow);
    CHECK(fake(0, 200, 200));
    pump_for(100);
    CHECK(ClipCursor(&inner));
    CHECK((constraints_until(h, 31, 1 | 16 | on, 3000) & 31) == (1 | 16 | on));   /* confined to the rectangle, nothing else */
    /* changing region on the same surface (including vk_surface without committing it) keeps confinement active */
    CHECK(ClipCursor(&inner2));
    CHECK((constraints_until(h, 31, 1 | 16 | on, 3000) & 31) == (1 | 16 | on));
    CHECK(ClipCursor(&all));
    CHECK((constraints_until(h, 31, 1 | on, 3000) & 31) == (1 | on));             /* the whole surface: no region */
    /* extreme INT_MAX / INT_MIN clip rects must stay confined to the whole surface, never overflow to empty */
    CHECK(ClipCursor(&huge));
    CHECK((constraints_until(h, 31, 1 | on, 3000) & 31) == (1 | on));
    CHECK(ClipCursor(&huge2));
    CHECK((constraints_until(h, 31, 1 | on, 3000) & 31) == (1 | on));
    /* hidden + clip: mouse-look, the lock replaces the confinement */
    SetCursor(NULL);
    CHECK((constraints_until(h, 13, 4 | on, 3000) & 13) == (4 | on));
    CHECK(ClipCursor(NULL));                         /* clip ended: releases clip-initiated lock even while hidden */
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    SetCursor(arrow);
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);   /* shown, no clip: free */
    /* a transparent custom cursor hides the cursor as SetCursor(NULL) does */
    CHECK(ClipCursor(&inner));
    CHECK((constraints_until(h, 5, 1, 3000) & 5) == 1);
    SetCursor(blank);
    CHECK((constraints_until(h, 5, 4, 3000) & 5) == 4);
    CHECK(ClipCursor(NULL));
    SetCursor(arrow);
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    CHECK(ClipCursor(&inner));
    CHECK((constraints_until(h, 5, 1, 3000) & 5) == 1);
    SetCursor(blank32);
    CHECK((constraints_until(h, 5, 4, 3000) & 5) == 4);
    CHECK(ClipCursor(NULL));
    SetCursor(arrow);
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    /* hidden first, then the clip; ClipCursor(NULL) with the cursor hidden, then shown */
    SetCursor(NULL);
    CHECK(ClipCursor(&inner));
    CHECK((constraints_until(h, 5, 4, 3000) & 5) == 4);
    CHECK(ClipCursor(NULL));
    SetCursor(arrow);
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    /* a one-pixel clip with a visible cursor: the cursor cannot move, the pointer is locked; ended with the clip */
    POINT p; GetCursorPos(&p);
    RECT one = { p.x, p.y, p.x + 1, p.y + 1 };
    CHECK(ClipCursor(&one));
    CHECK((constraints_until(h, 5, 4, 3000) & 5) == 4);
    CHECK(ClipCursor(NULL));
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    /* Deadlock Run 3 regression: SetCursor(NULL) -> ClipCursor(1x1) (locks pointer) -> ClipCursor(NULL)
     * while cursor is STILL NULL must destroy zwp_locked_pointer_v1 and resume absolute pointer motion */
    keep_cursor = TRUE;
    SetCursor(NULL);
    CHECK(ClipCursor(&one));
    CHECK((constraints_until(h, 13, 4 | on, 3000) & 13) == (4 | on));
    CHECK(ClipCursor(NULL));
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    CHECK(wait_warps_done(2000));
    pump_for(50);
    CHECK(fake(0, wr.left + 123, wr.top + 87));
    CHECK(wait_pos(wr.left + 123, wr.top + 87, 2000));
    /* warp-initiated lock (SetCursorPos while hidden, no clip) locks and ClipCursor(NULL) releases it */
    CHECK(SetCursorPos(wr.left + 140, wr.top + 95));
    CHECK((constraints_until(h, 13, 4 | on, 3000) & 13) == (4 | on));
    CHECK(ClipCursor(NULL));
    CHECK((constraints_until(h, 5, 0, 3000) & 5) == 0);
    CHECK(wait_warps_done(2000));
    keep_cursor = FALSE;
    SetCursor(arrow);
    CHECK(DestroyCursor(blank) && DestroyCursor(blank32));
    printf("cursor constraints checked (content subsurface: %d)\n", content);
    pump_for(50);
}

/* Focus loss while locked (M1: no spurious confinement on unfocused window), focus-gain posted update (N4a),
 * floating resize refreshing confinement region (L3), and constraint migration when a content subsurface attaches (N4b) */
static void test_cursor_focus_and_resize(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND m = CreateWindowExW(0, L"WlHints", L"cfocus", WS_POPUP | WS_VISIBLE, 40, 40, 240, 180, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    /* move the fake pointer off m so pointer_focus is NULL when kb_leave fires */
    CHECK(fake(0, sw - 10, sh - 10));
    pump_for(100);
    CHECK(hints(m, 12) >= 0);   /* kb_enter: keyboard_focus = m, active_hwnd = m */
    pump_for(100);
    /* M1: 1x1 clip locks the pointer; losing focus must drop the lock AND reset ClipCursor (Win11 26100 parity),
     * without creating a spurious confinement or stale re-lock across Alt-Tab */
    RECT one = { 100, 100, 101, 101 }, got = { 0 };
    CHECK(ClipCursor(&one));
    CHECK((constraints_until(m, 5, 4, 3000) & 5) == 4);
    CHECK(hints(m, 11) >= 0);   /* kb_leave: f becomes NULL */
    pump_for(100);
    CHECK((constraints_until(m, 5, 0, 3000) & 5) == 0);   /* neither locked nor confined! */
    CHECK(GetClipCursor(&got) && (got.right - got.left) >= sw && (got.bottom - got.top) >= sh);
    CHECK(hints(m, 12) >= 0);   /* kb_enter: stays unlocked until app re-calls ClipCursor */
    pump_for(100);
    CHECK((constraints_until(m, 5, 0, 500) & 5) == 0);
    CHECK(ClipCursor(&one));    /* explicit re-clip cleanly re-engages lock */
    CHECK((constraints_until(m, 5, 4, 3000) & 5) == 4);
    CHECK(ClipCursor(NULL));
    CHECK((constraints_until(m, 5, 0, 3000) & 5) == 0);
    /* N4a: ClipCursor while inactive takes effect on focus gain via the posted update_pointer_mode call */
    RECT mr; GetWindowRect(m, &mr);
    RECT sub = { mr.left + 10, mr.top + 10, mr.left + 120, mr.top + 100 };
    CHECK(hints(m, 11) >= 0);
    pump_for(100);
    CHECK(ClipCursor(&sub));
    CHECK((constraints_until(m, 5, 0, 500) & 5) == 0);
    CHECK(hints(m, 12) >= 0);
    pump_for(150);
    CHECK((constraints_until(m, 17, 1 | 16, 3000) & 17) == (1 | 16));
    /* L3: a clip wider than the floating surface gets a region once SetWindowPos grows the window past it */
    RECT wide = { mr.left, mr.top, mr.left + 300, mr.top + 220 };
    CHECK(ClipCursor(&wide));
    CHECK((constraints_until(m, 17, 1, 3000) & 17) == 1);
    CHECK(SetWindowPos(m, NULL, 0, 0, 420, 320, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    pump_for(150);
    CHECK((constraints_until(m, 17, 1 | 16, 3000) & 17) == (1 | 16));
    /* N4b + H1/H2: attaching a GL content surface migrates the existing confinement to vk_surface;
     * resizing the confined GL window and changing its clip rect must not disconnect */
    HDC dc = GetDC(m);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    SetPixelFormat(dc, pf, &pfd);
    HGLRC rc = wglCreateContext(dc);
    if (rc && wglMakeCurrent(dc, rc)) {
        CHECK((constraints_until(m, 25, 1 | 8 | 16, 3000) & 25) == (1 | 8 | 16));   /* migrated to vk_surface */
        glClearColor(0.2f, 0.6f, 0.3f, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);
        CHECK(SetWindowPos(m, NULL, 0, 0, 520, 380, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
        pump_for(150);
        RECT sub2 = { mr.left + 20, mr.top + 20, mr.left + 200, mr.top + 160 };
        CHECK(ClipCursor(&sub2));
        CHECK((constraints_until(m, 25, 1 | 8 | 16, 3000) & 25) == (1 | 8 | 16));
        glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc);
        wglMakeCurrent(NULL, NULL); wglDeleteContext(rc);
    }
    ReleaseDC(m, dc);
    CHECK(ClipCursor(NULL));
    DestroyWindow(m);
    pump_for(100);
    /* Review 331 H1: warp-lock focus loss drops pointer lock & want_lock without warp (no unfocused
     * hover re-lock, no spurious unlock warp on refocus, clean SetCursorPos re-lock on refocus), and
     * DestroyWindow while warp-locked does not leak the lock onto the next activated window */
    {
        HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        HWND m1 = CreateWindowExW(0, L"WlHints", L"cfocus_h1", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        SetForegroundWindow(m1);
        CHECK(hints(m1, 12) >= 0);
        keep_cursor = TRUE;
        SetCursor(NULL);
        CHECK(fake(0, 100, 100));
        CHECK(wait_pos(100, 100, 2000));
        CHECK(SetCursorPos(120, 110));
        CHECK((constraints_until(m1, 5, 4, 3000) & 5) == 4);
        CHECK(wait_warps_done(2000));
        int w0 = warps(NULL, NULL);
        CHECK(hints(m1, 11) >= 0);   /* kb_leave while pointer stays over m1 */
        CHECK((constraints_until(m1, 5, 0, 3000) & 5) == 0);
        CHECK(warps(NULL, NULL) == w0);   /* focus loss never warps */
        /* hovering over unfocused m1 must not re-lock */
        CHECK(fake(0, 150, 140));
        CHECK(wait_pos(150, 140, 2000));
        CHECK((constraints_until(m1, 5, 0, 200) & 5) == 0);
        /* refocus: stays unlocked with no spurious unlock warp */
        CHECK(hints(m1, 12) >= 0);
        pump_for(150);
        CHECK((constraints_until(m1, 5, 0, 500) & 5) == 0);
        CHECK(warps(NULL, NULL) == w0);
        /* SetCursorPos right after refocus cleanly re-acquires warp lock */
        CHECK(SetCursorPos(130, 120));
        CHECK((constraints_until(m1, 5, 4, 3000) & 5) == 4);
        /* DestroyWindow while warp-locked must tear down lock/want_lock cleanly (no leak into m2) */
        DestroyWindow(m1);
        pump_for(100);
        HWND m2 = CreateWindowExW(0, L"WlHints", L"cfocus_h1_next", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        SetForegroundWindow(m2);
        CHECK(hints(m2, 12) >= 0);
        CHECK(fake(0, 200, 200));
        CHECK(wait_pos(200, 200, 2000));
        CHECK((constraints_until(m2, 5, 0, 500) & 5) == 0);   /* not stuck locked from destroyed m1 */
        DestroyWindow(m2);
        keep_cursor = FALSE;
        SetCursor(arrow);
        pump_for(100);
    }
    printf("cursor focus/resize/migration checked\n");
}

/* pump until hints(h, what) == v, at most ms */
static BOOL wait_hint(HWND h, int what, int v, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (hints(h, what) == v) return TRUE;
        if ((LONG)(end - GetTickCount()) <= 0) return FALSE;
        Sleep(1);
    }
}
/* keyboard-shortcuts-inhibit: off by default (Alt+Tab and the compositor's shortcuts keep working in a
 * fullscreen game, as on Windows), for every value but "1". TITANIA_INHIBIT_SHORTCUTS=1: a fullscreen
 * window with the keyboard inhibits the compositor's shortcuts (KWin activates the inhibitor); losing
 * the keyboard, leaving fullscreen or hiding ends it. win covers the screen. */
static void test_inhibit(void)
{
    char env[8] = "";
    GetEnvironmentVariableA("TITANIA_INHIBIT_SHORTCUTS", env, sizeof env);
    BOOL on = !strcmp(env, "1");
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    CHECK(hints(NULL, 1) == -1);
    SetForegroundWindow(win);
    if (!on) {   /* fullscreen + focused, windowed + focused, fullscreen again: never an inhibitor */
        pump_for(500);
        CHECK(hints(win, 1) == 0);
        HWND b = CreateWindowExW(0, L"WlHints", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        CHECK(hints(b, 1) == 0 && hints(win, 1) == 0);
        DestroyWindow(b);
        SetForegroundWindow(win);
        pump_for(300);
        CHECK(hints(win, 1) == 0);
        return;
    }
    CHECK(wait_hint(win, 1, 2, 3000));                  /* fullscreen + focused: active */
    /* another (windowed) window takes the keyboard: released, the other gets none; back: inhibited again */
    HWND b = CreateWindowExW(0, L"WlHints", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(wait_hint(win, 1, 0, 3000));
    pump_for(200); CHECK(hints(b, 1) == 0);
    DestroyWindow(b);
    CHECK(wait_hint(win, 1, 2, 3000));
    /* hidden: released; shown again (and focused): inhibited */
    ShowWindow(win, SW_HIDE);
    CHECK(hints(win, 1) == 0);
    ShowWindow(win, SW_SHOW); SetForegroundWindow(win);
    CHECK(wait_hint(win, 1, 2, 3000));
    /* leaving fullscreen (no longer covering the screen): released; fullscreen again: inhibited */
    SetWindowPos(win, NULL, 0, 0, sw / 2, sh / 2, SWP_NOZORDER);
    CHECK(wait_hint(win, 1, 0, 3000));
    SetWindowPos(win, NULL, 0, 0, sw, sh, SWP_NOZORDER);
    CHECK(wait_hint(win, 1, 2, 3000));
    /* the user takes the shortcuts back (the compositor deactivates the inhibitor; KWin has no
     * shortcut for it, so the test hook delivers the event): that holds for the rest of this
     * fullscreen session, focus changes make no new inhibitor; leaving fullscreen ends the session */
    CHECK(hints(win, 0x10) == 3);
    b = CreateWindowExW(0, L"WlHints", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    DestroyWindow(b);
    SetForegroundWindow(win);
    pump_for(500);
    CHECK(hints(win, 1) == 3);                          /* focused again: still the user's choice */
    SetWindowPos(win, NULL, 0, 0, sw / 2, sh / 2, SWP_NOZORDER);
    CHECK(wait_hint(win, 1, 0, 3000));
    SetWindowPos(win, NULL, 0, 0, sw, sh, SWP_NOZORDER);
    CHECK(wait_hint(win, 1, 2, 3000));                  /* a new fullscreen session */
    /* a deactivation in the same read as the keyboard's leave (a compositor may send it on a focus
     * change, before the leave) is the focus change, not the user's choice: back with the keyboard */
    CHECK(hints(win, 0x11) != 3);
    b = CreateWindowExW(0, L"WlHints", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    DestroyWindow(b);
    SetForegroundWindow(win);
    CHECK(wait_hint(win, 1, 2, 3000));
}

/* a size x size icon of one ARGB colour (straight alpha) */
static HICON make_icon(int size, DWORD argb)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), size, -size, 1, 32, BI_RGB } };
    void *bits = NULL;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    for (int i = 0; i < size * size; i++) ((DWORD *)bits)[i] = argb;
    HBITMAP mask = CreateBitmap(size, size, 1, 1, NULL);
    ICONINFO ii = { TRUE, 0, 0, mask, color };
    HICON h = CreateIconIndirect(&ii);
    DeleteObject(color); DeleteObject(mask);
    return h;
}
#define GETICON(h, t) ((HICON)SendMessageW(h, WM_GETICON, t, 0))
#define SETICON(h, t, i) ((HICON)SendMessageW(h, WM_SETICON, t, (LPARAM)(i)))
/* WM_SETICON/WM_GETICON as DefWindowProc keeps them (they were not handled: always 0) */
static void test_icon_messages(void)
{
    HWND h = CreateWindowExW(0, L"WlHints", L"icons", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HICON big = make_icon(32, 0xFFFF0000), small = make_icon(16, 0xFF00FF00);
    CHECK(big && small);
    CHECK(!GETICON(h, ICON_BIG) && !GETICON(h, ICON_SMALL) && !GETICON(h, ICON_SMALL2));
    CHECK(SETICON(h, ICON_BIG, big) == NULL);
    CHECK(GETICON(h, ICON_BIG) == big && GETICON(h, ICON_SMALL) == NULL);
    HICON made = GETICON(h, ICON_SMALL2);                  /* a small icon made from the big one */
    ICONINFO ii; BITMAP bm;
    CHECK(made && made != big && GetIconInfo(made, &ii));
    if (made && GetIconInfo(made, &ii)) {
        CHECK(GetObjectW(ii.hbmColor ? ii.hbmColor : ii.hbmMask, sizeof bm, &bm) && bm.bmWidth == GetSystemMetrics(SM_CXSMICON));
        DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    }
    CHECK(SETICON(h, ICON_SMALL, small) == NULL);
    CHECK(GETICON(h, ICON_SMALL) == small && GETICON(h, ICON_SMALL2) == small);
    CHECK(SETICON(h, ICON_SMALL, NULL) == small);          /* gone: made again from the big one */
    CHECK(GETICON(h, ICON_SMALL) == NULL && GETICON(h, ICON_SMALL2) != NULL && GETICON(h, ICON_SMALL2) != small);
    /* ICON_SMALL2 and unknown types set nothing; unknown types get nothing */
    CHECK(SETICON(h, ICON_SMALL2, small) == NULL && GETICON(h, ICON_SMALL) == NULL);
    CHECK(SETICON(h, 5, small) == NULL && GETICON(h, ICON_BIG) == big);
    CHECK(GETICON(h, 7) == NULL);
    CHECK((HICON)SendMessageA(h, WM_GETICON, ICON_BIG, 0) == big);   /* A and W alike */
    CHECK(SETICON(h, ICON_BIG, NULL) == big);
    CHECK(GETICON(h, ICON_BIG) == NULL && GETICON(h, ICON_SMALL2) == NULL);
    CHECK(SendMessageW((HWND)0x7654, WM_SETICON, ICON_BIG, (LPARAM)big) == 0);
    /* the small icon made from the big one goes with the window (it was never destroyed) */
    CHECK(SETICON(h, ICON_BIG, big) == NULL);
    made = GETICON(h, ICON_SMALL2);
    CHECK(made && made != big && GetIconInfo(made, &ii));
    if (made && GetIconInfo(made, &ii)) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); }
    DestroyWindow(h);
    CHECK(!GetIconInfo(made, &ii));
    CHECK(GetIconInfo(big, &ii));                          /* the application's own icon stays its own */
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    DestroyIcon(big); DestroyIcon(small);
}
/* xdg-toplevel-icon: the window icon (else the class icons) on the toplevel, at its own sizes and the
 * compositor's; updated on WM_SETICON, a class icon change and every mapping */
static void test_icon_wayland(void)
{
    WNDCLASSEXW wc = { sizeof wc };
    wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"WlHintsIcon";
    wc.hIcon = make_icon(32, 0xFFFF0000); wc.hIconSm = make_icon(16, 0xFF00FF00);
    CHECK(RegisterClassExW(&wc));
    int sets = hints(NULL, 0x20);                            /* icon image sets alive */
    HWND h = CreateWindowExW(0, L"WlHintsIcon", L"icon", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 200, 120, NULL, NULL, wc.hInstance, NULL);
    pump_for(300);
    CHECK(hints(NULL, 0x20) == sets + 1);
    /* a menu (an xdg_popup of h's surface) carries no icon: none is made for it */
    HWND menu = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 50, 50, 60, 40, h, NULL, wc.hInstance, NULL);
    CHECK(menu != NULL);
    ShowWindow(menu, SW_SHOWNA);
    pump_for(200);
    CHECK(hints(NULL, 0x20) == sets + 1);
    DestroyWindow(menu);
    int n = hints(h, 2), req = hints(h, 3);
    printf("toplevel icon: %d images\n", n);
    CHECK(n >= 2 && req >= 1);
    CHECK((DWORD)hints(h, 0x120) == 0xFFFF0000 && (DWORD)hints(h, 0x110) == 0xFF00FF00);
    /* WM_SETICON: a half-transparent blue 48x48 (premultiplied on the wire); the small one is made from it */
    HICON blue = make_icon(48, 0x800000FF);
    SETICON(h, ICON_BIG, blue);
    CHECK(hints(h, 3) == req + 1);
    CHECK((DWORD)hints(h, 0x130) == 0x80000080);
    CHECK(((DWORD)hints(h, 0x110) & 0xFF0000FF) == 0x80000080);   /* the small one made from the big one */
    CHECK(hints(h, 0x120) == 0 || ((DWORD)hints(h, 0x120) & 0xFF000000) == 0x80000000);   /* red is gone */
    DestroyIcon(blue);                                       /* the toplevel keeps its pixels */
    /* hidden and shown again: the new toplevel carries it again */
    req = hints(h, 3);
    ShowWindow(h, SW_HIDE); pump_for(100); ShowWindow(h, SW_SHOW); pump_for(300);
    CHECK(hints(h, 3) > req && (DWORD)hints(h, 0x130) == 0x80000080);
    /* the window's icon goes: back to the class icons; a class icon change follows */
    SETICON(h, ICON_BIG, NULL);
    CHECK((DWORD)hints(h, 0x120) == 0xFFFF0000 && hints(h, 0x130) == 0);
    HICON yellow = make_icon(32, 0xFFFFFF00);
    SetClassLongPtrW(h, GCLP_HICON, (LONG_PTR)yellow);
    CHECK((DWORD)hints(h, 0x120) == 0xFFFFFF00);
    /* no icons at all: nothing is sent, the compositor's default icon stays */
    HWND plain = CreateWindowExW(0, L"WlHints", L"plain", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 200, 120, NULL, NULL, wc.hInstance, NULL);
    pump_for(300);
    CHECK(hints(plain, 2) == 0 && hints(plain, 3) == 0);
    HICON one = make_icon(24, 0xFF102030);
    SETICON(plain, ICON_SMALL, one);
    CHECK(hints(plain, 2) >= 1 && (DWORD)hints(plain, 0x118) == 0xFF102030);
    SETICON(plain, ICON_SMALL, NULL);                        /* back to the default icon: one more request */
    CHECK(hints(plain, 2) == 0 && hints(plain, 3) == 2);
    /* rev-590 M3: IDI_APPLICATION (including CopyImage small2 and unshared LoadImage) stays skipped */
    SETICON(plain, ICON_BIG, LoadIconW(NULL, MAKEINTRESOURCEW(32512)));
    CHECK(hints(plain, 2) == 0);
    SETICON(plain, ICON_BIG, NULL);
    HICON app16 = (HICON)LoadImageW(NULL, MAKEINTRESOURCEW(32512), IMAGE_ICON, 16, 16, 0);
    CHECK(app16 != NULL);
    SETICON(plain, ICON_SMALL, app16);
    CHECK(hints(plain, 2) == 0);
    SETICON(plain, ICON_SMALL, NULL);
    DestroyIcon(app16);
    DestroyWindow(plain); DestroyWindow(h);
    CHECK(hints(h, 2) == -1);
    CHECK(hints(NULL, 0x20) == sets);                        /* the images went with their windows */
    DestroyIcon(one);
    pump_for(100);
}

/* owned windows: the owner's toplevel is the xdg parent; dialogs and windows with a disabled owner get
 * an xdg_dialog_v1, modal while the owner is disabled (DialogBox, and MessageBox, which is built on it) */
static HWND dlg_owner;
static int dlg_seen = -1;
static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITDIALOG) { SetTimer(h, 1, 400, NULL); return TRUE; }
    if (m == WM_TIMER) { KillTimer(h, 1); dlg_seen = hints(h, 4); EndDialog(h, 7); return TRUE; }
    return FALSE;
}
static void test_dialog(void)
{
    HWND a = CreateWindowExW(0, L"WlHints", L"owner", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"owned", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 200, 120, a, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    CHECK(hints(a, 4) == 0);                     /* no owner */
    CHECK(hints(b, 4) == 1);                     /* parent only: not a dialog, owner enabled */
    EnableWindow(a, FALSE);
    CHECK(hints(b, 4) == 7);                     /* a disabled owner: a modal dialog */
    ShowWindow(b, SW_HIDE); pump_for(100); ShowWindow(b, SW_SHOW); pump_for(200);
    CHECK(hints(b, 4) == 7);                     /* every mapping carries it */
    EnableWindow(a, TRUE);
    CHECK(hints(b, 4) == 1);
    EnableWindow(a, TRUE);                       /* no change: nothing */
    CHECK(hints(b, 4) == 1);
    DestroyWindow(b);
    /* DialogBox: a #32770 dialog, its owner disabled while it runs */
    struct { DLGTEMPLATE t; WORD menu, cls, title; } tpl = { { WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE | DS_MODALFRAME, 0, 0, 10, 10, 120, 60 }, 0, 0, 0 };
    dlg_owner = a;
    CHECK(DialogBoxIndirectParamW(GetModuleHandleW(NULL), &tpl.t, a, dlg_proc, 0) == 7);
    CHECK(dlg_seen == 7);
    CHECK(IsWindowEnabled(a));
    /* a modeless dialog: a dialog, not modal */
    HWND md = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tpl.t, a, dlg_proc, 0);
    KillTimer(md, 1);
    pump_for(200);
    CHECK(hints(md, 4) == 3);
    DestroyWindow(md);
    DestroyWindow(a);
    pump_for(100);
}

/* "proto": the requests really sent, checked by tests/wlproto.py in the WAYLAND_DEBUG=1 log (each
 * window is found by its title): what a check line asks of the newest toplevel with that title */
static void expect(const char *fmt, ...)
{
    char b[256]; va_list ap;
    va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    fflush(stdout);
    fprintf(stderr, "WLPROTO CHECK %s\n", b);
    fflush(stderr);
}
/* a window hidden and shown again gets new role objects: they carry its title, app id and
 * maximized or fullscreen state again (a reshown game came back windowed, a maximized window floating) */
static void test_proto_reshow(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND m = CreateWindowExW(0, L"WlHints", L"maxwin", WS_OVERLAPPEDWINDOW, 60, 60, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(m, SW_SHOWMAXIMIZED);
    pump_for(400);
    CHECK(IsZoomed(m));
    expect("maxwin mapped=1 max=1 fs=0 app=wlhints.exe");
    ShowWindow(m, SW_HIDE);
    pump_for(200);
    expect("maxwin mapped=0 max=1");
    ShowWindow(m, SW_SHOW);
    pump_for(400);
    CHECK(IsZoomed(m));                          /* the compositor's configure keeps it maximized */
    expect("maxwin mapped=1 max=1 fs=0 app=wlhints.exe");
    ShowWindow(m, SW_RESTORE);
    pump_for(300);
    CHECK(!IsZoomed(m));
    expect("maxwin mapped=1 max=0");
    ShowWindow(m, SW_HIDE); pump_for(200); ShowWindow(m, SW_SHOW); pump_for(400);
    expect("maxwin mapped=1 max=0 app=wlhints.exe");
    DestroyWindow(m);
    HWND f = CreateWindowExW(0, L"WlHints", L"fswin", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(400);
    expect("fswin mapped=1 fs=1 app=wlhints.exe");
    ShowWindow(f, SW_HIDE); pump_for(200); ShowWindow(f, SW_SHOW); pump_for(400);
    expect("fswin mapped=1 fs=1 max=0 app=wlhints.exe");
    RECT r; GetWindowRect(f, &r);
    CHECK(r.left == 0 && r.top == 0 && r.right == sw && r.bottom == sh);
    DestroyWindow(f);
    /* Style 0 gets WS_CAPTION as on Windows, so a monitor-sized style-0 window is a decorated window, not
     * fullscreen; created hidden, made WS_POPUP with SetWindowLong and then shown (what games do), it is
     * borderless fullscreen (coordinator decision 17). SetWindowLong keeps WS_CLIPSIBLINGS (review F4). */
    HWND d0 = CreateWindowExW(0, L"WlHints", L"deco0", WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(400);
    CHECK((GetWindowLongW(d0, GWL_STYLE) & WS_CAPTION) == WS_CAPTION);
    expect("deco0 mapped=1 fs=0");
    DestroyWindow(d0);
    HWND g = CreateWindowExW(0, L"WlHints", L"fsstyle0", 0, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetWindowLongW(g, GWL_STYLE, WS_POPUP);
    CHECK(GetWindowLongW(g, GWL_STYLE) == (LONG)(WS_POPUP | WS_CLIPSIBLINGS));
    ShowWindow(g, SW_SHOW);
    pump_for(400);
    expect("fsstyle0 mapped=1 fs=1");
    RECT c; GetClientRect(g, &c);
    CHECK(c.right == sw && c.bottom == sh);
    DestroyWindow(g);
    /* SDL's borderless fullscreen: a visible monitor-sized window without WS_THICKFRAME (a fixed size) loses WS_CAPTION
     * by SetWindowLong alone, no SWP_FRAMECHANGED. Its client area covers the monitor now: fullscreen, and the fixed
     * size goes (bug: a floating toplevel pinned to its old size, the swapchain recreated at 30 FPS) */
    HWND s = CreateWindowExW(0, L"WlHints", L"sdlfs", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(400);
    expect("sdlfs mapped=1 fs=0 fixed=1");
    /* N4d: unrelated GWL_STYLE bits send no backend style/size-limit/decoration requests */
    LONG st0 = GetWindowLongW(s, GWL_STYLE);
    expect("sdlfs mapped=1 fs=0 fixed=1 style_mark=1");
    SetWindowLongW(s, GWL_STYLE, st0 ^ WS_MINIMIZEBOX);
    pump_for(200);
    expect("sdlfs mapped=1 fs=0 fixed=1 style_delta=0");
    SetWindowLongW(s, GWL_STYLE, WS_POPUP | WS_VISIBLE);
    pump_for(400);
    expect("sdlfs mapped=1 fs=1 fixed=0");
    GetClientRect(s, &c);
    CHECK(c.right == sw && c.bottom == sh);
    SetWindowLongW(s, GWL_STYLE, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE);   /* back: decorated, fixed */
    pump_for(400);
    expect("sdlfs mapped=1 fs=0 fixed=1");
    /* L4: maximizing a non-resizable window lifts its fixed size limits; restoring brings them back */
    ShowWindow(s, SW_SHOWMAXIMIZED);
    pump_for(400);
    expect("sdlfs mapped=1 max=1 fs=0 fixed=0");
    ShowWindow(s, SW_RESTORE);
    pump_for(400);
    expect("sdlfs mapped=1 max=0 fs=0 fixed=1");
    DestroyWindow(s);
    /* Deadlock SDL3 fullscreen sequence: ShowWindow -> immediate SetWindowLong(strip WS_CAPTION)
     * before initial xdg_configure -> SetWindowPos(0, 0, sw, sh, SWP_NOZORDER) WITHOUT SWP_FRAMECHANGED.
     * Must deliver WM_SIZE(sw, sh) immediately and enter unpinned fullscreen (no 29px height deficit). */
    {
        HWND d = CreateWindowExW(0, L"WlHints", L"deadlockfs", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(d != NULL);
        ShowWindow(d, SW_SHOW);
        last_size_hwnd = NULL; last_size_w = last_size_h = size_msgs = 0;
        SetWindowLongW(d, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        CHECK(SetWindowPos(d, NULL, 0, 0, sw, sh, SWP_NOZORDER));
        CHECK(last_size_hwnd == d && last_size_w == sw && last_size_h == sh && size_msgs > 0);
        GetClientRect(d, &c);
        CHECK(c.right == sw && c.bottom == sh);
        pump_for(400);
        expect("deadlockfs mapped=1 fs=1 fixed=0");
        GetClientRect(d, &c);
        CHECK(c.right == sw && c.bottom == sh);
        DestroyWindow(d);
    }
    /* H1: changing ClipCursor while a toplevel is hidden must never commit/map the hidden toplevel */
    HWND hid = CreateWindowExW(0, L"WlHints", L"cliphid", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(400);
    expect("cliphid mapped=1");
    RECT cr1 = { 50, 50, 150, 120 }, cr2 = { 60, 60, 140, 110 };
    CHECK(ClipCursor(&cr1));
    ShowWindow(hid, SW_HIDE);
    pump_for(200);
    CHECK(ClipCursor(&cr2));
    pump_for(200);
    expect("cliphid mapped=0");
    CHECK(ClipCursor(NULL));
    DestroyWindow(hid);
    /* H2: scaled content subsurface (smaller buffer attached while mode-emulated fullscreen has app_w != surf_w)
     * must leave wp_viewport source unset (never wp_viewport::out_of_buffer) */
    HWND vpg = CreateWindowExW(0, L"WlHints", L"vpgfs", WS_POPUP | WS_VISIBLE, 0, 0, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    HDC vdc = GetDC(vpg);
    PIXELFORMATDESCRIPTOR vpfd = { sizeof vpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int vpf = ChoosePixelFormat(vdc, &vpfd);
    SetPixelFormat(vdc, vpf, &vpfd);
    HGLRC vrc = wglCreateContext(vdc);
    if (vrc && wglMakeCurrent(vdc, vrc)) {
        glClearColor(0.1f, 0.2f, 0.8f, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(vdc);
        pump_for(150);
        /* mode-emulated fullscreen with app_w != surf_w while the 200x150 GL buffer is still attached */
        int mw = (sw == 640 && sh == 480) ? 800 : 640, mh = (sw == 640 && sh == 480) ? 600 : 480;
        DEVMODEW dm; memset(&dm, 0, sizeof dm);
        dm.dmSize = sizeof dm; dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT; dm.dmPelsWidth = (DWORD)mw; dm.dmPelsHeight = (DWORD)mh;
        if (ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL) {
            SetWindowPos(vpg, NULL, 0, 0, mw, mh, SWP_NOZORDER);
            pump_for(300);
            glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(vdc);   /* commits with smaller/resizing swapchain: must not disconnect */
            pump_for(150);
            expect("vpgfs mapped=1 content_src=0");
            ChangeDisplaySettingsW(NULL, 0);
        }
        /* Rapid GL swaps: verify throttled vk_surface presentation feedback + vk_surface content-type lifecycle */
        for (int i = 0; i < 20; i++) { glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(vdc); }
        pump_for(150);
        wglMakeCurrent(NULL, NULL); wglDeleteContext(vrc);
    }
    ReleaseDC(vpg, vdc);
    DestroyWindow(vpg);
    pump_for(100);
    /* BDO Run 8 P1 + Review 370 M2: WS_CHILD | WS_BORDER GL subsurface protocol lifecycle under
     * WAYLAND_DEBUG/wlproto.py, including idle move (SWP_NOREDRAW), hide/show, and SetParent */
    {
        HWND cp = CreateWindowExW(0, L"WlHints", L"glchildtop", WS_POPUP | WS_VISIBLE, 0, 0, 200, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND cp2 = CreateWindowExW(0, L"WlHints", L"glchildtop2", WS_POPUP | WS_VISIBLE, 220, 0, 200, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND cc = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 0, 0, 200, 160, cp, NULL, GetModuleHandleW(NULL), NULL);
        pump_for(300);
        HDC cdc = GetDC(cc);
        int cpf = ChoosePixelFormat(cdc, &vpfd);
        SetPixelFormat(cdc, cpf, &vpfd);
        HGLRC crc = wglCreateContext(cdc);
        if (crc && wglMakeCurrent(cdc, crc)) {
            glClearColor(0.0f, 0.5f, 1.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            /* Unbound SwapBuffers on child GL subsurface */
            wglMakeCurrent(NULL, NULL);
            SwapBuffers(cdc);
            pump_for(100);
            /* Idle child GL sync (no SwapBuffers, SWP_NOREDRAW): move -> hide -> show -> SetParent */
            SetWindowPos(cc, NULL, 20, 30, 120, 90, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOREDRAW);
            pump_for(50);
            ShowWindow(cc, SW_HIDE); pump_for(50);
            ShowWindow(cc, SW_SHOW); pump_for(50);
            CHECK(SetParent(cc, cp2) == cp);
            pump_for(100);
            wglMakeCurrent(cdc, crc);
            glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            ShowWindow(cc, SW_HIDE); pump_for(50);
            SwapBuffers(cdc);
            ShowWindow(cc, SW_SHOW); pump_for(50);
            glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(cdc);
            pump_for(100);
            expect("glchildtop mapped=1 content_src=0");
            expect("glchildtop2 mapped=1 content_src=0");
            wglMakeCurrent(NULL, NULL); wglDeleteContext(crc);
        } else if (crc) wglDeleteContext(crc);
        ReleaseDC(cc, cdc);
        DestroyWindow(cp2);
        DestroyWindow(cp);
        pump_for(100);
    }
}

/* owned windows: the parent the compositor uses is the owner's current toplevel, whenever both are
 * mapped: an owned window shown before its owner is mapped, an owner hidden and shown again (a new
 * toplevel: xdg-shell gives no children back), an owned window shown again later. Ownership cycles
 * never reach the compositor (invalid_parent; tests/wlproto.py fails on one at once). */
static void test_proto_owned(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND a = CreateWindowExW(0, L"WlHints", L"owner", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 300, 200, NULL, NULL, hi, NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"owned", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 200, 120, a, NULL, hi, NULL);   /* before a is mapped */
    pump_for(400);
    expect("owner mapped=1 parent=none");
    expect("owned mapped=1 parent=owner dialog=0");
    ShowWindow(a, SW_HIDE); pump_for(200);
    expect("owned mapped=1 parent=none");
    ShowWindow(a, SW_SHOW); pump_for(400);
    expect("owned mapped=1 parent=owner");       /* the owner's new toplevel */
    CHECK(hints(b, 4) == 1);
    EnableWindow(a, FALSE); pump_for(100);
    expect("owned parent=owner dialog=1 modal=1");
    EnableWindow(a, TRUE); pump_for(100);
    expect("owned parent=owner dialog=0 modal=0");
    ShowWindow(b, SW_HIDE); pump_for(200);
    ShowWindow(a, SW_HIDE); pump_for(200); ShowWindow(a, SW_SHOW); pump_for(400);
    ShowWindow(b, SW_SHOW); pump_for(400);
    expect("owned mapped=1 parent=owner");
    /* an owner given as a child control: the dialog is modal while the control's top-level window is
     * disabled (modal loops disable that one) */
    HWND ctl = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE, 5, 5, 50, 20, a, NULL, hi, NULL);
    HWND d = CreateWindowExW(0, L"WlHints", L"ctlowned", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 120, 120, 150, 100, ctl, NULL, hi, NULL);
    pump_for(400);
    expect("ctlowned mapped=1 parent=owner");
    EnableWindow(a, FALSE); pump_for(100);
    CHECK(hints(d, 4) & 1);
    expect("ctlowned parent=owner dialog=1 modal=1");
    EnableWindow(a, TRUE); pump_for(100);
    expect("ctlowned parent=owner modal=0");
    DestroyWindow(d);
    /* SetWindowLongPtr(GWLP_HWNDPARENT) on a shown window: its xdg parent follows at once */
    HWND o2 = CreateWindowExW(0, L"WlHints", L"owner2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 400, 40, 200, 120, NULL, NULL, hi, NULL);
    pump_for(400);
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, (LONG_PTR)o2); pump_for(100);
    expect("owned mapped=1 parent=owner2");
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, 0); pump_for(100);
    expect("owned mapped=1 parent=none");
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, (LONG_PTR)a); pump_for(100);
    expect("owned mapped=1 parent=owner");
    DestroyWindow(o2);
    /* user32 refuses owner cycles (Windows does), but an owner given as a child control still makes one
     * between the toplevels: b owned by a control of a, a owned by b. The link that would close it is
     * left out, and sent once the chain no longer cycles. */
    HWND ctl2 = CreateWindowExW(0, L"WlHints", L"", WS_CHILD | WS_VISIBLE, 60, 5, 50, 20, a, NULL, hi, NULL);
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, (LONG_PTR)ctl2); pump_for(100);
    expect("owned mapped=1 parent=owner");
    CHECK(SetWindowLongPtrW(a, GWLP_HWNDPARENT, (LONG_PTR)b) == 0 && GetWindow(a, GW_OWNER) == b);   /* no cycle for user32 */
    pump_for(200);
    expect("owner mapped=1 parent=none");
    expect("owned mapped=1 parent=owner");
    EnableWindow(b, FALSE); pump_for(100); EnableWindow(b, TRUE); pump_for(100);
    EnableWindow(a, FALSE); pump_for(100); EnableWindow(a, TRUE); pump_for(100);
    expect("owner parent=none");
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, 0); pump_for(200);   /* no cycle any more: a's link is sent */
    expect("owned mapped=1 parent=none");
    expect("owner mapped=1 parent=owned");
    SetWindowLongPtrW(b, GWLP_HWNDPARENT, (LONG_PTR)ctl2); pump_for(200);   /* again: now b's link is left out */
    expect("owned mapped=1 parent=none");
    expect("owner mapped=1 parent=owned");
    DestroyWindow(a);   /* Win11 26100 (sweep128 / wave_1132:410): child-owned popup b survives DestroyWindow(a) */
    CHECK(!IsWindow(a) && IsWindow(b));
    CHECK(DestroyWindow(b) && !IsWindow(b));
    pump_for(100);
}

static HWND g_wm_create_tip;
static LRESULT CALLBACK tip_on_create_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CREATE)
        g_wm_create_tip = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 80, 80, 90, 24, h, NULL, GetModuleHandleW(NULL), NULL);
    return DefWindowProcW(h, m, wp, lp);
}

/* Topic 522: xdg_popup top-down teardown (nested grabbing menus + tooltip, parent hide, parent destroy) */
static void test_proto_popups(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW tc = { 0 };
    tc.lpfnWndProc = DefWindowProcW;
    tc.hInstance = hi;
    tc.lpszClassName = L"tooltips_class32";
    RegisterClassW(&tc);

    HWND p = CreateWindowExW(0, L"WlHints", L"popowner", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 300, 200, NULL, NULL, hi, NULL);
    pump_for(300);
    expect("popowner mapped=1");

    /* 1. Nested grabbing popups + child tooltip: hide parent popup M1 before M2 and TT.
     * wlproto.py enforces strict top-down teardown (no not_the_topmost_popup / live child xdg_popup). */
    HWND m1 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 60, 60, 120, 100, p, NULL, hi, NULL);
    ShowWindow(m1, SW_SHOWNOACTIVATE);
    pump_for(100);
    HWND m2 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 160, 70, 120, 100, p, NULL, hi, NULL);
    ShowWindow(m2, SW_SHOWNOACTIVATE);
    pump_for(100);
    HWND tt = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 180, 90, 80, 24, m2, NULL, hi, NULL);
    ShowWindow(tt, SW_SHOWNOACTIVATE);
    pump_for(100);
    ShowWindow(m1, SW_HIDE);
    pump_for(100);
    DestroyWindow(tt);
    DestroyWindow(m2);
    DestroyWindow(m1);
    pump_for(50);

    /* 2. Hide parent toplevel P while grabbing menu + nested submenu + tooltip are active */
    HWND m3 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 60, 60, 120, 100, p, NULL, hi, NULL);
    ShowWindow(m3, SW_SHOWNOACTIVATE);
    pump_for(80);
    HWND m4 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 160, 70, 120, 100, p, NULL, hi, NULL);
    ShowWindow(m4, SW_SHOWNOACTIVATE);
    pump_for(80);
    HWND tt2 = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 80, 80, 90, 24, p, NULL, hi, NULL);
    ShowWindow(tt2, SW_SHOWNOACTIVATE);
    pump_for(80);
    ShowWindow(p, SW_HIDE);
    pump_for(150);
    expect("popowner mapped=0");
    DestroyWindow(tt2);
    DestroyWindow(m4);
    DestroyWindow(m3);

    /* 3. Re-show P, open child popups, and DestroyWindow(P) while they are still shown */
    ShowWindow(p, SW_SHOW);
    pump_for(300);
    expect("popowner mapped=1");
    HWND m5 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 60, 60, 120, 100, p, NULL, hi, NULL);
    ShowWindow(m5, SW_SHOWNOACTIVATE);
    pump_for(80);
    HWND tt3 = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 80, 80, 90, 24, p, NULL, hi, NULL);
    ShowWindow(tt3, SW_SHOWNOACTIVATE);
    pump_for(80);
    DestroyWindow(p);
    pump_for(150);
    if (IsWindow(tt3)) DestroyWindow(tt3);
    if (IsWindow(m5)) DestroyWindow(m5);
    pump_for(50);

    /* 4. Pre-show owned tooltip, WM_CREATE tooltip, hidden-owner #32768 menu fallback,
     *    and unowned tooltip lazy bind + all_popups parent cleanup on owner destroy. */
    HWND hidden_owner = CreateWindowExW(0, L"WlHints", L"hidden_menu_owner", WS_OVERLAPPEDWINDOW, 40, 40, 200, 150, NULL, NULL, hi, NULL);
    HWND tray_menu = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 60, 60, 120, 80, hidden_owner, NULL, hi, NULL);
    CHECK((hints(tray_menu, 0x4A) & 1) == 0);   /* hidden-owner #32768 stays toplevel/layer, not xdg_popup */
    DestroyWindow(tray_menu);
    DestroyWindow(hidden_owner);

    HWND p2 = CreateWindowExW(0, L"WlHints", L"popowner2", WS_OVERLAPPEDWINDOW, 40, 40, 300, 200, NULL, NULL, hi, NULL);
    HWND tt_pre = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 80, 80, 90, 24, p2, NULL, hi, NULL);
    CHECK((hints(tt_pre, 0x4A) & 1) == 1);
    ShowWindow(p2, SW_SHOW);
    pump_for(300);
    expect("popowner2 mapped=1");
    ShowWindow(tt_pre, SW_SHOWNA);
    for (int i = 0; i < 40 && (hints(tt_pre, 0x4A) & 4) == 0; i++) pump_for(15);
    CHECK((hints(tt_pre, 0x4A) & 7) == 7);   /* is_popup | popup!=NULL | configured */
    ShowWindow(tt_pre, SW_SHOWNA);          /* idempotent repeat show */
    pump_for(30);
    CHECK((hints(tt_pre, 0x4A) & 7) == 7);
    DestroyWindow(tt_pre);

    /* Unowned tooltip lazily bound to active p2, hidden, then p2 destroyed while tt_unmapped stays alive */
    HWND tt_unmapped = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"", WS_POPUP, 90, 90, 90, 24, NULL, NULL, hi, NULL);
    ShowWindow(tt_unmapped, SW_SHOWNA);
    for (int i = 0; i < 40 && (hints(tt_unmapped, 0x4A) & 4) == 0; i++) pump_for(15);
    CHECK((hints(tt_unmapped, 0x4A) & 7) == 7);
    ShowWindow(tt_unmapped, SW_HIDE);
    pump_for(50);
    DestroyWindow(p2);                      /* p2 destroyed while unowned tt_unmapped stays alive & unmapped */
    pump_for(80);
    CHECK(IsWindow(tt_unmapped));
    ShowWindow(tt_unmapped, SW_SHOWNA);     /* must safely no-op (all_popups cleared parent), never UAF */
    pump_for(30);
    CHECK(hints(tt_unmapped, 0x4A) == 1);   /* still is_popup, popup==NULL */
    DestroyWindow(tt_unmapped);
    pump_for(50);

    /* 5. Tooltip created inside owner's WM_CREATE (before owner's w->wl exists) */
    g_wm_create_tip = NULL;
    WNDCLASSW wc3 = { 0 };
    wc3.lpfnWndProc = tip_on_create_proc;
    wc3.hInstance = hi;
    wc3.lpszClassName = L"WlHintsTipOnCreate";
    RegisterClassW(&wc3);
    HWND p3 = CreateWindowExW(0, L"WlHintsTipOnCreate", L"popowner3", WS_OVERLAPPEDWINDOW, 40, 40, 300, 200, NULL, NULL, hi, NULL);
    CHECK(p3 != NULL && g_wm_create_tip != NULL);
    ShowWindow(p3, SW_SHOW);
    pump_for(300);
    expect("popowner3 mapped=1");
    ShowWindow(g_wm_create_tip, SW_SHOWNA);
    for (int i = 0; i < 40 && (hints(g_wm_create_tip, 0x4A) & 4) == 0; i++) pump_for(15);
    CHECK((hints(g_wm_create_tip, 0x4A) & 7) == 7);   /* lazily bound to p3->wl as xdg_popup */
    DestroyWindow(p3);
    pump_for(50);
}

/* Topic 522: Wayland popup_done focus cleanup, hide during interactive grab, stale top_close */
static int lc_close, lc_inact, lc_act, lc_cancel, lc_exitsizemove, lc_saw_grab;
static BOOL lc_start_move;
static LRESULT CALLBACK lc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CLOSE) { lc_close++; return 0; }
    if (m == WM_ACTIVATE) {
        if (LOWORD(wp) == WA_INACTIVE) lc_inact++;
        else lc_act++;
    }
    if (m == WM_CANCELMODE) { lc_cancel++; return 0; }
    if (m == WM_LBUTTONDOWN && lc_start_move) {
        lc_start_move = FALSE;
        SendMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        return 0;
    }
    if (m == WM_ENTERSIZEMOVE) SetTimer(h, 522, 60, NULL);
    if (m == WM_TIMER && wp == 522) {
        KillTimer(h, 522);
        lc_saw_grab = (hints(h, 0x4C) & 0x200) != 0;
        ShowWindow(h, SW_HIDE);
        return 0;
    }
    if (m == WM_EXITSIZEMOVE) lc_exitsizemove++;
    return DefWindowProcW(h, m, wp, lp);
}
static void test_wayland_popup_lifecycle(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = lc_proc; wc.hInstance = hi; wc.lpszClassName = L"WlHintsLc";
    RegisterClassW(&wc);

    HWND p = CreateWindowExW(0, L"WlHintsLc", L"lc_parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 320, 220, NULL, NULL, hi, NULL);
    CHECK(p != NULL);
    pump_for(300);
    hints(p, 12);   /* kb_enter(p) */
    pump_for(50);
    CHECK(hints(p, 10) == 1);

    /* 1. popup_done without kb_enter(p): unmaps immediately and releases leaked focus */
    HWND m1 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 80, 80, 120, 100, p, NULL, hi, NULL);
    CHECK(m1 != NULL);
    SetWindowLongPtrW(m1, GWLP_WNDPROC, (LONG_PTR)lc_proc);
    ShowWindow(m1, SW_SHOWNOACTIVATE);
    pump_for(150);
    CHECK((hints(m1, 0x4A) & 3) == 3);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1);
    hints(p, 11);   /* kb_leave(p) while grabbing popup is active -> keyboard_grabbed_away */
    CHECK((hints(NULL, 0x4C) & 0x100) != 0);
    CHECK(hints(p, 10) == 1);
    lc_inact = 0; lc_cancel = 0;
    CHECK(hints(m1, 0x4B) == 0);   /* popup_done(m1) + flush batch */
    CHECK((hints(m1, 0x4A) & 2) == 0);
    CHECK((hints(NULL, 0x4C) & 0x1FF) == 0);
    CHECK(hints(p, 10) == 0);
    pump_for(100);
    CHECK(lc_cancel >= 1);
    CHECK(lc_inact >= 1);
    DestroyWindow(m1);

    /* 2. popup_done followed by kb_enter(p) in the same batch: parent stays focused with no spurious unfocus */
    hints(p, 12);
    pump_for(50);
    CHECK(hints(p, 10) == 1);
    HWND m2 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 80, 80, 120, 100, p, NULL, hi, NULL);
    CHECK(m2 != NULL);
    ShowWindow(m2, SW_SHOWNOACTIVATE);
    pump_for(150);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1);
    hints(p, 11);
    CHECK((hints(NULL, 0x4C) & 0x100) != 0);
    lc_inact = 0;
    CHECK(hints(m2, 0x4E) == 0);   /* popup_done(m2) without flushing batch yet */
    hints(p, 12);                  /* kb_enter(p) in same batch returns focus to parent */
    pump_for(100);
    CHECK((hints(m2, 0x4A) & 2) == 0);
    CHECK((hints(NULL, 0x4C) & 0x1FF) == 0);
    CHECK(hints(p, 10) == 1);
    CHECK(lc_inact == 0);
    DestroyWindow(m2);

    /* 3. Stale top_close ignored (mismatched proxy while shown, current proxy while hidden) */
    lc_close = 0;
    hints(p, 0x4D);
    pump_for(50);
    CHECK(lc_close == 0);
    ShowWindow(p, SW_HIDE);
    pump_for(100);
    hints(p, 0x4D);
    pump_for(50);
    CHECK(lc_close == 0);
    ShowWindow(p, SW_SHOW);
    pump_for(250);

    /* 4. Hide during interactive move grab clears wl.grab_ww and ends the modal loop (WM_EXITSIZEMOVE) */
    BOOL (WINAPI *ptr)(HWND, int, int, UINT, BOOL, UINT) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPointer");
    CHECK(ptr || !test_hooks_on());
    if (ptr && ptr(p, 60, 60, 0, FALSE, 0)) {
        lc_exitsizemove = 0; lc_saw_grab = 0;
        ptr(p, 60, 60, 0x110, TRUE, 5220);
        SendMessageW(p, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        CHECK(lc_saw_grab == 1);
        CHECK(lc_exitsizemove >= 1);
        CHECK((hints(p, 0x4C) & 0x200) == 0);
        ptr(p, 60, 60, 0x110, FALSE, 5221);
        pump_for(50);
    }

    /* 5. kb_leave(NULL) after DestroyWindow(popup) releases leaked keyboard focus & grab state (R1 #1) */
    ShowWindow(p, SW_SHOW);
    pump_for(200);
    hints(p, 12);
    pump_for(50);
    CHECK(hints(p, 10) == 1);
    HWND m3 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 80, 80, 120, 100, p, NULL, hi, NULL);
    CHECK(m3 != NULL);
    ShowWindow(m3, SW_SHOWNOACTIVATE);
    pump_for(150);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1);
    hints(p, 11);   /* keyboard_grabbed_away = true */
    CHECK((hints(NULL, 0x4C) & 0x100) != 0);
    CHECK(hints(p, 10) == 1);
    lc_inact = 0;
    DestroyWindow(m3);   /* destroys popup surface; ngrab -> 0 */
    CHECK((hints(NULL, 0x4C) & 0xFF) == 0);
    CHECK(hints(NULL, 0x4F) >= 0);   /* kb_leave(NULL) + flush batch */
    CHECK((hints(NULL, 0x4C) & 0x1FF) == 0);
    CHECK(hints(p, 10) == 0);
    pump_for(100);
    CHECK(lc_inact >= 1);

    /* 6. ShowWindow(parent, SW_HIDE) while keyboard_grabbed_away clears wl.keyboard_focus immediately (R1 #3) */
    hints(p, 12);
    pump_for(50);
    CHECK(hints(p, 10) == 1);
    HWND m4 = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 80, 80, 120, 100, p, NULL, hi, NULL);
    CHECK(m4 != NULL);
    ShowWindow(m4, SW_SHOWNOACTIVATE);
    pump_for(150);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1);
    hints(p, 11);   /* keyboard_grabbed_away = true */
    CHECK((hints(NULL, 0x4C) & 0x100) != 0);
    CHECK(hints(p, 10) == 1);
    lc_inact = 0;
    ShowWindow(p, SW_HIDE);
    CHECK((hints(m4, 0x4A) & 2) == 0);
    CHECK((hints(NULL, 0x4C) & 0x1FF) == 0);
    CHECK(hints(p, 10) == 0);
    pump_for(100);
    CHECK(lc_inact >= 1);
    DestroyWindow(m4);

    DestroyWindow(p);
    pump_for(50);
}

/* SDL3-style 32-bpp BITMAPV5HEADER BI_BITFIELDS custom cursor helper for proto checks */
static HCURSOR make_proto_cursor(DWORD fill, DWORD hx, DWORD hy)
{
    BITMAPV5HEADER v5;
    memset(&v5, 0, sizeof v5);
    v5.bV5Size = sizeof v5; v5.bV5Width = 32; v5.bV5Height = -32; v5.bV5Planes = 1; v5.bV5BitCount = 32;
    v5.bV5Compression = BI_BITFIELDS;
    v5.bV5RedMask = 0x00FF0000; v5.bV5GreenMask = 0x0000FF00; v5.bV5BlueMask = 0x000000FF; v5.bV5AlphaMask = 0xFF000000;
    DWORD *bits = NULL;
    HBITMAP color = CreateDIBSection(NULL, (const BITMAPINFO *)&v5, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (!color || !bits) { if (color) DeleteObject(color); return NULL; }
    memset(bits, 0, 32 * 32 * 4);
    for (int y = 2; y < 14; y++) for (int x = 2; x < 14; x++) bits[y * 32 + x] = fill;
    HBITMAP mask = CreateBitmap(32, 32, 1, 1, NULL);
    ICONINFO ii = { FALSE, hx, hy, mask, color };
    HCURSOR cur = mask ? CreateIconIndirect(&ii) : NULL;
    DeleteObject(color);
    if (mask) DeleteObject(mask);
    return cur;
}

/* Wayland custom cursor protocol checks (KWin with fake pointer):
 *  - role assigned via wl_pointer.set_cursor before wl_surface.commit, and committed after
 *  - wp_cursor_shape_device_v1 cleared on custom/hidden and recreated on system shape
 *  - transitions: shape -> hide -> custom -> hide -> shape -> custom
 *  - out-of-bounds / negative hotspots clamped/fallen back to (w/2, h/2)
 *  - wl_buffer never destroyed before wl_buffer.release (even across rapid updates)
 *  - DestroyCursor / LR_COPYDELETEORG handle reuse updates the compositor with the new cursor
 *  - custom cursor set while pointer-locked (ClipCursor 1x1) is re-applied after ClipCursor(NULL) unlock */
static void test_proto_cursor(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HCURSOR c1 = make_proto_cursor(0xFFFF0000, 5, 7);
    HCURSOR c2 = make_proto_cursor(0xFF00FF00, 999, 999);
    HCURSOR c3 = make_proto_cursor(0xFF0000FF, (DWORD)-3, 4);
    CHECK(c1 && c2 && c3);
    HWND cw = CreateWindowExW(0, L"WlHints", L"curwin", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    SetForegroundWindow(cw);
    pump_for(100);
    if (!fake || !fake(0, 100, 100)) {
        /* headless or compositor without fake pointer (Weston): still verify API transitions do not fail */
        HCURSOR prev = SetCursor(c1);
        SetCursor(c2); SetCursor(NULL); SetCursor(prev);
        DestroyCursor(c1); DestroyCursor(c2); DestroyCursor(c3);
        DestroyWindow(cw);
        pump_for(50);
        return;
    }
    pump_for(150);
    keep_cursor = TRUE;
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    HCURSOR hand = LoadCursorW(NULL, (LPCWSTR)IDC_HAND);
    /* initial pointer enter shows system shape */
    expect("@cursor mode=shape shape_dev=1 surf=0 bad_order=0 premature_destroy=0");
    /* shape -> hide */
    SetCursor(NULL);
    pump_for(100);
    expect("@cursor mode=hidden shape_dev=0 surf=0 bad_order=0 premature_destroy=0");
    /* hide -> custom (valid hotspot 5,7) */
    SetCursor(c1);
    pump_for(100);
    expect("@cursor mode=custom shape_dev=0 surf=1 committed_after_role=1 bad_order=0 hx=5 hy=7 premature_destroy=0");
    /* custom -> custom with out-of-bounds hotspot (999,999 -> w/2, h/2 = 16,16) */
    SetCursor(c2);
    pump_for(100);
    expect("@cursor mode=custom shape_dev=0 surf=1 committed_after_role=1 bad_order=0 hx=16 hy=16 premature_destroy=0");
    /* custom -> custom with negative hotspot (-3,4 -> 16,16) */
    SetCursor(c3);
    pump_for(100);
    expect("@cursor mode=custom shape_dev=0 surf=1 committed_after_role=1 bad_order=0 hx=16 hy=16 premature_destroy=0");
    /* custom -> hide (keeps cursor surface alive for reuse) */
    SetCursor(NULL);
    pump_for(100);
    expect("@cursor mode=hidden shape_dev=0 surf=1 bad_order=0 premature_destroy=0");
    /* hide -> shape (recreates cursor_shape_device, keeps cursor surface alive) */
    SetCursor(hand);
    pump_for(100);
    expect("@cursor mode=shape shape_dev=1 surf=1 bad_order=0 premature_destroy=0");
    /* shape -> custom directly (clears cursor_shape_device, creates cursor surface) */
    SetCursor(c1);
    pump_for(100);
    expect("@cursor mode=custom shape_dev=0 surf=1 committed_after_role=1 bad_order=0 hx=5 hy=7 premature_destroy=0");
    /* handle reuse staleness: LR_COPYDELETEORG frees c1's slot while cursor_applied still holds c1;
     * creating c4 reuses that exact handle with hotspot (2,3) and must still update the compositor */
    expect("@cursor commits_mark=1");
    HCURSOR moved = CopyImage(c1, IMAGE_CURSOR, 0, 0, LR_COPYDELETEORG);
    CHECK(moved != NULL && moved != c1);
    HCURSOR c4 = make_proto_cursor(0xFFFFFF00, 2, 3);
    CHECK(c4 != NULL);
    SetCursor(c4);
    pump_for(100);
    expect("@cursor mode=custom committed_after_role=1 commits_gt0=1 hx=2 hy=3 bad_order=0 premature_destroy=0");
    /* relative mouse mode exit (SDL3 pattern): locked via 1x1 ClipCursor + SetCursor(NULL), then
     * SetCursor(c4) while still locked, then ClipCursor(NULL) unlocks -> cursor re-applied after unlock */
    SetCursor(NULL);
    RECT one = { 100, 100, 101, 101 };
    CHECK(ClipCursor(&one));
    CHECK((constraints_until(cw, 5, 4, 3000) & 5) == 4);
    SetCursor(c4);
    pump_for(100);
    CHECK(ClipCursor(NULL));
    CHECK((constraints_until(cw, 5, 0, 3000) & 5) == 0);
    pump_for(100);
    expect("@cursor mode=custom after_unlock=1 committed_after_role=1 hx=2 hy=3 bad_order=0 premature_destroy=0");
    /* rapid cursor updates + immediate retirement of a re-attached cached buffer (A -> B -> A -> B -> DestroyCursor(A)):
     * in-flight attach refcount must never prematurely destroy wl_buffer before all compositor releases arrive */
    for (int i = 0; i < 20; i++) SetCursor((i & 1) ? c2 : c4);
    HCURSOR c5 = make_proto_cursor(0xFF00FFFF, 3, 5);
    CHECK(c5 != NULL);
    if (c5) {
        SetCursor(c5);
        SetCursor(c2);
        SetCursor(c5);
        SetCursor(c2);
        CHECK(DestroyCursor(c5));
    }
    pump_for(200);
    expect("@cursor mode=custom bad_order=0 premature_destroy=0");
    /* cleanup */
    keep_cursor = FALSE;
    SetCursor(arrow);
    pump_for(100);
    expect("@cursor mode=shape shape_dev=1 surf=1 bad_order=0 premature_destroy=0");
    CHECK(DestroyCursor(c2) && DestroyCursor(c3) && DestroyCursor(c4) && DestroyCursor(moved));
    DestroyWindow(cw);
    pump_for(100);
}

/* no compositor (or no hooks): nothing is sent */
static void test_no_backend(void)
{
    int w = warps(NULL, NULL);
    SetCursorPos(10, 10); SetCursorPos(20, 20);
    CHECK(warps(NULL, NULL) == w);
}

/* FlashWindow(Ex): an attention request (xdg_activation_v1 without a serial) for a window that is not
 * active; errors and return values as recorded on Windows 11 26100 (run 3, flash.bad.* and flash.wlhints_1759).
 * Bug: both returned TRUE and did nothing. */
static void test_flash(void)
{
    BOOL (WINAPI *pFlashEx)(FLASHWINFO *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "FlashWindowEx");
    HWND a = CreateWindowExW(0, L"WlHints", L"flash a", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"flash b", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);   /* active now */
    pump_for(300);
    FLASHWINFO fi = { sizeof fi, NULL, FLASHW_TIMER, 3, 200 };
    SetLastError(0xdead);
    CHECK(!pFlashEx(&fi) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!pFlashEx(NULL) && GetLastError() == ERROR_NOACCESS);
    fi.hwnd = a; fi.cbSize = sizeof fi - 1;
    SetLastError(0xdead);
    CHECK(!pFlashEx(&fi) && GetLastError() == ERROR_INVALID_PARAMETER);
    fi.cbSize = sizeof fi + 1;
    SetLastError(0xdead);
    CHECK(!pFlashEx(&fi) && GetLastError() == ERROR_INVALID_PARAMETER);
    fi.cbSize = sizeof fi;
    SetLastError(0xdead);
    CHECK(!FlashWindow(NULL, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the inactive window: 0x8000 too (its caption starts to flash as if it was on), an attention request; the active one: 0x8000, none */
    int before = hints ? hints(a, 5) : -1;
    fi.dwFlags = FLASHW_ALL | FLASHW_TIMERNOFG;
    CHECK(pFlashEx(&fi) == 0x8000);
    CHECK(FlashWindow(b, TRUE) == 0x8000);
    fi.dwFlags = FLASHW_STOP;
    CHECK(pFlashEx(&fi) == FALSE);
    CHECK(fi.cbSize == sizeof fi && fi.hwnd == a && fi.dwFlags == FLASHW_STOP && fi.uCount == 3 && fi.dwTimeout == 200);   /* untouched */
    if (before >= 0) {   /* a Wayland toplevel (hooks on) */
        CHECK(hints(a, 5) == before + 1 && hints(b, 5) == 0);
        if (hints(a, 7) == 1) {   /* the compositor has xdg_activation_v1: the token comes, activate is asked */
            for (int i = 0; i < 40 && hints(a, 6) < 1; i++) pump_for(50);
            CHECK(hints(a, 6) == 1);
        } else printf("SKIP FlashWindow activation: no xdg_activation_v1 (%d)\n", hints(a, 7));
    }
    DestroyWindow(a);
    fi.hwnd = a; fi.dwFlags = FLASHW_ALL;
    SetLastError(0xdead);
    CHECK(!pFlashEx(&fi) && GetLastError() == ERROR_INVALID_PARAMETER);
    DestroyWindow(b);
    pump_for(50);
}

/* BringWindowToTop, AllowSetForegroundWindow, LockSetForegroundWindow. Bug: all three returned TRUE and did nothing (no
 * z-order, no activation, no parameter checks). BringWindowToTop is SetWindowPos(HWND_TOP, SWP_NOMOVE | SWP_NOSIZE): the
 * top of its siblings, a child gets WM_CHILDACTIVATE, a top-level window is activated (not a minimized one). */
static void test_foreground(void)
{
    SetLastError(0xdead);
    CHECK(!BringWindowToTop(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead);
    CHECK(!BringWindowToTop((HWND)(ULONG_PTR)0xdead0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    HWND a = CreateWindowExW(0, L"WlHints", L"fg a", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND c1 = CreateWindowExW(0, L"WlHints", L"c1", WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, a, NULL, NULL, NULL);
    HWND c2 = CreateWindowExW(0, L"WlHints", L"c2", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, a, NULL, NULL, NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"fg b", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    pump_for(300);
    CHECK(GetForegroundWindow() == b);
    /* a child: the top of its siblings, WM_CHILDACTIVATE, the active window stays */
    CHECK(SetWindowPos(c2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE) && GetTopWindow(a) == c2);
    child_activates = 0; child_activated = NULL;
    CHECK(BringWindowToTop(c1));
    CHECK(GetTopWindow(a) == c1 && GetWindow(c1, GW_HWNDNEXT) == c2);
    CHECK(child_activates == 1 && child_activated == c1);
    CHECK(GetForegroundWindow() == b && GetActiveWindow() == b);
    CHECK(BringWindowToTop(c1) && GetTopWindow(a) == c1 && child_activates == 2);   /* already on top: the same again */
    /* a top-level window: on top of the others and activated */
    CHECK(BringWindowToTop(a));
    CHECK(GetForegroundWindow() == a && GetActiveWindow() == a);
    CHECK(GetTopWindow(NULL) == a);
    CHECK(child_activates == 2);
    CHECK(BringWindowToTop(a) && GetForegroundWindow() == a);   /* the active one: stays */
    /* a minimized one goes up but is not activated */
    HWND m = CreateWindowExW(0, L"WlHints", L"fg min", WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_MINIMIZE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    pump_for(100);
    CHECK(IsIconic(m) && (GetWindowLongW(m, GWL_STYLE) & WS_MINIMIZE));   /* created minimized */
    BringWindowToTop(a);
    CHECK(GetForegroundWindow() == a);
    CHECK(BringWindowToTop(m) && GetTopWindow(NULL) == m && GetForegroundWindow() == a);
    DestroyWindow(m);
    /* a hidden one stays hidden */
    HWND h = CreateWindowExW(0, L"WlHints", L"fg hidden", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(BringWindowToTop(h) && !IsWindowVisible(h));
    CHECK(GetForegroundWindow() == a);   /* and is not activated (review 241 L4) */
    DestroyWindow(h);
    DestroyWindow(c1);
    SetLastError(0xdead);
    CHECK(!BringWindowToTop(c1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    DestroyWindow(a);
    SetLastError(0xdead);
    CHECK(!BringWindowToTop(a) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    if (hints && hints(b, 8) >= 0) CHECK(hints(b, 8) == 0 && hints(b, 9) == 0);   /* nothing asked for the active window */
    DestroyWindow(b);

    /* AllowSetForegroundWindow: ASFW_ANY or a process that exists; 0, ids past any pid and a negative id are none */
    SetLastError(0xdead);
    CHECK(AllowSetForegroundWindow(ASFW_ANY) && GetLastError() == 0xdead);
    CHECK(AllowSetForegroundWindow(GetCurrentProcessId()));
    static const DWORD bad[] = { 0, 0x7FFFFFFF, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFE };
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        SetLastError(0xdead);
        CHECK(!AllowSetForegroundWindow(bad[i]) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* LockSetForegroundWindow: LSFW_LOCK / LSFW_UNLOCK, both repeatable; anything else is invalid */
    CHECK(LockSetForegroundWindow(LSFW_LOCK));
    CHECK(LockSetForegroundWindow(LSFW_LOCK));
    CHECK(LockSetForegroundWindow(LSFW_UNLOCK));
    CHECK(LockSetForegroundWindow(LSFW_UNLOCK));
    static const UINT badc[] = { 0, 3, 0x80000001, 0xFFFFFFFF };
    for (int i = 0; i < (int)(sizeof badc / sizeof *badc); i++) {
        SetLastError(0xdead);
        CHECK(!LockSetForegroundWindow(badc[i]) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    pump_for(50);
}

/* runs "wlhints.exe childtok" (gui: a copy marked as a GUI program) with these creation flags: its exit code says whether
 * it started with a launcher's token (hook 0x41) */
static int run_child_token_as(DWORD flags, BOOL gui)
{
    WCHAR exe[MAX_PATH], cmd[2 * MAX_PATH + 32], tmp[MAX_PATH] = L"";
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (gui) {   /* IMAGE_SUBSYSTEM_WINDOWS_GUI in the optional header */
        GetTempPathW(MAX_PATH, tmp);
        wcscat(tmp, L"wlhints_gui.exe");
        if (!CopyFileW(exe, tmp, FALSE)) return -4;
        HANDLE f = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD lfanew = 0, n = 0; WORD sub = 2 /* IMAGE_SUBSYSTEM_WINDOWS_GUI */;
        BOOL ok = f != INVALID_HANDLE_VALUE && SetFilePointer(f, 0x3C, NULL, FILE_BEGIN) == 0x3C && ReadFile(f, &lfanew, 4, &n, NULL) && n == 4
               && SetFilePointer(f, lfanew + 4 + 20 + 68, NULL, FILE_BEGIN) == lfanew + 4 + 20 + 68 && WriteFile(f, &sub, 2, &n, NULL) && n == 2;
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        if (!ok) { DeleteFileW(tmp); return -5; }
        wcscpy(exe, tmp);
    }
    swprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" childtok", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = (DWORD)-2;
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi)) {
        code = (DWORD)-3;
        if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    if (*tmp) DeleteFileW(tmp);
    return (int)code;
}
static int run_child_token(void) { return run_child_token_as(0, FALSE); }
/* the launcher's token goes to children that can show a window: not to a console program started without a console
 * window (CREATE_NO_WINDOW, DETACHED_PROCESS), a GUI one keeps it with DETACHED_PROCESS (launchers start games so); hook
 * 0x43 counts the tokens asked for children (none for the hidden helpers). Bug (review 241 M2): every child had one asked
 * for, and a launcher's helpers took the game's. */
static void test_child_token_kinds(int expect)
{
    int asked = hints(NULL, 0x43);
    CHECK(run_child_token_as(CREATE_NO_WINDOW, FALSE) == 0);
    CHECK(run_child_token_as(DETACHED_PROCESS, FALSE) == 0);
    CHECK(run_child_token_as(CREATE_NO_WINDOW | DETACHED_PROCESS, FALSE) == 0);
    CHECK(hints(NULL, 0x43) == asked);
    CHECK(run_child_token_as(CREATE_NEW_CONSOLE, FALSE) == expect);   /* a console window of its own */
    CHECK(run_child_token_as(DETACHED_PROCESS, TRUE) == expect);
    CHECK(run_child_token_as(CREATE_NO_WINDOW | DETACHED_PROCESS, TRUE) == expect);
}
/* "startup <expect>" with XDG_ACTIVATION_TOKEN set by tests/run_tests.sh: the launcher's token is taken at start (only
 * a non-empty one shorter than 512 bytes: expect 1, else 0), never shown in the Windows environment, handed on to a child
 * while unused (and kept), and used by the first window that maps when the compositor has xdg_activation_v1. Bug: it was
 * ignored, so a game started from Steam or the desktop did not get the focus under focus-stealing prevention. */
static void test_startup_token(int expect)
{
    char buf[8];
    CHECK(hints(NULL, 0x41) == expect);
    CHECK(hints(NULL, 0x40) == 0);
    SetLastError(0xdead);
    CHECK(!GetEnvironmentVariableA("XDG_ACTIVATION_TOKEN", buf, sizeof buf) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    CHECK(run_child_token() == expect);   /* a launcher stub's child: the token goes on */
    test_child_token_kinds(expect);
    CHECK(hints(NULL, 0x41) == expect);   /* and stays ours until used */
    HWND na = CreateWindowExW(WS_EX_NOACTIVATE, L"WlHints", L"noactivate", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    pump_for(500);
    CHECK(hints(NULL, 0x40) == 0 && hints(NULL, 0x41) == expect);   /* a WS_EX_NOACTIVATE window does not take it */
    win = CreateWindowExW(0, L"WlHints", L"startup", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    BOOL activation = hints(win, 7) == 1;
    for (int i = 0; i < 60 && activation && hints(NULL, 0x40) < expect; i++) pump_for(50);
    if (activation) CHECK(hints(NULL, 0x40) == expect && hints(NULL, 0x41) == 0);
    else CHECK(hints(NULL, 0x40) == 0 && hints(NULL, 0x41) == expect);   /* no compositor that takes it: kept */
    pump_for(200);
    int focused = hints(win, 10) == 1;
    CHECK(run_child_token() == (focused || hints(NULL, 0x41) == 1));
    DestroyWindow(na);
}

/* KWin: SetForegroundWindow moves the compositor's keyboard focus between our windows with a token made from our input
 * serial (xdg_activation_v1). Bug: tt_wl_activate did nothing, the focus stayed where the compositor had put it. */
static int focus_of(HWND h)
{
    int r = hints ? hints(h, 10) : -1;
    return r;
}
static void test_foreground_wayland(void)
{
    if (!hints || hints(win, 7) != 1) { printf("SKIP foreground: no xdg_activation_v1\n"); return; }
    HWND a = CreateWindowExW(0, L"WlHints", L"fga", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    HWND b = CreateWindowExW(0, L"WlHints", L"fgb", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, NULL, NULL);
    for (int i = 0; i < 60 && focus_of(b) != 1; i++) pump_for(50);
    if (focus_of(b) != 1) { printf("SKIP foreground: the new window did not get the focus (%d)\n", focus_of(b)); DestroyWindow(a); DestroyWindow(b); return; }
    CHECK(SetForegroundWindow(a));
    CHECK(hints(a, 8) == 1);
    for (int i = 0; i < 60 && hints(a, 9) < 1; i++) pump_for(50);
    CHECK(hints(a, 9) == 1);
    for (int i = 0; i < 60 && focus_of(a) != 1; i++) pump_for(50);
    CHECK(focus_of(a) == 1 && focus_of(b) == 0);
    CHECK(GetForegroundWindow() == a);
    CHECK(SetForegroundWindow(a) && hints(a, 8) == 1);   /* focused already: nothing asked */
    CHECK(BringWindowToTop(b));
    for (int i = 0; i < 60 && focus_of(b) != 1; i++) pump_for(50);
    CHECK(hints(b, 8) == 1 && hints(b, 9) == 1 && focus_of(b) == 1);
    /* a child started while we have the focus gets a token of its own */
    int made = hints(NULL, 0x42), asked = hints(NULL, 0x43);
    CHECK(run_child_token() == 1);
    CHECK(hints(NULL, 0x42) == made + 1 && hints(NULL, 0x43) == asked + 1);
    /* a batch file and the hidden console helpers get none, nothing is asked for them (review 241 M2) */
    test_child_token_kinds(1);
    CHECK(hints(NULL, 0x43) == asked + 4);
    WCHAR bat[MAX_PATH];
    GetTempPathW(MAX_PATH, bat);
    wcscat(bat, L"wlhints fg.bat");   /* (a space in the path) */
    HANDLE bf = CreateFileW(bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n; WriteFile(bf, "@exit /b 0\r\n", 12, &n, NULL); CloseHandle(bf);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    WCHAR bcmd[MAX_PATH + 4];
    swprintf(bcmd, sizeof bcmd / sizeof *bcmd, L"\"%ls\"", bat);
    if (CreateProcessW(NULL, bcmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 20000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(hints(NULL, 0x43) == asked + 4);
    } else { printf("FAIL: CreateProcess(.bat) %lu\n", GetLastError()); fails++; }
    DeleteFileW(bat);

    /* hiding our own focused window: the compositor's leave for it is no other program's doing, the next window's
     * SetForegroundWindow succeeds without a flash (a splash hidden, the main window shown). Bug (review 241 M1): the
     * leave counted as another program in front, SetForegroundWindow returned FALSE and flashed. */
    CHECK(focus_of(b) == 1);
    ShowWindow(b, SW_HIDE);
    pump_for(300);
    CHECK(hints(b, 11) == 0);   /* (its leave again, as the compositor sends it) */
    HWND c = CreateWindowExW(0, L"WlHints", L"fgc", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(SetForegroundWindow(c));
    pump_for(300);
    CHECK(hints(c, 5) == 0);
    CHECK(GetForegroundWindow() == c || focus_of(c) == 1);

    /* another program in front (a shown window's leave): SetForegroundWindow is FALSE, GetForegroundWindow stays (review
     * 241 L1), and the task bar entry is asked to flash once per focus loss, not per call (a game calling it every frame
     * in the background; review 241 M3) */
    HWND f = focus_of(c) == 1 ? c : focus_of(a) == 1 ? a : focus_of(win) == 1 ? win : NULL;
    if (!f) { printf("SKIP foreground denied: none of ours has the focus\n"); DestroyWindow(a); DestroyWindow(b); DestroyWindow(c); return; }
    HWND t = f == a ? c : a;
    CHECK(hints(f, 11) == 1);
    HWND fg = GetForegroundWindow();
    int attn = hints(t, 5);
    CHECK(!SetForegroundWindow(t));
    for (int i = 0; i < 99; i++) SetForegroundWindow(t);
    CHECK(hints(t, 5) == attn + 1);
    CHECK(GetForegroundWindow() == fg);
    CHECK(BringWindowToTop(t) && hints(t, 5) == attn + 1 && GetForegroundWindow() == fg);   /* (BringWindowToTop does not flash) */
    CHECK(hints(f, 12) == 0);   /* the keyboard comes back: the next loss flashes again */
    CHECK(hints(f, 11) == 1);
    CHECK(!SetForegroundWindow(t) && hints(t, 5) == attn + 2);
    SetForegroundWindow(t);
    CHECK(hints(t, 5) == attn + 2);
    /* a window not mapped yet: FALSE (nothing can ask for it at its map, review 241 L3) and the flash at its map */
    HWND d = CreateWindowExW(0, L"WlHints", L"fgd", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 90, 90, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(!SetForegroundWindow(d));
    for (int i = 0; i < 60 && hints(d, 5) < 1; i++) pump_for(50);
    CHECK(hints(d, 5) == 1);
    hints(f, 12);
    DestroyWindow(d);
    DestroyWindow(a); DestroyWindow(b); DestroyWindow(c);
    pump_for(50);
}
/* A compositor that refuses a fullscreen request (a KWin window rule): Titania asked for fullscreen (a window
 * covering its monitor) and no configure in that state comes. Once the compositor has answered the request (its
 * wl_display.sync, or 500 ms), its configures apply again: the user's resize is honoured (bug, review 138 F2: every
 * configure in the other state was dropped as stale for good, so maximize/resize/unfullscreen never applied). */
static void test_fs_refused(void)
{
    BOOL (WINAPI *ptr)(HWND, int, int, UINT, BOOL, UINT) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPointer");
    CHECK(ptr || !test_hooks_on());
    if (!ptr) return;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND f = CreateWindowExW(0, L"WlHints", L"fsrefused", WS_POPUP | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump_for(300);
    if (!ptr(f, 1, 0, 5, FALSE, 0)) { DestroyWindow(f); return; }   /* no Wayland backend */
    CHECK(SetWindowPos(f, NULL, 0, 0, sw, sh, SWP_NOZORDER));   /* fullscreen asked for; the compositor ignores it */
    pump_for(200);
    RECT r; GetWindowRect(f, &r);
    CHECK(r.left == 0 && r.top == 0 && r.right == sw && r.bottom == sh);
    BOOL sent = FALSE;   /* the user resizes the (floating) window: the compositor's sized floating configure */
    for (int i = 0; i < 200 && !(sent = ptr(f, 400, 300, 6, FALSE, 4)); i++) pump_for(10);
    CHECK(sent);
    pump_for(100);
    RECT c; GetClientRect(f, &c);
    CHECK(c.right == 400 && c.bottom == 300);
    ptr(f, 0, 0, 5, FALSE, 0);
    DestroyWindow(f);
    HWND nb = CreateWindowExW(WS_EX_TOOLWINDOW, L"STATIC", L"", WS_CHILD, 0, 0, 10, 10, win, NULL, NULL, NULL);
    CHECK(!ptr(nb, 400, 300, 6, FALSE, 4));   /* a child: no backend, nothing sent */
    DestroyWindow(nb);
    pump_for(100);
}

/* minimized state (bug 282, BattleBit: Unity minimized itself on alt-tab and stayed so when the user came back,
 * drawing nothing). ShowWindow keeps WS_MINIMIZE and IsIconic in step and sends WM_SIZE on a change;
 * SW_SHOWNORMAL restores a minimized window; the compositor's keyboard focus on a minimized window restores it
 * (WM_SYSCOMMAND SC_RESTORE before WM_ACTIVATEAPP, as Windows' shell does) */
static struct { UINT m; WPARAM wp; LPARAM lp; } mlog[64];
static int nmlog;
static LRESULT CALLBACK min_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if ((m == WM_SIZE || m == WM_SYSCOMMAND || m == WM_ACTIVATEAPP || m == WM_ACTIVATE) && nmlog < 64) { mlog[nmlog].m = m; mlog[nmlog].wp = wp; mlog[nmlog].lp = lp; nmlog++; }
    return DefWindowProcW(h, m, wp, lp);
}
static int mlog_find(UINT m, WPARAM wp, int from) { for (int i = from; i < nmlog; i++) if (mlog[i].m == m && (wp == (WPARAM)-1 || mlog[i].wp == wp)) return i; return -1; }
static void test_minimize(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = min_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"WlHintsMin";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"WlHintsMin", L"min", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    pump_for(200);
    CHECK(!IsIconic(h) && !(GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE));
    nmlog = 0;
    ShowWindow(h, SW_MINIMIZE);
    CHECK(IsIconic(h) && (GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE));
    int i = mlog_find(WM_SIZE, SIZE_MINIMIZED, 0);
    CHECK(i >= 0 && mlog[i].lp == 0);   /* a minimized window's client area is empty */
    CHECK(ShowWindow(h, SW_MINIMIZE) && mlog_find(WM_SIZE, (WPARAM)-1, i + 1) < 0);   /* no change, no WM_SIZE */
    nmlog = 0;
    ShowWindow(h, SW_SHOWNORMAL);
    CHECK(!IsIconic(h) && !(GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE));
    i = mlog_find(WM_SIZE, SIZE_RESTORED, 0);
    CHECK(i >= 0 && LOWORD(mlog[i].lp) > 0 && HIWORD(mlog[i].lp) > 0);
    ShowWindow(h, SW_SHOWMINNOACTIVE);
    CHECK(IsIconic(h));
    ShowWindow(h, SW_SHOWDEFAULT);
    CHECK(!IsIconic(h));
    ShowWindow(h, SW_SHOWMINIMIZED);
    ShowWindow(h, SW_SHOW);   /* shows it as it is */
    CHECK(IsIconic(h));
    /* (without a Wayland surface only: a quick unmaximize commits the old size before the compositor's configure,
     * which Weston ends the connection for; open item of bug 282, not this test's subject) */
    if (!hints || hints(h, 10) < 0) {
        ShowWindow(h, SW_SHOWMAXIMIZED);
        CHECK(!IsIconic(h) && IsZoomed(h));
        ShowWindow(h, SW_MINIMIZE);
        ShowWindow(h, SW_RESTORE);   /* back to maximized, the state before the minimize */
        CHECK(!IsIconic(h) && IsZoomed(h));
        ShowWindow(h, SW_RESTORE);
        CHECK(!IsIconic(h) && !IsZoomed(h));
    } else ShowWindow(h, SW_RESTORE);
    /* the compositor's focus: leave while minimized, then enter (the user picks the window again) */
    ShowWindow(h, SW_MINIMIZE);
    pump_for(50);
    nmlog = 0;
    if (!hints || hints(h, 11) < 0) { CHECK(hints || !test_hooks_on()); printf("SKIP minimized window refocused: no Wayland surface or no test hooks\n"); }
    else {
        pump_for(50);
        i = mlog_find(WM_ACTIVATE, (WPARAM)-1, 0);
        CHECK(i >= 0 && LOWORD(mlog[i].wp) == WA_INACTIVE && HIWORD(mlog[i].wp) == 1);   /* fMinimized */
        nmlog = 0;
        hints(h, 12);
        pump_for(100);
        int sc = mlog_find(WM_SYSCOMMAND, SC_RESTORE, 0), sz = mlog_find(WM_SIZE, SIZE_RESTORED, 0);
        int app = mlog_find(WM_ACTIVATEAPP, TRUE, 0), act = mlog_find(WM_ACTIVATE, (WPARAM)-1, 0);
        CHECK(sc >= 0 && sz > sc && app > sz && act > app);
        CHECK(act >= 0 && LOWORD(mlog[act].wp) == WA_ACTIVE && HIWORD(mlog[act].wp) == 0);
        CHECK(!IsIconic(h) && !(GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE));
        /* focus on a window that is not minimized: no SC_RESTORE */
        hints(h, 11); pump_for(50); nmlog = 0;
        hints(h, 12); pump_for(100);
        CHECK(mlog_find(WM_SYSCOMMAND, (WPARAM)-1, 0) < 0 && mlog_find(WM_ACTIVATEAPP, TRUE, 0) >= 0);
    }
    DestroyWindow(h);
}

/* Base-DLL in-image .text thunk A<->W recognition (x64 + i386): CallWindowProcW/A with
 * GetProcAddress(ntdll/user32, NtdllDefWindowProc_A/W | NtdllDialogWndProc_A/W | DefWindowProcA/W |
 * DefDlgProcA/W | DefMDIChildProcA/W) must translate text identically to Windows */
static void test_base_dll_defproc_xlate(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    CHECK(nt && u32);
    if (!nt || !u32) return;
    WNDPROC ntDefA = (WNDPROC)GetProcAddress(nt, "NtdllDefWindowProc_A");
    WNDPROC ntDefW = (WNDPROC)GetProcAddress(nt, "NtdllDefWindowProc_W");
    WNDPROC ntDlgA = (WNDPROC)GetProcAddress(nt, "NtdllDialogWndProc_A");
    WNDPROC ntDlgW = (WNDPROC)GetProcAddress(nt, "NtdllDialogWndProc_W");
    WNDPROC uDefA = (WNDPROC)GetProcAddress(u32, "DefWindowProcA");
    WNDPROC uDefW = (WNDPROC)GetProcAddress(u32, "DefWindowProcW");
    WNDPROC uDlgA = (WNDPROC)GetProcAddress(u32, "DefDlgProcA");
    WNDPROC uDlgW = (WNDPROC)GetProcAddress(u32, "DefDlgProcW");
    WNDPROC uMdiA = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcA");
    WNDPROC uMdiW = (WNDPROC)GetProcAddress(u32, "DefMDIChildProcW");
    CHECK(ntDefA && ntDefW && ntDlgA && ntDlgW && uDefA && uDefW && uDlgA && uDlgW && uMdiA && uMdiW);
    HWND dlg = CreateWindowExW(0, L"#32770", L"init", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(dlg != NULL);
    if (!dlg) return;
    WNDPROC ansi_procs[5] = { ntDefA, ntDlgA, uDefA, uDlgA, uMdiA };
    WNDPROC wide_procs[5] = { ntDefW, ntDlgW, uDefW, uDlgW, uMdiW };
    /* Win11 26100 (run17/p16_sweep209:468-475, own-tests/classified.tsv:24245-24246): raw Def*ProcA/W
     * addresses run in their own A/W kind under CallWindowProcA/W with no translation. */
    static const char raw_ok[] = "ok\xE9!\0";
    for (int i = 0; i < 5; i++) {
        WCHAR title[32] = { 0 };
        if (ansi_procs[i]) {
            CallWindowProcA(ansi_procs[i], dlg, WM_SETTEXT, 0, (LPARAM)"ok\xE9!");
            CHECK(GetWindowTextW(dlg, title, 32) == 4 &&
                  title[0] == L'o' && title[1] == L'k' && title[2] == 0x00E9 && title[3] == L'!');
            memset(title, 0, sizeof title);
            CallWindowProcW(ansi_procs[i], dlg, WM_SETTEXT, 0, (LPARAM)L"caf\x00E9");
            CHECK(GetWindowTextW(dlg, title, 32) == 1 && title[0] == L'c');
        }
        memset(title, 0, sizeof title);
        if (wide_procs[i]) {
            CallWindowProcW(wide_procs[i], dlg, WM_SETTEXT, 0, (LPARAM)L"caf\x00E9");
            CHECK(GetWindowTextW(dlg, title, 32) == 4 &&
                  title[0] == L'c' && title[1] == L'a' && title[2] == L'f' && title[3] == 0x00E9);
            memset(title, 0, sizeof title);
            CallWindowProcA(wide_procs[i], dlg, WM_SETTEXT, 0, (LPARAM)raw_ok);
            CHECK(GetWindowTextW(dlg, title, 32) == 2 && title[0] == 0x6B6F && title[1] == 0x21E9);
        }
    }
    {
        WCHAR title[32] = { 0 };
        SendMessageA(dlg, WM_SETTEXT, 0, (LPARAM)"ok\xE9!");
        CHECK(GetWindowTextW(dlg, title, 32) == 4 &&
              title[0] == L'o' && title[1] == L'k' && title[2] == 0x00E9 && title[3] == L'!');
    }
    DestroyWindow(dlg);
}

int main(int argc, char **argv)
{
    BOOL wayland = argc > 1 && !strcmp(argv[1], "wayland"), content = argc > 1 && !strcmp(argv[1], "content"), inhibit = argc > 1 && !strcmp(argv[1], "inhibit");
    BOOL proto = argc > 1 && !strcmp(argv[1], "proto"), glptr = argc > 1 && !strcmp(argv[1], "glptr");
    HMODULE u = GetModuleHandleW(L"user32.dll");
    fake = (fake_t)GetProcAddress(u, "TitaniaWlTestFakePointer");
    warps = (warps_t)GetProcAddress(u, "TitaniaWlTestWarps");
    hints = (hints_t)GetProcAddress(u, "TitaniaWlTestHints");
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"WlHints"; wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    if (argc > 1 && !strcmp(argv[1], "childtok")) return hints ? hints(NULL, 0x41) : -1;
    if (argc > 2 && !strcmp(argv[1], "startup")) {   /* first: any window would take the token */
        if (!hints || hints(NULL, 0x41) < 0) { printf("FAIL: TITANIA_TEST_HOOKS=1 is needed\n"); return 1; }
        test_startup_token(atoi(argv[2]));
        DestroyWindow(win);
        if (fails) { printf("%d failures\n", fails); return 1; }
        printf("WLHINTS OK\n");
        return 0;
    }
    test_cursor_api();
    test_base_dll_defproc_xlate();
    test_owner_api();
    test_icon_messages();
    test_flash();
    test_foreground();
    test_minimize();
    if (content) {   /* only the content type (run with each TITANIA_CONTENT_TYPE) */
        if (!hints || hints(NULL, 0) != -1) { printf("FAIL: TITANIA_TEST_HOOKS=1 is needed\n"); return 1; }
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
        pump_for(300);
        test_content_type();
    } else if (inhibit) {   /* only the shortcuts inhibitor (run with each TITANIA_INHIBIT_SHORTCUTS) */
        if (!hints || hints(NULL, 0) != -1) { printf("FAIL: TITANIA_TEST_HOOKS=1 is needed\n"); return 1; }
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
        pump_for(300);
        test_inhibit();
    } else if (glptr) {   /* the pointer on a content-surface window (run with and without TITANIA_TEST_NO_POINTER_WARP) */
        char nw[4] = "";
        GetEnvironmentVariableA("TITANIA_TEST_NO_POINTER_WARP", nw, sizeof nw);
        if (!fake || !warps || warps(NULL, NULL) < 0) { printf("FAIL: TITANIA_TEST_HOOKS=1 is needed\n"); return 1; }
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
        pump_for(300);
        if (!fake(0, 50, 50)) printf("SKIP content-surface pointer: the compositor has no fake input (KWin)\n");
        else test_gl_pointer(nw[0] == '1');
    } else if (proto) {   /* WAYLAND_DEBUG=1 ... | tests/wlproto.py */
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
        pump_for(300);
        test_proto_reshow();
        test_proto_owned();
        test_proto_popups();
        test_proto_cursor();
    } else if (wayland) {
        if (!fake || !warps || warps(NULL, NULL) < 0) { printf("FAIL: TITANIA_TEST_HOOKS=1 is needed\n"); return 1; }
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
        pump_for(500);
        SetForegroundWindow(win);
        /* a hidden cursor moved by the application locks the pointer: on a seat without a pointer
         * (KWin's virtual backend before the fake input makes one) the lock request carried a NULL
         * wl_pointer, a marshalling error that closed the Wayland connection (the process exited) */
        ShowCursor(FALSE);
        CHECK(SetCursorPos(300, 200) && pos_is(300, 200));
        CHECK(SetCursorPos(310, 210) && pos_is(310, 210));
        pump_for(200);
        ShowCursor(TRUE);
        pump_for(100);
        test_mousemove();
        test_warp();
        if (fake(0, 100, 100)) test_cursor_constraints(win, FALSE);   /* (a pointer: KWin's fake input) */
        test_content_type();
        test_inhibit();
        test_icon_wayland();
        test_dialog();
        test_foreground_wayland();
        test_wayland_popup_lifecycle();
        /* Deadlock SetWindowLong(strip WS_CAPTION) -> SetWindowPos(no SWP_FRAMECHANGED) WM_SIZE + fullscreen check */
        {
            int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
            HWND d = CreateWindowExW(0, L"WlHints", L"deadlockfs_wl", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, 0, 0, sw, sh, NULL, NULL, wc.hInstance, NULL);
            ShowWindow(d, SW_SHOW);
            last_size_hwnd = NULL; last_size_w = last_size_h = size_msgs = 0;
            SetWindowLongW(d, GWL_STYLE, WS_POPUP | WS_VISIBLE);
            CHECK(SetWindowPos(d, NULL, 0, 0, sw, sh, SWP_NOZORDER));
            CHECK(last_size_hwnd == d && last_size_w == sw && last_size_h == sh && size_msgs > 0);
            pump_for(400);
            RECT cr; GetClientRect(d, &cr);
            CHECK(cr.right == sw && cr.bottom == sh);
            DestroyWindow(d);
        }
    } else {
        win = CreateWindowExW(0, L"WlHints", L"wlhints", WS_POPUP | WS_VISIBLE, 100, 100, 200, 150, NULL, NULL, wc.hInstance, NULL);
        pump_for(100);
        test_mousemove();
        if (warps && warps(NULL, NULL) >= 0) { test_no_backend(); test_dead_pointer_window(); test_fs_refused(); }
        /* Headless check of SetWindowLong(strip WS_CAPTION) -> SetWindowPos(no SWP_FRAMECHANGED) -> WM_SIZE */
        {
            int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
            HWND d = CreateWindowExW(0, L"WlHints", L"deadlockfs_hl", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, 0, 0, sw, sh, NULL, NULL, wc.hInstance, NULL);
            ShowWindow(d, SW_SHOW);
            last_size_hwnd = NULL; last_size_w = last_size_h = size_msgs = 0;
            SetWindowLongW(d, GWL_STYLE, WS_POPUP | WS_VISIBLE);
            CHECK(SetWindowPos(d, NULL, 0, 0, sw, sh, SWP_NOZORDER));
            CHECK(last_size_hwnd == d && last_size_w == sw && last_size_h == sh && size_msgs > 0);
            RECT cr; GetClientRect(d, &cr);
            CHECK(cr.right == sw && cr.bottom == sh);
            DestroyWindow(d);
        }
    }
    DestroyWindow(win);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WLHINTS OK\n");
    return 0;
}
