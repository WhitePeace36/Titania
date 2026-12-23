/* OpenGL and the picture on the screen.
 *   test_gl_picture_1440.exe current    what a failing wglMakeCurrent does to the current context, as recorded on Windows 11
 *                                       (sweep112 q1440.wgl.*, x64 and x86; bug: the old context stayed in every case)
 *   test_gl_picture_1440.exe interval   on a compositor: SwapBuffers with swap interval n takes n refreshes of the monitor
 *                                       (bug: 100 ms for each frame, 9 a second, where the window's own surface gets no frame callbacks) */
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static HWND window(DWORD style)
{
    return CreateWindowExW(0, L"glpic", L"glpic", style, 0, 0, 160, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
}
static const PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32, .cDepthBits = 24, .cStencilBits = 8 };
static const PIXELFORMATDESCRIPTOR pfd2 = { sizeof pfd2, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 32 };

static void current(void)
{
    enum { OLD, ASKED, NONE };
    HWND w[4];
    HDC dc[4], mem = CreateCompatibleDC(NULL);
    for (int i = 0; i < 4; i++) { w[i] = window(WS_OVERLAPPEDWINDOW); dc[i] = GetDC(w[i]); }
    int fmt = ChoosePixelFormat(dc[0], &pfd), fmt2 = ChoosePixelFormat(dc[0], &pfd2);
    CHECK(fmt && fmt2 && fmt != fmt2, "%d %d", fmt, fmt2);
    CHECK(SetPixelFormat(dc[0], fmt, &pfd) && SetPixelFormat(dc[2], fmt2, &pfd2) && SetPixelFormat(dc[3], fmt, &pfd), "%lu", GetLastError());   /* dc[1]: none */
    HGLRC rc = wglCreateContext(dc[0]), deleted = wglCreateContext(dc[0]);
    CHECK(rc && deleted && wglDeleteContext(deleted), "%lu", GetLastError());
    const struct { const char *name; HDC dc; HGLRC rc; BOOL ok; DWORD err; int after; } t[] = {
        { "dc_without_format", dc[1], rc, FALSE, ERROR_INVALID_PIXEL_FORMAT, OLD },
        { "dc_null", NULL, rc, FALSE, ERROR_INVALID_HANDLE, OLD },
        { "dc_bad", (HDC)0x1234, rc, FALSE, ERROR_INVALID_HANDLE, OLD },
        { "dc_other_format", dc[2], rc, FALSE, ERROR_INVALID_PIXEL_FORMAT, NONE },
        { "dc_same_format", dc[3], rc, TRUE, 0xdeadbeef, ASKED },
        { "rc_bad", dc[0], (HGLRC)0x1234, FALSE, ERROR_INVALID_HANDLE, NONE },
        { "rc_deleted", dc[0], deleted, FALSE, ERROR_INVALID_HANDLE, NONE },
        { "rc_null_dc_bad", (HDC)0x1234, NULL, TRUE, 0xdeadbeef, NONE },
        { "both_null", NULL, NULL, TRUE, 0xdeadbeef, NONE },
        { "dc_memory", mem, rc, FALSE, ERROR_INVALID_PIXEL_FORMAT, OLD },
    };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        CHECK(wglMakeCurrent(dc[0], rc), "%s: before: %lu", t[i].name, GetLastError());
        SetLastError(0xdeadbeef);
        BOOL ok = wglMakeCurrent(t[i].dc, t[i].rc);
        DWORD err = GetLastError();
        CHECK(ok == t[i].ok && err == t[i].err, "%s: %d %lu", t[i].name, ok, err);
        HGLRC want_rc = t[i].after == NONE ? NULL : rc;
        HDC want_dc = t[i].after == NONE ? NULL : t[i].after == ASKED ? t[i].dc : dc[0];
        CHECK(wglGetCurrentContext() == want_rc && wglGetCurrentDC() == want_dc, "%s: context %p dc %p", t[i].name, (void *)wglGetCurrentContext(), (void *)wglGetCurrentDC());
    }
    /* current_window_destroyed */
    CHECK(wglMakeCurrent(dc[0], rc), "%lu", GetLastError());
    DestroyWindow(w[0]);
    CHECK(wglGetCurrentContext() == rc, "DestroyWindow took the context");
    SetLastError(0xdeadbeef);
    BOOL ok = wglMakeCurrent(dc[0], rc);
    CHECK(!ok && GetLastError() == ERROR_TRANSFORM_NOT_SUPPORTED && wglGetCurrentContext() == rc, "destroyed window: %d %lu", ok, GetLastError());
    CHECK(wglMakeCurrent(NULL, NULL) && wglDeleteContext(rc), "%lu", GetLastError());
}

#pragma pack(push, 1)
typedef struct { UINT32 cbSize; UINT32 rate[2]; ULONGLONG period; UINT32 compose[2]; ULONGLONG vblank, refresh; BYTE rest[292 - 44]; } TIMING;
#pragma pack(pop)
static HRESULT (WINAPI *timing)(HWND, TIMING *);
static ULONGLONG refreshes(void) { TIMING t = { sizeof t }; HRESULT hr = timing(NULL, &t); CHECK(hr == S_OK, "%lx", hr); return t.refresh; }
static int by_value(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

static void interval(void)
{
    timing = (void *)GetProcAddress(LoadLibraryW(L"dwmapi.dll"), "DwmGetCompositionTimingInfo");
    HWND w = window(WS_POPUP | WS_VISIBLE);
    HDC dc = GetDC(w);
    CHECK(SetPixelFormat(dc, ChoosePixelFormat(dc, &pfd), &pfd), "%lu", GetLastError());
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    BOOL (WINAPI *set)(int) = (void *)wglGetProcAddress("wglSwapIntervalEXT");
    CHECK(set != NULL, "no wglSwapIntervalEXT");
    if (fails) return;
    static const struct { int n, swaps; } t[] = { { 2, 7 }, { 3, 5 }, { -3, 5 }, { 4, 5 }, { 8, 3 } };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        int took[8];
        CHECK(set(t[i].n), "%lu", GetLastError());
        for (int k = 0; k < 3; k++) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); SwapBuffers(dc); }   /* (the window is on the screen, the interval counts) */
        ULONGLONG last = refreshes();
        for (int k = 0; k < t[i].swaps; k++) {
            CHECK(SwapBuffers(dc), "%lu", GetLastError());
            ULONGLONG now = refreshes();
            took[k] = (int)(now - last); last = now;
        }
        qsort(took, t[i].swaps, sizeof took[0], by_value);   /* (the middle one: a loaded computer may delay some of them) */
        int n = abs(t[i].n), mid = took[t[i].swaps / 2];
        printf("interval %d: %d refreshes a frame\n", t[i].n, mid);
        CHECK(mid == n, "interval %d: %d refreshes a frame", t[i].n, mid);
    }
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); ReleaseDC(w, dc); DestroyWindow(w);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSW wc = { .style = CS_OWNDC, .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"glpic" };
    RegisterClassW(&wc);
    if (argc > 1 && !strcmp(argv[1], "interval")) interval();
    else current();
    if (!fails) printf("GL PICTURE OK\n");
    return fails != 0;
}
