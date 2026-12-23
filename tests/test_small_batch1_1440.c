/* Wave 1440, small batch 1. Every part runs alone: test_small_batch1_1440.exe [title];
 * without a name: all parts that need neither a compositor (title) nor tests/addr_first_change.sh (addr).
 *  title    a window title of more than 4 KB in UTF-8 does not end the process; GetWindowText returns all of it
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <iphlpapi.h>
#include <dwrite.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d %s: ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static WCHAR g_tmp[MAX_PATH];
static const WCHAR *in_tmp(const WCHAR *name)
{
    static WCHAR b[4][MAX_PATH]; static int k;
    WCHAR *r = b[k++ & 3];
    _snwprintf(r, MAX_PATH, L"%ls\\%ls", g_tmp, name);
    return r;
}
static void make_file(const WCHAR *f)
{
    HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%ls: %lu", f, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ---- title */
static void pump(DWORD ms)
{
    for (DWORD end = GetTickCount() + ms; (LONG)(end - GetTickCount()) > 0; Sleep(5))
        for (MSG m; PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); ) DispatchMessageW(&m);
}
static void title_is(HWND w, const WCHAR *t, int n)
{
    static WCHAR got[40000];
    CHECK(GetWindowTextLengthW(w) == n, "length %d, not %d", GetWindowTextLengthW(w), n);
    CHECK(GetWindowTextW(w, got, 40000) == n && !memcmp(got, t, n * sizeof *t), "GetWindowText lost a part of the title");
}
static void part_title(void)
{
    static WCHAR t[40000];
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"SmallBatch1Title" };
    RegisterClassW(&wc);
    /* the title a window has before it is shown goes to the compositor with the window */
    for (int i = 0; i < 5000; i++) t[i] = 0x4E2D;
    t[5000] = 0;
    HWND w = CreateWindowExW(0, wc.lpszClassName, t, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindow %lu", GetLastError());
    ShowWindow(w, SW_SHOW); pump(150);
    title_is(w, t, 5000);
    for (int i = 0; i < 32000; i++) t[i] = 'x';
    t[32000] = 0;
    CHECK(SetWindowTextW(w, t), "SetWindowText %lu", GetLastError());
    pump(50); title_is(w, t, 32000);
    /* characters of 3 and 4 bytes, the cut at each of their bytes */
    for (int lead = 0; lead < 4; lead++) for (int wide = 0; wide < 2; wide++) {
        int n = 0;
        while (n < lead) t[n++] = 'a';
        while (n < 3000) { if (wide) { t[n++] = 0xD83D; t[n++] = 0xDE00; } else t[n++] = 0x4E2D; }
        t[n] = 0;
        CHECK(SetWindowTextW(w, t), "SetWindowText %lu", GetLastError());
        pump(20); title_is(w, t, n);
    }
    ShowWindow(w, SW_HIDE); pump(50); ShowWindow(w, SW_SHOW); pump(150);   /* a new role object takes the title again */
    CHECK(SetWindowTextW(w, L"short"), "SetWindowText %lu", GetLastError());
    pump(50); title_is(w, L"short", 5);
    DestroyWindow(w); pump(50);
}

int main(void)
{
    int argc; WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    static const struct { const WCHAR *name; void (*fn)(void); } parts[] = {
        { L"title", part_title },
    };
    const WCHAR *only = argc > 1 ? argv[1] : NULL;
    WCHAR base[MAX_PATH]; int ran = 0;
    GetTempPathW(MAX_PATH, base);
    _snwprintf(g_tmp, MAX_PATH, L"%lssb1_%lu", base, GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);
    for (int i = 0; i < (int)(sizeof parts / sizeof *parts); i++) {
        if (only ? wcscmp(only, parts[i].name) : !wcscmp(parts[i].name, L"title")) continue;
        parts[i].fn(); ran++;
        printf("%ls: %s\n", parts[i].name, fails ? "failed" : "ok"); fflush(stdout);
    }
    RemoveDirectoryW(g_tmp);
    if (!ran) { printf("unknown part\n"); return 2; }
    if (!fails) printf("TEST_SMALL_BATCH1_1440 OK\n");
    return fails != 0;
}
