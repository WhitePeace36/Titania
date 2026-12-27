/*
 * Wave 977: Deep Audit #9 Workstreams B + C regression tests:
 *  1. SHFileOperationA/W & SHFreeNameMappings: FO_DELETE ignores pTo; single-NUL before guard page fails cleanly.
 *  2. StrRetToBufW: STRRET_OFFSET past PIDL cb, non-NUL STRRET_CSTR[260] at guard page, bad STRRET_WSTR.
 *  3. printf family: positional arg > 100 returns -1/EINVAL, huge width/precision returns -1/ENOMEM without abort.
 *  4. freopen/fprintf concurrent stress on shared FILE* under FLock.
 *  5. SetPropW / SetTimer vs DestroyWindow concurrent TOCTOU stress.
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int failures = 0;
#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { printf("FAIL: " msg "\n", ##__VA_ARGS__); failures++; } \
} while (0)

static void *alloc_guarded(size_t *page_out)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t pg = si.dwPageSize ? si.dwPageSize : 4096;
    char *p = (char *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + pg, pg, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    *page_out = pg;
    return p;
}

static void test_shell_fileop(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathA");
    snprintf(path, sizeof path, "%sw977_del_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create temp file");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    /* FO_DELETE with garbage pTo must ignore pTo and succeed */
    char from[MAX_PATH + 2];
    memset(from, 0, sizeof from);
    strcpy(from, path);
    SHFILEOPSTRUCTA opa;
    memset(&opa, 0, sizeof opa);
    opa.wFunc = FO_DELETE;
    opa.pFrom = from;
    opa.pTo = (LPCSTR)(uintptr_t)0xDEADBEEF;
    opa.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    int r = SHFileOperationA(&opa);
    CHECK(r == 0, "SHFileOperationA FO_DELETE with garbage pTo returned %d", r);
    CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES, "temp file deleted");

    /* Single-NUL string right before PAGE_NOACCESS guard page must return ERROR_INVALID_PARAMETER */
    size_t pg = 0;
    char *mem = (char *)alloc_guarded(&pg);
    CHECK(mem != NULL, "alloc_guarded");
    if (mem) {
        WCHAR *wstr = (WCHAR *)(mem + pg - 4 * sizeof(WCHAR));
        wstr[0] = L'C'; wstr[1] = L':'; wstr[2] = L'x'; wstr[3] = 0; /* only single NUL before guard page */
        SHFILEOPSTRUCTW opw;
        memset(&opw, 0, sizeof opw);
        opw.wFunc = FO_DELETE;
        opw.pFrom = wstr;
        opw.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        r = SHFileOperationW(&opw);
        CHECK(r == ERROR_INVALID_PARAMETER, "SHFileOperationW single-NUL guard returned %d", r);

        char *astr = mem + pg - 4;
        astr[0] = 'C'; astr[1] = ':'; astr[2] = 'x'; astr[3] = 0; /* single NUL before guard page */
        memset(&opa, 0, sizeof opa);
        opa.wFunc = FO_DELETE;
        opa.pFrom = astr;
        opa.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        r = SHFileOperationA(&opa);
        CHECK(r == ERROR_INVALID_PARAMETER, "SHFileOperationA single-NUL guard returned %d", r);

        /* Unreadable SHFILEOPSTRUCT / SHFreeNameMappings */
        r = SHFileOperationW((SHFILEOPSTRUCTW *)(mem + pg));
        CHECK(r == ERROR_INVALID_PARAMETER, "SHFileOperationW bad op returned %d", r);
        SHFreeNameMappings(mem + pg);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

static void test_strret(void)
{
    size_t pg = 0;
    char *mem = (char *)alloc_guarded(&pg);
    CHECK(mem != NULL, "alloc_guarded strret");
    if (!mem) return;

    /* 1. STRRET_OFFSET past PIDL cb (with guard page right after PIDL) */
    BYTE *pidl = (BYTE *)(mem + pg - 16);
    memset(pidl, 0, 16);
    *(USHORT *)pidl = 16; /* cb = 16 */
    memcpy(pidl + 2, "0123456789abcd", 14); /* non-NUL-terminated within cb */

    STRRET sr;
    WCHAR buf[300];
    memset(&sr, 0, sizeof sr);
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 100; /* past cb == 16 and into guard page */
    buf[0] = L'X';
    HRESULT hr = StrRetToBufW(&sr, (LPCITEMIDLIST)pidl, buf, 300);
    CHECK(hr == E_FAIL && buf[0] == 0, "STRRET_OFFSET past cb hr=0x%08lx", (unsigned long)hr);

    /* Non-NUL-terminated string inside PIDL cb must stop at cb - uOffset */
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 2;
    hr = StrRetToBufW(&sr, (LPCITEMIDLIST)pidl, buf, 300);
    CHECK(hr == S_OK && wcscmp(buf, L"0123456789abcd") == 0, "STRRET_OFFSET bounded by cb hr=0x%08lx", (unsigned long)hr);

    /* 2. Non-NUL-terminated STRRET_CSTR[260] flush against guard page */
    STRRET *gsr = (STRRET *)(mem + pg - sizeof(STRRET));
    gsr->uType = STRRET_CSTR;
    memset(gsr->cStr, 'A', sizeof(gsr->cStr)); /* 260 'A's, no NUL */
    hr = StrRetToBufW(gsr, NULL, buf, 300);
    CHECK(hr == S_OK && wcslen(buf) == 260 && buf[0] == L'A' && buf[259] == L'A',
          "STRRET_CSTR non-NUL 260 hr=0x%08lx len=%zu", (unsigned long)hr, wcslen(buf));

    /* 3. Bad sr pointer & bad STRRET_WSTR pOleStr */
    hr = StrRetToBufW((STRRET *)(mem + pg), NULL, buf, 300);
    CHECK(hr == E_FAIL, "bad sr ptr hr=0x%08lx", (unsigned long)hr);
    memset(&sr, 0, sizeof sr);
    sr.uType = STRRET_WSTR;
    sr.pOleStr = (LPWSTR)(mem + pg);
    hr = StrRetToBufW(&sr, NULL, buf, 300);
    CHECK(hr == E_FAIL, "bad STRRET_WSTR ole ptr hr=0x%08lx", (unsigned long)hr);

    VirtualFree(mem, 0, MEM_RELEASE);
}

typedef int (__cdecl *sprintf_p_fn)(char *, size_t, const char *, ...);
typedef int (__cdecl *snprintf_fn)(char *, size_t, const char *, ...);
typedef int *(__cdecl *errno_fn)(void);
typedef void (__cdecl *iph_fn)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef iph_fn (__cdecl *set_iph_fn)(iph_fn);

static void __cdecl noop_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned int d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
}

static void test_printf_bounds(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt");
    if (!crt) return;
    sprintf_p_fn p_sprintf_p = (sprintf_p_fn)GetProcAddress(crt, "_sprintf_p");
    snprintf_fn p_snprintf = (snprintf_fn)GetProcAddress(crt, "snprintf");
    errno_fn p_errno = (errno_fn)GetProcAddress(crt, "_errno");
    set_iph_fn p_set_iph = (set_iph_fn)GetProcAddress(crt, "_set_invalid_parameter_handler");
    CHECK(p_sprintf_p && p_snprintf && p_errno, "msvcrt printf exports");
    if (!p_sprintf_p || !p_snprintf || !p_errno) return;

    iph_fn prev = p_set_iph ? p_set_iph(noop_iph) : NULL;

    char buf[32];
    *p_errno() = 0;
    int r = p_sprintf_p(buf, sizeof buf, "%2000000000$d", 1);
    CHECK(r == -1 && *p_errno() == EINVAL, "_sprintf_p huge positional r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_sprintf_p(buf, sizeof buf, "%101$d", 1);
    CHECK(r == -1 && *p_errno() == EINVAL, "_sprintf_p 101 positional r=%d errno=%d", r, *p_errno());

    /* No artificial MAX_OUT cap (0cfae4378): bounded snprintf uses O(n) storage and returns full C99/Win11 count */
    ULONGLONG t0 = GetTickCount64();
    *p_errno() = 0;
    r = p_snprintf(buf, 16, "%2000000000d", 1);
    CHECK(r == 2000000000 && *p_errno() == 0 && memcmp(buf, "               ", 15) == 0 && buf[15] == 0,
          "snprintf huge width r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(buf, 16, "%.2000000000d", 1);
    CHECK(r == 2000000000 && *p_errno() == 0 && memcmp(buf, "000000000000000", 15) == 0 && buf[15] == 0,
          "snprintf huge int prec r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(buf, 16, "%.2000000000f", 1.0);
    CHECK(r == 2000000002 && *p_errno() == 0 && memcmp(buf, "1.0000000000000", 15) == 0 && buf[15] == 0,
          "snprintf huge float prec r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(NULL, 0, "%.*d", 64 << 20, -1);
    CHECK(r == (64 << 20) + 1 && *p_errno() == 0, "snprintf boundary prefix+prec r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(NULL, 0, "%*d%d", 2147483647, 1, 2);
    CHECK(r == -1 && *p_errno() == ENOMEM, "snprintf INT_MAX overflow r=%d errno=%d", r, *p_errno());
    CHECK(GetTickCount64() - t0 < 1000, "snprintf huge widths must be O(n) memory and fast");

    /* Normal snprintf(NULL, 0, ...) count query and %.2000000000s on short string still work */
    r = p_snprintf(NULL, 0, "%d %s", 42, "ok");
    CHECK(r == 5, "snprintf NULL,0 count r=%d", r);
    r = p_snprintf(buf, sizeof buf, "%.2000000000s", "hi");
    CHECK(r == 2 && strcmp(buf, "hi") == 0, "snprintf huge %%s prec r=%d buf=%s", r, buf);

    if (p_set_iph) p_set_iph(prev);
}

typedef FILE *(__cdecl *fopen_fn)(const char *, const char *);
typedef FILE *(__cdecl *freopen_fn)(const char *, const char *, FILE *);
typedef int (__cdecl *fprintf_fn)(FILE *, const char *, ...);
typedef int (__cdecl *fclose_fn)(FILE *);

struct freopen_ctx {
    FILE *fp;
    char path1[MAX_PATH];
    char path2[MAX_PATH];
    volatile LONG stop;
    freopen_fn p_freopen;
    fprintf_fn p_fprintf;
};

static DWORD WINAPI freopen_writer_thread(LPVOID arg)
{
    struct freopen_ctx *c = (struct freopen_ctx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 2000; i++) {
        c->p_fprintf(c->fp, "line %d\n", i);
    }
    return 0;
}

static void test_freopen_race(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    fopen_fn p_fopen = (fopen_fn)GetProcAddress(crt, "fopen");
    freopen_fn p_freopen = (freopen_fn)GetProcAddress(crt, "freopen");
    fprintf_fn p_fprintf = (fprintf_fn)GetProcAddress(crt, "fprintf");
    fclose_fn p_fclose = (fclose_fn)GetProcAddress(crt, "fclose");
    CHECK(p_fopen && p_freopen && p_fprintf && p_fclose, "msvcrt file exports");
    if (!p_fopen || !p_freopen || !p_fprintf || !p_fclose) return;

    struct freopen_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    char tmpdir[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(ctx.path1, sizeof ctx.path1, "%sw977_fr1_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(ctx.path2, sizeof ctx.path2, "%sw977_fr2_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    ctx.p_freopen = p_freopen;
    ctx.p_fprintf = p_fprintf;
    ctx.fp = p_fopen(ctx.path1, "w");
    CHECK(ctx.fp != NULL, "fopen temp");
    if (!ctx.fp) return;

    HANDLE th = CreateThread(NULL, 0, freopen_writer_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread freopen");
    int ok = 0;
    for (int i = 0; i < 150; i++) {
        FILE *r = p_freopen((i & 1) ? ctx.path1 : ctx.path2, "w", ctx.fp);
        if (r == ctx.fp) ok++;
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(ok == 150, "freopen succeeded %d/150", ok);
    p_fclose(ctx.fp);
    DeleteFileA(ctx.path1);
    DeleteFileA(ctx.path2);
}

struct wnd_race_ctx {
    volatile LONG_PTR hwnd;
    volatile LONG stop;
};

static DWORD WINAPI wnd_racer_thread(LPVOID arg)
{
    struct wnd_race_ctx *c = (struct wnd_race_ctx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID *)&c->hwnd, NULL, NULL);
        if (!h) { Sleep(0); continue; }
        SetPropW(h, L"W977Prop", (HANDLE)(uintptr_t)(i + 1));
        SetPropW(h, (LPCWSTR)(uintptr_t)0xC001, (HANDLE)(uintptr_t)(i + 1));
        SetTimer(h, 1, 50, NULL);
    }
    return 0;
}

static void test_wnd_destroy_race(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W977RaceCls";
    RegisterClassW(&wc);

    struct wnd_race_ctx ctx = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, wnd_racer_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread wnd_racer");

    int created = 0;
    for (int i = 0; i < 150; i++) {
        HWND h = CreateWindowExW(0, L"W977RaceCls", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
        if (!h) continue;
        created++;
        InterlockedExchangePointer((PVOID *)&ctx.hwnd, h);
        Sleep(0);
        DestroyWindow(h);
        InterlockedExchangePointer((PVOID *)&ctx.hwnd, NULL);
        /* After DestroyWindow, SetPropW & SetTimer on the dead HWND must fail */
        CHECK(!SetPropW(h, L"W977Dead", (HANDLE)1), "SetPropW on dead hwnd");
        CHECK(SetTimer(h, 2, 50, NULL) == 0, "SetTimer on dead hwnd");
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(created == 150, "created %d/150 windows", created);
}

int main(void)
{
    test_shell_fileop();
    test_strret();
    test_printf_bounds();
    test_freopen_race();
    test_wnd_destroy_race();
    if (failures) {
        printf("WAVE_977 FAIL (%d)\n", failures);
        return 1;
    }
    printf("WAVE_977 OK\n");
    return 0;
}
