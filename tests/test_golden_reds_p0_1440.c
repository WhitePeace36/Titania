/*
 * Regression test for 3 golden bugs fixed in w1440-golden-reds-p0:
 *   1. P0 crash: tt_peek_len(s, nullptr) NULL dereference via shlwapi!SHInvokeCommand (#363)
 *   2. P1 Win11 26100 precedence: NtLockFile / NtUnlockFile validate handle before probing pointers
 *   3. P1 2 GiB alloc / i386 OOM: msvcrt_printf out_buf caps stored buffer at store_limit while counting full len
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. P0: tt_peek_len(verb, nullptr) via SHInvokeCommand (shlwapi #363)
 * ============================================================================ */
typedef struct {
    DWORD cbSize, fMask;
    HWND hwnd;
    const char *verb, *params, *dir;
    int show;
    DWORD hotkey;
    HANDLE icon;
} CMI_;

static const GUID IID_IContextMenu_ = { 0x000214e4, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static int g_cm_invokes = 0;
static char g_cm_verb[32];
static ULONG_PTR g_cm_verb_raw = 0;

typedef struct { void **vtbl; LONG refs; } MockObj;

static HRESULT WINAPI mock_qi(MockObj *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mock_ar(MockObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mock_rel(MockObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }

static HRESULT WINAPI cm_query(MockObj *o, HMENU m, UINT idx, UINT first, UINT last, UINT flags)
{
    (void)o; (void)idx; (void)last; (void)flags;
    AppendMenuA(m, MF_STRING, first + 1, "Open");
    SetMenuDefaultItem(m, first + 1, FALSE);
    return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 2);
}
static HRESULT WINAPI cm_invoke(MockObj *o, const CMI_ *ici)
{
    (void)o;
    g_cm_invokes++;
    g_cm_verb_raw = (ULONG_PTR)ici->verb;
    g_cm_verb[0] = 0;
    if ((ULONG_PTR)ici->verb >> 16) {
        strncpy(g_cm_verb, ici->verb, sizeof(g_cm_verb) - 1);
        g_cm_verb[sizeof(g_cm_verb) - 1] = 0;
    }
    return S_OK;
}
static void *g_cm_vtbl[] = { (void *)mock_qi, (void *)mock_ar, (void *)mock_rel, (void *)cm_query, (void *)cm_invoke };
static MockObj g_cm = { g_cm_vtbl, 1 };

static HRESULT WINAPI sf_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI sf_getui(MockObj *o, HWND hw, UINT n, const void **apidl, const GUID *riid, UINT *rgf, void **ppv)
{
    (void)o; (void)hw; (void)n; (void)apidl; (void)rgf;
    if (memcmp(riid, &IID_IContextMenu_, sizeof(GUID)) == 0) {
        mock_ar(&g_cm);
        *ppv = &g_cm;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static void *g_sf_vtbl[] = {
    (void *)mock_qi, (void *)mock_ar, (void *)mock_rel,
    (void *)sf_stub, (void *)sf_stub, (void *)sf_stub, (void *)sf_stub,
    (void *)sf_stub, (void *)sf_stub, (void *)sf_stub, (void *)sf_getui
};
static MockObj g_sf = { g_sf_vtbl, 1 };

static void test_peek_len_null_out(void)
{
    HMODULE shlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(shlwapi != NULL, "LoadLibrary shlwapi");
    if (!shlwapi) return;
    typedef HRESULT (WINAPI *pfn_SHInvokeCommand)(HWND, void *, const void *, const char *);
    pfn_SHInvokeCommand pInvoke = (pfn_SHInvokeCommand)(void *)GetProcAddress(shlwapi, MAKEINTRESOURCEA(363));
    CHECK(pInvoke != NULL, "shlwapi #363 missing");
    if (!pInvoke) return;

    BYTE pidl[8] = { 4, 0, 1, 2, 0, 0, 0, 0 };
    char *noaccess = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc NOACCESS");

    /* Valid string verb: exercises tt_peek_len(verb, nullptr) — crashed with SIGSEGV @ 0x0 before fix */
    g_cm_invokes = 0;
    HRESULT hr = pInvoke(NULL, &g_sf, pidl, "open");
    CHECK(hr == S_OK && g_cm_invokes == 1 && strcmp(g_cm_verb, "open") == 0,
          "SHInvokeCommand(\"open\") hr=0x%08lx invokes=%d verb=%s", (unsigned long)hr, g_cm_invokes, g_cm_verb);

    /* Unreadable string verb: tt_peek_len returns false -> E_INVALIDARG without invoking */
    hr = pInvoke(NULL, &g_sf, pidl, noaccess);
    CHECK(hr == E_INVALIDARG && g_cm_invokes == 1,
          "SHInvokeCommand(noaccess) hr=0x%08lx invokes=%d", (unsigned long)hr, g_cm_invokes);

    /* Integer verb: skips string peek */
    hr = pInvoke(NULL, &g_sf, pidl, MAKEINTRESOURCEA(2));
    CHECK(hr == S_OK && g_cm_invokes == 2 && g_cm_verb_raw == 2,
          "SHInvokeCommand(MAKEINTRESOURCEA(2)) hr=0x%08lx invokes=%d raw=%lu",
          (unsigned long)hr, g_cm_invokes, (unsigned long)g_cm_verb_raw);

    CHECK(g_cm.refs == 1 && g_sf.refs == 1, "COM ref leak cm=%ld sf=%ld", (long)g_cm.refs, (long)g_sf.refs);
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. P1: NtLockFile / NtUnlockFile handle-before-probe precedence (Win11 26100)
 * ============================================================================ */
typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef NTSTATUS_ (WINAPI *pfn_NtLockFile)(HANDLE, HANDLE, void *, void *, IOSB_ *,
    const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pfn_NtUnlockFile)(HANDLE, IOSB_ *,
    const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG);

static void test_ntlock_precedence(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtLockFile pLock = (pfn_NtLockFile)(void *)GetProcAddress(nt, "NtLockFile");
    pfn_NtUnlockFile pUnlock = (pfn_NtUnlockFile)(void *)GetProcAddress(nt, "NtUnlockFile");
    CHECK(pLock && pUnlock, "NtLockFile/NtUnlockFile missing");
    if (!pLock || !pUnlock) return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na");
    if (!ro || !na) return;

    HANDLE bad_h = (HANDLE)(uintptr_t)0xdead0;
    HANDLE pseudo_h = (HANDLE)(LONG_PTR)-1;
    HANDLE ev_h = CreateEventA(NULL, FALSE, FALSE, NULL);
    IOSB_ io = { 0 };
    LARGE_INTEGER off, len;
    off.QuadPart = 0;
    len.QuadPart = 16;

    /* Invalid handle + bad pointers -> STATUS_INVALID_HANDLE (0xC0000008), handle checked BEFORE probes */
    NTSTATUS_ st = pLock(bad_h, NULL, NULL, NULL, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0, TRUE, TRUE);
    CHECK(st == (NTSTATUS_)0xC0000008, "NtLockFile bad_h+bad_ptrs got 0x%08lx want 0xC0000008", (unsigned long)st);
    st = pUnlock(bad_h, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0);
    CHECK(st == (NTSTATUS_)0xC0000008, "NtUnlockFile bad_h+bad_ptrs got 0x%08lx want 0xC0000008", (unsigned long)st);

    /* Pseudo-handle & non-file handle + bad pointers -> STATUS_OBJECT_TYPE_MISMATCH (0xC0000024) */
    st = pLock(pseudo_h, NULL, NULL, NULL, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0, TRUE, TRUE);
    CHECK(st == (NTSTATUS_)0xC0000024, "NtLockFile pseudo_h+bad_ptrs got 0x%08lx want 0xC0000024", (unsigned long)st);
    st = pUnlock(pseudo_h, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0);
    CHECK(st == (NTSTATUS_)0xC0000024, "NtUnlockFile pseudo_h+bad_ptrs got 0x%08lx want 0xC0000024", (unsigned long)st);
    if (ev_h) {
        st = pLock(ev_h, NULL, NULL, NULL, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0, TRUE, TRUE);
        CHECK(st == (NTSTATUS_)0xC0000024, "NtLockFile ev_h+bad_ptrs got 0x%08lx want 0xC0000024", (unsigned long)st);
        st = pUnlock(ev_h, (IOSB_ *)ro, (LARGE_INTEGER *)na, (LARGE_INTEGER *)na, 0);
        CHECK(st == (NTSTATUS_)0xC0000024, "NtUnlockFile ev_h+bad_ptrs got 0x%08lx want 0xC0000024", (unsigned long)st);
        CloseHandle(ev_h);
    }

    /* Valid file handle + bad pointers -> STATUS_ACCESS_VIOLATION (0xC0000005) */
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    GetTempFileNameA(dir, "glk", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileA temp");
    if (f != INVALID_HANDLE_VALUE) {
        CHECK(pLock(f, NULL, NULL, NULL, (IOSB_ *)ro, &off, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "NtLockFile valid_h + ro io");
        CHECK(pLock(f, NULL, NULL, NULL, &io, (LARGE_INTEGER *)na, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "NtLockFile valid_h + na off");
        CHECK(pLock(f, NULL, NULL, NULL, &io, &off, (LARGE_INTEGER *)na, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "NtLockFile valid_h + na len");
        CHECK(pUnlock(f, (IOSB_ *)ro, &off, &len, 0) == (NTSTATUS_)0xC0000005,
              "NtUnlockFile valid_h + ro io");
        CHECK(pUnlock(f, &io, (LARGE_INTEGER *)na, &len, 0) == (NTSTATUS_)0xC0000005,
              "NtUnlockFile valid_h + na off");
        CHECK(pUnlock(f, &io, &off, (LARGE_INTEGER *)na, 0) == (NTSTATUS_)0xC0000005,
              "NtUnlockFile valid_h + na len");
        /* Valid lock + unlock round-trip */
        CHECK(pLock(f, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == 0, "NtLockFile ok");
        CHECK(pUnlock(f, &io, &off, &len, 0) == 0 && io.Status == 0, "NtUnlockFile ok");
        CloseHandle(f);
        DeleteFileA(path);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ============================================================================
 * 3. P1: msvcrt_printf out_buf store_limit (O(n) mem + exact count on x64/i386)
 * ============================================================================ */
typedef int (__cdecl *pfn_snprintf)(char *, size_t, const char *, ...);
typedef int (__cdecl *pfn_snwprintf)(WCHAR *, size_t, const WCHAR *, ...);
typedef int (__cdecl *pfn_snprintf_s)(char *, size_t, size_t, const char *, ...);
typedef int *(__cdecl *pfn_errno)(void);

static void test_printf_store_limit(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt");
    if (!crt) return;
    pfn_snprintf p_snprintf = (pfn_snprintf)(void *)GetProcAddress(crt, "snprintf");
    pfn_snprintf p_old_snprintf = (pfn_snprintf)(void *)GetProcAddress(crt, "_snprintf");
    pfn_snwprintf p_snwprintf = (pfn_snwprintf)(void *)GetProcAddress(crt, "_snwprintf");
    pfn_snprintf_s p_snprintf_s = (pfn_snprintf_s)(void *)GetProcAddress(crt, "_snprintf_s");
    pfn_errno p_errno = (pfn_errno)(void *)GetProcAddress(crt, "_errno");
    CHECK(p_snprintf && p_old_snprintf && p_snwprintf && p_snprintf_s && p_errno, "msvcrt printf exports");
    if (!p_snprintf || !p_old_snprintf || !p_snwprintf || !p_snprintf_s || !p_errno) return;

    char buf[16];
    WCHAR wbuf[16];
    ULONGLONG t0 = GetTickCount64();

    /* 2 GiB width / precision into 16-byte buffer must be O(16) memory & <500ms on BOTH x64 and i386 */
    *p_errno() = 0;
    memset(buf, 'X', sizeof buf);
    int r = p_snprintf(buf, sizeof buf, "%2000000000d", 1);
    CHECK(r == 2000000000 && *p_errno() == 0, "snprintf 2G width r=%d errno=%d", r, *p_errno());
    CHECK(memcmp(buf, "               ", 15) == 0 && buf[15] == 0, "snprintf 2G width buf prefix");

    /* Prefix + partial boundary crossing across store_limit */
    *p_errno() = 0;
    memset(buf, 'X', sizeof buf);
    r = p_snprintf(buf, sizeof buf, "pfx:%2000000000d", 1);
    CHECK(r == 2000000004 && *p_errno() == 0, "snprintf pfx+2G r=%d errno=%d", r, *p_errno());
    CHECK(memcmp(buf, "pfx:           ", 15) == 0 && buf[15] == 0, "snprintf pfx+2G buf=%.15s", buf);

    /* Left-justified value preserved before 2G trailing spaces */
    *p_errno() = 0;
    memset(buf, 'X', sizeof buf);
    r = p_snprintf(buf, sizeof buf, "%-2000000000d", 12345);
    CHECK(r == 2000000000 && *p_errno() == 0, "snprintf -2G r=%d errno=%d", r, *p_errno());
    CHECK(memcmp(buf, "12345          ", 15) == 0 && buf[15] == 0, "snprintf -2G buf=%.15s", buf);

    /* Huge int/float precisions */
    *p_errno() = 0;
    r = p_snprintf(buf, sizeof buf, "%.2000000000d", 1);
    CHECK(r == 2000000000 && *p_errno() == 0 && memcmp(buf, "000000000000000", 15) == 0 && buf[15] == 0,
          "snprintf .2G int r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(buf, sizeof buf, "%.2000000000f", 1.0);
    CHECK(r == 2000000002 && *p_errno() == 0 && memcmp(buf, "1.0000000000000", 15) == 0 && buf[15] == 0,
          "snprintf .2G float r=%d errno=%d", r, *p_errno());

    /* Legacy _snprintf & wide _snwprintf with 2G width into 16-elem buffers */
    *p_errno() = 0;
    memset(buf, 'X', sizeof buf);
    r = p_old_snprintf(buf, sizeof buf, "ab%-2000000000d", 7);
    CHECK(r == -1 && *p_errno() == ERANGE && memcmp(buf, "ab7             ", 16) == 0,
          "_snprintf 2G r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    for (int i = 0; i < 16; i++) wbuf[i] = L'X';
    r = p_snwprintf(wbuf, 16, L"hi%-2000000000d", 9);
    CHECK(r == -1 && *p_errno() == ERANGE && wbuf[0] == L'h' && wbuf[1] == L'i' && wbuf[2] == L'9' && wbuf[15] == L' ',
          "_snwprintf 2G r=%d errno=%d", r, *p_errno());

    /* _snprintf_s with _TRUNCATE and huge width */
    *p_errno() = 0;
    memset(buf, 'X', sizeof buf);
    r = p_snprintf_s(buf, sizeof buf, (size_t)-1, "ok:%-2000000000d", 42);
    CHECK(r == -1 && memcmp(buf, "ok:42          ", 15) == 0 && buf[15] == 0,
          "_snprintf_s _TRUNCATE 2G r=%d buf=%.15s", r, buf);

    /* Buffer larger than INLINE_CAP (512 chars / 256 wchars) exercises heap growth capped at store_limit */
    char *big = (char *)malloc(1024);
    WCHAR *wbig = (WCHAR *)malloc(512 * sizeof(WCHAR));
    CHECK(big && wbig, "malloc big/wbig");
    if (big && wbig) {
        *p_errno() = 0;
        r = p_snprintf(big, 1024, "BIG:%-2000000000d", 99);
        CHECK(r == 2000000004 && *p_errno() == 0 && memcmp(big, "BIG:99  ", 8) == 0 &&
              big[1022] == ' ' && big[1023] == 0,
              "snprintf 1024-cap heap path r=%d errno=%d", r, *p_errno());

        *p_errno() = 0;
        r = p_snwprintf(wbig, 512, L"WB:%-2000000000d", 88);
        CHECK(r == -1 && *p_errno() == ERANGE && wbig[0] == L'W' && wbig[1] == L'B' && wbig[2] == L':' &&
              wbig[3] == L'8' && wbig[4] == L'8' && wbig[511] == L' ',
              "_snwprintf 512-cap heap path r=%d errno=%d", r, *p_errno());
    }
    free(big);
    free(wbig);

    /* Count-only query (NULL, 0) and INT_MAX overflow (-1 / ENOMEM) */
    *p_errno() = 0;
    r = p_snprintf(NULL, 0, "%2000000000d", 1);
    CHECK(r == 2000000000 && *p_errno() == 0, "snprintf NULL,0 2G r=%d errno=%d", r, *p_errno());

    *p_errno() = 0;
    r = p_snprintf(buf, sizeof buf, "%*d%d", 2147483647, 1, 2);
    CHECK(r == -1 && *p_errno() == ENOMEM, "snprintf INT_MAX overflow r=%d errno=%d", r, *p_errno());

    ULONGLONG elapsed = GetTickCount64() - t0;
    CHECK(elapsed < 1000, "printf 2G suite took %llu ms (must be O(n) memory, <1000ms)", (unsigned long long)elapsed);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "peek") == 0) test_peek_len_null_out();
    if (!only || strcmp(only, "lock") == 0) test_ntlock_precedence();
    if (!only || strcmp(only, "printf") == 0) test_printf_store_limit();
    if (g_fails) {
        fprintf(stderr, "TEST_GOLDEN_REDS_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_GOLDEN_REDS_P0_1440 OK\n");
    return 0;
}
