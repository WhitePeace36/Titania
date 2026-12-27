/* Sweep-125 Wave 5 (S125-OPEN-2, 9, 18, 23) + avifil32 AVISave* RIFF 256-stream bound regression tests. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [test_s125_w5_k32e_dpi_1440.c:%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SENTINEL_ERR 0x13572468u

/* S125-OPEN-2 (S125-RP-05): ExpandEnvironmentStringsForUserW/A expands against CreateEnvironmentBlock(token, FALSE) */
static void test_s125_open_2_expand_env_for_user(void)
{
    typedef BOOL (WINAPI *fw_t)(HANDLE, const WCHAR *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fa_t)(HANDLE, const char *, char *, DWORD);
    HMODULE ue = LoadLibraryA("userenv.dll");
    CHECK(ue != NULL, "LoadLibrary(userenv.dll) err=%lu", GetLastError());
    if (!ue) return;
    fw_t fw = (fw_t)GetProcAddress(ue, "ExpandEnvironmentStringsForUserW");
    fa_t fa = (fa_t)GetProcAddress(ue, "ExpandEnvironmentStringsForUserA");
    CHECK(fw != NULL && fa != NULL, "ExpandEnvironmentStringsForUserW/A exports");
    if (!fw || !fa) { FreeLibrary(ue); return; }

    CHECK(SetEnvironmentVariableW(L"S125_W5_CUSTOM_VAR", L"hello_w5") != 0, "SetEnvironmentVariableW");
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &tok) != 0 && tok != NULL,
          "OpenProcessToken err=%lu", GetLastError());

    WCHAR wb[MAX_PATH * 2];
    char ab[MAX_PATH * 2];

    /* 1. Process-local custom var stays literal (NULL token and real token), LastError == 203 */
    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"%S125_W5_CUSTOM_VAR%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
          !wcscmp(wb, L"%S125_W5_CUSTOM_VAR%") && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "W(NULL, custom) err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(fa(NULL, "%S125_W5_CUSTOM_VAR%", ab, (DWORD)sizeof ab) &&
          !strcmp(ab, "%S125_W5_CUSTOM_VAR%") && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "A(NULL, custom) err=%lu", GetLastError());
    if (tok) {
        SetLastError(SENTINEL_ERR);
        CHECK(fw(tok, L"%S125_W5_CUSTOM_VAR%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
              !wcscmp(wb, L"%S125_W5_CUSTOM_VAR%") && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
              "W(tok, custom) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(fa(tok, "%S125_W5_CUSTOM_VAR%", ab, (DWORD)sizeof ab) &&
              !strcmp(ab, "%S125_W5_CUSTOM_VAR%") && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
              "A(tok, custom) err=%lu", GetLastError());
    }

    /* 2. System vars expand (case-insensitive) + adjacent unmatched-then-matched '%' */
    WCHAR sysroot[MAX_PATH] = { 0 };
    UINT srn = GetSystemWindowsDirectoryW(sysroot, MAX_PATH);
    CHECK(srn > 0 && srn < MAX_PATH, "GetSystemWindowsDirectoryW");

    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"%SystemRoot%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
          !_wcsicmp(wb, sysroot) && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "W(NULL, SystemRoot) err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"%systemroot%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
          !_wcsicmp(wb, sysroot) && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "W(NULL, lowercase systemroot) err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"%NOPE%SystemRoot%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
          wcsncmp(wb, L"%NOPE", 5) == 0 && !_wcsicmp(wb + 5, sysroot),
          "W(NULL, adjacent percent)");
    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"%%SystemRoot%%", wb, (DWORD)(sizeof wb / sizeof wb[0])) &&
          wb[0] == L'%' && wb[wcslen(wb) - 1] == L'%' && wcslen(wb) == srn + 2,
          "W(NULL, double percent)");
    SetLastError(SENTINEL_ERR);
    CHECK(fa(NULL, "%SystemRoot%", ab, (DWORD)sizeof ab) &&
          ab[0] && ab[0] != '%' && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "A(NULL, SystemRoot) err=%lu", GetLastError());

    /* 3. Empty string, exact fit, undersized buffer, bogus token, NULL args, PAGE_NOACCESS */
    SetLastError(SENTINEL_ERR);
    CHECK(fw(NULL, L"", wb, 1) && wb[0] == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "W empty size=1");
    SetLastError(SENTINEL_ERR);
    CHECK(!fw(NULL, L"", wb, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "W empty size=0 err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(fa(NULL, "", ab, 1) && ab[0] == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "A empty size=1");
    SetLastError(SENTINEL_ERR);
    CHECK(!fa(NULL, "", ab, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "A empty size=0 err=%lu", GetLastError());

    SetLastError(SENTINEL_ERR);
    CHECK(!fw(NULL, L"abcdef", wb, 6) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "W small err=%lu", GetLastError());
    CHECK(fw(NULL, L"abcdef", wb, 7) && !wcscmp(wb, L"abcdef"), "W exact");
    SetLastError(SENTINEL_ERR);
    CHECK(!fa(NULL, "abcdef", ab, 6) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "A small err=%lu", GetLastError());
    CHECK(fa(NULL, "abcdef", ab, 7) && !strcmp(ab, "abcdef"), "A exact");

    SetLastError(SENTINEL_ERR);
    CHECK(!fw((HANDLE)(ULONG_PTR)0x12345, L"hi", wb, 16) && GetLastError() == ERROR_INVALID_HANDLE,
          "W bad token err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!fa((HANDLE)(ULONG_PTR)0x12345, "hi", ab, 16) && GetLastError() == ERROR_INVALID_HANDLE,
          "A bad token err=%lu", GetLastError());

    SetLastError(SENTINEL_ERR);
    CHECK(!fw(NULL, NULL, wb, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "W NULL src");
    SetLastError(SENTINEL_ERR);
    CHECK(!fw(NULL, L"hi", NULL, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "W NULL dst");
    SetLastError(SENTINEL_ERR);
    CHECK(!fa(NULL, NULL, ab, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "A NULL src");
    SetLastError(SENTINEL_ERR);
    CHECK(!fa(NULL, "hi", NULL, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "A NULL dst");

    void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (na) {
        SetLastError(SENTINEL_ERR);
        CHECK(!fw(NULL, (const WCHAR *)na, wb, 16) && GetLastError() == ERROR_NOACCESS, "W noaccess src err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!fw(NULL, L"hi", (WCHAR *)na, 16) && GetLastError() == ERROR_NOACCESS, "W noaccess dst err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!fa(NULL, (const char *)na, ab, 16) && GetLastError() == ERROR_NOACCESS, "A noaccess src err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!fa(NULL, "hi", (char *)na, 16) && GetLastError() == ERROR_NOACCESS, "A noaccess dst err=%lu", GetLastError());
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* 4. >64 KiB string (no artificial length cap) */
    const size_t pad = 70000;
    WCHAR *big_in_w = (WCHAR *)malloc((pad + 32) * sizeof(WCHAR));
    WCHAR *big_out_w = (WCHAR *)malloc((pad + MAX_PATH + 32) * sizeof(WCHAR));
    char *big_in_a = (char *)malloc(pad + 32);
    char *big_out_a = (char *)malloc(pad + MAX_PATH + 32);
    if (big_in_w && big_out_w && big_in_a && big_out_a) {
        for (size_t i = 0; i < pad; i++) { big_in_w[i] = L'Z'; big_in_a[i] = 'Z'; }
        wcscpy(big_in_w + pad, L"%SystemRoot%");
        strcpy(big_in_a + pad, "%SystemRoot%");
        SetLastError(SENTINEL_ERR);
        CHECK(fw(NULL, big_in_w, big_out_w, (DWORD)(pad + MAX_PATH + 32)) &&
              big_out_w[0] == L'Z' && !_wcsicmp(big_out_w + pad, sysroot) &&
              GetLastError() == ERROR_ENVVAR_NOT_FOUND,
              "W >64KiB expand err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(fa(NULL, big_in_a, big_out_a, (DWORD)(pad + MAX_PATH + 32)) &&
              big_out_a[0] == 'Z' && big_out_a[pad] != '%' && big_out_a[pad] != 0 &&
              GetLastError() == ERROR_ENVVAR_NOT_FOUND,
              "A >64KiB expand err=%lu", GetLastError());
    }
    free(big_in_w); free(big_out_w); free(big_in_a); free(big_out_a);

    SetEnvironmentVariableW(L"S125_W5_CUSTOM_VAR", NULL);
    if (tok) CloseHandle(tok);
    FreeLibrary(ue);
}

/* S125-OPEN-9 (S125-RP-15): Module32, Thread32, Heap32List reject oversized dwSize with ERROR_BAD_LENGTH (24) */
static void test_s125_open_9_toolhelp_siblings(void)
{
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD | TH32CS_SNAPHEAPLIST, GetCurrentProcessId());
    CHECK(h != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot err=%lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    struct { MODULEENTRY32W e; BYTE pad[16]; } mw;
    struct { MODULEENTRY32  e; BYTE pad[16]; } ma;
    struct { THREADENTRY32  e; BYTE pad[16]; } te;
    struct { HEAPLIST32     e; BYTE pad[16]; } hl;

    /* Module32FirstW / Module32NextW */
    memset(&mw, 0, sizeof mw);
    mw.e.dwSize = sizeof mw.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32FirstW(h, &mw.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32FirstW +4 err=%lu", GetLastError());
    mw.e.dwSize = sizeof mw.e - 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32FirstW(h, &mw.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32FirstW -4 err=%lu", GetLastError());
    mw.e.dwSize = sizeof mw.e;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32FirstW(INVALID_HANDLE_VALUE, &mw.e) && GetLastError() == ERROR_INVALID_HANDLE, "Module32FirstW bad h err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32FirstW(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Module32FirstW NULL err=%lu", GetLastError());
    CHECK(Module32FirstW(h, &mw.e) != 0, "Module32FirstW exact err=%lu", GetLastError());
    mw.e.dwSize = sizeof mw.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32NextW(h, &mw.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32NextW +4 err=%lu", GetLastError());

    /* Module32First / Module32Next (A) */
    memset(&ma, 0, sizeof ma);
    ma.e.dwSize = sizeof ma.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32First(h, &ma.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32First +4 err=%lu", GetLastError());
    ma.e.dwSize = sizeof ma.e - 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32First(h, &ma.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32First -4 err=%lu", GetLastError());
    ma.e.dwSize = sizeof ma.e;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32First(INVALID_HANDLE_VALUE, &ma.e) && GetLastError() == ERROR_INVALID_HANDLE, "Module32First bad h err=%lu", GetLastError());
    CHECK(Module32First(h, &ma.e) != 0, "Module32First exact err=%lu", GetLastError());
    ma.e.dwSize = sizeof ma.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Module32Next(h, &ma.e) && GetLastError() == ERROR_BAD_LENGTH, "Module32Next +4 err=%lu", GetLastError());

    /* Thread32First / Thread32Next */
    memset(&te, 0, sizeof te);
    te.e.dwSize = sizeof te.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Thread32First(h, &te.e) && GetLastError() == ERROR_BAD_LENGTH, "Thread32First +4 err=%lu", GetLastError());
    te.e.dwSize = sizeof te.e - 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Thread32First(h, &te.e) && GetLastError() == ERROR_BAD_LENGTH, "Thread32First -4 err=%lu", GetLastError());
    te.e.dwSize = sizeof te.e;
    SetLastError(SENTINEL_ERR);
    CHECK(!Thread32First(INVALID_HANDLE_VALUE, &te.e) && GetLastError() == ERROR_INVALID_HANDLE, "Thread32First bad h err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!Thread32First(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Thread32First NULL err=%lu", GetLastError());
    CHECK(Thread32First(h, &te.e) != 0, "Thread32First exact err=%lu", GetLastError());
    te.e.dwSize = sizeof te.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Thread32Next(h, &te.e) && GetLastError() == ERROR_BAD_LENGTH, "Thread32Next +4 err=%lu", GetLastError());

    /* Heap32ListFirst / Heap32ListNext */
    memset(&hl, 0, sizeof hl);
    hl.e.dwSize = sizeof hl.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Heap32ListFirst(h, &hl.e) && GetLastError() == ERROR_BAD_LENGTH, "Heap32ListFirst +4 err=%lu", GetLastError());
    hl.e.dwSize = sizeof hl.e - 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Heap32ListFirst(h, &hl.e) && GetLastError() == ERROR_BAD_LENGTH, "Heap32ListFirst -4 err=%lu", GetLastError());
    hl.e.dwSize = sizeof hl.e;
    SetLastError(SENTINEL_ERR);
    CHECK(!Heap32ListFirst(INVALID_HANDLE_VALUE, &hl.e) && GetLastError() == ERROR_INVALID_HANDLE, "Heap32ListFirst bad h err=%lu", GetLastError());
    SetLastError(SENTINEL_ERR);
    CHECK(!Heap32ListFirst(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Heap32ListFirst NULL err=%lu", GetLastError());
    CHECK(Heap32ListFirst(h, &hl.e) != 0, "Heap32ListFirst exact err=%lu", GetLastError());
    hl.e.dwSize = sizeof hl.e + 4;
    SetLastError(SENTINEL_ERR);
    CHECK(!Heap32ListNext(h, &hl.e) && GetLastError() == ERROR_BAD_LENGTH, "Heap32ListNext +4 err=%lu", GetLastError());

    CloseHandle(h);
}

/* S125-OPEN-18 (S125-WO-49): MemoryResourceNotification access rights & INVALID_HANDLE_VALUE */
static void test_s125_open_18_memory_resource_notif(void)
{
    HANDLE lo = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    HANDLE hi = CreateMemoryResourceNotification(HighMemoryResourceNotification);
    CHECK(lo != NULL && hi != NULL, "CreateMemoryResourceNotification lo/hi");

    SetLastError(SENTINEL_ERR);
    CHECK(CreateMemoryResourceNotification((MEMORY_RESOURCE_NOTIFICATION_TYPE)2) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "bad type 2 err=%lu", GetLastError());

    if (lo && hi) {
        BOOL st = 99;
        CHECK(QueryMemoryResourceNotification(lo, &st) && (st == 0 || st == 1), "Query(lo) st=%d", st);
        DWORD wr = WaitForSingleObject(lo, 0);
        CHECK(wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT, "WaitForSingleObject(lo, 0) wr=%lu", wr);

        /* Must NOT grant EVENT_MODIFY_STATE */
        SetLastError(SENTINEL_ERR);
        CHECK(!SetEvent(lo) && GetLastError() == ERROR_ACCESS_DENIED, "SetEvent(lo) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!ResetEvent(lo) && GetLastError() == ERROR_ACCESS_DENIED, "ResetEvent(lo) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!PulseEvent(lo) && GetLastError() == ERROR_ACCESS_DENIED, "PulseEvent(lo) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!SetEvent(hi) && GetLastError() == ERROR_ACCESS_DENIED, "SetEvent(hi) err=%lu", GetLastError());

        /* NULL, INVALID_HANDLE_VALUE, NULL state, unwritable state */
        SetLastError(SENTINEL_ERR);
        CHECK(!QueryMemoryResourceNotification(NULL, &st) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Query(NULL) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!QueryMemoryResourceNotification(INVALID_HANDLE_VALUE, &st) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Query(INVALID_HANDLE_VALUE) err=%lu", GetLastError());
        SetLastError(SENTINEL_ERR);
        CHECK(!QueryMemoryResourceNotification(lo, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "Query(lo, NULL) err=%lu", GetLastError());

        void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (na) {
            SetLastError(SENTINEL_ERR);
            CHECK(!QueryMemoryResourceNotification(lo, (BOOL *)na) && GetLastError() == ERROR_NOACCESS,
                  "Query(lo, noaccess) err=%lu", GetLastError());
            VirtualFree(na, 0, MEM_RELEASE);
        }
    }

    /* Ordinary signaled event still works and preserves LastError */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        BOOL st = 99;
        SetLastError(SENTINEL_ERR);
        CHECK(QueryMemoryResourceNotification(ev, &st) && st == 1 && GetLastError() == SENTINEL_ERR,
              "Query(ev) st=%d err=%lu", st, GetLastError());
        CloseHandle(ev);
    }

    if (lo) CloseHandle(lo);
    if (hi) CloseHandle(hi);
}

/* S125-OPEN-23 (S125-WO-63): MulDiv INT_MIN overflow -> -1 + x86 c==INT_MIN -> -1 */
static void test_s125_open_23_muldiv(void)
{
    /* Zero divisor */
    CHECK(MulDiv(1, 1, 0) == -1, "MulDiv(1,1,0)");
    CHECK(MulDiv(0, 0, 0) == -1, "MulDiv(0,0,0)");

    /* Half away from zero */
    CHECK(MulDiv(1, 1, 2) == 1, "MulDiv(1,1,2)");
    CHECK(MulDiv(-1, 1, 2) == -1, "MulDiv(-1,1,2)");
    CHECK(MulDiv(1, 1, -2) == -1, "MulDiv(1,1,-2)");
    CHECK(MulDiv(-1, -1, 2) == 1, "MulDiv(-1,-1,2)");
    CHECK(MulDiv(3, 1, 2) == 2, "MulDiv(3,1,2)");
    CHECK(MulDiv(-3, 1, 2) == -2, "MulDiv(-3,1,2)");

    /* INT_MIN result is ALWAYS overflow (-1) on Win11 26100 */
    CHECK(MulDiv(INT_MIN, 1, 1) == -1, "MulDiv(INT_MIN,1,1)=%d", MulDiv(INT_MIN, 1, 1));
    CHECK(MulDiv(INT_MIN, -1, -1) == -1, "MulDiv(INT_MIN,-1,-1)=%d", MulDiv(INT_MIN, -1, -1));
    CHECK(MulDiv(INT_MIN, 1, -1) == -1, "MulDiv(INT_MIN,1,-1)=%d", MulDiv(INT_MIN, 1, -1));
    CHECK(MulDiv(INT_MIN, 2, 2) == -1, "MulDiv(INT_MIN,2,2)=%d", MulDiv(INT_MIN, 2, 2));
    CHECK(MulDiv(INT_MIN, INT_MIN, INT_MIN) == -1, "MulDiv(INT_MIN,INT_MIN,INT_MIN)=%d", MulDiv(INT_MIN, INT_MIN, INT_MIN));

    /* Arch-specific c == INT_MIN */
#ifdef _WIN64
    CHECK(MulDiv(1, 1, INT_MIN) == 0, "x64 MulDiv(1,1,INT_MIN)=%d", MulDiv(1, 1, INT_MIN));
#else
    CHECK(MulDiv(1, 1, INT_MIN) == -1, "x86 MulDiv(1,1,INT_MIN)=%d", MulDiv(1, 1, INT_MIN));
#endif

    /* Valid boundaries & overflow */
    CHECK(MulDiv(0x40000001, 2, 1) == -1, "MulDiv overflow");
    CHECK(MulDiv(INT_MAX, INT_MAX, INT_MAX) == INT_MAX, "MulDiv(INT_MAX,INT_MAX,INT_MAX)");
    CHECK(MulDiv(-INT_MAX, 1, 1) == -INT_MAX, "MulDiv(-INT_MAX,1,1)");
    CHECK(MulDiv(0, INT_MIN, -1) == 0, "MulDiv(0,INT_MIN,-1)");
}

/* avifil32 AVISaveVW/VA/W/A RIFF 256-stream wire-format upper bound -> AVIERR_INTERNAL */
static void test_avisave_riff_stream_limit(void)
{
    typedef HRESULT (WINAPI *save_vw_t)(const WCHAR *, const GUID *, void *, int, void **, void **);
    typedef HRESULT (WINAPI *save_va_t)(const char  *, const GUID *, void *, int, void **, void **);
    typedef HRESULT (__cdecl *save_w_t)(const WCHAR *, const GUID *, void *, int, void *, void *, ...);
    typedef HRESULT (__cdecl *save_a_t)(const char  *, const GUID *, void *, int, void *, void *, ...);

    HMODULE ha = LoadLibraryA("avifil32.dll");
    CHECK(ha != NULL, "LoadLibrary(avifil32.dll) err=%lu", GetLastError());
    if (!ha) return;

    save_vw_t pVW = (save_vw_t)GetProcAddress(ha, "AVISaveVW");
    save_va_t pVA = (save_va_t)GetProcAddress(ha, "AVISaveVA");
    save_w_t  pW  = (save_w_t)GetProcAddress(ha, "AVISaveW");
    save_a_t  pA  = (save_a_t)GetProcAddress(ha, "AVISaveA");
    CHECK(pVW && pVA && pW && pA, "AVISave* exports");
    if (!pVW || !pVA || !pW || !pA) { FreeLibrary(ha); return; }

    const HRESULT AVIERR_INTERNAL_V   = (HRESULT)0x80044068u;
    const HRESULT AVIERR_BADPARAM_V   = (HRESULT)0x8004406Au;
    const HRESULT REGDB_E_CLASSNOTREG_V = (HRESULT)0x80040154u;
    GUID bogus = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };

    /* > 256 streams and negative nStreams -> AVIERR_INTERNAL on all 4 entry points */
    CHECK(pVW(L"", &bogus, NULL, 257, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVW(257)");
    CHECK(pVW(L"", &bogus, NULL, 0x7F55AA55, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVW(huge)");
    CHECK(pVW(L"", &bogus, NULL, -1, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVW(-1)");

    CHECK(pVA("", &bogus, NULL, 257, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVA(257)");
    CHECK(pVA("", &bogus, NULL, 0x7F55AA55, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVA(huge)");
    CHECK(pVA("", &bogus, NULL, -1, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveVA(-1)");

    CHECK(pW(L"x.avi", &bogus, NULL, 257, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveW(257)");
    CHECK(pW(L"x.avi", &bogus, NULL, 0x7F55AA55, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveW(huge)");
    CHECK(pW(L"x.avi", &bogus, NULL, -1, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveW(-1)");

    CHECK(pA("x.avi", &bogus, NULL, 257, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveA(257)");
    CHECK(pA("x.avi", &bogus, NULL, 0x7F55AA55, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveA(huge)");
    CHECK(pA("x.avi", &bogus, NULL, -1, NULL, NULL) == AVIERR_INTERNAL_V, "AVISaveA(-1)");

    /* 65 and 256 are within the RIFF 256-stream limit -> reach CLSID check (REGDB_E_CLASSNOTREG) */
    CHECK(pVW(L"x.avi", &bogus, NULL, 65, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveVW(65)");
    CHECK(pVW(L"x.avi", &bogus, NULL, 256, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveVW(256)");
    CHECK(pVA("x.avi", &bogus, NULL, 65, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveVA(65)");
    CHECK(pVA("x.avi", &bogus, NULL, 256, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveVA(256)");
    CHECK(pW(L"x.avi", &bogus, NULL, 65, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveW(65)");
    CHECK(pW(L"x.avi", &bogus, NULL, 256, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveW(256)");
    CHECK(pA("x.avi", &bogus, NULL, 65, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveA(65)");
    CHECK(pA("x.avi", &bogus, NULL, 256, NULL, NULL) == REGDB_E_CLASSNOTREG_V, "AVISaveA(256)");

    /* nStreams == 0 -> AVIERR_BADPARAM */
    CHECK(pVW(L"x.avi", NULL, NULL, 0, NULL, NULL) == AVIERR_BADPARAM_V, "AVISaveVW(0)");
    CHECK(pVA("x.avi", NULL, NULL, 0, NULL, NULL) == AVIERR_BADPARAM_V, "AVISaveVA(0)");
    CHECK(pW(L"x.avi", NULL, NULL, 0, NULL, NULL) == AVIERR_BADPARAM_V, "AVISaveW(0)");
    CHECK(pA("x.avi", NULL, NULL, 0, NULL, NULL) == AVIERR_BADPARAM_V, "AVISaveA(0)");

    FreeLibrary(ha);
}

int main(void)
{
    test_s125_open_2_expand_env_for_user();
    test_s125_open_9_toolhelp_siblings();
    test_s125_open_18_memory_resource_notif();
    test_s125_open_23_muldiv();
    test_avisave_riff_stream_limit();

    if (g_fail) {
        printf("TEST_S125_W5_K32E_DPI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S125_W5_K32E_DPI_1440 OK\n");
    return 0;
}
