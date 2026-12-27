/*
 * Focused regression tests for Push 156 golden-reds fixes:
 *   - normaliz.cpp: NormalizeString size-query (!dstlen || !dst) must not probe src when srclen > 0,
 *     while srclen < 0 and non-query (dst && dstlen > 0) keep strict ERROR_NOACCESS probing.
 *   - profile.cpp: GetPrivateProfileStructW checks key existence & length (ERROR_BAD_LENGTH)
 *     before probing data writability (ERROR_NOACCESS), while matching entries still probe data.
 *   - seh32.cpp / seh.cpp: nested VEH call-stack fiber switches (depths 0/1/2 in all combinations)
 *     preserve exact handler nesting and reader-stripe refcount cleanup.
 */
#include <windows.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

typedef int (WINAPI *pNormalizeString_t)(int, const WCHAR *, int, WCHAR *, int);

static void test_normaliz(void *noaccess)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNormalizeString_t pNorm = (pNormalizeString_t)(void *)GetProcAddress(k32, "NormalizeString");
    CHECK(pNorm != NULL, "NormalizeString export missing");
    if (!pNorm) return;

    WCHAR ndst[32];

    /* 1) Huge srclen estimate query (dst == NULL, dstlen == 0) -> INT_MAX, gle == 0 */
    SetLastError(0x1234);
    int est = pNorm(1 /* NormalizationC */, L"abc", 0x72000000, NULL, 0);
    CHECK(est == INT_MAX && GetLastError() == 0, "huge query est=%d gle=%lu", est, (unsigned long)GetLastError());

    /* 2) Explicit srclen > 0 with unreadable src on query paths never dereferences src */
    SetLastError(0x1234);
    est = pNorm(1, (const WCHAR *)noaccess, 4, NULL, 0);
    CHECK(est >= 4 && GetLastError() == 0, "noaccess NULL query est=%d gle=%lu", est, (unsigned long)GetLastError());

    SetLastError(0x1234);
    est = pNorm(1, (const WCHAR *)noaccess, 4, ndst, 0);
    CHECK(est >= 4 && GetLastError() == 0, "noaccess dstlen=0 query est=%d gle=%lu", est, (unsigned long)GetLastError());

    /* 3) Non-query (dst && dstlen > 0) still probes src -> ERROR_NOACCESS */
    SetLastError(0);
    est = pNorm(1, (const WCHAR *)noaccess, 4, ndst, 32);
    CHECK(est == 0 && GetLastError() == ERROR_NOACCESS, "noaccess non-query est=%d gle=%lu", est, (unsigned long)GetLastError());

    SetLastError(0);
    est = pNorm(1, L"abc", 0x72000000, ndst, 32);
    CHECK(est == 0 && GetLastError() == ERROR_NOACCESS, "huge non-query est=%d gle=%lu", est, (unsigned long)GetLastError());

    /* 4) NUL-terminated query (srclen == -1) must scan src -> ERROR_NOACCESS on unreadable src */
    SetLastError(0);
    est = pNorm(1, (const WCHAR *)noaccess, -1, NULL, 0);
    CHECK(est == 0 && GetLastError() == ERROR_NOACCESS, "noaccess -1 query est=%d gle=%lu", est, (unsigned long)GetLastError());
}

static void test_profile(void *ro_page)
{
    WCHAR ini[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH - 32, ini);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW n=%lu", (unsigned long)n);
    wcscat(ini, L"tt_gr_p156.ini");
    DeleteFileW(ini);

    const BYTE payload[4] = { 0x12, 0x34, 0x56, 0x78 };
    CHECK(WritePrivateProfileStructW(L"Sec", L"Val", (LPVOID)payload, sizeof(payload), ini),
          "WritePrivateProfileStructW gle=%lu", (unsigned long)GetLastError());

    /* 1) Missing key with huge size on small stack buffer -> ERROR_BAD_LENGTH (not ERROR_NOACCESS) */
    BYTE small_buf[8] = { 0 };
    SetLastError(0);
    CHECK(!GetPrivateProfileStructW(L"Sec", L"Missing", small_buf, 0x40000000u, ini) &&
          GetLastError() == ERROR_BAD_LENGTH,
          "missing huge gle=%lu", (unsigned long)GetLastError());

    /* 2) Existing key with mismatched size and unwritable data -> ERROR_BAD_LENGTH before write probe */
    SetLastError(0);
    CHECK(!GetPrivateProfileStructW(L"Sec", L"Val", ro_page, 8, ini) &&
          GetLastError() == ERROR_BAD_LENGTH,
          "mismatch ro gle=%lu", (unsigned long)GetLastError());

    /* 3) Existing key with matching size and unwritable data -> ERROR_NOACCESS */
    SetLastError(0);
    CHECK(!GetPrivateProfileStructW(L"Sec", L"Val", ro_page, sizeof(payload), ini) &&
          GetLastError() == ERROR_NOACCESS,
          "match ro gle=%lu", (unsigned long)GetLastError());

    /* 4) Existing key with matching size and writable data -> TRUE + exact bytes */
    BYTE got[4] = { 0 };
    CHECK(GetPrivateProfileStructW(L"Sec", L"Val", got, sizeof(got), ini) &&
          memcmp(got, payload, sizeof(payload)) == 0,
          "match valid gle=%lu", (unsigned long)GetLastError());

    DeleteFileW(ini);
}

/* Nested VEH fiber switch covering swap_veh_calls branches:
 * (2,0), (1,2), (2,1), (0,2), and clean VEH reader-stripe cleanup on RemoveVectoredExceptionHandler. */
enum { EX_A1 = 0xE1560001, EX_A2 = 0xE1560002, EX_B1 = 0xE1560003 };
static void *g_fa, *g_fb;
static volatile int g_step = 0;

static LONG CALLBACK nested_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EX_A1) {
        CHECK(g_step == 0, "EX_A1 step=%d", g_step);
        g_step = 1;
        RaiseException(EX_A2, 0, 0, NULL);
        CHECK(g_step == 6, "EX_A1 after A2 step=%d", g_step);
        g_step = 7;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EX_A2) {
        CHECK(g_step == 1, "EX_A2 step=%d", g_step);
        g_step = 2;
        SwitchToFiber(g_fb); /* A(2) -> B(0) */
        CHECK(g_step == 3, "EX_A2 resume1 step=%d", g_step);
        g_step = 4;
        SwitchToFiber(g_fb); /* A(2) -> B(1) */
        CHECK(g_step == 5, "EX_A2 resume2 step=%d", g_step);
        g_step = 6;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EX_B1) {
        CHECK(g_step == 2, "EX_B1 step=%d", g_step);
        g_step = 3;
        SwitchToFiber(g_fa); /* B(1) -> A(2) */
        CHECK(g_step == 4, "EX_B1 resume step=%d", g_step);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void WINAPI fiber_b_proc(void *p)
{
    (void)p;
    RaiseException(EX_B1, 0, 0, NULL);
    CHECK(g_step == 4, "fiber_b after EX_B1 step=%d", g_step);
    g_step = 5;
    SwitchToFiber(g_fa); /* B(0) -> A(2) */
    for (;;) SwitchToFiber(g_fa);
}

static void test_nested_veh_fiber(void)
{
    void *h = AddVectoredExceptionHandler(1, nested_veh);
    CHECK(h != NULL, "AddVectoredExceptionHandler");
    g_fa = ConvertThreadToFiber(NULL);
    g_fb = CreateFiber(0, fiber_b_proc, NULL);
    CHECK(g_fa && g_fb, "fiber setup");
    if (h && g_fa && g_fb) {
        g_step = 0;
        RaiseException(EX_A1, 0, 0, NULL);
        CHECK(g_step == 7, "final step=%d (want 7)", g_step);
    }
    if (g_fb) DeleteFiber(g_fb);
    if (g_fa) ConvertFiberToThread();
    /* RemoveVectoredExceptionHandler waits for reader stripes; leaked refcount would hang here. */
    if (h) CHECK(RemoveVectoredExceptionHandler(h) != 0, "RemoveVectoredExceptionHandler");
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess && ro_page, "VirtualAlloc fixtures");
    if (noaccess && ro_page) {
        test_normaliz(noaccess);
        test_profile(ro_page);
    }
    test_nested_veh_fiber();
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro_page)  VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_GOLDEN_REDS_P156_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_GOLDEN_REDS_P156_1440 OK\n");
    return 0;
}
