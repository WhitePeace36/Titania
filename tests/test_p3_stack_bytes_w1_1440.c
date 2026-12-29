/* Dual-arch regression test for i386 __stdcall stack-pop arity (@N) fixes in
 * avrt (3), dbghelp (4), and powrprof (4) against Windows 11 26100. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct row { const char *dll, *name; int bytes; };
static const struct row exports_tab[] = {
    { "avrt", "AvCreateTaskIndex", 12 },
    { "avrt", "AvQueryTaskIndexValue", 8 },
    { "avrt", "AvTaskIndexYield", 12 },
    { "dbghelp", "SymGetParentWindow", 4 },
    { "dbghelp", "SymGetSourceFileTokenByTokenName", 32 },
    { "dbghelp", "SymGetSourceFileTokenByTokenNameW", 32 },
    { "dbghelp", "_EFN_DumpImage", 12 },
    { "dbghelp", "dh", 24 }, /* unchanged sibling: must stay @24 */
    { "powrprof", "PowerRestoreACDefaultIndex", 16 },
    { "powrprof", "PowerRestoreACProfileIndex", 12 },
    { "powrprof", "PowerRestoreDCDefaultIndex", 16 },
    { "powrprof", "PowerRestoreDCProfileIndex", 12 },
};

#ifdef _WIN64
static int call_zeros(void *fn, ULONG_PTR *ret)
{
    typedef ULONG_PTR (WINAPI *f_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                    ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    *ret = ((f_t)fn)(0, 0, 0, 0, 0, 0, 0, 0);
    return -1;
}
#else
static __attribute__((noinline)) int call_zeros(void *fn, ULONG_PTR *ret)
{
    int bytes;
    __asm__ volatile("movl %%esp, %%esi\n\t"
                     ".rept 20\n\tpushl $0\n\t.endr\n\t"
                     "movl %%esp, %%edi\n\t"
                     "call *%%ebx\n\t"
                     "subl %%esp, %%edi\n\t"
                     "negl %%edi\n\t"
                     "movl %%esi, %%esp"
                     : "=a"(*ret), "=D"(bytes) : "b"(fn) : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}
#endif

static void test_stack_pops(void)
{
    for (size_t i = 0; i < sizeof exports_tab / sizeof *exports_tab; i++) {
        HMODULE m = LoadLibraryA(exports_tab[i].dll);
        CHECK(m != NULL, "LoadLibraryA(%s) failed", exports_tab[i].dll);
        if (!m) continue;
        void *fn = (void *)GetProcAddress(m, exports_tab[i].name);
        CHECK(fn != NULL, "%s!%s missing", exports_tab[i].dll, exports_tab[i].name);
        if (!fn) continue;
        ULONG_PTR ret = 0;
        int bytes = call_zeros(fn, &ret);
        CHECK(bytes < 0 || bytes == exports_tab[i].bytes,
              "%s!%s popped %d bytes, expected %d", exports_tab[i].dll, exports_tab[i].name, bytes, exports_tab[i].bytes);
    }
}

static void test_avrt(void)
{
    HMODULE m = LoadLibraryA("avrt.dll");
    CHECK(m != NULL, "avrt.dll");
    if (!m) return;
    typedef HANDLE (WINAPI *pCreate)(LPCWSTR, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pQuery)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *pYield)(HANDLE, uint64_t);
    typedef BOOL (WINAPI *pRevert)(HANDLE);
    pCreate fn_create = (pCreate)(void *)GetProcAddress(m, "AvCreateTaskIndex");
    pQuery fn_query = (pQuery)(void *)GetProcAddress(m, "AvQueryTaskIndexValue");
    pYield fn_yield = (pYield)(void *)GetProcAddress(m, "AvTaskIndexYield");
    pRevert fn_revert = (pRevert)(void *)GetProcAddress(m, "AvRevertMmThreadCharacteristics");
    CHECK(fn_create && fn_query && fn_yield && fn_revert, "avrt exports");
    if (!fn_create || !fn_query || !fn_yield || !fn_revert) return;

    DWORD idx = 0, prio = 0;
    SetLastError(0);
    CHECK(fn_create(NULL, &idx, &prio) == NULL && GetLastError() == 1550 /* ERROR_INVALID_TASK_NAME */, "AvCreateTaskIndex(NULL)");
    SetLastError(0);
    CHECK(fn_create(L"Audio", NULL, &prio) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "AvCreateTaskIndex(NULL index)");

    HANDLE h = fn_create(L"Audio", &idx, &prio);
    CHECK(h != NULL && idx > 0 && prio > 0, "AvCreateTaskIndex(Audio) h=%p idx=%lu prio=%lu gle=%lu", h, (unsigned long)idx, (unsigned long)prio, (unsigned long)GetLastError());

    DWORD qval = 0xdeadbeefu;
    SetLastError(0);
    CHECK(!fn_query(NULL, &qval) && GetLastError() == ERROR_INVALID_HANDLE && qval == 0xdeadbeefu, "AvQueryTaskIndexValue(NULL)");
    if (h) {
        SetLastError(0);
        CHECK(!fn_query(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "AvQueryTaskIndexValue(h, NULL)");
        SetLastError(0);
        CHECK(!fn_query(h, &qval) && GetLastError() == ERROR_NOT_SUPPORTED && qval == 0, "AvQueryTaskIndexValue(h, &v)");

        SetLastError(0);
        CHECK(!fn_yield(NULL, 0x123456789abcdef0ULL) && GetLastError() == ERROR_INVALID_HANDLE, "AvTaskIndexYield(NULL)");
        CHECK(fn_yield(h, 0x123456789abcdef0ULL), "AvTaskIndexYield(h, by-val 64-bit deadline)");
        CHECK(fn_revert(h), "AvRevertMmThreadCharacteristics");
    }
}

static void test_dbghelp(void)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    CHECK(m != NULL, "dbghelp.dll");
    if (!m) return;
    typedef BOOL (WINAPI *pSetParent)(HWND);
    typedef BOOL (WINAPI *pGetParent)(HWND *);
    typedef BOOL (WINAPI *pTokA)(HANDLE, DWORD64, const char *, const char *, const char *, void **, DWORD *);
    typedef BOOL (WINAPI *pTokW)(HANDLE, DWORD64, const WCHAR *, const WCHAR *, const WCHAR *, void **, DWORD *);
    typedef HRESULT (WINAPI *pDump)(void *, void *, DWORD);
    pSetParent fn_set = (pSetParent)(void *)GetProcAddress(m, "SymSetParentWindow");
    pGetParent fn_get = (pGetParent)(void *)GetProcAddress(m, "SymGetParentWindow");
    pTokA fn_tok_a = (pTokA)(void *)GetProcAddress(m, "SymGetSourceFileTokenByTokenName");
    pTokW fn_tok_w = (pTokW)(void *)GetProcAddress(m, "SymGetSourceFileTokenByTokenNameW");
    pDump fn_dump = (pDump)(void *)GetProcAddress(m, "_EFN_DumpImage");
    CHECK(fn_set && fn_get && fn_tok_a && fn_tok_w && fn_dump, "dbghelp exports");
    if (!fn_set || !fn_get || !fn_tok_a || !fn_tok_w || !fn_dump) return;

    SetLastError(0);
    CHECK(!fn_get(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SymGetParentWindow(NULL)");
    HWND sentinel = (HWND)(ULONG_PTR)0x12340;
    HWND got = NULL;
    CHECK(fn_set(sentinel), "SymSetParentWindow(sentinel)");
    CHECK(fn_get(&got) && got == sentinel, "SymGetParentWindow got=%p want=%p", got, sentinel);
    CHECK(fn_set(NULL), "SymSetParentWindow(NULL)");
    CHECK(fn_get(&got) && got == NULL, "SymGetParentWindow reset got=%p", got);

    void *tok = (void *)(ULONG_PTR)1;
    DWORD sz = 99;
    SetLastError(0);
    CHECK(!fn_tok_a(GetCurrentProcess(), 0, "no_such_file.c", "tok", "params", &tok, &sz), "SymGetSourceFileTokenByTokenName");
    CHECK(tok == NULL && sz == 0, "SymGetSourceFileTokenByTokenName out zeroed");
    tok = (void *)(ULONG_PTR)1; sz = 99;
    CHECK(!fn_tok_w(GetCurrentProcess(), 0, L"no_such_file.c", L"tok", L"params", &tok, &sz), "SymGetSourceFileTokenByTokenNameW");
    CHECK(tok == NULL && sz == 0, "SymGetSourceFileTokenByTokenNameW out zeroed");

    CHECK(fn_dump(NULL, NULL, 0) == E_NOTIMPL, "_EFN_DumpImage E_NOTIMPL");
}

static void test_powrprof(void)
{
    HMODULE m = LoadLibraryA("powrprof.dll");
    CHECK(m != NULL, "powrprof.dll");
    if (!m) return;
    typedef DWORD (WINAPI *pDef)(HANDLE, const GUID *, const GUID *, const GUID *);
    typedef DWORD (WINAPI *pProf)(const GUID *, const GUID *, const GUID *);
    pDef fn_ac_def = (pDef)(void *)GetProcAddress(m, "PowerRestoreACDefaultIndex");
    pDef fn_dc_def = (pDef)(void *)GetProcAddress(m, "PowerRestoreDCDefaultIndex");
    pProf fn_ac_prof = (pProf)(void *)GetProcAddress(m, "PowerRestoreACProfileIndex");
    pProf fn_dc_prof = (pProf)(void *)GetProcAddress(m, "PowerRestoreDCProfileIndex");
    CHECK(fn_ac_def && fn_dc_def && fn_ac_prof && fn_dc_prof, "powrprof exports");
    if (!fn_ac_def || !fn_dc_def || !fn_ac_prof || !fn_dc_prof) return;

    GUID g1 = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    CHECK(fn_ac_def(NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "PowerRestoreACDefaultIndex(NULL)");
    CHECK(fn_ac_def((HANDLE)(ULONG_PTR)1, &g1, &g1, &g1) == ERROR_INVALID_PARAMETER, "PowerRestoreACDefaultIndex(non-NULL root)");
    CHECK(fn_ac_def(NULL, &g1, &g1, &g1) == ERROR_SUCCESS, "PowerRestoreACDefaultIndex(valid)");
    CHECK(fn_dc_def(NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "PowerRestoreDCDefaultIndex(NULL)");
    CHECK(fn_dc_def(NULL, &g1, &g1, &g1) == ERROR_SUCCESS, "PowerRestoreDCDefaultIndex(valid)");
    CHECK(fn_ac_prof(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "PowerRestoreACProfileIndex(NULL)");
    CHECK(fn_ac_prof(&g1, &g1, &g1) == ERROR_SUCCESS, "PowerRestoreACProfileIndex(valid)");
    CHECK(fn_dc_prof(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "PowerRestoreDCProfileIndex(NULL)");
    CHECK(fn_dc_prof(&g1, &g1, &g1) == ERROR_SUCCESS, "PowerRestoreDCProfileIndex(valid)");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_stack_pops();
    test_avrt();
    test_dbghelp();
    test_powrprof();
    if (!fails) printf("TEST_P3_STACK_BYTES_W1_1440 OK\n");
    return fails != 0;
}
