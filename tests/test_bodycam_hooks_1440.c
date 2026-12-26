/* Regression test for Bodycam (2406770) v5 EOSSDK GetProcAddress(0xe08) parity:
 *   1. Strict acyclic Win11 forward GetProcAddress hook-chaining DAG:
 *      k32!GetProcAddress (5) -> kb!GetProcAddress (4) -> kb!GetProcAddressForCaller (3)
 *      -> nt!LdrGetProcedureAddress (2) -> nt!LdrGetProcedureAddressEx (1)
 *      -> nt!LdrGetProcedureAddressForCaller (0) -> internal leaf (-1).
 *      Tests every rank individually (0xe08 + raw binary struct past leading NUL, NULL, ordinal,
 *      hModule == NULL -> PEB->ImageBaseAddress boundary, pass-through & LastError parity),
 *      all 6 ranks stacked simultaneously (exact order [5,4,3,2,1,0], zero cycles), and
 *      RtlFindExportedRoutineByName never bouncing upward.
 *   2. Sibling forward loader hook-chaining DAGs (cycle-free):
 *      - LoadLibrary{A,W,ExA,ExW} -> kb!LoadLibraryEx{A,W} -> nt!LdrLoadDll (datafile excluded)
 *      - FreeLibrary / FreeLibraryAndExitThread -> nt!LdrUnloadDll (datafile excluded)
 *      - GetModuleHandle{A,W,ExA,ExW} -> kb!GetModuleHandle{,Ex}W -> nt!LdrGetDllHandle{,Ex}
 *        and FROM_ADDRESS -> nt!RtlPcToFileHeader. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } TT_ANSI_STRING;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } TT_UNICODE_STRING;

typedef FARPROC (WINAPI *gpa_t)(HMODULE, LPCSTR);
typedef void *(WINAPI *gpafc_t)(HMODULE, LPCSTR, void *);
typedef NTSTATUS (WINAPI *ldr_gpa_t)(HMODULE, const TT_ANSI_STRING *, ULONG, void **);
typedef NTSTATUS (WINAPI *ldr_gpa_ex_t)(HMODULE, const TT_ANSI_STRING *, ULONG, void **, ULONG);
typedef NTSTATUS (WINAPI *ldr_gpa_fc_t)(HMODULE, const TT_ANSI_STRING *, ULONG, void **, ULONG, void *);
typedef void *(WINAPI *rtl_find_exp_t)(HMODULE, const char *);
typedef HMODULE (WINAPI *lla_t)(LPCSTR);
typedef HMODULE (WINAPI *llw_t)(LPCWSTR);
typedef HMODULE (WINAPI *llea_t)(LPCSTR, HANDLE, DWORD);
typedef HMODULE (WINAPI *llew_t)(LPCWSTR, HANDLE, DWORD);
typedef NTSTATUS (WINAPI *ldr_load_t)(const WCHAR *, ULONG *, const TT_UNICODE_STRING *, HMODULE *);
typedef NTSTATUS (WINAPI *ldr_unload_t)(HMODULE);
typedef BOOL (WINAPI *freel_t)(HMODULE);
typedef void (WINAPI *freel_exit_t)(HMODULE, DWORD);
typedef HMODULE (WINAPI *gmha_t)(LPCSTR);
typedef HMODULE (WINAPI *gmhw_t)(LPCWSTR);
typedef BOOL (WINAPI *gmhexa_t)(DWORD, LPCSTR, HMODULE *);
typedef BOOL (WINAPI *gmhexw_t)(DWORD, LPCWSTR, HMODULE *);
typedef NTSTATUS (WINAPI *ldr_gmh_t)(const WCHAR *, ULONG *, const TT_UNICODE_STRING *, HMODULE *);
typedef NTSTATUS (WINAPI *ldr_gmhex_t)(ULONG, const WCHAR *, ULONG *, const TT_UNICODE_STRING *, HMODULE *);
typedef void *(WINAPI *rtl_pc_hdr_t)(void *, void **);

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef struct {
    BYTE *addr;
    BYTE orig[16];
    BYTE patch[16];
    size_t len;
    DWORD old_prot;
    int patched;
} hook_t;

static int hook_install(void *target, void *detour, hook_t *h)
{
    memset(h, 0, sizeof *h);
    if (!target) return 0;
    h->addr = (BYTE *)target;
#ifdef _WIN64
    h->len = 14;
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    h->len = 5;
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)h->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    memcpy(h->patch, jmp, h->len);
    if (!VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &h->old_prot)) return 0;
    memcpy(h->orig, h->addr, h->len);
    memcpy(h->addr, h->patch, h->len);
    __builtin___clear_cache((char *)h->addr, (char *)h->addr + h->len);
    h->patched = 1;
    return 1;
}

static void hook_suspend(hook_t *h)
{
    if (!h->patched) return;
    DWORD dummy = 0;
    VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &dummy);
    memcpy(h->addr, h->orig, h->len);
    __builtin___clear_cache((char *)h->addr, (char *)h->addr + h->len);
    h->patched = 0;
}

static void hook_resume(hook_t *h)
{
    if (h->patched || !h->addr) return;
    DWORD dummy = 0;
    VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &dummy);
    memcpy(h->addr, h->patch, h->len);
    __builtin___clear_cache((char *)h->addr, (char *)h->addr + h->len);
    h->patched = 1;
}

static void hook_remove(hook_t *h)
{
    if (!h->addr) return;
    hook_suspend(h);
    DWORD dummy = 0;
    VirtualProtect(h->addr, h->len, h->old_prot, &dummy);
    h->addr = NULL;
}

typedef struct {
    uint8_t leading_nul;
    uint32_t magic;
    uint32_t out_cookie;
} eos_ipc_buf;

static const HMODULE kSentinelMod = (HMODULE)(uintptr_t)0xe08;
static const FARPROC kSentinelRet = (FARPROC)(uintptr_t)0x5150;
static const uint32_t kIpcMagic = 0x5150EAC1u;
static const uint32_t kIpcCookie = 0xCAFEBABEu;

/* Shared trace state for GetProcAddress DAG tests */
static hook_t g_hk[6]; /* 0=LdrGPAFC, 1=LdrGPAEx, 2=LdrGPA, 3=kb!GPAFC, 4=kb!GPA, 5=k32!GPA */
static int g_trace[32];
static int g_trace_n;
static int g_rank_hits[6];
static int g_intercept_mode; /* 0=passthrough, 1=intercept sentinel/null/ord/exe */
static HMODULE g_seen_mod;
static const void *g_seen_buf;
static ULONG g_seen_ord;
static void *g_seen_caller;
static int g_seen_null_name;
static int g_repatch_parent;

static void record_rank(int r)
{
    g_rank_hits[r]++;
    if (g_trace_n < 32) g_trace[g_trace_n++] = r;
}

static FARPROC WINAPI hk_r5_k32_gpa(HMODULE m, LPCSTR n)
{
    record_rank(5);
    if (g_intercept_mode && m == kSentinelMod && n) {
        eos_ipc_buf *b = (eos_ipc_buf *)(void *)n;
        if (b->leading_nul == 0 && b->magic == kIpcMagic) { b->out_cookie = kIpcCookie; return kSentinelRet; }
    }
    hook_suspend(&g_hk[5]);
    FARPROC r = ((gpa_t)(void *)g_hk[5].addr)(m, n);
    hook_resume(&g_hk[5]);
    return r;
}

static FARPROC WINAPI hk_r4_kb_gpa(HMODULE m, LPCSTR n)
{
    if (g_repatch_parent) hook_resume(&g_hk[5]);
    record_rank(4);
    if (g_intercept_mode && m == kSentinelMod && n) {
        eos_ipc_buf *b = (eos_ipc_buf *)(void *)n;
        if (b->leading_nul == 0 && b->magic == kIpcMagic) { b->out_cookie = kIpcCookie; return kSentinelRet; }
    }
    hook_suspend(&g_hk[4]);
    FARPROC r = ((gpa_t)(void *)g_hk[4].addr)(m, n);
    hook_resume(&g_hk[4]);
    return r;
}

static void *WINAPI hk_r3_kb_gpafc(HMODULE m, LPCSTR n, void *caller)
{
    if (g_repatch_parent) hook_resume(&g_hk[4]);
    record_rank(3);
    g_seen_mod = m;
    g_seen_buf = n;
    g_seen_caller = caller;
    g_seen_null_name = (n == NULL);
    if (g_intercept_mode) {
        if (m == kSentinelMod && n) {
            eos_ipc_buf *b = (eos_ipc_buf *)(void *)n;
            if (b->leading_nul == 0 && b->magic == kIpcMagic) { b->out_cookie = kIpcCookie; return (void *)kSentinelRet; }
        }
        if (n == NULL) return (void *)(uintptr_t)0x5151;
        if (((uintptr_t)n >> 16) == 0 && (uintptr_t)n == 77) return (void *)(uintptr_t)0x5152;
    }
    hook_suspend(&g_hk[3]);
    void *r = ((gpafc_t)(void *)g_hk[3].addr)(m, n, caller);
    hook_resume(&g_hk[3]);
    return r;
}

static int g_guest_mem_ok = 1;
static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    return p && VirtualQuery(p, &mbi, sizeof mbi) != 0 && mbi.State == MEM_COMMIT;
}

static int handle_ldr_intercept(HMODULE m, const TT_ANSI_STRING *as, ULONG ord, void **out, void *caller)
{
    if (as && !is_guest_addr(as)) g_guest_mem_ok = 0;
    if (out && !is_guest_addr(out)) g_guest_mem_ok = 0;
    g_seen_mod = m;
    g_seen_buf = as ? as->Buffer : NULL;
    g_seen_ord = ord;
    g_seen_caller = caller;
    g_seen_null_name = (as == NULL && ord == 0);
    if (!g_intercept_mode) return 0;
    if (m == kSentinelMod && as && as->Buffer) {
        eos_ipc_buf *b = (eos_ipc_buf *)(void *)as->Buffer;
        if (as->Length == 0 && b->leading_nul == 0 && b->magic == kIpcMagic) {
            b->out_cookie = kIpcCookie;
            if (out) *out = (void *)kSentinelRet;
            return 1;
        }
    }
    if (as == NULL && ord == 0) {
        if (out) *out = (void *)(uintptr_t)0x5151;
        return 1;
    }
    if (as == NULL && ord == 42) {
        if (out) *out = (void *)(uintptr_t)0x5152;
        return 1;
    }
    if (as && as->Length == 8 && as->Buffer && memcmp(as->Buffer, "ExeProbe", 8) == 0) {
        if (out) *out = (void *)(uintptr_t)0x5153;
        return 1;
    }
    return 0;
}

static NTSTATUS WINAPI hk_r2_ldr_gpa(HMODULE m, const TT_ANSI_STRING *as, ULONG ord, void **out)
{
    if (g_repatch_parent) hook_resume(&g_hk[3]);
    record_rank(2);
    if (handle_ldr_intercept(m, as, ord, out, NULL)) return 0;
    hook_suspend(&g_hk[2]);
    NTSTATUS st = ((ldr_gpa_t)(void *)g_hk[2].addr)(m, as, ord, out);
    hook_resume(&g_hk[2]);
    return st;
}

static NTSTATUS WINAPI hk_r1_ldr_gpa_ex(HMODULE m, const TT_ANSI_STRING *as, ULONG ord, void **out, ULONG flags)
{
    if (g_repatch_parent) hook_resume(&g_hk[2]);
    record_rank(1);
    if (handle_ldr_intercept(m, as, ord, out, NULL)) return 0;
    hook_suspend(&g_hk[1]);
    NTSTATUS st = ((ldr_gpa_ex_t)(void *)g_hk[1].addr)(m, as, ord, out, flags);
    hook_resume(&g_hk[1]);
    return st;
}

static NTSTATUS WINAPI hk_r0_ldr_gpa_fc(HMODULE m, const TT_ANSI_STRING *as, ULONG ord, void **out, ULONG flags, void *caller)
{
    if (g_repatch_parent) hook_resume(&g_hk[1]);
    record_rank(0);
    if (handle_ldr_intercept(m, as, ord, out, caller)) return 0;
    hook_suspend(&g_hk[0]);
    NTSTATUS st = ((ldr_gpa_fc_t)(void *)g_hk[0].addr)(m, as, ord, out, flags, caller);
    hook_resume(&g_hk[0]);
    return st;
}

static void reset_gpa_state(int intercept, int repatch)
{
    memset(g_trace, 0, sizeof g_trace);
    memset(g_rank_hits, 0, sizeof g_rank_hits);
    g_trace_n = 0;
    g_intercept_mode = intercept;
    g_repatch_parent = repatch;
    g_seen_mod = NULL;
    g_seen_buf = NULL;
    g_seen_ord = 0;
    g_seen_caller = NULL;
    g_seen_null_name = 0;
}

static void test_gpa_dag(HMODULE k32, HMODULE kb, HMODULE nt)
{
    gpa_t k32_gpa = (gpa_t)GetProcAddress(k32, "GetProcAddress");
    gpa_t kb_gpa = (gpa_t)GetProcAddress(kb, "GetProcAddress");
    gpafc_t kb_gpafc = (gpafc_t)GetProcAddress(kb, "GetProcAddressForCaller");
    ldr_gpa_t nt_lgpa = (ldr_gpa_t)GetProcAddress(nt, "LdrGetProcedureAddress");
    ldr_gpa_ex_t nt_lgpa_ex = (ldr_gpa_ex_t)GetProcAddress(nt, "LdrGetProcedureAddressEx");
    ldr_gpa_fc_t nt_lgpa_fc = (ldr_gpa_fc_t)GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    rtl_find_exp_t nt_find_exp = (rtl_find_exp_t)GetProcAddress(nt, "RtlFindExportedRoutineByName");
    FARPROC real_tick = GetProcAddress(k32, "GetTickCount");
    HMODULE exe = GetModuleHandleA(NULL);
    CHECK(k32_gpa && kb_gpa && kb_gpafc && nt_lgpa && nt_lgpa_ex && nt_lgpa_fc && nt_find_exp && real_tick && exe,
          "resolve GPA DAG exports");
    if (!k32_gpa || !kb_gpa || !kb_gpafc || !nt_lgpa || !nt_lgpa_ex || !nt_lgpa_fc || !real_tick) return;

    /* 1. Rank 3 only: kernelbase!GetProcAddressForCaller */
    CHECK(hook_install((void *)kb_gpafc, (void *)hk_r3_kb_gpafc, &g_hk[3]), "hook kb!GetProcAddressForCaller");
    {
        eos_ipc_buf ipc = { 0, kIpcMagic, 0 };
        reset_gpa_state(1, 0);
        FARPROC r = k32_gpa(kSentinelMod, (LPCSTR)&ipc);
        CHECK(g_rank_hits[3] == 1 && r == kSentinelRet && ipc.out_cookie == kIpcCookie && g_seen_buf == &ipc && g_seen_caller != NULL,
              "R3 kb!GPAFC via k32!GPA(0xe08) hits=%d r=%p out=%#x buf=%d caller=%p",
              g_rank_hits[3], (void *)r, ipc.out_cookie, g_seen_buf == &ipc, g_seen_caller);

        reset_gpa_state(1, 0);
        r = k32_gpa(k32, NULL);
        CHECK(g_rank_hits[3] == 1 && r == (FARPROC)(uintptr_t)0x5151 && g_seen_null_name,
              "R3 kb!GPAFC via k32!GPA(NULL) hits=%d r=%p", g_rank_hits[3], (void *)r);

        reset_gpa_state(1, 0);
        r = k32_gpa(k32, (LPCSTR)(uintptr_t)77);
        CHECK(g_rank_hits[3] == 1 && r == (FARPROC)(uintptr_t)0x5152,
              "R3 kb!GPAFC via k32!GPA(#77) hits=%d r=%p", g_rank_hits[3], (void *)r);

        reset_gpa_state(0, 0);
        r = k32_gpa(k32, "GetTickCount");
        CHECK(g_rank_hits[3] == 1 && r == real_tick, "R3 passthrough GetTickCount hits=%d r=%p", g_rank_hits[3], (void *)r);

        reset_gpa_state(0, 0);
        SetLastError(0);
        r = k32_gpa(k32, NULL);
        CHECK(g_rank_hits[3] == 1 && r == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "R3 passthrough NULL err=%lu", (unsigned long)GetLastError());
    }
    hook_remove(&g_hk[3]);

    /* 2. Ranks 2, 1, 0 individually: LdrGetProcedureAddress{,Ex,ForCaller} */
    void *ldr_targets[3] = { (void *)nt_lgpa_fc, (void *)nt_lgpa_ex, (void *)nt_lgpa };
    void *ldr_detours[3] = { (void *)hk_r0_ldr_gpa_fc, (void *)hk_r1_ldr_gpa_ex, (void *)hk_r2_ldr_gpa };
    for (int rank = 2; rank >= 0; rank--) {
        CHECK(hook_install(ldr_targets[rank], ldr_detours[rank], &g_hk[rank]), "hook LdrGPA rank=%d", rank);

        /* k32!GetProcAddress(0xe08, &ipc) -> raw 0xe08 + raw as.Buffer pointer */
        eos_ipc_buf ipc = { 0, kIpcMagic, 0 };
        reset_gpa_state(1, 0);
        FARPROC r = k32_gpa(kSentinelMod, (LPCSTR)&ipc);
        CHECK(g_rank_hits[rank] == 1 && r == kSentinelRet && ipc.out_cookie == kIpcCookie &&
              g_seen_mod == kSentinelMod && g_seen_buf == &ipc,
              "R%d via k32!GPA(0xe08) hits=%d r=%p mod=%p buf_eq=%d out=%#x",
              rank, g_rank_hits[rank], (void *)r, (void *)g_seen_mod, g_seen_buf == &ipc, ipc.out_cookie);
        if (rank == 0) CHECK(g_seen_caller != NULL, "R0 caller non-NULL from k32!GPA");

        /* kb!GetProcAddressForCaller(0xe08, &ipc, caller) */
        eos_ipc_buf ipc2 = { 0, kIpcMagic, 0 };
        reset_gpa_state(1, 0);
        void *r2 = kb_gpafc(kSentinelMod, (LPCSTR)&ipc2, (void *)&test_gpa_dag);
        CHECK(g_rank_hits[rank] == 1 && r2 == (void *)kSentinelRet && ipc2.out_cookie == kIpcCookie && g_seen_buf == &ipc2,
              "R%d via kb!GPAFC(0xe08) hits=%d r=%p out=%#x", rank, g_rank_hits[rank], r2, ipc2.out_cookie);
        if (rank == 0) CHECK(g_seen_caller == (void *)&test_gpa_dag, "R0 preserved CallerAddress");

        /* k32!GetProcAddress(k32, NULL) -> hook sees NULL + ord 0 */
        reset_gpa_state(1, 0);
        r = k32_gpa(k32, NULL);
        CHECK(g_rank_hits[rank] == 1 && r == (FARPROC)(uintptr_t)0x5151 && g_seen_null_name,
              "R%d via k32!GPA(NULL) hits=%d r=%p", rank, g_rank_hits[rank], (void *)r);

        /* k32!GetProcAddress(k32, #42) -> hook sees ord 42 */
        reset_gpa_state(1, 0);
        r = k32_gpa(k32, (LPCSTR)(uintptr_t)42);
        CHECK(g_rank_hits[rank] == 1 && r == (FARPROC)(uintptr_t)0x5152 && g_seen_ord == 42,
              "R%d via k32!GPA(#42) hits=%d r=%p ord=%lu", rank, g_rank_hits[rank], (void *)r, (unsigned long)g_seen_ord);

        /* k32!GetProcAddress(NULL, "ExeProbe") -> mapped ONLY h==NULL -> PEB->ImageBaseAddress */
        reset_gpa_state(1, 0);
        r = k32_gpa(NULL, "ExeProbe");
        CHECK(g_rank_hits[rank] == 1 && r == (FARPROC)(uintptr_t)0x5153 && g_seen_mod == exe,
              "R%d via k32!GPA(NULL, ExeProbe) hits=%d r=%p mod=%p exe=%p",
              rank, g_rank_hits[rank], (void *)r, (void *)g_seen_mod, (void *)exe);

        /* Intra-ntdll forwarding: LdrGPA -> LdrGPAEx -> LdrGPAForCaller */
        if (rank <= 1) {
            void *p = NULL;
            TT_ANSI_STRING as = { 8, 9, (char *)"ExeProbe" };
            reset_gpa_state(1, 0);
            NTSTATUS st = nt_lgpa(exe, &as, 0, &p);
            CHECK(st == 0 && g_rank_hits[rank] == 1 && p == (void *)(uintptr_t)0x5153,
                  "R%d via nt!LdrGPA hits=%d st=%#lx p=%p", rank, g_rank_hits[rank], (unsigned long)st, p);
        }
        if (rank == 0) {
            void *p = NULL;
            TT_ANSI_STRING as = { 8, 9, (char *)"ExeProbe" };
            reset_gpa_state(1, 0);
            NTSTATUS st = nt_lgpa_ex(exe, &as, 0, &p, 0);
            CHECK(st == 0 && g_rank_hits[0] == 1 && p == (void *)(uintptr_t)0x5153,
                  "R0 via nt!LdrGPAEx hits=%d st=%#lx p=%p", g_rank_hits[0], (unsigned long)st, p);
        }

        /* Pass-through & LastError parity */
        reset_gpa_state(0, 0);
        r = k32_gpa(k32, "GetTickCount");
        CHECK(g_rank_hits[rank] == 1 && r == real_tick, "R%d passthrough GetTickCount", rank);

        reset_gpa_state(0, 0);
        SetLastError(0);
        r = k32_gpa(k32, NULL);
        CHECK(g_rank_hits[rank] == 1 && r == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "R%d passthrough NULL err=%lu", rank, (unsigned long)GetLastError());

        reset_gpa_state(0, 0);
        SetLastError(0);
        r = k32_gpa(k32, "");
        CHECK(g_rank_hits[rank] == 1 && r == NULL && GetLastError() == ERROR_PROC_NOT_FOUND,
              "R%d passthrough empty err=%lu", rank, (unsigned long)GetLastError());

        reset_gpa_state(0, 0);
        SetLastError(0);
        r = k32_gpa((HMODULE)(uintptr_t)0xdeadbeef, NULL);
        CHECK(g_rank_hits[rank] == 1 && r == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "R%d passthrough bad-mod NULL err=%lu", rank, (unsigned long)GetLastError());

        hook_remove(&g_hk[rank]);
    }

    /* 3. ALL 6 ranks stacked simultaneously (with parent re-patching): exact [5,4,3,2,1,0], ZERO cycles! */
    CHECK(hook_install((void *)k32_gpa, (void *)hk_r5_k32_gpa, &g_hk[5]), "stack R5");
    CHECK(hook_install((void *)kb_gpa, (void *)hk_r4_kb_gpa, &g_hk[4]), "stack R4");
    CHECK(hook_install((void *)kb_gpafc, (void *)hk_r3_kb_gpafc, &g_hk[3]), "stack R3");
    CHECK(hook_install((void *)nt_lgpa, (void *)hk_r2_ldr_gpa, &g_hk[2]), "stack R2");
    CHECK(hook_install((void *)nt_lgpa_ex, (void *)hk_r1_ldr_gpa_ex, &g_hk[1]), "stack R1");
    CHECK(hook_install((void *)nt_lgpa_fc, (void *)hk_r0_ldr_gpa_fc, &g_hk[0]), "stack R0");
    {
        reset_gpa_state(0, 1);
        FARPROC r = k32_gpa(k32, "GetTickCount");
        CHECK(r == real_tick && g_trace_n == 6 &&
              g_trace[0] == 5 && g_trace[1] == 4 && g_trace[2] == 3 &&
              g_trace[3] == 2 && g_trace[4] == 1 && g_trace[5] == 0,
              "stacked 6-rank GPA DAG r=%p n=%d [%d,%d,%d,%d,%d,%d]",
              (void *)r, g_trace_n, g_trace[0], g_trace[1], g_trace[2], g_trace[3], g_trace[4], g_trace[5]);

        /* RtlFindExportedRoutineByName must NOT bounce upward into any of the 6 hooked ranks */
        reset_gpa_state(0, 0);
        void *fe = nt_find_exp(k32, "GetTickCount");
        CHECK(fe == (void *)real_tick && g_trace_n == 0,
              "RtlFindExportedRoutineByName bounced upward (fe=%p trace_n=%d)", fe, g_trace_n);
    }
    for (int i = 0; i < 6; i++) hook_remove(&g_hk[i]);
}

/* ==================== Sibling Family A: LoadLibrary* -> LdrLoadDll ==================== */
static hook_t g_ll_hk[3]; /* 0=LdrLoadDll, 1=kb!LLExW, 2=kb!LLExA */
static int g_ll_trace[16], g_ll_trace_n;
static ULONG g_ll_seen_chars;
static int g_ll_repatch;

static HMODULE WINAPI hk_llea(LPCSTR n, HANDLE f, DWORD fl)
{
    if (g_ll_trace_n < 16) g_ll_trace[g_ll_trace_n++] = 2;
    hook_suspend(&g_ll_hk[2]);
    HMODULE h = ((llea_t)(void *)g_ll_hk[2].addr)(n, f, fl);
    hook_resume(&g_ll_hk[2]);
    return h;
}
static HMODULE WINAPI hk_llew(LPCWSTR n, HANDLE f, DWORD fl)
{
    if (g_ll_repatch) hook_resume(&g_ll_hk[2]);
    if (g_ll_trace_n < 16) g_ll_trace[g_ll_trace_n++] = 1;
    if (n && !is_guest_addr(n)) g_guest_mem_ok = 0;
    hook_suspend(&g_ll_hk[1]);
    HMODULE h = ((llew_t)(void *)g_ll_hk[1].addr)(n, f, fl);
    hook_resume(&g_ll_hk[1]);
    return h;
}
static NTSTATUS WINAPI hk_ldr_load(const WCHAR *path, ULONG *ch, const TT_UNICODE_STRING *name, HMODULE *out)
{
    if (g_ll_repatch) hook_resume(&g_ll_hk[1]);
    if (g_ll_trace_n < 16) g_ll_trace[g_ll_trace_n++] = 0;
    if (!is_guest_addr(name) || !is_guest_addr(out) || (name && name->Buffer && !is_guest_addr(name->Buffer)))
        g_guest_mem_ok = 0;
    g_ll_seen_chars = ch ? *ch : 0;
    hook_suspend(&g_ll_hk[0]);
    NTSTATUS st = ((ldr_load_t)(void *)g_ll_hk[0].addr)(path, ch, name, out);
    hook_resume(&g_ll_hk[0]);
    return st;
}

static void test_loadlibrary_dag(HMODULE k32, HMODULE kb, HMODULE nt)
{
    lla_t k32_lla = (lla_t)GetProcAddress(k32, "LoadLibraryA");
    llw_t k32_llw = (llw_t)GetProcAddress(k32, "LoadLibraryW");
    llea_t k32_llea = (llea_t)GetProcAddress(k32, "LoadLibraryExA");
    llew_t k32_llew = (llew_t)GetProcAddress(k32, "LoadLibraryExW");
    llea_t kb_llea = (llea_t)GetProcAddress(kb, "LoadLibraryExA");
    llew_t kb_llew = (llew_t)GetProcAddress(kb, "LoadLibraryExW");
    ldr_load_t nt_lld = (ldr_load_t)GetProcAddress(nt, "LdrLoadDll");
    CHECK(k32_lla && k32_llw && k32_llea && k32_llew && kb_llea && kb_llew && nt_lld, "resolve LoadLibrary exports");
    if (!k32_lla || !k32_llw || !k32_llea || !k32_llew || !kb_llea || !kb_llew || !nt_lld) return;

    /* Hook LdrLoadDll alone: all 4 LoadLibrary* route through it; DATAFILE does not */
    CHECK(hook_install((void *)nt_lld, (void *)hk_ldr_load, &g_ll_hk[0]), "hook LdrLoadDll");
    g_ll_repatch = 0;

    g_ll_trace_n = 0;
    HMODULE h1 = k32_lla("kernel32.dll");
    CHECK(h1 == k32 && g_ll_trace_n == 1 && g_ll_trace[0] == 0, "LoadLibraryA -> LdrLoadDll n=%d", g_ll_trace_n);
    if (h1) FreeLibrary(h1);

    g_ll_trace_n = 0;
    HMODULE h2 = k32_llw(L"kernel32.dll");
    CHECK(h2 == k32 && g_ll_trace_n == 1 && g_ll_trace[0] == 0, "LoadLibraryW -> LdrLoadDll n=%d", g_ll_trace_n);
    if (h2) FreeLibrary(h2);

    g_ll_trace_n = 0; g_ll_seen_chars = 0;
    HMODULE h3 = k32_llea("kernel32.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(h3 == k32 && g_ll_trace_n == 1 && g_ll_seen_chars == 2u,
          "LoadLibraryExA(DONT_RESOLVE) -> LdrLoadDll n=%d ch=%#lx", g_ll_trace_n, (unsigned long)g_ll_seen_chars);
    if (h3) FreeLibrary(h3);

    g_ll_trace_n = 0; g_ll_seen_chars = 0;
    HMODULE h4 = k32_llew(L"kernel32.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(h4 == k32 && g_ll_trace_n == 1 && g_ll_seen_chars == 2u,
          "LoadLibraryExW(DONT_RESOLVE) -> LdrLoadDll n=%d ch=%#lx", g_ll_trace_n, (unsigned long)g_ll_seen_chars);
    if (h4) FreeLibrary(h4);

    /* LOAD_LIBRARY_AS_DATAFILE must NOT call LdrLoadDll */
    WCHAR self_w[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_w, MAX_PATH);
    g_ll_trace_n = 0;
    HMODULE hdf = k32_llew(self_w, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hdf != NULL && g_ll_trace_n == 0,
          "LoadLibraryExW(DATAFILE) must skip LdrLoadDll (hdf=%p n=%d)", (void *)hdf, g_ll_trace_n);
    if (hdf) FreeLibrary(hdf);

    /* Stacked kb!LLExA -> kb!LLExW -> nt!LdrLoadDll (with parent re-patching): [2, 1, 0], zero cycles */
    CHECK(hook_install((void *)kb_llea, (void *)hk_llea, &g_ll_hk[2]), "hook kb!LLExA");
    CHECK(hook_install((void *)kb_llew, (void *)hk_llew, &g_ll_hk[1]), "hook kb!LLExW");
    g_ll_repatch = 1;
    g_ll_trace_n = 0;
    HMODULE h5 = k32_lla("kernel32.dll");
    CHECK(h5 == k32 && g_ll_trace_n == 3 && g_ll_trace[0] == 2 && g_ll_trace[1] == 1 && g_ll_trace[2] == 0,
          "stacked LoadLibraryA DAG n=%d [%d,%d,%d]", g_ll_trace_n, g_ll_trace[0], g_ll_trace[1], g_ll_trace[2]);
    CHECK(g_guest_mem_ok, "LoadLibraryA widened buffer / LdrLoadDll scratch must be VirtualQuery-visible guest memory");
    if (h5) FreeLibrary(h5);

    hook_remove(&g_ll_hk[2]);
    hook_remove(&g_ll_hk[1]);
    hook_remove(&g_ll_hk[0]);
}

/* ==================== Sibling Family B: FreeLibrary* -> LdrUnloadDll ==================== */
static hook_t g_fl_hk;
static volatile LONG g_fl_hits;
static HMODULE g_fl_seen;
static freel_exit_t g_k32_fl_exit;

static NTSTATUS WINAPI hk_ldr_unload(HMODULE h)
{
    InterlockedIncrement(&g_fl_hits);
    g_fl_seen = h;
    hook_suspend(&g_fl_hk);
    NTSTATUS st = ((ldr_unload_t)(void *)g_fl_hk.addr)(h);
    hook_resume(&g_fl_hk);
    return st;
}

static DWORD WINAPI fl_exit_worker(void *param)
{
    g_k32_fl_exit((HMODULE)param, 42);
    return 99;
}

static void test_freelibrary_dag(HMODULE k32, HMODULE nt)
{
    freel_t k32_fl = (freel_t)GetProcAddress(k32, "FreeLibrary");
    g_k32_fl_exit = (freel_exit_t)GetProcAddress(k32, "FreeLibraryAndExitThread");
    ldr_unload_t nt_lud = (ldr_unload_t)GetProcAddress(nt, "LdrUnloadDll");
    CHECK(k32_fl && g_k32_fl_exit && nt_lud, "resolve FreeLibrary exports");
    if (!k32_fl || !g_k32_fl_exit || !nt_lud) return;

    CHECK(hook_install((void *)nt_lud, (void *)hk_ldr_unload, &g_fl_hk), "hook LdrUnloadDll");

    /* Normal FreeLibrary -> LdrUnloadDll */
    HMODULE m = LoadLibraryA("kernel32.dll");
    g_fl_hits = 0; g_fl_seen = NULL;
    BOOL ok = k32_fl(m);
    CHECK(ok && g_fl_hits == 1 && g_fl_seen == m,
          "FreeLibrary -> LdrUnloadDll ok=%d hits=%ld seen=%p", ok, (long)g_fl_hits, (void *)g_fl_seen);

    /* Datafile-tagged handle must NOT call LdrUnloadDll */
    g_fl_hits = 0;
    ok = k32_fl((HMODULE)(uintptr_t)0x1001);
    CHECK(!ok && g_fl_hits == 0, "FreeLibrary(datafile-tag) skipped LdrUnloadDll hits=%ld", (long)g_fl_hits);

    /* FreeLibraryAndExitThread -> LdrUnloadDll */
    HMODULE m2 = LoadLibraryA("kernel32.dll");
    g_fl_hits = 0; g_fl_seen = NULL;
    HANDLE th = CreateThread(NULL, 0, fl_exit_worker, (void *)m2, 0, NULL);
    CHECK(th != NULL, "CreateThread fl_exit_worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && ec == 42 && g_fl_hits == 1 && g_fl_seen == m2,
              "FreeLibraryAndExitThread -> LdrUnloadDll w=%lu ec=%lu hits=%ld",
              (unsigned long)w, (unsigned long)ec, (long)g_fl_hits);
    }

    hook_remove(&g_fl_hk);
}

/* ==================== Sibling Family C: GetModuleHandle* -> LdrGetDllHandle* / RtlPcToFileHeader ==================== */
static hook_t g_gmh_hk[4]; /* 0=LdrGetDllHandleEx, 1=LdrGetDllHandle, 2=kb!GMHW, 3=RtlPcToFileHeader */
static int g_gmh_trace[16], g_gmh_trace_n;
static ULONG g_gmh_seen_flags;
static int g_gmh_repatch;
static void *g_pcfh_override;

static HMODULE WINAPI hk_kb_gmhw(LPCWSTR name)
{
    if (g_gmh_trace_n < 16) g_gmh_trace[g_gmh_trace_n++] = 2;
    if (name && !is_guest_addr(name)) g_guest_mem_ok = 0;
    hook_suspend(&g_gmh_hk[2]);
    HMODULE h = ((gmhw_t)(void *)g_gmh_hk[2].addr)(name);
    hook_resume(&g_gmh_hk[2]);
    return h;
}
static NTSTATUS WINAPI hk_ldr_gmh(const WCHAR *path, ULONG *flags, const TT_UNICODE_STRING *name, HMODULE *out)
{
    if (g_gmh_repatch) hook_resume(&g_gmh_hk[2]);
    if (g_gmh_trace_n < 16) g_gmh_trace[g_gmh_trace_n++] = 1;
    if (!is_guest_addr(name) || !is_guest_addr(out) || (name && name->Buffer && !is_guest_addr(name->Buffer)))
        g_guest_mem_ok = 0;
    hook_suspend(&g_gmh_hk[1]);
    NTSTATUS st = ((ldr_gmh_t)(void *)g_gmh_hk[1].addr)(path, flags, name, out);
    hook_resume(&g_gmh_hk[1]);
    return st;
}
static NTSTATUS WINAPI hk_ldr_gmhex(ULONG flags, const WCHAR *path, ULONG *chars, const TT_UNICODE_STRING *name, HMODULE *out)
{
    if (g_gmh_repatch) hook_resume(&g_gmh_hk[1]);
    if (g_gmh_trace_n < 16) g_gmh_trace[g_gmh_trace_n++] = 0;
    if (!is_guest_addr(name) || (name && name->Buffer && !is_guest_addr(name->Buffer)))
        g_guest_mem_ok = 0;
    g_gmh_seen_flags = flags;
    hook_suspend(&g_gmh_hk[0]);
    NTSTATUS st = ((ldr_gmhex_t)(void *)g_gmh_hk[0].addr)(flags, path, chars, name, out);
    hook_resume(&g_gmh_hk[0]);
    return st;
}
static void *WINAPI hk_rtl_pc_hdr(void *pc, void **base)
{
    if (g_gmh_trace_n < 16) g_gmh_trace[g_gmh_trace_n++] = 3;
    if (base && !is_guest_addr(base)) g_guest_mem_ok = 0;
    if (g_pcfh_override) {
        if (base) *base = g_pcfh_override;
        return g_pcfh_override;
    }
    hook_suspend(&g_gmh_hk[3]);
    void *r = ((rtl_pc_hdr_t)(void *)g_gmh_hk[3].addr)(pc, base);
    hook_resume(&g_gmh_hk[3]);
    return r;
}

static void test_gmh_dag(HMODULE k32, HMODULE kb, HMODULE nt)
{
    gmha_t k32_gmha = (gmha_t)GetProcAddress(k32, "GetModuleHandleA");
    gmhw_t k32_gmhw = (gmhw_t)GetProcAddress(k32, "GetModuleHandleW");
    gmhexa_t k32_gmhexa = (gmhexa_t)GetProcAddress(k32, "GetModuleHandleExA");
    gmhexw_t k32_gmhexw = (gmhexw_t)GetProcAddress(k32, "GetModuleHandleExW");
    gmhw_t kb_gmhw = (gmhw_t)GetProcAddress(kb, "GetModuleHandleW");
    ldr_gmh_t nt_lgmh = (ldr_gmh_t)GetProcAddress(nt, "LdrGetDllHandle");
    ldr_gmhex_t nt_lgmhex = (ldr_gmhex_t)GetProcAddress(nt, "LdrGetDllHandleEx");
    rtl_pc_hdr_t nt_pcfh = (rtl_pc_hdr_t)GetProcAddress(nt, "RtlPcToFileHeader");
    HMODULE exe = GetModuleHandleA(NULL);
    CHECK(k32_gmha && k32_gmhw && k32_gmhexa && k32_gmhexw && kb_gmhw && nt_lgmh && nt_lgmhex && nt_pcfh,
          "resolve GMH exports");
    if (!k32_gmha || !k32_gmhw || !k32_gmhexa || !k32_gmhexw || !kb_gmhw || !nt_lgmh || !nt_lgmhex || !nt_pcfh) return;

    /* 1. Hook LdrGetDllHandle: GMHA/GMHW hit it, GMHA(NULL) does not */
    CHECK(hook_install((void *)nt_lgmh, (void *)hk_ldr_gmh, &g_gmh_hk[1]), "hook LdrGetDllHandle");
    g_gmh_repatch = 0;

    g_gmh_trace_n = 0;
    CHECK(k32_gmha("kernel32.dll") == k32 && g_gmh_trace_n == 1 && g_gmh_trace[0] == 1,
          "GMHA -> LdrGetDllHandle n=%d", g_gmh_trace_n);
    g_gmh_trace_n = 0;
    CHECK(k32_gmhw(L"kernel32.dll") == k32 && g_gmh_trace_n == 1 && g_gmh_trace[0] == 1,
          "GMHW -> LdrGetDllHandle n=%d", g_gmh_trace_n);
    g_gmh_trace_n = 0;
    CHECK(k32_gmha(NULL) == exe && g_gmh_trace_n == 0, "GMHA(NULL) skips LdrGetDllHandle n=%d", g_gmh_trace_n);
    hook_remove(&g_gmh_hk[1]);

    /* 2. Hook LdrGetDllHandleEx: GMHA/GMHW/GMHExA/GMHExW/LdrGetDllHandle all hit it with exact flag translation */
    CHECK(hook_install((void *)nt_lgmhex, (void *)hk_ldr_gmhex, &g_gmh_hk[0]), "hook LdrGetDllHandleEx");
    g_gmh_repatch = 0;

    g_gmh_trace_n = 0; g_gmh_seen_flags = 99;
    CHECK(k32_gmha("kernel32.dll") == k32 && g_gmh_trace_n == 1 && g_gmh_seen_flags == 1u,
          "GMHA -> LdrGetDllHandleEx(UNCHANGED=1) n=%d fl=%#lx", g_gmh_trace_n, (unsigned long)g_gmh_seen_flags);

    HMODULE out = NULL;
    g_gmh_trace_n = 0; g_gmh_seen_flags = 99;
    CHECK(k32_gmhexa(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", &out) &&
          out == k32 && g_gmh_trace_n == 1 && g_gmh_seen_flags == 1u,
          "GMHExA(UNCHANGED) -> LdrGetDllHandleEx(1) n=%d fl=%#lx", g_gmh_trace_n, (unsigned long)g_gmh_seen_flags);

    out = NULL;
    g_gmh_trace_n = 0; g_gmh_seen_flags = 99;
    CHECK(k32_gmhexw(GET_MODULE_HANDLE_EX_FLAG_PIN, L"kernel32.dll", &out) &&
          out == k32 && g_gmh_trace_n == 1 && g_gmh_seen_flags == 2u,
          "GMHExW(PIN) -> LdrGetDllHandleEx(2) n=%d fl=%#lx", g_gmh_trace_n, (unsigned long)g_gmh_seen_flags);

    /* 3. Stacked kb!GMHW -> nt!LdrGetDllHandle -> nt!LdrGetDllHandleEx: [2, 1, 0], zero cycles */
    CHECK(hook_install((void *)kb_gmhw, (void *)hk_kb_gmhw, &g_gmh_hk[2]), "hook kb!GMHW");
    CHECK(hook_install((void *)nt_lgmh, (void *)hk_ldr_gmh, &g_gmh_hk[1]), "hook LdrGetDllHandle stack");
    g_gmh_repatch = 1;
    g_gmh_trace_n = 0;
    CHECK(k32_gmha("kernel32.dll") == k32 && g_gmh_trace_n == 3 &&
          g_gmh_trace[0] == 2 && g_gmh_trace[1] == 1 && g_gmh_trace[2] == 0,
          "stacked GMHA DAG n=%d [%d,%d,%d]", g_gmh_trace_n, g_gmh_trace[0], g_gmh_trace[1], g_gmh_trace[2]);
    hook_remove(&g_gmh_hk[2]);
    hook_remove(&g_gmh_hk[1]);
    hook_remove(&g_gmh_hk[0]);

    /* 4. Hook RtlPcToFileHeader: GMHExW(FROM_ADDRESS) routes through it, refcounts & rejects unreferenced builtins */
    HMODULE unloaded_bi = NULL;
    if (!GetModuleHandleA("cabinet.dll")) {
        unloaded_bi = LoadLibraryA("cabinet.dll");
        if (unloaded_bi) FreeLibrary(unloaded_bi);
    }
    CHECK(unloaded_bi != NULL && GetModuleHandleA("cabinet.dll") == NULL, "prepare refcount==0 builtin cabinet.dll");
    CHECK(hook_install((void *)nt_pcfh, (void *)hk_rtl_pc_hdr, &g_gmh_hk[3]), "hook RtlPcToFileHeader");
    g_pcfh_override = NULL;
    out = NULL;
    g_gmh_trace_n = 0;
    CHECK(k32_gmhexw(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                     (LPCWSTR)(void *)k32_gmha, &out) &&
          out == k32 && g_gmh_trace_n == 1 && g_gmh_trace[0] == 3,
          "GMHExW(FROM_ADDRESS|UNCHANGED) -> RtlPcToFileHeader n=%d out=%p", g_gmh_trace_n, (void *)out);

    /* Refcounted FROM_ADDRESS (no UNCHANGED_REFCOUNT) + paired FreeLibrary */
    out = NULL;
    g_gmh_trace_n = 0;
    CHECK(k32_gmhexw(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)(void *)k32_gmha, &out) &&
          out == k32 && g_gmh_trace_n == 1 && FreeLibrary(out),
          "GMHExW(FROM_ADDRESS refcounted) -> RtlPcToFileHeader n=%d out=%p", g_gmh_trace_n, (void *)out);

    /* Hook returning an unreferenced (refcount==0) builtin must fail with ERROR_MOD_NOT_FOUND */
    if (unloaded_bi) {
        g_pcfh_override = (void *)unloaded_bi;
        out = (HMODULE)(uintptr_t)0x1234;
        SetLastError(0);
        BOOL ok_unref = k32_gmhexw(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)(void *)k32_gmha, &out);
        CHECK(!ok_unref && out == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GMHExW(FROM_ADDRESS) must reject refcount==0 builtin ok=%d out=%p err=%lu",
              ok_unref, (void *)out, (unsigned long)GetLastError());
        SetLastError(0);
        ok_unref = k32_gmhexw(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                              (LPCWSTR)(void *)k32_gmha, &out);
        CHECK(!ok_unref && out == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GMHExW(FROM_ADDRESS|UNCHANGED) must reject refcount==0 builtin ok=%d out=%p err=%lu",
              ok_unref, (void *)out, (unsigned long)GetLastError());
        g_pcfh_override = NULL;
    }
    CHECK(g_guest_mem_ok, "GMH*A/GPA widened buffers and Ldr/RtlPcToFileHeader scratch must be VirtualQuery-visible guest memory");
    hook_remove(&g_gmh_hk[3]);
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(k32 && kb && nt, "base handles");
    if (k32 && kb && nt) {
        test_gpa_dag(k32, kb, nt);
        test_loadlibrary_dag(k32, kb, nt);
        test_freelibrary_dag(k32, nt);
        test_gmh_dag(k32, kb, nt);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_HOOKS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_HOOKS_1440 OK\n");
    return 0;
}
