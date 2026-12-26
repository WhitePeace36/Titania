/* Regression test for Bug Hunt 18 P1 Anti-Cheat / VM / Suspend / Loader Hook-Chaining / Authenticode:
 *   1. H18B-1: Pool off-lock VM syscall paths (vm_map_locked, vm_release_subrange_locked,
 *              vm_unmap_locked, release_whole_locked) must pin vm_busy so concurrent
 *              VirtualQuery(MEM_FREE) -> VirtualAlloc(same_addr, MEM_RESERVE) never hits spurious EEXIST.
 *   2. H18B-2: Stuck susp_sig_pending bit (bit 1 normal, bit 2 SUSP_FORCE, or both) must not
 *              permanently deadlock SuspendThread / suspend_wait.
 *   3. H18B-3: Hooked ntdll!RtlPcToFileHeader must be routed through tt_hooked_nt (return address
 *              in kernelbase.dll MEM_IMAGE, never hidden host ELF .text), and loader exports
 *              (LoadLibrary{A,W,ExA,ExW}, FreeLibrary, FreeLibraryAndExitThread,
 *               GetModuleHandle{A,W,ExA,ExW}) must carry TT_NT_BRIDGE so x64 unwind reaches caller.
 *   4. H18B-4: cr::FileView::map_fd raw anonymous host mmap must be hidden via tt_vm_hide_range
 *              so concurrent anti-cheat VirtualQuery scans never observe it.
 *   5. H18B-7: CryptQueryObject and WinVerifyTrust (WTD_CHOICE_FILE & WTD_CHOICE_CATALOG) must
 *              accept >4096-WCHAR paths and member tags (up to Windows 32,767-WCHAR spec limit). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <mssip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ================================================================== 1. H18B-1: Pool off-lock vm_busy */
typedef struct {
    void *volatile target;
    SIZE_T size;
    volatile LONG phase;     /* 0=idle, 1=poll, 2=done, 3=exit */
    volatile LONG eexist_hits;
    volatile LONG ok_hits;
} vmac_race_t;

static DWORD WINAPI vmac_race_worker(void *arg)
{
    vmac_race_t *r = (vmac_race_t *)arg;
    for (;;) {
        LONG p = InterlockedCompareExchange(&r->phase, 0, 0);
        if (p == 3) break;
        if (p != 1) { SwitchToThread(); continue; }
        void *addr = r->target;
        MEMORY_BASIC_INFORMATION mbi;
        for (int spin = 0; spin < 200000; spin++) {
            memset(&mbi, 0, sizeof mbi);
            if (VirtualQuery(addr, &mbi, sizeof mbi) && mbi.State == MEM_FREE) {
                void *got = VirtualAlloc(addr, 0x10000, MEM_RESERVE, PAGE_READWRITE);
                if (got) {
                    InterlockedIncrement(&r->ok_hits);
                    VirtualFree(got, 0, MEM_RELEASE);
                } else if (GetLastError() == ERROR_INVALID_ADDRESS) {
                    InterlockedIncrement(&r->eexist_hits);
                }
                break;
            }
            if (InterlockedCompareExchange(&r->phase, 0, 0) != 1) break;
        }
        InterlockedExchange(&r->phase, 2);
    }
    return 0;
}

static void test_h18b1_pool_vm_busy(void)
{
    const SIZE_T sz = 2u << 20; /* 2 MiB committed pool region: off-lock mmap(PROT_NONE) takes ~100-400 us */
    vmac_race_t r;
    memset(&r, 0, sizeof r);
    r.size = sz;
    HANDLE th = CreateThread(NULL, 0, vmac_race_worker, &r, 0, NULL);
    CHECK(th != NULL, "H18B-1 CreateThread failed (%lu)", GetLastError());
    if (!th) return;

    int rounds_run = 0;
    for (int i = 0; i < 40; i++) {
        void *p = VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) break;
        /* Touch every page so the kernel has real PTEs to tear down during VirtualFree */
        BYTE *b = (BYTE *)p;
        for (SIZE_T off = 0; off < sz; off += 4096) b[off] = (BYTE)(i + 1);
        r.target = p;
        InterlockedExchange(&r.phase, 1);
        SwitchToThread();
        VirtualFree(p, 0, MEM_RELEASE);
        while (InterlockedCompareExchange(&r.phase, 0, 0) == 1) SwitchToThread();
        rounds_run++;
        if (InterlockedCompareExchange(&r.eexist_hits, 0, 0) > 0) break;
    }

    InterlockedExchange(&r.phase, 3);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(rounds_run > 0, "H18B-1 ran 0 rounds");
    CHECK(r.eexist_hits == 0, "H18B-1 spurious ERROR_INVALID_ADDRESS after VirtualQuery==MEM_FREE: %ld hits (ok=%ld, rounds=%d)",
          r.eexist_hits, r.ok_hits, rounds_run);
}

/* ================================================================== 2. H18B-2: Stuck susp_sig_pending */
typedef LONGLONG (WINAPI *region_test_t)(int, DWORD);

typedef struct {
    region_test_t fn;
    DWORD mask;
    HANDLE ev_armed;
    volatile LONG stop;
    volatile LONG hook_ret;
    volatile LONG ticks;
} susp_worker_t;

static DWORD WINAPI susp_stuck_worker(void *arg)
{
    susp_worker_t *w = (susp_worker_t *)arg;
    LONGLONG r = w->fn(66, w->mask);
    InterlockedExchange(&w->hook_ret, (LONG)r);
    SetEvent(w->ev_armed);
    while (!InterlockedCompareExchange(&w->stop, 0, 0)) {
        InterlockedIncrement(&w->ticks);
    }
    return 0;
}

typedef struct {
    HANDLE target;
    volatile DWORD prev;
    volatile DWORD err;
} susp_caller_t;

static DWORD WINAPI susp_caller_proc(void *arg)
{
    susp_caller_t *c = (susp_caller_t *)arg;
    SetLastError(0);
    c->prev = SuspendThread(c->target);
    c->err = GetLastError();
    return 0;
}

static void test_h18b2_susp_sig_pending_stuck(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    region_test_t rtest = k32 ? (region_test_t)GetProcAddress(k32, "TitaniaRegionTest") : NULL;
    CHECK(rtest != NULL, "H18B-2 TitaniaRegionTest export missing");
    if (!rtest) return;

    const DWORD masks[3] = { 1u, 2u, 3u };
    for (int m = 0; m < 3; m++) {
        susp_worker_t w;
        memset(&w, 0, sizeof w);
        w.fn = rtest;
        w.mask = masks[m];
        w.hook_ret = -1;
        w.ev_armed = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE wth = CreateThread(NULL, 0, susp_stuck_worker, &w, 0, NULL);
        CHECK(wth != NULL && w.ev_armed != NULL, "H18B-2 setup failed for mask=%lu", masks[m]);
        if (!wth || !w.ev_armed) {
            if (wth) CloseHandle(wth);
            if (w.ev_armed) CloseHandle(w.ev_armed);
            continue;
        }
        CHECK(WaitForSingleObject(w.ev_armed, 3000) == WAIT_OBJECT_0, "H18B-2 worker arm timeout (mask=%lu)", masks[m]);
        CHECK(w.hook_ret == 0, "H18B-2 TitaniaRegionTest(66, %lu) returned %ld (need TITANIA_TEST_HOOKS=1 + op 66)", masks[m], w.hook_ret);

        susp_caller_t c = { wth, (DWORD)-1, 0 };
        HANDLE cth = CreateThread(NULL, 0, susp_caller_proc, &c, 0, NULL);
        DWORD wr = cth ? WaitForSingleObject(cth, 1500) : WAIT_FAILED;
        CHECK(wr == WAIT_OBJECT_0, "H18B-2 SuspendThread deadlocked with stuck susp_sig_pending mask=%lu", masks[m]);
        if (wr == WAIT_OBJECT_0) {
            CHECK(c.prev == 0, "H18B-2 SuspendThread prev=%lu err=%lu (mask=%lu)", c.prev, c.err, masks[m]);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(wth, &ctx), "H18B-2 GetThreadContext failed (%lu)", GetLastError());
            DWORD res = ResumeThread(wth);
            CHECK(res == 1, "H18B-2 ResumeThread returned %lu (expected 1)", res);
        }
        InterlockedExchange(&w.stop, 1);
        if (wr == WAIT_OBJECT_0) {
            WaitForSingleObject(wth, 3000);
            CloseHandle(wth);
            CloseHandle(cth);
        } else {
            /* Do not leak a wedged suspender holding suspend_lock into later tests */
            CloseHandle(w.ev_armed);
            return;
        }
        CloseHandle(w.ev_armed);
    }
}

/* ================================================================== 3. H18B-3: Loader hook-chaining */
typedef struct {
    BYTE *addr;
    BYTE orig[16];
    size_t len;
} hook_t;

static int hook_install(FARPROC target, void *detour, hook_t *h)
{
    DWORD old = 0;
    h->addr = (BYTE *)target;
    if (!target) return 0;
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
    if (!VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(h->orig, h->addr, h->len);
    memcpy(h->addr, jmp, h->len);
    FlushInstructionCache(GetCurrentProcess(), h->addr, h->len);
    VirtualProtect(h->addr, h->len, old, &old);
    return 1;
}

static void hook_remove(hook_t *h)
{
    DWORD old = 0;
    if (!h->addr) return;
    if (VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(h->addr, h->orig, h->len);
        FlushInstructionCache(GetCurrentProcess(), h->addr, h->len);
        VirtualProtect(h->addr, h->len, old, &old);
    }
    h->addr = NULL;
}

static HMODULE g_kb, g_exe;
static uintptr_t g_kb_lo, g_kb_hi, g_exe_lo, g_exe_hi;
static volatile LONG g_h3_hits[4]; /* 0=RtlPcToFileHeader, 1=LdrGetDllHandleEx, 2=LdrLoadDll, 3=LdrUnloadDll */
static volatile LONG g_h3_bad;
static char g_h3_bad_msg[256];

static void h3_bad(const char *what, const char *why, const void *a, const void *b)
{
    if (InterlockedIncrement(&g_h3_bad) == 1)
        snprintf(g_h3_bad_msg, sizeof g_h3_bad_msg, "%s: %s (%p, %p)", what, why, a, b);
}

static int in_mod(uintptr_t pc, uintptr_t lo, uintptr_t hi)
{
    return pc >= lo && pc < hi;
}

#ifdef _WIN64
static __attribute__((noinline)) void h3_check_unwind(void *ret, const char *what)
{
    CONTEXT c;
    RtlCaptureContext(&c);
    int own = 1, i;
    for (i = 0; i < 24; i++) {
        DWORD64 base = 0, frame = 0, sp = c.Rsp;
        void *hd = NULL;
        if (own && c.Rip == (DWORD64)(uintptr_t)ret) own = 0;
        if (!own && !in_mod((uintptr_t)c.Rip, g_kb_lo, g_kb_hi)) break;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { h3_bad(what, "no RUNTIME_FUNCTION during unwind", (void *)(uintptr_t)c.Rip, (void *)(intptr_t)i); return; }
        if (base != (DWORD64)(uintptr_t)(own ? g_exe : g_kb)) {
            h3_bad(what, own ? "hook frame left exe" : "kernelbase frame base mismatch", (void *)(uintptr_t)base, (void *)(uintptr_t)c.Rip);
            return;
        }
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
        if (c.Rsp <= sp) { h3_bad(what, "rsp did not grow", (void *)(uintptr_t)sp, (void *)(uintptr_t)c.Rsp); return; }
    }
    if (own || i == 24) { h3_bad(what, "failed to unwind through kernelbase", (void *)(uintptr_t)c.Rip, ret); return; }
    if (!in_mod((uintptr_t)c.Rip, g_exe_lo, g_exe_hi)) {
        h3_bad(what, "unwound outside test exe (missing TT_NT_BRIDGE?)", (void *)(uintptr_t)c.Rip, (void *)g_exe);
        return;
    }
    DWORD64 base = 0;
    if (!RtlLookupFunctionEntry(c.Rip, &base, NULL) || base != (DWORD64)(uintptr_t)g_exe) {
        h3_bad(what, "caller frame has no exe RUNTIME_FUNCTION", (void *)(uintptr_t)c.Rip, (void *)(uintptr_t)base);
        return;
    }
}
#endif

static __attribute__((noinline)) void h3_seen(void *ret, int idx, const char *what)
{
    InterlockedIncrement(&g_h3_hits[idx]);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!in_mod((uintptr_t)ret, g_kb_lo, g_kb_hi)) {
        h3_bad(what, "return address not in kernelbase.dll", ret, (void *)g_kb);
        return;
    }
    if (!VirtualQuery(ret, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE || mbi.AllocationBase != (void *)g_kb) {
        h3_bad(what, "return address not MEM_IMAGE in kernelbase", ret, mbi.AllocationBase);
        return;
    }
#ifdef _WIN64
    h3_check_unwind(ret, what);
#endif
}

static PVOID WINAPI detour_RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    (void)pc;
    h3_seen(__builtin_return_address(0), 0, "RtlPcToFileHeader");
    if (base) *base = (PVOID)g_exe;
    return (PVOID)g_exe;
}

static NTSTATUS WINAPI detour_LdrGetDllHandleEx(ULONG flags, PWSTR path, PULONG chars, UNICODE_STRING_ *name, PVOID *out)
{
    (void)flags; (void)path; (void)chars; (void)name;
    h3_seen(__builtin_return_address(0), 1, "LdrGetDllHandleEx");
    if (out) *out = (PVOID)g_exe;
    return 0;
}

static NTSTATUS WINAPI detour_LdrLoadDll(PWSTR path, PULONG flags, UNICODE_STRING_ *name, PVOID *out)
{
    (void)path; (void)flags; (void)name;
    h3_seen(__builtin_return_address(0), 2, "LdrLoadDll");
    if (out) *out = (PVOID)g_exe;
    return 0;
}

static volatile LONG g_h3_lud_exit_code;
static NTSTATUS WINAPI detour_LdrUnloadDll(PVOID base)
{
    (void)base;
    h3_seen(__builtin_return_address(0), 3, "LdrUnloadDll");
    LONG ec = InterlockedExchange(&g_h3_lud_exit_code, 0);
    if (ec) ExitThread((DWORD)ec);
    return 0;
}

#ifdef _WIN64
static volatile DWORD g_h3_fls_exc;
int h3_seh_call(void (*fn)(void));
extern char h3_seh_land[];
__asm__(
    ".text\n"
    ".globl h3_seh_call\n"
    ".def h3_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc h3_seh_call\n"
    "h3_seh_call:\n"
    "\tsubq $40, %rsp\n"
    "\t.seh_stackalloc 40\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler h3_seh_handler, @except, @unwind\n"
    "\tcall *%rcx\n"
    "\txorl %eax, %eax\n"
    ".globl h3_seh_land\n"
    "h3_seh_land:\n"
    "\taddq $40, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION h3_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    g_h3_fls_exc = r->ExceptionCode;
    RtlUnwindEx(frame, h3_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}

static void h3_raise_for_fls(void)
{
    RaiseException(0xE0018B30u, 0, 0, NULL);
}
#endif

static volatile LONG g_h3_fls_runs;
static volatile LONG g_h3_fls_ok;
static DWORD g_h3_fls_idx = FLS_OUT_OF_INDEXES;

static VOID WINAPI h3_fls_cb(PVOID data)
{
    if (!data) return;
    InterlockedIncrement(&g_h3_fls_runs);
    /* Bridged Win32 call in thread teardown: if tt_ntb_host_rec leaked from FreeLibraryAndExitThread
     * or ExitThread-in-hook, this creates a self-cycle on tt_ntb_host_rec and RtlUnwindEx hangs forever. */
    HMODULE hm = GetModuleHandleW(NULL);
    int ok = (hm == g_exe);
#ifdef _WIN64
    g_h3_fls_exc = 0;
    int caught = h3_seh_call(h3_raise_for_fls);
    ok = ok && caught && g_h3_fls_exc == 0xE0018B30u;
#endif
    if (ok) InterlockedIncrement(&g_h3_fls_ok);
}

static DWORD WINAPI h3_free_and_exit_worker(void *arg)
{
    if (g_h3_fls_idx != FLS_OUT_OF_INDEXES) FlsSetValue(g_h3_fls_idx, (PVOID)1);
    FreeLibraryAndExitThread((HMODULE)arg, 42);
    return 0;
}

static DWORD WINAPI h3_hook_exit_worker(void *arg)
{
    if (g_h3_fls_idx != FLS_OUT_OF_INDEXES) FlsSetValue(g_h3_fls_idx, (PVOID)1);
    InterlockedExchange(&g_h3_lud_exit_code, 43);
    FreeLibrary((HMODULE)arg);
    return 0;
}

static void test_h18b3_loader_hook_chaining(void)
{
    g_kb = GetModuleHandleA("kernelbase.dll");
    g_exe = GetModuleHandleA(NULL);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(g_kb && g_exe && ntdll, "H18B-3 base modules missing");
    if (!g_kb || !g_exe || !ntdll) return;

    IMAGE_NT_HEADERS *kb_nt = (IMAGE_NT_HEADERS *)((BYTE *)g_kb + ((IMAGE_DOS_HEADER *)g_kb)->e_lfanew);
    IMAGE_NT_HEADERS *ex_nt = (IMAGE_NT_HEADERS *)((BYTE *)g_exe + ((IMAGE_DOS_HEADER *)g_exe)->e_lfanew);
    g_kb_lo = (uintptr_t)g_kb;
    g_kb_hi = g_kb_lo + kb_nt->OptionalHeader.SizeOfImage;
    g_exe_lo = (uintptr_t)g_exe;
    g_exe_hi = g_exe_lo + ex_nt->OptionalHeader.SizeOfImage;

    FARPROC p_pcfh = GetProcAddress(ntdll, "RtlPcToFileHeader");
    FARPROC p_gdhe = GetProcAddress(ntdll, "LdrGetDllHandleEx");
    FARPROC p_lld  = GetProcAddress(ntdll, "LdrLoadDll");
    FARPROC p_lud  = GetProcAddress(ntdll, "LdrUnloadDll");
    CHECK(p_pcfh && p_gdhe && p_lld && p_lud, "H18B-3 ntdll exports missing");
    if (!p_pcfh || !p_gdhe || !p_lld || !p_lud) return;

    hook_t hk[4];
    memset(hk, 0, sizeof hk);
    CHECK(hook_install(p_pcfh, (void *)detour_RtlPcToFileHeader, &hk[0]), "H18B-3 hook RtlPcToFileHeader");
    CHECK(hook_install(p_gdhe, (void *)detour_LdrGetDllHandleEx, &hk[1]), "H18B-3 hook LdrGetDllHandleEx");
    CHECK(hook_install(p_lld,  (void *)detour_LdrLoadDll, &hk[2]),        "H18B-3 hook LdrLoadDll");
    CHECK(hook_install(p_lud,  (void *)detour_LdrUnloadDll, &hk[3]),      "H18B-3 hook LdrUnloadDll");

    /* 1. RtlPcToFileHeader via GetModuleHandleExW/A(FROM_ADDRESS) */
    HMODULE out = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)(const void *)&test_h18b3_loader_hook_chaining, &out) && out == g_exe,
          "H18B-3 GetModuleHandleExW(FROM_ADDRESS) failed");
    out = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCSTR)(const void *)&test_h18b3_loader_hook_chaining, &out) && out == g_exe,
          "H18B-3 GetModuleHandleExA(FROM_ADDRESS) failed");

    /* 2. LdrGetDllHandleEx via GetModuleHandle{W,A,ExW,ExA} */
    CHECK(GetModuleHandleW(L"kernel32.dll") == g_exe, "H18B-3 GetModuleHandleW chained");
    CHECK(GetModuleHandleA("kernel32.dll") == g_exe,  "H18B-3 GetModuleHandleA chained");
    out = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", &out) && out == g_exe,
          "H18B-3 GetModuleHandleExW(name) chained");
    out = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", &out) && out == g_exe,
          "H18B-3 GetModuleHandleExA(name) chained");

    /* 3. LdrLoadDll via LoadLibrary{W,A,ExW,ExA} */
    CHECK(LoadLibraryW(L"h18_fake_mod.dll") == g_exe,           "H18B-3 LoadLibraryW chained");
    CHECK(LoadLibraryA("h18_fake_mod.dll") == g_exe,            "H18B-3 LoadLibraryA chained");
    CHECK(LoadLibraryExW(L"h18_fake_mod.dll", NULL, 0) == g_exe,"H18B-3 LoadLibraryExW chained");
    CHECK(LoadLibraryExA("h18_fake_mod.dll", NULL, 0) == g_exe, "H18B-3 LoadLibraryExA chained");

    /* 4. LdrUnloadDll via FreeLibrary, FreeLibraryAndExitThread (+ FLS teardown SEH unwind), and ExitThread inside hook */
    CHECK(FreeLibrary(g_exe), "H18B-3 FreeLibrary chained");
    g_h3_fls_runs = 0;
    g_h3_fls_ok = 0;
    g_h3_fls_idx = FlsAlloc(h3_fls_cb);
    CHECK(g_h3_fls_idx != FLS_OUT_OF_INDEXES, "H18B-3 FlsAlloc");
    HANDLE fth = CreateThread(NULL, 0, h3_free_and_exit_worker, (void *)g_exe, 0, NULL);
    CHECK(fth != NULL, "H18B-3 FreeLibraryAndExitThread worker");
    if (fth) {
        DWORD ec = 0;
        CHECK(WaitForSingleObject(fth, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(fth, &ec) && ec == 42,
              "H18B-3 FreeLibraryAndExitThread exit code (%lu)", ec);
        CloseHandle(fth);
    }
    HANDLE eth = CreateThread(NULL, 0, h3_hook_exit_worker, (void *)g_exe, 0, NULL);
    CHECK(eth != NULL, "H18B-3 ExitThread-in-LdrUnloadDll-hook worker");
    if (eth) {
        DWORD ec = 0;
        CHECK(WaitForSingleObject(eth, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(eth, &ec) && ec == 43,
              "H18B-3 ExitThread-in-LdrUnloadDll-hook exit code (%lu)", ec);
        CloseHandle(eth);
    }
    if (g_h3_fls_idx != FLS_OUT_OF_INDEXES) {
        FlsFree(g_h3_fls_idx);
        g_h3_fls_idx = FLS_OUT_OF_INDEXES;
    }
    CHECK(g_h3_fls_runs == 2 && g_h3_fls_ok == 2,
          "H18B-3 FLS teardown bridged-call + SEH unwind (runs=%ld ok=%ld, want 2/2)", g_h3_fls_runs, g_h3_fls_ok);

    for (int i = 0; i < 4; i++) hook_remove(&hk[i]);

    CHECK(g_h3_hits[0] >= 2, "H18B-3 RtlPcToFileHeader hits=%ld (expected >=2)", g_h3_hits[0]);
    CHECK(g_h3_hits[1] >= 4, "H18B-3 LdrGetDllHandleEx hits=%ld (expected >=4)", g_h3_hits[1]);
    CHECK(g_h3_hits[2] >= 4, "H18B-3 LdrLoadDll hits=%ld (expected >=4)", g_h3_hits[2]);
    CHECK(g_h3_hits[3] >= 2, "H18B-3 LdrUnloadDll hits=%ld (expected >=2)", g_h3_hits[3]);
    CHECK(g_h3_bad == 0,     "H18B-3 hook-chain violation (%ld): %s", g_h3_bad, g_h3_bad_msg);
}

/* ================================================================== 4. H18B-4: FileView::map_fd hidden */
#define H4_FILE_SZ (6u << 20) /* 6 MiB non-PE file */
#define H4_BASE_CAP 256
typedef struct {
    uintptr_t bases[H4_BASE_CAP];
    int nbases;
    volatile LONG stop;
    volatile LONG leaked;
    uintptr_t leak_base;
    SIZE_T leak_size;
} fv_scan_t;

static int in_baseline(const fv_scan_t *s, uintptr_t b)
{
    for (int i = 0; i < s->nbases; i++) if (s->bases[i] == b) return 1;
    return 0;
}

static DWORD WINAPI fv_scan_worker(void *arg)
{
    fv_scan_t *s = (fv_scan_t *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        uintptr_t addr = 0x10000u;
        MEMORY_BASIC_INFORMATION mbi;
        for (;;) {
            memset(&mbi, 0, sizeof mbi);
            if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
                mbi.RegionSize >= (5u << 20) && mbi.RegionSize <= (8u << 20) &&
                !in_baseline(s, (uintptr_t)mbi.AllocationBase)) {
                s->leak_base = (uintptr_t)mbi.BaseAddress;
                s->leak_size = mbi.RegionSize;
                InterlockedIncrement(&s->leaked);
                return 0;
            }
            uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
    }
    return 0;
}

static void test_h18b4_fileview_hidden(void)
{
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "H18B-4 GetTempPathW");
    if (!n) return;
    swprintf(fpath, MAX_PATH, L"%sh18b4_nonpe_%lu.bin", tmpdir, GetCurrentProcessId());

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H18B-4 CreateFileW (%lu)", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    BYTE *chunk = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(chunk, 0xFF, 65536); /* non-PE, non-DER, non-Base64 data */
    for (SIZE_T off = 0; off < H4_FILE_SZ; off += 65536) {
        DWORD wr = 0;
        WriteFile(hf, chunk, 65536, &wr, NULL);
    }
    VirtualFree(chunk, 0, MEM_RELEASE);
    CloseHandle(hf);

    fv_scan_t sc;
    memset(&sc, 0, sizeof sc);
    /* Snapshot baseline large MEM_PRIVATE PAGE_READWRITE regions */
    uintptr_t addr = 0x10000u;
    MEMORY_BASIC_INFORMATION mbi;
    for (;;) {
        memset(&mbi, 0, sizeof mbi);
        if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
            mbi.RegionSize >= (5u << 20) && mbi.RegionSize <= (8u << 20) && sc.nbases < H4_BASE_CAP) {
            sc.bases[sc.nbases++] = (uintptr_t)mbi.AllocationBase;
        }
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }

    HANDLE sth = CreateThread(NULL, 0, fv_scan_worker, &sc, 0, NULL);
    CHECK(sth != NULL, "H18B-4 CreateThread failed");
    if (sth) {
        for (int i = 0; i < 25 && !InterlockedCompareExchange(&sc.leaked, 0, 0); i++) {
            DWORD enc = 0, ct = 0, ft = 0;
            CryptQueryObject(CERT_QUERY_OBJECT_FILE, fpath,
                             CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_BINARY,
                             0, &enc, &ct, &ft, NULL, NULL, NULL);
        }
        InterlockedExchange(&sc.stop, 1);
        WaitForSingleObject(sth, 5000);
        CloseHandle(sth);
    }

    DeleteFileW(fpath);
    CHECK(sc.leaked == 0, "H18B-4 FileView::map_fd raw host mmap exposed to VirtualQuery (base=%p size=%#Ix)",
          (void *)sc.leak_base, sc.leak_size);
}

/* ================================================================== 5. H18B-7: >4096-WCHAR paths */
static void test_h18b7_long_path_wvt_cqo(void)
{
    WCHAR exe_path[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(elen > 3 && exe_path[1] == L':' && exe_path[2] == L'\\', "H18B-7 GetModuleFileNameW");
    if (elen <= 3) return;

    /* Build a >4200-WCHAR regular path with redundant .\ segments pointing to our own PE exe */
    const size_t cap = 5000;
    WCHAR *long_pe = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(WCHAR));
    CHECK(long_pe != NULL, "H18B-7 HeapAlloc");
    if (!long_pe) return;

    size_t pos = 0;
    long_pe[pos++] = exe_path[0];
    long_pe[pos++] = L':';
    long_pe[pos++] = L'\\';
    while (pos < 4200) {
        long_pe[pos++] = L'.';
        long_pe[pos++] = L'\\';
    }
    wcscpy(long_pe + pos, exe_path + 3);
    size_t total_len = wcslen(long_pe);
    CHECK(total_len > 4096, "H18B-7 constructed path length=%Iu", total_len);

    /* 5a. CryptQueryObject on >4096-WCHAR path to real PE (unsigned): must NOT fail with E_INVALIDARG */
    DWORD enc = 0, ct = 0, ft = 0;
    SetLastError(0);
    BOOL cqo = CryptQueryObject(CERT_QUERY_OBJECT_FILE, long_pe,
                                CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                0, &enc, &ct, &ft, NULL, NULL, NULL);
    DWORD cqo_err = GetLastError();
    CHECK(!cqo && cqo_err != (DWORD)E_INVALIDARG && cqo_err != 0x80070002u,
          "H18B-7 CryptQueryObject(>4096-WCHAR real PE) got ok=%d err=%#lx (E_INVALIDARG=0x80070057)", cqo, cqo_err);

    /* 5b. CryptQueryObject on >4096-WCHAR \\?\ non-existent path: must fail with FILE_NOT_FOUND, not E_INVALIDARG */
    WCHAR *ext_missing = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(WCHAR));
    if (ext_missing) {
        wcscpy(ext_missing, L"\\\\?\\C:\\");
        size_t p = wcslen(ext_missing);
        while (p < 4200) ext_missing[p++] = L'a';
        wcscpy(ext_missing + p, L".cer");
        SetLastError(0);
        BOOL cqo2 = CryptQueryObject(CERT_QUERY_OBJECT_FILE, ext_missing,
                                     CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                     0, &enc, &ct, &ft, NULL, NULL, NULL);
        DWORD err2 = GetLastError();
        CHECK(!cqo2 && err2 == 0x80070002u,
              "H18B-7 CryptQueryObject(>4096-WCHAR \\\\?\\ missing) got ok=%d err=%#lx (want 0x80070002)", cqo2, err2);
        HeapFree(GetProcessHeap(), 0, ext_missing);
    }

    /* 5c. WinVerifyTrust(WTD_CHOICE_FILE) on >4096-WCHAR path to real unsigned PE:
     *     must open PE and return TRUST_E_NOSIGNATURE (0x800B0100), NOT CRYPT_E_FILE_ERROR (0x80092003) */
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO wfi;
    memset(&wfi, 0, sizeof wfi);
    wfi.cbStruct = sizeof wfi;
    wfi.pcwszFilePath = long_pe;
    WINTRUST_DATA wtd;
    memset(&wtd, 0, sizeof wtd);
    wtd.cbStruct = sizeof wtd;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &wfi;
    wtd.dwStateAction = WTD_STATEACTION_IGNORE;
    LONG wvt = WinVerifyTrust(NULL, &act, &wtd);
    CHECK(wvt == (LONG)0x800B0100,
          "H18B-7 WinVerifyTrust(WTD_CHOICE_FILE, >4096 WCHARs) returned %#lx (want TRUST_E_NOSIGNATURE 0x800b0100, not CRYPT_E_FILE_ERROR 0x80092003)",
          (unsigned long)wvt);

    /* 5d. WinVerifyTrust(WTD_CHOICE_CATALOG) with >4096-WCHAR catalog path, member path, and member tag */
    WCHAR tmpdir[MAX_PATH], cat_short[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH - 32, "H18B-7 GetTempPathW");
    if (tn > 0 && tn < MAX_PATH - 32) {
        swprintf(cat_short, MAX_PATH, L"%sh18b7_%lu.cat", tmpdir, GetCurrentProcessId());
        WCHAR *long_cat = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(WCHAR));
        WCHAR *long_tag = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(WCHAR));
        WCHAR *bad_long_tag = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(WCHAR));
        HANDLE hpe = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, 0, NULL);
        if (long_cat && long_tag && bad_long_tag && hpe != INVALID_HANDLE_VALUE) {
            static const GUID GUID_SIP_PE_ = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
            SIP_SUBJECTINFO si;
            memset(&si, 0, sizeof si);
            si.cbSize = sizeof si;
            si.pgSubjectType = (GUID *)&GUID_SIP_PE_;
            si.hFile = hpe;
            si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            DWORD cb_ind = 0;
            BOOL sip_ok = CryptSIPCreateIndirectData(&si, &cb_ind, NULL) && cb_ind >= sizeof(SIP_INDIRECT_DATA);
            SIP_INDIRECT_DATA *ind = sip_ok ? (SIP_INDIRECT_DATA *)calloc(1, cb_ind) : NULL;
            sip_ok = ind && CryptSIPCreateIndirectData(&si, &cb_ind, ind);
            CloseHandle(hpe);
            hpe = INVALID_HANDLE_VALUE;

            for (size_t i = 0; i < 4200; i++) { long_tag[i] = L'T'; bad_long_tag[i] = L'X'; }
            long_tag[4200] = 0;
            bad_long_tag[4200] = 0;

            size_t cpos = 0;
            long_cat[cpos++] = cat_short[0];
            long_cat[cpos++] = L':';
            long_cat[cpos++] = L'\\';
            while (cpos < 4200) { long_cat[cpos++] = L'.'; long_cat[cpos++] = L'\\'; }
            wcscpy(long_cat + cpos, cat_short + 3);

            HANDLE hcat = sip_ok ? CryptCATOpen(cat_short, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_2, 0) : INVALID_HANDLE_VALUE;
            BOOL cat_ok = hcat != INVALID_HANDLE_VALUE &&
                          CryptCATPutMemberInfo(hcat, NULL, (WCHAR *)L"h18b7_tag", (GUID *)&GUID_SIP_PE_, 0x200, cb_ind, (BYTE *)ind) != NULL &&
                          CryptCATPersistStore(hcat);
            if (hcat != INVALID_HANDLE_VALUE) CryptCATClose(hcat);
            free(ind);
            CHECK(cat_ok, "H18B-7 create test catalog");

            if (cat_ok) {
                WINTRUST_CATALOG_INFO wci;
                /* (i) >4096-WCHAR catalog path + >4096-WCHAR member path: reaches signature check (0x800B0100), not 0x800B0003 */
                memset(&wci, 0, sizeof wci);
                wci.cbStruct = sizeof wci;
                wci.pcwszCatalogFilePath = long_cat;
                wci.pcwszMemberFilePath = long_pe;
                wci.pcwszMemberTag = L"h18b7_tag";
                memset(&wtd, 0, sizeof wtd);
                wtd.cbStruct = sizeof wtd;
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtd.pCatalog = &wci;
                wtd.dwStateAction = WTD_STATEACTION_IGNORE;
                LONG r_all = WinVerifyTrust(NULL, &act, &wtd);
                CHECK(r_all == (LONG)0x800B0100,
                      "H18B-7 WTD_CHOICE_CATALOG (>4096-WCHAR catalog+member) returned %#lx (want 0x800b0100, not 0x800b0003)",
                      (unsigned long)r_all);

                /* (ii) Short catalog + >4096-WCHAR member path only: must not fail 0x800B0003 */
                wci.pcwszCatalogFilePath = cat_short;
                wci.pcwszMemberFilePath = long_pe;
                wci.pcwszMemberTag = L"h18b7_tag";
                LONG r_mem = WinVerifyTrust(NULL, &act, &wtd);
                CHECK(r_mem == (LONG)0x800B0100,
                      "H18B-7 WTD_CHOICE_CATALOG (>4096-WCHAR member path) returned %#lx (want 0x800b0100)",
                      (unsigned long)r_mem);

                /* (iii) Mismatched >4096-WCHAR member tag must NOT be silently dropped to NULL (must fail TRUST_E_BAD_DIGEST 0x80096010) */
                wci.pcwszCatalogFilePath = cat_short;
                wci.pcwszMemberFilePath = exe_path;
                wci.pcwszMemberTag = bad_long_tag;
                LONG r_tag = WinVerifyTrust(NULL, &act, &wtd);
                CHECK(r_tag == (LONG)0x80096010,
                      "H18B-7 WTD_CHOICE_CATALOG (mismatched >4096-WCHAR tag) returned %#lx (want TRUST_E_BAD_DIGEST 0x80096010)",
                      (unsigned long)r_tag);
            }
            DeleteFileW(cat_short);
        } else {
            CHECK(0, "H18B-7 catalog test setup failed");
        }
        if (hpe != INVALID_HANDLE_VALUE) CloseHandle(hpe);
        if (long_cat) HeapFree(GetProcessHeap(), 0, long_cat);
        if (long_tag) HeapFree(GetProcessHeap(), 0, long_tag);
        if (bad_long_tag) HeapFree(GetProcessHeap(), 0, bad_long_tag);
    }

    HeapFree(GetProcessHeap(), 0, long_pe);
}

int main(void)
{
    test_h18b1_pool_vm_busy();
    test_h18b2_susp_sig_pending_stuck();
    test_h18b3_loader_hook_chaining();
    test_h18b4_fileview_hidden();
    test_h18b7_long_path_wvt_cqo();

    if (g_fail) {
        printf("TEST_H18_VMAC_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H18_VMAC_1440 OK (%d checks)\n", g_pass);
    return 0;
}
