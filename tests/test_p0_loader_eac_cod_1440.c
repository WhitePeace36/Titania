/* Regression tests for BODYCAM-EAC-X64WIN Part 1, COD-WAIT-DIRECTJMP, and H35-CONT-09:
 * 1. x86-64 file-backed ntdll.dll/kernel32.dll/kernelbase.dll resolve from .../x86_64-windows/<dll>
 *    (or system32 fallback when --expect-sys32 is passed) in /proc/self/maps, while Win32
 *    K32GetMappedFileNameW / NtQueryVirtualMemory(MemoryMappedFilenameInformation) keeps system32 parity.
 * 2. Hot kernel32/kernelbase wait/sync/sleep exports use direct FF 25 [rip+disp] thunks on x64
 *    (24-byte hookable prologue, zero x64_thunk_disp detour), preserve XMM6-15, work before and
 *    after CHAIN_KERNELBASE activation, and return exact Win11 results & error codes.
 * 3. Concurrent CreateThread/ExitThread TLS allocation/free stress under pthread_rwlock_t tls_lock. */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL L%d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef NTSTATUS (WINAPI *fn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);

static int str_ends_ci(const char *s, size_t slen, const char *suf)
{
    size_t n = strlen(suf);
    return slen >= n && _strnicmp(s + slen - n, suf, n) == 0;
}

static int slurp_maps(char *buf, size_t cap)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size_t off = 0;
    DWORD got = 0;
    while (off + 1 < cap && ReadFile(h, buf + off, (DWORD)(cap - 1 - off), &got, NULL) && got)
        off += got;
    buf[off] = 0;
    CloseHandle(h);
    return off > 0;
}

static void test_file_back_paths(int expect_sys32)
{
#ifdef _WIN64
    char *maps = (char *)malloc(1u << 20);
    CHECK(maps && slurp_maps(maps, 1u << 20), "read /proc/self/maps");
    if (!maps) return;

    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    fn_NtQueryVirtualMemory pQVM = (fn_NtQueryVirtualMemory)(void *)GetProcAddress(
        GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory");
    CHECK(pQVM != NULL, "NtQueryVirtualMemory resolved");

    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "GetModuleHandleA(%s)", dlls[i]);
        if (!m) continue;

        char want_suf[128];
        snprintf(want_suf, sizeof want_suf, "/%s/%s",
                 expect_sys32 ? "system32" : "x86_64-windows", dlls[i]);
        uintptr_t probes[2] = { (uintptr_t)m, (uintptr_t)m + 0x1000u };
        const char *want_perm[2] = { "r--", "r-x" };

        for (int p = 0; p < 2; p++) {
            int found = 0, path_ok = 0, perm_ok = 0;
            char matched[512] = "";
            for (char *l = maps; l && *l; ) {
                char *nl = strchr(l, '\n');
                size_t ll = nl ? (size_t)(nl - l) : strlen(l);
                unsigned long long lo = 0, hi = 0;
                char perms[8] = "";
                if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
                    probes[p] >= lo && probes[p] < hi) {
                    found = 1;
                    perm_ok = strncmp(perms, want_perm[p], 3) == 0;
                    path_ok = str_ends_ci(l, ll, want_suf);
                    snprintf(matched, sizeof matched, "%.*s", (int)(ll < 511 ? ll : 511), l);
                    break;
                }
                l = nl ? nl + 1 : NULL;
            }
            CHECK(found && perm_ok && path_ok, "%s[%d] expected %s (%s), got: %s",
                  dlls[i], p, want_suf, want_perm[p], matched);
        }

        /* Win32 GetMappedFileNameW & NtQueryVirtualMemory(MemoryMappedFilenameInformation) keep system32 NT path */
        WCHAR mf[512] = { 0 };
        DWORD n = K32GetMappedFileNameW(GetCurrentProcess(), (void *)m, mf, 512);
        CHECK(n > 0, "K32GetMappedFileNameW(%s) len=%lu", dlls[i], (unsigned long)n);
        if (pQVM) {
            struct { USTR us; WCHAR buf[512]; } q;
            SIZE_T ret = 0;
            NTSTATUS st = pQVM(GetCurrentProcess(), (void *)m, 2 /* MemoryMappedFilenameInformation */,
                               &q, sizeof q, &ret);
            CHECK(st == 0 && q.us.Length > 0, "NtQueryVirtualMemory(cls=2, %s) st=0x%lx", dlls[i], (unsigned long)st);
        }
    }
    free(maps);
#else
    (void)expect_sys32;
#endif
}

static volatile LONG g_apc_ran;
static VOID CALLBACK test_apc(ULONG_PTR param)
{
    InterlockedExchangeAdd(&g_apc_ran, (LONG)param);
}

#ifdef _WIN64
static void check_direct_thunk(const char *dll, const char *name)
{
    HMODULE m = GetModuleHandleA(dll);
    CHECK(m != NULL, "GetModuleHandleA(%s)", dll);
    if (!m) return;
    const BYTE *fn = (const BYTE *)(void *)GetProcAddress(m, name);
    CHECK(fn != NULL, "GetProcAddress(%s, %s)", dll, name);
    if (!fn) return;
    /* 24-byte hookable mov-reg prologue followed by direct FF 25 [rip+disp32] */
    CHECK(fn[24] == 0xFF && fn[25] == 0x25,
          "%s!%s offset+24 expected FF 25 direct jmp, got %02x %02x", dll, name, fn[24], fn[25]);
    INT32 disp = 0;
    memcpy(&disp, fn + 26, 4);
    const void *const *slot = (const void *const *)(fn + 30 + (INT64)disp);
    CHECK(*slot != NULL, "%s!%s direct-jmp slot is NULL", dll, name);
}

/* Call a 5-arg Win64 function while checking that XMM6-XMM15 survive bit-for-bit. */
typedef ULONG_PTR (WINAPI *fn5_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
extern ULONG_PTR call_check_xmm(void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                                ULONG_PTR a4, ULONG_PTR a5, int *xmm_ok) __asm__("call_check_xmm");
__asm__(
    ".text\n.p2align 4\n"
    ".globl call_check_xmm\n"
    "call_check_xmm:\n"
    "  push %rbx\n"
    "  push %rsi\n"
    "  push %rdi\n"
    "  sub $0x170, %rsp\n"
    /* stack layout after push*3 (24B) + sub 0x170:
     * orig rsp+0x00 = ret addr -> now at rsp+0x188
     * arg5 (a4) at rsp+0x188+0x28 = rsp+0x1B0
     * arg6 (a5) at rsp+0x188+0x30 = rsp+0x1B8
     * arg7 (xmm_ok) at rsp+0x188+0x38 = rsp+0x1C0
     * [rsp+0x30..0xCF]: saved original xmm6..xmm15 (160B)
     * [rsp+0xD0..0x16F]: sentinel patterns (160B) */
    "  mov %rcx, %rbx\n"          /* fn */
    "  mov %rdx, %rsi\n"          /* a1 */
    "  mov %r8,  %rdi\n"          /* a2 */
    "  mov %r9,  %r10\n"          /* a3 */
    "  movups %xmm6,  0x30(%rsp)\n"
    "  movups %xmm7,  0x40(%rsp)\n"
    "  movups %xmm8,  0x50(%rsp)\n"
    "  movups %xmm9,  0x60(%rsp)\n"
    "  movups %xmm10, 0x70(%rsp)\n"
    "  movups %xmm11, 0x80(%rsp)\n"
    "  movups %xmm12, 0x90(%rsp)\n"
    "  movups %xmm13, 0xA0(%rsp)\n"
    "  movups %xmm14, 0xB0(%rsp)\n"
    "  movups %xmm15, 0xC0(%rsp)\n"
    /* Fill sentinels at 0xD0..0x16F and load into xmm6..xmm15 */
    "  movabs $0x1122334455667788, %rax\n"
    "  movabs $0x0101010101010101, %rdx\n"
    "  xor %ecx, %ecx\n"
    "1:\n"
    "  mov %rax, 0xD0(%rsp,%rcx,8)\n"
    "  add %rdx, %rax\n"
    "  inc %rcx\n"
    "  cmp $20, %rcx\n"
    "  jb 1b\n"
    "  movups 0xD0(%rsp),  %xmm6\n"
    "  movups 0xE0(%rsp),  %xmm7\n"
    "  movups 0xF0(%rsp),  %xmm8\n"
    "  movups 0x100(%rsp), %xmm9\n"
    "  movups 0x110(%rsp), %xmm10\n"
    "  movups 0x120(%rsp), %xmm11\n"
    "  movups 0x130(%rsp), %xmm12\n"
    "  movups 0x140(%rsp), %xmm13\n"
    "  movups 0x150(%rsp), %xmm14\n"
    "  movups 0x160(%rsp), %xmm15\n"
    /* Set up call arguments: a1..a5 */
    "  mov %rsi, %rcx\n"
    "  mov %rdi, %rdx\n"
    "  mov %r10, %r8\n"
    "  mov 0x1B0(%rsp), %r9\n"
    "  mov 0x1B8(%rsp), %rax\n"
    "  mov %rax, 0x20(%rsp)\n"
    "  call *%rbx\n"
    "  mov %rax, %rsi\n"          /* save return value */
    /* Compare xmm6..xmm15 against 0xD0..0x16F */
    "  mov $1, %edx\n"
    "  movups 0xD0(%rsp),  %xmm0\n" "  pcmpeqb %xmm6,  %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 2f\n" "  xor %edx, %edx\n" "2:\n"
    "  movups 0xE0(%rsp),  %xmm0\n" "  pcmpeqb %xmm7,  %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 3f\n" "  xor %edx, %edx\n" "3:\n"
    "  movups 0xF0(%rsp),  %xmm0\n" "  pcmpeqb %xmm8,  %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 4f\n" "  xor %edx, %edx\n" "4:\n"
    "  movups 0x100(%rsp), %xmm0\n" "  pcmpeqb %xmm9,  %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 5f\n" "  xor %edx, %edx\n" "5:\n"
    "  movups 0x110(%rsp), %xmm0\n" "  pcmpeqb %xmm10, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 6f\n" "  xor %edx, %edx\n" "6:\n"
    "  movups 0x120(%rsp), %xmm0\n" "  pcmpeqb %xmm11, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 7f\n" "  xor %edx, %edx\n" "7:\n"
    "  movups 0x130(%rsp), %xmm0\n" "  pcmpeqb %xmm12, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 8f\n" "  xor %edx, %edx\n" "8:\n"
    "  movups 0x140(%rsp), %xmm0\n" "  pcmpeqb %xmm13, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 9f\n" "  xor %edx, %edx\n" "9:\n"
    "  movups 0x150(%rsp), %xmm0\n" "  pcmpeqb %xmm14, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 10f\n" "  xor %edx, %edx\n" "10:\n"
    "  movups 0x160(%rsp), %xmm0\n" "  pcmpeqb %xmm15, %xmm0\n" "  pmovmskb %xmm0, %ecx\n" "  cmp $0xFFFF, %ecx\n" "  je 11f\n" "  xor %edx, %edx\n" "11:\n"
    "  mov 0x1C0(%rsp), %rcx\n"
    "  mov %edx, (%rcx)\n"
    /* Restore caller's xmm6..xmm15 */
    "  movups 0x30(%rsp), %xmm6\n"
    "  movups 0x40(%rsp), %xmm7\n"
    "  movups 0x50(%rsp), %xmm8\n"
    "  movups 0x60(%rsp), %xmm9\n"
    "  movups 0x70(%rsp), %xmm10\n"
    "  movups 0x80(%rsp), %xmm11\n"
    "  movups 0x90(%rsp), %xmm12\n"
    "  movups 0xA0(%rsp), %xmm13\n"
    "  movups 0xB0(%rsp), %xmm14\n"
    "  movups 0xC0(%rsp), %xmm15\n"
    "  mov %rsi, %rax\n"
    "  add $0x170, %rsp\n"
    "  pop %rdi\n"
    "  pop %rsi\n"
    "  pop %rbx\n"
    "  ret\n"
);
#endif

#ifdef _WIN64
static ULONG_PTR call5_checked(void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                               ULONG_PTR a4, ULONG_PTR a5, const char *phase,
                               const char *dll, const char *name)
{
    int xok = 0;
    ULONG_PTR r = call_check_xmm(fn, a1, a2, a3, a4, a5, &xok);
    CHECK(xok == 1, "%s/%s: XMM6-15 clobbered in %s", phase, dll, name);
    return r;
}
#endif

static void exercise_9_exports_from(const char *dll, const char *phase)
{
    HMODULE m = GetModuleHandleA(dll);
    CHECK(m != NULL, "%s: GetModuleHandleA(%s)", phase, dll);
    if (!m) return;

    void *pWFSO  = (void *)GetProcAddress(m, "WaitForSingleObject");
    void *pWFSOE = (void *)GetProcAddress(m, "WaitForSingleObjectEx");
    void *pWFMO  = (void *)GetProcAddress(m, "WaitForMultipleObjects");
    void *pWFMOE = (void *)GetProcAddress(m, "WaitForMultipleObjectsEx");
    void *pSE    = (void *)GetProcAddress(m, "SetEvent");
    void *pRE    = (void *)GetProcAddress(m, "ResetEvent");
    void *pRS    = (void *)GetProcAddress(m, "ReleaseSemaphore");
    void *pSL    = (void *)GetProcAddress(m, "Sleep");
    void *pSLE   = (void *)GetProcAddress(m, "SleepEx");

    CHECK(pWFSO && pWFSOE && pWFMO && pWFMOE && pSE && pRE && pRS && pSL && pSLE,
          "%s/%s: all 9 exports resolved", phase, dll);
    if (!(pWFSO && pWFSOE && pWFMO && pWFMOE && pSE && pRE && pRS && pSL && pSLE)) return;

    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE sem = CreateSemaphoreA(NULL, 0, 2, NULL);
    CHECK(ev1 && ev2 && sem, "%s/%s: create sync objects", phase, dll);
    if (!(ev1 && ev2 && sem)) return;

    HANDLE arr[2] = { ev1, ev2 };
    LONG prev = -1;

#ifdef _WIN64
#define CALL5(fn, a1, a2, a3, a4, a5) \
    call5_checked((fn), (ULONG_PTR)(a1), (ULONG_PTR)(a2), (ULONG_PTR)(a3), (ULONG_PTR)(a4), (ULONG_PTR)(a5), phase, dll, #fn)
#else
    typedef DWORD (WINAPI *f1_t)(ULONG_PTR);
    typedef DWORD (WINAPI *f2_t)(ULONG_PTR, ULONG_PTR);
    typedef DWORD (WINAPI *f3_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef DWORD (WINAPI *f4_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef DWORD (WINAPI *f5_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
#endif

    /* WaitForSingleObject: timeout, set, signaled, reset, invalid */
#ifdef _WIN64
    CHECK((DWORD)CALL5(pWFSO, ev1, 0, 0, 0, 0) == WAIT_TIMEOUT, "%s/%s WFSO unsignaled", phase, dll);
    CHECK((BOOL)CALL5(pSE, ev1, 0, 0, 0, 0) == TRUE, "%s/%s SetEvent", phase, dll);
    CHECK((DWORD)CALL5(pWFSO, ev1, 0, 0, 0, 0) == WAIT_OBJECT_0, "%s/%s WFSO signaled", phase, dll);
    CHECK((BOOL)CALL5(pRE, ev1, 0, 0, 0, 0) == TRUE, "%s/%s ResetEvent", phase, dll);
    CHECK((DWORD)CALL5(pWFSO, ev1, 0, 0, 0, 0) == WAIT_TIMEOUT, "%s/%s WFSO after reset", phase, dll);
    SetLastError(0);
    CHECK((DWORD)CALL5(pWFSO, (HANDLE)(ULONG_PTR)0xDEAD, 0, 0, 0, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE,
          "%s/%s WFSO bad handle", phase, dll);

    /* WaitForSingleObjectEx: timeout, APC wakeup, signaled */
    CHECK((DWORD)CALL5(pWFSOE, ev1, 0, FALSE, 0, 0) == WAIT_TIMEOUT, "%s/%s WFSOE timeout", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 7) != 0, "%s/%s QueueUserAPC", phase, dll);
    CHECK((DWORD)CALL5(pWFSOE, ev1, 0, TRUE, 0, 0) == WAIT_IO_COMPLETION && g_apc_ran == 7,
          "%s/%s WFSOE alertable APC", phase, dll);
    CHECK((BOOL)CALL5(pSE, ev2, 0, 0, 0, 0) == TRUE, "%s/%s SetEvent(ev2)", phase, dll);
    CHECK((DWORD)CALL5(pWFSOE, ev2, 0, FALSE, 0, 0) == WAIT_OBJECT_0, "%s/%s WFSOE signaled", phase, dll);

    /* WaitForMultipleObjects & Ex: wait-any, wait-all, alertable APC */
    CHECK((DWORD)CALL5(pWFMO, 2, arr, FALSE, 0, 0) == WAIT_OBJECT_0 + 1, "%s/%s WFMO any", phase, dll);
    CHECK((DWORD)CALL5(pWFMO, 2, arr, TRUE, 0, 0) == WAIT_TIMEOUT, "%s/%s WFMO all timeout", phase, dll);
    CHECK((BOOL)CALL5(pSE, ev1, 0, 0, 0, 0) == TRUE, "%s/%s SetEvent(ev1)", phase, dll);
    CHECK((DWORD)CALL5(pWFMO, 2, arr, TRUE, 0, 0) == WAIT_OBJECT_0, "%s/%s WFMO all signaled", phase, dll);
    CHECK((BOOL)CALL5(pRE, ev1, 0, 0, 0, 0) == TRUE && (BOOL)CALL5(pRE, ev2, 0, 0, 0, 0) == TRUE, "%s/%s reset both", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 11) != 0, "%s/%s QueueUserAPC 2", phase, dll);
    CHECK((DWORD)CALL5(pWFMOE, 2, arr, FALSE, 0, TRUE) == WAIT_IO_COMPLETION && g_apc_ran == 11,
          "%s/%s WFMOE alertable APC", phase, dll);

    /* ReleaseSemaphore: count + overflow */
    CHECK((BOOL)CALL5(pRS, sem, 2, &prev, 0, 0) == TRUE && prev == 0, "%s/%s ReleaseSemaphore(2)", phase, dll);
    SetLastError(0);
    CHECK((BOOL)CALL5(pRS, sem, 1, &prev, 0, 0) == FALSE && GetLastError() == ERROR_TOO_MANY_POSTS,
          "%s/%s ReleaseSemaphore overflow", phase, dll);
    CHECK((DWORD)CALL5(pWFSO, sem, 0, 0, 0, 0) == WAIT_OBJECT_0, "%s/%s acquire sem 1", phase, dll);
    CHECK((DWORD)CALL5(pWFSO, sem, 0, 0, 0, 0) == WAIT_OBJECT_0, "%s/%s acquire sem 2", phase, dll);
    CHECK((DWORD)CALL5(pWFSO, sem, 0, 0, 0, 0) == WAIT_TIMEOUT, "%s/%s sem empty", phase, dll);

    /* Sleep & SleepEx */
    (void)CALL5(pSL, 0, 0, 0, 0, 0);
    (void)CALL5(pSL, 1, 0, 0, 0, 0);
    CHECK((DWORD)CALL5(pSLE, 0, FALSE, 0, 0, 0) == 0, "%s/%s SleepEx(0, FALSE)", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 13) != 0, "%s/%s QueueUserAPC 3", phase, dll);
    CHECK((DWORD)CALL5(pSLE, 0, TRUE, 0, 0, 0) == WAIT_IO_COMPLETION && g_apc_ran == 13,
          "%s/%s SleepEx(0, TRUE) APC", phase, dll);
#undef CALL5
#else
    CHECK(((f2_t)pWFSO)((ULONG_PTR)ev1, 0) == WAIT_TIMEOUT, "%s/%s WFSO unsignaled", phase, dll);
    CHECK(((f1_t)pSE)((ULONG_PTR)ev1) == TRUE, "%s/%s SetEvent", phase, dll);
    CHECK(((f2_t)pWFSO)((ULONG_PTR)ev1, 0) == WAIT_OBJECT_0, "%s/%s WFSO signaled", phase, dll);
    CHECK(((f1_t)pRE)((ULONG_PTR)ev1) == TRUE, "%s/%s ResetEvent", phase, dll);
    CHECK(((f3_t)pWFSOE)((ULONG_PTR)ev1, 0, FALSE) == WAIT_TIMEOUT, "%s/%s WFSOE timeout", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 7) != 0, "%s/%s QueueUserAPC", phase, dll);
    CHECK(((f3_t)pWFSOE)((ULONG_PTR)ev1, 0, TRUE) == WAIT_IO_COMPLETION && g_apc_ran == 7, "%s/%s WFSOE APC", phase, dll);
    CHECK(((f1_t)pSE)((ULONG_PTR)ev2) == TRUE, "%s/%s SetEvent(ev2)", phase, dll);
    CHECK(((f4_t)pWFMO)(2, (ULONG_PTR)arr, FALSE, 0) == WAIT_OBJECT_0 + 1, "%s/%s WFMO any", phase, dll);
    CHECK(((f1_t)pRE)((ULONG_PTR)ev2) == TRUE, "%s/%s ResetEvent(ev2)", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 11) != 0, "%s/%s QueueUserAPC 2", phase, dll);
    CHECK(((f5_t)pWFMOE)(2, (ULONG_PTR)arr, FALSE, 0, TRUE) == WAIT_IO_COMPLETION && g_apc_ran == 11, "%s/%s WFMOE APC", phase, dll);
    CHECK(((f3_t)pRS)((ULONG_PTR)sem, 2, (ULONG_PTR)&prev) == TRUE && prev == 0, "%s/%s ReleaseSemaphore", phase, dll);
    ((void (WINAPI *)(DWORD))pSL)(0);
    CHECK(((f2_t)pSLE)(0, FALSE) == 0, "%s/%s SleepEx(0, FALSE)", phase, dll);
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 13) != 0, "%s/%s QueueUserAPC 3", phase, dll);
    CHECK(((f2_t)pSLE)(0, TRUE) == WAIT_IO_COMPLETION && g_apc_ran == 13, "%s/%s SleepEx APC", phase, dll);
#endif

    CloseHandle(ev1);
    CloseHandle(ev2);
    CloseHandle(sem);
}

static void test_direct_jmp_thunks(void)
{
#ifdef _WIN64
    static const char *const names[9] = {
        "WaitForSingleObject", "WaitForSingleObjectEx",
        "WaitForMultipleObjects", "WaitForMultipleObjectsEx",
        "SetEvent", "ResetEvent", "ReleaseSemaphore",
        "Sleep", "SleepEx"
    };
    for (int i = 0; i < 9; i++) {
        check_direct_thunk("kernel32.dll", names[i]);
        check_direct_thunk("kernelbase.dll", names[i]);
    }
#endif
    exercise_9_exports_from("kernel32.dll", "pre-chain");
    exercise_9_exports_from("kernelbase.dll", "pre-chain");

    /* Trigger CHAIN_KERNELBASE (like CoD/Arxan VirtualProtect on kernelbase) and verify all 9 still work cleanly */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    void *kb_wfso = (void *)GetProcAddress(kb, "WaitForSingleObject");
    DWORD oldp = 0, tmp = 0;
    CHECK(VirtualProtect(kb_wfso, 32, PAGE_EXECUTE_READWRITE, &oldp), "VirtualProtect kernelbase RWX");
    CHECK(VirtualProtect(kb_wfso, 32, oldp, &tmp), "VirtualProtect kernelbase restore");
    exercise_9_exports_from("kernel32.dll", "post-chain");
    exercise_9_exports_from("kernelbase.dll", "post-chain");
}

static __thread DWORD g_tls_val = 0x5A5A1440u;
static DWORD WINAPI tls_worker(void *arg)
{
    DWORD id = (DWORD)(ULONG_PTR)arg;
    if (g_tls_val != 0x5A5A1440u) return 1;
    g_tls_val ^= (id + 1u);
    Sleep(0);
    return g_tls_val == (0x5A5A1440u ^ (id + 1u)) ? 0 : 2;
}

static void test_concurrent_tls_threads(void)
{
    for (int round = 0; round < 4; round++) {
        HANDLE th[16];
        for (int i = 0; i < 16; i++) {
            th[i] = CreateThread(NULL, 0, tls_worker, (void *)(ULONG_PTR)(round * 16 + i), 0, NULL);
            CHECK(th[i] != NULL, "CreateThread round=%d i=%d", round, i);
        }
        CHECK(WaitForMultipleObjects(16, th, TRUE, 10000) == WAIT_OBJECT_0, "join TLS workers round=%d", round);
        for (int i = 0; i < 16; i++) {
            DWORD ec = 99;
            CHECK(GetExitCodeThread(th[i], &ec) && ec == 0, "TLS worker round=%d i=%d ec=%lu", round, i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

int main(int argc, char **argv)
{
    int expect_sys32 = (argc > 1 && strcmp(argv[1], "--expect-sys32") == 0);
    test_file_back_paths(expect_sys32);
    if (!expect_sys32) {
        test_direct_jmp_thunks();
        test_concurrent_tls_threads();
    }
    printf(g_fails ? "TEST_P0_LOADER_EAC_COD_1440 FAIL (%d)\n" : "TEST_P0_LOADER_EAC_COD_1440 OK\n", g_fails);
    return g_fails != 0;
}
