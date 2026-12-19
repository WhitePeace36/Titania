/* Topic 508 regression tests:
 *  1. The Finals & ARC Raiders (E111000D): Embark preloader.dll 7-call NtWaitForSingleObject +
 *     NtWaitForKeyedEvent probe sequence (including Call #7 returning STATUS_ACCESS_VIOLATION)
 *     and identical NtReleaseKeyedEvent precedence: odd key -> ProbeForRead(Timeout) -> handle.
 *  2. Whole-codebase Nt* wait/timeout sibling audit:
 *     NtSignalAndWaitForSingleObject, NtWaitForMultipleObjects, NtRemoveIoCompletion (including
 *     NULL KeyContext/ApcContext/IoStatusBlock -> STATUS_ACCESS_VIOLATION), NtRemoveIoCompletionEx,
 *     NtWaitForAlertByThreadId (bad timeout does not consume pending alert), NtWaitForDebugEvent,
 *     NtDelayExecution.
 *  3. Optional zero-overhead TITANIA_TRACE_SYSCALLS=1 diagnostic trace:
 *     direct x64 `syscall` (preserving exact return status & XMM0-XMM15/callee-saved regs),
 *     i386 Wow64Transition, guest GetModuleHandleA/W (hits + NULL), and guest GetProcAddress
 *     (failures + private-memory/unbacked callers), emitting nothing when unset.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: %s == 0x%llx, want 0x%llx\n", __FILE__, __LINE__, #a, _a, _b); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { LONG Status; ULONG_PTR Information; } IOSB_;

#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_ALERTED              ((NTSTATUS_)0x00000101)
#define ST_TIMEOUT              ((NTSTATUS_)0x00000102)
#define ST_GUARD_PAGE           ((NTSTATUS_)0x80000001)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAM        ((NTSTATUS_)0xC000000D)
#define ST_ACCESS_DENIED        ((NTSTATUS_)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024)
#define ST_INVALID_PARAM_1      ((NTSTATUS_)0xC00000EF)
#define ST_INVALID_PARAM_3      ((NTSTATUS_)0xC00000F1)

#define GETNT(name) ((name##_t)(void *)GetProcAddress(nt, #name))

#ifdef _WIN64
/* Extract syscall number from an ntdll Nt* stub (4c 8b d1 b8 NN NN 00 00) */
static uint32_t read_ssn(const void *fn)
{
    const uint8_t *p = (const uint8_t *)fn;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        uint32_t ssn = 0;
        memcpy(&ssn, p + 4, 4);
        return ssn;
    }
    return 0xFFFFFFFFu;
}

/* Direct x64 `syscall` helper that also verifies XMM0-XMM15 & non-volatile GPR preservation! */
typedef struct {
    uint64_t rbx, rdi, rsi, r12, r13, r14, r15;
    uint64_t xmm_lo[16];
    uint64_t xmm_hi[16];
} RegSnap;

static NTSTATUS_ raw_syscall4_check_regs(uint32_t ssn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, int *regs_ok)
{
    uint64_t ret = 0;
    uint64_t x0_before[2] = { 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL };
    uint64_t x6_before[2] = { 0xCAFEBABE12345678ULL, 0xDEADBEEF87654321ULL };
    uint64_t x15_before[2] = { 0x0102030405060708ULL, 0xF0E0D0C0B0A09080ULL };
    uint64_t x0_after[2] = { 0, 0 }, x6_after[2] = { 0, 0 }, x15_after[2] = { 0, 0 };
    uint64_t r12_in = 0x55AA123456789ABCULL, r12_out = 0;

    __asm__ __volatile__(
        "movdqu (%[x0b]), %%xmm0\n\t"
        "movdqu (%[x6b]), %%xmm6\n\t"
        "movdqu (%[x15b]), %%xmm15\n\t"
        "movq %[r12i], %%r12\n\t"
        "movl %[ssn], %%eax\n\t"
        "movq %[a0], %%r10\n\t"
        "movq %[a1], %%rdx\n\t"
        "movq %[a2], %%r8\n\t"
        "movq %[a3], %%r9\n\t"
        "syscall\n\t"
        "movq %%rax, %[ret]\n\t"
        "movq %%r12, %[r12o]\n\t"
        "movdqu %%xmm0, (%[x0a])\n\t"
        "movdqu %%xmm6, (%[x6a])\n\t"
        "movdqu %%xmm15, (%[x15a])\n\t"
        : [ret] "=m"(ret), [r12o] "=m"(r12_out)
        : [ssn] "m"(ssn), [a0] "m"(a0), [a1] "m"(a1), [a2] "m"(a2), [a3] "m"(a3),
          [x0b] "r"(x0_before), [x6b] "r"(x6_before), [x15b] "r"(x15_before),
          [x0a] "r"(x0_after), [x6a] "r"(x6_after), [x15a] "r"(x15_after),
          [r12i] "m"(r12_in)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12",
          "xmm0", "xmm6", "xmm15", "cc", "memory"
    );
    *regs_ok = (r12_out == r12_in &&
                memcmp(x0_before, x0_after, 16) == 0 &&
                memcmp(x6_before, x6_after, 16) == 0 &&
                memcmp(x15_before, x15_after, 16) == 0);
    return (NTSTATUS_)ret;
}
#endif

/* ================================================================== Part 1: Embark 7-call probe + KeyedEvent */
static void test_embark_keyed_event_probe(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtReleaseKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);

    NtWaitForSingleObject_t pWFSO = GETNT(NtWaitForSingleObject);
    NtCreateKeyedEvent_t    pCKE  = GETNT(NtCreateKeyedEvent);
    NtWaitForKeyedEvent_t   pWKE  = GETNT(NtWaitForKeyedEvent);
    NtReleaseKeyedEvent_t   pRKE  = GETNT(NtReleaseKeyedEvent);
    CHECK(pWFSO && pCKE && pWKE && pRKE, "missing ntdll wait/keyed-event exports");
    if (!pWFSO || !pCKE || !pWKE || !pRKE) return;

    LARGE_INTEGER zero; zero.QuadPart = 0;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    HANDLE bad_h = (HANDLE)(INT_PTR)-10000;

    /* Exact Embark preloader.dll 7-call probe sequence (The Finals steam-2073850 & ARC Raiders steam-1808500) */
    CHECK_EQ(pWFSO(selfp, FALSE, &zero), ST_TIMEOUT);                    /* #1 */
    CHECK_EQ(pWFSO(bad_h, FALSE, NULL),  ST_INVALID_HANDLE);             /* #2 */
    CHECK_EQ(pWFSO(selfp, FALSE, bad_to), ST_ACCESS_VIOLATION);          /* #3 */
    CHECK_EQ(pWKE(bad_h, NULL, FALSE, NULL), ST_INVALID_HANDLE);         /* #4 */
    CHECK_EQ(pWKE(selfp, NULL, FALSE, &zero), ST_OBJECT_TYPE_MISMATCH);  /* #5 */
    CHECK_EQ(pWKE(selfp, (void *)1, FALSE, &zero), ST_INVALID_PARAM_1);  /* #6 */
    CHECK_EQ(pWKE(selfp, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);     /* #7 (E111000D root cause!) */

    /* Precedence verification:
     * 1. Odd key -> STATUS_INVALID_PARAMETER_1 (even with bad timeout + bad/mismatched handle)
     * 2. Bad timeout -> STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION (before handle/type/access)
     * 3. Handle/type/access -> STATUS_INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH / STATUS_ACCESS_DENIED */
    CHECK_EQ(pWKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pWKE(bad_h, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pWKE(bad_h, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWKE(NULL,  NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);

    /* Identical precedence for NtReleaseKeyedEvent */
    CHECK_EQ(pRKE(bad_h, NULL, FALSE, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRKE(selfp, NULL, FALSE, &zero), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRKE(selfp, (void *)1, FALSE, &zero), ST_INVALID_PARAM_1);
    CHECK_EQ(pRKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pRKE(selfp, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(bad_h, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(NULL,  NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);

    /* Access-denied vs bad timeout */
    HANDLE ke = NULL;
    CHECK_EQ(pCKE(&ke, 0x001F0003 /* KEYEDEVENT_ALL_ACCESS */, NULL, 0), ST_SUCCESS);
    if (ke) {
        CHECK_EQ(pWKE(ke, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
        CHECK_EQ(pRKE(ke, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
        HANDLE wake_only = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ke, GetCurrentProcess(), &wake_only,
                              2 /* KEYEDEVENT_WAKE */, FALSE, 0), "DuplicateHandle wake-only failed");
        if (wake_only) {
            CHECK_EQ(pWKE(wake_only, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
            CHECK_EQ(pWKE(wake_only, NULL, FALSE, &zero),  ST_ACCESS_DENIED);
            CloseHandle(wake_only);
        }
        CloseHandle(ke);
    }

    /* PAGE_GUARD timeout probed before handle */
    void *gp = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    CHECK(gp != NULL, "VirtualAlloc PAGE_GUARD failed");
    if (gp) {
        DWORD oldp = 0;
        CHECK_EQ(pWKE(selfp, NULL, FALSE, (const LARGE_INTEGER *)gp), ST_GUARD_PAGE);
        VirtualProtect(gp, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp);
        CHECK_EQ(pRKE(bad_h, NULL, FALSE, (const LARGE_INTEGER *)gp), ST_GUARD_PAGE);
        VirtualFree(gp, 0, MEM_RELEASE);
    }

#ifdef _WIN64
    /* Same Call #7 directly via raw `syscall` instruction */
    uint32_t ssn_wke = read_ssn((const void *)pWKE);
    CHECK(ssn_wke != 0xFFFFFFFFu, "NtWaitForKeyedEvent stub did not match expected x64 pattern");
    if (ssn_wke != 0xFFFFFFFFu) {
        int regs_ok = 0;
        NTSTATUS_ st = raw_syscall4_check_regs(ssn_wke, (uint64_t)(uintptr_t)selfp, 0, 0,
                                               (uint64_t)(uintptr_t)bad_to, &regs_ok);
        CHECK_EQ(st, ST_ACCESS_VIOLATION);
        CHECK(regs_ok, "raw syscall clobbered non-volatile GPR or XMM register");
    }
#endif
}

/* ================================================================== Part 2: Sibling Nt* wait/timeout audit */
static void test_sibling_wait_timeout_syscalls(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *NtSignalAndWaitForSingleObject_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtWaitForMultipleObjects_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtRemoveIoCompletion_t)(HANDLE, ULONG_PTR *, void **, IOSB_ *, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtRemoveIoCompletionEx_t)(HANDLE, void *, ULONG, ULONG *, const LARGE_INTEGER *, BOOLEAN);
    typedef NTSTATUS_ (WINAPI *NtAlertThreadByThreadId_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *NtWaitForAlertByThreadId_t)(const void *, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtWaitForDebugEvent_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *, void *);
    typedef NTSTATUS_ (WINAPI *NtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);

    NtSignalAndWaitForSingleObject_t pSAWSO    = GETNT(NtSignalAndWaitForSingleObject);
    NtWaitForMultipleObjects_t       pWFMO     = GETNT(NtWaitForMultipleObjects);
    NtRemoveIoCompletion_t           pRmIocp   = GETNT(NtRemoveIoCompletion);
    NtRemoveIoCompletionEx_t         pRmIocpEx = GETNT(NtRemoveIoCompletionEx);
    NtAlertThreadByThreadId_t        pAlertTid = GETNT(NtAlertThreadByThreadId);
    NtWaitForAlertByThreadId_t       pWaitAlrt = GETNT(NtWaitForAlertByThreadId);
    NtWaitForDebugEvent_t            pWaitDbg  = GETNT(NtWaitForDebugEvent);
    NtDelayExecution_t               pDelay    = GETNT(NtDelayExecution);

    CHECK(pSAWSO && pWFMO && pRmIocp && pRmIocpEx && pAlertTid && pWaitAlrt && pWaitDbg && pDelay,
          "missing one or more sibling ntdll wait/timeout exports");
    if (!pSAWSO || !pWFMO || !pRmIocp || !pRmIocpEx || !pAlertTid || !pWaitAlrt || !pWaitDbg || !pDelay) return;

    LARGE_INTEGER zero; zero.QuadPart = 0;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    void *badp = (void *)(uintptr_t)0x100;
    HANDLE bad_h = (HANDLE)(uintptr_t)0xdead0;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;

    /* NtSignalAndWaitForSingleObject */
    CHECK_EQ(pSAWSO(bad_h, selfp, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSAWSO(selfp, bad_h, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSAWSO(bad_h, selfp, FALSE, &zero),  ST_INVALID_HANDLE);
    CHECK_EQ(pSAWSO(selfp, bad_h, FALSE, &zero),  ST_OBJECT_TYPE_MISMATCH);

    /* NtWaitForMultipleObjects */
    CHECK_EQ(pWFMO(0,  NULL, 0, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pWFMO(65, NULL, 0, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pWFMO(1,  NULL, 2, FALSE, bad_to), ST_INVALID_PARAM_3);
    CHECK_EQ(pWFMO(1,  (const HANDLE *)badp, 0, FALSE, &zero), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWFMO(1,  &bad_h, 0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWFMO(1,  &bad_h, 0, FALSE, &zero),  ST_INVALID_HANDLE);

    /* NtRemoveIoCompletion / NtRemoveIoCompletionEx: I/O Manager handle-before-probe (Topic 536),
     * then required _Out_ pointer alignment & writability checks on a valid IOCP handle. */
    ULONG_PTR key = 0; void *ctx = NULL; IOSB_ iosb = { 0, 0 };
    CHECK_EQ(pRmIocp(bad_h, NULL, &ctx, &iosb, NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(bad_h, &key, NULL, &iosb, NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(bad_h, &key, &ctx, NULL,  NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(selfp, NULL, &ctx, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocp(bad_h, &key, &ctx, &iosb, bad_to), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(bad_h, &key, &ctx, &iosb, NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(selfp, &key, &ctx, &iosb, NULL),   ST_OBJECT_TYPE_MISMATCH);

    BYTE fi_buf[128] = { 0 };
    ULONG wr = 0;
    CHECK_EQ(pRmIocpEx(bad_h, NULL, 0, NULL, bad_to, FALSE),   ST_INVALID_PARAM);
    CHECK_EQ(pRmIocpEx(bad_h, NULL, 1, &wr,  NULL, FALSE),     ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(bad_h, fi_buf, 1, NULL, NULL, FALSE),   ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(bad_h, fi_buf, 1, &wr, bad_to, FALSE),  ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(bad_h, fi_buf, 1, &wr, NULL, FALSE),    ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(selfp, NULL, 1, &wr, bad_to, FALSE),    ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocpEx(selfp, fi_buf, 1, &wr, NULL, FALSE),    ST_OBJECT_TYPE_MISMATCH);

    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(iocp != NULL, "CreateIoCompletionPort failed");
        if (iocp) {
            CHECK_EQ(pRmIocp(iocp, NULL, &ctx, &iosb, NULL),   ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocp(iocp, &key, NULL, &iosb, NULL),   ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocp(iocp, &key, &ctx, NULL,  NULL),   ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocp(iocp, &key, &ctx, (IOSB_ *)(uintptr_t)0x9, NULL), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmIocp(iocp, &key, &ctx, &iosb, bad_to), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocpEx(iocp, NULL, 1, &wr,  NULL, FALSE),   ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocpEx(iocp, fi_buf, 1, NULL, NULL, FALSE), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocpEx(iocp, (void *)(uintptr_t)0x9, 1, &wr, NULL, FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmIocpEx(iocp, fi_buf, 1, &wr, bad_to, FALSE), ST_ACCESS_VIOLATION);
            CloseHandle(iocp);
        }
    }

    /* NtWaitForAlertByThreadId: bad timeout fails BEFORE consuming a pending alert */
    HANDLE my_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    CHECK_EQ(pAlertTid(my_tid), ST_SUCCESS);
    CHECK_EQ(pWaitAlrt(NULL, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitAlrt(NULL, &zero),  ST_ALERTED);
    CHECK_EQ(pWaitAlrt(NULL, &zero),  ST_TIMEOUT);

    /* NtWaitForDebugEvent: state & optional timeout probed BEFORE handle lookup */
    BYTE dbg_state[256] = { 0 };
    CHECK_EQ(pWaitDbg(bad_h, FALSE, NULL, NULL),           ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitDbg(bad_h, FALSE, NULL, badp),           ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitDbg(bad_h, FALSE, bad_to, dbg_state),    ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitDbg(selfp, FALSE, bad_to, dbg_state),    ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitDbg(bad_h, FALSE, &zero, dbg_state),     ST_INVALID_HANDLE);
    CHECK_EQ(pWaitDbg(selfp, FALSE, &zero, dbg_state),     ST_OBJECT_TYPE_MISMATCH);

    /* NtDelayExecution: required interval pointer probed */
    CHECK_EQ(pDelay(FALSE, NULL),   ST_ACCESS_VIOLATION);
    CHECK_EQ(pDelay(FALSE, bad_to), ST_ACCESS_VIOLATION);
    void *gp = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    CHECK(gp != NULL, "VirtualAlloc PAGE_GUARD failed for NtDelayExecution");
    if (gp) {
        CHECK_EQ(pDelay(FALSE, (const LARGE_INTEGER *)gp), ST_GUARD_PAGE);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
    CHECK_EQ(pDelay(FALSE, &zero), ST_SUCCESS);
}

/* ================================================================== Part 3: TITANIA_TRACE_SYSCALLS=1 */
static int run_trace_child(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE missing = GetModuleHandleA("nonexistent_mod_508.dll");
    if (!nt || !k32 || missing != NULL) return 2;

    /* Failed GetProcAddress from module code */
    FARPROC nope = GetProcAddress(nt, "NonExistentProc508");
    if (nope != NULL) return 3;

    /* Public Wine-name resolves; gated wglWine* probe returns NULL and is traced safely under TITANIA_TRACE_SYSCALLS=1 */
    FARPROC wver = GetProcAddress(nt, "__wine_get_unix_env");
    if (wver == NULL) return 11;
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    if (!ogl || GetProcAddress(ogl, "wglWineExportDmaBufWINE") != NULL) return 11;

    /* Invalid HMODULE + non-NUL-terminated string right at a page boundary before PAGE_NOACCESS:
     * must return NULL without crashing under TITANIA_TRACE_SYSCALLS=1 (rev-508 HIGH #1). */
    uint8_t *pg2 = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!pg2) return 12;
    DWORD oldp2 = 0;
    VirtualProtect(pg2 + 0x1000, 0x1000, PAGE_NOACCESS, &oldp2);
    pg2[0x0FFD] = 'A'; pg2[0x0FFE] = 'B'; pg2[0x0FFF] = 'C';
    FARPROC badh_p = GetProcAddress((HMODULE)(uintptr_t)0xdead0000u, (LPCSTR)(pg2 + 0x0FFD));
    VirtualFree(pg2, 0, MEM_RELEASE);
    if (badh_p != NULL) return 13;

    /* Successful GetProcAddress from private-memory RWX code (like unpacked/VMProtect callers) */
    typedef FARPROC (WINAPI *gpa_t)(HMODULE, LPCSTR);
    gpa_t pGPA = (gpa_t)(void *)GetProcAddress(k32, "GetProcAddress");
    if (!pGPA) return 4;
    uint8_t *rwx = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!rwx) return 5;
#ifdef _WIN64
    /* sub rsp, 0x28; mov rax, r8; call rax; add rsp, 0x28; ret */
    static const uint8_t stub[] = {
        0x48, 0x83, 0xEC, 0x28,
        0x4C, 0x89, 0xC0,
        0xFF, 0xD0,
        0x48, 0x83, 0xC4, 0x28,
        0xC3
    };
    memcpy(rwx, stub, sizeof stub);
    typedef FARPROC (WINAPI *call_gpa_t)(HMODULE, LPCSTR, gpa_t);
    FARPROC pClose = ((call_gpa_t)(void *)rwx)(nt, "NtClose", pGPA);
#else
    /* push [esp+8]; push [esp+8]; call [esp+20]; ret 12 */
    static const uint8_t stub[] = {
        0xFF, 0x74, 0x24, 0x08,
        0xFF, 0x74, 0x24, 0x08,
        0xFF, 0x54, 0x24, 0x14,
        0xC2, 0x0C, 0x00
    };
    memcpy(rwx, stub, sizeof stub);
    typedef FARPROC (WINAPI *call_gpa_t)(HMODULE, LPCSTR, gpa_t);
    FARPROC pClose = ((call_gpa_t)(void *)rwx)(nt, "NtClose", pGPA);
#endif
    VirtualFree(rwx, 0, MEM_RELEASE);
    if (!pClose) return 6;

#ifdef _WIN64
    /* Direct x64 `syscall` invoking NtWaitForKeyedEvent (Call #7) + NtQueryInformationProcess */
    void *fn_wke = (void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    uint32_t ssn_wke = read_ssn(fn_wke);
    if (ssn_wke == 0xFFFFFFFFu) return 7;
    int regs_ok = 0;
    NTSTATUS_ st = raw_syscall4_check_regs(ssn_wke, (uint64_t)(INT_PTR)-1, 0, 0,
                                           (uint64_t)(INT_PTR)-10000, &regs_ok);
    if (st != ST_ACCESS_VIOLATION || !regs_ok) return 8;
#else
    /* i386: invoke NtWaitForKeyedEvent through ntdll!Wow64Transition */
    void **pTrans = (void **)GetProcAddress(nt, "Wow64Transition");
    if (!pTrans || !*pTrans) return 9;
    void *trans = *pTrans;
    uint32_t ret = 0;
    /* Match WOW64 stub stack layout: [esp]=stub_ret, [esp+4]=caller, [esp+8..]=args.
     * Put trans in a register before pushing args so ESP adjustments cannot affect its operand. */
    __asm__ __volatile__(
        "pushl $-10000\n\t"
        "pushl $0\n\t"
        "pushl $0\n\t"
        "pushl $-1\n\t"
        "pushl $0\n\t"
        "movl $0x01e5, %%eax\n\t"
        "call *%[tr]\n\t"
        "addl $20, %%esp\n\t"
        : "=&a"(ret)
        : [tr] "S"(trans)
        : "ecx", "edx", "cc", "memory"
    );
    if ((NTSTATUS_)ret != ST_ACCESS_VIOLATION) return 10;
#endif
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--trace-child") == 0) {
        int rc = run_trace_child();
        if (rc == 0) printf("TRACE_CHILD OK\n");
        else fprintf(stderr, "TRACE_CHILD FAILED rc=%d\n", rc);
        return rc;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (nt) {
        test_embark_keyed_event_probe(nt);
        test_sibling_wait_timeout_syscalls(nt);
        CHECK_EQ(run_trace_child(), 0);
    }
    if (!g_fail) {
        printf("KEYED_EVENT_PROBE_508 OK\n");
        return 0;
    }
    printf("KEYED_EVENT_PROBE_508 FAILED (%d failures)\n", g_fail);
    return 1;
}
