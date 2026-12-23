/*
 * Topic 536: ARC Raiders & The Finals E111000D regression test
 *   - NtRemoveIoCompletion / NtRemoveIoCompletionEx / NtQueryIoCompletion handle-before-probe
 *   - Exact Embark direct-syscall probe: NtRemoveIoCompletion(-1, NULL, &stack, 0x9, NULL) -> 0xC0000024
 *   - Alignment-aware syscall probing (STATUS_DATATYPE_MISALIGNMENT 0x80000002) across:
 *       * IOCP (key, apc, io, info, written, buf, ret_len, timeout)
 *       * CONTEXT (NtGetContextThread / NtSetContextThread: align 16 on x64, align 4 on i386)
 *       * IO_STATUS_BLOCK syscalls (align 4)
 *       * LARGE_INTEGER timeout / offset / due-time syscalls (align 4)
 *   - Preserves STATUS_GUARD_PAGE_VIOLATION (0x80000001) on aligned PAGE_GUARD without consuming
 *     PAGE_GUARD on misaligned pointers, and preserves STATUS_ACCESS_VIOLATION (0xC0000005) on NULL
 *     and aligned unmapped/kernel pointers.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s — ", __FILE__, __LINE__, #cond); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(uint32_t)(a); \
    unsigned long long _b = (unsigned long long)(uint32_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: %s == 0x%08llx, want 0x%08llx\n", __FILE__, __LINE__, #a, _a, _b); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { ULONG_PTR CompletionKey; ULONG_PTR CompletionValue; IOSB_ IoStatusBlock; } FIOCI_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes;
    void *SecurityDescriptor, *SecurityQualityOfService;
} OA_;

#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_TIMEOUT              ((NTSTATUS_)0x00000102)
#define ST_GUARD_PAGE           ((NTSTATUS_)0x80000001)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000D)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024)

#define GETNT(name) ((name##_t)(void *)GetProcAddress(nt, #name))

typedef NTSTATUS_ (WINAPI *NtRemoveIoCompletion_t)(HANDLE, ULONG_PTR *, void **, IOSB_ *, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtRemoveIoCompletionEx_t)(HANDLE, FIOCI_ *, ULONG, ULONG *, const LARGE_INTEGER *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *NtQueryIoCompletion_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtGetContextThread_t)(HANDLE, void *);
typedef NTSTATUS_ (WINAPI *NtSetContextThread_t)(HANDLE, const void *);
typedef NTSTATUS_ (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtWaitForMultipleObjects_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtSetTimer_t)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
typedef NTSTATUS_ (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtQueryInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *NtSetInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *NtQueryVolumeInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *NtFlushBuffersFile_t)(HANDLE, IOSB_ *);
typedef NTSTATUS_ (WINAPI *NtLockFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS_ (WINAPI *NtUnlockFile_t)(HANDLE, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG);
typedef NTSTATUS_ (WINAPI *NtDeviceIoControlFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *NtCreateFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, const LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);

#ifdef _WIN64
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
#endif

static NtRemoveIoCompletion_t make_raw_rmiocp_stub(BYTE *rwx, uint32_t ssn)
{
#ifdef _WIN64
    /* mov r10, rcx; mov eax, ssn; syscall; ret */
    BYTE stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(stub + 4, &ssn, 4);
#else
    /* mov eax, ssn; call dword ptr fs:[0xC0]; ret 20 (5 stdcall args) */
    BYTE stub[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 20, 0 };
    memcpy(stub + 1, &ssn, 4);
#endif
    memcpy(rwx, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), rwx, sizeof stub);
    return (NtRemoveIoCompletion_t)(void *)rwx;
}

/* The order of NtQueryIoCompletion's checks, every pair of a bad buffer and a bad return length (sweep130
 * q1440.iocp.NtQueryIoCompletion.<handle>.info_*.length_*.returned_*, the same on both architectures): the length,
 * the buffer (aligned to 4), the return length (at any address), the handle; a refused call writes nothing.
 * Bug: the return length came before the buffer and had to be aligned. */
static void test_query_order(NtQueryIoCompletion_t pQry, HANDLE port, HANDLE badh, HANDLE ev)
{
    enum { GOOD, NUL, NINE, MISALIGNED, UNMAPPED, READONLY, GUARD, KINDS };
    static const NTSTATUS_ buf_st[KINDS] = { 0, ST_ACCESS_VIOLATION, ST_DATATYPE_MISALIGN, ST_DATATYPE_MISALIGN, ST_ACCESS_VIOLATION, ST_ACCESS_VIOLATION, ST_GUARD_PAGE };
    static const NTSTATUS_ ret_st[KINDS] = { 0, 0, ST_ACCESS_VIOLATION, 0, ST_ACCESS_VIOLATION, ST_ACCESS_VIOLATION, ST_GUARD_PAGE };
    const struct { HANDLE h; NTSTATUS_ st; } handles[] = { { port, ST_SUCCESS }, { badh, ST_INVALID_HANDLE }, { ev, ST_OBJECT_TYPE_MISMATCH } };
    static const ULONG lens[] = { 4, 0, 8 };
    BYTE *m = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(m != NULL, "VirtualAlloc for the order test");
    if (!m) return;
    DWORD old;
    memset(m + 0x1000, 0x55, 16);
    VirtualProtect(m + 0x1000, 0x1000, PAGE_READONLY, &old);
    for (int hi = 0; hi < 3; hi++) for (int b = 0; b < KINDS; b++) for (int r = 0; r < KINDS; r++) for (int l = 0; l < 3; l++) {
        void *const at[2][KINDS] = {
            { m, NULL, (void *)(uintptr_t)0x9, m + 0x101, (void *)(uintptr_t)0x10, m + 0x1000, m + 0x2000 },
            { m + 0x200, NULL, (void *)(uintptr_t)0x9, m + 0x301, (void *)(uintptr_t)0x10, m + 0x1000, m + 0x2000 } };
        memset(m, 0x55, 0x1000);
        VirtualProtect(m + 0x2000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        NTSTATUS_ want = l ? ST_INFO_LENGTH_MISMATCH : buf_st[b] ? buf_st[b] : ret_st[r] ? ret_st[r] : handles[hi].st;
        NTSTATUS_ st = pQry(handles[hi].h, 0, at[0][b], lens[l], (ULONG *)at[1][r]);
        ULONG depth, ret;
        memcpy(&depth, m, 4); memcpy(&ret, m + (r == MISALIGNED ? 0x301 : 0x200), 4);
        CHECK(st == want, "handle %d buffer %d returned %d length %lu: %#lx, want %#lx", hi, b, r, lens[l], (unsigned long)st, (unsigned long)want);
        CHECK(depth == (want ? 0x55555555 : 1), "handle %d buffer %d returned %d length %lu: depth %#lx", hi, b, r, lens[l], depth);
        CHECK(ret == (want || (r != GOOD && r != MISALIGNED) ? 0x55555555 : 4), "handle %d buffer %d returned %d length %lu: ret %#lx", hi, b, r, lens[l], ret);
    }
    VirtualFree(m, 0, MEM_RELEASE);
}

/* Part 1 & 2 & 3: IOCP handle-before-probe + exact Embark probe + alignment & guard page */
static void test_iocp_handle_before_probe_and_align(HMODULE nt)
{
    NtRemoveIoCompletion_t   pRm   = GETNT(NtRemoveIoCompletion);
    NtRemoveIoCompletionEx_t pRmEx = GETNT(NtRemoveIoCompletionEx);
    NtQueryIoCompletion_t    pQry  = GETNT(NtQueryIoCompletion);
    CHECK(pRm && pRmEx && pQry, "missing IOCP ntdll exports");
    if (!pRm || !pRmEx || !pQry) return;

    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    HANDLE selft = (HANDLE)(INT_PTR)-2;
    HANDLE badh  = (HANDLE)(uintptr_t)0xdead0;
    HANDLE ev    = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA failed");

    void *apc_slot = NULL;
    ULONG_PTR key_slot = 0;
    IOSB_ iosb = { { 0 }, 0 };
    FIOCI_ fi[2];
    memset(fi, 0, sizeof fi);
    ULONG wr = 0, depth = 0, rlen = 0;
    LARGE_INTEGER zero; zero.QuadPart = 0;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;

    /* 1. Exact ARC Raiders / The Finals E111000D probe via export */
    CHECK_EQ(pRm(selfp, NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRm(selft, NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRm(ev,    NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRm(badh,  NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, bad_to), ST_INVALID_HANDLE);

    /* 1b. Exact Embark probe via raw direct syscall stub (x64 syscall / i386 WOW64 fs:[0xC0]) */
#ifdef _WIN64
    uint32_t ssn = read_ssn((const void *)pRm);
    CHECK(ssn == 0x0009u, "NtRemoveIoCompletion SSN = 0x%x, want 0x9", ssn);
#else
    uint32_t ssn = 0x0009u;
#endif
    BYTE *rwx = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(rwx != NULL, "VirtualAlloc RWX failed");
    if (rwx && ssn != 0xFFFFFFFFu) {
        NtRemoveIoCompletion_t pRawRm = make_raw_rmiocp_stub(rwx, ssn);
        CHECK_EQ(pRawRm(selfp, NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
        CHECK_EQ(pRawRm(badh,  NULL, &apc_slot, (IOSB_ *)(uintptr_t)0x9, NULL), ST_INVALID_HANDLE);
        VirtualFree(rwx, 0, MEM_RELEASE);
    }

    /* 2. NtRemoveIoCompletionEx & NtQueryIoCompletion handle-before-probe */
    CHECK_EQ(pRmEx(selfp, NULL, 0, NULL, bad_to, FALSE), ST_INVALID_PARAMETER);
    CHECK_EQ(pRmEx(selfp, (FIOCI_ *)(uintptr_t)0x9, 1, NULL, bad_to, FALSE), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmEx(ev,    NULL, 1, NULL, bad_to, FALSE), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmEx(badh,  (FIOCI_ *)(uintptr_t)0x9, 1, NULL, bad_to, FALSE), ST_INVALID_HANDLE);

    CHECK_EQ(pQry(selfp, 99, NULL, 0, NULL), ST_INVALID_INFO_CLASS);
    /* NtQueryIoCompletion: the buffer, then the return length, then the handle (Windows 10.0.26100, sweep130
     * q1440.iocp.NtQueryIoCompletion.*, 442 rows on each architecture) */
    CHECK_EQ(pQry(selfp, 0, (void *)(uintptr_t)0x9, 4, (ULONG *)(uintptr_t)0x9), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pQry(ev,    0, NULL, 4, (ULONG *)(uintptr_t)0x100), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQry(badh,  0, (void *)(uintptr_t)0x9, 4, (ULONG *)(uintptr_t)0x9), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pQry(selfp, 0, &depth, 4, &rlen), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pQry(ev,    0, &depth, 4, &rlen), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pQry(badh,  0, &depth, 4, &rlen), ST_INVALID_HANDLE);

    /* 3. Valid IOCP handle: alignment, NULL, PAGE_GUARD, 4-byte-aligned success */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");
    if (iocp) {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc pg failed");
        if (pg) {
            DWORD oldp = 0;
            /* Post one packet to verify bad/misaligned/guard probes NEVER dequeue it */
            CHECK(PostQueuedCompletionStatus(iocp, 0x42, 0x1234, (OVERLAPPED *)(uintptr_t)0x5678), "PQCS failed");

            /* NtRemoveIoCompletion misaligned pointers -> 0x80000002 */
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, (IOSB_ *)(uintptr_t)0x9, &zero), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRm(iocp, (ULONG_PTR *)(uintptr_t)0x9, &apc_slot, &iosb, &zero), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRm(iocp, &key_slot, (void **)(uintptr_t)0x9, &iosb, &zero), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, &iosb, (const LARGE_INTEGER *)(uintptr_t)0x9), ST_DATATYPE_MISALIGN);
            for (int off = 1; off <= 3; off++) {
                CHECK_EQ(pRm(iocp, (ULONG_PTR *)(pg + off), &apc_slot, &iosb, &zero), ST_DATATYPE_MISALIGN);
                CHECK_EQ(pRm(iocp, &key_slot, (void **)(pg + off), &iosb, &zero), ST_DATATYPE_MISALIGN);
                CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, (IOSB_ *)(pg + off), &zero), ST_DATATYPE_MISALIGN);
                CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, &iosb, (const LARGE_INTEGER *)(pg + off)), ST_DATATYPE_MISALIGN);
            }

            /* Aligned NULL / unmapped -> 0xC0000005 */
            CHECK_EQ(pRm(iocp, NULL, &apc_slot, &iosb, &zero), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRm(iocp, &key_slot, NULL, &iosb, &zero), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, NULL, &zero), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, &iosb, bad_to), ST_ACCESS_VIOLATION);

            /* PAGE_GUARD: misaligned guard+1 -> 0x80000002 WITHOUT consuming guard page;
             * then aligned guard -> 0x80000001 (still without dequeuing packet!) */
            CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect guard failed");
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, (IOSB_ *)(pg + 0x1001), &zero), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRm(iocp, &key_slot, &apc_slot, (IOSB_ *)(pg + 0x1000), &zero), ST_GUARD_PAGE);

            /* 4-byte-aligned (+4) pointers on both x64 and i386 must SUCCEED and receive the packet */
            memset(pg, 0, 0x100);
            LARGE_INTEGER *to4 = (LARGE_INTEGER *)(pg + 0x84);
            to4->QuadPart = 0;
            CHECK_EQ(pRm(iocp, (ULONG_PTR *)(pg + 0x04), (void **)(pg + 0x24), (IOSB_ *)(pg + 0x44), to4), ST_SUCCESS);
            ULONG_PTR got_key = 0; void *got_apc = NULL; IOSB_ got_io = { { 0 }, 0 };
            memcpy(&got_key, pg + 0x04, sizeof got_key);
            memcpy(&got_apc, pg + 0x24, sizeof got_apc);
            memcpy(&got_io,  pg + 0x44, sizeof got_io);
            CHECK(got_key == 0x1234 && got_apc == (void *)(uintptr_t)0x5678 && got_io.Information == 0x42,
                  "4-byte-aligned NtRemoveIoCompletion data mismatch");

            /* NtRemoveIoCompletionEx alignment & guard */
            CHECK(PostQueuedCompletionStatus(iocp, 0x77, 0x88, (OVERLAPPED *)(uintptr_t)0x99), "PQCS 2 failed");
            CHECK_EQ(pRmEx(iocp, (FIOCI_ *)(uintptr_t)0x9, 1, &wr, &zero, FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmEx(iocp, (FIOCI_ *)(pg + 1), 1, &wr, &zero, FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmEx(iocp, fi, 1, (ULONG *)(pg + 1), &zero, FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmEx(iocp, fi, 1, &wr, (const LARGE_INTEGER *)(pg + 1), FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmEx(iocp, NULL, 1, &wr, &zero, FALSE), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmEx(iocp, fi, 1, NULL, &zero, FALSE), ST_ACCESS_VIOLATION);
            CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect guard 2");
            CHECK_EQ(pRmEx(iocp, (FIOCI_ *)(pg + 0x1001), 1, &wr, &zero, FALSE), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmEx(iocp, (FIOCI_ *)(pg + 0x1000), 1, &wr, &zero, FALSE), ST_GUARD_PAGE);
            /* NtQueryIoCompletion alignment, guard, size query & valid query (depth should still be 1) */
            CHECK_EQ(pQry(iocp, 0, (void *)(uintptr_t)0x9, 4, &rlen), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pQry(iocp, 0, pg + 1, 4, &rlen), ST_DATATYPE_MISALIGN);
            depth = 99; memset(pg, 0x55, 8);
            CHECK_EQ(pQry(iocp, 0, &depth, 4, (ULONG *)(pg + 1)), ST_SUCCESS);   /* ...info_good.length_4.returned_1001 */
            CHECK(depth == 1 && !memcmp(pg, "\x55\4\0\0\0\x55\x55\x55", 8), "a misaligned return length is written");
            CHECK_EQ(pQry(iocp, 0, NULL, 4, &rlen), ST_ACCESS_VIOLATION);
            CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect guard 3");
            CHECK_EQ(pQry(iocp, 0, pg + 0x1001, 4, &rlen), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pQry(iocp, 0, pg + 0x1000, 4, &rlen), ST_GUARD_PAGE);
            rlen = 0x5555;
            CHECK_EQ(pQry(iocp, 0, NULL, 0, &rlen), ST_INFO_LENGTH_MISMATCH);
            CHECK(rlen == 0x5555, "a wrong length leaves the return length alone, rlen=%#lx", (unsigned long)rlen);   /* ...info_null.length_0 */
            test_query_order(pQry, iocp, badh, ev);
            depth = 99; rlen = 0;
            CHECK_EQ(pQry(iocp, 0, &depth, sizeof depth, &rlen), ST_SUCCESS);
            CHECK(depth == 1 && rlen == 4, "NtQueryIoCompletion depth=%lu rlen=%lu", (unsigned long)depth, (unsigned long)rlen);
            /* Drain the posted packet */
            wr = 0;
            CHECK_EQ(pRmEx(iocp, fi, 1, &wr, &zero, FALSE), ST_SUCCESS);
            CHECK(wr == 1 && fi[0].CompletionKey == 0x88 && fi[0].IoStatusBlock.Information == 0x77, "Ex dequeue mismatch");

            VirtualFree(pg, 0, MEM_RELEASE);
        }
        CloseHandle(iocp);
    }
    if (ev) CloseHandle(ev);
}

/* Part 4: CONTEXT alignment in NtGetContextThread / NtSetContextThread */
static void test_context_alignment(HMODULE nt)
{
    NtGetContextThread_t pGetCtx = GETNT(NtGetContextThread);
    NtSetContextThread_t pSetCtx = GETNT(NtSetContextThread);
    CHECK(pGetCtx && pSetCtx, "missing NtGet/SetContextThread");
    if (!pGetCtx || !pSetCtx) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc ctx pg failed");
    if (!pg) return;

    HANDLE selft = GetCurrentThread();
#ifdef _WIN64
    const int req_align = 16;
#else
    const int req_align = 4;
#endif
    /* Every misaligned offset 1 .. req_align-1 must return STATUS_DATATYPE_MISALIGNMENT */
    for (int off = 1; off < req_align; off++) {
        CONTEXT *c = (CONTEXT *)(pg + off);
        memset(c, 0, sizeof(CONTEXT));
        c->ContextFlags = CONTEXT_CONTROL;
        CHECK_EQ(pGetCtx(selft, c), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pSetCtx(selft, c), ST_DATATYPE_MISALIGN);
    }
    CHECK_EQ(pGetCtx(selft, (void *)(uintptr_t)0x9), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pSetCtx(selft, (const void *)(uintptr_t)0x9), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pGetCtx(selft, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSetCtx(selft, NULL), ST_ACCESS_VIOLATION);

    /* PAGE_GUARD: misaligned guard+1 -> 0x80000002 without consuming guard page; aligned -> 0x80000001 */
    DWORD oldp = 0;
    CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect ctx guard");
    CHECK_EQ(pGetCtx(selft, pg + 0x1001), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pGetCtx(selft, pg + 0x1000), ST_GUARD_PAGE);
    CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect ctx guard 2");
    CHECK_EQ(pSetCtx(selft, pg + 0x1001), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pSetCtx(selft, pg + 0x1000), ST_GUARD_PAGE);

    /* Properly aligned CONTEXT succeeds on a suspended worker thread (or GetContextThread on self) */
    CONTEXT *okc = (CONTEXT *)(pg + req_align);
    memset(okc, 0, sizeof(CONTEXT));
    okc->ContextFlags = CONTEXT_CONTROL;
    CHECK_EQ(pGetCtx(selft, okc), ST_SUCCESS);

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* Part 5: Sibling IO_STATUS_BLOCK & LARGE_INTEGER alignment across NT syscalls */
static void test_iosb_and_large_integer_alignment(HMODULE nt)
{
    NtWaitForSingleObject_t       pWFSO   = GETNT(NtWaitForSingleObject);
    NtWaitForMultipleObjects_t    pWFMO   = GETNT(NtWaitForMultipleObjects);
    NtDelayExecution_t            pDelay  = GETNT(NtDelayExecution);
    NtSetTimer_t                  pSetTmr = GETNT(NtSetTimer);
    NtWaitForKeyedEvent_t         pWKE    = GETNT(NtWaitForKeyedEvent);
    NtQueryInformationFile_t      pQIF    = GETNT(NtQueryInformationFile);
    NtSetInformationFile_t        pSIF    = GETNT(NtSetInformationFile);
    NtQueryVolumeInformationFile_t pQVIF  = GETNT(NtQueryVolumeInformationFile);
    NtFlushBuffersFile_t          pFlush  = GETNT(NtFlushBuffersFile);
    NtLockFile_t                  pLock   = GETNT(NtLockFile);
    NtUnlockFile_t                pUnlock = GETNT(NtUnlockFile);
    NtDeviceIoControlFile_t       pIoctl  = GETNT(NtDeviceIoControlFile);
    NtCreateFile_t                pCrFile = GETNT(NtCreateFile);

    CHECK(pWFSO && pWFMO && pDelay && pSetTmr && pWKE && pQIF && pSIF && pQVIF &&
          pFlush && pLock && pUnlock && pIoctl && pCrFile,
          "missing sibling NT exports");
    if (!pWFSO || !pWFMO || !pDelay || !pSetTmr || !pWKE || !pQIF || !pSIF || !pQVIF ||
        !pFlush || !pLock || !pUnlock || !pIoctl || !pCrFile)
        return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc sibling pg failed");
    if (!pg) return;

    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventA sibling failed");

    /* LARGE_INTEGER timeout alignment (align 4) */
    const LARGE_INTEGER *mis_to = (const LARGE_INTEGER *)(uintptr_t)0x9;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    CHECK_EQ(pWFSO(ev, FALSE, mis_to), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFSO(ev, FALSE, (const LARGE_INTEGER *)(pg + 1)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFSO(ev, FALSE, (const LARGE_INTEGER *)(pg + 2)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFSO(ev, FALSE, (const LARGE_INTEGER *)(pg + 3)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFSO(ev, FALSE, bad_to), ST_ACCESS_VIOLATION);
    /* 4-byte-aligned (+4) timeout must succeed */
    LARGE_INTEGER *to4 = (LARGE_INTEGER *)(pg + 4);
    to4->QuadPart = 0;
    CHECK_EQ(pWFSO(ev, FALSE, to4), ST_SUCCESS);

    CHECK_EQ(pWFMO(1, &ev, 0, FALSE, mis_to), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFMO(1, &ev, 0, FALSE, (const LARGE_INTEGER *)(pg + 1)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWFMO(1, &ev, 0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWFMO(1, &ev, 0, FALSE, to4), ST_SUCCESS);

    CHECK_EQ(pDelay(FALSE, mis_to), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pDelay(FALSE, (const LARGE_INTEGER *)(pg + 1)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pDelay(FALSE, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pDelay(FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pDelay(FALSE, to4), ST_SUCCESS);

    CHECK_EQ(pSetTmr((HANDLE)(uintptr_t)0xdead0, mis_to, NULL, NULL, FALSE, 0, NULL), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pSetTmr((HANDLE)(uintptr_t)0xdead0, (const LARGE_INTEGER *)(pg + 1), NULL, NULL, FALSE, 0, NULL), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pSetTmr((HANDLE)(uintptr_t)0xdead0, bad_to, NULL, NULL, FALSE, 0, NULL), ST_ACCESS_VIOLATION);

    CHECK_EQ(pWKE((HANDLE)(INT_PTR)-1, NULL, FALSE, mis_to), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWKE((HANDLE)(INT_PTR)-1, NULL, FALSE, (const LARGE_INTEGER *)(pg + 1)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pWKE((HANDLE)(INT_PTR)-1, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);

    /* PAGE_GUARD on LARGE_INTEGER: misaligned guard+1 -> 0x80000002 without consuming guard page */
    DWORD oldp = 0;
    CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect to guard");
    CHECK_EQ(pDelay(FALSE, (const LARGE_INTEGER *)(pg + 0x1001)), ST_DATATYPE_MISALIGN);
    CHECK_EQ(pDelay(FALSE, (const LARGE_INTEGER *)(pg + 0x1000)), ST_GUARD_PAGE);

    /* IO_STATUS_BLOCK alignment (align 4) on valid file handle */
    char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    DWORD tlen = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathA failed");
    CHECK(GetTempFileNameA(tmpdir, "t536", 0, tmpfile) != 0, "GetTempFileNameA failed");
    HANDLE fh = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileA failed");
    if (fh != INVALID_HANDLE_VALUE) {
        BYTE fbuf[64] = { 0 };
        IOSB_ *mis_io = (IOSB_ *)(uintptr_t)0x9;
        IOSB_ *mis_io1 = (IOSB_ *)(pg + 1);
        IOSB_ *io4 = (IOSB_ *)(pg + 4);
        LARGE_INTEGER off0; off0.QuadPart = 0;
        LARGE_INTEGER len4; len4.QuadPart = 4;

        CHECK_EQ(pQIF(fh, mis_io,  fbuf, sizeof fbuf, 16 /* FileModeInformation */), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pQIF(fh, mis_io1, fbuf, sizeof fbuf, 16), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pQIF(fh, NULL,    fbuf, sizeof fbuf, 16), ST_ACCESS_VIOLATION);
        CHECK_EQ(pQIF(fh, io4,     fbuf, 4, 16), ST_SUCCESS);

        CHECK_EQ(pSIF(fh, mis_io,  fbuf, 8, 14 /* FilePositionInformation */), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pSIF(fh, mis_io1, fbuf, 8, 14), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pSIF(fh, io4,     fbuf, 8, 14), ST_SUCCESS);

        CHECK_EQ(pQVIF(fh, mis_io,  fbuf, 8, 4 /* FileFsDeviceInformation */), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pQVIF(fh, mis_io1, fbuf, 8, 4), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pQVIF(fh, io4,     fbuf, 8, 4), ST_SUCCESS);

        /* NtFlushBuffersFile takes a status block at any address (sweep130 q1440.iocp.NtFlushBuffersFile.file.iosb_9,
         * iosb_1001, iosb_mod4_2, iosb_null, iosb_10; Wine ntdll file.c:5797) */
        CHECK_EQ(pFlush(fh, mis_io), ST_ACCESS_VIOLATION);
        memset(pg, 0x55, 0x40);
        CHECK_EQ(pFlush(fh, mis_io1), ST_SUCCESS);
        IOSB_ got_flush; memcpy(&got_flush, mis_io1, sizeof got_flush);
        CHECK(got_flush.Status == 0 && got_flush.Information == 0, "the misaligned status block is written");
        CHECK_EQ(pFlush(fh, NULL), ST_INVALID_PARAMETER);
        CHECK_EQ(pFlush(fh, (IOSB_ *)(uintptr_t)0x10), ST_ACCESS_VIOLATION);
        CHECK_EQ(pFlush(fh, io4), ST_SUCCESS);

        CHECK_EQ(pLock(fh, NULL, NULL, NULL, mis_io, &off0, &len4, 0, TRUE, TRUE), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pLock(fh, NULL, NULL, NULL, io4, mis_to, &len4, 0, TRUE, TRUE), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pLock(fh, NULL, NULL, NULL, io4, &off0, mis_to, 0, TRUE, TRUE), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pLock(fh, NULL, NULL, NULL, io4, &off0, &len4, 0, TRUE, TRUE), ST_SUCCESS);

        CHECK_EQ(pUnlock(fh, mis_io, &off0, &len4, 0), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pUnlock(fh, io4, mis_to, &len4, 0), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pUnlock(fh, io4, &off0, &len4, 0), ST_SUCCESS);

        CHECK_EQ(pIoctl(fh, NULL, NULL, NULL, mis_io, 0, NULL, 0, NULL, 0), ST_DATATYPE_MISALIGN);
        CHECK_EQ(pIoctl(fh, NULL, NULL, NULL, mis_io1, 0, NULL, 0, NULL, 0), ST_DATATYPE_MISALIGN);

        /* NtCreateFile misaligned IO_STATUS_BLOCK */
        HANDLE out_h = NULL;
        CHECK_EQ(pCrFile(&out_h, GENERIC_READ, NULL, mis_io, NULL, 0, FILE_SHARE_READ, 1, 0, NULL, 0), ST_DATATYPE_MISALIGN);

        CloseHandle(fh);
        DeleteFileA(tmpfile);
    }

    if (ev) CloseHandle(ev);
    VirtualFree(pg, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (nt) {
        test_iocp_handle_before_probe_and_align(nt);
        test_context_alignment(nt);
        test_iosb_and_large_integer_alignment(nt);
    }
    if (g_fail) {
        printf("ARC_NTREMOVEIO_536 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("ARC_NTREMOVEIO_536 OK\n");
    return 0;
}
