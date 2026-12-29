/*
 * Bug Hunt 32 P1 Performance & Async-IO regression test (w1440-h32-perf-vk-io):
 *  1. H32-CIO-01 (src/ntdll_ktm_syscalls.cpp + src/ktm_internal.h + src/iocp.cpp):
 *     - Async NtGetNotificationResourceManager cancelled via tt_io_thread_exit on clean thread exit
 *       and TerminateThread (IOCP STATUS_CANCELLED / ERROR_OPERATION_ABORTED, selective to exiting thread,
 *       no write into freed buffer on subsequent commit).
 *     - rm_deliver_notification vs rm_last_close (CloseHandle) completing fence: concurrent commit + close
 *       followed immediately by PAGE_NOACCESS on notif_buf/ret_len never faults or leaks RM refs.
 *  2. H32-PERF-04 (src/user32_input.cpp + xembed/xwindow/cursoricon atomics):
 *     - SetCursor fast path (system & custom cursors), ShowCursor visibility flip, DestroyCursor epoch
 *       invalidation, and ERROR_INVALID_CURSOR_HANDLE.
 *     - SetCursorPos move + repeated no-op fast path + ClipCursor clamping; ClipCursor(NULL) repeated
 *       no-op fast path, inverted-rect fast path preserving LastError, and PAGE_NOACCESS -> ERROR_NOACCESS.
 *     - x64 XMM6-15 bit-for-bit preservation across SetCursor, SetCursorPos, and ClipCursor.
 *  3. H32-PERF-01 & H32-CIO-08 (src/vulkan.cpp):
 *     - With an active Win32 SW timeline semaphore (sw_sem_count > 0): vkQueueSubmit / vkQueueSubmit2
 *       with 0 semaphores, non-SW semaphores, >4 submits (SBO spill), SW timeline signal/wait, and mixed
 *       SW + non-SW submits; vkSignalSemaphore / vkGetSemaphoreCounterValue on both SW and non-SW;
 *       vkWaitSemaphores for 1 non-SW, 12 non-SW (>kStack=8 spill), pure SW, and mixed SW+non-SW
 *       (WAIT_ALL and WAIT_ANY), plus post-destroy cleanup.
 */
#define _WIN32_WINNT 0x0A00
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <winternl.h>
#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. H32-CIO-01: KTM async notification fence & tt_io_thread_exit cancellation
 * ============================================================================ */
typedef struct {
    void     *TransactionKey;
    ULONG     TransactionNotification;
    LONGLONG  TmVirtualClock;
    ULONG     ArgumentLength;
} TN_;

typedef struct {
    HANDLE    IoCompletionPortHandle;
    ULONG_PTR CompletionKey;
} RM_COMP_INFO_;

typedef NTSTATUS (WINAPI *pNtCreateTM_t)(HANDLE *, ACCESS_MASK, void *, UNICODE_STRING *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtRecoverTM_t)(HANDLE);
typedef NTSTATUS (WINAPI *pNtCreateRM_t)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, void *, ULONG, UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pNtSetInfoRM_t)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtGetNotifRM_t)(HANDLE, void *, ULONG, const LONGLONG *, ULONG *, ULONG, ULONG_PTR);
typedef NTSTATUS (WINAPI *pNtCreateTx_t)(HANDLE *, ACCESS_MASK, void *, GUID *, HANDLE, ULONG, ULONG, ULONG, const LONGLONG *, UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pNtCommitTx_t)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtCreateEn_t)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, void *, ULONG, ULONG, void *);

static pNtCreateTM_t   fNtCreateTM;
static pNtRecoverTM_t  fNtRecoverTM;
static pNtCreateRM_t   fNtCreateRM;
static pNtSetInfoRM_t  fNtSetInfoRM;
static pNtGetNotifRM_t fNtGetNotifRM;
static pNtCreateTx_t   fNtCreateTx;
static pNtCommitTx_t   fNtCommitTx;
static pNtCreateEn_t   fNtCreateEn;

#define ST_OK_             ((NTSTATUS)0x00000000u)
#define ST_PENDING_        ((NTSTATUS)0x00000103u)
#define ST_CANCELLED_      ((NTSTATUS)0xC0000120u)
#define ST_HANDLES_CLOSED_ ((NTSTATUS)0xC000012Cu)

#define TM_ALL_  0x000F003Fu
#define RM_ALL_  0x001F007Fu
#define TX_ALL_  0x001F003Fu
#define EN_ALL_  0x000F001Fu
#define NOTIFY_COMMIT_ 0x00000004u

typedef struct {
    HANDLE    rm;
    void     *page;
    ULONG_PTR ctx;
    HANDLE    ready_ev;
    int       sleep_forever;
    NTSTATUS  st;
} KtmAsyncThrArg;

static DWORD WINAPI ktm_async_issuer_thread(void *p)
{
    KtmAsyncThrArg *a = (KtmAsyncThrArg *)p;
    ULONG *ret_len = (ULONG *)((BYTE *)a->page + 256);
    a->st = fNtGetNotifRM(a->rm, a->page, 128, NULL, ret_len, TRUE, a->ctx);
    if (a->ready_ev) SetEvent(a->ready_ev);
    if (a->sleep_forever) {
        for (;;) Sleep(1000);
    }
    return 0;
}

typedef struct {
    HANDLE   start_ev;
    HANDLE   tx;
    NTSTATUS st;
} KtmCommitArg;

static DWORD WINAPI ktm_race_commit_thread(void *p)
{
    KtmCommitArg *a = (KtmCommitArg *)p;
    WaitForSingleObject(a->start_ev, 5000);
    a->st = fNtCommitTx(a->tx, TRUE);
    return 0;
}

static void test_ktm_async_fence_and_thread_exit(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fNtCreateTM   = (pNtCreateTM_t)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    fNtRecoverTM  = (pNtRecoverTM_t)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    fNtCreateRM   = (pNtCreateRM_t)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    fNtSetInfoRM  = (pNtSetInfoRM_t)(void *)GetProcAddress(nt, "NtSetInformationResourceManager");
    fNtGetNotifRM = (pNtGetNotifRM_t)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager");
    fNtCreateTx   = (pNtCreateTx_t)(void *)GetProcAddress(nt, "NtCreateTransaction");
    fNtCommitTx   = (pNtCommitTx_t)(void *)GetProcAddress(nt, "NtCommitTransaction");
    fNtCreateEn   = (pNtCreateEn_t)(void *)GetProcAddress(nt, "NtCreateEnlistment");
    CHECK(fNtCreateTM && fNtRecoverTM && fNtCreateRM && fNtSetInfoRM && fNtGetNotifRM && fNtCreateTx && fNtCommitTx && fNtCreateEn,
          "KTM ntdll exports present");
    if (!fNtCreateTM || !fNtRecoverTM || !fNtCreateRM || !fNtSetInfoRM || !fNtGetNotifRM || !fNtCreateTx || !fNtCommitTx || !fNtCreateEn)
        return;

    HANDLE hTM = NULL;
    CHECK(fNtCreateTM(&hTM, TM_ALL_, NULL, NULL, 1 /* VOLATILE */, 0) == ST_OK_ && hTM, "NtCreateTransactionManager");
    if (!hTM) return;
    CHECK(fNtRecoverTM(hTM) == ST_OK_, "NtRecoverTransactionManager");

    /* 1a. Clean thread exit cancels its queued async waiter via tt_io_thread_exit */
    {
        HANDLE hRM = NULL;
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(fNtCreateRM(&hRM, RM_ALL_, hTM, NULL, NULL, 1 /* VOLATILE */, NULL) == ST_OK_ && hRM, "1a CreateRM");
        RM_COMP_INFO_ ci = { iocp, (ULONG_PTR)0x3201u };
        CHECK(fNtSetInfoRM(hRM, 1 /* CompletionInformation */, &ci, sizeof ci) == ST_OK_, "1a SetRM IOCP");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "1a VirtualAlloc");
        memset(page, 0xA5, 4096);

        KtmAsyncThrArg arg = { hRM, page, (ULONG_PTR)0x1111u, NULL, 0, -1 };
        HANDLE th = CreateThread(NULL, 0, ktm_async_issuer_thread, &arg, 0, NULL);
        CHECK(th != NULL, "1a CreateThread");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "1a thread exited");
        CloseHandle(th);
        CHECK(arg.st == ST_PENDING_, "1a async NtGetNotificationResourceManager returned STATUS_PENDING got 0x%08lx", (unsigned long)arg.st);

        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000);
        DWORD err = GetLastError();
        CHECK(!ok && key == (ULONG_PTR)0x3201u && ov == (OVERLAPPED *)(ULONG_PTR)0x1111u &&
              err == ERROR_OPERATION_ABORTED,
              "1a exiting thread cancelled async KTM waiter ok=%d key=%p ov=%p err=%lu",
              ok, (void *)key, (void *)ov, (unsigned long)err);

        /* Protect and free the exited thread's buffer, then commit a TX: must NOT touch page; goes to sync queue */
        DWORD oldp = 0;
        VirtualProtect(page, 4096, PAGE_NOACCESS, &oldp);
        HANDLE hTx = NULL, hEn = NULL;
        CHECK(fNtCreateTx(&hTx, TX_ALL_, NULL, NULL, hTM, 0, 0, 0, NULL, NULL) == ST_OK_, "1a CreateTx");
        CHECK(fNtCreateEn(&hEn, EN_ALL_, hRM, hTx, NULL, 0, NOTIFY_COMMIT_, (void *)(ULONG_PTR)0xBEEFu) == ST_OK_, "1a CreateEn");
        CHECK(fNtCommitTx(hTx, TRUE) == ST_OK_, "1a CommitTx after thread exit");

        TN_ tn; memset(&tn, 0, sizeof tn);
        ULONG rl = 0;
        LONGLONG zero_to = 0;
        CHECK(fNtGetNotifRM(hRM, &tn, sizeof tn, &zero_to, &rl, FALSE, 0) == ST_OK_ &&
              tn.TransactionKey == (void *)(ULONG_PTR)0xBEEFu && tn.TransactionNotification == NOTIFY_COMMIT_,
              "1a notification preserved in queue after exited waiter cancelled");

        VirtualFree(page, 0, MEM_RELEASE);
        CloseHandle(hEn); CloseHandle(hTx); CloseHandle(hRM); CloseHandle(iocp);
    }

    /* 1b. TerminateThread cancels queued async waiter via tt_io_thread_exit */
    {
        HANDLE hRM = NULL;
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(fNtCreateRM(&hRM, RM_ALL_, hTM, NULL, NULL, 1, NULL) == ST_OK_ && hRM, "1b CreateRM");
        RM_COMP_INFO_ ci = { iocp, (ULONG_PTR)0x3202u };
        CHECK(fNtSetInfoRM(hRM, 1, &ci, sizeof ci) == ST_OK_, "1b SetRM IOCP");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        KtmAsyncThrArg arg = { hRM, page, (ULONG_PTR)0x2222u, ready, 1, -1 };
        HANDLE th = CreateThread(NULL, 0, ktm_async_issuer_thread, &arg, 0, NULL);
        CHECK(th != NULL, "1b CreateThread");
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "1b waiter queued");
        CHECK(arg.st == ST_PENDING_, "1b async pending");
        CHECK(TerminateThread(th, 0), "1b TerminateThread");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "1b terminated thread joined");
        CloseHandle(th);

        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000);
        DWORD err = GetLastError();
        CHECK(!ok && key == (ULONG_PTR)0x3202u && ov == (OVERLAPPED *)(ULONG_PTR)0x2222u &&
              err == ERROR_OPERATION_ABORTED,
              "1b TerminateThread cancelled async KTM waiter ok=%d ov=%p err=%lu", ok, (void *)ov, (unsigned long)err);

        VirtualFree(page, 0, MEM_RELEASE);
        CloseHandle(ready); CloseHandle(hRM); CloseHandle(iocp);
    }

    /* 1c. Selective cancellation: exiting thread cancels ONLY its own waiter, keeping main thread's waiter live */
    {
        HANDLE hRM = NULL;
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(fNtCreateRM(&hRM, RM_ALL_, hTM, NULL, NULL, 1, NULL) == ST_OK_ && hRM, "1c CreateRM");
        RM_COMP_INFO_ ci = { iocp, (ULONG_PTR)0x3203u };
        CHECK(fNtSetInfoRM(hRM, 1, &ci, sizeof ci) == ST_OK_, "1c SetRM IOCP");

        TN_ main_tn; memset(&main_tn, 0, sizeof main_tn);
        ULONG main_rl = 0;
        CHECK(fNtGetNotifRM(hRM, &main_tn, sizeof main_tn, NULL, &main_rl, TRUE, (ULONG_PTR)0x3333u) == ST_PENDING_,
              "1c main async waiter pending");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        KtmAsyncThrArg arg = { hRM, page, (ULONG_PTR)0x4444u, NULL, 0, -1 };
        HANDLE th = CreateThread(NULL, 0, ktm_async_issuer_thread, &arg, 0, NULL);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "1c worker exited");
        CloseHandle(th);
        CHECK(arg.st == ST_PENDING_, "1c worker async pending");

        /* Worker's 0x4444u cancelled immediately */
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000);
        CHECK(!ok && ov == (OVERLAPPED *)(ULONG_PTR)0x4444u && GetLastError() == ERROR_OPERATION_ABORTED,
              "1c worker waiter cancelled selectively ok=%d ov=%p err=%lu", ok, (void *)ov, (unsigned long)GetLastError());

        /* Main thread's 0x3333u must still receive commit notification */
        HANDLE hTx = NULL, hEn = NULL;
        CHECK(fNtCreateTx(&hTx, TX_ALL_, NULL, NULL, hTM, 0, 0, 0, NULL, NULL) == ST_OK_, "1c CreateTx");
        CHECK(fNtCreateEn(&hEn, EN_ALL_, hRM, hTx, NULL, 0, NOTIFY_COMMIT_, (void *)(ULONG_PTR)0x7777u) == ST_OK_, "1c CreateEn");
        CHECK(fNtCommitTx(hTx, TRUE) == ST_OK_, "1c CommitTx");

        bytes = 0; key = 0; ov = NULL;
        ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000);
        CHECK(ok && ov == (OVERLAPPED *)(ULONG_PTR)0x3333u &&
              main_tn.TransactionKey == (void *)(ULONG_PTR)0x7777u && main_rl == sizeof(TN_),
              "1c main waiter still received commit ok=%d ov=%p key=%p rl=%lu",
              ok, (void *)ov, main_tn.TransactionKey, (unsigned long)main_rl);

        VirtualFree(page, 0, MEM_RELEASE);
        CloseHandle(hEn); CloseHandle(hTx); CloseHandle(hRM); CloseHandle(iocp);
    }

    /* 1d. Concurrent rm_deliver_notification vs rm_last_close (CloseHandle) fence + immediate PAGE_NOACCESS */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(iocp && page, "1d alloc");
        int race_bad = 0;
        DWORD pid = GetCurrentProcessId();
        for (int iter = 0; iter < 120; iter++) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            memset(page, 0xCC, 512);
            GUID g = { 0x32010000u ^ pid, (WORD)(iter + 1), 0x4440, { 0x32, 0x10, 0xAA, 0xBB, 1, 2, 3, 4 } };
            HANDLE hRM = NULL, hTx = NULL, hEn = NULL;
            if (fNtCreateRM(&hRM, RM_ALL_, hTM, &g, NULL, 1, NULL) != ST_OK_) { race_bad++; break; }
            RM_COMP_INFO_ ci = { iocp, (ULONG_PTR)0x3204u };
            if (fNtSetInfoRM(hRM, 1, &ci, sizeof ci) != ST_OK_) { race_bad++; CloseHandle(hRM); break; }
            if (fNtCreateTx(&hTx, TX_ALL_, NULL, NULL, hTM, 0, 0, 0, NULL, NULL) != ST_OK_ ||
                fNtCreateEn(&hEn, EN_ALL_, hRM, hTx, NULL, 0, NOTIFY_COMMIT_, (void *)(ULONG_PTR)0x5555u) != ST_OK_) {
                race_bad++; CloseHandle(hRM); break;
            }
            ULONG *rl = (ULONG *)((BYTE *)page + 256);
            *rl = 0;
            if (fNtGetNotifRM(hRM, page, 128, NULL, rl, TRUE, (ULONG_PTR)(0x5000u + (ULONG_PTR)iter)) != ST_PENDING_) {
                race_bad++; CloseHandle(hEn); CloseHandle(hTx); CloseHandle(hRM); break;
            }

            HANDLE start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            KtmCommitArg ca = { start_ev, hTx, -1 };
            HANDLE th = CreateThread(NULL, 0, ktm_race_commit_thread, &ca, 0, NULL);
            SetEvent(start_ev);
            /* Race CloseHandle(hRM) directly against rm_deliver_notification */
            CloseHandle(hRM);
            /* Immediately unmap/protect guest buffer: rm_last_close MUST have drained completing before returning */
            VirtualProtect(page, 4096, PAGE_NOACCESS, &oldp);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CloseHandle(start_ev);

            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
            SetLastError(0);
            BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000);
            DWORD err = GetLastError();
            if (ov != (OVERLAPPED *)(ULONG_PTR)(0x5000u + (ULONG_PTR)iter)) {
                race_bad++;
            } else if (ok) {
                /* Delivery won the race: must have completed cleanly BEFORE CloseHandle returned & PAGE_NOACCESS */
                if (bytes != sizeof(TN_)) race_bad++;
            } else {
                /* Close won the race: must be STATUS_HANDLES_CLOSED (ERROR_INVALID_HANDLE / ERROR_HANDLES_CLOSED) */
                if (err == ERROR_NOACCESS) race_bad++; /* would mean rm_deliver_notification hit PAGE_NOACCESS! */
            }
            CloseHandle(hEn);
            CloseHandle(hTx);

            /* Verify RM GUID is immediately reusable (no o->refs leak) */
            HANDLE hRM2 = NULL;
            if (fNtCreateRM(&hRM2, RM_ALL_, hTM, &g, NULL, 1, NULL) != ST_OK_ || !hRM2) {
                race_bad++;
            } else {
                CloseHandle(hRM2);
            }
        }
        CHECK(race_bad == 0, "1d rm_deliver_notification vs rm_last_close 120-iter race bad=%d", race_bad);
        VirtualFree(page, 0, MEM_RELEASE);
        CloseHandle(iocp);
    }

    CloseHandle(hTM);
}

/* ============================================================================
 * 2. H32-PERF-04: SetCursor / SetCursorPos / ClipCursor fast paths & XMM6-15
 * ============================================================================ */
#ifdef __x86_64__
static int call_preserve_xmm_setcursor(HCURSOR (WINAPI *fn)(HCURSOR), HCURSOR arg, HCURSOR *ret_out)
{
    unsigned char before[10][16], after[10][16];
    for (int i = 0; i < 10; i++)
        for (int j = 0; j < 16; j++)
            before[i][j] = (unsigned char)(0x60 + i * 13 + j);
    HCURSOR r = NULL;
    __asm__ volatile(
        "movdqu   0(%[b]), %%xmm6\n\t"
        "movdqu  16(%[b]), %%xmm7\n\t"
        "movdqu  32(%[b]), %%xmm8\n\t"
        "movdqu  48(%[b]), %%xmm9\n\t"
        "movdqu  64(%[b]), %%xmm10\n\t"
        "movdqu  80(%[b]), %%xmm11\n\t"
        "movdqu  96(%[b]), %%xmm12\n\t"
        "movdqu 112(%[b]), %%xmm13\n\t"
        "movdqu 128(%[b]), %%xmm14\n\t"
        "movdqu 144(%[b]), %%xmm15\n\t"
        "subq $40, %%rsp\n\t"
        "movq %[arg], %%rcx\n\t"
        "call *%[fn]\n\t"
        "addq $40, %%rsp\n\t"
        "movq %%rax, %[r]\n\t"
        "movdqu %%xmm6,    0(%[a])\n\t"
        "movdqu %%xmm7,   16(%[a])\n\t"
        "movdqu %%xmm8,   32(%[a])\n\t"
        "movdqu %%xmm9,   48(%[a])\n\t"
        "movdqu %%xmm10,  64(%[a])\n\t"
        "movdqu %%xmm11,  80(%[a])\n\t"
        "movdqu %%xmm12,  96(%[a])\n\t"
        "movdqu %%xmm13, 112(%[a])\n\t"
        "movdqu %%xmm14, 128(%[a])\n\t"
        "movdqu %%xmm15, 144(%[a])\n\t"
        : [r] "=m"(r)
        : [fn] "r"(fn), [arg] "r"(arg), [b] "r"(before), [a] "r"(after)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    if (ret_out) *ret_out = r;
    return memcmp(before, after, sizeof before) == 0;
}

static int call_preserve_xmm_setcursorpos(BOOL (WINAPI *fn)(int, int), int x, int y, BOOL *ret_out)
{
    unsigned char before[10][16], after[10][16];
    for (int i = 0; i < 10; i++)
        for (int j = 0; j < 16; j++)
            before[i][j] = (unsigned char)(0x31 + i * 17 + j);
    BOOL r = FALSE;
    __asm__ volatile(
        "movdqu   0(%[b]), %%xmm6\n\t"
        "movdqu  16(%[b]), %%xmm7\n\t"
        "movdqu  32(%[b]), %%xmm8\n\t"
        "movdqu  48(%[b]), %%xmm9\n\t"
        "movdqu  64(%[b]), %%xmm10\n\t"
        "movdqu  80(%[b]), %%xmm11\n\t"
        "movdqu  96(%[b]), %%xmm12\n\t"
        "movdqu 112(%[b]), %%xmm13\n\t"
        "movdqu 128(%[b]), %%xmm14\n\t"
        "movdqu 144(%[b]), %%xmm15\n\t"
        "subq $40, %%rsp\n\t"
        "movl %[x], %%ecx\n\t"
        "movl %[y], %%edx\n\t"
        "call *%[fn]\n\t"
        "addq $40, %%rsp\n\t"
        "movl %%eax, %[r]\n\t"
        "movdqu %%xmm6,    0(%[a])\n\t"
        "movdqu %%xmm7,   16(%[a])\n\t"
        "movdqu %%xmm8,   32(%[a])\n\t"
        "movdqu %%xmm9,   48(%[a])\n\t"
        "movdqu %%xmm10,  64(%[a])\n\t"
        "movdqu %%xmm11,  80(%[a])\n\t"
        "movdqu %%xmm12,  96(%[a])\n\t"
        "movdqu %%xmm13, 112(%[a])\n\t"
        "movdqu %%xmm14, 128(%[a])\n\t"
        "movdqu %%xmm15, 144(%[a])\n\t"
        : [r] "=m"(r)
        : [fn] "r"(fn), [x] "r"(x), [y] "r"(y), [b] "r"(before), [a] "r"(after)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    if (ret_out) *ret_out = r;
    return memcmp(before, after, sizeof before) == 0;
}

static int call_preserve_xmm_clipcursor(BOOL (WINAPI *fn)(const RECT *), const RECT *arg, BOOL *ret_out)
{
    unsigned char before[10][16], after[10][16];
    for (int i = 0; i < 10; i++)
        for (int j = 0; j < 16; j++)
            before[i][j] = (unsigned char)(0x93 + i * 11 + j);
    BOOL r = FALSE;
    __asm__ volatile(
        "movdqu   0(%[b]), %%xmm6\n\t"
        "movdqu  16(%[b]), %%xmm7\n\t"
        "movdqu  32(%[b]), %%xmm8\n\t"
        "movdqu  48(%[b]), %%xmm9\n\t"
        "movdqu  64(%[b]), %%xmm10\n\t"
        "movdqu  80(%[b]), %%xmm11\n\t"
        "movdqu  96(%[b]), %%xmm12\n\t"
        "movdqu 112(%[b]), %%xmm13\n\t"
        "movdqu 128(%[b]), %%xmm14\n\t"
        "movdqu 144(%[b]), %%xmm15\n\t"
        "subq $40, %%rsp\n\t"
        "movq %[arg], %%rcx\n\t"
        "call *%[fn]\n\t"
        "addq $40, %%rsp\n\t"
        "movl %%eax, %[r]\n\t"
        "movdqu %%xmm6,    0(%[a])\n\t"
        "movdqu %%xmm7,   16(%[a])\n\t"
        "movdqu %%xmm8,   32(%[a])\n\t"
        "movdqu %%xmm9,   48(%[a])\n\t"
        "movdqu %%xmm10,  64(%[a])\n\t"
        "movdqu %%xmm11,  80(%[a])\n\t"
        "movdqu %%xmm12,  96(%[a])\n\t"
        "movdqu %%xmm13, 112(%[a])\n\t"
        "movdqu %%xmm14, 128(%[a])\n\t"
        "movdqu %%xmm15, 144(%[a])\n\t"
        : [r] "=m"(r)
        : [fn] "r"(fn), [arg] "r"(arg), [b] "r"(before), [a] "r"(after)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    if (ret_out) *ret_out = r;
    return memcmp(before, after, sizeof before) == 0;
}
#endif

typedef struct {
    HANDLE        start;
    int           id;
    volatile LONG bad;
} SetPosStressArg;

static const POINT g_stress_pts[4] = { { 111, 211 }, { 222, 322 }, { 333, 433 }, { 444, 544 } };

static DWORD WINAPI setpos_stress_thread(void *p)
{
    SetPosStressArg *a = (SetPosStressArg *)p;
    WaitForSingleObject(a->start, 5000);
    for (int i = 0; i < 400; i++) {
        POINT tgt = g_stress_pts[(a->id + (i >> 1)) & 3];
        if (!SetCursorPos(tgt.x, tgt.y)) InterlockedIncrement(&a->bad);
        /* Repeat same coords immediately to hit reader seqlock concurrently with other writers */
        if (!SetCursorPos(tgt.x, tgt.y)) InterlockedIncrement(&a->bad);
        POINT got = { -1, -1 };
        if (!GetCursorPos(&got)) {
            InterlockedIncrement(&a->bad);
        } else {
            int match = 0;
            for (int k = 0; k < 4; k++)
                if (got.x == g_stress_pts[k].x && got.y == g_stress_pts[k].y) match = 1;
            if (!match) InterlockedIncrement(&a->bad);
        }
    }
    return 0;
}

static void test_user32_cursor_fast_paths(void)
{
    HCURSOR arrow = LoadCursorA(NULL, IDC_ARROW);
    HCURSOR ibeam = LoadCursorA(NULL, IDC_IBEAM);
    CHECK(arrow != NULL && ibeam != NULL, "LoadCursorA system cursors");

    /* Repeated SetCursor hits cursor_noop_fast cleanly */
    SetCursor(arrow);
    for (int i = 0; i < 16; i++) {
        HCURSOR prev = SetCursor(arrow);
        CHECK(prev == arrow, "SetCursor(arrow) repeat %d prev=%p", i, prev);
    }
    CHECK(GetCursor() == arrow, "GetCursor() == arrow");
    CHECK(SetCursor(ibeam) == arrow, "SetCursor(ibeam) returns arrow");
    CHECK(SetCursor(ibeam) == ibeam, "SetCursor(ibeam) fast repeat");

    /* ShowCursor visibility flip invalidates fast path cleanly */
    int sc = ShowCursor(FALSE);
    CHECK(sc < 0, "ShowCursor(FALSE) -> %d", sc);
    CHECK(SetCursor(ibeam) == ibeam, "SetCursor while hidden");
    CHECK(SetCursor(ibeam) == ibeam, "SetCursor repeat while hidden");
    sc = ShowCursor(TRUE);
    CHECK(sc >= 0, "ShowCursor(TRUE) -> %d", sc);
    CHECK(SetCursor(ibeam) == ibeam, "SetCursor after ShowCursor(TRUE)");

    /* Custom cursor + DestroyCursor bumps tt_cursoricon_epoch_val so fast path MUST invalidate */
    BYTE and_mask[128], xor_mask[128];
    memset(and_mask, 0xFF, sizeof and_mask);
    memset(xor_mask, 0x00, sizeof xor_mask);
    xor_mask[0] = 0x80;
    HCURSOR cust = CreateCursor(NULL, 0, 0, 32, 32, and_mask, xor_mask);
    CHECK(cust != NULL, "CreateCursor");
    if (cust) {
        CHECK(SetCursor(cust) == ibeam, "SetCursor(cust) returns ibeam");
        CHECK(SetCursor(cust) == cust, "SetCursor(cust) repeat hits fast path");
        /* Windows: DestroyCursor on the currently active cursor returns FALSE without changing LastError, yet destroys it */
        SetLastError(0xdeadbeef);
        CHECK(!DestroyCursor(cust) && GetLastError() == 0xdeadbeef, "DestroyCursor(active cust) -> FALSE preserving LastError");
        /* Dead cursor == prev must NOT hit stale fast path: must return NULL */
        CHECK(SetCursor(cust) == NULL, "SetCursor(destroyed cust) invalidated via tt_cursoricon_epoch_val");
    }
    SetCursor(arrow);
    SetLastError(0);
    CHECK(SetCursor((HCURSOR)(uintptr_t)0xDEADBEE0u) == NULL &&
          GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
          "SetCursor(invalid) -> NULL + ERROR_INVALID_CURSOR_HANDLE err=%lu", (unsigned long)GetLastError());

    /* SetCursorPos move + repeated no-op fast path + ClipCursor interaction */
    CHECK(ClipCursor(NULL), "ClipCursor(NULL) initial");
    CHECK(ClipCursor(NULL), "ClipCursor(NULL) repeated fast path");
    CHECK(ClipCursor(NULL), "ClipCursor(NULL) 3rd repeat");

    CHECK(SetCursorPos(120, 140), "SetCursorPos(120, 140)");
    POINT pt = { 0, 0 };
    CHECK(GetCursorPos(&pt) && pt.x == 120 && pt.y == 140, "GetCursorPos after move (%ld,%ld)", (long)pt.x, (long)pt.y);
    for (int i = 0; i < 8; i++) {
        CHECK(SetCursorPos(120, 140), "SetCursorPos(120, 140) no-op repeat %d", i);
    }
    CHECK(GetCursorPos(&pt) && pt.x == 120 && pt.y == 140, "GetCursorPos after no-op repeats");

    /* Clamping with active ClipCursor must NOT be bypassed by unclipped no-op fast path */
    RECT rc = { 50, 60, 100, 110 };
    CHECK(ClipCursor(&rc), "ClipCursor(&rc)");
    CHECK(GetCursorPos(&pt) && pt.x >= 50 && pt.x < 100 && pt.y >= 60 && pt.y < 110,
          "ClipCursor clamped cursor (%ld,%ld)", (long)pt.x, (long)pt.y);
    CHECK(SetCursorPos(120, 140), "SetCursorPos(120,140) under active clip");
    CHECK(GetCursorPos(&pt) && pt.x == 99 && pt.y == 109,
          "SetCursorPos clamped under active clip (%ld,%ld)", (long)pt.x, (long)pt.y);

    /* Inverted rect succeeds on fast path without altering LastError */
    RECT inv = { 200, 100, 100, 200 };
    SetLastError(0x12345678u);
    CHECK(ClipCursor(&inv) && GetLastError() == 0x12345678u,
          "ClipCursor(inverted) preserves LastError=0x%08lx", (unsigned long)GetLastError());

    /* PAGE_NOACCESS rect -> FALSE + ERROR_NOACCESS */
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    SetLastError(0);
    CHECK(!ClipCursor((const RECT *)na) && GetLastError() == ERROR_NOACCESS,
          "ClipCursor(NOACCESS) -> FALSE + ERROR_NOACCESS err=%lu", (unsigned long)GetLastError());
    VirtualFree(na, 0, MEM_RELEASE);

    CHECK(ClipCursor(NULL), "ClipCursor(NULL) restore");
    CHECK(SetCursorPos(160, 170), "SetCursorPos(160, 170) after unclip");
    CHECK(GetCursorPos(&pt) && pt.x == 160 && pt.y == 170, "GetCursorPos after unclip (%ld,%ld)", (long)pt.x, (long)pt.y);

    /* DPI awareness context switch must invalidate tt_SetCursorPos no-op cache even when topology is unchanged */
    {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        typedef DWORD (WINAPI *hotplug_t)(int, int, int);
        typedef BOOL (WINAPI *spdac_t)(DPI_AWARENESS_CONTEXT);
        typedef DPI_AWARENESS_CONTEXT (WINAPI *stdac_t)(DPI_AWARENESS_CONTEXT);
        hotplug_t pHotplug = (hotplug_t)(void *)GetProcAddress(u32, "TitaniaWlTestHotplug");
        spdac_t pSetProcDpi = (spdac_t)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        stdac_t pSetThrDpi = (stdac_t)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
        if (pHotplug && pSetProcDpi && pSetThrDpi && pHotplug(0 /* REMOVE_ALL */, 0, 0)) {
            /* Configure a 2x HiDPI monitor: native 3840x2160, logical 1920x1080 */
            CHECK(pHotplug(1 /* ADD */, 0, 0) && pHotplug(2 /* MODE */, 3840, 2160) &&
                  pHotplug(3 /* DONE */, 0, 0) && pHotplug(4 /* XDG_DONE */, 1920, 1080),
                  "configure 2x HiDPI 3840x2160 / 1920x1080 monitor");
            pSetProcDpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            DPI_AWARENESS_CONTEXT prev_ctx = pSetThrDpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            CHECK(prev_ctx != NULL, "SetThreadDpiAwarenessContext(PMv2)");
            /* Populate tt_SetCursorPos no-op cache at (2500, 1500) under PMv2 (bounds 3840x2160) */
            CHECK(SetCursorPos(2500, 1500), "SetCursorPos(2500,1500) under PMv2");
            CHECK(GetCursorPos(&pt) && pt.x == 2500 && pt.y == 1500,
                  "GetCursorPos under PMv2 (%ld,%ld) want (2500,1500)", (long)pt.x, (long)pt.y);
            CHECK(SetCursorPos(2500, 1500), "SetCursorPos(2500,1500) no-op hit under PMv2");
            /* Switch thread to UNAWARE (bounds shrink to 1920x1080 without bumping monitor_topology_id) */
            CHECK(pSetThrDpi(DPI_AWARENESS_CONTEXT_UNAWARE) != NULL, "SetThreadDpiAwarenessContext(UNAWARE)");
            CHECK(SetCursorPos(2500, 1500), "SetCursorPos(2500,1500) after switching to UNAWARE");
            CHECK(GetCursorPos(&pt) && pt.x == 1919 && pt.y == 1079,
                  "SetCursorPos clamped after DPI context switch (%ld,%ld) want (1919,1079)", (long)pt.x, (long)pt.y);
            pSetThrDpi(prev_ctx);
            pHotplug(0 /* REMOVE_ALL */, 0, 0);
            CHECK(SetCursorPos(160, 170), "SetCursorPos(160, 170) restore after DPI test");
        }
    }

    /* Concurrent SetCursorPos stress exercising g_setpos_noop_seq seqlock under multi-writer contention */
    {
        /* Pre-seed with one of the 4 points so GetCursorPos only observes exact pairs from g_stress_pts[] */
        CHECK(SetCursorPos(g_stress_pts[0].x, g_stress_pts[0].y), "pre-seed concurrent SetCursorPos stress");
        HANDLE start = CreateEventA(NULL, TRUE, FALSE, NULL);
        SetPosStressArg args[4];
        HANDLE ths[4] = { 0 };
        for (int i = 0; i < 4; i++) {
            args[i].start = start; args[i].id = i; args[i].bad = 0;
            ths[i] = CreateThread(NULL, 0, setpos_stress_thread, &args[i], 0, NULL);
        }
        SetEvent(start);
        LONG total_bad = 0;
        for (int i = 0; i < 4; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 10000); CloseHandle(ths[i]); }
            total_bad += args[i].bad;
        }
        CloseHandle(start);
        CHECK(total_bad == 0, "concurrent SetCursorPos seqlock stress bad=%ld", (long)total_bad);
        CHECK(SetCursorPos(160, 170), "SetCursorPos(160, 170) restore after stress");
    }

#ifdef __x86_64__
    {
        HCURSOR hr = NULL;
        BOOL br = FALSE;
        CHECK(call_preserve_xmm_setcursor(SetCursor, arrow, &hr) && hr == arrow, "x64 XMM6-15 preserved in SetCursor");
        CHECK(call_preserve_xmm_setcursorpos(SetCursorPos, 160, 170, &br) && br, "x64 XMM6-15 preserved in SetCursorPos fast");
        CHECK(call_preserve_xmm_setcursorpos(SetCursorPos, 165, 175, &br) && br, "x64 XMM6-15 preserved in SetCursorPos slow");
        CHECK(call_preserve_xmm_clipcursor(ClipCursor, NULL, &br) && br, "x64 XMM6-15 preserved in ClipCursor(NULL)");
        CHECK(call_preserve_xmm_clipcursor(ClipCursor, &inv, &br) && br, "x64 XMM6-15 preserved in ClipCursor(inv)");
    }
#endif
}

/* ============================================================================
 * 3. H32-PERF-01: Vulkan SW timeline semaphore bloom + fast path + SBO spill
 * ============================================================================ */
static void test_vulkan_sw_sem_fast_path(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) {
        printf("vk: vulkan-1.dll not available, skipping vk subtest\n");
        return;
    }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance pCreateInst = gipa ? (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance") : NULL;
    if (!pCreateInst) { FreeLibrary(vk); return; }

    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h32_perf_vk", 1, "tt", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        ai.apiVersion = VK_API_VERSION_1_2;
        if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
            printf("vk: no ICD available, skipping vk subtest\n");
            FreeLibrary(vk);
            return;
        }
    }

#define GIPA(fn) PFN_##fn p_##fn = (PFN_##fn)gipa(inst, #fn)
    GIPA(vkDestroyInstance);
    GIPA(vkEnumeratePhysicalDevices);
    GIPA(vkEnumerateDeviceExtensionProperties);
    GIPA(vkGetPhysicalDeviceProperties);
    GIPA(vkCreateDevice);
    GIPA(vkDestroyDevice);
    GIPA(vkGetDeviceQueue);
    GIPA(vkGetDeviceProcAddr);
    GIPA(vkCreateSemaphore);
    GIPA(vkDestroySemaphore);
    GIPA(vkQueueSubmit);
    GIPA(vkQueueWaitIdle);
    GIPA(vkCreateFence);
    GIPA(vkDestroyFence);
    GIPA(vkWaitForFences);
    GIPA(vkResetFences);
#undef GIPA

    uint32_t npd = 0;
    if (!p_vkEnumeratePhysicalDevices || p_vkEnumeratePhysicalDevices(inst, &npd, NULL) != VK_SUCCESS || npd == 0) {
        if (p_vkDestroyInstance) p_vkDestroyInstance(inst, NULL);
        FreeLibrary(vk);
        return;
    }
    VkPhysicalDevice pds[16];
    if (npd > 16) npd = 16;
    p_vkEnumeratePhysicalDevices(inst, &npd, pds);

    VkPhysicalDevice chosen = VK_NULL_HANDLE;
    int has_ext_sem = 0, has_sync2 = 0, has_tl = 0;
    uint32_t chosen_api = 0;
    for (uint32_t i = 0; i < npd; i++) {
        VkPhysicalDeviceProperties props;
        p_vkGetPhysicalDeviceProperties(pds[i], &props);
        uint32_t next = 0;
        p_vkEnumerateDeviceExtensionProperties(pds[i], NULL, &next, NULL);
        VkExtensionProperties *exts = next ? (VkExtensionProperties *)calloc(next, sizeof *exts) : NULL;
        if (exts) p_vkEnumerateDeviceExtensionProperties(pds[i], NULL, &next, exts);
        int e_sem = 0, e_s2 = 0, e_tl = (props.apiVersion >= VK_API_VERSION_1_2);
        for (uint32_t j = 0; j < next; j++) {
            if (strcmp(exts[j].extensionName, "VK_KHR_external_semaphore_win32") == 0) e_sem = 1;
            if (strcmp(exts[j].extensionName, "VK_KHR_synchronization2") == 0) e_s2 = 1;
            if (strcmp(exts[j].extensionName, "VK_KHR_timeline_semaphore") == 0) e_tl = 1;
        }
        free(exts);
        if (e_sem && e_tl) {
            chosen = pds[i];
            has_ext_sem = 1;
            has_sync2 = e_s2 || (props.apiVersion >= VK_API_VERSION_1_3);
            has_tl = 1;
            chosen_api = props.apiVersion;
            break;
        }
    }
    if (!chosen) {
        printf("vk: no device with external_semaphore_win32 + timeline_semaphore\n");
        p_vkDestroyInstance(inst, NULL);
        FreeLibrary(vk);
        return;
    }

    const char *dexts[4];
    uint32_t ndexts = 0;
    if (has_ext_sem) dexts[ndexts++] = "VK_KHR_external_semaphore_win32";
    if (chosen_api < VK_API_VERSION_1_2) dexts[ndexts++] = "VK_KHR_timeline_semaphore";
    if (has_sync2 && chosen_api < VK_API_VERSION_1_3) dexts[ndexts++] = "VK_KHR_synchronization2";

    VkPhysicalDeviceTimelineSemaphoreFeatures tl_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE
    };
    VkPhysicalDeviceSynchronization2Features s2_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES, &tl_feat, VK_TRUE
    };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = {
        VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        has_sync2 ? (void *)&s2_feat : (void *)&tl_feat,
        0, 1, &qci, 0, NULL, ndexts, dexts, NULL
    };
    VkDevice dev = VK_NULL_HANDLE;
    VkResult vr = p_vkCreateDevice(chosen, &dci, NULL, &dev);
    CHECK(vr == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice vr=%d", (int)vr);
    if (vr != VK_SUCCESS || !dev) {
        p_vkDestroyInstance(inst, NULL);
        FreeLibrary(vk);
        return;
    }

    VkQueue q = VK_NULL_HANDLE;
    p_vkGetDeviceQueue(dev, 0, 0, &q);
    PFN_vkGetSemaphoreCounterValue p_get_ctr = (PFN_vkGetSemaphoreCounterValue)p_vkGetDeviceProcAddr(dev, "vkGetSemaphoreCounterValue");
    if (!p_get_ctr) p_get_ctr = (PFN_vkGetSemaphoreCounterValue)p_vkGetDeviceProcAddr(dev, "vkGetSemaphoreCounterValueKHR");
    PFN_vkSignalSemaphore p_sig = (PFN_vkSignalSemaphore)p_vkGetDeviceProcAddr(dev, "vkSignalSemaphore");
    if (!p_sig) p_sig = (PFN_vkSignalSemaphore)p_vkGetDeviceProcAddr(dev, "vkSignalSemaphoreKHR");
    PFN_vkWaitSemaphores p_wait = (PFN_vkWaitSemaphores)p_vkGetDeviceProcAddr(dev, "vkWaitSemaphores");
    if (!p_wait) p_wait = (PFN_vkWaitSemaphores)p_vkGetDeviceProcAddr(dev, "vkWaitSemaphoresKHR");
    PFN_vkQueueSubmit2 p_sub2 = (PFN_vkQueueSubmit2)p_vkGetDeviceProcAddr(dev, "vkQueueSubmit2");
    if (!p_sub2) p_sub2 = (PFN_vkQueueSubmit2)p_vkGetDeviceProcAddr(dev, "vkQueueSubmit2KHR");
    CHECK(p_get_ctr && p_sig && p_wait, "timeline semaphore functions resolved");

    /* Create SW-backed Win32 D3D12_FENCE timeline semaphore (activates sw_sem_count > 0 & sw_sem_bloom != 0) */
    VkExportSemaphoreCreateInfo esci = {
        VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL,
        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT
    };
    VkSemaphoreTypeCreateInfo sw_tci = {
        VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, &esci,
        VK_SEMAPHORE_TYPE_TIMELINE, 10
    };
    VkSemaphoreCreateInfo sw_sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &sw_tci, 0 };
    VkSemaphore sw_sem = VK_NULL_HANDLE;
    CHECK(p_vkCreateSemaphore(dev, &sw_sci, NULL, &sw_sem) == VK_SUCCESS && sw_sem != VK_NULL_HANDLE,
          "create SW Win32 timeline semaphore");

    /* Create 12 regular (non-SW) timeline semaphores (> kStack=8 in vk_wrap_wait_sems) */
    enum { N_REAL = 12 };
    VkSemaphore real_sems[N_REAL] = { 0 };
    for (int i = 0; i < N_REAL; i++) {
        VkSemaphoreTypeCreateInfo tci = {
            VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL,
            VK_SEMAPHORE_TYPE_TIMELINE, (uint64_t)(i + 1)
        };
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &tci, 0 };
        CHECK(p_vkCreateSemaphore(dev, &sci, NULL, &real_sems[i]) == VK_SUCCESS, "create real timeline sem %d", i);
    }

    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkFence fen = VK_NULL_HANDLE;
    CHECK(p_vkCreateFence(dev, &fci, NULL, &fen) == VK_SUCCESS, "create fence");

    /* 3a. With sw_sem live: 0-semaphore vkQueueSubmit bypasses slow path */
    {
        VkSubmitInfo s0 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(p_vkQueueSubmit(q, 1, &s0, fen) == VK_SUCCESS, "vkQueueSubmit(0 sems) with sw_sem live");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait fence 0-sem submit");
        p_vkResetFences(dev, 1, &fen);
    }

    /* 3b. With sw_sem live: 6 submits (> kSubStack=4) with non-SW semaphores */
    {
        VkSubmitInfo subs[6];
        VkTimelineSemaphoreSubmitInfo tls[6];
        uint64_t vals[6];
        for (int i = 0; i < 6; i++) {
            vals[i] = (uint64_t)(i + 2);
            memset(&tls[i], 0, sizeof tls[i]);
            tls[i].sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
            tls[i].signalSemaphoreValueCount = 1;
            tls[i].pSignalSemaphoreValues = &vals[i];
            memset(&subs[i], 0, sizeof subs[i]);
            subs[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
            subs[i].pNext = &tls[i];
            subs[i].signalSemaphoreCount = 1;
            subs[i].pSignalSemaphores = &real_sems[i];
        }
        CHECK(p_vkQueueSubmit(q, 6, subs, fen) == VK_SUCCESS, "vkQueueSubmit(6 non-SW submits) with sw_sem live");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait fence 6-submit");
        p_vkResetFences(dev, 1, &fen);
        for (int i = 0; i < 6; i++) {
            uint64_t cv = 0;
            CHECK(p_get_ctr(dev, real_sems[i], &cv) == VK_SUCCESS && cv == (uint64_t)(i + 2),
                  "real_sems[%d] counter=%llu want=%d", i, (unsigned long long)cv, i + 2);
        }
    }

    /* 3c. Mixed SW + real semaphore in vkQueueSubmit (signal both + wait on both) */
    {
        uint64_t wvals[2] = { 10, 2 };
        VkSemaphore wsems[2] = { sw_sem, real_sems[0] };
        VkPipelineStageFlags wstages[2] = { VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT };
        uint64_t svals[2] = { 20, 3 };
        VkSemaphore ssems[2] = { sw_sem, real_sems[0] };
        VkTimelineSemaphoreSubmitInfo tl = {
            VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, NULL, 2, wvals, 2, svals
        };
        VkSubmitInfo si = {
            VK_STRUCTURE_TYPE_SUBMIT_INFO, &tl, 2, wsems, wstages, 0, NULL, 2, ssems
        };
        CHECK(p_vkQueueSubmit(q, 1, &si, fen) == VK_SUCCESS, "vkQueueSubmit(mixed SW + real)");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait mixed submit fence");
        p_vkResetFences(dev, 1, &fen);
        /* Wait for sw_sem to reach 20 (km_releaser signals on fence completion) */
        VkSemaphoreWaitInfo swi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &sw_sem, &svals[0] };
        CHECK(p_wait(dev, &swi, 5000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(pure SW -> 20)");
        uint64_t cv = 0;
        CHECK(p_get_ctr(dev, sw_sem, &cv) == VK_SUCCESS && cv == 20, "sw_sem counter=%llu want=20", (unsigned long long)cv);
        CHECK(p_get_ctr(dev, real_sems[0], &cv) == VK_SUCCESS && cv == 3, "real_sems[0] counter=%llu want=3", (unsigned long long)cv);
    }

    /* 3d. vkQueueSubmit2: 0-sem fast path, 6 non-SW submits, and mixed SW+real submit */
    if (p_sub2) {
        VkSubmitInfo2 s0 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, NULL, 0, 0, NULL, 0, NULL, 0, NULL };
        CHECK(p_sub2(q, 1, &s0, fen) == VK_SUCCESS, "vkQueueSubmit2(0 sems) with sw_sem live");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait sub2 0-sem");
        p_vkResetFences(dev, 1, &fen);

        VkSubmitInfo2 subs2[6];
        VkSemaphoreSubmitInfo sigs2[6];
        for (int i = 0; i < 6; i++) {
            memset(&sigs2[i], 0, sizeof sigs2[i]);
            sigs2[i].sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO;
            sigs2[i].semaphore = real_sems[6 + i];
            sigs2[i].value = (uint64_t)(6 + i + 2);
            sigs2[i].stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
            memset(&subs2[i], 0, sizeof subs2[i]);
            subs2[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2;
            subs2[i].signalSemaphoreInfoCount = 1;
            subs2[i].pSignalSemaphoreInfos = &sigs2[i];
        }
        CHECK(p_sub2(q, 6, subs2, fen) == VK_SUCCESS, "vkQueueSubmit2(6 non-SW submits)");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait sub2 6-submit");
        p_vkResetFences(dev, 1, &fen);

        VkSemaphoreSubmitInfo mw[2] = {
            { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sw_sem, 20, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 },
            { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, real_sems[0], 3, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 }
        };
        VkSemaphoreSubmitInfo ms[2] = {
            { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sw_sem, 30, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 },
            { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, real_sems[0], 4, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 }
        };
        VkSubmitInfo2 s2m = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, NULL, 0, 2, mw, 0, NULL, 2, ms };
        CHECK(p_sub2(q, 1, &s2m, fen) == VK_SUCCESS, "vkQueueSubmit2(mixed SW + real)");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait sub2 mixed");
        p_vkResetFences(dev, 1, &fen);
        uint64_t want30 = 30;
        VkSemaphoreWaitInfo swi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &sw_sem, &want30 };
        CHECK(p_wait(dev, &swi, 5000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(SW -> 30 after submit2)");
    }

    /* 3e. vkSignalSemaphore + vkWaitSemaphores (1 non-SW, 12 non-SW >kStack=8, mixed WAIT_ALL & WAIT_ANY >kStack=8) */
    {
        VkSemaphoreSignalInfo ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sw_sem, 40 };
        CHECK(p_sig(dev, &ssi) == VK_SUCCESS, "vkSignalSemaphore(sw_sem -> 40)");
        uint64_t cv = 0;
        CHECK(p_get_ctr(dev, sw_sem, &cv) == VK_SUCCESS && cv == 40, "sw_sem counter=40");

        VkSemaphoreSignalInfo rsi = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, real_sems[11], 50 };
        CHECK(p_sig(dev, &rsi) == VK_SUCCESS, "vkSignalSemaphore(real_sems[11] -> 50)");
        CHECK(p_get_ctr(dev, real_sems[11], &cv) == VK_SUCCESS && cv == 50, "real_sems[11] counter=50");

        /* Single non-SW wait (stack SBO, bloom-bypassed) */
        uint64_t v1 = 50;
        VkSemaphoreWaitInfo wi1 = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &real_sems[11], &v1 };
        CHECK(p_wait(dev, &wi1, 1000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(1 non-SW)");

        /* 12 non-SW wait (> kStack=8 heap spill, bloom-bypassed) */
        uint64_t v12[N_REAL];
        for (int i = 0; i < N_REAL; i++) v12[i] = 1;
        VkSemaphoreWaitInfo wi12 = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, N_REAL, real_sems, v12 };
        CHECK(p_wait(dev, &wi12, 1000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(12 non-SW >kStack)");

        /* 10 mixed (1 SW + 9 real > kStack=8): WAIT_ALL and WAIT_ANY */
        VkSemaphore mix_sems[10];
        uint64_t mix_vals[10];
        mix_sems[0] = sw_sem; mix_vals[0] = 40;
        for (int i = 0; i < 9; i++) { mix_sems[1 + i] = real_sems[i]; mix_vals[1 + i] = 1; }
        VkSemaphoreWaitInfo wim_all = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 10, mix_sems, mix_vals };
        CHECK(p_wait(dev, &wim_all, 1000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(10 mixed WAIT_ALL)");

        mix_vals[0] = 9999; /* SW not reached, real_sems[0] >= 1 is reached */
        VkSemaphoreWaitInfo wim_any = {
            VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, VK_SEMAPHORE_WAIT_ANY_BIT, 10, mix_sems, mix_vals
        };
        CHECK(p_wait(dev, &wim_any, 1000000000ULL) == VK_SUCCESS, "vkWaitSemaphores(10 mixed WAIT_ANY)");
    }

    /* 3f. Destroy SW semaphore (sw_sem_count -> 0, sw_sem_bloom -> 0) and confirm normal submits still work */
    p_vkQueueWaitIdle(q);
    p_vkDestroySemaphore(dev, sw_sem, NULL);
    {
        VkSubmitInfo s0 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(p_vkQueueSubmit(q, 1, &s0, fen) == VK_SUCCESS, "vkQueueSubmit after destroying SW sem");
        CHECK(p_vkWaitForFences(dev, 1, &fen, VK_TRUE, 5000000000ULL) == VK_SUCCESS, "wait after destroying SW sem");
    }

    p_vkDestroyFence(dev, fen, NULL);
    for (int i = 0; i < N_REAL; i++)
        if (real_sems[i]) p_vkDestroySemaphore(dev, real_sems[i], NULL);
    p_vkDestroyDevice(dev, NULL);
    p_vkDestroyInstance(inst, NULL);
    FreeLibrary(vk);
}

int main(void)
{
    test_ktm_async_fence_and_thread_exit();
    test_user32_cursor_fast_paths();
    test_vulkan_sw_sem_fast_path();

    if (g_fails) {
        fprintf(stderr, "TEST_H32_PERF_VK_IO_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H32_PERF_VK_IO_1440 OK (%d checks)\n", g_checks);
    return 0;
}
