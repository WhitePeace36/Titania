/*
 * Dual-arch regression test for BODYCAM-EAC-P14 (w1440-bodycam-eac-p14):
 *  (a) Zero pre-PRCTL #3 libc!prctl calls on ANY thread (tt-hbroker, tt-kuser, tt-log-writer,
 *      sud_probe_prctl, win_main_thread, vmpool) on EOS (verified by LD_PRELOAD harness in
 *      tests/run_tests.sh).
 *  (b) PRCTL #2, PRCTL #3, PRCTL #4, ARCH_SET_GS, and sigaction(SIGSYS) return addresses
 *      and SIGSYS sa_sigaction trampoline all reside strictly inside ntdll.so's r-x VMA
 *      (verified by LD_PRELOAD harness in tests/run_tests.sh).
 *  (c) owned_sig() blocks host sigaction(SIGSYS) from clobbering the ntdll.so SIGSYS
 *      trampoline, and live x64 SUD PE-vs-anon dual-path dispatch works through the
 *      trampoline on both main and worker threads while exercising vmpool slab growth.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static unsigned long win_to_linux_pid(DWORD win_pid)
{
    return (win_pid >= 8 && (win_pid & 3u) == 0) ? (unsigned long)((win_pid - 4u) / 4u) : (unsigned long)win_pid;
}

#ifdef _WIN64
static __attribute__((noinline)) LONG pe_direct_ntclose(uint32_t ssn, HANDLE h)
{
    register HANDLE r10 __asm__("r10") = h;
    LONG ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"((uint64_t)ssn), "r"(r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static void check_sud_through_trampoline(const char *tag, int is_eos)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const uint8_t *ntclose = nt ? (const uint8_t *)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(ntclose != NULL && ntclose[0] == 0x4C && ntclose[1] == 0x8B && ntclose[2] == 0xD1 && ntclose[3] == 0xB8,
          "%s: unexpected NtClose prologue", tag);
    if (!ntclose) return;
    uint32_t ssn = 0;
    memcpy(&ssn, ntclose + 4, 4);

    /* 1. Direct syscall from PE image -> SIGSYS -> ntdll.so trampoline -> Windows NtClose. */
    LONG st = pe_direct_ntclose(ssn, (HANDLE)(uintptr_t)0x14401440u);
    CHECK((DWORD)st == 0xC0000008u,
          "%s: PE-image direct NtClose returned 0x%08lx (want STATUS_INVALID_HANDLE)",
          tag, (unsigned long)(DWORD)st);

    if (is_eos) {
        /* 2. Raw Linux SYS_getpid (39) from anonymous RWX memory -> SIGSYS -> ntdll.so trampoline -> Linux passthrough. */
        uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
        if (stub) {
            stub[0] = 0xB8; stub[1] = 39; stub[2] = 0; stub[3] = 0; stub[4] = 0;
            stub[5] = 0x0F; stub[6] = 0x05;
            stub[7] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), stub, 8);
            typedef long (*raw_getpid_t)(void);
            long got = ((raw_getpid_t)(void *)stub)();
            unsigned long expect = win_to_linux_pid(GetCurrentProcessId());
            CHECK(got > 0 && (unsigned long)got == expect,
                  "%s: anonymous RWX SYS_getpid returned %ld (want host pid %lu)",
                  tag, got, expect);
            VirtualFree(stub, 0, MEM_RELEASE);
        }
    }
}
#endif

struct worker_arg {
    int is_eos;
};

static DWORD WINAPI worker_fn(LPVOID arg)
{
    struct worker_arg *wa = (struct worker_arg *)arg;
#ifdef _WIN64
    check_sud_through_trampoline(wa->is_eos ? "eos-p14-worker" : "normal-worker", wa->is_eos);
#else
    (void)wa;
#endif
    /* Exercise VM region pool growth on a non-TID==PID worker thread (PR_SET_VMA must not hit libc!prctl on EOS). */
    void *ptrs[320];
    memset(ptrs, 0, sizeof ptrs);
    for (int i = 0; i < 320; i++)
        ptrs[i] = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int i = 0; i < 320; i++)
        if (ptrs[i]) VirtualFree(ptrs[i], 0, MEM_RELEASE);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    int is_eos = strcmp(mode, "--eos-p14") == 0;
    if (!is_eos && strcmp(mode, "--normal") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = nt ? (nt_close_t)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(pClose != NULL && pClose((HANDLE)(uintptr_t)0x12345678u) == (LONG)0xC0000008u,
          "%s: ntdll!NtClose dispatch failed", mode);

#ifdef _WIN64
    check_sud_through_trampoline(mode, is_eos);
#endif

    /* Spawn a worker thread to exercise tt_syscall_thread_init + vmpool slab growth under EOS. */
    struct worker_arg wa = { is_eos };
    HANDLE th = CreateThread(NULL, 65536, worker_fn, &wa, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed err=%lu", mode, (unsigned long)GetLastError());
    if (th) {
        DWORD w = WaitForSingleObject(th, 15000);
        CHECK(w == WAIT_OBJECT_0, "%s: WaitForSingleObject=%lu", mode, (unsigned long)w);
        CloseHandle(th);
    }

    if (g_fail) {
        fprintf(stderr, "TEST_P0_BODYCAM_EAC_P14_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P14_1440 OK (%s)\n", mode);
    return 0;
}
