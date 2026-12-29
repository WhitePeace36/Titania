/* Regression test for H33-UNIFY-12 #1 (tt::DiagRing unification across loader.cpp & syscall.cpp):
 *  1. Failure ring (N=32) wraps cleanly keeping the 32 newest entries and evicting older ones.
 *  2. Direct-syscall ring (N=64, x64) wraps cleanly keeping the 64 newest entries and evicting older ones.
 *  3. Multi-threaded slot claiming across >MaxSlots (265 workers > 256) exhausts cleanly without crash
 *     and preserves earlier workers' failure & direct-syscall rings under `other tid=`.
 *  4. No crash/regression when TITANIA_DEBUG is unset. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int g_fails;

#ifdef _WIN64
typedef LONG (WINAPI *nt_close_t)(HANDLE);
static nt_close_t g_raw_ntclose;

static nt_close_t make_raw_ntclose(uint8_t *rwx)
{
    /* mov r10, rcx; mov eax, 0x0f (NtClose); syscall; ret */
    static const uint8_t stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    memcpy(rwx, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), rwx, sizeof stub);
    return (nt_close_t)(void *)rwx;
}
#endif

static DWORD WINAPI worker_fn(LPVOID arg)
{
    int idx = (int)(intptr_t)arg;
    char dll[64];
    snprintf(dll, sizeof dll, "no_such_dr_w%03d.dll", idx);
    HMODULE m = LoadLibraryA(dll);
    if (m) { FreeLibrary(m); g_fails++; }
#ifdef _WIN64
    if (g_raw_ntclose) g_raw_ntclose((HANDLE)(uintptr_t)(0x14405000u + (uint32_t)idx));
#endif
    return 0;
}

int main(int argc, char **argv)
{
    int diag_mode = argc > 1 && !strcmp(argv[1], "diag");

#ifdef _WIN64
    uint8_t *rwx = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!rwx) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); return 1; }
    g_raw_ntclose = make_raw_ntclose(rwx);
    printf("X64_CHECK 1\n");
#endif

    /* 1. Fill main thread fail ring past N=32 (40 DLL misses + 1 GPA miss -> m00..m08 evicted, m09..m39 + sym kept). */
    for (int i = 0; i < 40; i++) {
        char dll[64];
        snprintf(dll, sizeof dll, "no_such_dr_m%02d.dll", i);
        HMODULE m = LoadLibraryA(dll);
        if (m) { FreeLibrary(m); g_fails++; }
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (GetProcAddress(k32, "NoSuchDiagRingSym1440")) g_fails++;

#ifdef _WIN64
    /* 2. Fill main thread direct-syscall ring past N=64 (72 calls -> 0x14400000..07 evicted, 0x14400008..47 kept). */
    for (uint32_t i = 0; i < 72; i++)
        g_raw_ntclose((HANDLE)(uintptr_t)(0x14400000u + i));
#endif

    /* 3. Spawn 265 workers (>256 MaxSlots) in batches of 16 to exercise concurrent claims & slot exhaustion. */
    const int TOTAL_WORKERS = 265;
    const int BATCH = 16;
    for (int base = 0; base < TOTAL_WORKERS; base += BATCH) {
        HANDLE hs[16];
        int n = TOTAL_WORKERS - base;
        if (n > BATCH) n = BATCH;
        for (int j = 0; j < n; j++) {
            hs[j] = CreateThread(NULL, 0, worker_fn, (LPVOID)(intptr_t)(base + j), 0, NULL);
            if (!hs[j]) { printf("FAIL: CreateThread %d err=%lu\n", base + j, GetLastError()); g_fails++; }
        }
        for (int j = 0; j < n; j++) {
            if (hs[j]) {
                if (WaitForSingleObject(hs[j], 10000) != WAIT_OBJECT_0) g_fails++;
                CloseHandle(hs[j]);
            }
        }
    }

#ifdef _WIN64
    g_raw_ntclose = NULL;
    VirtualFree(rwx, 0, MEM_RELEASE);
#endif

    if (g_fails) {
        printf("FAIL: %d checks failed\n", g_fails);
        return 1;
    }
    if (diag_mode) ExitProcess(7);
    printf("TEST_P3_UNIFY_DIAGRING_1440 RAN\n");
    return 0;
}
