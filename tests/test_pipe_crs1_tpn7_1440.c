/*
 * Focused regression tests for Tier 3 Batch 3E review findings (#979):
 *   ext_reset   : Finding #1 — DisconnectNamedPipe -> ConnectNamedPipe -> TPN7 peer and S_FREE slot reuse
 *                 with live > 0 must zero ns_page_ext qw_bytes and dir_stream ds[].
 *   spill_enospc: Finding #2 — spill_put() backs .sp with 4 KB tmpfs pages (CRS-1), rolls back st_size
 *                 when growth fails on ENOSPC (no sparse hole / no 2 MB huge page on subsequent small write),
 *                 and preserves previously spilled bytes intact.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())

static void sync_step(const char *tag)
{
    char line[32];
    printf("%s\n", tag);
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) CHECK(0, "driver gone at %s", tag);
}

static void run_ext_reset(void)
{
    /* 1a: DisconnectNamedPipe -> ConnectNamedPipe -> TPN7 peer */
    HANDLE s = CreateNamedPipeA("\\\\.\\pipe\\rev_f1a", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipe rev_f1a: %lu", GLE);
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ConnectNamedPipe(s, &ov)) CHECK(GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe 1: %lu", GLE);
    sync_step("READY_F1A");
    DWORD n = 0;
    CHECK(GetOverlappedResultEx(s, &ov, &n, 5000, FALSE), "accept 1: %lu", GLE);
    sync_step("CONN_F1A");
    CHECK(DisconnectNamedPipe(s), "DisconnectNamedPipe: %lu", GLE);
    ResetEvent(ov.hEvent);
    if (!ConnectNamedPipe(s, &ov)) CHECK(GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe 2: %lu", GLE);
    sync_step("REARMED_F1A");
    CHECK(GetOverlappedResultEx(s, &ov, &n, 5000, FALSE), "accept 2: %lu", GLE);
    char buf[16] = { 0 };
    ResetEvent(ov.hEvent);
    BOOL ok = ReadFile(s, buf, 5, &n, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResultEx(s, &ov, &n, 5000, FALSE);
    CHECK(ok && n == 5 && memcmp(buf, "hello", 5) == 0, "TPN7 peer read: ok=%d n=%lu gle=%lu", ok, (unsigned long)n, GLE);
    CloseHandle(ov.hEvent);
    CloseHandle(s);

    /* 1b: S_FREE slot reuse with live > 0 */
    HANDLE s0 = CreateNamedPipeA("\\\\.\\pipe\\rev_f1b", PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    HANDLE s1 = CreateNamedPipeA("\\\\.\\pipe\\rev_f1b", PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(s0 != INVALID_HANDLE_VALUE && s1 != INVALID_HANDLE_VALUE, "CreateNamedPipe rev_f1b: %lu", GLE);
    sync_step("READY_F1B");
    CloseHandle(s1);
    HANDLE s2 = CreateNamedPipeA("\\\\.\\pipe\\rev_f1b", PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(s2 != INVALID_HANDLE_VALUE, "CreateNamedPipe rev_f1b reuse: %lu", GLE);
    sync_step("REUSED_F1B");
    CloseHandle(s2);
    CloseHandle(s0);
    if (!g_fail) printf("PIPE EXT RESET OK\n");
}

enum { SPILL_INIT = 2000, SPILL_BIG = 128 * 1024, SPILL_SMALL = 4 * 1024 };

static int run_spill_child(void)
{
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, "RevF2ReadGo");
    HANDLE c = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 200 && c == INVALID_HANDLE_VALUE; i++) {
        c = CreateFileA("\\\\.\\pipe\\rev_f2", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == INVALID_HANDLE_VALUE) Sleep(5);
    }
    if (c == INVALID_HANDLE_VALUE) return 1;
    if (WaitForSingleObject(go, 15000) != WAIT_OBJECT_0) return 2;
    const DWORD want = SPILL_INIT + SPILL_SMALL;
    unsigned char *buf = (unsigned char *)malloc(want);
    if (!buf) return 3;
    DWORD got = 0, n = 0;
    while (got < want && ReadFile(c, buf + got, want - got, &n, NULL) && n) got += n;
    CloseHandle(c);
    if (got != want) { free(buf); return 4; }
    for (DWORD i = 0; i < SPILL_INIT; i++) if (buf[i] != 'A') { free(buf); return 5; }
    for (DWORD i = SPILL_INIT; i < want; i++) if (buf[i] != 'C') { free(buf); return 6; }
    free(buf);
    return 0;
}

static void run_spill_enospc(void)
{
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, "RevF2ReadGo");
    HANDLE s = CreateNamedPipeA("\\\\.\\pipe\\rev_f2", PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 512 * 1024, 512 * 1024, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE && go != NULL, "CreateNamedPipe rev_f2: %lu", GLE);

    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" spill_child", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GLE);
    if (!ConnectNamedPipe(s, NULL)) CHECK(GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe rev_f2: %lu", GLE);

    /* Fill socket buffer SKBs with tiny 1-byte writes (under TITANIA_TEST_PIPE_WMEM_MAX=16384) to trigger spill_put into .sp */
    unsigned char chunk[4096];
    memset(chunk, 'A', sizeof chunk);
    DWORD n = 0;
    for (int i = 0; i < SPILL_INIT; i++)
        CHECK(WriteFile(s, chunk, 1, &n, NULL) && n == 1, "init write %d: %lu", i, GLE);
    sync_step("SPILLED");

    /* Driver filled remaining tmpfs leaving ~48 KB free; a 128 KB spill write must fail with ENOSPC */
    unsigned char *big = (unsigned char *)malloc(SPILL_BIG);
    memset(big, 'B', SPILL_BIG);
    BOOL ok = WriteFile(s, big, SPILL_BIG, &n, NULL);
    DWORD err = GetLastError();
    CHECK(!ok && err != 0, "128 KB spill under ENOSPC must fail: ok=%d gle=%lu", ok, (unsigned long)err);
    free(big);
    sync_step("FAILED_GROW");

    /* Subsequent 4 KB spill write fits in remaining ~48 KB tmpfs and must succeed without huge page */
    memset(chunk, 'C', sizeof chunk);
    CHECK(WriteFile(s, chunk, SPILL_SMALL, &n, NULL) && n == SPILL_SMALL, "small spill after rollback: %lu", GLE);
    sync_step("SMALL_OK");

    SetEvent(go);
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0,
          "spill_child exit=%lu", (unsigned long)code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(s);
    CloseHandle(go);
    if (!g_fail) printf("PIPE SPILL ENOSPC OK\n");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(mode, "ext_reset")) run_ext_reset();
    else if (!strcmp(mode, "spill_enospc")) run_spill_enospc();
    else if (!strcmp(mode, "spill_child")) return run_spill_child();
    else { puts("ext_reset | spill_enospc | spill_child"); return 2; }
    return g_fail != 0;
}
