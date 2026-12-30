/* Regression test for BDO Steam/proclist perf (src/steam.cpp + src/proclist.cpp):
 *  - Standalone (no args): tt_process_scope / has_entry fast path (self, child, dead child,
 *    2000 bogus PID probes, ProcessIdToSessionId, Topic 581 isolation).
 *  - probe-builtin <spid> <other>: under --builtin steam, rapid non-Steam & Linux-Steam PID
 *    probes stay fast and reject non-prefix PIDs while ppid (steam.exe) remains openable.
 *  - probe-xproc <spid> <other> <pidfile_win>: lazy probe caches SPID before checking only_if,
 *    so deleting steam.pid and running 1000 bogus probes still allows OpenProcess(SPID).
 *  - probe-exit <spid> <ready_win> <killed_win>: killing SPID is observed immediately with
 *    zero 1 s stale window.
 *  - probe-regupdate <spid> <other>: mid-run ActiveProcess\pid write invalidates the negative
 *    cache immediately via tt_reg_generation().
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)

static double now_ms(void)
{
    LARGE_INTEGER freq, ctr;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&ctr);
    return freq.QuadPart ? ((double)ctr.QuadPart * 1000.0 / (double)freq.QuadPart) : 0.0;
}

static void unix_to_z_win(const char *u, char *out, size_t cap)
{
    size_t j = 0;
    if (cap < 4) { if (cap) out[0] = 0; return; }
    out[j++] = 'Z';
    out[j++] = ':';
    for (size_t i = 0; u[i] && j + 1 < cap; i++)
        out[j++] = (u[i] == '/') ? '\\' : u[i];
    out[j] = 0;
}

static int run_standalone(void)
{
    DWORD self_pid = GetCurrentProcessId();
    HANDLE hs = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
    CHECK(hs != NULL, "OpenProcess(self=%lu) failed err=%lu", (unsigned long)self_pid, (unsigned long)GetLastError());
    if (hs) {
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(hs, &ec) && ec == STILL_ACTIVE, "self ec=%lu", (unsigned long)ec);
        CloseHandle(hs);
    }

    DWORD sid = 0xdeadbeefu;
    CHECK(ProcessIdToSessionId(self_pid, &sid) && sid != 0xdeadbeefu, "ProcessIdToSessionId(self) err=%lu", (unsigned long)GetLastError());

    /* Spawn a short-lived child and verify prefix scope while alive and non-member after exit. */
    char exe[MAX_PATH] = "";
    DWORD elen = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(elen > 0 && elen < sizeof exe, "GetModuleFileNameA");
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child-sleep", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA child failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD cpid = pi.dwProcessId;
        HANDLE hc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, cpid);
        CHECK(hc != NULL, "OpenProcess(child=%lu) failed err=%lu", (unsigned long)cpid, (unsigned long)GetLastError());
        if (hc) {
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(hc, &ec) && ec == STILL_ACTIVE, "child ec=%lu", (unsigned long)ec);
            CloseHandle(hc);
        }
        DWORD csid = 0xdeadbeefu;
        CHECK(ProcessIdToSessionId(cpid, &csid), "ProcessIdToSessionId(child) err=%lu", (unsigned long)GetLastError());

        WaitForSingleObject(pi.hProcess, 5000);

        /* While pi.hProcess keeps the ended child's process object alive, OpenProcess(cpid)
         * must still succeed via find_process(pid, true) even though tt_process_scope == NONE. */
        HANDLE hz = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, cpid);
        CHECK(hz != NULL, "ended-with-handle OpenProcess(child=%lu) failed err=%lu", (unsigned long)cpid, (unsigned long)GetLastError());
        if (hz) {
            DWORD zec = 0xdeadbeefu;
            CHECK(GetExitCodeProcess(hz, &zec) && zec == 0, "ended child ec=%lu", (unsigned long)zec);
            CloseHandle(hz);
        }

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        /* Wait briefly for Linux reap/unlink, then confirm dead child is rejected. */
        HANDLE hd = NULL;
        DWORD err = 0;
        for (int tries = 0; tries < 50; tries++) {
            SetLastError(0);
            hd = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, cpid);
            err = GetLastError();
            if (!hd) break;
            CloseHandle(hd);
            Sleep(10);
        }
        CHECK(hd == NULL && err == ERROR_INVALID_PARAMETER, "dead child hd=%p err=%lu", (void *)hd, (unsigned long)err);
    }

    /* System (PID 4): known_scope == NONE must still return ERROR_ACCESS_DENIED. */
    SetLastError(0);
    HANDLE hsys = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4);
    CHECK(hsys == NULL && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcess(4) hsys=%p err=%lu", (void *)hsys, (unsigned long)GetLastError());
    if (hsys) CloseHandle(hsys);

    /* Rapid non-member PID probe burst (tests negative cache + stack-path has_entry). */
    double t0 = now_ms();
    int bad_cnt = 0;
    for (DWORD i = 0; i < 2000; i++) {
        DWORD bogus = 0x3FFF0000u + (i * 4u);
        SetLastError(0);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, bogus);
        if (h) {
            CloseHandle(h);
            bad_cnt++;
        } else if (GetLastError() != ERROR_INVALID_PARAMETER) {
            bad_cnt++;
        }
    }
    double dt = now_ms() - t0;
    CHECK(bad_cnt == 0, "bogus probes bad_cnt=%d", bad_cnt);
    CHECK(dt < 3000.0, "2000 bogus OpenProcess probes too slow: %.1f ms", dt);

    SetLastError(0);
    DWORD bsid = 0;
    CHECK(!ProcessIdToSessionId(0x3FFF0004u, &bsid) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ProcessIdToSessionId(bogus) err=%lu", (unsigned long)GetLastError());

    /* Topic 581 isolation: bogus ActiveProcess\pid without matching live steam process stays rejected. */
    HKEY k = NULL;
    DWORD disp = 0;
    if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp)) {
        DWORD fake = 0x3FFF0004u;
        RegSetValueExW(k, L"pid", 0, REG_DWORD, (const BYTE *)&fake, sizeof fake);
        SetLastError(0);
        HANDLE hf = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, fake);
        CHECK(hf == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "fake ActiveProcess pid hf=%p err=%lu", (void *)hf, (unsigned long)GetLastError());
        if (hf) CloseHandle(hf);
        DWORD zero = 0;
        RegSetValueExW(k, L"pid", 0, REG_DWORD, (const BYTE *)&zero, sizeof zero);
        RegCloseKey(k);
    }

    if (!fails) printf("TEST_BDO_STEAM_PERF_1440 OK\n");
    return fails != 0;
}

static int run_probe_builtin(DWORD spid, DWORD other)
{
    typedef LONG (WINAPI *ntqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    ntqip_t pNtQIP = (ntqip_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    struct { ULONG_PTR ExitStatus; void *Peb; ULONG_PTR Aff; LONG Prio; ULONG_PTR Pid; ULONG_PTR Ppid; } pbi;
    memset(&pbi, 0, sizeof pbi);
    ULONG rlen = 0;
    CHECK(pNtQIP && pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, &rlen) == 0 && pbi.Ppid > 1, "NtQIP ppid=%lu", (unsigned long)pbi.Ppid);
    DWORD ppid = (DWORD)pbi.Ppid;

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
    CHECK(hp != NULL, "OpenProcess(ppid=%lu) err=%lu", (unsigned long)ppid, (unsigned long)GetLastError());
    if (hp) {
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(hp, &ec) && ec == STILL_ACTIVE, "ppid ec=%lu", (unsigned long)ec);
        CloseHandle(hp);
    }

    /* Under --builtin steam, ActiveProcess\pid is ppid (prefix steam.exe), NOT Linux Steam spid.
     * Repeated probes of other & spid must stay fast and reject both. */
    double t0 = now_ms();
    int bad = 0;
    for (int i = 0; i < 1000; i++) {
        SetLastError(0);
        HANDLE h1 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, other);
        if (h1) { CloseHandle(h1); bad++; }
        else if (GetLastError() != ERROR_INVALID_PARAMETER) bad++;

        SetLastError(0);
        HANDLE h2 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
        if (h2) { CloseHandle(h2); bad++; }
        else if (GetLastError() != ERROR_INVALID_PARAMETER) bad++;
    }
    double dt = now_ms() - t0;
    CHECK(bad == 0, "builtin probe bad=%d", bad);
    CHECK(dt < 3000.0, "2000 --builtin steam probes too slow: %.1f ms", dt);

    if (!fails) printf("TEST_BDO_STEAM_PERF_1440 OK\n");
    return fails != 0;
}

static int run_probe_xproc(DWORD spid, DWORD other, const char *pidfile_unix)
{
    char pidfile_win[MAX_PATH * 2];
    unix_to_z_win(pidfile_unix, pidfile_win, sizeof pidfile_win);

    /* 1. First probe a non-Steam PID: must populate presented_steam cache BEFORE returning 0. */
    SetLastError(0);
    HANDLE h0 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, other);
    CHECK(h0 == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "initial other h0=%p err=%lu", (void *)h0, (unsigned long)GetLastError());
    if (h0) CloseHandle(h0);

    /* 2. Delete steam.pid on disk so any subsequent re-read of steam.pid would return 0! */
    CHECK(DeleteFileA(pidfile_win), "DeleteFileA(%s) failed err=%lu", pidfile_win, (unsigned long)GetLastError());

    /* 3. Run 1000 probes of other: must stay fast and not invalidate/re-read steam.pid. */
    double t0 = now_ms();
    int bad = 0;
    for (int i = 0; i < 1000; i++) {
        SetLastError(0);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, other);
        if (h) { CloseHandle(h); bad++; }
        else if (GetLastError() != ERROR_INVALID_PARAMETER) bad++;
    }
    double dt = now_ms() - t0;
    CHECK(bad == 0, "xproc other probes bad=%d", bad);
    CHECK(dt < 3000.0, "1000 xproc probes too slow: %.1f ms", dt);

    /* 4. OpenProcess(spid) MUST STILL SUCCEED even with steam.pid deleted (proves cache hit!). */
    HANDLE hs = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
    CHECK(hs != NULL, "xproc cached OpenProcess(spid=%lu) failed after deleting steam.pid err=%lu", (unsigned long)spid, (unsigned long)GetLastError());
    if (hs) {
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(hs, &ec) && ec == STILL_ACTIVE, "spid ec=%lu", (unsigned long)ec);
        CloseHandle(hs);
    }

    if (!fails) printf("TEST_BDO_STEAM_PERF_1440 OK\n");
    return fails != 0;
}

static int run_probe_exit(DWORD spid, const char *ready_unix, const char *killed_unix)
{
    char ready_win[MAX_PATH * 2], killed_win[MAX_PATH * 2];
    unix_to_z_win(ready_unix, ready_win, sizeof ready_win);
    unix_to_z_win(killed_unix, killed_win, sizeof killed_win);

    HANDLE hs = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
    CHECK(hs != NULL, "initial OpenProcess(spid=%lu) failed err=%lu", (unsigned long)spid, (unsigned long)GetLastError());
    if (hs) {
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(hs, &ec) && ec == STILL_ACTIVE, "initial spid ec=%lu", (unsigned long)ec);
        CloseHandle(hs);
    }

    /* Tell harness to kill SPID and create killed_win. */
    HANDLE f = CreateFileA(ready_win, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create ready %s err=%lu", ready_win, (unsigned long)GetLastError());
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    int saw_killed = 0;
    for (int i = 0; i < 500; i++) {
        if (GetFileAttributesA(killed_win) != INVALID_FILE_ATTRIBUTES) { saw_killed = 1; break; }
        Sleep(10);
    }
    CHECK(saw_killed, "timed out waiting for killed marker");

    /* Immediately after SPID exits (well within 1 s TTL), OpenProcess(spid) MUST fail! */
    SetLastError(0);
    HANDLE hd = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
    CHECK(hd == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "dead spid still opened! hd=%p err=%lu", (void *)hd, (unsigned long)GetLastError());
    if (hd) CloseHandle(hd);

    if (!fails) printf("TEST_BDO_STEAM_PERF_1440 OK\n");
    return fails != 0;
}

static int run_probe_regupdate(DWORD spid, DWORD other)
{
    /* ActiveProcess\pid starts at 0 while steam.pid names live SPID.
     * Prime negative cache (presented_steam == 0, TTL 1 s). */
    SetLastError(0);
    HANDLE h0 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, other);
    CHECK(h0 == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "neg other h0=%p", (void *)h0);
    if (h0) CloseHandle(h0);

    SetLastError(0);
    HANDLE h1 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
    CHECK(h1 == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "neg spid h1=%p", (void *)h1);
    if (h1) CloseHandle(h1);

    /* Now update ActiveProcess\pid mid-run: tt_reg_generation() must invalidate negative cache immediately! */
    HKEY k = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(!r && k, "RegCreateKeyExW ActiveProcess r=%ld", r);
    if (!r && k) {
        r = RegSetValueExW(k, L"pid", 0, REG_DWORD, (const BYTE *)&spid, sizeof spid);
        CHECK(!r, "RegSetValueExW pid r=%ld", r);
        RegCloseKey(k);
    }

    HANDLE hs = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, spid);
    CHECK(hs != NULL, "OpenProcess(spid=%lu) failed right after ActiveProcess\\pid update err=%lu", (unsigned long)spid, (unsigned long)GetLastError());
    if (hs) {
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(hs, &ec) && ec == STILL_ACTIVE, "updated spid ec=%lu", (unsigned long)ec);
        CloseHandle(hs);
    }

    SetLastError(0);
    HANDLE h2 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, other);
    CHECK(h2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "post-update other h2=%p", (void *)h2);
    if (h2) CloseHandle(h2);

    if (!fails) printf("TEST_BDO_STEAM_PERF_1440 OK\n");
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "child-sleep")) {
        Sleep(120);
        return 0;
    }
    if (argc >= 4 && !strcmp(argv[1], "probe-builtin")) {
        return run_probe_builtin(windows_id(strtoul(argv[2], NULL, 10)),
                                 windows_id(strtoul(argv[3], NULL, 10)));
    }
    if (argc >= 5 && !strcmp(argv[1], "probe-xproc")) {
        return run_probe_xproc(windows_id(strtoul(argv[2], NULL, 10)),
                               windows_id(strtoul(argv[3], NULL, 10)),
                               argv[4]);
    }
    if (argc >= 5 && !strcmp(argv[1], "probe-exit")) {
        return run_probe_exit(windows_id(strtoul(argv[2], NULL, 10)), argv[3], argv[4]);
    }
    if (argc >= 4 && !strcmp(argv[1], "probe-regupdate")) {
        return run_probe_regupdate(windows_id(strtoul(argv[2], NULL, 10)),
                                   windows_id(strtoul(argv[3], NULL, 10)));
    }
    return run_standalone();
}
