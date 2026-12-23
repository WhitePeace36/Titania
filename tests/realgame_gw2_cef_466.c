/*
 * Regression test for Topic 466 (GW2 CEF DuplicateHandle/hbroker/spawn dead-peer
 * & exit-sync parity, systemic siblings, and CryptoAPI CryptAcquireContext parity).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_PROCESS_IS_TERMINATING
#define STATUS_PROCESS_IS_TERMINATING ((NTSTATUS)0xC000010Au)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022u)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008u)
#endif
#ifndef STATUS_TOO_MANY_OPENED_FILES
#define STATUS_TOO_MANY_OPENED_FILES ((NTSTATUS)0xC000011Fu)
#endif
#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001Au)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBu)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000Du)
#endif
#ifndef CRYPT_DEFAULT_CONTAINER_OPTIONAL
#define CRYPT_DEFAULT_CONTAINER_OPTIONAL 0x00000080u
#endif
#ifndef BCRYPT_HASH_REUSABLE_FLAG
#define BCRYPT_HASH_REUSABLE_FLAG 0x00000020u
#endif

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);
typedef ULONG (WINAPI *pRtlNtStatusToDosError_t)(NTSTATUS);
typedef NTSTATUS (WINAPI *pNtGetNextThread_t)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationProcess_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef DWORD (WINAPI *pPssCaptureSnapshot_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssFreeSnapshot_t)(HANDLE, HANDLE);

typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_466;

typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} VTABLE_A_466;

static BOOL WINAPI dss_no_image(LPCSTR a, BYTE *b) { (void)a; (void)b; return TRUE; }
static void WINAPI dss_no_window(HWND *w) { *w = NULL; }
static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static BOOL spawn_self(const WCHAR *arg, HANDLE hStdOut, HANDLE hStdIn, PROCESS_INFORMATION *pi)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) return FALSE;
    WCHAR cmd[MAX_PATH + 128];
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" %ls", exe, arg);
    cmd[(sizeof(cmd) / sizeof(cmd[0])) - 1] = 0;
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    BOOL inherit = FALSE;
    if (hStdOut || hStdIn) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hStdOut ? hStdOut : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput = hStdIn ? hStdIn : GetStdHandle(STD_INPUT_HANDLE);
        inherit = TRUE;
    }
    memset(pi, 0, sizeof *pi);
    return CreateProcessW(NULL, cmd, NULL, NULL, inherit, 0, NULL, NULL, &si, pi);
}

static int run_child_mode(const char *mode)
{
    if (!strcmp(mode, "exit_now")) {
        ExitProcess(42);
    }
    if (!strcmp(mode, "race_exit")) {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD w = 0;
        WriteFile(hOut, "R", 1, &w, NULL);
        ExitProcess(77);
    }
    if (!strcmp(mode, "live_wait")) {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
        DWORD w = 0;
        WriteFile(hOut, "L", 1, &w, NULL);
        /* Wait until parent closes stdin pipe */
        char buf[16];
        DWORD r = 0;
        while (ReadFile(hIn, buf, sizeof buf, &r, NULL) && r > 0) {}
        ExitProcess(0);
    }
    return 1;
}

static void test_duplicate_handle_dead_peer(pNtDuplicateObject_t pNtDup, pRtlNtStatusToDosError_t pRtlErr,
                                            pNtGetNextThread_t pNtGetNextThr, pNtAllocateVirtualMemory_t pNtAllocVM,
                                            pNtQueryInformationProcess_t pNtQIP)
{
    /* 0. RtlNtStatusToDosError mappings */
    CHECK(pRtlErr(STATUS_PROCESS_IS_TERMINATING) == ERROR_ACCESS_DENIED,
          "RtlNtStatusToDosError(STATUS_PROCESS_IS_TERMINATING)=%lu",
          (unsigned long)pRtlErr(STATUS_PROCESS_IS_TERMINATING));
    CHECK(pRtlErr(STATUS_TOO_MANY_OPENED_FILES) == ERROR_TOO_MANY_OPEN_FILES,
          "RtlNtStatusToDosError(STATUS_TOO_MANY_OPENED_FILES)=%lu",
          (unsigned long)pRtlErr(STATUS_TOO_MANY_OPENED_FILES));

    /* DP-3: GetExitCodeProcess output pointer probing */
    SetLastError(0);
    CHECK(!GetExitCodeProcess(GetCurrentProcess(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetExitCodeProcess(NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetExitCodeProcess(GetCurrentProcess(), (DWORD *)(uintptr_t)0x10) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetExitCodeProcess(bad ptr) err=%lu", (unsigned long)GetLastError());

    /* 1a. Already-exited child (waited) */
    PROCESS_INFORMATION pi;
    CHECK(spawn_self(L"exit_now", NULL, NULL, &pi), "spawn exit_now failed err=%lu", (unsigned long)GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait exit_now failed");
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 42, "exit_now code=%lu", (unsigned long)ec);

        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(hEv != NULL, "CreateEvent failed");
        HANDLE hOut = (HANDLE)(uintptr_t)0x1234;
        SetLastError(0);
        BOOL ok = DuplicateHandle(GetCurrentProcess(), hEv, pi.hProcess, &hOut, 0, FALSE,
                                  DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_ACCESS_DENIED,
              "DuplicateHandle to dead child: ok=%d err=%lu (want ERROR_ACCESS_DENIED=5)",
              (int)ok, (unsigned long)err);
        CHECK(hOut == NULL, "hOut should be zeroed on failure");
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0,
              "WaitForSingleObject(dead, 0) should be WAIT_OBJECT_0");
        /* DUPLICATE_CLOSE_SOURCE must still close source handle even on dead-target failure */
        SetLastError(0);
        CHECK(!CloseHandle(hEv) && GetLastError() == ERROR_INVALID_HANDLE,
              "DUPLICATE_CLOSE_SOURCE did not close source handle (err=%lu)", (unsigned long)GetLastError());

        /* Invalid source handle checked before dead target -> ERROR_INVALID_HANDLE */
        SetLastError(0);
        ok = DuplicateHandle(GetCurrentProcess(), (HANDLE)(uintptr_t)0x3BBCC, pi.hProcess, &hOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_HANDLE,
              "DuplicateHandle(self, invalid, dead): ok=%d err=%lu (want 6)", (int)ok, (unsigned long)err);

        /* Dead source process (pull & close-only) -> ERROR_ACCESS_DENIED */
        SetLastError(0);
        ok = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)0x100, GetCurrentProcess(), &hOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
        err = GetLastError();
        CHECK(!ok && err == ERROR_ACCESS_DENIED,
              "DuplicateHandle(dead, h, self): ok=%d err=%lu (want 5)", (int)ok, (unsigned long)err);

        SetLastError(0);
        ok = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)0x100, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        err = GetLastError();
        CHECK(!ok && err == ERROR_ACCESS_DENIED,
              "DuplicateHandle(dead, h, NULL, CLOSE_SOURCE): ok=%d err=%lu (want 5)", (int)ok, (unsigned long)err);

        /* Pseudo-self (-1) and pseudo-token (-4) into dead target -> ERROR_ACCESS_DENIED */
        SetLastError(0);
        ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), pi.hProcess, &hOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
        err = GetLastError();
        CHECK(!ok && err == ERROR_ACCESS_DENIED,
              "DuplicateHandle(self, -1, dead): ok=%d err=%lu (want 5)", (int)ok, (unsigned long)err);

        SetLastError(0);
        ok = DuplicateHandle(GetCurrentProcess(), (HANDLE)(LONG_PTR)-4, pi.hProcess, &hOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_HANDLE,
              "DuplicateHandle(self, -4, dead): ok=%d err=%lu (want 6)", (int)ok, (unsigned long)err);

        /* NtDuplicateObject to/from dead child -> STATUS_PROCESS_IS_TERMINATING (0xC000010A) */
        HANDLE hEv2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        NTSTATUS st = pNtDup(GetCurrentProcess(), hEv2, pi.hProcess, &hOut, 0, 0,
                             DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        CHECK(st == STATUS_PROCESS_IS_TERMINATING,
              "NtDuplicateObject(self, ev, dead)=0x%08lx (want 0xC000010A)", (unsigned long)st);
        CHECK(!CloseHandle(hEv2) && GetLastError() == ERROR_INVALID_HANDLE,
              "NtDuplicateObject DUPLICATE_CLOSE_SOURCE did not close source");

        st = pNtDup(pi.hProcess, (HANDLE)(uintptr_t)0x100, GetCurrentProcess(), &hOut, 0, 0, DUPLICATE_SAME_ACCESS);
        CHECK(st == STATUS_PROCESS_IS_TERMINATING,
              "NtDuplicateObject(dead, h, self)=0x%08lx (want 0xC000010A)", (unsigned long)st);

        st = pNtDup(GetCurrentProcess(), (HANDLE)(LONG_PTR)-4, pi.hProcess, &hOut, 0, 0, DUPLICATE_SAME_ACCESS);
        CHECK(st == (NTSTATUS)0xC0000008,
              "NtDuplicateObject(self, -4, dead)=0x%08lx (want 0xC0000008)", (unsigned long)st);

        /* Sibling S6: IsWow64Process, CheckRemoteDebuggerPresent, DebugBreakProcess on exited handle */
        BOOL wow = (BOOL)0xDEADBEEF;
        CHECK(IsWow64Process(pi.hProcess, &wow), "IsWow64Process(dead) failed err=%lu", (unsigned long)GetLastError());
        CHECK(wow == (sizeof(void *) == 4 ? TRUE : FALSE), "IsWow64Process(dead)=%d", (int)wow);

        BOOL dbg = TRUE;
        CHECK(CheckRemoteDebuggerPresent(pi.hProcess, &dbg) && !dbg,
              "CheckRemoteDebuggerPresent(dead) failed dbg=%d err=%lu", (int)dbg, (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!DebugBreakProcess(pi.hProcess) && GetLastError() == ERROR_ACCESS_DENIED,
              "DebugBreakProcess(dead) err=%lu (want 5)", (unsigned long)GetLastError());

        /* DP-1: NtGetNextThread on dead child -> STATUS_NO_MORE_ENTRIES */
        if (pNtGetNextThr) {
            HANDLE th = NULL;
            NTSTATUS tst = pNtGetNextThr(pi.hProcess, NULL, THREAD_QUERY_INFORMATION, 0, 0, &th);
            CHECK(tst == STATUS_NO_MORE_ENTRIES && th == NULL,
                  "DP-1: NtGetNextThread(dead)=0x%08lx (want STATUS_NO_MORE_ENTRIES)", (unsigned long)tst);
        }

        /* DP-2: VirtualAllocEx & NtAllocateVirtualMemory on dead child */
        SetLastError(0);
        void *vm_p = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(!vm_p && GetLastError() == ERROR_ACCESS_DENIED,
              "DP-2: VirtualAllocEx(dead) p=%p err=%lu (want 5)", vm_p, (unsigned long)GetLastError());
        if (pNtAllocVM) {
            void *base = NULL;
            SIZE_T rsz = 4096;
            NTSTATUS vst = pNtAllocVM(pi.hProcess, &base, 0, &rsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(vst == STATUS_PROCESS_IS_TERMINATING,
                  "DP-2: NtAllocateVirtualMemory(dead)=0x%08lx (want 0xC000010A)", (unsigned long)vst);
        }

        /* DP-4: QueryFullProcessImageNameW & PssCaptureSnapshot(VA_CLONE) on dead child */
        WCHAR imgbuf[MAX_PATH];
        DWORD imglen = MAX_PATH;
        SetLastError(0);
        CHECK(!QueryFullProcessImageNameW(pi.hProcess, 0, imgbuf, &imglen) && GetLastError() == ERROR_GEN_FAILURE,
              "DP-4: QueryFullProcessImageNameW(dead) err=%lu (want 31)", (unsigned long)GetLastError());
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pPssCaptureSnapshot_t pPssCap = k32 ? (pPssCaptureSnapshot_t)GetProcAddress(k32, "PssCaptureSnapshot") : NULL;
        pPssFreeSnapshot_t pPssFree = k32 ? (pPssFreeSnapshot_t)GetProcAddress(k32, "PssFreeSnapshot") : NULL;
        if (pPssCap) {
            HANDLE snap = NULL;
            DWORD perr = pPssCap(pi.hProcess, 0x00000001u /* PSS_CAPTURE_VA_CLONE */, 0, &snap);
            CHECK(perr == ERROR_ACCESS_DENIED && snap == NULL,
                  "DP-4: PssCaptureSnapshot(dead, VA_CLONE)=%lu (want 5)", (unsigned long)perr);
            if (snap && pPssFree) pPssFree(GetCurrentProcess(), snap);
        }

        /* Keep pi.hProcess open for S5 cross-process exited-process duplication below, then close */
        /* 1d & S5: Live child tests */
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rdOut = NULL, wrOut = NULL, rdIn = NULL, wrIn = NULL;
        CHECK(CreatePipe(&rdOut, &wrOut, &sa, 0), "CreatePipe out failed");
        CHECK(CreatePipe(&rdIn, &wrIn, &sa, 0), "CreatePipe in failed");
        SetHandleInformation(rdOut, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(wrIn, HANDLE_FLAG_INHERIT, 0);

        PROCESS_INFORMATION livePi;
        CHECK(spawn_self(L"live_wait", wrOut, rdIn, &livePi), "spawn live_wait failed");
        CloseHandle(wrOut);
        CloseHandle(rdIn);
        if (livePi.hProcess) {
            char ch = 0; DWORD got = 0;
            CHECK(ReadFile(rdOut, &ch, 1, &got, NULL) && got == 1 && ch == 'L', "live_wait ready read failed");

            /* Live child with invalid handle MUST still return ERROR_INVALID_HANDLE (6) */
            SetLastError(0);
            ok = DuplicateHandle(livePi.hProcess, (HANDLE)(uintptr_t)0x3BBCC, GetCurrentProcess(), &hOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
            err = GetLastError();
            CHECK(!ok && err == ERROR_INVALID_HANDLE,
                  "DuplicateHandle(live, invalid, self): ok=%d err=%lu (want 6)", (int)ok, (unsigned long)err);

            SetLastError(0);
            ok = DuplicateHandle(livePi.hProcess, (HANDLE)(uintptr_t)0x3BBCC, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            err = GetLastError();
            CHECK(!ok && err == ERROR_INVALID_HANDLE,
                  "DuplicateHandle(live, invalid, NULL, CLOSE): ok=%d err=%lu (want 6)", (int)ok, (unsigned long)err);

            /* Missing PROCESS_DUP_HANDLE on live handle -> STATUS_ACCESS_DENIED (0xC0000022), NOT 0xC000010A */
            HANDLE hNoDup = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, livePi.dwProcessId);
            CHECK(hNoDup != NULL, "OpenProcess(QUERY_LIMITED) failed err=%lu", (unsigned long)GetLastError());
            if (hNoDup) {
                HANDLE hEv3 = CreateEventW(NULL, TRUE, FALSE, NULL);
                st = pNtDup(GetCurrentProcess(), hEv3, hNoDup, &hOut, 0, 0, DUPLICATE_SAME_ACCESS);
                CHECK(st == STATUS_ACCESS_DENIED,
                      "NtDuplicateObject(no PROCESS_DUP_HANDLE)=0x%08lx (want 0xC0000022)", (unsigned long)st);
                CloseHandle(hEv3);
                CloseHandle(hNoDup);
            }

            /* S5: Cross-process token duplication (real token handle + pseudo-token -4) */
            HANDLE hTok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hTok) && hTok,
                  "OpenProcessToken failed err=%lu", (unsigned long)GetLastError());
            if (hTok) {
                HANDLE hRemTok = NULL, hBackTok = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), hTok, livePi.hProcess, &hRemTok, 0, FALSE, DUPLICATE_SAME_ACCESS) && hRemTok,
                      "DuplicateHandle(token -> live) failed err=%lu", (unsigned long)GetLastError());
                if (hRemTok) {
                    CHECK(DuplicateHandle(livePi.hProcess, hRemTok, GetCurrentProcess(), &hBackTok, 0, FALSE,
                                          DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && hBackTok,
                          "DuplicateHandle(token <- live) failed err=%lu", (unsigned long)GetLastError());
                    if (hBackTok) {
                        BYTE buf[256]; DWORD ret = 0;
                        CHECK(GetTokenInformation(hBackTok, TokenUser, buf, sizeof buf, &ret) && ret > 0,
                              "GetTokenInformation on round-tripped token failed err=%lu", (unsigned long)GetLastError());
                        CloseHandle(hBackTok);
                    }
                }
                CloseHandle(hTok);
            }

            HANDLE hRemPseudoTok = NULL;
            SetLastError(0);
            CHECK(!DuplicateHandle(GetCurrentProcess(), (HANDLE)(LONG_PTR)-4, livePi.hProcess, &hRemPseudoTok, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
                  GetLastError() == ERROR_INVALID_HANDLE && !hRemPseudoTok,
                  "DuplicateHandle(pseudo-token -4 -> live) err=%lu (want 6)", (unsigned long)GetLastError());

            /* S5: Cross-process export/import of already-exited TT_OBJ_PROCESS handle */
            HANDLE hRemDead = NULL, hBackDead = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, livePi.hProcess, &hRemDead, 0, FALSE, DUPLICATE_SAME_ACCESS) && hRemDead,
                  "DuplicateHandle(exited proc -> live) failed err=%lu", (unsigned long)GetLastError());
            if (hRemDead) {
                CHECK(DuplicateHandle(livePi.hProcess, hRemDead, GetCurrentProcess(), &hBackDead, 0, FALSE,
                                      DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && hBackDead,
                      "DuplicateHandle(exited proc <- live) failed err=%lu", (unsigned long)GetLastError());
                if (hBackDead) {
                    CHECK(WaitForSingleObject(hBackDead, 0) == WAIT_OBJECT_0,
                          "round-tripped exited proc not signaled");
                    DWORD ec2 = 0;
                    CHECK(GetExitCodeProcess(hBackDead, &ec2) && ec2 == 42,
                          "round-tripped exited proc exit code=%lu (want 42)", (unsigned long)ec2);
                    BOOL wow2 = (BOOL)0xDEADBEEF;
                    CHECK(IsWow64Process(hBackDead, &wow2) && wow2 == (sizeof(void *) == 4 ? TRUE : FALSE),
                          "round-tripped exited proc IsWow64Process=%d", (int)wow2);
                    CloseHandle(hBackDead);
                }
            }

            /* DP-1: NtGetNextThread on LIVE remote process MUST enumerate >= 1 thread */
            if (pNtGetNextThr) {
                HANDLE cur = NULL, nxt = NULL;
                int count = 0;
                while (pNtGetNextThr(livePi.hProcess, cur, THREAD_QUERY_INFORMATION, 0, 0, &nxt) == 0 && nxt) {
                    if (cur) CloseHandle(cur);
                    cur = nxt;
                    nxt = NULL;
                    CHECK(GetThreadId(cur) != 0, "DP-1: enumerated remote thread has tid=0");
                    count++;
                    if (count > 32) break;
                }
                if (cur) CloseHandle(cur);
                CHECK(count >= 1, "DP-1: NtGetNextThread(live child) enumerated %d threads (want >= 1)", count);
            }

            /* H1: OpenProcess non-child live handle duplicated across processes stays live (not exited) */
            HANDLE hOpenLive = OpenProcess(PROCESS_ALL_ACCESS, FALSE, livePi.dwProcessId);
            CHECK(hOpenLive != NULL, "OpenProcess(live) failed err=%lu", (unsigned long)GetLastError());
            if (hOpenLive) {
                HANDLE hRemLive = NULL, hBackLive = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), hOpenLive, livePi.hProcess, &hRemLive, 0, FALSE, DUPLICATE_SAME_ACCESS) && hRemLive,
                      "H1: DuplicateHandle(live proc -> live) failed err=%lu", (unsigned long)GetLastError());
                if (hRemLive) {
                    CHECK(DuplicateHandle(livePi.hProcess, hRemLive, GetCurrentProcess(), &hBackLive, 0, FALSE,
                                          DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && hBackLive,
                          "H1: DuplicateHandle(live proc <- live) failed err=%lu", (unsigned long)GetLastError());
                    if (hBackLive) {
                        DWORD ecLive = 0;
                        CHECK(WaitForSingleObject(hBackLive, 0) == WAIT_TIMEOUT, "H1: live proc falsely signaled");
                        CHECK(GetExitCodeProcess(hBackLive, &ecLive) && ecLive == STILL_ACTIVE,
                              "H1: live proc exit code=%lu (want STILL_ACTIVE)", (unsigned long)ecLive);
                        CloseHandle(hBackLive);
                    }
                }
                CloseHandle(hOpenLive);
            }

            /* Shut down live child cleanly */
            CloseHandle(wrIn);
            wrIn = NULL;
            CHECK(WaitForSingleObject(livePi.hProcess, 5000) == WAIT_OBJECT_0, "live_wait exit wait failed");
            CloseHandle(livePi.hThread);
            CloseHandle(livePi.hProcess);
        }
        CloseHandle(rdOut);
        if (wrIn) CloseHandle(wrIn);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 1b. Tight un-waited exit race (Chromium platform_handle_in_transit.cc pattern), 12 iterations */
    for (int iter = 0; iter < 12; iter++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa, 0), "race pipe failed");
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

        PROCESS_INFORMATION rpi;
        CHECK(spawn_self(L"race_exit", wr, NULL, &rpi), "spawn race_exit iter=%d failed", iter);
        CloseHandle(wr);
        if (!rpi.hProcess) { CloseHandle(rd); continue; }

        char c = 0; DWORD got = 0;
        ReadFile(rd, &c, 1, &got, NULL);
        CloseHandle(rd);

        /* Immediately race DuplicateHandle against the exiting child WITHOUT WaitForSingleObject first! */
        BOOL saw_fail = FALSE;
        DWORD deadline = GetTickCount() + 5000;
        while (GetTickCount() < deadline) {
            HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE hOut = NULL;
            SetLastError(0);
            BOOL ok = DuplicateHandle(GetCurrentProcess(), hEv, rpi.hProcess, &hOut, 0, FALSE,
                                      DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            if (!ok) {
                DWORD err = GetLastError();
                DWORD w = WaitForSingleObject(rpi.hProcess, 0);
                DWORD ec = 0;
                BOOL got_ec = GetExitCodeProcess(rpi.hProcess, &ec);
                CHECK(err == ERROR_ACCESS_DENIED,
                      "race iter=%d: DuplicateHandle err=%lu (want ERROR_ACCESS_DENIED=5)", iter, (unsigned long)err);
                CHECK(w == WAIT_OBJECT_0,
                      "race iter=%d: immediate WaitForSingleObject(child, 0)=%lu (want WAIT_OBJECT_0=0)",
                      iter, (unsigned long)w);
                CHECK(got_ec && ec == 77,
                      "race iter=%d: GetExitCodeProcess=%d ec=%lu (want 77)", iter, (int)got_ec, (unsigned long)ec);
                if (pNtQIP) {
                    PBI_466 pbi;
                    memset(&pbi, 0, sizeof pbi);
                    NTSTATUS qst = pNtQIP(rpi.hProcess, 0 /* ProcessBasicInformation */, &pbi, sizeof pbi, NULL);
                    CHECK(qst == 0 && pbi.ExitStatus == 77,
                          "DP-3 race iter=%d: NtQIP ExitStatus=%ld (want 77)", iter, (long)pbi.ExitStatus);
                }
                CHECK(!CloseHandle(hEv) && GetLastError() == ERROR_INVALID_HANDLE,
                      "race iter=%d: DUPLICATE_CLOSE_SOURCE did not close source", iter);
                saw_fail = TRUE;
                break;
            }
            /* Succeeded while child was still alive; source handle was closed by DUPLICATE_CLOSE_SOURCE */
        }
        CHECK(saw_fail, "race iter=%d: child never exited within 5s", iter);
        CloseHandle(rpi.hThread);
        CloseHandle(rpi.hProcess);
    }
}

static void test_crypt_acquire_context(void)
{
    /* 1. CRYPT_DEFAULT_CONTAINER_OPTIONAL (0x80) on fresh prefix (no default container yet) */
    CryptAcquireContextW(NULL, NULL, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);

    HCRYPTPROV p = 0;
    SetLastError(0);
    CHECK(!CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, 0) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
          "default container without optional should fail NTE_BAD_KEYSET (got 0x%08lx)", (unsigned long)GetLastError());

    /* the flag is for smart card providers (Windows 10.0.26100: this test's old lines 492 and 506, both) */
    p = 0;
    SetLastError(0);
    CHECK(!CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_DEFAULT_CONTAINER_OPTIONAL) && !p && GetLastError() == (DWORD)NTE_BAD_FLAGS,
          "CryptAcquireContextW(CRYPT_DEFAULT_CONTAINER_OPTIONAL) err=0x%08lx", (unsigned long)GetLastError());
    CHECK(CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) && p != 0,
          "CryptAcquireContextW(CRYPT_VERIFYCONTEXT) failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) {
        BYTE rnd[16] = { 0 }, zero[16] = { 0 };
        CHECK(CryptGenRandom(p, sizeof rnd, rnd) && memcmp(rnd, zero, sizeof rnd) != 0,
              "CryptGenRandom failed");
        HCRYPTHASH h = 0;
        /* SHA-1: the PROV_RSA_FULL providers have no SHA-256 (Wine rsaenh.c test_hmac_info; Titania since eb94eac9) */
        CHECK(CryptCreateHash(p, CALG_SHA1, 0, 0, &h) && h, "CryptCreateHash failed");
        if (h) CryptDestroyHash(h);
        CHECK(CryptReleaseContext(p, 0), "CryptReleaseContext failed");
    }

    p = 0;
    SetLastError(0);
    CHECK(!CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_AES, CRYPT_DEFAULT_CONTAINER_OPTIONAL | CRYPT_SILENT) && !p && GetLastError() == (DWORD)NTE_BAD_FLAGS,
          "CryptAcquireContextA(CRYPT_DEFAULT_CONTAINER_OPTIONAL) err=0x%08lx", (unsigned long)GetLastError());
    if (p) CryptReleaseContext(p, 0);

    /* 2. PROV_RSA_SIG (2), PROV_DSS (3), PROV_DSS_DH (13), PROV_DH_SCHANNEL (18) */
    static const struct { DWORD type; const WCHAR *name; DWORD expect_keyspec; } cases[] = {
        { 2  /* PROV_RSA_SIG */,     L"Microsoft RSA Signature Cryptographic Provider", AT_SIGNATURE },
        { 3  /* PROV_DSS */,         L"Microsoft Base DSS Cryptographic Provider", AT_SIGNATURE },
        { 13 /* PROV_DSS_DH */,      L"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", AT_KEYEXCHANGE | AT_SIGNATURE },
        { 18 /* PROV_DH_SCHANNEL */, L"Microsoft DH SChannel Cryptographic Provider", AT_KEYEXCHANGE | AT_SIGNATURE },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Default provider name (NULL); Win11 26100 has no default for PROV_RSA_SIG */
        p = 0;
        if (cases[i].type == 2) {
            CHECK(!CryptAcquireContextW(&p, NULL, NULL, 2, CRYPT_VERIFYCONTEXT) && GetLastError() == (DWORD)NTE_PROV_TYPE_NOT_DEF && !p,
                  "CryptAcquireContextW(PROV_RSA_SIG, NULL) err=0x%08lx", (unsigned long)GetLastError());
        } else
        CHECK(CryptAcquireContextW(&p, NULL, NULL, cases[i].type, CRYPT_VERIFYCONTEXT) && p != 0,
              "CryptAcquireContextW(type=%lu, NULL, VERIFYCONTEXT) failed err=0x%08lx",
              (unsigned long)cases[i].type, (unsigned long)GetLastError());
        if (p) {
            DWORD pt = 0, ptl = sizeof pt;
            CHECK(CryptGetProvParam(p, PP_PROVTYPE, (BYTE *)&pt, &ptl, 0) && pt == cases[i].type,
                  "PP_PROVTYPE=%lu (want %lu)", (unsigned long)pt, (unsigned long)cases[i].type);
            DWORD ks = 0, ksl = sizeof ks;
            CHECK(CryptGetProvParam(p, PP_KEYSPEC, (BYTE *)&ks, &ksl, 0) && ks == cases[i].expect_keyspec,
                  "PP_KEYSPEC=0x%lx (want 0x%lx)", (unsigned long)ks, (unsigned long)cases[i].expect_keyspec);
            BYTE rnd[8] = { 0 };
            CHECK(CryptGenRandom(p, sizeof rnd, rnd), "CryptGenRandom failed for type=%lu", (unsigned long)cases[i].type);
            CryptReleaseContext(p, 0);
        }

        /* Explicit provider name + CRYPT_DEFAULT_CONTAINER_OPTIONAL */
        p = 0;
        /* NTE_KEYSET_NOT_DEF for type 2, NTE_BAD_FLAGS for the others (Windows 10.0.26100: this test's old line 541, both) */
        CHECK(!CryptAcquireContextW(&p, NULL, cases[i].name, cases[i].type, CRYPT_DEFAULT_CONTAINER_OPTIONAL) && !p &&
              GetLastError() == (cases[i].type == 2 ? 0x80090019 : 0x80090009),
              "CryptAcquireContextW(type=%lu, explicit, DEFAULT_CONTAINER_OPTIONAL) err=0x%08lx",
              (unsigned long)cases[i].type, (unsigned long)GetLastError());
        if (p) CryptReleaseContext(p, 0);
    }

    /* 3. CRYPT_DELETEKEYSET with phProv == NULL */
    const WCHAR *del_name = L"gw2-466-del-null";
    CryptAcquireContextW(NULL, del_name, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    p = 0;
    CHECK(CryptAcquireContextW(&p, del_name, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET) && p != 0,
          "create del_name failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) CryptReleaseContext(p, 0);
    CHECK(CryptAcquireContextW(NULL, del_name, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET),
          "CRYPT_DELETEKEYSET with phProv==NULL failed err=0x%08lx", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CryptAcquireContextW(NULL, del_name, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
          "second CRYPT_DELETEKEYSET(NULL) should fail NTE_BAD_KEYSET (got 0x%08lx)", (unsigned long)GetLastError());

    /* 4. Long container name (> 127 chars: 200 chars) */
    WCHAR long_w[201];
    char long_a[201];
    for (int i = 0; i < 200; i++) {
        char c = (char)('a' + (i % 26));
        long_a[i] = c;
        long_w[i] = (WCHAR)c;
    }
    long_a[200] = 0;
    long_w[200] = 0;
    CryptAcquireContextW(NULL, long_w, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    p = 0;
    CHECK(CryptAcquireContextW(&p, long_w, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) && p != 0,
          "200-char container NEWKEYSET failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) {
        HCRYPTKEY k = 0;
        CHECK(CryptGenKey(p, AT_SIGNATURE, (1024u << 16), &k) && k != 0,
              "200-char container CryptGenKey failed err=0x%08lx", (unsigned long)GetLastError());
        if (k) CryptDestroyKey(k);
        char cname[256] = { 0 };
        DWORD cnl = sizeof cname;
        CHECK(CryptGetProvParam(p, PP_CONTAINER, (BYTE *)cname, &cnl, 0) && !strcmp(cname, long_a),
              "200-char PP_CONTAINER mismatch len=%lu", (unsigned long)cnl);

        /* Verify PP_ENUMCONTAINERS returns the exact 200-char name */
        BOOL found = FALSE;
        for (DWORD f = CRYPT_FIRST; ; f = 0) {
            char eb[256] = { 0 };
            DWORD el = sizeof eb;
            if (!CryptGetProvParam(p, PP_ENUMCONTAINERS, (BYTE *)eb, &el, f)) break;
            if (!strcmp(eb, long_a)) found = TRUE;
        }
        CHECK(found, "200-char container not listed by PP_ENUMCONTAINERS");
        CryptReleaseContext(p, 0);
    }

    /* Reopen 200-char container via A variant and verify key persisted */
    p = 0;
    CHECK(CryptAcquireContextA(&p, long_a, NULL, PROV_RSA_AES, 0) && p != 0,
          "200-char container reopen(A) failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) {
        HCRYPTKEY uk = 0;
        CHECK(CryptGetUserKey(p, AT_SIGNATURE, &uk) && uk != 0,
              "200-char container persisted key missing err=0x%08lx", (unsigned long)GetLastError());
        if (uk) CryptDestroyKey(uk);
        CryptReleaseContext(p, 0);
    }

    /* Distinct 200-char container (only last char differs) must not collide */
    WCHAR long_w2[201];
    memcpy(long_w2, long_w, sizeof long_w2);
    long_w2[199] = L'Z';
    CryptAcquireContextW(NULL, long_w2, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    SetLastError(0);
    CHECK(!CryptAcquireContextW(&p, long_w2, NULL, PROV_RSA_AES, 0) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
          "distinct 200-char container collided!");

    CHECK(CryptAcquireContextW(NULL, long_w, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET),
          "200-char container delete failed err=0x%08lx", (unsigned long)GetLastError());

    /* M2 + CR-6: duplicate CRYPT_NEWKEYSET -> NTE_EXISTS; CRYPT_VERIFYCONTEXT + non-empty cont -> NTE_BAD_FLAGS */
    HCRYPTPROV pdup = 0;
    CHECK(CryptAcquireContextW(&p, long_w, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) && p != 0,
          "M2: create 200-char container failed");
    SetLastError(0);
    CHECK(!CryptAcquireContextW(&pdup, long_w, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) && GetLastError() == (DWORD)NTE_EXISTS,
          "M2: duplicate 200-char NEWKEYSET err=0x%08lx (want NTE_EXISTS)", (unsigned long)GetLastError());
    if (p) CryptReleaseContext(p, 0);
    CryptAcquireContextW(NULL, long_w, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    SetLastError(0);
    CHECK(!CryptAcquireContextW(&p, L"nonempty-vc", NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
          "CR-6: VERIFYCONTEXT + non-empty container err=0x%08lx (want NTE_BAD_FLAGS)", (unsigned long)GetLastError());

    /* CR-1, CR-3, CR-4, CR-5, CR-6: CryptoAPI provider/hash/random/enum parity */
    p = 0;
    CHECK(CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && p != 0, "acquire AES verify");
    if (p) {
        /* CR-3: PP_IMPTYPE -> CRYPT_IMPL_SOFTWARE (2) */
        DWORD imp = 0, impl = sizeof imp;
        CHECK(CryptGetProvParam(p, PP_IMPTYPE, (BYTE *)&imp, &impl, 0) && imp == CRYPT_IMPL_SOFTWARE,
              "CR-3: PP_IMPTYPE=%lu (want CRYPT_IMPL_SOFTWARE=2)", (unsigned long)imp);

        /* CR-4: CryptGenRandom handle & buffer validation */
        BYTE rb[16];
        SetLastError(0);
        CHECK(!CryptGenRandom(0, sizeof rb, rb) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CR-4: CryptGenRandom(0) err=%lu (want ERROR_INVALID_PARAMETER)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptGenRandom(p, sizeof rb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CR-4: CryptGenRandom(NULL buf) err=%lu (want ERROR_INVALID_PARAMETER)", (unsigned long)GetLastError());

        /* CR-1: CryptCreateHash flags/handle/key/out checks */
        HCRYPTHASH hh = 0;
        SetLastError(0);
        CHECK(!CryptCreateHash(0, CALG_SHA_256, 0, 0, &hh) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CR-1: CryptCreateHash(bad prov) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptCreateHash(p, CALG_SHA_256, 0, 1, &hh) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "CR-1: CryptCreateHash(bad flags) err=0x%08lx", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptCreateHash(p, CALG_SHA_256, (HCRYPTKEY)(uintptr_t)0x1234, 0, &hh) && GetLastError() == (DWORD)NTE_BAD_KEY,
              "CR-1: CryptCreateHash(key on SHA256) err=0x%08lx", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptCreateHash(p, CALG_SHA_256, 0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CR-1: CryptCreateHash(NULL out) err=%lu", (unsigned long)GetLastError());

        /* CR-6: CryptGenKey unknown lower flags, CryptGetHashParam NULL len, CryptSetHashParam flags */
        HCRYPTKEY gk = 0;
        SetLastError(0);
        CHECK(!CryptGenKey(p, AT_SIGNATURE, (1024u << 16) | 0x0200u, &gk) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "CR-6: CryptGenKey(bad lower flag) err=0x%08lx", (unsigned long)GetLastError());

        CHECK(CryptCreateHash(p, CALG_SHA_256, 0, 0, &hh) && hh != 0, "create SHA256 hash");
        if (hh) {
            SetLastError(0);
            CHECK(!CryptGetHashParam(hh, HP_HASHSIZE, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CR-6: CryptGetHashParam(NULL len) err=%lu", (unsigned long)GetLastError());
            BYTE z32[32] = { 0 };
            SetLastError(0);
            CHECK(!CryptSetHashParam(hh, HP_HASHVAL, z32, 1) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
                  "CR-6: CryptSetHashParam(flags=1) err=0x%08lx", (unsigned long)GetLastError());
            CryptDestroyHash(hh);
        }
        CryptReleaseContext(p, 0);
    }

    /* CR-5: CryptEnumProvidersW lists all 11 CSPs and validates reserved/flags */
    {
        DWORD pt = 0, nl = 0, dummy = 1;
        SetLastError(0);
        CHECK(!CryptEnumProvidersW(0, &dummy, 0, &pt, NULL, &nl) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CR-5: CryptEnumProvidersW(reserved!=NULL) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!CryptEnumProvidersW(0, NULL, 1, &pt, NULL, &nl) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "CR-5: CryptEnumProvidersW(flags!=0) err=0x%08lx", (unsigned long)GetLastError());
        int nprov = 0, saw_dss = 0, saw_rsasig = 0;
        for (DWORD idx = 0; ; idx++) {
            WCHAR pnm[256] = { 0 };
            DWORD l = sizeof pnm;
            if (!CryptEnumProvidersW(idx, NULL, 0, &pt, pnm, &l)) break;
            nprov++;
            if (pt == 3) saw_dss = 1;
            if (pt == 2) saw_rsasig = 1;
        }
        CHECK(nprov >= 11 && saw_dss && saw_rsasig && GetLastError() == ERROR_NO_MORE_ITEMS,
              "CR-5: CryptEnumProvidersW count=%d dss=%d rsasig=%d err=%lu",
              nprov, saw_dss, saw_rsasig, (unsigned long)GetLastError());
    }

    /* CR-2: dssenh.dll CPAcquireContext / PP_CONTAINER parity. Recorded (win26100 RUN17 D): no CPAcquireContextW, 0x80 is refused
     * with NTE_BAD_FLAGS, a refused call leaves the output alone */
    HMODULE hdss = LoadLibraryA("dssenh.dll");
    CHECK(hdss != NULL, "LoadLibraryA(dssenh.dll) failed");
    if (hdss) {
        typedef BOOL (WINAPI *cp_acq_a_t)(HCRYPTPROV *, const char *, DWORD, const VTABLE_A_466 *);
        typedef BOOL (WINAPI *cp_rel_t)(HCRYPTPROV, DWORD);
        typedef BOOL (WINAPI *cp_get_t)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
        cp_acq_a_t pAcqA = (cp_acq_a_t)GetProcAddress(hdss, "CPAcquireContext");
        cp_rel_t pRel = (cp_rel_t)GetProcAddress(hdss, "CPReleaseContext");
        cp_get_t pGet = (cp_get_t)GetProcAddress(hdss, "CPGetProvParam");
        CHECK(pAcqA && pRel && pGet && !GetProcAddress(hdss, "CPAcquireContextW"), "CR-2: dssenh exports (CPAcquireContextW=%p)", (void *)GetProcAddress(hdss, "CPAcquireContextW"));
        if (pAcqA && pRel && pGet) {
            VTABLE_A_466 vta; memset(&vta, 0, sizeof vta); vta.Version = 3; vta.dwProvType = 13;
            /* as advapi32 calls it: Windows needs the functions as soon as a container or VERIFYCONTEXT is asked for */
            VTABLE_A_466 full = vta; full.FuncVerifyImage = (void *)dss_no_image; full.FuncReturnhWnd = (void *)dss_no_window;
            full.pszProvName = "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider";
            HCRYPTPROV dp = 0;
            /* Unknown flags & conflicting flags -> NTE_BAD_FLAGS */
            SetLastError(0);
            CHECK(!pAcqA(&dp, NULL, 0x1000u, &vta) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
                  "CR-2: dssenh unknown flag err=0x%08lx", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pAcqA(&dp, NULL, CRYPT_NEWKEYSET | CRYPT_DELETEKEYSET, &vta) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
                  "CR-2: dssenh NEW|DELETE err=0x%08lx", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pAcqA(&dp, "nonempty", CRYPT_VERIFYCONTEXT, &vta) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
                  "CR-2: dssenh VERIFY+cont err=0x%08lx", (unsigned long)GetLastError());
            /* Clean default container without optional -> NTE_BAD_KEYSET; with optional -> NTE_BAD_FLAGS; without a container PP_CONTAINER gives NTE_BAD_KEYSET */
            pAcqA(&dp, NULL, CRYPT_DELETEKEYSET, &vta);
            SetLastError(0);
            CHECK(!pAcqA(NULL, NULL, CRYPT_DELETEKEYSET, &vta) && GetLastError() == ERROR_INVALID_PARAMETER,   /* recorded */
                  "CR-2: dssenh DELETEKEYSET without output err=0x%08lx", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pAcqA(&dp, NULL, 0, &vta) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
                  "CR-2: dssenh missing default err=0x%08lx", (unsigned long)GetLastError());
            dp = 0x55; SetLastError(0);
            CHECK(!pAcqA(&dp, NULL, CRYPT_DEFAULT_CONTAINER_OPTIONAL, &vta) && GetLastError() == (DWORD)NTE_BAD_FLAGS && dp == 0x55,
                  "CR-2: dssenh DEFAULT_CONTAINER_OPTIONAL err=0x%08lx dp=%#lx", (unsigned long)GetLastError(), (unsigned long)dp);
            dp = 0;
            CHECK(pAcqA(&dp, NULL, CRYPT_VERIFYCONTEXT, &full) && dp != 0, "CR-2: dssenh VERIFYCONTEXT err=0x%08lx", (unsigned long)GetLastError());
            if (dp) {
                char cb[64]; DWORD cl = sizeof cb;
                SetLastError(0);
                CHECK(!pGet(dp, PP_CONTAINER, (BYTE *)cb, &cl, 0) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
                      "CR-2: dssenh PP_CONTAINER without a container err=0x%08lx", (unsigned long)GetLastError());
                pRel(dp, 0);
            }
            /* a named container, made, asked for its name and deleted */
            dp = 0;
            CHECK(pAcqA(&dp, "dss-wide-466", CRYPT_NEWKEYSET, &full) && dp != 0,
                  "CR-2: dssenh NEWKEYSET err=0x%08lx", (unsigned long)GetLastError());
            if (dp) {
                char cb[64] = { 0 }; DWORD cl = sizeof cb;
                CHECK(pGet(dp, PP_CONTAINER, (BYTE *)cb, &cl, 0) && !strcmp(cb, "dss-wide-466"),
                      "CR-2: dssenh PP_CONTAINER=%s", cb);
                pRel(dp, 0);
            }
            CHECK(pAcqA(&dp, "dss-wide-466", CRYPT_DELETEKEYSET, &full), "CR-2: dssenh DELETEKEYSET");
            SetLastError(0);
            CHECK(!pAcqA(&dp, "dss-wide-466", 0, &full) && GetLastError() == (DWORD)NTE_BAD_KEYSET, "CR-2: dssenh deleted container err=0x%08lx", (unsigned long)GetLastError());
        }
        FreeLibrary(hdss);
    }

    /* CR-7: BCrypt* zero *out on error & reject REUSABLE on non-hash; NCrypt* empty provider & 512-char cap */
    HMODULE hbc = LoadLibraryA("bcrypt.dll");
    if (hbc) {
        typedef NTSTATUS (WINAPI *bopen_t)(void **, const WCHAR *, const WCHAR *, ULONG);
        typedef NTSTATUS (WINAPI *bchash_t)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        bopen_t pBOpen = (bopen_t)GetProcAddress(hbc, "BCryptOpenAlgorithmProvider");
        bchash_t pBHash = (bchash_t)GetProcAddress(hbc, "BCryptCreateHash");
        if (pBOpen && pBHash) {
            void *alg = (void *)(uintptr_t)0xDEADBEEF;
            NTSTATUS st = pBOpen(&alg, L"NO_SUCH_ALG_466", NULL, 0);
            CHECK(st != 0 && alg == NULL, "CR-7: BCryptOpenAlgorithmProvider error did not zero *out (%p)", alg);
            alg = (void *)(uintptr_t)0xDEADBEEF;
            st = pBOpen(&alg, L"AES", NULL, BCRYPT_HASH_REUSABLE_FLAG);
            CHECK(st == STATUS_INVALID_PARAMETER && alg == NULL,   /* Win11 26100 */
                  "CR-7: BCryptOpenAlgorithmProvider(AES, REUSABLE)=0x%08lx out=%p", (unsigned long)st, alg);
            void *hh = (void *)(uintptr_t)0xDEADBEEF;
            st = pBHash((void *)(uintptr_t)0x123456, &hh, NULL, 0, NULL, 0, 0);
            CHECK(st == STATUS_INVALID_HANDLE && hh == NULL,
                  "CR-7: BCryptCreateHash(bad alg)=0x%08lx out=%p", (unsigned long)st, hh);
        }
        FreeLibrary(hbc);
    }
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    if (hnc) {
        typedef LONG (WINAPI *nopen_t)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *ncreate_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef LONG (WINAPI *nfree_t)(ULONG_PTR);
        nopen_t pNOpen = (nopen_t)GetProcAddress(hnc, "NCryptOpenStorageProvider");
        ncreate_t pNCreate = (ncreate_t)GetProcAddress(hnc, "NCryptCreatePersistedKey");
        nfree_t pNFree = (nfree_t)GetProcAddress(hnc, "NCryptFreeObject");
        if (pNOpen && pNCreate && pNFree) {
            ULONG_PTR ncp = 0;
            CHECK(pNOpen(&ncp, L"", 0) == 0 && ncp != 0, "CR-7: NCryptOpenStorageProvider(L\"\") failed");
            if (ncp) {
                WCHAR too_long[514];
                for (int i = 0; i < 513; i++) too_long[i] = L'k';
                too_long[513] = 0;
                ULONG_PTR nk = (ULONG_PTR)0xDEADBEEF;
                LONG nst = pNCreate(ncp, &nk, L"RSA", too_long, 0, 0);
                CHECK(nst == (LONG)NTE_INVALID_PARAMETER && nk == 0,
                      "CR-7: NCryptCreatePersistedKey(513 chars)=0x%08lx nk=%p", (unsigned long)nst, (void *)nk);
                pNFree(ncp);
            }
        }
        FreeLibrary(hnc);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) return run_child_mode(argv[1]);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtDuplicateObject_t pNtDup = (pNtDuplicateObject_t)GetProcAddress(ntdll, "NtDuplicateObject");
    pRtlNtStatusToDosError_t pRtlErr = (pRtlNtStatusToDosError_t)GetProcAddress(ntdll, "RtlNtStatusToDosError");
    pNtGetNextThread_t pNtGetNextThr = (pNtGetNextThread_t)GetProcAddress(ntdll, "NtGetNextThread");
    pNtAllocateVirtualMemory_t pNtAllocVM = (pNtAllocateVirtualMemory_t)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    pNtQueryInformationProcess_t pNtQIP = (pNtQueryInformationProcess_t)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(pNtDup && pRtlErr && pNtGetNextThr && pNtAllocVM && pNtQIP, "missing ntdll exports");

    if (pNtDup && pRtlErr) test_duplicate_handle_dead_peer(pNtDup, pRtlErr, pNtGetNextThr, pNtAllocVM, pNtQIP);
    test_crypt_acquire_context();

    if (g_failures) {
        fprintf(stderr, "REALGAME_GW2_CEF_466 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("REALGAME_GW2_CEF_466 OK\n");
    return 0;
}
