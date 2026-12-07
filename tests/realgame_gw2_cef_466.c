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
#ifndef CRYPT_DEFAULT_CONTAINER_OPTIONAL
#define CRYPT_DEFAULT_CONTAINER_OPTIONAL 0x00000080u
#endif

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);
typedef ULONG (WINAPI *pRtlNtStatusToDosError_t)(NTSTATUS);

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

static void test_duplicate_handle_dead_peer(pNtDuplicateObject_t pNtDup, pRtlNtStatusToDosError_t pRtlErr)
{
    /* 0. RtlNtStatusToDosError mappings */
    CHECK(pRtlErr(STATUS_PROCESS_IS_TERMINATING) == ERROR_ACCESS_DENIED,
          "RtlNtStatusToDosError(STATUS_PROCESS_IS_TERMINATING)=%lu",
          (unsigned long)pRtlErr(STATUS_PROCESS_IS_TERMINATING));
    CHECK(pRtlErr(STATUS_TOO_MANY_OPENED_FILES) == ERROR_TOO_MANY_OPEN_FILES,
          "RtlNtStatusToDosError(STATUS_TOO_MANY_OPENED_FILES)=%lu",
          (unsigned long)pRtlErr(STATUS_TOO_MANY_OPENED_FILES));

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
        CHECK(!ok && err == ERROR_ACCESS_DENIED,
              "DuplicateHandle(self, -4, dead): ok=%d err=%lu (want 5)", (int)ok, (unsigned long)err);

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
        CHECK(st == STATUS_PROCESS_IS_TERMINATING,
              "NtDuplicateObject(self, -4, dead)=0x%08lx (want 0xC000010A)", (unsigned long)st);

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

            HANDLE hRemPseudoTok = NULL, hBackPseudoTok = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)(LONG_PTR)-4, livePi.hProcess, &hRemPseudoTok, 0, FALSE, DUPLICATE_SAME_ACCESS) && hRemPseudoTok,
                  "DuplicateHandle(pseudo-token -4 -> live) failed err=%lu", (unsigned long)GetLastError());
            if (hRemPseudoTok) {
                CHECK(DuplicateHandle(livePi.hProcess, hRemPseudoTok, GetCurrentProcess(), &hBackPseudoTok, 0, FALSE,
                                      DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) && hBackPseudoTok,
                      "DuplicateHandle(pseudo-token <- live) failed err=%lu", (unsigned long)GetLastError());
                if (hBackPseudoTok) CloseHandle(hBackPseudoTok);
            }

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

    p = 0;
    CHECK(CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_DEFAULT_CONTAINER_OPTIONAL) && p != 0,
          "CryptAcquireContextW(CRYPT_DEFAULT_CONTAINER_OPTIONAL) failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) {
        BYTE rnd[16] = { 0 }, zero[16] = { 0 };
        CHECK(CryptGenRandom(p, sizeof rnd, rnd) && memcmp(rnd, zero, sizeof rnd) != 0,
              "CryptGenRandom on optional-default prov failed");
        HCRYPTHASH h = 0;
        CHECK(CryptCreateHash(p, CALG_SHA_256, 0, 0, &h) && h, "CryptCreateHash on optional-default prov failed");
        if (h) CryptDestroyHash(h);
        CHECK(CryptReleaseContext(p, 0), "CryptReleaseContext failed");
    }

    p = 0;
    CHECK(CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_AES, CRYPT_DEFAULT_CONTAINER_OPTIONAL | CRYPT_SILENT) && p != 0,
          "CryptAcquireContextA(CRYPT_DEFAULT_CONTAINER_OPTIONAL) failed err=0x%08lx", (unsigned long)GetLastError());
    if (p) CryptReleaseContext(p, 0);

    /* 2. PROV_RSA_SIG (2), PROV_DSS (3), PROV_DSS_DH (13), PROV_DH_SCHANNEL (18) */
    static const struct { DWORD type; const WCHAR *name; DWORD expect_keyspec; } cases[] = {
        { 2  /* PROV_RSA_SIG */,     L"Microsoft RSA Signature Cryptographic Provider", AT_SIGNATURE },
        { 3  /* PROV_DSS */,         L"Microsoft Base DSS Cryptographic Provider", AT_SIGNATURE },
        { 13 /* PROV_DSS_DH */,      L"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", AT_KEYEXCHANGE | AT_SIGNATURE },
        { 18 /* PROV_DH_SCHANNEL */, L"Microsoft DH SChannel Cryptographic Provider", AT_KEYEXCHANGE | AT_SIGNATURE },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Default provider name (NULL) */
        p = 0;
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
        CHECK(CryptAcquireContextW(&p, NULL, cases[i].name, cases[i].type, CRYPT_DEFAULT_CONTAINER_OPTIONAL) && p != 0,
              "CryptAcquireContextW(type=%lu, explicit, DEFAULT_CONTAINER_OPTIONAL) failed err=0x%08lx",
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
}

int main(int argc, char **argv)
{
    if (argc >= 2) return run_child_mode(argv[1]);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtDuplicateObject_t pNtDup = (pNtDuplicateObject_t)GetProcAddress(ntdll, "NtDuplicateObject");
    pRtlNtStatusToDosError_t pRtlErr = (pRtlNtStatusToDosError_t)GetProcAddress(ntdll, "RtlNtStatusToDosError");
    CHECK(pNtDup && pRtlErr, "missing ntdll exports");

    if (pNtDup && pRtlErr) test_duplicate_handle_dead_peer(pNtDup, pRtlErr);
    test_crypt_acquire_context();

    if (g_failures) {
        fprintf(stderr, "REALGAME_GW2_CEF_466 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("REALGAME_GW2_CEF_466 OK\n");
    return 0;
}
