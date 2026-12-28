/*
 * Regression test for SWBF2 / EA App cross-session token serialization, OpenProcessToken
 * cross-process hbroker fetch, and CertGetCertificateChain(flags=0x100) AIA retrieval:
 *   1. Cross-session named-pipe ImpersonateNamedPipeClient + TokenSessionId (both 1->0 and 0->1).
 *   2. Cross-session DuplicateHandle of Session-0 & Session-1 token handles + SetTokenInformation
 *      (TokenSessionId) token_changed() live pipe cache invalidation.
 *   3. Cross-process OpenProcessToken real token fetch via hbroker:
 *      - Session-0 -> de-elevated Medium-IL Session-1 child returns Medium-IL / non-elevated token.
 *      - Medium-IL Session-1 child -> High-IL Session-0 process succeeds via VM_TOKEN and returns
 *        Session 0 / High IL.
 *      - Self process handle still returns the live process_token() (not a snapshot copy).
 *   4. CertGetCertificateChain(..., CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE=0x100) fetches
 *      intermediate CA via local loopback HTTP AIA (1.3.6.1.5.5.7.48.2), builds 3-element chain
 *      with zero CERT_TRUST_IS_PARTIAL_CHAIN, caches for CACHE_ONLY (0x4), and suppresses AIA
 *      under CERT_CHAIN_DISABLE_AIA (0x2000) and pre-cache CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL (0x4).
 */
#define _WIN32_WINNT 0x0A00
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <wincrypt.h>
#include <wtsapi32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
#define CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL 0x00000004
#endif
#ifndef CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE
#define CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE 0x00000100
#endif
#ifndef CERT_CHAIN_DISABLE_AIA
#define CERT_CHAIN_DISABLE_AIA 0x00002000
#endif

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

static DWORD tok_dw(HANDLE t, TOKEN_INFORMATION_CLASS cls)
{
    DWORD v = 0xdeadbeefu, n = 0;
    return GetTokenInformation(t, cls, &v, sizeof v, &n) ? v : 0xdeadbeefu;
}

static DWORD tok_il(HANDLE t)
{
    BYTE buf[128];
    DWORD n = 0;
    if (!GetTokenInformation(t, TokenIntegrityLevel, buf, sizeof buf, &n)) return 0;
    PSID s = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    return *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1u);
}

static BOOL tok_stats(HANDLE t, TOKEN_STATISTICS *out)
{
    DWORD n = 0;
    return GetTokenInformation(t, TokenStatistics, out, sizeof *out, &n);
}

static SECURITY_ATTRIBUTES *make_everyone_sa(SECURITY_ATTRIBUTES *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->nLength = sizeof *sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;WD)", SDDL_REVISION_1, &sa->lpSecurityDescriptor, NULL))
        sa->lpSecurityDescriptor = NULL;
    return sa;
}

static WCHAR *make_cmd(WCHAR *buf, size_t cap, const WCHAR *args)
{
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(buf, cap, L"\"%ls\" %ls", exe, args);
    buf[cap - 1] = 0;
    return buf;
}

static HANDLE connect_pipe_retry(const WCHAR *name)
{
    for (int i = 0; i < 200; i++) {
        HANDLE h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) return h;
        Sleep(15);
    }
    return INVALID_HANDLE_VALUE;
}

static BOOL read_exact(HANDLE h, void *buf, DWORD len)
{
    BYTE *p = (BYTE *)buf;
    DWORD rem = len;
    while (rem > 0) {
        DWORD got = 0;
        if (!ReadFile(h, p, rem, &got, NULL) || got == 0) return FALSE;
        p += got;
        rem -= got;
    }
    return TRUE;
}

static BOOL write_exact(HANDLE h, const void *buf, DWORD len)
{
    const BYTE *p = (const BYTE *)buf;
    DWORD rem = len;
    while (rem > 0) {
        DWORD put = 0;
        if (!WriteFile(h, p, rem, &put, NULL) || put == 0) return FALSE;
        p += put;
        rem -= put;
    }
    return TRUE;
}

/* ============================================================================
 * Child modes for Tests 1, 2, 3
 * ========================================================================== */

/* Session-0 service helper: tests 1A (pipe server), 1B/2B (pipe client + TokenSessionId cache
 * invalidation), 2A (DuplicateHandle of Session-0 & Session-1 tokens into Session-1 parent),
 * and 3A (OpenProcessToken on de-elevated Medium-IL Session-1 child). */
static int mode_svc_helper(DWORD parent_pid, DWORD med_pid, const WCHAR *pipe_s0_srv,
                           const WCHAR *pipe_s1_srv, const WCHAR *med_go_evt_name)
{
    DWORD my_sid = 99;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &my_sid) && my_sid == 0,
          "svc_helper session=%lu (want 0)", my_sid);

    /* 1A: Session-1 client -> Session-0 named-pipe server */
    SECURITY_ATTRIBUTES sa;
    make_everyone_sa(&sa);
    HANDLE srv = CreateNamedPipeW(pipe_s0_srv, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    CHECK(srv != INVALID_HANDLE_VALUE, "svc CreateNamedPipeW %lu", GetLastError());
    if (srv != INVALID_HANDLE_VALUE) {
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED,
              "svc ConnectNamedPipe %lu", GetLastError());
        BYTE b = 0;
        CHECK(read_exact(srv, &b, 1) && b == 0xA1, "svc pipe read");
        CHECK(ImpersonateNamedPipeClient(srv), "svc ImpersonateNamedPipeClient %lu", GetLastError());
        HANDLE imp = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &imp) && imp,
              "svc OpenThreadToken %lu", GetLastError());
        if (imp) {
            DWORD csid = tok_dw(imp, TokenSessionId);
            CHECK(csid == 1, "1A: S1->S0 pipe impersonation TokenSessionId=%lu (want 1)", csid);
            CloseHandle(imp);
        }
        RevertToSelf();

        /* 2A: Duplicate Session-0 and Session-1 tokens into Session-1 parent */
        HANDLE hpar = OpenProcess(PROCESS_DUP_HANDLE, FALSE, parent_pid);
        CHECK(hpar != NULL, "svc OpenProcess(DUP, parent=%lu) %lu", parent_pid, GetLastError());
        uint64_t dups[2] = { 0, 0 };
        if (hpar) {
            HANDLE s0_tok = NULL, s1_tok = NULL, d0 = NULL, d1 = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &s0_tok),
                  "svc OpenProcessToken(self) %lu", GetLastError());
            CHECK(WTSQueryUserToken(1, &s1_tok) && s1_tok, "svc WTSQueryUserToken(1) %lu", GetLastError());
            if (s0_tok) {
                CHECK(tok_dw(s0_tok, TokenSessionId) == 0, "svc own tok sid=%lu", tok_dw(s0_tok, TokenSessionId));
                CHECK(DuplicateHandle(GetCurrentProcess(), s0_tok, hpar, &d0, TOKEN_QUERY, FALSE, 0),
                      "svc DupHandle(s0) %lu", GetLastError());
                dups[0] = (uint64_t)(uintptr_t)d0;
                CloseHandle(s0_tok);
            }
            if (s1_tok) {
                CHECK(tok_dw(s1_tok, TokenSessionId) == 1, "svc s1 tok sid=%lu", tok_dw(s1_tok, TokenSessionId));
                CHECK(DuplicateHandle(GetCurrentProcess(), s1_tok, hpar, &d1, TOKEN_QUERY, FALSE, 0),
                      "svc DupHandle(s1) %lu", GetLastError());
                dups[1] = (uint64_t)(uintptr_t)d1;
                CloseHandle(s1_tok);
            }
            CloseHandle(hpar);
        }
        CHECK(write_exact(srv, dups, sizeof dups), "svc pipe write dups");
        CloseHandle(srv);
    }

    /* 1B + 2B: Session-0 client -> Session-1 named-pipe server + SetTokenInformation(TokenSessionId)
     * live token_changed() sidecar cache invalidation */
    {
        HANDLE own = NULL, imp = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own),
              "svc own tok for 1B %lu", GetLastError());
        if (own) {
            CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp) && imp,
                  "svc DupTokenEx imp %lu", GetLastError());
            CloseHandle(own);
        }
        if (imp) {
            TOKEN_STATISTICS st0 = { 0 }, st1 = { 0 };
            CHECK(tok_stats(imp, &st0), "svc tok_stats before");
            CHECK(tok_dw(imp, TokenSessionId) == 0, "svc imp initial sid=%lu", tok_dw(imp, TokenSessionId));
            CHECK(SetThreadToken(NULL, imp), "svc SetThreadToken %lu", GetLastError());

            HANDLE cli = connect_pipe_retry(pipe_s1_srv);
            CHECK(cli != INVALID_HANDLE_VALUE, "svc connect pipe_s1_srv %lu", GetLastError());
            if (cli != INVALID_HANDLE_VALUE) {
                BYTE b = 0xB1;
                CHECK(write_exact(cli, &b, 1), "svc write B1");
                CHECK(read_exact(cli, &b, 1) && b == 0xB2, "svc read B2");

                /* Mutate TokenSessionId 0 -> 1 on the SAME impersonated token; must bump ModifiedId
                 * and invalidate pipe.cpp's tok_serial cache so next write republishes sidecar. */
                DWORD new_sid = 1;
                CHECK(SetTokenInformation(imp, TokenSessionId, &new_sid, sizeof new_sid),
                      "svc SetTokenInformation(TokenSessionId=1) %lu", GetLastError());
                CHECK(tok_dw(imp, TokenSessionId) == 1, "svc imp updated sid=%lu", tok_dw(imp, TokenSessionId));
                CHECK(tok_stats(imp, &st1), "svc tok_stats after");
                CHECK(st0.ModifiedId.LowPart != st1.ModifiedId.LowPart ||
                      st0.ModifiedId.HighPart != st1.ModifiedId.HighPart,
                      "2B: SetTokenInformation(TokenSessionId) did not bump ModifiedId");

                b = 0xB3;
                CHECK(write_exact(cli, &b, 1), "svc write B3");
                CHECK(read_exact(cli, &b, 1) && b == 0xB4, "svc read B4");
                CloseHandle(cli);
            }
            RevertToSelf();
            CloseHandle(imp);
        }
    }

    /* 3A: Session-0 OpenProcessToken on de-elevated Medium-IL Session-1 child */
    {
        HANDLE hmed = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, med_pid);
        CHECK(hmed != NULL, "3A: svc OpenProcess(med=%lu) %lu", med_pid, GetLastError());
        if (hmed) {
            HANDLE mtok = NULL;
            CHECK(OpenProcessToken(hmed, TOKEN_QUERY, &mtok) && mtok,
                  "3A: svc OpenProcessToken(med) %lu", GetLastError());
            if (mtok) {
                DWORD sid = tok_dw(mtok, TokenSessionId);
                DWORD il = tok_il(mtok);
                DWORD elev = tok_dw(mtok, TokenElevation);
                CHECK(sid == 1, "3A: med token session=%lu (want 1)", sid);
                CHECK(il == 0x2000u, "3A: med token IL=%#lx (want 0x2000)", il);
                CHECK(elev == 0, "3A: med token elevation=%lu (want 0)", elev);
                CloseHandle(mtok);
            }
            CloseHandle(hmed);
        }
    }

    /* Let med_child perform 3B (Medium-IL Session-1 -> High-IL Session-0 OpenProcessToken)
     * while we are still alive! Wait briefly until med_child exits. */
    HANDLE med_go = OpenEventW(EVENT_MODIFY_STATE, FALSE, med_go_evt_name);
    CHECK(med_go != NULL, "svc open med_go %lu", GetLastError());
    if (med_go) { SetEvent(med_go); CloseHandle(med_go); }
    HANDLE hwait = OpenProcess(SYNCHRONIZE, FALSE, med_pid);
    if (hwait) {
        WaitForSingleObject(hwait, 8000);
        CloseHandle(hwait);
    }

    return g_fails ? 1 : 0;
}

/* ============================================================================
 * Tests 1, 2, 3 driver (Session 1)
 * ========================================================================== */
static void test_cross_session_tokens(void)
{
    DWORD my_pid = GetCurrentProcessId();
    DWORD my_sid = 99;
    CHECK(ProcessIdToSessionId(my_pid, &my_sid) && my_sid == 1, "main session=%lu (want 1)", my_sid);

    /* 3C: Self handle via OpenProcess still returns live process_token() */
    {
        HANDLE hself = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, my_pid);
        HANDLE t1 = NULL, t2 = NULL;
        CHECK(hself && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t1) &&
              OpenProcessToken(hself, TOKEN_QUERY, &t2),
              "3C: self OpenProcessToken %lu", GetLastError());
        if (t1 && t2) {
            TOKEN_STATISTICS s1 = { 0 }, s2 = { 0 };
            CHECK(tok_stats(t1, &s1) && tok_stats(t2, &s2) &&
                  s1.TokenId.LowPart == s2.TokenId.LowPart &&
                  s1.TokenId.HighPart == s2.TokenId.HighPart,
                  "3C: self handle TokenId mismatch");
        }
        if (t1) CloseHandle(t1);
        if (t2) CloseHandle(t2);
        if (hself) CloseHandle(hself);
    }

    /* Obtain a de-elevated Medium-IL Session-1 token for med_child */
    HANDLE own = NULL, med_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own), "own tok %lu", GetLastError());
    if (own) {
        CHECK(CreateRestrictedToken(own, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &med_tok) && med_tok,
              "CreateRestrictedToken(LUA_TOKEN) %lu", GetLastError());
        if (med_tok) {
            SID_IDENTIFIER_AUTHORITY ml = { { 0, 0, 0, 0, 0, 16 } };
            PSID med_sid = NULL;
            CHECK(AllocateAndInitializeSid(&ml, 1, 0x2000 /* SECURITY_MANDATORY_MEDIUM_RID */,
                                           0, 0, 0, 0, 0, 0, 0, &med_sid), "med sid");
            if (med_sid) {
                TOKEN_MANDATORY_LABEL tml = { { med_sid, SE_GROUP_INTEGRITY } };
                CHECK(SetTokenInformation(med_tok, TokenIntegrityLevel, &tml,
                                          sizeof tml + GetLengthSid(med_sid)),
                      "SetTokenInformation(MEDIUM) %lu", GetLastError());
                FreeSid(med_sid);
            }
        }
        CloseHandle(own);
    }
    if (!med_tok) return;

    WCHAR pipe_s0_srv[96], pipe_s1_srv[96], ready_name[96], go_name[96];
    _snwprintf(pipe_s0_srv, 96, L"\\\\.\\pipe\\swbf2_tok_s0_%lu", my_pid);
    _snwprintf(pipe_s1_srv, 96, L"\\\\.\\pipe\\swbf2_tok_s1_%lu", my_pid);
    _snwprintf(ready_name, 96, L"Global\\Swbf2TokReady_%lu", my_pid);
    _snwprintf(go_name, 96, L"Global\\Swbf2TokGo_%lu", my_pid);

    SECURITY_ATTRIBUTES sa;
    make_everyone_sa(&sa);
    HANDLE ev_ready = CreateEventW(&sa, TRUE, FALSE, ready_name);
    HANDLE ev_go = CreateEventW(&sa, TRUE, FALSE, go_name);
    HANDLE s1_srv = CreateNamedPipeW(pipe_s1_srv, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    CHECK(ev_ready && ev_go && s1_srv != INVALID_HANDLE_VALUE, "sync/pipe create %lu", GetLastError());

    /* Start svc_helper (Session 0) suspended first? No, we need both PIDs, so start med_child
     * suspended or pass svc_pid after! Starting svc_helper suspended gives svc_pid immediately! */
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi_svc = { 0 }, pi_med = { 0 };
    WCHAR args[320], cmd[MAX_PATH + 340];

    /* Start med_child first only after we know svc_pid — use CREATE_SUSPENDED on svc_helper?
     * Even simpler: start med_child with svc_pid AFTER starting svc_helper? svc_helper needs med_pid.
     * Solution: spawn med_child first passing a temp pid? No — create svc_helper with CREATE_SUSPENDED
     * isn't needed if svc_helper gets med_pid; wait, if med_child is started first, we know med_pid!
     * And how does med_child know svc_pid? Wait — we have pipe/event! Or pass svc_pid via env or
     * start svc_helper first? Let's start med_child first with a shared section? Simpler:
     * start med_child with ready_name & go_name, wait for ready_name, then start svc_helper with med_pid,
     * and write svc_pid into a tiny temp file or registry value — wait: even simpler, start svc_helper
     * AFTER med_child and have med_child read svc_pid from HKCU\Software\Swbf2TokTest1440!
     * Wait: HKCU in Session 0 vs Session 1 is the same user's HKCU? In Session 0 HKCU is SYSTEM!
     * Use a tiny named event? No, a named pipe or C:\Windows\Temp\... or better: pass svc_pid via
     * CreateFileMappingW("Global\\Swbf2TokShm_<pid>")! 4 bytes of shared memory! Super fast and zero disk! */
    WCHAR shm_name[96];
    _snwprintf(shm_name, 96, L"Global\\Swbf2TokShm_%lu", my_pid);
    make_everyone_sa(&sa);
    HANDLE hshm = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 64, shm_name);
    LocalFree(sa.lpSecurityDescriptor);
    volatile DWORD *shm = hshm ? (volatile DWORD *)MapViewOfFile(hshm, FILE_MAP_ALL_ACCESS, 0, 0, 64) : NULL;
    CHECK(shm != NULL, "CreateFileMappingW %lu", GetLastError());
    if (!shm) { CloseHandle(med_tok); return; }
    shm[0] = 0;

    _snwprintf(args, 320, L"med_child %ls %ls %ls", shm_name, ready_name, go_name);
    CHECK(CreateProcessAsUserW(med_tok, NULL, make_cmd(cmd, sizeof cmd / sizeof cmd[0], args),
                               NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi_med),
          "CreateProcessAsUserW(med_child) %lu", GetLastError());
    CloseHandle(med_tok);
    CHECK(WaitForSingleObject(ev_ready, 8000) == WAIT_OBJECT_0, "wait med_child ready");

    _snwprintf(args, 320, L"svc_helper %lu %lu %ls %ls %ls",
               my_pid, pi_med.dwProcessId, pipe_s0_srv, pipe_s1_srv, go_name);
    SetEnvironmentVariableW(L"TITANIA_SERVICE", L"swbf2_tok_1440");
    BOOL svc_ok = CreateProcessW(NULL, make_cmd(cmd, sizeof cmd / sizeof cmd[0], args),
                                 NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi_svc);
    SetEnvironmentVariableW(L"TITANIA_SERVICE", NULL);
    CHECK(svc_ok, "CreateProcessW(svc_helper) %lu", GetLastError());
    if (svc_ok) {
        shm[0] = pi_svc.dwProcessId;
        MemoryBarrier();

        /* 1A client side + 2A receiver side */
        HANDLE cli = connect_pipe_retry(pipe_s0_srv);
        CHECK(cli != INVALID_HANDLE_VALUE, "main connect pipe_s0_srv %lu", GetLastError());
        if (cli != INVALID_HANDLE_VALUE) {
            BYTE b = 0xA1;
            uint64_t dups[2] = { 0, 0 };
            CHECK(write_exact(cli, &b, 1), "main write A1");
            CHECK(read_exact(cli, dups, sizeof dups), "main read dups");
            CloseHandle(cli);

            HANDLE d_s0 = (HANDLE)(uintptr_t)dups[0];
            HANDLE d_s1 = (HANDLE)(uintptr_t)dups[1];
            CHECK(d_s0 && d_s1, "2A: duplicated handles null (%p, %p)", d_s0, d_s1);
            if (d_s0) {
                DWORD sid = tok_dw(d_s0, TokenSessionId);
                CHECK(sid == 0, "2A: duplicated S0 token in S1 has TokenSessionId=%lu (want 0)", sid);
                CloseHandle(d_s0);
            }
            if (d_s1) {
                DWORD sid = tok_dw(d_s1, TokenSessionId);
                CHECK(sid == 1, "2A: duplicated S1 token in S1 has TokenSessionId=%lu (want 1)", sid);
                CloseHandle(d_s1);
            }
        }

        /* 1B + 2B server side (Session 1) */
        CHECK(ConnectNamedPipe(s1_srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED,
              "main ConnectNamedPipe s1_srv %lu", GetLastError());
        BYTE b = 0;
        CHECK(read_exact(s1_srv, &b, 1) && b == 0xB1, "main read B1");
        CHECK(ImpersonateNamedPipeClient(s1_srv), "1B: ImpersonateNamedPipeClient %lu", GetLastError());
        HANDLE imp = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &imp) && imp,
              "1B: OpenThreadToken %lu", GetLastError());
        if (imp) {
            DWORD csid = tok_dw(imp, TokenSessionId);
            CHECK(csid == 0, "1B: S0->S1 pipe impersonation TokenSessionId=%lu (want 0)", csid);
            CloseHandle(imp);
        }
        RevertToSelf();
        b = 0xB2;
        CHECK(write_exact(s1_srv, &b, 1), "main write B2");

        /* Second write after SetTokenInformation(TokenSessionId=1) on same token */
        CHECK(read_exact(s1_srv, &b, 1) && b == 0xB3, "main read B3");
        CHECK(ImpersonateNamedPipeClient(s1_srv), "2B: ImpersonateNamedPipeClient %lu", GetLastError());
        imp = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &imp) && imp,
              "2B: OpenThreadToken %lu", GetLastError());
        if (imp) {
            DWORD csid = tok_dw(imp, TokenSessionId);
            CHECK(csid == 1, "2B: after SetTokenInformation(TokenSessionId=1) pipe saw %lu (want 1)", csid);
            CloseHandle(imp);
        }
        RevertToSelf();
        b = 0xB4;
        CHECK(write_exact(s1_srv, &b, 1), "main write B4");

        DWORD rc_svc = 99, rc_med = 99;
        CHECK(WaitForSingleObject(pi_svc.hProcess, 10000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(pi_svc.hProcess, &rc_svc) && rc_svc == 0,
              "svc_helper exit=%lu", rc_svc);
        CHECK(WaitForSingleObject(pi_med.hProcess, 10000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(pi_med.hProcess, &rc_med) && rc_med == 0,
              "med_child exit=%lu", rc_med);
        CloseHandle(pi_svc.hThread);
        CloseHandle(pi_svc.hProcess);
    }
    CloseHandle(pi_med.hThread);
    CloseHandle(pi_med.hProcess);
    CloseHandle(s1_srv);
    CloseHandle(ev_ready);
    CloseHandle(ev_go);
    UnmapViewOfFile((const void *)shm);
    CloseHandle(hshm);
}

/* ============================================================================
 * Test 4: CertGetCertificateChain(..., flags=0x100) AIA Intermediate Retrieval
 * ========================================================================== */

typedef struct {
    SOCKET listen_sock;
    WORD port;
    volatile LONG stop;
    volatile LONG hits1;
    volatile LONG hits2;
    const BYTE *inter_der;
    DWORD inter_len;
    const BYTE *inter2_der;
    DWORD inter2_len;
} AiaHttp;

static DWORD WINAPI aia_http_thread(LPVOID arg)
{
    AiaHttp *s = (AiaHttp *)arg;
    while (!s->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_sock, &rfds);
        struct timeval tv = { 0, 40000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[1024] = { 0 };
        int got = recv(c, req, sizeof req - 1, 0);
        if (got > 0) {
            const BYTE *body = NULL;
            DWORD blen = 0;
            if (strstr(req, "GET /inter.cer ")) {
                InterlockedIncrement(&s->hits1);
                body = s->inter_der;
                blen = s->inter_len;
            } else if (strstr(req, "GET /inter2.cer ")) {
                InterlockedIncrement(&s->hits2);
                body = s->inter2_der;
                blen = s->inter2_len;
            }
            char hdr[256];
            if (body) {
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\n"
                                  "Content-Length: %lu\r\nConnection: close\r\n\r\n",
                                  (unsigned long)blen);
                send(c, hdr, hl, 0);
                send(c, (const char *)body, (int)blen, 0);
            } else {
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                send(c, hdr, hl, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static BOOL gen_rsa_key(HCRYPTPROV *out_prov, HCRYPTKEY *out_key, PCERT_PUBLIC_KEY_INFO *out_pub)
{
    *out_prov = 0; *out_key = 0; *out_pub = NULL;
    if (!CryptAcquireContextW(out_prov, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return FALSE;
    if (!CryptGenKey(*out_prov, AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, out_key)) {
        CryptReleaseContext(*out_prov, 0);
        *out_prov = 0;
        return FALSE;
    }
    DWORD cb = 0;
    if (!CryptExportPublicKeyInfo(*out_prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &cb) || !cb)
        return FALSE;
    *out_pub = (PCERT_PUBLIC_KEY_INFO)malloc(cb);
    if (!*out_pub || !CryptExportPublicKeyInfo(*out_prov, AT_SIGNATURE, X509_ASN_ENCODING, *out_pub, &cb)) {
        free(*out_pub); *out_pub = NULL;
        return FALSE;
    }
    return TRUE;
}

static BOOL sign_cert(HCRYPTPROV issuer_prov, const WCHAR *issuer_dn, const WCHAR *subject_dn,
                      PCERT_PUBLIC_KEY_INFO subj_pub, BYTE serial_byte, BOOL is_ca,
                      const WCHAR *aia_url, BYTE **out_der, DWORD *out_len)
{
    BYTE iss_nb[256], sub_nb[256];
    DWORD iss_nl = sizeof iss_nb, sub_nl = sizeof sub_nb;
    if (!CertStrToNameW(X509_ASN_ENCODING, issuer_dn, CERT_X500_NAME_STR, NULL, iss_nb, &iss_nl, NULL) ||
        !CertStrToNameW(X509_ASN_ENCODING, subject_dn, CERT_X500_NAME_STR, NULL, sub_nb, &sub_nl, NULL))
        return FALSE;

    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    ULARGE_INTEGER u;
    u.LowPart = ft_now.dwLowDateTime;
    u.HighPart = ft_now.dwHighDateTime;
    ULARGE_INTEGER nb = { .QuadPart = u.QuadPart - 864000000000ULL };
    ULARGE_INTEGER na = { .QuadPart = u.QuadPart + 864000000000ULL * 30ULL };

    CERT_EXTENSION exts[2];
    DWORD nexts = 0;
    BYTE bc_der[64], aia_der[256];
    DWORD bc_len = sizeof bc_der, aia_len = sizeof aia_der;

    if (is_ca) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, FALSE, 0 };
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, bc_der, &bc_len))
            return FALSE;
        memset(&exts[nexts], 0, sizeof exts[nexts]);
        exts[nexts].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
        exts[nexts].fCritical = TRUE;
        exts[nexts].Value.cbData = bc_len;
        exts[nexts].Value.pbData = bc_der;
        nexts++;
    }
    if (aia_url) {
        CERT_ACCESS_DESCRIPTION cad;
        memset(&cad, 0, sizeof cad);
        cad.pszAccessMethod = (LPSTR)"1.3.6.1.5.5.7.48.2"; /* szOID_PKIX_CA_ISSUERS */
        cad.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
        cad.AccessLocation.pwszURL = (LPWSTR)aia_url;
        CERT_AUTHORITY_INFO_ACCESS aia = { 1, &cad };
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, 0, NULL, aia_der, &aia_len))
            return FALSE;
        memset(&exts[nexts], 0, sizeof exts[nexts]);
        exts[nexts].pszObjId = (LPSTR)"1.3.6.1.5.5.7.1.1"; /* szOID_AUTHORITY_INFO_ACCESS */
        exts[nexts].fCritical = FALSE;
        exts[nexts].Value.cbData = aia_len;
        exts[nexts].Value.pbData = aia_der;
        nexts++;
    }

    BYTE sn[4] = { serial_byte, 0x14, 0x40, 0x01 };
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof sn;
    ci.SerialNumber.pbData = sn;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = iss_nl;
    ci.Issuer.pbData = iss_nb;
    ci.NotBefore.dwLowDateTime = nb.LowPart;
    ci.NotBefore.dwHighDateTime = nb.HighPart;
    ci.NotAfter.dwLowDateTime = na.LowPart;
    ci.NotAfter.dwHighDateTime = na.HighPart;
    ci.Subject.cbData = sub_nl;
    ci.Subject.pbData = sub_nb;
    ci.SubjectPublicKeyInfo = *subj_pub;
    ci.cExtension = nexts;
    ci.rgExtension = nexts ? exts : NULL;

    CRYPT_ALGORITHM_IDENTIFIER alg;
    memset(&alg, 0, sizeof alg);
    alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    DWORD dl = 0;
    if (!CryptSignAndEncodeCertificate(issuer_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, NULL, &dl) || !dl)
        return FALSE;
    *out_der = (BYTE *)malloc(dl);
    if (!*out_der) return FALSE;
    if (!CryptSignAndEncodeCertificate(issuer_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, *out_der, &dl)) {
        free(*out_der); *out_der = NULL;
        return FALSE;
    }
    *out_len = dl;
    return TRUE;
}

static void test_aia_chain(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    HCRYPTPROV p_root = 0, p_inter = 0, p_inter2 = 0, p_leaf = 0;
    HCRYPTKEY k_root = 0, k_inter = 0, k_inter2 = 0, k_leaf = 0;
    PCERT_PUBLIC_KEY_INFO pub_root = NULL, pub_inter = NULL, pub_inter2 = NULL, pub_leaf = NULL;
    CHECK(gen_rsa_key(&p_root, &k_root, &pub_root) &&
          gen_rsa_key(&p_inter, &k_inter, &pub_inter) &&
          gen_rsa_key(&p_inter2, &k_inter2, &pub_inter2) &&
          gen_rsa_key(&p_leaf, &k_leaf, &pub_leaf),
          "4: gen_rsa_key");
    if (!pub_root || !pub_inter || !pub_inter2 || !pub_leaf) return;

    BYTE *root_der = NULL, *inter_der = NULL, *inter2_der = NULL, *leaf1_der = NULL, *leaf2_der = NULL;
    DWORD root_len = 0, inter_len = 0, inter2_len = 0, leaf1_len = 0, leaf2_len = 0;

    CHECK(sign_cert(p_root, L"CN=Titania Swbf2 Test Root 1440", L"CN=Titania Swbf2 Test Root 1440",
                    pub_root, 0x01, TRUE, NULL, &root_der, &root_len), "4: sign root");
    CHECK(sign_cert(p_root, L"CN=Titania Swbf2 Test Root 1440", L"CN=Titania Swbf2 Test Inter 1440",
                    pub_inter, 0x02, TRUE, NULL, &inter_der, &inter_len), "4: sign inter");
    CHECK(sign_cert(p_root, L"CN=Titania Swbf2 Test Root 1440", L"CN=Titania Swbf2 Test Inter2 1440",
                    pub_inter2, 0x05, TRUE, NULL, &inter2_der, &inter2_len), "4: sign inter2");
    if (!root_der || !inter_der || !inter2_der) return;

    /* Start local loopback HTTP server serving inter_der & inter2_der */
    AiaHttp srv;
    memset(&srv, 0, sizeof srv);
    srv.inter_der = inter_der;
    srv.inter_len = inter_len;
    srv.inter2_der = inter2_der;
    srv.inter2_len = inter2_len;
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.listen_sock != INVALID_SOCKET, "4: socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&addr, sizeof addr) == 0 &&
          listen(srv.listen_sock, 8) == 0, "4: bind/listen");
    int alen = sizeof addr;
    getsockname(srv.listen_sock, (struct sockaddr *)&addr, &alen);
    srv.port = ntohs(addr.sin_port);
    HANDLE hthr = CreateThread(NULL, 0, aia_http_thread, &srv, 0, NULL);
    CHECK(hthr != NULL, "4: http thread");

    WCHAR url1[128], url2[128];
    _snwprintf(url1, 128, L"http://127.0.0.1:%u/inter.cer", (unsigned)srv.port);
    _snwprintf(url2, 128, L"http://127.0.0.1:%u/inter2.cer", (unsigned)srv.port);
    CHECK(sign_cert(p_inter, L"CN=Titania Swbf2 Test Inter 1440", L"CN=Titania Swbf2 Test Leaf1 1440",
                    pub_leaf, 0x03, FALSE, url1, &leaf1_der, &leaf1_len), "4: sign leaf1");
    CHECK(sign_cert(p_inter2, L"CN=Titania Swbf2 Test Inter2 1440", L"CN=Titania Swbf2 Test Leaf2 1440",
                    pub_leaf, 0x04, FALSE, url2, &leaf2_der, &leaf2_len), "4: sign leaf2");

    PCCERT_CONTEXT c_root = CertCreateCertificateContext(X509_ASN_ENCODING, root_der, root_len);
    PCCERT_CONTEXT c_leaf1 = leaf1_der ? CertCreateCertificateContext(X509_ASN_ENCODING, leaf1_der, leaf1_len) : NULL;
    PCCERT_CONTEXT c_leaf2 = leaf2_der ? CertCreateCertificateContext(X509_ASN_ENCODING, leaf2_der, leaf2_len) : NULL;
    CHECK(c_root && c_leaf1 && c_leaf2, "4: CertCreateCertificateContext");

    /* Install ephemeral test root in CurrentUser\Root so default engine (NULL) trusts it */
    HCERTSTORE sys_root = CertOpenSystemStoreW(0, L"Root");
    PCCERT_CONTEXT installed_root = NULL;
    CHECK(sys_root && CertAddCertificateContextToStore(sys_root, c_root, CERT_STORE_ADD_REPLACE_EXISTING, &installed_root),
          "4: add test root to Root store %lu", GetLastError());

    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    para.dwUrlRetrievalTimeout = 4000;

    if (c_leaf1 && c_leaf2 && installed_root) {
        PCCERT_CHAIN_CONTEXT ch = NULL;

        /* 4a: CERT_CHAIN_DISABLE_AIA (0x2000) suppresses AIA network fetch -> 0 hits, partial chain */
        CHECK(CertGetCertificateChain(NULL, c_leaf1, NULL, NULL, &para, CERT_CHAIN_DISABLE_AIA, NULL, &ch) && ch,
              "4a: CertGetCertificateChain(0x2000)");
        if (ch) {
            CHECK(srv.hits1 == 0, "4a: hits1=%ld (want 0)", (long)srv.hits1);
            CHECK(ch->rgpChain[0]->cElement == 1 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN),
                  "4a: elems=%lu err=%#lx", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch); ch = NULL;
        }

        /* 4b: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL (0x4) pre-cache suppresses AIA network fetch -> 0 hits */
        CHECK(CertGetCertificateChain(NULL, c_leaf1, NULL, NULL, &para, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch) && ch,
              "4b: CertGetCertificateChain(0x4)");
        if (ch) {
            CHECK(srv.hits1 == 0, "4b: hits1=%ld (want 0)", (long)srv.hits1);
            CHECK(ch->rgpChain[0]->cElement == 1 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN),
                  "4b: elems=%lu err=%#lx", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch); ch = NULL;
        }

        /* 4c: CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE (0x100) MUST still fetch AIA intermediate! */
        CHECK(CertGetCertificateChain(NULL, c_leaf1, NULL, NULL, &para, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, NULL, &ch) && ch,
              "4c: CertGetCertificateChain(0x100)");
        if (ch) {
            CHECK(srv.hits1 == 1, "4c: hits1=%ld (want 1)", (long)srv.hits1);
            CHECK(ch->rgpChain[0]->cElement == 3 &&
                  !(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) &&
                  ch->TrustStatus.dwErrorStatus == 0,
                  "4c: elems=%lu err=%#lx (want 3, 0)", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch); ch = NULL;
        }

        /* 4d: Post-cache 0x100 | 0x4 finds cached intermediate in aia_store() with 0 new HTTP hits */
        CHECK(CertGetCertificateChain(NULL, c_leaf1, NULL, NULL, &para,
                                      CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
                                      NULL, &ch) && ch,
              "4d: CertGetCertificateChain(0x104)");
        if (ch) {
            CHECK(srv.hits1 == 1, "4d: hits1=%ld (want still 1)", (long)srv.hits1);
            CHECK(ch->rgpChain[0]->cElement == 3 && ch->TrustStatus.dwErrorStatus == 0,
                  "4d: elems=%lu err=%#lx", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch); ch = NULL;
        }

        /* 4e: CERT_CHAIN_DISABLE_AIA (0x2000) suppresses AIA even after caching -> partial chain */
        CHECK(CertGetCertificateChain(NULL, c_leaf1, NULL, NULL, &para, CERT_CHAIN_DISABLE_AIA, NULL, &ch) && ch,
              "4e: CertGetCertificateChain(0x2000 post-cache)");
        if (ch) {
            CHECK(srv.hits1 == 1, "4e: hits1=%ld (want still 1)", (long)srv.hits1);
            CHECK(ch->rgpChain[0]->cElement == 1 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN),
                  "4e: elems=%lu err=%#lx", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch); ch = NULL;
        }

        /* 4f: hExclusiveRoot engine (authroot==false) + flags=0x100 with a fresh intermediate/URL */
        HCERTSTORE ex_roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(ex_roots && CertAddCertificateContextToStore(ex_roots, c_root, CERT_STORE_ADD_REPLACE_EXISTING, NULL),
              "4f: ex_roots store");
        CERT_CHAIN_ENGINE_CONFIG cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.cbSize = sizeof cfg;
        cfg.hExclusiveRoot = ex_roots;
        HCERTCHAINENGINE ex_eng = NULL;
        CHECK(CertCreateCertificateChainEngine(&cfg, &ex_eng) && ex_eng, "4f: CertCreateCertificateChainEngine");
        if (ex_eng) {
            CHECK(CertGetCertificateChain(ex_eng, c_leaf2, NULL, NULL, &para,
                                          CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, NULL, &ch) && ch,
                  "4f: hExclusiveRoot chain");
            if (ch) {
                CHECK(srv.hits2 == 1, "4f: hits2=%ld (want 1)", (long)srv.hits2);
                CHECK(ch->rgpChain[0]->cElement == 3 && ch->TrustStatus.dwErrorStatus == 0,
                      "4f: ex_eng elems=%lu err=%#lx", ch->rgpChain[0]->cElement, ch->TrustStatus.dwErrorStatus);
                CertFreeCertificateChain(ch); ch = NULL;
            }
            CertFreeCertificateChainEngine(ex_eng);
        }
        if (ex_roots) CertCloseStore(ex_roots, 0);
    }

    if (installed_root) CertDeleteCertificateFromStore(installed_root);
    if (sys_root) CertCloseStore(sys_root, 0);
    if (c_root) CertFreeCertificateContext(c_root);
    if (c_leaf1) CertFreeCertificateContext(c_leaf1);
    if (c_leaf2) CertFreeCertificateContext(c_leaf2);

    InterlockedExchange(&srv.stop, 1);
    if (hthr) { WaitForSingleObject(hthr, 3000); CloseHandle(hthr); }
    closesocket(srv.listen_sock);

    free(root_der); free(inter_der); free(inter2_der); free(leaf1_der); free(leaf2_der);
    free(pub_root); free(pub_inter); free(pub_inter2); free(pub_leaf);
    if (k_root) CryptDestroyKey(k_root);
    if (k_inter) CryptDestroyKey(k_inter);
    if (k_inter2) CryptDestroyKey(k_inter2);
    if (k_leaf) CryptDestroyKey(k_leaf);
    if (p_root) CryptReleaseContext(p_root, 0);
    if (p_inter) CryptReleaseContext(p_inter, 0);
    if (p_inter2) CryptReleaseContext(p_inter2, 0);
    if (p_leaf) CryptReleaseContext(p_leaf, 0);
    WSACleanup();
}

int wmain(int argc, WCHAR **argv)
{
    if (argc >= 5 && !wcscmp(argv[1], L"med_child")) {
        HANDLE hshm = OpenFileMappingW(FILE_MAP_READ, FALSE, argv[2]);
        volatile DWORD *shm = hshm ? (volatile DWORD *)MapViewOfFile(hshm, FILE_MAP_READ, 0, 0, 64) : NULL;
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, argv[3]);
        HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, argv[4]);
        HANDLE own = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own), "med OpenProcessToken");
        if (own) {
            CHECK(tok_dw(own, TokenSessionId) == 1, "med self sid=%lu", tok_dw(own, TokenSessionId));
            CHECK(tok_il(own) == 0x2000u, "med self il=%#lx", tok_il(own));
            CHECK(tok_dw(own, TokenElevation) == 0, "med self elev=%lu", tok_dw(own, TokenElevation));
            CloseHandle(own);
        }
        if (ready) { SetEvent(ready); CloseHandle(ready); }
        if (go) { CHECK(WaitForSingleObject(go, 8000) == WAIT_OBJECT_0, "med wait go"); CloseHandle(go); }
        DWORD svc_pid = shm ? shm[0] : 0;
        if (shm) UnmapViewOfFile((const void *)shm);
        if (hshm) CloseHandle(hshm);
        CHECK(svc_pid != 0, "med svc_pid=0");
        if (svc_pid) {
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, svc_pid);
            CHECK(hp != NULL, "3B: med OpenProcess(svc=%lu) err=%lu", svc_pid, GetLastError());
            if (hp) {
                HANDLE st = NULL;
                CHECK(OpenProcessToken(hp, TOKEN_QUERY, &st) && st,
                      "3B: med OpenProcessToken(svc) err=%lu", GetLastError());
                if (st) {
                    CHECK(tok_dw(st, TokenSessionId) == 0, "3B: svc tok sid=%lu (want 0)", tok_dw(st, TokenSessionId));
                    CHECK(tok_il(st) >= 0x3000u, "3B: svc tok il=%#lx (want >=0x3000)", tok_il(st));
                    CloseHandle(st);
                }
                /* Negative MIC checks: Medium-IL cannot steal elevated rights from High-IL Session-0 token */
                const DWORD bad_masks[] = {
                    TOKEN_ALL_ACCESS,
                    TOKEN_DUPLICATE,
                    TOKEN_ASSIGN_PRIMARY,
                    TOKEN_IMPERSONATE,
                    MAXIMUM_ALLOWED | TOKEN_DUPLICATE,
                };
                for (size_t i = 0; i < sizeof bad_masks / sizeof bad_masks[0]; i++) {
                    HANDLE bad = NULL;
                    SetLastError(0);
                    CHECK(!OpenProcessToken(hp, bad_masks[i], &bad) && GetLastError() == ERROR_ACCESS_DENIED && !bad,
                          "3B-neg[%zu]: mask=%#lx unexpectedly succeeded or err=%lu", i, bad_masks[i], GetLastError());
                    if (bad) CloseHandle(bad);
                }
                /* MAXIMUM_ALLOWED must cap to query-only (query works; DuplicateTokenEx & ImpersonateLoggedOnUser denied) */
                HANDLE max_t = NULL;
                CHECK(OpenProcessToken(hp, MAXIMUM_ALLOWED, &max_t) && max_t,
                      "3B-max: OpenProcessToken(MAXIMUM_ALLOWED) err=%lu", GetLastError());
                if (max_t) {
                    CHECK(tok_dw(max_t, TokenSessionId) == 0, "3B-max: sid=%lu", tok_dw(max_t, TokenSessionId));
                    HANDLE dup = NULL;
                    SetLastError(0);
                    CHECK(!DuplicateTokenEx(max_t, TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &dup) &&
                          GetLastError() == ERROR_ACCESS_DENIED && !dup,
                          "3B-max: DuplicateTokenEx not denied (err=%lu)", GetLastError());
                    if (dup) CloseHandle(dup);
                    SetLastError(0);
                    CHECK(!ImpersonateLoggedOnUser(max_t) && GetLastError() == ERROR_ACCESS_DENIED,
                          "3B-max: ImpersonateLoggedOnUser not denied (err=%lu)", GetLastError());
                    RevertToSelf();
                    CloseHandle(max_t);
                }
                CloseHandle(hp);
            }
        }
        return g_fails ? 1 : 0;
    }
    if (argc >= 7 && !wcscmp(argv[1], L"svc_helper")) {
        return mode_svc_helper(wcstoul(argv[2], NULL, 10), wcstoul(argv[3], NULL, 10),
                               argv[4], argv[5], argv[6]);
    }

    test_cross_session_tokens();
    test_aia_chain();

    if (g_fails) {
        fprintf(stderr, "TEST_SWBF2_TOK_CERT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SWBF2_TOK_CERT_1440 OK\n");
    return 0;
}
