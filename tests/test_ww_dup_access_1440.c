/*
 * Regression test for Wuthering Waves / Chromium / Edge WebView2 ObDuplicateObject parity:
 * - Chromium sandbox::TargetProcess duplicates g_alive_mutex (TT_OBJ_MUTEX, ValidAccessMask=0x001F0001)
 *   into restricted-token child processes with DesiredAccess = 0x00100002 (SYNCHRONIZE | 0x2).
 * - Win11 ObDuplicateObject rejects reserved high bits (0x0CE00000 / ~0u) with STATUS_ACCESS_DENIED,
 *   strips unsupported specific bits via TargetAccess = DesiredAccess & (ValidAccessMask | ACCESS_SYSTEM_SECURITY),
 *   and still checks SD/DACL whenever TargetAccess & ~SourceAccess != 0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);

static pNtQueryObject_t pNtQueryObject;
static pNtDuplicateObject_t pNtDuplicateObject;

typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBI_;

static DWORD granted_access(HANDLE h)
{
    OBI_ bi;
    memset(&bi, 0xCC, sizeof bi);
    if (!pNtQueryObject || pNtQueryObject(h, 0, &bi, sizeof bi, NULL) != 0) return 0xFFFFFFFFu;
    return bi.GrantedAccess;
}

static BOOL make_empty_dacl_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz)
{
    PACL dacl = (PACL)acl_buf;
    return InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
           InitializeAcl(dacl, acl_sz, ACL_REVISION) &&
           SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE);
}

/* Child mode: reads duplicated handle value from argv[2], verifies GrantedAccess == SYNCHRONIZE & waitability. */
static int run_child(const char *arg_go, const char *arg_shm)
{
    HANDLE hgo = OpenEventA(SYNCHRONIZE, FALSE, arg_go);
    HANDLE hshm = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, arg_shm);
    if (!hgo || !hshm) return 10;
    ULONGLONG *slot = (ULONGLONG *)MapViewOfFile(hshm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
    if (!slot) return 11;
    if (WaitForSingleObject(hgo, 10000) != WAIT_OBJECT_0) return 12;
    HANDLE dup = (HANDLE)(uintptr_t)slot[0];
    DWORD ga = granted_access(dup);
    slot[1] = ga;
    /* Parent holds the mutex initially: WaitForSingleObject(0) must return WAIT_TIMEOUT (proves SYNCHRONIZE works). */
    DWORD wr = WaitForSingleObject(dup, 0);
    slot[2] = wr;
    /* Duplicating SYNCHRONIZE-only empty-DACL mutex to MUTANT_QUERY_STATE must still fail inside child. */
    HANDLE bad = NULL;
    SetLastError(0);
    BOOL widen_ok = DuplicateHandle(GetCurrentProcess(), dup, GetCurrentProcess(), &bad, MUTANT_QUERY_STATE, FALSE, 0);
    slot[3] = widen_ok ? 0 : GetLastError();
    if (bad) CloseHandle(bad);
    CloseHandle(dup);
    UnmapViewOfFile(slot);
    CloseHandle(hshm);
    CloseHandle(hgo);
    return (ga == SYNCHRONIZE && wr == WAIT_TIMEOUT && !widen_ok) ? 0 : 20;
}

static void test_cross_process_dup(BOOL restricted)
{
    HANDLE cur = GetCurrentProcess();
    DWORD pid = GetCurrentProcessId();
    char ev_name[64], shm_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\ww1440_go_%lu_%d", (unsigned long)pid, (int)restricted);
    snprintf(shm_name, sizeof shm_name, "Local\\ww1440_shm_%lu_%d", (unsigned long)pid, (int)restricted);

    /* Low-IL accessible event/shm so restricted child (0x1000) can open them for rendezvous. */
    PSECURITY_DESCRIPTOR low_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", 1, &low_sd, NULL) && low_sd,
          "SDDL low-IL rendezvous");
    SECURITY_ATTRIBUTES low_sa = { sizeof low_sa, low_sd, FALSE };

    HANDLE hgo = CreateEventA(&low_sa, TRUE, FALSE, ev_name);
    HANDLE hshm = CreateFileMappingA(INVALID_HANDLE_VALUE, &low_sa, PAGE_READWRITE, 0, 4096, shm_name);
    ULONGLONG *slot = hshm ? (ULONGLONG *)MapViewOfFile(hshm, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    CHECK(hgo && hshm && slot, "xproc setup restricted=%d", (int)restricted);

    /* Empty-DACL mutex initially owned by parent (models g_alive_mutex; ensures no DACL fallback hides a bug). */
    SECURITY_DESCRIPTOR sd_empty;
    BYTE acl_empty[64];
    CHECK(make_empty_dacl_sd(&sd_empty, acl_empty, sizeof acl_empty), "empty DACL");
    SECURITY_ATTRIBUTES sa_empty = { sizeof sa_empty, &sd_empty, FALSE };
    HANDLE mtx = CreateMutexW(&sa_empty, TRUE, NULL);
    CHECK(mtx != NULL, "CreateMutexW(empty DACL, owned)");

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 192];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" --child %hs %hs", exe, ev_name, shm_name);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL spawned = FALSE;

    if (restricted) {
        HANDLE ptok = NULL, rtok = NULL;
        CHECK(OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &ptok),
              "OpenProcessToken for restricted child");
        if (ptok) {
            CHECK(CreateRestrictedToken(ptok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rtok) && rtok,
                  "CreateRestrictedToken");
            if (rtok) {
                SID_IDENTIFIER_AUTHORITY ml_auth = { { 0, 0, 0, 0, 0, 16 } };
                PSID low_sid = NULL;
                if (AllocateAndInitializeSid(&ml_auth, 1, 0x1000 /* SECURITY_MANDATORY_LOW_RID */,
                                             0, 0, 0, 0, 0, 0, 0, &low_sid)) {
                    TOKEN_MANDATORY_LABEL tml;
                    tml.Label.Sid = low_sid;
                    tml.Label.Attributes = SE_GROUP_INTEGRITY;
                    CHECK(SetTokenInformation(rtok, TokenIntegrityLevel, &tml,
                                              sizeof tml + GetLengthSid(low_sid)),
                          "SetTokenInformation(Low IL 0x1000)");
                    FreeSid(low_sid);
                }
                spawned = CreateProcessAsUserW(rtok, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
                CHECK(spawned, "CreateProcessAsUserW restricted");
                CloseHandle(rtok);
            }
            CloseHandle(ptok);
        }
    } else {
        spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(spawned, "CreateProcessW");
    }

    if (spawned) {
        /* 1. Exact Wuthering Waves / Chromium sandbox call: 0x00100002 on Mutex into child */
        HANDLE child_dup = NULL;
        SetLastError(0);
        BOOL ok = DuplicateHandle(cur, mtx, pi.hProcess, &child_dup, 0x00100002u, FALSE, 0);
        CHECK(ok && child_dup != NULL, "xproc DuplicateHandle(mtx, 0x100002, restricted=%d)", (int)restricted);

        /* 2. Reserved high bits must STILL fail cross-process */
        HANDLE bad_dup = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, mtx, pi.hProcess, &bad_dup, 0x04000000u, FALSE, 0) &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "xproc DuplicateHandle(mtx, reserved 0x04000000, restricted=%d) denied", (int)restricted);

        /* 3. Widening from SYNCHRONIZE-only source handle to MUTANT_QUERY_STATE|0x2 must STILL fail */
        HANDLE mtx_sync = NULL;
        CHECK(DuplicateHandle(cur, mtx, cur, &mtx_sync, SYNCHRONIZE, FALSE, 0) && mtx_sync, "downgrade mtx");
        if (mtx_sync) {
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, mtx_sync, pi.hProcess, &bad_dup, 0x00100003u, FALSE, 0) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "xproc widen SYNCHRONIZE -> 0x100003 (restricted=%d) denied", (int)restricted);
            CloseHandle(mtx_sync);
        }

        if (slot) slot[0] = (ULONGLONG)(uintptr_t)child_dup;
        SetEvent(hgo);
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "child exit wait restricted=%d", (int)restricted);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "child exit code=%lu (restricted=%d ga=%#lx wr=%lu widen_err=%lu)",
              (unsigned long)ec, (int)restricted,
              slot ? (unsigned long)slot[1] : 0ul,
              slot ? (unsigned long)slot[2] : 0ul,
              slot ? (unsigned long)slot[3] : 0ul);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (mtx) { ReleaseMutex(mtx); CloseHandle(mtx); }
    if (slot) UnmapViewOfFile(slot);
    if (hshm) CloseHandle(hshm);
    if (hgo) CloseHandle(hgo);
    if (low_sd) LocalFree(low_sd);
}

int main(int argc, char **argv)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    pNtDuplicateObject = (pNtDuplicateObject_t)(void *)GetProcAddress(ntdll, "NtDuplicateObject");
    if (argc >= 4 && strcmp(argv[1], "--child") == 0)
        return run_child(argv[2], argv[3]);

    HANDLE cur = GetCurrentProcess();
    SECURITY_DESCRIPTOR sd_empty;
    BYTE acl_empty[64];
    CHECK(make_empty_dacl_sd(&sd_empty, acl_empty, sizeof acl_empty), "make_empty_dacl_sd");
    SECURITY_ATTRIBUTES sa_empty = { sizeof sa_empty, &sd_empty, FALSE };

    /* 1. Same-process Mutex (0x00100002, 0x2, reserved bits, ~0u, widening) */
    {
        HANDLE mtx = CreateMutexW(&sa_empty, FALSE, NULL);
        HANDLE d = NULL;
        CHECK(mtx != NULL, "CreateMutexW");
        CHECK(DuplicateHandle(cur, mtx, cur, &d, 0x00100002u, FALSE, 0) && d, "Mutex dup 0x100002");
        if (d) {
            CHECK(granted_access(d) == SYNCHRONIZE, "Mutex 0x100002 GrantedAccess=%#lx", (unsigned long)granted_access(d));
            /* Widening from SYNCHRONIZE-only source handle to MUTANT_QUERY_STATE must STILL fail */
            HANDLE w = NULL;
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, d, cur, &w, MUTANT_QUERY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Mutex widen SYNCHRONIZE -> MUTANT_QUERY_STATE denied");
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, d, cur, &w, 0x00100003u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Mutex widen SYNCHRONIZE -> 0x100003 denied");
            CloseHandle(d);
        }
        CHECK(DuplicateHandle(cur, mtx, cur, &d, 0x00000002u, FALSE, 0) && d, "Mutex dup 0x2");
        if (d) { CHECK(granted_access(d) == 0, "Mutex 0x2 GrantedAccess=%#lx", (unsigned long)granted_access(d)); CloseHandle(d); }

        /* Reserved high bits 0x0CE00000 & ~0u MUST fail */
        static const DWORD bad_masks[] = { 0x00200000u, 0x00400000u, 0x00800000u, 0x04000000u, 0x08000000u, 0x0CE00000u, ~0u };
        for (size_t i = 0; i < sizeof bad_masks / sizeof bad_masks[0]; i++) {
            d = (HANDLE)(uintptr_t)0xDEAD;
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, mtx, cur, &d, bad_masks[i], FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Mutex dup reserved %#lx denied", (unsigned long)bad_masks[i]);
            d = (HANDLE)(uintptr_t)0xDEAD;
            CHECK(pNtDuplicateObject(cur, mtx, cur, &d, bad_masks[i], 0, 0) == (NTSTATUS_)0xC0000022 && d == NULL,
                  "NtDuplicateObject(Mutex, %#lx) == STATUS_ACCESS_DENIED", (unsigned long)bad_masks[i]);
        }
        CloseHandle(mtx);
    }

    /* 2. Event, Semaphore, Timer, Section specific-bit masking + widening denial */
    {
        HANDLE ev = CreateEventW(&sa_empty, TRUE, FALSE, NULL);
        HANDLE sem = CreateSemaphoreW(&sa_empty, 1, 2, NULL);
        HANDLE tmr = CreateWaitableTimerW(&sa_empty, TRUE, NULL);
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        HANDLE d = NULL;

        CHECK(DuplicateHandle(cur, ev, cur, &d, 0x00100004u, FALSE, 0) && d && granted_access(d) == SYNCHRONIZE,
              "Event 0x100004 -> SYNCHRONIZE");
        if (d) {
            HANDLE w = NULL; SetLastError(0);
            CHECK(!DuplicateHandle(cur, d, cur, &w, EVENT_MODIFY_STATE | 0x4u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Event widen SYNCHRONIZE -> EVENT_MODIFY_STATE|0x4 denied");
            CloseHandle(d);
        }
        CHECK(DuplicateHandle(cur, sem, cur, &d, 0x00100004u, FALSE, 0) && d && granted_access(d) == SYNCHRONIZE,
              "Semaphore 0x100004 -> SYNCHRONIZE");
        if (d) {
            HANDLE w = NULL; SetLastError(0);
            CHECK(!DuplicateHandle(cur, d, cur, &w, SEMAPHORE_MODIFY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Semaphore widen denied");
            CloseHandle(d);
        }
        CHECK(DuplicateHandle(cur, tmr, cur, &d, 0x00100004u, FALSE, 0) && d && granted_access(d) == SYNCHRONIZE,
              "Timer 0x100004 -> SYNCHRONIZE");
        if (d) {
            HANDLE w = NULL; SetLastError(0);
            CHECK(!DuplicateHandle(cur, d, cur, &w, TIMER_MODIFY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "Timer widen denied");
            CloseHandle(d);
        }
        CHECK(DuplicateHandle(cur, sec, cur, &d, 0x0012019Fu, FALSE, 0) && d && granted_access(d) == 0x0012001Fu,
              "Section 0x12019F -> 0x12001F");
        if (d) CloseHandle(d);

        CloseHandle(sec); CloseHandle(tmr); CloseHandle(sem); CloseHandle(ev);
    }

    /* 3. File specific-bit masking (0x0200 invalid on File ValidAccessMask 0x001F01FF) + RO widen denial */
    {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"wwd", 0, tfile);
        HANDLE hf = CreateFileW(tfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW RO");
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE d = NULL;
            CHECK(DuplicateHandle(cur, hf, cur, &d, FILE_READ_DATA | SYNCHRONIZE | 0x0200u, FALSE, 0) && d,
                  "File dup FILE_READ_DATA|SYNCHRONIZE|0x200");
            if (d) {
                CHECK(granted_access(d) == (FILE_READ_DATA | SYNCHRONIZE), "File GrantedAccess=%#lx", (unsigned long)granted_access(d));
                CloseHandle(d);
            }
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, hf, cur, &d, FILE_WRITE_DATA | 0x0200u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "File RO widen FILE_WRITE_DATA|0x200 denied");
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, hf, cur, &d, 0x04000000u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "File reserved bit denied");
            CloseHandle(hf);
        }
        DeleteFileW(tfile);
    }

    /* 4. Token specific-bit masking (0x0200 invalid on Token ValidAccessMask 0x001F01FF) + zero-access sentinel parity */
    {
        HANDLE ptok = NULL, dtok = NULL, dup = NULL;
        CHECK(OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_QUERY | WRITE_DAC | READ_CONTROL, &ptok), "OpenProcessToken");
        if (ptok) {
            CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa_empty, SecurityImpersonation, TokenPrimary, &dtok) && dtok,
                  "DuplicateTokenEx empty DACL");
            if (dtok) {
                CHECK(DuplicateHandle(cur, dtok, cur, &dup, TOKEN_QUERY | 0x0200u, FALSE, 0) && dup, "Token dup TOKEN_QUERY|0x200");
                if (dup) {
                    CHECK(granted_access(dup) == TOKEN_QUERY, "Token GrantedAccess=%#lx", (unsigned long)granted_access(dup));
                    CloseHandle(dup); dup = NULL;
                }
                /* Only invalid bit -> masks to 0, NtQueryObject reports 0 (not 0x80000000), and cannot widen back to TOKEN_QUERY */
                CHECK(DuplicateHandle(cur, dtok, cur, &dup, 0x0200u, FALSE, 0) && dup, "Token dup 0x200 -> 0");
                if (dup) {
                    CHECK(granted_access(dup) == 0, "Token zero-access GrantedAccess=%#lx", (unsigned long)granted_access(dup));
                    HANDLE w = NULL; SetLastError(0);
                    CHECK(!DuplicateHandle(cur, dup, cur, &w, TOKEN_QUERY, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                          "Token zero-access cannot widen to TOKEN_QUERY");
                    CloseHandle(dup); dup = NULL;
                }
                SetLastError(0);
                CHECK(!DuplicateHandle(cur, dtok, cur, &dup, 0x04000000u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                      "Token reserved bit denied");
                CloseHandle(dtok);
            }
            CloseHandle(ptok);
        }
    }

    /* 5. Open* (SeAccessCheck) MUST still reject invalid specific bits (unlike ObDuplicateObject) */
    {
        WCHAR mname[64];
        swprintf(mname, 64, L"Local\\ww1440_open_mtx_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE mtx = CreateMutexW(NULL, FALSE, mname);
        CHECK(mtx != NULL, "CreateMutexW named");
        if (mtx) {
            SetLastError(0);
            HANDLE om = OpenMutexW(0x00100002u, FALSE, mname);
            CHECK(!om && GetLastError() == ERROR_ACCESS_DENIED, "OpenMutexW(0x100002) still denied");
            if (om) CloseHandle(om);
            CloseHandle(mtx);
        }
        HANDLE tok = NULL;
        SetLastError(0);
        CHECK(!OpenProcessToken(cur, 0x00000200u, &tok) && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenProcessToken(0x200) still denied");
    }

    /* 6. Cross-process DuplicateHandle(mtx, 0x100002) into normal & restricted Low-IL (0x1000) child */
    test_cross_process_dup(FALSE);
    test_cross_process_dup(TRUE);

    if (g_fail) {
        fprintf(stderr, "TEST_WW_DUP_ACCESS_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WW_DUP_ACCESS_1440 OK\n");
    return 0;
}
