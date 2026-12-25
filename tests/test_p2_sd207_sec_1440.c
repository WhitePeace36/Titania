/*
 * test_p2_sd207_sec_1440: Win11 26100 parity for SD-207 remainder (RUN16 sweep182 & sweep190):
 *   1. SeRelabelPrivilege (LUID 32) enforcement for mandatory labels above caller IL (incl. SYSTEM 0x4000).
 *   2. Mandatory label AI (SE_SACL_AUTO_INHERITED) on created objects, NWNR (NO_WRITE_UP|NO_READ_UP) on
 *      process/thread creation, NO_EXECUTE_UP preservation, and DuplicateTokenEx label retention.
 *   3. Unreadable SD / SACL / DACL / Owner / Group returning ERROR_NOACCESS (998) / STATUS_ACCESS_VIOLATION
 *      (0xC0000005) without raising AV; unreadable SECURITY_ATTRIBUTES* itself raising 0xC0000005 (RUN30).
 *   4. Console handles (CONIN$, CONOUT$, CreateConsoleScreenBuffer): SetKernelObjectSecurity -> 5
 *      (x86 unreadable -> 998), NtSetSecurityObject -> 0xC0000022 (x86 unreadable -> 0xC0000005),
 *      GetKernelObjectSecurity -> 50 (ERROR_NOT_SUPPORTED), NtQuerySecurityObject -> 0xC00000BB.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif
#ifndef SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
#define SYSTEM_MANDATORY_LABEL_NO_WRITE_UP 0x1
#define SYSTEM_MANDATORY_LABEL_NO_READ_UP 0x2
#define SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP 0x4
#endif
#ifndef SEF_AVOID_PRIVILEGE_CHECK
#define SEF_AVOID_PRIVILEGE_CHECK 0x08
#endif

static int g_fails;
static const char *g_cur = "init";
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OATTR;
typedef struct { USHORT Length, Max; WCHAR *Buffer; } USTR;
typedef void *P;
#define NT(f, ...) ((LONG (WINAPI *)(__VA_ARGS__))GetProcAddress(GetModuleHandleA("ntdll"), f))

static BYTE g_everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 };
static BYTE g_lw[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 }; /* S-1-16-4096  LW */
static BYTE g_me[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0 }; /* S-1-16-8192  ME */
static BYTE g_hi[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0 }; /* S-1-16-12288 HI */
static BYTE g_si[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x40, 0, 0 }; /* S-1-16-16384 SI */
static BYTE g_user[80];
static BYTE *g_na; /* PAGE_NOACCESS right behind a readable page */
static WCHAR g_dir[MAX_PATH];
static WCHAR g_self[MAX_PATH];

static jmp_buf g_av_jmp;
static volatile LONG g_av_armed;

static LONG CALLBACK on_fault(EXCEPTION_POINTERS *x)
{
    if (x->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedExchange(&g_av_armed, 0)) longjmp(g_av_jmp, 1);
    printf("FAIL: access violation in %s\nTEST_P2_SD207_SEC_1440 FAILED\n", g_cur);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI noop_thread(void *p) { (void)p; return 0; }

typedef struct {
    SECURITY_DESCRIPTOR sd;
    union { ACL acl; BYTE b[128]; } dacl;
    union { ACL acl; BYTE b[128]; } sacl;
} sd_box;

static void init_label_sd(sd_box *box, BYTE *il_sid, DWORD policy, BOOL add_audit)
{
    memset(box, 0, sizeof *box);
    InitializeSecurityDescriptor(&box->sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(&box->dacl.acl, sizeof box->dacl, ACL_REVISION);
    AddAccessAllowedAce(&box->dacl.acl, ACL_REVISION, GENERIC_ALL, g_everyone);
    SetSecurityDescriptorOwner(&box->sd, g_user, FALSE);
    SetSecurityDescriptorGroup(&box->sd, g_user, FALSE);
    SetSecurityDescriptorDacl(&box->sd, TRUE, &box->dacl.acl, FALSE);
    if (il_sid || add_audit) {
        InitializeAcl(&box->sacl.acl, sizeof box->sacl, ACL_REVISION);
        if (add_audit) AddAuditAccessAce(&box->sacl.acl, ACL_REVISION, GENERIC_ALL, g_everyone, TRUE, TRUE);
        if (il_sid) AddMandatoryAce(&box->sacl.acl, ACL_REVISION, 0, policy, il_sid);
        SetSecurityDescriptorSacl(&box->sd, TRUE, &box->sacl.acl, FALSE);
    }
}

static BOOL set_priv(HANDLE tok, const WCHAR *name, BOOL enable)
{
    TOKEN_PRIVILEGES tp = { 1 };
    if (!LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) return FALSE;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    SetLastError(0);
    return AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
}

static void check_label_readback(HANDLE h, const char *who, DWORD want_mask, const BYTE *want_sid, BOOL want_ai)
{
    BYTE buf[512];
    DWORD need = 0;
    SetLastError(0);
    BOOL ok = GetKernelObjectSecurity(h, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need);
    CHECK(ok, "%s: GetKernelObjectSecurity(LABEL) failed: %lu", who, GetLastError());
    if (!ok) return;
    SECURITY_DESCRIPTOR_CONTROL ctl = 0;
    DWORD rev = 0;
    CHECK(GetSecurityDescriptorControl(buf, &ctl, &rev), "%s: GetSecurityDescriptorControl %lu", who, GetLastError());
    CHECK((ctl & SE_SACL_PRESENT) != 0, "%s: SE_SACL_PRESENT missing (ctl=%#x)", who, ctl);
    CHECK(((ctl & SE_SACL_AUTO_INHERITED) != 0) == (want_ai != 0),
          "%s: SE_SACL_AUTO_INHERITED mismatch (ctl=%#x want_ai=%d)", who, ctl, want_ai);
    BOOL present = FALSE, def = FALSE;
    PACL sacl = NULL;
    CHECK(GetSecurityDescriptorSacl(buf, &present, &sacl, &def) && present && sacl && sacl->AceCount == 1,
          "%s: SACL count=%u present=%d", who, sacl ? sacl->AceCount : 999u, present);
    if (!present || !sacl || sacl->AceCount != 1) return;
    void *acep = NULL;
    CHECK(GetAce(sacl, 0, &acep) && acep, "%s: GetAce failed", who);
    if (!acep) return;
    BYTE *a = (BYTE *)acep;
    DWORD mask = 0;
    memcpy(&mask, a + 4, 4);
    CHECK(a[0] == 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */, "%s: ace type=%#x", who, a[0]);
    CHECK(mask == want_mask, "%s: ace mask=%#lx want=%#lx", who, (unsigned long)mask, (unsigned long)want_mask);
    CHECK(EqualSid(a + 8, (PSID)want_sid), "%s: label SID mismatch", who);
    if (want_mask == SYSTEM_MANDATORY_LABEL_NO_WRITE_UP && want_sid == g_lw && want_ai) {
        char *sddl = NULL;
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(buf, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, &sddl, NULL) && sddl,
              "%s: ConvertSDToString %lu", who, GetLastError());
        if (sddl) {
            CHECK(strcmp(sddl, "S:AI(ML;;NW;;;LW)") == 0, "%s: sddl='%s' want='S:AI(ML;;NW;;;LW)'", who, sddl);
            LocalFree(sddl);
        }
    }
}

/* ---- 1. SeRelabelPrivilege (LUID 32) enforcement & 2. Label AI / NWNR flags ---- */
static void test_relabel_and_label_flags(void)
{
    g_cur = "test_relabel_and_label_flags";
    LUID relabel_luid = { 0, 0 };
    CHECK(LookupPrivilegeValueW(NULL, L"SeRelabelPrivilege", &relabel_luid) && relabel_luid.LowPart == 32 && relabel_luid.HighPart == 0,
          "LookupPrivilegeValueW(SeRelabelPrivilege) -> %lu:%ld", relabel_luid.LowPart, relabel_luid.HighPart);

    HANDLE proc_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok), "OpenProcessToken %lu", GetLastError());

    /* Elevated admin does NOT hold SeRelabelPrivilege */
    {
        TOKEN_PRIVILEGES tp = { 1 };
        tp.Privileges[0].Luid = relabel_luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(0);
        CHECK(AdjustTokenPrivileges(proc_tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_NOT_ALL_ASSIGNED,
              "SeRelabelPrivilege unexpectedly assigned: %lu", GetLastError());
    }

    sd_box b_lw, b_me, b_hi, b_si, b_lwaud, b_aud, b_nwnrnx, b_ai;
    init_label_sd(&b_lw, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    init_label_sd(&b_me, g_me, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    init_label_sd(&b_hi, g_hi, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    init_label_sd(&b_si, g_si, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    init_label_sd(&b_lwaud, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, TRUE);
    init_label_sd(&b_aud, NULL, 0, TRUE);
    init_label_sd(&b_nwnrnx, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP | SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP, FALSE);
    init_label_sd(&b_ai, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    b_ai.sd.Control |= SE_SACL_AUTO_INHERITED;

    SECURITY_ATTRIBUTES sa_lw = { sizeof sa_lw, &b_lw.sd, FALSE };
    SECURITY_ATTRIBUTES sa_me = { sizeof sa_me, &b_me.sd, FALSE };
    SECURITY_ATTRIBUTES sa_hi = { sizeof sa_hi, &b_hi.sd, FALSE };
    SECURITY_ATTRIBUTES sa_si = { sizeof sa_si, &b_si.sd, FALSE };
    SECURITY_ATTRIBUTES sa_lwaud = { sizeof sa_lwaud, &b_lwaud.sd, FALSE };
    SECURITY_ATTRIBUTES sa_aud = { sizeof sa_aud, &b_aud.sd, FALSE };
    SECURITY_ATTRIBUTES sa_nwnrnx = { sizeof sa_nwnrnx, &b_nwnrnx.sd, FALSE };

    /* 1a. Creation with LW/ME/HI succeeds & reads back S:AI(ML;;NW;;;*) (or NWNR for proc/thread); SI fails 1314 even with SeSecurityPrivilege */
    DWORD pid = GetCurrentProcessId();
    for (int sec_priv = 0; sec_priv < 2; sec_priv++) {
        if (sec_priv) CHECK(set_priv(proc_tok, L"SeSecurityPrivilege", TRUE), "enable SeSecurityPrivilege");

        /* Win32 kernel object creators */
        HANDLE h = NULL;
        if (!sec_priv) {
            /* LW/ME/HI succeed + AI readback */
            h = CreateEventW(&sa_lw, TRUE, FALSE, NULL);
            CHECK(h != NULL, "CreateEventW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateEventW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            h = CreateEventW(&sa_me, TRUE, FALSE, NULL);
            CHECK(h != NULL, "CreateEventW(ME): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateEventW.ME", 1, g_me, TRUE); CloseHandle(h); }

            h = CreateEventW(&sa_hi, TRUE, FALSE, NULL);
            CHECK(h != NULL, "CreateEventW(HI): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateEventW.HI", 1, g_hi, TRUE); CloseHandle(h); }

            h = CreateEventW(&sa_nwnrnx, TRUE, FALSE, NULL);
            CHECK(h != NULL, "CreateEventW(NWNRNX): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateEventW.NWNRNX", 7, g_lw, TRUE); CloseHandle(h); }

            h = CreateMutexW(&sa_lw, FALSE, NULL);
            CHECK(h != NULL, "CreateMutexW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateMutexW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            h = CreateSemaphoreW(&sa_lw, 1, 2, NULL);
            CHECK(h != NULL, "CreateSemaphoreW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateSemaphoreW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            h = CreateWaitableTimerW(&sa_lw, TRUE, NULL);
            CHECK(h != NULL, "CreateWaitableTimerW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateWaitableTimerW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            h = CreateJobObjectW(&sa_lw, NULL);
            CHECK(h != NULL, "CreateJobObjectW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateJobObjectW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            h = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_lw, PAGE_READWRITE, 0, 4096, NULL);
            CHECK(h != NULL, "CreateFileMappingW(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "CreateFileMappingW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            WCHAR ppath[MAX_PATH];
            wsprintfW(ppath, L"%ssd207_lbl.txt", g_dir);
            h = CreateFileW(ppath, GENERIC_READ | GENERIC_WRITE | DELETE, 7, &sa_lw, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(LW): %lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) { check_label_readback(h, "CreateFileW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            WCHAR pname[96];
            wsprintfW(pname, L"\\\\.\\pipe\\sd207_lbl_%lu", pid);
            h = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, &sa_lw);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateNamedPipeW(LW): %lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) { check_label_readback(h, "CreateNamedPipeW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            wsprintfW(pname, L"\\\\.\\mailslot\\sd207_lbl_%lu", pid);
            h = CreateMailslotW(pname, 0, 0, &sa_lw);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateMailslotW(LW): %lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) { check_label_readback(h, "CreateMailslotW.LW", 1, g_lw, TRUE); CloseHandle(h); }

            /* DuplicateTokenEx keeps explicit LW label (not overwritten by process HI!) */
            h = NULL;
            CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, &sa_lw, SecurityImpersonation, TokenPrimary, &h) && h,
                  "DuplicateTokenEx(LW): %lu", GetLastError());
            if (h) { check_label_readback(h, "DuplicateTokenEx.LW", 1, g_lw, TRUE); CloseHandle(h); }

            /* CreateThread / CreateProcessW / RtlCreateUserThread: NW -> NWNR (mask 3) + AI */
            h = CreateThread(&sa_lw, 0, noop_thread, NULL, 0, NULL);
            CHECK(h != NULL, "CreateThread(LW): %lu", GetLastError());
            if (h) {
                check_label_readback(h, "CreateThread.LW", SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP, g_lw, TRUE);
                WaitForSingleObject(h, 5000);
                CloseHandle(h);
            }

            STARTUPINFOW si_p = { sizeof si_p };
            PROCESS_INFORMATION pi = { 0 };
            CHECK(CreateProcessW(g_self, NULL, &sa_lw, &sa_lw, FALSE, CREATE_SUSPENDED, NULL, NULL, &si_p, &pi),
                  "CreateProcessW(LW): %lu", GetLastError());
            if (pi.hProcess) {
                check_label_readback(pi.hProcess, "CreateProcessW.proc.LW", SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP, g_lw, TRUE);
                check_label_readback(pi.hThread, "CreateProcessW.thr.LW", SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP, g_lw, TRUE);
                TerminateProcess(pi.hProcess, 0);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }

            /* RtlCreateUserThread(LW) -> NWNR + AI */
            {
                HANDLE th = NULL;
                struct { P u1, u2; } cid = { 0, 0 };
                LONG st = NT("RtlCreateUserThread", HANDLE, P, BOOLEAN, ULONG, SIZE_T, SIZE_T, P, P, P, P)(
                    GetCurrentProcess(), &b_lw.sd, TRUE, 0, 0, 0, (P)noop_thread, NULL, &th, &cid);
                CHECK(st == 0 && th != NULL, "RtlCreateUserThread(LW): %#lx", st);
                if (th) {
                    check_label_readback(th, "RtlCreateUserThread.LW", SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP, g_lw, TRUE);
                    ResumeThread(th);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                }
            }

            /* NT creators(LW) -> S:AI(ML;;NW;;;LW) */
            {
                OATTR oa = { sizeof oa, NULL, NULL, 0, &b_lw.sd, NULL };
                LARGE_INTEGER sz = { .QuadPart = 4096 };
                HANDLE nh = NULL;
                CHECK(NT("NtCreateEvent", P, DWORD, P, int, BOOLEAN)(&nh, EVENT_ALL_ACCESS, &oa, 0, 0) == 0 && nh, "NtCreateEvent(LW)");
                if (nh) { check_label_readback(nh, "NtCreateEvent.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateSection", P, DWORD, P, P, ULONG, ULONG, HANDLE)(&nh, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && nh, "NtCreateSection(LW)");
                if (nh) { check_label_readback(nh, "NtCreateSection.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateMutant", P, DWORD, P, BOOLEAN)(&nh, MUTANT_ALL_ACCESS, &oa, 0) == 0 && nh, "NtCreateMutant(LW)");
                if (nh) { check_label_readback(nh, "NtCreateMutant.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateSemaphore", P, DWORD, P, LONG, LONG)(&nh, SEMAPHORE_ALL_ACCESS, &oa, 1, 2) == 0 && nh, "NtCreateSemaphore(LW)");
                if (nh) { check_label_readback(nh, "NtCreateSemaphore.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateTimer", P, DWORD, P, int)(&nh, TIMER_ALL_ACCESS, &oa, 0) == 0 && nh, "NtCreateTimer(LW)");
                if (nh) { check_label_readback(nh, "NtCreateTimer.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateJobObject", P, DWORD, P)(&nh, JOB_OBJECT_ALL_ACCESS, &oa) == 0 && nh, "NtCreateJobObject(LW)");
                if (nh) { check_label_readback(nh, "NtCreateJobObject.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateIoCompletion", P, DWORD, P, ULONG)(&nh, 0x1F0003, &oa, 0) == 0 && nh, "NtCreateIoCompletion(LW)");
                if (nh) { check_label_readback(nh, "NtCreateIoCompletion.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateKeyedEvent", P, DWORD, P, ULONG)(&nh, 0xF0003, &oa, 0) == 0 && nh, "NtCreateKeyedEvent(LW)");
                if (nh) { check_label_readback(nh, "NtCreateKeyedEvent.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                CHECK(NT("NtCreateDirectoryObject", P, DWORD, P)(&nh, 0xF000F, &oa) == 0 && nh, "NtCreateDirectoryObject(LW)");
                if (nh) { check_label_readback(nh, "NtCreateDirectoryObject.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
                USTR to = { 16, 18, (WCHAR *)L"\\Sess\\xy" };
                CHECK(NT("NtCreateSymbolicLinkObject", P, DWORD, P, P)(&nh, 0xF0001, &oa, &to) == 0 && nh, "NtCreateSymbolicLinkObject(LW)");
                if (nh) { check_label_readback(nh, "NtCreateSymbolicLinkObject.LW", 1, g_lw, TRUE); CloseHandle(nh); nh = NULL; }
            }

            /* RegCreateKeyExW(LW) -> S:AI(ML;;NW;;;LW) */
            {
                WCHAR ksub[96];
                wsprintfW(ksub, L"Software\\sd207_lbl_%lu", pid);
                HKEY hk = NULL;
                DWORD disp = 0;
                CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, ksub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa_lw, &hk, &disp) == 0 && hk,
                      "RegCreateKeyExW(LW)");
                if (hk) {
                    BYTE buf[512]; DWORD sz = sizeof buf;
                    CHECK(RegGetKeySecurity(hk, LABEL_SECURITY_INFORMATION, buf, &sz) == 0, "RegGetKeySecurity(LABEL)");
                    SECURITY_DESCRIPTOR_CONTROL ctl = 0; DWORD rev = 0;
                    CHECK(GetSecurityDescriptorControl(buf, &ctl, &rev) && (ctl & SE_SACL_AUTO_INHERITED),
                          "RegCreateKeyExW(LW) missing AI (ctl=%#x)", ctl);
                    char *sddl = NULL;
                    CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(buf, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, &sddl, NULL) && sddl &&
                          strcmp(sddl, "S:AI(ML;;NW;;;LW)") == 0, "RegCreateKeyExW(LW) sddl='%s'", sddl ? sddl : "(null)");
                    if (sddl) LocalFree(sddl);
                    RegCloseKey(hk);
                    RegDeleteKeyW(HKEY_CURRENT_USER, ksub);
                }
            }
        } else {
            /* With SeSecurityPrivilege ON: audit-only SACL has NO AI; label+audit HAS AI */
            WCHAR ksub[96];
            wsprintfW(ksub, L"Software\\sd207_aud_%lu", pid);
            HKEY hk = NULL;
            CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, ksub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, &sa_aud, &hk, NULL) == 0 && hk,
                  "RegCreateKeyExW(audit, SeSec ON)");
            if (hk) {
                BYTE buf[512]; DWORD sz = sizeof buf;
                CHECK(RegGetKeySecurity(hk, SACL_SECURITY_INFORMATION, buf, &sz) == 0, "RegGetKeySecurity(SACL)");
                SECURITY_DESCRIPTOR_CONTROL ctl = 0; DWORD rev = 0;
                CHECK(GetSecurityDescriptorControl(buf, &ctl, &rev) && !(ctl & SE_SACL_AUTO_INHERITED),
                      "RegCreateKeyExW(audit-only) unexpectedly set AI (ctl=%#x)", ctl);
                RegCloseKey(hk);
                RegDeleteKeyW(HKEY_CURRENT_USER, ksub);
            }
            wsprintfW(ksub, L"Software\\sd207_lwaud_%lu", pid);
            CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, ksub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, &sa_lwaud, &hk, NULL) == 0 && hk,
                  "RegCreateKeyExW(label+audit, SeSec ON)");
            if (hk) {
                BYTE buf[512]; DWORD sz = sizeof buf;
                CHECK(RegGetKeySecurity(hk, SACL_SECURITY_INFORMATION, buf, &sz) == 0, "RegGetKeySecurity(SACL lwaud)");
                SECURITY_DESCRIPTOR_CONTROL ctl = 0; DWORD rev = 0;
                CHECK(GetSecurityDescriptorControl(buf, &ctl, &rev) && (ctl & SE_SACL_AUTO_INHERITED),
                      "RegCreateKeyExW(label+audit) missing AI (ctl=%#x)", ctl);
                RegCloseKey(hk);
                RegDeleteKeyW(HKEY_CURRENT_USER, ksub);
            }
        }

        /* label_system MUST fail with 1314 / 0xC0000061 both WITHOUT and WITH SeSecurityPrivilege */
        const char *tag = sec_priv ? "SeSec_ON" : "SeSec_OFF";
        SetLastError(0); h = CreateEventW(&sa_si, TRUE, FALSE, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateEventW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateMutexW(&sa_si, FALSE, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateMutexW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateSemaphoreW(&sa_si, 1, 2, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateSemaphoreW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateWaitableTimerW(&sa_si, TRUE, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateWaitableTimerW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateJobObjectW(&sa_si, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateJobObjectW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_si, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateFileMappingW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        SetLastError(0); h = CreateThread(&sa_si, 0, noop_thread, NULL, 0, NULL);
        CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateThread(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) { WaitForSingleObject(h, 5000); CloseHandle(h); }

        {
            STARTUPINFOW si_p = { sizeof si_p };
            PROCESS_INFORMATION pi = { 0 };
            SetLastError(0);
            BOOL ok = CreateProcessW(g_self, NULL, &sa_si, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si_p, &pi);
            CHECK(!ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateProcessW(SI, %s): ok=%d err=%lu", tag, ok, GetLastError());
            if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }

        h = NULL; SetLastError(0);
        CHECK(!DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, &sa_si, SecurityImpersonation, TokenPrimary, &h) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "DuplicateTokenEx(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
        if (h) CloseHandle(h);

        {
            WCHAR fp[MAX_PATH];
            wsprintfW(fp, L"%ssd207_si_%d.txt", g_dir, sec_priv);
            SetLastError(0);
            h = CreateFileW(fp, GENERIC_WRITE, 7, &sa_si, CREATE_ALWAYS, 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && GetFileAttributesW(fp) == INVALID_FILE_ATTRIBUTES,
                  "CreateFileW(SI, %s): h=%p err=%lu", tag, (void *)h, GetLastError());
            if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); DeleteFileW(fp); }

            wsprintfW(fp, L"%ssd207_sidir_%d", g_dir, sec_priv);
            SetLastError(0);
            BOOL ok = CreateDirectoryW(fp, &sa_si);
            CHECK(!ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateDirectoryW(SI, %s): ok=%d err=%lu", tag, ok, GetLastError());
            if (ok) RemoveDirectoryW(fp);
        }

        {
            WCHAR pn[96];
            wsprintfW(pn, L"\\\\.\\pipe\\sd207_si_%lu_%d", pid, sec_priv);
            SetLastError(0);
            h = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, &sa_si);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateNamedPipeW(SI, %s): err=%lu", tag, GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

            wsprintfW(pn, L"\\\\.\\mailslot\\sd207_si_%lu_%d", pid, sec_priv);
            SetLastError(0);
            h = CreateMailslotW(pn, 0, 0, &sa_si);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateMailslotW(SI, %s): err=%lu", tag, GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }

        /* NT creators with SI -> 0xC0000061 */
        {
            OATTR oa = { sizeof oa, NULL, NULL, 0, &b_si.sd, NULL };
            LARGE_INTEGER sz = { .QuadPart = 4096 };
            HANDLE nh = NULL;
            LONG st;
            st = NT("NtCreateEvent", P, DWORD, P, int, BOOLEAN)(&nh, EVENT_ALL_ACCESS, &oa, 0, 0);
            CHECK(st == (LONG)0xC0000061 && !nh, "NtCreateEvent(SI, %s): %#lx", tag, st);
            if (nh) { CloseHandle(nh); nh = NULL; }
            st = NT("NtCreateSection", P, DWORD, P, P, ULONG, ULONG, HANDLE)(&nh, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
            CHECK(st == (LONG)0xC0000061 && !nh, "NtCreateSection(SI, %s): %#lx", tag, st);
            if (nh) { CloseHandle(nh); nh = NULL; }
            st = NT("NtCreateDebugObject", P, DWORD, P, ULONG)(&nh, 0x1F000F, &oa, 0);
            CHECK(st == (LONG)0xC0000061 && !nh, "NtCreateDebugObject(SI, %s): %#lx", tag, st);
            if (nh) { CloseHandle(nh); nh = NULL; }
            st = NT("NtDuplicateToken", HANDLE, DWORD, P, BOOLEAN, int, P)(proc_tok, TOKEN_ALL_ACCESS, &oa, 0, TokenPrimary, &nh);
            CHECK(st == (LONG)0xC0000061 && !nh, "NtDuplicateToken(SI, %s): %#lx", tag, st);
            if (nh) { CloseHandle(nh); nh = NULL; }
            struct { P u1, u2; } cid = { 0, 0 };
            st = NT("RtlCreateUserThread", HANDLE, P, BOOLEAN, ULONG, SIZE_T, SIZE_T, P, P, P, P)(
                GetCurrentProcess(), &b_si.sd, TRUE, 0, 0, 0, (P)noop_thread, NULL, &nh, &cid);
            CHECK(st == (LONG)0xC0000061 && !nh, "RtlCreateUserThread(SI, %s): %#lx", tag, st);
            if (nh) { TerminateThread(nh, 0); CloseHandle(nh); nh = NULL; }
        }

        /* label_low_and_audit: fails 1314 when SeSec OFF, succeeds when SeSec ON */
        SetLastError(0);
        h = CreateEventW(&sa_lwaud, TRUE, FALSE, NULL);
        if (!sec_priv) CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "CreateEventW(lwaud, OFF): h=%p err=%lu", (void *)h, GetLastError());
        else CHECK(h != NULL, "CreateEventW(lwaud, ON): err=%lu", GetLastError());
        if (h) CloseHandle(h);

        /* RegCreateKeyExW with SI -> 1314, hk=NULL, disp=2 (both SeSec OFF & ON; key not created);
         * with label_low_and_audit -> 5, hk=NULL, disp=77 (SeSec OFF), 0, hk!=NULL, disp=1 (SeSec ON) (sweep190) */
        {
            WCHAR sub[96];
            wsprintfW(sub, L"Software\\TitaniaTestSD207_%lu_%d_si", pid, sec_priv);
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
            HKEY hk = (HKEY)(ULONG_PTR)0x1234;
            DWORD disp = 77;
            LONG rr = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, &sa_si, &hk, &disp);
            CHECK(rr == ERROR_PRIVILEGE_NOT_HELD && hk == NULL && disp == REG_OPENED_EXISTING_KEY,
                  "RegCreateKeyExW(SI, %s): r=%ld hk=%p disp=%lu", tag, rr, (void *)hk, disp);
            if (hk && hk != (HKEY)(ULONG_PTR)0x1234) RegCloseKey(hk);
            HKEY probe = NULL;
            CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &probe) == ERROR_FILE_NOT_FOUND,
                  "RegCreateKeyExW(SI, %s) must not create key", tag);
            if (probe) { RegCloseKey(probe); RegDeleteKeyW(HKEY_CURRENT_USER, sub); }

            wsprintfW(sub, L"Software\\TitaniaTestSD207_%lu_%d_lwaud", pid, sec_priv);
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
            hk = (HKEY)(ULONG_PTR)0x1234;
            disp = 77;
            rr = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, &sa_lwaud, &hk, &disp);
            if (!sec_priv) {
                CHECK(rr == ERROR_ACCESS_DENIED && hk == NULL && disp == 77,
                      "RegCreateKeyExW(lwaud, OFF): r=%ld hk=%p disp=%lu", rr, (void *)hk, disp);
            } else {
                CHECK(rr == ERROR_SUCCESS && hk != NULL && disp == REG_CREATED_NEW_KEY,
                      "RegCreateKeyExW(lwaud, ON): r=%ld hk=%p disp=%lu", rr, (void *)hk, disp);
            }
            if (hk && hk != (HKEY)(ULONG_PTR)0x1234) RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        }

        /* SetKernelObjectSecurity / SetFileSecurityW / NtSetSecurityObject with SI -> 1314 / 0xC0000061 */
        {
            HANDLE ev = CreateEventW(&sa_lw, TRUE, FALSE, NULL);
            CHECK(ev != NULL, "ev for set SI");
            if (ev) {
                SetLastError(0);
                CHECK(!SetKernelObjectSecurity(ev, LABEL_SECURITY_INFORMATION, &b_si.sd) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
                      "SetKernelObjectSecurity(SI, %s): %lu", tag, GetLastError());
                LONG st = NT("NtSetSecurityObject", HANDLE, DWORD, P)(ev, LABEL_SECURITY_INFORMATION, &b_si.sd);
                CHECK(st == (LONG)0xC0000061, "NtSetSecurityObject(SI, %s): %#lx", tag, st);
                CHECK(SetSecurityInfo(ev, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &b_si.sacl.acl) == ERROR_PRIVILEGE_NOT_HELD,
                      "SetSecurityInfo(SI, %s)", tag);
                CloseHandle(ev);
            }
            WCHAR fp[MAX_PATH];
            wsprintfW(fp, L"%ssd207_setsi_%d.txt", g_dir, sec_priv);
            HANDLE f = CreateFileW(fp, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                CloseHandle(f);
                SetLastError(0);
                CHECK(!SetFileSecurityW(fp, LABEL_SECURITY_INFORMATION, &b_si.sd) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
                      "SetFileSecurityW(SI, %s): %lu", tag, GetLastError());
                DeleteFileW(fp);
            }
        }
    }
    set_priv(proc_tok, L"SeSecurityPrivilege", FALSE);

    /* SetKernelObjectSecurity(LABEL) clears SE_SACL_AUTO_INHERITED (Win11 / Wine test_token_label) even if input SD has AI */
    {
        HANDLE ev = CreateEventW(&sa_lw, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "ev for AI toggle");
        if (ev) {
            check_label_readback(ev, "CreateEventW.has_AI_before_set", 1, g_lw, TRUE);
            CHECK(SetKernelObjectSecurity(ev, LABEL_SECURITY_INFORMATION, &b_ai.sd), "SetKernelObjectSecurity(LW with AI): %lu", GetLastError());
            check_label_readback(ev, "SetKernelObjectSecurity.clears_AI", 1, g_lw, FALSE);
            CloseHandle(ev);
        }
    }

    /* Lowered caller IL (Low 0x1000): creating with ME/HI fails 1314, LW succeeds */
    {
        HANDLE low_tok = NULL;
        CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_tok), "dup low_tok");
        if (low_tok) {
            TOKEN_MANDATORY_LABEL tml = { { g_lw, SE_GROUP_INTEGRITY } };
            CHECK(SetTokenInformation(low_tok, TokenIntegrityLevel, &tml, sizeof tml), "set low IL: %lu", GetLastError());
            CHECK(ImpersonateLoggedOnUser(low_tok), "ImpersonateLoggedOnUser low: %lu", GetLastError());
            HANDLE h = CreateEventW(&sa_lw, TRUE, FALSE, NULL);
            CHECK(h != NULL, "low-IL CreateEventW(LW): %lu", GetLastError());
            if (h) CloseHandle(h);
            SetLastError(0);
            h = CreateEventW(&sa_me, TRUE, FALSE, NULL);
            CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "low-IL CreateEventW(ME): h=%p err=%lu", (void *)h, GetLastError());
            if (h) CloseHandle(h);
            SetLastError(0);
            h = CreateEventW(&sa_hi, TRUE, FALSE, NULL);
            CHECK(!h && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "low-IL CreateEventW(HI): h=%p err=%lu", (void *)h, GetLastError());
            if (h) CloseHandle(h);
            RevertToSelf();
            CloseHandle(low_tok);
        }
    }

    /* CreatePrivateObjectSecurityEx with label_system: 1314 without SEF_AVOID_PRIVILEGE_CHECK, succeeds with it */
    {
        GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PSECURITY_DESCRIPTOR out = NULL;
        SetLastError(0);
        CHECK(!CreatePrivateObjectSecurityEx(NULL, &b_si.sd, &out, NULL, FALSE, 0, proc_tok, &gm) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && !out,
              "CreatePrivateObjectSecurityEx(SI): %lu", GetLastError());
        CHECK(CreatePrivateObjectSecurityEx(NULL, &b_si.sd, &out, NULL, FALSE, SEF_AVOID_PRIVILEGE_CHECK, proc_tok, &gm) && out,
              "CreatePrivateObjectSecurityEx(SI, AVOID_PRIV): %lu", GetLastError());
        if (out) DestroyPrivateObjectSecurity(&out);
    }

    CloseHandle(proc_tok);
}

/* ---- 3. Unreadable SA / SD / SACL returning 998 / 0xC0000005 without raising AV ---- */
static void test_unreadable_sd_998(void)
{
    g_cur = "test_unreadable_sd_998";
    HANDLE proc_tok = NULL, imp_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok) &&
          DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp_tok), "tokens");

    sd_box b_sacl_na, b_dacl_na, b_owner_na, b_group_na;
    init_label_sd(&b_sacl_na, NULL, 0, FALSE);
    b_sacl_na.sd.Control |= SE_SACL_PRESENT;
    b_sacl_na.sd.Sacl = (PACL)(g_na + 16);

    init_label_sd(&b_dacl_na, NULL, 0, FALSE);
    b_dacl_na.sd.Dacl = (PACL)(g_na + 16);

    init_label_sd(&b_owner_na, NULL, 0, FALSE);
    b_owner_na.sd.Owner = g_na + 16;

    init_label_sd(&b_group_na, NULL, 0, FALSE);
    b_group_na.sd.Group = g_na + 16;

    SECURITY_ATTRIBUTES sa_sd_na = { sizeof sa_sd_na, g_na + 16, FALSE };
    memcpy(g_na - 8, &b_sacl_na.sd, 8);
    SECURITY_ATTRIBUTES sa_sd_half = { sizeof sa_sd_half, g_na - 8, FALSE };
    SECURITY_ATTRIBUTES sa_sacl_na = { sizeof sa_sacl_na, &b_sacl_na.sd, FALSE };
    SECURITY_ATTRIBUTES sa_dacl_na = { sizeof sa_dacl_na, &b_dacl_na.sd, FALSE };
    SECURITY_ATTRIBUTES sa_owner_na = { sizeof sa_owner_na, &b_owner_na.sd, FALSE };
    SECURITY_ATTRIBUTES sa_group_na = { sizeof sa_group_na, &b_group_na.sd, FALSE };
    SECURITY_ATTRIBUTES *sa_bad[6] = {
        &sa_sd_na, &sa_sd_half, &sa_sacl_na, &sa_dacl_na, &sa_owner_na, &sa_group_na,
    };
    const char *sa_names[6] = { "SD_na", "SD_half", "SACL_na", "DACL_na", "Owner_na", "Group_na" };
    const BOOL con = AllocConsole();

    for (int i = 0; i < 6; i++) {
        SECURITY_ATTRIBUTES *sa = sa_bad[i];
        HANDLE h = NULL;
        WCHAR p[MAX_PATH];

        g_cur = "CreateEventW"; SetLastError(0); h = CreateEventW(sa, TRUE, FALSE, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateEventW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateMutexW"; SetLastError(0); h = CreateMutexW(sa, FALSE, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateMutexW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateSemaphoreW"; SetLastError(0); h = CreateSemaphoreW(sa, 1, 2, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateSemaphoreW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateWaitableTimerW"; SetLastError(0); h = CreateWaitableTimerW(sa, TRUE, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateWaitableTimerW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateJobObjectW"; SetLastError(0); h = CreateJobObjectW(sa, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateJobObjectW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateFileMappingW"; SetLastError(0); h = CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateFileMappingW(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateThread"; SetLastError(0); h = CreateThread(sa, 0, noop_thread, NULL, 0, NULL);
        CHECK(!h && GetLastError() == ERROR_NOACCESS, "CreateThread(%s): %lu", sa_names[i], GetLastError());
        if (h) { WaitForSingleObject(h, 5000); CloseHandle(h); }

        g_cur = "CreateProcessW";
        {
            STARTUPINFOW si_p = { sizeof si_p };
            PROCESS_INFORMATION pi = { 0 };
            SetLastError(0);
            BOOL ok = CreateProcessW(g_self, NULL, sa, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si_p, &pi);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "CreateProcessW(%s): %lu", sa_names[i], GetLastError());
            if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }

        g_cur = "DuplicateTokenEx"; h = NULL; SetLastError(0);
        CHECK(!DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, sa, SecurityImpersonation, TokenPrimary, &h) && GetLastError() == ERROR_NOACCESS,
              "DuplicateTokenEx(%s): %lu", sa_names[i], GetLastError());
        if (h) CloseHandle(h);

        g_cur = "CreateFileW"; wsprintfW(p, L"%ssd207_na_%d.txt", g_dir, i); SetLastError(0);
        h = CreateFileW(p, GENERIC_WRITE, 7, sa, CREATE_ALWAYS, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateFileW(%s): %lu", sa_names[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); DeleteFileW(p); }

        g_cur = "CreateDirectoryW"; wsprintfW(p, L"%ssd207_nadir_%d", g_dir, i); SetLastError(0);
        BOOL dok = CreateDirectoryW(p, sa);
        CHECK(!dok && GetLastError() == ERROR_NOACCESS, "CreateDirectoryW(%s): %lu", sa_names[i], GetLastError());
        if (dok) RemoveDirectoryW(p);

        g_cur = "CreateNamedPipeW"; wsprintfW(p, L"\\\\.\\pipe\\sd207_na_%lu_%d", GetCurrentProcessId(), i); SetLastError(0);
        h = CreateNamedPipeW(p, PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, sa);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateNamedPipeW(%s): %lu", sa_names[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        g_cur = "CreateMailslotW"; wsprintfW(p, L"\\\\.\\mailslot\\sd207_na_%lu_%d", GetCurrentProcessId(), i); SetLastError(0);
        h = CreateMailslotW(p, 0, 0, sa);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateMailslotW(%s): %lu", sa_names[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        g_cur = "CreateConsoleScreenBuffer"; SetLastError(0);
        h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, sa, CONSOLE_TEXTMODE_BUFFER, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateConsoleScreenBuffer(%s): %lu", sa_names[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        g_cur = "CreateDesktopW"; wsprintfW(p, L"sd207_desk_%lu_%d", GetCurrentProcessId(), i); SetLastError(0);
        HDESK dk = CreateDesktopW(p, NULL, NULL, 0, GENERIC_ALL, sa);
        CHECK(!dk && GetLastError() == ERROR_NOACCESS, "CreateDesktopW(%s): %lu", sa_names[i], GetLastError());
        if (dk) CloseDesktop(dk);

        g_cur = "CreatePrivateNamespaceW";
        {
            wsprintfW(p, L"sd207_pns_%lu_%d", GetCurrentProcessId(), i);
            HANDLE bd = CreateBoundaryDescriptorW(p, 0);
            if (bd && AddSIDToBoundaryDescriptor(&bd, g_everyone)) {
                SetLastError(0);
                HANDLE ns = CreatePrivateNamespaceW(sa, bd, p);
                CHECK(!ns && GetLastError() == ERROR_NOACCESS, "CreatePrivateNamespaceW(%s): %lu", sa_names[i], GetLastError());
                if (ns) ClosePrivateNamespace(ns, 0);
            }
            if (bd) DeleteBoundaryDescriptor(bd);
        }
    }

    /* Half-unreadable SD on CreateEventW + AccessCheck family + SetKernelObjectSecurity + IsValid* */
    g_cur = "CreateEventW.SD_half";
    SetLastError(0);
    HANDLE ev0 = CreateEventW(&sa_sd_half, TRUE, FALSE, NULL);
    CHECK(!ev0 && GetLastError() == ERROR_NOACCESS, "CreateEventW(SD_half): %lu", GetLastError());
    if (ev0) CloseHandle(ev0);

    {
        GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        BYTE ps[256]; DWORD pl = sizeof ps, g = 0x5A5A5A5A; BOOL st = 0x5A;
        g_cur = "AccessCheck.SACL_na"; SetLastError(0);
        CHECK(!AccessCheck(&b_sacl_na.sd, imp_tok, FILE_READ_DATA, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st) &&
              GetLastError() == ERROR_NOACCESS && g == 0x5A5A5A5A && st == 0x5A, "AccessCheck(SACL_na): %lu", GetLastError());

        g_cur = "AccessCheckByType.SACL_na"; pl = sizeof ps; SetLastError(0);
        CHECK(!AccessCheckByType(&b_sacl_na.sd, NULL, imp_tok, FILE_READ_DATA, NULL, 0, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st) &&
              GetLastError() == ERROR_NOACCESS, "AccessCheckByType(SACL_na): %lu", GetLastError());

        g_cur = "AccessCheckByTypeResultList.SACL_na"; pl = sizeof ps; DWORD gl[1] = { 0x5A5A5A5A }, sl[1] = { 0x5A };
        GUID g_obj = { 0x11111111, 0x2222, 0x3333, { 4, 4, 5, 5, 6, 6, 7, 7 } };
        OBJECT_TYPE_LIST otl = { ACCESS_OBJECT_GUID, 0, &g_obj };
        SetLastError(0);
        CHECK(!AccessCheckByTypeResultList(&b_sacl_na.sd, NULL, imp_tok, FILE_READ_DATA, &otl, 1, &gm, (PRIVILEGE_SET *)ps, &pl, gl, sl) &&
              GetLastError() == ERROR_NOACCESS, "AccessCheckByTypeResultList(SACL_na): %lu", GetLastError());

        g_cur = "NtAccessCheck.SACL_na"; pl = sizeof ps; LONG nst = 0x5A;
        LONG r = NT("NtAccessCheck", P, HANDLE, DWORD, P, P, P, P, P)(&b_sacl_na.sd, imp_tok, FILE_READ_DATA, &gm, ps, &pl, &g, &nst);
        CHECK(r == (LONG)0xC0000005, "NtAccessCheck(SACL_na): %#lx", r);

        g_cur = "IsValidSecurityDescriptor.SACL_na"; SetLastError(0);
        CHECK(!IsValidSecurityDescriptor(&b_sacl_na.sd) && GetLastError() == ERROR_INVALID_SECURITY_DESCR,
              "IsValidSecurityDescriptor(SACL_na): %lu", GetLastError());

        g_cur = "IsValidAcl.na"; SetLastError(0);
        CHECK(!IsValidAcl((PACL)(g_na + 16)) && GetLastError() == ERROR_INVALID_ACL, "IsValidAcl(na): %lu", GetLastError());

        g_cur = "SetKernelObjectSecurity.SACL_na";
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) {
            SetLastError(0);
            CHECK(!SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, &b_sacl_na.sd) && GetLastError() == ERROR_NOACCESS,
                  "SetKernelObjectSecurity(SACL_na): %lu", GetLastError());
            LONG nr = NT("NtSetSecurityObject", HANDLE, DWORD, P)(ev, DACL_SECURITY_INFORMATION, &b_sacl_na.sd);
            CHECK(nr == (LONG)0xC0000005, "NtSetSecurityObject(SACL_na): %#lx", nr);
            CloseHandle(ev);
        }
    }

    /* Unreadable SECURITY_ATTRIBUTES* itself raises 0xC0000005 (Win11 RUN30 sweep474) */
    {
        g_cur = "CreateEventW.SA_unreadable";
        int av = 0;
        if (!setjmp(g_av_jmp)) {
            InterlockedExchange(&g_av_armed, 1);
            HANDLE ev = CreateEventW((SECURITY_ATTRIBUTES *)(g_na + 16), TRUE, FALSE, NULL);
            InterlockedExchange(&g_av_armed, 0);
            if (ev) CloseHandle(ev);
        } else {
            av = 1;
        }
        CHECK(av == 1, "CreateEventW(unreadable SA*) must raise 0xC0000005");
    }

    if (con) FreeConsole();
    CloseHandle(imp_tok);
    CloseHandle(proc_tok);
}

/* ---- 4. Console handle SetKernelObjectSecurity / NtSetSecurityObject / GetKernelObjectSecurity / NtQuerySecurityObject ---- */
static void test_console_security(void)
{
    g_cur = "test_console_security";
    const BOOL con = AllocConsole();
    HANDLE conout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE conin  = CreateFileW(L"CONIN$",  GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE csb    = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(conout != INVALID_HANDLE_VALUE, "open CONOUT$: %lu", GetLastError());
    CHECK(conin  != INVALID_HANDLE_VALUE, "open CONIN$: %lu", GetLastError());
    CHECK(csb    != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer: %lu", GetLastError());

    sd_box b_valid, b_lw, b_rev2;
    init_label_sd(&b_valid, NULL, 0, FALSE);
    init_label_sd(&b_lw, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
    init_label_sd(&b_rev2, NULL, 0, FALSE);
    b_rev2.sd.Revision = 2;

    HANDLE hs[3] = { conout, conin, csb };
    const char *names[3] = { "CONOUT$", "CONIN$", "ScreenBuffer" };
    DWORD infos[3] = { LABEL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION };
    const char *inames[3] = { "LABEL", "SACL", "DACL" };
    const DWORD want_unreadable_win = sizeof(void *) == 8 ? ERROR_ACCESS_DENIED : ERROR_NOACCESS;
    const LONG  want_unreadable_nt  = sizeof(void *) == 8 ? (LONG)0xC0000022 : (LONG)0xC0000005;

    for (int i = 0; i < 3; i++) {
        if (hs[i] == INVALID_HANDLE_VALUE) continue;
        for (int k = 0; k < 3; k++) {
            SetLastError(0);
            CHECK(!SetKernelObjectSecurity(hs[i], infos[k], &b_valid.sd) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SetKernelObjectSecurity(%s, %s, valid): %lu", names[i], inames[k], GetLastError());
            SetLastError(0);
            CHECK(!SetKernelObjectSecurity(hs[i], infos[k], &b_lw.sd) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SetKernelObjectSecurity(%s, %s, lw): %lu", names[i], inames[k], GetLastError());
            SetLastError(0);
            CHECK(!SetKernelObjectSecurity(hs[i], infos[k], &b_rev2.sd) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SetKernelObjectSecurity(%s, %s, rev2): %lu", names[i], inames[k], GetLastError());
            SetLastError(0);
            CHECK(!SetKernelObjectSecurity(hs[i], infos[k], g_na + 16) && GetLastError() == want_unreadable_win,
                  "SetKernelObjectSecurity(%s, %s, unreadable): %lu want=%lu", names[i], inames[k], GetLastError(), want_unreadable_win);
        }

        LONG st = NT("NtSetSecurityObject", HANDLE, DWORD, P)(hs[i], LABEL_SECURITY_INFORMATION, &b_lw.sd);
        CHECK(st == (LONG)0xC0000022, "NtSetSecurityObject(%s, LABEL, lw): %#lx", names[i], st);
        st = NT("NtSetSecurityObject", HANDLE, DWORD, P)(hs[i], LABEL_SECURITY_INFORMATION, g_na + 16);
        CHECK(st == want_unreadable_nt, "NtSetSecurityObject(%s, LABEL, unreadable): %#lx want=%#lx", names[i], st, want_unreadable_nt);

        BYTE buf[256]; DWORD need = 0;
        SetLastError(0);
        CHECK(!GetKernelObjectSecurity(hs[i], LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_NOT_SUPPORTED,
              "GetKernelObjectSecurity(%s, LABEL): %lu", names[i], GetLastError());
        SetLastError(0);
        CHECK(!GetKernelObjectSecurity(hs[i], DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_NOT_SUPPORTED,
              "GetKernelObjectSecurity(%s, DACL): %lu", names[i], GetLastError());
        ULONG nneed = 0;
        st = NT("NtQuerySecurityObject", HANDLE, DWORD, P, ULONG, P)(hs[i], LABEL_SECURITY_INFORMATION, buf, sizeof buf, &nneed);
        CHECK(st == (LONG)0xC00000BB, "NtQuerySecurityObject(%s, LABEL): %#lx", names[i], st);
    }

    /* Console creation with label_system succeeds; label_low_and_audit fails 5 (Win11 sweep190) */
    {
        sd_box b_si, b_lwaud;
        init_label_sd(&b_si, g_si, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, FALSE);
        init_label_sd(&b_lwaud, g_lw, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, TRUE);
        SECURITY_ATTRIBUTES sa_si = { sizeof sa_si, &b_si.sd, FALSE };
        SECURITY_ATTRIBUTES sa_lwaud = { sizeof sa_lwaud, &b_lwaud.sd, FALSE };

        SetLastError(0);
        HANDLE h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_si, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(CONOUT$, SI) must succeed: %lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(0);
        h = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_si, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(CONIN$, SI) must succeed: %lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(0);
        h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_lwaud, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "CreateFileW(CONOUT$, lwaud): %lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(0);
        h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_si, CONSOLE_TEXTMODE_BUFFER, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer(SI) must succeed: %lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        SetLastError(0);
        h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_lwaud, CONSOLE_TEXTMODE_BUFFER, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "CreateConsoleScreenBuffer(lwaud): %lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    if (csb != INVALID_HANDLE_VALUE) CloseHandle(csb);
    if (conin != INVALID_HANDLE_VALUE) CloseHandle(conin);
    if (conout != INVALID_HANDLE_VALUE) CloseHandle(conout);
    /* Unreadable SECURITY_ATTRIBUTES* itself raises 0xC0000005 (Win11 RUN30 sweep474) */
    {
        g_cur = "CreateEventW.SA_unreadable";
        int av = 0;
        if (!setjmp(g_av_jmp)) {
            InterlockedExchange(&g_av_armed, 1);
            HANDLE ev = CreateEventW((SECURITY_ATTRIBUTES *)(g_na + 16), TRUE, FALSE, NULL);
            InterlockedExchange(&g_av_armed, 0);
            if (ev) CloseHandle(ev);
        } else {
            av = 1;
        }
        CHECK(av == 1, "CreateEventW(unreadable SA*) must raise 0xC0000005");
    }

    if (con) FreeConsole();
}

int main(void)
{
    AddVectoredExceptionHandler(1, on_fault);

    /* Get current user SID */
    HANDLE tok = NULL;
    BYTE tbuf[256]; DWORD tlen = 0;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) &&
          GetTokenInformation(tok, TokenUser, tbuf, sizeof tbuf, &tlen), "TokenUser %lu", GetLastError());
    CopySid(sizeof g_user, g_user, ((TOKEN_USER *)tbuf)->User.Sid);
    CloseHandle(tok);

    /* Readable page + PAGE_NOACCESS guard page */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old = 0;
    CHECK(pages && VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old), "guard page %lu", GetLastError());
    g_na = pages + 4096;

    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    GetTempPathW(MAX_PATH, g_dir);
    wsprintfW(g_dir + wcslen(g_dir), L"sd207_%lu\\", GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    test_relabel_and_label_flags();
    test_unreadable_sd_998();
    test_console_security();

    RemoveDirectoryW(g_dir);
    VirtualFree(pages, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_P2_SD207_SEC_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P2_SD207_SEC_1440 OK\n");
    return 0;
}
