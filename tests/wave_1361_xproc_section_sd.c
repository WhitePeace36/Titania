#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fail(const char *msg, DWORD err)
{
    fprintf(stderr, "FAIL: %s (err=%lu)\n", msg, (unsigned long)err);
    return 1;
}

static BOOL make_empty_dacl_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz)
{
    PACL dacl = (PACL)acl_buf;
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)) return FALSE;
    if (!InitializeAcl(dacl, acl_sz, ACL_REVISION)) return FALSE;
    return SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE);
}

static BOOL make_everyone_ro_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = NULL;
    PACL dacl = (PACL)acl_buf;
    BOOL ok = FALSE;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone))
        return FALSE;
    if (InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
        InitializeAcl(dacl, acl_sz, ACL_REVISION) &&
        AddAccessAllowedAce(dacl, ACL_REVISION, FILE_MAP_READ | SECTION_QUERY | READ_CONTROL, everyone) &&
        SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE))
        ok = TRUE;
    FreeSid(everyone);
    return ok;
}

static int verify_empty_dacl_on_handle(HANDLE h, const char *label)
{
    BYTE buf[512];
    DWORD need = 0;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    ACL_SIZE_INFORMATION info;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &need))
        return fail(label, GetLastError());
    if (!GetSecurityDescriptorDacl(buf, &present, &dacl, &defaulted))
        return fail(label, GetLastError());
    if (!present || !dacl)
        return fail(label, 0);
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
        return fail(label, GetLastError());
    if (info.AceCount != 0)
        return fail(label, info.AceCount);
    return 0;
}

typedef struct {
    DWORD h_ipc_ro;
    DWORD h_ipc_default;
    DWORD h_ipc_live;
    WCHAR named_empty[96];
    WCHAR named_ro[96];
    WCHAR named_file_empty[96];
} ipc_payload;

static int run_child(int argc, char **argv)
{
    HANDLE h_inh_sec = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE h_inh_iocp = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
    HANDLE h_inh_job = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 16);
    HANDLE h_pipe = (HANDLE)(uintptr_t)strtoull(argv[5], NULL, 16);
    HANDLE cur = GetCurrentProcess();
    HANDLE dup = NULL;
    DWORD err;

    /* 1. Chromium CheckPlatformHandlePermissionsCorrespondToMode on inherited section */
    SetLastError(0);
    if (DuplicateHandle(cur, h_inh_sec, cur, &dup, FILE_MAP_WRITE, FALSE, 0)) {
        CloseHandle(dup);
        return fail("child: inherited empty-DACL section escalated to FILE_MAP_WRITE", 0);
    }
    err = GetLastError();
    if (err != ERROR_ACCESS_DENIED)
        return fail("child: inherited empty-DACL section dup error != ERROR_ACCESS_DENIED", err);

    SetLastError(0);
    void *vw = MapViewOfFile(h_inh_sec, FILE_MAP_WRITE, 0, 0, 0);
    if (vw) {
        UnmapViewOfFile(vw);
        return fail("child: inherited empty-DACL section MapViewOfFile(WRITE) succeeded", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: inherited empty-DACL section MapViewOfFile(WRITE) err != DENIED", GetLastError());

    void *vr = MapViewOfFile(h_inh_sec, FILE_MAP_READ, 0, 0, 0);
    if (!vr)
        return fail("child: inherited empty-DACL section MapViewOfFile(READ) failed", GetLastError());
    if (*(volatile DWORD *)vr != 0x1361CAFEu) {
        UnmapViewOfFile(vr);
        return fail("child: inherited section payload mismatch", *(volatile DWORD *)vr);
    }
    UnmapViewOfFile(vr);
    if (verify_empty_dacl_on_handle(h_inh_sec, "child: inherited section GetKernelObjectSecurity"))
        return 1;

    /* 2. Inherited IOCP with empty DACL */
    SetLastError(0);
    if (DuplicateHandle(cur, h_inh_iocp, cur, &dup, IO_COMPLETION_ALL_ACCESS, FALSE, 0)) {
        CloseHandle(dup);
        return fail("child: inherited empty-DACL IOCP escalated to ALL_ACCESS", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: inherited empty-DACL IOCP dup err != DENIED", GetLastError());
    if (verify_empty_dacl_on_handle(h_inh_iocp, "child: inherited IOCP GetKernelObjectSecurity"))
        return 1;

    /* 3. Inherited Job with empty DACL */
    SetLastError(0);
    if (DuplicateHandle(cur, h_inh_job, cur, &dup, JOB_OBJECT_ALL_ACCESS, FALSE, 0)) {
        CloseHandle(dup);
        return fail("child: inherited empty-DACL Job escalated to ALL_ACCESS", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: inherited empty-DACL Job dup err != DENIED", GetLastError());
    if (verify_empty_dacl_on_handle(h_inh_job, "child: inherited Job GetKernelObjectSecurity"))
        return 1;

    /* 4. Wait for parent to push handles over hbroker DuplicateHandle and send payload over pipe */
    ipc_payload p;
    DWORD got = 0;
    if (!ReadFile(h_pipe, &p, sizeof(p), &got, NULL) || got != sizeof(p))
        return fail("child: ReadFile ipc_payload failed", GetLastError());

    HANDLE h_ipc_ro = (HANDLE)(uintptr_t)p.h_ipc_ro;
    SetLastError(0);
    if (DuplicateHandle(cur, h_ipc_ro, cur, &dup, FILE_MAP_WRITE, FALSE, 0)) {
        CloseHandle(dup);
        return fail("child: hbroker empty-DACL section escalated to FILE_MAP_WRITE", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: hbroker empty-DACL section dup err != DENIED", GetLastError());
    vr = MapViewOfFile(h_ipc_ro, FILE_MAP_READ, 0, 0, 0);
    if (!vr)
        return fail("child: hbroker empty-DACL section MapViewOfFile(READ) failed", GetLastError());
    if (*(volatile DWORD *)vr != 0x1361BEEFu) {
        UnmapViewOfFile(vr);
        return fail("child: hbroker section payload mismatch", *(volatile DWORD *)vr);
    }
    UnmapViewOfFile(vr);
    if (verify_empty_dacl_on_handle(h_ipc_ro, "child: hbroker section GetKernelObjectSecurity"))
        return 1;

    /* Control: default-SD (sa=NULL) section pushed via hbroker with FILE_MAP_READ can escalate on Win11 */
    HANDLE h_ipc_def = (HANDLE)(uintptr_t)p.h_ipc_default;
    if (!DuplicateHandle(cur, h_ipc_def, cur, &dup, FILE_MAP_WRITE, FALSE, 0))
        return fail("child: hbroker default-SD section should allow FILE_MAP_WRITE escalation", GetLastError());
    CloseHandle(dup);

    /* Live cross-process SetKernelObjectSecurity on imported named pagefile section (updated AFTER export) */
    HANDLE h_ipc_live = (HANDLE)(uintptr_t)p.h_ipc_live;
    SetLastError(0);
    if (DuplicateHandle(cur, h_ipc_live, cur, &dup, FILE_MAP_WRITE, FALSE, 0)) {
        CloseHandle(dup);
        return fail("child: live post-export SetKernelObjectSecurity on named section not visible", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: live post-export SetKernelObjectSecurity dup err != DENIED", GetLastError());
    if (verify_empty_dacl_on_handle(h_ipc_live, "child: live post-export named section GetKernelObjectSecurity"))
        return 1;
    CloseHandle(h_ipc_live);

    /* 5. Cross-process OpenFileMappingW on named sections with restrictive DACLs */
    SetLastError(0);
    HANDLE hn = OpenFileMappingW(FILE_MAP_WRITE, FALSE, p.named_empty);
    if (hn) {
        CloseHandle(hn);
        return fail("child: OpenFileMappingW(WRITE) on empty-DACL named section succeeded", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: OpenFileMappingW(WRITE) on empty-DACL named section err != DENIED", GetLastError());

    SetLastError(0);
    hn = OpenFileMappingW(FILE_MAP_WRITE, FALSE, p.named_file_empty);
    if (hn) {
        CloseHandle(hn);
        return fail("child: OpenFileMappingW(WRITE) on empty-DACL named file section succeeded", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: OpenFileMappingW(WRITE) on empty-DACL named file section err != DENIED", GetLastError());

    SetLastError(0);
    hn = OpenFileMappingW(FILE_MAP_WRITE, FALSE, p.named_ro);
    if (hn) {
        CloseHandle(hn);
        return fail("child: OpenFileMappingW(WRITE) on RO-DACL named section succeeded", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED)
        return fail("child: OpenFileMappingW(WRITE) on RO-DACL named section err != DENIED", GetLastError());

    hn = OpenFileMappingW(FILE_MAP_READ, FALSE, p.named_ro);
    if (!hn)
        return fail("child: OpenFileMappingW(READ) on RO-DACL named section failed", GetLastError());
    vr = MapViewOfFile(hn, FILE_MAP_READ, 0, 0, 0);
    if (!vr) {
        CloseHandle(hn);
        return fail("child: MapViewOfFile(READ) on RO-DACL named section failed", GetLastError());
    }
    if (*(volatile DWORD *)vr != 0x1361F00Du) {
        UnmapViewOfFile(vr);
        CloseHandle(hn);
        return fail("child: RO-DACL named section payload mismatch", *(volatile DWORD *)vr);
    }
    UnmapViewOfFile(vr);
    SetLastError(0);
    if (DuplicateHandle(cur, hn, cur, &dup, FILE_MAP_WRITE, FALSE, 0)) {
        CloseHandle(dup);
        CloseHandle(hn);
        return fail("child: RO-DACL named section escalated to FILE_MAP_WRITE", 0);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED) {
        CloseHandle(hn);
        return fail("child: RO-DACL named section dup err != DENIED", GetLastError());
    }
    CloseHandle(hn);

    CloseHandle(h_ipc_ro);
    CloseHandle(h_ipc_def);
    CloseHandle(h_inh_sec);
    CloseHandle(h_inh_iocp);
    CloseHandle(h_inh_job);
    CloseHandle(h_pipe);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 6 && strcmp(argv[1], "--child") == 0)
        return run_child(argc, argv);

    HANDLE cur = GetCurrentProcess();
    SECURITY_DESCRIPTOR sd_empty, sd_ro;
    BYTE acl_empty[64], acl_ro[128];
    if (!make_empty_dacl_sd(&sd_empty, acl_empty, sizeof(acl_empty)))
        return fail("make_empty_dacl_sd", GetLastError());
    if (!make_everyone_ro_sd(&sd_ro, acl_ro, sizeof(acl_ro)))
        return fail("make_everyone_ro_sd", GetLastError());

    SECURITY_ATTRIBUTES sa_empty = { sizeof(sa_empty), &sd_empty, FALSE };
    SECURITY_ATTRIBUTES sa_ro = { sizeof(sa_ro), &sd_ro, FALSE };
    SECURITY_ATTRIBUTES sa_inh = { sizeof(sa_inh), NULL, TRUE };

    /* 1. Inherited empty-DACL anonymous section (Chromium --field-trial-handle exact flow) */
    HANDLE h_sec_rw = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_empty, PAGE_READWRITE, 0, 4096, NULL);
    if (!h_sec_rw) return fail("CreateFileMappingW empty DACL", GetLastError());
    void *p = MapViewOfFile(h_sec_rw, FILE_MAP_WRITE, 0, 0, 0);
    if (!p) return fail("MapViewOfFile parent inh", GetLastError());
    *(volatile DWORD *)p = 0x1361CAFEu;
    UnmapViewOfFile(p);
    HANDLE h_sec_inh = NULL;
    if (!DuplicateHandle(cur, h_sec_rw, cur, &h_sec_inh, FILE_MAP_READ | SECTION_QUERY | READ_CONTROL, TRUE, 0))
        return fail("DuplicateHandle inh section", GetLastError());
    CloseHandle(h_sec_rw);

    /* 2. Inherited empty-DACL IOCP */
    HANDLE h_iocp_full = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (!h_iocp_full) return fail("CreateIoCompletionPort", GetLastError());
    if (!SetKernelObjectSecurity(h_iocp_full, DACL_SECURITY_INFORMATION, &sd_empty))
        return fail("SetKernelObjectSecurity IOCP", GetLastError());
    HANDLE h_iocp_inh = NULL;
    if (!DuplicateHandle(cur, h_iocp_full, cur, &h_iocp_inh, 0x0001 /* IO_COMPLETION_QUERY_STATE */ | READ_CONTROL, TRUE, 0))
        return fail("DuplicateHandle inh IOCP", GetLastError());
    CloseHandle(h_iocp_full);

    /* 3. Inherited empty-DACL Job */
    HANDLE h_job_full = CreateJobObjectW(&sa_empty, NULL);
    if (!h_job_full) return fail("CreateJobObjectW", GetLastError());
    HANDLE h_job_inh = NULL;
    if (!DuplicateHandle(cur, h_job_full, cur, &h_job_inh, JOB_OBJECT_QUERY | READ_CONTROL, TRUE, 0))
        return fail("DuplicateHandle inh Job", GetLastError());
    CloseHandle(h_job_full);

    /* 4. hbroker sections (empty DACL + default SD control) */
    HANDLE h_ipc_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_empty, PAGE_READWRITE, 0, 4096, NULL);
    if (!h_ipc_sec) return fail("CreateFileMappingW ipc empty", GetLastError());
    p = MapViewOfFile(h_ipc_sec, FILE_MAP_WRITE, 0, 0, 0);
    if (!p) return fail("MapViewOfFile ipc", GetLastError());
    *(volatile DWORD *)p = 0x1361BEEFu;
    UnmapViewOfFile(p);

    HANDLE h_def_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    if (!h_def_sec) return fail("CreateFileMappingW default SD", GetLastError());

    /* 5. Named sections (pagefile empty DACL, pagefile RO DACL, file-backed empty DACL) */
    DWORD pid = GetCurrentProcessId();
    ipc_payload payload;
    memset(&payload, 0, sizeof(payload));
    swprintf(payload.named_empty, 96, L"Local\\Wave1361Empty_%lu", (unsigned long)pid);
    swprintf(payload.named_ro, 96, L"Local\\Wave1361RO_%lu", (unsigned long)pid);
    swprintf(payload.named_file_empty, 96, L"Local\\Wave1361FileEmpty_%lu", (unsigned long)pid);

    HANDLE h_named_empty = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_empty, PAGE_READWRITE, 0, 4096, payload.named_empty);
    if (!h_named_empty) return fail("CreateFileMappingW named_empty", GetLastError());

    HANDLE h_named_ro = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_ro, PAGE_READWRITE, 0, 4096, payload.named_ro);
    if (!h_named_ro) return fail("CreateFileMappingW named_ro", GetLastError());
    p = MapViewOfFile(h_named_ro, FILE_MAP_WRITE, 0, 0, 0);
    if (!p) return fail("MapViewOfFile named_ro", GetLastError());
    *(volatile DWORD *)p = 0x1361F00Du;
    UnmapViewOfFile(p);

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir) || !GetTempFileNameW(tmp_dir, L"w61", 0, tmp_file))
        return fail("GetTempFileNameW", GetLastError());
    HANDLE h_file = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h_file == INVALID_HANDLE_VALUE) return fail("CreateFileW tmp", GetLastError());
    HANDLE h_named_file_empty = CreateFileMappingW(h_file, &sa_empty, PAGE_READWRITE, 0, 4096, payload.named_file_empty);
    if (!h_named_file_empty) return fail("CreateFileMappingW named_file_empty", GetLastError());

    /* Pipe for passing hbroker handle values & named section names to child */
    HANDLE h_pipe_r = NULL, h_pipe_w = NULL;
    if (!CreatePipe(&h_pipe_r, &h_pipe_w, &sa_inh, 0))
        return fail("CreatePipe", GetLastError());
    SetHandleInformation(h_pipe_w, HANDLE_FLAG_INHERIT, 0);

    WCHAR exe[MAX_PATH], cmd[1024];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH))
        return fail("GetModuleFileNameW", GetLastError());
    swprintf(cmd, 1024, L"\"%ls\" --child %llx %llx %llx %llx",
             exe,
             (unsigned long long)(uintptr_t)h_sec_inh,
             (unsigned long long)(uintptr_t)h_iocp_inh,
             (unsigned long long)(uintptr_t)h_job_inh,
             (unsigned long long)(uintptr_t)h_pipe_r);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return fail("CreateProcessW", GetLastError());

    WCHAR named_live[96];
    swprintf(named_live, 96, L"Local\\Wave1361Live_%lu", (unsigned long)pid);
    HANDLE h_named_live = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, named_live);
    if (!h_named_live) return fail("CreateFileMappingW named_live", GetLastError());

    HANDLE h_remote_ro = NULL, h_remote_def = NULL, h_remote_live = NULL;
    if (!DuplicateHandle(cur, h_ipc_sec, pi.hProcess, &h_remote_ro, FILE_MAP_READ | SECTION_QUERY | READ_CONTROL, FALSE, 0)) {
        TerminateProcess(pi.hProcess, 99);
        return fail("DuplicateHandle -> child empty-DACL", GetLastError());
    }
    if (!DuplicateHandle(cur, h_def_sec, pi.hProcess, &h_remote_def, FILE_MAP_READ | SECTION_QUERY, FALSE, 0)) {
        TerminateProcess(pi.hProcess, 99);
        return fail("DuplicateHandle -> child default-SD", GetLastError());
    }
    if (!DuplicateHandle(cur, h_named_live, pi.hProcess, &h_remote_live, FILE_MAP_READ | SECTION_QUERY | READ_CONTROL, FALSE, 0)) {
        TerminateProcess(pi.hProcess, 99);
        return fail("DuplicateHandle -> child named_live", GetLastError());
    }
    /* Restrict DACL AFTER exporting to child: child must see the live xattr update */
    if (!SetKernelObjectSecurity(h_named_live, DACL_SECURITY_INFORMATION, &sd_empty)) {
        TerminateProcess(pi.hProcess, 99);
        return fail("SetKernelObjectSecurity post-export named_live", GetLastError());
    }
    payload.h_ipc_ro = (DWORD)(uintptr_t)h_remote_ro;
    payload.h_ipc_default = (DWORD)(uintptr_t)h_remote_def;
    payload.h_ipc_live = (DWORD)(uintptr_t)h_remote_live;
    DWORD written = 0;
    if (!WriteFile(h_pipe_w, &payload, sizeof(payload), &written, NULL) || written != sizeof(payload)) {
        TerminateProcess(pi.hProcess, 99);
        return fail("WriteFile ipc_payload", GetLastError());
    }

    if (WaitForSingleObject(pi.hProcess, 15000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 98);
        return fail("child timed out", 0);
    }
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(h_pipe_r);
    CloseHandle(h_pipe_w);
    CloseHandle(h_sec_inh);
    CloseHandle(h_iocp_inh);
    CloseHandle(h_job_inh);
    CloseHandle(h_ipc_sec);
    CloseHandle(h_def_sec);
    CloseHandle(h_named_empty);
    CloseHandle(h_named_ro);
    CloseHandle(h_named_file_empty);
    CloseHandle(h_named_live);
    CloseHandle(h_file);
    if (exit_code != 0)
        return fail("child exited non-zero", exit_code);

    printf("WAVE_1361_XPROC_SECTION_SD OK\n");
    return 0;
}
