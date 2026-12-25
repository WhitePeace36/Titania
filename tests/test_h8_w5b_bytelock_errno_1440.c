/*
 * Regression test for Hunt-8 Wave 5 Batch 5B (H8I-3, H8U-13):
 *   - H8I-3a: Non-ASCII Unicode case-insensitive named mailslots (same-proc, NtCreateMailslotFile, cross-proc)
 *   - H8I-3b: Non-ASCII Unicode case-insensitive named jobs (cross-proc OpenJobObjectW / CreateJobObjectW / NtCreateJobObject)
 *   - H8I-3c: CertOpenStore(CERT_STORE_PROV_FILENAME_*, CERT_STORE_DELETE_FLAG) errno parity (ENOENT, PATH_NOT_FOUND, EISDIR, EACCES)
 *   - H8I-3d: Mailslot open() errno parity (EACCES -> ERROR_ACCESS_DENIED / STATUS_ACCESS_DENIED) & SetupLogError ENOSPC -> ERROR_DISK_FULL
 *   - H8U-13: Unified tt_byte_lock_wait / tt::ScopedFlockFd sanity (mailslots, jobs, named pipes, user32_input)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

typedef LONG NTSTATUS_;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef NTSTATUS_ (WINAPI *fn_NtCreateMailslotFile)(
    HANDLE *, ULONG, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateJobObject)(HANDLE *, ACCESS_MASK, OA_ *);
typedef void *(WINAPI *fn_CertOpenStore)(const void *, DWORD, ULONG_PTR, DWORD, const void *);
typedef BOOL (WINAPI *fn_SetupOpenLog)(BOOL);
typedef BOOL (WINAPI *fn_SetupLogErrorW)(const WCHAR *, DWORD);
typedef void (WINAPI *fn_SetupCloseLog)(void);

#define CERT_STORE_PROV_FILENAME_A_ ((const void *)(ULONG_PTR)7)
#define CERT_STORE_PROV_FILENAME_W_ ((const void *)(ULONG_PTR)8)
#define CERT_STORE_DELETE_FLAG_     0x00000010u

static void init_ustr(USTR_ *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static int run_child(DWORD parent_pid)
{
    WCHAR slot_lo[128], job_lo[128], nt_job[192];
    /* Lowercase non-ASCII matching parent's uppercase \u00C4 (Ä) and \u03A9 (Ω) */
    swprintf(slot_lo, 128, L"\\\\.\\mailslot\\H8I3_Slot_\x00e4_\x03c9_%lu", (unsigned long)parent_pid);
    swprintf(job_lo, 128, L"H8I3_Job_\x00e4_\x03c9_%lu", (unsigned long)parent_pid);

    /* 1. Duplicate CreateMailslotW with flipped Unicode case must collide */
    SetLastError(0);
    HANDLE dup_ms = CreateMailslotW(slot_lo, 4096, 0, NULL);
    if (dup_ms != INVALID_HANDLE_VALUE) {
        fprintf(stderr, "child: CreateMailslotW duplicate with flipped Unicode case unexpectedly succeeded\n");
        CloseHandle(dup_ms);
        return 11;
    }
    if (GetLastError() != ERROR_ALREADY_EXISTS) {
        fprintf(stderr, "child: CreateMailslotW duplicate gle=%lu want %u\n", GetLastError(), (unsigned)ERROR_ALREADY_EXISTS);
        return 12;
    }

    /* 2. Client open with flipped Unicode case must reach parent's mailslot */
    HANDLE cli = CreateFileW(slot_lo, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (cli == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "child: CreateFileW non-ASCII mailslot failed gle=%lu\n", GetLastError());
        return 13;
    }
    const char msg[] = "xproc-utf";
    DWORD wr = 0;
    if (!WriteFile(cli, msg, (DWORD)(sizeof(msg) - 1), &wr, NULL) || wr != sizeof(msg) - 1) {
        fprintf(stderr, "child: WriteFile mailslot failed gle=%lu wr=%lu\n", GetLastError(), wr);
        CloseHandle(cli);
        return 14;
    }
    CloseHandle(cli);

    /* 3. Cross-process OpenJobObjectW with flipped Unicode case must succeed */
    HANDLE hj = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, job_lo);
    if (!hj) {
        fprintf(stderr, "child: OpenJobObjectW non-ASCII flipped case failed gle=%lu\n", GetLastError());
        return 21;
    }
    JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
    memset(&bli, 0, sizeof bli);
    DWORD retl = 0;
    if (!QueryInformationJobObject(hj, JobObjectBasicLimitInformation, &bli, sizeof bli, &retl)) {
        fprintf(stderr, "child: QueryInformationJobObject failed gle=%lu\n", GetLastError());
        CloseHandle(hj);
        return 22;
    }
    CloseHandle(hj);

    /* 4. Cross-process CreateJobObjectW with flipped Unicode case must report ERROR_ALREADY_EXISTS */
    SetLastError(0);
    HANDLE hj2 = CreateJobObjectW(NULL, job_lo);
    DWORD gle2 = GetLastError();
    if (!hj2 || gle2 != ERROR_ALREADY_EXISTS) {
        fprintf(stderr, "child: CreateJobObjectW flipped case h=%p gle=%lu want %u\n", hj2, gle2, (unsigned)ERROR_ALREADY_EXISTS);
        if (hj2) CloseHandle(hj2);
        return 23;
    }
    CloseHandle(hj2);

    /* 5. Cross-process NtCreateJobObject without OBJ_OPENIF must return STATUS_OBJECT_NAME_COLLISION */
    fn_NtCreateJobObject pNtCreateJob = (fn_NtCreateJobObject)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateJobObject");
    if (!pNtCreateJob) return 24;
    DWORD sid = 1;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    swprintf(nt_job, 192, L"\\Sessions\\%lu\\BaseNamedObjects\\H8I3_Job_\x00e4_\x03c9_%lu",
             (unsigned long)sid, (unsigned long)parent_pid);
    USTR_ us;
    init_ustr(&us, nt_job);
    OA_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE, no OBJ_OPENIF */, NULL, NULL };
    HANDLE hj3 = NULL;
    NTSTATUS_ st = pNtCreateJob(&hj3, JOB_OBJECT_ALL_ACCESS, &oa);
    if (st != (NTSTATUS_)0xC0000035L) {
        fprintf(stderr, "child: NtCreateJobObject flipped case st=0x%08lx want 0xC0000035\n", (unsigned long)st);
        if (hj3) CloseHandle(hj3);
        return 25;
    }

    /* 6. Exercise user32_input shm_inp_init_once (H8U-13) in child process */
    (void)GetAsyncKeyState(VK_SHIFT);
    POINT pt = { 0, 0 };
    (void)GetCursorPos(&pt);

    return 0;
}

static int run_mailslot_seed(const WCHAR *slot)
{
    HANDLE h = CreateMailslotW(slot, 4096, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "seed CreateMailslotW failed gle=%lu\n", GetLastError());
        return 1;
    }
    /* Keep process alive? No: close cleanly? Wait — CloseHandle unlinks shm_path!
     * TerminateProcess(GetCurrentProcess(), 0) leaves the stale shm file on disk so
     * the caller can chmod 0400 it and test open() EACCES directly. */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static int run_mailslot_eacces(const WCHAR *slot, int client_only)
{
    if (!client_only) {
        SetLastError(0);
        HANDLE h = CreateMailslotW(slot, 4096, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(h == INVALID_HANDLE_VALUE && gle == ERROR_ACCESS_DENIED,
              "CreateMailslotW EACCES h=%p gle=%lu want %u", h, gle, (unsigned)ERROR_ACCESS_DENIED);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        fn_NtCreateMailslotFile pNtCreateMs = (fn_NtCreateMailslotFile)
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateMailslotFile");
        CHECK(pNtCreateMs != NULL, "GetProcAddress NtCreateMailslotFile");
        if (pNtCreateMs) {
            WCHAR ntname[128];
            const WCHAR *tail = wcsrchr(slot, L'\\');
            swprintf(ntname, 128, L"\\??\\mailslot\\%ls", tail ? tail + 1 : L"H8I3_Deny");
            USTR_ us;
            init_ustr(&us, ntname);
            OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
            IOSB_ iosb = { { 0 }, 0 };
            LARGE_INTEGER to;
            to.QuadPart = 0;
            HANDLE nh = NULL;
            NTSTATUS_ st = pNtCreateMs(&nh, GENERIC_READ, &oa, &iosb, 0x20, 0, 4096, &to);
            CHECK(st == (NTSTATUS_)0xC0000022L,
                  "NtCreateMailslotFile EACCES st=0x%08lx want 0xC0000022", (unsigned long)st);
            if (nh) CloseHandle(nh);
        }
    } else {
        SetLastError(0);
        HANDLE c = CreateFileW(slot, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(c == INVALID_HANDLE_VALUE && gle == ERROR_ACCESS_DENIED,
              "CreateFileW mailslot EACCES h=%p gle=%lu want %u", c, gle, (unsigned)ERROR_ACCESS_DENIED);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    }
    if (g_fail) return 1;
    printf("TEST_H8_W5B_BYTELOCK_ERRNO_1440 %s OK\n", client_only ? "MS_CLI_EACCES" : "MS_EACCES");
    return 0;
}

static int run_setuplog_full(void)
{
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibrary setupapi.dll");
    if (!hSetup) return 1;
    fn_SetupOpenLog pOpen = (fn_SetupOpenLog)GetProcAddress(hSetup, "SetupOpenLog");
    fn_SetupLogErrorW pLog = (fn_SetupLogErrorW)GetProcAddress(hSetup, "SetupLogErrorW");
    fn_SetupCloseLog pClose = (fn_SetupCloseLog)GetProcAddress(hSetup, "SetupCloseLog");
    CHECK(pOpen && pLog && pClose, "setupapi log exports");
    if (pOpen && pLog && pClose) {
        CHECK(pOpen(FALSE), "SetupOpenLog(FALSE) gle=%lu", GetLastError());
        SetLastError(0);
        BOOL ok = pLog(L"disk full line", 0);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_DISK_FULL,
              "SetupLogErrorW on /dev/full ok=%d gle=%lu want %u", ok, gle, (unsigned)ERROR_DISK_FULL);
        pClose();
    }
    if (g_fail) return 1;
    printf("TEST_H8_W5B_BYTELOCK_ERRNO_1440 SETUPLOG_FULL OK\n");
    return 0;
}

static void test_unicode_mailslot_and_job(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR slot_up[128], slot_lo[128], job_up[128];
    swprintf(slot_up, 128, L"\\\\.\\mailslot\\H8I3_Slot_\x00c4_\x03a9_%lu", (unsigned long)pid);
    swprintf(slot_lo, 128, L"\\\\.\\mailslot\\H8I3_Slot_\x00e4_\x03c9_%lu", (unsigned long)pid);
    swprintf(job_up, 128, L"H8I3_Job_\x00c4_\x03a9_%lu", (unsigned long)pid);

    HANDLE srv = CreateMailslotW(slot_up, 4096, 2000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateMailslotW non-ASCII failed gle=%lu", GetLastError());

    /* Same-process duplicate with flipped Unicode case must collide */
    SetLastError(0);
    HANDLE dup = CreateMailslotW(slot_lo, 4096, 0, NULL);
    CHECK(dup == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
          "same-proc CreateMailslotW flipped Unicode case h=%p gle=%lu want %u",
          dup, GetLastError(), (unsigned)ERROR_ALREADY_EXISTS);
    if (dup != INVALID_HANDLE_VALUE) CloseHandle(dup);

    /* Same-process client open with flipped Unicode case */
    HANDLE cli = CreateFileW(slot_lo, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "same-proc CreateFileW flipped Unicode mailslot gle=%lu", GetLastError());
    if (cli != INVALID_HANDLE_VALUE && srv != INVALID_HANDLE_VALUE) {
        const char msg[] = "same-proc-utf";
        DWORD wr = 0, rd = 0;
        char buf[64] = { 0 };
        CHECK(WriteFile(cli, msg, (DWORD)(sizeof(msg) - 1), &wr, NULL) && wr == sizeof(msg) - 1,
              "WriteFile same-proc mailslot gle=%lu", GetLastError());
        CHECK(ReadFile(srv, buf, sizeof(buf) - 1, &rd, NULL) && rd == sizeof(msg) - 1 &&
              memcmp(buf, msg, sizeof(msg) - 1) == 0,
              "ReadFile same-proc mailslot rd=%lu buf='%s' gle=%lu", rd, buf, GetLastError());
        CloseHandle(cli);
    }

    /* NtCreateMailslotFile with Cyrillic uppercase Ж -> client lowercase ж */
    fn_NtCreateMailslotFile pNtCreateMs = (fn_NtCreateMailslotFile)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateMailslotFile");
    CHECK(pNtCreateMs != NULL, "GetProcAddress NtCreateMailslotFile");
    if (pNtCreateMs) {
        WCHAR nt_up[128], cli_lo[128];
        swprintf(nt_up, 128, L"\\??\\mailslot\\H8I3_Nt_\x0416_%lu", (unsigned long)pid);
        swprintf(cli_lo, 128, L"\\\\.\\mailslot\\h8i3_nt_\x0436_%lu", (unsigned long)pid);
        USTR_ us;
        init_ustr(&us, nt_up);
        OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
        IOSB_ iosb = { { 0 }, 0 };
        LARGE_INTEGER to;
        to.QuadPart = -10000000LL; /* 1s */
        HANDLE nsrv = NULL;
        NTSTATUS_ st = pNtCreateMs(&nsrv, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0x20, 0, 4096, &to);
        CHECK(st == 0 && nsrv != NULL, "NtCreateMailslotFile Cyrillic st=0x%08lx", (unsigned long)st);
        if (st == 0 && nsrv) {
            HANDLE ncli = CreateFileW(cli_lo, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(ncli != INVALID_HANDLE_VALUE, "CreateFileW Cyrillic lowercase mailslot gle=%lu", GetLastError());
            if (ncli != INVALID_HANDLE_VALUE) {
                const char cmsg[] = "nt-cyr";
                DWORD wr = 0, rd = 0;
                char buf[32] = { 0 };
                CHECK(WriteFile(ncli, cmsg, (DWORD)(sizeof(cmsg) - 1), &wr, NULL) && wr == sizeof(cmsg) - 1,
                      "WriteFile Cyrillic mailslot");
                CHECK(ReadFile(nsrv, buf, sizeof(buf) - 1, &rd, NULL) && rd == sizeof(cmsg) - 1 &&
                      memcmp(buf, cmsg, sizeof(cmsg) - 1) == 0,
                      "ReadFile Cyrillic mailslot rd=%lu gle=%lu", rd, GetLastError());
                CloseHandle(ncli);
            }
            CloseHandle(nsrv);
        }
    }

    /* Named job + cross-process child verification for both mailslot & job */
    HANDLE job = CreateJobObjectW(NULL, job_up);
    CHECK(job != NULL, "CreateJobObjectW non-ASCII failed gle=%lu", GetLastError());

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child %lu", exe, (unsigned long)pid);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessW child failed gle=%lu", GetLastError());
    if (spawned) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "child wait=%lu exit=%lu", w, ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        if (srv != INVALID_HANDLE_VALUE) {
            char buf[64] = { 0 };
            DWORD rd = 0;
            CHECK(ReadFile(srv, buf, sizeof(buf) - 1, &rd, NULL) && rd == 9 &&
                  memcmp(buf, "xproc-utf", 9) == 0,
                  "parent ReadFile xproc non-ASCII mailslot rd=%lu buf='%s' gle=%lu", rd, buf, GetLastError());
        }
    }

    if (job) CloseHandle(job);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
}

static void test_cert_delete_errno(const WCHAR *rodir)
{
    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    CHECK(hCrypt != NULL, "LoadLibrary crypt32.dll");
    if (!hCrypt) return;
    fn_CertOpenStore pCertOpenStore = (fn_CertOpenStore)GetProcAddress(hCrypt, "CertOpenStore");
    CHECK(pCertOpenStore != NULL, "GetProcAddress CertOpenStore");
    if (!pCertOpenStore) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsh8i3_cert_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    /* 1. Missing file in existing directory -> ERROR_FILE_NOT_FOUND */
    swprintf(path, MAX_PATH, L"%ls\\missing.sst", dir);
    SetLastError(0);
    void *s = pCertOpenStore(CERT_STORE_PROV_FILENAME_W_, 0, 0, CERT_STORE_DELETE_FLAG_, path);
    CHECK(s == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CertOpenStore(DELETE) missing file gle=%lu want %u", GetLastError(), (unsigned)ERROR_FILE_NOT_FOUND);

    /* 2. Missing file in missing parent directory -> ERROR_PATH_NOT_FOUND */
    swprintf(path, MAX_PATH, L"%ls\\no_such_sub\\missing.sst", dir);
    SetLastError(0);
    s = pCertOpenStore(CERT_STORE_PROV_FILENAME_W_, 0, 0, CERT_STORE_DELETE_FLAG_, path);
    CHECK(s == NULL && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CertOpenStore(DELETE) missing parent gle=%lu want %u", GetLastError(), (unsigned)ERROR_PATH_NOT_FOUND);

    /* 3. Deleting a directory (EISDIR) -> ERROR_ACCESS_DENIED (both W and A) */
    SetLastError(0);
    s = pCertOpenStore(CERT_STORE_PROV_FILENAME_W_, 0, 0, CERT_STORE_DELETE_FLAG_, dir);
    CHECK(s == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "CertOpenStore(DELETE, W) on dir gle=%lu want %u", GetLastError(), (unsigned)ERROR_ACCESS_DENIED);
    char dir_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dir_a, MAX_PATH, NULL, NULL);
    SetLastError(0);
    s = pCertOpenStore(CERT_STORE_PROV_FILENAME_A_, 0, 0, CERT_STORE_DELETE_FLAG_, dir_a);
    CHECK(s == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "CertOpenStore(DELETE, A) on dir gle=%lu want %u", GetLastError(), (unsigned)ERROR_ACCESS_DENIED);

    /* 4. Deleting a file inside a read-only parent directory (EACCES) -> ERROR_ACCESS_DENIED */
    if (rodir && *rodir) {
        swprintf(path, MAX_PATH, L"%ls\\locked.sst", rodir);
        SetLastError(0);
        s = pCertOpenStore(CERT_STORE_PROV_FILENAME_W_, 0, 0, CERT_STORE_DELETE_FLAG_, path);
        CHECK(s == NULL && GetLastError() == ERROR_ACCESS_DENIED,
              "CertOpenStore(DELETE) in read-only dir gle=%lu want %u", GetLastError(), (unsigned)ERROR_ACCESS_DENIED);
        CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES, "locked.sst still exists after failed delete");
    }

    /* 5. Deleting an actual existing file -> NULL + GetLastError() == 0 */
    swprintf(path, MAX_PATH, L"%ls\\real.sst", dir);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create real.sst gle=%lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    SetLastError(999);
    s = pCertOpenStore(CERT_STORE_PROV_FILENAME_W_, 0, 0, CERT_STORE_DELETE_FLAG_, path);
    CHECK(s == NULL && GetLastError() == 0 && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES,
          "CertOpenStore(DELETE) real.sst gle=%lu attrs=0x%lx", GetLastError(), GetFileAttributesW(path));

    RemoveDirectoryW(dir);
}

static void test_pipe_setuplog_input_sanity(void)
{
    /* SetupLog normal path sanity */
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibrary setupapi.dll");
    if (hSetup) {
        fn_SetupOpenLog pOpen = (fn_SetupOpenLog)GetProcAddress(hSetup, "SetupOpenLog");
        fn_SetupLogErrorW pLog = (fn_SetupLogErrorW)GetProcAddress(hSetup, "SetupLogErrorW");
        fn_SetupCloseLog pClose = (fn_SetupCloseLog)GetProcAddress(hSetup, "SetupCloseLog");
        if (pOpen && pLog && pClose) {
            CHECK(pOpen(TRUE), "SetupOpenLog(TRUE) gle=%lu", GetLastError());
            CHECK(pLog(L"h8w5b sanity entry", 0) && GetLastError() == 0,
                  "SetupLogErrorW sanity gle=%lu", GetLastError());
            pClose();
        }
    }

    /* Named pipe sanity (exercises pipe.cpp lk -> tt_byte_lock_wait / tt_byte_lock) */
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\h8w5b_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ps = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 2, 4096, 4096, 1000, NULL);
    CHECK(ps != INVALID_HANDLE_VALUE, "CreateNamedPipeW gle=%lu", GetLastError());
    if (ps != INVALID_HANDLE_VALUE) {
        HANDLE pc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(pc != INVALID_HANDLE_VALUE, "CreateFileW pipe client gle=%lu", GetLastError());
        if (pc != INVALID_HANDLE_VALUE) {
            const char pmsg[] = "bytelock-ok";
            DWORD wr = 0, rd = 0;
            char buf[32] = { 0 };
            CHECK(WriteFile(pc, pmsg, (DWORD)(sizeof(pmsg) - 1), &wr, NULL) && wr == sizeof(pmsg) - 1,
                  "WriteFile pipe gle=%lu", GetLastError());
            CHECK(ReadFile(ps, buf, sizeof(buf) - 1, &rd, NULL) && rd == sizeof(pmsg) - 1 &&
                  memcmp(buf, pmsg, sizeof(pmsg) - 1) == 0,
                  "ReadFile pipe rd=%lu gle=%lu", rd, GetLastError());
            CloseHandle(pc);
        }
        CloseHandle(ps);
    }

    /* user32_input sanity (exercises shm_inp_init_once tt_byte_lock / tt_byte_lock_wait) */
    (void)GetAsyncKeyState(VK_SHIFT);
    POINT pt = { 0, 0 };
    CHECK(GetCursorPos(&pt), "GetCursorPos failed gle=%lu", GetLastError());
}

int main(int argc, char **argv)
{
    WCHAR rodir[MAX_PATH] = { 0 };
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--child") == 0 && i + 1 < argc) {
            return run_child((DWORD)strtoul(argv[i + 1], NULL, 10));
        }
        if (strcmp(argv[i], "--mailslot-seed") == 0 && i + 1 < argc) {
            WCHAR slot[128] = { 0 };
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, slot, 128);
            return run_mailslot_seed(slot);
        }
        if (strcmp(argv[i], "--mailslot-eacces") == 0 && i + 1 < argc) {
            WCHAR slot[128] = { 0 };
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, slot, 128);
            return run_mailslot_eacces(slot, 0);
        }
        if (strcmp(argv[i], "--mailslot-cli-eacces") == 0 && i + 1 < argc) {
            WCHAR slot[128] = { 0 };
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, slot, 128);
            return run_mailslot_eacces(slot, 1);
        }
        if (strcmp(argv[i], "--setuplog-full") == 0) {
            return run_setuplog_full();
        }
        if (strcmp(argv[i], "--rodir") == 0 && i + 1 < argc) {
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, rodir, MAX_PATH);
        }
    }

    test_unicode_mailslot_and_job();
    test_cert_delete_errno(rodir[0] ? rodir : NULL);
    test_pipe_setuplog_input_sanity();

    if (g_fail) {
        fprintf(stderr, "TEST_H8_W5B_BYTELOCK_ERRNO_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W5B_BYTELOCK_ERRNO_1440 OK\n");
    return 0;
}
