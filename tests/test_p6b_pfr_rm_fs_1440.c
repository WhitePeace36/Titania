/*
 * Phase 6 Wave 6B regression test:
 *   1. PendingFileRenameOperations (MoveFileExW MOVEFILE_DELAY_UNTIL_REBOOT: rename, replace '!',
 *      no-overwrite preservation, delete + entry after delete, warm-prefix non-execution, and true
 *      cold-prefix-boot execution & registry cleanup).
 *   2. RestartManager (rstrtmgr.dll): RmStartSession/RmJoinSession/RmRegisterResources (file + running
 *      Windows exe detection)/RmGetList (ERROR_MORE_DATA + real PID match)/RmAddFilter/RmGetFilterList/
 *      RmRemoveFilter/RmShutdown (RmShutdownOnlyRegistered refusal, progress callback, child termination
 *      without killing self, RmStatusStopped)/RmEndSession + bad-pointer probing on x86_64 & i386.
 *   3. Large-directory (2,000 files) case-insensitive lookup cache + immediate create/rename/delete/
 *      rmdir cache invalidation.
 *   4. NTFS junctions & reparse points: FSCTL_SET_REPARSE_POINT / GET / DELETE (IO_REPARSE_TAG_MOUNT_POINT),
 *      FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, GetFinalPathNameByHandleW,
 *      CreateSymbolicLinkW bad-pointer probing, and symlink loop -> ERROR_CANT_RESOLVE_FILENAME.
 *   5. Cross-process share-mode locking: ERROR_SHARING_VIOLATION on conflicting open/delete/rename,
 *      crash recovery after TerminateProcess (zero stale locks), and cross-process DELETE_ON_CLOSE
 *      with FILE_SHARE_DELETE + STATUS_DELETE_PENDING.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- RestartManager types ---- */
#define CCH_RM_SESSION_KEY_  32
#define CCH_RM_MAX_APP_NAME_ 255
#define CCH_RM_MAX_SVC_NAME_ 63

#define RM_STATUS_RUNNING_         0x1u
#define RM_STATUS_STOPPED_         0x2u
#define RM_STATUS_SHUTDOWN_MASKED_ 0x40u
#define RM_STATUS_RESTART_MASKED_  0x80u
#define RM_FORCE_SHUTDOWN_         0x1u
#define RM_SHUTDOWN_ONLY_REG_      0x10u
#define RM_REBOOT_DETECTED_SELF_   0x10u
#define RM_FILTER_TRIGGER_FILE_    1u
#define RM_FILTER_TRIGGER_PROCESS_ 2u
#define RM_FILTER_TRIGGER_SERVICE_ 3u
#define RM_FILTER_NO_RESTART_      1u
#define RM_FILTER_NO_SHUTDOWN_     2u
#define RM_ERR_FAIL_NOACTION_      350u

typedef struct {
    DWORD    dwProcessId;
    FILETIME ProcessStartTime;
} RM_UNIQUE_PROCESS_;

typedef struct {
    RM_UNIQUE_PROCESS_ Process;
    WCHAR              strAppName[CCH_RM_MAX_APP_NAME_ + 1];
    WCHAR              strServiceShortName[CCH_RM_MAX_SVC_NAME_ + 1];
    DWORD              ApplicationType;
    ULONG              AppStatus;
    DWORD              TSSessionId;
    BOOL               bRestartable;
} RM_PROCESS_INFO_;

typedef struct {
    DWORD FilterAction;
    DWORD FilterTrigger;
    DWORD cbNextOffset;
    union {
        WCHAR             *strFilename;
        RM_UNIQUE_PROCESS_ Process;
        WCHAR             *strServiceShortName;
    };
} RM_FILTER_INFO_;

typedef void (__cdecl *RM_STATUS_CB_)(UINT nPercentComplete);

typedef DWORD (WINAPI *pRmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pRmJoinSession)(DWORD *, const WCHAR *);
typedef DWORD (WINAPI *pRmEndSession)(DWORD);
typedef DWORD (WINAPI *pRmRegisterResources)(DWORD, UINT, const WCHAR *const *, UINT, const RM_UNIQUE_PROCESS_ *, UINT, const WCHAR *const *);
typedef DWORD (WINAPI *pRmGetList)(DWORD, UINT *, UINT *, RM_PROCESS_INFO_ *, DWORD *);
typedef DWORD (WINAPI *pRmShutdown)(DWORD, ULONG, RM_STATUS_CB_);
typedef DWORD (WINAPI *pRmRestart)(DWORD, DWORD, RM_STATUS_CB_);
typedef DWORD (WINAPI *pRmAddFilter)(DWORD, const WCHAR *, const RM_UNIQUE_PROCESS_ *, const WCHAR *, DWORD);
typedef DWORD (WINAPI *pRmRemoveFilter)(DWORD, const WCHAR *, const RM_UNIQUE_PROCESS_ *, const WCHAR *);
typedef DWORD (WINAPI *pRmGetFilterList)(DWORD, BYTE *, DWORD, DWORD *);

static volatile int g_rm_cb_calls = 0;
static volatile UINT g_rm_cb_last = 999;

static void __cdecl rm_status_cb(UINT pct)
{
    g_rm_cb_calls++;
    g_rm_cb_last = pct;
}

static BOOL write_text_file(const WCHAR *path, const char *text)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(text);
    BOOL ok = WriteFile(h, text, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_text_file(const WCHAR *path, char *buf, DWORD cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, cap - 1, &rd, NULL);
    CloseHandle(h);
    if (!ok) return FALSE;
    buf[rd] = 0;
    return TRUE;
}

static BOOL wait_for_file(const WCHAR *path, int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms; elapsed += 20) {
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return TRUE;
        Sleep(20);
    }
    return FALSE;
}

/* ---- Child worker modes ---- */
static int run_rm_holder(const WCHAR *lock_file, const WCHAR *ready_file)
{
    HANDLE h = CreateFileW(lock_file, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 10;
    DWORD wr = 0;
    WriteFile(h, "rm-hold", 7, &wr, NULL);
    write_text_file(ready_file, "ready");
    Sleep(30000);
    CloseHandle(h);
    return 0;
}

static int run_share_holder(const WCHAR *target_file, const WCHAR *ready_file, const WCHAR *mode)
{
    if (wcscmp(mode, L"deny_wd") == 0) {
        HANDLE h = CreateFileW(target_file, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 20;
        DWORD wr = 0;
        WriteFile(h, "share-data", 10, &wr, NULL);
        write_text_file(ready_file, "ready");
        Sleep(30000);
        CloseHandle(h);
        return 0;
    }
    if (wcscmp(mode, L"doc") == 0) {
        HANDLE h = CreateFileW(target_file, GENERIC_READ | GENERIC_WRITE | DELETE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h == INVALID_HANDLE_VALUE) return 21;
        DWORD wr = 0;
        WriteFile(h, "doc-payload", 11, &wr, NULL);
        write_text_file(ready_file, "ready");
        /* Wait until parent creates go-signal file (ready_file + ".go") */
        WCHAR go_file[MAX_PATH];
        _snwprintf(go_file, MAX_PATH, L"%ls.go", ready_file);
        wait_for_file(go_file, 10000);
        CloseHandle(h);
        return 0;
    }
    return 22;
}

static int run_pfr_warm_check(void)
{
    /* Must NOT have executed PendingFileRenameOperations while parent is alive! */
    DWORD a = GetFileAttributesW(L"C:\\p6b_pfr_dir\\src1.txt");
    DWORD a4 = GetFileAttributesW(L"C:\\p6b_pfr_dir\\src4_del.txt");
    return (a != INVALID_FILE_ATTRIBUTES && a4 != INVALID_FILE_ATTRIBUTES) ? 0 : 30;
}

static int run_pfr_handover_child(void)
{
    /* Record our Linux/Windows PID so test harness can deterministically wait for our exit */
    char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%lu", (unsigned long)GetCurrentProcessId());
    write_text_file(L"C:\\p6b_pfr_dir\\handover_pid.txt", pidbuf);
    /* Wait briefly so staging parent (which exited immediately after CreateProcess) is definitely gone */
    Sleep(150);
    DWORD a1 = GetFileAttributesW(L"C:\\p6b_pfr_dir\\src1.txt");
    DWORD a4 = GetFileAttributesW(L"C:\\p6b_pfr_dir\\src4_del.txt");
    write_text_file(L"C:\\p6b_pfr_dir\\handover_ok.txt",
                    (a1 != INVALID_FILE_ATTRIBUTES && a4 != INVALID_FILE_ATTRIBUTES) ? "OK" : "PREMATURE");
    return (a1 != INVALID_FILE_ATTRIBUTES && a4 != INVALID_FILE_ATTRIBUTES) ? 0 : 31;
}

/* ---- 1. PendingFileRenameOperations cold-boot stage & verify ---- */
static int run_pfr_stage(const WCHAR *self_exe)
{
    CreateDirectoryW(L"C:\\p6b_pfr_dir", NULL);
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src1.txt", "REN1"), "create src1");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src2.txt", "NEW2"), "create src2");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\dst2.txt", "OLD2"), "create dst2");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src3.txt", "NEW3"), "create src3");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\dst3.txt", "KEEP3"), "create dst3");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src4_del.txt", "DEL4"), "create src4");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src5_after_del.txt", "AFTER5"), "create src5");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\odd_keep.txt", "ODDKEEP"), "create odd_keep");

    /* Invalid flag combo: COPY_ALLOWED | DELAY_UNTIL_REBOOT */
    SetLastError(0);
    CHECK(!MoveFileExW(L"C:\\p6b_pfr_dir\\src1.txt", L"C:\\p6b_pfr_dir\\dst1.txt",
                       MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_COPY_ALLOWED) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "COPY_ALLOWED|DELAY_UNTIL_REBOOT -> INVALID_PARAMETER (gle=%lu)", (unsigned long)GetLastError());

    /* 1. Plain rename (no replace) */
    CHECK(MoveFileExW(L"C:\\p6b_pfr_dir\\src1.txt", L"C:\\p6b_pfr_dir\\dst1.txt",
                      MOVEFILE_DELAY_UNTIL_REBOOT), "queue rename 1");
    /* 2. Replace existing ('!' prefix) */
    CHECK(MoveFileExW(L"C:\\p6b_pfr_dir\\src2.txt", L"C:\\p6b_pfr_dir\\dst2.txt",
                      MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING), "queue replace 2");
    /* 3. Non-overwrite onto existing dst3 (must NOT overwrite on boot) */
    CHECK(MoveFileExW(L"C:\\p6b_pfr_dir\\src3.txt", L"C:\\p6b_pfr_dir\\dst3.txt",
                      MOVEFILE_DELAY_UNTIL_REBOOT), "queue no-replace 3");
    /* 4. Delete (dst == NULL -> empty second string) */
    CHECK(MoveFileExW(L"C:\\p6b_pfr_dir\\src4_del.txt", NULL,
                      MOVEFILE_DELAY_UNTIL_REBOOT), "queue delete 4");
    /* 5. Rename AFTER delete pair (must not be truncated by empty dst in pair 4) */
    CHECK(MoveFileExW(L"C:\\p6b_pfr_dir\\src5_after_del.txt", L"C:\\p6b_pfr_dir\\dst5_after_del.txt",
                      MOVEFILE_DELAY_UNTIL_REBOOT), "queue rename 5 after delete");

    /* Files must still exist right now (delayed until reboot) */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src1.txt") != INVALID_FILE_ATTRIBUTES, "src1 still present");
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src4_del.txt") != INVALID_FILE_ATTRIBUTES, "src4 still present");

    /* Verify registry REG_MULTI_SZ format */
    HKEY hk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                        0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS, "open Session Manager");
    if (hk) {
        DWORD typ = 0, cb = 0;
        CHECK(RegQueryValueExW(hk, L"PendingFileRenameOperations", NULL, &typ, NULL, &cb) == ERROR_SUCCESS &&
              typ == REG_MULTI_SZ && cb > 0, "query PFR size");
        WCHAR *buf = (WCHAR *)calloc(1, cb + 4);
        CHECK(buf != NULL, "alloc PFR buf");
        if (buf && RegQueryValueExW(hk, L"PendingFileRenameOperations", NULL, &typ, (BYTE *)buf, &cb) == ERROR_SUCCESS) {
            size_t n = cb / sizeof(WCHAR), pos = 0;
            int npairs = 0, saw_bang = 0, saw_del = 0, saw_after = 0;
            while (pos < n && buf[pos] != 0) {
                const WCHAR *s = buf + pos;
                while (pos < n && buf[pos] != 0) pos++;
                if (pos < n) pos++;
                const WCHAR *d = (pos < n) ? (buf + pos) : L"";
                while (pos < n && buf[pos] != 0) pos++;
                if (pos < n) pos++;
                npairs++;
                if (wcsstr(s, L"\\??\\") == s) {
                    if (d[0] == L'!' && wcsstr(d, L"!\\??\\") == d) saw_bang = 1;
                    if (wcsstr(s, L"src4_del.txt") && d[0] == 0) saw_del = 1;
                    if (wcsstr(s, L"src5_after_del.txt") && wcsstr(d, L"dst5_after_del.txt")) saw_after = 1;
                }
            }
            CHECK(npairs == 5 && saw_bang && saw_del && saw_after,
                  "PFR pairs=%d bang=%d del=%d after=%d", npairs, saw_bang, saw_del, saw_after);
        }
        free(buf);
        RegCloseKey(hk);
    }

    /* 6. A stream is no new name for a file (bug: it was gone after the start). 7. The new name is the old one in another case.
     * (queued here, after the count of the pairs) */
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\src6.txt", "KEEP6") && write_text_file(L"C:\\p6b_pfr_dir\\there6.txt", "THERE6") &&
          MoveFileExW(L"C:\\p6b_pfr_dir\\src6.txt", L"C:\\p6b_pfr_dir\\there6.txt:x", MOVEFILE_DELAY_UNTIL_REBOOT), "queue rename 6 to a stream");
    CHECK(write_text_file(L"C:\\p6b_pfr_dir\\case7.txt", "CASE7") && write_text_file(L"C:\\p6b_pfr_dir\\case7.txt:s", "STREAM7") &&
          MoveFileExW(L"C:\\p6b_pfr_dir\\case7.txt", L"C:\\p6b_pfr_dir\\CASE7.txt", MOVEFILE_DELAY_UNTIL_REBOOT), "queue rename 7 to another case");

    /* Write a truncated odd-count REG_MULTI_SZ (single string + single NUL, no dst) into
     * PendingFileRenameOperations2: cold boot must ignore it and NOT delete odd_keep.txt. */
    {
        HKEY hk2 = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                          0, KEY_WRITE | KEY_WOW64_64KEY, &hk2) == ERROR_SUCCESS && hk2) {
            const WCHAR odd_val[] = L"\\??\\C:\\p6b_pfr_dir\\odd_keep.txt";
            CHECK(RegSetValueExW(hk2, L"PendingFileRenameOperations2", 0, REG_MULTI_SZ,
                                 (const BYTE *)odd_val, (DWORD)sizeof(odd_val)) == ERROR_SUCCESS,
                  "write odd-count PFR2");
            RegCloseKey(hk2);
        }
    }

    /* Warm child spawned while we are still alive must NOT trigger PFR execution */
    WCHAR cmd[MAX_PATH * 2];
    _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" --pfr-warm-check", self_exe);
    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn warm check child");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "warm child exited");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "warm child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Handover race regression: spawn child and exit IMMEDIATELY after CreateProcess returns.
     * Child must already hold prefix-live.lock LOCK_SH before CreateProcess returned, so it
     * must NOT prematurely execute PFR even after parent exits immediately. */
    if (g_fails == 0) {
        printf("PFR STAGE OK\n");
        fflush(stdout);
        _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" --pfr-handover-child", self_exe);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            fprintf(stderr, "FAIL: spawn handover child\n");
            return 1;
        }
        ExitProcess(0);
    }
    return 1;
}

static int run_pfr_verify(void)
{
    char buf[64] = { 0 };
    /* 0. Handover child did NOT prematurely execute PFR */
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\handover_ok.txt", buf, sizeof(buf)) && strcmp(buf, "OK") == 0,
          "handover_ok='%s'", buf);
    /* 0b. Truncated odd-count PFR2 entry did NOT delete odd_keep.txt */
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\odd_keep.txt", buf, sizeof(buf)) && strcmp(buf, "ODDKEEP") == 0,
          "odd_keep preserved='%s'", buf);
    /* 1. src1 -> dst1 */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src1.txt") == INVALID_FILE_ATTRIBUTES, "src1 moved away");
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\dst1.txt", buf, sizeof(buf)) && strcmp(buf, "REN1") == 0,
          "dst1 content='%s'", buf);
    /* 2. src2 -> !dst2 (overwritten) */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src2.txt") == INVALID_FILE_ATTRIBUTES, "src2 moved away");
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\dst2.txt", buf, sizeof(buf)) && strcmp(buf, "NEW2") == 0,
          "dst2 overwritten='%s'", buf);
    /* 3. src3 -> dst3 (NO '!', overwrite rejected) */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src3.txt") != INVALID_FILE_ATTRIBUTES, "src3 preserved");
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\dst3.txt", buf, sizeof(buf)) && strcmp(buf, "KEEP3") == 0,
          "dst3 preserved='%s'", buf);
    /* 4. src4 deleted */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src4_del.txt") == INVALID_FILE_ATTRIBUTES, "src4 deleted");
    /* 5. src5 -> dst5 (entry after delete executed) */
    CHECK(GetFileAttributesW(L"C:\\p6b_pfr_dir\\src5_after_del.txt") == INVALID_FILE_ATTRIBUTES, "src5 moved");
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\dst5_after_del.txt", buf, sizeof(buf)) && strcmp(buf, "AFTER5") == 0,
          "dst5 content='%s'", buf);
    /* 6. src6 -> "there6.txt:x": refused, 7. case7.txt -> CASE7.txt */
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\src6.txt", buf, sizeof(buf)) && strcmp(buf, "KEEP6") == 0, "src6 kept");
    CHECK(read_text_file(L"C:\\p6b_pfr_dir\\there6.txt", buf, sizeof(buf)) && strcmp(buf, "THERE6") == 0, "there6='%s'", buf);
    WIN32_FIND_DATAW fd = { 0 };
    HANDLE h7 = FindFirstFileW(L"C:\\p6b_pfr_dir\\case7*", &fd);
    WIN32_FIND_DATAW more;
    CHECK(!FindNextFileW(h7, &more) && read_text_file(L"C:\\p6b_pfr_dir\\CASE7.txt:s", buf, sizeof(buf)) && strcmp(buf, "STREAM7") == 0, "7: the stream came along (bug: listed as a file \"case7.txt:s\")");
    FindClose(h7);
    CHECK(wcscmp(fd.cFileName, L"CASE7.txt") == 0 && read_text_file(L"C:\\p6b_pfr_dir\\CASE7.txt", buf, sizeof(buf)) && strcmp(buf, "CASE7") == 0,
          "7: the name is %ls", fd.cFileName);
    /* PendingFileRenameOperations & PendingFileRenameOperations2 cleared */
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                      0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS && hk) {
        DWORD typ = 0, cb = 0;
        LONG r = RegQueryValueExW(hk, L"PendingFileRenameOperations", NULL, &typ, NULL, &cb);
        CHECK(r == ERROR_FILE_NOT_FOUND, "PFR value cleared (r=%ld)", (long)r);
        r = RegQueryValueExW(hk, L"PendingFileRenameOperations2", NULL, &typ, NULL, &cb);
        CHECK(r == ERROR_FILE_NOT_FOUND, "PFR2 value cleared (r=%ld)", (long)r);
        RegCloseKey(hk);
    }
    if (g_fails == 0) printf("PFR VERIFY OK\n");
    return g_fails ? 1 : 0;
}

/* ---- 2. RestartManager ---- */
static void test_restart_manager(const WCHAR *self_exe, const WCHAR *work_dir)
{
    HMODULE hrm = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(hrm != NULL, "LoadLibrary rstrtmgr.dll");
    if (!hrm) return;

    pRmStartSession      fn_start = (pRmStartSession)GetProcAddress(hrm, "RmStartSession");
    pRmJoinSession       fn_join  = (pRmJoinSession)GetProcAddress(hrm, "RmJoinSession");
    pRmEndSession        fn_end   = (pRmEndSession)GetProcAddress(hrm, "RmEndSession");
    pRmRegisterResources fn_reg   = (pRmRegisterResources)GetProcAddress(hrm, "RmRegisterResources");
    pRmGetList           fn_list  = (pRmGetList)GetProcAddress(hrm, "RmGetList");
    pRmShutdown          fn_shut  = (pRmShutdown)GetProcAddress(hrm, "RmShutdown");
    pRmRestart           fn_rest  = (pRmRestart)GetProcAddress(hrm, "RmRestart");
    pRmAddFilter         fn_addf  = (pRmAddFilter)GetProcAddress(hrm, "RmAddFilter");
    pRmRemoveFilter      fn_remf  = (pRmRemoveFilter)GetProcAddress(hrm, "RmRemoveFilter");
    pRmGetFilterList     fn_getf  = (pRmGetFilterList)GetProcAddress(hrm, "RmGetFilterList");
    CHECK(fn_start && fn_join && fn_end && fn_reg && fn_list && fn_shut && fn_rest && fn_addf && fn_remf && fn_getf,
          "all rstrtmgr exports resolved");

    void *bad_ptr = (void *)(uintptr_t)0x1000;
    DWORD h1 = 0, h2 = 0;
    WCHAR key[CCH_RM_SESSION_KEY_ + 1] = { 0 };

    /* Bad pointer probing */
    CHECK(fn_start((DWORD *)bad_ptr, 0, key) == ERROR_NOACCESS, "RmStartSession bad handle ptr");
    CHECK(fn_start(&h1, 0, (WCHAR *)bad_ptr) == ERROR_NOACCESS, "RmStartSession bad key ptr");
    CHECK(fn_join((DWORD *)bad_ptr, L"0123456789ABCDEF0123456789ABCDEF") == ERROR_NOACCESS, "RmJoinSession bad handle ptr");
    CHECK(fn_join(&h2, (const WCHAR *)bad_ptr) == ERROR_NOACCESS, "RmJoinSession bad key ptr");

    /* Session create & join */
    CHECK(fn_start(&h1, 0, key) == ERROR_SUCCESS && h1 != 0 && wcslen(key) == CCH_RM_SESSION_KEY_,
          "RmStartSession ok");
    CHECK(fn_join(&h2, key) == ERROR_SUCCESS && h2 != 0 && h2 != h1, "RmJoinSession ok");

    /* Bad callback & filter pointers */
    CHECK(fn_shut(h1, 0, (RM_STATUS_CB_)bad_ptr) == ERROR_NOACCESS, "RmShutdown bad fnStatus");
    CHECK(fn_rest(h1, 0, (RM_STATUS_CB_)bad_ptr) == ERROR_NOACCESS, "RmRestart bad fnStatus");
    CHECK(fn_reg(h1, 1, (const WCHAR *const *)bad_ptr, 0, NULL, 0, NULL) == ERROR_NOACCESS, "RmRegisterResources bad array");
    CHECK(fn_addf(h1, (const WCHAR *)bad_ptr, NULL, NULL, RM_FILTER_NO_SHUTDOWN_) == ERROR_NOACCESS, "RmAddFilter bad mod");
    CHECK(fn_getf(h1, NULL, 0, (DWORD *)bad_ptr) == ERROR_NOACCESS, "RmGetFilterList bad needed");

    /* Register running self .exe path -> must detect self even though PE fd is closed */
    {
        DWORD hs = 0;
        WCHAR sk[CCH_RM_SESSION_KEY_ + 1] = { 0 };
        CHECK(fn_start(&hs, 0, sk) == ERROR_SUCCESS, "RmStartSession exe check");
        const WCHAR *exe_arr[1] = { self_exe };
        CHECK(fn_reg(hs, 1, exe_arr, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources self_exe");
        UINT need = 0, cnt = 0;
        DWORD reasons = 0;
        CHECK(fn_list(hs, &need, &cnt, NULL, &reasons) == ERROR_MORE_DATA && need >= 1,
              "RmGetList self_exe ERROR_MORE_DATA need=%u", need);
        CHECK((reasons & RM_REBOOT_DETECTED_SELF_) != 0, "RmGetList self_exe DetectedSelf");
        RM_PROCESS_INFO_ *arr = (RM_PROCESS_INFO_ *)calloc(need, sizeof(RM_PROCESS_INFO_));
        cnt = need;
        CHECK(fn_list(hs, &need, &cnt, arr, &reasons) == ERROR_SUCCESS, "RmGetList self_exe full");
        BOOL found_self = FALSE;
        for (UINT i = 0; i < cnt; i++) {
            if (arr[i].Process.dwProcessId == GetCurrentProcessId()) found_self = TRUE;
        }
        CHECK(found_self, "RmGetList found self via Windows exe path");
        free(arr);
        CHECK(fn_end(hs) == ERROR_SUCCESS, "RmEndSession exe check");
    }

    /* Spawn real child holding a file, register via joined handle h2, list, filter, RmShutdown, verify stopped */
    WCHAR lock_f[MAX_PATH], ready_f[MAX_PATH], cmd[MAX_PATH * 3];
    _snwprintf(lock_f, MAX_PATH, L"%ls\\rm_lock.dat", work_dir);
    _snwprintf(ready_f, MAX_PATH, L"%ls\\rm_ready.dat", work_dir);
    DeleteFileW(lock_f);
    DeleteFileW(ready_f);
    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" --rm-holder \"%ls\" \"%ls\"", self_exe, lock_f, ready_f);
    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn rm-holder");
    if (pi.hProcess) {
        CHECK(wait_for_file(ready_f, 5000), "rm-holder ready");
        const WCHAR *farr[1] = { lock_f };
        CHECK(fn_reg(h2, 1, farr, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources via joined h2");

        UINT need = 0, cnt = 0;
        DWORD reasons = 0;
        CHECK(fn_list(h1, &need, &cnt, NULL, &reasons) == ERROR_MORE_DATA && need >= 1,
              "RmGetList ERROR_MORE_DATA need=%u", need);
        RM_PROCESS_INFO_ apps[8];
        cnt = 8;
        CHECK(fn_list(h1, &need, &cnt, apps, &reasons) == ERROR_SUCCESS, "RmGetList full");
        RM_UNIQUE_PROCESS_ child_up = { 0 };
        BOOL saw_child = FALSE;
        for (UINT i = 0; i < cnt; i++) {
            if (apps[i].Process.dwProcessId == pi.dwProcessId) {
                saw_child = TRUE;
                child_up = apps[i].Process;
                CHECK((apps[i].AppStatus & RM_STATUS_RUNNING_) != 0 && apps[i].bRestartable == TRUE,
                      "child status=%#lx restartable=%d", (unsigned long)apps[i].AppStatus, apps[i].bRestartable);
            }
        }
        CHECK(saw_child, "RmGetList found rm-holder child PID=%lu", (unsigned long)pi.dwProcessId);

        /* Add RmNoRestart process filter + service string filter -> RmGetFilterList unaligned buf */
        CHECK(fn_addf(h1, NULL, &child_up, NULL, RM_FILTER_NO_RESTART_) == ERROR_SUCCESS, "RmAddFilter NoRestart");
        CHECK(fn_addf(h1, NULL, NULL, L"P6bUnalignedSvc", RM_FILTER_NO_SHUTDOWN_) == ERROR_SUCCESS, "RmAddFilter Svc");
        DWORD fneed = 0;
        CHECK(fn_getf(h1, NULL, 0, &fneed) == ERROR_MORE_DATA && fneed >= 2 * sizeof(RM_FILTER_INFO_),
              "RmGetFilterList size=%lu", (unsigned long)fneed);
        /* Test unaligned buffer write safety (+1 byte offset) for BOTH process and string filters */
        BYTE *fraw = (BYTE *)calloc(1, fneed + 16);
        BYTE *funaligned = fraw + 1;
        DWORD fgot = fneed;
        CHECK(fn_getf(h1, funaligned, fneed, &fgot) == ERROR_SUCCESS, "RmGetFilterList unaligned buf");
        RM_FILTER_INFO_ fi = { 0 };
        memcpy(&fi, funaligned, sizeof(fi));
        CHECK(fi.FilterTrigger == RM_FILTER_TRIGGER_PROCESS_ && fi.FilterAction == RM_FILTER_NO_RESTART_ &&
              fi.Process.dwProcessId == pi.dwProcessId && fi.cbNextOffset > 0, "RmGetFilterList proc entry matches");
        if (fi.cbNextOffset > 0 && fi.cbNextOffset + sizeof(RM_FILTER_INFO_) <= fneed) {
            RM_FILTER_INFO_ fi2 = { 0 };
            memcpy(&fi2, funaligned + fi.cbNextOffset, sizeof(fi2));
            WCHAR svc_copy[32] = { 0 };
            if (fi2.strServiceShortName) memcpy(svc_copy, fi2.strServiceShortName, sizeof(L"P6bUnalignedSvc"));
            CHECK(fi2.FilterTrigger == RM_FILTER_TRIGGER_SERVICE_ && fi2.FilterAction == RM_FILTER_NO_SHUTDOWN_ &&
                  wcscmp(svc_copy, L"P6bUnalignedSvc") == 0, "RmGetFilterList unaligned service string matches");
        }
        free(fraw);

        CHECK(fn_shut(h1, RM_SHUTDOWN_ONLY_REG_, NULL) == RM_ERR_FAIL_NOACTION_,
              "RmShutdownOnlyRegistered refuses non-restartable child");
        CHECK(fn_remf(h1, NULL, &child_up, NULL) == ERROR_SUCCESS, "RmRemoveFilter proc");
        CHECK(fn_remf(h1, NULL, NULL, L"P6bUnalignedSvc") == ERROR_SUCCESS, "RmRemoveFilter svc");

        /* Graceful RmShutdown with callback (off-lock AppCall) */
        g_rm_cb_calls = 0;
        g_rm_cb_last = 999;
        CHECK(fn_shut(h1, 0, rm_status_cb) == ERROR_SUCCESS, "RmShutdown graceful ok");
        CHECK(g_rm_cb_calls >= 2 && g_rm_cb_last == 100, "RmShutdown cb calls=%d last=%u", g_rm_cb_calls, g_rm_cb_last);
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "rm-holder exited after RmShutdown");

        /* RmGetList now reports child as RmStatusStopped */
        need = 0; cnt = 8; reasons = 0;
        CHECK(fn_list(h1, &need, &cnt, apps, &reasons) == ERROR_SUCCESS, "RmGetList post-shutdown");
        BOOL saw_stopped = FALSE;
        for (UINT i = 0; i < cnt; i++) {
            if (apps[i].Process.dwProcessId == pi.dwProcessId &&
                (apps[i].AppStatus & RM_STATUS_STOPPED_) && !(apps[i].AppStatus & RM_STATUS_RUNNING_))
                saw_stopped = TRUE;
        }
        CHECK(saw_stopped, "RmGetList shows child RmStatusStopped");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CHECK(fn_end(h2) == ERROR_SUCCESS, "RmEndSession h2");
    CHECK(fn_end(h1) == ERROR_SUCCESS, "RmEndSession h1");
    CHECK(fn_end(h1) == ERROR_INVALID_HANDLE, "RmEndSession double close");
    DeleteFileW(lock_f);
    DeleteFileW(ready_f);
    FreeLibrary(hrm);
}

/* ---- 2b. RmShutdown must NOT mark a still-running child (ignoring SIGTERM) as stopped ---- */
static int run_rm_sigterm_ign(const WCHAR *self_exe)
{
    HMODULE hrm = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(hrm != NULL, "LoadLibrary rstrtmgr.dll");
    if (!hrm) return 1;
    pRmStartSession      fn_start = (pRmStartSession)GetProcAddress(hrm, "RmStartSession");
    pRmEndSession        fn_end   = (pRmEndSession)GetProcAddress(hrm, "RmEndSession");
    pRmRegisterResources fn_reg   = (pRmRegisterResources)GetProcAddress(hrm, "RmRegisterResources");
    pRmGetList           fn_list  = (pRmGetList)GetProcAddress(hrm, "RmGetList");
    pRmShutdown          fn_shut  = (pRmShutdown)GetProcAddress(hrm, "RmShutdown");

    WCHAR tmp_base[MAX_PATH], lock_f[MAX_PATH], ready_f[MAX_PATH], cmd[MAX_PATH * 3];
    GetTempPathW(MAX_PATH, tmp_base);
    _snwprintf(lock_f, MAX_PATH, L"%ls\\rm_ign_lock_%lu.dat", tmp_base, (unsigned long)GetCurrentProcessId());
    _snwprintf(ready_f, MAX_PATH, L"%ls\\rm_ign_ready_%lu.dat", tmp_base, (unsigned long)GetCurrentProcessId());
    DeleteFileW(lock_f); DeleteFileW(ready_f);
    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" --rm-holder \"%ls\" \"%ls\"", self_exe, lock_f, ready_f);
    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn sigterm-ign child");
    if (pi.hProcess) {
        CHECK(wait_for_file(ready_f, 5000), "sigterm-ign child ready");
        DWORD hs = 0;
        WCHAR sk[CCH_RM_SESSION_KEY_ + 1] = { 0 };
        CHECK(fn_start(&hs, 0, sk) == ERROR_SUCCESS, "RmStartSession sigterm-ign");
        const WCHAR *farr[1] = { lock_f };
        CHECK(fn_reg(hs, 1, farr, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources sigterm-ign");

        /* Graceful RmShutdown sends SIGTERM, which child ignores -> child stays alive! */
        CHECK(fn_shut(hs, 0, NULL) == ERROR_SUCCESS, "RmShutdown graceful on SIGTERM-ignoring child");
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT, "SIGTERM-ignoring child still alive");
        RM_PROCESS_INFO_ apps[8];
        UINT need = 0, cnt = 8;
        DWORD reasons = 0;
        CHECK(fn_list(hs, &need, &cnt, apps, &reasons) == ERROR_SUCCESS, "RmGetList after ignored SIGTERM");
        BOOL still_running = FALSE;
        for (UINT i = 0; i < cnt; i++) {
            if (apps[i].Process.dwProcessId == pi.dwProcessId &&
                (apps[i].AppStatus & RM_STATUS_RUNNING_) && !(apps[i].AppStatus & RM_STATUS_STOPPED_))
                still_running = TRUE;
        }
        CHECK(still_running, "still-running child NOT falsely marked RmStatusStopped");

        /* Now force-shutdown (SIGKILL) -> terminates child and marks RmStatusStopped */
        CHECK(fn_shut(hs, RM_FORCE_SHUTDOWN_, NULL) == ERROR_SUCCESS, "RmShutdown force");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child killed by RmForceShutdown");
        need = 0; cnt = 8; reasons = 0;
        CHECK(fn_list(hs, &need, &cnt, apps, &reasons) == ERROR_SUCCESS, "RmGetList after force shutdown");
        BOOL now_stopped = FALSE;
        for (UINT i = 0; i < cnt; i++) {
            if (apps[i].Process.dwProcessId == pi.dwProcessId &&
                (apps[i].AppStatus & RM_STATUS_STOPPED_) && !(apps[i].AppStatus & RM_STATUS_RUNNING_))
                now_stopped = TRUE;
        }
        CHECK(now_stopped, "child reported RmStatusStopped after RmForceShutdown");
        fn_end(hs);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileW(lock_f); DeleteFileW(ready_f);
    FreeLibrary(hrm);
    if (g_fails == 0) printf("RM SIGTERM IGN OK\n");
    return g_fails ? 1 : 0;
}

/* ---- 3. Large-directory (2,000 files) CI lookup cache + invalidation ---- */
static void test_large_dir_ci_cache(const WCHAR *work_dir)
{
    WCHAR bigdir[MAX_PATH], p[MAX_PATH], q[MAX_PATH];
    _snwprintf(bigdir, MAX_PATH, L"%ls\\BigDir_CI", work_dir);
    CreateDirectoryW(bigdir, NULL);

    const int N = 2000;
    for (int i = 0; i < N; i++) {
        _snwprintf(p, MAX_PATH, L"%ls\\Asset_%04d_MiXeD.dat", bigdir, i);
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        else { CHECK(0, "create file %d failed gle=%lu", i, (unsigned long)GetLastError()); break; }
    }

    /* Case-mismatched lookup of all 2,000 files immediately (hits CiDirCache) */
    DWORD t0 = GetTickCount();
    int found = 0;
    for (int i = 0; i < N; i++) {
        _snwprintf(p, MAX_PATH, (i & 1) ? L"%ls\\ASSET_%04d_MIXED.DAT" : L"%ls\\asset_%04d_mixed.dat", bigdir, i);
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) found++;
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(found == N, "CI lookup found %d/%d (dt=%lums)", found, N, (unsigned long)dt);

    /* Immediate create invalidation (zero sleep) */
    _snwprintf(p, MAX_PATH, L"%ls\\NewEntry_Alpha.dat", bigdir);
    _snwprintf(q, MAX_PATH, L"%ls\\newentry_alpha.dat", bigdir);
    CHECK(write_text_file(p, "alpha"), "create NewEntry_Alpha");
    CHECK(GetFileAttributesW(q) != INVALID_FILE_ATTRIBUTES, "immediate CI hit after create");

    /* Immediate rename invalidation */
    _snwprintf(p, MAX_PATH, L"%ls\\Asset_0001_MiXeD.dat", bigdir);
    _snwprintf(q, MAX_PATH, L"%ls\\Renamed_Beta.dat", bigdir);
    CHECK(MoveFileExW(p, q, 0), "rename Asset_0001 -> Renamed_Beta");
    _snwprintf(p, MAX_PATH, L"%ls\\asset_0001_mixed.dat", bigdir);
    _snwprintf(q, MAX_PATH, L"%ls\\RENAMED_BETA.DAT", bigdir);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "old name gone immediately after rename");
    CHECK(GetFileAttributesW(q) != INVALID_FILE_ATTRIBUTES, "new name visible immediately after rename");

    /* Immediate delete invalidation */
    _snwprintf(p, MAX_PATH, L"%ls\\Asset_0002_MiXeD.dat", bigdir);
    CHECK(DeleteFileW(p), "delete Asset_0002");
    _snwprintf(q, MAX_PATH, L"%ls\\asset_0002_mixed.dat", bigdir);
    CHECK(GetFileAttributesW(q) == INVALID_FILE_ATTRIBUTES, "deleted file gone immediately");

    /* Immediate mkdir / rmdir invalidation */
    _snwprintf(p, MAX_PATH, L"%ls\\SubDir_Gamma", bigdir);
    _snwprintf(q, MAX_PATH, L"%ls\\subdir_gamma", bigdir);
    CHECK(CreateDirectoryW(p, NULL), "CreateDirectory SubDir_Gamma");
    DWORD da = GetFileAttributesW(q);
    CHECK(da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_DIRECTORY), "subdir visible immediately");
    CHECK(RemoveDirectoryW(p), "RemoveDirectory SubDir_Gamma");
    CHECK(GetFileAttributesW(q) == INVALID_FILE_ATTRIBUTES, "subdir gone immediately after rmdir");

    /* Cleanup */
    _snwprintf(p, MAX_PATH, L"%ls\\NewEntry_Alpha.dat", bigdir); DeleteFileW(p);
    _snwprintf(p, MAX_PATH, L"%ls\\Renamed_Beta.dat", bigdir); DeleteFileW(p);
    for (int i = 0; i < N; i++) {
        _snwprintf(p, MAX_PATH, L"%ls\\Asset_%04d_MiXeD.dat", bigdir, i);
        DeleteFileW(p);
    }
    RemoveDirectoryW(bigdir);
}

/* ---- 4. NTFS junctions & reparse points + symlink loop protection ---- */
static void test_reparse_and_junctions(const WCHAR *work_dir)
{
    WCHAR target_dir[MAX_PATH], target_file[MAX_PATH], junc_dir[MAX_PATH], via_junc[MAX_PATH];
    _snwprintf(target_dir, MAX_PATH, L"%ls\\junc_target", work_dir);
    _snwprintf(target_file, MAX_PATH, L"%ls\\hello.txt", target_dir);
    _snwprintf(junc_dir, MAX_PATH, L"%ls\\junc_point", work_dir);
    _snwprintf(via_junc, MAX_PATH, L"%ls\\hello.txt", junc_dir);

    CreateDirectoryW(target_dir, NULL);
    CHECK(write_text_file(target_file, "junction-payload"), "create target file");
    CHECK(CreateDirectoryW(junc_dir, NULL), "create empty dir for junction");

    /* Build IO_REPARSE_TAG_MOUNT_POINT REPARSE_DATA_BUFFER */
    WCHAR sub_name[MAX_PATH + 8];
    _snwprintf(sub_name, MAX_PATH + 8, L"\\??\\%ls", target_dir);
    USHORT sub_bytes = (USHORT)(wcslen(sub_name) * sizeof(WCHAR));
    USHORT prt_bytes = (USHORT)(wcslen(target_dir) * sizeof(WCHAR));
    USHORT data_len = (USHORT)(8 + sub_bytes + 2 + prt_bytes + 2);
    DWORD total_len = 8 + data_len;
    BYTE *rbuf = (BYTE *)calloc(1, total_len);
    *(DWORD *)(rbuf + 0) = 0xA0000003u; /* IO_REPARSE_TAG_MOUNT_POINT */
    *(WORD *)(rbuf + 4) = data_len;
    *(WORD *)(rbuf + 6) = 0;
    *(WORD *)(rbuf + 8) = 0;
    *(WORD *)(rbuf + 10) = sub_bytes;
    *(WORD *)(rbuf + 12) = (WORD)(sub_bytes + 2);
    *(WORD *)(rbuf + 14) = prt_bytes;
    memcpy(rbuf + 16, sub_name, sub_bytes);
    memcpy(rbuf + 16 + sub_bytes + 2, target_dir, prt_bytes);

    HANDLE hj = CreateFileW(junc_dir, GENERIC_WRITE | GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hj != INVALID_HANDLE_VALUE, "open junction dir");
    DWORD got = 0;
    CHECK(DeviceIoControl(hj, FSCTL_SET_REPARSE_POINT, rbuf, total_len, NULL, 0, &got, NULL),
          "FSCTL_SET_REPARSE_POINT mount point (gle=%lu)", (unsigned long)GetLastError());
    free(rbuf);
    CloseHandle(hj);

    /* Check FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY */
    DWORD ja = GetFileAttributesW(junc_dir);
    CHECK(ja != INVALID_FILE_ATTRIBUTES && (ja & FILE_ATTRIBUTE_REPARSE_POINT) && (ja & FILE_ATTRIBUTE_DIRECTORY),
          "junction attrs=%#lx", (unsigned long)ja);

    /* Open file through junction and verify content + GetFinalPathNameByHandleW */
    char txt[64] = { 0 };
    CHECK(read_text_file(via_junc, txt, sizeof(txt)) && strcmp(txt, "junction-payload") == 0,
          "read through junction='%s'", txt);
    HANDLE hf = CreateFileW(via_junc, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open via junction");
    if (hf != INVALID_HANDLE_VALUE) {
        WCHAR fp[MAX_PATH] = { 0 };
        DWORD fl = GetFinalPathNameByHandleW(hf, fp, MAX_PATH, VOLUME_NAME_DOS);
        CHECK(fl > 0 && wcsstr(fp, L"junc_target") != NULL, "GetFinalPathNameByHandleW='%ls'", fp);
        CloseHandle(hf);
    }

    /* FSCTL_GET_REPARSE_POINT + FSCTL_DELETE_REPARSE_POINT */
    hj = CreateFileW(junc_dir, GENERIC_READ | GENERIC_WRITE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                     OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hj != INVALID_HANDLE_VALUE, "reopen junction with OPEN_REPARSE_POINT");
    if (hj != INVALID_HANDLE_VALUE) {
        BYTE gbuf[2048] = { 0 };
        got = 0;
        CHECK(DeviceIoControl(hj, FSCTL_GET_REPARSE_POINT, NULL, 0, gbuf, sizeof(gbuf), &got, NULL) && got >= 28,
              "FSCTL_GET_REPARSE_POINT (gle=%lu got=%lu)", (unsigned long)GetLastError(), (unsigned long)got);
        CHECK(*(DWORD *)(gbuf + 0) == 0xA0000003u, "reparse tag=%#lx", (unsigned long)*(DWORD *)gbuf);

        BYTE dbuf[8] = { 0 };
        *(DWORD *)(dbuf + 0) = 0xA0000003u;
        CHECK(DeviceIoControl(hj, FSCTL_DELETE_REPARSE_POINT, dbuf, 8, NULL, 0, &got, NULL),
              "FSCTL_DELETE_REPARSE_POINT (gle=%lu)", (unsigned long)GetLastError());
        CloseHandle(hj);
    }

    /* Junction is back to plain empty dir; target file still intact */
    ja = GetFileAttributesW(junc_dir);
    CHECK(ja != INVALID_FILE_ATTRIBUTES && !(ja & FILE_ATTRIBUTE_REPARSE_POINT) && (ja & FILE_ATTRIBUTE_DIRECTORY),
          "post-delete junction attrs=%#lx", (unsigned long)ja);
    CHECK(GetFileAttributesW(target_file) != INVALID_FILE_ATTRIBUTES, "target file preserved after junction delete");

    /* CreateSymbolicLinkW bad-pointer probing + symlink loop -> ERROR_CANT_RESOLVE_FILENAME (1921) */
    SetLastError(0);
    CHECK(!CreateSymbolicLinkW((const WCHAR *)(uintptr_t)0x1000, L"tgt", 0) && GetLastError() == ERROR_NOACCESS,
          "CreateSymbolicLinkW bad link ptr gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreateSymbolicLinkA((const char *)(uintptr_t)0x1000, "tgt", 0) && GetLastError() == ERROR_NOACCESS,
          "CreateSymbolicLinkA bad link ptr gle=%lu", (unsigned long)GetLastError());

    WCHAR loop_a[MAX_PATH], loop_b[MAX_PATH];
    _snwprintf(loop_a, MAX_PATH, L"%ls\\loop_a", work_dir);
    _snwprintf(loop_b, MAX_PATH, L"%ls\\loop_b", work_dir);
    CHECK(CreateSymbolicLinkW(loop_a, loop_b, 0) != 0, "create loop_a -> loop_b");
    CHECK(CreateSymbolicLinkW(loop_b, loop_a, 0) != 0, "create loop_b -> loop_a");
    SetLastError(0);
    HANDLE hloop = CreateFileW(loop_a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hloop == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANT_RESOLVE_FILENAME,
          "symlink loop CreateFileW gle=%lu", (unsigned long)GetLastError());
    DeleteFileW(loop_a);
    DeleteFileW(loop_b);
    RemoveDirectoryW(junc_dir);
    DeleteFileW(target_file);
    RemoveDirectoryW(target_dir);
}

/* ---- 5. Cross-process share-mode locking + crash cleanup + DELETE_ON_CLOSE ---- */
static void test_cross_process_share_modes(const WCHAR *self_exe, const WCHAR *work_dir)
{
    WCHAR sf[MAX_PATH], rf[MAX_PATH], mv[MAX_PATH], cmd[MAX_PATH * 3];
    _snwprintf(sf, MAX_PATH, L"%ls\\xproc_share.dat", work_dir);
    _snwprintf(rf, MAX_PATH, L"%ls\\xproc_ready.dat", work_dir);
    _snwprintf(mv, MAX_PATH, L"%ls\\xproc_moved.dat", work_dir);
    DeleteFileW(sf); DeleteFileW(rf); DeleteFileW(mv);

    /* Part A: child holds GENERIC_READ|GENERIC_WRITE with FILE_SHARE_READ only (denies write & delete) */
    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" --share-holder \"%ls\" \"%ls\" deny_wd", self_exe, sf, rf);
    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };
    si.cb = sizeof(si);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn share-holder deny_wd");
    if (pi.hProcess) {
        CHECK(wait_for_file(rf, 5000), "share-holder ready");

        /* Compatible read-only open (sharing read|write) succeeds */
        HANDLE hr = CreateFileW(sf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hr != INVALID_HANDLE_VALUE, "compatible cross-proc read succeeded (gle=%lu)", (unsigned long)GetLastError());
        if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);

        /* Conflicting write open fails with ERROR_SHARING_VIOLATION */
        SetLastError(0);
        HANDLE hw = CreateFileW(sf, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
              "conflicting cross-proc write gle=%lu", (unsigned long)GetLastError());

        /* Delete & rename fail with ERROR_SHARING_VIOLATION (child did not share delete) */
        SetLastError(0);
        CHECK(!DeleteFileW(sf) && GetLastError() == ERROR_SHARING_VIOLATION,
              "cross-proc DeleteFileW without SHARE_DELETE gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!MoveFileExW(sf, mv, 0) && GetLastError() == ERROR_SHARING_VIOLATION,
              "cross-proc MoveFileExW without SHARE_DELETE gle=%lu", (unsigned long)GetLastError());

        /* Simulate abrupt crash (TerminateProcess) -> kernel releases OFD locks, zero stale locks */
        CHECK(TerminateProcess(pi.hProcess, 1), "TerminateProcess share-holder");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "share-holder terminated");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        HANDLE hexcl = CreateFileW(sf, GENERIC_READ | GENERIC_WRITE, 0,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hexcl != INVALID_HANDLE_VALUE, "exclusive open after child crash succeeded (gle=%lu)",
              (unsigned long)GetLastError());
        if (hexcl != INVALID_HANDLE_VALUE) CloseHandle(hexcl);
        CHECK(DeleteFileW(sf), "delete after child crash succeeded");
    }
    DeleteFileW(rf);

    /* Part B: cross-process FILE_FLAG_DELETE_ON_CLOSE + FILE_SHARE_DELETE */
    WCHAR doc_f[MAX_PATH], doc_r[MAX_PATH], doc_go[MAX_PATH];
    _snwprintf(doc_f, MAX_PATH, L"%ls\\xproc_doc.dat", work_dir);
    _snwprintf(doc_r, MAX_PATH, L"%ls\\xproc_doc_ready.dat", work_dir);
    _snwprintf(doc_go, MAX_PATH, L"%ls.go", doc_r);
    DeleteFileW(doc_f); DeleteFileW(doc_r); DeleteFileW(doc_go);

    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" --share-holder \"%ls\" \"%ls\" doc", self_exe, doc_f, doc_r);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn share-holder doc");
    if (pi.hProcess) {
        CHECK(wait_for_file(doc_r, 5000), "share-holder doc ready");

        /* Parent opens with FILE_SHARE_READ|WRITE|DELETE */
        HANDLE hp = CreateFileW(doc_f, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hp != INVALID_HANDLE_VALUE, "parent open of DOC file succeeded (gle=%lu)", (unsigned long)GetLastError());

        /* Tell child to close its DELETE_ON_CLOSE handle and exit */
        write_text_file(doc_go, "go");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "doc child exited");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        /* File is now delete-pending: new opens fail with ERROR_ACCESS_DENIED, existing handle still reads */
        SetLastError(0);
        HANDLE hnew = CreateFileW(doc_f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hnew == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "new open on cross-proc delete-pending gle=%lu", (unsigned long)GetLastError());
        if (hp != INVALID_HANDLE_VALUE) {
            char dbuf[32] = { 0 };
            DWORD rd = 0;
            CHECK(ReadFile(hp, dbuf, sizeof(dbuf) - 1, &rd, NULL) && rd == 11 && strcmp(dbuf, "doc-payload") == 0,
                  "existing handle still reads delete-pending file");
            CloseHandle(hp);
        }
        /* Once last handle closes, file is deleted */
        CHECK(GetFileAttributesW(doc_f) == INVALID_FILE_ATTRIBUTES, "DOC file deleted after last handle closed");
    }
    DeleteFileW(doc_r);
    DeleteFileW(doc_go);
}

int wmain(int argc, WCHAR **argv)
{
    WCHAR self_exe[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    if (argc >= 2) {
        if (wcscmp(argv[1], L"--rm-holder") == 0 && argc >= 4)
            return run_rm_holder(argv[2], argv[3]);
        if (wcscmp(argv[1], L"--share-holder") == 0 && argc >= 5)
            return run_share_holder(argv[2], argv[3], argv[4]);
        if (wcscmp(argv[1], L"--pfr-warm-check") == 0)
            return run_pfr_warm_check();
        if (wcscmp(argv[1], L"--pfr-handover-child") == 0)
            return run_pfr_handover_child();
        if (wcscmp(argv[1], L"--pfr-stage") == 0)
            return run_pfr_stage(self_exe);
        if (wcscmp(argv[1], L"--pfr-verify") == 0)
            return run_pfr_verify();
        if (wcscmp(argv[1], L"--rm-sigterm-ign") == 0)
            return run_rm_sigterm_ign(self_exe);
    }

    WCHAR work_dir[MAX_PATH];
    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    _snwprintf(work_dir, MAX_PATH, L"%ls\\p6b_1440_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work_dir, NULL);

    test_restart_manager(self_exe, work_dir);
    test_large_dir_ci_cache(work_dir);
    test_reparse_and_junctions(work_dir);
    test_cross_process_share_modes(self_exe, work_dir);

    RemoveDirectoryW(work_dir);

    if (g_fails == 0) {
        printf("TEST_P6B_PFR_RM_FS_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_P6B_PFR_RM_FS_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

int main(int argc, char **argv)
{
    WCHAR **wargv = (WCHAR **)calloc((size_t)(argc + 1), sizeof(WCHAR *));
    for (int i = 0; i < argc; i++) {
        int n = MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, NULL, 0);
        wargv[i] = (WCHAR *)calloc((size_t)(n > 0 ? n : 1), sizeof(WCHAR));
        if (n > 0) MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, wargv[i], n);
    }
    int r = wmain(argc, wargv);
    for (int i = 0; i < argc; i++) free(wargv[i]);
    free(wargv);
    return r;
}
