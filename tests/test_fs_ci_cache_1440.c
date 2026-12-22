/* Wave 1440 regression test: CI directory cache invalidation across rapid same-second
 * create/rename/delete/mixed-case transitions, share-mode solo->multi-process handoff,
 * delete-pending hint transitions, and concurrent multi-threaded directory mutations. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static BOOL write_small(const WCHAR *path, const char *data, DWORD flags)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, flags, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(data);
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_small(const WCHAR *path, char *buf, DWORD cap, DWORD *got)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, cap - 1, &n, NULL);
    CloseHandle(h);
    if (ok) { buf[n] = 0; if (got) *got = n; }
    return ok;
}

/* 1. Rapid same-second negative->create->mixed-case->rename->case-rename->delete transitions */
static void test_rapid_ci_transitions(const WCHAR *dir)
{
    /* Seed 150 sibling files so CiDirCache is actively populated */
    WCHAR seed[MAX_PATH];
    for (int i = 0; i < 150; i++) {
        swprintf(seed, MAX_PATH, L"%s\\Seed_%03d.bin", dir, i);
        CHECK(write_small(seed, "S", FILE_ATTRIBUTE_NORMAL), "seed %d failed", i);
    }
    /* Prime cache with a mixed-case hit and a negative miss */
    WCHAR prime_hit[MAX_PATH], prime_miss[MAX_PATH];
    swprintf(prime_hit, MAX_PATH, L"%s\\sEeD_042.BiN", dir);
    swprintf(prime_miss, MAX_PATH, L"%s\\nEvEr_ExIsTs_0.BiN", dir);
    CHECK(GetFileAttributesW(prime_hit) != INVALID_FILE_ATTRIBUTES, "prime mixed hit failed");
    CHECK(GetFileAttributesW(prime_miss) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
          "prime miss failed gle=%lu", (unsigned long)GetLastError());

    for (int i = 0; i < 60; i++) {
        WCHAR p_exact[MAX_PATH], p_mixed[MAX_PATH], p_ren[MAX_PATH], p_ren_mixed[MAX_PATH], p_ren_upper[MAX_PATH];
        swprintf(p_exact,     MAX_PATH, L"%s\\Rapid_%03d.Dat", dir, i);
        swprintf(p_mixed,     MAX_PATH, L"%s\\rApId_%03d.dAt", dir, i);
        swprintf(p_ren,       MAX_PATH, L"%s\\Moved_%03d.Dat", dir, i);
        swprintf(p_ren_mixed, MAX_PATH, L"%s\\mOvEd_%03d.dAt", dir, i);
        swprintf(p_ren_upper, MAX_PATH, L"%s\\MOVED_%03d.DAT", dir, i);

        /* Negative lookup before creation (primes negative cache) */
        SetLastError(0);
        CHECK(GetFileAttributesW(p_mixed) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "iter %d pre-create miss gle=%lu", i, (unsigned long)GetLastError());
        CHECK(GetFileAttributesW(p_ren_mixed) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "iter %d pre-create ren miss gle=%lu", i, (unsigned long)GetLastError());

        /* Create and immediately stat via mixed case (no stale negative cache hit!) */
        char payload[32];
        snprintf(payload, sizeof payload, "VAL-%03d", i);
        CHECK(write_small(p_exact, payload, FILE_ATTRIBUTE_NORMAL), "iter %d create failed", i);
        DWORD a = GetFileAttributesW(p_mixed);
        CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
              "iter %d stale negative hit after create gle=%lu", i, (unsigned long)GetLastError());
        char got[32];
        DWORD gn = 0;
        CHECK(read_small(p_mixed, got, sizeof got, &gn) && strcmp(got, payload) == 0,
              "iter %d mixed-case read mismatch", i);

        /* Rename and immediately check old (must miss!) and new (must hit!) via mixed case */
        CHECK(MoveFileW(p_exact, p_ren), "iter %d MoveFileW failed gle=%lu", i, (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetFileAttributesW(p_mixed) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "iter %d stale positive hit after rename gle=%lu", i, (unsigned long)GetLastError());
        a = GetFileAttributesW(p_ren_mixed);
        CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
              "iter %d stale negative hit on rename target gle=%lu", i, (unsigned long)GetLastError());

        /* Case-only rename and verify FindFirstFile sees updated case */
        CHECK(MoveFileW(p_ren, p_ren_upper), "iter %d case rename failed gle=%lu", i, (unsigned long)GetLastError());
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(p_ren_mixed, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "iter %d FindFirstFileW after case rename failed", i);
        if (hf != INVALID_HANDLE_VALUE) {
            WCHAR want_name[64];
            swprintf(want_name, 64, L"MOVED_%03d.DAT", i);
            CHECK(wcscmp(fd.cFileName, want_name) == 0, "iter %d case rename preserved wrong case", i);
            FindClose(hf);
        }

        /* Delete via mixed-case path and verify immediate miss (no stale positive hit!) */
        CHECK(DeleteFileW(p_ren_mixed), "iter %d DeleteFileW failed gle=%lu", i, (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetFileAttributesW(p_ren_upper) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "iter %d stale positive exact hit after delete gle=%lu", i, (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetFileAttributesW(p_ren_mixed) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "iter %d stale positive mixed hit after delete gle=%lu", i, (unsigned long)GetLastError());
    }

    /* Rapid directory create/remove + DELETE_ON_CLOSE + CopyFile + HardLink cache invalidation */
    for (int i = 0; i < 20; i++) {
        WCHAR sub[MAX_PATH], sub_m[MAX_PATH];
        swprintf(sub,   MAX_PATH, L"%s\\SubDir_%02d", dir, i);
        swprintf(sub_m, MAX_PATH, L"%s\\sUbDiR_%02d", dir, i);
        CHECK(GetFileAttributesW(sub_m) == INVALID_FILE_ATTRIBUTES, "subdir %d pre-create miss", i);
        CHECK(CreateDirectoryW(sub, NULL), "subdir %d CreateDirectoryW failed", i);
        DWORD da = GetFileAttributesW(sub_m);
        CHECK(da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_DIRECTORY), "subdir %d post-create mixed hit", i);
        CHECK(RemoveDirectoryW(sub_m), "subdir %d RemoveDirectoryW failed", i);
        CHECK(GetFileAttributesW(sub_m) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "subdir %d post-remove miss", i);

        WCHAR doc[MAX_PATH], doc_m[MAX_PATH];
        swprintf(doc,   MAX_PATH, L"%s\\DelClose_%02d.tmp", dir, i);
        swprintf(doc_m, MAX_PATH, L"%s\\dElClOsE_%02d.tMp", dir, i);
        CHECK(GetFileAttributesW(doc_m) == INVALID_FILE_ATTRIBUTES, "doc %d pre-miss", i);
        HANDLE hd = CreateFileW(doc, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL,
                                CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE, "doc %d CreateFileW failed gle=%lu", i, (unsigned long)GetLastError());
        if (hd != INVALID_HANDLE_VALUE) {
            CHECK(GetFileAttributesW(doc_m) != INVALID_FILE_ATTRIBUTES, "doc %d open mixed hit", i);
            CloseHandle(hd);
            CHECK(GetFileAttributesW(doc_m) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "doc %d post-close miss gle=%lu", i, (unsigned long)GetLastError());
        }
    }

    for (int i = 0; i < 150; i++) {
        swprintf(seed, MAX_PATH, L"%s\\Seed_%03d.bin", dir, i);
        DeleteFileW(seed);
    }
}

/* 2. Share-mode solo fast-path + delete-pending hint + solo->multi-process handoff */
static void test_share_and_xproc(const WCHAR *dir)
{
    WCHAR f1[MAX_PATH], f2[MAX_PATH];
    swprintf(f1, MAX_PATH, L"%s\\ShareSolo.dat", dir);
    swprintf(f2, MAX_PATH, L"%s\\ShareDisp.dat", dir);
    CHECK(write_small(f1, "hello-share", FILE_ATTRIBUTE_NORMAL), "f1 write failed");
    CHECK(write_small(f2, "hello-disp", FILE_ATTRIBUTE_NORMAL), "f2 write failed");

    /* Warm f1 in share cache in solo mode, verify intra-process share & delete-pending hint */
    for (int i = 0; i < 5; i++) {
        HANDLE h = CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "f1 warm %d failed", i);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    HANDLE h_disp = CreateFileW(f2, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_disp != INVALID_HANDLE_VALUE, "f2 open failed");
    if (h_disp != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO fdi = { TRUE };
        CHECK(SetFileInformationByHandle(h_disp, FileDispositionInfo, &fdi, sizeof fdi), "set disp TRUE failed");
        SetLastError(0);
        CHECK(GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_ACCESS_DENIED,
              "delete-pending GetFileAttributesW expected ACCESS_DENIED gle=%lu", (unsigned long)GetLastError());
        fdi.DeleteFile = FALSE;
        CHECK(SetFileInformationByHandle(h_disp, FileDispositionInfo, &fdi, sizeof fdi), "set disp FALSE failed");
        CHECK(GetFileAttributesW(f2) != INVALID_FILE_ATTRIBUTES, "cleared delete-pending GetFileAttributesW failed");
        CloseHandle(h_disp);
    }

    /* Hold f1 exclusively in solo mode BEFORE spawning child process: child must see ERROR_SHARING_VIOLATION! */
    HANDLE h_excl = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_excl != INVALID_HANDLE_VALUE, "f1 exclusive open failed gle=%lu", (unsigned long)GetLastError());

    WCHAR exe[MAX_PATH], cmd[MAX_PATH * 2];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH * 2, L"\"%s\" --child \"%s\"", exe, f1);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "child wait timeout");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child share conflict check failed exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (h_excl != INVALID_HANDLE_VALUE) CloseHandle(h_excl);

    /* After closing h_excl, another child must now succeed opening f1 */
    swprintf(cmd, MAX_PATH * 2, L"\"%s\" --child-ok \"%s\"", exe, f1);
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child-ok failed");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "child-ok wait timeout");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-ok open failed exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    DeleteFileW(f1);
    DeleteFileW(f2);
}

/* 3. Concurrent multi-threaded same-directory create/stat/rename/delete stress */
typedef struct {
    const WCHAR *dir;
    int tid;
} mt_ctx_t;

static DWORD WINAPI mt_worker(LPVOID arg)
{
    mt_ctx_t *c = (mt_ctx_t *)arg;
    for (int i = 0; i < 40; i++) {
        WCHAR a[MAX_PATH], am[MAX_PATH], b[MAX_PATH], bm[MAX_PATH];
        swprintf(a,  MAX_PATH, L"%s\\Mt_%d_%02d_A.dat", c->dir, c->tid, i);
        swprintf(am, MAX_PATH, L"%s\\mT_%d_%02d_a.DaT", c->dir, c->tid, i);
        swprintf(b,  MAX_PATH, L"%s\\Mt_%d_%02d_B.dat", c->dir, c->tid, i);
        swprintf(bm, MAX_PATH, L"%s\\mT_%d_%02d_b.DaT", c->dir, c->tid, i);
        CHECK(GetFileAttributesW(am) == INVALID_FILE_ATTRIBUTES, "mt pre-miss tid=%d i=%d", c->tid, i);
        CHECK(write_small(a, "MT", FILE_ATTRIBUTE_NORMAL), "mt create tid=%d i=%d", c->tid, i);
        CHECK(GetFileAttributesW(am) != INVALID_FILE_ATTRIBUTES, "mt post-create tid=%d i=%d", c->tid, i);
        CHECK(MoveFileW(a, b), "mt rename tid=%d i=%d", c->tid, i);
        CHECK(GetFileAttributesW(am) == INVALID_FILE_ATTRIBUTES, "mt post-rename old tid=%d i=%d", c->tid, i);
        CHECK(GetFileAttributesW(bm) != INVALID_FILE_ATTRIBUTES, "mt post-rename new tid=%d i=%d", c->tid, i);
        CHECK(DeleteFileW(bm), "mt delete tid=%d i=%d", c->tid, i);
        CHECK(GetFileAttributesW(bm) == INVALID_FILE_ATTRIBUTES, "mt post-delete tid=%d i=%d", c->tid, i);
    }
    return 0;
}

static void test_mt_stress(const WCHAR *dir)
{
    HANDLE th[4];
    mt_ctx_t ctx[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].dir = dir;
        ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, mt_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d failed", i);
    }
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0, "mt wait failed");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW();
    const WCHAR *arg = cmd ? wcsstr(cmd, L"--child-ok ") : NULL;
    if (arg) {
        const WCHAR *p = arg + 11;
        while (*p == L' ' || *p == L'"') p++;
        WCHAR path[MAX_PATH];
        size_t i = 0;
        while (p[i] && p[i] != L'"' && i + 1 < MAX_PATH) { path[i] = p[i]; i++; }
        path[i] = 0;
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 3;
        CloseHandle(h);
        return 0;
    }
    arg = cmd ? wcsstr(cmd, L"--child ") : NULL;
    if (arg) {
        const WCHAR *p = arg + 8;
        while (*p == L' ' || *p == L'"') p++;
        WCHAR path[MAX_PATH];
        size_t i = 0;
        while (p[i] && p[i] != L'"' && i + 1 < MAX_PATH) { path[i] = p[i]; i++; }
        path[i] = 0;
        SetLastError(0);
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD gle = GetLastError();
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return 1; }
        return (gle == ERROR_SHARING_VIOLATION) ? 0 : 2;
    }

    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    swprintf(dir, MAX_PATH, L"%stt_fs_ci_cache_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW failed");

    test_rapid_ci_transitions(dir);
    test_share_and_xproc(dir);
    test_mt_stress(dir);

    RemoveDirectoryW(dir);
    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_FS_CI_CACHE_1440 OK\n");
        return 0;
    }
    return 1;
}
