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

/* 2b. Regression for review #1 + PC-1/Win11 26100 parity (own-tests/table.tsv:12564-12565):
 * TerminateProcess on the sole FileDispositionInfo(TRUE) holder deletes fa; recreating fa
 * in a fresh solo child must not inherit stale delete_pending even after unrelated fb sets h->del_pending=1. */
static void test_stale_delpend_after_crash(const WCHAR *dir)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR rt_win[MAX_PATH], rt_unix[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH], ev_name[64];
    swprintf(rt_win, MAX_PATH, L"Z:\\tmp\\tt_ci_rt_%lu", (unsigned long)pid);
    swprintf(rt_unix, MAX_PATH, L"/tmp/tt_ci_rt_%lu", (unsigned long)pid);
    swprintf(fa, MAX_PATH, L"%s\\StaleInnocent.dat", dir);
    swprintf(fb, MAX_PATH, L"%s\\StaleOther.dat", dir);
    swprintf(ev_name, 64, L"Local\\tt_ci_kill_ev_%lu", (unsigned long)pid);
    CHECK(CreateDirectoryW(rt_win, NULL), "create isolated XDG_RUNTIME_DIR failed gle=%lu", (unsigned long)GetLastError());
    CHECK(write_small(fa, "keep-me-alive", FILE_ATTRIBUTE_NORMAL), "fa write failed");
    CHECK(write_small(fb, "other-file", FILE_ATTRIBUTE_NORMAL), "fb write failed");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEventW failed");

    WCHAR old_rt[MAX_PATH];
    DWORD old_n = GetEnvironmentVariableW(L"XDG_RUNTIME_DIR", old_rt, MAX_PATH);
    SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", rt_unix);

    WCHAR exe[MAX_PATH], cmd[MAX_PATH * 3];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH * 3, L"\"%s\" --child-kill-delpend \"%s\" \"%s\"", exe, ev_name, fa);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn kill-delpend child failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "kill-delpend ready wait failed");
        CHECK(TerminateProcess(pi.hProcess, 9), "TerminateProcess failed");
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "kill-delpend exit wait failed");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Fresh solo child in the same XDG_RUNTIME_DIR verifies fa was settled/deleted by PC-1/Win11,
     * recreates fa, marks unrelated fb delete-pending, and verifies fa is NOT ACCESS_DENIED and NOT deleted on close. */
    swprintf(cmd, MAX_PATH * 3, L"\"%s\" --child-verify-stale \"%s\" \"%s\"", exe, fa, fb);
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn verify-stale child failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "verify-stale wait failed");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "stale delete_pending regression failed exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (old_n > 0 && old_n < MAX_PATH) SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", old_rt);
    else SetEnvironmentVariableW(L"XDG_RUNTIME_DIR", NULL);
    if (ev) CloseHandle(ev);

    /* Confirm fa still exists with intact contents */
    char got[32];
    DWORD gn = 0;
    CHECK(read_small(fa, got, sizeof got, &gn) && strcmp(got, "keep-me-alive") == 0,
          "fa missing or corrupted after stale delete_pending recovery");
    DeleteFileW(fa);
    DeleteFileW(fb);
    /* Clean up isolated runtime dir */
    WCHAR sh_dir[MAX_PATH], sh_pat[MAX_PATH];
    swprintf(sh_dir, MAX_PATH, L"%s\\titania-share", rt_win);
    swprintf(sh_pat, MAX_PATH, L"%s\\*", sh_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(sh_pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) {
                WCHAR p[MAX_PATH];
                swprintf(p, MAX_PATH, L"%s\\%s", sh_dir, fd.cFileName);
                DeleteFileW(p);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(sh_dir);
    RemoveDirectoryW(rt_win);
}

/* 2c. Regression for review #2: concurrent atomic MoveFileExW(REPLACE_EXISTING) vs exclusive open
 * must bind share locks to the opened fd's real inode (fstat), never pre-open lstat. */
typedef struct {
    const WCHAR *target;
    const WCHAR *tmp;
    volatile LONG stop;
} repl_ctx_t;

static DWORD WINAPI replacer_worker(LPVOID arg)
{
    repl_ctx_t *c = (repl_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (write_small(c->tmp, "R", FILE_ATTRIBUTE_NORMAL))
            MoveFileExW(c->tmp, c->target, MOVEFILE_REPLACE_EXISTING);
    }
    DeleteFileW(c->tmp);
    return 0;
}

static void test_concurrent_replace_fstat(const WCHAR *dir)
{
    WCHAR target[MAX_PATH], tmp[MAX_PATH];
    swprintf(target, MAX_PATH, L"%s\\ReplTarget.dat", dir);
    swprintf(tmp, MAX_PATH, L"%s\\ReplTmp.dat", dir);
    CHECK(write_small(target, "INIT", FILE_ATTRIBUTE_NORMAL), "repl init write failed");

    repl_ctx_t rc = { target, tmp, 0 };
    HANDLE th = CreateThread(NULL, 0, replacer_worker, &rc, 0, NULL);
    CHECK(th != NULL, "replacer CreateThread failed");
    for (int i = 0; i < 300; i++) {
        HANDLE h1 = CreateFileW(target, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 == INVALID_HANDLE_VALUE) continue;
        BY_HANDLE_FILE_INFORMATION fi1 = {}, fi2 = {};
        BOOL got1 = GetFileInformationByHandle(h1, &fi1);
        HANDLE h2 = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) {
            /* Allowed ONLY if target was atomically replaced with a different inode between h1 and h2! */
            BOOL got2 = GetFileInformationByHandle(h2, &fi2);
            CHECK(got1 && got2 &&
                  (fi1.nFileIndexHigh != fi2.nFileIndexHigh || fi1.nFileIndexLow != fi2.nFileIndexLow),
                  "share=0 bypassed on same inode during concurrent replace (iter %d)", i);
            CloseHandle(h2);
        }
        CloseHandle(h1);
    }
    InterlockedExchange(&rc.stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    DeleteFileW(target);
    DeleteFileW(tmp);
}

/* 2d. Regression for review #3: readable non-searchable (chmod 0444) dir must report ERROR_ACCESS_DENIED,
 * never ERROR_FILE_NOT_FOUND from CiDirCache settled miss. */
static void test_noexec_dir_eacces(void)
{
    WCHAR ndir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"TT_TEST_NOEXEC_DIR", ndir, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    WCHAR probe[MAX_PATH];
    swprintf(probe, MAX_PATH, L"%s\\no_such_in_0444.dat", ndir);
    for (int pass = 0; pass < 3; pass++) {
        if (pass == 1) Sleep(65);   /* ensure CiDirCache entry settles across 50ms window */
        SetLastError(0);
        DWORD a = GetFileAttributesW(probe);
        DWORD g1 = GetLastError();
        CHECK(a == INVALID_FILE_ATTRIBUTES && g1 == ERROR_ACCESS_DENIED,
              "noexec dir GetFileAttributesW pass=%d expected ACCESS_DENIED(5), got a=0x%lx gle=%lu",
              pass, (unsigned long)a, (unsigned long)g1);
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        SetLastError(0);
        BOOL ok = GetFileAttributesExW(probe, GetFileExInfoStandard, &fad);
        DWORD g2 = GetLastError();
        CHECK(!ok && g2 == ERROR_ACCESS_DENIED,
              "noexec dir GetFileAttributesExW pass=%d expected ACCESS_DENIED(5), got ok=%d gle=%lu",
              pass, ok, (unsigned long)g2);
    }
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
        CHECK(GetFileAttributesW(bm) != INVALID_FILE_ATTRIBUTES, "mt post-rename new tid=%d i=%d gle=%lu", c->tid, i, (unsigned long)GetLastError());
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

static const WCHAR *parse_quoted_arg(const WCHAR *p, WCHAR *out, size_t cap)
{
    while (*p == L' ') p++;
    BOOL quoted = (*p == L'"');
    if (quoted) p++;
    size_t i = 0;
    while (*p && (quoted ? (*p != L'"') : (*p != L' '))) {
        if (i + 1 < cap) out[i++] = *p;
        p++;
    }
    out[i] = 0;
    if (quoted && *p == L'"') p++;
    return p;
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW();
    const WCHAR *arg = cmd ? wcsstr(cmd, L"--child-kill-delpend ") : NULL;
    if (arg) {
        WCHAR ev_name[128], path[MAX_PATH];
        const WCHAR *rest = parse_quoted_arg(arg + 21, ev_name, 128);
        parse_quoted_arg(rest, path, MAX_PATH);
        HANDLE h = CreateFileW(path, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 10;
        FILE_DISPOSITION_INFO fdi = { TRUE };
        if (!SetFileInformationByHandle(h, FileDispositionInfo, &fdi, sizeof fdi)) return 11;
        HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name);
        if (!ev) return 12;
        SetEvent(ev);
        Sleep(60000);
        return 13;
    }
    arg = cmd ? wcsstr(cmd, L"--child-verify-stale ") : NULL;
    if (arg) {
        WCHAR fa[MAX_PATH], fb[MAX_PATH];
        const WCHAR *rest = parse_quoted_arg(arg + 21, fa, MAX_PATH);
        parse_quoted_arg(rest, fb, MAX_PATH);
        /* Win11 26100 & PC-1: TerminateProcess on the sole FileDispositionInfo(TRUE) holder deletes fa. */
        SetLastError(0);
        HANDLE ha = CreateFileW(fa, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha != INVALID_HANDLE_VALUE) { CloseHandle(ha); return 20; }
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return 25;
        /* Recreate fa at the same path; stale delete_pending must NOT linger on fa or leak from unrelated fb. */
        if (!write_small(fa, "keep-me-alive", FILE_ATTRIBUTE_NORMAL)) return 26;
        ha = CreateFileW(fa, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha == INVALID_HANDLE_VALUE) return 27;
        /* Mark unrelated fb delete-pending so h->del_pending becomes 1. */
        HANDLE hb = CreateFileW(fb, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hb == INVALID_HANDLE_VALUE) { CloseHandle(ha); return 21; }
        FILE_DISPOSITION_INFO fdi = { TRUE };
        if (!SetFileInformationByHandle(hb, FileDispositionInfo, &fdi, sizeof fdi)) {
            CloseHandle(hb); CloseHandle(ha); return 22;
        }
        /* Recreated fa must NOT appear delete-pending and must NOT be deleted when ha closes! */
        if (GetFileAttributesW(fa) == INVALID_FILE_ATTRIBUTES) {
            CloseHandle(hb); CloseHandle(ha); return 23;
        }
        CloseHandle(ha);
        if (GetFileAttributesW(fa) == INVALID_FILE_ATTRIBUTES) {
            CloseHandle(hb); return 24;
        }
        CloseHandle(hb);
        return 0;
    }
    arg = cmd ? wcsstr(cmd, L"--child-ok ") : NULL;
    if (arg) {
        WCHAR path[MAX_PATH];
        parse_quoted_arg(arg + 11, path, MAX_PATH);
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 3;
        CloseHandle(h);
        return 0;
    }
    arg = cmd ? wcsstr(cmd, L"--child ") : NULL;
    if (arg) {
        WCHAR path[MAX_PATH];
        parse_quoted_arg(arg + 8, path, MAX_PATH);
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
    test_stale_delpend_after_crash(dir);
    test_concurrent_replace_fstat(dir);
    test_noexec_dir_eacces();
    test_mt_stress(dir);

    RemoveDirectoryW(dir);
    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_FS_CI_CACHE_1440 OK\n");
        return 0;
    }
    return 1;
}
