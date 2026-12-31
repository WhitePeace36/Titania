/*
 * SIB-PH1-CAP-05, SIB-PH1-CAP-09 (msvcrt_file), PH1-ABI-08 (GetEnvironmentVariableW) regression test:
 *   1. SIB-PH1-CAP-05: >64 watched CI directories (80 dirs x 130 files, exceeding old MAX_WATCHES=64),
 *      LRU watch retention on hot earliest dirs, and live create/rename/delete CI invalidation.
 *   2. PH1-ABI-08 part 1: GetEnvironmentVariableW short (<=128), boundary (128/129 key, 255/256 val),
 *      long (>512) keys & values, empty value, missing keys, NULL/empty key, exact size queries,
 *      too-small buffer NUL clearing, invalid NULL buf with sufficient size, and x64 XMM6-15 preservation.
 *   3. SIB-PH1-CAP-09 (msvcrt_file u8_access): _access / _waccess on writable, FILE_ATTRIBUTE_READONLY,
 *      restored-writable, missing files, and directories across msvcrt & ucrtbase without errno leak.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

static int touch_file_w(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(h);
    return 1;
}

/* ---------------- 1. SIB-PH1-CAP-05: >64 watched CI directories ---------------- */
static void test_ci_watched_dirs(const WCHAR *root)
{
    enum { NUM_DIRS = 80, FILES_PER_DIR = 130 };
    WCHAR dpath[MAX_PATH], fpath[MAX_PATH], fpath2[MAX_PATH];

    for (int d = 0; d < NUM_DIRS; d++) {
        swprintf(dpath, MAX_PATH, L"%ls\\Dir_%03d", root, d);
        CHECK(CreateDirectoryW(dpath, NULL), "CreateDirectoryW %d failed err=%lu", d, GetLastError());
        for (int f = 0; f < FILES_PER_DIR; f++) {
            swprintf(fpath, MAX_PATH, L"%ls\\Item_%03d.dat", dpath, f);
            if (!touch_file_w(fpath)) {
                CHECK(0, "touch_file_w d=%d f=%d failed err=%lu", d, f, GetLastError());
                return;
            }
        }
        /* First CI lookup loads the >=128-entry directory into CiDirCache. */
        swprintf(fpath, MAX_PATH, L"%ls\\ITEM_000.DAT", dpath);
        CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "initial CI lookup d=%d failed", d);

        /* Mutate + re-lookup with wrong case to promote the directory to an inotify watch. */
        swprintf(fpath, MAX_PATH, L"%ls\\Trigger_%03d.dat", dpath, d);
        CHECK(touch_file_w(fpath), "create trigger d=%d failed", d);
        swprintf(fpath, MAX_PATH, L"%ls\\TRIGGER_%03d.DAT", dpath, d);
        CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "watch-promote CI lookup d=%d failed", d);
    }

    /* Re-hit earliest dirs to exercise watch LRU touch fast path. */
    for (int d = 0; d < 16; d++) {
        swprintf(fpath, MAX_PATH, L"%ls\\Dir_%03d\\ITEM_064.DAT", root, d);
        CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "LRU touch lookup d=%d failed", d);
    }

    /* Live create invalidation across all 80 watched directories (earliest & latest). */
    for (int d = 0; d < NUM_DIRS; d++) {
        swprintf(dpath, MAX_PATH, L"%ls\\Dir_%03d", root, d);
        swprintf(fpath, MAX_PATH, L"%ls\\FreshCreate_%03d.txt", dpath, d);
        CHECK(touch_file_w(fpath), "create FreshCreate d=%d failed", d);

        swprintf(fpath, MAX_PATH, L"%ls\\FRESHCREATE_%03d.TXT", dpath, d);
        CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "live create CI lookup d=%d failed", d);

        swprintf(fpath, MAX_PATH, L"%ls\\MISSING_FILE_%03d.TXT", dpath, d);
        DWORD a = GetFileAttributesW(fpath);
        CHECK(a == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
              "missing CI lookup d=%d got a=0x%lx err=%lu", d, a, GetLastError());
    }

    /* Live rename & delete invalidation across earliest, middle, and >64 directories. */
    const int probe_dirs[] = { 0, 1, 15, 32, 64, 65, 79 };
    for (size_t i = 0; i < sizeof(probe_dirs) / sizeof(probe_dirs[0]); i++) {
        int d = probe_dirs[i];
        swprintf(dpath, MAX_PATH, L"%ls\\Dir_%03d", root, d);
        swprintf(fpath, MAX_PATH, L"%ls\\FreshCreate_%03d.txt", dpath, d);
        swprintf(fpath2, MAX_PATH, L"%ls\\RenamedLive_%03d.txt", dpath, d);
        CHECK(MoveFileW(fpath, fpath2), "MoveFileW d=%d failed err=%lu", d, GetLastError());

        swprintf(fpath, MAX_PATH, L"%ls\\FRESHCREATE_%03d.TXT", dpath, d);
        CHECK(GetFileAttributesW(fpath) == INVALID_FILE_ATTRIBUTES, "old name still visible after rename d=%d", d);

        swprintf(fpath2, MAX_PATH, L"%ls\\RENAMEDLIVE_%03d.TXT", dpath, d);
        CHECK(GetFileAttributesW(fpath2) != INVALID_FILE_ATTRIBUTES, "renamed name not visible d=%d", d);

        swprintf(fpath2, MAX_PATH, L"%ls\\RenamedLive_%03d.txt", dpath, d);
        CHECK(DeleteFileW(fpath2), "DeleteFileW d=%d failed err=%lu", d, GetLastError());

        swprintf(fpath2, MAX_PATH, L"%ls\\RENAMEDLIVE_%03d.TXT", dpath, d);
        CHECK(GetFileAttributesW(fpath2) == INVALID_FILE_ATTRIBUTES, "deleted name still visible d=%d", d);
    }

    /* Cleanup all test dirs & files. */
    for (int d = 0; d < NUM_DIRS; d++) {
        swprintf(dpath, MAX_PATH, L"%ls\\Dir_%03d", root, d);
        for (int f = 0; f < FILES_PER_DIR; f++) {
            swprintf(fpath, MAX_PATH, L"%ls\\Item_%03d.dat", dpath, f);
            DeleteFileW(fpath);
        }
        swprintf(fpath, MAX_PATH, L"%ls\\Trigger_%03d.dat", dpath, d);
        DeleteFileW(fpath);
        swprintf(fpath, MAX_PATH, L"%ls\\FreshCreate_%03d.txt", dpath, d);
        DeleteFileW(fpath);
        RemoveDirectoryW(dpath);
    }
}

/* ---------------- 2. PH1-ABI-08 part 1: GetEnvironmentVariableW ---------------- */
typedef struct EnvXmmCtx {
    LPCWSTR key;
    WCHAR buf[1024];
    DWORD cap;
    DWORD ret;
    DWORD err;
} EnvXmmCtx;

static void env_xmm_call(void *p)
{
    EnvXmmCtx *c = (EnvXmmCtx *)p;
    SetLastError(0x12345678u);
    c->ret = GetEnvironmentVariableW(c->key, c->cap ? c->buf : NULL, c->cap);
    c->err = GetLastError();
}

static void fill_wpattern(WCHAR *dst, size_t len, const WCHAR *prefix, WCHAR base)
{
    size_t plen = wcslen(prefix);
    for (size_t i = 0; i < plen && i < len; i++) dst[i] = prefix[i];
    for (size_t i = plen; i < len; i++) dst[i] = (WCHAR)(base + (WCHAR)(i % 26));
    dst[len] = 0;
}

static void verify_env_pair(const WCHAR *key, const WCHAR *key_alt_case, const WCHAR *val)
{
    size_t vlen = wcslen(val);
    CHECK(SetEnvironmentVariableW(key, val), "SetEnvironmentVariableW failed klen=%zu vlen=%zu err=%lu",
          wcslen(key), vlen, GetLastError());

    /* Exact size query (NULL, 0) */
    WCHAR qbuf[1024];
    DWORD need = GetEnvironmentVariableW(key, NULL, 0);
    CHECK(need == (DWORD)(vlen + 1), "size query klen=%zu vlen=%zu got=%lu want=%zu",
          wcslen(key), vlen, need, vlen + 1);

    /* Too-small buffer (vlen > 0): returns vlen + 1 and writes NUL to buf[0] */
    if (vlen > 0) {
        qbuf[0] = L'Z';
        qbuf[1] = L'Q';
        DWORD small_r = GetEnvironmentVariableW(key, qbuf, (DWORD)vlen);
        CHECK(small_r == (DWORD)(vlen + 1), "small buf klen=%zu got=%lu want=%zu", wcslen(key), small_r, vlen + 1);
        CHECK(qbuf[0] == 0, "small buf did not NUL-terminate buf[0] (got 0x%x)", (unsigned)qbuf[0]);
    }

    /* NULL buffer with sufficient size -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    DWORD bad_r = GetEnvironmentVariableW(key, NULL, (DWORD)(vlen + 2));
    CHECK(bad_r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "NULL buf sufficient size got=%lu err=%lu", bad_r, GetLastError());

    /* Exact-fit read + XMM6-15 preservation check */
    EnvXmmCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.key = key_alt_case;
    ctx.cap = (DWORD)(vlen + 1);
    CHECK(run_check_xmm(env_xmm_call, &ctx, 0x51B0A80100000000ULL ^ (uint64_t)wcslen(key) ^ ((uint64_t)vlen << 16)),
          "XMM6-15 clobbered on GetEnvironmentVariableW klen=%zu vlen=%zu", wcslen(key), vlen);
    CHECK(ctx.ret == (DWORD)vlen, "exact-fit ret=%lu want=%zu (klen=%zu)", ctx.ret, vlen, wcslen(key));
    CHECK(wcscmp(ctx.buf, val) == 0, "value mismatch klen=%zu vlen=%zu", wcslen(key), vlen);

    CHECK(SetEnvironmentVariableW(key, NULL), "delete env klen=%zu failed", wcslen(key));
}

static void test_get_env_w(void)
{
    /* Short key & short value */
    verify_env_pair(L"TT_PH1_ENV_SHORT", L"tt_ph1_env_short", L"hello_world_1440");

    /* Empty value */
    verify_env_pair(L"TT_PH1_ENV_EMPTY", L"tt_ph1_env_empty", L"");

    /* Boundary keys (128 = max SBO, 129 = first cold spill) and values (255 = max SBO, 256 = first heap spill) */
    WCHAR k128[129], k128_lo[129], k129[130], k129_lo[130], k600[601], k600_lo[601];
    WCHAR v255[256], v256[257], v700[701];
    fill_wpattern(k128, 128, L"TT_K128_", L'A');
    fill_wpattern(k128_lo, 128, L"tt_k128_", L'a');
    fill_wpattern(k129, 129, L"TT_K129_", L'A');
    fill_wpattern(k129_lo, 129, L"tt_k129_", L'a');
    fill_wpattern(k600, 600, L"TT_K600_", L'A');
    fill_wpattern(k600_lo, 600, L"tt_k600_", L'a');
    fill_wpattern(v255, 255, L"VAL255_", L'a');
    fill_wpattern(v256, 256, L"VAL256_", L'a');
    fill_wpattern(v700, 700, L"VAL700_", L'a');

    verify_env_pair(k128, k128_lo, v255);
    verify_env_pair(k128, k128_lo, v256);
    verify_env_pair(k129, k129_lo, L"short_val_for_129");
    verify_env_pair(k600, k600_lo, v700);
    verify_env_pair(L"TT_PH1_SHORT_LONGVAL", L"tt_ph1_short_longval", v700);

    /* Missing keys (short, 128, >512, NULL, empty) + XMM check */
    const WCHAR *missing_keys[] = { L"TT_PH1_NO_SUCH_KEY_1440", k128, k600, NULL, L"" };
    for (size_t i = 0; i < sizeof(missing_keys) / sizeof(missing_keys[0]); i++) {
        EnvXmmCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.key = missing_keys[i];
        ctx.cap = 64;
        CHECK(run_check_xmm(env_xmm_call, &ctx, 0xDEAD0000ULL + i),
              "XMM6-15 clobbered on missing key idx=%zu", i);
        CHECK(ctx.ret == 0 && ctx.err == ERROR_ENVVAR_NOT_FOUND,
              "missing key idx=%zu ret=%lu err=%lu", i, ctx.ret, ctx.err);
    }
}

/* ---------------- 3. SIB-PH1-CAP-09 (msvcrt_file): _access / _waccess ---------------- */
typedef int (__cdecl *access_fn_t)(const char *, int);
typedef int (__cdecl *waccess_fn_t)(const WCHAR *, int);
typedef int *(__cdecl *errno_fn_t)(void);

static void test_crt_access_dll(const char *dll_name, const char *ap, const WCHAR *wp, const char *amiss, const WCHAR *wdir)
{
    HMODULE m = LoadLibraryA(dll_name);
    if (!m) { CHECK(0, "LoadLibraryA(%s) failed err=%lu", dll_name, GetLastError()); return; }
    access_fn_t p_access = (access_fn_t)GetProcAddress(m, "_access");
    waccess_fn_t p_waccess = (waccess_fn_t)GetProcAddress(m, "_waccess");
    errno_fn_t p_errno = (errno_fn_t)GetProcAddress(m, "_errno");
    CHECK(p_access && p_waccess && p_errno, "%s missing _access/_waccess/_errno", dll_name);
    if (!p_access || !p_waccess || !p_errno) return;

    /* Writable file */
    CHECK(SetFileAttributesW(wp, FILE_ATTRIBUTE_NORMAL), "%s SetFileAttributesW(NORMAL) failed", dll_name);
    *p_errno() = 0;
    CHECK(p_access(ap, 0) == 0 && *p_errno() == 0, "%s _access(rw,0) failed errno=%d", dll_name, *p_errno());
    CHECK(p_access(ap, 4) == 0 && *p_errno() == 0, "%s _access(rw,4) failed errno=%d", dll_name, *p_errno());
    CHECK(p_access(ap, 2) == 0 && *p_errno() == 0, "%s _access(rw,2) failed errno=%d", dll_name, *p_errno());
    CHECK(p_access(ap, 6) == 0 && *p_errno() == 0, "%s _access(rw,6) failed errno=%d", dll_name, *p_errno());
    CHECK(p_waccess(wp, 0) == 0 && p_waccess(wp, 2) == 0 && p_waccess(wp, 6) == 0 && *p_errno() == 0,
          "%s _waccess(rw) failed errno=%d", dll_name, *p_errno());

    /* Repeated write checks (exercises cached dev no-xattr / DOSATTRIB check without errno leak) */
    for (int i = 0; i < 64; i++) {
        *p_errno() = 0;
        if (p_waccess(wp, 2) != 0 || *p_errno() != 0) {
            CHECK(0, "%s _waccess(rw,2) iter=%d failed errno=%d", dll_name, i, *p_errno());
            break;
        }
    }

    /* Read-only file via FILE_ATTRIBUTE_READONLY */
    CHECK(SetFileAttributesW(wp, FILE_ATTRIBUTE_READONLY), "%s SetFileAttributesW(READONLY) failed", dll_name);
    *p_errno() = 0;
    CHECK(p_access(ap, 0) == 0 && *p_errno() == 0, "%s _access(ro,0) failed", dll_name);
    CHECK(p_access(ap, 4) == 0 && *p_errno() == 0, "%s _access(ro,4) failed", dll_name);
    CHECK(p_access(ap, 2) == -1 && *p_errno() == EACCES, "%s _access(ro,2) expected -1/EACCES got errno=%d", dll_name, *p_errno());
    *p_errno() = 0;
    CHECK(p_access(ap, 6) == -1 && *p_errno() == EACCES, "%s _access(ro,6) expected -1/EACCES got errno=%d", dll_name, *p_errno());
    *p_errno() = 0;
    CHECK(p_waccess(wp, 2) == -1 && *p_errno() == EACCES, "%s _waccess(ro,2) expected -1/EACCES got errno=%d", dll_name, *p_errno());
    *p_errno() = 0;
    CHECK(p_waccess(wp, 4) == 0 && *p_errno() == 0, "%s _waccess(ro,4) failed", dll_name);

    /* Restore writable */
    CHECK(SetFileAttributesW(wp, FILE_ATTRIBUTE_NORMAL), "%s restore NORMAL failed", dll_name);
    *p_errno() = 0;
    CHECK(p_access(ap, 2) == 0 && *p_errno() == 0, "%s _access(restored,2) failed errno=%d", dll_name, *p_errno());
    CHECK(p_waccess(wp, 2) == 0 && *p_errno() == 0, "%s _waccess(restored,2) failed errno=%d", dll_name, *p_errno());

    /* Missing file and directory */
    *p_errno() = 0;
    CHECK(p_access(amiss, 0) == -1 && *p_errno() == ENOENT, "%s _access(missing,0) expected -1/ENOENT got errno=%d", dll_name, *p_errno());
    *p_errno() = 0;
    CHECK(p_waccess(wdir, 0) == 0 && p_waccess(wdir, 2) == 0 && *p_errno() == 0, "%s _waccess(dir) failed errno=%d", dll_name, *p_errno());
}

static void test_crt_access(const WCHAR *root)
{
    WCHAR wp[MAX_PATH], wmiss[MAX_PATH];
    char ap[MAX_PATH * 3], amiss[MAX_PATH * 3];
    swprintf(wp, MAX_PATH, L"%ls\\access_test.txt", root);
    swprintf(wmiss, MAX_PATH, L"%ls\\no_such_access_file.txt", root);
    CHECK(touch_file_w(wp), "create access_test.txt failed err=%lu", GetLastError());
    WideCharToMultiByte(CP_ACP, 0, wp, -1, ap, sizeof ap, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, wmiss, -1, amiss, sizeof amiss, NULL, NULL);

    test_crt_access_dll("msvcrt.dll", ap, wp, amiss, root);
    test_crt_access_dll("ucrtbase.dll", ap, wp, amiss, root);

    SetFileAttributesW(wp, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(wp);
}

int main(void)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW failed");
    swprintf(root, MAX_PATH, L"%lstt_sib_ph1_cap_env_%lu_%lu", tmp, GetCurrentProcessId(), GetTickCount());
    CHECK(CreateDirectoryW(root, NULL), "CreateDirectoryW root failed err=%lu", GetLastError());

    test_ci_watched_dirs(root);
    test_get_env_w();
    test_crt_access(root);

    RemoveDirectoryW(root);

    if (g_fails) {
        printf("TEST_SIB_PH1_CAP_ENV_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_PH1_CAP_ENV_1440 OK\n");
    return 0;
}
