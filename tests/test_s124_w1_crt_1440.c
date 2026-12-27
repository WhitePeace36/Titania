/*
 * Sweep 124 Wave 1 (S124-OPEN-1..7) — Real Win11 26100 CRT/UCRT parity regressions:
 *   1. S124-OPEN-1 (S124-CSR-01): msvcrt!_snprintf exact-fit (len == n) sets ERANGE
 *   2. S124-OPEN-2 (S124-CSR-02): msvcrt!_swprintf_c / _snprintf_c exact-fit/trunc writes n chars (no NUL at buf[n-1])
 *   3. S124-OPEN-3 (S124-CSR-03): %#p ignores '#' alternate flag (no 0X prefix)
 *   4. S124-OPEN-4 (S124-CSR-07): _wmakepath_s / _makepath_s char-by-char copy so in-place overlap hits ERANGE
 *   5. S124-OPEN-5 (S124-CSR-08): msvcrt!_wstat64 dir trailing slash + NUL mode 0x81B6; _waccess/_access file trailing slash ENOENT
 *   6. S124-OPEN-6 (S124-CSR-12): bsearch_s rejects sz == 0 when n == 0, accepts k == NULL when n == 0
 *   7. S124-OPEN-7 (S124-CSR-15): _gmtime32_s / _gmtime32 / _mkgmtime32 accept up to INT32_MAX (0x7FFFFFFF)
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <wchar.h>
#include <errno.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int g_ip_hits = 0;
static void __cdecl noop_ip_handler(const wchar_t *expr, const wchar_t *func,
                                    const wchar_t *file, unsigned int line, uintptr_t reserved)
{
    (void)expr; (void)func; (void)file; (void)line; (void)reserved;
    g_ip_hits++;
}

typedef void (__cdecl *ip_fn_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef ip_fn_t (__cdecl *set_ip_fn_t)(ip_fn_t);
typedef int *(__cdecl *errno_fn_t)(void);

typedef int (__cdecl *u_vsprintf_fn_t)(uint64_t, char *, size_t, const char *, void *, va_list);
static int call_ucrt_vsprintf(u_vsprintf_fn_t fn, uint64_t opt, char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

/* S124-OPEN-1, S124-OPEN-2, S124-OPEN-3 */
static void test_printf(HMODULE ms, HMODULE uc)
{
    typedef int (__cdecl *snprintf_fn_t)(char *, size_t, const char *, ...);
    typedef int (__cdecl *snwprintf_fn_t)(WCHAR *, size_t, const WCHAR *, ...);

    errno_fn_t ms_errno = (errno_fn_t)(void *)GetProcAddress(ms, "_errno");
    snprintf_fn_t ms_sn = (snprintf_fn_t)(void *)GetProcAddress(ms, "_snprintf");
    snprintf_fn_t ms_c99 = (snprintf_fn_t)(void *)GetProcAddress(ms, "snprintf");
    snwprintf_fn_t ms_snw = (snwprintf_fn_t)(void *)GetProcAddress(ms, "_snwprintf");
    snwprintf_fn_t ms_sw_c = (snwprintf_fn_t)(void *)GetProcAddress(ms, "_swprintf_c");
    snprintf_fn_t ms_sn_c = (snprintf_fn_t)(void *)GetProcAddress(ms, "_snprintf_c");
    u_vsprintf_fn_t uc_vsp = (u_vsprintf_fn_t)(void *)GetProcAddress(uc, "__stdio_common_vsprintf");
    CHECK(ms_errno && ms_sn && ms_c99 && ms_snw && ms_sw_c && ms_sn_c && uc_vsp, "printf exports");
    if (!ms_errno || !ms_sn || !ms_c99 || !ms_snw || !ms_sw_c || !ms_sn_c || !uc_vsp) return;

    /* S124-OPEN-1: narrow msvcrt!_snprintf exact fit sets ERANGE (34), no NUL */
    char b[64];
    *ms_errno() = 0;
    int r = ms_sn(NULL, 0, "%s", "hello");
    CHECK(r == 5 && *ms_errno() == 0, "OPEN-1 count mode r=%d e=%d", r, *ms_errno());

    memset(b, 0xAA, 16);
    *ms_errno() = 0;
    r = ms_sn(b, 5, "hello");
    CHECK(r == 5 && b[4] == 'o' && (unsigned char)b[5] == 0xAA && *ms_errno() == ERANGE,
          "OPEN-1 exact fit r=%d b4=%d b5=%u e=%d", r, (int)b[4], (unsigned char)b[5], *ms_errno());

    memset(b, 0xAA, 16);
    *ms_errno() = 0;
    r = ms_sn(b, 4, "hello");
    CHECK(r == -1 && b[3] == 'l' && (unsigned char)b[4] == 0xAA && *ms_errno() == ERANGE,
          "OPEN-1 trunc r=%d b3=%d b4=%u e=%d", r, (int)b[3], (unsigned char)b[4], *ms_errno());

    memset(b, 0xAA, 16);
    *ms_errno() = 0;
    r = ms_sn(b, 6, "hello");
    CHECK(r == 5 && b[5] == 0 && *ms_errno() == 0, "OPEN-1 fits r=%d b5=%d e=%d", r, (int)b[5], *ms_errno());

    memset(b, 0xAA, 16);
    *ms_errno() = 0;
    r = ms_sn(b, 0, "hello");
    CHECK(r == -1 && (unsigned char)b[0] == 0xAA && *ms_errno() == ERANGE,
          "OPEN-1 n=0 r=%d e=%d", r, *ms_errno());

    /* C99 snprintf does NOT set ERANGE on truncation */
    memset(b, 0xAA, 16);
    *ms_errno() = 7;
    r = ms_c99(b, 4, "hello");
    CHECK(r == 5 && b[3] == 0 && *ms_errno() == 7, "OPEN-1 c99 trunc r=%d b3=%d e=%d", r, (int)b[3], *ms_errno());

    /* Wide _snwprintf exact fit also sets ERANGE */
    WCHAR w[64];
    for (int i = 0; i < 16; i++) w[i] = 0x5555;
    *ms_errno() = 0;
    r = ms_snw(w, 5, L"hello");
    CHECK(r == 5 && w[4] == L'o' && w[5] == 0x5555 && *ms_errno() == ERANGE,
          "OPEN-1 wide exact r=%d w4=%u w5=0x%x e=%d", r, (unsigned)w[4], (unsigned)w[5], *ms_errno());

    /* S124-OPEN-2: _swprintf_c and _snprintf_c write n chars without NUL at buf[n-1] on overflow/exact fit */
    for (int i = 0; i < 16; i++) w[i] = 0x5555;
    r = ms_sw_c(w, 5, L"hello");
    CHECK(r == -1 && w[0] == L'h' && w[4] == L'o' && w[5] == 0x5555,
          "OPEN-2 _swprintf_c exact r=%d w4=%u w5=0x%x", r, (unsigned)w[4], (unsigned)w[5]);

    for (int i = 0; i < 16; i++) w[i] = 0x5555;
    r = ms_sw_c(w, 4, L"hello");
    CHECK(r == -1 && w[0] == L'h' && w[3] == L'l' && w[4] == 0x5555,
          "OPEN-2 _swprintf_c trunc r=%d w3=%u w4=0x%x", r, (unsigned)w[3], (unsigned)w[4]);

    for (int i = 0; i < 16; i++) w[i] = 0x5555;
    r = ms_sw_c(w, 6, L"hello");
    CHECK(r == 5 && wcscmp(w, L"hello") == 0, "OPEN-2 _swprintf_c fits r=%d", r);

    memset(b, 0xAA, 16);
    r = ms_sn_c(b, 5, "hello");
    CHECK(r == -1 && memcmp(b, "hello", 5) == 0 && (unsigned char)b[5] == 0xAA,
          "OPEN-2 _snprintf_c exact r=%d b4=%d b5=%u", r, (int)b[4], (unsigned char)b[5]);

    memset(b, 0xAA, 16);
    r = ms_sn_c(b, 4, "hello");
    CHECK(r == -1 && memcmp(b, "hell", 4) == 0 && (unsigned char)b[4] == 0xAA,
          "OPEN-2 _snprintf_c trunc r=%d b3=%d b4=%u", r, (int)b[3], (unsigned char)b[4]);

    memset(b, 0xAA, 16);
    r = ms_sn_c(b, 6, "hello");
    CHECK(r == 5 && strcmp(b, "hello") == 0, "OPEN-2 _snprintf_c fits r=%d", r);

    /* Preserve Push 149 store_limit under _snprintf_c */
    memset(b, 0xAA, 16);
    r = ms_sn_c(b, 8, "%2000000000d", 1);
    CHECK(r == -1 && memcmp(b, "        ", 8) == 0 && (unsigned char)b[8] == 0xAA,
          "OPEN-2 store_limit _snprintf_c r=%d", r);

    /* S124-OPEN-3: %#p ignores '#' flag on both UCRT and msvcrt (narrow and wide) */
    const char *want_p = (sizeof(void *) == 8) ? "000000000000001A" : "0000001A";
    const WCHAR *want_wp = (sizeof(void *) == 8) ? L"000000000000001A" : L"0000001A";
    memset(b, 0, sizeof b);
    r = call_ucrt_vsprintf(uc_vsp, 2, b, sizeof b, "%#p", (void *)(uintptr_t)0x1A);
    CHECK(r == (int)strlen(want_p) && strcmp(b, want_p) == 0,
          "OPEN-3 ucrt %%#p got='%s' want='%s'", b, want_p);

    memset(b, 0, sizeof b);
    r = ms_sn(b, sizeof b, "%#p", (void *)(uintptr_t)0x1A);
    CHECK(r == (int)strlen(want_p) && strcmp(b, want_p) == 0,
          "OPEN-3 msvcrt %%#p got='%s' want='%s'", b, want_p);

    memset(w, 0, sizeof w);
    r = ms_snw(w, 32, L"%#p", (void *)(uintptr_t)0x1A);
    CHECK(r == (int)wcslen(want_wp) && wcscmp(w, want_wp) == 0,
          "OPEN-3 msvcrt wide %%#p r=%d", r);

    /* Sanity: %#X still emits 0X prefix */
    memset(b, 0, sizeof b);
    r = call_ucrt_vsprintf(uc_vsp, 2, b, sizeof b, "%#X", 0x1Au);
    CHECK(r == 4 && strcmp(b, "0X1A") == 0, "OPEN-3 %%#X got='%s'", b);
}

/* S124-OPEN-4: _wmakepath_s / _makepath_s char-by-char overlap */
static void test_makepath_s(HMODULE ms, HMODULE uc)
{
    typedef int (__cdecl *wmp_s_fn_t)(WCHAR *, size_t, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef int (__cdecl *mp_s_fn_t)(char *, size_t, const char *, const char *, const char *, const char *);

    wmp_s_fn_t uc_wmp = (wmp_s_fn_t)(void *)GetProcAddress(uc, "_wmakepath_s");
    mp_s_fn_t uc_mp = (mp_s_fn_t)(void *)GetProcAddress(uc, "_makepath_s");
    mp_s_fn_t ms_mp = (mp_s_fn_t)(void *)GetProcAddress(ms, "_makepath_s");
    CHECK(uc_wmp && uc_mp && ms_mp, "makepath_s exports");
    if (!uc_wmp || !uc_mp || !ms_mp) return;

    WCHAR wb[64];
    memset(wb, 0, sizeof wb);
    wcscpy(wb, L"name");
    int r = uc_wmp(wb, 64, L"C", L"dir", wb, L"txt");
    CHECK(r == ERANGE && wb[0] == 0, "OPEN-4 wide overlap r=%d wb0=%u", r, (unsigned)wb[0]);

    char ab[64];
    memset(ab, 0, sizeof ab);
    strcpy(ab, "name");
    r = uc_mp(ab, 64, "C", "dir", ab, "txt");
    CHECK(r == ERANGE && ab[0] == 0, "OPEN-4 narrow overlap r=%d ab0=%u", r, (unsigned char)ab[0]);

    /* Non-corrupting overlap with NULL drive: dir == buf still succeeds */
    memset(ab, 0, sizeof ab);
    strcpy(ab, "foo");
    r = uc_mp(ab, 64, NULL, ab, "file", NULL);
    CHECK(r == 0 && strcmp(ab, "foo\\file") == 0, "OPEN-4 dir==buf r=%d ab='%s'", r, ab);

    /* Preserve fills distinction on n=3 (ucrtbase writes b[2]='x', msvcrt leaves b[2]=0) */
    char s3[4] = { 'a', 'b', 0, 0 };
    r = uc_mp(s3, 3, "C", "x", "y", "z");
    CHECK(r == ERANGE && s3[0] == 0 && s3[1] == ':' && s3[2] == 'x',
          "OPEN-4 ucrt n=3 r=%d [%02x %02x %02x]", r, (unsigned char)s3[0], (unsigned char)s3[1], (unsigned char)s3[2]);

    char m3[4] = { 'a', 'b', 0, 0 };
    r = ms_mp(m3, 3, "C", "x", "y", "z");
    CHECK(r == ERANGE && m3[0] == 0 && m3[1] == ':' && m3[2] == 0,
          "OPEN-4 msvcrt n=3 r=%d [%02x %02x %02x]", r, (unsigned char)m3[0], (unsigned char)m3[1], (unsigned char)m3[2]);

    /* Exact fit n=3 for C: */
    r = uc_wmp(wb, 3, L"C", NULL, NULL, NULL);
    CHECK(r == 0 && wcscmp(wb, L"C:") == 0, "OPEN-4 exact n=3 r=%d", r);
    r = uc_wmp(wb, 2, L"C", NULL, NULL, NULL);
    CHECK(r == ERANGE && wb[0] == 0, "OPEN-4 ovf n=2 r=%d", r);
}

/* S124-OPEN-5: msvcrt!_wstat64 trailing slash + NUL mode 0x81B6; _waccess/_access file trailing slash */
struct ms_stat64_t {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint32_t st_rdev;
    int64_t  st_size;
    int64_t  st_atime_;
    int64_t  st_mtime_;
    int64_t  st_ctime_;
};

static void test_stat_access(HMODULE ms, HMODULE uc)
{
    typedef int (__cdecl *wstat64_fn_t)(const WCHAR *, struct ms_stat64_t *);
    typedef int (__cdecl *waccess_fn_t)(const WCHAR *, int);
    typedef int (__cdecl *access_fn_t)(const char *, int);

    errno_fn_t ms_errno = (errno_fn_t)(void *)GetProcAddress(ms, "_errno");
    errno_fn_t uc_errno = (errno_fn_t)(void *)GetProcAddress(uc, "_errno");
    wstat64_fn_t ms_ws64 = (wstat64_fn_t)(void *)GetProcAddress(ms, "_wstat64");
    wstat64_fn_t uc_ws64 = (wstat64_fn_t)(void *)GetProcAddress(uc, "_wstat64");
    waccess_fn_t ms_wacc = (waccess_fn_t)(void *)GetProcAddress(ms, "_waccess");
    waccess_fn_t uc_wacc = (waccess_fn_t)(void *)GetProcAddress(uc, "_waccess");
    waccess_fn_t uc_waccs = (waccess_fn_t)(void *)GetProcAddress(uc, "_waccess_s");
    access_fn_t ms_acc = (access_fn_t)(void *)GetProcAddress(ms, "_access");
    CHECK(ms_errno && uc_errno && ms_ws64 && uc_ws64 && ms_wacc && uc_wacc && uc_waccs && ms_acc,
          "stat/access exports");
    if (!ms_errno || !uc_errno || !ms_ws64 || !uc_ws64 || !ms_wacc || !uc_wacc || !uc_waccs || !ms_acc) return;

    WCHAR tmp[MAX_PATH], base[MAX_PATH], dir[MAX_PATH], dir_bs[MAX_PATH], dir_fs[MAX_PATH];
    WCHAR file[MAX_PATH], file_bs[MAX_PATH], file_fs[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(base, MAX_PATH, L"%ss124_w1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    _snwprintf(dir, MAX_PATH, L"%s\\st_dir", base);
    _snwprintf(dir_bs, MAX_PATH, L"%s\\st_dir\\", base);
    _snwprintf(dir_fs, MAX_PATH, L"%s\\st_dir/", base);
    _snwprintf(file, MAX_PATH, L"%s\\st_file.txt", base);
    _snwprintf(file_bs, MAX_PATH, L"%s\\st_file.txt\\", base);
    _snwprintf(file_fs, MAX_PATH, L"%s\\st_file.txt/", base);
    CreateDirectoryW(dir, NULL);
    HANDLE hf = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "abc", 3, &wr, NULL); CloseHandle(hf); }

    struct ms_stat64_t st;
    /* msvcrt!_wstat64 accepts trailing backslash & forward slash on directory */
    *ms_errno() = 0;
    int r = ms_ws64(dir_bs, &st);
    CHECK(r == 0 && *ms_errno() == 0 && (st.st_mode & 0x4000),
          "OPEN-5 msvcrt _wstat64(dir\\) r=%d e=%d mode=0x%x", r, *ms_errno(), st.st_mode);
    *ms_errno() = 0;
    r = ms_ws64(dir_fs, &st);
    CHECK(r == 0 && *ms_errno() == 0 && (st.st_mode & 0x4000),
          "OPEN-5 msvcrt _wstat64(dir/) r=%d e=%d mode=0x%x", r, *ms_errno(), st.st_mode);

    /* Both CRTs reject trailing slash on regular file */
    *ms_errno() = 0;
    r = ms_ws64(file_bs, &st);
    CHECK(r == -1 && *ms_errno() == ENOENT, "OPEN-5 msvcrt _wstat64(file\\) r=%d e=%d", r, *ms_errno());
    *uc_errno() = 0;
    r = uc_ws64(file_bs, &st);
    CHECK(r == -1 && *uc_errno() == ENOENT, "OPEN-5 ucrt _wstat64(file\\) r=%d e=%d", r, *uc_errno());

    /* NUL st_mode: msvcrt=0x81B6, ucrt=0x2000 */
    memset(&st, 0, sizeof st);
    *ms_errno() = 0;
    r = ms_ws64(L"NUL", &st);
    CHECK(r == 0 && *ms_errno() == 0 && st.st_mode == 0x81B6,
          "OPEN-5 msvcrt _wstat64(NUL) r=%d e=%d mode=0x%x", r, *ms_errno(), st.st_mode);
    memset(&st, 0, sizeof st);
    *uc_errno() = 0;
    r = uc_ws64(L"NUL", &st);
    CHECK(r == 0 && *uc_errno() == 0 && st.st_mode == 0x2000,
          "OPEN-5 ucrt _wstat64(NUL) r=%d e=%d mode=0x%x", r, *uc_errno(), st.st_mode);

    /* _waccess / _access / _waccess_s: accept dir\, reject file\ and file/ */
    CHECK(ms_wacc(dir_bs, 0) == 0 && uc_wacc(dir_bs, 0) == 0, "OPEN-5 _waccess(dir\\)");
    CHECK(ms_wacc(L"C:\\", 0) == 0 && uc_wacc(L"C:\\", 0) == 0, "OPEN-5 _waccess(C:\\)");
    *ms_errno() = 0;
    r = ms_wacc(file_bs, 0);
    CHECK(r == -1 && *ms_errno() == ENOENT, "OPEN-5 msvcrt _waccess(file\\) r=%d e=%d", r, *ms_errno());
    *uc_errno() = 0;
    r = uc_wacc(file_bs, 0);
    CHECK(r == -1 && *uc_errno() == ENOENT, "OPEN-5 ucrt _waccess(file\\) r=%d e=%d", r, *uc_errno());
    *uc_errno() = 0;
    r = uc_wacc(file_fs, 0);
    CHECK(r == -1 && *uc_errno() == ENOENT, "OPEN-5 ucrt _waccess(file/) r=%d e=%d", r, *uc_errno());
    r = uc_waccs(file_bs, 0);
    CHECK(r == ENOENT, "OPEN-5 ucrt _waccess_s(file\\) r=%d", r);

    char file_bs_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, file_bs, -1, file_bs_a, MAX_PATH, NULL, NULL);
    *ms_errno() = 0;
    r = ms_acc(file_bs_a, 0);
    CHECK(r == -1 && *ms_errno() == ENOENT, "OPEN-5 msvcrt _access(file\\) r=%d e=%d", r, *ms_errno());

    DeleteFileW(file);
    RemoveDirectoryW(dir);
    RemoveDirectoryW(base);
}

/* S124-OPEN-6: bsearch_s zero-size and n==0 key==NULL validation */
static int __cdecl cmp_int_ctx(void *ctx, const void *a, const void *b)
{
    (void)ctx;
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static void test_bsearch_s(HMODULE ms, HMODULE uc)
{
    typedef void *(__cdecl *bsearch_s_fn_t)(const void *, const void *, size_t, size_t,
                                            int (__cdecl *)(void *, const void *, const void *), void *);
    HMODULE mods[2] = { uc, ms };
    const char *names[2] = { "ucrtbase", "msvcrt" };
    int arr[4] = { 10, 20, 30, 40 };
    int key = 20, magic = 42;

    for (int i = 0; i < 2; i++) {
        errno_fn_t perr = (errno_fn_t)(void *)GetProcAddress(mods[i], "_errno");
        bsearch_s_fn_t pbs = (bsearch_s_fn_t)(void *)GetProcAddress(mods[i], "bsearch_s");
        if (!perr || !pbs) { CHECK(i == 1, "ucrtbase bsearch_s missing"); continue; }

        /* n==0, sz==0 -> NULL + EINVAL + invalid-param handler */
        *perr() = 0; g_ip_hits = 0;
        void *res = pbs(&key, arr, 0, 0, cmp_int_ctx, &magic);
        CHECK(res == NULL && *perr() == EINVAL && g_ip_hits == 1,
              "OPEN-6 %s n=0 sz=0 res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* n==0, k==NULL, sz>0 -> NULL + errno kept (0) + no handler */
        *perr() = 0; g_ip_hits = 0;
        res = pbs(NULL, arr, 0, sizeof(int), cmp_int_ctx, &magic);
        CHECK(res == NULL && *perr() == 0 && g_ip_hits == 0,
              "OPEN-6 %s n=0 k=NULL res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* n==0, b==NULL, sz>0 -> NULL + errno kept (0) + no handler */
        *perr() = 0; g_ip_hits = 0;
        res = pbs(&key, NULL, 0, sizeof(int), cmp_int_ctx, &magic);
        CHECK(res == NULL && *perr() == 0 && g_ip_hits == 0,
              "OPEN-6 %s n=0 b=NULL res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* n>0, k==NULL -> NULL + EINVAL + handler */
        *perr() = 0; g_ip_hits = 0;
        res = pbs(NULL, arr, 4, sizeof(int), cmp_int_ctx, &magic);
        CHECK(res == NULL && *perr() == EINVAL && g_ip_hits == 1,
              "OPEN-6 %s n>0 k=NULL res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* n>0, b==NULL -> NULL + EINVAL + handler */
        *perr() = 0; g_ip_hits = 0;
        res = pbs(&key, NULL, 4, sizeof(int), cmp_int_ctx, &magic);
        CHECK(res == NULL && *perr() == EINVAL && g_ip_hits == 1,
              "OPEN-6 %s n>0 b=NULL res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* n==0, f==NULL -> NULL + EINVAL + handler */
        *perr() = 0; g_ip_hits = 0;
        res = pbs(&key, arr, 0, sizeof(int), NULL, &magic);
        CHECK(res == NULL && *perr() == EINVAL && g_ip_hits == 1,
              "OPEN-6 %s f=NULL res=%p e=%d ip=%d", names[i], res, *perr(), g_ip_hits);

        /* Normal hit */
        res = pbs(&key, arr, 4, sizeof(int), cmp_int_ctx, &magic);
        CHECK(res == &arr[1], "OPEN-6 %s hit res=%p", names[i], res);
    }
}

/* S124-OPEN-7: _gmtime32_s / _gmtime32 / _mkgmtime32 2038 upper limit = INT32_MAX */
struct ms_tm_t { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };

static void test_time32(HMODULE ms, HMODULE uc)
{
    typedef int (__cdecl *gm32s_fn_t)(struct ms_tm_t *, const int32_t *);
    typedef struct ms_tm_t *(__cdecl *gm32_fn_t)(const int32_t *);
    typedef int32_t (__cdecl *mkgm32_fn_t)(struct ms_tm_t *);

    gm32s_fn_t uc_gm32s = (gm32s_fn_t)(void *)GetProcAddress(uc, "_gmtime32_s");
    gm32_fn_t uc_gm32 = (gm32_fn_t)(void *)GetProcAddress(uc, "_gmtime32");
    mkgm32_fn_t uc_mkgm32 = (mkgm32_fn_t)(void *)GetProcAddress(uc, "_mkgmtime32");
    gm32_fn_t ms_gm32 = (gm32_fn_t)(void *)GetProcAddress(ms, "_gmtime32");
    CHECK(uc_gm32s && uc_gm32 && uc_mkgm32 && ms_gm32, "time32 exports");
    if (!uc_gm32s || !uc_gm32 || !uc_mkgm32 || !ms_gm32) return;

    struct ms_tm_t out;
    int32_t t_mid = 0x7FFFD280; /* 2038-01-19 00:00:00 UTC */
    int32_t t_max = 0x7FFFFFFF; /* 2038-01-19 03:14:07 UTC */
    int32_t t_under = -43201;
    int32_t t_min32 = (int32_t)0x80000000u;

    memset(&out, 0, sizeof out);
    int r = uc_gm32s(&out, &t_mid);
    CHECK(r == 0 && out.tm_year == 138 && out.tm_mon == 0 && out.tm_mday == 19 &&
          out.tm_hour == 0 && out.tm_min == 0 && out.tm_sec == 0,
          "OPEN-7 _gmtime32_s(0x7FFFD280) r=%d y=%d d=%d", r, out.tm_year, out.tm_mday);

    memset(&out, 0, sizeof out);
    r = uc_gm32s(&out, &t_max);
    CHECK(r == 0 && out.tm_year == 138 && out.tm_mon == 0 && out.tm_mday == 19 &&
          out.tm_hour == 3 && out.tm_min == 14 && out.tm_sec == 7,
          "OPEN-7 _gmtime32_s(INT32_MAX) r=%d y=%d %02d:%02d:%02d", r, out.tm_year, out.tm_hour, out.tm_min, out.tm_sec);

    struct ms_tm_t *p = uc_gm32(&t_max);
    CHECK(p && p->tm_year == 138 && p->tm_hour == 3 && p->tm_min == 14 && p->tm_sec == 7,
          "OPEN-7 ucrt _gmtime32(INT32_MAX)");
    p = ms_gm32(&t_max);
    CHECK(p && p->tm_year == 138 && p->tm_hour == 3 && p->tm_min == 14 && p->tm_sec == 7,
          "OPEN-7 msvcrt _gmtime32(INT32_MAX)");

    memset(&out, 0, sizeof out);
    r = uc_gm32s(&out, &t_under);
    CHECK(r == EINVAL && out.tm_year == -1, "OPEN-7 _gmtime32_s(-43201) r=%d y=%d", r, out.tm_year);

    memset(&out, 0, sizeof out);
    r = uc_gm32s(&out, &t_min32);
    CHECK(r == EINVAL && out.tm_year == -1, "OPEN-7 _gmtime32_s(INT32_MIN) r=%d y=%d", r, out.tm_year);

    struct ms_tm_t mk_ok = { 7, 14, 3, 19, 0, 138, 0, 0, 0 };
    int32_t ts = uc_mkgm32(&mk_ok);
    CHECK(ts == 0x7FFFFFFF && mk_ok.tm_year == 138 && mk_ok.tm_mday == 19 && mk_ok.tm_sec == 7,
          "OPEN-7 _mkgmtime32(2038-01-19 03:14:07) ts=%ld", (long)ts);

    struct ms_tm_t mk_ovf = { 8, 14, 3, 19, 0, 138, 0, 0, 0 };
    ts = uc_mkgm32(&mk_ovf);
    CHECK(ts == -1, "OPEN-7 _mkgmtime32(2038-01-19 03:14:08) ts=%ld", (long)ts);
}

int main(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms != NULL && uc != NULL, "LoadLibrary msvcrt/ucrtbase");
    if (!ms || !uc) return 1;

    set_ip_fn_t ms_setip = (set_ip_fn_t)(void *)GetProcAddress(ms, "_set_invalid_parameter_handler");
    set_ip_fn_t uc_setip = (set_ip_fn_t)(void *)GetProcAddress(uc, "_set_invalid_parameter_handler");
    ip_fn_t old_ms = ms_setip ? ms_setip(noop_ip_handler) : NULL;
    ip_fn_t old_uc = uc_setip ? uc_setip(noop_ip_handler) : NULL;

    test_printf(ms, uc);
    test_makepath_s(ms, uc);
    test_stat_access(ms, uc);
    test_bsearch_s(ms, uc);
    test_time32(ms, uc);

    if (ms_setip) ms_setip(old_ms);
    if (uc_setip) uc_setip(old_uc);

    if (g_fail) {
        fprintf(stderr, "TEST_S124_W1_CRT_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S124_W1_CRT_1440 OK\n");
    return 0;
}
