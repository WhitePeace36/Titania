/*
 * Regression tests for Hunt-14 Priority #4C CRT / EH findings & elevations:
 *   - H14I-5:  wcsrtombs & _ungetwc_nolock UTF-8 lone surrogate -> EILSEQ
 *   - H14I-6:  ucrtbase!_popen / _wpopen return FILEu (feof==1, fflush on read preserves buffer)
 *   - H14I-7:  tt_crt_fd_table caps cbReserved2 <= 0xFFFF on x64 (open fd >= 7282 still inherits low fds)
 *   - H14I-8:  _register/_execute_onexit_table fault-safe *t access + tt_code_callable/AppCall
 *   - CRTR-14: strtoimax / strtoumax NULL -> 0 + EINVAL (no SIGSEGV)
 *   - CRTR-16: _cexit flushes guest CRT FILE* buffers to disk
 *   - EHR-12:  x64 cxx_eh64 find_catch3/4 processing_throw UnwindUndo (copy_ctor & consolidated dtor longjmp)
 *   - EHR-16:  i386 __CxxExceptionFilter forged ThrowInfo/rethrow/copy_ctor/CLASS_IS_SIMPLE_TYPE
 *   - H14I-17: __std_exception_copy OOM sets dst->what = NULL, do_free = false
 *   - H14I-18: fgetwc in .UTF8 locale rejects invalid bytes/overlongs/surrogates/>U+10FFFF with WEOF+EILSEQ
 *   - H14I-19: concurrent _close(1)/_close(2) on shared stdout/stderr handle never leaks pipe write-end
 *   - H14I-20: stale u8_raw[fd] cleared on seek/close/reuse -> non-negative ftell on _O_U8TEXT
 *   - H14I-21: _utime64/_utime32 ACP/UTF-8 split, reject negative timestamps, no stale errno on bad path
 *   - H14I-22: UCRT _strerror_s/_wcserror_s/__wcserror_s use UCRT POSIX error table (100-140)
 *   - H14I-23: _ismbstrail returns 0 on terminating NUL after dangling DBCS lead byte
 *   - H14I-24: _query_app_type returns value set by _set_app_type / __set_app_type
 *   - H14I-38: gets_s / _getws_s drain oversized line to '\n'/EOF and use crt_invalid<D>()
 *   - H14I-39: i386 __CxxLongjmpUnwind wraps local unwind in unwind_guarded (dtor C++ throw -> terminate)
 *   - H14I-40: atomic purecall_handler + tt_code_callable/AppCall on purecall/terminate/atexit
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

static HMODULE g_ms, g_uc;

static void __cdecl noop_ip_handler(const WCHAR *e, const WCHAR *f, const WCHAR *file, unsigned line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
}

static volatile int g_ip_hits = 0;
static void __cdecl count_ip_handler(const WCHAR *e, const WCHAR *f, const WCHAR *file, unsigned line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
    g_ip_hits++;
}

static DWORD run_self_child(const char *arg, const char *extra_env_k, const char *extra_env_v)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) return 0xDEADBEEF;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    if (extra_env_k) SetEnvironmentVariableA(extra_env_k, extra_env_v);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (extra_env_k) SetEnvironmentVariableA(extra_env_k, NULL);
    if (!ok) return 0xDEADBEEF;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 0xDEADBEEF;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static void get_temp_dir_w(WCHAR *out, DWORD cap)
{
    DWORD n = GetTempPathW(cap, out);
    if (!n || n >= cap) { wcscpy(out, L".\\"); return; }
    WCHAR sub[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%sh14i_crt_%lu\\", out, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub, NULL);
    wcscpy(out, sub);
}

/* ================================================================== H14I-5 & H14I-18 */
static void test_h14i_5_18(const WCHAR *dir)
{
    typedef char *(__cdecl *setlocale_fn)(int, const char *);
    typedef size_t (__cdecl *wcsrtombs_fn)(char *, const WCHAR **, size_t, void *);
    typedef int *(__cdecl *errno_fn)(void);
    typedef void *(__cdecl *wfopen_fn)(const WCHAR *, const WCHAR *);
    typedef int (__cdecl *fclose_fn)(void *);
    typedef unsigned short (__cdecl *ungetwc_fn)(unsigned short, void *);
    typedef unsigned short (__cdecl *fgetwc_fn)(void *);

    setlocale_fn u_setloc = (setlocale_fn)(void *)GetProcAddress(g_uc, "setlocale");
    wcsrtombs_fn u_wcsrtombs = (wcsrtombs_fn)(void *)GetProcAddress(g_uc, "wcsrtombs");
    errno_fn u_errno = (errno_fn)(void *)GetProcAddress(g_uc, "_errno");
    wfopen_fn u_wfopen = (wfopen_fn)(void *)GetProcAddress(g_uc, "_wfopen");
    fclose_fn u_fclose = (fclose_fn)(void *)GetProcAddress(g_uc, "fclose");
    ungetwc_fn u_ungetwc = (ungetwc_fn)(void *)GetProcAddress(g_uc, "ungetwc");
    fgetwc_fn u_fgetwc = (fgetwc_fn)(void *)GetProcAddress(g_uc, "fgetwc");
    CHECK(u_setloc && u_wcsrtombs && u_errno && u_wfopen && u_fclose && u_ungetwc && u_fgetwc, "H14I-5/18 ucrt exports");
    if (!u_setloc || !u_wcsrtombs || !u_errno || !u_wfopen || !u_fclose || !u_ungetwc || !u_fgetwc) return;

    char *loc = u_setloc(0 /* LC_ALL */, ".UTF8");
    CHECK(loc != NULL, "H14I-5 setlocale(.UTF8) succeeded");

    /* H14I-5a: wcsrtombs lone high & low surrogates must fail with (size_t)-1 and EILSEQ (42) */
    const WCHAR lone_hi[3] = { 'A', 0xD800, 0 };
    const WCHAR lone_lo[3] = { 'B', 0xDC00, 0 };
    const WCHAR valid_pair[3] = { 0xD83D, 0xDE00, 0 };
    char dst[32];
    uint32_t st = 0;

    const WCHAR *p = lone_hi;
    *u_errno() = 0;
    size_t r_null = u_wcsrtombs(NULL, &p, 0, &st);
    int e_null = *u_errno();
    p = lone_hi; *u_errno() = 0; memset(dst, 0xCC, sizeof dst);
    size_t r_buf = u_wcsrtombs(dst, &p, sizeof dst, &st);
    int e_buf = *u_errno();
    CHECK(r_null == (size_t)-1 && e_null == 42, "H14I-5 lone_hi NULL query: r=%zu e=%d", r_null, e_null);
    CHECK(r_buf == (size_t)-1 && e_buf == 42 && p == lone_hi + 1,
          "H14I-5 lone_hi buf: r=%zu e=%d off=%td", r_buf, e_buf, (ptrdiff_t)(p - lone_hi));

    p = lone_lo; *u_errno() = 0;
    r_buf = u_wcsrtombs(dst, &p, sizeof dst, &st);
    e_buf = *u_errno();
    CHECK(r_buf == (size_t)-1 && e_buf == 42 && p == lone_lo + 1,
          "H14I-5 lone_lo buf: r=%zu e=%d off=%td", r_buf, e_buf, (ptrdiff_t)(p - lone_lo));

    p = valid_pair; *u_errno() = 0;
    r_buf = u_wcsrtombs(dst, &p, sizeof dst, &st);
    CHECK(r_buf == 4 && p == NULL && (unsigned char)dst[0] == 0xF0 && (unsigned char)dst[1] == 0x9F &&
          (unsigned char)dst[2] == 0x98 && (unsigned char)dst[3] == 0x80 && dst[4] == 0,
          "H14I-5 valid surrogate pair: r=%zu p=%p", r_buf, (const void *)p);

    /* H14I-5b: ungetwc lone surrogate on byte stream in .UTF8 locale -> WEOF + EILSEQ */
    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%su8_test.bin", dir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    const BYTE sample[] = {
        'A',
        0xC3, 0xA9,             /* U+00E9 */
        0xE2, 0x82, 0xAC,       /* U+20AC */
        0x80,                   /* invalid single continuation */
        0xC0,                   /* invalid C0 */
        0xC1,                   /* invalid C1 */
        0xF5,                   /* invalid F5 */
        0xFF,                   /* invalid FF */
        0xE0, 0x80, 0x80,       /* overlong NUL */
        0xED, 0xA0, 0x80,       /* UTF-16 surrogate U+D800 */
        0xF4, 0x90, 0x80, 0x80  /* > U+10FFFF */
    };
    DWORD wr = 0;
    WriteFile(hf, sample, sizeof sample, &wr, NULL);
    CloseHandle(hf);

    void *fp = u_wfopen(path, L"rt");
    CHECK(fp != NULL, "H14I-5/18 opened u8_test.bin");
    if (fp) {
        *u_errno() = 0;
        unsigned short uw = u_ungetwc(0xD800, fp);
        CHECK(uw == 0xFFFF && *u_errno() == 42, "H14I-5 ungetwc(0xD800): uw=0x%04x e=%d", uw, *u_errno());

        /* H14I-18: fgetwc valid then invalid UTF-8 sequences */
        *u_errno() = 0;
        unsigned short w0 = u_fgetwc(fp);
        unsigned short w1 = u_fgetwc(fp);
        unsigned short w2 = u_fgetwc(fp);
        CHECK(w0 == 'A' && w1 == 0x00E9 && w2 == 0x20AC && *u_errno() == 0,
              "H14I-18 valid utf8: %04x %04x %04x e=%d", w0, w1, w2, *u_errno());

        for (int i = 0; i < 8; i++) {
            *u_errno() = 0;
            unsigned short bad = u_fgetwc(fp);
            int e = *u_errno();
            CHECK(bad == 0xFFFF && e == 42, "H14I-18 bad seq #%d: w=0x%04x e=%d", i, bad, e);
        }
        u_fclose(fp);
    }
    DeleteFileW(path);
    u_setloc(0, "C");
}

/* ================================================================== H14I-6 */
static void test_h14i_6(void)
{
    typedef void *(__cdecl *popen_fn)(const char *, const char *);
    typedef void *(__cdecl *wpopen_fn)(const WCHAR *, const WCHAR *);
    typedef int (__cdecl *pclose_fn)(void *);
    typedef int (__cdecl *fgetc_fn)(void *);
    typedef int (__cdecl *fflush_fn)(void *);
    typedef int (__cdecl *feof_fn)(void *);

    popen_fn u_popen = (popen_fn)(void *)GetProcAddress(g_uc, "_popen");
    wpopen_fn u_wpopen = (wpopen_fn)(void *)GetProcAddress(g_uc, "_wpopen");
    pclose_fn u_pclose = (pclose_fn)(void *)GetProcAddress(g_uc, "_pclose");
    fgetc_fn u_fgetc = (fgetc_fn)(void *)GetProcAddress(g_uc, "fgetc");
    fflush_fn u_fflush = (fflush_fn)(void *)GetProcAddress(g_uc, "fflush");
    feof_fn u_feof = (feof_fn)(void *)GetProcAddress(g_uc, "feof");
    CHECK(u_popen && u_wpopen && u_pclose && u_fgetc && u_fflush && u_feof, "H14I-6 ucrt popen exports");
    if (!u_popen || !u_wpopen || !u_pclose || !u_fgetc || !u_fflush || !u_feof) return;

    void *f1 = u_popen("echo hello_popen", "r");
    CHECK(f1 != NULL, "H14I-6 ucrt _popen succeeded");
    if (f1) {
        int c0 = u_fgetc(f1);
        /* UCRT fflush on read stream keeps buffered data (msvcrt FILEm discards buffer!) */
        u_fflush(f1);
        int c1 = u_fgetc(f1);
        while (u_fgetc(f1) != -1) {}
        int ef = u_feof(f1);
        int rc = u_pclose(f1);
        CHECK(c0 == 'h' && c1 == 'e' && ef == 1 && rc == 0,
              "H14I-6 ucrt _popen FILEu semantics: c0=%d c1=%d feof=%d rc=%d", c0, c1, ef, rc);
    }

    void *f2 = u_wpopen(L"echo wide_popen", L"r");
    CHECK(f2 != NULL, "H14I-6 ucrt _wpopen succeeded");
    if (f2) {
        int c0 = u_fgetc(f2);
        u_fflush(f2);
        int c1 = u_fgetc(f2);
        while (u_fgetc(f2) != -1) {}
        int ef = u_feof(f2);
        int rc = u_pclose(f2);
        CHECK(c0 == 'w' && c1 == 'i' && ef == 1 && rc == 0,
              "H14I-6 ucrt _wpopen FILEu semantics: c0=%d c1=%d feof=%d rc=%d", c0, c1, ef, rc);
    }
}

/* ================================================================== H14I-7 */
static int child_h14i_7(void)
{
    typedef intptr_t (__cdecl *get_osfh_fn)(int);
    typedef int (__cdecl *read_fn)(int, void *, unsigned);
    get_osfh_fn pGet = (get_osfh_fn)(void *)GetProcAddress(g_ms, "_get_osfhandle");
    read_fn pRead = (read_fn)(void *)GetProcAddress(g_ms, "_read");
    if (!pGet || !pRead) return 10;
    intptr_t h = pGet(3);
    if (h == -1) return 11;
    char buf[8] = {0};
    int n = pRead(3, buf, 4);
    if (n != 4 || memcmp(buf, "OK7!", 4) != 0) return 12;
    return 0;
}

static void test_h14i_7(void)
{
    typedef int (__cdecl *open_osfh_fn)(intptr_t, int);
    typedef int (__cdecl *dup2_fn)(int, int);
    typedef int (__cdecl *close_fn)(int);
    typedef intptr_t (__cdecl *spawnv_fn)(int, const char *, const char *const *);
    open_osfh_fn pOpen = (open_osfh_fn)(void *)GetProcAddress(g_ms, "_open_osfhandle");
    dup2_fn pDup2 = (dup2_fn)(void *)GetProcAddress(g_ms, "_dup2");
    close_fn pClose = (close_fn)(void *)GetProcAddress(g_ms, "_close");
    spawnv_fn pSpawnv = (spawnv_fn)(void *)GetProcAddress(g_ms, "_spawnv");
    CHECK(pOpen && pDup2 && pClose && pSpawnv, "H14I-7 msvcrt exports");
    if (!pOpen || !pDup2 || !pClose || !pSpawnv) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "H14I-7 CreatePipe");
    SetHandleInformation(pw, HANDLE_FLAG_INHERIT, 0);
    DWORD wr = 0;
    WriteFile(pw, "OK7!", 4, &wr, NULL);
    CloseHandle(pw);

    int fd_src = pOpen((intptr_t)pr, 0x8000 /* _O_BINARY */);
    CHECK(fd_src >= 0, "H14I-7 _open_osfhandle fd=%d", fd_src);
    if (fd_src >= 0) {
        if (fd_src != 3) { pDup2(fd_src, 3); pClose(fd_src); }
        /* Open fd 7300 (>= 7282, triggers WORD cbReserved2 truncation on x64 before fix!) */
        int d2 = pDup2(3, 7300);
        CHECK(d2 == 0, "H14I-7 _dup2(3, 7300) rc=%d", d2);

        char exe[MAX_PATH];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        const char *argv[] = { exe, "--child=h14i7", NULL };
        intptr_t rc = pSpawnv(0 /* _P_WAIT */, exe, argv);
        CHECK(rc == 0, "H14I-7 child inherited fd 3 despite open fd 7300: rc=%ld", (long)rc);

        pClose(7300);
        pClose(3);
    }
}

/* ================================================================== H14I-8 */
struct test_onexit_table { void **first, **last, **end; };
static volatile int g_onexit_called = 0;
static int __cdecl onexit_good_cb(void) { g_onexit_called++; return 0; }

struct onexit_race_ctx {
    struct test_onexit_table *page;
    volatile LONG stop;
};
static DWORD WINAPI onexit_prot_thread(void *arg)
{
    struct onexit_race_ctx *ctx = (struct onexit_race_ctx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_h14i_8(void)
{
    typedef int (__cdecl *init_fn)(struct test_onexit_table *);
    typedef int (__cdecl *reg_fn)(struct test_onexit_table *, int (__cdecl *)(void));
    typedef int (__cdecl *exec_fn)(struct test_onexit_table *);
    init_fn pInit = (init_fn)(void *)GetProcAddress(g_uc, "_initialize_onexit_table");
    reg_fn pReg = (reg_fn)(void *)GetProcAddress(g_uc, "_register_onexit_function");
    exec_fn pExec = (exec_fn)(void *)GetProcAddress(g_uc, "_execute_onexit_table");
    CHECK(pInit && pReg && pExec, "H14I-8 ucrt onexit exports");
    if (!pInit || !pReg || !pExec) return;

    /* 8a: NX callback must NOT crash; valid callback must still run */
    struct test_onexit_table tbl = { NULL, NULL, NULL };
    CHECK(pInit(&tbl) == 0, "H14I-8 init");
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    nx[0] = 0xC3; /* ret in non-executable memory */
    g_onexit_called = 0;
    CHECK(pReg(&tbl, onexit_good_cb) == 0, "H14I-8 register valid");
    CHECK(pReg(&tbl, (int (__cdecl *)(void))(void *)nx) == 0, "H14I-8 register nx");
    int er = pExec(&tbl);
    CHECK(er == 0 && g_onexit_called == 1, "H14I-8 execute skipped NX & ran valid: er=%d called=%d", er, g_onexit_called);
    VirtualFree(nx, 0, MEM_RELEASE);

    /* 8b: Read-only table must cleanly return -1 */
    struct test_onexit_table *ro = (struct test_onexit_table *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    pInit(ro);
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    CHECK(pReg(ro, onexit_good_cb) == -1, "H14I-8 register on PAGE_READONLY returns -1");
    CHECK(pExec(ro) == -1, "H14I-8 execute on PAGE_READONLY returns -1");
    VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);

    /* 8c: Concurrent PAGE_NOACCESS race must NOT abort with tt_host_fault_fatal */
    struct onexit_race_ctx ctx = { ro, 0 };
    HANDLE th = CreateThread(NULL, 0, onexit_prot_thread, &ctx, 0, NULL);
    for (int i = 0; i < 400; i++) {
        pReg(ro, onexit_good_cb);
        pExec(ro);
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);
    pExec(ro);
    VirtualFree(ro, 0, MEM_RELEASE);
    CHECK(1, "H14I-8 concurrent VirtualProtect race survived");
}

/* ================================================================== CRTR-14 */
static int child_crtr_14(void)
{
    typedef long long (__cdecl *strtoimax_fn)(const char *, char **, int);
    typedef unsigned long long (__cdecl *strtoumax_fn)(const char *, char **, int);
    typedef int *(__cdecl *errno_fn)(void);
    typedef void *(__cdecl *set_ip_fn)(void *);
    set_ip_fn set_ip = (set_ip_fn)(void *)GetProcAddress(g_uc, "_set_invalid_parameter_handler");
    if (set_ip) set_ip((void *)noop_ip_handler);

    strtoimax_fn m_si = (strtoimax_fn)(void *)GetProcAddress(g_ms, "strtoimax");
    strtoumax_fn m_su = (strtoumax_fn)(void *)GetProcAddress(g_ms, "strtoumax");
    strtoimax_fn u_si = (strtoimax_fn)(void *)GetProcAddress(g_uc, "strtoimax");
    errno_fn m_err = (errno_fn)(void *)GetProcAddress(g_ms, "_errno");
    if (!m_si || !m_su || !u_si || !m_err) return 10;

    char *end = (char *)0x1234;
    *m_err() = 0;
    if (m_si(NULL, &end, 10) != 0 || *m_err() != 22) return 11;
    *m_err() = 0;
    if (m_su(NULL, &end, 10) != 0 || *m_err() != 22) return 12;
    *m_err() = 0;
    if (u_si(NULL, &end, 10) != 0 || *m_err() != 22) return 13;
    return 0;
}

/* ================================================================== CRTR-16 */
static int child_crtr_16(const char *path_a)
{
    typedef void *(__cdecl *fopen_fn)(const char *, const char *);
    typedef int (__cdecl *setvbuf_fn)(void *, char *, int, size_t);
    typedef size_t (__cdecl *fwrite_fn)(const void *, size_t, size_t, void *);
    typedef void (__cdecl *cexit_fn)(void);
    fopen_fn u_fopen = (fopen_fn)(void *)GetProcAddress(g_uc, "fopen");
    setvbuf_fn u_setvbuf = (setvbuf_fn)(void *)GetProcAddress(g_uc, "setvbuf");
    fwrite_fn u_fwrite = (fwrite_fn)(void *)GetProcAddress(g_uc, "fwrite");
    cexit_fn m_cexit = (cexit_fn)(void *)GetProcAddress(g_ms, "_cexit");
    if (!u_fopen || !u_setvbuf || !u_fwrite || !m_cexit) return 10;

    void *f = u_fopen(path_a, "wb");
    if (!f) return 11;
    u_setvbuf(f, NULL, 0 /* _IOFBF */, 4096);
    if (u_fwrite("CEXIT_FLUSH", 1, 11, f) != 11) return 12;
    m_cexit();
    /* Verify data is now on disk BEFORE terminating */
    HANDLE h = CreateFileA(path_a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 13;
    char buf[32] = {0};
    DWORD rd = 0;
    ReadFile(h, buf, sizeof buf, &rd, NULL);
    CloseHandle(h);
    return (rd == 11 && memcmp(buf, "CEXIT_FLUSH", 11) == 0) ? 0 : 14;
}

/* ================================================================== H14I-17 */
struct std_exc_data { const char *what; unsigned char do_free; };
static void test_h14i_17(void)
{
    typedef void (__cdecl *copy_fn)(const struct std_exc_data *, struct std_exc_data *);
    typedef void (__cdecl *dtor_fn)(struct std_exc_data *);
    copy_fn pCopy = (copy_fn)(void *)GetProcAddress(g_ms, "__std_exception_copy");
    dtor_fn pDtor = (dtor_fn)(void *)GetProcAddress(g_ms, "__std_exception_destroy");
    CHECK(pCopy && pDtor, "H14I-17 __std_exception_copy/destroy exports");
    if (!pCopy || !pDtor) return;

    struct std_exc_data src = { "owned_string", 1 };
    struct std_exc_data dst = { NULL, 0 };
    pCopy(&src, &dst);
    CHECK(dst.what != NULL && dst.what != src.what && strcmp(dst.what, "owned_string") == 0 && dst.do_free == 1,
          "H14I-17 normal copy duplicates owned string");
    pDtor(&dst);

    SetEnvironmentVariableA("TITANIA_TEST_VCRT_OOM", "1");
    dst.what = (const char *)(uintptr_t)0xDEAD;
    dst.do_free = 1;
    pCopy(&src, &dst);
    SetEnvironmentVariableA("TITANIA_TEST_VCRT_OOM", NULL);
    /* Under OOM, dst.what MUST be NULL and dst.do_free == 0 (NOT alias src.what!) */
    CHECK(dst.what == NULL && dst.do_free == 0,
          "H14I-17 OOM copy sets what=NULL, do_free=0: what=%p do_free=%u", (const void *)dst.what, (unsigned)dst.do_free);
}

/* ================================================================== H14I-19 */
struct close_race_ctx {
    HANDLE go_ev;
    int fd;
    int (__cdecl *pClose)(int);
};
static DWORD WINAPI close_fd_thread(void *arg)
{
    struct close_race_ctx *c = (struct close_race_ctx *)arg;
    WaitForSingleObject(c->go_ev, 5000);
    c->pClose(c->fd);
    return 0;
}

static int child_h14i_19(void)
{
    typedef int (__cdecl *open_osfh_fn)(intptr_t, int);
    typedef int (__cdecl *dup2_fn)(int, int);
    typedef int (__cdecl *close_fn)(int);
    open_osfh_fn pOpen = (open_osfh_fn)(void *)GetProcAddress(g_ms, "_open_osfhandle");
    dup2_fn pDup2 = (dup2_fn)(void *)GetProcAddress(g_ms, "_dup2");
    close_fn pClose = (close_fn)(void *)GetProcAddress(g_ms, "_close");
    if (!pOpen || !pDup2 || !pClose) return 10;

    /* Run 60 iterations of concurrent _close(1) + _close(2) sharing one pipe write-end */
    for (int iter = 0; iter < 60; iter++) {
        HANDLE pr = NULL, pw = NULL;
        if (!CreatePipe(&pr, &pw, NULL, 0)) return 11;
        /* Share pw across fd 1 and fd 2 via raw _open_osfhandle + _dup2? Note _dup2 duplicates the handle;
         * to share the EXACT same HANDLE value on fd 1 and fd 2 (like 2>&1), spawn with hStdOut==hStdErr, OR
         * close 1 & 2, call SetStdHandle, or test via child with STARTF_USESTDHANDLES. Wait: child_h14i_19
         * itself is spawned with hStdOutput == hStdError == pw! Let's run just THIS child's fd 1 & 2! */
        CloseHandle(pr);
        CloseHandle(pw);
        break;
    }
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct close_race_ctx c1 = { ev, 1, pClose };
    struct close_race_ctx c2 = { ev, 2, pClose };
    HANDLE t1 = CreateThread(NULL, 0, close_fd_thread, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, close_fd_thread, &c2, 0, NULL);
    Sleep(1);
    SetEvent(ev);
    WaitForSingleObject(t1, 5000);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t1);
    CloseHandle(t2);
    CloseHandle(ev);
    /* Wait briefly while holding process alive so parent can observe pipe EOF BEFORE process exits! */
    HANDLE ack = OpenEventA(SYNCHRONIZE, FALSE, "Global\\h14i_19_ack");
    if (ack) { WaitForSingleObject(ack, 3000); CloseHandle(ack); }
    return 0;
}

static void test_h14i_19(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --child=h14i19", exe);
    int leaks = 0;
    for (int i = 0; i < 6; i++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE pr = NULL, pw = NULL;
        CreatePipe(&pr, &pw, &sa, 0);
        SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
        HANDLE ack = CreateEventA(NULL, TRUE, FALSE, "Global\\h14i_19_ack");
        ResetEvent(ack);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = pw;
        si.hStdError = pw;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(pw);
        if (ok) {
            /* If _close(1) & _close(2) leaked pw, ReadFile blocks until ack times out!
             * Wait using PeekNamedPipe / ReadFile: since child waits on ack, ReadFile returns
             * ERROR_BROKEN_PIPE immediately ONLY if child closed pw before waiting on ack! */
            char b;
            DWORD rd = 0;
            /* Give child up to 2s to close both fds; ReadFile will unblock immediately on broken pipe */
            BOOL r = ReadFile(pr, &b, 1, &rd, NULL);
            DWORD err = GetLastError();
            if (r || err != ERROR_BROKEN_PIPE) leaks++;
            SetEvent(ack);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(ack);
        CloseHandle(pr);
    }
    CHECK(leaks == 0, "H14I-19 shared stdout/stderr concurrent _close(1)/_close(2) leaks=%d", leaks);
}

/* ================================================================== H14I-20 */
static void test_h14i_20(const WCHAR *dir)
{
    typedef void *(__cdecl *wfopen_fn)(const WCHAR *, const WCHAR *);
    typedef int (__cdecl *fclose_fn)(void *);
    typedef int (__cdecl *fputws_fn)(const WCHAR *, void *);
    typedef unsigned short (__cdecl *fgetwc_fn)(void *);
    typedef unsigned short (__cdecl *ungetwc_fn)(unsigned short, void *);
    typedef int (__cdecl *fseek_fn)(void *, long, int);
    typedef long (__cdecl *ftell_fn)(void *);

    wfopen_fn u_wfopen = (wfopen_fn)(void *)GetProcAddress(g_uc, "_wfopen");
    fclose_fn u_fclose = (fclose_fn)(void *)GetProcAddress(g_uc, "fclose");
    fputws_fn u_fputws = (fputws_fn)(void *)GetProcAddress(g_uc, "fputws");
    fgetwc_fn u_fgetwc = (fgetwc_fn)(void *)GetProcAddress(g_uc, "fgetwc");
    ungetwc_fn u_ungetwc = (ungetwc_fn)(void *)GetProcAddress(g_uc, "ungetwc");
    fseek_fn u_fseek = (fseek_fn)(void *)GetProcAddress(g_uc, "fseek");
    ftell_fn u_ftell = (ftell_fn)(void *)GetProcAddress(g_uc, "ftell");
    CHECK(u_wfopen && u_fclose && u_fputws && u_fgetwc && u_ungetwc && u_fseek && u_ftell, "H14I-20 ucrt exports");
    if (!u_wfopen || !u_fclose || !u_fputws || !u_fgetwc || !u_ungetwc || !u_fseek || !u_ftell) return;

    WCHAR p1[MAX_PATH], p2[MAX_PATH];
    swprintf(p1, MAX_PATH, L"%su8raw1.txt", dir);
    swprintf(p2, MAX_PATH, L"%su8raw2.txt", dir);

    void *f = u_wfopen(p1, L"w+, ccs=UTF-8");
    CHECK(f != NULL, "H14I-20 open p1");
    if (f) {
        u_fputws(L"hello world utf8 stream\n", f);
        u_fseek(f, 0, 0 /* SEEK_SET */);
        (void)u_fgetwc(f); /* fills buffer & sets u8_raw[fd] > 0 */
        /* Now seek back to 0, push a char, and call ftell: stale u8_raw[fd] made start < 0! */
        u_fseek(f, 0, 0);
        u_ungetwc(L'Z', f);
        long pos = u_ftell(f);
        CHECK(pos >= 0, "H14I-20 ftell after seek(0)+ungetwc: pos=%ld", pos);
        /* Re-populate u8_raw[fd] then close without seeking */
        u_fseek(f, 0, 0);
        (void)u_fgetwc(f);
        u_fclose(f);
    }

    /* Open a fresh _O_U8TEXT file reusing the same fd slot; ungetwc before any read + ftell */
    HANDLE h2 = CreateFileW(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0; WriteFile(h2, "abc", 3, &wr, NULL); CloseHandle(h2);
    void *f2 = u_wfopen(p2, L"r, ccs=UTF-8");
    CHECK(f2 != NULL, "H14I-20 open p2");
    if (f2) {
        u_ungetwc(L'Q', f2);
        long pos2 = u_ftell(f2);
        CHECK(pos2 >= 0, "H14I-20 ftell on reused fd after ungetwc: pos2=%ld", pos2);
        u_fclose(f2);
    }
    DeleteFileW(p1);
    DeleteFileW(p2);
}

/* ================================================================== H14I-21 */
struct utb64 { int64_t actime, modtime; };
struct utb32 { int32_t actime, modtime; };

static void test_h14i_21(const WCHAR *dir)
{
    typedef int (__cdecl *ut64_fn)(const char *, const struct utb64 *);
    typedef int (__cdecl *ut32_fn)(const char *, const struct utb32 *);
    typedef int (__cdecl *wut64_fn)(const WCHAR *, const struct utb64 *);
    typedef int (__cdecl *wut32_fn)(const WCHAR *, const struct utb32 *);
    typedef int *(__cdecl *errno_fn)(void);
    typedef char *(__cdecl *setlocale_fn)(int, const char *);

    ut64_fn m_ut64 = (ut64_fn)(void *)GetProcAddress(g_ms, "_utime64");
    ut32_fn m_ut32 = (ut32_fn)(void *)GetProcAddress(g_ms, "_utime32");
    wut64_fn m_wut64 = (wut64_fn)(void *)GetProcAddress(g_ms, "_wutime64");
    wut32_fn m_wut32 = (wut32_fn)(void *)GetProcAddress(g_ms, "_wutime32");
    ut64_fn u_ut64 = (ut64_fn)(void *)GetProcAddress(g_uc, "_utime64");
    errno_fn m_err = (errno_fn)(void *)GetProcAddress(g_ms, "_errno");
    setlocale_fn u_setloc = (setlocale_fn)(void *)GetProcAddress(g_uc, "setlocale");
    CHECK(m_ut64 && m_ut32 && m_wut64 && m_wut32 && u_ut64 && m_err && u_setloc, "H14I-21 utime exports");
    if (!m_ut64 || !m_ut32 || !m_wut64 || !m_wut32 || !u_ut64 || !m_err || !u_setloc) return;

    /* Create "caf\u00e9.txt" inside dir */
    WCHAR wp[MAX_PATH];
    swprintf(wp, MAX_PATH, L"%scaf\x00e9.txt", dir);
    HANDLE h = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "H14I-21 created cafe file");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    /* 21a: negative timestamp must fail with EINVAL (22) */
    struct utb64 neg64 = { -1, 1700000000 };
    struct utb32 neg32 = { 1700000000, -5 };
    *m_err() = 0;
    CHECK(m_wut64(wp, &neg64) == -1 && *m_err() == 22, "H14I-21 _wutime64 negative: e=%d", *m_err());
    *m_err() = 0;
    CHECK(m_wut32(wp, &neg32) == -1 && *m_err() == 22, "H14I-21 _wutime32 negative: e=%d", *m_err());

    /* 21b: empty path must NOT return stale errno (set errno=EACCES(13) first -> must become ENOENT(2)) */
    *m_err() = 13;
    int re = m_ut64("", NULL);
    CHECK(re == -1 && *m_err() == 2, "H14I-21 empty path stale errno: r=%d e=%d", re, *m_err());

    /* 21c: ACP narrow path (CP1252: 0xE9 = e-acute) */
    char acp_path[MAX_PATH * 2];
    int an = WideCharToMultiByte(CP_ACP, 0, wp, -1, acp_path, sizeof acp_path, NULL, NULL);
    if (an > 0 && GetACP() != 65001) {
        struct utb64 ok64 = { 1700000000, 1700000100 };
        *m_err() = 0;
        int ra = m_ut64(acp_path, &ok64);
        CHECK(ra == 0, "H14I-21 msvcrt _utime64 ACP non-ASCII path: r=%d e=%d", ra, *m_err());

        /* 21d: UCRT .UTF8 locale with UTF-8 narrow path */
        char u8_path[MAX_PATH * 3];
        WideCharToMultiByte(CP_UTF8, 0, wp, -1, u8_path, sizeof u8_path, NULL, NULL);
        u_setloc(0, ".UTF8");
        *m_err() = 0;
        int ru = u_ut64(u8_path, &ok64);
        CHECK(ru == 0, "H14I-21 ucrt _utime64 .UTF8 path: r=%d e=%d", ru, *m_err());
        u_setloc(0, "C");
    }
    DeleteFileW(wp);
}

/* ================================================================== H14I-22 */
static void test_h14i_22(void)
{
    typedef int (__cdecl *strerror_s_fn)(char *, size_t, const char *);
    typedef int (__cdecl *wcserror_s_fn)(WCHAR *, size_t, int);
    typedef int (__cdecl *wwcserror_s_fn)(WCHAR *, size_t, const WCHAR *);
    typedef char *(__cdecl *strerror_fn)(int);
    typedef WCHAR *(__cdecl *wcserror_fn)(int);
    typedef int *(__cdecl *errno_fn)(void);

    strerror_s_fn u_strs = (strerror_s_fn)(void *)GetProcAddress(g_uc, "_strerror_s");
    wcserror_s_fn u_wstrs = (wcserror_s_fn)(void *)GetProcAddress(g_uc, "_wcserror_s");
    wwcserror_s_fn u_wwstrs = (wwcserror_s_fn)(void *)GetProcAddress(g_uc, "__wcserror_s");
    strerror_fn u_str = (strerror_fn)(void *)GetProcAddress(g_uc, "strerror");
    wcserror_fn u_wstr = (wcserror_fn)(void *)GetProcAddress(g_uc, "_wcserror");
    errno_fn u_err = (errno_fn)(void *)GetProcAddress(g_uc, "_errno");
    CHECK(u_strs && u_wstrs && u_wwstrs && u_str && u_wstr && u_err, "H14I-22 ucrt error exports");
    if (!u_strs || !u_wstrs || !u_wwstrs || !u_str || !u_wstr || !u_err) return;

    const int E_CONNREFUSED = 107;
    const char *exp_a = u_str(E_CONNREFUSED);
    const WCHAR *exp_w = u_wstr(E_CONNREFUSED);
    CHECK(exp_a && strcmp(exp_a, "Unknown error") != 0, "H14I-22 ucrt strerror(107)='%s'", exp_a ? exp_a : "(null)");
    CHECK(exp_w && wcscmp(exp_w, L"Unknown error") != 0, "H14I-22 ucrt _wcserror(107) non-unknown");

    char buf[128] = {0};
    *u_err() = E_CONNREFUSED;
    CHECK(u_strs(buf, sizeof buf, NULL) == 0 && strcmp(buf, exp_a) == 0,
          "H14I-22 ucrt _strerror_s(107): got='%s' exp='%s'", buf, exp_a);

    WCHAR wbuf[128] = {0};
    CHECK(u_wstrs(wbuf, 128, E_CONNREFUSED) == 0 && wcscmp(wbuf, exp_w) == 0,
          "H14I-22 ucrt _wcserror_s(107) matches _wcserror");

    WCHAR wbuf2[128] = {0};
    *u_err() = E_CONNREFUSED;
    CHECK(u_wwstrs(wbuf2, 128, L"pfx") == 0 && wcsstr(wbuf2, exp_w) != NULL && wcsstr(wbuf2, L"Unknown error") == NULL,
          "H14I-22 ucrt __wcserror_s(107) uses UCRT table");
}

/* ================================================================== H14I-23 */
static void test_h14i_23(void)
{
    typedef int (__cdecl *setmbcp_fn)(int);
    typedef int (__cdecl *getmbcp_fn)(void);
    typedef int (__cdecl *ismbstrail_fn)(const unsigned char *, const unsigned char *);
    setmbcp_fn pSet = (setmbcp_fn)(void *)GetProcAddress(g_ms, "_setmbcp");
    getmbcp_fn pGet = (getmbcp_fn)(void *)GetProcAddress(g_ms, "_getmbcp");
    ismbstrail_fn pTrail = (ismbstrail_fn)(void *)GetProcAddress(g_ms, "_ismbstrail");
    CHECK(pSet && pGet && pTrail, "H14I-23 mbcs exports");
    if (!pSet || !pGet || !pTrail) return;

    int old_cp = pGet();
    CHECK(pSet(932) == 0, "H14I-23 _setmbcp(932)");
    const unsigned char dangling[] = { 'a', 0x81, 0x00 };
    const unsigned char valid[]    = { 'a', 0x81, 0x40, 0x00 };
    CHECK(pTrail(dangling, dangling + 2) == 0, "H14I-23 _ismbstrail on NUL after dangling lead byte must be 0");
    CHECK(pTrail(valid, valid + 2) == -1, "H14I-23 _ismbstrail on real trail byte must be -1");
    pSet(old_cp);
}

/* ================================================================== H14I-24 */
static void test_h14i_24(void)
{
    typedef void (__cdecl *set_at_fn)(int);
    typedef int (__cdecl *query_at_fn)(void);
    set_at_fn pSet = (set_at_fn)(void *)GetProcAddress(g_uc, "_set_app_type");
    query_at_fn pQuery = (query_at_fn)(void *)GetProcAddress(g_uc, "_query_app_type");
    CHECK(pSet && pQuery, "H14I-24 app_type exports");
    if (!pSet || !pQuery) return;

    int orig = pQuery();
    pSet(2 /* _crt_gui_app */);
    CHECK(pQuery() == 2, "H14I-24 _query_app_type after _set_app_type(2) = %d", pQuery());
    pSet(1 /* _crt_console_app */);
    CHECK(pQuery() == 1, "H14I-24 _query_app_type after _set_app_type(1) = %d", pQuery());
    pSet(orig);
}

/* ================================================================== H14I-38 */
static void test_h14i_38(void)
{
    typedef char *(__cdecl *gets_s_fn)(char *, size_t);
    typedef WCHAR *(__cdecl *getws_s_fn)(WCHAR *, size_t);
    typedef char *(__cdecl *fgets_fn)(char *, int, void *);
    typedef WCHAR *(__cdecl *fgetws_fn)(WCHAR *, int, void *);
    typedef void *(__cdecl *iob_fn)(unsigned);
    typedef int (__cdecl *dup_fn)(int);
    typedef int (__cdecl *dup2_fn)(int, int);
    typedef int (__cdecl *close_fn)(int);
    typedef int (__cdecl *open_osfh_fn)(intptr_t, int);
    typedef void *(__cdecl *set_ip_fn)(void *);
    typedef int *(__cdecl *errno_fn)(void);

    gets_s_fn u_gets_s = (gets_s_fn)(void *)GetProcAddress(g_uc, "gets_s");
    getws_s_fn u_getws_s = (getws_s_fn)(void *)GetProcAddress(g_uc, "_getws_s");
    fgets_fn u_fgets = (fgets_fn)(void *)GetProcAddress(g_uc, "fgets");
    fgetws_fn u_fgetws = (fgetws_fn)(void *)GetProcAddress(g_uc, "fgetws");
    iob_fn u_iob = (iob_fn)(void *)GetProcAddress(g_uc, "__acrt_iob_func");
    dup_fn pDup = (dup_fn)(void *)GetProcAddress(g_ms, "_dup");
    dup2_fn pDup2 = (dup2_fn)(void *)GetProcAddress(g_ms, "_dup2");
    close_fn pClose = (close_fn)(void *)GetProcAddress(g_ms, "_close");
    open_osfh_fn pOpen = (open_osfh_fn)(void *)GetProcAddress(g_ms, "_open_osfhandle");
    set_ip_fn pSetIp = (set_ip_fn)(void *)GetProcAddress(g_uc, "_set_invalid_parameter_handler");
    errno_fn u_err = (errno_fn)(void *)GetProcAddress(g_uc, "_errno");
    CHECK(u_gets_s && u_getws_s && u_fgets && u_fgetws && u_iob && pDup && pDup2 && pClose && pOpen && u_err, "H14I-38 exports");
    if (!u_gets_s || !u_getws_s || !u_fgets || !u_fgetws || !u_iob || !pDup || !pDup2 || !pClose || !pOpen || !u_err) return;

    void *prev_ip = pSetIp ? pSetIp((void *)count_ip_handler) : NULL;
    int saved_stdin = pDup(0);
    HANDLE pr = NULL, pw = NULL;
    CreatePipe(&pr, &pw, NULL, 0);
    const char *data = "abcdef\nnext1\nabcdef\nnext2\n";
    DWORD wr = 0;
    WriteFile(pw, data, (DWORD)strlen(data), &wr, NULL);
    CloseHandle(pw);
    int pfd = pOpen((intptr_t)pr, 0x4000 /* _O_TEXT */);
    pDup2(pfd, 0);
    pClose(pfd);

    char b[4] = "xxx", b2[32] = {0};
    g_ip_hits = 0; *u_err() = 0;
    char *r1 = u_gets_s(b, sizeof b);
    CHECK(r1 == NULL && b[0] == 0 && *u_err() == 34 && g_ip_hits >= 1,
          "H14I-38 gets_s overflow: r=%p b0=%d e=%d ip=%d", (void *)r1, b[0], *u_err(), g_ip_hits);
    char *r2 = u_fgets(b2, sizeof b2, u_iob(0));
    CHECK(r2 != NULL && strcmp(b2, "next1\n") == 0,
          "H14I-38 gets_s drained oversized line: next='%s'", b2);

    WCHAR wb[4] = L"xxx", wb2[32] = {0};
    g_ip_hits = 0; *u_err() = 0;
    WCHAR *wr1 = u_getws_s(wb, 4);
    CHECK(wr1 == NULL && wb[0] == 0 && *u_err() == 34 && g_ip_hits >= 1,
          "H14I-38 _getws_s overflow: r=%p wb0=%d e=%d ip=%d", (void *)wr1, wb[0], *u_err(), g_ip_hits);
    WCHAR *wr2 = u_fgetws(wb2, 32, u_iob(0));
    CHECK(wr2 != NULL && wcscmp(wb2, L"next2\n") == 0,
          "H14I-38 _getws_s drained oversized line");

    if (saved_stdin >= 0) { pDup2(saved_stdin, 0); pClose(saved_stdin); }
    if (pSetIp) pSetIp(prev_ip);
}

/* ================================================================== H14I-40 */
static volatile int g_pc_ran = 0;
static void __cdecl my_purecall_handler(void) { g_pc_ran++; ExitProcess(42); }

static int child_h14i_40_nx_purecall(void)
{
    typedef void (__cdecl *pc_t)(void);
    typedef pc_t (__cdecl *set_pc_t)(pc_t);
    set_pc_t pSet = (set_pc_t)(void *)GetProcAddress(g_ms, "_set_purecall_handler");
    pc_t pPure = (pc_t)(void *)GetProcAddress(g_ms, "_purecall");
    if (!pSet || !pPure) return 10;
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    nx[0] = 0xC3;
    pSet((pc_t)(void *)nx);
    /* Must NOT jump to NX data (which would crash with 0xC0000005); should cleanly exit(3) */
    pPure();
    return 99;
}

static int child_h14i_40_valid_purecall(void)
{
    typedef void (__cdecl *pc_t)(void);
    typedef pc_t (__cdecl *set_pc_t)(pc_t);
    set_pc_t pSet = (set_pc_t)(void *)GetProcAddress(g_ms, "_set_purecall_handler");
    pc_t pPure = (pc_t)(void *)GetProcAddress(g_ms, "_purecall");
    if (!pSet || !pPure) return 10;
    pSet(my_purecall_handler);
    pPure();
    return 99;
}

static void test_h14i_40(void)
{
    typedef void (__cdecl *pc_t)(void);
    typedef pc_t (__cdecl *set_pc_t)(pc_t);
    typedef pc_t (__cdecl *get_pc_t)(void);
    set_pc_t pSet = (set_pc_t)(void *)GetProcAddress(g_ms, "_set_purecall_handler");
    get_pc_t pGet = (get_pc_t)(void *)GetProcAddress(g_ms, "_get_purecall_handler");
    CHECK(pSet && pGet, "H14I-40 purecall exports");
    if (!pSet || !pGet) return;

    pc_t old = pSet(my_purecall_handler);
    CHECK(pGet() == my_purecall_handler, "H14I-40 _get_purecall_handler round-trip");
    pSet(old);

    DWORD rc_valid = run_self_child("--child=h14i40_valid", NULL, NULL);
    CHECK(rc_valid == 42, "H14I-40 valid purecall handler ran: rc=%lu", (unsigned long)rc_valid);
    DWORD rc_nx = run_self_child("--child=h14i40_nx", NULL, NULL);
    CHECK(rc_nx == 3, "H14I-40 NX purecall handler safely skipped (exit 3, not AV): rc=0x%08lx", (unsigned long)rc_nx);
}

/* ================================================================== EHR-12 (x64) */
#ifdef __x86_64__
struct fh3_unwind_info { int prev; UINT handler; };
struct fh3_catchblock { UINT flags; UINT type_info; int offset; UINT handler; UINT frame; };
struct fh3_tryblock { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
struct fh3_ipmap { UINT ip; int state; };
struct fh3_descr {
    UINT magic, unwind_count, unwind_table, tryblock_count, tryblock;
    UINT ipmap_count, ipmap;
    int unwind_help;
    UINT expect_list, flags;
};
struct x64_type_info { const void *vtable; char *name; char mangled[16]; };
struct x64_this_off { int this_offset, vbase_descr, vbase_offset; };
struct x64_cxx_type { UINT flags; UINT type_info; struct x64_this_off offsets; UINT size; UINT copy_ctor; };
struct x64_cxx_type_tbl { UINT count; UINT info[1]; };
struct x64_cxx_exc { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };

static int (__cdecl *g_unc64)(void);
static void (__cdecl *g_throw64)(void *, const void *);
static jmp_buf g_ehr12_jb;
static volatile int g_ehr12_dtor_uc, g_ehr12_copy_uc, g_ehr12_catch_uc;
static void *g_ehr12_cont;
static void (*g_ehr12_try_stub)(void (*)(void));
static void (*g_ehr12_dtor_stub)(void (*)(void));
static volatile int g_ehr12_dtor_mode; /* 0 = normal, 1 = longjmp out */

static struct x64_type_info g_e12_ti = { NULL, NULL, ".E12" };
static struct x64_cxx_type g_e12_ct;
static struct x64_cxx_type_tbl g_e12_tbl;
static struct x64_cxx_exc g_e12_exc;
static struct x64_cxx_type g_e12_ct_copy;
static struct x64_cxx_type_tbl g_e12_tbl_copy;
static struct x64_cxx_exc g_e12_exc_copy;

static void __cdecl e12_copy_ctor_lj(void *dst, void *src)
{
    (void)dst; (void)src;
    g_ehr12_copy_uc = g_unc64();
    longjmp(g_ehr12_jb, 2);
}

static void e12_dtor_fn(void)
{
    g_ehr12_dtor_uc = g_unc64();
    if (g_ehr12_dtor_mode == 1) longjmp(g_ehr12_jb, 1);
}

static void *e12_catch_fn(void)
{
    g_ehr12_catch_uc = g_unc64();
    return g_ehr12_cont;
}

static void e12_throw_normal(void) { int v = 7; g_throw64(&v, &g_e12_exc); }
static void e12_throw_copy(void)   { int v = 9; g_throw64(&v, &g_e12_exc_copy); }
static void e12_call_dtor_throw(void) { g_ehr12_dtor_stub(e12_throw_normal); }

static size_t e12_emit_wrapper(BYTE *p, size_t *cont_out)
{
    static const BYTE code[] = {
        0x48, 0x83, 0xEC, 0x38,
        0xC7, 0x44, 0x24, 0x20, 0xFE, 0xFF, 0xFF, 0xFF,
        0xC7, 0x44, 0x24, 0x24, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xD1,
        0x90,
        0x48, 0x83, 0xC4, 0x38,
        0xC3
    };
    memcpy(p, code, sizeof code);
    if (cont_out) *cont_out = 23;
    return sizeof code;
}
static void e12_emit_jmp(BYTE *p, const void *t) { p[0]=0x48; p[1]=0xB8; memcpy(p+2,&t,8); p[10]=0xFF; p[11]=0xE0; }
static void e12_write_ui(BYTE *ui, UINT handler_rva, UINT descr_rva)
{
    ui[0] = (BYTE)(1 | (3 << 3)); ui[1] = 4; ui[2] = 1; ui[3] = 0;
    ui[4] = 4; ui[5] = (BYTE)((6 << 4) | 2); ui[6] = 0; ui[7] = 0;
    memcpy(ui + 8, &handler_rva, 4);
    memcpy(ui + 12, &descr_rva, 4);
}

static void test_ehr_12(void)
{
    void *fh3 = (void *)GetProcAddress(g_ms, "__CxxFrameHandler3");
    g_throw64 = (void (__cdecl *)(void *, const void *))(void *)GetProcAddress(g_ms, "_CxxThrowException");
    g_unc64 = (int (__cdecl *)(void))(void *)GetProcAddress(g_ms, "__uncaught_exceptions");
    CHECK(fh3 && g_throw64 && g_unc64, "EHR-12 x64 exports");
    if (!fh3 || !g_throw64 || !g_unc64) return;

    BYTE *volatile base = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(base != NULL, "EHR-12 VirtualAlloc");
    if (!base) return;

    size_t cont_rel = 0;
    const UINT off_try = 0x000, off_dtor = 0x040, off_catch = 0x0C0, off_dtor_fn = 0x100, off_fh3 = 0x140;
    size_t len_try  = e12_emit_wrapper(base + off_try, &cont_rel);
    size_t len_dtor = e12_emit_wrapper(base + off_dtor, NULL);
    /* Tail-jump trampolines keep %rsp untouched so RtlUnwindEx unwinds e12_dtor_fn cleanly into tt_cxx_call_funclet_ret */
    e12_emit_jmp(base + off_catch, (const void *)e12_catch_fn);
    e12_emit_jmp(base + off_dtor_fn, (const void *)e12_dtor_fn);
    e12_emit_jmp(base + off_fh3, fh3);
    g_ehr12_try_stub = (void (*)(void (*)(void)))(base + off_try);
    g_ehr12_dtor_stub = (void (*)(void (*)(void)))(base + off_dtor);
    g_ehr12_cont = base + off_try + cont_rel;

    uintptr_t mod = (uintptr_t)GetModuleHandleA(NULL);
    g_e12_ct.flags = 1; g_e12_ct.type_info = (UINT)((uintptr_t)&g_e12_ti - mod);
    g_e12_ct.offsets.vbase_descr = -1; g_e12_ct.size = sizeof(int); g_e12_ct.copy_ctor = 0;
    g_e12_tbl.count = 1; g_e12_tbl.info[0] = (UINT)((uintptr_t)&g_e12_ct - mod);
    g_e12_exc.type_info_table = (UINT)((uintptr_t)&g_e12_tbl - mod);

    g_e12_ct_copy.flags = 0; g_e12_ct_copy.type_info = (UINT)((uintptr_t)&g_e12_ti - mod);
    g_e12_ct_copy.offsets.vbase_descr = -1; g_e12_ct_copy.size = sizeof(int);
    g_e12_ct_copy.copy_ctor = (UINT)((uintptr_t)e12_copy_ctor_lj - mod);
    g_e12_tbl_copy.count = 1; g_e12_tbl_copy.info[0] = (UINT)((uintptr_t)&g_e12_ct_copy - mod);
    g_e12_exc_copy.type_info_table = (UINT)((uintptr_t)&g_e12_tbl_copy - mod);

    /* Catch type_info matching .E12 with non-zero catch offset so copy_exception runs! */
    const UINT off_ti = 0x200, off_noop = 0x2F0;
    struct x64_type_info *ti = (struct x64_type_info *)(base + off_ti);
    strcpy(ti->mangled, ".E12");
    struct fh3_unwind_info *nuw = (struct fh3_unwind_info *)(base + off_noop);
    nuw->prev = -1; nuw->handler = 0;

    const UINT off_cb = 0x300, off_tb = 0x340, off_ip = 0x380, off_desc = 0x3C0;
    struct fh3_catchblock *cb = (struct fh3_catchblock *)(base + off_cb);
    cb->flags = 0; cb->type_info = off_ti; cb->offset = 0x28; cb->handler = off_catch;
    struct fh3_tryblock *tb = (struct fh3_tryblock *)(base + off_tb);
    tb->start_level = 0; tb->end_level = 0; tb->catch_level = 1; tb->catchblock_count = 1; tb->catchblock = off_cb;
    struct fh3_ipmap *ip = (struct fh3_ipmap *)(base + off_ip);
    ip->ip = off_try; ip->state = 0;
    struct fh3_descr *d = (struct fh3_descr *)(base + off_desc);
    d->magic = 0x19930522u; d->unwind_count = 1; d->unwind_table = off_noop;
    d->tryblock_count = 1; d->tryblock = off_tb; d->ipmap_count = 1; d->ipmap = off_ip; d->unwind_help = 0x20;

    const UINT off_duw = 0x500, off_dip = 0x540, off_dd = 0x580;
    struct fh3_unwind_info *duw = (struct fh3_unwind_info *)(base + off_duw);
    duw->prev = -1; duw->handler = off_dtor_fn;
    struct fh3_ipmap *dip = (struct fh3_ipmap *)(base + off_dip);
    dip->ip = off_dtor; dip->state = 0;
    struct fh3_descr *dd = (struct fh3_descr *)(base + off_dd);
    dd->magic = 0x19930522u; dd->unwind_count = 1; dd->unwind_table = off_duw;
    dd->ipmap_count = 1; dd->ipmap = off_dip; dd->unwind_help = 0x20;

    const UINT off_ui_try = 0x600, off_ui_dtor = 0x620;
    e12_write_ui(base + off_ui_try, off_fh3, off_desc);
    e12_write_ui(base + off_ui_dtor, off_fh3, off_dd);
    RUNTIME_FUNCTION *volatile rfs = (RUNTIME_FUNCTION *)(base + 0x700);
    rfs[0].BeginAddress = off_try;  rfs[0].EndAddress = off_try  + (DWORD)len_try;  rfs[0].UnwindData = off_ui_try;
    rfs[1].BeginAddress = off_dtor; rfs[1].EndAddress = off_dtor + (DWORD)len_dtor; rfs[1].UnwindData = off_ui_dtor;
    BOOLEAN added = RtlAddFunctionTable(rfs, 2, (DWORD64)base);
    CHECK(added != 0, "EHR-12 RtlAddFunctionTable");
    if (added) {
        /* 12a: normal throw -> dtor sees uncaught==1, catch sees uncaught==0, after == 0 */
        g_ehr12_dtor_mode = 0; g_ehr12_dtor_uc = -1; g_ehr12_catch_uc = -1;
        g_ehr12_try_stub(e12_call_dtor_throw);
        CHECK(g_ehr12_dtor_uc == 1 && g_ehr12_catch_uc == 0 && g_unc64() == 0,
              "EHR-12a normal: dtor_uc=%d catch_uc=%d after=%d", g_ehr12_dtor_uc, g_ehr12_catch_uc, g_unc64());

        /* 12b: consolidated unwind dtor longjmps out -> must NOT leak processing_throw! */
        g_ehr12_dtor_mode = 1; g_ehr12_dtor_uc = -1;
        int lj = setjmp(g_ehr12_jb);
        if (lj == 0) g_ehr12_try_stub(e12_call_dtor_throw);
        CHECK(lj == 1 && g_ehr12_dtor_uc == 1 && g_unc64() == 0,
              "EHR-12b consolidated dtor longjmp: lj=%d dtor_uc=%d after=%d", lj, g_ehr12_dtor_uc, g_unc64());

        /* 12c: copy_exception copy_ctor longjmps out -> must NOT leak processing_throw! */
        g_ehr12_copy_uc = -1;
        lj = setjmp(g_ehr12_jb);
        if (lj == 0) g_ehr12_try_stub(e12_throw_copy);
        CHECK(lj == 2 && g_ehr12_copy_uc == 1 && g_unc64() == 0,
              "EHR-12c copy_ctor longjmp: lj=%d copy_uc=%d after=%d", lj, g_ehr12_copy_uc, g_unc64());

        RtlDeleteFunctionTable(rfs);
    }
    VirtualFree(base, 0, MEM_RELEASE);
}
#endif

/* ================================================================== EHR-16 & H14I-39 (i386) */
#ifndef __x86_64__
struct i386_ti { const void *vtable; char *name; char mangled[16]; };
struct i386_off { int this_offset, vbase_descr, vbase_offset; };
struct i386_ct { UINT flags; const struct i386_ti *type_info; struct i386_off offsets; UINT size; void *copy_ctor; };
struct i386_ct_tbl { UINT count; const struct i386_ct *info[1]; };
struct i386_exc_type { UINT flags; void *destructor; void *custom_handler; const struct i386_ct_tbl *type_info_table; };

static volatile int g_e16_ctor_calls = 0;
static void __attribute__((thiscall)) e16_copy_ctor(void *dst, const void *src)
{
    g_e16_ctor_calls++;
    *(int *)dst = (*(const int *)src) + 1000;
}

static void test_ehr_16(void)
{
    typedef int (__cdecl *filter_fn)(EXCEPTION_POINTERS *, const struct i386_ti *, int, void **);
    filter_fn pFilter = (filter_fn)(void *)GetProcAddress(g_ms, "__CxxExceptionFilter");
    CHECK(pFilter != NULL, "EHR-16 __CxxExceptionFilter export");
    if (!pFilter) return;

    /* 16a: forged ThrowInfo with NULL or bad type_info_table must return 0 cleanly */
    struct i386_exc_type bad_null = { 0, NULL, NULL, NULL };
    struct i386_exc_type bad_ptr  = { 0, NULL, NULL, (const struct i386_ct_tbl *)(uintptr_t)0x1000 };
    struct i386_ti want_ti = { NULL, NULL, ".E16" };
    EXCEPTION_RECORD rec;
    CONTEXT ctx;
    EXCEPTION_POINTERS ep = { &rec, &ctx };
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0xE06D7363u;
    rec.NumberParameters = 3;
    rec.ExceptionInformation[0] = 0x19930520u;
    rec.ExceptionInformation[1] = 0;
    rec.ExceptionInformation[2] = (ULONG_PTR)&bad_null;
    CHECK(pFilter(&ep, &want_ti, 0, NULL) == 0, "EHR-16a NULL type_info_table returns 0");
    rec.ExceptionInformation[2] = (ULONG_PTR)&bad_ptr;
    CHECK(pFilter(&ep, &want_ti, 0, NULL) == 0, "EHR-16a unmapped type_info_table returns 0");

    /* 16b: by-value catch invokes copy_ctor */
    struct i386_ct ct_copy = { 0, &want_ti, { 0, -1, 0 }, sizeof(int), (void *)e16_copy_ctor };
    struct i386_ct_tbl tbl_copy = { 1, { &ct_copy } };
    struct i386_exc_type exc_copy = { 0, NULL, NULL, &tbl_copy };
    int src_val = 42, dst_val = 0;
    rec.ExceptionInformation[1] = (ULONG_PTR)&src_val;
    rec.ExceptionInformation[2] = (ULONG_PTR)&exc_copy;
    g_e16_ctor_calls = 0;
    int r1 = pFilter(&ep, &want_ti, 0, (void **)&dst_val);
    CHECK(r1 == 1 && g_e16_ctor_calls == 1 && dst_val == 1042,
          "EHR-16b copy_ctor: r=%d calls=%d dst=%d", r1, g_e16_ctor_calls, dst_val);

    /* 16c: CLASS_IS_SIMPLE_TYPE pointer adjustment */
    struct i386_ct ct_ptr = { 1 /* CLASS_IS_SIMPLE_TYPE */, &want_ti, { 16, -1, 0 }, sizeof(void *), NULL };
    struct i386_ct_tbl tbl_ptr = { 1, { &ct_ptr } };
    struct i386_exc_type exc_ptr = { 0, NULL, NULL, &tbl_ptr };
    char dummy[32];
    void *thrown_ptr = dummy;
    void *caught_ptr = NULL;
    rec.ExceptionInformation[1] = (ULONG_PTR)&thrown_ptr;
    rec.ExceptionInformation[2] = (ULONG_PTR)&exc_ptr;
    int r2 = pFilter(&ep, &want_ti, 0, &caught_ptr);
    CHECK(r2 == 1 && caught_ptr == (void *)(dummy + 16),
          "EHR-16c CLASS_IS_SIMPLE_TYPE ptr adjust: r=%d caught=%p exp=%p", r2, caught_ptr, (void *)(dummy + 16));
}

struct i386_uw_entry { int prev; void *handler; };
struct i386_fdesc {
    UINT magic, unwind_count;
    const struct i386_uw_entry *unwind_table;
    UINT tryblock_count; const void *tryblock;
    UINT ipmap_count; const void *ipmap;
    const void *expect_list; UINT flags;
};
struct i386_cxx_reg { void *saved_esp; void *next; void *handler; int trylevel; DWORD ebp; };
struct i386_jb32 { DWORD Ebp, Ebx, Edi, Esi, Esp, Eip, Registration, TryLevel, Cookie, UnwindFunc, UnwindData[6]; };

static jmp_buf g_h39_jb;
static volatile int g_h39_term = 0;
static void (__stdcall *g_h39_throw)(void *, const void *);
static const struct i386_ti g_h39_ti = { NULL, NULL, ".H39" };
static const struct i386_ct g_h39_ct = { 1, &g_h39_ti, { 0, -1, 0 }, sizeof(int), NULL };
static const struct i386_ct_tbl g_h39_tbl = { 1, { &g_h39_ct } };
static const struct i386_exc_type g_h39_exc = { 0, NULL, NULL, &g_h39_tbl };

static void __cdecl h39_on_term(void) { g_h39_term++; longjmp(g_h39_jb, 77); }
static void __cdecl h39_dtor_throw(void) { int v = 1; g_h39_throw(&v, &g_h39_exc); }

static void test_h14i_39(void)
{
    typedef void (__stdcall *lj_uw_fn)(const struct i386_jb32 *);
    typedef void (__cdecl *term_t)(void);
    typedef term_t (__cdecl *set_term_t)(term_t);
    lj_uw_fn pLjUw = (lj_uw_fn)(void *)GetProcAddress(g_ms, "__CxxLongjmpUnwind");
    set_term_t pSetTerm = (set_term_t)(void *)GetProcAddress(g_ms, "set_terminate");
    g_h39_throw = (void (__stdcall *)(void *, const void *))(void *)GetProcAddress(g_ms, "_CxxThrowException");
    CHECK(pLjUw && pSetTerm && g_h39_throw, "H14I-39 i386 exports");
    if (!pLjUw || !pSetTerm || !g_h39_throw) return;

    struct i386_uw_entry uw = { -1, (void *)h39_dtor_throw };
    struct i386_fdesc fd = { 0x19930522u, 1, &uw, 0, NULL, 0, NULL, NULL, 0 };
    struct i386_cxx_reg reg = { NULL, NULL, NULL, 0, 0 };
    struct i386_jb32 jb;
    memset(&jb, 0, sizeof jb);
    jb.Registration = (DWORD)(uintptr_t)&reg.next;
    jb.TryLevel = (DWORD)-1;
    jb.Cookie = 0x56433230u;
    jb.UnwindData[0] = (DWORD)(uintptr_t)&fd;

    term_t prev = pSetTerm(h39_on_term);
    g_h39_term = 0;
    int lj = setjmp(g_h39_jb);
    if (lj == 0) {
        pLjUw(&jb);
    }
    pSetTerm(prev);
    CHECK(lj == 77 && g_h39_term == 1, "H14I-39 __CxxLongjmpUnwind dtor throw -> terminate: lj=%d term=%d", lj, g_h39_term);
}
#endif

int main(int argc, char **argv)
{
    g_ms = LoadLibraryA("msvcrt.dll");
    g_uc = LoadLibraryA("ucrtbase.dll");
    if (!g_ms || !g_uc) { printf("FAIL: LoadLibrary msvcrt/ucrtbase\n"); return 1; }

    if (argc >= 2) {
        if (!strcmp(argv[1], "--child=h14i7")) return child_h14i_7();
        if (!strcmp(argv[1], "--child=crtr14")) return child_crtr_14();
        if (!strcmp(argv[1], "--child=crtr16") && argc >= 3) return child_crtr_16(argv[2]);
        if (!strcmp(argv[1], "--child=h14i19")) return child_h14i_19();
        if (!strcmp(argv[1], "--child=h14i40_nx")) return child_h14i_40_nx_purecall();
        if (!strcmp(argv[1], "--child=h14i40_valid")) return child_h14i_40_valid_purecall();
    }

    WCHAR dir[MAX_PATH];
    get_temp_dir_w(dir, MAX_PATH);

    test_h14i_5_18(dir);
    test_h14i_6();
    test_h14i_7();
    test_h14i_8();

    DWORD rc14 = run_self_child("--child=crtr14", NULL, NULL);
    CHECK(rc14 == 0, "CRTR-14 strtoimax/strtoumax NULL child rc=0x%08lx", (unsigned long)rc14);

    char cexit_path[MAX_PATH], cexit_arg[MAX_PATH + 32];
    char dir_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dir_a, sizeof dir_a, NULL, NULL);
    snprintf(cexit_path, sizeof cexit_path, "%scexit.bin", dir_a);
    snprintf(cexit_arg, sizeof cexit_arg, "--child=crtr16 \"%s\"", cexit_path);
    DWORD rc16 = run_self_child(cexit_arg, NULL, NULL);
    DeleteFileA(cexit_path);
    CHECK(rc16 == 0, "CRTR-16 _cexit flushes guest CRT buffers: rc=%lu", (unsigned long)rc16);

    test_h14i_17();
    test_h14i_19();
    test_h14i_20(dir);
    test_h14i_21(dir);
    test_h14i_22();
    test_h14i_23();
    test_h14i_24();
    test_h14i_38();
    test_h14i_40();

#ifdef __x86_64__
    test_ehr_12();
#else
    test_ehr_16();
    test_h14i_39();
#endif

    RemoveDirectoryW(dir);
    printf("h14i_crt_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H14I_CRT_1440 OK\n");
    return g_fail ? 1 : 0;
}
