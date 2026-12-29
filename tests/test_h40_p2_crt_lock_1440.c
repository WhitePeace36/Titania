/*
 * Regression tests for Hunt 38 P2 CRT & lock_for fixes (wave 1440):
 *  - H38-CRT-17: ntdll sscanf_s/_snscanf_s/swscanf_s/_snwscanf_s reject FP specifiers,
 *                preserve CRT errno, and never invoke CRT invalid-parameter handlers.
 *  - H38-CRT-10: concurrent _setmbcp vs lockless MBCS readers observe consistent snapshots.
 *  - H38-CRT-13: msvcirt filebuf::sync / stdiobuf::sync never transiently flip O_BINARY to O_TEXT,
 *                preserve text-mode seekback, and ios/filebuf lock ops never leak CS under clrlock/setlock races.
 *  - H38-KERN-12: tt_mutex_lock_for sets tt_blocked_futex around pthread_mutex_clocklock (exercised
 *                 under loader-lock contention with concurrent suspend/resume & thread teardown).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <mbctype.h>
#include <mbstring.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#ifdef _WIN64
#define IRT_CALL
#define M(x64, x32) x64
#else
#define IRT_CALL __attribute__((thiscall))
#define M(x64, x32) x32
#endif

static void *gp(HMODULE h, const char *name)
{
    void *p = (void *)GetProcAddress(h, name);
    if (!p) { printf("FAIL missing export %s\n", name); fails++; }
    return p;
}

/* ================================================================== H38-CRT-17 */
static volatile LONG g_iph_hits = 0;
static void __cdecl test_iph(const wchar_t *expr, const wchar_t *func,
                             const wchar_t *file, unsigned line, uintptr_t reserved)
{
    (void)expr; (void)func; (void)file; (void)line; (void)reserved;
    InterlockedIncrement(&g_iph_hits);
}

static void test_h38_crt_17_ntdll_scanf_s(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(nt && ms && uc);
    if (!nt || !ms || !uc) return;

    typedef int (__cdecl *sscanf_s_fn)(const char *, const char *, ...);
    typedef int (__cdecl *snscanf_s_fn)(const char *, size_t, const char *, ...);
    typedef int (__cdecl *swscanf_s_fn)(const wchar_t *, const wchar_t *, ...);
    typedef int (__cdecl *snwscanf_s_fn)(const wchar_t *, size_t, const wchar_t *, ...);
    typedef void *(__cdecl *set_iph_fn)(void *);
    typedef void *(__cdecl *get_iph_fn)(void);
    typedef int *(__cdecl *errno_fn)(void);

    sscanf_s_fn p_sscanf_s = (sscanf_s_fn)gp(nt, "sscanf_s");
    snscanf_s_fn p_snscanf_s = (snscanf_s_fn)gp(nt, "_snscanf_s");
    swscanf_s_fn p_swscanf_s = (swscanf_s_fn)gp(nt, "swscanf_s");
    snwscanf_s_fn p_snwscanf_s = (snwscanf_s_fn)gp(nt, "_snwscanf_s");
    set_iph_fn p_set_g_iph = (set_iph_fn)gp(uc, "_set_invalid_parameter_handler");
    set_iph_fn p_set_tl_iph = (set_iph_fn)gp(ms, "_set_thread_local_invalid_parameter_handler");
    get_iph_fn p_get_tl_iph = (get_iph_fn)gp(ms, "_get_thread_local_invalid_parameter_handler");
    errno_fn p_errno = (errno_fn)gp(ms, "_errno");
    if (!p_sscanf_s || !p_snscanf_s || !p_swscanf_s || !p_snwscanf_s ||
        !p_set_g_iph || !p_set_tl_iph || !p_get_tl_iph || !p_errno) return;

    void *old_g = p_set_g_iph((void *)test_iph);
    void *old_tl = p_set_tl_iph((void *)test_iph);
    InterlockedExchange(&g_iph_hits, 0);

    /* 1. Valid integer + string scans */
    int iv = 0;
    char sbuf[16] = {0};
    wchar_t wbuf[16] = {0};
    *p_errno() = 777;
    CHECK(p_sscanf_s("42 hello", "%d %s", &iv, sbuf, (unsigned)sizeof(sbuf)) == 2);
    CHECK(iv == 42 && strcmp(sbuf, "hello") == 0 && *p_errno() == 777);
    iv = 0; memset(sbuf, 0, sizeof(sbuf));
    CHECK(p_snscanf_s("12345 xyz", 4, "%d", &iv) == 1 && iv == 1234 && *p_errno() == 777);
    iv = 0;
    CHECK(p_swscanf_s(L"99 world", L"%d %s", &iv, wbuf, 16u) == 2);
    CHECK(iv == 99 && wcscmp(wbuf, L"world") == 0 && *p_errno() == 777);
    iv = 0;
    CHECK(p_snwscanf_s(L"56789", 3, L"%d", &iv) == 1 && iv == 567 && *p_errno() == 777);

    /* 2. Floating-point specifiers must be rejected (SCANF_NO_FLOAT) */
    float fv = -9.5f;
    double dv = -8.25;
    iv = 0;
    CHECK(p_sscanf_s("3.14", "%f", &fv) == 0 && fv == -9.5f);
    CHECK(p_sscanf_s("7 2.5", "%d %lf", &iv, &dv) == 1 && iv == 7 && dv == -8.25);
    CHECK(p_snscanf_s("1.5e2", 5, "%e", &fv) == 0 && fv == -9.5f);
    CHECK(p_swscanf_s(L"3.14", L"%f", &fv) == 0 && fv == -9.5f);
    CHECK(p_snwscanf_s(L"9 6.25", 6, L"%d %g", &iv, &fv) == 1 && iv == 9 && fv == -9.5f);
    CHECK(*p_errno() == 777);

    /* 3. NULL s/fmt or NULL dst must NOT invoke CRT invalid-parameter handler or mutate errno */
    *p_errno() = 12345;
    CHECK(p_sscanf_s(NULL, "%d", &iv) == -1 && *p_errno() == 12345);
    CHECK(p_sscanf_s("42", NULL, &iv) == -1 && *p_errno() == 12345);
    CHECK(p_sscanf_s("42", "%d", (int *)NULL) == -1 && *p_errno() == 12345);
    CHECK(p_sscanf_s("abc", "%s", (char *)NULL, 8u) == -1 && *p_errno() == 12345);
    CHECK(p_sscanf_s("abc", "%n", (int *)NULL) == -1 && *p_errno() == 12345);
    CHECK(p_snscanf_s("42", 2, "%d", (int *)NULL) == -1 && *p_errno() == 12345);
    CHECK(p_swscanf_s(L"42", L"%d", (int *)NULL) == -1 && *p_errno() == 12345);
    CHECK(p_swscanf_s(L"abc", L"%s", (wchar_t *)NULL, 8u) == -1 && *p_errno() == 12345);
    CHECK(p_snwscanf_s(L"42", 2, L"%d", (int *)NULL) == -1 && *p_errno() == 12345);

    /* 4. Short buffer clears buffer[0], returns 0, no handler, errno intact */
    strcpy(sbuf, "ZZZZ");
    CHECK(p_sscanf_s("abcdef", "%s", sbuf, 3u) == 0 && sbuf[0] == '\0' && *p_errno() == 12345);
    wcscpy(wbuf, L"ZZZZ");
    CHECK(p_swscanf_s(L"abcdef", L"%s", wbuf, 3u) == 0 && wbuf[0] == 0 && *p_errno() == 12345);

    /* 5. Thread-local handler must never have fired and must still be restored */
    CHECK(g_iph_hits == 0);
    CHECK(p_get_tl_iph() == (void *)test_iph);

    /* Also test with only global handler installed (tl = NULL) */
    p_set_tl_iph(NULL);
    *p_errno() = 54321;
    CHECK(p_sscanf_s("42", "%d", (int *)NULL) == -1 && *p_errno() == 54321);
    CHECK(p_swscanf_s(L"42", L"%d", (int *)NULL) == -1 && *p_errno() == 54321);
    CHECK(g_iph_hits == 0);
    CHECK(p_get_tl_iph() == NULL);

    p_set_tl_iph(old_tl);
    p_set_g_iph(old_g);
    *p_errno() = 0;
}

/* ================================================================== H38-CRT-10 */
static volatile LONG g_mbcs_stop = 0;
static volatile LONG g_mbcs_bad = 0;

static DWORD WINAPI mbcs_writer_proc(LPVOID arg)
{
    (void)arg;
    static const int cps[] = { 932, 1252, 936, 0, 65001, 949, 950 };
    for (int i = 0; i < 4000; i++) {
        if (_setmbcp(cps[i % 7]) != 0)
            InterlockedIncrement(&g_mbcs_bad);
    }
    InterlockedExchange(&g_mbcs_stop, 1);
    return 0;
}

static DWORD WINAPI mbcs_reader_proc(LPVOID arg)
{
    (void)arg;
    const unsigned char sample[] = { 0x81, 0x40, 'A', 0x82, 0x60, 0xA6, 'z', 0 };
    while (!InterlockedCompareExchange(&g_mbcs_stop, 0, 0)) {
        int cp = _getmbcp();
        if (cp != 932 && cp != 1252 && cp != 936 && cp != 0 && cp != 65001 && cp != 949 && cp != 950)
            InterlockedIncrement(&g_mbcs_bad);
        int k = _ismbbkana(0xA6);
        if (k != 0 && k != 1) InterlockedIncrement(&g_mbcs_bad);
        int sl = _ismbslead(sample, sample);
        int st = _ismbstrail(sample, sample + 1);
        if ((sl != 0 && sl != -1) || (st != 0 && st != -1))
            InterlockedIncrement(&g_mbcs_bad);
        unsigned char *dec = _mbsdec(sample, sample + 2);
        if (dec < sample || dec >= sample + 2)
            InterlockedIncrement(&g_mbcs_bad);
        size_t len = _mbslen(sample);
        if (len < 1 || len > 7)
            InterlockedIncrement(&g_mbcs_bad);
        unsigned char tmp[16];
        memcpy(tmp, sample, sizeof(sample));
        (void)_mbslwr(tmp);
        (void)_mbctolower(0x8260);
        (void)_mbctoupper(0x9A);
        (void)_ismbclegal(0x8140);
        (void)_mbcjmstojis(0x8140);
    }
    return 0;
}

static void test_h38_crt_10_mbcs_snapshot(void)
{
    int orig_cp = _getmbcp();
    CHECK(_setmbcp(932) == 0);
    InterlockedExchange(&g_mbcs_stop, 0);
    InterlockedExchange(&g_mbcs_bad, 0);

    HANDLE readers[3];
    for (int i = 0; i < 3; i++)
        readers[i] = CreateThread(NULL, 0, mbcs_reader_proc, NULL, 0, NULL);
    HANDLE writer = CreateThread(NULL, 0, mbcs_writer_proc, NULL, 0, NULL);

    CHECK(WaitForSingleObject(writer, 15000) == WAIT_OBJECT_0);
    CHECK(WaitForMultipleObjects(3, readers, TRUE, 15000) == WAIT_OBJECT_0);
    CloseHandle(writer);
    for (int i = 0; i < 3; i++) CloseHandle(readers[i]);
    CHECK(g_mbcs_bad == 0);

    /* Verify exact classifications after switching codepages */
    CHECK(_setmbcp(932) == 0 && _getmbcp() == 932);
    CHECK(_ismbblead(0x81) == 1 && _ismbbtrail(0x40) == 1 && _ismbbkana(0xA6) == 1);
    {
        const unsigned char s[] = { 0x81, 0x40, 0 };
        CHECK(_ismbslead(s, s) == -1 && _ismbstrail(s, s + 1) == -1);
    }
    CHECK(_setmbcp(1252) == 0 && _getmbcp() == 1252);
    CHECK(_ismbblead(0x81) == 0 && _ismbbkana(0xA6) == 0 && _mbctolower(0x8A) == 0x9A);
    CHECK(_setmbcp(0) == 0 && _getmbcp() == 0);
    CHECK(_ismbblead(0x81) == 0);
    CHECK(_setmbcp(orig_cp) == 0);
}

/* ================================================================== H38-CRT-13 */
typedef void *(IRT_CALL *fb_ctor_fd_t)(void *, int);
typedef void (IRT_CALL *fb_dtor_t)(void *);
typedef int (IRT_CALL *sb_sbumpc_t)(void *);
typedef int (IRT_CALL *fb_sync_t)(void *);
typedef void *(IRT_CALL *fb_setbuf_t)(void *, char *, int);
typedef void *(IRT_CALL *stb_ctor_t)(void *, FILE *);
typedef void (IRT_CALL *stb_dtor_t)(void *);
typedef int (IRT_CALL *stb_sync_t)(void *);
typedef void *(IRT_CALL *ios_ctor_t)(void *);
typedef void (IRT_CALL *ios_dtor_t)(void *);
typedef void (IRT_CALL *ios_clear_t)(void *, int);
typedef LONG (IRT_CALL *ios_setf_t)(void *, LONG);
typedef LONG (IRT_CALL *ios_setf2_t)(void *, LONG, LONG);
typedef LONG (IRT_CALL *ios_unsetf_t)(void *, LONG);
typedef void (__cdecl *ios_void_t)(void *);

struct sync_race_ctx {
    int fd;
    volatile LONG stop;
    volatile LONG saw_text;
};

static DWORD WINAPI setmode_watcher_proc(LPVOID arg)
{
    struct sync_race_ctx *ctx = (struct sync_race_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        /* Setting O_BINARY returns the previous mode without ever flipping to O_TEXT.
         * If filebuf_sync/stdiobuf_sync transiently flipped fd to O_TEXT, we catch it here. */
        int prev = _setmode(ctx->fd, _O_BINARY);
        if (prev >= 0 && (prev & _O_TEXT))
            InterlockedIncrement(&ctx->saw_text);
    }
    return 0;
}

struct lock_race_ctx {
    void *ios_obj;
    void *fb_obj;
    ios_void_t clrlock;
    ios_void_t setlock;
    ios_clear_t clear;
    ios_setf_t setf;
    ios_setf2_t setf2;
    ios_unsetf_t unsetf;
    fb_setbuf_t setbuf;
    volatile LONG stop;
};

static DWORD WINAPI ios_toggle_lock_proc(LPVOID arg)
{
    struct lock_race_ctx *ctx = (struct lock_race_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->clrlock(ctx->ios_obj);
        ctx->setlock(ctx->ios_obj);
    }
    return 0;
}

static DWORD WINAPI ios_mutate_proc(LPVOID arg)
{
    struct lock_race_ctx *ctx = (struct lock_race_ctx *)arg;
    char tmp[32];
    for (int i = 0; i < 6000; i++) {
        ctx->clear(ctx->ios_obj, 0);
        ctx->setf(ctx->ios_obj, 0x0040L);
        ctx->setf2(ctx->ios_obj, 0x0010L, 0x0070L);
        ctx->unsetf(ctx->ios_obj, 0x0010L);
        ctx->setbuf(ctx->fb_obj, (i & 1) ? tmp : NULL, (i & 1) ? (int)sizeof(tmp) : 0);
    }
    InterlockedExchange(&ctx->stop, 1);
    return 0;
}

static void test_h38_crt_13_msvcirt(void)
{
    HMODULE h = LoadLibraryA("msvcirt.dll");
    CHECK(h != NULL);
    if (!h) return;

    fb_ctor_fd_t p_fb_ctor_fd = (fb_ctor_fd_t)gp(h, M("??0filebuf@@QEAA@H@Z", "??0filebuf@@QAE@H@Z"));
    fb_dtor_t p_fb_dtor = (fb_dtor_t)gp(h, M("??1filebuf@@UEAA@XZ", "??1filebuf@@UAE@XZ"));
    sb_sbumpc_t p_sbumpc = (sb_sbumpc_t)gp(h, M("?sbumpc@streambuf@@QEAAHXZ", "?sbumpc@streambuf@@QAEHXZ"));
    fb_sync_t p_fb_sync = (fb_sync_t)gp(h, M("?sync@filebuf@@UEAAHXZ", "?sync@filebuf@@UAEHXZ"));
    fb_setbuf_t p_fb_setbuf = (fb_setbuf_t)gp(h, M("?setbuf@filebuf@@UEAAPEAVstreambuf@@PEADH@Z", "?setbuf@filebuf@@UAEPAVstreambuf@@PADH@Z"));
    stb_ctor_t p_stb_ctor = (stb_ctor_t)gp(h, M("??0stdiobuf@@QEAA@PEAU_iobuf@@@Z", "??0stdiobuf@@QAE@PAU_iobuf@@@Z"));
    stb_dtor_t p_stb_dtor = (stb_dtor_t)gp(h, M("??1stdiobuf@@UEAA@XZ", "??1stdiobuf@@UAE@XZ"));
    stb_sync_t p_stb_sync = (stb_sync_t)gp(h, M("?sync@stdiobuf@@UEAAHXZ", "?sync@stdiobuf@@UAEHXZ"));
    ios_ctor_t p_ios_ctor = (ios_ctor_t)gp(h, M("??0ios@@IEAA@XZ", "??0ios@@IAE@XZ"));
    ios_dtor_t p_ios_dtor = (ios_dtor_t)gp(h, M("??1ios@@UEAA@XZ", "??1ios@@UAE@XZ"));
    ios_clear_t p_ios_clear = (ios_clear_t)gp(h, M("?clear@ios@@QEAAXH@Z", "?clear@ios@@QAEXH@Z"));
    ios_setf_t p_ios_setf = (ios_setf_t)gp(h, M("?setf@ios@@QEAAJJ@Z", "?setf@ios@@QAEJJ@Z"));
    ios_setf2_t p_ios_setf2 = (ios_setf2_t)gp(h, M("?setf@ios@@QEAAJJJ@Z", "?setf@ios@@QAEJJJ@Z"));
    ios_unsetf_t p_ios_unsetf = (ios_unsetf_t)gp(h, M("?unsetf@ios@@QEAAJJ@Z", "?unsetf@ios@@QAEJJ@Z"));
    ios_void_t p_ios_clrlock = (ios_void_t)gp(h, M("?clrlock@ios@@QEAAXXZ", "?clrlock@ios@@QAAXXZ"));
    ios_void_t p_ios_setlock = (ios_void_t)gp(h, M("?setlock@ios@@QEAAXXZ", "?setlock@ios@@QAAXXZ"));
    ios_void_t p_ios_lock = (ios_void_t)gp(h, M("?lock@ios@@QEAAXXZ", "?lock@ios@@QAAXXZ"));
    ios_void_t p_ios_unlock = (ios_void_t)gp(h, M("?unlock@ios@@QEAAXXZ", "?unlock@ios@@QAAXXZ"));
    if (!p_fb_ctor_fd || !p_fb_dtor || !p_sbumpc || !p_fb_sync || !p_fb_setbuf ||
        !p_stb_ctor || !p_stb_dtor || !p_stb_sync || !p_ios_ctor || !p_ios_dtor ||
        !p_ios_clear || !p_ios_setf || !p_ios_setf2 || !p_ios_unsetf ||
        !p_ios_clrlock || !p_ios_setlock || !p_ios_lock || !p_ios_unlock) return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, tmpdir) > 0);
    snprintf(path, sizeof(path), "%s\\tt_h40_p2_irt_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    {
        FILE *f = fopen(path, "wb");
        CHECK(f != NULL);
        if (!f) return;
        const char data[] = "A\r\nB\r\nC\r\nD\r\n";
        CHECK(fwrite(data, 1, sizeof(data) - 1, f) == sizeof(data) - 1);
        fclose(f);
    }

    /* Part A1: binary filebuf::sync must NOT count '\n' extra or transiently flip O_BINARY -> O_TEXT */
    {
        int fd = _open(path, _O_RDONLY | _O_BINARY);
        CHECK(fd >= 0);
        unsigned char fb[256];
        memset(fb, 0, sizeof(fb));
        p_fb_ctor_fd(fb, fd);

        struct sync_race_ctx rctx = { fd, 0, 0 };
        HANDLE watcher = CreateThread(NULL, 0, setmode_watcher_proc, &rctx, 0, NULL);
        for (int i = 0; i < 400; i++) {
            CHECK(_lseek(fd, 0, SEEK_SET) == 0);
            int ch = p_sbumpc(fb);
            CHECK(ch == 'A');
            CHECK(p_fb_sync(fb) == 0);
            CHECK(_lseek(fd, 0, SEEK_CUR) == 1);
        }
        InterlockedExchange(&rctx.stop, 1);
        CHECK(WaitForSingleObject(watcher, 10000) == WAIT_OBJECT_0);
        CloseHandle(watcher);
        CHECK(rctx.saw_text == 0);

        p_fb_dtor(fb);
        _close(fd);
    }

    /* Part A2: text-mode filebuf::sync must still account for '\n' -> "\r\n" */
    {
        int fd = _open(path, _O_RDONLY | _O_TEXT);
        CHECK(fd >= 0);
        unsigned char fb[256];
        memset(fb, 0, sizeof(fb));
        p_fb_ctor_fd(fb, fd);
        CHECK(p_sbumpc(fb) == 'A');
        CHECK(p_sbumpc(fb) == '\n');
        CHECK(p_fb_sync(fb) == 0);
        /* In the underlying file, "A\r\n" is 3 bytes */
        CHECK(_lseek(fd, 0, SEEK_CUR) == 3);
        p_fb_dtor(fb);
        _close(fd);
    }

    /* Part A3: binary stdiobuf::sync must NOT transiently flip O_BINARY -> O_TEXT */
    {
        FILE *f = fopen(path, "rb");
        CHECK(f != NULL);
        if (f) {
            unsigned char stb[256];
            memset(stb, 0, sizeof(stb));
            p_stb_ctor(stb, f);
            struct sync_race_ctx rctx = { _fileno(f), 0, 0 };
            HANDLE watcher = CreateThread(NULL, 0, setmode_watcher_proc, &rctx, 0, NULL);
            for (int i = 0; i < 400; i++) {
                CHECK(fseek(f, 0, SEEK_SET) == 0);
                int ch = p_sbumpc(stb);
                CHECK(ch == 'A');
                CHECK(p_stb_sync(stb) == 0);
                CHECK(ftell(f) == 1);
            }
            InterlockedExchange(&rctx.stop, 1);
            CHECK(WaitForSingleObject(watcher, 10000) == WAIT_OBJECT_0);
            CloseHandle(watcher);
            CHECK(rctx.saw_text == 0);
            p_stb_dtor(stb);
            fclose(f);
        }
    }

    DeleteFileA(path);

    /* Part B: concurrent ios::clrlock/setlock vs ios_clear/setf/unsetf & filebuf_setbuf must never leak CS */
    {
        unsigned char ios_mem[256], fb_mem[256];
        memset(ios_mem, 0, sizeof(ios_mem));
        memset(fb_mem, 0, sizeof(fb_mem));
        p_ios_ctor(ios_mem);
        p_fb_ctor_fd(fb_mem, -1);

        struct lock_race_ctx lctx = {
            ios_mem, fb_mem,
            p_ios_clrlock, p_ios_setlock,
            p_ios_clear, p_ios_setf, p_ios_setf2, p_ios_unsetf, p_fb_setbuf,
            0
        };
        HANDLE t1 = CreateThread(NULL, 0, ios_toggle_lock_proc, &lctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, ios_mutate_proc, &lctx, 0, NULL);
        CHECK(WaitForSingleObject(t2, 15000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t1, 15000) == WAIT_OBJECT_0);
        CloseHandle(t1);
        CloseHandle(t2);

        /* Ensure locking is enabled and verify main thread can acquire & release without deadlock */
        p_ios_setlock(ios_mem);
        p_ios_lock(ios_mem);
        p_ios_clear(ios_mem, 0);
        p_ios_unlock(ios_mem);

        p_fb_dtor(fb_mem);
        p_ios_dtor(ios_mem);
    }
}

/* ================================================================== H38-KERN-12 */
static DWORD WINAPI loader_contend_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) {
        HMODULE m = LoadLibraryA("version.dll");
        if (m) FreeLibrary(m);
    }
    return 0;
}

static void test_h38_kern_12_lock_for_suspend(void)
{
    /* Exercise loader-lock contention + SuspendThread/ResumeThread + clean thread teardown */
    HANDLE workers[4];
    for (int i = 0; i < 4; i++)
        workers[i] = CreateThread(NULL, 0, loader_contend_worker, NULL, 0, NULL);
    for (int round = 0; round < 30; round++) {
        for (int i = 0; i < 4; i++) {
            if (SuspendThread(workers[i]) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(workers[i]);
            }
        }
    }
    CHECK(WaitForMultipleObjects(4, workers, TRUE, 15000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(workers[i]);
}

int main(void)
{
    test_h38_crt_17_ntdll_scanf_s();
    test_h38_crt_10_mbcs_snapshot();
    test_h38_crt_13_msvcirt();
    test_h38_kern_12_lock_for_suspend();
    if (fails) {
        printf("TEST_H40_P2_CRT_LOCK_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H40_P2_CRT_LOCK_1440 OK\n");
    return 0;
}
