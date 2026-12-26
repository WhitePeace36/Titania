/*
 * test_h16j_crt_1440: Hunt-16 P4D CRT / DbgHelp / WinUSB / Cabinet / LZ / PowrProf / CfgMgr32 / PDH / Spawn
 *   H16J-1:  cabinet.cpp & winusb.cpp non-throwing shared_ptr (try_make_shared)
 *   H16J-3:  <4 KiB stack frames in dbghelp (map_and_sum), lzexpand (LZRead), lzms (Huff::build), spawn (spawn_child)
 *   H16J-4:  crt_legacy (_CrtSetAllocHook/_CrtSetReportHook/_CrtSetDumpClient), vcruntime (__unDNameEx),
 *            msvcrt (__setusermatherr) tt_code_callable + tt::AppCall + UnwindUndo
 *   H16J-5:  unprobed guest pointers in lzexpand (OpenFile, LZOpenFileA/W, GetExpandedNameA/W),
 *            normaliz (NormalizeString, IsNormalizedString), msvcrt_eh32 (__GetPlatformExceptionInfo)
 *   H16J-6:  imagehlp (ImageGetDigestStream, BindImageEx) tt_code_callable check
 *   H16J-7:  powrprof (EnumPwrSchemes) & cfgmgr32_ext (dq_worker_cb, SwDeviceCreate) SEH/longjmp UnwindUndo
 *   H16J-8:  msvcrt_scanf NULL input/stream/format invokes invalid-parameter handler (non-ntdll)
 *   H16J-9:  lzexpand LZRead tt_poke_copy TOCTOU protection
 *   H16J-10: winusb sync ReadPipe/WritePipe/ControlTransfer parameter/len_out safety
 *   H16J-11: powrprof pwr_ext() non-throwing singleton
 *   H16J-12: pdh PdhCollectQueryDataEx 128 KiB stack + error handling
 *   H16J-14: spawn Wu() OOM-safe + CreateProcess round-trip
 *   H16J-15: powrprof PowerSettingRegisterNotification snapshots setting GUID up front
 *   SIB-H16SA-13: pdh is_local_machine() uses tt_fp::computer_name()/dns_host_name() instead of raw gethostname()
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

/* ---- H16J-4: crt_legacy, vcruntime, msvcrt guest callbacks ---- */
static jmp_buf g_jb;
static volatile int g_alloc_hook_hits = 0;
static volatile int g_alloc_hook_jump = 0;
static int __cdecl test_alloc_hook(int atype, void *ud, size_t sz, int btype, long req, const unsigned char *f, int l)
{
    (void)atype; (void)ud; (void)sz; (void)btype; (void)req; (void)f; (void)l;
    g_alloc_hook_hits++;
    if (g_alloc_hook_jump) longjmp(g_jb, 1);
    return 1;
}

static volatile int g_report_hook_hits = 0;
static volatile int g_report_hook_jump = 0;
static int __cdecl test_report_hook(int rtype, char *msg, int *ret)
{
    (void)rtype; (void)msg;
    g_report_hook_hits++;
    if (g_report_hook_jump) longjmp(g_jb, 2);
    if (ret) *ret = 0;
    return 1;
}

static volatile int g_undname_jump = 0;
static void *__cdecl test_undname_alloc(size_t sz)
{
    if (g_undname_jump) longjmp(g_jb, 3);
    return malloc(sz);
}

struct ms_math_exc { int type; char *name; double arg1, arg2, retval; };
static volatile int g_math_hits = 0;
static volatile int g_math_jump = 0;
static int __cdecl test_matherr(struct ms_math_exc *ex)
{
    g_math_hits++;
    if (g_math_jump) longjmp(g_jb, 4);
    ex->retval = 123.5;
    return 1;
}

static void test_h16j4_callbacks(HMODULE msvcrt, void *rw_noexec)
{
    typedef void *(__cdecl *malloc_dbg_t)(size_t, int, const char *, int);
    typedef void *(__cdecl *calloc_dbg_t)(size_t, size_t, int, const char *, int);
    typedef void *(__cdecl *realloc_dbg_t)(void *, size_t, int, const char *, int);
    typedef void *(__cdecl *expand_dbg_t)(void *, size_t, int, const char *, int);
    typedef void (__cdecl *free_dbg_t)(void *, int);
    typedef void *(__cdecl *set_hook_t)(void *);
    typedef int (__cdecl *dbg_rep_t)(int, const char *, int, const char *, const char *, ...);
    typedef void (__cdecl *dump_all_t)(const void *);
    typedef char *(__cdecl *undname_ex_t)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), void *, unsigned);
    typedef void (__cdecl *set_matherr_t)(int (__cdecl *)(struct ms_math_exc *));
    typedef double (__cdecl *log_t)(double);

    malloc_dbg_t p_mdbg = (malloc_dbg_t)(void *)GetProcAddress(msvcrt, "_malloc_dbg");
    calloc_dbg_t p_cdbg = (calloc_dbg_t)(void *)GetProcAddress(msvcrt, "_calloc_dbg");
    realloc_dbg_t p_rdbg = (realloc_dbg_t)(void *)GetProcAddress(msvcrt, "_realloc_dbg");
    expand_dbg_t p_edbg = (expand_dbg_t)(void *)GetProcAddress(msvcrt, "_expand_dbg");
    free_dbg_t p_fdbg = (free_dbg_t)(void *)GetProcAddress(msvcrt, "_free_dbg");
    set_hook_t p_set_ah = (set_hook_t)(void *)GetProcAddress(msvcrt, "_CrtSetAllocHook");
    set_hook_t p_set_rh = (set_hook_t)(void *)GetProcAddress(msvcrt, "_CrtSetReportHook");
    set_hook_t p_set_dc = (set_hook_t)(void *)GetProcAddress(msvcrt, "_CrtSetDumpClient");
    dbg_rep_t p_rep = (dbg_rep_t)(void *)GetProcAddress(msvcrt, "_CrtDbgReport");
    dump_all_t p_dump = (dump_all_t)(void *)GetProcAddress(msvcrt, "_CrtMemDumpAllObjectsSince");
    undname_ex_t p_und = (undname_ex_t)(void *)GetProcAddress(msvcrt, "__unDNameEx");
    set_matherr_t p_setm = (set_matherr_t)(void *)GetProcAddress(msvcrt, "__setusermatherr");
    log_t p_log = (log_t)(void *)GetProcAddress(msvcrt, "log");

    CHECK(p_mdbg && p_cdbg && p_rdbg && p_edbg && p_fdbg && p_set_ah && p_set_rh && p_set_dc && p_rep && p_dump && p_und && p_setm && p_log,
          "H16J-4 exports missing");
    if (!p_mdbg || !p_set_ah || !p_set_rh || !p_set_dc || !p_rep || !p_dump || !p_und || !p_setm || !p_log) return;

    /* 1. Non-callable crt_legacy hooks must be safely ignored (no NX jump) */
    void *prev_ah = p_set_ah(rw_noexec);
    void *b1 = p_mdbg(32, 1, __FILE__, __LINE__);
    CHECK(b1 != NULL, "H16J-4 _malloc_dbg with non-callable alloc hook");
    void *b2 = p_cdbg(4, 8, 1, __FILE__, __LINE__);
    CHECK(b2 != NULL, "H16J-4 _calloc_dbg with non-callable alloc hook");
    b1 = p_rdbg(b1, 64, 1, __FILE__, __LINE__);
    CHECK(b1 != NULL, "H16J-4 _realloc_dbg with non-callable alloc hook");
    (void)p_edbg(b1, 48, 1, __FILE__, __LINE__);
    p_fdbg(b1, 1);
    p_fdbg(b2, 1);

    /* Valid alloc hook with longjmp unwind */
    g_alloc_hook_hits = 0; g_alloc_hook_jump = 1;
    p_set_ah((void *)test_alloc_hook);
    int jumped = 0;
    if (setjmp(g_jb) == 0) (void)p_mdbg(16, 1, __FILE__, __LINE__);
    else jumped = 1;
    CHECK(jumped == 1 && g_alloc_hook_hits == 1, "H16J-4 alloc hook longjmp jumped=%d hits=%d", jumped, g_alloc_hook_hits);
    g_alloc_hook_jump = 0;
    p_set_ah(prev_ah);

    /* Report hook + dump client non-callable & longjmp */
    void *prev_rh = p_set_rh(rw_noexec);
    int rr = p_rep(0, __FILE__, __LINE__, "mod", "hello %d", 1);
    CHECK(rr == 0, "H16J-4 _CrtDbgReport with non-callable report hook r=%d", rr);

    void *cblk = p_mdbg(32, 4 /* _CLIENT_BLOCK */, __FILE__, __LINE__);
    void *prev_dc = p_set_dc(rw_noexec);
    p_dump(NULL);
    p_set_dc(prev_dc);

    g_report_hook_hits = 0; g_report_hook_jump = 1;
    p_set_rh((void *)test_report_hook);
    jumped = 0;
    if (setjmp(g_jb) == 0) (void)p_rep(0, __FILE__, __LINE__, "mod", "jump");
    else jumped = 1;
    CHECK(jumped == 1 && g_report_hook_hits == 1, "H16J-4 report hook longjmp jumped=%d hits=%d", jumped, g_report_hook_hits);
    g_report_hook_jump = 0;
    p_set_rh(prev_rh);
    if (cblk) p_fdbg(cblk, 4);

    /* 2. __unDNameEx with non-callable alloc, longjmp unwind, and valid alloc */
    char *u_bad = p_und(NULL, "?foo@@YAHH@Z", 0, (void *(__cdecl *)(size_t))(uintptr_t)rw_noexec, NULL, NULL, 0);
    CHECK(u_bad == NULL, "H16J-4 __unDNameEx non-callable alloc must return NULL");

    g_undname_jump = 1;
    jumped = 0;
    for (int i = 0; i < 4; i++) {
        if (setjmp(g_jb) == 0) (void)p_und(NULL, "?foo@@YAHH@Z", 0, test_undname_alloc, NULL, NULL, 0);
        else jumped++;
    }
    CHECK(jumped == 4, "H16J-4 __unDNameEx longjmp unwind count=%d", jumped);
    g_undname_jump = 0;

    char *u_ok = p_und(NULL, "?foo@@YAHH@Z", 0, test_undname_alloc, NULL, NULL, 0);
    CHECK(u_ok != NULL && strstr(u_ok, "foo") != NULL, "H16J-4 __unDNameEx valid alloc=%s", u_ok ? u_ok : "(null)");
    free(u_ok);

    /* 3. __setusermatherr non-callable & longjmp unwind */
    p_setm((int (__cdecl *)(struct ms_math_exc *))(uintptr_t)rw_noexec);
    volatile double lr = p_log(-1.0);
    CHECK(isnan(lr), "H16J-4 log(-1) with non-callable matherr should return NaN");

    g_math_hits = 0; g_math_jump = 0;
    p_setm(test_matherr);
    double lr2 = p_log(-1.0);
    CHECK(g_math_hits == 1 && lr2 == 123.5, "H16J-4 valid matherr hits=%d lr2=%g", g_math_hits, lr2);

    g_math_hits = 0; g_math_jump = 1;
    jumped = 0;
    if (setjmp(g_jb) == 0) (void)p_log(-1.0);
    else jumped = 1;
    CHECK(jumped == 1 && g_math_hits == 1, "H16J-4 matherr longjmp jumped=%d hits=%d", jumped, g_math_hits);
    g_math_jump = 0;
    p_setm(NULL);
}

/* ---- H16J-5 & H16J-9: lzexpand, normaliz, msvcrt_eh32 ---- */
struct lz_race_ctx {
    void *buf;
    HANDLE ready;
};
static DWORD WINAPI lz_race_thread(LPVOID arg)
{
    struct lz_race_ctx *c = (struct lz_race_ctx *)arg;
    WaitForSingleObject(c->ready, 5000);
    DWORD oldp = 0;
    VirtualProtect(c->buf, 65536, PAGE_NOACCESS, &oldp);
    return 0;
}

static void test_h16j5_h16j9_lz_norm_eh(HMODULE k32, HMODULE msvcrt, void *noaccess, void *ro)
{
    typedef int (WINAPI *openfile_t)(const char *, void *, UINT);
    typedef int (WINAPI *lzopena_t)(const char *, void *, WORD);
    typedef int (WINAPI *lzopenw_t)(const WCHAR *, void *, WORD);
    typedef int (WINAPI *lzread_t)(int, char *, int);
    typedef void (WINAPI *lzclose_t)(int);
    typedef int (WINAPI *getexpa_t)(const char *, char *);
    typedef int (WINAPI *getexpw_t)(const WCHAR *, WCHAR *);
    typedef int (WINAPI *norm_t)(int, const WCHAR *, int, WCHAR *, int);
    typedef BOOL (WINAPI *isnorm_t)(int, const WCHAR *, int);

    HMODULE lz32 = LoadLibraryA("lz32.dll");
    HMODULE norm = LoadLibraryA("normaliz.dll");
    openfile_t p_of = (openfile_t)(void *)GetProcAddress(k32, "OpenFile");
    lzopena_t p_lzoa = (lzopena_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "LZOpenFileA");
    lzopenw_t p_lzow = (lzopenw_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "LZOpenFileW");
    lzread_t p_lzr = (lzread_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "LZRead");
    lzclose_t p_lzc = (lzclose_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "LZClose");
    getexpa_t p_gea = (getexpa_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "GetExpandedNameA");
    getexpw_t p_gew = (getexpw_t)(void *)GetProcAddress(lz32 ? lz32 : k32, "GetExpandedNameW");
    norm_t p_norm = (norm_t)(void *)GetProcAddress(norm ? norm : k32, "NormalizeString");
    isnorm_t p_isnorm = (isnorm_t)(void *)GetProcAddress(norm ? norm : k32, "IsNormalizedString");
    CHECK(p_of && p_lzoa && p_lzow && p_lzr && p_lzc && p_gea && p_gew && p_norm && p_isnorm, "H16J-5 exports missing");
    if (!p_of || !p_lzoa || !p_lzow || !p_lzr || !p_lzc || !p_gea || !p_gew || !p_norm || !p_isnorm) return;

    BYTE ofs[136];
    memset(ofs, 0, sizeof ofs);
    SetLastError(0);
    CHECK(p_of((const char *)noaccess, ofs, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 OpenFile(noaccess name) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_of("nonexistent_h16j.txt", noaccess, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 OpenFile(noaccess ofs) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_of("nonexistent_h16j.txt", ro, 0x100 /* OF_PARSE */) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 OpenFile(ro ofs) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(p_lzoa((const char *)noaccess, ofs, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 LZOpenFileA(noaccess name) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_lzoa("nonexistent_h16j.txt", ro, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 LZOpenFileA(ro ofs) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_lzow((const WCHAR *)noaccess, ofs, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 LZOpenFileW(noaccess name) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_lzow(L"nonexistent_h16j.txt", ro, 0) == -1 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 LZOpenFileW(ro ofs) gle=%lu", (unsigned long)GetLastError());

    /* Create a small temp file for GetExpandedName & LZRead tests */
    char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "h16", 0, tmpfile);
    HANDLE hf = CreateFileA(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char payload[12000];
        for (size_t i = 0; i < sizeof payload; i++) payload[i] = (char)('A' + (i % 26));
        DWORD wr = 0;
        WriteFile(hf, payload, (DWORD)sizeof payload, &wr, NULL);
        CloseHandle(hf);
    }
    WCHAR tmpfilew[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, tmpfile, -1, tmpfilew, MAX_PATH);

    char outa[MAX_PATH];
    WCHAR outw[MAX_PATH];
    SetLastError(0);
    CHECK(p_gea((const char *)noaccess, outa) == -7 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 GetExpandedNameA(noaccess in) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_gea(tmpfile, (char *)ro) == -7 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 GetExpandedNameA(ro out) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_gew((const WCHAR *)noaccess, outw) == -7 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 GetExpandedNameW(noaccess in) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_gew(tmpfilew, (WCHAR *)ro) == -7 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 GetExpandedNameW(ro out) gle=%lu", (unsigned long)GetLastError());

    /* H16J-3 & H16J-9: LZRead multi-chunk (>8 KiB) + concurrent PAGE_NOACCESS race */
    int lzh = p_lzoa(tmpfile, ofs, 0);
    CHECK(lzh >= 0, "H16J-3 LZOpenFileA valid file=%d", lzh);
    if (lzh >= 0) {
        char rbuf[12000];
        int nr = p_lzr(lzh, rbuf, sizeof rbuf);
        CHECK(nr == (int)sizeof rbuf && rbuf[0] == 'A' && rbuf[11999] == (char)('A' + (11999 % 26)),
              "H16J-3 LZRead multi-chunk nr=%d", nr);
        p_lzc(lzh);
    }

    /* Concurrent revoke during LZRead must never SIGSEGV */
    void *race_buf = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_buf) {
        int lzh2 = p_lzoa(tmpfile, ofs, 0);
        if (lzh2 >= 0) {
            struct lz_race_ctx rc = { race_buf, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, lz_race_thread, &rc, 0, NULL);
            SetEvent(rc.ready);
            int nr = p_lzr(lzh2, (char *)race_buf, 12000);
            CHECK(nr == 12000 || nr == -7 /* LZERROR_BADVALUE */, "H16J-9 LZRead race nr=%d", nr);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CloseHandle(rc.ready);
            p_lzc(lzh2);
        }
        VirtualFree(race_buf, 0, MEM_RELEASE);
    }
    DeleteFileA(tmpfile);

    /* normaliz.cpp: NormalizeString / IsNormalizedString unprobed pointers */
    WCHAR ndst[32];
    SetLastError(0);
    CHECK(p_norm(1, (const WCHAR *)noaccess, -1, ndst, 32) == 0 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 NormalizeString(noaccess,-1) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_norm(1, (const WCHAR *)noaccess, 4, ndst, 32) == 0 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 NormalizeString(noaccess,4) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_norm(1, L"abc", -1, (WCHAR *)ro, 32) == 0 && GetLastError() == ERROR_NOACCESS,
          "H16J-5 NormalizeString(ro dst) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_isnorm(1, (const WCHAR *)noaccess, -1) == FALSE && GetLastError() == ERROR_NOACCESS,
          "H16J-5 IsNormalizedString(noaccess,-1) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_isnorm(1, (const WCHAR *)noaccess, 4) == FALSE && GetLastError() == ERROR_NOACCESS,
          "H16J-5 IsNormalizedString(noaccess,4) gle=%lu", (unsigned long)GetLastError());
    CHECK(p_isnorm(1, L"hello", -1) == TRUE, "H16J-5 IsNormalizedString valid");

#ifndef _WIN64
    /* msvcrt_eh32.cpp: __GetPlatformExceptionInfo with NULL/unmapped type_info_table */
    typedef void **(__cdecl *cur_exc_t)(void);
    typedef void *(__cdecl *get_plat_t)(int *);
    cur_exc_t p_cur = (cur_exc_t)(void *)GetProcAddress(msvcrt, "__current_exception");
    get_plat_t p_gpi = (get_plat_t)(void *)GetProcAddress(msvcrt, "__GetPlatformExceptionInfo");
    CHECK(p_cur && p_gpi, "H16J-5 i386 __GetPlatformExceptionInfo exports missing");
    if (p_cur && p_gpi) {
        void **slot = p_cur();
        void *saved = *slot;
        struct { UINT flags; void *dtor; void *fwd; void *table; } fake_type = { 0, NULL, NULL, NULL };
        EXCEPTION_RECORD fake_rec;
        memset(&fake_rec, 0, sizeof fake_rec);
        fake_rec.ExceptionCode = 0xE06D7363u;
        fake_rec.NumberParameters = 3;
        fake_rec.ExceptionInformation[0] = 0x19930520u;
        fake_rec.ExceptionInformation[2] = (ULONG_PTR)&fake_type;
        *slot = &fake_rec;

        int ba = 99;
        p_gpi(&ba);
        CHECK(ba == 0, "H16J-5 __GetPlatformExceptionInfo(NULL table) ba=%d", ba);

        fake_type.table = noaccess;
        ba = 99;
        p_gpi(&ba);
        CHECK(ba == 0, "H16J-5 __GetPlatformExceptionInfo(noaccess table) ba=%d", ba);

        p_gpi((int *)ro);
        *slot = saved;
    }
#else
    (void)msvcrt;
#endif
}

/* ---- H16J-6: imagehlp ImageGetDigestStream & BindImageEx tt_code_callable ---- */
static void test_h16j6_h16j3_imagehlp_dbghelp(void *rw_noexec)
{
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    typedef BOOL (WINAPI *digest_t)(HANDLE, DWORD, void *, void *);
    typedef BOOL (WINAPI *bind_t)(DWORD, const char *, const char *, const char *, void *);
    typedef DWORD (WINAPI *mapsum_t)(const char *, DWORD *, DWORD *);

    digest_t p_dig = ih ? (digest_t)(void *)GetProcAddress(ih, "ImageGetDigestStream") : NULL;
    bind_t p_bind = ih ? (bind_t)(void *)GetProcAddress(ih, "BindImageEx") : NULL;
    mapsum_t p_sum = (mapsum_t)(void *)GetProcAddress(ih ? ih : dh, "MapFileAndCheckSumA");
    CHECK(p_dig && p_bind && p_sum, "H16J-6 imagehlp/dbghelp exports missing");
    if (!p_dig || !p_bind || !p_sum) return;

    char self_path[MAX_PATH];
    GetModuleFileNameA(NULL, self_path, MAX_PATH);
    HANDLE hf = CreateFileA(self_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H16J-6 open self exe");
    if (hf != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL ok = p_dig(hf, 4 /* CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO */, rw_noexec, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16J-6 ImageGetDigestStream non-callable ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        CloseHandle(hf);
    }

    SetLastError(0);
    BOOL bok = p_bind(4 | 2 /* BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE */, self_path, NULL, NULL, rw_noexec);
    CHECK(!bok && GetLastError() == ERROR_INVALID_PARAMETER,
          "H16J-6 BindImageEx non-callable ok=%d gle=%lu", (int)bok, (unsigned long)GetLastError());

    /* H16J-3: MapFileAndCheckSumA with smaller stack buffer */
    DWORD hsum = 0, csum = 0;
    DWORD sr = p_sum(self_path, &hsum, &csum);
    CHECK(sr == 0 && csum != 0, "H16J-3 MapFileAndCheckSumA sr=%lu csum=%#lx", (unsigned long)sr, (unsigned long)csum);
}

/* ---- H16J-1 & H16J-3: cabinet CreateCompressor + LZMS round-trip ---- */
static void test_h16j1_h16j3_cabinet_lzms(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    typedef BOOL (WINAPI *cc_t)(DWORD, void *, void **);
    typedef BOOL (WINAPI *cd_t)(DWORD, void *, void **);
    typedef BOOL (WINAPI *comp_t)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *decomp_t)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *close_t)(void *);

    cc_t p_cc = cab ? (cc_t)(void *)GetProcAddress(cab, "CreateCompressor") : NULL;
    cd_t p_cd = cab ? (cd_t)(void *)GetProcAddress(cab, "CreateDecompressor") : NULL;
    comp_t p_comp = cab ? (comp_t)(void *)GetProcAddress(cab, "Compress") : NULL;
    decomp_t p_decomp = cab ? (decomp_t)(void *)GetProcAddress(cab, "Decompress") : NULL;
    close_t p_clc = cab ? (close_t)(void *)GetProcAddress(cab, "CloseCompressor") : NULL;
    close_t p_cld = cab ? (close_t)(void *)GetProcAddress(cab, "CloseDecompressor") : NULL;
    CHECK(p_cc && p_cd && p_comp && p_decomp && p_clc && p_cld, "H16J-1 cabinet exports missing");
    if (!p_cc || !p_cd || !p_comp || !p_decomp || !p_clc || !p_cld) return;

    void *hc = NULL, *hd = NULL;
    CHECK(p_cc(5 /* COMPRESS_ALGORITHM_LZMS */, NULL, &hc) && hc != NULL, "H16J-1 CreateCompressor(LZMS)");
    CHECK(p_cd(5 /* COMPRESS_ALGORITHM_LZMS */, NULL, &hd) && hd != NULL, "H16J-1 CreateDecompressor(LZMS)");
    if (hc && hd) {
        BYTE src[4096], cbuf[8192], dbuf[4096];
        for (size_t i = 0; i < sizeof src; i++) src[i] = (BYTE)((i * 37 + (i >> 4)) & 0xFF);
        SIZE_T csz = 0, dsz = 0;
        CHECK(p_comp(hc, src, sizeof src, cbuf, sizeof cbuf, &csz) && csz > 0, "H16J-3 LZMS Compress csz=%zu", (size_t)csz);
        CHECK(p_decomp(hd, cbuf, csz, dbuf, sizeof dbuf, &dsz) && dsz == sizeof src && memcmp(src, dbuf, sizeof src) == 0,
              "H16J-3 LZMS Decompress dsz=%zu", (size_t)dsz);
    }
    if (hc) p_clc(hc);
    if (hd) p_cld(hd);
}

/* ---- H16J-7, H16J-11, H16J-15: powrprof & cfgmgr32_ext ---- */
static BOOLEAN WINAPI pwr_enum_jump_cb(UINT idx, DWORD ns, WCHAR *n, DWORD ds, WCHAR *d, void *pol, LPARAM lp)
{
    (void)idx; (void)ns; (void)n; (void)ds; (void)d; (void)pol; (void)lp;
    longjmp(g_jb, 7);
    return FALSE;
}

static void WINAPI swdev_jump_cb(HANDLE h, HRESULT hr, void *ctx, const WCHAR *inst)
{
    (void)h; (void)hr; (void)ctx; (void)inst;
    longjmp(g_jb, 8);
}

static ULONG WINAPI pwr_setting_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    return 0;
}

static HANDLE g_dq_ev = NULL;
static void WINAPI dq_throw_cb(HANDLE h, void *ctx, const void *act)
{
    (void)h; (void)ctx; (void)act;
    if (g_dq_ev) SetEvent(g_dq_ev);
}

static HANDLE g_dq_term_entered = NULL;
static HANDLE g_dq_term_hold = NULL;
static volatile DWORD g_dq_term_tid = 0;
static void WINAPI dq_term_cb(HANDLE h, void *ctx, const void *act)
{
    (void)h; (void)ctx; (void)act;
    if (InterlockedCompareExchange((volatile LONG *)&g_dq_term_tid, (LONG)GetCurrentThreadId(), 0) == 0) {
        if (g_dq_term_entered) SetEvent(g_dq_term_entered);
        if (g_dq_term_hold) WaitForSingleObject(g_dq_term_hold, 5000);
    }
}

static void test_h16j7_h16j11_h16j15_pwr_cfg(void *noaccess, void *ro)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    typedef BOOLEAN (WINAPI *enum_pwr_t)(BOOLEAN (WINAPI *)(UINT, DWORD, WCHAR *, DWORD, WCHAR *, void *, LPARAM), LPARAM);
    typedef DWORD (WINAPI *reg_set_t)(const GUID *, DWORD, HANDLE, HANDLE *);
    typedef DWORD (WINAPI *unreg_set_t)(HANDLE);
    typedef DWORD (WINAPI *get_ov_t)(GUID *);
    typedef HRESULT (WINAPI *sw_create_t)(const WCHAR *, const WCHAR *, const void *, ULONG, const void *, void *, void *, HANDLE *);
    typedef void (WINAPI *sw_close_t)(HANDLE);
    typedef HRESULT (WINAPI *dq_create_t)(int, ULONG, ULONG, const void *, ULONG, const void *, void *, void *, HANDLE *);
    typedef void (WINAPI *dq_close_t)(HANDLE);

    enum_pwr_t p_enum = pp ? (enum_pwr_t)(void *)GetProcAddress(pp, "EnumPwrSchemes") : NULL;
    reg_set_t p_reg = pp ? (reg_set_t)(void *)GetProcAddress(pp, "PowerSettingRegisterNotification") : NULL;
    unreg_set_t p_unreg = pp ? (unreg_set_t)(void *)GetProcAddress(pp, "PowerSettingUnregisterNotification") : NULL;
    get_ov_t p_ov = pp ? (get_ov_t)(void *)GetProcAddress(pp, "PowerGetEffectiveOverlayScheme") : NULL;
    sw_create_t p_swc = cm ? (sw_create_t)(void *)GetProcAddress(cm, "SwDeviceCreate") : NULL;
    sw_close_t p_swcl = cm ? (sw_close_t)(void *)GetProcAddress(cm, "SwDeviceClose") : NULL;
    dq_create_t p_dqc = cm ? (dq_create_t)(void *)GetProcAddress(cm, "DevCreateObjectQuery") : NULL;
    dq_close_t p_dqcl = cm ? (dq_close_t)(void *)GetProcAddress(cm, "DevCloseObjectQuery") : NULL;

    CHECK(p_enum && p_reg && p_unreg && p_ov && p_swc && p_swcl && p_dqc && p_dqcl, "H16J-7/11/15 exports missing");
    if (!p_enum || !p_reg || !p_unreg || !p_ov || !p_swc || !p_swcl || !p_dqc || !p_dqcl) return;

    /* H16J-7: EnumPwrSchemes longjmp unwind */
    int jumped = 0;
    for (int i = 0; i < 4; i++) {
        if (setjmp(g_jb) == 0) p_enum(pwr_enum_jump_cb, 0);
        else jumped++;
    }
    CHECK(jumped == 4, "H16J-7 EnumPwrSchemes longjmp count=%d", jumped);

    /* H16J-11: pwr_ext() placement-new singleton */
    GUID ov = {0};
    CHECK(p_ov(&ov) == ERROR_SUCCESS, "H16J-11 PowerGetEffectiveOverlayScheme");

    /* H16J-15: PowerSettingRegisterNotification snapshots GUID & checks reg_handle */
    struct { void *cb; void *ctx; } sub = { (void *)pwr_setting_cb, NULL };
    GUID g = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } };
    HANDLE hreg = NULL;
    CHECK(p_reg((const GUID *)noaccess, 2, (HANDLE)&sub, &hreg) == ERROR_INVALID_PARAMETER,
          "H16J-15 PowerSettingRegisterNotification(noaccess setting)");
    CHECK(p_reg(&g, 2, (HANDLE)&sub, (HANDLE *)ro) == ERROR_INVALID_PARAMETER,
          "H16J-15 PowerSettingRegisterNotification(ro reg_handle)");
    CHECK(p_reg(&g, 2, (HANDLE)&sub, &hreg) == ERROR_SUCCESS && hreg != NULL,
          "H16J-15 PowerSettingRegisterNotification valid");
    if (hreg) CHECK(p_unreg(hreg) == ERROR_SUCCESS, "H16J-15 PowerSettingUnregisterNotification");

    /* H16J-7: SwDeviceCreate longjmp unwind */
    struct { ULONG cbSize; const WCHAR *id; } ci = { sizeof(ULONG) + sizeof(void *), L"h16j" };
    HANDLE hsw = NULL;
    jumped = 0;
    if (setjmp(g_jb) == 0)
        (void)p_swc(L"H16J", L"HTREE\\ROOT\\0", &ci, 0, NULL, (void *)swdev_jump_cb, NULL, &hsw);
    else
        jumped = 1;
    CHECK(jumped == 1 && hsw != NULL, "H16J-7 SwDeviceCreate longjmp jumped=%d hsw=%p", jumped, hsw);
    if (hsw) p_swcl(hsw);

    /* H16J-7: DevCreateObjectQuery smoke + TerminateThread during DQ_ACTION_ADD unwind */
    g_dq_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hdq = NULL;
    HRESULT dqhr = p_dqc(3 /* DevObjectTypeDevice */, 0, 0, NULL, 0, NULL, (void *)dq_throw_cb, NULL, &hdq);
    CHECK(SUCCEEDED(dqhr) && hdq != NULL, "H16J-7 DevCreateObjectQuery hr=%#lx", (unsigned long)dqhr);
    if (hdq) {
        WaitForSingleObject(g_dq_ev, 2000);
        p_dqcl(hdq);
    }
    if (g_dq_ev) { CloseHandle(g_dq_ev); g_dq_ev = NULL; }

    g_dq_term_tid = 0;
    g_dq_term_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_dq_term_hold = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hdq2 = NULL;
    HRESULT dqhr2 = p_dqc(3 /* DevObjectTypeDevice */, 0, 0, NULL, 0, NULL, (void *)dq_term_cb, NULL, &hdq2);
    CHECK(SUCCEEDED(dqhr2) && hdq2 != NULL, "H16J-7 DevCreateObjectQuery(term) hr=%#lx", (unsigned long)dqhr2);
    if (hdq2) {
        if (WaitForSingleObject(g_dq_term_entered, 2000) == WAIT_OBJECT_0 && g_dq_term_tid != 0) {
            typedef LONG (WINAPI *nt_term_t)(HANDLE, LONG);
            HMODULE ntdll = GetModuleHandleA("ntdll.dll");
            nt_term_t p_ntterm = ntdll ? (nt_term_t)(void *)GetProcAddress(ntdll, "NtTerminateThread") : NULL;
            HANDLE ht = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, g_dq_term_tid);
            CHECK(ht != NULL && p_ntterm != NULL, "H16J-7 OpenThread/NtTerminateThread worker tid=%lu", (unsigned long)g_dq_term_tid);
            if (ht && p_ntterm) {
                LONG tst = p_ntterm(ht, 0);
                CHECK(tst == 0, "H16J-7 NtTerminateThread dq_worker_cb st=%#lx", (unsigned long)tst);
                WaitForSingleObject(ht, 2000);
                CloseHandle(ht);
            } else if (ht) {
                CloseHandle(ht);
            }
        }
        SetEvent(g_dq_term_hold);
        p_dqcl(hdq2);
    }
    if (g_dq_term_entered) { CloseHandle(g_dq_term_entered); g_dq_term_entered = NULL; }
    if (g_dq_term_hold) { CloseHandle(g_dq_term_hold); g_dq_term_hold = NULL; }
}

/* ---- H16J-8: scanf NULL input / stream / format invalid-parameter handler ---- */
static volatile int g_ip_hits = 0;
static void __cdecl test_ip_handler(const WCHAR *e, const WCHAR *fn, const WCHAR *file, unsigned line, uintptr_t res)
{
    (void)e; (void)fn; (void)file; (void)line; (void)res;
    g_ip_hits++;
}

static int call_u_vsscanf(int (__cdecl *fn)(uint64_t, const char *, size_t, const char *, void *, va_list),
                          uint64_t opt, const char *s, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = fn(opt, s, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_u_vfscanf(int (__cdecl *fn)(uint64_t, void *, const char *, void *, va_list),
                          uint64_t opt, void *f, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = fn(opt, f, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_u_vcscanf(int (__cdecl *fn)(uint64_t, const char *, void *, va_list),
                          uint64_t opt, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = fn(opt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_u_vcwscanf(int (__cdecl *fn)(uint64_t, const WCHAR *, void *, va_list),
                           uint64_t opt, const WCHAR *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = fn(opt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_h16j8_scanf_null_iph(HMODULE msvcrt, HMODULE ucrt)
{
    typedef void (__cdecl *iph_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
    typedef iph_t (__cdecl *set_iph_t)(iph_t);
    typedef int *(__cdecl *errno_fn_t)(void);
    typedef int (__cdecl *sscanf_t)(const char *, const char *, ...);
    typedef int (__cdecl *swscanf_t)(const WCHAR *, const WCHAR *, ...);
    typedef int (__cdecl *fscanf_t)(void *, const char *, ...);
    typedef int (__cdecl *u_vsscanf_t)(uint64_t, const char *, size_t, const char *, void *, va_list);
    typedef int (__cdecl *u_vfscanf_t)(uint64_t, void *, const char *, void *, va_list);
    typedef int (__cdecl *u_vcscanf_t)(uint64_t, const char *, void *, va_list);
    typedef int (__cdecl *u_vcwscanf_t)(uint64_t, const WCHAR *, void *, va_list);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    set_iph_t u_set = (set_iph_t)(void *)GetProcAddress(ucrt, "_set_invalid_parameter_handler");
    errno_fn_t m_errno = (errno_fn_t)(void *)GetProcAddress(msvcrt, "_errno");
    errno_fn_t u_errno = (errno_fn_t)(void *)GetProcAddress(ucrt, "_errno");
    sscanf_t p_sscanf = (sscanf_t)(void *)GetProcAddress(msvcrt, "sscanf");
    sscanf_t p_sscanf_s = (sscanf_t)(void *)GetProcAddress(msvcrt, "sscanf_s");
    swscanf_t p_swscanf_s = (swscanf_t)(void *)GetProcAddress(msvcrt, "swscanf_s");
    fscanf_t p_fscanf = (fscanf_t)(void *)GetProcAddress(msvcrt, "fscanf");
    fscanf_t p_fscanf_s = (fscanf_t)(void *)GetProcAddress(msvcrt, "fscanf_s");
    u_vsscanf_t p_uvss = (u_vsscanf_t)(void *)GetProcAddress(ucrt, "__stdio_common_vsscanf");
    u_vfscanf_t p_uvfs = (u_vfscanf_t)(void *)GetProcAddress(ucrt, "__stdio_common_vfscanf");
    u_vcscanf_t p_uvcs = (u_vcscanf_t)(void *)GetProcAddress(ucrt, "__conio_common_vcscanf");
    u_vcwscanf_t p_uvcws = (u_vcwscanf_t)(void *)GetProcAddress(ucrt, "__conio_common_vcwscanf");
    sscanf_t p_nt_sscanf = ntdll ? (sscanf_t)(void *)GetProcAddress(ntdll, "sscanf") : NULL;

    CHECK(u_set && m_errno && u_errno && p_sscanf && p_sscanf_s && p_swscanf_s &&
          p_fscanf && p_fscanf_s && p_uvss && p_uvfs && p_uvcs && p_uvcws && p_nt_sscanf,
          "H16J-8 scanf exports missing");
    if (!u_set || !m_errno || !u_errno || !p_sscanf || !p_sscanf_s || !p_swscanf_s ||
        !p_fscanf || !p_fscanf_s || !p_uvss || !p_uvfs || !p_uvcs || !p_uvcws || !p_nt_sscanf) return;

    iph_t prev = u_set(test_ip_handler);
    int v = 0;

    g_ip_hits = 0; *m_errno() = 0;
    int r = p_sscanf(NULL, "%d", &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 sscanf(NULL,fmt) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    r = p_sscanf("1", NULL, &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 sscanf(s,NULL) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    r = p_sscanf_s(NULL, "%d", &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 sscanf_s(NULL,fmt) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    r = p_swscanf_s(L"1", NULL, &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 swscanf_s(s,NULL) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    r = p_fscanf(NULL, "%d", &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 fscanf(NULL,fmt) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *m_errno() = 0;
    r = p_fscanf_s(NULL, "%d", &v);
    CHECK(r == -1 && *m_errno() == EINVAL && g_ip_hits == 1, "H16J-8 fscanf_s(NULL,fmt) r=%d e=%d h=%d", r, *m_errno(), g_ip_hits);

    g_ip_hits = 0; *u_errno() = 0;
    r = call_u_vsscanf(p_uvss, 0, NULL, "%d", &v);
    CHECK(r == -1 && *u_errno() == EINVAL && g_ip_hits == 1, "H16J-8 ucrt vsscanf(NULL) r=%d e=%d h=%d", r, *u_errno(), g_ip_hits);

    g_ip_hits = 0; *u_errno() = 0;
    r = call_u_vfscanf(p_uvfs, 0, NULL, "%d", &v);
    CHECK(r == -1 && *u_errno() == EINVAL && g_ip_hits == 1, "H16J-8 ucrt vfscanf(NULL) r=%d e=%d h=%d", r, *u_errno(), g_ip_hits);

    g_ip_hits = 0; *u_errno() = 0;
    r = call_u_vcscanf(p_uvcs, 0, NULL, &v);
    CHECK(r == -1 && *u_errno() == EINVAL && g_ip_hits == 1, "H16J-8 ucrt vcscanf(NULL) r=%d e=%d h=%d", r, *u_errno(), g_ip_hits);

    g_ip_hits = 0; *u_errno() = 0;
    r = call_u_vcwscanf(p_uvcws, 0, NULL, &v);
    CHECK(r == -1 && *u_errno() == EINVAL && g_ip_hits == 1, "H16J-8 ucrt vcwscanf(NULL) r=%d e=%d h=%d", r, *u_errno(), g_ip_hits);

    /* ntdll!sscanf MUST NOT invoke CRT invalid-parameter handler */
    g_ip_hits = 0;
    r = p_nt_sscanf(NULL, "%d", &v);
    CHECK(r == -1 && g_ip_hits == 0, "H16J-8 ntdll!sscanf(NULL) must not invoke IPH r=%d h=%d", r, g_ip_hits);

    u_set(prev);
}

/* ---- H16J-10: winusb sync validation ---- */
static void test_h16j10_winusb(void *ro)
{
    HMODULE wu = LoadLibraryA("winusb.dll");
    if (!wu) return;
    typedef BOOL (WINAPI *rw_t)(void *, UCHAR, UCHAR *, ULONG, ULONG *, void *);
    typedef BOOL (WINAPI *ctrl_t)(void *, uint64_t, UCHAR *, ULONG, ULONG *, void *);
    rw_t p_rd = (rw_t)(void *)GetProcAddress(wu, "WinUsb_ReadPipe");
    rw_t p_wr = (rw_t)(void *)GetProcAddress(wu, "WinUsb_WritePipe");
    ctrl_t p_ct = (ctrl_t)(void *)GetProcAddress(wu, "WinUsb_ControlTransfer");
    CHECK(p_rd && p_wr && p_ct, "H16J-10 winusb exports missing");
    if (!p_rd || !p_wr || !p_ct) return;

    BYTE buf[16] = {0};
    SetLastError(0);
    CHECK(!p_rd((void *)0x1234, 0x81, buf, sizeof buf, (ULONG *)ro, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H16J-10 WinUsb_ReadPipe ro len_out gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!p_wr((void *)0x1234, 0x01, buf, sizeof buf, (ULONG *)ro, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H16J-10 WinUsb_WritePipe ro len_out gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!p_ct((void *)0x1234, 0, buf, sizeof buf, (ULONG *)ro, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H16J-10 WinUsb_ControlTransfer ro len_out gle=%lu", (unsigned long)GetLastError());
}

/* ---- H16J-12 & SIB-H16SA-13: pdh bg thread + spoofed computer/dns hostname ---- */
static int run_pdh_host_child(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    typedef LONG (WINAPI *conn_t)(const char *);
    typedef LONG (WINAPI *val_t)(const char *);
    typedef LONG (WINAPI *open_t)(const char *, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *add_t)(HANDLE, const char *, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *col_ex_t)(HANDLE, DWORD, HANDLE);
    typedef LONG (WINAPI *close_t)(HANDLE);

    conn_t p_conn = pdh ? (conn_t)(void *)GetProcAddress(pdh, "PdhConnectMachineA") : NULL;
    val_t p_val = pdh ? (val_t)(void *)GetProcAddress(pdh, "PdhValidatePathA") : NULL;
    open_t p_open = pdh ? (open_t)(void *)GetProcAddress(pdh, "PdhOpenQueryA") : NULL;
    add_t p_add = pdh ? (add_t)(void *)GetProcAddress(pdh, "PdhAddEnglishCounterA") : NULL;
    col_ex_t p_cex = pdh ? (col_ex_t)(void *)GetProcAddress(pdh, "PdhCollectQueryDataEx") : NULL;
    close_t p_close = pdh ? (close_t)(void *)GetProcAddress(pdh, "PdhCloseQuery") : NULL;
    CHECK(p_conn && p_val && p_open && p_add && p_cex && p_close, "PDH exports missing");
    if (!p_conn || !p_val || !p_open || !p_add || !p_cex || !p_close) return 1;

    /* SIB-H16SA-13: registry-configured ComputerName and Tcpip Hostname must be accepted as local */
    LONG st1 = p_conn("\\\\H16J-NETBIOS");
    CHECK(st1 == 0, "SIB-H16SA-13 PdhConnectMachineA(\\\\H16J-NETBIOS) st=%#lx", (unsigned long)st1);
    LONG st2 = p_conn("\\\\h16j-dns-host");
    CHECK(st2 == 0, "SIB-H16SA-13 PdhConnectMachineA(\\\\h16j-dns-host) st=%#lx", (unsigned long)st2);
    LONG st3 = p_val("\\\\H16J-NETBIOS\\Processor(_Total)\\% Processor Time");
    CHECK(st3 == 0, "SIB-H16SA-13 PdhValidatePathA(NetBIOS) st=%#lx", (unsigned long)st3);
    LONG st4 = p_conn("\\\\NONEXISTENT-REMOTE-XYZ");
    CHECK(st4 != 0, "SIB-H16SA-13 PdhConnectMachineA(remote) should fail st=%#lx", (unsigned long)st4);

    /* H16J-12: PdhCollectQueryDataEx with 128 KiB stack thread + event signal */
    HANDLE hq = NULL, hc = NULL;
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(p_open(NULL, 0, &hq) == 0 && hq != NULL, "H16J-12 PdhOpenQueryA");
    if (hq) {
        CHECK(p_add(hq, "\\Processor(_Total)\\% Processor Time", 0, &hc) == 0, "H16J-12 PdhAddEnglishCounterA");
        LONG cs = p_cex(hq, 1, ev);
        CHECK(cs == 0, "H16J-12 PdhCollectQueryDataEx cs=%#lx", (unsigned long)cs);
        CHECK(WaitForSingleObject(ev, 2500) == WAIT_OBJECT_0, "H16J-12 PdhCollectQueryDataEx event");
        p_close(hq);
    }
    if (ev) CloseHandle(ev);
    return g_fails ? 1 : 0;
}

static void test_h16j12_sib13_h16j14_pdh_spawn(void)
{
    HKEY hk1 = NULL, hk2 = NULL;
    RegCreateKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
                    0, NULL, 0, KEY_SET_VALUE, NULL, &hk1, NULL);
    if (hk1) {
        RegSetValueExA(hk1, "ComputerName", 0, REG_SZ, (const BYTE *)"H16J-NETBIOS", 13);
        RegCloseKey(hk1);
    }
    RegCreateKeyExA(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                    0, NULL, 0, KEY_SET_VALUE, NULL, &hk2, NULL);
    if (hk2) {
        RegSetValueExA(hk2, "Hostname", 0, REG_SZ, (const BYTE *)"h16j-dns-host", 14);
        RegCloseKey(hk2);
    }

    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --pdh-host", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H16J-14/SIB-H16SA-13 CreateProcessA child failed gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "SIB-H16SA-13/H16J-12 child w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--pdh-host") == 0)
        return run_pdh_host_child();

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw_noexec = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noaccess && ro && rw_noexec, "VirtualAlloc guard pages");
    if (!noaccess || !ro || !rw_noexec) return 1;

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(k32 && msvcrt && ucrt, "core DLLs");

    test_h16j8_scanf_null_iph(msvcrt, ucrt);
    test_h16j12_sib13_h16j14_pdh_spawn();
    test_h16j1_h16j3_cabinet_lzms();
    test_h16j10_winusb(ro);
    test_h16j7_h16j11_h16j15_pwr_cfg(noaccess, ro);
    test_h16j6_h16j3_imagehlp_dbghelp(rw_noexec);
    test_h16j5_h16j9_lz_norm_eh(k32, msvcrt, noaccess, ro);
    test_h16j4_callbacks(msvcrt, rw_noexec);

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw_noexec, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H16J_CRT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16J_CRT_1440 OK\n");
    return 0;
}
