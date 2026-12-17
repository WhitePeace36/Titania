/*
 * sweep63_oracle.c - Sweep Pack 63: Installer/CAB/SetupAPI/DbgHelp/Version/LZ32 Fuzzer #29
 *
 * Stateful multi-step fuzzing of installer and image-helper libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.msi_db    (200 steps): msi.dll database + SQL state machine on a temp .msi (MsiOpenDatabaseW
 *                                  create/reopen, CREATE TABLE/INSERT/SELECT/UPDATE/DELETE views, records,
 *                                  MsiViewGetColumnInfo, MsiFormatRecordW, MsiDatabaseCommit)
 *   2. fuzz.cab_lz    (200 steps): cabinet.dll FCI -> FDI round trips (tcompTYPE_NONE / MSZIP, truncated and
 *                                  corrupted cabinets) + lz32.dll on generated SZDD files (LZOpenFileW,
 *                                  LZSeek, LZRead, LZCopy, LZClose)
 *   3. fuzz.setup_cfg (200 steps): setupapi.dll INF parsing on a temp INF (SetupOpenInfFileW, find/next
 *                                  line, fields, line counts), disk-space lists and file queues (never
 *                                  committed)
 *   4. fuzz.dbg_ver   (200 steps): dbghelp.dll image helpers on the own module (ImageNtHeader, ImageRvaToVa,
 *                                  ImageDirectoryEntryToData[Ex]), UnDecorateSymbolName, MapFileAndCheckSumW,
 *                                  Sym{Initialize,Cleanup,SetOptions,GetOptions} + version.dll on kernel32
 *   5. fuzz.pdh_ev    (200 steps): pdh.dll queries/paths/lookups + advapi32 event log handles and a private
 *                                  TitaniaSweep63_* session-persisted generic credential set
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Each step
 * reseeds the RNG from (domain seed, step), so a missing DLL or export only changes that step's row
 * ("noapi"); every pack always emits exactly 1,000 rows. Only deterministic fields are logged (status
 * codes, GLE, invariants, content hashes); never pointers, handles, paths, versions or host counts.
 * All temp files live in %TEMP% under tt63_* names and are deleted again.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fci.h>
#include <fdi.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Per-step reseed: a step's draws never depend on which APIs earlier steps found. */
static void reseed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending the
 * pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW uses a
 * first-chance VEH + longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t fnv_ws(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

static void wfmt(WCHAR *b, size_t n, const WCHAR *f, ...)
{
    va_list ap;
    va_start(ap, f);
    _vsnwprintf(b, n - 1, f, ap);
    va_end(ap);
    b[n - 1] = 0;
}

static WCHAR g_tmpw[MAX_PATH];
static char g_tmpa[MAX_PATH];

static void tmp_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH - 40, g_tmpw);
    if (!n || n >= MAX_PATH - 40) wcscpy(g_tmpw, L".\\");
    n = GetTempPathA(MAX_PATH - 40, g_tmpa);
    if (!n || n >= MAX_PATH - 40) strcpy(g_tmpa, ".\\");
}
static void tpw(WCHAR *out, const WCHAR *name) { wcscpy(out, g_tmpw); wcscat(out, name); }
static void tpa(char *out, const char *name) { strcpy(out, g_tmpa); strcat(out, name); }

static BOOL put_file(const WCHAR *p, const void *d, DWORD n)
{
    DWORD w = 0;
    BOOL ok;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(h, d, n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}

/* Reads up to cap bytes; returns the count or (DWORD)-1 when the file cannot be opened. */
static DWORD get_file_a(const char *p, void *d, DWORD cap)
{
    DWORD r = 0;
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return (DWORD)-1;
    if (!ReadFile(h, d, cap, &r, NULL)) r = 0;
    CloseHandle(h);
    return r;
}

static uint32_t lcg(uint32_t s) { return s * 1103515245u + 12345u; }

/* =========================================================================
 * DOMAIN 1: msi.dll database + SQL views (200 steps)
 * ========================================================================= */
typedef unsigned long SW_MSIH;
typedef UINT (WINAPI *PFN_MsiOpenDb)(LPCWSTR, LPCWSTR, SW_MSIH *);
typedef UINT (WINAPI *PFN_MsiOpenView)(SW_MSIH, LPCWSTR, SW_MSIH *);
typedef UINT (WINAPI *PFN_MsiH2)(SW_MSIH, SW_MSIH);
typedef UINT (WINAPI *PFN_MsiFetch)(SW_MSIH, SW_MSIH *);
typedef UINT (WINAPI *PFN_MsiH)(SW_MSIH);
typedef UINT (WINAPI *PFN_MsiColInfo)(SW_MSIH, int, SW_MSIH *);
typedef SW_MSIH (WINAPI *PFN_MsiCrRec)(UINT);
typedef UINT (WINAPI *PFN_MsiSetStr)(SW_MSIH, UINT, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiSetInt)(SW_MSIH, UINT, int);
typedef UINT (WINAPI *PFN_MsiGetStr)(SW_MSIH, UINT, LPWSTR, DWORD *);
typedef int  (WINAPI *PFN_MsiGetInt)(SW_MSIH, UINT);
typedef UINT (WINAPI *PFN_MsiFmt)(SW_MSIH, SW_MSIH, LPWSTR, DWORD *);
static PFN_MsiOpenDb mOpenDb;
static PFN_MsiOpenView mOpenView;
static PFN_MsiH2 mExec;
static PFN_MsiFetch mFetch;
static PFN_MsiH mClose, mViewClose, mCommit, mCount;
static PFN_MsiColInfo mColInfo;
static PFN_MsiCrRec mCrRec;
static PFN_MsiSetStr mSetStr;
static PFN_MsiSetInt mSetInt;
static PFN_MsiGetStr mGetStr;
static PFN_MsiGetInt mGetInt;
static PFN_MsiFmt mFmt;

#define SW_MSI_NULL_INT ((int)0x80000000)
#define SW_MSI_BOGUS ((SW_MSIH)0xDEAD)
static SW_MSIH g_db;
static WCHAR g_msipath[MAX_PATH];

static const WCHAR *const kMsiStr[8] = {
    L"alpha", L"Beta", L"", L"x y z", L"smile_ok!", L"it''s", L"tab\tx", L"0123456789abcdef0123456789abcdefXYZ"
};

static UINT msi_sql(const WCHAR *sql, SW_MSIH rec, UINT *er)
{
    SW_MSIH v = 0;
    UINT r = mOpenView(g_db, sql, &v);
    *er = 0xFFFF;
    if (r == ERROR_SUCCESS) { *er = mExec(v, rec); mViewClose(v); mClose(v); }
    return r;
}

static UINT msi_create(UINT *er)
{
    UINT r;
    DeleteFileW(g_msipath);
    g_db = 0;
    r = mOpenDb(g_msipath, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &g_db);
    *er = 0xFFFF;
    if (r == ERROR_SUCCESS)
        r = msi_sql(L"CREATE TABLE `T` (`K` SHORT NOT NULL, `S` CHAR(32), `N` LONG PRIMARY KEY `K`)", 0, er);
    return r;
}

/* Fetches every row: row count and an order-sensitive hash over (K, S, N) with per-field status. */
static UINT msi_select(const WCHAR *sql, int *rows, uint32_t *h, UINT *last)
{
    SW_MSIH v = 0, r = 0;
    UINT o = mOpenView(g_db, sql, &v);
    *rows = 0;
    *h = 2166136261u;
    *last = 0xFFFF;
    if (o) return o;
    if ((*last = mExec(v, 0)) == 0) {
        while (*rows < 64 && (*last = mFetch(v, &r)) == 0) {
            WCHAR s[64];
            DWORD n = 64;
            uint32_t rec[5];
            rec[0] = (uint32_t)mGetInt(r, 1);
            rec[1] = (uint32_t)mGetInt(r, 3);
            rec[2] = mGetStr(r, 2, s, &n);
            rec[3] = n;
            rec[4] = mCount(r);
            *h = fnv_acc(*h, rec, sizeof(rec));
            if (!rec[2]) *h = fnv_acc(*h, s, n * sizeof(WCHAR));
            mClose(r);
            (*rows)++;
        }
    }
    mViewClose(v);
    mClose(v);
    return o;
}

static void fuzz_msi_db(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    mOpenDb = (PFN_MsiOpenDb)gp(m, "MsiOpenDatabaseW");
    mOpenView = (PFN_MsiOpenView)gp(m, "MsiDatabaseOpenViewW");
    mExec = (PFN_MsiH2)gp(m, "MsiViewExecute");
    mFetch = (PFN_MsiFetch)gp(m, "MsiViewFetch");
    mClose = (PFN_MsiH)gp(m, "MsiCloseHandle");
    mViewClose = (PFN_MsiH)gp(m, "MsiViewClose");
    mCommit = (PFN_MsiH)gp(m, "MsiDatabaseCommit");
    mCount = (PFN_MsiH)gp(m, "MsiRecordGetFieldCount");
    mColInfo = (PFN_MsiColInfo)gp(m, "MsiViewGetColumnInfo");
    mCrRec = (PFN_MsiCrRec)gp(m, "MsiCreateRecord");
    mSetStr = (PFN_MsiSetStr)gp(m, "MsiRecordSetStringW");
    mSetInt = (PFN_MsiSetInt)gp(m, "MsiRecordSetInteger");
    mGetStr = (PFN_MsiGetStr)gp(m, "MsiRecordGetStringW");
    mGetInt = (PFN_MsiGetInt)gp(m, "MsiRecordGetInteger");
    mFmt = (PFN_MsiFmt)gp(m, "MsiFormatRecordW");
    int ok = mOpenDb && mOpenView && mExec && mFetch && mClose && mViewClose && mCommit && mCount && mColInfo &&
             mCrRec && mSetStr && mSetInt && mGetStr && mGetInt && mFmt;
    UINT er0;
    tpw(g_msipath, L"tt63_db.msi");
    if (ok) msi_create(&er0);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.msi_db.%03d", step);
        reseed(0x4D53494442363331ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(16);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(100000);
        uint32_t d = rng_u32(5);
        uint32_t f = rng_u32(10);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        WCHAR sql[256];
        UINT r = 0, xr = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            wfmt(sql, 256, L"INSERT INTO `T` (`K`,`S`,`N`) VALUES (%u, '%ls', %u)", a, kMsiStr[b], c);
            r = msi_sql(sql, 0, &xr);
            snprintf(val, sizeof(val), "ins:%u:%u:%u", a, b, c);
            snprintf(ex, sizeof(ex), "exec=%u", xr);
        } else if (op == 1) {
            UINT nf = d % 4 + 1;
            SW_MSIH rec = mCrRec(nf);
            UINT s1 = f == 0 ? mSetStr(rec, 1, L"notanint") : mSetInt(rec, 1, (int)a);
            UINT s2 = mSetStr(rec, 2, kMsiStr[b]);
            UINT s3 = mSetInt(rec, 3, (int)c);
            r = msi_sql(L"INSERT INTO `T` (`K`,`S`,`N`) VALUES (?, ?, ?)", rec, &xr);
            mClose(rec);
            snprintf(val, sizeof(val), "insp:%u:%u:%u:%u:%d", a, b, c, nf, f == 0);
            snprintf(ex, sizeof(ex), "rec=%d:set=%u,%u,%u:exec=%u", rec != 0, s1, s2, s3, xr);
        } else if (op == 2 || op == 11) {
            int rows;
            uint32_t h;
            if (op == 2) wfmt(sql, 256, L"SELECT `K`,`S`,`N` FROM `T` ORDER BY `K`");
            else if (d < 3) wfmt(sql, 256, L"SELECT `K`,`S`,`N` FROM `T` WHERE `S` = '%ls' ORDER BY `N`", kMsiStr[b]);
            else wfmt(sql, 256, L"SELECT `K`,`S`,`N` FROM `T` WHERE `N` > %u AND `K` <> %u ORDER BY `N`", c, a);
            r = msi_select(sql, &rows, &h, &xr);
            snprintf(val, sizeof(val), "%s:%u:%u:%u", op == 2 ? "selall" : "selwhere", b, d, c);
            snprintf(ex, sizeof(ex), "rows=%d:h=%08X:last=%u", rows, h, xr);
        } else if (op == 3) {
            static const DWORD kBs[4] = { 0, 1, 3, 64 };
            SW_MSIH v = 0, rec = 0;
            UINT fr = 0xFFFF, gs = 0xFFFF, cnt = 0;
            DWORD n = kBs[d % 4];
            int gi = 0;
            WCHAR buf[64];
            uint32_t h = 0;
            wfmt(sql, 256, L"SELECT `K`,`S`,`N` FROM `T` WHERE `K` = %u", a);
            r = mOpenView(g_db, sql, &v);
            if (!r) {
                xr = mExec(v, 0);
                fr = mFetch(v, &rec);
                if (!fr) {
                    cnt = mCount(rec);
                    gs = mGetStr(rec, f % 5, n ? buf : NULL, &n);
                    if (!gs && n < 64 && kBs[d % 4]) h = fnv(buf, n * sizeof(WCHAR));
                    gi = mGetInt(rec, f % 5);
                    mClose(rec);
                }
                mViewClose(v);
                mClose(v);
            }
            snprintf(val, sizeof(val), "selk:%u:%u:%lu", a, f % 5, (unsigned long)kBs[d % 4]);
            snprintf(ex, sizeof(ex), "exec=%u:fetch=%u:cnt=%u:gs=%u:n=%lu:h=%08X:gi=%d", xr, fr, cnt, gs, (unsigned long)n, h, gi);
        } else if (op == 4) {
            if (d == 0) wfmt(sql, 256, L"UPDATE `T` SET `K` = %u WHERE `K` = %u", c % 16, a);
            else if (d == 1) wfmt(sql, 256, L"UPDATE `T` SET `S` = '%ls' WHERE `N` > %u", kMsiStr[b], c);
            else wfmt(sql, 256, L"UPDATE `T` SET `N` = %u, `S` = '%ls' WHERE `K` = %u", c, kMsiStr[b], a);
            r = msi_sql(sql, 0, &xr);
            snprintf(val, sizeof(val), "upd:%u:%u:%u:%u", d, a, b, c);
            snprintf(ex, sizeof(ex), "exec=%u", xr);
        } else if (op == 5) {
            if (d < 2) wfmt(sql, 256, L"DELETE FROM `T` WHERE `K` = %u", a);
            else if (d < 4) wfmt(sql, 256, L"DELETE FROM `T` WHERE `K` > %u", a);
            else wfmt(sql, 256, L"DELETE FROM `T` WHERE `N` < %u", c);
            r = msi_sql(sql, 0, &xr);
            snprintf(val, sizeof(val), "del:%u:%u:%u", d, a, c);
            snprintf(ex, sizeof(ex), "exec=%u", xr);
        } else if (op == 6) {
            static const WCHAR *const kCols[3] = { L"`K`,`S`,`N`", L"`S`", L"*" };
            static const int kTy[3] = { 0, 1, 7 };
            SW_MSIH v = 0, rec = 0;
            UINT ci = 0xFFFF, cnt = 0;
            uint32_t h = 2166136261u;
            wfmt(sql, 256, L"SELECT %ls FROM `T`", kCols[b % 3]);
            r = mOpenView(g_db, sql, &v);
            if (!r) {
                xr = mExec(v, 0);
                ci = mColInfo(v, kTy[d % 3], &rec);
                if (!ci) {
                    cnt = mCount(rec);
                    for (UINT i = 1; i <= cnt && i < 8; i++) {
                        WCHAR s[64];
                        DWORD n = 64;
                        UINT g = mGetStr(rec, i, s, &n);
                        h = fnv_acc(h, &g, sizeof(g));
                        if (!g) h = fnv_acc(h, s, n * sizeof(WCHAR));
                    }
                    mClose(rec);
                }
                mViewClose(v);
                mClose(v);
            }
            snprintf(val, sizeof(val), "colinfo:%u:%d", b % 3, kTy[d % 3]);
            snprintf(ex, sizeof(ex), "exec=%u:ci=%u:cnt=%u:h=%08X", xr, ci, cnt, h);
        } else if (op == 7) {
            static const UINT kN[4] = { 0, 1, 3, 8 };
            static const int kIv[5] = { 0, -1, 42, 0x7FFFFFFF, SW_MSI_NULL_INT };
            static const WCHAR *const kTmpl[8] = {
                L"[1]-[2]", L"[[1]]", L"{x[1]}", L"[\\[]esc", L"[~]", L"plain", L"[3]x[9][ProductName]", NULL
            };
            static const DWORD kFb[3] = { 0, 4, 256 };
            UINT nf = kN[a % 4];
            SW_MSIH rec = mCrRec(nf);
            UINT s1 = mSetStr(rec, f, L"Str_A");
            UINT s2 = mSetInt(rec, b, kIv[d]);
            UINT s0 = kTmpl[c % 8] ? mSetStr(rec, 0, kTmpl[c % 8]) : 0;
            UINT cnt = mCount(rec);
            int g1 = mGetInt(rec, f), g2 = mGetInt(rec, b);
            WCHAR buf[256];
            DWORD n = kFb[c % 3];
            r = mFmt(0, rec, n ? buf : NULL, &n);
            uint32_t h = (!r && kFb[c % 3] && n < 256) ? fnv(buf, n * sizeof(WCHAR)) : 0;
            UINT cl = mClose(rec);
            snprintf(val, sizeof(val), "rec:%u:%u:%u:%d:%u:%lu", nf, f, b, kIv[d], c % 8, (unsigned long)kFb[c % 3]);
            snprintf(ex, sizeof(ex), "ok=%d:set=%u,%u,%u:cnt=%u:get=%d,%d:n=%lu:h=%08X:cl=%u", rec != 0, s0, s1, s2, cnt, g1, g2,
                     (unsigned long)n, h, cl);
        } else if (op == 8) {
            SW_MSIH v = 0, rec = 0;
            if (d == 0) r = mOpenView(g_db, L"SELECT FROM WHERE", &v);
            else if (d == 1) r = mOpenView(g_db, L"SELECT * FROM `NoTable`", &v);
            else if (d == 2) r = mOpenView(SW_MSI_BOGUS, L"SELECT * FROM `T`", &v);
            else if (d == 3) {
                r = mOpenView(g_db, L"SELECT * FROM `T`", &v);
                if (!r) xr = mFetch(v, &rec);
            } else {
                r = mClose(SW_MSI_BOGUS);
                xr = mClose(0);
            }
            if (rec) mClose(rec);
            if (v) { mViewClose(v); mClose(v); }
            snprintf(val, sizeof(val), "bad:%u", d);
            snprintf(ex, sizeof(ex), "x=%u:v=%d", xr, v != 0);
        } else if (op == 9) {
            r = mCommit(g_db);
            xr = mCommit(SW_MSI_BOGUS);
            snprintf(val, sizeof(val), "commit");
            snprintf(ex, sizeof(ex), "bogus=%u", xr);
        } else {
            static const UINT kMode[3] = { 0 /* READONLY */, 1 /* TRANSACT */, 2 /* DIRECT */ };
            UINT cr = 0xFFFF;
            if (g_db) mClose(g_db);
            g_db = 0;
            r = mOpenDb(g_msipath, (LPCWSTR)(ULONG_PTR)kMode[d % 3], &g_db);
            if (r) cr = msi_create(&xr);
            snprintf(val, sizeof(val), "reopen:%u", kMode[d % 3]);
            snprintf(ex, sizeof(ex), "recreate=%u:exec=%u", cr, xr);
        }
        snprintf(e, sizeof(e), "%u", r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (ok && g_db) mClose(g_db);
    g_db = 0;
    DeleteFileW(g_msipath);
}

/* =========================================================================
 * DOMAIN 2: cabinet.dll FCI/FDI round trips + lz32.dll SZDD (200 steps)
 * ========================================================================= */
/* One handle type for files and FDI output sinks (sinks hash what FDI writes, h == INVALID_HANDLE_VALUE). */
typedef struct { HANDLE h; uint32_t hash, len; } CF;

static INT_PTR cf_open(const char *name, int oflag)
{
    DWORD acc = (oflag & 3) == 0 ? GENERIC_READ : (oflag & 3) == 1 ? GENERIC_WRITE : GENERIC_READ | GENERIC_WRITE;
    DWORD disp = OPEN_EXISTING;
    HANDLE h;
    CF *f;
    if (oflag & 0x100 /* _O_CREAT */) disp = (oflag & 0x400) ? CREATE_NEW : (oflag & 0x200) ? CREATE_ALWAYS : OPEN_ALWAYS;
    else if (oflag & 0x200 /* _O_TRUNC */) disp = TRUNCATE_EXISTING;
    h = CreateFileA(name, acc, FILE_SHARE_READ, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    f = (CF *)calloc(1, sizeof(*f));
    if (!f) { CloseHandle(h); return -1; }
    f->h = h;
    return (INT_PTR)f;
}

static UINT cf_read(INT_PTR hf, void *p, UINT cb)
{
    CF *f = (CF *)hf;
    DWORD n = 0;
    if (f->h == INVALID_HANDLE_VALUE || !ReadFile(f->h, p, cb, &n, NULL)) return (UINT)-1;
    return n;
}

static UINT cf_write(INT_PTR hf, void *p, UINT cb)
{
    CF *f = (CF *)hf;
    DWORD n = 0;
    if (f->h == INVALID_HANDLE_VALUE) { f->hash = fnv_acc(f->hash, p, cb); f->len += cb; return cb; }
    if (!WriteFile(f->h, p, cb, &n, NULL)) return (UINT)-1;
    return n;
}

static int cf_close(INT_PTR hf)
{
    CF *f = (CF *)hf;
    if (f->h != INVALID_HANDLE_VALUE) CloseHandle(f->h);
    free(f);
    return 0;
}

static long cf_seek(INT_PTR hf, long d, int t)
{
    CF *f = (CF *)hf;
    DWORD r;
    if (f->h == INVALID_HANDLE_VALUE) return -1;
    r = SetFilePointer(f->h, d, NULL, (DWORD)t);
    return r == INVALID_SET_FILE_POINTER ? -1 : (long)r;
}

static void *DIAMONDAPI cab_alloc(ULONG cb) { return malloc(cb ? cb : 1); }
static void DIAMONDAPI cab_free(void *p) { free(p); }
static INT_PTR DIAMONDAPI fdi_open(char *n, int o, int pm) { (void)pm; return cf_open(n, o); }
static UINT DIAMONDAPI fdi_read(INT_PTR h, void *p, UINT cb) { return cf_read(h, p, cb); }
static UINT DIAMONDAPI fdi_write(INT_PTR h, void *p, UINT cb) { return cf_write(h, p, cb); }
static int DIAMONDAPI fdi_close(INT_PTR h) { return cf_close(h); }
static long DIAMONDAPI fdi_seek(INT_PTR h, long d, int t) { return cf_seek(h, d, t); }

static INT_PTR DIAMONDAPI fci_open(char *n, int o, int pm, int *err, void *pv)
{
    INT_PTR r = cf_open(n, o);
    (void)pm; (void)pv;
    if (r == -1) *err = (int)GetLastError();
    return r;
}
static UINT DIAMONDAPI fci_read(INT_PTR h, void *p, UINT cb, int *err, void *pv) { (void)err; (void)pv; return cf_read(h, p, cb); }
static UINT DIAMONDAPI fci_write(INT_PTR h, void *p, UINT cb, int *err, void *pv) { (void)err; (void)pv; return cf_write(h, p, cb); }
static int DIAMONDAPI fci_close(INT_PTR h, int *err, void *pv) { (void)err; (void)pv; return cf_close(h); }
static long DIAMONDAPI fci_seek(INT_PTR h, long d, int t, int *err, void *pv) { (void)err; (void)pv; return cf_seek(h, d, t); }
static int DIAMONDAPI fci_delete(char *n, int *err, void *pv) { (void)err; (void)pv; return DeleteFileA(n) ? 0 : -1; }
static int DIAMONDAPI fci_placed(PCCAB c, char *n, long cb, BOOL cont, void *pv)
{
    (void)c; (void)n; (void)cb; (void)cont; (void)pv;
    return 0;
}
static BOOL DIAMONDAPI fci_next(PCCAB c, ULONG prev, void *pv) { (void)c; (void)prev; (void)pv; return FALSE; }
static long DIAMONDAPI fci_status(UINT t, ULONG cb1, ULONG cb2, void *pv)
{
    (void)cb1; (void)pv;
    return t == statusCabinet ? (long)cb2 : 0;
}

static int g_tmpn;
static BOOL DIAMONDAPI fci_tmp(char *name, int cb, void *pv)
{
    int n = snprintf(name, (size_t)cb, "%stt63_fci%02d.tmp", g_tmpa, g_tmpn++ % 32);
    (void)pv;
    if (n < 0 || n >= cb) return FALSE;
    DeleteFileA(name);
    return TRUE;
}

/* Fixed DOS date/time/attributes keep the cabinet bytes independent of the host clock. */
static INT_PTR DIAMONDAPI fci_openinfo(char *n, USHORT *pd, USHORT *pt, USHORT *pa, int *err, void *pv)
{
    *pd = 0x5A21;
    *pt = 0x6000;
    *pa = 0x20;
    return fci_open(n, 0x8000 /* _O_RDONLY | _O_BINARY */, 0, err, pv);
}

static int g_fdi_n;
static uint32_t g_fdi_h[4], g_fdi_len[4], g_fdi_name;

static INT_PTR DIAMONDAPI fdi_notify(FDINOTIFICATIONTYPE t, PFDINOTIFICATION p)
{
    if (t == fdintCOPY_FILE) {
        CF *f;
        if (g_fdi_n >= 4) return 0;
        f = (CF *)calloc(1, sizeof(*f));
        if (!f) return -1;
        f->h = INVALID_HANDLE_VALUE;
        f->hash = 2166136261u;
        g_fdi_name = fnv_acc(g_fdi_name, p->psz1, strlen(p->psz1) + 1);
        return (INT_PTR)f;
    }
    if (t == fdintCLOSE_FILE_INFO) {
        CF *f = (CF *)p->hf;
        if (g_fdi_n < 4) { g_fdi_h[g_fdi_n] = f->hash; g_fdi_len[g_fdi_n] = f->len; }
        g_fdi_n++;
        cf_close(p->hf);
        return TRUE;
    }
    return t == fdintNEXT_CABINET ? -1 : 0;
}

typedef HFCI (DIAMONDAPI *PFN_FCICreate)(PERF, PFNFCIFILEPLACED, PFNFCIALLOC, PFNFCIFREE, PFNFCIOPEN, PFNFCIREAD, PFNFCIWRITE,
                                         PFNFCICLOSE, PFNFCISEEK, PFNFCIDELETE, PFNFCIGETTEMPFILE, PCCAB, void *);
typedef BOOL (DIAMONDAPI *PFN_FCIAdd)(HFCI, char *, char *, BOOL, PFNFCIGETNEXTCABINET, PFNFCISTATUS, PFNFCIGETOPENINFO, TCOMP);
typedef BOOL (DIAMONDAPI *PFN_FCIFlush)(HFCI, BOOL, PFNFCIGETNEXTCABINET, PFNFCISTATUS);
typedef BOOL (DIAMONDAPI *PFN_FCIDestroy)(HFCI);
typedef HFDI (DIAMONDAPI *PFN_FDICreate)(PFNALLOC, PFNFREE, PFNOPEN, PFNREAD, PFNWRITE, PFNCLOSE, PFNSEEK, int, PERF);
typedef BOOL (DIAMONDAPI *PFN_FDIIsCab)(HFDI, INT_PTR, PFDICABINETINFO);
typedef BOOL (DIAMONDAPI *PFN_FDICopy)(HFDI, char *, char *, int, PFNFDINOTIFY, PFNFDIDECRYPT, void *);
typedef BOOL (DIAMONDAPI *PFN_FDIDestroy)(HFDI);
typedef INT  (WINAPI *PFN_LZOpenW)(LPWSTR, LPOFSTRUCT, WORD);
typedef LONG (WINAPI *PFN_LZSeek)(INT, LONG, INT);
typedef INT  (WINAPI *PFN_LZRead)(INT, LPSTR, INT);
typedef LONG (WINAPI *PFN_LZCopy)(INT, INT);
typedef void (WINAPI *PFN_LZClose)(INT);

static struct { int ok; uint32_t nf, comp, h[3], len[3]; } g_cab;
static unsigned char g_buf[256 * 1024]; /* > 3 x 70000-byte files in an uncompressed cabinet */
static unsigned char g_lzexp[8192];
static uint32_t g_lzlen;
static int g_lzhave;

static void gen_data(unsigned char *b, uint32_t n, uint32_t pat, uint32_t seed)
{
    for (uint32_t i = 0; i < n; i++) {
        seed = lcg(seed);
        b[i] = pat == 0 ? (unsigned char)(seed >> 16) : pat == 1 ? (unsigned char)"Titania!"[i & 7]
             : pat == 2 ? 0 : (unsigned char)((i / 97) & 0xFF);
    }
}

/* Builds an SZDD (COMPRESS.EXE) file from literal and ring back-reference tokens and simulates the
 * decoder (4096-byte ring of spaces, write position 0xFF0) to know the expected plain bytes. */
static uint32_t szdd_build(unsigned char *out, uint32_t ntok, uint32_t seed)
{
    unsigned char ring[4096];
    uint32_t rp = 0xFF0, o = 14, e = 0, flag = 0, bit = 8;
    memset(ring, ' ', sizeof(ring));
    memcpy(out, "SZDD\x88\xF0\x27\x33" "At", 10);
    for (uint32_t t = 0; t < ntok; t++) {
        if (bit == 8) { flag = o++; out[flag] = 0; bit = 0; }
        seed = lcg(seed);
        if ((seed >> 28) < 10) {
            unsigned char ch = (unsigned char)(seed >> 8);
            out[flag] |= (unsigned char)(1u << bit);
            out[o++] = ch;
            g_lzexp[e++] = ch;
            ring[rp++ & 0xFFF] = ch;
        } else {
            uint32_t pos = (seed >> 4) & 0xFFF, len = ((seed >> 16) & 0xF) + 3;
            out[o++] = (unsigned char)pos;
            out[o++] = (unsigned char)(((pos >> 4) & 0xF0) | (len - 3));
            for (uint32_t j = 0; j < len; j++) {
                unsigned char ch = ring[(pos + j) & 0xFFF];
                ring[rp++ & 0xFFF] = ch;
                g_lzexp[e++] = ch;
            }
        }
        bit++;
    }
    out[10] = (unsigned char)e; out[11] = (unsigned char)(e >> 8); out[12] = 0; out[13] = 0;
    g_lzlen = e;
    return o;
}

static void fuzz_cab_lz(void)
{
    HMODULE cb = LoadLibraryA("cabinet.dll");
    HMODULE lz = LoadLibraryA("lz32.dll");
    PFN_FCICreate pFciC = (PFN_FCICreate)gp(cb, "FCICreate");
    PFN_FCIAdd pFciA = (PFN_FCIAdd)gp(cb, "FCIAddFile");
    PFN_FCIFlush pFciF = (PFN_FCIFlush)gp(cb, "FCIFlushCabinet");
    PFN_FCIDestroy pFciD = (PFN_FCIDestroy)gp(cb, "FCIDestroy");
    PFN_FDICreate pFdiC = (PFN_FDICreate)gp(cb, "FDICreate");
    PFN_FDIIsCab pFdiI = (PFN_FDIIsCab)gp(cb, "FDIIsCabinet");
    PFN_FDICopy pFdiCp = (PFN_FDICopy)gp(cb, "FDICopy");
    PFN_FDIDestroy pFdiD = (PFN_FDIDestroy)gp(cb, "FDIDestroy");
    PFN_LZOpenW pLzO = (PFN_LZOpenW)gp(lz, "LZOpenFileW");
    PFN_LZSeek pLzS = (PFN_LZSeek)gp(lz, "LZSeek");
    PFN_LZRead pLzR = (PFN_LZRead)gp(lz, "LZRead");
    PFN_LZCopy pLzC = (PFN_LZCopy)gp(lz, "LZCopy");
    PFN_LZClose pLzX = (PFN_LZClose)gp(lz, "LZClose");
    int okc = pFciC && pFciA && pFciF && pFciD && pFdiC && pFdiI && pFdiCp && pFdiD;
    int okl = pLzO && pLzS && pLzR && pLzC && pLzX;
    char cabp[MAX_PATH], badp[MAX_PATH], srcp[3][MAX_PATH];
    WCHAR lzp[MAX_PATH], lzo[MAX_PATH], plp[MAX_PATH], nop[MAX_PATH];
    ERF ferf;
    HFDI fdi = NULL;
    tpa(cabp, "tt63.cab");
    tpa(badp, "tt63_bad.cab");
    for (int i = 0; i < 3; i++) { char n[32]; snprintf(n, sizeof(n), "tt63_src%d.bin", i); tpa(srcp[i], n); }
    tpw(lzp, L"tt63_lz.bi_");
    tpw(lzo, L"tt63_lz.out");
    tpw(plp, L"tt63_plain.txt");
    tpw(nop, L"tt63_missing.bi_");
    DeleteFileA(cabp);
    memset(&ferf, 0, sizeof(ferf));
    if (okc) fdi = pFdiC(cab_alloc, cab_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, cpuUNKNOWN, &ferf);
    memset(&g_cab, 0, sizeof(g_cab));
    g_lzhave = 0;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.cab_lz.%03d", step);
        reseed(0x4341424C5A363332ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(8);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t d = rng_u32(4);
        uint32_t s = (uint32_t)rng_next();
        uint32_t f = rng_u32(300);
        if ((op < 5 && (!okc || !fdi)) || (op >= 5 && !okl)) { emit(k, "noapi", "0", "-"); continue; }
        long r = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            static const uint32_t kSz[8] = { 0, 1, 7, 100, 4096, 32768, 40000, 70000 };
            uint32_t nf = a % 3 + 1, comp = b & 1, sz[3] = { kSz[a], kSz[c], kSz[(a + c + d) % 8] };
            CCAB cc;
            ERF erf;
            HFCI h;
            int stage = 0;
            g_cab.ok = 0;
            for (uint32_t i = 0; i < nf; i++) {
                WCHAR wp[MAX_PATH];
                MultiByteToWideChar(CP_ACP, 0, srcp[i], -1, wp, MAX_PATH);
                gen_data(g_buf, sz[i], (d + i) % 4, s + i);
                put_file(wp, g_buf, sz[i]);
                g_cab.h[i] = fnv(g_buf, sz[i]);
                g_cab.len[i] = sz[i];
            }
            memset(&cc, 0, sizeof(cc));
            memset(&erf, 0, sizeof(erf));
            cc.cb = 0x7FFFFFFF;
            cc.cbFolderThresh = 0x7FFFFFFF;
            cc.setID = 0x6363;
            cc.iCab = 1;
            strcpy(cc.szCabPath, g_tmpa);
            strcpy(cc.szCab, "tt63.cab");
            DeleteFileA(cabp);
            h = pFciC(&erf, fci_placed, cab_alloc, cab_free, fci_open, fci_read, fci_write, fci_close, fci_seek, fci_delete,
                      fci_tmp, &cc, NULL);
            if (h) {
                stage = 1;
                for (uint32_t i = 0; i < nf && stage; i++) {
                    char nm[16];
                    snprintf(nm, sizeof(nm), "file%u.dat", i);
                    if (!pFciA(h, srcp[i], nm, FALSE, fci_next, fci_status, fci_openinfo, (TCOMP)comp)) stage = 0;
                }
                if (stage && pFciF(h, FALSE, fci_next, fci_status)) stage = 2;
                r = pFciD(h);
            }
            g_cab.ok = stage == 2;
            g_cab.nf = nf;
            g_cab.comp = comp;
            DWORD n = get_file_a(cabp, g_buf, sizeof(g_buf));
            snprintf(val, sizeof(val), "fci:%u:%u:%u,%u,%u", nf, comp, sz[0], nf > 1 ? sz[1] : 0, nf > 2 ? sz[2] : 0);
            if (comp == 0 && n != (DWORD)-1)
                snprintf(ex, sizeof(ex), "stage=%d:oper=%d:size=%lu:h=%08X", stage, erf.erfOper, (unsigned long)n, fnv(g_buf, n));
            else
                snprintf(ex, sizeof(ex), "stage=%d:oper=%d:file=%d", stage, erf.erfOper, n != (DWORD)-1 && n > 0);
        } else if (op == 1 || op == 3) {
            FDICABINETINFO ci;
            INT_PTR hf;
            const char *p = op == 1 ? cabp : srcp[0];
            memset(&ci, 0, sizeof(ci));
            memset(&ferf, 0, sizeof(ferf));
            hf = cf_open(p, 0);
            r = hf == -1 ? -1 : pFdiI(fdi, hf, &ci);
            if (hf != -1) cf_close(hf);
            snprintf(val, sizeof(val), "iscab:%s:%u", op == 1 ? "cab" : "src", g_cab.comp);
            snprintf(ex, sizeof(ex), "oper=%d:size=%ld:fold=%u:files=%u:set=%u:icab=%u:res=%d:prev=%d:next=%d", ferf.erfOper,
                     g_cab.comp ? -1 : ci.cbCabinet, ci.cFolders, ci.cFiles, ci.setID, ci.iCabinet, ci.fReserve, ci.hasprev,
                     ci.hasnext);
        } else if (op == 2 || op == 4) {
            char name[MAX_PATH];
            int mode = 0;
            uint32_t at = 0;
            int match = 1;
            strcpy(name, "tt63.cab");
            if (op == 4) {
                DWORD n = get_file_a(cabp, g_buf, sizeof(g_buf));
                WCHAR wp[MAX_PATH];
                if (n == (DWORD)-1) n = 0;
                mode = g_cab.comp ? 1 : (int)(d & 1);
                at = n ? s % (mode ? (n < 64 ? n : 64) : n) : 0;
                if (mode) g_buf[at] ^= (unsigned char)(1u << (f & 7));
                MultiByteToWideChar(CP_ACP, 0, badp, -1, wp, MAX_PATH);
                put_file(wp, g_buf, mode ? n : at);
                strcpy(name, "tt63_bad.cab");
            }
            g_fdi_n = 0;
            g_fdi_name = 2166136261u;
            memset(&ferf, 0, sizeof(ferf));
            r = pFdiCp(fdi, name, g_tmpa, 0, fdi_notify, NULL, NULL);
            for (int i = 0; i < g_fdi_n && i < 4; i++)
                if (i >= (int)g_cab.nf || g_fdi_h[i] != g_cab.h[i] || g_fdi_len[i] != g_cab.len[i]) match = 0;
            if (g_fdi_n != (int)g_cab.nf) match = 0;
            snprintf(val, sizeof(val), "fdicopy:%s:%d:%u", op == 2 ? "cab" : "bad", mode, at);
            snprintf(ex, sizeof(ex), "oper=%d:files=%d:names=%08X:match=%d:built=%d", ferf.erfOper, g_fdi_n, g_fdi_name, match,
                     g_cab.ok);
        } else if (op == 5 || (!g_lzhave && (op == 6 || op == 7))) {
            static unsigned char out[4096];
            uint32_t ntok = f, n = szdd_build(out, ntok, s);
            OFSTRUCT of;
            char buf[1024];
            uint32_t chunk = 1 + s % 700, tot = 0, h = 2166136261u;
            int rr = 0, hd;
            g_lzhave = put_file(lzp, out, n);
            hd = pLzO(lzp, &of, OF_READ);
            if (hd >= 0) {
                while (tot <= sizeof(g_lzexp) && (rr = pLzR(hd, buf, (INT)chunk)) > 0) { h = fnv_acc(h, buf, (size_t)rr); tot += (uint32_t)rr; }
                pLzX(hd);
            }
            r = hd < 0 ? hd : 0;
            snprintf(val, sizeof(val), "lzread:%u:%u:%u", ntok, n, chunk);
            snprintf(ex, sizeof(ex), "n=%u/%u:last=%d:match=%d:h=%08X", tot, g_lzlen, rr, h == fnv(g_lzexp, g_lzlen), h);
        } else if (op == 6) {
            static const int kWh[4] = { 0, 1, 2, 3 };
            LONG offs[5];
            OFSTRUCT of;
            char buf[64];
            LONG sk = 0;
            int rr = -99, hd, match = -1;
            offs[0] = -5; offs[1] = 0; offs[2] = 10; offs[3] = (LONG)g_lzlen; offs[4] = (LONG)g_lzlen + 10;
            LONG off = d == 3 ? -(LONG)(s % 32) : offs[a % 5];
            hd = pLzO(lzp, &of, OF_READ);
            if (hd >= 0) {
                sk = pLzS(hd, off, kWh[d]);
                if (sk >= 0) {
                    rr = pLzR(hd, buf, 64);
                    if (rr >= 0 && (uint32_t)sk <= g_lzlen)
                        match = (uint32_t)rr == ((g_lzlen - (uint32_t)sk) < 64 ? g_lzlen - (uint32_t)sk : 64) &&
                                !memcmp(buf, g_lzexp + sk, (size_t)rr);
                }
                pLzX(hd);
            }
            r = hd < 0 ? hd : 0;
            snprintf(val, sizeof(val), "lzseek:%ld:%d", off, kWh[d]);
            snprintf(ex, sizeof(ex), "seek=%ld:read=%d:match=%d", sk, rr, match);
        } else if (op == 7) {
            OFSTRUCT o1, o2;
            int hs, hd2 = -99;
            LONG cp = -99;
            DWORD n = 0;
            char op8[MAX_PATH];
            hs = pLzO(lzp, &o1, OF_READ);
            if (hs >= 0) {
                hd2 = pLzO(lzo, &o2, OF_CREATE);
                if (hd2 >= 0) { cp = pLzC(hs, hd2); pLzX(hd2); }
                pLzX(hs);
            }
            WideCharToMultiByte(CP_ACP, 0, lzo, -1, op8, MAX_PATH, NULL, NULL);
            n = get_file_a(op8, g_buf, sizeof(g_buf));
            DeleteFileW(lzo);
            r = hs < 0 ? hs : 0;
            snprintf(val, sizeof(val), "lzcopy:%u", g_lzlen);
            snprintf(ex, sizeof(ex), "dst=%d:copy=%ld:n=%ld:match=%d", hd2 >= 0 ? 0 : hd2, cp, n == (DWORD)-1 ? -1L : (long)n,
                     n == g_lzlen && !memcmp(g_buf, g_lzexp, g_lzlen));
        } else {
            OFSTRUCT of;
            char buf[512];
            uint32_t n = s % 3000, tot = 0, h = 2166136261u;
            int hd, rr = 0, hm;
            LONG end = -99;
            DWORD gm;
            gen_data(g_buf, n, 1 + (d & 1), s);
            put_file(plp, g_buf, n);
            hd = pLzO(plp, &of, OF_READ);
            if (hd >= 0) {
                end = pLzS(hd, 0, 2);
                pLzS(hd, 0, 0);
                while (tot <= n && (rr = pLzR(hd, buf, (INT)sizeof(buf))) > 0) { h = fnv_acc(h, buf, (size_t)rr); tot += (uint32_t)rr; }
                pLzX(hd);
            }
            DeleteFileW(nop);
            SetLastError(0);
            hm = pLzO(nop, &of, OF_READ);
            gm = GetLastError();
            if (hm >= 0) pLzX(hm);
            r = hd < 0 ? hd : 0;
            snprintf(val, sizeof(val), "lzplain:%u", n);
            snprintf(ex, sizeof(ex), "end=%ld:n=%u:match=%d:missing=%d/%lu", end, tot, h == fnv(g_buf, n), hm, (unsigned long)gm);
        }
        snprintf(e, sizeof(e), "%ld", r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (fdi) pFdiD(fdi);
    DeleteFileA(cabp);
    DeleteFileA(badp);
    for (int i = 0; i < 3; i++) DeleteFileA(srcp[i]);
    for (int i = 0; i < 32; i++) { char n[MAX_PATH], t[32]; snprintf(t, sizeof(t), "tt63_fci%02d.tmp", i); tpa(n, t); DeleteFileA(n); }
    DeleteFileW(lzp);
    DeleteFileW(lzo);
    DeleteFileW(plp);
}

/* =========================================================================
 * DOMAIN 3: setupapi.dll INF parsing, disk-space lists and file queues (200 steps)
 * ========================================================================= */
typedef struct { PVOID Inf, CurrentInf; UINT Section, Line; } SW_INFCTX;
typedef HANDLE (WINAPI *PFN_SOpen)(PCWSTR, PCWSTR, DWORD, PUINT);
typedef void   (WINAPI *PFN_SClose)(HANDLE);
typedef BOOL   (WINAPI *PFN_SFirst)(HANDLE, PCWSTR, PCWSTR, SW_INFCTX *);
typedef BOOL   (WINAPI *PFN_SNext)(SW_INFCTX *, SW_INFCTX *);
typedef DWORD  (WINAPI *PFN_SCount)(SW_INFCTX *);
typedef BOOL   (WINAPI *PFN_SStr)(SW_INFCTX *, DWORD, PWSTR, DWORD, PDWORD);
typedef BOOL   (WINAPI *PFN_SInt)(SW_INFCTX *, DWORD, PINT);
typedef LONG   (WINAPI *PFN_SLines)(HANDLE, PCWSTR);
typedef HANDLE (WINAPI *PFN_DCreate)(PVOID, DWORD, UINT);
typedef BOOL   (WINAPI *PFN_DAdd)(HANDLE, PCWSTR, LONGLONG, UINT, PVOID, UINT);
typedef BOOL   (WINAPI *PFN_DQuery)(HANDLE, PCWSTR, LONGLONG *, PVOID, UINT);
typedef BOOL   (WINAPI *PFN_DDestroy)(HANDLE);
typedef HANDLE (WINAPI *PFN_QOpen)(void);
typedef BOOL   (WINAPI *PFN_QCopy)(HANDLE, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
typedef BOOL   (WINAPI *PFN_QCount)(HANDLE, UINT, PUINT);
typedef BOOL   (WINAPI *PFN_QClose)(HANDLE);

static const char kInf[] =
    "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=TTSweep\r\n\r\n"
    "[Strings]\r\nName=\"Titania\"\r\nNum=42\r\n\r\n"
    "[SecA]\r\nkey1=1,2,3\r\nkey2=\"quoted, value\",%Name%\r\nkey3=0x10,-5,abc,,\"x\"\r\nkey3=dup\r\n,empty_key\r\n"
    "LastKey=%Num%\r\nSpaced Key = spaced value ; comment\r\n\r\n"
    "[SecB]\r\nplain line one\r\n\"a\",\"b\"\r\nline\\\r\ncontinued\r\n\r\n"
    "[Empty]\r\n\r\n[secA]\r\nmerged=1\r\n";

static int inf_ok(HANDLE h) { return h && h != INVALID_HANDLE_VALUE; }

static void fuzz_setup_cfg(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    PFN_SOpen pOpen = (PFN_SOpen)gp(m, "SetupOpenInfFileW");
    PFN_SClose pClose = (PFN_SClose)gp(m, "SetupCloseInfFile");
    PFN_SFirst pFirst = (PFN_SFirst)gp(m, "SetupFindFirstLineW");
    PFN_SNext pNext = (PFN_SNext)gp(m, "SetupFindNextLine");
    PFN_SCount pCount = (PFN_SCount)gp(m, "SetupGetFieldCount");
    PFN_SStr pStr = (PFN_SStr)gp(m, "SetupGetStringFieldW");
    PFN_SInt pInt = (PFN_SInt)gp(m, "SetupGetIntField");
    PFN_SLines pLines = (PFN_SLines)gp(m, "SetupGetLineCountW");
    PFN_DCreate pDC = (PFN_DCreate)gp(m, "SetupCreateDiskSpaceListW");
    PFN_DAdd pDA = (PFN_DAdd)gp(m, "SetupAddToDiskSpaceListW");
    PFN_DQuery pDQ = (PFN_DQuery)gp(m, "SetupQuerySpaceRequiredOnDriveW");
    PFN_DDestroy pDD = (PFN_DDestroy)gp(m, "SetupDestroyDiskSpaceList");
    PFN_QOpen pQO = (PFN_QOpen)gp(m, "SetupOpenFileQueue");
    PFN_QCopy pQC = (PFN_QCopy)gp(m, "SetupQueueCopyW");
    PFN_QCount pQN = (PFN_QCount)gp(m, "SetupGetFileQueueCount");
    PFN_QClose pQX = (PFN_QClose)gp(m, "SetupCloseFileQueue");
    int ok = pOpen && pClose && pFirst && pNext && pCount && pStr && pInt && pLines && pDC && pDA && pDQ && pDD && pQO &&
             pQC && pQN && pQX;
    static const WCHAR *const kSec[7] = { L"SecA", L"secb", L"Strings", L"Version", L"Empty", L"NoSuch", L"" };
    static const WCHAR *const kKey[7] = { NULL, L"key1", L"KEY3", L"LastKey", L"Spaced Key", L"nokey", L"merged" };
    WCHAR path[MAX_PATH], miss[MAX_PATH];
    /* State that changes inside a step is static so the MinGW longjmp guard cannot clobber it. */
    static HANDLE hinf, hds, q;
    static LONGLONG dsz[4];
    hinf = INVALID_HANDLE_VALUE;
    hds = q = NULL;
    tpw(path, L"tt63_cfg.inf");
    tpw(miss, L"tt63_missing.inf");
    put_file(path, kInf, (DWORD)(sizeof(kInf) - 1));
    if (ok) hinf = pOpen(path, NULL, 2 /* INF_STYLE_WIN4 */, NULL);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.setup_cfg.%03d", step);
        reseed(0x5345545550363333ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(8);
        uint32_t a = rng_u32(7);
        uint32_t b = rng_u32(7);
        uint32_t c = rng_u32(8);
        uint32_t d = rng_u32(5);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        SW_INFCTX ctx;
        BOOL r = TRUE;
        DWORD gle = 0;
        memset(&ctx, 0, sizeof(ctx));
        snprintf(ex, sizeof(ex), "-");
        if (op >= 1 && op <= 4 && !inf_ok(hinf)) op = 0;

        if (op == 0) {
            static const DWORD kSty[4] = { 1, 2, 3, 0x40 };
            UINT line = 0xABCD;
            HANDLE h;
            int miss_ = c == 0;
            if (!miss_ && inf_ok(hinf)) { pClose(hinf); hinf = INVALID_HANDLE_VALUE; }
            SetLastError(0);
            h = pOpen(miss_ ? miss : path, NULL, kSty[d % 4], &line);
            gle = GetLastError();
            r = inf_ok(h);
            if (miss_) { if (r) pClose(h); }
            else hinf = h;
            snprintf(val, sizeof(val), "open:%d:%lu", miss_, (unsigned long)kSty[d % 4]);
            snprintf(ex, sizeof(ex), "line=%u", r ? 0 : line);
        } else if (op == 1) {
            uint32_t h = 2166136261u;
            DWORD cnt = 0;
            SetLastError(0);
            r = pFirst(hinf, kSec[a], kKey[b], &ctx);
            gle = GetLastError();
            if (r) {
                cnt = pCount(&ctx);
                for (DWORD i = 0; i <= cnt && i < 8; i++) {
                    WCHAR s[128];
                    DWORD req = 0;
                    BOOL g = pStr(&ctx, i, s, 128, &req);
                    h = fnv_acc(h, &g, sizeof(g));
                    if (g) h = fnv_acc(h, s, req * sizeof(WCHAR));
                }
            }
            snprintf(val, sizeof(val), "find:%u:%u", a, b);
            snprintf(ex, sizeof(ex), "cnt=%lu:h=%08X", (unsigned long)cnt, h);
        } else if (op == 2) {
            int n = 0;
            BOOL nx = FALSE;
            DWORD g2 = 0;
            LONG lc;
            SetLastError(0);
            r = pFirst(hinf, kSec[a], NULL, &ctx);
            gle = GetLastError();
            if (r) {
                n = 1;
                while (n < 64) {
                    SetLastError(0);
                    nx = pNext(&ctx, &ctx);
                    g2 = GetLastError();
                    if (!nx) break;
                    n++;
                }
            }
            SetLastError(0);
            lc = pLines(hinf, kSec[a]);
            snprintf(val, sizeof(val), "iter:%u", a);
            snprintf(ex, sizeof(ex), "n=%d:endgle=%lX:lines=%ld:lgle=%lX", n, (unsigned long)g2, lc, (unsigned long)GetLastError());
        } else if (op == 3 || op == 4) {
            static const DWORD kBs[4] = { 0, 1, 4, 128 };
            uint32_t ls = c % 3;
            static const WCHAR *const kLk[3] = { L"key2", L"key3", L"key1" };
            r = pFirst(hinf, L"SecA", kLk[ls], &ctx);
            if (!r) { gle = GetLastError(); snprintf(val, sizeof(val), "field:noline:%u", ls); }
            else if (op == 3) {
                WCHAR s[128];
                DWORD req = 0xABCD, bs = kBs[d % 4];
                SetLastError(0);
                r = pStr(&ctx, a, bs ? s : NULL, bs, &req);
                gle = GetLastError();
                snprintf(val, sizeof(val), "strfield:%u:%u:%lu", ls, a, (unsigned long)bs);
                snprintf(ex, sizeof(ex), "req=%lu:h=%08X", (unsigned long)req, (r && bs && req <= bs) ? fnv(s, req * sizeof(WCHAR)) : 0);
            } else {
                INT v = 0x5A5A;
                SetLastError(0);
                r = pInt(&ctx, a, &v);
                gle = GetLastError();
                snprintf(val, sizeof(val), "intfield:%u:%u", ls, a);
                snprintf(ex, sizeof(ex), "v=%d", v);
            }
        } else if (op == 5) {
            static const LONGLONG kSz[4] = { 0, 1, 4097, 1000000 };
            static const WCHAR *const kTgt[4] = { L"C:\\TT63NoSuchDir\\f0.bin", L"C:\\TT63NoSuchDir\\f1.bin",
                                                  L"C:\\TT63NoSuchDir\\sub\\f2.bin", L"C:\\TT63NoSuchDir\\F0.BIN" };
            static const WCHAR *const kDrv[4] = { L"C:", L"Q:", L"C:\\", L"" };
            LONGLONG sp = -1, sum = 0;
            uint32_t sub = d;
            if (!hds && sub != 0 && sub != 4) sub = 0;
            SetLastError(0);
            if (sub == 0) {
                static const DWORD kFl[3] = { 0, 1, 0x10 };
                HANDLE nh;
                if (hds) pDD(hds);
                memset(dsz, 0, sizeof(dsz));
                nh = pDC(NULL, 0, kFl[a % 3]);
                gle = GetLastError();
                r = nh != NULL;
                hds = nh;
                snprintf(val, sizeof(val), "dsl:create:%lu", (unsigned long)kFl[a % 3]);
            } else if (sub == 1 || sub == 2) {
                UINT opn = sub == 1 ? 0 /* FILEOP_COPY */ : 2 /* FILEOP_DELETE */;
                r = pDA(hds, kTgt[c % 4], kSz[a % 4], opn, b == 0 ? (PVOID)kSz : NULL, 0);
                gle = GetLastError();
                if (r && b != 0) dsz[c % 4 == 3 ? 0 : c % 4] = opn == 0 ? kSz[a % 4] : 0;
                snprintf(val, sizeof(val), "dsl:add:%u:%u:%u:%d", opn, c % 4, a % 4, b == 0);
            } else if (sub == 3) {
                for (int i = 0; i < 4; i++) sum += dsz[i];
                r = pDQ(hds, kDrv[c % 4], &sp, NULL, 0);
                gle = GetLastError();
                snprintf(val, sizeof(val), "dsl:query:%u", c % 4);
                snprintf(ex, sizeof(ex), "ge=%d:near=%d", r ? sp >= sum : -1, r ? sp - sum <= 4 * 65536 : -1);
            } else {
                r = pDD(hds);
                gle = GetLastError();
                hds = NULL;
                BOOL rn = pDD(NULL);
                snprintf(val, sizeof(val), "dsl:destroy");
                snprintf(ex, sizeof(ex), "null=%d:%lX", rn, (unsigned long)GetLastError());
            }
        } else if (op == 6) {
            static const WCHAR *const kFn[6] = { L"a.dll", L"b.sys", L"A.DLL", L"dir\\c.inf", L"d e.txt", NULL };
            static const WCHAR *const kTd[3] = { L"C:\\TT63Dst", L"C:\\TT63Dst\\Sub", L"C:\\tt63dst" };
            static const UINT kOp[4] = { 0, 1, 2, 7 };
            uint32_t sub = d % 4;
            if (!q && sub != 0) sub = 0;
            SetLastError(0);
            if (sub == 0) {
                if (q) pQX(q);
                q = pQO();
                gle = GetLastError();
                r = q && q != INVALID_HANDLE_VALUE;
                if (!r) q = NULL;
                snprintf(val, sizeof(val), "queue:open");
            } else if (sub == 1 || sub == 2) {
                r = pQC(q, L"C:\\TT63Src", NULL, kFn[a % 6], L"desc", NULL, kTd[c % 3], NULL, b == 0 ? 0x8u : 0u);
                gle = GetLastError();
                snprintf(val, sizeof(val), "queue:copy:%u:%u:%d", a % 6, c % 3, b == 0);
            } else {
                UINT cnt = 0xABCD;
                r = pQN(q, kOp[a % 4], &cnt);
                gle = GetLastError();
                snprintf(val, sizeof(val), "queue:count:%u", kOp[a % 4]);
                snprintf(ex, sizeof(ex), "cnt=%u", cnt);
            }
            if (sub == 2 && c == 7) {
                BOOL x = pQX(q);
                q = NULL;
                snprintf(ex, sizeof(ex), "closed=%d", x);
            }
        } else {
            LONG lc = 0;
            UINT line = 0;
            SetLastError(0);
            if (d == 0) lc = pLines(hinf, L"NoSuch");
            else if (d == 1) { r = inf_ok(hinf) && pFirst(hinf, L"SecA", L"nokey", &ctx); }
            else if (d == 2) { HANDLE h = pOpen(L"", NULL, 2, &line); r = inf_ok(h); if (r) pClose(h); }
            else if (d == 3) lc = pLines(hinf, L"Empty");
            else lc = pLines(hinf, L"SECA");
            gle = GetLastError();
            snprintf(val, sizeof(val), "misc:%u", d);
            snprintf(ex, sizeof(ex), "lc=%ld:line=%u", lc, line);
        }
        snprintf(e, sizeof(e), "%lX", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%d", r ? 1 : 0);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (ok) {
        if (inf_ok(hinf)) pClose(hinf);
        if (hds) pDD(hds);
        if (q) pQX(q);
    }
    DeleteFileW(path);
}

/* =========================================================================
 * DOMAIN 4: dbghelp.dll image helpers / undecorator / symbols + version.dll (200 steps)
 * ========================================================================= */
typedef PIMAGE_NT_HEADERS (WINAPI *PFN_NtHdr)(PVOID);
typedef PVOID (WINAPI *PFN_RvaToVa)(PIMAGE_NT_HEADERS, PVOID, ULONG, PIMAGE_SECTION_HEADER *);
typedef PVOID (WINAPI *PFN_DirData)(PVOID, BOOLEAN, USHORT, PULONG);
typedef PVOID (WINAPI *PFN_DirDataEx)(PVOID, BOOLEAN, USHORT, PULONG, PIMAGE_SECTION_HEADER *);
typedef DWORD (WINAPI *PFN_Undec)(PCSTR, PSTR, DWORD, DWORD);
typedef DWORD (WINAPI *PFN_MapCk)(PCWSTR, PDWORD, PDWORD);
typedef BOOL  (WINAPI *PFN_SymInit)(HANDLE, PCSTR, BOOL);
typedef BOOL  (WINAPI *PFN_SymClean)(HANDLE);
typedef DWORD (WINAPI *PFN_SymSet)(DWORD);
typedef DWORD (WINAPI *PFN_SymGet)(void);
typedef DWORD (WINAPI *PFN_VerSize)(LPCWSTR, LPDWORD);
typedef BOOL  (WINAPI *PFN_VerInfo)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef BOOL  (WINAPI *PFN_VerQuery)(LPCVOID, LPCWSTR, LPVOID *, PUINT);

static const char *const kMangled[20] = {
    "?f@@YAXXZ", "?g@@YAHH@Z", "??0Foo@@QEAA@XZ", "??1Foo@@UEAA@XZ", "?bar@Foo@@QEAAHPEBD@Z", "??2@YAPEAX_K@Z",
    "??3@YAXPEAX@Z", "?x@@3HA", "?s@Foo@@2PEAHEA", "??_7Foo@@6B@", "?h@ns@@YAXV?$vector@HV?$allocator@H@std@@@std@@@Z",
    "??$max@H@std@@YAAEBHAEBH0@Z", "?cb@@YGXXZ", "?f2@@YAXP6AHH@Z@Z", "??_GFoo@@UEAAPEAXI@Z", "?op@@YA?AUS@@AEBU1@@Z",
    "??HFoo@@QEBA?AV0@AEBV0@@Z", "?v@@YAXHZZ", "_not_mangled", "?bad@@"
};

/* Classifies a returned pointer against the image and file-layout models of the own module. */
static int dir_class(const unsigned char *base, PIMAGE_NT_HEADERS nt, const void *p, DWORD rva)
{
    PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
    if (!p) return 0;
    if ((const unsigned char *)p == base + rva) return 1;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (rva >= sh[i].VirtualAddress && rva < sh[i].VirtualAddress + sh[i].SizeOfRawData)
            return (const unsigned char *)p == base + sh[i].PointerToRawData + (rva - sh[i].VirtualAddress) ? 2 : 3;
    return 3;
}

static int sec_class(PIMAGE_NT_HEADERS nt, PIMAGE_SECTION_HEADER s, DWORD rva)
{
    PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
    if (!s) return 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (s == &sh[i]) {
            DWORD span = sh[i].Misc.VirtualSize > sh[i].SizeOfRawData ? sh[i].Misc.VirtualSize : sh[i].SizeOfRawData;
            return rva >= sh[i].VirtualAddress && rva - sh[i].VirtualAddress < span ? 1 : 2;
        }
    return 3;
}

static void fuzz_dbg_ver(void)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    HMODULE vm = LoadLibraryA("version.dll");
    PFN_NtHdr pNt = (PFN_NtHdr)gp(m, "ImageNtHeader");
    PFN_RvaToVa pRva = (PFN_RvaToVa)gp(m, "ImageRvaToVa");
    PFN_DirData pDir = (PFN_DirData)gp(m, "ImageDirectoryEntryToData");
    PFN_DirDataEx pDirEx = (PFN_DirDataEx)gp(m, "ImageDirectoryEntryToDataEx");
    PFN_Undec pUnd = (PFN_Undec)gp(m, "UnDecorateSymbolName");
    PFN_MapCk pCk = (PFN_MapCk)gp(m, "MapFileAndCheckSumW");
    PFN_SymInit pSI = (PFN_SymInit)gp(m, "SymInitialize");
    PFN_SymClean pSC = (PFN_SymClean)gp(m, "SymCleanup");
    PFN_SymSet pSS = (PFN_SymSet)gp(m, "SymSetOptions");
    PFN_SymGet pSG = (PFN_SymGet)gp(m, "SymGetOptions");
    PFN_VerSize pVS = (PFN_VerSize)gp(vm, "GetFileVersionInfoSizeW");
    PFN_VerInfo pVI = (PFN_VerInfo)gp(vm, "GetFileVersionInfoW");
    PFN_VerQuery pVQ = (PFN_VerQuery)gp(vm, "VerQueryValueW");
    if (!pCk) pCk = (PFN_MapCk)gp(ih, "MapFileAndCheckSumW"); /* dbghelp does not export it on every Windows build */
    int okd = pNt && pRva && pDir && pDirEx && pUnd && pCk && pSI && pSC && pSS && pSG;
    int okv = pVS && pVI && pVQ;
    unsigned char *base = (unsigned char *)GetModuleHandleW(NULL);
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
    PIMAGE_SECTION_HEADER sh = IMAGE_FIRST_SECTION(nt);
    WORD nsec = nt->FileHeader.NumberOfSections;
    DWORD ndir = nt->OptionalHeader.NumberOfRvaAndSizes;
    WCHAR self[MAX_PATH], txt[MAX_PATH];
    static unsigned char notpe[512];
    DWORD opt0 = pSG ? pSG() : 0;
    static int inited;
    unsigned char *vbuf = NULL;
    DWORD vsz = 0, dummy = 0;
    static WORD tr[2];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) self[0] = 0;
    tpw(txt, L"tt63_ck.txt");
    {
        unsigned char t[100];
        for (int i = 0; i < 100; i++) t[i] = (unsigned char)(i * 7 + 3);
        put_file(txt, t, sizeof(t));
    }
    notpe[0] = 'M'; notpe[1] = 'Z';
    notpe[0x3C] = 0x40;
    memcpy(notpe + 0x40, "XX\0\0", 4);
    if (okv && (vsz = pVS(L"kernel32.dll", &dummy)) != 0 && (vbuf = (unsigned char *)malloc(vsz)) != NULL) {
        void *p = NULL;
        UINT l = 0;
        if (!pVI(L"kernel32.dll", 0, vsz, vbuf)) { free(vbuf); vbuf = NULL; }
        else if (pVQ(vbuf, L"\\VarFileInfo\\Translation", &p, &l) && l >= 4) memcpy(tr, p, 4);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.dbg_ver.%03d", step);
        reseed(0x4442475645523634ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(20);
        uint32_t b = rng_u32(6);
        uint32_t c = rng_u32(64);
        uint32_t d = rng_u32(4);
        if ((op < 8 && !okd) || (op >= 8 && !okv)) { emit(k, "noapi", "0", "-"); continue; }
        DWORD gle = 0;
        long r = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            PIMAGE_NT_HEADERS h;
            SetLastError(0);
            h = pNt(d == 0 ? (PVOID)notpe : (PVOID)base);
            gle = GetLastError();
            r = h != NULL;
            snprintf(val, sizeof(val), "nthdr:%s", d == 0 ? "notpe" : "self");
            if (h) snprintf(ex, sizeof(ex), "same=%d:sig=%08lX", h == nt, (unsigned long)h->Signature);
        } else if (op == 1) {
            uint32_t si = a % (nsec + 1u);
            DWORD rva, off = 0;
            PIMAGE_SECTION_HEADER last = NULL;
            PVOID p;
            if (si < nsec) {
                off = sh[si].SizeOfRawData ? c % (sh[si].SizeOfRawData < 64 ? sh[si].SizeOfRawData : 64) : 0;
                rva = sh[si].VirtualAddress + off;
            } else rva = nt->OptionalHeader.SizeOfImage + 0x1000 + c;
            SetLastError(0);
            p = pRva(nt, base, rva, &last);
            gle = GetLastError();
            r = p != NULL;
            snprintf(val, sizeof(val), "rva2va:%s:%lu", si < nsec ? "sec" : "beyond", (unsigned long)off);
            snprintf(ex, sizeof(ex), "raw=%d:last=%d", si < nsec && sh[si].SizeOfRawData ? (unsigned char *)p == base + sh[si].PointerToRawData + off : -1,
                     last ? (si < nsec ? last == &sh[si] : 2) : 0);
        } else if (op == 2 || op == 3) {
            USHORT dir = (USHORT)(b < 5 ? a % 18 : 0xFFFF);
            BOOLEAN img = (BOOLEAN)(d & 1);
            ULONG size = 0xABCD;
            PIMAGE_SECTION_HEADER s = NULL;
            DWORD drva = dir < ndir && dir < 16 ? nt->OptionalHeader.DataDirectory[dir].VirtualAddress : 0;
            DWORD dsize = dir < ndir && dir < 16 ? nt->OptionalHeader.DataDirectory[dir].Size : 0;
            PVOID p;
            SetLastError(0);
            p = op == 2 ? pDir(base, img, dir, &size) : pDirEx(base, img, dir, &size, &s);
            gle = GetLastError();
            r = dir_class(base, nt, p, drva);
            snprintf(val, sizeof(val), "%s:%u:%d:%d", op == 2 ? "dirdata" : "dirdataex", dir, img, drva != 0);
            snprintf(ex, sizeof(ex), "size=%d:sec=%d", p ? size == dsize : (int)(size == 0xABCD), op == 3 ? sec_class(nt, s, drva) : -1);
        } else if (op == 4) {
            static const DWORD kFl[6] = { 0, 0x1000, 0x2, 0x84, 0x800, 0x2000 };
            static const DWORD kBs[3] = { 4, 16, 512 };
            char buf[512];
            DWORD bs = kBs[d % 3];
            memset(buf, 0x5A, sizeof(buf));
            SetLastError(0);
            r = (long)pUnd(kMangled[a], buf, bs, kFl[b]);
            gle = GetLastError();
            snprintf(val, sizeof(val), "undec:%u:%lX:%lu", a, (unsigned long)kFl[b], (unsigned long)bs);
            snprintf(ex, sizeof(ex), "h=%08X", r > 0 ? fnv(buf, strnlen(buf, bs)) : 0);
        } else if (op == 5) {
            static const WCHAR *const kMiss = L"Z:\\tt63\\no\\such.exe";
            DWORD hs = 0xABCD, cs = 0xABCD;
            const WCHAR *p = d == 0 ? kMiss : d == 1 ? txt : d == 2 ? g_tmpw : self;
            SetLastError(0);
            r = (long)pCk(p, &hs, &cs);
            gle = GetLastError();
            snprintf(val, sizeof(val), "checksum:%u", d);
            if (d == 3) snprintf(ex, sizeof(ex), "hdr=%d:calc=%d", hs == nt->OptionalHeader.CheckSum, cs != 0 && cs != 0xABCD);
            else snprintf(ex, sizeof(ex), "hdr=%lX:calc=%lX", (unsigned long)hs, (unsigned long)cs);
        } else if (op == 6) {
            static const DWORD kOpt[5] = { 0, 0x6, 0x10, 0x80000000u, 0x12 };
            DWORD s = pSS(kOpt[b % 5]);
            DWORD g = pSG();
            r = (long)(s == g);
            snprintf(val, sizeof(val), "symopt:%lX", (unsigned long)kOpt[b % 5]);
            snprintf(ex, sizeof(ex), "set=%lX:get=%lX", (unsigned long)s, (unsigned long)g);
        } else if (op == 7) {
            SetLastError(0);
            if (d < 2) { r = pSI(GetCurrentProcess(), ".", FALSE); if (r) inited++; }
            else if (d == 2) { r = pSC(GetCurrentProcess()); if (r && inited) inited--; }
            else { r = pSI(NULL, ".", FALSE); if (r) pSC(NULL); }
            gle = GetLastError();
            snprintf(val, sizeof(val), "sym:%u", d);
            snprintf(ex, sizeof(ex), "inited=%d", inited > 0);
        } else if (op == 8) {
            DWORD h = 0xABCD, sz;
            const WCHAR *f = d == 0 ? L"kernel32.dll" : d == 1 ? self : d == 2 ? L"tt63_nope_xyz.dll" : L"kernel32.dll";
            SetLastError(0);
            sz = pVS(f, &h);
            gle = GetLastError();
            r = sz != 0;
            snprintf(val, sizeof(val), "verinfo:%u", d);
            if (sz && d == 3) {
                unsigned char small_buf[16];
                BOOL vi = pVI(f, 0, sizeof(small_buf), small_buf);
                snprintf(ex, sizeof(ex), "small=%d:%lX", vi, (unsigned long)GetLastError());
            } else if (sz) {
                unsigned char *buf = (unsigned char *)malloc(sz);
                VS_FIXEDFILEINFO *fi = NULL;
                UINT l = 0;
                BOOL vi = buf && pVI(f, 0, sz, buf);
                BOOL vq = vi && pVQ(buf, c & 1 ? L"\\" : L"", (LPVOID *)&fi, &l);
                snprintf(ex, sizeof(ex), "info=%d:root=%d:len=%u:sig=%08lX:struc=%08lX", vi, vq, l,
                         vq && fi ? (unsigned long)fi->dwSignature : 0UL, vq && fi ? (unsigned long)fi->dwStrucVersion : 0UL);
                free(buf);
            }
        } else {
            WCHAR sub[96];
            void *p = NULL;
            UINT l = 0xABCD;
            if (!vbuf) { emit(k, "noverbuf", "0", "-"); continue; }
            if (d == 0 && b < 3) wfmt(sub, 96, L"\\VarFileInfo\\Translation");
            else if (d == 0) wfmt(sub, 96, L"\\VarFileInfo\\NoSuch");
            else if (d == 1) wfmt(sub, 96, L"\\StringFileInfo\\%04x%04x\\%ls", tr[0], tr[1], b < 3 ? L"CompanyName" : L"NoSuchKeyTT");
            else if (d == 2) wfmt(sub, 96, b < 3 ? L"\\NoSuchBlock" : L"\\StringFileInfo\\FFFFFFFF\\CompanyName");
            else wfmt(sub, 96, b < 2 ? L"\\\\" : b < 4 ? L"\\StringFileInfo" : L"\\VarFileInfo");
            SetLastError(0);
            r = pVQ(vbuf, sub, &p, &l);
            gle = GetLastError();
            snprintf(val, sizeof(val), "verquery:%u:%u", d, b);
            snprintf(ex, sizeof(ex), "len=%s:p=%d", !r ? "-" : l == 0 ? "0" : d == 0 ? (l % 4 == 0 ? "4n" : "odd") : "pos", p != NULL);
        }
        snprintf(e, sizeof(e), "%lX", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (okd) {
        while (inited-- > 0) pSC(GetCurrentProcess());
        pSS(opt0);
    }
    free(vbuf);
    DeleteFileW(txt);
}

/* =========================================================================
 * DOMAIN 5: pdh.dll paths/queries + advapi32 event log & credentials (200 steps)
 * ========================================================================= */
typedef struct {
    LPWSTR szMachineName, szObjectName, szInstanceName, szParentInstance;
    DWORD dwInstanceIndex;
    LPWSTR szCounterName;
} SW_PDH_ELEM;
typedef struct { DWORD CStatus; DWORD pad; union { LONG l; double d; LONGLONG ll; } v; } SW_PDH_FMT;
typedef struct {
    DWORD Flags, Type;
    LPWSTR TargetName, Comment;
    FILETIME LastWritten;
    DWORD CredentialBlobSize;
    LPBYTE CredentialBlob;
    DWORD Persist, AttributeCount;
    PVOID Attributes;
    LPWSTR TargetAlias, UserName;
} SW_CREDW;
typedef LONG (WINAPI *PFN_POpen)(LPCWSTR, DWORD_PTR, HANDLE *);
typedef LONG (WINAPI *PFN_PClose)(HANDLE);
typedef LONG (WINAPI *PFN_PValid)(LPCWSTR);
typedef LONG (WINAPI *PFN_PParse)(LPCWSTR, SW_PDH_ELEM *, LPDWORD, DWORD);
typedef LONG (WINAPI *PFN_PMake)(SW_PDH_ELEM *, LPWSTR, LPDWORD, DWORD);
typedef LONG (WINAPI *PFN_PLookup)(LPCWSTR, DWORD, LPWSTR, LPDWORD);
typedef LONG (WINAPI *PFN_PFmt)(HANDLE, DWORD, LPDWORD, SW_PDH_FMT *);
typedef LONG (WINAPI *PFN_PAdd)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
typedef HANDLE (WINAPI *PFN_EvReg)(LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *PFN_EvH)(HANDLE);
typedef HANDLE (WINAPI *PFN_EvOpen)(LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *PFN_CWrite)(SW_CREDW *, DWORD);
typedef BOOL (WINAPI *PFN_CRead)(LPCWSTR, DWORD, DWORD, SW_CREDW **);
typedef BOOL (WINAPI *PFN_CEnum)(LPCWSTR, DWORD, DWORD *, SW_CREDW ***);
typedef BOOL (WINAPI *PFN_CDel)(LPCWSTR, DWORD, DWORD);
typedef void (WINAPI *PFN_CFree)(PVOID);

static const WCHAR *const kPdhPath[11] = {
    L"\\Processor(_Total)\\% Processor Time", L"\\Memory\\Available Bytes", L"\\System\\Processes",
    L"\\Process(svchost#2)\\Handle Count", L"\\Thread(app/3#1)\\Context Switches/sec", L"\\LogicalDisk(C:)\\% Free Space",
    L"\\NoSuchObjectTT\\NoCounter", L"Processor\\% Processor Time", L"\\Processor(_Total", L"", L"\\Processor(*)\\*"
};
static const WCHAR *const kCred[5] = { L"TitaniaSweep63_A", L"TitaniaSweep63_B", L"TitaniaSweep63_C", L"TitaniaSweep63_D",
                                       L"TitaniaSweep63_E" };

static uint32_t pdh_elem_hash(const SW_PDH_ELEM *e)
{
    uint32_t h[6] = { (uint32_t)(e->szMachineName != NULL && e->szMachineName[0] != 0), fnv_ws(e->szObjectName),
                      fnv_ws(e->szInstanceName), fnv_ws(e->szParentInstance), e->dwInstanceIndex, fnv_ws(e->szCounterName) };
    return fnv(h, sizeof(h));
}

static void fuzz_pdh_ev(void)
{
    HMODULE pm = LoadLibraryA("pdh.dll");
    HMODULE am = LoadLibraryA("advapi32.dll");
    PFN_POpen pOpen = (PFN_POpen)gp(pm, "PdhOpenQueryW");
    PFN_PClose pClose = (PFN_PClose)gp(pm, "PdhCloseQuery");
    PFN_PValid pValid = (PFN_PValid)gp(pm, "PdhValidatePathW");
    PFN_PParse pParse = (PFN_PParse)gp(pm, "PdhParseCounterPathW");
    PFN_PMake pMake = (PFN_PMake)gp(pm, "PdhMakeCounterPathW");
    PFN_PLookup pLook = (PFN_PLookup)gp(pm, "PdhLookupPerfNameByIndexW");
    PFN_PFmt pFmt = (PFN_PFmt)gp(pm, "PdhGetFormattedCounterValue");
    PFN_PAdd pAdd = (PFN_PAdd)gp(pm, "PdhAddEnglishCounterW");
    PFN_EvReg pReg = (PFN_EvReg)gp(am, "RegisterEventSourceW");
    PFN_EvH pDereg = (PFN_EvH)gp(am, "DeregisterEventSource");
    PFN_EvOpen pEvO = (PFN_EvOpen)gp(am, "OpenEventLogW");
    PFN_EvH pEvC = (PFN_EvH)gp(am, "CloseEventLog");
    PFN_CWrite pCW = (PFN_CWrite)gp(am, "CredWriteW");
    PFN_CRead pCR = (PFN_CRead)gp(am, "CredReadW");
    PFN_CEnum pCE = (PFN_CEnum)gp(am, "CredEnumerateW");
    PFN_CDel pCD = (PFN_CDel)gp(am, "CredDeleteW");
    PFN_CFree pCF = (PFN_CFree)gp(am, "CredFree");
    if (!pAdd) pAdd = (PFN_PAdd)gp(pm, "PdhAddCounterW");
    int okp = pOpen && pClose && pValid && pParse && pMake && pLook && pFmt && pAdd;
    int oke = pReg && pDereg && pEvO && pEvC;
    int okc = pCW && pCR && pCE && pCD && pCF;
    static HANDLE q, ctr;
    if (okc) for (int i = 0; i < 5; i++) pCD(kCred[i], 1, 0);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.pdh_ev.%03d", step);
        reseed(0x5044484556363335ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(11);
        uint32_t b = rng_u32(6);
        uint32_t c = rng_u32(5);
        uint32_t d = rng_u32(4);
        if ((op < 6 && !okp) || ((op == 6 || op == 7) && !oke) || (op >= 8 && !okc)) { emit(k, "noapi", "0", "-"); continue; }
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            if (d < 2) {
                HANDLE nq = NULL;
                if (q) { pClose(q); q = NULL; ctr = NULL; }
                r = pOpen(NULL, 0, &nq);
                q = r == 0 ? nq : NULL;
                snprintf(val, sizeof(val), "query:open");
            } else if (d == 2) {
                r = q ? pClose(q) : pClose(NULL);
                snprintf(val, sizeof(val), "query:close:%d", q != NULL);
                q = NULL;
                ctr = NULL;
            } else {
                r = pClose(NULL);
                snprintf(val, sizeof(val), "query:closenull");
            }
        } else if (op == 1) {
            static const uint32_t kSafe[7] = { 0, 1, 2, 6, 7, 8, 9 };
            uint32_t pi = kSafe[a % 7];
            r = pValid(kPdhPath[pi]);
            snprintf(val, sizeof(val), "validate:%u", pi);
        } else if (op == 2 || op == 3) {
            ULONG_PTR raw[256];
            SW_PDH_ELEM *el = (SW_PDH_ELEM *)raw;
            DWORD sz0 = 0, sz = sizeof(raw);
            LONG r0 = pParse(kPdhPath[a], NULL, &sz0, 0);
            memset(raw, 0, sizeof(raw));
            r = pParse(kPdhPath[a], el, &sz, 0);
            snprintf(val, sizeof(val), "%s:%u", op == 2 ? "parse" : "make", a);
            if (op == 2 || r) {
                snprintf(ex, sizeof(ex), "q=%lX:need=%d:h=%08X", (unsigned long)r0, sz0 > 0, r == 0 ? pdh_elem_hash(el) : 0);
            } else {
                WCHAR buf[256];
                DWORD fl = d == 3 ? 1 : 0, n0 = 0, n = 256;
                el->szMachineName = NULL; /* omit local computer name for host-independent round-trip */
                LONG m0 = pMake(el, NULL, &n0, fl);
                LONG m1 = pMake(el, buf, &n, fl);
                snprintf(ex, sizeof(ex), "fl=%lu:q=%lX:n0=%lu:m=%lX:n=%lu:eq=%d:h=%08X", (unsigned long)fl, (unsigned long)m0,
                         (unsigned long)n0, (unsigned long)m1, (unsigned long)n, m1 == 0 && !wcscmp(buf, kPdhPath[a]),
                         m1 == 0 ? fnv_ws(buf) : 0);
            }
        } else if (op == 4) {
            static const DWORD kIdx[6] = { 2, 4, 6, 238, 0, 0x7FFFFFF1 };
            static const DWORD kBs[3] = { 0, 3, 256 };
            WCHAR buf[256];
            DWORD bs = kBs[d % 3];
            r = pLook(NULL, kIdx[b], bs ? buf : NULL, &bs);
            snprintf(val, sizeof(val), "lookup:%lu:%lu", (unsigned long)kIdx[b], (unsigned long)kBs[d % 3]);
            snprintf(ex, sizeof(ex), "h=%08X", r == 0 && kBs[d % 3] ? fnv_ws(buf) : 0);
        } else if (op == 5) {
            static const DWORD kFmt[5] = { 0x100, 0x200, 0x400, 0x7, 0x300 };
            SW_PDH_FMT v;
            DWORD ty = 0xABCD;
            LONG ar = -1;
            memset(&v, 0, sizeof(v));
            if (!q) { HANDLE nq = NULL; if (pOpen(NULL, 0, &nq) == 0) q = nq; }
            if (q && !ctr) { HANDLE nc = NULL; ar = pAdd(q, L"\\Processor(_Total)\\% Processor Time", 0, &nc); if (ar == 0) ctr = nc; }
            r = pFmt(d == 0 ? NULL : ctr, kFmt[c], &ty, &v);
            snprintf(val, sizeof(val), "fmt:%d:%lX", d == 0 ? 0 : ctr != NULL, (unsigned long)kFmt[c]);
            snprintf(ex, sizeof(ex), "add=%lX:cstatus=%lX", (unsigned long)ar, (unsigned long)v.CStatus);
        } else if (op == 6) {
            HANDLE h;
            static const WCHAR *const kSrc[3] = { L"TitaniaSweep63Src", NULL, L"" };
            if (d == 3) {
                SetLastError(0);
                r = pDereg(NULL);
                gle = GetLastError();
                snprintf(val, sizeof(val), "evsrc:deregnull");
            } else {
                SetLastError(0);
                h = pReg(NULL, kSrc[d]);
                gle = GetLastError();
                r = h != NULL;
                if (h) snprintf(ex, sizeof(ex), "dereg=%d", pDereg(h));
                snprintf(val, sizeof(val), "evsrc:reg:%u", d);
            }
        } else if (op == 7) {
            static const WCHAR *const kLog[4] = { L"Application", NULL, L"TitaniaNoSuchLog63", L"System" };
            if (b == 5) {
                SetLastError(0);
                r = pEvC(NULL);
                gle = GetLastError();
                snprintf(val, sizeof(val), "evlog:closenull");
            } else {
                HANDLE h;
                SetLastError(0);
                h = pEvO(NULL, kLog[d]);
                gle = GetLastError();
                r = h != NULL;
                if (h) snprintf(ex, sizeof(ex), "close=%d", pEvC(h));
                snprintf(val, sizeof(val), "evlog:open:%u", d);
            }
        } else if (op == 8) {
            static const DWORD kBl[6] = { 0, 1, 16, 512, 2560, 2561 };
            static const DWORD kTy[5] = { 1, 1, 1, 0, 99 };
            static const DWORD kPe[4] = { 1, 1, 0, 4 };
            static BYTE blob[2600];
            SW_CREDW cr, *got = NULL;
            uint32_t sub = d;
            for (DWORD i = 0; i < sizeof(blob); i++) blob[i] = (BYTE)(i * 13 + c);
            SetLastError(0);
            if (sub < 2) {
                memset(&cr, 0, sizeof(cr));
                cr.Type = kTy[a % 5];
                cr.TargetName = (LPWSTR)kCred[c];
                cr.Comment = b & 1 ? (LPWSTR)L"c63" : NULL;
                cr.CredentialBlobSize = kBl[b];
                cr.CredentialBlob = kBl[b] ? blob : NULL;
                cr.Persist = kPe[a % 4];
                cr.UserName = (LPWSTR)L"tt63user";
                r = pCW(&cr, a == 10 ? 0x80u : 0u);
                gle = GetLastError();
                snprintf(val, sizeof(val), "cred:write:%u:%lu:%lu:%lu:%d", c, (unsigned long)cr.Type, (unsigned long)kBl[b],
                         (unsigned long)cr.Persist, a == 10);
            } else if (sub == 2) {
                r = pCR(b == 5 ? NULL : kCred[c], 1, a == 10 ? 1u : 0u, &got);
                gle = GetLastError();
                if (r && got) {
                    uint32_t bh = got->CredentialBlob ? fnv(got->CredentialBlob, got->CredentialBlobSize) : 0;
                    snprintf(ex, sizeof(ex), "type=%lu:persist=%lu:blob=%lu/%08X:cmt=%08X:user=%08X:tgt=%08X",
                             (unsigned long)got->Type, (unsigned long)got->Persist, (unsigned long)got->CredentialBlobSize, bh,
                             fnv_ws(got->Comment), fnv_ws(got->UserName), fnv_ws(got->TargetName));
                    pCF(got);
                }
                snprintf(val, sizeof(val), "cred:read:%u:%d:%d", c, b == 5, a == 10);
            } else {
                r = pCD(kCred[c], 1, 0);
                gle = GetLastError();
                snprintf(val, sizeof(val), "cred:delete:%u", c);
            }
        } else {
            static const WCHAR *const kFilt[3] = { L"TitaniaSweep63_*", L"TitaniaSweep63_Z*", L"TitaniaSweep63_A" };
            DWORD cnt = 0xABCD;
            SW_CREDW **arr = NULL;
            uint32_t x = 0;
            SetLastError(0);
            r = pCE(kFilt[d % 3], d == 3 ? 1u : 0u, &cnt, &arr);
            gle = GetLastError();
            if (r && arr) {
                for (DWORD i = 0; i < cnt && i < 64; i++) x ^= fnv_ws(arr[i]->TargetName) + arr[i]->CredentialBlobSize;
                pCF(arr);
            }
            snprintf(val, sizeof(val), "cred:enum:%u", d);
            snprintf(ex, sizeof(ex), "cnt=%ld:x=%08X", r ? (long)cnt : -1L, x);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%lX", (unsigned long)r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (okp && q) pClose(q);
    if (okc) for (int i = 0; i < 5; i++) pCD(kCred[i], 1, 0);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    tmp_init();
    printf("# sweep63_oracle: 5 stateful installer/image library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_msi_db();
    fuzz_cab_lz();
    fuzz_setup_cfg();
    fuzz_dbg_ver();
    fuzz_pdh_ev();
    fflush(stdout);
    return 0;
}
