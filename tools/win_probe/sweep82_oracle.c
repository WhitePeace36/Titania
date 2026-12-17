/*
 * sweep82_oracle.c - Sweep Pack 82: MSI-SQL-Summary/WMI-SafeArray-BSTR/ComCtl32-Edit-WordBreak/Crypt32-Time-KeyId/
 *                    DirectShow-MediaType-Clock Fuzzer #48
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.msi_sql2    (200 steps): msi.dll on a temp MSIDBOPEN_CREATE database: CREATE/INSERT (parameter records)/
 *                                    UPDATE/DELETE/DROP and malformed SQL, SELECT ... ORDER BY fetch hashes,
 *                                    MsiViewModify (SEEK/REFRESH/INSERT/UPDATE/ASSIGN/REPLACE/MERGE/DELETE/INSERT_TEMPORARY/
 *                                    VALIDATE*) + MsiViewGetErrorW, a carried record (Set/GetStringW short buffers,
 *                                    Set/GetInteger, IsNull, DataSize, MsiFormatRecordW templates), summary information
 *                                    (update counts, typed Set/GetPropertyW, wrong types, unknown PIDs, Persist),
 *                                    commit, primary keys and table persistence
 *   2. fuzz.com_var2    (200 steps): oleaut32 VarAdd/Sub/Mul/Div/Idiv/Mod/Pow/And/Or/Xor/Cmp/Neg/Not/Abs/Fix/Int/Round
 *                                    across EMPTY/NULL/I2/I4/I8/R4/R8/CY/DATE/BSTR/BOOL/DECIMAL incl. overflow, division
 *                                    by zero, negative zero and type mismatches; results carry into later steps
 *   3. fuzz.edit_wb     (200 steps): user32 EDIT controls (multi-line without wrapping, single-line): EM_SETWORDBREAKPROC
 *                                    with a pack-owned procedure returning edge indices, Ctrl+Left/Right through it,
 *                                    SetPathWordBreakProc, EM_SETSEL/GETSEL/REPLACESEL/GETLINE/GETLINECOUNT/LINEINDEX/
 *                                    LINELENGTH/LINEFROMCHAR/LIMITTEXT/GETLIMITTEXT/SETMARGINS/GETMARGINS
 *   4. fuzz.crypt_t2    (200 steps): crypt32 CryptDecodeObjectEx X509_CHOICE_OF_TIME (GeneralizedTime 0000/1600/1601/
 *                                    2050/9999, UTCTime 49/50 pivot, malformed) and X509_CERT_TO_BE_SIGNED validity,
 *                                    CryptEncodeObjectEx time choice per year, AllocateAndInitializeSid with 0..10
 *                                    sub-authorities, RtlEncryptMemory/RtlDecryptMemory vs CryptProtectMemory/
 *                                    CryptUnprotectMemory cross-decryption for 0/7/8/15/16/24-byte lengths
 *   5. fuzz.dshow_mt    (200 steps): quartz filter graph (IMediaControl, IMediaSeeking, IMediaEvent, IMediaFilter sync
 *                                    source), system clock GetTime/AdviseTime/AdvisePeriodic/Unadvise, memory allocator
 *                                    SetProperties/Commit/GetBuffer (never blocking)/Decommit and sample times/lengths,
 *                                    qedit sample grabber Set/GetConnectedMediaType/SetBufferSamples/GetCurrentBuffer
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, temp paths, ciphertext, clock times, DPI, screen sizes or the current time.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383253574545ULL;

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

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}


/* Round to an integer after scaling: float results are logged only quantized. */
static long qn(double x, double s)
{
    double y = x * s;
    if (y != y) return -2147483647L;
    if (y > 2e9) return 2000000000L;
    if (y < -2e9) return -2000000000L;
    return (long)(y < 0 ? y - 0.5 : y + 0.5);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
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
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { *out = NULL; return VCALL(o, 0, PFN_QI)(o, iid, out); }



/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

/* =========================================================================
 * DOMAIN 1: msi database SQL, view modify, records and summary information on a temp database (200 steps)
 * ========================================================================= */
typedef unsigned long SW_MSIH;
static UINT (WINAPI *p_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, SW_MSIH *);
static UINT (WINAPI *p_MsiDatabaseOpenViewW)(SW_MSIH, LPCWSTR, SW_MSIH *);
static UINT (WINAPI *p_MsiViewExecute)(SW_MSIH, SW_MSIH);
static UINT (WINAPI *p_MsiViewFetch)(SW_MSIH, SW_MSIH *);
static UINT (WINAPI *p_MsiViewModify)(SW_MSIH, int, SW_MSIH);
static UINT (WINAPI *p_MsiViewClose)(SW_MSIH);
static int (WINAPI *p_MsiViewGetErrorW)(SW_MSIH, LPWSTR, DWORD *);
static UINT (WINAPI *p_MsiCloseHandle)(SW_MSIH);
static SW_MSIH (WINAPI *p_MsiCreateRecord)(UINT);
static UINT (WINAPI *p_MsiRecordSetStringW)(SW_MSIH, UINT, LPCWSTR);
static UINT (WINAPI *p_MsiRecordSetInteger)(SW_MSIH, UINT, int);
static UINT (WINAPI *p_MsiRecordGetStringW)(SW_MSIH, UINT, LPWSTR, DWORD *);
static int (WINAPI *p_MsiRecordGetInteger)(SW_MSIH, UINT);
static UINT (WINAPI *p_MsiRecordGetFieldCount)(SW_MSIH);
static BOOL (WINAPI *p_MsiRecordIsNull)(SW_MSIH, UINT);
static UINT (WINAPI *p_MsiRecordDataSize)(SW_MSIH, UINT);
static UINT (WINAPI *p_MsiFormatRecordW)(SW_MSIH, SW_MSIH, LPWSTR, DWORD *);
static UINT (WINAPI *p_MsiGetSummaryInformationW)(SW_MSIH, LPCWSTR, UINT, SW_MSIH *);
static UINT (WINAPI *p_MsiSummaryInfoSetPropertyW)(SW_MSIH, UINT, UINT, INT, FILETIME *, LPCWSTR);
static UINT (WINAPI *p_MsiSummaryInfoGetPropertyW)(SW_MSIH, UINT, UINT *, INT *, FILETIME *, LPWSTR, DWORD *);
static UINT (WINAPI *p_MsiSummaryInfoGetPropertyCount)(SW_MSIH, UINT *);
static UINT (WINAPI *p_MsiSummaryInfoPersist)(SW_MSIH);
static UINT (WINAPI *p_MsiDatabaseCommit)(SW_MSIH);
static UINT (WINAPI *p_MsiDatabaseGetPrimaryKeysW)(SW_MSIH, LPCWSTR, SW_MSIH *);
static int (WINAPI *p_MsiDatabaseIsTablePersistentW)(SW_MSIH, LPCWSTR);

static const WCHAR *const kSql[12] = {
    L"CREATE TABLE `T` (`K` SHORT NOT NULL, `V` CHAR(32), `N` LONG PRIMARY KEY `K`)",
    L"INSERT INTO `T` (`K`,`V`,`N`) VALUES (?, ?, ?)",
    L"UPDATE `T` SET `V`='upd', `N`=7 WHERE `K`=?",
    L"DELETE FROM `T` WHERE `K` > ?",
    L"DROP TABLE `T`",
    L"CREATE TABLE `U` (`A` CHAR(8) NOT NULL PRIMARY KEY `A`)",
    L"SELEC * FROM `T`",
    L"SELECT * FROM `Missing`",
    L"INSERT INTO `T` (`K`,`V`) VALUES (1, 'dup')",
    L"INSERT INTO `U` (`A`) VALUES ('abcdefghij')",
    L"INSERT INTO `T` (`K`,`V`,`N`) VALUES (5, 'x', 2147483647)",
    L"UPDATE `T` SET `K`=9 WHERE `K`=1",
};
static const WCHAR *const kSel[4] = {
    L"SELECT `K`,`V`,`N` FROM `T` ORDER BY `K`", L"SELECT `K`,`V`,`N` FROM `T` ORDER BY `V`",
    L"SELECT `K`,`V`,`N` FROM `T` WHERE `N` > 0 ORDER BY `N`", L"SELECT * FROM `U`",
};
static const WCHAR *const kMsiStr[6] = { L"alpha", L"", L"beta gamma", L"[1]", L"x\ty", L"0123456789012345678901234567890123" };
static const int kModMode[12] = { -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11 };
static const WCHAR *const kFmt[8] = { L"[1] and [2]", L"{[3]}{text}", L"[[1]]", L"[\\[]x[\\]]", L"[0]", L"[]", L"[1",
                                      L"plain" };
static const UINT kPid[12] = { 1, 2, 3, 9, 11, 12, 13, 14, 15, 16, 19, 99 };
static const UINT kPty[6] = { 2 /* VT_I2 */, 3 /* VT_I4 */, 30 /* VT_LPSTR */, 64 /* VT_FILETIME */, 0 /* VT_EMPTY */,
                              11 /* VT_BOOL */ };

static struct { WCHAR path[MAX_PATH]; SW_MSIH db, rec, sum; } S1;

static void msi_close(SW_MSIH *h)
{
    if (*h) p_MsiCloseHandle(*h);
    *h = 0;
}

/* Fields 1..3 of a record as a hash plus a short readable form. */
static uint32_t rec_hash(SW_MSIH r, uint32_t h)
{
    UINT n = p_MsiRecordGetFieldCount(r);
    for (UINT i = 1; i <= n && i <= 4; i++) {
        WCHAR b[48];
        DWORD cb = 48;
        UINT rc = p_MsiRecordGetStringW(r, i, b, &cb);
        h = fnv_acc(h, &rc, sizeof(rc));
        if (rc == 0) h = fnv_acc(h, b, cb * sizeof(WCHAR));
    }
    return h;
}

static void view_err(SW_MSIH view, char *o, size_t on)
{
    WCHAR col[48];
    DWORD cc = 48;
    memset(col, 0, sizeof(col));
    int e = p_MsiViewGetErrorW(view, col, &cc);
    char a[48];
    w2a(col, 48, a, sizeof(a));
    snprintf(o, on, "ve%d,'%s'", e, a);
}

static void msi_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char t[64];
    (void)a;
    if (op == 0 || op == 6) {
        uint32_t si = (op == 6) ? (b % 3 == 0 ? 0 : 1) : b % 12;
        SW_MSIH view = 0, par = 0;
        UINT r1 = p_MsiDatabaseOpenViewW(S1.db, kSql[si], &view), r2 = 0xFFFF;
        if (r1 == 0) {
            if (si >= 1 && si <= 3) {
                par = p_MsiCreateRecord(3);
                p_MsiRecordSetInteger(par, 1, (int)(c % 8));
                p_MsiRecordSetStringW(par, 2, kMsiStr[d % 6]);
                p_MsiRecordSetInteger(par, 3, (int)(d % 3) - 1);
            }
            r2 = p_MsiViewExecute(view, par);
            p_MsiViewClose(view);
        }
        msi_close(&par);
        msi_close(&view);
        snprintf(v, vn, "sql:%lu,k%lu:%lu:%lu", H(si), H(c % 8), H(r1), H(r2));
    } else if (op == 1) {
        SW_MSIH view = 0, row = 0;
        uint32_t qi = b % 4, h = 2166136261u;
        int n = 0;
        UINT r1 = p_MsiDatabaseOpenViewW(S1.db, kSel[qi], &view), r2 = 0xFFFF, rf = 0xFFFF;
        if (r1 == 0 && (r2 = p_MsiViewExecute(view, 0)) == 0) {
            while (n < 64 && (rf = p_MsiViewFetch(view, &row)) == 0) { h = rec_hash(row, h); msi_close(&row); n++; }
            p_MsiViewClose(view);
        }
        msi_close(&view);
        snprintf(v, vn, "select:%lu:%lu:%lu:n%d,end%lu,h%08lX", H(qi), H(r1), H(r2), n, H(rf), H(h));
    } else if (op == 2) {
        SW_MSIH view = 0, row = 0;
        int mode = kModMode[b % 12];
        UINT r1 = p_MsiDatabaseOpenViewW(S1.db, kSel[(c & 1) ? 3 : 0], &view), r2 = 0xFFFF, rf = 0xFFFF, rm = 0xFFFF;
        t[0] = 0;
        if (r1 == 0 && (r2 = p_MsiViewExecute(view, 0)) == 0) {
            int fetched = mode == -1 || mode == 0 || mode == 2 || mode == 6 || mode == 8 || mode == 11;
            if (fetched && (d & 1)) rf = p_MsiViewFetch(view, &row);
            if (!row) {
                row = p_MsiCreateRecord((c & 1) ? 1 : 3);
                if (c & 1) p_MsiRecordSetStringW(row, 1, kMsiStr[d % 6]);
                else {
                    p_MsiRecordSetInteger(row, 1, (int)((d >> 1) % 8));
                    p_MsiRecordSetStringW(row, 2, kMsiStr[(d >> 4) % 6]);
                    p_MsiRecordSetInteger(row, 3, (int)(d % 5));
                }
            } else if (d & 2) p_MsiRecordSetStringW(row, 2, L"mod");
            rm = p_MsiViewModify(view, mode, row);
            if (rm) view_err(view, t, sizeof(t));
            p_MsiViewClose(view);
        }
        uint32_t h = row ? rec_hash(row, 2166136261u) : 0;
        msi_close(&row);
        msi_close(&view);
        snprintf(v, vn, "modify:%d,u%lu:%lu:%lu:f%lu:%lu:%s:h%08lX", mode, H(c & 1), H(r1), H(r2), H(rf), H(rm), t, H(h));
    } else if (op == 3) {
        static const UINT kRn[4] = { 0, 1, 3, 8 };
        static const UINT kFi[5] = { 0, 1, 2, 3, 9 };
        uint32_t sub = b % 7;
        UINT fi = kFi[c % 5];
        if (sub == 0 || !S1.rec) {
            msi_close(&S1.rec);
            S1.rec = p_MsiCreateRecord(kRn[d % 4]);
            snprintf(v, vn, "rec:new%lu:%d:n%lu", H(kRn[d % 4]), S1.rec != 0, H(S1.rec ? p_MsiRecordGetFieldCount(S1.rec) : 0));
            return;
        }
        if (sub == 1) {
            UINT r = p_MsiRecordSetStringW(S1.rec, fi, (d & 8) ? NULL : kMsiStr[d % 6]);
            snprintf(v, vn, "rec:sets:f%lu,s%lu:%lu:null%d,sz%lu", H(fi), H((d & 8) ? 9 : d % 6), H(r),
                     p_MsiRecordIsNull(S1.rec, fi), H(p_MsiRecordDataSize(S1.rec, fi)));
        } else if (sub == 2) {
            static const int kIv[4] = { 0, -5, 0x7FFFFFFF, (int)0x80000000 /* MSI_NULL_INTEGER */ };
            UINT r = p_MsiRecordSetInteger(S1.rec, fi, kIv[d % 4]);
            snprintf(v, vn, "rec:seti:f%lu,i%lu:%lu:get%d,null%d", H(fi), H(d % 4), H(r), p_MsiRecordGetInteger(S1.rec, fi),
                     p_MsiRecordIsNull(S1.rec, fi));
        } else if (sub == 3) {
            static const DWORD kCap[4] = { 0, 1, 3, 64 };
            WCHAR b2[64];
            DWORD cap = kCap[d % 4], cc = cap;
            memset(b2, 0, sizeof(b2));
            UINT r = p_MsiRecordGetStringW(S1.rec, fi, (d & 4) ? NULL : b2, &cc);
            w2a((r == 0 && !(d & 4)) ? b2 : NULL, 64, t, 40);
            snprintf(v, vn, "rec:gets:f%lu,c%lu,n%d:%lu:cc%lu:'%s'", H(fi), H(cap), (d & 4) != 0, H(r), H(cc), t);
        } else if (sub == 4) {
            snprintf(v, vn, "rec:info:f%lu:i%d,null%d,sz%lu,n%lu", H(fi), p_MsiRecordGetInteger(S1.rec, fi),
                     p_MsiRecordIsNull(S1.rec, fi), H(p_MsiRecordDataSize(S1.rec, fi)), H(p_MsiRecordGetFieldCount(S1.rec)));
        } else {
            WCHAR out[96];
            DWORD cc = (d & 1) ? 4 : 96;
            memset(out, 0, sizeof(out));
            UINT rs = p_MsiRecordSetStringW(S1.rec, 0, kFmt[c % 8]);
            UINT r = p_MsiFormatRecordW(0, S1.rec, out, &cc);
            w2a(r == 0 ? out : NULL, 96, t, 48);
            snprintf(v, vn, "rec:fmt:t%lu,c%d:%lu:%lu:cc%lu:'%s'", H(c % 8), (d & 1) ? 4 : 96, H(rs), H(r), H(cc), t);
        }
    } else if (op == 4) {
        uint32_t sub = b % 6;
        if (sub == 0 || !S1.sum) {
            static const UINT kUc[3] = { 0, 5, 20 };
            msi_close(&S1.sum);
            UINT r = p_MsiGetSummaryInformationW(S1.db, NULL, kUc[d % 3], &S1.sum);
            UINT n = 0xFFFF, rn = S1.sum ? p_MsiSummaryInfoGetPropertyCount(S1.sum, &n) : 0xFFFF;
            snprintf(v, vn, "sum:open:u%lu:%lu:%lu,n%lu", H(kUc[d % 3]), H(r), H(rn), H(n));
            if (r) S1.sum = 0;
            return;
        }
        if (sub == 1 || sub == 2) {
            FILETIME ft = { 0x12345678, 0x01D00000 };
            UINT pid = kPid[c % 12], ty = kPty[d % 6];
            UINT r = p_MsiSummaryInfoSetPropertyW(S1.sum, pid, ty, (int)(d % 1000) - 3, (d & 64) ? NULL : &ft,
                                                  (d & 128) ? NULL : L"sw82 value");
            snprintf(v, vn, "sum:set:p%lu,t%lu,f%d,s%d:%lu", H(pid), H(ty), !(d & 64), !(d & 128), H(r));
        } else if (sub == 3) {
            static const DWORD kCap[3] = { 0, 4, 64 };
            WCHAR b2[64];
            UINT pid = kPid[c % 12], ty = 0xFFFF;
            INT iv = -77;
            FILETIME ft = { 0, 0 };
            DWORD cap = kCap[d % 3], cc = cap;
            memset(b2, 0, sizeof(b2));
            UINT r = p_MsiSummaryInfoGetPropertyW(S1.sum, pid, &ty, &iv, &ft, cap ? b2 : NULL, &cc);
            w2a(r == 0 && ty == 30 ? b2 : NULL, 64, t, 32);
            /* timestamps other than the pack's own value are never logged */
            int mine = ft.dwLowDateTime == 0x12345678 && ft.dwHighDateTime == 0x01D00000;
            snprintf(v, vn, "sum:get:p%lu,c%lu:%lu:t%lu,i%d,ft%d,cc%lu:'%s'", H(pid), H(cap), H(r), H(ty),
                     ty == 2 || ty == 3 ? iv : 0, ty == 64 ? (mine ? 1 : 2) : 0, H(ty == 30 ? cc : 0), t);
        } else if (sub == 4) {
            UINT n = 0xFFFF, rn = p_MsiSummaryInfoGetPropertyCount(S1.sum, &n);
            UINT r = p_MsiSummaryInfoPersist(S1.sum);
            snprintf(v, vn, "sum:persist:%lu:%lu,n%lu", H(r), H(rn), H(n));
        } else {
            msi_close(&S1.sum);
            snprintf(v, vn, "sum:close");
        }
    } else {
        static const WCHAR *const kTab[4] = { L"T", L"U", L"Missing", L"_Tables" };
        uint32_t sub = b % 3;
        if (sub == 0) {
            snprintf(v, vn, "commit:%lu", H(p_MsiDatabaseCommit(S1.db)));
        } else if (sub == 1) {
            SW_MSIH k = 0;
            UINT r = p_MsiDatabaseGetPrimaryKeysW(S1.db, kTab[c % 4], &k);
            snprintf(v, vn, "pkeys:%lu:%lu:n%lu,h%08lX", H(c % 4), H(r), H(k ? p_MsiRecordGetFieldCount(k) : 0),
                     H(k ? rec_hash(k, 2166136261u) : 0));
            msi_close(&k);
        } else {
            snprintf(v, vn, "persistent:%lu:%d", H(c % 4), p_MsiDatabaseIsTablePersistentW(S1.db, kTab[c % 4]));
        }
    }
}

static void fuzz_msi_sql2(void)
{
    const uint64_t seed = 0x8201A5C1D3E20001ULL;
    HMODULE m = LoadLibraryA("msi.dll");
    LOAD(m, MsiOpenDatabaseW); LOAD(m, MsiDatabaseOpenViewW); LOAD(m, MsiViewExecute); LOAD(m, MsiViewFetch);
    LOAD(m, MsiViewModify); LOAD(m, MsiViewClose); LOAD(m, MsiViewGetErrorW); LOAD(m, MsiCloseHandle);
    LOAD(m, MsiCreateRecord); LOAD(m, MsiRecordSetStringW); LOAD(m, MsiRecordSetInteger); LOAD(m, MsiRecordGetStringW);
    LOAD(m, MsiRecordGetInteger); LOAD(m, MsiRecordGetFieldCount); LOAD(m, MsiRecordIsNull); LOAD(m, MsiRecordDataSize);
    LOAD(m, MsiFormatRecordW); LOAD(m, MsiGetSummaryInformationW); LOAD(m, MsiSummaryInfoSetPropertyW);
    LOAD(m, MsiSummaryInfoGetPropertyW); LOAD(m, MsiSummaryInfoGetPropertyCount); LOAD(m, MsiSummaryInfoPersist);
    LOAD(m, MsiDatabaseCommit); LOAD(m, MsiDatabaseGetPrimaryKeysW); LOAD(m, MsiDatabaseIsTablePersistentW);
    int ok = p_MsiOpenDatabaseW && p_MsiDatabaseOpenViewW && p_MsiViewExecute && p_MsiViewFetch && p_MsiViewModify &&
             p_MsiViewClose && p_MsiViewGetErrorW && p_MsiCloseHandle && p_MsiCreateRecord && p_MsiRecordSetStringW &&
             p_MsiRecordSetInteger && p_MsiRecordGetStringW && p_MsiRecordGetInteger && p_MsiRecordGetFieldCount &&
             p_MsiRecordIsNull && p_MsiRecordDataSize && p_MsiFormatRecordW && p_MsiGetSummaryInformationW &&
             p_MsiSummaryInfoSetPropertyW && p_MsiSummaryInfoGetPropertyW && p_MsiSummaryInfoGetPropertyCount &&
             p_MsiSummaryInfoPersist && p_MsiDatabaseCommit && p_MsiDatabaseGetPrimaryKeysW &&
             p_MsiDatabaseIsTablePersistentW;
    char stage[40];
    snprintf(stage, sizeof(stage), "noapi");
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        WCHAR dir[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, dir);
        UINT r = 0xFFFF;
        ok = 0;
        if (n && n < MAX_PATH - 40) {
            _snwprintf(S1.path, MAX_PATH, L"%lssw82_%lu.msi", dir, (unsigned long)GetCurrentProcessId());
            S1.path[MAX_PATH - 1] = 0;
            DeleteFileW(S1.path);
            r = p_MsiOpenDatabaseW(S1.path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &S1.db);
            ok = r == 0 && S1.db;
        }
        snprintf(stage, sizeof(stage), "nodb:%lu", H(r));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.msi_sql2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(7), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        const uint32_t op1 = step == 0 ? 0 : op, b1 = step == 0 ? 0 : b; /* the table exists from the first step on */
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        msi_step(op1, a, b1, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        msi_close(&S1.rec);
        msi_close(&S1.sum);
        msi_close(&S1.db);
        DeleteFileW(S1.path);
    }
}

/* =========================================================================
 * DOMAIN 2: oleaut32 VARIANT arithmetic, logic, comparison and rounding across 12 types (200 steps)
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_VarBin)(VARIANT *, VARIANT *, VARIANT *);
typedef HRESULT (WINAPI *PFN_VarUn)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarAdd)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarSub)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarMul)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarDiv)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarIdiv)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarMod)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarPow)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarAnd)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarOr)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarXor)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarCmp)(VARIANT *, VARIANT *, LCID, ULONG);
static HRESULT (WINAPI *p_VarNeg)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarNot)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarAbs)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarFix)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarInt)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarRound)(VARIANT *, int, VARIANT *);
static HRESULT (WINAPI *p_VariantClear)(VARIANT *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);

static const VARTYPE kVt[12] = { VT_EMPTY, VT_NULL, VT_I2, VT_I4, VT_I8, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BSTR,
                                 VT_BOOL, VT_DECIMAL };
static const WCHAR *const kVbstr[6] = { L"12", L"-3", L"abc", L"", L"1e400", L"&H7FFF" };
static const char *const kOpName[18] = { "add", "sub", "mul", "div", "idiv", "mod", "pow", "and", "or", "xor", "cmp",
                                         "neg", "not", "abs", "fix", "int", "round", "cmpi" };

static struct { VARIANT acc; } S2;

static void mk_var(VARIANT *v, uint32_t ti, uint32_t vi)
{
    memset(v, 0, sizeof(*v));
    switch (kVt[ti % 12]) {
    case VT_I2: { static const SHORT k[5] = { 0, 1, -1, 32767, -32768 }; V_I2(v) = k[vi % 5]; break; }
    case VT_I4: { static const LONG k[5] = { 0, 1, -1, 0x7FFFFFFF, (LONG)0x80000000 }; V_I4(v) = k[vi % 5]; break; }
    case VT_I8: { static const LONGLONG k[5] = { 0, 1, -1, 0x7FFFFFFFFFFFFFFFLL, (LONGLONG)0x8000000000000000ULL };
                  V_I8(v) = k[vi % 5]; break; }
    case VT_R4: { static const float k[5] = { 0.0f, -0.0f, 1.5f, -2.5f, 3.4e38f }; V_R4(v) = k[vi % 5]; break; }
    case VT_R8: { static const double k[5] = { 0.0, -0.0, 0.5, -1.5, 1e308 }; V_R8(v) = k[vi % 5]; break; }
    case VT_CY: { static const LONGLONG k[5] = { 0, 15000, -25000, 0x7FFFFFFFFFFFFFFFLL, (LONGLONG)0x8000000000000000ULL };
                  V_CY(v).int64 = k[vi % 5]; break; }
    case VT_DATE: { static const double k[5] = { 0.0, 1.5, -1.5, 2958465.0, -657434.0 }; V_DATE(v) = k[vi % 5]; break; }
    case VT_BSTR: V_BSTR(v) = p_SysAllocString(kVbstr[vi % 6]); break;
    case VT_BOOL: V_BOOL(v) = (vi & 1) ? VARIANT_TRUE : VARIANT_FALSE; break;
    case VT_DECIMAL: {
        DECIMAL *dc = &V_DECIMAL(v);
        uint32_t k = vi % 5;
        dc->scale = (BYTE)(k == 4 ? 1 : 0);
        dc->sign = (BYTE)(k == 2 ? DECIMAL_NEG : 0);
        dc->Hi32 = k == 3 ? 0xFFFFFFFFu : 0;
        dc->Lo64 = k == 0 ? 0 : k == 3 ? 0xFFFFFFFFFFFFFFFFULL : k == 4 ? 15 : 1;
        break;
    }
    default: break;
    }
    V_VT(v) = kVt[ti % 12]; /* after the payload: DECIMAL overlays the vt field */
}

/* Type and exact value; floating values as IEEE bits (VarPow may differ in the last bits: those are masked). */
static int var_str(const VARIANT *v, int fuzzy, char *o, size_t on)
{
    uint64_t bits;
    switch (V_VT(v)) {
    case VT_EMPTY: return snprintf(o, on, "E");
    case VT_NULL: return snprintf(o, on, "N");
    case VT_I2: return snprintf(o, on, "i2=%d", V_I2(v));
    case VT_I4: return snprintf(o, on, "i4=%ld", (long)V_I4(v));
    case VT_I8: return snprintf(o, on, "i8=%lld", (long long)V_I8(v));
    case VT_UI1: return snprintf(o, on, "u1=%u", V_UI1(v));
    case VT_BOOL: return snprintf(o, on, "b=%d", V_BOOL(v));
    case VT_R4: { uint32_t b4; memcpy(&b4, &V_R4(v), 4); if (fuzzy) b4 &= ~0xFFu; return snprintf(o, on, "r4=%08lX", H(b4)); }
    case VT_R8: memcpy(&bits, &V_R8(v), 8); if (fuzzy) bits &= ~0xFFFULL;
                return snprintf(o, on, "r8=%08lX%08lX", H(bits >> 32), H(bits));
    case VT_DATE: memcpy(&bits, &V_DATE(v), 8); if (fuzzy) bits &= ~0xFFFULL;
                  return snprintf(o, on, "dt=%08lX%08lX", H(bits >> 32), H(bits));
    case VT_CY: return snprintf(o, on, "cy=%lld", (long long)V_CY(v).int64);
    case VT_BSTR: { char t[28]; size_t n = V_BSTR(v) ? wcslen(V_BSTR(v)) : 0; w2a(V_BSTR(v), 24, t, sizeof(t));
                    return snprintf(o, on, "s%lu='%s'", H(n), t); }
    case VT_DECIMAL: { const DECIMAL *dc = &V_DECIMAL(v);
                       return snprintf(o, on, "dec=%u,%u,%08lX,%08lX%08lX", dc->sign, dc->scale, H(dc->Hi32),
                                       H(dc->Lo64 >> 32), H(dc->Lo64)); }
    default: return snprintf(o, on, "vt%X", V_VT(v));
    }
}

static void var_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const PFN_VarBin *const kBin[10] = { &p_VarAdd, &p_VarSub, &p_VarMul, &p_VarDiv, &p_VarIdiv, &p_VarMod,
                                                &p_VarPow, &p_VarAnd, &p_VarOr, &p_VarXor };
    static const PFN_VarUn *const kUn[5] = { &p_VarNeg, &p_VarNot, &p_VarAbs, &p_VarFix, &p_VarInt };
    VARIANT l, r, res;
    char sl[72], sr[72], so[72];
    int use_acc = (a & 3) == 0 && V_VT(&S2.acc) != VT_EMPTY;
    mk_var(&l, b, b >> 4);
    mk_var(&r, c, c >> 4);
    memset(&res, 0, sizeof(res));
    if (use_acc) { p_VariantClear(&l); l = S2.acc; } /* borrowed: never cleared here */
    var_str(&l, 0, sl, sizeof(sl));
    var_str(&r, 0, sr, sizeof(sr));
    HRESULT hr;
    so[0] = 0;
    if (op < 10) {
        hr = (*kBin[op])(&l, &r, &res);
        if (SUCCEEDED(hr)) var_str(&res, op == 6, so, sizeof(so));
        snprintf(v, vn, "%s:%s%s|%s:%08lX:%s", kOpName[op], use_acc ? "acc:" : "", sl, sr, H(hr), so);
    } else if (op == 10 || op == 17) {
        hr = p_VarCmp(&l, &r, 0x0409, op == 17 ? 1 /* NORM_IGNORECASE */ : 0);
        snprintf(v, vn, "%s:%s%s|%s:%08lX", kOpName[op], use_acc ? "acc:" : "", sl, sr, H(hr));
    } else {
        static const int kDec[4] = { 0, 1, 2, -1 };
        hr = op == 16 ? p_VarRound(&l, kDec[d % 4], &res) : (*kUn[op - 11])(&l, &res);
        if (SUCCEEDED(hr)) var_str(&res, 0, so, sizeof(so));
        snprintf(v, vn, "%s%s:%s%s:%08lX:%s", kOpName[op], op == 16 ? (d % 4 == 3 ? "-1" : d % 4 == 2 ? "2" : d % 4 ? "1" : "0") : "",
                 use_acc ? "acc:" : "", sl, H(hr), so);
    }
    if (!use_acc) p_VariantClear(&l);
    p_VariantClear(&r);
    /* a successful result carries into later steps */
    if (SUCCEEDED(hr) && op != 10 && op != 17 && V_VT(&res) != VT_EMPTY) { p_VariantClear(&S2.acc); S2.acc = res; }
    else p_VariantClear(&res);
}

static void fuzz_com_var2(void)
{
    const uint64_t seed = 0x8202F0A7C3B40001ULL;
    HMODULE m = LoadLibraryA("oleaut32.dll");
    LOAD(m, VarAdd); LOAD(m, VarSub); LOAD(m, VarMul); LOAD(m, VarDiv); LOAD(m, VarIdiv); LOAD(m, VarMod);
    LOAD(m, VarPow); LOAD(m, VarAnd); LOAD(m, VarOr); LOAD(m, VarXor); LOAD(m, VarCmp); LOAD(m, VarNeg);
    LOAD(m, VarNot); LOAD(m, VarAbs); LOAD(m, VarFix); LOAD(m, VarInt); LOAD(m, VarRound); LOAD(m, VariantClear);
    LOAD(m, SysAllocString);
    int ok = p_VarAdd && p_VarSub && p_VarMul && p_VarDiv && p_VarIdiv && p_VarMod && p_VarPow && p_VarAnd && p_VarOr &&
             p_VarXor && p_VarCmp && p_VarNeg && p_VarNot && p_VarAbs && p_VarFix && p_VarInt && p_VarRound &&
             p_VariantClear && p_SysAllocString;
    memset(&S2, 0, sizeof(S2));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.com_var2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(18), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        var_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) p_VariantClear(&S2.acc);
}

/* =========================================================================
 * DOMAIN 3: user32 EDIT controls (multi-line without wrapping, single-line): word-break procedures, selection,
 *           lines, limits and margins (200 steps). Font-dependent geometry is never queried.
 * ========================================================================= */
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_SetKeyboardState)(LPBYTE);
static BOOL (WINAPI *p_GetKeyboardState)(PBYTE);
static HRESULT (WINAPI *p_SetPathWordBreakProc)(HWND, BOOL);

static const WCHAR *const kEtxt[8] = {
    L"hello world foo", L"C:\\dir\\sub\\file.txt", L"line1\r\nline2 word\r\n\r\nlast", L"", L"a\tb  c",
    L"\x4E00\x4E8C \x0645\x0631", L"one-two_three.four", L"x\ny",
};
static const int kSelPos[6] = { 0, 1, 3, -1, 100, -5 };

static struct {
    HWND w[2];
    int calls, code0, ich0, cch0, mode;
    uint32_t th;
} S3;

/* Pack-owned word-break procedure: records the first call and answers with a chosen (possibly out-of-range) index. */
static int CALLBACK wb_proc(LPWSTR s, int ich, int cch, int code)
{
    if (S3.calls++ == 0) {
        S3.code0 = code; S3.ich0 = ich; S3.cch0 = cch;
        if (s && cch > 0 && cch < 4096) S3.th = fnv_acc(2166136261u, s, (size_t)cch * sizeof(WCHAR));
    }
    switch (S3.mode) {
    case 0:
        if (code == WB_ISDELIMITER) return s && ich >= 0 && ich < cch && s[ich] == L' ';
        if (code == WB_LEFT) { int i = ich; while (i > 0 && s[i - 1] != L' ') i--; return i; }
        { int i = ich; while (i < cch && s[i] != L' ') i++; return i; }
    case 1: return ich;
    case 2: return 0;
    case 3: return -1;
    case 4: return cch;
    case 5: return cch + 5;
    default: return 0x7FFF;
    }
}

static int edit_len(HWND w) { return (int)p_SendMessageW(w, WM_GETTEXTLENGTH, 0, 0); }

static uint32_t edit_hash(HWND w)
{
    WCHAR b[256];
    int n = (int)p_SendMessageW(w, WM_GETTEXT, 256, (LPARAM)b);
    return fnv_acc(2166136261u, b, (size_t)(n > 0 && n < 256 ? n : 0) * sizeof(WCHAR));
}

static void edit_sel(HWND w, char *o, size_t on)
{
    DWORD s = 0xFFFF, e = 0xFFFF;
    LRESULT r = p_SendMessageW(w, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    snprintf(o, on, "%lu,%lu/%lX", H(s), H(e), H((DWORD)r));
}

static void edit_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int wi = (int)(a & 1);
    HWND w = S3.w[wi];
    char t[48];
    if (op == 0) {
        LRESULT r = p_SendMessageW(w, WM_SETTEXT, 0, (LPARAM)kEtxt[b % 8]);
        snprintf(v, vn, "w%d:settext:%lu:%ld:len%d,lines%ld,h%08lX", wi, H(b % 8), (long)r, edit_len(w),
                 (long)p_SendMessageW(w, EM_GETLINECOUNT, 0, 0), H(edit_hash(w)));
    } else if (op == 1) {
        int s = kSelPos[b % 6], e = kSelPos[c % 6];
        p_SendMessageW(w, EM_SETSEL, (WPARAM)s, (LPARAM)e);
        edit_sel(w, t, sizeof(t));
        snprintf(v, vn, "w%d:setsel:%d,%d:%s", wi, s, e, t);
    } else if (op == 2) {
        p_SendMessageW(w, EM_REPLACESEL, (WPARAM)(d & 1), (LPARAM)kEtxt[b % 8]);
        edit_sel(w, t, sizeof(t));
        snprintf(v, vn, "w%d:replsel:%lu,u%lu:%s:len%d,lines%ld,h%08lX", wi, H(b % 8), H(d & 1), t, edit_len(w),
                 (long)p_SendMessageW(w, EM_GETLINECOUNT, 0, 0), H(edit_hash(w)));
    } else if (op == 3) {
        static const int kLn[5] = { 0, 1, 2, -1, 99 };
        static const WORD kCap[4] = { 0, 1, 4, 64 };
        WCHAR buf[64];
        memset(buf, 0, sizeof(buf));
        buf[0] = kCap[c % 4];
        LRESULT r = p_SendMessageW(w, EM_GETLINE, (WPARAM)kLn[b % 5], (LPARAM)buf);
        size_t n = (size_t)(r > 0 && r <= 64 ? r : 0);
        snprintf(v, vn, "w%d:getline:%d,c%u:%ld:h%08lX", wi, kLn[b % 5], kCap[c % 4], (long)r,
                 H(fnv_acc(2166136261u, buf, n * sizeof(WCHAR))));
    } else if (op == 4) {
        static const int kLi[4] = { -1, 0, 1, 5 };
        static const int kCi[4] = { -1, 0, 3, 99 };
        snprintf(v, vn, "w%d:lines:n%ld:idx(%d)=%ld:len(%d)=%ld:from(%d)=%ld", wi,
                 (long)p_SendMessageW(w, EM_GETLINECOUNT, 0, 0), kLi[b % 4],
                 (long)p_SendMessageW(w, EM_LINEINDEX, (WPARAM)kLi[b % 4], 0), kCi[c % 4],
                 (long)p_SendMessageW(w, EM_LINELENGTH, (WPARAM)kCi[c % 4], 0), kCi[d % 4],
                 (long)p_SendMessageW(w, EM_LINEFROMCHAR, (WPARAM)kCi[d % 4], 0));
    } else if (op == 5) {
        static const WPARAM kLim[5] = { 0, 1, 5, 0x7FFFFFFE, (WPARAM)-1 };
        p_SendMessageW(w, (c & 1) ? EM_SETLIMITTEXT : EM_LIMITTEXT, kLim[b % 5], 0);
        LRESULT lim = p_SendMessageW(w, EM_GETLIMITTEXT, 0, 0);
        p_SendMessageW(w, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
        p_SendMessageW(w, EM_REPLACESEL, 0, (LPARAM)L"abcdefgh");
        snprintf(v, vn, "w%d:limit:%lu:%lX:len%d", wi, H(b % 5), H((unsigned long)lim), edit_len(w));
    } else if (op == 6) {
        static const WPARAM kMf[4] = { 0, EC_LEFTMARGIN, EC_RIGHTMARGIN, EC_LEFTMARGIN | EC_RIGHTMARGIN };
        static const WORD kMv[4] = { 0, 5, 32, 0x7FFF }; /* never 0xFFFF (EC_USEFONTINFO): font dependent */
        LRESULT r = p_SendMessageW(w, EM_SETMARGINS, kMf[b % 4], MAKELPARAM(kMv[c % 4], kMv[d % 4]));
        LRESULT g = p_SendMessageW(w, EM_GETMARGINS, 0, 0);
        snprintf(v, vn, "w%d:margins:f%lu,%u,%u:%ld:%lX", wi, H(kMf[b % 4]), kMv[c % 4], kMv[d % 4], (long)r,
                 H((DWORD)g));
    } else if (op == 7 || op == 10) {
        S3.mode = (int)(b % 7);
        LRESULT r = p_SendMessageW(w, EM_SETWORDBREAKPROC, 0, op == 7 ? (LPARAM)wb_proc : 0);
        LRESULT g = p_SendMessageW(w, EM_GETWORDBREAKPROC, 0, 0);
        snprintf(v, vn, "w%d:setwb:%s,m%d:%ld:get=%s", wi, op == 7 ? "own" : "null", S3.mode, (long)r,
                 g == (LRESULT)wb_proc ? "own" : g ? "other" : "null");
    } else if (op == 8) {
        BYTE ks[256], saved[256];
        int pos = kSelPos[b % 6];
        UINT vk = (c & 1) ? VK_RIGHT : VK_LEFT;
        memset(ks, 0, sizeof(ks));
        p_GetKeyboardState(saved);
        ks[VK_CONTROL] = ks[VK_LCONTROL] = 0x80;
        if (d & 1) ks[VK_SHIFT] = ks[VK_LSHIFT] = 0x80;
        p_SendMessageW(w, EM_SETSEL, (WPARAM)pos, (LPARAM)pos);
        S3.calls = 0; S3.code0 = S3.ich0 = S3.cch0 = -9; S3.th = 0;
        p_SetKeyboardState(ks);
        LRESULT r = p_SendMessageW(w, WM_KEYDOWN, vk, 0x00000001);
        p_SetKeyboardState(saved);
        edit_sel(w, t, sizeof(t));
        LRESULT g = p_SendMessageW(w, EM_GETWORDBREAKPROC, 0, 0);
        snprintf(v, vn, "w%d:ctrl%s%s@%d:%ld:%s:wb=%s,m%d:calls%d,c%d,i%d,n%d,h%08lX", wi, vk == VK_RIGHT ? "R" : "L",
                 (d & 1) ? "S" : "", pos, (long)r, t, g == (LRESULT)wb_proc ? "own" : g ? "other" : "null", S3.mode,
                 S3.calls > 9 ? 9 : S3.calls, S3.code0, S3.ich0, S3.cch0, H(S3.th));
    } else if (op == 9) {
        if (!p_SetPathWordBreakProc) { snprintf(v, vn, "w%d:pathwb:noapi", wi); return; }
        HRESULT hr = p_SetPathWordBreakProc(w, (BOOL)(b & 1));
        LRESULT g = p_SendMessageW(w, EM_GETWORDBREAKPROC, 0, 0);
        snprintf(v, vn, "w%d:pathwb:%lu:%08lX:get=%s", wi, H(b & 1), H(hr), g == (LRESULT)wb_proc ? "own" : g ? "other" : "null");
    } else {
        WCHAR buf[8];
        uint32_t mv = b % 4;
        LRESULT r;
        memset(buf, 0x55, sizeof(buf));
        if (mv == 0) r = p_SendMessageW(w, WM_GETTEXT, (WPARAM)(c % 3), (LPARAM)buf);
        else if (mv == 1) r = p_SendMessageW(w, EM_GETSEL, 0, 0);
        else if (mv == 2) r = p_SendMessageW(w, EM_SETSEL, (WPARAM)-1, 0);
        else r = p_SendMessageW(w, EM_LINELENGTH, (WPARAM)0x7FFFFFFF, 0);
        edit_sel(w, t, sizeof(t));
        snprintf(v, vn, "w%d:edge:%lu,%lu:%lX:%s:b%04X", wi, H(mv), H(c % 3), H((DWORD)r), t, buf[0]);
    }
}

static void fuzz_edit_wb(void)
{
    const uint64_t seed = 0x8203ED17B0A50001ULL;
    HMODULE u = LoadLibraryA("user32.dll"), sh = LoadLibraryA("shell32.dll");
    LoadLibraryA("comctl32.dll");
    LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, SendMessageW); LOAD(u, SetKeyboardState);
    LOAD(u, GetKeyboardState);
    LOAD(sh, SetPathWordBreakProc);
    if (!p_SetPathWordBreakProc) { HMODULE sl = LoadLibraryA("shlwapi.dll"); LOAD(sl, SetPathWordBreakProc); }
    int ok = p_CreateWindowExW && p_DestroyWindow && p_SendMessageW && p_SetKeyboardState && p_GetKeyboardState;
    memset(&S3, 0, sizeof(S3));
    if (ok) {
        S3.w[0] = p_CreateWindowExW(0, L"EDIT", L"", WS_POPUP | ES_MULTILINE | ES_AUTOHSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN,
                                    0, 0, 200, 100, NULL, NULL, NULL, NULL);
        S3.w[1] = p_CreateWindowExW(0, L"EDIT", L"", WS_POPUP | ES_AUTOHSCROLL, 0, 0, 200, 24, NULL, NULL, NULL, NULL);
        ok = S3.w[0] && S3.w[1];
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.edit_wb.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        edit_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 2; i++) if (S3.w[i]) p_DestroyWindow(S3.w[i]);
}

/* =========================================================================
 * DOMAIN 4: crypt32 ASN.1 time decoding/encoding (X509_CHOICE_OF_TIME, X509_CERT_TO_BE_SIGNED), advapi32 SIDs with
 *           0..10 sub-authorities, RtlEncryptMemory/RtlDecryptMemory vs CryptProtectMemory/CryptUnprotectMemory (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
static BOOL (WINAPI *p_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *);
static BOOL (WINAPI *p_CryptProtectMemory)(void *, DWORD, DWORD);
static BOOL (WINAPI *p_CryptUnprotectMemory)(void *, DWORD, DWORD);
static BOOL (WINAPI *p_AllocateAndInitializeSid)(SID_IDENTIFIER_AUTHORITY *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD,
                                                 DWORD, DWORD, DWORD, PSID *);
static void *(WINAPI *p_FreeSid)(PSID);
static BOOL (WINAPI *p_IsValidSid)(PSID);
static DWORD (WINAPI *p_GetLengthSid)(PSID);
static BOOL (WINAPI *p_EqualSid)(PSID, PSID);
static BOOL (WINAPI *p_EqualPrefixSid)(PSID, PSID);
static BOOL (WINAPI *p_ConvertSidToStringSidW)(PSID, LPWSTR *);
static LONG (WINAPI *p_SystemFunction040)(void *, ULONG, ULONG);
static LONG (WINAPI *p_SystemFunction041)(void *, ULONG, ULONG);

#define SW_X509 0x00000001u /* X509_ASN_ENCODING */
#define SW_TBS ((LPCSTR)2)            /* X509_CERT_TO_BE_SIGNED */
#define SW_CHOICE_TIME ((LPCSTR)30)   /* X509_CHOICE_OF_TIME */

/* { DER tag, value }: GeneralizedTime (0x18) and UTCTime (0x17) edge values, then malformed ones. */
static const struct { BYTE tag; const char *s; } kTimes[20] = {
    { 0x18, "00000101000000Z" }, { 0x18, "16001231235959Z" }, { 0x18, "16010101000000Z" }, { 0x18, "20500101000000Z" },
    { 0x18, "99991231235959Z" }, { 0x18, "20241231235959.123Z" }, { 0x18, "20240229120000Z" },
    { 0x18, "20230229120000Z" }, { 0x18, "2024010112Z" }, { 0x18, "20240101000000+0100" }, { 0x18, "20240101000000" },
    { 0x18, "2024013A000000Z" }, { 0x17, "491231235959Z" }, { 0x17, "500101000000Z" }, { 0x17, "000101000000Z" },
    { 0x17, "991231235959Z" }, { 0x17, "4912312359Z" }, { 0x17, "491231235959+0130" }, { 0x17, "49123123595Z" },
    { 0x04, "491231235959Z" },
};
static const WORD kEncYear[8] = { 1601, 1949, 1950, 2049, 2050, 9999, 2024, 30827 };

static struct { PSID sid[2]; } S4;

static size_t der_put(BYTE *o, BYTE tag, const BYTE *body, size_t n)
{
    size_t h = 2;
    o[0] = tag;
    if (n < 128) o[1] = (BYTE)n;
    else { o[1] = 0x81; o[2] = (BYTE)n; h = 3; }
    memmove(o + h, body, n);
    return h + n;
}

static size_t time_der(BYTE *o, uint32_t ti)
{
    return der_put(o, kTimes[ti % 20].tag, (const BYTE *)kTimes[ti % 20].s, strlen(kTimes[ti % 20].s));
}

/* Minimal TBSCertificate: optional v3 tag, serial, sha256RSA, CN=sw82 issuer/subject, chosen validity, RSA key. */
static size_t tbs_der(BYTE *o, uint32_t nb, uint32_t na, int v1)
{
    static const BYTE kVer[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    static const BYTE kSer[] = { 0x02, 0x03, 0x01, 0x02, 0x03 };
    static const BYTE kAlg[] = { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00 };
    static const BYTE kName[] = { 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 's', 'w',
                                  '8', '2' };
    static const BYTE kSpki[] = { 0x30, 0x1a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
                                  0x01, 0x05, 0x00, 0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03 };
    BYTE body[256], val[64];
    size_t n = 0, vn = 0;
    if (!v1) { memcpy(body, kVer, sizeof(kVer)); n += sizeof(kVer); }
    memcpy(body + n, kSer, sizeof(kSer)); n += sizeof(kSer);
    memcpy(body + n, kAlg, sizeof(kAlg)); n += sizeof(kAlg);
    memcpy(body + n, kName, sizeof(kName)); n += sizeof(kName);
    vn += time_der(val + vn, nb);
    vn += time_der(val + vn, na);
    n += der_put(body + n, 0x30, val, vn);
    memcpy(body + n, kName, sizeof(kName)); n += sizeof(kName);
    memcpy(body + n, kSpki, sizeof(kSpki)); n += sizeof(kSpki);
    return der_put(o, 0x30, body, n);
}

static void sid_str(PSID s, char *o, size_t on)
{
    WCHAR *w = NULL;
    if (!s) { snprintf(o, on, "-"); return; }
    if (!p_ConvertSidToStringSidW(s, &w) || !w) { snprintf(o, on, "cv%lu", H(GetLastError())); return; }
    w2a(w, 128, o, on);
    LocalFree(w);
}

static void crypt_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    if (op <= 1) {
        BYTE der[48];
        FILETIME ft = { 0xAAAAAAAA, 0xAAAAAAAA };
        size_t n = time_der(der, b);
        DWORD len = (DWORD)n, cb = sizeof(ft);
        if (c % 6 == 0) len = (DWORD)n - 1;          /* truncated */
        if (c % 6 == 1) der[1] = 0x80;              /* indefinite length */
        int sz = c % 6 == 2;                        /* size query */
        SetLastError(0);
        BOOL r = p_CryptDecodeObjectEx(SW_X509, SW_CHOICE_TIME, der, len, 0, NULL, sz ? NULL : &ft, &cb);
        DWORD e = GetLastError();
        snprintf(v, vn, "dtime:%lu,m%lu:%d:%08lX:cb%lu:%08lX%08lX", H(b % 20), H(c % 6 < 3 ? c % 6 : 9), r, H(r ? 0 : e),
                 H(cb), H(r && !sz ? ft.dwHighDateTime : 0), H(r && !sz ? ft.dwLowDateTime : 0));
    } else if (op == 2) {
        SYSTEMTIME st;
        FILETIME ft;
        BYTE out[32];
        memset(&st, 0, sizeof(st));
        st.wYear = kEncYear[b % 8];
        st.wMonth = (WORD)(b % 8 == 1 || b % 8 == 3 ? 12 : 1);
        st.wDay = (WORD)(b % 8 == 1 || b % 8 == 3 ? 31 : 1);
        st.wHour = (WORD)(b % 8 == 1 || b % 8 == 3 ? 23 : 0);
        st.wMinute = st.wSecond = (WORD)(b % 8 == 1 || b % 8 == 3 ? 59 : 0);
        st.wMilliseconds = (WORD)((c & 1) ? 500 : 0);
        BOOL okt = SystemTimeToFileTime(&st, &ft);
        if (!okt) { ft.dwHighDateTime = 0x7FFFFFFF; ft.dwLowDateTime = 0xFFFFFFFF; }
        DWORD cb = (d & 1) ? 4 : sizeof(out);
        memset(out, 0, sizeof(out));
        SetLastError(0);
        BOOL r = p_CryptEncodeObjectEx(SW_X509, SW_CHOICE_TIME, &ft, 0, NULL, out, &cb);
        DWORD e = GetLastError();
        char hx[72];
        size_t k = 0;
        for (DWORD i = 0; r && i < cb && i < 32; i++) k += (size_t)snprintf(hx + k, sizeof(hx) - k, "%02X", out[i]);
        hx[k] = 0;
        snprintf(v, vn, "etime:y%u,ms%d,st%d,c%lu:%d:%08lX:cb%lu:%s", st.wYear, (c & 1) ? 500 : 0, okt, H(cb == 4 ? 4 : 32),
                 r, H(r ? 0 : e), H(cb), hx);
    } else if (op == 3) {
        BYTE der[256];
        size_t n = tbs_der(der, b, c, (int)(d & 1));
        DWORD len = (DWORD)n;
        if ((d >> 1) % 4 == 1) len--;               /* truncated */
        if ((d >> 1) % 4 == 2) der[len++] = 0x00;   /* trailing byte */
        CERT_INFO *ci = NULL;
        DWORD cb = 0;
        SetLastError(0);
        BOOL r = p_CryptDecodeObjectEx(SW_X509, SW_TBS, der, len, 0x8000 /* CRYPT_DECODE_ALLOC_FLAG */, NULL, &ci, &cb);
        DWORD e = GetLastError();
        if (r && ci) {
            snprintf(v, vn, "tbs:%lu,%lu,v1%lu,m%lu:1:ver%lu,ser%lu,nb%08lX%08lX,na%08lX%08lX,alg'%.24s',iss%lu,key'%.24s'",
                     H(b % 20), H(c % 20), H(d & 1), H((d >> 1) % 4), H(ci->dwVersion), H(ci->SerialNumber.cbData),
                     H(ci->NotBefore.dwHighDateTime), H(ci->NotBefore.dwLowDateTime), H(ci->NotAfter.dwHighDateTime),
                     H(ci->NotAfter.dwLowDateTime), ci->SignatureAlgorithm.pszObjId ? ci->SignatureAlgorithm.pszObjId : "-",
                     H(ci->Issuer.cbData),
                     ci->SubjectPublicKeyInfo.Algorithm.pszObjId ? ci->SubjectPublicKeyInfo.Algorithm.pszObjId : "-");
            LocalFree(ci);
        } else {
            snprintf(v, vn, "tbs:%lu,%lu,v1%lu,m%lu:0:%08lX", H(b % 20), H(c % 20), H(d & 1), H((d >> 1) % 4), H(e));
        }
    } else if (op == 4 || op == 5) {
        static const SID_IDENTIFIER_AUTHORITY kAuth[4] = { { { 0, 0, 0, 0, 0, 5 } }, { { 0, 0, 0, 0, 0, 1 } },
                                                           { { 0, 0, 0, 0, 0, 0 } }, { { 1, 2, 3, 4, 5, 6 } } };
        SID_IDENTIFIER_AUTHORITY au = kAuth[b % 4];
        uint32_t slot = a & 1;
        BYTE cnt = (BYTE)(c % 11);
        PSID s = NULL;
        SetLastError(0);
        BOOL r = p_AllocateAndInitializeSid(&au, cnt, 32, 544 + (d % 3), d % 7, 1, 2, 3, 4, 0xFFFFFFFFu, &s);
        DWORD e = GetLastError();
        char t[96];
        sid_str(r ? s : NULL, t, sizeof(t));
        snprintf(v, vn, "sid:%lu,a%lu,n%u:%d:%lu:valid%d,len%lu:'%s'", H(slot), H(b % 4), cnt, r, H(r ? 0 : e),
                 r ? p_IsValidSid(s) : -1, H(r ? p_GetLengthSid(s) : 0), t);
        if (r) {
            if (S4.sid[slot]) p_FreeSid(S4.sid[slot]);
            S4.sid[slot] = s;
        }
    } else if (op == 6) {
        PSID x = S4.sid[0], y = S4.sid[1];
        int eq = -1, pre = -1;
        if (x && y) { eq = p_EqualSid(x, y); pre = p_EqualPrefixSid(x, y); }
        snprintf(v, vn, "sideq:%d%d:eq%d,pre%d", x != NULL, y != NULL, eq, pre);
    } else {
        static const ULONG kLen[6] = { 0, 8, 16, 24, 7, 15 };
        static const ULONG kFl[4] = { 0, 1, 2, 7 };
        static BYTE buf[32], orig[32];
        ULONG len = kLen[b % 6], fl = kFl[c % 4];
        uint32_t way = d % 3; /* 0: Rtl->Rtl, 1: Rtl->Crypt, 2: Crypt->Rtl */
        for (int i = 0; i < 32; i++) orig[i] = (BYTE)(i * 7 + b);
        memcpy(buf, orig, sizeof(buf));
        SetLastError(0);
        LONG s1 = 0;
        BOOL c1 = TRUE;
        DWORD e1 = 0;
        if (way == 2) { c1 = p_CryptProtectMemory(buf, len, fl); e1 = c1 ? 0 : GetLastError(); }
        else s1 = p_SystemFunction040(buf, len, fl);
        int changed = memcmp(buf, orig, len) != 0;
        LONG s2 = 0;
        BOOL c2 = TRUE;
        DWORD e2 = 0;
        SetLastError(0);
        if (way == 1) { c2 = p_CryptUnprotectMemory(buf, len, fl); e2 = c2 ? 0 : GetLastError(); }
        else s2 = p_SystemFunction041(buf, len, fl);
        int back = memcmp(buf, orig, len) == 0 && memcmp(buf + len, orig + len, sizeof(buf) - len) == 0;
        snprintf(v, vn, "mem:w%lu,l%lu,f%lu:%08lX,%d,%lu:chg%d:%08lX,%d,%lu:back%d", H(way), H(len), H(fl), H(s1), c1,
                 H(e1), changed, H(s2), c2, H(e2), back);
    }
}

static void fuzz_crypt_t2(void)
{
    const uint64_t seed = 0x8204C7D9E1F20001ULL;
    HMODULE c = LoadLibraryA("crypt32.dll"), ad = LoadLibraryA("advapi32.dll");
    LOAD(c, CryptDecodeObjectEx); LOAD(c, CryptEncodeObjectEx); LOAD(c, CryptProtectMemory); LOAD(c, CryptUnprotectMemory);
    LOAD(ad, AllocateAndInitializeSid); LOAD(ad, FreeSid); LOAD(ad, IsValidSid); LOAD(ad, GetLengthSid); LOAD(ad, EqualSid);
    LOAD(ad, EqualPrefixSid); LOAD(ad, ConvertSidToStringSidW); LOAD(ad, SystemFunction040); LOAD(ad, SystemFunction041);
    int ok = p_CryptDecodeObjectEx && p_CryptEncodeObjectEx && p_CryptProtectMemory && p_CryptUnprotectMemory &&
             p_AllocateAndInitializeSid && p_FreeSid && p_IsValidSid && p_GetLengthSid && p_EqualSid && p_EqualPrefixSid &&
             p_ConvertSidToStringSidW && p_SystemFunction040 && p_SystemFunction041;
    memset(&S4, 0, sizeof(S4));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.crypt_t2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), cc = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        crypt_step(op, a, b, cc, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 2; i++) if (S4.sid[i]) p_FreeSid(S4.sid[i]);
}

/* =========================================================================
 * DOMAIN 5: quartz filter graph (IGraphBuilder/IMediaControl/IMediaSeeking/IMediaEvent/IMediaFilter), system reference
 *           clock advises, memory allocator + samples, qedit sample grabber media types (200 steps).
 *           Absolute clock times are never logged, only relations and HRESULTs.
 * ========================================================================= */
static const GUID G_CLSID_FilterGraph = { 0xE436EBB3u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_CLSID_SystemClock = { 0xE436EBB1u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_CLSID_MemoryAllocator = { 0x1E651CC0u, 0xB199u, 0x11D0u, { 0x82, 0x12, 0x00, 0xC0, 0x4F, 0xC3, 0x2C, 0x45 } };
static const GUID G_CLSID_SampleGrabber = { 0xC1F400A0u, 0x3F08u, 0x11D3u, { 0x9F, 0x0B, 0x00, 0x60, 0x08, 0x03, 0x9E, 0x37 } };
static const GUID G_IID_IGraphBuilder = { 0x56A868A9u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMediaControl = { 0x56A868B1u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMediaSeeking = { 0x36B73880u, 0xC2C8u, 0x11CFu, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID G_IID_IMediaEvent = { 0x56A868B6u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMediaFilter = { 0x56A86899u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IReferenceClock = { 0x56A86897u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMemAllocator = { 0x56A8689Cu, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IBaseFilter = { 0x56A86895u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_ISampleGrabber = { 0x6B652FFFu, 0x11FEu, 0x4FCEu, { 0x92, 0xAD, 0x02, 0x66, 0xB5, 0xD7, 0xC7, 0x8F } };
static const GUID G_TIME_FORMAT_MEDIA_TIME = { 0x7B785574u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID G_TIME_FORMAT_FRAME = { 0x7B785570u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID G_MEDIATYPE_Video = { 0x73646976u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID G_MEDIATYPE_Audio = { 0x73647561u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID G_MEDIASUBTYPE_RGB24 = { 0xE436EB7Du, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_FORMAT_VideoInfo = { 0x05589F80u, 0xC356u, 0x11CEu, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const GUID G_GUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

typedef LONGLONG SW_RT;
typedef struct { long cBuffers, cbBuffer, cbAlign, cbPrefix; } SW_ALLOCPROPS;
typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} SW_AMMT;

static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static void (WINAPI *p_CoTaskMemFree)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrV)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrP)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrPP)(void *, void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrL)(void *, LONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrLP)(void *, LONG, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrRt)(void *, SW_RT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrDbl)(void *, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AddFilter)(void *, void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FindByName)(void *, const WCHAR *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Advise)(void *, SW_RT, SW_RT, DWORD_PTR, DWORD_PTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Unadvise)(void *, DWORD_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetEvent)(void *, long *, LONG_PTR *, LONG_PTR *, long);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FreeEvent)(void *, long, LONG_PTR, LONG_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBuffer)(void *, void **, SW_RT *, SW_RT *, DWORD);
typedef long (STDMETHODCALLTYPE *PFN_LongGet)(void *);
/* vtable slots */
enum { FG_ADD = 3, FG_REMOVE = 4, FG_FIND = 6, FG_DEFSYNC = 10, MC_RUN = 7, MC_PAUSE = 8, MC_STOP = 9, MC_STATE = 10,
       MS_CAPS = 3, MS_ISFMT = 5, MS_GETFMT = 7, MS_SETFMT = 9, MS_DUR = 10, MS_SETRATE = 17, MS_GETRATE = 18,
       ME_GETEVENT = 8, ME_FREE = 12, MF_SETSYNC = 8, MF_GETSYNC = 9, RC_TIME = 3, RC_ADVISE = 4, RC_PERIODIC = 5,
       RC_UNADVISE = 6, MA_SETPROPS = 3, MA_GETPROPS = 4, MA_COMMIT = 5, MA_DECOMMIT = 6, MA_GETBUF = 7, SM_PTR = 3,
       SM_SIZE = 4, SM_GETTIME = 5, SM_SETTIME = 6, SM_ISSYNC = 7, SM_SETSYNC = 8, SM_ACTLEN = 11, SM_SETACTLEN = 12,
       SG_ONESHOT = 3, SG_SETMT = 4, SG_GETMT = 5, SG_BUFSAMPLES = 6, SG_CURBUF = 7 };

static struct {
    void *gb, *mc, *ms, *me, *mf, *clock, *alloc, *grab, *sg, *sample[2];
    DWORD_PTR future[2];
    HANDLE ev_future;
    int ran, in_graph, com;
} S5;

static void ds_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)a;
    if (op == 0) {
        uint32_t sub = b % 5;
        HRESULT hr = E_FAIL;
        if (!S5.mc) { snprintf(v, vn, "mc:none"); return; }
        if (sub == 0) { hr = VCALL(S5.mc, MC_RUN, PFN_HrV)(S5.mc); S5.ran = 1; }
        else if (sub == 1) hr = VCALL(S5.mc, MC_PAUSE, PFN_HrV)(S5.mc);
        else if (sub == 2) hr = VCALL(S5.mc, MC_STOP, PFN_HrV)(S5.mc);
        LONG st = -1;
        HRESULT hs = VCALL(S5.mc, MC_STATE, PFN_HrLP)(S5.mc, 200, &st);
        snprintf(v, vn, "mc:%lu:%08lX:state%08lX,%ld", H(sub), H(sub < 3 ? hr : 0), H(hs), (long)st);
    } else if (op == 1) {
        uint32_t sub = b % 4;
        HRESULT hr;
        if (!S5.gb || !S5.grab) { snprintf(v, vn, "graph:none"); return; }
        if (sub == 0) { hr = VCALL(S5.gb, FG_ADD, PFN_AddFilter)(S5.gb, S5.grab, (c & 1) ? L"grab" : NULL); if (SUCCEEDED(hr)) S5.in_graph = 1; }
        else if (sub == 1) { hr = VCALL(S5.gb, FG_REMOVE, PFN_HrP)(S5.gb, S5.grab); if (SUCCEEDED(hr)) S5.in_graph = 0; }
        else if (sub == 2) hr = VCALL(S5.gb, FG_DEFSYNC, PFN_HrV)(S5.gb);
        else {
            void *f = NULL;
            hr = VCALL(S5.gb, FG_FIND, PFN_FindByName)(S5.gb, (c & 1) ? L"grab" : L"nope", &f);
            snprintf(v, vn, "graph:find:%lu:%08lX:same%d,in%d", H(c & 1), H(hr), f == S5.grab && f != NULL, S5.in_graph);
            com_rel(f);
            return;
        }
        snprintf(v, vn, "graph:%lu,n%lu:%08lX:in%d", H(sub), H(c & 1), H(hr), S5.in_graph);
    } else if (op == 2) {
        uint32_t sub = b % 6;
        HRESULT hr;
        if (!S5.ms) { snprintf(v, vn, "seek:none"); return; }
        if (sub == 0) { DWORD caps = 0xFFFF; hr = VCALL(S5.ms, MS_CAPS, PFN_HrP)(S5.ms, &caps); snprintf(v, vn, "seek:caps:%08lX:%lX", H(hr), H(SUCCEEDED(hr) ? caps : 0)); }
        else if (sub == 1) { hr = VCALL(S5.ms, MS_ISFMT, PFN_HrP)(S5.ms, (void *)((c & 1) ? &G_TIME_FORMAT_FRAME : &G_TIME_FORMAT_MEDIA_TIME)); snprintf(v, vn, "seek:isfmt:%lu:%08lX", H(c & 1), H(hr)); }
        else if (sub == 2) {
            GUID g;
            memset(&g, 0, sizeof(g));
            hr = VCALL(S5.ms, MS_GETFMT, PFN_HrP)(S5.ms, &g);
            snprintf(v, vn, "seek:getfmt:%08lX:mt%d", H(hr), !memcmp(&g, &G_TIME_FORMAT_MEDIA_TIME, sizeof(g)));
        } else if (sub == 3) {
            hr = VCALL(S5.ms, MS_SETFMT, PFN_HrP)(S5.ms, (void *)((c & 1) ? &G_TIME_FORMAT_FRAME : &G_TIME_FORMAT_MEDIA_TIME));
            snprintf(v, vn, "seek:setfmt:%lu:%08lX", H(c & 1), H(hr));
        } else if (sub == 4) {
            SW_RT dur = -7;
            hr = VCALL(S5.ms, MS_DUR, PFN_HrP)(S5.ms, &dur);
            snprintf(v, vn, "seek:dur:%08lX:%lld", H(hr), (long long)(SUCCEEDED(hr) ? dur : -7));
        } else {
            static const double kRate[4] = { 0.0, 1.0, -1.0, 2.5 };
            double r = -9.0;
            HRESULT h1 = VCALL(S5.ms, MS_SETRATE, PFN_HrDbl)(S5.ms, kRate[c % 4]);
            HRESULT h2 = VCALL(S5.ms, MS_GETRATE, PFN_HrP)(S5.ms, &r);
            snprintf(v, vn, "seek:rate:%lu:%08lX:%08lX:%ld", H(c % 4), H(h1), H(h2), qn(r, 100));
        }
    } else if (op == 3) {
        if (!S5.me) { snprintf(v, vn, "event:none"); return; }
        if (S5.ran) { snprintf(v, vn, "event:ran"); return; } /* completion events after Run are timing-dependent */
        long code = -1;
        LONG_PTR p1 = 0, p2 = 0;
        HRESULT hr = VCALL(S5.me, ME_GETEVENT, PFN_GetEvent)(S5.me, &code, &p1, &p2, 0);
        if (SUCCEEDED(hr)) VCALL(S5.me, ME_FREE, PFN_FreeEvent)(S5.me, code, p1, p2);
        snprintf(v, vn, "event:%08lX:%ld", H(hr), SUCCEEDED(hr) ? code : -1);
    } else if (op == 4) {
        if (!S5.mf) { snprintf(v, vn, "sync:none"); return; }
        void *cl = NULL;
        HRESULT h1 = VCALL(S5.mf, MF_SETSYNC, PFN_HrP)(S5.mf, (c & 1) ? NULL : S5.clock);
        HRESULT h2 = VCALL(S5.mf, MF_GETSYNC, PFN_HrP)(S5.mf, &cl);
        snprintf(v, vn, "sync:%lu:%08lX:%08lX:ours%d,null%d", H(c & 1), H(h1), H(h2), cl == S5.clock && cl, cl == NULL);
        com_rel(cl);
    } else if (op == 5 || op == 6) {
        uint32_t sub = b % 6;
        SW_RT now = 0, t2 = 0;
        if (!S5.clock) { snprintf(v, vn, "clock:none"); return; }
        HRESULT ht = VCALL(S5.clock, RC_TIME, PFN_HrP)(S5.clock, &now);
        if (sub == 0) {
            HRESULT h2 = VCALL(S5.clock, RC_TIME, PFN_HrP)(S5.clock, &t2);
            HRESULT hn = VCALL(S5.clock, RC_TIME, PFN_HrP)(S5.clock, NULL);
            snprintf(v, vn, "clock:time:%d,%d:mono%d:null%08lX", SUCCEEDED(ht), SUCCEEDED(h2), t2 >= now, H(hn));
        } else if (sub == 1) { /* already due: fires promptly */
            HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
            DWORD_PTR ck = 0;
            HRESULT hr = VCALL(S5.clock, RC_ADVISE, PFN_Advise)(S5.clock, now - 100000, (c & 1) ? 0 : 50000, (DWORD_PTR)ev, &ck);
            DWORD w = SUCCEEDED(hr) ? WaitForSingleObject(ev, 2000) : 0xFFFF;
            HRESULT hu = SUCCEEDED(hr) ? VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, ck) : 0;
            CloseHandle(ev);
            /* a fired one-shot advise may or may not still be listed when Unadvise runs: only success is stable */
            snprintf(v, vn, "clock:past:%lu:%08lX:wait%lu:un%d", H(c & 1), H(hr), H(w), SUCCEEDED(hu));
        } else if (sub == 2) { /* an hour ahead: never fires during the pack */
            uint32_t sl = c & 1;
            HRESULT hu = S_FALSE, hr;
            if (S5.future[sl]) { hu = VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, S5.future[sl]); S5.future[sl] = 0; }
            hr = VCALL(S5.clock, RC_ADVISE, PFN_Advise)(S5.clock, now + 36000000000LL, 0, (DWORD_PTR)S5.ev_future, &S5.future[sl]);
            if (FAILED(hr)) S5.future[sl] = 0;
            snprintf(v, vn, "clock:future:%lu:old%08lX:%08lX:sig%lu", H(sl), H(hu), H(hr), H(WaitForSingleObject(S5.ev_future, 0)));
        } else if (sub == 3) {
            uint32_t sl = c & 1;
            HRESULT h1 = VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, S5.future[sl]);
            HRESULT h2 = VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, S5.future[sl]);
            snprintf(v, vn, "clock:unadvise:%lu,h%d:%08lX:%08lX", H(sl), S5.future[sl] != 0, H(h1), H(h2));
            S5.future[sl] = 0;
        } else if (sub == 4) { /* misuse: NULL event, NULL cookie, sum overflow, zero/negative period */
            DWORD_PTR ck = 0;
            uint32_t mv = c % 5;
            HRESULT hr;
            if (mv == 0) hr = VCALL(S5.clock, RC_ADVISE, PFN_Advise)(S5.clock, now, 0, 0, &ck);
            else if (mv == 1) hr = VCALL(S5.clock, RC_ADVISE, PFN_Advise)(S5.clock, now, 0, (DWORD_PTR)S5.ev_future, NULL);
            else if (mv == 2) hr = VCALL(S5.clock, RC_ADVISE, PFN_Advise)(S5.clock, 0x7FFFFFFFFFFFFFFFLL, 1, (DWORD_PTR)S5.ev_future, &ck);
            else if (mv == 3) hr = VCALL(S5.clock, RC_PERIODIC, PFN_Advise)(S5.clock, now, 0, (DWORD_PTR)S5.ev_future, &ck);
            else hr = VCALL(S5.clock, RC_PERIODIC, PFN_Advise)(S5.clock, now, -5, (DWORD_PTR)S5.ev_future, &ck);
            if (SUCCEEDED(hr) && ck) VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, ck);
            snprintf(v, vn, "clock:misuse:%lu:%08lX", H(mv), H(hr));
        } else {
            HANDLE sem = CreateSemaphoreW(NULL, 0, 100, NULL);
            DWORD_PTR ck = 0;
            HRESULT hr = VCALL(S5.clock, RC_PERIODIC, PFN_Advise)(S5.clock, now, 20000 /* 2 ms */, (DWORD_PTR)sem, &ck);
            DWORD w = SUCCEEDED(hr) ? WaitForSingleObject(sem, 2000) : 0xFFFF;
            HRESULT hu = SUCCEEDED(hr) ? VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, ck) : 0;
            CloseHandle(sem);
            snprintf(v, vn, "clock:periodic:%08lX:wait%lu:un%08lX", H(hr), H(w), H(hu));
        }
    } else if (op == 7 || op == 8) {
        static const long kCnt[4] = { 0, 1, 2, 3 }, kCb[4] = { 0, 1, 4096, -1 }, kAl[4] = { 0, 1, 3, 16 }, kPre[2] = { 0, 8 };
        uint32_t sub = b % 5;
        if (!S5.alloc) { snprintf(v, vn, "alloc:none"); return; }
        if (sub == 0) {
            SW_ALLOCPROPS rq = { kCnt[c % 4], kCb[(c >> 2) % 4], kAl[(c >> 4) % 4], kPre[(c >> 6) & 1] };
            SW_ALLOCPROPS ac = { -1, -1, -1, -1 };
            HRESULT hr = VCALL(S5.alloc, MA_SETPROPS, PFN_HrPP)(S5.alloc, &rq, &ac);
            snprintf(v, vn, "alloc:set:%ld,%ld,%ld,%ld:%08lX:%ld,%ld,%ld,%ld", rq.cBuffers, rq.cbBuffer, rq.cbAlign,
                     rq.cbPrefix, H(hr), ac.cBuffers, ac.cbBuffer, ac.cbAlign, ac.cbPrefix);
        } else if (sub == 1) {
            SW_ALLOCPROPS ac = { -1, -1, -1, -1 };
            HRESULT hr = VCALL(S5.alloc, MA_GETPROPS, PFN_HrP)(S5.alloc, &ac);
            snprintf(v, vn, "alloc:get:%08lX:%ld,%ld,%ld,%ld", H(hr), ac.cBuffers, ac.cbBuffer, ac.cbAlign, ac.cbPrefix);
        } else if (sub == 2) {
            HRESULT hr = (c & 1) ? VCALL(S5.alloc, MA_DECOMMIT, PFN_HrV)(S5.alloc) : VCALL(S5.alloc, MA_COMMIT, PFN_HrV)(S5.alloc);
            snprintf(v, vn, "alloc:%s:%08lX", (c & 1) ? "decommit" : "commit", H(hr));
        } else if (sub == 3) {
            static const DWORD kGf[3] = { 4, 5, 6 }; /* AM_GBF_NOWAIT always: a full pool must never block */
            uint32_t sl = c & 1;
            void *smp = NULL;
            com_clear(&S5.sample[sl]);
            HRESULT hr = VCALL(S5.alloc, MA_GETBUF, PFN_GetBuffer)(S5.alloc, &smp, NULL, NULL, kGf[(c >> 1) % 3]);
            if (FAILED(hr)) { com_rel(smp); smp = NULL; }
            S5.sample[sl] = smp;
            long sz = smp ? VCALL(smp, SM_SIZE, PFN_LongGet)(smp) : -1;
            snprintf(v, vn, "alloc:getbuf:%lu,f%lu:%08lX:size%ld", H(sl), H(kGf[(c >> 1) % 3]), H(hr), sz);
        } else {
            uint32_t sl = c & 1, mv = (c >> 1) % 5;
            void *smp = S5.sample[sl];
            if (!smp) { snprintf(v, vn, "sample:%lu:none", H(sl)); return; }
            HRESULT hr;
            if (mv == 0) {
                BYTE *p = NULL;
                hr = VCALL(smp, SM_PTR, PFN_HrP)(smp, &p);
                SW_ALLOCPROPS ac = { 0, 0, 1, 0 };
                VCALL(S5.alloc, MA_GETPROPS, PFN_HrP)(S5.alloc, &ac);
                snprintf(v, vn, "sample:%lu:ptr:%08lX:al%d", H(sl), H(hr), p && ac.cbAlign > 0 ? ((ULONG_PTR)p % (ULONG_PTR)ac.cbAlign) == 0 : -1);
            } else if (mv == 1) {
                static const long kLen[4] = { 0, 1, 4096, 4097 };
                hr = VCALL(smp, SM_SETACTLEN, PFN_HrL)(smp, kLen[d % 4]);
                snprintf(v, vn, "sample:%lu:setlen%ld:%08lX:act%ld", H(sl), kLen[d % 4], H(hr), VCALL(smp, SM_ACTLEN, PFN_LongGet)(smp));
            } else if (mv == 2) {
                SW_RT s = -1, e = -1;
                hr = VCALL(smp, SM_GETTIME, PFN_HrPP)(smp, &s, &e);
                snprintf(v, vn, "sample:%lu:gettime:%08lX:%lld,%lld", H(sl), H(hr), (long long)(SUCCEEDED(hr) ? s : -1),
                         (long long)(SUCCEEDED(hr) ? e : -1));
            } else if (mv == 3) {
                SW_RT s = (SW_RT)(d % 100) * 1000, e = s + 400;
                hr = VCALL(smp, SM_SETTIME, PFN_HrPP)(smp, (d & 128) ? NULL : &s, (d & 256) ? NULL : &e);
                SW_RT gs = -1, ge = -1;
                HRESULT hg = VCALL(smp, SM_GETTIME, PFN_HrPP)(smp, &gs, &ge);
                snprintf(v, vn, "sample:%lu:settime:%d%d:%08lX:%08lX:%lld,%lld", H(sl), !(d & 128), !(d & 256), H(hr), H(hg),
                         (long long)gs, (long long)ge);
            } else {
                HRESULT h0 = VCALL(smp, SM_ISSYNC, PFN_HrV)(smp);
                hr = VCALL(smp, SM_SETSYNC, PFN_HrL)(smp, (LONG)(d & 1));
                snprintf(v, vn, "sample:%lu:sync:%08lX:%08lX:%08lX", H(sl), H(h0), H(hr), H(VCALL(smp, SM_ISSYNC, PFN_HrV)(smp)));
            }
        }
    } else {
        uint32_t sub = b % 5;
        HRESULT hr;
        if (!S5.sg) { snprintf(v, vn, "grab:none"); return; }
        if (sub == 0) {
            SW_AMMT mt;
            memset(&mt, 0, sizeof(mt));
            uint32_t k = c % 4;
            mt.majortype = k == 0 ? G_MEDIATYPE_Video : k == 1 ? G_MEDIATYPE_Audio : G_GUID_NULL;
            mt.subtype = k == 0 ? G_MEDIASUBTYPE_RGB24 : G_GUID_NULL;
            mt.formattype = k == 0 ? G_FORMAT_VideoInfo : G_GUID_NULL;
            hr = VCALL(S5.sg, SG_SETMT, PFN_HrP)(S5.sg, k == 3 ? NULL : &mt);
            snprintf(v, vn, "grab:setmt:%lu:%08lX", H(k), H(hr));
        } else if (sub == 1) {
            SW_AMMT mt;
            memset(&mt, 0, sizeof(mt));
            hr = VCALL(S5.sg, SG_GETMT, PFN_HrP)(S5.sg, (c & 1) ? NULL : &mt);
            snprintf(v, vn, "grab:getmt:%lu:%08lX:vid%d", H(c & 1), H(hr), !memcmp(&mt.majortype, &G_MEDIATYPE_Video, sizeof(GUID)));
            if (SUCCEEDED(hr) && mt.pbFormat) p_CoTaskMemFree(mt.pbFormat);
            if (SUCCEEDED(hr)) com_rel(mt.pUnk);
        } else if (sub == 2) {
            hr = VCALL(S5.sg, SG_BUFSAMPLES, PFN_HrL)(S5.sg, (LONG)(c & 1));
            snprintf(v, vn, "grab:bufsamples:%lu:%08lX", H(c & 1), H(hr));
        } else if (sub == 3) {
            long sz = (c & 2) ? 16 : 0, buf[4];
            hr = VCALL(S5.sg, SG_CURBUF, PFN_HrPP)(S5.sg, &sz, (c & 1) ? buf : NULL);
            snprintf(v, vn, "grab:curbuf:%lu:%08lX:%ld", H(c % 4), H(hr), sz);
        } else {
            hr = VCALL(S5.sg, SG_ONESHOT, PFN_HrL)(S5.sg, (LONG)(c & 1));
            snprintf(v, vn, "grab:oneshot:%lu:%08lX", H(c & 1), H(hr));
        }
    }
}

static void fuzz_dshow_mt(void)
{
    const uint64_t seed = 0x8205D5A0C10C0001ULL;
    HMODULE o = LoadLibraryA("ole32.dll");
    LOAD(o, CoInitializeEx); LOAD(o, CoUninitialize); LOAD(o, CoCreateInstance); LOAD(o, CoTaskMemFree);
    char stage[64];
    memset(&S5, 0, sizeof(S5));
    snprintf(stage, sizeof(stage), "noapi");
    int ok = p_CoInitializeEx && p_CoUninitialize && p_CoCreateInstance && p_CoTaskMemFree;
    if (ok) {
        S5.com = SUCCEEDED(p_CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */));
        S5.ev_future = CreateEventW(NULL, TRUE, FALSE, NULL);
        HRESULT h1 = p_CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGraphBuilder, &S5.gb);
        HRESULT h2 = p_CoCreateInstance(&G_CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &G_IID_IReferenceClock, &S5.clock);
        HRESULT h3 = p_CoCreateInstance(&G_CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &G_IID_IMemAllocator, &S5.alloc);
        HRESULT h4 = p_CoCreateInstance(&G_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, &S5.grab);
        if (FAILED(h1)) S5.gb = NULL;
        if (FAILED(h2)) S5.clock = NULL;
        if (FAILED(h3)) S5.alloc = NULL;
        if (FAILED(h4)) S5.grab = NULL;
        if (S5.gb) {
            if (FAILED(com_qi(S5.gb, &G_IID_IMediaControl, &S5.mc))) S5.mc = NULL;
            if (FAILED(com_qi(S5.gb, &G_IID_IMediaSeeking, &S5.ms))) S5.ms = NULL;
            if (FAILED(com_qi(S5.gb, &G_IID_IMediaEvent, &S5.me))) S5.me = NULL;
            if (FAILED(com_qi(S5.gb, &G_IID_IMediaFilter, &S5.mf))) S5.mf = NULL;
        }
        if (S5.grab && FAILED(com_qi(S5.grab, &G_IID_ISampleGrabber, &S5.sg))) S5.sg = NULL;
        ok = S5.gb || S5.clock || S5.alloc || S5.grab;
        snprintf(stage, sizeof(stage), "nocom:%08lX,%08lX,%08lX,%08lX", H(h1), H(h2), H(h3), H(h4));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.dshow_mt.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        ds_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.mc) VCALL(S5.mc, MC_STOP, PFN_HrV)(S5.mc);
    for (int i = 0; i < 2; i++) {
        if (S5.future[i] && S5.clock) VCALL(S5.clock, RC_UNADVISE, PFN_Unadvise)(S5.clock, S5.future[i]);
        com_clear(&S5.sample[i]);
    }
    if (S5.alloc) VCALL(S5.alloc, MA_DECOMMIT, PFN_HrV)(S5.alloc);
    if (S5.mf) VCALL(S5.mf, MF_SETSYNC, PFN_HrP)(S5.mf, NULL);
    com_clear(&S5.sg); com_clear(&S5.mf); com_clear(&S5.me); com_clear(&S5.ms); com_clear(&S5.mc);
    com_clear(&S5.gb); com_clear(&S5.grab); com_clear(&S5.alloc); com_clear(&S5.clock);
    if (S5.ev_future) CloseHandle(S5.ev_future);
    if (S5.com) p_CoUninitialize();
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep82_oracle: 5 stateful MSI-SQL-Summary/WMI-SafeArray-BSTR/ComCtl32-Edit-WordBreak/Crypt32-Time-KeyId/"
           "DirectShow-MediaType-Clock fuzzers x 200 steps = 1000 transitions\n");
    fuzz_msi_sql2();
    fuzz_com_var2();
    fuzz_edit_wb();
    fuzz_crypt_t2();
    fuzz_dshow_mt();
    fflush(stdout);
    return 0;
}
