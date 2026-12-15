/*
 * sweep39_oracle.c - Sweep Pack 39: Deterministic-Seed Multi-Step Sequence Fuzzer #5
 *
 * Covers 5 core CRT, NLS/Locale, Timezone, & Shlwapi/URL subsystems (200 steps x 5 = 1,000):
 *   1. fuzz.crt_stdio (200 steps): fopen("w+b"/"w+"), fwrite, fread, fseek, ftell, ungetc,
 *                                  fflush, feof, clearerr, fgets, fputs, rewind on temp files
 *   2. fuzz.crt_fmt   (200 steps): snprintf, sscanf, strtol/strtoul/strtod edge cases
 *                                  (radix 0/2..36, ERANGE, hex float, NaN/Inf, sign), qsort/bsearch
 *   3. fuzz.nls       (200 steps): MultiByteToWideChar / WideCharToMultiByte (UTF8/1252/932,
 *                                  MB_ERR_INVALID_CHARS), LCMapStringEx (LOWER/UPPER/FULLWIDTH/
 *                                  HALFWIDTH), CompareStringEx (IGNORECASE/STRINGSORT/DIGITSASNUMBERS)
 *   4. fuzz.time      (200 steps): SystemTimeToFileTime, FileTimeToSystemTime,
 *                                  SystemTimeToTzSpecificLocalTime, TzSpecificLocalTimeToSystemTime
 *                                  with explicit fixed TIME_ZONE_INFORMATION (DST transitions/leaps)
 *   5. fuzz.shlwapi   (200 steps): PathCanonicalizeW, PathCombineW, PathRemoveFileSpecW,
 *                                  PathFindExtensionW, PathRenameExtensionW, PathStripPathW,
 *                                  PathMatchSpecW, UrlCanonicalizeW, UrlCombineW, UrlEscapeW,
 *                                  UrlUnescapeW, StrCmpLogicalW
 *
 * Static imports: ONLY kernel32.dll + CRT (shlwapi.dll loaded dynamically).
 */

#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494139ULL;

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

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* =========================================================================
 * DOMAIN 1: CRT stdio (binary & text CRLF) State Machine (200 steps)
 * ========================================================================= */
static void fuzz_crt_stdio(void)
{
    g_rng = 0x3901111122223333ULL;
    char tmp[MAX_PATH], paths[2][MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(paths[0], MAX_PATH, "%sTitFuzz39_%lu_bin.dat", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(paths[1], MAX_PATH, "%sTitFuzz39_%lu_txt.dat", tmp, (unsigned long)GetCurrentProcessId());

    FILE *fps[2];
    fps[0] = fopen(paths[0], "w+b");
    fps[1] = fopen(paths[1], "w+");

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.io2.%03d", step);
        uint32_t fi = rng_u32(2);
        FILE *fp = fps[fi];
        if (!fp) { emit(k, "fp:null", "0", "none"); continue; }
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* fwrite (with embedded \n to test text-mode CRLF translation!) */
            char buf[32];
            size_t len = 1 + rng_u32(24);
            for (size_t i = 0; i < len; i++)
                buf[i] = ((step + i) % 5 == 0) ? '\n' : (char)('A' + ((step + i) % 26));
            fseek(fp, 0, SEEK_CUR); /* standard C switch-to-write sync */
            size_t wr = fwrite(buf, 1, len, fp);
            long pos = ftell(fp);
            snprintf(v, sizeof(v), "fw:%zu", wr);
            snprintf(ex, sizeof(ex), "f=%u,pos=%ld", fi, pos);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* fseek + fread */
            int whence = rng_u32(3);
            long off = (whence == 0) ? (long)rng_u32(64) : (whence == 2 ? -(long)rng_u32(16) : 0L);
            int sr = fseek(fp, off, whence == 0 ? SEEK_SET : (whence == 1 ? SEEK_CUR : SEEK_END));
            char buf[32]; memset(buf, 0, sizeof(buf));
            size_t rd = fread(buf, 1, 1 + rng_u32(24), fp);
            int ef = feof(fp) != 0;
            snprintf(v, sizeof(v), "fr:%d,%zu,%d", sr, rd, ef);
            snprintf(ex, sizeof(ex), "f=%u,w=%d,crc=%08x", fi, whence, crc32_buf(buf, rd));
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* ungetc + fgetc */
            int ch = 'a' + (int)rng_u32(26);
            int u = ungetc(ch, fp);
            int ef1 = feof(fp) != 0;
            int g = fgetc(fp);
            snprintf(v, sizeof(v), "ug:%d,%d,%d", u, g, ef1);
            snprintf(ex, sizeof(ex), "f=%u", fi);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* fgets */
            fseek(fp, 0, SEEK_CUR);
            char line[24]; memset(line, 0, sizeof(line));
            char *r = fgets(line, 4 + (int)rng_u32(20), fp);
            size_t ln = r ? strlen(line) : 0;
            snprintf(v, sizeof(v), "fg:%d,%zu", r != NULL, ln);
            snprintf(ex, sizeof(ex), "f=%u,crc=%08x", fi, crc32_buf(line, ln));
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* fputs */
            fseek(fp, 0, SEEK_CUR);
            char s[20]; snprintf(s, sizeof(s), "L%d\n", step);
            int r = fputs(s, fp);
            snprintf(v, sizeof(v), "fp:%d", r >= 0);
            snprintf(ex, sizeof(ex), "f=%u,pos=%ld", fi, ftell(fp));
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* rewind + clearerr */
            rewind(fp);
            snprintf(v, sizeof(v), "rw:%ld,%d", ftell(fp), feof(fp) != 0);
            snprintf(ex, sizeof(ex), "f=%u", fi);
            emit(k, v, "0", ex);
        } else {
            /* fflush + ftell */
            int r = fflush(fp);
            snprintf(v, sizeof(v), "fl:%d,%ld", r, ftell(fp));
            snprintf(ex, sizeof(ex), "f=%u", fi);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 2; i++) {
        if (fps[i]) fclose(fps[i]);
        DeleteFileA(paths[i]);
    }
}

/* =========================================================================
 * DOMAIN 2: CRT Formatting, Parsing, & Sorting State Machine (200 steps)
 * ========================================================================= */
static int cmp_i32(const void *a, const void *b)
{
    int32_t x = *(const int32_t *)a, y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

static void fuzz_crt_fmt(void)
{
    g_rng = 0x3902222244446666ULL;
    static const char *int_strs[] = {
        "0", "-0", "42", "  +123abc", "0x1f", "0777", "99999999999999999999",
        "-99999999999999999999", "0XDeadBeef", "101010", "zz", ""
    };
    static const char *dbl_strs[] = {
        "0.0", "-0.0", "3.14159265", "1e309", "1e-400", "0x1.8p+1",
        "inf", "-INF", "nan", "  -42.5e-2xyz", "."
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.crt.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0) {
            /* snprintf formatting & truncation */
            static const char *fmts[6] = {
                "%08x|%+-5d", "%#.4x|%.3s", "%-10s|%4u", "%lld|%#llo", "%.4f|%e", "%*.*s"
            };
            uint32_t fi = rng_u32(6);
            size_t cap = (rng_u32(3) == 0) ? (1 + rng_u32(8)) : 64;
            char buf[64]; memset(buf, 0x5A, sizeof(buf));
            int n = 0;
            if (fi == 0) n = snprintf(buf, cap, fmts[0], step * 257u, (int)step - 100);
            else if (fi == 1) n = snprintf(buf, cap, fmts[1], step, "ABCDEF");
            else if (fi == 2) n = snprintf(buf, cap, fmts[2], "Titania", step * 3u);
            else if (fi == 3) n = snprintf(buf, cap, fmts[3], (long long)step * 1000000LL - 50000000LL, (unsigned long long)step * 9ULL);
            else if (fi == 4) n = snprintf(buf, cap, fmts[4], (double)((int)step - 100) * 0.125, (double)(step + 1) * 0.25);
            else n = snprintf(buf, cap, fmts[5], 8, 3, "HelloWorld");
            size_t sl = strlen(buf);
            snprintf(v, sizeof(v), "sn:%d,%zu", n, sl);
            snprintf(ex, sizeof(ex), "f=%u,cap=%zu,crc=%08x", fi, cap, crc32_buf(buf, sl));
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* strtol / strtoul */
            uint32_t si = rng_u32(12);
            static const int bases[5] = { 0, 2, 8, 10, 16 };
            int base = bases[rng_u32(5)];
            char *end = NULL;
            errno = 0;
            long val = strtol(int_strs[si], &end, base);
            int er = errno;
            snprintf(v, sizeof(v), "sl:%ld", val);
            snprintf(e, sizeof(e), "%d", er);
            snprintf(ex, sizeof(ex), "s=%u,b=%d,c=%td", si, base, end - int_strs[si]);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* strtod */
            uint32_t si = rng_u32(11);
            char *end = NULL;
            errno = 0;
            double d = strtod(dbl_strs[si], &end);
            int er = errno;
            int cls = isnan(d) ? 1 : (isinf(d) ? (d < 0 ? -2 : 2) : 0);
            int neg = signbit(d) != 0;
            snprintf(v, sizeof(v), "sd:%d,%d", cls, neg);
            snprintf(e, sizeof(e), "%d", er);
            snprintf(ex, sizeof(ex), "s=%u,c=%td,v=%.3g", si, end - dbl_strs[si], cls == 0 ? d : 0.0);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* sscanf */
            char in[48];
            snprintf(in, sizeof(in), "%d %x %s", (int)step - 50, step * 17u, "Tok42");
            int a = 0; unsigned b = 0; char tok[16] = ""; int n = 0;
            int got = sscanf(in, "%d %x %15s%n", &a, &b, tok, &n);
            snprintf(v, sizeof(v), "ss:%d,%d,%u,%d", got, a, b, n);
            snprintf(ex, sizeof(ex), "crc=%08x", crc32_buf(tok, strlen(tok)));
            emit(k, v, "0", ex);
        } else {
            /* qsort + bsearch */
            int32_t arr[16];
            for (int i = 0; i < 16; i++) arr[i] = (int32_t)(rng_u32(40) - 20);
            qsort(arr, 16, sizeof(int32_t), cmp_i32);
            int32_t key = (int32_t)(rng_u32(44) - 22);
            int32_t *f = (int32_t *)bsearch(&key, arr, 16, sizeof(int32_t), cmp_i32);
            snprintf(v, sizeof(v), "qs:%d", f != NULL);
            snprintf(ex, sizeof(ex), "k=%d,crc=%08x", (int)key, crc32_buf(arr, sizeof(arr)));
            emit(k, v, "0", ex);
        }
    }
}

/* =========================================================================
 * DOMAIN 3: NLS / Codepage / Collation / LCMapStringEx (200 steps)
 * ========================================================================= */
static void fuzz_nls(void)
{
    g_rng = 0x3903333366669999ULL;
    static const char *mb_inputs[6] = {
        "Hello World",
        "Caf\xC3\xA9 \xE2\x9C\x93",     /* valid UTF-8 */
        "\xFF\xFE invalid",              /* invalid UTF-8, valid 1252 */
        "\xE2\x82",                      /* truncated UTF-8 */
        "Stra\xC3\x9F" "e 123",          /* UTF-8 eszett */
        ""
    };
    static const LPCWSTR w_inputs[6] = {
        L"Hello_123", L"hello_123", L"item2", L"item10", L"a-b", L"ab"
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.nls.%03d", step);
        uint32_t op = rng_u32(4);

        if (op == 0) {
            /* MultiByteToWideChar */
            static const UINT cps[3] = { CP_UTF8, 1252, 932 };
            UINT cp = cps[rng_u32(3)];
            uint32_t ii = rng_u32(6);
            DWORD fl = rng_u32(2) ? MB_ERR_INVALID_CHARS : 0;
            int cap = (rng_u32(4) == 0) ? 3 : 64;
            WCHAR out[64]; memset(out, 0, sizeof(out));
            SetLastError(0);
            int r = MultiByteToWideChar(cp, fl, mb_inputs[ii], -1, out, cap);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "m2w:%d", r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "cp=%u,i=%u,fl=%lu,crc=%08x", cp, ii, (unsigned long)fl, r > 0 ? crc32_buf(out, (size_t)r * sizeof(WCHAR)) : 0u);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* WideCharToMultiByte */
            static const UINT cps[3] = { CP_UTF8, 1252, 20127 }; /* UTF-8, Latin1, US-ASCII */
            static const WCHAR wsrcs[4][8] = {
                { L'A', L'b', L'C', 0 },
                { L'C', L'a', L'f', 0x00E9, 0 },        /* Cafe with e-acute */
                { 0x00DF, 0x20AC, L'!', 0 },             /* eszett + Euro */
                { 0x3042, L'X', 0 }                      /* Hiragana A */
            };
            UINT cp = cps[rng_u32(3)];
            uint32_t si = rng_u32(4);
            BOOL used_def = FALSE;
            char out[64]; memset(out, 0, sizeof(out));
            SetLastError(0);
            int r = WideCharToMultiByte(cp, 0, wsrcs[si], -1, out, 64, NULL, (cp == CP_UTF8) ? NULL : &used_def);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "w2m:%d,%d", r, used_def != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "cp=%u,s=%u,crc=%08x", cp, si, r > 0 ? crc32_buf(out, (size_t)r) : 0u);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* LCMapStringEx (en-US) */
            static const DWORD mflags[4] = {
                LCMAP_LOWERCASE, LCMAP_UPPERCASE, LCMAP_FULLWIDTH, LCMAP_HALFWIDTH
            };
            DWORD fl = mflags[rng_u32(4)];
            uint32_t si = rng_u32(6);
            WCHAR out[64]; memset(out, 0, sizeof(out));
            SetLastError(0);
            int r = LCMapStringEx(L"en-US", fl, w_inputs[si], -1, out, 64, NULL, NULL, 0);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "lcm:%d", r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "fl=%#lx,s=%u,crc=%08x", (unsigned long)fl, si, r > 0 ? crc32_buf(out, (size_t)r * sizeof(WCHAR)) : 0u);
            emit(k, v, e, ex);
        } else {
            /* CompareStringEx (en-US) */
            static const DWORD cflags[4] = {
                0, NORM_IGNORECASE, SORT_STRINGSORT, SORT_DIGITSASNUMBERS
            };
            DWORD fl = cflags[rng_u32(4)];
            uint32_t a = rng_u32(6), b = rng_u32(6);
            SetLastError(0);
            int r = CompareStringEx(L"en-US", fl, w_inputs[a], -1, w_inputs[b], -1, NULL, NULL, 0);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "cmp:%d", r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "fl=%#lx,a=%u,b=%u", (unsigned long)fl, a, b);
            emit(k, v, e, ex);
        }
    }
}

/* =========================================================================
 * DOMAIN 4: Time & Timezone Conversion State Machine (200 steps)
 * ========================================================================= */
static void fuzz_time(void)
{
    g_rng = 0x390444448888CCCCULL;
    /* Fixed explicit US Eastern-like TZ (UTC-5 standard, UTC-4 DST: 2nd Sun Mar -> 1st Sun Nov) */
    TIME_ZONE_INFORMATION tz;
    memset(&tz, 0, sizeof(tz));
    tz.Bias = 300;
    tz.StandardDate.wMonth = 11;
    tz.StandardDate.wDayOfWeek = 0;
    tz.StandardDate.wDay = 1;
    tz.StandardDate.wHour = 2;
    tz.StandardBias = 0;
    tz.DaylightDate.wMonth = 3;
    tz.DaylightDate.wDayOfWeek = 0;
    tz.DaylightDate.wDay = 2;
    tz.DaylightDate.wHour = 2;
    tz.DaylightBias = -60;

    static const WORD years[6] = { 1969, 1970, 2000, 2024, 2025, 2040 };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.tm.%03d", step);
        SYSTEMTIME st;
        memset(&st, 0, sizeof(st));
        st.wYear = years[rng_u32(6)];
        st.wMonth = (WORD)(1 + rng_u32(12));
        st.wDay = (WORD)(1 + rng_u32(29)); /* intentionally hits Feb 29 on leap & non-leap years! */
        st.wHour = (WORD)rng_u32(24);
        st.wMinute = (WORD)rng_u32(60);
        st.wSecond = (WORD)rng_u32(60);
        st.wMilliseconds = (WORD)(rng_u32(4) * 250);

        uint32_t op = rng_u32(3);
        if (op == 0) {
            /* SystemTimeToFileTime + FileTimeToSystemTime round-trip */
            FILETIME ft = {0, 0};
            SetLastError(0);
            BOOL ok1 = SystemTimeToFileTime(&st, &ft);
            DWORD err = ok1 ? 0 : GetLastError();
            SYSTEMTIME rt; memset(&rt, 0, sizeof(rt));
            BOOL ok2 = ok1 ? FileTimeToSystemTime(&ft, &rt) : FALSE;
            snprintf(v, sizeof(v), "stf:%d,%d", ok1 != 0, ok2 != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "dow=%u,ft=%08lx%08lx", (unsigned)rt.wDayOfWeek, (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* SystemTimeToTzSpecificLocalTime */
            SYSTEMTIME loc; memset(&loc, 0, sizeof(loc));
            SetLastError(0);
            BOOL ok = SystemTimeToTzSpecificLocalTime(&tz, &st, &loc);
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "u2l:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "%04u-%02u-%02uT%02u:%02u", loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute);
            emit(k, v, e, ex);
        } else {
            /* TzSpecificLocalTimeToSystemTime */
            SYSTEMTIME utc; memset(&utc, 0, sizeof(utc));
            SetLastError(0);
            BOOL ok = TzSpecificLocalTimeToSystemTime(&tz, &st, &utc);
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "l2u:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "%04u-%02u-%02uT%02u:%02u", utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute);
            emit(k, v, e, ex);
        }
    }
}

/* =========================================================================
 * DOMAIN 5: Shlwapi Path & URL Canonicalization State Machine (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_PathCanonicalizeW)(LPWSTR, LPCWSTR);
typedef LPWSTR (WINAPI *PFN_PathCombineW)(LPWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *PFN_PathRemoveFileSpecW)(LPWSTR);
typedef LPCWSTR (WINAPI *PFN_PathFindExtensionW)(LPCWSTR);
typedef BOOL (WINAPI *PFN_PathRenameExtensionW)(LPWSTR, LPCWSTR);
typedef void (WINAPI *PFN_PathStripPathW)(LPWSTR);
typedef BOOL (WINAPI *PFN_PathMatchSpecW)(LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *PFN_UrlCanonicalizeW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
typedef HRESULT (WINAPI *PFN_UrlCombineW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
typedef HRESULT (WINAPI *PFN_UrlEscapeW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
typedef HRESULT (WINAPI *PFN_UrlUnescapeW)(LPWSTR, LPWSTR, DWORD *, DWORD);
typedef int (WINAPI *PFN_StrCmpLogicalW)(LPCWSTR, LPCWSTR);

static void fuzz_shlwapi(void)
{
    g_rng = 0x39055555AAAAFFFFULL;
    HMODULE shl = LoadLibraryW(L"shlwapi.dll");
    if (!shl) { emit("fuzz.shl.init", "FAIL", "0", "load_failed"); return; }

    PFN_PathCanonicalizeW pPathCanonicalizeW = (PFN_PathCanonicalizeW)GetProcAddress(shl, "PathCanonicalizeW");
    PFN_PathCombineW pPathCombineW = (PFN_PathCombineW)GetProcAddress(shl, "PathCombineW");
    PFN_PathRemoveFileSpecW pPathRemoveFileSpecW = (PFN_PathRemoveFileSpecW)GetProcAddress(shl, "PathRemoveFileSpecW");
    PFN_PathFindExtensionW pPathFindExtensionW = (PFN_PathFindExtensionW)GetProcAddress(shl, "PathFindExtensionW");
    PFN_PathRenameExtensionW pPathRenameExtensionW = (PFN_PathRenameExtensionW)GetProcAddress(shl, "PathRenameExtensionW");
    PFN_PathStripPathW pPathStripPathW = (PFN_PathStripPathW)GetProcAddress(shl, "PathStripPathW");
    PFN_PathMatchSpecW pPathMatchSpecW = (PFN_PathMatchSpecW)GetProcAddress(shl, "PathMatchSpecW");
    PFN_UrlCanonicalizeW pUrlCanonicalizeW = (PFN_UrlCanonicalizeW)GetProcAddress(shl, "UrlCanonicalizeW");
    PFN_UrlCombineW pUrlCombineW = (PFN_UrlCombineW)GetProcAddress(shl, "UrlCombineW");
    PFN_UrlEscapeW pUrlEscapeW = (PFN_UrlEscapeW)GetProcAddress(shl, "UrlEscapeW");
    PFN_UrlUnescapeW pUrlUnescapeW = (PFN_UrlUnescapeW)GetProcAddress(shl, "UrlUnescapeW");
    PFN_StrCmpLogicalW pStrCmpLogicalW = (PFN_StrCmpLogicalW)GetProcAddress(shl, "StrCmpLogicalW");

    static const LPCWSTR paths[8] = {
        L"C:\\a\\b\\..\\c\\.\\file.txt",
        L"C:\\..\\..\\root\\dir\\",
        L"\\\\server\\share\\x\\..\\y.tar.gz",
        L"rel\\sub\\..\\name",
        L"C:\\",
        L"dir\\noext",
        L"a\\b\\.hidden",
        L""
    };
    static const LPCWSTR urls[6] = {
        L"http://example.com/a/b/../c/./d?q=1 2#frag",
        L"https://host:443/x//y/../z",
        L"file:///C:/dir/sub/../file name.txt",
        L"../rel/page.html",
        L"/abs/path?a=b%20c",
        L"http://example.com/base/dir/index.html"
    };
    static const LPCWSTR log_strs[6] = {
        L"file2.txt", L"file10.txt", L"file02.txt", L"FILE10.TXT", L"a1b2", L"a1b10"
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.shl.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* PathCanonicalizeW */
            uint32_t pi = rng_u32(8);
            WCHAR out[MAX_PATH]; memset(out, 0, sizeof(out));
            BOOL ok = pPathCanonicalizeW(out, paths[pi]);
            snprintf(v, sizeof(v), "pc:%d", ok != 0);
            snprintf(ex, sizeof(ex), "p=%u,crc=%08x", pi, ok ? crc32_buf(out, wcslen(out) * sizeof(WCHAR)) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* PathCombineW */
            uint32_t a = rng_u32(8), b = rng_u32(8);
            WCHAR out[MAX_PATH]; memset(out, 0, sizeof(out));
            LPWSTR r = pPathCombineW(out, paths[a], paths[b]);
            snprintf(v, sizeof(v), "pcb:%d", r != NULL);
            snprintf(ex, sizeof(ex), "a=%u,b=%u,crc=%08x", a, b, r ? crc32_buf(out, wcslen(out) * sizeof(WCHAR)) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* PathRemoveFileSpecW + PathStripPathW */
            uint32_t pi = rng_u32(8);
            WCHAR b1[MAX_PATH], b2[MAX_PATH];
            wcscpy(b1, paths[pi]); wcscpy(b2, paths[pi]);
            BOOL ok = pPathRemoveFileSpecW(b1);
            pPathStripPathW(b2);
            snprintf(v, sizeof(v), "pr:%d", ok != 0);
            snprintf(ex, sizeof(ex), "p=%u,c1=%08x,c2=%08x", pi,
                     crc32_buf(b1, wcslen(b1) * sizeof(WCHAR)),
                     crc32_buf(b2, wcslen(b2) * sizeof(WCHAR)));
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* PathFindExtensionW + PathRenameExtensionW */
            uint32_t pi = rng_u32(8);
            WCHAR b[MAX_PATH]; wcscpy(b, paths[pi]);
            LPCWSTR ext = pPathFindExtensionW(b);
            uint32_t ecrc = crc32_buf(ext, wcslen(ext) * sizeof(WCHAR));
            BOOL ok = pPathRenameExtensionW(b, L".bak");
            snprintf(v, sizeof(v), "pe:%d", ok != 0);
            snprintf(ex, sizeof(ex), "p=%u,ec=%08x,bc=%08x", pi, ecrc, crc32_buf(b, wcslen(b) * sizeof(WCHAR)));
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* PathMatchSpecW */
            static const LPCWSTR specs[4] = { L"*.txt", L"*.gz;*.txt", L"*\\dir\\*", L"a\\?\\*" };
            uint32_t pi = rng_u32(8), si = rng_u32(4);
            BOOL m = pPathMatchSpecW(paths[pi], specs[si]);
            snprintf(v, sizeof(v), "pm:%d", m != 0);
            snprintf(ex, sizeof(ex), "p=%u,s=%u", pi, si);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* UrlCanonicalizeW */
            uint32_t ui = rng_u32(6);
            WCHAR out[256]; DWORD sz = 256;
            DWORD fl = rng_u32(2) ? 0x20000000u /* URL_ESCAPE_UNSAFE */ : 0u;
            HRESULT hr = pUrlCanonicalizeW(urls[ui], out, &sz, fl);
            snprintf(v, sizeof(v), "uc:%#lx,%lu", (unsigned long)hr, (unsigned long)sz);
            snprintf(ex, sizeof(ex), "u=%u,crc=%08x", ui, SUCCEEDED(hr) ? crc32_buf(out, sz * sizeof(WCHAR)) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* UrlCombineW + UrlEscapeW/UnescapeW */
            uint32_t a = rng_u32(6), b = rng_u32(6);
            WCHAR out[256], esc[256], une[256];
            DWORD sz = 256, esz = 256, usz = 256;
            HRESULT h1 = pUrlCombineW(urls[a], urls[b], out, &sz, 0);
            HRESULT h2 = SUCCEEDED(h1) ? pUrlEscapeW(out, esc, &esz, 0) : E_FAIL;
            HRESULT h3 = SUCCEEDED(h2) ? pUrlUnescapeW(esc, une, &usz, 0) : E_FAIL;
            snprintf(v, sizeof(v), "ul:%#lx,%#lx,%#lx", (unsigned long)h1, (unsigned long)h2, (unsigned long)h3);
            snprintf(ex, sizeof(ex), "a=%u,b=%u,c1=%08x,c3=%08x", a, b,
                     SUCCEEDED(h1) ? crc32_buf(out, sz * sizeof(WCHAR)) : 0u,
                     SUCCEEDED(h3) ? crc32_buf(une, usz * sizeof(WCHAR)) : 0u);
            emit(k, v, "0", ex);
        } else {
            /* StrCmpLogicalW */
            uint32_t a = rng_u32(6), b = rng_u32(6);
            int r = pStrCmpLogicalW(log_strs[a], log_strs[b]);
            int sgn = (r > 0) - (r < 0);
            snprintf(v, sizeof(v), "sl:%d", sgn);
            snprintf(ex, sizeof(ex), "a=%u,b=%u", a, b);
            emit(k, v, "0", ex);
        }
    }

    FreeLibrary(shl);
}

int main(void)
{
    fuzz_crt_stdio();
    fuzz_crt_fmt();
    fuzz_nls();
    fuzz_time();
    fuzz_shlwapi();
    return 0;
}
