/*
 * sweep76_oracle.c - Sweep Pack 76: Shlwapi-Str-Color/Kernel32-Fiber-NLS/Crypt32-OID-Name/WinHTTP-Url-Time/
 *                    GdiPlus-Matrix-Path Fuzzer #42
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.shlw_str     (200 steps): shlwapi StrChrW/StrRChrW/StrStrIW/StrPBrkW/StrSpnW/StrCSpnW, StrTrimW on a
 *                                     carried buffer, StrToIntExW/StrToInt64ExW, StrFormatByteSizeW/StrFormatByteSize64A/
 *                                     StrFormatKBSizeW (short buffers), StrCmpLogicalW, StrCmpNW/StrCmpNIW (the
 *                                     count-limited compares; shlwapi has no StrCmpNumeric export),
 *                                     IntlStrEqWorkerW, ColorRGBToHLS/ColorHLSToRGB/ColorAdjustLuma on a carried colour
 *   2. fuzz.k32_nls_fib  (200 steps): kernel32 fibers (convert/ping-pong counter/delete/convert back and the
 *                                     already-fiber/thread errors), MultiByteToWideChar/WideCharToMultiByte over
 *                                     CP_UTF8/1252/932/936/949/950 with MB_ERR_INVALID_CHARS/WC_NO_BEST_FIT_CHARS,
 *                                     GetLocaleInfoEx/GetCalendarInfoEx (en-US, de-DE, invariant, invalid; always
 *                                     LOCALE_NOUSEROVERRIDE), CompareStringEx, Get{Date,Time}FormatEx and
 *                                     SystemTime/FileTime conversions on fixed dates, LocaleNameToLCID/LCIDToLocaleName
 *   3. fuzz.crypt_oid    (200 steps): crypt32 CryptFindOIDInfo by OID/name/ALG_ID, CertStrToNameW/CertNameToStrW
 *                                     (X500/OID/simple, semicolon/reverse/CRLF/no-quoting flags) on a carried name blob,
 *                                     CryptBinaryToStringW/CryptStringToBinaryW (BASE64/HEADER/HEX/HEXASCII/HEXRAW/
 *                                     NOCRLF/ANY) round trips on carried data and invalid strings
 *   4. fuzz.wh_url_time  (200 steps): winhttp WinHttpCrackUrl (pointer and copy mode, ICU_ESCAPE/ICU_DECODE, IPv6,
 *                                     ports, queries, fragments, invalid schemes, short buffers), WinHttpCreateUrl
 *                                     (also from the last cracked URL), WinHttpTimeFrom/ToSystemTime, wininet
 *                                     InternetTimeFrom/ToSystemTimeW, WinHttpCheckPlatform
 *   5. fuzz.gdip_geom    (200 steps): gdiplus matrices (create/multiply/translate/scale/rotate by 90-degree steps/
 *                                     invert/transform points), paths (rect/line/close/point count/world bounds/
 *                                     visibility), regions (rect combine modes/path combine/visibility), a 16x16 ARGB
 *                                     bitmap (Set/GetPixel, LockBits read/write in 32bpp ARGB/PARGB/24bpp RGB)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, the current time, user-default locale data or host settings; GDI+
 * coordinates are logged rounded to 1/1000.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357373653574545ULL;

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

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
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

static WCHAR *wc(const WCHAR *s) { return (WCHAR *)(ULONG_PTR)s; }

/* Offset of a returned pointer inside its source string (-1 NULL, -2 outside the string). */
static long woff(const WCHAR *base, const WCHAR *p)
{
    if (!p) return -1;
    if (!base || p < base || p > base + wcslen(base)) return -2;
    return (long)(p - base);
}

static int sgn(int r) { return r < 0 ? -1 : r > 0; }

/* =========================================================================
 * DOMAIN 1: shlwapi string, number and colour helpers (200 steps)
 * ========================================================================= */
static const WCHAR *(WINAPI *p_StrChrW)(const WCHAR *, WCHAR);
static const WCHAR *(WINAPI *p_StrRChrW)(const WCHAR *, const WCHAR *, WCHAR);
static const WCHAR *(WINAPI *p_StrStrIW)(const WCHAR *, const WCHAR *);
static const WCHAR *(WINAPI *p_StrPBrkW)(const WCHAR *, const WCHAR *);
static int (WINAPI *p_StrSpnW)(const WCHAR *, const WCHAR *);
static int (WINAPI *p_StrCSpnW)(const WCHAR *, const WCHAR *);
static BOOL (WINAPI *p_StrTrimW)(WCHAR *, const WCHAR *);
static BOOL (WINAPI *p_StrToIntExW)(const WCHAR *, DWORD, int *);
static BOOL (WINAPI *p_StrToInt64ExW)(const WCHAR *, DWORD, LONGLONG *);
static WCHAR *(WINAPI *p_StrFormatByteSizeW)(LONGLONG, WCHAR *, UINT);
static char *(WINAPI *p_StrFormatByteSize64A)(LONGLONG, char *, UINT);
static WCHAR *(WINAPI *p_StrFormatKBSizeW)(LONGLONG, WCHAR *, UINT);
static int (WINAPI *p_StrCmpLogicalW)(const WCHAR *, const WCHAR *);
static int (WINAPI *p_StrCmpNW)(const WCHAR *, const WCHAR *, int);
static int (WINAPI *p_StrCmpNIW)(const WCHAR *, const WCHAR *, int);
static BOOL (WINAPI *p_IntlStrEqWorkerW)(BOOL, const WCHAR *, const WCHAR *, int);
static void (WINAPI *p_ColorRGBToHLS)(COLORREF, WORD *, WORD *, WORD *);
static COLORREF (WINAPI *p_ColorHLSToRGB)(WORD, WORD, WORD);
static COLORREF (WINAPI *p_ColorAdjustLuma)(COLORREF, int, BOOL);

static const WCHAR *const kSw[12] = { L"Hello, World", L"  padded text \t", L"abcABCabc", L"", NULL, L"x\x00e4y\x00c4z",
                                      L"file10.txt", L"file9.txt", L"File9.TXT", L"0x1F", L"\x00df\x00e4 Stra\x00df" L"e",
                                      L"a.b.c.d" };
static const WCHAR kSwCh[8] = { L'l', L'L', L'a', 0, 0x00e4, L'z', L' ', L'.' };
static const WCHAR *const kSwSet[8] = { L"lo", L"xyz", L"", L"aA", L" \t", L"0123456789", L"ABC", L"." };
static const WCHAR *const kSwNum[12] = { L"0x1F", L"-12345", L"  +42abc", L"9223372036854775808", L"0X7fffffff",
                                         L"2147483648", L"-0x10", L"", L"abc", L" \t12 ", NULL, L"0x" };
static const WCHAR *const kSwFn[12] = { L"file10.txt", L"file9.txt", L"File9.txt", L"file09.txt", L"a", L"", L"file1",
                                        L"file 1", L"x2y10", L"x2y9", L"-5", L"\x00e4" };
static const LONGLONG kSwSz[8] = { 0, 1, 1023, 1024, 1536, 2621440, 0x7FFFFFFFFFFFFFFFLL, -1 };
static const COLORREF kSwCol[6] = { RGB(255, 0, 0), RGB(0, 128, 255), RGB(18, 52, 86), RGB(255, 255, 255), 0,
                                    RGB(200, 200, 10) };

static struct {
    WCHAR tb[64];           /* StrTrimW buffer carried across steps */
    COLORREF col;           /* colour carried across luma adjustments */
} S1;

static const WCHAR *nn(const WCHAR *s) { return s ? s : L""; }

static void shlw_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    const WCHAR *s = kSw[b % 12];
    if (op == 0) {
        WCHAR ch = kSwCh[c % 8];
        long o1 = woff(s, p_StrChrW(s, ch)), o2 = s ? woff(s, p_StrRChrW(s, NULL, ch)) : -3;
        snprintf(v, vn, "chr:%u:%u:%ld:%ld", b % 12, c % 8, o1, o2);
    } else if (op == 1) {
        const WCHAR *sub = d & 1 ? kSwSet[c % 8] : kSw[c % 12];
        snprintf(v, vn, "stristr:%u:%u:%u:%ld", b % 12, d & 1, c % 12, woff(s, p_StrStrIW(s, sub)));
    } else if (op == 2) {
        s = nn(s);
        const WCHAR *set = kSwSet[c % 8];
        snprintf(v, vn, "pbrk:%u:%u:%ld:%d:%d", b % 12, c % 8, woff(s, p_StrPBrkW(s, set)), p_StrSpnW(s, set),
                 p_StrCSpnW(s, set));
    } else if (op == 3) {
        if ((a & 3) != 0 || !S1.tb[0]) { wcsncpy(S1.tb, nn(s), 63); S1.tb[63] = 0; }
        BOOL r = p_StrTrimW(S1.tb, kSwSet[c % 8]);
        snprintf(v, vn, "trim:%u:%u:%d:%u:%08X", (a & 3) ? b % 12 : 99u, c % 8, r, (unsigned)wcslen(S1.tb), wfnv(S1.tb));
    } else if (op == 4) {
        int iv = 0x5A5A;
        LONGLONG lv = 0x5A5A;
        DWORD fl = c % 3;
        BOOL r1 = p_StrToIntExW(kSwNum[b % 12], fl, &iv), r2 = p_StrToInt64ExW(kSwNum[b % 12], fl, &lv);
        snprintf(v, vn, "toint:%u:%lu:%d:%d:%d:%lld", b % 12, H(fl), r1, iv, r2, (long long)lv);
    } else if (op == 5) {
        static const UINT kCch[4] = { 64, 8, 3, 0 };
        WCHAR wb[64];
        char ab[64];
        LONGLONG sz = kSwSz[b % 8];
        UINT n = kCch[c % 4];
        uint32_t kind = d % 3;
        memset(wb, 0, sizeof(wb));
        memset(ab, 0, sizeof(ab));
        int r;
        uint32_t h;
        if (kind == 0) { r = p_StrFormatByteSizeW(sz, wb, n) != NULL; h = fnv(wb, wcsnlen(wb, 64) * sizeof(WCHAR)); }
        else if (kind == 1) { r = p_StrFormatKBSizeW(sz, wb, n) != NULL; h = fnv(wb, wcsnlen(wb, 64) * sizeof(WCHAR)); }
        else { r = p_StrFormatByteSize64A(sz, ab, n) != NULL; h = fnv(ab, strnlen(ab, 64)); }
        snprintf(v, vn, "fmtsize:%u:%u:%u:%d:%08X", kind, b % 8, n, r, h);
    } else if (op == 6) {
        snprintf(v, vn, "logical:%u:%u:%d", b % 12, c % 12, sgn(p_StrCmpLogicalW(kSwFn[b % 12], kSwFn[c % 12])));
    } else if (op == 7) {
        static const int kN[5] = { 0, 1, 3, 100, -1 };
        const WCHAR *x = nn(kSw[b % 12]), *y = nn(kSw[c % 12]);
        int n = kN[d % 5];
        snprintf(v, vn, "cmpn:%u:%u:%d:%d:%d", b % 12, c % 12, n, sgn(p_StrCmpNW(x, y, n)), sgn(p_StrCmpNIW(x, y, n)));
    } else if (op == 8) {
        static const int kN[4] = { -1, 3, 0, 5 };
        const WCHAR *x = kSwFn[b % 12], *y = d & 2 ? kSw[c % 12] : kSwFn[c % 12];
        int n = kN[(d >> 2) % 4];
        snprintf(v, vn, "intleq:%u:%u:%u:%u:%d:%d", b % 12, c % 12, (d >> 1) & 1, d & 1, n,
                 p_IntlStrEqWorkerW(d & 1, x, nn(y), n));
    } else if (op == 9) {
        if (a & 1) S1.col = kSwCol[b % 6];
        WORD h = 0xEEEE, l = 0xEEEE, sa = 0xEEEE;
        p_ColorRGBToHLS(S1.col, &h, &l, &sa);
        COLORREF back = p_ColorHLSToRGB(h, l, sa);
        COLORREF syn = p_ColorHLSToRGB((WORD)(c % 260), (WORD)(d % 260), (WORD)((c >> 8) % 260));
        snprintf(v, vn, "hls:%06lX:%u:%u:%u:%06lX:%u:%u:%u:%06lX", H(S1.col), h, l, sa, H(back), c % 260, d % 260,
                 (c >> 8) % 260, H(syn));
    } else {
        int n = (int)(c % 2001) - 1000;
        COLORREF before = S1.col;
        S1.col = p_ColorAdjustLuma(S1.col, n, d & 1);
        snprintf(v, vn, "luma:%06lX:%d:%u:%06lX", H(before), n, d & 1, H(S1.col));
    }
}

static void fuzz_shlw_str(void)
{
    const uint64_t seed = 0x53484C5753545236ULL;
    HMODULE m = LoadLibraryA("shlwapi.dll");
    LOAD(m, StrChrW); LOAD(m, StrRChrW); LOAD(m, StrStrIW); LOAD(m, StrPBrkW); LOAD(m, StrSpnW); LOAD(m, StrCSpnW);
    LOAD(m, StrTrimW); LOAD(m, StrToIntExW); LOAD(m, StrToInt64ExW); LOAD(m, StrFormatByteSizeW);
    LOAD(m, StrFormatByteSize64A); LOAD(m, StrFormatKBSizeW); LOAD(m, StrCmpLogicalW); LOAD(m, StrCmpNW); LOAD(m, StrCmpNIW);
    LOAD(m, IntlStrEqWorkerW); LOAD(m, ColorRGBToHLS); LOAD(m, ColorHLSToRGB); LOAD(m, ColorAdjustLuma);
    int ok = p_StrChrW && p_StrRChrW && p_StrStrIW && p_StrPBrkW && p_StrSpnW && p_StrCSpnW && p_StrTrimW && p_StrToIntExW &&
             p_StrToInt64ExW && p_StrFormatByteSizeW && p_StrFormatByteSize64A && p_StrFormatKBSizeW && p_StrCmpLogicalW &&
             p_StrCmpNW && p_StrCmpNIW && p_IntlStrEqWorkerW && p_ColorRGBToHLS && p_ColorHLSToRGB && p_ColorAdjustLuma;
    memset(&S1, 0, sizeof(S1));
    S1.col = RGB(100, 150, 200);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.shlw_str.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        shlw_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 2: kernel32 fibers, code pages, locale/calendar data and time conversion (200 steps)
 * ========================================================================= */
typedef struct { const char *s; int n; } MB_STR;
#define MB(x) { x, (int)sizeof(x) - 1 }
static const MB_STR kMb[12] = { MB("Hello"), MB("\xE4\xF6\xFC"), MB("\xC3\xA4\xE2\x82\xAC"), MB("\xC0\x80"),
                                MB("\xED\xA0\x80"), MB("\x82\xA0\x82\xA2"), MB("\xC4\xE3\xBA\xC3"), MB("\xB0\xA1\xB0\xA2"),
                                MB("\xA4\x40\xA4\x41"), MB("a\x81"), MB("\xF0\x9F\x98\x80"), MB("\x80\x81\x8D\x8F\x90\x9D") };
static const WCHAR *const kWs[10] = { L"Hello", L"\x00e4\x00f6\x00fc", L"\x20ac", L"\x3042\x3044", L"\x4f60\x597d",
                                      L"\xac00", L"a\xd800", L"\xd83d\xde00", L"\x0100\x0141", L"a\x0301" };
static const UINT kCp[6] = { CP_UTF8, 1252, 932, 936, 949, 950 };
static const WCHAR *const kLoc[5] = { L"en-US", L"de-DE", L"", L"xx-XX", L"EN-us" };
static const LCTYPE kLt[20] = { LOCALE_SDECIMAL, LOCALE_STHOUSAND, LOCALE_SGROUPING, LOCALE_IDIGITS | LOCALE_RETURN_NUMBER,
                                LOCALE_SCURRENCY, LOCALE_SINTLSYMBOL, LOCALE_SMONDECIMALSEP, LOCALE_SSHORTDATE,
                                LOCALE_SLONGDATE, LOCALE_STIMEFORMAT, LOCALE_IFIRSTDAYOFWEEK, LOCALE_SDAYNAME1,
                                LOCALE_SMONTHNAME1, LOCALE_SNAME, LOCALE_SENGLISHLANGUAGENAME, LOCALE_IDEFAULTANSICODEPAGE,
                                LOCALE_ICURRDIGITS, LOCALE_SNEGATIVESIGN, LOCALE_IMEASURE, 0xFFFF };
static const SYSTEMTIME kSt[5] = { { 2024, 2, 4, 29, 13, 45, 30, 0 }, { 1999, 12, 5, 31, 23, 59, 59, 999 },
                                   { 2000, 1, 6, 1, 0, 0, 0, 0 }, { 2023, 13, 0, 1, 0, 0, 0, 0 }, { 1601, 1, 1, 1, 0, 0, 0, 0 } };
static const WCHAR *const kCsStr[12] = { L"apple", L"Apple", L"\x00e4pfel", L"apfel", L"a-b", L"ab", L"file10", L"file9",
                                         L"", L"\x00df", L"ss", L"co-op" };

static LPVOID g_main_fib, g_wfib;
static volatile LONG g_pong;
static volatile int g_fib_ok;

static VOID CALLBACK fib_proc(LPVOID p)
{
    for (;;) {
        g_pong++;
        g_fib_ok = GetFiberData() == p && IsThreadAFiber();
        SwitchToFiber(g_main_fib);
    }
}

static uint32_t st_hash(const SYSTEMTIME *st) { return fnv(st, sizeof(*st)); }

static void nls_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR wb[128];
    char ab[64];
    DWORD gle;
    memset(wb, 0, sizeof(wb));
    memset(ab, 0, sizeof(ab));
    if (op <= 1) {
        uint32_t sub = b % 5;
        int isf0 = IsThreadAFiber() != 0;
        if (sub == 0) {
            SetLastError(0);
            LPVOID f = ConvertThreadToFiber((LPVOID)(ULONG_PTR)(c | 1));
            gle = f ? 0 : GetLastError();
            if (f) g_main_fib = f;
            snprintf(v, vn, "tofiber:%d:%d:%lu:%d:%d", isf0, f != NULL, H(gle), IsThreadAFiber() != 0,
                     f ? GetFiberData() == (LPVOID)(ULONG_PTR)(c | 1) : -1);
        } else if (sub == 1) {
            SetLastError(0);
            BOOL r = ConvertFiberToThread();
            gle = r ? 0 : GetLastError();
            if (r) g_main_fib = NULL;
            snprintf(v, vn, "tothread:%d:%d:%lu:%d", isf0, r, H(gle), IsThreadAFiber() != 0);
        } else if (sub == 2) {
            int had = g_wfib != NULL;
            if (g_wfib) { DeleteFiber(g_wfib); g_wfib = NULL; }
            snprintf(v, vn, "delfiber:%d:%d", isf0, had);
        } else {
            uint32_t n = c % 5 + 1;
            if (!g_main_fib && !isf0) g_main_fib = ConvertThreadToFiber(NULL);
            if (!g_wfib && g_main_fib) g_wfib = CreateFiber(d & 1 ? 65536 : 0, fib_proc, (LPVOID)(ULONG_PTR)0x5EED76);
            LONG p0 = g_pong;
            g_fib_ok = 0;
            if (g_main_fib && g_wfib)
                for (uint32_t i = 0; i < n; i++) SwitchToFiber(g_wfib);
            snprintf(v, vn, "pingpong:%u:%ld:%d:%d:%d", n, (long)(g_pong - p0), (int)g_fib_ok,
                     g_main_fib ? GetCurrentFiber() == g_main_fib : -1, IsThreadAFiber() != 0);
        }
    } else if (op == 2) {
        static const DWORD kFl[3] = { 0, MB_ERR_INVALID_CHARS, MB_PRECOMPOSED };
        const MB_STR *m = &kMb[a % 12];
        UINT cp = kCp[b % 6];
        DWORD fl = kFl[c % 3];
        int cb = d % 3 == 0 ? -1 : d % 3 == 1 ? m->n : m->n - 1, om = (int)((d >> 2) % 3);
        SetLastError(0);
        int r = MultiByteToWideChar(cp, fl, m->s, cb, om ? wb : NULL, om == 0 ? 0 : om == 1 ? 64 : 2);
        gle = GetLastError();
        snprintf(v, vn, "mb2wc:%u:%u:%lX:%d:%d:%d:%lu:%08X", a % 12, cp, H(fl), cb, om, r, H(gle),
                 fnv(wb, (r > 0 && r <= 64 && om ? (size_t)r : 0) * sizeof(WCHAR)));
    } else if (op == 3) {
        static const DWORD kFl[5] = { 0, WC_NO_BEST_FIT_CHARS, WC_ERR_INVALID_CHARS, WC_COMPOSITECHECK,
                                      WC_NO_BEST_FIT_CHARS | WC_COMPOSITECHECK };
        const WCHAR *w = kWs[a % 10];
        UINT cp = kCp[b % 6];
        DWORD fl = kFl[c % 5];
        int cch = d & 4 ? -1 : (int)wcslen(w), om = (int)((d >> 3) % 3);
        BOOL used = 7;
        SetLastError(0);
        int r = WideCharToMultiByte(cp, fl, w, cch, om ? ab : NULL, om == 0 ? 0 : om == 1 ? 64 : 2, d & 1 ? "?" : NULL,
                                    d & 2 ? &used : NULL);
        gle = GetLastError();
        snprintf(v, vn, "wc2mb:%u:%u:%lX:%d:%d:%u:%d:%lu:%d:%08X", a % 10, cp, H(fl), cch, om, d & 3, r, H(gle),
                 d & 2 ? (int)used : -1, fnv(ab, r > 0 && r <= 64 && om ? (size_t)r : 0));
    } else if (op == 4) {
        static const int kCch[3] = { 0, 128, 3 };
        const WCHAR *loc = kLoc[a % 5];
        LCTYPE lt = kLt[b % 20] | LOCALE_NOUSEROVERRIDE;
        int n = kCch[c % 3];
        SetLastError(0);
        int r = GetLocaleInfoEx(loc, lt, n ? wb : NULL, n);
        gle = GetLastError();
        snprintf(v, vn, "locinfo:%u:%u:%d:%d:%lu:%08X", a % 5, b % 20, n, r, H(gle),
                 fnv(wb, (r > 0 && r <= 128 && n ? (size_t)r : 0) * sizeof(WCHAR)));
    } else if (op == 5) {
        static const DWORD kFl[8] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, SORT_STRINGSORT, LINGUISTIC_IGNORECASE,
                                      SORT_DIGITSASNUMBERS, NORM_IGNORESYMBOLS, 0x80000000u };
        const WCHAR *x = kCsStr[b % 12], *y = kCsStr[c % 12];
        int lx = d & 1 ? -1 : (int)wcslen(x), ly = d & 2 ? -1 : (int)wcslen(y);
        SetLastError(0);
        int r = CompareStringEx(kLoc[(d >> 2) % 4], kFl[a % 8], x, lx, y, ly, NULL, NULL, 0);
        gle = GetLastError();
        snprintf(v, vn, "cmp:%u:%u:%u:%u:%u:%d:%lu", (d >> 2) % 4, a % 8, b % 12, c % 12, d & 3, r, H(gle));
    } else if (op == 6) {
        static const DWORD kDf[5] = { DATE_SHORTDATE, DATE_LONGDATE, DATE_YEARMONTH, 0, DATE_SHORTDATE };
        static const DWORD kTf[4] = { 0, TIME_NOSECONDS, TIME_FORCE24HOURFORMAT, 0 };
        static const int kCch[3] = { 128, 0, 4 };
        const WCHAR *loc = kLoc[a % 4];
        const SYSTEMTIME *st = &kSt[b % 5];
        int n = kCch[(c >> 4) % 3], r;
        uint32_t f;
        SetLastError(0);
        if (d & 1) {
            f = c % 5;
            r = GetDateFormatEx(loc, kDf[f], st, f >= 3 ? L"yyyy-MM-dd dddd" : NULL, n ? wb : NULL, n, NULL);
        } else {
            f = c % 4;
            r = GetTimeFormatEx(loc, kTf[f], st, f == 3 ? L"HH':'mm':'ss tt" : NULL, n ? wb : NULL, n);
        }
        gle = GetLastError();
        snprintf(v, vn, "%s:%u:%u:%u:%d:%d:%lu:%08X", d & 1 ? "datefmt" : "timefmt", a % 4, b % 5, f, n, r, H(gle),
                 fnv(wb, (r > 0 && r <= 128 && n ? (size_t)r : 0) * sizeof(WCHAR)));
    } else if (op == 7) {
        static const CALTYPE kCt[8] = { CAL_SMONTHNAME1, CAL_SDAYNAME1, CAL_SSHORTDATE, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER,
                                        CAL_SERASTRING, CAL_SABBREVMONTHNAME12, CAL_IYEAROFFSETRANGE, CAL_SYEARMONTH };
        CALTYPE ct = kCt[b % 8] | CAL_NOUSEROVERRIDE;
        DWORD val = 0xEEEE;
        int num = (ct & CAL_RETURN_NUMBER) != 0, n = c & 1 ? 3 : 128;
        SetLastError(0);
        int r = num ? GetCalendarInfoEx(kLoc[a % 5], CAL_GREGORIAN, NULL, ct, NULL, 0, &val)
                    : GetCalendarInfoEx(kLoc[a % 5], CAL_GREGORIAN, NULL, ct, wb, n, NULL);
        gle = GetLastError();
        snprintf(v, vn, "calinfo:%u:%u:%d:%d:%lu:%lu:%08X", a % 5, b % 8, num ? 0 : n, r, H(gle), H(num ? val : 0),
                 num ? 0u : fnv(wb, (r > 0 && r <= 128 ? (size_t)r : 0) * sizeof(WCHAR)));
    } else if (op == 8) {
        static const ULONGLONG kFt[5] = { 0, 116444736000000000ULL, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
                                          132539328000000000ULL };
        uint32_t sub = b % 3;
        SYSTEMTIME out;
        FILETIME ft;
        BOOL r;
        memset(&out, 0, sizeof(out));
        memset(&ft, 0, sizeof(ft));
        SetLastError(0);
        if (sub == 0) {
            r = SystemTimeToFileTime(&kSt[a % 5], &ft);
            gle = GetLastError();
            snprintf(v, vn, "st2ft:%u:%d:%lu:%08lX%08lX", a % 5, r, H(gle), H(ft.dwHighDateTime), H(ft.dwLowDateTime));
        } else if (sub == 1) {
            ft.dwLowDateTime = (DWORD)kFt[a % 5];
            ft.dwHighDateTime = (DWORD)(kFt[a % 5] >> 32);
            r = FileTimeToSystemTime(&ft, &out);
            gle = GetLastError();
            snprintf(v, vn, "ft2st:%u:%d:%lu:%u-%u-%u:%u:%08X", a % 5, r, H(gle), out.wYear, out.wMonth, out.wDay,
                     out.wDayOfWeek, st_hash(&out));
        } else {
            TIME_ZONE_INFORMATION tz;
            memset(&tz, 0, sizeof(tz));
            tz.Bias = (LONG)(c % 25) * 60 - 720; /* fixed offset, no daylight rule */
            r = (d & 1) ? SystemTimeToTzSpecificLocalTime(&tz, &kSt[a % 5], &out)
                        : TzSpecificLocalTimeToSystemTime(&tz, &kSt[a % 5], &out);
            gle = GetLastError();
            snprintf(v, vn, "tz:%u:%u:%ld:%d:%lu:%u-%u-%u %u:%u:%08X", d & 1, a % 5, (long)tz.Bias, r, H(gle), out.wYear,
                     out.wMonth, out.wDay, out.wHour, out.wMinute, st_hash(&out));
        }
    } else {
        static const LCID kLcid[6] = { 0x0409, 0x0407, 0x0411, 0x007F, 0x1234, 0x0C0A };
        SetLastError(0);
        LCID l = LocaleNameToLCID(kLoc[a % 5], 0);
        DWORD g1 = GetLastError();
        SetLastError(0);
        int r = LCIDToLocaleName(kLcid[b % 6], c & 1 ? wb : NULL, c & 1 ? 85 : 0, 0);
        gle = GetLastError();
        snprintf(v, vn, "lcid:%u:%lX:%lu:%u:%d:%lu:%08X:%d", a % 5, H(l), H(g1), b % 6, r, H(gle), wfnv(wb),
                 IsValidLocaleName(kLoc[a % 5]) != 0);
    }
}

static void fuzz_k32_nls_fib(void)
{
    const uint64_t seed = 0x4B33324E4C534636ULL;
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.k32_nls_fib.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        nls_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (g_wfib) { DeleteFiber(g_wfib); g_wfib = NULL; }
    if (IsThreadAFiber()) ConvertFiberToThread();
    g_main_fib = NULL;
}

/* =========================================================================
 * DOMAIN 3: crypt32 OID lookup, X.500 names and binary/string encodings (200 steps)
 * ========================================================================= */
static PCCRYPT_OID_INFO (WINAPI *p_CryptFindOIDInfo)(DWORD, void *, DWORD);
static BOOL (WINAPI *p_CertStrToNameW)(DWORD, const WCHAR *, DWORD, void *, BYTE *, DWORD *, const WCHAR **);
static DWORD (WINAPI *p_CertNameToStrW)(DWORD, CERT_NAME_BLOB *, DWORD, WCHAR *, DWORD);
static BOOL (WINAPI *p_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, WCHAR *, DWORD *);
static BOOL (WINAPI *p_CryptStringToBinaryW)(const WCHAR *, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

static const char *const kOid[10] = { "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", "2.5.4.3", "1.3.6.1.5.5.7.3.1",
                                      "2.16.840.1.101.3.4.2.1", "1.2.840.10045.2.1", "1.2.3.4.5.999", "", "2.5.4.10",
                                      "1.2.840.113549.1.9.1" };
static const WCHAR *const kOidName[10] = { L"sha256RSA", L"CN", L"RSA", L"sha1", L"SHA256", L"Server Authentication",
                                           L"bogus76", L"O", L"E", L"md5" };
static const ALG_ID kAlgId[10] = { CALG_SHA_256, CALG_SHA1, CALG_MD5, CALG_RSA_SIGN, CALG_RSA_KEYX, CALG_AES_128,
                                   CALG_AES_256, CALG_ECDSA, 0x1234, CALG_3DES };
static const DWORD kOidGrp[6] = { 0, CRYPT_HASH_ALG_OID_GROUP_ID, CRYPT_PUBKEY_ALG_OID_GROUP_ID, CRYPT_RDN_ATTR_OID_GROUP_ID,
                                  CRYPT_ENHKEY_USAGE_OID_GROUP_ID, CRYPT_SIGN_ALG_OID_GROUP_ID };
static const WCHAR *const kX500[12] = { L"CN=Test, O=Org, C=US", L"CN=\"Quoted, Name\"; O=X", L"CN=a+OU=b",
                                        L"2.5.4.3=Oid Name", L"E=a@b.c, L=Berlin", L"", L"CN=", L"BOGUS=1",
                                        L"CN=Test,,O=X", L"CN=\"unterminated", L"OU=x;OU=y;CN=z", L"C=DEU" };
static const DWORD kS2nTy[7] = { CERT_X500_NAME_STR, CERT_OID_NAME_STR, CERT_SIMPLE_NAME_STR,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG, CERT_X500_NAME_STR | CERT_NAME_STR_COMMA_FLAG };
static const DWORD kN2sTy[8] = { CERT_SIMPLE_NAME_STR, CERT_X500_NAME_STR, CERT_OID_NAME_STR,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                 CERT_X500_NAME_STR | CERT_NAME_STR_CRLF_FLAG, CERT_X500_NAME_STR | CERT_NAME_STR_NO_QUOTING_FLAG,
                                 CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG };
static const DWORD kB2sFmt[9] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEX, CRYPT_STRING_HEXASCII,
                                  CRYPT_STRING_HEXRAW, CRYPT_STRING_HEXADDR, CRYPT_STRING_HEXASCIIADDR,
                                  CRYPT_STRING_BASE64REQUESTHEADER, CRYPT_STRING_BASE64X509CRLHEADER };
static const DWORD kS2bFmt[8] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEX, CRYPT_STRING_HEXRAW,
                                  CRYPT_STRING_ANY, CRYPT_STRING_BASE64_ANY, CRYPT_STRING_HEX_ANY, CRYPT_STRING_HEXADDR };
static const WCHAR *const kBadStr[10] = { L"SGVsbG8=", L"SGVsbG8", L"SGV sbG8=", L"!!!!",
                                          L"-----BEGIN CERTIFICATE-----\r\nSGVsbG8=\r\n-----END CERTIFICATE-----\r\n",
                                          L"48 65 6c 6c 6f", L"48656c6c6f", L"4865 6c6c 6", L"0000  48 65 6c", L"" };

static struct {
    BYTE nm[512];           /* last encoded X.500 name */
    DWORD nmlen;
    BYTE bin[128];          /* last binary input of CryptBinaryToStringW */
    DWORD binlen;
    WCHAR str[1024];        /* its last string output */
    DWORD strfmt;
} S3;

static void oid_desc(PCCRYPT_OID_INFO oi, char *o, size_t on)
{
    if (!oi) { snprintf(o, on, "none"); return; }
    snprintf(o, on, "%lu:%X:%08X:%08X:%lu", H(oi->dwGroupId), (unsigned)oi->Algid, oi->pszOID ? fnv(oi->pszOID, strlen(oi->pszOID)) : 0u,
             wfnv(oi->pwszName), H(oi->ExtraInfo.cbData));
}

/* Encodes an X.500 string: "<ok>:<gle>:<cb>:<hash>:<error offset>"; on success the name becomes the carried blob. */
static void s2n(const WCHAR *x, DWORD ty, char *o, size_t on)
{
    BYTE tmp[512];
    DWORD cb = 0;
    const WCHAR *err = NULL;
    SetLastError(0);
    BOOL r = p_CertStrToNameW(X509_ASN_ENCODING, x, ty, NULL, NULL, &cb, &err);
    DWORD g = GetLastError();
    long eo = woff(x, err);
    BOOL r2 = FALSE;
    if (r && cb <= sizeof(tmp)) {
        r2 = p_CertStrToNameW(X509_ASN_ENCODING, x, ty, NULL, tmp, &cb, NULL);
        if (r2) { memcpy(S3.nm, tmp, cb); S3.nmlen = cb; }
    }
    snprintf(o, on, "%d:%lX:%lu:%d:%08X:%ld", r, H(g), H(r ? cb : 0), r2, r2 ? fnv(tmp, cb) : 0u, eo);
}

static void crypt_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char ds[96];
    WCHAR wb[512];
    BYTE bb[512];
    memset(wb, 0, sizeof(wb));
    memset(bb, 0, sizeof(bb));
    if (op == 0) {
        oid_desc(p_CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)(ULONG_PTR)kOid[b % 10], kOidGrp[c % 6]), ds, sizeof(ds));
        snprintf(v, vn, "oid:%u:%u:%s", b % 10, c % 6, ds);
    } else if (op == 1) {
        oid_desc(p_CryptFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)(ULONG_PTR)kOidName[b % 10], kOidGrp[c % 6]), ds,
                 sizeof(ds));
        snprintf(v, vn, "oidname:%u:%u:%s", b % 10, c % 6, ds);
    } else if (op == 2) {
        ALG_ID alg = kAlgId[b % 10];
        oid_desc(p_CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg, kOidGrp[c % 6]), ds, sizeof(ds));
        snprintf(v, vn, "oidalg:%u:%u:%s", b % 10, c % 6, ds);
    } else if (op == 3) {
        s2n(kX500[b % 12], kS2nTy[c % 7], ds, sizeof(ds));
        snprintf(v, vn, "s2n:%u:%u:%s", b % 12, c % 7, ds);
    } else if (op == 4) {
        static const DWORD kCch[3] = { 0, 512, 5 };
        CERT_NAME_BLOB nb = { S3.nmlen, S3.nm };
        uint32_t mode = d % 5;
        if (mode == 0 && nb.cbData) nb.cbData--;                 /* truncated DER */
        else if (mode == 1) { nb.cbData = 6; nb.pbData = bb; bb[0] = 0x30; bb[1] = 0x7F; } /* bogus length */
        DWORD n = kCch[c % 3];
        SetLastError(0);
        DWORD r = p_CertNameToStrW(X509_ASN_ENCODING, &nb, kN2sTy[b % 8], n ? wb : NULL, n);
        DWORD g = GetLastError();
        snprintf(v, vn, "n2s:%u:%u:%lu:%lu:%lu:%lX:%08X", b % 8, mode, H(nb.cbData), H(n), H(r), H(g),
                 n ? fnv(wb, wcsnlen(wb, 512) * sizeof(WCHAR)) : 0u);
    } else if (op == 5) {
        /* name round trip: encode, print as X.500, re-encode the printed string and compare */
        char d2[96];
        s2n(kX500[b % 12], kS2nTy[c % 7], ds, sizeof(ds));
        BYTE first[512];
        DWORD fl = S3.nmlen;
        memcpy(first, S3.nm, fl);
        CERT_NAME_BLOB nb = { fl, first };
        DWORD r = p_CertNameToStrW(X509_ASN_ENCODING, &nb, kN2sTy[d % 8], wb, 512);
        s2n(wb, kN2sTy[d % 8] == CERT_SIMPLE_NAME_STR ? CERT_X500_NAME_STR : kN2sTy[d % 8], d2, sizeof(d2));
        snprintf(v, vn, "nametrip:%u:%u:%u:%s:%lu:%s:%d", b % 12, c % 7, d % 8, ds, H(r), d2,
                 S3.nmlen == fl && !memcmp(S3.nm, first, fl));
    } else if (op == 6) {
        static const DWORD kLen[9] = { 0, 1, 2, 3, 16, 47, 48, 57, 100 };
        static const DWORD kMod[3] = { 0, CRYPT_STRING_NOCRLF, CRYPT_STRING_NOCR };
        BYTE src[128];
        DWORD len = kLen[b % 9], fmt = kB2sFmt[c % 9] | kMod[(d >> 1) % 3], cch = 0;
        fill_bytes(src, sizeof(src), d);
        SetLastError(0);
        BOOL r = p_CryptBinaryToStringW(len ? src : NULL, len, fmt, NULL, &cch);
        DWORD g = GetLastError(), cch2 = 0;
        BOOL r2 = FALSE;
        if (r && cch && cch <= 1024) {
            cch2 = d & 1 ? cch - 1 : cch;
            SetLastError(0);
            r2 = p_CryptBinaryToStringW(src, len, fmt, S3.str, &cch2);
            S3.str[1023] = 0;
            if (r2) { memcpy(S3.bin, src, len); S3.binlen = len; S3.strfmt = fmt & 0xFFFF; }
            else S3.str[0] = 0;
        }
        snprintf(v, vn, "b2s:%lu:%lX:%d:%lX:%lu:%u:%d:%lX:%lu:%08X", H(len), H(fmt), r, H(g), H(cch), d & 1, r2,
                 H(r2 ? 0 : GetLastError()), H(cch2), r2 ? fnv(S3.str, wcsnlen(S3.str, 1024) * sizeof(WCHAR)) : 0u);
    } else {
        int carried = (a & 1) && S3.str[0];
        const WCHAR *s = carried ? S3.str : kBadStr[b % 10];
        DWORD fmt = carried && (c & 1) ? S3.strfmt : kS2bFmt[c % 8];
        DWORD sl = d % 3 == 0 ? 0 : (DWORD)wcslen(s) - (d % 3 == 2 && s[0] ? 1 : 0);
        DWORD cb = 0, skip = 0xEE, flo = 0xEE;
        SetLastError(0);
        BOOL r = p_CryptStringToBinaryW(s, sl, fmt, NULL, &cb, &skip, &flo);
        DWORD g = GetLastError(), cb2 = cb;
        BOOL r2 = FALSE;
        if (r && cb <= sizeof(bb)) r2 = p_CryptStringToBinaryW(s, sl, fmt, bb, &cb2, NULL, NULL);
        snprintf(v, vn, "s2b:%d:%u:%lX:%u:%d:%lX:%lu:%lu:%lX:%d:%08X:%d", carried, carried ? 0u : b % 10, H(fmt), d % 3, r, H(g),
                 H(cb), H(skip), H(flo), r2, r2 ? fnv(bb, cb2) : 0u, carried && r2 ? cb2 == S3.binlen && !memcmp(bb, S3.bin, cb2) : -1);
    }
}

static void fuzz_crypt_oid(void)
{
    const uint64_t seed = 0x435259504F494436ULL;
    HMODULE m = LoadLibraryA("crypt32.dll");
    LOAD(m, CryptFindOIDInfo); LOAD(m, CertStrToNameW); LOAD(m, CertNameToStrW); LOAD(m, CryptBinaryToStringW);
    LOAD(m, CryptStringToBinaryW);
    int ok = p_CryptFindOIDInfo && p_CertStrToNameW && p_CertNameToStrW && p_CryptBinaryToStringW && p_CryptStringToBinaryW;
    memset(&S3, 0, sizeof(S3));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[240];
        snprintf(k, sizeof(k), "fuzz.crypt_oid.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(8), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        crypt_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 4: winhttp/wininet URL cracking/creation and HTTP time strings (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_WinHttpCrackUrl)(const WCHAR *, DWORD, DWORD, URL_COMPONENTS *);
static BOOL (WINAPI *p_WinHttpCreateUrl)(URL_COMPONENTS *, DWORD, WCHAR *, DWORD *);
static BOOL (WINAPI *p_WinHttpTimeFromSystemTime)(const SYSTEMTIME *, WCHAR *);
static BOOL (WINAPI *p_WinHttpTimeToSystemTime)(const WCHAR *, SYSTEMTIME *);
static BOOL (WINAPI *p_WinHttpCheckPlatform)(void);
static BOOL (WINAPI *p_InternetTimeFromSystemTimeW)(const SYSTEMTIME *, DWORD, WCHAR *, DWORD);
static BOOL (WINAPI *p_InternetTimeToSystemTimeW)(const WCHAR *, SYSTEMTIME *, DWORD);

static const WCHAR *const kUrl[16] = {
    L"http://www.example.com/path/file.html?q=1#frag", L"https://user:pass@host.example:8443/a%20b?x=y",
    L"http://[::1]:8080/ipv6", L"http://[fe80::1%25eth0]/", L"ftp://ftp.example.com/pub/", L"http://host:99999/",
    L"http://host:0/", L"https://host/", L"bogus://x/", L"http://", L"", L"http://host/a b c?d e",
    L"HTTP://HOST.EXAMPLE/UPPER", L"http://h/%41%42%zz", L"http://host:/p", L"https://h:443" };
static const WCHAR *const kHttpTime[9] = { L"Sun, 06 Nov 1994 08:49:37 GMT", L"Sunday, 06-Nov-94 08:49:37 GMT",
                                           L"Sun Nov  6 08:49:37 1994", L"06 Nov 1994", L"garbage", L"",
                                           L"Thu, 01 Jan 1970 00:00:00 GMT", L"Mon, 31 Dec 2029 23:59:59 GMT",
                                           L"Wed, 30 Feb 2000 10:00:00 GMT" };

static struct {
    URL_COMPONENTS uc;      /* last copy-mode crack result, its strings in buf */
    WCHAR buf[6][64];
    int valid;
} S4;

/* Component summary: lengths plus one hash over (length, offset-in-url or content) of all six parts. */
static void uc_desc(const URL_COMPONENTS *u, const WCHAR *url, int ptrmode, char *o, size_t on)
{
    const WCHAR *p[6] = { u->lpszScheme, u->lpszHostName, u->lpszUserName, u->lpszPassword, u->lpszUrlPath, u->lpszExtraInfo };
    DWORD l[6] = { u->dwSchemeLength, u->dwHostNameLength, u->dwUserNameLength, u->dwPasswordLength, u->dwUrlPathLength,
                   u->dwExtraInfoLength };
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) {
        h = fnv_acc(h, &l[i], sizeof(l[i]));
        if (ptrmode) { long off = woff(url, p[i]); h = fnv_acc(h, &off, sizeof(off)); }
        else if (p[i] && l[i] < 64) h = fnv_acc(h, p[i], l[i] * sizeof(WCHAR));
    }
    snprintf(o, on, "%d:%u:%lu,%lu,%lu,%lu,%lu,%lu:%08X", (int)u->nScheme, (unsigned)u->nPort, H(l[0]), H(l[1]), H(l[2]),
             H(l[3]), H(l[4]), H(l[5]), h);
}

static void url_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char ds[96];
    WCHAR wb[256];
    SYSTEMTIME st;
    memset(wb, 0, sizeof(wb));
    memset(&st, 0, sizeof(st));
    if (op <= 2) {
        static const DWORD kFl[5] = { 0, ICU_ESCAPE, ICU_DECODE, ICU_DECODE | ICU_ESCAPE, ICU_REJECT_USERPWD };
        const WCHAR *url = kUrl[b % 16];
        DWORD fl = kFl[c % 5], len = d & 1 ? (DWORD)wcslen(url) : 0;
        uint32_t mode = (d >> 1) % 3;
        static WCHAR cb[6][64];
        URL_COMPONENTS u;
        memset(&u, 0, sizeof(u));
        memset(cb, 0, sizeof(cb));
        u.dwStructSize = sizeof(u);
        if (mode == 0) {
            u.dwSchemeLength = u.dwHostNameLength = u.dwUserNameLength = u.dwPasswordLength = u.dwUrlPathLength =
                u.dwExtraInfoLength = (DWORD)-1;
        } else {
            DWORD n = mode == 1 ? 64 : 4;
            u.lpszScheme = cb[0]; u.dwSchemeLength = n;
            u.lpszHostName = cb[1]; u.dwHostNameLength = n;
            u.lpszUserName = cb[2]; u.dwUserNameLength = n;
            u.lpszPassword = cb[3]; u.dwPasswordLength = n;
            u.lpszUrlPath = cb[4]; u.dwUrlPathLength = n;
            u.lpszExtraInfo = cb[5]; u.dwExtraInfoLength = n;
        }
        SetLastError(0);
        BOOL r = p_WinHttpCrackUrl(url, len, fl, &u);
        DWORD g = r ? 0 : GetLastError();
        if (r) uc_desc(&u, url, mode == 0, ds, sizeof(ds));
        else snprintf(ds, sizeof(ds), "-");
        if (r && mode == 1) {
            memcpy(S4.buf, cb, sizeof(cb));
            S4.uc = u;
            S4.uc.lpszScheme = S4.buf[0]; S4.uc.lpszHostName = S4.buf[1]; S4.uc.lpszUserName = S4.buf[2];
            S4.uc.lpszPassword = S4.buf[3]; S4.uc.lpszUrlPath = S4.buf[4]; S4.uc.lpszExtraInfo = S4.buf[5];
            S4.valid = 1;
        }
        snprintf(v, vn, "crack:%u:%lX:%d:%u:%d:%lu:%s", b % 16, H(fl), len != 0, mode, r, H(g), ds);
    } else if (op <= 4) {
        static const WCHAR *const kSch[4] = { L"http", L"https", NULL, L"ftp" };
        static const WCHAR *const kHost[4] = { L"example.com", L"::1", L"h", NULL };
        static const INTERNET_PORT kPort[4] = { 0, 80, 443, 8080 };
        static const WCHAR *const kPath[4] = { L"/a b/c", L"", NULL, L"p" };
        static const DWORD kFl[3] = { 0, ICU_ESCAPE, ICU_REJECT_USERPWD };
        URL_COMPONENTS u;
        int from = (a & 1) && S4.valid;
        if (from) u = S4.uc;
        else {
            memset(&u, 0, sizeof(u));
            u.dwStructSize = sizeof(u);
            u.lpszScheme = wc(kSch[b % 4]);
            u.nScheme = (INTERNET_SCHEME)((b >> 2) % 3);
            u.lpszHostName = wc(kHost[c % 4]);
            u.nPort = kPort[(c >> 2) % 4];
            u.lpszUserName = d & 1 ? L"u" : NULL;
            u.lpszPassword = d & 2 ? L"p w" : NULL;
            u.lpszUrlPath = wc(kPath[(d >> 2) % 4]);
            u.lpszExtraInfo = d & 16 ? L"?x=1 2#f" : NULL;
        }
        DWORD fl = kFl[(a >> 1) % 3], n = 0;
        SetLastError(0);
        BOOL r = p_WinHttpCreateUrl(&u, fl, NULL, &n);
        DWORD g = GetLastError(), n2 = n;
        BOOL r2 = FALSE;
        DWORD g2 = 0;
        if (!r && n && n <= 256) {
            n2 = (a >> 3) & 1 ? n - 1 : n;
            SetLastError(0);
            r2 = p_WinHttpCreateUrl(&u, fl, wb, &n2);
            g2 = r2 ? 0 : GetLastError();
        }
        snprintf(v, vn, "create:%d:%u:%u:%u:%lX:%d:%lu:%lu:%d:%lu:%lu:%08X", from, from ? 0u : b % 12, c % 16, d % 32, H(fl), r,
                 H(g), H(n), r2, H(g2), H(n2), r2 ? wfnv(wb) : 0u);
    } else if (op == 5) {
        static const SYSTEMTIME kHt[5] = { { 1994, 11, 0, 6, 8, 49, 37, 0 }, { 2024, 2, 4, 29, 23, 59, 59, 999 },
                                           { 1970, 1, 4, 1, 0, 0, 0, 0 }, { 2023, 13, 0, 40, 25, 61, 61, 0 },
                                           { 2000, 1, 1, 1, 12, 0, 0, 0 } }; /* last: wrong day of week */
        const SYSTEMTIME *in = &kHt[b % 5];
        int wi = d & 1;
        BOOL r;
        DWORD g;
        SetLastError(0);
        if (!wi) r = p_WinHttpTimeFromSystemTime(in, wb);
        else {
            static const DWORD kCb[3] = { 256 * sizeof(WCHAR), 10, 60 };
            r = p_InternetTimeFromSystemTimeW(in, c % 4 == 3 ? 1 : 0, wb, kCb[c % 3]);
        }
        g = r ? 0 : GetLastError();
        snprintf(v, vn, "%s:%u:%u:%d:%lu:%08X", wi ? "inettime" : "httptime", b % 5, wi ? c % 12 : 0u, r, H(g),
                 r ? wfnv(wb) : 0u);
    } else if (op == 6) {
        const WCHAR *s = kHttpTime[b % 9];
        int wi = d & 1;
        SYSTEMTIME t0, t1;
        GetSystemTime(&t0);
        SetLastError(0);
        BOOL r = wi ? p_InternetTimeToSystemTimeW(s, &st, 0) : p_WinHttpTimeToSystemTime(s, &st);
        DWORD g = r ? 0 : GetLastError();
        GetSystemTime(&t1);
        /* Unparseable strings may yield the current time: log only that it is today, never the time itself. */
        if ((st.wYear == t0.wYear && st.wMonth == t0.wMonth && st.wDay == t0.wDay) ||
            (st.wYear == t1.wYear && st.wMonth == t1.wMonth && st.wDay == t1.wDay))
            snprintf(v, vn, "%s:%u:%d:%lu:today", wi ? "inetparse" : "httpparse", b % 9, r, H(g));
        else snprintf(v, vn, "%s:%u:%d:%lu:%u-%u-%u:%u:%u:%u:%u:%u", wi ? "inetparse" : "httpparse", b % 9, r, H(g), st.wYear,
                 st.wMonth, st.wDay, st.wDayOfWeek, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    } else {
        snprintf(v, vn, "platform:%d", p_WinHttpCheckPlatform() != 0);
    }
}

static void fuzz_wh_url_time(void)
{
    const uint64_t seed = 0x5748555254494D36ULL;
    HMODULE m = LoadLibraryA("winhttp.dll"), n = LoadLibraryA("wininet.dll");
    LOAD(m, WinHttpCrackUrl); LOAD(m, WinHttpCreateUrl); LOAD(m, WinHttpTimeFromSystemTime); LOAD(m, WinHttpTimeToSystemTime);
    LOAD(m, WinHttpCheckPlatform); LOAD(n, InternetTimeFromSystemTimeW); LOAD(n, InternetTimeToSystemTimeW);
    int ok = p_WinHttpCrackUrl && p_WinHttpCreateUrl && p_WinHttpTimeFromSystemTime && p_WinHttpTimeToSystemTime &&
             p_WinHttpCheckPlatform && p_InternetTimeFromSystemTimeW && p_InternetTimeToSystemTimeW;
    memset(&S4, 0, sizeof(S4));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.wh_url_time.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(8), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        url_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 5: gdiplus matrices, paths, regions and bitmap pixels (200 steps)
 * ========================================================================= */
typedef int GPST;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; }
    GP_INPUT;
typedef struct { float X, Y; } GP_PTF;
typedef struct { float X, Y, Width, Height; } GP_RECTF;
typedef struct { INT X, Y, Width, Height; } GP_RECT;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GP_BMPDATA;
static GPST (WINAPI *p_GdiplusStartup)(ULONG_PTR *, const GP_INPUT *, void *);
static void (WINAPI *p_GdiplusShutdown)(ULONG_PTR);
static GPST (WINAPI *p_GdipCreateMatrix2)(float, float, float, float, float, float, void **);
static GPST (WINAPI *p_GdipDeleteMatrix)(void *);
static GPST (WINAPI *p_GdipMultiplyMatrix)(void *, void *, int);
static GPST (WINAPI *p_GdipTranslateMatrix)(void *, float, float, int);
static GPST (WINAPI *p_GdipScaleMatrix)(void *, float, float, int);
static GPST (WINAPI *p_GdipRotateMatrix)(void *, float, int);
static GPST (WINAPI *p_GdipInvertMatrix)(void *);
static GPST (WINAPI *p_GdipTransformMatrixPoints)(void *, GP_PTF *, INT);
static GPST (WINAPI *p_GdipGetMatrixElements)(void *, float *);
static GPST (WINAPI *p_GdipCreatePath)(int, void **);
static GPST (WINAPI *p_GdipDeletePath)(void *);
static GPST (WINAPI *p_GdipAddPathRectangle)(void *, float, float, float, float);
static GPST (WINAPI *p_GdipAddPathLine)(void *, float, float, float, float);
static GPST (WINAPI *p_GdipClosePathFigure)(void *);
static GPST (WINAPI *p_GdipGetPointCount)(void *, INT *);
static GPST (WINAPI *p_GdipGetPathWorldBounds)(void *, GP_RECTF *, void *, void *);
static GPST (WINAPI *p_GdipIsVisiblePathPoint)(void *, float, float, void *, BOOL *);
static GPST (WINAPI *p_GdipCreateRegion)(void **);
static GPST (WINAPI *p_GdipCreateRegionRect)(const GP_RECTF *, void **);
static GPST (WINAPI *p_GdipDeleteRegion)(void *);
static GPST (WINAPI *p_GdipCombineRegionRect)(void *, const GP_RECTF *, int);
static GPST (WINAPI *p_GdipCombineRegionPath)(void *, void *, int);
static GPST (WINAPI *p_GdipIsVisibleRegionPoint)(void *, float, float, void *, BOOL *);
static GPST (WINAPI *p_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
static GPST (WINAPI *p_GdipDisposeImage)(void *);
static GPST (WINAPI *p_GdipBitmapSetPixel)(void *, INT, INT, DWORD);
static GPST (WINAPI *p_GdipBitmapGetPixel)(void *, INT, INT, DWORD *);
static GPST (WINAPI *p_GdipBitmapLockBits)(void *, const GP_RECT *, UINT, INT, GP_BMPDATA *);
static GPST (WINAPI *p_GdipBitmapUnlockBits)(void *, GP_BMPDATA *);

#define GP_FMT_ARGB 0x26200A
#define GP_FMT_PARGB 0xE200B
#define GP_FMT_RGB24 0x21808
#define GP_BMP_W 16

static struct {
    ULONG_PTR token;
    void *mx[3], *path[2], *rgn[2], *bmp;
} S5;

/* Coordinates in 1/1000 units, rounded; -0 and 0 both print as 0. */
static long fx(float f) { return (long)floorf(f * 1000.0f + 0.5f); }

static void mx_desc(void *m, char *o, size_t on)
{
    float e[6] = { 0, 0, 0, 0, 0, 0 };
    GPST st = m ? p_GdipGetMatrixElements(m, e) : -1;
    snprintf(o, on, "%d:%ld,%ld,%ld,%ld,%ld,%ld", st, fx(e[0]), fx(e[1]), fx(e[2]), fx(e[3]), fx(e[4]), fx(e[5]));
}

static void gp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char ds[96];
    GPST st;
    uint32_t s = a % 3;
    float x = (float)((int)(c % 41) - 20), y = (float)((int)(d % 41) - 20);
    int ord = b % 7 == 0 ? 2 : (int)(b & 1);
    if (op == 0) {
        static const float kM[6][6] = { { 1, 0, 0, 1, 0, 0 }, { 2, 0, 0, 3, 5, -7 }, { 0, 1, -1, 0, 10, 0 },
                                        { 1, 2, 3, 4, 5, 6 }, { 1, 1, 1, 1, 0, 0 }, { -1, 0, 0, 1, 3, 3 } };
        const float *e = kM[b % 6];
        void *m = NULL;
        st = p_GdipCreateMatrix2(e[0], e[1], e[2], e[3], e[4], e[5], &m);
        if (st == 0 && m) { if (S5.mx[s]) p_GdipDeleteMatrix(S5.mx[s]); S5.mx[s] = m; }
        mx_desc(S5.mx[s], ds, sizeof(ds));
        snprintf(v, vn, "mcreate:%u:%u:%d:%s", s, b % 6, st, ds);
    } else if (op == 1) {
        uint32_t t = c % 3;
        st = S5.mx[s] && S5.mx[t] ? p_GdipMultiplyMatrix(S5.mx[s], S5.mx[t], ord) : -1;
        mx_desc(S5.mx[s], ds, sizeof(ds));
        snprintf(v, vn, "mmul:%u:%u:%d:%d:%s", s, t, ord, st, ds);
    } else if (op == 2) {
        uint32_t sub = d % 3;
        static const float kAng[7] = { 0, 90, 180, 270, -90, 360, 450 };
        static const float kSc[5] = { 1, 2, -1, 0, 3 };
        if (!S5.mx[s]) st = -1;
        else if (sub == 0) st = p_GdipTranslateMatrix(S5.mx[s], x, (float)((int)(b % 9) - 4), ord);
        else if (sub == 1) st = p_GdipScaleMatrix(S5.mx[s], kSc[c % 5], kSc[(c >> 3) % 5], ord);
        else st = p_GdipRotateMatrix(S5.mx[s], kAng[c % 7], ord);
        mx_desc(S5.mx[s], ds, sizeof(ds));
        snprintf(v, vn, "mop:%u:%u:%u:%d:%d:%s", s, sub, c % 7, ord, st, ds);
    } else if (op == 3) {
        st = S5.mx[s] ? p_GdipInvertMatrix(S5.mx[s]) : p_GdipInvertMatrix(NULL);
        mx_desc(S5.mx[s], ds, sizeof(ds));
        snprintf(v, vn, "minv:%u:%d:%s", s, st, ds);
    } else if (op == 4) {
        GP_PTF pt[4] = { { x, y }, { 0, 0 }, { 1, -1 }, { y, 7 } };
        int n = b % 9 == 0 ? 0 : 4;
        st = S5.mx[s] ? p_GdipTransformMatrixPoints(S5.mx[s], pt, n) : -1;
        snprintf(v, vn, "mxform:%u:%d:%d:%ld,%ld;%ld,%ld;%ld,%ld;%ld,%ld", s, n, st, fx(pt[0].X), fx(pt[0].Y), fx(pt[1].X),
                 fx(pt[1].Y), fx(pt[2].X), fx(pt[2].Y), fx(pt[3].X), fx(pt[3].Y));
    } else if (op == 5) {
        uint32_t p = a % 2, sub = b % 5;
        if (sub == 0 || !S5.path[p]) {
            void *np = NULL;
            st = p_GdipCreatePath(c % 5 == 0 ? 7 : (int)(c & 1), &np);
            if (st == 0 && np) { if (S5.path[p]) p_GdipDeletePath(S5.path[p]); S5.path[p] = np; }
        } else if (sub == 1) st = p_GdipAddPathRectangle(S5.path[p], x, y, (float)((int)(b >> 3) % 25 - 4), (float)(d % 21));
        else if (sub == 2) st = p_GdipAddPathLine(S5.path[p], x, y, y, x);
        else if (sub == 3) st = p_GdipClosePathFigure(S5.path[p]);
        else {
            GP_RECTF r = { -1, -1, -1, -1 };
            st = p_GdipGetPathWorldBounds(S5.path[p], &r, d & 1 ? S5.mx[s] : NULL, NULL);
            INT cnt = -1;
            GPST s2 = p_GdipGetPointCount(S5.path[p], &cnt);
            snprintf(v, vn, "pbounds:%u:%d:%d:%ld,%ld,%ld,%ld:%d:%d", p, d & 1 && S5.mx[s], st, fx(r.X), fx(r.Y), fx(r.Width),
                     fx(r.Height), s2, cnt);
            return;
        }
        INT cnt = -1;
        BOOL vis = 7;
        GPST s2 = S5.path[p] ? p_GdipGetPointCount(S5.path[p], &cnt) : -1;
        GPST s3 = S5.path[p] ? p_GdipIsVisiblePathPoint(S5.path[p], (float)(int)(d % 30) - 5, (float)(int)(c % 30) - 5, NULL, &vis) : -1;
        snprintf(v, vn, "path:%u:%u:%d:%d:%d:%d:%d", p, sub, st, s2, cnt, s3, vis);
    } else if (op == 6) {
        uint32_t r = a % 2, sub = b % 4;
        GP_RECTF rc = { x, y, (float)(int)(d % 30) - 3, (float)(int)((d >> 5) % 30) - 3 };
        int mode = (int)(c % 7);
        if (sub == 0 || !S5.rgn[r]) {
            void *nr = NULL;
            st = d & 1 ? p_GdipCreateRegionRect(&rc, &nr) : p_GdipCreateRegion(&nr);
            if (st == 0 && nr) { if (S5.rgn[r]) p_GdipDeleteRegion(S5.rgn[r]); S5.rgn[r] = nr; }
        } else if (sub == 1 || !S5.path[c % 2]) st = p_GdipCombineRegionRect(S5.rgn[r], &rc, mode);
        else st = p_GdipCombineRegionPath(S5.rgn[r], S5.path[c % 2], mode);
        BOOL vis[3] = { 7, 7, 7 };
        GPST sv = -1;
        if (S5.rgn[r]) {
            sv = p_GdipIsVisibleRegionPoint(S5.rgn[r], 0, 0, NULL, &vis[0]);
            p_GdipIsVisibleRegionPoint(S5.rgn[r], x + 0.5f, y + 0.5f, NULL, &vis[1]);
            p_GdipIsVisibleRegionPoint(S5.rgn[r], 5.5f, -3.5f, NULL, &vis[2]);
        }
        snprintf(v, vn, "rgn:%u:%u:%d:%ld,%ld,%ld,%ld:%d:%d:%d%d%d", r, sub, mode, fx(rc.X), fx(rc.Y), fx(rc.Width),
                 fx(rc.Height), st, sv, vis[0], vis[1], vis[2]);
    } else if (op == 7) {
        static const DWORD kArgb[6] = { 0xFF112233u, 0x80FF0000u, 0x00000000u, 0xFFFFFFFFu, 0x7F7F7F7Fu, 0x01020304u };
        int px = (int)(c % 18) - 1, py = (int)(d % 18) - 1;
        DWORD got = 0xDEADBEEFu;
        st = p_GdipBitmapSetPixel(S5.bmp, px, py, kArgb[b % 6]);
        GPST s2 = p_GdipBitmapGetPixel(S5.bmp, px, py, &got);
        snprintf(v, vn, "pixel:%d:%d:%u:%d:%d:%08lX", px, py, b % 6, st, s2, H(s2 == 0 ? got : 0));
    } else {
        static const INT kFmt[4] = { GP_FMT_ARGB, GP_FMT_PARGB, GP_FMT_RGB24, 0x12345 };
        static const UINT kMode[4] = { 1 /* Read */, 2 /* Write */, 3, 0 };
        GP_RECT rc = { (INT)(c % 10), (INT)((c >> 4) % 10), (INT)(d % 12) + 1, (INT)((d >> 4) % 12) + 1 };
        if (b % 11 == 0) rc.Width = GP_BMP_W + 1;
        INT fmt = kFmt[b % 4];
        UINT mode = kMode[(b >> 2) % 4];
        GP_BMPDATA bd;
        memset(&bd, 0, sizeof(bd));
        st = p_GdipBitmapLockBits(S5.bmp, a % 13 == 0 ? NULL : &rc, mode, fmt, &bd);
        uint32_t h = 0;
        GPST su = -1;
        if (st == 0 && bd.Width <= GP_BMP_W && bd.Height <= GP_BMP_W) {
            UINT bpp = fmt == GP_FMT_RGB24 ? 3 : 4, rows = bd.Height, rowb = bd.Width * bpp;
            INT stride = bd.Stride < 0 ? -bd.Stride : bd.Stride;
            h = 2166136261u;
            for (UINT r = 0; r < rows && bd.Scan0 && rowb <= (UINT)stride; r++) {
                BYTE *row = (BYTE *)bd.Scan0 + (ptrdiff_t)r * bd.Stride;
                if (mode & 1) h = fnv_acc(h, row, rowb);
                if (mode & 2) fill_bytes(row, rowb, d + r);
            }
        }
        if (st == 0) su = p_GdipBitmapUnlockBits(S5.bmp, &bd);
        DWORD got = 0;
        GPST s3 = p_GdipBitmapGetPixel(S5.bmp, rc.X, rc.Y, &got);
        snprintf(v, vn, "lock:%d:%d:%d:%d:%u:%u:%d:%u:%u:%d:%08X:%d:%d:%08lX", rc.X, rc.Y, rc.Width, rc.Height, b % 4, mode, st,
                 st == 0 ? bd.Width : 0u, st == 0 ? bd.Height : 0u, st == 0 ? bd.Stride : 0, h, su, s3, H(s3 == 0 ? got : 0));
    }
}

static void fuzz_gdip_geom(void)
{
    const uint64_t seed = 0x4744495047454F36ULL;
    HMODULE m = LoadLibraryA("gdiplus.dll");
    LOAD(m, GdiplusStartup); LOAD(m, GdiplusShutdown); LOAD(m, GdipCreateMatrix2); LOAD(m, GdipDeleteMatrix);
    LOAD(m, GdipMultiplyMatrix); LOAD(m, GdipTranslateMatrix); LOAD(m, GdipScaleMatrix); LOAD(m, GdipRotateMatrix);
    LOAD(m, GdipInvertMatrix); LOAD(m, GdipTransformMatrixPoints); LOAD(m, GdipGetMatrixElements); LOAD(m, GdipCreatePath);
    LOAD(m, GdipDeletePath); LOAD(m, GdipAddPathRectangle); LOAD(m, GdipAddPathLine); LOAD(m, GdipClosePathFigure);
    LOAD(m, GdipGetPointCount); LOAD(m, GdipGetPathWorldBounds); LOAD(m, GdipIsVisiblePathPoint); LOAD(m, GdipCreateRegion);
    LOAD(m, GdipCreateRegionRect); LOAD(m, GdipDeleteRegion); LOAD(m, GdipCombineRegionRect); LOAD(m, GdipCombineRegionPath);
    LOAD(m, GdipIsVisibleRegionPoint); LOAD(m, GdipCreateBitmapFromScan0); LOAD(m, GdipDisposeImage);
    LOAD(m, GdipBitmapSetPixel); LOAD(m, GdipBitmapGetPixel); LOAD(m, GdipBitmapLockBits); LOAD(m, GdipBitmapUnlockBits);
    int ok = p_GdiplusStartup && p_GdiplusShutdown && p_GdipCreateMatrix2 && p_GdipDeleteMatrix && p_GdipMultiplyMatrix &&
             p_GdipTranslateMatrix && p_GdipScaleMatrix && p_GdipRotateMatrix && p_GdipInvertMatrix &&
             p_GdipTransformMatrixPoints && p_GdipGetMatrixElements && p_GdipCreatePath && p_GdipDeletePath &&
             p_GdipAddPathRectangle && p_GdipAddPathLine && p_GdipClosePathFigure && p_GdipGetPointCount &&
             p_GdipGetPathWorldBounds && p_GdipIsVisiblePathPoint && p_GdipCreateRegion && p_GdipCreateRegionRect &&
             p_GdipDeleteRegion && p_GdipCombineRegionRect && p_GdipCombineRegionPath && p_GdipIsVisibleRegionPoint &&
             p_GdipCreateBitmapFromScan0 && p_GdipDisposeImage && p_GdipBitmapSetPixel && p_GdipBitmapGetPixel &&
             p_GdipBitmapLockBits && p_GdipBitmapUnlockBits;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        GP_INPUT in = { 1, NULL, FALSE, FALSE };
        ok = p_GdiplusStartup(&S5.token, &in, NULL) == 0 &&
             p_GdipCreateBitmapFromScan0(GP_BMP_W, GP_BMP_W, 0, GP_FMT_ARGB, NULL, &S5.bmp) == 0 && S5.bmp;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.gdip_geom.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!S5.token) return;
    for (int i = 0; i < 3; i++) if (S5.mx[i]) p_GdipDeleteMatrix(S5.mx[i]);
    for (int i = 0; i < 2; i++) {
        if (S5.path[i]) p_GdipDeletePath(S5.path[i]);
        if (S5.rgn[i]) p_GdipDeleteRegion(S5.rgn[i]);
    }
    if (S5.bmp) p_GdipDisposeImage(S5.bmp);
    p_GdiplusShutdown(S5.token);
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
    printf("# sweep76_oracle: 5 stateful Shlwapi-Str-Color/K32-Fiber-NLS/Crypt32-OID-Name/WinHTTP-Url-Time/GdiPlus-Geom"
           " fuzzers x 200 steps = 1000 transitions\n");
    fuzz_shlw_str();
    fuzz_k32_nls_fib();
    fuzz_crypt_oid();
    fuzz_wh_url_time();
    fuzz_gdip_geom();
    fflush(stdout);
    return 0;
}
