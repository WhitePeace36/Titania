/*
 * sweep26_oracle.c - Sweep Pack 26: Full A/W String & Buffer-Sizing Contracts
 *                    Across 11 Core Windows DLLs
 *
 * Strictly OFFLINE, headless, and CI-safe. Normalizes all string return values
 * relative to true length L (L, L+1, CAP-1, CAP, 2L, 2(L+1)) and classifies
 * sentinel buffer state (UNCHANGED, NUL0, TRUNC_CAP-1_NUL, FULL_NUL, etc.) so
 * diffs between Windows 11 10.0.26100 and Titania have zero host noise.
 *
 * Covers 11 core DLLs (~420 deterministic probes):
 *   1. kernel32/kernelbase: GetShortPathName, SearchPath, GetAtomName,
 *      GlobalGetAtomName, GetNumberFormat, GetCurrencyFormat,
 *      GetSystemWindowsDirectory, GetGeoInfo, GetLocaleInfoEx,
 *      GetDllDirectory, GetDateFormatEx, GetTimeFormatEx
 *   2. user32: GetMenuString, GetDlgItemText, RealGetWindowClass,
 *      GetWindowModuleFileName, GetUserObjectInformation(UOI_NAME)
 *   3. psapi: GetModuleBaseName, GetModuleFileNameEx, GetProcessImageFileName
 *   4. shell32 & shlwapi: SHGetFolderPath, StrFormatByteSize,
 *      UrlCanonicalize, UrlEscape
 *   5. ole32: StringFromGUID2
 *   6. crypt32: CryptBinaryToString, CryptStringToBinary
 *   7. ws2_32: gethostname, GetNameInfoW/getnameinfo, WSAAddressToString
 *   8. version: VerLanguageName
 *   9. winmm: mciGetErrorString, waveOutGetErrorText
 *  10. comdlg32: GetFileTitle
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define SENT_A       ((char)0x5A)
#define SENT_W       ((WCHAR)0x5A5Au)

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char     sin_zero[8];
} SW_SOCKADDR_IN;

typedef struct {
    WORD  wVersion;
    WORD  wHighVersion;
#ifdef _WIN64
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char          *lpVendorInfo;
    char           szDescription[257];
    char           szSystemStatus[129];
#else
    char           szDescription[257];
    char           szSystemStatus[129];
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char          *lpVendorInfo;
#endif
} SW_WSADATA;

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp-dir cleanup
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_int(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void fmt_rel_len(char *dst, size_t cap, long long ret, int L, int req_cap)
{
    if (ret == 0) { snprintf(dst, cap, "0"); return; }
    if (ret < 0)  { snprintf(dst, cap, "NEG:%lld", ret); return; }
    if (L > 0) {
        if (ret == (long long)L)          { snprintf(dst, cap, "L"); return; }
        if (ret == (long long)L + 1)      { snprintf(dst, cap, "L+1"); return; }
        if (ret == (long long)L + 2)      { snprintf(dst, cap, "L+2"); return; }
        if (ret == (long long)L * 2)      { snprintf(dst, cap, "2L"); return; }
        if (ret == (long long)(L + 1) * 2){ snprintf(dst, cap, "2(L+1)"); return; }
    }
    if (req_cap > 0) {
        if (ret == (long long)req_cap - 1) { snprintf(dst, cap, "CAP-1"); return; }
        if (ret == (long long)req_cap)     { snprintf(dst, cap, "CAP"); return; }
        if (ret == (long long)req_cap - 2) { snprintf(dst, cap, "CAP-2"); return; }
    }
    snprintf(dst, cap, "VAL:%lld(L=%d,C=%d)", ret, L, req_cap);
}

static void classify_buf_w(char *dst, size_t cap, const WCHAR *buf, int guard_len,
                           const WCHAR *ref, int L, int req_cap)
{
    if (!buf) { snprintf(dst, cap, "NULLBUF"); return; }
    int all_sent = 1;
    for (int i = 0; i < guard_len; i++) if (buf[i] != SENT_W) { all_sent = 0; break; }
    if (all_sent) { snprintf(dst, cap, "UNCHANGED"); return; }
    int ovf = 0;
    if (req_cap >= 0 && req_cap < guard_len)
        for (int i = req_cap; i < guard_len; i++) if (buf[i] != SENT_W) { ovf = 1; break; }
    int nul_pos = -1;
    int lim = (req_cap > 0 && req_cap < guard_len) ? req_cap : guard_len;
    for (int i = 0; i < lim; i++) if (buf[i] == 0) { nul_pos = i; break; }
    if (nul_pos == 0) { snprintf(dst, cap, ovf ? "NUL0+OVF" : "NUL0"); return; }
    if (nul_pos == L && L > 0 && wcsncmp(buf, ref, (size_t)L) == 0) { snprintf(dst, cap, ovf ? "FULL_NUL+OVF" : "FULL_NUL"); return; }
    if (nul_pos > 0 && nul_pos < L && wcsncmp(buf, ref, (size_t)nul_pos) == 0) {
        if (req_cap > 0 && nul_pos == req_cap - 1) snprintf(dst, cap, ovf ? "TRUNC_CAP-1_NUL+OVF" : "TRUNC_CAP-1_NUL");
        else snprintf(dst, cap, "TRUNC_%d_NUL%s", nul_pos, ovf ? "+OVF" : "");
        return;
    }
    int m = 0;
    while (m < lim && m < L && buf[m] == ref[m]) m++;
    if (m == lim && lim > 0) { snprintf(dst, cap, ovf ? "TRUNC_CAP_NONUL+OVF" : "TRUNC_CAP_NONUL"); return; }
    if (m == L && L > 0)     { snprintf(dst, cap, ovf ? "FULL_NONUL+OVF" : "FULL_NONUL"); return; }
    snprintf(dst, cap, "MOD(m=%d,nul=%d,ovf=%d)", m, nul_pos, ovf);
}

static void classify_buf_a(char *dst, size_t cap, const char *buf, int guard_len,
                           const char *ref, int L, int req_cap)
{
    if (!buf) { snprintf(dst, cap, "NULLBUF"); return; }
    int all_sent = 1;
    for (int i = 0; i < guard_len; i++) if (buf[i] != SENT_A) { all_sent = 0; break; }
    if (all_sent) { snprintf(dst, cap, "UNCHANGED"); return; }
    int ovf = 0;
    if (req_cap >= 0 && req_cap < guard_len)
        for (int i = req_cap; i < guard_len; i++) if (buf[i] != SENT_A) { ovf = 1; break; }
    int nul_pos = -1;
    int lim = (req_cap > 0 && req_cap < guard_len) ? req_cap : guard_len;
    for (int i = 0; i < lim; i++) if (buf[i] == 0) { nul_pos = i; break; }
    if (nul_pos == 0) { snprintf(dst, cap, ovf ? "NUL0+OVF" : "NUL0"); return; }
    if (nul_pos == L && L > 0 && strncmp(buf, ref, (size_t)L) == 0) { snprintf(dst, cap, ovf ? "FULL_NUL+OVF" : "FULL_NUL"); return; }
    if (nul_pos > 0 && nul_pos < L && strncmp(buf, ref, (size_t)nul_pos) == 0) {
        if (req_cap > 0 && nul_pos == req_cap - 1) snprintf(dst, cap, ovf ? "TRUNC_CAP-1_NUL+OVF" : "TRUNC_CAP-1_NUL");
        else snprintf(dst, cap, "TRUNC_%d_NUL%s", nul_pos, ovf ? "+OVF" : "");
        return;
    }
    int m = 0;
    while (m < lim && m < L && buf[m] == ref[m]) m++;
    if (m == lim && lim > 0) { snprintf(dst, cap, ovf ? "TRUNC_CAP_NONUL+OVF" : "TRUNC_CAP_NONUL"); return; }
    if (m == L && L > 0)     { snprintf(dst, cap, ovf ? "FULL_NONUL+OVF" : "FULL_NONUL"); return; }
    snprintf(dst, cap, "MOD(m=%d,nul=%d,ovf=%d)", m, nul_pos, ovf);
}

static void fill_w(WCHAR *b, int n) { for (int i = 0; i < n; i++) b[i] = SENT_W; }
static void fill_a(char *b, int n)  { memset(b, (unsigned char)SENT_A, (size_t)n); }

typedef long long (*str_w_cb)(void *ctx, WCHAR *buf, int cap);
typedef long long (*str_a_cb)(void *ctx, char *buf, int cap);

static void run_str_w(const char *tag, str_w_cb cb, void *ctx, int include_neg)
{
    WCHAR ref[512]; fill_w(ref, 512);
    volatile long long r0 = 0; int fail = 0;
    probe_try_begin(); r0 = cb(ctx, ref, 512); probe_try_end();
    if (_exc || r0 <= 0) {
        char k[96]; snprintf(k, sizeof(k), "s26.%s.ref", tag);
        if (_exc) emit_exc(k, _exc_code); else emit_int(k, r0, GetLastError(), "REF_FAIL");
        fail = 1;
    }
    probe_try_done();
    if (fail) return;
    ref[511] = 0;
    int L = (int)wcslen(ref);
    struct { const char *name; int nl; int cap; } cases[8] = {
        { "null0", 1, 0 }, { "buf0", 0, 0 }, { "cap1", 0, 1 }, { "cap2", 0, 2 },
        { "exact", 0, L }, { "exact1", 0, L + 1 }, { "big", 0, L + 32 }, { "neg1", 0, -1 },
    };
    int nc = include_neg ? 8 : 7;
    for (int i = 0; i < nc; i++) {
        WCHAR buf[520]; fill_w(buf, 520);
        char k[96], rb[48], gb[24], ex[64];
        snprintf(k, sizeof(k), "s26.%s.%s", tag, cases[i].name);
        volatile long long rv = 0; volatile DWORD gle = 0;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        rv = cb(ctx, cases[i].nl ? NULL : buf, cases[i].cap);
        gle = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            fmt_rel_len(rb, sizeof(rb), rv, L, cases[i].cap);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_w(ex, sizeof(ex), cases[i].nl ? NULL : buf, 520, ref, L, cases[i].cap);
            emit(k, rb, gb, ex);
        }
        probe_try_done();
    }
}

static void run_str_a(const char *tag, str_a_cb cb, void *ctx, int include_neg)
{
    char ref[512]; fill_a(ref, 512);
    volatile long long r0 = 0; int fail = 0;
    probe_try_begin(); r0 = cb(ctx, ref, 512); probe_try_end();
    if (_exc || r0 <= 0) {
        char k[96]; snprintf(k, sizeof(k), "s26.%s.ref", tag);
        if (_exc) emit_exc(k, _exc_code); else emit_int(k, r0, GetLastError(), "REF_FAIL");
        fail = 1;
    }
    probe_try_done();
    if (fail) return;
    ref[511] = 0;
    int L = (int)strlen(ref);
    struct { const char *name; int nl; int cap; } cases[8] = {
        { "null0", 1, 0 }, { "buf0", 0, 0 }, { "cap1", 0, 1 }, { "cap2", 0, 2 },
        { "exact", 0, L }, { "exact1", 0, L + 1 }, { "big", 0, L + 32 }, { "neg1", 0, -1 },
    };
    int nc = include_neg ? 8 : 7;
    for (int i = 0; i < nc; i++) {
        char buf[520]; fill_a(buf, 520);
        char k[96], rb[48], gb[24], ex[64];
        snprintf(k, sizeof(k), "s26.%s.%s", tag, cases[i].name);
        volatile long long rv = 0; volatile DWORD gle = 0;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        rv = cb(ctx, cases[i].nl ? NULL : buf, cases[i].cap);
        gle = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            fmt_rel_len(rb, sizeof(rb), rv, L, cases[i].cap);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_a(ex, sizeof(ex), cases[i].nl ? NULL : buf, 520, ref, L, cases[i].cap);
            emit(k, rb, gb, ex);
        }
        probe_try_done();
    }
}

static WCHAR g_tmpdir_w[MAX_PATH], g_tmpfile_w[MAX_PATH];
static char  g_tmpdir_a[MAX_PATH], g_tmpfile_a[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw26_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    WideCharToMultiByte(CP_ACP, 0, g_tmpdir_w, -1, g_tmpdir_a, MAX_PATH, NULL, NULL);
    swprintf(g_tmpfile_w, MAX_PATH, L"%s\\probe26_file.txt", g_tmpdir_w);
    WideCharToMultiByte(CP_ACP, 0, g_tmpfile_w, -1, g_tmpfile_a, MAX_PATH, NULL, NULL);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "sw26", 4, &wr, NULL); CloseHandle(hf); }
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * Callbacks & DLL probes
 * ========================================================================= */
typedef int   (WINAPI *fn_GetLocaleInfoEx)(LPCWSTR, LCTYPE, LPWSTR, int);
typedef int   (WINAPI *fn_GetDateFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR);
typedef int   (WINAPI *fn_GetTimeFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
typedef int   (WINAPI *fn_GetGeoInfoW)(LONG, DWORD, LPWSTR, int, LANGID);
typedef int   (WINAPI *fn_GetGeoInfoA)(LONG, DWORD, LPSTR, int, LANGID);
typedef DWORD (WINAPI *fn_GetDllDirectoryW)(DWORD, LPWSTR);
typedef DWORD (WINAPI *fn_GetDllDirectoryA)(DWORD, LPSTR);
typedef BOOL  (WINAPI *fn_SetDllDirectoryW)(LPCWSTR);

typedef struct {
    ATOM loc_atom, glob_atom;
    fn_GetLocaleInfoEx pLocEx;
    fn_GetDateFormatEx pDateEx;
    fn_GetTimeFormatEx pTimeEx;
    fn_GetGeoInfoW pGeoW;
    fn_GetGeoInfoA pGeoA;
    fn_GetDllDirectoryW pDllDirW;
    fn_GetDllDirectoryA pDllDirA;
} K32Ctx;

static long long cb_ShortPathW(void *c, WCHAR *b, int n) { (void)c; return (long long)GetShortPathNameW(g_tmpfile_w, b, (DWORD)n); }
static long long cb_ShortPathA(void *c, char *b, int n)  { (void)c; return (long long)GetShortPathNameA(g_tmpfile_a, b, (DWORD)n); }
static long long cb_SearchPathW(void *c, WCHAR *b, int n){ (void)c; return (long long)SearchPathW(g_tmpdir_w, L"probe26_file.txt", NULL, (DWORD)n, b, NULL); }
static long long cb_SearchPathA(void *c, char *b, int n) { (void)c; return (long long)SearchPathA(g_tmpdir_a, "probe26_file.txt", NULL, (DWORD)n, b, NULL); }
static long long cb_AtomW(void *c, WCHAR *b, int n)      { K32Ctx *x = (K32Ctx *)c; return (long long)GetAtomNameW(x->loc_atom, b, n); }
static long long cb_AtomA(void *c, char *b, int n)       { K32Ctx *x = (K32Ctx *)c; return (long long)GetAtomNameA(x->loc_atom, b, n); }
static long long cb_GAtomW(void *c, WCHAR *b, int n)     { K32Ctx *x = (K32Ctx *)c; return (long long)GlobalGetAtomNameW(x->glob_atom, b, n); }
static long long cb_GAtomA(void *c, char *b, int n)      { K32Ctx *x = (K32Ctx *)c; return (long long)GlobalGetAtomNameA(x->glob_atom, b, n); }
static long long cb_NumFmtW(void *c, WCHAR *b, int n)    { (void)c; return (long long)GetNumberFormatW(LOCALE_INVARIANT, 0, L"1234.56", NULL, b, n); }
static long long cb_NumFmtA(void *c, char *b, int n)     { (void)c; return (long long)GetNumberFormatA(LOCALE_INVARIANT, 0, "1234.56", NULL, b, n); }
static long long cb_CurFmtW(void *c, WCHAR *b, int n)    { (void)c; return (long long)GetCurrencyFormatW(LOCALE_INVARIANT, 0, L"1234.56", NULL, b, n); }
static long long cb_CurFmtA(void *c, char *b, int n)     { (void)c; return (long long)GetCurrencyFormatA(LOCALE_INVARIANT, 0, "1234.56", NULL, b, n); }
static long long cb_SysWinW(void *c, WCHAR *b, int n)    { (void)c; return (long long)GetSystemWindowsDirectoryW(b, (UINT)n); }
static long long cb_SysWinA(void *c, char *b, int n)     { (void)c; return (long long)GetSystemWindowsDirectoryA(b, (UINT)n); }
static long long cb_LocExW(void *c, WCHAR *b, int n)     { K32Ctx *x = (K32Ctx *)c; return (long long)x->pLocEx(L"en-US", 0x00001001u /*LOCALE_SENGLISHLANGUAGENAME*/, b, n); }
static long long cb_DateExW(void *c, WCHAR *b, int n)    { K32Ctx *x = (K32Ctx *)c; SYSTEMTIME st = { 2025,6,0,15,12,34,56,0 }; return (long long)x->pDateEx(L"en-US", 0, &st, L"yyyy-MM-dd", b, n, NULL); }
static long long cb_TimeExW(void *c, WCHAR *b, int n)    { K32Ctx *x = (K32Ctx *)c; SYSTEMTIME st = { 2025,6,0,15,12,34,56,0 }; return (long long)x->pTimeEx(L"en-US", 0, &st, L"HH:mm:ss", b, n); }
static long long cb_GeoW(void *c, WCHAR *b, int n)       { K32Ctx *x = (K32Ctx *)c; return (long long)x->pGeoW(244, 4 /*GEO_ISO2*/, b, n, 0x0409); }
static long long cb_GeoA(void *c, char *b, int n)        { K32Ctx *x = (K32Ctx *)c; return (long long)x->pGeoA(244, 4 /*GEO_ISO2*/, b, n, 0x0409); }
static long long cb_DllDirW(void *c, WCHAR *b, int n)    { K32Ctx *x = (K32Ctx *)c; return (long long)x->pDllDirW((DWORD)n, b); }
static long long cb_DllDirA(void *c, char *b, int n)     { K32Ctx *x = (K32Ctx *)c; return (long long)x->pDllDirA((DWORD)n, b); }

static void probe_sec1_kernel32(void)
{
    K32Ctx ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.loc_atom  = AddAtomW(L"TitaniaLocAtom12");
    ctx.glob_atom = GlobalAddAtomW(L"TitaniaGlbAtom12");
    ctx.pLocEx   = (fn_GetLocaleInfoEx)gpa(L"kernel32.dll", "GetLocaleInfoEx");
    ctx.pDateEx  = (fn_GetDateFormatEx)gpa(L"kernel32.dll", "GetDateFormatEx");
    ctx.pTimeEx  = (fn_GetTimeFormatEx)gpa(L"kernel32.dll", "GetTimeFormatEx");
    ctx.pGeoW    = (fn_GetGeoInfoW)gpa(L"kernel32.dll", "GetGeoInfoW");
    ctx.pGeoA    = (fn_GetGeoInfoA)gpa(L"kernel32.dll", "GetGeoInfoA");
    ctx.pDllDirW = (fn_GetDllDirectoryW)gpa(L"kernel32.dll", "GetDllDirectoryW");
    ctx.pDllDirA = (fn_GetDllDirectoryA)gpa(L"kernel32.dll", "GetDllDirectoryA");
    fn_SetDllDirectoryW pSetDD = (fn_SetDllDirectoryW)gpa(L"kernel32.dll", "SetDllDirectoryW");

    run_str_w("k32.GetShortPathNameW", cb_ShortPathW, &ctx, 0);
    run_str_a("k32.GetShortPathNameA", cb_ShortPathA, &ctx, 0);
    run_str_w("k32.SearchPathW",       cb_SearchPathW, &ctx, 0);
    run_str_a("k32.SearchPathA",       cb_SearchPathA, &ctx, 0);
    if (ctx.loc_atom) {
        run_str_w("k32.GetAtomNameW", cb_AtomW, &ctx, 1);
        run_str_a("k32.GetAtomNameA", cb_AtomA, &ctx, 1);
        DeleteAtom(ctx.loc_atom);
    }
    if (ctx.glob_atom) {
        run_str_w("k32.GlobalGetAtomNameW", cb_GAtomW, &ctx, 1);
        run_str_a("k32.GlobalGetAtomNameA", cb_GAtomA, &ctx, 1);
        GlobalDeleteAtom(ctx.glob_atom);
    }
    run_str_w("k32.GetNumberFormatW",   cb_NumFmtW, &ctx, 1);
    run_str_a("k32.GetNumberFormatA",   cb_NumFmtA, &ctx, 1);
    run_str_w("k32.GetCurrencyFormatW", cb_CurFmtW, &ctx, 1);
    run_str_a("k32.GetCurrencyFormatA", cb_CurFmtA, &ctx, 1);
    run_str_w("k32.GetSystemWindowsDirectoryW", cb_SysWinW, &ctx, 0);
    run_str_a("k32.GetSystemWindowsDirectoryA", cb_SysWinA, &ctx, 0);
    if (ctx.pLocEx)  run_str_w("k32.GetLocaleInfoEx", cb_LocExW,  &ctx, 1);
    if (ctx.pDateEx) run_str_w("k32.GetDateFormatEx", cb_DateExW, &ctx, 1);
    if (ctx.pTimeEx) run_str_w("k32.GetTimeFormatEx", cb_TimeExW, &ctx, 1);
    if (ctx.pGeoW)   run_str_w("k32.GetGeoInfoW",     cb_GeoW,    &ctx, 1);
    if (ctx.pGeoA)   run_str_a("k32.GetGeoInfoA",     cb_GeoA,    &ctx, 1);
    if (pSetDD && ctx.pDllDirW && ctx.pDllDirA) {
        if (pSetDD(g_tmpdir_w)) {
            run_str_w("k32.GetDllDirectoryW", cb_DllDirW, &ctx, 0);
            run_str_a("k32.GetDllDirectoryA", cb_DllDirA, &ctx, 0);
            pSetDD(NULL);
        }
    }
}

/* Section 2: user32 */
typedef LRESULT (WINAPI *fn_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
typedef ATOM    (WINAPI *fn_RegisterClassW)(const WNDCLASSW *);
typedef BOOL    (WINAPI *fn_UnregisterClassW)(LPCWSTR, HINSTANCE);
typedef HWND    (WINAPI *fn_CreateWindowExW)(DWORD,LPCWSTR,LPCWSTR,DWORD,int,int,int,int,HWND,HMENU,HINSTANCE,LPVOID);
typedef BOOL    (WINAPI *fn_DestroyWindow)(HWND);
typedef HMENU   (WINAPI *fn_CreateMenu)(void);
typedef BOOL    (WINAPI *fn_DestroyMenu)(HMENU);
typedef BOOL    (WINAPI *fn_AppendMenuW)(HMENU, UINT, UINT_PTR, LPCWSTR);
typedef int     (WINAPI *fn_GetMenuStringW)(HMENU, UINT, LPWSTR, int, UINT);
typedef int     (WINAPI *fn_GetMenuStringA)(HMENU, UINT, LPSTR, int, UINT);
typedef UINT    (WINAPI *fn_GetDlgItemTextW)(HWND, int, LPWSTR, int);
typedef UINT    (WINAPI *fn_GetDlgItemTextA)(HWND, int, LPSTR, int);
typedef UINT    (WINAPI *fn_RealGetWindowClassW)(HWND, LPWSTR, UINT);
typedef UINT    (WINAPI *fn_RealGetWindowClassA)(HWND, LPSTR, UINT);
typedef UINT    (WINAPI *fn_GetWindowModuleFileNameW)(HWND, LPWSTR, UINT);
typedef UINT    (WINAPI *fn_GetWindowModuleFileNameA)(HWND, LPSTR, UINT);
typedef HDESK   (WINAPI *fn_GetThreadDesktop)(DWORD);
typedef BOOL    (WINAPI *fn_GetUserObjectInformationW)(HANDLE, int, PVOID, DWORD, LPDWORD);
typedef BOOL    (WINAPI *fn_GetUserObjectInformationA)(HANDLE, int, PVOID, DWORD, LPDWORD);

static fn_DefWindowProcW g_pDefWP = NULL;
static LRESULT CALLBACK sw26_wp(HWND h, UINT m, WPARAM w, LPARAM l) { return g_pDefWP ? g_pDefWP(h, m, w, l) : 0; }

typedef struct {
    HWND parent, child;
    HMENU hmenu;
    fn_GetMenuStringW pMenuW;
    fn_GetMenuStringA pMenuA;
    fn_GetDlgItemTextW pDlgW;
    fn_GetDlgItemTextA pDlgA;
    fn_RealGetWindowClassW pRealClsW;
    fn_RealGetWindowClassA pRealClsA;
    fn_GetWindowModuleFileNameW pWndModW;
    fn_GetWindowModuleFileNameA pWndModA;
} U32Ctx;

static long long cb_MenuW(void *c, WCHAR *b, int n)    { U32Ctx *x = (U32Ctx *)c; return (long long)x->pMenuW(x->hmenu, 100, b, n, 0 /*MF_BYCOMMAND*/); }
static long long cb_MenuA(void *c, char *b, int n)     { U32Ctx *x = (U32Ctx *)c; return (long long)x->pMenuA(x->hmenu, 100, b, n, 0); }
static long long cb_DlgW(void *c, WCHAR *b, int n)     { U32Ctx *x = (U32Ctx *)c; return (long long)x->pDlgW(x->parent, 101, b, n); }
static long long cb_DlgA(void *c, char *b, int n)      { U32Ctx *x = (U32Ctx *)c; return (long long)x->pDlgA(x->parent, 101, b, n); }
static long long cb_RealClsW(void *c, WCHAR *b, int n) { U32Ctx *x = (U32Ctx *)c; return (long long)x->pRealClsW(x->parent, b, (UINT)n); }
static long long cb_RealClsA(void *c, char *b, int n)  { U32Ctx *x = (U32Ctx *)c; return (long long)x->pRealClsA(x->parent, b, (UINT)n); }
static long long cb_WndModW(void *c, WCHAR *b, int n)  { U32Ctx *x = (U32Ctx *)c; return (long long)x->pWndModW(x->parent, b, (UINT)n); }
static long long cb_WndModA(void *c, char *b, int n)   { U32Ctx *x = (U32Ctx *)c; return (long long)x->pWndModA(x->parent, b, (UINT)n); }

static void probe_sec2_user32(void)
{
    U32Ctx ctx; memset(&ctx, 0, sizeof(ctx));
    g_pDefWP = (fn_DefWindowProcW)gpa(L"user32.dll", "DefWindowProcW");
    fn_RegisterClassW pReg = (fn_RegisterClassW)gpa(L"user32.dll", "RegisterClassW");
    fn_UnregisterClassW pUnreg = (fn_UnregisterClassW)gpa(L"user32.dll", "UnregisterClassW");
    fn_CreateWindowExW pCW = (fn_CreateWindowExW)gpa(L"user32.dll", "CreateWindowExW");
    fn_DestroyWindow pDW = (fn_DestroyWindow)gpa(L"user32.dll", "DestroyWindow");
    fn_CreateMenu pCM = (fn_CreateMenu)gpa(L"user32.dll", "CreateMenu");
    fn_DestroyMenu pDM = (fn_DestroyMenu)gpa(L"user32.dll", "DestroyMenu");
    fn_AppendMenuW pAM = (fn_AppendMenuW)gpa(L"user32.dll", "AppendMenuW");
    ctx.pMenuW    = (fn_GetMenuStringW)gpa(L"user32.dll", "GetMenuStringW");
    ctx.pMenuA    = (fn_GetMenuStringA)gpa(L"user32.dll", "GetMenuStringA");
    ctx.pDlgW     = (fn_GetDlgItemTextW)gpa(L"user32.dll", "GetDlgItemTextW");
    ctx.pDlgA     = (fn_GetDlgItemTextA)gpa(L"user32.dll", "GetDlgItemTextA");
    ctx.pRealClsW = (fn_RealGetWindowClassW)gpa(L"user32.dll", "RealGetWindowClassW");
    ctx.pRealClsA = (fn_RealGetWindowClassA)gpa(L"user32.dll", "RealGetWindowClassA");
    ctx.pWndModW  = (fn_GetWindowModuleFileNameW)gpa(L"user32.dll", "GetWindowModuleFileNameW");
    ctx.pWndModA  = (fn_GetWindowModuleFileNameA)gpa(L"user32.dll", "GetWindowModuleFileNameA");

    if (pCM && pDM && pAM && ctx.pMenuW && ctx.pMenuA) {
        ctx.hmenu = pCM();
        if (ctx.hmenu) {
            pAM(ctx.hmenu, 0, 100, L"TitaniaMenu12");
            run_str_w("u32.GetMenuStringW", cb_MenuW, &ctx, 0);
            run_str_a("u32.GetMenuStringA", cb_MenuA, &ctx, 0);
            pDM(ctx.hmenu);
        }
    }
    if (pReg && pCW && pDW) {
        WNDCLASSW wc; memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = sw26_wp; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"TitaniaSw26Cls";
        pReg(&wc);
        ctx.parent = pCW(0, L"TitaniaSw26Cls", L"Parent26", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        if (ctx.parent) {
            ctx.child = pCW(0, L"TitaniaSw26Cls", L"DlgItemText12", WS_CHILD, 0, 0, 0, 0, ctx.parent, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
            if (ctx.child && ctx.pDlgW && ctx.pDlgA) {
                run_str_w("u32.GetDlgItemTextW", cb_DlgW, &ctx, 0);
                run_str_a("u32.GetDlgItemTextA", cb_DlgA, &ctx, 0);
            }
            if (ctx.pRealClsW) run_str_w("u32.RealGetWindowClassW", cb_RealClsW, &ctx, 0);
            if (ctx.pRealClsA) run_str_a("u32.RealGetWindowClassA", cb_RealClsA, &ctx, 0);
            if (ctx.pWndModW)  run_str_w("u32.GetWindowModuleFileNameW", cb_WndModW, &ctx, 0);
            if (ctx.pWndModA)  run_str_a("u32.GetWindowModuleFileNameA", cb_WndModA, &ctx, 0);
            pDW(ctx.parent);
        }
        if (pUnreg) pUnreg(L"TitaniaSw26Cls", wc.hInstance);
    }

    /* GetUserObjectInformationW/A(UOI_NAME = 2) on current thread desktop */
    fn_GetThreadDesktop pGTD = (fn_GetThreadDesktop)gpa(L"user32.dll", "GetThreadDesktop");
    fn_GetUserObjectInformationW pUOI_W = (fn_GetUserObjectInformationW)gpa(L"user32.dll", "GetUserObjectInformationW");
    fn_GetUserObjectInformationA pUOI_A = (fn_GetUserObjectInformationA)gpa(L"user32.dll", "GetUserObjectInformationA");
    if (pGTD && pUOI_W && pUOI_A) {
        HDESK desk = pGTD(GetCurrentThreadId());
        if (desk) {
            WCHAR refw[128]; DWORD needw = 0;
            if (pUOI_W(desk, 2 /*UOI_NAME*/, refw, sizeof(refw), &needw)) {
                int L = (int)wcslen(refw);
                DWORD caps[4] = { 0, (DWORD)(L * 2), (DWORD)((L + 1) * 2), 256 };
                const char *cn[4] = { "null0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    WCHAR wb[128]; fill_w(wb, 128); DWORD nl = 0;
                    SetLastError(GLE_SENTINEL);
                    BOOL ok = pUOI_W(desk, 2, i == 0 ? NULL : wb, caps[i], &nl);
                    DWORD gle = GetLastError();
                    char k[64], rb[48], gb[24], ex[48], orel[24];
                    snprintf(k, sizeof(k), "u32.GetUserObjectInfoW.%s", cn[i]);
                    fmt_rel_len(orel, sizeof(orel), (long long)nl, L, (int)caps[i]);
                    snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
                    fmt_gle(gb, sizeof(gb), gle);
                    snprintf(ex, sizeof(ex), "unch=%d", wb[0] == SENT_W ? 1 : 0);
                    emit(k, rb, gb, ex);
                }
            }
            char refa[128]; DWORD needa = 0;
            if (pUOI_A(desk, 2 /*UOI_NAME*/, refa, sizeof(refa), &needa)) {
                int L = (int)strlen(refa);
                DWORD caps[4] = { 0, (DWORD)L, (DWORD)(L + 1), 128 };
                const char *cn[4] = { "null0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    char ab[128]; fill_a(ab, 128); DWORD nl = 0;
                    SetLastError(GLE_SENTINEL);
                    BOOL ok = pUOI_A(desk, 2, i == 0 ? NULL : ab, caps[i], &nl);
                    DWORD gle = GetLastError();
                    char k[64], rb[48], gb[24], ex[48], orel[24];
                    snprintf(k, sizeof(k), "u32.GetUserObjectInfoA.%s", cn[i]);
                    fmt_rel_len(orel, sizeof(orel), (long long)nl, L, (int)caps[i]);
                    snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
                    fmt_gle(gb, sizeof(gb), gle);
                    snprintf(ex, sizeof(ex), "unch=%d", ab[0] == SENT_A ? 1 : 0);
                    emit(k, rb, gb, ex);
                }
            }
        }
    }
}

/* Section 3: psapi, shlwapi, ole32, crypt32, ws2_32, version, winmm, comdlg32 */
typedef DWORD   (WINAPI *fn_GetModBaseW)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef DWORD   (WINAPI *fn_GetModBaseA)(HANDLE, HMODULE, LPSTR, DWORD);
typedef DWORD   (WINAPI *fn_GetModFNExW)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef DWORD   (WINAPI *fn_GetModFNExA)(HANDLE, HMODULE, LPSTR, DWORD);
typedef DWORD   (WINAPI *fn_GetProcImgW)(HANDLE, LPWSTR, DWORD);
typedef DWORD   (WINAPI *fn_GetProcImgA)(HANDLE, LPSTR, DWORD);
typedef DWORD   (WINAPI *fn_VerLangW)(DWORD, LPWSTR, DWORD);
typedef DWORD   (WINAPI *fn_VerLangA)(DWORD, LPSTR, DWORD);
typedef short   (WINAPI *fn_GetFileTitleW)(LPCWSTR, LPWSTR, WORD);
typedef short   (WINAPI *fn_GetFileTitleA)(LPCSTR, LPSTR, WORD);

typedef struct {
    fn_GetModBaseW pMBW; fn_GetModBaseA pMBA;
    fn_GetModFNExW pMFW; fn_GetModFNExA pMFA;
    fn_GetProcImgW pPIW; fn_GetProcImgA pPIA;
    fn_VerLangW    pVLW; fn_VerLangA    pVLA;
} MiscCtx;

static long long cb_MBW(void *c, WCHAR *b, int n) { MiscCtx *x = (MiscCtx *)c; return (long long)x->pMBW(GetCurrentProcess(), NULL, b, (DWORD)n); }
static long long cb_MBA(void *c, char *b, int n)  { MiscCtx *x = (MiscCtx *)c; return (long long)x->pMBA(GetCurrentProcess(), NULL, b, (DWORD)n); }
static long long cb_MFW(void *c, WCHAR *b, int n) { MiscCtx *x = (MiscCtx *)c; return (long long)x->pMFW(GetCurrentProcess(), NULL, b, (DWORD)n); }
static long long cb_MFA(void *c, char *b, int n)  { MiscCtx *x = (MiscCtx *)c; return (long long)x->pMFA(GetCurrentProcess(), NULL, b, (DWORD)n); }
static long long cb_PIW(void *c, WCHAR *b, int n) { MiscCtx *x = (MiscCtx *)c; return (long long)x->pPIW(GetCurrentProcess(), b, (DWORD)n); }
static long long cb_PIA(void *c, char *b, int n)  { MiscCtx *x = (MiscCtx *)c; return (long long)x->pPIA(GetCurrentProcess(), b, (DWORD)n); }
static long long cb_VLW(void *c, WCHAR *b, int n) { MiscCtx *x = (MiscCtx *)c; return (long long)x->pVLW(0x0409, b, (DWORD)n); }
static long long cb_VLA(void *c, char *b, int n)  { MiscCtx *x = (MiscCtx *)c; return (long long)x->pVLA(0x0409, b, (DWORD)n); }

static void probe_sec3_other_dlls(void)
{
    MiscCtx ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.pMBW = (fn_GetModBaseW)gpa(L"psapi.dll", "GetModuleBaseNameW");
    ctx.pMBA = (fn_GetModBaseA)gpa(L"psapi.dll", "GetModuleBaseNameA");
    ctx.pMFW = (fn_GetModFNExW)gpa(L"psapi.dll", "GetModuleFileNameExW");
    ctx.pMFA = (fn_GetModFNExA)gpa(L"psapi.dll", "GetModuleFileNameExA");
    ctx.pPIW = (fn_GetProcImgW)gpa(L"psapi.dll", "GetProcessImageFileNameW");
    ctx.pPIA = (fn_GetProcImgA)gpa(L"psapi.dll", "GetProcessImageFileNameA");
    ctx.pVLW = (fn_VerLangW)gpa(L"version.dll", "VerLanguageNameW");
    ctx.pVLA = (fn_VerLangA)gpa(L"version.dll", "VerLanguageNameA");

    if (ctx.pMBW) run_str_w("psapi.GetModuleBaseNameW", cb_MBW, &ctx, 0);
    if (ctx.pMBA) run_str_a("psapi.GetModuleBaseNameA", cb_MBA, &ctx, 0);
    if (ctx.pMFW) run_str_w("psapi.GetModuleFileNameExW", cb_MFW, &ctx, 0);
    if (ctx.pMFA) run_str_a("psapi.GetModuleFileNameExA", cb_MFA, &ctx, 0);
    if (ctx.pPIW) run_str_w("psapi.GetProcessImageFileNameW", cb_PIW, &ctx, 0);
    if (ctx.pPIA) run_str_a("psapi.GetProcessImageFileNameA", cb_PIA, &ctx, 0);
    if (ctx.pVLW) run_str_w("ver.VerLanguageNameW", cb_VLW, &ctx, 0);
    if (ctx.pVLA) run_str_a("ver.VerLanguageNameA", cb_VLA, &ctx, 0);

    /* ole32 StringFromGUID2 (GUID string = 38 chars + NUL = 39) */
    typedef int (WINAPI *fn_StringFromGUID2)(const GUID *, LPWSTR, int);
    fn_StringFromGUID2 pSFG2 = (fn_StringFromGUID2)gpa(L"ole32.dll", "StringFromGUID2");
    if (pSFG2) {
        static const GUID g = { 0x12345678u, 0x9ABCu, 0xDEF0u, { 1,2,3,4,5,6,7,8 } };
        static const WCHAR refg[] = L"{12345678-9ABC-DEF0-0102-030405060708}";
        int caps[6] = { 0, 1, 38, 39, 64, -1 };
        const char *cn[6] = { "buf0", "cap1", "exact38", "exact39", "big", "neg1" };
        for (int i = 0; i < 6; i++) {
            WCHAR wb[80]; fill_w(wb, 80);
            char k[64], rb[32], gb[24], ex[64];
            snprintf(k, sizeof(k), "ole32.StringFromGUID2.%s", cn[i]);
            SetLastError(GLE_SENTINEL);
            int r = pSFG2(&g, wb, caps[i]);
            DWORD gle = GetLastError();
            fmt_rel_len(rb, sizeof(rb), r, 38, caps[i]);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_w(ex, sizeof(ex), wb, 80, refg, 38, caps[i]);
            emit(k, rb, gb, ex);
        }
    }

    /* shlwapi UrlCanonicalizeW/A + UrlEscapeW/A + StrFormatByteSizeW/A */
    typedef HRESULT (WINAPI *fn_UrlCanonW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_UrlCanonA)(LPCSTR, LPSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_UrlEscW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_UrlEscA)(LPCSTR, LPSTR, DWORD *, DWORD);
    typedef LPWSTR  (WINAPI *fn_SFBSW)(LONGLONG, LPWSTR, UINT);
    typedef LPSTR   (WINAPI *fn_SFBSA)(DWORD, LPSTR, UINT);

    fn_UrlCanonW pUCW = (fn_UrlCanonW)gpa(L"shlwapi.dll", "UrlCanonicalizeW");
    fn_UrlCanonA pUCA = (fn_UrlCanonA)gpa(L"shlwapi.dll", "UrlCanonicalizeA");
    fn_UrlEscW   pUEW = (fn_UrlEscW)gpa(L"shlwapi.dll", "UrlEscapeW");
    fn_UrlEscA   pUEA = (fn_UrlEscA)gpa(L"shlwapi.dll", "UrlEscapeA");
    fn_SFBSW     pSFW = (fn_SFBSW)gpa(L"shlwapi.dll", "StrFormatByteSizeW");
    fn_SFBSA     pSFA = (fn_SFBSA)gpa(L"shlwapi.dll", "StrFormatByteSizeA");

    if (pUCW) {
        const WCHAR *in = L"http://example.com/a/../b";
        const WCHAR *ref = L"http://example.com/b"; /* L = 20 */
        DWORD caps[5] = { 0, 1, 20, 21, 64 };
        const char *cn[5] = { "buf0", "cap1", "exact", "exact1", "big" };
        for (int i = 0; i < 5; i++) {
            WCHAR wb[80]; fill_w(wb, 80); DWORD sz = caps[i];
            HRESULT hr = pUCW(in, wb, &sz, 0);
            char k[64], rb[48], ex[64], orel[24];
            snprintf(k, sizeof(k), "shlwapi.UrlCanonW.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 20, (int)caps[i]);
            snprintf(rb, sizeof(rb), "0x%08lx:%s", (unsigned long)(uint32_t)hr, orel);
            classify_buf_w(ex, sizeof(ex), wb, 80, ref, 20, (int)caps[i]);
            emit(k, rb, "-", ex);
        }
    }
    if (pUCA) {
        const char *in = "http://example.com/a/../b";
        const char *ref = "http://example.com/b"; /* L = 20 */
        DWORD caps[5] = { 0, 1, 20, 21, 64 };
        const char *cn[5] = { "buf0", "cap1", "exact", "exact1", "big" };
        for (int i = 0; i < 5; i++) {
            char ab[80]; fill_a(ab, 80); DWORD sz = caps[i];
            HRESULT hr = pUCA(in, ab, &sz, 0);
            char k[64], rb[48], ex[64], orel[24];
            snprintf(k, sizeof(k), "shlwapi.UrlCanonA.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 20, (int)caps[i]);
            snprintf(rb, sizeof(rb), "0x%08lx:%s", (unsigned long)(uint32_t)hr, orel);
            classify_buf_a(ex, sizeof(ex), ab, 80, ref, 20, (int)caps[i]);
            emit(k, rb, "-", ex);
        }
    }
    if (pUEW) {
        const WCHAR *in = L"http://ex.com/a b";
        const WCHAR *ref = L"http://ex.com/a%20b"; /* L = 19 */
        DWORD caps[4] = { 1, 19, 20, 64 };
        const char *cn[4] = { "cap1", "exact", "exact1", "big" };
        for (int i = 0; i < 4; i++) {
            WCHAR wb[80]; fill_w(wb, 80); DWORD sz = caps[i];
            HRESULT hr = pUEW(in, wb, &sz, 0);
            char k[64], rb[48], ex[64], orel[24];
            snprintf(k, sizeof(k), "shlwapi.UrlEscW.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 19, (int)caps[i]);
            snprintf(rb, sizeof(rb), "0x%08lx:%s", (unsigned long)(uint32_t)hr, orel);
            classify_buf_w(ex, sizeof(ex), wb, 80, ref, 19, (int)caps[i]);
            emit(k, rb, "-", ex);
        }
    }
    if (pUEA) {
        const char *in = "http://ex.com/a b";
        const char *ref = "http://ex.com/a%20b"; /* L = 19 */
        DWORD caps[4] = { 1, 19, 20, 64 };
        const char *cn[4] = { "cap1", "exact", "exact1", "big" };
        for (int i = 0; i < 4; i++) {
            char ab[80]; fill_a(ab, 80); DWORD sz = caps[i];
            HRESULT hr = pUEA(in, ab, &sz, 0);
            char k[64], rb[48], ex[64], orel[24];
            snprintf(k, sizeof(k), "shlwapi.UrlEscA.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 19, (int)caps[i]);
            snprintf(rb, sizeof(rb), "0x%08lx:%s", (unsigned long)(uint32_t)hr, orel);
            classify_buf_a(ex, sizeof(ex), ab, 80, ref, 19, (int)caps[i]);
            emit(k, rb, "-", ex);
        }
    }
    if (pSFW && pSFA) {
        WCHAR rw[64]; pSFW(1536, rw, 64); int Lw = (int)wcslen(rw);
        WCHAR wb[64]; fill_w(wb, 64); LPWSTR p1 = pSFW(1536, wb, (UINT)Lw);
        char ex[64]; classify_buf_w(ex, sizeof(ex), wb, 64, rw, Lw, Lw);
        emit("shlwapi.StrFmtByteSizeW.exact", p1 ? "NONNULL" : "NULL", "-", ex);

        char ra[64]; pSFA(1536, ra, 64); int La = (int)strlen(ra);
        char ab[64]; fill_a(ab, 64); LPSTR p2 = pSFA(1536, ab, (UINT)La);
        classify_buf_a(ex, sizeof(ex), ab, 64, ra, La, La);
        emit("shlwapi.StrFmtByteSizeA.exact", p2 ? "NONNULL" : "NULL", "-", ex);
    }

    /* crypt32 CryptBinaryToStringW/A */
    typedef BOOL (WINAPI *fn_Bin2StrW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *fn_Bin2StrA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
    fn_Bin2StrW pB2SW = (fn_Bin2StrW)gpa(L"crypt32.dll", "CryptBinaryToStringW");
    fn_Bin2StrA pB2SA = (fn_Bin2StrA)gpa(L"crypt32.dll", "CryptBinaryToStringA");
    if (pB2SW && pB2SA) {
        const BYTE data[10] = "Titania26"; /* 9 bytes -> base64 = "VGl0YW5pYTI2" (L=12) */
        const WCHAR refw[] = L"VGl0YW5pYTI2";
        const char  refa[] = "VGl0YW5pYTI2";
        DWORD caps[5] = { 0, 0, 12, 13, 64 };
        const char *cn[5] = { "null0", "buf0", "exact", "exact1", "big" };
        for (int i = 0; i < 5; i++) {
            WCHAR wb[80]; fill_w(wb, 80); DWORD sz = caps[i];
            SetLastError(GLE_SENTINEL);
            BOOL ok = pB2SW(data, 9, 0x40000001u /*BASE64|NOCRLF*/, i == 0 ? NULL : wb, &sz);
            DWORD gle = GetLastError();
            char k[64], rb[48], gb[24], ex[64], orel[24];
            snprintf(k, sizeof(k), "crypt32.Bin2StrW.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 12, (int)caps[i]);
            snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_w(ex, sizeof(ex), i == 0 ? NULL : wb, 80, refw, 12, (int)caps[i]);
            emit(k, rb, gb, ex);
        }
        for (int i = 0; i < 5; i++) {
            char ab[80]; fill_a(ab, 80); DWORD sz = caps[i];
            SetLastError(GLE_SENTINEL);
            BOOL ok = pB2SA(data, 9, 0x40000001u, i == 0 ? NULL : ab, &sz);
            DWORD gle = GetLastError();
            char k[64], rb[48], gb[24], ex[64], orel[24];
            snprintf(k, sizeof(k), "crypt32.Bin2StrA.%s", cn[i]);
            fmt_rel_len(orel, sizeof(orel), sz, 12, (int)caps[i]);
            snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_a(ex, sizeof(ex), i == 0 ? NULL : ab, 80, refa, 12, (int)caps[i]);
            emit(k, rb, gb, ex);
        }
    }

    /* ws2_32 WSAAddressToStringW/A + gethostname + GetNameInfoW */
    typedef int (WINAPI *fn_WSAStartup)(WORD, SW_WSADATA *);
    typedef int (WINAPI *fn_WSACleanup)(void);
    typedef int (WINAPI *fn_WSAGetLastError)(void);
    typedef int (WINAPI *fn_WSAAddr2StrW)(void *, DWORD, void *, LPWSTR, DWORD *);
    typedef int (WINAPI *fn_WSAAddr2StrA)(void *, DWORD, void *, LPSTR, DWORD *);
    typedef int (WINAPI *fn_gethostname)(char *, int);
    typedef int (WINAPI *fn_GetNameInfoW)(const void *, int, LPWSTR, DWORD, LPWSTR, DWORD, INT);

    fn_WSAStartup pWS = (fn_WSAStartup)gpa(L"ws2_32.dll", "WSAStartup");
    fn_WSACleanup pWC = (fn_WSACleanup)gpa(L"ws2_32.dll", "WSACleanup");
    fn_WSAGetLastError pWLE = (fn_WSAGetLastError)gpa(L"ws2_32.dll", "WSAGetLastError");
    fn_WSAAddr2StrW pA2SW = (fn_WSAAddr2StrW)gpa(L"ws2_32.dll", "WSAAddressToStringW");
    fn_WSAAddr2StrA pA2SA = (fn_WSAAddr2StrA)gpa(L"ws2_32.dll", "WSAAddressToStringA");
    fn_gethostname  pGHN  = (fn_gethostname)gpa(L"ws2_32.dll", "gethostname");
    fn_GetNameInfoW pGNIW = (fn_GetNameInfoW)gpa(L"ws2_32.dll", "GetNameInfoW");

    SW_WSADATA wd;
    if (pWS && pWC && pWS(0x0202, &wd) == 0) {
        SW_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = 2; sa.sin_port = 0x901Fu; /* 8080 BE */ sa.sin_addr = 0x0100007Fu; /* 127.0.0.1 */
        /* "127.0.0.1:8080" L = 14 */
        if (pA2SW) {
            DWORD caps[5] = { 0, 0, 14, 15, 64 };
            const char *cn[5] = { "null0", "buf0", "exact", "exact1", "big" };
            for (int i = 0; i < 5; i++) {
                WCHAR wb[80]; fill_w(wb, 80); DWORD sz = caps[i];
                int r = pA2SW(&sa, sizeof(sa), NULL, i == 0 ? NULL : wb, &sz);
                int e = r ? (pWLE ? pWLE() : -1) : 0;
                char k[64], rb[48], ex[64], orel[24];
                snprintf(k, sizeof(k), "ws2.Addr2StrW.%s", cn[i]);
                fmt_rel_len(orel, sizeof(orel), sz, 14, (int)caps[i]);
                snprintf(rb, sizeof(rb), "%d:e=%d:%s", r, e, orel);
                classify_buf_w(ex, sizeof(ex), i == 0 ? NULL : wb, 80, L"127.0.0.1:8080", 14, (int)caps[i]);
                emit(k, rb, "-", ex);
            }
        }
        if (pA2SA) {
            DWORD caps[5] = { 0, 0, 14, 15, 64 };
            const char *cn[5] = { "null0", "buf0", "exact", "exact1", "big" };
            for (int i = 0; i < 5; i++) {
                char ab[80]; fill_a(ab, 80); DWORD sz = caps[i];
                int r = pA2SA(&sa, sizeof(sa), NULL, i == 0 ? NULL : ab, &sz);
                int e = r ? (pWLE ? pWLE() : -1) : 0;
                char k[64], rb[48], ex[64], orel[24];
                snprintf(k, sizeof(k), "ws2.Addr2StrA.%s", cn[i]);
                fmt_rel_len(orel, sizeof(orel), sz, 14, (int)caps[i]);
                snprintf(rb, sizeof(rb), "%d:e=%d:%s", r, e, orel);
                classify_buf_a(ex, sizeof(ex), i == 0 ? NULL : ab, 80, "127.0.0.1:8080", 14, (int)caps[i]);
                emit(k, rb, "-", ex);
            }
        }
        if (pGHN) {
            char href[256];
            if (pGHN(href, 256) == 0) {
                int L = (int)strlen(href);
                int caps[4] = { 0, 1, L, L + 1 };
                const char *cn[4] = { "buf0", "cap1", "exact", "exact1" };
                for (int i = 0; i < 4; i++) {
                    char ab[260]; fill_a(ab, 260);
                    int r = pGHN(ab, caps[i]);
                    int e = r ? (pWLE ? pWLE() : -1) : 0;
                    char k[64], rb[32], ex[64];
                    snprintf(k, sizeof(k), "ws2.gethostname.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%d:e=%d", r, e);
                    classify_buf_a(ex, sizeof(ex), ab, 260, href, L, caps[i]);
                    emit(k, rb, "-", ex);
                }
            }
        }
        if (pGNIW) {
            /* "127.0.0.1" (L=9), "8080" (L=4) */
            DWORD caps[3] = { 9, 10, 64 };
            const char *cn[3] = { "exact", "exact1", "big" };
            for (int i = 0; i < 3; i++) {
                WCHAR hb[80], sb[32]; fill_w(hb, 80); fill_w(sb, 32);
                int r = pGNIW(&sa, sizeof(sa), hb, caps[i], sb, 32, 2 | 8 /*NI_NUMERICHOST|NI_NUMERICSERV*/);
                char k[64], rb[32], ex[64];
                snprintf(k, sizeof(k), "ws2.GetNameInfoW.%s", cn[i]);
                snprintf(rb, sizeof(rb), "%d", r);
                classify_buf_w(ex, sizeof(ex), hb, 80, L"127.0.0.1", 9, (int)caps[i]);
                emit(k, rb, "-", ex);
            }
        }
        pWC();
    }

    /* winmm waveOutGetErrorTextW/A & mciGetErrorStringW/A */
    typedef UINT (WINAPI *fn_WOErrW)(UINT, LPWSTR, UINT);
    typedef UINT (WINAPI *fn_WOErrA)(UINT, LPSTR, UINT);
    typedef BOOL (WINAPI *fn_MciErrW)(DWORD, LPWSTR, UINT);
    typedef BOOL (WINAPI *fn_MciErrA)(DWORD, LPSTR, UINT);
    fn_WOErrW pWOW = (fn_WOErrW)gpa(L"winmm.dll", "waveOutGetErrorTextW");
    fn_WOErrA pWOA = (fn_WOErrA)gpa(L"winmm.dll", "waveOutGetErrorTextA");
    fn_MciErrW pMCW = (fn_MciErrW)gpa(L"winmm.dll", "mciGetErrorStringW");
    fn_MciErrA pMCA = (fn_MciErrA)gpa(L"winmm.dll", "mciGetErrorStringA");
    if (pWOW && pWOA) {
        WCHAR rw[256]; pWOW(2, rw, 256); int Lw = (int)wcslen(rw);
        WCHAR wb[256]; fill_w(wb, 256);
        UINT r0 = pWOW(2, wb, 0);
        emit_int("winmm.waveOutGetErrorTextW.buf0", r0, GLE_SENTINEL, wb[0] == SENT_W ? "UNCHANGED" : "MOD");
        fill_w(wb, 256); UINT r1 = pWOW(2, wb, 1);
        emit_int("winmm.waveOutGetErrorTextW.cap1", r1, GLE_SENTINEL, wb[0] == 0 ? "NUL0" : "NONNUL");
        fill_w(wb, 256); UINT re = pWOW(2, wb, (UINT)Lw);
        char ex[64]; classify_buf_w(ex, sizeof(ex), wb, 256, rw, Lw, Lw);
        emit_int("winmm.waveOutGetErrorTextW.exact", re, GLE_SENTINEL, ex);

        char ra[256]; pWOA(2, ra, 256); int La = (int)strlen(ra);
        char ab[256]; fill_a(ab, 256);
        UINT ra0 = pWOA(2, ab, 0);
        emit_int("winmm.waveOutGetErrorTextA.buf0", ra0, GLE_SENTINEL, ab[0] == SENT_A ? "UNCHANGED" : "MOD");
        fill_a(ab, 256); UINT rae = pWOA(2, ab, (UINT)La);
        classify_buf_a(ex, sizeof(ex), ab, 256, ra, La, La);
        emit_int("winmm.waveOutGetErrorTextA.exact", rae, GLE_SENTINEL, ex);
    }
    if (pMCW && pMCA) {
        WCHAR wb[256]; fill_w(wb, 256);
        emit_int("winmm.mciGetErrorStringW.buf0", pMCW(263, wb, 0), GLE_SENTINEL, wb[0] == SENT_W ? "UNCHANGED" : "MOD");
        fill_w(wb, 256);
        emit_int("winmm.mciGetErrorStringW.cap1", pMCW(263, wb, 1), GLE_SENTINEL, wb[0] == 0 ? "NUL0" : "NONNUL");
        char ab[256]; fill_a(ab, 256);
        emit_int("winmm.mciGetErrorStringA.buf0", pMCA(263, ab, 0), GLE_SENTINEL, ab[0] == SENT_A ? "UNCHANGED" : "MOD");
    }

    /* comdlg32 GetFileTitleW/A (on g_tmpfile_w: title = "probe26_file.txt" L=16) */
    fn_GetFileTitleW pFTW = (fn_GetFileTitleW)gpa(L"comdlg32.dll", "GetFileTitleW");
    fn_GetFileTitleA pFTA = (fn_GetFileTitleA)gpa(L"comdlg32.dll", "GetFileTitleA");
    if (pFTW && pFTA) {
        WCHAR rw[128];
        if (pFTW(g_tmpfile_w, rw, 128) == 0) {
            int L = (int)wcslen(rw);
            WORD caps[4] = { 0, (WORD)L, (WORD)(L + 1), 128 };
            const char *cn[4] = { "buf0", "exact", "exact1", "big" };
            for (int i = 0; i < 4; i++) {
                WCHAR wb[128]; fill_w(wb, 128);
                short r = pFTW(g_tmpfile_w, wb, caps[i]);
                char k[64], rb[32], ex[64];
                snprintf(k, sizeof(k), "comdlg.GetFileTitleW.%s", cn[i]);
                fmt_rel_len(rb, sizeof(rb), r, L, caps[i]);
                classify_buf_w(ex, sizeof(ex), wb, 128, rw, L, caps[i]);
                emit(k, rb, "-", ex);
            }
        }
        char ra[128];
        if (pFTA(g_tmpfile_a, ra, 128) == 0) {
            int L = (int)strlen(ra);
            WORD caps[4] = { 0, (WORD)L, (WORD)(L + 1), 128 };
            const char *cn[4] = { "buf0", "exact", "exact1", "big" };
            for (int i = 0; i < 4; i++) {
                char ab[128]; fill_a(ab, 128);
                short r = pFTA(g_tmpfile_a, ab, caps[i]);
                char k[64], rb[32], ex[64];
                snprintf(k, sizeof(k), "comdlg.GetFileTitleA.%s", cn[i]);
                fmt_rel_len(rb, sizeof(rb), r, L, caps[i]);
                classify_buf_a(ex, sizeof(ex), ab, 128, ra, L, caps[i]);
                emit(k, rb, "-", ex);
            }
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_kernel32();
    probe_sec2_user32();
    probe_sec3_other_dlls();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
