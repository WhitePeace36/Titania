/*
 * sweep23_oracle.c - Sweep Pack 23: Shell32/PIDL/ShellLink/PathCch,
 *                    UxTheme/DWM/MSImg32/Accessibility, ComDlg/Spooler/
 *                    DPA-DSA/ImageList, and OLE Automation Extra
 *
 * Strictly OFFLINE, headless, and CI-safe (no interactive UI, no printer or
 * GPU required, isolated temp directory cleaned up on exit, zero registry
 * writes).
 *
 * Covers 4 deterministic Windows 11 10.0.26100 matrices (~530 probes):
 *   1. Shell32 & KernelBase (PathCch*): IShellFolder, PIDL (IL*), IShellItem,
 *      IShellItemArray, IShellLinkW+IPersistFile roundtrip, SHFileOperationW/A,
 *      CommandLineToArgvW, PathCch*
 *   2. UxTheme, DWM, MSImg32, OleAcc: theme queries, DwmIsCompositionEnabled /
 *      WindowAttribute / MMCSS, AlphaBlend/TransparentBlt/GradientFill exact
 *      32bpp DIB pixel verification, GetRoleText/GetStateText/AccessibleObject
 *   3. ComDlg32, WinSpool, ComCtl32 (DPA/DSA/ImageList): CommDlgExtendedError,
 *      GetFileTitleW/A, EnumPrintersW/GetDefaultPrinterW error matrix,
 *      DPA_*, DSA_*, ImageList_*
 *   4. OLE Automation Extra: SystemTimeToVariantTime/VariantTimeToSystemTime,
 *      VectorFromBstr/BstrFromVector, VarTokenizeFormatString/VarFormatFromTokens/
 *      VarFormat*, CreateTypeLib2/LoadTypeLibEx roundtrip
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

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define COM_VT(obj)  (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (verified against x64 & x86 SDK)
 * ========================================================================= */
#if defined(_M_IX86) || defined(__i386__)
#pragma pack(push, 1)
#endif
typedef struct {
    HWND    hwnd;
    UINT    wFunc;
    LPCWSTR pFrom;
    LPCWSTR pTo;
    WORD    fFlags;
    BOOL    fAnyOperationsAborted;
    LPVOID  hNameMappings;
    LPCWSTR lpszProgressTitle;
} SW_SHFILEOPSTRUCTW;

typedef struct {
    HWND   hwnd;
    UINT   wFunc;
    LPCSTR pFrom;
    LPCSTR pTo;
    WORD   fFlags;
    BOOL   fAnyOperationsAborted;
    LPVOID hNameMappings;
    LPCSTR lpszProgressTitle;
} SW_SHFILEOPSTRUCTA;
#if defined(_M_IX86) || defined(__i386__)
#pragma pack(pop)
#endif

typedef struct {
    UINT uType;
    union {
        LPWSTR pOleStr;
        UINT   uOffset;
        char   cStr[260];
    } u;
} SW_STRRET;

typedef struct {
    BYTE BlendOp;
    BYTE BlendFlags;
    BYTE SourceConstantAlpha;
    BYTE AlphaFormat;
} SW_BLENDFUNCTION;

typedef struct {
    LONG   x;
    LONG   y;
    USHORT Red;
    USHORT Green;
    USHORT Blue;
    USHORT Alpha;
} SW_TRIVERTEX;

typedef struct {
    ULONG UpperLeft;
    ULONG LowerRight;
} SW_GRADIENT_RECT;

typedef struct {
    ULONG cElements;
    LONG  lLbound;
} SW_SAFEARRAYBOUND;

typedef struct {
    USHORT            cDims;
    USHORT            fFeatures;
    ULONG             cbElements;
    ULONG             cLocks;
    PVOID             pvData;
    SW_SAFEARRAYBOUND rgsabound[1];
} SW_SAFEARRAY;

typedef struct {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        LONG          lVal;
        SHORT         iVal;
        double        dblVal;
        SHORT         boolVal;
        WCHAR        *bstrVal;
        SW_SAFEARRAY *parray;
        BYTE          raw[sizeof(void *) == 8 ? 16 : 8];
    } u;
} SW_VARIANT;

typedef struct {
    GUID   guid;
    LCID   lcid;
    int    syskind;
    WORD   wMajorVerNum;
    WORD   wMinorVerNum;
    WORD   wLibFlags;
} SW_TLIBATTR;

_Static_assert(sizeof(SW_SHFILEOPSTRUCTW) == (sizeof(void *) == 8 ? 56u : 30u), "SHFILEOPSTRUCTW ABI");
_Static_assert(offsetof(SW_SHFILEOPSTRUCTW, fFlags) == (sizeof(void *) == 8 ? 32u : 16u), "SHFILEOPSTRUCTW.fFlags ABI");
_Static_assert(offsetof(SW_SHFILEOPSTRUCTW, fAnyOperationsAborted) == (sizeof(void *) == 8 ? 36u : 18u), "SHFILEOPSTRUCTW.fAnyAborted ABI");
_Static_assert(offsetof(SW_SHFILEOPSTRUCTW, lpszProgressTitle) == (sizeof(void *) == 8 ? 48u : 26u), "SHFILEOPSTRUCTW.title ABI");
_Static_assert(sizeof(SW_SHFILEOPSTRUCTA) == (sizeof(void *) == 8 ? 56u : 30u), "SHFILEOPSTRUCTA ABI");
_Static_assert(sizeof(SW_STRRET) == (sizeof(void *) == 8 ? 272u : 264u), "STRRET ABI");
_Static_assert(offsetof(SW_STRRET, u) == (sizeof(void *) == 8 ? 8u : 4u), "STRRET.u ABI");
_Static_assert(sizeof(SW_BLENDFUNCTION) == 4u, "BLENDFUNCTION ABI");
_Static_assert(sizeof(SW_TRIVERTEX) == 16u, "TRIVERTEX ABI");
_Static_assert(sizeof(SW_GRADIENT_RECT) == 8u, "GRADIENT_RECT ABI");
_Static_assert(sizeof(SW_SAFEARRAYBOUND) == 8u, "SAFEARRAYBOUND ABI");
_Static_assert(sizeof(SW_SAFEARRAY) == (sizeof(void *) == 8 ? 32u : 24u), "SAFEARRAY ABI");
_Static_assert(offsetof(SW_SAFEARRAY, pvData) == (sizeof(void *) == 8 ? 16u : 12u), "SAFEARRAY.pvData ABI");
_Static_assert(offsetof(SW_SAFEARRAY, rgsabound) == (sizeof(void *) == 8 ? 24u : 16u), "SAFEARRAY.rgsabound ABI");
_Static_assert(sizeof(SW_VARIANT) == (sizeof(void *) == 8 ? 24u : 16u), "VARIANT ABI");
_Static_assert(sizeof(SW_TLIBATTR) == 32u, "TLIBATTR ABI");

/* =========================================================================
 * GUIDs (verified against Windows SDK headers)
 * ========================================================================= */
static const GUID SW_IID_IUnknown =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_BAD =
    { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x23 } };
static const GUID SW_IID_IShellItem =
    { 0x43826D1Eu, 0xE718u, 0x42EEu, { 0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE } };
static const GUID SW_CLSID_ShellLink =
    { 0x00021401u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IShellLinkW =
    { 0x000214F9u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IPersistFile =
    { 0x0000010Bu, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IAccessible =
    { 0x618736E0u, 0x3C3Du, 0x11CFu, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID SW_TLB_GUID =
    { 0x23232323u, 0x1111u, 0x4222u, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x23 } };
static const GUID SW_TI_GUID =
    { 0x23232324u, 0x1111u, 0x4222u, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x24 } };

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp-dir cleanup
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void *gpa_ord(const WCHAR *dll, const char *fn, WORD ord)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    if (!m) return NULL;
    void *p = (void *)(uintptr_t)GetProcAddress(m, fn);
    if (!p && ord) p = (void *)(uintptr_t)GetProcAddress(m, (LPCSTR)(uintptr_t)ord);
    return p;
}

static void *gpa_pathcch(const char *fn)
{
    void *p = gpa(L"kernelbase.dll", fn);
    if (!p) p = gpa(L"api-ms-win-core-path-l1-1-0.dll", fn);
    return p;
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

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_ptr_fn(const char *key, const void *p, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, p ? "NONNULL" : "NULL", gb, extra);
}

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_BOOL(k_, expr_) do { volatile BOOL _tb = FALSE; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tb = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_bool_fn((k_), _tb, _tg, "-"); probe_try_done(); } while (0)

#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

#define TRY_PTR(k_, expr_) do { void *volatile _tp = NULL; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tp = (void *)(uintptr_t)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_ptr_fn((k_), _tp, _tg, "-"); probe_try_done(); } while (0)

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void esc_astr(const char *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 5 < cap; i++) {
        unsigned c = (unsigned)(unsigned char)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\x%02x", c);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);
    return COM_FN(fn_QI, p, 0)(p, iid, out);
}

static long long q1e6(double v)
{
    double d = v * 1000000.0;
    long long r = (d >= 0.0) ? (long long)(d + 0.5) : (long long)(d - 0.5);
    return (r == 0) ? 0LL : r;
}

static int wci_eq(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        WCHAR ca = *a++, cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca = (WCHAR)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (WCHAR)(cb + 32);
        if (ca != cb) return 0;
    }
    return *a == *b;
}

static WCHAR g_tmpdir_w[MAX_PATH];
static char  g_tmpdir_a[200];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw23_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    WideCharToMultiByte(CP_ACP, 0, g_tmpdir_w, -1, g_tmpdir_a, (int)sizeof(g_tmpdir_a), NULL, NULL);
    g_tmpdir_a[sizeof(g_tmpdir_a) - 1] = '\0';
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
            else {
                SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

static int file_exists_w(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES ? 1 : 0;
}

static void strret_to_buf(const SW_STRRET *sr, const void *pidl, WCHAR *dst, size_t cap,
                          void (WINAPI *pCoTaskMemFree)(void *))
{
    dst[0] = 0;
    if (!sr) return;
    if (sr->uType == 0 /* STRRET_WSTR */ && sr->u.pOleStr) {
        wcsncpy(dst, sr->u.pOleStr, cap - 1);
        dst[cap - 1] = 0;
        if (pCoTaskMemFree) pCoTaskMemFree(sr->u.pOleStr);
    } else if (sr->uType == 1 /* STRRET_OFFSET */ && pidl) {
        const char *s = (const char *)pidl + sr->u.uOffset;
        MultiByteToWideChar(CP_ACP, 0, s, -1, dst, (int)cap);
        dst[cap - 1] = 0;
    } else if (sr->uType == 2 /* STRRET_CSTR */) {
        MultiByteToWideChar(CP_ACP, 0, sr->u.cStr, -1, dst, (int)cap);
        dst[cap - 1] = 0;
    }
}

/* =========================================================================
 * Section 1: Shell32 / PIDL / ShellItem / ShellLink / SHFileOp /
 *            CommandLineToArgvW / PathCch*
 * ========================================================================= */
static void probe_sec1_shell_pathcch(void)
{
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *fn_CoFree)(void *);
    typedef HRESULT (WINAPI *fn_SHGetDesktop)(void **);
    typedef void *  (WINAPI *fn_ILCreate)(LPCWSTR);
    typedef void *  (WINAPI *fn_ILClone)(const void *);
    typedef void *  (WINAPI *fn_ILCombine)(const void *, const void *);
    typedef void *  (WINAPI *fn_ILFindLast)(const void *);
    typedef BOOL    (WINAPI *fn_ILRemoveLast)(void *);
    typedef UINT    (WINAPI *fn_ILGetSize)(const void *);
    typedef BOOL    (WINAPI *fn_ILIsEqual)(const void *, const void *);
    typedef BOOL    (WINAPI *fn_ILIsParent)(const void *, const void *, BOOL);
    typedef void    (WINAPI *fn_ILFree)(void *);
    typedef HRESULT (WINAPI *fn_SHCreateItem)(LPCWSTR, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_SHCreateArr)(UINT, const void *const *, void **);
    typedef int     (WINAPI *fn_SHFileOpW)(SW_SHFILEOPSTRUCTW *);
    typedef int     (WINAPI *fn_SHFileOpA)(SW_SHFILEOPSTRUCTA *);
    typedef LPWSTR *(WINAPI *fn_CmdToArgv)(LPCWSTR, int *);

    fn_CoCreate     pCoCreate = (fn_CoCreate)gpa(L"ole32.dll", "CoCreateInstance");
    fn_CoFree       pCoFree   = (fn_CoFree)gpa(L"ole32.dll", "CoTaskMemFree");
    fn_SHGetDesktop pDesktop  = (fn_SHGetDesktop)gpa(L"shell32.dll", "SHGetDesktopFolder");
    fn_ILCreate     pILCreate = (fn_ILCreate)gpa(L"shell32.dll", "ILCreateFromPathW");
    fn_ILClone      pILClone  = (fn_ILClone)gpa(L"shell32.dll", "ILClone");
    fn_ILCombine    pILComb   = (fn_ILCombine)gpa(L"shell32.dll", "ILCombine");
    fn_ILFindLast   pILFindL  = (fn_ILFindLast)gpa(L"shell32.dll", "ILFindLastID");
    fn_ILRemoveLast pILRemL   = (fn_ILRemoveLast)gpa(L"shell32.dll", "ILRemoveLastID");
    fn_ILGetSize    pILSize   = (fn_ILGetSize)gpa(L"shell32.dll", "ILGetSize");
    fn_ILIsEqual    pILEq     = (fn_ILIsEqual)gpa(L"shell32.dll", "ILIsEqual");
    fn_ILIsParent   pILPar    = (fn_ILIsParent)gpa(L"shell32.dll", "ILIsParent");
    fn_ILFree       pILFree   = (fn_ILFree)gpa(L"shell32.dll", "ILFree");
    fn_SHCreateItem pShItem   = (fn_SHCreateItem)gpa(L"shell32.dll", "SHCreateItemFromParsingName");
    fn_SHCreateArr  pShArr    = (fn_SHCreateArr)gpa(L"shell32.dll", "SHCreateShellItemArrayFromIDLists");
    fn_SHFileOpW    pFileOpW  = (fn_SHFileOpW)gpa(L"shell32.dll", "SHFileOperationW");
    fn_SHFileOpA    pFileOpA  = (fn_SHFileOpA)gpa(L"shell32.dll", "SHFileOperationA");
    fn_CmdToArgv    pCmdArgv  = (fn_CmdToArgv)gpa(L"shell32.dll", "CommandLineToArgvW");

    WCHAR f_a[MAX_PATH], f_b[MAX_PATH], f_miss[MAX_PATH], sub_d[MAX_PATH];
    swprintf(f_a, MAX_PATH, L"%s\\sw23_a.txt", g_tmpdir_w);
    swprintf(f_b, MAX_PATH, L"%s\\sw23_b.txt", g_tmpdir_w);
    swprintf(f_miss, MAX_PATH, L"%s\\sw23_no_such_99.txt", g_tmpdir_w);
    swprintf(sub_d, MAX_PATH, L"%s\\sub23", g_tmpdir_w);
    write_file_bytes_w(f_a, "alpha23", 7);
    write_file_bytes_w(f_b, "beta23", 6);
    CreateDirectoryW(sub_d, NULL);

    char ex[256], sb[192];
    HRESULT hr;

    /* 1A. SHGetDesktopFolder / IShellFolder */
    if (pDesktop) {
        void *pdesk = NULL;
        hr = pDesktop(&pdesk);
        emit_hr("sh.desk.get", hr, pdesk ? "NONNULL" : "NULL");
        TRY_HR("sh.desk.get.null", pDesktop(NULL));
        if (SUCCEEDED(hr) && pdesk) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_Parse)(void *, HWND, void *, LPWSTR, ULONG *, void **, ULONG *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Cmp)(void *, LPARAM, const void *, const void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Attr)(void *, UINT, const void *const *, ULONG *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Disp)(void *, const void *, DWORD, SW_STRRET *);

            /* QI checks */
            void *pqi = NULL;
            hr = com_qi(pdesk, &SW_IID_IUnknown, &pqi);
            emit_hr("sh.desk.qi.iunk", hr, pqi ? "NONNULL" : "NULL");
            if (pqi) { com_release(pqi); pqi = NULL; }
            hr = com_qi(pdesk, &SW_IID_BAD, &pqi);
            emit_hr("sh.desk.qi.bad", hr, pqi ? "NONNULL" : "NULL");
            if (pqi) { com_release(pqi); pqi = NULL; }

            void *pidl_dir = NULL, *pidl_a = NULL, *pidl_b = NULL, *pidl_miss = NULL;
            ULONG eaten = 0, attr = 0xFFFFFFFFu;
            hr = COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, g_tmpdir_w, &eaten, &pidl_dir, &attr);
            snprintf(ex, sizeof(ex), "pidl=%s,dir=%d", pidl_dir ? "NONNULL" : "NULL", (attr & 0x20000000u) ? 1 : 0);
            emit_hr("sh.desk.parse.dir", hr, ex);

            attr = 0xFFFFFFFFu;
            hr = COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, f_a, NULL, &pidl_a, &attr);
            snprintf(ex, sizeof(ex), "pidl=%s,fs=%d", pidl_a ? "NONNULL" : "NULL", (attr & 0x40000000u) ? 1 : 0);
            emit_hr("sh.desk.parse.file_a", hr, ex);

            hr = COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, f_b, NULL, &pidl_b, NULL);
            emit_hr("sh.desk.parse.file_b", hr, pidl_b ? "NONNULL" : "NULL");

            hr = COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, f_miss, NULL, &pidl_miss, NULL);
            emit_hr("sh.desk.parse.missing", hr, pidl_miss ? "NONNULL" : "NULL");
            if (pidl_miss && pCoFree) pCoFree(pidl_miss);

            if (pidl_a && pidl_b) {
                /* GetDisplayNameOf */
                SW_STRRET sr;
                WCHAR wbuf[MAX_PATH];
                memset(&sr, 0, sizeof(sr));
                hr = COM_FN(fn_Disp, pdesk, 11)(pdesk, pidl_a, 0x8000u /* SHGDN_FORPARSING */, &sr);
                strret_to_buf(&sr, pidl_a, wbuf, MAX_PATH, pCoFree);
                snprintf(ex, sizeof(ex), "eq_fa=%d", wci_eq(wbuf, f_a));
                emit_hr("sh.desk.disp.forparsing", hr, ex);

                memset(&sr, 0, sizeof(sr));
                hr = COM_FN(fn_Disp, pdesk, 11)(pdesk, pidl_a, 0x0001u /* SHGDN_INFOLDER */, &sr);
                strret_to_buf(&sr, pidl_a, wbuf, MAX_PATH, pCoFree);
                snprintf(ex, sizeof(ex), "has_sw23a=%d", wcsstr(wbuf, L"sw23_a") ? 1 : 0);
                emit_hr("sh.desk.disp.infolder", hr, ex);

                /* CompareIDs */
                hr = COM_FN(fn_Cmp, pdesk, 7)(pdesk, 0, pidl_a, pidl_a);
                short d0 = (short)(uint16_t)(hr & 0xFFFFu);
                snprintf(ex, sizeof(ex), "cmp=%d", (int)d0);
                emit_hr("sh.desk.cmp.same", SUCCEEDED(hr) ? S_OK : hr, ex);

                hr = COM_FN(fn_Cmp, pdesk, 7)(pdesk, 0, pidl_a, pidl_b);
                short d1 = (short)(uint16_t)(hr & 0xFFFFu);
                snprintf(ex, sizeof(ex), "lt0=%d", d1 < 0 ? 1 : 0);
                emit_hr("sh.desk.cmp.a_vs_b", SUCCEEDED(hr) ? S_OK : hr, ex);

                hr = COM_FN(fn_Cmp, pdesk, 7)(pdesk, 0, pidl_b, pidl_a);
                short d2 = (short)(uint16_t)(hr & 0xFFFFu);
                snprintf(ex, sizeof(ex), "gt0=%d", d2 > 0 ? 1 : 0);
                emit_hr("sh.desk.cmp.b_vs_a", SUCCEEDED(hr) ? S_OK : hr, ex);

                /* GetAttributesOf */
                const void *arr1[1] = { pidl_a };
                ULONG rf = 0x60000000u; /* SFGAO_FILESYSTEM | SFGAO_FOLDER */
                hr = COM_FN(fn_Attr, pdesk, 9)(pdesk, 1, arr1, &rf);
                snprintf(ex, sizeof(ex), "fs=%d,dir=%d", (rf & 0x40000000u) ? 1 : 0, (rf & 0x20000000u) ? 1 : 0);
                emit_hr("sh.desk.attr.file", hr, ex);

                if (pidl_dir) {
                    const void *arrd[1] = { pidl_dir };
                    rf = 0x60000000u;
                    hr = COM_FN(fn_Attr, pdesk, 9)(pdesk, 1, arrd, &rf);
                    snprintf(ex, sizeof(ex), "fs=%d,dir=%d", (rf & 0x40000000u) ? 1 : 0, (rf & 0x20000000u) ? 1 : 0);
                    emit_hr("sh.desk.attr.dir", hr, ex);
                }
                rf = 0x40000000u;
                hr = COM_FN(fn_Attr, pdesk, 9)(pdesk, 0, NULL, &rf);
                emit_hr("sh.desk.attr.zero", hr, "-");

                /* NULL-arg SEH probes last before freeing pdesk */
                TRY_HR("sh.desk.disp.null_sr", COM_FN(fn_Disp, pdesk, 11)(pdesk, pidl_a, 0x8000u, NULL));
            }
            TRY_HR("sh.desk.parse.null_name", COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, NULL, NULL, &pidl_miss, NULL));
            TRY_HR("sh.desk.parse.null_out", COM_FN(fn_Parse, pdesk, 3)(pdesk, NULL, NULL, f_a, NULL, NULL, NULL));
            if (pidl_dir && pCoFree) pCoFree(pidl_dir);
            if (pidl_a && pCoFree) pCoFree(pidl_a);
            if (pidl_b && pCoFree) pCoFree(pidl_b);
            com_release(pdesk);
        }
    }

    /* 1B. PIDL helpers (ILCreateFromPathW, ILClone, ILCombine, ILFindLastID, ILRemoveLastID, ILGetSize, ILIsEqual, ILIsParent, ILFree) */
    if (pILCreate && pILClone && pILComb && pILFindL && pILRemL && pILSize && pILEq && pILPar && pILFree) {
        void *pdir = pILCreate(g_tmpdir_w);
        void *pfa  = pILCreate(f_a);
        void *pfb  = pILCreate(f_b);
        void *pmis = pILCreate(f_miss);
        emit_ptr_fn("il.create.dir", pdir, GLE_SENTINEL, "-");
        emit_ptr_fn("il.create.file_a", pfa, GLE_SENTINEL, "-");
        emit_ptr_fn("il.create.missing", pmis, GLE_SENTINEL, "-");
        if (pmis) pILFree(pmis);
        TRY_PTR("il.create.null", pILCreate(NULL));
        TRY_PTR("il.create.empty", pILCreate(L""));

        /* Empty PIDL (2 zero bytes) */
        WORD empty_pidl = 0;
        emit_u32_fn("il.size.null", pILSize(NULL), GLE_SENTINEL, "-");
        emit_u32_fn("il.size.empty", pILSize(&empty_pidl), GLE_SENTINEL, "-");

        if (pdir && pfa && pfb) {
            UINT sz_dir = pILSize(pdir);
            UINT sz_fa  = pILSize(pfa);
            snprintf(ex, sizeof(ex), "dir_gt2=%d,fa_gt_dir=%d", sz_dir > 2 ? 1 : 0, sz_fa > sz_dir ? 1 : 0);
            emit("il.size.valid", "ok", "-", ex);

            /* ILClone */
            void *pclone = pILClone(pfa);
            snprintf(ex, sizeof(ex), "sz_eq=%d,eq=%d", pclone ? (pILSize(pclone) == sz_fa ? 1 : 0) : 0,
                     pclone ? (pILEq(pfa, pclone) ? 1 : 0) : 0);
            emit_ptr_fn("il.clone.valid", pclone, GLE_SENTINEL, ex);
            void *pclone_emp = pILClone(&empty_pidl);
            snprintf(ex, sizeof(ex), "sz=%u", pclone_emp ? pILSize(pclone_emp) : 0u);
            emit_ptr_fn("il.clone.empty", pclone_emp, GLE_SENTINEL, ex);
            if (pclone_emp) pILFree(pclone_emp);
            TRY_PTR("il.clone.null", pILClone(NULL));

            /* ILIsEqual */
            emit_bool_fn("il.isequal.same", pILEq(pfa, pfa), GLE_SENTINEL, "-");
            emit_bool_fn("il.isequal.diff", pILEq(pfa, pfb), GLE_SENTINEL, "-");
            emit_bool_fn("il.isequal.empty_empty", pILEq(&empty_pidl, &empty_pidl), GLE_SENTINEL, "-");
            TRY_BOOL("il.isequal.null_valid", pILEq(NULL, pfa));
            TRY_BOOL("il.isequal.null_null", pILEq(NULL, NULL));

            /* ILIsParent */
            emit_bool_fn("il.isparent.imm_true", pILPar(pdir, pfa, TRUE), GLE_SENTINEL, "-");
            emit_bool_fn("il.isparent.any_true", pILPar(pdir, pfa, FALSE), GLE_SENTINEL, "-");
            emit_bool_fn("il.isparent.rev_false", pILPar(pfa, pdir, FALSE), GLE_SENTINEL, "-");
            emit_bool_fn("il.isparent.same_imm", pILPar(pfa, pfa, TRUE), GLE_SENTINEL, "-");
            emit_bool_fn("il.isparent.same_any", pILPar(pfa, pfa, FALSE), GLE_SENTINEL, "-");
            emit_bool_fn("il.isparent.empty_root", pILPar(&empty_pidl, pfa, FALSE), GLE_SENTINEL, "-");
            TRY_BOOL("il.isparent.null", pILPar(NULL, pfa, FALSE));

            /* ILFindLastID & ILCombine */
            void *last = pILFindL(pfa);
            UINT sz_last = last ? pILSize(last) : 0;
            snprintf(ex, sizeof(ex), "gt2=%d,lt_fa=%d", sz_last > 2 ? 1 : 0, sz_last < sz_fa ? 1 : 0);
            emit_ptr_fn("il.findlast.valid", last, GLE_SENTINEL, ex);
            emit_ptr_fn("il.findlast.empty", pILFindL(&empty_pidl), GLE_SENTINEL, "-");
            TRY_PTR("il.findlast.null", pILFindL(NULL));

            if (last) {
                void *comb = pILComb(pdir, last);
                snprintf(ex, sizeof(ex), "sz_eq=%d,eq_fa=%d",
                         comb ? (pILSize(comb) == sz_fa ? 1 : 0) : 0,
                         comb ? (pILEq(comb, pfa) ? 1 : 0) : 0);
                emit_ptr_fn("il.combine.dir_last", comb, GLE_SENTINEL, ex);
                if (comb) pILFree(comb);
            }
            void *c_np = pILComb(NULL, pfa);
            emit_ptr_fn("il.combine.null_a", c_np, GLE_SENTINEL, c_np ? (pILEq(c_np, pfa) ? "eq=1" : "eq=0") : "-");
            if (c_np) pILFree(c_np);
            void *c_pn = pILComb(pfa, NULL);
            emit_ptr_fn("il.combine.a_null", c_pn, GLE_SENTINEL, c_pn ? (pILEq(c_pn, pfa) ? "eq=1" : "eq=0") : "-");
            if (c_pn) pILFree(c_pn);
            void *c_nn = pILComb(NULL, NULL);
            emit_ptr_fn("il.combine.null_null", c_nn, GLE_SENTINEL, "-");
            if (c_nn) pILFree(c_nn);

            /* ILRemoveLastID */
            if (pclone) {
                BOOL rem_ok = pILRemL(pclone);
                snprintf(ex, sizeof(ex), "eq_dir=%d,sz_eq=%d", pILEq(pclone, pdir) ? 1 : 0,
                         pILSize(pclone) == sz_dir ? 1 : 0);
                emit_bool_fn("il.remlast.valid", rem_ok, GLE_SENTINEL, ex);
                pILFree(pclone);
            }
            WORD emp2 = 0;
            emit_bool_fn("il.remlast.empty", pILRemL(&emp2), GLE_SENTINEL, "-");
            TRY_BOOL("il.remlast.null", pILRemL(NULL));

            /* ILFree(NULL) must not crash */
            probe_try_begin();
            pILFree(NULL);
            probe_try_end();
            if (_exc) emit_exc("il.free.null", _exc_code);
            else emit("il.free.null", "ok", "-", "-");
            probe_try_done();

            /* 1C. SHCreateShellItemArrayFromIDLists */
            if (pShArr) {
                const void *list2[2] = { pfa, pfb };
                void *parr = NULL;
                hr = pShArr(2, list2, &parr);
                emit_hr("sh.arr.create.2", hr, parr ? "NONNULL" : "NULL");
                if (SUCCEEDED(hr) && parr) {
                    typedef HRESULT (STDMETHODCALLTYPE *fn_GetCnt)(void *, DWORD *);
                    typedef HRESULT (STDMETHODCALLTYPE *fn_GetAt)(void *, DWORD, void **);
                    typedef HRESULT (STDMETHODCALLTYPE *fn_ItemDisp)(void *, DWORD, LPWSTR *);
                    DWORD cnt = 0;
                    hr = COM_FN(fn_GetCnt, parr, 7)(parr, &cnt);
                    snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
                    emit_hr("sh.arr.count", hr, ex);

                    void *it0 = NULL, *it1 = NULL, *itoob = NULL;
                    hr = COM_FN(fn_GetAt, parr, 8)(parr, 0, &it0);
                    int eq0 = 0;
                    if (SUCCEEDED(hr) && it0) {
                        LPWSTR nm = NULL;
                        if (SUCCEEDED(COM_FN(fn_ItemDisp, it0, 5)(it0, 0x80058000u /* SIGDN_FILESYSPATH */, &nm)) && nm) {
                            eq0 = wci_eq(nm, f_a);
                            if (pCoFree) pCoFree(nm);
                        }
                        com_release(it0);
                    }
                    snprintf(ex, sizeof(ex), "eq_fa=%d", eq0);
                    emit_hr("sh.arr.at0", hr, ex);

                    hr = COM_FN(fn_GetAt, parr, 8)(parr, 1, &it1);
                    int eq1 = 0;
                    if (SUCCEEDED(hr) && it1) {
                        LPWSTR nm = NULL;
                        if (SUCCEEDED(COM_FN(fn_ItemDisp, it1, 5)(it1, 0x80058000u, &nm)) && nm) {
                            eq1 = wci_eq(nm, f_b);
                            if (pCoFree) pCoFree(nm);
                        }
                        com_release(it1);
                    }
                    snprintf(ex, sizeof(ex), "eq_fb=%d", eq1);
                    emit_hr("sh.arr.at1", hr, ex);

                    hr = COM_FN(fn_GetAt, parr, 8)(parr, 2, &itoob);
                    emit_hr("sh.arr.at_oob", hr, itoob ? "NONNULL" : "NULL");
                    if (itoob) com_release(itoob);
                    TRY_HR("sh.arr.at_null", COM_FN(fn_GetAt, parr, 8)(parr, 0, NULL));
                    com_release(parr);
                }
                void *parr0 = NULL;
                hr = pShArr(0, NULL, &parr0);
                emit_hr("sh.arr.create.0", hr, parr0 ? "NONNULL" : "NULL");
                if (parr0) com_release(parr0);
                TRY_HR("sh.arr.create.null_out", pShArr(2, list2, NULL));
            }
        }
        if (pdir) pILFree(pdir);
        if (pfa)  pILFree(pfa);
        if (pfb)  pILFree(pfb);
    }

    /* 1D. SHCreateItemFromParsingName (IShellItem) */
    if (pShItem) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetDisp)(void *, DWORD, LPWSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetAttr)(void *, ULONG, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Cmp)(void *, void *, DWORD, int *);
        void *ia = NULL, *ib = NULL, *im = NULL;
        hr = pShItem(f_a, NULL, &SW_IID_IShellItem, &ia);
        emit_hr("sh.item.create.a", hr, ia ? "NONNULL" : "NULL");
        hr = pShItem(f_b, NULL, &SW_IID_IShellItem, &ib);
        emit_hr("sh.item.create.b", hr, ib ? "NONNULL" : "NULL");
        hr = pShItem(f_miss, NULL, &SW_IID_IShellItem, &im);
        emit_hr("sh.item.create.missing", hr, im ? "NONNULL" : "NULL");
        if (im) com_release(im);
        hr = pShItem(f_a, NULL, &SW_IID_BAD, &im);
        emit_hr("sh.item.create.bad_iid", hr, im ? "NONNULL" : "NULL");
        if (im) com_release(im);
        TRY_HR("sh.item.create.null_name", pShItem(NULL, NULL, &SW_IID_IShellItem, &im));
        TRY_HR("sh.item.create.null_out", pShItem(f_a, NULL, &SW_IID_IShellItem, NULL));

        if (ia && ib) {
            LPWSTR nm = NULL;
            hr = COM_FN(fn_GetDisp, ia, 5)(ia, 0x80058000u /* SIGDN_FILESYSPATH */, &nm);
            snprintf(ex, sizeof(ex), "eq_fa=%d", nm ? wci_eq(nm, f_a) : 0);
            emit_hr("sh.item.disp.filesys", hr, ex);
            if (nm && pCoFree) pCoFree(nm);

            nm = NULL;
            hr = COM_FN(fn_GetDisp, ia, 5)(ia, 0u /* SIGDN_NORMALDISPLAY */, &nm);
            snprintf(ex, sizeof(ex), "has_sw23a=%d", (nm && wcsstr(nm, L"sw23_a")) ? 1 : 0);
            emit_hr("sh.item.disp.normal", hr, ex);
            if (nm && pCoFree) pCoFree(nm);

            ULONG attrs = 0;
            hr = COM_FN(fn_GetAttr, ia, 6)(ia, 0x60000000u, &attrs);
            snprintf(ex, sizeof(ex), "fs=%d,dir=%d", (attrs & 0x40000000u) ? 1 : 0, (attrs & 0x20000000u) ? 1 : 0);
            emit_hr("sh.item.attr.file", hr, ex);

            int ord = 99;
            hr = COM_FN(fn_Cmp, ia, 7)(ia, ia, 0x80000000u /* SICHINT_CANONICAL */, &ord);
            snprintf(ex, sizeof(ex), "ord=%d", ord);
            emit_hr("sh.item.cmp.same", hr, ex);

            ord = 99;
            hr = COM_FN(fn_Cmp, ia, 7)(ia, ib, 0x80000000u, &ord);
            snprintf(ex, sizeof(ex), "nz=%d", ord != 0 ? 1 : 0);
            emit_hr("sh.item.cmp.diff", hr, ex);

            typedef HRESULT (STDMETHODCALLTYPE *fn_GetParent)(void *, void **);
            void *ipar = NULL;
            hr = COM_FN(fn_GetParent, ia, 4)(ia, &ipar);
            int par_eq = 0;
            if (SUCCEEDED(hr) && ipar) {
                LPWSTR pnm = NULL;
                if (SUCCEEDED(COM_FN(fn_GetDisp, ipar, 5)(ipar, 0x80058000u, &pnm)) && pnm) {
                    par_eq = wci_eq(pnm, g_tmpdir_w);
                    if (pCoFree) pCoFree(pnm);
                }
                com_release(ipar);
            }
            snprintf(ex, sizeof(ex), "eq_dir=%d", par_eq);
            emit_hr("sh.item.parent", hr, ex);

            /* NULL-arg SEH probes last before releasing ia */
            TRY_HR("sh.item.disp.null_out", COM_FN(fn_GetDisp, ia, 5)(ia, 0x80058000u, NULL));
            TRY_HR("sh.item.attr.null", COM_FN(fn_GetAttr, ia, 6)(ia, 0x40000000u, NULL));
            TRY_HR("sh.item.cmp.null_other", COM_FN(fn_Cmp, ia, 7)(ia, NULL, 0, &ord));
            TRY_HR("sh.item.cmp.null_out", COM_FN(fn_Cmp, ia, 7)(ia, ib, 0, NULL));
            TRY_HR("sh.item.parent.null", COM_FN(fn_GetParent, ia, 4)(ia, NULL));
        }
        if (ia) com_release(ia);
        if (ib) com_release(ib);
    }

    /* 1E. CLSID_ShellLink (IShellLinkW + IPersistFile) save/load roundtrip */
    if (pCoCreate) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLGetPath)(void *, LPWSTR, int, WIN32_FIND_DATAW *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLGetStr)(void *, LPWSTR, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLSetStr)(void *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLGetHot)(void *, WORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLSetHot)(void *, WORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLGetShow)(void *, int *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLSetShow)(void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLGetIcon)(void *, LPWSTR, int, int *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SLSetIcon)(void *, LPCWSTR, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_PFLoad)(void *, LPCWSTR, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_PFSave)(void *, LPCWSTR, BOOL);

        void *psl = NULL;
        hr = pCoCreate(&SW_CLSID_ShellLink, NULL, 1 /* CLSCTX_INPROC_SERVER */, &SW_IID_IShellLinkW, &psl);
        emit_hr("sh.lnk.create", hr, psl ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && psl) {
            WCHAR lnk_path[MAX_PATH], wbuf[MAX_PATH];
            swprintf(lnk_path, MAX_PATH, L"%s\\sw23_test.lnk", g_tmpdir_w);

            emit_hr("sh.lnk.setpath", COM_FN(fn_SLSetStr, psl, 20)(psl, f_a), "-");
            emit_hr("sh.lnk.setargs", COM_FN(fn_SLSetStr, psl, 11)(psl, L"--flag1 --val=42"), "-");
            emit_hr("sh.lnk.setdesc", COM_FN(fn_SLSetStr, psl, 7)(psl, L"Sweep23 Link Desc"), "-");
            emit_hr("sh.lnk.setworkdir", COM_FN(fn_SLSetStr, psl, 9)(psl, g_tmpdir_w), "-");
            emit_hr("sh.lnk.seticon", COM_FN(fn_SLSetIcon, psl, 17)(psl, f_a, 3), "-");
            emit_hr("sh.lnk.setshow", COM_FN(fn_SLSetShow, psl, 15)(psl, SW_SHOWMAXIMIZED), "-");
            emit_hr("sh.lnk.sethotkey", COM_FN(fn_SLSetHot, psl, 13)(psl, 0x0641u /* Ctrl+Alt+A */), "-");

            /* Read back before save */
            wbuf[0] = 0;
            hr = COM_FN(fn_SLGetPath, psl, 3)(psl, wbuf, MAX_PATH, NULL, 0);
            snprintf(ex, sizeof(ex), "eq_fa=%d", wci_eq(wbuf, f_a));
            emit_hr("sh.lnk.getpath.mem", hr, ex);

            wbuf[0] = 0;
            hr = COM_FN(fn_SLGetStr, psl, 10)(psl, wbuf, MAX_PATH);
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("sh.lnk.getargs.mem", hr, sb);

            wbuf[0] = 0;
            hr = COM_FN(fn_SLGetStr, psl, 6)(psl, wbuf, MAX_PATH);
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("sh.lnk.getdesc.mem", hr, sb);

            wbuf[0] = 0;
            hr = COM_FN(fn_SLGetStr, psl, 8)(psl, wbuf, MAX_PATH);
            snprintf(ex, sizeof(ex), "eq_dir=%d", wci_eq(wbuf, g_tmpdir_w));
            emit_hr("sh.lnk.getworkdir.mem", hr, ex);

            int icon_i = -1;
            wbuf[0] = 0;
            hr = COM_FN(fn_SLGetIcon, psl, 16)(psl, wbuf, MAX_PATH, &icon_i);
            snprintf(ex, sizeof(ex), "eq_fa=%d,idx=%d", wci_eq(wbuf, f_a), icon_i);
            emit_hr("sh.lnk.geticon.mem", hr, ex);

            int show_cmd = -1;
            hr = COM_FN(fn_SLGetShow, psl, 14)(psl, &show_cmd);
            snprintf(ex, sizeof(ex), "show=%d", show_cmd);
            emit_hr("sh.lnk.getshow.mem", hr, ex);

            WORD hk = 0;
            hr = COM_FN(fn_SLGetHot, psl, 12)(psl, &hk);
            snprintf(ex, sizeof(ex), "hk=0x%04x", (unsigned)hk);
            emit_hr("sh.lnk.gethotkey.mem", hr, ex);

            /* Save via IPersistFile */
            void *ppf = NULL;
            hr = com_qi(psl, &SW_IID_IPersistFile, &ppf);
            emit_hr("sh.lnk.qi_pf", hr, ppf ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && ppf) {
                hr = COM_FN(fn_PFSave, ppf, 6)(ppf, lnk_path, TRUE);
                snprintf(ex, sizeof(ex), "exists=%d", file_exists_w(lnk_path));
                emit_hr("sh.lnk.pf.save", hr, ex);
                com_release(ppf);
            }
            com_release(psl);

            /* Reload into fresh IShellLinkW */
            void *psl2 = NULL;
            hr = pCoCreate(&SW_CLSID_ShellLink, NULL, 1, &SW_IID_IShellLinkW, &psl2);
            if (SUCCEEDED(hr) && psl2) {
                void *ppf2 = NULL;
                if (SUCCEEDED(com_qi(psl2, &SW_IID_IPersistFile, &ppf2)) && ppf2) {
                    hr = COM_FN(fn_PFLoad, ppf2, 5)(ppf2, lnk_path, 0 /* STGM_READ */);
                    emit_hr("sh.lnk.pf.load", hr, "-");

                    if (SUCCEEDED(hr)) {
                        wbuf[0] = 0;
                        hr = COM_FN(fn_SLGetPath, psl2, 3)(psl2, wbuf, MAX_PATH, NULL, 0);
                        snprintf(ex, sizeof(ex), "eq_fa=%d", wci_eq(wbuf, f_a));
                        emit_hr("sh.lnk.rt.path", hr, ex);

                        wbuf[0] = 0;
                        hr = COM_FN(fn_SLGetStr, psl2, 10)(psl2, wbuf, MAX_PATH);
                        esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
                        emit_hr("sh.lnk.rt.args", hr, sb);

                        wbuf[0] = 0;
                        hr = COM_FN(fn_SLGetStr, psl2, 6)(psl2, wbuf, MAX_PATH);
                        esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
                        emit_hr("sh.lnk.rt.desc", hr, sb);

                        wbuf[0] = 0;
                        hr = COM_FN(fn_SLGetStr, psl2, 8)(psl2, wbuf, MAX_PATH);
                        snprintf(ex, sizeof(ex), "eq_dir=%d", wci_eq(wbuf, g_tmpdir_w));
                        emit_hr("sh.lnk.rt.workdir", hr, ex);

                        icon_i = -1; wbuf[0] = 0;
                        hr = COM_FN(fn_SLGetIcon, psl2, 16)(psl2, wbuf, MAX_PATH, &icon_i);
                        snprintf(ex, sizeof(ex), "eq_fa=%d,idx=%d", wci_eq(wbuf, f_a), icon_i);
                        emit_hr("sh.lnk.rt.icon", hr, ex);

                        show_cmd = -1;
                        hr = COM_FN(fn_SLGetShow, psl2, 14)(psl2, &show_cmd);
                        snprintf(ex, sizeof(ex), "show=%d", show_cmd);
                        emit_hr("sh.lnk.rt.show", hr, ex);

                        hk = 0;
                        hr = COM_FN(fn_SLGetHot, psl2, 12)(psl2, &hk);
                        snprintf(ex, sizeof(ex), "hk=0x%04x", (unsigned)hk);
                        emit_hr("sh.lnk.rt.hotkey", hr, ex);

                        /* Truncation check on short buffer */
                        WCHAR tiny[6] = { 0 };
                        hr = COM_FN(fn_SLGetStr, psl2, 6)(psl2, tiny, 6);
                        esc_wstr(tiny, wcslen(tiny), sb, sizeof(sb));
                        emit_hr("sh.lnk.rt.desc_short", hr, sb);
                    }

                    /* Load missing file */
                    hr = COM_FN(fn_PFLoad, ppf2, 5)(ppf2, f_miss, 0);
                    emit_hr("sh.lnk.pf.load_missing", hr, "-");
                    /* IsDirty on freshly loaded link */
                    typedef HRESULT (STDMETHODCALLTYPE *fn_PFDirty)(void *);
                    emit_hr("sh.lnk.pf.isdirty_clean", COM_FN(fn_PFDirty, ppf2, 4)(ppf2), "-");
                    COM_FN(fn_SLSetStr, psl2, 11)(psl2, L"--dirty");
                    emit_hr("sh.lnk.pf.isdirty_mod", COM_FN(fn_PFDirty, ppf2, 4)(ppf2), "-");
                    /* Clear args & desc with NULL */
                    emit_hr("sh.lnk.setargs_null", COM_FN(fn_SLSetStr, psl2, 11)(psl2, NULL), "-");
                    emit_hr("sh.lnk.setdesc_null", COM_FN(fn_SLSetStr, psl2, 7)(psl2, NULL), "-");
                    com_release(ppf2);
                }
                com_release(psl2);
            }
            DeleteFileW(lnk_path);
        }
    }

    /* 1F. SHFileOperationW / SHFileOperationA */
    if (pFileOpW && pFileOpA) {
        const WORD FOF_QUIET = 0x0010u | 0x0400u | 0x0004u | 0x0200u; /* NOCONFIRMATION|NOERRORUI|SILENT|NOCONFIRMMKDIR */
        WCHAR pfrom[MAX_PATH + 2], pto[MAX_PATH + 2];
        WCHAR op_src[MAX_PATH], op_cp[MAX_PATH], op_ren[MAX_PATH], op_mv[MAX_PATH];
        swprintf(op_src, MAX_PATH, L"%s\\fo_src.txt", g_tmpdir_w);
        swprintf(op_cp,  MAX_PATH, L"%s\\fo_cp.txt", g_tmpdir_w);
        swprintf(op_ren, MAX_PATH, L"%s\\fo_ren.txt", g_tmpdir_w);
        swprintf(op_mv,  MAX_PATH, L"%s\\sub23\\fo_mv.txt", g_tmpdir_w);
        write_file_bytes_w(op_src, "fileop23", 8);

        SW_SHFILEOPSTRUCTW op;
        int rc;

        /* FO_COPY (2) */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom)); memset(pto, 0, sizeof(pto));
        wcscpy(pfrom, op_src); wcscpy(pto, op_cp);
        op.wFunc = 2; op.pFrom = pfrom; op.pTo = pto; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        snprintf(ex, sizeof(ex), "src=%d,cp=%d,ab=%d", file_exists_w(op_src), file_exists_w(op_cp), op.fAnyOperationsAborted ? 1 : 0);
        emit_int_fn("sh.fileopw.copy", rc, GLE_SENTINEL, ex);

        /* FO_RENAME (4) */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom)); memset(pto, 0, sizeof(pto));
        wcscpy(pfrom, op_cp); wcscpy(pto, op_ren);
        op.wFunc = 4; op.pFrom = pfrom; op.pTo = pto; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        snprintf(ex, sizeof(ex), "old=%d,new=%d", file_exists_w(op_cp), file_exists_w(op_ren));
        emit_int_fn("sh.fileopw.rename", rc, GLE_SENTINEL, ex);

        /* FO_MOVE (1) */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom)); memset(pto, 0, sizeof(pto));
        wcscpy(pfrom, op_ren); wcscpy(pto, op_mv);
        op.wFunc = 1; op.pFrom = pfrom; op.pTo = pto; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        snprintf(ex, sizeof(ex), "old=%d,new=%d", file_exists_w(op_ren), file_exists_w(op_mv));
        emit_int_fn("sh.fileopw.move", rc, GLE_SENTINEL, ex);

        /* FO_DELETE (3) */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom));
        wcscpy(pfrom, op_mv);
        op.wFunc = 3; op.pFrom = pfrom; op.pTo = NULL; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        snprintf(ex, sizeof(ex), "exists=%d", file_exists_w(op_mv));
        emit_int_fn("sh.fileopw.delete", rc, GLE_SENTINEL, ex);

        /* FO_DELETE with garbage non-NULL pTo (Windows ignores pTo for FO_DELETE!) */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom));
        wcscpy(pfrom, op_src);
        op.wFunc = 3; op.pFrom = pfrom; op.pTo = (LPCWSTR)(uintptr_t)0x1234u; op.fFlags = FOF_QUIET;
        probe_try_begin();
        rc = pFileOpW(&op);
        probe_try_end();
        if (_exc) emit_exc("sh.fileopw.del_garbage_pto", _exc_code);
        else {
            snprintf(ex, sizeof(ex), "exists=%d", file_exists_w(op_src));
            emit_int_fn("sh.fileopw.del_garbage_pto", rc, GLE_SENTINEL, ex);
        }
        probe_try_done();

        /* Bad wFunc & missing source */
        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom));
        wcscpy(pfrom, f_a);
        op.wFunc = 99; op.pFrom = pfrom; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        emit_int_fn("sh.fileopw.bad_func", rc, GLE_SENTINEL, "-");

        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom));
        wcscpy(pfrom, f_miss);
        op.wFunc = 3; op.pFrom = pfrom; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        emit_int_fn("sh.fileopw.del_missing", rc, GLE_SENTINEL, "-");

        memset(&op, 0, sizeof(op));
        memset(pfrom, 0, sizeof(pfrom)); memset(pto, 0, sizeof(pto));
        wcscpy(pfrom, f_miss); wcscpy(pto, op_cp);
        op.wFunc = 2; op.pFrom = pfrom; op.pTo = pto; op.fFlags = FOF_QUIET;
        rc = pFileOpW(&op);
        emit_int_fn("sh.fileopw.copy_missing", rc, GLE_SENTINEL, "-");

        TRY_INT("sh.fileopw.null", pFileOpW(NULL));

        /* SHFileOperationA copy + delete */
        char a_src[240], a_cp[240], a_from[244], a_to[244];
        snprintf(a_src, sizeof(a_src), "%s\\foa_src.txt", g_tmpdir_a);
        snprintf(a_cp,  sizeof(a_cp),  "%s\\foa_cp.txt", g_tmpdir_a);
        WCHAR wa_src[MAX_PATH], wa_cp[MAX_PATH];
        swprintf(wa_src, MAX_PATH, L"%s\\foa_src.txt", g_tmpdir_w);
        swprintf(wa_cp,  MAX_PATH, L"%s\\foa_cp.txt", g_tmpdir_w);
        write_file_bytes_w(wa_src, "ansi23", 6);

        SW_SHFILEOPSTRUCTA opa;
        memset(&opa, 0, sizeof(opa));
        memset(a_from, 0, sizeof(a_from)); memset(a_to, 0, sizeof(a_to));
        strcpy(a_from, a_src); strcpy(a_to, a_cp);
        opa.wFunc = 2; opa.pFrom = a_from; opa.pTo = a_to; opa.fFlags = FOF_QUIET;
        rc = pFileOpA(&opa);
        snprintf(ex, sizeof(ex), "cp=%d", file_exists_w(wa_cp));
        emit_int_fn("sh.fileopa.copy", rc, GLE_SENTINEL, ex);

        memset(&opa, 0, sizeof(opa));
        memset(a_from, 0, sizeof(a_from));
        strcpy(a_from, a_cp);
        opa.wFunc = 3; opa.pFrom = a_from; opa.fFlags = FOF_QUIET;
        rc = pFileOpA(&opa);
        snprintf(ex, sizeof(ex), "cp=%d", file_exists_w(wa_cp));
        emit_int_fn("sh.fileopa.delete", rc, GLE_SENTINEL, ex);

        memset(&opa, 0, sizeof(opa));
        opa.wFunc = 99; opa.pFrom = a_from; opa.fFlags = FOF_QUIET;
        emit_int_fn("sh.fileopa.bad_func", pFileOpA(&opa), GLE_SENTINEL, "-");
        TRY_INT("sh.fileopa.null", pFileOpA(NULL));
        DeleteFileW(wa_src);
    }

    /* 1G. CommandLineToArgvW (exhaustive quoting/backslash edge cases) */
    if (pCmdArgv) {
        static const struct { const char *id; const WCHAR *cmd; } cmd_cases[] = {
            { "simple",       L"prog arg1 arg2" },
            { "tabs_spaces",  L"prog\t  arg1 \t\t arg2  " },
            { "quoted",       L"prog \"hello world\" \"two  spaces\"" },
            { "empty_q",      L"prog \"\" arg2" },
            { "esc_quote",    L"prog \"a\\\"b\" c" },
            { "bs_before_q2", L"prog \"a\\\\\" b" },
            { "bs_before_q3", L"prog \"a\\\\\\\"b\" c" },
            { "bs_no_q",      L"prog a\\\\b c\\\\" },
            { "double_q",     L"prog \"a\"\"b\" c" },
            { "triple_q",     L"prog \"\"\"a\"\"\"" },
            { "unclosed_q",   L"prog \"unclosed arg" },
            { "argv0_quoted", L"\"C:\\My Dir\\app.exe\" /x \"y z\"" },
            { "argv0_bs",     L"\"a\\\"b\" c" },
            { "lead_space",   L"   prog a" },
            { "adj_quotes",   L"prog \"a\"\"b\"\"c\"" },
            { "bs_end",       L"prog \\ \\\\ \\\\\\" },
            { "spaces_only",  L"   \t  " },
            { "single_arg",   L"onlyprog" },
            { "q_inside",     L"prog foo\"bar baz\"qux" },
            { "four_bs_q",    L"prog \"a\\\\\\\\\" b" },
            { "five_bs_q",    L"prog \"a\\\\\\\\\\\"b\" c" },
            { "many_args",    L"p a1 a2 a3 a4 a5" },
            { "empty_str",    L"" },
        };
        for (size_t i = 0; i < CNT(cmd_cases); i++) {
            int argc = -1;
            SetLastError(GLE_SENTINEL);
            LPWSTR *argv = pCmdArgv(cmd_cases[i].cmd, &argc);
            DWORD gle = GetLastError();
            char key[64];
            snprintf(key, sizeof(key), "sh.argv.%s", cmd_cases[i].id);
            if (!argv) {
                emit_ptr_fn(key, NULL, gle, "-");
            } else {
                if (strcmp(cmd_cases[i].id, "empty_str") == 0) {
                    /* argv[0] is current exe path on Windows: normalize! */
                    snprintf(ex, sizeof(ex), "argc=%d,a0_nz=%d", argc, (argc > 0 && argv[0] && argv[0][0]) ? 1 : 0);
                } else {
                    size_t o = (size_t)snprintf(ex, sizeof(ex), "argc=%d:", argc);
                    for (int a = 0; a < argc && o + 8 < sizeof(ex); a++) {
                        esc_wstr(argv[a], wcslen(argv[a]), sb, sizeof(sb));
                        int w = snprintf(ex + o, sizeof(ex) - o, "%s[%s]", a ? "|" : "", sb);
                        if (w > 0) o += (size_t)w;
                    }
                }
                emit_ptr_fn(key, argv, gle, ex);
                LocalFree(argv);
            }
        }
        int ac = 0;
        TRY_PTR("sh.argv.null_cmd", pCmdArgv(NULL, &ac));
        TRY_PTR("sh.argv.null_argc", pCmdArgv(L"prog a", NULL));
    }

    /* 1H. PathCch* (kernelbase.dll) */
    {
        typedef HRESULT (WINAPI *fn_CanEx)(LPWSTR, size_t, LPCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_CombEx)(LPWSTR, size_t, LPCWSTR, LPCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_AppEx)(LPWSTR, size_t, LPCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_RemFS)(LPWSTR, size_t);
        typedef HRESULT (WINAPI *fn_RemBSEx)(LPWSTR, size_t, LPWSTR *, size_t *);
        typedef HRESULT (WINAPI *fn_AddBSEx)(LPWSTR, size_t, LPWSTR *, size_t *);
        typedef HRESULT (WINAPI *fn_RemExt)(LPWSTR, size_t);
        typedef HRESULT (WINAPI *fn_RenExt)(LPWSTR, size_t, LPCWSTR);
        typedef HRESULT (WINAPI *fn_StripPfx)(LPWSTR, size_t);
        typedef HRESULT (WINAPI *fn_StripRoot)(LPWSTR, size_t);
        typedef BOOL    (WINAPI *fn_IsRoot)(LPCWSTR);
        typedef HRESULT (WINAPI *fn_SkipRoot)(LPCWSTR, LPCWSTR *);
        typedef HRESULT (WINAPI *fn_FindExt)(LPCWSTR, size_t, LPCWSTR *);

        fn_CanEx     pCanEx   = (fn_CanEx)gpa_pathcch("PathCchCanonicalizeEx");
        fn_CombEx    pCombEx  = (fn_CombEx)gpa_pathcch("PathCchCombineEx");
        fn_AppEx     pAppEx   = (fn_AppEx)gpa_pathcch("PathCchAppendEx");
        fn_RemFS     pRemFS   = (fn_RemFS)gpa_pathcch("PathCchRemoveFileSpec");
        fn_RemBSEx   pRemBSEx = (fn_RemBSEx)gpa_pathcch("PathCchRemoveBackslashEx");
        fn_AddBSEx   pAddBSEx = (fn_AddBSEx)gpa_pathcch("PathCchAddBackslashEx");
        fn_RemExt    pRemExt  = (fn_RemExt)gpa_pathcch("PathCchRemoveExtension");
        fn_RenExt    pRenExt  = (fn_RenExt)gpa_pathcch("PathCchRenameExtension");
        fn_StripPfx  pStripPf = (fn_StripPfx)gpa_pathcch("PathCchStripPrefix");
        fn_StripRoot pStripRt = (fn_StripRoot)gpa_pathcch("PathCchStripToRoot");
        fn_IsRoot    pIsRoot  = (fn_IsRoot)gpa_pathcch("PathCchIsRoot");
        fn_SkipRoot  pSkipRt  = (fn_SkipRoot)gpa_pathcch("PathCchSkipRoot");
        fn_FindExt   pFindExt = (fn_FindExt)gpa_pathcch("PathCchFindExtension");

        WCHAR buf[128];
        if (pCanEx) {
            static const struct { const char *id; const WCHAR *in; ULONG fl; size_t cch; } cc[] = {
                { "dotdot",    L"C:\\a\\b\\..\\c\\.\\d.txt", 0, 128 },
                { "ext_pfx",   L"\\\\?\\C:\\a\\..\\b",        0, 128 },
                { "ext_long",  L"\\\\?\\C:\\a\\..\\b",        1, 128 },
                { "rel",       L"a\\b\\..\\c",                0, 128 },
                { "rel_up",    L"..\\a\\..\\b",               0, 128 },
                { "root_only", L"C:\\",                       0, 128 },
                { "root_up",   L"C:\\..\\..\\x",              0, 128 },
                { "unc",       L"\\\\srv\\shr\\a\\..\\b",     0, 128 },
                { "fwd_slash", L"C:/a/b/../c",                0, 128 },
                { "multi_bs",  L"C:\\a\\\\b\\c",              0, 128 },
                { "dot_only",  L".",                          0, 128 },
                { "empty",     L"",                           0, 128 },
                { "tiny",      L"C:\\alpha\\beta",            0, 6   },
                { "zero_cch",  L"C:\\a",                      0, 0   },
            };
            for (size_t i = 0; i < CNT(cc); i++) {
                wcscpy(buf, L"SENTINEL");
                hr = pCanEx(buf, cc[i].cch, cc[i].in, cc[i].fl);
                esc_wstr(buf, SUCCEEDED(hr) ? wcslen(buf) : 0, sb, sizeof(sb));
                char key[64];
                snprintf(key, sizeof(key), "pcch.canon.%s", cc[i].id);
                emit_hr(key, hr, SUCCEEDED(hr) ? sb : "-");
            }
            TRY_HR("pcch.canon.null_out", pCanEx(NULL, 64, L"C:\\a", 0));
            TRY_HR("pcch.canon.null_in", pCanEx(buf, 64, NULL, 0));
        }

        if (pCombEx) {
            static const struct { const char *id; const WCHAR *p1; const WCHAR *p2; ULONG fl; size_t cch; } cb[] = {
                { "basic",   L"C:\\dir",    L"sub\\f.txt", 0, 128 },
                { "abs_p2",  L"C:\\dir",    L"D:\\other",  0, 128 },
                { "root_p2", L"C:\\dir\\a", L"\\top",      0, 128 },
                { "dotdot",  L"C:\\a\\b",   L"..\\c",      0, 128 },
                { "unc_rel", L"\\\\s\\sh\\a", L"b\\c",     0, 128 },
                { "both_emp",L"",           L"",           0, 128 },
                { "null_p1", NULL,          L"C:\\x",      0, 128 },
                { "null_p2", L"C:\\x",      NULL,          0, 128 },
                { "tiny",    L"C:\\alpha",  L"beta.txt",   0, 8   },
            };
            for (size_t i = 0; i < CNT(cb); i++) {
                buf[0] = 0;
                hr = pCombEx(buf, cb[i].cch, cb[i].p1, cb[i].p2, cb[i].fl);
                esc_wstr(buf, SUCCEEDED(hr) ? wcslen(buf) : 0, sb, sizeof(sb));
                char key[64];
                snprintf(key, sizeof(key), "pcch.comb.%s", cb[i].id);
                emit_hr(key, hr, SUCCEEDED(hr) ? sb : "-");
            }
            TRY_HR("pcch.comb.null_out", pCombEx(NULL, 64, L"C:\\a", L"b", 0));
        }

        if (pAppEx) {
            wcscpy(buf, L"C:\\dir");
            hr = pAppEx(buf, 128, L"sub\\file.txt", 0);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.app.basic", hr, sb);

            wcscpy(buf, L"C:\\dir\\a");
            hr = pAppEx(buf, 128, L"..\\b", 0);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.app.dotdot", hr, sb);

            wcscpy(buf, L"C:\\dir");
            hr = pAppEx(buf, 10, L"longfilename.txt", 0);
            emit_hr("pcch.app.tiny", hr, "-");

            TRY_HR("pcch.app.null_buf", pAppEx(NULL, 64, L"a", 0));
        }

        if (pRemFS) {
            static const struct { const char *id; const WCHAR *in; } rf[] = {
                { "file",     L"C:\\a\\b\\file.txt" },
                { "trail_bs", L"C:\\a\\b\\" },
                { "root",     L"C:\\" },
                { "bare",     L"file.txt" },
                { "unc_root", L"\\\\srv\\shr" },
            };
            for (size_t i = 0; i < CNT(rf); i++) {
                wcscpy(buf, rf[i].in);
                hr = pRemFS(buf, 128);
                esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
                char key[64];
                snprintf(key, sizeof(key), "pcch.remfs.%s", rf[i].id);
                emit_hr(key, hr, sb);
            }
            TRY_HR("pcch.remfs.null", pRemFS(NULL, 64));
        }

        if (pRemBSEx) {
            LPWSTR endp = NULL; size_t rem = 0;
            wcscpy(buf, L"C:\\dir\\");
            hr = pRemBSEx(buf, 128, &endp, &rem);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "%s,rem=%zu", sb, rem);
            emit_hr("pcch.rembs.trail", hr, ex);

            wcscpy(buf, L"C:\\");
            hr = pRemBSEx(buf, 128, &endp, &rem);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.rembs.root", hr, sb);

            wcscpy(buf, L"C:\\dir");
            hr = pRemBSEx(buf, 128, &endp, &rem);
            emit_hr("pcch.rembs.none", hr, "-");
            TRY_HR("pcch.rembs.null", pRemBSEx(NULL, 64, NULL, NULL));
        }

        if (pAddBSEx) {
            LPWSTR endp = NULL; size_t rem = 0;
            wcscpy(buf, L"C:\\dir");
            hr = pAddBSEx(buf, 128, &endp, &rem);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "%s,rem=%zu", sb, rem);
            emit_hr("pcch.addbs.add", hr, ex);

            wcscpy(buf, L"C:\\dir\\");
            hr = pAddBSEx(buf, 128, &endp, &rem);
            emit_hr("pcch.addbs.already", hr, "-");

            wcscpy(buf, L"C:\\dir");
            hr = pAddBSEx(buf, 7, &endp, &rem);
            emit_hr("pcch.addbs.tiny", hr, "-");
            TRY_HR("pcch.addbs.null", pAddBSEx(NULL, 64, NULL, NULL));
        }

        if (pRemExt) {
            wcscpy(buf, L"C:\\dir.1\\file.tar.gz");
            hr = pRemExt(buf, 128);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.remext.multi", hr, sb);

            wcscpy(buf, L"C:\\dir.1\\noext");
            hr = pRemExt(buf, 128);
            emit_hr("pcch.remext.none", hr, "-");
            TRY_HR("pcch.remext.null", pRemExt(NULL, 64));
        }

        if (pRenExt) {
            wcscpy(buf, L"C:\\dir\\file.txt");
            hr = pRenExt(buf, 128, L".log");
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.renext.dot", hr, sb);

            wcscpy(buf, L"C:\\dir\\file");
            hr = pRenExt(buf, 128, L"bin");
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.renext.nodot", hr, sb);

            wcscpy(buf, L"C:\\dir\\file.txt");
            hr = pRenExt(buf, 12, L".verylongext");
            emit_hr("pcch.renext.tiny", hr, "-");
            TRY_HR("pcch.renext.null", pRenExt(NULL, 64, L".x"));
        }

        if (pStripPf) {
            wcscpy(buf, L"\\\\?\\C:\\dir\\a.txt");
            hr = pStripPf(buf, 128);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.strippfx.drive", hr, sb);

            wcscpy(buf, L"\\\\?\\UNC\\srv\\shr\\a");
            hr = pStripPf(buf, 128);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.strippfx.unc", hr, sb);

            wcscpy(buf, L"C:\\plain");
            hr = pStripPf(buf, 128);
            emit_hr("pcch.strippfx.none", hr, "-");
            TRY_HR("pcch.strippfx.null", pStripPf(NULL, 64));
        }

        if (pStripRt) {
            wcscpy(buf, L"C:\\a\\b\\c.txt");
            hr = pStripRt(buf, 128);
            esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
            emit_hr("pcch.striproot.drive", hr, sb);

            wcscpy(buf, L"C:\\");
            hr = pStripRt(buf, 128);
            emit_hr("pcch.striproot.already", hr, "-");

            wcscpy(buf, L"rel\\path");
            hr = pStripRt(buf, 128);
            emit_hr("pcch.striproot.rel", hr, "-");
            TRY_HR("pcch.striproot.null", pStripRt(NULL, 64));
        }

        if (pIsRoot) {
            emit_bool_fn("pcch.isroot.drive", pIsRoot(L"C:\\"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.drive_no_bs", pIsRoot(L"C:"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.sub", pIsRoot(L"C:\\a"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.unc", pIsRoot(L"\\\\srv\\shr"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.unc_bs", pIsRoot(L"\\\\srv\\shr\\"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.ext", pIsRoot(L"\\\\?\\C:\\"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.bs", pIsRoot(L"\\"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.rel", pIsRoot(L"a\\b"), GLE_SENTINEL, "-");
            emit_bool_fn("pcch.isroot.empty", pIsRoot(L""), GLE_SENTINEL, "-");
            TRY_BOOL("pcch.isroot.null", pIsRoot(NULL));
        }

        if (pSkipRt) {
            LPCWSTR endp = NULL;
            hr = pSkipRt(L"C:\\a\\b", &endp);
            esc_wstr(endp ? endp : L"", endp ? wcslen(endp) : 0, sb, sizeof(sb));
            emit_hr("pcch.skiproot.drive", hr, sb);

            endp = NULL;
            hr = pSkipRt(L"\\\\srv\\shr\\a", &endp);
            esc_wstr(endp ? endp : L"", endp ? wcslen(endp) : 0, sb, sizeof(sb));
            emit_hr("pcch.skiproot.unc", hr, sb);

            endp = NULL;
            hr = pSkipRt(L"rel\\a", &endp);
            emit_hr("pcch.skiproot.rel", hr, endp ? "NONNULL" : "NULL");
            TRY_HR("pcch.skiproot.null", pSkipRt(NULL, &endp));
        }

        if (pFindExt) {
            LPCWSTR extp = NULL;
            hr = pFindExt(L"C:\\d.1\\a.txt", 128, &extp);
            esc_wstr(extp ? extp : L"", extp ? wcslen(extp) : 0, sb, sizeof(sb));
            emit_hr("pcch.findext.hit", hr, sb);

            extp = NULL;
            hr = pFindExt(L"C:\\d.1\\noext", 128, &extp);
            snprintf(ex, sizeof(ex), "empty=%d", (extp && *extp == 0) ? 1 : 0);
            emit_hr("pcch.findext.miss", hr, ex);

            extp = NULL;
            hr = pFindExt(L"C:\\a.txt", 3, &extp);
            emit_hr("pcch.findext.short", hr, "-");
            TRY_HR("pcch.findext.null", pFindExt(NULL, 64, &extp));
        }

        /* PathCchAddExtension */
        {
            typedef HRESULT (WINAPI *fn_AddExt)(LPWSTR, size_t, LPCWSTR);
            fn_AddExt pAddExt = (fn_AddExt)gpa_pathcch("PathCchAddExtension");
            if (pAddExt) {
                wcscpy(buf, L"C:\\dir\\file");
                hr = pAddExt(buf, 128, L".txt");
                esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
                emit_hr("pcch.addext.new", hr, sb);

                wcscpy(buf, L"C:\\dir\\file.dat");
                hr = pAddExt(buf, 128, L".txt");
                esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
                emit_hr("pcch.addext.exists", hr, sb);

                wcscpy(buf, L"C:\\dir\\file");
                hr = pAddExt(buf, 128, L"bin");
                esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
                emit_hr("pcch.addext.nodot", hr, sb);

                wcscpy(buf, L"C:\\dir\\file");
                hr = pAddExt(buf, 13, L".toolong");
                emit_hr("pcch.addext.tiny", hr, "-");
                TRY_HR("pcch.addext.null", pAddExt(NULL, 64, L".txt"));
            }
        }
    }
}

/* =========================================================================
 * Section 2: UxTheme / DWM / MSImg32 / Accessibility (OleAcc)
 * ========================================================================= */
static void probe_sec2_theme_dwm_msimg_acc(void)
{
    typedef HWND    (WINAPI *fn_CreateWndW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *fn_DestroyWnd)(HWND);
    typedef HDC     (WINAPI *fn_CreateCDC)(HDC);
    typedef BOOL    (WINAPI *fn_DeleteDC)(HDC);
    typedef HBITMAP (WINAPI *fn_CreateDIB)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef HGDIOBJ (WINAPI *fn_SelectObj)(HDC, HGDIOBJ);
    typedef BOOL    (WINAPI *fn_DeleteObj)(HGDIOBJ);

    fn_CreateWndW pCreateW = (fn_CreateWndW)gpa(L"user32.dll", "CreateWindowExW");
    fn_DestroyWnd pDestroy = (fn_DestroyWnd)gpa(L"user32.dll", "DestroyWindow");
    fn_CreateCDC  pCDC     = (fn_CreateCDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DeleteDC   pDelDC   = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");
    fn_CreateDIB  pDIB     = (fn_CreateDIB)gpa(L"gdi32.dll", "CreateDIBSection");
    fn_SelectObj  pSelObj  = (fn_SelectObj)gpa(L"gdi32.dll", "SelectObject");
    fn_DeleteObj  pDelObj  = (fn_DeleteObj)gpa(L"gdi32.dll", "DeleteObject");

    HWND hwnd = pCreateW ? pCreateW(0, L"STATIC", L"Sw23Hidden", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL) : NULL;
    char ex[192], sb[128];

    /* 2A. UxTheme */
    {
        typedef BOOL     (WINAPI *fn_BoolV)(void);
        typedef DWORD    (WINAPI *fn_DwordV)(void);
        typedef HANDLE   (WINAPI *fn_OpenTh)(HWND, LPCWSTR);
        typedef HRESULT  (WINAPI *fn_CloseTh)(HANDLE);
        typedef int      (WINAPI *fn_SysSz)(HANDLE, int);
        typedef COLORREF (WINAPI *fn_SysClr)(HANDLE, int);

        fn_BoolV  pAct   = (fn_BoolV)gpa(L"uxtheme.dll", "IsThemeActive");
        fn_BoolV  pApp   = (fn_BoolV)gpa(L"uxtheme.dll", "IsAppThemed");
        fn_DwordV pProps = (fn_DwordV)gpa(L"uxtheme.dll", "GetThemeAppProperties");
        fn_OpenTh pOpen  = (fn_OpenTh)gpa(L"uxtheme.dll", "OpenThemeData");
        fn_CloseTh pCls  = (fn_CloseTh)gpa(L"uxtheme.dll", "CloseThemeData");
        fn_SysSz  pSz    = (fn_SysSz)gpa(L"uxtheme.dll", "GetThemeSysSize");
        fn_SysClr pClr   = (fn_SysClr)gpa(L"uxtheme.dll", "GetThemeSysColor");

        if (pAct) emit_bool_fn("ux.is_active", pAct(), GLE_SENTINEL, "-");
        if (pApp) emit_bool_fn("ux.is_app_themed", pApp(), GLE_SENTINEL, "-");
        if (pProps) emit_u32_fn("ux.app_props", pProps(), GLE_SENTINEL, "-");
        if (pOpen && pCls) {
            HANDLE ht_bogus = pOpen(NULL, L"__NoSuchThemeClass23__");
            emit_ptr_fn("ux.open.bogus", ht_bogus, GLE_SENTINEL, "-");
            if (ht_bogus) pCls(ht_bogus);

            HANDLE ht_nullcls = pOpen(NULL, NULL);
            emit_ptr_fn("ux.open.null_cls", ht_nullcls, GLE_SENTINEL, "-");
            if (ht_nullcls) pCls(ht_nullcls);

            HANDLE ht_btn = pOpen(hwnd, L"Button");
            /* Note: headless session may have themes disabled or enabled; close cleanly */
            emit_ptr_fn("ux.open.button", ht_btn, GLE_SENTINEL, "-");
            if (ht_btn) emit_hr("ux.close.button", pCls(ht_btn), "-");
            TRY_HR("ux.close.null", pCls(NULL));
        }
        if (pSz) {
            int sz_b = pSz(NULL, 5 /* SM_CXBORDER */);
            snprintf(ex, sizeof(ex), "gt0=%d", sz_b > 0 ? 1 : 0);
            emit("ux.syssize.border", "ok", "-", ex);
            int sz_v = pSz(NULL, 2 /* SM_CXVSCROLL */);
            snprintf(ex, sizeof(ex), "gt0=%d", sz_v > 0 ? 1 : 0);
            emit("ux.syssize.vscroll", "ok", "-", ex);
            emit_int_fn("ux.syssize.bad", pSz(NULL, 9999), GLE_SENTINEL, "-");
        }
        if (pClr) {
            COLORREF cwin = pClr(NULL, 5 /* COLOR_WINDOW */);
            snprintf(ex, sizeof(ex), "valid=%d", cwin != 0xFFFFFFFFu ? 1 : 0);
            emit("ux.syscolor.window", "ok", "-", ex);
            COLORREF cbad = pClr(NULL, 9999);
            emit_u32_fn("ux.syscolor.bad", cbad, GLE_SENTINEL, "-");
        }
    }

    /* 2B. DWM (dwmapi.dll) */
    {
        typedef HRESULT (WINAPI *fn_IsComp)(BOOL *);
        typedef HRESULT (WINAPI *fn_GetAttr)(HWND, DWORD, PVOID, DWORD);
        typedef HRESULT (WINAPI *fn_SetAttr)(HWND, DWORD, LPCVOID, DWORD);
        typedef HRESULT (WINAPI *fn_MMCSS)(BOOL);

        fn_IsComp pComp  = (fn_IsComp)gpa(L"dwmapi.dll", "DwmIsCompositionEnabled");
        fn_GetAttr pGetA = (fn_GetAttr)gpa(L"dwmapi.dll", "DwmGetWindowAttribute");
        fn_SetAttr pSetA = (fn_SetAttr)gpa(L"dwmapi.dll", "DwmSetWindowAttribute");
        fn_MMCSS  pMMCSS = (fn_MMCSS)gpa(L"dwmapi.dll", "DwmEnableMMCSS");

        if (pComp) {
            BOOL en = FALSE;
            HRESULT hr = pComp(&en);
            snprintf(ex, sizeof(ex), "en=%d", en ? 1 : 0);
            emit_hr("dwm.comp_enabled", hr, ex);
            TRY_HR("dwm.comp_enabled.null", pComp(NULL));
        }
        if (pGetA && pSetA) {
            BOOL ncr = FALSE;
            DWORD cloaked = 0xDEADu, policy = 1 /* DWMNCRP_DISABLED */;
            if (hwnd) {
                HRESULT hr = pGetA(hwnd, 1 /* DWMWA_NCRENDERING_ENABLED */, &ncr, sizeof(ncr));
                emit_hr("dwm.get.ncr", hr, "-");
                hr = pGetA(hwnd, 14 /* DWMWA_CLOAKED */, &cloaked, sizeof(cloaked));
                snprintf(ex, sizeof(ex), "cloaked=0x%lx", (unsigned long)cloaked);
                emit_hr("dwm.get.cloaked", hr, ex);
                emit_hr("dwm.get.bad_attr", pGetA(hwnd, 9999, &cloaked, sizeof(cloaked)), "-");
                emit_hr("dwm.get.bad_size", pGetA(hwnd, 1, &ncr, 1), "-");
                emit_hr("dwm.get.zero_size", pGetA(hwnd, 1, &ncr, 0), "-");
                TRY_HR("dwm.get.null_pv", pGetA(hwnd, 1, NULL, sizeof(ncr)));

                emit_hr("dwm.set.ncr_policy", pSetA(hwnd, 2 /* DWMWA_NCRENDERING_POLICY */, &policy, sizeof(policy)), "-");
                BOOL dis_tr = TRUE;
                emit_hr("dwm.set.trans_dis", pSetA(hwnd, 3 /* DWMWA_TRANSITIONS_FORCEDISABLED */, &dis_tr, sizeof(dis_tr)), "-");
                emit_hr("dwm.set.readonly_attr", pSetA(hwnd, 1, &ncr, sizeof(ncr)), "-");
                emit_hr("dwm.set.bad_attr", pSetA(hwnd, 9999, &policy, sizeof(policy)), "-");
                emit_hr("dwm.set.bad_size", pSetA(hwnd, 2, &policy, 1), "-");
                TRY_HR("dwm.set.null_pv", pSetA(hwnd, 2, NULL, sizeof(policy)));
            }
            TRY_HR("dwm.get.null_hwnd", pGetA(NULL, 1, &ncr, sizeof(ncr)));
            TRY_HR("dwm.set.null_hwnd", pSetA(NULL, 2, &policy, sizeof(policy)));
        }
        if (pMMCSS) {
            emit_hr("dwm.mmcss.true", pMMCSS(TRUE), "-");
            emit_hr("dwm.mmcss.false", pMMCSS(FALSE), "-");
        }
    }

    /* 2C. MSImg32 (AlphaBlend, TransparentBlt, GradientFill on 32bpp DIBs) */
    {
        typedef BOOL (WINAPI *fn_Alpha)(HDC, int, int, int, int, HDC, int, int, int, int, SW_BLENDFUNCTION);
        typedef BOOL (WINAPI *fn_Trans)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
        typedef BOOL (WINAPI *fn_Grad)(HDC, SW_TRIVERTEX *, ULONG, PVOID, ULONG, ULONG);

        fn_Alpha pAlpha = (fn_Alpha)gpa(L"msimg32.dll", "AlphaBlend");
        fn_Trans pTrans = (fn_Trans)gpa(L"msimg32.dll", "TransparentBlt");
        fn_Grad  pGrad  = (fn_Grad)gpa(L"msimg32.dll", "GradientFill");

        if (pCDC && pDelDC && pDIB && pSelObj && pDelObj && pAlpha && pTrans && pGrad) {
            BITMAPINFO bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 8;
            bmi.bmiHeader.biHeight = -8; /* top-down */
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            HDC dc_dst = pCDC(NULL), dc_src = pCDC(NULL);
            uint32_t *px_dst = NULL, *px_src = NULL;
            HBITMAP bm_dst = pDIB(dc_dst, &bmi, DIB_RGB_COLORS, (void **)&px_dst, NULL, 0);
            HBITMAP bm_src = pDIB(dc_src, &bmi, DIB_RGB_COLORS, (void **)&px_src, NULL, 0);
            if (bm_dst && bm_src && px_dst && px_src) {
                HGDIOBJ old_d = pSelObj(dc_dst, bm_dst);
                HGDIOBJ old_s = pSelObj(dc_src, bm_src);

                /* AlphaBlend: constant alpha 128 (~50%) of pure red over pure blue */
                for (int i = 0; i < 64; i++) { px_dst[i] = 0xFF0000FFu; px_src[i] = 0xFFFF0000u; }
                SW_BLENDFUNCTION bf = { 0 /* AC_SRC_OVER */, 0, 128, 0 };
                SetLastError(GLE_SENTINEL);
                BOOL ok = pAlpha(dc_dst, 0, 0, 8, 8, dc_src, 0, 0, 8, 8, bf);
                DWORD gle = GetLastError();
                uint32_t p0 = px_dst[0];
                snprintf(ex, sizeof(ex), "r=%u,g=%u,b=%u", (p0 >> 16) & 0xFFu, (p0 >> 8) & 0xFFu, p0 & 0xFFu);
                emit_bool_fn("msimg.alpha.const128", ok, gle, ex);

                /* AlphaBlend: constant alpha 0 (dst unchanged) */
                for (int i = 0; i < 64; i++) px_dst[i] = 0xFF102030u;
                bf.SourceConstantAlpha = 0;
                ok = pAlpha(dc_dst, 0, 0, 8, 8, dc_src, 0, 0, 8, 8, bf);
                snprintf(ex, sizeof(ex), "px=0x%06lx", (unsigned long)(px_dst[0] & 0xFFFFFFu));
                emit_bool_fn("msimg.alpha.const0", ok, GLE_SENTINEL, ex);

                /* AlphaBlend: constant alpha 255 (src replaces dst) */
                bf.SourceConstantAlpha = 255;
                ok = pAlpha(dc_dst, 0, 0, 8, 8, dc_src, 0, 0, 8, 8, bf);
                snprintf(ex, sizeof(ex), "px=0x%06lx", (unsigned long)(px_dst[0] & 0xFFFFFFu));
                emit_bool_fn("msimg.alpha.const255", ok, GLE_SENTINEL, ex);

                /* AlphaBlend: per-pixel premultiplied alpha (AC_SRC_ALPHA) */
                for (int i = 0; i < 64; i++) { px_dst[i] = 0xFF000080u; px_src[i] = 0x80008000u; }
                bf.SourceConstantAlpha = 255; bf.AlphaFormat = 1 /* AC_SRC_ALPHA */;
                ok = pAlpha(dc_dst, 0, 0, 8, 8, dc_src, 0, 0, 8, 8, bf);
                p0 = px_dst[0];
                snprintf(ex, sizeof(ex), "r=%u,g=%u,b=%u", (p0 >> 16) & 0xFFu, (p0 >> 8) & 0xFFu, p0 & 0xFFu);
                emit_bool_fn("msimg.alpha.perpixel", ok, GLE_SENTINEL, ex);

                /* AlphaBlend negative/invalid */
                bf.AlphaFormat = 0;
                TRY_BOOL("msimg.alpha.neg_w", pAlpha(dc_dst, 0, 0, -4, 4, dc_src, 0, 0, 4, 4, bf));
                TRY_BOOL("msimg.alpha.neg_sw", pAlpha(dc_dst, 0, 0, 4, 4, dc_src, 0, 0, -4, 4, bf));
                TRY_BOOL("msimg.alpha.zero_w", pAlpha(dc_dst, 0, 0, 0, 4, dc_src, 0, 0, 4, 4, bf));
                TRY_BOOL("msimg.alpha.null_dst", pAlpha(NULL, 0, 0, 4, 4, dc_src, 0, 0, 4, 4, bf));
                TRY_BOOL("msimg.alpha.null_src", pAlpha(dc_dst, 0, 0, 4, 4, NULL, 0, 0, 4, 4, bf));
                bf.BlendOp = 9;
                TRY_BOOL("msimg.alpha.bad_op", pAlpha(dc_dst, 0, 0, 4, 4, dc_src, 0, 0, 4, 4, bf));

                /* TransparentBlt: magenta key (RGB(255,0,255) = 0x00FF00FF) */
                for (int i = 0; i < 64; i++) px_dst[i] = 0x000000CCu;
                for (int i = 0; i < 64; i++) px_src[i] = (i & 1) ? 0x0000FF00u : 0x00FF00FFu;
                SetLastError(GLE_SENTINEL);
                ok = pTrans(dc_dst, 0, 0, 8, 8, dc_src, 0, 0, 8, 8, 0x00FF00FFu);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "p0=0x%06lx,p1=0x%06lx",
                         (unsigned long)(px_dst[0] & 0xFFFFFFu), (unsigned long)(px_dst[1] & 0xFFFFFFu));
                emit_bool_fn("msimg.trans.key", ok, gle, ex);

                TRY_BOOL("msimg.trans.neg_w", pTrans(dc_dst, 0, 0, -4, 4, dc_src, 0, 0, 4, 4, 0));
                TRY_BOOL("msimg.trans.zero_h", pTrans(dc_dst, 0, 0, 4, 0, dc_src, 0, 0, 4, 4, 0));
                TRY_BOOL("msimg.trans.null_dst", pTrans(NULL, 0, 0, 4, 4, dc_src, 0, 0, 4, 4, 0));
                TRY_BOOL("msimg.trans.null_src", pTrans(dc_dst, 0, 0, 4, 4, NULL, 0, 0, 4, 4, 0));

                /* GradientFill: horizontal (0) and vertical (1) */
                SW_TRIVERTEX tv[2];
                memset(tv, 0, sizeof(tv));
                tv[0].x = 0; tv[0].y = 0; tv[0].Red = 0xFF00u; tv[0].Green = 0; tv[0].Blue = 0;
                tv[1].x = 8; tv[1].y = 8; tv[1].Red = 0; tv[1].Green = 0; tv[1].Blue = 0xFF00u;
                SW_GRADIENT_RECT gr = { 0, 1 };

                memset(px_dst, 0, 64 * 4);
                SetLastError(GLE_SENTINEL);
                ok = pGrad(dc_dst, tv, 2, &gr, 1, 0 /* GRADIENT_FILL_RECT_H */);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "l=0x%06lx,m=0x%06lx,r=0x%06lx",
                         (unsigned long)(px_dst[0] & 0xFFFFFFu),
                         (unsigned long)(px_dst[4] & 0xFFFFFFu),
                         (unsigned long)(px_dst[7] & 0xFFFFFFu));
                emit_bool_fn("msimg.grad.rect_h", ok, gle, ex);

                memset(px_dst, 0, 64 * 4);
                ok = pGrad(dc_dst, tv, 2, &gr, 1, 1 /* GRADIENT_FILL_RECT_V */);
                snprintf(ex, sizeof(ex), "t=0x%06lx,m=0x%06lx,b=0x%06lx",
                         (unsigned long)(px_dst[0] & 0xFFFFFFu),
                         (unsigned long)(px_dst[4 * 8] & 0xFFFFFFu),
                         (unsigned long)(px_dst[7 * 8] & 0xFFFFFFu));
                emit_bool_fn("msimg.grad.rect_v", ok, GLE_SENTINEL, ex);

                TRY_BOOL("msimg.grad.null_dc", pGrad(NULL, tv, 2, &gr, 1, 0));
                TRY_BOOL("msimg.grad.null_v", pGrad(dc_dst, NULL, 2, &gr, 1, 0));
                TRY_BOOL("msimg.grad.bad_mode", pGrad(dc_dst, tv, 2, &gr, 1, 99));
                TRY_BOOL("msimg.grad.zero_cnt", pGrad(dc_dst, tv, 2, &gr, 0, 0));

                pSelObj(dc_dst, old_d);
                pSelObj(dc_src, old_s);
            }
            if (bm_dst) pDelObj(bm_dst);
            if (bm_src) pDelObj(bm_src);
            if (dc_dst) pDelDC(dc_dst);
            if (dc_src) pDelDC(dc_src);
        }
    }

    /* 2D. Accessibility (oleacc.dll) */
    {
        typedef UINT    (WINAPI *fn_RoleW)(DWORD, LPWSTR, UINT);
        typedef UINT    (WINAPI *fn_RoleA)(DWORD, LPSTR, UINT);
        typedef UINT    (WINAPI *fn_StateW)(DWORD, LPWSTR, UINT);
        typedef UINT    (WINAPI *fn_StateA)(DWORD, LPSTR, UINT);
        typedef HRESULT (WINAPI *fn_AccFromWnd)(HWND, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_StdAcc)(HWND, LONG, const GUID *, void **);

        fn_RoleW      pRoleW  = (fn_RoleW)gpa(L"oleacc.dll", "GetRoleTextW");
        fn_RoleA      pRoleA  = (fn_RoleA)gpa(L"oleacc.dll", "GetRoleTextA");
        fn_StateW     pStateW = (fn_StateW)gpa(L"oleacc.dll", "GetStateTextW");
        fn_StateA     pStateA = (fn_StateA)gpa(L"oleacc.dll", "GetStateTextA");
        fn_AccFromWnd pAccWnd = (fn_AccFromWnd)gpa(L"oleacc.dll", "AccessibleObjectFromWindow");
        fn_StdAcc     pStdAcc = (fn_StdAcc)gpa(L"oleacc.dll", "CreateStdAccessibleObject");

        if (pRoleW && pRoleA) {
            WCHAR wb[64]; char ab[64];
            UINT r = pRoleW(43 /* ROLE_SYSTEM_PUSHBUTTON */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolew.pushbutton", r, GLE_SENTINEL, sb);

            r = pRoleW(9 /* ROLE_SYSTEM_WINDOW */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolew.window", r, GLE_SENTINEL, sb);

            r = pRoleW(10 /* ROLE_SYSTEM_CLIENT */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolew.client", r, GLE_SENTINEL, sb);

            r = pRoleW(42 /* ROLE_SYSTEM_TEXT */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolew.text", r, GLE_SENTINEL, sb);

            r = pRoleW(44 /* ROLE_SYSTEM_CHECKBUTTON */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolew.checkbox", r, GLE_SENTINEL, sb);

            r = pRoleW(43, NULL, 0);
            emit_u32_fn("acc.rolew.size_query", r, GLE_SENTINEL, "-");

            wb[0] = 0;
            r = pRoleW(43, wb, 5);
            esc_wstr(wb, wcslen(wb), sb, sizeof(sb));
            emit_u32_fn("acc.rolew.short5", r, GLE_SENTINEL, sb);

            emit_u32_fn("acc.rolew.invalid", pRoleW(0x9999u, wb, 64), GLE_SENTINEL, "-");
            emit_u32_fn("acc.rolew.zero", pRoleW(0, wb, 64), GLE_SENTINEL, "-");

            r = pRoleA(43, ab, 64);
            esc_astr(ab, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolea.pushbutton", r, GLE_SENTINEL, sb);

            r = pRoleA(9, ab, 64);
            esc_astr(ab, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.rolea.window", r, GLE_SENTINEL, sb);

            r = pRoleA(43, NULL, 0);
            emit_u32_fn("acc.rolea.size_query", r, GLE_SENTINEL, "-");
            emit_u32_fn("acc.rolea.invalid", pRoleA(0x9999u, ab, 64), GLE_SENTINEL, "-");
        }

        if (pStateW && pStateA) {
            WCHAR wb[64]; char ab[64];
            UINT r = pStateW(0x00000004u /* STATE_SYSTEM_FOCUSED */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statew.focused", r, GLE_SENTINEL, sb);

            r = pStateW(0x00000010u /* STATE_SYSTEM_CHECKED */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statew.checked", r, GLE_SENTINEL, sb);

            r = pStateW(0x00000001u /* STATE_SYSTEM_UNAVAILABLE */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statew.unavail", r, GLE_SENTINEL, sb);

            r = pStateW(0x00000002u /* STATE_SYSTEM_SELECTED */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statew.selected", r, GLE_SENTINEL, sb);

            r = pStateW(0x00000008u /* STATE_SYSTEM_PRESSED */, wb, 64);
            esc_wstr(wb, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statew.pressed", r, GLE_SENTINEL, sb);

            r = pStateW(0x00000004u, NULL, 0);
            emit_u32_fn("acc.statew.size_query", r, GLE_SENTINEL, "-");

            wb[0] = 0;
            r = pStateW(0x00000004u, wb, 4);
            esc_wstr(wb, wcslen(wb), sb, sizeof(sb));
            emit_u32_fn("acc.statew.short4", r, GLE_SENTINEL, sb);

            emit_u32_fn("acc.statew.invalid", pStateW(0x80000000u, wb, 64), GLE_SENTINEL, "-");
            emit_u32_fn("acc.statew.zero", pStateW(0, wb, 64), GLE_SENTINEL, "-");

            r = pStateA(0x00000004u, ab, 64);
            esc_astr(ab, r < 64 ? r : 63, sb, sizeof(sb));
            emit_u32_fn("acc.statea.focused", r, GLE_SENTINEL, sb);
            emit_u32_fn("acc.statea.size_query", pStateA(0x00000004u, NULL, 0), GLE_SENTINEL, "-");
            emit_u32_fn("acc.statea.invalid", pStateA(0x80000000u, ab, 64), GLE_SENTINEL, "-");
        }

        if (pAccWnd) {
            void *pobj = NULL;
            if (hwnd) {
                HRESULT hr = pAccWnd(hwnd, 0xFFFFFFFCu /* OBJID_CLIENT */, &SW_IID_IAccessible, &pobj);
                emit_hr("acc.fromwnd.client", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                hr = pAccWnd(hwnd, 0 /* OBJID_WINDOW */, &SW_IID_IAccessible, &pobj);
                emit_hr("acc.fromwnd.window", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                hr = pAccWnd(hwnd, 0xFFFFFFFCu, &SW_IID_BAD, &pobj);
                emit_hr("acc.fromwnd.bad_iid", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                TRY_HR("acc.fromwnd.null_out", pAccWnd(hwnd, 0xFFFFFFFCu, &SW_IID_IAccessible, NULL));
            }
            HRESULT hr = pAccWnd(NULL, 0xFFFFFFFCu, &SW_IID_IAccessible, &pobj);
            emit_hr("acc.fromwnd.null_hwnd", hr, pobj ? "NONNULL" : "NULL");
            if (pobj) { com_release(pobj); pobj = NULL; }
        }

        if (pStdAcc) {
            void *pobj = NULL;
            if (hwnd) {
                HRESULT hr = pStdAcc(hwnd, -4L /* OBJID_CLIENT */, &SW_IID_IAccessible, &pobj);
                emit_hr("acc.std.client", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                hr = pStdAcc(hwnd, 0L /* OBJID_WINDOW */, &SW_IID_IAccessible, &pobj);
                emit_hr("acc.std.window", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                hr = pStdAcc(hwnd, -4L, &SW_IID_BAD, &pobj);
                emit_hr("acc.std.bad_iid", hr, pobj ? "NONNULL" : "NULL");
                if (pobj) { com_release(pobj); pobj = NULL; }

                TRY_HR("acc.std.null_out", pStdAcc(hwnd, -4L, &SW_IID_IAccessible, NULL));
            }
            HRESULT hr = pStdAcc(NULL, -4L, &SW_IID_IAccessible, &pobj);
            emit_hr("acc.std.null_hwnd", hr, pobj ? "NONNULL" : "NULL");
            if (pobj) { com_release(pobj); pobj = NULL; }
        }
    }

    if (hwnd && pDestroy) pDestroy(hwnd);
}

/* =========================================================================
 * Section 3: ComDlg32 / WinSpool / ComCtl32 (DPA / DSA / ImageList)
 * ========================================================================= */
static int CALLBACK sw_dpa_cmp(void *p1, void *p2, LPARAM lp)
{
    uintptr_t a = (uintptr_t)p1, b = (uintptr_t)p2;
    int r = (a < b) ? -1 : (a > b) ? 1 : 0;
    return (lp < 0) ? -r : r;
}

static void probe_sec3_comdlg_spool_comctl(void)
{
    char ex[192], sb[128];

    /* 3A. ComDlg32 & WinSpool */
    {
        typedef DWORD (WINAPI *fn_CdErr)(void);
        typedef short (WINAPI *fn_GftW)(LPCWSTR, LPWSTR, WORD);
        typedef short (WINAPI *fn_GftA)(LPCSTR, LPSTR, WORD);
        typedef BOOL  (WINAPI *fn_EnumPrnW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
        typedef BOOL  (WINAPI *fn_DefPrnW)(LPWSTR, LPDWORD);

        fn_CdErr   pCdErr  = (fn_CdErr)gpa(L"comdlg32.dll", "CommDlgExtendedError");
        fn_GftW    pGftW   = (fn_GftW)gpa(L"comdlg32.dll", "GetFileTitleW");
        fn_GftA    pGftA   = (fn_GftA)gpa(L"comdlg32.dll", "GetFileTitleA");
        fn_EnumPrnW pEnumP = (fn_EnumPrnW)gpa(L"winspool.drv", "EnumPrintersW");
        fn_DefPrnW  pDefP  = (fn_DefPrnW)gpa(L"winspool.drv", "GetDefaultPrinterW");

        if (pCdErr) emit_u32_fn("cdlg.ext_err", pCdErr(), GLE_SENTINEL, "-");

        if (pGftW && pGftA) {
            WCHAR wb[64]; char ab[64];
            short r = pGftW(L"C:\\dir\\sub\\hello.txt", wb, 64);
            esc_wstr(wb, r == 0 ? wcslen(wb) : 0, sb, sizeof(sb));
            emit_int_fn("cdlg.gftw.path", r, GLE_SENTINEL, r == 0 ? sb : "-");

            r = pGftW(L"plain.dat", wb, 64);
            esc_wstr(wb, r == 0 ? wcslen(wb) : 0, sb, sizeof(sb));
            emit_int_fn("cdlg.gftw.bare", r, GLE_SENTINEL, r == 0 ? sb : "-");

            r = pGftW(L"C:\\dir\\hello.txt", wb, 0);
            emit_int_fn("cdlg.gftw.size0", r, GLE_SENTINEL, "-");

            r = pGftW(L"C:\\dir\\hello.txt", wb, 4);
            emit_int_fn("cdlg.gftw.tiny4", r, GLE_SENTINEL, "-");

            r = pGftW(L"C:\\dir\\bad*name?.txt", wb, 64);
            emit_int_fn("cdlg.gftw.wild", r, GLE_SENTINEL, "-");

            r = pGftW(L"C:\\dir\\", wb, 64);
            emit_int_fn("cdlg.gftw.trail_bs", r, GLE_SENTINEL, "-");

            TRY_INT("cdlg.gftw.null_in", pGftW(NULL, wb, 64));
            TRY_INT("cdlg.gftw.null_out", pGftW(L"C:\\a.txt", NULL, 64));

            r = pGftA("C:\\dir\\hello.txt", ab, 64);
            esc_astr(ab, r == 0 ? strlen(ab) : 0, sb, sizeof(sb));
            emit_int_fn("cdlg.gfta.path", r, GLE_SENTINEL, r == 0 ? sb : "-");

            emit_int_fn("cdlg.gfta.size0", pGftA("C:\\dir\\hello.txt", ab, 0), GLE_SENTINEL, "-");
            emit_int_fn("cdlg.gfta.tiny4", pGftA("C:\\dir\\hello.txt", ab, 4), GLE_SENTINEL, "-");
            emit_int_fn("cdlg.gfta.wild", pGftA("C:\\a*b.txt", ab, 64), GLE_SENTINEL, "-");
            TRY_INT("cdlg.gfta.null_in", pGftA(NULL, ab, 64));
        }

        if (pEnumP) {
            DWORD need = 0, retc = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pEnumP(0x00000002u /* PRINTER_ENUM_LOCAL */, NULL, 99, NULL, 0, &need, &retc);
            DWORD gle = GetLastError();
            emit_bool_fn("spool.enum.bad_level", ok, gle, "-");

            SetLastError(GLE_SENTINEL);
            ok = pEnumP(0xFFFFFFFFu, NULL, 1, NULL, 0, &need, &retc);
            gle = GetLastError();
            emit_bool_fn("spool.enum.bad_flags", ok, gle, "-");

            SetLastError(GLE_SENTINEL);
            ok = pEnumP(0, NULL, 2, NULL, 0, &need, &retc);
            gle = GetLastError();
            emit_bool_fn("spool.enum.zero_flags", ok, gle, "-");

            TRY_BOOL("spool.enum.null_need", pEnumP(2, NULL, 2, NULL, 0, NULL, &retc));
            TRY_BOOL("spool.enum.null_ret", pEnumP(2, NULL, 2, NULL, 0, &need, NULL));
        }

        if (pDefP) {
            WCHAR pbuf[4] = { 0 };
            DWORD cch = 1;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pDefP(pbuf, &cch);
            DWORD gle = GetLastError();
            snprintf(ex, sizeof(ex), "cch_gt1=%d", cch > 1 ? 1 : 0);
            emit_bool_fn("spool.defprn.short1", ok, gle, ex);

            cch = 0;
            SetLastError(GLE_SENTINEL);
            ok = pDefP(NULL, &cch);
            gle = GetLastError();
            emit_bool_fn("spool.defprn.null_buf0", ok, gle, "-");

            TRY_BOOL("spool.defprn.null_pcch", pDefP(pbuf, NULL));
            TRY_BOOL("spool.defprn.both_null", pDefP(NULL, NULL));
        }
    }

    /* 3B. ComCtl32 DPA_* (with ordinal fallback for v5.82 without manifest) */
    {
        typedef void * (WINAPI *fn_DPACreate)(int);
        typedef int    (WINAPI *fn_DPAIns)(void *, int, void *);
        typedef void * (WINAPI *fn_DPAGet)(void *, INT_PTR);
        typedef BOOL   (WINAPI *fn_DPASet)(void *, int, void *);
        typedef void * (WINAPI *fn_DPADel)(void *, int);
        typedef BOOL   (WINAPI *fn_DPADelAll)(void *);
        typedef BOOL   (WINAPI *fn_DPASort)(void *, int (CALLBACK *)(void *, void *, LPARAM), LPARAM);
        typedef int    (WINAPI *fn_DPASearch)(void *, void *, int, int (CALLBACK *)(void *, void *, LPARAM), LPARAM, UINT);
        typedef void * (WINAPI *fn_DPAClone)(const void *, void *);
        typedef BOOL   (WINAPI *fn_DPADestroy)(void *);

        fn_DPACreate  pCr   = (fn_DPACreate)gpa_ord(L"comctl32.dll", "DPA_Create", 328);
        fn_DPAIns     pIns  = (fn_DPAIns)gpa_ord(L"comctl32.dll", "DPA_InsertPtr", 334);
        fn_DPAGet     pGet  = (fn_DPAGet)gpa_ord(L"comctl32.dll", "DPA_GetPtr", 332);
        fn_DPASet     pSet  = (fn_DPASet)gpa_ord(L"comctl32.dll", "DPA_SetPtr", 335);
        fn_DPADel     pDel  = (fn_DPADel)gpa_ord(L"comctl32.dll", "DPA_DeletePtr", 336);
        fn_DPADelAll  pDelA = (fn_DPADelAll)gpa_ord(L"comctl32.dll", "DPA_DeleteAllPtrs", 337);
        fn_DPASort    pSort = (fn_DPASort)gpa_ord(L"comctl32.dll", "DPA_Sort", 338);
        fn_DPASearch  pSrch = (fn_DPASearch)gpa_ord(L"comctl32.dll", "DPA_Search", 339);
        fn_DPAClone   pCln  = (fn_DPAClone)gpa_ord(L"comctl32.dll", "DPA_Clone", 331);
        fn_DPADestroy pDst  = (fn_DPADestroy)gpa_ord(L"comctl32.dll", "DPA_Destroy", 329);
        typedef int  (WINAPI *fn_DPAGetIdx)(void *, const void *);
        typedef BOOL (WINAPI *fn_DPAGrow)(void *, int);
        fn_DPAGetIdx  pIdx  = (fn_DPAGetIdx)gpa_ord(L"comctl32.dll", "DPA_GetPtrIndex", 333);
        fn_DPAGrow    pGrow = (fn_DPAGrow)gpa_ord(L"comctl32.dll", "DPA_Grow", 330);

        if (pCr && pIns && pGet && pSet && pDel && pDelA && pSort && pSrch && pCln && pDst) {
            void *d = pCr(4);
            emit_ptr_fn("dpa.create.4", d, GLE_SENTINEL, "-");
            void *d0 = pCr(0);
            emit_ptr_fn("dpa.create.0", d0, GLE_SENTINEL, "-");
            if (d0) pDst(d0);

            if (d) {
                emit_int_fn("dpa.ins.0", pIns(d, 0x7FFFFFFF, (void *)(uintptr_t)30), GLE_SENTINEL, "-");
                emit_int_fn("dpa.ins.1", pIns(d, 0x7FFFFFFF, (void *)(uintptr_t)10), GLE_SENTINEL, "-");
                emit_int_fn("dpa.ins.2", pIns(d, 0x7FFFFFFF, (void *)(uintptr_t)20), GLE_SENTINEL, "-");
                emit_int_fn("dpa.ins.front", pIns(d, 0, (void *)(uintptr_t)40), GLE_SENTINEL, "-");
                emit_int_fn("dpa.ins.neg", pIns(d, -1, (void *)(uintptr_t)99), GLE_SENTINEL, "-");

                emit_int_fn("dpa.get.0", (long long)(uintptr_t)pGet(d, 0), GLE_SENTINEL, "-");
                emit_int_fn("dpa.get.2", (long long)(uintptr_t)pGet(d, 2), GLE_SENTINEL, "-");
                emit_ptr_fn("dpa.get.neg", pGet(d, -1), GLE_SENTINEL, "-");
                emit_ptr_fn("dpa.get.oob", pGet(d, 99), GLE_SENTINEL, "-");

                emit_bool_fn("dpa.set.valid", pSet(d, 0, (void *)(uintptr_t)50), GLE_SENTINEL, "-");
                emit_int_fn("dpa.set.verify", (long long)(uintptr_t)pGet(d, 0), GLE_SENTINEL, "-");
                emit_bool_fn("dpa.set.neg", pSet(d, -1, (void *)(uintptr_t)1), GLE_SENTINEL, "-");

                /* Sort ascending (50,30,10,20 -> 10,20,30,50) */
                emit_bool_fn("dpa.sort.asc", pSort(d, sw_dpa_cmp, 1), GLE_SENTINEL, "-");
                snprintf(ex, sizeof(ex), "%lu,%lu,%lu,%lu",
                         (unsigned long)(uintptr_t)pGet(d, 0), (unsigned long)(uintptr_t)pGet(d, 1),
                         (unsigned long)(uintptr_t)pGet(d, 2), (unsigned long)(uintptr_t)pGet(d, 3));
                emit("dpa.sort.order", "ok", "-", ex);

                /* Search sorted & linear */
                if (pIdx) {
                    emit_int_fn("dpa.getidx.hit", pIdx(d, (void *)(uintptr_t)30), GLE_SENTINEL, "-");
                    emit_int_fn("dpa.getidx.miss", pIdx(d, (void *)(uintptr_t)77), GLE_SENTINEL, "-");
                    TRY_INT("dpa.getidx.null", pIdx(NULL, (void *)(uintptr_t)30));
                }
                if (pGrow) {
                    emit_bool_fn("dpa.grow.32", pGrow(d, 32), GLE_SENTINEL, "-");
                    TRY_BOOL("dpa.grow.null", pGrow(NULL, 16));
                }
                emit_int_fn("dpa.search.bin_hit", pSrch(d, (void *)(uintptr_t)30, 0, sw_dpa_cmp, 1, 1 /* DPAS_SORTED */), GLE_SENTINEL, "-");
                emit_int_fn("dpa.search.bin_miss", pSrch(d, (void *)(uintptr_t)25, 0, sw_dpa_cmp, 1, 1), GLE_SENTINEL, "-");
                emit_int_fn("dpa.search.ins_before", pSrch(d, (void *)(uintptr_t)25, 0, sw_dpa_cmp, 1, 1 | 2 /* INSERTBEFORE */), GLE_SENTINEL, "-");
                emit_int_fn("dpa.search.lin_hit", pSrch(d, (void *)(uintptr_t)50, 0, sw_dpa_cmp, 1, 0), GLE_SENTINEL, "-");
                emit_int_fn("dpa.search.lin_miss", pSrch(d, (void *)(uintptr_t)99, 0, sw_dpa_cmp, 1, 0), GLE_SENTINEL, "-");

                /* Clone */
                void *cl = pCln(d, NULL);
                snprintf(ex, sizeof(ex), "c0=%lu,c3=%lu",
                         cl ? (unsigned long)(uintptr_t)pGet(cl, 0) : 0ul,
                         cl ? (unsigned long)(uintptr_t)pGet(cl, 3) : 0ul);
                emit_ptr_fn("dpa.clone.new", cl, GLE_SENTINEL, ex);
                if (cl) emit_bool_fn("dpa.clone.destroy", pDst(cl), GLE_SENTINEL, "-");

                /* DeletePtr & DeleteAllPtrs */
                emit_int_fn("dpa.del.idx1", (long long)(uintptr_t)pDel(d, 1), GLE_SENTINEL, "-");
                emit_int_fn("dpa.del.after", (long long)(uintptr_t)pGet(d, 1), GLE_SENTINEL, "-");
                emit_ptr_fn("dpa.del.oob", pDel(d, 99), GLE_SENTINEL, "-");
                emit_ptr_fn("dpa.del.neg", pDel(d, -1), GLE_SENTINEL, "-");
                emit_bool_fn("dpa.delall.valid", pDelA(d), GLE_SENTINEL, "-");
                emit_ptr_fn("dpa.delall.get0", pGet(d, 0), GLE_SENTINEL, "-");
                emit_bool_fn("dpa.destroy.valid", pDst(d), GLE_SENTINEL, "-");
            }
            /* NULL handle probes */
            TRY_BOOL("dpa.destroy.null", pDst(NULL));
            TRY_INT("dpa.ins.null", pIns(NULL, 0, (void *)(uintptr_t)1));
            TRY_PTR("dpa.get.null", pGet(NULL, 0));
            TRY_BOOL("dpa.set.null", pSet(NULL, 0, (void *)(uintptr_t)1));
            TRY_PTR("dpa.del.null", pDel(NULL, 0));
            TRY_BOOL("dpa.delall.null", pDelA(NULL));
            TRY_BOOL("dpa.sort.null", pSort(NULL, sw_dpa_cmp, 1));
            TRY_INT("dpa.search.null", pSrch(NULL, (void *)(uintptr_t)1, 0, sw_dpa_cmp, 1, 0));
            TRY_PTR("dpa.clone.null", pCln(NULL, NULL));
        }
    }

    /* 3C. ComCtl32 DSA_* */
    {
        typedef void * (WINAPI *fn_DSACreate)(int, int);
        typedef int    (WINAPI *fn_DSAIns)(void *, int, const void *);
        typedef BOOL   (WINAPI *fn_DSAGet)(void *, int, void *);
        typedef void * (WINAPI *fn_DSAGetP)(void *, int);
        typedef BOOL   (WINAPI *fn_DSASet)(void *, int, const void *);
        typedef BOOL   (WINAPI *fn_DSADel)(void *, int);
        typedef BOOL   (WINAPI *fn_DSADelAll)(void *);
        typedef BOOL   (WINAPI *fn_DSADestroy)(void *);

        fn_DSACreate  pCr   = (fn_DSACreate)gpa_ord(L"comctl32.dll", "DSA_Create", 320);
        fn_DSAIns     pIns  = (fn_DSAIns)gpa_ord(L"comctl32.dll", "DSA_InsertItem", 324);
        fn_DSAGet     pGet  = (fn_DSAGet)gpa_ord(L"comctl32.dll", "DSA_GetItem", 322);
        fn_DSAGetP    pGetP = (fn_DSAGetP)gpa_ord(L"comctl32.dll", "DSA_GetItemPtr", 323);
        fn_DSASet     pSet  = (fn_DSASet)gpa_ord(L"comctl32.dll", "DSA_SetItem", 325);
        fn_DSADel     pDel  = (fn_DSADel)gpa_ord(L"comctl32.dll", "DSA_DeleteItem", 326);
        fn_DSADelAll  pDelA = (fn_DSADelAll)gpa_ord(L"comctl32.dll", "DSA_DeleteAllItems", 327);
        fn_DSADestroy pDst  = (fn_DSADestroy)gpa_ord(L"comctl32.dll", "DSA_Destroy", 321);

        if (pCr && pIns && pGet && pGetP && pSet && pDel && pDelA && pDst) {
            typedef struct { int a; int b; } SW_PAIR;
            void *s = pCr((int)sizeof(SW_PAIR), 4);
            emit_ptr_fn("dsa.create.valid", s, GLE_SENTINEL, "-");
            void *s0 = pCr(0, 4);
            emit_ptr_fn("dsa.create.zero_sz", s0, GLE_SENTINEL, "-");
            if (s0) pDst(s0);
            void *sn = pCr(-4, 4);
            emit_ptr_fn("dsa.create.neg_sz", sn, GLE_SENTINEL, "-");
            if (sn) pDst(sn);

            if (s) {
                SW_PAIR p1 = { 10, 100 }, p2 = { 20, 200 }, p3 = { 30, 300 }, out = { 0, 0 };
                emit_int_fn("dsa.ins.0", pIns(s, 0x7FFFFFFF, &p1), GLE_SENTINEL, "-");
                emit_int_fn("dsa.ins.1", pIns(s, 0x7FFFFFFF, &p2), GLE_SENTINEL, "-");
                emit_int_fn("dsa.ins.front", pIns(s, 0, &p3), GLE_SENTINEL, "-");
                emit_int_fn("dsa.ins.neg", pIns(s, -1, &p1), GLE_SENTINEL, "-");

                BOOL ok = pGet(s, 0, &out);
                snprintf(ex, sizeof(ex), "%d,%d", out.a, out.b);
                emit_bool_fn("dsa.get.0", ok, GLE_SENTINEL, ex);

                ok = pGet(s, 2, &out);
                snprintf(ex, sizeof(ex), "%d,%d", out.a, out.b);
                emit_bool_fn("dsa.get.2", ok, GLE_SENTINEL, ex);

                emit_bool_fn("dsa.get.oob", pGet(s, 99, &out), GLE_SENTINEL, "-");
                emit_bool_fn("dsa.get.neg", pGet(s, -1, &out), GLE_SENTINEL, "-");

                SW_PAIR *pp = (SW_PAIR *)pGetP(s, 1);
                snprintf(ex, sizeof(ex), "%d,%d", pp ? pp->a : -1, pp ? pp->b : -1);
                emit_ptr_fn("dsa.getptr.1", pp, GLE_SENTINEL, ex);
                emit_ptr_fn("dsa.getptr.oob", pGetP(s, 99), GLE_SENTINEL, "-");

                SW_PAIR p4 = { 44, 444 };
                emit_bool_fn("dsa.set.valid", pSet(s, 1, &p4), GLE_SENTINEL, "-");
                pGet(s, 1, &out);
                snprintf(ex, sizeof(ex), "%d,%d", out.a, out.b);
                emit("dsa.set.verify", "ok", "-", ex);
                emit_bool_fn("dsa.set.neg", pSet(s, -1, &p4), GLE_SENTINEL, "-");

                emit_bool_fn("dsa.del.1", pDel(s, 1), GLE_SENTINEL, "-");
                pGet(s, 1, &out);
                snprintf(ex, sizeof(ex), "%d,%d", out.a, out.b);
                emit("dsa.del.after", "ok", "-", ex);
                emit_bool_fn("dsa.del.oob", pDel(s, 99), GLE_SENTINEL, "-");
                emit_bool_fn("dsa.del.neg", pDel(s, -1), GLE_SENTINEL, "-");

                emit_bool_fn("dsa.delall.valid", pDelA(s), GLE_SENTINEL, "-");
                emit_bool_fn("dsa.delall.get0", pGet(s, 0, &out), GLE_SENTINEL, "-");
                emit_bool_fn("dsa.destroy.valid", pDst(s), GLE_SENTINEL, "-");
            }
            SW_PAIR dummy = { 1, 2 };
            TRY_BOOL("dsa.destroy.null", pDst(NULL));
            TRY_INT("dsa.ins.null", pIns(NULL, 0, &dummy));
            TRY_BOOL("dsa.get.null", pGet(NULL, 0, &dummy));
            TRY_BOOL("dsa.set.null", pSet(NULL, 0, &dummy));
            TRY_BOOL("dsa.del.null", pDel(NULL, 0));
            TRY_BOOL("dsa.delall.null", pDelA(NULL));
        }
    }

    /* 3D. ComCtl32 ImageList_* */
    {
        typedef HANDLE   (WINAPI *fn_ILCr)(int, int, UINT, int, int);
        typedef int      (WINAPI *fn_ILAdd)(HANDLE, HBITMAP, HBITMAP);
        typedef int      (WINAPI *fn_ILCnt)(HANDLE);
        typedef BOOL     (WINAPI *fn_ILGetSz)(HANDLE, int *, int *);
        typedef BOOL     (WINAPI *fn_ILSetSz)(HANDLE, int, int);
        typedef COLORREF (WINAPI *fn_ILSetBk)(HANDLE, COLORREF);
        typedef COLORREF (WINAPI *fn_ILGetBk)(HANDLE);
        typedef BOOL     (WINAPI *fn_ILCopy)(HANDLE, int, HANDLE, int, UINT);
        typedef HANDLE   (WINAPI *fn_ILDup)(HANDLE);
        typedef BOOL     (WINAPI *fn_ILRem)(HANDLE, int);
        typedef BOOL     (WINAPI *fn_ILDes)(HANDLE);
        typedef HDC      (WINAPI *fn_CreateCDC)(HDC);
        typedef BOOL     (WINAPI *fn_DeleteDC)(HDC);
        typedef HBITMAP  (WINAPI *fn_CreateDIB)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
        typedef BOOL     (WINAPI *fn_DeleteObj)(HGDIOBJ);

        fn_ILCr    pCr    = (fn_ILCr)gpa(L"comctl32.dll", "ImageList_Create");
        fn_ILAdd   pAdd   = (fn_ILAdd)gpa(L"comctl32.dll", "ImageList_Add");
        fn_ILCnt   pCnt   = (fn_ILCnt)gpa(L"comctl32.dll", "ImageList_GetImageCount");
        fn_ILGetSz pGetSz = (fn_ILGetSz)gpa(L"comctl32.dll", "ImageList_GetIconSize");
        fn_ILSetSz pSetSz = (fn_ILSetSz)gpa(L"comctl32.dll", "ImageList_SetIconSize");
        fn_ILSetBk pSetBk = (fn_ILSetBk)gpa(L"comctl32.dll", "ImageList_SetBkColor");
        fn_ILGetBk pGetBk = (fn_ILGetBk)gpa(L"comctl32.dll", "ImageList_GetBkColor");
        fn_ILCopy  pCopy  = (fn_ILCopy)gpa(L"comctl32.dll", "ImageList_Copy");
        fn_ILDup   pDup   = (fn_ILDup)gpa(L"comctl32.dll", "ImageList_Duplicate");
        fn_ILRem   pRem   = (fn_ILRem)gpa(L"comctl32.dll", "ImageList_Remove");
        fn_ILDes   pDes   = (fn_ILDes)gpa(L"comctl32.dll", "ImageList_Destroy");
        fn_CreateCDC pCDC = (fn_CreateCDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
        fn_DeleteDC  pDDC = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");
        fn_CreateDIB pDIB = (fn_CreateDIB)gpa(L"gdi32.dll", "CreateDIBSection");
        fn_DeleteObj pDO  = (fn_DeleteObj)gpa(L"gdi32.dll", "DeleteObject");

        if (pCr && pAdd && pCnt && pGetSz && pSetSz && pSetBk && pGetBk && pCopy && pDup && pRem && pDes) {
            HANDLE himl = pCr(16, 16, 0x0020u | 0x0001u /* ILC_COLOR32|ILC_MASK */, 4, 4);
            emit_ptr_fn("iml.create.16x16", himl, GLE_SENTINEL, "-");
            HANDLE h0 = pCr(0, 0, 0x0020u, 4, 4);
            emit_ptr_fn("iml.create.0x0", h0, GLE_SENTINEL, "-");
            if (h0) pDes(h0);
            HANDLE hn = pCr(-16, 16, 0x0020u, 4, 4);
            emit_ptr_fn("iml.create.neg", hn, GLE_SENTINEL, "-");
            if (hn) pDes(hn);

            if (himl) {
                emit_int_fn("iml.count.init", pCnt(himl), GLE_SENTINEL, "-");
                int cx = -1, cy = -1;
                BOOL ok = pGetSz(himl, &cx, &cy);
                snprintf(ex, sizeof(ex), "%dx%d", cx, cy);
                emit_bool_fn("iml.getsz.init", ok, GLE_SENTINEL, ex);

                emit_u32_fn("iml.getbk.init", pGetBk(himl), GLE_SENTINEL, "-");
                emit_u32_fn("iml.setbk.red", pSetBk(himl, 0x000000FFu), GLE_SENTINEL, "-");
                emit_u32_fn("iml.getbk.after", pGetBk(himl), GLE_SENTINEL, "-");
                emit_u32_fn("iml.setbk.none", pSetBk(himl, 0xFFFFFFFFu /* CLR_NONE */), GLE_SENTINEL, "-");
                emit_u32_fn("iml.getbk.none", pGetBk(himl), GLE_SENTINEL, "-");

                if (pCDC && pDDC && pDIB && pDO) {
                    BITMAPINFO bmi;
                    memset(&bmi, 0, sizeof(bmi));
                    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    bmi.bmiHeader.biWidth = 32; /* 2 images of 16x16 */
                    bmi.bmiHeader.biHeight = -16;
                    bmi.bmiHeader.biPlanes = 1;
                    bmi.bmiHeader.biBitCount = 32;
                    HDC dc = pCDC(NULL);
                    void *bits = NULL;
                    HBITMAP bm = pDIB(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
                    if (bm) {
                        if (bits) memset(bits, 0x7F, 32 * 16 * 4);
                        emit_int_fn("iml.add.two", pAdd(himl, bm, NULL), GLE_SENTINEL, "-");
                        emit_int_fn("iml.count.after_add", pCnt(himl), GLE_SENTINEL, "-");
                        pDO(bm);
                    }
                    if (dc) pDDC(dc);
                }

                emit_int_fn("iml.add.null_bm", pAdd(himl, NULL, NULL), GLE_SENTINEL, "-");
                emit_bool_fn("iml.copy.move", pCopy(himl, 0, himl, 1, 0 /* ILCF_MOVE */), GLE_SENTINEL, "-");
                emit_bool_fn("iml.copy.swap", pCopy(himl, 0, himl, 1, 1 /* ILCF_SWAP */), GLE_SENTINEL, "-");
                emit_bool_fn("iml.copy.oob", pCopy(himl, 0, himl, 99, 0), GLE_SENTINEL, "-");

                HANDLE hdup = pDup(himl);
                snprintf(ex, sizeof(ex), "cnt=%d", hdup ? pCnt(hdup) : -1);
                emit_ptr_fn("iml.dup.valid", hdup, GLE_SENTINEL, ex);
                if (hdup) emit_bool_fn("iml.dup.destroy", pDes(hdup), GLE_SENTINEL, "-");

                emit_bool_fn("iml.rem.0", pRem(himl, 0), GLE_SENTINEL, "-");
                emit_int_fn("iml.count.after_rem0", pCnt(himl), GLE_SENTINEL, "-");
                emit_bool_fn("iml.rem.oob", pRem(himl, 99), GLE_SENTINEL, "-");
                emit_bool_fn("iml.rem.all", pRem(himl, -1), GLE_SENTINEL, "-");
                emit_int_fn("iml.count.after_remall", pCnt(himl), GLE_SENTINEL, "-");

                emit_bool_fn("iml.setsz.32x24", pSetSz(himl, 32, 24), GLE_SENTINEL, "-");
                cx = -1; cy = -1;
                pGetSz(himl, &cx, &cy);
                snprintf(ex, sizeof(ex), "%dx%d", cx, cy);
                emit("iml.getsz.after", "ok", "-", ex);
                emit_bool_fn("iml.setsz.zero", pSetSz(himl, 0, 16), GLE_SENTINEL, "-");

                emit_bool_fn("iml.destroy.valid", pDes(himl), GLE_SENTINEL, "-");
            }
            TRY_INT("iml.count.null", pCnt(NULL));
            TRY_BOOL("iml.getsz.null", pGetSz(NULL, NULL, NULL));
            TRY_U32("iml.getbk.null", pGetBk(NULL));
            TRY_PTR("iml.dup.null", pDup(NULL));
            TRY_BOOL("iml.rem.null", pRem(NULL, 0));
            TRY_BOOL("iml.destroy.null", pDes(NULL));
        }
    }
}

/* =========================================================================
 * Section 4: OLE Automation Extra
 * ========================================================================= */
static void probe_sec4_oleaut_extra(void)
{
    typedef INT     (WINAPI *fn_St2Vt)(LPSYSTEMTIME, double *);
    typedef INT     (WINAPI *fn_Vt2St)(double, LPSYSTEMTIME);
    typedef WCHAR * (WINAPI *fn_SysAlloc)(const WCHAR *);
    typedef WCHAR * (WINAPI *fn_SysAllocLen)(const WCHAR *, UINT);
    typedef UINT    (WINAPI *fn_SysLen)(WCHAR *);
    typedef void    (WINAPI *fn_SysFree)(WCHAR *);
    typedef HRESULT (WINAPI *fn_VecFromBstr)(WCHAR *, SW_SAFEARRAY **);
    typedef HRESULT (WINAPI *fn_BstrFromVec)(SW_SAFEARRAY *, WCHAR **);
    typedef SW_SAFEARRAY *(WINAPI *fn_SaCreate)(WORD, UINT, SW_SAFEARRAYBOUND *);
    typedef HRESULT (WINAPI *fn_SaDestroy)(SW_SAFEARRAY *);
    typedef HRESULT (WINAPI *fn_VarTok)(LPWSTR, LPBYTE, int, int, int, LCID, int *);
    typedef HRESULT (WINAPI *fn_VarFmtTok)(SW_VARIANT *, LPWSTR, LPBYTE, ULONG, WCHAR **, LCID);
    typedef HRESULT (WINAPI *fn_VarFmtNum)(SW_VARIANT *, int, int, int, int, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *fn_VarFmtDt)(SW_VARIANT *, int, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *fn_VarFmt)(SW_VARIANT *, LPWSTR, int, int, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *fn_CreateTL2)(int, LPCWSTR, void **);
    typedef HRESULT (WINAPI *fn_LoadTL)(LPCWSTR, int, void **);

    fn_St2Vt       pSt2Vt  = (fn_St2Vt)gpa(L"oleaut32.dll", "SystemTimeToVariantTime");
    fn_Vt2St       pVt2St  = (fn_Vt2St)gpa(L"oleaut32.dll", "VariantTimeToSystemTime");
    fn_SysAlloc    pSAlloc = (fn_SysAlloc)gpa(L"oleaut32.dll", "SysAllocString");
    fn_SysAllocLen pSALen  = (fn_SysAllocLen)gpa(L"oleaut32.dll", "SysAllocStringLen");
    fn_SysLen      pSLen   = (fn_SysLen)gpa(L"oleaut32.dll", "SysStringLen");
    fn_SysFree     pSFree  = (fn_SysFree)gpa(L"oleaut32.dll", "SysFreeString");
    fn_VecFromBstr pVFromB = (fn_VecFromBstr)gpa(L"oleaut32.dll", "VectorFromBstr");
    fn_BstrFromVec pBFromV = (fn_BstrFromVec)gpa(L"oleaut32.dll", "BstrFromVector");
    fn_SaCreate    pSaCr   = (fn_SaCreate)gpa(L"oleaut32.dll", "SafeArrayCreate");
    fn_SaDestroy   pSaDes  = (fn_SaDestroy)gpa(L"oleaut32.dll", "SafeArrayDestroy");
    fn_VarTok      pVTok   = (fn_VarTok)gpa(L"oleaut32.dll", "VarTokenizeFormatString");
    fn_VarFmtTok   pVFTok  = (fn_VarFmtTok)gpa(L"oleaut32.dll", "VarFormatFromTokens");
    fn_VarFmtNum   pVFNum  = (fn_VarFmtNum)gpa(L"oleaut32.dll", "VarFormatNumber");
    fn_VarFmtNum   pVFPct  = (fn_VarFmtNum)gpa(L"oleaut32.dll", "VarFormatPercent");
    fn_VarFmtNum   pVFCur  = (fn_VarFmtNum)gpa(L"oleaut32.dll", "VarFormatCurrency");
    fn_VarFmtDt    pVFDt   = (fn_VarFmtDt)gpa(L"oleaut32.dll", "VarFormatDateTime");
    fn_VarFmt      pVFmt   = (fn_VarFmt)gpa(L"oleaut32.dll", "VarFormat");
    fn_CreateTL2   pCrTL2  = (fn_CreateTL2)gpa(L"oleaut32.dll", "CreateTypeLib2");
    fn_LoadTL      pLdTL   = (fn_LoadTL)gpa(L"oleaut32.dll", "LoadTypeLibEx");

    char ex[192], sb[128];
    HRESULT hr;

    /* 4A. SystemTimeToVariantTime / VariantTimeToSystemTime */
    if (pSt2Vt && pVt2St) {
        static const struct { const char *id; WORD y, m, d, H, M, S; } dates[] = {
            { "epoch_1899",  1899, 12, 30,  0,  0,  0 },
            { "1900_01_01",  1900,  1,  1,  0,  0,  0 },
            { "1899_12_29",  1899, 12, 29, 12,  0,  0 },
            { "1899_12_30n", 1899, 12, 30, 12,  0,  0 },
            { "leap_2000",   2000,  2, 29,  6, 30,  0 },
            { "leap_2024",   2024,  2, 29, 18, 15, 30 },
            { "neg_1800",    1800,  6, 15,  0,  0,  0 },
            { "min_100",      100,  1,  1,  0,  0,  0 },
            { "max_9999",    9999, 12, 31, 23, 59, 59 },
            { "bad_m13",     2024, 13,  1,  0,  0,  0 },
            { "bad_m0",      2024,  0,  1,  0,  0,  0 },
            { "bad_d0",      2024,  1,  0,  0,  0,  0 },
            { "bad_leap1900",1900,  2, 29,  0,  0,  0 },
            { "bad_leap2023",2023,  2, 29,  0,  0,  0 },
            { "bad_apr31",   2024,  4, 31,  0,  0,  0 },
            { "bad_m60",     2024,  1,  1,  0, 60,  0 },
            { "bad_s60",     2024,  1,  1,  0,  0, 60 },
            { "bad_h24",     2024,  1,  1, 24,  0,  0 },
            { "bad_y99",       99,  1,  1,  0,  0,  0 },
        };
        for (size_t i = 0; i < CNT(dates); i++) {
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            st.wYear = dates[i].y; st.wMonth = dates[i].m; st.wDay = dates[i].d;
            st.wHour = dates[i].H; st.wMinute = dates[i].M; st.wSecond = dates[i].S;
            double vt = -99999.0;
            INT ok = pSt2Vt(&st, &vt);
            char key[64];
            snprintf(key, sizeof(key), "oa.st2vt.%s", dates[i].id);
            if (ok) {
                snprintf(ex, sizeof(ex), "q6=%lld", q1e6(vt));
                emit_int_fn(key, ok, GLE_SENTINEL, ex);
            } else {
                emit_int_fn(key, ok, GLE_SENTINEL, "-");
            }
        }
        SYSTEMTIME st0; memset(&st0, 0, sizeof(st0)); st0.wYear = 2024; st0.wMonth = 1; st0.wDay = 1;
        double vt_d = 0.0;
        TRY_INT("oa.st2vt.null_st", pSt2Vt(NULL, &vt_d));
        TRY_INT("oa.st2vt.null_vt", pSt2Vt(&st0, NULL));

        static const struct { const char *id; double vt; } vts[] = {
            { "zero",     0.0 },
            { "one",      1.0 },
            { "two",      2.0 },
            { "neg0_5",  -0.5 },
            { "neg1_5",  -1.5 },
            { "neg2_25", -2.25 },
            { "leap2000", 36585.25 },
            { "leap2024", 45351.75 },
            { "min_ok",  -657434.0 },
            { "too_low", -657435.0 },
            { "too_high", 2958466.0 },
        };
        for (size_t i = 0; i < CNT(vts); i++) {
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            INT ok = pVt2St(vts[i].vt, &st);
            char key[64];
            snprintf(key, sizeof(key), "oa.vt2st.%s", vts[i].id);
            if (ok) {
                snprintf(ex, sizeof(ex), "%04u-%02u-%02uT%02u:%02u:%02u_dow=%u",
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wDayOfWeek);
                emit_int_fn(key, ok, GLE_SENTINEL, ex);
            } else {
                emit_int_fn(key, ok, GLE_SENTINEL, "-");
            }
        }
        TRY_INT("oa.vt2st.null_st", pVt2St(2.0, NULL));
    }

    /* 4B. VectorFromBstr / BstrFromVector */
    if (pVFromB && pBFromV && pSAlloc && pSALen && pSLen && pSFree && pSaCr && pSaDes) {
        WCHAR *b1 = pSAlloc(L"Hello23");
        SW_SAFEARRAY *psa = NULL;
        hr = pVFromB(b1, &psa);
        snprintf(ex, sizeof(ex), "sa=%s,dims=%u,cb=%lu,len=%lu",
                 psa ? "NONNULL" : "NULL", psa ? (unsigned)psa->cDims : 0u,
                 psa ? (unsigned long)psa->cbElements : 0ul,
                 psa ? (unsigned long)psa->rgsabound[0].cElements : 0ul);
        emit_hr("oa.vec.from_bstr", hr, ex);
        if (SUCCEEDED(hr) && psa) {
            WCHAR *b2 = NULL;
            hr = pBFromV(psa, &b2);
            esc_wstr(b2 ? b2 : L"", b2 ? pSLen(b2) : 0, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "len=%u,s=%s", b2 ? pSLen(b2) : 0u, sb);
            emit_hr("oa.vec.to_bstr", hr, ex);
            if (b2) pSFree(b2);
            pSaDes(psa);
        }
        if (b1) pSFree(b1);

        /* Empty BSTR */
        WCHAR *bemp = pSALen(L"", 0);
        psa = NULL;
        hr = pVFromB(bemp, &psa);
        snprintf(ex, sizeof(ex), "sa=%s,len=%lu", psa ? "NONNULL" : "NULL",
                 psa ? (unsigned long)psa->rgsabound[0].cElements : 0ul);
        emit_hr("oa.vec.from_empty", hr, ex);
        if (psa) {
            WCHAR *b2 = NULL;
            hr = pBFromV(psa, &b2);
            snprintf(ex, sizeof(ex), "b=%s,len=%u", b2 ? "NONNULL" : "NULL", b2 ? pSLen(b2) : 0u);
            emit_hr("oa.vec.to_empty", hr, ex);
            if (b2) pSFree(b2);
            pSaDes(psa);
        }
        if (bemp) pSFree(bemp);

        /* NULL BSTR */
        psa = NULL;
        hr = pVFromB(NULL, &psa);
        emit_hr("oa.vec.from_null", hr, psa ? "NONNULL" : "NULL");
        if (psa) pSaDes(psa);

        /* NULL output / NULL input */
        TRY_HR("oa.vec.from_null_out", pVFromB(NULL, NULL));
        WCHAR *bout = NULL;
        TRY_HR("oa.vec.to_null_sa", pBFromV(NULL, &bout));
        if (bout) pSFree(bout);

        /* Wrong SafeArray element type (VT_I4 instead of VT_UI1) */
        SW_SAFEARRAYBOUND bnd = { 4, 0 };
        SW_SAFEARRAY *sa_i4 = pSaCr(3 /* VT_I4 */, 1, &bnd);
        if (sa_i4) {
            bout = NULL;
            hr = pBFromV(sa_i4, &bout);
            emit_hr("oa.vec.wrong_vt_i4", hr, bout ? "NONNULL" : "NULL");
            if (bout) pSFree(bout);
            TRY_HR("oa.vec.to_null_out", pBFromV(sa_i4, NULL));
            pSaDes(sa_i4);
        }

        /* 2D UI1 SafeArray -> must fail */
        SW_SAFEARRAYBOUND bnd2[2] = { { 2, 0 }, { 2, 0 } };
        SW_SAFEARRAY *sa_2d = pSaCr(17 /* VT_UI1 */, 2, bnd2);
        if (sa_2d) {
            bout = NULL;
            hr = pBFromV(sa_2d, &bout);
            emit_hr("oa.vec.wrong_2d", hr, bout ? "NONNULL" : "NULL");
            if (bout) pSFree(bout);
            pSaDes(sa_2d);
        }
    }

    /* 4C. VarTokenizeFormatString + VarFormatFromTokens (explicit LCID=0x0409) & VarFormat* */
    if (pVTok && pVFTok && pSFree && pSLen) {
        const LCID EN_US = 0x0409u;
        BYTE tok[256];
        int actual = 0;

        /* Explicit en-US number format via tokens */
        WCHAR fmt1[] = L"#,##0.00";
        memset(tok, 0, sizeof(tok));
        hr = pVTok(fmt1, tok, sizeof(tok), 0, 0, EN_US, &actual);
        snprintf(ex, sizeof(ex), "act_gt0=%d", actual > 0 ? 1 : 0);
        emit_hr("oa.vtok.num", hr, ex);
        if (SUCCEEDED(hr)) {
            SW_VARIANT v; memset(&v, 0, sizeof(v));
            v.vt = 5 /* VT_R8 */; v.u.dblVal = 12345.678;
            WCHAR *out = NULL;
            hr = pVFTok(&v, fmt1, tok, 0, &out, EN_US);
            esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
            emit_hr("oa.vftok.num_pos", hr, sb);
            if (out) pSFree(out);

            v.u.dblVal = -0.5;
            out = NULL;
            hr = pVFTok(&v, fmt1, tok, 0, &out, EN_US);
            esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
            emit_hr("oa.vftok.num_neg", hr, sb);
            if (out) pSFree(out);
        }

        /* Explicit en-US percent format via tokens */
        WCHAR fmt2[] = L"0.0%";
        memset(tok, 0, sizeof(tok)); actual = 0;
        hr = pVTok(fmt2, tok, sizeof(tok), 0, 0, EN_US, &actual);
        emit_hr("oa.vtok.pct", hr, "-");
        if (SUCCEEDED(hr)) {
            SW_VARIANT v; memset(&v, 0, sizeof(v));
            v.vt = 5; v.u.dblVal = 0.256;
            WCHAR *out = NULL;
            hr = pVFTok(&v, fmt2, tok, 0, &out, EN_US);
            esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
            emit_hr("oa.vftok.pct", hr, sb);
            if (out) pSFree(out);
        }

        /* Explicit en-US date format via tokens */
        WCHAR fmt3[] = L"yyyy-mm-dd hh:nn:ss";
        memset(tok, 0, sizeof(tok)); actual = 0;
        hr = pVTok(fmt3, tok, sizeof(tok), 0, 0, EN_US, &actual);
        emit_hr("oa.vtok.date", hr, "-");
        if (SUCCEEDED(hr)) {
            SW_VARIANT v; memset(&v, 0, sizeof(v));
            v.vt = 7 /* VT_DATE */; v.u.dblVal = 36585.25; /* 2000-02-29 06:00:00 */
            WCHAR *out = NULL;
            hr = pVFTok(&v, fmt3, tok, 0, &out, EN_US);
            esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
            emit_hr("oa.vftok.date", hr, sb);
            if (out) pSFree(out);
        }

        /* Explicit currency format via tokens */
        WCHAR fmt4[] = L"$#,##0.00;($#,##0.00)";
        memset(tok, 0, sizeof(tok)); actual = 0;
        hr = pVTok(fmt4, tok, sizeof(tok), 0, 0, EN_US, &actual);
        emit_hr("oa.vtok.cur", hr, "-");
        if (SUCCEEDED(hr)) {
            SW_VARIANT v; memset(&v, 0, sizeof(v));
            v.vt = 5; v.u.dblVal = -1234.5;
            WCHAR *out = NULL;
            hr = pVFTok(&v, fmt4, tok, 0, &out, EN_US);
            esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
            emit_hr("oa.vftok.cur_neg", hr, sb);
            if (out) pSFree(out);
        }

        /* Negative token probes */
        emit_hr("oa.vtok.tiny_buf", pVTok(fmt1, tok, 2, 0, 0, EN_US, &actual), "-");
        TRY_HR("oa.vftok.null_out", pVFTok(NULL, fmt1, tok, 0, NULL, EN_US));
    }

    /* VarFormatNumber / Percent / Currency / DateTime / VarFormat (check hr + non-empty/locale-safe shapes) */
    if (pVFNum && pVFPct && pVFCur && pVFDt && pVFmt && pSFree && pSLen) {
        SW_VARIANT v; memset(&v, 0, sizeof(v));
        v.vt = 3 /* VT_I4 */; v.u.lVal = 42;
        WCHAR *out = NULL;
        hr = pVFNum(&v, 0, -1, 0, 0, 0, &out);
        esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
        emit_hr("oa.vfnum.int42", hr, sb);
        if (out) pSFree(out);

        v.vt = 5; v.u.dblVal = -12.5;
        out = NULL;
        hr = pVFNum(&v, 0, -1, -1 /* parens */, 0, 0, &out);
        snprintf(ex, sizeof(ex), "has_paren=%d", (out && wcschr(out, L'(')) ? 1 : 0);
        emit_hr("oa.vfnum.parens", hr, ex);
        if (out) pSFree(out);

        v.vt = 5; v.u.dblVal = 0.5;
        out = NULL;
        hr = pVFPct(&v, 0, -1, 0, 0, 0, &out);
        snprintf(ex, sizeof(ex), "has_pct=%d,has_50=%d", (out && wcschr(out, L'%')) ? 1 : 0, (out && wcsstr(out, L"50")) ? 1 : 0);
        emit_hr("oa.vfpct.half", hr, ex);
        if (out) pSFree(out);

        v.vt = 3; v.u.lVal = 10;
        out = NULL;
        hr = pVFCur(&v, 0, -1, 0, 0, 0, &out);
        snprintf(ex, sizeof(ex), "has_10=%d", (out && wcsstr(out, L"10")) ? 1 : 0);
        emit_hr("oa.vfcur.ten", hr, ex);
        if (out) pSFree(out);

        v.vt = 7 /* VT_DATE */; v.u.dblVal = 36585.5; /* 2000-02-29 12:00 */
        out = NULL;
        hr = pVFDt(&v, 0 /* vbGeneralDate */, 0, &out);
        snprintf(ex, sizeof(ex), "len_gt0=%d", (out && pSLen(out) > 0) ? 1 : 0);
        emit_hr("oa.vfdt.gen", hr, ex);
        if (out) pSFree(out);

        out = NULL;
        hr = pVFDt(&v, 99 /* bad named format */, 0, &out);
        emit_hr("oa.vfdt.bad_fmt", hr, out ? "NONNULL" : "NULL");
        if (out) pSFree(out);

        WCHAR fmt_iso[] = L"yyyy-mm-dd";
        out = NULL;
        hr = pVFmt(&v, fmt_iso, 0, 0, 0, &out);
        esc_wstr(out ? out : L"", out ? pSLen(out) : 0, sb, sizeof(sb));
        emit_hr("oa.vfmt.iso_date", hr, sb);
        if (out) pSFree(out);

        v.vt = 0 /* VT_EMPTY */;
        out = NULL;
        hr = pVFNum(&v, 0, -1, 0, 0, 0, &out);
        emit_hr("oa.vfnum.empty", hr, out ? (pSLen(out) == 0 ? "empty" : "nonempty") : "NULL");
        if (out) pSFree(out);

        TRY_HR("oa.vfnum.null_in", pVFNum(NULL, 2, -1, 0, 0, 0, &out));
        TRY_HR("oa.vfnum.null_out", pVFNum(&v, 2, -1, 0, 0, 0, NULL));
        TRY_HR("oa.vfmt.null_out", pVFmt(&v, fmt_iso, 0, 0, 0, NULL));
    }

    /* 4D. CreateTypeLib2 / LoadTypeLibEx roundtrip (REGKIND_NONE = 2) */
    if (pCrTL2 && pLdTL && pSFree) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_CTI)(void *, LPWSTR, int, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetName)(void *, LPWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetVer)(void *, WORD, WORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetGuid)(void *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SaveAll)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_LayOut)(void *);
        typedef UINT    (STDMETHODCALLTYPE *fn_GetCnt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetAttr)(void *, SW_TLIBATTR **);
        typedef void    (STDMETHODCALLTYPE *fn_RelAttr)(void *, SW_TLIBATTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetDoc)(void *, int, WCHAR **, WCHAR **, DWORD *, WCHAR **);

        WCHAR tlb_path[MAX_PATH], tlb_miss[MAX_PATH];
        swprintf(tlb_path, MAX_PATH, L"%s\\sw23_test.tlb", g_tmpdir_w);
        swprintf(tlb_miss, MAX_PATH, L"%s\\sw23_missing.tlb", g_tmpdir_w);

        void *pctl = NULL;
        int sysk = (sizeof(void *) == 8) ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */;
        hr = pCrTL2(sysk, tlb_path, &pctl);
        emit_hr("oa.tlb.create", hr, pctl ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pctl) {
            WCHAR lib_nm[] = L"Sw23TypeLib", ti_nm[] = L"ISw23Disp";
            emit_hr("oa.tlb.setname", COM_FN(fn_SetName, pctl, 4)(pctl, lib_nm), "-");
            emit_hr("oa.tlb.setver", COM_FN(fn_SetVer, pctl, 5)(pctl, 2, 7), "-");
            emit_hr("oa.tlb.setguid", COM_FN(fn_SetGuid, pctl, 6)(pctl, &SW_TLB_GUID), "-");

            void *pcti = NULL;
            hr = COM_FN(fn_CTI, pctl, 3)(pctl, ti_nm, 3 /* TKIND_INTERFACE */, &pcti);
            emit_hr("oa.tlb.create_ti", hr, pcti ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && pcti) {
                emit_hr("oa.tlb.ti_guid", COM_FN(fn_SetGuid, pcti, 3)(pcti, &SW_TI_GUID), "-");
                emit_hr("oa.tlb.ti_layout", COM_FN(fn_LayOut, pcti, 25)(pcti), "-");
                com_release(pcti);
            }
            hr = COM_FN(fn_SaveAll, pctl, 12)(pctl);
            snprintf(ex, sizeof(ex), "exists=%d", file_exists_w(tlb_path));
            emit_hr("oa.tlb.save", hr, ex);
            com_release(pctl);

            /* Reload via LoadTypeLibEx(REGKIND_NONE = 2) */
            void *ptl = NULL;
            hr = pLdTL(tlb_path, 2 /* REGKIND_NONE */, &ptl);
            emit_hr("oa.tlb.load", hr, ptl ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && ptl) {
                UINT cnt = COM_FN(fn_GetCnt, ptl, 3)(ptl);
                emit_u32_fn("oa.tlb.ti_count", cnt, GLE_SENTINEL, "-");

                SW_TLIBATTR *la = NULL;
                hr = COM_FN(fn_GetAttr, ptl, 7)(ptl, &la);
                if (SUCCEEDED(hr) && la) {
                    int g_eq = (memcmp(&la->guid, &SW_TLB_GUID, sizeof(GUID)) == 0) ? 1 : 0;
                    snprintf(ex, sizeof(ex), "v=%u.%u,sys=%d,geq=%d",
                             (unsigned)la->wMajorVerNum, (unsigned)la->wMinorVerNum, la->syskind, g_eq);
                    emit_hr("oa.tlb.attr", hr, ex);
                    COM_FN(fn_RelAttr, ptl, 12)(ptl, la);
                } else {
                    emit_hr("oa.tlb.attr", hr, "-");
                }

                WCHAR *dnm = NULL;
                hr = COM_FN(fn_GetDoc, ptl, 9)(ptl, -1, &dnm, NULL, NULL, NULL);
                esc_wstr(dnm ? dnm : L"", dnm ? wcslen(dnm) : 0, sb, sizeof(sb));
                emit_hr("oa.tlb.doc_lib", hr, sb);
                if (dnm) pSFree(dnm);

                dnm = NULL;
                hr = COM_FN(fn_GetDoc, ptl, 9)(ptl, 0, &dnm, NULL, NULL, NULL);
                esc_wstr(dnm ? dnm : L"", dnm ? wcslen(dnm) : 0, sb, sizeof(sb));
                emit_hr("oa.tlb.doc_ti0", hr, sb);
                if (dnm) pSFree(dnm);

                com_release(ptl);
            }
            DeleteFileW(tlb_path);
        }

        void *ptl_m = NULL;
        hr = pLdTL(tlb_miss, 2, &ptl_m);
        emit_hr("oa.tlb.load_missing", hr, ptl_m ? "NONNULL" : "NULL");
        if (ptl_m) com_release(ptl_m);
        TRY_HR("oa.tlb.load_null", pLdTL(NULL, 2, &ptl_m));
        TRY_HR("oa.tlb.create_bad_sys", pCrTL2(99, tlb_path, &pctl));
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

    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    fn_CoInitEx pCoInit = (fn_CoInitEx)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUnin = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    HRESULT hr_co = pCoInit ? pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */) : E_FAIL;

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_shell_pathcch();
    probe_sec2_theme_dwm_msimg_acc();
    probe_sec3_comdlg_spool_comctl();
    probe_sec4_oleaut_extra();

    rmtree_w(g_tmpdir_w);
    if (SUCCEEDED(hr_co) && pCoUnin) pCoUnin();
    fflush(stdout);
    return 0;
}
