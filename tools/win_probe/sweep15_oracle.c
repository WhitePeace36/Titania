/*
 * sweep15_oracle.c - Sweep Pack 15: Shell Parsing, OLE Streams & GUIDs, ComCtl32 Helpers
 *
 * Covers 6 deterministic, CI-safe Windows 11 10.0.26100 matrices:
 *   1. CommandLineToArgvW (shell32.dll): full backslash/quote/argv[0] grammar
 *   2. Shell String & File Helpers (shlwapi.dll, shell32.dll):
 *      StrCmpLogicalW, StrFormatByteSizeW/64A/Ex, SHGetFileInfoW, AssocQueryStringW
 *   3. OLE GUID & Memory Helpers (ole32.dll):
 *      CLSIDFromString, IIDFromString, StringFromGUID2, StringFromCLSID/IID,
 *      CoTaskMemAlloc/Realloc/Free, CoCreateGuid
 *   4. OLE Streams & HGlobal (ole32.dll):
 *      CreateStreamOnHGlobal, GetHGlobalFromStream, full IStream method matrix
 *   5. ComCtl32 ImageList (comctl32.dll):
 *      InitCommonControlsEx, ImageList_Create/Destroy/Count/IconSize/BkColor/
 *      Add/Replace/Copy/Duplicate/Remove/Merge
 *   6. ComCtl32 DPA & DSA (comctl32.dll):
 *      DPA_Create/Ex/Insert/Get/Set/Delete/DeleteAll/Sort/Search/Clone/Destroy,
 *      DSA_Create/Insert/Get/GetPtr/Set/Delete/DeleteAll/Clone/Destroy
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC (cl /O2 /std:c11)
 * and MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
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
#define FILL_BYTE    0xA5u
#define FILL_WCHAR   0xA5A5u
#define SENT_U32     0xDEADBEEFu
#define SENT_I32     (-1234567)

/* =========================================================================
 * Manual ABI types & constants (zero extra headers or import libraries)
 * ========================================================================= */
typedef struct {
    HICON hIcon;
    int   iIcon;
    DWORD dwAttributes;
    WCHAR szDisplayName[MAX_PATH];
    WCHAR szTypeName[80];
} SW_SHFILEINFOW;

typedef struct {
    DWORD dwSize;
    DWORD dwICC;
} SW_INITCOMMONCONTROLSEX;

typedef void *SW_HIMAGELIST;
typedef void *SW_HDPA;
typedef void *SW_HDSA;
typedef int (CALLBACK *SW_PFNDACOMPARE)(void *p1, void *p2, LPARAM lParam);

_Static_assert(sizeof(SW_SHFILEINFOW) == (sizeof(void *) == 8 ? 696u : 692u), "SHFILEINFOW ABI");
_Static_assert(sizeof(SW_INITCOMMONCONTROLSEX) == 8u, "INITCOMMONCONTROLSEX ABI");
_Static_assert(sizeof(STATSTG) == (sizeof(void *) == 8 ? 80u : 72u), "STATSTG ABI");

/* Shell / Shlwapi constants */
#define SW_SHGFI_USEFILEATTRIBUTES 0x00000010u
#define SW_SHGFI_DISPLAYNAME       0x00000200u
#define SW_SHGFI_TYPENAME          0x00000400u
#define SW_SHGFI_ATTRIBUTES        0x00000800u

#define SW_SFBS_ROUND              0x00000001u
#define SW_SFBS_TRUNCATE           0x00000002u

#define SW_ASSOCF_NONE             0x00000000u
#define SW_ASSOCSTR_COMMAND        1u
#define SW_ASSOCSTR_EXECUTABLE     2u
#define SW_ASSOCSTR_FRIENDLYDOC    3u
#define SW_ASSOCSTR_CONTENTTYPE    14u
#define SW_ASSOCSTR_PROGID         20u

/* ComCtl32 constants */
#define SW_ICC_LISTVIEW_CLASSES    0x00000001u
#define SW_ICC_TREEVIEW_CLASSES    0x00000002u
#define SW_ICC_BAR_CLASSES         0x00000004u
#define SW_ICC_TAB_CLASSES         0x00000008u
#define SW_ICC_WIN95_CLASSES       0x000000FFu
#define SW_ICC_STANDARD_CLASSES    0x00004000u

#define SW_ILC_MASK                0x00000001u
#define SW_ILC_COLOR               0x00000000u
#define SW_ILC_COLOR8              0x00000008u
#define SW_ILC_COLOR24             0x00000018u
#define SW_ILC_COLOR32             0x00000020u

#define SW_ILCF_MOVE               0x00000000u
#define SW_ILCF_SWAP               0x00000001u

#define SW_CLR_NONE                0xFFFFFFFFu
#define SW_CLR_DEFAULT             0xFF000000u

#define SW_DA_APPEND               0x7FFFFFFF
#define SW_DPAS_SORTED             0x00000001u
#define SW_DPAS_INSERTBEFORE       0x00000002u
#define SW_DPAS_INSERTAFTER        0x00000004u

/* Local IIDs (avoids linking uuid.lib) */
static const GUID SW_IID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static const GUID SW_IID_ISeqStream = {
    0x0C733A30u, 0x2A1Cu, 0x11CEu, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D }
};
static const GUID SW_IID_IStream = {
    0x0000000Cu, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static const GUID SW_IID_Bogus = {
    0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00 }
};

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, privilege drop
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

static void *gpa_ord(const WCHAR *dll, const char *fn, WORD ord)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    if (!m) return NULL;
    void *p = (void *)(uintptr_t)GetProcAddress(m, fn);
    if (!p && ord) p = (void *)(uintptr_t)GetProcAddress(m, (LPCSTR)(uintptr_t)ord);
    return p;
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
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

static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa(L"advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa(L"advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static int buf_mutated(const void *p, size_t n)
{
    const BYTE *b = (const BYTE *)p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != FILL_BYTE) return 1;
    return 0;
}

static size_t safe_wcsnlen(const WCHAR *s, size_t maxn)
{
    size_t i = 0;
    while (i < maxn && s[i] != 0) i++;
    return i;
}

static size_t safe_strnlen(const char *s, size_t maxn)
{
    size_t i = 0;
    while (i < maxn && s[i] != 0) i++;
    return i;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void esc_bytes(const BYTE *src, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!src) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 5 < cap; i++) {
        unsigned c = src[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int k = snprintf(dst + o, cap - o, "\\x%02x", c);
            if (k > 0) o += (size_t)k;
        }
    }
    dst[o] = '\0';
}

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
            int k = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (k > 0) o += (size_t)k;
        }
    }
    dst[o] = '\0';
}

static void fmt_guid(const GUID *g, char *dst, size_t cap)
{
    snprintf(dst, cap, "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             (unsigned long)g->Data1, (unsigned)g->Data2, (unsigned)g->Data3,
             g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
             g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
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

static void emit_hr(const char *key, HRESULT hr, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)hr);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_bool(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

/* =========================================================================
 * Matrix 1: CommandLineToArgvW (shell32.dll)
 * ========================================================================= */
static void probe_sec1_cmdline(void)
{
    typedef LPWSTR *(WINAPI *fn_CTAW)(LPCWSTR, int *);
    fn_CTAW pCTAW = (fn_CTAW)gpa(L"shell32.dll", "CommandLineToArgvW");
    char k[128], ex[512], seg[128];

    static const WCHAR w_unicode[] = {
        L'p', L' ', 0x00E9, 0x4E2D, L' ', 0xD83D, 0xDE00, L' ', L'a', 0x3000, L'b', 0
    };
    static const WCHAR w_ctrl[] = {
        L'p', L' ', L'a', 0x000Bu, L'b', L' ', L'c', 0x000Cu, L'd', 0
    };

    static const struct { const char *name; const WCHAR *cmd; int norm_a0; } cases[] = {
        { "empty",              L"",                                1 },
        { "spaces_only",        L"   ",                             0 },
        { "tabs_only",          L"\t\t",                            0 },
        { "ws_mixed_only",      L"   \t  ",                         0 },
        { "single",             L"prog",                            0 },
        { "two_args",           L"prog arg1",                       0 },
        { "multi_spaces",       L"prog   arg1    arg2   ",          0 },
        { "tabs_sep",           L"prog\targ1\t\targ2\t",            0 },
        { "newlines_sep",       L"prog\narg1\r\narg2\rarg3",        0 },
        { "ctrl_vf",            w_ctrl,                             0 },
        { "quoted_simple",      L"prog \"hello world\"",            0 },
        { "quoted_tabs",        L"prog \"a\tb  c\"",                0 },
        { "quoted_empty",       L"prog \"\"",                       0 },
        { "quoted_two_empty",   L"prog \"\" \"\"",                  0 },
        { "quoted_adjacent",    L"prog \"a\"\"b\"",                 0 },
        { "quoted_partial",     L"prog pre\"mid dle\"suf",          0 },
        { "bs0_quote",          L"prog \"a\"",                      0 },
        { "bs1_quote",          L"prog \\\"a\\\"",                  0 },
        { "bs2_quote",          L"prog \\\\\"a\\\\\"",              0 },
        { "bs3_quote",          L"prog \\\\\\\"a\\\\\\\"",          0 },
        { "bs4_quote",          L"prog \\\\\\\\\"a\\\\\\\\\"",      0 },
        { "bs5_quote",          L"prog \\\\\\\\\\\"a",              0 },
        { "in_q_bs1",           L"prog \"a\\\"b\"",                 0 },
        { "in_q_bs2",           L"prog \"a\\\\\"b",                 0 },
        { "in_q_bs3",           L"prog \"a\\\\\\\"b\"",             0 },
        { "in_q_bs4",           L"prog \"a\\\\\\\\\"b",             0 },
        { "in_q_bs_end1",       L"prog \"abc\\\" def\"",            0 },
        { "in_q_bs_end2",       L"prog \"abc\\\\\" def",            0 },
        { "bs_verbatim_out",    L"prog a\\b\\\\c\\\\\\d\\\\\\\\",   0 },
        { "bs_verbatim_in",     L"prog \"a\\b\\\\c\\\\\\d\"",       0 },
        { "bs_only",            L"prog \\ \\\\ \\\\\\ \\\\\\\\",    0 },
        { "dblq_2_in",          L"prog \"\"\"\"",                   0 },
        { "dblq_3_in",          L"prog \"\"\"\"\"\"",               0 },
        { "dblq_mid",           L"prog \"a\"\"b\"",                 0 },
        { "dblq_triple_mid",    L"prog \"a\"\"\"b\"",               0 },
        { "dblq_quad_mid",      L"prog \"a\"\"\"\"b\"",             0 },
        { "dblq_spaces",        L"prog \"a \"\" b\" c",             0 },
        { "dblq_after_bs",      L"prog \"a\\\"\"b\"",               0 },
        { "unclosed_simple",    L"prog \"unclosed arg",             0 },
        { "unclosed_trail_sp",  L"prog \"unclosed   ",              0 },
        { "unclosed_bs1",       L"prog \"unclosed\\",               0 },
        { "unclosed_bs2",       L"prog \"unclosed\\\\",             0 },
        { "unclosed_only_q",    L"prog \"",                         0 },
        { "unclosed_a0",        L"\"prog arg1",                     0 },
        { "a0_lead_space",      L"   prog arg1",                    0 },
        { "a0_lead_tab",        L"\tprog arg1",                     0 },
        { "a0_lead_sp_quoted",  L"   \"prog name\" arg1",           0 },
        { "a0_quoted_path",     L"\"C:\\dir\\app.exe\" arg1",       0 },
        { "a0_quoted_trail_bs", L"\"C:\\dir\\\" arg1",              0 },
        { "a0_quoted_bs_quote", L"\"a\\\"b\" arg1",                 0 },
        { "a0_quoted_bs2_q",    L"\"a\\\\\"b arg1",                 0 },
        { "a0_quoted_dblq",     L"\"a\"\"b\" arg1",                 0 },
        { "a0_unq_mid_quote",   L"a\"b c\"d arg1",                  0 },
        { "a0_unq_bs_quote",    L"a\\\"b arg1",                     0 },
        { "a0_empty_quotes",    L"\"\" arg1",                       0 },
        { "a0_only_space_q",    L"\" \" arg1",                      0 },
        { "a0_unq_trail_bs",    L"C:\\dir\\ arg1",                  0 },
        { "a0_quoted_nospace",  L"\"prog\"arg1 arg2",               0 },
        { "a0_tab_after_q",     L"\"prog\"\targ1",                  0 },
        { "unicode_and_ideo",   w_unicode,                          0 },
        { "many_args",          L"p 1 2 3 4 5 6 7 8 9 10",          0 },
        { "trail_ws_after_q",   L"prog \"a\"   \t  ",               0 },
        { "mixed_complex",      L"\"C:\\a b\\p.exe\" -f=\"x y\" --k=\\\"v\\\" c\\\\\"d e\"", 0 },
    };

    for (size_t i = 0; i < CNT(cases); i++) {
        snprintf(k, sizeof(k), "cmd.parse.%s", cases[i].name);
        if (!pCTAW) { emit(k, "SKIP", "-", "-"); continue; }
        volatile int argc = SENT_I32;
        volatile DWORD g = 0;
        LPWSTR *volatile argv = NULL;
        probe_try_begin();
            int n = SENT_I32;
            SetLastError(GLE_SENTINEL);
            LPWSTR *r = pCTAW(cases[i].cmd, &n);
            g = GetLastError();
            argc = n;
            argv = r;
        probe_try_end();
        if (_exc) {
            emit_exc(k, _exc_code);
        } else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            if (!argv) {
                snprintf(ex, sizeof(ex), "argc=%d", argc);
                emit(k, "NULL", gb, ex);
            } else {
                size_t o = (size_t)snprintf(ex, sizeof(ex), "argc=%d", argc);
                int show = argc < 12 ? argc : 12;
                for (int j = 0; j < show && o + 8 < sizeof(ex); j++) {
                    if (cases[i].norm_a0 && j == 0) {
                        int ne = (argv[0] && argv[0][0] != 0) ? 1 : 0;
                        o += (size_t)snprintf(ex + o, sizeof(ex) - o, ";a0_ne=%d", ne);
                    } else {
                        size_t sl = argv[j] ? safe_wcsnlen(argv[j], 96) : 0;
                        esc_wstr(argv[j], sl, seg, sizeof(seg));
                        o += (size_t)snprintf(ex + o, sizeof(ex) - o, ";a%d=[%s]", j, seg);
                    }
                }
                LocalFree(argv);
                emit(k, "NONNULL", gb, ex);
            }
        }
        probe_try_done();
    }

    /* NULL argument edge cases */
    static const struct { const char *name; int null_cmd; int null_cnt; } cnulls[] = {
        { "null_cmd",  1, 0 },
        { "null_cnt",  0, 1 },
        { "null_both", 1, 1 }
    };
    for (size_t i = 0; i < CNT(cnulls); i++) {
        snprintf(k, sizeof(k), "cmd.edge.%s", cnulls[i].name);
        if (!pCTAW) { emit(k, "SKIP", "-", "-"); continue; }
        volatile int argc = SENT_I32;
        volatile DWORD g = 0;
        LPWSTR *volatile argv = NULL;
        probe_try_begin();
            int n = SENT_I32;
            SetLastError(GLE_SENTINEL);
            LPWSTR *r = pCTAW(cnulls[i].null_cmd ? NULL : L"prog a",
                              cnulls[i].null_cnt ? NULL : &n);
            g = GetLastError();
            argc = n;
            argv = r;
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            if (argv) LocalFree(argv);
            snprintf(ex, sizeof(ex), "argc=%d", argc);
            emit(k, argv ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }
}

/* =========================================================================
 * Matrix 2: Shell String & File Helpers (shlwapi.dll, shell32.dll)
 * ========================================================================= */
static void probe_sec2_shell_helpers(void)
{
    typedef int       (WINAPI *fn_SCLW)(LPCWSTR, LPCWSTR);
    typedef LPWSTR    (WINAPI *fn_SFBSW)(LONGLONG, LPWSTR, UINT);
    typedef LPSTR     (WINAPI *fn_SFBS64A)(LONGLONG, LPSTR, UINT);
    typedef HRESULT   (WINAPI *fn_SFBSEx)(ULONGLONG, DWORD, LPWSTR, UINT);
    typedef DWORD_PTR (WINAPI *fn_SHGFIW)(LPCWSTR, DWORD, SW_SHFILEINFOW *, UINT, UINT);
    typedef HRESULT   (WINAPI *fn_AQSW)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);

    fn_SCLW   pSCLW   = (fn_SCLW)gpa(L"shlwapi.dll", "StrCmpLogicalW");
    fn_SFBSW  pSFBSW  = (fn_SFBSW)gpa(L"shlwapi.dll", "StrFormatByteSizeW");
    fn_SFBS64A pSFBS64A = (fn_SFBS64A)gpa(L"shlwapi.dll", "StrFormatByteSize64A");
    fn_SFBSEx pSFBSEx = (fn_SFBSEx)gpa(L"shlwapi.dll", "StrFormatByteSizeEx");
    fn_SHGFIW pSHGFIW = (fn_SHGFIW)gpa(L"shell32.dll", "SHGetFileInfoW");
    fn_AQSW   pAQSW   = (fn_AQSW)gpa(L"shlwapi.dll", "AssocQueryStringW");

    char k[128], ex[384], esc[192], esc2[128];

    /* 2a. StrCmpLogicalW */
    static const struct { const char *name; const WCHAR *a; const WCHAR *b; } cmp_cases[] = {
        { "num_2_10",         L"2",  L"10" },
        { "num_10_2",         L"10", L"2" },
        { "num_9_10",         L"9",  L"10" },
        { "num_100_99",       L"100", L"99" },
        { "num_0_1",          L"0",  L"1" },
        { "num_eq",           L"42", L"42" },
        { "lz_01_1",          L"01", L"1" },
        { "lz_1_01",          L"1",  L"01" },
        { "lz_001_01",        L"001", L"01" },
        { "lz_01_001",        L"01", L"001" },
        { "lz_00_0",          L"00", L"0" },
        { "lz_000_00",        L"000", L"00" },
        { "lz_010_10",        L"010", L"10" },
        { "lz_02_10",         L"02", L"10" },
        { "lz_002_010",       L"002", L"010" },
        { "lz_01a_1b",        L"01a", L"1b" },
        { "lz_01b_1a",        L"01b", L"1a" },
        { "mix_a2b_a10b",     L"a2b", L"a10b" },
        { "mix_a10b_a2b",     L"a10b", L"a2b" },
        { "mix_a02b_a2b",     L"a02b", L"a2b" },
        { "mix_f2_f10",       L"file2.txt", L"file10.txt" },
        { "mix_f01_f1",       L"file01.txt", L"file1.txt" },
        { "mix_ver",          L"v1.2.10", L"v1.2.2" },
        { "mix_multi",        L"a1b2", L"a1b10" },
        { "mix_first_wins",   L"a2b100", L"a10b1" },
        { "big_25d_lt",       L"9999999999999999999999999", L"10000000000000000000000000" },
        { "big_25d_inc",      L"1234567890123456789012345", L"1234567890123456789012346" },
        { "big_25d_eq",       L"1234567890123456789012345", L"1234567890123456789012345" },
        { "big_25d_lz",       L"0000000000000000000000001", L"1" },
        { "case_eq",          L"abc", L"ABC" },
        { "case_mix_num",     L"Abc10", L"abc2" },
        { "case_A_b",         L"A", L"b" },
        { "case_B_a",         L"B", L"a" },
        { "empty_empty",      L"", L"" },
        { "empty_a",          L"", L"a" },
        { "a_empty",          L"a", L"" },
        { "prefix",           L"abc", L"abcd" },
        { "sym_sp_dash",      L"a b", L"a-b" },
        { "sym_und_dash",     L"a_b", L"a-b" },
        { "sym_neg_2_10",     L"-2", L"-10" },
        { "sym_dot_num",      L"1.5", L"1.10" },
        { "sym_sp_zero",      L" ", L"0" },
        { "sym_bang_zero",    L"!", L"0" },
        { "sym_digit_alpha",  L"0", L"a" },
        { "null_a",           NULL, L"a" },
        { "null_b",           L"a", NULL },
        { "null_both",        NULL, NULL }
    };
    for (size_t i = 0; i < CNT(cmp_cases); i++) {
        snprintf(k, sizeof(k), "sh.cmplog.%s", cmp_cases[i].name);
        if (!pSCLW) { emit(k, "SKIP", "-", "-"); continue; }
        volatile int r = SENT_I32;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = pSCLW(cmp_cases[i].a, cmp_cases[i].b);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            int sgn = (r < 0) ? -1 : (r > 0 ? 1 : 0);
            snprintf(ex, sizeof(ex), "sgn=%d", sgn);
            emit_int(k, (long long)r, g, ex);
        }
        probe_try_done();
    }

    /* 2b. StrFormatByteSizeW */
    static const struct { const char *name; LONGLONG val; UINT cch; int null_buf; } bsz_cases[] = {
        { "0",        0LL,                     64, 0 },
        { "1",        1LL,                     64, 0 },
        { "512",      512LL,                   64, 0 },
        { "999",      999LL,                   64, 0 },
        { "1000",     1000LL,                  64, 0 },
        { "1023",     1023LL,                  64, 0 },
        { "1024",     1024LL,                  64, 0 },
        { "1025",     1025LL,                  64, 0 },
        { "1536",     1536LL,                  64, 0 },
        { "10240",    10240LL,                 64, 0 },
        { "1m_m1",    1048575LL,               64, 0 },
        { "1m",       1048576LL,               64, 0 },
        { "1_5m",     1572864LL,               64, 0 },
        { "1g",       1073741824LL,            64, 0 },
        { "1t",       1099511627776LL,         64, 0 },
        { "1p",       1125899906842624LL,      64, 0 },
        { "neg1",     -1LL,                    64, 0 },
        { "neg1024",  -1024LL,                 64, 0 },
        { "cch0",     1536LL,                  0,  0 },
        { "cch1",     1536LL,                  1,  0 },
        { "cch4",     1536LL,                  4,  0 },
        { "null_buf", 1536LL,                  64, 1 }
    };
    for (size_t i = 0; i < CNT(bsz_cases); i++) {
        snprintf(k, sizeof(k), "sh.fmtbsw.%s", bsz_cases[i].name);
        if (!pSFBSW) { emit(k, "SKIP", "-", "-"); continue; }
        WCHAR buf[64];
        memset(buf, FILL_BYTE, sizeof(buf));
        volatile int rkind = 0;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            LPWSTR r = pSFBSW(bsz_cases[i].val, bsz_cases[i].null_buf ? NULL : buf, bsz_cases[i].cch);
            g = GetLastError();
            rkind = (!r) ? 0 : (r == buf ? 1 : 2);
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            int mut = buf_mutated(buf, sizeof(buf));
            if (rkind == 1 && bsz_cases[i].cch > 0) {
                size_t sl = safe_wcsnlen(buf, bsz_cases[i].cch);
                esc_wstr(buf, sl, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "val=[%s];mut=%d", esc, mut);
            } else {
                snprintf(ex, sizeof(ex), "mut=%d", mut);
            }
            emit(k, rkind == 0 ? "NULL" : (rkind == 1 ? "SAME" : "OTHER"), gb, ex);
        }
        probe_try_done();
    }

    /* 2c. StrFormatByteSize64A */
    static const struct { const char *name; LONGLONG val; UINT cch; int null_buf; } bsz64a[] = {
        { "0",        0LL,             64, 0 },
        { "1",        1LL,             64, 0 },
        { "512",      512LL,           64, 0 },
        { "1023",     1023LL,          64, 0 },
        { "1024",     1024LL,          64, 0 },
        { "1536",     1536LL,          64, 0 },
        { "1m",       1048576LL,       64, 0 },
        { "1g",       1073741824LL,    64, 0 },
        { "1t",       1099511627776LL, 64, 0 },
        { "neg1",     -1LL,            64, 0 },
        { "cch0",     1536LL,          0,  0 },
        { "cch1",     1536LL,          1,  0 },
        { "cch4",     1536LL,          4,  0 },
        { "null_buf", 1536LL,          64, 1 }
    };
    for (size_t i = 0; i < CNT(bsz64a); i++) {
        snprintf(k, sizeof(k), "sh.fmtbs64a.%s", bsz64a[i].name);
        if (!pSFBS64A) { emit(k, "SKIP", "-", "-"); continue; }
        char buf[64];
        memset(buf, FILL_BYTE, sizeof(buf));
        volatile int rkind = 0;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            LPSTR r = pSFBS64A(bsz64a[i].val, bsz64a[i].null_buf ? NULL : buf, bsz64a[i].cch);
            g = GetLastError();
            rkind = (!r) ? 0 : (r == buf ? 1 : 2);
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            int mut = buf_mutated(buf, sizeof(buf));
            if (rkind == 1 && bsz64a[i].cch > 0) {
                size_t sl = safe_strnlen(buf, bsz64a[i].cch);
                esc_bytes((const BYTE *)buf, sl, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "val=[%s];mut=%d", esc, mut);
            } else {
                snprintf(ex, sizeof(ex), "mut=%d", mut);
            }
            emit(k, rkind == 0 ? "NULL" : (rkind == 1 ? "SAME" : "OTHER"), gb, ex);
        }
        probe_try_done();
    }

    /* 2d. StrFormatByteSizeEx */
    static const struct { const char *name; ULONGLONG val; DWORD fl; UINT cch; int null_buf; } bszex[] = {
        { "rnd_0",       0ULL,             SW_SFBS_ROUND,    64, 0 },
        { "rnd_1",       1ULL,             SW_SFBS_ROUND,    64, 0 },
        { "rnd_512",     512ULL,           SW_SFBS_ROUND,    64, 0 },
        { "rnd_1023",    1023ULL,          SW_SFBS_ROUND,    64, 0 },
        { "rnd_1024",    1024ULL,          SW_SFBS_ROUND,    64, 0 },
        { "rnd_1536",    1536ULL,          SW_SFBS_ROUND,    64, 0 },
        { "rnd_1999",    1999ULL,          SW_SFBS_ROUND,    64, 0 },
        { "rnd_1m",      1048576ULL,       SW_SFBS_ROUND,    64, 0 },
        { "rnd_1g",      1073741824ULL,    SW_SFBS_ROUND,    64, 0 },
        { "rnd_1t",      1099511627776ULL, SW_SFBS_ROUND,    64, 0 },
        { "trc_1024",    1024ULL,          SW_SFBS_TRUNCATE, 64, 0 },
        { "trc_1536",    1536ULL,          SW_SFBS_TRUNCATE, 64, 0 },
        { "trc_1999",    1999ULL,          SW_SFBS_TRUNCATE, 64, 0 },
        { "trc_1m",      1048576ULL,       SW_SFBS_TRUNCATE, 64, 0 },
        { "trc_1t",      1099511627776ULL, SW_SFBS_TRUNCATE, 64, 0 },
        { "fl_0",        1536ULL,          0u,               64, 0 },
        { "fl_3",        1536ULL,          3u,               64, 0 },
        { "fl_bad",      1536ULL,          0x100u,           64, 0 },
        { "cch0",        1536ULL,          SW_SFBS_ROUND,    0,  0 },
        { "cch1",        1536ULL,          SW_SFBS_ROUND,    1,  0 },
        { "cch4",        1536ULL,          SW_SFBS_ROUND,    4,  0 },
        { "null_buf",    1536ULL,          SW_SFBS_ROUND,    64, 1 }
    };
    for (size_t i = 0; i < CNT(bszex); i++) {
        snprintf(k, sizeof(k), "sh.fmtbsex.%s", bszex[i].name);
        if (!pSFBSEx) { emit(k, "SKIP", "-", "-"); continue; }
        WCHAR buf[64];
        memset(buf, FILL_BYTE, sizeof(buf));
        volatile HRESULT hr = E_FAIL;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            hr = pSFBSEx(bszex[i].val, bszex[i].fl, bszex[i].null_buf ? NULL : buf, bszex[i].cch);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            int mut = buf_mutated(buf, sizeof(buf));
            if (SUCCEEDED(hr) && bszex[i].cch > 0 && !bszex[i].null_buf) {
                size_t sl = safe_wcsnlen(buf, bszex[i].cch);
                esc_wstr(buf, sl, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "val=[%s];mut=%d", esc, mut);
            } else {
                snprintf(ex, sizeof(ex), "mut=%d", mut);
            }
            emit_hr(k, hr, g, ex);
        }
        probe_try_done();
    }

    /* 2e. SHGetFileInfoW with SHGFI_USEFILEATTRIBUTES */
    static const struct {
        const char *name; const WCHAR *path; DWORD attr; UINT flags; UINT cbsz; int null_sfi;
    } shgfi[] = {
        { "txt_type",      L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 },
        { "txt_disp",      L"sample.txt",    FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_DISPLAYNAME, sizeof(SW_SHFILEINFOW), 0 },
        { "txt_attr",      L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_ATTRIBUTES, sizeof(SW_SHFILEINFOW), 0 },
        { "txt_all",       L"sample.txt",    FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME | SW_SHGFI_DISPLAYNAME | SW_SHGFI_ATTRIBUTES, sizeof(SW_SHFILEINFOW), 0 },
        { "exe_type",      L".exe",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 },
        { "exe_disp",      L"prog.exe",      FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_DISPLAYNAME, sizeof(SW_SHFILEINFOW), 0 },
        { "exe_attr",      L".exe",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_ATTRIBUTES, sizeof(SW_SHFILEINFOW), 0 },
        { "unk_type",      L".zzzzzz999",    FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 },
        { "unk_disp",      L"x.zzzzzz999",   FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_DISPLAYNAME, sizeof(SW_SHFILEINFOW), 0 },
        { "unk_attr",      L".zzzzzz999",    FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_ATTRIBUTES, sizeof(SW_SHFILEINFOW), 0 },
        { "dir_type",      L"mydir",         FILE_ATTRIBUTE_DIRECTORY, SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 },
        { "dir_disp",      L"mydir",         FILE_ATTRIBUTE_DIRECTORY, SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_DISPLAYNAME, sizeof(SW_SHFILEINFOW), 0 },
        { "dir_attr",      L"mydir",         FILE_ATTRIBUTE_DIRECTORY, SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_ATTRIBUTES, sizeof(SW_SHFILEINFOW), 0 },
        { "empty_type",    L"",              FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 },
        { "flags_0",       L".txt",          FILE_ATTRIBUTE_NORMAL,    0u, sizeof(SW_SHFILEINFOW), 0 },
        { "bad_cb0",       L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, 0u, 0 },
        { "bad_cb4",       L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, 4u, 0 },
        { "bad_cb_m1",     L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, (UINT)(sizeof(SW_SHFILEINFOW) - 1u), 0 },
        { "null_sfi",      L".txt",          FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 1 },
        { "null_path",     NULL,             FILE_ATTRIBUTE_NORMAL,    SW_SHGFI_USEFILEATTRIBUTES | SW_SHGFI_TYPENAME, sizeof(SW_SHFILEINFOW), 0 }
    };
    for (size_t i = 0; i < CNT(shgfi); i++) {
        snprintf(k, sizeof(k), "sh.shgfi.%s", shgfi[i].name);
        if (!pSHGFIW) { emit(k, "SKIP", "-", "-"); continue; }
        SW_SHFILEINFOW sfi;
        memset(&sfi, FILL_BYTE, sizeof(sfi));
        volatile DWORD_PTR r = 0;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = pSHGFIW(shgfi[i].path, shgfi[i].attr, shgfi[i].null_sfi ? NULL : &sfi,
                        shgfi[i].cbsz, shgfi[i].flags);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            int mut = buf_mutated(&sfi, sizeof(sfi));
            if (r && !shgfi[i].null_sfi) {
                int tn_ne = (sfi.szTypeName[0] != 0 && sfi.szTypeName[0] != FILL_WCHAR);
                int dn_ne = (sfi.szDisplayName[0] != 0 && sfi.szDisplayName[0] != FILL_WCHAR);
                if (shgfi[i].flags & SW_SHGFI_TYPENAME) {
                    size_t tl = tn_ne ? safe_wcsnlen(sfi.szTypeName, 80) : 0;
                    esc_wstr(sfi.szTypeName, tl, esc, sizeof(esc));
                } else {
                    snprintf(esc, sizeof(esc), "-");
                }
                if (shgfi[i].flags & SW_SHGFI_DISPLAYNAME) {
                    size_t dl = dn_ne ? safe_wcsnlen(sfi.szDisplayName, MAX_PATH) : 0;
                    esc_wstr(sfi.szDisplayName, dl, esc2, sizeof(esc2));
                } else {
                    snprintf(esc2, sizeof(esc2), "-");
                }
                int attr_nz = (shgfi[i].flags & SW_SHGFI_ATTRIBUTES)
                              ? (sfi.dwAttributes != 0 && sfi.dwAttributes != 0xA5A5A5A5u) : 0;
                snprintf(ex, sizeof(ex), "tn=[%s];dn=[%s];attr_nz=%d;mut=%d",
                         esc, esc2, attr_nz, mut);
            } else {
                snprintf(ex, sizeof(ex), "mut=%d", mut);
            }
            emit(k, r ? "1" : "0", gb, ex);
        }
        probe_try_done();
    }

    /* 2f. AssocQueryStringW */
    static const struct {
        const char *name; DWORD str; const WCHAR *assoc; DWORD cch; int null_out; int null_cch; int exact_val;
    } assoc[] = {
        { "txt_exe",         SW_ASSOCSTR_EXECUTABLE,  L".txt", 260, 0, 0, 0 },
        { "txt_friendly",    SW_ASSOCSTR_FRIENDLYDOC, L".txt", 260, 0, 0, 0 },
        { "txt_content",     SW_ASSOCSTR_CONTENTTYPE, L".txt", 260, 0, 0, 1 },
        { "txt_cmd",         SW_ASSOCSTR_COMMAND,     L".txt", 260, 0, 0, 0 },
        { "txt_progid",      SW_ASSOCSTR_PROGID,      L".txt", 260, 0, 0, 0 },
        { "txt_exe_szq",     SW_ASSOCSTR_EXECUTABLE,  L".txt", 0,   1, 0, 0 },
        { "txt_fdoc_szq",    SW_ASSOCSTR_FRIENDLYDOC, L".txt", 0,   1, 0, 0 },
        { "txt_ct_szq",      SW_ASSOCSTR_CONTENTTYPE, L".txt", 0,   1, 0, 1 },
        { "txt_ct_cch0",     SW_ASSOCSTR_CONTENTTYPE, L".txt", 0,   0, 0, 1 },
        { "txt_ct_cch2",     SW_ASSOCSTR_CONTENTTYPE, L".txt", 2,   0, 0, 1 },
        { "nonex_exe",       SW_ASSOCSTR_EXECUTABLE,  L".titania_nonexistent_ext_999", 260, 0, 0, 0 },
        { "nonex_friendly",  SW_ASSOCSTR_FRIENDLYDOC, L".titania_nonexistent_ext_999", 260, 0, 0, 0 },
        { "nonex_content",   SW_ASSOCSTR_CONTENTTYPE, L".titania_nonexistent_ext_999", 260, 0, 0, 1 },
        { "bad_str_0",       0u,                      L".txt", 260, 0, 0, 0 },
        { "bad_str_999",     999u,                    L".txt", 260, 0, 0, 0 },
        { "empty_assoc",     SW_ASSOCSTR_CONTENTTYPE, L"",     260, 0, 0, 1 },
        { "null_assoc",      SW_ASSOCSTR_CONTENTTYPE, NULL,    260, 0, 0, 1 },
        { "null_pcch",       SW_ASSOCSTR_CONTENTTYPE, L".txt", 260, 0, 1, 1 }
    };
    for (size_t i = 0; i < CNT(assoc); i++) {
        snprintf(k, sizeof(k), "sh.assoc.%s", assoc[i].name);
        if (!pAQSW) { emit(k, "SKIP", "-", "-"); continue; }
        WCHAR out[260];
        memset(out, FILL_BYTE, sizeof(out));
        volatile HRESULT hr = E_FAIL;
        volatile DWORD cch = assoc[i].cch;
        volatile DWORD g = 0;
        probe_try_begin();
            DWORD tc = assoc[i].cch;
            SetLastError(GLE_SENTINEL);
            hr = pAQSW(SW_ASSOCF_NONE, assoc[i].str, assoc[i].assoc, NULL,
                       assoc[i].null_out ? NULL : out,
                       assoc[i].null_cch ? NULL : &tc);
            g = GetLastError();
            cch = tc;
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            int mut = buf_mutated(out, sizeof(out));
            if (assoc[i].exact_val && !assoc[i].null_out && SUCCEEDED(hr) && assoc[i].cch > 0) {
                size_t sl = safe_wcsnlen(out, assoc[i].cch);
                esc_wstr(out, sl, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "cch=%lu;val=[%s];mut=%d", (unsigned long)cch, esc, mut);
            } else if (assoc[i].exact_val) {
                snprintf(ex, sizeof(ex), "cch=%lu;mut=%d", (unsigned long)cch, mut);
            } else {
                int ne = (!assoc[i].null_out && SUCCEEDED(hr) && out[0] != 0 && out[0] != FILL_WCHAR);
                snprintf(ex, sizeof(ex), "ok=%d;cch_gt0=%d;ne=%d;mut=%d",
                         SUCCEEDED(hr) ? 1 : 0, (cch > 0 && cch != SENT_U32) ? 1 : 0, ne, mut);
            }
            emit_hr(k, hr, g, ex);
        }
        probe_try_done();
    }
}

/* =========================================================================
 * Matrix 3: OLE GUID & Memory Helpers (ole32.dll)
 * ========================================================================= */
static void probe_sec3_ole_guid_mem(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_GuidFromStr)(LPCOLESTR, GUID *);
    typedef int     (STDAPICALLTYPE *fn_StrFromGuid2)(REFGUID, LPOLESTR, int);
    typedef HRESULT (STDAPICALLTYPE *fn_StrFromGuid)(REFGUID, LPOLESTR *);
    typedef LPVOID  (STDAPICALLTYPE *fn_Alloc)(SIZE_T);
    typedef LPVOID  (STDAPICALLTYPE *fn_Realloc)(LPVOID, SIZE_T);
    typedef void    (STDAPICALLTYPE *fn_Free)(LPVOID);
    typedef HRESULT (STDAPICALLTYPE *fn_CreateGuid)(GUID *);

    fn_GuidFromStr  pCLSID = (fn_GuidFromStr)gpa(L"ole32.dll", "CLSIDFromString");
    fn_GuidFromStr  pIID   = (fn_GuidFromStr)gpa(L"ole32.dll", "IIDFromString");
    fn_StrFromGuid2 pSFG2  = (fn_StrFromGuid2)gpa(L"ole32.dll", "StringFromGUID2");
    fn_StrFromGuid  pSFCL  = (fn_StrFromGuid)gpa(L"ole32.dll", "StringFromCLSID");
    fn_StrFromGuid  pSFII  = (fn_StrFromGuid)gpa(L"ole32.dll", "StringFromIID");
    fn_Alloc        pAlloc = (fn_Alloc)gpa(L"ole32.dll", "CoTaskMemAlloc");
    fn_Realloc      pReall = (fn_Realloc)gpa(L"ole32.dll", "CoTaskMemRealloc");
    fn_Free         pFree  = (fn_Free)gpa(L"ole32.dll", "CoTaskMemFree");
    fn_CreateGuid   pCGuid = (fn_CreateGuid)gpa(L"ole32.dll", "CoCreateGuid");

    char k[128], ex[256], gb_str[64], esc[128];

    static const WCHAR w_nonascii_guid[] = {
        L'{', L'1', L'2', L'3', L'4', L'5', L'6', L'7', 0x00E9, L'-',
        L'1', L'2', L'3', L'4', L'-', L'5', L'6', L'7', L'8', L'-',
        L'9', L'A', L'B', L'C', L'-', L'D', L'E', L'F', L'0', L'1',
        L'2', L'3', L'4', L'5', L'6', L'7', L'8', L'}', 0
    };

    /* 3a. CLSIDFromString & IIDFromString */
    static const struct { const char *name; const WCHAR *in; int norm_guid; } gstr_cases[] = {
        { "canon_lower",   L"{12345678-1234-5678-9abc-def012345678}", 0 },
        { "canon_upper",   L"{12345678-1234-5678-9ABC-DEF012345678}", 0 },
        { "canon_mixed",   L"{aBcDeF01-2345-6789-AbCd-Ef0123456789}", 0 },
        { "all_zero",      L"{00000000-0000-0000-0000-000000000000}", 0 },
        { "all_ff",        L"{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}", 0 },
        { "no_braces",     L"12345678-1234-5678-9abc-def012345678",   0 },
        { "no_lbrace",     L"12345678-1234-5678-9abc-def012345678}",  0 },
        { "no_rbrace",     L"{12345678-1234-5678-9abc-def012345678",  0 },
        { "extra_trail",   L"{12345678-1234-5678-9abc-def012345678}x",0 },
        { "lead_space",    L" {12345678-1234-5678-9abc-def012345678}",0 },
        { "trail_space",   L"{12345678-1234-5678-9abc-def012345678} ",0 },
        { "bad_dash_pos",  L"{1234567-81234-5678-9abc-def012345678}", 0 },
        { "no_dashes",     L"{12345678123456789abcdef012345678}",     0 },
        { "bad_hex",       L"{1234567G-1234-5678-9abc-def012345678}", 0 },
        { "nonascii_hex",  w_nonascii_guid,                           0 },
        { "short",         L"{12345678-1234}",                        0 },
        { "empty",         L"",                                       0 },
        { "progid_html",   L"htmlfile",                               1 },
        { "progid_missing",L"Titania.NonExistent.ProgID.999",         0 }
    };

    for (int which = 0; which < 2; which++) {
        fn_GuidFromStr fn = (which == 0) ? pCLSID : pIID;
        const char *pfx = (which == 0) ? "ole.clsidfs" : "ole.iidfs";
        for (size_t i = 0; i < CNT(gstr_cases); i++) {
            snprintf(k, sizeof(k), "%s.%s", pfx, gstr_cases[i].name);
            if (!fn) { emit(k, "SKIP", "-", "-"); continue; }
            GUID out;
            memset(&out, FILL_BYTE, sizeof(out));
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = fn(gstr_cases[i].in, &out);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int mut = buf_mutated(&out, sizeof(out));
                if (SUCCEEDED(hr) && !gstr_cases[i].norm_guid) {
                    fmt_guid(&out, gb_str, sizeof(gb_str));
                    snprintf(ex, sizeof(ex), "guid=%s;mut=%d", gb_str, mut);
                } else if (SUCCEEDED(hr)) {
                    GUID zero;
                    memset(&zero, 0, sizeof(zero));
                    snprintf(ex, sizeof(ex), "nonzero=%d;mut=%d", memcmp(&out, &zero, sizeof(GUID)) != 0, mut);
                } else {
                    GUID zero;
                    memset(&zero, 0, sizeof(zero));
                    snprintf(ex, sizeof(ex), "zeroed=%d;mut=%d", memcmp(&out, &zero, sizeof(GUID)) == 0, mut);
                }
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
        static const struct { const char *name; int ns; int ng; } gnulls[] = {
            { "null_str",  1, 0 },
            { "null_guid", 0, 1 },
            { "null_both", 1, 1 }
        };
        for (size_t i = 0; i < CNT(gnulls); i++) {
            snprintf(k, sizeof(k), "%s.%s", pfx, gnulls[i].name);
            if (!fn) { emit(k, "SKIP", "-", "-"); continue; }
            GUID out;
            memset(&out, FILL_BYTE, sizeof(out));
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = fn(gnulls[i].ns ? NULL : L"{12345678-1234-5678-9abc-def012345678}",
                        gnulls[i].ng ? NULL : &out);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                GUID zero;
                memset(&zero, 0, sizeof(zero));
                snprintf(ex, sizeof(ex), "zeroed=%d;mut=%d",
                         memcmp(&out, &zero, sizeof(GUID)) == 0, buf_mutated(&out, sizeof(out)));
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }

    /* 3b. StringFromGUID2 */
    static const GUID g_sample = {
        0x12345678u, 0x1234u, 0x5678u, { 0x9A, 0xBC, 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78 }
    };
    static const GUID g_zero = { 0u, 0u, 0u, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    static const GUID g_ff = {
        0xFFFFFFFFu, 0xFFFFu, 0xFFFFu, { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }
    };

    static const struct { const char *name; const GUID *g; int cch; int null_buf; } sfg2[] = {
        { "cch64",      &g_sample, 64, 0 },
        { "cch40",      &g_sample, 40, 0 },
        { "cch39",      &g_sample, 39, 0 },
        { "cch38",      &g_sample, 38, 0 },
        { "cch37",      &g_sample, 37, 0 },
        { "cch1",       &g_sample, 1,  0 },
        { "cch0",       &g_sample, 0,  0 },
        { "cch_neg1",   &g_sample, -1, 0 },
        { "zero_39",    &g_zero,   39, 0 },
        { "ff_39",      &g_ff,     39, 0 },
        { "null_guid",  NULL,      39, 0 },
        { "null_buf39", &g_sample, 39, 1 },
        { "null_buf0",  &g_sample, 0,  1 }
    };
    for (size_t i = 0; i < CNT(sfg2); i++) {
        snprintf(k, sizeof(k), "ole.sfg2.%s", sfg2[i].name);
        if (!pSFG2) { emit(k, "SKIP", "-", "-"); continue; }
        WCHAR buf[64];
        memset(buf, FILL_BYTE, sizeof(buf));
        volatile int r = SENT_I32;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = pSFG2(sfg2[i].g, sfg2[i].null_buf ? NULL : buf, sfg2[i].cch);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            int mut = buf_mutated(buf, sizeof(buf));
            if (r > 0 && !sfg2[i].null_buf) {
                size_t sl = safe_wcsnlen(buf, 64);
                esc_wstr(buf, sl, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "val=[%s];mut=%d", esc, mut);
            } else {
                snprintf(ex, sizeof(ex), "mut=%d", mut);
            }
            emit_int(k, (long long)r, g, ex);
        }
        probe_try_done();
    }

    /* 3c. StringFromCLSID & StringFromIID */
    static const struct { const char *name; const GUID *g; int null_out; } sfg[] = {
        { "sample",    &g_sample, 0 },
        { "zero",      &g_zero,   0 },
        { "ff",        &g_ff,     0 },
        { "null_guid", NULL,      0 },
        { "null_out",  &g_sample, 1 },
        { "null_both", NULL,      1 }
    };
    for (int which = 0; which < 2; which++) {
        fn_StrFromGuid fn = (which == 0) ? pSFCL : pSFII;
        const char *pfx = (which == 0) ? "ole.sfclsid" : "ole.sfiid";
        for (size_t i = 0; i < CNT(sfg); i++) {
            snprintf(k, sizeof(k), "%s.%s", pfx, sfg[i].name);
            if (!fn) { emit(k, "SKIP", "-", "-"); continue; }
            LPOLESTR p = (LPOLESTR)(uintptr_t)0xDEADBEEFu;
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                LPOLESTR tp = (LPOLESTR)(uintptr_t)0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                hr = fn(sfg[i].g, sfg[i].null_out ? NULL : &tp);
                g = GetLastError();
                p = tp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (SUCCEEDED(hr) && p && p != (LPOLESTR)(uintptr_t)0xDEADBEEFu) {
                    size_t sl = safe_wcsnlen(p, 64);
                    esc_wstr(p, sl, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "val=[%s]", esc);
                    if (pFree) pFree(p);
                } else {
                    snprintf(ex, sizeof(ex), "out=%s",
                             p == NULL ? "NULL" : (p == (LPOLESTR)(uintptr_t)0xDEADBEEFu ? "UNCHANGED" : "NONNULL"));
                }
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }

    /* 3d. CoTaskMemAlloc / Realloc / Free */
    static const struct { const char *name; SIZE_T sz; } allocs[] = {
        { "0",     0u },
        { "1",     1u },
        { "16",    16u },
        { "4096",  4096u },
        { "65536", 65536u },
        { "max",   ~(SIZE_T)0u },
        { "max16", ~(SIZE_T)15u }
    };
    for (size_t i = 0; i < CNT(allocs); i++) {
        snprintf(k, sizeof(k), "ole.ctm.alloc.%s", allocs[i].name);
        if (!pAlloc) { emit(k, "SKIP", "-", "-"); continue; }
        void *volatile p = NULL;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            p = pAlloc(allocs[i].sz);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24];
            fmt_gle(gb, sizeof(gb), g);
            int rw_ok = 1;
            if (p && allocs[i].sz > 0 && allocs[i].sz <= 65536u) {
                memset(p, 0x5Au, allocs[i].sz);
                rw_ok = (((BYTE *)p)[0] == 0x5Au && ((BYTE *)p)[allocs[i].sz - 1] == 0x5Au);
            }
            if (p && pFree) pFree(p);
            snprintf(ex, sizeof(ex), "rw=%d", p ? rw_ok : 0);
            emit(k, p ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }

    /* Realloc lifecycle */
    {
        snprintf(k, sizeof(k), "ole.ctm.realloc.null_32");
        if (!pReall) emit(k, "SKIP", "-", "-");
        else {
            void *volatile p = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                p = pReall(NULL, 32u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                emit(k, p ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
            if (p && pFree) pFree(p);
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.null_0");
        if (!pReall) emit(k, "SKIP", "-", "-");
        else {
            void *volatile p = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                p = pReall(NULL, 0u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                emit(k, p ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
            if (p && pFree) pFree(p);
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.null_max");
        if (!pReall) emit(k, "SKIP", "-", "-");
        else {
            void *volatile p = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                p = pReall(NULL, ~(SIZE_T)0u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                emit(k, p ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
            if (p && pFree) pFree(p);
        }

        /* Grow -> shrink -> same -> huge-fail -> zero-free */
        BYTE *p = pAlloc ? (BYTE *)pAlloc(16u) : NULL;
        if (p) {
            for (int j = 0; j < 16; j++) p[j] = (BYTE)(0x30 + j);
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.grow_16_64");
        if (!pReall || !p) emit(k, "SKIP", "-", "-");
        else {
            BYTE *volatile q = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                q = (BYTE *)pReall(p, 64u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int match = 1;
                if (q) {
                    p = q;
                    for (int j = 0; j < 16; j++) if (p[j] != (BYTE)(0x30 + j)) match = 0;
                    for (int j = 16; j < 64; j++) p[j] = (BYTE)(0x80 + j);
                } else match = 0;
                snprintf(ex, sizeof(ex), "preserved=%d", match);
                emit(k, q ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.shrink_64_8");
        if (!pReall || !p) emit(k, "SKIP", "-", "-");
        else {
            BYTE *volatile q = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                q = (BYTE *)pReall(p, 8u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int match = 1;
                if (q) {
                    p = q;
                    for (int j = 0; j < 8; j++) if (p[j] != (BYTE)(0x30 + j)) match = 0;
                } else match = 0;
                snprintf(ex, sizeof(ex), "preserved=%d", match);
                emit(k, q ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.same_8");
        if (!pReall || !p) emit(k, "SKIP", "-", "-");
        else {
            BYTE *volatile q = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                q = (BYTE *)pReall(p, 8u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int match = 1;
                if (q) {
                    p = q;
                    for (int j = 0; j < 8; j++) if (p[j] != (BYTE)(0x30 + j)) match = 0;
                } else match = 0;
                snprintf(ex, sizeof(ex), "preserved=%d", match);
                emit(k, q ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.huge_fail");
        if (!pReall || !p) emit(k, "SKIP", "-", "-");
        else {
            BYTE *volatile q = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                q = (BYTE *)pReall(p, ~(SIZE_T)0u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int intact = 1;
                if (!q) {
                    for (int j = 0; j < 8; j++) if (p[j] != (BYTE)(0x30 + j)) intact = 0;
                } else {
                    p = q;
                }
                snprintf(ex, sizeof(ex), "orig_intact=%d", intact);
                emit(k, q ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ctm.realloc.zero_free");
        if (!pReall || !p) emit(k, "SKIP", "-", "-");
        else {
            BYTE *volatile q = NULL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                q = (BYTE *)pReall(p, 0u);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                if (q && pFree) pFree(q);
                p = NULL;
                emit(k, q ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
        }
        if (p && pFree) pFree(p);

        snprintf(k, sizeof(k), "ole.ctm.free.null");
        if (!pFree) emit(k, "SKIP", "-", "-");
        else {
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                pFree(NULL);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                emit(k, "OK", gb, "-");
            }
            probe_try_done();
        }
    }

    /* 3e. CoCreateGuid */
    {
        snprintf(k, sizeof(k), "ole.ccguid.null");
        if (!pCGuid) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = pCGuid(NULL);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        GUID g1, g2, g3;
        memset(&g1, 0, sizeof(g1));
        memset(&g2, 0, sizeof(g2));
        memset(&g3, 0, sizeof(g3));

        snprintf(k, sizeof(k), "ole.ccguid.valid1");
        if (!pCGuid) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = pCGuid(&g1);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int ver = (g1.Data3 >> 12) & 0xF;
                int var = (g1.Data4[0] >> 6) & 0x3;
                snprintf(ex, sizeof(ex), "v4=%d;rfc4122=%d", ver == 4, var == 2);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ccguid.valid2_unique");
        if (!pCGuid) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = pCGuid(&g2);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int ver = (g2.Data3 >> 12) & 0xF;
                int var = (g2.Data4[0] >> 6) & 0x3;
                int uniq = (memcmp(&g1, &g2, sizeof(GUID)) != 0);
                snprintf(ex, sizeof(ex), "v4=%d;rfc4122=%d;uniq=%d", ver == 4, var == 2, uniq);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "ole.ccguid.valid3_unique");
        if (!pCGuid) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = pCGuid(&g3);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int uniq = (memcmp(&g1, &g3, sizeof(GUID)) != 0 && memcmp(&g2, &g3, sizeof(GUID)) != 0);
                snprintf(ex, sizeof(ex), "uniq=%d", uniq);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }
}

/* =========================================================================
 * Matrix 4: OLE Streams & HGlobal (ole32.dll)
 * ========================================================================= */
static void probe_sec4_ole_streams(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CSOH)(HGLOBAL, BOOL, IStream **);
    typedef HRESULT (STDAPICALLTYPE *fn_GHFS)(IStream *, HGLOBAL *);
    typedef void    (STDAPICALLTYPE *fn_Free)(LPVOID);

    fn_CSOH pCSOH = (fn_CSOH)gpa(L"ole32.dll", "CreateStreamOnHGlobal");
    fn_GHFS pGHFS = (fn_GHFS)gpa(L"ole32.dll", "GetHGlobalFromStream");
    fn_Free pFree = (fn_Free)gpa(L"ole32.dll", "CoTaskMemFree");

    char k[128], ex[320], esc[128];

    /* 4a. CreateStreamOnHGlobal & GetHGlobalFromStream */
    {
        IStream *s = NULL;
        volatile HRESULT hr = E_FAIL;
        volatile DWORD g = 0;

        snprintf(k, sizeof(k), "stm.create.null_del_true");
        if (!pCSOH) emit(k, "SKIP", "-", "-");
        else {
            probe_try_begin();
                IStream *ts = NULL;
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(NULL, TRUE, &ts);
                g = GetLastError();
                s = ts;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "nonnull=%d", s != NULL);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
            if (s) { s->lpVtbl->Release(s); s = NULL; }
        }

        /* fDeleteOnRelease=FALSE: HGlobal survives Release */
        snprintf(k, sizeof(k), "stm.create.null_del_false");
        if (!pCSOH || !pGHFS) emit(k, "SKIP", "-", "-");
        else {
            HGLOBAL hg = NULL;
            probe_try_begin();
                IStream *ts = NULL;
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(NULL, FALSE, &ts);
                g = GetLastError();
                s = ts;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                ULONG wr = 0;
                HRESULT hghr = E_FAIL;
                if (s) {
                    s->lpVtbl->Write(s, "ABCD", 4, &wr);
                    hghr = pGHFS(s, &hg);
                    s->lpVtbl->Release(s);
                    s = NULL;
                }
                int kept = 0;
                if (SUCCEEDED(hghr) && hg) {
                    void *p = GlobalLock(hg);
                    if (p) {
                        kept = (GlobalSize(hg) >= 4 && memcmp(p, "ABCD", 4) == 0);
                        GlobalUnlock(hg);
                    }
                    GlobalFree(hg);
                }
                snprintf(ex, sizeof(ex), "ghfs=0x%08lx;kept=%d", (unsigned long)hghr, kept);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Pre-filled GMEM_MOVEABLE HGlobal */
        snprintf(k, sizeof(k), "stm.create.prefilled_moveable");
        if (!pCSOH) emit(k, "SKIP", "-", "-");
        else {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, "0123456789ABCDEF", 16); GlobalUnlock(hg); }
            }
            probe_try_begin();
                IStream *ts = NULL;
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(hg, TRUE, &ts);
                g = GetLastError();
                s = ts;
            probe_try_end();
            if (_exc) {
                emit_exc(k, _exc_code);
                if (hg) GlobalFree(hg);
            } else {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                BYTE rb[20];
                memset(rb, FILL_BYTE, sizeof(rb));
                ULONG nrd = SENT_U32;
                if (s) {
                    s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
                    s->lpVtbl->Read(s, rb, 20, &nrd);
                    s->lpVtbl->Release(s);
                    s = NULL;
                } else if (hg) {
                    GlobalFree(hg);
                }
                esc_bytes(rb, (nrd <= 20) ? nrd : 0, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "sz=%llu;rd=%lu;val=[%s]",
                         (unsigned long long)st.cbSize.QuadPart, (unsigned long)nrd, esc);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Zero-byte GMEM_MOVEABLE */
        snprintf(k, sizeof(k), "stm.create.zero_moveable");
        if (!pCSOH) emit(k, "SKIP", "-", "-");
        else {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 0);
            probe_try_begin();
                IStream *ts = NULL;
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(hg, TRUE, &ts);
                g = GetLastError();
                s = ts;
            probe_try_end();
            if (_exc) {
                emit_exc(k, _exc_code);
                if (hg) GlobalFree(hg);
            } else {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                if (s) {
                    s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
                    s->lpVtbl->Release(s);
                    s = NULL;
                } else if (hg) {
                    GlobalFree(hg);
                }
                snprintf(ex, sizeof(ex), "sz=%llu", (unsigned long long)st.cbSize.QuadPart);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* GMEM_FIXED rejected */
        snprintf(k, sizeof(k), "stm.create.fixed_hglobal");
        if (!pCSOH) emit(k, "SKIP", "-", "-");
        else {
            HGLOBAL hf = GlobalAlloc(GMEM_FIXED, 16);
            probe_try_begin();
                IStream *ts = NULL;
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(hf, FALSE, &ts);
                g = GetLastError();
                s = ts;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "nonnull=%d", s != NULL);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
            if (s) { s->lpVtbl->Release(s); s = NULL; }
            if (hf) GlobalFree(hf);
        }

        /* NULL ppstm */
        snprintf(k, sizeof(k), "stm.create.null_ppstm");
        if (!pCSOH) emit(k, "SKIP", "-", "-");
        else {
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = pCSOH(NULL, TRUE, NULL);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        /* GetHGlobalFromStream edge cases */
        IStream *valid = NULL;
        if (pCSOH) pCSOH(NULL, TRUE, &valid);
        static const struct { const char *name; int ns; int nh; } gh_cases[] = {
            { "valid",     0, 0 },
            { "null_stm",  1, 0 },
            { "null_phg",  0, 1 },
            { "null_both", 1, 1 }
        };
        for (size_t i = 0; i < CNT(gh_cases); i++) {
            snprintf(k, sizeof(k), "stm.ghfs.%s", gh_cases[i].name);
            if (!pGHFS || (!gh_cases[i].ns && !valid)) { emit(k, "SKIP", "-", "-"); continue; }
            HGLOBAL hg = (HGLOBAL)(uintptr_t)0xDEADBEEFu;
            probe_try_begin();
                HGLOBAL th = (HGLOBAL)(uintptr_t)0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                hr = pGHFS(gh_cases[i].ns ? NULL : valid, gh_cases[i].nh ? NULL : &th);
                g = GetLastError();
                hg = th;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "hg=%s",
                         hg == NULL ? "NULL" : (hg == (HGLOBAL)(uintptr_t)0xDEADBEEFu ? "UNCHANGED" : "NONNULL"));
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
        if (valid) valid->lpVtbl->Release(valid);
    }

    /* 4b. Full IStream method matrix */
    IStream *stm = NULL;
    if (pCSOH) pCSOH(NULL, TRUE, &stm);

    /* QueryInterface + AddRef/Release */
    static const struct { const char *name; const GUID *iid; int null_ppv; } qi_cases[] = {
        { "iunknown",   &SW_IID_IUnknown,   0 },
        { "iseqstream", &SW_IID_ISeqStream, 0 },
        { "istream",    &SW_IID_IStream,    0 },
        { "bogus",      &SW_IID_Bogus,      0 },
        { "null_ppv",   &SW_IID_IStream,    1 }
    };
    for (size_t i = 0; i < CNT(qi_cases); i++) {
        snprintf(k, sizeof(k), "stm.qi.%s", qi_cases[i].name);
        if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
        void *pv = (void *)(uintptr_t)0xDEADBEEFu;
        volatile HRESULT hr = E_FAIL;
        volatile DWORD g = 0;
        probe_try_begin();
            void *tp = (void *)(uintptr_t)0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            hr = stm->lpVtbl->QueryInterface(stm, qi_cases[i].iid, qi_cases[i].null_ppv ? NULL : &tp);
            g = GetLastError();
            pv = tp;
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            if (SUCCEEDED(hr) && pv && pv != (void *)(uintptr_t)0xDEADBEEFu) {
                ((IUnknown *)pv)->lpVtbl->Release((IUnknown *)pv);
                snprintf(ex, sizeof(ex), "same=%d", pv == (void *)stm);
            } else {
                snprintf(ex, sizeof(ex), "pv=%s",
                         pv == NULL ? "NULL" : (pv == (void *)(uintptr_t)0xDEADBEEFu ? "UNCHANGED" : "NONNULL"));
            }
            emit_hr(k, hr, g, ex);
        }
        probe_try_done();
    }

    if (stm) {
        ULONG r1 = stm->lpVtbl->AddRef(stm);
        ULONG r2 = stm->lpVtbl->Release(stm);
        snprintf(ex, sizeof(ex), "add=%lu;rel=%lu", (unsigned long)r1, (unsigned long)r2);
        emit("stm.refcount", "OK", "-", ex);
    } else {
        emit("stm.refcount", "SKIP", "-", "-");
    }

    /* Write probes */
    {
        static const struct { const char *name; const char *data; ULONG cb; int null_wr; } wr_cases[] = {
            { "hello",      "Hello, Stream!", 14u, 0 },
            { "append",     "1234",           4u,  0 },
            { "zero",       "X",              0u,  0 },
            { "null_pcb",   "YZ",             2u,  1 },
            { "null_pv_4",  NULL,             4u,  0 },
            { "null_pv_0",  NULL,             0u,  0 }
        };
        for (size_t i = 0; i < CNT(wr_cases); i++) {
            snprintf(k, sizeof(k), "stm.write.%s", wr_cases[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HRESULT hr = E_FAIL;
            volatile ULONG wr = SENT_U32;
            volatile DWORD g = 0;
            probe_try_begin();
                ULONG tw = SENT_U32;
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Write(stm, wr_cases[i].data, wr_cases[i].cb,
                                        wr_cases[i].null_wr ? NULL : &tw);
                g = GetLastError();
                wr = tw;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "wr=%lu", (unsigned long)wr);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }
    /* Stream now contains "Hello, Stream!1234YZ" (20 bytes), pos = 20 */

    /* Read probes */
    {
        /* Read at EOF */
        snprintf(k, sizeof(k), "stm.read.at_eof");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            BYTE rb[16]; memset(rb, FILL_BYTE, sizeof(rb));
            volatile HRESULT hr = E_FAIL; volatile ULONG nr = SENT_U32; volatile DWORD g = 0;
            probe_try_begin();
                ULONG tr = SENT_U32; SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Read(stm, rb, 10u, &tr);
                g = GetLastError(); nr = tr;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "rd=%lu;mut=%d", (unsigned long)nr, buf_mutated(rb, sizeof(rb)));
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Seek to 0, read 5, read 5 with NULL pcbRead, read 0, read 20 spanning EOF */
        if (stm) {
            LARGE_INTEGER z; z.QuadPart = 0;
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
        }
        static const struct { const char *name; ULONG cb; int null_pv; int null_rd; } rd_cases[] = {
            { "first5",    5u,  0, 0 },
            { "next5_np",  5u,  0, 1 },
            { "zero",      0u,  0, 0 },
            { "span_eof",  20u, 0, 0 },
            { "null_pv_4", 4u,  1, 0 },
            { "null_pv_0", 0u,  1, 0 }
        };
        for (size_t i = 0; i < CNT(rd_cases); i++) {
            snprintf(k, sizeof(k), "stm.read.%s", rd_cases[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            BYTE rb[24]; memset(rb, FILL_BYTE, sizeof(rb));
            volatile HRESULT hr = E_FAIL; volatile ULONG nr = SENT_U32; volatile DWORD g = 0;
            probe_try_begin();
                ULONG tr = SENT_U32; SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Read(stm, rd_cases[i].null_pv ? NULL : rb, rd_cases[i].cb,
                                       rd_cases[i].null_rd ? NULL : &tr);
                g = GetLastError(); nr = tr;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                size_t show = (nr <= sizeof(rb)) ? nr : (rd_cases[i].null_rd && SUCCEEDED(hr) ? rd_cases[i].cb : 0u);
                if (show > sizeof(rb)) show = sizeof(rb);
                esc_bytes(rb, show, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "rd=%lu;val=[%s];mut=%d",
                         (unsigned long)nr, esc, buf_mutated(rb, sizeof(rb)));
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }

    /* Seek probes (size is 20) */
    {
        static const struct { const char *name; LONGLONG off; DWORD orig; int null_pos; } sk[] = {
            { "set_0",       0LL,   STREAM_SEEK_SET, 0 },
            { "set_7",       7LL,   STREAM_SEEK_SET, 0 },
            { "set_20",      20LL,  STREAM_SEEK_SET, 0 },
            { "set_30_past", 30LL,  STREAM_SEEK_SET, 0 },
            { "set_neg1",    -1LL,  STREAM_SEEK_SET, 0 },
            { "cur_0",       0LL,   STREAM_SEEK_CUR, 0 },
            { "cur_m10",     -10LL, STREAM_SEEK_CUR, 0 },
            { "cur_p5",      5LL,   STREAM_SEEK_CUR, 0 },
            { "cur_neg_oob", -100LL,STREAM_SEEK_CUR, 0 },
            { "end_0",       0LL,   STREAM_SEEK_END, 0 },
            { "end_m4",      -4LL,  STREAM_SEEK_END, 0 },
            { "end_m20",     -20LL, STREAM_SEEK_END, 0 },
            { "end_m21_oob", -21LL, STREAM_SEEK_END, 0 },
            { "end_p5_past", 5LL,   STREAM_SEEK_END, 0 },
            { "orig_3",      0LL,   3u,              0 },
            { "orig_99",     0LL,   99u,             0 },
            { "null_pos",    2LL,   STREAM_SEEK_SET, 1 }
        };
        for (size_t i = 0; i < CNT(sk); i++) {
            snprintf(k, sizeof(k), "stm.seek.%s", sk[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HRESULT hr = E_FAIL;
            volatile ULONGLONG pos = 0xDEADBEEFCAFEBABEULL;
            volatile DWORD g = 0;
            probe_try_begin();
                LARGE_INTEGER li; li.QuadPart = sk[i].off;
                ULARGE_INTEGER np; np.QuadPart = 0xDEADBEEFCAFEBABEULL;
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Seek(stm, li, sk[i].orig, sk[i].null_pos ? NULL : &np);
                g = GetLastError();
                pos = np.QuadPart;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "pos=0x%llx", (unsigned long long)pos);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Seek past EOF then read (0 bytes) then write (extends size) */
        snprintf(k, sizeof(k), "stm.seek.past_eof_write");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            LARGE_INTEGER li; ULARGE_INTEGER np; ULONG nr = SENT_U32, nw = SENT_U32;
            BYTE b[4]; STATSTG st; memset(&st, 0, sizeof(st));
            li.QuadPart = 24;
            HRESULT hs = stm->lpVtbl->Seek(stm, li, STREAM_SEEK_SET, &np);
            HRESULT hr1 = stm->lpVtbl->Read(stm, b, 4, &nr);
            HRESULT hw = stm->lpVtbl->Write(stm, "END!", 4, &nw);
            stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
            snprintf(ex, sizeof(ex), "sk=0x%08lx;rd=0x%08lx:%lu;wr=0x%08lx:%lu;sz=%llu",
                     (unsigned long)hs, (unsigned long)hr1, (unsigned long)nr,
                     (unsigned long)hw, (unsigned long)nw, (unsigned long long)st.cbSize.QuadPart);
            emit_hr(k, hw, GLE_SENTINEL, ex);
        }
    }

    /* SetSize probes (current size is 28, prefix "Hello, Stream!1234YZ") */
    {
        static const struct { const char *name; ULONGLONG sz; } ssz[] = {
            { "grow_40",  40ULL },
            { "same_40",  40ULL },
            { "shrink_6", 6ULL },
            { "zero",     0ULL },
            { "huge",     0x7FFFFFFF00000000ULL }
        };
        for (size_t i = 0; i < CNT(ssz); i++) {
            snprintf(k, sizeof(k), "stm.setsize.%s", ssz[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HRESULT hr = E_FAIL;
            volatile DWORD g = 0;
            probe_try_begin();
                ULARGE_INTEGER uli; uli.QuadPart = ssz[i].sz;
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->SetSize(stm, uli);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                STATSTG st; memset(&st, 0, sizeof(st));
                stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
                LARGE_INTEGER z; ULARGE_INTEGER cur; z.QuadPart = 0; cur.QuadPart = 0;
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_CUR, &cur);
                snprintf(ex, sizeof(ex), "sz=%llu;cur=%llu",
                         (unsigned long long)st.cbSize.QuadPart, (unsigned long long)cur.QuadPart);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Verify shrink preserved exact prefix bytes */
        snprintf(k, sizeof(k), "stm.setsize.verify_prefix");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            LARGE_INTEGER z; z.QuadPart = 0;
            ULARGE_INTEGER u; u.QuadPart = 5;
            ULONG nw = 0, nr = 0;
            BYTE rb[16]; memset(rb, FILL_BYTE, sizeof(rb));
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            stm->lpVtbl->Write(stm, "ABCDEFGHIJ", 10, &nw);
            stm->lpVtbl->SetSize(stm, u);
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            HRESULT hr = stm->lpVtbl->Read(stm, rb, 10, &nr);
            esc_bytes(rb, nr <= 16 ? nr : 0, esc, sizeof(esc));
            snprintf(ex, sizeof(ex), "rd=%lu;val=[%s]", (unsigned long)nr, esc);
            emit_hr(k, hr, GLE_SENTINEL, ex);
        }
    }

    /* CopyTo probes */
    {
        IStream *src = NULL, *dst = NULL;
        if (pCSOH) {
            pCSOH(NULL, TRUE, &src);
            pCSOH(NULL, TRUE, &dst);
        }
        if (src) {
            ULONG nw = 0; LARGE_INTEGER z; z.QuadPart = 0;
            src->lpVtbl->Write(src, "0123456789", 10, &nw);
            src->lpVtbl->Seek(src, z, STREAM_SEEK_SET, NULL);
        }

        static const struct { const char *name; ULONGLONG cb; int null_dst; int null_rd; int null_wr; } cp[] = {
            { "part_4",     4ULL,  0, 0, 0 },
            { "zero",       0ULL,  0, 0, 0 },
            { "null_pcbs",  2ULL,  0, 1, 1 },
            { "over_rem",   100ULL,0, 0, 0 },
            { "at_eof",     5ULL,  0, 0, 0 },
            { "null_dst",   4ULL,  1, 0, 0 }
        };
        for (size_t i = 0; i < CNT(cp); i++) {
            snprintf(k, sizeof(k), "stm.copyto.%s", cp[i].name);
            if (!src || !dst) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HRESULT hr = E_FAIL;
            volatile ULONGLONG cr = 0xDEADBEEFULL, cw = 0xDEADBEEFULL;
            volatile DWORD g = 0;
            probe_try_begin();
                ULARGE_INTEGER cb, tr, tw;
                cb.QuadPart = cp[i].cb;
                tr.QuadPart = 0xDEADBEEFULL;
                tw.QuadPart = 0xDEADBEEFULL;
                SetLastError(GLE_SENTINEL);
                hr = src->lpVtbl->CopyTo(src, cp[i].null_dst ? NULL : dst, cb,
                                         cp[i].null_rd ? NULL : &tr,
                                         cp[i].null_wr ? NULL : &tw);
                g = GetLastError();
                cr = tr.QuadPart; cw = tw.QuadPart;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "rd=%llu;wr=%llu",
                         (unsigned long long)cr, (unsigned long long)cw);
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }

        /* Verify exact copied bytes in dst */
        snprintf(k, sizeof(k), "stm.copyto.verify_dst");
        if (!dst) emit(k, "SKIP", "-", "-");
        else {
            LARGE_INTEGER z; z.QuadPart = 0;
            ULONG nr = 0; BYTE rb[16]; memset(rb, FILL_BYTE, sizeof(rb));
            dst->lpVtbl->Seek(dst, z, STREAM_SEEK_SET, NULL);
            HRESULT hr = dst->lpVtbl->Read(dst, rb, 16, &nr);
            esc_bytes(rb, nr <= 16 ? nr : 0, esc, sizeof(esc));
            snprintf(ex, sizeof(ex), "rd=%lu;val=[%s]", (unsigned long)nr, esc);
            emit_hr(k, hr, GLE_SENTINEL, ex);
        }
        if (src) src->lpVtbl->Release(src);
        if (dst) dst->lpVtbl->Release(dst);
    }

    /* Stat probes */
    {
        static const struct { const char *name; DWORD flag; int null_st; } st_cases[] = {
            { "noname",  STATFLAG_NONAME,  0 },
            { "default", STATFLAG_DEFAULT, 0 },
            { "bad_2",   2u,               0 },
            { "bad_ff",  0xFFu,            0 },
            { "null_st", STATFLAG_NONAME,  1 }
        };
        for (size_t i = 0; i < CNT(st_cases); i++) {
            snprintf(k, sizeof(k), "stm.stat.%s", st_cases[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            STATSTG st; memset(&st, FILL_BYTE, sizeof(st));
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Stat(stm, st_cases[i].null_st ? NULL : &st, st_cases[i].flag);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (SUCCEEDED(hr) && !st_cases[i].null_st) {
                    LPOLESTR fill_ptr;
                    memset(&fill_ptr, FILL_BYTE, sizeof(fill_ptr));
                    int has_name = (st.pwcsName != NULL && st.pwcsName != fill_ptr);
                    if (has_name && pFree) pFree(st.pwcsName);
                    snprintf(ex, sizeof(ex), "type=%lu;sz=%llu;name=%d;mode=0x%lx;locks=%lu",
                             (unsigned long)st.type, (unsigned long long)st.cbSize.QuadPart,
                             has_name, (unsigned long)st.grfMode, (unsigned long)st.grfLocksSupported);
                } else {
                    snprintf(ex, sizeof(ex), "mut=%d", buf_mutated(&st, sizeof(st)));
                }
                emit_hr(k, hr, g, ex);
            }
            probe_try_done();
        }
    }

    /* Clone probes */
    {
        snprintf(k, sizeof(k), "stm.clone.null_ppstm");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Clone(stm, NULL);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "stm.clone.indep_seek_shared_data");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            IStream *cl = NULL;
            LARGE_INTEGER p2; p2.QuadPart = 2;
            stm->lpVtbl->Seek(stm, p2, STREAM_SEEK_SET, NULL);
            HRESULT hr = stm->lpVtbl->Clone(stm, &cl);
            if (SUCCEEDED(hr) && cl) {
                LARGE_INTEGER z; ULARGE_INTEGER pos_cl, pos_orig;
                z.QuadPart = 0; pos_cl.QuadPart = 99; pos_orig.QuadPart = 99;
                cl->lpVtbl->Seek(cl, z, STREAM_SEEK_CUR, &pos_cl);
                /* Move clone to 0 and overwrite first 2 bytes */
                ULONG nw = 0, nr = 0;
                cl->lpVtbl->Seek(cl, z, STREAM_SEEK_SET, NULL);
                cl->lpVtbl->Write(cl, "XY", 2, &nw);
                /* Original pos must still be 2 */
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_CUR, &pos_orig);
                /* Read from original at 0 should see "XYCDE" */
                BYTE rb[8]; memset(rb, FILL_BYTE, sizeof(rb));
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                stm->lpVtbl->Read(stm, rb, 5, &nr);
                esc_bytes(rb, nr <= 8 ? nr : 0, esc, sizeof(esc));
                cl->lpVtbl->Release(cl);
                snprintf(ex, sizeof(ex), "init_cl=%llu;orig_pos=%llu;val=[%s]",
                         (unsigned long long)pos_cl.QuadPart,
                         (unsigned long long)pos_orig.QuadPart, esc);
            } else {
                snprintf(ex, sizeof(ex), "nonnull=%d", cl != NULL);
            }
            emit_hr(k, hr, GLE_SENTINEL, ex);
        }
    }

    /* Commit / Revert / LockRegion / UnlockRegion */
    {
        static const struct { const char *name; DWORD fl; } cm[] = {
            { "default",   STGC_DEFAULT },
            { "overwrite", STGC_OVERWRITE },
            { "bad_ff",    0xFFu }
        };
        for (size_t i = 0; i < CNT(cm); i++) {
            snprintf(k, sizeof(k), "stm.commit.%s", cm[i].name);
            if (!stm) { emit(k, "SKIP", "-", "-"); continue; }
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Commit(stm, cm[i].fl);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "stm.revert");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->Revert(stm);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "stm.lockregion");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                ULARGE_INTEGER o, cb; o.QuadPart = 0; cb.QuadPart = 4;
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->LockRegion(stm, o, cb, LOCK_WRITE);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "stm.unlockregion");
        if (!stm) emit(k, "SKIP", "-", "-");
        else {
            volatile HRESULT hr = E_FAIL; volatile DWORD g = 0;
            probe_try_begin();
                ULARGE_INTEGER o, cb; o.QuadPart = 0; cb.QuadPart = 4;
                SetLastError(GLE_SENTINEL);
                hr = stm->lpVtbl->UnlockRegion(stm, o, cb, LOCK_WRITE);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hr(k, hr, g, "-");
            probe_try_done();
        }
    }

    if (stm) stm->lpVtbl->Release(stm);
}

/* =========================================================================
 * Matrix 5: ComCtl32 ImageList (comctl32.dll)
 * ========================================================================= */
static HBITMAP make_dib(int w, int h, DWORD fill_argb)
{
    typedef HBITMAP (WINAPI *fn_CDS)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    fn_CDS pCDS = (fn_CDS)gpa(L"gdi32.dll", "CreateDIBSection");
    if (!pCDS) return NULL;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = pCDS(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hb && bits) {
        DWORD *px = (DWORD *)bits;
        int n = w * h;
        for (int i = 0; i < n; i++) px[i] = fill_argb;
    }
    return hb;
}

static HBITMAP make_mask_bmp(int w, int h)
{
    typedef HBITMAP (WINAPI *fn_CB)(int, int, UINT, UINT, const void *);
    fn_CB pCB = (fn_CB)gpa(L"gdi32.dll", "CreateBitmap");
    if (!pCB) return NULL;
    BYTE bits[64];
    memset(bits, 0x00, sizeof(bits));
    return pCB(w, h, 1, 1, bits);
}

static void probe_sec5_imagelist(void)
{
    typedef BOOL          (WINAPI *fn_ICCE)(const SW_INITCOMMONCONTROLSEX *);
    typedef SW_HIMAGELIST (WINAPI *fn_ILCreate)(int, int, UINT, int, int);
    typedef BOOL          (WINAPI *fn_ILDestroy)(SW_HIMAGELIST);
    typedef int           (WINAPI *fn_ILGetCount)(SW_HIMAGELIST);
    typedef BOOL          (WINAPI *fn_ILSetCount)(SW_HIMAGELIST, UINT);
    typedef BOOL          (WINAPI *fn_ILGetSize)(SW_HIMAGELIST, int *, int *);
    typedef BOOL          (WINAPI *fn_ILSetSize)(SW_HIMAGELIST, int, int);
    typedef COLORREF      (WINAPI *fn_ILGetBk)(SW_HIMAGELIST);
    typedef COLORREF      (WINAPI *fn_ILSetBk)(SW_HIMAGELIST, COLORREF);
    typedef int           (WINAPI *fn_ILAdd)(SW_HIMAGELIST, HBITMAP, HBITMAP);
    typedef BOOL          (WINAPI *fn_ILRepl)(SW_HIMAGELIST, int, HBITMAP, HBITMAP);
    typedef BOOL          (WINAPI *fn_ILCopy)(SW_HIMAGELIST, int, SW_HIMAGELIST, int, UINT);
    typedef SW_HIMAGELIST (WINAPI *fn_ILDup)(SW_HIMAGELIST);
    typedef BOOL          (WINAPI *fn_ILRem)(SW_HIMAGELIST, int);
    typedef SW_HIMAGELIST (WINAPI *fn_ILMerge)(SW_HIMAGELIST, int, SW_HIMAGELIST, int, int, int);
    typedef BOOL          (WINAPI *fn_DelObj)(HGDIOBJ);

    fn_ICCE       pICCE   = (fn_ICCE)gpa(L"comctl32.dll", "InitCommonControlsEx");
    fn_ILCreate   pCreate = (fn_ILCreate)gpa(L"comctl32.dll", "ImageList_Create");
    fn_ILDestroy  pDestr  = (fn_ILDestroy)gpa(L"comctl32.dll", "ImageList_Destroy");
    fn_ILGetCount pGetCnt = (fn_ILGetCount)gpa(L"comctl32.dll", "ImageList_GetImageCount");
    fn_ILSetCount pSetCnt = (fn_ILSetCount)gpa(L"comctl32.dll", "ImageList_SetImageCount");
    fn_ILGetSize  pGetSz  = (fn_ILGetSize)gpa(L"comctl32.dll", "ImageList_GetIconSize");
    fn_ILSetSize  pSetSz  = (fn_ILSetSize)gpa(L"comctl32.dll", "ImageList_SetIconSize");
    fn_ILGetBk    pGetBk  = (fn_ILGetBk)gpa(L"comctl32.dll", "ImageList_GetBkColor");
    fn_ILSetBk    pSetBk  = (fn_ILSetBk)gpa(L"comctl32.dll", "ImageList_SetBkColor");
    fn_ILAdd      pAdd    = (fn_ILAdd)gpa(L"comctl32.dll", "ImageList_Add");
    fn_ILRepl     pRepl   = (fn_ILRepl)gpa(L"comctl32.dll", "ImageList_Replace");
    fn_ILCopy     pCopy   = (fn_ILCopy)gpa(L"comctl32.dll", "ImageList_Copy");
    fn_ILDup      pDup    = (fn_ILDup)gpa(L"comctl32.dll", "ImageList_Duplicate");
    fn_ILRem      pRem    = (fn_ILRem)gpa(L"comctl32.dll", "ImageList_Remove");
    fn_ILMerge    pMerge  = (fn_ILMerge)gpa(L"comctl32.dll", "ImageList_Merge");
    fn_DelObj     pDelObj = (fn_DelObj)gpa(L"gdi32.dll", "DeleteObject");

    char k[128], ex[256];

    /* 5a. InitCommonControlsEx */
    static const struct { const char *name; int is_null; DWORD sz; DWORD icc; } icce[] = {
        { "null",        1, 0u,  0u },
        { "sz_0",        0, 0u,  SW_ICC_STANDARD_CLASSES },
        { "sz_4",        0, 4u,  SW_ICC_STANDARD_CLASSES },
        { "sz_12",       0, 12u, SW_ICC_STANDARD_CLASSES },
        { "icc_0",       0, 8u,  0u },
        { "std",         0, 8u,  SW_ICC_STANDARD_CLASSES },
        { "win95",       0, 8u,  SW_ICC_WIN95_CLASSES },
        { "listview",    0, 8u,  SW_ICC_LISTVIEW_CLASSES },
        { "combo",       0, 8u,  SW_ICC_TREEVIEW_CLASSES | SW_ICC_BAR_CLASSES | SW_ICC_TAB_CLASSES },
        { "unk_hi",      0, 8u,  0x80000000u },
        { "unk_all",     0, 8u,  0xFFFFFFFFu }
    };
    for (size_t i = 0; i < CNT(icce); i++) {
        snprintf(k, sizeof(k), "cc.icce.%s", icce[i].name);
        if (!pICCE) { emit(k, "SKIP", "-", "-"); continue; }
        SW_INITCOMMONCONTROLSEX s; s.dwSize = icce[i].sz; s.dwICC = icce[i].icc;
        volatile BOOL ok = FALSE; volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = pICCE(icce[i].is_null ? NULL : &s);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else emit_bool(k, ok, g, "-");
        probe_try_done();
    }

    /* 5b. ImageList_Create matrix */
    static const struct { const char *name; int cx, cy; UINT fl; int init, grow; } ilc[] = {
        { "0x0",         0,  0,  SW_ILC_COLOR32,                0,  1 },
        { "0x16",        0,  16, SW_ILC_COLOR32,                0,  1 },
        { "16x0",        16, 0,  SW_ILC_COLOR32,                0,  1 },
        { "neg1x16",     -1, 16, SW_ILC_COLOR32,                0,  1 },
        { "16xneg1",     16, -1, SW_ILC_COLOR32,                0,  1 },
        { "16_c32_mask", 16, 16, SW_ILC_COLOR32 | SW_ILC_MASK,  4,  4 },
        { "16_c24",      16, 16, SW_ILC_COLOR24,                2,  2 },
        { "16_c32_0_0",  16, 16, SW_ILC_COLOR32,                0,  0 },
        { "16_neg_init", 16, 16, SW_ILC_COLOR32,               -1,  4 },
        { "16_neg_grow", 16, 16, SW_ILC_COLOR32,                4, -1 },
        { "16_c8",       16, 16, SW_ILC_COLOR8,                 1,  1 },
        { "16_cdef",     16, 16, SW_ILC_COLOR,                  1,  1 },
        { "32_c32_mask", 32, 32, SW_ILC_COLOR32 | SW_ILC_MASK,  1,  1 }
    };
    for (size_t i = 0; i < CNT(ilc); i++) {
        snprintf(k, sizeof(k), "il.create.%s", ilc[i].name);
        if (!pCreate) { emit(k, "SKIP", "-", "-"); continue; }
        SW_HIMAGELIST volatile h = NULL;
        volatile DWORD g = 0;
        probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = pCreate(ilc[i].cx, ilc[i].cy, ilc[i].fl, ilc[i].init, ilc[i].grow);
            g = GetLastError();
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24]; fmt_gle(gb, sizeof(gb), g);
            int cnt = (h && pGetCnt) ? pGetCnt(h) : -1;
            int sx = -1, sy = -1;
            if (h && pGetSz) pGetSz(h, &sx, &sy);
            if (h && pDestr) pDestr(h);
            snprintf(ex, sizeof(ex), "cnt=%d;sz=%dx%d", cnt, sx, sy);
            emit(k, h ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }

    /* Stateful ImageList probes */
    SW_HIMAGELIST il  = pCreate ? pCreate(16, 16, SW_ILC_COLOR32 | SW_ILC_MASK, 4, 4) : NULL;
    SW_HIMAGELIST il2 = pCreate ? pCreate(16, 16, SW_ILC_COLOR24, 2, 2) : NULL;
    HBITMAP bmp16a = make_dib(16, 16, 0xFF112233u);
    HBITMAP bmp16b = make_dib(16, 16, 0xFF445566u);
    HBITMAP bmp32s = make_dib(32, 16, 0xFF778899u);
    HBITMAP bmp8   = make_dib(8, 8,   0xFFAA00BBu);
    HBITMAP mask16 = make_mask_bmp(16, 16);

    /* 5c. GetImageCount / GetIconSize / SetIconSize / SetImageCount / BkColor */
    {
        snprintf(k, sizeof(k), "il.count.fresh");
        if (!pGetCnt || !il) emit(k, "SKIP", "-", "-");
        else emit_int(k, pGetCnt(il), GLE_SENTINEL, "-");

        snprintf(k, sizeof(k), "il.count.null");
        if (!pGetCnt) emit(k, "SKIP", "-", "-");
        else {
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pGetCnt(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_int(k, r, g, "-");
            probe_try_done();
        }

        static const struct { const char *name; int nh; int nx; int ny; } gsz[] = {
            { "valid",     0, 0, 0 },
            { "null_himl", 1, 0, 0 },
            { "null_cx",   0, 1, 0 },
            { "null_cy",   0, 0, 1 },
            { "null_xy",   0, 1, 1 }
        };
        for (size_t i = 0; i < CNT(gsz); i++) {
            snprintf(k, sizeof(k), "il.getsz.%s", gsz[i].name);
            if (!pGetSz || (!gsz[i].nh && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile int sx = SENT_I32, sy = SENT_I32; volatile DWORD g = 0;
            probe_try_begin();
                int tx = SENT_I32, ty = SENT_I32; SetLastError(GLE_SENTINEL);
                ok = pGetSz(gsz[i].nh ? NULL : il, gsz[i].nx ? NULL : &tx, gsz[i].ny ? NULL : &ty);
                g = GetLastError(); sx = tx; sy = ty;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cx=%d;cy=%d", sx, sy);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        /* BkColor */
        snprintf(k, sizeof(k), "il.bk.default_masked");
        if (!pGetBk || !il) emit(k, "SKIP", "-", "-");
        else emit_u32(k, pGetBk(il), GLE_SENTINEL, "-");

        snprintf(k, sizeof(k), "il.bk.default_nomask");
        if (!pGetBk || !il2) emit(k, "SKIP", "-", "-");
        else emit_u32(k, pGetBk(il2), GLE_SENTINEL, "-");

        snprintf(k, sizeof(k), "il.bk.get_null");
        if (!pGetBk) emit(k, "SKIP", "-", "-");
        else {
            volatile COLORREF c = SENT_U32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pGetBk(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_u32(k, c, g, "-");
            probe_try_done();
        }

        static const struct { const char *name; COLORREF clr; int nh; } sbk[] = {
            { "rgb",     0x00112233u,    0 },
            { "none",    SW_CLR_NONE,    0 },
            { "default", SW_CLR_DEFAULT, 0 },
            { "null",    0x00112233u,    1 }
        };
        for (size_t i = 0; i < CNT(sbk); i++) {
            snprintf(k, sizeof(k), "il.bk.set.%s", sbk[i].name);
            if (!pSetBk || (!sbk[i].nh && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile COLORREF prev = SENT_U32; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                prev = pSetBk(sbk[i].nh ? NULL : il, sbk[i].clr);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                COLORREF now = (!sbk[i].nh && pGetBk) ? pGetBk(il) : SENT_U32;
                snprintf(ex, sizeof(ex), "now=0x%08lx", (unsigned long)now);
                emit_u32(k, prev, g, ex);
            }
            probe_try_done();
        }
        if (il && pSetBk) pSetBk(il, SW_CLR_NONE);

        /* SetImageCount */
        static const struct { const char *name; UINT cnt; int nh; } scnt[] = {
            { "grow_5",   5u, 0 },
            { "shrink_2", 2u, 0 },
            { "zero",     0u, 0 },
            { "null",     2u, 1 }
        };
        for (size_t i = 0; i < CNT(scnt); i++) {
            snprintf(k, sizeof(k), "il.setcnt.%s", scnt[i].name);
            if (!pSetCnt || (!scnt[i].nh && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pSetCnt(scnt[i].nh ? NULL : il, scnt[i].cnt);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int now = (!scnt[i].nh && pGetCnt) ? pGetCnt(il) : -1;
                snprintf(ex, sizeof(ex), "cnt=%d", now);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        /* SetIconSize */
        if (il && pSetCnt) pSetCnt(il, 2u);
        static const struct { const char *name; int cx, cy; int nh; } ssz[] = {
            { "24x24",    24, 24, 0 },
            { "back_16",  16, 16, 0 },
            { "0x16",     0,  16, 0 },
            { "16x0",     16, 0,  0 },
            { "neg1x16",  -1, 16, 0 },
            { "null",     16, 16, 1 }
        };
        for (size_t i = 0; i < CNT(ssz); i++) {
            snprintf(k, sizeof(k), "il.setsz.%s", ssz[i].name);
            if (!pSetSz || (!ssz[i].nh && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pSetSz(ssz[i].nh ? NULL : il, ssz[i].cx, ssz[i].cy);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int sx = -1, sy = -1, cnt = -1;
                if (!ssz[i].nh && pGetSz) pGetSz(il, &sx, &sy);
                if (!ssz[i].nh && pGetCnt) cnt = pGetCnt(il);
                snprintf(ex, sizeof(ex), "sz=%dx%d;cnt=%d", sx, sy, cnt);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* 5d. ImageList_Add */
    {
        struct { const char *name; SW_HIMAGELIST h; HBITMAP bmp; HBITMAP msk; } adds[] = {
            { "dib16_nomask", il,   bmp16a, NULL },
            { "dib16_mask",   il,   bmp16b, mask16 },
            { "strip32x16",   il,   bmp32s, NULL },
            { "nomask_list",  il2,  bmp16a, NULL },
            { "small_8x8",    il,   bmp8,   NULL },
            { "null_bmp",     il,   NULL,   NULL },
            { "null_himl",    NULL, bmp16a, NULL }
        };
        for (size_t i = 0; i < CNT(adds); i++) {
            snprintf(k, sizeof(k), "il.add.%s", adds[i].name);
            if (!pAdd || (!adds[i].h && i != 6) || (!adds[i].bmp && i != 5)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile int idx = SENT_I32; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                idx = pAdd(adds[i].h, adds[i].bmp, adds[i].msk);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int cnt = (adds[i].h && pGetCnt) ? pGetCnt(adds[i].h) : -1;
                snprintf(ex, sizeof(ex), "cnt=%d", cnt);
                emit_int(k, idx, g, ex);
            }
            probe_try_done();
        }
    }
    /* il now has 4 images (0..3), il2 has 1 image (0) */

    /* 5e. ImageList_Replace */
    {
        struct { const char *name; SW_HIMAGELIST h; int idx; HBITMAP bmp; HBITMAP msk; } reps[] = {
            { "idx0_nomask", il,   0,  bmp16b, NULL },
            { "idx1_mask",   il,   1,  bmp16a, mask16 },
            { "neg1",        il,  -1,  bmp16a, NULL },
            { "oob_99",      il,  99,  bmp16a, NULL },
            { "null_bmp",    il,   0,  NULL,   NULL },
            { "null_himl",   NULL, 0,  bmp16a, NULL }
        };
        for (size_t i = 0; i < CNT(reps); i++) {
            snprintf(k, sizeof(k), "il.replace.%s", reps[i].name);
            if (!pRepl || (i < 5 && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pRepl(reps[i].h, reps[i].idx, reps[i].bmp, reps[i].msk);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
    }

    /* 5f. ImageList_Copy */
    {
        struct { const char *name; SW_HIMAGELIST hd; int id; SW_HIMAGELIST hs; int is; UINT fl; } cps[] = {
            { "move_0_1",  il,   1,  il,   0,  SW_ILCF_MOVE },
            { "swap_0_2",  il,   2,  il,   0,  SW_ILCF_SWAP },
            { "same_idx",  il,   0,  il,   0,  SW_ILCF_MOVE },
            { "cross_il",  il2,  0,  il,   0,  SW_ILCF_MOVE },
            { "oob_dst",   il,  99,  il,   0,  SW_ILCF_MOVE },
            { "oob_src",   il,   0,  il,  99,  SW_ILCF_MOVE },
            { "neg_idx",   il,  -1,  il,   0,  SW_ILCF_MOVE },
            { "null_dst",  NULL, 0,  il,   0,  SW_ILCF_MOVE },
            { "null_src",  il,   0,  NULL, 0,  SW_ILCF_MOVE }
        };
        for (size_t i = 0; i < CNT(cps); i++) {
            snprintf(k, sizeof(k), "il.copy.%s", cps[i].name);
            if (!pCopy || !il || (i == 3 && !il2)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pCopy(cps[i].hd, cps[i].id, cps[i].hs, cps[i].is, cps[i].fl);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
    }

    /* 5g. ImageList_Duplicate */
    {
        snprintf(k, sizeof(k), "il.dup.valid");
        if (!pDup || !il) emit(k, "SKIP", "-", "-");
        else {
            SW_HIMAGELIST volatile d = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); d = pDup(il); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int cnt = (d && pGetCnt) ? pGetCnt(d) : -1;
                int sx = -1, sy = -1;
                if (d && pGetSz) pGetSz(d, &sx, &sy);
                if (d && pDestr) pDestr(d);
                snprintf(ex, sizeof(ex), "cnt=%d;sz=%dx%d", cnt, sx, sy);
                emit(k, d ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "il.dup.null");
        if (!pDup) emit(k, "SKIP", "-", "-");
        else {
            SW_HIMAGELIST volatile d = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); d = pDup(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                if (d && pDestr) pDestr(d);
                emit(k, d ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
        }
    }

    /* 5h. ImageList_Merge */
    {
        struct { const char *name; SW_HIMAGELIST h1; int i1; SW_HIMAGELIST h2; int i2; int dx, dy; } mrg[] = {
            { "valid_0_0",  il,   0,  il2,  0,  0,  0 },
            { "valid_off",  il,   0,  il2,  0,  4,  8 },
            { "oob_i1",     il,  99,  il2,  0,  0,  0 },
            { "oob_i2",     il,   0,  il2, 99,  0,  0 },
            { "null_h1",    NULL, 0,  il2,  0,  0,  0 },
            { "null_h2",    il,   0,  NULL, 0,  0,  0 }
        };
        for (size_t i = 0; i < CNT(mrg); i++) {
            snprintf(k, sizeof(k), "il.merge.%s", mrg[i].name);
            if (!pMerge || (i < 4 && (!il || !il2))) { emit(k, "SKIP", "-", "-"); continue; }
            SW_HIMAGELIST volatile m = NULL; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                m = pMerge(mrg[i].h1, mrg[i].i1, mrg[i].h2, mrg[i].i2, mrg[i].dx, mrg[i].dy);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int cnt = (m && pGetCnt) ? pGetCnt(m) : -1;
                int sx = -1, sy = -1;
                if (m && pGetSz) pGetSz(m, &sx, &sy);
                if (m && pDestr) pDestr(m);
                snprintf(ex, sizeof(ex), "cnt=%d;sz=%dx%d", cnt, sx, sy);
                emit(k, m ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }
    }

    /* 5i. ImageList_Remove */
    {
        struct { const char *name; SW_HIMAGELIST h; int idx; } rms[] = {
            { "idx0",     il,   0 },
            { "oob_99",   il,  99 },
            { "neg2",     il,  -2 },
            { "all_neg1", il,  -1 },
            { "all_empty",il,  -1 },
            { "null_himl",NULL, 0 }
        };
        for (size_t i = 0; i < CNT(rms); i++) {
            snprintf(k, sizeof(k), "il.remove.%s", rms[i].name);
            if (!pRem || (i < 5 && !il)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pRem(rms[i].h, rms[i].idx);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int cnt = (rms[i].h && pGetCnt) ? pGetCnt(rms[i].h) : -1;
                snprintf(ex, sizeof(ex), "cnt=%d", cnt);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* 5j. ImageList_Destroy */
    {
        snprintf(k, sizeof(k), "il.destroy.valid");
        if (!pDestr || !il) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDestr(il); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
            il = NULL;
        }
        if (il2 && pDestr) { pDestr(il2); il2 = NULL; }

        snprintf(k, sizeof(k), "il.destroy.null");
        if (!pDestr) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDestr(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
    }

    if (pDelObj) {
        if (bmp16a) pDelObj(bmp16a);
        if (bmp16b) pDelObj(bmp16b);
        if (bmp32s) pDelObj(bmp32s);
        if (bmp8)   pDelObj(bmp8);
        if (mask16) pDelObj(mask16);
    }
}

/* =========================================================================
 * Matrix 6: ComCtl32 DPA & DSA (comctl32.dll)
 * ========================================================================= */
static int CALLBACK dpa_cmp_tok(void *p1, void *p2, LPARAM dir)
{
    uintptr_t a = (uintptr_t)p1;
    uintptr_t b = (uintptr_t)p2;
    int r = (a < b) ? -1 : (a > b ? 1 : 0);
    return (dir < 0) ? -r : r;
}

typedef struct {
    uint32_t id;
    uint32_t v1;
    uint32_t v2;
    uint32_t v3;
} SW_DSA_ITEM;

_Static_assert(sizeof(SW_DSA_ITEM) == 16u, "SW_DSA_ITEM size");

static int sw_da_count(void *hda)
{
    return hda ? *(int *)hda : -1;
}

static void probe_sec6_dpa_dsa(void)
{
    typedef SW_HDPA (WINAPI *fn_DPACreate)(int);
    typedef SW_HDPA (WINAPI *fn_DPACreateEx)(int, HANDLE);
    typedef BOOL    (WINAPI *fn_DPADestroy)(SW_HDPA);
    typedef int     (WINAPI *fn_DPAInsert)(SW_HDPA, int, void *);
    typedef void *  (WINAPI *fn_DPAGet)(SW_HDPA, INT_PTR);
    typedef BOOL    (WINAPI *fn_DPASet)(SW_HDPA, int, void *);
    typedef void *  (WINAPI *fn_DPADel)(SW_HDPA, int);
    typedef BOOL    (WINAPI *fn_DPADelAll)(SW_HDPA);
    typedef BOOL    (WINAPI *fn_DPASort)(SW_HDPA, SW_PFNDACOMPARE, LPARAM);
    typedef int     (WINAPI *fn_DPASearch)(SW_HDPA, void *, int, SW_PFNDACOMPARE, LPARAM, UINT);
    typedef SW_HDPA (WINAPI *fn_DPAClone)(SW_HDPA, SW_HDPA);

    typedef SW_HDSA (WINAPI *fn_DSACreate)(int, int);
    typedef BOOL    (WINAPI *fn_DSADestroy)(SW_HDSA);
    typedef int     (WINAPI *fn_DSAInsert)(SW_HDSA, int, const void *);
    typedef BOOL    (WINAPI *fn_DSAGet)(SW_HDSA, int, void *);
    typedef void *  (WINAPI *fn_DSAGetPtr)(SW_HDSA, int);
    typedef BOOL    (WINAPI *fn_DSASet)(SW_HDSA, int, const void *);
    typedef BOOL    (WINAPI *fn_DSADel)(SW_HDSA, int);
    typedef BOOL    (WINAPI *fn_DSADelAll)(SW_HDSA);
    typedef SW_HDSA (WINAPI *fn_DSAClone)(SW_HDSA);

    fn_DPACreate   pDpaCr   = (fn_DPACreate)gpa_ord(L"comctl32.dll", "DPA_Create", 328);
    fn_DPACreateEx pDpaCrEx = (fn_DPACreateEx)gpa_ord(L"comctl32.dll", "DPA_CreateEx", 340);
    fn_DPADestroy  pDpaDst  = (fn_DPADestroy)gpa_ord(L"comctl32.dll", "DPA_Destroy", 329);
    fn_DPAInsert   pDpaIns  = (fn_DPAInsert)gpa_ord(L"comctl32.dll", "DPA_InsertPtr", 334);
    fn_DPAGet      pDpaGet  = (fn_DPAGet)gpa_ord(L"comctl32.dll", "DPA_GetPtr", 332);
    fn_DPASet      pDpaSet  = (fn_DPASet)gpa_ord(L"comctl32.dll", "DPA_SetPtr", 335);
    fn_DPADel      pDpaDel  = (fn_DPADel)gpa_ord(L"comctl32.dll", "DPA_DeletePtr", 336);
    fn_DPADelAll   pDpaDAll = (fn_DPADelAll)gpa_ord(L"comctl32.dll", "DPA_DeleteAllPtrs", 337);
    fn_DPASort     pDpaSort = (fn_DPASort)gpa_ord(L"comctl32.dll", "DPA_Sort", 338);
    fn_DPASearch   pDpaSrch = (fn_DPASearch)gpa_ord(L"comctl32.dll", "DPA_Search", 339);
    fn_DPAClone    pDpaCln  = (fn_DPAClone)gpa_ord(L"comctl32.dll", "DPA_Clone", 331);

    fn_DSACreate   pDsaCr   = (fn_DSACreate)gpa_ord(L"comctl32.dll", "DSA_Create", 320);
    fn_DSADestroy  pDsaDst  = (fn_DSADestroy)gpa_ord(L"comctl32.dll", "DSA_Destroy", 321);
    fn_DSAInsert   pDsaIns  = (fn_DSAInsert)gpa_ord(L"comctl32.dll", "DSA_InsertItem", 324);
    fn_DSAGet      pDsaGet  = (fn_DSAGet)gpa_ord(L"comctl32.dll", "DSA_GetItem", 322);
    fn_DSAGetPtr   pDsaGPtr = (fn_DSAGetPtr)gpa_ord(L"comctl32.dll", "DSA_GetItemPtr", 323);
    fn_DSASet      pDsaSet  = (fn_DSASet)gpa_ord(L"comctl32.dll", "DSA_SetItem", 325);
    fn_DSADel      pDsaDel  = (fn_DSADel)gpa_ord(L"comctl32.dll", "DSA_DeleteItem", 326);
    fn_DSADelAll   pDsaDAll = (fn_DSADelAll)gpa_ord(L"comctl32.dll", "DSA_DeleteAllItems", 327);
    fn_DSAClone    pDsaCln  = (fn_DSAClone)gpa(L"comctl32.dll", "DSA_Clone");

    char k[128], ex[256];
    #define TOK(n) ((void *)(uintptr_t)(n))

    /* 6a. DPA_Create & DPA_CreateEx */
    static const struct { const char *name; int grow; } dpcr[] = {
        { "grow_0",    0 },
        { "grow_4",    4 },
        { "grow_neg1", -1 },
        { "grow_16",   16 }
    };
    for (size_t i = 0; i < CNT(dpcr); i++) {
        snprintf(k, sizeof(k), "dpa.create.%s", dpcr[i].name);
        if (!pDpaCr) { emit(k, "SKIP", "-", "-"); continue; }
        SW_HDPA volatile h = NULL; volatile DWORD g = 0;
        probe_try_begin(); SetLastError(GLE_SENTINEL); h = pDpaCr(dpcr[i].grow); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24]; fmt_gle(gb, sizeof(gb), g);
            int cnt = h ? sw_da_count(h) : -1;
            if (h && pDpaDst) pDpaDst(h);
            snprintf(ex, sizeof(ex), "cnt=%d", cnt);
            emit(k, h ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }

    static const struct { const char *name; int grow; int use_heap; } dpcrex[] = {
        { "4_nullheap",    4,  0 },
        { "4_procheap",    4,  1 },
        { "0_nullheap",    0,  0 },
        { "neg1_nullheap", -1, 0 }
    };
    for (size_t i = 0; i < CNT(dpcrex); i++) {
        snprintf(k, sizeof(k), "dpa.createex.%s", dpcrex[i].name);
        if (!pDpaCrEx) { emit(k, "SKIP", "-", "-"); continue; }
        SW_HDPA volatile h = NULL; volatile DWORD g = 0;
        HANDLE hp = dpcrex[i].use_heap ? GetProcessHeap() : NULL;
        probe_try_begin(); SetLastError(GLE_SENTINEL); h = pDpaCrEx(dpcrex[i].grow, hp); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24]; fmt_gle(gb, sizeof(gb), g);
            int cnt = h ? sw_da_count(h) : -1;
            if (h && pDpaDst) pDpaDst(h);
            snprintf(ex, sizeof(ex), "cnt=%d", cnt);
            emit(k, h ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }

    /* Stateful DPA operations */
    SW_HDPA dpa = pDpaCr ? pDpaCr(4) : NULL;

    /* DPA_InsertPtr */
    {
        struct { const char *name; SW_HDPA h; int idx; void *val; } ins[] = {
            { "append_10",  dpa,  SW_DA_APPEND, TOK(10) },
            { "append_20",  dpa,  SW_DA_APPEND, TOK(20) },
            { "front_5",    dpa,  0,            TOK(5) },
            { "mid_15",     dpa,  2,            TOK(15) },
            { "oob_100",    dpa,  100,          TOK(30) },
            { "null_item",  dpa,  SW_DA_APPEND, NULL },
            { "neg1",       dpa,  -1,           TOK(99) },
            { "neg5",       dpa,  -5,           TOK(99) },
            { "null_hdpa",  NULL, 0,            TOK(99) }
        };
        for (size_t i = 0; i < CNT(ins); i++) {
            snprintf(k, sizeof(k), "dpa.insert.%s", ins[i].name);
            if (!pDpaIns || (i < 8 && !dpa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDpaIns(ins[i].h, ins[i].idx, ins[i].val); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", ins[i].h ? sw_da_count(ins[i].h) : -1);
                emit_int(k, r, g, ex);
            }
            probe_try_done();
        }
    }
    /* dpa: [5, 10, 15, 20, 30, 0] (cnt=6) */

    /* DPA_GetPtr */
    {
        struct { const char *name; SW_HDPA h; INT_PTR idx; } gets[] = {
            { "idx0",      dpa,  0 },
            { "idx2",      dpa,  2 },
            { "idx4",      dpa,  4 },
            { "idx5_null", dpa,  5 },
            { "neg1",      dpa, -1 },
            { "oob_6",     dpa,  6 },
            { "oob_100",   dpa,  100 },
            { "null_hdpa", NULL, 0 }
        };
        for (size_t i = 0; i < CNT(gets); i++) {
            snprintf(k, sizeof(k), "dpa.get.%s", gets[i].name);
            if (!pDpaGet || (i < 7 && !dpa)) { emit(k, "SKIP", "-", "-"); continue; }
            void *volatile p = TOK(0xDEAD); volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); p = pDpaGet(gets[i].h, gets[i].idx); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_int(k, (long long)(uintptr_t)p, g, "-");
            probe_try_done();
        }
    }

    /* DPA_SetPtr (including auto-grow beyond count) */
    {
        struct { const char *name; SW_HDPA h; int idx; void *val; } sets[] = {
            { "valid_1",   dpa,  1,   TOK(11) },
            { "grow_8",    dpa,  8,   TOK(88) },
            { "neg1",      dpa, -1,   TOK(99) },
            { "null_hdpa", NULL, 0,   TOK(99) }
        };
        for (size_t i = 0; i < CNT(sets); i++) {
            snprintf(k, sizeof(k), "dpa.set.%s", sets[i].name);
            if (!pDpaSet || (i < 3 && !dpa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaSet(sets[i].h, sets[i].idx, sets[i].val); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (i == 1 && dpa && pDpaGet) {
                    snprintf(ex, sizeof(ex), "cnt=%d;v6=%lu;v7=%lu;v8=%lu",
                             sw_da_count(dpa),
                             (unsigned long)(uintptr_t)pDpaGet(dpa, 6),
                             (unsigned long)(uintptr_t)pDpaGet(dpa, 7),
                             (unsigned long)(uintptr_t)pDpaGet(dpa, 8));
                } else {
                    snprintf(ex, sizeof(ex), "cnt=%d", sets[i].h ? sw_da_count(sets[i].h) : -1);
                }
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* DPA_DeletePtr & DPA_DeleteAllPtrs */
    {
        struct { const char *name; SW_HDPA h; int idx; } dels[] = {
            { "idx0",      dpa,  0 },
            { "mid_2",     dpa,  2 },
            { "oob_99",    dpa,  99 },
            { "neg1",      dpa, -1 },
            { "null_hdpa", NULL, 0 }
        };
        for (size_t i = 0; i < CNT(dels); i++) {
            snprintf(k, sizeof(k), "dpa.del.%s", dels[i].name);
            if (!pDpaDel || (i < 4 && !dpa)) { emit(k, "SKIP", "-", "-"); continue; }
            void *volatile p = TOK(0xDEAD); volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); p = pDpaDel(dels[i].h, dels[i].idx); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", dels[i].h ? sw_da_count(dels[i].h) : -1);
                emit_int(k, (long long)(uintptr_t)p, g, ex);
            }
            probe_try_done();
        }

        for (int pass = 0; pass < 3; pass++) {
            const char *tag = pass == 0 ? "nonempty" : (pass == 1 ? "empty" : "null");
            SW_HDPA tgt = pass == 2 ? NULL : dpa;
            snprintf(k, sizeof(k), "dpa.delall.%s", tag);
            if (!pDpaDAll || (pass < 2 && !dpa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaDAll(tgt); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", tgt ? sw_da_count(tgt) : -1);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* DPA_Sort & DPA_Search */
    if (dpa && pDpaIns) {
        static const uintptr_t vals[] = { 50, 10, 40, 20, 30 };
        for (size_t i = 0; i < CNT(vals); i++) pDpaIns(dpa, SW_DA_APPEND, TOK(vals[i]));
    }
    {
        /* Linear search before sorting */
        struct { const char *name; void *find; int start; UINT opt; } lsrch[] = {
            { "lin_found",    TOK(20), 0,  0u },
            { "lin_miss",     TOK(99), 0,  0u },
            { "lin_start2",   TOK(20), 2,  0u },
            { "lin_past",     TOK(50), 1,  0u },
            { "lin_start_neg",TOK(10), -1, 0u },
            { "lin_start_oob",TOK(10), 10, 0u }
        };
        for (size_t i = 0; i < CNT(lsrch); i++) {
            snprintf(k, sizeof(k), "dpa.search.%s", lsrch[i].name);
            if (!pDpaSrch || !dpa) { emit(k, "SKIP", "-", "-"); continue; }
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pDpaSrch(dpa, lsrch[i].find, lsrch[i].start, dpa_cmp_tok, 1, lsrch[i].opt);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_int(k, r, g, "-");
            probe_try_done();
        }

        /* Sort asc, verify order, sort desc, sort back asc */
        snprintf(k, sizeof(k), "dpa.sort.asc");
        if (!pDpaSort || !dpa || !pDpaGet) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaSort(dpa, dpa_cmp_tok, 1); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "ord=%lu,%lu,%lu,%lu,%lu",
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 0),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 1),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 2),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 3),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 4));
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dpa.sort.desc");
        if (!pDpaSort || !dpa || !pDpaGet) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaSort(dpa, dpa_cmp_tok, -1); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "ord=%lu,%lu,%lu,%lu,%lu",
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 0),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 1),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 2),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 3),
                         (unsigned long)(uintptr_t)pDpaGet(dpa, 4));
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dpa.sort.null_hdpa");
        if (!pDpaSort) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaSort(NULL, dpa_cmp_tok, 1); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dpa.sort.null_cmp");
        if (!pDpaSort || !dpa) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaSort(dpa, NULL, 1); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }

        /* Re-sort ascending [10, 20, 30, 40, 50] for binary search */
        if (dpa && pDpaSort) pDpaSort(dpa, dpa_cmp_tok, 1);
        struct { const char *name; void *find; UINT opt; } bsrch[] = {
            { "bin_10",      TOK(10), SW_DPAS_SORTED },
            { "bin_30",      TOK(30), SW_DPAS_SORTED },
            { "bin_50",      TOK(50), SW_DPAS_SORTED },
            { "bin_miss_lo", TOK(5),  SW_DPAS_SORTED },
            { "bin_miss_mid",TOK(25), SW_DPAS_SORTED },
            { "bin_miss_hi", TOK(55), SW_DPAS_SORTED },
            { "insb_lo",     TOK(5),  SW_DPAS_SORTED | SW_DPAS_INSERTBEFORE },
            { "insb_mid",    TOK(25), SW_DPAS_SORTED | SW_DPAS_INSERTBEFORE },
            { "insb_hi",     TOK(55), SW_DPAS_SORTED | SW_DPAS_INSERTBEFORE },
            { "insb_hit",    TOK(30), SW_DPAS_SORTED | SW_DPAS_INSERTBEFORE },
            { "insa_lo",     TOK(5),  SW_DPAS_SORTED | SW_DPAS_INSERTAFTER },
            { "insa_mid",    TOK(25), SW_DPAS_SORTED | SW_DPAS_INSERTAFTER },
            { "insa_hi",     TOK(55), SW_DPAS_SORTED | SW_DPAS_INSERTAFTER },
            { "insa_hit",    TOK(30), SW_DPAS_SORTED | SW_DPAS_INSERTAFTER }
        };
        for (size_t i = 0; i < CNT(bsrch); i++) {
            snprintf(k, sizeof(k), "dpa.search.%s", bsrch[i].name);
            if (!pDpaSrch || !dpa) { emit(k, "SKIP", "-", "-"); continue; }
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pDpaSrch(dpa, bsrch[i].find, 0, dpa_cmp_tok, 1, bsrch[i].opt);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_int(k, r, g, "-");
            probe_try_done();
        }

        /* Duplicates [10, 20, 20, 20, 30] INSERTBEFORE vs INSERTAFTER */
        SW_HDPA ddup = pDpaCr ? pDpaCr(4) : NULL;
        if (ddup && pDpaIns) {
            pDpaIns(ddup, SW_DA_APPEND, TOK(10));
            pDpaIns(ddup, SW_DA_APPEND, TOK(20));
            pDpaIns(ddup, SW_DA_APPEND, TOK(20));
            pDpaIns(ddup, SW_DA_APPEND, TOK(20));
            pDpaIns(ddup, SW_DA_APPEND, TOK(30));
        }
        snprintf(k, sizeof(k), "dpa.search.dup_insbefore");
        if (!pDpaSrch || !ddup) emit(k, "SKIP", "-", "-");
        else emit_int(k, pDpaSrch(ddup, TOK(20), 0, dpa_cmp_tok, 1, SW_DPAS_SORTED | SW_DPAS_INSERTBEFORE), GLE_SENTINEL, "-");

        snprintf(k, sizeof(k), "dpa.search.dup_insafter");
        if (!pDpaSrch || !ddup) emit(k, "SKIP", "-", "-");
        else emit_int(k, pDpaSrch(ddup, TOK(20), 0, dpa_cmp_tok, 1, SW_DPAS_SORTED | SW_DPAS_INSERTAFTER), GLE_SENTINEL, "-");
        if (ddup && pDpaDst) pDpaDst(ddup);

        snprintf(k, sizeof(k), "dpa.search.null_hdpa");
        if (!pDpaSrch) emit(k, "SKIP", "-", "-");
        else {
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDpaSrch(NULL, TOK(10), 0, dpa_cmp_tok, 1, 0); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_int(k, r, g, "-");
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dpa.search.null_cmp");
        if (!pDpaSrch || !dpa) emit(k, "SKIP", "-", "-");
        else {
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDpaSrch(dpa, TOK(10), 0, NULL, 1, 0); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_int(k, r, g, "-");
            probe_try_done();
        }
    }

    /* DPA_Clone */
    {
        snprintf(k, sizeof(k), "dpa.clone.new");
        if (!pDpaCln || !dpa || !pDpaGet || !pDpaSet) emit(k, "SKIP", "-", "-");
        else {
            SW_HDPA volatile c = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pDpaCln(dpa, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int cnt = c ? sw_da_count(c) : -1;
                unsigned long v0 = c ? (unsigned long)(uintptr_t)pDpaGet(c, 0) : 0;
                int indep = 0;
                if (c) {
                    pDpaSet(c, 0, TOK(999));
                    indep = (pDpaGet(dpa, 0) == TOK(10));
                    if (pDpaDst) pDpaDst(c);
                }
                snprintf(ex, sizeof(ex), "cnt=%d;v0=%lu;indep=%d", cnt, v0, indep);
                emit(k, c ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dpa.clone.into_existing");
        if (!pDpaCln || !dpa || !pDpaCr || !pDpaGet) emit(k, "SKIP", "-", "-");
        else {
            SW_HDPA dst = pDpaCr(2);
            SW_HDPA volatile c = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pDpaCln(dpa, dst); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                snprintf(ex, sizeof(ex), "same=%d;cnt=%d;v4=%lu",
                         c == dst, c ? sw_da_count(c) : -1,
                         c ? (unsigned long)(uintptr_t)pDpaGet(c, 4) : 0);
                emit(k, c ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
            if (dst && pDpaDst) pDpaDst(dst);
        }

        snprintf(k, sizeof(k), "dpa.clone.null_src");
        if (!pDpaCln) emit(k, "SKIP", "-", "-");
        else {
            SW_HDPA volatile c = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pDpaCln(NULL, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                if (c && pDpaDst) pDpaDst(c);
                emit(k, c ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
        }
    }

    /* DPA_Destroy */
    {
        snprintf(k, sizeof(k), "dpa.destroy.valid");
        if (!pDpaDst || !dpa) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaDst(dpa); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
            dpa = NULL;
        }

        snprintf(k, sizeof(k), "dpa.destroy.null");
        if (!pDpaDst) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDpaDst(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
    }

    /* 6b. DSA Matrix */
    static const struct { const char *name; int sz; int grow; } dscr[] = {
        { "sz0_g4",    0,  4 },
        { "szneg_g4", -1,  4 },
        { "sz16_g0",  16,  0 },
        { "sz16_gneg",16, -1 },
        { "sz16_g4",  16,  4 },
        { "sz1_g4",    1,  4 }
    };
    for (size_t i = 0; i < CNT(dscr); i++) {
        snprintf(k, sizeof(k), "dsa.create.%s", dscr[i].name);
        if (!pDsaCr) { emit(k, "SKIP", "-", "-"); continue; }
        SW_HDSA volatile h = NULL; volatile DWORD g = 0;
        probe_try_begin(); SetLastError(GLE_SENTINEL); h = pDsaCr(dscr[i].sz, dscr[i].grow); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            char gb[24]; fmt_gle(gb, sizeof(gb), g);
            int cnt = h ? sw_da_count(h) : -1;
            if (h && pDsaDst) pDsaDst(h);
            snprintf(ex, sizeof(ex), "cnt=%d", cnt);
            emit(k, h ? "NONNULL" : "NULL", gb, ex);
        }
        probe_try_done();
    }

    SW_HDSA dsa = pDsaCr ? pDsaCr((int)sizeof(SW_DSA_ITEM), 4) : NULL;
    SW_DSA_ITEM it1 = { 101u, 1u, 2u, 3u };
    SW_DSA_ITEM it2 = { 102u, 4u, 5u, 6u };
    SW_DSA_ITEM it3 = { 103u, 7u, 8u, 9u };
    SW_DSA_ITEM it4 = { 104u, 10u, 11u, 12u };
    SW_DSA_ITEM it5 = { 105u, 13u, 14u, 15u };

    /* DSA_InsertItem */
    {
        struct { const char *name; SW_HDSA h; int idx; const SW_DSA_ITEM *it; } dins[] = {
            { "append_101", dsa,  SW_DA_APPEND, &it1 },
            { "append_102", dsa,  SW_DA_APPEND, &it2 },
            { "front_103",  dsa,  0,            &it3 },
            { "mid_104",    dsa,  1,            &it4 },
            { "oob_100",    dsa,  100,          &it5 },
            { "neg1",       dsa,  -1,           &it1 },
            { "null_hdsa",  NULL, 0,            &it1 }
        };
        for (size_t i = 0; i < CNT(dins); i++) {
            snprintf(k, sizeof(k), "dsa.insert.%s", dins[i].name);
            if (!pDsaIns || (i < 6 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile int r = SENT_I32; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDsaIns(dins[i].h, dins[i].idx, dins[i].it); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", dins[i].h ? sw_da_count(dins[i].h) : -1);
                emit_int(k, r, g, ex);
            }
            probe_try_done();
        }
        /* Probe NULL pitem on a separate DSA so main dsa stays strictly 5 initialized items */
        snprintf(k, sizeof(k), "dsa.insert.null_item");
        if (!pDsaIns || !pDsaCr) emit(k, "SKIP", "-", "-");
        else {
            SW_HDSA tmp = pDsaCr((int)sizeof(SW_DSA_ITEM), 4);
            if (!tmp) emit(k, "SKIP", "-", "-");
            else {
                volatile int r = SENT_I32; volatile DWORD g = 0;
                probe_try_begin(); SetLastError(GLE_SENTINEL); r = pDsaIns(tmp, SW_DA_APPEND, NULL); g = GetLastError(); probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "cnt=%d", sw_da_count(tmp));
                    emit_int(k, r, g, ex);
                }
                probe_try_done();
                if (pDsaDst) pDsaDst(tmp);
            }
        }
    }
    /* dsa: [103, 104, 101, 102, 105] (cnt=5) */

    /* DSA_GetItem & DSA_GetItemPtr */
    {
        struct { const char *name; SW_HDSA h; int idx; int null_out; } dgets[] = {
            { "idx0",      dsa,  0,  0 },
            { "idx1",      dsa,  1,  0 },
            { "idx4",      dsa,  4,  0 },
            { "neg1",      dsa, -1,  0 },
            { "oob_5",     dsa,  5,  0 },
            { "oob_99",    dsa,  99, 0 },
            { "null_out",  dsa,  0,  1 },
            { "null_hdsa", NULL, 0,  0 }
        };
        for (size_t i = 0; i < CNT(dgets); i++) {
            snprintf(k, sizeof(k), "dsa.getitem.%s", dgets[i].name);
            if (!pDsaGet || (i < 7 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            SW_DSA_ITEM out; memset(&out, FILL_BYTE, sizeof(out));
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = pDsaGet(dgets[i].h, dgets[i].idx, dgets[i].null_out ? NULL : &out);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (ok && !dgets[i].null_out) {
                    snprintf(ex, sizeof(ex), "id=%lu;v1=%lu;v3=%lu",
                             (unsigned long)out.id, (unsigned long)out.v1, (unsigned long)out.v3);
                } else {
                    snprintf(ex, sizeof(ex), "mut=%d", buf_mutated(&out, sizeof(out)));
                }
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        struct { const char *name; SW_HDSA h; int idx; } dgptr[] = {
            { "idx0",      dsa,  0 },
            { "idx4",      dsa,  4 },
            { "neg1",      dsa, -1 },
            { "oob_5",     dsa,  5 },
            { "null_hdsa", NULL, 0 }
        };
        for (size_t i = 0; i < CNT(dgptr); i++) {
            snprintf(k, sizeof(k), "dsa.getptr.%s", dgptr[i].name);
            if (!pDsaGPtr || (i < 4 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            SW_DSA_ITEM *volatile p = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); p = (SW_DSA_ITEM *)pDsaGPtr(dgptr[i].h, dgptr[i].idx); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                if (p) snprintf(ex, sizeof(ex), "id=%lu;v2=%lu", (unsigned long)p->id, (unsigned long)p->v2);
                else snprintf(ex, sizeof(ex), "-");
                emit(k, p ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }
    }

    /* DSA_SetItem */
    {
        SW_DSA_ITEM upd = { 777u, 11u, 22u, 33u };
        SW_DSA_ITEM grw = { 888u, 44u, 55u, 66u };
        struct { const char *name; SW_HDSA h; int idx; const SW_DSA_ITEM *it; } dsets[] = {
            { "valid_0",   dsa,  0,  &upd },
            { "grow_7",    dsa,  7,  &grw },
            { "neg1",      dsa, -1,  &upd },
            { "null_item", dsa,  0,  NULL },
            { "null_hdsa", NULL, 0,  &upd }
        };
        for (size_t i = 0; i < CNT(dsets); i++) {
            snprintf(k, sizeof(k), "dsa.set.%s", dsets[i].name);
            if (!pDsaSet || (i < 4 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDsaSet(dsets[i].h, dsets[i].idx, dsets[i].it); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (i == 0 && ok && pDsaGet) {
                    SW_DSA_ITEM chk; memset(&chk, 0, sizeof(chk));
                    pDsaGet(dsa, 0, &chk);
                    snprintf(ex, sizeof(ex), "cnt=%d;id=%lu", sw_da_count(dsa), (unsigned long)chk.id);
                } else if (i == 1 && ok && pDsaGet) {
                    SW_DSA_ITEM chk; memset(&chk, 0, sizeof(chk));
                    pDsaGet(dsa, 7, &chk);
                    snprintf(ex, sizeof(ex), "cnt=%d;id7=%lu", sw_da_count(dsa), (unsigned long)chk.id);
                } else {
                    snprintf(ex, sizeof(ex), "cnt=%d", dsets[i].h ? sw_da_count(dsets[i].h) : -1);
                }
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* DSA_Clone (before deleting items) */
    {
        snprintf(k, sizeof(k), "dsa.clone.valid");
        if (!pDsaCln || !dsa || !pDsaGet || !pDsaSet) emit(k, "SKIP", "-", "-");
        else {
            SW_HDSA volatile c = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pDsaCln(dsa); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                int cnt = c ? sw_da_count(c) : -1;
                SW_DSA_ITEM c0, orig0, mod = { 999u, 0, 0, 0 };
                memset(&c0, 0, sizeof(c0)); memset(&orig0, 0, sizeof(orig0));
                int indep = 0;
                if (c) {
                    pDsaGet(c, 0, &c0);
                    pDsaSet(c, 0, &mod);
                    pDsaGet(dsa, 0, &orig0);
                    indep = (orig0.id == c0.id);
                    if (pDsaDst) pDsaDst(c);
                }
                snprintf(ex, sizeof(ex), "cnt=%d;id0=%lu;indep=%d", cnt, (unsigned long)c0.id, indep);
                emit(k, c ? "NONNULL" : "NULL", gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "dsa.clone.null");
        if (!pDsaCln) emit(k, "SKIP", "-", "-");
        else {
            SW_HDSA volatile c = NULL; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); c = pDsaCln(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char gb[24]; fmt_gle(gb, sizeof(gb), g);
                if (c && pDsaDst) pDsaDst(c);
                emit(k, c ? "NONNULL" : "NULL", gb, "-");
            }
            probe_try_done();
        }
    }

    /* DSA_DeleteItem & DSA_DeleteAllItems */
    {
        struct { const char *name; SW_HDSA h; int idx; } ddels[] = {
            { "idx0",      dsa,  0 },
            { "mid_2",     dsa,  2 },
            { "neg1",      dsa, -1 },
            { "oob_99",    dsa,  99 },
            { "null_hdsa", NULL, 0 }
        };
        for (size_t i = 0; i < CNT(ddels); i++) {
            snprintf(k, sizeof(k), "dsa.del.%s", ddels[i].name);
            if (!pDsaDel || (i < 4 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDsaDel(ddels[i].h, ddels[i].idx); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", ddels[i].h ? sw_da_count(ddels[i].h) : -1);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        for (int pass = 0; pass < 3; pass++) {
            const char *tag = pass == 0 ? "nonempty" : (pass == 1 ? "empty" : "null");
            SW_HDSA tgt = pass == 2 ? NULL : dsa;
            snprintf(k, sizeof(k), "dsa.delall.%s", tag);
            if (!pDsaDAll || (pass < 2 && !dsa)) { emit(k, "SKIP", "-", "-"); continue; }
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDsaDAll(tgt); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cnt=%d", tgt ? sw_da_count(tgt) : -1);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* DSA_Destroy */
    {
        snprintf(k, sizeof(k), "dsa.destroy.valid");
        if (!pDsaDst || !dsa) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDsaDst(dsa); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
            dsa = NULL;
        }

        snprintf(k, sizeof(k), "dsa.destroy.null");
        if (!pDsaDst) emit(k, "SKIP", "-", "-");
        else {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = pDsaDst(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_bool(k, ok, g, "-");
            probe_try_done();
        }
    }

    #undef TOK
}

int main(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CoInitEx)(LPVOID, DWORD);
    typedef void    (STDAPICALLTYPE *fn_CoUninit)(void);

    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    int com_ok = (pCoInit && SUCCEEDED(pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */)));

    printf("key\tret\tgle\textra\n");

    probe_sec1_cmdline();
    probe_sec2_shell_helpers();
    probe_sec3_ole_guid_mem();
    probe_sec4_ole_streams();
    probe_sec5_imagelist();
    probe_sec6_dpa_dsa();

    if (com_ok && pCoUninit) pCoUninit();
    fflush(stdout);
    return 0;
}
