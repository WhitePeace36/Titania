/*
 * sweep17_oracle.c - Sweep Pack 17: PE Loader, Resources, ActCtx/SxS, TLS,
 *                    DLL Search/Paths, Heap/Global/Local/VirtualLock, Debug/VEH
 *
 * Covers 6 deterministic, CI-safe Windows 11 10.0.26100 matrices:
 *   1. PE Loader & DLL Search (GetModuleHandleExW/A, GetModuleFileNameW/A,
 *      LoadLibraryExW, GetProcAddress, Set/GetDllDirectoryW, Add/RemoveDllDirectory,
 *      SetDefaultDllDirectories)
 *   2. Resources (FindResourceExW, SizeofResource, LoadResource, LockResource,
 *      EnumResourceTypesExW/NamesExW/LanguagesExW, Begin/EndUpdateResourceW)
 *   3. Activation Contexts / SxS (CreateActCtxW/A, AddRef/ReleaseActCtx,
 *      Activate/DeactivateActCtx, GetCurrentActCtx, QueryActCtxW,
 *      FindActCtxSectionStringW, FindActCtxSectionGuid)
 *   4. TLS (TlsAlloc/GetValue/SetValue/Free, out-of-range & expansion boundaries,
 *      LastError clearing/preservation on TlsGetValue)
 *   5. Heap / Global / Local / VirtualLock / WriteWatch (HeapCreate..Destroy,
 *      HeapSet/QueryInformation, GlobalAlloc..Free, LocalAlloc..Free,
 *      VirtualLock/Unlock, GetWriteWatch/ResetWriteWatch)
 *   6. VEH/VCH & Debugging / ErrorMode (Add/RemoveVectoredException/ContinueHandler,
 *      IsDebuggerPresent, CheckRemoteDebuggerPresent, OutputDebugStringA/W,
 *      Get/SetThreadErrorMode)
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC (cl /O2 /std:c11)
 * and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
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
#define FILL_BYTE    0xA5u
#define BOGUS_HANDLE ((HANDLE)(uintptr_t)0xDEADBEE0u)
#define BOGUS_HMOD   ((HMODULE)(uintptr_t)0xDEAD0000u)
#define SW_RT_VERSION_W MAKEINTRESOURCEW(16)

/* =========================================================================
 * Manual constants (avoid SDK header version drift)
 * ========================================================================= */
#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR     0x00000100u
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR  0x00000200u
#define LOAD_LIBRARY_SEARCH_USER_DIRS        0x00000400u
#define LOAD_LIBRARY_SEARCH_SYSTEM32         0x00000800u
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS     0x00001000u
#endif
#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE       0x00000020u
#endif
#ifndef LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
#define LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE   0x00000040u
#endif
#ifndef RESOURCE_ENUM_LN
#define RESOURCE_ENUM_LN                     0x0001u
#define RESOURCE_ENUM_MUI                    0x0002u
#endif
#ifndef WRITE_WATCH_FLAG_RESET
#define WRITE_WATCH_FLAG_RESET               0x01u
#endif
#ifndef QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX
#define QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX  0x00000004u
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE  0x00000008u
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS  0x00000010u
#define QUERY_ACTCTX_FLAG_NO_ADDREF          0x80000000u
#endif
#ifndef DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION
#define DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION 0x00000001u
#endif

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

static void emit_hdl_fn(const char *key, HANDLE h, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, (h && h != INVALID_HANDLE_VALUE) ? "NONNULL" : (h == INVALID_HANDLE_VALUE ? "INVHDL" : "NULL"), gb, extra);
}

/* Sequence ret before GetLastError() across MSVC right-to-left arg eval */
#define emit_bool(k_, v_, gle_, ex_) do { const char *_ek = (k_); BOOL _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_bool_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_u32(k_, v_, gle_, ex_)  do { const char *_ek = (k_); DWORD _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_u32_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_int(k_, v_, gle_, ex_)  do { const char *_ek = (k_); long long _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_int_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_ptr(k_, v_, gle_, ex_)  do { const char *_ek = (k_); const void *_ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_ptr_fn(_ek, _ev, _eg, _ex); } while (0)
#define emit_hdl(k_, v_, gle_, ex_)  do { const char *_ek = (k_); HANDLE _ev = (v_); DWORD _eg = (gle_); const char *_ex = (ex_); emit_hdl_fn(_ek, _ev, _eg, _ex); } while (0)

/* =========================================================================
 * Section 1: PE Loader & DLL Search Paths
 * ========================================================================= */
static void probe_sec1_loader(void)
{
    char k[128], ex[256];
    HMODULE hSelf = GetModuleHandleW(NULL);
    HMODULE hK32  = GetModuleHandleW(L"kernel32.dll");
    void *pSleep  = (void *)(uintptr_t)GetProcAddress(hK32, "Sleep");
    int stack_var = 42;

    /* --- 1A. GetModuleHandleExW / A --- */
    {
        struct { const char *name; DWORD flags; LPCWSTR mod; int null_out; HMODULE expect; } gmhw[] = {
            { "null_f0",         0,                                                  NULL,                       0, hSelf },
            { "null_unchg",      GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,       NULL,                       0, hSelf },
            { "k32_f0",          0,                                                  L"kernel32.dll",            0, hK32  },
            { "k32_unchg",       GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,       L"kernel32.dll",            0, hK32  },
            { "k32_pin",         GET_MODULE_HANDLE_EX_FLAG_PIN,                      L"kernel32.dll",            0, hK32  },
            { "pin_and_unchg",   GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", 0, NULL },
            { "missing_f0",      0,                                                  L"__no_such_sw17__.dll",    0, NULL  },
            { "missing_unchg",   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,       L"__no_such_sw17__.dll",    0, NULL  },
            { "empty_f0",        0,                                                  L"",                        0, NULL  },
            { "badflag_8",       0x00000008u,                                        L"kernel32.dll",            0, NULL  },
            { "badflag_hi",      0x80000000u,                                        L"kernel32.dll",            0, NULL  },
            { "badflag_all",     0xFFFFFFFFu,                                        L"kernel32.dll",            0, NULL  },
            { "null_out_valid",  GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,       L"kernel32.dll",            1, NULL  },
            { "null_out_miss",   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,       L"__no_such_sw17__.dll",    1, NULL  },
            { "addr_self_unchg", GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(uintptr_t)&probe_sec1_loader, 0, hSelf },
            { "addr_k32_unchg",  GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)pSleep, 0, hK32 },
            { "addr_k32_f0",     GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,             (LPCWSTR)pSleep,            0, hK32  },
            { "addr_stack",      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(uintptr_t)&stack_var, 0, NULL },
            { "addr_bogus",      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(uintptr_t)0x1234u, 0, NULL },
            { "addr_null",       GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, 0, NULL },
            { "addr_pin_unchg",  GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)pSleep, 0, NULL }
        };
        for (size_t i = 0; i < CNT(gmhw); i++) {
            HMODULE out = BOGUS_HMOD;
            snprintf(k, sizeof(k), "ldr.gmhexw.%s", gmhw[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = GetModuleHandleExW(gmhw[i].flags, gmhw[i].mod, gmhw[i].null_out ? NULL : &out);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (gmhw[i].null_out) snprintf(ex, sizeof(ex), "-");
                else snprintf(ex, sizeof(ex), "out=%s,eq=%d",
                              out == NULL ? "NULL" : (out == BOGUS_HMOD ? "SENT" : "MOD"),
                              (gmhw[i].expect && out == gmhw[i].expect) ? 1 : 0);
                emit_bool(k, ok, g, ex);
                if (ok && !gmhw[i].null_out && out &&
                    !(gmhw[i].flags & (GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT | GET_MODULE_HANDLE_EX_FLAG_PIN))) {
                    FreeLibrary(out);
                }
            }
            probe_try_done();
        }

        /* GetModuleHandleExA parity */
        struct { const char *name; DWORD flags; LPCSTR mod; int null_out; } gmha[] = {
            { "null_unchg",   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, 0 },
            { "k32_unchg",    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", 0 },
            { "miss_unchg",   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "__no_such_sw17__.dll", 0 },
            { "empty",        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "", 0 },
            { "pin_unchg",    GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", 0 },
            { "addr_k32",     GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)pSleep, 0 },
            { "addr_stack",   GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)(uintptr_t)&stack_var, 0 },
            { "null_out",     GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", 1 }
        };
        for (size_t i = 0; i < CNT(gmha); i++) {
            HMODULE out = BOGUS_HMOD;
            snprintf(k, sizeof(k), "ldr.gmhexa.%s", gmha[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = GetModuleHandleExA(gmha[i].flags, gmha[i].mod, gmha[i].null_out ? NULL : &out);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "out=%s",
                         gmha[i].null_out ? "-" : (out == NULL ? "NULL" : (out == BOGUS_HMOD ? "SENT" : "MOD")));
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* --- 1B. GetModuleFileNameW / A truncation & handle matrix --- */
    {
        struct { const char *name; HMODULE h; DWORD cap; int null_buf; } gmfn[] = {
            { "self_cap0",   NULL,       0,        0 },
            { "self_cap1",   NULL,       1,        0 },
            { "self_cap2",   NULL,       2,        0 },
            { "self_cap5",   NULL,       5,        0 },
            { "self_full",   NULL,       MAX_PATH, 0 },
            { "k32_cap0",    hK32,       0,        0 },
            { "k32_cap1",    hK32,       1,        0 },
            { "k32_cap4",    hK32,       4,        0 },
            { "k32_full",    hK32,       MAX_PATH, 0 },
            { "bogus_full",  BOGUS_HMOD, MAX_PATH, 0 },
            { "h1_full",     (HMODULE)(uintptr_t)1u, MAX_PATH, 0 },
            { "null_buf0",   NULL,       0,        1 }
        };
        for (size_t i = 0; i < CNT(gmfn); i++) {
            WCHAR wbuf[MAX_PATH];
            memset(wbuf, FILL_BYTE, sizeof(wbuf));
            snprintf(k, sizeof(k), "ldr.gmfnw.%s", gmfn[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = GetModuleFileNameW(gmfn[i].h, gmfn[i].null_buf ? NULL : wbuf, gmfn[i].cap);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int nul_at_end = (!gmfn[i].null_buf && gmfn[i].cap > 0 && wbuf[gmfn[i].cap - 1] == 0) ? 1 : 0;
                int eq_cap = (gmfn[i].cap > 0 && r == gmfn[i].cap) ? 1 : 0;
                int ok_len = (r > 0 && r < gmfn[i].cap) ? 1 : 0;
                if (gmfn[i].cap <= 5)
                    snprintf(ex, sizeof(ex), "r=%lu,nul_end=%d,mut=%d", (unsigned long)r, nul_at_end,
                             (!gmfn[i].null_buf && gmfn[i].cap) ? buf_mutated(wbuf, gmfn[i].cap * sizeof(WCHAR)) : 0);
                else
                    snprintf(ex, sizeof(ex), "ok_len=%d,eq_cap=%d,zero=%d", ok_len, eq_cap, r == 0 ? 1 : 0);
                emit_bool(k, r > 0, g, ex);
            }
            probe_try_done();

            char abuf[MAX_PATH];
            memset(abuf, FILL_BYTE, sizeof(abuf));
            snprintf(k, sizeof(k), "ldr.gmfna.%s", gmfn[i].name);
            r = 0; g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = GetModuleFileNameA(gmfn[i].h, gmfn[i].null_buf ? NULL : abuf, gmfn[i].cap);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int nul_at_end = (!gmfn[i].null_buf && gmfn[i].cap > 0 && abuf[gmfn[i].cap - 1] == 0) ? 1 : 0;
                int eq_cap = (gmfn[i].cap > 0 && r == gmfn[i].cap) ? 1 : 0;
                int ok_len = (r > 0 && r < gmfn[i].cap) ? 1 : 0;
                if (gmfn[i].cap <= 5)
                    snprintf(ex, sizeof(ex), "r=%lu,nul_end=%d,mut=%d", (unsigned long)r, nul_at_end,
                             (!gmfn[i].null_buf && gmfn[i].cap) ? buf_mutated(abuf, gmfn[i].cap) : 0);
                else
                    snprintf(ex, sizeof(ex), "ok_len=%d,eq_cap=%d,zero=%d", ok_len, eq_cap, r == 0 ? 1 : 0);
                emit_bool(k, r > 0, g, ex);
            }
            probe_try_done();
        }
    }

    /* --- 1C. LoadLibraryExW flag & mutual-exclusion matrix --- */
    {
        static const struct { const char *name; LPCWSTR dll; HANDLE hfile; DWORD flags; } llc[] = {
            { "miss_f0",            L"__no_such_sw17__.dll", NULL, 0 },
            { "miss_datafile",      L"__no_such_sw17__.dll", NULL, LOAD_LIBRARY_AS_DATAFILE },
            { "miss_imgres",        L"__no_such_sw17__.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE },
            { "miss_sys32",         L"__no_such_sw17__.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32 },
            { "miss_defdirs",       L"__no_such_sw17__.dll", NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS },
            { "miss_altered",       L"__no_such_sw17__.dll", NULL, LOAD_WITH_ALTERED_SEARCH_PATH },
            { "mutex_alt_sys32",    L"kernel32.dll",         NULL, LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_SYSTEM32 },
            { "mutex_alt_def",      L"kernel32.dll",         NULL, LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS },
            { "mutex_alt_app",      L"kernel32.dll",         NULL, LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_APPLICATION_DIR },
            { "rel_dll_load_dir",   L"kernel32.dll",         NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR },
            { "hfile_nonnull",      L"kernel32.dll",         (HANDLE)(uintptr_t)1u, 0 },
            { "badflag_4",          L"kernel32.dll",         NULL, 0x00000004u },
            { "badflag_hi",         L"kernel32.dll",         NULL, 0x80000000u },
            { "badflag_all",        L"kernel32.dll",         NULL, 0xFFFFFFFFu },
            { "null_name",          NULL,                    NULL, 0 },
            { "empty_name",         L"",                     NULL, 0 },
            { "k32_f0",             L"kernel32.dll",         NULL, 0 },
            { "k32_sys32",          L"kernel32.dll",         NULL, LOAD_LIBRARY_SEARCH_SYSTEM32 },
            { "k32_defdirs",        L"kernel32.dll",         NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS },
            { "ver_datafile",       L"version.dll",          NULL, LOAD_LIBRARY_AS_DATAFILE },
            { "ver_imgres",         L"version.dll",          NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE },
            { "ver_df_imgres",      L"version.dll",          NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE },
            { "ver_df_excl",        L"version.dll",          NULL, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE },
            { "ver_dont_resolve",   L"version.dll",          NULL, DONT_RESOLVE_DLL_REFERENCES }
        };
        for (size_t i = 0; i < CNT(llc); i++) {
            snprintf(k, sizeof(k), "ldr.llexw.%s", llc[i].name);
            volatile HMODULE m = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            m = LoadLibraryExW(llc[i].dll, llc[i].hfile, llc[i].flags);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "low2=%u", (unsigned)((uintptr_t)m & 3u));
                emit_ptr(k, m, g, m ? ex : "-");
                if (m) FreeLibrary(m);
            }
            probe_try_done();
        }
    }

    /* --- 1D. GetProcAddress matrix --- */
    {
        HMODULE hData = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        struct { const char *name; HMODULE m; LPCSTR proc; } gpac[] = {
            { "k32_valid",    hK32,       "GetLastError" },
            { "k32_miss",     hK32,       "__no_such_export_sw17__" },
            { "k32_empty",    hK32,       "" },
            { "k32_null",     hK32,       NULL },
            { "k32_ord0",     hK32,       (LPCSTR)(uintptr_t)0u },
            { "k32_ord1",     hK32,       (LPCSTR)(uintptr_t)1u },
            { "k32_ord_max",  hK32,       (LPCSTR)(uintptr_t)0xFFFFu },
            { "null_mod",     NULL,       "GetLastError" },
            { "bogus_mod",    BOGUS_HMOD, "GetLastError" },
            { "datafile_mod", hData,      "GetFileVersionInfoSizeW" }
        };
        for (size_t i = 0; i < CNT(gpac); i++) {
            snprintf(k, sizeof(k), "ldr.gpa.%s", gpac[i].name);
            volatile FARPROC p = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            p = GetProcAddress(gpac[i].m, gpac[i].proc);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_ptr(k, (const void *)(uintptr_t)p, g, "-");
            probe_try_done();
        }
        if (hData) FreeLibrary(hData);
    }

    /* --- 1E. DLL Search Directory APIs --- */
    {
        typedef PVOID (WINAPI *fn_ADD)(PCWSTR);
        typedef BOOL  (WINAPI *fn_RDD)(PVOID);
        typedef BOOL  (WINAPI *fn_SDDD)(DWORD);
        fn_ADD  pADD  = (fn_ADD)gpa(L"kernel32.dll", "AddDllDirectory");
        fn_RDD  pRDD  = (fn_RDD)gpa(L"kernel32.dll", "RemoveDllDirectory");
        fn_SDDD pSDDD = (fn_SDDD)gpa(L"kernel32.dll", "SetDefaultDllDirectories");

        WCHAR dbuf[MAX_PATH];
        SetLastError(GLE_SENTINEL);
        DWORD r0 = GetDllDirectoryW(MAX_PATH, dbuf);
        emit_u32("ldr.dlldir.get_init", r0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        emit_bool("ldr.dlldir.set_sys32", SetDllDirectoryW(L"C:\\Windows\\System32"), GetLastError(), "-");

        static const DWORD caps[] = { 0, 1, 5, MAX_PATH };
        for (size_t i = 0; i < CNT(caps); i++) {
            memset(dbuf, FILL_BYTE, sizeof(dbuf));
            snprintf(k, sizeof(k), "ldr.dlldir.get_cap%lu", (unsigned long)caps[i]);
            SetLastError(GLE_SENTINEL);
            DWORD r = GetDllDirectoryW(caps[i], caps[i] ? dbuf : NULL);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "eq_sys32=%d", (caps[i] == MAX_PATH && wcscmp(dbuf, L"C:\\Windows\\System32") == 0) ? 1 : 0);
            emit_u32(k, r, g, caps[i] == MAX_PATH ? ex : "-");
        }

        SetLastError(GLE_SENTINEL);
        emit_bool("ldr.dlldir.set_empty", SetDllDirectoryW(L""), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("ldr.dlldir.get_after_empty", GetDllDirectoryW(MAX_PATH, dbuf), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("ldr.dlldir.set_null_restore", SetDllDirectoryW(NULL), GetLastError(), "-");

        if (pADD && pRDD) {
            static const struct { const char *name; PCWSTR dir; } addc[] = {
                { "null",     NULL },
                { "empty",    L"" },
                { "relative", L"relative\\dir" },
                { "sys32",    L"C:\\Windows\\System32" }
            };
            for (size_t i = 0; i < CNT(addc); i++) {
                snprintf(k, sizeof(k), "ldr.adddir.%s", addc[i].name);
                volatile PVOID ck = NULL; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ck = pADD(addc[i].dir);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    emit_ptr(k, ck, g, "-");
                    if (ck) {
                        SetLastError(GLE_SENTINEL);
                        BOOL r1 = pRDD(ck);
                        emit_bool("ldr.remdir.valid", r1, GetLastError(), "-");
                    }
                }
                probe_try_done();
            }
            /* Note: RemoveDllDirectory(NULL) AVs while holding LdrpDllDirectoryLock on Win11, deadlocking later LoadLibraryExW. */
        }

        if (pSDDD) {
            static const struct { const char *name; DWORD flags; } sdc[] = {
                { "zero",         0 },
                { "bad_1",        1 },
                { "dll_load_dir", LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR },
                { "bad_all",      0xFFFFFFFFu },
                { "sys32",        LOAD_LIBRARY_SEARCH_SYSTEM32 },
                { "defdirs",      LOAD_LIBRARY_SEARCH_DEFAULT_DIRS }
            };
            for (size_t i = 0; i < CNT(sdc); i++) {
                snprintf(k, sizeof(k), "ldr.setdefdirs.%s", sdc[i].name);
                SetLastError(GLE_SENTINEL);
                emit_bool(k, pSDDD(sdc[i].flags), GetLastError(), "-");
            }
        }
    }
}

/* =========================================================================
 * Section 2: Resources
 * ========================================================================= */
static volatile LONG g_enum_res_cnt = 0;
static BOOL CALLBACK enum_type_count_cb(HMODULE m, LPWSTR t, LONG_PTR lp)
{
    (void)m; (void)t;
    InterlockedIncrement(&g_enum_res_cnt);
    return lp ? TRUE : FALSE; /* lp==0 -> stop immediately */
}
static BOOL CALLBACK enum_name_count_cb(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{
    (void)m; (void)t; (void)n;
    InterlockedIncrement(&g_enum_res_cnt);
    return lp ? TRUE : FALSE;
}

static void probe_sec2_resources(void)
{
    char k[128], ex[256];
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");

    /* FindResourceExW matrix */
    {
        struct { const char *name; HMODULE m; LPCWSTR type; LPCWSTR rname; WORD lang; } frc[] = {
            { "k32_ver_l0",      hK32,       SW_RT_VERSION_W,          MAKEINTRESOURCEW(1), 0 },
            { "k32_ver_enus",    hK32,       SW_RT_VERSION_W,          MAKEINTRESOURCEW(1), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US) },
            { "k32_ver_badlang", hK32,       SW_RT_VERSION_W,          MAKEINTRESOURCEW(1), 0x7FFFu },
            { "k32_miss_type",   hK32,       MAKEINTRESOURCEW(999), MAKEINTRESOURCEW(1), 0 },
            { "k32_miss_name",   hK32,       SW_RT_VERSION_W,          L"NO_SUCH_SW17",     0 },
            { "k32_null_type",   hK32,       NULL,                MAKEINTRESOURCEW(1), 0 },
            { "k32_null_name",   hK32,       SW_RT_VERSION_W,          NULL,                0 },
            { "self_miss",       NULL,       SW_RT_VERSION_W,          MAKEINTRESOURCEW(1), 0 },
            { "bogus_mod",       BOGUS_HMOD, SW_RT_VERSION_W,          MAKEINTRESOURCEW(1), 0 }
        };
        for (size_t i = 0; i < CNT(frc); i++) {
            snprintf(k, sizeof(k), "res.findex.%s", frc[i].name);
            volatile HRSRC hr = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            hr = FindResourceExW(frc[i].m, frc[i].type, frc[i].rname, frc[i].lang);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code); else emit_ptr(k, hr, g, "-");
            probe_try_done();
        }
    }

    /* SizeofResource / LoadResource / LockResource */
    {
        HRSRC hrOk = FindResourceExW(hK32, SW_RT_VERSION_W, MAKEINTRESOURCEW(1), 0);
        SetLastError(GLE_SENTINEL);
        DWORD sz = SizeofResource(hK32, hrOk);
        emit_bool("res.sizeof.k32_ver", sz > 0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        emit_u32("res.sizeof.null_hrsrc", SizeofResource(hK32, NULL), GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        HGLOBAL hg = LoadResource(hK32, hrOk);
        emit_ptr("res.load.k32_ver", hg, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        emit_ptr("res.load.null_hrsrc", LoadResource(hK32, NULL), GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        LPVOID lp = LockResource(hg);
        emit_ptr("res.lock.k32_ver", lp, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        emit_ptr("res.lock.null", LockResource(NULL), GetLastError(), "-");

        /* Bogus module guarded */
        {
            volatile DWORD bsz = 0; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); bsz = SizeofResource(BOGUS_HMOD, hrOk); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("res.sizeof.bogus_mod", _exc_code); else emit_u32("res.sizeof.bogus_mod", bsz, g, "-");
            probe_try_done();

            volatile HGLOBAL bhg = NULL; g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); bhg = LoadResource(BOGUS_HMOD, hrOk); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("res.load.bogus_mod", _exc_code); else emit_ptr("res.load.bogus_mod", bhg, g, "-");
            probe_try_done();
        }
    }

    /* EnumResourceTypesExW & EnumResourceNamesExW */
    {
        typedef BOOL (WINAPI *fn_ERTE)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR, DWORD, LANGID);
        typedef BOOL (WINAPI *fn_ERNE)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR, DWORD, LANGID);
        fn_ERTE pERTE = (fn_ERTE)gpa(L"kernel32.dll", "EnumResourceTypesExW");
        fn_ERNE pERNE = (fn_ERNE)gpa(L"kernel32.dll", "EnumResourceNamesExW");

        static const struct { const char *name; HMODULE m; DWORD flags; int null_cb; LONG_PTR cont; } etc[] = {
            { "k32_f0_all",     NULL, 0,                             0, 1 },
            { "k32_ln_all",     NULL, RESOURCE_ENUM_LN,              0, 1 },
            { "k32_mui_all",    NULL, RESOURCE_ENUM_MUI,             0, 1 },
            { "k32_ln_stop",    NULL, RESOURCE_ENUM_LN,              0, 0 },
            { "k32_badflag",    NULL, 0x80000000u,                   0, 1 },
            { "k32_null_cb",    NULL, RESOURCE_ENUM_LN,              1, 1 },
            { "bogus_mod",      BOGUS_HMOD, RESOURCE_ENUM_LN,        0, 1 }
        };
        for (size_t i = 0; i < CNT(etc); i++) {
            HMODULE mod = etc[i].m ? etc[i].m : hK32;
            snprintf(k, sizeof(k), "res.enumtypes.%s", etc[i].name);
            if (!pERTE) { emit(k, "SKIP", "-", "-"); continue; }
            g_enum_res_cnt = 0;
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = pERTE(mod, etc[i].null_cb ? NULL : enum_type_count_cb, etc[i].cont, etc[i].flags, 0);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "gt0=%d", g_enum_res_cnt > 0 ? 1 : 0);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        if (pERNE) {
            g_enum_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok1 = pERNE(hK32, SW_RT_VERSION_W, enum_name_count_cb, 1, RESOURCE_ENUM_LN, 0);
            snprintf(ex, sizeof(ex), "gt0=%d", g_enum_res_cnt > 0 ? 1 : 0);
            emit_bool("res.enumnames.k32_ver", ok1, GetLastError(), ex);

            g_enum_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok2 = pERNE(hK32, MAKEINTRESOURCEW(999), enum_name_count_cb, 1, RESOURCE_ENUM_LN, 0);
            emit_bool("res.enumnames.k32_miss", ok2, GetLastError(), "-");

            g_enum_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok3 = pERNE(hK32, SW_RT_VERSION_W, enum_name_count_cb, 0, RESOURCE_ENUM_LN, 0);
            emit_bool("res.enumnames.k32_stop", ok3, GetLastError(), "-");
        }
    }

    /* BeginUpdateResourceW / EndUpdateResourceW */
    {
        static const struct { const char *name; LPCWSTR path; BOOL del; } bur[] = {
            { "null_path",    NULL,                     FALSE },
            { "empty_path",   L"",                      FALSE },
            { "missing",      L"C:\\__no_such_sw17__.exe", FALSE },
            { "bad_chars",    L"C:\\bad|name?.exe",     FALSE }
        };
        for (size_t i = 0; i < CNT(bur); i++) {
            snprintf(k, sizeof(k), "res.beginupd.%s", bur[i].name);
            volatile HANDLE h = NULL; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = BeginUpdateResourceW(bur[i].path, bur[i].del);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_hdl(k, h, g, "-");
                if (h) EndUpdateResourceW(h, TRUE);
            }
            probe_try_done();
        }

        /* BeginUpdateResourceW on a temporary copy of our own EXE (or empty temp file), discarded cleanly */
        WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"s17", 0, tpath)) {
            SetLastError(GLE_SENTINEL);
            HANDLE hu = BeginUpdateResourceW(tpath, FALSE);
            emit_hdl("res.beginupd.empty_tmp", hu, GetLastError(), "-");
            if (hu) {
                SetLastError(GLE_SENTINEL);
                emit_bool("res.endupd.discard_tmp", EndUpdateResourceW(hu, TRUE), GetLastError(), "-");
            }
            DeleteFileW(tpath);
        }

        SetLastError(GLE_SENTINEL);
        emit_bool("res.endupd.null_disc", EndUpdateResourceW(NULL, TRUE), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("res.endupd.null_commit", EndUpdateResourceW(NULL, FALSE), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("res.endupd.invhdl", EndUpdateResourceW(INVALID_HANDLE_VALUE, TRUE), GetLastError(), "-");
    }
}

/* =========================================================================
 * Section 3: Activation Contexts / SxS
 * ========================================================================= */
static void probe_sec3_actctx(void)
{
    char k[128], ex[256];
    WCHAR tdir[MAX_PATH], mpath[MAX_PATH];
    int has_manifest = 0;

    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"m17", 0, mpath)) {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"Titania.Sweep17.Test\" version=\"1.0.0.0\"/>\r\n"
            "  <file name=\"sw17_dummy.dll\"/>\r\n"
            "</assembly>\r\n";
        HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &bw, NULL);
            CloseHandle(hf);
            has_manifest = 1;
        }
    }

    /* CreateActCtxW cbSize / flag / source matrix */
    {
        static const struct { const char *name; ULONG cb; DWORD flags; LPCWSTR src; HMODULE hm; } cac[] = {
            { "cb0",             0,                        0, L"__no_such__.manifest", NULL },
            { "cb4",             4,                        0, L"__no_such__.manifest", NULL },
            { "cb_short",        sizeof(ACTCTXW) - 4,      0, L"__no_such__.manifest", NULL },
            { "cb_over",         sizeof(ACTCTXW) + 4,      0, L"__no_such__.manifest", NULL },
            { "badflag_hi",      sizeof(ACTCTXW),          0x80000000u, L"__no_such__.manifest", NULL },
            { "badflag_all",     sizeof(ACTCTXW),          0xFFFFFFFFu, L"__no_such__.manifest", NULL },
            { "null_src",        sizeof(ACTCTXW),          0, NULL, NULL },
            { "empty_src",       sizeof(ACTCTXW),          0, L"",  NULL },
            { "miss_src",        sizeof(ACTCTXW),          0, L"C:\\__no_such_sw17__.manifest", NULL },
            { "res_without_src", sizeof(ACTCTXW),          ACTCTX_FLAG_RESOURCE_NAME_VALID, NULL, NULL },
            { "hmod_bogus",      sizeof(ACTCTXW),          ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID, NULL, BOGUS_HMOD }
        };
        for (size_t i = 0; i < CNT(cac); i++) {
            ACTCTXW ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = cac[i].cb;
            ac.dwFlags = cac[i].flags;
            ac.lpSource = cac[i].src;
            ac.hModule = cac[i].hm;
            ac.lpResourceName = MAKEINTRESOURCEW(1);
            snprintf(k, sizeof(k), "actctx.createw.%s", cac[i].name);
            volatile HANDLE h = INVALID_HANDLE_VALUE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            h = CreateActCtxW(&ac);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                emit_hdl(k, h, g, "-");
                if (h && h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
            }
            probe_try_done();
        }

        /* NULL ptr to CreateActCtxW and CreateActCtxA */
        {
            volatile HANDLE h = INVALID_HANDLE_VALUE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); h = CreateActCtxW(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("actctx.createw.null_ptr", _exc_code); else emit_hdl("actctx.createw.null_ptr", h, g, "-");
            probe_try_done();

            ACTCTXA aca;
            memset(&aca, 0, sizeof(aca));
            aca.cbSize = 0;
            SetLastError(GLE_SENTINEL);
            h = CreateActCtxA(&aca);
            emit_hdl("actctx.createa.cb0", h, GetLastError(), "-");

            aca.cbSize = sizeof(aca);
            aca.lpSource = "C:\\__no_such_sw17__.manifest";
            SetLastError(GLE_SENTINEL);
            h = CreateActCtxA(&aca);
            emit_hdl("actctx.createa.miss", h, GetLastError(), "-");
        }
    }

    /* Valid manifest lifecycle: Create, AddRef, Activate, GetCurrent, Query, FindSection, Deactivate, Release */
    HANDLE hAct = INVALID_HANDLE_VALUE;
    if (has_manifest) {
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = mpath;
        SetLastError(GLE_SENTINEL);
        hAct = CreateActCtxW(&ac);
        emit_hdl("actctx.createw.valid_xml", hAct, GetLastError(), "-");
    } else {
        emit("actctx.createw.valid_xml", "SKIP", "-", "-");
    }

    /* GetCurrentActCtx */
    {
        HANDLE cur = BOGUS_HANDLE;
        SetLastError(GLE_SENTINEL);
        BOOL ok = GetCurrentActCtx(&cur);
        emit_bool("actctx.getcur.initial", ok, GetLastError(), "-");
        if (ok && cur) ReleaseActCtx(cur);

        volatile BOOL ok2 = FALSE; volatile DWORD g = 0;
        probe_try_begin(); SetLastError(GLE_SENTINEL); ok2 = GetCurrentActCtx(NULL); g = GetLastError(); probe_try_end();
        if (_exc) emit_exc("actctx.getcur.null_out", _exc_code); else emit_bool("actctx.getcur.null_out", ok2, g, "-");
        probe_try_done();
    }

    /* Activate / Deactivate matrix */
    {
        ULONG_PTR ck1 = 0, ck2 = 0;
        SetLastError(GLE_SENTINEL);
        BOOL a_null = ActivateActCtx(NULL, &ck1);
        emit_bool("actctx.activate.null_ctx", a_null, GetLastError(), "-");
        if (a_null) {
            SetLastError(GLE_SENTINEL);
            emit_bool("actctx.deactivate.null_ctx", DeactivateActCtx(0, ck1), GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        emit_bool("actctx.activate.invhdl", ActivateActCtx(INVALID_HANDLE_VALUE, &ck1), GetLastError(), "-");
        {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = ActivateActCtx(NULL, NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("actctx.activate.null_cookie", _exc_code);
            else emit_bool("actctx.activate.null_cookie", ok, g, "-");
            probe_try_done();
        }

        {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = DeactivateActCtx(2, 0); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("actctx.deactivate.badflag_2", _exc_code);
            else emit_bool("actctx.deactivate.badflag_2", ok, g, "-");
            probe_try_done();
        }
        {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = DeactivateActCtx(0xFFFFFFFFu, 0); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("actctx.deactivate.badflag_all", _exc_code);
            else emit_bool("actctx.deactivate.badflag_all", ok, g, "-");
            probe_try_done();
        }

        if (hAct && hAct != INVALID_HANDLE_VALUE) {
            AddRefActCtx(hAct);
            ReleaseActCtx(hAct);
            emit_int("actctx.addref_release.ok", 1, GLE_SENTINEL, "-");

            ck1 = 0;
            SetLastError(GLE_SENTINEL);
            BOOL a1 = ActivateActCtx(hAct, &ck1);
            emit_bool("actctx.activate.valid", a1, GetLastError(), "-");

            if (a1) {
                HANDLE cur = NULL;
                SetLastError(GLE_SENTINEL);
                BOOL gc = GetCurrentActCtx(&cur);
                snprintf(ex, sizeof(ex), "eq_act=%d", (cur == hAct) ? 1 : 0);
                emit_bool("actctx.getcur.while_active", gc, GetLastError(), ex);
                if (gc && cur) ReleaseActCtx(cur);

                /* Nested activate NULL */
                ck2 = 0;
                SetLastError(GLE_SENTINEL);
                BOOL a2 = ActivateActCtx(NULL, &ck2);
                emit_bool("actctx.activate.nested_null", a2, GetLastError(), "-");
                if (a2) {
                    /* Early deactivation with FORCE flag on outer cookie */
                    volatile BOOL d_early = FALSE; volatile DWORD g = 0;
                    probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    d_early = DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, ck1);
                    g = GetLastError();
                    probe_try_end();
                    if (_exc) {
                        emit_exc("actctx.deactivate.force_early", _exc_code);
                        DeactivateActCtx(0, ck2);
                        DeactivateActCtx(0, ck1);
                    } else {
                        emit_bool("actctx.deactivate.force_early", d_early, g, "-");
                    }
                    probe_try_done();
                } else {
                    DeactivateActCtx(0, ck1);
                }
            }

            /* QueryActCtxW matrix on valid hAct */
            static const struct { const char *name; DWORD flags; ULONG cls; DWORD sz; } qac[] = {
                { "basic_sz0",      0, 1, 0 },
                { "basic_short4",   0, 1, 4 },
                { "basic_full",     0, 1, 64 },
                { "detailed_sz0",   0, 2, 0 },
                { "detailed_full",  0, 2, 512 },
                { "cls0_inv",       0, 0, 64 },
                { "cls99_inv",      0, 99, 64 },
                { "badflag_1",      1, 1, 64 },
                { "badflag_2",      2, 1, 64 },
                { "use_active_cls1", QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, 1, 64 }
            };
            BYTE qbuf[512];
            for (size_t i = 0; i < CNT(qac); i++) {
                SIZE_T req = 0xDEADBEEFu;
                memset(qbuf, FILL_BYTE, sizeof(qbuf));
                snprintf(k, sizeof(k), "actctx.queryw.%s", qac[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                HANDLE tgt = (qac[i].flags & QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX) ? NULL : hAct;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = QueryActCtxW(qac[i].flags, tgt, NULL, qac[i].cls, qac[i].sz ? qbuf : NULL, qac[i].sz, &req);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "req_nz=%d,mut=%d",
                             (req != 0 && req != 0xDEADBEEFu) ? 1 : 0,
                             qac[i].sz ? buf_mutated(qbuf, qac[i].sz) : 0);
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }

            /* FindActCtxSectionStringW & FindActCtxSectionGuid while active */
            if (ActivateActCtx(hAct, &ck1)) {
                ACTCTX_SECTION_KEYED_DATA skd;
                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL f1 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sw17_dummy.dll", &skd);
                emit_bool("actctx.findstr.hit_dll", f1, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL f2 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"__no_such_sw17__.dll", &skd);
                emit_bool("actctx.findstr.miss_dll", f2, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = 4; /* too small */
                SetLastError(GLE_SENTINEL);
                BOOL f3 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sw17_dummy.dll", &skd);
                emit_bool("actctx.findstr.bad_cbsize", f3, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL f4 = FindActCtxSectionStringW(0xFFFFFFFFu, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sw17_dummy.dll", &skd);
                emit_bool("actctx.findstr.bad_flags", f4, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL f5 = FindActCtxSectionStringW(0, NULL, 99, L"sw17_dummy.dll", &skd);
                emit_bool("actctx.findstr.bad_sec", f5, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL f6 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, NULL, &skd);
                emit_bool("actctx.findstr.null_str", f6, GetLastError(), "-");

                SetLastError(GLE_SENTINEL);
                BOOL f7 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sw17_dummy.dll", NULL);
                emit_bool("actctx.findstr.null_out", f7, GetLastError(), "-");

                static const GUID bogus_g = { 0x12345678u, 0x1234u, 0x5678u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL fg1 = FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &bogus_g, &skd);
                emit_bool("actctx.findguid.miss", fg1, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL fg2 = FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, NULL, &skd);
                emit_bool("actctx.findguid.null_guid", fg2, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = 4;
                SetLastError(GLE_SENTINEL);
                BOOL fg3 = FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &bogus_g, &skd);
                emit_bool("actctx.findguid.bad_cbsize", fg3, GetLastError(), "-");

                memset(&skd, 0, sizeof(skd));
                skd.cbSize = sizeof(skd);
                SetLastError(GLE_SENTINEL);
                BOOL fg4 = FindActCtxSectionGuid(0xFFFFFFFFu, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &bogus_g, &skd);
                emit_bool("actctx.findguid.bad_flags", fg4, GetLastError(), "-");

                DeactivateActCtx(0, ck1);
            }
            ReleaseActCtx(hAct);
        }
    }

    if (has_manifest) DeleteFileW(mpath);
}

/* =========================================================================
 * Section 4: TLS
 * ========================================================================= */
static void probe_sec4_tls(void)
{
    char k[128], ex[256];

    SetLastError(GLE_SENTINEL);
    DWORD idx = TlsAlloc();
    DWORD g0 = GetLastError();
    emit_bool("tls.alloc.1", idx != TLS_OUT_OF_INDEXES, g0, "-");

    if (idx != TLS_OUT_OF_INDEXES) {
        /* Initial value & LastError cleared to ERROR_SUCCESS (0)! */
        SetLastError(GLE_SENTINEL);
        LPVOID v0 = TlsGetValue(idx);
        emit_ptr("tls.get.initial", v0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL s1 = TlsSetValue(idx, (LPVOID)(uintptr_t)0xCAFEBABEu);
        emit_bool("tls.set.nonnull", s1, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        LPVOID v1 = TlsGetValue(idx);
        DWORD gv1 = GetLastError();
        snprintf(ex, sizeof(ex), "eq=%d", v1 == (LPVOID)(uintptr_t)0xCAFEBABEu ? 1 : 0);
        emit_ptr("tls.get.nonnull", v1, gv1, ex);

        SetLastError(GLE_SENTINEL);
        BOOL s0 = TlsSetValue(idx, NULL);
        emit_bool("tls.set.null", s0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        LPVOID v2 = TlsGetValue(idx);
        emit_ptr("tls.get.after_null", v2, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL f1 = TlsFree(idx);
        emit_bool("tls.free.valid", f1, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL f2 = TlsFree(idx);
        emit_bool("tls.free.double", f2, GetLastError(), "-");

        /* Note: TlsGetValue/SetValue on freed index in range 0..63 on Windows! */
        SetLastError(GLE_SENTINEL);
        LPVOID vf = TlsGetValue(idx);
        emit_ptr("tls.get.freed", vf, GetLastError(), "-");
    }

    /* Multiple slot isolation */
    {
        DWORD slots[8];
        int all_ok = 1;
        for (int i = 0; i < 8; i++) {
            slots[i] = TlsAlloc();
            if (slots[i] == TLS_OUT_OF_INDEXES) all_ok = 0;
            else TlsSetValue(slots[i], (LPVOID)(uintptr_t)(0x100u + (unsigned)i));
        }
        int vals_ok = all_ok;
        for (int i = 0; i < 8; i++) {
            if (slots[i] != TLS_OUT_OF_INDEXES) {
                if (TlsGetValue(slots[i]) != (LPVOID)(uintptr_t)(0x100u + (unsigned)i)) vals_ok = 0;
                TlsFree(slots[i]);
            }
        }
        emit_bool("tls.multi8.isolated", all_ok && vals_ok, GLE_SENTINEL, "-");
    }

    /* Boundary & out-of-range TLS indices */
    {
        static const struct { const char *name; DWORD idx; } bidx[] = {
            { "idx_1087",   1087u },
            { "idx_1088",   1088u },
            { "idx_1089",   1089u },
            { "idx_4096",   4096u },
            { "idx_ffff",   0xFFFFu },
            { "idx_10000",  0x10000u },
            { "idx_maxm1",  0xFFFFFFFEu },
            { "out_of_idx", TLS_OUT_OF_INDEXES }
        };
        for (size_t i = 0; i < CNT(bidx); i++) {
            snprintf(k, sizeof(k), "tls.get.%s", bidx[i].name);
            SetLastError(GLE_SENTINEL);
            LPVOID v = TlsGetValue(bidx[i].idx);
            emit_ptr(k, v, GetLastError(), "-");

            snprintf(k, sizeof(k), "tls.set.%s", bidx[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL s = TlsSetValue(bidx[i].idx, (LPVOID)(uintptr_t)0x55u);
            emit_bool(k, s, GetLastError(), "-");

            snprintf(k, sizeof(k), "tls.free.%s", bidx[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL f = TlsFree(bidx[i].idx);
            emit_bool(k, f, GetLastError(), "-");
        }
    }
}

/* =========================================================================
 * Section 5: Heap, Global, Local, VirtualLock & WriteWatch
 * ========================================================================= */
static void probe_sec5_memory_heap(void)
{
    char k[128], ex[256];

    /* --- 5A. Private Heap --- */
    {
        static const struct { const char *name; DWORD flags; SIZE_T init; SIZE_T maxs; } hcc[] = {
            { "def_0_0",       0,                         0,     0 },
            { "noser_4k_0",    HEAP_NO_SERIALIZE,         4096,  0 },
            { "exec_4k_64k",   HEAP_CREATE_ENABLE_EXECUTE, 4096, 65536 },
            { "init_gt_max",   0,                         65536, 4096 },
            { "gen_exc",       HEAP_GENERATE_EXCEPTIONS,  0,     0 },
            { "badflag_1000",  0x00001000u,               0,     0 },
            { "badflag_all",   0xFFFFFFFFu,               0,     0 }
        };
        for (size_t i = 0; i < CNT(hcc); i++) {
            snprintf(k, sizeof(k), "heap.create.%s", hcc[i].name);
            SetLastError(GLE_SENTINEL);
            HANDLE h = HeapCreate(hcc[i].flags, hcc[i].init, hcc[i].maxs);
            DWORD g = GetLastError();
            emit_hdl(k, h, g, "-");
            if (h) HeapDestroy(h);
        }

        HANDLE hp = HeapCreate(0, 0, 0);
        if (hp) {
            /* HeapAlloc + HeapSize matrix */
            static const struct { const char *name; DWORD flags; SIZE_T sz; } hac[] = {
                { "sz0",         0,                0 },
                { "sz1",         0,                1 },
                { "sz16_zero",   HEAP_ZERO_MEMORY, 16 },
                { "sz4096_zero", HEAP_ZERO_MEMORY, 4096 },
                { "sz_huge",     0,                (SIZE_T)-16 },
                { "sz_max",      0,                (SIZE_T)-1 },
                { "sz_huge_exc", HEAP_GENERATE_EXCEPTIONS, (SIZE_T)-16 }
            };
            for (size_t i = 0; i < CNT(hac); i++) {
                snprintf(k, sizeof(k), "heap.alloc.%s", hac[i].name);
                volatile LPVOID p = NULL; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                p = HeapAlloc(hp, hac[i].flags, hac[i].sz);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    if (p) {
                        SIZE_T hsz = HeapSize(hp, 0, p);
                        int allz = 1;
                        if (hac[i].flags & HEAP_ZERO_MEMORY) {
                            const BYTE *b = (const BYTE *)p;
                            for (SIZE_T j = 0; j < hac[i].sz; j++) if (b[j] != 0) { allz = 0; break; }
                        }
                        snprintf(ex, sizeof(ex), "hsz=%zu,z=%d", (size_t)hsz, allz);
                        emit_ptr(k, p, g, ex);
                        HeapFree(hp, 0, p);
                    } else {
                        emit_ptr(k, p, g, "-");
                    }
                }
                probe_try_done();
            }

            /* HeapReAlloc matrix */
            LPVOID p = HeapAlloc(hp, HEAP_ZERO_MEMORY, 16);
            if (p) {
                memset(p, 0x5Au, 16);
                SetLastError(GLE_SENTINEL);
                LPVOID p2 = HeapReAlloc(hp, HEAP_ZERO_MEMORY, p, 64);
                DWORD g = GetLastError();
                if (p2) {
                    p = p2;
                    const BYTE *b = (const BYTE *)p;
                    int kept = 1, ztail = 1;
                    for (int j = 0; j < 16; j++) if (b[j] != 0x5Au) kept = 0;
                    for (int j = 16; j < 64; j++) if (b[j] != 0) ztail = 0;
                    snprintf(ex, sizeof(ex), "sz=%zu,kept=%d,ztail=%d", (size_t)HeapSize(hp, 0, p), kept, ztail);
                    emit_ptr("heap.realloc.grow_zero", p2, g, ex);
                } else {
                    emit_ptr("heap.realloc.grow_zero", p2, g, "-");
                }

                /* Shrink in place */
                SetLastError(GLE_SENTINEL);
                LPVOID p3 = HeapReAlloc(hp, HEAP_REALLOC_IN_PLACE_ONLY, p, 8);
                g = GetLastError();
                if (p3) p = p3;
                snprintf(ex, sizeof(ex), "same=%d,sz=%zu", p3 == p ? 1 : 0, (size_t)HeapSize(hp, 0, p));
                emit_ptr("heap.realloc.shrink_inplace", p3, g, ex);

                /* Huge grow in-place only (must fail & keep p valid!) */
                SetLastError(GLE_SENTINEL);
                LPVOID p4 = HeapReAlloc(hp, HEAP_REALLOC_IN_PLACE_ONLY, p, 64 * 1024 * 1024);
                emit_ptr("heap.realloc.huge_inplace", p4, GetLastError(), "-");
                if (p4) p = p4;

                /* ReAlloc to 0 bytes */
                SetLastError(GLE_SENTINEL);
                LPVOID p5 = HeapReAlloc(hp, 0, p, 0);
                g = GetLastError();
                if (p5) p = p5;
                snprintf(ex, sizeof(ex), "sz=%zu", p ? (size_t)HeapSize(hp, 0, p) : 0);
                emit_ptr("heap.realloc.to_zero", p5, g, ex);

                /* ReAlloc NULL ptr */
                SetLastError(GLE_SENTINEL);
                LPVOID pn = HeapReAlloc(hp, 0, NULL, 16);
                emit_ptr("heap.realloc.null_ptr", pn, GetLastError(), "-");
                if (pn) HeapFree(hp, 0, pn);

                /* Validate, Compact, Free(NULL), Free(p) */
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.validate.whole", HeapValidate(hp, 0, NULL), GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.validate.block", HeapValidate(hp, 0, p), GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.compact.ok", HeapCompact(hp, 0) > 0 || GetLastError() == 0, GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.free.null", HeapFree(hp, 0, NULL), GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.free.valid", HeapFree(hp, 0, p), GetLastError(), "-");
            }

            /* HeapQueryInformation / HeapSetInformation */
            {
                ULONG hci = 0xDEADBEEFu;
                SIZE_T rlen = 0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                BOOL q1 = HeapQueryInformation(hp, HeapCompatibilityInformation, &hci, sizeof(hci), &rlen);
                snprintf(ex, sizeof(ex), "val=%lu,rlen=%zu", (unsigned long)hci, (size_t)rlen);
                emit_bool("heap.qinfo.compat_ok", q1, GetLastError(), ex);

                rlen = 0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                BOOL q2 = HeapQueryInformation(hp, HeapCompatibilityInformation, &hci, 2, &rlen);
                snprintf(ex, sizeof(ex), "rlen=%zu", (size_t)rlen);
                emit_bool("heap.qinfo.compat_short", q2, GetLastError(), ex);

                rlen = 0xDEADBEEFu;
                SetLastError(GLE_SENTINEL);
                BOOL q3 = HeapQueryInformation(hp, (HEAP_INFORMATION_CLASS)99, &hci, sizeof(hci), &rlen);
                emit_bool("heap.qinfo.bad_cls", q3, GetLastError(), "-");

                ULONG lfh = 2u; /* Enable LFH on private heap */
                SetLastError(GLE_SENTINEL);
                BOOL s1 = HeapSetInformation(hp, HeapCompatibilityInformation, &lfh, sizeof(lfh));
                emit_bool("heap.sinfo.enable_lfh", s1, GetLastError(), "-");

                SetLastError(GLE_SENTINEL);
                BOOL s2 = HeapSetInformation(hp, HeapCompatibilityInformation, &lfh, 2);
                emit_bool("heap.sinfo.compat_short", s2, GetLastError(), "-");

                SetLastError(GLE_SENTINEL);
                BOOL s3 = HeapSetInformation(hp, (HEAP_INFORMATION_CLASS)99, &lfh, sizeof(lfh));
                emit_bool("heap.sinfo.bad_cls", s3, GetLastError(), "-");
            }

            SetLastError(GLE_SENTINEL);
            emit_bool("heap.destroy.valid", HeapDestroy(hp), GetLastError(), "-");
        }
    }

    /* --- 5B. Global* APIs --- */
    {
        /* GMEM_FIXED */
        SetLastError(GLE_SENTINEL);
        HGLOBAL gf = GlobalAlloc(GPTR, 32);
        emit_ptr("glob.alloc.gptr_32", gf, GetLastError(), "-");
        if (gf) {
            SetLastError(GLE_SENTINEL);
            emit_int("glob.size.fixed", (long long)GlobalSize(gf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_u32("glob.flags.fixed", GlobalFlags(gf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            LPVOID lp = GlobalLock(gf);
            snprintf(ex, sizeof(ex), "eq_hdl=%d", lp == (LPVOID)gf ? 1 : 0);
            emit_ptr("glob.lock.fixed", lp, GetLastError(), ex);
            SetLastError(GLE_SENTINEL);
            HGLOBAL gh = GlobalHandle(lp);
            snprintf(ex, sizeof(ex), "eq=%d", gh == gf ? 1 : 0);
            emit_ptr("glob.handle.fixed", gh, GetLastError(), ex);
            SetLastError(GLE_SENTINEL);
            emit_bool("glob.unlock.fixed", GlobalUnlock(gf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            HGLOBAL gf2 = GlobalReAlloc(gf, 64, GMEM_ZEROINIT);
            DWORD grf = GetLastError();
            if (gf2) gf = gf2;
            snprintf(ex, sizeof(ex), "sz=%zu", (size_t)GlobalSize(gf));
            emit_ptr("glob.realloc.fixed_64", gf2, grf, ex);
            SetLastError(GLE_SENTINEL);
            emit_ptr("glob.free.fixed", GlobalFree(gf), GetLastError(), "-");
        }

        /* GMEM_MOVEABLE lock-count tracking */
        SetLastError(GLE_SENTINEL);
        HGLOBAL gm = GlobalAlloc(GHND, 32);
        emit_ptr("glob.alloc.ghnd_32", gm, GetLastError(), "-");
        if (gm) {
            SetLastError(GLE_SENTINEL);
            emit_int("glob.size.mov", (long long)GlobalSize(gm), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_u32("glob.flags.mov_init", GlobalFlags(gm), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            LPVOID p1 = GlobalLock(gm);
            DWORD g1 = GetLastError();
            snprintf(ex, sizeof(ex), "fl=0x%x", GlobalFlags(gm));
            emit_ptr("glob.lock.mov_1", p1, g1, ex);

            SetLastError(GLE_SENTINEL);
            LPVOID p2 = GlobalLock(gm);
            DWORD g2 = GetLastError();
            snprintf(ex, sizeof(ex), "same=%d,fl=0x%x", p1 == p2 ? 1 : 0, GlobalFlags(gm));
            emit_ptr("glob.lock.mov_2", p2, g2, ex);

            SetLastError(GLE_SENTINEL);
            HGLOBAL gh = GlobalHandle(p1);
            snprintf(ex, sizeof(ex), "eq=%d", gh == gm ? 1 : 0);
            emit_ptr("glob.handle.mov", gh, GetLastError(), ex);

            SetLastError(GLE_SENTINEL);
            BOOL u1 = GlobalUnlock(gm);
            DWORD gu1 = GetLastError();
            snprintf(ex, sizeof(ex), "fl=0x%x", GlobalFlags(gm));
            emit_bool("glob.unlock.mov_2to1", u1, gu1, ex);

            SetLastError(GLE_SENTINEL);
            BOOL u2 = GlobalUnlock(gm);
            DWORD gu2 = GetLastError();
            snprintf(ex, sizeof(ex), "fl=0x%x", GlobalFlags(gm));
            emit_bool("glob.unlock.mov_1to0", u2, gu2, ex);

            SetLastError(GLE_SENTINEL);
            BOOL u3 = GlobalUnlock(gm);
            emit_bool("glob.unlock.mov_notlocked", u3, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            HGLOBAL gm2 = GlobalReAlloc(gm, 128, GMEM_MOVEABLE | GMEM_ZEROINIT);
            DWORD grm = GetLastError();
            if (gm2) gm = gm2;
            snprintf(ex, sizeof(ex), "sz=%zu", (size_t)GlobalSize(gm));
            emit_ptr("glob.realloc.mov_128", gm2, grm, ex);

            SetLastError(GLE_SENTINEL);
            emit_ptr("glob.free.mov", GlobalFree(gm), GetLastError(), "-");
        }

        /* GMEM_MOVEABLE size=0 (discarded handle) & huge & NULL */
        SetLastError(GLE_SENTINEL);
        HGLOBAL gz = GlobalAlloc(GMEM_MOVEABLE, 0);
        emit_ptr("glob.alloc.mov_sz0", gz, GetLastError(), "-");
        if (gz) {
            SetLastError(GLE_SENTINEL);
            emit_u32("glob.flags.mov_sz0", GlobalFlags(gz), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_ptr("glob.lock.mov_sz0", GlobalLock(gz), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_int("glob.size.mov_sz0", (long long)GlobalSize(gz), GetLastError(), "-");
            GlobalFree(gz);
        }

        SetLastError(GLE_SENTINEL);
        emit_ptr("glob.alloc.huge", GlobalAlloc(GMEM_FIXED, (SIZE_T)-16), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("glob.lock.null", GlobalLock(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("glob.unlock.null", GlobalUnlock(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_int("glob.size.null", (long long)GlobalSize(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("glob.flags.null", GlobalFlags(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("glob.handle.null", GlobalHandle(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("glob.free.null", GlobalFree(NULL), GetLastError(), "-");
    }

    /* --- 5C. Local* APIs --- */
    {
        SetLastError(GLE_SENTINEL);
        HLOCAL lf = LocalAlloc(LPTR, 32);
        emit_ptr("loc.alloc.lptr_32", lf, GetLastError(), "-");
        if (lf) {
            SetLastError(GLE_SENTINEL);
            emit_int("loc.size.fixed", (long long)LocalSize(lf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_u32("loc.flags.fixed", LocalFlags(lf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            LPVOID lp = LocalLock(lf);
            snprintf(ex, sizeof(ex), "eq_hdl=%d", lp == (LPVOID)lf ? 1 : 0);
            emit_ptr("loc.lock.fixed", lp, GetLastError(), ex);
            SetLastError(GLE_SENTINEL);
            HLOCAL lh = LocalHandle(lp);
            snprintf(ex, sizeof(ex), "eq=%d", lh == lf ? 1 : 0);
            emit_ptr("loc.handle.fixed", lh, GetLastError(), ex);
            SetLastError(GLE_SENTINEL);
            emit_bool("loc.unlock.fixed", LocalUnlock(lf), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            HLOCAL lf2 = LocalReAlloc(lf, 64, LMEM_ZEROINIT);
            DWORD lrf = GetLastError();
            if (lf2) lf = lf2;
            snprintf(ex, sizeof(ex), "sz=%zu", (size_t)LocalSize(lf));
            emit_ptr("loc.realloc.fixed_64", lf2, lrf, ex);
            SetLastError(GLE_SENTINEL);
            emit_ptr("loc.free.fixed", LocalFree(lf), GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        HLOCAL lm = LocalAlloc(LHND, 32);
        emit_ptr("loc.alloc.lhnd_32", lm, GetLastError(), "-");
        if (lm) {
            SetLastError(GLE_SENTINEL);
            LPVOID p1 = LocalLock(lm);
            DWORD g1 = GetLastError();
            snprintf(ex, sizeof(ex), "fl=0x%x", LocalFlags(lm));
            emit_ptr("loc.lock.mov_1", p1, g1, ex);

            SetLastError(GLE_SENTINEL);
            LPVOID p2 = LocalLock(lm);
            DWORD g2 = GetLastError();
            snprintf(ex, sizeof(ex), "same=%d,fl=0x%x", p1 == p2 ? 1 : 0, LocalFlags(lm));
            emit_ptr("loc.lock.mov_2", p2, g2, ex);

            SetLastError(GLE_SENTINEL);
            emit_bool("loc.unlock.mov_2to1", LocalUnlock(lm), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("loc.unlock.mov_1to0", LocalUnlock(lm), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("loc.unlock.mov_notlocked", LocalUnlock(lm), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_ptr("loc.free.mov", LocalFree(lm), GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        emit_ptr("loc.alloc.huge", LocalAlloc(LMEM_FIXED, (SIZE_T)-16), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("loc.lock.null", LocalLock(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("loc.unlock.null", LocalUnlock(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_int("loc.size.null", (long long)LocalSize(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("loc.flags.null", LocalFlags(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("loc.handle.null", LocalHandle(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("loc.free.null", LocalFree(NULL), GetLastError(), "-");
    }

    /* --- 5D. VirtualLock / VirtualUnlock / GetWriteWatch / ResetWriteWatch --- */
    {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *resv = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
        if (pg) {
            SetLastError(GLE_SENTINEL);
            emit_bool("vlock.valid", VirtualLock(pg, 4096), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vunlock.valid", VirtualUnlock(pg, 4096), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vunlock.not_locked", VirtualUnlock(pg, 4096), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vlock.sz0", VirtualLock(pg, 0), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vunlock.sz0", VirtualUnlock(pg, 0), GetLastError(), "-");
        }
        if (resv) {
            SetLastError(GLE_SENTINEL);
            emit_bool("vlock.reserved", VirtualLock(resv, 4096), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vunlock.reserved", VirtualUnlock(resv, 4096), GetLastError(), "-");
            VirtualFree(resv, 0, MEM_RELEASE);
        }
        SetLastError(GLE_SENTINEL);
        emit_bool("vlock.null", VirtualLock(NULL, 4096), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("vunlock.null", VirtualUnlock(NULL, 4096), GetLastError(), "-");

        /* WriteWatch */
        BYTE *ww = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        if (ww) {
            PVOID addrs[8];
            ULONG_PTR cnt = 8;
            DWORD gran = 0;

            SetLastError(GLE_SENTINEL);
            UINT r0 = GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu,gran=%lu", (size_t)cnt, (unsigned long)gran);
            emit_u32("ww.get.clean", r0, GetLastError(), ex);

            /* Dirty page 0 */
            ww[10] = 0x42;
            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            UINT r1 = GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu,p0_eq=%d,gran=%lu", (size_t)cnt, (cnt >= 1 && addrs[0] == ww) ? 1 : 0, (unsigned long)gran);
            emit_u32("ww.get.dirty1_noreset", r1, GetLastError(), ex);

            /* Still dirty, now query with WRITE_WATCH_FLAG_RESET */
            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            UINT r2 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu", (size_t)cnt);
            emit_u32("ww.get.dirty1_reset", r2, GetLastError(), ex);

            /* Should be clean now */
            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            UINT r3 = GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu", (size_t)cnt);
            emit_u32("ww.get.after_reset", r3, GetLastError(), ex);

            /* Dirty both pages, query with short array (cnt=1) */
            ww[0] = 1; ww[4096] = 2;
            cnt = 1; gran = 0;
            SetLastError(GLE_SENTINEL);
            UINT r4 = GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu", (size_t)cnt);
            emit_u32("ww.get.dirty2_cap1", r4, GetLastError(), ex);

            /* Query full 2 pages */
            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            UINT r5 = GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            snprintf(ex, sizeof(ex), "cnt=%zu,p1_eq=%d", (size_t)cnt, (cnt == 2 && addrs[1] == ww + 4096) ? 1 : 0);
            emit_u32("ww.get.dirty2_full", r5, GetLastError(), ex);

            /* ResetWriteWatch */
            SetLastError(GLE_SENTINEL);
            UINT rr = ResetWriteWatch(ww, 8192);
            emit_u32("ww.reset.valid", rr, GetLastError(), "-");

            cnt = 8; gran = 0;
            GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran);
            emit_int("ww.get.after_explicit_reset", (long long)cnt, GLE_SENTINEL, "-");

            /* Error cases */
            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            emit_u32("ww.get.badflag", GetWriteWatch(2, ww, 8192, addrs, &cnt, &gran), GetLastError(), "-");

            cnt = 8; gran = 0;
            SetLastError(GLE_SENTINEL);
            emit_u32("ww.get.non_ww_page", GetWriteWatch(0, pg, 8192, addrs, &cnt, &gran), GetLastError(), "-");

            cnt = 0; gran = 0;
            SetLastError(GLE_SENTINEL);
            emit_u32("ww.get.cnt0", GetWriteWatch(0, ww, 8192, addrs, &cnt, &gran), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_u32("ww.reset.non_ww", ResetWriteWatch(pg, 8192), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_u32("ww.reset.null", ResetWriteWatch(NULL, 4096), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_u32("ww.reset.sz0", ResetWriteWatch(ww, 0), GetLastError(), "-");

            VirtualFree(ww, 0, MEM_RELEASE);
        }
        if (pg) VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * Section 6: VEH/VCH, Debugging & ErrorMode
 * ========================================================================= */
static LONG CALLBACK dummy_veh_cb(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void probe_sec6_veh_debug(void)
{
    char k[128], ex[256];

    /* --- 6A. VEH / VCH --- */
    {
        SetLastError(GLE_SENTINEL);
        PVOID v0 = AddVectoredExceptionHandler(0, dummy_veh_cb);
        emit_ptr("veh.add.last", v0, GetLastError(), "-");
        if (v0) {
            SetLastError(GLE_SENTINEL);
            emit_u32("veh.rem.valid", RemoveVectoredExceptionHandler(v0), GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        PVOID v1 = AddVectoredExceptionHandler(1, dummy_veh_cb);
        emit_ptr("veh.add.first", v1, GetLastError(), "-");
        if (v1) RemoveVectoredExceptionHandler(v1);

        SetLastError(GLE_SENTINEL);
        PVOID vn = AddVectoredExceptionHandler(0, NULL);
        emit_ptr("veh.add.null_fn", vn, GetLastError(), "-");
        if (vn) RemoveVectoredExceptionHandler(vn);

        SetLastError(GLE_SENTINEL);
        emit_u32("veh.rem.null", RemoveVectoredExceptionHandler(NULL), GetLastError(), "-");

        /* Continue handlers */
        SetLastError(GLE_SENTINEL);
        PVOID c0 = AddVectoredContinueHandler(0, dummy_veh_cb);
        emit_ptr("vch.add.last", c0, GetLastError(), "-");
        if (c0) {
            SetLastError(GLE_SENTINEL);
            emit_u32("vch.rem.valid", RemoveVectoredContinueHandler(c0), GetLastError(), "-");
        }

        SetLastError(GLE_SENTINEL);
        PVOID c1 = AddVectoredContinueHandler(1, dummy_veh_cb);
        emit_ptr("vch.add.first", c1, GetLastError(), "-");
        if (c1) RemoveVectoredContinueHandler(c1);

        SetLastError(GLE_SENTINEL);
        PVOID cn = AddVectoredContinueHandler(0, NULL);
        emit_ptr("vch.add.null_fn", cn, GetLastError(), "-");
        if (cn) RemoveVectoredContinueHandler(cn);

        SetLastError(GLE_SENTINEL);
        emit_u32("vch.rem.null", RemoveVectoredContinueHandler(NULL), GetLastError(), "-");
    }

    /* --- 6B. IsDebuggerPresent / CheckRemoteDebuggerPresent / OutputDebugString --- */
    {
        SetLastError(GLE_SENTINEL);
        BOOL idp = IsDebuggerPresent();
        emit_bool("dbg.is_present", idp, GetLastError(), "-");

        HANDLE hEv = CreateEventW(NULL, FALSE, FALSE, NULL);
        struct { const char *name; HANDLE h; int null_out; } crd[] = {
            { "curr_proc",   GetCurrentProcess(),  0 },
            { "null_hdl",    NULL,                 0 },
            { "invhdl",      INVALID_HANDLE_VALUE, 0 },
            { "bogus_hdl",   BOGUS_HANDLE,         0 },
            { "wrong_ev",    hEv,                  0 },
            { "null_out",    GetCurrentProcess(),  1 }
        };
        for (size_t i = 0; i < CNT(crd); i++) {
            BOOL dbg = -1;
            snprintf(k, sizeof(k), "dbg.check_remote.%s", crd[i].name);
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            ok = CheckRemoteDebuggerPresent(crd[i].h, crd[i].null_out ? NULL : &dbg);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "dbg=%d", (int)dbg);
                emit_bool(k, ok, g, crd[i].null_out ? "-" : ex);
            }
            probe_try_done();
        }
        if (hEv) CloseHandle(hEv);

        /* OutputDebugStringA / W */
        {
            volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringA("sweep17"); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_a.str", _exc_code); else emit_int("dbg.ods_a.str", 1, g, "-");
            probe_try_done();

            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringA(""); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_a.empty", _exc_code); else emit_int("dbg.ods_a.empty", 1, g, "-");
            probe_try_done();

            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringA(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_a.null", _exc_code); else emit_int("dbg.ods_a.null", 1, g, "-");
            probe_try_done();

            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringW(L"sweep17"); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_w.str", _exc_code); else emit_int("dbg.ods_w.str", 1, g, "-");
            probe_try_done();

            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringW(L""); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_w.empty", _exc_code); else emit_int("dbg.ods_w.empty", 1, g, "-");
            probe_try_done();

            probe_try_begin(); SetLastError(GLE_SENTINEL); OutputDebugStringW(NULL); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("dbg.ods_w.null", _exc_code); else emit_int("dbg.ods_w.null", 1, g, "-");
            probe_try_done();
        }
    }

    /* --- 6C. Thread Error Mode --- */
    {
        DWORD orig = GetThreadErrorMode();
        static const struct { const char *name; DWORD mode; int null_old; } tem[] = {
            { "zero",         0, 0 },
            { "failcrit",     SEM_FAILCRITICALERRORS, 0 },
            { "nogpf",        SEM_NOGPFAULTERRORBOX, 0 },
            { "noopen",       SEM_NOOPENFILEERRORBOX, 0 },
            { "all_valid",    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX, 0 },
            { "noalign",      SEM_NOALIGNMENTFAULTEXCEPT, 0 },
            { "bad_0x10",     0x00000010u, 0 },
            { "bad_all",      0xFFFFFFFFu, 0 },
            { "null_old",     SEM_FAILCRITICALERRORS, 1 }
        };
        for (size_t i = 0; i < CNT(tem); i++) {
            DWORD oldm = 0xDEADBEEFu;
            snprintf(k, sizeof(k), "dbg.threrrmode.%s", tem[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL ok = SetThreadErrorMode(tem[i].mode, tem[i].null_old ? NULL : &oldm);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "cur=0x%lx", (unsigned long)GetThreadErrorMode());
            emit_bool(k, ok, g, ex);
        }
        SetThreadErrorMode(orig, NULL);
    }
}

/* =========================================================================
 * Section 7: VirtualAlloc/Protect/Query/Free, Module/Path/Res/ActCtx/Heap Matrix
 * ========================================================================= */
static BOOL CALLBACK enum_lang_count_cb(HMODULE m, LPCWSTR t, LPCWSTR n, WORD lang, LONG_PTR lp)
{
    (void)m; (void)t; (void)n; (void)lang;
    InterlockedIncrement(&g_enum_res_cnt);
    return lp ? TRUE : FALSE;
}

static void probe_sec7_vm_paths_extra(void)
{
    char k[128], ex[256];
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hNt  = GetModuleHandleW(L"ntdll.dll");
    HMODULE hSelf = GetModuleHandleW(NULL);
    void *pSleep = (void *)(uintptr_t)GetProcAddress(hK32, "Sleep");
    void *pNtClose = (void *)(uintptr_t)GetProcAddress(hNt, "NtClose");
    int stack_var = 7;

    /* --- 7A. GetModuleHandleW/A & Extra GetModuleHandleExW --- */
    {
        static const struct { const char *name; LPCWSTR mod; } gmw[] = {
            { "null",       NULL },
            { "k32_dll",    L"kernel32.dll" },
            { "k32_noext",  L"kernel32" },
            { "k32_upper",  L"KERNEL32.DLL" },
            { "ntdll",      L"ntdll.dll" },
            { "ntdll_noex", L"ntdll" },
            { "empty",      L"" },
            { "missing",    L"__no_such_sw17__.dll" }
        };
        for (size_t i = 0; i < CNT(gmw); i++) {
            snprintf(k, sizeof(k), "ldr.gmhw.%s", gmw[i].name);
            SetLastError(GLE_SENTINEL);
            emit_ptr(k, GetModuleHandleW(gmw[i].mod), GetLastError(), "-");
        }

        static const struct { const char *name; LPCSTR mod; } gma[] = {
            { "null",       NULL },
            { "k32_dll",    "kernel32.dll" },
            { "k32_noext",  "kernel32" },
            { "k32_upper",  "KERNEL32.DLL" },
            { "ntdll",      "ntdll.dll" },
            { "empty",      "" },
            { "missing",    "__no_such_sw17__.dll" }
        };
        for (size_t i = 0; i < CNT(gma); i++) {
            snprintf(k, sizeof(k), "ldr.gmha.%s", gma[i].name);
            SetLastError(GLE_SENTINEL);
            emit_ptr(k, GetModuleHandleA(gma[i].mod), GetLastError(), "-");
        }

        /* LoadLibraryW/A & FreeLibrary */
        SetLastError(GLE_SENTINEL);
        HMODULE lw1 = LoadLibraryW(L"kernel32.dll");
        emit_ptr("ldr.llw.k32", lw1, GetLastError(), "-");
        if (lw1) { SetLastError(GLE_SENTINEL); emit_bool("ldr.freel.k32", FreeLibrary(lw1), GetLastError(), "-"); }
        SetLastError(GLE_SENTINEL);
        emit_ptr("ldr.llw.miss", LoadLibraryW(L"__no_such_sw17__.dll"), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("ldr.llw.empty", LoadLibraryW(L""), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("ldr.lla.miss", LoadLibraryA("__no_such_sw17__.dll"), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("ldr.lla.empty", LoadLibraryA(""), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("ldr.freel.null", FreeLibrary(NULL), GetLastError(), "-");
        {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = FreeLibrary(BOGUS_HMOD); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("ldr.freel.bogus", _exc_code); else emit_bool("ldr.freel.bogus", ok, g, "-");
            probe_try_done();
        }

        /* Extra FROM_ADDRESS probes */
        void *hp_blk = HeapAlloc(GetProcessHeap(), 0, 32);
        void *va_blk = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        struct { const char *name; const void *addr; HMODULE expect; } fam[] = {
            { "ntdll_fn",   pNtClose, hNt  },
            { "heap_ptr",   hp_blk,   NULL },
            { "va_ptr",     va_blk,   NULL }
        };
        for (size_t i = 0; i < CNT(fam); i++) {
            HMODULE out = BOGUS_HMOD;
            snprintf(k, sizeof(k), "ldr.gmhexw.addr_%s", fam[i].name);
            SetLastError(GLE_SENTINEL);
            BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                         (LPCWSTR)fam[i].addr, &out);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "eq=%d", (fam[i].expect && out == fam[i].expect) ? 1 : 0);
            emit_bool(k, ok, g, ex);
        }
        if (hp_blk) HeapFree(GetProcessHeap(), 0, hp_blk);
        if (va_blk) VirtualFree(va_blk, 0, MEM_RELEASE);
    }

    /* --- 7B. SearchPathW & Path Normalization Matrix --- */
    {
        WCHAR buf[MAX_PATH];
        LPWSTR fpart = NULL;
        struct { const char *name; LPCWSTR path; LPCWSTR file; LPCWSTR ext; DWORD cap; } spc[] = {
            { "k32_full",      NULL, L"kernel32.dll",         NULL,   MAX_PATH },
            { "k32_ext",       NULL, L"kernel32",             L".dll", MAX_PATH },
            { "k32_cap0",      NULL, L"kernel32.dll",         NULL,   0 },
            { "k32_cap1",      NULL, L"kernel32.dll",         NULL,   1 },
            { "k32_cap5",      NULL, L"kernel32.dll",         NULL,   5 },
            { "miss_full",     NULL, L"__no_such_sw17__.dll", NULL,   MAX_PATH },
            { "empty_file",    NULL, L"",                     NULL,   MAX_PATH },
            { "null_file",     NULL, NULL,                    NULL,   MAX_PATH },
            { "bad_ext",       NULL, L"kernel32",             L"dll", MAX_PATH }
        };
        for (size_t i = 0; i < CNT(spc); i++) {
            memset(buf, FILL_BYTE, sizeof(buf));
            fpart = NULL;
            snprintf(k, sizeof(k), "path.searchw.%s", spc[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = SearchPathW(spc[i].path, spc[i].file, spc[i].ext, spc[i].cap, spc[i].cap ? buf : NULL, &fpart);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d,fp=%d",
                         r > 0 ? 1 : 0, (r > spc[i].cap) ? 1 : 0, fpart ? 1 : 0);
                emit_bool(k, r > 0, g, ex);
            }
            probe_try_done();
        }

        /* GetFullPathNameW */
        static const struct { const char *name; LPCWSTR in; DWORD cap; } fpc[] = {
            { "rel_full",   L"foo\\..\\bar.txt", MAX_PATH },
            { "rel_cap0",   L"foo\\bar.txt",     0 },
            { "rel_cap1",   L"foo\\bar.txt",     1 },
            { "rel_cap4",   L"foo\\bar.txt",     4 },
            { "abs_dot",    L"C:\\a\\.\\b\\..\\c.txt", MAX_PATH },
            { "abs_cap5",   L"C:\\Windows\\System32\\kernel32.dll", 5 },
            { "empty",      L"",                 MAX_PATH },
            { "null_in",    NULL,                MAX_PATH }
        };
        for (size_t i = 0; i < CNT(fpc); i++) {
            memset(buf, FILL_BYTE, sizeof(buf));
            fpart = NULL;
            snprintf(k, sizeof(k), "path.fullw.%s", fpc[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin();
            SetLastError(GLE_SENTINEL);
            r = GetFullPathNameW(fpc[i].in, fpc[i].cap, fpc[i].cap ? buf : NULL, &fpart);
            g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d,fp=%d", r > 0 ? 1 : 0, r > fpc[i].cap ? 1 : 0, fpart ? 1 : 0);
                emit_bool(k, r > 0, g, ex);
            }
            probe_try_done();
        }

        /* GetLongPathNameW & GetShortPathNameW */
        static const struct { const char *name; LPCWSTR in; DWORD cap; } lsc[] = {
            { "sys32_full",  L"C:\\Windows\\System32", MAX_PATH },
            { "sys32_cap0",  L"C:\\Windows\\System32", 0 },
            { "sys32_cap5",  L"C:\\Windows\\System32", 5 },
            { "miss",        L"C:\\__no_such_sw17_dir__", MAX_PATH },
            { "empty",       L"", MAX_PATH },
            { "null_in",     NULL, MAX_PATH }
        };
        for (size_t i = 0; i < CNT(lsc); i++) {
            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "path.longw.%s", lsc[i].name);
            volatile DWORD r = 0; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = GetLongPathNameW(lsc[i].in, lsc[i].cap ? buf : NULL, lsc[i].cap); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > lsc[i].cap ? 1 : 0); emit_bool(k, r > 0, g, ex); }
            probe_try_done();

            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "path.shortw.%s", lsc[i].name);
            r = 0; g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); r = GetShortPathNameW(lsc[i].in, lsc[i].cap ? buf : NULL, lsc[i].cap); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else { snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > lsc[i].cap ? 1 : 0); emit_bool(k, r > 0, g, ex); }
            probe_try_done();
        }
    }

    /* --- 7C. Encode/DecodePointer --- */
    {
        typedef PVOID (WINAPI *fn_PTR)(PVOID);
        fn_PTR pEP  = (fn_PTR)gpa(L"kernel32.dll", "EncodePointer");
        fn_PTR pDP  = (fn_PTR)gpa(L"kernel32.dll", "DecodePointer");
        fn_PTR pESP = (fn_PTR)gpa(L"kernel32.dll", "EncodeSystemPointer");
        fn_PTR pDSP = (fn_PTR)gpa(L"kernel32.dll", "DecodeSystemPointer");
        PVOID vals[3] = { NULL, (PVOID)(uintptr_t)0x12345678u, (PVOID)&stack_var };
        static const char *const vnames[3] = { "null", "const", "stack" };
        for (int i = 0; i < 3; i++) {
            snprintf(k, sizeof(k), "ptr.encdec.%s", vnames[i]);
            if (pEP && pDP) {
                PVOID e = pEP(vals[i]);
                PVOID d = pDP(e);
                snprintf(ex, sizeof(ex), "chg=%d,rt=%d", e != vals[i] ? 1 : 0, d == vals[i] ? 1 : 0);
                emit_bool(k, d == vals[i], GLE_SENTINEL, ex);
            } else emit(k, "SKIP", "-", "-");

            snprintf(k, sizeof(k), "ptr.sys_encdec.%s", vnames[i]);
            if (pESP && pDSP) {
                PVOID e = pESP(vals[i]);
                PVOID d = pDSP(e);
                snprintf(ex, sizeof(ex), "chg=%d,rt=%d", e != vals[i] ? 1 : 0, d == vals[i] ? 1 : 0);
                emit_bool(k, d == vals[i], GLE_SENTINEL, ex);
            } else emit(k, "SKIP", "-", "-");
        }
    }

    /* --- 7D. VirtualAlloc / VirtualProtect / VirtualQuery / VirtualFree Matrix --- */
    {
        static const struct { const char *name; SIZE_T sz; DWORD type; DWORD prot; } vac[] = {
            { "sz0",            0,                         MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE },
            { "huge",           (SIZE_T)-4096,             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE },
            { "type0",          4096,                      0,                        PAGE_READWRITE },
            { "type_decom",     4096,                      MEM_DECOMMIT,             PAGE_READWRITE },
            { "type_rel",       4096,                      MEM_RELEASE,              PAGE_READWRITE },
            { "type_all",       4096,                      0xFFFFFFFFu,              PAGE_READWRITE },
            { "prot0",          4096,                      MEM_RESERVE | MEM_COMMIT, 0 },
            { "prot_all",       4096,                      MEM_RESERVE | MEM_COMMIT, 0xFFFFFFFFu },
            { "prot_guardonly", 4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_GUARD },
            { "noaccess",       4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS },
            { "readonly",       4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_READONLY },
            { "rw",             4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE },
            { "rx",             4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READ },
            { "rwx",            4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE },
            { "rw_guard",       4096,                      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD },
            { "reserve_only",   4096,                      MEM_RESERVE,              PAGE_NOACCESS },
            { "commit_only",    4096,                      MEM_COMMIT,               PAGE_READWRITE }
        };
        for (size_t i = 0; i < CNT(vac); i++) {
            snprintf(k, sizeof(k), "vm.alloc.%s", vac[i].name);
            SetLastError(GLE_SENTINEL);
            LPVOID p = VirtualAlloc(NULL, vac[i].sz, vac[i].type, vac[i].prot);
            DWORD g = GetLastError();
            emit_ptr(k, p, g, "-");
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }

        /* VirtualProtect matrix */
        LPVOID vp = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        LPVOID vr = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        if (vp) {
            static const struct { const char *name; DWORD np; int null_old; } vpc[] = {
                { "to_ro",       PAGE_READONLY,             0 },
                { "to_noacc",    PAGE_NOACCESS,             0 },
                { "to_rx",       PAGE_EXECUTE_READ,         0 },
                { "to_rwx",      PAGE_EXECUTE_READWRITE,    0 },
                { "to_rw_guard", PAGE_READWRITE | PAGE_GUARD, 0 },
                { "to_rw",       PAGE_READWRITE,            0 },
                { "prot0",       0,                         0 },
                { "prot_all",    0xFFFFFFFFu,               0 },
                { "guard_only",  PAGE_GUARD,                0 },
                { "null_old",    PAGE_READONLY,             1 }
            };
            for (size_t i = 0; i < CNT(vpc); i++) {
                DWORD oldp = 0xDEADBEEFu;
                snprintf(k, sizeof(k), "vm.protect.%s", vpc[i].name);
                SetLastError(GLE_SENTINEL);
                BOOL ok = VirtualProtect(vp, 4096, vpc[i].np, vpc[i].null_old ? NULL : &oldp);
                DWORD g = GetLastError();
                snprintf(ex, sizeof(ex), "old=0x%lx", (unsigned long)oldp);
                emit_bool(k, ok, g, vpc[i].null_old ? "-" : ex);
            }
            DWORD oldp = 0;
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.protect.sz0", VirtualProtect(vp, 0, PAGE_READONLY, &oldp), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.protect.null_addr", VirtualProtect(NULL, 4096, PAGE_READONLY, &oldp), GetLastError(), "-");
            if (vr) {
                SetLastError(GLE_SENTINEL);
                emit_bool("vm.protect.reserved", VirtualProtect(vr, 4096, PAGE_READWRITE, &oldp), GetLastError(), "-");
            }
        }

        /* VirtualQuery matrix */
        {
            struct { const char *name; LPCVOID addr; SIZE_T len; int null_buf; } vqc[] = {
                { "committed",   vp,   sizeof(MEMORY_BASIC_INFORMATION), 0 },
                { "reserved",    vr,   sizeof(MEMORY_BASIC_INFORMATION), 0 },
                { "image_k32",   hK32, sizeof(MEMORY_BASIC_INFORMATION), 0 },
                { "null_addr",   NULL, sizeof(MEMORY_BASIC_INFORMATION), 0 },
                { "len0",        vp,   0,                                0 },
                { "len4",        vp,   4,                                0 },
                { "len_short",   vp,   sizeof(MEMORY_BASIC_INFORMATION) - 1, 0 },
                { "null_buf",    vp,   sizeof(MEMORY_BASIC_INFORMATION), 1 }
            };
            for (size_t i = 0; i < CNT(vqc); i++) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, FILL_BYTE, sizeof(mbi));
                snprintf(k, sizeof(k), "vm.query.%s", vqc[i].name);
                volatile SIZE_T r = 0; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = VirtualQuery(vqc[i].addr, vqc[i].null_buf ? NULL : &mbi, vqc[i].len);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    if (r == sizeof(mbi) && !vqc[i].null_buf)
                        snprintf(ex, sizeof(ex), "st=0x%lx,tp=0x%lx,pr=0x%lx",
                                 (unsigned long)mbi.State, (unsigned long)mbi.Type, (unsigned long)mbi.Protect);
                    else
                        snprintf(ex, sizeof(ex), "r=%zu", (size_t)r);
                    emit_bool(k, r > 0, g, ex);
                }
                probe_try_done();
            }
        }

        /* VirtualFree error & valid matrix */
        if (vp) {
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.free.rel_nzsz", VirtualFree(vp, 4096, MEM_RELEASE), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.free.rel_and_decom", VirtualFree(vp, 0, MEM_RELEASE | MEM_DECOMMIT), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.free.type0", VirtualFree(vp, 0, 0), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.free.decom_4k", VirtualFree(vp, 4096, MEM_DECOMMIT), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vm.free.rel_ok", VirtualFree(vp, 0, MEM_RELEASE), GetLastError(), "-");
            vp = NULL;
        }
        SetLastError(GLE_SENTINEL);
        emit_bool("vm.free.null", VirtualFree(NULL, 0, MEM_RELEASE), GetLastError(), "-");
        if (vr) VirtualFree(vr, 0, MEM_RELEASE);
    }

    /* --- 7E. Extra Resource, ActCtx & Heap/Global/Local Matrix --- */
    {
        typedef BOOL (WINAPI *fn_ERLE)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR, DWORD, LANGID);
        fn_ERLE pERLE = (fn_ERLE)gpa(L"kernel32.dll", "EnumResourceLanguagesExW");
        if (pERLE) {
            g_enum_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok1 = pERLE(hK32, SW_RT_VERSION_W, MAKEINTRESOURCEW(1), enum_lang_count_cb, 1, RESOURCE_ENUM_LN, 0);
            snprintf(ex, sizeof(ex), "gt0=%d", g_enum_res_cnt > 0 ? 1 : 0);
            emit_bool("res.enumlangs.k32_ver", ok1, GetLastError(), ex);

            g_enum_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            emit_bool("res.enumlangs.k32_stop", pERLE(hK32, SW_RT_VERSION_W, MAKEINTRESOURCEW(1), enum_lang_count_cb, 0, RESOURCE_ENUM_LN, 0), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_bool("res.enumlangs.k32_miss", pERLE(hK32, MAKEINTRESOURCEW(999), MAKEINTRESOURCEW(1), enum_lang_count_cb, 1, RESOURCE_ENUM_LN, 0), GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_bool("res.enumlangs.badflag", pERLE(hK32, SW_RT_VERSION_W, MAKEINTRESOURCEW(1), enum_lang_count_cb, 1, 0x80000000u, 0), GetLastError(), "-");
        }

        /* FindResourceW / FindResourceA / FindResourceExA parity */
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.findw.k32_ver", FindResourceW(hK32, MAKEINTRESOURCEW(1), SW_RT_VERSION_W), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.findw.k32_miss", FindResourceW(hK32, L"NO_SUCH_SW17", SW_RT_VERSION_W), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.finda.k32_ver", FindResourceA(hK32, MAKEINTRESOURCEA(1), (LPCSTR)SW_RT_VERSION_W), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.finda.k32_miss", FindResourceA(hK32, "NO_SUCH_SW17", (LPCSTR)SW_RT_VERSION_W), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.findexa.k32_ver", FindResourceExA(hK32, (LPCSTR)SW_RT_VERSION_W, MAKEINTRESOURCEA(1), 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("res.findexa.badlang", FindResourceExA(hK32, (LPCSTR)SW_RT_VERSION_W, MAKEINTRESOURCEA(1), 0x7FFFu), GetLastError(), "-");

        /* QueryActCtxW with HMODULE & ADDRESS flags + Runlevel / Compat info classes */
        {
            struct { const char *name; DWORD flags; HANDLE h; ULONG cls; } qextra[] = {
                { "hmod_k32_basic",    QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, hK32, 1 },
                { "hmod_self_basic",   QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, hSelf, 1 },
                { "hmod_bogus_basic",  QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, BOGUS_HMOD, 1 },
                { "addr_sleep_basic",  QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, (HANDLE)pSleep, 1 },
                { "addr_self_basic",   QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, (HANDLE)(uintptr_t)&probe_sec1_loader, 1 },
                { "addr_stack_basic",  QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, (HANDLE)&stack_var, 1 },
                { "active_runlevel",   QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, NULL, 5 },
                { "active_compat",     QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, NULL, 6 },
                { "hmod_and_addr",     QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE | QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, hK32, 1 },
                { "active_and_hmod",   QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX | QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, hK32, 1 }
            };
            BYTE qbuf[256];
            for (size_t i = 0; i < CNT(qextra); i++) {
                SIZE_T req = 0xDEADBEEFu;
                memset(qbuf, FILL_BYTE, sizeof(qbuf));
                snprintf(k, sizeof(k), "actctx.queryw.%s", qextra[i].name);
                volatile BOOL ok = FALSE; volatile DWORD g = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = QueryActCtxW(qextra[i].flags, qextra[i].h, NULL, qextra[i].cls, qbuf, sizeof(qbuf), &req);
                g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "req_nz=%d", (req != 0 && req != 0xDEADBEEFu) ? 1 : 0);
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }

        /* GetProcessHeap / GetProcessHeaps / HeapLock / HeapUnlock */
        {
            SetLastError(GLE_SENTINEL);
            HANDLE ph = GetProcessHeap();
            emit_hdl("heap.getproc", ph, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            DWORD hc0 = GetProcessHeaps(0, NULL);
            emit_bool("heap.getprocs.cnt0", hc0 > 0, GetLastError(), "-");

            HANDLE hlist[64];
            SetLastError(GLE_SENTINEL);
            DWORD hc1 = GetProcessHeaps(1, hlist);
            emit_bool("heap.getprocs.cnt1", hc1 > 0, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            DWORD hc64 = GetProcessHeaps(64, hlist);
            emit_bool("heap.getprocs.cnt64", hc64 > 0 && hc64 <= 64, GetLastError(), "-");

            HANDLE hp2 = HeapCreate(0, 0, 0);
            if (hp2) {
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.lock.valid", HeapLock(hp2), GetLastError(), "-");
                SetLastError(GLE_SENTINEL);
                emit_bool("heap.unlock.valid", HeapUnlock(hp2), GetLastError(), "-");
                HeapDestroy(hp2);
            }
        }

        /* GlobalAlloc / LocalAlloc extra flag combos */
        {
            static const struct { const char *name; UINT fl; SIZE_T sz; } gac[] = {
                { "fixed_0",        GMEM_FIXED,                     0 },
                { "fixed_1",        GMEM_FIXED,                     1 },
                { "fixed_z",        GMEM_FIXED | GMEM_ZEROINIT,     32 },
                { "mov_z",          GMEM_MOVEABLE | GMEM_ZEROINIT,  32 },
                { "mov_disc_32",    GMEM_MOVEABLE | GMEM_DISCARDABLE, 32 },
                { "mov_disc_0",     GMEM_MOVEABLE | GMEM_DISCARDABLE, 0 },
                { "bad_flag_8000",  0x8000u,                        16 },
                { "bad_flag_ffff",  0xFFFFu,                        16 }
            };
            for (size_t i = 0; i < CNT(gac); i++) {
                snprintf(k, sizeof(k), "glob.allocx.%s", gac[i].name);
                SetLastError(GLE_SENTINEL);
                HGLOBAL h = GlobalAlloc(gac[i].fl, gac[i].sz);
                DWORD g = GetLastError();
                snprintf(ex, sizeof(ex), "sz=%zu,fl=0x%x", h ? (size_t)GlobalSize(h) : 0, h ? GlobalFlags(h) : 0);
                emit_ptr(k, h, g, h ? ex : "-");
                if (h) GlobalFree(h);

                snprintf(k, sizeof(k), "loc.allocx.%s", gac[i].name);
                SetLastError(GLE_SENTINEL);
                HLOCAL lh = LocalAlloc(gac[i].fl, gac[i].sz);
                g = GetLastError();
                snprintf(ex, sizeof(ex), "sz=%zu,fl=0x%x", lh ? (size_t)LocalSize(lh) : 0, lh ? LocalFlags(lh) : 0);
                emit_ptr(k, lh, g, lh ? ex : "-");
                if (lh) LocalFree(lh);
            }
        }
    }
}

/* =========================================================================
 * Section 8: SysDirs/EnvVars, VirtualAllocEx/ProtectEx/QueryEx & IsBad*Ptr
 * ========================================================================= */
static void probe_sec8_dirs_env_vmex_badptr(void)
{
    char k[128], ex[256];

    /* --- 8A. System/Windows/Current/Temp Directory truncation matrix --- */
    {
        static const DWORD caps[] = { 0, 1, 2, 5, MAX_PATH };
        WCHAR buf[MAX_PATH];
        for (size_t i = 0; i < CNT(caps); i++) {
            DWORD cap = caps[i];
            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "dir.sysdir.cap%lu", (unsigned long)cap);
            SetLastError(GLE_SENTINEL);
            DWORD r = GetSystemDirectoryW(cap ? buf : NULL, cap);
            snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > cap ? 1 : 0);
            emit_bool(k, r > 0, GetLastError(), ex);

            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "dir.windir.cap%lu", (unsigned long)cap);
            SetLastError(GLE_SENTINEL);
            r = GetWindowsDirectoryW(cap ? buf : NULL, cap);
            snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > cap ? 1 : 0);
            emit_bool(k, r > 0, GetLastError(), ex);

            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "dir.curdir.cap%lu", (unsigned long)cap);
            SetLastError(GLE_SENTINEL);
            r = GetCurrentDirectoryW(cap, cap ? buf : NULL);
            snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > cap ? 1 : 0);
            emit_bool(k, r > 0, GetLastError(), ex);

            memset(buf, FILL_BYTE, sizeof(buf));
            snprintf(k, sizeof(k), "dir.tmppath.cap%lu", (unsigned long)cap);
            SetLastError(GLE_SENTINEL);
            r = GetTempPathW(cap, cap ? buf : NULL);
            snprintf(ex, sizeof(ex), "gt0=%d,gtcap=%d", r > 0 ? 1 : 0, r > cap ? 1 : 0);
            emit_bool(k, r > 0, GetLastError(), ex);
        }
    }

    /* --- 8B. Environment Variables & ExpandEnvironmentStringsW --- */
    {
        WCHAR ebuf[128];
        SetLastError(GLE_SENTINEL);
        emit_bool("env.set.valid", SetEnvironmentVariableW(L"SW17_ORACLE_VAR", L"hello123"), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("env.set.empty_name", SetEnvironmentVariableW(L"", L"x"), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("env.set.eq_in_name", SetEnvironmentVariableW(L"A=B", L"x"), GetLastError(), "-");
        {
            volatile BOOL ok = FALSE; volatile DWORD g = 0;
            probe_try_begin(); SetLastError(GLE_SENTINEL); ok = SetEnvironmentVariableW(NULL, L"x"); g = GetLastError(); probe_try_end();
            if (_exc) emit_exc("env.set.null_name", _exc_code);
            else emit_bool("env.set.null_name", ok, g, "-");
            probe_try_done();
        }

        static const DWORD ecaps[] = { 0, 1, 4, 8, 9, 64 };
        for (size_t i = 0; i < CNT(ecaps); i++) {
            memset(ebuf, FILL_BYTE, sizeof(ebuf));
            snprintf(k, sizeof(k), "env.get.valid_cap%lu", (unsigned long)ecaps[i]);
            SetLastError(GLE_SENTINEL);
            DWORD r = GetEnvironmentVariableW(L"SW17_ORACLE_VAR", ecaps[i] ? ebuf : NULL, ecaps[i]);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "r=%lu,eq=%d", (unsigned long)r,
                     (ecaps[i] >= 9 && wcscmp(ebuf, L"hello123") == 0) ? 1 : 0);
            emit_bool(k, r > 0, g, ex);
        }

        SetLastError(GLE_SENTINEL);
        emit_u32("env.get.missing", GetEnvironmentVariableW(L"__SW17_NO_SUCH_VAR__", ebuf, CNT(ebuf)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("env.get.empty_name", GetEnvironmentVariableW(L"", ebuf, CNT(ebuf)), GetLastError(), "-");

        /* ExpandEnvironmentStringsW */
        static const struct { const char *name; PCWSTR src; DWORD cap; } expc[] = {
            { "hit_full",    L"pre_%SW17_ORACLE_VAR%_suf", 64 },
            { "hit_cap0",    L"pre_%SW17_ORACLE_VAR%_suf", 0  },
            { "hit_cap5",    L"pre_%SW17_ORACLE_VAR%_suf", 5  },
            { "miss_var",    L"%__SW17_NO_SUCH__%",        64 },
            { "unclosed",    L"%SW17_ORACLE_VAR",          64 },
            { "empty",       L"",                          64 }
        };
        for (size_t i = 0; i < CNT(expc); i++) {
            memset(ebuf, FILL_BYTE, sizeof(ebuf));
            snprintf(k, sizeof(k), "env.expand.%s", expc[i].name);
            SetLastError(GLE_SENTINEL);
            DWORD r = ExpandEnvironmentStringsW(expc[i].src, expc[i].cap ? ebuf : NULL, expc[i].cap);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "r=%lu", (unsigned long)r);
            emit_bool(k, r > 0, g, ex);
        }

        /* Empty value vs delete (NULL) */
        SetLastError(GLE_SENTINEL);
        emit_bool("env.set.empty_val", SetEnvironmentVariableW(L"SW17_ORACLE_VAR", L""), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("env.get.after_empty", GetEnvironmentVariableW(L"SW17_ORACLE_VAR", ebuf, CNT(ebuf)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_bool("env.set.delete_null", SetEnvironmentVariableW(L"SW17_ORACLE_VAR", NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_u32("env.get.after_delete", GetEnvironmentVariableW(L"SW17_ORACLE_VAR", ebuf, CNT(ebuf)), GetLastError(), "-");
    }

    /* --- 8C. VirtualAllocEx / VirtualProtectEx / VirtualQueryEx / VirtualFreeEx --- */
    {
        HANDLE hSelf = GetCurrentProcess();
        HANDLE hEv = CreateEventW(NULL, FALSE, FALSE, NULL);
        SetLastError(GLE_SENTINEL);
        LPVOID p = VirtualAllocEx(hSelf, NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        emit_ptr("vmex.alloc.self", p, GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("vmex.alloc.bogus_proc", VirtualAllocEx(BOGUS_HANDLE, NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), GetLastError(), "-");
        SetLastError(GLE_SENTINEL);
        emit_ptr("vmex.alloc.wrong_ev", VirtualAllocEx(hEv, NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), GetLastError(), "-");

        if (p) {
            DWORD oldp = 0;
            SetLastError(GLE_SENTINEL);
            emit_bool("vmex.protect.self", VirtualProtectEx(hSelf, p, 4096, PAGE_READONLY, &oldp), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vmex.protect.bogus_proc", VirtualProtectEx(BOGUS_HANDLE, p, 4096, PAGE_READWRITE, &oldp), GetLastError(), "-");

            MEMORY_BASIC_INFORMATION mbi;
            SetLastError(GLE_SENTINEL);
            SIZE_T q1 = VirtualQueryEx(hSelf, p, &mbi, sizeof(mbi));
            snprintf(ex, sizeof(ex), "pr=0x%lx", (unsigned long)mbi.Protect);
            emit_bool("vmex.query.self", q1 == sizeof(mbi), GetLastError(), q1 ? ex : "-");

            SetLastError(GLE_SENTINEL);
            emit_bool("vmex.query.bogus_proc", VirtualQueryEx(BOGUS_HANDLE, p, &mbi, sizeof(mbi)) > 0, GetLastError(), "-");

            SetLastError(GLE_SENTINEL);
            emit_bool("vmex.free.bogus_proc", VirtualFreeEx(BOGUS_HANDLE, p, 0, MEM_RELEASE), GetLastError(), "-");
            SetLastError(GLE_SENTINEL);
            emit_bool("vmex.free.self", VirtualFreeEx(hSelf, p, 0, MEM_RELEASE), GetLastError(), "-");
        }
        if (hEv) CloseHandle(hEv);
    }

    /* --- 8D. IsBadReadPtr / IsBadWritePtr / IsBadCodePtr / IsBadStringPtrW --- */
    {
        int rw_var = 0x1234;
        static const WCHAR ro_str[] = L"hello";
        LPVOID ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);

        SetLastError(GLE_SENTINEL); emit_bool("badptr.read.valid", IsBadReadPtr(&rw_var, sizeof(rw_var)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.read.sz0_null", IsBadReadPtr(NULL, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.read.null_4", IsBadReadPtr(NULL, 4), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.read.bogus", IsBadReadPtr((const void *)(uintptr_t)0x1000u, 4), GetLastError(), "-");

        SetLastError(GLE_SENTINEL); emit_bool("badptr.write.valid", IsBadWritePtr(&rw_var, sizeof(rw_var)), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.write.sz0_null", IsBadWritePtr(NULL, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.write.null_4", IsBadWritePtr(NULL, 4), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.write.ro_page", ro_page ? IsBadWritePtr(ro_page, 4) : TRUE, GetLastError(), "-");

        SetLastError(GLE_SENTINEL); emit_bool("badptr.code.valid", IsBadCodePtr((FARPROC)(uintptr_t)&probe_sec1_loader), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.code.null", IsBadCodePtr(NULL), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.code.bogus", IsBadCodePtr((FARPROC)(uintptr_t)0x1000u), GetLastError(), "-");

        SetLastError(GLE_SENTINEL); emit_bool("badptr.strw.valid", IsBadStringPtrW(ro_str, 16), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.strw.max0_null", IsBadStringPtrW(NULL, 0), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.strw.null_16", IsBadStringPtrW(NULL, 16), GetLastError(), "-");
        SetLastError(GLE_SENTINEL); emit_bool("badptr.strw.bogus", IsBadStringPtrW((LPCWSTR)(uintptr_t)0x1000u, 16), GetLastError(), "-");

        if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    printf("key\tret\tgle\textra\n");

    probe_sec1_loader();
    probe_sec2_resources();
    probe_sec3_actctx();
    probe_sec4_tls();
    probe_sec5_memory_heap();
    probe_sec6_veh_debug();
    probe_sec7_vm_paths_extra();
    probe_sec8_dirs_env_vmex_badptr();

    fflush(stdout);
    return 0;
}
