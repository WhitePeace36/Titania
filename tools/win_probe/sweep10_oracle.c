/*
 * sweep10_oracle.c — Sweep Pack 10: COM / OLE Structured Storage, SafeArray,
 * Var* Arithmetic/Comparison/Date Conversions, URL Parsing & Canonicalization,
 * and Shlwapi Path & String Utilities.
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror)
 * with zero extra import libraries (all non-kernel32 DLLs loaded via GetProcAddress).
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens, locale-independent (LCID 0x0409), and deterministic.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <objidl.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

/* Manual ABI struct shared by WinINet InternetCrackUrlW and WinHTTP WinHttpCrackUrl. */
typedef struct _SW_URL_COMPONENTSW {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} SW_URL_COMPONENTSW;

_Static_assert(sizeof(SW_URL_COMPONENTSW) == (sizeof(void *) == 8 ? 104u : 60u),
               "SW_URL_COMPONENTSW ABI size mismatch");
_Static_assert(sizeof(STATSTG) == (sizeof(void *) == 8 ? 80u : 72u),
               "STATSTG ABI size mismatch");
_Static_assert(sizeof(SAFEARRAYBOUND) == 8u,
               "SAFEARRAYBOUND ABI size mismatch");

#define SW_LCID_EN_US   0x0409u
#define GLE_SENTINEL    0x55AA1234u
#define FILL_BYTE       0xA5u

/* Storage / URL / Shlwapi constants (avoiding wininet.h/winhttp.h/shlwapi.h header collisions). */
#define SW_STGM_DIRECT          0x00000000u
#define SW_STGM_TRANSACTED      0x00010000u
#define SW_STGM_READ            0x00000000u
#define SW_STGM_WRITE           0x00000001u
#define SW_STGM_READWRITE       0x00000002u
#define SW_STGM_SHARE_EXCLUSIVE 0x00000010u
#define SW_STGM_SHARE_DENY_WRITE 0x00000020u
#define SW_STGM_SHARE_DENY_NONE 0x00000040u
#define SW_STGM_FAILIFTHERE     0x00000000u
#define SW_STGM_CREATE          0x00001000u
#define SW_STGM_DELETEONRELEASE 0x04000000u

#define SW_ICU_DECODE           0x10000000u
#define SW_ICU_ESCAPE           0x80000000u

#define SW_URL_ESCAPE_PERCENT   0x00001000u
#define SW_URL_FILE_USE_PATHURL 0x00010000u
#define SW_URL_DONT_SIMPLIFY    0x08000000u
#define SW_URL_UNESCAPE         0x10000000u
#define SW_URL_ESCAPE_UNSAFE    0x20000000u

#define SW_URL_APPLY_DEFAULT     0x00000001u
#define SW_URL_APPLY_GUESSSCHEME 0x00000002u
#define SW_URL_APPLY_GUESSFILE   0x00000004u
#define SW_URL_APPLY_FORCEAPPLY  0x00000008u

#define SW_STIF_DEFAULT         0x00000000u
#define SW_STIF_SUPPORT_HEX     0x00000001u

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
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
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#endif

static int buf_mutated(const unsigned char *buf, size_t len, unsigned char fill)
{
    if (!buf || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != fill) return 1;
    }
    return 0;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else {
        snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
    }
}

/* Convert wide string to deterministic TSV-safe ASCII (no tabs/newlines/control chars). */
static void wstr_to_ascii(const WCHAR *s, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) {
        snprintf(dst, cap, "<NULL>");
        return;
    }
    for (size_t i = 0; s[i] && o + 1 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c >= 0x20u && c <= 0x7Eu && c != '\t') {
            dst[o++] = (char)c;
        } else if (o + 6 < cap) {
            int n = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (n > 0) o += (size_t)n;
        } else {
            break;
        }
    }
    dst[o] = '\0';
}

static void emit_exc(const char *key, DWORD exc_code, int mut)
{
    printf("%s\tstatus=EXC:0x%08lx\t-\tmutated=%d\n",
           key, (unsigned long)exc_code, mut);
}

static void emit_row(const char *key, const char *col2, const char *col3, int mut)
{
    printf("%s\t%s\t%s\tmutated=%d\n", key, col2, col3, mut);
}

/* Disable dangerous privileges on elevated CI runners so probes cannot mutate state. */
static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege",
        L"SeSystemEnvironmentPrivilege",
        L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege",
        L"SeShutdownPrivilege",
        L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege",
        L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege",
        L"SeSystemProfilePrivilege",
        L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege",
        L"SeManageVolumePrivilege",
        L"SeBackupPrivilege",
        L"SeRestorePrivilege",
        L"SeTimeZonePrivilege",
        L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege",
        L"SeImpersonatePrivilege",
        L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege",
        L"SeIncreaseWorkingSetPrivilege",
        L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Section 1: SafeArray* Full Matrix (oleaut32.dll)
 * ========================================================================= */
static void run_sec1_safearray(void)
{
    typedef SAFEARRAY * (STDAPICALLTYPE *fn_SACreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
    typedef SAFEARRAY * (STDAPICALLTYPE *fn_SACreateVec)(VARTYPE, LONG, ULONG);
    typedef SAFEARRAY * (STDAPICALLTYPE *fn_SACreateEx)(VARTYPE, UINT, SAFEARRAYBOUND *, PVOID);
    typedef UINT        (STDAPICALLTYPE *fn_SAGetDim)(SAFEARRAY *);
    typedef UINT        (STDAPICALLTYPE *fn_SAGetElemsize)(SAFEARRAY *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAGetVartype)(SAFEARRAY *, VARTYPE *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAGetBound)(SAFEARRAY *, UINT, LONG *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAUnary)(SAFEARRAY *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SARedim)(SAFEARRAY *, SAFEARRAYBOUND *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAPutElem)(SAFEARRAY *, LONG *, void *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAGetElem)(SAFEARRAY *, LONG *, void *);
    typedef HRESULT     (STDAPICALLTYPE *fn_SACopy)(SAFEARRAY *, SAFEARRAY **);
    typedef HRESULT     (STDAPICALLTYPE *fn_SAAccess)(SAFEARRAY *, void **);
    typedef BSTR        (STDAPICALLTYPE *fn_SysAlloc)(const OLECHAR *);
    typedef void        (STDAPICALLTYPE *fn_SysFree)(BSTR);
    typedef void        (STDAPICALLTYPE *fn_VarInit)(VARIANT *);
    typedef HRESULT     (STDAPICALLTYPE *fn_VarClear)(VARIANT *);

    fn_SACreate     pCreate   = (fn_SACreate)gpa("oleaut32.dll", "SafeArrayCreate");
    fn_SACreateVec  pCreateV  = (fn_SACreateVec)gpa("oleaut32.dll", "SafeArrayCreateVector");
    fn_SACreateEx   pCreateEx = (fn_SACreateEx)gpa("oleaut32.dll", "SafeArrayCreateEx");
    fn_SAGetDim     pGetDim   = (fn_SAGetDim)gpa("oleaut32.dll", "SafeArrayGetDim");
    fn_SAGetElemsize pGetEsz  = (fn_SAGetElemsize)gpa("oleaut32.dll", "SafeArrayGetElemsize");
    fn_SAGetVartype pGetVt    = (fn_SAGetVartype)gpa("oleaut32.dll", "SafeArrayGetVartype");
    fn_SAGetBound   pGetLB    = (fn_SAGetBound)gpa("oleaut32.dll", "SafeArrayGetLBound");
    fn_SAGetBound   pGetUB    = (fn_SAGetBound)gpa("oleaut32.dll", "SafeArrayGetUBound");
    fn_SAUnary      pLock     = (fn_SAUnary)gpa("oleaut32.dll", "SafeArrayLock");
    fn_SAUnary      pUnlock   = (fn_SAUnary)gpa("oleaut32.dll", "SafeArrayUnlock");
    fn_SAUnary      pDestroy  = (fn_SAUnary)gpa("oleaut32.dll", "SafeArrayDestroy");
    fn_SARedim      pRedim    = (fn_SARedim)gpa("oleaut32.dll", "SafeArrayRedim");
    fn_SAPutElem    pPutElem  = (fn_SAPutElem)gpa("oleaut32.dll", "SafeArrayPutElement");
    fn_SAGetElem    pGetElem  = (fn_SAGetElem)gpa("oleaut32.dll", "SafeArrayGetElement");
    fn_SACopy       pCopy     = (fn_SACopy)gpa("oleaut32.dll", "SafeArrayCopy");
    fn_SAAccess     pAccess   = (fn_SAAccess)gpa("oleaut32.dll", "SafeArrayAccessData");
    fn_SAUnary      pUnaccess = (fn_SAUnary)gpa("oleaut32.dll", "SafeArrayUnaccessData");
    fn_SysAlloc     pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree      pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_VarInit      pVarInit  = (fn_VarInit)gpa("oleaut32.dll", "VariantInit");
    fn_VarClear     pVarClear = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");

    static const struct { const char *name; VARTYPE vt; } vts[] = {
        { "EMPTY",    VT_EMPTY },
        { "NULL",     VT_NULL },
        { "I2",       VT_I2 },
        { "I4",       VT_I4 },
        { "R4",       VT_R4 },
        { "R8",       VT_R8 },
        { "CY",       VT_CY },
        { "DATE",     VT_DATE },
        { "BSTR",     VT_BSTR },
        { "DISPATCH", VT_DISPATCH },
        { "ERROR",    VT_ERROR },
        { "BOOL",     VT_BOOL },
        { "VARIANT",  VT_VARIANT },
        { "UNKNOWN",  VT_UNKNOWN },
        { "DECIMAL",  VT_DECIMAL },
        { "I1",       VT_I1 },
        { "UI1",      VT_UI1 },
        { "UI2",      VT_UI2 },
        { "UI4",      VT_UI4 },
        { "I8",       VT_I8 },
        { "UI8",      VT_UI8 },
        { "INT",      VT_INT },
        { "UINT",     VT_UINT },
        { "VOID",     VT_VOID },
        { "INVALID",  0xFFFFu }
    };
    static const UINT dims[] = { 0u, 1u, 2u, 65u };

    char key[128], c2[128], c3[128];

    /* 1a. SafeArrayCreate across 25 VTs x {cDims=0,1,2,65} */
    if (pCreate && pDestroy) {
        SAFEARRAYBOUND b65[65];
        for (size_t i = 0; i < 65; i++) {
            b65[i].cElements = 1u;
            b65[i].lLbound = 0;
        }
        SAFEARRAYBOUND b2[2];
        b2[0].cElements = 2u; b2[0].lLbound = -1;
        b2[1].cElements = 3u; b2[1].lLbound = 5;

        for (size_t i = 0; i < sizeof(vts) / sizeof(vts[0]); i++) {
            for (size_t d = 0; d < sizeof(dims) / sizeof(dims[0]); d++) {
                SAFEARRAY *psa = NULL;
                SAFEARRAYBOUND *pb = (dims[d] == 65u) ? b65 : b2;
                snprintf(key, sizeof(key), "SafeArrayCreate.%s.dim%u", vts[i].name, dims[d]);
                SW_TRY_BEGIN();
                    psa = pCreate(vts[i].vt, dims[d], pb);
                SW_TRY_END();
                if (_exc) {
                    emit_exc(key, _exc_code, 0);
                } else if (!psa) {
                    emit_row(key, "nonnull=0", "-", 0);
                } else {
                    UINT dim = pGetDim ? pGetDim(psa) : 0u;
                    UINT esz = pGetEsz ? pGetEsz(psa) : 0u;
                    VARTYPE gvt = 0xBEEFu;
                    HRESULT vhr = pGetVt ? pGetVt(psa, &gvt) : E_NOTIMPL;
                    snprintf(c2, sizeof(c2), "nonnull=1,dim=%u,esz=%u", dim, esz);
                    snprintf(c3, sizeof(c3), "vthr=0x%08lx,vt=%u",
                             (unsigned long)(uint32_t)vhr, (unsigned)gvt);
                    emit_row(key, c2, c3, 0);
                    pDestroy(psa);
                }
                SW_TRY_DONE();
            }
        }

        /* Null bounds pointer edge case */
        {
            SAFEARRAY *psa = NULL;
            SW_TRY_BEGIN();
                psa = pCreate(VT_I4, 1u, NULL);
            SW_TRY_END();
            if (_exc) emit_exc("SafeArrayCreate.I4.null_bounds", _exc_code, 0);
            else {
                emit_row("SafeArrayCreate.I4.null_bounds", psa ? "nonnull=1" : "nonnull=0", "-", 0);
                if (psa) pDestroy(psa);
            }
            SW_TRY_DONE();
        }
    }

    /* 1b. SafeArrayCreateVector & SafeArrayCreateEx across 25 VTs */
    if (pCreateV && pDestroy) {
        for (size_t i = 0; i < sizeof(vts) / sizeof(vts[0]); i++) {
            SAFEARRAY *psa = NULL;
            snprintf(key, sizeof(key), "SafeArrayCreateVector.%s", vts[i].name);
            SW_TRY_BEGIN();
                psa = pCreateV(vts[i].vt, -2, 4u);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else if (!psa) {
                emit_row(key, "nonnull=0", "-", 0);
            } else {
                UINT dim = pGetDim ? pGetDim(psa) : 0u;
                UINT esz = pGetEsz ? pGetEsz(psa) : 0u;
                VARTYPE gvt = 0xBEEFu;
                HRESULT vhr = pGetVt ? pGetVt(psa, &gvt) : E_NOTIMPL;
                snprintf(c2, sizeof(c2), "nonnull=1,dim=%u,esz=%u", dim, esz);
                snprintf(c3, sizeof(c3), "vthr=0x%08lx,vt=%u",
                         (unsigned long)(uint32_t)vhr, (unsigned)gvt);
                emit_row(key, c2, c3, 0);
                pDestroy(psa);
            }
            SW_TRY_DONE();
        }
    }

    if (pCreateEx && pDestroy) {
        SAFEARRAYBOUND b1 = { 3u, 0 };
        for (size_t i = 0; i < sizeof(vts) / sizeof(vts[0]); i++) {
            SAFEARRAY *psa = NULL;
            snprintf(key, sizeof(key), "SafeArrayCreateEx.%s.dim1", vts[i].name);
            SW_TRY_BEGIN();
                psa = pCreateEx(vts[i].vt, 1u, &b1, NULL);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else if (!psa) {
                emit_row(key, "nonnull=0", "-", 0);
            } else {
                UINT dim = pGetDim ? pGetDim(psa) : 0u;
                UINT esz = pGetEsz ? pGetEsz(psa) : 0u;
                VARTYPE gvt = 0xBEEFu;
                HRESULT vhr = pGetVt ? pGetVt(psa, &gvt) : E_NOTIMPL;
                snprintf(c2, sizeof(c2), "nonnull=1,dim=%u,esz=%u", dim, esz);
                snprintf(c3, sizeof(c3), "vthr=0x%08lx,vt=%u",
                         (unsigned long)(uint32_t)vhr, (unsigned)gvt);
                emit_row(key, c2, c3, 0);
                pDestroy(psa);
            }
            SW_TRY_DONE();
        }
    }

    /* 1c. Bounds query matrix on 1D, 2D, and NULL arrays */
    if (pCreate && pDestroy && pGetLB && pGetUB) {
        SAFEARRAYBOUND b1 = { 4u, -2 };
        SAFEARRAYBOUND b2[2] = { { 3u, -1 }, { 5u, 10 } };
        SAFEARRAY *sa1 = pCreate(VT_I4, 1u, &b1);
        SAFEARRAY *sa2 = pCreate(VT_I4, 2u, b2);
        const char *anames[3] = { "1d", "2d", "null" };
        SAFEARRAY *arrs[3] = { sa1, sa2, NULL };
        static const UINT qdims[] = { 0u, 1u, 2u, 3u, 0xFFFFu };

        for (int a = 0; a < 3; a++) {
            for (size_t d = 0; d < sizeof(qdims) / sizeof(qdims[0]); d++) {
                LONG lb = 0x76543210, ub = 0x76543210;
                HRESULT hrl = 0, hru = 0;
                snprintf(key, sizeof(key), "SafeArrayBounds.%s.dim%u", anames[a], qdims[d]);
                if (a < 2 && !arrs[a]) {
                    emit_row(key, "status=SKIP_NO_SA", "-", 0);
                    continue;
                }
                SW_TRY_BEGIN();
                    hrl = pGetLB(arrs[a], qdims[d], &lb);
                    hru = pGetUB(arrs[a], qdims[d], &ub);
                SW_TRY_END();
                if (_exc) {
                    emit_exc(key, _exc_code, 0);
                } else {
                    snprintf(c2, sizeof(c2), "lbhr=0x%08lx,ubhr=0x%08lx",
                             (unsigned long)(uint32_t)hrl, (unsigned long)(uint32_t)hru);
                    snprintf(c3, sizeof(c3), "lb=%ld,ub=%ld", (long)lb, (long)ub);
                    emit_row(key, c2, c3, 0);
                }
                SW_TRY_DONE();
            }
        }
        if (sa1) pDestroy(sa1);
        if (sa2) pDestroy(sa2);
    }

    /* 1d. Lock/Unlock, AccessData, Redim, Put/GetElement, Copy, Destroy lifecycle */
    if (pCreate && pDestroy && pLock && pUnlock && pRedim && pPutElem && pGetElem && pCopy) {
        SAFEARRAYBOUND b1 = { 3u, 10 };
        SAFEARRAY *sa = pCreate(VT_I4, 1u, &b1);
        if (sa) {
            HRESULT hr;

            /* Unlock underflow */
            hr = pUnlock(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.unlock_underflow", c2, "-", 0);

            /* PutElement & GetElement (in-bounds & out-of-bounds) */
            static const LONG put_idxs[] = { 9, 10, 11, 12, 13 };
            for (size_t i = 0; i < sizeof(put_idxs) / sizeof(put_idxs[0]); i++) {
                LONG idx = put_idxs[i];
                LONG val = 100 + (LONG)i;
                hr = pPutElem(sa, &idx, &val);
                snprintf(key, sizeof(key), "SafeArrayOp.put1d.idx%ld", (long)idx);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                emit_row(key, c2, "-", 0);
            }
            for (size_t i = 0; i < sizeof(put_idxs) / sizeof(put_idxs[0]); i++) {
                LONG idx = put_idxs[i];
                LONG out = -999;
                hr = pGetElem(sa, &idx, &out);
                snprintf(key, sizeof(key), "SafeArrayOp.get1d.idx%ld", (long)idx);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "val=%ld", (long)out);
                emit_row(key, c2, c3, 0);
            }

            /* Lock twice -> Destroy/Redim/Copy while locked -> Unlock twice */
            hr = pLock(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.lock1", c2, "-", 0);

            hr = pLock(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.lock2", c2, "-", 0);

            hr = pDestroy(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.destroy_locked2", c2, "-", 0);

            {
                SAFEARRAYBOUND nb = { 5u, 10 };
                hr = pRedim(sa, &nb);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                emit_row("SafeArrayOp.redim_locked", c2, "-", 0);
            }

            {
                SAFEARRAY *cp = NULL;
                hr = pCopy(sa, &cp);
                LONG idx = 10, out = -1;
                if (cp) pGetElem(cp, &idx, &out);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "nonnull=%d,v10=%ld", cp ? 1 : 0, (long)out);
                emit_row("SafeArrayOp.copy_locked", c2, c3, 0);
                if (cp) pDestroy(cp);
            }

            hr = pUnlock(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.unlock1", c2, "-", 0);

            hr = pDestroy(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.destroy_locked1", c2, "-", 0);

            hr = pUnlock(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.unlock2", c2, "-", 0);

            /* AccessData / UnaccessData */
            if (pAccess && pUnaccess) {
                void *pdata = NULL;
                hr = pAccess(sa, &pdata);
                HRESULT dhr = pDestroy(sa);
                HRESULT uhr = pUnaccess(sa);
                snprintf(c2, sizeof(c2), "hr=0x%08lx,dhr=0x%08lx",
                         (unsigned long)(uint32_t)hr, (unsigned long)(uint32_t)dhr);
                snprintf(c3, sizeof(c3), "nonnull=%d,uhr=0x%08lx",
                         pdata ? 1 : 0, (unsigned long)(uint32_t)uhr);
                emit_row("SafeArrayOp.access_unaccess", c2, c3, 0);
            }

            /* Redim unlocked: grow 3->5, shrink 5->2, zero 2->0 */
            {
                SAFEARRAYBOUND nb = { 5u, 10 };
                LONG ub = -1, v10 = -1, v14 = -1, idx10 = 10, idx14 = 14;
                hr = pRedim(sa, &nb);
                if (pGetUB) pGetUB(sa, 1u, &ub);
                pGetElem(sa, &idx10, &v10);
                pGetElem(sa, &idx14, &v14);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "ub=%ld,v10=%ld,v14=%ld", (long)ub, (long)v10, (long)v14);
                emit_row("SafeArrayOp.redim_grow5", c2, c3, 0);
            }
            {
                SAFEARRAYBOUND nb = { 2u, 10 };
                LONG ub = -1;
                hr = pRedim(sa, &nb);
                if (pGetUB) pGetUB(sa, 1u, &ub);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "ub=%ld", (long)ub);
                emit_row("SafeArrayOp.redim_shrink2", c2, c3, 0);
            }
            {
                SAFEARRAYBOUND nb = { 0u, 10 };
                LONG lb = -1, ub = -1;
                hr = pRedim(sa, &nb);
                if (pGetLB) pGetLB(sa, 1u, &lb);
                if (pGetUB) pGetUB(sa, 1u, &ub);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "lb=%ld,ub=%ld", (long)lb, (long)ub);
                emit_row("SafeArrayOp.redim_zero", c2, c3, 0);
            }

            /* Copy unlocked & Destroy unlocked */
            {
                SAFEARRAY *cp = NULL;
                hr = pCopy(sa, &cp);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "nonnull=%d", cp ? 1 : 0);
                emit_row("SafeArrayOp.copy_empty", c2, c3, 0);
                if (cp) pDestroy(cp);
            }
            hr = pDestroy(sa);
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("SafeArrayOp.destroy_ok", c2, "-", 0);
        }

        /* 2D PutElement/GetElement/Redim (SafeArray indices are [dim1, dim2], dim2 is rightmost) */
        {
            SAFEARRAYBOUND b2[2] = { { 2u, 0 }, { 3u, 1 } };
            SAFEARRAY *sa2 = pCreate(VT_I4, 2u, b2);
            if (sa2) {
                static const struct { const char *name; LONG i0, i1; } coords[] = {
                    { "0_1", 0, 1 },
                    { "1_3", 1, 3 },
                    { "2_1", 2, 1 },
                    { "0_0", 0, 0 },
                    { "0_4", 0, 4 }
                };
                for (size_t i = 0; i < sizeof(coords) / sizeof(coords[0]); i++) {
                    LONG idx[2] = { coords[i].i0, coords[i].i1 };
                    LONG v = 50 + (LONG)i, out = -1;
                    HRESULT phr = pPutElem(sa2, idx, &v);
                    HRESULT ghr = pGetElem(sa2, idx, &out);
                    snprintf(key, sizeof(key), "SafeArrayOp.2d.%s", coords[i].name);
                    snprintf(c2, sizeof(c2), "phr=0x%08lx,ghr=0x%08lx",
                             (unsigned long)(uint32_t)phr, (unsigned long)(uint32_t)ghr);
                    snprintf(c3, sizeof(c3), "val=%ld", (long)out);
                    emit_row(key, c2, c3, 0);
                }
                {
                    SAFEARRAYBOUND nb = { 4u, 0 };
                    LONG lb1 = -1, ub1 = -1, lb2 = -1, ub2 = -1;
                    HRESULT rhr = pRedim(sa2, &nb);
                    if (pGetLB && pGetUB) {
                        pGetLB(sa2, 1u, &lb1); pGetUB(sa2, 1u, &ub1);
                        pGetLB(sa2, 2u, &lb2); pGetUB(sa2, 2u, &ub2);
                    }
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)rhr);
                    snprintf(c3, sizeof(c3), "d1=%ld..%ld,d2=%ld..%ld",
                             (long)lb1, (long)ub1, (long)lb2, (long)ub2);
                    emit_row("SafeArrayOp.2d.redim", c2, c3, 0);
                }
                pDestroy(sa2);
            }
        }

        /* VT_BSTR and VT_VARIANT element roundtrip */
        if (pSysAlloc && pSysFree) {
            SAFEARRAYBOUND b1s = { 2u, 0 };
            SAFEARRAY *sb = pCreate(VT_BSTR, 1u, &b1s);
            if (sb) {
                BSTR in = pSysAlloc(L"Sweep10");
                BSTR out = NULL;
                LONG idx = 0;
                HRESULT phr = pPutElem(sb, &idx, in);
                HRESULT ghr = pGetElem(sb, &idx, &out);
                char asc[32];
                wstr_to_ascii(out, asc, sizeof(asc));
                snprintf(c2, sizeof(c2), "phr=0x%08lx,ghr=0x%08lx",
                         (unsigned long)(uint32_t)phr, (unsigned long)(uint32_t)ghr);
                snprintf(c3, sizeof(c3), "val=%s", asc);
                emit_row("SafeArrayOp.bstr_roundtrip", c2, c3, 0);
                if (out) pSysFree(out);
                if (in) pSysFree(in);
                pDestroy(sb);
            }
        }
        if (pVarInit && pVarClear) {
            SAFEARRAYBOUND b1v = { 2u, 0 };
            SAFEARRAY *sv = pCreate(VT_VARIANT, 1u, &b1v);
            if (sv) {
                VARIANT vin, vout;
                pVarInit(&vin);
                pVarInit(&vout);
                V_VT(&vin) = VT_I4;
                V_I4(&vin) = 777;
                LONG idx = 1;
                HRESULT phr = pPutElem(sv, &idx, &vin);
                HRESULT ghr = pGetElem(sv, &idx, &vout);
                snprintf(c2, sizeof(c2), "phr=0x%08lx,ghr=0x%08lx",
                         (unsigned long)(uint32_t)phr, (unsigned long)(uint32_t)ghr);
                snprintf(c3, sizeof(c3), "vt=%u,i4=%ld", (unsigned)V_VT(&vout), (long)V_I4(&vout));
                emit_row("SafeArrayOp.variant_roundtrip", c2, c3, 0);
                pVarClear(&vout);
                pDestroy(sv);
            }
        }

        /* Safe NULL-handle edge cases */
        {
            SAFEARRAY *cp = (SAFEARRAY *)(uintptr_t)0x1u;
            VARTYPE gvt = 0xBEEFu;
            HRESULT h_des = pDestroy(NULL);
            HRESULT h_cpy = pCopy(NULL, &cp);
            HRESULT h_lck = pLock(NULL);
            HRESULT h_ulk = pUnlock(NULL);
            HRESULT h_gvt = pGetVt ? pGetVt(NULL, &gvt) : E_NOTIMPL;

            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)h_des);
            emit_row("SafeArrayOp.null_destroy", c2, "-", 0);

            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)h_cpy);
            snprintf(c3, sizeof(c3), "out_null=%d", cp == NULL ? 1 : 0);
            emit_row("SafeArrayOp.null_copy", c2, c3, 0);

            snprintf(c2, sizeof(c2), "lck=0x%08lx,ulk=0x%08lx",
                     (unsigned long)(uint32_t)h_lck, (unsigned long)(uint32_t)h_ulk);
            snprintf(c3, sizeof(c3), "vthr=0x%08lx", (unsigned long)(uint32_t)h_gvt);
            emit_row("SafeArrayOp.null_lock_vt", c2, c3, 0);
        }
    }
}

/* =========================================================================
 * Section 2: Var* Arithmetic, Comparison, Unary Ops, & Date Conversions
 * ========================================================================= */
static void fmt_double(double d, char *dst, size_t cap)
{
    if (isnan(d)) {
        snprintf(dst, cap, "NaN");
    } else if (isinf(d)) {
        snprintf(dst, cap, d < 0 ? "-Inf" : "Inf");
    } else {
        if (d == 0.0) d = 0.0; /* normalize -0.0 */
        snprintf(dst, cap, "%.9g", d);
    }
}

static void fmt_var_val(const VARIANT *v, int redact_date_bstr, char *dst, size_t cap)
{
    VARTYPE vt = V_VT(v);
    char tmp[64];
    switch (vt) {
    case VT_EMPTY: snprintf(dst, cap, "vt=0"); break;
    case VT_NULL:  snprintf(dst, cap, "vt=1"); break;
    case VT_I1:    snprintf(dst, cap, "vt=16,v=%d", (int)V_I1(v)); break;
    case VT_UI1:   snprintf(dst, cap, "vt=17,v=%u", (unsigned)V_UI1(v)); break;
    case VT_I2:    snprintf(dst, cap, "vt=2,v=%d", (int)V_I2(v)); break;
    case VT_UI2:   snprintf(dst, cap, "vt=18,v=%u", (unsigned)V_UI2(v)); break;
    case VT_I4:    snprintf(dst, cap, "vt=3,v=%ld", (long)V_I4(v)); break;
    case VT_UI4:   snprintf(dst, cap, "vt=19,v=%lu", (unsigned long)V_UI4(v)); break;
    case VT_I8:    snprintf(dst, cap, "vt=20,v=%" PRId64, (int64_t)V_I8(v)); break;
    case VT_UI8:   snprintf(dst, cap, "vt=21,v=%" PRIu64, (uint64_t)V_UI8(v)); break;
    case VT_BOOL:  snprintf(dst, cap, "vt=11,v=%d", (int)V_BOOL(v)); break;
    case VT_R4:
        fmt_double((double)V_R4(v), tmp, sizeof(tmp));
        snprintf(dst, cap, "vt=4,v=%s", tmp);
        break;
    case VT_R8:
        fmt_double(V_R8(v), tmp, sizeof(tmp));
        snprintf(dst, cap, "vt=5,v=%s", tmp);
        break;
    case VT_DATE:
        fmt_double(V_DATE(v), tmp, sizeof(tmp));
        snprintf(dst, cap, "vt=7,v=%s", tmp);
        break;
    case VT_CY:
        snprintf(dst, cap, "vt=6,v=%" PRId64, (int64_t)V_CY(v).int64);
        break;
    case VT_DECIMAL: {
        const DECIMAL *dec = &V_DECIMAL(v);
        const char *sgn = (dec->sign & 0x80u) ? "-" : "";
        if (dec->Hi32) {
            snprintf(dst, cap, "vt=14,v=%s%lu:%" PRIu64 "@%u",
                     sgn, (unsigned long)dec->Hi32, (uint64_t)dec->Lo64, (unsigned)dec->scale);
        } else {
            snprintf(dst, cap, "vt=14,v=%s%" PRIu64 "@%u",
                     sgn, (uint64_t)dec->Lo64, (unsigned)dec->scale);
        }
        break;
    }
    case VT_BSTR:
        if (redact_date_bstr) {
            snprintf(dst, cap, "vt=8,nonempty=%d", (V_BSTR(v) && V_BSTR(v)[0]) ? 1 : 0);
        } else {
            wstr_to_ascii(V_BSTR(v), tmp, sizeof(tmp));
            snprintf(dst, cap, "vt=8,v=%s", tmp);
        }
        break;
    case VT_ERROR:
        snprintf(dst, cap, "vt=10,v=0x%08lx", (unsigned long)(uint32_t)V_ERROR(v));
        break;
    default:
        snprintf(dst, cap, "vt=%u", (unsigned)vt);
        break;
    }
}

static void run_sec2_varmath_dates(void)
{
    typedef void    (STDAPICALLTYPE *fn_VarInit)(VARIANT *);
    typedef HRESULT (STDAPICALLTYPE *fn_VarClear)(VARIANT *);
    typedef BSTR    (STDAPICALLTYPE *fn_SysAlloc)(const OLECHAR *);
    typedef void    (STDAPICALLTYPE *fn_SysFree)(BSTR);
    typedef HRESULT (STDAPICALLTYPE *fn_VarBin)(LPVARIANT, LPVARIANT, LPVARIANT);
    typedef HRESULT (STDAPICALLTYPE *fn_VarCmp)(LPVARIANT, LPVARIANT, LCID, ULONG);
    typedef HRESULT (STDAPICALLTYPE *fn_VarUn)(LPVARIANT, LPVARIANT);
    typedef HRESULT (STDAPICALLTYPE *fn_VarRound)(LPVARIANT, int, LPVARIANT);
    typedef INT     (STDAPICALLTYPE *fn_ST2VT)(LPSYSTEMTIME, DOUBLE *);
    typedef INT     (STDAPICALLTYPE *fn_VT2ST)(DOUBLE, LPSYSTEMTIME);
    typedef INT     (STDAPICALLTYPE *fn_DDT2VT)(USHORT, USHORT, DOUBLE *);
    typedef INT     (STDAPICALLTYPE *fn_VT2DDT)(DOUBLE, USHORT *, USHORT *);

    fn_VarInit  pVarInit  = (fn_VarInit)gpa("oleaut32.dll", "VariantInit");
    fn_VarClear pVarClear = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");
    fn_SysAlloc pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree  pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_VarBin   pVarAdd   = (fn_VarBin)gpa("oleaut32.dll", "VarAdd");
    fn_VarBin   pVarSub   = (fn_VarBin)gpa("oleaut32.dll", "VarSub");
    fn_VarBin   pVarMul   = (fn_VarBin)gpa("oleaut32.dll", "VarMul");
    fn_VarBin   pVarDiv   = (fn_VarBin)gpa("oleaut32.dll", "VarDiv");
    fn_VarCmp   pVarCmp   = (fn_VarCmp)gpa("oleaut32.dll", "VarCmp");
    fn_VarUn    pVarNeg   = (fn_VarUn)gpa("oleaut32.dll", "VarNeg");
    fn_VarUn    pVarNot   = (fn_VarUn)gpa("oleaut32.dll", "VarNot");
    fn_VarUn    pVarAbs   = (fn_VarUn)gpa("oleaut32.dll", "VarAbs");
    fn_VarUn    pVarInt   = (fn_VarUn)gpa("oleaut32.dll", "VarInt");
    fn_VarUn    pVarFix   = (fn_VarUn)gpa("oleaut32.dll", "VarFix");
    fn_VarRound pVarRound = (fn_VarRound)gpa("oleaut32.dll", "VarRound");
    fn_ST2VT    pST2VT    = (fn_ST2VT)gpa("oleaut32.dll", "SystemTimeToVariantTime");
    fn_VT2ST    pVT2ST    = (fn_VT2ST)gpa("oleaut32.dll", "VariantTimeToSystemTime");
    fn_DDT2VT   pDDT2VT   = (fn_DDT2VT)gpa("oleaut32.dll", "DosDateTimeToVariantTime");
    fn_VT2DDT   pVT2DDT   = (fn_VT2DDT)gpa("oleaut32.dll", "VariantTimeToDosDateTime");

    /* Pin current thread locale to en-US for deterministic OLE string coercions. */
    SetThreadLocale(SW_LCID_EN_US);

    char key[128], c2[128], c3[128];

    /* 2a. Binary VarAdd / VarSub / VarMul / VarDiv / VarCmp 13x13 matrix */
    if (pVarInit && pVarClear && pSysAlloc && pSysFree) {
        static const char *const op_names[13] = {
            "EMPTY", "NULL", "I2", "I4", "R8", "BOOL",
            "BSTR_10", "BSTR_abc", "DATE", "CY", "UI4", "I8", "DECIMAL"
        };
        VARIANT ops[13];
        for (int i = 0; i < 13; i++) pVarInit(&ops[i]);

        BSTR b10  = pSysAlloc(L"10");
        BSTR babc = pSysAlloc(L"abc");

        V_VT(&ops[0])  = VT_EMPTY;
        V_VT(&ops[1])  = VT_NULL;
        V_VT(&ops[2])  = VT_I2;   V_I2(&ops[2])        = 4;
        V_VT(&ops[3])  = VT_I4;   V_I4(&ops[3])        = 10;
        V_VT(&ops[4])  = VT_R8;   V_R8(&ops[4])        = 2.5;
        V_VT(&ops[5])  = VT_BOOL; V_BOOL(&ops[5])      = VARIANT_TRUE; /* -1 */
        V_VT(&ops[6])  = VT_BSTR; V_BSTR(&ops[6])      = b10;
        V_VT(&ops[7])  = VT_BSTR; V_BSTR(&ops[7])      = babc;
        V_VT(&ops[8])  = VT_DATE; V_DATE(&ops[8])      = 2.5;
        V_VT(&ops[9])  = VT_CY;   V_CY(&ops[9]).int64  = 50000LL; /* 5.0000 */
        V_VT(&ops[10]) = VT_UI4;  V_UI4(&ops[10])      = 4u;
        V_VT(&ops[11]) = VT_I8;   V_I8(&ops[11])       = 10LL;
        {
            DECIMAL dec;
            memset(&dec, 0, sizeof(dec));
            dec.Lo64 = 5ULL;
            V_DECIMAL(&ops[12]) = dec;
            V_VT(&ops[12]) = VT_DECIMAL;
        }

        const char *bin_names[4] = { "VarAdd", "VarSub", "VarMul", "VarDiv" };
        fn_VarBin bin_fns[4] = { pVarAdd, pVarSub, pVarMul, pVarDiv };

        for (int f = 0; f < 4; f++) {
            if (!bin_fns[f]) continue;
            for (int l = 0; l < 13; l++) {
                for (int r = 0; r < 13; r++) {
                    VARIANT res;
                    pVarInit(&res);
                    HRESULT hr = 0;
                    int date_involved = (l == 8 || r == 8);
                    snprintf(key, sizeof(key), "%s.%s.%s", bin_names[f], op_names[l], op_names[r]);
                    SW_TRY_BEGIN();
                        hr = bin_fns[f](&ops[l], &ops[r], &res);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        fmt_var_val(&res, date_involved, c3, sizeof(c3));
                        emit_row(key, c2, c3, 0);
                        pVarClear(&res);
                    }
                    SW_TRY_DONE();
                }
            }
        }

        if (pVarCmp) {
            for (int l = 0; l < 13; l++) {
                for (int r = 0; r < 13; r++) {
                    HRESULT hr = 0;
                    snprintf(key, sizeof(key), "VarCmp.%s.%s", op_names[l], op_names[r]);
                    SW_TRY_BEGIN();
                        hr = pVarCmp(&ops[l], &ops[r], SW_LCID_EN_US, 0u);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        emit_row(key, c2, "-", 0);
                    }
                    SW_TRY_DONE();
                }
            }
            /* Case-insensitive BSTR compare */
            {
                VARIANT va, vb;
                pVarInit(&va); pVarInit(&vb);
                BSTR ba = pSysAlloc(L"AbC");
                V_VT(&va) = VT_BSTR; V_BSTR(&va) = ba;
                V_VT(&vb) = VT_BSTR; V_BSTR(&vb) = babc;
                HRESULT h0 = pVarCmp(&va, &vb, SW_LCID_EN_US, 0u);
                HRESULT h1 = pVarCmp(&va, &vb, SW_LCID_EN_US, 1u /*NORM_IGNORECASE*/);
                snprintf(c2, sizeof(c2), "cs=0x%08lx,ci=0x%08lx",
                         (unsigned long)(uint32_t)h0, (unsigned long)(uint32_t)h1);
                emit_row("VarCmp.BSTR_case", c2, "-", 0);
                if (ba) pSysFree(ba);
            }
        }

        /* Division-by-zero & promotion edge cases */
        if (pVarAdd && pVarDiv) {
            VARIANT v_i4_10, v_i4_0, v_r8_1, v_r8_0, v_i2_max, v_i2_1, v_i4_max, v_i4_1;
            pVarInit(&v_i4_10);  V_VT(&v_i4_10)  = VT_I4; V_I4(&v_i4_10)  = 10;
            pVarInit(&v_i4_0);   V_VT(&v_i4_0)   = VT_I4; V_I4(&v_i4_0)   = 0;
            pVarInit(&v_r8_1);   V_VT(&v_r8_1)   = VT_R8; V_R8(&v_r8_1)   = 1.0;
            pVarInit(&v_r8_0);   V_VT(&v_r8_0)   = VT_R8; V_R8(&v_r8_0)   = 0.0;
            pVarInit(&v_i2_max); V_VT(&v_i2_max) = VT_I2; V_I2(&v_i2_max) = 32767;
            pVarInit(&v_i2_1);   V_VT(&v_i2_1)   = VT_I2; V_I2(&v_i2_1)   = 1;
            pVarInit(&v_i4_max); V_VT(&v_i4_max) = VT_I4; V_I4(&v_i4_max) = 2147483647;
            pVarInit(&v_i4_1);   V_VT(&v_i4_1)   = VT_I4; V_I4(&v_i4_1)   = 1;

            struct { const char *name; fn_VarBin fn; VARIANT *a, *b; } edges[6] = {
                { "VarDiv.edge.i4_10_by_0",  pVarDiv, &v_i4_10,  &v_i4_0  },
                { "VarDiv.edge.i4_0_by_0",   pVarDiv, &v_i4_0,   &v_i4_0  },
                { "VarDiv.edge.r8_1_by_0",   pVarDiv, &v_r8_1,   &v_r8_0  },
                { "VarDiv.edge.i4_by_empty", pVarDiv, &v_i4_10,  &ops[0]  },
                { "VarAdd.edge.i2_overflow", pVarAdd, &v_i2_max, &v_i2_1  },
                { "VarAdd.edge.i4_overflow", pVarAdd, &v_i4_max, &v_i4_1  }
            };
            for (int e = 0; e < 6; e++) {
                VARIANT res;
                pVarInit(&res);
                HRESULT hr = 0;
                SW_TRY_BEGIN();
                    hr = edges[e].fn(edges[e].a, edges[e].b, &res);
                SW_TRY_END();
                if (_exc) {
                    emit_exc(edges[e].name, _exc_code, 0);
                } else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    fmt_var_val(&res, 0, c3, sizeof(c3));
                    emit_row(edges[e].name, c2, c3, 0);
                    pVarClear(&res);
                }
                SW_TRY_DONE();
            }
        }

        /* 2b. Unary VarNeg, VarNot, VarAbs, VarInt, VarFix, VarRound */
        {
            static const char *const un_op_names[10] = {
                "EMPTY", "NULL", "I4_neg7", "R8_neg2p5", "R8_2p5",
                "R8_3p5", "R8_neg2p6", "BOOL_T", "BSTR_neg7", "BSTR_abc"
            };
            VARIANT uops[10];
            for (int i = 0; i < 10; i++) pVarInit(&uops[i]);
            BSTR bneg7 = pSysAlloc(L"-7");
            V_VT(&uops[0]) = VT_EMPTY;
            V_VT(&uops[1]) = VT_NULL;
            V_VT(&uops[2]) = VT_I4;   V_I4(&uops[2])   = -7;
            V_VT(&uops[3]) = VT_R8;   V_R8(&uops[3])   = -2.5;
            V_VT(&uops[4]) = VT_R8;   V_R8(&uops[4])   = 2.5;
            V_VT(&uops[5]) = VT_R8;   V_R8(&uops[5])   = 3.5;
            V_VT(&uops[6]) = VT_R8;   V_R8(&uops[6])   = -2.6;
            V_VT(&uops[7]) = VT_BOOL; V_BOOL(&uops[7]) = VARIANT_TRUE;
            V_VT(&uops[8]) = VT_BSTR; V_BSTR(&uops[8]) = bneg7;
            V_VT(&uops[9]) = VT_BSTR; V_BSTR(&uops[9]) = babc;

            const char *ufnames[5] = { "VarNeg", "VarNot", "VarAbs", "VarInt", "VarFix" };
            fn_VarUn ufns[5] = { pVarNeg, pVarNot, pVarAbs, pVarInt, pVarFix };

            for (int f = 0; f < 5; f++) {
                if (!ufns[f]) continue;
                for (int u = 0; u < 10; u++) {
                    VARIANT res;
                    pVarInit(&res);
                    HRESULT hr = 0;
                    snprintf(key, sizeof(key), "%s.%s", ufnames[f], un_op_names[u]);
                    SW_TRY_BEGIN();
                        hr = ufns[f](&uops[u], &res);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        fmt_var_val(&res, 0, c3, sizeof(c3));
                        emit_row(key, c2, c3, 0);
                        pVarClear(&res);
                    }
                    SW_TRY_DONE();
                }
            }

            if (pVarRound) {
                static const int decs[3] = { 0, 1, -1 };
                for (int u = 0; u < 10; u++) {
                    for (int d = 0; d < 3; d++) {
                        VARIANT res;
                        pVarInit(&res);
                        HRESULT hr = 0;
                        snprintf(key, sizeof(key), "VarRound.%s.d%d", un_op_names[u], decs[d]);
                        SW_TRY_BEGIN();
                            hr = pVarRound(&uops[u], decs[d], &res);
                        SW_TRY_END();
                        if (_exc) {
                            emit_exc(key, _exc_code, 0);
                        } else {
                            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                            fmt_var_val(&res, 0, c3, sizeof(c3));
                            emit_row(key, c2, c3, 0);
                            pVarClear(&res);
                        }
                        SW_TRY_DONE();
                    }
                }
            }

            if (bneg7) pSysFree(bneg7);
        }

        if (b10)  pSysFree(b10);
        if (babc) pSysFree(babc);
    }

    /* 2c. Date conversions: SystemTimeToVariantTime, VariantTimeToSystemTime, DosDateTime* */
    if (pST2VT) {
        static const struct {
            const char *name;
            WORD y, m, d, H, M, S;
        } st_cases[] = {
            { "1899_12_30_00",   1899, 12, 30,  0,  0,  0 },
            { "1899_12_30_12",   1899, 12, 30, 12,  0,  0 },
            { "1899_12_29_00",   1899, 12, 29,  0,  0,  0 },
            { "1899_12_29_12",   1899, 12, 29, 12,  0,  0 },
            { "1900_01_01_00",   1900,  1,  1,  0,  0,  0 },
            { "1900_02_28_00",   1900,  2, 28,  0,  0,  0 },
            { "1900_02_29_bad",  1900,  2, 29,  0,  0,  0 },
            { "2000_02_29_00",   2000,  2, 29,  0,  0,  0 },
            { "2024_02_29_06",   2024,  2, 29,  6,  0,  0 },
            { "2023_02_29_bad",  2023,  2, 29,  0,  0,  0 },
            { "0100_01_01_00",    100,  1,  1,  0,  0,  0 },
            { "0099_12_31_bad",    99, 12, 31,  0,  0,  0 },
            { "9999_12_31_2359", 9999, 12, 31, 23, 59, 59 },
            { "10000_01_01_bad",10000,  1,  1,  0,  0,  0 },
            { "2024_00_01_bad",  2024,  0,  1,  0,  0,  0 },
            { "2024_13_01_bad",  2024, 13,  1,  0,  0,  0 },
            { "2024_04_31_bad",  2024,  4, 31,  0,  0,  0 },
            { "2024_24h_bad",    2024,  1,  1, 24,  0,  0 }
        };
        for (size_t i = 0; i < sizeof(st_cases) / sizeof(st_cases[0]); i++) {
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            st.wYear   = st_cases[i].y;
            st.wMonth  = st_cases[i].m;
            st.wDay    = st_cases[i].d;
            st.wHour   = st_cases[i].H;
            st.wMinute = st_cases[i].M;
            st.wSecond = st_cases[i].S;
            DOUBLE vt = -999999.0;
            INT ok = 0;
            snprintf(key, sizeof(key), "SystemTimeToVariantTime.%s", st_cases[i].name);
            SW_TRY_BEGIN();
                ok = pST2VT(&st, &vt);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else {
                char vts[48];
                if (ok) fmt_double(vt, vts, sizeof(vts));
                else snprintf(vts, sizeof(vts), "-");
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                snprintf(c3, sizeof(c3), "vt=%s", vts);
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    if (pVT2ST) {
        static const struct { const char *name; double vt; } vt_cases[] = {
            { "0.0",        0.0 },
            { "0.5",        0.5 },
            { "neg0.25",   -0.25 },
            { "neg0.5",    -0.5 },
            { "neg1.0",    -1.0 },
            { "neg1.25",   -1.25 },
            { "neg1.5",    -1.5 },
            { "neg2.5",    -2.5 },
            { "2.0",        2.0 },
            { "36585.0",    36585.0 },
            { "45351.25",   45351.25 },
            { "min_y100",  -657434.0 },
            { "below_min", -657435.0 },
            { "max_y9999",  2958465.0 },
            { "above_max",  2958466.0 }
        };
        for (size_t i = 0; i < sizeof(vt_cases) / sizeof(vt_cases[0]); i++) {
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            INT ok = 0;
            snprintf(key, sizeof(key), "VariantTimeToSystemTime.%s", vt_cases[i].name);
            SW_TRY_BEGIN();
                ok = pVT2ST(vt_cases[i].vt, &st);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else {
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                if (ok) {
                    snprintf(c3, sizeof(c3), "%04u-%02u-%02uT%02u:%02u:%02u,dow=%u",
                             (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
                             (unsigned)st.wDayOfWeek);
                } else {
                    snprintf(c3, sizeof(c3), "-");
                }
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    if (pDDT2VT) {
        static const struct { const char *name; USHORT d, t; } dos_cases[] = {
            { "1980_01_01_0000", (USHORT)((0u << 9) | (1u << 5) | 1u),   0u },
            { "2000_02_29_1230", (USHORT)((20u << 9) | (2u << 5) | 29u), (USHORT)((12u << 11) | (30u << 5) | 1u) },
            { "2024_02_29_2359", (USHORT)((44u << 9) | (2u << 5) | 29u), (USHORT)((23u << 11) | (59u << 5) | 29u) },
            { "2023_02_29_bad",  (USHORT)((43u << 9) | (2u << 5) | 29u), 0u },
            { "zero_bad",        0u,                                     0u },
            { "bad_hour",        (USHORT)((44u << 9) | (1u << 5) | 1u),  (USHORT)(25u << 11) },
            { "bad_sec",         (USHORT)((44u << 9) | (1u << 5) | 1u),  30u }
        };
        for (size_t i = 0; i < sizeof(dos_cases) / sizeof(dos_cases[0]); i++) {
            DOUBLE vt = -999999.0;
            INT ok = 0;
            snprintf(key, sizeof(key), "DosDateTimeToVariantTime.%s", dos_cases[i].name);
            SW_TRY_BEGIN();
                ok = pDDT2VT(dos_cases[i].d, dos_cases[i].t, &vt);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else {
                char vts[48];
                if (ok) fmt_double(vt, vts, sizeof(vts));
                else snprintf(vts, sizeof(vts), "-");
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                snprintf(c3, sizeof(c3), "vt=%s", vts);
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    if (pVT2DDT) {
        static const struct { const char *name; double vt; } v2d_cases[] = {
            { "epoch_1899", 0.0 },
            { "neg1.5",    -1.5 },
            { "1980_01_01", 29221.0 },
            { "2000_02_29", 36585.5 },
            { "2024_02_29", 45351.25 },
            { "2099_12_31", 73050.0 },
            { "2108_oob",   76000.0 }
        };
        for (size_t i = 0; i < sizeof(v2d_cases) / sizeof(v2d_cases[0]); i++) {
            USHORT dd = 0xBEEFu, dt = 0xBEEFu;
            INT ok = 0;
            snprintf(key, sizeof(key), "VariantTimeToDosDateTime.%s", v2d_cases[i].name);
            SW_TRY_BEGIN();
                ok = pVT2DDT(v2d_cases[i].vt, &dd, &dt);
            SW_TRY_END();
            if (_exc) {
                emit_exc(key, _exc_code, 0);
            } else {
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                if (ok) snprintf(c3, sizeof(c3), "d=0x%04x,t=0x%04x", (unsigned)dd, (unsigned)dt);
                else snprintf(c3, sizeof(c3), "-");
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 3: Structured Storage & Memory Streams (ole32.dll)
 * ========================================================================= */
static void run_sec3_storage_streams(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CreateStmHG)(HGLOBAL, BOOL, IStream **);
    typedef HRESULT (STDAPICALLTYPE *fn_GetHGFromStm)(IStream *, HGLOBAL *);
    typedef HRESULT (STDAPICALLTYPE *fn_StgCreateDoc)(const WCHAR *, DWORD, DWORD, IStorage **);
    typedef HRESULT (STDAPICALLTYPE *fn_StgOpenStg)(const WCHAR *, IStorage *, DWORD, void *, DWORD, IStorage **);
    typedef HRESULT (STDAPICALLTYPE *fn_StgIsStgFile)(const WCHAR *);
    typedef void    (STDAPICALLTYPE *fn_CoTaskMemFree)(LPVOID);

    fn_CreateStmHG  pCreateStm = (fn_CreateStmHG)gpa("ole32.dll", "CreateStreamOnHGlobal");
    fn_GetHGFromStm pGetHG     = (fn_GetHGFromStm)gpa("ole32.dll", "GetHGlobalFromStream");
    fn_StgCreateDoc pStgCreate = (fn_StgCreateDoc)gpa("ole32.dll", "StgCreateDocfile");
    fn_StgOpenStg   pStgOpen   = (fn_StgOpenStg)gpa("ole32.dll", "StgOpenStorage");
    fn_StgIsStgFile pStgIsFile = (fn_StgIsStgFile)gpa("ole32.dll", "StgIsStorageFile");
    fn_CoTaskMemFree pCoFree   = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");

    char key[128], c2[128], c3[128];

    /* 3a. CreateStreamOnHGlobal & full IStream vtable coverage */
    if (pCreateStm) {
        IStream *stm = NULL;
        HRESULT hr;

        hr = 0;
        SW_TRY_BEGIN();
            hr = pCreateStm(NULL, TRUE, NULL);
        SW_TRY_END();
        if (_exc) emit_exc("MemStream.create_null_out", _exc_code, 0);
        else {
            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
            emit_row("MemStream.create_null_out", c2, "-", 0);
        }
        SW_TRY_DONE();

        hr = pCreateStm(NULL, TRUE, &stm);
        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
        snprintf(c3, sizeof(c3), "nonnull=%d", stm ? 1 : 0);
        emit_row("MemStream.create_ok", c2, c3, 0);

        if (stm) {
            if (pGetHG) {
                HGLOBAL hg = NULL;
                hr = pGetHG(stm, &hg);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "nonnull=%d", hg ? 1 : 0);
                emit_row("MemStream.get_hglobal", c2, c3, 0);
            }

            /* Write */
            {
                const char payload[] = "Hello, Sweep10!";
                ULONG wr = 999u;
                hr = stm->lpVtbl->Write(stm, payload, 15u, &wr);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "written=%lu", (unsigned long)wr);
                emit_row("MemStream.write_15", c2, c3, 0);

                wr = 999u;
                hr = stm->lpVtbl->Write(stm, payload, 0u, &wr);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "written=%lu", (unsigned long)wr);
                emit_row("MemStream.write_0", c2, c3, 0);

                hr = 0;
                SW_TRY_BEGIN();
                    hr = stm->lpVtbl->Write(stm, NULL, 5u, &wr);
                SW_TRY_END();
                if (_exc) emit_exc("MemStream.write_null_buf", _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("MemStream.write_null_buf", c2, "-", 0);
                }
                SW_TRY_DONE();
            }

            /* Seek matrix */
            {
                static const struct { const char *name; int64_t move; DWORD origin; } seeks[] = {
                    { "cur_0",       0, STREAM_SEEK_CUR },
                    { "set_0",       0, STREAM_SEEK_SET },
                    { "set_neg1",   -1, STREAM_SEEK_SET },
                    { "cur_neg5",   -5, STREAM_SEEK_CUR },
                    { "end_0",       0, STREAM_SEEK_END },
                    { "end_neg5",   -5, STREAM_SEEK_END },
                    { "end_neg20", -20, STREAM_SEEK_END },
                    { "set_100",   100, STREAM_SEEK_SET },
                    { "bad_origin",  0, 99u }
                };
                for (size_t i = 0; i < sizeof(seeks) / sizeof(seeks[0]); i++) {
                    LARGE_INTEGER mv;
                    ULARGE_INTEGER np;
                    mv.QuadPart = seeks[i].move;
                    np.QuadPart = 0xDEADBEEFULL;
                    hr = stm->lpVtbl->Seek(stm, mv, seeks[i].origin, &np);
                    snprintf(key, sizeof(key), "MemStream.seek.%s", seeks[i].name);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    if (np.QuadPart == 0xDEADBEEFULL) snprintf(c3, sizeof(c3), "pos=UNCHANGED");
                    else snprintf(c3, sizeof(c3), "pos=%" PRIu64, (uint64_t)np.QuadPart);
                    emit_row(key, c2, c3, 0);
                }
            }

            /* Read: full, partial/EOF, at EOF, 0 bytes, NULL buf */
            {
                LARGE_INTEGER z;
                char rbuf[32];
                ULONG rd;
                z.QuadPart = 0;

                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                memset(rbuf, 0, sizeof(rbuf));
                rd = 999u;
                hr = stm->lpVtbl->Read(stm, rbuf, 5u, &rd);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "read=%lu,match=%d", (unsigned long)rd,
                         (rd == 5u && memcmp(rbuf, "Hello", 5) == 0) ? 1 : 0);
                emit_row("MemStream.read_5", c2, c3, 0);

                memset(rbuf, 0, sizeof(rbuf));
                rd = 999u;
                hr = stm->lpVtbl->Read(stm, rbuf, 30u, &rd);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "read=%lu,match=%d", (unsigned long)rd,
                         (rd == 10u && memcmp(rbuf, ", Sweep10!", 10) == 0) ? 1 : 0);
                emit_row("MemStream.read_partial", c2, c3, 0);

                rd = 999u;
                hr = stm->lpVtbl->Read(stm, rbuf, 10u, &rd);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "read=%lu", (unsigned long)rd);
                emit_row("MemStream.read_eof", c2, c3, 0);

                rd = 999u;
                hr = stm->lpVtbl->Read(stm, rbuf, 0u, &rd);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "read=%lu", (unsigned long)rd);
                emit_row("MemStream.read_0", c2, c3, 0);

                rd = 999u;
                hr = 0;
                SW_TRY_BEGIN();
                    hr = stm->lpVtbl->Read(stm, NULL, 5u, &rd);
                SW_TRY_END();
                if (_exc) emit_exc("MemStream.read_null_buf", _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("MemStream.read_null_buf", c2, "-", 0);
                }
                SW_TRY_DONE();
            }

            /* SetSize & Stat */
            {
                ULARGE_INTEGER sz;
                STATSTG st;

                sz.QuadPart = 32u;
                hr = stm->lpVtbl->SetSize(stm, sz);
                memset(&st, 0, sizeof(st));
                stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "sz=%" PRIu64, (uint64_t)st.cbSize.QuadPart);
                emit_row("MemStream.setsize_32", c2, c3, 0);

                sz.QuadPart = 5u;
                hr = stm->lpVtbl->SetSize(stm, sz);
                memset(&st, 0, sizeof(st));
                stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "sz=%" PRIu64, (uint64_t)st.cbSize.QuadPart);
                emit_row("MemStream.setsize_5", c2, c3, 0);

                /* Reset to 8 known bytes "ABCDEFGH" */
                {
                    LARGE_INTEGER z;
                    ULONG wr = 0;
                    z.QuadPart = 0;
                    sz.QuadPart = 0u;
                    stm->lpVtbl->SetSize(stm, sz);
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                    stm->lpVtbl->Write(stm, "ABCDEFGH", 8u, &wr);
                }

                memset(&st, 0, sizeof(st));
                hr = stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "type=%lu,sz=%" PRIu64 ",name_null=%d",
                         (unsigned long)st.type, (uint64_t)st.cbSize.QuadPart,
                         st.pwcsName == NULL ? 1 : 0);
                emit_row("MemStream.stat_noname", c2, c3, 0);

                memset(&st, 0, sizeof(st));
                hr = stm->lpVtbl->Stat(stm, &st, STATFLAG_DEFAULT);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "type=%lu,sz=%" PRIu64 ",name_null=%d",
                         (unsigned long)st.type, (uint64_t)st.cbSize.QuadPart,
                         st.pwcsName == NULL ? 1 : 0);
                if (st.pwcsName && pCoFree) pCoFree(st.pwcsName);
                emit_row("MemStream.stat_default", c2, c3, 0);

                memset(&st, 0, sizeof(st));
                hr = stm->lpVtbl->Stat(stm, &st, 0xFFu);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                emit_row("MemStream.stat_badflag", c2, "-", 0);

                hr = 0;
                SW_TRY_BEGIN();
                    hr = stm->lpVtbl->Stat(stm, NULL, STATFLAG_NONAME);
                SW_TRY_END();
                if (_exc) emit_exc("MemStream.stat_null", _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("MemStream.stat_null", c2, "-", 0);
                }
                SW_TRY_DONE();
            }

            /* Clone */
            {
                IStream *cl = NULL;
                LARGE_INTEGER z, two;
                ULARGE_INTEGER p_orig;
                z.QuadPart = 0;
                two.QuadPart = 2;
                p_orig.QuadPart = 0u;
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                hr = stm->lpVtbl->Clone(stm, &cl);
                if (cl) {
                    char rbuf[8];
                    ULONG rd = 0;
                    memset(rbuf, 0, sizeof(rbuf));
                    cl->lpVtbl->Seek(cl, two, STREAM_SEEK_SET, NULL);
                    cl->lpVtbl->Read(cl, rbuf, 3u, &rd);
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_CUR, &p_orig);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    snprintf(c3, sizeof(c3), "match=%d,origpos=%" PRIu64,
                             (rd == 3u && memcmp(rbuf, "CDE", 3) == 0) ? 1 : 0,
                             (uint64_t)p_orig.QuadPart);
                    emit_row("MemStream.clone_ok", c2, c3, 0);
                    cl->lpVtbl->Release(cl);
                } else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("MemStream.clone_ok", c2, "nonnull=0", 0);
                }

                hr = 0;
                SW_TRY_BEGIN();
                    hr = stm->lpVtbl->Clone(stm, NULL);
                SW_TRY_END();
                if (_exc) emit_exc("MemStream.clone_null", _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("MemStream.clone_null", c2, "-", 0);
                }
                SW_TRY_DONE();
            }

            /* CopyTo */
            {
                IStream *dst = NULL;
                pCreateStm(NULL, TRUE, &dst);
                if (dst) {
                    LARGE_INTEGER z;
                    ULARGE_INTEGER cb, cr, cw;
                    z.QuadPart = 0;
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                    cb.QuadPart = 5u; cr.QuadPart = 0u; cw.QuadPart = 0u;
                    hr = stm->lpVtbl->CopyTo(stm, dst, cb, &cr, &cw);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    snprintf(c3, sizeof(c3), "r=%" PRIu64 ",w=%" PRIu64,
                             (uint64_t)cr.QuadPart, (uint64_t)cw.QuadPart);
                    emit_row("MemStream.copyto_5", c2, c3, 0);

                    cb.QuadPart = 100u; cr.QuadPart = 0u; cw.QuadPart = 0u;
                    hr = stm->lpVtbl->CopyTo(stm, dst, cb, &cr, &cw);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    snprintf(c3, sizeof(c3), "r=%" PRIu64 ",w=%" PRIu64,
                             (uint64_t)cr.QuadPart, (uint64_t)cw.QuadPart);
                    emit_row("MemStream.copyto_rem", c2, c3, 0);

                    dst->lpVtbl->Release(dst);
                }
            }

            /* Commit, Revert, LockRegion, UnlockRegion */
            {
                ULARGE_INTEGER off, cb;
                off.QuadPart = 0u;
                cb.QuadPart = 8u;
                HRESULT h_com = stm->lpVtbl->Commit(stm, STGC_DEFAULT);
                HRESULT h_rev = stm->lpVtbl->Revert(stm);
                HRESULT h_lck = stm->lpVtbl->LockRegion(stm, off, cb, LOCK_EXCLUSIVE);
                HRESULT h_ulk = stm->lpVtbl->UnlockRegion(stm, off, cb, LOCK_EXCLUSIVE);

                snprintf(c2, sizeof(c2), "com=0x%08lx,rev=0x%08lx",
                         (unsigned long)(uint32_t)h_com, (unsigned long)(uint32_t)h_rev);
                snprintf(c3, sizeof(c3), "lck=0x%08lx,ulk=0x%08lx",
                         (unsigned long)(uint32_t)h_lck, (unsigned long)(uint32_t)h_ulk);
                emit_row("MemStream.commit_revert_lock", c2, c3, 0);
            }

            stm->lpVtbl->Release(stm);
        }
    }

    /* 3b. StgCreateDocfile, StgOpenStorage, IStorage, StgIsStorageFile inside %TEMP%\tt_sweep10_<pid> */
    if (pStgCreate && pStgOpen && pStgIsFile) {
        WCHAR base_tmp[MAX_PATH];
        WCHAR work_dir[MAX_PATH];
        WCHAR doc_path[MAX_PATH];
        WCHAR txt_path[MAX_PATH];
        WCHAR mis_path[MAX_PATH];
        WCHAR mod_path[MAX_PATH];
        int dir_ok = 0;

        if (GetTempPathW(MAX_PATH, base_tmp) > 0) {
            size_t tl = wcslen(base_tmp);
            if (tl > 0 && base_tmp[tl - 1] == L'\\') base_tmp[tl - 1] = 0;
            swprintf(work_dir, MAX_PATH, L"%ls\\tt_sweep10_%lu",
                     base_tmp, (unsigned long)GetCurrentProcessId());
            if (CreateDirectoryW(work_dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
                dir_ok = 1;
            }
            swprintf(doc_path, MAX_PATH, L"%ls\\doc.stg", work_dir);
            swprintf(txt_path, MAX_PATH, L"%ls\\plain.txt", work_dir);
            swprintf(mis_path, MAX_PATH, L"%ls\\missing.stg", work_dir);
            swprintf(mod_path, MAX_PATH, L"%ls\\mode.stg", work_dir);
        }

        if (dir_ok) {
            /* Create non-docfile text file */
            {
                HANDLE hf = CreateFileW(txt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD wr = 0;
                    WriteFile(hf, "not a compound file\r\n", 21, &wr, NULL);
                    CloseHandle(hf);
                }
            }

            /* StgCreateDocfile flag/mode matrix */
            {
                static const struct {
                    const char *name;
                    DWORD mode;
                    DWORD reserved;
                    int pre_delete;
                    int null_name;
                    int null_out;
                } modes[] = {
                    { "rw_excl_create",    SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "rw_excl_exists",    SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_FAILIFTHERE, 0, 0, 0, 0 },
                    { "r_excl_create",     SW_STGM_READ | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "rw_denynone_dir",   SW_STGM_READWRITE | SW_STGM_SHARE_DENY_NONE | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "rw_excl_xact",      SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_TRANSACTED | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "rw_denyw_xact",     SW_STGM_READWRITE | SW_STGM_SHARE_DENY_WRITE | SW_STGM_TRANSACTED | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "rw_noshare_create", SW_STGM_READWRITE | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "bad_access_bits",   0x00000003u | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE, 0, 1, 0, 0 },
                    { "nonzero_reserved",  SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE, 1, 1, 0, 0 },
                    { "null_out",          SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE, 0, 1, 0, 1 },
                    { "null_name_temp",    SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE | SW_STGM_DELETEONRELEASE, 0, 1, 1, 0 }
                };
                for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
                    if (modes[i].pre_delete) DeleteFileW(mod_path);
                    IStorage *stg = NULL;
                    HRESULT hr = 0;
                    snprintf(key, sizeof(key), "StgCreateDocfile.%s", modes[i].name);
                    SW_TRY_BEGIN();
                        hr = pStgCreate(modes[i].null_name ? NULL : mod_path,
                                        modes[i].mode,
                                        modes[i].reserved,
                                        modes[i].null_out ? NULL : &stg);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "nonnull=%d", stg ? 1 : 0);
                        emit_row(key, c2, c3, 0);
                        if (stg) stg->lpVtbl->Release(stg);
                    }
                    SW_TRY_DONE();
                }
                DeleteFileW(mod_path);
            }

            /* IStorage stream/substorage/stat/destroy/commit operations on doc.stg */
            {
                IStorage *stg = NULL;
                HRESULT hr = pStgCreate(doc_path,
                                        SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE,
                                        0, &stg);
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "nonnull=%d", stg ? 1 : 0);
                emit_row("IStorage.create_doc", c2, c3, 0);

                if (stg) {
                    IStream *s1 = NULL;
                    hr = stg->lpVtbl->CreateStream(stg, L"StreamA",
                            SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE,
                            0, 0, &s1);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    snprintf(c3, sizeof(c3), "nonnull=%d", s1 ? 1 : 0);
                    emit_row("IStorage.create_stream", c2, c3, 0);
                    if (s1) {
                        ULONG wr = 0;
                        s1->lpVtbl->Write(s1, "StoragePayload", 14u, &wr);
                        s1->lpVtbl->Release(s1);
                        s1 = NULL;
                    }

                    /* Duplicate CreateStream with FAILIFTHERE */
                    hr = stg->lpVtbl->CreateStream(stg, L"StreamA",
                            SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_FAILIFTHERE,
                            0, 0, &s1);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.create_stream_dup", c2, "-", 0);
                    if (s1) { s1->lpVtbl->Release(s1); s1 = NULL; }

                    /* Invalid share mode on stream */
                    hr = stg->lpVtbl->CreateStream(stg, L"BadShare",
                            SW_STGM_READWRITE | SW_STGM_SHARE_DENY_NONE | SW_STGM_CREATE,
                            0, 0, &s1);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.create_stream_badshare", c2, "-", 0);
                    if (s1) { s1->lpVtbl->Release(s1); s1 = NULL; }

                    /* OpenStream existing & verify payload */
                    hr = stg->lpVtbl->OpenStream(stg, L"StreamA", NULL,
                            SW_STGM_READ | SW_STGM_SHARE_EXCLUSIVE, 0, &s1);
                    if (s1) {
                        char rbuf[32];
                        ULONG rd = 0;
                        memset(rbuf, 0, sizeof(rbuf));
                        s1->lpVtbl->Read(s1, rbuf, 32u, &rd);
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "read=%lu,match=%d", (unsigned long)rd,
                                 (rd == 14u && memcmp(rbuf, "StoragePayload", 14) == 0) ? 1 : 0);
                        emit_row("IStorage.open_stream_ok", c2, c3, 0);
                        s1->lpVtbl->Release(s1);
                        s1 = NULL;
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        emit_row("IStorage.open_stream_ok", c2, "nonnull=0", 0);
                    }

                    /* OpenStream missing */
                    hr = stg->lpVtbl->OpenStream(stg, L"NoSuchStream", NULL,
                            SW_STGM_READ | SW_STGM_SHARE_EXCLUSIVE, 0, &s1);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.open_stream_missing", c2, "-", 0);
                    if (s1) { s1->lpVtbl->Release(s1); s1 = NULL; }

                    /* CreateStorage nested */
                    {
                        IStorage *sub = NULL;
                        hr = stg->lpVtbl->CreateStorage(stg, L"SubStg",
                                SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE,
                                0, 0, &sub);
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "nonnull=%d", sub ? 1 : 0);
                        emit_row("IStorage.create_substorage", c2, c3, 0);
                        if (sub) {
                            IStream *ins = NULL;
                            HRESULT ihr = sub->lpVtbl->CreateStream(sub, L"Inner",
                                    SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE | SW_STGM_CREATE,
                                    0, 0, &ins);
                            snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)ihr);
                            snprintf(c3, sizeof(c3), "nonnull=%d", ins ? 1 : 0);
                            emit_row("IStorage.sub_create_stream", c2, c3, 0);
                            if (ins) ins->lpVtbl->Release(ins);
                            sub->lpVtbl->Release(sub);
                        }
                    }

                    /* Stat */
                    {
                        STATSTG st;
                        memset(&st, 0, sizeof(st));
                        hr = stg->lpVtbl->Stat(stg, &st, STATFLAG_NONAME);
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "type=%lu,name_null=%d",
                                 (unsigned long)st.type, st.pwcsName == NULL ? 1 : 0);
                        emit_row("IStorage.stat_noname", c2, c3, 0);

                        memset(&st, 0, sizeof(st));
                        hr = stg->lpVtbl->Stat(stg, &st, STATFLAG_DEFAULT);
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "type=%lu,name_nonempty=%d",
                                 (unsigned long)st.type, (st.pwcsName && st.pwcsName[0]) ? 1 : 0);
                        if (st.pwcsName && pCoFree) pCoFree(st.pwcsName);
                        emit_row("IStorage.stat_default", c2, c3, 0);
                    }

                    /* DestroyElement & verify gone */
                    hr = stg->lpVtbl->DestroyElement(stg, L"StreamA");
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.destroy_stream", c2, "-", 0);

                    hr = stg->lpVtbl->DestroyElement(stg, L"StreamA");
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.destroy_missing", c2, "-", 0);

                    hr = stg->lpVtbl->Commit(stg, STGC_DEFAULT);
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    emit_row("IStorage.commit", c2, "-", 0);

                    stg->lpVtbl->Release(stg);
                }
            }

            /* StgOpenStorage mode matrix */
            {
                struct { const char *name; const WCHAR *path; DWORD mode; } opens[] = {
                    { "doc_r_denyw",     doc_path, SW_STGM_READ | SW_STGM_SHARE_DENY_WRITE },
                    { "doc_r_excl",      doc_path, SW_STGM_READ | SW_STGM_SHARE_EXCLUSIVE },
                    { "doc_r_denynone",  doc_path, SW_STGM_READ | SW_STGM_SHARE_DENY_NONE },
                    { "doc_rw_excl",     doc_path, SW_STGM_READWRITE | SW_STGM_SHARE_EXCLUSIVE },
                    { "doc_r_create",    doc_path, SW_STGM_READ | SW_STGM_SHARE_DENY_WRITE | SW_STGM_CREATE },
                    { "plain_r_denyw",   txt_path, SW_STGM_READ | SW_STGM_SHARE_DENY_WRITE },
                    { "missing_r_denyw", mis_path, SW_STGM_READ | SW_STGM_SHARE_DENY_WRITE },
                    { "null_name",       NULL,     SW_STGM_READ | SW_STGM_SHARE_DENY_WRITE }
                };
                for (size_t i = 0; i < sizeof(opens) / sizeof(opens[0]); i++) {
                    IStorage *stg = NULL;
                    HRESULT hr = 0;
                    snprintf(key, sizeof(key), "StgOpenStorage.%s", opens[i].name);
                    SW_TRY_BEGIN();
                        hr = pStgOpen(opens[i].path, NULL, opens[i].mode, NULL, 0, &stg);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        snprintf(c3, sizeof(c3), "nonnull=%d", stg ? 1 : 0);
                        emit_row(key, c2, c3, 0);
                        if (stg) stg->lpVtbl->Release(stg);
                    }
                    SW_TRY_DONE();
                }
            }

            /* StgIsStorageFile */
            {
                struct { const char *name; const WCHAR *path; } checks[] = {
                    { "valid_doc", doc_path },
                    { "plain_txt", txt_path },
                    { "missing",   mis_path },
                    { "null",      NULL }
                };
                for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
                    HRESULT hr = 0;
                    snprintf(key, sizeof(key), "StgIsStorageFile.%s", checks[i].name);
                    SW_TRY_BEGIN();
                        hr = pStgIsFile(checks[i].path);
                    SW_TRY_END();
                    if (_exc) {
                        emit_exc(key, _exc_code, 0);
                    } else {
                        snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                        emit_row(key, c2, "-", 0);
                    }
                    SW_TRY_DONE();
                }
            }

            /* 100% cleanup of temp files & temp directory */
            DeleteFileW(doc_path);
            DeleteFileW(txt_path);
            DeleteFileW(mod_path);
            RemoveDirectoryW(work_dir);
        }
    }
}

/* =========================================================================
 * Section 4: URL Parsing & Canonicalization (wininet, winhttp, shlwapi)
 * ========================================================================= */
typedef BOOL (WINAPI *fn_CrackUrlW)(LPCWSTR, DWORD, DWORD, SW_URL_COMPONENTSW *);

static void run_crack_matrix(const char *prefix, fn_CrackUrlW pfn)
{
    static const struct { const char *name; const WCHAR *url; } urls[] = {
        { "http_basic",        L"http://example.com/path/to/page" },
        { "https_port_qf",     L"https://example.com:8443/a/b?k=v#frag" },
        { "http_defport",      L"http://example.com:80/" },
        { "https_defport",     L"https://example.com:443" },
        { "ftp_auth",          L"ftp://user:pass@ftp.example.com:2121/dir/file.bin" },
        { "user_only",         L"http://alice@example.com/home" },
        { "empty_pass",        L"http://alice:@example.com/home" },
        { "empty_user",        L"http://:secret@example.com/home" },
        { "ipv4_port",         L"http://127.0.0.1:8080/api" },
        { "ipv6_port",         L"http://[::1]:8080/v6?x=1" },
        { "ipv6_noport",       L"https://[2001:db8::1]/test" },
        { "file_drive",        L"file:///C:/Windows/notepad.exe" },
        { "file_unc",          L"file://server/share/doc.txt" },
        { "ws_port",           L"ws://echo.example.com:9000/sock" },
        { "wss_noport",        L"wss://echo.example.com/sock" },
        { "custom_scheme",     L"myproto://host.local:1234/res?a=1#h" },
        { "empty_port",        L"http://example.com:/path" },
        { "bad_port_alpha",    L"http://example.com:abc/path" },
        { "bad_port_big",      L"http://example.com:99999/path" },
        { "port_zero",         L"http://example.com:0/path" },
        { "query_only",        L"http://example.com?q=hello&b=2" },
        { "frag_only",         L"http://example.com#section" },
        { "query_and_frag",    L"http://example.com/p?a=1&b=2#top" },
        { "encoded_space",     L"http://example.com/a%20b/c%2Fd?q=x%20y" },
        { "raw_space",         L"http://example.com/a b/c?q=x y" },
        { "relative_url",      L"/relative/path?x=1" },
        { "no_scheme",         L"example.com/path" },
        { "empty_str",         L"" },
        { "null_url",          NULL }
    };

    char key[128], c2[128], c3[128], gs[24];

    /* Zero-copy pointer mode across all 29 URLs */
    for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
        SW_URL_COMPONENTSW uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize      = (DWORD)sizeof(uc);
        uc.dwSchemeLength    = 1u;
        uc.dwHostNameLength  = 1u;
        uc.dwUserNameLength  = 1u;
        uc.dwPasswordLength  = 1u;
        uc.dwUrlPathLength   = 1u;
        uc.dwExtraInfoLength = 1u;

        BOOL ok = FALSE;
        DWORD gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "%s.ptr.%s", prefix, urls[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = pfn(urls[i].url, 0u, 0u, &uc);
            gle = GetLastError();
        SW_TRY_END();
        if (_exc) {
            emit_exc(key, _exc_code, 0);
        } else {
            fmt_gle(gs, sizeof(gs), gle);
            snprintf(c2, sizeof(c2), "ok=%d,gle=%s", ok ? 1 : 0, gs);
            snprintf(c3, sizeof(c3), "sch=%d,port=%u,lens=%lu/%lu/%lu/%lu/%lu/%lu",
                     uc.nScheme, (unsigned)uc.nPort,
                     (unsigned long)uc.dwSchemeLength,
                     (unsigned long)uc.dwHostNameLength,
                     (unsigned long)uc.dwUserNameLength,
                     (unsigned long)uc.dwPasswordLength,
                     (unsigned long)uc.dwUrlPathLength,
                     (unsigned long)uc.dwExtraInfoLength);
            emit_row(key, c2, c3, 0);
        }
        SW_TRY_DONE();
    }

    /* Bad dwStructSize */
    {
        SW_URL_COMPONENTSW uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = 0u;
        BOOL ok = FALSE;
        DWORD gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "%s.bad_struct_size", prefix);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = pfn(L"http://example.com/", 0u, 0u, &uc);
            gle = GetLastError();
        SW_TRY_END();
        if (_exc) emit_exc(key, _exc_code, 0);
        else {
            fmt_gle(gs, sizeof(gs), gle);
            snprintf(c2, sizeof(c2), "ok=%d,gle=%s", ok ? 1 : 0, gs);
            emit_row(key, c2, "-", 0);
        }
        SW_TRY_DONE();
    }

    /* ICU_ESCAPE & ICU_DECODE with full buffers and short buffers */
    {
        static const struct {
            const char *name;
            const WCHAR *url;
            DWORD flags;
            DWORD host_cap;
            DWORD path_cap;
        } buf_cases[] = {
            { "escape_full",  L"http://example.com/a b/c?q=x y",       SW_ICU_ESCAPE, 64u, 64u },
            { "decode_full",  L"http://example.com/a%20b/c%2Fd?q=x%20y", SW_ICU_DECODE, 64u, 64u },
            { "escape_short", L"http://example.com/a b/c?q=x y",       SW_ICU_ESCAPE, 64u,  3u },
            { "decode_short", L"http://example.com/a%20b/c%2Fd?q=x%20y", SW_ICU_DECODE, 64u,  3u },
            { "host_short",   L"http://example.com/path",              0u,             3u, 64u },
            { "path_short",   L"http://example.com/long/path/here",    0u,            64u,  3u }
        };
        WCHAR sch[64], hst[64], usr[64], pwd[64], pth[64], ext[64];
        for (size_t i = 0; i < sizeof(buf_cases) / sizeof(buf_cases[0]); i++) {
            SW_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof(uc));
            memset(pth, FILL_BYTE, sizeof(pth));
            uc.dwStructSize      = (DWORD)sizeof(uc);
            uc.lpszScheme        = sch; uc.dwSchemeLength    = 64u;
            uc.lpszHostName      = hst; uc.dwHostNameLength  = buf_cases[i].host_cap;
            uc.lpszUserName      = usr; uc.dwUserNameLength  = 64u;
            uc.lpszPassword      = pwd; uc.dwPasswordLength  = 64u;
            uc.lpszUrlPath       = pth; uc.dwUrlPathLength   = buf_cases[i].path_cap;
            uc.lpszExtraInfo     = ext; uc.dwExtraInfoLength = 64u;

            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "%s.buf.%s", prefix, buf_cases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = pfn(buf_cases[i].url, 0u, buf_cases[i].flags, &uc);
                gle = GetLastError();
            SW_TRY_END();
            int mut = buf_mutated((const unsigned char *)pth, buf_cases[i].path_cap * sizeof(WCHAR), FILL_BYTE);
            if (_exc) {
                emit_exc(key, _exc_code, mut);
            } else {
                char pasc[64];
                fmt_gle(gs, sizeof(gs), gle);
                snprintf(c2, sizeof(c2), "ok=%d,gle=%s", ok ? 1 : 0, gs);
                if (ok) {
                    wstr_to_ascii(pth, pasc, sizeof(pasc));
                    snprintf(c3, sizeof(c3), "hlen=%lu,plen=%lu,p=%s",
                             (unsigned long)uc.dwHostNameLength,
                             (unsigned long)uc.dwUrlPathLength, pasc);
                } else {
                    snprintf(c3, sizeof(c3), "hlen=%lu,plen=%lu",
                             (unsigned long)uc.dwHostNameLength,
                             (unsigned long)uc.dwUrlPathLength);
                }
                emit_row(key, c2, c3, mut);
            }
            SW_TRY_DONE();
        }
    }
}

static void run_sec4_urls(void)
{
    typedef HRESULT (WINAPI *fn_UrlCanonW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_UrlCombW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_UrlApplyW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef BOOL    (WINAPI *fn_UrlIsW)(LPCWSTR, int);
    typedef HRESULT (WINAPI *fn_UrlGetPartW)(LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD);

    fn_CrackUrlW  pInetCrack = (fn_CrackUrlW)gpa("wininet.dll", "InternetCrackUrlW");
    fn_CrackUrlW  pHttpCrack = (fn_CrackUrlW)gpa("winhttp.dll", "WinHttpCrackUrl");
    fn_UrlCanonW  pCanon     = (fn_UrlCanonW)gpa("shlwapi.dll", "UrlCanonicalizeW");
    fn_UrlCombW   pCombine   = (fn_UrlCombW)gpa("shlwapi.dll", "UrlCombineW");
    fn_UrlApplyW  pApply     = (fn_UrlApplyW)gpa("shlwapi.dll", "UrlApplySchemeW");
    fn_UrlIsW     pUrlIs     = (fn_UrlIsW)gpa("shlwapi.dll", "UrlIsW");
    fn_UrlGetPartW pGetPart  = (fn_UrlGetPartW)gpa("shlwapi.dll", "UrlGetPartW");

    char key[128], c2[128], c3[192], asc[160];
    static WCHAR out[256];

    if (pInetCrack) run_crack_matrix("InternetCrackUrlW", pInetCrack);
    if (pHttpCrack) run_crack_matrix("WinHttpCrackUrl", pHttpCrack);

    /* 4c. UrlCanonicalizeW: 6 flags x 16 tricky URLs + short buffer */
    if (pCanon) {
        static const struct { const char *name; DWORD flags; } cflags[] = {
            { "0",           0u },
            { "unescape",    SW_URL_UNESCAPE },
            { "esc_unsafe",  SW_URL_ESCAPE_UNSAFE },
            { "nosimplify",  SW_URL_DONT_SIMPLIFY },
            { "esc_pct",     SW_URL_ESCAPE_PERCENT },
            { "file_path",   SW_URL_FILE_USE_PATHURL }
        };
        static const struct { const char *name; const WCHAR *url; } curls[] = {
            { "dotdot",      L"http://example.com/a/b/../c/./d" },
            { "over_dotdot", L"http://example.com/../../a" },
            { "trail_dd",    L"http://example.com/a/b/.." },
            { "spaces",      L"http://example.com/a b/c d?x=1 2" },
            { "pct20",       L"http://example.com/a%20b/%7Euser?q=1%262" },
            { "pct25_raw",   L"http://example.com/100%25/raw%zz" },
            { "file_unix",   L"file:///C:/a/b/../c/file.txt" },
            { "file_win",    L"file://C:\\a\\b\\..\\c\\file.txt" },
            { "dos_path",    L"C:\\Windows\\System32\\..\\notepad.exe" },
            { "bslash_http", L"http://example.com\\a\\b" },
            { "qf_dotdot",   L"http://example.com/p?a/../b#c/../d" },
            { "upper_host",  L"http://EXAMPLE.COM:80/Path" },
            { "relative",    L"relative/a/../b" },
            { "empty",       L"" },
            { "dots_only",   L"http://example.com/././." },
            { "ftp_dblsl",   L"ftp://host/a//b/./c" }
        };

        for (size_t f = 0; f < sizeof(cflags) / sizeof(cflags[0]); f++) {
            for (size_t u = 0; u < sizeof(curls) / sizeof(curls[0]); u++) {
                DWORD cch = 256u;
                HRESULT hr = 0;
                memset(out, FILL_BYTE, sizeof(out));
                snprintf(key, sizeof(key), "UrlCanonicalizeW.%s.%s", cflags[f].name, curls[u].name);
                SW_TRY_BEGIN();
                    hr = pCanon(curls[u].url, out, &cch, cflags[f].flags);
                SW_TRY_END();
                int mut = buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE);
                if (_exc) {
                    emit_exc(key, _exc_code, mut);
                } else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    if (SUCCEEDED(hr)) {
                        wstr_to_ascii(out, asc, sizeof(asc));
                        snprintf(c3, sizeof(c3), "cch=%lu,out=%s", (unsigned long)cch, asc);
                    } else {
                        snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                    }
                    emit_row(key, c2, c3, mut);
                }
                SW_TRY_DONE();
            }
        }

        /* Short-buffer & NULL-buffer edge cases */
        {
            static const struct { const char *name; int null_buf; DWORD cap; } sbs[] = {
                { "short4", 0, 4u },
                { "zero0",  0, 0u },
                { "null0",  1, 0u }
            };
            for (size_t i = 0; i < sizeof(sbs) / sizeof(sbs[0]); i++) {
                DWORD cch = sbs[i].cap;
                HRESULT hr = 0;
                if (!sbs[i].null_buf && sbs[i].cap) memset(out, FILL_BYTE, sbs[i].cap * sizeof(WCHAR));
                snprintf(key, sizeof(key), "UrlCanonicalizeW.buf.%s", sbs[i].name);
                SW_TRY_BEGIN();
                    hr = pCanon(L"http://example.com/a/../b",
                                sbs[i].null_buf ? NULL : out, &cch, 0u);
                SW_TRY_END();
                int mut = (!sbs[i].null_buf && sbs[i].cap)
                        ? buf_mutated((const unsigned char *)out, sbs[i].cap * sizeof(WCHAR), FILL_BYTE) : 0;
                if (_exc) emit_exc(key, _exc_code, mut);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                    emit_row(key, c2, c3, mut);
                }
                SW_TRY_DONE();
            }
        }
    }

    /* 4d. UrlCombineW: 16 base x relative pairs + short buffer */
    if (pCombine) {
        static const struct { const char *name; const WCHAR *base, *rel; } pairs[] = {
            { "sib_file",    L"http://example.com/a/b/c.html",  L"d.html" },
            { "dir_file",    L"http://example.com/a/b/",        L"d.html" },
            { "root_rel",    L"http://example.com/a/b/c",       L"/root/x" },
            { "proto_rel",   L"http://example.com/a/b/c",       L"//other.com/p" },
            { "abs_rel",     L"http://example.com/a/b/c",       L"https://new.org/z" },
            { "query_only",  L"http://example.com/a/b/c",       L"?q=1&r=2" },
            { "query_repl",  L"http://example.com/a/b/c?old=1", L"?new=2" },
            { "frag_only",   L"http://example.com/a/b/c?q=1",   L"#sec" },
            { "up1",         L"http://example.com/a/b/c",       L"../up.html" },
            { "up2",         L"http://example.com/a/b/c",       L"../../top.html" },
            { "up_over",     L"http://example.com/a/b/c",       L"../../../../over.html" },
            { "dot_same",    L"http://example.com/a/b/c",       L"./same.html" },
            { "empty_rel",   L"http://example.com/a/b/c",       L"" },
            { "file_up",     L"file:///C:/dir/sub/f.txt",       L"../other.txt" },
            { "bad_base",    L"not-a-valid-base",               L"rel.html" },
            { "empty_base",  L"",                               L"http://example.com/x" }
        };
        for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
            DWORD cch = 256u;
            HRESULT hr = 0;
            memset(out, FILL_BYTE, sizeof(out));
            snprintf(key, sizeof(key), "UrlCombineW.%s", pairs[i].name);
            SW_TRY_BEGIN();
                hr = pCombine(pairs[i].base, pairs[i].rel, out, &cch, 0u);
            SW_TRY_END();
            int mut = buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE);
            if (_exc) emit_exc(key, _exc_code, mut);
            else {
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                if (SUCCEEDED(hr)) {
                    wstr_to_ascii(out, asc, sizeof(asc));
                    snprintf(c3, sizeof(c3), "cch=%lu,out=%s", (unsigned long)cch, asc);
                } else {
                    snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                }
                emit_row(key, c2, c3, mut);
            }
            SW_TRY_DONE();
        }
        /* Short buffer */
        {
            DWORD cch = 4u;
            HRESULT hr = 0;
            SW_TRY_BEGIN();
                hr = pCombine(L"http://example.com/a/", L"b.html", out, &cch, 0u);
            SW_TRY_END();
            if (_exc) emit_exc("UrlCombineW.short4", _exc_code, 0);
            else {
                snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                emit_row("UrlCombineW.short4", c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 4e. UrlApplySchemeW */
    if (pApply) {
        static const struct { const char *name; DWORD flags; } aflags[] = {
            { "default",   SW_URL_APPLY_DEFAULT },
            { "guess",     SW_URL_APPLY_GUESSSCHEME },
            { "guessfile", SW_URL_APPLY_GUESSFILE },
            { "force",     SW_URL_APPLY_FORCEAPPLY },
            { "def_guess", SW_URL_APPLY_DEFAULT | SW_URL_APPLY_GUESSSCHEME }
        };
        static const struct { const char *name; const WCHAR *in; } ains[] = {
            { "www",       L"www.example.com" },
            { "ftp",       L"ftp.example.com" },
            { "bare_host", L"example.com/path" },
            { "has_http",  L"http://already.com/a" },
            { "dos_path",  L"C:\\Windows\\win.ini" },
            { "empty",     L"" }
        };
        for (size_t f = 0; f < sizeof(aflags) / sizeof(aflags[0]); f++) {
            for (size_t i = 0; i < sizeof(ains) / sizeof(ains[0]); i++) {
                DWORD cch = 256u;
                HRESULT hr = 0;
                memset(out, FILL_BYTE, sizeof(out));
                snprintf(key, sizeof(key), "UrlApplySchemeW.%s.%s", aflags[f].name, ains[i].name);
                SW_TRY_BEGIN();
                    hr = pApply(ains[i].in, out, &cch, aflags[f].flags);
                SW_TRY_END();
                int mut = buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE);
                if (_exc) emit_exc(key, _exc_code, mut);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    if (hr == S_OK) {
                        wstr_to_ascii(out, asc, sizeof(asc));
                        snprintf(c3, sizeof(c3), "cch=%lu,out=%s", (unsigned long)cch, asc);
                    } else {
                        snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                    }
                    emit_row(key, c2, c3, mut);
                }
                SW_TRY_DONE();
            }
        }
    }

    /* 4f. UrlIsW across all 7 URLIS_* enums */
    if (pUrlIs) {
        static const struct { const char *name; int kind; } kinds[] = {
            { "URL",       0 },
            { "OPAQUE",    1 },
            { "NOHISTORY", 2 },
            { "FILEURL",   3 },
            { "APPLIABLE", 4 },
            { "DIRECTORY", 5 },
            { "HASQUERY",  6 }
        };
        static const struct { const char *name; const WCHAR *url; } uis[] = {
            { "http_dir",  L"http://example.com/dir/" },
            { "http_q",    L"http://example.com/p?q=1" },
            { "file",      L"file:///C:/test.txt" },
            { "mailto",    L"mailto:a@b.com" },
            { "js",        L"javascript:void(0)" },
            { "www",       L"www.example.com" },
            { "dos",       L"C:\\foo\\bar" },
            { "empty",     L"" },
            { "null",      NULL }
        };
        for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
            for (size_t u = 0; u < sizeof(uis) / sizeof(uis[0]); u++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "UrlIsW.%s.%s", kinds[k].name, uis[u].name);
                SW_TRY_BEGIN();
                    ok = pUrlIs(uis[u].url, kinds[k].kind);
                SW_TRY_END();
                if (_exc) emit_exc(key, _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                    emit_row(key, c2, "-", 0);
                }
                SW_TRY_DONE();
            }
        }
    }

    /* 4g. UrlGetPartW across URL_PART_SCHEME..URL_PART_QUERY + invalid */
    if (pGetPart) {
        static const struct { const char *name; DWORD part; } parts[] = {
            { "NONE",     0u },
            { "SCHEME",   1u },
            { "HOSTNAME", 2u },
            { "USERNAME", 3u },
            { "PASSWORD", 4u },
            { "PORT",     5u },
            { "QUERY",    6u },
            { "INVALID", 99u }
        };
        static const struct { const char *name; const WCHAR *url; } purls[] = {
            { "https_full", L"https://u:p@host.example:8443/dir/page?k=v#h" },
            { "file",       L"file:///C:/a/b.txt" },
            { "mailto",     L"mailto:user@host.com" },
            { "relative",   L"relative/path" }
        };
        for (size_t u = 0; u < sizeof(purls) / sizeof(purls[0]); u++) {
            for (size_t p = 0; p < sizeof(parts) / sizeof(parts[0]); p++) {
                DWORD cch = 256u;
                HRESULT hr = 0;
                memset(out, FILL_BYTE, sizeof(out));
                snprintf(key, sizeof(key), "UrlGetPartW.%s.%s", purls[u].name, parts[p].name);
                SW_TRY_BEGIN();
                    hr = pGetPart(purls[u].url, out, &cch, parts[p].part, 0u);
                SW_TRY_END();
                int mut = buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE);
                if (_exc) emit_exc(key, _exc_code, mut);
                else {
                    snprintf(c2, sizeof(c2), "hr=0x%08lx", (unsigned long)(uint32_t)hr);
                    if (SUCCEEDED(hr)) {
                        wstr_to_ascii(out, asc, sizeof(asc));
                        snprintf(c3, sizeof(c3), "cch=%lu,out=%s", (unsigned long)cch, asc);
                    } else {
                        snprintf(c3, sizeof(c3), "cch=%lu", (unsigned long)cch);
                    }
                    emit_row(key, c2, c3, mut);
                }
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 5: shlwapi Path & String Utilities (shlwapi.dll)
 * ========================================================================= */
static void run_sec5_shlwapi_path_str(void)
{
    typedef BOOL    (WINAPI *fn_PathCanonW)(LPWSTR, LPCWSTR);
    typedef LPWSTR  (WINAPI *fn_PathCombW)(LPWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL    (WINAPI *fn_PathAppW)(LPWSTR, LPCWSTR);
    typedef BOOL    (WINAPI *fn_PathRemFSW)(LPWSTR);
    typedef void    (WINAPI *fn_PathStripW)(LPWSTR);
    typedef LPCWSTR (WINAPI *fn_PathFindExtW)(LPCWSTR);
    typedef BOOL    (WINAPI *fn_PathPredW)(LPCWSTR);
    typedef BOOL    (WINAPI *fn_PathMatchW)(LPCWSTR, LPCWSTR);
    typedef BOOL    (WINAPI *fn_StrToIntExW)(LPCWSTR, DWORD, int *);

    fn_PathCanonW   pCanon   = (fn_PathCanonW)gpa("shlwapi.dll", "PathCanonicalizeW");
    fn_PathCombW    pCombine = (fn_PathCombW)gpa("shlwapi.dll", "PathCombineW");
    fn_PathAppW     pAppend  = (fn_PathAppW)gpa("shlwapi.dll", "PathAppendW");
    fn_PathRemFSW   pRemFS   = (fn_PathRemFSW)gpa("shlwapi.dll", "PathRemoveFileSpecW");
    fn_PathStripW   pStrip   = (fn_PathStripW)gpa("shlwapi.dll", "PathStripPathW");
    fn_PathFindExtW pFindExt = (fn_PathFindExtW)gpa("shlwapi.dll", "PathFindExtensionW");
    fn_PathPredW    pIsRel   = (fn_PathPredW)gpa("shlwapi.dll", "PathIsRelativeW");
    fn_PathPredW    pIsUnc   = (fn_PathPredW)gpa("shlwapi.dll", "PathIsUNCW");
    fn_PathMatchW   pMatch   = (fn_PathMatchW)gpa("shlwapi.dll", "PathMatchSpecW");
    fn_StrToIntExW  pStrInt  = (fn_StrToIntExW)gpa("shlwapi.dll", "StrToIntExW");

    char key[128], c2[128], c3[192], asc[160];
    static WCHAR wbuf[MAX_PATH];

    /* 5a. PathCanonicalizeW */
    if (pCanon) {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "dotdot",      L"C:\\a\\b\\..\\c" },
            { "dots",        L"C:\\a\\.\\b\\.\\c" },
            { "over_dd",     L"C:\\..\\..\\a" },
            { "rooted_dd",   L"\\a\\b\\..\\c" },
            { "rel_dd",      L"a\\b\\..\\c" },
            { "unc_dd",      L"\\\\srv\\shr\\a\\..\\b" },
            { "trail_dd",    L"C:\\a\\b\\.." },
            { "root",        L"C:\\" },
            { "empty",       L"" },
            { "dot",         L"." },
            { "two_dots",    L".." },
            { "rel_cancel",  L"a\\.." }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            BOOL ok = FALSE;
            memset(wbuf, FILL_BYTE, sizeof(wbuf));
            snprintf(key, sizeof(key), "PathCanonicalizeW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ok = pCanon(wbuf, cases[i].in);
            SW_TRY_END();
            int mut = buf_mutated((const unsigned char *)wbuf, sizeof(wbuf), FILL_BYTE);
            if (_exc) emit_exc(key, _exc_code, mut);
            else {
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                if (ok) {
                    wstr_to_ascii(wbuf, asc, sizeof(asc));
                    snprintf(c3, sizeof(c3), "out=%s", asc);
                } else {
                    snprintf(c3, sizeof(c3), "-");
                }
                emit_row(key, c2, c3, mut);
            }
            SW_TRY_DONE();
        }
    }

    /* 5b. PathCombineW */
    if (pCombine) {
        static const struct { const char *name; const WCHAR *dir, *file; } cases[] = {
            { "basic",       L"C:\\a",          L"b" },
            { "trail_sl",    L"C:\\a\\",        L"b" },
            { "rooted_file", L"C:\\a",          L"\\b" },
            { "abs_file",    L"C:\\a",          L"C:\\b" },
            { "dotdot",      L"C:\\a\\b",       L"..\\c" },
            { "null_dir",    NULL,              L"b" },
            { "null_file",   L"C:\\a",          NULL },
            { "both_null",   NULL,              NULL },
            { "empty_dir",   L"",               L"b" },
            { "empty_file",  L"C:\\a",          L"" },
            { "unc",         L"\\\\srv\\shr",   L"sub\\f.txt" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            LPWSTR ret = NULL;
            memset(wbuf, FILL_BYTE, sizeof(wbuf));
            snprintf(key, sizeof(key), "PathCombineW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ret = pCombine(wbuf, cases[i].dir, cases[i].file);
            SW_TRY_END();
            int mut = buf_mutated((const unsigned char *)wbuf, sizeof(wbuf), FILL_BYTE);
            if (_exc) emit_exc(key, _exc_code, mut);
            else {
                snprintf(c2, sizeof(c2), "nonnull=%d", ret ? 1 : 0);
                if (ret) {
                    wstr_to_ascii(wbuf, asc, sizeof(asc));
                    snprintf(c3, sizeof(c3), "out=%s", asc);
                } else {
                    snprintf(c3, sizeof(c3), "-");
                }
                emit_row(key, c2, c3, mut);
            }
            SW_TRY_DONE();
        }
    }

    /* 5c. PathAppendW */
    if (pAppend) {
        static const struct { const char *name; const WCHAR *base, *more; } cases[] = {
            { "basic",       L"C:\\a",    L"b" },
            { "trail_sl",    L"C:\\a\\",  L"b" },
            { "lead_sl",     L"C:\\a",    L"\\b" },
            { "dotdot",      L"C:\\a\\b", L"..\\c" },
            { "empty_more",  L"C:\\a",    L"" },
            { "empty_base",  L"",         L"b" },
            { "drive_only",  L"C:",       L"b" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            BOOL ok = FALSE;
            memset(wbuf, 0, sizeof(wbuf));
            wcsncpy(wbuf, cases[i].base, MAX_PATH - 1);
            snprintf(key, sizeof(key), "PathAppendW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ok = pAppend(wbuf, cases[i].more);
            SW_TRY_END();
            if (_exc) emit_exc(key, _exc_code, 0);
            else {
                wstr_to_ascii(wbuf, asc, sizeof(asc));
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                snprintf(c3, sizeof(c3), "out=%s", asc);
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 5d. PathRemoveFileSpecW */
    if (pRemFS) {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "file",     L"C:\\a\\b\\c.txt" },
            { "trail_sl", L"C:\\a\\b\\" },
            { "one_dir",  L"C:\\a" },
            { "root",     L"C:\\" },
            { "unc_sub",  L"\\\\srv\\shr\\a" },
            { "unc_root", L"\\\\srv\\shr" },
            { "bare",     L"file.txt" },
            { "empty",    L"" },
            { "bslash_a", L"\\a" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            BOOL ok = FALSE;
            memset(wbuf, 0, sizeof(wbuf));
            wcsncpy(wbuf, cases[i].in, MAX_PATH - 1);
            snprintf(key, sizeof(key), "PathRemoveFileSpecW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ok = pRemFS(wbuf);
            SW_TRY_END();
            if (_exc) emit_exc(key, _exc_code, 0);
            else {
                wstr_to_ascii(wbuf, asc, sizeof(asc));
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                snprintf(c3, sizeof(c3), "out=%s", asc);
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 5e. PathStripPathW */
    if (pStrip) {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "file",     L"C:\\a\\b\\c.txt" },
            { "trail_sl", L"C:\\a\\b\\" },
            { "root",     L"C:\\" },
            { "bare",     L"file.txt" },
            { "unc",      L"\\\\srv\\shr\\f.dll" },
            { "fslash",   L"a/b/c.txt" },
            { "empty",    L"" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            memset(wbuf, 0, sizeof(wbuf));
            wcsncpy(wbuf, cases[i].in, MAX_PATH - 1);
            snprintf(key, sizeof(key), "PathStripPathW.%s", cases[i].name);
            SW_TRY_BEGIN();
                pStrip(wbuf);
            SW_TRY_END();
            if (_exc) emit_exc(key, _exc_code, 0);
            else {
                wstr_to_ascii(wbuf, asc, sizeof(asc));
                snprintf(c3, sizeof(c3), "out=%s", asc);
                emit_row(key, "ok=1", c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 5f. PathFindExtensionW */
    if (pFindExt) {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "basic",    L"C:\\a\\b.txt" },
            { "dir_dot",  L"C:\\a.dir\\file" },
            { "double",   L"C:\\a\\file.tar.gz" },
            { "hidden",   L"C:\\a\\.hidden" },
            { "trail_dt", L"C:\\a\\file." },
            { "noext",    L"C:\\a\\noext" },
            { "empty",    L"" },
            { "null",     NULL }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            LPCWSTR ret = NULL;
            snprintf(key, sizeof(key), "PathFindExtensionW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ret = pFindExt(cases[i].in);
            SW_TRY_END();
            if (_exc) emit_exc(key, _exc_code, 0);
            else if (!ret) {
                emit_row(key, "nonnull=0", "-", 0);
            } else {
                long off = cases[i].in ? (long)(ret - cases[i].in) : -1L;
                wstr_to_ascii(ret, asc, sizeof(asc));
                snprintf(c2, sizeof(c2), "nonnull=1,off=%ld", off);
                snprintf(c3, sizeof(c3), "ext=%s", asc);
                emit_row(key, c2, c3, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 5g. PathIsRelativeW & PathIsUNCW */
    {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "rel",       L"a\\b" },
            { "dot_rel",   L".\\a" },
            { "dd_rel",    L"..\\a" },
            { "rooted",    L"\\a" },
            { "drive_abs", L"C:\\a" },
            { "drive_rel", L"C:a" },
            { "drive_col", L"C:" },
            { "unc",       L"\\\\srv\\shr" },
            { "unc_srv",   L"\\\\srv" },
            { "unc_bare",  L"\\\\" },
            { "ext_pref",  L"\\\\?\\C:\\a" },
            { "fslash_unc",L"//srv/shr" },
            { "empty",     L"" },
            { "null",      NULL }
        };
        if (pIsRel) {
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "PathIsRelativeW.%s", cases[i].name);
                SW_TRY_BEGIN();
                    ok = pIsRel(cases[i].in);
                SW_TRY_END();
                if (_exc) emit_exc(key, _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                    emit_row(key, c2, "-", 0);
                }
                SW_TRY_DONE();
            }
        }
        if (pIsUnc) {
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "PathIsUNCW.%s", cases[i].name);
                SW_TRY_BEGIN();
                    ok = pIsUnc(cases[i].in);
                SW_TRY_END();
                if (_exc) emit_exc(key, _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                    emit_row(key, c2, "-", 0);
                }
                SW_TRY_DONE();
            }
        }
    }

    /* 5h. PathMatchSpecW: *, ?, ;-delimited multi-pattern, empty, NULL */
    if (pMatch) {
        static const struct { const char *name; const WCHAR *file, *spec; } cases[] = {
            { "star_exe",       L"foo.exe",          L"*.exe" },
            { "case_insens",    L"foo.EXE",          L"*.exe" },
            { "multi_hit",      L"foo.dll",          L"*.exe;*.dll" },
            { "multi_miss",     L"foo.txt",          L"*.exe;*.dll" },
            { "multi_space",    L"foo.dll",          L"*.exe; *.dll" },
            { "star_dot_star",  L"a.b.c",            L"*.*" },
            { "noext_sds",      L"noext",            L"*.*" },
            { "noext_star",     L"noext",            L"*" },
            { "qmark_hit",      L"ab",               L"a?" },
            { "qmark_long",     L"abc",              L"a?" },
            { "qmark_short",    L"a",                L"a?" },
            { "full_path",      L"C:\\dir\\foo.exe", L"*.exe" },
            { "empty_spec",     L"foo.exe",          L"" },
            { "empty_star",     L"",                 L"*" },
            { "empty_sds",      L"",                 L"*.*" },
            { "both_empty",     L"",                 L"" },
            { "null_file",      NULL,                L"*.exe" },
            { "null_spec",      L"foo.exe",          NULL },
            { "both_null",      NULL,                NULL }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "PathMatchSpecW.%s", cases[i].name);
            SW_TRY_BEGIN();
                ok = pMatch(cases[i].file, cases[i].spec);
            SW_TRY_END();
            if (_exc) emit_exc(key, _exc_code, 0);
            else {
                snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                emit_row(key, c2, "-", 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 5i. StrToIntExW: STIF_DEFAULT vs STIF_SUPPORT_HEX */
    if (pStrInt) {
        static const struct { const char *name; const WCHAR *in; } cases[] = {
            { "zero",       L"0" },
            { "pos42",      L"42" },
            { "neg42",      L"-42" },
            { "plus42",     L"+42" },
            { "lead_sp",    L"  123" },
            { "trail_txt",  L"42abc" },
            { "hex_low",    L"0x1A" },
            { "hex_up",     L"0X1a" },
            { "neg_hex",    L"-0x10" },
            { "hex_empty",  L"0x" },
            { "int_max",    L"2147483647" },
            { "int_min",    L"-2147483648" },
            { "alpha",      L"abc" },
            { "empty",      L"" },
            { "null",       NULL }
        };
        static const struct { const char *name; DWORD flags; } sflags[2] = {
            { "def", SW_STIF_DEFAULT },
            { "hex", SW_STIF_SUPPORT_HEX }
        };
        for (int f = 0; f < 2; f++) {
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                int val = 0x55AA55AA;
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "StrToIntExW.%s.%s", sflags[f].name, cases[i].name);
                SW_TRY_BEGIN();
                    ok = pStrInt(cases[i].in, sflags[f].flags, &val);
                SW_TRY_END();
                if (_exc) emit_exc(key, _exc_code, 0);
                else {
                    snprintf(c2, sizeof(c2), "ok=%d", ok ? 1 : 0);
                    if (val == 0x55AA55AA) snprintf(c3, sizeof(c3), "val=UNCHANGED");
                    else snprintf(c3, sizeof(c3), "val=%d", val);
                    emit_row(key, c2, c3, 0);
                }
                SW_TRY_DONE();
            }
        }
    }
}

int main(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CoInitEx)(LPVOID, DWORD);
    typedef void    (STDAPICALLTYPE *fn_CoUninit)(void);

#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    printf("# sweep10_oracle arch=%s ptr=%zu\n",
           sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    int com_ok = 0;
    if (pCoInit && SUCCEEDED(pCoInit(NULL, 0 /*COINIT_MULTITHREADED*/))) {
        com_ok = 1;
    }

    run_sec1_safearray();
    run_sec2_varmath_dates();
    run_sec3_storage_streams();
    run_sec4_urls();
    run_sec5_shlwapi_path_str();

    if (com_ok && pCoUninit) pCoUninit();

    fflush(stdout);
    return 0;
}
