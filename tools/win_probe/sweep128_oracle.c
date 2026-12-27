/*
 * sweep128_oracle.c - Sweep 128 Windows 11 26100 Re-Probes & Deep Subsystem Leniency Oracle (80 probes)
 *
 *   S128-RP-01..02: Mandatory Sweep 127 follow-up re-probes:
 *                   - S128-RP-01: LoadLibraryExW LOAD_LIBRARY_SEARCH_* + Add/RemoveDllDirectory crash-free
 *                                 (NULL, relative, empty, valid single-remove; NO double-remove!)
 *                   - S128-RP-02: MsiSummaryInfoGetPropertyW diagnostic (before persist, after persist same handle,
 *                                 fresh handle before commit, after MsiDatabaseCommit + reopen)
 *   S128-WO-01..78: 78 brand-new weird/lenient & real-OSS Win11 26100 probes across 7 groups,
 *                   zero duplicates of Sweeps 120-127:
 *     Grp 1 (WO-01..11): Security / ACL / SID / Token / Privilege (advapi32)
 *     Grp 2 (WO-12..24): NT / RTL / Kernel32 Path / Volume / Env / Sync (ntdll, kernel32)
 *     Grp 3 (WO-25..35): User32 Dialog / Menu / Scroll / Rect / Paint / Hook
 *     Grp 4 (WO-36..45): COM / OLE / RPC / Structured Storage (ole32, rpcrt4)
 *     Grp 5 (WO-46..57): Media Foundation / DirectShow / D2D1 / WIC / DirectWrite
 *     Grp 6 (WO-58..66): Winsock / DNS / IPHelper (ws2_32, iphlpapi, dnsapi)
 *     Grp 7 (WO-67..78): NLS / Locale / Time (kernel32)
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <float.h>
#include <math.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <sddl.h>
#include <aclapi.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "normaliz.lib")
#endif

#define S128_SENTINEL 0x13572468u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S128_SENTINEL || e == SEED) { strcpy(buf, "kept"); return buf; }
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static HRESULT com_qi(void *obj, const GUID *iid, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, const GUID *, void **);
    *out = NULL;
    return obj ? ((fn_t)vtbl_of(obj)[0])(obj, iid, out) : E_POINTER;
}

static void w_to_ascii(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static int write_all_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

/* ============================================================================
 * PART A: Mandatory Sweep 127 Follow-Up Re-Probes (S128-RP-01..02)
 * ============================================================================ */

static void grp_rp_s127(int arg)
{
    (void)arg;

    /* S128-RP-01: Crash-free LoadLibraryExW LOAD_LIBRARY_SEARCH_* + Add/RemoveDllDirectory (NO double-remove!) */
    if (CASE("S128-RP-01.loadlib_search_and_dlldir_safe")) {
        typedef BOOL (WINAPI *fn_sdd)(DWORD);
        typedef void *(WINAPI *fn_add)(PCWSTR);
        typedef BOOL (WINAPI *fn_rem)(void *);
        fn_sdd sdd = g_k32 ? (fn_sdd)GET(g_k32, "SetDefaultDllDirectories") : NULL;
        fn_add addd = g_k32 ? (fn_add)GET(g_k32, "AddDllDirectory") : NULL;
        fn_rem remd = g_k32 ? (fn_rem)GET(g_k32, "RemoveDllDirectory") : NULL;
        HMODULE h1, h2, h3;
        DWORD e1, e2, e3;
        DWORD es0 = S128_SENTINEL, esb = S128_SENTINEL;
        DWORD ear = S128_SENTINEL, eae = S128_SENTINEL, ean = S128_SENTINEL;
        DWORD erm1 = S128_SENTINEL, erm0 = S128_SENTINEL, xrm0 = 0, xan = 0;
        volatile int os0 = -1, osb = -1, orel = -1, oemp = -1, onul = -1, oabs = -1, orm1 = -1, orm0 = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16], s8[16], s9[16], s10[16];

        SetLastError(S128_SENTINEL);
        h1 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00001000u | 0x00000008u);
        e1 = GetLastError();
        if (h1) FreeLibrary(h1);

        SetLastError(S128_SENTINEL);
        h2 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00000100u /* LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR */);
        e2 = GetLastError();
        if (h2) FreeLibrary(h2);

        SetLastError(S128_SENTINEL);
        h3 = LoadLibraryExW(L"kernel32.dll", (HANDLE)(ULONG_PTR)1, 0);
        e3 = GetLastError();
        if (h3) FreeLibrary(h3);

        if (sdd) {
            SetLastError(S128_SENTINEL); os0 = sdd(0) ? 1 : 0; es0 = GetLastError();
            SetLastError(S128_SENTINEL); osb = sdd(0xFFFFu) ? 1 : 0; esb = GetLastError();
        }
        if (addd && remd) {
            void *c1, *c2, *ce, *cn;
            SetLastError(S128_SENTINEL); c1 = addd(L"relative_dir"); ear = GetLastError();
            orel = (c1 != NULL);
            if (c1) remd(c1);

            SetLastError(S128_SENTINEL); ce = addd(L""); eae = GetLastError();
            oemp = (ce != NULL);
            if (ce) remd(ce);

            g_exc = 0;
            TRY
                SetLastError(S128_SENTINEL); cn = addd(NULL); ean = GetLastError();
                onul = (cn != NULL);
                if (cn) remd(cn);
            CATCH
            xan = g_exc;

            c2 = addd(L"C:\\");
            oabs = (c2 != NULL);
            if (c2) {
                SetLastError(S128_SENTINEL);
                orm1 = remd(c2) ? 1 : 0;
                erm1 = GetLastError();
            }

            g_exc = 0;
            TRY
                SetLastError(S128_SENTINEL);
                orm0 = remd(NULL) ? 1 : 0;
                erm0 = GetLastError();
            CATCH
            xrm0 = g_exc;
        }
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("conf=%d/%s dld=%d/%s hres=%d/%s sdd=%d/%s,%d/%s rel=%d/%s emp=%d/%s nul=%d/%s/%08lX abs=%d,%d/%s rem0=%d/%s/%08lX",
            h1 != NULL, fmt_err(e1, s1), h2 != NULL, fmt_err(e2, s2), h3 != NULL, fmt_err(e3, s3),
            (int)os0, fmt_err(es0, s4), (int)osb, fmt_err(esb, s5),
            (int)orel, fmt_err(ear, s6), (int)oemp, fmt_err(eae, s7),
            (int)onul, fmt_err(ean, s8), (unsigned long)xan,
            (int)oabs, (int)orm1, fmt_err(erm1, s9),
            (int)orm0, fmt_err(erm0, s10), (unsigned long)xrm0);
        /* Add/RemoveDllDirectory(NULL) AVs inside ntdll leaving LdrpDllDirectoryLock held on Win11: isolate next case! */
        NEXT_PROCESS();
    }

    /* S128-RP-02: MsiSummaryInfoGetPropertyW diagnostic (before persist, after persist, fresh handle, post-commit) */
    if (CASE("S128-RP-02.msi_summary_info_persist_diag")) {
        HMODULE hmsi = LoadLibraryW(L"msi.dll");
        typedef UINT (WINAPI *fn_open)(LPCWSTR, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_commit)(ULONG);
        typedef UINT (WINAPI *fn_close)(ULONG);
        typedef UINT (WINAPI *fn_gsi)(ULONG, LPCWSTR, UINT, ULONG *);
        typedef UINT (WINAPI *fn_ssp)(ULONG, UINT, UINT, INT, FILETIME *, LPCWSTR);
        typedef UINT (WINAPI *fn_gsp)(ULONG, UINT, UINT *, INT *, FILETIME *, LPWSTR, DWORD *);
        typedef UINT (WINAPI *fn_gpc)(ULONG, UINT *);
        typedef UINT (WINAPI *fn_sp)(ULONG);
        fn_open   m_open   = hmsi ? (fn_open)GET(hmsi, "MsiOpenDatabaseW") : NULL;
        fn_commit m_commit = hmsi ? (fn_commit)GET(hmsi, "MsiDatabaseCommit") : NULL;
        fn_close  m_close  = hmsi ? (fn_close)GET(hmsi, "MsiCloseHandle") : NULL;
        fn_gsi    m_gsi    = hmsi ? (fn_gsi)GET(hmsi, "MsiGetSummaryInformationW") : NULL;
        fn_ssp    m_ssp    = hmsi ? (fn_ssp)GET(hmsi, "MsiSummaryInfoSetPropertyW") : NULL;
        fn_gsp    m_gsp    = hmsi ? (fn_gsp)GET(hmsi, "MsiSummaryInfoGetPropertyW") : NULL;
        fn_gpc    m_gpc    = hmsi ? (fn_gpc)GET(hmsi, "MsiSummaryInfoGetPropertyCount") : NULL;
        fn_sp     m_sp     = hmsi ? (fn_sp)GET(hmsi, "MsiSummaryInfoPersist") : NULL;
        UINT r_cr = 999, r_gsi = 999, r_s2 = 999, r_s14 = 999, r_sp = 999, r_com = 999;
        UINT b_cnt = 99, b_r2n = 999, b_dt2n = 99, b_r2f = 999, b_dt2f = 99, b_r14 = 999, b_dt14 = 99;
        UINT a_cnt = 99, a_r2n = 999, a_dt2n = 99, a_r2f = 999, a_dt2f = 99, a_r2z = 999, a_r14 = 999, a_dt14 = 99;
        UINT f_gsi = 999, f_cnt = 99, f_r2 = 999, f_dt2 = 99, f_r14 = 999;
        UINT c_open = 999, c_gsi = 999, c_cnt = 99, c_r2 = 999, c_dt2 = 99, c_r14 = 999;
        INT b_iv = -1, a_iv = -1, f_iv = -1, c_iv = -1;
        DWORD a_cchz = 99;
        char b_t1[24] = "", b_t2[24] = "", a_t1[24] = "", a_t2[24] = "", f_t[24] = "", c_t[24] = "";

        if (m_open && m_commit && m_close && m_gsi && m_ssp && m_gsp && m_gpc && m_sp) {
            ULONG hdb = 0, hsi = 0, hsi2 = 0, hdb2 = 0, hsi3 = 0;
            WCHAR dbp[MAX_PATH], wb[32];
            FILETIME ft;
            INT dummy_iv;
            DWORD cch;
            path_in(dbp, L"s128_sumdiag.msi");
            r_cr = m_open(dbp, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &hdb);
            if (r_cr == 0 && hdb) {
                r_gsi = m_gsi(hdb, NULL, 4, &hsi);
                if (r_gsi == 0 && hsi) {
                    r_s2  = m_ssp(hsi, 2  /* PID_TITLE */,     30 /* VT_LPSTR */, 0,  NULL, L"S128Title");
                    r_s14 = m_ssp(hsi, 14 /* PID_PAGECOUNT */, 3  /* VT_I4 */,    42, NULL, NULL);

                    /* 1. BEFORE MsiSummaryInfoPersist */
                    m_gpc(hsi, &b_cnt);
                    wb[0] = 0; cch = 32;
                    b_r2n = m_gsp(hsi, 2, &b_dt2n, NULL, NULL, wb, &cch);
                    w_to_ascii(wb, b_t1, sizeof b_t1);
                    wb[0] = 0; cch = 32; dummy_iv = 0; memset(&ft, 0, sizeof ft);
                    b_r2f = m_gsp(hsi, 2, &b_dt2f, &dummy_iv, &ft, wb, &cch);
                    w_to_ascii(wb, b_t2, sizeof b_t2);
                    wb[0] = 0; cch = 32;
                    b_r14 = m_gsp(hsi, 14, &b_dt14, &b_iv, &ft, wb, &cch);

                    /* Persist */
                    r_sp = m_sp(hsi);

                    /* 2. AFTER MsiSummaryInfoPersist on SAME handle */
                    m_gpc(hsi, &a_cnt);
                    wb[0] = 0; cch = 32;
                    a_r2n = m_gsp(hsi, 2, &a_dt2n, NULL, NULL, wb, &cch);
                    w_to_ascii(wb, a_t1, sizeof a_t1);
                    wb[0] = 0; cch = 32; dummy_iv = 0; memset(&ft, 0, sizeof ft);
                    a_r2f = m_gsp(hsi, 2, &a_dt2f, &dummy_iv, &ft, wb, &cch);
                    w_to_ascii(wb, a_t2, sizeof a_t2);
                    a_cchz = 0; wb[0] = 0;
                    a_r2z = m_gsp(hsi, 2, &a_dt2f, &dummy_iv, &ft, wb, &a_cchz);
                    wb[0] = 0; cch = 32;
                    a_r14 = m_gsp(hsi, 14, &a_dt14, &a_iv, &ft, wb, &cch);

                    m_close(hsi);
                }

                /* 3. FRESH handle BEFORE MsiDatabaseCommit */
                f_gsi = m_gsi(hdb, NULL, 0, &hsi2);
                if (f_gsi == 0 && hsi2) {
                    m_gpc(hsi2, &f_cnt);
                    wb[0] = 0; cch = 32;
                    f_r2 = m_gsp(hsi2, 2, &f_dt2, &dummy_iv, &ft, wb, &cch);
                    w_to_ascii(wb, f_t, sizeof f_t);
                    wb[0] = 0; cch = 32;
                    f_r14 = m_gsp(hsi2, 14, &b_dt14, &f_iv, &ft, wb, &cch);
                    m_close(hsi2);
                }

                r_com = m_commit(hdb);
                m_close(hdb);

                /* 4. AFTER MsiDatabaseCommit + reopen DB */
                c_open = m_open(dbp, (LPCWSTR)0 /* MSIDBOPEN_READONLY */, &hdb2);
                if (c_open == 0 && hdb2) {
                    c_gsi = m_gsi(hdb2, NULL, 0, &hsi3);
                    if (c_gsi == 0 && hsi3) {
                        m_gpc(hsi3, &c_cnt);
                        wb[0] = 0; cch = 32;
                        c_r2 = m_gsp(hsi3, 2, &c_dt2, &dummy_iv, &ft, wb, &cch);
                        w_to_ascii(wb, c_t, sizeof c_t);
                        wb[0] = 0; cch = 32;
                        c_r14 = m_gsp(hsi3, 14, &b_dt14, &c_iv, &ft, wb, &cch);
                        m_close(hsi3);
                    }
                    m_close(hdb2);
                }
            }
        }
        if (hmsi) FreeLibrary(hmsi);
        g_ret = 1; g_err = 0;
        ROW("set=%u/%u/%u/%u/%u/%u bef=cnt:%u,n:%u:%u:%s,f:%u:%u:%s,i:%u:%u:%d aft=cnt:%u,n:%u:%u:%s,f:%u:%u:%s,z:%u:%lu,i:%u:%u:%d fr=%u:%u:%u:%u:%s:%u:%d com=%u:%u:%u:%u:%u:%s:%u:%d",
            r_cr, r_gsi, r_s2, r_s14, r_sp, r_com,
            b_cnt, b_r2n, b_dt2n, b_t1, b_r2f, b_dt2f, b_t2, b_r14, b_dt14, (int)b_iv,
            a_cnt, a_r2n, a_dt2n, a_t1, a_r2f, a_dt2f, a_t2, a_r2z, (unsigned long)a_cchz, a_r14, a_dt14, (int)a_iv,
            f_gsi, f_cnt, f_r2, f_dt2, f_t, f_r14, (int)f_iv,
            c_open, c_gsi, c_cnt, c_r2, c_dt2, c_t, c_r14, (int)c_iv);
    }
}

/* ============================================================================
 * GROUP 1: Security / ACL / SID / Token / Privilege (advapi32, S128-WO-01..11)
 * ============================================================================ */

static void grp_wo_security(int arg)
{
    (void)arg;

    /* S128-WO-01: ConvertStringSidToSidW / ConvertSidToStringSidW weird/boundary SIDs */
    if (CASE("S128-WO-01.sec_sid_convert_roundtrip_weird")) {
        PSID ps = NULL;
        LPWSTR ws = NULL;
        int ok_s0 = 0, ok_s15 = 0, ok_s16 = 0, ok_max = 0, ok_ovf = 0, ok_sy = 0, ok_emp = 0, ok_lead = 0;
        DWORD e_s16 = 0, e_ovf = 0, e_emp = 0, e_lead = 0, e_null_to = 0;
        char rt_s0[32] = "", rt_max[40] = "", rt_sy[32] = "";
        int ok_null_to = 0;

        if (ConvertStringSidToSidW(L"S-1-5", &ps)) {
            ok_s0 = 1;
            if (ConvertSidToStringSidW(ps, &ws)) { w_to_ascii(ws, rt_s0, sizeof rt_s0); LocalFree(ws); ws = NULL; }
            LocalFree(ps); ps = NULL;
        }
        if (ConvertStringSidToSidW(L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15", &ps)) {
            ok_s15 = (*GetSidSubAuthorityCount(ps) == 15);
            LocalFree(ps); ps = NULL;
        }
        SetLastError(S128_SENTINEL);
        ok_s16 = ConvertStringSidToSidW(L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", &ps) ? 1 : 0;
        e_s16 = GetLastError();
        if (ps) { LocalFree(ps); ps = NULL; }

        /* 48-bit max authority: 281474976710655 = 0xFFFFFFFFFFFF */
        if (ConvertStringSidToSidW(L"S-1-281474976710655-1", &ps)) {
            ok_max = 1;
            if (ConvertSidToStringSidW(ps, &ws)) { w_to_ascii(ws, rt_max, sizeof rt_max); LocalFree(ws); ws = NULL; }
            LocalFree(ps); ps = NULL;
        }
        SetLastError(S128_SENTINEL);
        ok_ovf = ConvertStringSidToSidW(L"S-1-281474976710656-1", &ps) ? 1 : 0;
        e_ovf = GetLastError();
        if (ps) { LocalFree(ps); ps = NULL; }

        if (ConvertStringSidToSidW(L"SY", &ps)) {
            ok_sy = 1;
            if (ConvertSidToStringSidW(ps, &ws)) { w_to_ascii(ws, rt_sy, sizeof rt_sy); LocalFree(ws); ws = NULL; }
            LocalFree(ps); ps = NULL;
        }
        SetLastError(S128_SENTINEL);
        ok_emp = ConvertStringSidToSidW(L"", &ps) ? 1 : 0;
        e_emp = GetLastError();
        if (ps) { LocalFree(ps); ps = NULL; }

        SetLastError(S128_SENTINEL);
        ok_lead = ConvertStringSidToSidW(L" S-1-5-18", &ps) ? 1 : 0;
        e_lead = GetLastError();
        if (ps) { LocalFree(ps); ps = NULL; }

        SetLastError(S128_SENTINEL);
        ok_null_to = ConvertSidToStringSidW(NULL, &ws) ? 1 : 0;
        e_null_to = GetLastError();
        if (ws) LocalFree(ws);

        g_ret = 1; g_err = 0;
        ROW("s0=%d/%s s15=%d s16=%d/%lu max=%d/%s ovf=%d/%lu sy=%d/%s emp=%d/%lu lead=%d/%lu nto=%d/%lu",
            ok_s0, rt_s0, ok_s15, ok_s16, (unsigned long)e_s16,
            ok_max, rt_max, ok_ovf, (unsigned long)e_ovf,
            ok_sy, rt_sy, ok_emp, (unsigned long)e_emp, ok_lead, (unsigned long)e_lead,
            ok_null_to, (unsigned long)e_null_to);
    }

    /* S128-WO-02: IsValidSid / GetLengthSid / EqualSid / AllocateAndInitializeSid >8 / CopySid */
    if (CASE("S128-WO-02.sec_sid_valid_len_equal_subauth")) {
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID s0 = NULL, s8 = NULL, s9 = NULL;
        BYTE raw_rev0[12] = { 0, 1, 0,0,0,0,0,5, 18,0,0,0 };
        BYTE raw_rev2[12] = { 2, 1, 0,0,0,0,0,5, 18,0,0,0 };
        BYTE raw_c16[8 + 16*4];
        BYTE copybuf[64];
        int a0, a8, a9, v_rev0, v_rev2, v_c16, eq_same = -1, eq_diff = -1;
        int cp_sm, cp_0, cp_ex;
        DWORD e_a9, e_cp_sm, e_cp_0, l0 = 0, l8 = 0;

        memset(raw_c16, 0, sizeof raw_c16);
        raw_c16[0] = 1; raw_c16[1] = 16; raw_c16[7] = 5;

        a0 = AllocateAndInitializeSid(&nt, 0, 0,0,0,0,0,0,0,0, &s0) ? 1 : 0;
        if (s0) l0 = GetLengthSid(s0);
        a8 = AllocateAndInitializeSid(&nt, 8, 1,2,3,4,5,6,7,8, &s8) ? 1 : 0;
        if (s8) l8 = GetLengthSid(s8);
        SetLastError(S128_SENTINEL);
        a9 = AllocateAndInitializeSid(&nt, 9, 1,2,3,4,5,6,7,8, &s9) ? 1 : 0;
        e_a9 = GetLastError();

        v_rev0 = IsValidSid(raw_rev0) ? 1 : 0;
        v_rev2 = IsValidSid(raw_rev2) ? 1 : 0;
        v_c16  = IsValidSid(raw_c16)  ? 1 : 0;
        if (s0 && s8) {
            eq_same = EqualSid(s8, s8) ? 1 : 0;
            eq_diff = EqualSid(s0, s8) ? 1 : 0;
        }
        SetLastError(S128_SENTINEL);
        cp_sm = s8 ? (CopySid(l8 - 1, copybuf, s8) ? 1 : 0) : -1;
        e_cp_sm = GetLastError();
        SetLastError(S128_SENTINEL);
        cp_0 = s8 ? (CopySid(0, copybuf, s8) ? 1 : 0) : -1;
        e_cp_0 = GetLastError();
        cp_ex = s8 ? (CopySid(l8, copybuf, s8) ? 1 : 0) : -1;

        if (s0) FreeSid(s0);
        if (s8) FreeSid(s8);
        if (s9) FreeSid(s9);
        g_ret = 1; g_err = 0;
        ROW("a0=%d/%lu a8=%d/%lu a9=%d/%lu val=%d/%d/%d eq=%d/%d cp=%d/%lu,%d/%lu,%d",
            a0, (unsigned long)l0, a8, (unsigned long)l8, a9, (unsigned long)e_a9,
            v_rev0, v_rev2, v_c16, eq_same, eq_diff,
            cp_sm, (unsigned long)e_cp_sm, cp_0, (unsigned long)e_cp_0, cp_ex);
    }

    /* S128-WO-03: InitializeAcl rev/size boundaries + AddAccessAllowedAce undersized + GetAce OOB */
    if (CASE("S128-WO-03.sec_acl_init_addace_getace_edges")) {
        BYTE buf[128];
        PACL acl = (PACL)buf;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        void *ace = NULL;
        int i_r1, i_r2, i_r4, i_r5, i_l7, i_l8, i_l9, i_lbig;
        DWORD e_r1, e_r5, e_l7, e_lbig, l9_sz = 0;
        int add_sm, add_ok, add_badrev, get_emp, get_0, get_oob, val_ok, val_bad;
        DWORD e_add_sm, e_add_br, e_get_emp, e_get_oob;

        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid);

        SetLastError(S128_SENTINEL); i_r1 = InitializeAcl(acl, 64, 1) ? 1 : 0; e_r1 = GetLastError();
        i_r2 = InitializeAcl(acl, 64, ACL_REVISION) ? 1 : 0;
        i_r4 = InitializeAcl(acl, 64, ACL_REVISION_DS) ? 1 : 0;
        SetLastError(S128_SENTINEL); i_r5 = InitializeAcl(acl, 64, 5) ? 1 : 0; e_r5 = GetLastError();
        SetLastError(S128_SENTINEL); i_l7 = InitializeAcl(acl, 7, ACL_REVISION) ? 1 : 0; e_l7 = GetLastError();
        i_l8 = InitializeAcl(acl, 8, ACL_REVISION) ? 1 : 0;
        i_l9 = InitializeAcl(acl, 9, ACL_REVISION) ? 1 : 0;
        if (i_l9) l9_sz = acl->AclSize;
        SetLastError(S128_SENTINEL); i_lbig = InitializeAcl(acl, 0x10000, ACL_REVISION) ? 1 : 0; e_lbig = GetLastError();

        /* Add into 8-byte ACL (no room for ACE) */
        InitializeAcl(acl, 8, ACL_REVISION);
        SetLastError(S128_SENTINEL);
        add_sm = AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, sid) ? 1 : 0;
        e_add_sm = GetLastError();

        SetLastError(S128_SENTINEL);
        get_emp = GetAce(acl, 0, &ace) ? 1 : 0;
        e_get_emp = GetLastError();

        InitializeAcl(acl, 64, ACL_REVISION);
        SetLastError(S128_SENTINEL);
        add_badrev = AddAccessAllowedAce(acl, 5, GENERIC_READ, sid) ? 1 : 0;
        e_add_br = GetLastError();

        add_ok = AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, sid) ? 1 : 0;
        get_0 = GetAce(acl, 0, &ace) ? 1 : 0;
        SetLastError(S128_SENTINEL);
        get_oob = GetAce(acl, 1, &ace) ? 1 : 0;
        e_get_oob = GetLastError();
        val_ok = IsValidAcl(acl) ? 1 : 0;
        acl->AclRevision = 9;
        val_bad = IsValidAcl(acl) ? 1 : 0;

        if (sid) FreeSid(sid);
        g_ret = 1; g_err = 0;
        ROW("rev=%d/%lu,%d,%d,%d/%lu len=%d/%lu,%d,%d:%lu,%d/%lu add=%d/%lu,%d/%lu,%d get=%d/%lu,%d,%d/%lu val=%d/%d",
            i_r1, (unsigned long)e_r1, i_r2, i_r4, i_r5, (unsigned long)e_r5,
            i_l7, (unsigned long)e_l7, i_l8, i_l9, (unsigned long)l9_sz, i_lbig, (unsigned long)e_lbig,
            add_sm, (unsigned long)e_add_sm, add_badrev, (unsigned long)e_add_br, add_ok,
            get_emp, (unsigned long)e_get_emp, get_0, get_oob, (unsigned long)e_get_oob, val_ok, val_bad);
    }

    /* S128-WO-04: DeleteAce / FindFirstFreeAce / GetAclInformation size & bad class */
    if (CASE("S128-WO-04.sec_acl_delete_find_info")) {
        BYTE buf[128];
        PACL acl = (PACL)buf;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        void *pfree = NULL;
        ACL_SIZE_INFORMATION asi;
        ACL_REVISION_INFORMATION ari;
        int f_emp = 0, d_oob = 0, d_0 = 0, g_sm = 0, g_ok = 0, g_rev = 0, g_bad = 0;
        DWORD e_doob = 0, e_gsm = 0, e_gbad = 0;
        DWORD ace_cnt1 = 99, ace_cnt2 = 99, rev_out = 99;

        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid);
        InitializeAcl(acl, 64, ACL_REVISION);
        f_emp = (FindFirstFreeAce(acl, &pfree) && pfree == (void *)(buf + sizeof(ACL)));
        AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, sid);
        AddAccessDeniedAce(acl, ACL_REVISION, GENERIC_WRITE, sid);

        memset(&asi, 0, sizeof asi);
        SetLastError(S128_SENTINEL);
        g_sm = GetAclInformation(acl, &asi, 4, AclSizeInformation) ? 1 : 0;
        e_gsm = GetLastError();
        g_ok = GetAclInformation(acl, &asi, sizeof asi, AclSizeInformation) ? 1 : 0;
        ace_cnt1 = asi.AceCount;
        g_rev = GetAclInformation(acl, &ari, sizeof ari, AclRevisionInformation) ? 1 : 0;
        rev_out = ari.AclRevision;
        SetLastError(S128_SENTINEL);
        g_bad = GetAclInformation(acl, &asi, sizeof asi, (ACL_INFORMATION_CLASS)99) ? 1 : 0;
        e_gbad = GetLastError();

        SetLastError(S128_SENTINEL);
        d_oob = DeleteAce(acl, 2) ? 1 : 0;
        e_doob = GetLastError();
        d_0 = DeleteAce(acl, 0) ? 1 : 0;
        GetAclInformation(acl, &asi, sizeof asi, AclSizeInformation);
        ace_cnt2 = asi.AceCount;

        if (sid) FreeSid(sid);
        g_ret = 1; g_err = 0;
        ROW("femp=%d info=%d/%lu,%d:%lu,%d:%lu,%d/%lu del=%d/%lu,%d:%lu",
            f_emp, g_sm, (unsigned long)e_gsm, g_ok, (unsigned long)ace_cnt1,
            g_rev, (unsigned long)rev_out, g_bad, (unsigned long)e_gbad,
            d_oob, (unsigned long)e_doob, d_0, (unsigned long)ace_cnt2);
    }

    /* S128-WO-05: CheckTokenMembership NULL/bogus SID, primary vs impersonation token, NULL out */
    if (CASE("S128-WO-05.sec_check_token_membership_edges")) {
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID s_world = NULL, s_fake = NULL;
        HANDLE hproc = NULL, himp = NULL;
        BOOL m_w = 9, m_f = 9, m_nsid = TRUE, m_pri = 9, m_imp = 9;
        int r_w, r_f, r_nsid, r_nout, r_pri = -1, r_imp = -1;
        DWORD e_nsid, e_nout, e_pri = 0;

        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &s_world);
        AllocateAndInitializeSid(&nt, 2, 21, 0x77777777u, 0,0,0,0,0,0, &s_fake);

        r_w = CheckTokenMembership(NULL, s_world, &m_w) ? 1 : 0;
        r_f = CheckTokenMembership(NULL, s_fake, &m_f) ? 1 : 0;
        SetLastError(S128_SENTINEL);
        r_nsid = CheckTokenMembership(NULL, NULL, &m_nsid) ? 1 : 0;
        e_nsid = GetLastError();
        SetLastError(S128_SENTINEL);
        r_nout = CheckTokenMembership(NULL, s_world, NULL) ? 1 : 0;
        e_nout = GetLastError();

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hproc)) {
            SetLastError(S128_SENTINEL);
            r_pri = CheckTokenMembership(hproc, s_world, &m_pri) ? 1 : 0;
            e_pri = GetLastError();
            if (DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &himp)) {
                r_imp = CheckTokenMembership(himp, s_world, &m_imp) ? 1 : 0;
                CloseHandle(himp);
            }
            CloseHandle(hproc);
        }
        if (s_world) FreeSid(s_world);
        if (s_fake) FreeSid(s_fake);
        g_ret = 1; g_err = 0;
        ROW("w=%d/%d f=%d/%d nsid=%d/%lu/%d nout=%d/%lu pri=%d/%lu imp=%d/%d",
            r_w, m_w ? 1 : 0, r_f, m_f ? 1 : 0,
            r_nsid, (unsigned long)e_nsid, m_nsid ? 1 : 0, r_nout, (unsigned long)e_nout,
            r_pri, (unsigned long)e_pri, r_imp, m_imp ? 1 : 0);
    }

    /* S128-WO-06: DuplicateTokenEx impersonation levels, invalid levels, TokenPrimary + bad level, access=0 */
    if (CASE("S128-WO-06.sec_duplicate_token_ex_levels")) {
        HANDLE hproc = NULL, h = NULL;
        int o_id = -1, o_im = -1, o_bad4 = -1, o_bad99 = -1, o_pri_bad = -1, o_tt0 = -1, o_tt3 = -1, o_acc0 = -1;
        DWORD e_bad4 = 0, e_bad99 = 0, e_pri_bad = 0, e_tt0 = 0, e_tt3 = 0;

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hproc)) {
            o_id = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityIdentification, TokenImpersonation, &h) ? 1 : 0;
            if (h) { CloseHandle(h); h = NULL; }
            o_im = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &h) ? 1 : 0;
            if (h) { CloseHandle(h); h = NULL; }

            SetLastError(S128_SENTINEL);
            o_bad4 = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, (SECURITY_IMPERSONATION_LEVEL)4, TokenImpersonation, &h) ? 1 : 0;
            e_bad4 = GetLastError();
            if (h) { CloseHandle(h); h = NULL; }

            SetLastError(S128_SENTINEL);
            o_bad99 = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, (SECURITY_IMPERSONATION_LEVEL)99, TokenImpersonation, &h) ? 1 : 0;
            e_bad99 = GetLastError();
            if (h) { CloseHandle(h); h = NULL; }

            /* Does Win11 ignore bad impersonation level when TokenType == TokenPrimary? */
            SetLastError(S128_SENTINEL);
            o_pri_bad = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, (SECURITY_IMPERSONATION_LEVEL)99, TokenPrimary, &h) ? 1 : 0;
            e_pri_bad = GetLastError();
            if (h) { CloseHandle(h); h = NULL; }

            SetLastError(S128_SENTINEL);
            o_tt0 = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityImpersonation, (TOKEN_TYPE)0, &h) ? 1 : 0;
            e_tt0 = GetLastError();
            if (h) { CloseHandle(h); h = NULL; }

            SetLastError(S128_SENTINEL);
            o_tt3 = DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityImpersonation, (TOKEN_TYPE)3, &h) ? 1 : 0;
            e_tt3 = GetLastError();
            if (h) { CloseHandle(h); h = NULL; }

            o_acc0 = DuplicateTokenEx(hproc, 0, NULL, SecurityImpersonation, TokenImpersonation, &h) ? 1 : 0;
            if (h) { CloseHandle(h); h = NULL; }
            CloseHandle(hproc);
        }
        g_ret = 1; g_err = 0;
        ROW("id=%d im=%d b4=%d/%lu b99=%d/%lu pbad=%d/%lu tt0=%d/%lu tt3=%d/%lu acc0=%d",
            o_id, o_im, o_bad4, (unsigned long)e_bad4, o_bad99, (unsigned long)e_bad99,
            o_pri_bad, (unsigned long)e_pri_bad, o_tt0, (unsigned long)e_tt0,
            o_tt3, (unsigned long)e_tt3, o_acc0);
    }

    /* S128-WO-07: ImpersonateSelf / OpenThreadToken / RevertToSelf idempotency / SetThreadToken(NULL,NULL) */
    if (CASE("S128-WO-07.sec_impersonate_self_revert_thread")) {
        HANDLE ht = NULL;
        int ott_bef, rev_idle, stt_idle, imp_bad, imp_ok, ott_dur, rev_ok, ott_aft;
        DWORD e_bef, e_imp_bad, e_aft;

        SetLastError(S128_SENTINEL);
        ott_bef = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht) ? 1 : 0;
        e_bef = GetLastError();
        if (ht) { CloseHandle(ht); ht = NULL; }

        rev_idle = RevertToSelf() ? 1 : 0;
        stt_idle = SetThreadToken(NULL, NULL) ? 1 : 0;

        SetLastError(S128_SENTINEL);
        imp_bad = ImpersonateSelf((SECURITY_IMPERSONATION_LEVEL)99) ? 1 : 0;
        e_imp_bad = GetLastError();

        imp_ok = ImpersonateSelf(SecurityImpersonation) ? 1 : 0;
        ott_dur = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht) ? 1 : 0;
        if (ht) { CloseHandle(ht); ht = NULL; }
        rev_ok = RevertToSelf() ? 1 : 0;

        SetLastError(S128_SENTINEL);
        ott_aft = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht) ? 1 : 0;
        e_aft = GetLastError();
        if (ht) CloseHandle(ht);

        g_ret = 1; g_err = 0;
        ROW("bef=%d/%lu ridle=%d sidle=%d bad=%d/%lu ok=%d dur=%d rev=%d aft=%d/%lu",
            ott_bef, (unsigned long)e_bef, rev_idle, stt_idle,
            imp_bad, (unsigned long)e_imp_bad, imp_ok, ott_dur, rev_ok,
            ott_aft, (unsigned long)e_aft);
    }

    /* S128-WO-08: GetTokenInformation cb=0 NULL vs non-NULL buf across TokenUser/Groups/Elevation/Integrity/bad */
    if (CASE("S128-WO-08.sec_get_token_info_cb0_and_classes")) {
        HANDLE ht = NULL;
        DWORD rl_u = 0, rl_g = 0, rl_p = 0, rl_el = 0, rl_il = 0, rl_s = 0, rl_b = 0;
        DWORD e_u = 0, e_un = 0, e_g = 0, e_p = 0, e_el = 0, e_il = 0, e_s1 = 0, e_b = 0;
        int r_u = -1, r_un = -1, r_g = -1, r_p = -1, r_el = -1, r_il = -1, r_s1 = -1, r_b = -1;
        BYTE small_b[4];

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ht)) {
            SetLastError(S128_SENTINEL); r_u  = GetTokenInformation(ht, TokenUser, NULL, 0, &rl_u) ? 1 : 0; e_u = GetLastError();
            SetLastError(S128_SENTINEL); r_un = GetTokenInformation(ht, TokenUser, small_b, 0, &rl_u) ? 1 : 0; e_un = GetLastError();
            SetLastError(S128_SENTINEL); r_g  = GetTokenInformation(ht, TokenGroups, NULL, 0, &rl_g) ? 1 : 0; e_g = GetLastError();
            SetLastError(S128_SENTINEL); r_p  = GetTokenInformation(ht, TokenPrivileges, NULL, 0, &rl_p) ? 1 : 0; e_p = GetLastError();
            SetLastError(S128_SENTINEL); r_el = GetTokenInformation(ht, TokenElevation, NULL, 0, &rl_el) ? 1 : 0; e_el = GetLastError();
            SetLastError(S128_SENTINEL); r_il = GetTokenInformation(ht, TokenIntegrityLevel, NULL, 0, &rl_il) ? 1 : 0; e_il = GetLastError();
            SetLastError(S128_SENTINEL); r_s1 = GetTokenInformation(ht, TokenSessionId, small_b, 1, &rl_s) ? 1 : 0; e_s1 = GetLastError();
            SetLastError(S128_SENTINEL); r_b  = GetTokenInformation(ht, (TOKEN_INFORMATION_CLASS)999, NULL, 0, &rl_b) ? 1 : 0; e_b = GetLastError();
            CloseHandle(ht);
        }
        g_ret = 1; g_err = 0;
        ROW("u=%d/%lu/%d un=%d/%lu g=%d/%lu/%d p=%d/%lu/%d el=%d/%lu/%lu il=%d/%lu/%d s1=%d/%lu/%lu bad=%d/%lu",
            r_u, (unsigned long)e_u, rl_u > 0, r_un, (unsigned long)e_un,
            r_g, (unsigned long)e_g, rl_g > 0, r_p, (unsigned long)e_p, rl_p > 0,
            r_el, (unsigned long)e_el, (unsigned long)rl_el,
            r_il, (unsigned long)e_il, rl_il > 0,
            r_s1, (unsigned long)e_s1, (unsigned long)rl_s,
            r_b, (unsigned long)e_b);
    }

    /* S128-WO-09: InitializeSecurityDescriptor bad rev + MakeSelfRelativeSD / MakeAbsoluteSD size queries */
    if (CASE("S128-WO-09.sec_sd_make_rel_abs_set_get")) {
        SECURITY_DESCRIPTOR sd;
        BYTE rel[128];
        DWORD rel_sz = 0, e_r0, e_r2, e_msr0, e_mas0;
        int i0, i2, i1, set_nd, msr0, msr1, mas0;
        DWORD sd_sz = 0, d_sz = 0, s_sz = 0, o_sz = 0, g_sz = 0;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        BOOL dpres = 0, ddef = 0;
        PACL dp = (PACL)(ULONG_PTR)1;

        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid);
        SetLastError(S128_SENTINEL); i0 = InitializeSecurityDescriptor(&sd, 0) ? 1 : 0; e_r0 = GetLastError();
        SetLastError(S128_SENTINEL); i2 = InitializeSecurityDescriptor(&sd, 2) ? 1 : 0; e_r2 = GetLastError();
        i1 = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ? 1 : 0;
        SetSecurityDescriptorOwner(&sd, sid, FALSE);
        /* bDaclPresent=TRUE + NULL pDacl -> NULL DACL (grants all) */
        set_nd = SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE) ? 1 : 0;
        GetSecurityDescriptorDacl(&sd, &dpres, &dp, &ddef);

        SetLastError(S128_SENTINEL);
        msr0 = MakeSelfRelativeSD(&sd, NULL, &rel_sz) ? 1 : 0;
        e_msr0 = GetLastError();
        msr1 = (rel_sz <= sizeof rel) ? (MakeSelfRelativeSD(&sd, rel, &rel_sz) ? 1 : 0) : -1;

        SetLastError(S128_SENTINEL);
        mas0 = MakeAbsoluteSD(rel, NULL, &sd_sz, NULL, &d_sz, NULL, &s_sz, NULL, &o_sz, NULL, &g_sz) ? 1 : 0;
        e_mas0 = GetLastError();

        if (sid) FreeSid(sid);
        g_ret = 1; g_err = 0;
        ROW("rev=%d/%lu,%d/%lu,%d nd=%d:%d/%d msr=%d/%lu/%lu,%d mas=%d/%lu/%d,%d,%d",
            i0, (unsigned long)e_r0, i2, (unsigned long)e_r2, i1,
            set_nd, dpres ? 1 : 0, dp == NULL,
            msr0, (unsigned long)e_msr0, (unsigned long)rel_sz, msr1,
            mas0, (unsigned long)e_mas0, sd_sz > 0, o_sz > 0, d_sz == 0);
    }

    /* S128-WO-10: LookupPrivilegeValueW/NameW 2-pass + SetEntriesInAclW / GetExplicitEntriesFromAclW */
    if (CASE("S128-WO-10.sec_lookup_priv_and_entries")) {
        LUID luid;
        WCHAR pbuf[64];
        DWORD cch0 = 0, cch4 = 4, cchok = 64;
        int lv_ok, lv_bad, lv_emp, ln0, ln4, lnok;
        DWORD e_bad, e_emp, e_ln0, e_ln4;
        EXPLICIT_ACCESS_W ea;
        PACL new_acl = NULL;
        ULONG cnt = 99;
        PEXPLICIT_ACCESS_W out_ea = NULL;
        DWORD r_set, r_get = 999;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        char pname[32] = "";

        memset(&luid, 0, sizeof luid);
        lv_ok = LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid) ? 1 : 0;
        SetLastError(S128_SENTINEL); lv_bad = LookupPrivilegeValueW(NULL, L"SeBogus_S128", &luid) ? 1 : 0; e_bad = GetLastError();
        SetLastError(S128_SENTINEL); lv_emp = LookupPrivilegeValueW(NULL, L"", &luid) ? 1 : 0; e_emp = GetLastError();

        LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid);
        SetLastError(S128_SENTINEL); ln0 = LookupPrivilegeNameW(NULL, &luid, NULL, &cch0) ? 1 : 0; e_ln0 = GetLastError();
        SetLastError(S128_SENTINEL); ln4 = LookupPrivilegeNameW(NULL, &luid, pbuf, &cch4) ? 1 : 0; e_ln4 = GetLastError();
        pbuf[0] = 0;
        lnok = LookupPrivilegeNameW(NULL, &luid, pbuf, &cchok) ? 1 : 0;
        w_to_ascii(pbuf, pname, sizeof pname);

        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid);
        memset(&ea, 0, sizeof ea);
        ea.grfAccessPermissions = GENERIC_READ;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)sid;
        r_set = SetEntriesInAclW(1, &ea, NULL, &new_acl);
        if (r_set == ERROR_SUCCESS && new_acl) {
            r_get = GetExplicitEntriesFromAclW(new_acl, &cnt, &out_ea);
            if (out_ea) LocalFree(out_ea);
            LocalFree(new_acl);
        }
        if (sid) FreeSid(sid);
        g_ret = 1; g_err = 0;
        ROW("lv=%d,%d/%lu,%d/%lu ln=%d/%lu/%lu,%d/%lu/%lu,%d/%lu/%s ea=%lu/%lu/%lu",
            lv_ok, lv_bad, (unsigned long)e_bad, lv_emp, (unsigned long)e_emp,
            ln0, (unsigned long)e_ln0, (unsigned long)cch0,
            ln4, (unsigned long)e_ln4, (unsigned long)cch4,
            lnok, (unsigned long)cchok, pname,
            (unsigned long)r_set, (unsigned long)r_get, (unsigned long)cnt);
    }

    /* S128-WO-11: MapGenericMask + AccessCheck (primary vs imp, deny-before-allow, empty DACL, missing owner/group) */
    if (CASE("S128-WO-11.sec_access_check_generic_map")) {
        GENERIC_MAPPING gm = { 0x0001u, 0x0002u, 0x0004u, 0x000Fu };
        DWORD mask = GENERIC_READ | GENERIC_WRITE;
        SECURITY_DESCRIPTOR sd;
        BYTE acl_buf[128];
        PACL acl = (PACL)acl_buf;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID sid = NULL;
        HANDLE hproc = NULL, himp = NULL;
        PRIVILEGE_SET ps;
        DWORD ps_len = sizeof ps, granted = 0;
        BOOL status = FALSE;
        int r_pri = -1, r_noown = -1, r_emp = -1, r_dba = -1, r_max = -1, r_z = -1;
        DWORD e_pri = 0, e_noown = 0, e_emp = 0, e_dba = 0, g_max = 0;
        BOOL st_emp = 9, st_dba = 9, st_max = 9, st_z = 9;

        MapGenericMask(&mask, &gm);
        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid);
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hproc)) {
            DuplicateTokenEx(hproc, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &himp);
        }

        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        InitializeAcl(acl, sizeof acl_buf, ACL_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);

        if (hproc && himp) {
            /* Missing owner & group -> ERROR_INVALID_SECURITY_DESCR (1338) */
            SetLastError(S128_SENTINEL); ps_len = sizeof ps;
            r_noown = AccessCheck(&sd, himp, 0x0001u, &gm, &ps, &ps_len, &granted, &status) ? 1 : 0;
            e_noown = GetLastError();

            SetSecurityDescriptorOwner(&sd, sid, FALSE);
            SetSecurityDescriptorGroup(&sd, sid, FALSE);

            /* Primary token -> ERROR_NO_IMPERSONATION_TOKEN (1309) */
            SetLastError(S128_SENTINEL); ps_len = sizeof ps;
            r_pri = AccessCheck(&sd, hproc, 0x0001u, &gm, &ps, &ps_len, &granted, &status) ? 1 : 0;
            e_pri = GetLastError();

            /* Empty DACL denies 0x0001 */
            SetLastError(S128_SENTINEL); ps_len = sizeof ps;
            r_emp = AccessCheck(&sd, himp, 0x0001u, &gm, &ps, &ps_len, &granted, &st_emp) ? 1 : 0;
            e_emp = GetLastError();

            /* Deny 0x0001 before Allow 0x0003 */
            AddAccessDeniedAce(acl, ACL_REVISION, 0x0001u, sid);
            AddAccessAllowedAce(acl, ACL_REVISION, 0x0003u, sid);
            SetLastError(S128_SENTINEL); ps_len = sizeof ps;
            r_dba = AccessCheck(&sd, himp, 0x0001u, &gm, &ps, &ps_len, &granted, &st_dba) ? 1 : 0;
            e_dba = GetLastError();

            /* MAXIMUM_ALLOWED should grant 0x0002 (0x0001 denied) */
            ps_len = sizeof ps;
            r_max = AccessCheck(&sd, himp, MAXIMUM_ALLOWED, &gm, &ps, &ps_len, &g_max, &st_max) ? 1 : 0;

            /* DesiredAccess == 0 */
            ps_len = sizeof ps;
            r_z = AccessCheck(&sd, himp, 0, &gm, &ps, &ps_len, &granted, &st_z) ? 1 : 0;
        }
        if (himp) CloseHandle(himp);
        if (hproc) CloseHandle(hproc);
        if (sid) FreeSid(sid);
        g_ret = 1; g_err = 0;
        ROW("mgm=%lX noown=%d/%lu pri=%d/%lu emp=%d/%d/%lu dba=%d/%d/%lu max=%d/%d/%lX z=%d/%d",
            (unsigned long)mask, r_noown, (unsigned long)e_noown, r_pri, (unsigned long)e_pri,
            r_emp, st_emp ? 1 : 0, (unsigned long)e_emp,
            r_dba, st_dba ? 1 : 0, (unsigned long)e_dba,
            r_max, st_max ? 1 : 0, (unsigned long)g_max,
            r_z, st_z ? 1 : 0);
    }
}

/* ============================================================================
 * GROUP 2: NT / RTL / Kernel32 Path / Volume / Env / Sync (S128-WO-12..24)
 * ============================================================================ */

static volatile LONG g_tq_fired = 0;
static HANDLE g_tq_ev = NULL;
static void CALLBACK s128_tq_cb(PVOID param, BOOLEAN timed)
{
    (void)param;
    InterlockedExchange(&g_tq_fired, timed ? 2 : 1);
    if (g_tq_ev) SetEvent(g_tq_ev);
}

static volatile LONG g_rw_fired = 0;
static HANDLE g_rw_ev = NULL;
static void CALLBACK s128_rw_cb(PVOID param, BOOLEAN timed)
{
    (void)param;
    InterlockedExchange(&g_rw_fired, timed ? 2 : 1);
    if (g_rw_ev) SetEvent(g_rw_ev);
}

static void grp_wo_nt_k32(int arg)
{
    (void)arg;

    /* S128-WO-12: RtlInitUnicodeStringEx >65534 bytes (STATUS_NAME_TOO_LONG) + RtlInitAnsiStringEx */
    if (CASE("S128-WO-12.nt_rtl_init_ustr_ex_limits")) {
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } AStr;
        typedef NTS (WINAPI *fn_iuex)(UStr *, PCWSTR);
        typedef NTS (WINAPI *fn_iaex)(AStr *, const char *);
        fn_iuex iuex = g_nt ? (fn_iuex)GET(g_nt, "RtlInitUnicodeStringEx") : NULL;
        fn_iaex iaex = g_nt ? (fn_iaex)GET(g_nt, "RtlInitAnsiStringEx") : NULL;
        NTS sn = -1, se = -1, s32766 = -1, s32767 = -1, s32768 = -1, sa_ok = -1, sa_ovf = -1;
        USHORT l32766 = 0, m32766 = 0, l32767 = 0, m32767 = 0;
        if (iuex && iaex) {
            UStr u;
            AStr a;
            WCHAR *wb = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 32772 * sizeof(WCHAR));
            char *ab = (char *)HeapAlloc(GetProcessHeap(), 0, 65540);
            if (wb && ab) {
                int i;
                for (i = 0; i < 32770; i++) wb[i] = L'A';
                for (i = 0; i < 65538; i++) ab[i] = 'a';

                sn = iuex(&u, NULL);
                se = iuex(&u, L"");

                wb[32766] = 0;
                s32766 = iuex(&u, wb); l32766 = u.Length; m32766 = u.MaximumLength;
                wb[32766] = L'A'; wb[32767] = 0;
                s32767 = iuex(&u, wb); l32767 = u.Length; m32767 = u.MaximumLength;
                wb[32767] = L'A'; wb[32768] = 0;
                s32768 = iuex(&u, wb);

                ab[65534] = 0; sa_ok = iaex(&a, ab);
                ab[65534] = 'a'; ab[65535] = 0; sa_ovf = iaex(&a, ab);
            }
            if (wb) HeapFree(GetProcessHeap(), 0, wb);
            if (ab) HeapFree(GetProcessHeap(), 0, ab);
        }
        g_ret = 1; g_err = 0;
        ROW("n=%08lX e=%08lX u66=%08lX:%u/%u u67=%08lX:%u/%u u68=%08lX a=%08lX/%08lX",
            (unsigned long)sn, (unsigned long)se,
            (unsigned long)s32766, (unsigned)l32766, (unsigned)m32766,
            (unsigned long)s32767, (unsigned)l32767, (unsigned)m32767,
            (unsigned long)s32768, (unsigned long)sa_ok, (unsigned long)sa_ovf);
    }

    /* S128-WO-13: RtlDosPathNameToNtPathName_U_WithStatus trailing dots/spaces/UNC/device/verbatim/CON */
    if (CASE("S128-WO-13.nt_rtl_dos_to_nt_pathname")) {
        typedef NTS (WINAPI *fn_d2n)(PCWSTR, UStr *, PWSTR *, void *);
        typedef void (WINAPI *fn_free)(UStr *);
        fn_d2n d2n = g_nt ? (fn_d2n)GET(g_nt, "RtlDosPathNameToNtPathName_U_WithStatus") : NULL;
        fn_free fu = g_nt ? (fn_free)GET(g_nt, "RtlFreeUnicodeString") : NULL;
        const WCHAR *in[] = {
            L"C:\\foo\\bar.   ",
            L"C:\\foo\\bar\\",
            L"\\\\srv\\shr\\f.txt",
            L"\\\\.\\PhysicalDrive0",
            L"\\\\?\\C:\\foo\\bar. ",
            L"",
            L"CON"
        };
        char out[7][48];
        NTS st[7];
        int fp[7];
        int i;
        for (i = 0; i < 7; i++) { out[i][0] = 0; st[i] = -1; fp[i] = -1; }
        if (d2n && fu) {
            for (i = 0; i < 7; i++) {
                UStr nt = { 0, 0, NULL };
                PWSTR part = NULL;
                st[i] = d2n(in[i], &nt, &part, NULL);
                if (st[i] == 0 && nt.Buffer) {
                    int nch = nt.Length / 2;
                    int j;
                    for (j = 0; j < nch && j < 44; j++) {
                        WCHAR c = nt.Buffer[j];
                        out[i][j] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
                    }
                    out[i][j] = 0;
                    fp[i] = (part != NULL) ? 1 : 0;
                    fu(&nt);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("dot=%08lX:%s/%d sl=%08lX:%s/%d unc=%08lX:%s/%d dev=%08lX:%s/%d v=%08lX:%s/%d emp=%08lX con=%08lX:%s/%d",
            (unsigned long)st[0], out[0], fp[0],
            (unsigned long)st[1], out[1], fp[1],
            (unsigned long)st[2], out[2], fp[2],
            (unsigned long)st[3], out[3], fp[3],
            (unsigned long)st[4], out[4], fp[4],
            (unsigned long)st[5],
            (unsigned long)st[6], out[6], fp[6]);
    }

    /* S128-WO-14: RtlCompareUnicodeString / RtlEqualUnicodeString / RtlPrefixUnicodeString case-fold & embedded NUL */
    if (CASE("S128-WO-14.nt_rtl_compare_prefix_equal_ustr")) {
        typedef LONG (WINAPI *fn_cmp)(const UStr *, const UStr *, BOOLEAN);
        typedef BOOLEAN (WINAPI *fn_eq)(const UStr *, const UStr *, BOOLEAN);
        typedef BOOLEAN (WINAPI *fn_pre)(const UStr *, const UStr *, BOOLEAN);
        fn_cmp cmp = g_nt ? (fn_cmp)GET(g_nt, "RtlCompareUnicodeString") : NULL;
        fn_eq  eq  = g_nt ? (fn_eq)GET(g_nt, "RtlEqualUnicodeString") : NULL;
        fn_pre pre = g_nt ? (fn_pre)GET(g_nt, "RtlPrefixUnicodeString") : NULL;
        int c_lat = -9, e_lat = -1, c_ss = -9, e_grk = -1, c_nul = -9, p_ci = -1, p_cs = -1, p_long = -1, p_emp = -1;
        if (cmp && eq && pre) {
            WCHAR w_el[2] = { 0x00E9, 0 }, w_eu[2] = { 0x00C9, 0 };
            WCHAR w_ss1[2] = { 0x00DF, 0 }, w_ss2[3] = { 'S', 'S', 0 };
            WCHAR w_g1[2] = { 0x03C3, 0 }, w_g2[2] = { 0x03A3, 0 }; /* sigma vs SIGMA */
            WCHAR w_n1[4] = { 'a', 0, 'b', 0 }, w_n2[4] = { 'a', 0, 'c', 0 };
            WCHAR w_pre[4] = { 'A', 'b', 'c', 0 }, w_tgt[6] = { 'a', 'B', 'c', 'D', 'e', 0 }, w_empty[1] = { 0 };
            UStr u_el = { 2, 4, w_el }, u_eu = { 2, 4, w_eu };
            UStr u_ss1 = { 2, 4, w_ss1 }, u_ss2 = { 4, 6, w_ss2 };
            UStr u_g1 = { 2, 4, w_g1 }, u_g2 = { 2, 4, w_g2 };
            UStr u_n1 = { 6, 8, w_n1 }, u_n2 = { 6, 8, w_n2 };
            UStr u_pre = { 6, 8, w_pre }, u_tgt = { 10, 12, w_tgt }, u_emp = { 0, 2, w_empty };
            LONG t;

            t = cmp(&u_el, &u_eu, TRUE); c_lat = (t > 0) - (t < 0);
            e_lat = eq(&u_el, &u_eu, TRUE) ? 1 : 0;
            t = cmp(&u_ss1, &u_ss2, TRUE); c_ss = (t > 0) - (t < 0);
            e_grk = eq(&u_g1, &u_g2, TRUE) ? 1 : 0;
            t = cmp(&u_n1, &u_n2, FALSE); c_nul = (t > 0) - (t < 0);
            p_ci   = pre(&u_pre, &u_tgt, TRUE) ? 1 : 0;
            p_cs   = pre(&u_pre, &u_tgt, FALSE) ? 1 : 0;
            p_long = pre(&u_tgt, &u_pre, TRUE) ? 1 : 0;
            p_emp  = pre(&u_emp, &u_tgt, FALSE) ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("lat=%d/%d ss=%d grk=%d nul=%d pre=%d/%d/%d/%d",
            c_lat, e_lat, c_ss, e_grk, c_nul, p_ci, p_cs, p_long, p_emp);
    }

    /* S128-WO-15: NtQuerySystemInformation undersized buffers + ReturnLength across 5 classes */
    if (CASE("S128-WO-15.nt_query_sysinfo_sizes_and_classes")) {
        typedef NTS (WINAPI *fn_qsi)(ULONG, void *, ULONG, ULONG *);
        fn_qsi qsi = g_nt ? (fn_qsi)GET(g_nt, "NtQuerySystemInformation") : NULL;
        BYTE buf[512];
        NTS s_b0 = -1, s_b4 = -1, s_bex = -1, s_p0 = -1, s_p4 = -1, s_pex = -1;
        NTS s_t0 = -1, s_ci0 = -1, s_ciok = -1;
        ULONG rl_b0 = 999, rl_b4 = 999, rl_bex = 999, rl_p0 = 999, rl_p4 = 999, rl_pex = 999, rl_t0 = 999, rl_ci0 = 999;
        if (qsi) {
            /* SystemBasicInformation(0): sizeof = 44 (x86) / 64 (x64) */
            ULONG bsz = (sizeof(void *) == 8) ? 64u : 44u;
            s_b0  = qsi(0, NULL, 0, &rl_b0);
            s_b4  = qsi(0, buf, 4, &rl_b4);
            s_bex = qsi(0, buf, bsz, &rl_bex);

            /* SystemProcessorInformation(1): sizeof = 12 */
            s_p0  = qsi(1, NULL, 0, &rl_p0);
            s_p4  = qsi(1, buf, 4, &rl_p4);
            s_pex = qsi(1, buf, 12, &rl_pex);

            /* SystemTimeOfDayInformation(3): sizeof = 48 */
            s_t0 = qsi(3, NULL, 0, &rl_t0);

            /* SystemCodeIntegrityInformation(103): { ULONG Length; ULONG Options; } */
            s_ci0 = qsi(103, NULL, 0, &rl_ci0);
            *(ULONG *)buf = 8;
            *((ULONG *)buf + 1) = 0;
            s_ciok = qsi(103, buf, 8, &rl_ci0);
        }
        g_ret = 1; g_err = 0;
        ROW("b0=%08lX/%lu b4=%08lX/%lu bex=%08lX/%lu p0=%08lX/%lu p4=%08lX/%lu pex=%08lX/%lu t0=%08lX/%lu ci=%08lX/%08lX",
            (unsigned long)s_b0, (unsigned long)rl_b0, (unsigned long)s_b4, (unsigned long)rl_b4,
            (unsigned long)s_bex, (unsigned long)rl_bex,
            (unsigned long)s_p0, (unsigned long)rl_p0, (unsigned long)s_p4, (unsigned long)rl_p4,
            (unsigned long)s_pex, (unsigned long)rl_pex,
            (unsigned long)s_t0, (unsigned long)rl_t0,
            (unsigned long)s_ci0, (unsigned long)s_ciok);
    }

    /* S128-WO-16: RtlDetermineDosPathNameType_U all 7 types + RtlGetFullPathName_U undersized */
    if (CASE("S128-WO-16.nt_rtl_path_type_and_full_name")) {
        typedef ULONG (WINAPI *fn_pt)(PCWSTR);
        typedef ULONG (WINAPI *fn_fp)(PCWSTR, ULONG, PWSTR, PWSTR *);
        fn_pt pt = g_nt ? (fn_pt)GET(g_nt, "RtlDetermineDosPathNameType_U") : NULL;
        fn_fp fp = g_nt ? (fn_fp)GET(g_nt, "RtlGetFullPathName_U") : NULL;
        ULONG t_unc = 99, t_da = 99, t_dr = 99, t_rt = 99, t_rel = 99, t_ld = 99, t_rld = 99;
        ULONG r_sm = 0, r_ok = 0;
        int fp_file = -1, fp_dir = -1;
        if (pt && fp) {
            WCHAR out[MAX_PATH];
            PWSTR part = NULL;
            t_unc = pt(L"\\\\srv\\share");
            t_da  = pt(L"C:\\dir\\file");
            t_dr  = pt(L"C:rel");
            t_rt  = pt(L"\\rooted");
            t_rel = pt(L"rel\\path");
            t_ld  = pt(L"\\\\.\\COM1");
            t_rld = pt(L"\\\\.");

            r_sm = fp(L"C:\\alpha\\beta.txt", 8, out, &part);
            r_ok = fp(L"C:\\alpha\\beta.txt", sizeof out, out, &part);
            fp_file = (part && wcscmp(part, L"beta.txt") == 0);
            part = (PWSTR)(ULONG_PTR)1;
            fp(L"C:\\alpha\\", sizeof out, out, &part);
            fp_dir = (part == NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("t=%lu,%lu,%lu,%lu,%lu,%lu,%lu fp=%lu/%lu/%d/%d",
            (unsigned long)t_unc, (unsigned long)t_da, (unsigned long)t_dr,
            (unsigned long)t_rt, (unsigned long)t_rel, (unsigned long)t_ld, (unsigned long)t_rld,
            (unsigned long)r_sm, (unsigned long)r_ok, fp_file, fp_dir);
    }

    /* S128-WO-17: GetDiskFreeSpaceExW on file vs dir vs trailing slash vs C: vs NULL vs all-NULL out */
    if (CASE("S128-WO-17.k32_disk_free_space_ex_paths")) {
        WCHAR fpath[MAX_PATH], dpath[MAX_PATH], dslash[MAX_PATH], miss[MAX_PATH];
        ULARGE_INTEGER a, t, f;
        int r_nul, r_root, r_drv, r_dir, r_dsl, r_file, r_miss, r_emp, r_nout;
        DWORD e_drv, e_file, e_miss, e_emp;

        path_in(fpath, L"s128_df_file.txt");
        write_all_file(fpath, "x", 1);
        path_in(dpath, L"s128_df_dir");
        CreateDirectoryW(dpath, NULL);
        _snwprintf(dslash, MAX_PATH, L"%ls\\", dpath); dslash[MAX_PATH - 1] = 0;
        path_in(miss, L"s128_df_missing");

        r_nul  = GetDiskFreeSpaceExW(NULL, &a, &t, &f) ? 1 : 0;
        r_root = GetDiskFreeSpaceExW(L"C:\\", &a, &t, &f) ? 1 : 0;
        SetLastError(S128_SENTINEL); r_drv  = GetDiskFreeSpaceExW(L"C:", &a, &t, &f) ? 1 : 0; e_drv = GetLastError();
        r_dir  = GetDiskFreeSpaceExW(dpath, &a, &t, &f) ? 1 : 0;
        r_dsl  = GetDiskFreeSpaceExW(dslash, &a, &t, &f) ? 1 : 0;
        SetLastError(S128_SENTINEL); r_file = GetDiskFreeSpaceExW(fpath, &a, &t, &f) ? 1 : 0; e_file = GetLastError();
        SetLastError(S128_SENTINEL); r_miss = GetDiskFreeSpaceExW(miss, &a, &t, &f) ? 1 : 0; e_miss = GetLastError();
        SetLastError(S128_SENTINEL); r_emp  = GetDiskFreeSpaceExW(L"", &a, &t, &f) ? 1 : 0; e_emp = GetLastError();
        r_nout = GetDiskFreeSpaceExW(L"C:\\", NULL, NULL, NULL) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("nul=%d root=%d drv=%d/%lu dir=%d dsl=%d file=%d/%lu miss=%d/%lu emp=%d/%lu nout=%d",
            r_nul, r_root, r_drv, (unsigned long)e_drv, r_dir, r_dsl,
            r_file, (unsigned long)e_file, r_miss, (unsigned long)e_miss,
            r_emp, (unsigned long)e_emp, r_nout);
    }

    /* S128-WO-18: GetVolumePathNameW nonexistent leaf & undersized + GetLogicalDriveStringsW/A undersized */
    if (CASE("S128-WO-18.k32_vol_path_name_and_logical_drives")) {
        WCHAR vp[64];
        char vpa[16];
        int r_nl, r_emp, r_c1, r_c3, r_c4;
        DWORD e_emp, e_c1, e_c3;
        DWORD d0, d1, d3, da0, da3, ed1, eda3;
        char nl_s[16] = "", c4_s[16] = "";

        vp[0] = 0;
        r_nl = GetVolumePathNameW(L"C:\\no_such_s128_a\\no_such_b\\leaf.txt", vp, 64) ? 1 : 0;
        w_to_ascii(vp, nl_s, sizeof nl_s);

        SetLastError(S128_SENTINEL); r_emp = GetVolumePathNameW(L"", vp, 64) ? 1 : 0; e_emp = GetLastError();
        SetLastError(S128_SENTINEL); r_c1  = GetVolumePathNameW(L"C:\\", vp, 1) ? 1 : 0; e_c1 = GetLastError();
        SetLastError(S128_SENTINEL); r_c3  = GetVolumePathNameW(L"C:\\", vp, 3) ? 1 : 0; e_c3 = GetLastError();
        vp[0] = 0;
        r_c4 = GetVolumePathNameW(L"C:\\", vp, 4) ? 1 : 0;
        w_to_ascii(vp, c4_s, sizeof c4_s);

        d0 = GetLogicalDriveStringsW(0, NULL);
        SetLastError(S128_SENTINEL); d1 = GetLogicalDriveStringsW(1, vp); ed1 = GetLastError();
        d3 = GetLogicalDriveStringsW(3, vp);
        da0 = GetLogicalDriveStringsA(0, NULL);
        SetLastError(S128_SENTINEL); da3 = GetLogicalDriveStringsA(3, vpa); eda3 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("nl=%d/%s emp=%d/%lu c1=%d/%lu c3=%d/%lu c4=%d/%s lds=%d/%d/%lu/%d ldsa=%d/%d/%lu",
            r_nl, nl_s, r_emp, (unsigned long)e_emp,
            r_c1, (unsigned long)e_c1, r_c3, (unsigned long)e_c3, r_c4, c4_s,
            d0 > 0 && (d0 % 4) == 1, d1 == d0, (unsigned long)ed1, d3 == d0,
            da0 == d0, da3 == da0, (unsigned long)eda3);
    }

    /* S128-WO-19: QueryDosDeviceW NULL vs C: vs C:\ vs "" vs missing with ucchMax=0/4 */
    if (CASE("S128-WO-19.k32_query_dos_device_edges")) {
        WCHAR buf[256];
        DWORD r_c0, e_c0, r_c4, e_c4, r_cok, r_csl, e_csl, r_mis, e_mis, r_emp, e_emp, r_n0, e_n0, r_n4, e_n4;

        SetLastError(S128_SENTINEL); r_c0  = QueryDosDeviceW(L"C:", buf, 0); e_c0 = GetLastError();
        SetLastError(S128_SENTINEL); r_c4  = QueryDosDeviceW(L"C:", buf, 4); e_c4 = GetLastError();
        r_cok = QueryDosDeviceW(L"C:", buf, 256);
        SetLastError(S128_SENTINEL); r_csl = QueryDosDeviceW(L"C:\\", buf, 256); e_csl = GetLastError();
        SetLastError(S128_SENTINEL); r_mis = QueryDosDeviceW(L"NoSuchDev_S128", buf, 256); e_mis = GetLastError();
        SetLastError(S128_SENTINEL); r_emp = QueryDosDeviceW(L"", buf, 256); e_emp = GetLastError();
        SetLastError(S128_SENTINEL); r_n0  = QueryDosDeviceW(NULL, buf, 0); e_n0 = GetLastError();
        SetLastError(S128_SENTINEL); r_n4  = QueryDosDeviceW(NULL, buf, 4); e_n4 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("c0=%lu/%lu c4=%lu/%lu cok=%d csl=%lu/%lu mis=%lu/%lu emp=%lu/%lu n0=%lu/%lu n4=%lu/%lu",
            (unsigned long)r_c0, (unsigned long)e_c0,
            (unsigned long)r_c4, (unsigned long)e_c4, r_cok > 2,
            (unsigned long)r_csl, (unsigned long)e_csl,
            (unsigned long)r_mis, (unsigned long)e_mis,
            (unsigned long)r_emp, (unsigned long)e_emp,
            (unsigned long)r_n0, (unsigned long)e_n0,
            (unsigned long)r_n4, (unsigned long)e_n4);
    }

    /* S128-WO-20: CreateTimerQueueTimer / ChangeTimerQueueTimer / DeleteTimerQueueTimer(INVALID_HANDLE_VALUE) */
    if (CASE("S128-WO-20.k32_timer_queue_timer_edges")) {
        HANDLE hq = CreateTimerQueue();
        HANDLE ht = NULL;
        int cr = 0, wf = 0, chg_after = -1, del_inv = -1, del_null = -1, del_q = 0;
        DWORD e_del_null = 0, e_chg = 0;
        LONG fired = 0;

        g_tq_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_tq_fired = 0;
        if (hq && g_tq_ev) {
            cr = CreateTimerQueueTimer(&ht, hq, s128_tq_cb, NULL, 0, 0, WT_EXECUTEONLYONCE) ? 1 : 0;
            if (cr && ht) {
                wf = (WaitForSingleObject(g_tq_ev, 2000) == WAIT_OBJECT_0);
                fired = g_tq_fired;
                SetLastError(S128_SENTINEL);
                chg_after = ChangeTimerQueueTimer(hq, ht, 50, 0) ? 1 : 0;
                e_chg = GetLastError();
                del_inv = DeleteTimerQueueTimer(hq, ht, INVALID_HANDLE_VALUE) ? 1 : 0;
            }
            SetLastError(S128_SENTINEL);
            del_null = DeleteTimerQueueTimer(hq, NULL, INVALID_HANDLE_VALUE) ? 1 : 0;
            e_del_null = GetLastError();
            del_q = DeleteTimerQueueEx(hq, INVALID_HANDLE_VALUE) ? 1 : 0;
        }
        if (g_tq_ev) { CloseHandle(g_tq_ev); g_tq_ev = NULL; }
        g_ret = 1; g_err = 0;
        ROW("cr=%d wf=%d fire=%ld chg=%d/%lu dinv=%d dnul=%d/%lu dq=%d",
            cr, wf, (long)fired, chg_after, (unsigned long)e_chg,
            del_inv, del_null, (unsigned long)e_del_null, del_q);
    }

    /* S128-WO-21: RegisterWaitForSingleObject WT_EXECUTEONLYONCE signaled vs timeout vs invalid handle */
    if (CASE("S128-WO-21.k32_register_wait_single_obj")) {
        HANDLE ev_sig = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE ev_unsig = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hw1 = NULL, hw2 = NULL, hw3 = NULL;
        int r1 = 0, wf1 = 0, u1 = 0, r2 = 0, wf2 = 0, u2 = 0, r3 = -1;
        LONG f1 = 0, f2 = 0;
        DWORD e3 = 0;

        g_rw_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ev_sig && ev_unsig && g_rw_ev) {
            g_rw_fired = 0;
            r1 = RegisterWaitForSingleObject(&hw1, ev_sig, s128_rw_cb, NULL, 2000, WT_EXECUTEONLYONCE) ? 1 : 0;
            if (r1 && hw1) {
                wf1 = (WaitForSingleObject(g_rw_ev, 2000) == WAIT_OBJECT_0);
                f1 = g_rw_fired; /* expect 1 (TimerOrWaitFired == FALSE) */
                u1 = UnregisterWaitEx(hw1, INVALID_HANDLE_VALUE) ? 1 : 0;
            }
            g_rw_fired = 0;
            r2 = RegisterWaitForSingleObject(&hw2, ev_unsig, s128_rw_cb, NULL, 15, WT_EXECUTEONLYONCE) ? 1 : 0;
            if (r2 && hw2) {
                wf2 = (WaitForSingleObject(g_rw_ev, 2000) == WAIT_OBJECT_0);
                f2 = g_rw_fired; /* expect 2 (TimerOrWaitFired == TRUE) */
                u2 = UnregisterWaitEx(hw2, INVALID_HANDLE_VALUE) ? 1 : 0;
            }
            SetLastError(S128_SENTINEL);
            r3 = RegisterWaitForSingleObject(&hw3, INVALID_HANDLE_VALUE, s128_rw_cb, NULL, 10, WT_EXECUTEONLYONCE) ? 1 : 0;
            e3 = GetLastError();
            if (r3 && hw3) UnregisterWaitEx(hw3, INVALID_HANDLE_VALUE);
        }
        if (g_rw_ev) { CloseHandle(g_rw_ev); g_rw_ev = NULL; }
        if (ev_sig) CloseHandle(ev_sig);
        if (ev_unsig) CloseHandle(ev_unsig);
        g_ret = 1; g_err = 0;
        ROW("sig=%d/%d/%ld/%d tmo=%d/%d/%ld/%d inv=%d/%lu",
            r1, wf1, (long)f1, u1, r2, wf2, (long)f2, u2, r3, (unsigned long)e3);
    }

    /* S128-WO-22: SetEnvironmentVariableW ""/"A=B", GetEnvironmentVariableW nSize=0/exact/exact+1, Expand unclosed */
    if (CASE("S128-WO-22.k32_env_expand_and_set_edges")) {
        WCHAR buf[32];
        int s_emp, s_eq, s_ok;
        DWORD e_emp, e_eq, g0, g0b, g4, g5, ex_unc, ex_pp, ex_z;
        char u_str[32] = "", p_str[16] = "";

        SetLastError(S128_SENTINEL); s_emp = SetEnvironmentVariableW(L"", L"v") ? 1 : 0; e_emp = GetLastError();
        SetLastError(S128_SENTINEL); s_eq  = SetEnvironmentVariableW(L"A=B", L"v") ? 1 : 0; e_eq = GetLastError();
        s_ok = SetEnvironmentVariableW(L"S128_ENV_K", L"1234") ? 1 : 0;
        g0  = GetEnvironmentVariableW(L"S128_ENV_K", NULL, 0);
        g0b = GetEnvironmentVariableW(L"S128_ENV_K", buf, 0);
        g4  = GetEnvironmentVariableW(L"S128_ENV_K", buf, 4);
        g5  = GetEnvironmentVariableW(L"S128_ENV_K", buf, 5);

        buf[0] = 0;
        ex_unc = ExpandEnvironmentStringsW(L"x%S128_ENV_K", buf, 32);
        w_to_ascii(buf, u_str, sizeof u_str);
        buf[0] = 0;
        ex_pp = ExpandEnvironmentStringsW(L"a%%b", buf, 32);
        w_to_ascii(buf, p_str, sizeof p_str);
        ex_z = ExpandEnvironmentStringsW(L"%S128_ENV_K%", NULL, 0);
        SetEnvironmentVariableW(L"S128_ENV_K", NULL);

        g_ret = 1; g_err = 0;
        ROW("set=%d/%lu,%d/%lu,%d get=%lu/%lu/%lu/%lu exp=%lu:%s,%lu:%s,%lu",
            s_emp, (unsigned long)e_emp, s_eq, (unsigned long)e_eq, s_ok,
            (unsigned long)g0, (unsigned long)g0b, (unsigned long)g4, (unsigned long)g5,
            (unsigned long)ex_unc, u_str, (unsigned long)ex_pp, p_str, (unsigned long)ex_z);
    }

    /* S128-WO-23: Named Event dup keeps original attrs, ReleaseSemaphore overflow/0, ReleaseMutex unowned, OpenEventW(0) */
    if (CASE("S128-WO-23.k32_mutex_sem_event_open_dups")) {
        WCHAR ename[64];
        HANDLE e1, e2, e0, hs, hm;
        DWORD err_e2, err_e0, err_s0, err_sov, err_mun;
        LONG prev = -1;
        int w_e2, r_s0, r_sov, r_mun;

        _snwprintf(ename, 64, L"Local\\s128_ev_%lu", (unsigned long)GetCurrentProcessId());
        e1 = CreateEventW(NULL, TRUE, FALSE, ename);
        SetLastError(S128_SENTINEL);
        e2 = CreateEventW(NULL, FALSE, TRUE, ename);
        err_e2 = GetLastError();
        w_e2 = e2 ? (WaitForSingleObject(e2, 0) == WAIT_TIMEOUT ? 1 : 0) : -1; /* must stay unsignaled! */

        SetLastError(S128_SENTINEL);
        e0 = OpenEventW(0, FALSE, ename);
        err_e0 = GetLastError();

        hs = CreateSemaphoreW(NULL, 1, 2, NULL);
        SetLastError(S128_SENTINEL); r_s0  = ReleaseSemaphore(hs, 0, &prev) ? 1 : 0; err_s0 = GetLastError();
        SetLastError(S128_SENTINEL); r_sov = ReleaseSemaphore(hs, 2, &prev) ? 1 : 0; err_sov = GetLastError();

        hm = CreateMutexW(NULL, FALSE, NULL);
        SetLastError(S128_SENTINEL); r_mun = ReleaseMutex(hm) ? 1 : 0; err_mun = GetLastError();

        if (e0) CloseHandle(e0);
        if (e2) CloseHandle(e2);
        if (e1) CloseHandle(e1);
        if (hs) CloseHandle(hs);
        if (hm) CloseHandle(hm);
        g_ret = 1; g_err = 0;
        ROW("dup=%d/%lu/%d oe0=%d/%lu sem0=%d/%lu semov=%d/%lu mun=%d/%lu",
            e2 != NULL, (unsigned long)err_e2, w_e2,
            e0 != NULL, (unsigned long)err_e0,
            r_s0, (unsigned long)err_s0, r_sov, (unsigned long)err_sov,
            r_mun, (unsigned long)err_mun);
    }

    /* S128-WO-24: RtlHashUnicodeString + RtlGUIDFromString/RtlStringFromGUID + RtlTimeFieldsToTime */
    if (CASE("S128-WO-24.nt_rtl_hash_guid_time_helpers")) {
        typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TF;
        typedef NTS (WINAPI *fn_hash)(const UStr *, BOOLEAN, ULONG, ULONG *);
        typedef NTS (WINAPI *fn_g2s)(const GUID *, UStr *);
        typedef NTS (WINAPI *fn_s2g)(const UStr *, GUID *);
        typedef void (WINAPI *fn_fu)(UStr *);
        typedef BOOLEAN (WINAPI *fn_tf2t)(TF *, LARGE_INTEGER *);
        fn_hash fhash = g_nt ? (fn_hash)GET(g_nt, "RtlHashUnicodeString") : NULL;
        fn_g2s  fg2s  = g_nt ? (fn_g2s)GET(g_nt, "RtlStringFromGUID") : NULL;
        fn_s2g  fs2g  = g_nt ? (fn_s2g)GET(g_nt, "RtlGUIDFromString") : NULL;
        fn_fu   ffu   = g_nt ? (fn_fu)GET(g_nt, "RtlFreeUnicodeString") : NULL;
        fn_tf2t ftf   = g_nt ? (fn_tf2t)GET(g_nt, "RtlTimeFieldsToTime") : NULL;
        NTS sh0 = -1, sh1 = -1, shbad = -1, sg_ok = -1, sg_nob = -1, s_g2s = -1;
        ULONG h1 = 0, h2 = 0;
        int g_eq = 0, tf_leap = -1, tf_noleap = -1, tf_m13 = -1;
        if (fhash && fg2s && fs2g && ffu && ftf) {
            WCHAR wa[] = L"Hello", wb[] = L"HELLO";
            UStr ua = { 10, 12, wa }, ub = { 10, 12, wb };
            WCHAR wg_ok[] = L"{12345678-1234-5678-9ABC-DEF012345678}";
            WCHAR wg_nb[] = L"12345678-1234-5678-9ABC-DEF012345678";
            UStr ug_ok = { 76, 78, wg_ok }, ug_nb = { 72, 74, wg_nb }, uout = { 0, 0, NULL };
            GUID g1, g2;
            TF tf;
            LARGE_INTEGER li;

            sh0   = fhash(&ua, TRUE, 0 /* HASH_STRING_ALGORITHM_DEFAULT */, &h1);
            sh1   = fhash(&ub, TRUE, 0, &h2);
            shbad = fhash(&ua, TRUE, 99, &h2);

            memset(&g1, 0, sizeof g1); memset(&g2, 0, sizeof g2);
            sg_ok  = fs2g(&ug_ok, &g1);
            sg_nob = fs2g(&ug_nb, &g2);
            s_g2s  = fg2s(&g1, &uout);
            if (s_g2s == 0 && uout.Buffer) {
                g_eq = (uout.Length == 76 && _wcsicmp(uout.Buffer, wg_ok) == 0);
                ffu(&uout);
            }
            memset(&tf, 0, sizeof tf); tf.Year = 2024; tf.Month = 2; tf.Day = 29;
            tf_leap = ftf(&tf, &li) ? 1 : 0;
            tf.Year = 2023;
            tf_noleap = ftf(&tf, &li) ? 1 : 0;
            tf.Year = 2024; tf.Month = 13; tf.Day = 1;
            tf_m13 = ftf(&tf, &li) ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("h=%08lX/%08lX/%d/%08lX g=%08lX/%08lX/%08lX/%d tf=%d/%d/%d",
            (unsigned long)sh0, (unsigned long)sh1, h1 == h2 && h1 != 0, (unsigned long)shbad,
            (unsigned long)sg_ok, (unsigned long)sg_nob, (unsigned long)s_g2s, g_eq,
            tf_leap, tf_noleap, tf_m13);
    }
}

/* ============================================================================
 * GROUP 3: User32 Dialog / Menu / Scroll / Rect / Paint / Hook (S128-WO-25..35)
 * ============================================================================ */

static LRESULT CALLBACK s128_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static BOOL CALLBACK s128_enum_stop(HWND hw, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)hw;
    (*cnt)++;
    return FALSE;
}

static void grp_wo_user32(int arg)
{
    WNDCLASSW wc;
    HWND host;
    (void)arg;

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S128HostCls";
    RegisterClassW(&wc);
    host = CreateWindowExW(0, L"S128HostCls", L"Host", WS_POPUP, 100, 200, 200, 200, NULL, NULL, wc.hInstance, NULL);

    /* S128-WO-25: SetDlgItemInt & GetDlgItemInt signed/unsigned boundaries & formatting */
    if (CASE("S128-WO-25.u32_dlgitem_int_overflow_whitespace")) {
        HWND ed = CreateWindowExW(0, L"EDIT", L"", WS_CHILD, 0, 0, 80, 20, host, (HMENU)(ULONG_PTR)101, wc.hInstance, NULL);
        WCHAR txt[32];
        char s_neg[20] = "", u_neg[20] = "";
        BOOL t1 = 9, t2 = 9, t3 = 9, t4 = 9, t5 = 9, t6 = 9;
        UINT v1, v2, v3, v4, v5, v6;

        SetDlgItemInt(host, 101, (UINT)-42, TRUE);
        txt[0] = 0; GetWindowTextW(ed, txt, 32); w_to_ascii(txt, s_neg, sizeof s_neg);
        SetDlgItemInt(host, 101, (UINT)-42, FALSE);
        txt[0] = 0; GetWindowTextW(ed, txt, 32); w_to_ascii(txt, u_neg, sizeof u_neg);

        SetWindowTextW(ed, L"2147483647");  v1 = GetDlgItemInt(host, 101, &t1, TRUE);
        SetWindowTextW(ed, L"2147483648");  v2 = GetDlgItemInt(host, 101, &t2, TRUE);
        SetWindowTextW(ed, L"-2147483648"); v3 = GetDlgItemInt(host, 101, &t3, TRUE);
        SetWindowTextW(ed, L"-2147483649"); v4 = GetDlgItemInt(host, 101, &t4, TRUE);
        SetWindowTextW(ed, L"4294967295");  v5 = GetDlgItemInt(host, 101, &t5, FALSE);
        SetWindowTextW(ed, L"4294967296");  v6 = GetDlgItemInt(host, 101, &t6, FALSE);

        DestroyWindow(ed);
        g_ret = 1; g_err = 0;
        ROW("fmt=%s/%s max=%d/%lu ovs=%d/%lu min=%d/%lX ovm=%d/%lu umax=%d/%lX ovu=%d/%lu",
            s_neg, u_neg,
            t1 ? 1 : 0, (unsigned long)v1,
            t2 ? 1 : 0, (unsigned long)v2,
            t3 ? 1 : 0, (unsigned long)v3,
            t4 ? 1 : 0, (unsigned long)v4,
            t5 ? 1 : 0, (unsigned long)v5,
            t6 ? 1 : 0, (unsigned long)v6);
    }

    /* S128-WO-26: CheckDlgButton / IsDlgButtonChecked 3-state & CheckRadioButton */
    if (CASE("S128-WO-26.u32_check_dlg_button_3state_radio")) {
        HWND b3 = CreateWindowExW(0, L"BUTTON", L"3", WS_CHILD | BS_AUTO3STATE, 0, 0, 40, 20, host, (HMENU)(ULONG_PTR)201, wc.hInstance, NULL);
        HWND r1 = CreateWindowExW(0, L"BUTTON", L"r1", WS_CHILD | BS_RADIOBUTTON, 0, 20, 40, 20, host, (HMENU)(ULONG_PTR)202, wc.hInstance, NULL);
        HWND r2 = CreateWindowExW(0, L"BUTTON", L"r2", WS_CHILD | BS_RADIOBUTTON, 0, 40, 40, 20, host, (HMENU)(ULONG_PTR)203, wc.hInstance, NULL);
        HWND r3 = CreateWindowExW(0, L"BUTTON", L"r3", WS_CHILD | BS_RADIOBUTTON, 0, 60, 40, 20, host, (HMENU)(ULONG_PTR)204, wc.hInstance, NULL);
        int c_ind, c_mis, crb;
        DWORD e_mis;
        UINT q_ind, q_mis, qr1, qr2, qr3;

        c_ind = CheckDlgButton(host, 201, BST_INDETERMINATE) ? 1 : 0;
        q_ind = IsDlgButtonChecked(host, 201);
        SetLastError(S128_SENTINEL);
        c_mis = CheckDlgButton(host, 999, BST_CHECKED) ? 1 : 0;
        e_mis = GetLastError();
        q_mis = IsDlgButtonChecked(host, 999);

        CheckDlgButton(host, 202, BST_CHECKED);
        crb = CheckRadioButton(host, 202, 204, 203) ? 1 : 0;
        qr1 = IsDlgButtonChecked(host, 202);
        qr2 = IsDlgButtonChecked(host, 203);
        qr3 = IsDlgButtonChecked(host, 204);

        DestroyWindow(b3); DestroyWindow(r1); DestroyWindow(r2); DestroyWindow(r3);
        g_ret = 1; g_err = 0;
        ROW("ind=%d/%u mis=%d/%lu/%u rad=%d:%u,%u,%u",
            c_ind, q_ind, c_mis, (unsigned long)e_mis, q_mis, crb, qr1, qr2, qr3);
    }

    /* S128-WO-27: GetMenuItemCount + GetMenuItemInfoW MIIM_STRING 2-pass cch=0 & truncation & separator */
    if (CASE("S128-WO-27.u32_menu_2pass_miim_string_count")) {
        HMENU hm = CreatePopupMenu();
        MENUITEMINFOW mii;
        WCHAR buf[16];
        int cnt_nul, cnt_0, cnt_2, g_p1, g_p2, g_tr, g_sep, g_oob;
        DWORD e_nul, e_oob;
        UINT cch1, cch2, cch_tr, cch_sep;
        char s_ok[16] = "", s_tr[16] = "";

        SetLastError(S128_SENTINEL); cnt_nul = GetMenuItemCount(NULL); e_nul = GetLastError();
        cnt_0 = GetMenuItemCount(hm);
        AppendMenuW(hm, MF_STRING, 10, L"AlphaBeta");
        AppendMenuW(hm, MF_SEPARATOR, 0, NULL);
        cnt_2 = GetMenuItemCount(hm);

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii; mii.fMask = MIIM_STRING;
        mii.dwTypeData = NULL; mii.cch = 0;
        g_p1 = GetMenuItemInfoW(hm, 0, TRUE, &mii) ? 1 : 0;
        cch1 = mii.cch;

        mii.dwTypeData = buf; mii.cch = 16; buf[0] = 0;
        g_p2 = GetMenuItemInfoW(hm, 0, TRUE, &mii) ? 1 : 0;
        cch2 = mii.cch;
        w_to_ascii(buf, s_ok, sizeof s_ok);

        mii.dwTypeData = buf; mii.cch = 4; buf[0] = 0;
        g_tr = GetMenuItemInfoW(hm, 0, TRUE, &mii) ? 1 : 0;
        cch_tr = mii.cch;
        w_to_ascii(buf, s_tr, sizeof s_tr);

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii; mii.fMask = MIIM_STRING | MIIM_FTYPE;
        mii.dwTypeData = NULL; mii.cch = 0;
        g_sep = GetMenuItemInfoW(hm, 1, TRUE, &mii) ? 1 : 0;
        cch_sep = mii.cch;

        SetLastError(S128_SENTINEL);
        g_oob = GetMenuItemInfoW(hm, 5, TRUE, &mii) ? 1 : 0;
        e_oob = GetLastError();

        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("cnt=%d/%lu,%d,%d p1=%d/%u p2=%d/%u:%s tr=%d/%u:%s sep=%d/%u/%u oob=%d/%lu",
            cnt_nul, (unsigned long)e_nul, cnt_0, cnt_2,
            g_p1, cch1, g_p2, cch2, s_ok, g_tr, cch_tr, s_tr,
            g_sep, cch_sep, (mii.fType & MFT_SEPARATOR) ? 1 : 0,
            g_oob, (unsigned long)e_oob);
    }

    /* S128-WO-28: SetScrollInfo/GetScrollInfo clamping to nMax-nPage+1, nPage=0, SetScrollPos return */
    if (CASE("S128-WO-28.u32_scrollinfo_clamp_and_trackpos")) {
        HWND sb = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_VERT, 0, 0, 16, 100, host, NULL, wc.hInstance, NULL);
        SCROLLINFO si;
        int ret_hi, ret_lo, ret_pg0, prev_sp, bad_cb;
        int p_hi, p_lo, p_pg0;

        memset(&si, 0, sizeof si); si.cbSize = sizeof si;
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 10; si.nMax = 100; si.nPage = 20; si.nPos = 95; /* clamps to 100 - 20 + 1 = 81 */
        ret_hi = SetScrollInfo(sb, SB_CTL, &si, FALSE);
        si.fMask = SIF_ALL; GetScrollInfo(sb, SB_CTL, &si); p_hi = si.nPos;

        si.fMask = SIF_POS; si.nPos = 2; /* clamps to nMin = 10 */
        ret_lo = SetScrollInfo(sb, SB_CTL, &si, FALSE);
        si.fMask = SIF_POS; GetScrollInfo(sb, SB_CTL, &si); p_lo = si.nPos;

        /* nPage = 0 -> nPos up to nMax = 100 allowed! */
        si.fMask = SIF_PAGE | SIF_POS; si.nPage = 0; si.nPos = 100;
        ret_pg0 = SetScrollInfo(sb, SB_CTL, &si, FALSE);
        si.fMask = SIF_POS; GetScrollInfo(sb, SB_CTL, &si); p_pg0 = si.nPos;

        prev_sp = SetScrollPos(sb, SB_CTL, 50, FALSE);
        si.cbSize = sizeof si - 4;
        bad_cb = GetScrollInfo(sb, SB_CTL, &si) ? 1 : 0;

        DestroyWindow(sb);
        g_ret = 1; g_err = 0;
        ROW("hi=%d/%d lo=%d/%d pg0=%d/%d sp=%d bcb=%d",
            ret_hi, p_hi, ret_lo, p_lo, ret_pg0, p_pg0, prev_sp, bad_cb);
    }

    /* S128-WO-29: SubtractRect (full/horiz/corner/alias), EqualRect two empty rects, InflateRect invert */
    if (CASE("S128-WO-29.u32_rect_subtract_offset_inflate_empty")) {
        RECT r1 = { 0, 0, 100, 100 }, r2_full = { -10, -10, 110, 110 }, r2_h = { 0, 0, 40, 100 };
        RECT r2_cor = { 50, 50, 100, 100 }, out;
        RECT e1 = { 0, 0, 0, 0 }, e2 = { 5, 5, 5, 5 }, inv = { 10, 10, 20, 20 };
        int s_full, s_h, s_cor, s_al, eq_emp, inf_inv, off_emp;

        s_full = SubtractRect(&out, &r1, &r2_full) ? 1 : 0;
        s_h    = SubtractRect(&out, &r1, &r2_h) ? 1 : 0;
        {
            RECT h_exp = out;
            int h_ok = (h_exp.left == 40 && h_exp.top == 0 && h_exp.right == 100 && h_exp.bottom == 100);
            s_h = (s_h << 1) | h_ok;
        }
        /* Corner overlap does NOT remove a full side -> returns r1 unchanged! */
        s_cor = SubtractRect(&out, &r1, &r2_cor) ? 1 : 0;
        s_cor = (s_cor << 1) | (EqualRect(&out, &r1) ? 1 : 0);

        out = r1;
        s_al = SubtractRect(&out, &out, &r2_h) ? 1 : 0;
        s_al = (s_al << 1) | (out.left == 40 && out.right == 100);

        eq_emp  = EqualRect(&e1, &e2) ? 1 : 0;
        inf_inv = InflateRect(&inv, -20, -20) ? 1 : 0; /* becomes {30,30,0,0} */
        off_emp = OffsetRect(&e1, 5, 5) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("full=%d h=%d cor=%d al=%d eqe=%d inf=%d:%ld,%ld off=%d:%ld",
            s_full, s_h, s_cor, s_al, eq_emp, inf_inv, (long)inv.left, (long)inv.right, off_emp, (long)e1.left);
    }

    /* S128-WO-30: InvalidateRect / GetUpdateRect / ValidateRect empty/NULL/partial/invalid HWND */
    if (CASE("S128-WO-30.u32_invalidate_getupdate_validate_rect")) {
        RECT rc_emp = { 10, 10, 10, 10 }, rc_a = { 10, 10, 50, 50 }, rc_out = { 0 };
        int u_init, i_emp, u_emp, i_a, u_a, u_nptr, v_all, u_after, i_bad, i_badr, v_bad, rw_bad;
        DWORD e_bad, e_badr, e_vbad, e_rwbad;

        ValidateRect(host, NULL);
        u_init = GetUpdateRect(host, &rc_out, FALSE) ? 1 : 0;
        i_emp  = InvalidateRect(host, &rc_emp, FALSE) ? 1 : 0;
        u_emp  = GetUpdateRect(host, &rc_out, FALSE) ? 1 : 0;
        i_a    = InvalidateRect(host, &rc_a, FALSE) ? 1 : 0;
        u_a    = GetUpdateRect(host, &rc_out, FALSE) ? 1 : 0;
        u_nptr = GetUpdateRect(host, NULL, FALSE) ? 1 : 0;
        v_all  = ValidateRect(host, NULL) ? 1 : 0;
        u_after = GetUpdateRect(host, &rc_out, FALSE) ? 1 : 0;
        SetLastError(S128_SENTINEL);
        i_bad  = InvalidateRect((HWND)(ULONG_PTR)0x12345u, NULL, FALSE) ? 1 : 0;
        e_bad  = GetLastError();
        SetLastError(S128_SENTINEL);
        i_badr = InvalidateRect((HWND)(ULONG_PTR)0x12345u, &rc_a, FALSE) ? 1 : 0;
        e_badr = GetLastError();
        SetLastError(S128_SENTINEL);
        v_bad  = ValidateRect((HWND)(ULONG_PTR)0x12345u, NULL) ? 1 : 0;
        e_vbad = GetLastError();
        SetLastError(S128_SENTINEL);
        rw_bad = RedrawWindow((HWND)(ULONG_PTR)0x12345u, NULL, NULL, RDW_INVALIDATE) ? 1 : 0;
        e_rwbad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("init=%d iemp=%d/%d ia=%d/%d:%ld,%ld,%ld,%ld nptr=%d val=%d/%d bad=%d/%lu badr=%d/%lu vbad=%d/%lu rwbad=%d/%lu",
            u_init, i_emp, u_emp, i_a, u_a,
            (long)rc_out.left, (long)rc_out.top, (long)rc_out.right, (long)rc_out.bottom,
            u_nptr, v_all, u_after,
            i_bad, (unsigned long)e_bad, i_badr, (unsigned long)e_badr,
            v_bad, (unsigned long)e_vbad, rw_bad, (unsigned long)e_rwbad);
    }

    /* S128-WO-31: ClientToScreen / ScreenToClient invalid HWND, NULL HWND, valid popup */
    if (CASE("S128-WO-31.u32_client_screen_invalid_hwnd")) {
        POINT p1 = { 5, 7 }, p2 = { 105, 207 }, p3 = { 1, 2 };
        int c_ok, s_ok, c_nul, c_bad, s_bad;
        DWORD e_nul, e_cbad, e_sbad;

        c_ok = ClientToScreen(host, &p1) ? 1 : 0;
        s_ok = ScreenToClient(host, &p2) ? 1 : 0;
        SetLastError(S128_SENTINEL); c_nul = ClientToScreen(NULL, &p3) ? 1 : 0; e_nul = GetLastError();
        SetLastError(S128_SENTINEL); c_bad = ClientToScreen((HWND)(ULONG_PTR)0x12345u, &p3) ? 1 : 0; e_cbad = GetLastError();
        SetLastError(S128_SENTINEL); s_bad = ScreenToClient((HWND)(ULONG_PTR)0x12345u, &p3) ? 1 : 0; e_sbad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ok=%d:%ld,%ld/%d:%ld,%ld nul=%d/%lu cbad=%d/%lu sbad=%d/%lu",
            c_ok, (long)p1.x, (long)p1.y, s_ok, (long)p2.x, (long)p2.y,
            c_nul, (unsigned long)e_nul, c_bad, (unsigned long)e_cbad, s_bad, (unsigned long)e_sbad);
    }

    /* S128-WO-32: SetWindowsHookExW invalid ids (-2, 99), WH_KEYBOARD_LL with tid, global without hMod */
    if (CASE("S128-WO-32.u32_setwindowshookex_invalid_ids")) {
        HHOOK h1, h2, h3, h4, h5, hok;
        DWORD e1, e2, e3, e4, e5, e_un;
        int u_ok = 0, u_nul;

        SetLastError(S128_SENTINEL); h1 = SetWindowsHookExW(WH_MIN - 1, s128_hook_proc, NULL, GetCurrentThreadId()); e1 = GetLastError();
        SetLastError(S128_SENTINEL); h2 = SetWindowsHookExW(99, s128_hook_proc, NULL, GetCurrentThreadId()); e2 = GetLastError();
        SetLastError(S128_SENTINEL); h3 = SetWindowsHookExW(WH_GETMESSAGE, NULL, NULL, GetCurrentThreadId()); e3 = GetLastError();
        SetLastError(S128_SENTINEL); h4 = SetWindowsHookExW(WH_KEYBOARD_LL, s128_hook_proc, wc.hInstance, GetCurrentThreadId()); e4 = GetLastError();
        SetLastError(S128_SENTINEL); h5 = SetWindowsHookExW(WH_CBT, s128_hook_proc, NULL, 0); e5 = GetLastError();

        hok = SetWindowsHookExW(WH_CALLWNDPROC, s128_hook_proc, NULL, GetCurrentThreadId());
        if (hok) u_ok = UnhookWindowsHookEx(hok) ? 1 : 0;
        SetLastError(S128_SENTINEL); u_nul = UnhookWindowsHookEx(NULL) ? 1 : 0; e_un = GetLastError();

        if (h1) UnhookWindowsHookEx(h1);
        if (h2) UnhookWindowsHookEx(h2);
        if (h3) UnhookWindowsHookEx(h3);
        if (h4) UnhookWindowsHookEx(h4);
        if (h5) UnhookWindowsHookEx(h5);
        g_ret = 1; g_err = 0;
        ROW("m1=%d/%lu i99=%d/%lu np=%d/%lu ll=%d/%lu gl=%d/%lu ok=%d/%d un=%d/%lu",
            h1 != NULL, (unsigned long)e1, h2 != NULL, (unsigned long)e2,
            h3 != NULL, (unsigned long)e3, h4 != NULL, (unsigned long)e4,
            h5 != NULL, (unsigned long)e5, hok != NULL, u_ok, u_nul, (unsigned long)e_un);
    }

    /* S128-WO-33: SetPropW/GetPropW case-insensitivity & atom + SetWindowTextW(NULL) & GetWindowTextW trunc */
    if (CASE("S128-WO-33.u32_window_prop_and_text_edges")) {
        HANDLE g1, g_at, r_ok, r_mis;
        WCHAR tb[16];
        int p_set, p_at, swt_n, t_len, t_0, t_1, t_3;
        char s3[8] = "";

        p_set = SetPropW(host, L"S128Prop", (HANDLE)(ULONG_PTR)0x42u) ? 1 : 0;
        g1 = GetPropW(host, L"s128prop"); /* case-insensitive! */
        p_at = SetPropW(host, (LPCWSTR)(ULONG_PTR)0x1234u, (HANDLE)(ULONG_PTR)0x77u) ? 1 : 0;
        g_at = GetPropW(host, (LPCWSTR)(ULONG_PTR)0x1234u);
        r_ok = RemovePropW(host, L"S128PROP");
        r_mis = RemovePropW(host, L"S128PROP");
        RemovePropW(host, (LPCWSTR)(ULONG_PTR)0x1234u);

        SetWindowTextW(host, L"HelloWorld");
        t_0 = GetWindowTextW(host, tb, 0);
        tb[0] = L'Z';
        t_1 = GetWindowTextW(host, tb, 1);
        t_3 = GetWindowTextW(host, tb, 3);
        w_to_ascii(tb, s3, sizeof s3);
        swt_n = SetWindowTextW(host, NULL) ? 1 : 0;
        t_len = GetWindowTextLengthW(host);

        g_ret = 1; g_err = 0;
        ROW("p=%d/%d/%d/%d/%d/%d txt=%d/%d/%d:%s swtn=%d/%d",
            p_set, g1 == (HANDLE)(ULONG_PTR)0x42u, p_at, g_at == (HANDLE)(ULONG_PTR)0x77u,
            r_ok == (HANDLE)(ULONG_PTR)0x42u, r_mis == NULL,
            t_0, t_1, t_3, s3, swt_n, t_len);
    }

    /* S128-WO-34: GetClassLongPtrW OOB + GetParent vs GetAncestor on owned popup vs child */
    if (CASE("S128-WO-34.u32_class_long_extra_and_parent")) {
        HWND owned = CreateWindowExW(0, L"S128HostCls", L"Own", WS_POPUP, 0, 0, 50, 50, host, NULL, wc.hInstance, NULL);
        HWND child = CreateWindowExW(0, L"S128HostCls", L"Ch", WS_CHILD, 0, 0, 50, 50, host, NULL, wc.hInstance, NULL);
        ULONG_PTR cl_neg, cl_pos;
        DWORD e_neg, e_pos;
        int op, ogp, ogr, ogro, cp, cgp, cgr;

        SetLastError(S128_SENTINEL); cl_neg = GetClassLongPtrW(host, -99); e_neg = GetLastError();
        SetLastError(S128_SENTINEL); cl_pos = GetClassLongPtrW(host, 0);   e_pos = GetLastError();

        op   = (GetParent(owned) == host);
        ogp  = (GetAncestor(owned, GA_PARENT) == GetDesktopWindow());
        ogr  = (GetAncestor(owned, GA_ROOT) == owned);
        ogro = (GetAncestor(owned, GA_ROOTOWNER) == host);

        cp  = (GetParent(child) == host);
        cgp = (GetAncestor(child, GA_PARENT) == host);
        cgr = (GetAncestor(child, GA_ROOT) == host);

        DestroyWindow(child);
        DestroyWindow(owned);
        g_ret = 1; g_err = 0;
        ROW("cl=%d/%lu,%d/%lu own=%d/%d/%d/%d ch=%d/%d/%d",
            cl_neg == 0, (unsigned long)e_neg, cl_pos == 0, (unsigned long)e_pos,
            op, ogp, ogr, ogro, cp, cgp, cgr);
    }

    /* S128-WO-35: EnumChildWindows stop-early + clipboard not-open + RegisterClipboardFormatW("") */
    if (CASE("S128-WO-35.u32_enum_child_and_clipboard_edge")) {
        HWND c1 = CreateWindowExW(0, L"STATIC", L"a", WS_CHILD, 0, 0, 10, 10, host, NULL, wc.hInstance, NULL);
        HWND c2 = CreateWindowExW(0, L"STATIC", L"b", WS_CHILD, 0, 10, 10, 10, host, NULL, wc.hInstance, NULL);
        int cnt = 0, ec_r, sc_no;
        DWORD e_ec, e_sc, rcf_e, e_rcf, gcf_std;
        WCHAR fb[32];
        char s_eec[16];

        SetLastError(S128_SENTINEL);
        ec_r = EnumChildWindows(host, s128_enum_stop, (LPARAM)&cnt) ? 1 : 0;
        e_ec = GetLastError();

        SetLastError(S128_SENTINEL);
        sc_no = (SetClipboardData(CF_TEXT, NULL) != NULL);
        e_sc = GetLastError();

        SetLastError(S128_SENTINEL);
        rcf_e = RegisterClipboardFormatW(L"");
        e_rcf = GetLastError();

        gcf_std = (DWORD)GetClipboardFormatNameW(CF_TEXT, fb, 32);

        DestroyWindow(c1); DestroyWindow(c2);
        g_ret = 1; g_err = 0;
        ROW("ec=%d/%d/%s sc=%d/%lu rcf=%lu/%lu gcf=%lu",
            ec_r, cnt, fmt_err(e_ec, s_eec), sc_no, (unsigned long)e_sc,
            (unsigned long)rcf_e, (unsigned long)e_rcf, (unsigned long)gcf_std);
    }

    if (host) DestroyWindow(host);
    UnregisterClassW(L"S128HostCls", wc.hInstance);
}

/* ============================================================================
 * GROUP 4: COM / OLE / RPC / Structured Storage (ole32, rpcrt4, S128-WO-36..45)
 * ============================================================================ */

static const GUID S128_GUID_NULL   = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID S128_CLSID_StdGIT = { 0x00000323u, 0x0000u, 0x0000u, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void grp_wo_com_rpc(int arg)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    (void)arg;

    /* S128-WO-36: UuidFromStringW/A braced vs unbraced vs NULL vs empty vs upper + UuidCompare */
    if (CASE("S128-WO-36.rpc_uuid_from_to_string_edges")) {
        UUID u1, u2, u3, u4, u_nil;
        RPC_STATUS s_nul, s_emp, s_lo, s_up, s_br, s_sp, s_sh, s_a, st_nil = 0, st_cmp = 0;
        RPC_WSTR rws = NULL;
        int is_nil_nul = 0, eq_lu = 0, cmp_v = 9, rt_lo = 0;

        WCHAR w_emp[] = L"";
        WCHAR w_lo[] = L"12345678-9abc-def0-1234-56789abcdef0";
        WCHAR w_up[] = L"12345678-9ABC-DEF0-1234-56789ABCDEF0";
        WCHAR w_br[] = L"{12345678-9abc-def0-1234-56789abcdef0}";
        WCHAR w_sp[] = L"12345678-9abc-def0-1234-56789abcdef0 ";
        WCHAR w_sh[] = L"12345678-9abc";
        char a_lo[] = "12345678-9abc-def0-1234-56789abcdef0";

        memset(&u1, 0xAA, sizeof u1);
        s_nul = UuidFromStringW(NULL, &u1);
        is_nil_nul = UuidIsNil(&u1, &st_nil) ? 1 : 0;

        memset(&u2, 0xAA, sizeof u2);
        s_emp = UuidFromStringW((RPC_WSTR)w_emp, &u2);

        s_lo = UuidFromStringW((RPC_WSTR)w_lo, &u1);
        s_up = UuidFromStringW((RPC_WSTR)w_up, &u2);
        eq_lu = UuidEqual(&u1, &u2, &st_cmp) ? 1 : 0;
        s_br = UuidFromStringW((RPC_WSTR)w_br, &u3);
        s_sp = UuidFromStringW((RPC_WSTR)w_sp, &u3);
        s_sh = UuidFromStringW((RPC_WSTR)w_sh, &u3);
        s_a  = UuidFromStringA((RPC_CSTR)a_lo, &u4);

        if (UuidToStringW(&u1, &rws) == RPC_S_OK && rws) {
            rt_lo = (wcscmp((const WCHAR *)rws, L"12345678-9abc-def0-1234-56789abcdef0") == 0);
            RpcStringFreeW(&rws);
        }
        UuidCreateNil(&u_nil);
        cmp_v = UuidCompare(&u_nil, &u1, &st_cmp);

        g_ret = 1; g_err = 0;
        ROW("nul=%lu/%d emp=%lu lu=%lu/%lu/%d br=%lu sp=%lu sh=%lu a=%lu rt=%d cmp=%d",
            (unsigned long)s_nul, is_nil_nul, (unsigned long)s_emp,
            (unsigned long)s_lo, (unsigned long)s_up, eq_lu,
            (unsigned long)s_br, (unsigned long)s_sp, (unsigned long)s_sh,
            (unsigned long)s_a, rt_lo, cmp_v);
    }

    /* S128-WO-37: StringFromGUID2 cchMax=0/37/38/39/64 exact buffer-untouched & uppercase */
    if (CASE("S128-WO-37.ole_string_from_guid2_exact_cch")) {
        static const GUID g = { 0x12345678u, 0x9abcu, 0xdef0u, { 0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0 } };
        WCHAR buf[64];
        int r0, r37, r38, r39, r64, untouched38, upper39;

        r0  = StringFromGUID2(&g, buf, 0);
        r37 = StringFromGUID2(&g, buf, 37);
        buf[0] = L'Q'; buf[1] = 0;
        r38 = StringFromGUID2(&g, buf, 38);
        untouched38 = (buf[0] == L'Q');
        r39 = StringFromGUID2(&g, buf, 39);
        upper39 = (wcscmp(buf, L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}") == 0);
        r64 = StringFromGUID2(&g, buf, 64);

        g_ret = 1; g_err = 0;
        ROW("r=%d/%d/%d:%d/%d:%d/%d", r0, r37, r38, untouched38, r39, upper39, r64);
    }

    /* S128-WO-38: CLSIDFromString / CLSIDFromProgID / ProgIDFromCLSID invalid & edge strings */
    if (CASE("S128-WO-38.ole_clsid_progid_invalid_strings")) {
        CLSID c;
        LPOLESTR ps = NULL;
        HRESULT h_nul, h_emp, h_nob, h_bad, h_unk, h_pemp, h_punk, h_rev0, h_sfc;
        int nul_zero = 0, sfc_ok = 0;

        memset(&c, 0x55, sizeof c);
        h_nul = CLSIDFromString(NULL, &c);
        nul_zero = IsEqualGUID(&c, &S128_GUID_NULL) ? 1 : 0;
        h_emp = CLSIDFromString(L"", &c);
        h_nob = CLSIDFromString(L"12345678-9abc-def0-1234-56789abcdef0", &c);
        h_bad = CLSIDFromString(L"{ZZZZZZZZ-9abc-def0-1234-56789abcdef0}", &c);
        h_unk = CLSIDFromString(L"NoSuch.ProgID.S128", &c);
        h_pemp = CLSIDFromProgID(L"", &c);
        h_punk = CLSIDFromProgID(L"NoSuch.ProgID.S128", &c);
        h_rev0 = ProgIDFromCLSID(&S128_GUID_NULL, &ps);
        if (ps) { CoTaskMemFree(ps); ps = NULL; }
        h_sfc = StringFromCLSID(&S128_GUID_NULL, &ps);
        if (SUCCEEDED(h_sfc) && ps) {
            sfc_ok = (wcscmp(ps, L"{00000000-0000-0000-0000-000000000000}") == 0);
            CoTaskMemFree(ps);
        }
        g_ret = 1; g_err = 0;
        ROW("nul=%08lX/%d emp=%08lX nob=%08lX bad=%08lX unk=%08lX pe=%08lX pu=%08lX rev=%08lX sfc=%08lX/%d",
            (unsigned long)h_nul, nul_zero, (unsigned long)h_emp, (unsigned long)h_nob,
            (unsigned long)h_bad, (unsigned long)h_unk, (unsigned long)h_pemp,
            (unsigned long)h_punk, (unsigned long)h_rev0, (unsigned long)h_sfc, sfc_ok);
    }

    /* S128-WO-39: StgCreateDocfile flag conflicts & StgIsStorageFile */
    if (CASE("S128-WO-39.ole_stg_create_docfile_flag_conflicts")) {
        WCHAR p1[MAX_PATH], p2[MAX_PATH], ptxt[MAX_PATH], pmiss[MAX_PATH];
        IStorage *st = NULL;
        HRESULT h_cr_ro, h_dir_dn, h_dir_ok, h_tr_dn, h_tmp, is_doc, is_txt, is_mis;

        path_in(p1, L"s128_stg1.stg");
        path_in(p2, L"s128_stg2.stg");
        path_in(ptxt, L"s128_plain.txt");
        path_in(pmiss, L"s128_missing.stg");
        write_all_file(ptxt, "hello plain text", 16);

        h_cr_ro = StgCreateDocfile(p1, STGM_CREATE | STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st);
        if (st) { com_rel(st); st = NULL; }

        h_dir_dn = StgCreateDocfile(p1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE | STGM_DIRECT, 0, &st);
        if (st) { com_rel(st); st = NULL; }

        h_dir_ok = StgCreateDocfile(p1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DIRECT, 0, &st);
        if (st) { com_rel(st); st = NULL; }

        h_tr_dn = StgCreateDocfile(p2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE | STGM_TRANSACTED, 0, &st);
        if (st) { com_rel(st); st = NULL; }

        h_tmp = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &st);
        if (st) { com_rel(st); st = NULL; }

        is_doc = StgIsStorageFile(p1);
        is_txt = StgIsStorageFile(ptxt);
        is_mis = StgIsStorageFile(pmiss);

        g_ret = 1; g_err = 0;
        ROW("crro=%08lX dirdn=%08lX dirok=%08lX trdn=%08lX tmp=%08lX is=%08lX/%08lX/%08lX",
            (unsigned long)h_cr_ro, (unsigned long)h_dir_dn, (unsigned long)h_dir_ok,
            (unsigned long)h_tr_dn, (unsigned long)h_tmp,
            (unsigned long)is_doc, (unsigned long)is_txt, (unsigned long)is_mis);
    }

    /* S128-WO-40: IStorage CreateStream/CreateStorage dup/open-miss/Destroy/Rename/Stat */
    if (CASE("S128-WO-40.ole_stg_substorage_stream_stat")) {
        IStorage *st = NULL, *sub = NULL;
        IStream *stm = NULL;
        HRESULT h_cr, h_s1, h_dup, h_om, h_sub, h_ren, h_dm, h_stat_nn, h_stat_df;
        STATSTG ss;
        int nn_null = -1, df_nonnull = -1;

        h_cr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &st);
        h_s1 = h_dup = h_om = h_sub = h_ren = h_dm = h_stat_nn = h_stat_df = E_FAIL;
        if (SUCCEEDED(h_cr) && st) {
            h_s1 = IStorage_CreateStream(st, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            if (stm) { com_rel(stm); stm = NULL; }
            h_dup = IStorage_CreateStream(st, L"S1", STGM_FAILIFTHERE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            if (stm) { com_rel(stm); stm = NULL; }
            h_om = IStorage_OpenStream(st, L"NoSuch", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
            h_sub = IStorage_CreateStorage(st, L"Sub1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub);
            if (sub) { com_rel(sub); sub = NULL; }
            h_ren = IStorage_RenameElement(st, L"S1", L"S2");
            h_dm  = IStorage_DestroyElement(st, L"S1"); /* already renamed -> FILENOTFOUND */
            memset(&ss, 0, sizeof ss);
            h_stat_nn = IStorage_Stat(st, &ss, STATFLAG_NONAME);
            nn_null = (ss.pwcsName == NULL);
            memset(&ss, 0, sizeof ss);
            h_stat_df = IStorage_Stat(st, &ss, STATFLAG_DEFAULT);
            df_nonnull = (ss.pwcsName != NULL);
            if (ss.pwcsName) CoTaskMemFree(ss.pwcsName);
            com_rel(st);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX s1=%08lX dup=%08lX om=%08lX sub=%08lX ren=%08lX dm=%08lX st=%08lX/%d,%08lX/%d",
            (unsigned long)h_cr, (unsigned long)h_s1, (unsigned long)h_dup, (unsigned long)h_om,
            (unsigned long)h_sub, (unsigned long)h_ren, (unsigned long)h_dm,
            (unsigned long)h_stat_nn, nn_null, (unsigned long)h_stat_df, df_nonnull);
    }

    /* S128-WO-41: CreateStreamOnHGlobal CopyTo(0/partial/NULL-pcbs) + past-EOF Seek/Read/Stat + SetSize */
    if (CASE("S128-WO-41.ole_hglobal_stream_copyto_past_eof")) {
        IStream *s1 = NULL, *s2 = NULL;
        HRESULT h_c1, h_sk, h_rd, h_cp0, h_cp4, h_cpn, h_ss, h_gh;
        ULONG nw = 0, nr = 99;
        LARGE_INTEGER li;
        ULARGE_INTEGER pos, cb, cbr, cbw;
        STATSTG st1, st2;
        HGLOBAL hg = NULL;
        char buf[16];

        h_c1 = CreateStreamOnHGlobal(NULL, TRUE, &s1);
        CreateStreamOnHGlobal(NULL, TRUE, &s2);
        h_sk = h_rd = h_cp0 = h_cp4 = h_cpn = h_ss = h_gh = E_FAIL;
        memset(&st1, 0, sizeof st1); memset(&st2, 0, sizeof st2);
        cbr.QuadPart = 99; cbw.QuadPart = 99;
        if (SUCCEEDED(h_c1) && s1 && s2) {
            IStream_Write(s1, "ABCDEF", 6, &nw);
            li.QuadPart = 20;
            h_sk = IStream_Seek(s1, li, STREAM_SEEK_SET, &pos);
            h_rd = IStream_Read(s1, buf, 4, &nr);
            IStream_Stat(s1, &st1, STATFLAG_NONAME); /* cbSize should still be 6 */

            li.QuadPart = 2; IStream_Seek(s1, li, STREAM_SEEK_SET, NULL);
            cb.QuadPart = 0;
            h_cp0 = IStream_CopyTo(s1, s2, cb, &cbr, &cbw);

            cb.QuadPart = 100;
            h_cp4 = IStream_CopyTo(s1, s2, cb, &cbr, &cbw);

            li.QuadPart = 0; IStream_Seek(s1, li, STREAM_SEEK_SET, NULL);
            cb.QuadPart = 2;
            h_cpn = IStream_CopyTo(s1, s2, cb, NULL, NULL);

            cb.QuadPart = 2;
            h_ss = IStream_SetSize(s1, cb);
            IStream_Stat(s1, &st2, STATFLAG_NONAME);
            h_gh = GetHGlobalFromStream(s1, &hg);
        }
        if (s1) com_rel(s1);
        if (s2) com_rel(s2);
        g_ret = 1; g_err = 0;
        ROW("sk=%08lX rd=%08lX/%lu sz1=%llu cp0=%08lX cp4=%08lX/%llu/%llu cpn=%08lX ss=%08lX/%llu gh=%08lX/%d",
            (unsigned long)h_sk, (unsigned long)h_rd, (unsigned long)nr, (unsigned long long)st1.cbSize.QuadPart,
            (unsigned long)h_cp0, (unsigned long)h_cp4, (unsigned long long)cbr.QuadPart, (unsigned long long)cbw.QuadPart,
            (unsigned long)h_cpn, (unsigned long)h_ss, (unsigned long long)st2.cbSize.QuadPart,
            (unsigned long)h_gh, hg != NULL);
    }

    /* S128-WO-42: CreateBindCtx(0/1) + CreateItemMoniker IsEqual case-insensitivity + CreateFileMoniker */
    if (CASE("S128-WO-42.ole_bindctx_item_file_moniker")) {
        IBindCtx *bc = NULL, *bc_bad = NULL;
        IMoniker *m1 = NULL, *m2 = NULL, *m3 = NULL, *fm = NULL;
        HRESULT h_bc0, h_bc1, h_bo_sm, h_eq12 = E_FAIL, h_eq13 = E_FAIL, h_dn = E_FAIL;
        DWORD sys_i = 99, sys_f = 99, hash1 = 0, hash2 = 0;
        BIND_OPTS bo;
        LPOLESTR dn = NULL;
        char dns[32] = "";

        h_bc0 = CreateBindCtx(0, &bc);
        h_bc1 = CreateBindCtx(1, &bc_bad);
        if (bc_bad) com_rel(bc_bad);

        memset(&bo, 0, sizeof bo); bo.cbStruct = 4;
        h_bo_sm = bc ? IBindCtx_GetBindOptions(bc, &bo) : E_FAIL;

        CreateItemMoniker(L"!", L"ItemA", &m1);
        CreateItemMoniker(L"!", L"itema", &m2);
        CreateItemMoniker(L"!", L"ItemB", &m3);
        CreateFileMoniker(L"C:\\s128_test.txt", &fm);
        if (m1 && m2 && m3) {
            h_eq12 = IMoniker_IsEqual(m1, m2);
            h_eq13 = IMoniker_IsEqual(m1, m3);
            IMoniker_Hash(m1, &hash1);
            IMoniker_Hash(m2, &hash2);
            IMoniker_IsSystemMoniker(m1, &sys_i);
            if (bc) {
                h_dn = IMoniker_GetDisplayName(m1, bc, NULL, &dn);
                if (SUCCEEDED(h_dn) && dn) { w_to_ascii(dn, dns, sizeof dns); CoTaskMemFree(dn); }
            }
        }
        if (fm) IMoniker_IsSystemMoniker(fm, &sys_f);

        if (m1) com_rel(m1);
        if (m2) com_rel(m2);
        if (m3) com_rel(m3);
        if (fm) com_rel(fm);
        if (bc) com_rel(bc);
        g_ret = 1; g_err = 0;
        ROW("bc=%08lX/%08lX bosm=%08lX eq=%08lX/%08lX heq=%d dn=%08lX:%s sys=%lu/%lu",
            (unsigned long)h_bc0, (unsigned long)h_bc1, (unsigned long)h_bo_sm,
            (unsigned long)h_eq12, (unsigned long)h_eq13, hash1 == hash2,
            (unsigned long)h_dn, dns, (unsigned long)sys_i, (unsigned long)sys_f);
    }

    /* S128-WO-43: GenericComposite + AntiMoniker + PointerMoniker + ClassMoniker IsSystemMoniker & cross IsEqual */
    if (CASE("S128-WO-43.ole_composite_pointer_anti_moniker")) {
        IBindCtx *bc = NULL;
        IMoniker *m1 = NULL, *m2 = NULL, *mc = NULL, *ma = NULL, *mp = NULL, *mcl = NULL, *mcan = NULL;
        DWORD sc = 99, sa = 99, sp = 99, scl = 99;
        HRESULT h_comp = E_FAIL, h_x = E_FAIL;

        CreateBindCtx(0, &bc);
        CreateItemMoniker(L"!", L"A", &m1);
        CreateItemMoniker(L"!", L"B", &m2);
        if (m1 && m2) CreateGenericComposite(m1, m2, &mc);
        CreateAntiMoniker(&ma);
        if (bc) CreatePointerMoniker((IUnknown *)bc, &mp);
        CreateClassMoniker(&S128_CLSID_StdGIT, &mcl);

        if (mc) IMoniker_IsSystemMoniker(mc, &sc);
        if (ma) IMoniker_IsSystemMoniker(ma, &sa);
        if (mp) IMoniker_IsSystemMoniker(mp, &sp);
        if (mcl) IMoniker_IsSystemMoniker(mcl, &scl);
        if (m1 && ma) {
            h_comp = IMoniker_ComposeWith(m1, ma, FALSE, &mcan);
            h_x = IMoniker_IsEqual(m1, ma);
        }

        if (mcan) com_rel(mcan);
        if (mc) com_rel(mc);
        if (ma) com_rel(ma);
        if (mp) com_rel(mp);
        if (mcl) com_rel(mcl);
        if (m1) com_rel(m1);
        if (m2) com_rel(m2);
        if (bc) com_rel(bc);
        g_ret = 1; g_err = 0;
        ROW("sys=%lu/%lu/%lu/%lu comp=%08lX/%d xeq=%08lX",
            (unsigned long)sc, (unsigned long)sa, (unsigned long)sp, (unsigned long)scl,
            (unsigned long)h_comp, mcan == NULL, (unsigned long)h_x);
    }

    /* S128-WO-44: PropVariantCopy / PropVariantClear across types & invalid VT 0x7FFF */
    if (CASE("S128-WO-44.ole_propmap_variant_clear_copy")) {
        PROPVARIANT src, dst;
        HRESULT h_c_wstr, h_c_blob, h_cl_bad, h_cp_bad, h_cl_null;
        int w_eq = 0, b_eq = 0;
        BYTE blob_data[4] = { 1, 2, 3, 4 };

        PropVariantInit(&src); PropVariantInit(&dst);
        src.vt = VT_LPWSTR;
        src.pwszVal = (LPWSTR)CoTaskMemAlloc(12);
        if (src.pwszVal) wcscpy(src.pwszVal, L"Hello");
        h_c_wstr = PropVariantCopy(&dst, &src);
        if (SUCCEEDED(h_c_wstr) && dst.vt == VT_LPWSTR && dst.pwszVal)
            w_eq = (wcscmp(dst.pwszVal, L"Hello") == 0 && dst.pwszVal != src.pwszVal);
        PropVariantClear(&src); PropVariantClear(&dst);

        src.vt = VT_BLOB;
        src.blob.cbSize = 4;
        src.blob.pBlobData = (BYTE *)CoTaskMemAlloc(4);
        if (src.blob.pBlobData) memcpy(src.blob.pBlobData, blob_data, 4);
        h_c_blob = PropVariantCopy(&dst, &src);
        if (SUCCEEDED(h_c_blob) && dst.vt == VT_BLOB && dst.blob.cbSize == 4 && dst.blob.pBlobData)
            b_eq = (memcmp(dst.blob.pBlobData, blob_data, 4) == 0);
        PropVariantClear(&src); PropVariantClear(&dst);

        src.vt = 0x7FFFu;
        h_cp_bad = PropVariantCopy(&dst, &src);
        h_cl_bad = PropVariantClear(&src);
        h_cl_null = PropVariantClear(NULL);

        g_ret = 1; g_err = 0;
        ROW("w=%08lX/%d b=%08lX/%d cpbad=%08lX clbad=%08lX clnul=%08lX",
            (unsigned long)h_c_wstr, w_eq, (unsigned long)h_c_blob, b_eq,
            (unsigned long)h_cp_bad, (unsigned long)h_cl_bad, (unsigned long)h_cl_null);
    }

    /* S128-WO-45: RpcStringBindingComposeW / ParseW / RpcBindingFromStringBindingW + malformed */
    if (CASE("S128-WO-45.rpc_string_binding_compose_parse")) {
        RPC_WSTR sb = NULL, ps = NULL, na = NULL, ep = NULL;
        RPC_BINDING_HANDLE bh = NULL;
        RPC_STATUS s_cmp, s_prs = 999, s_from = 999, s_bad, s_badf;
        char c_ps[20] = "", c_na[20] = "", c_ep[12] = "";

        WCHAR w_ps[] = L"ncacn_ip_tcp", w_na[] = L"127.0.0.1", w_ep[] = L"135", w_bad[] = L"not_a_valid_binding";

        s_cmp = RpcStringBindingComposeW(NULL, (RPC_WSTR)w_ps, (RPC_WSTR)w_na, (RPC_WSTR)w_ep, NULL, &sb);
        if (s_cmp == RPC_S_OK && sb) {
            s_prs = RpcStringBindingParseW(sb, NULL, &ps, &na, &ep, NULL);
            if (ps) { w_to_ascii((const WCHAR *)ps, c_ps, sizeof c_ps); RpcStringFreeW(&ps); }
            if (na) { w_to_ascii((const WCHAR *)na, c_na, sizeof c_na); RpcStringFreeW(&na); }
            if (ep) { w_to_ascii((const WCHAR *)ep, c_ep, sizeof c_ep); RpcStringFreeW(&ep); }
            s_from = RpcBindingFromStringBindingW(sb, &bh);
            if (bh) RpcBindingFree(&bh);
            RpcStringFreeW(&sb);
        }
        s_bad  = RpcStringBindingParseW((RPC_WSTR)w_bad, NULL, &ps, NULL, NULL, NULL);
        if (ps) RpcStringFreeW(&ps);
        s_badf = RpcBindingFromStringBindingW((RPC_WSTR)w_bad, &bh);
        if (bh) RpcBindingFree(&bh);

        g_ret = 1; g_err = 0;
        ROW("cmp=%lu prs=%lu:%s/%s/%s from=%lu bad=%lu/%lu",
            (unsigned long)s_cmp, (unsigned long)s_prs, c_ps, c_na, c_ep,
            (unsigned long)s_from, (unsigned long)s_bad, (unsigned long)s_badf);
    }

    if (SUCCEEDED(co_hr)) CoUninitialize();
}

/* ============================================================================
 * GROUP 5: Media Foundation / DirectShow / D2D1 / WIC / DirectWrite (S128-WO-46..57)
 * ============================================================================ */

typedef struct { float x, y; } S128_PT2F;
typedef struct { float left, top, right, bottom; } S128_RECTF;
typedef struct { S128_PT2F center; float rx, ry; } S128_ELLIPSE;
typedef struct { int x, y, w, h; } S128_WICRECT;
typedef struct {
    float left, top, width, widthIncTrail, height, layoutWidth, layoutHeight;
    UINT32 maxBidi, lineCount;
} S128_DW_METRICS;
typedef struct {
    UINT32 length, trailWs, newlineLen;
    float height, baseline;
    BOOL isTrimmed;
} S128_DW_LINE;
typedef struct {
    UINT32 textPosition, length;
    float left, top, width, height;
    UINT32 bidiLevel;
    BOOL isText, isTrimmed;
} S128_DW_HT;

static const GUID S128_MF_MT_MAJOR_TYPE = { 0x48eba18eu, 0xf8c9u, 0x4687u, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID S128_MF_MT_SUBTYPE    = { 0xf7e34c9au, 0x42e8u, 0x4714u, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID S128_MF_MT_FRAME_SIZE = { 0x1652c33du, 0xd6b2u, 0x4012u, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };
static const GUID S128_MFMediaType_Video = { 0x73646976u, 0x0000u, 0x0010u, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID S128_MFVideoFormat_NV12 = { 0x3231564Eu, 0x0000u, 0x0010u, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID S128_MFVideoFormat_RGB32 = { 22u, 0x0000u, 0x0010u, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID S128_CLSID_FilterGraph = { 0xe436ebb3u, 0x524fu, 0x11ceu, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID S128_IID_IGraphBuilder = { 0x56a868a9u, 0x0ad4u, 0x11ceu, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID S128_IID_IMediaControl = { 0x56a868b1u, 0x0ad4u, 0x11ceu, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID S128_IID_IMediaSeeking = { 0x36b73880u, 0xc2c8u, 0x11cfu, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID S128_IID_ID2D1Factory  = { 0x06152247u, 0x6f50u, 0x465au, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
static const GUID S128_CLSID_WICFactory  = { 0xcacaf262u, 0x9370u, 0x4615u, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID S128_IID_IWICFactory   = { 0xec5ec8a9u, 0xc395u, 0x4314u, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID S128_WIC_32BGRA        = { 0x6fddc324u, 0x4e03u, 0x4bfeu, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
static const GUID S128_IID_IDWriteFactory = { 0xb859ee5au, 0xd838u, 0x4b5bu, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };

static void grp_wo_media_gfx(int arg)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hmf  = LoadLibraryW(L"mfplat.dll");
    HMODULE hd2d = LoadLibraryW(L"d2d1.dll");
    HMODULE hdw  = LoadLibraryW(L"dwrite.dll");
    typedef HRESULT (WINAPI *fn_mfs)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_mfsh)(void);
    fn_mfs  mfs  = hmf ? (fn_mfs)GET(hmf, "MFStartup") : NULL;
    fn_mfsh mfsh = hmf ? (fn_mfsh)GET(hmf, "MFShutdown") : NULL;
    int mf_up = (mfs && SUCCEEDED(mfs(0x00020070u /* MF_VERSION */, 1 /* MFSTARTUP_NOSOCKET */)));
    (void)arg;

    /* S128-WO-46: MFCreateAttributes GetAllocatedString / CompareItem / CopyAllItems / undersized GetString */
    if (CASE("S128-WO-46.mf_attributes_crud_compare_copy")) {
        typedef HRESULT (WINAPI *fn_ca)(void **, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gu32)(void *, const GUID *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_su32)(void *, const GUID *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sstr)(void *, const GUID *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gstr)(void *, const GUID *, LPWSTR, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gastr)(void *, const GUID *, LPWSTR *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ci)(void *, const GUID *, const PROPVARIANT *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cpy)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cmp)(void *, void *, UINT32, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cnt)(void *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_delall)(void *);
        fn_ca ca = hmf ? (fn_ca)GET(hmf, "MFCreateAttributes") : NULL;
        void *a1 = NULL, *a2 = NULL;
        HRESULT h_miss = E_FAIL, h_sm = E_FAIL, h_as = E_FAIL, h_as_e = E_FAIL, h_as_m = E_FAIL, h_ci = E_FAIL, h_cp = E_FAIL, h_cmp = E_FAIL;
        UINT32 cch = 99, cnt_aft = 99, v = 0;
        BOOL ci_eq = 9, cmp_eq = 9;
        static const GUID k1 = { 1,0,0,{0} }, k2 = { 2,0,0,{0} }, k3 = { 3,0,0,{0} };

        if (ca && SUCCEEDED(ca(&a1, 4)) && SUCCEEDED(ca(&a2, 4))) {
            void **v1 = vtbl_of(a1);
            WCHAR sb[3];
            LPWSTR as = NULL;
            PROPVARIANT pv;

            h_miss = ((fn_gu32)v1[7])(a1, &k1, &v);
            ((fn_su32)v1[21])(a1, &k1, 77);
            ((fn_sstr)v1[25])(a1, &k2, L"Hello");
            ((fn_sstr)v1[25])(a1, &k3, L"");

            h_sm = ((fn_gstr)v1[12])(a1, &k2, sb, 3, &cch);
            h_as = ((fn_gastr)v1[13])(a1, &k2, &as, &cch);
            if (as) { CoTaskMemFree(as); as = NULL; }
            h_as_e = ((fn_gastr)v1[13])(a1, &k3, &as, &cch);
            if (as) { CoTaskMemFree(as); as = NULL; }
            h_as_m = ((fn_gastr)v1[13])(a1, &S128_MF_MT_MAJOR_TYPE, &as, &cch);

            PropVariantInit(&pv); pv.vt = VT_UI4; pv.ulVal = 77;
            h_ci = ((fn_ci)v1[5])(a1, &k1, &pv, &ci_eq);
            h_cp = ((fn_cpy)v1[32])(a1, a2);
            h_cmp = ((fn_cmp)v1[6])(a1, a2, 2 /* MF_ATTRIBUTES_MATCH_ALL_ITEMS */, &cmp_eq);
            ((fn_delall)v1[20])(a1);
            ((fn_cnt)v1[30])(a1, &cnt_aft);
        }
        if (a1) com_rel(a1);
        if (a2) com_rel(a2);
        g_ret = 1; g_err = 0;
        ROW("miss=%08lX sm=%08lX as=%08lX/%08lX/%u/%08lX ci=%08lX/%d cp=%08lX cmp=%08lX/%d del=%u",
            (unsigned long)h_miss, (unsigned long)h_sm,
            (unsigned long)h_as, (unsigned long)h_as_e, cch, (unsigned long)h_as_m,
            (unsigned long)h_ci, ci_eq ? 1 : 0, (unsigned long)h_cp,
            (unsigned long)h_cmp, cmp_eq ? 1 : 0, cnt_aft);
    }

    /* S128-WO-47: MFCreateMediaType IsEqual flags (empty, identical, diff subtype, extra attr) + GetMajorType */
    if (CASE("S128-WO-47.mf_media_type_isequal_flags")) {
        typedef HRESULT (WINAPI *fn_cmt)(void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sguid)(void *, const GUID *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_su64)(void *, const GUID *, UINT64);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gmaj)(void *, GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_iseq)(void *, void *, DWORD *);
        fn_cmt cmt = hmf ? (fn_cmt)GET(hmf, "MFCreateMediaType") : NULL;
        void *m1 = NULL, *m2 = NULL;
        HRESULT h_gm0 = E_FAIL, h_eq0 = E_FAIL, h_eq1 = E_FAIL, h_eq2 = E_FAIL, h_eq3 = E_FAIL;
        DWORD f0 = 0xFF, f1 = 0xFF, f2 = 0xFF, f3 = 0xFF;
        GUID mg;

        if (cmt && SUCCEEDED(cmt(&m1)) && SUCCEEDED(cmt(&m2))) {
            void **v1 = vtbl_of(m1);
            void **v2 = vtbl_of(m2);
            h_gm0 = ((fn_gmaj)v1[33])(m1, &mg);
            h_eq0 = ((fn_iseq)v1[35])(m1, m2, &f0);

            ((fn_sguid)v1[24])(m1, &S128_MF_MT_MAJOR_TYPE, &S128_MFMediaType_Video);
            ((fn_sguid)v1[24])(m1, &S128_MF_MT_SUBTYPE, &S128_MFVideoFormat_NV12);
            ((fn_sguid)v2[24])(m2, &S128_MF_MT_MAJOR_TYPE, &S128_MFMediaType_Video);
            ((fn_sguid)v2[24])(m2, &S128_MF_MT_SUBTYPE, &S128_MFVideoFormat_NV12);
            h_eq1 = ((fn_iseq)v1[35])(m1, m2, &f1);

            ((fn_su64)v2[22])(m2, &S128_MF_MT_FRAME_SIZE, ((UINT64)640 << 32) | 480u);
            h_eq2 = ((fn_iseq)v1[35])(m1, m2, &f2);

            ((fn_sguid)v2[24])(m2, &S128_MF_MT_SUBTYPE, &S128_MFVideoFormat_RGB32);
            h_eq3 = ((fn_iseq)v1[35])(m1, m2, &f3);
        }
        if (m1) com_rel(m1);
        if (m2) com_rel(m2);
        g_ret = 1; g_err = 0;
        ROW("gm0=%08lX eq0=%08lX/%lX eq1=%08lX/%lX eq2=%08lX/%lX eq3=%08lX/%lX",
            (unsigned long)h_gm0, (unsigned long)h_eq0, (unsigned long)f0,
            (unsigned long)h_eq1, (unsigned long)f1, (unsigned long)h_eq2, (unsigned long)f2,
            (unsigned long)h_eq3, (unsigned long)f3);
    }

    /* S128-WO-48: MFCreateMemoryBuffer SetCurrentLength > max, Lock/Unlock NULL outs, Aligned, 0-byte */
    if (CASE("S128-WO-48.mf_memory_buffer_len_lock_align")) {
        typedef HRESULT (WINAPI *fn_cmb)(DWORD, void **);
        typedef HRESULT (WINAPI *fn_cam)(DWORD, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_lck)(void *, BYTE **, DWORD *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_unl)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gcl)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_scl)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gml)(void *, DWORD *);
        fn_cmb cmb = hmf ? (fn_cmb)GET(hmf, "MFCreateMemoryBuffer") : NULL;
        fn_cam cam = hmf ? (fn_cam)GET(hmf, "MFCreateAlignedMemoryBuffer") : NULL;
        void *b = NULL, *ab = NULL, *zb = NULL;
        DWORD ml = 0, cl0 = 99, cl_l = 0, ml_l = 0;
        HRESULT h_s32 = E_FAIL, h_s64 = E_FAIL, h_s65 = E_FAIL, h_lk = E_FAIL, h_lkn = E_FAIL, h_ul = E_FAIL, h_al = E_FAIL, h_z = E_FAIL;
        int aligned = 0;

        if (cmb && SUCCEEDED(cmb(64, &b))) {
            void **vb = vtbl_of(b);
            BYTE *p = NULL;
            ((fn_gml)vb[7])(b, &ml);
            ((fn_gcl)vb[5])(b, &cl0);
            h_s32 = ((fn_scl)vb[6])(b, 32);
            h_s64 = ((fn_scl)vb[6])(b, 64);
            h_s65 = ((fn_scl)vb[6])(b, 65);
            h_lk  = ((fn_lck)vb[3])(b, &p, &ml_l, &cl_l);
            h_ul  = ((fn_unl)vb[4])(b);
            h_lkn = ((fn_lck)vb[3])(b, &p, NULL, NULL);
            ((fn_unl)vb[4])(b);
        }
        if (cam) {
            h_al = cam(64, 15 /* 16-byte */, &ab);
            if (SUCCEEDED(h_al) && ab) {
                void **va = vtbl_of(ab);
                BYTE *p = NULL;
                if (SUCCEEDED(((fn_lck)va[3])(ab, &p, NULL, NULL))) {
                    aligned = (((ULONG_PTR)p & 15u) == 0);
                    ((fn_unl)va[4])(ab);
                }
            }
        }
        if (cmb) h_z = cmb(0, &zb);
        if (b) com_rel(b);
        if (ab) com_rel(ab);
        if (zb) com_rel(zb);
        g_ret = 1; g_err = 0;
        ROW("ml=%lu cl0=%lu set=%08lX/%08lX/%08lX lk=%08lX:%lu/%lu ul=%08lX lkn=%08lX al=%08lX/%d z=%08lX",
            (unsigned long)ml, (unsigned long)cl0,
            (unsigned long)h_s32, (unsigned long)h_s64, (unsigned long)h_s65,
            (unsigned long)h_lk, (unsigned long)ml_l, (unsigned long)cl_l,
            (unsigned long)h_ul, (unsigned long)h_lkn, (unsigned long)h_al, aligned, (unsigned long)h_z);
    }

    /* S128-WO-49: MFCreateSample empty GetTotalLength/GetBufferByIndex(0)/Time/Duration + 2-buf ConvertToContiguous */
    if (CASE("S128-WO-49.mf_sample_buffers_total_len_time")) {
        typedef HRESULT (WINAPI *fn_cs)(void **);
        typedef HRESULT (WINAPI *fn_cmb)(DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gi64)(void *, LONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gu32)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gbi)(void *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_add)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctc)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_scl)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gcl)(void *, DWORD *);
        fn_cs cs = hmf ? (fn_cs)GET(hmf, "MFCreateSample") : NULL;
        fn_cmb cmb = hmf ? (fn_cmb)GET(hmf, "MFCreateMemoryBuffer") : NULL;
        void *s = NULL, *b1 = NULL, *b2 = NULL, *bc = NULL, *boob = NULL;
        DWORD cnt0 = 99, tl0 = 99, cnt2 = 99, tl2 = 99, clc = 99;
        LONGLONG ll = 0;
        HRESULT h_bi0 = E_FAIL, h_st0 = E_FAIL, h_sd0 = E_FAIL, h_ctc = E_FAIL;

        if (cs && cmb && SUCCEEDED(cs(&s))) {
            void **vs = vtbl_of(s);
            ((fn_gu32)vs[39])(s, &cnt0);
            ((fn_gu32)vs[45])(s, &tl0);
            h_bi0 = ((fn_gbi)vs[40])(s, 0, &boob);
            h_st0 = ((fn_gi64)vs[35])(s, &ll);
            h_sd0 = ((fn_gi64)vs[37])(s, &ll);

            if (SUCCEEDED(cmb(16, &b1)) && SUCCEEDED(cmb(32, &b2))) {
                ((fn_scl)vtbl_of(b1)[6])(b1, 10);
                ((fn_scl)vtbl_of(b2)[6])(b2, 25);
                ((fn_add)vs[42])(s, b1);
                ((fn_add)vs[42])(s, b2);
                ((fn_gu32)vs[39])(s, &cnt2);
                ((fn_gu32)vs[45])(s, &tl2);
                h_ctc = ((fn_ctc)vs[41])(s, &bc);
                if (SUCCEEDED(h_ctc) && bc) ((fn_gcl)vtbl_of(bc)[5])(bc, &clc);
            }
        }
        if (bc) com_rel(bc);
        if (b1) com_rel(b1);
        if (b2) com_rel(b2);
        if (s) com_rel(s);
        g_ret = 1; g_err = 0;
        ROW("e=%lu/%lu bi0=%08lX st0=%08lX sd0=%08lX two=%lu/%lu ctc=%08lX/%lu",
            (unsigned long)cnt0, (unsigned long)tl0, (unsigned long)h_bi0,
            (unsigned long)h_st0, (unsigned long)h_sd0,
            (unsigned long)cnt2, (unsigned long)tl2, (unsigned long)h_ctc, (unsigned long)clc);
    }

    /* S128-WO-50: DirectShow CLSID_FilterGraph empty FindFilterByName/GetState/RemoveFilter(NULL)/GetDuration */
    if (CASE("S128-WO-50.dshow_filtergraph_media_type_edges")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_rf)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ff)(void *, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gs)(void *, LONG, LONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gd)(void *, LONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_rfile)(void *, LPCWSTR, LPCWSTR);
        void *gb = NULL, *mc = NULL, *ms = NULL, *pf = NULL;
        HRESULT h_cr, h_ff = E_FAIL, h_rm = E_FAIL, h_gs = E_FAIL, h_gd = E_FAIL, h_rf = E_FAIL;
        LONG st = -1;
        LONGLONG dur = -1;

        h_cr = CoCreateInstance(&S128_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &S128_IID_IGraphBuilder, &gb);
        if (SUCCEEDED(h_cr) && gb) {
            void **vg = vtbl_of(gb);
            h_ff = ((fn_ff)vg[6])(gb, L"NoSuchFilter_S128", &pf);
            h_rm = ((fn_rf)vg[4])(gb, NULL);
            h_rf = ((fn_rfile)vg[13])(gb, L"C:\\s128_no_such_media.avi", NULL);
            if (SUCCEEDED(com_qi(gb, &S128_IID_IMediaControl, &mc)) && mc) {
                h_gs = ((fn_gs)vtbl_of(mc)[10])(mc, 0, &st);
                com_rel(mc);
            }
            if (SUCCEEDED(com_qi(gb, &S128_IID_IMediaSeeking, &ms)) && ms) {
                h_gd = ((fn_gd)vtbl_of(ms)[10])(ms, &dur);
                com_rel(ms);
            }
            com_rel(gb);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX ff=%08lX rm=%08lX rf=%08lX gs=%08lX/%ld gd=%08lX",
            (unsigned long)h_cr, (unsigned long)h_ff, (unsigned long)h_rm,
            (unsigned long)h_rf, (unsigned long)h_gs, (long)st, (unsigned long)h_gd);
    }

    /* S128-WO-51: D2D1CreateFactory + CreatePathGeometry empty GetBounds + Open/Figure/Close/FillContains/reopen */
    if (CASE("S128-WO-51.d2d1_path_geometry_empty_bounds_sink")) {
        typedef HRESULT (WINAPI *fn_d2d)(UINT32, const GUID *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cpg)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gb)(void *, const void *, S128_RECTF *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_fcp)(void *, S128_PT2F, const void *, float, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_open)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cnt)(void *, UINT32 *);
        typedef void    (STDMETHODCALLTYPE *fn_bf)(void *, S128_PT2F, UINT32);
        typedef void    (STDMETHODCALLTYPE *fn_al)(void *, S128_PT2F);
        typedef void    (STDMETHODCALLTYPE *fn_ef)(void *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cl)(void *);
        fn_d2d cf = hd2d ? (fn_d2d)GET(hd2d, "D2D1CreateFactory") : NULL;
        void *fac = NULL, *pg = NULL, *sk = NULL, *sk2 = NULL;
        HRESULT h_f = E_FAIL, h_gb0 = E_FAIL, h_gb1 = E_FAIL, h_op2 = E_FAIL;
        S128_RECTF r0 = { 0,0,0,0 }, r1 = { 0,0,0,0 };
        UINT32 fc0 = 99, sc0 = 99, fc1 = 99, sc1 = 99;
        BOOL in1 = 9, out1 = 9;
        int r0_inf = 0;

        if (cf) h_f = cf(0 /* SINGLE_THREADED */, &S128_IID_ID2D1Factory, NULL, &fac);
        if (SUCCEEDED(h_f) && fac) {
            if (SUCCEEDED(((fn_cpg)vtbl_of(fac)[10])(fac, &pg)) && pg) {
                void **vp = vtbl_of(pg);
                h_gb0 = ((fn_gb)vp[4])(pg, NULL, &r0);
                r0_inf = (r0.left > 1e30f && r0.right < -1e30f);
                ((fn_cnt)vp[20])(pg, &fc0);
                ((fn_cnt)vp[19])(pg, &sc0);

                if (SUCCEEDED(((fn_open)vp[17])(pg, &sk)) && sk) {
                    void **vs = vtbl_of(sk);
                    S128_PT2F p0 = { 10.0f, 20.0f }, p1 = { 50.0f, 20.0f }, p2 = { 50.0f, 80.0f }, p3 = { 10.0f, 80.0f };
                    ((fn_bf)vs[5])(sk, p0, 0 /* FILLED */);
                    ((fn_al)vs[10])(sk, p1);
                    ((fn_al)vs[10])(sk, p2);
                    ((fn_al)vs[10])(sk, p3);
                    ((fn_ef)vs[8])(sk, 1 /* CLOSED */);
                    ((fn_cl)vs[9])(sk);
                    com_rel(sk);
                }
                h_gb1 = ((fn_gb)vp[4])(pg, NULL, &r1);
                ((fn_cnt)vp[20])(pg, &fc1);
                ((fn_cnt)vp[19])(pg, &sc1);
                {
                    S128_PT2F pin = { 25.0f, 40.0f }, pout = { 100.0f, 100.0f };
                    ((fn_fcp)vp[7])(pg, pin, NULL, 0.25f, &in1);
                    ((fn_fcp)vp[7])(pg, pout, NULL, 0.25f, &out1);
                }
                h_op2 = ((fn_open)vp[17])(pg, &sk2);
                if (sk2) com_rel(sk2);
                com_rel(pg);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("f=%08lX gb0=%08lX/inf:%d/%u/%u gb1=%08lX:%.0f,%.0f,%.0f,%.0f/%u/%u hit=%d/%d op2=%08lX",
            (unsigned long)h_f, (unsigned long)h_gb0, r0_inf, fc0, sc0,
            (unsigned long)h_gb1, r1.left, r1.top, r1.right, r1.bottom, fc1, sc1,
            in1 ? 1 : 0, out1 ? 1 : 0, (unsigned long)h_op2);
    }

    /* S128-WO-52: D2D1 RectangleGeometry ComputeArea/Length + Ellipse(0,0) + empty GeometryGroup */
    if (CASE("S128-WO-52.d2d1_rect_ellipse_rounded_geom_area")) {
        typedef HRESULT (WINAPI *fn_d2d)(UINT32, const GUID *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_crect)(void *, const S128_RECTF *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cell)(void *, const S128_ELLIPSE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cgrp)(void *, UINT32, void **, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_area)(void *, const void *, float, float *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gb)(void *, const void *, S128_RECTF *);
        fn_d2d cf = hd2d ? (fn_d2d)GET(hd2d, "D2D1CreateFactory") : NULL;
        void *fac = NULL, *rg = NULL, *eg = NULL, *gg = NULL, *gg2 = NULL;
        volatile HRESULT h_a = E_FAIL, h_l = E_FAIL, h_eg = E_FAIL, h_gg = E_FAIL, h_gg2 = E_FAIL, h_ggb = E_FAIL;
        DWORD x_gg = 0;
        float area = -1.0f, len = -1.0f, ea = -1.0f;
        S128_RECTF ggb = { 0,0,0,0 };
        int ggb_inf = 0;

        if (cf && SUCCEEDED(cf(0, &S128_IID_ID2D1Factory, NULL, &fac)) && fac) {
            void **vf = vtbl_of(fac);
            S128_RECTF rc = { 10.0f, 20.0f, 50.0f, 60.0f };
            S128_ELLIPSE el = { { 5.0f, 5.0f }, 0.0f, 0.0f };
            void *empty_arr[1] = { NULL };
            if (SUCCEEDED(((fn_crect)vf[5])(fac, &rc, &rg)) && rg) {
                h_a = ((fn_area)vtbl_of(rg)[13])(rg, NULL, 0.25f, &area);
                h_l = ((fn_area)vtbl_of(rg)[14])(rg, NULL, 0.25f, &len);
                com_rel(rg);
            }
            h_eg = ((fn_cell)vf[7])(fac, &el, &eg);
            if (SUCCEEDED(h_eg) && eg) {
                ((fn_area)vtbl_of(eg)[13])(eg, NULL, 0.25f, &ea);
                com_rel(eg);
            }
            g_exc = 0;
            TRY
                h_gg = ((fn_cgrp)vf[8])(fac, 0, NULL, 0, &gg);
            CATCH
            x_gg = g_exc;
            if (gg) { com_rel(gg); gg = NULL; }
            h_gg2 = ((fn_cgrp)vf[8])(fac, 0, empty_arr, 0, &gg2);
            if (SUCCEEDED(h_gg2) && gg2) {
                h_ggb = ((fn_gb)vtbl_of(gg2)[4])(gg2, NULL, &ggb);
                ggb_inf = (ggb.left > 1e30f && ggb.right < -1e30f);
                com_rel(gg2);
            }
            com_rel(fac);
        }
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("rect=%08lX:%.0f/%08lX:%.0f ell=%08lX/%.0f grpn=%08lX/%08lX grp0=%08lX/%08lX/inf:%d",
            (unsigned long)h_a, area, (unsigned long)h_l, len,
            (unsigned long)h_eg, ea, (unsigned long)h_gg, (unsigned long)x_gg,
            (unsigned long)h_gg2, (unsigned long)h_ggb, ggb_inf);
    }

    /* S128-WO-53: IWICImagingFactory::CreateBitmap 0x0/4x0 + CopyPixels OOB/0-width/undersized stride/cb/NULL */
    if (CASE("S128-WO-53.wic_bitmap_create_copypixels_edges")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, UINT, UINT, const GUID *, UINT, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cp)(void *, const S128_WICRECT *, UINT, UINT, BYTE *);
        void *fac = NULL, *bmp = NULL, *b0 = NULL;
        HRESULT h_f, h_00 = E_FAIL, h_40 = E_FAIL, h_ok = E_FAIL;
        HRESULT h_cp_all = E_FAIL, h_cp_sub = E_FAIL, h_cp_oob = E_FAIL, h_cp_w0 = E_FAIL, h_cp_str = E_FAIL, h_cp_cb = E_FAIL, h_cp_nul = E_FAIL;
        BYTE pix[64];

        h_f = CoCreateInstance(&S128_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &S128_IID_IWICFactory, &fac);
        if (SUCCEEDED(h_f) && fac) {
            void **vf = vtbl_of(fac);
            h_00 = ((fn_cb)vf[17])(fac, 0, 0, &S128_WIC_32BGRA, 2, &b0); if (b0) { com_rel(b0); b0 = NULL; }
            h_40 = ((fn_cb)vf[17])(fac, 4, 0, &S128_WIC_32BGRA, 2, &b0); if (b0) { com_rel(b0); b0 = NULL; }
            h_ok = ((fn_cb)vf[17])(fac, 4, 4, &S128_WIC_32BGRA, 2, &bmp);
            if (SUCCEEDED(h_ok) && bmp) {
                fn_cp cp = (fn_cp)vtbl_of(bmp)[7];
                S128_WICRECT r_sub = { 1, 1, 2, 2 }, r_oob = { 3, 3, 4, 4 }, r_w0 = { 1, 1, 0, 2 };
                h_cp_all = cp(bmp, NULL, 16, 64, pix);
                h_cp_sub = cp(bmp, &r_sub, 8, 16, pix);
                h_cp_oob = cp(bmp, &r_oob, 16, 64, pix);
                h_cp_w0  = cp(bmp, &r_w0, 8, 16, pix);
                h_cp_str = cp(bmp, NULL, 4, 64, pix);
                h_cp_cb  = cp(bmp, NULL, 16, 16, pix);
                h_cp_nul = cp(bmp, NULL, 16, 64, NULL);
                com_rel(bmp);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("00=%08lX 40=%08lX all=%08lX sub=%08lX oob=%08lX w0=%08lX str=%08lX cb=%08lX nul=%08lX",
            (unsigned long)h_00, (unsigned long)h_40, (unsigned long)h_cp_all, (unsigned long)h_cp_sub,
            (unsigned long)h_cp_oob, (unsigned long)h_cp_w0, (unsigned long)h_cp_str,
            (unsigned long)h_cp_cb, (unsigned long)h_cp_nul);
    }

    /* S128-WO-54: WIC CreateBitmapFromMemory errors + BitmapClipper OOB/double-init + BitmapScaler(0,0) */
    if (CASE("S128-WO-54.wic_bitmap_from_memory_and_clipper")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cc)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ci)(void *, void *, const S128_WICRECT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_si)(void *, void *, UINT, UINT, UINT);
        void *fac = NULL, *bmp = NULL, *clip = NULL, *sc = NULL, *bt = NULL;
        HRESULT h_str = E_FAIL, h_cb = E_FAIL, h_nul = E_FAIL, h_ok = E_FAIL;
        HRESULT h_coob = E_FAIL, h_cok = E_FAIL, h_c2 = E_FAIL, h_sc0 = E_FAIL;
        BYTE pix[64];
        memset(pix, 0xAB, sizeof pix);

        if (SUCCEEDED(CoCreateInstance(&S128_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &S128_IID_IWICFactory, &fac)) && fac) {
            void **vf = vtbl_of(fac);
            h_str = ((fn_cbm)vf[20])(fac, 4, 4, &S128_WIC_32BGRA, 4, 64, pix, &bt); if (bt) { com_rel(bt); bt = NULL; }
            h_cb  = ((fn_cbm)vf[20])(fac, 4, 4, &S128_WIC_32BGRA, 16, 16, pix, &bt); if (bt) { com_rel(bt); bt = NULL; }
            h_nul = ((fn_cbm)vf[20])(fac, 4, 4, &S128_WIC_32BGRA, 16, 64, NULL, &bt); if (bt) { com_rel(bt); bt = NULL; }
            h_ok  = ((fn_cbm)vf[20])(fac, 4, 4, &S128_WIC_32BGRA, 16, 64, pix, &bmp);
            if (SUCCEEDED(h_ok) && bmp) {
                if (SUCCEEDED(((fn_cc)vf[12])(fac, &clip)) && clip) {
                    S128_WICRECT roob = { 2, 2, 4, 4 }, rok = { 1, 1, 2, 2 };
                    h_coob = ((fn_ci)vtbl_of(clip)[8])(clip, bmp, &roob);
                    h_cok  = ((fn_ci)vtbl_of(clip)[8])(clip, bmp, &rok);
                    h_c2   = ((fn_ci)vtbl_of(clip)[8])(clip, bmp, &rok);
                    com_rel(clip);
                }
                if (SUCCEEDED(((fn_cc)vf[11])(fac, &sc)) && sc) {
                    h_sc0 = ((fn_si)vtbl_of(sc)[8])(sc, bmp, 0, 0, 0);
                    com_rel(sc);
                }
                com_rel(bmp);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("mem=%08lX/%08lX/%08lX/%08lX clip=%08lX/%08lX/%08lX sc0=%08lX",
            (unsigned long)h_str, (unsigned long)h_cb, (unsigned long)h_nul, (unsigned long)h_ok,
            (unsigned long)h_coob, (unsigned long)h_cok, (unsigned long)h_c2, (unsigned long)h_sc0);
    }

    /* S128-WO-55: IDWriteTextLayout 0x0 box empty & non-empty GetMetrics + GetLineMetrics 2-pass + HitTest */
    if (CASE("S128-WO-55.dwrite_layout_empty_and_zero_box_metrics")) {
        typedef HRESULT (WINAPI *fn_dw)(UINT32, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, LPCWSTR, void *, UINT32, UINT32, UINT32, float, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, LPCWSTR, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gm)(void *, S128_DW_METRICS *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_glm)(void *, S128_DW_LINE *, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_htp)(void *, float, float, BOOL *, BOOL *, S128_DW_HT *);
        fn_dw cf = hdw ? (fn_dw)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *tf = NULL, *tl0 = NULL, *tlz = NULL, *tlm = NULL;
        S128_DW_METRICS m0, mz, mm;
        HRESULT h_m0 = E_FAIL, h_mz = E_FAIL, h_glm0 = E_FAIL, h_glm1 = E_FAIL, h_ht = E_FAIL;
        UINT32 act0 = 99, act1 = 99;
        BOOL isTrail = 9, isIn = 9;
        S128_DW_HT ht;
        S128_DW_LINE lines[4];
        memset(&m0, 0, sizeof m0); memset(&mz, 0, sizeof mz); memset(&mm, 0, sizeof mm); memset(&ht, 0, sizeof ht);

        if (cf && SUCCEEDED(cf(0 /* SHARED */, &S128_IID_IDWriteFactory, &fac)) && fac) {
            void **vf = vtbl_of(fac);
            if (SUCCEEDED(((fn_ctf)vf[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                if (SUCCEEDED(((fn_ctl)vf[18])(fac, L"", 0, tf, 0.0f, 0.0f, &tl0)) && tl0) {
                    h_m0 = ((fn_gm)vtbl_of(tl0)[60])(tl0, &m0);
                    com_rel(tl0);
                }
                if (SUCCEEDED(((fn_ctl)vf[18])(fac, L"Hi", 2, tf, 0.0f, 0.0f, &tlz)) && tlz) {
                    h_mz = ((fn_gm)vtbl_of(tlz)[60])(tlz, &mz);
                    com_rel(tlz);
                }
                if (SUCCEEDED(((fn_ctl)vf[18])(fac, L"Hello\nWorld", 11, tf, 200.0f, 100.0f, &tlm)) && tlm) {
                    void **vl = vtbl_of(tlm);
                    ((fn_gm)vl[60])(tlm, &mm);
                    h_glm0 = ((fn_glm)vl[59])(tlm, NULL, 0, &act0);
                    h_glm1 = ((fn_glm)vl[59])(tlm, lines, 4, &act1);
                    h_ht   = ((fn_htp)vl[64])(tlm, 0.0f, 0.0f, &isTrail, &isIn, &ht);
                    com_rel(tlm);
                }
                com_rel(tf);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("m0=%08lX:%u/%d/%d mz=%08lX:%u/%d/%d mm=%u glm=%08lX/%u,%08lX/%u ht=%08lX/%u",
            (unsigned long)h_m0, m0.lineCount, m0.width == 0.0f, m0.height > 0.0f,
            (unsigned long)h_mz, mz.lineCount, mz.width > 0.0f, mz.height > 0.0f,
            mm.lineCount, (unsigned long)h_glm0, act0, (unsigned long)h_glm1, act1,
            (unsigned long)h_ht, ht.textPosition);
    }

    /* S128-WO-56: IDWriteTextFormat setter validation (99, negative tab stop, GetFontFamilyName undersized) */
    if (CASE("S128-WO-56.dwrite_text_format_setters_validation")) {
        typedef HRESULT (WINAPI *fn_dw)(UINT32, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, LPCWSTR, void *, UINT32, UINT32, UINT32, float, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_su)(void *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sf)(void *, float);
        typedef UINT32  (STDMETHODCALLTYPE *fn_gl)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gn)(void *, WCHAR *, UINT32);
        fn_dw cf = hdw ? (fn_dw)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *tf = NULL;
        HRESULT h_ta = E_FAIL, h_pa = E_FAIL, h_ww = E_FAIL, h_rd = E_FAIL, h_fd = E_FAIL;
        HRESULT h_tn = E_FAIL, h_t0 = E_FAIL, h_tok = E_FAIL, h_nsm = E_FAIL, h_nok = E_FAIL;
        UINT32 flen = 99;

        if (cf && SUCCEEDED(cf(0, &S128_IID_IDWriteFactory, &fac)) && fac) {
            if (SUCCEEDED(((fn_ctf)vtbl_of(fac)[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                void **vt = vtbl_of(tf);
                WCHAR fb[16];
                h_ta  = ((fn_su)vt[3])(tf, 99);
                h_pa  = ((fn_su)vt[4])(tf, 99);
                h_ww  = ((fn_su)vt[5])(tf, 99);
                h_rd  = ((fn_su)vt[6])(tf, 99);
                h_fd  = ((fn_su)vt[7])(tf, 99);
                h_tn  = ((fn_sf)vt[8])(tf, -1.0f);
                h_t0  = ((fn_sf)vt[8])(tf, 0.0f);
                h_tok = ((fn_sf)vt[8])(tf, 32.0f);
                flen  = ((fn_gl)vt[20])(tf);
                h_nsm = ((fn_gn)vt[21])(tf, fb, 3);
                h_nok = ((fn_gn)vt[21])(tf, fb, 16);
                com_rel(tf);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("e=%08lX/%08lX/%08lX/%08lX/%08lX tab=%08lX/%08lX/%08lX nm=%u/%08lX/%08lX",
            (unsigned long)h_ta, (unsigned long)h_pa, (unsigned long)h_ww,
            (unsigned long)h_rd, (unsigned long)h_fd,
            (unsigned long)h_tn, (unsigned long)h_t0, (unsigned long)h_tok,
            flen, (unsigned long)h_nsm, (unsigned long)h_nok);
    }

    /* S128-WO-57: DWrite CreateNumberSubstitution(99), CreateTypography OOB, FindFamilyName miss, RenderingParams */
    if (CASE("S128-WO-57.dwrite_factory_fontcollection_and_numsub")) {
        typedef HRESULT (WINAPI *fn_dw)(UINT32, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cns)(void *, UINT32, LPCWSTR, BOOL, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cty)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gfc)(void *, void **, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ffn)(void *, LPCWSTR, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_crp)(void *, void **);
        typedef struct { UINT32 tag; UINT32 param; } DW_FF;
        typedef HRESULT (STDMETHODCALLTYPE *fn_gff)(void *, UINT32, DW_FF *);
        typedef float   (STDMETHODCALLTYPE *fn_gf)(void *);
        fn_dw cf = hdw ? (fn_dw)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *ns = NULL, *ty = NULL, *fc = NULL, *rp = NULL;
        HRESULT h_nsb = E_FAIL, h_nsok = E_FAIL, h_tyo = E_FAIL, h_ffm = E_FAIL, h_rp = E_FAIL;
        UINT32 idx = 123;
        BOOL exists = 9;
        float gam = -1.0f;

        if (cf && SUCCEEDED(cf(0, &S128_IID_IDWriteFactory, &fac)) && fac) {
            void **vf = vtbl_of(fac);
            h_nsb  = ((fn_cns)vf[22])(fac, 99, L"en-us", FALSE, &ns); if (ns) { com_rel(ns); ns = NULL; }
            h_nsok = ((fn_cns)vf[22])(fac, 0, L"en-us", FALSE, &ns);  if (ns) { com_rel(ns); ns = NULL; }
            if (SUCCEEDED(((fn_cty)vf[16])(fac, &ty)) && ty) {
                DW_FF f;
                h_tyo = ((fn_gff)vtbl_of(ty)[5])(ty, 0, &f);
                com_rel(ty);
            }
            if (SUCCEEDED(((fn_gfc)vf[3])(fac, &fc, FALSE)) && fc) {
                h_ffm = ((fn_ffn)vtbl_of(fc)[5])(fc, L"NoSuchFont_S128_XYZ", &idx, &exists);
                com_rel(fc);
            }
            h_rp = ((fn_crp)vf[10])(fac, &rp);
            if (SUCCEEDED(h_rp) && rp) {
                gam = ((fn_gf)vtbl_of(rp)[3])(rp);
                com_rel(rp);
            }
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("ns=%08lX/%08lX tyo=%08lX ffm=%08lX/%d/%lX rp=%08lX/%d",
            (unsigned long)h_nsb, (unsigned long)h_nsok, (unsigned long)h_tyo,
            (unsigned long)h_ffm, exists ? 1 : 0, (unsigned long)idx,
            (unsigned long)h_rp, gam > 0.5f && gam < 4.0f);
    }

    if (mf_up && mfsh) mfsh();
    if (hdw) FreeLibrary(hdw);
    if (hd2d) FreeLibrary(hd2d);
    if (hmf) FreeLibrary(hmf);
    if (SUCCEEDED(co_hr)) CoUninitialize();
}

/* ============================================================================
 * GROUP 6: Winsock / DNS / IPHelper (ws2_32, iphlpapi, dnsapi, S128-WO-58..66)
 * ============================================================================ */

static void grp_wo_net_dns_iphlp(int arg)
{
    WSADATA wd;
    int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    HMODULE hip = LoadLibraryW(L"iphlpapi.dll");
    HMODULE hdns = LoadLibraryW(L"dnsapi.dll");
    (void)arg;

    /* S128-WO-58: getaddrinfo & GetAddrInfoW NULL+NULL, port "0", AI_NUMERICHOST, bad family/socktype */
    if (CASE("S128-WO-58.ws2_getaddrinfo_null_port0_numerichost")) {
        struct addrinfo *res = NULL, h;
        ADDRINFOW *wres = NULL, wh;
        int r_nn = -1, r_p0 = -1, p0_port = -1, r_nh_bad = -1, r_nh_ok = -1, r_bf = -1, r_bs = -1, r_wnn = -1, r_wnh = -1;

        if (wsa_ok) {
            r_nn = getaddrinfo(NULL, NULL, NULL, &res); if (res) { freeaddrinfo(res); res = NULL; }
            r_p0 = getaddrinfo("127.0.0.1", "0", NULL, &res);
            if (r_p0 == 0 && res) {
                p0_port = ntohs(((struct sockaddr_in *)res->ai_addr)->sin_port);
                freeaddrinfo(res); res = NULL;
            }
            memset(&h, 0, sizeof h); h.ai_flags = AI_NUMERICHOST;
            r_nh_bad = getaddrinfo("localhost", NULL, &h, &res); if (res) { freeaddrinfo(res); res = NULL; }
            r_nh_ok  = getaddrinfo("127.0.0.1", "80", &h, &res); if (res) { freeaddrinfo(res); res = NULL; }

            memset(&h, 0, sizeof h); h.ai_family = 999;
            r_bf = getaddrinfo("127.0.0.1", NULL, &h, &res); if (res) { freeaddrinfo(res); res = NULL; }
            memset(&h, 0, sizeof h); h.ai_socktype = 999;
            r_bs = getaddrinfo("127.0.0.1", NULL, &h, &res); if (res) { freeaddrinfo(res); res = NULL; }

            r_wnn = GetAddrInfoW(NULL, NULL, NULL, &wres); if (wres) { FreeAddrInfoW(wres); wres = NULL; }
            memset(&wh, 0, sizeof wh); wh.ai_flags = AI_NUMERICHOST;
            r_wnh = GetAddrInfoW(L"localhost", NULL, &wh, &wres); if (wres) { FreeAddrInfoW(wres); wres = NULL; }
        }
        g_ret = 1; g_err = 0;
        ROW("nn=%d p0=%d/%d nh=%d/%d bf=%d bs=%d w=%d/%d",
            r_nn, r_p0, p0_port, r_nh_bad, r_nh_ok, r_bf, r_bs, r_wnn, r_wnh);
    }

    /* S128-WO-59: getnameinfo & GetNameInfoW undersized host/serv buffers, NULLs, bad salen */
    if (CASE("S128-WO-59.ws2_getnameinfo_undersized_bufs")) {
        struct sockaddr_in sin;
        char hb[32], sb[16];
        WCHAR whb[32], wsb[16];
        int r_h4 = -1, r_s2 = -1, r_hnul = -1, r_both = -1, r_sal = -1, r_wh4 = -1, r_wok = -1;

        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(80);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (wsa_ok) {
            r_h4   = getnameinfo((struct sockaddr *)&sin, sizeof sin, hb, 4, NULL, 0, NI_NUMERICHOST);
            r_s2   = getnameinfo((struct sockaddr *)&sin, sizeof sin, NULL, 0, sb, 2, NI_NUMERICSERV);
            r_hnul = getnameinfo((struct sockaddr *)&sin, sizeof sin, NULL, 0, sb, sizeof sb, NI_NUMERICSERV);
            r_both = getnameinfo((struct sockaddr *)&sin, sizeof sin, NULL, 0, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
            r_sal  = getnameinfo((struct sockaddr *)&sin, 4, hb, sizeof hb, sb, sizeof sb, NI_NUMERICHOST | NI_NUMERICSERV);
            r_wh4  = GetNameInfoW((struct sockaddr *)&sin, sizeof sin, whb, 4, NULL, 0, NI_NUMERICHOST);
            r_wok  = GetNameInfoW((struct sockaddr *)&sin, sizeof sin, whb, 32, wsb, 16, NI_NUMERICHOST | NI_NUMERICSERV);
        }
        g_ret = 1; g_err = 0;
        ROW("h4=%d s2=%d hnul=%d both=%d sal=%d wh4=%d wok=%d",
            r_h4, r_s2, r_hnul, r_both, r_sal, r_wh4, r_wok);
    }

    /* S128-WO-60: GetAdaptersAddresses SizePointer=NULL, *SizePointer=0, small, bad family, valid */
    if (CASE("S128-WO-60.iphlp_getadaptersaddresses_size_and_flags")) {
        typedef ULONG (WINAPI *fn_gaa)(ULONG, ULONG, void *, void *, ULONG *);
        fn_gaa gaa = hip ? (fn_gaa)GET(hip, "GetAdaptersAddresses") : NULL;
        ULONG r_np = 999, r_z = 999, r_sm = 999, r_bf = 999, r_ok = 999;
        ULONG sz_z = 0, sz_sm = 16, sz_bf = 0;
        BYTE small_b[16];

        if (gaa) {
            r_np = gaa(AF_UNSPEC, 0, NULL, NULL, NULL);
            r_z  = gaa(AF_UNSPEC, 0, NULL, NULL, &sz_z);
            r_sm = gaa(AF_UNSPEC, 0, NULL, small_b, &sz_sm);
            r_bf = gaa(999, 0, NULL, NULL, &sz_bf);
            if (sz_z > 0) {
                ULONG sz = sz_z + 4096;
                void *buf = HeapAlloc(GetProcessHeap(), 0, sz);
                if (buf) {
                    r_ok = gaa(AF_UNSPEC, 0, NULL, buf, &sz);
                    HeapFree(GetProcessHeap(), 0, buf);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("np=%lu z=%lu/%d sm=%lu/%d bf=%lu ok=%lu",
            (unsigned long)r_np, (unsigned long)r_z, sz_z > 0,
            (unsigned long)r_sm, sz_sm > 16, (unsigned long)r_bf, (unsigned long)r_ok);
    }

    /* S128-WO-61: WSAAddressToStringW/A undersized buffer & lpdwAddressStringLength update */
    if (CASE("S128-WO-61.ws2_address_to_string_undersized")) {
        struct sockaddr_in sin;
        WCHAR wb[64];
        char ab[64];
        DWORD l0 = 0, lsm = 0, lok = 0, la0 = 0, lbad = 64;
        int r0 = -9, e0 = 0, rsm = -9, esm = 0, rok = -9, ra0 = -9, ea0 = 0, rbad = -9, ebad = 0;
        char s_ok[32] = "";

        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(8080);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (wsa_ok) {
            r0 = WSAAddressToStringW((struct sockaddr *)&sin, sizeof sin, NULL, wb, &l0); e0 = WSAGetLastError();
            lsm = (l0 > 1) ? (l0 - 1) : 1;
            rsm = WSAAddressToStringW((struct sockaddr *)&sin, sizeof sin, NULL, wb, &lsm); esm = WSAGetLastError();
            lok = l0;
            rok = WSAAddressToStringW((struct sockaddr *)&sin, sizeof sin, NULL, wb, &lok);
            if (rok == 0) w_to_ascii(wb, s_ok, sizeof s_ok);

            ra0 = WSAAddressToStringA((struct sockaddr *)&sin, sizeof sin, NULL, ab, &la0); ea0 = WSAGetLastError();
            rbad = WSAAddressToStringW((struct sockaddr *)&sin, 4, NULL, wb, &lbad); ebad = WSAGetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("w0=%d/%d/%lu sm=%d/%d/%lu ok=%d/%lu:%s a0=%d/%d/%lu bad=%d/%d",
            r0, e0, (unsigned long)l0, rsm, esm, (unsigned long)lsm,
            rok, (unsigned long)lok, s_ok, ra0, ea0, (unsigned long)la0, rbad, ebad);
    }

    /* S128-WO-62: ioctlsocket FIONREAD invalid/NULL/5-byte loopback + FIONBIO WSAEWOULDBLOCK */
    if (CASE("S128-WO-62.ws2_ioctl_fionread_oob_linger")) {
        u_long n = 0, one = 1;
        int r_inv = -9, e_inv = 0, r_nul = -9, e_nul = 0, r_5 = -9, n5 = -1, r_wb = -9, e_wb = 0;

        if (wsa_ok) {
            SOCKET ls, cs, as;
            struct sockaddr_in sin;
            int sl = sizeof sin;

            r_inv = ioctlsocket(INVALID_SOCKET, FIONREAD, &n); e_inv = WSAGetLastError();
            ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (ls != INVALID_SOCKET) {
                r_nul = ioctlsocket(ls, FIONREAD, NULL); e_nul = WSAGetLastError();
                memset(&sin, 0, sizeof sin);
                sin.sin_family = AF_INET; sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sin.sin_port = 0;
                if (bind(ls, (struct sockaddr *)&sin, sizeof sin) == 0 && listen(ls, 1) == 0 &&
                    getsockname(ls, (struct sockaddr *)&sin, &sl) == 0) {
                    cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    if (cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sin, sizeof sin) == 0) {
                        as = accept(ls, NULL, NULL);
                        if (as != INVALID_SOCKET) {
                            char tmp[8];
                            send(cs, "12345", 5, 0);
                            /* Wait briefly via select for loopback readability */
                            {
                                fd_set rfds; struct timeval tv = { 1, 0 };
                                FD_ZERO(&rfds); FD_SET(as, &rfds);
                                select(0, &rfds, NULL, NULL, &tv);
                            }
                            r_5 = ioctlsocket(as, FIONREAD, &n); n5 = (int)n;
                            recv(as, tmp, 5, 0);
                            ioctlsocket(as, FIONBIO, &one);
                            r_wb = recv(as, tmp, 1, 0); e_wb = WSAGetLastError();
                            closesocket(as);
                        }
                    }
                    if (cs != INVALID_SOCKET) closesocket(cs);
                }
                closesocket(ls);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("inv=%d/%d nul=%d/%d r5=%d/%d wb=%d/%d",
            r_inv, e_inv, r_nul, e_nul, r_5, n5, r_wb, e_wb);
    }

    /* S128-WO-63: GetIfTable / GetIpAddrTable sz=0 + GetIfTable2/FreeMibTable + GetBestInterface(127.0.0.1) */
    if (CASE("S128-WO-63.iphlp_get_if_table_and_ipaddr")) {
        typedef DWORD (WINAPI *fn_tbl)(void *, ULONG *, BOOL);
        typedef DWORD (WINAPI *fn_if2)(void **);
        typedef void  (WINAPI *fn_free)(void *);
        typedef DWORD (WINAPI *fn_best)(DWORD, DWORD *);
        fn_tbl  git  = hip ? (fn_tbl)GET(hip, "GetIfTable") : NULL;
        fn_tbl  giat = hip ? (fn_tbl)GET(hip, "GetIpAddrTable") : NULL;
        fn_if2  git2 = hip ? (fn_if2)GET(hip, "GetIfTable2") : NULL;
        fn_free fmb  = hip ? (fn_free)GET(hip, "FreeMibTable") : NULL;
        fn_best gbi  = hip ? (fn_best)GET(hip, "GetBestInterface") : NULL;
        ULONG s1 = 0, s2 = 0;
        DWORD r_it = 999, r_ia = 999, r_it2 = 999, r_bi = 999, bidx = 0;
        void *t2 = NULL;

        if (git)  r_it = git(NULL, &s1, FALSE);
        if (giat) r_ia = giat(NULL, &s2, FALSE);
        if (git2 && fmb) {
            r_it2 = git2(&t2);
            if (r_it2 == 0 && t2) fmb(t2);
        }
        if (gbi) r_bi = gbi(htonl(INADDR_LOOPBACK), &bidx);
        g_ret = 1; g_err = 0;
        ROW("it=%lu/%d ia=%lu/%d it2=%lu bi=%lu/%d",
            (unsigned long)r_it, s1 > 0, (unsigned long)r_ia, s2 > 0,
            (unsigned long)r_it2, (unsigned long)r_bi, bidx > 0);
    }

    /* S128-WO-64: GetNetworkParams / GetAdaptersInfo sz=0 + GetNumberOfInterfaces + GetIpStatisticsEx */
    if (CASE("S128-WO-64.iphlp_network_params_and_per_adapter")) {
        typedef DWORD (WINAPI *fn_np)(void *, ULONG *);
        typedef DWORD (WINAPI *fn_ni)(DWORD *);
        typedef ULONG (WINAPI *fn_st)(void *, ULONG);
        fn_np gnp = hip ? (fn_np)GET(hip, "GetNetworkParams") : NULL;
        fn_np gai = hip ? (fn_np)GET(hip, "GetAdaptersInfo") : NULL;
        fn_ni gni = hip ? (fn_ni)GET(hip, "GetNumberOfInterfaces") : NULL;
        fn_st gst = hip ? (fn_st)GET(hip, "GetIpStatisticsEx") : NULL;
        ULONG s1 = 0, s2 = 0;
        DWORD r_np = 999, r_ai = 999, r_ni = 999, nif = 0;
        ULONG r_st4 = 999, r_st6 = 999, r_stb = 999;
        BYTE stbuf[256];

        if (gnp) r_np = gnp(NULL, &s1);
        if (gai) r_ai = gai(NULL, &s2);
        if (gni) r_ni = gni(&nif);
        if (gst) {
            r_st4 = gst(stbuf, AF_INET);
            r_st6 = gst(stbuf, AF_INET6);
            r_stb = gst(stbuf, 999);
        }
        g_ret = 1; g_err = 0;
        ROW("np=%lu/%d ai=%lu ni=%lu/%d st=%lu/%lu/%lu",
            (unsigned long)r_np, s1 > 0, (unsigned long)r_ai,
            (unsigned long)r_ni, nif >= 1,
            (unsigned long)r_st4, (unsigned long)r_st6, (unsigned long)r_stb);
    }

    /* S128-WO-65: DnsValidateName_W & DnsNameCompare_W */
    if (CASE("S128-WO-65.dns_validate_name_and_compare")) {
        typedef DWORD (WINAPI *fn_val)(PCWSTR, int);
        typedef BOOL  (WINAPI *fn_cmp)(PCWSTR, PCWSTR);
        fn_val dval = hdns ? (fn_val)GET(hdns, "DnsValidateName_W") : NULL;
        fn_cmp dcmp = hdns ? (fn_cmp)GET(hdns, "DnsNameCompare_W") : NULL;
        DWORD v_ok = 999, v_dd = 999, v_us = 999, v_num = 999, v_emp = 999, v_ld = 999, v_sp = 999;
        int c_ci = -1, c_dot = -1, c_diff = -1;

        if (dval) {
            v_ok  = dval(L"example.com", 0 /* DnsNameDomain */);
            v_dd  = dval(L"bad..name", 0);
            v_us  = dval(L"under_score.com", 0);
            v_num = dval(L"123.456", 0);
            v_emp = dval(L"", 0);
            v_ld  = dval(L"-lead.com", 2 /* DnsNameHostnameFull */);
            v_sp  = dval(L"a b.com", 0);
        }
        if (dcmp) {
            c_ci   = dcmp(L"Foo.Com", L"foo.com") ? 1 : 0;
            c_dot  = dcmp(L"foo.com", L"FOO.COM.") ? 1 : 0;
            c_diff = dcmp(L"foo.com", L"bar.com") ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("val=%lu/%lu/%lu/%lu/%lu/%lu/%lu cmp=%d/%d/%d",
            (unsigned long)v_ok, (unsigned long)v_dd, (unsigned long)v_us,
            (unsigned long)v_num, (unsigned long)v_emp, (unsigned long)v_ld, (unsigned long)v_sp,
            c_ci, c_dot, c_diff);
    }

    /* S128-WO-66: WSAWaitForMultipleEvents(0), WSAEnumNetworkEvents, inet_ntop undersized, inet_pton mismatch */
    if (CASE("S128-WO-66.ws2_hton_ntoh_inet_ntoa_ntop_v6")) {
        DWORD w0 = 0;
        int ew0 = 0, en_ok = -9, en_inv = -9, einv = 0, p_mis = -9, p_uns = -9, e_uns = 0, n_sm = -1, e_nsm = 0;

        if (wsa_ok) {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            WSANETWORKEVENTS ne;
            struct in_addr a4;
            char nb[4];

            w0 = WSAWaitForMultipleEvents(0, NULL, FALSE, 0, FALSE); ew0 = WSAGetLastError();
            if (s != INVALID_SOCKET) {
                en_ok = WSAEnumNetworkEvents(s, NULL, &ne);
                closesocket(s);
            }
            en_inv = WSAEnumNetworkEvents(INVALID_SOCKET, NULL, &ne); einv = WSAGetLastError();

            p_mis = inet_pton(AF_INET, "::1", &a4);
            p_uns = inet_pton(AF_UNSPEC, "127.0.0.1", &a4); e_uns = WSAGetLastError();
            a4.s_addr = htonl(INADDR_LOOPBACK);
            n_sm = (inet_ntop(AF_INET, &a4, nb, 4) != NULL); e_nsm = WSAGetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("w0=%lu/%d en=%d,%d/%d pton=%d,%d/%d ntop=%d/%d",
            (unsigned long)w0, ew0, en_ok, en_inv, einv, p_mis, p_uns, e_uns, n_sm, e_nsm);
    }

    if (hdns) FreeLibrary(hdns);
    if (hip) FreeLibrary(hip);
    if (wsa_ok) WSACleanup();
}

/* ============================================================================
 * GROUP 7: NLS / Locale / Time (kernel32, S128-WO-67..78)
 * ============================================================================ */

static void grp_wo_nls_time(int arg)
{
    (void)arg;

    /* S128-WO-67: GetDateFormatEx / GetTimeFormatEx NULL+NULL cch=0, undersized cch=5, bad month=13 / hour=24 */
    if (CASE("S128-WO-67.nls_date_time_format_ex_null_cch0")) {
        SYSTEMTIME st = { 2024, 2, 4, 29, 13, 5, 9, 0 };
        SYSTEMTIME bad_d = { 2024, 13, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME bad_t = { 2024, 1, 0, 1, 24, 0, 0, 0 };
        WCHAR wb[64];
        char ds[24] = "", ts[24] = "";
        int dn0, df0, df5, df11, dbad, tn0, tf0, tf5, tf9, tbad;
        DWORD ed5, edb, et5, etb;

        dn0 = GetDateFormatEx(L"en-US", 0, NULL, NULL, NULL, 0, NULL);
        df0 = GetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", NULL, 0, NULL);
        SetLastError(S128_SENTINEL); df5 = GetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", wb, 5, NULL); ed5 = GetLastError();
        wb[0] = 0; df11 = GetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", wb, 11, NULL);
        w_to_ascii(wb, ds, sizeof ds);
        SetLastError(S128_SENTINEL); dbad = GetDateFormatEx(L"en-US", 0, &bad_d, L"yyyy-MM-dd", wb, 64, NULL); edb = GetLastError();

        tn0 = GetTimeFormatEx(L"en-US", 0, NULL, NULL, NULL, 0);
        tf0 = GetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", NULL, 0);
        SetLastError(S128_SENTINEL); tf5 = GetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", wb, 5); et5 = GetLastError();
        wb[0] = 0; tf9 = GetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", wb, 9);
        w_to_ascii(wb, ts, sizeof ts);
        SetLastError(S128_SENTINEL); tbad = GetTimeFormatEx(L"en-US", 0, &bad_t, L"HH:mm:ss", wb, 64); etb = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("d=%d/%d/%d:%lu/%d:%s/%d:%lu t=%d/%d/%d:%lu/%d:%s/%d:%lu",
            dn0 > 0, df0, df5, (unsigned long)ed5, df11, ds, dbad, (unsigned long)edb,
            tn0 > 0, tf0, tf5, (unsigned long)et5, tf9, ts, tbad, (unsigned long)etb);
    }

    /* S128-WO-68: CompareStringEx NORM_IGNORECASE vs NORM_LINGUISTIC_CASING (tr-TR), empty strings, bad flags */
    if (CASE("S128-WO-68.nls_compare_string_ex_casing_flags")) {
        int c_ci, c_tr_ci, c_tr_ling, c_emp, c_dig, c_bad;
        DWORD e_bad;

        c_ci      = CompareStringEx(L"en-US", NORM_IGNORECASE, L"abc", 3, L"ABC", 3, NULL, NULL, 0);
        c_tr_ci   = CompareStringEx(L"tr-TR", NORM_IGNORECASE, L"i", 1, L"I", 1, NULL, NULL, 0);
        c_tr_ling = CompareStringEx(L"tr-TR", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, L"i", 1, L"I", 1, NULL, NULL, 0);
        c_emp     = CompareStringEx(L"en-US", 0, L"", 0, L"", 0, NULL, NULL, 0);
        c_dig     = CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"item2", -1, L"item10", -1, NULL, NULL, 0);
        SetLastError(S128_SENTINEL);
        c_bad     = CompareStringEx(L"en-US", 0x00008000u, L"a", 1, L"a", 1, NULL, NULL, 0);
        e_bad     = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ci=%d tr=%d/%d emp=%d dig=%d bad=%d/%lu",
            c_ci, c_tr_ci, c_tr_ling, c_emp, c_dig, c_bad, (unsigned long)e_bad);
    }

    /* S128-WO-69: LCMapStringEx UPPER/LOWER/SORTKEY cchDest=0 + SORTKEY|IGNORECASE + conflict + cchSrc=0 */
    if (CASE("S128-WO-69.nls_lcmapstringex_upper_lower_sortkey")) {
        WCHAR wb[32];
        BYTE sk1[64], sk2[64], sk3[64];
        int u0, usm, uok, sk0, sk_n1, sk_n2, sk_n3, r_conf, r_z;
        DWORD e_sm, e_conf, e_z;
        char us[16] = "";

        u0 = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"aBc", 3, NULL, 0, NULL, NULL, 0);
        SetLastError(S128_SENTINEL); usm = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"aBc", 3, wb, 2, NULL, NULL, 0); e_sm = GetLastError();
        wb[3] = 0; uok = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"aBc", 3, wb, 3, NULL, NULL, 0);
        w_to_ascii(wb, us, sizeof us);

        sk0   = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"a", 1, NULL, 0, NULL, NULL, 0);
        sk_n1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, L"a", 1, (LPWSTR)sk1, sizeof sk1, NULL, NULL, 0);
        sk_n2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, L"A", 1, (LPWSTR)sk2, sizeof sk2, NULL, NULL, 0);
        sk_n3 = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"b", 1, (LPWSTR)sk3, sizeof sk3, NULL, NULL, 0);

        SetLastError(S128_SENTINEL);
        r_conf = LCMapStringEx(L"en-US", LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"a", 1, wb, 32, NULL, NULL, 0);
        e_conf = GetLastError();
        SetLastError(S128_SENTINEL);
        r_z = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"a", 0, wb, 32, NULL, NULL, 0);
        e_z = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("u=%d/%d:%lu/%d:%s sk=%d/%d/%d conf=%d/%lu z=%d/%lu",
            u0, usm, (unsigned long)e_sm, uok, us,
            sk0 > 0, (sk_n1 > 0 && sk_n1 == sk_n2 && memcmp(sk1, sk2, (size_t)sk_n1) == 0),
            (sk_n1 > 0 && sk_n3 > 0 && memcmp(sk1, sk3, (size_t)(sk_n1 < sk_n3 ? sk_n1 : sk_n3)) < 0),
            r_conf, (unsigned long)e_conf, r_z, (unsigned long)e_z);
    }

    /* S128-WO-70: FoldStringW MAP_PRECOMPOSED / MAP_COMPOSITE / MAP_FOLDDIGITS / undersized / conflicts */
    if (CASE("S128-WO-70.nls_foldstringw_precomposed_digits")) {
        WCHAR decomp[2] = { L'e', 0x0301 }, pre[1] = { 0x00E9 }, ar[3] = { 0x0661, 0xFF12, 0x0663 };
        WCHAR out[16];
        int r_p0, r_p, r_c, r_d, r_sm, r_z0, r_cf;
        DWORD e_sm, e_z0, e_cf;

        r_p0 = FoldStringW(MAP_PRECOMPOSED, decomp, 2, NULL, 0);
        r_p  = FoldStringW(MAP_PRECOMPOSED, decomp, 2, out, 16);
        {
            int p_eq = (r_p == 1 && out[0] == 0x00E9);
            r_p = (r_p << 1) | p_eq;
        }
        r_c = FoldStringW(MAP_COMPOSITE, pre, 1, out, 16);
        {
            int c_eq = (r_c == 2 && out[0] == L'e' && out[1] == 0x0301);
            r_c = (r_c << 1) | c_eq;
        }
        r_d = FoldStringW(MAP_FOLDDIGITS, ar, 3, out, 16);
        {
            int d_eq = (r_d == 3 && out[0] == L'1' && out[1] == L'2' && out[2] == L'3');
            r_d = (r_d << 1) | d_eq;
        }
        SetLastError(S128_SENTINEL); r_sm = FoldStringW(MAP_COMPOSITE, pre, 1, out, 1); e_sm = GetLastError();
        SetLastError(S128_SENTINEL); r_z0 = FoldStringW(0, pre, 1, out, 16); e_z0 = GetLastError();
        SetLastError(S128_SENTINEL); r_cf = FoldStringW(MAP_PRECOMPOSED | MAP_COMPOSITE, pre, 1, out, 16); e_cf = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("p0=%d p=%d c=%d d=%d sm=%d/%lu z0=%d/%lu cf=%d/%lu",
            r_p0, r_p, r_c, r_d, r_sm, (unsigned long)e_sm, r_z0, (unsigned long)e_z0, r_cf, (unsigned long)e_cf);
    }

    /* S128-WO-71: SystemTimeToFileTime leap/non-leap Feb 29, 1900/2000, month=13, year=1600/1601, dow=99 */
    if (CASE("S128-WO-71.time_systime_to_filetime_calendar")) {
        SYSTEMTIME t_24 = { 2024, 2, 0, 29, 0,0,0,0 };
        SYSTEMTIME t_23 = { 2023, 2, 0, 29, 0,0,0,0 };
        SYSTEMTIME t_2000 = { 2000, 2, 0, 29, 0,0,0,0 };
        SYSTEMTIME t_1900 = { 1900, 2, 0, 29, 0,0,0,0 };
        SYSTEMTIME t_m13  = { 2024, 13, 0, 1, 0,0,0,0 };
        SYSTEMTIME t_1600 = { 1600, 12, 0, 31, 0,0,0,0 };
        SYSTEMTIME t_1601 = { 1601, 1, 99, 1, 0,0,0,0 };
        SYSTEMTIME t_ms   = { 2024, 1, 0, 1, 0,0,0,1000 };
        FILETIME ft;
        int r24, r23, r2000, r1900, rm13, r1600, r1601, rms, ft0;
        DWORD e23, e1900, em13, e1600, ems;

        r24 = SystemTimeToFileTime(&t_24, &ft) ? 1 : 0;
        SetLastError(S128_SENTINEL); r23 = SystemTimeToFileTime(&t_23, &ft) ? 1 : 0; e23 = GetLastError();
        r2000 = SystemTimeToFileTime(&t_2000, &ft) ? 1 : 0;
        SetLastError(S128_SENTINEL); r1900 = SystemTimeToFileTime(&t_1900, &ft) ? 1 : 0; e1900 = GetLastError();
        SetLastError(S128_SENTINEL); rm13  = SystemTimeToFileTime(&t_m13, &ft) ? 1 : 0; em13 = GetLastError();
        SetLastError(S128_SENTINEL); r1600 = SystemTimeToFileTime(&t_1600, &ft) ? 1 : 0; e1600 = GetLastError();
        r1601 = SystemTimeToFileTime(&t_1601, &ft) ? 1 : 0;
        ft0 = (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0);
        SetLastError(S128_SENTINEL); rms = SystemTimeToFileTime(&t_ms, &ft) ? 1 : 0; ems = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("l24=%d nl23=%d/%lu l2000=%d nl1900=%d/%lu m13=%d/%lu y1600=%d/%lu y1601=%d/%d ms=%d/%lu",
            r24, r23, (unsigned long)e23, r2000, r1900, (unsigned long)e1900,
            rm13, (unsigned long)em13, r1600, (unsigned long)e1600, r1601, ft0, rms, (unsigned long)ems);
    }

    /* S128-WO-72: FileTimeToSystemTime max positive, sign-bit overflow (0x8000... / 0xFFFF...), sub-ms truncation */
    if (CASE("S128-WO-72.time_filetime_to_systime_max_overflow")) {
        FILETIME f0 = { 0, 0 };
        FILETIME fmax = { 0xFFFFFFFFu, 0x7FFFFFFFu };
        FILETIME fhi  = { 0, 0x80000000u };
        FILETIME fall = { 0xFFFFFFFFu, 0xFFFFFFFFu };
        FILETIME f9999 = { 9999u, 0 };
        FILETIME f10000 = { 10000u, 0 };
        SYSTEMTIME st;
        int r0, rmax, rhi, rall, r9, r10;
        DWORD ehi, eall;
        WORD ymax = 0, m9 = 99, m10 = 99;

        r0 = FileTimeToSystemTime(&f0, &st) ? 1 : 0;
        rmax = FileTimeToSystemTime(&fmax, &st) ? 1 : 0; ymax = st.wYear;
        SetLastError(S128_SENTINEL); rhi = FileTimeToSystemTime(&fhi, &st) ? 1 : 0; ehi = GetLastError();
        SetLastError(S128_SENTINEL); rall = FileTimeToSystemTime(&fall, &st) ? 1 : 0; eall = GetLastError();
        r9 = FileTimeToSystemTime(&f9999, &st) ? 1 : 0; m9 = st.wMilliseconds;
        r10 = FileTimeToSystemTime(&f10000, &st) ? 1 : 0; m10 = st.wMilliseconds;

        g_ret = 1; g_err = 0;
        ROW("z=%d max=%d/%u hi=%d/%lu all=%d/%lu ms=%d:%u,%d:%u",
            r0, rmax, (unsigned)ymax, rhi, (unsigned long)ehi, rall, (unsigned long)eall,
            r9, (unsigned)m9, r10, (unsigned)m10);
    }

    /* S128-WO-73: TzSpecificLocalTimeToSystemTime & SystemTimeToTzSpecificLocalTime explicit US DST TZI */
    if (CASE("S128-WO-73.time_tz_specific_local_and_back")) {
        TIME_ZONE_INFORMATION tzi;
        SYSTEMTIME win_loc = { 2024, 1, 1, 15, 12, 0, 0, 0 };
        SYSTEMTIME sum_loc = { 2024, 7, 1, 15, 12, 0, 0, 0 };
        SYSTEMTIME bad_loc = { 2024, 13, 0, 1, 12, 0, 0, 0 };
        SYSTEMTIME utc_w, utc_s, back_s, utc_bad;
        int rw, rs, rb, rbad;
        DWORD ebad;

        memset(&tzi, 0, sizeof tzi);
        tzi.Bias = 300; /* UTC-5 */
        tzi.StandardBias = 0;
        tzi.DaylightBias = -60;
        /* 2nd Sunday of March 02:00 */
        tzi.DaylightDate.wMonth = 3; tzi.DaylightDate.wDay = 2; tzi.DaylightDate.wDayOfWeek = 0; tzi.DaylightDate.wHour = 2;
        /* 1st Sunday of November 02:00 */
        tzi.StandardDate.wMonth = 11; tzi.StandardDate.wDay = 1; tzi.StandardDate.wDayOfWeek = 0; tzi.StandardDate.wHour = 2;

        memset(&utc_w, 0, sizeof utc_w); memset(&utc_s, 0, sizeof utc_s); memset(&back_s, 0, sizeof back_s);
        rw = TzSpecificLocalTimeToSystemTime(&tzi, &win_loc, &utc_w) ? 1 : 0;
        rs = TzSpecificLocalTimeToSystemTime(&tzi, &sum_loc, &utc_s) ? 1 : 0;
        rb = SystemTimeToTzSpecificLocalTime(&tzi, &utc_s, &back_s) ? 1 : 0;
        SetLastError(S128_SENTINEL);
        rbad = TzSpecificLocalTimeToSystemTime(&tzi, &bad_loc, &utc_bad) ? 1 : 0;
        ebad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("w=%d/%u s=%d/%u b=%d/%u bad=%d/%lu",
            rw, (unsigned)utc_w.wHour, rs, (unsigned)utc_s.wHour,
            rb, (unsigned)back_s.wHour, rbad, (unsigned long)ebad);
    }

    /* S128-WO-74: IsValidLocaleName + GetLocaleInfoEx cch=0/NUMBER/undersized + LocaleNameToLCID("") */
    if (CASE("S128-WO-74.nls_enum_and_isvalid_locale_name")) {
        WCHAR wb[32];
        DWORD num = 0, e_sm;
        int v_en, v_inv, v_bad, v_nul, gi0, gi_num, gi_sm, l2n;
        LCID lcid_inv;

        v_en  = IsValidLocaleName(L"en-US") ? 1 : 0;
        v_inv = IsValidLocaleName(L"") ? 1 : 0;
        v_bad = IsValidLocaleName(L"zz-ZZ-bogus-1234567890") ? 1 : 0;
        v_nul = IsValidLocaleName(NULL) ? 1 : 0;

        gi0 = GetLocaleInfoEx(L"en-US", LOCALE_SISO639LANGNAME, NULL, 0);
        gi_num = GetLocaleInfoEx(L"en-US", LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, sizeof num / sizeof(WCHAR));
        SetLastError(S128_SENTINEL);
        gi_sm = GetLocaleInfoEx(L"en-US", LOCALE_SISO639LANGNAME, wb, 1);
        e_sm = GetLastError();

        lcid_inv = LocaleNameToLCID(L"", 0);
        wb[0] = L'X';
        l2n = LCIDToLocaleName(LOCALE_INVARIANT, wb, 32, 0);

        g_ret = 1; g_err = 0;
        ROW("v=%d/%d/%d/%d gi=%d,%d:%lu,%d/%lu lcid=%04lX l2n=%d/%d",
            v_en, v_inv, v_bad, v_nul,
            gi0, gi_num, (unsigned long)num, gi_sm, (unsigned long)e_sm,
            (unsigned long)lcid_inv, l2n, wb[0] == 0);
    }

    /* S128-WO-75: MultiByteToWideChar / WideCharToMultiByte CP_UTF8 strict invalid sequences & flag errors */
    if (CASE("S128-WO-75.nls_multibyte_codepage_strict")) {
        const char overlong[2] = { (char)0xC0, (char)0xAF };
        const char trunc3[2]   = { (char)0xE2, (char)0x82 };
        const WCHAR lone_sur[1] = { 0xD800 };
        const WCHAR pair_sur[2] = { 0xD83D, 0xDE00 };
        WCHAR wb[8];
        char ab[8];
        int m_ov, m_tr, w_lone, w_pair, w_badf, w_defc;
        DWORD e_ov, e_tr, e_lone, e_badf, e_defc;

        SetLastError(S128_SENTINEL); m_ov = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, overlong, 2, wb, 8); e_ov = GetLastError();
        SetLastError(S128_SENTINEL); m_tr = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, trunc3, 2, wb, 8); e_tr = GetLastError();
        SetLastError(S128_SENTINEL); w_lone = WideCharToMultiByte(CP_UTF8, 0x80 /* WC_ERR_INVALID_CHARS */, lone_sur, 1, ab, 8, NULL, NULL); e_lone = GetLastError();
        w_pair = WideCharToMultiByte(CP_UTF8, 0x80, pair_sur, 2, ab, 8, NULL, NULL);
        SetLastError(S128_SENTINEL); w_badf = WideCharToMultiByte(CP_UTF8, WC_COMPOSITECHECK, L"a", 1, ab, 8, NULL, NULL); e_badf = GetLastError();
        SetLastError(S128_SENTINEL); w_defc = WideCharToMultiByte(CP_UTF8, 0, L"a", 1, ab, 8, "?", NULL); e_defc = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ov=%d/%lu tr=%d/%lu lone=%d/%lu pair=%d badf=%d/%lu defc=%d/%lu",
            m_ov, (unsigned long)e_ov, m_tr, (unsigned long)e_tr,
            w_lone, (unsigned long)e_lone, w_pair,
            w_badf, (unsigned long)e_badf, w_defc, (unsigned long)e_defc);
    }

    /* S128-WO-76: GetStringTypeW CT_CTYPE1/2/3 + bad dwInfoType + cchSrc=0/-1 */
    if (CASE("S128-WO-76.nls_get_string_type_w_and_char_info")) {
        const WCHAR s[5] = { L'A', L'0', L' ', 0x00A0, 0x3000 };
        WORD ct1[6], ct2[6];
        int r1, r2, r_bad, r_z, r_m1;
        DWORD e_bad, e_z;

        memset(ct1, 0, sizeof ct1); memset(ct2, 0, sizeof ct2);
        r1 = GetStringTypeW(CT_CTYPE1, s, 5, ct1) ? 1 : 0;
        r2 = GetStringTypeW(CT_CTYPE2, s, 5, ct2) ? 1 : 0;
        SetLastError(S128_SENTINEL); r_bad = GetStringTypeW(99, s, 1, ct1) ? 1 : 0; e_bad = GetLastError();
        SetLastError(S128_SENTINEL); r_z   = GetStringTypeW(CT_CTYPE1, s, 0, ct1) ? 1 : 0; e_z = GetLastError();
        r_m1 = GetStringTypeW(CT_CTYPE1, L"A", -1, ct1) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("c1=%d:%04X,%04X,%04X,%04X,%04X c2=%d:%u bad=%d/%lu z=%d/%lu m1=%d/%04X",
            r1, (unsigned)ct1[0], (unsigned)ct1[1], (unsigned)ct1[2], (unsigned)ct1[3], (unsigned)ct1[4],
            r2, (unsigned)ct2[0], r_bad, (unsigned long)e_bad, r_z, (unsigned long)e_z,
            r_m1, (unsigned)ct1[1]);
    }

    /* S128-WO-77: CompareFileTime + DosDateTimeToFileTime / FileTimeToDosDateTime boundaries */
    if (CASE("S128-WO-77.k32_dos_time_and_filetime_compare")) {
        FILETIME fa = { 10, 0 }, fb = { 20, 0 }, ft;
        WORD dd = 0, dt = 0;
        int c_lt, c_eq, c_gt, d_ok, d_m13, d_s30, f_1601, f_rt;
        DWORD e_m13, e_1601;

        c_lt = (int)CompareFileTime(&fa, &fb);
        c_eq = (int)CompareFileTime(&fa, &fa);
        c_gt = (int)CompareFileTime(&fb, &fa);

        /* 1980-01-01 00:00:00 => date=(0<<9)|(1<<5)|1 = 0x0021, time=0 */
        d_ok = DosDateTimeToFileTime(0x0021u, 0, &ft) ? 1 : 0;
        f_rt = FileTimeToDosDateTime(&ft, &dd, &dt) ? 1 : 0;
        SetLastError(S128_SENTINEL); d_m13 = DosDateTimeToFileTime((13u << 5) | 1u, 0, &ft) ? 1 : 0; e_m13 = GetLastError();
        d_s30 = DosDateTimeToFileTime(0x0021u, 30u /* 60 sec */, &ft) ? 1 : 0;

        fa.dwLowDateTime = 0; fa.dwHighDateTime = 0; /* 1601 < 1980 */
        SetLastError(S128_SENTINEL); f_1601 = FileTimeToDosDateTime(&fa, &dd, &dt) ? 1 : 0; e_1601 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cmp=%d/%d/%d dok=%d rt=%d:%04X/%04X m13=%d/%lu s30=%d f1601=%d/%lu",
            c_lt, c_eq, c_gt, d_ok, f_rt, (unsigned)dd, (unsigned)dt,
            d_m13, (unsigned long)e_m13, d_s30, f_1601, (unsigned long)e_1601);
    }

    /* S128-WO-78: NormalizeString / IsNormalizedString C/D/KC/KD + estimate/0/NormalizationOther/undersized */
    if (CASE("S128-WO-78.nls_normalize_string_and_isnormalized")) {
        WCHAR fw_a[1] = { 0xFF21 }; /* fullwidth 'A' */
        WCHAR decomp[2] = { L'e', 0x0301 };
        WCHAR dst[8];
        int is_c, is_kc, n_est, n_kc, n_sm, n_z, n_oth;
        DWORD e_sm, e_z, e_oth;

        is_c  = IsNormalizedString(NormalizationC, fw_a, 1) ? 1 : 0;
        is_kc = IsNormalizedString(NormalizationKC, fw_a, 1) ? 1 : 0;
        n_est = NormalizeString(NormalizationC, decomp, 2, NULL, 0);
        n_kc  = NormalizeString(NormalizationKC, fw_a, 1, dst, 8);
        {
            int eq = (n_kc == 1 && dst[0] == L'A');
            n_kc = (n_kc << 1) | eq;
        }
        SetLastError(S128_SENTINEL); n_sm  = NormalizeString(NormalizationD, L"\x00E9", 1, dst, 1); e_sm = GetLastError();
        SetLastError(S128_SENTINEL); n_z   = NormalizeString(NormalizationC, L"a", 0, dst, 8); e_z = GetLastError();
        SetLastError(S128_SENTINEL); n_oth = NormalizeString(NormalizationOther, L"a", 1, dst, 8); e_oth = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("is=%d/%d est=%d kc=%d sm=%d/%lu z=%d/%lu oth=%d/%lu",
            is_c, is_kc, n_est > 0, n_kc,
            n_sm, (unsigned long)e_sm, n_z, (unsigned long)e_z, n_oth, (unsigned long)e_oth);
    }
}

static const Group g_groups[] = {
    { "env",             grp_env,             0, 0, 15000 },
    { "rp_s127",         grp_rp_s127,         0, 0, 20000 },
    { "wo_security",     grp_wo_security,     0, 0, 20000 },
    { "wo_nt_k32",       grp_wo_nt_k32,       0, 0, 20000 },
    { "wo_user32",       grp_wo_user32,       0, 0, 20000 },
    { "wo_com_rpc",      grp_wo_com_rpc,      0, 0, 20000 },
    { "wo_media_gfx",    grp_wo_media_gfx,    0, 0, 20000 },
    { "wo_net_dns_iphlp",grp_wo_net_dns_iphlp,0, 0, 20000 },
    { "wo_nls_time",     grp_wo_nls_time,     0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s128");
}
