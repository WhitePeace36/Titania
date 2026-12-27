/*
 * sweep135_oracle.c - Sweep 135 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Group 1 (S135-RP-01..04): 4 Sweep 134 matrix re-probes & follow-ups
 *     RP-01: BuildCommDCBAndTimeoutsA/W dtr=hs / rts=tg / rts=hs / COM1 no-colon / flow-control matrix
 *     RP-02: CreateFileMoniker::CommonPrefixWith trailing-backslash & HRESULT matrix
 *     RP-03: PathMatchSpecExW real PMSF_DONT_STRIP_SPACES (0x00010000) vs unknown bits & trailing '?'
 *     RP-04: SHDeleteOrphanKeyW + UDM_SETACCEL(0,NULL) state preservation + PathCompactPathExW cchMax 4..12
 *
 *   Group 2 (S135-WO-01..17): Kernel32 / Ntdll / File / Sync / Path / Version / Compression / Mailslot / Pipe (17)
 *   Group 3 (S135-WO-18..33): Registry / Advapi32 / NLS / UCRT / Security / MSI (16)
 *   Group 4 (S135-WO-34..51): User32 / GDI / ComCtl32 / DWrite / UxTheme / Usp10 (18)
 *   Group 5 (S135-WO-52..67): COM / OLE / OleAut32 / PropSys / Shell32 / Shlwapi / XmlLite / UrlMon (16)
 *   Group 6 (S135-WO-68..81): BCrypt / Crypt32 / Ws2_32 / Dnsapi / WinMM / MSACM32 / DbgHelp / SetupAPI / Cabinet / WinINet (14)
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <errno.h>
#include <math.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <mmsystem.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "uuid.lib")
#endif

#define S135_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S135_SENT || e == SEED) { strcpy(b, "kept"); return b; }
    snprintf(b, 16, "%lu", (unsigned long)e);
    return b;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void w2a(const WCHAR *ws, char *dst, int cap)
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

static int write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static LRESULT CALLBACK s135_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s135_reg_class(const WCHAR *cls, int cb_cls, int cb_wnd, HBRUSH hbr)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = s135_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.cbClsExtra = cb_cls;
    wc.cbWndExtra = cb_wnd;
    wc.hbrBackground = hbr;
    return RegisterClassExW(&wc);
}

/* =========================================================================
 * Group 1: s135_reprobe (S135-RP-01..04)
 * ========================================================================= */
static void grp_s135_reprobe(int arg)
{
    (void)arg;

    /* S135-RP-01: BuildCommDCBAndTimeoutsA/W dtr/rts/COM1/flow-control split matrix (from S134-WO-02) */
    if (CASE("S135-RP-01.k32_build_comm_dcb_dtr_rts_com1_matrix")) {
        const char *ins[12] = {
            "baud=9600 dtr=hs",
            "baud=9600 rts=tg",
            "baud=9600 rts=hs",
            "baud=9600 dtr=on rts=on",
            "baud=9600 dtr=off rts=off",
            "baud=9600 dtr=hs rts=hs",
            "COM1 baud=9600",
            "COM1: baud=9600",
            "COM1: 9600,n,8,1",
            "baud=9600 octs=on odsr=on idsr=on",
            "baud=9600 xon=on to=on",
            "baud=9600 parity=e data=7 stop=2"
        };
        char out[900] = {0};
        int pos = 0, i;
        for (i = 0; i < 12; i++) {
            DCB d; COMMTIMEOUTS to;
            BOOL ok; DWORD e; char eb[16];
            memset(&d, 0, sizeof d); memset(&to, 0xFF, sizeof to);
            SetLastError(S135_SENT);
            ok = BuildCommDCBAndTimeoutsA(ins[i], &d, &to);
            e = GetLastError();
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d/%s:%lu,%u,%u,%u,%u,%u,%u",
                i ? " " : "", i, ok, fe(e, eb), (unsigned long)d.BaudRate,
                (unsigned)d.fDtrControl, (unsigned)d.fRtsControl,
                (unsigned)d.fOutxCtsFlow, (unsigned)d.fOutxDsrFlow,
                (unsigned)d.fOutX, (unsigned)(to.WriteTotalTimeoutConstant == 60000u));
        }
        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S135-RP-02: CreateFileMoniker::CommonPrefixWith trailing-backslash & HRESULT matrix (from S134-WO-65) */
    if (CASE("S135-RP-02.ole32_file_moniker_common_prefix_matrix")) {
        static const WCHAR *pairs[10][2] = {
            { L"C:\\alpha\\beta\\f1.txt", L"C:\\alpha\\beta\\f2.txt" },
            { L"C:\\dir\\a",             L"C:\\dir\\b\\c" },
            { L"C:\\dir\\a\\",           L"C:\\dir\\b\\c" },
            { L"C:\\dir\\a",             L"C:\\dir\\a\\b" },
            { L"C:\\a",                  L"C:\\b" },
            { L"C:\\",                   L"C:\\a" },
            { L"C:\\alpha\\beta",        L"C:\\alpha\\beta" },
            { L"C:\\alpha\\beta\\",      L"C:\\alpha\\beta\\f1" },
            { L"\\\\srv\\sh\\a\\x",      L"\\\\srv\\sh\\a\\y" },
            { L"rel\\a",                 L"rel\\b" }
        };
        IBindCtx *bc = NULL;
        char out[900] = {0};
        int pos = 0, i;

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CreateBindCtx(0, &bc);
        for (i = 0; i < 10; i++) {
            IMoniker *m1 = NULL, *m2 = NULL, *mp = NULL;
            HRESULT hr = -1;
            char dn[64] = "-";
            CreateFileMoniker(pairs[i][0], &m1);
            CreateFileMoniker(pairs[i][1], &m2);
            if (m1 && m2) {
                hr = IMoniker_CommonPrefixWith(m1, m2, &mp);
                if (SUCCEEDED(hr) && mp && bc) {
                    LPOLESTR s = NULL;
                    if (SUCCEEDED(IMoniker_GetDisplayName(mp, bc, NULL, &s)) && s) {
                        w2a(s, dn, sizeof dn);
                        CoTaskMemFree(s);
                    }
                }
            }
            if (mp) IMoniker_Release(mp);
            if (m2) IMoniker_Release(m2);
            if (m1) IMoniker_Release(m1);
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%08lX:%s",
                i ? " " : "", i, (unsigned long)hr, dn);
        }
        if (bc) IBindCtx_Release(bc);
        CoUninitialize();

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S135-RP-03: PathMatchSpecExW flag bit matrix & trailing '?' wildcard patterns (from S134-OPEN-4) */
    if (CASE("S135-RP-03.shlwapi_path_match_spec_ex_flags_and_qmark")) {
        typedef HRESULT (WINAPI *fn_pmse)(LPCWSTR, LPCWSTR, DWORD);
        HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
        fn_pmse p_ex = hshl ? (fn_pmse)GET(hshl, "PathMatchSpecExW") : NULL;
        HRESULT r[12];
        int i;
        for (i = 0; i < 12; i++) r[i] = -1;
        if (p_ex) {
            r[0]  = p_ex(L"foo.log", L"*.txt; *.log", 0x00000001u);               /* PMSF_MULTIPLE */
            r[1]  = p_ex(L"foo.log", L"*.txt; *.log", 0x00010001u);               /* MULTIPLE | REAL DONT_STRIP_SPACES */
            r[2]  = p_ex(L" foo.log", L"*.txt; *.log", 0x00010001u);              /* leading space matches space in spec */
            r[3]  = p_ex(L"foo.log", L"*.txt; *.log", 0x00100001u);               /* unknown high bit 0x100000 */
            r[4]  = p_ex(L"foo.log", L"*.txt; *.log", 0x00000002u);               /* unknown low bit 0x2 */
            r[5]  = p_ex(L"foo.log", L"*.txt; *.log", 0x80000001u);               /* unknown top bit 0x80000000 */
            r[6]  = p_ex(L"",        L"?",            0);                         /* empty vs ? */
            r[7]  = p_ex(L"a",       L"a?",           0);                         /* a vs a? */
            r[8]  = p_ex(L"a",       L"a*?",          0);                         /* a vs a*? */
            r[9]  = p_ex(L"a",       L"a?*",          0);                         /* a vs a?* */
            r[10] = p_ex(L"a",       L"?b",           0);                         /* non-trailing ? */
            r[11] = p_ex(L"ab",      L"a??",          0);                         /* ab vs a?? */
        }
        if (hshl) FreeLibrary(hshl);
        g_ret = 1; g_err = 0;
        ROW("f=%08lX,%08lX,%08lX,%08lX,%08lX,%08lX q=%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
            (unsigned long)r[0], (unsigned long)r[1], (unsigned long)r[2],
            (unsigned long)r[3], (unsigned long)r[4], (unsigned long)r[5],
            (unsigned long)r[6], (unsigned long)r[7], (unsigned long)r[8],
            (unsigned long)r[9], (unsigned long)r[10], (unsigned long)r[11]);
    }

    /* S135-RP-04: SHDeleteOrphanKeyW + UDM_SETACCEL(0,NULL) preservation + PathCompactPathExW cchMax 4..12 */
    if (CASE("S135-RP-04.shlwapi_orphan_compact_and_updown_setaccel0")) {
        typedef DWORD (WINAPI *fn_dok)(HKEY, LPCWSTR);
        HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
        fn_dok p_dok = hshl ? (fn_dok)GET(hshl, "SHDeleteOrphanKeyW") : NULL;
        const WCHAR *ksub = L"Software\\TitaniaS135Probe\\Orph1";
        const WCHAR *kval = L"Software\\TitaniaS135Probe\\Orph2";
        const WCHAR *kemp = L"Software\\TitaniaS135Probe\\Orph3";
        DWORD d_sub = 999, d_val = 999, d_emp = 999, d_mis = 999;
        LRESULT ud_a0 = -1, ud_after = -1, ud_a0p = -1;
        char cbuf[512] = {0};
        int cpos = 0, mx;

        SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS135Probe");
        SHSetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaS135Probe\\Orph1\\Child", L"v", REG_SZ, L"x", 4);
        SHSetValueW(HKEY_CURRENT_USER, kval, L"v", REG_SZ, L"x", 4);
        {
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, kemp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk)
                RegCloseKey(hk);
        }
        if (p_dok) {
            d_sub = p_dok(HKEY_CURRENT_USER, ksub);
            d_val = p_dok(HKEY_CURRENT_USER, kval);
            d_emp = p_dok(HKEY_CURRENT_USER, kemp);
            d_mis = p_dok(HKEY_CURRENT_USER, L"Software\\TitaniaS135Probe\\NoSuchKey");
        }
        SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS135Probe");

        /* UpDown UDM_SETACCEL(0, NULL) vs (0, ptr) preserves existing accels? */
        {
            INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_UPDOWN_CLASS };
            HWND hp, hud;
            InitCommonControlsEx(&icc);
            s135_reg_class(L"S135RP04Par", 0, 0, NULL);
            hp = CreateWindowExW(0, L"S135RP04Par", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            if (hp) {
                hud = CreateWindowExW(0, L"msctls_updown32", L"", WS_CHILD | UDS_SETBUDDYINT, 0, 0, 20, 20, hp, NULL, GetModuleHandleW(NULL), NULL);
                if (hud) {
                    UDACCEL a[2] = { {0, 1}, {2, 5} };
                    SendMessageW(hud, UDM_SETACCEL, 2, (LPARAM)a);
                    ud_a0 = SendMessageW(hud, UDM_SETACCEL, 0, 0);
                    ud_a0p = SendMessageW(hud, UDM_SETACCEL, 0, (LPARAM)a);
                    ud_after = SendMessageW(hud, UDM_GETACCEL, 0, 0);
                    DestroyWindow(hud);
                }
                DestroyWindow(hp);
            }
        }

        /* PathCompactPathExW cchMax = 4..12 on C:\alpha\beta\file.txt */
        for (mx = 4; mx <= 12; mx++) {
            WCHAR outw[32];
            char outa[32];
            BOOL ok;
            memset(outw, 0, sizeof outw);
            ok = PathCompactPathExW(outw, L"C:\\alpha\\beta\\file.txt", (UINT)mx, 0);
            w2a(outw, outa, sizeof outa);
            cpos += snprintf(cbuf + cpos, sizeof cbuf - (size_t)cpos, "%s%d:%d[%s]", mx > 4 ? "," : "", mx, ok, outa);
        }
        if (hshl) FreeLibrary(hshl);

        g_ret = 1; g_err = 0;
        ROW("orph=%lu,%lu,%lu,%lu ud=%ld,%ld,%ld cp=%s",
            (unsigned long)d_sub, (unsigned long)d_val, (unsigned long)d_emp, (unsigned long)d_mis,
            (long)ud_a0, (long)ud_a0p, (long)ud_after, cbuf);
    }
}

/* =========================================================================
 * Group 2: s135_nt_k32 (S135-WO-01..17)
 * ========================================================================= */
static volatile LONG g_tp_work_cnt = 0;
static volatile LONG g_tp_simple_cnt = 0;
static volatile LONG g_tp_cleanup_cnt = 0;
static volatile LONG g_tp_may_long_in = -1;
static volatile LONG g_apc_ran = 0;

static void CALLBACK s135_tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    typedef BOOL (WINAPI *fn_mrl)(PTP_CALLBACK_INSTANCE);
    fn_mrl p_mrl = (fn_mrl)GET(g_k32, "CallbackMayRunLong");
    (void)ctx; (void)work;
    if (p_mrl) g_tp_may_long_in = p_mrl(inst) ? 1 : 0;
    InterlockedIncrement(&g_tp_work_cnt);
}

static void CALLBACK s135_tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_simple_cnt);
}

static void CALLBACK s135_tp_cleanup_cb(PVOID obj_ctx, PVOID cln_ctx)
{
    (void)obj_ctx; (void)cln_ctx;
    InterlockedIncrement(&g_tp_cleanup_cnt);
}

static void CALLBACK s135_apc_cb(ULONG_PTR param)
{
    (void)param;
    InterlockedIncrement(&g_apc_ran);
}

static void grp_s135_nt_k32(int arg)
{
    (void)arg;

    /* S135-WO-01: SystemTimeToTzSpecificLocalTime & TzSpecificLocalTimeToSystemTime explicit TZI & DST edges */
    if (CASE("S135-WO-01.k32_tz_specific_local_time_custom_tzi_dst_edges")) {
        TIME_ZONE_INFORMATION tz_nodst, tz_dst;
        SYSTEMTIME utc, loc, back, bad;
        BOOL r1, r2, r3, r4, r5, r6, r7;
        DWORD e5, e6, e7;
        char b5[16], b6[16], b7[16];

        /* Fixed UTC+2 (Bias = -120), no DST */
        memset(&tz_nodst, 0, sizeof tz_nodst);
        tz_nodst.Bias = -120;
        memset(&utc, 0, sizeof utc);
        utc.wYear = 2024; utc.wMonth = 2; utc.wDay = 28; utc.wHour = 23; utc.wMinute = 30;
        memset(&loc, 0, sizeof loc);
        r1 = SystemTimeToTzSpecificLocalTime(&tz_nodst, &utc, &loc); /* -> 2024-02-29 01:30 (leap year!) */
        memset(&back, 0, sizeof back);
        r2 = TzSpecificLocalTimeToSystemTime(&tz_nodst, &loc, &back);

        /* US-like EST/EDT: Bias=300, DST starts 2nd Sun Mar 02:00 (DaylightBias=-60), ends 1st Sun Nov 02:00 */
        memset(&tz_dst, 0, sizeof tz_dst);
        tz_dst.Bias = 300;
        tz_dst.StandardDate.wMonth = 11; tz_dst.StandardDate.wDay = 1; tz_dst.StandardDate.wHour = 2; /* 1st Sun Nov */
        tz_dst.DaylightDate.wMonth = 3;  tz_dst.DaylightDate.wDay = 2; tz_dst.DaylightDate.wHour = 2; /* 2nd Sun Mar */
        tz_dst.DaylightBias = -60;

        /* 2025-07-04 15:00 UTC -> EDT (UTC-4) 11:00 */
        memset(&utc, 0, sizeof utc);
        utc.wYear = 2025; utc.wMonth = 7; utc.wDay = 4; utc.wHour = 15;
        SYSTEMTIME loc_summer = {0}, back_summer = {0};
        r3 = SystemTimeToTzSpecificLocalTime(&tz_dst, &utc, &loc_summer);
        r4 = TzSpecificLocalTimeToSystemTime(&tz_dst, &loc_summer, &back_summer);

        /* Invalid dates: month 13, day 29 on non-leap 2025-02-29, year 1600 */
        memset(&bad, 0, sizeof bad);
        bad.wYear = 2025; bad.wMonth = 13; bad.wDay = 1;
        SetLastError(S135_SENT); r5 = SystemTimeToTzSpecificLocalTime(&tz_nodst, &bad, &loc); e5 = GetLastError();

        bad.wYear = 2025; bad.wMonth = 2; bad.wDay = 29;
        SetLastError(S135_SENT); r6 = SystemTimeToTzSpecificLocalTime(&tz_nodst, &bad, &loc); e6 = GetLastError();

        bad.wYear = 1601; bad.wMonth = 1; bad.wDay = 1; bad.wHour = 0; /* UTC-5 underflows 1601-01-01 */
        SetLastError(S135_SENT); r7 = SystemTimeToTzSpecificLocalTime(&tz_dst, &bad, &loc); e7 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("leap=%d:%04u-%02u-%02uT%02u:%02u back=%d:%02u:%02u dst=%d:%02u->%d:%02u bad=%d/%s,%d/%s,%d/%s",
            r1, loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute,
            r2, back.wDay, back.wHour,
            r3, loc_summer.wHour, r4, back_summer.wHour,
            r5, fe(e5, b5), r6, fe(e6, b6), r7, fe(e7, b7));
    }

    /* S135-WO-02: GetFinalPathNameByHandleW / GetVolumePathNameW / QueryDosDeviceW edge flags & short bufs */
    if (CASE("S135-WO-02.k32_final_path_volume_path_query_dos_device")) {
        WCHAR fp[MAX_PATH], out[MAX_PATH], vp[MAX_PATH], dd[256];
        HANDLE hf;
        DWORD r_dos0 = 0, e_dos0 = 0, r_dos_sm = 0, e_dos_sm = 0, r_dos_ok = 0, r_none = 0, r_nt = 0;
        DWORD r_badf = 0, e_badf = 0, r_badh = 0, e_badh = 0;
        BOOL vp_ok = 0, vp_sm = 0; DWORD e_vp_sm = 0;
        DWORD dd_sm = 0, e_dd_sm = 0, dd_mis = 0, e_dd_mis = 0;
        int dos_pfx = 0, dos_suf = 0, none_bs = 0, nt_bs = 0, vp_bs = 0;
        char b[6][16];

        path_in(fp, L"s135_final_test.dat");
        write_file_bytes(fp, "hi", 2);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S135_SENT); r_dos0 = GetFinalPathNameByHandleW(hf, out, 0, VOLUME_NAME_DOS); e_dos0 = GetLastError();
            SetLastError(S135_SENT); r_dos_sm = GetFinalPathNameByHandleW(hf, out, 4, VOLUME_NAME_DOS); e_dos_sm = GetLastError();
            r_dos_ok = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_DOS);
            if (r_dos_ok > 4 && r_dos_ok < MAX_PATH) {
                dos_pfx = (wcsncmp(out, L"\\\\?\\", 4) == 0);
                dos_suf = (wcsstr(out, L"s135_final_test.dat") != NULL);
            }
            r_none = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_NONE);
            if (r_none > 0 && r_none < MAX_PATH) none_bs = (out[0] == L'\\' && wcsstr(out, L"s135_final_test.dat") != NULL);
            r_nt = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_NT);
            if (r_nt > 0 && r_nt < MAX_PATH) nt_bs = (out[0] == L'\\' && wcsstr(out, L"s135_final_test.dat") != NULL);
            SetLastError(S135_SENT); r_badf = GetFinalPathNameByHandleW(hf, out, MAX_PATH, 0xFFu); e_badf = GetLastError();
            CloseHandle(hf);
        }
        SetLastError(S135_SENT); r_badh = GetFinalPathNameByHandleW(INVALID_HANDLE_VALUE, out, MAX_PATH, 0); e_badh = GetLastError();

        vp_ok = GetVolumePathNameW(fp, vp, MAX_PATH);
        if (vp_ok) { size_t l = wcslen(vp); vp_bs = (l >= 3 && vp[l - 1] == L'\\'); }
        SetLastError(S135_SENT); vp_sm = GetVolumePathNameW(fp, vp, 2); e_vp_sm = GetLastError();

        SetLastError(S135_SENT); dd_sm = QueryDosDeviceW(L"C:", dd, 2); e_dd_sm = GetLastError();
        SetLastError(S135_SENT); dd_mis = QueryDosDeviceW(L"S135_NO_SUCH_DEV_XYZ:", dd, 256); e_dd_mis = GetLastError();
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("fp0=%d/%s sm=%d/%s ok=%d,%d,%d none=%d nt=%d bf=%lu/%s bh=%lu/%s vp=%d,%d,sm=%d/%s dd=sm:%lu/%s,mis:%lu/%s",
            (int)(r_dos0 == r_dos_ok + 1), fe(e_dos0, b[0]),
            (int)(r_dos_sm == r_dos_ok + 1), fe(e_dos_sm, b[1]),
            (int)(r_dos_ok > 0), dos_pfx, dos_suf, none_bs, nt_bs,
            (unsigned long)r_badf, fe(e_badf, b[2]), (unsigned long)r_badh, fe(e_badh, b[3]),
            vp_ok, vp_bs, vp_sm, fe(e_vp_sm, b[4]),
            (unsigned long)dd_sm, fe(e_dd_sm, b[5]), (unsigned long)dd_mis,
            e_dd_mis == 2 ? "2" : "other");
    }

    /* S135-WO-03: ReplaceFileW edge cases (backup, no-backup, missing src/dst, same file, RO dst, bad flags) */
    if (CASE("S135-WO-03.k32_replacefilew_backup_missing_same_ro_flags")) {
        WCHAR f_dst[MAX_PATH], f_src[MAX_PATH], f_bak[MAX_PATH], f_mis[MAX_PATH];
        BOOL r1, r2, r3, r4, r5, r6, r7;
        DWORD e1, e2, e3, e4, e5, e6, e7;
        char b[7][16];
        DWORD bak_ex = 0, src_ex = 0;

        path_in(f_dst, L"s135_rep_dst.txt");
        path_in(f_src, L"s135_rep_src.txt");
        path_in(f_bak, L"s135_rep_bak.txt");
        path_in(f_mis, L"s135_rep_missing.txt");

        /* 1. Replace with backup */
        write_file_bytes(f_dst, "OLD", 3);
        write_file_bytes(f_src, "NEW1", 4);
        DeleteFileW(f_bak);
        SetLastError(S135_SENT); r1 = ReplaceFileW(f_dst, f_src, f_bak, 0, NULL, NULL); e1 = GetLastError();
        bak_ex = (GetFileAttributesW(f_bak) != INVALID_FILE_ATTRIBUTES);
        src_ex = (GetFileAttributesW(f_src) != INVALID_FILE_ATTRIBUTES);

        /* 2. Replace without backup */
        write_file_bytes(f_src, "NEW2", 4);
        SetLastError(S135_SENT); r2 = ReplaceFileW(f_dst, f_src, NULL, REPLACEFILE_WRITE_THROUGH, NULL, NULL); e2 = GetLastError();

        /* 3. Missing replacement (src) */
        SetLastError(S135_SENT); r3 = ReplaceFileW(f_dst, f_mis, NULL, 0, NULL, NULL); e3 = GetLastError();

        /* 4. Missing replaced (dst) */
        write_file_bytes(f_src, "NEW3", 4);
        SetLastError(S135_SENT); r4 = ReplaceFileW(f_mis, f_src, NULL, 0, NULL, NULL); e4 = GetLastError();

        /* 5. Same src & dst */
        SetLastError(S135_SENT); r5 = ReplaceFileW(f_dst, f_dst, NULL, 0, NULL, NULL); e5 = GetLastError();

        /* 6. Read-only target */
        SetFileAttributesW(f_dst, FILE_ATTRIBUTE_READONLY);
        SetLastError(S135_SENT); r6 = ReplaceFileW(f_dst, f_src, NULL, REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL); e6 = GetLastError();
        SetFileAttributesW(f_dst, FILE_ATTRIBUTE_NORMAL);

        /* 7. Bad flags */
        SetLastError(S135_SENT); r7 = ReplaceFileW(f_dst, f_src, NULL, 0x80000000u, NULL, NULL); e7 = GetLastError();

        DeleteFileW(f_dst); DeleteFileW(f_src); DeleteFileW(f_bak);

        g_ret = 1; g_err = 0;
        ROW("ok1=%d/%s(%lu,%lu) ok2=%d/%s msrc=%d/%s mdst=%d/%s same=%d/%s ro=%d/%s bf=%d/%s",
            r1, fe(e1, b[0]), (unsigned long)bak_ex, (unsigned long)src_ex,
            r2, fe(e2, b[1]), r3, fe(e3, b[2]), r4, fe(e4, b[3]),
            r5, fe(e5, b[4]), r6, fe(e6, b[5]), r7, fe(e7, b[6]));
    }

    /* S135-WO-04: VerifyVersionInfoW & VerSetConditionMask edge cases */
    if (CASE("S135-WO-04.k32_verify_version_info_and_condition_mask")) {
        OSVERSIONINFOEXW vi;
        ULONGLONG cm;
        BOOL r1, r2, r3, r4, r5, r6;
        DWORD e1, e2, e3, e4, e5, e6;
        char b[6][16];

        /* 1. Major >= 10 (true on Win11 10.0.26100) */
        memset(&vi, 0, sizeof vi); vi.dwOSVersionInfoSize = sizeof vi; vi.dwMajorVersion = 10;
        cm = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        SetLastError(S135_SENT); r1 = VerifyVersionInfoW(&vi, VER_MAJORVERSION, cm); e1 = GetLastError();

        /* 2. Major >= 99 -> FALSE / ERROR_OLD_WIN_VERSION (1150) */
        vi.dwMajorVersion = 99;
        SetLastError(S135_SENT); r2 = VerifyVersionInfoW(&vi, VER_MAJORVERSION, cm); e2 = GetLastError();

        /* 3. Build == 26100 & Major == 10 */
        memset(&vi, 0, sizeof vi); vi.dwOSVersionInfoSize = sizeof vi;
        vi.dwMajorVersion = 10; vi.dwMinorVersion = 0; vi.dwBuildNumber = 26100;
        cm = 0;
        cm = VerSetConditionMask(cm, VER_MAJORVERSION, VER_EQUAL);
        cm = VerSetConditionMask(cm, VER_MINORVERSION, VER_EQUAL);
        cm = VerSetConditionMask(cm, VER_BUILDNUMBER, VER_EQUAL);
        SetLastError(S135_SENT); r3 = VerifyVersionInfoW(&vi, VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER, cm); e3 = GetLastError();

        /* 4. dwTypeMask == 0 */
        SetLastError(S135_SENT); r4 = VerifyVersionInfoW(&vi, 0, 0); e4 = GetLastError();

        /* 5. dwOSVersionInfoSize == 0 */
        vi.dwOSVersionInfoSize = 0;
        SetLastError(S135_SENT); r5 = VerifyVersionInfoW(&vi, VER_MAJORVERSION, cm); e5 = GetLastError();

        /* 6. VER_SUITENAME with VER_GREATER (invalid op for suite!) */
        memset(&vi, 0, sizeof vi); vi.dwOSVersionInfoSize = sizeof vi; vi.wSuiteMask = 0;
        cm = VerSetConditionMask(0, VER_SUITENAME, VER_GREATER);
        SetLastError(S135_SENT); r6 = VerifyVersionInfoW(&vi, VER_SUITENAME, cm); e6 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ge10=%d/%s ge99=%d/%s eq26100=%d/%s m0=%d/%s sz0=%d/%s bads=%d/%s",
            r1, fe(e1, b[0]), r2, fe(e2, b[1]), r3, fe(e3, b[2]),
            r4, fe(e4, b[3]), r5, fe(e5, b[4]), r6, fe(e6, b[5]));
    }

    /* S135-WO-05: NtQuerySystemInformation buffer-size & info-class return codes */
    if (CASE("S135-WO-05.nt_query_system_info_sizes_and_classes")) {
        typedef NTS (WINAPI *fn_qsi)(ULONG, PVOID, ULONG, PULONG);
        fn_qsi p_qsi = (fn_qsi)GET(g_nt, "NtQuerySystemInformation");
        BYTE buf[512];
        ULONG rl0 = 0, rl1 = 0, rl2 = 0, rl3 = 0, rl4 = 0, rl5 = 0;
        NTS s0 = -1, s1 = -1, s2 = -1, s3 = -1, s4 = -1, s5 = -1;
        ULONG expect_basic = (ULONG)(sizeof(void *) == 8 ? 64 : 44);
        if (p_qsi) {
            s0 = p_qsi(0 /* SystemBasicInformation */, buf, expect_basic - 1, &rl0);
            s1 = p_qsi(0 /* SystemBasicInformation */, buf, expect_basic, &rl1);
            s2 = p_qsi(3 /* SystemTimeOfDayInformation */, buf, 48, &rl2);
            s3 = p_qsi(5 /* SystemProcessInformation */, buf, 16, &rl3);
            s4 = p_qsi(8 /* SystemProcessorPerformanceInformation */, buf, 8, &rl4);
            s5 = p_qsi(0x7FFF /* invalid */, buf, sizeof buf, &rl5);
        }
        g_ret = 1; g_err = 0;
        ROW("b_sm=%08lX:%lu b_ok=%08lX:%lu tod=%08lX:%lu proc=%08lX:%d pp=%08lX:%d bad=%08lX:%lu",
            (unsigned long)s0, (unsigned long)rl0,
            (unsigned long)s1, (unsigned long)rl1,
            (unsigned long)s2, (unsigned long)rl2,
            (unsigned long)s3, (int)(rl3 > 64),
            (unsigned long)s4, (int)(rl4 >= 48),
            (unsigned long)s5, (unsigned long)rl5);
    }

    /* S135-WO-06: NtQueryInformationProcess edge classes & buffer sizes */
    if (CASE("S135-WO-06.nt_query_info_process_classes_and_sizes")) {
        typedef NTS (WINAPI *fn_qip)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_qip p_qip = (fn_qip)GET(g_nt, "NtQueryInformationProcess");
        HANDLE cur = (HANDLE)(LONG_PTR)-1;
        BYTE buf[512];
        ULONG rl = 0, pbi_sz = (ULONG)(6 * sizeof(void *));
        NTS s_pbi_sm = -1, s_pbi_ok = -1, s_dbg = -1, s_dbg_sm = -1, s_df = -1;
        NTS s_img0 = -1, s_wow = -1, s_hc = -1, s_badc = -1, s_badh = -1;
        ULONG_PTR dbg_port = 99;
        DWORD dbg_flags = 99, hcnt = 0;
        ULONG rl_img0 = 0;
        if (p_qip) {
            s_pbi_sm = p_qip(cur, 0 /* Basic */, buf, pbi_sz - 1, &rl);
            s_pbi_ok = p_qip(cur, 0 /* Basic */, buf, pbi_sz, &rl);
            s_dbg    = p_qip(cur, 7 /* DebugPort */, &dbg_port, sizeof dbg_port, &rl);
            s_dbg_sm = p_qip(cur, 7 /* DebugPort */, &dbg_port, sizeof dbg_port - 1, &rl);
            s_df     = p_qip(cur, 31 /* DebugFlags */, &dbg_flags, sizeof dbg_flags, &rl);
            s_img0   = p_qip(cur, 27 /* ImageFileName */, NULL, 0, &rl_img0);
            { ULONG_PTR w = 99; s_wow = p_qip(cur, 26 /* Wow64Info */, &w, sizeof w, &rl); }
            s_hc     = p_qip(cur, 20 /* HandleCount */, &hcnt, sizeof hcnt, &rl);
            s_badc   = p_qip(cur, 0x7FFF, buf, sizeof buf, &rl);
            s_badh   = p_qip((HANDLE)(ULONG_PTR)0x12340, 0, buf, pbi_sz, &rl);
        }
        g_ret = 1; g_err = 0;
        ROW("pbi=%08lX,%08lX dbg=%08lX:%llu,sm=%08lX df=%08lX:%lu img0=%08lX:%d wow=%08lX hc=%08lX:%d bc=%08lX bh=%08lX",
            (unsigned long)s_pbi_sm, (unsigned long)s_pbi_ok,
            (unsigned long)s_dbg, (unsigned long long)dbg_port, (unsigned long)s_dbg_sm,
            (unsigned long)s_df, (unsigned long)dbg_flags,
            (unsigned long)s_img0, (int)(rl_img0 > 8),
            (unsigned long)s_wow, (unsigned long)s_hc, (int)(hcnt > 0),
            (unsigned long)s_badc, (unsigned long)s_badh);
    }

    /* S135-WO-07: NtQueryInformationThread edge classes, buffer sizes, type mismatch */
    if (CASE("S135-WO-07.nt_query_info_thread_classes_sizes_mismatch")) {
        typedef NTS (WINAPI *fn_qit)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_qit p_qit = (fn_qit)GET(g_nt, "NtQueryInformationThread");
        HANDLE cur = (HANDLE)(LONG_PTR)-2;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE buf[128];
        ULONG rl = 0, tbi_sz = (ULONG)(sizeof(void *) == 8 ? 48 : 28);
        NTS s_sm = -1, s_ok = -1, s_io = -1, s_hide = -1, s_pri = -1, s_badh = -1, s_ev = -1;
        ULONG io_p = 99;
        BYTE hide_v = 99;
        NTS exit_st = 0;
        if (p_qit) {
            s_sm   = p_qit(cur, 0 /* Basic */, buf, tbi_sz - 1, &rl);
            s_ok   = p_qit(cur, 0 /* Basic */, buf, tbi_sz, &rl);
            if (s_ok == 0) memcpy(&exit_st, buf, 4);
            s_io   = p_qit(cur, 16 /* ThreadIsIoPending */, &io_p, sizeof io_p, &rl);
            s_hide = p_qit(cur, 17 /* ThreadHideFromDebugger */, &hide_v, sizeof hide_v, &rl);
            s_pri  = p_qit(cur, 2 /* ThreadPriority set-only */, buf, 4, &rl);
            s_badh = p_qit((HANDLE)(ULONG_PTR)0x12340, 0, buf, tbi_sz, &rl);
            s_ev   = ev ? p_qit(ev, 0, buf, tbi_sz, &rl) : -1;
        }
        if (ev) CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("tbi=%08lX,%08lX:ex=%08lX io=%08lX:%lu hide=%08lX:%u pri=%08lX bh=%08lX ev=%08lX",
            (unsigned long)s_sm, (unsigned long)s_ok, (unsigned long)exit_st,
            (unsigned long)s_io, (unsigned long)io_p,
            (unsigned long)s_hide, (unsigned)hide_v,
            (unsigned long)s_pri, (unsigned long)s_badh, (unsigned long)s_ev);
    }

    /* S135-WO-08: NtQueryInformationFile FileNameInformation/FileAllInformation tiny bufs & extra classes */
    if (CASE("S135-WO-08.nt_query_info_file_name_all_ea_align_tag")) {
        typedef NTS (WINAPI *fn_qif)(HANDLE, Iosb *, PVOID, ULONG, ULONG);
        fn_qif p_qif = (fn_qif)GET(g_nt, "NtQueryInformationFile");
        WCHAR fp[MAX_PATH];
        HANDLE hf;
        BYTE buf[512];
        Iosb iosb;
        NTS s_nm_hd = -1, s_nm_ov = -1, s_nm_ok = -1, s_all_sm = -1, s_all_ov = -1;
        NTS s_ea = -1, s_al = -1, s_at = -1, s_bad = -1;
        ULONG ea_sz = 99, tag_attr = 0;

        path_in(fp, L"s135_qif_test.dat");
        write_file_bytes(fp, "abcd", 4);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE && p_qif) {
            memset(&iosb, 0, sizeof iosb); s_nm_hd  = p_qif(hf, &iosb, buf, 4, 9 /* FileNameInformation */);
            memset(&iosb, 0, sizeof iosb); s_nm_ov  = p_qif(hf, &iosb, buf, 8, 9 /* FileNameInformation */);
            memset(&iosb, 0, sizeof iosb); s_nm_ok  = p_qif(hf, &iosb, buf, sizeof buf, 9);
            memset(&iosb, 0, sizeof iosb); s_all_sm = p_qif(hf, &iosb, buf, 16, 18 /* FileAllInformation */);
            memset(&iosb, 0, sizeof iosb); s_all_ov = p_qif(hf, &iosb, buf, 104, 18 /* header fits, name overflows */);
            memset(&iosb, 0, sizeof iosb); s_ea     = p_qif(hf, &iosb, &ea_sz, 4, 7 /* FileEaInformation */);
            memset(&iosb, 0, sizeof iosb); s_al     = p_qif(hf, &iosb, buf, 4, 17 /* FileAlignmentInformation */);
            memset(&iosb, 0, sizeof iosb); s_at     = p_qif(hf, &iosb, buf, 8, 35 /* FileAttributeTagInformation */);
            if (s_at == 0) memcpy(&tag_attr, buf + 4, 4);
            memset(&iosb, 0, sizeof iosb); s_bad    = p_qif(hf, &iosb, buf, sizeof buf, 999);
            CloseHandle(hf);
        }
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("nm=%08lX,%08lX,%08lX all=%08lX,%08lX ea=%08lX:%lu al=%08lX at=%08lX:%lu bad=%08lX",
            (unsigned long)s_nm_hd, (unsigned long)s_nm_ov, (unsigned long)s_nm_ok,
            (unsigned long)s_all_sm, (unsigned long)s_all_ov,
            (unsigned long)s_ea, (unsigned long)ea_sz,
            (unsigned long)s_al, (unsigned long)s_at, (unsigned long)tag_attr, (unsigned long)s_bad);
    }

    /* S135-WO-09: NtQueryVolumeInformationFile classes, overflow & type mismatch */
    if (CASE("S135-WO-09.nt_query_volume_info_file_classes_and_overflow")) {
        typedef NTS (WINAPI *fn_qvif)(HANDLE, Iosb *, PVOID, ULONG, ULONG);
        fn_qvif p_qvif = (fn_qvif)GET(g_nt, "NtQueryVolumeInformationFile");
        WCHAR fp[MAX_PATH];
        HANDLE hf, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE buf[256];
        Iosb iosb;
        NTS s_dev = -1, s_attr_sm = -1, s_attr_ov = -1, s_attr_ok = -1, s_sz = -1, s_fsz = -1, s_bad = -1, s_ev = -1;
        ULONG dev_type = 0;

        path_in(fp, L"s135_qvif_test.dat");
        write_file_bytes(fp, "x", 1);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE && p_qvif) {
            memset(&iosb, 0, sizeof iosb); s_dev     = p_qvif(hf, &iosb, buf, 8, 4 /* FileFsDeviceInformation */);
            if (s_dev == 0) memcpy(&dev_type, buf, 4);
            memset(&iosb, 0, sizeof iosb); s_attr_sm = p_qvif(hf, &iosb, buf, 8, 5 /* FileFsAttributeInformation */);
            memset(&iosb, 0, sizeof iosb); s_attr_ov = p_qvif(hf, &iosb, buf, 14, 5 /* header 12B + 2B */);
            memset(&iosb, 0, sizeof iosb); s_attr_ok = p_qvif(hf, &iosb, buf, sizeof buf, 5);
            memset(&iosb, 0, sizeof iosb); s_sz      = p_qvif(hf, &iosb, buf, 24, 3 /* FileFsSizeInformation */);
            memset(&iosb, 0, sizeof iosb); s_fsz     = p_qvif(hf, &iosb, buf, 32, 7 /* FileFsFullSizeInformation */);
            memset(&iosb, 0, sizeof iosb); s_bad     = p_qvif(hf, &iosb, buf, sizeof buf, 99);
            if (ev) { memset(&iosb, 0, sizeof iosb); s_ev = p_qvif(ev, &iosb, buf, 8, 4); }
            CloseHandle(hf);
        }
        if (ev) CloseHandle(ev);
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("dev=%08lX:%lu attr=%08lX,%08lX,%08lX sz=%08lX fsz=%08lX bad=%08lX ev=%08lX",
            (unsigned long)s_dev, (unsigned long)dev_type,
            (unsigned long)s_attr_sm, (unsigned long)s_attr_ov, (unsigned long)s_attr_ok,
            (unsigned long)s_sz, (unsigned long)s_fsz, (unsigned long)s_bad, (unsigned long)s_ev);
    }

    /* S135-WO-10: RtlCompressBuffer / RtlDecompressBuffer / RtlGetCompressionWorkSpaceSize */
    if (CASE("S135-WO-10.nt_rtl_compress_decompress_lznt1_and_errors")) {
        typedef NTS (WINAPI *fn_ws)(USHORT, PULONG, PULONG);
        typedef NTS (WINAPI *fn_cb)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
        typedef NTS (WINAPI *fn_db)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
        fn_ws p_ws = (fn_ws)GET(g_nt, "RtlGetCompressionWorkSpaceSize");
        fn_cb p_cb = (fn_cb)GET(g_nt, "RtlCompressBuffer");
        fn_db p_db = (fn_db)GET(g_nt, "RtlDecompressBuffer");
        ULONG ws_c = 0, ws_f = 0, csz = 0, dsz = 0;
        NTS s_none = -1, s_def = -1, s_ws = -1, s_comp = -1, s_sm = -1, s_dec = -1, s_bad = -1;
        int match = 0;
        if (p_ws && p_cb && p_db) {
            UCHAR src[256], cmp[512], dst[256];
            UCHAR *work;
            int i;
            for (i = 0; i < 256; i++) src[i] = (UCHAR)('A' + (i % 4));
            s_none = p_ws(0 /* NONE */, &ws_c, &ws_f);
            s_def  = p_ws(1 /* DEFAULT */, &ws_c, &ws_f);
            s_ws   = p_ws(2 /* LZNT1 */, &ws_c, &ws_f);
            if (s_ws == 0 && ws_c > 0) {
                work = (UCHAR *)malloc(ws_c);
                if (work) {
                    s_comp = p_cb(2, src, sizeof src, cmp, sizeof cmp, 4096, &csz, work);
                    s_sm   = p_cb(2, src, sizeof src, cmp, 4, 4096, &dsz, work); /* too small */
                    if (s_comp == 0) {
                        memset(dst, 0, sizeof dst);
                        s_dec = p_db(2, dst, sizeof dst, cmp, csz, &dsz);
                        match = (s_dec == 0 && dsz == sizeof src && memcmp(src, dst, sizeof src) == 0);
                    }
                    {
                        UCHAR garbage[8] = { 0xFF, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
                        s_bad = p_db(2, dst, sizeof dst, garbage, sizeof garbage, &dsz);
                    }
                    free(work);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("ws=%08lX,%08lX,%08lX comp=%08lX:%d sm=%08lX dec=%08lX:%d bad=%08lX",
            (unsigned long)s_none, (unsigned long)s_def, (unsigned long)s_ws,
            (unsigned long)s_comp, (int)(csz > 0 && csz < 100),
            (unsigned long)s_sm, (unsigned long)s_dec, match, (unsigned long)s_bad);
    }

    /* S135-WO-11: CreateMailslotW / GetMailslotInfo / SetMailslotInfo message boundaries & short read */
    if (CASE("S135-WO-11.k32_mailslot_boundaries_zero_msg_timeout_shortbuf")) {
        WCHAR mname[128];
        HANDLE hs, hc;
        DWORD max_s = 0, next1 = 0, cnt1 = 0, next2 = 0, cnt2 = 0, rto = 0, nw = 0, nr = 0;
        BOOL g1 = 0, g2 = 0, r_sm = 0, r_ok1 = 0, r_ok2 = 0, r_to = 0;
        DWORD e_sm = 0, e_to = 0, e_bad = 0;
        char buf[32] = {0}, b[3][16];
        HANDLE hbad;

        _snwprintf(mname, 128, L"\\\\.\\mailslot\\s135_ms_%lu", (unsigned long)GetCurrentProcessId());
        hs = CreateMailslotW(mname, 0, 0, NULL);
        SetLastError(S135_SENT); hbad = CreateMailslotW(L"C:\\not_a_mailslot", 0, 0, NULL); e_bad = GetLastError();
        if (hbad != INVALID_HANDLE_VALUE) CloseHandle(hbad);

        if (hs != INVALID_HANDLE_VALUE) {
            g1 = GetMailslotInfo(hs, &max_s, &next1, &cnt1, &rto);
            hc = CreateFileW(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                WriteFile(hc, "HELLO", 5, &nw, NULL);
                WriteFile(hc, "WORLD!", 6, &nw, NULL);
                g2 = GetMailslotInfo(hs, NULL, &next2, &cnt2, NULL);
                /* Short buffer (3 bytes < 5-byte message) */
                SetLastError(S135_SENT); r_sm = ReadFile(hs, buf, 3, &nr, NULL); e_sm = GetLastError();
                r_ok1 = ReadFile(hs, buf, sizeof buf, &nr, NULL);
                r_ok2 = ReadFile(hs, buf + 8, sizeof buf - 8, &nr, NULL);
                /* Empty mailslot with timeout 0 */
                SetLastError(S135_SENT); r_to = ReadFile(hs, buf, sizeof buf, &nr, NULL); e_to = GetLastError();
                CloseHandle(hc);
            }
            CloseHandle(hs);
        }
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s empty=%d:%08lX,%lu two=%d:%lu,%lu sm=%d/%s ok=%d,%d:%.5s,%.6s to=%d/%s",
            (int)(hbad == INVALID_HANDLE_VALUE), fe(e_bad, b[0]),
            g1, (unsigned long)next1, (unsigned long)cnt1,
            g2, (unsigned long)next2, (unsigned long)cnt2,
            r_sm, fe(e_sm, b[1]), r_ok1, r_ok2, buf, buf + 8, r_to, fe(e_to, b[2]));
    }

    /* S135-WO-12: NamedPipe message-mode ERROR_MORE_DATA, PeekNamedPipe cbLeft, TransactNamedPipe */
    if (CASE("S135-WO-12.k32_named_pipe_message_mode_more_data_peek_transact")) {
        WCHAR pname[128];
        HANDLE hs, hc;
        DWORD nw = 0, nr1 = 0, nr2 = 0, avail = 0, left = 0, fl = 0, ob = 0, ib = 0, mi = 0;
        BOOL r1 = 0, r2 = 0, pk = 0, inf = 0, st = 0;
        DWORD e1 = 0, e2 = 0;
        char b1[8] = {0}, b2[16] = {0}, eb[2][16];

        _snwprintf(pname, 128, L"\\\\.\\pipe\\s135_msg_%lu", (unsigned long)GetCurrentProcessId());
        hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                DWORD mode = PIPE_READMODE_MESSAGE;
                st = SetNamedPipeHandleState(hc, &mode, NULL, NULL);
                inf = GetNamedPipeInfo(hs, &fl, &ob, &ib, &mi);
                WriteFile(hs, "ABCDEFGHIJ", 10, &nw, NULL);
                SetLastError(S135_SENT); r1 = ReadFile(hc, b1, 4, &nr1, NULL); e1 = GetLastError();
                pk = PeekNamedPipe(hc, NULL, 0, NULL, &avail, &left);
                SetLastError(S135_SENT); r2 = ReadFile(hc, b2, 16, &nr2, NULL); e2 = GetLastError();
                CloseHandle(hc);
            }
            CloseHandle(hs);
        }
        g_ret = 1; g_err = 0;
        ROW("st=%d inf=%d:%lX r1=%d/%s:%lu:%.4s pk=%d:%lu,%lu r2=%d/%s:%lu:%.6s",
            st, inf, (unsigned long)(fl & 7), r1, fe(e1, eb[0]), (unsigned long)nr1, b1,
            pk, (unsigned long)avail, (unsigned long)left,
            r2, fe(e2, eb[1]), (unsigned long)nr2, b2);
    }

    /* S135-WO-13: RtlInitUnicodeStringEx / RtlAppendUnicodeToString / RtlPrefixUnicodeString / RtlUpcase */
    if (CASE("S135-WO-13.nt_rtl_unicode_string_ex_append_prefix_upcase")) {
        typedef NTS (WINAPI *fn_initex)(UStr *, LPCWSTR);
        typedef NTS (WINAPI *fn_app)(UStr *, LPCWSTR);
        typedef BOOLEAN (WINAPI *fn_pfx)(const UStr *, const UStr *, BOOLEAN);
        typedef BOOLEAN (WINAPI *fn_eq)(const UStr *, const UStr *, BOOLEAN);
        typedef NTS (WINAPI *fn_up)(UStr *, const UStr *, BOOLEAN);
        typedef void (WINAPI *fn_free)(UStr *);
        fn_initex p_ix = (fn_initex)GET(g_nt, "RtlInitUnicodeStringEx");
        fn_app p_ap = (fn_app)GET(g_nt, "RtlAppendUnicodeToString");
        fn_pfx p_px = (fn_pfx)GET(g_nt, "RtlPrefixUnicodeString");
        fn_eq p_eq = (fn_eq)GET(g_nt, "RtlEqualUnicodeString");
        fn_up p_up = (fn_up)GET(g_nt, "RtlUpcaseUnicodeString");
        fn_free p_fr = (fn_free)GET(g_nt, "RtlFreeUnicodeString");
        UStr u1 = {0}, u2 = {0}, dst = {0}, up = {0};
        WCHAR buf[6];
        NTS s_null = -1, s_ok = -1, s_ap1 = -1, s_ap2 = -1, s_up = -1;
        int px_cs = -1, px_ci = -1, eq_ci = -1;
        char upa[16] = "-";

        if (p_ix && p_ap && p_px && p_eq && p_up && p_fr) {
            s_null = p_ix(&u1, NULL);
            s_ok   = p_ix(&u2, L"AbC");
            dst.Buffer = buf; dst.Length = 0; dst.MaximumLength = sizeof buf; /* 12 bytes = 6 wchars */
            s_ap1 = p_ap(&dst, L"ab");       /* 4 bytes -> fits */
            s_ap2 = p_ap(&dst, L"12345");    /* +10 bytes > 12 -> C0000023, Length stays 4! */
            {
                UStr p = { 4, 4, (WCHAR *)L"ab" };
                px_cs = p_px(&p, &u2, FALSE);
                px_ci = p_px(&p, &u2, TRUE);
                UStr u3 = { 6, 6, (WCHAR *)L"abc" };
                eq_ci = p_eq(&u2, &u3, TRUE);
            }
            s_up = p_up(&up, &u2, TRUE);
            if (s_up == 0 && up.Buffer) {
                WCHAR tmp[16] = {0};
                int n = up.Length / 2; if (n > 15) n = 15;
                memcpy(tmp, up.Buffer, (size_t)n * 2);
                w2a(tmp, upa, sizeof upa);
                p_fr(&up);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("ix=%08lX:%u,%u ok=%08lX:%u,%u ap=%08lX,%08lX:len=%u px=%d,%d eq=%d up=%08lX:%s",
            (unsigned long)s_null, (unsigned)u1.Length, (unsigned)u1.MaximumLength,
            (unsigned long)s_ok, (unsigned)u2.Length, (unsigned)u2.MaximumLength,
            (unsigned long)s_ap1, (unsigned long)s_ap2, (unsigned)dst.Length,
            px_cs, px_ci, eq_ci, (unsigned long)s_up, upa);
    }

    /* S135-WO-14: RtlComputeCrc32 / RtlHashUnicodeString / RtlValidRelativeSecurityDescriptor */
    if (CASE("S135-WO-14.nt_rtl_crc32_hash_ustr_and_valid_rel_sd")) {
        typedef ULONG (WINAPI *fn_crc)(ULONG, const void *, SIZE_T);
        typedef NTS (WINAPI *fn_h)(const UStr *, BOOLEAN, ULONG, PULONG);
        typedef BOOLEAN (WINAPI *fn_vsd)(PVOID, ULONG, SECURITY_INFORMATION);
        fn_crc p_crc = (fn_crc)GET(g_nt, "RtlComputeCrc32");
        fn_h p_h = (fn_h)GET(g_nt, "RtlHashUnicodeString");
        fn_vsd p_vsd = (fn_vsd)GET(g_nt, "RtlValidRelativeSecurityDescriptor");
        ULONG c0 = 0, c1 = 0, c2 = 0, h1 = 0, h2 = 0, h3 = 0;
        NTS sh1 = -1, sh2 = -1, sh3 = -1;
        int vsd_ok = -1, vsd_sm = -1, vsd_bad = -1;
        if (p_crc) {
            c0 = p_crc(0, "123456789", 9); /* IEEE 802.3 CRC32 = 0xCBF43926 */
            c1 = p_crc(0, "1234", 4);
            c2 = p_crc(c1, "56789", 5);    /* chained must equal c0! */
        }
        if (p_h) {
            UStr ua = { 8, 8, (WCHAR *)L"Test" };
            UStr ub = { 8, 8, (WCHAR *)L"test" };
            sh1 = p_h(&ua, TRUE, 0 /* DEFAULT */, &h1);
            sh2 = p_h(&ub, TRUE, 1 /* X65599 */, &h2);
            sh3 = p_h(&ua, FALSE, 99 /* invalid */, &h3);
        }
        if (p_vsd) {
            BYTE sd[20];
            memset(sd, 0, sizeof sd);
            sd[0] = 1; /* Revision */
            sd[2] = 0x00; sd[3] = 0x80; /* SE_SELF_RELATIVE = 0x8000 */
            vsd_ok  = p_vsd(sd, 20, 0);
            vsd_sm  = p_vsd(sd, 19, 0);
            sd[0] = 2; /* bad revision */
            vsd_bad = p_vsd(sd, 20, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("crc=%08lX:%d hash=%08lX:%08lX,%08lX:%d,%08lX vsd=%d,%d,%d",
            (unsigned long)c0, (int)(c0 == c2),
            (unsigned long)sh1, (unsigned long)h1,
            (unsigned long)sh2, (int)(h1 == h2),
            (unsigned long)sh3, vsd_ok, vsd_sm, vsd_bad);
    }

    /* S135-WO-15: Threadpool TrySubmitThreadpoolCallback + CleanupGroup + CallbackMayRunLong */
    if (CASE("S135-WO-15.k32_threadpool_cleanup_group_work_and_mayrunlong")) {
        typedef BOOL (WINAPI *fn_mrl)(PTP_CALLBACK_INSTANCE);
        fn_mrl p_mrl = (fn_mrl)GET(g_k32, "CallbackMayRunLong");
        TP_CALLBACK_ENVIRON env;
        PTP_CLEANUP_GROUP cg;
        PTP_WORK w;
        BOOL s_ok = 0;

        g_tp_work_cnt = 0; g_tp_simple_cnt = 0; g_tp_cleanup_cnt = 0; g_tp_may_long_in = -1;
        InitializeThreadpoolEnvironment(&env);
        cg = CreateThreadpoolCleanupGroup();
        if (cg) {
            SetThreadpoolCallbackCleanupGroup(&env, cg, s135_tp_cleanup_cb);
            w = CreateThreadpoolWork(s135_tp_work_cb, NULL, &env);
            if (w) {
                SubmitThreadpoolWork(w);
                SubmitThreadpoolWork(w);
                WaitForThreadpoolWorkCallbacks(w, FALSE);
            }
            s_ok = TrySubmitThreadpoolCallback(s135_tp_simple_cb, NULL, &env);
            CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
            CloseThreadpoolCleanupGroup(cg);
        }
        DestroyThreadpoolEnvironment(&env);
        (void)p_mrl;

        g_ret = 1; g_err = 0;
        ROW("w=%ld s=%d:%ld cln=%ld mrl=%ld",
            (long)g_tp_work_cnt, s_ok, (long)g_tp_simple_cnt,
            (long)g_tp_cleanup_cnt, (long)g_tp_may_long_in);
    }

    /* S135-WO-16: GlobalMemoryStatusEx bad dwLength + GetProcessTimes/GetThreadTimes pseudo & bad handles */
    if (CASE("S135-WO-16.k32_memstatus_badlen_and_process_thread_times_edges")) {
        MEMORYSTATUSEX ms;
        FILETIME ft[4];
        BOOL m0, m1, m2, pt_ok, pt_bad, tt_ok, tt_bad, hc_ok, hc_bad;
        DWORD em0, em1, ept, ett, ehc, hcnt = 0;
        char b[5][16];

        memset(&ms, 0, sizeof ms); ms.dwLength = 0;
        SetLastError(S135_SENT); m0 = GlobalMemoryStatusEx(&ms); em0 = GetLastError();
        ms.dwLength = sizeof ms - 1;
        SetLastError(S135_SENT); m1 = GlobalMemoryStatusEx(&ms); em1 = GetLastError();
        ms.dwLength = sizeof ms;
        m2 = GlobalMemoryStatusEx(&ms);

        pt_ok = GetProcessTimes(GetCurrentProcess(), &ft[0], &ft[1], &ft[2], &ft[3]);
        SetLastError(S135_SENT); pt_bad = GetProcessTimes((HANDLE)(ULONG_PTR)0x12340, &ft[0], &ft[1], &ft[2], &ft[3]); ept = GetLastError();
        tt_ok = GetThreadTimes(GetCurrentThread(), &ft[0], &ft[1], &ft[2], &ft[3]);
        SetLastError(S135_SENT); tt_bad = GetThreadTimes((HANDLE)(ULONG_PTR)0x12340, &ft[0], &ft[1], &ft[2], &ft[3]); ett = GetLastError();
        hc_ok = GetProcessHandleCount(GetCurrentProcess(), &hcnt);
        SetLastError(S135_SENT); hc_bad = GetProcessHandleCount((HANDLE)(ULONG_PTR)0x12340, &hcnt); ehc = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ms=%d/%s,%d/%s,%d pt=%d,%d/%s tt=%d,%d/%s hc=%d:%d,%d/%s",
            m0, fe(em0, b[0]), m1, fe(em1, b[1]), m2,
            pt_ok, pt_bad, fe(ept, b[2]),
            tt_ok, tt_bad, fe(ett, b[3]),
            hc_ok, (int)(hcnt > 0), hc_bad, fe(ehc, b[4]));
    }

    /* S135-WO-17: LoadStringW/A cch=0 + FindResourceExW missing + FormatMessageW FROM_SYSTEM known/unknown */
    if (CASE("S135-WO-17.k32_loadstring_findres_and_formatmessage_system")) {
        WCHAR wb[128] = {0};
        char ab[64] = {0};
        int ls_w0, ls_a0;
        DWORD e_w0, e_a0, e_fr, fm_ok, fm_uk, e_uk;
        HRSRC hr;
        char b[4][16];

        SetLastError(S135_SENT); ls_w0 = LoadStringW(GetModuleHandleW(NULL), 65432, wb, 0); e_w0 = GetLastError();
        SetLastError(S135_SENT); ls_a0 = LoadStringA(GetModuleHandleW(NULL), 65432, ab, 0); e_a0 = GetLastError();
        SetLastError(S135_SENT); hr = FindResourceExW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(65432), 0); e_fr = GetLastError();
        fm_ok = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 2, 0x0409, wb, 128, NULL);
        SetLastError(S135_SENT);
        fm_uk = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 0x12345678u, 0x0409, wb, 128, NULL);
        e_uk = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ls=%d/%s,%d/%s fr=%d/%s fm=%d,%lu/%s",
            ls_w0, fe(e_w0, b[0]), ls_a0, fe(e_a0, b[1]),
            (int)(hr != NULL), fe(e_fr, b[2]),
            (int)(fm_ok > 0), (unsigned long)fm_uk, fe(e_uk, b[3]));
    }
}

/* =========================================================================
 * Group 3: s135_reg_nls_crt (S135-WO-18..33)
 * ========================================================================= */
static volatile LONG g_ucrt_iph_cnt = 0;
static void __cdecl s135_ucrt_iph(const wchar_t *expr, const wchar_t *func, const wchar_t *file, unsigned line, uintptr_t res)
{
    (void)expr; (void)func; (void)file; (void)line; (void)res;
    InterlockedIncrement(&g_ucrt_iph_cnt);
}

static int s135_call_vsnw(void *fn, wchar_t *buf, size_t n, size_t cnt, const wchar_t *fmt, ...)
{
    typedef int (__cdecl *fn_vsnw)(unsigned __int64, wchar_t *, size_t, size_t, const wchar_t *, void *, va_list);
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = ((fn_vsnw)fn)(0, buf, n, cnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int s135_call_vsws(void *fn, wchar_t *buf, size_t n, const wchar_t *fmt, ...)
{
    typedef int (__cdecl *fn_vsws)(unsigned __int64, wchar_t *, size_t, const wchar_t *, void *, va_list);
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = ((fn_vsws)fn)(0, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static BOOL CALLBACK s135_enum_loc_stop(LPWSTR name, DWORD flags, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)name; (void)flags;
    (*cnt)++;
    return (*cnt < 3) ? TRUE : FALSE; /* stop after 3 locales */
}

static void grp_s135_reg_nls_crt(int arg)
{
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    HMODULE hucrt = LoadLibraryW(L"ucrtbase.dll");
    (void)arg;

    /* S135-WO-18: RegLoadMUIStringW plain REG_SZ, REG_EXPAND_SZ, REG_DWORD, tiny buf, TRUNCATE, missing */
    if (CASE("S135-WO-18.advapi_reg_load_mui_string_edges")) {
        typedef LSTATUS (WINAPI *fn_mui)(HKEY, LPCWSTR, LPWSTR, DWORD, LPDWORD, DWORD, LPCWSTR);
        fn_mui p_mui = hadv ? (fn_mui)GET(hadv, "RegLoadMUIStringW") : NULL;
        const WCHAR *kp = L"Software\\TitaniaS135Probe\\Mui18";
        HKEY hk = NULL;
        LSTATUS r_sz = -1, r_sm = -1, r_tr = -1, r_dw = -1, r_mis = -1, r_ex = -1;
        DWORD cb1 = 0, cb2 = 0, cb3 = 0, cb4 = 0, dwv = 42;
        WCHAR buf[128] = {0}, btr[6] = {0}, bex[256] = {0};
        char s_sz[32] = "-", s_tr[16] = "-";
        int ex_has = 0;

        SHDeleteKeyW(HKEY_CURRENT_USER, kp);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk) {
            RegSetValueExW(hk, L"plain", 0, REG_SZ, (const BYTE *)L"HelloMUI", 18);
            RegSetValueExW(hk, L"num", 0, REG_DWORD, (const BYTE *)&dwv, 4);
            RegSetValueExW(hk, L"exp", 0, REG_EXPAND_SZ, (const BYTE *)L"%SystemRoot%\\x", 30);
            if (p_mui) {
                r_sz  = p_mui(hk, L"plain", buf, sizeof buf, &cb1, 0, NULL);
                if (r_sz == 0) w2a(buf, s_sz, sizeof s_sz);
                r_sm  = p_mui(hk, L"plain", btr, 6, &cb2, 0, NULL);
                r_tr  = p_mui(hk, L"plain", btr, 10, &cb3, 1 /* REG_LOAD_STRING_TRUNCATE */, NULL);
                w2a(btr, s_tr, sizeof s_tr);
                r_dw  = p_mui(hk, L"num", buf, sizeof buf, &cb4, 0, NULL);
                r_mis = p_mui(hk, L"missing", buf, sizeof buf, &cb4, 0, NULL);
                r_ex  = p_mui(hk, L"exp", bex, sizeof bex, &cb4, 0, NULL);
                if (r_ex == 0) ex_has = (wcsstr(bex, L"\\x") != NULL && wcschr(bex, L'%') == NULL);
            }
            RegCloseKey(hk);
        }
        SHDeleteKeyW(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("sz=%ld:%lu:%s sm=%ld:%lu tr=%ld:%lu:%s dw=%ld mis=%ld ex=%ld:%d",
            (long)r_sz, (unsigned long)cb1, s_sz,
            (long)r_sm, (unsigned long)cb2,
            (long)r_tr, (unsigned long)cb3, s_tr,
            (long)r_dw, (long)r_mis, (long)r_ex, ex_has);
    }

    /* S135-WO-19: RegSetKeyValueW / RegDeleteKeyValueW / RegDeleteKeyExW empty subkey & subkey-with-children */
    if (CASE("S135-WO-19.advapi_reg_set_delete_keyvalue_and_deletekeyex")) {
        typedef LSTATUS (WINAPI *fn_skv)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD);
        typedef LSTATUS (WINAPI *fn_dkv)(HKEY, LPCWSTR, LPCWSTR);
        typedef LSTATUS (WINAPI *fn_dkx)(HKEY, LPCWSTR, REGSAM, DWORD);
        fn_skv p_skv = hadv ? (fn_skv)GET(hadv, "RegSetKeyValueW") : NULL;
        fn_dkv p_dkv = hadv ? (fn_dkv)GET(hadv, "RegDeleteKeyValueW") : NULL;
        fn_dkx p_dkx = hadv ? (fn_dkx)GET(hadv, "RegDeleteKeyExW") : NULL;
        const WCHAR *kp = L"Software\\TitaniaS135Probe\\Kv19";
        HKEY hk = NULL;
        LSTATUS r_s1 = -1, r_s2 = -1, r_d1 = -1, r_d2 = -1, r_dk_sub = -1, r_dk_ok = -1, r_dk_bad = -1;

        SHDeleteKeyW(HKEY_CURRENT_USER, kp);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0 && hk) {
            if (p_skv && p_dkv && p_dkx) {
                r_s1 = p_skv(hk, L"", L"v1", REG_SZ, L"abc", 8);
                r_s2 = p_skv(hk, L"Child", L"v2", REG_SZ, L"def", 8);
                r_d1 = p_dkv(hk, L"", L"v1");
                r_d2 = p_dkv(hk, L"", L"v1"); /* already deleted -> 2 */
                r_dk_sub = p_dkx(HKEY_CURRENT_USER, kp, 0, 0); /* has Child -> 5 */
                r_dk_bad = p_dkx(hk, L"Child", 0, 1 /* non-zero reserved */);
                r_dk_ok  = p_dkx(hk, L"Child", 0, 0);
            }
            RegCloseKey(hk);
        }
        SHDeleteKeyW(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("s=%ld,%ld d=%ld,%ld dk=sub:%ld,res:%ld,ok:%ld",
            (long)r_s1, (long)r_s2, (long)r_d1, (long)r_d2,
            (long)r_dk_sub, (long)r_dk_bad, (long)r_dk_ok);
    }

    /* S135-WO-20: RegCopyTreeW subkey & default value + RegDeleteTreeW(hk, NULL) keeps key open */
    if (CASE("S135-WO-20.advapi_reg_copytree_subkey_and_deletetree_null")) {
        typedef LSTATUS (WINAPI *fn_ct)(HKEY, LPCWSTR, HKEY);
        typedef LSTATUS (WINAPI *fn_dt)(HKEY, LPCWSTR);
        fn_ct p_ct = hadv ? (fn_ct)GET(hadv, "RegCopyTreeW") : NULL;
        fn_dt p_dt = hadv ? (fn_dt)GET(hadv, "RegDeleteTreeW") : NULL;
        const WCHAR *ksrc = L"Software\\TitaniaS135Probe\\Ct20Src";
        const WCHAR *kdst = L"Software\\TitaniaS135Probe\\Ct20Dst";
        HKEY hs = NULL, hd = NULL;
        LSTATUS r_mis = -1, r_cp = -1, r_qdef = -1, r_dt_null = -1, r_dt_mis = -1, r_reuse = -1;
        WCHAR qbuf[32] = {0};
        DWORD qcb = sizeof qbuf;
        char qdefa[32] = "-";

        SHDeleteKeyW(HKEY_CURRENT_USER, ksrc);
        SHDeleteKeyW(HKEY_CURRENT_USER, kdst);
        RegCreateKeyExW(HKEY_CURRENT_USER, ksrc, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL);
        RegCreateKeyExW(HKEY_CURRENT_USER, kdst, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hd, NULL);
        if (hs && hd && p_ct && p_dt) {
            HKEY hsub = NULL;
            if (RegCreateKeyExW(hs, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL) == 0 && hsub) {
                RegSetValueExW(hsub, NULL, 0, REG_SZ, (const BYTE *)L"DefVal", 14);
                RegCloseKey(hsub);
            }
            r_mis = p_ct(hs, L"NoSuchSub", hd);
            r_cp  = p_ct(hs, L"Sub", hd);
            r_qdef = RegQueryValueExW(hd, NULL, NULL, NULL, (LPBYTE)qbuf, &qcb);
            if (r_qdef == 0) w2a(qbuf, qdefa, sizeof qdefa);
            r_dt_null = p_dt(hd, NULL); /* clears contents, key hd stays valid */
            r_reuse   = RegSetValueExW(hd, L"after", 0, REG_SZ, (const BYTE *)L"ok", 6);
            r_dt_mis  = p_dt(hd, L"NoSuchSub");
        }
        if (hs) RegCloseKey(hs);
        if (hd) RegCloseKey(hd);
        SHDeleteKeyW(HKEY_CURRENT_USER, ksrc);
        SHDeleteKeyW(HKEY_CURRENT_USER, kdst);
        g_ret = 1; g_err = 0;
        ROW("mis=%ld cp=%ld q=%ld:%s dt=%ld reuse=%ld dtmis=%ld",
            (long)r_mis, (long)r_cp, (long)r_qdef, qdefa,
            (long)r_dt_null, (long)r_reuse, (long)r_dt_mis);
    }

    /* S135-WO-21: LCIDToLocaleName / LocaleNameToLCID / IsValidLocaleName weird tags */
    if (CASE("S135-WO-21.nls_lcid_locale_name_weird_tags_and_flags")) {
        WCHAR nb[64] = {0};
        char s_inv[16] = "-", s_en[16] = "-", s_zh[32] = "-";
        int n_inv, n_en, n_sm, n_zh;
        DWORD e_sm, e_bad;
        LCID l_inv, l_enus, l_en0, l_en_n, l_uscore, l_cust, l_bad;
        BOOL v_inv, v_enus, v_uscore, v_cust, v_bad;
        char b[2][16];

        n_inv = LCIDToLocaleName(LOCALE_INVARIANT, nb, 64, 0); w2a(nb, s_inv, sizeof s_inv);
        n_en  = LCIDToLocaleName(0x0409, nb, 64, 0); w2a(nb, s_en, sizeof s_en);
        n_zh  = LCIDToLocaleName(0x0804, nb, 64, 0); w2a(nb, s_zh, sizeof s_zh);
        SetLastError(S135_SENT); n_sm = LCIDToLocaleName(0x0409, nb, 2, 0); e_sm = GetLastError();

        l_inv    = LocaleNameToLCID(L"", 0);
        l_enus   = LocaleNameToLCID(L"en-US", 0);
        l_en0    = LocaleNameToLCID(L"en", 0);
        l_en_n   = LocaleNameToLCID(L"en", 0x08000000u /* LOCALE_ALLOW_NEUTRAL_NAMES */);
        l_uscore = LocaleNameToLCID(L"en_US", 0);
        l_cust   = LocaleNameToLCID(L"x-s135", 0);
        SetLastError(S135_SENT); l_bad = LocaleNameToLCID(L"1234567890-bad!", 0); e_bad = GetLastError();

        v_inv    = IsValidLocaleName(L"");
        v_enus   = IsValidLocaleName(L"en-US");
        v_uscore = IsValidLocaleName(L"en_US");
        v_cust   = IsValidLocaleName(L"x-s135");
        v_bad    = IsValidLocaleName(L"1234567890-bad!");

        g_ret = 1; g_err = 0;
        ROW("l2n=%d[%s],%d[%s],%d[%s],sm=%d/%s n2l=%04lX,%04lX,%04lX,%04lX,%04lX,%04lX,%04lX/%s v=%d,%d,%d,%d,%d",
            n_inv, s_inv, n_en, s_en, n_zh, s_zh, n_sm, fe(e_sm, b[0]),
            (unsigned long)l_inv, (unsigned long)l_enus, (unsigned long)l_en0, (unsigned long)l_en_n,
            (unsigned long)l_uscore, (unsigned long)l_cust, (unsigned long)l_bad, fe(e_bad, b[1]),
            v_inv, v_enus, v_uscore, v_cust, v_bad);
    }

    /* S135-WO-22: EnumSystemLocalesEx early stop + invalid flags + ResolveLocaleName */
    if (CASE("S135-WO-22.nls_enum_system_locales_ex_and_resolve_locale_name")) {
        typedef int (WINAPI *fn_res)(LPCWSTR, LPWSTR, int);
        fn_res p_res = (fn_res)GET(g_k32, "ResolveLocaleName");
        int cnt = 0;
        BOOL e_ok, e_bad;
        DWORD err_ok, err_bad;
        WCHAR rb[64] = {0};
        char r1[32] = "-", r2[32] = "-", r3[32] = "-";
        int n1 = -1, n2 = -1, n3 = -1, n0 = -1;
        char b[2][16];

        SetLastError(S135_SENT);
        e_ok = EnumSystemLocalesEx(s135_enum_loc_stop, LOCALE_ALL, (LPARAM)&cnt, NULL);
        err_ok = GetLastError();

        SetLastError(S135_SENT);
        e_bad = EnumSystemLocalesEx(s135_enum_loc_stop, 0x80000000u, (LPARAM)&cnt, NULL);
        err_bad = GetLastError();

        if (p_res) {
            n1 = p_res(L"en", rb, 64); w2a(rb, r1, sizeof r1);
            n2 = p_res(L"", rb, 64);   w2a(rb, r2, sizeof r2);
            n3 = p_res(L"fr-FR", rb, 64); w2a(rb, r3, sizeof r3);
            n0 = p_res(L"en", NULL, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("enum=%d/%s:%d bad=%d/%s res=%d[%s],%d[%s],%d[%s],q0=%d",
            e_ok, fe(err_ok, b[0]), cnt, e_bad, fe(err_bad, b[1]),
            n1, r1, n2, r2, n3, r3, n0);
    }

    /* S135-WO-23: GetStringTypeW CT_CTYPE1/2/3 on ASCII, fullwidth, combining, NBSP, CJK, NUL & cch=0 */
    if (CASE("S135-WO-23.nls_getstringtypew_ctype123_unicode_and_zero")) {
        static const WCHAR sample[8] = { L'A', L'5', 0xFF10, 0x0301, 0x00A0, 0x4E2D, L' ', 0x0000 };
        WORD t1[8] = {0}, t2[8] = {0}, t3[8] = {0}, tz[2] = {0};
        BOOL ok1, ok2, ok3, ok0;
        DWORD e0;
        char b[16];

        ok1 = GetStringTypeW(CT_CTYPE1, sample, 8, t1);
        ok2 = GetStringTypeW(CT_CTYPE2, sample, 8, t2);
        ok3 = GetStringTypeW(CT_CTYPE3, sample, 8, t3);
        SetLastError(S135_SENT); ok0 = GetStringTypeW(CT_CTYPE1, sample, 0, tz); e0 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ok=%d,%d,%d t1=%X,%X,%X,%X,%X,%X,%X,%X t2=%X,%X,%X,%X t3=%X,%X,%X,%X z=%d/%s",
            ok1, ok2, ok3,
            t1[0], t1[1], t1[2], t1[3], t1[4], t1[5], t1[6], t1[7],
            t2[0], t2[1], t2[2], t2[3],
            t3[2], t3[3], t3[4], t3[5],
            ok0, fe(e0, b));
    }

    /* S135-WO-24: CompareStringOrdinal embedded NUL/case + FindNLSStringEx start/end/fromstart/notfound */
    if (CASE("S135-WO-24.nls_compare_ordinal_and_find_nls_string_ex")) {
        static const WCHAR s_nul1[4] = { L'a', 0, L'b', 0 };
        static const WCHAR s_nul2[4] = { L'a', 0, L'c', 0 };
        int c1, c2, c3, c_bad;
        DWORD e_bad;
        int f1, f2, f3, f4, f5, len1 = -1, len3 = -1;
        DWORD e5;
        char b[2][16];

        c1 = CompareStringOrdinal(s_nul1, 3, s_nul2, 3, FALSE); /* embedded NUL compared -> 1 (LESS) */
        c2 = CompareStringOrdinal(s_nul1, -1, s_nul2, -1, FALSE); /* stops at NUL -> 2 (EQUAL) */
        c3 = CompareStringOrdinal(L"abc", 3, L"ABC", 3, TRUE);    /* 2 */
        SetLastError(S135_SENT); c_bad = CompareStringOrdinal(NULL, 3, L"a", 1, FALSE); e_bad = GetLastError();

        f1 = FindNLSStringEx(L"en-US", FIND_STARTSWITH | NORM_IGNORECASE, L"Hello World", -1, L"hel", -1, &len1, NULL, NULL, 0);
        f2 = FindNLSStringEx(L"en-US", FIND_ENDSWITH | NORM_IGNORECASE,   L"Hello World", -1, L"RLD", -1, NULL, NULL, NULL, 0);
        f3 = FindNLSStringEx(L"en-US", FIND_FROMSTART, L"ababa", -1, L"ba", -1, &len3, NULL, NULL, 0);
        f4 = FindNLSStringEx(L"en-US", FIND_FROMEND,   L"ababa", -1, L"ba", -1, NULL, NULL, NULL, 0);
        SetLastError(S135_SENT);
        f5 = FindNLSStringEx(L"en-US", FIND_FROMSTART, L"hello", -1, L"xyz", -1, NULL, NULL, NULL, 0);
        e5 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ord=%d,%d,%d,bad=%d/%s find=%d:%d,%d,%d:%d,%d,nf=%d/%s",
            c1, c2, c3, c_bad, fe(e_bad, b[0]),
            f1, len1, f2, f3, len3, f4, f5, fe(e5, b[1]));
    }

    /* S135-WO-25: ucrtbase.dll __stdio_common_vsnwprintf_s / __stdio_common_vswprintf_s _TRUNCATE & overflow IPH */
    if (CASE("S135-WO-25.ucrt_snwprintf_s_truncate_overflow_and_iph")) {
        typedef void *(__cdecl *fn_set_iph)(void *);
        typedef int *(__cdecl *fn_errno)(void);
        fn_set_iph p_iph = hucrt ? (fn_set_iph)GET(hucrt, "_set_thread_local_invalid_parameter_handler") : NULL;
        fn_errno   p_err = hucrt ? (fn_errno)GET(hucrt, "_errno") : NULL;
        void *p_vsnw = hucrt ? GET(hucrt, "__stdio_common_vsnwprintf_s") : NULL;
        void *p_vsws = hucrt ? GET(hucrt, "__stdio_common_vswprintf_s") : NULL;

        int r_ok = -9, r_tr = -9, r_ov = -9, r_sw_ov = -9;
        int e_tr = -1, e_ov = -1, e_sw_ov = -1;
        wchar_t b1[8], b2[4], b3[4], b4[4];
        char s1[16] = "-", s2[16] = "-", s3[16] = "-", s4[16] = "-";
        LONG iph_before = 0, iph_after = 0;

        if (p_iph && p_err && p_vsnw && p_vsws) {
            void *old = p_iph((void *)s135_ucrt_iph);
            g_ucrt_iph_cnt = 0;
            *p_err() = 0;
            r_ok = s135_call_vsnw(p_vsnw, b1, 8, (size_t)-1 /* _TRUNCATE */, L"hi%d", 7);
            w2a(b1, s1, sizeof s1);

            *p_err() = 0;
            r_tr = s135_call_vsnw(p_vsnw, b2, 4, (size_t)-1 /* _TRUNCATE */, L"abcdef");
            e_tr = *p_err();
            w2a(b2, s2, sizeof s2);
            iph_before = g_ucrt_iph_cnt;

            *p_err() = 0;
            r_ov = s135_call_vsnw(p_vsnw, b3, 4, 4, L"abcdef"); /* overflow without _TRUNCATE -> IPH + ERANGE(34) */
            e_ov = *p_err();
            w2a(b3, s3, sizeof s3);

            *p_err() = 0;
            r_sw_ov = s135_call_vsws(p_vsws, b4, 4, L"abcdef"); /* swprintf_s overflow -> IPH + ERANGE(34) */
            e_sw_ov = *p_err();
            w2a(b4, s4, sizeof s4);
            iph_after = g_ucrt_iph_cnt;
            p_iph(old);
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d[%s] tr=%d/%d[%s] ov=%d/%d[%s] sw=%d/%d[%s] iph=%ld,%ld",
            r_ok, s1, r_tr, e_tr, s2, r_ov, e_ov, s3, r_sw_ov, e_sw_ov, s4,
            (long)iph_before, (long)iph_after);
    }

    /* S135-WO-26: ucrtbase.dll _wmakepath_s & _wsplitpath_s auto-colon/slash/dot & ERANGE */
    if (CASE("S135-WO-26.ucrt_wmakepath_s_and_wsplitpath_s_edges")) {
        typedef void *(__cdecl *fn_set_iph)(void *);
        typedef int (__cdecl *fn_mk)(wchar_t *, size_t, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *);
        typedef int (__cdecl *fn_sp)(const wchar_t *, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t);
        fn_set_iph p_iph = hucrt ? (fn_set_iph)GET(hucrt, "_set_thread_local_invalid_parameter_handler") : NULL;
        fn_mk p_mk = hucrt ? (fn_mk)GET(hucrt, "_wmakepath_s") : NULL;
        fn_sp p_sp = hucrt ? (fn_sp)GET(hucrt, "_wsplitpath_s") : NULL;
        wchar_t p1[64] = {0}, p2[64] = {0}, psm[5] = L"XXXX";
        wchar_t dr[8] = {0}, di[32] = {0}, fn[32] = {0}, ex[16] = {0};
        int r1 = -1, r2 = -1, rsm = -1, rsp = -1, rspsm = -1;
        char s1[48] = "-", s2[48] = "-", sdr[8] = "-", sdi[32] = "-", sfn[32] = "-", sex[16] = "-";

        if (p_iph && p_mk && p_sp) {
            void *old = p_iph((void *)s135_ucrt_iph);
            /* drive without colon, dir without trailing slash, ext without leading dot */
            r1 = p_mk(p1, 64, L"C", L"a\\b", L"file", L"txt");
            w2a(p1, s1, sizeof s1);
            /* drive with colon, dir with trailing slash, ext with leading dot */
            r2 = p_mk(p2, 64, L"D:", L"x\\", L"f", L".log");
            w2a(p2, s2, sizeof s2);
            /* too small -> ERANGE(34) and psm[0]=0 */
            rsm = p_mk(psm, 5, L"C", L"dir", L"name", L"txt");
            /* UNC split */
            rsp = p_sp(L"\\\\srv\\sh\\sub\\doc.pdf", dr, 8, di, 32, fn, 32, ex, 16);
            w2a(dr, sdr, sizeof sdr); w2a(di, sdi, sizeof sdi); w2a(fn, sfn, sizeof sfn); w2a(ex, sex, sizeof sex);
            /* splitpath_s too small -> ERANGE */
            rspsm = p_sp(L"C:\\dir\\longname.txt", dr, 8, di, 32, fn, 4, ex, 16);
            p_iph(old);
        }
        g_ret = 1; g_err = 0;
        ROW("mk1=%d[%s] mk2=%d[%s] sm=%d:%d sp=%d[%s|%s|%s|%s] spsm=%d",
            r1, s1, r2, s2, rsm, (int)(psm[0] == 0), rsp, sdr, sdi, sfn, sex, rspsm);
    }

    /* S135-WO-27: ucrtbase.dll wcstok_s / wcsncpy_s / _wcslwr_s / _wcsupr_s edges */
    if (CASE("S135-WO-27.ucrt_wcstok_s_wcsncpy_s_wcslwr_s_edges")) {
        typedef void *(__cdecl *fn_set_iph)(void *);
        typedef wchar_t *(__cdecl *fn_tok)(wchar_t *, const wchar_t *, wchar_t **);
        typedef int (__cdecl *fn_ncpy)(wchar_t *, size_t, const wchar_t *, size_t);
        typedef int (__cdecl *fn_lwr)(wchar_t *, size_t);
        fn_set_iph p_iph = hucrt ? (fn_set_iph)GET(hucrt, "_set_thread_local_invalid_parameter_handler") : NULL;
        fn_tok  p_tok  = hucrt ? (fn_tok)GET(hucrt, "wcstok_s") : NULL;
        fn_ncpy p_ncpy = hucrt ? (fn_ncpy)GET(hucrt, "wcsncpy_s") : NULL;
        fn_lwr  p_lwr  = hucrt ? (fn_lwr)GET(hucrt, "_wcslwr_s") : NULL;
        wchar_t src[32] = L",,a,;b,,c,", *ctx = NULL, *t1, *t2, *t3, *t4;
        wchar_t d1[5] = L"XXXX", d2[5] = L"XXXX", lw[8] = L"AbC1";
        char st1[8] = "-", st2[8] = "-", st3[8] = "-", sd1[8] = "-", slw[8] = "-";
        int r_tr = -1, r_ov = -1, r_lw = -1, r_lw_sm = -1;

        if (p_iph && p_tok && p_ncpy && p_lwr) {
            void *old = p_iph((void *)s135_ucrt_iph);
            t1 = p_tok(src, L",;", &ctx); w2a(t1, st1, sizeof st1);
            t2 = p_tok(NULL, L",;", &ctx); w2a(t2, st2, sizeof st2);
            t3 = p_tok(NULL, L",;", &ctx); w2a(t3, st3, sizeof st3);
            t4 = p_tok(NULL, L",;", &ctx);
            r_tr = p_ncpy(d1, 5, L"ABCDEFG", (size_t)-1 /* _TRUNCATE */);
            w2a(d1, sd1, sizeof sd1);
            r_ov = p_ncpy(d2, 5, L"ABCDEFG", 7); /* ERANGE + empties d2 */
            r_lw = p_lwr(lw, 8); w2a(lw, slw, sizeof slw);
            r_lw_sm = p_lwr(lw, 2); /* not NUL-terminated within size 2 -> EINVAL(22) */
            p_iph(old);
        } else { t4 = (wchar_t *)1; }
        g_ret = 1; g_err = 0;
        ROW("tok=[%s|%s|%s|%d] tr=%d[%s] ov=%d:%d lwr=%d[%s],sm=%d",
            st1, st2, st3, (int)(t4 == NULL), r_tr, sd1, r_ov, (int)(d2[0] == 0), r_lw, slw, r_lw_sm);
    }

    /* S135-WO-28: ucrtbase.dll strtod / wcstol edge inputs (0x backtrack, base=0 octal, base=1/37, ERANGE) */
    if (CASE("S135-WO-28.ucrt_strtod_wcstol_backtrack_octal_erange")) {
        typedef void *(__cdecl *fn_set_iph)(void *);
        typedef int *(__cdecl *fn_errno)(void);
        typedef double (__cdecl *fn_strtod)(const char *, char **);
        typedef long (__cdecl *fn_wcstol)(const wchar_t *, wchar_t **, int);
        fn_set_iph p_iph = hucrt ? (fn_set_iph)GET(hucrt, "_set_thread_local_invalid_parameter_handler") : NULL;
        fn_errno   p_err = hucrt ? (fn_errno)GET(hucrt, "_errno") : NULL;
        fn_strtod  p_sd  = hucrt ? (fn_strtod)GET(hucrt, "strtod") : NULL;
        fn_wcstol  p_wl  = hucrt ? (fn_wcstol)GET(hucrt, "wcstol") : NULL;

        double d_hx = 0, d_ov = 0, d_un = 0, d_0x = 0;
        int e_ov = 0, e_un = 0, e_b1 = 0, e_wov = 0;
        long l_oct = 0, l_08 = 0, l_0x = 0, l_b1 = 0, l_wov = 0;
        int end_d0x = -1, end_l08 = -1, end_l0x = -1;

        if (p_iph && p_err && p_sd && p_wl) {
            void *old = p_iph((void *)s135_ucrt_iph);
            char *ep = NULL;
            wchar_t *wep = NULL;
            d_hx = p_sd("0x1.8p+1", &ep);
            *p_err() = 0; d_ov = p_sd("1e500", &ep); e_ov = *p_err();
            *p_err() = 0; d_un = p_sd("1e-500", &ep); e_un = *p_err();
            {
                const char *s0x = "0xG";
                d_0x = p_sd(s0x, &ep);
                end_d0x = (int)(ep - s0x);
            }
            {
                const wchar_t *w08 = L"08";
                const wchar_t *w0x = L"0xZ";
                l_oct = p_wl(L"077", &wep, 0);
                l_08  = p_wl(w08, &wep, 0); end_l08 = (int)(wep - w08);
                l_0x  = p_wl(w0x, &wep, 0); end_l0x = (int)(wep - w0x);
                *p_err() = 0; l_b1 = p_wl(L"10", &wep, 1); e_b1 = *p_err();
                *p_err() = 0; l_wov = p_wl(L"99999999999999", &wep, 10); e_wov = *p_err();
            }
            p_iph(old);
        }
        g_ret = 1; g_err = 0;
        ROW("hx=%.1f ov=%d/%d un=%d/%d d0x=%.0f@%d oct=%ld l08=%ld@%d l0x=%ld@%d b1=%ld/%d wov=%ld/%d",
            d_hx, isinf(d_ov) != 0, e_ov, (int)(d_un == 0.0), e_un, d_0x, end_d0x,
            l_oct, l_08, end_l08, l_0x, end_l0x, l_b1, e_b1, l_wov, e_wov);
    }

    /* S135-WO-29: ucrtbase.dll _itoa_s / _itow_s / _gcvt_s negative radix-16 unsigned, INT_MIN, bad radix */
    if (CASE("S135-WO-29.ucrt_itoa_s_itow_s_gcvt_s_radix_and_bounds")) {
        typedef void *(__cdecl *fn_set_iph)(void *);
        typedef int (__cdecl *fn_itoa)(int, char *, size_t, int);
        typedef int (__cdecl *fn_itow)(int, wchar_t *, size_t, int);
        typedef int (__cdecl *fn_gcvt)(char *, size_t, double, int);
        fn_set_iph p_iph = hucrt ? (fn_set_iph)GET(hucrt, "_set_thread_local_invalid_parameter_handler") : NULL;
        fn_itoa p_ia = hucrt ? (fn_itoa)GET(hucrt, "_itoa_s") : NULL;
        fn_itow p_iw = hucrt ? (fn_itow)GET(hucrt, "_itow_s") : NULL;
        fn_gcvt p_gc = hucrt ? (fn_gcvt)GET(hucrt, "_gcvt_s") : NULL;
        char a1[16] = "-", a2[16] = "-", a3[16] = "-", ag[32] = "-", asm_[4] = "XXX";
        wchar_t w1[16] = {0};
        char sw1[16] = "-";
        int r1 = -1, r2 = -1, r3 = -1, r4 = -1, r5 = -1, rw = -1, rg = -1;

        if (p_iph && p_ia && p_iw && p_gc) {
            void *old = p_iph((void *)s135_ucrt_iph);
            r1 = p_ia(-1, a1, sizeof a1, 16);            /* "ffffffff" (unsigned in non-10 radix!) */
            r2 = p_ia(INT_MIN, a2, sizeof a2, 10);       /* "-2147483648" */
            r3 = p_ia(35, a3, sizeof a3, 36);            /* "z" */
            r4 = p_ia(10, asm_, 2, 10);                  /* ERANGE(34) + clears asm_[0]=0 */
            r5 = p_ia(10, a1, sizeof a1, 37);            /* EINVAL(22) */
            rw = p_iw(-42, w1, 16, 10); w2a(w1, sw1, sizeof sw1);
            rg = p_gc(ag, sizeof ag, 12.5, 4);
            p_iph(old);
        }
        g_ret = 1; g_err = 0;
        ROW("neg16=%d[%s] imin=%d[%s] r36=%d[%s] sm=%d:%d badr=%d iw=%d[%s] gcvt=%d[%s]",
            r1, a1, r2, a2, r3, a3, r4, (int)(asm_[0] == 0), r5, rw, sw1, rg, ag);
    }

    /* S135-WO-30: Advapi32 SDDL ConvertStringSecurityDescriptorToSecurityDescriptorW & ACL APIs */
    if (CASE("S135-WO-30.advapi_sddl_roundtrip_and_acl_info_delete_oob")) {
        typedef BOOL (WINAPI *fn_s2sd)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
        typedef BOOL (WINAPI *fn_sd2s)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR *, PULONG);
        fn_s2sd p_s2sd = hadv ? (fn_s2sd)GET(hadv, "ConvertStringSecurityDescriptorToSecurityDescriptorW") : NULL;
        fn_sd2s p_sd2s = hadv ? (fn_sd2s)GET(hadv, "ConvertSecurityDescriptorToStringSecurityDescriptorW") : NULL;
        PSECURITY_DESCRIPTOR psd = NULL;
        ULONG sdsz = 0, strl = 0;
        LPWSTR s_out = NULL;
        BOOL r1 = 0, r2 = 0, r_bad = 0, r_pres = 0, r_def = 0, r_info = 0, r_oob = 0;
        DWORD e_bad = 0, e_oob = 0;
        PACL dacl = NULL;
        ACL_SIZE_INFORMATION asi;
        char sa[64] = "-", b[2][16];
        memset(&asi, 0, sizeof asi);

        if (p_s2sd && p_sd2s) {
            r1 = p_s2sd(L"D:P(D;;GW;;;BG)(A;;GRGX;;;WD)", 1 /* SDDL_REVISION_1 */, &psd, &sdsz);
            if (r1 && psd) {
                r2 = p_sd2s(psd, 1, DACL_SECURITY_INFORMATION, &s_out, &strl);
                if (r2 && s_out) { w2a(s_out, sa, sizeof sa); LocalFree(s_out); }
                GetSecurityDescriptorDacl(psd, &r_pres, &dacl, &r_def);
                if (r_pres && dacl) {
                    r_info = GetAclInformation(dacl, &asi, sizeof asi, AclSizeInformation);
                    SetLastError(S135_SENT); r_oob = DeleteAce(dacl, 99); e_oob = GetLastError();
                }
                LocalFree(psd);
            }
            SetLastError(S135_SENT); r_bad = p_s2sd(L"D:(BAD_ACE)", 1, &psd, NULL); e_bad = GetLastError();
            if (r_bad && psd) LocalFree(psd);
        }
        g_ret = 1; g_err = 0;
        ROW("s2sd=%d:%d sd2s=%d[%s] dacl=%d,%d,info=%d:cnt=%lu oob=%d/%s bad=%d/%s",
            r1, (int)(sdsz >= 20), r2, sa, r_pres, r_def, r_info, (unsigned long)asi.AceCount,
            r_oob, fe(e_oob, b[0]), r_bad, fe(e_bad, b[1]));
    }

    /* S135-WO-31: Advapi32 CreateWellKnownSid / ConvertSidToStringSidW / ConvertStringSidToSidW / CopySid */
    if (CASE("S135-WO-31.advapi_wellknown_sid_string_convert_and_copysid")) {
        typedef BOOL (WINAPI *fn_s2str)(PSID, LPWSTR *);
        typedef BOOL (WINAPI *fn_str2s)(LPCWSTR, PSID *);
        fn_s2str p_s2str = hadv ? (fn_s2str)GET(hadv, "ConvertSidToStringSidW") : NULL;
        fn_str2s p_str2s = hadv ? (fn_str2s)GET(hadv, "ConvertStringSidToSidW") : NULL;
        BYTE sid[SECURITY_MAX_SID_SIZE], cpy[4];
        DWORD sz = sizeof sid, sm = 4, e_sm = 0, e_bad = 0, e_cs = 0, e_strbad = 0;
        BOOL r_ok, r_sm, r_bad, r_is, r_cs, r_wd = 0, r_strbad = 0, r_eq = 0;
        LPWSTR sstr = NULL;
        PSID ps_wd = NULL, ps_bad = NULL;
        char sa[32] = "-", b[4][16];

        r_ok = CreateWellKnownSid(WinWorldSid, NULL, sid, &sz);
        SetLastError(S135_SENT); r_sm = CreateWellKnownSid(WinWorldSid, NULL, sid, &sm); e_sm = GetLastError();
        SetLastError(S135_SENT); r_bad = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)999, NULL, sid, &sz); e_bad = GetLastError();
        r_is = r_ok ? IsWellKnownSid(sid, WinWorldSid) : 0;
        SetLastError(S135_SENT); r_cs = r_ok ? CopySid(4, cpy, sid) : 0; e_cs = GetLastError();

        if (p_s2str && p_str2s && r_ok) {
            if (p_s2str(sid, &sstr) && sstr) { w2a(sstr, sa, sizeof sa); LocalFree(sstr); }
            r_wd = p_str2s(L"WD", &ps_wd);
            if (r_wd && ps_wd) { r_eq = EqualSid(sid, ps_wd); LocalFree(ps_wd); }
            SetLastError(S135_SENT); r_strbad = p_str2s(L"S-2-0", &ps_bad); e_strbad = GetLastError();
            if (r_strbad && ps_bad) LocalFree(ps_bad);
        }
        g_ret = 1; g_err = 0;
        ROW("wk=%d:%lu[%s] is=%d sm=%d/%s:%lu bad=%d/%s cpy=%d/%s wd=%d:%d sb=%d/%s",
            r_ok, (unsigned long)sz, sa, r_is, r_sm, fe(e_sm, b[0]), (unsigned long)sm,
            r_bad, fe(e_bad, b[1]), r_cs, fe(e_cs, b[2]), r_wd, r_eq, r_strbad, fe(e_strbad, b[3]));
    }

    /* S135-WO-32: Advapi32 SetEntriesInAclW + GetSecurityInfo on file handle */
    if (CASE("S135-WO-32.advapi_set_entries_in_acl_and_get_security_info")) {
        typedef struct {
            DWORD grfAccessPermissions;
            DWORD grfAccessMode;
            DWORD grfInheritance;
            struct {
                void *pMultipleTrustee;
                DWORD MultipleTrusteeOperation;
                DWORD TrusteeForm;
                DWORD TrusteeType;
                LPWSTR ptstrName;
            } Trustee;
        } S135_EA_W;
        typedef DWORD (WINAPI *fn_seia)(ULONG, S135_EA_W *, PACL, PACL *);
        typedef DWORD (WINAPI *fn_gsi)(HANDLE, DWORD, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
        fn_seia p_seia = hadv ? (fn_seia)GET(hadv, "SetEntriesInAclW") : NULL;
        fn_gsi  p_gsi  = hadv ? (fn_gsi)GET(hadv, "GetSecurityInfo") : NULL;
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD sz = sizeof sid, r_acl = 999, r_gsi = 999;
        PACL new_acl = NULL, f_dacl = NULL;
        PSECURITY_DESCRIPTOR f_sd = NULL;
        ACL_SIZE_INFORMATION asi;
        WCHAR fp[MAX_PATH];
        HANDLE hf;
        memset(&asi, 0, sizeof asi);

        CreateWellKnownSid(WinWorldSid, NULL, sid, &sz);
        if (p_seia) {
            S135_EA_W ea[2];
            memset(ea, 0, sizeof ea);
            ea[0].grfAccessPermissions = GENERIC_READ;
            ea[0].grfAccessMode = 1; /* GRANT_ACCESS */
            ea[0].Trustee.TrusteeForm = 0; /* TRUSTEE_IS_SID */
            ea[0].Trustee.TrusteeType = 5; /* TRUSTEE_IS_WELL_KNOWN_GROUP */
            ea[0].Trustee.ptstrName = (LPWSTR)sid;
            ea[1] = ea[0];
            ea[1].grfAccessPermissions = GENERIC_WRITE;
            ea[1].grfAccessMode = 3; /* DENY_ACCESS */
            r_acl = p_seia(2, ea, NULL, &new_acl);
            if (r_acl == 0 && new_acl) {
                GetAclInformation(new_acl, &asi, sizeof asi, AclSizeInformation);
                LocalFree(new_acl);
            }
        }
        path_in(fp, L"s135_sec32.dat");
        write_file_bytes(fp, "x", 1);
        hf = CreateFileW(fp, READ_CONTROL, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE && p_gsi) {
            r_gsi = p_gsi(hf, 1 /* SE_FILE_OBJECT */, DACL_SECURITY_INFORMATION, NULL, NULL, &f_dacl, NULL, &f_sd);
            if (r_gsi == 0 && f_sd) LocalFree(f_sd);
            CloseHandle(hf);
        }
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("seia=%lu:cnt=%lu gsi=%lu:sd=%d",
            (unsigned long)r_acl, (unsigned long)asi.AceCount,
            (unsigned long)r_gsi, (int)(f_sd != NULL));
    }

    /* S135-WO-33: MSI MsiCreateRecord + MsiRecord* + MsiOpenDatabaseW CREATE/INSERT/SELECT */
    if (CASE("S135-WO-33.msi_record_edges_and_database_sql_roundtrip")) {
        typedef ULONG MSIH;
        typedef MSIH (WINAPI *fn_cr)(UINT);
        typedef UINT (WINAPI *fn_ch)(MSIH);
        typedef UINT (WINAPI *fn_si)(MSIH, UINT, int);
        typedef int  (WINAPI *fn_gi)(MSIH, UINT);
        typedef UINT (WINAPI *fn_ss)(MSIH, UINT, LPCWSTR);
        typedef UINT (WINAPI *fn_gs)(MSIH, UINT, LPWSTR, LPDWORD);
        typedef UINT (WINAPI *fn_ds)(MSIH, UINT);
        typedef BOOL (WINAPI *fn_in)(MSIH, UINT);
        typedef UINT (WINAPI *fn_od)(LPCWSTR, LPCWSTR, MSIH *);
        typedef UINT (WINAPI *fn_ov)(MSIH, LPCWSTR, MSIH *);
        typedef UINT (WINAPI *fn_ve)(MSIH, MSIH);
        typedef UINT (WINAPI *fn_vf)(MSIH, MSIH *);
        HMODULE hmsi = LoadLibraryW(L"msi.dll");
        fn_cr p_cr = hmsi ? (fn_cr)GET(hmsi, "MsiCreateRecord") : NULL;
        fn_ch p_ch = hmsi ? (fn_ch)GET(hmsi, "MsiCloseHandle") : NULL;
        fn_si p_si = hmsi ? (fn_si)GET(hmsi, "MsiRecordSetInteger") : NULL;
        fn_gi p_gi = hmsi ? (fn_gi)GET(hmsi, "MsiRecordGetInteger") : NULL;
        fn_ss p_ss = hmsi ? (fn_ss)GET(hmsi, "MsiRecordSetStringW") : NULL;
        fn_gs p_gs = hmsi ? (fn_gs)GET(hmsi, "MsiRecordGetStringW") : NULL;
        fn_ds p_ds = hmsi ? (fn_ds)GET(hmsi, "MsiRecordDataSize") : NULL;
        fn_in p_in = hmsi ? (fn_in)GET(hmsi, "MsiRecordIsNull") : NULL;
        fn_od p_od = hmsi ? (fn_od)GET(hmsi, "MsiOpenDatabaseW") : NULL;
        fn_ov p_ov = hmsi ? (fn_ov)GET(hmsi, "MsiDatabaseOpenViewW") : NULL;
        fn_ve p_ve = hmsi ? (fn_ve)GET(hmsi, "MsiViewExecute") : NULL;
        fn_vf p_vf = hmsi ? (fn_vf)GET(hmsi, "MsiViewFetch") : NULL;

        UINT r_si = 999, r_ss = 999, r_oob = 999, r_gsm = 999, r_gok = 999;
        int gi_1 = 0, gi_null = 0, gi_str = 0;
        UINT dsz = 999;
        BOOL is_n1 = 0, is_n2 = 0;
        DWORD cch_sm = 3, cch_ok = 32;
        WCHAR sb[32] = {0};
        char sa[32] = "-", sql_s[32] = "-";
        UINT r_db = 999, r_sel = 999;
        int sql_i = -1;

        if (p_cr && p_ch && p_si && p_gi && p_ss && p_gs && p_ds && p_in) {
            MSIH h = p_cr(2);
            if (h) {
                is_n1 = p_in(h, 1);
                gi_null = p_gi(h, 1); /* MSI_NULL_INTEGER = 0x80000000 */
                r_si = p_si(h, 1, 123);
                gi_1 = p_gi(h, 1);
                r_ss = p_ss(h, 2, L"45678");
                gi_str = p_gi(h, 2);  /* string "45678" converted to int! */
                is_n2 = p_in(h, 2);
                dsz = p_ds(h, 2);
                r_oob = p_si(h, 5, 1); /* field > count */
                r_gsm = p_gs(h, 2, sb, &cch_sm); /* 234 ERROR_MORE_DATA + cch_sm = 5 */
                r_gok = p_gs(h, 2, sb, &cch_ok);
                w2a(sb, sa, sizeof sa);
                p_ch(h);
            }
        }
        if (p_od && p_ov && p_ve && p_vf && p_gs && p_gi && p_ch) {
            WCHAR dbp[MAX_PATH];
            MSIH hdb = 0, hv = 0, hrec = 0;
            path_in(dbp, L"s135_test.msi");
            DeleteFileW(dbp);
            r_db = p_od(dbp, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
            if (r_db == 0 && hdb) {
                if (p_ov(hdb, L"CREATE TABLE `T1` (`K` CHAR(32) NOT NULL, `V` SHORT PRIMARY KEY `K`)", &hv) == 0) {
                    p_ve(hv, 0); p_ch(hv);
                }
                if (p_ov(hdb, L"INSERT INTO `T1` (`K`, `V`) VALUES ('alpha', 77)", &hv) == 0) {
                    p_ve(hv, 0); p_ch(hv);
                }
                if (p_ov(hdb, L"SELECT `K`, `V` FROM `T1`", &hv) == 0) {
                    if (p_ve(hv, 0) == 0) {
                        r_sel = p_vf(hv, &hrec);
                        if (r_sel == 0 && hrec) {
                            DWORD cc = 32; WCHAR kb[32] = {0};
                            p_gs(hrec, 1, kb, &cc); w2a(kb, sql_s, sizeof sql_s);
                            sql_i = p_gi(hrec, 2);
                            p_ch(hrec);
                        }
                    }
                    p_ch(hv);
                }
                p_ch(hdb);
            }
            DeleteFileW(dbp);
        }
        if (hmsi) FreeLibrary(hmsi);
        g_ret = 1; g_err = 0;
        ROW("rec=s:%u,%u,n:%d,%d gi=%d,%08X,%d dsz=%u oob=%u sm=%u:%lu ok=%u:%lu[%s] sql=%u,%u:%s,%d",
            r_si, r_ss, is_n1, is_n2, gi_1, (unsigned)gi_null, gi_str, dsz, r_oob,
            r_gsm, (unsigned long)cch_sm, r_gok, (unsigned long)cch_ok, sa,
            r_db, r_sel, sql_s, sql_i);
    }

    if (hucrt) FreeLibrary(hucrt);
    if (hadv) FreeLibrary(hadv);
}

/* =========================================================================
 * Group 4: s135_ui_gdi (S135-WO-34..51)
 * ========================================================================= */
static int CALLBACK s135_enum_font_stop(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)lf; (void)tm; (void)type;
    (*cnt)++;
    return (*cnt < 2) ? 1 : 0; /* stop after 2 */
}

static INT_PTR CALLBACK s135_dlg_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static void grp_s135_ui_gdi(int arg)
{
    (void)arg;

    /* S135-WO-34: DefWindowProcW subtle messages (WM_SETTEXT(NULL), WM_GETTEXT 0/1/trunc, WM_ERASEBKGND, WM_QUERYOPEN, WM_USER) */
    if (CASE("S135-WO-34.u32_defwindowproc_text_erase_queryopen_nchittest")) {
        HWND h1, h2;
        LRESULT r_st1 = -1, r_len1 = -1, r_gt0 = -1, r_gt1 = -1, r_gt4 = -1;
        LRESULT r_st_null = -1, r_len_null = -1, r_qo = -1, r_usr = -1;
        LRESULT r_er1 = -1, r_er2 = -1, r_ht_in = -1, r_ht_out = -1;
        WCHAR b4[8] = L"ZZZZ";
        char s4[16] = "-";

        s135_reg_class(L"S135DwpNoBr", 0, 0, NULL);
        s135_reg_class(L"S135DwpBr",   0, 0, (HBRUSH)(ULONG_PTR)(COLOR_WINDOW + 1));
        h1 = CreateWindowExW(0, L"S135DwpNoBr", L"Init", WS_POPUP, 10, 10, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        h2 = CreateWindowExW(0, L"S135DwpBr",   L"Init", WS_POPUP, 10, 10, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (h1 && h2) {
            HDC dc = CreateCompatibleDC(NULL);
            r_st1  = SendMessageW(h1, WM_SETTEXT, 0, (LPARAM)L"HelloWorld");
            r_len1 = SendMessageW(h1, WM_GETTEXTLENGTH, 0, 0);
            r_gt0  = SendMessageW(h1, WM_GETTEXT, 0, (LPARAM)b4);
            r_gt1  = SendMessageW(h1, WM_GETTEXT, 1, (LPARAM)b4);
            r_gt4  = SendMessageW(h1, WM_GETTEXT, 4, (LPARAM)b4);
            w2a(b4, s4, sizeof s4);
            r_st_null  = SendMessageW(h1, WM_SETTEXT, 0, 0);
            r_len_null = SendMessageW(h1, WM_GETTEXTLENGTH, 0, 0);
            r_qo   = SendMessageW(h1, WM_QUERYOPEN, 0, 0);
            r_usr  = SendMessageW(h1, WM_USER + 99, 1, 2);
            r_er1  = SendMessageW(h1, WM_ERASEBKGND, (WPARAM)dc, 0);
            r_er2  = SendMessageW(h2, WM_ERASEBKGND, (WPARAM)dc, 0);
            {
                RECT rc;
                GetWindowRect(h1, &rc);
                r_ht_in  = SendMessageW(h1, WM_NCHITTEST, 0, MAKELPARAM(rc.left + 10, rc.top + 10));
                r_ht_out = SendMessageW(h1, WM_NCHITTEST, 0, MAKELPARAM(rc.left - 50, rc.top - 50));
            }
            if (dc) DeleteDC(dc);
        }
        if (h1) DestroyWindow(h1);
        if (h2) DestroyWindow(h2);
        g_ret = 1; g_err = 0;
        ROW("st=%ld:%ld gt=%ld,%ld,%ld[%s] stn=%ld:%ld qo=%ld u=%ld er=%ld,%ld ht=%ld,%ld",
            (long)r_st1, (long)r_len1, (long)r_gt0, (long)r_gt1, (long)r_gt4, s4,
            (long)r_st_null, (long)r_len_null, (long)r_qo, (long)r_usr,
            (long)r_er1, (long)r_er2, (long)r_ht_in, (long)r_ht_out);
    }

    /* S135-WO-35: SendMessageTimeoutW & MsgWaitForMultipleObjectsEx edge cases */
    if (CASE("S135-WO-35.u32_sendmessagetimeout_and_msgwaitformultipleobjects_ex")) {
        HWND h;
        DWORD_PTR res = 0x5555;
        LRESULT sm1, sm2, sm_bad;
        DWORD esm_bad = 0, w0, w_ev, w_apc, w_bad, ew_bad = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        char b[2][16];

        s135_reg_class(L"S135SmtCls", 0, 0, NULL);
        h = CreateWindowExW(0, L"S135SmtCls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        sm1 = SendMessageTimeoutW(h, WM_NULL, 0, 0, SMTO_NORMAL, 0, &res);
        sm2 = SendMessageTimeoutW(h, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 50, NULL);
        SetLastError(S135_SENT);
        sm_bad = SendMessageTimeoutW((HWND)(ULONG_PTR)0x123456, WM_NULL, 0, 0, SMTO_NORMAL, 10, &res);
        esm_bad = GetLastError();

        w0 = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
        w_ev = ev ? MsgWaitForMultipleObjectsEx(1, &ev, 0, QS_ALLINPUT, 0) : 0xFFFFFFFFu;
        g_apc_ran = 0;
        QueueUserAPC(s135_apc_cb, GetCurrentThread(), 0);
        w_apc = MsgWaitForMultipleObjectsEx(0, NULL, 50, QS_POSTMESSAGE, MWMO_ALERTABLE);
        SetLastError(S135_SENT);
        w_bad = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0x80000000u);
        ew_bad = GetLastError();

        if (ev) CloseHandle(ev);
        if (h) DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("smt=%ld:%lu,%ld,bad=%ld/%s mw=z:%lu,ev:%lu,apc:%lu:%ld,bad:%lu/%s",
            (long)sm1, (unsigned long)res, (long)sm2, (long)sm_bad, fe(esm_bad, b[0]),
            (unsigned long)w0, (unsigned long)w_ev, (unsigned long)w_apc, (long)g_apc_ran,
            (unsigned long)w_bad, fe(ew_bad, b[1]));
    }

    /* S135-WO-36: GDI BitBlt / StretchBlt / PatBlt / AlphaBlend / GradientFill pixels & edge params */
    if (CASE("S135-WO-36.gdi_bitblt_stretchblt_alphablend_gradientfill_edges")) {
        typedef BOOL (WINAPI *fn_ab)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
        typedef BOOL (WINAPI *fn_gf)(HDC, PTRIVERTEX, ULONG, PVOID, ULONG, ULONG);
        HMODULE hmsimg = LoadLibraryW(L"msimg32.dll");
        fn_ab p_ab = hmsimg ? (fn_ab)GET(hmsimg, "AlphaBlend") : NULL;
        fn_gf p_gf = hmsimg ? (fn_gf)GET(hmsimg, "GradientFill") : NULL;
        HDC d1 = CreateCompatibleDC(NULL), d2 = CreateCompatibleDC(NULL);
        BITMAPINFO bi;
        void *p1 = NULL, *p2 = NULL;
        HBITMAP b1, b2, o1, o2;
        BOOL r_bb = 0, r_bb0 = 0, r_st = 0, r_ab = 0, r_ab_bad = 0, r_ab_neg = 0, r_gf = 0, r_gf_bad = 0;
        DWORD e_ab_bad = 0, e_ab_neg = 0, e_gf_bad = 0;
        COLORREF px_bb = 0, px_st = 0, px_ab = 0, px_gf0 = 0, px_gf3 = 0;
        char eb[3][16];

        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 4; bi.bmiHeader.biHeight = -4;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        b1 = CreateDIBSection(d1, &bi, DIB_RGB_COLORS, &p1, NULL, 0);
        b2 = CreateDIBSection(d2, &bi, DIB_RGB_COLORS, &p2, NULL, 0);
        o1 = (HBITMAP)SelectObject(d1, b1);
        o2 = (HBITMAP)SelectObject(d2, b2);

        /* Fill d1 with red (0x000000FF) on x=0, blue (0x00FF0000) on x=3 */
        SetPixel(d1, 0, 0, RGB(200, 0, 0));
        SetPixel(d1, 3, 0, RGB(0, 0, 200));
        r_bb = BitBlt(d2, 0, 0, 4, 4, d1, 0, 0, SRCCOPY);
        px_bb = GetPixel(d2, 0, 0);
        r_bb0 = BitBlt(d2, 0, 0, 0, 0, d1, 0, 0, SRCCOPY);

        /* StretchBlt horizontal flip: src(0..3) -> dst(3..0) */
        r_st = StretchBlt(d2, 3, 0, -4, 4, d1, 0, 0, 4, 4, SRCCOPY);
        px_st = GetPixel(d2, 0, 0); /* gets src x=3 = blue! */

        if (p_ab) {
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
            PatBlt(d2, 0, 0, 4, 4, BLACKNESS);
            SetPixel(d1, 0, 0, RGB(200, 100, 0));
            r_ab = p_ab(d2, 0, 0, 1, 1, d1, 0, 0, 1, 1, bf);
            px_ab = GetPixel(d2, 0, 0); /* ~RGB(100,50,0) */
            bf.BlendOp = 1; /* invalid */
            SetLastError(S135_SENT); r_ab_bad = p_ab(d2, 0, 0, 1, 1, d1, 0, 0, 1, 1, bf); e_ab_bad = GetLastError();
            bf.BlendOp = AC_SRC_OVER;
            SetLastError(S135_SENT); r_ab_neg = p_ab(d2, 0, 0, -2, 2, d1, 0, 0, 2, 2, bf); e_ab_neg = GetLastError();
        }
        if (p_gf) {
            TRIVERTEX tv[2];
            GRADIENT_RECT gr = { 0, 1 };
            memset(tv, 0, sizeof tv);
            tv[0].x = 0; tv[0].y = 0; tv[0].Red = 0;      tv[0].Green = 0; tv[0].Blue = 0;
            tv[1].x = 4; tv[1].y = 4; tv[1].Red = 0xFF00; tv[1].Green = 0; tv[1].Blue = 0;
            r_gf = p_gf(d2, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H);
            px_gf0 = GetPixel(d2, 0, 0);
            px_gf3 = GetPixel(d2, 3, 0);
            SetLastError(S135_SENT); r_gf_bad = p_gf(d2, tv, 2, &gr, 1, 99); e_gf_bad = GetLastError();
        }

        SelectObject(d1, o1); SelectObject(d2, o2);
        DeleteObject(b1); DeleteObject(b2);
        DeleteDC(d1); DeleteDC(d2);
        if (hmsimg) FreeLibrary(hmsimg);
        g_ret = 1; g_err = 0;
        ROW("bb=%d:%06lX,z=%d st=%d:%06lX ab=%d:%d,op=%d/%s,neg=%d/%s gf=%d:%d,%d,bad=%d/%s",
            r_bb, (unsigned long)px_bb, r_bb0,
            r_st, (unsigned long)px_st,
            r_ab, (int)(GetRValue(px_ab) >= 99 && GetRValue(px_ab) <= 101 && GetGValue(px_ab) >= 49 && GetGValue(px_ab) <= 51),
            r_ab_bad, fe(e_ab_bad, eb[0]), r_ab_neg, fe(e_ab_neg, eb[1]),
            r_gf, (int)(GetRValue(px_gf0) == 0), (int)(GetRValue(px_gf3) >= 180),
            r_gf_bad, fe(e_gf_bad, eb[2]));
    }

    /* S135-WO-37: GDI GetFontData / GetGlyphOutlineW / GetOutlineTextMetricsW / EnumFontFamiliesExW */
    if (CASE("S135-WO-37.gdi_getfontdata_glyphoutline_otm_enumfonts")) {
        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        HFONT hf, of;
        DWORD fd_all = 0, fd_head = 0, fd_bad = 0, ggo_m = 0, ggo_sp = 0, ggo_nat = 0;
        UINT otm0 = 0, otm4 = 0;
        GLYPHMETRICS gm;
        MAT2 m2;
        int enum_cnt = 0, enum_ret = -1;
        BYTE hbuf[54];

        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16;
        wcscpy(lf.lfFaceName, L"Arial");
        hf = CreateFontIndirectW(&lf);
        of = (HFONT)SelectObject(dc, hf);

        fd_all  = GetFontData(dc, 0, 0, NULL, 0);
        fd_head = GetFontData(dc, 0x64616568u /* 'head' */, 0, hbuf, 54);
        fd_bad  = GetFontData(dc, 0x5A5A5A5Au /* 'ZZZZ' */, 0, NULL, 0);

        memset(&m2, 0, sizeof m2); m2.eM11.value = 1; m2.eM22.value = 1;
        memset(&gm, 0, sizeof gm);
        ggo_m   = GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gm, 0, NULL, &m2);
        ggo_sp  = GetGlyphOutlineW(dc, L' ', GGO_BITMAP,  &gm, 0, NULL, &m2);
        ggo_nat = GetGlyphOutlineW(dc, L'A', GGO_NATIVE,  &gm, 0, NULL, &m2);

        otm0 = GetOutlineTextMetricsW(dc, 0, NULL);
        { BYTE b4[4]; otm4 = GetOutlineTextMetricsW(dc, 4, (LPOUTLINETEXTMETRICW)b4); }

        memset(&lf, 0, sizeof lf);
        lf.lfCharSet = DEFAULT_CHARSET;
        enum_ret = EnumFontFamiliesExW(dc, &lf, s135_enum_font_stop, (LPARAM)&enum_cnt, 0);

        SelectObject(dc, of);
        DeleteObject(hf);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("fd=all:%d,hd:%lu,bad:%08lX ggo=m:%lu,sp:%lu,nat:%d otm=0:%d,4:%u enum=%d:%d",
            (int)(fd_all != GDI_ERROR && fd_all > 1000), (unsigned long)fd_head, (unsigned long)fd_bad,
            (unsigned long)ggo_m, (unsigned long)ggo_sp, (int)(ggo_nat != GDI_ERROR && ggo_nat > 0),
            (int)(otm0 >= sizeof(OUTLINETEXTMETRICW)), otm4, enum_ret, enum_cnt);
    }

    /* S135-WO-38: GDI 8bpp DIBSection Get/SetDIBColorTable + 32bpp non-paletted + top-down vs bottom-up */
    if (CASE("S135-WO-38.gdi_dibsection_colortable_topdown_bottomup")) {
        HDC dc = CreateCompatibleDC(NULL);
        struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } bi8;
        BITMAPINFO bi32;
        BYTE *p8 = NULL, *p32 = NULL;
        HBITMAP hb8, hb32, ob;
        RGBQUAD q_in[2] = { { 10, 20, 30, 0 }, { 40, 50, 60, 0 } }, q_out[2];
        UINT s8, g8, g_oob, g32;
        COLORREF px_top, px_bot;

        memset(&bi8, 0, sizeof bi8);
        bi8.h.biSize = sizeof(BITMAPINFOHEADER);
        bi8.h.biWidth = 4; bi8.h.biHeight = -4; /* top-down */
        bi8.h.biPlanes = 1; bi8.h.biBitCount = 8; bi8.h.biClrUsed = 4;
        hb8 = CreateDIBSection(dc, (BITMAPINFO *)&bi8, DIB_RGB_COLORS, (void **)&p8, NULL, 0);
        ob = (HBITMAP)SelectObject(dc, hb8);
        s8 = SetDIBColorTable(dc, 1, 2, q_in);
        memset(q_out, 0, sizeof q_out);
        g8 = GetDIBColorTable(dc, 1, 2, q_out);
        g_oob = GetDIBColorTable(dc, 300, 2, q_out);
        if (p8) p8[0] = 1; /* (0,0) = color index 1 = RGB(30,20,10) */
        px_top = GetPixel(dc, 0, 0);

        memset(&bi32, 0, sizeof bi32);
        bi32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi32.bmiHeader.biWidth = 4; bi32.bmiHeader.biHeight = 4; /* bottom-up! row 0 is y=3 */
        bi32.bmiHeader.biPlanes = 1; bi32.bmiHeader.biBitCount = 32;
        hb32 = CreateDIBSection(dc, &bi32, DIB_RGB_COLORS, (void **)&p32, NULL, 0);
        SelectObject(dc, hb32);
        g32 = GetDIBColorTable(dc, 0, 2, q_out); /* 32bpp -> 0 */
        if (p32) { p32[0] = 0xAA; p32[1] = 0xBB; p32[2] = 0xCC; p32[3] = 0; } /* BGR at y=3, x=0 */
        px_bot = GetPixel(dc, 0, 3);

        SelectObject(dc, ob);
        DeleteObject(hb8); DeleteObject(hb32); DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("s8=%u g8=%u:%u,%u,%u oob=%u g32=%u top=%06lX bot=%06lX",
            s8, g8, q_out[0].rgbRed, q_out[0].rgbGreen, q_out[0].rgbBlue,
            g_oob, g32, (unsigned long)px_top, (unsigned long)px_bot);
    }

    /* S135-WO-39: GDI SaveDC / RestoreDC depth, negative pop, invalid index, state restore */
    if (CASE("S135-WO-39.gdi_savedc_restoredc_stack_and_invalid_indices")) {
        HDC dc = CreateCompatibleDC(NULL);
        int s1, s2, s3, bm1, bm2, mm2;
        BOOL r0, r99, rm99, r_pop1, r_pop_to_1, r_pop_empty;

        SetBkMode(dc, OPAQUE);
        SetMapMode(dc, MM_TEXT);
        s1 = SaveDC(dc);
        SetBkMode(dc, TRANSPARENT);
        s2 = SaveDC(dc);
        SetMapMode(dc, MM_LOMETRIC);
        s3 = SaveDC(dc);

        r0   = RestoreDC(dc, 0);
        r99  = RestoreDC(dc, 99);
        rm99 = RestoreDC(dc, -99);
        r_pop1 = RestoreDC(dc, -1); /* pops s3 -> back to s2 */
        bm1 = GetBkMode(dc);
        r_pop_to_1 = RestoreDC(dc, 1); /* pops s2 and s1 -> back to initial */
        bm2 = GetBkMode(dc);
        mm2 = GetMapMode(dc);
        r_pop_empty = RestoreDC(dc, -1); /* stack now empty -> 0 */

        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("s=%d,%d,%d inv=%d,%d,%d pop=%d:bm=%d to1=%d:bm=%d,mm=%d emp=%d",
            s1, s2, s3, r0, r99, rm99, r_pop1, bm1, r_pop_to_1, bm2, mm2, r_pop_empty);
    }

    /* S135-WO-40: GDI BeginPath / EndPath / GetPath / PathToRegion / AbortPath edges */
    if (CASE("S135-WO-40.gdi_path_getpath_pathtoregion_and_endpath_error")) {
        HDC dc = CreateCompatibleDC(NULL);
        BOOL ep_bad, bp, mv, ln, ep_ok, ab_ok;
        DWORD e_ep_bad = 0;
        int n_q0, n_sm, n_after;
        POINT pts[8]; BYTE types[8];
        HRGN rgn;
        RECT rc = {0, 0, 0, 0};
        char b[16];

        SetLastError(S135_SENT); ep_bad = EndPath(dc); e_ep_bad = GetLastError();
        bp = BeginPath(dc);
        mv = MoveToEx(dc, 0, 0, NULL);
        ln = LineTo(dc, 10, 0) && LineTo(dc, 10, 10) && LineTo(dc, 0, 10) && CloseFigure(dc);
        ep_ok = EndPath(dc);
        n_q0 = GetPath(dc, NULL, NULL, 0);
        n_sm = GetPath(dc, pts, types, 1); /* too small -> -1 */
        rgn = PathToRegion(dc); /* consumes path! */
        if (rgn) { GetRgnBox(rgn, &rc); DeleteObject(rgn); }
        n_after = GetPath(dc, NULL, NULL, 0); /* 0 after PathToRegion */
        ab_ok = AbortPath(dc);

        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("epbad=%d/%s ok=%d,%d,%d,%d n=%d,sm=%d rgn=%d:%ld,%ld,%ld,%ld aft=%d ab=%d",
            ep_bad, fe(e_ep_bad, b), bp, mv, ln, ep_ok, n_q0, n_sm,
            (int)(rgn != NULL), rc.left, rc.top, rc.right, rc.bottom, n_after, ab_ok);
    }

    /* S135-WO-41: GDI CreateEnhMetaFileW / GetEnhMetaFileHeader / Bits round-trip / PlayEnhMetaFile */
    if (CASE("S135-WO-41.gdi_enhmetafile_record_bits_header_play_and_bad")) {
        RECT frame = { 0, 0, 1000, 1000 };
        HDC mdc = CreateEnhMetaFileW(NULL, NULL, &frame, L"S135\0Test\0");
        HENHMETAFILE hemf = NULL, hemf2 = NULL, hbad = NULL;
        ENHMETAHEADER hdr;
        UINT hsz = 0, bsz = 0;
        BOOL played = 0;
        COLORREF px = 0;

        memset(&hdr, 0, sizeof hdr);
        if (mdc) {
            HBRUSH br = CreateSolidBrush(RGB(0, 128, 255));
            HBRUSH ob = (HBRUSH)SelectObject(mdc, br);
            Rectangle(mdc, 0, 0, 8, 8);
            SelectObject(mdc, ob);
            DeleteObject(br);
            hemf = CloseEnhMetaFile(mdc);
        }
        if (hemf) {
            hsz = GetEnhMetaFileHeader(hemf, sizeof hdr, &hdr);
            bsz = GetEnhMetaFileBits(hemf, 0, NULL);
            if (bsz > 0 && bsz < 65536) {
                BYTE *bits = (BYTE *)malloc(bsz);
                if (bits) {
                    GetEnhMetaFileBits(hemf, bsz, bits);
                    hemf2 = SetEnhMetaFileBits(bsz, bits);
                    free(bits);
                }
            }
            if (hemf2) {
                HDC dc = CreateCompatibleDC(NULL);
                BITMAPINFO bi;
                void *pv = NULL;
                HBITMAP hb, ob;
                RECT dr = { 0, 0, 8, 8 };
                memset(&bi, 0, sizeof bi);
                bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bi.bmiHeader.biWidth = 8; bi.bmiHeader.biHeight = -8;
                bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
                hb = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &pv, NULL, 0);
                ob = (HBITMAP)SelectObject(dc, hb);
                played = PlayEnhMetaFile(dc, hemf2, &dr);
                px = GetPixel(dc, 4, 4);
                SelectObject(dc, ob); DeleteObject(hb); DeleteDC(dc);
                DeleteEnhMetaFile(hemf2);
            }
            DeleteEnhMetaFile(hemf);
        }
        { BYTE bad[16] = { 1, 2, 3, 4 }; hbad = SetEnhMetaFileBits(16, bad); }
        g_ret = 1; g_err = 0;
        ROW("hsz=%d sig=%08lX rec=%d bits=%d rt=%d play=%d px=%06lX bad=%d",
            (int)(hsz >= 88), (unsigned long)hdr.dSignature, (int)(hdr.nRecords >= 3),
            (int)(bsz > 88), (int)(hemf2 != NULL), played, (unsigned long)px, (int)(hbad != NULL));
    }

    /* S135-WO-42: User32 InsertMenuItemW / Set/GetMenuDefaultItem / RemoveMenu vs DeleteMenu submenu */
    if (CASE("S135-WO-42.u32_menu_insert_default_item_remove_vs_delete_submenu")) {
        HMENU hm = CreatePopupMenu(), sub1 = CreatePopupMenu(), sub2 = CreatePopupMenu();
        MENUITEMINFOW mii;
        BOOL ins1, ins2, ins3, sd1, sd_clr, rm1, dl2;
        UINT def1, def2, def_clr, st_sub;
        int is_sub1_alive, is_sub2_alive;

        AppendMenuW(sub1, MF_STRING, 501, L"S1");
        AppendMenuW(sub2, MF_STRING, 502, L"S2");
        memset(&mii, 0, sizeof mii);
        mii.cbSize = sizeof mii;
        mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
        mii.wID = 101; mii.fState = MFS_DISABLED; mii.dwTypeData = (LPWSTR)L"Disabled";
        ins1 = InsertMenuItemW(hm, 0, TRUE, &mii);

        memset(&mii, 0, sizeof mii);
        mii.cbSize = sizeof mii;
        mii.fMask = MIIM_SUBMENU | MIIM_STRING;
        mii.hSubMenu = sub1; mii.dwTypeData = (LPWSTR)L"Sub1";
        ins2 = InsertMenuItemW(hm, 1, TRUE, &mii);

        mii.hSubMenu = sub2; mii.dwTypeData = (LPWSTR)L"Sub2";
        ins3 = InsertMenuItemW(hm, 2, TRUE, &mii);

        sd1 = SetMenuDefaultItem(hm, 101, FALSE); /* disabled item set as default */
        def1 = GetMenuDefaultItem(hm, FALSE, 0);                 /* skips disabled -> -1! */
        def2 = GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED);  /* returns 101! */
        sd_clr = SetMenuDefaultItem(hm, (UINT)-1, FALSE);        /* clears default */
        def_clr = GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED);
        st_sub = GetMenuState(hm, 1, MF_BYPOSITION);

        rm1 = RemoveMenu(hm, 1, MF_BYPOSITION); /* detaches sub1 WITHOUT destroying it */
        is_sub1_alive = IsMenu(sub1);
        dl2 = DeleteMenu(hm, 1, MF_BYPOSITION); /* destroys sub2 */
        is_sub2_alive = IsMenu(sub2);

        DestroyMenu(sub1);
        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("ins=%d,%d,%d def=%d:%08X,%u,clr=%d:%08X st=%X rm=%d:alive=%d dl=%d:alive=%d",
            ins1, ins2, ins3, sd1, def1, def2, sd_clr, def_clr, (st_sub & MF_POPUP) != 0,
            rm1, is_sub1_alive, dl2, is_sub2_alive);
    }

    /* S135-WO-43: User32 Set/GetClassLongPtrW & Set/GetWindowLongPtrW cbClsExtra OOB & LastError=0 idiom */
    if (CASE("S135-WO-43.u32_class_window_longptr_cbextra_oob_lasterror")) {
        HWND h;
        LONG_PTR c_ok, c_set, c_oob, c_neg, w_set0, w_oob;
        DWORD ec_set, ec_oob, ec_neg, ew_set0, ew_oob;
        char b[5][16];

        s135_reg_class(L"S135ClsEx", 8, 8, NULL);
        h = CreateWindowExW(0, L"S135ClsEx", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        SetLastError(S135_SENT); c_set = SetClassLongPtrW(h, 0, 0x1234); ec_set = GetLastError();
        c_ok = GetClassLongPtrW(h, 0);
        SetLastError(S135_SENT); c_oob = GetClassLongPtrW(h, 8); ec_oob = GetLastError();
        SetLastError(S135_SENT); c_neg = GetClassLongPtrW(h, -99); ec_neg = GetLastError();

        SetLastError(S135_SENT); w_set0 = SetWindowLongPtrW(h, GWLP_USERDATA, 0x5678); ew_set0 = GetLastError();
        SetLastError(S135_SENT); w_oob = SetWindowLongPtrW(h, 8, 1); ew_oob = GetLastError();

        if (h) DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("cls=set:%ld/%s,get:%lX,oob:%ld/%s,neg:%ld/%s wnd=set:%ld/%s,oob:%ld/%s",
            (long)c_set, fe(ec_set, b[0]), (unsigned long)c_ok,
            (long)c_oob, fe(ec_oob, b[1]), (long)c_neg, fe(ec_neg, b[2]),
            (long)w_set0, fe(ew_set0, b[3]), (long)w_oob, fe(ew_oob, b[4]));
    }

    /* S135-WO-44: User32 CreateDialogIndirectParamW + Get/SetDlgItemInt signed/unsigned/overflow + CheckRadioButton */
    if (CASE("S135-WO-44.u32_dialog_indirect_dlgitemint_and_radiobutton")) {
        #pragma pack(push, 2)
        struct {
            DLGTEMPLATE dt;
            WORD menu, cls, title;
            WORD pad0;
            DLGITEMTEMPLATE i1;
            WORD c1_ff, c1_id, t1, cr1;
            WORD pad1;
            DLGITEMTEMPLATE i2;
            WORD c2_ff, c2_id, t2, cr2;
            WORD pad2;
            DLGITEMTEMPLATE i3;
            WORD c3_ff, c3_id, t3, cr3;
        } tmpl;
        #pragma pack(pop)
        HWND hdlg;
        BOOL tr_neg = 0, tr_uns = 0, tr_abc = 1, tr_emp = 1, tr_ov = 1;
        UINT v_neg = 0, v_uns = 0, v_abc = 9, v_emp = 9, v_ov = 9;
        UINT chk1 = 0, chk2 = 0;

        memset(&tmpl, 0, sizeof tmpl);
        tmpl.dt.style = WS_POPUP | DS_SETFONT;
        tmpl.dt.cdit = 3; tmpl.dt.cx = 100; tmpl.dt.cy = 100;
        /* Wait: DS_SETFONT requires font size + name! Omit DS_SETFONT for minimal DLGTEMPLATE. */
        tmpl.dt.style = WS_POPUP;

        /* Item 1: EDIT id=101 */
        tmpl.i1.style = WS_CHILD | WS_VISIBLE; tmpl.i1.cx = 50; tmpl.i1.cy = 14; tmpl.i1.id = 101;
        tmpl.c1_ff = 0xFFFF; tmpl.c1_id = 0x0081; /* Edit */
        /* Item 2: BUTTON (radio) id=102 */
        tmpl.i2.style = WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON; tmpl.i2.y = 20; tmpl.i2.cx = 50; tmpl.i2.cy = 14; tmpl.i2.id = 102;
        tmpl.c2_ff = 0xFFFF; tmpl.c2_id = 0x0080; /* Button */
        /* Item 3: BUTTON (radio) id=103 */
        tmpl.i3.style = WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON; tmpl.i3.y = 40; tmpl.i3.cx = 50; tmpl.i3.cy = 14; tmpl.i3.id = 103;
        tmpl.c3_ff = 0xFFFF; tmpl.c3_id = 0x0080; /* Button */

        /* Note: DLGITEMTEMPLATEs must be DWORD-aligned; compute properly in a byte buffer! */
        {
            BYTE buf[256];
            BYTE *p = buf;
            DLGTEMPLATE *dt;
            DLGITEMTEMPLATE *it;
            memset(buf, 0, sizeof buf);
            dt = (DLGTEMPLATE *)p;
            dt->style = WS_POPUP; dt->cdit = 3; dt->cx = 100; dt->cy = 100;
            p += sizeof(DLGTEMPLATE) + 6; /* menu=0, cls=0, title=0 */

            /* item 1: EDIT 101 */
            p = buf + (((p - buf) + 3) & ~3);
            it = (DLGITEMTEMPLATE *)p;
            it->style = WS_CHILD | WS_VISIBLE; it->cx = 50; it->cy = 14; it->id = 101;
            p += sizeof(DLGITEMTEMPLATE);
            *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0081; p += 2; /* EDIT */
            *(WORD *)p = 0; p += 2; *(WORD *)p = 0; p += 2; /* title=0, extra=0 */

            /* item 2: BUTTON 102 */
            p = buf + (((p - buf) + 3) & ~3);
            it = (DLGITEMTEMPLATE *)p;
            it->style = WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON; it->y = 20; it->cx = 50; it->cy = 14; it->id = 102;
            p += sizeof(DLGITEMTEMPLATE);
            *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0080; p += 2;
            *(WORD *)p = 0; p += 2; *(WORD *)p = 0; p += 2;

            /* item 3: BUTTON 103 */
            p = buf + (((p - buf) + 3) & ~3);
            it = (DLGITEMTEMPLATE *)p;
            it->style = WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON; it->y = 40; it->cx = 50; it->cy = 14; it->id = 103;
            p += sizeof(DLGITEMTEMPLATE);
            *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0080; p += 2;
            *(WORD *)p = 0; p += 2; *(WORD *)p = 0; p += 2;

            hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), (LPCDLGTEMPLATEW)buf, NULL, s135_dlg_proc, 0);
        }
        if (hdlg) {
            SetDlgItemInt(hdlg, 101, (UINT)-42, TRUE);
            v_neg = GetDlgItemInt(hdlg, 101, &tr_neg, TRUE);
            SetDlgItemTextW(hdlg, 101, L"4294967254");
            v_uns = GetDlgItemInt(hdlg, 101, &tr_uns, FALSE);
            SetDlgItemTextW(hdlg, 101, L"abc");
            v_abc = GetDlgItemInt(hdlg, 101, &tr_abc, TRUE);
            SetDlgItemTextW(hdlg, 101, L"");
            v_emp = GetDlgItemInt(hdlg, 101, &tr_emp, TRUE);
            SetDlgItemTextW(hdlg, 101, L"99999999999");
            v_ov  = GetDlgItemInt(hdlg, 101, &tr_ov, FALSE);
            CheckRadioButton(hdlg, 102, 103, 103);
            chk1 = IsDlgButtonChecked(hdlg, 102);
            chk2 = IsDlgButtonChecked(hdlg, 103);
            DestroyWindow(hdlg);
        }
        (void)tmpl;
        g_ret = 1; g_err = 0;
        ROW("dlg=%d neg=%d:%d uns=%d:%u abc=%d:%u emp=%d:%u ov=%d:%u rad=%u,%u",
            (int)(hdlg != NULL), tr_neg, (int)v_neg, tr_uns, v_uns,
            tr_abc, v_abc, tr_emp, v_emp, tr_ov, v_ov, chk1, chk2);
    }

    /* S135-WO-45: ComCtl32 SysMonthCal32 range, cursel, first-day-of-week, maxselcount, color */
    if (CASE("S135-WO-45.comctl_monthcal32_cursel_range_fdow_maxsel_color")) {
        INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_DATE_CLASSES };
        HWND hp, hmc;
        SYSTEMTIME st, got, rng[2];
        LRESULT r_sc = -1, r_gc = -1, r_sr = -1, r_gr = -1, r_fd1 = -1, r_fd2 = -1;
        LRESULT r_ms_def = -1, r_ms_set = -1, r_col1 = -1, r_col2 = -1, r_mr = -1;
        RECT mr = {0, 0, 0, 0};

        InitCommonControlsEx(&icc);
        s135_reg_class(L"S135McPar", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S135McPar", L"", WS_OVERLAPPEDWINDOW, 0, 0, 300, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hmc = hp ? CreateWindowExW(0, L"SysMonthCal32", L"", WS_CHILD | MCS_MULTISELECT, 0, 0, 250, 200, hp, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        memset(&st, 0, sizeof st); memset(&got, 0, sizeof got); memset(rng, 0, sizeof rng);
        if (hmc) {
            st.wYear = 2025; st.wMonth = 6; st.wDay = 15;
            r_sc = SendMessageW(hmc, MCM_SETCURSEL, 0, (LPARAM)&st);
            r_gc = SendMessageW(hmc, MCM_GETCURSEL, 0, (LPARAM)&got);
            rng[0].wYear = 2025; rng[0].wMonth = 1; rng[0].wDay = 1;
            rng[1].wYear = 2025; rng[1].wMonth = 12; rng[1].wDay = 31;
            r_sr = SendMessageW(hmc, MCM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)rng);
            r_gr = SendMessageW(hmc, MCM_GETRANGE, 0, (LPARAM)rng);
            r_fd1 = SendMessageW(hmc, MCM_SETFIRSTDAYOFWEEK, 0, 2); /* Wednesday */
            r_fd2 = SendMessageW(hmc, MCM_GETFIRSTDAYOFWEEK, 0, 0);
            r_ms_def = SendMessageW(hmc, MCM_GETMAXSELCOUNT, 0, 0);
            r_ms_set = SendMessageW(hmc, MCM_SETMAXSELCOUNT, 14, 0);
            r_col1 = SendMessageW(hmc, MCM_SETCOLOR, MCSC_BACKGROUND, RGB(10, 20, 30));
            r_col2 = SendMessageW(hmc, MCM_GETCOLOR, MCSC_BACKGROUND, 0);
            r_mr = SendMessageW(hmc, MCM_GETMINREQRECT, 0, (LPARAM)&mr);
            DestroyWindow(hmc);
        }
        if (hp) DestroyWindow(hp);
        g_ret = 1; g_err = 0;
        ROW("sc=%ld gc=%ld:%04u-%02u-%02u rng=%ld,%ld fd=%d,%ld ms=%ld,%ld col=%d,%06lX mr=%ld:%d",
            (long)r_sc, (long)r_gc, got.wYear, got.wMonth, got.wDay,
            (long)r_sr, (long)r_gr, (int)(r_fd1 != -1), (long)(r_fd2 & 0xFFFF),
            (long)r_ms_def, (long)r_ms_set, (int)(r_col1 != -1), (unsigned long)r_col2,
            (long)r_mr, (int)(mr.right > 0 && mr.bottom > 0));
    }

    /* S135-WO-46: ComCtl32 SysTabControl32 insert/cursel/delete/focus/highlight edges */
    if (CASE("S135-WO-46.comctl_tabcontrol32_cursel_delete_focus_highlight")) {
        INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_TAB_CLASSES };
        HWND hp, ht;
        TCITEMW ti;
        LRESULT i0 = -1, i1 = -1, i2 = -1, s0 = -1, s_oob = -1, s_m1 = -1;
        LRESULT d1 = -1, cnt_a = -1, cs_a = -1, hl1 = -1, hl_oob = -1, dal = -1, cnt_z = -1;

        InitCommonControlsEx(&icc);
        s135_reg_class(L"S135TabPar", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S135TabPar", L"", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        ht = hp ? CreateWindowExW(0, L"SysTabControl32", L"", WS_CHILD | WS_VISIBLE, 0, 0, 250, 150, hp, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        if (ht) {
            memset(&ti, 0, sizeof ti); ti.mask = TCIF_TEXT;
            ti.pszText = (LPWSTR)L"T0"; i0 = SendMessageW(ht, TCM_INSERTITEMW, 0, (LPARAM)&ti);
            ti.pszText = (LPWSTR)L"T1"; i1 = SendMessageW(ht, TCM_INSERTITEMW, 99, (LPARAM)&ti); /* clamps to end -> 1 */
            ti.pszText = (LPWSTR)L"T2"; i2 = SendMessageW(ht, TCM_INSERTITEMW, 2, (LPARAM)&ti);
            s0 = SendMessageW(ht, TCM_SETCURSEL, 1, 0);       /* prev = 0 */
            s_oob = SendMessageW(ht, TCM_SETCURSEL, 99, 0);   /* OOB -> -1 */
            s_m1 = SendMessageW(ht, TCM_SETCURSEL, (WPARAM)-1, 0); /* deselect -> prev 1 */
            SendMessageW(ht, TCM_SETCURSEL, 2, 0);
            d1 = SendMessageW(ht, TCM_DELETEITEM, 1, 0);      /* delete before cursel */
            cnt_a = SendMessageW(ht, TCM_GETITEMCOUNT, 0, 0);
            cs_a = SendMessageW(ht, TCM_GETCURSEL, 0, 0);
            hl1 = SendMessageW(ht, TCM_HIGHLIGHTITEM, 0, MAKELPARAM(TRUE, 0));
            hl_oob = SendMessageW(ht, TCM_HIGHLIGHTITEM, 99, MAKELPARAM(TRUE, 0));
            dal = SendMessageW(ht, TCM_DELETEALLITEMS, 0, 0);
            cnt_z = SendMessageW(ht, TCM_GETITEMCOUNT, 0, 0);
            DestroyWindow(ht);
        }
        if (hp) DestroyWindow(hp);
        g_ret = 1; g_err = 0;
        ROW("ins=%ld,%ld,%ld sel=%ld,%ld,%ld del=%ld:cnt=%ld,cs=%ld hl=%ld,%ld all=%ld:%ld",
            (long)i0, (long)i1, (long)i2, (long)s0, (long)s_oob, (long)s_m1,
            (long)d1, (long)cnt_a, (long)cs_a, (long)hl1, (long)hl_oob, (long)dal, (long)cnt_z);
    }

    /* S135-WO-47: ComCtl32 ImageList_Create/Add/Remove(-1)/SetIconSize/Duplicate/GetImageInfo/SetOverlayImage */
    if (CASE("S135-WO-47.comctl_imagelist_add_remove_seticonsize_dup_overlay")) {
        HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
        HIMAGELIST il2 = NULL;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 32, 16); /* 2 images wide! */
        int a1 = -1, c1 = -1, c_dup = -1, cx = 0, cy = 0, c_after_sz = -1, c_after_rm = -1;
        BOOL ginfo = 0, ov_ok = 0, ov_bad = 0, ssz = 0, rm_all = 0;
        IMAGEINFO ii;
        COLORREF bk1 = 0, bk2 = 0;

        memset(&ii, 0, sizeof ii);
        if (il && bm) {
            a1 = ImageList_Add(il, bm, NULL); /* adds 2 images (32/16) -> index 0 */
            c1 = ImageList_GetImageCount(il);
            ginfo = ImageList_GetImageInfo(il, 1, &ii);
            ov_ok  = ImageList_SetOverlayImage(il, 0, 1);
            ov_bad = ImageList_SetOverlayImage(il, 99, 1);
            bk1 = ImageList_SetBkColor(il, RGB(1, 2, 3));
            bk2 = ImageList_GetBkColor(il);
            il2 = ImageList_Duplicate(il);
            if (il2) { c_dup = ImageList_GetImageCount(il2); ImageList_Destroy(il2); }
            ssz = ImageList_SetIconSize(il, 24, 24); /* clears images! */
            ImageList_GetIconSize(il, &cx, &cy);
            c_after_sz = ImageList_GetImageCount(il);
            ImageList_Add(il, bm, NULL);
            rm_all = ImageList_Remove(il, -1); /* removes all */
            c_after_rm = ImageList_GetImageCount(il);
            ImageList_Destroy(il);
        }
        if (bm) DeleteObject(bm);
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("add=%d cnt=%d gi=%d:%ld ov=%d,%d bk=%08lX,%06lX dup=%d ssz=%d:%dx%d,cnt=%d rm=%d:%d",
            a1, c1, ginfo, ii.rcImage.right - ii.rcImage.left, ov_ok, ov_bad,
            (unsigned long)bk1, (unsigned long)bk2, c_dup, ssz, cx, cy, c_after_sz, rm_all, c_after_rm);
    }

    /* S135-WO-48: DWrite IDWriteTextLayout metrics, line metrics, hit-testing, range props */
    if (CASE("S135-WO-48.dwrite_text_layout_metrics_lines_hittest_range")) {
        typedef HRESULT (WINAPI *fn_dcf)(DWORD, REFIID, void **);
        typedef struct { UINT32 startPosition; UINT32 length; } DW_RANGE;
        typedef struct {
            float left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight;
            UINT32 maxBidiReorderingDepth, lineCount;
        } DW_METRICS;
        typedef struct {
            UINT32 length, trailingWhitespaceLength, newlineLength;
            float height, baseline;
            BOOL isTrimmed;
        } DW_LINE;
        typedef struct {
            UINT32 textPosition, length;
            float left, top, width, height;
            UINT32 bidiLevel;
            BOOL isText, isTrimmed;
        } DW_HTM;
        static const GUID iid_fac = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        fn_dcf p_dcf = hdw ? (fn_dcf)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *fmt = NULL, *lay = NULL;
        HRESULT hf = -1, htf = -1, hl = -1, hm = -1, hlm = -1, hsw = -1, hgw = -1, hht = -1, hhp = -1;
        DW_METRICS met;
        DW_LINE lm[4];
        DW_HTM htm;
        UINT32 lc = 0, got_w = 0;
        BOOL is_tr = 0, is_in = 0;
        float px = -1, py = -1, mw = -1;
        memset(&met, 0, sizeof met); memset(lm, 0, sizeof lm); memset(&htm, 0, sizeof htm);

        if (p_dcf) {
            hf = p_dcf(0 /* DWRITE_FACTORY_TYPE_SHARED */, &iid_fac, &fac);
            if (SUCCEEDED(hf) && fac) {
                typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, LPCWSTR, void *, UINT32, UINT32, UINT32, float, LPCWSTR, void **);
                typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, LPCWSTR, UINT32, void *, float, float, void **);
                htf = ((fn_ctf)vtbl_of(fac)[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
                if (SUCCEEDED(htf) && fmt) {
                    hl = ((fn_ctl)vtbl_of(fac)[18])(fac, L"Hello\nWorld", 11, fmt, 400.0f, 200.0f, &lay);
                    if (SUCCEEDED(hl) && lay) {
                        typedef HRESULT (STDMETHODCALLTYPE *fn_gm)(void *, DW_METRICS *);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_glm)(void *, DW_LINE *, UINT32, UINT32 *);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_sfw)(void *, UINT32, DW_RANGE);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_gfw)(void *, UINT32, UINT32 *, DW_RANGE *);
                        typedef float   (STDMETHODCALLTYPE *fn_gmw)(void *);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_htp)(void *, float, float, BOOL *, BOOL *, DW_HTM *);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_htpos)(void *, UINT32, BOOL, float *, float *, DW_HTM *);
                        DW_RANGE rng = { 0, 5 }, out_r = { 0, 0 };
                        hm  = ((fn_gm)vtbl_of(lay)[60])(lay, &met);
                        hlm = ((fn_glm)vtbl_of(lay)[59])(lay, lm, 4, &lc);
                        hsw = ((fn_sfw)vtbl_of(lay)[32])(lay, 700, rng);
                        hgw = ((fn_gfw)vtbl_of(lay)[47])(lay, 2, &got_w, &out_r);
                        mw  = ((fn_gmw)vtbl_of(lay)[42])(lay);
                        hht = ((fn_htp)vtbl_of(lay)[64])(lay, -5.0f, 2.0f, &is_tr, &is_in, &htm);
                        hhp = ((fn_htpos)vtbl_of(lay)[65])(lay, 0, FALSE, &px, &py, &htm);
                        com_rel(lay);
                    }
                    com_rel(fmt);
                }
                com_rel(fac);
            }
        }
        if (hdw) FreeLibrary(hdw);
        g_ret = 1; g_err = 0;
        ROW("hl=%08lX met=%08lX:lc=%u,w=%d,h=%d lm=%08lX:%u:%u,%u w=%08lX,%08lX:%u mw=%.0f htp=%08lX:in=%d,pos=%u hpos=%08lX:%d",
            (unsigned long)hl, (unsigned long)hm, met.lineCount, (int)(met.width > 0), (int)(met.height > 0),
            (unsigned long)hlm, lc, lm[0].length, lm[1].length,
            (unsigned long)hsw, (unsigned long)hgw, got_w, mw,
            (unsigned long)hht, is_in, htm.textPosition, (unsigned long)hhp, (int)(px >= 0.0f && py >= 0.0f));
    }

    /* S135-WO-49: DWrite CreateRenderingParams / CreateCustomRenderingParams invalid gamma + GdiInterop */
    if (CASE("S135-WO-49.dwrite_rendering_params_and_gdi_interop_logfont")) {
        typedef HRESULT (WINAPI *fn_dcf)(DWORD, REFIID, void **);
        static const GUID iid_fac = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        fn_dcf p_dcf = hdw ? (fn_dcf)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *rp = NULL, *rp2 = NULL, *gi = NULL, *fnt = NULL;
        HRESULT hrp = -1, hbadg = -1, hokc = -1, hgi = -1, hcf = -1, hcv = -1;
        float gam = 0, ec = -1, ct = -1;
        BOOL is_sys = 0;

        if (p_dcf && SUCCEEDED(p_dcf(0, &iid_fac, &fac)) && fac) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_crp)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *fn_ccrp)(void *, float, float, float, UINT32, UINT32, void **);
            typedef float   (STDMETHODCALLTYPE *fn_gf)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_ggi)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *fn_cfl)(void *, const LOGFONTW *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, void *, LOGFONTW *, BOOL *);
            hrp = ((fn_crp)vtbl_of(fac)[10])(fac, &rp);
            if (SUCCEEDED(hrp) && rp) {
                gam = ((fn_gf)vtbl_of(rp)[3])(rp);
                com_rel(rp);
            }
            hbadg = ((fn_ccrp)vtbl_of(fac)[12])(fac, 0.0f, 0.5f, 0.5f, 1, 0, &rp2); /* gamma=0 -> E_INVALIDARG */
            if (rp2) { com_rel(rp2); rp2 = NULL; }
            hokc  = ((fn_ccrp)vtbl_of(fac)[12])(fac, 2.2f, 0.5f, 1.0f, 1, 0, &rp2);
            if (SUCCEEDED(hokc) && rp2) {
                ec = ((fn_gf)vtbl_of(rp2)[4])(rp2);
                ct = ((fn_gf)vtbl_of(rp2)[5])(rp2);
                com_rel(rp2);
            }
            hgi = ((fn_ggi)vtbl_of(fac)[17])(fac, &gi);
            if (SUCCEEDED(hgi) && gi) {
                LOGFONTW lf, lf2;
                memset(&lf, 0, sizeof lf); memset(&lf2, 0, sizeof lf2);
                lf.lfHeight = -16; lf.lfWeight = 400; wcscpy(lf.lfFaceName, L"Arial");
                hcf = ((fn_cfl)vtbl_of(gi)[3])(gi, &lf, &fnt);
                if (SUCCEEDED(hcf) && fnt) {
                    hcv = ((fn_ctl)vtbl_of(gi)[4])(gi, fnt, &lf2, &is_sys);
                    com_rel(fnt);
                }
                com_rel(gi);
            }
            com_rel(fac);
        }
        if (hdw) FreeLibrary(hdw);
        g_ret = 1; g_err = 0;
        ROW("rp=%08lX:g=%d badg=%08lX okc=%08lX:%.1f,%.1f gi=%08lX cf=%08lX cv=%08lX:sys=%d",
            (unsigned long)hrp, (int)(gam > 0.5f && gam < 5.0f),
            (unsigned long)hbadg, (unsigned long)hokc, ec, ct,
            (unsigned long)hgi, (unsigned long)hcf, (unsigned long)hcv, is_sys);
    }

    /* S135-WO-50: UxTheme OpenThemeData / CloseThemeData / SetWindowTheme / GetWindowTheme / IsThemePartDefined */
    if (CASE("S135-WO-50.uxtheme_open_close_window_theme_and_invalid")) {
        typedef HANDLE (WINAPI *fn_otd)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *fn_ctd)(HANDLE);
        typedef HRESULT (WINAPI *fn_swt)(HWND, LPCWSTR, LPCWSTR);
        typedef HANDLE (WINAPI *fn_gwt)(HWND);
        typedef BOOL (WINAPI *fn_ipd)(HANDLE, int, int);
        typedef HRESULT (WINAPI *fn_gtc)(HANDLE, int, int, int, COLORREF *);
        HMODULE hux = LoadLibraryW(L"uxtheme.dll");
        fn_otd p_otd = hux ? (fn_otd)GET(hux, "OpenThemeData") : NULL;
        fn_ctd p_ctd = hux ? (fn_ctd)GET(hux, "CloseThemeData") : NULL;
        fn_swt p_swt = hux ? (fn_swt)GET(hux, "SetWindowTheme") : NULL;
        fn_gwt p_gwt = hux ? (fn_gwt)GET(hux, "GetWindowTheme") : NULL;
        fn_ipd p_ipd = hux ? (fn_ipd)GET(hux, "IsThemePartDefined") : NULL;
        fn_gtc p_gtc = hux ? (fn_gtc)GET(hux, "GetThemeColor") : NULL;
        HWND h;
        HANDLE ht_bad = NULL, ht_null = NULL, gwt_off = NULL;
        HRESULT hc_null = -1, hswt = -1, hgtc_null = -1;
        BOOL ipd_null = -1;
        COLORREF cr = 0;

        s135_reg_class(L"S135UxCls", 0, 0, NULL);
        h = CreateWindowExW(0, L"S135UxCls", L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (p_otd && p_ctd && p_swt && p_gwt && p_ipd && p_gtc && h) {
            ht_bad  = p_otd(h, L"S135_NO_SUCH_THEME_CLASS_XYZ");
            ht_null = p_otd(h, NULL);
            hc_null = p_ctd(NULL);
            ipd_null = p_ipd(NULL, 1, 1);
            hgtc_null = p_gtc(NULL, 1, 1, 3803, &cr);
            hswt = p_swt(h, L"", L""); /* disable theme on window */
            gwt_off = p_gwt(h);
        }
        if (ht_bad && p_ctd) p_ctd(ht_bad);
        if (h) DestroyWindow(h);
        if (hux) FreeLibrary(hux);
        g_ret = 1; g_err = 0;
        ROW("bad=%d null=%d clnull=%08lX ipd0=%d gtc0=%08lX swt=%08lX gwtoff=%d",
            (int)(ht_bad != NULL), (int)(ht_null != NULL), (unsigned long)hc_null,
            ipd_null, (unsigned long)hgtc_null, (unsigned long)hswt, (int)(gwt_off != NULL));
    }

    /* S135-WO-51: Usp10 Uniscribe ScriptItemize / ScriptBreak / ScriptIsComplex / ScriptGetProperties */
    if (CASE("S135-WO-51.usp10_script_itemize_break_iscomplex_props")) {
        typedef struct { WORD uBidiLevel; WORD fFlags; } S135_STATE;
        typedef struct { WORD eScript; WORD fFlags; S135_STATE s; } S135_ANALYSIS;
        typedef struct { int iCharPos; S135_ANALYSIS a; } S135_ITEM;
        typedef HRESULT (WINAPI *fn_si)(const WCHAR *, int, int, const void *, const void *, S135_ITEM *, int *);
        typedef HRESULT (WINAPI *fn_sb)(const WCHAR *, int, const S135_ANALYSIS *, BYTE *);
        typedef HRESULT (WINAPI *fn_ic)(const WCHAR *, int, DWORD);
        typedef HRESULT (WINAPI *fn_gp)(const void ***, int *);
        HMODULE husp = LoadLibraryW(L"usp10.dll");
        fn_si p_si = husp ? (fn_si)GET(husp, "ScriptItemize") : NULL;
        fn_sb p_sb = husp ? (fn_sb)GET(husp, "ScriptBreak") : NULL;
        fn_ic p_ic = husp ? (fn_ic)GET(husp, "ScriptIsComplex") : NULL;
        fn_gp p_gp = husp ? (fn_gp)GET(husp, "ScriptGetProperties") : NULL;
        S135_ITEM items[16];
        BYTE logattr[16];
        int ni = 0, ni_sm = 0, nprops = 0;
        const void **props = NULL;
        HRESULT h_ok = -1, h_sm = -1, h_zero = -1, h_brk = -1, h_ic_lat = -1, h_ic_ar = -1, h_gp = -1;
        static const WCHAR ar_str[4] = { 0x0627, 0x0644, 0x0639, 0 };

        memset(items, 0, sizeof items); memset(logattr, 0, sizeof logattr);
        if (p_si && p_sb && p_ic && p_gp) {
            h_ok   = p_si(L"Hello World", 11, 16, NULL, NULL, items, &ni);
            h_sm   = p_si(L"Hello World", 11, 1, NULL, NULL, items, &ni_sm); /* cMaxItems=1 -> E_OUTOFMEMORY */
            h_zero = p_si(L"Hello", 0, 16, NULL, NULL, items, &ni_sm);       /* cInChars=0 -> E_INVALIDARG */
            if (SUCCEEDED(h_ok) && ni > 0)
                h_brk = p_sb(L"Hello World", 11, &items[0].a, logattr);
            h_ic_lat = p_ic(L"Hello", 5, 1 /* SIC_COMPLEX */);
            h_ic_ar  = p_ic(ar_str, 3, 1 /* SIC_COMPLEX */);
            h_gp = p_gp(&props, &nprops);
        }
        if (husp) FreeLibrary(husp);
        g_ret = 1; g_err = 0;
        ROW("si=%08lX:%d,end=%d sm=%08lX z=%08lX brk=%08lX:ws=%d ic=%08lX,%08lX gp=%08lX:%d",
            (unsigned long)h_ok, (int)(ni >= 1), ni >= 1 ? items[ni].iCharPos : -1,
            (unsigned long)h_sm, (unsigned long)h_zero, (unsigned long)h_brk,
            (int)((logattr[5] & 2) != 0),
            (unsigned long)h_ic_lat, (unsigned long)h_ic_ar,
            (unsigned long)h_gp, (int)(nprops > 40));
    }
}

/* =========================================================================
 * Group 5: s135_com_shell_propsys (S135-WO-52..67)
 * ========================================================================= */
static void grp_s135_com_shell_propsys(int arg)
{
    HMODULE hps = LoadLibraryW(L"propsys.dll");
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S135-WO-52: CreateStreamOnHGlobal / GetHGlobalFromStream seek past EOF, negative seek, CopyTo, non-HGlobal */
    if (CASE("S135-WO-52.ole32_hglobal_stream_seek_copyto_and_nonhglobal")) {
        typedef IStream *(WINAPI *fn_ms)(const BYTE *, UINT);
        fn_ms p_ms = hshl ? (fn_ms)GET(hshl, "SHCreateMemStream") : NULL;
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 0), hg_out = NULL, hg_bad = NULL;
        IStream *st = NULL, *st2 = NULL, *mst = NULL;
        HRESULT h_cr = -1, h_wr = -1, h_spast = -1, h_sneg = -1, h_cp = -1, h_stat = -1, h_get = -1, h_bad = -1;
        LARGE_INTEGER li;
        ULARGE_INTEGER pos = {0}, rd = {0}, wr = {0};
        STATSTG ss;
        ULONG nw = 0;
        memset(&ss, 0, sizeof ss);

        h_cr = CreateStreamOnHGlobal(hg, FALSE, &st);
        if (SUCCEEDED(h_cr) && st) {
            h_wr = st->lpVtbl->Write(st, "HELLO", 5, &nw);
            li.QuadPart = 20; h_spast = IStream_Seek(st, li, STREAM_SEEK_SET, &pos);
            li.QuadPart = -5; h_sneg  = IStream_Seek(st, li, STREAM_SEEK_SET, &pos);
            h_stat = IStream_Stat(st, &ss, STATFLAG_NONAME);
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st2)) && st2) {
                ULARGE_INTEGER cb; cb.QuadPart = 3;
                li.QuadPart = 1; IStream_Seek(st, li, STREAM_SEEK_SET, NULL);
                h_cp = IStream_CopyTo(st, st2, cb, &rd, &wr);
                IStream_Release(st2);
            }
            h_get = GetHGlobalFromStream(st, &hg_out);
            IStream_Release(st);
        }
        if (hg) GlobalFree(hg);
        if (p_ms) {
            mst = p_ms((const BYTE *)"abc", 3);
            if (mst) {
                h_bad = GetHGlobalFromStream(mst, &hg_bad);
                IStream_Release(mst);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX wr=%08lX:%lu sp=%08lX sn=%08lX stat=%08lX:%llu,nm=%d cp=%08lX:%llu,%llu get=%08lX:%d bad=%08lX",
            (unsigned long)h_cr, (unsigned long)h_wr, (unsigned long)nw,
            (unsigned long)h_spast, (unsigned long)h_sneg,
            (unsigned long)h_stat, (unsigned long long)ss.cbSize.QuadPart, (int)(ss.pwcsName == NULL),
            (unsigned long)h_cp, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart,
            (unsigned long)h_get, (int)(hg_out == hg), (unsigned long)h_bad);
    }

    /* S135-WO-53: CreateBindCtx(reserved!=0) + AntiMoniker ComposeWith + GenericComposite Enum */
    if (CASE("S135-WO-53.ole32_bindctx_antimoniker_compose_and_composite_enum")) {
        IBindCtx *bc = NULL, *bc_bad = NULL;
        IMoniker *fm = NULL, *am = NULL, *comp = NULL, *im1 = NULL, *gc = NULL;
        IEnumMoniker *em = NULL;
        HRESULT h_bc_bad, h_opts_bad = -1, h_comp = -1, h_gc = -1, h_en = -1;
        char dn_comp[48] = "-";
        ULONG en_cnt = 0;

        h_bc_bad = CreateBindCtx(1, &bc_bad); /* reserved != 0 -> E_INVALIDARG */
        if (bc_bad) IBindCtx_Release(bc_bad);
        if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
            BIND_OPTS bo; memset(&bo, 0, sizeof bo); bo.cbStruct = 4; /* wrong cbStruct */
            h_opts_bad = IBindCtx_SetBindOptions(bc, &bo);
            if (SUCCEEDED(CreateFileMoniker(L"C:\\alpha\\beta", &fm)) && SUCCEEDED(CreateAntiMoniker(&am))) {
                h_comp = IMoniker_ComposeWith(fm, am, FALSE, &comp);
                if (SUCCEEDED(h_comp) && comp) {
                    LPOLESTR s = NULL;
                    if (SUCCEEDED(IMoniker_GetDisplayName(comp, bc, NULL, &s)) && s) {
                        w2a(s, dn_comp, sizeof dn_comp);
                        CoTaskMemFree(s);
                    }
                    IMoniker_Release(comp);
                }
            }
            if (fm && SUCCEEDED(CreateItemMoniker(L"!", L"Item1", &im1))) {
                h_gc = CreateGenericComposite(fm, im1, &gc);
                if (SUCCEEDED(h_gc) && gc) {
                    h_en = IMoniker_Enum(gc, TRUE, &em);
                    if (SUCCEEDED(h_en) && em) {
                        IMoniker *cur = NULL; ULONG got = 0;
                        while (IEnumMoniker_Next(em, 1, &cur, &got) == S_OK && cur) {
                            en_cnt++;
                            IMoniker_Release(cur);
                        }
                        IEnumMoniker_Release(em);
                    }
                    IMoniker_Release(gc);
                }
                IMoniker_Release(im1);
            }
            if (am) IMoniker_Release(am);
            if (fm) IMoniker_Release(fm);
            IBindCtx_Release(bc);
        }
        g_ret = 1; g_err = 0;
        ROW("bcbad=%08lX obad=%08lX anti=%08lX[%s] gc=%08lX en=%08lX:%lu",
            (unsigned long)h_bc_bad, (unsigned long)h_opts_bad,
            (unsigned long)h_comp, dn_comp,
            (unsigned long)h_gc, (unsigned long)h_en, (unsigned long)en_cnt);
    }

    /* S135-WO-54: Ole32 IPropertySetStorage / IPropertyStorage ReadMultiple mixed & all-missing S_FALSE */
    if (CASE("S135-WO-54.ole32_propertystorage_write_read_missing_delete")) {
        static const GUID fmt_sum = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };
        static const GUID iid_pss = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        IPropertySetStorage *pss = NULL;
        IPropertyStorage *ps = NULL;
        HRESULT h_cr = -1, h_wr = -1, h_rd1 = -1, h_rd2 = -1, h_del = -1, h_rd3 = -1;
        LONG got_i4 = -1;
        VARTYPE vt_mis = 999;

        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
            if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                if (SUCCEEDED(IStorage_QueryInterface(stg, &iid_pss, (void **)&pss)) && pss) {
                    h_cr = IPropertySetStorage_Create(pss, &fmt_sum, NULL, 0, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
                    if (SUCCEEDED(h_cr) && ps) {
                        PROPSPEC sp[2];
                        PROPVARIANT pv[2], out[2];
                        memset(sp, 0, sizeof sp); memset(pv, 0, sizeof pv); memset(out, 0, sizeof out);
                        sp[0].ulKind = PRSPEC_PROPID; sp[0].propid = 14; /* PIDSI_PAGECOUNT */
                        pv[0].vt = VT_I4; pv[0].lVal = 42;
                        h_wr = IPropertyStorage_WriteMultiple(ps, 1, sp, pv, 2);

                        /* Read existing (14) + missing (15) -> S_OK, out[1].vt == VT_EMPTY */
                        sp[1].ulKind = PRSPEC_PROPID; sp[1].propid = 15;
                        h_rd1 = IPropertyStorage_ReadMultiple(ps, 2, sp, out);
                        if (SUCCEEDED(h_rd1)) {
                            got_i4 = (out[0].vt == VT_I4) ? out[0].lVal : -2;
                            vt_mis = out[1].vt;
                        }
                        FreePropVariantArray(2, out);

                        /* Read ONLY missing (15) -> S_FALSE (1)! */
                        memset(out, 0, sizeof out);
                        h_rd2 = IPropertyStorage_ReadMultiple(ps, 1, &sp[1], out);
                        FreePropVariantArray(1, out);

                        /* Delete (14) then read (14) -> S_FALSE */
                        h_del = IPropertyStorage_DeleteMultiple(ps, 1, &sp[0]);
                        memset(out, 0, sizeof out);
                        h_rd3 = IPropertyStorage_ReadMultiple(ps, 1, &sp[0], out);
                        FreePropVariantArray(1, out);
                        IPropertyStorage_Release(ps);
                    }
                    IPropertySetStorage_Release(pss);
                }
                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX wr=%08lX rd1=%08lX:%ld,vt=%u rd2=%08lX del=%08lX rd3=%08lX",
            (unsigned long)h_cr, (unsigned long)h_wr, (unsigned long)h_rd1,
            (long)got_i4, (unsigned)vt_mis, (unsigned long)h_rd2,
            (unsigned long)h_del, (unsigned long)h_rd3);
    }

    /* S135-WO-55: OleAut32 SafeArrayCreateVectorEx / GetVartype / CopyData mismatch / AllocDescriptorEx */
    if (CASE("S135-WO-55.oleaut_safearray_vector_ex_vartype_copydata_edges")) {
        SAFEARRAY *sa1 = SafeArrayCreateVectorEx(VT_I4, -5, 4, NULL);
        SAFEARRAY *sa2 = SafeArrayCreateVectorEx(VT_I4, -5, 4, NULL);
        SAFEARRAY *sa3 = SafeArrayCreateVectorEx(VT_I4, 0, 3, NULL);
        VARTYPE vt = 0;
        LONG idx = -3, val_in = 777, val_out = 0;
        HRESULT h_vt = -1, h_put = -1, h_cp_ok = -1, h_get = -1, h_cp_bad = -1, h_desc = -1;
        SAFEARRAY *sad = NULL;

        if (sa1 && sa2 && sa3) {
            h_vt = SafeArrayGetVartype(sa1, &vt);
            h_put = SafeArrayPutElement(sa1, &idx, &val_in);
            h_cp_ok = SafeArrayCopyData(sa1, sa2);
            h_get = SafeArrayGetElement(sa2, &idx, &val_out);
            h_cp_bad = SafeArrayCopyData(sa1, sa3); /* size mismatch -> E_INVALIDARG */
        }
        h_desc = SafeArrayAllocDescriptorEx(VT_BSTR, 2, &sad);
        if (sad) SafeArrayDestroyDescriptor(sad);
        if (sa1) SafeArrayDestroy(sa1);
        if (sa2) SafeArrayDestroy(sa2);
        if (sa3) SafeArrayDestroy(sa3);
        g_ret = 1; g_err = 0;
        ROW("vt=%08lX:%u put=%08lX cp=%08lX get=%08lX:%ld bad=%08lX desc=%08lX",
            (unsigned long)h_vt, (unsigned)vt, (unsigned long)h_put, (unsigned long)h_cp_ok,
            (unsigned long)h_get, (long)val_out, (unsigned long)h_cp_bad, (unsigned long)h_desc);
    }

    /* S135-WO-56: OleAut32 VarDec* scale preservation, banker's rounding, Fix vs Int, div-by-zero */
    if (CASE("S135-WO-56.oleaut_vardec_scale_bankers_round_fix_int_div0")) {
        DECIMAL d1, d2, dsum, dmul, dzero, dq, dr1, dr2, dfix, dint, dneg;
        BSTR bs_sum = NULL, bs_mul = NULL, bs_r1 = NULL, bs_r2 = NULL, bs_fix = NULL, bs_int = NULL;
        char s_sum[32] = "-", s_mul[32] = "-", s_r1[16] = "-", s_r2[16] = "-", s_fix[16] = "-", s_int[16] = "-";
        HRESULT h_div0 = -1;

        VarDecFromStr(L"1.20", 0x0409, 0, &d1);
        VarDecFromStr(L"2.30", 0x0409, 0, &d2);
        VarDecAdd(&d1, &d2, &dsum);
        if (SUCCEEDED(VarBstrFromDec(&dsum, 0x0409, 0, &bs_sum)) && bs_sum) { w2a(bs_sum, s_sum, sizeof s_sum); SysFreeString(bs_sum); }

        VarDecFromStr(L"1.5", 0x0409, 0, &d1);
        VarDecFromStr(L"2.00", 0x0409, 0, &d2);
        VarDecMul(&d1, &d2, &dmul);
        if (SUCCEEDED(VarBstrFromDec(&dmul, 0x0409, 0, &bs_mul)) && bs_mul) { w2a(bs_mul, s_mul, sizeof s_mul); SysFreeString(bs_mul); }

        VarDecFromI4(0, &dzero);
        h_div0 = VarDecDiv(&d1, &dzero, &dq);

        VarDecFromStr(L"2.5", 0x0409, 0, &d1); VarDecRound(&d1, 0, &dr1);
        VarDecFromStr(L"3.5", 0x0409, 0, &d2); VarDecRound(&d2, 0, &dr2);
        if (SUCCEEDED(VarBstrFromDec(&dr1, 0x0409, 0, &bs_r1)) && bs_r1) { w2a(bs_r1, s_r1, sizeof s_r1); SysFreeString(bs_r1); }
        if (SUCCEEDED(VarBstrFromDec(&dr2, 0x0409, 0, &bs_r2)) && bs_r2) { w2a(bs_r2, s_r2, sizeof s_r2); SysFreeString(bs_r2); }

        VarDecFromStr(L"-2.7", 0x0409, 0, &dneg);
        VarDecFix(&dneg, &dfix);
        VarDecInt(&dneg, &dint);
        if (SUCCEEDED(VarBstrFromDec(&dfix, 0x0409, 0, &bs_fix)) && bs_fix) { w2a(bs_fix, s_fix, sizeof s_fix); SysFreeString(bs_fix); }
        if (SUCCEEDED(VarBstrFromDec(&dint, 0x0409, 0, &bs_int)) && bs_int) { w2a(bs_int, s_int, sizeof s_int); SysFreeString(bs_int); }

        g_ret = 1; g_err = 0;
        ROW("sum=%s(sc=%u) mul=%s(sc=%u) div0=%08lX rnd=%s,%s fix=%s int=%s",
            s_sum, (unsigned)dsum.scale, s_mul, (unsigned)dmul.scale,
            (unsigned long)h_div0, s_r1, s_r2, s_fix, s_int);
    }

    /* S135-WO-57: OleAut32 VarCy* (Currency) Fix/Int/Round/Overflow + DosDateTimeToVariantTime */
    if (CASE("S135-WO-57.oleaut_varcy_ops_and_dosdatetime_varianttime")) {
        CY c1, c2, csum, cmul, cfix, cint, cr1, cr2;
        HRESULT h_ov = -1, h_cmp = -1;
        WORD dos_d = 0, dos_t = 0;
        double vt = 0.0;
        INT r_d2v = 0, r_v2d = 0;

        VarCyFromStr(L"-1.9", 0x0409, 0, &c1);
        VarCyFix(c1, &cfix);
        VarCyInt(c1, &cint);
        VarCyFromStr(L"2.5", 0x0409, 0, &c1); VarCyRound(c1, 0, &cr1);
        VarCyFromStr(L"3.5", 0x0409, 0, &c2); VarCyRound(c2, 0, &cr2);
        h_cmp = VarCyCmp(c1, c2);
        VarCyAdd(c1, c2, &csum);
        c1.int64 = 9000000000000000000LL;
        h_ov = VarCyMulI4(c1, 10, &cmul); /* DISP_E_OVERFLOW */

        /* 2025-03-15 14:30:20 -> DOS date=(45<<9)|(3<<5)|15 = 0x5A6F, time=(14<<11)|(30<<5)|10 = 0x73CA */
        r_d2v = DosDateTimeToVariantTime(0x5A6F, 0x73CA, &vt);
        r_v2d = VariantTimeToDosDateTime(vt, &dos_d, &dos_t);

        g_ret = 1; g_err = 0;
        ROW("fix=%lld int=%lld rnd=%lld,%lld cmp=%ld sum=%lld ov=%08lX dos=%d,%d:%04X,%04X",
            (long long)cfix.int64, (long long)cint.int64,
            (long long)cr1.int64, (long long)cr2.int64,
            (long)h_cmp, (long long)csum.int64, (unsigned long)h_ov,
            r_d2v, r_v2d, (unsigned)dos_d, (unsigned)dos_t);
    }

    /* S135-WO-58: PropSys PropVariantCompareEx + InitPropVariantFromStringAsVector */
    if (CASE("S135-WO-58.propsys_propvariant_compare_ex_and_string_vector")) {
        typedef int (WINAPI *fn_pvc)(const PROPVARIANT *, const PROPVARIANT *, int, int);
        typedef HRESULT (WINAPI *fn_initv)(LPCWSTR, PROPVARIANT *);
        fn_pvc   p_pvc   = hps ? (fn_pvc)GET(hps, "PropVariantCompareEx") : NULL;
        fn_initv p_initv = hps ? (fn_initv)GET(hps, "InitPropVariantFromStringAsVector") : NULL;
        PROPVARIANT a, b, v1, v2;
        int c_emp1 = -9, c_emp2 = -9, c_str1 = -9, c_str2 = -9;
        HRESULT h_v1 = -1, h_v2 = -1;
        VARTYPE vt1 = 0, vt2 = 0;
        ULONG cnt1 = 0, cnt2 = 0;
        char e0[16] = "-", e2[16] = "-";

        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
        memset(&v1, 0, sizeof v1); memset(&v2, 0, sizeof v2);
        if (p_pvc) {
            a.vt = VT_EMPTY; b.vt = VT_I4; b.lVal = 1;
            c_emp1 = p_pvc(&a, &b, 0, 0); /* empty < 1 -> -1 */
            c_emp2 = p_pvc(&a, &b, 0, 1 /* PVCF_TREATEMPTYASGREATERTHAN */); /* empty > 1 -> +1 */
            a.vt = VT_LPWSTR; a.pwszVal = (LPWSTR)L"item2";
            b.vt = VT_LPWSTR; b.pwszVal = (LPWSTR)L"item10";
            c_str1 = p_pvc(&a, &b, 0, 2 /* PVCF_USESTRCMP */);        /* "item2" > "item10" -> +1 */
            c_str2 = p_pvc(&a, &b, 0, 8 /* PVCF_USESTRCMPLOGICAL */); /* 2 < 10 -> -1 */
        }
        if (p_initv) {
            h_v1 = p_initv(L"alpha; beta; gamma", &v1);
            vt1 = v1.vt;
            if (vt1 == (VT_VECTOR | VT_LPWSTR)) {
                cnt1 = v1.calpwstr.cElems;
                if (cnt1 >= 1) w2a(v1.calpwstr.pElems[0], e0, sizeof e0);
                if (cnt1 >= 3) w2a(v1.calpwstr.pElems[2], e2, sizeof e2);
            }
            PropVariantClear(&v1);
            h_v2 = p_initv(L"", &v2);
            vt2 = v2.vt;
            if (vt2 == (VT_VECTOR | VT_LPWSTR)) cnt2 = v2.calpwstr.cElems;
            PropVariantClear(&v2);
        }
        g_ret = 1; g_err = 0;
        ROW("cmp=emp:%d,%d,str:%d,%d vec1=%08lX:%04X:%lu[%s|%s] vec2=%08lX:%04X:%lu",
            c_emp1, c_emp2, c_str1, c_str2,
            (unsigned long)h_v1, (unsigned)vt1, (unsigned long)cnt1, e0, e2,
            (unsigned long)h_v2, (unsigned)vt2, (unsigned long)cnt2);
    }

    /* S135-WO-59: PropSys PSCreateMemoryPropertyStore + PSFormatForDisplay + PSStringFromPropertyKey */
    if (CASE("S135-WO-59.propsys_memory_propstore_format_and_key_string")) {
        typedef struct { GUID fmtid; DWORD pid; } S135_PK;
        typedef HRESULT (WINAPI *fn_cmps)(REFIID, void **);
        typedef HRESULT (WINAPI *fn_pk2s)(const S135_PK *, LPWSTR, UINT);
        typedef HRESULT (WINAPI *fn_s2pk)(LPCWSTR, S135_PK *);
        typedef HRESULT (WINAPI *fn_n2pk)(LPCWSTR, S135_PK *);
        typedef HRESULT (WINAPI *fn_fmt)(const S135_PK *, const PROPVARIANT *, DWORD, LPWSTR, DWORD);
        static const GUID iid_ps = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
        fn_cmps p_cmps = hps ? (fn_cmps)GET(hps, "PSCreateMemoryPropertyStore") : NULL;
        fn_pk2s p_pk2s = hps ? (fn_pk2s)GET(hps, "PSStringFromPropertyKey") : NULL;
        fn_s2pk p_s2pk = hps ? (fn_s2pk)GET(hps, "PSPropertyKeyFromString") : NULL;
        fn_n2pk p_n2pk = hps ? (fn_n2pk)GET(hps, "PSGetPropertyKeyFromName") : NULL;
        fn_fmt  p_fmt  = hps ? (fn_fmt)GET(hps, "PSFormatForDisplay") : NULL;

        S135_PK pk, pk2, pk_bad;
        memset(&pk, 0, sizeof pk); memset(&pk2, 0, sizeof pk2); memset(&pk_bad, 0, sizeof pk_bad);
        HRESULT h_n1 = -1, h_nbad = -1, h_p2s = -1, h_s2p = -1, h_fmt = -1;
        HRESULT h_ps = -1, h_sv = -1, h_gv = -1, h_cm = -1;
        DWORD cnt = 0;
        WCHAR pks[64] = {0}, fbuf[64] = {0};
        char fa[64] = "-", gva[32] = "-";
        int eq_pk = 0;

        if (p_n2pk && p_pk2s && p_s2pk) {
            h_n1 = p_n2pk(L"System.Title", &pk);
            h_nbad = p_n2pk(L"System.NoSuchPropS135", &pk_bad);
            if (SUCCEEDED(h_n1)) {
                h_p2s = p_pk2s(&pk, pks, 64);
                h_s2p = p_s2pk(pks, &pk2);
                eq_pk = (memcmp(&pk, &pk2, sizeof pk) == 0);
            }
        }
        if (p_fmt && SUCCEEDED(h_n1)) {
            PROPVARIANT pv; memset(&pv, 0, sizeof pv);
            pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)L"MyTitle";
            h_fmt = p_fmt(&pk, &pv, 0, fbuf, 64);
            w2a(fbuf, fa, sizeof fa);
        }
        if (p_cmps && SUCCEEDED(h_n1)) {
            void *store = NULL;
            h_ps = p_cmps(&iid_ps, &store);
            if (SUCCEEDED(h_ps) && store) {
                typedef HRESULT (STDMETHODCALLTYPE *fn_gc)(void *, DWORD *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_gv)(void *, const S135_PK *, PROPVARIANT *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_sv)(void *, const S135_PK *, const PROPVARIANT *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_cm)(void *);
                PROPVARIANT pv, out; memset(&pv, 0, sizeof pv); memset(&out, 0, sizeof out);
                pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)L"Stored";
                h_sv = ((fn_sv)vtbl_of(store)[6])(store, &pk, &pv);
                ((fn_gc)vtbl_of(store)[3])(store, &cnt);
                h_gv = ((fn_gv)vtbl_of(store)[5])(store, &pk, &out);
                if (SUCCEEDED(h_gv) && out.vt == VT_LPWSTR) w2a(out.pwszVal, gva, sizeof gva);
                PropVariantClear(&out);
                h_cm = ((fn_cm)vtbl_of(store)[7])(store);
                com_rel(store);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("name=%08lX,bad=%08lX rt=%08lX,%08lX:%d fmt=%08lX[%s] ps=%08lX:%08lX,cnt=%lu,%08lX[%s],cm=%08lX",
            (unsigned long)h_n1, (unsigned long)h_nbad, (unsigned long)h_p2s, (unsigned long)h_s2p, eq_pk,
            (unsigned long)h_fmt, fa, (unsigned long)h_ps, (unsigned long)h_sv, (unsigned long)cnt,
            (unsigned long)h_gv, gva, (unsigned long)h_cm);
    }

    /* S135-WO-60: Shell32 SHParseDisplayName / ILCreateFromPathW / SHGetNameFromIDList / SHCreateItemFromParsingName */
    if (CASE("S135-WO-60.shell32_parse_display_name_ilcreate_and_shellitem")) {
        typedef HRESULT (WINAPI *fn_snil)(PCIDLIST_ABSOLUTE, DWORD, PWSTR *);
        typedef HRESULT (WINAPI *fn_cifp)(PCWSTR, IBindCtx *, REFIID, void **);
        static const GUID iid_si = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
        HMODULE hsh32 = LoadLibraryW(L"shell32.dll");
        fn_snil p_snil = hsh32 ? (fn_snil)GET(hsh32, "SHGetNameFromIDList") : NULL;
        fn_cifp p_cifp = hsh32 ? (fn_cifp)GET(hsh32, "SHCreateItemFromParsingName") : NULL;
        WCHAR fp[MAX_PATH], back[MAX_PATH] = {0};
        PIDLIST_ABSOLUTE pidl1 = NULL, pidl2 = NULL;
        HRESULT h_pd = -1, h_pd_mis = -1, h_gn = -1, h_si = -1, h_si_dn = -1, h_cmp = -1;
        int eq_p = 0, gn_ok = 0, si_ok = 0, cmp_ord = 99;
        BOOL gpath = 0;

        path_in(fp, L"s135_shell60.txt");
        write_file_bytes(fp, "hi", 2);
        h_pd = SHParseDisplayName(fp, NULL, &pidl1, 0, NULL);
        {
            WCHAR mis[MAX_PATH]; path_in(mis, L"s135_does_not_exist_60.txt");
            PIDLIST_ABSOLUTE pm = NULL;
            h_pd_mis = SHParseDisplayName(mis, NULL, &pm, 0, NULL);
            if (pm) CoTaskMemFree(pm);
        }
        pidl2 = ILCreateFromPathW(fp);
        if (pidl1 && pidl2) eq_p = ILIsEqual(pidl1, pidl2);
        if (pidl1) {
            gpath = SHGetPathFromIDListW(pidl1, back);
            if (p_snil) {
                PWSTR nm = NULL;
                h_gn = p_snil(pidl1, 0x80058000u /* SIGDN_FILESYSPATH */, &nm);
                if (SUCCEEDED(h_gn) && nm) { gn_ok = (_wcsicmp(nm, fp) == 0); CoTaskMemFree(nm); }
            }
        }
        if (p_cifp) {
            void *si1 = NULL, *si2 = NULL;
            h_si = p_cifp(fp, NULL, &iid_si, &si1);
            if (SUCCEEDED(h_si) && si1) {
                typedef HRESULT (STDMETHODCALLTYPE *fn_gdn)(void *, DWORD, LPWSTR *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_cmp)(void *, void *, DWORD, int *);
                LPWSTR dn = NULL;
                h_si_dn = ((fn_gdn)vtbl_of(si1)[5])(si1, 0x80058000u, &dn);
                if (SUCCEEDED(h_si_dn) && dn) { si_ok = (_wcsicmp(dn, fp) == 0); CoTaskMemFree(dn); }
                if (SUCCEEDED(p_cifp(fp, NULL, &iid_si, &si2)) && si2) {
                    h_cmp = ((fn_cmp)vtbl_of(si1)[7])(si1, si2, 0x10000000u /* SICHINT_CANONICAL */, &cmp_ord);
                    com_rel(si2);
                }
                com_rel(si1);
            }
        }
        if (pidl1) CoTaskMemFree(pidl1);
        if (pidl2) ILFree(pidl2);
        DeleteFileW(fp);
        if (hsh32) FreeLibrary(hsh32);
        g_ret = 1; g_err = 0;
        ROW("pd=%08lX,mis=%08lX il=%d,eq=%d,gp=%d:%d gn=%08lX:%d si=%08lX,%08lX:%d,cmp=%08lX:%d",
            (unsigned long)h_pd, (unsigned long)h_pd_mis, (int)(pidl2 != NULL), eq_p,
            gpath, (int)(_wcsicmp(back, fp) == 0), (unsigned long)h_gn, gn_ok,
            (unsigned long)h_si, (unsigned long)h_si_dn, si_ok, (unsigned long)h_cmp, cmp_ord);
    }

    /* S135-WO-61: Shlwapi PathRelativePathToW / PathCanonicalizeW / PathAppendW edge cases */
    if (CASE("S135-WO-61.shlwapi_path_relative_canonicalize_append_edges")) {
        WCHAR buf[MAX_PATH];
        char r1[48] = "-", r2[48] = "-", r3[48] = "-", c1[48] = "-", c2[48] = "-", c3[48] = "-", c4[48] = "-", a1[48] = "-";
        BOOL br1, br2, br3, br4, bc1, bc2, bc3, bc4, ba1;

        br1 = PathRelativePathToW(buf, L"C:\\a\\b\\f1.txt", 0, L"C:\\a\\b\\f2.txt", 0); w2a(buf, r1, sizeof r1);
        br2 = PathRelativePathToW(buf, L"C:\\a\\b", FILE_ATTRIBUTE_DIRECTORY, L"C:\\a\\b\\sub\\f.txt", 0); w2a(buf, r2, sizeof r2);
        br3 = PathRelativePathToW(buf, L"C:\\a\\b\\c", FILE_ATTRIBUTE_DIRECTORY, L"C:\\a", FILE_ATTRIBUTE_DIRECTORY); w2a(buf, r3, sizeof r3);
        br4 = PathRelativePathToW(buf, L"C:\\a", FILE_ATTRIBUTE_DIRECTORY, L"D:\\b", FILE_ATTRIBUTE_DIRECTORY); /* FALSE */

        bc1 = PathCanonicalizeW(buf, L"C:\\a\\..\\..\\b"); w2a(buf, c1, sizeof c1);
        bc2 = PathCanonicalizeW(buf, L"a\\..\\b"); w2a(buf, c2, sizeof c2);
        bc3 = PathCanonicalizeW(buf, L"..\\a"); w2a(buf, c3, sizeof c3);
        bc4 = PathCanonicalizeW(buf, L""); w2a(buf, c4, sizeof c4);

        wcscpy(buf, L"C:\\alpha\\beta");
        ba1 = PathAppendW(buf, L"..\\gamma"); w2a(buf, a1, sizeof a1);

        g_ret = 1; g_err = 0;
        ROW("rel=%d[%s],%d[%s],%d[%s],diff=%d can=%d[%s],%d[%s],%d[%s],%d[%s] app=%d[%s]",
            br1, r1, br2, r2, br3, r3, br4,
            bc1, c1, bc2, c2, bc3, c3, bc4, c4, ba1, a1);
    }

    /* S135-WO-62: Shlwapi PathIsUNC / PathIsRelative / PathIsSameRoot / PathIsPrefix / PathQuoteSpaces */
    if (CASE("S135-WO-62.shlwapi_path_unc_relative_sameroot_prefix_quote")) {
        WCHAR q1[64] = L"a b", q2[64] = L"ab", uq[64] = L"\"a b\"";
        BOOL rel1 = PathIsRelativeW(L"C:rel");
        BOOL rel2 = PathIsRelativeW(L"\\abs");
        BOOL rel3 = PathIsRelativeW(L"C:\\abs");
        BOOL u1 = PathIsUNCW(L"\\\\srv\\sh");
        BOOL us1 = PathIsUNCServerW(L"\\\\srv");
        BOOL us2 = PathIsUNCServerW(L"\\\\srv\\sh");
        BOOL uss1 = PathIsUNCServerShareW(L"\\\\srv\\sh");
        BOOL uss2 = PathIsUNCServerShareW(L"\\\\srv\\sh\\f");
        BOOL sr1 = PathIsSameRootW(L"C:\\a\\b", L"c:\\x");
        BOOL sr2 = PathIsSameRootW(L"C:\\a", L"D:\\a");
        BOOL px1 = PathIsPrefixW(L"C:\\a", L"C:\\a\\b");
        BOOL px2 = PathIsPrefixW(L"C:\\a", L"C:\\ab");
        char sq1[32], sq2[32], suq[32];

        PathQuoteSpacesW(q1); w2a(q1, sq1, sizeof sq1);
        PathQuoteSpacesW(q2); w2a(q2, sq2, sizeof sq2);
        PathUnquoteSpacesW(uq); w2a(uq, suq, sizeof suq);

        g_ret = 1; g_err = 0;
        ROW("rel=%d,%d,%d unc=%d,%d,%d,%d,%d sr=%d,%d px=%d,%d q=[%s|%s|%s]",
            rel1, rel2, rel3, u1, us1, us2, uss1, uss2, sr1, sr2, px1, px2, sq1, sq2, suq);
    }

    /* S135-WO-63: XmlLite CreateXmlReader / IXmlReader (entities, CDATA, empty-elem, malformed) + CreateXmlWriter */
    if (CASE("S135-WO-63.xmllite_reader_entities_cdata_malformed_and_writer")) {
        typedef HRESULT (WINAPI *fn_cxr)(REFIID, void **, void *);
        typedef HRESULT (WINAPI *fn_cxw)(REFIID, void **, void *);
        static const GUID iid_xr = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
        static const GUID iid_xw = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
        HMODULE hxml = LoadLibraryW(L"xmllite.dll");
        fn_cxr p_cxr = hxml ? (fn_cxr)GET(hxml, "CreateXmlReader") : NULL;
        fn_cxw p_cxw = hxml ? (fn_cxw)GET(hxml, "CreateXmlWriter") : NULL;
        typedef IStream *(WINAPI *fn_memst)(const BYTE *, UINT);
        fn_memst p_ms = hshl ? (fn_memst)GET(hshl, "SHCreateMemStream") : NULL;
        const char *doc = "<r a=\"1&amp;2\"><e/>&#65;<![CDATA[x<y]]></r>";
        const char *bad = "<r><unclosed></r>";
        void *xr = NULL, *xw = NULL;
        int n_nodes = 0, e_empty = -1, attr_ok = 0, text_ok = 0, cdata_ok = 0;
        HRESULT h_bad = 0, h_wr = -1;
        char aval[16] = "-", wout[64] = "-";

        if (p_cxr && p_ms && SUCCEEDED(p_cxr(&iid_xr, &xr, NULL)) && xr) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_si)(void *, IUnknown *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_rd)(void *, UINT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_ma)(void *, LPCWSTR, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *fn_gln)(void *, LPCWSTR *, UINT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_gv)(void *, LPCWSTR *, UINT32 *);
            typedef BOOL    (STDMETHODCALLTYPE *fn_ie)(void *);
            IStream *st = p_ms((const BYTE *)doc, (UINT)strlen(doc));
            if (st) {
                ((fn_si)vtbl_of(xr)[3])(xr, (IUnknown *)st);
                UINT32 nt = 0;
                while (((fn_rd)vtbl_of(xr)[6])(xr, &nt) == S_OK) {
                    LPCWSTR ln = NULL, val = NULL;
                    n_nodes++;
                    if (nt == 1 /* XmlNodeType_Element */) {
                        ((fn_gln)vtbl_of(xr)[14])(xr, &ln, NULL);
                        if (ln && wcscmp(ln, L"r") == 0) {
                            if (((fn_ma)vtbl_of(xr)[10])(xr, L"a", NULL) == S_OK) {
                                ((fn_gv)vtbl_of(xr)[16])(xr, &val, NULL);
                                if (val) { w2a(val, aval, sizeof aval); attr_ok = (strcmp(aval, "1&2") == 0); }
                            }
                        } else if (ln && wcscmp(ln, L"e") == 0) {
                            e_empty = ((fn_ie)vtbl_of(xr)[20])(xr) ? 1 : 0;
                        }
                    } else if (nt == 3 /* Text */) {
                        ((fn_gv)vtbl_of(xr)[16])(xr, &val, NULL);
                        if (val && wcscmp(val, L"A") == 0) text_ok = 1;
                    } else if (nt == 4 /* CDATA */) {
                        ((fn_gv)vtbl_of(xr)[16])(xr, &val, NULL);
                        if (val && wcscmp(val, L"x<y") == 0) cdata_ok = 1;
                    }
                }
                IStream_Release(st);
            }
            /* Malformed XML */
            st = p_ms((const BYTE *)bad, (UINT)strlen(bad));
            if (st) {
                UINT32 nt = 0;
                ((fn_si)vtbl_of(xr)[3])(xr, (IUnknown *)st);
                while ((h_bad = ((fn_rd)vtbl_of(xr)[6])(xr, &nt)) == S_OK) {}
                IStream_Release(st);
            }
            com_rel(xr);
        }
        if (p_cxw && SUCCEEDED(p_cxw(&iid_xw, &xw, NULL)) && xw) {
            IStream *wst = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &wst)) && wst) {
                typedef HRESULT (STDMETHODCALLTYPE *fn_so)(void *, IUnknown *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_wse)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
                typedef HRESULT (STDMETHODCALLTYPE *fn_was)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
                typedef HRESULT (STDMETHODCALLTYPE *fn_wee)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *fn_fl)(void *);
                ((fn_so)vtbl_of(xw)[3])(xw, (IUnknown *)wst);
                ((fn_wse)vtbl_of(xw)[27])(xw, NULL, L"t", NULL);
                ((fn_was)vtbl_of(xw)[7])(xw, NULL, L"k", NULL, L"v");
                ((fn_wee)vtbl_of(xw)[15])(xw);
                h_wr = ((fn_fl)vtbl_of(xw)[31])(xw);
                {
                    LARGE_INTEGER z = {0}; ULONG nr = 0;
                    IStream_Seek(wst, z, STREAM_SEEK_SET, NULL);
                    memset(wout, 0, sizeof wout);
                    wst->lpVtbl->Read(wst, wout, 60, &nr);
                }
                IStream_Release(wst);
            }
            com_rel(xw);
        }
        if (hxml) FreeLibrary(hxml);
        g_ret = 1; g_err = 0;
        ROW("rd=n:%d,attr:%d[%s],emp:%d,txt:%d,cd:%d bad=%08lX wr=%08lX[%s]",
            n_nodes, attr_ok, aval, e_empty, text_ok, cdata_ok,
            (unsigned long)h_bad, (unsigned long)h_wr, wout);
    }

    /* S135-WO-64: UrlMon CoInternetCombineUrl / CoInternetParseUrl / CoInternetCompareUrl / IsValidURL */
    if (CASE("S135-WO-64.urlmon_combine_parse_compare_and_isvalidurl")) {
        typedef HRESULT (WINAPI *fn_comb)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_parse)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_cmp)(LPCWSTR, LPCWSTR, DWORD);
        typedef HRESULT (WINAPI *fn_val)(IBindCtx *, LPCWSTR, DWORD);
        HMODULE hum = LoadLibraryW(L"urlmon.dll");
        fn_comb  p_comb  = hum ? (fn_comb)GET(hum, "CoInternetCombineUrl") : NULL;
        fn_parse p_parse = hum ? (fn_parse)GET(hum, "CoInternetParseUrl") : NULL;
        fn_cmp   p_cmp   = hum ? (fn_cmp)GET(hum, "CoInternetCompareUrl") : NULL;
        fn_val   p_val   = hum ? (fn_val)GET(hum, "IsValidURL") : NULL;
        WCHAR b[128] = {0};
        DWORD len = 0;
        HRESULT hc = -1, hp_sc = -1, hp_dm = -1, hp_pf = -1, hcmp1 = -1, hcmp2 = -1, hv1 = -1, hv2 = -1;
        char sc[64] = "-", s_sc[16] = "-", s_dm[32] = "-", s_pf[32] = "-";

        if (p_comb && p_parse && p_cmp && p_val) {
            hc = p_comb(L"http://host/a/b/c", L"../d?q=1", 0, b, 128, &len, 0); w2a(b, sc, sizeof sc);
            hp_sc = p_parse(L"https://Example.COM:8443/p", 7 /* PARSE_SCHEMA */, 0, b, 128, &len, 0); w2a(b, s_sc, sizeof s_sc);
            hp_dm = p_parse(L"https://Example.COM:8443/p", 15 /* PARSE_DOMAIN */, 0, b, 128, &len, 0); w2a(b, s_dm, sizeof s_dm);
            hp_pf = p_parse(L"file:///C:/foo%20bar/a.txt", 9 /* PARSE_PATH_FROM_URL */, 0, b, 128, &len, 0); w2a(b, s_pf, sizeof s_pf);
            hcmp1 = p_cmp(L"HTTP://HOST/a", L"http://host/a", 0);
            hcmp2 = p_cmp(L"http://host/a", L"http://host/b", 0);
            hv1   = p_val(NULL, L"http://example.com/x", 0);
            hv2   = p_val(NULL, L"not a url", 0);
        }
        if (hum) FreeLibrary(hum);
        g_ret = 1; g_err = 0;
        ROW("comb=%08lX[%s] sc=%08lX[%s] dm=%08lX[%s] pf=%08lX[%s] cmp=%08lX,%08lX val=%08lX,%08lX",
            (unsigned long)hc, sc, (unsigned long)hp_sc, s_sc, (unsigned long)hp_dm, s_dm,
            (unsigned long)hp_pf, s_pf, (unsigned long)hcmp1, (unsigned long)hcmp2,
            (unsigned long)hv1, (unsigned long)hv2);
    }

    /* S135-WO-65: Shell32 IShellLinkW + IPersistFile save & reload .lnk round-trip */
    if (CASE("S135-WO-65.shell32_ishelllink_persistfile_save_load_roundtrip")) {
        IShellLinkW *sl = NULL, *sl2 = NULL;
        IPersistFile *pf = NULL, *pf2 = NULL;
        WCHAR lnkp[MAX_PATH], tgt[MAX_PATH], g_arg[64] = {0}, g_desc[64] = {0}, g_ico[MAX_PATH] = {0};
        char sa[32] = "-", sd[32] = "-";
        int g_show = -1, g_iidx = -1, path_ok = 0;
        WORD g_hk = 0;
        HRESULT h_cr = -1, h_sv = -1, h_ld = -1;

        path_in(lnkp, L"s135_link.lnk");
        path_in(tgt, L"s135_target.txt");
        write_file_bytes(tgt, "t", 1);
        DeleteFileW(lnkp);

        h_cr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
        if (SUCCEEDED(h_cr) && sl) {
            IShellLinkW_SetPath(sl, tgt);
            IShellLinkW_SetArguments(sl, L"--flag 42");
            IShellLinkW_SetDescription(sl, L"S135Desc");
            IShellLinkW_SetShowCmd(sl, SW_SHOWMAXIMIZED);
            IShellLinkW_SetHotkey(sl, MAKEWORD('K', HOTKEYF_CONTROL));
            IShellLinkW_SetIconLocation(sl, tgt, 3);
            if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf)) && pf) {
                h_sv = IPersistFile_Save(pf, lnkp, TRUE);
                IPersistFile_Release(pf);
            }
            IShellLinkW_Release(sl);
        }
        if (SUCCEEDED(h_sv) && SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl2)) && sl2) {
            if (SUCCEEDED(IShellLinkW_QueryInterface(sl2, &IID_IPersistFile, (void **)&pf2)) && pf2) {
                h_ld = IPersistFile_Load(pf2, lnkp, STGM_READ);
                IPersistFile_Release(pf2);
            }
            if (SUCCEEDED(h_ld)) {
                WCHAR gp[MAX_PATH] = {0};
                IShellLinkW_GetPath(sl2, gp, MAX_PATH, NULL, 0);
                path_ok = (wcsstr(gp, L"s135_target.txt") != NULL);
                IShellLinkW_GetArguments(sl2, g_arg, 64); w2a(g_arg, sa, sizeof sa);
                IShellLinkW_GetDescription(sl2, g_desc, 64); w2a(g_desc, sd, sizeof sd);
                IShellLinkW_GetShowCmd(sl2, &g_show);
                IShellLinkW_GetHotkey(sl2, &g_hk);
                IShellLinkW_GetIconLocation(sl2, g_ico, MAX_PATH, &g_iidx);
            }
            IShellLinkW_Release(sl2);
        }
        DeleteFileW(lnkp); DeleteFileW(tgt);
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX sv=%08lX ld=%08lX p=%d arg=[%s] desc=[%s] sh=%d hk=%04X idx=%d",
            (unsigned long)h_cr, (unsigned long)h_sv, (unsigned long)h_ld,
            path_ok, sa, sd, g_show, (unsigned)g_hk, g_iidx);
    }

    /* S135-WO-66: Shlwapi SHCreateStreamOnFileEx + IStream_Size/Reset/Read/Write + STGM_FAILIFTHERE */
    if (CASE("S135-WO-66.shlwapi_stream_on_file_ex_and_istream_helpers")) {
        typedef HRESULT (WINAPI *fn_csf)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
        typedef HRESULT (WINAPI *fn_sz)(IStream *, ULARGE_INTEGER *);
        typedef HRESULT (WINAPI *fn_rst)(IStream *);
        typedef HRESULT (WINAPI *fn_rd)(IStream *, void *, ULONG);
        typedef HRESULT (WINAPI *fn_wr)(IStream *, const void *, ULONG);
        fn_csf p_csf = hshl ? (fn_csf)GET(hshl, "SHCreateStreamOnFileEx") : NULL;
        fn_sz  p_sz  = hshl ? (fn_sz)GET(hshl, "IStream_Size") : NULL;
        fn_rst p_rst = hshl ? (fn_rst)GET(hshl, "IStream_Reset") : NULL;
        fn_rd  p_rd  = hshl ? (fn_rd)GET(hshl, "IStream_Read") : NULL;
        fn_wr  p_wr  = hshl ? (fn_wr)GET(hshl, "IStream_Write") : NULL;
        WCHAR fp[MAX_PATH], fmis[MAX_PATH];
        IStream *st = NULL, *st2 = NULL;
        HRESULT h_cr = -1, h_wr = -1, h_sz = -1, h_rst = -1, h_rd = -1, h_rd_ov = -1, h_ex = -1, h_mis = -1;
        ULARGE_INTEGER sz = {0};
        char buf[16] = {0};

        path_in(fp, L"s135_st66.dat");
        path_in(fmis, L"s135_st66_mis.dat");
        DeleteFileW(fp); DeleteFileW(fmis);
        if (p_csf && p_sz && p_rst && p_rd && p_wr) {
            h_cr = p_csf(fp, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &st);
            if (SUCCEEDED(h_cr) && st) {
                h_wr = p_wr(st, "ABCDE", 5);
                h_sz = p_sz(st, &sz);
                h_rst = p_rst(st);
                h_rd = p_rd(st, buf, 5);
                h_rd_ov = p_rd(st, buf, 5); /* past EOF -> E_FAIL! */
                IStream_Release(st);
            }
            /* Open existing with STGM_CREATE=0 (create=FALSE) vs STGM_FAILIFTHERE with create=TRUE */
            h_ex = p_csf(fp, STGM_READWRITE | STGM_FAILIFTHERE, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &st2);
            if (st2) { IStream_Release(st2); st2 = NULL; }
            h_mis = p_csf(fmis, STGM_READ, FILE_ATTRIBUTE_NORMAL, FALSE, NULL, &st2);
            if (st2) IStream_Release(st2);
        }
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX wr=%08lX sz=%08lX:%llu rst=%08lX rd=%08lX[%.5s] ov=%08lX ex=%08lX mis=%08lX",
            (unsigned long)h_cr, (unsigned long)h_wr, (unsigned long)h_sz, (unsigned long long)sz.QuadPart,
            (unsigned long)h_rst, (unsigned long)h_rd, buf, (unsigned long)h_rd_ov,
            (unsigned long)h_ex, (unsigned long)h_mis);
    }

    /* S135-WO-67: Ole32 CoGetMalloc(1 vs 2) + Alloc/Realloc/GetSize/DidAlloc + CoMarshalInterThreadInterfaceInStream */
    if (CASE("S135-WO-67.ole32_cogetmalloc_and_marshal_interthread_stream")) {
        IMalloc *im = NULL, *im_bad = NULL;
        HRESULT h_m1, h_m2, h_mar = -1, h_unm = -1;
        SIZE_T sz1 = 0, sz2 = 0;
        int da = -9;
        IStream *st = NULL, *mst = NULL, *out_st = NULL;

        h_m2 = CoGetMalloc(2, &im_bad); /* E_INVALIDARG */
        h_m1 = CoGetMalloc(1, &im);
        if (SUCCEEDED(h_m1) && im) {
            void *p = IMalloc_Alloc(im, 64);
            if (p) {
                sz1 = IMalloc_GetSize(im, p);
                da  = IMalloc_DidAlloc(im, p);
                p = IMalloc_Realloc(im, p, 256);
                if (p) { sz2 = IMalloc_GetSize(im, p); IMalloc_Free(im, p); }
            }
            IMalloc_Release(im);
        }
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)) && st) {
            h_mar = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)st, &mst);
            if (SUCCEEDED(h_mar) && mst) {
                h_unm = CoGetInterfaceAndReleaseStream(mst, &IID_IStream, (void **)&out_st);
                if (out_st) IStream_Release(out_st);
            }
            IStream_Release(st);
        }
        g_ret = 1; g_err = 0;
        ROW("m2=%08lX m1=%08lX:sz=%d,%d,da=%d mar=%08lX unm=%08lX:%d",
            (unsigned long)h_m2, (unsigned long)h_m1,
            (int)(sz1 >= 64), (int)(sz2 >= 256), da,
            (unsigned long)h_mar, (unsigned long)h_unm, (int)(out_st != NULL));
    }

    CoUninitialize();
    if (hshl) FreeLibrary(hshl);
    if (hps) FreeLibrary(hps);
}

/* =========================================================================
 * Group 6: s135_crypto_net_media (S135-WO-68..81)
 * ========================================================================= */
static void grp_s135_crypto_net_media(int arg)
{
    HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
    (void)arg;

    /* S135-WO-68: BCryptDeriveKeyPBKDF2 (RFC 6070 SHA1 + SHA256 + errors) & BCryptGenRandom */
    if (CASE("S135-WO-68.bcrypt_pbkdf2_rfc6070_and_genrandom_edges")) {
        typedef NTS (WINAPI *fn_oa)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_ca)(PVOID, ULONG);
        typedef NTS (WINAPI *fn_pb)(PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_gr)(PVOID, PUCHAR, ULONG, ULONG);
        fn_oa p_oa = hbc ? (fn_oa)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_ca p_ca = hbc ? (fn_ca)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_pb p_pb = hbc ? (fn_pb)GET(hbc, "BCryptDeriveKeyPBKDF2") : NULL;
        fn_gr p_gr = hbc ? (fn_gr)GET(hbc, "BCryptGenRandom") : NULL;
        PVOID alg = NULL;
        UCHAR dk1[20] = {0}, dk2[32] = {0}, rnd[16] = {0};
        NTS s_sha1 = -1, s_it0 = -1, s_sha256 = -1, s_gr_ok = -1, s_gr_0 = -1, s_gr_bad = -1, s_gr_nh = -1;

        if (p_oa && p_ca && p_pb) {
            /* RFC 6070: P="password", S="salt", c=1, dkLen=20 -> 0c60c80f961f0e71f3a9b524af6012062fe037a6 */
            if (p_oa(&alg, L"SHA1", NULL, 8 /* HMAC */) == 0) {
                s_sha1 = p_pb(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 1, dk1, 20, 0);
                s_it0  = p_pb(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 0, dk1, 20, 0); /* c=0 -> C000000D */
                p_ca(alg, 0);
            }
            if (p_oa(&alg, L"SHA256", NULL, 8 /* HMAC */) == 0) {
                s_sha256 = p_pb(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 2, dk2, 32, 0);
                p_ca(alg, 0);
            }
        }
        if (p_gr) {
            s_gr_ok  = p_gr(NULL, rnd, 16, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
            s_gr_0   = p_gr(NULL, rnd, 0, 2);
            s_gr_bad = p_gr(NULL, rnd, 16, 0x80000000u);
            s_gr_nh  = p_gr(NULL, rnd, 16, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("pb1=%08lX:%02X%02X%02X%02X it0=%08lX pb256=%08lX:%02X%02X%02X%02X gr=%08lX,%08lX,%08lX,%08lX",
            (unsigned long)s_sha1, dk1[0], dk1[1], dk1[2], dk1[3], (unsigned long)s_it0,
            (unsigned long)s_sha256, dk2[0], dk2[1], dk2[2], dk2[3],
            (unsigned long)s_gr_ok, (unsigned long)s_gr_0, (unsigned long)s_gr_bad, (unsigned long)s_gr_nh);
    }

    /* S135-WO-69: BCrypt ECDSA_P256 keygen + export/import public blob + sign/verify + tamper */
    if (CASE("S135-WO-69.bcrypt_ecdsa_p256_sign_verify_tamper_export_import")) {
        typedef NTS (WINAPI *fn_oa)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_ca)(PVOID, ULONG);
        typedef NTS (WINAPI *fn_gk)(PVOID, PVOID *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fk)(PVOID, ULONG);
        typedef NTS (WINAPI *fn_dk)(PVOID);
        typedef NTS (WINAPI *fn_ek)(PVOID, PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);
        typedef NTS (WINAPI *fn_ik)(PVOID, PVOID, LPCWSTR, PVOID *, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_sh)(PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
        typedef NTS (WINAPI *fn_vs)(PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        fn_oa p_oa = hbc ? (fn_oa)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_ca p_ca = hbc ? (fn_ca)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_gk p_gk = hbc ? (fn_gk)GET(hbc, "BCryptGenerateKeyPair") : NULL;
        fn_fk p_fk = hbc ? (fn_fk)GET(hbc, "BCryptFinalizeKeyPair") : NULL;
        fn_dk p_dk = hbc ? (fn_dk)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_ek p_ek = hbc ? (fn_ek)GET(hbc, "BCryptExportKey") : NULL;
        fn_ik p_ik = hbc ? (fn_ik)GET(hbc, "BCryptImportKeyPair") : NULL;
        fn_sh p_sh = hbc ? (fn_sh)GET(hbc, "BCryptSignHash") : NULL;
        fn_vs p_vs = hbc ? (fn_vs)GET(hbc, "BCryptVerifySignature") : NULL;
        PVOID alg = NULL, key = NULL, pub = NULL;
        NTS s_gk = -1, s_fk = -1, s_ek = -1, s_ik = -1, s_sh = -1, s_vs_ok = -1, s_vs_bad = -1;
        ULONG pub_len = 0, sig_len = 0;
        UCHAR hash[32], blob[256], sig[128];
        memset(hash, 0x42, sizeof hash);

        if (p_oa && p_ca && p_gk && p_fk && p_dk && p_ek && p_ik && p_sh && p_vs) {
            if (p_oa(&alg, L"ECDSA_P256", NULL, 0) == 0) {
                s_gk = p_gk(alg, &key, 256, 0);
                if (s_gk == 0 && key) {
                    s_fk = p_fk(key, 0);
                    if (s_fk == 0) {
                        s_ek = p_ek(key, NULL, L"ECCPUBLICBLOB", blob, sizeof blob, &pub_len, 0);
                        s_sh = p_sh(key, NULL, hash, 32, sig, sizeof sig, &sig_len, 0);
                        if (s_ek == 0 && s_sh == 0) {
                            s_ik = p_ik(alg, NULL, L"ECCPUBLICBLOB", &pub, blob, pub_len, 0);
                            if (s_ik == 0 && pub) {
                                s_vs_ok = p_vs(pub, NULL, hash, 32, sig, sig_len, 0);
                                sig[0] ^= 0xFF;
                                s_vs_bad = p_vs(pub, NULL, hash, 32, sig, sig_len, 0);
                                p_dk(pub);
                            }
                        }
                    }
                    p_dk(key);
                }
                p_ca(alg, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("gk=%08lX fk=%08lX ek=%08lX:%lu ik=%08lX sh=%08lX:%lu vs=%08lX,bad=%08lX",
            (unsigned long)s_gk, (unsigned long)s_fk, (unsigned long)s_ek, (unsigned long)pub_len,
            (unsigned long)s_ik, (unsigned long)s_sh, (unsigned long)sig_len,
            (unsigned long)s_vs_ok, (unsigned long)s_vs_bad);
    }

    /* S135-WO-70: Crypt32 CertVerifyTimeValidity + CertCompareCertificateName + CertGetNameStringW */
    if (CASE("S135-WO-70.crypt32_cert_verify_time_and_get_name_string")) {
        /* Build a minimal self-signed cert via CertStrToNameW + CertCreateSelfSignCertificate?
           Even faster and zero keygen flakiness: construct a CERT_INFO directly for CertVerifyTimeValidity,
           and encode a CERT_NAME_BLOB with CertStrToNameW for CertCompareCertificateName + CertCreateCertificateContext?
           We can encode a minimal valid X.509 TBSCertificate or use CertVerifyTimeValidity directly on CERT_INFO! */
        CERT_INFO ci;
        SYSTEMTIME st_nb, st_na, st_past, st_in, st_fut;
        FILETIME ft_past, ft_in, ft_fut;
        LONG tv_past, tv_in, tv_fut;
        BYTE nb1[128], nb2[128];
        DWORD cb1 = sizeof nb1, cb2 = sizeof nb2;
        BOOL enc1, enc2, cmp_eq = 0, cmp_ne = 0;
        CERT_NAME_BLOB b1, b2;

        memset(&ci, 0, sizeof ci);
        memset(&st_nb, 0, sizeof st_nb); st_nb.wYear = 2020; st_nb.wMonth = 1; st_nb.wDay = 1;
        memset(&st_na, 0, sizeof st_na); st_na.wYear = 2030; st_na.wMonth = 1; st_na.wDay = 1;
        SystemTimeToFileTime(&st_nb, &ci.NotBefore);
        SystemTimeToFileTime(&st_na, &ci.NotAfter);
        memset(&st_past, 0, sizeof st_past); st_past.wYear = 2019; st_past.wMonth = 6; st_past.wDay = 1;
        memset(&st_in,   0, sizeof st_in);   st_in.wYear   = 2025; st_in.wMonth   = 6; st_in.wDay   = 1;
        memset(&st_fut,  0, sizeof st_fut);  st_fut.wYear  = 2031; st_fut.wMonth  = 6; st_fut.wDay  = 1;
        SystemTimeToFileTime(&st_past, &ft_past);
        SystemTimeToFileTime(&st_in,   &ft_in);
        SystemTimeToFileTime(&st_fut,  &ft_fut);

        tv_past = CertVerifyTimeValidity(&ft_past, &ci); /* -1 */
        tv_in   = CertVerifyTimeValidity(&ft_in,   &ci); /*  0 */
        tv_fut  = CertVerifyTimeValidity(&ft_fut,  &ci); /* +1 */

        enc1 = CertStrToNameW(X509_ASN_ENCODING, L"CN=Alpha, O=Org", CERT_X500_NAME_STR, NULL, nb1, &cb1, NULL);
        enc2 = CertStrToNameW(X509_ASN_ENCODING, L"CN=Beta, O=Org",  CERT_X500_NAME_STR, NULL, nb2, &cb2, NULL);
        b1.cbData = cb1; b1.pbData = nb1;
        b2.cbData = cb2; b2.pbData = nb2;
        if (enc1 && enc2) {
            cmp_eq = CertCompareCertificateName(X509_ASN_ENCODING, &b1, &b1);
            cmp_ne = CertCompareCertificateName(X509_ASN_ENCODING, &b1, &b2);
        }
        g_ret = 1; g_err = 0;
        ROW("tv=%ld,%ld,%ld enc=%d,%d cmp=%d,%d",
            (long)tv_past, (long)tv_in, (long)tv_fut, enc1, enc2, cmp_eq, cmp_ne);
    }

    /* S135-WO-71: Crypt32 CryptEncodeObjectEx / CryptDecodeObjectEx (X509_INTEGER, BASIC_CONSTRAINTS2, EKU, truncated DER) */
    if (CASE("S135-WO-71.crypt32_encode_decode_object_ex_and_truncated_der")) {
        int v_in = -12345, *v_out = NULL;
        BYTE *der = NULL, *bc_der = NULL, *eku_der = NULL;
        DWORD cb = 0, cb_out = 0, e_tr = 0;
        BOOL e1, d1, e_bc, d_bc = 0, e_eku, d_eku = 0, d_tr = 0;
        CERT_BASIC_CONSTRAINTS2_INFO bc_in, *bc_out = NULL;
        CERT_ENHKEY_USAGE eku_in, *eku_out = NULL;
        LPSTR oids[2] = { (LPSTR)"1.3.6.1.5.5.7.3.1", (LPSTR)"1.3.6.1.5.5.7.3.2" };
        int got_v = 0, got_ca = 0, got_pl = 0, got_ec = 0;
        char eb[16];

        e1 = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &v_in, CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &cb);
        d1 = (e1 && der) ? CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der, cb, CRYPT_DECODE_ALLOC_FLAG, NULL, &v_out, &cb_out) : 0;
        if (d1 && v_out) { got_v = *v_out; LocalFree(v_out); }
        /* Truncated DER -> CRYPT_E_ASN1_EOD */
        SetLastError(S135_SENT);
        d_tr = (e1 && der && cb > 1) ? CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der, cb - 1, CRYPT_DECODE_ALLOC_FLAG, NULL, &v_out, &cb_out) : 0;
        e_tr = GetLastError();
        if (der) LocalFree(der);

        memset(&bc_in, 0, sizeof bc_in);
        bc_in.fCA = TRUE; bc_in.fPathLenConstraint = TRUE; bc_in.dwPathLenConstraint = 3;
        e_bc = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc_in, CRYPT_ENCODE_ALLOC_FLAG, NULL, &bc_der, &cb);
        if (e_bc && bc_der) {
            d_bc = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_der, cb, CRYPT_DECODE_ALLOC_FLAG, NULL, &bc_out, &cb_out);
            if (d_bc && bc_out) { got_ca = bc_out->fCA; got_pl = (int)bc_out->dwPathLenConstraint; LocalFree(bc_out); }
            LocalFree(bc_der);
        }

        eku_in.cUsageIdentifier = 2; eku_in.rgpszUsageIdentifier = oids;
        e_eku = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &eku_in, CRYPT_ENCODE_ALLOC_FLAG, NULL, &eku_der, &cb);
        if (e_eku && eku_der) {
            d_eku = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, eku_der, cb, CRYPT_DECODE_ALLOC_FLAG, NULL, &eku_out, &cb_out);
            if (d_eku && eku_out) { got_ec = (int)eku_out->cUsageIdentifier; LocalFree(eku_out); }
            LocalFree(eku_der);
        }
        g_ret = 1; g_err = 0;
        ROW("int=%d,%d:%d tr=%d/%s bc=%d,%d:%d,%d eku=%d,%d:%d",
            e1, d1, got_v, d_tr, fe(e_tr, eb), e_bc, d_bc, got_ca, got_pl, e_eku, d_eku, got_ec);
    }

    /* S135-WO-72: Crypt32 CryptBinaryToStringW / CryptStringToBinaryW STRICT, BASE64HEADER, zero-length */
    if (CASE("S135-WO-72.crypt32_binary_string_strict_header_and_zero")) {
        BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF }, out[16] = {0};
        WCHAR str[128] = {0};
        DWORD cch = 128, cb = sizeof out, skip = 99, fl = 99;
        DWORD e_st = 0, e_z = 0;
        BOOL b2s, s2b, s_bad, s_z;
        char b[2][16];

        b2s = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCRLF, str, &cch);
        s2b = b2s ? CryptStringToBinaryW(str, 0, CRYPT_STRING_BASE64HEADER, out, &cb, &skip, &fl) : 0;

        /* Invalid char '!' under CRYPT_STRING_STRICT (0x20000000) */
        cb = sizeof out;
        SetLastError(S135_SENT);
        s_bad = CryptStringToBinaryW(L"3q2+!w==", 0, CRYPT_STRING_BASE64 | 0x20000000u, out, &cb, NULL, NULL);
        e_st = GetLastError();

        /* cbBinary == 0 */
        cch = 128;
        SetLastError(S135_SENT);
        s_z = CryptBinaryToStringW(raw, 0, CRYPT_STRING_BASE64, str, &cch);
        e_z = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("hdr=%d,%d:cb=%lu,eq=%d,fl=%lu bad=%d/%s z=%d/%s:%lu",
            b2s, s2b, (unsigned long)cb, (int)(memcmp(raw, out, 4) == 0), (unsigned long)fl,
            s_bad, fe(e_st, b[0]), s_z, fe(e_z, b[1]), (unsigned long)cch);
    }

    /* S135-WO-73: Ws2_32 WSAStringToAddressW / WSAAddressToStringW / GetAddrInfoExW numeric edges */
    if (CASE("S135-WO-73.ws2_string_addr_port_v6_and_getaddrinfoexw_numeric")) {
        typedef int (WINAPI *fn_gaie)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, void *, LPOVERLAPPED, void *, LPHANDLE);
        typedef void (WINAPI *fn_faie)(PADDRINFOEXW);
        HMODULE hws = LoadLibraryW(L"ws2_32.dll");
        fn_gaie p_gaie = hws ? (fn_gaie)GET(hws, "GetAddrInfoExW") : NULL;
        fn_faie p_faie = hws ? (fn_faie)GET(hws, "FreeAddrInfoExW") : NULL;
        WSADATA wd;
        struct sockaddr_in sa4, sa4_bad;
        struct sockaddr_in6 sa6;
        INT l4 = sizeof sa4, l4_bad = sizeof sa4_bad, l6 = sizeof sa6;
        int r_v4, r_v6, r_bad, r_a2s_sm, r_a2s_ok, r_ga_ok = -1, r_ga_bad = -1;
        int e_bad = 0, e_sm = 0;
        WCHAR sb[64] = {0};
        DWORD sl_sm = 4, sl_ok = 64;
        char sa[64] = "-";

        WSAStartup(MAKEWORD(2, 2), &wd);
        memset(&sa4, 0, sizeof sa4); memset(&sa4_bad, 0, sizeof sa4_bad); memset(&sa6, 0, sizeof sa6);
        r_v4 = WSAStringToAddressW((LPWSTR)L"127.0.0.1:8080", AF_INET, NULL, (LPSOCKADDR)&sa4, &l4);
        r_v6 = WSAStringToAddressW((LPWSTR)L"[::1]:8443", AF_INET6, NULL, (LPSOCKADDR)&sa6, &l6);
        r_bad = WSAStringToAddressW((LPWSTR)L"256.0.0.1", AF_INET, NULL, (LPSOCKADDR)&sa4_bad, &l4_bad);
        e_bad = WSAGetLastError();

        r_a2s_sm = WSAAddressToStringW((LPSOCKADDR)&sa4, sizeof sa4, NULL, sb, &sl_sm);
        e_sm = WSAGetLastError();
        r_a2s_ok = WSAAddressToStringW((LPSOCKADDR)&sa4, sizeof sa4, NULL, sb, &sl_ok);
        w2a(sb, sa, sizeof sa);

        if (p_gaie && p_faie) {
            ADDRINFOEXW hints, *res = NULL;
            memset(&hints, 0, sizeof hints);
            hints.ai_family = AF_INET;
            hints.ai_flags = AI_NUMERICHOST;
            r_ga_ok = p_gaie(L"127.0.0.1", L"80", NS_DNS, NULL, &hints, &res, NULL, NULL, NULL, NULL);
            if (res) { p_faie(res); res = NULL; }
            r_ga_bad = p_gaie(L"not-an-ip", L"80", NS_DNS, NULL, &hints, &res, NULL, NULL, NULL, NULL);
            if (res) p_faie(res);
        }
        WSACleanup();
        if (hws) FreeLibrary(hws);
        g_ret = 1; g_err = 0;
        ROW("v4=%d:%u v6=%d:%u bad=%d/%d a2s=sm:%d/%d:%lu,ok:%d[%s] gaie=%d,%d",
            r_v4, (unsigned)ntohs(sa4.sin_port),
            r_v6, (unsigned)ntohs(sa6.sin6_port),
            r_bad, e_bad, r_a2s_sm, e_sm, (unsigned long)sl_sm, r_a2s_ok, sa, r_ga_ok, r_ga_bad);
    }

    /* S135-WO-74: Ws2_32 TCP loopback non-blocking connect, SO_ACCEPTCONN, WSASend/WSARecv scatter-gather, SHUT_WR EOF */
    if (CASE("S135-WO-74.ws2_tcp_loopback_nonblock_acceptconn_wsasend_eof")) {
        WSADATA wd;
        SOCKET ls, cs, as = INVALID_SOCKET;
        struct sockaddr_in addr;
        int alen = sizeof addr, ac_pre = -1, ac_post = -1, optl = sizeof(int);
        int nb_rc = -9, nb_err = 0, sent_rc = -9, rcv_rc = -9, eof_rc = -9;
        DWORD nsent = 0, nrcv = 0, rfl = 0;
        char rb[16] = {0};

        WSAStartup(MAKEWORD(2, 2), &wd);
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        memset(&addr, 0, sizeof addr);
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (ls != INVALID_SOCKET && cs != INVALID_SOCKET &&
            bind(ls, (struct sockaddr *)&addr, sizeof addr) == 0 &&
            getsockname(ls, (struct sockaddr *)&addr, &alen) == 0) {
            getsockopt(ls, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac_pre, &optl);
            listen(ls, 2);
            optl = sizeof(int);
            getsockopt(ls, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac_post, &optl);

            u_long one = 1, zero = 0;
            ioctlsocket(cs, FIONBIO, &one);
            nb_rc = connect(cs, (struct sockaddr *)&addr, sizeof addr);
            nb_err = WSAGetLastError();
            as = accept(ls, NULL, NULL);
            if (as != INVALID_SOCKET) {
                fd_set wf; struct timeval tv = { 1, 0 };
                FD_ZERO(&wf); FD_SET(cs, &wf);
                select(0, NULL, &wf, NULL, &tv);
                ioctlsocket(cs, FIONBIO, &zero);
                WSABUF wb[2] = { { 3, (CHAR *)"HEL" }, { 2, (CHAR *)"LO" } };
                sent_rc = WSASend(cs, wb, 2, &nsent, 0, NULL, NULL);
                shutdown(cs, SD_SEND);
                WSABUF rbuf = { 16, rb };
                rcv_rc = WSARecv(as, &rbuf, 1, &nrcv, &rfl, NULL, NULL);
                eof_rc = recv(as, rb + 8, 4, 0); /* 0 on graceful EOF */
                closesocket(as);
            }
        }
        if (cs != INVALID_SOCKET) closesocket(cs);
        if (ls != INVALID_SOCKET) closesocket(ls);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("ac=%d,%d nb=%d:%d ws=%d:%lu wr=%d:%lu[%.5s] eof=%d",
            ac_pre, ac_post, nb_rc, (int)(nb_err == WSAEWOULDBLOCK || nb_rc == 0),
            sent_rc, (unsigned long)nsent, rcv_rc, (unsigned long)nrcv, rb, eof_rc);
    }

    /* S135-WO-75: Dnsapi DnsValidateName_W / DnsNameCompare_W + Iphlpapi ConvertInterfaceNameToLuidW invalid */
    if (CASE("S135-WO-75.dnsapi_validate_compare_and_iphlpapi_luid_invalid")) {
        typedef DWORD (WINAPI *fn_dvn)(PCWSTR, int);
        typedef BOOL  (WINAPI *fn_dnc)(PCWSTR, PCWSTR);
        typedef DWORD (WINAPI *fn_n2l)(const WCHAR *, ULONGLONG *);
        HMODULE hdns = LoadLibraryW(L"dnsapi.dll");
        HMODULE hip  = LoadLibraryW(L"iphlpapi.dll");
        fn_dvn p_dvn = hdns ? (fn_dvn)GET(hdns, "DnsValidateName_W") : NULL;
        fn_dnc p_dnc = hdns ? (fn_dnc)GET(hdns, "DnsNameCompare_W") : NULL;
        fn_n2l p_n2l = hip  ? (fn_n2l)GET(hip,  "ConvertInterfaceNameToLuidW") : NULL;
        DWORD v_ok = 999, v_us = 999, v_num = 999, v_dot = 999, v_emp = 999, l_bad = 999;
        BOOL c1 = 0, c2 = 0, c3 = 0;
        ULONGLONG luid = 0;

        if (p_dvn && p_dnc) {
            v_ok  = p_dvn(L"example.com", 0 /* DnsNameDomain */);
            v_us  = p_dvn(L"sub_1.example.com", 2 /* DnsNameHostnameFull */); /* 9556 NON_RFC_NAME */
            v_num = p_dvn(L"12345", 3 /* DnsNameHostnameLabel */);            /* 9557 NUMERIC_NAME */
            v_dot = p_dvn(L"bad..com", 0);                                    /* 123 INVALID_NAME */
            v_emp = p_dvn(L"", 0);                                            /* 123 */
            c1 = p_dnc(L"Example.COM", L"example.com");
            c2 = p_dnc(L"example.com.", L"example.com");
            c3 = p_dnc(L"a.com", L"b.com");
        }
        if (p_n2l) l_bad = p_n2l(L"s135_no_such_iface_999", &luid);
        if (hdns) FreeLibrary(hdns);
        if (hip) FreeLibrary(hip);
        g_ret = 1; g_err = 0;
        ROW("dvn=ok:%lu,us:%lu,num:%lu,dot:%lu,emp:%lu cmp=%d,%d,%d luid=%lu",
            (unsigned long)v_ok, (unsigned long)v_us, (unsigned long)v_num,
            (unsigned long)v_dot, (unsigned long)v_emp, c1, c2, c3, (unsigned long)l_bad);
    }

    /* S135-WO-76: WinMM mmioOpenW file RIFF create/ascend/descend + waveOut/midiOut OOB devcaps & MIDIHDR */
    if (CASE("S135-WO-76.winmm_mmio_file_riff_and_wave_midi_oob_edges")) {
        WCHAR fp[MAX_PATH];
        HMMIO hm;
        MMCKINFO riff, data, riff2, data2;
        MMRESULT r_cr = 999, r_as = 999, r_ds1 = 999, r_ds2 = 999;
        MMRESULT r_wo_oob, r_mo_oob, r_mh_bad;
        WAVEOUTCAPSW woc;
        MIDIOUTCAPSW moc;
        MIDIHDR mh;
        char rbuf[8] = {0};

        path_in(fp, L"s135_riff.wav");
        DeleteFileW(fp);
        hm = mmioOpenW(fp, NULL, MMIO_CREATE | MMIO_READWRITE | MMIO_ALLOCBUF);
        if (hm) {
            memset(&riff, 0, sizeof riff); riff.fccType = mmioFOURCC('W','A','V','E');
            r_cr = mmioCreateChunk(hm, &riff, MMIO_CREATERIFF);
            memset(&data, 0, sizeof data); data.ckid = mmioFOURCC('d','a','t','a');
            mmioCreateChunk(hm, &data, 0);
            mmioWrite(hm, "ABC", 3); /* odd length -> mmioAscend pads 1 byte! */
            r_as = mmioAscend(hm, &data, 0);
            mmioAscend(hm, &riff, 0);
            mmioClose(hm, 0);
        }
        hm = mmioOpenW(fp, NULL, MMIO_READ);
        memset(&riff2, 0, sizeof riff2); memset(&data2, 0, sizeof data2);
        if (hm) {
            riff2.fccType = mmioFOURCC('W','A','V','E');
            r_ds1 = mmioDescend(hm, &riff2, NULL, MMIO_FINDRIFF);
            data2.ckid = mmioFOURCC('d','a','t','a');
            r_ds2 = mmioDescend(hm, &data2, &riff2, MMIO_FINDCHUNK);
            if (r_ds2 == 0) mmioRead(hm, rbuf, 3);
            mmioClose(hm, 0);
        }
        DeleteFileW(fp);

        r_wo_oob = waveOutGetDevCapsW(999, &woc, sizeof woc);
        r_mo_oob = midiOutGetDevCapsW(999, &moc, sizeof moc);
        memset(&mh, 0, sizeof mh);
        r_mh_bad = midiOutPrepareHeader((HMIDIOUT)(ULONG_PTR)0x12340, &mh, sizeof mh);

        g_ret = 1; g_err = 0;
        ROW("mmio=cr:%u,as:%u,d1:%u:%lu,d2:%u:%lu[%.3s] wo=%u mo=%u mh=%u",
            r_cr, r_as, r_ds1, (unsigned long)riff2.cksize, r_ds2, (unsigned long)data2.cksize, rbuf,
            r_wo_oob, r_mo_oob, r_mh_bad);
    }

    /* S135-WO-77: MSACM32 acmGetVersion / acmMetrics / acmFormatSuggest / acmStream PCM resample */
    if (CASE("S135-WO-77.msacm32_metrics_format_suggest_and_pcm_stream")) {
        typedef DWORD (WINAPI *fn_ver)(void);
        typedef MMRESULT (WINAPI *fn_met)(HANDLE, UINT, LPVOID);
        typedef MMRESULT (WINAPI *fn_sug)(HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, DWORD, DWORD);
        typedef MMRESULT (WINAPI *fn_so)(HANDLE *, HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, void *, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *fn_ss)(HANDLE, DWORD, LPDWORD, DWORD);
        typedef MMRESULT (WINAPI *fn_sc)(HANDLE, DWORD);
        HMODULE hacm = LoadLibraryW(L"msacm32.dll");
        fn_ver p_ver = hacm ? (fn_ver)GET(hacm, "acmGetVersion") : NULL;
        fn_met p_met = hacm ? (fn_met)GET(hacm, "acmMetrics") : NULL;
        fn_sug p_sug = hacm ? (fn_sug)GET(hacm, "acmFormatSuggest") : NULL;
        fn_so  p_so  = hacm ? (fn_so)GET(hacm, "acmStreamOpen") : NULL;
        fn_ss  p_ss  = hacm ? (fn_ss)GET(hacm, "acmStreamSize") : NULL;
        fn_sc  p_sc  = hacm ? (fn_sc)GET(hacm, "acmStreamClose") : NULL;
        DWORD ver = 0, max_fmt = 0, dst_sz = 0;
        MMRESULT m_ok = 999, m_bad = 999, r_sug = 999, r_so = 999, r_ss = 999;

        if (p_ver && p_met && p_sug && p_so && p_ss && p_sc) {
            WAVEFORMATEX src, dst;
            HANDLE hst = NULL;
            ver = p_ver();
            m_ok  = p_met(NULL, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &max_fmt);
            m_bad = p_met(NULL, 0x7FFF, &max_fmt);
            memset(&src, 0, sizeof src); memset(&dst, 0, sizeof dst);
            src.wFormatTag = WAVE_FORMAT_PCM; src.nChannels = 2; src.nSamplesPerSec = 44100;
            src.wBitsPerSample = 16; src.nBlockAlign = 4; src.nAvgBytesPerSec = 176400;
            dst.wFormatTag = WAVE_FORMAT_PCM; dst.nChannels = 1; dst.nSamplesPerSec = 22050;
            dst.wBitsPerSample = 16; dst.nBlockAlign = 2; dst.nAvgBytesPerSec = 44100;
            r_sug = p_sug(NULL, &src, &dst, sizeof dst, 0x00010000u /* ACM_FORMATSUGGESTF_WFORMATTAG */);
            r_so  = p_so(&hst, NULL, &src, &dst, NULL, 0, 0, 0);
            if (r_so == 0 && hst) {
                r_ss = p_ss(hst, 1764, &dst_sz, 0 /* ACM_STREAMSIZEF_SOURCE */);
                p_sc(hst, 0);
            }
        }
        if (hacm) FreeLibrary(hacm);
        g_ret = 1; g_err = 0;
        ROW("ver=%d met=%u:%d,bad=%u sug=%u so=%u ss=%u:%d",
            (int)(ver != 0), m_ok, (int)(max_fmt >= sizeof(WAVEFORMATEX)), m_bad,
            r_sug, r_so, r_ss, (int)(dst_sz > 0));
    }

    /* S135-WO-78: DbgHelp UnDecorateSymbolName + ImageNtHeader + ImageDirectoryEntryToData + SymGet/SetOptions */
    if (CASE("S135-WO-78.dbghelp_undecorate_image_nt_header_and_sym_opts")) {
        typedef DWORD (WINAPI *fn_und)(PCSTR, PSTR, DWORD, DWORD);
        typedef PIMAGE_NT_HEADERS (WINAPI *fn_nth)(PVOID);
        typedef PVOID (WINAPI *fn_dir)(PVOID, BOOLEAN, USHORT, PULONG);
        typedef DWORD (WINAPI *fn_go)(void);
        typedef DWORD (WINAPI *fn_so)(DWORD);
        HMODULE hdbg = LoadLibraryW(L"dbghelp.dll");
        fn_und p_und = hdbg ? (fn_und)GET(hdbg, "UnDecorateSymbolName") : NULL;
        fn_nth p_nth = hdbg ? (fn_nth)GET(hdbg, "ImageNtHeader") : NULL;
        fn_dir p_dir = hdbg ? (fn_dir)GET(hdbg, "ImageDirectoryEntryToData") : NULL;
        fn_go  p_go  = hdbg ? (fn_go)GET(hdbg, "SymGetOptions") : NULL;
        fn_so  p_so  = hdbg ? (fn_so)GET(hdbg, "SymSetOptions") : NULL;
        char u1[128] = "-", u2[128] = "-", u3[32] = "-", u4[64] = "-";
        DWORD r1 = 0, r2 = 0, r3 = 0, r4 = 0, dsz = 0, opt_old = 0, opt_new = 0;
        int nth_ok = 0, nth_bad = 0, dir_ok = 0, dir_oob = 0;

        if (p_und) {
            r1 = p_und("?foo@@YAHH@Z", u1, sizeof u1, 0 /* UNDNAME_COMPLETE */);
            r2 = p_und("?foo@@YAHH@Z", u2, sizeof u2, 0x1000 /* UNDNAME_NAME_ONLY */);
            r3 = p_und("plain_sym", u3, sizeof u3, 0);
            r4 = p_und("?bar@Cls@@QEAAXPEBD@Z", u4, sizeof u4, 0x1000);
        }
        if (p_nth && p_dir) {
            HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
            BYTE junk[64]; memset(junk, 0, sizeof junk);
            nth_ok  = (p_nth(hk32) != NULL);
            nth_bad = (p_nth(junk) != NULL);
            dir_ok  = (p_dir(hk32, TRUE, IMAGE_DIRECTORY_ENTRY_EXPORT, &dsz) != NULL && dsz > 0);
            dir_oob = (p_dir(hk32, TRUE, 99, &dsz) != NULL);
        }
        if (p_go && p_so) {
            opt_old = p_go();
            p_so(opt_old | 0x10 /* SYMOPT_DEFERRED_LOADS */);
            opt_new = p_go();
            p_so(opt_old);
        }
        if (hdbg) FreeLibrary(hdbg);
        g_ret = 1; g_err = 0;
        ROW("u1=%lu[%s] u2=%lu[%s] u3=%lu[%s] u4=%lu[%s] nth=%d,%d dir=%d,%d opt=%d",
            (unsigned long)r1, u1, (unsigned long)r2, u2, (unsigned long)r3, u3,
            (unsigned long)r4, u4, nth_ok, nth_bad, dir_ok, dir_oob, (int)((opt_new & 0x10) != 0));
    }

    /* S135-WO-79: SetupAPI SetupOpenInfFileW (%Strings% expansion, field 0..N, GetIntField, LineCount, bad style) */
    if (CASE("S135-WO-79.setupapi_open_inf_strings_fields_and_bad_style")) {
        typedef struct { PVOID Inf; PVOID CurrentInf; UINT Section; UINT Line; } S135_INFCTX;
        typedef PVOID (WINAPI *fn_open)(PCWSTR, PCWSTR, DWORD, PUINT);
        typedef void  (WINAPI *fn_close)(PVOID);
        typedef LONG  (WINAPI *fn_lc)(PVOID, PCWSTR);
        typedef BOOL  (WINAPI *fn_fl)(PVOID, PCWSTR, PCWSTR, S135_INFCTX *);
        typedef DWORD (WINAPI *fn_fc)(S135_INFCTX *);
        typedef BOOL  (WINAPI *fn_sf)(S135_INFCTX *, DWORD, PWSTR, DWORD, PDWORD);
        typedef BOOL  (WINAPI *fn_if)(S135_INFCTX *, DWORD, PINT);
        HMODULE hsu = LoadLibraryW(L"setupapi.dll");
        fn_open  p_open  = hsu ? (fn_open)GET(hsu, "SetupOpenInfFileW") : NULL;
        fn_close p_close = hsu ? (fn_close)GET(hsu, "SetupCloseInfFile") : NULL;
        fn_lc    p_lc    = hsu ? (fn_lc)GET(hsu, "SetupGetLineCountW") : NULL;
        fn_fl    p_fl    = hsu ? (fn_fl)GET(hsu, "SetupFindFirstLineW") : NULL;
        fn_fc    p_fc    = hsu ? (fn_fc)GET(hsu, "SetupGetFieldCount") : NULL;
        fn_sf    p_sf    = hsu ? (fn_sf)GET(hsu, "SetupGetStringFieldW") : NULL;
        fn_if    p_if    = hsu ? (fn_if)GET(hsu, "SetupGetIntField") : NULL;
        WCHAR fp[MAX_PATH], fbad[MAX_PATH];
        const char *inf =
            "[Version]\r\nSignature=\"$WINDOWS NT$\"\r\n"
            "[Sec1]\r\nKeyA=%Val1%, 42, tail\r\nKeyB=second\r\n"
            "[Strings]\r\nVal1=\"Expanded\"\r\n";
        const char *bad_inf = "[NotVersion]\r\nFoo=Bar\r\n";
        LONG lc1 = -9, lc_mis = -9;
        DWORD fc = 0, req_sm = 0, e_sm = 0, e_bad = 0;
        int iv = -1;
        BOOL fl = 0, sf0 = 0, sf1 = 0, sf_sm = 0, gi = 0;
        WCHAR b0[32] = {0}, b1[32] = {0}, bsm[2] = {0};
        char s0[32] = "-", s1[32] = "-", eb[2][16];

        path_in(fp, L"s135_test.inf");
        path_in(fbad, L"s135_bad.inf");
        write_file_bytes(fp, inf, (DWORD)strlen(inf));
        write_file_bytes(fbad, bad_inf, (DWORD)strlen(bad_inf));
        if (p_open && p_close && p_lc && p_fl && p_fc && p_sf && p_if) {
            UINT errline = 0;
            PVOID hinf = p_open(fp, NULL, 2 /* INF_STYLE_WIN4 */, &errline);
            if (hinf != INVALID_HANDLE_VALUE) {
                S135_INFCTX ctx;
                lc1    = p_lc(hinf, L"Sec1");
                lc_mis = p_lc(hinf, L"NoSuchSec");
                fl = p_fl(hinf, L"Sec1", L"KeyA", &ctx);
                if (fl) {
                    fc  = p_fc(&ctx);
                    sf0 = p_sf(&ctx, 0, b0, 32, NULL); w2a(b0, s0, sizeof s0);
                    sf1 = p_sf(&ctx, 1, b1, 32, NULL); w2a(b1, s1, sizeof s1);
                    SetLastError(S135_SENT); sf_sm = p_sf(&ctx, 1, bsm, 2, &req_sm); e_sm = GetLastError();
                    gi  = p_if(&ctx, 2, &iv);
                }
                p_close(hinf);
            }
            SetLastError(S135_SENT);
            hinf = p_open(fbad, NULL, 2 /* INF_STYLE_WIN4 */, &errline);
            e_bad = GetLastError();
            if (hinf != INVALID_HANDLE_VALUE) p_close(hinf);
        }
        DeleteFileW(fp); DeleteFileW(fbad);
        if (hsu) FreeLibrary(hsu);
        g_ret = 1; g_err = 0;
        ROW("lc=%ld,%ld fl=%d fc=%lu f0=%d[%s] f1=%d[%s] sm=%d/%s:%lu int=%d:%d bad=%s",
            (long)lc1, (long)lc_mis, fl, (unsigned long)fc, sf0, s0, sf1, s1,
            sf_sm, fe(e_sm, eb[0]), (unsigned long)req_sm, gi, iv, fe(e_bad, eb[1]));
    }

    /* S135-WO-80: Cabinet Compression API CreateCompressor / Compress / Decompress (MSZIP, XPRESS, LZMS, bad alg) */
    if (CASE("S135-WO-80.cabinet_compression_api_mszip_xpress_lzms_badalg")) {
        typedef BOOL (WINAPI *fn_cc)(DWORD, void *, PVOID *);
        typedef BOOL (WINAPI *fn_c)(PVOID, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
        typedef BOOL (WINAPI *fn_cd)(DWORD, void *, PVOID *);
        typedef BOOL (WINAPI *fn_d)(PVOID, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
        typedef BOOL (WINAPI *fn_cl)(PVOID);
        HMODULE hcab = LoadLibraryW(L"cabinet.dll");
        fn_cc p_cc = hcab ? (fn_cc)GET(hcab, "CreateCompressor") : NULL;
        fn_c  p_c  = hcab ? (fn_c)GET(hcab, "Compress") : NULL;
        fn_cd p_cd = hcab ? (fn_cd)GET(hcab, "CreateDecompressor") : NULL;
        fn_d  p_d  = hcab ? (fn_d)GET(hcab, "Decompress") : NULL;
        fn_cl p_clc = hcab ? (fn_cl)GET(hcab, "CloseCompressor") : NULL;
        fn_cl p_cld = hcab ? (fn_cl)GET(hcab, "CloseDecompressor") : NULL;
        BYTE src[256], cmp[1024], dst[256];
        int i, algs[3] = { 2 /* MSZIP */, 3 /* XPRESS */, 5 /* LZMS */ };
        int rt[3] = {0, 0, 0};
        BOOL q0 = 0, bad_a = 0;
        DWORD e_q0 = 0, e_bad = 0;
        SIZE_T csz0 = 0;
        char eb[2][16];

        for (i = 0; i < 256; i++) src[i] = (BYTE)('a' + (i % 7));
        if (p_cc && p_c && p_cd && p_d && p_clc && p_cld) {
            PVOID hbad = NULL;
            SetLastError(S135_SENT); bad_a = p_cc(99, NULL, &hbad); e_bad = GetLastError();
            if (hbad) p_clc(hbad);
            for (i = 0; i < 3; i++) {
                PVOID hc = NULL, hd = NULL;
                SIZE_T csz = 0, dsz = 0;
                if (p_cc((DWORD)algs[i], NULL, &hc) && hc) {
                    if (i == 0) {
                        SetLastError(S135_SENT);
                        q0 = p_c(hc, src, sizeof src, NULL, 0, &csz0);
                        e_q0 = GetLastError();
                    }
                    if (p_c(hc, src, sizeof src, cmp, sizeof cmp, &csz) &&
                        p_cd((DWORD)algs[i], NULL, &hd) && hd) {
                        memset(dst, 0, sizeof dst);
                        if (p_d(hd, cmp, csz, dst, sizeof dst, &dsz) &&
                            dsz == sizeof src && memcmp(src, dst, sizeof src) == 0)
                            rt[i] = 1;
                        p_cld(hd);
                    }
                    p_clc(hc);
                }
            }
        }
        if (hcab) FreeLibrary(hcab);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s q0=%d/%s:%d rt=%d,%d,%d",
            bad_a, fe(e_bad, eb[0]), q0, fe(e_q0, eb[1]), (int)(csz0 > 0), rt[0], rt[1], rt[2]);
    }

    /* S135-WO-81: WinINet InternetTimeFrom/ToSystemTimeW & InternetCanonicalizeUrlW lenient dates & flags */
    if (CASE("S135-WO-81.wininet_time_parse_rfc_and_canonicalize_url_flags")) {
        typedef BOOL (WINAPI *fn_t2s)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
        typedef BOOL (WINAPI *fn_s2t)(LPCWSTR, SYSTEMTIME *, DWORD);
        typedef BOOL (WINAPI *fn_can)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
        HMODULE hinet = LoadLibraryW(L"wininet.dll");
        fn_t2s p_t2s = hinet ? (fn_t2s)GET(hinet, "InternetTimeFromSystemTimeW") : NULL;
        fn_s2t p_s2t = hinet ? (fn_s2t)GET(hinet, "InternetTimeToSystemTimeW") : NULL;
        fn_can p_can = hinet ? (fn_can)GET(hinet, "InternetCanonicalizeUrlW") : NULL;
        SYSTEMTIME st_in, st1, st2, st3, st_bad;
        WCHAR tbuf[64] = {0}, ubuf[128] = {0};
        char ts[64] = "-", u1[64] = "-", u2[64] = "-", eb[2][16];
        BOOL f1 = 0, p1 = 0, p2 = 0, p3 = 0, pbad = 0, c1 = 0, c2 = 0, c_sm = 0;
        DWORD ulen = 128, usm = 4, e_bad = 0, e_sm = 0;

        memset(&st_in, 0, sizeof st_in);
        st_in.wYear = 2025; st_in.wMonth = 3; st_in.wDay = 15; st_in.wDayOfWeek = 6;
        st_in.wHour = 12; st_in.wMinute = 34; st_in.wSecond = 56;
        memset(&st1, 0, sizeof st1); memset(&st2, 0, sizeof st2); memset(&st3, 0, sizeof st3); memset(&st_bad, 0, sizeof st_bad);

        if (p_t2s && p_s2t && p_can) {
            f1 = p_t2s(&st_in, 0 /* INTERNET_RFC1123_FORMAT */, tbuf, sizeof tbuf);
            w2a(tbuf, ts, sizeof ts);
            p1 = p_s2t(L"Sat, 15 Mar 2025 12:34:56 GMT", &st1, 0);
            p2 = p_s2t(L"Saturday, 15-Mar-25 12:34:56 GMT", &st2, 0); /* RFC850 */
            p3 = p_s2t(L"Sat Mar 15 12:34:56 2025", &st3, 0);         /* asctime */
            SetLastError(S135_SENT); pbad = p_s2t(L"not a date", &st_bad, 0); e_bad = GetLastError();

            ulen = 128; c1 = p_can(L"http://host/a b/c/../d", ubuf, &ulen, 0); w2a(ubuf, u1, sizeof u1);
            ulen = 128; c2 = p_can(L"http://host/a%20b", ubuf, &ulen, 0x10000000u /* ICU_DECODE */); w2a(ubuf, u2, sizeof u2);
            SetLastError(S135_SENT); c_sm = p_can(L"http://host/abcdef", ubuf, &usm, 0); e_sm = GetLastError();
        }
        if (hinet) FreeLibrary(hinet);
        g_ret = 1; g_err = 0;
        ROW("fmt=%d[%s] p=%d:%u-%u-%u,%d:%u,%d:%u,bad=%d/%s can=%d[%s],%d[%s],sm=%d/%s:%lu",
            f1, ts, p1, st1.wYear, st1.wMonth, st1.wDay, p2, st2.wYear, p3, st3.wYear,
            pbad, fe(e_bad, eb[0]), c1, u1, c2, u2, c_sm, fe(e_sm, eb[1]), (unsigned long)usm);
    }

    if (hbc) FreeLibrary(hbc);
}

static const Group g_groups[] = {
    { "env",                  grp_env,                   0, 0, 10000 },
    { "s135_reprobe",         grp_s135_reprobe,          0, 0, 15000 },
    { "s135_nt_k32",          grp_s135_nt_k32,           0, 0, 20000 },
    { "s135_reg_nls_crt",     grp_s135_reg_nls_crt,      0, 0, 20000 },
    { "s135_ui_gdi",          grp_s135_ui_gdi,           0, 0, 20000 },
    { "s135_com_shell_propsys", grp_s135_com_shell_propsys, 0, 0, 20000 },
    { "s135_crypto_net_media", grp_s135_crypto_net_media, 0, 0, 20000 },
};

int main(int argc, char **argv)
{
    (void)ROWST; (void)SKIPROW;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof *g_groups), "s135");
}
