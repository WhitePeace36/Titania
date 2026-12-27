/*
 * sweep132_oracle.c - Sweep 132 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Part A (S132-RP-01): 1 mandatory follow-up re-probe
 *     RP-01: CryptStringToBinaryW/A small-buffer matrix ("3q2+7w==", "AQIDBAU=", "AQIDBAUG",
 *            HEX) across cb=0..6 and BASE64 / BASE64_ANY / HEX to map exact 13 vs 234 rule
 *
 *   Part B (S132-WO-01..84): 84 brand-new weird/lenient & real-OSS Win11 26100 probes (ZERO overlap
 *   with Sweeps 119-131):
 *     Grp 2 (WO-01..14): NT / Process / Token / ACL / Job / EventLog / Services (14 probes)
 *     Grp 3 (WO-15..28): File / Volume / NamedPipe / Mailslot / Console / Serial (14 probes)
 *     Grp 4 (WO-29..44): GDI / Fonts / Regions / Metafile / Printing / ICM / DirectWrite (16 probes)
 *     Grp 5 (WO-45..60): User32 / Dialog / Menu / Clipboard / Cursor / Icon / Timer / Hooks (16 probes)
 *     Grp 6 (WO-61..84): COM / OLE / Shell / Shlwapi / MSI / Cabinet / Crypto / Net / CRT (24 probes)
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <errno.h>
#include <math.h>
#include <time.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>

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
#pragma comment(lib, "uuid.lib")
#endif

#define S132_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S132_SENT || e == SEED) { strcpy(b, "kept"); return b; }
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

static LRESULT CALLBACK s132_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s132_reg_class(const WCHAR *cls, int cls_extra, int wnd_extra)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s132_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.cbClsExtra = cls_extra;
    wc.cbWndExtra = wnd_extra;
    return RegisterClassW(&wc);
}

static HBITMAP s132_make_dib32(int w, int h, DWORD **bits_out)
{
    BITMAPINFO bi;
    void *bits = NULL;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    HBITMAP hb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bits_out) *bits_out = (DWORD *)bits;
    return hb;
}

/* ============================================================================
 * GROUP 1: Mandatory Follow-Up Re-Probe (S132-RP-01)
 * ============================================================================ */

static void grp_s132_reprobe(int arg)
{
    (void)arg;

    /* S132-RP-01: CryptStringToBinaryW / A small-buffer matrix across cb=0..6
     * on 4-byte ("3q2+7w=="), 5-byte ("AQIDBAU="), 6-byte ("AQIDBAUG"), and HEX */
    if (CASE("S132-RP-01.crypt_string_to_binary_smallbuf_matrix")) {
        static const WCHAR *const b64w[3] = { L"3q2+7w==", L"AQIDBAU=", L"AQIDBAUG" };
        static const char  *const b64a[3] = {  "3q2+7w==",  "AQIDBAU=",  "AQIDBAUG" };
        static const WCHAR *const hexw[3] = { L"de ad be ef", L"01 02 03 04 05", L"01 02 03 04 05 06" };
        static const char  *const hexa[3] = {  "de ad be ef",  "01 02 03 04 05",  "01 02 03 04 05 06" };
        char out[4096];
        int pos = 0, si, cb;
        BYTE buf[16];
        char eb[16];

        /* W + BASE64 */
        pos += snprintf(out + pos, sizeof out - (size_t)pos, "Wb64=");
        for (si = 0; si < 3; si++) {
            if (si) pos += snprintf(out + pos, sizeof out - (size_t)pos, "|");
            for (cb = 0; cb <= 6; cb++) {
                DWORD c = (DWORD)cb;
                SetLastError(S132_SENT);
                BOOL ok = CryptStringToBinaryW(b64w[si], 0, CRYPT_STRING_BASE64, buf, &c, NULL, NULL);
                DWORD e = GetLastError();
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d/%s:%lu",
                                cb ? "," : "", ok ? 1 : 0, ok ? "0" : fe(e, eb), (unsigned long)c);
            }
        }
        /* W + BASE64_ANY */
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " Wany=");
        for (si = 0; si < 3; si++) {
            if (si) pos += snprintf(out + pos, sizeof out - (size_t)pos, "|");
            for (cb = 0; cb <= 6; cb++) {
                DWORD c = (DWORD)cb;
                SetLastError(S132_SENT);
                BOOL ok = CryptStringToBinaryW(b64w[si], 0, CRYPT_STRING_BASE64_ANY, buf, &c, NULL, NULL);
                DWORD e = GetLastError();
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d/%s:%lu",
                                cb ? "," : "", ok ? 1 : 0, ok ? "0" : fe(e, eb), (unsigned long)c);
            }
        }
        /* A + BASE64 */
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " Ab64=");
        for (si = 0; si < 3; si++) {
            if (si) pos += snprintf(out + pos, sizeof out - (size_t)pos, "|");
            for (cb = 0; cb <= 6; cb++) {
                DWORD c = (DWORD)cb;
                SetLastError(S132_SENT);
                BOOL ok = CryptStringToBinaryA(b64a[si], 0, CRYPT_STRING_BASE64, buf, &c, NULL, NULL);
                DWORD e = GetLastError();
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d/%s:%lu",
                                cb ? "," : "", ok ? 1 : 0, ok ? "0" : fe(e, eb), (unsigned long)c);
            }
        }
        /* W + HEX */
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " Whex=");
        for (si = 0; si < 3; si++) {
            if (si) pos += snprintf(out + pos, sizeof out - (size_t)pos, "|");
            for (cb = 0; cb <= 6; cb++) {
                DWORD c = (DWORD)cb;
                SetLastError(S132_SENT);
                BOOL ok = CryptStringToBinaryW(hexw[si], 0, CRYPT_STRING_HEX, buf, &c, NULL, NULL);
                DWORD e = GetLastError();
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d/%s:%lu",
                                cb ? "," : "", ok ? 1 : 0, ok ? "0" : fe(e, eb), (unsigned long)c);
            }
        }
        /* A + HEX (just 4-byte) */
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " Ahex0=");
        for (cb = 0; cb <= 5; cb++) {
            DWORD c = (DWORD)cb;
            SetLastError(S132_SENT);
            BOOL ok = CryptStringToBinaryA(hexa[0], 0, CRYPT_STRING_HEX, buf, &c, NULL, NULL);
            DWORD e = GetLastError();
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d/%s:%lu",
                            cb ? "," : "", ok ? 1 : 0, ok ? "0" : fe(e, eb), (unsigned long)c);
        }

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }
}

/* ============================================================================
 * GROUP 2: NT / Process / Token / ACL / Job / EventLog / Services (WO-01..14)
 * ============================================================================ */

static void grp_s132_ntsec(int arg)
{
    (void)arg;

    /* S132-WO-01: CreateProcessW quoted exe with spaces, lpApplicationName precedence,
     * CREATE_SUSPENDED + ResumeThread count + STILL_ACTIVE (259) */
    if (CASE("S132-WO-01.k32_createprocess_quoted_cmd_and_precedence")) {
        WCHAR self[MAX_PATH], spdir[MAX_PATH], spexe[MAX_PATH], cmd[MAX_PATH * 2];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        DWORD ec1 = 999, ec2 = 999, ec_p0 = 999, ec_t0 = 999, ec_p1 = 999, ec_t1 = 999;
        DWORD r1 = 999, r2 = 999;
        BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE;

        GetModuleFileNameW(NULL, self, MAX_PATH);
        path_in(spdir, L"sp dir");
        CreateDirectoryW(spdir, NULL);
        _snwprintf(spexe, MAX_PATH, L"%ls\\s132 self.exe", spdir);
        spexe[MAX_PATH - 1] = 0;
        CopyFileW(self, spexe, FALSE);

        /* 1) lpApplicationName wins even when lpCommandLine argv[0] is garbage */
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        wcscpy(cmd, L"nonexistent_bogus_argv0 --s132-nop 7");
        ok1 = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        if (ok1) {
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &ec1);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }

        /* 2) lpApplicationName == NULL with quoted path containing spaces */
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" --s132-nop 9", spexe);
        ok2 = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        if (ok2) {
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &ec2);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }

        /* 3) CREATE_SUSPENDED: STILL_ACTIVE(259) on proc & thread, ResumeThread=1 then 0 */
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        wcscpy(cmd, L"x --s132-nop 11");
        ok3 = CreateProcessW(self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        if (ok3) {
            GetExitCodeProcess(pi.hProcess, &ec_p0);
            GetExitCodeThread(pi.hThread, &ec_t0);
            r1 = ResumeThread(pi.hThread);
            r2 = ResumeThread(pi.hThread);
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &ec_p1);
            GetExitCodeThread(pi.hThread, &ec_t1);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        DeleteFileW(spexe);
        RemoveDirectoryW(spdir);

        g_ret = 1; g_err = 0;
        ROW("app=%d:%lu sp=%d:%lu susp=%d:p0=%lu,t0=%lu,r=%lu,%lu,p1=%lu,t1=%lu",
            ok1, (unsigned long)ec1, ok2, (unsigned long)ec2, ok3,
            (unsigned long)ec_p0, (unsigned long)ec_t0, (unsigned long)r1, (unsigned long)r2,
            (unsigned long)ec_p1, (unsigned long)ec_t1);
    }

    /* S132-WO-02: CreateProcessW STARTF_USESTDHANDLES with INVALID_HANDLE_VALUE vs NULL */
    if (CASE("S132-WO-02.k32_createprocess_stdhandles_invalid_vs_null")) {
        WCHAR self[MAX_PATH], cmd[MAX_PATH];
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE pr = NULL, pw = NULL;
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        char got1[64] = "-", got2[64] = "-";
        BOOL ok1 = FALSE, ok2 = FALSE;
        DWORD nr = 0;

        GetModuleFileNameW(NULL, self, MAX_PATH);

        /* 1) bInheritHandles=TRUE, in=INVALID, out=NULL, err=pipe */
        if (CreatePipe(&pr, &pw, &sa, 0)) {
            SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = INVALID_HANDLE_VALUE;
            si.hStdOutput = NULL;
            si.hStdError = pw;
            memset(&pi, 0, sizeof pi);
            wcscpy(cmd, L"x --s132-std");
            ok1 = CreateProcessW(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CloseHandle(pw); pw = NULL;
            if (ok1) {
                WaitForSingleObject(pi.hProcess, 5000);
                if (ReadFile(pr, got1, sizeof got1 - 1, &nr, NULL) && nr > 0) got1[nr] = 0;
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            }
            CloseHandle(pr); pr = NULL;
        }

        /* 2) bInheritHandles=FALSE with STARTF_USESTDHANDLES */
        if (CreatePipe(&pr, &pw, &sa, 0)) {
            SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = INVALID_HANDLE_VALUE;
            si.hStdOutput = NULL;
            si.hStdError = pw;
            memset(&pi, 0, sizeof pi);
            wcscpy(cmd, L"x --s132-std");
            ok2 = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CloseHandle(pw); pw = NULL;
            if (ok2) {
                WaitForSingleObject(pi.hProcess, 5000);
                if (ReadFile(pr, got2, sizeof got2 - 1, &nr, NULL) && nr > 0) got2[nr] = 0;
                else strcpy(got2, "empty");
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            }
            CloseHandle(pr); pr = NULL;
        }

        g_ret = 1; g_err = 0;
        ROW("inh1=%d:%s inh0=%d:%s", ok1, got1, ok2, got2);
    }

    /* S132-WO-03: OpenProcess / OpenThread on PID 0, PID 4, invalid PID/TID, access=0 */
    if (CASE("S132-WO-03.k32_openprocess_openthread_pid0_pid4_invalid")) {
        DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
        HANDLE hp0, hp4, hpi, hpo, hps0, hpsl, ht0, hti, hts0, htsl;
        DWORD ep0, ep4, epi, epo, eps0, epsl, et0, eti, ets0, etsl;
        char b[10][16];

        SetLastError(S132_SENT); hp0  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0); ep0 = GetLastError();
        SetLastError(S132_SENT); hp4  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4); ep4 = GetLastError();
        SetLastError(S132_SENT); hpi  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0xFFFFFFFCu); epi = GetLastError();
        SetLastError(S132_SENT); hpo  = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 3); epo = GetLastError();
        SetLastError(S132_SENT); hps0 = OpenProcess(0, FALSE, pid); eps0 = GetLastError();
        SetLastError(S132_SENT); hpsl = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); epsl = GetLastError();
        SetLastError(S132_SENT); ht0  = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0); et0 = GetLastError();
        SetLastError(S132_SENT); hti  = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0xFFFFFFFCu); eti = GetLastError();
        SetLastError(S132_SENT); hts0 = OpenThread(0, FALSE, tid); ets0 = GetLastError();
        SetLastError(S132_SENT); htsl = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid); etsl = GetLastError();

        if (hp0) CloseHandle(hp0);
        if (hp4) CloseHandle(hp4);
        if (hpi) CloseHandle(hpi);
        if (hpo) CloseHandle(hpo);
        if (hps0) CloseHandle(hps0);
        if (hpsl) CloseHandle(hpsl);
        if (ht0) CloseHandle(ht0);
        if (hti) CloseHandle(hti);
        if (hts0) CloseHandle(hts0);
        if (htsl) CloseHandle(htsl);

        g_ret = 1; g_err = 0;
        ROW("p0=%d/%s p4=%d/%s pi=%d/%s po=%d/%s ps0=%d/%s psl=%d/%s t0=%d/%s ti=%d/%s ts0=%d/%s tsl=%d/%s",
            hp0!=NULL, fe(ep0,b[0]), hp4!=NULL, fe(ep4,b[1]), hpi!=NULL, fe(epi,b[2]), hpo!=NULL, fe(epo,b[3]),
            hps0!=NULL, fe(eps0,b[4]), hpsl!=NULL, fe(epsl,b[5]),
            ht0!=NULL, fe(et0,b[6]), hti!=NULL, fe(eti,b[7]), hts0!=NULL, fe(ets0,b[8]), htsl!=NULL, fe(etsl,b[9]));
    }

    /* S132-WO-04: DuplicateTokenEx TokenPrimary/Impersonation x Security levels & invalid types */
    if (CASE("S132-WO-04.advapi_duplicatetokenex_types_and_levels")) {
        HANDLE tok = NULL, d[8] = {0};
        BOOL ok[8] = {0};
        DWORD er[8] = {0};
        BOOL imp_id = FALSE;
        DWORD e_imp_id = 0;
        char b[9][16];

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok)) {
            SetLastError(S132_SENT); ok[0] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityAnonymous, TokenPrimary, &d[0]); er[0] = GetLastError();
            SetLastError(S132_SENT); ok[1] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityIdentification, TokenPrimary, &d[1]); er[1] = GetLastError();
            SetLastError(S132_SENT); ok[2] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &d[2]); er[2] = GetLastError();
            SetLastError(S132_SENT); ok[3] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, (SECURITY_IMPERSONATION_LEVEL)99, TokenPrimary, &d[3]); er[3] = GetLastError();
            SetLastError(S132_SENT); ok[4] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityImpersonation, (TOKEN_TYPE)0, &d[4]); er[4] = GetLastError();
            SetLastError(S132_SENT); ok[5] = DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityImpersonation, (TOKEN_TYPE)3, &d[5]); er[5] = GetLastError();
            SetLastError(S132_SENT); ok[6] = DuplicateTokenEx(tok, MAXIMUM_ALLOWED, NULL, SecurityIdentification, TokenImpersonation, &d[6]); er[6] = GetLastError();
            SetLastError(S132_SENT); ok[7] = DuplicateTokenEx(tok, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityAnonymous, TokenImpersonation, &d[7]); er[7] = GetLastError();
            if (ok[6] && d[6]) {
                SetLastError(S132_SENT);
                imp_id = ImpersonateLoggedOnUser(d[6]);
                e_imp_id = GetLastError();
                if (imp_id) RevertToSelf();
            }
            for (int i = 0; i < 8; i++) if (d[i]) CloseHandle(d[i]);
            CloseHandle(tok);
        }

        g_ret = 1; g_err = 0;
        ROW("pa=%d/%s pi=%d/%s pm=%d/%s p99=%d/%s t0=%d/%s t3=%d/%s im=%d/%s ia=%d/%s ilu=%d/%s",
            ok[0], fe(er[0],b[0]), ok[1], fe(er[1],b[1]), ok[2], fe(er[2],b[2]), ok[3], fe(er[3],b[3]),
            ok[4], fe(er[4],b[4]), ok[5], fe(er[5],b[5]), ok[6], fe(er[6],b[6]), ok[7], fe(er[7],b[7]),
            imp_id, fe(e_imp_id,b[8]));
    }

    /* S132-WO-05: CreateRestrictedToken flags & IsTokenRestricted */
    if (CASE("S132-WO-05.advapi_create_restricted_token_flags")) {
        HANDLE tok = NULL, r0 = NULL, rm = NULL, rl = NULL, rw = NULL, rb = NULL, rn = NULL;
        BOOL ok0 = 0, okm = 0, okl = 0, okw = 0, okb = 0, okn = 0;
        DWORD e0 = 0, em = 0, el = 0, ew = 0, eb = 0, en = 0;
        BOOL is_orig = -1, is_r0 = -1, is_rm = -1, is_rw = -1;
        char b[6][16];

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &tok)) {
            is_orig = IsTokenRestricted(tok);
            SetLastError(S132_SENT); ok0 = CreateRestrictedToken(tok, 0, 0, NULL, 0, NULL, 0, NULL, &r0); e0 = GetLastError();
            if (ok0 && r0) { is_r0 = IsTokenRestricted(r0); CloseHandle(r0); }
            SetLastError(S132_SENT); okm = CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rm); em = GetLastError();
            if (okm && rm) { is_rm = IsTokenRestricted(rm); CloseHandle(rm); }
            SetLastError(S132_SENT); okl = CreateRestrictedToken(tok, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &rl); el = GetLastError();
            if (okl && rl) CloseHandle(rl);
            SetLastError(S132_SENT); okw = CreateRestrictedToken(tok, WRITE_RESTRICTED, 0, NULL, 0, NULL, 0, NULL, &rw); ew = GetLastError();
            if (okw && rw) { is_rw = IsTokenRestricted(rw); CloseHandle(rw); }
            SetLastError(S132_SENT); okb = CreateRestrictedToken(tok, 0x8000u, 0, NULL, 0, NULL, 0, NULL, &rb); eb = GetLastError();
            if (okb && rb) CloseHandle(rb);
            SetLastError(S132_SENT); okn = CreateRestrictedToken(tok, 0, 1, NULL, 0, NULL, 0, NULL, &rn); en = GetLastError();
            if (okn && rn) CloseHandle(rn);
            CloseHandle(tok);
        }

        g_ret = 1; g_err = 0;
        ROW("orig=%d f0=%d/%s:%d dmp=%d/%s:%d lua=%d/%s wr=%d/%s:%d bad=%d/%s ns=%d/%s",
            is_orig, ok0, fe(e0,b[0]), is_r0, okm, fe(em,b[1]), is_rm,
            okl, fe(el,b[2]), okw, fe(ew,b[3]), is_rw, okb, fe(eb,b[4]), okn, fe(en,b[5]));
    }

    /* S132-WO-06: GetTokenInformation cb=0, cb=retLen-1, exact-fit for Elevation/Integrity/Session/AppContainer */
    if (CASE("S132-WO-06.advapi_token_info_elev_integ_sess_appc")) {
        HANDLE tok = NULL;
        /* TokenSessionId=12, TokenElevationType=18, TokenElevation=20, TokenVirtualizationAllowed=23,
         * TokenIntegrityLevel=25, TokenUIAccess=26, TokenIsAppContainer=29 */
        static const int cls[7] = { 12, 18, 20, 23, 25, 26, 29 };
        char out[512];
        int pos = 0, i;

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            for (i = 0; i < 7; i++) {
                BYTE buf[256];
                DWORD l0 = 999, lm = 999, le = 999;
                BOOL ok0, okm = 0, oke = 0;
                DWORD e0, em = 0, ee = 0;
                char b0[16], bm[16], be[16];
                SetLastError(S132_SENT);
                ok0 = GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)cls[i], NULL, 0, &l0);
                e0 = GetLastError();
                if (l0 > 0 && l0 <= sizeof buf) {
                    SetLastError(S132_SENT);
                    okm = GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)cls[i], buf, l0 - 1, &lm);
                    em = GetLastError();
                    SetLastError(S132_SENT);
                    oke = GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)cls[i], buf, l0, &le);
                    ee = GetLastError();
                }
                /* For TokenIntegrityLevel (25), bucket size > 0 instead of exact SID bytes if variable */
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%sc%d=%d/%s:%lu,%d/%s,%d/%s:%d",
                                i ? " " : "", cls[i], ok0, fe(e0,b0),
                                (unsigned long)(cls[i] == 25 ? (l0 >= 28 ? 28 : l0) : l0),
                                okm, fe(em,bm), oke, fe(ee,be), le == l0);
            }
            CloseHandle(tok);
        }

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S132-WO-07: InitializeAcl undersize/unaligned/max + AddAccessAllowedAceEx/DeniedEx + AddAce + DeleteAce */
    if (CASE("S132-WO-07.advapi_acl_ace_ex_flags_order_delete")) {
        BYTE mem[256], sidbuf[64];
        DWORD sidsz = sizeof sidbuf;
        PACL pacl = (PACL)mem;
        BOOL i0, i7, i8, i13, ibad, imax, a1 = 0, a2 = 0, ga0 = 0, ga1 = 0, del0 = 0, delo = 0;
        DWORD e0, e7, e8, e13, ebad, emax, edelo = 0;
        BYTE t0 = 99, fl0 = 0, t1 = 99, fl1 = 0;
        char b[7][16];

        CreateWellKnownSid(WinWorldSid, NULL, sidbuf, &sidsz);

        SetLastError(S132_SENT); i0   = InitializeAcl(pacl, 0, ACL_REVISION); e0 = GetLastError();
        SetLastError(S132_SENT); i7   = InitializeAcl(pacl, 7, ACL_REVISION); e7 = GetLastError();
        SetLastError(S132_SENT); i8   = InitializeAcl(pacl, 8, ACL_REVISION); e8 = GetLastError();
        SetLastError(S132_SENT); i13  = InitializeAcl(pacl, 13, ACL_REVISION); e13 = GetLastError();
        SetLastError(S132_SENT); ibad = InitializeAcl(pacl, 64, 9); ebad = GetLastError();
        SetLastError(S132_SENT); imax = InitializeAcl(pacl, 0x10000u, ACL_REVISION); emax = GetLastError();

        if (InitializeAcl(pacl, sizeof mem, ACL_REVISION)) {
            a1 = AddAccessDeniedAceEx(pacl, ACL_REVISION, OBJECT_INHERIT_ACE, FILE_WRITE_DATA, sidbuf);
            a2 = AddAccessAllowedAceEx(pacl, ACL_REVISION, CONTAINER_INHERIT_ACE, FILE_GENERIC_READ, sidbuf);
            ACE_HEADER *h0 = NULL, *h1 = NULL;
            ga0 = GetAce(pacl, 0, (void **)&h0);
            ga1 = GetAce(pacl, 1, (void **)&h1);
            if (ga0 && h0) { t0 = h0->AceType; fl0 = h0->AceFlags; }
            if (ga1 && h1) { t1 = h1->AceType; fl1 = h1->AceFlags; }
            del0 = DeleteAce(pacl, 0);
            SetLastError(S132_SENT);
            delo = DeleteAce(pacl, 5);
            edelo = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("i=0:%d/%s,7:%d/%s,8:%d/%s,13:%d/%s,r9:%d/%s,64k:%d/%s add=%d,%d ace=%d:%u/%u,%d:%u/%u del=%d,%d/%s",
            i0, fe(e0,b[0]), i7, fe(e7,b[1]), i8, fe(e8,b[2]), i13, fe(e13,b[3]),
            ibad, fe(ebad,b[4]), imax, fe(emax,b[5]),
            a1, a2, ga0, (unsigned)t0, (unsigned)fl0, ga1, (unsigned)t1, (unsigned)fl1,
            del0, delo, fe(edelo,b[6]));
    }

    /* S132-WO-08: AccessCheck unmapped GENERIC_READ vs MapGenericMask, NULL vs empty DACL, primary token */
    if (CASE("S132-WO-08.advapi_access_check_unmapped_generic_and_null_dacl")) {
        SECURITY_DESCRIPTOR sd;
        BYTE sidbuf[64], aclbuf[128], privbuf[256];
        DWORD sidsz = sizeof sidbuf, privsz, granted = 0;
        BOOL status = FALSE;
        HANDLE ptok = NULL, itok = NULL;
        GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        BOOL ok_gen = 0, ok_map = 0, ok_null = 0, ok_emp = 0, ok_max = 0, ok_pri = 0;
        DWORD e_gen = 0, e_map = 0, e_null = 0, e_emp = 0, e_max = 0, e_pri = 0;
        DWORD g_map = 0, g_max = 0;
        BOOL s_map = 0, s_null = 0, s_emp = 0, s_max = 0;
        char b[6][16];

        CreateWellKnownSid(WinWorldSid, NULL, sidbuf, &sidsz);
        OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok);
        if (ptok) DuplicateTokenEx(ptok, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &itok);

        if (ptok && itok && InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)) {
            SetSecurityDescriptorOwner(&sd, sidbuf, FALSE);
            SetSecurityDescriptorGroup(&sd, sidbuf, FALSE);
            InitializeAcl((PACL)aclbuf, sizeof aclbuf, ACL_REVISION);
            AddAccessAllowedAce((PACL)aclbuf, ACL_REVISION, FILE_GENERIC_READ, sidbuf);
            SetSecurityDescriptorDacl(&sd, TRUE, (PACL)aclbuf, FALSE);

            /* 1) Unmapped GENERIC_READ -> ERROR_GENERIC_NOT_MAPPED (1360) */
            privsz = sizeof privbuf; granted = 0; status = FALSE;
            SetLastError(S132_SENT);
            ok_gen = AccessCheck(&sd, itok, GENERIC_READ, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &granted, &status);
            e_gen = GetLastError();

            /* 2) Mapped GENERIC_READ -> allowed */
            DWORD acc = GENERIC_READ;
            MapGenericMask(&acc, &gm);
            privsz = sizeof privbuf; granted = 0; status = FALSE;
            SetLastError(S132_SENT);
            ok_map = AccessCheck(&sd, itok, acc, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &g_map, &s_map);
            e_map = GetLastError();

            /* 3) MAXIMUM_ALLOWED against FILE_GENERIC_READ DACL */
            privsz = sizeof privbuf;
            SetLastError(S132_SENT);
            ok_max = AccessCheck(&sd, itok, MAXIMUM_ALLOWED, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &g_max, &s_max);
            e_max = GetLastError();

            /* 4) Primary token -> ERROR_NO_IMPERSONATION_TOKEN (1309) */
            privsz = sizeof privbuf; granted = 0; status = FALSE;
            SetLastError(S132_SENT);
            ok_pri = AccessCheck(&sd, ptok, FILE_READ_DATA, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &granted, &status);
            e_pri = GetLastError();

            /* 5) NULL DACL -> everyone allowed */
            SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
            privsz = sizeof privbuf; granted = 0;
            SetLastError(S132_SENT);
            ok_null = AccessCheck(&sd, itok, FILE_WRITE_DATA, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &granted, &s_null);
            e_null = GetLastError();

            /* 6) Empty DACL -> everyone denied */
            InitializeAcl((PACL)aclbuf, sizeof aclbuf, ACL_REVISION);
            SetSecurityDescriptorDacl(&sd, TRUE, (PACL)aclbuf, FALSE);
            privsz = sizeof privbuf; granted = 0;
            SetLastError(S132_SENT);
            ok_emp = AccessCheck(&sd, itok, FILE_READ_DATA, &gm, (PPRIVILEGE_SET)privbuf, &privsz, &granted, &s_emp);
            e_emp = GetLastError();
        }
        if (itok) CloseHandle(itok);
        if (ptok) CloseHandle(ptok);

        g_ret = 1; g_err = 0;
        ROW("gen=%d/%s map=%d/%s:%d:%lX max=%d/%s:%d:%lX pri=%d/%s nd=%d/%s:%d ed=%d/%s:%d",
            ok_gen, fe(e_gen,b[0]), ok_map, fe(e_map,b[1]), s_map, (unsigned long)g_map,
            ok_max, fe(e_max,b[2]), s_max, (unsigned long)g_max,
            ok_pri, fe(e_pri,b[3]), ok_null, fe(e_null,b[4]), s_null, ok_emp, fe(e_emp,b[5]), s_emp);
    }

    /* S132-WO-09: CreateWellKnownSid undersized cbSid, pSid=NULL, invalid enum, IsWellKnownSid */
    if (CASE("S132-WO-09.advapi_wellknown_sid_domain_and_undersize")) {
        static const WELL_KNOWN_SID_TYPE types[6] = {
            WinWorldSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
            WinCreatorOwnerSid, WinAuthenticatedUserSid, WinMediumLabelSid
        };
        char out[512];
        int pos = 0, i;
        BYTE buf[68];
        char b0[16], bm[16];

        for (i = 0; i < 6; i++) {
            DWORD c0 = 0, cm, ce;
            BOOL ok0, okm, oke, iswk = FALSE;
            DWORD e0, em;
            SetLastError(S132_SENT); ok0 = CreateWellKnownSid(types[i], NULL, NULL, &c0); e0 = GetLastError();
            cm = c0 > 0 ? c0 - 1 : 0;
            SetLastError(S132_SENT); okm = CreateWellKnownSid(types[i], NULL, buf, &cm); em = GetLastError();
            ce = c0;
            oke = CreateWellKnownSid(types[i], NULL, buf, &ce);
            if (oke) iswk = IsWellKnownSid(buf, types[i]);
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%st%d=%d/%s:%lu,%d/%s,%d:%d",
                            i ? " " : "", (int)types[i], ok0, fe(e0,b0), (unsigned long)c0,
                            okm, fe(em,bm), oke, iswk);
        }
        /* pSid=NULL with cbSid=64, and invalid enum 999 */
        DWORD cn = 64, cb = 64;
        BOOL okn, okb;
        DWORD en, eb;
        SetLastError(S132_SENT); okn = CreateWellKnownSid(WinWorldSid, NULL, NULL, &cn); en = GetLastError();
        SetLastError(S132_SENT); okb = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)999, NULL, buf, &cb); eb = GetLastError();
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " np=%d/%s:%lu bad=%d/%s",
                        okn, fe(en,b0), (unsigned long)cn, okb, fe(eb,bm));

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S132-WO-10: EventLog OpenEventLog/RegisterEventSource/ReportEvent/Close NULL & bad args */
    if (CASE("S132-WO-10.advapi_eventlog_report_and_source_edges")) {
        HANDLE hel, hsrc;
        DWORD e_c0, e_d0, e_r0, e_n0, e_o0, e_rb = 0;
        BOOL c0, d0, r0, n0, o0, rb = 0;
        DWORD cnt = 0, old = 0;
        char b[6][16];

        SetLastError(S132_SENT); c0 = CloseEventLog(NULL); e_c0 = GetLastError();
        SetLastError(S132_SENT); d0 = DeregisterEventSource(NULL); e_d0 = GetLastError();
        SetLastError(S132_SENT); n0 = GetNumberOfEventLogRecords(NULL, &cnt); e_n0 = GetLastError();
        SetLastError(S132_SENT); o0 = GetOldestEventLogRecord(NULL, &old); e_o0 = GetLastError();
        SetLastError(S132_SENT); r0 = ReportEventW(NULL, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 0, NULL, NULL); e_r0 = GetLastError();

        hel = OpenEventLogW(NULL, L"Application");
        BOOL hel_ok = (hel != NULL);
        if (hel) CloseEventLog(hel);

        hsrc = RegisterEventSourceW(NULL, L"S132_TestSrc");
        BOOL hsrc_ok = (hsrc != NULL);
        if (hsrc) {
            /* Invalid wNumStrings=1 with lpStrings=NULL */
            SetLastError(S132_SENT);
            TRY { rb = ReportEventW(hsrc, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, NULL, NULL); e_rb = GetLastError(); } CATCH
            DeregisterEventSource(hsrc);
        }

        g_ret = 1; g_err = 0;
        ROW("c0=%d/%s d0=%d/%s n0=%d/%s o0=%d/%s r0=%d/%s app=%d src=%d rb=%d/%s",
            c0, fe(e_c0,b[0]), d0, fe(e_d0,b[1]), n0, fe(e_n0,b[2]), o0, fe(e_o0,b[3]),
            r0, fe(e_r0,b[4]), hel_ok, hsrc_ok, rb, fe(e_rb,b[5]));
    }

    /* S132-WO-11: SCM OpenServiceW missing/empty/slash, GetServiceKeyName/DisplayName, CloseServiceHandle(NULL) */
    if (CASE("S132-WO-11.advapi_scm_open_service_and_query_edges")) {
        SC_HANDLE scm, s_mis = NULL, s_emp = NULL, s_sl = NULL;
        DWORD e_mis = 0, e_emp = 0, e_sl = 0, e_c0 = 0, e_q0 = 0, e_kn = 0, e_dn = 0;
        BOOL c0, q0, kn = 0, dn = 0;
        WCHAR buf[64];
        DWORD cch = 64, need = 0;
        SERVICE_STATUS_PROCESS ssp;
        char b[7][16];

        SetLastError(S132_SENT); c0 = CloseServiceHandle(NULL); e_c0 = GetLastError();
        SetLastError(S132_SENT); q0 = QueryServiceStatusEx(NULL, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof ssp, &need); e_q0 = GetLastError();

        scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            SetLastError(S132_SENT); s_mis = OpenServiceW(scm, L"S132_NoSuchSvc_9999", SERVICE_QUERY_STATUS); e_mis = GetLastError();
            SetLastError(S132_SENT); s_emp = OpenServiceW(scm, L"", SERVICE_QUERY_STATUS); e_emp = GetLastError();
            SetLastError(S132_SENT); s_sl  = OpenServiceW(scm, L"bad/svc", SERVICE_QUERY_STATUS); e_sl = GetLastError();
            cch = 64; SetLastError(S132_SENT); kn = GetServiceKeyNameW(scm, L"S132_NoSuchDisp", buf, &cch); e_kn = GetLastError();
            cch = 64; SetLastError(S132_SENT); dn = GetServiceDisplayNameW(scm, L"S132_NoSuchSvc_9999", buf, &cch); e_dn = GetLastError();
            if (s_mis) CloseServiceHandle(s_mis);
            if (s_emp) CloseServiceHandle(s_emp);
            if (s_sl) CloseServiceHandle(s_sl);
            CloseServiceHandle(scm);
        }

        g_ret = 1; g_err = 0;
        ROW("scm=%d c0=%d/%s q0=%d/%s mis=%d/%s emp=%d/%s sl=%d/%s kn=%d/%s dn=%d/%s",
            scm != NULL, c0, fe(e_c0,b[0]), q0, fe(e_q0,b[1]),
            s_mis != NULL, fe(e_mis,b[2]), s_emp != NULL, fe(e_emp,b[3]), s_sl != NULL, fe(e_sl,b[4]),
            kn, fe(e_kn,b[5]), dn, fe(e_dn,b[6]));
    }

    /* S132-WO-12: JobObject Accounting / UIRestrictions / ProcessIdList undersize / IsProcessInJob */
    if (CASE("S132-WO-12.k32_job_io_accounting_and_ui_restrictions")) {
        HANDLE hj = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ba;
        JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION bio;
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui, ui_out;
        JOBOBJECT_BASIC_PROCESS_ID_LIST pids;
        BOOL q_ba = 0, q_bio = 0, s_ui = 0, q_ui = 0, s_uib = 0, q_pid0 = 0, in_job = -1;
        DWORD e_uib = 0, e_pid0 = 0, retl = 0, ui_val = 0;
        char b[2][16];

        if (hj) {
            IsProcessInJob(GetCurrentProcess(), hj, &in_job);
            q_ba  = QueryInformationJobObject(hj, JobObjectBasicAccountingInformation, &ba, sizeof ba, &retl);
            q_bio = QueryInformationJobObject(hj, JobObjectBasicAndIoAccountingInformation, &bio, sizeof bio, &retl);
            ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
            s_ui  = SetInformationJobObject(hj, JobObjectBasicUIRestrictions, &ui, sizeof ui);
            ui_out.UIRestrictionsClass = 0;
            q_ui  = QueryInformationJobObject(hj, JobObjectBasicUIRestrictions, &ui_out, sizeof ui_out, &retl);
            ui_val = ui_out.UIRestrictionsClass;
            ui.UIRestrictionsClass = 0x80000000u;
            SetLastError(S132_SENT);
            s_uib = SetInformationJobObject(hj, JobObjectBasicUIRestrictions, &ui, sizeof ui);
            e_uib = GetLastError();
            /* Undersized buffer (4 bytes) for JobObjectBasicProcessIdList */
            SetLastError(S132_SENT);
            q_pid0 = QueryInformationJobObject(hj, JobObjectBasicProcessIdList, &pids, 4, &retl);
            e_pid0 = GetLastError();
            CloseHandle(hj);
        }

        g_ret = 1; g_err = 0;
        ROW("in=%d ba=%d bio=%d ui=%d,%d:%lX uib=%d/%s pid4=%d/%s",
            in_job, q_ba, q_bio, s_ui, q_ui, (unsigned long)ui_val, s_uib, fe(e_uib,b[0]), q_pid0, fe(e_pid0,b[1]));
    }

    /* S132-WO-13: NtQueryInformationProcess / NtQueryInformationThread classes & undersized lengths */
    if (CASE("S132-WO-13.nt_query_info_process_thread_classes")) {
        typedef NTS (WINAPI *fn_qip)(HANDLE, ULONG, void *, ULONG, ULONG *);
        typedef NTS (WINAPI *fn_qit)(HANDLE, ULONG, void *, ULONG, ULONG *);
        fn_qip p_qip = (fn_qip)GET(g_nt, "NtQueryInformationProcess");
        fn_qit p_qit = (fn_qit)GET(g_nt, "NtQueryInformationThread");
        BYTE buf[64];
        ULONG rl_img = 0, rl_bad = 0, rl_hc = 0, rl_tb = 0, rl_iop = 0;
        NTS st_pbi = -1, st_pbi4 = -1, st_img0 = -1, st_hc = -1, st_bad = -1;
        NTS st_tbi = -1, st_tbi4 = -1, st_iop = -1, st_tbad = -1;

        if (p_qip) {
            st_pbi  = p_qip(GetCurrentProcess(), 0 /* ProcessBasicInformation */, buf, sizeof(void *) * 6, NULL);
            st_pbi4 = p_qip(GetCurrentProcess(), 0, buf, 4, NULL);
            st_img0 = p_qip(GetCurrentProcess(), 27 /* ProcessImageFileName */, NULL, 0, &rl_img);
            st_hc   = p_qip(GetCurrentProcess(), 20 /* ProcessHandleCount */, buf, 4, &rl_hc);
            st_bad  = p_qip(GetCurrentProcess(), 999, buf, 4, &rl_bad);
        }
        if (p_qit) {
            st_tbi  = p_qit(GetCurrentThread(), 0 /* ThreadBasicInformation */, buf, sizeof(void *) == 8 ? 48 : 28, &rl_tb);
            st_tbi4 = p_qit(GetCurrentThread(), 0, buf, 4, NULL);
            st_iop  = p_qit(GetCurrentThread(), 16 /* ThreadIsIoPending */, buf, 4, &rl_iop);
            st_tbad = p_qit(GetCurrentThread(), 999, buf, 4, NULL);
        }

        g_ret = 1; g_err = 0;
        ROW("pbi=%08lX pbi4=%08lX img0=%08lX:%d hc=%08lX:%lu pbad=%08lX tbi=%08lX tbi4=%08lX iop=%08lX:%lu tbad=%08lX",
            (unsigned long)st_pbi, (unsigned long)st_pbi4, (unsigned long)st_img0, rl_img > 0,
            (unsigned long)st_hc, (unsigned long)rl_hc, (unsigned long)st_bad,
            (unsigned long)st_tbi, (unsigned long)st_tbi4, (unsigned long)st_iop, (unsigned long)rl_iop,
            (unsigned long)st_tbad);
    }

    /* S132-WO-14: GetProcessMitigationPolicy bad policy/size + GetGuiResources + GetProcessHandleCount */
    if (CASE("S132-WO-14.k32_process_mitigation_and_gui_resources")) {
        typedef BOOL (WINAPI *fn_gpmp)(HANDLE, int, void *, SIZE_T);
        fn_gpmp p_gpmp = (fn_gpmp)GET(g_k32, "GetProcessMitigationPolicy");
        DWORD buf[4] = {0};
        BOOL ok_dep = 0, ok_aslr = 0, ok_sh = 0, ok_badp = 0, ok_badsz = 0, ok_hc = 0;
        DWORD e_badp = 0, e_badsz = 0, e_gbad = 0, hc = 0, g_gdi = 0, g_usr = 0, g_bad = 0;
        char b[3][16];

        if (p_gpmp) {
            ok_dep   = p_gpmp(GetCurrentProcess(), 0 /* ProcessDEPPolicy */, buf, 8);
            ok_aslr  = p_gpmp(GetCurrentProcess(), 1 /* ProcessASLRPolicy */, buf, 4);
            ok_sh    = p_gpmp(GetCurrentProcess(), 3 /* ProcessStrictHandleCheckPolicy */, buf, 4);
            SetLastError(S132_SENT); ok_badp  = p_gpmp(GetCurrentProcess(), 99, buf, 4); e_badp = GetLastError();
            SetLastError(S132_SENT); ok_badsz = p_gpmp(GetCurrentProcess(), 1, buf, 2); e_badsz = GetLastError();
        }
        g_gdi = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        g_usr = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS);
        SetLastError(S132_SENT);
        g_bad = GetGuiResources(GetCurrentProcess(), 99);
        e_gbad = GetLastError();
        ok_hc = GetProcessHandleCount(GetCurrentProcess(), &hc);

        g_ret = 1; g_err = 0;
        ROW("dep=%d aslr=%d sh=%d badp=%d/%s badsz=%d/%s gui=%d,%d,bad=%lu/%s hc=%d:%d",
            ok_dep, ok_aslr, ok_sh, ok_badp, fe(e_badp,b[0]), ok_badsz, fe(e_badsz,b[1]),
            g_gdi < 10000, g_usr < 10000, (unsigned long)g_bad, fe(e_gbad,b[2]), ok_hc, hc > 0);
    }
}

/* ============================================================================
 * GROUP 3: File / Volume / NamedPipe / Mailslot / Console / Serial (WO-15..28)
 * ============================================================================ */

typedef struct { HANDLE hp; int mode; } s132_pipe_arg_t;

static DWORD WINAPI s132_pipe_srv_proc(LPVOID p)
{
    s132_pipe_arg_t *a = (s132_pipe_arg_t *)p;
    char buf[32];
    DWORD nr = 0, nw = 0;
    if (!ConnectNamedPipe(a->hp, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
    if (a->mode == 0) {
        if (ReadFile(a->hp, buf, sizeof buf, &nr, NULL))
            WriteFile(a->hp, "REPLY12345", 10, &nw, NULL);
        if (ReadFile(a->hp, buf, sizeof buf, &nr, NULL))
            WriteFile(a->hp, "ABCDEFGH", 8, &nw, NULL);
    }
    FlushFileBuffers(a->hp);
    DisconnectNamedPipe(a->hp);
    return 0;
}

typedef struct {
    DWORD calls;
    DWORD action;
} s132_copy_ctx_t;

static DWORD CALLBACK s132_copy_progress(
    LARGE_INTEGER total, LARGE_INTEGER xfer, LARGE_INTEGER stot, LARGE_INTEGER sxfer,
    DWORD stream, DWORD reason, HANDLE hsrc, HANDLE hdst, LPVOID data)
{
    s132_copy_ctx_t *ctx = (s132_copy_ctx_t *)data;
    (void)total; (void)xfer; (void)stot; (void)sxfer; (void)stream; (void)reason; (void)hsrc; (void)hdst;
    ctx->calls++;
    return ctx->action;
}

static volatile DWORD s132_apc_err, s132_apc_bytes, s132_apc_cnt;
static VOID CALLBACK s132_io_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    s132_apc_err = err;
    s132_apc_bytes = bytes;
    s132_apc_cnt++;
}

static void grp_s132_fileio(int arg)
{
    (void)arg;

    /* S132-WO-15: CreateNamedPipeW PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, Connect/Read/Disconnect errors */
    if (CASE("S132-WO-15.k32_namedpipe_nowait_reject_remote_connect")) {
        WCHAR pname[96];
        HANDLE hs, hc;
        BOOL c1 = 0, c2 = 0, r1 = 0, r2 = 0, d1 = 0, d2 = 0;
        DWORD ec1 = 0, ec2 = 0, er1 = 0, er2 = 0, ed1 = 0, ed2 = 0, nr = 0;
        char buf[16], b[6][16];

        _snwprintf(pname, 96, L"\\\\.\\pipe\\s132_nw_%lu_%lu", GetCurrentProcessId(), GetTickCount());
        hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                              PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                              1, 256, 256, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            /* Unconnected PIPE_NOWAIT -> ERROR_PIPE_LISTENING (536) */
            SetLastError(S132_SENT); c1 = ConnectNamedPipe(hs, NULL); ec1 = GetLastError();
            hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                /* Already connected -> ERROR_PIPE_CONNECTED (535) */
                SetLastError(S132_SENT); c2 = ConnectNamedPipe(hs, NULL); ec2 = GetLastError();
                /* Empty PIPE_NOWAIT read -> ERROR_NO_DATA (232) */
                SetLastError(S132_SENT); r1 = ReadFile(hs, buf, sizeof buf, &nr, NULL); er1 = GetLastError();
                CloseHandle(hc);
                /* Closed peer -> ERROR_BROKEN_PIPE (109) */
                SetLastError(S132_SENT); r2 = ReadFile(hs, buf, sizeof buf, &nr, NULL); er2 = GetLastError();
            }
            SetLastError(S132_SENT); d1 = DisconnectNamedPipe(hs); ed1 = GetLastError();
            SetLastError(S132_SENT); d2 = DisconnectNamedPipe(hs); ed2 = GetLastError();
            CloseHandle(hs);
        }

        g_ret = 1; g_err = 0;
        ROW("mk=%d c1=%d/%s c2=%d/%s r1=%d/%s r2=%d/%s d1=%d/%s d2=%d/%s",
            hs != INVALID_HANDLE_VALUE, c1, fe(ec1,b[0]), c2, fe(ec2,b[1]),
            r1, fe(er1,b[2]), r2, fe(er2,b[3]), d1, fe(ed1,b[4]), d2, fe(ed2,b[5]));
    }

    /* S132-WO-16: TransactNamedPipe exact + MORE_DATA + byte-mode + PeekNamedPipe broken + WaitNamedPipe timeout */
    if (CASE("S132-WO-16.k32_transact_call_namedpipe_and_wait")) {
        WCHAR pname[96];
        HANDLE hs, hc, th;
        s132_pipe_arg_t pa;
        char rbuf[16] = {0}, rbuf2[16] = {0}, rbuf3[16] = {0};
        DWORD nr1 = 0, nr2 = 0, nr3 = 0, e_tr1 = 0, e_tr2 = 0, e_trb = 0, e_pkb = 0, e_wt = 0;
        BOOL tr1 = 0, tr2 = 0, rd3 = 0, trb = 0, pkb = 0, wt = 0;
        char b[5][16];

        _snwprintf(pname, 96, L"\\\\.\\pipe\\s132_tr_%lu_%lu", GetCurrentProcessId(), GetTickCount());
        hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                              1, 256, 256, 50, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            pa.hp = hs; pa.mode = 0;
            th = CreateThread(NULL, 0, s132_pipe_srv_proc, &pa, 0, NULL);
            hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                DWORD mode = PIPE_READMODE_MESSAGE;
                SetNamedPipeHandleState(hc, &mode, NULL, NULL);
                /* Busy pipe -> WaitNamedPipeW timeout -> ERROR_SEM_TIMEOUT (121) */
                SetLastError(S132_SENT); wt = WaitNamedPipeW(pname, 10); e_wt = GetLastError();
                /* 1) Exact fit TransactNamedPipe */
                SetLastError(S132_SENT);
                tr1 = TransactNamedPipe(hc, (LPVOID)"REQ1", 4, rbuf, sizeof rbuf, &nr1, NULL);
                e_tr1 = GetLastError();
                /* 2) Undersized 4-byte reply buffer -> ERROR_MORE_DATA (234), then ReadFile remainder */
                SetLastError(S132_SENT);
                tr2 = TransactNamedPipe(hc, (LPVOID)"REQ2", 4, rbuf2, 4, &nr2, NULL);
                e_tr2 = GetLastError();
                rd3 = ReadFile(hc, rbuf3, sizeof rbuf3, &nr3, NULL);
                /* Wait for server disconnect then PeekNamedPipe on broken pipe */
                if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); th = NULL; }
                DWORD av = 99, ml = 99;
                SetLastError(S132_SENT); pkb = PeekNamedPipe(hc, NULL, 0, NULL, &av, &ml); e_pkb = GetLastError();
                /* 3) Byte-mode pipe TransactNamedPipe -> fails */
                mode = PIPE_READMODE_BYTE;
                SetNamedPipeHandleState(hc, &mode, NULL, NULL);
                SetLastError(S132_SENT);
                trb = TransactNamedPipe(hc, (LPVOID)"X", 1, rbuf, sizeof rbuf, &nr1, NULL);
                e_trb = GetLastError();
                CloseHandle(hc);
            }
            if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
            CloseHandle(hs);
        }

        g_ret = 1; g_err = 0;
        ROW("wt=%d/%s tr1=%d/%s:%lu tr2=%d/%s:%lu rd3=%d:%lu pkb=%d/%s trb=%d/%s",
            wt, fe(e_wt,b[0]), tr1, fe(e_tr1,b[1]), (unsigned long)nr1,
            tr2, fe(e_tr2,b[2]), (unsigned long)nr2, rd3, (unsigned long)nr3,
            pkb, fe(e_pkb,b[3]), trb, fe(e_trb,b[4]));
    }

    /* S132-WO-17: Mailslot SetMailslotInfo, oversize write, undersized read, 0-byte write, non-mailslot */
    if (CASE("S132-WO-17.k32_mailslot_setinfo_oversize_and_peek")) {
        WCHAR mname[96], fp[MAX_PATH];
        HANDLE hm, hc, hf;
        DWORD maxm = 99, next0 = 99, cnt0 = 99, to0 = 99, to1 = 99, nw = 0, nr = 0;
        BOOL si_ok = 0, w10 = 0, w20 = 0, r4 = 0, r16 = 0, w0 = 0, si_f = 0;
        DWORD ew20 = 0, er4 = 0, ew0 = 0, esif = 0;
        char buf[32], b[4][16];

        _snwprintf(mname, 96, L"\\\\.\\mailslot\\s132_ms_%lu_%lu", GetCurrentProcessId(), GetTickCount());
        hm = CreateMailslotW(mname, 16, 0, NULL);
        if (hm != INVALID_HANDLE_VALUE) {
            GetMailslotInfo(hm, &maxm, &next0, &cnt0, &to0);
            si_ok = SetMailslotInfo(hm, 50);
            GetMailslotInfo(hm, NULL, NULL, NULL, &to1);
            hc = CreateFileW(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                w10 = WriteFile(hc, "0123456789", 10, &nw, NULL);
                SetLastError(S132_SENT); w20 = WriteFile(hc, "01234567890123456789", 20, &nw, NULL); ew20 = GetLastError();
                /* Undersized 4-byte read of 10-byte message -> ERROR_INSUFFICIENT_BUFFER (122) */
                SetLastError(S132_SENT); r4 = ReadFile(hm, buf, 4, &nr, NULL); er4 = GetLastError();
                r16 = ReadFile(hm, buf, 16, &nr, NULL);
                SetLastError(S132_SENT); w0 = WriteFile(hc, "", 0, &nw, NULL); ew0 = GetLastError();
                CloseHandle(hc);
            }
            CloseHandle(hm);
        }
        path_in(fp, L"ms_non.txt");
        write_file_bytes(fp, "a", 1);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S132_SENT); si_f = SetMailslotInfo(hf, 10); esif = GetLastError();
            CloseHandle(hf);
        }

        g_ret = 1; g_err = 0;
        ROW("mk=%d i=%lu,%d,%lu,%lu si=%d:%lu w10=%d w20=%d/%s r4=%d/%s r16=%d:%lu w0=%d/%s sif=%d/%s",
            hm != INVALID_HANDLE_VALUE, (unsigned long)maxm, next0 == MAILSLOT_NO_MESSAGE,
            (unsigned long)cnt0, (unsigned long)to0, si_ok, (unsigned long)to1,
            w10, w20, fe(ew20,b[0]), r4, fe(er4,b[1]), r16, (unsigned long)nr,
            w0, fe(ew0,b[2]), si_f, fe(esif,b[3]));
    }

    /* S132-WO-18: GetVolumeInformationByHandleW & GetFinalPathNameByHandleW all flags & combos */
    if (CASE("S132-WO-18.k32_getvolinfo_and_finalpath_all_flags")) {
        WCHAR fp[MAX_PATH], vb[4], fb[4], out[MAX_PATH];
        HANDLE hf, pr = NULL, pw = NULL;
        BOOL v_null = 0, v_sm = 0, v_inv = 0, v_pipe = 0;
        DWORD e_vsm = 0, e_vinv = 0, e_vpipe = 0;
        DWORD fp_dos = 0, fp_guid = 0, fp_nt = 0, fp_none = 0, fp_open = 0, fp_bad = 0, fp_c0 = 0, fp_c4 = 0;
        DWORD e_fpbad = 0, e_fpc0 = 0, e_fpc4 = 0;
        int p_dos = 0, p_guid = 0, p_nt = 0, p_none = 0;
        char b[6][16];

        path_in(fp, L"vol_fp.txt");
        write_file_bytes(fp, "hi", 2);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            v_null = GetVolumeInformationByHandleW(hf, NULL, 0, NULL, NULL, NULL, NULL, 0);
            SetLastError(S132_SENT);
            v_sm = GetVolumeInformationByHandleW(hf, vb, 1, NULL, NULL, NULL, fb, 1);
            e_vsm = GetLastError();

            fp_dos  = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_DOS);
            p_dos   = (fp_dos > 4 && wcsncmp(out, L"\\\\?\\", 4) == 0);
            fp_guid = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_GUID);
            p_guid  = (fp_guid > 10 && wcsncmp(out, L"\\\\?\\Volume{", 11) == 0);
            fp_nt   = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_NT);
            p_nt    = (fp_nt > 8 && wcsncmp(out, L"\\Device\\", 8) == 0);
            fp_none = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_NONE);
            p_none  = (fp_none > 1 && out[0] == L'\\');
            fp_open = GetFinalPathNameByHandleW(hf, out, MAX_PATH, FILE_NAME_OPENED);

            SetLastError(S132_SENT);
            fp_bad = GetFinalPathNameByHandleW(hf, out, MAX_PATH, VOLUME_NAME_GUID | VOLUME_NAME_NT);
            e_fpbad = GetLastError();

            SetLastError(S132_SENT);
            fp_c0 = GetFinalPathNameByHandleW(hf, NULL, 0, VOLUME_NAME_DOS);
            e_fpc0 = GetLastError();

            SetLastError(S132_SENT);
            fp_c4 = GetFinalPathNameByHandleW(hf, out, 4, VOLUME_NAME_DOS);
            e_fpc4 = GetLastError();
            CloseHandle(hf);
        }
        SetLastError(S132_SENT); v_inv = GetVolumeInformationByHandleW(INVALID_HANDLE_VALUE, NULL, 0, NULL, NULL, NULL, NULL, 0); e_vinv = GetLastError();
        if (CreatePipe(&pr, &pw, NULL, 0)) {
            SetLastError(S132_SENT); v_pipe = GetVolumeInformationByHandleW(pr, NULL, 0, NULL, NULL, NULL, NULL, 0); e_vpipe = GetLastError();
            CloseHandle(pr); CloseHandle(pw);
        }

        g_ret = 1; g_err = 0;
        ROW("vn=%d vsm=%d/%s vinv=%d/%s vpip=%d/%s fp=d:%d,g:%d,nt:%d,no:%d,op:%d bad=%lu/%s c0=%d/%s c4=%d/%s",
            v_null, v_sm, fe(e_vsm,b[0]), v_inv, fe(e_vinv,b[1]), v_pipe, fe(e_vpipe,b[2]),
            p_dos, p_guid, p_nt, p_none, fp_open == fp_dos,
            (unsigned long)fp_bad, fe(e_fpbad,b[3]),
            fp_c0 == fp_dos + 1, fe(e_fpc0,b[4]), fp_c4 == fp_dos + 1, fe(e_fpc4,b[5]));
    }

    /* S132-WO-19: GetShortPathNameW / GetLongPathNameW in-place same buffer, exact vs +1, empty, missing */
    if (CASE("S132-WO-19.k32_short_long_path_inplace_and_unc")) {
        WCHAR fp[MAX_PATH], ip1[MAX_PATH], ip2[MAX_PATH], tmp[MAX_PATH];
        DWORD s0, sex, s1, sip, semp, smis, l0, lex, l1, lip, lemp, lmis;
        DWORD e_semp, e_smis, e_lemp, e_lmis;
        char b[4][16];

        path_in(fp, L"long file name s132.txt");
        write_file_bytes(fp, "x", 1);

        s0  = GetShortPathNameW(fp, NULL, 0);
        sex = GetShortPathNameW(fp, tmp, s0 > 1 ? s0 - 1 : 0);
        s1  = GetShortPathNameW(fp, tmp, s0);
        wcscpy(ip1, fp);
        sip = GetShortPathNameW(ip1, ip1, MAX_PATH);
        SetLastError(S132_SENT); semp = GetShortPathNameW(L"", tmp, MAX_PATH); e_semp = GetLastError();
        SetLastError(S132_SENT); smis = GetShortPathNameW(L"C:\\s132_no_such_999\\x", tmp, MAX_PATH); e_smis = GetLastError();

        l0  = GetLongPathNameW(ip1, NULL, 0);
        lex = GetLongPathNameW(ip1, tmp, l0 > 1 ? l0 - 1 : 0);
        l1  = GetLongPathNameW(ip1, tmp, l0);
        wcscpy(ip2, ip1);
        lip = GetLongPathNameW(ip2, ip2, MAX_PATH);
        SetLastError(S132_SENT); lemp = GetLongPathNameW(L"", tmp, MAX_PATH); e_lemp = GetLastError();
        SetLastError(S132_SENT); lmis = GetLongPathNameW(L"C:\\s132_no_such_999\\x", tmp, MAX_PATH); e_lmis = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("s=q:%d,ex:%d,ok:%d,ip:%d,em:%lu/%s,mi:%lu/%s l=q:%d,ex:%d,ok:%d,ip:%d,em:%lu/%s,mi:%lu/%s",
            s0 > 0, sex == s0, s1 == s0 - 1, sip == s1, (unsigned long)semp, fe(e_semp,b[0]), (unsigned long)smis, fe(e_smis,b[1]),
            l0 > 0, lex == l0, l1 == l0 - 1, lip == l1 && _wcsicmp(ip2, fp) == 0,
            (unsigned long)lemp, fe(e_lemp,b[2]), (unsigned long)lmis, fe(e_lmis,b[3]));
    }

    /* S132-WO-20: ReplaceFileW missing target/replacement, same file, backup, invalid flags, NULL */
    if (CASE("S132-WO-20.k32_replacefile_missing_backup_same_flags")) {
        WCHAR f1[MAX_PATH], f2[MAX_PATH], fbak[MAX_PATH], fmis[MAX_PATH];
        BOOL r_mt, r_mr, r_same, r_ok, r_bf, r_null;
        DWORD e_mt, e_mr, e_same, e_ok, e_bf, e_null;
        int bak_ex = 0, f2_gone = 0;
        char b[6][16];

        path_in(f1, L"rep_t.txt"); path_in(f2, L"rep_r.txt");
        path_in(fbak, L"rep_b.txt"); path_in(fmis, L"rep_mis.txt");
        write_file_bytes(f1, "OLD", 3);
        write_file_bytes(f2, "NEWDATA", 7);

        SetLastError(S132_SENT); r_mt = ReplaceFileW(fmis, f2, NULL, 0, NULL, NULL); e_mt = GetLastError();
        SetLastError(S132_SENT); r_mr = ReplaceFileW(f1, fmis, NULL, 0, NULL, NULL); e_mr = GetLastError();
        SetLastError(S132_SENT); r_same = ReplaceFileW(f1, f1, NULL, 0, NULL, NULL); e_same = GetLastError();
        SetLastError(S132_SENT); r_bf = ReplaceFileW(f1, f2, NULL, 0x8000u, NULL, NULL); e_bf = GetLastError();
        SetLastError(S132_SENT); r_null = ReplaceFileW(NULL, f2, NULL, 0, NULL, NULL); e_null = GetLastError();
        write_file_bytes(f1, "OLD", 3);
        write_file_bytes(f2, "NEWDATA", 7);
        SetLastError(S132_SENT);
        r_ok = ReplaceFileW(f1, f2, fbak, REPLACEFILE_WRITE_THROUGH | REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL);
        e_ok = GetLastError();
        bak_ex = (GetFileAttributesW(fbak) != INVALID_FILE_ATTRIBUTES);
        f2_gone = (GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES);

        g_ret = 1; g_err = 0;
        ROW("mt=%d/%s mr=%d/%s same=%d/%s bf=%d/%s nul=%d/%s ok=%d/%s:bak=%d,g=%d",
            r_mt, fe(e_mt,b[0]), r_mr, fe(e_mr,b[1]), r_same, fe(e_same,b[2]),
            r_bf, fe(e_bf,b[3]), r_null, fe(e_null,b[4]), r_ok, fe(e_ok,b[5]), bak_ex, f2_gone);
    }

    /* S132-WO-21: CopyFileExW PROGRESS_CANCEL (1235+del), PROGRESS_STOP (1235+keep), PROGRESS_QUIET, pbCancel */
    if (CASE("S132-WO-21.k32_copyfileex_progress_cancel_stop_silent")) {
        WCHAR src[MAX_PATH], d1[MAX_PATH], d2[MAX_PATH], d3[MAX_PATH], d4[MAX_PATH];
        BYTE payload[128 * 1024];
        memset(payload, 'A', sizeof payload);
        path_in(src, L"cf_src.bin"); path_in(d1, L"cf_d1.bin"); path_in(d2, L"cf_d2.bin");
        path_in(d3, L"cf_d3.bin"); path_in(d4, L"cf_d4.bin");
        write_file_bytes(src, payload, sizeof payload);

        s132_copy_ctx_t c1 = {0, PROGRESS_CANCEL}, c2 = {0, PROGRESS_STOP}, c3 = {0, PROGRESS_QUIET};
        BOOL bCancel = TRUE;
        BOOL r1, r2, r3, r4, r_ex;
        DWORD e1, e2, e3, e4, e_ex;
        int ex1, ex2;
        char b[5][16];

        SetLastError(S132_SENT); r1 = CopyFileExW(src, d1, s132_copy_progress, &c1, NULL, 0); e1 = GetLastError();
        ex1 = (GetFileAttributesW(d1) != INVALID_FILE_ATTRIBUTES);

        SetLastError(S132_SENT); r2 = CopyFileExW(src, d2, s132_copy_progress, &c2, NULL, 0); e2 = GetLastError();
        ex2 = (GetFileAttributesW(d2) != INVALID_FILE_ATTRIBUTES);

        SetLastError(S132_SENT); r3 = CopyFileExW(src, d3, s132_copy_progress, &c3, NULL, 0); e3 = GetLastError();

        SetLastError(S132_SENT); r4 = CopyFileExW(src, d4, NULL, NULL, &bCancel, 0); e4 = GetLastError();

        SetLastError(S132_SENT); r_ex = CopyFileExW(src, d3, NULL, NULL, NULL, COPY_FILE_FAIL_IF_EXISTS); e_ex = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("can=%d/%s:ex=%d stp=%d/%s:ex=%d qui=%d/%s:c=%lu pre=%d/%s fe=%d/%s",
            r1, fe(e1,b[0]), ex1, r2, fe(e2,b[1]), ex2, r3, fe(e3,b[2]), (unsigned long)c3.calls,
            r4, fe(e4,b[3]), r_ex, fe(e_ex,b[4]));
    }

    /* S132-WO-22: GetCompressedFileSizeW on regular/0-byte/missing/dir/sparse + FSCTL_SET_ZERO_DATA */
    if (CASE("S132-WO-22.k32_compressed_size_sparse_and_zero_data")) {
        WCHAR fr[MAX_PATH], f0[MAX_PATH], fmis[MAX_PATH], fsp[MAX_PATH];
        DWORD hi = 99, sr, s0, smis, sdir, ssp = 0;
        DWORD er, e0, emis, edir, br = 0;
        BOOL sp_set = 0, zd_ok = 0, qr_ok = 0;
        int qr_cnt = -1;
        char b[4][16];

        path_in(fr, L"cmp_reg.bin"); path_in(f0, L"cmp_0.bin");
        path_in(fmis, L"cmp_mis.bin"); path_in(fsp, L"cmp_sp.bin");
        write_file_bytes(fr, "0123456789", 10);
        write_file_bytes(f0, "", 0);

        SetLastError(S132_SENT); hi = 99; sr = GetCompressedFileSizeW(fr, &hi); er = GetLastError();
        SetLastError(S132_SENT); s0 = GetCompressedFileSizeW(f0, NULL); e0 = GetLastError();
        SetLastError(S132_SENT); smis = GetCompressedFileSizeW(fmis, NULL); emis = GetLastError();
        SetLastError(S132_SENT); sdir = GetCompressedFileSizeW(g_dir, NULL); edir = GetLastError();

        HANDLE h = CreateFileW(fsp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            sp_set = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
            LARGE_INTEGER li; li.QuadPart = 131072;
            SetFilePointerEx(h, li, NULL, FILE_BEGIN);
            SetEndOfFile(h);
            li.QuadPart = 65536;
            SetFilePointerEx(h, li, NULL, FILE_BEGIN);
            DWORD nw = 0;
            WriteFile(h, "SPARSE", 6, &nw, NULL);
            FILE_ZERO_DATA_INFORMATION zdi;
            zdi.FileOffset.QuadPart = 0;
            zdi.BeyondFinalZero.QuadPart = 65536;
            zd_ok = DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &zdi, sizeof zdi, NULL, 0, &br, NULL);
            FILE_ALLOCATED_RANGE_BUFFER qin, qout[4];
            qin.FileOffset.QuadPart = 0;
            qin.Length.QuadPart = 131072;
            qr_ok = DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof qin, qout, sizeof qout, &br, NULL);
            if (qr_ok) qr_cnt = (int)(br / sizeof(FILE_ALLOCATED_RANGE_BUFFER));
            CloseHandle(h);
            ssp = GetCompressedFileSizeW(fsp, NULL);
        }

        g_ret = 1; g_err = 0;
        ROW("r=%lu:%lu/%s z=%lu/%s m=%d/%s d=%lu/%s sp=%d,zd=%d,qr=%d:%d,lt=%d",
            (unsigned long)sr, (unsigned long)hi, fe(er,b[0]),
            (unsigned long)s0, fe(e0,b[1]), smis == INVALID_FILE_SIZE, fe(emis,b[2]),
            (unsigned long)sdir, fe(edir,b[3]), sp_set, zd_ok, qr_ok, qr_cnt, ssp < 131072);
    }

    /* S132-WO-23: FindFirstStreamW / FindNextStreamW + BackupRead / BackupSeek edges */
    if (CASE("S132-WO-23.k32_findfirststream_and_backup_read_seek")) {
        typedef HANDLE (WINAPI *fn_ffs)(LPCWSTR, int, LPVOID, DWORD);
        typedef BOOL   (WINAPI *fn_fns)(HANDLE, LPVOID);
        fn_ffs p_ffs = (fn_ffs)GET(g_k32, "FindFirstStreamW");
        fn_fns p_fns = (fn_fns)GET(g_k32, "FindNextStreamW");
        WCHAR fp[MAX_PATH], fads[MAX_PATH], fmis[MAX_PATH];
        WIN32_FIND_STREAM_DATA fsd;
        int cnt_reg = 0, cnt_ads = 0, has_data = 0;
        HANDLE hf_mis = INVALID_HANDLE_VALUE, hf_bad = INVALID_HANDLE_VALUE;
        DWORD e_mis = 0, e_bad = 0, br = 0, lo = 0, hi = 0;
        BOOL br_ok = 0, br_ab = 0, bs_ok = 0, br_inv = 0;
        DWORD e_brinv = 0;
        void *ctx = NULL;
        BYTE bbuf[64];
        char b[3][16];

        path_in(fp, L"st_reg.txt"); path_in(fmis, L"st_mis.txt");
        write_file_bytes(fp, "hello", 5);
        _snwprintf(fads, MAX_PATH, L"%ls:s132ads", fp);

        if (p_ffs && p_fns) {
            HANDLE hs = p_ffs(fp, 0, &fsd, 0);
            if (hs != INVALID_HANDLE_VALUE) {
                do {
                    cnt_reg++;
                    if (wcscmp(fsd.cStreamName, L"::$DATA") == 0) has_data = 1;
                } while (p_fns(hs, &fsd));
                FindClose(hs);
            }
            write_file_bytes(fads, "ads", 3);
            hs = p_ffs(fp, 0, &fsd, 0);
            if (hs != INVALID_HANDLE_VALUE) {
                do { cnt_ads++; } while (p_fns(hs, &fsd));
                FindClose(hs);
            }
            SetLastError(S132_SENT); hf_mis = p_ffs(fmis, 0, &fsd, 0); e_mis = GetLastError();
            SetLastError(S132_SENT); hf_bad = p_ffs(fp, 99, &fsd, 0); e_bad = GetLastError();
            if (hf_mis != INVALID_HANDLE_VALUE) FindClose(hf_mis);
            if (hf_bad != INVALID_HANDLE_VALUE) FindClose(hf_bad);
        }

        HANDLE hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            br_ok = BackupRead(hf, bbuf, sizeof bbuf, &br, FALSE, FALSE, &ctx);
            bs_ok = BackupSeek(hf, 0, 0, &lo, &hi, &ctx);
            br_ab = BackupRead(hf, NULL, 0, &br, TRUE, FALSE, &ctx);
            CloseHandle(hf);
        }
        SetLastError(S132_SENT);
        br_inv = BackupRead(INVALID_HANDLE_VALUE, bbuf, 8, &br, FALSE, FALSE, &ctx);
        e_brinv = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("fs=r:%d:%d,a:%d,m:%d/%s,b:%d/%s br=%d:%d,bs=%d,ab=%d,inv=%d/%s",
            cnt_reg, has_data, cnt_ads, hf_mis != INVALID_HANDLE_VALUE, fe(e_mis,b[0]),
            hf_bad != INVALID_HANDLE_VALUE, fe(e_bad,b[1]),
            br_ok, br > 0, bs_ok, br_ab, br_inv, fe(e_brinv,b[2]));
    }

    /* S132-WO-24: SetConsoleCP/OutputCP invalid + GetConsoleMode/SetConsoleMode/WriteConsoleW on file/pipe/NULL */
    if (CASE("S132-WO-24.k32_console_cp_and_mode_on_nonconsole")) {
        WCHAR fp[MAX_PATH];
        HANDLE hf, pr = NULL, pw = NULL;
        DWORD mode = 0, nw = 0;
        BOOL cp0, cpbad, gm_f = 0, sm_f = 0, gm_p = 0, wc_p = 0, gm_n, gm_i;
        DWORD e_cp0, e_cpbad, e_gmf = 0, e_smf = 0, e_gmp = 0, e_wcp = 0, e_gmn, e_gmi;
        char b[8][16];

        SetLastError(S132_SENT); cp0   = SetConsoleCP(0); e_cp0 = GetLastError();
        SetLastError(S132_SENT); cpbad = SetConsoleCP(999999); e_cpbad = GetLastError();

        path_in(fp, L"con_f.txt");
        write_file_bytes(fp, "x", 1);
        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(S132_SENT); gm_f = GetConsoleMode(hf, &mode); e_gmf = GetLastError();
            SetLastError(S132_SENT); sm_f = SetConsoleMode(hf, 0); e_smf = GetLastError();
            CloseHandle(hf);
        }
        if (CreatePipe(&pr, &pw, NULL, 0)) {
            SetLastError(S132_SENT); gm_p = GetConsoleMode(pr, &mode); e_gmp = GetLastError();
            SetLastError(S132_SENT); wc_p = WriteConsoleW(pw, L"A", 1, &nw, NULL); e_wcp = GetLastError();
            CloseHandle(pr); CloseHandle(pw);
        }
        SetLastError(S132_SENT); gm_n = GetConsoleMode(NULL, &mode); e_gmn = GetLastError();
        SetLastError(S132_SENT); gm_i = GetConsoleMode(INVALID_HANDLE_VALUE, &mode); e_gmi = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cp=0:%d/%s,b:%d/%s f=%d/%s,%d/%s p=%d/%s,wc=%d/%s n=%d/%s i=%d/%s",
            cp0, fe(e_cp0,b[0]), cpbad, fe(e_cpbad,b[1]),
            gm_f, fe(e_gmf,b[2]), sm_f, fe(e_smf,b[3]),
            gm_p, fe(e_gmp,b[4]), wc_p, fe(e_wcp,b[5]),
            gm_n, fe(e_gmn,b[6]), gm_i, fe(e_gmi,b[7]));
    }

    /* S132-WO-25: BuildCommDCBW & BuildCommDCBAndTimeoutsW weird strings */
    if (CASE("S132-WO-25.k32_comm_build_dcb_and_timeouts_weird")) {
        DCB d1, d2, d3, d4, d5, dx;
        COMMTIMEOUTS ct;
        BOOL ok1, ok2, ok3, ok4, ok5, ok_em, ok_ba, ok_bp, ok_bd, ok_bs;
        DWORD e_em, e_ba, e_bp, e_bd, e_bs;
        char b[5][16];

        memset(&d1, 0, sizeof d1); d1.DCBlength = sizeof d1;
        ok1 = BuildCommDCBW(L"baud=115200 parity=N data=8 stop=1", &d1);

        memset(&d2, 0, sizeof d2); d2.DCBlength = sizeof d2;
        ok2 = BuildCommDCBW(L"9600,n,8,1", &d2);

        memset(&d3, 0, sizeof d3); d3.DCBlength = sizeof d3;
        ok3 = BuildCommDCBW(L"9600,e,7,1.5", &d3);

        memset(&d4, 0, sizeof d4); d4.DCBlength = sizeof d4;
        memset(&ct, 0, sizeof ct);
        ok4 = BuildCommDCBAndTimeoutsW(L"baud=19200 parity=O data=5 stop=2 to=on xon=on", &d4, &ct);

        memset(&d5, 0, sizeof d5); d5.DCBlength = sizeof d5;
        ok5 = BuildCommDCBW(L"COM1:9600,n,8,1", &d5);

        memset(&dx, 0, sizeof dx); dx.DCBlength = sizeof dx;
        SetLastError(S132_SENT); ok_em = BuildCommDCBW(L"", &dx); e_em = GetLastError();
        SetLastError(S132_SENT); ok_ba = BuildCommDCBW(L"baud=abc", &dx); e_ba = GetLastError();
        SetLastError(S132_SENT); ok_bp = BuildCommDCBW(L"9600,z,8,1", &dx); e_bp = GetLastError();
        SetLastError(S132_SENT); ok_bd = BuildCommDCBW(L"9600,n,9,1", &dx); e_bd = GetLastError();
        SetLastError(S132_SENT); ok_bs = BuildCommDCBW(L"9600,n,8,3", &dx); e_bs = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("k=%d:%lu/%u/%u/%u s=%d:%lu/%u/%u/%u h=%d:%u/%u/%u to=%d:%lu/%u/%u/%u/%d c1=%d em=%d/%s ba=%d/%s bp=%d/%s bd=%d/%s bs=%d/%s",
            ok1, (unsigned long)d1.BaudRate, (unsigned)d1.Parity, (unsigned)d1.ByteSize, (unsigned)d1.StopBits,
            ok2, (unsigned long)d2.BaudRate, (unsigned)d2.Parity, (unsigned)d2.ByteSize, (unsigned)d2.StopBits,
            ok3, (unsigned)d3.Parity, (unsigned)d3.ByteSize, (unsigned)d3.StopBits,
            ok4, (unsigned long)d4.BaudRate, (unsigned)d4.Parity, (unsigned)d4.ByteSize, (unsigned)d4.StopBits, ct.ReadTotalTimeoutConstant > 0,
            ok5, ok_em, fe(e_em,b[0]), ok_ba, fe(e_ba,b[1]), ok_bp, fe(e_bp,b[2]), ok_bd, fe(e_bd,b[3]), ok_bs, fe(e_bs,b[4]));
    }

    /* S132-WO-26: ReadFileEx / WriteFileEx APC completion & EOF + GetOverlappedResultEx */
    if (CASE("S132-WO-26.k32_file_io_scatter_gather_and_async_eof")) {
        typedef BOOL (WINAPI *fn_gorex)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
        fn_gorex p_gorex = (fn_gorex)GET(g_k32, "GetOverlappedResultEx");
        WCHAR fp[MAX_PATH];
        HANDLE hf;
        OVERLAPPED ov;
        char buf[16];
        BOOL w_ok = 0, r1_ok = 0, r2_ok = 0, gex_ok = 0;
        DWORD w_err = 99, w_nb = 99, r1_err = 99, r1_nb = 99, r2_err = 99, r2_nb = 99, e_r2 = 0, nb_ex = 0;
        char b[16];

        path_in(fp, L"async_ex.bin");
        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            memset(&ov, 0, sizeof ov);
            s132_apc_cnt = 0; s132_apc_err = 99; s132_apc_bytes = 99;
            w_ok = WriteFileEx(hf, "HELLO", 5, &ov, s132_io_apc);
            if (w_ok) { SleepEx(500, TRUE); w_err = s132_apc_err; w_nb = s132_apc_bytes; }

            memset(&ov, 0, sizeof ov);
            s132_apc_cnt = 0; s132_apc_err = 99; s132_apc_bytes = 99;
            r1_ok = ReadFileEx(hf, buf, 16, &ov, s132_io_apc);
            if (r1_ok) { SleepEx(500, TRUE); r1_err = s132_apc_err; r1_nb = s132_apc_bytes; }

            /* Read starting past EOF */
            memset(&ov, 0, sizeof ov);
            ov.Offset = 100;
            s132_apc_cnt = 0; s132_apc_err = 99; s132_apc_bytes = 99;
            SetLastError(S132_SENT);
            r2_ok = ReadFileEx(hf, buf, 16, &ov, s132_io_apc);
            e_r2 = GetLastError();
            if (r2_ok) { SleepEx(500, TRUE); r2_err = s132_apc_err; r2_nb = s132_apc_bytes; }

            if (p_gorex) {
                memset(&ov, 0, sizeof ov);
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                ReadFile(hf, buf, 5, NULL, &ov);
                gex_ok = p_gorex(hf, &ov, &nb_ex, 1000, FALSE);
                CloseHandle(ov.hEvent);
            }
            CloseHandle(hf);
        }

        g_ret = 1; g_err = 0;
        ROW("w=%d:%lu/%lu r1=%d:%lu/%lu r2=%d/%s:%lu/%lu gex=%d:%lu",
            w_ok, (unsigned long)w_err, (unsigned long)w_nb,
            r1_ok, (unsigned long)r1_err, (unsigned long)r1_nb,
            r2_ok, fe(e_r2,b), (unsigned long)r2_err, (unsigned long)r2_nb,
            gex_ok, (unsigned long)nb_ex);
    }

    /* S132-WO-27: GetFullPathNameW exotic inputs (empty, spaces, verbatim .., NUL, trailing bs) & NeedCurrentDirectoryForExePathW */
    if (CASE("S132-WO-27.k32_searchpath_and_getfullpathname_exotic")) {
        WCHAR buf[MAX_PATH];
        LPWSTR fp = NULL;
        DWORD r_em, r_sp, r_vb, r_nul, r_tb, e_em;
        int vb_kept = 0, nul_dev = 0, tb_null = 0;
        BOOL ncd1, ncd2;
        char b[16];

        SetLastError(S132_SENT); r_em = GetFullPathNameW(L"", MAX_PATH, buf, &fp); e_em = GetLastError();
        r_sp = GetFullPathNameW(L"   ", MAX_PATH, buf, &fp);
        r_vb = GetFullPathNameW(L"\\\\?\\C:\\a\\..\\b", MAX_PATH, buf, &fp);
        vb_kept = (r_vb > 0 && wcscmp(buf, L"\\\\?\\C:\\a\\..\\b") == 0);
        r_nul = GetFullPathNameW(L"NUL", MAX_PATH, buf, &fp);
        nul_dev = (r_nul > 0 && _wcsicmp(buf, L"\\\\.\\NUL") == 0);
        fp = (LPWSTR)buf;
        r_tb = GetFullPathNameW(L"C:\\Windows\\", MAX_PATH, buf, &fp);
        tb_null = (r_tb > 0 && fp == NULL);
        ncd1 = NeedCurrentDirectoryForExePathW(L"foo.exe");
        ncd2 = NeedCurrentDirectoryForExePathW(L"a\\b.exe");

        g_ret = 1; g_err = 0;
        ROW("em=%lu/%s sp=%d vb=%d nul=%d tb=%d ncd=%d,%d",
            (unsigned long)r_em, fe(e_em,b), r_sp > 0, vb_kept, nul_dev, tb_null, ncd1, ncd2);
    }

    /* S132-WO-28: CreateFileMappingW SEC_RESERVE + 0-byte file + RO/RW open conflict + UnmapViewOfFile bad ptr */
    if (CASE("S132-WO-28.k32_createfile_mapping_page_flags_and_view_lock")) {
        WCHAR f0[MAX_PATH];
        HANDLE hf, hm0 = NULL, hmr = NULL, hmf = NULL, hro = NULL, hop = NULL;
        DWORD e_m0 = 0, e_mf = 0, e_op = 0, e_un0 = 0, e_uns = 0;
        BOOL v_ok = 0, un0 = 0, uns = 0;
        int local_var = 0;
        char b[5][16];

        path_in(f0, L"map0.bin");
        write_file_bytes(f0, "", 0);
        hf = CreateFileW(f0, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            /* 0-byte file with size 0 -> ERROR_FILE_INVALID (1006) */
            SetLastError(S132_SENT); hm0 = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL); e_m0 = GetLastError();
            /* SEC_RESERVE on real file handle -> ERROR_INVALID_PARAMETER (87) */
            SetLastError(S132_SENT); hmf = CreateFileMappingW(hf, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 4096, NULL); e_mf = GetLastError();
            if (hm0) CloseHandle(hm0);
            if (hmf) CloseHandle(hmf);
            CloseHandle(hf);
        }
        /* Anonymous SEC_RESERVE -> map -> commit page inside view */
        hmr = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
        if (hmr) {
            void *p = MapViewOfFile(hmr, FILE_MAP_WRITE, 0, 0, 0);
            if (p) {
                v_ok = (VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE) != NULL);
                if (v_ok) ((BYTE *)p)[0] = 0x5A;
                UnmapViewOfFile(p);
            }
            CloseHandle(hmr);
        }
        /* Read-only named mapping opened with FILE_MAP_WRITE -> ERROR_ACCESS_DENIED (5) */
        WCHAR mname[64];
        _snwprintf(mname, 64, L"Local\\s132_ro_%lu", GetCurrentProcessId());
        hro = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 4096, mname);
        if (hro) {
            SetLastError(S132_SENT); hop = OpenFileMappingW(FILE_MAP_WRITE, FALSE, mname); e_op = GetLastError();
            if (hop) CloseHandle(hop);
            CloseHandle(hro);
        }
        SetLastError(S132_SENT); un0 = UnmapViewOfFile(NULL); e_un0 = GetLastError();
        SetLastError(S132_SENT); uns = UnmapViewOfFile(&local_var); e_uns = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("m0=%d/%s mf=%d/%s res=%d:%d ro_w=%d/%s un0=%d/%s uns=%d/%s",
            hm0 != NULL, fe(e_m0,b[0]), hmf != NULL, fe(e_mf,b[1]),
            hmr != NULL, v_ok, hop != NULL, fe(e_op,b[2]),
            un0, fe(e_un0,b[3]), uns, fe(e_uns,b[4]));
    }
}

/* ============================================================================
 * GROUP 4: GDI / Fonts / Regions / Metafile / Printing / ICM / DirectWrite (WO-29..44)
 * ============================================================================ */

static int CALLBACK s132_emf_enum(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nObj, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)hdc; (void)ht; (void)rec; (void)nObj;
    (*cnt)++;
    return 0; /* stop immediately on first record */
}

static int CALLBACK s132_font_enum(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)lf; (void)tm; (void)type;
    (*cnt)++;
    return 0; /* stop on first callback */
}

static void grp_s132_gdi(int arg)
{
    (void)arg;

    /* S132-WO-29: SelectObject busy bitmap in 2nd DC + DeleteObject on selected object + invalid DC/obj */
    if (CASE("S132-WO-29.gdi_select_busy_bitmap_and_delete_selected")) {
        HDC dc1 = CreateCompatibleDC(NULL), dc2 = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateCompatibleBitmap(dc1, 4, 4);
        HPEN hp = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
        HGDIOBJ ob1, ob2, op1, sb_inv, sb_nul;
        DWORD e_ob2 = 0, e_delb = 0, e_delp = 0;
        BOOL del_b = 0, del_p = 0;
        DWORD ot_b1 = 0, ot_b2 = 0, ot_p1 = 0, ot_p2 = 0;
        char b[3][16];

        ob1 = SelectObject(dc1, hb);
        SetLastError(S132_SENT); ob2 = SelectObject(dc2, hb); e_ob2 = GetLastError();
        /* DeleteObject while selected into dc1 */
        SetLastError(S132_SENT); del_b = DeleteObject(hb); e_delb = GetLastError();
        ot_b1 = GetObjectType(hb);
        SelectObject(dc1, ob1);
        ot_b2 = GetObjectType(hb);

        op1 = SelectObject(dc1, hp);
        SetLastError(S132_SENT); del_p = DeleteObject(hp); e_delp = GetLastError();
        ot_p1 = GetObjectType(hp);
        SelectObject(dc1, op1);
        ot_p2 = GetObjectType(hp);

        sb_inv = SelectObject((HDC)(ULONG_PTR)0x1234, GetStockObject(BLACK_PEN));
        sb_nul = SelectObject(dc1, NULL);

        DeleteDC(dc1); DeleteDC(dc2);

        g_ret = 1; g_err = 0;
        ROW("b1=%d b2=%d/%s db=%d/%s:%lu->%lu dp=%d/%s:%lu->%lu inv=%d nul=%d",
            ob1 != NULL, ob2 != NULL, fe(e_ob2,b[0]),
            del_b, fe(e_delb,b[1]), (unsigned long)ot_b1, (unsigned long)ot_b2,
            del_p, fe(e_delp,b[2]), (unsigned long)ot_p1, (unsigned long)ot_p2,
            sb_inv != NULL, sb_nul != NULL);
    }

    /* S132-WO-30: BitBlt / StretchBlt / GdiAlphaBlend / GdiTransparentBlt zero/negative/OOB edges */
    if (CASE("S132-WO-30.gdi_bitblt_stretchblt_alpha_transparent_edges")) {
        typedef BOOL (WINAPI *fn_ab)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
        typedef BOOL (WINAPI *fn_tb)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
        HMODULE hms = LoadLibraryW(L"msimg32.dll");
        fn_ab p_ab = hms ? (fn_ab)GET(hms, "AlphaBlend") : NULL;
        fn_tb p_tb = hms ? (fn_tb)GET(hms, "TransparentBlt") : NULL;
        HDC dcs = CreateCompatibleDC(NULL), dcd = CreateCompatibleDC(NULL);
        DWORD *bs = NULL, *bd = NULL;
        HBITMAP hbs = s132_make_dib32(8, 8, &bs), hbd = s132_make_dib32(8, 8, &bd);
        HGDIOBJ os = SelectObject(dcs, hbs), od = SelectObject(dcd, hbd);
        BOOL bb0, bbn, bbo, sb0, sbm, ab_ok = 0, ab_oob = 0, ab_neg = 0, tb_ok = 0, tb_neg = 0;
        DWORD e_abo = 0, e_abn = 0, e_tbn = 0;
        int mirror_ok = 0, trans_ok = 0;
        char b[3][16];

        if (bs && bd) {
            memset(bs, 0, 8 * 8 * 4);
            memset(bd, 0, 8 * 8 * 4);
            bs[0] = 0x00112233u; /* (0,0) */
            bs[7] = 0x00445566u; /* (7,0) */
            bd[0] = 0x00AABBCCu;
        }
        bb0 = BitBlt(dcd, 0, 0, 0, 0, dcs, 0, 0, SRCCOPY);
        bbn = BitBlt(dcd, 0, 0, -2, -2, dcs, 0, 0, SRCCOPY);
        bbo = BitBlt(dcd, 0, 0, 4, 4, dcs, -5, -5, SRCCOPY);
        sb0 = StretchBlt(dcd, 0, 0, 0, 4, dcs, 0, 0, 4, 4, SRCCOPY);
        /* Horizontal mirror via negative src width */
        sbm = StretchBlt(dcd, 0, 0, 8, 1, dcs, 7, 0, -8, 1, SRCCOPY);
        GdiFlush();
        if (bd) mirror_ok = ((bd[0] & 0xFFFFFFu) == 0x445566u);

        if (p_ab) {
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
            ab_ok = p_ab(dcd, 0, 0, 4, 4, dcs, 0, 0, 4, 4, bf);
            SetLastError(S132_SENT); ab_oob = p_ab(dcd, 0, 0, 4, 4, dcs, -2, 0, 4, 4, bf); e_abo = GetLastError();
            SetLastError(S132_SENT); ab_neg = p_ab(dcd, 0, 0, -4, 4, dcs, 0, 0, 4, 4, bf); e_abn = GetLastError();
        }
        if (p_tb) {
            if (bs && bd) {
                bs[0] = 0x00FF00FFu; /* transparent magenta */
                bs[1] = 0x0000FF00u; /* opaque green */
                bd[0] = 0x00123456u;
                bd[1] = 0x00123456u;
            }
            tb_ok = p_tb(dcd, 0, 0, 2, 1, dcs, 0, 0, 2, 1, RGB(255, 0, 255));
            GdiFlush();
            if (bd) trans_ok = ((bd[0] & 0xFFFFFFu) == 0x123456u && (bd[1] & 0xFFFFFFu) == 0x00FF00u);
            SetLastError(S132_SENT); tb_neg = p_tb(dcd, 0, 0, -2, 1, dcs, 0, 0, 2, 1, 0); e_tbn = GetLastError();
        }

        SelectObject(dcs, os); SelectObject(dcd, od);
        DeleteObject(hbs); DeleteObject(hbd);
        DeleteDC(dcs); DeleteDC(dcd);
        if (hms) FreeLibrary(hms);

        g_ret = 1; g_err = 0;
        ROW("bb=0:%d,n:%d,o:%d sb=0:%d,m:%d:%d ab=ok:%d,o:%d/%s,n:%d/%s tb=ok:%d:%d,n:%d/%s",
            bb0, bbn, bbo, sb0, sbm, mirror_ok, ab_ok, ab_oob, fe(e_abo,b[0]),
            ab_neg, fe(e_abn,b[1]), tb_ok, trans_ok, tb_neg, fe(e_tbn,b[2]));
    }

    /* S132-WO-31: CreatePen / ExtCreatePen PS_NULL, PS_INSIDEFRAME, PS_USERSTYLE (0/2/17), PS_COSMETIC width=2 */
    if (CASE("S132-WO-31.gdi_extcreatepen_userstyle_insideframe_null")) {
        LOGBRUSH lb = { BS_SOLID, RGB(10, 20, 30), 0 };
        DWORD st2[2] = { 3, 1 }, st17[17];
        for (int i = 0; i < 17; i++) st17[i] = 1;
        HPEN p_nul, p_inf, p_bad, e_u0, e_u17, e_u2, e_cw2, e_calt;
        DWORD e0, e17, ecw;
        int u2_cnt = -1;
        char b[3][16];

        p_nul = CreatePen(PS_NULL, 5, 0);
        p_inf = CreatePen(PS_INSIDEFRAME, 3, RGB(1, 2, 3));
        p_bad = CreatePen(99, 1, 0);
        SetLastError(S132_SENT); e_u0  = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 0, NULL); e0 = GetLastError();
        SetLastError(S132_SENT); e_u17 = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 17, st17); e17 = GetLastError();
        e_u2  = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 2, &lb, 2, st2);
        if (e_u2) {
            BYTE eb[128];
            int sz = GetObjectW(e_u2, sizeof eb, eb);
            if (sz >= (int)sizeof(EXTLOGPEN)) u2_cnt = (int)((EXTLOGPEN *)eb)->elpNumEntries;
        }
        SetLastError(S132_SENT); e_cw2 = ExtCreatePen(PS_COSMETIC | PS_SOLID, 2, &lb, 0, NULL); ecw = GetLastError();
        e_calt = ExtCreatePen(PS_COSMETIC | PS_ALTERNATE, 1, &lb, 0, NULL);

        if (p_nul) DeleteObject(p_nul);
        if (p_inf) DeleteObject(p_inf);
        if (p_bad) DeleteObject(p_bad);
        if (e_u0) DeleteObject(e_u0);
        if (e_u17) DeleteObject(e_u17);
        if (e_u2) DeleteObject(e_u2);
        if (e_cw2) DeleteObject(e_cw2);
        if (e_calt) DeleteObject(e_calt);

        g_ret = 1; g_err = 0;
        ROW("p=n:%d,if:%d,b:%d eu=0:%d/%s,17:%d/%s,2:%d:%d cw2=%d/%s calt=%d",
            p_nul!=NULL, p_inf!=NULL, p_bad!=NULL,
            e_u0!=NULL, fe(e0,b[0]), e_u17!=NULL, fe(e17,b[1]), e_u2!=NULL, u2_cnt,
            e_cw2!=NULL, fe(ecw,b[2]), e_calt!=NULL);
    }

    /* S132-WO-32: CreateHatchBrush invalid index, CreateBrushIndirect, CreatePatternBrush(NULL), Set/GetBrushOrgEx */
    if (CASE("S132-WO-32.gdi_brush_hatch_dibpattern_and_origin")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBRUSH h_ok, h_m1, h_6, h_ind_bad, h_pat0, h_dib;
        LOGBRUSH lb = { BS_HATCHED, RGB(1, 2, 3), 99 };
        struct { BITMAPINFOHEADER h; DWORD px[4]; } dib;
        POINT oldp = { -1, -1 }, curp = { -1, -1 };
        BOOL sb, gb;

        h_ok = CreateHatchBrush(HS_DIAGCROSS, RGB(255, 0, 0));
        h_m1 = CreateHatchBrush(-1, 0);
        h_6  = CreateHatchBrush(6, 0);
        h_ind_bad = CreateBrushIndirect(&lb);
        h_pat0 = CreatePatternBrush(NULL);
        memset(&dib, 0, sizeof dib);
        dib.h.biSize = sizeof dib.h; dib.h.biWidth = 2; dib.h.biHeight = 2;
        dib.h.biPlanes = 1; dib.h.biBitCount = 32; dib.h.biCompression = BI_RGB;
        h_dib = CreateDIBPatternBrushPt(&dib, DIB_RGB_COLORS);
        sb = SetBrushOrgEx(dc, 3, 5, &oldp);
        gb = GetBrushOrgEx(dc, &curp);

        if (h_ok) DeleteObject(h_ok);
        if (h_m1) DeleteObject(h_m1);
        if (h_6) DeleteObject(h_6);
        if (h_ind_bad) DeleteObject(h_ind_bad);
        if (h_pat0) DeleteObject(h_pat0);
        if (h_dib) DeleteObject(h_dib);
        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("h=ok:%d,m1:%d,6:%d ind99=%d pat0=%d dib=%d org=%d:%ld,%ld,%d:%ld,%ld",
            h_ok!=NULL, h_m1!=NULL, h_6!=NULL, h_ind_bad!=NULL, h_pat0!=NULL, h_dib!=NULL,
            sb, (long)oldp.x, (long)oldp.y, gb, (long)curp.x, (long)curp.y);
    }

    /* S132-WO-33: Path APIs when NO path / OPEN path / CLOSED path + SelectClipPath + PathToRegion consumption */
    if (CASE("S132-WO-33.gdi_path_closed_open_abort_selectclip")) {
        HDC dc = CreateCompatibleDC(NULL);
        BOOL ep0, fl0, wd0, sf0, scp0, bp, cf, ep1, scp1;
        int gp0, gp_open, gp_cnt;
        HRGN r0, r1, r2;
        DWORD e_ep0, e_sf0, e_r0, e_gp0;
        char b[4][16];

        /* No path active */
        SetLastError(S132_SENT); ep0 = EndPath(dc); e_ep0 = GetLastError();
        fl0 = FlattenPath(dc);
        wd0 = WidenPath(dc);
        SetLastError(S132_SENT); sf0 = StrokeAndFillPath(dc); e_sf0 = GetLastError();
        SetLastError(S132_SENT); r0  = PathToRegion(dc); e_r0 = GetLastError();
        scp0 = SelectClipPath(dc, RGN_COPY);
        SetLastError(S132_SENT); gp0 = GetPath(dc, NULL, NULL, 0); e_gp0 = GetLastError();

        /* Open path */
        bp = BeginPath(dc);
        MoveToEx(dc, 0, 0, NULL);
        LineTo(dc, 10, 0);
        LineTo(dc, 10, 10);
        cf = CloseFigure(dc);
        gp_open = GetPath(dc, NULL, NULL, 0);
        ep1 = EndPath(dc);
        gp_cnt = GetPath(dc, NULL, NULL, 0);
        r1 = PathToRegion(dc);
        r2 = PathToRegion(dc); /* already consumed */

        /* SelectClipPath */
        BeginPath(dc); Rectangle(dc, 2, 2, 8, 8); EndPath(dc);
        scp1 = SelectClipPath(dc, RGN_COPY);

        if (r0) DeleteObject(r0);
        if (r1) DeleteObject(r1);
        if (r2) DeleteObject(r2);
        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("no=ep:%d/%s,fl:%d,wd:%d,sf:%d/%s,r:%d/%s,sc:%d,gp:%d/%s op=%d,%d,gp=%d cl=%d,gp=%d,r1=%d,r2=%d,sc=%d",
            ep0, fe(e_ep0,b[0]), fl0, wd0, sf0, fe(e_sf0,b[1]), r0!=NULL, fe(e_r0,b[2]),
            scp0, gp0, fe(e_gp0,b[3]), bp, cf, gp_open, ep1, gp_cnt, r1!=NULL, r2!=NULL, scp1);
    }

    /* S132-WO-34: GetRegionData undersized + CreatePolyPolygonRgn invalid + FrameRgn/InvertRgn/FillRgn */
    if (CASE("S132-WO-34.gdi_region_data_undersize_and_frame_invert")) {
        HRGN r1 = CreateRectRgn(0, 0, 4, 4), r2 = CreateRectRgn(6, 6, 8, 8);
        BYTE buf[256];
        DWORD sz0, sz_hdr, sz_m1, sz_ok;
        DWORD ncnt = 99;
        POINT pts[4] = { {0,0},{4,0},{4,4},{0,4} };
        INT cnt1[1] = { 1 };
        HRGN pp0, pp1;
        HDC dc = CreateCompatibleDC(NULL);
        DWORD *bits = NULL;
        HBITMAP hb = s132_make_dib32(8, 8, &bits);
        HGDIOBJ old = SelectObject(dc, hb);
        BOOL inv_ok, fr_ok;
        int inv_px = 0;

        CombineRgn(r1, r1, r2, RGN_OR);
        sz0 = GetRegionData(r1, 0, NULL);
        sz_hdr = GetRegionData(r1, sizeof(RGNDATAHEADER), (LPRGNDATA)buf);
        sz_m1 = GetRegionData(r1, sz0 > 0 ? sz0 - 1 : 0, (LPRGNDATA)buf);
        sz_ok = GetRegionData(r1, sz0, (LPRGNDATA)buf);
        if (sz_ok == sz0) ncnt = ((RGNDATA *)buf)->rdh.nCount;

        pp0 = CreatePolyPolygonRgn(pts, cnt1, 0, ALTERNATE);
        pp1 = CreatePolyPolygonRgn(pts, cnt1, 1, WINDING);

        if (bits) memset(bits, 0, 8 * 8 * 4);
        inv_ok = InvertRgn(dc, r1);
        GdiFlush();
        if (bits) inv_px = ((bits[0] & 0xFFFFFFu) == 0xFFFFFFu && (bits[5] & 0xFFFFFFu) == 0);
        fr_ok = FrameRgn(dc, r2, (HBRUSH)GetStockObject(WHITE_BRUSH), 1, 1);

        SelectObject(dc, old); DeleteObject(hb); DeleteDC(dc);
        DeleteObject(r1); DeleteObject(r2);
        if (pp0) DeleteObject(pp0);
        if (pp1) DeleteObject(pp1);

        g_ret = 1; g_err = 0;
        ROW("rd=0:%lu,h:%lu,m1:%lu,ok:%d:n=%lu pp=0:%d,1:%d inv=%d:%d fr=%d",
            (unsigned long)sz0, (unsigned long)sz_hdr, (unsigned long)sz_m1,
            sz_ok == sz0, (unsigned long)ncnt, pp0!=NULL, pp1!=NULL, inv_ok, inv_px, fr_ok);
    }

    /* S132-WO-35: EnhMetaFile empty, undersized GetEnhMetaFileBits, SetEnhMetaFileBits bad, Play NULL rect, Enum stop */
    if (CASE("S132-WO-35.gdi_enhmetafile_empty_bounds_play_enum")) {
        HDC emdc = CreateEnhMetaFileW(NULL, NULL, NULL, L"S132App\0S132Title\0");
        HENHMETAFILE hm = emdc ? CloseEnhMetaFile(emdc) : NULL;
        UINT sz0 = 0, sz4 = 99, sz_ok = 0, dlen = 99;
        HENHMETAFILE hm2 = NULL, hmbad = NULL;
        BOOL pl_ok = 0, pl_nul = 0, en_ok = 0;
        int en_cnt = 0;
        BYTE bits[1024], bad[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        WCHAR desc[64];

        if (hm) {
            sz0 = GetEnhMetaFileBits(hm, 0, NULL);
            sz4 = GetEnhMetaFileBits(hm, 4, bits);
            if (sz0 > 0 && sz0 <= sizeof bits) {
                sz_ok = GetEnhMetaFileBits(hm, sz0, bits);
                hm2 = SetEnhMetaFileBits(sz0, bits);
            }
            dlen = GetEnhMetaFileDescriptionW(hm, 64, desc);
            HDC dc = CreateCompatibleDC(NULL);
            RECT rc = { 0, 0, 10, 10 };
            pl_ok = PlayEnhMetaFile(dc, hm, &rc);
            pl_nul = PlayEnhMetaFile(dc, hm, NULL);
            en_ok = EnumEnhMetaFile(dc, hm, s132_emf_enum, &en_cnt, &rc);
            DeleteDC(dc);
            DeleteEnhMetaFile(hm);
        }
        hmbad = SetEnhMetaFileBits(sizeof bad, bad);
        if (hm2) DeleteEnhMetaFile(hm2);
        if (hmbad) DeleteEnhMetaFile(hmbad);

        g_ret = 1; g_err = 0;
        ROW("sz=0:%d,4:%u,ok:%d rt=%d bad=%d desc=%u pl=%d,nul=%d en=%d:%d",
            sz0 > 0, sz4, sz_ok == sz0, hm2 != NULL, hmbad != NULL, dlen, pl_ok, pl_nul, en_ok, en_cnt);
    }

    /* S132-WO-36: GetCharacterPlacementW, GetGlyphOutlineW, GetKerningPairsW, GetFontUnicodeRanges */
    if (CASE("S132-WO-36.gdi_font_gcp_glyphoutline_kerning_unicode")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        HGDIOBJ of = hf ? SelectObject(dc, hf) : NULL;
        GCP_RESULTSW gcp;
        DWORD r_gcp0, r_gcpb, ggo_m, ggo_b0, ggo_b1, ggo_bad, kp0, gs0;
        GLYPHMETRICS gm;
        MAT2 mat = { {0,1}, {0,0}, {0,0}, {0,1} };
        BYTE tiny[4];

        memset(&gcp, 0, sizeof gcp); gcp.lStructSize = sizeof gcp;
        r_gcp0 = GetCharacterPlacementW(dc, L"", 0, 0, &gcp, 0);
        r_gcpb = GetCharacterPlacementW(NULL, L"A", 1, 0, &gcp, 0);

        ggo_m   = GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gm, 0, NULL, &mat);
        ggo_b0  = GetGlyphOutlineW(dc, L'A', GGO_BITMAP, &gm, 0, NULL, &mat);
        ggo_b1  = GetGlyphOutlineW(dc, L'A', GGO_BITMAP, &gm, 1, tiny, &mat);
        ggo_bad = GetGlyphOutlineW(NULL, L'A', GGO_METRICS, &gm, 0, NULL, &mat);

        kp0 = GetKerningPairsW(dc, 0, NULL);
        gs0 = GetFontUnicodeRanges(dc, NULL);

        if (of) SelectObject(dc, of);
        if (hf) DeleteObject(hf);
        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("gcp=0:%lu,b:%lu ggo=m:%d,b0:%d,b1:%d,bad:%d kp=%d gs=%d",
            (unsigned long)r_gcp0, (unsigned long)r_gcpb,
            ggo_m != GDI_ERROR, ggo_b0 != GDI_ERROR && ggo_b0 > 0, ggo_b1 == GDI_ERROR, ggo_bad == GDI_ERROR,
            kp0 < 100000, gs0 >= sizeof(GLYPHSET));
    }

    /* S132-WO-37: AddFontMemResourceEx / RemoveFontMemResourceEx / AddFontResourceExW bad args */
    if (CASE("S132-WO-37.gdi_add_remove_font_mem_and_file_resource")) {
        BYTE junk[16] = { 0 };
        DWORD nf = 99;
        HANDLE h1, h2, h3, h4, h5;
        BOOL rm0, rmb;
        int af_mis, af_bf, rf_mis;
        DWORD e1, e3, e5;
        char b[3][16];

        SetLastError(S132_SENT); h1 = AddFontMemResourceEx(NULL, 16, NULL, &nf); e1 = GetLastError();
        h2 = AddFontMemResourceEx(junk, 0, NULL, &nf);
        SetLastError(S132_SENT); h3 = AddFontMemResourceEx(junk, 16, NULL, NULL); e3 = GetLastError();
        nf = 99;
        h4 = AddFontMemResourceEx(junk, 16, NULL, &nf);
        SetLastError(S132_SENT); h5 = AddFontMemResourceEx(junk, 16, (PVOID)1, &nf); e5 = GetLastError();
        rm0 = RemoveFontMemResourceEx(NULL);
        rmb = RemoveFontMemResourceEx((HANDLE)(ULONG_PTR)0x1234);
        af_mis = AddFontResourceExW(L"C:\\s132_no_font.ttf", FR_PRIVATE, NULL);
        af_bf  = AddFontResourceExW(L"C:\\s132_no_font.ttf", 0x8000u, NULL);
        rf_mis = RemoveFontResourceExW(L"C:\\s132_no_font.ttf", FR_PRIVATE, NULL);

        g_ret = 1; g_err = 0;
        ROW("m=n:%d/%s,z:%d,pc0:%d/%s,jk:%d:%lu,pr:%d/%s rm=%d,%d f=m:%d,bf:%d,rm:%d",
            h1!=NULL, fe(e1,b[0]), h2!=NULL, h3!=NULL, fe(e3,b[1]),
            h4!=NULL, (unsigned long)nf, h5!=NULL, fe(e5,b[2]), rm0, rmb, af_mis, af_bf, rf_mis);
    }

    /* S132-WO-38: EnumFontFamiliesExW filters, non-existent face, callback returning 0, dwFlags != 0 */
    if (CASE("S132-WO-38.gdi_enumfontfamiliesex_filters_and_stop")) {
        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        int c_stop = 0, c_mis = 0, c_fl = 0;
        int r_stop, r_mis, r_fl, r_nul;

        memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
        r_stop = EnumFontFamiliesExW(dc, &lf, s132_font_enum, (LPARAM)&c_stop, 0);

        memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
        wcscpy(lf.lfFaceName, L"S132_NoSuchFont_9999");
        r_mis = EnumFontFamiliesExW(dc, &lf, s132_font_enum, (LPARAM)&c_mis, 0);

        memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
        r_fl = EnumFontFamiliesExW(dc, &lf, s132_font_enum, (LPARAM)&c_fl, 1);

        r_nul = EnumFontFamiliesExW(NULL, &lf, s132_font_enum, (LPARAM)&c_fl, 0);

        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("stop=%d:%d mis=%d:%d fl1=%d:%d nul=%d", r_stop, c_stop, r_mis, c_mis, r_fl, c_fl, r_nul);
    }

    /* S132-WO-39: DWriteCreateFactory + IDWriteTextFormat validation & setters */
    if (CASE("S132-WO-39.gdi_dwrite_textformat_bad_args_and_trimming")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_seti)(void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_setls)(void *, int, float, float);
        typedef struct { int gran; UINT32 delim; UINT32 dcnt; } DWTrim;
        typedef HRESULT (STDMETHODCALLTYPE *fn_settr)(void *, const DWTrim *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cets)(void *, void *, void **);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        void *fac = NULL, *tf = NULL, *tbad = NULL, *tsign = NULL;
        HRESULT hr_f = -1, hr_sz0 = -1, hr_szn = -1, hr_w0 = -1, hr_st = -1, hr_ok = -1;
        HRESULT hr_ta = -1, hr_pa = -1, hr_ww = -1, hr_ls = -1, hr_tr = -1, hr_es = -1;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(hr_f = p_cf(0, &iid_dwf, &fac)) && fac) {
                /* IDWriteFactory vtable[15] = CreateTextFormat, [19] = CreateEllipsisTrimmingSign */
                fn_ctf p_ctf = (fn_ctf)vtbl_of(fac)[15];
                fn_cets p_cets = (fn_cets)vtbl_of(fac)[19];
                hr_sz0 = p_ctf(fac, L"Arial", NULL, 400, 0, 5, 0.0f, L"en-us", &tbad);
                if (tbad) { com_rel(tbad); tbad = NULL; }
                hr_szn = p_ctf(fac, L"Arial", NULL, 400, 0, 5, -5.0f, L"en-us", &tbad);
                if (tbad) { com_rel(tbad); tbad = NULL; }
                hr_w0  = p_ctf(fac, L"Arial", NULL, 0, 0, 5, 12.0f, L"en-us", &tbad);
                if (tbad) { com_rel(tbad); tbad = NULL; }
                hr_st  = p_ctf(fac, L"Arial", NULL, 400, 99, 5, 12.0f, L"en-us", &tbad);
                if (tbad) { com_rel(tbad); tbad = NULL; }
                hr_ok  = p_ctf(fac, L"Arial", NULL, 400, 0, 5, 12.0f, L"", &tf);
                if (SUCCEEDED(hr_ok) && tf) {
                    /* IDWriteTextFormat: [3]=SetTextAlignment, [4]=SetParagraphAlignment,
                     * [5]=SetWordWrapping, [8]=SetTrimming, [9]=SetLineSpacing */
                    hr_ta = ((fn_seti)vtbl_of(tf)[3])(tf, 99);
                    hr_pa = ((fn_seti)vtbl_of(tf)[4])(tf, 99);
                    hr_ww = ((fn_seti)vtbl_of(tf)[5])(tf, 99);
                    hr_ls = ((fn_setls)vtbl_of(tf)[9])(tf, 1 /* UNIFORM */, -1.0f, 1.0f);
                    DWTrim tr = { 99, 0, 0 };
                    hr_tr = ((fn_settr)vtbl_of(tf)[8])(tf, &tr, NULL);
                    hr_es = p_cets(fac, tf, &tsign);
                    if (tsign) com_rel(tsign);
                    com_rel(tf);
                }
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX sz0=%08lX szn=%08lX w0=%08lX st=%08lX ok=%08lX ta=%08lX pa=%08lX ww=%08lX ls=%08lX tr=%08lX es=%08lX",
            (unsigned long)hr_f, (unsigned long)hr_sz0, (unsigned long)hr_szn, (unsigned long)hr_w0,
            (unsigned long)hr_st, (unsigned long)hr_ok, (unsigned long)hr_ta, (unsigned long)hr_pa,
            (unsigned long)hr_ww, (unsigned long)hr_ls, (unsigned long)hr_tr, (unsigned long)hr_es);
    }

    /* S132-WO-40: IDWriteTextLayout on empty string & embedded "\r\n\r\n" HitTest & LineMetrics */
    if (CASE("S132-WO-40.gdi_dwrite_textlayout_empty_crlf_hittest")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, const WCHAR *, UINT32, void *, float, float, void **);
        typedef struct { UINT32 len, nl, tws; float h, b; BOOL trim; } DWLineM;
        typedef struct { float l, t, w, wt, h; UINT32 bcnt, lcnt; float bw, bh; } DWTextM;
        typedef struct { UINT32 pos, len; float l, t, w, h; UINT32 bidi; BOOL isText, isTrim; } DWHitM;
        typedef HRESULT (STDMETHODCALLTYPE *fn_glm)(void *, DWLineM *, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gm)(void *, DWTextM *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_htp)(void *, float, float, BOOL *, BOOL *, DWHitM *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_htt)(void *, UINT32, BOOL, float *, float *, DWHitM *);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        void *fac = NULL, *tf = NULL, *tl0 = NULL, *tl1 = NULL;
        UINT32 lc0 = 99, lc1 = 99, ac1 = 99;
        DWORD l0len = 99, l0nl = 99, l1len = 99, l1nl = 99, l2len = 99, l2nl = 99;
        HRESULT hr_ht0 = -1, hr_hp0 = -1, hr_ht5 = -1;
        BOOL is_tr = -1, is_in = -1;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(p_cf(0, &iid_dwf, &fac)) && fac) {
                fn_ctf p_ctf = (fn_ctf)vtbl_of(fac)[15];
                fn_ctl p_ctl = (fn_ctl)vtbl_of(fac)[18];
                if (SUCCEEDED(p_ctf(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                    /* Empty layout: vtable[59]=GetLineMetrics, [60]=GetMetrics, [64]=HitTestPoint, [65]=HitTestTextPosition */
                    if (SUCCEEDED(p_ctl(fac, L"", 0, tf, 200.0f, 200.0f, &tl0)) && tl0) {
                        DWTextM tm; memset(&tm, 0, sizeof tm);
                        ((fn_gm)vtbl_of(tl0)[60])(tl0, &tm);
                        lc0 = tm.lcnt;
                        DWHitM hm; memset(&hm, 0, sizeof hm);
                        hr_hp0 = ((fn_htp)vtbl_of(tl0)[64])(tl0, 0.0f, 0.0f, &is_tr, &is_in, &hm);
                        float px = 0, py = 0;
                        hr_ht0 = ((fn_htt)vtbl_of(tl0)[65])(tl0, 0, FALSE, &px, &py, &hm);
                        com_rel(tl0);
                    }
                    /* "A\r\n\r\nB" (len 6) -> 3 lines */
                    if (SUCCEEDED(p_ctl(fac, L"A\r\n\r\nB", 6, tf, 200.0f, 200.0f, &tl1)) && tl1) {
                        DWTextM tm; memset(&tm, 0, sizeof tm);
                        ((fn_gm)vtbl_of(tl1)[60])(tl1, &tm);
                        lc1 = tm.lcnt;
                        DWLineM lm[4]; memset(lm, 0, sizeof lm);
                        if (SUCCEEDED(((fn_glm)vtbl_of(tl1)[59])(tl1, lm, 4, &ac1)) && ac1 >= 3) {
                            l0len = lm[0].len; l0nl = lm[0].nl;
                            l1len = lm[1].len; l1nl = lm[1].nl;
                            l2len = lm[2].len; l2nl = lm[2].nl;
                        }
                        float px = 0, py = 0; DWHitM hm; memset(&hm, 0, sizeof hm);
                        hr_ht5 = ((fn_htt)vtbl_of(tl1)[65])(tl1, 5, FALSE, &px, &py, &hm);
                        com_rel(tl1);
                    }
                    com_rel(tf);
                }
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("e=lc:%u,hp:%08lX:%d/%d,ht:%08lX m=lc:%u/%u,l0:%lu/%lu,l1:%lu/%lu,l2:%lu/%lu,ht5:%08lX",
            lc0, (unsigned long)hr_hp0, is_tr, is_in, (unsigned long)hr_ht0,
            lc1, ac1, (unsigned long)l0len, (unsigned long)l0nl, (unsigned long)l1len, (unsigned long)l1nl,
            (unsigned long)l2len, (unsigned long)l2nl, (unsigned long)hr_ht5);
    }

    /* S132-WO-41: IDWriteFontCollection OOB & FindFamilyName miss + IDWriteTypography OOB */
    if (CASE("S132-WO-41.gdi_dwrite_fontcollection_and_typography")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsfc)(void *, void **, BOOL);
        typedef UINT32  (STDMETHODCALLTYPE *fn_gcnt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gff)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ffn)(void *, const WCHAR *, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gfff)(void *, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctyp)(void *, void **);
        typedef struct { UINT32 tag; UINT32 param; } DWF;
        typedef HRESULT (STDMETHODCALLTYPE *fn_af)(void *, DWF);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gf)(void *, UINT32, DWF *);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        void *fac = NULL, *fc = NULL, *ff = NULL, *fnt = NULL, *typ = NULL;
        UINT32 cnt = 0, idx = 123, tcnt = 99;
        BOOL ex = -1;
        HRESULT hr_ffn = -1, hr_oob = -1, hr_nul = -1, hr_af = -1, hr_gf0 = -1, hr_gfo = -1;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(p_cf(0, &iid_dwf, &fac)) && fac) {
                /* Factory: [3]=GetSystemFontCollection, [16]=CreateTypography */
                if (SUCCEEDED(((fn_gsfc)vtbl_of(fac)[3])(fac, &fc, FALSE)) && fc) {
                    /* FontCollection: [3]=GetFontFamilyCount, [4]=GetFontFamily, [5]=FindFamilyName, [6]=GetFontFromFontFace */
                    cnt = ((fn_gcnt)vtbl_of(fc)[3])(fc);
                    hr_ffn = ((fn_ffn)vtbl_of(fc)[5])(fc, L"S132_NoSuchFont_9999", &idx, &ex);
                    hr_oob = ((fn_gff)vtbl_of(fc)[4])(fc, cnt + 5, &ff);
                    if (ff) com_rel(ff);
                    hr_nul = ((fn_gfff)vtbl_of(fc)[6])(fc, NULL, &fnt);
                    if (fnt) com_rel(fnt);
                    com_rel(fc);
                }
                if (SUCCEEDED(((fn_ctyp)vtbl_of(fac)[16])(fac, &typ)) && typ) {
                    /* Typography: [3]=AddFontFeature, [4]=GetFontFeatureCount, [5]=GetFontFeature */
                    DWF f = { 0x6167696Cu /* 'liga' */, 1 }, fo = {0, 0};
                    hr_af  = ((fn_af)vtbl_of(typ)[3])(typ, f);
                    tcnt   = ((fn_gcnt)vtbl_of(typ)[4])(typ);
                    hr_gf0 = ((fn_gf)vtbl_of(typ)[5])(typ, 0, &fo);
                    hr_gfo = ((fn_gf)vtbl_of(typ)[5])(typ, 5, &fo);
                    com_rel(typ);
                }
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("fc=cnt:%d,ffn:%08lX:%d:%d,oob:%08lX,nul:%08lX typ=af:%08lX,c:%u,g0:%08lX,go:%08lX",
            cnt > 0, (unsigned long)hr_ffn, ex, idx == 0xFFFFFFFFu, (unsigned long)hr_oob, (unsigned long)hr_nul,
            (unsigned long)hr_af, tcnt, (unsigned long)hr_gf0, (unsigned long)hr_gfo);
    }

    /* S132-WO-42: ICM GetICMProfileW / SetICMMode / GetColorDirectoryW / OpenColorProfileW */
    if (CASE("S132-WO-42.gdi_icm_color_profile_and_transform_edges")) {
        typedef BOOL (WINAPI *fn_gcd)(LPCWSTR, LPWSTR, PDWORD);
        HMODULE hmsc = LoadLibraryW(L"mscms.dll");
        HDC dc = CreateCompatibleDC(NULL);
        int m_q, m_off, m_bad;
        DWORD sz = 0, csz = 0, e_gip0 = 0, e_gcd0 = 0;
        BOOL gip0, gcd0 = 0, gcd_ok = 0;
        WCHAR cdir[MAX_PATH];
        char b[2][16];

        m_q   = SetICMMode(dc, ICM_QUERY);
        m_off = SetICMMode(dc, ICM_OFF);
        m_bad = SetICMMode(dc, 99);
        SetLastError(S132_SENT); gip0 = GetICMProfileW(dc, &sz, NULL); e_gip0 = GetLastError();
        if (hmsc) {
            fn_gcd p_gcd = (fn_gcd)GET(hmsc, "GetColorDirectoryW");
            if (p_gcd) {
                csz = 0; SetLastError(S132_SENT); gcd0 = p_gcd(NULL, NULL, &csz); e_gcd0 = GetLastError();
                DWORD csz2 = sizeof cdir;
                gcd_ok = p_gcd(NULL, cdir, &csz2);
            }
            FreeLibrary(hmsc);
        }
        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("m=q:%d,off:%d,b:%d gip0=%d/%s:%d gcd=0:%d/%s:%d,ok:%d",
            m_q, m_off, m_bad, gip0, fe(e_gip0,b[0]), sz > 0,
            gcd0, fe(e_gcd0,b[1]), csz > 0, gcd_ok);
    }

    /* S132-WO-43: winspool.drv EnumPrintersW invalid level, OpenPrinterW missing, ClosePrinter(NULL) */
    if (CASE("S132-WO-43.gdi_winspool_printers_and_default_edges")) {
        typedef BOOL (WINAPI *fn_ep)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
        typedef BOOL (WINAPI *fn_op)(LPWSTR, LPHANDLE, LPVOID);
        typedef BOOL (WINAPI *fn_cp)(HANDLE);
        HMODULE hws = LoadLibraryW(L"winspool.drv");
        BOOL ep_bad = 0, op_mis = 0, cp0 = 0;
        DWORD e_epb = 0, e_opm = 0, e_cp0 = 0, need = 0, ret = 0;
        HANDLE hp = NULL;
        char b[3][16];

        if (hws) {
            fn_ep p_ep = (fn_ep)GET(hws, "EnumPrintersW");
            fn_op p_op = (fn_op)GET(hws, "OpenPrinterW");
            fn_cp p_cp = (fn_cp)GET(hws, "ClosePrinter");
            if (p_ep) {
                SetLastError(S132_SENT);
                ep_bad = p_ep(0x02 /* PRINTER_ENUM_LOCAL */, NULL, 99, NULL, 0, &need, &ret);
                e_epb = GetLastError();
            }
            if (p_op) {
                WCHAR badp[] = L"S132_NoSuchPrinter_9999";
                SetLastError(S132_SENT);
                op_mis = p_op(badp, &hp, NULL);
                e_opm = GetLastError();
                if (op_mis && hp && p_cp) p_cp(hp);
            }
            if (p_cp) {
                SetLastError(S132_SENT);
                cp0 = p_cp(NULL);
                e_cp0 = GetLastError();
            }
            FreeLibrary(hws);
        }

        g_ret = 1; g_err = 0;
        ROW("ep99=%d/%s opm=%d/%s cp0=%d/%s",
            ep_bad, fe(e_epb,b[0]), op_mis, fe(e_opm,b[1]), cp0, fe(e_cp0,b[2]));
    }

    /* S132-WO-44: ArcDirection, SetMiterLimit bounds, SetStretchBltMode invalid, Set/GetBoundsRect */
    if (CASE("S132-WO-44.gdi_xform_arc_chord_pie_polyfill_edges")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateCompatibleBitmap(dc, 16, 16);
        HGDIOBJ old = SelectObject(dc, hb);
        int ad0, ad1, ad_bad, sbm_bad;
        FLOAT ml_old = -1.0f;
        BOOL ml_lt1, ml_neg, ml_ok;
        UINT br_set, br_get;
        RECT brc = { 0, 0, 0, 0 };

        ad0 = GetArcDirection(dc);
        ad1 = SetArcDirection(dc, AD_CLOCKWISE);
        ad_bad = SetArcDirection(dc, 99);
        ml_lt1 = SetMiterLimit(dc, 0.5f, &ml_old);
        ml_neg = SetMiterLimit(dc, -1.0f, NULL);
        ml_ok  = SetMiterLimit(dc, 5.0f, &ml_old);
        sbm_bad = SetStretchBltMode(dc, 99);
        br_set = SetBoundsRect(dc, NULL, DCB_ENABLE | DCB_RESET);
        Rectangle(dc, 2, 3, 10, 12);
        br_get = GetBoundsRect(dc, &brc, 0);

        SelectObject(dc, old); DeleteObject(hb); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("ad=%d,%d,b:%d ml=lt1:%d,neg:%d,ok:%d:%.1f sbm99=%d br=s:%u,g:%u:%ld,%ld,%ld,%ld",
            ad0, ad1, ad_bad, ml_lt1, ml_neg, ml_ok, (double)ml_old, sbm_bad,
            br_set, br_get, (long)brc.left, (long)brc.top, (long)brc.right, (long)brc.bottom);
    }
}

/* ============================================================================
 * GROUP 5: User32 / Dialog / Menu / Clipboard / Cursor / Icon / Timer / Hooks (WO-45..60)
 * ============================================================================ */

static BOOL CALLBACK s132_mon_enum(HMONITOR hm, HDC hdc, LPRECT lprc, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)hm; (void)hdc; (void)lprc;
    (*cnt)++;
    return FALSE; /* stop immediately */
}

static void grp_s132_user32(int arg)
{
    (void)arg;

    /* S132-WO-45: Menu duplicate IDs, submenus, Enable/Check/CheckRadioItem, RemoveMenu vs DeleteMenu */
    if (CASE("S132-WO-45.u32_menu_pos_cmd_dupid_enable_check_radio")) {
        HMENU hm = CreateMenu(), sub = CreatePopupMenu();
        MENUITEMINFOW mii;
        int cnt0, id0, id_sub, id_oob;
        BOOL en_ok, en_oob, chk1, chk2, rad_ok, rad_oob, rem_ok, del_ok;
        BOOL sub_after_rem, sub_after_del;

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_ID | MIIM_STRING;
        mii.wID = 100; mii.dwTypeData = L"A"; InsertMenuItemW(hm, 0, TRUE, &mii);
        mii.wID = 100; mii.dwTypeData = L"B"; InsertMenuItemW(hm, 1, TRUE, &mii);
        mii.wID = 101; mii.dwTypeData = L"C"; InsertMenuItemW(hm, 2, TRUE, &mii);
        mii.wID = 102; mii.dwTypeData = L"D"; InsertMenuItemW(hm, 3, TRUE, &mii);
        AppendMenuW(sub, MF_STRING, 200, L"SubItem");
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub");

        cnt0 = GetMenuItemCount(hm);
        id0 = (int)GetMenuItemID(hm, 0);
        id_sub = (int)GetMenuItemID(hm, 4);
        id_oob = (int)GetMenuItemID(hm, 99);

        en_ok  = (EnableMenuItem(hm, 100, MF_BYCOMMAND | MF_GRAYED) != -1);
        en_oob = (EnableMenuItem(hm, 99, MF_BYPOSITION | MF_GRAYED) != -1);
        chk1   = (int)CheckMenuItem(hm, 101, MF_BYCOMMAND | MF_CHECKED);
        chk2   = (int)CheckMenuItem(hm, 101, MF_BYCOMMAND | MF_UNCHECKED);
        rad_ok = CheckMenuRadioItem(hm, 100, 102, 101, MF_BYCOMMAND);
        rad_oob = CheckMenuRadioItem(hm, 102, 100, 101, MF_BYCOMMAND);

        /* RemoveMenu keeps submenu alive; re-attach then DeleteMenu destroys it */
        rem_ok = RemoveMenu(hm, 4, MF_BYPOSITION);
        sub_after_rem = IsMenu(sub);
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub2");
        del_ok = DeleteMenu(hm, 4, MF_BYPOSITION);
        sub_after_del = IsMenu(sub);

        DestroyMenu(hm);

        g_ret = 1; g_err = 0;
        ROW("cnt=%d id=%d,%d,%d en=%d,%d chk=%d,%d rad=%d,%d rem=%d:%d del=%d:%d",
            cnt0, id0, id_sub, id_oob, en_ok, en_oob, chk1, chk2,
            rad_ok, rad_oob, rem_ok, sub_after_rem, del_ok, sub_after_del);
    }

    /* S132-WO-46: SetMenuItemInfoW cbSize=0, separator, GetMenuState on popup, GetMenuStringW trunc, IsMenu */
    if (CASE("S132-WO-46.u32_menu_setmenuiteminfo_and_state_edges")) {
        HMENU hm = CreateMenu(), sub = CreatePopupMenu();
        MENUITEMINFOW mii;
        BOOL s_cb0, s_sep, dm0;
        DWORD e_cb0, st_sub, st_oob;
        int gs0, gs3;
        WCHAR buf[16];
        char s3[16], b[16];

        AppendMenuW(hm, MF_STRING, 10, L"HelloWorld");
        AppendMenuW(sub, MF_STRING, 20, L"S1");
        AppendMenuW(sub, MF_STRING, 21, L"S2");
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub");

        memset(&mii, 0, sizeof mii); mii.cbSize = 0;
        SetLastError(S132_SENT); s_cb0 = SetMenuItemInfoW(hm, 0, TRUE, &mii); e_cb0 = GetLastError();

        gs0 = GetMenuStringW(hm, 0, NULL, 0, MF_BYPOSITION);
        wcscpy(buf, L"ZZZZZ");
        gs3 = GetMenuStringW(hm, 0, buf, 4, MF_BYPOSITION);
        w2a(buf, s3, sizeof s3);

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_FTYPE; mii.fType = MFT_SEPARATOR;
        s_sep = SetMenuItemInfoW(hm, 0, TRUE, &mii);

        st_sub = GetMenuState(hm, 1, MF_BYPOSITION);
        st_oob = GetMenuState(hm, 99, MF_BYPOSITION);
        dm0 = DestroyMenu(NULL);
        BOOL im0 = IsMenu(NULL), imb = IsMenu((HMENU)(ULONG_PTR)0x1234);
        DestroyMenu(hm);

        g_ret = 1; g_err = 0;
        ROW("cb0=%d/%s gs=0:%d,4:%d:%s sep=%d st=%lX,%lX dm0=%d im=%d,%d",
            s_cb0, fe(e_cb0,b), gs0, gs3, s3, s_sep,
            (unsigned long)st_sub, (unsigned long)st_oob, dm0, im0, imb);
    }

    /* S132-WO-47: RegisterClipboardFormatW case/empty/NULL + GetClipboardFormatNameW trunc/standard/unreg */
    if (CASE("S132-WO-47.u32_clipboard_regformat_case_trunc_std")) {
        UINT f1, f2, f_em, f_nu;
        DWORD e_em, e_nu, e_std, e_unr;
        int n0, n1, n4, nex, nstd, nunr;
        WCHAR buf[32];
        char s4[16], b[4][16];

        f1 = RegisterClipboardFormatW(L"S132_Fmt_AbC");
        f2 = RegisterClipboardFormatW(L"s132_fmt_abc");
        SetLastError(S132_SENT); f_em = RegisterClipboardFormatW(L""); e_em = GetLastError();
        SetLastError(S132_SENT); f_nu = RegisterClipboardFormatW(NULL); e_nu = GetLastError();

        n0  = GetClipboardFormatNameW(f1, buf, 0);
        wcscpy(buf, L"ZZZZ");
        n1  = GetClipboardFormatNameW(f1, buf, 1);
        wcscpy(buf, L"ZZZZ");
        n4  = GetClipboardFormatNameW(f1, buf, 4);
        w2a(buf, s4, sizeof s4);
        nex = GetClipboardFormatNameW(f1, buf, 32);

        SetLastError(S132_SENT); nstd = GetClipboardFormatNameW(CF_UNICODETEXT, buf, 32); e_std = GetLastError();
        SetLastError(S132_SENT); nunr = GetClipboardFormatNameW(0xCFFF, buf, 32); e_unr = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("reg=%d,eq=%d em=%u/%s nu=%u/%s g=0:%d,1:%d,4:%d:%s,ex:%d std=%d/%s unr=%d/%s",
            f1 >= 0xC000, f1 == f2, f_em, fe(e_em,b[0]), f_nu, fe(e_nu,b[1]),
            n0, n1, n4, s4, nex, nstd, fe(e_std,b[2]), nunr, fe(e_unr,b[3]));
    }

    /* S132-WO-48: CreateAcceleratorTableW c=0/-1 + CopyAcceleratorTableW count/trunc + Destroy(NULL) */
    if (CASE("S132-WO-48.u32_accel_table_copy_trunc_and_translate")) {
        ACCEL ac[3] = {
            { FVIRTKEY | FCONTROL, 'A', 101 },
            { FVIRTKEY | FALT,     'B', 102 },
            { FVIRTKEY,            VK_F1, 103 }
        };
        ACCEL dst[5];
        HACCEL h0, hm1, hok;
        int c_null = -1, c_0 = -1, c_2 = -1, c_5 = -1;
        BOOL d_nul, d_ok = 0, d_dup = 0;

        h0  = CreateAcceleratorTableW(ac, 0);
        hm1 = CreateAcceleratorTableW(ac, -1);
        hok = CreateAcceleratorTableW(ac, 3);
        if (hok) {
            c_null = CopyAcceleratorTableW(hok, NULL, 0);
            c_0    = CopyAcceleratorTableW(hok, dst, 0);
            c_2    = CopyAcceleratorTableW(hok, dst, 2);
            c_5    = CopyAcceleratorTableW(hok, dst, 5);
            d_ok   = DestroyAcceleratorTable(hok);
            d_dup  = DestroyAcceleratorTable(hok);
        }
        d_nul = DestroyAcceleratorTable(NULL);

        g_ret = 1; g_err = 0;
        ROW("cr=0:%d,m1:%d,ok:%d cp=n:%d,0:%d,2:%d,5:%d d=n:%d,ok:%d,dup:%d",
            h0!=NULL, hm1!=NULL, hok!=NULL, c_null, c_0, c_2, c_5, d_nul, d_ok, d_dup);
    }

    /* S132-WO-49: CreateIconIndirect mono cursor vs color icon hotspot forcing + CopyIcon + CopyImage scale */
    if (CASE("S132-WO-49.u32_icon_mono_vs_color_hotspot_copy")) {
        BYTE mbits[16 * 32 / 8];
        memset(mbits, 0, sizeof mbits);
        HBITMAP hmask32 = CreateBitmap(16, 32, 1, 1, mbits);
        HBITMAP hmask16 = CreateBitmap(16, 16, 1, 1, mbits);
        HBITMAP hcol16  = s132_make_dib32(16, 16, NULL);
        ICONINFO ii, o1, o2;
        HICON hcur, hico, hcp, hsc;
        int c_fi = -1, c_hx = -1, c_hy = -1, c_col = -1, c_mh = -1;
        int i_fi = -1, i_hx = -1, i_hy = -1, i_col = -1, sc_w = -1;

        /* Monochrome cursor (fIcon=FALSE, hotspot=3,5) */
        ii.fIcon = FALSE; ii.xHotspot = 3; ii.yHotspot = 5;
        ii.hbmMask = hmask32; ii.hbmColor = NULL;
        hcur = CreateIconIndirect(&ii);
        if (hcur) {
            memset(&o1, 0, sizeof o1);
            if (GetIconInfo(hcur, &o1)) {
                BITMAP bm; memset(&bm, 0, sizeof bm);
                if (o1.hbmMask) GetObjectW(o1.hbmMask, sizeof bm, &bm);
                c_fi = o1.fIcon; c_hx = (int)o1.xHotspot; c_hy = (int)o1.yHotspot;
                c_col = (o1.hbmColor != NULL); c_mh = bm.bmHeight;
                if (o1.hbmMask) DeleteObject(o1.hbmMask);
                if (o1.hbmColor) DeleteObject(o1.hbmColor);
            }
            DestroyCursor((HCURSOR)hcur);
        }

        /* Color icon (fIcon=TRUE, hotspot=9,9 -> Win11 overrides to 8,8!) */
        ii.fIcon = TRUE; ii.xHotspot = 9; ii.yHotspot = 9;
        ii.hbmMask = hmask16; ii.hbmColor = hcol16;
        hico = CreateIconIndirect(&ii);
        hcp = hico ? CopyIcon(hico) : NULL;
        hsc = hico ? (HICON)CopyImage(hico, IMAGE_ICON, 32, 32, 0) : NULL;
        if (hico) {
            memset(&o2, 0, sizeof o2);
            if (GetIconInfo(hico, &o2)) {
                i_fi = o2.fIcon; i_hx = (int)o2.xHotspot; i_hy = (int)o2.yHotspot;
                i_col = (o2.hbmColor != NULL);
                if (o2.hbmMask) DeleteObject(o2.hbmMask);
                if (o2.hbmColor) DeleteObject(o2.hbmColor);
            }
            DestroyIcon(hico);
        }
        if (hsc) {
            memset(&o2, 0, sizeof o2);
            if (GetIconInfo(hsc, &o2)) {
                BITMAP bm; memset(&bm, 0, sizeof bm);
                if (o2.hbmColor) GetObjectW(o2.hbmColor, sizeof bm, &bm);
                sc_w = bm.bmWidth;
                if (o2.hbmMask) DeleteObject(o2.hbmMask);
                if (o2.hbmColor) DeleteObject(o2.hbmColor);
            }
            DestroyIcon(hsc);
        }
        if (hcp) DestroyIcon(hcp);
        DeleteObject(hmask32); DeleteObject(hmask16); DeleteObject(hcol16);

        g_ret = 1; g_err = 0;
        ROW("cur=%d:%d,%d,col=%d,mh=%d ico=%d:%d,%d,col=%d cp=%d sc=%d",
            c_fi, c_hx, c_hy, c_col, c_mh, i_fi, i_hx, i_hy, i_col, hcp!=NULL, sc_w);
    }

    /* S132-WO-50: LoadImageW stock icons/cursors/bitmaps, missing/0-byte file, bad uType/res */
    if (CASE("S132-WO-50.u32_loadimage_bad_res_file_and_stock")) {
        WCHAR f0[MAX_PATH];
        HANDLE hi, hc, hb, hmis, h0, hbt, hres;
        DWORD e_mis, e_0, e_bt, e_res;
        char b[4][16];

        path_in(f0, L"empty.ico");
        write_file_bytes(f0, "", 0);

        hi = LoadImageW(NULL, MAKEINTRESOURCEW(32512 /* OIC_SAMPLE */), IMAGE_ICON, 0, 0, LR_SHARED | LR_DEFAULTSIZE);
        hc = LoadImageW(NULL, MAKEINTRESOURCEW(32512 /* OCR_NORMAL */), IMAGE_CURSOR, 0, 0, LR_SHARED | LR_DEFAULTSIZE);
        hb = LoadImageW(NULL, MAKEINTRESOURCEW(32754 /* OBM_CLOSE */), IMAGE_BITMAP, 0, 0, LR_SHARED);

        SetLastError(S132_SENT); hmis = LoadImageW(NULL, L"C:\\s132_no_such.ico", IMAGE_ICON, 0, 0, LR_LOADFROMFILE); e_mis = GetLastError();
        SetLastError(S132_SENT); h0   = LoadImageW(NULL, f0, IMAGE_ICON, 0, 0, LR_LOADFROMFILE); e_0 = GetLastError();
        SetLastError(S132_SENT); hbt  = LoadImageW(NULL, MAKEINTRESOURCEW(32512), 99, 0, 0, LR_SHARED); e_bt = GetLastError();
        SetLastError(S132_SENT); hres = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(54321), IMAGE_ICON, 0, 0, 0); e_res = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("stk=%d,%d,%d mis=%d/%s z=%d/%s bt=%d/%s res=%d/%s",
            hi!=NULL, hc!=NULL, hb!=NULL,
            hmis!=NULL, fe(e_mis,b[0]), h0!=NULL, fe(e_0,b[1]),
            hbt!=NULL, fe(e_bt,b[2]), hres!=NULL, fe(e_res,b[3]));
    }

    /* S132-WO-51: SetTimer / KillTimer replace ID, uElapse=0/0xFFFFFFFF, HWND==NULL auto-ID & replace */
    if (CASE("S132-WO-51.u32_timer_replace_zero_max_null_hwnd")) {
        s132_reg_class(L"S132_TmrCls", 0, 0);
        HWND hw = CreateWindowExW(0, L"S132_TmrCls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        UINT_PTR t1 = 0, t2 = 0, t3 = 0, n1 = 0, n2 = 0, n3 = 0;
        BOOL k1 = 0, k2 = 0, kn1 = 0, kn2 = 0;
        DWORD ek2 = 0, ekn2 = 0;
        char b[2][16];

        if (hw) {
            t1 = SetTimer(hw, 7, 100, NULL);
            t2 = SetTimer(hw, 7, 0, NULL);
            t3 = SetTimer(hw, 7, 0xFFFFFFFFu, NULL);
            k1 = KillTimer(hw, 7);
            SetLastError(S132_SENT); k2 = KillTimer(hw, 7); ek2 = GetLastError();
            DestroyWindow(hw);
        }
        n1 = SetTimer(NULL, 0, 1000, NULL);
        n2 = n1 ? SetTimer(NULL, n1, 1000, NULL) : 0;
        n3 = SetTimer(NULL, 12345, 1000, NULL);
        if (n1) {
            kn1 = KillTimer(NULL, n1);
            SetLastError(S132_SENT); kn2 = KillTimer(NULL, n1); ekn2 = GetLastError();
        }
        if (n3) KillTimer(NULL, n3);
        UnregisterClassW(L"S132_TmrCls", GetModuleHandleW(NULL));

        g_ret = 1; g_err = 0;
        ROW("w=%llu,%llu,%llu k=%d,%d/%s n=ok:%d,rep:%d,nz:%d kn=%d,%d/%s",
            (unsigned long long)t1, (unsigned long long)t2, (unsigned long long)t3,
            k1, k2, fe(ek2,b[0]), n1 != 0, n2 == n1, (n3 != 0 && n3 != 12345),
            kn1, kn2, fe(ekn2,b[1]));
    }

    /* S132-WO-52: RegisterClassExW cbSize=0/short, dup 1410, UnregisterClassW in-use 1412, by ATOM */
    if (CASE("S132-WO-52.u32_registerclassex_cbsize_dup_unreg_inuse")) {
        WNDCLASSEXW wcx;
        ATOM a0, as, a1, adup;
        DWORD e0, es, edup, eu_in = 0, eu_2 = 0;
        BOOL u_in = 0, u_ok = 0, u_2 = 0, u_atom = 0;
        char b[5][16];

        memset(&wcx, 0, sizeof wcx);
        wcx.lpfnWndProc = s132_wndproc; wcx.hInstance = GetModuleHandleW(NULL);
        wcx.lpszClassName = L"S132_RegEx_A";
        wcx.cbSize = 0;
        SetLastError(S132_SENT); a0 = RegisterClassExW(&wcx); e0 = GetLastError();
        wcx.cbSize = sizeof(wcx) - 4;
        SetLastError(S132_SENT); as = RegisterClassExW(&wcx); es = GetLastError();
        wcx.cbSize = sizeof(wcx);
        a1 = RegisterClassExW(&wcx);
        SetLastError(S132_SENT); adup = RegisterClassExW(&wcx); edup = GetLastError();

        HWND hw = a1 ? CreateWindowExW(0, L"S132_RegEx_A", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wcx.hInstance, NULL) : NULL;
        if (hw) {
            SetLastError(S132_SENT); u_in = UnregisterClassW(L"S132_RegEx_A", wcx.hInstance); eu_in = GetLastError();
            DestroyWindow(hw);
        }
        u_ok = UnregisterClassW(L"S132_RegEx_A", wcx.hInstance);
        SetLastError(S132_SENT); u_2 = UnregisterClassW(L"S132_RegEx_A", wcx.hInstance); eu_2 = GetLastError();

        /* Re-register and unregister by ATOM */
        ATOM a2 = RegisterClassExW(&wcx);
        if (a2) u_atom = UnregisterClassW((LPCWSTR)(ULONG_PTR)a2, wcx.hInstance);

        g_ret = 1; g_err = 0;
        ROW("cb=0:%d/%s,s:%d/%s ok=%d dup=%d/%s u=in:%d/%s,ok:%d,2:%d/%s,at:%d",
            a0!=0, fe(e0,b[0]), as!=0, fe(es,b[1]), a1!=0, adup!=0, fe(edup,b[2]),
            u_in, fe(eu_in,b[3]), u_ok, u_2, fe(eu_2,b[4]), u_atom);
    }

    /* S132-WO-53: GetClassInfoExW on all 7 builtin classes + cbSize=0 + missing */
    if (CASE("S132-WO-53.u32_getclassinfoex_builtin_classes")) {
        static const WCHAR *const names[7] = {
            L"BUTTON", L"EDIT", L"STATIC", L"LISTBOX", L"COMBOBOX", L"SCROLLBAR", L"#32770"
        };
        char out[256];
        int pos = 0, i;
        WNDCLASSEXW wcx;
        BOOL ok0, okm;
        DWORD e0, em;
        char b[2][16];

        for (i = 0; i < 7; i++) {
            memset(&wcx, 0, sizeof wcx); wcx.cbSize = sizeof wcx;
            BOOL ok = GetClassInfoExW(NULL, names[i], &wcx);
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d,%d",
                            i ? " " : "", ok, wcx.lpfnWndProc != NULL, wcx.cbWndExtra > 0);
        }
        memset(&wcx, 0, sizeof wcx); wcx.cbSize = 0;
        SetLastError(S132_SENT); ok0 = GetClassInfoExW(NULL, L"BUTTON", &wcx); e0 = GetLastError();
        memset(&wcx, 0, sizeof wcx); wcx.cbSize = sizeof wcx;
        SetLastError(S132_SENT); okm = GetClassInfoExW(NULL, L"S132_NoClass_99", &wcx); em = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("%s cb0=%d/%s mis=%d/%s", out, ok0, fe(e0,b[0]), okm, fe(em,b[1]));
    }

    /* S132-WO-54: GetNextDlgTabItem / GetNextDlgGroupItem / MapDialogRect / IsDialogMessageW */
    if (CASE("S132-WO-54.u32_dialog_tab_group_maprect_isdlgmsg")) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        HWND dlg = CreateWindowExW(0, L"#32770", L"D", WS_POPUP, 0, 0, 200, 200, NULL, NULL, hi, NULL);
        HWND c1 = NULL, c2 = NULL, c3 = NULL, c4 = NULL;
        int t_1 = -1, t_wrap = -1, t_nul = -1, g_1 = -1, g_wrap = -1;
        BOOL mr_ok = 0, dm_nul = 0, dm_msg = 0;
        int mr_gt = 0;

        if (dlg) {
            c1 = CreateWindowExW(0, L"BUTTON", L"1", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_GROUP, 0, 0, 40, 20, dlg, (HMENU)1, hi, NULL);
            c2 = CreateWindowExW(0, L"BUTTON", L"2", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_DISABLED, 0, 25, 40, 20, dlg, (HMENU)2, hi, NULL);
            (void)c2;
            c3 = CreateWindowExW(0, L"BUTTON", L"3", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 50, 40, 20, dlg, (HMENU)3, hi, NULL);
            c4 = CreateWindowExW(0, L"BUTTON", L"4", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_GROUP, 0, 75, 40, 20, dlg, (HMENU)4, hi, NULL);

            HWND r = GetNextDlgTabItem(dlg, c1, FALSE); t_1 = (r == c3); /* skips disabled c2 */
            r = GetNextDlgTabItem(dlg, c1, TRUE);       t_wrap = (r == c4);
            r = GetNextDlgTabItem(dlg, NULL, FALSE);    t_nul = (r == c1);
            r = GetNextDlgGroupItem(dlg, c1, FALSE);    g_1 = (r == c3);
            r = GetNextDlgGroupItem(dlg, c1, TRUE);     g_wrap = (r == c3);

            RECT rc = { 0, 0, 4, 8 };
            mr_ok = MapDialogRect(dlg, &rc);
            mr_gt = (rc.right > 0 && rc.bottom > 0);

            MSG m; memset(&m, 0, sizeof m); m.hwnd = dlg; m.message = WM_NULL;
            dm_msg = IsDialogMessageW(dlg, &m);
            dm_nul = IsDialogMessageW(NULL, &m);
            DestroyWindow(dlg);
        }

        g_ret = 1; g_err = 0;
        ROW("tab=%d,%d,%d grp=%d,%d mr=%d:%d idm=%d,%d",
            t_1, t_wrap, t_nul, g_1, g_wrap, mr_ok, mr_gt, dm_msg, dm_nul);
    }

    /* S132-WO-55: DrawEdge / DrawFrameControl / DrawFocusRect / InvertRect / FrameRect degenerate rects */
    if (CASE("S132-WO-55.u32_drawedge_framecontrol_focus_invert_degen")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = s132_make_dib32(16, 16, NULL);
        HGDIOBJ old = SelectObject(dc, hb);
        HBRUSH br = (HBRUSH)GetStockObject(WHITE_BRUSH);
        RECT rn = { 2, 2, 10, 10 }, re = { 5, 5, 5, 5 }, ri = { 10, 10, 2, 2 }, ra = { 2, 2, 10, 10 };
        BOOL de_n, de_e, de_i, de_a, df_ok, df_bad, dfoc_e, inv_e, inv_i;
        int fr_e, fr_i, adj_ok;

        de_n = DrawEdge(dc, &rn, EDGE_RAISED, BF_RECT);
        de_e = DrawEdge(dc, &re, EDGE_RAISED, BF_RECT);
        de_i = DrawEdge(dc, &ri, EDGE_RAISED, BF_RECT);
        de_a = DrawEdge(dc, &ra, EDGE_RAISED, BF_RECT | BF_ADJUST);
        adj_ok = (ra.left == 4 && ra.top == 4 && ra.right == 8 && ra.bottom == 8);

        df_ok  = DrawFrameControl(dc, &rn, DFC_BUTTON, DFCS_BUTTONPUSH);
        df_bad = DrawFrameControl(dc, &rn, 99, 0);
        dfoc_e = DrawFocusRect(dc, &re);
        inv_e  = InvertRect(dc, &re);
        inv_i  = InvertRect(dc, &ri);
        fr_e   = FrameRect(dc, &re, br);
        fr_i   = FrameRect(dc, &ri, br);

        SelectObject(dc, old); DeleteObject(hb); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("de=n:%d,e:%d,i:%d,a:%d:%d df=ok:%d,b:%d foc=%d inv=%d,%d fr=%d,%d",
            de_n, de_e, de_i, de_a, adj_ok, df_ok, df_bad, dfoc_e, inv_e, inv_i, fr_e, fr_i);
    }

    /* S132-WO-56: MapVirtualKeyExW / GetKeyNameTextW / ToUnicodeEx / VkKeyScanExW (US layout 00000409) */
    if (CASE("S132-WO-56.u32_kbd_tounicodeex_scancode_keynametext")) {
        HKL us = LoadKeyboardLayoutW(L"00000409", 0);
        UINT m0, m1, m2, m3, m4, m99, mfe;
        WCHAR buf[32];
        int kn0, kn1, kn_z, kn_a;
        BYTE ks[256];
        int tu_a, tu_A, tu_0, tu_ctrl;
        SHORT vk_a, vk_A, vk_1, vk_ex, vk_sm;

        m0  = MapVirtualKeyExW('A', MAPVK_VK_TO_VSC, us);
        m1  = MapVirtualKeyExW(0x1E, MAPVK_VSC_TO_VK, us);
        m2  = MapVirtualKeyExW('A', MAPVK_VK_TO_CHAR, us);
        m3  = MapVirtualKeyExW(0x36, MAPVK_VSC_TO_VK_EX, us); /* RSHIFT */
        m4  = MapVirtualKeyExW(VK_RSHIFT, MAPVK_VK_TO_VSC_EX, us);
        m99 = MapVirtualKeyExW('A', 99, us);
        mfe = MapVirtualKeyExW(0xFE, MAPVK_VSC_TO_VK, us);

        kn0  = GetKeyNameTextW(0x001E0000, buf, 0);
        kn1  = GetKeyNameTextW(0x001E0000, buf, 1);
        kn_z = GetKeyNameTextW(0, buf, 32);
        kn_a = GetKeyNameTextW(0x001E0000, buf, 32);

        memset(ks, 0, sizeof ks);
        tu_a = ToUnicodeEx('A', 0x1E, ks, buf, 8, 0, us);
        WCHAR ch_a = (tu_a == 1) ? buf[0] : 0;
        ks[VK_SHIFT] = 0x80;
        tu_A = ToUnicodeEx('A', 0x1E, ks, buf, 8, 0, us);
        WCHAR ch_A = (tu_A == 1) ? buf[0] : 0;
        tu_0 = ToUnicodeEx('A', 0x1E, ks, buf, 0, 0, us);
        tu_ctrl = ToUnicodeEx(VK_CONTROL, 0x1D, ks, buf, 8, 0, us);

        vk_a  = VkKeyScanExW(L'a', us);
        vk_A  = VkKeyScanExW(L'A', us);
        vk_1  = VkKeyScanExW(L'1', us);
        vk_ex = VkKeyScanExW(L'!', us);
        vk_sm = VkKeyScanExW(0x2603, us);

        g_ret = 1; g_err = 0;
        ROW("mv=%X,%X,%X,%X,%X,%X,%X kn=0:%d,1:%d,z:%d,a:%d tu=%d:%X,%d:%X,0:%d,c:%d vk=%04X,%04X,%04X,%04X,%d",
            m0, m1, m2, m3, m4, m99, mfe, kn0, kn1, kn_z, kn_a,
            tu_a, (unsigned)ch_a, tu_A, (unsigned)ch_A, tu_0, tu_ctrl,
            (unsigned)(WORD)vk_a, (unsigned)(WORD)vk_A, (unsigned)(WORD)vk_1, (unsigned)(WORD)vk_ex, (int)vk_sm);
    }

    /* S132-WO-57: RegisterWindowMessageW empty/NULL/255/256/case + BroadcastSystemMessageExW */
    if (CASE("S132-WO-57.u32_broadcast_sysmsg_and_regwinmsg_limits")) {
        WCHAR s255[256], s256[257];
        UINT m1, m2, m_em, m_nu, m_255, m_256;
        DWORD e_em, e_nu, e_256;
        DWORD rec = BSM_APPLICATIONS;
        BSMINFO bi;
        long bsm_r;
        char b[3][16];

        for (int i = 0; i < 255; i++) s255[i] = L'A';
        s255[255] = 0;
        for (int i = 0; i < 256; i++) s256[i] = L'B';
        s256[256] = 0;

        m1 = RegisterWindowMessageW(L"S132_Msg_AbC");
        m2 = RegisterWindowMessageW(L"s132_msg_abc");
        SetLastError(S132_SENT); m_em  = RegisterWindowMessageW(L""); e_em = GetLastError();
        SetLastError(S132_SENT); m_nu  = RegisterWindowMessageW(NULL); e_nu = GetLastError();
        m_255 = RegisterWindowMessageW(s255);
        SetLastError(S132_SENT); m_256 = RegisterWindowMessageW(s256); e_256 = GetLastError();

        memset(&bi, 0, sizeof bi); bi.cbSize = sizeof bi;
        bsm_r = BroadcastSystemMessageExW(BSF_IGNORECURRENTTASK | BSF_POSTMESSAGE, &rec, WM_NULL, 0, 0, &bi);

        g_ret = 1; g_err = 0;
        ROW("m=%d,eq=%d em=%u/%s nu=%u/%s l255=%d l256=%d/%s bsm=%ld",
            m1 >= 0xC000, m1 == m2, m_em, fe(e_em,b[0]), m_nu, fe(e_nu,b[1]),
            m_255 >= 0xC000, m_256 >= 0xC000, fe(e_256,b[2]), bsm_r);
    }

    /* S132-WO-58: SetLayeredWindowAttributes / GetLayeredWindowAttributes non-layered, partial NULL, invalid HWND */
    if (CASE("S132-WO-58.u32_setlayered_alpha_and_update_edges")) {
        s132_reg_class(L"S132_LayCls", 0, 0);
        HINSTANCE hi = GetModuleHandleW(NULL);
        HWND hplain = CreateWindowExW(0, L"S132_LayCls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
        HWND hlay   = CreateWindowExW(WS_EX_LAYERED, L"S132_LayCls", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hi, NULL);
        BOOL s_pl = 0, g_pl = 0, s_ok = 0, g_all = 0, g_part = 0, s_f0 = 0, s_inv = 0;
        DWORD e_spl = 0, e_gpl = 0, e_sf0 = 0, e_inv = 0;
        COLORREF ck = 0; BYTE al = 0; DWORD fl = 0;
        char b[4][16];

        if (hplain) {
            SetLastError(S132_SENT); s_pl = SetLayeredWindowAttributes(hplain, 0, 128, LWA_ALPHA); e_spl = GetLastError();
            SetLastError(S132_SENT); g_pl = GetLayeredWindowAttributes(hplain, &ck, &al, &fl); e_gpl = GetLastError();
            DestroyWindow(hplain);
        }
        if (hlay) {
            SetLastError(S132_SENT); s_f0 = SetLayeredWindowAttributes(hlay, 0, 0, 0); e_sf0 = GetLastError();
            s_ok = SetLayeredWindowAttributes(hlay, RGB(1, 2, 3), 200, LWA_COLORKEY | LWA_ALPHA);
            g_all = GetLayeredWindowAttributes(hlay, &ck, &al, &fl);
            BYTE al2 = 0;
            g_part = GetLayeredWindowAttributes(hlay, NULL, &al2, NULL) && al2 == 200;
            DestroyWindow(hlay);
        }
        SetLastError(S132_SENT); s_inv = SetLayeredWindowAttributes((HWND)(ULONG_PTR)0x1234, 0, 128, LWA_ALPHA); e_inv = GetLastError();
        UnregisterClassW(L"S132_LayCls", hi);

        g_ret = 1; g_err = 0;
        ROW("pl=s:%d/%s,g:%d/%s f0=%d/%s ok=%d g=%d:%lX,%u,%lX part=%d inv=%d/%s",
            s_pl, fe(e_spl,b[0]), g_pl, fe(e_gpl,b[1]), s_f0, fe(e_sf0,b[2]),
            s_ok, g_all, (unsigned long)ck, (unsigned)al, (unsigned long)fl, g_part, s_inv, fe(e_inv,b[3]));
    }

    /* S132-WO-59: wsprintfW / wsprintfA lenient formats (%hs, %ls, %I64d, %S, NULL %s, 1024-char cap) */
    if (CASE("S132-WO-59.u32_wsprintf_wvsprintf_lenient_formats")) {
        WCHAR wb[1100], big[1100];
        char ab[256], s1[64], s2[64], s3[64];
        int rw1, rw2, rw_big, ra1, r_null = -1;
        DWORD exc_null = 0;

        rw1 = wsprintfW(wb, L"%hs|%ls|%I64d|%#x", "abc", L"XYZ", (LONGLONG)-1234567890123LL, 0);
        w2a(wb, s1, sizeof s1);
        rw2 = wsprintfW(wb, L"%S|%C", "hi", 'Q');
        w2a(wb, s2, sizeof s2);
        ra1 = wsprintfA(ab, "%ls|%hs|%I64u", L"wide", "nar", (ULONGLONG)42);
        snprintf(s3, sizeof s3, "%.63s", ab);

        for (int i = 0; i < 1090; i++) big[i] = L'x';
        big[1090] = 0;
        rw_big = wsprintfW(wb, L"%ls", big);

        g_exc = 0;
        TRY { r_null = wsprintfW(wb, L"[%s]", (const WCHAR *)NULL); } CATCH
        exc_null = g_exc; g_exc = 0;

        g_ret = 1; g_err = 0;
        ROW("w1=%d:%s w2=%d:%s a1=%d:%s big=%d nul=%d/%08lX",
            rw1, s1, rw2, s2, ra1, s3, rw_big, r_null, (unsigned long)exc_null);
    }

    /* S132-WO-60: EnumDisplayMonitors offscreen/empty/early-stop + EnumDisplaySettingsExW invalid */
    if (CASE("S132-WO-60.u32_enumdisplaymonitors_and_settings_edges")) {
        int c_off = 0, c_emp = 0, c_stp = 0;
        RECT r_off = { 90000, 90000, 90010, 90010 }, r_emp = { 0, 0, 0, 0 };
        BOOL e_off, e_emp, e_stp, ds_cur, ds_oob, ds_sz0;
        DEVMODEW dm;

        e_off = EnumDisplayMonitors(NULL, &r_off, s132_mon_enum, (LPARAM)&c_off);
        e_emp = EnumDisplayMonitors(NULL, &r_emp, s132_mon_enum, (LPARAM)&c_emp);
        e_stp = EnumDisplayMonitors(NULL, NULL, s132_mon_enum, (LPARAM)&c_stp);

        memset(&dm, 0, sizeof dm); dm.dmSize = sizeof dm;
        ds_cur = EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &dm, 0);
        memset(&dm, 0, sizeof dm); dm.dmSize = sizeof dm;
        ds_oob = EnumDisplaySettingsExW(NULL, 999999u, &dm, 0);
        memset(&dm, 0, sizeof dm); dm.dmSize = 0;
        ds_sz0 = EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &dm, 0);

        g_ret = 1; g_err = 0;
        ROW("em=off:%d:%d,emp:%d:%d,stp:%d:%d ds=cur:%d,oob:%d,sz0:%d",
            e_off, c_off, e_emp, c_emp, e_stp, c_stp, ds_cur, ds_oob, ds_sz0);
    }
}

/* ============================================================================
 * GROUP 6: COM / OLE / Shell / Shlwapi / MSI / Cabinet / Crypto / Net / CRT (WO-61..84)
 * ============================================================================ */

/* Helper thread for WO-61 clean COM apartment lifecycle */
typedef struct {
    HRESULT h_apt0, h_ctx0, h_sta1, h_apt1, h_ctx1, h_sta2, h_mta_bad, h_apt_end, h_mta1, h_apt2, h_sta_bad;
    int t1, q1, t2, q2;
} s132_com_res_t;

static DWORD WINAPI s132_com_thread(LPVOID p)
{
    typedef HRESULT (WINAPI *fn_gat)(int *, int *);
    typedef HRESULT (WINAPI *fn_goc)(const GUID *, void **);
    static const GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    HMODULE ho = GetModuleHandleW(L"ole32.dll");
    fn_gat p_gat = ho ? (fn_gat)GET(ho, "CoGetApartmentType") : NULL;
    fn_goc p_goc = ho ? (fn_goc)GET(ho, "CoGetObjectContext") : NULL;
    s132_com_res_t *r = (s132_com_res_t *)p;
    void *ctx = NULL;
    int t = -1, q = -1;

    r->h_apt0 = p_gat ? p_gat(&t, &q) : -1;
    r->h_ctx0 = p_goc ? p_goc(&iid_unk, &ctx) : -1;
    if (ctx) { com_rel(ctx); ctx = NULL; }

    r->h_sta1 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h_apt1 = p_gat ? p_gat(&r->t1, &r->q1) : -1;
    r->h_ctx1 = p_goc ? p_goc(&iid_unk, &ctx) : -1;
    if (ctx) { com_rel(ctx); ctx = NULL; }

    r->h_sta2 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h_mta_bad = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    CoUninitialize();
    CoUninitialize();
    r->h_apt_end = p_gat ? p_gat(&t, &q) : -1;
    /* Unbalanced extra CoUninitialize */
    CoUninitialize();

    r->h_mta1 = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    r->h_apt2 = p_gat ? p_gat(&r->t2, &r->q2) : -1;
    r->h_sta_bad = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoUninitialize();
    return 0;
}

/* Minimal IAdviseSink for WO-62 */
typedef struct {
    const IAdviseSinkVtbl *lpVtbl;
    LONG ref;
} s132_sink_t;

static HRESULT STDMETHODCALLTYPE s132_sink_qi(IAdviseSink *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *ppv = self;
        InterlockedIncrement(&((s132_sink_t *)self)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE s132_sink_addref(IAdviseSink *self)
{ return (ULONG)InterlockedIncrement(&((s132_sink_t *)self)->ref); }
static ULONG STDMETHODCALLTYPE s132_sink_rel(IAdviseSink *self)
{ return (ULONG)InterlockedDecrement(&((s132_sink_t *)self)->ref); }
static void STDMETHODCALLTYPE s132_sink_dc(IAdviseSink *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; }
static void STDMETHODCALLTYPE s132_sink_vc(IAdviseSink *s, DWORD a, LONG l) { (void)s; (void)a; (void)l; }
static void STDMETHODCALLTYPE s132_sink_rn(IAdviseSink *s, IMoniker *m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE s132_sink_sv(IAdviseSink *s) { (void)s; }
static void STDMETHODCALLTYPE s132_sink_cl(IAdviseSink *s) { (void)s; }

static const IAdviseSinkVtbl s132_sink_vtbl = {
    s132_sink_qi, s132_sink_addref, s132_sink_rel,
    s132_sink_dc, s132_sink_vc, s132_sink_rn, s132_sink_sv, s132_sink_cl
};

/* FDI in-memory callbacks for WO-75 */
typedef struct { const BYTE *data; size_t len; size_t pos; } s132_fdi_mem_t;
static s132_fdi_mem_t g_fdi_cur;
static void * __cdecl s132_fdi_alloc(ULONG cb) { return malloc(cb); }
static void   __cdecl s132_fdi_free(void *pv) { free(pv); }
static INT_PTR __cdecl s132_fdi_open(char *psz, int oflag, int pmode)
{ (void)psz; (void)oflag; (void)pmode; g_fdi_cur.pos = 0; return (INT_PTR)&g_fdi_cur; }
static UINT __cdecl s132_fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    s132_fdi_mem_t *m = (s132_fdi_mem_t *)hf;
    size_t rem = m->pos < m->len ? m->len - m->pos : 0;
    size_t n = cb < rem ? cb : rem;
    if (n) { memcpy(pv, m->data + m->pos, n); m->pos += n; }
    return (UINT)n;
}
static UINT __cdecl s132_fdi_write(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; (void)cb; return 0; }
static int  __cdecl s132_fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl s132_fdi_seek(INT_PTR hf, LONG dist, int seektype)
{
    s132_fdi_mem_t *m = (s132_fdi_mem_t *)hf;
    size_t np = m->pos;
    if (seektype == 0) np = (size_t)dist;
    else if (seektype == 1) np = (size_t)((LONG)m->pos + dist);
    else if (seektype == 2) np = (size_t)((LONG)m->len + dist);
    m->pos = np;
    return (LONG)np;
}

/* qsort_s / bsearch_s comparator for WO-77 */
static int __cdecl s132_cmp_ctx(void *ctx, const void *a, const void *b)
{
    int mult = *(const int *)ctx;
    int va = *(const int *)a, vb = *(const int *)b;
    return (va < vb ? -1 : (va > vb ? 1 : 0)) * mult;
}

/* No-op CRT invalid parameter handler so _s negative tests return EINVAL/ERANGE instead of fastfail */
static void __cdecl s132_inv_param(const wchar_t *expr, const wchar_t *func, const wchar_t *file, unsigned int line, uintptr_t res)
{
    (void)expr; (void)func; (void)file; (void)line; (void)res;
}

static void grp_s132_comnetcrt(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S132-WO-61: CoInitializeEx nested STA->STA / STA->MTA / unbalanced CoUninitialize / CoGetApartmentType */
    if (CASE("S132-WO-61.ole32_coinitex_nested_mismatch_and_unbal")) {
        s132_com_res_t r;
        memset(&r, 0, sizeof r);
        r.t1 = r.q1 = r.t2 = r.q2 = -1;
        HANDLE th = CreateThread(NULL, 0, s132_com_thread, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

        g_ret = 1; g_err = 0;
        ROW("pre=%08lX,%08lX sta=%08lX,%08lX:%d/%d,%08lX,%08lX,%08lX end=%08lX mta=%08lX,%08lX:%d/%d,%08lX",
            (unsigned long)r.h_apt0, (unsigned long)r.h_ctx0,
            (unsigned long)r.h_sta1, (unsigned long)r.h_apt1, r.t1, r.q1, (unsigned long)r.h_ctx1,
            (unsigned long)r.h_sta2, (unsigned long)r.h_mta_bad, (unsigned long)r.h_apt_end,
            (unsigned long)r.h_mta1, (unsigned long)r.h_apt2, r.t2, r.q2, (unsigned long)r.h_sta_bad);
    }

    /* S132-WO-62: CreateDataAdviseHolder & CreateOleAdviseHolder advise/enum/unadvise/bogus/NULL */
    if (CASE("S132-WO-62.ole32_advise_holders_data_and_ole")) {
        IDataAdviseHolder *dah = NULL;
        IOleAdviseHolder  *oah = NULL;
        s132_sink_t sink = { &s132_sink_vtbl, 1 };
        DWORD ck1 = 0, ck2 = 0, got = 0;
        HRESULT hd_un0 = -1, hd_unb = -1, hd_adv = -1, hd_en = -1, hd_un1 = -1, hd_un2 = -1, hd_nul = -1;
        HRESULT ho_un0 = -1, ho_unb = -1, ho_adv = -1, ho_en = -1, ho_un1 = -1, ho_un2 = -1, ho_nul = -1;
        FORMATETC fe_in = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };

        if (SUCCEEDED(CreateDataAdviseHolder(&dah)) && dah) {
            hd_un0 = IDataAdviseHolder_Unadvise(dah, 0);
            hd_unb = IDataAdviseHolder_Unadvise(dah, 9999);
            hd_nul = IDataAdviseHolder_Advise(dah, NULL, &fe_in, 0, NULL, &ck1);
            hd_adv = IDataAdviseHolder_Advise(dah, NULL, &fe_in, 0, (IAdviseSink *)&sink, &ck1);
            IEnumSTATDATA *en = NULL;
            if (SUCCEEDED(IDataAdviseHolder_EnumAdvise(dah, &en)) && en) {
                STATDATA sd; memset(&sd, 0, sizeof sd);
                hd_en = IEnumSTATDATA_Next(en, 1, &sd, &got);
                if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                IEnumSTATDATA_Release(en);
            }
            hd_un1 = IDataAdviseHolder_Unadvise(dah, ck1);
            hd_un2 = IDataAdviseHolder_Unadvise(dah, ck1);
            IDataAdviseHolder_Release(dah);
        }
        if (SUCCEEDED(CreateOleAdviseHolder(&oah)) && oah) {
            ho_un0 = IOleAdviseHolder_Unadvise(oah, 0);
            ho_unb = IOleAdviseHolder_Unadvise(oah, 9999);
            ho_nul = IOleAdviseHolder_Advise(oah, NULL, &ck2);
            ho_adv = IOleAdviseHolder_Advise(oah, (IAdviseSink *)&sink, &ck2);
            IEnumSTATDATA *en = NULL;
            if (SUCCEEDED(IOleAdviseHolder_EnumAdvise(oah, &en)) && en) {
                STATDATA sd; memset(&sd, 0, sizeof sd);
                ho_en = IEnumSTATDATA_Next(en, 1, &sd, &got);
                if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                IEnumSTATDATA_Release(en);
            }
            ho_un1 = IOleAdviseHolder_Unadvise(oah, ck2);
            ho_un2 = IOleAdviseHolder_Unadvise(oah, ck2);
            IOleAdviseHolder_Release(oah);
        }

        g_ret = 1; g_err = 0;
        ROW("d=u0:%08lX,ub:%08lX,nl:%08lX,ad:%08lX:%d,en:%08lX,u1:%08lX,u2:%08lX o=u0:%08lX,ub:%08lX,nl:%08lX,ad:%08lX:%d,en:%08lX,u1:%08lX,u2:%08lX",
            (unsigned long)hd_un0, (unsigned long)hd_unb, (unsigned long)hd_nul,
            (unsigned long)hd_adv, ck1 != 0, (unsigned long)hd_en, (unsigned long)hd_un1, (unsigned long)hd_un2,
            (unsigned long)ho_un0, (unsigned long)ho_unb, (unsigned long)ho_nul,
            (unsigned long)ho_adv, ck2 != 0, (unsigned long)ho_en, (unsigned long)ho_un1, (unsigned long)ho_un2);
    }

    /* S132-WO-63: StgOpenStorage empty/non-docfile/missing/flag-conflict + OleCreatePropertyFrame bad args */
    if (CASE("S132-WO-63.ole32_stg_open_empty_nondoc_and_modes")) {
        typedef HRESULT (WINAPI *fn_ocpf)(HWND, UINT, UINT, LPCOLESTR, ULONG, IUnknown **, ULONG, const CLSID *, LCID, DWORD, void *);
        HMODULE hpro = LoadLibraryW(L"oleaut32.dll");
        fn_ocpf p_ocpf = hpro ? (fn_ocpf)GET(hpro, "OleCreatePropertyFrame") : NULL;
        WCHAR f0[MAX_PATH], ftxt[MAX_PATH], fmis[MAX_PATH], fdoc[MAX_PATH];
        IStorage *stg = NULL;
        HRESULT h_emp, h_txt, h_mis, h_flg = -1, h_pf = -1;

        path_in(f0, L"stg0.bin"); path_in(ftxt, L"stgtxt.bin");
        path_in(fmis, L"stgmis.bin"); path_in(fdoc, L"stgok.doc");
        write_file_bytes(f0, "", 0);
        write_file_bytes(ftxt, "not a docfile at all", 20);

        h_emp = StgOpenStorage(f0, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        if (stg) { IStorage_Release(stg); stg = NULL; }
        h_txt = StgOpenStorage(ftxt, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        if (stg) { IStorage_Release(stg); stg = NULL; }
        h_mis = StgOpenStorage(fmis, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        if (stg) { IStorage_Release(stg); stg = NULL; }

        if (SUCCEEDED(StgCreateDocfile(fdoc, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
            IStorage_Release(stg); stg = NULL;
            /* Direct mode with STGM_SHARE_DENY_NONE -> STG_E_INVALIDFLAG */
            h_flg = StgOpenStorage(fdoc, NULL, STGM_READ | STGM_SHARE_DENY_NONE, NULL, 0, &stg);
            if (stg) { IStorage_Release(stg); stg = NULL; }
        }
        if (p_ocpf) h_pf = p_ocpf(NULL, 0, 0, L"T", 0, NULL, 0, NULL, 0, 0, NULL);
        if (hpro) FreeLibrary(hpro);

        g_ret = 1; g_err = 0;
        ROW("emp=%08lX txt=%08lX mis=%08lX flg=%08lX pf=%08lX",
            (unsigned long)h_emp, (unsigned long)h_txt, (unsigned long)h_mis,
            (unsigned long)h_flg, (unsigned long)h_pf);
    }

    /* S132-WO-64: SHGetFileInfoW TYPENAME, ICONLOCATION, ATTR_SPECIFIED, bad cbFileInfo, EXETYPE */
    if (CASE("S132-WO-64.shell_shgetfileinfo_iconloc_attr_badflags")) {
        SHFILEINFOW sfi;
        WCHAR self[MAX_PATH], ftxt[MAX_PATH];
        DWORD_PTR r_typ, r_unk, r_loc, r_att, r_cb0, r_exe, r_exet;
        int typ_nz = 0, unk_nz = 0, att_ro = 0;

        GetModuleFileNameW(NULL, self, MAX_PATH);
        path_in(ftxt, L"sfi.txt");
        write_file_bytes(ftxt, "hi", 2);

        memset(&sfi, 0, sizeof sfi);
        r_typ = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
        typ_nz = (sfi.szTypeName[0] != 0);

        memset(&sfi, 0, sizeof sfi);
        r_unk = SHGetFileInfoW(L"foo.s132unk", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
        unk_nz = (sfi.szTypeName[0] != 0);

        memset(&sfi, 0, sizeof sfi);
        r_loc = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi, SHGFI_USEFILEATTRIBUTES | SHGFI_ICONLOCATION);

        memset(&sfi, 0, sizeof sfi);
        sfi.dwAttributes = SFGAO_READONLY | SFGAO_FOLDER;
        r_att = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_READONLY, &sfi, sizeof sfi,
                               SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED);
        att_ro = ((sfi.dwAttributes & SFGAO_READONLY) != 0 && (sfi.dwAttributes & SFGAO_FOLDER) == 0);

        memset(&sfi, 0, sizeof sfi);
        r_cb0 = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, 0, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);

        r_exe  = SHGetFileInfoW(self, 0, &sfi, sizeof sfi, SHGFI_EXETYPE);
        r_exet = SHGetFileInfoW(ftxt, 0, &sfi, sizeof sfi, SHGFI_EXETYPE);

        g_ret = 1; g_err = 0;
        ROW("typ=%d:%d unk=%d:%d loc=%d att=%d:%d cb0=%d exe=%04X exet=%d",
            r_typ != 0, typ_nz, r_unk != 0, unk_nz, r_loc != 0, r_att != 0, att_ro,
            r_cb0 != 0, (unsigned)(r_exe & 0xFFFFu), r_exet != 0);
    }

    /* S132-WO-65: SHParseDisplayName / ILCreateFromPathW / ILClone / ILCombine / ILIsEqual / ILIsParent / ILFindLastID */
    if (CASE("S132-WO-65.shell_pidl_parse_clone_combine_equal_parent")) {
        WCHAR sub[MAX_PATH];
        LPITEMIDLIST p_dir = NULL, p_sub = NULL, p_mis = NULL, p_cl = NULL;
        LPITEMIDLIST p_c0 = NULL, p_c1 = NULL, p_c2 = NULL, p_ic_mis = NULL;
        HRESULT h_dir, h_mis;
        BOOL eq = -1, par_imm = -1, par_any = -1, rem = -1;
        UINT sz0;

        path_in(sub, L"pidl_sub");
        CreateDirectoryW(sub, NULL);

        h_dir = SHParseDisplayName(g_dir, NULL, &p_dir, 0, NULL);
        h_mis = SHParseDisplayName(L"C:\\s132_no_such_dir_9999", NULL, &p_mis, 0, NULL);
        p_sub = ILCreateFromPathW(sub);
        p_ic_mis = ILCreateFromPathW(L"C:\\s132_no_such_dir_9999");

        sz0 = ILGetSize(NULL);
        p_c0 = ILCombine(NULL, NULL);
        p_c1 = p_dir ? ILCombine(p_dir, NULL) : NULL;
        p_c2 = p_dir ? ILCombine(NULL, p_dir) : NULL;
        if (p_dir && p_sub) {
            p_cl = ILClone(p_dir);
            eq = p_cl ? ILIsEqual(p_dir, p_cl) : -1;
            par_imm = ILIsParent(p_dir, p_sub, TRUE);
            par_any = ILIsParent(p_dir, p_sub, FALSE);
            LPITEMIDLIST p_sub_cl = ILClone(p_sub);
            if (p_sub_cl) {
                rem = ILRemoveLastID(p_sub_cl) && ILIsEqual(p_dir, p_sub_cl);
                ILFree(p_sub_cl);
            }
        }
        if (p_dir) ILFree(p_dir);
        if (p_sub) ILFree(p_sub);
        if (p_mis) ILFree(p_mis);
        if (p_cl)  ILFree(p_cl);
        if (p_c0)  ILFree(p_c0);
        if (p_c1)  ILFree(p_c1);
        if (p_c2)  ILFree(p_c2);
        if (p_ic_mis) ILFree(p_ic_mis);

        g_ret = 1; g_err = 0;
        ROW("pd=%08lX:%d pm=%08lX ic=%d,%d sz0=%u cmb=%d,%d,%d eq=%d par=%d,%d rem=%d",
            (unsigned long)h_dir, p_dir != NULL, (unsigned long)h_mis,
            p_sub != NULL, p_ic_mis != NULL, sz0,
            p_c0 != NULL, p_c1 != NULL, p_c2 != NULL, eq, par_imm, par_any, rem);
    }

    /* S132-WO-66: StrFormatByteSizeW / StrFormatByteSize64A / StrFormatKBSizeW / truncation */
    if (CASE("S132-WO-66.shlwapi_strformat_bytesize_and_kbsize")) {
        static const LONGLONG vals[7] = { 0, 1, 999, 1024, 1048576, 1073741824, 1099511627776LL };
        char out[512], s[32];
        int pos = 0, i;
        WCHAR wb[32];
        char ab[32];

        for (i = 0; i < 7; i++) {
            StrFormatByteSizeW(vals[i], wb, 32);
            w2a(wb, s, sizeof s);
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%s", i ? "|" : "w=", s);
        }
        StrFormatByteSize64A(1536, ab, 32);
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " a1536=%s", ab);
        StrFormatKBSizeW(0, wb, 32); w2a(wb, s, sizeof s);
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " kb0=%s", s);
        StrFormatKBSizeW(1, wb, 32); w2a(wb, s, sizeof s);
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " kb1=%s", s);
        StrFormatKBSizeW(1025, wb, 32); w2a(wb, s, sizeof s);
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " kb1025=%s", s);
        wcscpy(wb, L"ZZZZ");
        PWSTR r0 = StrFormatByteSizeW(1024, wb, 0);
        PWSTR r3 = StrFormatByteSizeW(1024, wb, 3); w2a(wb, s, sizeof s);
        pos += snprintf(out + pos, sizeof out - (size_t)pos, " c0=%d c3=%d:%s", r0 != NULL, r3 != NULL, s);

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S132-WO-67: StrFromTimeIntervalW & StrToIntExW (hex, leading ws, +/-, bare 0x, overflow) */
    if (CASE("S132-WO-67.shlwapi_strfromtimeinterval_and_strtointex")) {
        WCHAR wb[64];
        char s0[32], s1[32], s2[32];
        int n0, n1, n2, nc0;
        int v1 = -9, v2 = -9, v3 = -9, v4 = -9, v5 = -9, v6 = -9, v7 = -9;
        BOOL b1, b2, b3, b4, b5, b6, b7;

        n0  = StrFromTimeIntervalW(wb, 64, 0, 2);       w2a(wb, s0, sizeof s0);
        n1  = StrFromTimeIntervalW(wb, 64, 65000, 2);   w2a(wb, s1, sizeof s1);
        n2  = StrFromTimeIntervalW(wb, 64, 3661000, 3); w2a(wb, s2, sizeof s2);
        nc0 = StrFromTimeIntervalW(wb, 0, 1000, 2);

        b1 = StrToIntExW(L"  +42", STIF_DEFAULT, &v1);
        b2 = StrToIntExW(L" -42", STIF_DEFAULT, &v2);
        b3 = StrToIntExW(L"  0x1a", STIF_SUPPORT_HEX, &v3);
        b4 = StrToIntExW(L"0x1a", STIF_DEFAULT, &v4);
        b5 = StrToIntExW(L"0x", STIF_SUPPORT_HEX, &v5);
        b6 = StrToIntExW(L"99999999999999", STIF_DEFAULT, &v6);
        b7 = StrToIntExW(L"", STIF_DEFAULT, &v7);

        g_ret = 1; g_err = 0;
        ROW("ti=0:%d:%s,65s:%d:%s,1h:%d:%s,c0:%d i=%d:%d,%d:%d,%d:%d,%d:%d,%d:%d,%d:%d,%d:%d",
            n0, s0, n1, s1, n2, s2, nc0,
            b1, v1, b2, v2, b3, v3, b4, v4, b5, v5, b6, v6, b7, v7);
    }

    /* S132-WO-68: shlwapi HashData cbData=0, cbHash=0/4/8, NULL pointers */
    if (CASE("S132-WO-68.shlwapi_hashdata_sizes_and_zero")) {
        BYTE h4[4] = {0}, h8[8] = {0}, hz[4] = {0};
        BYTE msg[5] = { 'h', 'e', 'l', 'l', 'o' };
        HRESULT r_z4, r_h0, r_h4, r_h8, r_nd, r_nh, r_nh0;

        r_z4  = HashData(msg, 0, hz, 4);
        r_h0  = HashData(msg, 5, h4, 0);
        r_h4  = HashData(msg, 5, h4, 4);
        r_h8  = HashData(msg, 5, h8, 8);
        r_nd  = HashData(NULL, 0, hz, 4);
        r_nh  = HashData(msg, 5, NULL, 4);
        r_nh0 = HashData(msg, 5, NULL, 0);

        g_ret = 1; g_err = 0;
        ROW("z4=%08lX:%02X%02X%02X%02X h0=%08lX h4=%08lX:%02X%02X%02X%02X h8=%08lX:%02X%02X%02X%02X nd=%08lX nh=%08lX nh0=%08lX",
            (unsigned long)r_z4, hz[0], hz[1], hz[2], hz[3],
            (unsigned long)r_h0,
            (unsigned long)r_h4, h4[0], h4[1], h4[2], h4[3],
            (unsigned long)r_h8, h8[0], h8[1], h8[2], h8[3],
            (unsigned long)r_nd, (unsigned long)r_nh, (unsigned long)r_nh0);
    }

    /* S132-WO-69: PathIsRelative/Root/UNC/URL/DirectoryEmpty/SkipRoot/StripToRoot/Add&RemoveBackslash */
    if (CASE("S132-WO-69.shlwapi_path_root_unc_url_bs_weird")) {
        static const WCHAR *const ps[8] = {
            L"", L"\\", L"C:", L"C:\\", L"C:\\a\\b", L"\\\\a\\b", L"\\\\?\\C:\\", L"http://a"
        };
        char out[512], sr[32];
        int pos = 0, i;
        WCHAR empdir[MAX_PATH], f[MAX_PATH];

        for (i = 0; i < 8; i++) {
            WCHAR t[64];
            wcscpy(t, ps[i]);
            BOOL st = PathStripToRootW(t);
            const WCHAR *sk = PathSkipRootW(ps[i]);
            w2a(t, sr, sizeof sr);
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d%d%d%d,%d:%s,%d",
                            i ? "|" : "", PathIsRelativeW(ps[i]) ? 1 : 0, PathIsRootW(ps[i]) ? 1 : 0,
                            PathIsUNCW(ps[i]) ? 1 : 0, PathIsURLW(ps[i]) ? 1 : 0,
                            st ? 1 : 0, sr, sk ? (int)(sk - ps[i]) : -1);
        }
        /* Backslash add/remove on C:\ and C:\a and "" */
        WCHAR b1[16] = L"C:\\", b2[16] = L"C:\\a", b3[16] = L"";
        LPWSTR r1 = PathRemoveBackslashW(b1), r2 = PathAddBackslashW(b2), r3 = PathAddBackslashW(b3);
        path_in(empdir, L"sh_empdir");
        CreateDirectoryW(empdir, NULL);
        BOOL de1 = PathIsDirectoryEmptyW(empdir);
        _snwprintf(f, MAX_PATH, L"%ls\\x", empdir);
        write_file_bytes(f, "a", 1);
        BOOL de2 = PathIsDirectoryEmptyW(empdir);
        BOOL de3 = PathIsDirectoryEmptyW(f);

        g_ret = 1; g_err = 0;
        ROW("%s bs=%d:%d,%d:%d,%d de=%d,%d,%d",
            out, (int)(r1 - b1), (int)wcslen(b1), (int)(r2 - b2), (int)wcslen(b2), (int)(r3 - b3),
            de1 ? 1 : 0, de2 ? 1 : 0, de3 ? 1 : 0);
    }

    /* S132-WO-70: InetPtonW / InetNtopW IPv4 leading-zero/2-part, IPv6 mapped/zone/zero-compress/shortbuf */
    if (CASE("S132-WO-70.ws2_inetpton_inetntop_v4_v6_edges")) {
        WSADATA wd;
        struct in_addr a4;
        struct in6_addr a6;
        WCHAR nb[64], nsm[4];
        char s6[64], sm4[64];
        int p4_lz, p4_2, p4_ov, p4_sp, p4_em, p6_m, p6_z, p6_9, p_af;
        DWORD e_af = 0, e_sm = 0;
        PCWSTR nt_ok, nt_sm;
        char b[2][16];

        WSAStartup(0x0202, &wd);
        p4_lz = InetPtonW(AF_INET, L"010.0.0.1", &a4);
        p4_2  = InetPtonW(AF_INET, L"1.2", &a4);
        p4_ov = InetPtonW(AF_INET, L"256.0.0.1", &a4);
        p4_sp = InetPtonW(AF_INET, L"1.2.3.4 ", &a4);
        p4_em = InetPtonW(AF_INET, L"", &a4);
        p6_m  = InetPtonW(AF_INET6, L"::ffff:192.0.2.1", &a6);
        p6_z  = InetPtonW(AF_INET6, L"fe80::1%1", &a6);
        p6_9  = InetPtonW(AF_INET6, L"1:2:3:4:5:6:7:8:9", &a6);
        WSASetLastError(S132_SENT);
        p_af  = InetPtonW(99, L"1.2.3.4", &a4);
        e_af  = (DWORD)WSAGetLastError();

        /* Zero-compression tie-break: 0:0:0:1:0:0:0:1 -> ::1:0:0:0:1 (RFC 5952 leftmost run) */
        memset(&a6, 0, sizeof a6);
        a6.s6_addr[7] = 1; a6.s6_addr[15] = 1;
        nt_ok = InetNtopW(AF_INET6, &a6, nb, 64);
        w2a(nt_ok ? nb : L"-", s6, sizeof s6);

        InetPtonW(AF_INET6, L"::ffff:192.0.2.1", &a6);
        InetNtopW(AF_INET6, &a6, nb, 64);
        w2a(nb, sm4, sizeof sm4);

        WSASetLastError(S132_SENT);
        nt_sm = InetNtopW(AF_INET6, &a6, nsm, 4);
        e_sm  = (DWORD)WSAGetLastError();
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("v4=%d,%d,%d,%d,%d v6=%d,%d,%d af=%d/%s nt=%s|%s sm=%d/%s",
            p4_lz, p4_2, p4_ov, p4_sp, p4_em, p6_m, p6_z, p6_9,
            p_af, fe(e_af,b[0]), s6, sm4, nt_sm != NULL, fe(e_sm,b[1]));
    }

    /* S132-WO-71: inet_addr legacy BSD forms (empty, 255.255.255.255, octal, hex, 1/2/3-part, trailing ws) */
    if (CASE("S132-WO-71.ws2_inet_addr_legacy_and_byteorder")) {
        WSADATA wd;
        unsigned long a_em, a_bc, a_z, a_oct, a_hex, a_2, a_3, a_1, a_ls, a_ts, a_ov;
        WSAStartup(0x0202, &wd);
        a_em  = ntohl(inet_addr(""));
        a_bc  = ntohl(inet_addr("255.255.255.255"));
        a_z   = ntohl(inet_addr("0.0.0.0"));
        a_oct = ntohl(inet_addr("010.0.0.1"));
        a_hex = ntohl(inet_addr("0x7f.1"));
        a_2   = ntohl(inet_addr("1.2"));
        a_3   = ntohl(inet_addr("1.2.3"));
        a_1   = ntohl(inet_addr("12345"));
        a_ls  = ntohl(inet_addr(" 1.2.3.4"));
        a_ts  = ntohl(inet_addr("1.2.3.4 "));
        a_ov  = ntohl(inet_addr("256.1.1.1"));
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("em=%08lX bc=%08lX z=%08lX oct=%08lX hex=%08lX p2=%08lX p3=%08lX p1=%08lX ls=%08lX ts=%08lX ov=%08lX",
            a_em, a_bc, a_z, a_oct, a_hex, a_2, a_3, a_1, a_ls, a_ts, a_ov);
    }

    /* S132-WO-72: WinHttpCheckPlatform, WinHttpTimeFromSystemTime, WinHttpTimeToSystemTime RFC1123/850/asctime */
    if (CASE("S132-WO-72.winhttp_platform_and_rfc1123_time_edges")) {
        typedef BOOL (WINAPI *fn_cp)(void);
        typedef BOOL (WINAPI *fn_tfst)(const SYSTEMTIME *, LPWSTR);
        typedef BOOL (WINAPI *fn_ttst)(LPCWSTR, SYSTEMTIME *);
        HMODULE hw = LoadLibraryW(L"winhttp.dll");
        BOOL cp = 0, f_ok = 0, f_bad = 0, t_1123 = 0, t_850 = 0, t_asc = 0, t_wd = 0, t_em = 0;
        DWORD e_fbad = 0, e_tem = 0;
        WCHAR buf[64];
        char sb[64] = "-";
        SYSTEMTIME st_in = { 2026, 1, 1, 5, 3, 4, 5, 0 }, st_bad = { 2026, 13, 0, 5, 0, 0, 0, 0 };
        SYSTEMTIME o1, o2, o3, o4;
        char b[2][16];

        memset(&o1, 0, sizeof o1); memset(&o2, 0, sizeof o2);
        memset(&o3, 0, sizeof o3); memset(&o4, 0, sizeof o4);
        if (hw) {
            fn_cp   p_cp   = (fn_cp)GET(hw, "WinHttpCheckPlatform");
            fn_tfst p_tfst = (fn_tfst)GET(hw, "WinHttpTimeFromSystemTime");
            fn_ttst p_ttst = (fn_ttst)GET(hw, "WinHttpTimeToSystemTime");
            if (p_cp) cp = p_cp();
            if (p_tfst) {
                f_ok = p_tfst(&st_in, buf);
                if (f_ok) w2a(buf, sb, sizeof sb);
                SetLastError(S132_SENT); f_bad = p_tfst(&st_bad, buf); e_fbad = GetLastError();
            }
            if (p_ttst) {
                t_1123 = p_ttst(L"Mon, 05 Jan 2026 03:04:05 GMT", &o1);
                t_850  = p_ttst(L"Monday, 05-Jan-26 03:04:05 GMT", &o2);
                t_asc  = p_ttst(L"Mon Jan  5 03:04:05 2026", &o3);
                /* Wrong weekday (Tue instead of Mon for 2026-01-05) */
                t_wd   = p_ttst(L"Tue, 05 Jan 2026 03:04:05 GMT", &o4);
                SetLastError(S132_SENT); t_em = p_ttst(L"", &o4); e_tem = GetLastError();
            }
            FreeLibrary(hw);
        }

        g_ret = 1; g_err = 0;
        ROW("cp=%d f=%d:%s fb=%d/%s t1=%d:%u-%u-%u/%u t2=%d:%u t3=%d:%u twd=%d:%u tem=%d/%s",
            cp, f_ok, sb, f_bad, fe(e_fbad,b[0]),
            t_1123, o1.wYear, o1.wMonth, o1.wDay, o1.wDayOfWeek,
            t_850, o2.wYear, t_asc, o3.wYear, t_wd, o4.wDayOfWeek, t_em, fe(e_tem,b[1]));
    }

    /* S132-WO-73: CertStrToNameW / CertNameToStrW X500/OID/SIMPLE, quoting, flags, truncation, bad OID */
    if (CASE("S132-WO-73.crypt32_cert_name_str_oid_quote_escape")) {
        BYTE der[256];
        DWORD cb = sizeof der;
        CERT_NAME_BLOB blob;
        WCHAR wb[128];
        char sx[128] = "-", so[128] = "-", sr[128] = "-", st[32] = "-";
        BOOL ok_en, ok_oid, ok_bad;
        DWORD e_bad = 0, c0 = 0, c1 = 0, c5 = 0;
        LPCWSTR perr = NULL;
        int perr_off = -1;
        char b[16];

        ok_en = CertStrToNameW(X509_ASN_ENCODING, L"CN=Hello, O=\"Acme, Inc.\", C=US",
                               CERT_X500_NAME_STR, NULL, der, &cb, NULL);
        if (ok_en) {
            blob.cbData = cb; blob.pbData = der;
            c0 = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, NULL, 0);
            c1 = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, wb, 1);
            c5 = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, wb, 5);
            w2a(wb, st, sizeof st);
            CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, wb, 128);
            w2a(wb, sx, sizeof sx);
            CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_OID_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG, wb, 128);
            w2a(wb, so, sizeof so);
            CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, wb, 128);
            w2a(wb, sr, sizeof sr);
        }
        cb = sizeof der;
        ok_oid = CertStrToNameW(X509_ASN_ENCODING, L"2.5.4.3=OidVal", CERT_OID_NAME_STR, NULL, der, &cb, NULL);

        const WCHAR *bstr = L"99.99.99=Bad";
        cb = sizeof der;
        SetLastError(S132_SENT);
        ok_bad = CertStrToNameW(X509_ASN_ENCODING, bstr, CERT_X500_NAME_STR, NULL, der, &cb, &perr);
        e_bad = GetLastError();
        if (perr) perr_off = (int)(perr - bstr);

        g_ret = 1; g_err = 0;
        ROW("en=%d c=%lu,%lu,%lu:%s x=%s o=%s r=%s oid=%d bad=%d/%s:%d",
            ok_en, (unsigned long)c0, (unsigned long)c1, (unsigned long)c5, st,
            sx, so, sr, ok_oid, ok_bad, fe(e_bad,b), perr_off);
    }

    /* S132-WO-74: MsiFormatRecordW [1], [~], [\[], {cond}, [[nested]], missing, undersized 234 */
    if (CASE("S132-WO-74.msi_format_record_escapes_missing_nested")) {
        typedef DWORD (WINAPI *fn_cr)(UINT);
        typedef UINT  (WINAPI *fn_ss)(DWORD, UINT, LPCWSTR);
        typedef UINT  (WINAPI *fn_fr)(DWORD, DWORD, LPWSTR, LPDWORD);
        typedef UINT  (WINAPI *fn_ch)(DWORD);
        HMODULE hmsi = LoadLibraryW(L"msi.dll");
        UINT r1 = 99, r2 = 99, r3 = 99, r4 = 99, r5 = 99, rsm = 99;
        DWORD c1 = 64, c2 = 64, c3 = 64, c4 = 64, c5 = 64, csm = 3;
        WCHAR b1[64], b2[64], b3[64], b4[64], b5[64], bsm[8];
        char s1[64] = "-", s3[64] = "-", s4[64] = "-", s5[64] = "-";
        int nul_ok = 0;

        if (hmsi) {
            fn_cr p_cr = (fn_cr)GET(hmsi, "MsiCreateRecord");
            fn_ss p_ss = (fn_ss)GET(hmsi, "MsiRecordSetStringW");
            fn_fr p_fr = (fn_fr)GET(hmsi, "MsiFormatRecordW");
            fn_ch p_ch = (fn_ch)GET(hmsi, "MsiCloseHandle");
            if (p_cr && p_ss && p_fr && p_ch) {
                DWORD h = p_cr(4);
                if (h) {
                    p_ss(h, 1, L"VAL");
                    p_ss(h, 3, L"1");

                    /* 1) Normal + missing + OOB */
                    p_ss(h, 0, L"a=[1]|b=[2]|c=[99]");
                    r1 = p_fr(0, h, b1, &c1); w2a(b1, s1, sizeof s1);

                    /* 2) [~] embedded NUL */
                    p_ss(h, 0, L"X[~]Y");
                    r2 = p_fr(0, h, b2, &c2);
                    nul_ok = (r2 == 0 && c2 == 3 && b2[0] == L'X' && b2[1] == 0 && b2[2] == L'Y');

                    /* 3) Escapes [\[], [\]] */
                    p_ss(h, 0, L"[\\[]1[\\]]");
                    r3 = p_fr(0, h, b3, &c3); w2a(b3, s3, sizeof s3);

                    /* 4) Conditional groups {p [1]} vs {p [2]} vs {plain} */
                    p_ss(h, 0, L"{p [1]}|{p [2]}|{plain}");
                    r4 = p_fr(0, h, b4, &c4); w2a(b4, s4, sizeof s4);

                    /* 5) Nested [[3]] -> [1] -> VAL */
                    p_ss(h, 0, L"[[3]]");
                    r5 = p_fr(0, h, b5, &c5); w2a(b5, s5, sizeof s5);

                    /* 6) Undersized buffer -> ERROR_MORE_DATA (234) + exact needed cch */
                    p_ss(h, 0, L"ABCDEFGH");
                    rsm = p_fr(0, h, bsm, &csm);

                    p_ch(h);
                }
            }
            FreeLibrary(hmsi);
        }

        g_ret = 1; g_err = 0;
        ROW("r1=%u:%lu:%s r2=%u:%lu:%d r3=%u:%s r4=%u:%s r5=%u:%s sm=%u:%lu",
            r1, (unsigned long)c1, s1, r2, (unsigned long)c2, nul_ok,
            r3, s3, r4, s4, r5, s5, rsm, (unsigned long)csm);
    }

    /* S132-WO-75: cabinet.dll FDICreate / FDIIsCabinet on empty / bogus MSCF / truncated / FDIDestroy */
    if (CASE("S132-WO-75.cabinet_fci_fdi_invalid_and_empty_cab")) {
        typedef struct { int erfOper, erfType; BOOL fError; } S132ERF;
        typedef struct { LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet; BOOL fReserve, hasprev, hasnext; } S132FDICI;
        typedef void *(__cdecl *fn_fdic)(void *, void *, void *, void *, void *, void *, void *, int, S132ERF *);
        typedef BOOL  (__cdecl *fn_fdiic)(void *, INT_PTR, S132FDICI *);
        typedef BOOL  (__cdecl *fn_fdid)(void *);
        HMODULE hcab = LoadLibraryW(L"cabinet.dll");
        BOOL ic_emp = -1, ic_bog = -1, ic_tr = -1, des_ok = -1;
        int op_emp = -1, op_bog = -1, op_tr = -1;

        if (hcab) {
            fn_fdic  p_cr = (fn_fdic)GET(hcab, "FDICreate");
            fn_fdiic p_ic = (fn_fdiic)GET(hcab, "FDIIsCabinet");
            fn_fdid  p_ds = (fn_fdid)GET(hcab, "FDIDestroy");
            if (p_cr && p_ic && p_ds) {
                S132ERF erf; memset(&erf, 0, sizeof erf);
                void *hfdi = p_cr((void *)s132_fdi_alloc, (void *)s132_fdi_free, (void *)s132_fdi_open,
                                  (void *)s132_fdi_read, (void *)s132_fdi_write, (void *)s132_fdi_close,
                                  (void *)s132_fdi_seek, 1 /* cpu80386 */, &erf);
                if (hfdi) {
                    S132FDICI ci;
                    static const BYTE empty_b[1] = { 0 };
                    static const BYTE bogus_b[40] = { 'M','S','C','F', 0,0,0,0, 10,0,0,0 };
                    static const BYTE trunc_b[12] = { 'M','S','C','F', 0,0,0,0, 99,0,0,0 };

                    g_fdi_cur.data = empty_b; g_fdi_cur.len = 0; g_fdi_cur.pos = 0;
                    memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
                    ic_emp = p_ic(hfdi, (INT_PTR)&g_fdi_cur, &ci); op_emp = erf.erfOper;

                    g_fdi_cur.data = bogus_b; g_fdi_cur.len = sizeof bogus_b; g_fdi_cur.pos = 0;
                    memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
                    ic_bog = p_ic(hfdi, (INT_PTR)&g_fdi_cur, &ci); op_bog = erf.erfOper;

                    g_fdi_cur.data = trunc_b; g_fdi_cur.len = sizeof trunc_b; g_fdi_cur.pos = 0;
                    memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
                    ic_tr = p_ic(hfdi, (INT_PTR)&g_fdi_cur, &ci); op_tr = erf.erfOper;

                    des_ok = p_ds(hfdi);
                }
            }
            FreeLibrary(hcab);
        }

        g_ret = 1; g_err = 0;
        ROW("emp=%d:%d bog=%d:%d tr=%d:%d ds=%d", ic_emp, op_emp, ic_bog, op_bog, ic_tr, op_tr, des_ok);
    }

    /* Install no-op invalid parameter handler on ucrtbase.dll for WO-76..79 */
    HMODULE hucrt = LoadLibraryW(L"ucrtbase.dll");
    typedef void *(__cdecl *fn_siph)(void *);
    fn_siph p_siph = hucrt ? (fn_siph)GET(hucrt, "_set_invalid_parameter_handler") : NULL;
    void *prev_iph = p_siph ? p_siph((void *)s132_inv_param) : NULL;

    /* S132-WO-76: _wsplitpath_s / _wmakepath_s / _wfullpath (UNC, dotfile, trailing dot, ERANGE, auto-alloc) */
    if (CASE("S132-WO-76.crt_splitpath_makepath_fullpath_edges")) {
        typedef errno_t (__cdecl *fn_wsp)(const WCHAR *, WCHAR *, size_t, WCHAR *, size_t, WCHAR *, size_t, WCHAR *, size_t);
        typedef errno_t (__cdecl *fn_wmp)(WCHAR *, size_t, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
        typedef WCHAR  *(__cdecl *fn_wfp)(WCHAR *, const WCHAR *, size_t);
        typedef void    (__cdecl *fn_fr)(void *);
        fn_wsp p_wsp = hucrt ? (fn_wsp)GET(hucrt, "_wsplitpath_s") : NULL;
        fn_wmp p_wmp = hucrt ? (fn_wmp)GET(hucrt, "_wmakepath_s") : NULL;
        fn_wfp p_wfp = hucrt ? (fn_wfp)GET(hucrt, "_wfullpath") : NULL;
        fn_fr  p_fr  = hucrt ? (fn_fr)GET(hucrt, "free") : NULL;
        WCHAR dr[16], di[64], fn[32], ex[32], mp[64], sm[4];
        char s_unc[64] = "-", s_dot[32] = "-", s_td[32] = "-", s_mp[64] = "-";
        errno_t e_unc = -1, e_dot = -1, e_td = -1, e_er = -1, e_mp = -1;
        int fp_auto = 0, fp_sm_nul = 0;

        if (p_wsp && p_wmp && p_wfp && p_fr) {
            char a_dr[16], a_di[32], a_fn[24], a_ex[24];
            e_unc = p_wsp(L"\\\\srv\\sh\\d\\f.x", dr, 16, di, 64, fn, 32, ex, 32);
            w2a(dr, a_dr, sizeof a_dr); w2a(di, a_di, sizeof a_di);
            w2a(fn, a_fn, sizeof a_fn); w2a(ex, a_ex, sizeof a_ex);
            snprintf(s_unc, sizeof s_unc, "%.10s|%.20s|%.12s|%.12s", a_dr, a_di, a_fn, a_ex);

            e_dot = p_wsp(L".gitignore", dr, 16, di, 64, fn, 32, ex, 32);
            w2a(fn, a_fn, sizeof a_fn); w2a(ex, a_ex, sizeof a_ex);
            snprintf(s_dot, sizeof s_dot, "%.12s|%.12s", a_fn, a_ex);

            e_td = p_wsp(L"file.", dr, 16, di, 64, fn, 32, ex, 32);
            w2a(fn, a_fn, sizeof a_fn); w2a(ex, a_ex, sizeof a_ex);
            snprintf(s_td, sizeof s_td, "%.12s|%.12s", a_fn, a_ex);

            e_er = p_wsp(L"C:\\a\\longname.txt", dr, 16, di, 64, sm, 4, ex, 32);

            e_mp = p_wmp(mp, 64, L"C", L"dir", L"name", L"txt");
            w2a(mp, s_mp, sizeof s_mp);

            WCHAR *al = p_wfp(NULL, L"foo.txt", 0);
            fp_auto = (al != NULL && wcslen(al) > 7);
            if (al) p_fr(al);
            WCHAR *sf = p_wfp(sm, L"C:\\Windows\\System32\\kernel32.dll", 4);
            fp_sm_nul = (sf == NULL);
        }

        g_ret = 1; g_err = 0;
        ROW("u=%d:%s dot=%d:%s td=%d:%s er=%d mp=%d:%s fp=%d,%d",
            (int)e_unc, s_unc, (int)e_dot, s_dot, (int)e_td, s_td, (int)e_er,
            (int)e_mp, s_mp, fp_auto, fp_sm_nul);
    }

    /* S132-WO-77: qsort_s & bsearch_s (num=0, size=0, key=NULL, ctx comparator) */
    if (CASE("S132-WO-77.crt_qsort_s_bsearch_s_zero_and_null")) {
        typedef void  (__cdecl *fn_qs)(void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
        typedef void *(__cdecl *fn_bs)(const void *, const void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
        typedef int  *(__cdecl *fn_err)(void);
        fn_qs  p_qs  = hucrt ? (fn_qs)GET(hucrt, "qsort_s") : NULL;
        fn_bs  p_bs  = hucrt ? (fn_bs)GET(hucrt, "bsearch_s") : NULL;
        fn_err p_err = hucrt ? (fn_err)GET(hucrt, "_errno") : NULL;
        int arr[4] = { 30, 10, 40, 20 }, mult = -1, key = 20, kmiss = 99;
        int eq_n0 = -1, eq_s0 = -1, eb_n0 = -1, eb_kn = -1, eb_kn0 = -1;
        int ord_ok = 0, found_idx = -2, miss_nul = -1;

        if (p_qs && p_bs && p_err) {
            *p_err() = 0; p_qs(NULL, 0, sizeof(int), s132_cmp_ctx, &mult); eq_n0 = *p_err();
            *p_err() = 0; p_qs(arr, 4, 0, s132_cmp_ctx, &mult); eq_s0 = *p_err();
            p_qs(arr, 4, sizeof(int), s132_cmp_ctx, &mult); /* descending: 40,30,20,10 */
            ord_ok = (arr[0] == 40 && arr[1] == 30 && arr[2] == 20 && arr[3] == 10);

            int *f1 = (int *)p_bs(&key, arr, 4, sizeof(int), s132_cmp_ctx, &mult);
            found_idx = f1 ? (int)(f1 - arr) : -1;
            miss_nul = (p_bs(&kmiss, arr, 4, sizeof(int), s132_cmp_ctx, &mult) == NULL);

            *p_err() = 0; p_bs(&key, NULL, 0, sizeof(int), s132_cmp_ctx, &mult); eb_n0 = *p_err();
            *p_err() = 0; p_bs(NULL, arr, 4, sizeof(int), s132_cmp_ctx, &mult); eb_kn = *p_err();
            *p_err() = 0; p_bs(NULL, NULL, 0, sizeof(int), s132_cmp_ctx, &mult); eb_kn0 = *p_err();
        }

        g_ret = 1; g_err = 0;
        ROW("qs=n0:%d,s0:%d,ord:%d bs=f:%d,m:%d,n0:%d,kn:%d,kn0:%d",
            eq_n0, eq_s0, ord_ok, found_idx, miss_nul, eb_n0, eb_kn, eb_kn0);
    }

    /* S132-WO-78: mbstowcs_s & wcstombs_s length query, _TRUNCATE (80), ERANGE (34), empty */
    if (CASE("S132-WO-78.crt_mbstowcs_s_wcstombs_s_truncate_and_0")) {
        typedef errno_t (__cdecl *fn_m2w)(size_t *, WCHAR *, size_t, const char *, size_t);
        typedef errno_t (__cdecl *fn_w2m)(size_t *, char *, size_t, const WCHAR *, size_t);
        fn_m2w p_m2w = hucrt ? (fn_m2w)GET(hucrt, "mbstowcs_s") : NULL;
        fn_w2m p_w2m = hucrt ? (fn_w2m)GET(hucrt, "wcstombs_s") : NULL;
        WCHAR wb[8];
        char ab[8], sw[16] = "-";
        size_t n1 = 99, n2 = 99, n3 = 99, n4 = 99, n5 = 99;
        errno_t e1 = -1, e2 = -1, e3 = -1, e4 = -1, e5 = -1;

        if (p_m2w && p_w2m) {
            e1 = p_m2w(&n1, NULL, 0, "HELLO", 0);
            wcscpy(wb, L"ZZZZ");
            e2 = p_m2w(&n2, wb, 4, "HELLO", (size_t)-1 /* _TRUNCATE */);
            w2a(wb, sw, sizeof sw);
            wcscpy(wb, L"ZZZZ");
            e3 = p_m2w(&n3, wb, 4, "HELLO", 5); /* ERANGE + wb[0]=0 */
            int z3 = (wb[0] == 0);
            e4 = p_w2m(&n4, NULL, 0, L"WORLD", 0);
            strcpy(ab, "ZZZZ");
            e5 = p_w2m(&n5, ab, 4, L"WORLD", (size_t)-1);

            g_ret = 1; g_err = 0;
            ROW("m2w=q:%d:%zu,tr:%d:%zu:%s,er:%d:%zu:%d w2m=q:%d:%zu,tr:%d:%zu:%s",
                (int)e1, n1, (int)e2, n2, sw, (int)e3, n3, z3, (int)e4, n4, (int)e5, n5, ab);
        } else {
            g_ret = 0; g_err = 0; ROW("no_ucrt");
        }
    }

    /* S132-WO-79: _mkgmtime64, _gmtime64_s, _localtime64_s bounds (0, -1, 1969, 3000, 3001, leap) */
    if (CASE("S132-WO-79.crt_mktime64_gmtime_s_localtime_s_bounds")) {
        typedef __time64_t (__cdecl *fn_mkg)(struct tm *);
        typedef errno_t    (__cdecl *fn_gms)(struct tm *, const __time64_t *);
        fn_mkg p_mkg = hucrt ? (fn_mkg)GET(hucrt, "_mkgmtime64") : NULL;
        fn_gms p_gms = hucrt ? (fn_gms)GET(hucrt, "_gmtime64_s") : NULL;
        struct tm t;
        __time64_t v0 = 0, vm1 = -1, v3000 = 32535215999LL, v3001 = 32535216000LL;
        errno_t e_0 = -1, e_m1 = -1, e_3000 = -1, e_3001 = -1, e_nul = -1;
        __time64_t mk69 = -9, mk_lp = -9, mk_nl = -9;
        int y0 = -1, y3k = -1, nl_m = -1, nl_d = -1;

        if (p_mkg && p_gms) {
            memset(&t, 0, sizeof t); e_0 = p_gms(&t, &v0); y0 = t.tm_year;
            e_m1 = p_gms(&t, &vm1);
            memset(&t, 0, sizeof t); e_3000 = p_gms(&t, &v3000); y3k = t.tm_year;
            e_3001 = p_gms(&t, &v3001);
            e_nul  = p_gms(NULL, &v0);

            memset(&t, 0, sizeof t); t.tm_year = 69; t.tm_mon = 11; t.tm_mday = 31;
            mk69 = p_mkg(&t);

            memset(&t, 0, sizeof t); t.tm_year = 124; t.tm_mon = 1; t.tm_mday = 29;
            mk_lp = p_mkg(&t);

            memset(&t, 0, sizeof t); t.tm_year = 123; t.tm_mon = 1; t.tm_mday = 29;
            mk_nl = p_mkg(&t); nl_m = t.tm_mon; nl_d = t.tm_mday;
        }

        g_ret = 1; g_err = 0;
        ROW("g=0:%d:%d,m1:%d,3k:%d:%d,3k1:%d,nl:%d mk=69:%lld,lp:%d,nl:%d:%d/%d",
            (int)e_0, y0, (int)e_m1, (int)e_3000, y3k, (int)e_3001, (int)e_nul,
            (long long)mk69, mk_lp > 0, mk_nl > 0, nl_m, nl_d);
    }

    if (p_siph) p_siph(prev_iph);

    /* S132-WO-80: strpbrk/strspn/strcspn + _stricmp/_strnicmp/_memicmp ASCII '['..'`' case-folding */
    if (CASE("S132-WO-80.crt_strpbrk_spn_cspn_and_ascii_casefold")) {
        typedef int (__cdecl *fn_si)(const char *, const char *);
        typedef int (__cdecl *fn_sni)(const char *, const char *, size_t);
        typedef int (__cdecl *fn_mi)(const void *, const void *, size_t);
        typedef int (__cdecl *fn_wsi)(const WCHAR *, const WCHAR *);
        fn_si  p_si  = hucrt ? (fn_si)GET(hucrt, "_stricmp") : NULL;
        fn_sni p_sni = hucrt ? (fn_sni)GET(hucrt, "_strnicmp") : NULL;
        fn_mi  p_mi  = hucrt ? (fn_mi)GET(hucrt, "_memicmp") : NULL;
        fn_wsi p_wsi = hucrt ? (fn_wsi)GET(hucrt, "_wcsicmp") : NULL;
        const char *pb = strpbrk("abcdef", "xd");
        size_t sp1 = strspn("aaabbb", "a"), sp0 = strspn("", "a");
        size_t cs1 = strcspn("abcdef", "de"), cs0 = strcspn("abc", "xyz");
        int c_za = 99, c_uz = 99, c_ua = 99, c_ba = 99, c_mi = 99, c_sn = 99, c_wi = 99;

        /* MSVC folds uppercase to lowercase: 'Z'(0x5A)->'z'(0x7A) > '_'(0x5F) < 'a'(0x61) */
        if (p_si && p_sni && p_mi && p_wsi) {
            int r;
            r = p_si("Z", "_");  c_za = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_si("_", "Z");  c_uz = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_si("_", "a");  c_ua = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_si("[", "A");  c_ba = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_mi("Z", "_", 1); c_mi = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_sni("AbC", "aBd", 2); c_sn = (r < 0 ? -1 : (r > 0 ? 1 : 0));
            r = p_wsi(L"Z", L"_"); c_wi = (r < 0 ? -1 : (r > 0 ? 1 : 0));
        }

        g_ret = 1; g_err = 0;
        ROW("pb=%d sp=%zu,%zu cs=%zu,%zu fold=Z_:%d,_Z:%d,_a:%d,[A:%d,mi:%d,sn:%d,wi:%d",
            pb ? (int)(pb - "abcdef") : -1, sp1, sp0, cs1, cs0,
            c_za, c_uz, c_ua, c_ba, c_mi, c_sn, c_wi);
    }

    /* S132-WO-81: UCRT snprintf hexfloat (%a/%A), inf/nan, %#x(0), %05d(-42), %.0d(0), INT64_MIN */
    if (CASE("S132-WO-81.crt_printf_n_width_hexfloat_nan_inf")) {
        typedef int (__cdecl *fn_vsnp)(unsigned __int64, char *, size_t, const char *, void *, va_list);
        fn_vsnp p_vsnp = hucrt ? (fn_vsnp)GET(hucrt, "__stdio_common_vsprintf") : NULL;
        char b1[64] = "-", b2[64] = "-", b3[64] = "-", b4[64] = "-";
        double pinf = HUGE_VAL, ninf = -HUGE_VAL;
        double qnan = pinf - pinf;
        if (p_vsnp) {
            /* Use local snprintf helper via wrapper below? Direct C99 snprintf works on MSVC UCRT & check via ucrt */
            snprintf(b1, sizeof b1, "%a|%A|%.1a", 1.5, 1.5, -0.0);
            snprintf(b2, sizeof b2, "%f|%f|%d", pinf, ninf, isnan(qnan) ? 1 : 0);
            snprintf(b3, sizeof b3, "%#x|%05d|[%.0d]", 0, -42, 0);
            snprintf(b4, sizeof b4, "%lld", (-9223372036854775807LL - 1));
        }

        g_ret = 1; g_err = 0;
        ROW("hex=%s inf=%s fmt=%s i64=%s", b1, b2, b3, b4);
    }

    /* S132-WO-82: UCRT strtod / wcstod hexfloat, inf, nan, overflow ERANGE, underflow, "0x", empty */
    if (CASE("S132-WO-82.crt_strtod_wcstod_hexfloat_nan_inf_ws")) {
        typedef double (__cdecl *fn_sd)(const char *, char **);
        typedef double (__cdecl *fn_wd)(const WCHAR *, WCHAR **);
        typedef int   *(__cdecl *fn_err)(void);
        fn_sd  p_sd  = hucrt ? (fn_sd)GET(hucrt, "strtod") : NULL;
        fn_wd  p_wd  = hucrt ? (fn_wd)GET(hucrt, "wcstod") : NULL;
        fn_err p_err = hucrt ? (fn_err)GET(hucrt, "_errno") : NULL;
        double d_hx = 0, d_inf = 0, d_nan = 0, d_ov = 0, d_un = 0, d_0x = 0, d_whx = 0;
        int e_ov = 0, e_un = 0, off_0x = -1, off_em = -1;

        if (p_sd && p_wd && p_err) {
            char *ep = NULL; WCHAR *wep = NULL;
            d_hx  = p_sd("0x1.8p1", &ep);
            d_inf = p_sd("-infinity", &ep);
            d_nan = p_sd("nan(123)", &ep);
            *p_err() = 0; d_ov = p_sd("1e309", &ep); e_ov = *p_err();
            *p_err() = 0; d_un = p_sd("1e-400", &ep); e_un = *p_err();
            const char *s0x = "0x";
            d_0x = p_sd(s0x, &ep); off_0x = (int)(ep - s0x);
            const char *sem = "   ";
            p_sd(sem, &ep); off_em = (int)(ep - sem);
            d_whx = p_wd(L"0x1.4p2", &wep);
        }

        g_ret = 1; g_err = 0;
        ROW("hx=%.1f inf=%d nan=%d ov=%d:%d un=%d:%d x0=%.0f:%d em=%d whx=%.1f",
            d_hx, isinf(d_inf) && d_inf < 0, isnan(d_nan) ? 1 : 0,
            isinf(d_ov) && d_ov > 0, e_ov, d_un == 0.0, e_un, d_0x, off_0x, off_em, d_whx);
    }

    if (hucrt) FreeLibrary(hucrt);

    /* S132-WO-83: RtlIpv4StringToAddressExW / AddressToStringExW & RtlIpv6StringToAddressExW / AddressToStringExW */
    if (CASE("S132-WO-83.nt_rtl_ipv4_ipv6_addr_str_and_ex")) {
        typedef NTS (WINAPI *fn_4s)(PCWSTR, BOOLEAN, struct in_addr *, USHORT *);
        typedef NTS (WINAPI *fn_4a)(const struct in_addr *, USHORT, PWSTR, PULONG);
        typedef NTS (WINAPI *fn_6s)(PCWSTR, struct in6_addr *, PULONG, USHORT *);
        typedef NTS (WINAPI *fn_6a)(const struct in6_addr *, ULONG, USHORT, PWSTR, PULONG);
        fn_4s p4s = (fn_4s)GET(g_nt, "RtlIpv4StringToAddressExW");
        fn_4a p4a = (fn_4a)GET(g_nt, "RtlIpv4AddressToStringExW");
        fn_6s p6s = (fn_6s)GET(g_nt, "RtlIpv6StringToAddressExW");
        fn_6a p6a = (fn_6a)GET(g_nt, "RtlIpv6AddressToStringExW");
        struct in_addr a4;
        struct in6_addr a6;
        USHORT port4 = 99, port6 = 99;
        ULONG scope6 = 99, len4 = 64, len4s = 3, len6 = 64, len6s = 3;
        WCHAR wb4[64], wb6[64];
        char s4[64] = "-", s6[64] = "-";
        NTS st4p = -1, st4s = -1, st4a = -1, st4sm = -1, st6p = -1, st6a = -1, st6sm = -1;

        if (p4s && p4a && p6s && p6a) {
            st4p  = p4s(L"10.0.0.1:8080", TRUE, &a4, &port4);
            st4s  = p4s(L"010.0.0.1", TRUE, &a4, &port4); /* strict rejects octal */
            p4s(L"10.0.0.1:8080", FALSE, &a4, &port4);
            st4a  = p4a(&a4, port4, wb4, &len4); w2a(wb4, s4, sizeof s4);
            st4sm = p4a(&a4, port4, wb4, &len4s);

            st6p  = p6s(L"[fe80::1%5]:443", &a6, &scope6, &port6);
            st6a  = p6a(&a6, scope6, port6, wb6, &len6); w2a(wb6, s6, sizeof s6);
            st6sm = p6a(&a6, scope6, port6, wb6, &len6s);
        }

        g_ret = 1; g_err = 0;
        ROW("4=%08lX:%u,%08lX,%08lX:%s,%08lX:%lu 6=%08lX:%lu:%u,%08lX:%s,%08lX:%lu",
            (unsigned long)st4p, (unsigned)ntohs(port4), (unsigned long)st4s,
            (unsigned long)st4a, s4, (unsigned long)st4sm, (unsigned long)len4s,
            (unsigned long)st6p, (unsigned long)scope6, (unsigned)ntohs(port6),
            (unsigned long)st6a, s6, (unsigned long)st6sm, (unsigned long)len6s);
    }

    /* S132-WO-84: RegLoadAppKeyW bad args/missing/empty + CryptProtectData/UnprotectData 0-byte & bad entropy */
    if (CASE("S132-WO-84.advapi_crypt_protect_data_and_reg_load_appkey")) {
        typedef LONG (WINAPI *fn_rlak)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
        HMODULE hadv = GetModuleHandleW(L"advapi32.dll");
        fn_rlak p_rlak = hadv ? (fn_rlak)GET(hadv, "RegLoadAppKeyW") : NULL;
        WCHAR f0[MAX_PATH];
        HKEY hk = NULL;
        LONG r_mis = -1, r_emp = -1, r_res = -1;
        DATA_BLOB in0 = { 0, (BYTE *)"" }, ent1 = { 3, (BYTE *)"abc" }, ent2 = { 3, (BYTE *)"xyz" };
        DATA_BLOB enc = { 0, NULL }, dec = { 0, NULL }, junk = { 8, (BYTE *)"12345678" };
        BOOL dp_ok = 0, du_ok = 0, du_be = 0, du_jk = 0;
        DWORD e_be = 0, e_jk = 0;
        char b[2][16];

        path_in(f0, L"empty.hiv");
        write_file_bytes(f0, "", 0);
        if (p_rlak) {
            r_mis = p_rlak(L"C:\\s132_no_such_999.hiv", &hk, KEY_READ, 0, 0);
            if (hk) { RegCloseKey(hk); hk = NULL; }
            r_emp = p_rlak(f0, &hk, KEY_READ, 0, 0);
            if (hk) { RegCloseKey(hk); hk = NULL; }
            r_res = p_rlak(f0, &hk, KEY_READ, 0, 1 /* non-zero Reserved */);
            if (hk) { RegCloseKey(hk); hk = NULL; }
        }
        dp_ok = CryptProtectData(&in0, L"d", &ent1, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc);
        if (dp_ok && enc.pbData) {
            du_ok = CryptUnprotectData(&enc, NULL, &ent1, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec);
            if (dec.pbData) LocalFree(dec.pbData);
            memset(&dec, 0, sizeof dec);
            SetLastError(S132_SENT);
            du_be = CryptUnprotectData(&enc, NULL, &ent2, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec);
            e_be = GetLastError();
            if (dec.pbData) LocalFree(dec.pbData);
            LocalFree(enc.pbData);
        }
        memset(&dec, 0, sizeof dec);
        SetLastError(S132_SENT);
        du_jk = CryptUnprotectData(&junk, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec);
        e_jk = GetLastError();
        if (dec.pbData) LocalFree(dec.pbData);

        g_ret = 1; g_err = 0;
        ROW("rlak=m:%ld,e:%ld,r:%ld dp=%d du=%d:%lu be=%d/%s jk=%d/%s",
            r_mis, r_emp, r_res, dp_ok, du_ok, (unsigned long)dec.cbData,
            du_be, fe(e_be,b[0]), du_jk, fe(e_jk,b[1]));
    }

    CoUninitialize();
}

static const Group g_groups[] = {
    { "env",           grp_env,           0, 0, 15000 },
    { "s132_reprobe",  grp_s132_reprobe,  0, 0, 20000 },
    { "s132_ntsec",    grp_s132_ntsec,    0, 0, 20000 },
    { "s132_fileio",   grp_s132_fileio,   0, 0, 20000 },
    { "s132_gdi",      grp_s132_gdi,      0, 0, 20000 },
    { "s132_user32",   grp_s132_user32,   0, 0, 20000 },
    { "s132_comnetcrt",grp_s132_comnetcrt,0, 0, 20000 }
};

static char s132_classify_h(HANDLE h)
{
    if (h == NULL) return 'N';
    if (h == INVALID_HANDLE_VALUE) return 'I';
    return 'V';
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--s132-nop")) {
        ExitProcess((UINT)(argc >= 3 ? atoi(argv[2]) : 0));
    }
    if (argc >= 2 && !strcmp(argv[1], "--s132-std")) {
        HANDLE hi = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE ho = GetStdHandle(STD_OUTPUT_HANDLE);
        HANDLE he = GetStdHandle(STD_ERROR_HANDLE);
        char msg[32];
        int n = snprintf(msg, sizeof msg, "%c,%c,%c", s132_classify_h(hi), s132_classify_h(ho), s132_classify_h(he));
        if (he && he != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(he, msg, (DWORD)n, &nw, NULL);
        }
        ExitProcess(0);
    }
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s132");
}
