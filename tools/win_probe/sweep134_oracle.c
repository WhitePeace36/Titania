/*
 * sweep134_oracle.c - Sweep 134 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Part A (S134-RP-01..03): 3 mandatory clean Sweep 133 re-probes
 *     RP-01: HttpAddRequestHeadersW & HttpQueryInfoW (FIXED 0x80000000u REQUEST_HEADERS + 0x40000000u combo)
 *     RP-02: WinHttpOpenRequest / AddRequestHeaders / QueryHeaders (FIXED 0x80000000u + 0x40000000u combo)
 *     RP-03: ID2D1Factory CreateStrokeStyle (all 5 cases) & TRY-guarded CreateTransformedGeometry(NULL)
 *
 *   Part B (S134-WO-01..82): 82 brand-new weird/lenient & real-OSS probes (ZERO overlap with S119-S133):
 *     WO-01..02: S133-OPEN-6 updown base-16 hex width trigger matrix + S133-OPEN-2 BuildCommDCB COMx/mode matrix
 *     WO-03..20: Win32/NT File, PathCch, Trailing Dots/Spaces, SetFilePointerEx, FormatMessage, Env, MB/WC,
 *                Date/Time/Num/CurrFormatEx, INI/PrivateProfileStruct, DOS Wildcards, Short/LongPath,
 *                RegQueryMultipleValues/REG_SZ edges, DOS Devices, FileAttrs, NtCreateFile, RtlDosPath, SyncEx
 *     WO-21..34: Shell32 / Shlwapi (CommandLineToArgvW, SHCreateDirectoryExW, PathMatchSpecExW, Url*,
 *                StrFormatByteSize/Logical, AssocQueryString, SHGet/Set/DeleteEmptyKey, StrToIntEx/StrRetToBuf,
 *                PathCreateFromUrl, SHFileOperationW, KnownFolder/PIDL, PathCompactPathEx, SHCreateMemStream,
 *                PathUndecorate/CommonPrefix)
 *     WO-35..54: UI / User32 / ComCtl32 / GDI (DrawTextEx, GetTextExtentExPoint, SysHeader32, StatusBar32,
 *                Progress32, Toolbar32, ToolTips32, ListView extra, TreeView extra, ComboBox extra, Edit extra,
 *                SetWindowPos/AdjustWindowRectEx/DeferWindowPos, MenuItemInfo/ModifyMenu/CheckMenuRadioItem,
 *                SubMenu/MenuDefaultItem/MenuInfo, Font/GetObject/GetTextFace/CharWidth, MapMode/ScaleExt/MWT,
 *                ClipRgn/ClipBox/PtVisible, CreateDIBitmap/CreateCompatibleBitmap(0,0), RectOps, Enum/FindWindowEx)
 *     WO-55..68: COM / OLE / Variant / PropVariant / SafeArray / Crypto / BCrypt / Storage
 *     WO-69..82: WinINet/WinHTTP URL edges, WinMM mmio/waveOut/time/aux/midi/joy/mci, AVI/MSVFW, RPC UUID,
 *                Winsock2 select/WSAPoll/UDP MSGSIZE, UCRT printf/strftime/mktime, Locale/CPInfoEx, ActCtx, Console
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
#include <locale.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <mmsystem.h>

typedef LPVOID HINTERNET;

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

#define S134_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S134_SENT || e == SEED) { strcpy(b, "kept"); return b; }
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

static void w2a_n(const WCHAR *ws, int len, char *dst, int cap)
{
    int i = 0;
    if (!ws || len <= 0) { dst[0] = 0; return; }
    while (i < len && i < cap - 1) {
        WCHAR c = ws[i];
        if (c == '\r') dst[i] = 'R';
        else if (c == '\n') dst[i] = 'N';
        else if (c == '\t') dst[i] = 'T';
        else if (c == 0) dst[i] = '0';
        else dst[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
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

static LRESULT CALLBACK s134_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s134_reg_class(const WCHAR *cls)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s134_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    return RegisterClassW(&wc);
}

/* =========================================================================
 * Group 1: s134_reprobe (S134-RP-01..03 + S134-WO-01..02)
 * ========================================================================= */
static void grp_s134_reprobe(int arg)
{
    HMODULE hinet = LoadLibraryW(L"wininet.dll");
    HMODULE hhttp = LoadLibraryW(L"winhttp.dll");
    (void)arg;

    /* S134-RP-01: Re-probe S133-WO-06 HttpAddRequestHeadersW & HttpQueryInfoW (FIXED 0x80000000u + 0x40000000u combo) */
    if (CASE("S134-RP-01.wininet_http_query_info_req_headers_and_systime_combo")) {
        typedef HINTERNET (WINAPI *fn_io)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HINTERNET (WINAPI *fn_ic)(HINTERNET, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef HINTERNET (WINAPI *fn_ho)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *fn_ah)(HINTERNET, LPCWSTR, DWORD, DWORD);
        typedef BOOL (WINAPI *fn_qi)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
        typedef BOOL (WINAPI *fn_cl)(HINTERNET);
        fn_io p_io = hinet ? (fn_io)GET(hinet, "InternetOpenW") : NULL;
        fn_ic p_ic = hinet ? (fn_ic)GET(hinet, "InternetConnectW") : NULL;
        fn_ho p_ho = hinet ? (fn_ho)GET(hinet, "HttpOpenRequestW") : NULL;
        fn_ah p_ah = hinet ? (fn_ah)GET(hinet, "HttpAddRequestHeadersW") : NULL;
        fn_qi p_qi = hinet ? (fn_qi)GET(hinet, "HttpQueryInfoW") : NULL;
        fn_cl p_cl = hinet ? (fn_cl)GET(hinet, "InternetCloseHandle") : NULL;
        BOOL a1 = 0, a2 = 0, a3 = 0, a4 = 0;
        BOOL q_c = 0, q_sm = 0, q_raw = 0, q_mis = 0, q_st = 0, q_badf = 0;
        DWORD e_c = 0, e_sm = 0, e_mis = 0, e_st = 0, e_badf = 0, idx = 0, cb;
        WCHAR buf[256] = {0};
        char outc[64] = {0}, b[5][16];
        int has_xt = 0, has_xn = 0;

        if (p_io && p_ic && p_ho && p_ah && p_qi && p_cl) {
            HINTERNET hr = p_io(L"S134", 1, NULL, NULL, 0);
            HINTERNET hh = hr ? p_ic(hr, L"127.0.0.1", 80, NULL, NULL, 3, 0, 0) : NULL;
            HINTERNET hq = hh ? p_ho(hh, L"GET", L"/a", NULL, NULL, NULL, 0, 0) : NULL;
            if (hq) {
                a1 = p_ah(hq, L"X-Test: one\r\n", (DWORD)-1, 0x20000000u /* ADD */);
                a2 = p_ah(hq, L"X-Test: two\r\n", (DWORD)-1, 0x40000000u /* COALESCE_WITH_COMMA */);
                a3 = p_ah(hq, L"X-IfNew: v1\r\n", (DWORD)-1, 0x10000000u /* ADD_IF_NEW */);
                a4 = p_ah(hq, L"X-IfNew: v2\r\n", (DWORD)-1, 0x10000000u /* ADD_IF_NEW dup */);

                wcscpy(buf, L"X-Test"); cb = sizeof buf; idx = 0;
                SetLastError(S134_SENT);
                q_c = p_qi(hq, 65535u /* CUSTOM */ | 0x80000000u /* REQUEST_HEADERS */, buf, &cb, &idx);
                e_c = GetLastError();
                w2a(buf, outc, sizeof outc);

                cb = 4; idx = 0;
                SetLastError(S134_SENT);
                q_sm = p_qi(hq, 22 /* RAW_HEADERS_CRLF */ | 0x80000000u, buf, &cb, &idx);
                e_sm = GetLastError();

                memset(buf, 0, sizeof buf); cb = sizeof buf; idx = 0;
                q_raw = p_qi(hq, 22 /* RAW_HEADERS_CRLF */ | 0x80000000u, buf, &cb, &idx);
                has_xt = (wcsstr(buf, L"X-Test:") != NULL);
                has_xn = (wcsstr(buf, L"X-IfNew: v1") != NULL);

                wcscpy(buf, L"X-NoSuch"); cb = sizeof buf; idx = 0;
                SetLastError(S134_SENT);
                q_mis = p_qi(hq, 65535u | 0x80000000u, buf, &cb, &idx);
                e_mis = GetLastError();

                {
                    DWORD sc = 0; cb = sizeof sc; idx = 0;
                    SetLastError(S134_SENT);
                    q_st = p_qi(hq, 19 /* STATUS_CODE */ | 0x20000000u /* FLAG_NUMBER */, &sc, &cb, &idx);
                    e_st = GetLastError();
                }

                /* Intentional invalid combo from S133-WO-06: RAW_HEADERS_CRLF | FLAG_SYSTEMTIME (0x40000000) */
                cb = sizeof buf; idx = 0;
                SetLastError(S134_SENT);
                q_badf = p_qi(hq, 22 | 0x40000000u, buf, &cb, &idx);
                e_badf = GetLastError();

                p_cl(hq);
            }
            if (hh) p_cl(hh);
            if (hr) p_cl(hr);
        }

        g_ret = 1; g_err = 0;
        ROW("add=%d,%d,%d,%d cust=%d/%s:%s sm=%d/%s raw=%d:%d,%d mis=%d/%s st=%d/%s badf=%d/%s",
            a1, a2, a3, a4, q_c, fe(e_c, b[0]), outc, q_sm, fe(e_sm, b[1]),
            q_raw, has_xt, has_xn, q_mis, fe(e_mis, b[2]), q_st, fe(e_st, b[3]), q_badf, fe(e_badf, b[4]));
    }

    /* S134-RP-02: Re-probe S133-WO-09 WinHttpQueryHeaders (FIXED 0x80000000u + 0x40000000u invalid-combo) */
    if (CASE("S134-RP-02.winhttp_query_headers_req_headers_and_systime_combo")) {
        typedef HINTERNET (WINAPI *fn_wo)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HINTERNET (WINAPI *fn_wc)(HINTERNET, LPCWSTR, WORD, DWORD);
        typedef HINTERNET (WINAPI *fn_wr)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *fn_wa)(HINTERNET, LPCWSTR, DWORD, DWORD);
        typedef BOOL (WINAPI *fn_wh)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
        typedef BOOL (WINAPI *fn_wq)(HINTERNET, DWORD, LPVOID, LPDWORD);
        typedef BOOL (WINAPI *fn_wl)(HINTERNET);
        fn_wo p_wo = hhttp ? (fn_wo)GET(hhttp, "WinHttpOpen") : NULL;
        fn_wc p_wc = hhttp ? (fn_wc)GET(hhttp, "WinHttpConnect") : NULL;
        fn_wr p_wr = hhttp ? (fn_wr)GET(hhttp, "WinHttpOpenRequest") : NULL;
        fn_wa p_wa = hhttp ? (fn_wa)GET(hhttp, "WinHttpAddRequestHeaders") : NULL;
        fn_wh p_wh = hhttp ? (fn_wh)GET(hhttp, "WinHttpQueryHeaders") : NULL;
        fn_wq p_wq = hhttp ? (fn_wq)GET(hhttp, "WinHttpQueryOption") : NULL;
        fn_wl p_wl = hhttp ? (fn_wl)GET(hhttp, "WinHttpCloseHandle") : NULL;
        DWORD ht_s = 99, ht_c = 99, ht_r = 99, cto = 0, cb, idx = 0;
        BOOL a1 = 0, a2 = 0, q_c = 0, q_mis = 0, q_sm = 0, q_raw = 0, q_badf = 0, q_url = 0, q_bad = 0;
        DWORD e_c = 0, e_mis = 0, e_sm = 0, e_badf = 0, e_bad = 0;
        WCHAR buf[256] = {0}, urlb[128] = {0};
        char outc[64] = {0}, urls[128] = {0}, b[5][16];
        int has_wh = 0;

        if (p_wo && p_wc && p_wr && p_wa && p_wh && p_wq && p_wl) {
            HINTERNET hs = p_wo(L"S134WH", 1, NULL, NULL, 0);
            if (hs) {
                cb = sizeof ht_s; p_wq(hs, 9, &ht_s, &cb);
                cb = sizeof cto;  p_wq(hs, 3, &cto, &cb);
                SetLastError(S134_SENT); cb = sizeof ht_s; q_bad = p_wq(hs, 99999, &ht_s, &cb); e_bad = GetLastError();
                HINTERNET hc = p_wc(hs, L"127.0.0.1", 0, 0);
                if (hc) {
                    cb = sizeof ht_c; p_wq(hc, 9, &ht_c, &cb);
                    HINTERNET hr = p_wr(hc, NULL, L"/p?x=1", NULL, NULL, NULL, 0);
                    if (hr) {
                        cb = sizeof ht_r; p_wq(hr, 9, &ht_r, &cb);
                        cb = sizeof urlb; q_url = p_wq(hr, 34, urlb, &cb); w2a(urlb, urls, sizeof urls);
                        a1 = p_wa(hr, L"X-WH: alpha\r\n", (DWORD)-1, 0x20000000u);
                        a2 = p_wa(hr, L"X-WH: beta\r\n", (DWORD)-1, 0x40000000u);

                        cb = sizeof buf; idx = 0;
                        SetLastError(S134_SENT);
                        q_c = p_wh(hr, 65535u | 0x80000000u, L"X-WH", buf, &cb, &idx);
                        e_c = GetLastError();
                        w2a(buf, outc, sizeof outc);

                        cb = 4; idx = 0;
                        SetLastError(S134_SENT);
                        q_sm = p_wh(hr, 22 | 0x80000000u, NULL, buf, &cb, &idx);
                        e_sm = GetLastError();

                        memset(buf, 0, sizeof buf); cb = sizeof buf; idx = 0;
                        q_raw = p_wh(hr, 22 | 0x80000000u, NULL, buf, &cb, &idx);
                        has_wh = (wcsstr(buf, L"X-WH:") != NULL);

                        cb = sizeof buf; idx = 0;
                        SetLastError(S134_SENT);
                        q_mis = p_wh(hr, 65535u | 0x80000000u, L"X-None", buf, &cb, &idx);
                        e_mis = GetLastError();

                        cb = sizeof buf; idx = 0;
                        SetLastError(S134_SENT);
                        q_badf = p_wh(hr, 22 | 0x40000000u, NULL, buf, &cb, &idx);
                        e_badf = GetLastError();

                        p_wl(hr);
                    }
                    p_wl(hc);
                }
                p_wl(hs);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("ht=%lu,%lu,%lu cto=%d url=%d:%s add=%d,%d c=%d/%s:%s sm=%d/%s raw=%d:%d mis=%d/%s badf=%d/%s bad=%d/%s",
            (unsigned long)ht_s, (unsigned long)ht_c, (unsigned long)ht_r, cto > 0,
            q_url, urls, a1, a2, q_c, fe(e_c, b[0]), outc,
            q_sm, fe(e_sm, b[1]), q_raw, has_wh, q_mis, fe(e_mis, b[2]),
            q_badf, fe(e_badf, b[3]), q_bad, fe(e_bad, b[4]));
    }

    /* S134-RP-03: Re-probe S133-WO-33 ID2D1Factory CreateStrokeStyle (all 5) & TRY-guarded CreateTransformedGeometry(NULL) */
    if (CASE("S134-RP-03.d2d1_stroke_style_and_transformed_geom_safe")) {
        static const GUID iid_d2f = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
        typedef HRESULT (WINAPI *fn_cf)(int, const GUID *, const void *, void **);
        typedef struct { int sc, ec, dc, lj; float ml; int ds; float dof; } D2SS;
        typedef struct { float m11, m12, m21, m22, dx, dy; } D2Mat;
        typedef struct { float l, t, r, b; } D2Rect;
        typedef HRESULT (STDMETHODCALLTYPE *fn_crect)(void *, const D2Rect *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctrg)(void *, void *, const D2Mat *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_css)(void *, const D2SS *, const float *, UINT32, void **);
        HMODULE hd2 = LoadLibraryW(L"d2d1.dll");
        void *fac = NULL, *rg = NULL, *tg = NULL, *ss = NULL;
        HRESULT h_f = -1, h_cust0 = -1, h_nonc = -1, h_neg = -1, h_ml0 = -1, h_ok = -1, h_tgok = -1, h_tgn = -1;
        DWORD exc_tgn = 0;

        if (hd2) {
            fn_cf p_cf = (fn_cf)GET(hd2, "D2D1CreateFactory");
            if (p_cf && SUCCEEDED(h_f = p_cf(0, &iid_d2f, NULL, &fac)) && fac) {
                fn_crect p_cr = (fn_crect)vtbl_of(fac)[5];
                fn_ctrg  p_tg = (fn_ctrg)vtbl_of(fac)[9];
                fn_css   p_ss = (fn_css)vtbl_of(fac)[11];
                D2SS p = { 0, 0, 0, 0, 10.0f, 5 /* CUSTOM */, 0.0f };
                float d_ok[2] = { 2.0f, 1.0f }, d_neg[2] = { -1.0f, 1.0f };
                h_cust0 = p_ss(fac, &p, NULL, 0, &ss); if (ss) { com_rel(ss); ss = NULL; }
                p.ds = 0 /* SOLID */;
                h_nonc  = p_ss(fac, &p, d_ok, 2, &ss); if (ss) { com_rel(ss); ss = NULL; }
                p.ds = 5 /* CUSTOM */;
                h_neg   = p_ss(fac, &p, d_neg, 2, &ss); if (ss) { com_rel(ss); ss = NULL; }
                p.ds = 0; p.ml = 0.0f;
                h_ml0   = p_ss(fac, &p, NULL, 0, &ss); if (ss) { com_rel(ss); ss = NULL; }
                p.ds = 5; p.ml = 10.0f;
                h_ok    = p_ss(fac, &p, d_ok, 2, &ss); if (ss) { com_rel(ss); ss = NULL; }

                {
                    D2Mat id = { 1, 0, 0, 1, 5, 5 };
                    D2Rect rc = { 0, 0, 10, 10 };
                    if (SUCCEEDED(p_cr(fac, &rc, &rg)) && rg) {
                        h_tgok = p_tg(fac, rg, &id, &tg);
                        if (tg) { com_rel(tg); tg = NULL; }
                        com_rel(rg);
                    }
                    g_exc = 0;
                    TRY h_tgn = p_tg(fac, NULL, &id, &tg); CATCH
                    exc_tgn = g_exc; g_exc = 0;
                    if (tg) com_rel(tg);
                }
                com_rel(fac);
            }
            FreeLibrary(hd2);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX ss=c0:%08lX,nc:%08lX,ng:%08lX,ml0:%08lX,ok:%08lX tg=ok:%08lX,n:%08lX/x:%08lX",
            (unsigned long)h_f, (unsigned long)h_cust0, (unsigned long)h_nonc, (unsigned long)h_neg,
            (unsigned long)h_ml0, (unsigned long)h_ok, (unsigned long)h_tgok,
            (unsigned long)h_tgn, (unsigned long)exc_tgn);
    }

    /* S134-WO-01: msctls_updown32 base-16 hex width trigger matrix (S133-OPEN-6) + UDM_SETACCEL & UDS_WRAP */
    if (CASE("S134-WO-01.comctl_updown_hex_width_matrix_accel_wrap")) {
        INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_UPDOWN_CLASS };
        HWND hpar;
        char t1[24] = "-", t2[24] = "-", t3[24] = "-", t4[24] = "-", t5[24] = "-", t6[24] = "-", t7[24] = "-", t8[24] = "-";
        LRESULT acc_def = -1, acc_0 = -1, acc_set = -1, wrap_p = -1;
        UDACCEL got[4], set2[2] = { { 0, 3 }, { 2, 15 } };

        InitCommonControlsEx(&icc);
        s134_reg_class(L"S134UDHost");
        hpar = CreateWindowExW(0, L"S134UDHost", L"", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hpar) {
            struct { DWORD st; int rng32; int lo, hi; int base_first; int val; char *out; } m[8] = {
                { UDS_SETBUDDYINT,                   0,       0,     20, 1,     11, t1 }, /* 16-bit rng, base->pos */
                { UDS_SETBUDDYINT,                   0,       0,     20, 0,     11, t2 }, /* 16-bit rng, pos->base */
                { UDS_SETBUDDYINT,                   1,       0,     20, 1,     11, t3 }, /* 32-bit rng(0..20), base->pos */
                { UDS_SETBUDDYINT,                   1, -100000, 100000, 1,    255, t4 }, /* 32-bit rng, no NOTHOUSANDS, base->pos */
                { UDS_SETBUDDYINT | UDS_NOTHOUSANDS, 1, -100000, 100000, 0,    255, t5 }, /* exact S133-WO-24 */
                { UDS_SETBUDDYINT | UDS_NOTHOUSANDS, 1, -100000, 100000, 1,    255, t6 }, /* NOTHOUSANDS, base->pos */
                { UDS_SETBUDDYINT | UDS_NOTHOUSANDS, 1, -100000, 100000, 1, 0x12345, t7 }, /* > 0xFFFF */
                { UDS_SETBUDDYINT | UDS_NOTHOUSANDS, 1, -100000, 100000, 1,    -20, t8 }, /* negative */
            };
            int i;
            for (i = 0; i < 8; i++) {
                HWND hed = CreateWindowExW(0, L"EDIT", L"0", WS_CHILD, 0, 0, 80, 24, hpar, (HMENU)(INT_PTR)(200 + i * 2), GetModuleHandleW(NULL), NULL);
                HWND hud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | m[i].st, 80, 0, 20, 24, hpar, (HMENU)(INT_PTR)(201 + i * 2), GetModuleHandleW(NULL), NULL);
                if (hed && hud) {
                    WCHAR wb[32] = {0};
                    SendMessageW(hud, UDM_SETBUDDY, (WPARAM)hed, 0);
                    if (m[i].rng32) SendMessageW(hud, UDM_SETRANGE32, (WPARAM)m[i].lo, (LPARAM)m[i].hi);
                    else SendMessageW(hud, UDM_SETRANGE, 0, MAKELPARAM(m[i].hi, m[i].lo));
                    if (m[i].base_first) {
                        SendMessageW(hud, UDM_SETBASE, 16, 0);
                        SendMessageW(hud, UDM_SETPOS32, 0, m[i].val);
                    } else {
                        SendMessageW(hud, UDM_SETPOS32, 0, m[i].val);
                        SendMessageW(hud, UDM_SETBASE, 16, 0);
                    }
                    GetWindowTextW(hed, wb, 32);
                    w2a(wb, m[i].out, 24);
                }
                if (hud) DestroyWindow(hud);
                if (hed) DestroyWindow(hed);
            }
            {
                HWND hud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | UDS_WRAP, 0, 0, 20, 24, hpar, (HMENU)250, GetModuleHandleW(NULL), NULL);
                if (hud) {
                    memset(got, 0, sizeof got);
                    acc_def = SendMessageW(hud, UDM_GETACCEL, 4, (LPARAM)got);
                    acc_0   = SendMessageW(hud, UDM_SETACCEL, 0, (LPARAM)set2);
                    acc_set = SendMessageW(hud, UDM_SETACCEL, 2, (LPARAM)set2);
                    SendMessageW(hud, UDM_SETRANGE32, 0, 10);
                    SendMessageW(hud, UDM_SETPOS32, 0, 10);
                    SendMessageW(hud, WM_KEYDOWN, VK_UP, 0);
                    wrap_p = SendMessageW(hud, UDM_GETPOS32, 0, 0);
                    DestroyWindow(hud);
                }
            }
            DestroyWindow(hpar);
        }

        g_ret = 1; g_err = 0;
        ROW("m=%s|%s|%s|%s|%s|%s|%s|%s acc=%ld,%ld,%ld wrap=%ld",
            t1, t2, t3, t4, t5, t6, t7, t8, (long)acc_def, (long)acc_0, (long)acc_set, (long)wrap_p);
    }

    /* S134-WO-02: BuildCommDCBA/W COMx literal vs COM1/COM0/LPT1, shorthand 11/19, baud=110 2-stopbits, to=on */
    if (CASE("S134-WO-02.k32_build_comm_dcb_comx_and_mode_shorthand")) {
        const char *ins[10] = {
            "COMx:baud=38400 data=8",
            "COMx:9600,N,8,1",
            "COMx  :to=on stop=1.5",
            "COM1:baud=9600",
            "COM0:baud=9600",
            "LPT1:baud=9600",
            "11,n,8,1",
            "19,e,7,1,x",
            "baud=110",
            "baud=9600 dtr=hs rts=tg"
        };
        char out[512] = {0};
        int pos = 0, i;
        for (i = 0; i < 10; i++) {
            DCB d; COMMTIMEOUTS to;
            BOOL ok; DWORD e; char eb[16];
            memset(&d, 0, sizeof d); memset(&to, 0xFF, sizeof to);
            SetLastError(S134_SENT);
            ok = BuildCommDCBAndTimeoutsA(ins[i], &d, &to);
            e = GetLastError();
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d/%s:%lu,%u,%u,%u,%u,%lu",
                i ? " " : "", i, ok, fe(e, eb), (unsigned long)d.BaudRate,
                (unsigned)d.StopBits, (unsigned)d.fDtrControl, (unsigned)d.fRtsControl,
                (unsigned)d.fOutX, (unsigned long)to.WriteTotalTimeoutConstant);
        }
        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    if (hhttp) FreeLibrary(hhttp);
    if (hinet) FreeLibrary(hinet);
}

/* =========================================================================
 * Group 2: s134_fs_nt (S134-WO-03..20)
 * ========================================================================= */
static void grp_s134_fs_nt(int arg)
{
    (void)arg;

    /* S134-WO-03: Win32 trailing dots/spaces & \\?\ verbatim path normalization */
    if (CASE("S134-WO-03.k32_trailing_dots_spaces_and_verbatim_paths")) {
        WCHAR p1[MAX_PATH], p_dot[MAX_PATH], p_sp[MAX_PATH], verb[MAX_PATH + 8], full[MAX_PATH];
        WCHAR *fp = NULL;
        DWORD n1, n2, n3, a_dot, a_sp, a_v, e_v = 0;
        HANDLE h1, h2;
        BOOL eq1 = 0, eq2 = 0, del_v = 0;
        char bn1[32] = "-", bn2[32] = "-", bn3[32] = "-", b[2][16];

        path_in(p1, L"tdot.txt");
        write_file_bytes(p1, "hi", 2);
        _snwprintf(p_dot, MAX_PATH, L"%ls...", p1); p_dot[MAX_PATH - 1] = 0;
        _snwprintf(p_sp,  MAX_PATH, L"%ls   ", p1); p_sp[MAX_PATH - 1] = 0;

        n1 = GetFullPathNameW(p_dot, MAX_PATH, full, &fp);
        w2a(fp ? fp : L"-", bn1, sizeof bn1);
        eq1 = (n1 > 0 && _wcsicmp(full, p1) == 0);

        n2 = GetFullPathNameW(p_sp, MAX_PATH, full, &fp);
        w2a(fp ? fp : L"-", bn2, sizeof bn2);
        eq2 = (n2 > 0 && _wcsicmp(full, p1) == 0);

        a_dot = GetFileAttributesW(p_dot);
        a_sp  = GetFileAttributesW(p_sp);

        _snwprintf(verb, MAX_PATH + 8, L"\\\\?\\%ls.", p1); verb[MAX_PATH + 7] = 0;
        n3 = GetFullPathNameW(verb, MAX_PATH, full, &fp);
        w2a(fp ? fp : L"-", bn3, sizeof bn3);

        /* Under \\?\, tdot.txt. is a distinct file from tdot.txt */
        SetLastError(S134_SENT);
        a_v = GetFileAttributesW(verb);
        e_v = GetLastError();
        h1 = CreateFileW(verb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        h2 = CreateFileW(verb, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        del_v = DeleteFileW(verb);
        DeleteFileW(p1);

        g_ret = 1; g_err = 0;
        ROW("dot=%d:%s:%d sp=%d:%s:%d v=%d:%s:a0=%d/%s,cr=%d,op=%d,dl=%d",
            eq1, bn1, a_dot != INVALID_FILE_ATTRIBUTES,
            eq2, bn2, a_sp != INVALID_FILE_ATTRIBUTES,
            n3 > 0, bn3, a_v != INVALID_FILE_ATTRIBUTES, fe(e_v, b[0]),
            h1 != INVALID_HANDLE_VALUE, h2 != INVALID_HANDLE_VALUE, del_v);
    }

    /* S134-WO-04: PathCch* APIs (kernelbase.dll) edge matrix */
    if (CASE("S134-WO-04.kbase_pathcch_combine_canon_strip_skip_edges")) {
        typedef HRESULT (WINAPI *fn_comb)(LPWSTR, size_t, LPCWSTR, LPCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_can)(LPWSTR, size_t, LPCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_addb)(LPWSTR, size_t, LPWSTR *, size_t *);
        typedef HRESULT (WINAPI *fn_remb)(LPWSTR, size_t, LPWSTR *, size_t *);
        typedef HRESULT (WINAPI *fn_remf)(LPWSTR, size_t);
        typedef HRESULT (WINAPI *fn_ren)(LPWSTR, size_t, LPCWSTR);
        typedef HRESULT (WINAPI *fn_skip)(LPCWSTR, LPCWSTR *);
        typedef HRESULT (WINAPI *fn_strp)(LPWSTR, size_t);
        typedef BOOL    (WINAPI *fn_isrt)(LPCWSTR);
        HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
        if (!hkb) hkb = LoadLibraryW(L"api-ms-win-core-path-l1-1-0.dll");
        fn_comb p_comb = hkb ? (fn_comb)GET(hkb, "PathCchCombineEx") : NULL;
        fn_can  p_can  = hkb ? (fn_can)GET(hkb, "PathCchCanonicalizeEx") : NULL;
        fn_addb p_addb = hkb ? (fn_addb)GET(hkb, "PathCchAddBackslashEx") : NULL;
        fn_remb p_remb = hkb ? (fn_remb)GET(hkb, "PathCchRemoveBackslashEx") : NULL;
        fn_remf p_remf = hkb ? (fn_remf)GET(hkb, "PathCchRemoveFileSpec") : NULL;
        fn_ren  p_ren  = hkb ? (fn_ren)GET(hkb, "PathCchRenameExtension") : NULL;
        fn_skip p_skip = hkb ? (fn_skip)GET(hkb, "PathCchSkipRoot") : NULL;
        fn_strp p_strp = hkb ? (fn_strp)GET(hkb, "PathCchStripToRoot") : NULL;
        fn_isrt p_isrt = hkb ? (fn_isrt)GET(hkb, "PathCchIsRoot") : NULL;
        WCHAR buf[64] = {0};
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-", s5[32] = "-";
        HRESULT hc1 = -1, hc2 = -1, hcn = -1, hab1 = -1, hab2 = -1, hrb1 = -1, hrb2 = -1;
        HRESULT hrf1 = -1, hrf2 = -1, hre = -1, hsk1 = -1, hsk2 = -1, hst = -1;
        BOOL ir1 = -1, ir2 = -1, ir3 = -1;
        int sk_off = -1;

        if (p_comb && p_can && p_addb && p_remb && p_remf && p_ren && p_skip && p_strp && p_isrt) {
            hc1 = p_comb(buf, 64, L"C:\\a\\b", L"..\\c", 0); w2a(buf, s1, sizeof s1);
            hc2 = p_comb(buf, 4, L"C:\\a", L"longname", 0);
            hcn = p_can(buf, 64, L"C:\\a\\.\\b\\..\\c...", 0); w2a(buf, s2, sizeof s2);

            wcscpy(buf, L"C:\\dir");
            hab1 = p_addb(buf, 64, NULL, NULL);
            hab2 = p_addb(buf, 64, NULL, NULL); /* already ends with \ -> S_FALSE */
            hrb1 = p_remb(buf, 64, NULL, NULL);
            wcscpy(buf, L"C:\\");
            hrb2 = p_remb(buf, 64, NULL, NULL); /* root \ preserved -> S_FALSE */

            wcscpy(buf, L"C:\\a\\b.txt");
            hrf1 = p_remf(buf, 64); w2a(buf, s3, sizeof s3);
            wcscpy(buf, L"C:\\");
            hrf2 = p_remf(buf, 64); /* root -> S_FALSE */

            wcscpy(buf, L"C:\\a\\b.txt");
            hre = p_ren(buf, 64, L".log"); w2a(buf, s4, sizeof s4);

            {
                LPCWSTR endp = NULL;
                const WCHAR *src = L"C:\\x\\y";
                hsk1 = p_skip(src, &endp);
                sk_off = endp ? (int)(endp - src) : -1;
                hsk2 = p_skip(L"rel\\path", &endp);
            }
            wcscpy(buf, L"C:\\a\\b\\c");
            hst = p_strp(buf, 64); w2a(buf, s5, sizeof s5);

            ir1 = p_isrt(L"C:\\");
            ir2 = p_isrt(L"\\");
            ir3 = p_isrt(L"C:\\a");
        }

        g_ret = 1; g_err = 0;
        ROW("cb=%08lX:%s,%08lX cn=%08lX:%s ab=%08lX,%08lX rb=%08lX,%08lX rf=%08lX:%s,%08lX re=%08lX:%s sk=%08lX:%d,%08lX st=%08lX:%s ir=%d,%d,%d",
            (unsigned long)hc1, s1, (unsigned long)hc2, (unsigned long)hcn, s2,
            (unsigned long)hab1, (unsigned long)hab2, (unsigned long)hrb1, (unsigned long)hrb2,
            (unsigned long)hrf1, s3, (unsigned long)hrf2, (unsigned long)hre, s4,
            (unsigned long)hsk1, sk_off, (unsigned long)hsk2, (unsigned long)hst, s5, ir1, ir2, ir3);
    }

    /* S134-WO-05: SetFilePointerEx & SetFilePointer negative/beyond-EOF/0xFFFFFFFF ambiguity */
    if (CASE("S134-WO-05.k32_set_file_pointer_edges_neg_eof_u32max")) {
        WCHAR p[MAX_PATH];
        HANDLE h;
        LARGE_INTEGER d, np_neg, np_eof, np_cur;
        BOOL r_neg = 0, r_eof = 0, r_cur = 0, r_badm = 0;
        DWORD e_neg = 0, e_badm = 0, e_hi = 0, e_lo = 0, r_u32 = 0, r_u32n = 0;
        LONG hi = 0;
        char b[4][16];

        np_neg.QuadPart = 99; np_eof.QuadPart = 0; np_cur.QuadPart = 0;
        path_in(p, L"sfp.bin");
        write_file_bytes(p, "0123456789", 10);
        h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            d.QuadPart = -1;
            SetLastError(S134_SENT); r_neg = SetFilePointerEx(h, d, &np_neg, FILE_BEGIN); e_neg = GetLastError();

            d.QuadPart = 100;
            r_eof = SetFilePointerEx(h, d, &np_eof, FILE_BEGIN); /* beyond EOF succeeds */

            d.QuadPart = -5;
            r_cur = SetFilePointerEx(h, d, &np_cur, FILE_END); /* 10 - 5 = 5 */

            d.QuadPart = 0;
            SetLastError(S134_SENT); r_badm = SetFilePointerEx(h, d, NULL, 99); e_badm = GetLastError();

            /* SetFilePointer to exact 0xFFFFFFFF with non-NULL high -> NO_ERROR */
            hi = 0;
            SetLastError(S134_SENT);
            r_u32 = SetFilePointer(h, (LONG)0xFFFFFFFFu, &hi, FILE_BEGIN);
            e_hi = GetLastError();

            /* SetFilePointer to -1 with NULL high from FILE_BEGIN -> ERROR_NEGATIVE_SEEK (131) */
            SetLastError(S134_SENT);
            r_u32n = SetFilePointer(h, -1, NULL, FILE_BEGIN);
            e_lo = GetLastError();

            CloseHandle(h);
        }
        DeleteFileW(p);

        g_ret = 1; g_err = 0;
        ROW("neg=%d/%s:%lld eof=%d:%lld cur=%d:%lld badm=%d/%s u32=%08lX/%s:%ld u32n=%08lX/%s",
            r_neg, fe(e_neg, b[0]), (long long)np_neg.QuadPart, r_eof, (long long)np_eof.QuadPart,
            r_cur, (long long)np_cur.QuadPart,
            r_badm, fe(e_badm, b[1]), (unsigned long)r_u32, fe(e_hi, b[2]), (long)hi,
            (unsigned long)r_u32n, fe(e_lo, b[3]));
    }

    /* S134-WO-06: FormatMessageW %0, %n, %%, %., %!, %b, width specifiers, IGNORE_INSERTS, MAX_WIDTH_MASK, ALLOC */
    if (CASE("S134-WO-06.k32_format_message_escapes_width_inserts_alloc")) {
        WCHAR buf[128];
        DWORD_PTR args[3] = { (DWORD_PTR)L"Hi", (DWORD_PTR)0x2Au, (DWORD_PTR)L"End" };
        DWORD n1, n2, n3, n4, n5, n6, e_sm = 0;
        char s1[64] = "-", s2[64] = "-", s3[64] = "-", s4[64] = "-", s5[64] = "-", s6[64] = "-", b[16];
        LPWSTR allocp = NULL;

        memset(buf, 0, sizeof buf);
        n1 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
            L"%1 %2!04X! %% %. %! %b%n%3%0", 0, 0, buf, 128, (va_list *)args);
        w2a_n(buf, (int)n1, s1, sizeof s1);

        memset(buf, 0, sizeof buf);
        n2 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
            L"%1 %n%% %b%0", 0, 0, buf, 128, NULL);
        w2a_n(buf, (int)n2, s2, sizeof s2);

        memset(buf, 0, sizeof buf);
        n3 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
            L"line1\r\nline2\r\n\r\npara2", 0, 0, buf, 128, NULL);
        w2a_n(buf, (int)n3, s3, sizeof s3);

        memset(buf, 0, sizeof buf);
        n4 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY | FORMAT_MESSAGE_ALLOCATE_BUFFER,
            L"[%1]", 0, 0, (LPWSTR)&allocp, 0, (va_list *)args);
        if (allocp) { w2a_n(allocp, (int)n4, s4, sizeof s4); LocalFree(allocp); }

        SetLastError(S134_SENT);
        n5 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
            L"abcdef", 0, 0, buf, 3, NULL);
        e_sm = GetLastError();

        /* %0 suppresses trailing chars after %0 */
        memset(buf, 0, sizeof buf);
        n6 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
            L"ab%0cd", 0, 0, buf, 128, NULL);
        w2a_n(buf, (int)n6, s5, sizeof s5);

        /* %n vs literal \n with MAX_WIDTH_MASK */
        memset(buf, 0, sizeof buf);
        {
            DWORD n7 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
                L"a%nb", 0, 0, buf, 128, NULL);
            w2a_n(buf, (int)n7, s6, sizeof s6);
        }

        g_ret = 1; g_err = 0;
        ROW("f1=%lu:%s f2=%lu:%s mw=%lu:%s al=%lu:%s sm=%lu/%s z0=%lu:%s mn=%s",
            (unsigned long)n1, s1, (unsigned long)n2, s2, (unsigned long)n3, s3,
            (unsigned long)n4, s4, (unsigned long)n5, fe(e_sm, b), (unsigned long)n6, s5, s6);
    }

    /* S134-WO-07: GetEnvironmentVariableW/A & ExpandEnvironmentStringsW/A empty-var, nSize=0/exact, unclosed % */
    if (CASE("S134-WO-07.k32_env_var_empty_exact_and_expand_edges")) {
        WCHAR buf[32];
        DWORD g_mis, g_emp, g_0, g_ex, g_ex1, e_mis, e_emp, e_0, e_ex, e_ex1;
        DWORD x_0, x_unc, x_dbl, x_emp;
        char sx1[32] = "-", sx2[32] = "-", sx3[32] = "-", b[5][16];

        SetEnvironmentVariableW(L"S134_MIS", NULL);
        SetEnvironmentVariableW(L"S134_EMP", L"");
        SetEnvironmentVariableW(L"S134_VAL", L"ABCD");

        SetLastError(S134_SENT); g_mis = GetEnvironmentVariableW(L"S134_MIS", buf, 32); e_mis = GetLastError();
        SetLastError(S134_SENT); g_emp = GetEnvironmentVariableW(L"S134_EMP", buf, 32); e_emp = GetLastError();
        SetLastError(S134_SENT); g_0   = GetEnvironmentVariableW(L"S134_VAL", NULL, 0); e_0   = GetLastError();
        SetLastError(S134_SENT); g_ex  = GetEnvironmentVariableW(L"S134_VAL", buf, 4);  e_ex  = GetLastError();
        SetLastError(S134_SENT); g_ex1 = GetEnvironmentVariableW(L"S134_VAL", buf, 5);  e_ex1 = GetLastError();

        x_0   = ExpandEnvironmentStringsW(L"%S134_VAL%", NULL, 0);
        memset(buf, 0, sizeof buf);
        x_unc = ExpandEnvironmentStringsW(L"%S134_VAL", buf, 32); w2a(buf, sx1, sizeof sx1);
        memset(buf, 0, sizeof buf);
        x_dbl = ExpandEnvironmentStringsW(L"a%%b", buf, 32); w2a(buf, sx2, sizeof sx2);
        memset(buf, 0, sizeof buf);
        x_emp = ExpandEnvironmentStringsW(L"x%S134_EMP%y", buf, 32); w2a(buf, sx3, sizeof sx3);

        SetEnvironmentVariableW(L"S134_EMP", NULL);
        SetEnvironmentVariableW(L"S134_VAL", NULL);

        g_ret = 1; g_err = 0;
        ROW("g=mis:%lu/%s,emp:%lu/%s,z0:%lu/%s,ex:%lu/%s,ok:%lu/%s x=z0:%lu,unc:%lu:%s,dbl:%lu:%s,emp:%lu:%s",
            (unsigned long)g_mis, fe(e_mis, b[0]), (unsigned long)g_emp, fe(e_emp, b[1]),
            (unsigned long)g_0, fe(e_0, b[2]), (unsigned long)g_ex, fe(e_ex, b[3]),
            (unsigned long)g_ex1, fe(e_ex1, b[4]),
            (unsigned long)x_0, (unsigned long)x_unc, sx1, (unsigned long)x_dbl, sx2, (unsigned long)x_emp, sx3);
    }

    /* S134-WO-08: MultiByteToWideChar & WideCharToMultiByte flags, best-fit, default-char, lone surrogates */
    if (CASE("S134-WO-08.nls_mb_wc_flags_default_char_surrogates")) {
        WCHAR wb[16] = {0};
        char  ab[16] = {0}, ab_rep[16] = {0};
        WCHAR lone_hi[2] = { 0xD800, 0 }, lone_lo[2] = { 0xDC00, 0 }, inf_c[2] = { 0x221E, 0 };
        int r1, r2, r3, r4, r5, r6, r7, r8;
        DWORD e1, e2, e3, e4, e5, e6, e7, e8;
        BOOL used = -1, used2 = -1;
        char b[8][16];

        /* Conflict MB_PRECOMPOSED | MB_COMPOSITE */
        SetLastError(S134_SENT); r1 = MultiByteToWideChar(1252, MB_PRECOMPOSED | MB_COMPOSITE, "a", 1, wb, 16); e1 = GetLastError();
        /* cbMultiByte == 0 -> 87 */
        SetLastError(S134_SENT); r2 = MultiByteToWideChar(CP_UTF8, 0, "a", 0, wb, 16); e2 = GetLastError();
        /* UTF-8 with lpUsedDefaultChar != NULL -> 87 */
        SetLastError(S134_SENT); r3 = WideCharToMultiByte(CP_UTF8, 0, L"a", 1, ab, 16, NULL, &used); e3 = GetLastError();
        /* UTF-8 WC_ERR_INVALID_CHARS on lone high & low surrogate -> 1113 (ERROR_NO_UNICODE_TRANSLATION) */
        SetLastError(S134_SENT); r4 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lone_hi, 1, ab, 16, NULL, NULL); e4 = GetLastError();
        SetLastError(S134_SENT); r5 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lone_lo, 1, ab, 16, NULL, NULL); e5 = GetLastError();
        /* UTF-8 without WC_ERR_INVALID_CHARS on lone high surrogate -> replacement U+FFFD (3 bytes) */
        SetLastError(S134_SENT); r6 = WideCharToMultiByte(CP_UTF8, 0, lone_hi, 1, ab_rep, 16, NULL, NULL); e6 = GetLastError();
        /* CP1252 WC_NO_BEST_FIT_CHARS on U+221E (infinity: best-fit '8' vs default '?') */
        used = -1;
        SetLastError(S134_SENT); r7 = WideCharToMultiByte(1252, WC_NO_BEST_FIT_CHARS, inf_c, 1, ab, 16, "?", &used); e7 = GetLastError();
        used2 = -1;
        SetLastError(S134_SENT); r8 = WideCharToMultiByte(1252, 0, inf_c, 1, ab + 4, 12, "?", &used2); e8 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cf=%d/%s z=%d/%s u8d=%d/%s lh=%d/%s ll=%d/%s rep=%d/%s:%02X%02X%02X nbf=%d/%s:%d:%02X bf=%d/%s:%d:%02X",
            r1, fe(e1, b[0]), r2, fe(e2, b[1]), r3, fe(e3, b[2]),
            r4, fe(e4, b[3]), r5, fe(e5, b[4]), r6, fe(e6, b[5]),
            (unsigned char)ab_rep[0], (unsigned char)ab_rep[1], (unsigned char)ab_rep[2],
            r7, fe(e7, b[6]), used, (unsigned char)ab[0],
            r8, fe(e8, b[7]), used2, (unsigned char)ab[4]);
    }

    /* S134-WO-09: GetDateFormatEx / GetTimeFormatEx / GetNumberFormatEx / GetCurrencyFormatEx flags & errors */
    if (CASE("S134-WO-09.nls_date_time_number_currency_format_ex_edges")) {
        SYSTEMTIME st = { 2025, 3, 0, 5, 14, 7, 9, 0 };
        SYSTEMTIME badst = { 2025, 13, 0, 5, 14, 7, 9, 0 };
        WCHAR buf[64] = {0};
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-", b[4][16];
        int d_cf, d_bad, t_ok, t_sm, n_ok, c_ok;
        DWORD e_cf, e_bad, e_sm;
        NUMBERFMTW nf;
        CURRENCYFMTW cf;

        SetLastError(S134_SENT); d_cf = GetDateFormatEx(L"en-US", DATE_SHORTDATE | DATE_LONGDATE, &st, NULL, buf, 64, NULL); e_cf = GetLastError();
        SetLastError(S134_SENT); d_bad = GetDateFormatEx(L"en-US", 0, &badst, L"yyyy-MM-dd", buf, 64, NULL); e_bad = GetLastError();

        t_ok = GetTimeFormatEx(L"en-US", TIME_NOSECONDS | TIME_FORCE24HOURFORMAT, &st, L"'at' HH:mm", buf, 64);
        w2a(buf, s1, sizeof s1);
        SetLastError(S134_SENT); t_sm = GetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", buf, 4); e_sm = GetLastError();

        memset(&nf, 0, sizeof nf);
        nf.NumDigits = 2; nf.LeadingZero = 0; nf.Grouping = 3;
        nf.lpDecimalSep = L"."; nf.lpThousandSep = L","; nf.NegativeOrder = 0; /* (num) */
        n_ok = GetNumberFormatEx(L"en-US", 0, L"-.5", &nf, buf, 64);
        w2a(buf, s2, sizeof s2);

        memset(&cf, 0, sizeof cf);
        cf.NumDigits = 2; cf.LeadingZero = 1; cf.Grouping = 3;
        cf.lpDecimalSep = L"."; cf.lpThousandSep = L",";
        cf.NegativeOrder = 0; /* ($num) */ cf.PositiveOrder = 0; /* $num */
        cf.lpCurrencySymbol = L"$";
        c_ok = GetCurrencyFormatEx(L"en-US", 0, L"-1234.5", &cf, buf, 64);
        w2a(buf, s3, sizeof s3);

        GetDateFormatEx(L"en-US", 0, &st, L"yyyy''MM''dd", buf, 64, NULL);
        w2a(buf, s4, sizeof s4);

        g_ret = 1; g_err = 0;
        ROW("dcf=%d/%s dbad=%d/%s tok=%d:%s tsm=%d/%s num=%d:%s cur=%d:%s dq=%s",
            d_cf, fe(e_cf, b[0]), d_bad, fe(e_bad, b[1]), t_ok, s1, t_sm, fe(e_sm, b[2]),
            n_ok, s2, c_ok, s3, s4);
    }

    /* S134-WO-10: GetPrivateProfileStringW quoting, default trailing-space strip, nSize=1/2 enum truncation */
    if (CASE("S134-WO-10.k32_ini_quoting_default_trim_and_enum_trunc")) {
        WCHAR p[MAX_PATH], buf[64];
        const char ini[] =
            "; comment\r\n"
            "[SecA]\r\n"
            "  k1 =  \"  quoted  \"  \r\n"
            "k2 = 'single'\r\n"
            "k3 = \"unclosed\r\n"
            "k4 =  plain  \r\n"
            "[SecB]\r\n"
            "kb = 1\r\n";
        DWORD r1, r2, r3, r4, r_def, r_s1, r_s2, r_e2, r_e6;
        char s1[32], s2[32], s3[32], s4[32], sd[32], se[32];

        path_in(p, L"s134.ini");
        write_file_bytes(p, ini, (DWORD)(sizeof ini - 1));

        r1 = GetPrivateProfileStringW(L"SecA", L"k1", L"d", buf, 64, p); w2a(buf, s1, sizeof s1);
        r2 = GetPrivateProfileStringW(L"SecA", L"k2", L"d", buf, 64, p); w2a(buf, s2, sizeof s2);
        r3 = GetPrivateProfileStringW(L"SecA", L"k3", L"d", buf, 64, p); w2a(buf, s3, sizeof s3);
        r4 = GetPrivateProfileStringW(L"SecA", L"k4", L"d", buf, 64, p); w2a(buf, s4, sizeof s4);
        /* lpDefault trailing spaces stripped on Win11! */
        r_def = GetPrivateProfileStringW(L"SecA", L"missing", L"  def   ", buf, 64, p); w2a(buf, sd, sizeof sd);
        /* Short buffer nSize=1 and nSize=2 for single key vs section enum */
        r_s1 = GetPrivateProfileStringW(L"SecA", L"k4", L"", buf, 1, p);
        r_s2 = GetPrivateProfileStringW(L"SecA", L"k4", L"", buf, 2, p);
        r_e2 = GetPrivateProfileStringW(NULL, NULL, L"", buf, 2, p);
        memset(buf, 0, sizeof buf);
        r_e6 = GetPrivateProfileStringW(NULL, NULL, L"", buf, 6, p);
        w2a_n(buf, 6, se, sizeof se);

        DeleteFileW(p);

        g_ret = 1; g_err = 0;
        ROW("q=%lu:[%s],%lu:[%s],%lu:[%s],%lu:[%s] def=%lu:[%s] tr=%lu,%lu,e2:%lu,e6:%lu:%s",
            (unsigned long)r1, s1, (unsigned long)r2, s2, (unsigned long)r3, s3,
            (unsigned long)r4, s4, (unsigned long)r_def, sd,
            (unsigned long)r_s1, (unsigned long)r_s2, (unsigned long)r_e2, (unsigned long)r_e6, se);
    }

    /* S134-WO-11: GetPrivateProfileStructW & WritePrivateProfileStructW checksum, size mismatch, delete */
    if (CASE("S134-WO-11.k32_private_profile_struct_checksum_and_edges")) {
        WCHAR p[MAX_PATH];
        BYTE inb[4] = { 0x12, 0x34, 0xAB, 0xCD }, outb[8] = {0};
        BOOL w1, g_ok, g_sz, g_badc, w_del, g_del;
        WCHAR raw[32] = {0};
        char raws[32] = "-";

        path_in(p, L"s134st.ini");
        DeleteFileW(p);
        w1 = WritePrivateProfileStructW(L"S", L"K", inb, 4, p);
        GetPrivateProfileStringW(L"S", L"K", L"", raw, 32, p);
        w2a(raw, raws, sizeof raws);

        g_ok = GetPrivateProfileStructW(L"S", L"K", outb, 4, p);
        g_sz = GetPrivateProfileStructW(L"S", L"K", outb, 3, p); /* wrong size -> FALSE */

        /* Corrupt checksum byte */
        WritePrivateProfileStringW(L"S", L"K", L"1234ABCD00", p);
        g_badc = GetPrivateProfileStructW(L"S", L"K", outb, 4, p);

        /* NULL lpStruct deletes key */
        w_del = WritePrivateProfileStructW(L"S", L"K", NULL, 4, p);
        g_del = GetPrivateProfileStructW(L"S", L"K", outb, 4, p);
        DeleteFileW(p);

        g_ret = 1; g_err = 0;
        ROW("w=%d raw=%s ok=%d:%02X%02X%02X%02X sz=%d badc=%d del=%d,%d",
            w1, raws, g_ok, outb[0], outb[1], outb[2], outb[3], g_sz, g_badc, w_del, g_del);
    }

    /* S134-WO-12: FindFirstFileExW DOS wildcard semantics (< > " ? *.) & empty/trailing slash */
    if (CASE("S134-WO-12.k32_findfirstfile_dos_wildcards_and_edges")) {
        WCHAR sub[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        int c_star_dot = 0, c_qm = 0, c_dstar = 0, c_dqm = 0;
        DWORD e_emp = 0, e_sl = 0;
        char b[2][16];

        path_in(sub, L"wdir");
        CreateDirectoryW(sub, NULL);
        _snwprintf(f1, MAX_PATH, L"%ls\\foo", sub); write_file_bytes(f1, "1", 1);
        _snwprintf(f2, MAX_PATH, L"%ls\\foo.txt", sub); write_file_bytes(f2, "2", 1);

        /* *. matches extensionless files too */
        _snwprintf(pat, MAX_PATH, L"%ls\\*.", sub);
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) c_star_dot++; } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        /* foo?? matches foo (trailing ? optional in DOS semantics!) */
        _snwprintf(pat, MAX_PATH, L"%ls\\foo??", sub);
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { c_qm++; } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        /* DOS_STAR (<) and DOS_QM (>) */
        _snwprintf(pat, MAX_PATH, L"%ls\\foo<", sub);
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) { do { c_dstar++; } while (FindNextFileW(h, &fd)); FindClose(h); }
        _snwprintf(pat, MAX_PATH, L"%ls\\foo>>", sub);
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) { do { c_dqm++; } while (FindNextFileW(h, &fd)); FindClose(h); }

        SetLastError(S134_SENT); h = FindFirstFileW(L"", &fd); e_emp = GetLastError();
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
        _snwprintf(pat, MAX_PATH, L"%ls\\", sub);
        SetLastError(S134_SENT); h = FindFirstFileW(pat, &fd); e_sl = GetLastError();
        if (h != INVALID_HANDLE_VALUE) FindClose(h);

        DeleteFileW(f1); DeleteFileW(f2); RemoveDirectoryW(sub);

        g_ret = 1; g_err = 0;
        ROW("sd=%d qm=%d ds=%d dq=%d emp=%s sl=%s",
            c_star_dot, c_qm, c_dstar, c_dqm, fe(e_emp, b[0]), fe(e_sl, b[1]));
    }

    /* S134-WO-13: GetLongPathNameW / GetShortPathNameW relative, forward slash, in-place, shortbuf */
    if (CASE("S134-WO-13.k32_long_short_path_relative_inplace_shortbuf")) {
        WCHAR oldc[MAX_PATH], sub[MAX_PATH], f[MAX_PATH], out[MAX_PATH], inpl[64];
        DWORD r_rel, r_fs, r_ip, r_sm, r_emp, e_emp = 0, r_sp, r_sps;
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", b[16];

        GetCurrentDirectoryW(MAX_PATH, oldc);
        path_in(sub, L"lpdir");
        CreateDirectoryW(sub, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\LongFileNameTest.txt", sub);
        write_file_bytes(f, "x", 1);

        SetCurrentDirectoryW(sub);
        r_rel = GetLongPathNameW(L"longfilenametest.txt", out, MAX_PATH);
        w2a(r_rel ? out : L"-", s1, sizeof s1);

        r_fs = GetLongPathNameW(L".\\..\\lpdir/longfilenametest.txt", out, MAX_PATH);
        w2a(r_fs ? out : L"-", s2, sizeof s2);

        wcscpy(inpl, L"longfilenametest.txt");
        r_ip = GetLongPathNameW(inpl, inpl, 64);
        w2a(r_ip ? inpl : L"-", s3, sizeof s3);

        r_sm = GetLongPathNameW(L"longfilenametest.txt", out, 5); /* returns required len incl NUL */
        SetLastError(S134_SENT);
        r_emp = GetLongPathNameW(L"", out, MAX_PATH);
        e_emp = GetLastError();

        r_sp  = GetShortPathNameW(L"longfilenametest.txt", out, MAX_PATH);
        r_sps = GetShortPathNameW(L"longfilenametest.txt", out, 3); /* required len incl NUL */

        SetCurrentDirectoryW(oldc);
        DeleteFileW(f); RemoveDirectoryW(sub);

        g_ret = 1; g_err = 0;
        ROW("rel=%lu:%s fs=%lu:%s ip=%lu:%s sm=%lu emp=%lu/%s sp=%d:%d",
            (unsigned long)r_rel, s1, (unsigned long)r_fs, s2, (unsigned long)r_ip, s3,
            (unsigned long)r_sm, (unsigned long)r_emp, fe(e_emp, b),
            r_sp > 0, r_sps == r_sp + 1);
    }

    /* S134-WO-14: RegGetValueW non-NUL REG_SZ auto-termination, odd-byte REG_SZ, RRF_ZEROONFAILURE, REG_MULTI_SZ */
    if (CASE("S134-WO-14.advapi_reggetvalue_nonnul_odd_zeroonfail_multisz")) {
        HKEY hk = NULL;
        LSTATUS c_rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe\\Reg14",
            0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
        LSTATUS r1 = -1, r2 = -1, r3 = -1, r4 = -1, r5 = -1, r6 = -1;
        DWORD cb1 = 0, cb2 = 0, cb3 = 0, cb4 = 0, cb5 = 0, cb6 = 0;
        WCHAR buf[32];
        BYTE odd[3] = { 'A', 0, 'B' };
        WCHAR nonnul[3] = { L'X', L'Y', L'Z' };
        WCHAR msz1[4] = { L'a', 0, L'b', 0 }; /* missing 2nd NUL */
        char s1[16] = "-", s4[16] = "-";
        int zeroed = -1;

        if (c_rc == ERROR_SUCCESS && hk) {
            RegSetValueExW(hk, L"nn", 0, REG_SZ, (const BYTE *)nonnul, 6);
            RegSetValueExW(hk, L"odd", 0, REG_SZ, odd, 3);
            RegSetValueExW(hk, L"msz", 0, REG_MULTI_SZ, (const BYTE *)msz1, 8);
            RegSetValueExW(hk, L"dw", 0, REG_DWORD, (const BYTE *)&cb1, 4);

            /* Non-NUL REG_SZ: RegGetValueW auto-appends NUL -> needs 8 bytes */
            cb1 = 0; r1 = RegGetValueW(hk, NULL, L"nn", RRF_RT_REG_SZ, NULL, NULL, &cb1);
            memset(buf, 0xCC, sizeof buf); cb2 = sizeof buf;
            r2 = RegGetValueW(hk, NULL, L"nn", RRF_RT_REG_SZ, NULL, buf, &cb2);
            if (r2 == 0) w2a(buf, s1, sizeof s1);

            /* Odd-byte REG_SZ */
            cb3 = sizeof buf;
            r3 = RegGetValueW(hk, NULL, L"odd", RRF_RT_REG_SZ, NULL, buf, &cb3);

            /* RRF_ZEROONFAILURE on type mismatch (REG_DWORD queried as REG_SZ) */
            memset(buf, 0x55, sizeof buf); cb4 = 16;
            r4 = RegGetValueW(hk, NULL, L"dw", RRF_RT_REG_SZ | RRF_ZEROONFAILURE, NULL, buf, &cb4);
            zeroed = (buf[0] == 0 && buf[7] == 0 && buf[8] == 0x5555);

            /* Single-NUL REG_MULTI_SZ auto-double-NUL */
            cb5 = 0; r5 = RegGetValueW(hk, NULL, L"msz", RRF_RT_REG_MULTI_SZ, NULL, NULL, &cb5);
            memset(buf, 0xCC, sizeof buf); cb6 = sizeof buf;
            r6 = RegGetValueW(hk, NULL, L"msz", RRF_RT_REG_MULTI_SZ, NULL, buf, &cb6);
            if (r6 == 0) w2a_n(buf, (int)(cb6 / 2), s4, sizeof s4);

            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe\\Reg14");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe");
        }

        g_ret = 1; g_err = 0;
        ROW("nn=%ld:%lu,%ld:%lu:%s odd=%ld:%lu zof=%ld:%d msz=%ld:%lu,%ld:%lu:%s",
            (long)r1, (unsigned long)cb1, (long)r2, (unsigned long)cb2, s1,
            (long)r3, (unsigned long)cb3, (long)r4, zeroed,
            (long)r5, (unsigned long)cb5, (long)r6, (unsigned long)cb6, s4);
    }

    /* S134-WO-15: RegQueryMultipleValuesW batch query, missing value, shortbuf, num=0 */
    if (CASE("S134-WO-15.advapi_reg_query_multiple_values_edges")) {
        HKEY hk = NULL;
        LSTATUS c_rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe\\Reg15",
            0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
        LSTATUS r0 = -1, r_mis = -1, r_sm = -1, r_ok = -1;
        DWORD tot0 = 64, tot_sm = 4, tot_ok = 128, v1 = 0x12345678u;
        BYTE vbuf[128] = {0};
        VALENTW vals[2];
        DWORD got_dw = 0;
        char got_s[16] = "-";

        if (c_rc == ERROR_SUCCESS && hk) {
            RegSetValueExW(hk, L"a", 0, REG_DWORD, (const BYTE *)&v1, 4);
            RegSetValueExW(hk, L"b", 0, REG_SZ, (const BYTE *)L"hi", 6);

            r0 = RegQueryMultipleValuesW(hk, NULL, 0, (LPWSTR)vbuf, &tot0);

            memset(vals, 0, sizeof vals);
            vals[0].ve_valuename = L"a";
            vals[1].ve_valuename = L"nope";
            tot_ok = sizeof vbuf;
            r_mis = RegQueryMultipleValuesW(hk, vals, 2, (LPWSTR)vbuf, &tot_ok);

            vals[1].ve_valuename = L"b";
            tot_sm = 4;
            r_sm = RegQueryMultipleValuesW(hk, vals, 2, (LPWSTR)vbuf, &tot_sm);

            tot_ok = sizeof vbuf;
            r_ok = RegQueryMultipleValuesW(hk, vals, 2, (LPWSTR)vbuf, &tot_ok);
            if (r_ok == ERROR_SUCCESS) {
                memcpy(&got_dw, (const void *)vals[0].ve_valueptr, 4);
                w2a((const WCHAR *)vals[1].ve_valueptr, got_s, sizeof got_s);
            }

            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe\\Reg15");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe");
        }

        g_ret = 1; g_err = 0;
        ROW("z0=%ld:%lu mis=%ld sm=%ld:%lu ok=%ld:%lu:%08lX:%s:%lu,%lu",
            (long)r0, (unsigned long)tot0, (long)r_mis, (long)r_sm, (unsigned long)tot_sm,
            (long)r_ok, (unsigned long)tot_ok, (unsigned long)got_dw, got_s,
            (unsigned long)vals[0].ve_type, (unsigned long)vals[1].ve_type);
    }

    /* S134-WO-16: DOS device names (NUL, NUL.txt, g_dir\NUL, \\.\NUL) CreateFileW / GetFileType / GetFileAttributesW */
    if (CASE("S134-WO-16.k32_dos_device_names_nul_variants")) {
        WCHAR p_sub[MAX_PATH];
        const WCHAR *names[4];
        char out[256] = {0};
        int pos = 0, i;

        path_in(p_sub, L"NUL");
        names[0] = L"NUL";
        names[1] = L"NUL.txt";
        names[2] = p_sub;
        names[3] = L"\\\\.\\NUL";

        for (i = 0; i < 4; i++) {
            HANDLE h;
            DWORD ft = 99, fa, e_fa = 0, e_cf = 0;
            char b1[16], b2[16];
            SetLastError(S134_SENT);
            fa = GetFileAttributesW(names[i]);
            e_fa = GetLastError();
            SetLastError(S134_SENT);
            h = CreateFileW(names[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, OPEN_EXISTING, 0, NULL);
            e_cf = GetLastError();
            if (h != INVALID_HANDLE_VALUE) {
                ft = GetFileType(h);
                CloseHandle(h);
            }
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:fa=%08lX/%s,cf=%d/%s,ft=%lu",
                i ? " " : "", i, (unsigned long)fa, fe(e_fa, b1),
                h != INVALID_HANDLE_VALUE, fe(e_cf, b2), (unsigned long)ft);
        }
        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S134-WO-17: File/Dir attributes & CreateDirectoryW / RemoveDirectoryW edge errors */
    if (CASE("S134-WO-17.k32_file_dir_attrs_create_remove_edges")) {
        WCHAR d1[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
        BOOL cd1, cd2, cd_f, cd_e, rd_ne, rd_f, rd_ok, sfa_d;
        DWORD e_cd2, e_cdf, e_cde, e_rdne, e_rdf, a_f, a_d;
        char b[5][16];

        path_in(d1, L"d17");
        path_in(f1, L"f17.txt");
        _snwprintf(f2, MAX_PATH, L"%ls\\child.txt", d1);
        write_file_bytes(f1, "a", 1);

        cd1 = CreateDirectoryW(d1, NULL);
        SetLastError(S134_SENT); cd2  = CreateDirectoryW(d1, NULL); e_cd2 = GetLastError();
        SetLastError(S134_SENT); cd_f = CreateDirectoryW(f1, NULL); e_cdf = GetLastError();
        SetLastError(S134_SENT); cd_e = CreateDirectoryW(L"", NULL); e_cde = GetLastError();

        /* FILE_ATTRIBUTE_NORMAL cleared when combined with READONLY */
        SetFileAttributesW(f1, FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY);
        a_f = GetFileAttributesW(f1) & (FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY);
        SetFileAttributesW(f1, FILE_ATTRIBUTE_NORMAL);

        /* SetFileAttributesW(dir, NORMAL) keeps DIRECTORY */
        sfa_d = SetFileAttributesW(d1, FILE_ATTRIBUTE_NORMAL);
        a_d = GetFileAttributesW(d1) & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_NORMAL);

        write_file_bytes(f2, "b", 1);
        SetLastError(S134_SENT); rd_ne = RemoveDirectoryW(d1); e_rdne = GetLastError();
        SetLastError(S134_SENT); rd_f  = RemoveDirectoryW(f1); e_rdf  = GetLastError();
        DeleteFileW(f2);
        rd_ok = RemoveDirectoryW(d1);
        DeleteFileW(f1);

        g_ret = 1; g_err = 0;
        ROW("cd=%d,%d/%s,%d/%s,%d/%s af=%lX ad=%d:%lX rd=ne:%d/%s,f:%d/%s,ok:%d",
            cd1, cd2, fe(e_cd2, b[0]), cd_f, fe(e_cdf, b[1]), cd_e, fe(e_cde, b[2]),
            (unsigned long)a_f, sfa_d, (unsigned long)a_d,
            rd_ne, fe(e_rdne, b[3]), rd_f, fe(e_rdf, b[4]), rd_ok);
    }

    /* S134-WO-18: NtCreateFile relative RootDirectory handle, FILE_OPEN_IF info, NON_DIR vs DIR_FILE */
    if (CASE("S134-WO-18.nt_create_file_relative_root_and_dispositions")) {
        typedef NTS (WINAPI *fn_ncf)(PHANDLE, ACCESS_MASK, OAttr *, Iosb *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        typedef NTS (WINAPI *fn_ncl)(HANDLE);
        fn_ncf p_ncf = (fn_ncf)GET(g_nt, "NtCreateFile");
        fn_ncl p_ncl = (fn_ncl)GET(g_nt, "NtClose");
        WCHAR sub[MAX_PATH], fn[] = L"RelTest.txt";
        HANDLE hd, hf = NULL;
        NTS s1 = -1, s2 = -1, s3 = -1, s4 = -1, s5 = -1;
        ULONG_PTR i1 = 99, i2 = 99, i3 = 99;

        path_in(sub, L"ntdir18");
        CreateDirectoryW(sub, NULL);
        hd = CreateFileW(sub, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

        if (hd != INVALID_HANDLE_VALUE && p_ncf && p_ncl) {
            UStr us = { (USHORT)(wcslen(fn) * 2), (USHORT)(wcslen(fn) * 2 + 2), fn };
            OAttr oa = { sizeof oa, hd, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
            Iosb iosb = { {0}, 0 };

            /* FILE_OPEN_IF (3) -> creates (FILE_CREATED = 2) */
            s1 = p_ncf(&hf, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 3 /* FILE_OPEN_IF */, 0x60 /* NON_DIR|SYNC */, NULL, 0);
            i1 = iosb.Information;
            if (s1 == 0 && hf) { p_ncl(hf); hf = NULL; }

            /* Second FILE_OPEN_IF with lowercase name -> opens (FILE_OPENED = 1) */
            {
                WCHAR fnl[] = L"reltest.txt";
                UStr usl = { (USHORT)(wcslen(fnl) * 2), (USHORT)(wcslen(fnl) * 2 + 2), fnl };
                oa.ObjectName = &usl;
                s2 = p_ncf(&hf, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL,
                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 3, 0x60, NULL, 0);
                i2 = iosb.Information;
                if (s2 == 0 && hf) { p_ncl(hf); hf = NULL; }

                /* FILE_OVERWRITE_IF (5) -> FILE_OVERWRITTEN = 3 */
                s3 = p_ncf(&hf, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 5, 0x60, NULL, 0);
                i3 = iosb.Information;
                if (s3 == 0 && hf) { p_ncl(hf); hf = NULL; }

                /* Open file with FILE_DIRECTORY_FILE (0x1) -> STATUS_NOT_A_DIRECTORY (0xC0000103) */
                s4 = p_ncf(&hf, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb, NULL,
                    0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x21 /* DIR|SYNC */, NULL, 0);
                if (s4 == 0 && hf) { p_ncl(hf); hf = NULL; }
            }

            /* Open dir handle with FILE_NON_DIRECTORY_FILE via empty relative name -> STATUS_FILE_IS_A_DIRECTORY (0xC00000BA) */
            {
                WCHAR emp[] = L"";
                UStr use = { 0, 2, emp };
                oa.ObjectName = &use;
                s5 = p_ncf(&hf, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL,
                    0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0x60, NULL, 0);
                if (s5 == 0 && hf) { p_ncl(hf); hf = NULL; }
            }
            CloseHandle(hd);
        }
        {
            WCHAR delp[MAX_PATH];
            _snwprintf(delp, MAX_PATH, L"%ls\\RelTest.txt", sub);
            DeleteFileW(delp);
            RemoveDirectoryW(sub);
        }

        g_ret = 1; g_err = 0;
        ROW("s1=%08lX:%llu s2=%08lX:%llu s3=%08lX:%llu s4=%08lX s5=%08lX",
            (unsigned long)s1, (unsigned long long)i1,
            (unsigned long)s2, (unsigned long long)i2,
            (unsigned long)s3, (unsigned long long)i3,
            (unsigned long)s4, (unsigned long)s5);
    }

    /* S134-WO-19: RtlDetermineDosPathNameType_U & RtlDosPathNameToNtPathName_U_WithStatus */
    if (CASE("S134-WO-19.nt_rtl_dos_path_type_and_to_nt_pathname")) {
        typedef ULONG (WINAPI *fn_dt)(LPCWSTR);
        typedef NTS   (WINAPI *fn_tn)(LPCWSTR, UStr *, LPWSTR *, PVOID);
        typedef void  (WINAPI *fn_fu)(UStr *);
        fn_dt p_dt = (fn_dt)GET(g_nt, "RtlDetermineDosPathNameType_U");
        fn_tn p_tn = (fn_tn)GET(g_nt, "RtlDosPathNameToNtPathName_U_WithStatus");
        fn_fu p_fu = (fn_fu)GET(g_nt, "RtlFreeUnicodeString");
        const WCHAR *ps[8] = {
            L"\\\\srv\\sh\\f", L"C:\\a\\b", L"C:a\\b", L"\\a\\b",
            L"a\\b", L"\\\\.\\pipe\\p", L"\\\\?\\C:\\a", L""
        };
        ULONG t[8] = {99,99,99,99,99,99,99,99};
        NTS st_abs = -1, st_dev = -1, st_emp = -1;
        char n1[32] = "-", n2[32] = "-";
        int i;

        if (p_dt) for (i = 0; i < 8; i++) t[i] = p_dt(ps[i]);
        if (p_tn && p_fu) {
            UStr u = {0, 0, NULL};
            st_abs = p_tn(L"C:\\x\\..\\y", &u, NULL, NULL);
            if (st_abs == 0 && u.Buffer) { w2a_n(u.Buffer, u.Length / 2, n1, sizeof n1); p_fu(&u); }
            st_dev = p_tn(L"\\\\.\\NUL", &u, NULL, NULL);
            if (st_dev == 0 && u.Buffer) { w2a_n(u.Buffer, u.Length / 2, n2, sizeof n2); p_fu(&u); }
            st_emp = p_tn(L"", &u, NULL, NULL);
            if (st_emp == 0 && u.Buffer) p_fu(&u);
        }

        g_ret = 1; g_err = 0;
        ROW("t=%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu nt=a:%08lX:%s,d:%08lX:%s,e:%08lX",
            (unsigned long)t[0], (unsigned long)t[1], (unsigned long)t[2], (unsigned long)t[3],
            (unsigned long)t[4], (unsigned long)t[5], (unsigned long)t[6], (unsigned long)t[7],
            (unsigned long)st_abs, n1, (unsigned long)st_dev, n2, (unsigned long)st_emp);
    }

    /* S134-WO-20: CreateEventExW/MutexExW/SemaphoreExW invalid flags, name-type collision, ReleaseSemaphore<=0 */
    if (CASE("S134-WO-20.k32_sync_ex_invalid_flags_collision_and_release")) {
        HANDLE he, hm, hs, hbad, hcol;
        DWORD e_bf = 0, e_mf = 0, e_sf = 0, e_col = 0, e_r0 = 0, e_rn = 0;
        BOOL r0 = 0, rn = 0, rok = 0;
        LONG prev = -9;
        char b[6][16];

        SetLastError(S134_SENT); hbad = CreateEventExW(NULL, NULL, 0x100, EVENT_ALL_ACCESS); e_bf = GetLastError();
        if (hbad) CloseHandle(hbad);
        SetLastError(S134_SENT); hbad = CreateMutexExW(NULL, NULL, 0x100, MUTEX_ALL_ACCESS); e_mf = GetLastError();
        if (hbad) CloseHandle(hbad);
        SetLastError(S134_SENT); hbad = CreateSemaphoreExW(NULL, 1, 2, NULL, 1, SEMAPHORE_ALL_ACCESS); e_sf = GetLastError();
        if (hbad) CloseHandle(hbad);

        he = CreateEventExW(NULL, L"Local\\S134SyncCollObj", CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        SetLastError(S134_SENT);
        hcol = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\S134SyncCollObj");
        e_col = GetLastError();
        if (hcol) CloseHandle(hcol);
        if (he) CloseHandle(he);

        hs = CreateSemaphoreExW(NULL, 0, 5, NULL, 0, SEMAPHORE_ALL_ACCESS);
        if (hs) {
            SetLastError(S134_SENT); r0 = ReleaseSemaphore(hs, 0, &prev); e_r0 = GetLastError();
            SetLastError(S134_SENT); rn = ReleaseSemaphore(hs, -1, &prev); e_rn = GetLastError();
            rok = ReleaseSemaphore(hs, 2, NULL);
            CloseHandle(hs);
        }
        hm = CreateMutexExW(NULL, NULL, CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS);
        if (hm) { ReleaseMutex(hm); CloseHandle(hm); }

        g_ret = 1; g_err = 0;
        ROW("bf=%s,%s,%s col=%d/%s rs=z:%d/%s,n:%d/%s,ok:%d",
            fe(e_bf, b[0]), fe(e_mf, b[1]), fe(e_sf, b[2]),
            hcol != NULL, fe(e_col, b[3]), r0, fe(e_r0, b[4]), rn, fe(e_rn, b[5]), rok);
    }
}

/* =========================================================================
 * Group 3: s134_shell_shlwapi (S134-WO-21..34)
 * ========================================================================= */
static void grp_s134_shell_shlwapi(int arg)
{
    (void)arg;

    /* S134-WO-21: CommandLineToArgvW empty, whitespace, triple-quotes, odd/even backslashes */
    if (CASE("S134-WO-21.shell_command_line_to_argv_weird_quoting")) {
        int c0 = -1, c1 = -1, c2 = -1, c3 = -1, c4 = -1;
        LPWSTR *v;
        int e0_nonemp = 0;
        char s1[64] = "-", s2[64] = "-", s3[64] = "-", s4[64] = "-";

        v = CommandLineToArgvW(L"", &c0);
        if (v) { e0_nonemp = (c0 == 1 && v[0] && wcslen(v[0]) > 0); LocalFree(v); }

        v = CommandLineToArgvW(L"   \t prog   \"a b\"  c", &c1);
        if (v) {
            char a0[16], a1[16], a2[16];
            w2a(c1 > 0 ? v[0] : L"", a0, sizeof a0);
            w2a(c1 > 1 ? v[1] : L"", a1, sizeof a1);
            w2a(c1 > 2 ? v[2] : L"", a2, sizeof a2);
            snprintf(s1, sizeof s1, "%s|%s|%s", a0, a1, a2);
            LocalFree(v);
        }

        v = CommandLineToArgvW(L"p \"\"\"a\"\"\" \"\"b\"\"", &c2);
        if (v) {
            char a1[16], a2[16];
            w2a(c2 > 1 ? v[1] : L"", a1, sizeof a1);
            w2a(c2 > 2 ? v[2] : L"", a2, sizeof a2);
            snprintf(s2, sizeof s2, "%s|%s", a1, a2);
            LocalFree(v);
        }

        v = CommandLineToArgvW(L"p \\\" \\\\\" \\\\\\\" \"a\\\"b\"", &c3);
        if (v) {
            char a1[16], a2[16], a3[16], a4[16];
            w2a(c3 > 1 ? v[1] : L"", a1, sizeof a1);
            w2a(c3 > 2 ? v[2] : L"", a2, sizeof a2);
            w2a(c3 > 3 ? v[3] : L"", a3, sizeof a3);
            w2a(c3 > 4 ? v[4] : L"", a4, sizeof a4);
            snprintf(s3, sizeof s3, "%s|%s|%s|%s", a1, a2, a3, a4);
            LocalFree(v);
        }

        /* First arg (program name) has special parsing: no backslash escaping! */
        v = CommandLineToArgvW(L"\"C:\\dir\\\" arg1", &c4);
        if (v) {
            char a0[24], a1[16];
            w2a(c4 > 0 ? v[0] : L"", a0, sizeof a0);
            w2a(c4 > 1 ? v[1] : L"", a1, sizeof a1);
            snprintf(s4, sizeof s4, "%s|%s", a0, a1);
            LocalFree(v);
        }

        g_ret = 1; g_err = 0;
        ROW("e0=%d:%d w=%d:%s q=%d:%s bs=%d:%s p0=%d:%s",
            c0, e0_nonemp, c1, s1, c2, s2, c3, s3, c4, s4);
    }

    /* S134-WO-22: SHCreateDirectoryExW relative, nested, already-exists, existing-file, forward-slash */
    if (CASE("S134-WO-22.shell_shcreatedirectoryex_edges")) {
        WCHAR p_nest[MAX_PATH], p_f[MAX_PATH], p_fs[MAX_PATH], p_root[MAX_PATH];
        int r_rel, r_ok, r_ex, r_file, r_fs;

        r_rel = SHCreateDirectoryExW(NULL, L"rel_dir_s134", NULL);
        path_in(p_root, L"shcd22");
        _snwprintf(p_nest, MAX_PATH, L"%ls\\a\\b\\c", p_root);
        r_ok = SHCreateDirectoryExW(NULL, p_nest, NULL);
        r_ex = SHCreateDirectoryExW(NULL, p_nest, NULL);

        path_in(p_f, L"shcd_file.txt");
        write_file_bytes(p_f, "x", 1);
        r_file = SHCreateDirectoryExW(NULL, p_f, NULL);

        _snwprintf(p_fs, MAX_PATH, L"%ls/d/e", p_root);
        r_fs = SHCreateDirectoryExW(NULL, p_fs, NULL);

        DeleteFileW(p_f);
        rmtree(p_root);

        g_ret = 1; g_err = 0;
        ROW("rel=%d ok=%d ex=%d file=%d fs=%d", r_rel, r_ok, r_ex, r_file, r_fs);
    }

    /* S134-WO-23: PathMatchSpecW & PathMatchSpecExW multi-pattern, spaces around semicolon, empty, *.* */
    if (CASE("S134-WO-23.shlwapi_path_match_spec_ex_multi_spaces")) {
        typedef HRESULT (WINAPI *fn_pmse)(LPCWSTR, LPCWSTR, DWORD);
        HMODULE hshl = GetModuleHandleW(L"shlwapi.dll");
        fn_pmse p_ex = hshl ? (fn_pmse)GET(hshl, "PathMatchSpecExW") : NULL;
        BOOL m1 = PathMatchSpecW(L"README", L"*.*");
        BOOL m2 = PathMatchSpecW(L"foo.LOG", L"*.txt;*.log");
        BOOL m3 = PathMatchSpecW(L"foo.log", L"*.txt; *.log"); /* space after ; */
        BOOL m4 = PathMatchSpecW(L"foo.txt", L"");
        BOOL m5 = PathMatchSpecW(L"ab", L"ab?");
        HRESULT h1 = -1, h2 = -1, h3 = -1, h4 = -1;

        if (p_ex) {
            h1 = p_ex(L"foo.log", L"*.txt; *.log", 1 /* PMSF_MULTIPLE */);
            h2 = p_ex(L"foo.log", L"*.txt; *.log", 1 | 0x00100000u /* PMSF_DONT_STRIP_SPACES */);
            h3 = p_ex(L"foo.log", L"*.txt;*.log", 0 /* PMSF_NORMAL */);
            h4 = p_ex(L"README", L"*.*", 0);
        }

        g_ret = 1; g_err = 0;
        ROW("w=%d,%d,%d,%d,%d ex=%08lX,%08lX,%08lX,%08lX",
            m1, m2, m3, m4, m5,
            (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4);
    }

    /* S134-WO-24: UrlCanonicalizeW / UrlCombineW / UrlGetPartW / UrlApplySchemeW */
    if (CASE("S134-WO-24.shlwapi_url_canon_combine_getpart_applyscheme")) {
        WCHAR buf[128];
        DWORD cch;
        HRESULT h1, h2, h3, h4, h5, h6, h7;
        char s1[48] = "-", s2[48] = "-", s3[32] = "-", s4[32] = "-", s5[32] = "-", s6[48] = "-", s7[48] = "-";

        cch = 128; h1 = UrlCanonicalizeW(L"http://host/a/b/../c/./d?x=1#f", buf, &cch, 0); w2a(buf, s1, sizeof s1);
        cch = 128; h2 = UrlCombineW(L"http://host:8080/a/b/c", L"../d?q=2", buf, &cch, 0); w2a(buf, s2, sizeof s2);
        cch = 128; h3 = UrlGetPartW(L"http://usr:pw@myhost:8080/p?k=v", buf, &cch, URL_PART_HOSTNAME, 0); w2a(buf, s3, sizeof s3);
        cch = 128; h4 = UrlGetPartW(L"http://usr:pw@myhost:8080/p?k=v", buf, &cch, URL_PART_PORT, 0); w2a(buf, s4, sizeof s4);
        cch = 128; h5 = UrlGetPartW(L"http://usr:pw@myhost:8080/p?k=v", buf, &cch, URL_PART_QUERY, 0); w2a(buf, s5, sizeof s5);
        cch = 128; h6 = UrlApplySchemeW(L"www.example.com/a", buf, &cch, URL_APPLY_GUESSSCHEME | URL_APPLY_DEFAULT); w2a(buf, s6, sizeof s6);
        cch = 128; h7 = UrlApplySchemeW(L"C:\\dir\\file.txt", buf, &cch, URL_APPLY_GUESSFILE | URL_APPLY_DEFAULT); w2a(buf, s7, sizeof s7);

        g_ret = 1; g_err = 0;
        ROW("cn=%08lX:%s cb=%08lX:%s pt=%08lX:%s,%08lX:%s,%08lX:%s ap=%08lX:%s,%08lX:%s",
            (unsigned long)h1, s1, (unsigned long)h2, s2,
            (unsigned long)h3, s3, (unsigned long)h4, s4, (unsigned long)h5, s5,
            (unsigned long)h6, s6, (unsigned long)h7, s7);
    }

    /* S134-WO-25: StrFormatByteSizeW/Ex & StrCmpLogicalW leading zeros, 20-digit ints, mixed case */
    if (CASE("S134-WO-25.shlwapi_byte_size_ex_and_logical_cmp_leading_zeros")) {
        typedef HRESULT (WINAPI *fn_sfbse)(ULONGLONG, DWORD, LPWSTR, UINT);
        HMODULE hshl = GetModuleHandleW(L"shlwapi.dll");
        fn_sfbse p_ex = hshl ? (fn_sfbse)GET(hshl, "StrFormatByteSizeEx") : NULL;
        WCHAR b1[32] = {0}, b2[32] = {0}, b3[32] = {0}, b4[32] = {0};
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-";
        HRESULT h_rd = -1, h_tr = -1;
        int c1, c2, c3, c4, c5, c6;

        StrFormatByteSizeW(0, b1, 32); w2a(b1, s1, sizeof s1);
        StrFormatByteSizeW(1023, b2, 32); w2a(b2, s2, sizeof s2);
        if (p_ex) {
            h_rd = p_ex(1599, 1 /* ROUND_TO_NEAREST */, b3, 32); w2a(b3, s3, sizeof s3);
            h_tr = p_ex(1599, 2 /* TRUNCATE */, b4, 32); w2a(b4, s4, sizeof s4);
        }
        c1 = StrCmpLogicalW(L"01", L"1");
        c2 = StrCmpLogicalW(L"001", L"01");
        c3 = StrCmpLogicalW(L"a02", L"a2");
        c4 = StrCmpLogicalW(L"a2", L"a10");
        c5 = StrCmpLogicalW(L"A2", L"a10");
        c6 = StrCmpLogicalW(L"f99999999999999999999", L"f100000000000000000000");

        g_ret = 1; g_err = 0;
        ROW("sz=%s|%s ex=%08lX:%s,%08lX:%s cmp=%d,%d,%d,%d,%d,%d",
            s1, s2, (unsigned long)h_rd, s3, (unsigned long)h_tr, s4,
            c1, c2, c3, c4, c5, c6);
    }

    /* S134-WO-26: AssocQueryStringW missing ext, ASSOCF_NOTRUNCATE shortbuf, NULL pszOut, unknown ASSOCSTR */
    if (CASE("S134-WO-26.shlwapi_assoc_query_string_edges")) {
        WCHAR buf[128] = {0};
        DWORD cch1 = 0, cch2 = 2, cch3 = 128, cch4 = 128;
        HRESULT h1, h2, h3, h4;

        h1 = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".txt", L"open", NULL, &cch1);
        h2 = AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, L".txt", L"open", buf, &cch2);
        h3 = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s134_nosuch_ext_xyz", NULL, buf, &cch3);
        h4 = AssocQueryStringW(0, (ASSOCSTR)999, L".txt", NULL, buf, &cch4);

        g_ret = 1; g_err = 0;
        ROW("q0=%08lX:%d sm=%08lX:%d mis=%08lX bad=%08lX",
            (unsigned long)h1, cch1 > 0, (unsigned long)h2, cch2 == cch1,
            (unsigned long)h3, (unsigned long)h4);
    }

    /* S134-WO-27: SHSetValueW / SHGetValueW / SHDeleteEmptyKeyW / SHDeleteKeyW / SHCopyKeyW */
    if (CASE("S134-WO-27.shlwapi_sh_reg_helpers_delete_empty_copy")) {
        const WCHAR *base = L"Software\\TitaniaS134Probe\\ShReg27";
        const WCHAR *sub  = L"Software\\TitaniaS134Probe\\ShReg27\\Child";
        const WCHAR *dst  = L"Software\\TitaniaS134Probe\\ShReg27Copy";
        DWORD r_set, r_get, r_de1, r_de2, r_cp, r_gc, r_dk;
        DWORD ty = 0, cb = 64;
        WCHAR buf[32] = {0};
        char s1[32] = "-", s2[32] = "-";

        SHDeleteKeyW(HKEY_CURRENT_USER, base);
        SHDeleteKeyW(HKEY_CURRENT_USER, dst);

        r_set = SHSetValueW(HKEY_CURRENT_USER, sub, L"v", REG_SZ, L"hello", 12);
        cb = sizeof buf;
        r_get = SHGetValueW(HKEY_CURRENT_USER, sub, L"v", &ty, buf, &cb);
        w2a(buf, s1, sizeof s1);

        /* SHDeleteEmptyKeyW fails when key has subkeys */
        r_de1 = SHDeleteEmptyKeyW(HKEY_CURRENT_USER, base);
        /* SHCopyKeyW */
        {
            HKEY hk_src = NULL, hk_dst = NULL;
            RegOpenKeyExW(HKEY_CURRENT_USER, base, 0, KEY_READ, &hk_src);
            RegCreateKeyExW(HKEY_CURRENT_USER, dst, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_dst, NULL);
            r_cp = (hk_src && hk_dst) ? SHCopyKeyW(hk_src, NULL, hk_dst, 0) : 999;
            if (hk_src) RegCloseKey(hk_src);
            if (hk_dst) RegCloseKey(hk_dst);
        }
        cb = sizeof buf; memset(buf, 0, sizeof buf);
        r_gc = SHGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe\\ShReg27Copy\\Child", L"v", &ty, buf, &cb);
        w2a(buf, s2, sizeof s2);

        /* SHDeleteEmptyKeyW on key with value (no subkeys!) -> succeeds on Windows! */
        r_de2 = SHDeleteEmptyKeyW(HKEY_CURRENT_USER, sub);
        r_dk  = SHDeleteKeyW(HKEY_CURRENT_USER, base);
        SHDeleteKeyW(HKEY_CURRENT_USER, dst);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaS134Probe");

        g_ret = 1; g_err = 0;
        ROW("set=%lu get=%lu:%lu:%s de1=%lu de2=%lu cp=%lu gc=%lu:%s dk=%lu",
            (unsigned long)r_set, (unsigned long)r_get, (unsigned long)ty, s1,
            (unsigned long)r_de1, (unsigned long)r_de2, (unsigned long)r_cp,
            (unsigned long)r_gc, s2, (unsigned long)r_dk);
    }

    /* S134-WO-28: StrToIntExW / StrToInt64ExW / StrRChrW / StrRStrIW / StrRetToBufW */
    if (CASE("S134-WO-28.shlwapi_strtointex_strrchr_strrettobuf")) {
        int v1 = -9, v2 = -9, v3 = -9, v4 = -9;
        LONGLONG v64 = -9;
        BOOL b1 = StrToIntExW(L"  +42", STIF_DEFAULT, &v1);
        BOOL b2 = StrToIntExW(L"0x1A", STIF_SUPPORT_HEX, &v2);
        BOOL b3 = StrToIntExW(L"-0x10", STIF_SUPPORT_HEX, &v3);
        BOOL b4 = StrToIntExW(L"", STIF_DEFAULT, &v4);
        BOOL b64 = StrToInt64ExW(L"0x100000001", STIF_SUPPORT_HEX, &v64);
        LPCWSTR rc = StrRChrW(L"ababa", NULL, L'b');
        LPCWSTR rs = StrRStrIW(L"AbCdAbEf", NULL, L"ab");
        STRRET sr;
        WCHAR sbuf[16] = {0};
        char sr_s[16] = "-";
        HRESULT hsr;

        memset(&sr, 0, sizeof sr);
        sr.uType = STRRET_CSTR;
        strcpy(sr.cStr, "hello");
        hsr = StrRetToBufW(&sr, NULL, sbuf, 16);
        w2a(sbuf, sr_s, sizeof sr_s);

        g_ret = 1; g_err = 0;
        ROW("i=%d:%d,%d:%d,%d:%d,%d:%d i64=%d:%llX rc=%d rs=%d sr=%08lX:%s",
            b1, v1, b2, v2, b3, v3, b4, v4, b64, (unsigned long long)v64,
            rc ? (int)(rc - L"ababa") : -1, rs ? (int)(rs - L"AbCdAbEf") : -1,
            (unsigned long)hsr, sr_s);
    }

    /* S134-WO-29: PathCreateFromUrlW / UrlCreateFromPathW / UrlIsW / PathIsURLW */
    if (CASE("S134-WO-29.shlwapi_path_url_conversion_and_urlis")) {
        WCHAR buf[128];
        DWORD cch;
        HRESULT h1, h2, h3, h4;
        char s1[48] = "-", s2[48] = "-", s3[48] = "-";
        BOOL u1, u2, u3, pu1, pu2;

        cch = 128; h1 = PathCreateFromUrlW(L"file:///C:/foo%20bar/a.txt", buf, &cch, 0); w2a(buf, s1, sizeof s1);
        cch = 128; h2 = UrlCreateFromPathW(L"C:\\foo bar\\a.txt", buf, &cch, 0); w2a(buf, s2, sizeof s2);
        cch = 128; h3 = PathCreateFromUrlW(L"file://srv/sh/f.txt", buf, &cch, 0); w2a(buf, s3, sizeof s3);
        cch = 4;   h4 = PathCreateFromUrlW(L"file:///C:/longpath.txt", buf, &cch, 0);

        u1 = UrlIsW(L"file:///C:/a", URLIS_FILEURL);
        u2 = UrlIsW(L"mailto:a@b", URLIS_OPAQUE);
        u3 = UrlIsW(L"http://a/b", URLIS_URL);
        pu1 = PathIsURLW(L"http://a/b");
        pu2 = PathIsURLW(L"C:\\a\\b");

        g_ret = 1; g_err = 0;
        ROW("p=%08lX:%s u=%08lX:%s unc=%08lX:%s sm=%08lX:%lu is=%d,%d,%d,%d,%d",
            (unsigned long)h1, s1, (unsigned long)h2, s2, (unsigned long)h3, s3,
            (unsigned long)h4, (unsigned long)cch, u1, u2, u3, pu1, pu2);
    }

    /* S134-WO-30: SHFileOperationW copy, rename, delete, missing-source */
    if (CASE("S134-WO-30.shell_shfileoperation_copy_move_delete_missing")) {
        WCHAR src[MAX_PATH + 2] = {0}, dst[MAX_PATH + 2] = {0}, mis[MAX_PATH + 2] = {0};
        SHFILEOPSTRUCTW op;
        int r_cp, r_dl, r_ms;
        BOOL ex_dst = 0, ex_after = 0;

        path_in(src, L"shfo_src.txt");
        path_in(dst, L"shfo_dst.txt");
        path_in(mis, L"shfo_nosuch.txt");
        write_file_bytes(src, "abc", 3);
        DeleteFileW(dst);

        memset(&op, 0, sizeof op);
        op.wFunc = FO_COPY; op.pFrom = src; op.pTo = dst;
        op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        r_cp = SHFileOperationW(&op);
        ex_dst = (GetFileAttributesW(dst) != INVALID_FILE_ATTRIBUTES);

        memset(&op, 0, sizeof op);
        op.wFunc = FO_DELETE; op.pFrom = dst;
        op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        r_dl = SHFileOperationW(&op);
        ex_after = (GetFileAttributesW(dst) != INVALID_FILE_ATTRIBUTES);

        memset(&op, 0, sizeof op);
        op.wFunc = FO_COPY; op.pFrom = mis; op.pTo = dst;
        op.fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
        r_ms = SHFileOperationW(&op);

        DeleteFileW(src);
        DeleteFileW(dst);

        g_ret = 1; g_err = 0;
        ROW("cp=%d:%d dl=%d:%d ms=%d", r_cp, ex_dst, r_dl, ex_after, r_ms);
    }

    /* S134-WO-31: SHGetKnownFolderPath & SHGetFolderPathW valid/invalid + PIDL ILFindLastID/ILRemoveLastID */
    if (CASE("S134-WO-31.shell_known_folder_and_pidl_ops")) {
        typedef HRESULT (WINAPI *fn_gkf)(const GUID *, DWORD, HANDLE, PWSTR *);
        static const GUID fid_sys = { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } };
        static const GUID fid_bad = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
        HMODULE hsh = GetModuleHandleW(L"shell32.dll");
        fn_gkf p_gkf = hsh ? (fn_gkf)GET(hsh, "SHGetKnownFolderPath") : NULL;
        PWSTR p1 = NULL, p2 = NULL;
        WCHAR fp[MAX_PATH] = {0};
        HRESULT h_sys = -1, h_bad = -1, h_cs_ok = -1, h_cs_bad = -1;
        int sys_ok = 0, pidl_ok = 0;
        BOOL rem1 = -1, rem0 = -1;

        if (p_gkf) {
            h_sys = p_gkf(&fid_sys, 0, NULL, &p1);
            if (p1) { sys_ok = (wcslen(p1) > 3); CoTaskMemFree(p1); }
            h_bad = p_gkf(&fid_bad, 0, NULL, &p2);
            if (p2) CoTaskMemFree(p2);
        }
        h_cs_ok  = SHGetFolderPathW(NULL, CSIDL_SYSTEM, NULL, 0, fp);
        h_cs_bad = SHGetFolderPathW(NULL, 0x7FFF, NULL, 0, fp);

        {
            PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(L"C:\\Windows");
            if (pidl) {
                PUITEMID_CHILD last = ILFindLastID(pidl);
                pidl_ok = (last != NULL && last->mkid.cb > 0);
                rem1 = ILRemoveLastID(pidl);
                /* Drain to empty root */
                while (ILRemoveLastID(pidl)) {}
                rem0 = ILRemoveLastID(pidl);
                ILFree(pidl);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("kf=%08lX:%d,%08lX fp=%08lX,%08lX pidl=%d,%d,%d",
            (unsigned long)h_sys, sys_ok, (unsigned long)h_bad,
            (unsigned long)h_cs_ok, (unsigned long)h_cs_bad, pidl_ok, rem1, rem0);
    }

    /* S134-WO-32: PathFindExtensionW / PathFindFileNameW / PathRemoveBlanksW / PathCompactPathExW */
    if (CASE("S134-WO-32.shlwapi_path_ext_filename_blanks_compact")) {
        WCHAR b1[32], b2[32], b3[32], b4[32];
        LPCWSTR e1 = PathFindExtensionW(L"C:\\a.b\\file");
        LPCWSTR e2 = PathFindExtensionW(L"C:\\dir\\.gitignore");
        LPCWSTR e3 = PathFindExtensionW(L"a.tar.gz");
        LPCWSTR fn = PathFindFileNameW(L"C:\\dir\\sub\\");
        BOOL c1, c2, c3, c4;
        char s1[32], s2[32], s3[32], s4[32], s5[32], se1[16], se2[16], se3[16], sfn[16];

        w2a(e1, se1, sizeof se1); w2a(e2, se2, sizeof se2); w2a(e3, se3, sizeof se3); w2a(fn, sfn, sizeof sfn);
        wcscpy(b1, L"   hi there   ");
        PathRemoveBlanksW(b1); w2a(b1, s1, sizeof s1);

        memset(b2, 0, sizeof b2); c1 = PathCompactPathExW(b2, L"C:\\alpha\\beta\\gamma\\file.txt", 16, 0); w2a(b2, s2, sizeof s2);
        memset(b3, 0, sizeof b3); c2 = PathCompactPathExW(b3, L"C:\\alpha\\beta\\gamma\\file.txt", 8, 0);  w2a(b3, s3, sizeof s3);
        memset(b4, 0, sizeof b4); c3 = PathCompactPathExW(b4, L"C:\\alpha\\beta\\gamma\\file.txt", 4, 0);  w2a(b4, s4, sizeof s4);
        memset(b1, 0, sizeof b1); c4 = PathCompactPathExW(b1, L"C:\\alpha\\beta\\gamma\\file.txt", 1, 0);  w2a(b1, s5, sizeof s5);

        g_ret = 1; g_err = 0;
        ROW("ext=[%s],[%s],[%s] fn=[%s] bl=[%s] cp=%d:%s,%d:%s,%d:%s,%d:%s",
            se1, se2, se3, sfn, s1, c1, s2, c2, s3, c3, s4, c4, s5);
    }

    /* S134-WO-33: SHCreateMemStream EOF S_FALSE, negative Seek, SetSize grow zero-fill, Clone */
    if (CASE("S134-WO-33.shlwapi_memstream_eof_neg_seek_setsize_clone")) {
        typedef IStream *(WINAPI *fn_cms)(const BYTE *, UINT);
        HMODULE hshl = GetModuleHandleW(L"shlwapi.dll");
        fn_cms p_cms = hshl ? (fn_cms)GET(hshl, "SHCreateMemStream") : NULL;
        IStream *st = NULL, *cl = NULL;
        HRESULT hr_r1 = -1, hr_r2 = -1, hr_sn = -1, hr_ss = -1, hr_cl = -1, hr_cr = -1;
        ULONG cb1 = 99, cb2 = 99, cbc = 99;
        BYTE d1[8] = {0}, d2[8] = {0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA};
        LARGE_INTEGER mv; ULARGE_INTEGER pos = {0}, nsz;

        if (p_cms) {
            BYTE init[4] = { 'A', 'B', 'C', 'D' };
            st = p_cms(init, 4);
            if (st) {
                hr_r1 = st->lpVtbl->Read(st, d1, 8, &cb1); /* partial read at EOF */
                hr_r2 = st->lpVtbl->Read(st, d1, 4, &cb2); /* 0 bytes at EOF */
                mv.QuadPart = -10;
                hr_sn = st->lpVtbl->Seek(st, mv, STREAM_SEEK_SET, &pos);
                nsz.QuadPart = 8;
                hr_ss = st->lpVtbl->SetSize(st, nsz);
                hr_cl = st->lpVtbl->Clone(st, &cl);
                if (cl) {
                    mv.QuadPart = 0;
                    cl->lpVtbl->Seek(cl, mv, STREAM_SEEK_SET, NULL);
                    hr_cr = cl->lpVtbl->Read(cl, d2, 8, &cbc);
                    cl->lpVtbl->Release(cl);
                }
                st->lpVtbl->Release(st);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("r1=%08lX:%lu r2=%08lX:%lu sn=%08lX ss=%08lX cl=%08lX cr=%08lX:%lu:%02X%02X",
            (unsigned long)hr_r1, (unsigned long)cb1, (unsigned long)hr_r2, (unsigned long)cb2,
            (unsigned long)hr_sn, (unsigned long)hr_ss, (unsigned long)hr_cl, (unsigned long)hr_cr,
            (unsigned long)cbc, d2[3], d2[4]);
    }

    /* S134-WO-34: PathUndecorateW / PathCommonPrefixW / PathAddExtensionW / PathRenameExtensionW */
    if (CASE("S134-WO-34.shlwapi_path_undecorate_common_prefix_add_ext")) {
        WCHAR b1[32], b2[32], b3[32], b4[32], out[32];
        int cp1, cp2, cp3;
        BOOL ae1, ae2, re1;
        char s1[32], s2[32], s3[32], s4[32], s5[32], s6[32];

        wcscpy(b1, L"C:\\dir\\foo[12].txt"); PathUndecorateW(b1); w2a(b1, s1, sizeof s1);
        wcscpy(b2, L"C:\\dir\\foo[ab].txt"); PathUndecorateW(b2); w2a(b2, s2, sizeof s2);

        memset(out, 0, sizeof out); cp1 = PathCommonPrefixW(L"C:\\a\\b\\c", L"C:\\a\\b\\d", out); w2a(out, s3, sizeof s3);
        memset(out, 0, sizeof out); cp2 = PathCommonPrefixW(L"C:\\ab\\c", L"C:\\ac\\d", out);   w2a(out, s4, sizeof s4);
        memset(out, 0, sizeof out); cp3 = PathCommonPrefixW(L"C:\\a", L"D:\\a", out);

        wcscpy(b3, L"C:\\file");     ae1 = PathAddExtensionW(b3, L".txt"); w2a(b3, s5, sizeof s5);
        ae2 = PathAddExtensionW(b3, L".log"); /* already has ext -> FALSE */
        wcscpy(b4, L"C:\\file.txt"); re1 = PathRenameExtensionW(b4, L".md"); w2a(b4, s6, sizeof s6);

        g_ret = 1; g_err = 0;
        ROW("und=%s|%s cp=%d:%s,%d:%s,%d ae=%d:%s,%d re=%d:%s",
            s1, s2, cp1, s3, cp2, s4, cp3, ae1, s5, ae2, re1, s6);
    }
}

/* =========================================================================
 * Group 4: s134_ui_gdi (S134-WO-35..54)
 * ========================================================================= */
static int CALLBACK s134_lv_cmp(LPARAM l1, LPARAM l2, LPARAM ctx)
{
    (void)ctx;
    return (l1 < l2) ? -1 : (l1 > l2 ? 1 : 0);
}

static BOOL CALLBACK s134_enum_stop(HWND hwnd, LPARAM lp)
{
    int *cnt = (int *)lp;
    (void)hwnd;
    (*cnt)++;
    return FALSE;
}

static void grp_s134_ui_gdi(int arg)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    HWND hpar;
    HINSTANCE hinst = GetModuleHandleW(NULL);
    (void)arg;

    InitCommonControlsEx(&icc);
    s134_reg_class(L"S134UIHost");
    hpar = CreateWindowExW(0, L"S134UIHost", L"S134Parent", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, hinst, NULL);

    /* S134-WO-35: DrawTextExW DT_CALCRECT|DT_WORDBREAK, DT_MODIFYSTRING|DT_END_ELLIPSIS, DT_NOPREFIX, uiLengthDrawn */
    if (CASE("S134-WO-35.u32_drawtextex_ellipsis_modify_wordbreak_params")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 200, 100);
        HGDIOBJ old = SelectObject(hdc, hbm);
        WCHAR mbuf[64] = L"VeryLongFileNameForEllipsisTest.txt";
        WCHAR pbuf[64] = L"C:\\alpha\\beta\\gamma\\delta\\file.txt";
        RECT r1 = { 0, 0, 40, 0 }, r2 = { 0, 0, 40, 20 }, r3 = { 0, 0, 60, 20 }, r4 = { 0, 0, 200, 50 };
        DRAWTEXTPARAMS dtp;
        int h_wb, h_el, h_pl, h_np;
        char se[64] = "-", sp[64] = "-";

        h_wb = DrawTextW(hdc, L"one two three four five", -1, &r1, DT_CALCRECT | DT_WORDBREAK);
        h_el = DrawTextW(hdc, mbuf, -1, &r2, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING);
        w2a(mbuf, se, sizeof se);
        h_pl = DrawTextW(hdc, pbuf, -1, &r3, DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_MODIFYSTRING);
        w2a(pbuf, sp, sizeof sp);

        memset(&dtp, 0, sizeof dtp);
        dtp.cbSize = sizeof dtp;
        h_np = DrawTextExW(hdc, L"&Hello\tWorld", -1, &r4, DT_CALCRECT | DT_SINGLELINE | DT_EXPANDTABS | DT_NOPREFIX, &dtp);

        SelectObject(hdc, old); DeleteObject(hbm); DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("wb=%d:%d el=%d:%d pl=%d:%d np=%d:ld=%u",
            h_wb > 0, r1.bottom > h_el && r1.bottom > 16,
            h_el > 0, strstr(se, "...") != NULL,
            h_pl > 0, strstr(sp, "...") != NULL,
            h_np > 0, dtp.uiLengthDrawn);
    }

    /* S134-WO-36: GetTextExtentExPointW fit/dx/nMaxExtent=0/NULL-out & ExtTextOutW cbCount=0 */
    if (CASE("S134-WO-36.gdi_gettextextentexpoint_fit_dx_and_exttextout")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 200, 50);
        HGDIOBJ old = SelectObject(hdc, hbm);
        SIZE sz1 = {0}, sz2 = {0}, sz3 = {0};
        INT fit1 = -1, fit2 = -1, dx[16] = {0};
        BOOL b1, b2, b3, b4, mono = 1;
        RECT clip = { 0, 0, 50, 20 };
        int i;

        b1 = GetTextExtentExPointW(hdc, L"HelloWorld", 10, 0, &fit1, dx, &sz1);
        b2 = GetTextExtentExPointW(hdc, L"HelloWorld", 10, 10000, &fit2, dx, &sz2);
        for (i = 1; i < 10; i++) if (dx[i] < dx[i - 1]) mono = 0;
        b3 = GetTextExtentExPointW(hdc, L"HelloWorld", 0, 100, NULL, NULL, &sz3);
        b4 = ExtTextOutW(hdc, 0, 0, ETO_OPAQUE | ETO_CLIPPED, &clip, L"", 0, NULL);

        SelectObject(hdc, old); DeleteObject(hbm); DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("z=%d:f=%d,s=%d full=%d:f=%d,m=%d,eq=%d c0=%d:%ld,%d eto=%d",
            b1, fit1, sz1.cx > 0, b2, fit2, mono, dx[9] == sz2.cx,
            b3, sz3.cx, sz3.cy > 0, b4);
    }

    /* S134-WO-37: SysHeader32 insert, count, get/set item, order array, layout, delete */
    if (CASE("S134-WO-37.comctl_sysheader32_items_order_layout_delete")) {
        HWND hh = hpar ? CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD | HDS_BUTTONS, 0, 0, 300, 24, hpar, (HMENU)301, hinst, NULL) : NULL;
        LRESULT i0 = -9, i1 = -9, cnt1 = -9, o2i = -9, d_oob = -9, d_ok = -9, cnt2 = -9;
        BOOL go_ok = 0, so_ok = 0, gi_ok = 0, lay_ok = 0;
        int ord[2] = { 1, 0 }, got[2] = { -1, -1 };
        WCHAR txt[32] = {0};
        char ts[32] = "-";

        if (hh) {
            HDITEMW hi;
            memset(&hi, 0, sizeof hi);
            hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT;
            hi.pszText = L"ColA"; hi.cxy = 80; hi.fmt = HDF_LEFT | HDF_STRING;
            i0 = SendMessageW(hh, HDM_INSERTITEMW, 0, (LPARAM)&hi);
            hi.pszText = L"ColB"; hi.cxy = 120;
            i1 = SendMessageW(hh, HDM_INSERTITEMW, 1, (LPARAM)&hi);
            cnt1 = SendMessageW(hh, HDM_GETITEMCOUNT, 0, 0);

            so_ok = (BOOL)SendMessageW(hh, HDM_SETORDERARRAY, 2, (LPARAM)ord);
            go_ok = (BOOL)SendMessageW(hh, HDM_GETORDERARRAY, 2, (LPARAM)got);
            o2i   = SendMessageW(hh, HDM_ORDERTOINDEX, 0, 0);

            memset(&hi, 0, sizeof hi);
            hi.mask = HDI_TEXT | HDI_WIDTH; hi.pszText = txt; hi.cchTextMax = 32;
            gi_ok = (BOOL)SendMessageW(hh, HDM_GETITEMW, 1, (LPARAM)&hi);
            w2a(txt, ts, sizeof ts);

            {
                RECT rc = { 0, 0, 300, 200 };
                WINDOWPOS wp;
                HDLAYOUT hdl = { &rc, &wp };
                memset(&wp, 0, sizeof wp);
                lay_ok = (BOOL)SendMessageW(hh, HDM_LAYOUT, 0, (LPARAM)&hdl);
            }
            d_oob = SendMessageW(hh, HDM_DELETEITEM, 99, 0);
            d_ok  = SendMessageW(hh, HDM_DELETEITEM, 0, 0);
            cnt2  = SendMessageW(hh, HDM_GETITEMCOUNT, 0, 0);
            DestroyWindow(hh);
        }

        g_ret = 1; g_err = 0;
        ROW("ins=%ld,%ld cnt=%ld ord=%d,%d:%d,%d:%ld gi=%d:%s lay=%d del=%ld,%ld:%ld",
            (long)i0, (long)i1, (long)cnt1, so_ok, go_ok, got[0], got[1], (long)o2i,
            gi_ok, ts, lay_ok, (long)d_oob, (long)d_ok, (long)cnt2);
    }

    /* S134-WO-38: msctls_statusbar32 parts, text, simple mode, getrect OOB */
    if (CASE("S134-WO-38.comctl_statusbar32_parts_text_simple_rect")) {
        HWND hs = hpar ? CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD, 0, 0, 300, 24, hpar, (HMENU)302, hinst, NULL) : NULL;
        int parts[3] = { 80, 180, -1 }, gp[4] = {0};
        LRESULT sp_ok = -9, sp_bad = -9, gp_n = -9, st1 = -9, gl1 = -9, gt1 = -9, simp1 = -9, is1 = -9, is0 = -9;
        BOOL gr_ok = 0, gr_oob = 0;
        WCHAR buf[32] = {0};
        char ts[32] = "-";
        RECT rc = {0};

        if (hs) {
            sp_bad = SendMessageW(hs, SB_SETPARTS, 257, (LPARAM)parts);
            sp_ok  = SendMessageW(hs, SB_SETPARTS, 3, (LPARAM)parts);
            gp_n   = SendMessageW(hs, SB_GETPARTS, 4, (LPARAM)gp);
            st1    = SendMessageW(hs, SB_SETTEXTW, 1 | SBT_POPOUT, (LPARAM)L"Ready");
            gl1    = SendMessageW(hs, SB_GETTEXTLENGTHW, 1, 0);
            gt1    = SendMessageW(hs, SB_GETTEXTW, 1, (LPARAM)buf);
            w2a(buf, ts, sizeof ts);
            simp1  = SendMessageW(hs, SB_SIMPLE, TRUE, 0);
            is1    = SendMessageW(hs, SB_ISSIMPLE, 0, 0);
            SendMessageW(hs, SB_SIMPLE, FALSE, 0);
            is0    = SendMessageW(hs, SB_ISSIMPLE, 0, 0);
            gr_ok  = (BOOL)SendMessageW(hs, SB_GETRECT, 1, (LPARAM)&rc);
            gr_oob = (BOOL)SendMessageW(hs, SB_GETRECT, 9, (LPARAM)&rc);
            DestroyWindow(hs);
        }

        g_ret = 1; g_err = 0;
        ROW("sp=%ld,%ld gp=%ld:%d,%d,%d st=%ld gl=%08lX gt=%08lX:%s sm=%ld:%ld,%ld gr=%d,%d",
            (long)sp_bad, (long)sp_ok, (long)gp_n, gp[0], gp[1], gp[2],
            (long)st1, (unsigned long)gl1, (unsigned long)gt1, ts,
            (long)simp1, (long)is1, (long)is0, gr_ok, gr_oob);
    }

    /* S134-WO-39: msctls_progress32 range32, clamp, deltapos, stepit wrap, state */
    if (CASE("S134-WO-39.comctl_progress32_range_clamp_step_state")) {
        HWND hp = hpar ? CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD, 0, 0, 200, 20, hpar, (HMENU)303, hinst, NULL) : NULL;
        PBRANGE rng = { -1, -1 };
        LRESULT p1 = -9, p2 = -9, p3 = -9, p4 = -9, s1 = -9, s2 = -9, st0 = -9, st1 = -9;

        if (hp) {
            SendMessageW(hp, PBM_SETRANGE32, 10, 50);
            SendMessageW(hp, PBM_GETRANGE, TRUE, (LPARAM)&rng);
            SendMessageW(hp, PBM_SETPOS, 100, 0); /* clamps to 50 */
            p1 = SendMessageW(hp, PBM_GETPOS, 0, 0);
            SendMessageW(hp, PBM_SETPOS, 2, 0);   /* clamps to 10 */
            p2 = SendMessageW(hp, PBM_GETPOS, 0, 0);
            SendMessageW(hp, PBM_DELTAPOS, 35, 0); /* 10 + 35 = 45 */
            p3 = SendMessageW(hp, PBM_GETPOS, 0, 0);
            SendMessageW(hp, PBM_SETSTEP, 10, 0);
            s1 = SendMessageW(hp, PBM_STEPIT, 0, 0); /* 45+10 > 50 -> wraps! */
            p4 = SendMessageW(hp, PBM_GETPOS, 0, 0);
            s2 = SendMessageW(hp, PBM_STEPIT, 0, 0);
            st0 = SendMessageW(hp, PBM_GETSTATE, 0, 0);
            SendMessageW(hp, PBM_SETSTATE, 2 /* PBST_ERROR */, 0);
            st1 = SendMessageW(hp, PBM_GETSTATE, 0, 0);
            DestroyWindow(hp);
        }

        g_ret = 1; g_err = 0;
        ROW("rng=%d..%d pos=%ld,%ld,%ld,%ld step=%ld,%ld st=%ld,%ld",
            rng.iLow, rng.iHigh, (long)p1, (long)p2, (long)p3, (long)p4,
            (long)s1, (long)s2, (long)st0, (long)st1);
    }

    /* S134-WO-40: ToolbarWindow32 add, count, commandtoindex, enable/check, state, delete */
    if (CASE("S134-WO-40.comctl_toolbar32_buttons_state_delete")) {
        HWND ht = hpar ? CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD, 0, 0, 300, 28, hpar, (HMENU)304, hinst, NULL) : NULL;
        LRESULT add = -9, cnt1 = -9, idx = -9, idxm = -9, en0 = -9, chk1 = -9, st = -9, del = -9, cnt2 = -9;

        if (ht) {
            TBBUTTON tbs[2];
            memset(tbs, 0, sizeof tbs);
            tbs[0].idCommand = 1001; tbs[0].fsState = TBSTATE_ENABLED; tbs[0].fsStyle = BTNS_BUTTON;
            tbs[1].idCommand = 1002; tbs[1].fsState = TBSTATE_ENABLED; tbs[1].fsStyle = BTNS_CHECK;
            SendMessageW(ht, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
            add  = SendMessageW(ht, TB_ADDBUTTONSW, 2, (LPARAM)tbs);
            cnt1 = SendMessageW(ht, TB_BUTTONCOUNT, 0, 0);
            idx  = SendMessageW(ht, TB_COMMANDTOINDEX, 1002, 0);
            idxm = SendMessageW(ht, TB_COMMANDTOINDEX, 9999, 0);
            SendMessageW(ht, TB_ENABLEBUTTON, 1001, FALSE);
            en0  = SendMessageW(ht, TB_ISBUTTONENABLED, 1001, 0);
            SendMessageW(ht, TB_CHECKBUTTON, 1002, TRUE);
            chk1 = SendMessageW(ht, TB_ISBUTTONCHECKED, 1002, 0);
            st   = SendMessageW(ht, TB_GETSTATE, 1002, 0);
            del  = SendMessageW(ht, TB_DELETEBUTTON, 0, 0);
            cnt2 = SendMessageW(ht, TB_BUTTONCOUNT, 0, 0);
            DestroyWindow(ht);
        }

        g_ret = 1; g_err = 0;
        ROW("add=%ld cnt=%ld idx=%ld,%ld en=%ld chk=%ld st=%lX del=%ld:%ld",
            (long)add, (long)cnt1, (long)idx, (long)idxm, (long)en0, (long)chk1,
            (unsigned long)st, (long)del, (long)cnt2);
    }

    /* S134-WO-41: tooltips_class32 add, count, getinfo, updatetext, maxwidth, delay, delete */
    if (CASE("S134-WO-41.comctl_tooltips32_add_update_width_delay_del")) {
        HWND htt = hpar ? CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP, 0, 0, 0, 0, hpar, NULL, hinst, NULL) : NULL;
        LRESULT add = -9, cnt1 = -9, mw0 = -9, mw1 = -9, dl1 = -9, cnt2 = -9;
        BOOL gi = 0;
        WCHAR buf[32] = {0};
        char ts[32] = "-";

        if (htt) {
            TOOLINFOW ti;
            memset(&ti, 0, sizeof ti);
            ti.cbSize = sizeof ti;
            ti.hwnd = hpar; ti.uId = 42; ti.lpszText = L"Tip1";
            ti.rect.right = 50; ti.rect.bottom = 50;
            add  = SendMessageW(htt, TTM_ADDTOOLW, 0, (LPARAM)&ti);
            cnt1 = SendMessageW(htt, TTM_GETTOOLCOUNT, 0, 0);
            ti.lpszText = L"TipUpdated";
            SendMessageW(htt, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);

            memset(&ti, 0, sizeof ti);
            ti.cbSize = sizeof ti; ti.hwnd = hpar; ti.uId = 42; ti.lpszText = buf;
            gi = (BOOL)SendMessageW(htt, TTM_GETTOOLINFOW, 0, (LPARAM)&ti);
            w2a(buf, ts, sizeof ts);

            mw0 = SendMessageW(htt, TTM_GETMAXTIPWIDTH, 0, 0);
            SendMessageW(htt, TTM_SETMAXTIPWIDTH, 0, 240);
            mw1 = SendMessageW(htt, TTM_GETMAXTIPWIDTH, 0, 0);
            SendMessageW(htt, TTM_SETDELAYTIME, TTDT_INITIAL, 350);
            dl1 = SendMessageW(htt, TTM_GETDELAYTIME, TTDT_INITIAL, 0);

            SendMessageW(htt, TTM_DELTOOLW, 0, (LPARAM)&ti);
            cnt2 = SendMessageW(htt, TTM_GETTOOLCOUNT, 0, 0);
            DestroyWindow(htt);
        }

        g_ret = 1; g_err = 0;
        ROW("add=%ld cnt=%ld,%ld gi=%d:%s mw=%ld,%ld dl=%ld",
            (long)add, (long)cnt1, (long)cnt2, gi, ts, (long)mw0, (long)mw1, (long)dl1);
    }

    /* S134-WO-42: SysListView32 ownerdata count, find partial/wrap, sortitems, exstyle mask */
    if (CASE("S134-WO-42.comctl_listview_ownerdata_find_sort_exstyle")) {
        HWND hlv = hpar ? CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 200, 120, hpar, (HMENU)305, hinst, NULL) : NULL;
        HWND hov = hpar ? CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA, 0, 0, 200, 120, hpar, (HMENU)306, hinst, NULL) : NULL;
        LRESULT ovc = -9, fp1 = -9, fpw = -9, sort_ok = -9, first_lp = -9, ex_prev = -9, ex_now = -9;

        if (hov) {
            SendMessageW(hov, LVM_SETITEMCOUNT, 1234, 0);
            ovc = SendMessageW(hov, LVM_GETITEMCOUNT, 0, 0);
            DestroyWindow(hov);
        }
        if (hlv) {
            LVITEMW it;
            LVFINDINFOW fi;
            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT | LVIF_PARAM;
            it.iItem = 0; it.pszText = L"Beta";  it.lParam = 20; SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            it.iItem = 1; it.pszText = L"Alpha"; it.lParam = 10; SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            it.iItem = 2; it.pszText = L"Gamma"; it.lParam = 30; SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);

            memset(&fi, 0, sizeof fi);
            fi.flags = LVFI_STRING | LVFI_PARTIAL; fi.psz = L"alp";
            fp1 = SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
            fi.flags = LVFI_STRING | LVFI_WRAP; fi.psz = L"Beta";
            fpw = SendMessageW(hlv, LVM_FINDITEMW, 1, (LPARAM)&fi);

            sort_ok = SendMessageW(hlv, LVM_SORTITEMS, 0, (LPARAM)s134_lv_cmp);
            memset(&it, 0, sizeof it); it.mask = LVIF_PARAM; it.iItem = 0;
            SendMessageW(hlv, LVM_GETITEMW, 0, (LPARAM)&it);
            first_lp = it.lParam;

            ex_prev = SendMessageW(hlv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_FULLROWSELECT, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            ex_now  = SendMessageW(hlv, LVM_GETEXTENDEDLISTVIEWSTYLE, 0, 0);
            DestroyWindow(hlv);
        }

        g_ret = 1; g_err = 0;
        ROW("ov=%ld find=%ld,%ld sort=%ld:%ld ex=%lX,%lX",
            (long)ovc, (long)fp1, (long)fpw, (long)sort_ok, (long)first_lp,
            (unsigned long)ex_prev, (unsigned long)ex_now);
    }

    /* S134-WO-43: SysTreeView32 indent, itemheight -1 reset, sortchildren, TVI_ROOT delete all */
    if (CASE("S134-WO-43.comctl_treeview_indent_height_sort_delete_root")) {
        HWND htv = hpar ? CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 200, 120, hpar, (HMENU)307, hinst, NULL) : NULL;
        LRESULT cnt1 = -9, ind1 = -9, ih0 = -9, ih1 = -9, ih2 = -9, cnt2 = -9;
        char first_t[16] = "-";

        if (htv) {
            TVINSERTSTRUCTW ins;
            HTREEITEM hr, hc;
            memset(&ins, 0, sizeof ins);
            ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT; ins.item.pszText = L"Root";
            hr = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);

            ins.hParent = hr;
            ins.item.pszText = L"Zebra"; SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            ins.item.pszText = L"Apple"; SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            cnt1 = SendMessageW(htv, TVM_GETCOUNT, 0, 0);

            SendMessageW(htv, TVM_SORTCHILDREN, FALSE, (LPARAM)hr);
            hc = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hr);
            if (hc) {
                WCHAR tb[16] = {0};
                TVITEMW it;
                memset(&it, 0, sizeof it);
                it.mask = TVIF_TEXT; it.hItem = hc; it.pszText = tb; it.cchTextMax = 16;
                SendMessageW(htv, TVM_GETITEMW, 0, (LPARAM)&it);
                w2a(tb, first_t, sizeof first_t);
            }
            SendMessageW(htv, TVM_SETINDENT, 24, 0);
            ind1 = SendMessageW(htv, TVM_GETINDENT, 0, 0);
            ih0 = SendMessageW(htv, TVM_GETITEMHEIGHT, 0, 0);
            SendMessageW(htv, TVM_SETITEMHEIGHT, 30, 0);
            ih1 = SendMessageW(htv, TVM_GETITEMHEIGHT, 0, 0);
            SendMessageW(htv, TVM_SETITEMHEIGHT, (WPARAM)-1, 0);
            ih2 = SendMessageW(htv, TVM_GETITEMHEIGHT, 0, 0);

            SendMessageW(htv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
            cnt2 = SendMessageW(htv, TVM_GETCOUNT, 0, 0);
            DestroyWindow(htv);
        }

        g_ret = 1; g_err = 0;
        ROW("cnt=%ld,%ld sort=%s ind=%ld ih=%d,%ld,%d",
            (long)cnt1, (long)cnt2, first_t, (long)ind1, ih0 > 0, (long)ih1, ih2 == ih0);
    }

    /* S134-WO-44: COMBOBOX CB_SETCURSEL(-1), CB_SELECTSTRING, CB_FINDSTRINGEXACT, ITEMDATA OOB, DROPPEDWIDTH */
    if (CASE("S134-WO-44.u32_combobox_sel_find_exact_itemdata_droppedwidth")) {
        HWND hcb = hpar ? CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWN, 0, 0, 120, 100, hpar, (HMENU)308, hinst, NULL) : NULL;
        LRESULT s1 = -9, fe1 = -9, fe2 = -9, id_ok = -9, id_oob = -9, clr = -9, dw = -9, cnt = -9;
        WCHAR eb[32] = {0};
        char es1[16] = "-", es2[16] = "-";

        if (hcb) {
            SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"Apple");
            SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"Apricot");
            SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"Banana");
            s1 = SendMessageW(hcb, CB_SELECTSTRING, (WPARAM)-1, (LPARAM)L"apr");
            GetWindowTextW(hcb, eb, 32); w2a(eb, es1, sizeof es1);

            fe1 = SendMessageW(hcb, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"apple");
            fe2 = SendMessageW(hcb, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"app");
            SendMessageW(hcb, CB_SETITEMDATA, 1, 0xCAFE);
            id_ok  = SendMessageW(hcb, CB_GETITEMDATA, 1, 0);
            id_oob = SendMessageW(hcb, CB_GETITEMDATA, 99, 0);

            clr = SendMessageW(hcb, CB_SETCURSEL, (WPARAM)-1, 0);
            eb[0] = 0; GetWindowTextW(hcb, eb, 32); w2a(eb, es2, sizeof es2);

            SendMessageW(hcb, CB_SETDROPPEDWIDTH, 250, 0);
            dw = SendMessageW(hcb, CB_GETDROPPEDWIDTH, 0, 0);
            SendMessageW(hcb, CB_RESETCONTENT, 0, 0);
            cnt = SendMessageW(hcb, CB_GETCOUNT, 0, 0);
            DestroyWindow(hcb);
        }

        g_ret = 1; g_err = 0;
        ROW("sel=%ld:%s fe=%ld,%ld id=%lX,%ld clr=%ld:[%s] dw=%ld cnt=%ld",
            (long)s1, es1, (long)fe1, (long)fe2, (unsigned long)id_ok, (long)id_oob,
            (long)clr, es2, (long)dw, (long)cnt);
    }

    /* S134-WO-45: EDIT EM_SETSEL reversed/deselect, EM_REPLACESEL, EM_SETREADONLY, WM_GETTEXT trunc */
    if (CASE("S134-WO-45.u32_edit_setsel_replacesel_readonly_gettext")) {
        HWND hed = hpar ? CreateWindowExW(0, L"EDIT", L"abcdef", WS_CHILD, 0, 0, 150, 24, hpar, (HMENU)309, hinst, NULL) : NULL;
        DWORD a1 = 99, b1 = 99, a2 = 99, b2 = 99, a3 = 99, b3 = 99;
        int ro1 = -1, ro0 = -1, gl = -1, gt = -1;
        WCHAR buf[32] = {0};
        char s1[32] = "-", s2[32] = "-";

        if (hed) {
            SendMessageW(hed, EM_SETSEL, 5, 2); /* reversed -> normalized (2, 5) */
            SendMessageW(hed, EM_GETSEL, (WPARAM)&a1, (LPARAM)&b1);
            SendMessageW(hed, EM_REPLACESEL, TRUE, (LPARAM)L"XY");
            GetWindowTextW(hed, buf, 32); w2a(buf, s1, sizeof s1);

            SendMessageW(hed, EM_SETSEL, 0, -1);
            SendMessageW(hed, EM_GETSEL, (WPARAM)&a2, (LPARAM)&b2);
            SendMessageW(hed, EM_SETSEL, (WPARAM)-1, 0); /* deselect -> caret at end */
            SendMessageW(hed, EM_GETSEL, (WPARAM)&a3, (LPARAM)&b3);

            SendMessageW(hed, EM_SETREADONLY, TRUE, 0);
            ro1 = (GetWindowLongW(hed, GWL_STYLE) & ES_READONLY) != 0;
            SendMessageW(hed, EM_SETREADONLY, FALSE, 0);
            ro0 = (GetWindowLongW(hed, GWL_STYLE) & ES_READONLY) != 0;

            gl = GetWindowTextLengthW(hed);
            memset(buf, 0xCC, sizeof buf);
            gt = GetWindowTextW(hed, buf, 4); /* copies 3 chars + NUL */
            w2a(buf, s2, sizeof s2);
            DestroyWindow(hed);
        }

        g_ret = 1; g_err = 0;
        ROW("rev=%lu,%lu:%s all=%lu,%lu des=%lu,%lu ro=%d,%d gt=%d:%d:%s",
            (unsigned long)a1, (unsigned long)b1, s1,
            (unsigned long)a2, (unsigned long)b2, (unsigned long)a3, (unsigned long)b3,
            ro1, ro0, gl, gt, s2);
    }

    /* S134-WO-46: SetWindowPos topmost/hide/show, AdjustWindowRectEx, BeginDeferWindowPos */
    if (CASE("S134-WO-46.u32_setwindowpos_adjustrect_deferwindowpos")) {
        HWND hw = CreateWindowExW(0, L"S134UIHost", L"", WS_POPUP, 10, 20, 100, 80, NULL, NULL, hinst, NULL);
        RECT r_ov = { 0, 0, 100, 100 }, r_ch = { 0, 0, 100, 100 }, r_ce = { 0, 0, 100, 100 };
        RECT wr1 = {0}, wr2 = {0};
        BOOL a_ov, a_ch, a_ce, top1 = 0, top0 = 0, vis1 = 0, vis0 = 0, dwp_ok = 0;

        a_ov = AdjustWindowRectEx(&r_ov, WS_OVERLAPPEDWINDOW, FALSE, 0);
        a_ch = AdjustWindowRectEx(&r_ch, WS_CHILD, FALSE, 0);
        a_ce = AdjustWindowRectEx(&r_ce, WS_CHILD, FALSE, WS_EX_CLIENTEDGE);

        if (hw) {
            SetWindowPos(hw, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            top1 = (GetWindowLongW(hw, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
            SetWindowPos(hw, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            top0 = (GetWindowLongW(hw, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;

            SetWindowPos(hw, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW | SWP_NOZORDER | SWP_NOACTIVATE);
            vis1 = IsWindowVisible(hw);
            SetWindowPos(hw, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_HIDEWINDOW | SWP_NOZORDER | SWP_NOACTIVATE);
            vis0 = IsWindowVisible(hw);

            GetWindowRect(hw, &wr1);
            {
                HDWP hd = BeginDeferWindowPos(1);
                if (hd) {
                    hd = DeferWindowPos(hd, hw, NULL, 30, 40, 150, 90, SWP_NOZORDER | SWP_NOACTIVATE);
                    if (hd) dwp_ok = EndDeferWindowPos(hd);
                }
            }
            GetWindowRect(hw, &wr2);
            DestroyWindow(hw);
        }

        g_ret = 1; g_err = 0;
        ROW("adj=ov:%d:%d,ch:%d:%ld,%ld,ce:%d:%ld,%ld top=%d,%d vis=%d,%d dwp=%d:%ld,%ld,%ld,%ld",
            a_ov, (r_ov.right - r_ov.left) > 100 && (r_ov.bottom - r_ov.top) > 100,
            a_ch, r_ch.right - r_ch.left, r_ch.bottom - r_ch.top,
            a_ce, r_ce.right - r_ce.left, r_ce.bottom - r_ce.top,
            top1, top0, vis1, vis0, dwp_ok,
            wr2.left, wr2.top, wr2.right - wr2.left, wr2.bottom - wr2.top);
    }

    /* S134-WO-47: GetMenuItemInfoW cbSize/NULL-len, ModifyMenuW, CheckMenuRadioItem */
    if (CASE("S134-WO-47.u32_menu_item_info_modify_check_radio_edges")) {
        HMENU hm = CreatePopupMenu();
        MENUITEMINFOW mi;
        WCHAR buf[32] = {0};
        char s1[32] = "-", s2[32] = "-", b[2][16];
        BOOL g_bad, g_len, g_str, mod_ok, rad_ok, rad_oob;
        DWORD e_bad = 0, e_oob = 0;
        UINT cch_q = 99, st0 = 0, st1 = 0, st2 = 0;

        AppendMenuW(hm, MF_STRING, 10, L"ItemA");
        AppendMenuW(hm, MF_STRING, 11, L"ItemB");
        AppendMenuW(hm, MF_STRING, 12, L"ItemC");

        memset(&mi, 0, sizeof mi); mi.cbSize = 4; mi.fMask = MIIM_STRING;
        SetLastError(S134_SENT); g_bad = GetMenuItemInfoW(hm, 10, FALSE, &mi); e_bad = GetLastError();

        /* Query string length with dwTypeData = NULL */
        memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_STRING;
        g_len = GetMenuItemInfoW(hm, 10, FALSE, &mi);
        cch_q = mi.cch;

        mi.dwTypeData = buf; mi.cch = 32;
        g_str = GetMenuItemInfoW(hm, 10, FALSE, &mi);
        w2a(buf, s1, sizeof s1);

        mod_ok = ModifyMenuW(hm, 11, MF_BYCOMMAND | MF_STRING, 21, L"ModB");
        GetMenuStringW(hm, 21, buf, 32, MF_BYCOMMAND); w2a(buf, s2, sizeof s2);

        rad_ok = CheckMenuRadioItem(hm, 0, 2, 1, MF_BYPOSITION);
        st0 = GetMenuState(hm, 0, MF_BYPOSITION);
        st1 = GetMenuState(hm, 1, MF_BYPOSITION);
        st2 = GetMenuState(hm, 2, MF_BYPOSITION);

        SetLastError(S134_SENT);
        rad_oob = CheckMenuRadioItem(hm, 0, 2, 5, MF_BYPOSITION);
        e_oob = GetLastError();
        DestroyMenu(hm);

        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s len=%d:%u str=%d:%s mod=%d:%s rad=%d:%X,%X,%X oob=%d/%s",
            g_bad, fe(e_bad, b[0]), g_len, cch_q, g_str, s1, mod_ok, s2,
            rad_ok, st0 & MF_CHECKED, st1 & MF_CHECKED, st2 & MF_CHECKED,
            rad_oob, fe(e_oob, b[1]));
    }

    /* S134-WO-48: GetSubMenu / GetMenuItemID / GetMenuDefaultItem / SetMenuDefaultItem / GetMenuInfo */
    if (CASE("S134-WO-48.u32_submenu_itemid_default_and_menuinfo")) {
        HMENU hm = CreateMenu(), sub = CreatePopupMenu();
        UINT id_sub, id_sep, id_it, def0, def1, def2;
        BOOL sdef1, sdef2, smi, gmi, gmi_bad;
        MENUINFO mi;

        AppendMenuW(sub, MF_STRING, 101, L"S1");
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"File");
        AppendMenuW(hm, MF_SEPARATOR, 0, NULL);
        AppendMenuW(hm, MF_STRING, 102, L"Help");

        id_sub = GetMenuItemID(hm, 0);
        id_sep = GetMenuItemID(hm, 1);
        id_it  = GetMenuItemID(hm, 2);

        def0  = GetMenuDefaultItem(hm, FALSE, 0);
        sdef1 = SetMenuDefaultItem(hm, 102, FALSE);
        def1  = GetMenuDefaultItem(hm, FALSE, 0);
        sdef2 = SetMenuDefaultItem(hm, (UINT)-1, FALSE);
        def2  = GetMenuDefaultItem(hm, FALSE, 0);

        memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIM_MENUDATA; mi.dwMenuData = 0x123456;
        smi = SetMenuInfo(hm, &mi);
        mi.dwMenuData = 0;
        gmi = GetMenuInfo(hm, &mi);
        {
            MENUINFO bad = {0}; bad.cbSize = 4; bad.fMask = MIM_MENUDATA;
            gmi_bad = GetMenuInfo(hm, &bad);
        }
        DestroyMenu(hm);

        g_ret = 1; g_err = 0;
        ROW("id=%X,%u,%u def=%X,%d:%u,%d:%X mi=%d,%d:%lX,bad:%d",
            id_sub, id_sep, id_it, def0, sdef1, def1, sdef2, def2,
            smi, gmi, (unsigned long)mi.dwMenuData, gmi_bad);
    }

    /* S134-WO-49: GetObjectW NULL size queries, GetTextFaceW c=0, GetCharWidth32W iFirst>iLast */
    if (CASE("S134-WO-49.gdi_getobject_sizes_gettextface_charwidth_edges")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HFONT hf = (HFONT)GetStockObject(SYSTEM_FONT);
        HBRUSH hbr = CreateSolidBrush(RGB(1, 2, 3));
        HPEN hpn = CreatePen(PS_SOLID, 1, RGB(4, 5, 6));
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 8, 8);
        int s_lf, s_lb, s_lp, s_bm, tf0, tf_ok, tf_sm;
        INT cw[4] = {0};
        BOOL cw_ok, cw_bad;
        WCHAR fbuf[64] = {0};

        s_lf = GetObjectW(hf, 0, NULL);
        s_lb = GetObjectW(hbr, 0, NULL);
        s_lp = GetObjectW(hpn, 0, NULL);
        s_bm = GetObjectW(hbm, 0, NULL);

        tf0   = GetTextFaceW(hdc, 0, NULL);
        tf_ok = GetTextFaceW(hdc, 64, fbuf);
        tf_sm = GetTextFaceW(hdc, 2, fbuf);

        cw_ok  = GetCharWidth32W(hdc, L'A', L'D', cw);
        cw_bad = GetCharWidth32W(hdc, L'Z', L'A', cw);

        DeleteObject(hbm); DeleteObject(hpn); DeleteObject(hbr); DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("sz=%d,%d,%d,%d tf=%d,%d,%d cw=%d:%d,%d",
            s_lf == (int)sizeof(LOGFONTW), s_lb == (int)sizeof(LOGBRUSH),
            s_lp == (int)sizeof(LOGPEN), s_bm == (int)sizeof(BITMAP),
            tf0 > 1, tf_ok == tf0, tf_sm, cw_ok, cw[0] > 0, cw_bad);
    }

    /* S134-WO-50: SetMapMode, MM_TEXT SetWindowExtEx ignored, ScaleWindowExtEx denom=0, MWT */
    if (CASE("S134-WO-50.gdi_mapmode_scale_ext_and_world_transform")) {
        HDC hdc = CreateCompatibleDC(NULL);
        SIZE sz = {0}, se = {0};
        BOOL w_txt, sc0, sc_ok, mwt_compat, mwt_adv;
        int m_bad, m_iso;
        XFORM xf = { 2.0f, 0.0f, 0.0f, 2.0f, 10.0f, 20.0f };
        POINT pt = { 5, 6 };

        m_bad = SetMapMode(hdc, 0);
        w_txt = SetWindowExtEx(hdc, 100, 100, &sz); /* MM_TEXT returns TRUE but does NOT change ext */
        GetWindowExtEx(hdc, &se);

        m_iso = SetMapMode(hdc, MM_ANISOTROPIC);
        SetWindowExtEx(hdc, 100, 100, NULL);
        SetViewportExtEx(hdc, 200, 200, NULL);
        sc0   = ScaleWindowExtEx(hdc, 1, 0, 1, 1, NULL); /* denom=0 -> FALSE */
        sc_ok = ScaleWindowExtEx(hdc, 2, 1, 2, 1, NULL); /* window ext becomes 200x200 */
        GetWindowExtEx(hdc, &sz);

        SetMapMode(hdc, MM_TEXT);
        mwt_compat = ModifyWorldTransform(hdc, &xf, MWT_LEFTMULTIPLY); /* fails in GM_COMPATIBLE */
        SetGraphicsMode(hdc, GM_ADVANCED);
        mwt_adv = ModifyWorldTransform(hdc, &xf, MWT_LEFTMULTIPLY);
        LPtoDP(hdc, &pt, 1); /* (5*2+10, 6*2+20) = (20, 32) */
        DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("mb=%d wt=%d:%ld,%ld mi=%d sc=%d,%d:%ld,%ld mwt=%d,%d:%ld,%ld",
            m_bad, w_txt, se.cx, se.cy, m_iso, sc0, sc_ok, sz.cx, sz.cy,
            mwt_compat, mwt_adv, pt.x, pt.y);
    }

    /* S134-WO-51: SelectClipRgn / GetClipRgn / GetClipBox / PtVisible / RectVisible / IntersectClipRect */
    if (CASE("S134-WO-51.gdi_cliprgn_getcliprgn_ptvisible_intersect")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 100, 100);
        HGDIOBJ old = SelectObject(hdc, hbm);
        HRGN r1 = CreateRectRgn(10, 10, 50, 50), rout = CreateRectRgn(0, 0, 1, 1);
        RECT box = {0}, rv1 = { 20, 20, 30, 30 }, rv2 = { 60, 60, 70, 70 };
        int g0, s1, g1, pv_in, pv_out, rc_in, rc_out, ic_emp, s_clr, g2, g_bad;

        g0 = GetClipRgn(hdc, rout);
        s1 = SelectClipRgn(hdc, r1);
        g1 = GetClipRgn(hdc, rout);
        GetClipBox(hdc, &box);
        pv_in  = PtVisible(hdc, 25, 25);
        pv_out = PtVisible(hdc, 5, 5);
        rc_in  = RectVisible(hdc, &rv1);
        rc_out = RectVisible(hdc, &rv2);
        ic_emp = IntersectClipRect(hdc, 60, 60, 80, 80); /* disjoint -> NULLREGION (1) */
        s_clr  = SelectClipRgn(hdc, NULL);
        g2     = GetClipRgn(hdc, rout);
        g_bad  = GetClipRgn(NULL, rout);

        DeleteObject(r1); DeleteObject(rout);
        SelectObject(hdc, old); DeleteObject(hbm); DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("g=%d,%d,%d,%d s=%d,%d box=%ld,%ld,%ld,%ld pv=%d,%d rv=%d,%d ic=%d",
            g0, g1, g2, g_bad, s1, s_clr, box.left, box.top, box.right, box.bottom,
            pv_in, pv_out, rc_in, rc_out, ic_emp);
    }

    /* S134-WO-52: CreateCompatibleBitmap(0,0), Set/GetBitmapDimensionEx, GetObjectW BITMAP vs DIBSECTION */
    if (CASE("S134-WO-52.gdi_bitmap_zero_dim_and_dibsection_getobject")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hz = CreateCompatibleBitmap(hdc, 0, 0);
        BITMAP bm_z = {0};
        SIZE sd_old = { -1, -1 }, sd_got = { -1, -1 };
        BOOL setd = 0, getd = 0;
        BITMAPINFO bi;
        void *bits = NULL;
        HBITMAP hdib;
        int go_bm = 0, go_ds = 0;
        BITMAP b1 = {0};
        DIBSECTION ds1 = {0};

        if (hz) {
            GetObjectW(hz, sizeof bm_z, &bm_z);
            setd = SetBitmapDimensionEx(hz, 123, 456, &sd_old);
            getd = GetBitmapDimensionEx(hz, &sd_got);
            DeleteObject(hz);
        }
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -8;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        hdib = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        if (hdib) {
            go_bm = GetObjectW(hdib, sizeof b1, &b1);
            go_ds = GetObjectW(hdib, sizeof ds1, &ds1);
            DeleteObject(hdib);
        }
        DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("z=%d:%ldx%ld dim=%d,%d:%ld,%ld->%ld,%ld dib=%d:%d,%d:%d:%ld",
            hz != NULL, bm_z.bmWidth, bm_z.bmHeight,
            setd, getd, sd_old.cx, sd_old.cy, sd_got.cx, sd_got.cy,
            go_bm == (int)sizeof(BITMAP), b1.bmBits != NULL,
            go_ds == (int)sizeof(DIBSECTION), ds1.dsBmih.biBitCount, ds1.dsBmih.biHeight);
    }

    /* S134-WO-53: Rect ops (IsRectEmpty, IntersectRect, UnionRect, SubtractRect, PtInRect, InflateRect) */
    if (CASE("S134-WO-53.u32_rect_ops_inverted_empty_subtract_ptin")) {
        RECT inv = { 20, 20, 10, 10 }, emp = { 5, 5, 5, 10 }, a = { 0, 0, 10, 10 }, b = { 5, 0, 15, 10 }, dst;
        POINT p1 = { 0, 0 }, p2 = { 10, 5 }, p3 = { 5, 10 };
        BOOL ie1 = IsRectEmpty(&inv), ie2 = IsRectEmpty(&emp);
        BOOL pi1 = PtInRect(&a, p1), pi2 = PtInRect(&a, p2), pi3 = PtInRect(&a, p3);
        BOOL ur1 = UnionRect(&dst, &inv, &a);
        BOOL ur_eq = EqualRect(&dst, &a);
        BOOL ir1 = IntersectRect(&dst, &a, &b);
        RECT ir_got = dst;
        BOOL sr1 = SubtractRect(&dst, &a, &b);
        RECT sr_got = dst;
        BOOL sr2 = SubtractRect(&dst, &a, &a); /* full subtract -> empty, FALSE */
        BOOL inf = InflateRect(&a, -6, -6); /* becomes inverted {6,6,4,4} */

        g_ret = 1; g_err = 0;
        ROW("ie=%d,%d pi=%d,%d,%d ur=%d:%d ir=%d:%ld,%ld,%ld,%ld sr=%d:%ld,%ld,%ld,%ld,%d inf=%d:%d",
            ie1, ie2, pi1, pi2, pi3, ur1, ur_eq,
            ir1, ir_got.left, ir_got.top, ir_got.right, ir_got.bottom,
            sr1, sr_got.left, sr_got.top, sr_got.right, sr_got.bottom, sr2,
            inf, IsRectEmpty(&a));
    }

    /* S134-WO-54: EnumChildWindows early-stop FALSE, FindWindowExW childAfter, IsChild, GetWindowTextW(0/1) */
    if (CASE("S134-WO-54.u32_enumchild_findwindowex_ischild_gettext")) {
        HWND c1 = NULL, c2 = NULL, f1 = NULL, f2 = NULL, f3 = NULL;
        int cnt = 0, gt0 = -9, gt1 = -9;
        BOOL ec = -1, ic1 = -1, ic2 = -1, ic_self = -1;
        WCHAR buf[8] = { L'Z', L'Z', L'Z', 0 };

        if (hpar) {
            c1 = CreateWindowExW(0, L"STATIC", L"S134Kid", WS_CHILD, 0, 0, 20, 20, hpar, (HMENU)310, hinst, NULL);
            c2 = CreateWindowExW(0, L"STATIC", L"S134Kid", WS_CHILD, 20, 0, 20, 20, hpar, (HMENU)311, hinst, NULL);
            ec = EnumChildWindows(hpar, s134_enum_stop, (LPARAM)&cnt);
            f1 = FindWindowExW(hpar, NULL, L"STATIC", L"S134Kid");
            f2 = FindWindowExW(hpar, f1, L"STATIC", L"S134Kid");
            f3 = FindWindowExW(hpar, f2, L"STATIC", L"S134Kid");
            ic1 = IsChild(hpar, c1);
            ic2 = IsChild(c1, hpar);
            ic_self = IsChild(hpar, hpar);
            gt0 = GetWindowTextW(c1, buf, 0);
            gt1 = GetWindowTextW(c1, buf, 1);
            if (c1) DestroyWindow(c1);
            if (c2) DestroyWindow(c2);
        }

        g_ret = 1; g_err = 0;
        ROW("ec=%d:%d fw=%d,%d,%d ic=%d,%d,%d gt=%d,%d:%04X",
            ec, cnt, f1 == c1, f2 == c2, f3 == NULL, ic1, ic2, ic_self, gt0, gt1, (unsigned)buf[0]);
    }

    if (hpar) DestroyWindow(hpar);
}

/* =========================================================================
 * Group 5: s134_com_ole_crypto (S134-WO-55..68)
 * ========================================================================= */
static void grp_s134_com_ole_crypto(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S134-WO-55: VariantChangeTypeEx quirky coercions (EMPTY/NULL/BSTR/BOOL/R8 banker's rounding/overflow) */
    if (CASE("S134-WO-55.oleaut_variant_change_type_ex_coercions")) {
        VARIANT s, d;
        HRESULT h1, h2, h3, h4, h5, h6, h7, h8, h9;
        LONG v_e = -9, v_25 = -9, v_35 = -9;
        VARIANT_BOOL vb1 = 0, vb2 = 0;
        char bs1[16] = "-", bs2[16] = "-";

        VariantInit(&s); VariantInit(&d);
        /* VT_EMPTY -> VT_I4 = 0 */
        V_VT(&s) = VT_EMPTY;
        h1 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_I4); v_e = V_I4(&d); VariantClear(&d);
        /* VT_NULL -> VT_I4 = DISP_E_TYPEMISMATCH */
        V_VT(&s) = VT_NULL;
        h2 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_I4); VariantClear(&d);

        /* VT_BSTR "true" / " 42 " -> VT_BOOL */
        V_VT(&s) = VT_BSTR; V_BSTR(&s) = SysAllocString(L"true");
        h3 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_BOOL); vb1 = V_BOOL(&d); VariantClear(&d); VariantClear(&s);

        V_VT(&s) = VT_BSTR; V_BSTR(&s) = SysAllocString(L" 42 ");
        h4 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_BOOL); vb2 = V_BOOL(&d); VariantClear(&d); VariantClear(&s);

        /* VT_BOOL VARIANT_TRUE -> VT_BSTR with 0 vs VARIANT_ALPHABOOL */
        V_VT(&s) = VT_BOOL; V_BOOL(&s) = VARIANT_TRUE;
        h5 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_BSTR);
        if (SUCCEEDED(h5) && V_BSTR(&d)) w2a(V_BSTR(&d), bs1, sizeof bs1);
        VariantClear(&d);
        h6 = VariantChangeTypeEx(&d, &s, 0x0409, VARIANT_ALPHABOOL, VT_BSTR);
        if (SUCCEEDED(h6) && V_BSTR(&d)) w2a(V_BSTR(&d), bs2, sizeof bs2);
        VariantClear(&d);

        /* VT_R8 2.5 and 3.5 -> VT_I4 (banker's rounding: 2 and 4!) */
        V_VT(&s) = VT_R8; V_R8(&s) = 2.5;
        h7 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_I4); v_25 = V_I4(&d); VariantClear(&d);
        V_R8(&s) = 3.5;
        h8 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_I4); v_35 = V_I4(&d); VariantClear(&d);

        /* Overflow BSTR -> VT_I4 */
        V_VT(&s) = VT_BSTR; V_BSTR(&s) = SysAllocString(L"99999999999");
        h9 = VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_I4); VariantClear(&d); VariantClear(&s);

        g_ret = 1; g_err = 0;
        ROW("em=%08lX:%ld nl=%08lX bt=%08lX:%d,%08lX:%d b2s=%08lX:%s,%08lX:%s rnd=%08lX:%ld,%08lX:%ld ov=%08lX",
            (unsigned long)h1, (long)v_e, (unsigned long)h2,
            (unsigned long)h3, (int)vb1, (unsigned long)h4, (int)vb2,
            (unsigned long)h5, bs1, (unsigned long)h6, bs2,
            (unsigned long)h7, (long)v_25, (unsigned long)h8, (long)v_35, (unsigned long)h9);
    }

    /* S134-WO-56: VarFormat / VarFormatNumber / VarFormatPercent / VarFormatCurrency */
    if (CASE("S134-WO-56.oleaut_varformat_named_and_custom_formats")) {
        VARIANT v;
        BSTR b1 = NULL, b2 = NULL, b3 = NULL, b4 = NULL, b5 = NULL;
        HRESULT h1, h2, h3, h4, h5;
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-", s5[32] = "-";

        VariantInit(&v); V_VT(&v) = VT_R8; V_R8(&v) = 12.345;
        h1 = VarFormat(&v, L"000.00", 0, 0, 0, &b1);
        if (b1) { w2a(b1, s1, sizeof s1); SysFreeString(b1); }

        V_VT(&v) = VT_I4; V_I4(&v) = 0;
        h2 = VarFormat(&v, L"Yes/No", 0, 0, 0, &b2);
        if (b2) { w2a(b2, s2, sizeof s2); SysFreeString(b2); }

        V_VT(&v) = VT_R8; V_R8(&v) = -0.25;
        h3 = VarFormatNumber(&v, 2, -1 /* TRUE lead0 */, -1 /* TRUE parens */, 0, 0, &b3);
        if (b3) { w2a(b3, s3, sizeof s3); SysFreeString(b3); }

        V_VT(&v) = VT_R8; V_R8(&v) = 0.125;
        h4 = VarFormatPercent(&v, 1, -1, 0, 0, 0, &b4);
        if (b4) { w2a(b4, s4, sizeof s4); SysFreeString(b4); }

        V_VT(&v) = VT_I4; V_I4(&v) = 1;
        h5 = VarFormat(&v, L"On/Off", 0, 0, 0, &b5);
        if (b5) { w2a(b5, s5, sizeof s5); SysFreeString(b5); }

        g_ret = 1; g_err = 0;
        ROW("f1=%08lX:%s yn=%08lX:%s fn=%08lX:%s fp=%08lX:%s oo=%08lX:%s",
            (unsigned long)h1, s1, (unsigned long)h2, s2, (unsigned long)h3, s3,
            (unsigned long)h4, s4, (unsigned long)h5, s5);
    }

    /* S134-WO-57: VarParseNumFromStr / VarNumFromParseNum / VarCmp / VarAdd / VarCat */
    if (CASE("S134-WO-57.oleaut_varparsenum_varcmp_varadd_varcat")) {
        NUMPARSE np;
        BYTE digs[32] = {0};
        VARIANT vn, va, vb, vc;
        HRESULT hp, hn, hc1, hc2, hc3, hadd, hcat;
        double dv = 0.0;
        char sc[32] = "-";

        memset(&np, 0, sizeof np);
        np.cDig = 32;
        np.dwInFlags = NUMPRS_LEADING_WHITE | NUMPRS_TRAILING_WHITE | NUMPRS_LEADING_MINUS | NUMPRS_DECIMAL | NUMPRS_EXPONENT;
        hp = VarParseNumFromStr(L"  -12.5e1 ", 0x0409, 0, &np, digs);
        VariantInit(&vn);
        hn = SUCCEEDED(hp) ? VarNumFromParseNum(&np, digs, VTBIT_R8, &vn) : -1;
        if (SUCCEEDED(hn)) dv = V_R8(&vn);
        VariantClear(&vn);

        VariantInit(&va); VariantInit(&vb); VariantInit(&vc);
        V_VT(&va) = VT_EMPTY; V_VT(&vb) = VT_I4; V_I4(&vb) = 0;
        hc1 = VarCmp(&va, &vb, 0x0409, 0); /* EMPTY == 0 -> VARCMP_EQ (1) */
        V_VT(&va) = VT_NULL;
        hc2 = VarCmp(&va, &vb, 0x0409, 0); /* NULL -> VARCMP_NULL (3) */
        V_VT(&va) = VT_BSTR; V_BSTR(&va) = SysAllocString(L"AbC");
        V_VT(&vb) = VT_BSTR; V_BSTR(&vb) = SysAllocString(L"abc");
        hc3 = VarCmp(&va, &vb, 0x0409, NORM_IGNORECASE);
        VariantClear(&va); VariantClear(&vb);

        V_VT(&va) = VT_BSTR; V_BSTR(&va) = SysAllocString(L"10");
        V_VT(&vb) = VT_I4;   V_I4(&vb) = 5;
        hadd = VarAdd(&va, &vb, &vc);
        {
            double addv = (SUCCEEDED(hadd) && V_VT(&vc) == VT_R8) ? V_R8(&vc) : -99.0;
            VARTYPE addt = V_VT(&vc);
            VariantClear(&vc);
            hcat = VarCat(&va, &vb, &vc);
            if (SUCCEEDED(hcat) && V_VT(&vc) == VT_BSTR && V_BSTR(&vc)) w2a(V_BSTR(&vc), sc, sizeof sc);
            VariantClear(&vc); VariantClear(&va); VariantClear(&vb);

            g_ret = 1; g_err = 0;
            ROW("p=%08lX,%08lX:%.1f cmp=%ld,%ld,%ld add=%08lX:%u:%.0f cat=%08lX:%s",
                (unsigned long)hp, (unsigned long)hn, dv,
                (long)hc1, (long)hc2, (long)hc3,
                (unsigned long)hadd, (unsigned)addt, addv, (unsigned long)hcat, sc);
        }
    }

    /* S134-WO-58: SafeArray bounds, locked destroy/redim, nested AccessData, BSTR put/get */
    if (CASE("S134-WO-58.oleaut_safearray_locked_redim_bounds_bstr")) {
        SAFEARRAYBOUND sb = { 3, -1 }; /* indices -1, 0, 1 */
        SAFEARRAY *sa = SafeArrayCreate(VT_BSTR, 1, &sb);
        HRESULT h_lb0 = -1, h_lb1 = -1, h_ub1 = -1, h_rd_lk = -1, h_ds_lk = -1, h_rd_ok = -1, h_get = -1;
        LONG lb = 99, ub = 99, idx = 0;
        void *p1 = NULL, *p2 = NULL;
        BSTR b_in = NULL, b_out = NULL;
        char bs[16] = "-";

        if (sa) {
            h_lb0 = SafeArrayGetLBound(sa, 0, &lb); /* dim 0 -> DISP_E_BADINDEX */
            h_lb1 = SafeArrayGetLBound(sa, 1, &lb);
            h_ub1 = SafeArrayGetUBound(sa, 1, &ub);
            b_in = SysAllocString(L"mid");
            SafeArrayPutElement(sa, &idx, b_in);
            SysFreeString(b_in);

            SafeArrayAccessData(sa, &p1);
            SafeArrayAccessData(sa, &p2); /* nested lock = 2 */
            sb.cElements = 5;
            h_rd_lk = SafeArrayRedim(sa, &sb);
            h_ds_lk = SafeArrayDestroy(sa);
            SafeArrayUnaccessData(sa);
            SafeArrayUnaccessData(sa);

            h_rd_ok = SafeArrayRedim(sa, &sb);
            h_get = SafeArrayGetElement(sa, &idx, &b_out);
            if (b_out) { w2a(b_out, bs, sizeof bs); SysFreeString(b_out); }
            SafeArrayDestroy(sa);
        }

        g_ret = 1; g_err = 0;
        ROW("b0=%08lX lb=%08lX:%ld ub=%08lX:%ld lk=rd:%08lX,ds:%08lX rd=%08lX g=%08lX:%s",
            (unsigned long)h_lb0, (unsigned long)h_lb1, (long)lb, (unsigned long)h_ub1, (long)ub,
            (unsigned long)h_rd_lk, (unsigned long)h_ds_lk, (unsigned long)h_rd_ok, (unsigned long)h_get, bs);
    }

    /* S134-WO-59: PropVariantCopy / Clear / PropVariantChangeType / PropVariantGetElementCount */
    if (CASE("S134-WO-59.propsys_propvariant_copy_changetype_elemcount")) {
        typedef HRESULT (WINAPI *fn_pvct)(PROPVARIANT *, const PROPVARIANT *, int, VARTYPE);
        typedef ULONG   (WINAPI *fn_pvec)(const PROPVARIANT *);
        HMODULE hps = LoadLibraryW(L"propsys.dll");
        fn_pvct p_ct = hps ? (fn_pvct)GET(hps, "PropVariantChangeType") : NULL;
        fn_pvec p_ec = hps ? (fn_pvec)GET(hps, "PropVariantGetElementCount") : NULL;
        PROPVARIANT s, d, c;
        HRESULT h_cp, h_c1 = -1, h_c2 = -1, h_c3 = -1;
        ULONG ec_s = 99, ec_v = 99, got_u = 0;
        LONG got_i = -9;
        char gs[16] = "-";

        PropVariantInit(&s); PropVariantInit(&d); PropVariantInit(&c);
        s.vt = VT_LPWSTR;
        s.pwszVal = (LPWSTR)CoTaskMemAlloc(10);
        wcscpy(s.pwszVal, L"1234");
        h_cp = PropVariantCopy(&d, &s);

        if (p_ct) {
            h_c1 = p_ct(&c, &d, 0, VT_UI4);
            if (SUCCEEDED(h_c1)) got_u = c.ulVal;
            PropVariantClear(&c);

            s.vt = VT_EMPTY;
            PropVariantClear(&d);
            d.vt = VT_I4; d.lVal = -77;
            h_c2 = p_ct(&c, &d, 0, VT_LPWSTR);
            if (SUCCEEDED(h_c2) && c.pwszVal) w2a(c.pwszVal, gs, sizeof gs);
            PropVariantClear(&c);

            d.vt = VT_BOOL; d.boolVal = VARIANT_TRUE;
            h_c3 = p_ct(&c, &d, 0, VT_I4);
            if (SUCCEEDED(h_c3)) got_i = c.lVal;
            PropVariantClear(&c);
        }
        if (p_ec) {
            ULONG arr[3] = { 1, 2, 3 };
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_I4; pv.lVal = 5;
            ec_s = p_ec(&pv);
            pv.vt = VT_VECTOR | VT_UI4; pv.caul.cElems = 3; pv.caul.pElems = arr;
            ec_v = p_ec(&pv);
        }
        PropVariantClear(&d);
        /* free original s.pwszVal via PropVariantClear if not cleared */
        if (s.vt != VT_EMPTY) PropVariantClear(&s);
        else CoTaskMemFree(s.pwszVal);
        if (hps) FreeLibrary(hps);

        g_ret = 1; g_err = 0;
        ROW("cp=%08lX c1=%08lX:%lu c2=%08lX:%s c3=%08lX:%ld ec=%lu,%lu",
            (unsigned long)h_cp, (unsigned long)h_c1, (unsigned long)got_u,
            (unsigned long)h_c2, gs, (unsigned long)h_c3, (long)got_i,
            (unsigned long)ec_s, (unsigned long)ec_v);
    }

    /* S134-WO-60: CLSIDFromString vs IIDFromString (ProgID/braces/len), StringFromGUID2 (38 vs 39), ProgIDFromCLSID */
    if (CASE("S134-WO-60.ole32_clsid_iid_stringfromguid2_progid_edges")) {
        CLSID cl1, cl2, cl3;
        IID ii1, ii2;
        static const GUID g_unk = { 0x11112222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC } };
        HRESULT h_nob, h_lc, h_tr, h_iid_nb, h_iid_pr, h_pid;
        WCHAR gbuf[40] = {0};
        LPOLESTR pid = NULL;
        int n38, n39;

        h_nob = CLSIDFromString(L"11112222-3333-4444-5566-778899AABBCC", &cl1); /* no braces */
        h_lc  = CLSIDFromString(L"{11112222-3333-4444-5566-778899aabbcc}", &cl2); /* lowercase */
        h_tr  = CLSIDFromString(L"{11112222-3333-4444-5566-778899AABBCC}x", &cl3); /* trailing char */
        h_iid_nb = IIDFromString(L"11112222-3333-4444-5566-778899AABBCC", &ii1);
        h_iid_pr = IIDFromString(L"NoSuch.ProgID.S134", &ii2);
        n38 = StringFromGUID2(&g_unk, gbuf, 38); /* needs 39 incl NUL -> 0 */
        n39 = StringFromGUID2(&g_unk, gbuf, 39);
        h_pid = ProgIDFromCLSID(&g_unk, &pid);
        if (pid) CoTaskMemFree(pid);

        g_ret = 1; g_err = 0;
        ROW("cl=nb:%08lX,lc:%08lX:%d,tr:%08lX ii=nb:%08lX,pr:%08lX s2=%d,%d pid=%08lX",
            (unsigned long)h_nob, (unsigned long)h_lc, IsEqualGUID(&cl2, &g_unk), (unsigned long)h_tr,
            (unsigned long)h_iid_nb, (unsigned long)h_iid_pr, n38, n39, (unsigned long)h_pid);
    }

    /* S134-WO-61: CryptStringToBinaryW & CryptBinaryToStringW PEM header skip, HEXRAW, NOCRLF, whitespace */
    if (CASE("S134-WO-61.crypt32_string_binary_pem_header_hexraw_nocrlf")) {
        const WCHAR *pem = L"Junk prefix\r\n-----BEGIN CERTIFICATE-----\r\nAQID\tBA==\n-----END CERTIFICATE-----\r\n";
        BYTE out[16] = {0}, raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        DWORD cb = sizeof out, skip = 99, fl = 99;
        BOOL b_pem, b_hr, b_nc;
        WCHAR sbuf[64] = {0};
        char sh[32] = "-", sb[32] = "-";
        DWORD cch;

        b_pem = CryptStringToBinaryW(pem, 0, CRYPT_STRING_BASE64HEADER, out, &cb, &skip, &fl);

        cch = 64;
        b_hr = CryptBinaryToStringW(raw, 4, CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF, sbuf, &cch);
        w2a(sbuf, sh, sizeof sh);

        cch = 64; memset(sbuf, 0, sizeof sbuf);
        b_nc = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, sbuf, &cch);
        w2a(sbuf, sb, sizeof sb);

        g_ret = 1; g_err = 0;
        ROW("pem=%d:cb=%lu,sk=%lu,fl=%lu:%02X%02X%02X%02X hr=%d:%s nc=%d:%s",
            b_pem, (unsigned long)cb, (unsigned long)skip, (unsigned long)fl,
            out[0], out[1], out[2], out[3], b_hr, sh, b_nc, sb);
    }

    /* S134-WO-62: CryptProtectData & CryptUnprotectData roundtrip, entropy mismatch, 0-byte payload */
    if (CASE("S134-WO-62.crypt32_dpapi_protect_unprotect_entropy_empty")) {
        BYTE msg[5] = { 'h', 'e', 'l', 'l', 'o' }, ent1[3] = { 1, 2, 3 }, ent2[3] = { 1, 2, 4 };
        DATA_BLOB inb = { 5, msg }, e1 = { 3, ent1 }, e2 = { 3, ent2 }, enc = {0}, dec = {0}, dec2 = {0};
        DATA_BLOB in0 = { 0, NULL }, enc0 = {0}, dec0 = {0};
        LPWSTR descr = NULL;
        BOOL p1, u_bad = 0, u_ok = 0, p0, u0 = 0;
        DWORD e_ubad = 0;
        char ds[32] = "-", bs[16] = "-", eb[16];

        p1 = CryptProtectData(&inb, L"S134Desc", &e1, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc);
        if (p1) {
            SetLastError(S134_SENT);
            u_bad = CryptUnprotectData(&enc, NULL, &e2, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec2);
            e_ubad = GetLastError();
            if (dec2.pbData) LocalFree(dec2.pbData);

            u_ok = CryptUnprotectData(&enc, &descr, &e1, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec);
            if (descr) { w2a(descr, ds, sizeof ds); LocalFree(descr); }
            if (dec.pbData && dec.cbData == 5) { memcpy(bs, dec.pbData, 5); bs[5] = 0; }
            if (dec.pbData) LocalFree(dec.pbData);
            LocalFree(enc.pbData);
        }

        p0 = CryptProtectData(&in0, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc0);
        if (p0) {
            u0 = CryptUnprotectData(&enc0, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec0);
            if (dec0.pbData) LocalFree(dec0.pbData);
            LocalFree(enc0.pbData);
        }

        g_ret = 1; g_err = 0;
        ROW("p1=%d bad=%d/%s ok=%d:%s:%s p0=%d,u0=%d:%lu",
            p1, u_bad, fe(e_ubad, eb), u_ok, ds, bs, p0, u0, (unsigned long)dec0.cbData);
    }

    /* S134-WO-63: CertOIDToAlgId / CertAlgIdToOID / CryptFindOIDInfo / CertNameToStrW */
    if (CASE("S134-WO-63.crypt32_oid_algid_findinfo_certnametostr")) {
        DWORD a_sha256 = CertOIDToAlgId("2.16.840.1.101.3.4.2.1");
        DWORD a_sha1   = CertOIDToAlgId("1.3.14.3.2.26");
        DWORD a_unk    = CertOIDToAlgId("1.2.3.4.5.99999");
        LPCSTR o_back  = CertAlgIdToOID(a_sha256);
        PCCRYPT_OID_INFO oi1 = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"2.16.840.1.101.3.4.2.1", 0);
        PCCRYPT_OID_INFO oi2 = CryptFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)L"sha256", 0);
        BYTE der[64] = {0};
        DWORD cb = sizeof der;
        WCHAR ns[64] = {0};
        char s_x500[48] = "-", s_simp[32] = "-";
        DWORD r_x500 = 0, r_simp = 0, r_sm = 0;

        if (CertStrToNameW(X509_ASN_ENCODING, L"CN=TestS134, O=Org", CERT_X500_NAME_STR, NULL, der, &cb, NULL)) {
            CERT_NAME_BLOB nb = { cb, der };
            r_x500 = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, ns, 64);
            w2a(ns, s_x500, sizeof s_x500);
            r_simp = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_SIMPLE_NAME_STR, ns, 64);
            w2a(ns, s_simp, sizeof s_simp);
            r_sm   = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_SIMPLE_NAME_STR, ns, 5);
        }

        g_ret = 1; g_err = 0;
        ROW("alg=%lX,%lX,%lX ob=%s oi=%d:%lX,%d:%lX n=%lu:%s|%lu:%s|sm:%lu",
            (unsigned long)a_sha256, (unsigned long)a_sha1, (unsigned long)a_unk,
            o_back ? o_back : "-",
            oi1 != NULL, oi1 ? (unsigned long)oi1->Algid : 0ul,
            oi2 != NULL, oi2 ? (unsigned long)oi2->Algid : 0ul,
            (unsigned long)r_x500, s_x500, (unsigned long)r_simp, s_simp, (unsigned long)r_sm);
    }

    /* S134-WO-64: BCrypt AES-128-CBC padding, AES-128-GCM tag verify & tamper (0xC000A002), HMAC-SHA256 */
    if (CASE("S134-WO-64.bcrypt_aes_cbc_gcm_tamper_and_hmac_sha256")) {
        typedef NTS (WINAPI *fn_oa)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_ca)(PVOID, ULONG);
        typedef NTS (WINAPI *fn_sp)(PVOID, LPCWSTR, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_gs)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dk)(PVOID);
        typedef NTS (WINAPI *fn_en)(PVOID, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
        typedef NTS (WINAPI *fn_ch)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_hd)(PVOID, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fh)(PVOID, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dh)(PVOID);
        typedef struct {
            ULONG cbSize, dwInfoVersion;
            PUCHAR pbNonce; ULONG cbNonce;
            PUCHAR pbAuthData; ULONG cbAuthData;
            PUCHAR pbTag; ULONG cbTag;
            PUCHAR pbMacContext; ULONG cbMacContext;
            ULONG cbAAD; ULONGLONG cbData; ULONG dwFlags;
        } GCM_INFO;
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_oa p_oa = hbc ? (fn_oa)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_ca p_ca = hbc ? (fn_ca)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_sp p_sp = hbc ? (fn_sp)GET(hbc, "BCryptSetProperty") : NULL;
        fn_gs p_gs = hbc ? (fn_gs)GET(hbc, "BCryptGenerateSymmetricKey") : NULL;
        fn_dk p_dk = hbc ? (fn_dk)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_en p_en = hbc ? (fn_en)GET(hbc, "BCryptEncrypt") : NULL;
        fn_en p_de = hbc ? (fn_en)GET(hbc, "BCryptDecrypt") : NULL;
        fn_ch p_ch = hbc ? (fn_ch)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hd p_hd = hbc ? (fn_hd)GET(hbc, "BCryptHashData") : NULL;
        fn_fh p_fh = hbc ? (fn_fh)GET(hbc, "BCryptFinishHash") : NULL;
        fn_dh p_dh = hbc ? (fn_dh)GET(hbc, "BCryptDestroyHash") : NULL;
        NTS s_ce = -1, s_cd = -1, s_ge = -1, s_gd = -1, s_gt = -1, s_hm = -1;
        BYTE key[16] = {0}, iv[16] = {0}, pt[5] = { 'H','e','l','l','o' }, ct[32] = {0}, out[32] = {0};
        BYTE nonce[12] = {1,2,3,4,5,6,7,8,9,10,11,12}, tag[16] = {0}, mac[32] = {0};
        ULONG ccl = 0, cdl = 0, gcl = 0, gdl = 0;

        if (p_oa && p_ca && p_sp && p_gs && p_dk && p_en && p_de && p_ch && p_hd && p_fh && p_dh) {
            PVOID alg = NULL, hk = NULL;
            if (p_oa(&alg, L"AES", NULL, 0) == 0) {
                p_sp(alg, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", (ULONG)(wcslen(L"ChainingModeCBC") * 2 + 2), 0);
                if (p_gs(alg, &hk, NULL, 0, key, 16, 0) == 0) {
                    BYTE iv1[16] = {0}, iv2[16] = {0};
                    s_ce = p_en(hk, pt, 5, NULL, iv1, 16, ct, sizeof ct, &ccl, 1 /* BCRYPT_BLOCK_PADDING */);
                    s_cd = p_de(hk, ct, ccl, NULL, iv2, 16, out, sizeof out, &cdl, 1);
                    p_dk(hk); hk = NULL;
                }
                p_sp(alg, L"ChainingMode", (PUCHAR)L"ChainingModeGCM", (ULONG)(wcslen(L"ChainingModeGCM") * 2 + 2), 0);
                if (p_gs(alg, &hk, NULL, 0, key, 16, 0) == 0) {
                    GCM_INFO gi;
                    memset(&gi, 0, sizeof gi);
                    gi.cbSize = sizeof gi; gi.dwInfoVersion = 1;
                    gi.pbNonce = nonce; gi.cbNonce = 12;
                    gi.pbTag = tag; gi.cbTag = 16;
                    s_ge = p_en(hk, pt, 5, &gi, NULL, 0, ct, sizeof ct, &gcl, 0);
                    s_gd = p_de(hk, ct, gcl, &gi, NULL, 0, out, sizeof out, &gdl, 0);
                    tag[0] ^= 0xFF;
                    s_gt = p_de(hk, ct, gcl, &gi, NULL, 0, out, sizeof out, &gdl, 0);
                    p_dk(hk);
                }
                p_ca(alg, 0); alg = NULL;
            }
            /* HMAC-SHA256 RFC 4231 test case 2: key="Jefe", data="what do ya want for nothing?" */
            if (p_oa(&alg, L"SHA256", NULL, 8 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */) == 0) {
                PVOID hh = NULL;
                BYTE hkey[4] = { 'J','e','f','e' };
                BYTE hmsg[]  = "what do ya want for nothing?";
                if (p_ch(alg, &hh, NULL, 0, hkey, 4, 0) == 0) {
                    p_hd(hh, hmsg, 28, 0);
                    s_hm = p_fh(hh, mac, 32, 0);
                    p_dh(hh);
                }
                p_ca(alg, 0);
            }
        }
        (void)iv;
        if (hbc) FreeLibrary(hbc);

        g_ret = 1; g_err = 0;
        ROW("cbc=%08lX:%lu,%08lX:%lu gcm=%08lX:%lu,%08lX:%lu,tmp=%08lX hmac=%08lX:%02X%02X%02X%02X",
            (unsigned long)s_ce, (unsigned long)ccl, (unsigned long)s_cd, (unsigned long)cdl,
            (unsigned long)s_ge, (unsigned long)gcl, (unsigned long)s_gd, (unsigned long)gdl,
            (unsigned long)s_gt, (unsigned long)s_hm, mac[0], mac[1], mac[2], mac[3]);
    }

    /* S134-WO-65: ReadClassStg / WriteClassStg / CreateItemMoniker / CreateFileMoniker / CommonPrefixWith */
    if (CASE("S134-WO-65.ole32_class_stg_and_item_file_monikers")) {
        static const GUID cl_t = { 0xAABBCCDD, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11, 0x22 } };
        IStorage *stg = NULL;
        ILockBytes *lb = NULL;
        CLSID got_cl = {0};
        HRESULT h_wc = -1, h_rc = -1, h_im1 = -1, h_im2 = -1, h_eq = -1, h_cp = -1;
        IMoniker *m1 = NULL, *m2 = NULL, *fm1 = NULL, *fm2 = NULL, *fmp = NULL;
        IBindCtx *bc = NULL;
        char d_im[32] = "-", d_cp[32] = "-";

        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
            if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                h_wc = WriteClassStg(stg, &cl_t);
                h_rc = ReadClassStg(stg, &got_cl);
                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }

        h_im1 = CreateItemMoniker(L"!", L"Sheet1", &m1);
        h_im2 = CreateItemMoniker(L"!", L"sheet1", &m2);
        if (m1 && m2) {
            h_eq = IMoniker_IsEqual(m1, m2);
            if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
                LPOLESTR dn = NULL;
                if (SUCCEEDED(IMoniker_GetDisplayName(m1, bc, NULL, &dn)) && dn) {
                    w2a(dn, d_im, sizeof d_im);
                    CoTaskMemFree(dn);
                }
            }
        }
        if (m1) IMoniker_Release(m1);
        if (m2) IMoniker_Release(m2);

        CreateFileMoniker(L"C:\\alpha\\beta\\f1.txt", &fm1);
        CreateFileMoniker(L"C:\\alpha\\beta\\f2.txt", &fm2);
        if (fm1 && fm2) {
            h_cp = IMoniker_CommonPrefixWith(fm1, fm2, &fmp);
            if (fmp && bc) {
                LPOLESTR dn = NULL;
                if (SUCCEEDED(IMoniker_GetDisplayName(fmp, bc, NULL, &dn)) && dn) {
                    w2a(dn, d_cp, sizeof d_cp);
                    CoTaskMemFree(dn);
                }
                IMoniker_Release(fmp);
            }
        }
        if (fm1) IMoniker_Release(fm1);
        if (fm2) IMoniker_Release(fm2);
        if (bc) IBindCtx_Release(bc);

        g_ret = 1; g_err = 0;
        ROW("stg=%08lX,%08lX:%d im=%08lX,%08lX,eq=%08lX:%s cp=%08lX:%s",
            (unsigned long)h_wc, (unsigned long)h_rc, IsEqualGUID(&got_cl, &cl_t),
            (unsigned long)h_im1, (unsigned long)h_im2, (unsigned long)h_eq, d_im,
            (unsigned long)h_cp, d_cp);
    }

    /* S134-WO-66: IGlobalInterfaceTable register/get/revoke/double-revoke/bad-cookie */
    if (CASE("S134-WO-66.ole32_global_interface_table_lifecycle")) {
        IGlobalInterfaceTable *git = NULL;
        IStream *st = NULL, *got = NULL;
        DWORD cookie = 0;
        HRESULT h_co, h_reg = -1, h_get = -1, h_rev1 = -1, h_rev2 = -1, h_bad = -1;

        h_co = CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER,
            &IID_IGlobalInterfaceTable, (void **)&git);
        if (SUCCEEDED(h_co) && git) {
            CreateStreamOnHGlobal(NULL, TRUE, &st);
            if (st) {
                h_reg = IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)st, &IID_IStream, &cookie);
                if (SUCCEEDED(h_reg)) {
                    h_get  = IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IStream, (void **)&got);
                    if (got) IStream_Release(got);
                    h_rev1 = IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie);
                    h_rev2 = IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie);
                }
                h_bad = IGlobalInterfaceTable_GetInterfaceFromGlobal(git, 0xDEAD0001u, &IID_IStream, (void **)&got);
                IStream_Release(st);
            }
            IGlobalInterfaceTable_Release(git);
        }

        g_ret = 1; g_err = 0;
        ROW("co=%08lX reg=%08lX:%d get=%08lX rev=%08lX,%08lX bad=%08lX",
            (unsigned long)h_co, (unsigned long)h_reg, cookie != 0,
            (unsigned long)h_get, (unsigned long)h_rev1, (unsigned long)h_rev2, (unsigned long)h_bad);
    }

    /* S134-WO-67: StgCreateDocfile IStorage dup stream, invalid chars, 32-char name limit, rename, destroy missing */
    if (CASE("S134-WO-67.ole32_istorage_stream_name_limits_dup_rename_destroy")) {
        IStorage *stg = NULL;
        ILockBytes *lb = NULL;
        IStream *s1 = NULL, *s2 = NULL;
        HRESULT h_c1 = -1, h_dup = -1, h_badc = -1, h_32 = -1, h_ren = -1, h_d1 = -1, h_d2 = -1;

        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
            if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                h_c1 = IStorage_CreateStream(stg, L"S1", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1);
                if (s1) IStream_Release(s1);
                h_dup = IStorage_CreateStream(stg, L"S1", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
                if (s2) { IStream_Release(s2); s2 = NULL; }
                h_badc = IStorage_CreateStream(stg, L"bad:name", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
                if (s2) { IStream_Release(s2); s2 = NULL; }
                /* 32-char name exceeds 31-char docfile limit -> STG_E_INVALIDNAME */
                h_32 = IStorage_CreateStream(stg, L"01234567890123456789012345678901", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
                if (s2) { IStream_Release(s2); s2 = NULL; }
                h_ren = IStorage_RenameElement(stg, L"S1", L"S2");
                h_d1  = IStorage_DestroyElement(stg, L"S2");
                h_d2  = IStorage_DestroyElement(stg, L"NoSuch");
                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }

        g_ret = 1; g_err = 0;
        ROW("c1=%08lX dup=%08lX badc=%08lX l32=%08lX ren=%08lX del=%08lX,%08lX",
            (unsigned long)h_c1, (unsigned long)h_dup, (unsigned long)h_badc, (unsigned long)h_32,
            (unsigned long)h_ren, (unsigned long)h_d1, (unsigned long)h_d2);
    }

    /* S134-WO-68: SystemTimeToVariantTime / VariantTimeToSystemTime negative-date & fractional-time quirk */
    if (CASE("S134-WO-68.oleaut_variant_time_negative_date_fraction_quirk")) {
        SYSTEMTIME st0 = { 1899, 12, 0, 30, 0, 0, 0, 0 };
        SYSTEMTIME st1 = { 1900, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME st_neg = { 1899, 12, 0, 29, 6, 0, 0, 0 }; /* -1.25 on Windows! */
        SYSTEMTIME back = {0};
        double d0 = -99, d1 = -99, dn = -99;
        INT r0, r1, rn, rb;

        r0 = SystemTimeToVariantTime(&st0, &d0);
        r1 = SystemTimeToVariantTime(&st1, &d1);
        rn = SystemTimeToVariantTime(&st_neg, &dn);
        rb = VariantTimeToSystemTime(-1.25, &back);

        g_ret = 1; g_err = 0;
        ROW("d0=%d:%.2f d1=%d:%.2f dn=%d:%.2f bk=%d:%04u-%02u-%02u_%02u:%02u",
            r0, d0, r1, d1, rn, dn, rb, back.wYear, back.wMonth, back.wDay, back.wHour, back.wMinute);
    }

    CoUninitialize();
}

/* =========================================================================
 * Group 6: s134_net_media_crt (S134-WO-69..82)
 * ========================================================================= */
static void grp_s134_net_media_crt(int arg)
{
    HMODULE hinet = LoadLibraryW(L"wininet.dll");
    HMODULE hhttp = LoadLibraryW(L"winhttp.dll");
    WSADATA wsa;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    /* S134-WO-69: InternetCrackUrlW weird edge URLs (IPv6, user:pass, file, about, scheme-only, port overflow) */
    if (CASE("S134-WO-69.wininet_crack_url_ipv6_file_about_port_edges")) {
        typedef struct {
            DWORD dwStructSize;
            LPWSTR lpszScheme; DWORD dwSchemeLength;
            int nScheme;
            LPWSTR lpszHostName; DWORD dwHostNameLength;
            WORD nPort;
            LPWSTR lpszUserName; DWORD dwUserNameLength;
            LPWSTR lpszPassword; DWORD dwPasswordLength;
            LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
            LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
        } UCW;
        typedef BOOL (WINAPI *fn_cu)(LPCWSTR, DWORD, DWORD, UCW *);
        fn_cu p_cu = hinet ? (fn_cu)GET(hinet, "InternetCrackUrlW") : NULL;
        const WCHAR *urls[6] = {
            L"http://[::1]:8080/p?q=1#f",
            L"http://usr:@example.com/a",
            L"file:///C:/dir/a.txt",
            L"about:blank",
            L"http://",
            L"http://host:70000/x"
        };
        char out[512] = {0};
        int pos = 0, i;

        if (p_cu) {
            for (i = 0; i < 6; i++) {
                WCHAR sch[16] = {0}, hst[32] = {0}, usr[16] = {0}, pth[32] = {0}, ext[16] = {0};
                UCW uc;
                BOOL ok; DWORD e; char eb[16], ah[32], ap[32];
                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.lpszScheme = sch; uc.dwSchemeLength = 16;
                uc.lpszHostName = hst; uc.dwHostNameLength = 32;
                uc.lpszUserName = usr; uc.dwUserNameLength = 16;
                uc.lpszUrlPath = pth; uc.dwUrlPathLength = 32;
                uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 16;
                SetLastError(S134_SENT);
                ok = p_cu(urls[i], 0, 0, &uc);
                e = GetLastError();
                w2a(hst, ah, sizeof ah); w2a(pth, ap, sizeof ap);
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d/%s:s=%d,h=%s,p=%u,u=%s",
                    i ? " " : "", i, ok, fe(e, eb), uc.nScheme, ah, (unsigned)uc.nPort, ap);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S134-WO-70: WinHttpCrackUrl deep edge URLs (IPv6, https default 443, ftp/ws unrecognized scheme 12006) */
    if (CASE("S134-WO-70.winhttp_crack_url_ipv6_schemes_and_decode")) {
        typedef struct {
            DWORD dwStructSize;
            LPWSTR lpszScheme; DWORD dwSchemeLength;
            int nScheme;
            LPWSTR lpszHostName; DWORD dwHostNameLength;
            WORD nPort;
            LPWSTR lpszUserName; DWORD dwUserNameLength;
            LPWSTR lpszPassword; DWORD dwPasswordLength;
            LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
            LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
        } WUC;
        typedef BOOL (WINAPI *fn_wcu)(LPCWSTR, DWORD, DWORD, WUC *);
        fn_wcu p_wcu = hhttp ? (fn_wcu)GET(hhttp, "WinHttpCrackUrl") : NULL;
        const WCHAR *urls[5] = {
            L"https://[::1]:8443/a%20b?k=v",
            L"https://user:pw@example.com",
            L"ftp://host/file",
            L"ws://host:9000/sock",
            L"http://host/a"
        };
        char out[512] = {0};
        int pos = 0, i;

        if (p_wcu) {
            for (i = 0; i < 5; i++) {
                WCHAR hst[32] = {0}, pth[32] = {0}, ext[16] = {0};
                WUC uc;
                BOOL ok; DWORD e; char eb[16], ah[32], ap[32];
                memset(&uc, 0, sizeof uc);
                uc.dwStructSize = sizeof uc;
                uc.lpszHostName = hst; uc.dwHostNameLength = 32;
                uc.lpszUrlPath = pth; uc.dwUrlPathLength = 32;
                uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 16;
                SetLastError(S134_SENT);
                ok = p_wcu(urls[i], 0, i == 0 ? 0x10000000u /* ICU_DECODE */ : 0, &uc);
                e = GetLastError();
                w2a(hst, ah, sizeof ah); w2a(pth, ap, sizeof ap);
                pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d/%s:s=%d,h=%s,p=%u,u=%s",
                    i ? " " : "", i, ok, fe(e, eb), uc.nScheme, ah, (unsigned)uc.nPort, ap);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S134-WO-71: WinMM mmioOpenW memory RIFF odd-size chunk pad, mmioDescend missing, mmioStringToFOURCCW */
    if (CASE("S134-WO-71.winmm_mmio_memory_riff_odd_pad_and_fourcc")) {
        FOURCC f1 = mmioStringToFOURCCW(L"ab", 0);
        FOURCC f2 = mmioStringToFOURCCW(L"ab", MMIO_TOUPPER);
        char mem[256] = {0};
        MMIOINFO mi;
        HMMIO hm;
        MMRESULT r_cr = 99, r_as = 99, r_d1 = 99, r_d2 = 99, r_dm = 99;
        DWORD csz = 0, rsz = 0;

        memset(&mi, 0, sizeof mi);
        mi.fccIOProc = FOURCC_MEM;
        mi.pchBuffer = mem;
        mi.cchBuffer = sizeof mem;
        hm = mmioOpenW(NULL, &mi, MMIO_READWRITE);
        if (hm) {
            MMCKINFO riff, sub;
            memset(&riff, 0, sizeof riff);
            riff.fccType = mmioFOURCC('W','A','V','E');
            mmioCreateChunk(hm, &riff, MMIO_CREATERIFF);

            memset(&sub, 0, sizeof sub);
            sub.ckid = mmioFOURCC('d','a','t','a');
            r_cr = mmioCreateChunk(hm, &sub, 0);
            mmioWrite(hm, "ABC", 3); /* odd size -> ascend must pad 1 byte! */
            r_as = mmioAscend(hm, &sub, 0);
            mmioAscend(hm, &riff, 0);

            mmioSeek(hm, 0, SEEK_SET);
            memset(&riff, 0, sizeof riff); riff.fccType = mmioFOURCC('W','A','V','E');
            r_d1 = mmioDescend(hm, &riff, NULL, MMIO_FINDRIFF);
            rsz = riff.cksize;

            memset(&sub, 0, sizeof sub); sub.ckid = mmioFOURCC('d','a','t','a');
            r_d2 = mmioDescend(hm, &sub, &riff, MMIO_FINDCHUNK);
            csz = sub.cksize;

            memset(&sub, 0, sizeof sub); sub.ckid = mmioFOURCC('N','O','P','E');
            r_dm = mmioDescend(hm, &sub, &riff, MMIO_FINDCHUNK);
            mmioClose(hm, 0);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX,%08lX cr=%u as=%u d=%u:%lu,%u:%lu,m=%u",
            (unsigned long)f1, (unsigned long)f2, r_cr, r_as,
            r_d1, (unsigned long)rsz, r_d2, (unsigned long)csz, r_dm);
    }

    /* S134-WO-72: WinMM waveOutGetDevCapsW bad ID, waveOutGetErrorTextW, timeGetDevCaps, timeBegin/EndPeriod */
    if (CASE("S134-WO-72.winmm_waveout_errors_and_time_period_edges")) {
        WAVEOUTCAPSW wc;
        WCHAR eb[64] = {0};
        TIMECAPS tc;
        MMRESULT r_cap = waveOutGetDevCapsW(0xFFFFFFFEu, &wc, sizeof wc);
        MMRESULT r_et0 = waveOutGetErrorTextW(MMSYSERR_NOERROR, eb, 64);
        MMRESULT r_etb = waveOutGetErrorTextW(9999, eb, 64);
        MMRESULT r_tc_bad = timeGetDevCaps(&tc, 4);
        MMRESULT r_tc_ok  = timeGetDevCaps(&tc, sizeof tc);
        MMRESULT r_tb0 = timeBeginPeriod(0);
        MMRESULT r_tb1 = timeBeginPeriod(1);
        MMRESULT r_te1 = timeEndPeriod(1);
        MMRESULT r_te2 = timeEndPeriod(1); /* unbalanced */
        DWORD t1 = timeGetTime();

        g_ret = 1; g_err = 0;
        ROW("cap=%u et=%u,%u tc=%u,%u:%d tb=%u,%u te=%u,%u tgt=%d",
            r_cap, r_et0, r_etb, r_tc_bad, r_tc_ok,
            (tc.wPeriodMin >= 1 && tc.wPeriodMax >= tc.wPeriodMin),
            r_tb0, r_tb1, r_te1, r_te2, t1 != 0);
    }

    /* S134-WO-73: WinMM aux/midi/mixer/joy bad IDs, mciGetErrorStringW, mmioInstallIOProcW */
    if (CASE("S134-WO-73.winmm_aux_midi_mixer_joy_mci_ioproc_edges")) {
        AUXCAPSW ac;
        MIDIOUTCAPSW mc;
        MIXERCAPSW xc;
        JOYINFOEX jx;
        WCHAR eb[64] = {0};
        MMRESULT r_aux = auxGetDevCapsW(0xFFFFFFFEu, &ac, sizeof ac);
        MMRESULT r_mid = midiOutGetDevCapsW(0xFFFFFFFEu, &mc, sizeof mc);
        MMRESULT r_mix = mixerGetDevCapsW(0xFFFFFFFEu, &xc, sizeof xc);
        MMRESULT r_joy;
        BOOL mci_ok, mci_bad;
        LPMMIOPROC p_find0, p_rem0;

        memset(&jx, 0, sizeof jx); jx.dwSize = sizeof jx; jx.dwFlags = JOY_RETURNALL;
        r_joy = joyGetPosEx(99, &jx);
        mci_ok  = mciGetErrorStringW(257 /* MCIERR_INVALID_DEVICE_ID */, eb, 64);
        mci_bad = mciGetErrorStringW(99999, eb, 64);
        p_find0 = mmioInstallIOProcW(mmioFOURCC('S','1','3','4'), NULL, MMIO_FINDPROC);
        p_rem0  = mmioInstallIOProcW(mmioFOURCC('S','1','3','4'), NULL, MMIO_REMOVEPROC);

        g_ret = 1; g_err = 0;
        ROW("bad=%u,%u,%u,%u mci=%d,%d iop=%d,%d",
            r_aux, r_mid, r_mix, r_joy, mci_ok, mci_bad, p_find0 != NULL, p_rem0 != NULL);
    }

    /* S134-WO-74: AVIFIL32 / MSVFW32 AVIFileOpenW missing, ICOpen nonexistent, DrawDibOpen/Close */
    if (CASE("S134-WO-74.media_avifil32_and_msvfw32_edges")) {
        typedef void    (WINAPI *fn_v)(void);
        typedef HRESULT (WINAPI *fn_ao)(void **, LPCWSTR, UINT, const CLSID *);
        typedef HANDLE  (WINAPI *fn_ico)(DWORD, DWORD, UINT);
        typedef HANDLE  (WINAPI *fn_ddo)(void);
        typedef BOOL    (WINAPI *fn_ddc)(HANDLE);
        HMODULE havi = LoadLibraryW(L"avifil32.dll");
        HMODULE hvfw = LoadLibraryW(L"msvfw32.dll");
        HRESULT h_mis = -1;
        int ic_null = -1, dd_ok = -1, dd_cl = -1;

        if (havi) {
            fn_v p_init = (fn_v)GET(havi, "AVIFileInit");
            fn_v p_exit = (fn_v)GET(havi, "AVIFileExit");
            fn_ao p_open = (fn_ao)GET(havi, "AVIFileOpenW");
            if (p_init && p_exit && p_open) {
                void *pf = NULL;
                WCHAR mp[MAX_PATH];
                path_in(mp, L"no_such_s134.avi");
                p_init();
                h_mis = p_open(&pf, mp, OF_READ, NULL);
                if (pf) com_rel(pf);
                p_exit();
            }
            FreeLibrary(havi);
        }
        if (hvfw) {
            fn_ico p_ico = (fn_ico)GET(hvfw, "ICOpen");
            fn_ddo p_ddo = (fn_ddo)GET(hvfw, "DrawDibOpen");
            fn_ddc p_ddc = (fn_ddc)GET(hvfw, "DrawDibClose");
            if (p_ico) ic_null = (p_ico(mmioFOURCC('v','i','d','c'), mmioFOURCC('Z','Z','Z','Z'), 1) == NULL);
            if (p_ddo && p_ddc) {
                HANDLE hdd = p_ddo();
                dd_ok = (hdd != NULL);
                if (hdd) dd_cl = p_ddc(hdd);
            }
            FreeLibrary(hvfw);
        }

        g_ret = 1; g_err = 0;
        ROW("avi=%08lX ic=%d dd=%d,%d", (unsigned long)h_mis, ic_null, dd_ok, dd_cl);
    }

    /* S134-WO-75: Rpcrt4 UuidFromStringW(NULL/braces/valid), UuidToStringW, UuidCompare, UuidIsNil */
    if (CASE("S134-WO-75.rpcrt4_uuid_from_string_null_braces_compare")) {
        typedef LONG (WINAPI *fn_ufs)(const WCHAR *, UUID *);
        typedef LONG (WINAPI *fn_uts)(const UUID *, WCHAR **);
        typedef LONG (WINAPI *fn_rsf)(WCHAR **);
        typedef int  (WINAPI *fn_ucm)(UUID *, UUID *, LONG *);
        typedef int  (WINAPI *fn_uin)(UUID *, LONG *);
        HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
        fn_ufs p_ufs = hrpc ? (fn_ufs)GET(hrpc, "UuidFromStringW") : NULL;
        fn_uts p_uts = hrpc ? (fn_uts)GET(hrpc, "UuidToStringW") : NULL;
        fn_rsf p_rsf = hrpc ? (fn_rsf)GET(hrpc, "RpcStringFreeW") : NULL;
        fn_ucm p_ucm = hrpc ? (fn_ucm)GET(hrpc, "UuidCompare") : NULL;
        fn_uin p_uin = hrpc ? (fn_uin)GET(hrpc, "UuidIsNil") : NULL;
        LONG r_nul = -1, r_brc = -1, r_ok = -1, r_ts = -1, st_c = -1, st_n = -1;
        int is_n = -1, cmp_lt = -9, cmp_eq = -9;
        char su[48] = "-";

        if (p_ufs && p_uts && p_rsf && p_ucm && p_uin) {
            UUID u1, u2;
            WCHAR *ws = NULL;
            memset(&u1, 0xAA, sizeof u1);
            r_nul = p_ufs(NULL, &u1);
            is_n  = p_uin(&u1, &st_n);
            r_brc = p_ufs(L"{11112222-3333-4444-5566-778899AABBCC}", &u2);
            r_ok  = p_ufs(L"11112222-3333-4444-5566-778899aabbcc", &u2);
            r_ts  = p_uts(&u2, &ws);
            if (ws) { w2a(ws, su, sizeof su); p_rsf(&ws); }
            cmp_lt = p_ucm(&u1, &u2, &st_c);
            cmp_eq = p_ucm(&u2, &u2, &st_c);
        }
        if (hrpc) FreeLibrary(hrpc);

        g_ret = 1; g_err = 0;
        ROW("nul=%ld:%d:%ld brc=%ld ok=%ld ts=%ld:%s cmp=%d,%d",
            (long)r_nul, is_n, (long)st_n, (long)r_brc, (long)r_ok, (long)r_ts, su, cmp_lt, cmp_eq);
    }

    /* S134-WO-76: Winsock2 select(0,NULL), WSAPoll(INVALID_SOCKET), WSAEventSelect bad socket & loopback */
    if (CASE("S134-WO-76.ws2_select_wsapoll_wsaeventselect_edges")) {
        struct timeval tv = { 0, 0 };
        fd_set empty;
        int s1, s2, p_inv = -9;
        DWORD e1, e2, e_es;
        WSAPOLLFD pfd;
        WSAEVENT ev = WSACreateEvent();
        int es_bad = -9;
        char b[3][16];

        WSASetLastError(S134_SENT); s1 = select(0, NULL, NULL, NULL, &tv); e1 = (DWORD)WSAGetLastError();
        FD_ZERO(&empty);
        WSASetLastError(S134_SENT); s2 = select(0, &empty, NULL, NULL, &tv); e2 = (DWORD)WSAGetLastError();

        pfd.fd = INVALID_SOCKET; pfd.events = POLLRDNORM; pfd.revents = 0;
        p_inv = WSAPoll(&pfd, 1, 0);

        WSASetLastError(S134_SENT); es_bad = WSAEventSelect(INVALID_SOCKET, ev, FD_READ); e_es = (DWORD)WSAGetLastError();
        if (ev) WSACloseEvent(ev);

        g_ret = 1; g_err = 0;
        ROW("sel=%d/%s,%d/%s poll=%d:%04X es=%d/%s",
            s1, fe(e1, b[0]), s2, fe(e2, b[1]), p_inv, (unsigned)pfd.revents, es_bad, fe(e_es, b[2]));
    }

    /* S134-WO-77: Winsock2 UDP loopback WSAEMSGSIZE truncation & MSG_PEEK non-consumption */
    if (CASE("S134-WO-77.ws2_udp_loopback_msgsize_peek_and_consume")) {
        SOCKET sr = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET ss = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        int r_pk = -9, r_tr = -9, r_fl = -9;
        DWORD e_pk = 0, e_tr = 0;
        char b1[8] = {0}, b2[8] = {0}, b3[32] = {0}, eb[2][16];

        if (sr != INVALID_SOCKET && ss != INVALID_SOCKET) {
            struct sockaddr_in sa;
            int sl = (int)sizeof sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(sr, (struct sockaddr *)&sa, sizeof sa) == 0 &&
                getsockname(sr, (struct sockaddr *)&sa, &sl) == 0) {
                const char *msg = "0123456789ABCDEF0123456789ABCDEF";
                sendto(ss, msg, 32, 0, (struct sockaddr *)&sa, sizeof sa);

                /* MSG_PEEK into 8-byte buffer -> -1 / WSAEMSGSIZE (10040), fills 8 bytes, keeps datagram */
                WSASetLastError(S134_SENT);
                r_pk = recv(sr, b1, 8, MSG_PEEK);
                e_pk = (DWORD)WSAGetLastError();

                /* Full recv still gets all 32 bytes */
                r_fl = recv(sr, b3, 32, 0);

                /* Send second datagram and truncate without MSG_PEEK -> 10040, fills 8 bytes, consumes */
                sendto(ss, msg, 32, 0, (struct sockaddr *)&sa, sizeof sa);
                WSASetLastError(S134_SENT);
                r_tr = recv(sr, b2, 8, 0);
                e_tr = (DWORD)WSAGetLastError();
            }
        }
        if (sr != INVALID_SOCKET) closesocket(sr);
        if (ss != INVALID_SOCKET) closesocket(ss);

        g_ret = 1; g_err = 0;
        ROW("pk=%d/%s:%.4s fl=%d:%.4s tr=%d/%s:%.4s",
            r_pk, fe(e_pk, eb[0]), b1, r_fl, b3, r_tr, fe(e_tr, eb[1]), b2);
    }

    /* S134-WO-78: UCRT swprintf %ls/%hs/%S/%C, %.0f banker's rounding, %#g, _scprintf, strtod hex/nan/inf */
    if (CASE("S134-WO-78.ucrt_printf_width_rounding_scprintf_strtod")) {
        WCHAR wb[64] = {0};
        char ab[64] = {0}, sw[64] = "-";
        const char *sc_fmt = "a=%I64d b=%#g";
        int n_sc = _scprintf(sc_fmt, (long long)-123456789012LL, 2.0);
        double h = strtod("0x1.8p1", NULL);
        double infv = strtod("inf", NULL);
        double nanv = strtod("nan", NULL);

        _snwprintf(wb, 64, L"%hs|%ls|%.0f|%.0f|%#g", "nar", L"wid", 2.5, 3.5, 2.0);
        w2a(wb, sw, sizeof sw);
        snprintf(ab, sizeof ab, "%.0f|%.0f|%#g", 2.5, 3.5, 2.0);

        g_ret = 1; g_err = 0;
        ROW("sc=%d w=%s a=%s hex=%.1f inf=%d nan=%d",
            n_sc, sw, ab, h, isinf(infv) != 0, isnan(nanv) != 0);
    }

    /* S134-WO-79: UCRT strftime %#d Windows flag, _mktime64 pre-1970 & overflow normalization, shortbuf */
    if (CASE("S134-WO-79.ucrt_strftime_win_hash_flag_and_mktime64")) {
        struct tm t;
        char b1[64] = {0}, b2[4] = {0};
        size_t n1, n2;
        __time64_t t_pre, t_norm;

        memset(&t, 0, sizeof t);
        t.tm_year = 2025 - 1900; t.tm_mon = 2; t.tm_mday = 5; t.tm_hour = 9; t.tm_min = 4; t.tm_sec = 7;
        t.tm_wday = 3; t.tm_yday = 63;
        const char *sf_fmt = "%Y-%#m-%#d %#H:%M:%S";
        n1 = strftime(b1, sizeof b1, sf_fmt, &t);
        n2 = strftime(b2, sizeof b2, "%Y-%m-%d", &t); /* too small -> 0 */

        memset(&t, 0, sizeof t);
        t.tm_year = 69; t.tm_mon = 0; t.tm_mday = 1; /* 1969 -> -1 on Windows UCRT! */
        t_pre = _mktime64(&t);

        memset(&t, 0, sizeof t);
        t.tm_year = 125; t.tm_mon = 0; t.tm_mday = 32; /* Jan 32 -> Feb 1 */
        t.tm_isdst = -1;
        t_norm = _mktime64(&t);

        g_ret = 1; g_err = 0;
        ROW("sf=%u:%s sm=%u pre=%lld norm=%d:%d-%d",
            (unsigned)n1, b1, (unsigned)n2, (long long)t_pre, t_norm > 0, t.tm_mon, t.tm_mday);
    }

    /* S134-WO-80: GetLocaleInfoEx LOCALE_RETURN_NUMBER shortbuf, IsValidCodePage(0), GetCPInfoExW(65001) */
    if (CASE("S134-WO-80.nls_locale_info_ex_num_valid_cp_and_cpinfoex")) {
        DWORD num = 0, e_sm = 0;
        WCHAR dec_en[8] = {0}, dec_de[8] = {0};
        char se[8] = "-", sd[8] = "-", eb[16];
        int r_sm, r_ok;
        BOOL cp0, cp65001, cpi_ok;
        CPINFOEXW cpi;

        SetLastError(S134_SENT);
        r_sm = GetLocaleInfoEx(L"en-US", LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, 1); /* needs 2 WCHARs */
        e_sm = GetLastError();
        r_ok = GetLocaleInfoEx(L"en-US", LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, 2);

        GetLocaleInfoEx(L"en-US", LOCALE_SDECIMAL, dec_en, 8); w2a(dec_en, se, sizeof se);
        GetLocaleInfoEx(L"de-DE", LOCALE_SDECIMAL, dec_de, 8); w2a(dec_de, sd, sizeof sd);

        cp0 = IsValidCodePage(0);
        cp65001 = IsValidCodePage(65001);
        memset(&cpi, 0, sizeof cpi);
        cpi_ok = GetCPInfoExW(65001, 0, &cpi);

        g_ret = 1; g_err = 0;
        ROW("sm=%d/%s ok=%d:%lX dec=%s,%s cp=%d,%d cpi=%d:%u,%u",
            r_sm, fe(e_sm, eb), r_ok, (unsigned long)num, se, sd,
            cp0, cp65001, cpi_ok, cpi.MaxCharSize, cpi.CodePage);
    }

    /* S134-WO-81: CreateActCtxW / GetCurrentActCtx / DeactivateActCtx / FindActCtxSectionStringW edges */
    if (CASE("S134-WO-81.k32_actctx_invalid_cbsize_missing_and_deactivate")) {
        ACTCTXW ac;
        HANDLE h1, h2, cur = (HANDLE)(ULONG_PTR)0x1234;
        DWORD e1 = 0, e2 = 0, e3 = 0;
        BOOL gcur, deact;
        char b[3][16];

        memset(&ac, 0, sizeof ac); ac.cbSize = 4;
        SetLastError(S134_SENT); h1 = CreateActCtxW(&ac); e1 = GetLastError();

        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = L"C:\\s134_no_such_manifest.xml";
        SetLastError(S134_SENT); h2 = CreateActCtxW(&ac); e2 = GetLastError();

        gcur = GetCurrentActCtx(&cur);
        if (cur && cur != (HANDLE)(ULONG_PTR)0x1234) ReleaseActCtx(cur);

        {
            DWORD exc_dea = 0;
            g_exc = 0;
            SetLastError(S134_SENT);
            TRY deact = DeactivateActCtx(0, 0xDEADBEEF); e3 = GetLastError(); CATCH
            exc_dea = g_exc; g_exc = 0;

            g_ret = 1; g_err = 0;
            ROW("cb=%d/%s mis=%d/%s cur=%d:%d dea=%d/%s/x:%08lX",
                h1 != INVALID_HANDLE_VALUE, fe(e1, b[0]),
                h2 != INVALID_HANDLE_VALUE, fe(e2, b[1]),
                gcur, cur == NULL, deact, fe(e3, b[2]), (unsigned long)exc_dea);
        }
    }

    /* S134-WO-82: Console input/output APIs on NUL vs Pipe vs File vs INVALID_HANDLE_VALUE (extends S133-OPEN-7) */
    if (CASE("S134-WO-82.k32_console_apis_on_nul_pipe_file_invalid")) {
        HANDLE hnul, hpr = NULL, hpw = NULL, hf;
        WCHAR fp[MAX_PATH];
        HANDLE hs[4];
        char out[512] = {0};
        int pos = 0, i;

        hnul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CreatePipe(&hpr, &hpw, NULL, 0);
        path_in(fp, L"con82.txt");
        write_file_bytes(fp, "a", 1);
        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

        hs[0] = hnul; hs[1] = hpr; hs[2] = hf; hs[3] = INVALID_HANDLE_VALUE;
        for (i = 0; i < 4; i++) {
            DWORD n = 0, rd = 0, wr = 0, e1, e2, e3, e4;
            INPUT_RECORD ir;
            BOOL r1, r2, r3, r4;
            char eb[4][16];
            memset(&ir, 0, sizeof ir);
            SetLastError(S134_SENT); r1 = GetNumberOfConsoleInputEvents(hs[i], &n); e1 = GetLastError();
            SetLastError(S134_SENT); r2 = PeekConsoleInputW(hs[i], &ir, 1, &rd); e2 = GetLastError();
            SetLastError(S134_SENT); r3 = WriteConsoleInputW(hs[i], &ir, 1, &wr); e3 = GetLastError();
            SetLastError(S134_SENT); r4 = SetConsoleTextAttribute(hs[i], 7); e4 = GetLastError();
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:%d/%s,%d/%s,%d/%s,%d/%s",
                i ? " " : "", i, r1, fe(e1, eb[0]), r2, fe(e2, eb[1]), r3, fe(e3, eb[2]), r4, fe(e4, eb[3]));
        }

        if (hnul != INVALID_HANDLE_VALUE) CloseHandle(hnul);
        if (hpr) CloseHandle(hpr);
        if (hpw) CloseHandle(hpw);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    WSACleanup();
    if (hhttp) FreeLibrary(hhttp);
    if (hinet) FreeLibrary(hinet);
}

static const Group g_groups[] = {
    { "env",               grp_env,               0, 0, 15000 },
    { "s134_reprobe",      grp_s134_reprobe,      0, 0, 20000 },
    { "s134_fs_nt",        grp_s134_fs_nt,        0, 0, 20000 },
    { "s134_shell_shlwapi",grp_s134_shell_shlwapi,0, 0, 20000 },
    { "s134_ui_gdi",       grp_s134_ui_gdi,       0, 0, 20000 },
    { "s134_com_ole_crypto",grp_s134_com_ole_crypto,0, 0, 20000 },
    { "s134_net_media_crt",grp_s134_net_media_crt,0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s134");
}
