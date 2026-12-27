/*
 * sweep125_oracle.c - Sweep 125 Windows 11 26100 Re-Probes & Untapped Leniency Oracle (80 probes)
 *
 *   S125-RP-01..15: Mandatory S123/S124 diagnostic micro-probes, sibling checks & crash-free re-probes.
 *   S125-WO-16..80: Brand-new Win11 leniency & real-OSS pattern probes across 6 untapped domains.
 *
 * Strict C11 compatibility for BOTH MSVC VS 2026 (cl /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <tlhelp32.h>
#include <limits.h>
#include <ole2.h>
#include <oleauto.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#endif

/* ==== Common Constants & Helpers ==== */
#define S125_SENTINEL 0x13572468u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S125_SENTINEL || e == SEED) { strcpy(buf, "kept"); return buf; }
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

static void a_sanitize(const char *s, char *dst, int cap)
{
    int i = 0;
    if (!s) { dst[0] = 0; return; }
    while (s[i] && i < cap - 1) {
        unsigned char c = (unsigned char)s[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static HWND make_hidden_wnd(HWND parent, int x, int y, int w, int h)
{
    static int reg_done = 0;
    DWORD style = parent ? WS_CHILD : WS_OVERLAPPEDWINDOW;
    if (!reg_done) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S125HiddenWnd";
        RegisterClassW(&wc);
        reg_done = 1;
    }
    return CreateWindowExW(0, L"S125HiddenWnd", L"S125", style,
                           x, y, w, h, parent, NULL, GetModuleHandleW(NULL), NULL);
}

static HFONT make_arial_font(int h)
{
    LOGFONTW lf;
    memset(&lf, 0, sizeof lf);
    lf.lfHeight = -h;
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    wcscpy(lf.lfFaceName, L"Arial");
    return CreateFontIndirectW(&lf);
}

static void reg_subkey_path(WCHAR *out, size_t cch, const WCHAR *leaf)
{
    _snwprintf(out, cch, L"Software\\TitaniaS125_%lu\\%ls",
               (unsigned long)GetCurrentProcessId(), leaf);
    out[cch - 1] = 0;
}

static void reg_cleanup_root(void)
{
    WCHAR root[128];
    typedef LONG (WINAPI *fn_dt)(HKEY, const WCHAR *);
    HMODULE hadv = GetModuleHandleW(L"advapi32.dll");
    fn_dt dt = hadv ? (fn_dt)GET(hadv, "RegDeleteTreeW") : NULL;
    _snwprintf(root, 128, L"Software\\TitaniaS125_%lu", (unsigned long)GetCurrentProcessId());
    root[127] = 0;
    if (dt) dt(HKEY_CURRENT_USER, root);
    else RegDeleteKeyW(HKEY_CURRENT_USER, root);
}

/* ==== Group 1: S125-RP-01..07 (SDDL, Secur32, Shcore, Userenv, PowrProf, DWM) ==== */

#pragma pack(push, 1)
typedef struct {
    UINT32 cbSize;
    BYTE rest[288];
} S125_DWM_TIMING;
#pragma pack(pop)
_Static_assert(sizeof(S125_DWM_TIMING) == 292, "S125_DWM_TIMING size");

static void grp_rp_sec_sys(int arg)
{
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    HMODULE hsec = LoadLibraryW(L"secur32.dll");
    HMODULE hshc = LoadLibraryW(L"shcore.dll");
    HMODULE hue  = LoadLibraryW(L"userenv.dll");
    HMODULE hpp  = LoadLibraryW(L"powrprof.dll");
    HMODULE hdwm = LoadLibraryW(L"dwmapi.dll");
    (void)arg;

    if (CASE("S125-RP-01.sddl_error_split")) {
        typedef BOOL (WINAPI *fn_sddl)(const WCHAR *, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
        fn_sddl cvt = hadv ? (fn_sddl)GET(hadv, "ConvertStringSecurityDescriptorToSecurityDescriptorW") : NULL;
        static const WCHAR *const cases[8] = {
            L"D:(Q;;GA;;;WD)",
            L"D:(A;;GA;;WD)",
            L"D:(BAD;;;WD)",
            L"D:(A;;GA;;;WD;extra)",
            L"D:(A;;GA;;;;WD)",
            L"D:",
            L"D:P",
            L"d:(a;;ga;;;wd)"
        };
        int ok[8] = { 0 };
        DWORD er[8] = { 0 };
        ULONG sz[8] = { 0 };
        char es[8][16];
        int i;

        for (i = 0; i < 8; i++) {
            PSECURITY_DESCRIPTOR sd = NULL;
            ULONG s = 0;
            er[i] = S125_SENTINEL;
            if (cvt) {
                SetLastError(S125_SENTINEL);
                ok[i] = cvt(cases[i], 1 /* SDDL_REVISION_1 */, &sd, &s) ? 1 : 0;
                er[i] = GetLastError();
                sz[i] = s;
                if (sd) LocalFree(sd);
            }
            fmt_err(er[i], es[i]);
        }
        g_ret = 1; g_err = 0;
        ROW("q5=%d/%s a4=%d/%s b3=%d/%s x6=%d/%s e6=%d/%s emp=%d/%s/%lu dp=%d/%s/%lu low=%d/%s/%lu",
            ok[0], es[0], ok[1], es[1], ok[2], es[2], ok[3], es[3], ok[4], es[4],
            ok[5], es[5], (unsigned long)sz[5],
            ok[6], es[6], (unsigned long)sz[6],
            ok[7], es[7], (unsigned long)sz[7]);
    }

    if (CASE("S125-RP-02.getusernameex_formats")) {
        typedef BOOLEAN (WINAPI *fn_gune)(int, WCHAR *, PULONG);
        fn_gune gune = hsec ? (fn_gune)GET(hsec, "GetUserNameExW") : NULL;
        WCHAR buf[256];
        ULONG sz0 = 256, need = 0, szsm = 2, szok = 256, szb1 = 256, szb2 = 256;
        int o0 = 0, os0 = 0, osm = 0, ook = 0, ob1 = 0, ob2 = 0;
        DWORD e0 = S125_SENTINEL, es0 = S125_SENTINEL, esm = S125_SENTINEL;
        DWORD eok = S125_SENTINEL, eb1 = S125_SENTINEL, eb2 = S125_SENTINEL;
        int b0 = 0, eqlen = 0, eqneed = 0;
        char s0[16], ss0[16], ssm[16], sok[16], sb1[16], sb2[16];

        memset(buf, 0, sizeof buf);
        if (gune) {
            SetLastError(S125_SENTINEL); o0 = gune(0, buf, &sz0) ? 1 : 0; e0 = GetLastError();
            need = 0;
            SetLastError(S125_SENTINEL); os0 = gune(2, buf, &need) ? 1 : 0; es0 = GetLastError();
            buf[0] = L'X'; buf[1] = 0; szsm = 2;
            SetLastError(S125_SENTINEL); osm = gune(2, buf, &szsm) ? 1 : 0; esm = GetLastError();
            b0 = (int)buf[0];
            memset(buf, 0, sizeof buf); szok = 256;
            SetLastError(S125_SENTINEL); ook = gune(2, buf, &szok) ? 1 : 0; eok = GetLastError();
            if (ook) {
                eqlen = (szok == (ULONG)wcslen(buf));
                eqneed = (need > 0 && szok == need - 1);
            }
            SetLastError(S125_SENTINEL); ob1 = gune(99, buf, &szb1) ? 1 : 0; eb1 = GetLastError();
            SetLastError(S125_SENTINEL); ob2 = gune(-1, buf, &szb2) ? 1 : 0; eb2 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("u0=%d/%s/%lu s0=%d/%s/%d sm=%d/%s/%d/%d ok=%d/%s/%d/%d bad=%d/%s,%d/%s",
            o0, fmt_err(e0, s0), (unsigned long)sz0,
            os0, fmt_err(es0, ss0), need > 0 ? 1 : 0,
            osm, fmt_err(esm, ssm), (need > 0 && szsm == need) ? 1 : 0, b0,
            ook, fmt_err(eok, sok), eqlen, eqneed,
            ob1, fmt_err(eb1, sb1), ob2, fmt_err(eb2, sb2));
    }

    if (CASE("S125-RP-03.process_dpi_awareness")) {
        typedef HRESULT (WINAPI *fn_gpda)(HANDLE, int *);
        fn_gpda gpda = hshc ? (fn_gpda)GET(hshc, "GetProcessDpiAwareness") : NULL;
        HRESULT h0 = E_FAIL, h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        int v0 = 77, v1 = 77, v2 = 77, v3 = 77;
        if (gpda) {
            h0 = gpda(NULL, &v0);
            h1 = gpda(GetCurrentProcess(), &v1);
            h2 = gpda((HANDLE)(ULONG_PTR)0x12345u, &v2);
            h3 = gpda((HANDLE)(LONG_PTR)-2, &v3);
        }
        g_ret = 1; g_err = 0;
        ROW("nullh=%08lX/%d curh=%08lX/%d badh=%08lX/%d invh=%08lX/%d",
            (unsigned long)h0, (v0 >= 0 && v0 <= 2) ? 1 : 0,
            (unsigned long)h1, (v1 == v0) ? 1 : 0,
            (unsigned long)h2, v2,
            (unsigned long)h3, v3);
    }

    if (CASE("S125-RP-04.monitor_dpi_invalid")) {
        typedef HRESULT (WINAPI *fn_gdfm)(HMONITOR, int, UINT *, UINT *);
        fn_gdfm gdfm = hshc ? (fn_gdfm)GET(hshc, "GetDpiForMonitor") : NULL;
        POINT pt = { 0, 0 };
        HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
        HRESULT ht[6] = { E_FAIL, E_FAIL, E_FAIL, E_FAIL, E_FAIL, E_FAIL };
        HRESULT hbm = E_FAIL, hnm = E_FAIL;
        UINT dx[8] = { 77, 77, 77, 77, 77, 77, 77, 77 };
        UINT dy[8] = { 88, 88, 88, 88, 88, 88, 88, 88 };
        static const int types[6] = { 0, 1, 2, 3, 99, -1 };
        int i;

        if (gdfm && hm) {
            for (i = 0; i < 6; i++) ht[i] = gdfm(hm, types[i], &dx[i], &dy[i]);
            hbm = gdfm((HMONITOR)(ULONG_PTR)0x12345u, 0, &dx[6], &dy[6]);
            hnm = gdfm(NULL, 0, &dx[7], &dy[7]);
        }
        g_ret = 1; g_err = 0;
        ROW("t0=%08lX/%d t1=%08lX/%d t2=%08lX/%d t3=%08lX/%u/%u t99=%08lX/%u/%u tm1=%08lX/%u/%u badm=%08lX/%u/%u nullm=%08lX/%u/%u",
            (unsigned long)ht[0], (dx[0] > 0 && dy[0] > 0) ? 1 : 0,
            (unsigned long)ht[1], (dx[1] > 0 && dy[1] > 0) ? 1 : 0,
            (unsigned long)ht[2], (dx[2] > 0 && dy[2] > 0) ? 1 : 0,
            (unsigned long)ht[3], dx[3], dy[3],
            (unsigned long)ht[4], dx[4], dy[4],
            (unsigned long)ht[5], dx[5], dy[5],
            (unsigned long)hbm, dx[6], dy[6],
            (unsigned long)hnm, dx[7], dy[7]);
    }

    if (CASE("S125-RP-05.expand_env_for_user")) {
        typedef BOOL (WINAPI *fn_eeu)(HANDLE, const WCHAR *, WCHAR *, DWORD);
        fn_eeu eeu = hue ? (fn_eeu)GET(hue, "ExpandEnvironmentStringsForUserW") : NULL;
        HANDLE tok = NULL;
        WCHAR buf[128];
        int o1 = 0, o2 = 0, o3 = 0, o4 = 0, o5 = 0;
        DWORD e1 = S125_SENTINEL, e2 = S125_SENTINEL, e3 = S125_SENTINEL, e4 = S125_SENTINEL, e5 = S125_SENTINEL;
        int exp1 = 0, lit1 = 0, exp2 = 0, exp3 = 0, lit3 = 0;
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        SetEnvironmentVariableW(L"S125_CUSTOM_VAR", L"hello_s125");
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &tok);
        if (eeu) {
            memset(buf, 0, sizeof buf);
            SetLastError(S125_SENTINEL); o1 = eeu(NULL, L"%S125_CUSTOM_VAR%", buf, 128) ? 1 : 0; e1 = GetLastError();
            if (o1) { exp1 = (wcscmp(buf, L"hello_s125") == 0); lit1 = (wcscmp(buf, L"%S125_CUSTOM_VAR%") == 0); }

            memset(buf, 0, sizeof buf);
            SetLastError(S125_SENTINEL); o2 = eeu(NULL, L"%SystemRoot%", buf, 128) ? 1 : 0; e2 = GetLastError();
            if (o2) exp2 = (buf[0] != 0 && buf[0] != L'%');

            memset(buf, 0, sizeof buf);
            if (tok) {
                SetLastError(S125_SENTINEL); o3 = eeu(tok, L"%S125_CUSTOM_VAR%", buf, 128) ? 1 : 0; e3 = GetLastError();
                if (o3) { exp3 = (wcscmp(buf, L"hello_s125") == 0); lit3 = (wcscmp(buf, L"%S125_CUSTOM_VAR%") == 0); }
            }

            memset(buf, 0, sizeof buf);
            SetLastError(S125_SENTINEL); o4 = eeu(NULL, L"abcdef", buf, 3) ? 1 : 0; e4 = GetLastError();

            memset(buf, 0, sizeof buf);
            SetLastError(S125_SENTINEL); o5 = eeu((HANDLE)(ULONG_PTR)0x12345u, L"hi", buf, 128) ? 1 : 0; e5 = GetLastError();
        }
        if (tok) CloseHandle(tok);
        SetEnvironmentVariableW(L"S125_CUSTOM_VAR", NULL);
        g_ret = 1; g_err = 0;
        ROW("nt_cust=%d/%s/%d/%d nt_sys=%d/%s/%d tk_cust=%d/%s/%d/%d sm=%d/%s badt=%d/%s",
            o1, fmt_err(e1, s1), exp1, lit1,
            o2, fmt_err(e2, s2), exp2,
            o3, fmt_err(e3, s3), exp3, lit3,
            o4, fmt_err(e4, s4),
            o5, fmt_err(e5, s5));
    }

    if (CASE("S125-RP-06.power_active_scheme")) {
        typedef DWORD (WINAPI *fn_pas)(HKEY, GUID **);
        fn_pas pas = hpp ? (fn_pas)GET(hpp, "PowerGetActiveScheme") : NULL;
        DWORD r1 = 999, r2 = 999, r3 = 999;
        int n1 = 0, n2 = 0, n3 = 0;
        if (pas) {
            GUID *g = NULL;
            r1 = pas(NULL, &g); n1 = (g != NULL); if (g) LocalFree(g);
            g = NULL;
            r2 = pas(HKEY_LOCAL_MACHINE, &g); n2 = (g != NULL); if (g) LocalFree(g);
            g = NULL;
            r3 = pas((HKEY)(ULONG_PTR)0x12345u, &g); n3 = (g != NULL); if (g) LocalFree(g);
        }
        g_ret = 1; g_err = 0;
        ROW("nullk=%lu/%d hklm=%lu/%d badk=%lu/%d",
            (unsigned long)r1, n1, (unsigned long)r2, n2, (unsigned long)r3, n3);
    }

    if (CASE("S125-RP-07.dwm_attr_timing")) {
        typedef HRESULT (WINAPI *fn_gwa)(HWND, DWORD, void *, DWORD);
        typedef HRESULT (WINAPI *fn_gti)(HWND, S125_DWM_TIMING *);
        fn_gwa gwa = hdwm ? (fn_gwa)GET(hdwm, "DwmGetWindowAttribute") : NULL;
        fn_gti gti = hdwm ? (fn_gti)GET(hdwm, "DwmGetCompositionTimingInfo") : NULL;
        HWND hw = make_hidden_wnd(NULL, 0, 0, 64, 64);
        HRESULT ha0 = E_FAIL, ha21 = E_FAIL, ha99 = E_FAIL, hset2 = E_FAIL;
        HRESULT hcb0 = E_FAIL, hcb2 = E_FAIL, hcb8 = E_FAIL;
        HRESULT h37_4 = E_FAIL, h37_8 = E_FAIL;
        HRESULT h9_0 = E_FAIL, h9_12 = E_FAIL, h9_16 = E_FAIL, h9_20 = E_FAIL;
        HRESULT hti1 = E_FAIL, hti2 = E_FAIL;
        DWORD buf[8] = { 0 };

        if (hw && gwa && gti) {
            S125_DWM_TIMING ti;
            ha0   = gwa(hw, 0, buf, 4);
            ha21  = gwa(hw, 21, buf, 4);
            ha99  = gwa(hw, 99, buf, 4);
            hset2 = gwa(hw, 2, buf, 4);
            hcb0  = gwa(hw, 1, buf, 0);
            hcb2  = gwa(hw, 1, buf, 2);
            hcb8  = gwa(hw, 1, buf, 8);
            h37_4 = gwa(hw, 37, buf, 4);
            h37_8 = gwa(hw, 37, buf, 8);
            h9_0  = gwa(hw, 9, buf, 0);
            h9_12 = gwa(hw, 9, buf, 12);
            h9_16 = gwa(hw, 9, buf, 16);
            h9_20 = gwa(hw, 9, buf, 20);
            memset(&ti, 0, sizeof ti);
            ti.cbSize = 16;
            hti1 = gti(hw, &ti);
            memset(&ti, 0, sizeof ti);
            ti.cbSize = (UINT32)sizeof ti;
            hti2 = gti(hw, &ti);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("a0=%08lX a21=%08lX a99=%08lX set2=%08lX cb=%08lX/%08lX/%08lX a37=%08lX/%08lX a9=%08lX/%08lX/%08lX/%08lX ti=%08lX/%08lX",
            (unsigned long)ha0, (unsigned long)ha21, (unsigned long)ha99, (unsigned long)hset2,
            (unsigned long)hcb0, (unsigned long)hcb2, (unsigned long)hcb8,
            (unsigned long)h37_4, (unsigned long)h37_8,
            (unsigned long)h9_0, (unsigned long)h9_12, (unsigned long)h9_16, (unsigned long)h9_20,
            (unsigned long)hti1, (unsigned long)hti2);
    }
}

/* ==== Group 2: S125-RP-08..15 (Path =Q:, GDI OTM/WMF/EMF, NtQMVK, RegMultiSZ, FCI, Toolhelp) ==== */

#ifndef _WIN64
#pragma pack(push, 4)
#endif
typedef struct { int erfOper; int erfType; BOOL fError; } S125_ERF;
typedef struct {
    ULONG cb, cbFolderThresh;
    UINT cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
    int iCab, iDisk, fFailOnIncompressible;
    USHORT setID;
    char szDisk[256], szCab[256], szCabPath[256];
} S125_CCAB;
#ifndef _WIN64
#pragma pack(pop)
#endif

static char g_s125_cab_dir[MAX_PATH];
static int g_s125_cab_seq = 0;

static void * __cdecl s125_fci_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl s125_fci_free(void *p) { free(p); }
static INT_PTR __cdecl s125_fci_open(char *fn, int oflag, int pmode, int *err, void *pv)
{
    DWORD acc = GENERIC_READ, disp = OPEN_EXISTING;
    HANDLE h;
    (void)pmode; (void)pv;
    if ((oflag & 3) == 1) acc = GENERIC_WRITE;
    else if ((oflag & 3) == 2) acc = GENERIC_READ | GENERIC_WRITE;
    if ((oflag & 0x0100) && (oflag & 0x0200)) disp = CREATE_ALWAYS;
    else if (oflag & 0x0100) disp = OPEN_ALWAYS;
    else if (oflag & 0x0200) disp = TRUNCATE_EXISTING;
    h = CreateFileA(fn, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { if (err) *err = (int)GetLastError(); return -1; }
    return (INT_PTR)h;
}
static UINT __cdecl s125_fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    DWORD nr = 0; (void)pv;
    if (!ReadFile((HANDLE)hf, mem, cb, &nr, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return nr;
}
static UINT __cdecl s125_fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    DWORD nw = 0; (void)pv;
    if (!WriteFile((HANDLE)hf, mem, cb, &nw, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return nw;
}
static int __cdecl s125_fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)hf)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}
static LONG __cdecl s125_fci_seek(INT_PTR hf, LONG dist, int st, int *err, void *pv)
{
    DWORD m = (st == 1) ? FILE_CURRENT : (st == 2 ? FILE_END : FILE_BEGIN);
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, m);
    (void)pv;
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != 0) { if (err) *err = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int __cdecl s125_fci_del(char *fn, int *err, void *pv)
{
    (void)pv;
    if (!DeleteFileA(fn)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL __cdecl s125_fci_tmp(char *out, int cb, void *pv)
{
    (void)pv;
    snprintf(out, (size_t)cb, "%s\\t%d.tmp", g_s125_cab_dir, ++g_s125_cab_seq);
    DeleteFileA(out);
    return TRUE;
}
static int __cdecl s125_fci_placed(S125_CCAB *c, char *f, LONG cb, BOOL cont, void *pv)
{ (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static BOOL __cdecl s125_fci_nextcab(S125_CCAB *c, ULONG prev, void *pv)
{ (void)c; (void)prev; (void)pv; return TRUE; }
static LONG __cdecl s125_fci_status(UINT t, ULONG a, ULONG b, void *pv)
{ (void)t; (void)a; (void)b; (void)pv; return 0; }
static INT_PTR __cdecl s125_fci_openinfo(char *fn, USHORT *d, USHORT *t, USHORT *a, int *err, void *pv)
{
    *d = 0x5821; *t = 0; *a = 0;
    return s125_fci_open(fn, 0, 0, err, pv);
}

typedef struct {
    UStr *ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
} S125_KEY_VALUE_ENTRY;

static void extract_otm_str(const BYTE *buf, UINT base, UINT n1, UINT off, char *dst, int cap)
{
    int i = 0;
    if (off < base || off + 2 > n1) { strcpy(dst, "-"); return; }
    while (off + (UINT)(i + 1) * 2 <= n1 && i < cap - 1) {
        WCHAR c = 0;
        memcpy(&c, buf + off + (UINT)i * 2, 2);
        if (c == 0) break;
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
    if (i == 0) strcpy(dst, "<empty>");
}

static void grp_rp_path_reg_cab(int arg)
{
    HMODULE hcab = LoadLibraryW(L"cabinet.dll");
    (void)arg;

    if (CASE("S125-RP-08.fullpath_drive_env")) {
        WCHAR w1[260] = { 0 }, w2[260] = { 0 }, w3[260] = { 0 }, w4[260] = { 0 };
        char b1[260], b2[260], b3[260], b4[260];
        BOOL s1 = SetEnvironmentVariableW(L"=Q:", L"Q:\\sub");
        GetFullPathNameW(L"Q:file.txt", 260, w1, NULL);
        GetFullPathNameW(L"Q:sub2\\f.txt", 260, w2, NULL);
        SetEnvironmentVariableW(L"=Q:", NULL);
        GetFullPathNameW(L"Q:file.txt", 260, w3, NULL);
        SetEnvironmentVariableW(L"=Q:", L"Q:\\sub\\");
        GetFullPathNameW(L"Q:file.txt", 260, w4, NULL);
        SetEnvironmentVariableW(L"=Q:", NULL);
        w_to_ascii(w1, b1, (int)sizeof b1);
        w_to_ascii(w2, b2, (int)sizeof b2);
        w_to_ascii(w3, b3, (int)sizeof b3);
        w_to_ascii(w4, b4, (int)sizeof b4);
        g_ret = 1; g_err = 0;
        ROW("s1=%d b1=%s b2=%s b3=%s b4=%s", s1 ? 1 : 0, b1, b2, b3, b4);
    }

    if (CASE("S125-RP-09.outline_tm_sysfont")) {
        HDC dc = CreateCompatibleDC(NULL);
        UINT base = (UINT)sizeof(OUTLINETEXTMETRICW);
        UINT n0 = 0, n1 = 0, otm_sz = 0, em = 0, pf = 0;
        UINT ofam = 0, oface = 0, osty = 0, ofull = 0;
        char sfam[64] = "-", sface[64] = "-", ssty[64] = "-", sfull[64] = "-";

        if (dc) {
            HGDIOBJ old = SelectObject(dc, GetStockObject(SYSTEM_FONT));
            n0 = GetOutlineTextMetricsW(dc, 0, NULL);
            if (n0 >= base && n0 <= 4096) {
                BYTE buf[4096];
                memset(buf, 0, sizeof buf);
                n1 = GetOutlineTextMetricsW(dc, n0, (LPOUTLINETEXTMETRICW)buf);
                if (n1 >= base) {
                    const OUTLINETEXTMETRICW *o = (const OUTLINETEXTMETRICW *)buf;
                    otm_sz = o->otmSize;
                    em = o->otmEMSquare;
                    pf = o->otmTextMetrics.tmPitchAndFamily;
                    ofam  = (UINT)(uintptr_t)o->otmpFamilyName;
                    oface = (UINT)(uintptr_t)o->otmpFaceName;
                    osty  = (UINT)(uintptr_t)o->otmpStyleName;
                    ofull = (UINT)(uintptr_t)o->otmpFullName;
                    extract_otm_str(buf, base, n1, ofam,  sfam,  (int)sizeof sfam);
                    extract_otm_str(buf, base, n1, oface, sface, (int)sizeof sface);
                    extract_otm_str(buf, base, n1, osty,  ssty,  (int)sizeof ssty);
                    extract_otm_str(buf, base, n1, ofull, sfull, (int)sizeof sfull);
                }
            }
            SelectObject(dc, old);
            DeleteDC(dc);
        }
        g_ret = 1; g_err = 0;
        ROW("base=%u n0=%u n1=%u sz=%u em=%u pf=%u off=%u,%u,%u,%u fam=%s face=%s sty=%s full=%s",
            base, n0, n1, otm_sz, em, pf, ofam, oface, osty, ofull, sfam, sface, ssty, sfull);
    }

    if (CASE("S125-RP-10.getmetafilebitsex")) {
        HDC m = CreateMetaFileW(NULL);
        HMETAFILE hmf = NULL;
        UINT sz = 0, r0 = 0, r8 = 0, rex = 0, rbad = 0;
        DWORD esz = S125_SENTINEL, e0 = S125_SENTINEL, e8 = S125_SENTINEL, eex = S125_SENTINEL, ebad = S125_SENTINEL;
        int unt0 = 0, unt8 = 0;
        char ssz[16], s0[16], s8[16], sex[16], sbad[16];
        BYTE b[256];

        if (m) {
            MoveToEx(m, 0, 0, NULL);
            LineTo(m, 10, 10);
            hmf = CloseMetaFile(m);
        }
        if (hmf) {
            SetLastError(S125_SENTINEL); sz = GetMetaFileBitsEx(hmf, 0, NULL); esz = GetLastError();
            memset(b, 0xCC, sizeof b);
            SetLastError(S125_SENTINEL); r0 = GetMetaFileBitsEx(hmf, 0, b); e0 = GetLastError();
            unt0 = (b[0] == 0xCC);
            memset(b, 0xCC, sizeof b);
            SetLastError(S125_SENTINEL); r8 = GetMetaFileBitsEx(hmf, 8, b); e8 = GetLastError();
            unt8 = (b[0] == 0xCC);
            if (sz > 0 && sz <= sizeof b) {
                SetLastError(S125_SENTINEL); rex = GetMetaFileBitsEx(hmf, sz, b); eex = GetLastError();
            }
            SetLastError(S125_SENTINEL); rbad = GetMetaFileBitsEx((HMETAFILE)(ULONG_PTR)0x12345u, 32, b); ebad = GetLastError();
            DeleteMetaFile(hmf);
        }
        g_ret = 1; g_err = 0;
        ROW("sz=%u/%s r0=%u/%s/%d r8=%u/%s/%d rex=%u/%s bad=%u/%s",
            sz, fmt_err(esz, ssz), r0, fmt_err(e0, s0), unt0,
            r8, fmt_err(e8, s8), unt8, rex, fmt_err(eex, sex), rbad, fmt_err(ebad, sbad));
    }

    if (CASE("S125-RP-11.ntquerymultiplevaluekey")) {
        typedef NTS (WINAPI *fn_qmvk)(HANDLE, S125_KEY_VALUE_ENTRY *, ULONG, void *, ULONG *, ULONG *);
        fn_qmvk qmvk = g_nt ? (fn_qmvk)GET(g_nt, "NtQueryMultipleValueKey") : NULL;
        WCHAR kpath[128];
        HKEY hk = NULL;
        NTS st0 = -1, stsm = -1, stok = -1;
        ULONG l0 = 0, r0 = 99, lsm = 11, rsm = 99, lok = 64, rok = 99;
        ULONG o0 = 99, o1 = 99, o2 = 99, d0 = 0, d1 = 0, d2 = 0;
        int match = 0;

        reg_subkey_path(kpath, 128, L"ntqmv");
        if (qmvk && RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            BYTE v1 = 0x41;
            DWORD v2 = 0x11223344u;
            WCHAR v3[3] = L"hi";
            WCHAR n1[] = L"v1", n2[] = L"v2", n3[] = L"v3";
            UStr u1 = { 4, 6, n1 }, u2 = { 4, 6, n2 }, u3 = { 4, 6, n3 };
            S125_KEY_VALUE_ENTRY lst[3];
            BYTE buf[64];

            RegSetValueExW(hk, L"v1", 0, REG_BINARY, &v1, 1);
            RegSetValueExW(hk, L"v2", 0, REG_DWORD, (const BYTE *)&v2, 4);
            RegSetValueExW(hk, L"v3", 0, REG_SZ, (const BYTE *)v3, 6);

            memset(lst, 0, sizeof lst);
            lst[0].ValueName = &u1; lst[1].ValueName = &u2; lst[2].ValueName = &u3;
            st0 = qmvk(hk, lst, 3, NULL, &l0, &r0);

            memset(buf, 0, sizeof buf);
            memset(lst, 0, sizeof lst);
            lst[0].ValueName = &u1; lst[1].ValueName = &u2; lst[2].ValueName = &u3;
            stsm = qmvk(hk, lst, 3, buf, &lsm, &rsm);

            memset(buf, 0, sizeof buf);
            memset(lst, 0, sizeof lst);
            lst[0].ValueName = &u1; lst[1].ValueName = &u2; lst[2].ValueName = &u3;
            stok = qmvk(hk, lst, 3, buf, &lok, &rok);
            if (stok == 0) {
                o0 = lst[0].DataOffset; o1 = lst[1].DataOffset; o2 = lst[2].DataOffset;
                d0 = lst[0].DataLength; d1 = lst[1].DataLength; d2 = lst[2].DataLength;
                if (o0 + 1 <= 64 && o1 + 4 <= 64 && o2 + 6 <= 64) {
                    DWORD got2 = 0;
                    memcpy(&got2, buf + o1, 4);
                    match = (buf[o0] == 0x41 && got2 == 0x11223344u && memcmp(buf + o2, v3, 6) == 0);
                }
            }
            RegCloseKey(hk);
            reg_cleanup_root();
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%08lX/%lu/%lu qsm=%08lX/%lu/%lu qok=%08lX/%lu/%lu/%lu,%lu,%lu/%lu,%lu,%lu/%d",
            (unsigned long)st0, (unsigned long)l0, (unsigned long)r0,
            (unsigned long)stsm, (unsigned long)lsm, (unsigned long)rsm,
            (unsigned long)stok, (unsigned long)lok, (unsigned long)rok,
            (unsigned long)o0, (unsigned long)o1, (unsigned long)o2,
            (unsigned long)d0, (unsigned long)d1, (unsigned long)d2, match);
    }

    if (CASE("S125-RP-12.reggetvalue_multisz")) {
        WCHAR kpath[128];
        HKEY hk = NULL;
        LONG rq[4] = { -1, -1, -1, -1 }, rr[4] = { -1, -1, -1, -1 };
        DWORD cbq[4] = { 0 }, cbr[4] = { 0 };
        reg_subkey_path(kpath, 128, L"msz");
        if (RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            static const WCHAR *const names[4] = { L"m0", L"m1", L"m2", L"m3" };
            WCHAR raw0[8] = { 0 };
            WCHAR raw1[8] = { L'a', L'b', 0, 0, 0, 0, 0, 0 };
            WCHAR raw2[8] = { L'a', 0, L'b', 0, 0, 0, 0, 0 };
            WCHAR raw3[8] = { L'a', 0, 0, 0, 0, 0, 0, 0 };
            int i;
            RegSetValueExW(hk, L"m0", 0, REG_MULTI_SZ, (const BYTE *)raw0, 0);
            RegSetValueExW(hk, L"m1", 0, REG_MULTI_SZ, (const BYTE *)raw1, 4);
            RegSetValueExW(hk, L"m2", 0, REG_MULTI_SZ, (const BYTE *)raw2, 6);
            RegSetValueExW(hk, L"m3", 0, REG_MULTI_SZ, (const BYTE *)raw3, 4);
            for (i = 0; i < 4; i++) {
                WCHAR out[16];
                memset(out, 0, sizeof out);
                cbq[i] = 0;
                rq[i] = RegGetValueW(hk, NULL, names[i], RRF_RT_REG_MULTI_SZ, NULL, NULL, &cbq[i]);
                cbr[i] = (DWORD)sizeof out;
                rr[i] = RegGetValueW(hk, NULL, names[i], RRF_RT_REG_MULTI_SZ, NULL, out, &cbr[i]);
            }
            RegCloseKey(hk);
            reg_cleanup_root();
        }
        g_ret = 1; g_err = 0;
        ROW("m0=%ld/%lu/%ld/%lu m1=%ld/%lu/%ld/%lu m2=%ld/%lu/%ld/%lu m3=%ld/%lu/%ld/%lu",
            (long)rq[0], (unsigned long)cbq[0], (long)rr[0], (unsigned long)cbr[0],
            (long)rq[1], (unsigned long)cbq[1], (long)rr[1], (unsigned long)cbr[1],
            (long)rq[2], (unsigned long)cbq[2], (long)rr[2], (unsigned long)cbr[2],
            (long)rq[3], (unsigned long)cbq[3], (long)rr[3], (unsigned long)cbr[3]);
    }

    if (CASE("S125-RP-13.getenhmetafileheader_cutoff")) {
        HDC m = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HENHMETAFILE hemf = NULL;
        UINT sz = 0, r[5] = { 0 };
        DWORD er[5] = { 0 };
        int ch[5] = { 0 };
        char es[5][16];
        static const UINT ns[5] = { 87, 88, 100, 107, 108 };
        int i;

        if (m) {
            MoveToEx(m, 0, 0, NULL);
            LineTo(m, 10, 10);
            hemf = CloseEnhMetaFile(m);
        }
        if (hemf) {
            sz = GetEnhMetaFileHeader(hemf, 0, NULL);
            for (i = 0; i < 5; i++) {
                BYTE buf[128];
                memset(buf, 0xCC, sizeof buf);
                SetLastError(S125_SENTINEL);
                r[i] = GetEnhMetaFileHeader(hemf, ns[i], (LPENHMETAHEADER)buf);
                er[i] = GetLastError();
                ch[i] = (buf[0] != 0xCC);
                fmt_err(er[i], es[i]);
            }
            DeleteEnhMetaFile(hemf);
        } else {
            for (i = 0; i < 5; i++) strcpy(es[i], "kept");
        }
        g_ret = 1; g_err = 0;
        ROW("sz=%u n87=%u/%s/%d n88=%u/%s/%d n100=%u/%s/%d n107=%u/%s/%d n108=%u/%s/%d",
            sz, r[0], es[0], ch[0], r[1], es[1], ch[1], r[2], es[2], ch[2],
            r[3], es[3], ch[3], r[4], es[4], ch[4]);
    }

    if (CASE("S125-RP-14.fci_typecompress_matrix")) {
        typedef void *(__cdecl *fn_fci_c)(S125_ERF *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, S125_CCAB *, void *);
        typedef BOOL (__cdecl *fn_fci_a)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
        typedef BOOL (__cdecl *fn_fci_d)(void *);
        fn_fci_c fci_c = hcab ? (fn_fci_c)GET(hcab, "FCICreate") : NULL;
        fn_fci_a fci_a = hcab ? (fn_fci_a)GET(hcab, "FCIAddFile") : NULL;
        fn_fci_d fci_d = hcab ? (fn_fci_d)GET(hcab, "FCIDestroy") : NULL;
        static const USHORT tcs[6] = { 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x000F };
        int ok[6] = { 0 }, op[6] = { -1, -1, -1, -1, -1, -1 };
        WCHAR wsrc[MAX_PATH];
        char srca[MAX_PATH];
        int i;

        path_in(wsrc, L"fci_in.txt");
        write_all_file(wsrc, "0123456789abcdef", 16);
        WideCharToMultiByte(CP_ACP, 0, g_dir, -1, g_s125_cab_dir, MAX_PATH, NULL, NULL);
        WideCharToMultiByte(CP_ACP, 0, wsrc, -1, srca, MAX_PATH, NULL, NULL);

        if (fci_c && fci_a && fci_d) {
            for (i = 0; i < 6; i++) {
                S125_CCAB ccab;
                S125_ERF erf;
                void *hfci;
                memset(&ccab, 0, sizeof ccab);
                memset(&erf, 0, sizeof erf);
                ccab.cb = 1024 * 1024;
                ccab.cbFolderThresh = 1024 * 1024;
                ccab.setID = (USHORT)(100 + i);
                snprintf(ccab.szCab, sizeof ccab.szCab, "s125_%d.cab", i);
                snprintf(ccab.szCabPath, sizeof ccab.szCabPath, "%.250s\\", g_s125_cab_dir);
                hfci = fci_c(&erf, (void *)s125_fci_placed, (void *)s125_fci_alloc, (void *)s125_fci_free,
                             (void *)s125_fci_open, (void *)s125_fci_read, (void *)s125_fci_write,
                             (void *)s125_fci_close, (void *)s125_fci_seek, (void *)s125_fci_del,
                             (void *)s125_fci_tmp, &ccab, NULL);
                if (hfci) {
                    static char dstn[] = "in.txt";
                    ok[i] = fci_a(hfci, srca, dstn, FALSE, (void *)s125_fci_nextcab,
                                  (void *)s125_fci_status, (void *)s125_fci_openinfo, tcs[i]) ? 1 : 0;
                    op[i] = erf.erfOper;
                    fci_d(hfci);
                }
            }
        }
        DeleteFileW(wsrc);
        g_ret = 1; g_err = 0;
        ROW("t0=%d/%d t1=%d/%d t2=%d/%d t3=%d/%d t4=%d/%d t15=%d/%d",
            ok[0], op[0], ok[1], op[1], ok[2], op[2], ok[3], op[3], ok[4], op[4], ok[5], op[5]);
    }

    if (CASE("S125-RP-15.toolhelp_siblings")) {
        HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD | TH32CS_SNAPHEAPLIST,
                                            GetCurrentProcessId());
        struct { MODULEENTRY32W m; BYTE pad[16]; } mb;
        struct { THREADENTRY32 t; BYTE pad[16]; } tb;
        struct { HEAPLIST32 hl; BYTE pad[16]; } hb;
        int m_o[3] = { 0 }, t_o[3] = { 0 }, h_o[3] = { 0 };
        DWORD m_e[3] = { S125_SENTINEL, S125_SENTINEL, S125_SENTINEL };
        DWORD t_e[3] = { S125_SENTINEL, S125_SENTINEL, S125_SENTINEL };
        DWORD h_e[3] = { S125_SENTINEL, S125_SENTINEL, S125_SENTINEL };
        char ms[3][16], ts[3][16], hs[3][16];
        int i;

        if (h != INVALID_HANDLE_VALUE) {
            memset(&mb, 0, sizeof mb); mb.m.dwSize = (DWORD)sizeof(MODULEENTRY32W) + 4;
            SetLastError(S125_SENTINEL); m_o[0] = Module32FirstW(h, &mb.m) ? 1 : 0; m_e[0] = GetLastError();
            memset(&mb, 0, sizeof mb); mb.m.dwSize = (DWORD)sizeof(MODULEENTRY32W);
            SetLastError(S125_SENTINEL); m_o[1] = Module32FirstW(INVALID_HANDLE_VALUE, &mb.m) ? 1 : 0; m_e[1] = GetLastError();
            memset(&mb, 0, sizeof mb); mb.m.dwSize = (DWORD)sizeof(MODULEENTRY32W) - 4;
            SetLastError(S125_SENTINEL); m_o[2] = Module32FirstW(h, &mb.m) ? 1 : 0; m_e[2] = GetLastError();

            memset(&tb, 0, sizeof tb); tb.t.dwSize = (DWORD)sizeof(THREADENTRY32) + 4;
            SetLastError(S125_SENTINEL); t_o[0] = Thread32First(h, &tb.t) ? 1 : 0; t_e[0] = GetLastError();
            memset(&tb, 0, sizeof tb); tb.t.dwSize = (DWORD)sizeof(THREADENTRY32);
            SetLastError(S125_SENTINEL); t_o[1] = Thread32First(INVALID_HANDLE_VALUE, &tb.t) ? 1 : 0; t_e[1] = GetLastError();
            memset(&tb, 0, sizeof tb); tb.t.dwSize = (DWORD)sizeof(THREADENTRY32) - 4;
            SetLastError(S125_SENTINEL); t_o[2] = Thread32First(h, &tb.t) ? 1 : 0; t_e[2] = GetLastError();

            memset(&hb, 0, sizeof hb); hb.hl.dwSize = (SIZE_T)sizeof(HEAPLIST32) + 4;
            SetLastError(S125_SENTINEL); h_o[0] = Heap32ListFirst(h, &hb.hl) ? 1 : 0; h_e[0] = GetLastError();
            memset(&hb, 0, sizeof hb); hb.hl.dwSize = (SIZE_T)sizeof(HEAPLIST32);
            SetLastError(S125_SENTINEL); h_o[1] = Heap32ListFirst(INVALID_HANDLE_VALUE, &hb.hl) ? 1 : 0; h_e[1] = GetLastError();
            memset(&hb, 0, sizeof hb); hb.hl.dwSize = (SIZE_T)sizeof(HEAPLIST32) - 4;
            SetLastError(S125_SENTINEL); h_o[2] = Heap32ListFirst(h, &hb.hl) ? 1 : 0; h_e[2] = GetLastError();

            CloseHandle(h);
        }
        for (i = 0; i < 3; i++) {
            fmt_err(m_e[i], ms[i]);
            fmt_err(t_e[i], ts[i]);
            fmt_err(h_e[i], hs[i]);
        }
        g_ret = 1; g_err = 0;
        ROW("mod=%d/%s,%d/%s,%d/%s thr=%d/%s,%d/%s,%d/%s heap=%d/%s,%d/%s,%d/%s",
            m_o[0], ms[0], m_o[1], ms[1], m_o[2], ms[2],
            t_o[0], ts[0], t_o[1], ts[1], t_o[2], ts[2],
            h_o[0], hs[0], h_o[1], hs[1], h_o[2], hs[2]);
    }
}

/* ==== Group 3: S125-WO-16..24 (VEH/VCH, RaiseException, UEF/EncodePtr, IsBad*, Stack, CRC32, RtlCompress, RtlIpv*) ==== */

static char g_veh_ord[32];
static int g_veh_ord_len;
static int g_vch_hit;

static void veh_log(const char *tag)
{
    int n = (int)strlen(tag);
    if (g_veh_ord_len > 0 && g_veh_ord_len + 1 < (int)sizeof g_veh_ord) g_veh_ord[g_veh_ord_len++] = ',';
    if (g_veh_ord_len + n < (int)sizeof g_veh_ord) {
        memcpy(g_veh_ord + g_veh_ord_len, tag, (size_t)n);
        g_veh_ord_len += n;
        g_veh_ord[g_veh_ord_len] = 0;
    }
}
static LONG CALLBACK s125_veh_f1(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0x20001251u) return EXCEPTION_CONTINUE_SEARCH;
    veh_log("F1");
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK s125_veh_f2(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0x20001251u) return EXCEPTION_CONTINUE_SEARCH;
    veh_log("F2");
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK s125_veh_b(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0x20001251u) return EXCEPTION_CONTINUE_SEARCH;
    veh_log("B");
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK s125_vch_c(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001251u) g_vch_hit = 1;
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    DWORD code;
    DWORD flags;
    DWORD nparam;
    ULONG_PTR a0;
    ULONG_PTR a14;
    int hit;
} S125_EXC_CAP;

static S125_EXC_CAP g_ecap;
static LONG CALLBACK s125_veh_cap(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if ((c & 0x0FFFFF00u) != 0x00001200u) return EXCEPTION_CONTINUE_SEARCH;
    g_ecap.code = c;
    g_ecap.flags = ep->ExceptionRecord->ExceptionFlags;
    g_ecap.nparam = ep->ExceptionRecord->NumberParameters;
    g_ecap.a0 = g_ecap.nparam > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    g_ecap.a14 = g_ecap.nparam > 14 ? ep->ExceptionRecord->ExceptionInformation[14] : 0;
    g_ecap.hit = 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG WINAPI s125_uef1(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }
static LONG WINAPI s125_uef2(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }

static void grp_wo_seh_rtl(int arg)
{
    (void)arg;

    if (CASE("S125-WO-16.veh_vch_ordering")) {
        PVOID hB, hF1, hF2, hC;
        ULONG r1, r2, r3, rc, d1, d0, dc1, dc0;
        g_veh_ord[0] = 0; g_veh_ord_len = 0; g_vch_hit = 0;
        hB  = AddVectoredExceptionHandler(0, s125_veh_b);
        hF1 = AddVectoredExceptionHandler(1, s125_veh_f1);
        hF2 = AddVectoredExceptionHandler(1, s125_veh_f2);
        hC  = AddVectoredContinueHandler(1, s125_vch_c);
        RaiseException(0x20001251u, 0, 0, NULL);
        r1  = RemoveVectoredExceptionHandler(hF2);
        r2  = RemoveVectoredExceptionHandler(hF1);
        r3  = RemoveVectoredExceptionHandler(hB);
        rc  = RemoveVectoredContinueHandler(hC);
        d1  = RemoveVectoredExceptionHandler(hB);
        d0  = RemoveVectoredExceptionHandler(NULL);
        dc1 = RemoveVectoredContinueHandler(hC);
        dc0 = RemoveVectoredContinueHandler(NULL);
        g_ret = 1; g_err = 0;
        ROW("ord=%s vch=%d rem=%d,%d,%d,%d dup=%d,%d,%d,%d",
            g_veh_ord[0] ? g_veh_ord : "-", g_vch_hit,
            r1 != 0, r2 != 0, r3 != 0, rc != 0,
            d1 != 0, d0 != 0, dc1 != 0, dc0 != 0);
    }

    if (CASE("S125-WO-17.raiseexception_fields")) {
        PVOID hv = AddVectoredExceptionHandler(1, s125_veh_cap);
        ULONG_PTR args[20];
        S125_EXC_CAP c1, c2, c3, c4;
        int i;
        for (i = 0; i < 20; i++) args[i] = (ULONG_PTR)(10 + i);

        memset(&g_ecap, 0, sizeof g_ecap);
        RaiseException(0x20001252u, 0, 20, args);
        c1 = g_ecap;

        memset(&g_ecap, 0, sizeof g_ecap);
        RaiseException(0x20001253u, 0, 5, NULL);
        c2 = g_ecap;

        memset(&g_ecap, 0, sizeof g_ecap);
        RaiseException(0x20001254u, 0xFEu, 0, NULL);
        c3 = g_ecap;

        memset(&g_ecap, 0, sizeof g_ecap);
        RaiseException(0x30001255u, 0, 0, NULL);
        c4 = g_ecap;

        if (hv) RemoveVectoredExceptionHandler(hv);
        g_ret = 1; g_err = 0;
        ROW("c20=%lu/%llu/%llu/%08lX narg=%lu/%08lX fl=%08lX b28=%08lX",
            (unsigned long)c1.nparam, (unsigned long long)c1.a0, (unsigned long long)c1.a14, (unsigned long)c1.flags,
            (unsigned long)c2.nparam, (unsigned long)c2.flags,
            (unsigned long)c3.flags, (unsigned long)c4.code);
    }

    if (CASE("S125-WO-18.uef_encode_pointer")) {
        typedef void (WINAPI *fn_rtl_uef)(LPTOP_LEVEL_EXCEPTION_FILTER);
        typedef PVOID (WINAPI *fn_ep)(PVOID);
        fn_rtl_uef ruef = g_nt ? (fn_rtl_uef)GET(g_nt, "RtlSetUnhandledExceptionFilter") : NULL;
        fn_ep esp = g_k32 ? (fn_ep)GET(g_k32, "EncodeSystemPointer") : NULL;
        fn_ep dsp = g_k32 ? (fn_ep)GET(g_k32, "DecodeSystemPointer") : NULL;
        LPTOP_LEVEL_EXCEPTION_FILTER orig = SetUnhandledExceptionFilter(s125_uef1);
        LPTOP_LEVEL_EXCEPTION_FILTER p1 = SetUnhandledExceptionFilter(s125_uef2);
        LPTOP_LEVEL_EXCEPTION_FILTER p2;
        void *x = (void *)(uintptr_t)0x12345678u;
        void *e0 = EncodePointer(NULL), *e1 = EncodePointer(x);
        int s1_eq = 0, s0_null = 0;

        if (ruef) ruef(s125_uef1);
        p2 = SetUnhandledExceptionFilter(orig);
        if (esp && dsp) {
            s1_eq = (dsp(esp(x)) == x);
            s0_null = (dsp(esp(NULL)) == NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("uef=%d/%d enc=%d/%d/%d/%d/%d",
            p1 == s125_uef1, p2 == s125_uef1,
            DecodePointer(e0) == NULL, DecodePointer(e1) == x, e1 != x, s1_eq, s0_null);
    }

    if (CASE("S125-WO-19.isbadptr_leniency")) {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *rw  = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0, le = S125_SENTINEL;
        int r0a = -1, r0b = -1, r0c = -1, r1a = -1, r1b = -1, r1c = -1, r1d = -1;
        int w0a = -1, w0b = -1, w0c = -1, w1a = -1, w1b = -1, w1c = -1, w1d = -1;
        int cpa = -1, cpb = -1, cpc = -1;
        char sle[16];

        if (mem && rw) {
            BYTE *ro = mem, *na = mem + 4096;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            VirtualProtect(na, 4096, PAGE_NOACCESS, &oldp);
            r0a = IsBadReadPtr(NULL, 0) != 0;
            r0b = IsBadReadPtr((const void *)(uintptr_t)1, 0) != 0;
            r0c = IsBadReadPtr(na, 0) != 0;
            r1a = IsBadReadPtr(NULL, 1) != 0;
            r1b = IsBadReadPtr(ro, 1) != 0;
            r1c = IsBadReadPtr(na, 1) != 0;
            r1d = IsBadReadPtr((const void *)(uintptr_t)-1, 2) != 0;
            w0a = IsBadWritePtr(NULL, 0) != 0;
            w0b = IsBadWritePtr(ro, 0) != 0;
            w0c = IsBadWritePtr(na, 0) != 0;
            w1a = IsBadWritePtr(NULL, 1) != 0;
            w1b = IsBadWritePtr(ro, 1) != 0;
            w1c = IsBadWritePtr(rw, 1) != 0;
            w1d = IsBadWritePtr(na, 1) != 0;
            cpa = IsBadCodePtr(NULL) != 0;
            cpb = IsBadCodePtr((FARPROC)(uintptr_t)rw) != 0;
            cpc = IsBadCodePtr((FARPROC)(uintptr_t)na) != 0;
            SetLastError(S125_SENTINEL);
            (void)IsBadReadPtr(NULL, 1);
            le = GetLastError();
        }
        if (mem) VirtualFree(mem, 0, MEM_RELEASE);
        if (rw)  VirtualFree(rw, 0, MEM_RELEASE);
        g_ret = 1; g_err = 0;
        ROW("r0=%d/%d/%d r1=%d/%d/%d/%d w0=%d/%d/%d w1=%d/%d/%d/%d cp=%d/%d/%d le=%s",
            r0a, r0b, r0c, r1a, r1b, r1c, r1d,
            w0a, w0b, w0c, w1a, w1b, w1c, w1d,
            cpa, cpb, cpc, fmt_err(le, sle));
    }

    if (CASE("S125-WO-20.isbadstringptr_guard")) {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0;
        int zw0 = -1, za0 = -1, zw1 = -1, za1 = -1;
        int wnul = -1, wlim = -1, whit = -1;
        int anul = -1, alim = -1, ahit = -1;

        if (mem) {
            WCHAR *wp = (WCHAR *)(mem + 4096 - 6);
            char  *ap = (char  *)(mem + 4096 - 3);
            VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp);
            zw0 = IsBadStringPtrW(NULL, 0) != 0;
            za0 = IsBadStringPtrA(NULL, 0) != 0;
            zw1 = IsBadStringPtrW(NULL, 1) != 0;
            za1 = IsBadStringPtrA(NULL, 1) != 0;

            wp[0] = L'h'; wp[1] = L'i'; wp[2] = 0;
            wnul = IsBadStringPtrW(wp, 4096) != 0;
            wp[2] = L'!';
            wlim = IsBadStringPtrW(wp, 3) != 0;
            whit = IsBadStringPtrW(wp, 4) != 0;

            ap[0] = 'h'; ap[1] = 'i'; ap[2] = 0;
            anul = IsBadStringPtrA(ap, 4096) != 0;
            ap[2] = '!';
            alim = IsBadStringPtrA(ap, 3) != 0;
            ahit = IsBadStringPtrA(ap, 4) != 0;

            VirtualFree(mem, 0, MEM_RELEASE);
        }
        g_ret = 1; g_err = 0;
        ROW("z=%d/%d/%d/%d w=%d/%d/%d a=%d/%d/%d",
            zw0, za0, zw1, za1, wnul, wlim, whit, anul, alim, ahit);
    }

    if (CASE("S125-WO-21.rtl_capture_backtrace")) {
        typedef USHORT (WINAPI *fn_cbt)(ULONG, ULONG, PVOID *, PULONG);
        fn_cbt cbt = g_nt ? (fn_cbt)GET(g_nt, "RtlCaptureStackBackTrace") : NULL;
        void *bt[8];
        ULONG h0 = 0xDEADBEEFu, h1 = 0xDEADBEEFu, h8 = 0xDEADBEEFu, hs = 0xDEADBEEFu;
        USHORT n0 = 99, n1 = 99, n8 = 99, ns = 99, nnh = 99;
        memset(bt, 0, sizeof bt);
        if (cbt) {
            n0 = cbt(0, 0, bt, &h0);
            n1 = cbt(0, 1, bt, &h1);
            n8 = cbt(0, 8, bt, &h8);
            ns = cbt(500, 4, bt, &hs);
            nnh = cbt(0, 2, bt, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("c0=%u/%d/%d c1=%u/%d/%d c8=%d/%d sk=%u/%d/%d nh=%d",
            (unsigned)n0, h0 == 0, h0 == 0xDEADBEEFu,
            (unsigned)n1, bt[0] != NULL, h1 != 0 && h1 != 0xDEADBEEFu,
            n8 >= 1 && n8 <= 8, h8 != 0 && h8 != 0xDEADBEEFu,
            (unsigned)ns, hs == 0, hs == 0xDEADBEEFu,
            nnh >= 1);
    }

    if (CASE("S125-WO-22.rtl_crc32_random")) {
        typedef ULONG (WINAPI *fn_crc)(ULONG, const void *, INT);
        typedef ULONG (WINAPI *fn_rnd)(PULONG);
        fn_crc crc = g_nt ? (fn_crc)GET(g_nt, "RtlComputeCrc32") : NULL;
        fn_rnd rnd = g_nt ? (fn_rnd)GET(g_nt, "RtlRandom") : NULL;
        fn_rnd rndx = g_nt ? (fn_rnd)GET(g_nt, "RtlRandomEx") : NULL;
        ULONG cn = 0, cz = 0, cstd = 0, cinc = 0, s1 = 12345u, r1 = 0, s2 = 12345u, r2 = 0;

        if (crc) {
            cn = crc(0x12345678u, NULL, 0);
            cz = crc(0x12345678u, "abc", 0);
            cstd = crc(0, "123456789", 9);
            cinc = crc(crc(0, "1234", 4), "56789", 5);
        }
        if (rnd) r1 = rnd(&s1);
        if (rndx) r2 = rndx(&s2);
        g_ret = 1; g_err = 0;
        ROW("cnull=%08lX cz=%08lX cstd=%08lX cinc=%d r1=%d/%d r2=%d/%d",
            (unsigned long)cn, (unsigned long)cz, (unsigned long)cstd, cinc == cstd,
            s1 != 12345u, (r1 & 0x80000000u) == 0,
            s2 != 12345u, (r2 & 0x80000000u) == 0);
    }

    if (CASE("S125-WO-23.rtl_compress_decompress")) {
        typedef NTS (WINAPI *fn_wsz)(USHORT, PULONG, PULONG);
        typedef NTS (WINAPI *fn_cmp)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, PULONG, void *);
        typedef NTS (WINAPI *fn_dec)(USHORT, BYTE *, ULONG, BYTE *, ULONG, PULONG);
        typedef NTS (WINAPI *fn_decx)(USHORT, BYTE *, ULONG, BYTE *, ULONG, PULONG, void *);
        typedef NTS (WINAPI *fn_frag)(USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, PULONG, void *);
        fn_wsz  wsz_f = g_nt ? (fn_wsz)GET(g_nt, "RtlGetCompressionWorkSpaceSize") : NULL;
        fn_cmp  cmp_f = g_nt ? (fn_cmp)GET(g_nt, "RtlCompressBuffer") : NULL;
        fn_dec  dec_f = g_nt ? (fn_dec)GET(g_nt, "RtlDecompressBuffer") : NULL;
        fn_decx decx_f = g_nt ? (fn_decx)GET(g_nt, "RtlDecompressBufferEx") : NULL;
        fn_frag frag_f = g_nt ? (fn_frag)GET(g_nt, "RtlDecompressFragment") : NULL;
        NTS st_lzz = -1, st_lzsm = -1, st_lzok = -1, st_lzd = -1, st_frag = -1;
        NTS st_xh_noex = -1, st_xh_nws = -1, st_xh_ok = -1, st_xh_ov = -1, st_xfrag = -1, st_badf = -1;
        ULONG lzz_len = 0, flen = 0;
        int lz_eq = 0, frag_eq = 0;

        if (wsz_f && cmp_f && dec_f && decx_f && frag_f) {
            ULONG ws_c = 0, ws_f = 0, ws_xhc = 0, ws_xhf = 0, ws_sz = 0;
            BYTE *ws = NULL;
            BYTE zeros[64], pat[128], cbuf[256], dbuf[256], fbuf[32], xcbuf[1024];
            ULONG clen = 0, dlen = 0, xclen = 0, xdlen = 0;
            int i;

            memset(zeros, 0, sizeof zeros);
            for (i = 0; i < 128; i++) pat[i] = (BYTE)('A' + (i & 3));

            wsz_f(2, &ws_c, &ws_f);
            wsz_f(4, &ws_xhc, &ws_xhf);
            ws_sz = ws_c;
            if (ws_f > ws_sz) ws_sz = ws_f;
            if (ws_xhc > ws_sz) ws_sz = ws_xhc;
            if (ws_xhf > ws_sz) ws_sz = ws_xhf;
            if (ws_sz < 4096) ws_sz = 4096;
            ws = (BYTE *)malloc(ws_sz);
            if (ws) {
                st_lzz = cmp_f(2, zeros, 64, cbuf, sizeof cbuf, 4096, &lzz_len, ws);
                st_lzsm = cmp_f(2, pat, 128, cbuf, 4, 4096, &clen, ws);
                st_lzok = cmp_f(2, pat, 128, cbuf, sizeof cbuf, 4096, &clen, ws);
                if (st_lzok == 0) {
                    memset(dbuf, 0, sizeof dbuf);
                    st_lzd = dec_f(2, dbuf, 128, cbuf, clen, &dlen);
                    lz_eq = (st_lzd == 0 && dlen == 128 && memcmp(dbuf, pat, 128) == 0);
                    memset(fbuf, 0, sizeof fbuf);
                    st_frag = frag_f(2, fbuf, 16, cbuf, clen, 8, &flen, ws);
                    frag_eq = (st_frag == 0 && flen == 16 && memcmp(fbuf, pat + 8, 16) == 0);
                }
                if (cmp_f(4, pat, 128, xcbuf, sizeof xcbuf, 4096, &xclen, ws) == 0) {
                    st_xh_noex = dec_f(4, dbuf, 128, xcbuf, xclen, &xdlen);
                    g_exc = 0;
                    TRY st_xh_nws = decx_f(4, dbuf, 128, xcbuf, xclen, &xdlen, NULL); CATCH
                    if (g_exc) st_xh_nws = (NTS)g_exc;
                    g_exc = 0;
                    st_xh_ok = decx_f(4, dbuf, 128, xcbuf, xclen, &xdlen, ws);
                    st_xh_ov = decx_f(4, dbuf, 144, xcbuf, xclen, &xdlen, ws);
                }
                st_xfrag = frag_f(3, fbuf, 16, cbuf, clen ? clen : 4, 0, &flen, ws);
                st_badf = cmp_f(0x00FFu, pat, 128, cbuf, sizeof cbuf, 4096, &clen, ws);
                free(ws);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("lzz=%08lX/%lu lz=%08lX/%08lX/%08lX/%d frag=%08lX/%lu/%d xh=%08lX/%08lX/%08lX/%08lX xfrag=%08lX badf=%08lX",
            (unsigned long)st_lzz, (unsigned long)lzz_len,
            (unsigned long)st_lzsm, (unsigned long)st_lzok, (unsigned long)st_lzd, lz_eq,
            (unsigned long)st_frag, (unsigned long)flen, frag_eq,
            (unsigned long)st_xh_noex, (unsigned long)st_xh_nws, (unsigned long)st_xh_ok, (unsigned long)st_xh_ov,
            (unsigned long)st_xfrag, (unsigned long)st_badf);
    }

    if (CASE("S125-WO-24.rtl_ipv4_ipv6")) {
        typedef NTS (WINAPI *fn_v4s)(const WCHAR *, BOOLEAN, const WCHAR **, void *);
        typedef NTS (WINAPI *fn_v4a)(const void *, USHORT, WCHAR *, PULONG);
        typedef NTS (WINAPI *fn_v6a)(const void *, ULONG, USHORT, WCHAR *, PULONG);
        fn_v4s v4s = g_nt ? (fn_v4s)GET(g_nt, "RtlIpv4StringToAddressW") : NULL;
        fn_v4a v4a = g_nt ? (fn_v4a)GET(g_nt, "RtlIpv4AddressToStringExW") : NULL;
        fn_v6a v6a = g_nt ? (fn_v6a)GET(g_nt, "RtlIpv6AddressToStringExW") : NULL;
        NTS st1 = -1, st0 = -1, oct1 = -1, oct0 = -1, trst = -1;
        NTS v4nst = -1, v4smst = -1, v6nst = -1, v6smst = -1;
        ULONG v4nl = 0, v4sml = 4, v6nl = 0, v6sml = 2;
        int o0 = 0, trch = 0;

        if (v4s && v4a && v6a) {
            BYTE a4[4] = { 0 }, ip1234[4] = { 1, 2, 3, 4 }, ip6lo[16] = { 0 };
            const WCHAR *term = NULL;
            WCHAR sb[8];
            ip6lo[15] = 1;

            st1 = v4s(L"127.1", TRUE, &term, a4);
            st0 = v4s(L"127.1", FALSE, &term, a4);
            oct1 = v4s(L"010.0.0.1", TRUE, &term, a4);
            memset(a4, 0, sizeof a4);
            oct0 = v4s(L"010.0.0.1", FALSE, &term, a4);
            o0 = (int)a4[0];
            term = NULL;
            trst = v4s(L"1.2.3.4xyz", TRUE, &term, a4);
            trch = (term && *term == L'x');

            v4nl = 0; v4nst = v4a(ip1234, 0, NULL, &v4nl);
            v4sml = 4; v4smst = v4a(ip1234, 0, sb, &v4sml);
            v6nl = 0; v6nst = v6a(ip6lo, 0, 0, NULL, &v6nl);
            v6sml = 2; v6smst = v6a(ip6lo, 0, 0, sb, &v6sml);
        }
        g_ret = 1; g_err = 0;
        ROW("v4s=%08lX/%08lX/%08lX/%08lX/%d tr=%08lX/%d v4n=%08lX/%lu v4sm=%08lX/%lu v6n=%08lX/%lu v6sm=%08lX/%lu",
            (unsigned long)st1, (unsigned long)st0, (unsigned long)oct1, (unsigned long)oct0, o0,
            (unsigned long)trst, trch,
            (unsigned long)v4nst, (unsigned long)v4nl,
            (unsigned long)v4smst, (unsigned long)v4sml,
            (unsigned long)v6nst, (unsigned long)v6nl,
            (unsigned long)v6smst, (unsigned long)v6sml);
    }
}

/* ==== Group 4: S125-WO-25..31 (PE Resources, LoadStringW/A, EnumResource*, SystemInfo) ==== */

typedef struct {
    UINT min_bundle;
    UINT found_id;
    int  found_len;
    WCHAR found_str[64];
} S125_STR_FIND;

static BOOL CALLBACK s125_find_str_bundle(HMODULE hm, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    S125_STR_FIND *ctx = (S125_STR_FIND *)(uintptr_t)lp;
    (void)type;
    if (IS_INTRESOURCE(name)) {
        UINT b = (UINT)(uintptr_t)name;
        if (b > 0 && b < ctx->min_bundle) {
            UINT base_id = (b - 1u) * 16u;
            UINT i;
            for (i = 0; i < 16; i++) {
                WCHAR tmp[64];
                int n = LoadStringW(hm, base_id + i, tmp, 64);
                if (n >= 2) {
                    ctx->min_bundle = b;
                    ctx->found_id = base_id + i;
                    ctx->found_len = n;
                    memcpy(ctx->found_str, tmp, sizeof tmp);
                    break;
                }
            }
        }
    }
    return TRUE;
}

static BOOL CALLBACK s125_enum_type_stop(HMODULE hm, LPWSTR t, LONG_PTR lp)
{ (void)hm; (void)t; (*(int *)(uintptr_t)lp)++; return FALSE; }
static BOOL CALLBACK s125_enum_type_all(HMODULE hm, LPWSTR t, LONG_PTR lp)
{ (void)hm; (void)t; (*(int *)(uintptr_t)lp)++; return TRUE; }
static BOOL CALLBACK s125_enum_name_stop(HMODULE hm, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{ (void)hm; (void)t; (void)n; (*(int *)(uintptr_t)lp)++; return FALSE; }
static BOOL CALLBACK s125_enum_name_all(HMODULE hm, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{ (void)hm; (void)t; (void)n; (*(int *)(uintptr_t)lp)++; return TRUE; }
static BOOL CALLBACK s125_enum_lang_stop(HMODULE hm, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR lp)
{ (void)hm; (void)t; (void)n; (void)l; (*(int *)(uintptr_t)lp)++; return FALSE; }
static BOOL CALLBACK s125_enum_lang_all(HMODULE hm, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR lp)
{ (void)hm; (void)t; (void)n; (void)l; (*(int *)(uintptr_t)lp)++; return TRUE; }

static void grp_wo_res_sys(int arg)
{
    HMODULE hk = GetModuleHandleW(L"kernel32.dll");
    HMODULE hu = GetModuleHandleW(L"user32.dll");
    S125_STR_FIND sf;
    (void)arg;

    memset(&sf, 0, sizeof sf);
    sf.min_bundle = 0xFFFFFFFFu;
    if (hu) EnumResourceNamesW(hu, MAKEINTRESOURCEW(6), s125_find_str_bundle, (LONG_PTR)(uintptr_t)&sf);

    if (CASE("S125-WO-25.resource_load_free")) {
        HRSRC hr = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0);
        DWORD sz = hr ? SizeofResource(hk, hr) : 0;
        HGLOBAL hg = hr ? LoadResource(hk, hr) : NULL;
        void *p = hg ? LockResource(hg) : NULL;
        BOOL fr = hg ? FreeResource(hg) : -1;
        void *lk0;
        BOOL fr0;
        HGLOBAL lr0;
        DWORD sr0;
        DWORD efe = S125_SENTINEL, elr = S125_SENTINEL, esr = S125_SENTINEL;
        DWORD et = S125_SENTINEL, en = S125_SENTINEL, el = S125_SENTINEL;
        char sfe[16], slr[16], ssr[16], st[16], sn[16], sl[16];

        lk0 = LockResource(NULL);
        SetLastError(S125_SENTINEL); fr0 = FreeResource(NULL); efe = GetLastError();
        SetLastError(S125_SENTINEL); lr0 = LoadResource(hk, NULL); elr = GetLastError();
        SetLastError(S125_SENTINEL); sr0 = SizeofResource(hk, NULL); esr = GetLastError();

        SetLastError(S125_SENTINEL); (void)FindResourceExW(hk, MAKEINTRESOURCEW(999), MAKEINTRESOURCEW(1), 0); et = GetLastError();
        SetLastError(S125_SENTINEL); (void)FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(9999), 0); en = GetLastError();
        SetLastError(S125_SENTINEL); (void)FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0x0401); el = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d/%d/%d nulls=%d/%d/%s/%d/%s/%lu/%s miss=%s/%s/%s",
            hr != NULL, sz > 0, p != NULL, fr ? 1 : 0,
            lk0 == NULL, fr0 ? 1 : 0, fmt_err(efe, sfe),
            lr0 == NULL, fmt_err(elr, slr), (unsigned long)sr0, fmt_err(esr, ssr),
            fmt_err(et, st), fmt_err(en, sn), fmt_err(el, sl));
    }

    if (CASE("S125-WO-26.loadstringw_matrix")) {
        const WCHAR *ro = NULL;
        WCHAR b[8];
        int r0 = -9, r1 = -9, rt = -9, rn = -9, rnb = -9, rm = -9, rm0 = -9;
        DWORD en = S125_SENTINEL, enb = S125_SENTINEL, em = S125_SENTINEL, em0 = S125_SENTINEL;
        int ro_match = 0, b1_0 = -1, b1_1 = -1, tr_c0 = 0, tr_nul = 0, mb0 = -1, rk = 0;
        char sn[16], snb[16], sm[16], sm0[16];

        if (hu && sf.found_len >= 2) {
            ro = NULL;
            r0 = LoadStringW(hu, sf.found_id, (LPWSTR)&ro, 0);
            if (ro && r0 == sf.found_len) ro_match = (wcsncmp(ro, sf.found_str, (size_t)sf.found_len) == 0);

            b[0] = L'X'; b[1] = L'Y'; b[2] = 0;
            r1 = LoadStringW(hu, sf.found_id, b, 1);
            b1_0 = (int)b[0]; b1_1 = (int)b[1];

            b[0] = L'X'; b[1] = L'Y'; b[2] = 0;
            rt = LoadStringW(hu, sf.found_id, b, 2);
            tr_c0 = (b[0] == sf.found_str[0]); tr_nul = (b[1] == 0);

            SetLastError(S125_SENTINEL); rn = LoadStringW(hu, sf.found_id, b, -1); en = GetLastError();
            SetLastError(S125_SENTINEL); rnb = LoadStringW(hu, sf.found_id, NULL, 16); enb = GetLastError();

            b[0] = L'Z'; b[1] = 0;
            SetLastError(S125_SENTINEL); rm = LoadStringW(hu, 65432u, b, 8); em = GetLastError();
            mb0 = (int)b[0];

            ro = (const WCHAR *)(uintptr_t)0x1234u;
            SetLastError(S125_SENTINEL); rm0 = LoadStringW(hu, 65432u, (LPWSTR)&ro, 0); em0 = GetLastError();
            rk = (ro == (const WCHAR *)(uintptr_t)0x1234u);
        }
        g_ret = 1; g_err = 0;
        ROW("z0=%d/%d/%d n1=%d/%d/%d tr=%d/%d/%d neg=%d/%s nbuf=%d/%s miss=%d/%s/%d miss0=%d/%s/%d",
            r0 == sf.found_len, ro != NULL, ro_match,
            r1, b1_0, b1_1, rt, tr_c0, tr_nul,
            rn, fmt_err(en, sn), rnb, fmt_err(enb, snb),
            rm, fmt_err(em, sm), mb0, rm0, fmt_err(em0, sm0), rk);
    }

    if (CASE("S125-WO-27.loadstringa_matrix")) {
        char a[64];
        int ra = -9, r0 = -9, r1 = -9, rn = -9, rnb = -9, rm = -9;
        DWORD e0 = S125_SENTINEL, en = S125_SENTINEL, enb = S125_SENTINEL, em = S125_SENTINEL;
        int a0_0 = -1, a1_0 = -1, a1_1 = -1, am0 = -1;
        char s0[16], sn[16], snb[16], sm[16];

        memset(a, 0, sizeof a);
        if (hu && sf.found_len >= 2) {
            ra = LoadStringA(hu, sf.found_id, a, 64);
            a[0] = 'X'; a[1] = 0;
            SetLastError(S125_SENTINEL); r0 = LoadStringA(hu, sf.found_id, a, 0); e0 = GetLastError();
            a0_0 = (unsigned char)a[0];
            a[0] = 'X'; a[1] = 'Y'; a[2] = 0;
            r1 = LoadStringA(hu, sf.found_id, a, 1);
            a1_0 = (unsigned char)a[0]; a1_1 = (unsigned char)a[1];
            SetLastError(S125_SENTINEL); rn = LoadStringA(hu, sf.found_id, a, -1); en = GetLastError();
            SetLastError(S125_SENTINEL); rnb = LoadStringA(hu, sf.found_id, NULL, 16); enb = GetLastError();
            a[0] = 'Z'; a[1] = 0;
            SetLastError(S125_SENTINEL); rm = LoadStringA(hu, 65432u, a, 8); em = GetLastError();
            am0 = (unsigned char)a[0];
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d n0=%d/%s/%d n1=%d/%d/%d neg=%d/%s nbuf=%d/%s miss=%d/%s/%d",
            ra > 0, r0, fmt_err(e0, s0), a0_0, r1, a1_0, a1_1,
            rn, fmt_err(en, sn), rnb, fmt_err(enb, snb), rm, fmt_err(em, sm), am0);
    }

    if (CASE("S125-WO-28.enum_resources_stop")) {
        int cts = 0, ctf = 0, cns = 0, cnf = 0, cls = 0, clf = 0, cm = 0;
        int ots, otf, ons, onf, ols, olf;
        DWORD ets, etf, ens, enf, els, elf, em1, em2;
        char sts[16], stf[16], sns[16], snf[16], sls[16], slf[16], sm1[16], sm2[16];

        SetLastError(S125_SENTINEL); ots = EnumResourceTypesW(hk, s125_enum_type_stop, (LONG_PTR)(uintptr_t)&cts) ? 1 : 0; ets = GetLastError();
        SetLastError(S125_SENTINEL); otf = EnumResourceTypesW(hk, s125_enum_type_all, (LONG_PTR)(uintptr_t)&ctf) ? 1 : 0; etf = GetLastError();
        SetLastError(S125_SENTINEL); ons = EnumResourceNamesW(hk, MAKEINTRESOURCEW(16), s125_enum_name_stop, (LONG_PTR)(uintptr_t)&cns) ? 1 : 0; ens = GetLastError();
        SetLastError(S125_SENTINEL); onf = EnumResourceNamesW(hk, MAKEINTRESOURCEW(16), s125_enum_name_all, (LONG_PTR)(uintptr_t)&cnf) ? 1 : 0; enf = GetLastError();
        SetLastError(S125_SENTINEL); ols = EnumResourceLanguagesW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), s125_enum_lang_stop, (LONG_PTR)(uintptr_t)&cls) ? 1 : 0; els = GetLastError();
        SetLastError(S125_SENTINEL); olf = EnumResourceLanguagesW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), s125_enum_lang_all, (LONG_PTR)(uintptr_t)&clf) ? 1 : 0; elf = GetLastError();
        SetLastError(S125_SENTINEL); (void)EnumResourceNamesW(hk, MAKEINTRESOURCEW(999), s125_enum_name_all, (LONG_PTR)(uintptr_t)&cm); em1 = GetLastError();
        SetLastError(S125_SENTINEL); (void)EnumResourceLanguagesW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(9999), s125_enum_lang_all, (LONG_PTR)(uintptr_t)&cm); em2 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ts=%d/%s/%d tf=%d/%s/%d ns=%d/%s/%d nf=%d/%s/%d ls=%d/%s/%d lf=%d/%s/%d miss=%s/%s",
            ots, fmt_err(ets, sts), cts, otf, fmt_err(etf, stf), ctf > 0,
            ons, fmt_err(ens, sns), cns, onf, fmt_err(enf, snf), cnf > 0,
            ols, fmt_err(els, sls), cls, olf, fmt_err(elf, slf), clf > 0,
            fmt_err(em1, sm1), fmt_err(em2, sm2));
    }

    if (CASE("S125-WO-29.enum_resources_ex")) {
        typedef BOOL (WINAPI *fn_etx)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR, DWORD, LANGID);
        typedef BOOL (WINAPI *fn_enx)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR, DWORD, LANGID);
        typedef BOOL (WINAPI *fn_elx)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR, DWORD, LANGID);
        fn_etx etx = hk ? (fn_etx)GET(hk, "EnumResourceTypesExW") : NULL;
        fn_enx enx = hk ? (fn_enx)GET(hk, "EnumResourceNamesExW") : NULL;
        fn_elx elx = hk ? (fn_elx)GET(hk, "EnumResourceLanguagesExW") : NULL;
        int o1 = 0, o2 = 0, o3 = 0, oln = 0, oval = 0, olm = 0;
        int c1 = 0, cln = 0, cval = 0, clm = 0;
        DWORD e1 = S125_SENTINEL, e2 = S125_SENTINEL, e3 = S125_SENTINEL, elm = S125_SENTINEL;
        char s1[16], s2[16], s3[16], slm[16];

        if (etx && enx && elx) {
            SetLastError(S125_SENTINEL); o1 = etx(hk, s125_enum_type_all, (LONG_PTR)(uintptr_t)&c1, 0x100u, 0) ? 1 : 0; e1 = GetLastError();
            SetLastError(S125_SENTINEL); o2 = enx(hk, MAKEINTRESOURCEW(16), s125_enum_name_all, (LONG_PTR)(uintptr_t)&c1, 0x100u, 0) ? 1 : 0; e2 = GetLastError();
            SetLastError(S125_SENTINEL); o3 = elx(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), s125_enum_lang_all, (LONG_PTR)(uintptr_t)&c1, 0x100u, 0) ? 1 : 0; e3 = GetLastError();
            oln = etx(hk, s125_enum_type_all, (LONG_PTR)(uintptr_t)&cln, 1u, 0) ? 1 : 0;
            oval = etx(hk, s125_enum_type_all, (LONG_PTR)(uintptr_t)&cval, 1u | 8u, 0) ? 1 : 0;
            SetLastError(S125_SENTINEL); olm = elx(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), s125_enum_lang_all, (LONG_PTR)(uintptr_t)&clm, 1u, 0x0407u) ? 1 : 0; elm = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("badf=%d/%s,%d/%s,%d/%s ln=%d/%d val=%d/%d lmiss=%d/%s/%d",
            o1, fmt_err(e1, s1), o2, fmt_err(e2, s2), o3, fmt_err(e3, s3),
            oln, cln > 0, oval, cval > 0, olm, fmt_err(elm, slm), clm);
    }

    if (CASE("S125-WO-30.productinfo_wow64_2")) {
        typedef BOOL (WINAPI *fn_gpi)(DWORD, DWORD, DWORD, DWORD, PDWORD);
        typedef BOOL (WINAPI *fn_w2)(HANDLE, USHORT *, USHORT *);
        fn_gpi gpi = hk ? (fn_gpi)GET(hk, "GetProductInfo") : NULL;
        fn_w2 w2 = hk ? (fn_w2)GET(hk, "IsWow64Process2") : NULL;
        int gp_o[6] = { 0 }, gp_nz[5] = { 0 };
        DWORD gp_en = S125_SENTINEL;
        int w2n_o = 0, w2c_o = 0, w2nn_o = 0, w2b_o = 0;
        DWORD w2n_e = S125_SENTINEL, w2b_e = S125_SENTINEL;
        USHORT pm_c = 0xFFFFu, nm_c = 0xFFFFu, pm_nn = 0xFFFFu;
        char sgn[16], swn[16], swb[16];

        if (gpi) {
            DWORD t;
            t = 99; gp_o[0] = gpi(5, 1, 0, 0, &t) ? 1 : 0; gp_nz[0] = (t != 0);
            t = 99; gp_o[1] = gpi(6, 0, 0, 0, &t) ? 1 : 0; gp_nz[1] = (t != 0);
            t = 99; gp_o[2] = gpi(6, 99, 0, 0, &t) ? 1 : 0; gp_nz[2] = (t != 0);
            t = 99; gp_o[3] = gpi(10, 0, 0, 0, &t) ? 1 : 0; gp_nz[3] = (t != 0);
            t = 99; gp_o[4] = gpi(10, 0, 99, 0, &t) ? 1 : 0; gp_nz[4] = (t != 0);
            SetLastError(S125_SENTINEL); gp_o[5] = gpi(10, 0, 0, 0, NULL) ? 1 : 0; gp_en = GetLastError();
        }
        if (w2) {
            USHORT pm = 0xFFFFu, nm = 0xFFFFu;
            SetLastError(S125_SENTINEL); w2n_o = w2(NULL, &pm, &nm) ? 1 : 0; w2n_e = GetLastError();
            w2c_o = w2(GetCurrentProcess(), &pm_c, &nm_c) ? 1 : 0;
            w2nn_o = w2(GetCurrentProcess(), &pm_nn, NULL) ? 1 : 0;
            SetLastError(S125_SENTINEL); w2b_o = w2((HANDLE)(ULONG_PTR)0x12345u, &pm, &nm) ? 1 : 0; w2b_e = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("gp5=%d/%d gp60=%d/%d gp699=%d/%d gp10=%d/%d gp10s=%d/%d gpn=%d/%s w2n=%d/%s w2c=%d/%04X/%04X w2nn=%d/%04X w2b=%d/%s",
            gp_o[0], gp_nz[0], gp_o[1], gp_nz[1], gp_o[2], gp_nz[2],
            gp_o[3], gp_nz[3], gp_o[4], gp_nz[4], gp_o[5], fmt_err(gp_en, sgn),
            w2n_o, fmt_err(w2n_e, swn), w2c_o, (unsigned)pm_c, (unsigned)nm_c,
            w2nn_o, (unsigned)pm_nn, w2b_o, fmt_err(w2b_e, swb));
    }

    if (CASE("S125-WO-31.memstat_vermask_compname")) {
        struct { MEMORYSTATUSEX m; BYTE pad[16]; } mb;
        int o0 = 0, os = 0, ob = 0, ook = 0, valid = 0, on = 0;
        DWORD e0 = S125_SENTINEL, es = S125_SENTINEL, eb = S125_SENTINEL, en = S125_SENTINEL;
        ULONGLONG mask = 0;
        WCHAR b[64];
        DWORD n = 64, n1 = 1;
        int o8 = 0, om1 = 0, osm1 = 0, osm2 = 0, b0 = -1;
        DWORD e8 = S125_SENTINEL, em1 = S125_SENTINEL, esm1 = S125_SENTINEL, esm2 = S125_SENTINEL;
        char s0[16], ss[16], sb[16], sn[16], s8[16], sm1[16], ssm1[16], ssm2[16];

        memset(&mb, 0, sizeof mb); mb.m.dwLength = 0;
        SetLastError(S125_SENTINEL); o0 = GlobalMemoryStatusEx(&mb.m) ? 1 : 0; e0 = GetLastError();
        memset(&mb, 0, sizeof mb); mb.m.dwLength = (DWORD)sizeof(MEMORYSTATUSEX) - 1;
        SetLastError(S125_SENTINEL); os = GlobalMemoryStatusEx(&mb.m) ? 1 : 0; es = GetLastError();
        memset(&mb, 0, sizeof mb); mb.m.dwLength = (DWORD)sizeof(MEMORYSTATUSEX) + 4;
        SetLastError(S125_SENTINEL); ob = GlobalMemoryStatusEx(&mb.m) ? 1 : 0; eb = GetLastError();
        memset(&mb, 0, sizeof mb); mb.m.dwLength = (DWORD)sizeof(MEMORYSTATUSEX);
        ook = GlobalMemoryStatusEx(&mb.m) ? 1 : 0;
        valid = (ook && mb.m.ullTotalPhys > 0 && mb.m.ullTotalVirtual > 0 && mb.m.ullAvailExtendedVirtual == 0);
        g_exc = 0;
        TRY SetLastError(S125_SENTINEL); on = GlobalMemoryStatusEx(NULL) ? 1 : 0; en = GetLastError(); CATCH
        if (g_exc) { on = -1; en = g_exc; g_exc = 0; }

        mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        mask = VerSetConditionMask(mask, VER_MINORVERSION, VER_GREATER_EQUAL);
        mask = VerSetConditionMask(mask, VER_BUILDNUMBER, VER_GREATER_EQUAL);

        n = 64; SetLastError(S125_SENTINEL); o8 = GetComputerNameExW((COMPUTER_NAME_FORMAT)8, b, &n) ? 1 : 0; e8 = GetLastError();
        n = 64; SetLastError(S125_SENTINEL); om1 = GetComputerNameExW((COMPUTER_NAME_FORMAT)-1, b, &n) ? 1 : 0; em1 = GetLastError();
        b[0] = L'X'; b[1] = 0; n = 1;
        SetLastError(S125_SENTINEL); osm1 = GetComputerNameExW(ComputerNameNetBIOS, b, &n) ? 1 : 0; esm1 = GetLastError();
        b0 = (int)b[0];
        b[0] = L'X'; b[1] = 0; n1 = 1;
        SetLastError(S125_SENTINEL); osm2 = GetComputerNameW(b, &n1) ? 1 : 0; esm2 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("gms=%d/%s,%d/%s,%d/%s,%d/%d,%d/%s vcm=%016llX cne=%d/%s,%d/%s csm=%d/%s/%d,%d/%s",
            o0, fmt_err(e0, s0), os, fmt_err(es, ss), ob, fmt_err(eb, sb), ook, valid, on, fmt_err(en, sn),
            (unsigned long long)mask,
            o8, fmt_err(e8, s8), om1, fmt_err(em1, sm1),
            osm1, fmt_err(esm1, ssm1), b0, osm2, fmt_err(esm2, ssm2));
    }
}

/* ==== Group 5: S125-WO-32..36 (PathCch* in kernelbase.dll) ==== */

static void grp_wo_pathcch(int arg)
{
    HMODULE hkb = LoadLibraryW(L"kernelbase.dll");
    (void)arg;

    if (CASE("S125-WO-32.pathcch_canonicalize")) {
        typedef HRESULT (WINAPI *fn_can)(PWSTR, size_t, PCWSTR, ULONG);
        fn_can can = hkb ? (fn_can)GET(hkb, "PathCchCanonicalizeEx") : NULL;
        WCHAR out[320];
        HRESULT hc0 = E_FAIL, hcbig = E_FAIL, hbf1 = E_FAIL, hbf2 = E_FAIL, hbf3 = E_FAIL;
        HRESULT hd1 = E_FAIL, hd3 = E_FAIL, hdot = E_FAIL, hsm = E_FAIL, hsl = E_FAIL;
        char sd1[64] = "-", sd3[64] = "-", sdot[64] = "-", ssl[64] = "-";
        int sm_c0 = -1;

        if (can) {
            hc0   = can(out, 0, L"C:\\a", 0);
            hcbig = can(out, 0x8001u, L"C:\\a", 0);
            hbf1  = can(out, 320, L"C:\\a", 2u | 4u);
            hbf2  = can(out, 320, L"C:\\a", 2u);
            hbf3  = can(out, 320, L"C:\\a", 0x10u | 1u);

            memset(out, 0, sizeof out);
            hd1 = can(out, 320, L"C:", 0);
            w_to_ascii(out, sd1, (int)sizeof sd1);

            memset(out, 0, sizeof out); out[0] = L'Z';
            hd3 = can(out, 3, L"C:", 0);
            w_to_ascii(out, sd3, (int)sizeof sd3);

            memset(out, 0, sizeof out);
            hdot = can(out, 320, L"C:\\a\\b\\..\\c.", 0);
            w_to_ascii(out, sdot, (int)sizeof sdot);

            out[0] = L'X'; out[1] = 0;
            hsm = can(out, 4, L"C:\\abcd", 0);
            sm_c0 = (int)out[0];

            memset(out, 0, sizeof out);
            hsl = can(out, 320, L"C:/a//b/", 0x40u);
            w_to_ascii(out, ssl, (int)sizeof ssl);
        }
        g_ret = 1; g_err = 0;
        ROW("c0=%08lX/%08lX bf=%08lX/%08lX/%08lX drv=%08lX/%s,%08lX/%s dot=%08lX/%s sm=%08lX/%d sl=%08lX/%s",
            (unsigned long)hc0, (unsigned long)hcbig,
            (unsigned long)hbf1, (unsigned long)hbf2, (unsigned long)hbf3,
            (unsigned long)hd1, sd1, (unsigned long)hd3, sd3,
            (unsigned long)hdot, sdot, (unsigned long)hsm, sm_c0, (unsigned long)hsl, ssl);
    }

    if (CASE("S125-WO-33.pathcch_combine_append")) {
        typedef HRESULT (WINAPI *fn_comb)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG);
        typedef HRESULT (WINAPI *fn_app)(PWSTR, size_t, PCWSTR, ULONG);
        fn_comb comb = hkb ? (fn_comb)GET(hkb, "PathCchCombineEx") : NULL;
        fn_app  app  = hkb ? (fn_app)GET(hkb, "PathCchAppendEx") : NULL;
        WCHAR out[64];
        HRESULT hnn = E_FAIL, hcb = E_FAIL, hap = E_FAIL, hab = E_FAIL, htr = E_FAIL, hsm = E_FAIL;
        char scb[64] = "-", sap[64] = "-", sab[64] = "-", str[64] = "-";
        int sm_c0 = -1;

        if (comb && app) {
            hnn = comb(out, 64, NULL, NULL, 0);
            memset(out, 0, sizeof out); hcb = comb(out, 64, L"C:\\a", L"\\b", 0); w_to_ascii(out, scb, (int)sizeof scb);
            wcscpy(out, L"C:\\a"); hap = app(out, 64, L"\\b", 0); w_to_ascii(out, sap, (int)sizeof sap);
            memset(out, 0, sizeof out); hab = comb(out, 64, L"C:\\a", L"D:\\x", 0); w_to_ascii(out, sab, (int)sizeof sab);
            memset(out, 0, sizeof out); htr = comb(out, 64, L"C:\\a", L"b", 0x20u); w_to_ascii(out, str, (int)sizeof str);
            wcscpy(out, L"C:\\a"); hsm = app(out, 5, L"bcde", 0); sm_c0 = (int)out[0];
        }
        g_ret = 1; g_err = 0;
        ROW("nn=%08lX comb=%08lX/%s app=%08lX/%s abs=%08lX/%s tr=%08lX/%s sm=%08lX/%d",
            (unsigned long)hnn, (unsigned long)hcb, scb, (unsigned long)hap, sap,
            (unsigned long)hab, sab, (unsigned long)htr, str, (unsigned long)hsm, sm_c0);
    }

    if (CASE("S125-WO-34.pathcch_backslash")) {
        typedef HRESULT (WINAPI *fn_bs)(PWSTR, size_t, PWSTR *, size_t *);
        fn_bs addb = hkb ? (fn_bs)GET(hkb, "PathCchAddBackslashEx") : NULL;
        fn_bs remb = hkb ? (fn_bs)GET(hkb, "PathCchRemoveBackslashEx") : NULL;
        WCHAR b[16], *pe = NULL;
        size_t rem = 0;
        HRESULT ha0 = E_FAIL, hr0 = E_FAIL, hemp = E_FAIL, hadd = E_FAIL, hdup = E_FAIL;
        HRESULT htgt = E_FAIL, hrdir = E_FAIL, hrrt = E_FAIL;
        int e_emp = -1, e_add = -1, e_dup = -1, e_dir = -1, e_rt = -1;
        size_t r_emp = 0, r_add = 0, r_dup = 0, r_dir = 0, r_rt = 0;
        char sadd[32] = "-", sdir[32] = "-", srt[32] = "-";

        if (addb && remb) {
            b[0] = 0;
            ha0 = addb(b, 0, &pe, &rem);
            hr0 = remb(b, 0, &pe, &rem);

            b[0] = 0; pe = NULL; rem = 0;
            hemp = addb(b, 8, &pe, &rem);
            e_emp = pe ? (int)(pe - b) : -1; r_emp = rem;

            wcscpy(b, L"C:\\a"); pe = NULL; rem = 0;
            hadd = addb(b, 10, &pe, &rem);
            w_to_ascii(b, sadd, (int)sizeof sadd);
            e_add = pe ? (int)(pe - b) : -1; r_add = rem;

            pe = NULL; rem = 0;
            hdup = addb(b, 10, &pe, &rem);
            e_dup = pe ? (int)(pe - b) : -1; r_dup = rem;

            wcscpy(b, L"C:\\a"); pe = NULL; rem = 0;
            htgt = addb(b, 5, &pe, &rem);

            wcscpy(b, L"C:\\a\\"); pe = NULL; rem = 0;
            hrdir = remb(b, 10, &pe, &rem);
            w_to_ascii(b, sdir, (int)sizeof sdir);
            e_dir = pe ? (int)(pe - b) : -1; r_dir = rem;

            wcscpy(b, L"C:\\"); pe = NULL; rem = 0;
            hrrt = remb(b, 10, &pe, &rem);
            w_to_ascii(b, srt, (int)sizeof srt);
            e_rt = pe ? (int)(pe - b) : -1; r_rt = rem;
        }
        g_ret = 1; g_err = 0;
        ROW("z0=%08lX/%08lX emp=%08lX/%d/%u add=%08lX/%s/%d/%u dup=%08lX/%d/%u tight=%08lX rdir=%08lX/%s/%d/%u rrt=%08lX/%s/%d/%u",
            (unsigned long)ha0, (unsigned long)hr0,
            (unsigned long)hemp, e_emp, (unsigned)r_emp,
            (unsigned long)hadd, sadd, e_add, (unsigned)r_add,
            (unsigned long)hdup, e_dup, (unsigned)r_dup,
            (unsigned long)htgt,
            (unsigned long)hrdir, sdir, e_dir, (unsigned)r_dir,
            (unsigned long)hrrt, srt, e_rt, (unsigned)r_rt);
    }

    if (CASE("S125-WO-35.pathcch_root_prefix")) {
        typedef HRESULT (WINAPI *fn_buf)(PWSTR, size_t);
        typedef HRESULT (WINAPI *fn_skip)(PCWSTR, PCWSTR *);
        typedef BOOL    (WINAPI *fn_isr)(PCWSTR);
        fn_buf  rfs  = hkb ? (fn_buf)GET(hkb, "PathCchRemoveFileSpec") : NULL;
        fn_buf  s2r  = hkb ? (fn_buf)GET(hkb, "PathCchStripToRoot") : NULL;
        fn_skip skr  = hkb ? (fn_skip)GET(hkb, "PathCchSkipRoot") : NULL;
        fn_buf  stp  = hkb ? (fn_buf)GET(hkb, "PathCchStripPrefix") : NULL;
        fn_isr  isr  = hkb ? (fn_isr)GET(hkb, "PathCchIsRoot") : NULL;
        WCHAR b[64];
        HRESULT hrfs[3] = { E_FAIL, E_FAIL, E_FAIL }, hrel[3] = { E_FAIL, E_FAIL, E_FAIL };
        HRESULT hst1 = E_FAIL, hst2 = E_FAIL, hstr = E_FAIL, hsk1 = E_FAIL, hsk2 = E_FAIL;
        HRESULT hpr1 = E_FAIL, hpr2 = E_FAIL, hpr3 = E_FAIL;
        char brfs[3][32] = { "-", "-", "-" }, brel[3][32] = { "-", "-", "-" };
        char bst1[32] = "-", bpr1[32] = "-", bpr2[32] = "-";
        int str_c0 = -1, sk_ch = 0, ir[5] = { 0 };

        if (rfs && s2r && skr && stp && isr) {
            const WCHAR *p = NULL;
            int i;
            wcscpy(b, L"C:\\a\\b");
            for (i = 0; i < 3; i++) { hrfs[i] = rfs(b, 32); w_to_ascii(b, brfs[i], 32); }
            wcscpy(b, L"foo\\bar");
            for (i = 0; i < 3; i++) { hrel[i] = rfs(b, 32); w_to_ascii(b, brel[i], 32); }

            wcscpy(b, L"C:\\a\\b"); hst1 = s2r(b, 32); w_to_ascii(b, bst1, 32);
            hst2 = s2r(b, 32);
            wcscpy(b, L"rel"); hstr = s2r(b, 32); str_c0 = (int)b[0];

            hsk1 = skr(L"C:\\a", &p); sk_ch = (p ? (int)*p : 0);
            hsk2 = skr(L"rel", &p);

            wcscpy(b, L"\\\\?\\C:\\a"); hpr1 = stp(b, 32); w_to_ascii(b, bpr1, 32);
            wcscpy(b, L"\\\\?\\UNC\\srv\\sh\\f"); hpr2 = stp(b, 32); w_to_ascii(b, bpr2, 32);
            wcscpy(b, L"C:\\a"); hpr3 = stp(b, 32);

            ir[0] = isr(L"C:\\") ? 1 : 0;
            ir[1] = isr(L"C:") ? 1 : 0;
            ir[2] = isr(L"\\") ? 1 : 0;
            ir[3] = isr(L"C:\\a") ? 1 : 0;
            ir[4] = isr(NULL) ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("rfs=%08lX/%s,%08lX/%s,%08lX/%s rel=%08lX/%s,%08lX/%s,%08lX/%s str=%08lX/%s,%08lX,%08lX/%d sk=%08lX/%d,%08lX pre=%08lX/%s,%08lX/%s,%08lX isr=%d/%d/%d/%d/%d",
            (unsigned long)hrfs[0], brfs[0], (unsigned long)hrfs[1], brfs[1], (unsigned long)hrfs[2], brfs[2],
            (unsigned long)hrel[0], brel[0], (unsigned long)hrel[1], brel[1], (unsigned long)hrel[2], brel[2],
            (unsigned long)hst1, bst1, (unsigned long)hst2, (unsigned long)hstr, str_c0,
            (unsigned long)hsk1, sk_ch, (unsigned long)hsk2,
            (unsigned long)hpr1, bpr1, (unsigned long)hpr2, bpr2, (unsigned long)hpr3,
            ir[0], ir[1], ir[2], ir[3], ir[4]);
    }

    if (CASE("S125-WO-36.pathcch_extension")) {
        typedef HRESULT (WINAPI *fn_fe)(PCWSTR, size_t, PCWSTR *);
        typedef HRESULT (WINAPI *fn_ae)(PWSTR, size_t, PCWSTR);
        typedef HRESULT (WINAPI *fn_re)(PWSTR, size_t);
        fn_fe fe = hkb ? (fn_fe)GET(hkb, "PathCchFindExtension") : NULL;
        fn_ae ae = hkb ? (fn_ae)GET(hkb, "PathCchAddExtension") : NULL;
        fn_ae rn = hkb ? (fn_ae)GET(hkb, "PathCchRenameExtension") : NULL;
        fn_re rm = hkb ? (fn_re)GET(hkb, "PathCchRemoveExtension") : NULL;
        WCHAR b[32];
        HRESULT hf1 = E_FAIL, hf2 = E_FAIL, hf3 = E_FAIL;
        HRESULT ha1 = E_FAIL, ha2 = E_FAIL, hae = E_FAIL, had = E_FAIL;
        HRESULT hab1 = E_FAIL, hab2 = E_FAIL, hab3 = E_FAIL;
        HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hrm = E_FAIL;
        char se1[32] = "-", sb1[32] = "-", sbe[32] = "-", sbd[32] = "-", sr1[32] = "-", sr2[32] = "-";
        int e2_emp = -1;

        if (fe && ae && rn && rm) {
            const WCHAR *e = NULL;
            hf1 = fe(L"C:\\a.b\\c.txt", 32, &e); if (e) w_to_ascii(e, se1, 32);
            e = NULL; hf2 = fe(L"a.b c", 32, &e); e2_emp = (e && *e == 0);
            e = NULL; hf3 = fe(L"a.b", 3, &e);

            wcscpy(b, L"foo"); ha1 = ae(b, 16, L"txt"); w_to_ascii(b, sb1, 32);
            ha2 = ae(b, 16, L"txt");
            wcscpy(b, L"foo"); hae = ae(b, 16, L""); w_to_ascii(b, sbe, 32);
            wcscpy(b, L"foo"); had = ae(b, 16, L"."); w_to_ascii(b, sbd, 32);
            wcscpy(b, L"foo"); hab1 = ae(b, 16, L"a.b");
            wcscpy(b, L"foo"); hab2 = ae(b, 16, L"a\\b");
            wcscpy(b, L"foo"); hab3 = ae(b, 16, L"a b");

            wcscpy(b, L"foo.txt"); hr1 = rn(b, 16, L".md"); w_to_ascii(b, sr1, 32);
            hr2 = rn(b, 16, L""); w_to_ascii(b, sr2, 32);
            hrm = rm(b, 16);
        }
        g_ret = 1; g_err = 0;
        ROW("find=%08lX/%s,%08lX/%d,%08lX add=%08lX/%s,%08lX,%08lX/%s,%08lX/%s,%08lX/%08lX/%08lX ren=%08lX/%s,%08lX/%s,%08lX",
            (unsigned long)hf1, se1, (unsigned long)hf2, e2_emp, (unsigned long)hf3,
            (unsigned long)ha1, sb1, (unsigned long)ha2, (unsigned long)hae, sbe,
            (unsigned long)had, sbd, (unsigned long)hab1, (unsigned long)hab2, (unsigned long)hab3,
            (unsigned long)hr1, sr1, (unsigned long)hr2, sr2, (unsigned long)hrm);
    }
}

/* ==== Group 6: S125-WO-37..42 (DriveType, Volume*, QueryDosDevice, TempPath2, HardLink, FinalPath, CompressedSize) ==== */

static void grp_wo_vol_file(int arg)
{
    HMODULE hkb = LoadLibraryW(L"kernelbase.dll");
    (void)arg;

    if (CASE("S125-WO-37.getdrivetype_matrix")) {
        UINT t0 = GetDriveTypeW(NULL);
        UINT t1 = GetDriveTypeW(L"C:\\");
        UINT t2 = GetDriveTypeW(L"C:");
        UINT t3 = GetDriveTypeW(L"\\");
        UINT t4 = GetDriveTypeW(L"C:\\Windows");
        UINT t5 = GetDriveTypeW(L"C:\\Windows\\");
        UINT t6 = GetDriveTypeW(L"Q:\\nonexistent\\");
        UINT t7 = GetDriveTypeW(L"\\\\.\\pipe\\");
        UINT t8 = GetDriveTypeW(L"");
        g_ret = 1; g_err = 0;
        ROW("null=%u csl=%u c=%u sl=%u win=%u winsl=%u bad=%u pipe=%u emp=%u",
            t0, t1, t2, t3, t4, t5, t6, t7, t8);
    }

    if (CASE("S125-WO-38.volinfo_mountpoint")) {
        WCHAR fs[32], vb[64];
        DWORD ser = 0, mc = 0, fl = 0;
        int ovic, ov4, ov0, oviok, ovmc, ovmsm, ovmok, ovmdir;
        DWORD evic, ev4, ev0, evmc, evmsm, evmok, evmdir;
        char svic[16], sv4[16], sv0[16], svmc[16], svmsm[16], svmok[16], svmdir[16], sfs[32];
        int vlen = 0, vpre = 0;

        memset(fs, 0, sizeof fs);
        SetLastError(S125_SENTINEL); ovic = GetVolumeInformationW(L"C:", NULL, 0, NULL, &mc, &fl, fs, 32) ? 1 : 0; evic = GetLastError();
        SetLastError(S125_SENTINEL); ov4  = GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, fs, 4) ? 1 : 0; ev4 = GetLastError();
        SetLastError(S125_SENTINEL); ov0  = GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, fs, 0) ? 1 : 0; ev0 = GetLastError();
        memset(fs, 0, sizeof fs); mc = 0;
        oviok = GetVolumeInformationW(L"C:\\", NULL, 0, &ser, &mc, &fl, fs, 32) ? 1 : 0;
        w_to_ascii(fs, sfs, (int)sizeof sfs);

        memset(vb, 0, sizeof vb);
        SetLastError(S125_SENTINEL); ovmc  = GetVolumeNameForVolumeMountPointW(L"C:", vb, 64) ? 1 : 0; evmc = GetLastError();
        SetLastError(S125_SENTINEL); ovmsm = GetVolumeNameForVolumeMountPointW(L"C:\\", vb, 49) ? 1 : 0; evmsm = GetLastError();
        memset(vb, 0, sizeof vb);
        SetLastError(S125_SENTINEL); ovmok = GetVolumeNameForVolumeMountPointW(L"C:\\", vb, 64) ? 1 : 0; evmok = GetLastError();
        if (ovmok) {
            vlen = (int)wcslen(vb);
            vpre = (wcsncmp(vb, L"\\\\?\\Volume{", 11) == 0);
        }
        SetLastError(S125_SENTINEL); ovmdir = GetVolumeNameForVolumeMountPointW(L"C:\\Windows\\", vb, 64) ? 1 : 0; evmdir = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("vic=%d/%s vifs=%d/%s,%d/%s viok=%d/%lu/%s vmc=%d/%s vmsm=%d/%s vmok=%d/%s/%d/%d vmdir=%d/%s",
            ovic, fmt_err(evic, svic), ov4, fmt_err(ev4, sv4), ov0, fmt_err(ev0, sv0),
            oviok, (unsigned long)mc, sfs,
            ovmc, fmt_err(evmc, svmc), ovmsm, fmt_err(evmsm, svmsm),
            ovmok, fmt_err(evmok, svmok), vlen, vpre, ovmdir, fmt_err(evmdir, svmdir));
    }

    if (CASE("S125-WO-39.volpathname_drivestrings")) {
        WCHAR b[64];
        int oe, o0, o3, o2, o4, c0;
        DWORD ee, e0, e2;
        char se[16], s0[16], s2[16], sb3[16], sb4[16];
        DWORD need1, rshort = 0, rexact = 0, needa, rexacta = 0;
        int dnul = 0;
        WCHAR *wbuf;
        char *abuf;

        SetLastError(S125_SENTINEL); oe = GetVolumePathNameW(L"", b, 64) ? 1 : 0; ee = GetLastError();
        SetLastError(S125_SENTINEL); o0 = GetVolumePathNameW(L"C:\\Windows", b, 0) ? 1 : 0; e0 = GetLastError();
        memset(b, 0, sizeof b);
        o3 = GetVolumePathNameW(L"C:\\Windows", b, 3) ? 1 : 0; w_to_ascii(b, sb3, 16);
        b[0] = L'X'; b[1] = 0;
        SetLastError(S125_SENTINEL); o2 = GetVolumePathNameW(L"C:\\Windows", b, 2) ? 1 : 0; e2 = GetLastError();
        c0 = (int)b[0];
        memset(b, 0, sizeof b);
        o4 = GetVolumePathNameW(L"C:\\Windows", b, 4) ? 1 : 0; w_to_ascii(b, sb4, 16);

        need1 = GetLogicalDriveStringsW(0, NULL);
        wbuf = (WCHAR *)calloc((size_t)(need1 + 16), sizeof(WCHAR));
        if (wbuf && need1 > 1) {
            rshort = GetLogicalDriveStringsW(need1 - 1, wbuf);
            memset(wbuf, 0xAA, (size_t)(need1 + 8) * sizeof(WCHAR));
            rexact = GetLogicalDriveStringsW(need1, wbuf);
            if (rexact >= 1 && rexact < need1) {
                dnul = (wbuf[rexact - 1] == 0 && wbuf[rexact] == 0);
            }
        }
        free(wbuf);

        needa = GetLogicalDriveStringsA(0, NULL);
        abuf = (char *)calloc((size_t)(needa + 16), 1);
        if (abuf && needa > 0) rexacta = GetLogicalDriveStringsA(needa, abuf);
        free(abuf);

        g_ret = 1; g_err = 0;
        ROW("vpn=%d/%s,%d/%s,%d/%s,%d/%s/%d,%d/%s lds=%lu/%d/%ld/%d ldsa=%lu/%ld",
            oe, fmt_err(ee, se), o0, fmt_err(e0, s0), o3, sb3, o2, fmt_err(e2, s2), c0, o4, sb4,
            (unsigned long)(need1 % 4u), rshort == need1, (long)need1 - (long)rexact, dnul,
            (unsigned long)(needa % 4u), (long)needa - (long)rexacta);
    }

    if (CASE("S125-WO-40.querydosdevice_temppath2")) {
        typedef DWORD (WINAPI *fn_tp2)(DWORD, WCHAR *);
        fn_tp2 tp2 = hkb ? (fn_tp2)GET(hkb, "GetTempPath2W") : NULL;
        WCHAR b[256], p1[260], p2[260];
        DWORD rsm, rok, remp, rcsl, rmiss, r0;
        DWORD esm, eemp, ecsl, emiss, e0;
        char ssm[16], semp[16], scsl[16], smiss[16], s0[16];
        int dev = 0, dnul = 0, tp_f = 0, tp_same = 0, tp_r0 = 0, tp_sm = 0;

        if (!tp2 && g_k32) tp2 = (fn_tp2)GET(g_k32, "GetTempPath2W");
        SetLastError(S125_SENTINEL); rsm = QueryDosDeviceW(L"C:", b, 4); esm = GetLastError();
        memset(b, 0, sizeof b);
        rok = QueryDosDeviceW(L"C:", b, 256);
        if (rok >= 2 && rok <= 256) {
            dev = (_wcsnicmp(b, L"\\Device\\", 8) == 0);
            dnul = (b[rok - 1] == 0 && b[rok - 2] == 0);
        }
        SetLastError(S125_SENTINEL); remp  = QueryDosDeviceW(L"", b, 256); eemp = GetLastError();
        SetLastError(S125_SENTINEL); rcsl  = QueryDosDeviceW(L"C:\\", b, 256); ecsl = GetLastError();
        SetLastError(S125_SENTINEL); rmiss = QueryDosDeviceW(L"NoSuchDev_S125", b, 256); emiss = GetLastError();
        SetLastError(S125_SENTINEL); r0    = QueryDosDeviceW(L"C:", NULL, 0); e0 = GetLastError();

        if (tp2) {
            DWORD l1, l2, l1_0, l2_0, l1_s, l2_s;
            tp_f = 1;
            memset(p1, 0, sizeof p1); memset(p2, 0, sizeof p2);
            l1 = GetTempPathW(260, p1);
            l2 = tp2(260, p2);
            tp_same = (l1 == l2 && wcscmp(p1, p2) == 0);
            l1_0 = GetTempPathW(0, NULL); l2_0 = tp2(0, NULL);
            tp_r0 = (l1_0 == l2_0);
            l1_s = GetTempPathW(2, p1); l2_s = tp2(2, p2);
            tp_sm = (l1_s == l2_s);
        }
        g_ret = 1; g_err = 0;
        ROW("qsm=%lu/%s qok=%d/%d/%d qemp=%lu/%s qcsl=%lu/%s qmiss=%lu/%s q0=%lu/%s tp2=%d/%d/%d/%d",
            (unsigned long)rsm, fmt_err(esm, ssm), rok > 0, dev, dnul,
            (unsigned long)remp, fmt_err(eemp, semp),
            (unsigned long)rcsl, fmt_err(ecsl, scsl),
            (unsigned long)rmiss, fmt_err(emiss, smiss),
            (unsigned long)r0, fmt_err(e0, s0),
            tp_f, tp_same, tp_r0, tp_sm);
    }

    if (CASE("S125-WO-41.createhardlink_matrix")) {
        WCHAR src[MAX_PATH], dir[MAX_PATH], dsa[MAX_PATH], ddst[MAX_PATH], ddir[MAX_PATH], dm[MAX_PATH], dtr[MAX_PATH], src_tr[MAX_PATH], nosuch[MAX_PATH];
        SECURITY_ATTRIBUTES sa;
        int osa, ook, oex, odir, omiss, otr;
        DWORD esa, eok, eex, edir, emiss, etr;
        char ssa[16], sok[16], sex[16], sdir[16], smiss[16], str[16];

        path_in(src, L"hl_src.txt");
        path_in(dir, L"hl_dir");
        path_in(dsa, L"hl_sa.txt");
        path_in(ddst, L"hl_dst.txt");
        path_in(ddir, L"hl_dirlink");
        path_in(dm, L"hl_m.txt");
        path_in(dtr, L"hl_tr.txt");
        path_in(nosuch, L"hl_nosuch.txt");
        _snwprintf(src_tr, MAX_PATH, L"%ls\\", src); src_tr[MAX_PATH - 1] = 0;

        write_all_file(src, "hello", 5);
        CreateDirectoryW(dir, NULL);

        memset(&sa, 0, sizeof sa); sa.nLength = sizeof sa;
        SetLastError(S125_SENTINEL); osa   = CreateHardLinkW(dsa, src, &sa) ? 1 : 0; esa = GetLastError();
        SetLastError(S125_SENTINEL); ook   = CreateHardLinkW(ddst, src, NULL) ? 1 : 0; eok = GetLastError();
        SetLastError(S125_SENTINEL); oex   = CreateHardLinkW(ddst, src, NULL) ? 1 : 0; eex = GetLastError();
        SetLastError(S125_SENTINEL); odir  = CreateHardLinkW(ddir, dir, NULL) ? 1 : 0; edir = GetLastError();
        SetLastError(S125_SENTINEL); omiss = CreateHardLinkW(dm, nosuch, NULL) ? 1 : 0; emiss = GetLastError();
        SetLastError(S125_SENTINEL); otr   = CreateHardLinkW(dtr, src_tr, NULL) ? 1 : 0; etr = GetLastError();

        DeleteFileW(dsa); DeleteFileW(ddst); DeleteFileW(ddir); DeleteFileW(dm); DeleteFileW(dtr);
        DeleteFileW(src); RemoveDirectoryW(dir);

        g_ret = 1; g_err = 0;
        ROW("sa=%d/%s ok=%d/%s ex=%d/%s dir=%d/%s miss=%d/%s tr=%d/%s",
            osa, fmt_err(esa, ssa), ook, fmt_err(eok, sok), oex, fmt_err(eex, sex),
            odir, fmt_err(edir, sdir), omiss, fmt_err(emiss, smiss), otr, fmt_err(etr, str));
    }

    if (CASE("S125-WO-42.finalpath_compressed_attr")) {
        WCHAR fp[MAX_PATH], miss[MAX_PATH], mpar[MAX_PATH], b[260];
        char ab[260];
        HANDLE hf;
        int d_ok = 0, v_ok = 0, nt_ok = 0, n_ok = 0, op_ok = 0;
        DWORD r3 = 0, e3 = S125_SENTINEL, r100 = 0, e100 = S125_SENTINEL;
        DWORD rwsm = 0, ewsm = S125_SENTINEL, rasm = 0, easm = S125_SENTINEL;
        DWORD clo = 0, chi = 0x55555555u, ce = S125_SENTINEL;
        DWORD dlo = 0, dhi = 0x55555555u, de = S125_SENTINEL;
        DWORD mlo = 0, mhi = 0x55555555u, me = S125_SENTINEL;
        DWORD mplo = 0, mphi = 0x55555555u, mpe = S125_SENTINEL;
        WIN32_FILE_ATTRIBUTE_DATA fad;
        int g1 = 0, ge = 0;
        DWORD eg1 = S125_SENTINEL, ege = S125_SENTINEL;
        char s3[16], s100[16], swsm[16], sasm[16], sce[16], sde[16], sme[16], smpe[16], sg1[16], sge[16];

        path_in(fp, L"fp.txt");
        path_in(miss, L"no_such_fp.txt");
        path_in(mpar, L"no_dir\\f.txt");
        write_all_file(fp, "12345", 5);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD r;
            memset(b, 0, sizeof b); r = GetFinalPathNameByHandleW(hf, b, 260, 0);
            d_ok = (r > 0 && wcsncmp(b, L"\\\\?\\", 4) == 0);
            memset(b, 0, sizeof b); r = GetFinalPathNameByHandleW(hf, b, 260, 1);
            v_ok = (r > 0 && wcsncmp(b, L"\\\\?\\Volume{", 11) == 0);
            memset(b, 0, sizeof b); r = GetFinalPathNameByHandleW(hf, b, 260, 2);
            nt_ok = (r > 0 && _wcsnicmp(b, L"\\Device\\", 8) == 0);
            memset(b, 0, sizeof b); r = GetFinalPathNameByHandleW(hf, b, 260, 4);
            n_ok = (r > 0 && b[0] == L'\\');
            memset(b, 0, sizeof b); r = GetFinalPathNameByHandleW(hf, b, 260, 8);
            op_ok = (r > 0);
            SetLastError(S125_SENTINEL); r3 = GetFinalPathNameByHandleW(hf, b, 260, 3); e3 = GetLastError();
            SetLastError(S125_SENTINEL); r100 = GetFinalPathNameByHandleW(hf, b, 260, 0x100u); e100 = GetLastError();
            SetLastError(S125_SENTINEL); rwsm = GetFinalPathNameByHandleW(hf, b, 4, 0); ewsm = GetLastError();
            SetLastError(S125_SENTINEL); rasm = GetFinalPathNameByHandleA(hf, ab, 4, 0); easm = GetLastError();
            CloseHandle(hf);
        }
        SetLastError(S125_SENTINEL); clo = GetCompressedFileSizeW(fp, &chi); ce = GetLastError();
        SetLastError(S125_SENTINEL); dlo = GetCompressedFileSizeW(g_dir, &dhi); de = GetLastError();
        SetLastError(S125_SENTINEL); mlo = GetCompressedFileSizeW(miss, &mhi); me = GetLastError();
        SetLastError(S125_SENTINEL); mplo = GetCompressedFileSizeW(mpar, &mphi); mpe = GetLastError();
        (void)mlo; (void)mplo;
        SetLastError(S125_SENTINEL); g1 = GetFileAttributesExW(fp, GetFileExMaxInfoLevel, &fad) ? 1 : 0; eg1 = GetLastError();
        SetLastError(S125_SENTINEL); ge = GetFileAttributesExW(L"", GetFileExInfoStandard, &fad) ? 1 : 0; ege = GetLastError();
        DeleteFileW(fp);

        g_ret = 1; g_err = 0;
        ROW("fp=%d/%d/%d/%d/%d fpb=%lu/%s,%lu/%s fpsm=%d/%s,%d/%s cfs=%lu/%lu/%s,%lu/%s,%d/%s,%s gfa=%d/%s,%d/%s",
            d_ok, v_ok, nt_ok, n_ok, op_ok,
            (unsigned long)r3, fmt_err(e3, s3), (unsigned long)r100, fmt_err(e100, s100),
            rwsm > 4, fmt_err(ewsm, swsm), rasm > 4, fmt_err(easm, sasm),
            (unsigned long)clo, (unsigned long)chi, fmt_err(ce, sce),
            (unsigned long)dlo, fmt_err(de, sde),
            mhi == 0x55555555u, fmt_err(me, sme), fmt_err(mpe, smpe),
            g1, fmt_err(eg1, sg1), ge, fmt_err(ege, sge));
    }
}

/* ==== Group 7: S125-WO-43..51 (Env, Codepage/UTF-8, Console, TimerQueue, MemNotif, Shlwapi, wsprintf) ==== */

typedef struct {
    ULONG cbSize;
    COORD dwSize;
    COORD dwCursorPosition;
    WORD wAttributes;
    SMALL_RECT srWindow;
    COORD dwMaximumWindowSize;
    WORD wPopupAttributes;
    BOOL bFullscreenSupported;
    COLORREF ColorTable[16];
} S125_CSBIEX;
_Static_assert(sizeof(S125_CSBIEX) == 96, "S125_CSBIEX size");

static VOID CALLBACK s125_timer_cb(PVOID lp, BOOLEAN fired)
{
    (void)fired;
    if (lp) SetEvent((HANDLE)lp);
}

static int s125_sgn(int v) { return v < 0 ? -1 : (v > 0 ? 1 : 0); }

static void grp_wo_env_con_tmr(int arg)
{
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    HMODULE hu32 = GetModuleHandleW(L"user32.dll");
    (void)arg;

    if (CASE("S125-WO-43.envvar_expand_bounds")) {
        WCHAR wb[64];
        char ab[64];
        DWORD gw0, gw1, gw5, gw6, ga0, ga1, ga5, ga6;
        int wc1, wc5, wm, ac1, ac5, am;
        int sv1, sv2, sv3;
        DWORD esv1, esv2, esv3;
        DWORD ex0, ex5, ex6;
        int exm = 0, exlit = 0;
        char s1[16], s2[16], s3[16];

        SetEnvironmentVariableW(L"S125_ENV_T", L"hello");
        gw0 = GetEnvironmentVariableW(L"S125_ENV_T", NULL, 0);
        wb[0] = L'X'; wb[1] = 0; gw1 = GetEnvironmentVariableW(L"S125_ENV_T", wb, 1); wc1 = (int)wb[0];
        wb[0] = L'X'; wb[1] = 0; gw5 = GetEnvironmentVariableW(L"S125_ENV_T", wb, 5); wc5 = (int)wb[0];
        memset(wb, 0, sizeof wb); gw6 = GetEnvironmentVariableW(L"S125_ENV_T", wb, 6); wm = (wcscmp(wb, L"hello") == 0);

        ga0 = GetEnvironmentVariableA("S125_ENV_T", NULL, 0);
        ab[0] = 'X'; ab[1] = 0; ga1 = GetEnvironmentVariableA("S125_ENV_T", ab, 1); ac1 = (unsigned char)ab[0];
        ab[0] = 'X'; ab[1] = 0; ga5 = GetEnvironmentVariableA("S125_ENV_T", ab, 5); ac5 = (unsigned char)ab[0];
        memset(ab, 0, sizeof ab); ga6 = GetEnvironmentVariableA("S125_ENV_T", ab, 6); am = (strcmp(ab, "hello") == 0);

        SetLastError(S125_SENTINEL); sv1 = SetEnvironmentVariableW(NULL, L"1") ? 1 : 0; esv1 = GetLastError();
        SetLastError(S125_SENTINEL); sv2 = SetEnvironmentVariableW(L"", L"1") ? 1 : 0; esv2 = GetLastError();
        SetLastError(S125_SENTINEL); sv3 = SetEnvironmentVariableW(L"A=B", L"1") ? 1 : 0; esv3 = GetLastError();

        ex0 = ExpandEnvironmentStringsW(L"%S125_ENV_T%", NULL, 0);
        ex5 = ExpandEnvironmentStringsW(L"%S125_ENV_T%", wb, 5);
        memset(wb, 0, sizeof wb);
        ex6 = ExpandEnvironmentStringsW(L"%S125_ENV_T%", wb, 6);
        exm = (wcscmp(wb, L"hello") == 0);
        memset(wb, 0, sizeof wb);
        ExpandEnvironmentStringsW(L"%NO_SUCH_S125% %% %S125_ENV_T%", wb, 64);
        exlit = (wcscmp(wb, L"%NO_SUCH_S125% %% hello") == 0);

        SetEnvironmentVariableW(L"S125_ENV_T", NULL);
        g_ret = 1; g_err = 0;
        ROW("gw=%lu,%lu/%d,%lu/%d,%lu/%d ga=%lu,%lu/%d,%lu/%d,%lu/%d sv=%d/%s,%d/%s,%d/%s ex=%lu/%lu/%lu/%d/%d",
            (unsigned long)gw0, (unsigned long)gw1, wc1, (unsigned long)gw5, wc5, (unsigned long)gw6, wm,
            (unsigned long)ga0, (unsigned long)ga1, ac1, (unsigned long)ga5, ac5, (unsigned long)ga6, am,
            sv1, fmt_err(esv1, s1), sv2, fmt_err(esv2, s2), sv3, fmt_err(esv3, s3),
            (unsigned long)ex0, (unsigned long)ex5, (unsigned long)ex6, exm, exlit);
    }

    if (CASE("S125-WO-44.utf8_utf7_symbol_flags")) {
        WCHAR wb[8];
        char ab[8];
        int mf[4], mb[4], wf[5], m7, w7, m42, w42a, w42f;
        DWORD emf[4], emb[4], ewf[5], em7, ew7, em42, ew42a;
        char smf[4][16], smb[4][16], swf[5][16], sm7[16], sw7[16], sm42[16], sw42a[16];
        static const DWORD mflags[4] = { 1u, 2u, 4u, 8u };
        static const char bad0[2] = { (char)0xC0, (char)0xAF };
        static const char bad1[3] = { (char)0xED, (char)0xA0, (char)0x80 };
        static const char bad2[2] = { (char)0xE2, (char)0x82 };
        static const char bad3[4] = { (char)0xF4, (char)0x90, (char)0x80, (char)0x80 };
        WCHAR sur = 0xD800u, sym = 0xF041u;
        BOOL used = FALSE;
        int i, c42 = 0;

        for (i = 0; i < 4; i++) {
            SetLastError(S125_SENTINEL);
            mf[i] = MultiByteToWideChar(CP_UTF8, mflags[i], "hi", 2, wb, 8);
            emf[i] = GetLastError();
            fmt_err(emf[i], smf[i]);
        }
        SetLastError(S125_SENTINEL); mb[0] = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bad0, 2, wb, 8); emb[0] = GetLastError();
        SetLastError(S125_SENTINEL); mb[1] = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bad1, 3, wb, 8); emb[1] = GetLastError();
        SetLastError(S125_SENTINEL); mb[2] = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bad2, 2, wb, 8); emb[2] = GetLastError();
        SetLastError(S125_SENTINEL); mb[3] = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bad3, 4, wb, 8); emb[3] = GetLastError();
        for (i = 0; i < 4; i++) fmt_err(emb[i], smb[i]);

        SetLastError(S125_SENTINEL); wf[0] = WideCharToMultiByte(CP_UTF8, 0x400u, L"hi", 2, ab, 8, NULL, NULL); ewf[0] = GetLastError();
        SetLastError(S125_SENTINEL); wf[1] = WideCharToMultiByte(CP_UTF8, 0x200u, L"hi", 2, ab, 8, NULL, NULL); ewf[1] = GetLastError();
        SetLastError(S125_SENTINEL); wf[2] = WideCharToMultiByte(CP_UTF8, 0, L"hi", 2, ab, 8, "?", NULL); ewf[2] = GetLastError();
        SetLastError(S125_SENTINEL); wf[3] = WideCharToMultiByte(CP_UTF8, 0, L"hi", 2, ab, 8, NULL, &used); ewf[3] = GetLastError();
        SetLastError(S125_SENTINEL); wf[4] = WideCharToMultiByte(CP_UTF8, 0x80u, &sur, 1, ab, 8, NULL, NULL); ewf[4] = GetLastError();
        for (i = 0; i < 5; i++) fmt_err(ewf[i], swf[i]);

        SetLastError(S125_SENTINEL); m7 = MultiByteToWideChar(65000u, 8u, "hi", 2, wb, 8); em7 = GetLastError();
        SetLastError(S125_SENTINEL); w7 = WideCharToMultiByte(65000u, 0x80u, L"hi", 2, ab, 8, NULL, NULL); ew7 = GetLastError();

        SetLastError(S125_SENTINEL); m42  = MultiByteToWideChar(42u, 1u, "A", 1, wb, 8); em42 = GetLastError();
        SetLastError(S125_SENTINEL); w42a = WideCharToMultiByte(42u, 0, L"A", 1, ab, 8, NULL, NULL); ew42a = GetLastError();
        ab[0] = 0;
        w42f = WideCharToMultiByte(42u, 0, &sym, 1, ab, 8, NULL, NULL);
        c42 = (unsigned char)ab[0];

        g_ret = 1; g_err = 0;
        ROW("m8f=%d/%s,%d/%s,%d/%s,%d/%s m8b=%d/%s,%d/%s,%d/%s,%d/%s w8f=%d/%s,%d/%s,%d/%s,%d/%s,%d/%s cp7=%d/%s,%d/%s cp42=%d/%s,%d/%s,%d/%d",
            mf[0], smf[0], mf[1], smf[1], mf[2], smf[2], mf[3], smf[3],
            mb[0], smb[0], mb[1], smb[1], mb[2], smb[2], mb[3], smb[3],
            wf[0], swf[0], wf[1], swf[1], wf[2], swf[2], wf[3], swf[3], wf[4], swf[4],
            m7, fmt_err(em7, sm7), w7, fmt_err(ew7, sw7),
            m42, fmt_err(em42, sm42), w42a, fmt_err(ew42a, sw42a), w42f, c42);
    }

    if (CASE("S125-WO-45.codepage_consolecp")) {
        static const UINT cps[10] = { 0, 1, 42, 1200, 1201, 1252, 54936, 65000, 65001, 99999 };
        int iv[10], i;
        UINT orig_in = GetConsoleCP();
        char cbuf[96];

        for (i = 0; i < 10; i++) iv[i] = IsValidCodePage(cps[i]) ? 1 : 0;
        if (orig_in != 0) {
            int o0, o65k, o99k, o65k1;
            DWORD e0, e65k, e99k, e65k1;
            char s0[16], s65k[16], s99k[16], s65k1[16];
            SetLastError(S125_SENTINEL); o0 = SetConsoleCP(0) ? 1 : 0; e0 = GetLastError();
            SetLastError(S125_SENTINEL); o65k = SetConsoleCP(65000) ? 1 : 0; e65k = GetLastError();
            SetLastError(S125_SENTINEL); o99k = SetConsoleCP(99999) ? 1 : 0; e99k = GetLastError();
            SetLastError(S125_SENTINEL); o65k1 = SetConsoleCP(65001) ? 1 : 0; e65k1 = GetLastError();
            SetConsoleCP(orig_in);
            snprintf(cbuf, sizeof cbuf, "%d/%s,%d/%s,%d/%s,%d/%s",
                     o0, fmt_err(e0, s0), o65k, fmt_err(e65k, s65k),
                     o99k, fmt_err(e99k, s99k), o65k1, fmt_err(e65k1, s65k1));
        } else {
            strcpy(cbuf, "nocon");
        }
        g_ret = 1; g_err = 0;
        ROW("iv=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d con=%s",
            iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7], iv[8], iv[9], cbuf);
    }

    if (CASE("S125-WO-46.console_screen_buffer")) {
        typedef BOOL (WINAPI *fn_csbiex)(HANDLE, S125_CSBIEX *);
        fn_csbiex gex = g_k32 ? (fn_csbiex)GET(g_k32, "GetConsoleScreenBufferInfoEx") : NULL;
        HANDLE h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                                             NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD eh = GetLastError();
            g_ret = 1; g_err = 0;
            if (eh == ERROR_INVALID_HANDLE) ROW("nocon=1");
            else ROW("nocon=1 err=%lu", (unsigned long)eh);
        } else {
            HANDLE hga, hgfx, hsh;
            DWORD ega, egfx, esh, eex0 = S125_SENTINEL;
            int oex0 = 0, oex1 = 0, sz_ok = 0, rw_ok = 0, rw_m = 0;
            S125_CSBIEX ex;
            COORD c0 = { 0, 0 }, c1 = { 1, 0 };
            DWORD nw = 0, nw2 = 0, nr = 0;
            WCHAR rbuf[8] = { 0 };
            char sga[16], sgfx[16], ssh[16], sex0[16];

            SetLastError(S125_SENTINEL); hga = CreateConsoleScreenBuffer(GENERIC_ALL, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL); ega = GetLastError();
            if (hga != INVALID_HANDLE_VALUE) CloseHandle(hga);
            SetLastError(S125_SENTINEL); hgfx = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, 2, NULL); egfx = GetLastError();
            if (hgfx != INVALID_HANDLE_VALUE) CloseHandle(hgfx);
            SetLastError(S125_SENTINEL); hsh = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 4, NULL, 1, NULL); esh = GetLastError();
            if (hsh != INVALID_HANDLE_VALUE) CloseHandle(hsh);

            if (gex) {
                memset(&ex, 0, sizeof ex);
                SetLastError(S125_SENTINEL); oex0 = gex(h, &ex) ? 1 : 0; eex0 = GetLastError();
                memset(&ex, 0, sizeof ex); ex.cbSize = sizeof ex;
                oex1 = gex(h, &ex) ? 1 : 0;
                sz_ok = (oex1 && ex.dwSize.X > 0 && ex.dwSize.Y > 0);
            }
            if (FillConsoleOutputCharacterW(h, L'Z', 4, c0, &nw) &&
                WriteConsoleOutputCharacterW(h, L"AB", 2, c1, &nw2) &&
                ReadConsoleOutputCharacterW(h, rbuf, 4, c0, &nr)) {
                rw_ok = 1;
                rw_m = (nr == 4 && wcsncmp(rbuf, L"ZABZ", 4) == 0);
            }
            CloseHandle(h);
            g_ret = 1; g_err = 0;
            ROW("nocon=0 ga=%d/%s gfx=%d/%s sh=%d/%s ex=%d/%s,%d/%d rw=%d/%d",
                hga != INVALID_HANDLE_VALUE, fmt_err(ega, sga),
                hgfx != INVALID_HANDLE_VALUE, fmt_err(egfx, sgfx),
                hsh != INVALID_HANDLE_VALUE, fmt_err(esh, ssh),
                oex0, fmt_err(eex0, sex0), oex1, sz_ok, rw_ok, rw_m);
        }
    }

    if (CASE("S125-WO-47.console_title_input")) {
        HANDLE bad = (HANDLE)(ULONG_PTR)0x12345u;
        DWORD cnt = 0, e1, e2;
        int o1, o2;
        char s1[16], s2[16], tbuf[64];

        SetLastError(S125_SENTINEL); o1 = GetNumberOfConsoleInputEvents(bad, &cnt) ? 1 : 0; e1 = GetLastError();
        SetLastError(S125_SENTINEL); o2 = FlushConsoleInputBuffer(bad) ? 1 : 0; e2 = GetLastError();

        if (GetConsoleCP() != 0) {
            WCHAR orig[256] = { 0 }, b[64];
            DWORD r0, r4, r64;
            int os, b4_nul, m;
            GetConsoleTitleW(orig, 256);
            os = SetConsoleTitleW(L"S125_Title_Test") ? 1 : 0;
            r0 = GetConsoleTitleW(b, 0);
            memset(b, 0xCC, sizeof b);
            r4 = GetConsoleTitleW(b, 4);
            b4_nul = (b[3] == 0 || (r4 < 4 && b[r4] == 0));
            memset(b, 0, sizeof b);
            r64 = GetConsoleTitleW(b, 64);
            m = (wcscmp(b, L"S125_Title_Test") == 0);
            SetConsoleTitleW(orig);
            snprintf(tbuf, sizeof tbuf, "%d/%lu/%lu/%d/%lu/%d",
                     os, (unsigned long)r0, (unsigned long)r4, b4_nul, (unsigned long)r64, m);
        } else {
            strcpy(tbuf, "nocon");
        }
        g_ret = 1; g_err = 0;
        ROW("inv=%d/%s,%d/%s tit=%s", o1, fmt_err(e1, s1), o2, fmt_err(e2, s2), tbuf);
    }

    if (CASE("S125-WO-48.timer_queue_matrix")) {
        HANDLE q = CreateTimerQueue();
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE t0 = NULL, t1 = NULL, t2 = NULL;
        int oncb = 0, oinf = 0, ocbq = 0, ocok = 0, odbq = 0, od1 = 0, od2 = 0;
        DWORD encb = S125_SENTINEL, ecbq = S125_SENTINEL, edbq = S125_SENTINEL;
        DWORD winf = 999, wok = 999;
        char sncb[16], scbq[16], sdbq[16];

        if (q && ev) {
            SetLastError(S125_SENTINEL);
            oncb = CreateTimerQueueTimer(&t0, q, NULL, NULL, 1000, 0, 0) ? 1 : 0;
            encb = GetLastError();
            if (oncb && t0) DeleteTimerQueueTimer(q, t0, INVALID_HANDLE_VALUE);

            oinf = CreateTimerQueueTimer(&t1, q, s125_timer_cb, ev, INFINITE, 0, WT_EXECUTEONLYONCE) ? 1 : 0;
            if (oinf) {
                winf = WaitForSingleObject(ev, 50);
                SetLastError(S125_SENTINEL);
                ocbq = ChangeTimerQueueTimer((HANDLE)(ULONG_PTR)0x12345u, t1, 5, 0) ? 1 : 0;
                ecbq = GetLastError();

                ResetEvent(ev);
                ocok = ChangeTimerQueueTimer(q, t1, 5, 0) ? 1 : 0;
                wok = WaitForSingleObject(ev, 500);
            }
            if (CreateTimerQueueTimer(&t2, q, s125_timer_cb, ev, 60000, 0, WT_EXECUTEONLYONCE)) {
                SetLastError(S125_SENTINEL);
                odbq = DeleteTimerQueueTimer((HANDLE)(ULONG_PTR)0x12345u, t2, INVALID_HANDLE_VALUE) ? 1 : 0;
                edbq = GetLastError();
                if (!odbq) DeleteTimerQueueTimer(q, t2, INVALID_HANDLE_VALUE);
            }
            if (t1) od1 = DeleteTimerQueueTimer(q, t1, INVALID_HANDLE_VALUE) ? 1 : 0;
            od2 = DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE) ? 1 : 0;
            CloseHandle(ev);
        }
        g_ret = 1; g_err = 0;
        ROW("ncb=%d/%s inf=%d/%lu chgbq=%d/%s chgok=%d/%lu delbq=%d/%s delok=%d/%d",
            oncb, fmt_err(encb, sncb), oinf, (unsigned long)winf,
            ocbq, fmt_err(ecbq, scbq), ocok, (unsigned long)wok,
            odbq, fmt_err(edbq, sdbq), od1, od2);
    }

    if (CASE("S125-WO-49.memory_resource_notif")) {
        typedef HANDLE (WINAPI *fn_cmrn)(int);
        typedef BOOL   (WINAPI *fn_qmrn)(HANDLE, PBOOL);
        fn_cmrn cmrn = g_k32 ? (fn_cmrn)GET(g_k32, "CreateMemoryResourceNotification") : NULL;
        fn_qmrn qmrn = g_k32 ? (fn_qmrn)GET(g_k32, "QueryMemoryResourceNotification") : NULL;
        HANDLE lo = NULL, hi = NULL, bad = NULL, ev = NULL;
        DWORD ebad = S125_SENTINEL, eset = S125_SENTINEL, eq1 = S125_SENTINEL, eq2 = S125_SENTINEL, eqev = S125_SENTINEL;
        int oqlo = 0, qlo_v = 0, oset = 0, oq1 = 0, oq2 = 0, oqev = 0;
        BOOL st = 99, stev = 99;
        char sbad[16], sset[16], sq1[16], sq2[16], sqev[16];

        if (cmrn && qmrn) {
            lo = cmrn(0);
            hi = cmrn(1);
            SetLastError(S125_SENTINEL); bad = cmrn(2); ebad = GetLastError();
            if (lo) {
                st = 99; oqlo = qmrn(lo, &st) ? 1 : 0; qlo_v = (st == 0 || st == 1);
                SetLastError(S125_SENTINEL); oset = SetEvent(lo) ? 1 : 0; eset = GetLastError();
            }
            SetLastError(S125_SENTINEL); oq1 = qmrn(NULL, &st) ? 1 : 0; eq1 = GetLastError();
            SetLastError(S125_SENTINEL); oq2 = qmrn(INVALID_HANDLE_VALUE, &st) ? 1 : 0; eq2 = GetLastError();
            ev = CreateEventW(NULL, TRUE, TRUE, NULL);
            if (ev) {
                stev = 99;
                SetLastError(S125_SENTINEL); oqev = qmrn(ev, &stev) ? 1 : 0; eqev = GetLastError();
                CloseHandle(ev);
            }
            if (lo) CloseHandle(lo);
            if (hi) CloseHandle(hi);
            if (bad) CloseHandle(bad);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%d/%d/%d/%s qlo=%d/%d set=%d/%s qn=%d/%s,%d/%s qev=%d/%s/%d",
            lo != NULL, hi != NULL, bad == NULL, fmt_err(ebad, sbad),
            oqlo, qlo_v, oset, fmt_err(eset, sset),
            oq1, fmt_err(eq1, sq1), oq2, fmt_err(eq2, sq2),
            oqev, fmt_err(eqev, sqev), (int)stev);
    }

    if (CASE("S125-WO-50.shlwapi_logical_bytesize")) {
        typedef int     (WINAPI *fn_clw)(PCWSTR, PCWSTR);
        typedef HRESULT (WINAPI *fn_fbse)(ULONGLONG, DWORD, PWSTR, UINT);
        typedef PWSTR   (WINAPI *fn_fbsw)(LONGLONG, PWSTR, UINT);
        typedef PWSTR   (WINAPI *fn_fkbs)(LONGLONG, PWSTR, UINT);
        fn_clw  clw  = hshl ? (fn_clw)GET(hshl, "StrCmpLogicalW") : NULL;
        fn_fbse fbse = hshl ? (fn_fbse)GET(hshl, "StrFormatByteSizeEx") : NULL;
        fn_fbsw fbsw = hshl ? (fn_fbsw)GET(hshl, "StrFormatByteSizeW") : NULL;
        fn_fkbs fkbs = hshl ? (fn_fkbs)GET(hshl, "StrFormatKBSizeW") : NULL;
        int c[5] = { 9, 9, 9, 9, 9 }, sm_c0 = -1;
        HRESULT h0 = E_FAIL, h3 = E_FAIL, hc0 = E_FAIL, hsm = E_FAIL;
        char s1178r[32] = "-", s1178t[32] = "-", s1023r[32] = "-", s1023t[32] = "-";
        char sneg[32] = "-", sk0[32] = "-", sk1[32] = "-", skn[32] = "-";
        WCHAR wb[64];

        if (clw) {
            c[0] = s125_sgn(clw(L"a2", L"a10"));
            c[1] = s125_sgn(clw(L"02a", L"2"));
            c[2] = s125_sgn(clw(L"002", L"02"));
            c[3] = s125_sgn(clw(L"123456789012345678901", L"123456789012345678902"));
            c[4] = s125_sgn(clw(NULL, L"a"));
        }
        if (fbse) {
            h0  = fbse(100, 0, wb, 32);
            h3  = fbse(100, 3, wb, 32);
            hc0 = fbse(100, 1, wb, 0);
            wb[0] = L'X'; wb[1] = 0;
            hsm = fbse(1178, 1, wb, 3);
            sm_c0 = (int)wb[0];

            memset(wb, 0, sizeof wb); fbse(1178, 1, wb, 32); w_to_ascii(wb, s1178r, 32);
            memset(wb, 0, sizeof wb); fbse(1178, 2, wb, 32); w_to_ascii(wb, s1178t, 32);
            memset(wb, 0, sizeof wb); fbse(1023u * 1024u, 1, wb, 32); w_to_ascii(wb, s1023r, 32);
            memset(wb, 0, sizeof wb); fbse(1023u * 1024u, 2, wb, 32); w_to_ascii(wb, s1023t, 32);
        }
        if (fbsw) {
            memset(wb, 0, sizeof wb); fbsw(-512, wb, 32); w_to_ascii(wb, sneg, 32);
        }
        if (fkbs) {
            memset(wb, 0, sizeof wb); fkbs(0, wb, 32); w_to_ascii(wb, sk0, 32);
            memset(wb, 0, sizeof wb); fkbs(1, wb, 32); w_to_ascii(wb, sk1, 32);
            memset(wb, 0, sizeof wb); fkbs(-1024, wb, 32); w_to_ascii(wb, skn, 32);
        }
        g_ret = 1; g_err = 0;
        ROW("cmp=%d,%d,%d,%d,%d exerr=%08lX/%08lX/%08lX/%08lX/%d ex1=%s/%s/%s/%s neg=%s kb=%s/%s/%s",
            c[0], c[1], c[2], c[3], c[4],
            (unsigned long)h0, (unsigned long)h3, (unsigned long)hc0, (unsigned long)hsm, sm_c0,
            s1178r, s1178t, s1023r, s1023t, sneg, sk0, sk1, skn);
    }

    if (CASE("S125-WO-51.wsprintf_wnsprintf")) {
        typedef int (__cdecl *fn_wspw)(WCHAR *, const WCHAR *, ...);
        typedef int (__cdecl *fn_wnw)(WCHAR *, int, const WCHAR *, ...);
        typedef int (__cdecl *fn_wna)(char *, int, const char *, ...);
        fn_wspw wspw = hu32 ? (fn_wspw)GET(hu32, "wsprintfW") : NULL;
        fn_wnw  wnw  = hshl ? (fn_wnw)GET(hshl, "wnsprintfW") : NULL;
        fn_wna  wna  = hshl ? (fn_wna)GET(hshl, "wnsprintfA") : NULL;
        WCHAR wb[64], big[1200], out[1100];
        char ab[64], sf[64] = "-", ss[64] = "-", sw4[32] = "-", sa[64] = "-";
        int rf = -9, rs = -9, rl = -9, r0 = -9, rm1 = -9, r4 = -9, ra = -9;
        size_t olen = 0;

        if (wspw) {
            int i;
            memset(wb, 0, sizeof wb);
            rf = wspw(wb, L"[%f]", 1.5);
            w_to_ascii(wb, sf, (int)sizeof sf);

            memset(wb, 0, sizeof wb);
            rs = wspw(wb, L"%hs|%ls|%S|%I64d", "ab", L"cd", "ef", (long long)-42);
            w_to_ascii(wb, ss, (int)sizeof ss);

            for (i = 0; i < 1199; i++) big[i] = L'A';
            big[1199] = 0;
            memset(out, 0, sizeof out);
            rl = wspw(out, L"%s", big);
            olen = wcslen(out);
        }
        if (wnw) {
            r0 = wnw(wb, 0, L"hi");
            rm1 = wnw(wb, -1, L"hi");
            memset(wb, 0, sizeof wb);
            r4 = wnw(wb, 4, L"hello");
            w_to_ascii(wb, sw4, (int)sizeof sw4);
        }
        if (wna) {
            memset(ab, 0, sizeof ab);
            ra = wna(ab, 32, "%lls|%ls", "ab", L"cd");
            a_sanitize(ab, sa, (int)sizeof sa);
        }
        g_ret = 1; g_err = 0;
        ROW("flt=%d/%s str=%d/%s lim=%d/%u wn=%d/%d/%d/%s wna=%d/%s",
            rf, sf, rs, ss, rl, (unsigned)olen, r0, rm1, r4, sw4, ra, sa);
    }
}

/* ==== Group 8: S125-WO-52..58 (CompressAPI, winsqlite3, Scripting.Dictionary, VBScript.RegExp, IActiveScript) ==== */

static HRESULT disp_get_id(void *disp, const WCHAR *name, DISPID *out_id)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_gion)(void *, const GUID *, WCHAR **, UINT, LCID, DISPID *);
    WCHAR *nm = (WCHAR *)(uintptr_t)name;
    static const GUID iid_null = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    *out_id = DISPID_UNKNOWN;
    return ((fn_gion)vtbl_of(disp)[5])(disp, &iid_null, &nm, 1, 0x0409u, out_id);
}

static HRESULT disp_invoke(void *disp, DISPID id, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_inv)(void *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    static const GUID iid_null = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    UINT arg_err = 0;
    return ((fn_inv)vtbl_of(disp)[6])(disp, id, &iid_null, 0x0409u, flags, dp, res, ei, &arg_err);
}

static void free_ei(EXCEPINFO *ei)
{
    if (ei->bstrSource) SysFreeString(ei->bstrSource);
    if (ei->bstrDescription) SysFreeString(ei->bstrDescription);
    if (ei->bstrHelpFile) SysFreeString(ei->bstrHelpFile);
    memset(ei, 0, sizeof *ei);
}

static HRESULT disp_put_i4(void *disp, const WCHAR *name, LONG v, EXCEPINFO *ei)
{
    DISPID id = DISPID_UNKNOWN, pid = DISPID_PROPERTYPUT;
    VARIANT arg;
    DISPPARAMS dp = { &arg, &pid, 1, 1 };
    HRESULT hr = disp_get_id(disp, name, &id);
    if (FAILED(hr)) return hr;
    VariantInit(&arg);
    arg.vt = VT_I4;
    arg.lVal = v;
    return disp_invoke(disp, id, DISPATCH_PROPERTYPUT, &dp, NULL, ei);
}

static HRESULT disp_put_bool(void *disp, const WCHAR *name, VARIANT_BOOL v, EXCEPINFO *ei)
{
    DISPID id = DISPID_UNKNOWN, pid = DISPID_PROPERTYPUT;
    VARIANT arg;
    DISPPARAMS dp = { &arg, &pid, 1, 1 };
    HRESULT hr = disp_get_id(disp, name, &id);
    if (FAILED(hr)) return hr;
    VariantInit(&arg);
    arg.vt = VT_BOOL;
    arg.boolVal = v;
    return disp_invoke(disp, id, DISPATCH_PROPERTYPUT, &dp, NULL, ei);
}

static HRESULT disp_put_bstr(void *disp, const WCHAR *name, const WCHAR *s, EXCEPINFO *ei)
{
    DISPID id = DISPID_UNKNOWN, pid = DISPID_PROPERTYPUT;
    VARIANT arg;
    DISPPARAMS dp = { &arg, &pid, 1, 1 };
    HRESULT hr = disp_get_id(disp, name, &id);
    if (FAILED(hr)) return hr;
    VariantInit(&arg);
    arg.vt = VT_BSTR;
    arg.bstrVal = SysAllocString(s);
    hr = disp_invoke(disp, id, DISPATCH_PROPERTYPUT, &dp, NULL, ei);
    VariantClear(&arg);
    return hr;
}

static HRESULT disp_get_prop(void *disp, const WCHAR *name, VARIANT *res, EXCEPINFO *ei)
{
    DISPID id = DISPID_UNKNOWN;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    HRESULT hr = disp_get_id(disp, name, &id);
    if (FAILED(hr)) return hr;
    VariantInit(res);
    return disp_invoke(disp, id, DISPATCH_PROPERTYGET, &dp, res, ei);
}

/* Minimal static C IActiveScriptSite for S125-WO-58 */
typedef struct {
    void **lpVtbl;
    int err_cnt;
} S125_ScriptSite;

static const GUID S125_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID S125_IID_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID S125_IID_IActiveScript = { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID S125_IID_IActiveScriptSite = { 0xDB01A1E3u, 0xA42Bu, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID S125_IID_IActiveScriptParse = { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID S125_IID_IActiveScriptParse = { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static HRESULT STDMETHODCALLTYPE site_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &S125_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &S125_IID_IActiveScriptSite, sizeof(GUID)) == 0) {
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE site_addref(void *self) { (void)self; return 1; }
static ULONG STDMETHODCALLTYPE site_release(void *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE site_get_lcid(void *self, LCID *plcid) { (void)self; if (plcid) *plcid = 0x0409u; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_get_item(void *self, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE site_get_docver(void *self, BSTR *v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE site_on_term(void *self, const VARIANT *r, const EXCEPINFO *e) { (void)self; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_on_state(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_on_err(void *self, void *err)
{
    S125_ScriptSite *s = (S125_ScriptSite *)self;
    (void)err;
    s->err_cnt++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE site_on_enter(void *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_on_leave(void *self) { (void)self; return S_OK; }

static void *g_s125_site_vtbl[11] = {
    (void *)site_qi, (void *)site_addref, (void *)site_release,
    (void *)site_get_lcid, (void *)site_get_item, (void *)site_get_docver,
    (void *)site_on_term, (void *)site_on_state, (void *)site_on_err,
    (void *)site_on_enter, (void *)site_on_leave
};

static void probe_activescript_engine(const GUID *clsid, char out[128])
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_site)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_state)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_close)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_add_item)(void *, LPCOLESTR, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_init_new)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
    void *eng = NULL, *prs = NULL;
    S125_ScriptSite site;
    HRESULT hc, h1 = E_FAIL, hn = E_FAIL, hs = E_FAIL, hcl = E_FAIL;
    int vt1 = -1, eq1 = 0;

    site.lpVtbl = g_s125_site_vtbl;
    site.err_cnt = 0;

    hc = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &S125_IID_IActiveScript, &eng);
    if (SUCCEEDED(hc) && eng) {
        if (SUCCEEDED(com_qi(eng, &S125_IID_IActiveScriptParse, &prs)) && prs) {
            VARIANT res;
            EXCEPINFO ei;
            ((fn_set_site)vtbl_of(eng)[3])(eng, &site);
            ((fn_init_new)vtbl_of(prs)[3])(prs);
            ((fn_set_state)vtbl_of(eng)[5])(eng, 1u /* SCRIPTSTATE_STARTED */);

            VariantInit(&res);
            memset(&ei, 0, sizeof ei);
            h1 = ((fn_parse)vtbl_of(prs)[5])(prs, L"2 + 3 * 4", NULL, NULL, NULL, 0, 0, 0x20u /* SCRIPTTEXT_ISEXPRESSION */, &res, &ei);
            vt1 = (int)res.vt;
            if (res.vt == VT_I4) eq1 = (res.lVal == 14);
            else if (res.vt == VT_I2) eq1 = (res.iVal == 14);
            else if (res.vt == VT_R8) eq1 = (res.dblVal == 14.0);
            VariantClear(&res);
            free_ei(&ei);

            hn = ((fn_add_item)vtbl_of(eng)[8])(eng, L"", 2u /* SCRIPTITEM_ISVISIBLE */);

            memset(&ei, 0, sizeof ei);
            hs = ((fn_parse)vtbl_of(prs)[5])(prs, L"(((bad", NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
            free_ei(&ei);

            ((fn_close)vtbl_of(eng)[7])(eng);
            hcl = ((fn_add_item)vtbl_of(eng)[8])(eng, L"x", 2u);
            com_rel(prs);
        }
        com_rel(eng);
    }
    snprintf(out, 128, "%08lX/%d/%d,%08lX,%08lX/%d,%08lX",
             (unsigned long)h1, vt1, eq1, (unsigned long)hn,
             (unsigned long)hs, site.err_cnt > 0, (unsigned long)hcl);
}

static void grp_wo_cab_sql_scr(int arg)
{
    HMODULE hcab = LoadLibraryW(L"cabinet.dll");
    HMODULE hsql = LoadLibraryW(L"winsqlite3.dll");
    (void)arg;

    if (CASE("S125-WO-52.compressapi_roundtrip")) {
        typedef BOOL (WINAPI *fn_cc)(DWORD, void *, void **);
        typedef BOOL (WINAPI *fn_cm)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
        typedef BOOL (WINAPI *fn_cl)(void *);
        fn_cc cc = hcab ? (fn_cc)GET(hcab, "CreateCompressor") : NULL;
        fn_cm cm = hcab ? (fn_cm)GET(hcab, "Compress") : NULL;
        fn_cl clc = hcab ? (fn_cl)GET(hcab, "CloseCompressor") : NULL;
        fn_cc cd = hcab ? (fn_cc)GET(hcab, "CreateDecompressor") : NULL;
        fn_cm dm = hcab ? (fn_cm)GET(hcab, "Decompress") : NULL;
        fn_cl cld = hcab ? (fn_cl)GET(hcab, "CloseDecompressor") : NULL;
        static const DWORD algs[5] = { 2u, 3u, 4u, 5u, 2u | (1u << 29) };
        static const char phrase[] = "The quick brown fox jumps over the lazy dog 0123456789! ";
        BYTE src[256], cbuf[1024], ubuf[512];
        char r[5][48];
        int i;

        for (i = 0; i < 256; i++) src[i] = (BYTE)phrase[i % (sizeof(phrase) - 1)];
        for (i = 0; i < 5; i++) {
            void *ch = NULL, *dh = NULL;
            int qok = 0, cok = 0, dok = 0, eq = 0, dq_eq = 0;
            DWORD dqe = S125_SENTINEL;
            char sdqe[16];
            SIZE_T cneed = 0, clen = 0, uneed = 0, ulen = 0;

            if (cc && cm && clc && cd && dm && cld && cc(algs[i], NULL, &ch) && ch) {
                BOOL oq;
                DWORD eq1;
                SetLastError(S125_SENTINEL);
                oq = cm(ch, src, 256, NULL, 0, &cneed);
                eq1 = GetLastError();
                qok = (!oq && eq1 == ERROR_INSUFFICIENT_BUFFER && cneed > 0);
                if (cm(ch, src, 256, cbuf, sizeof cbuf, &clen)) {
                    cok = (clen > 0 && (cneed == 0 || clen <= cneed));
                }
                clc(ch);
                if (cok && cd(algs[i], NULL, &dh) && dh) {
                    BOOL odq;
                    SetLastError(S125_SENTINEL);
                    odq = dm(dh, cbuf, clen, NULL, 0, &uneed);
                    dqe = GetLastError();
                    dq_eq = (!odq && uneed == 256);
                    memset(ubuf, 0, sizeof ubuf);
                    if (dm(dh, cbuf, clen, ubuf, 256, &ulen)) {
                        dok = (ulen == 256);
                        eq = (dok && memcmp(ubuf, src, 256) == 0);
                    }
                    cld(dh);
                }
            }
            snprintf(r[i], sizeof r[i], "%d/%d/%s,%d/%d/%d",
                     qok, cok, fmt_err(dqe, sdqe), dq_eq, dok, eq);
        }
        g_ret = 1; g_err = 0;
        ROW("a2=%s a3=%s a4=%s a5=%s r2=%s", r[0], r[1], r[2], r[3], r[4]);
    }

    if (CASE("S125-WO-53.compressapi_info_zero")) {
        typedef BOOL (WINAPI *fn_cc)(DWORD, void *, void **);
        typedef BOOL (WINAPI *fn_cm)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
        typedef BOOL (WINAPI *fn_si)(void *, int, const void *, SIZE_T);
        typedef BOOL (WINAPI *fn_qi)(void *, int, void *, SIZE_T);
        typedef BOOL (WINAPI *fn_cl)(void *);
        fn_cc cc = hcab ? (fn_cc)GET(hcab, "CreateCompressor") : NULL;
        fn_cm cm = hcab ? (fn_cm)GET(hcab, "Compress") : NULL;
        fn_si si = hcab ? (fn_si)GET(hcab, "SetCompressorInformation") : NULL;
        fn_qi qi = hcab ? (fn_qi)GET(hcab, "QueryCompressorInformation") : NULL;
        fn_cl clc = hcab ? (fn_cl)GET(hcab, "CloseCompressor") : NULL;
        fn_cc cd = hcab ? (fn_cc)GET(hcab, "CreateDecompressor") : NULL;
        fn_cm dm = hcab ? (fn_cm)GET(hcab, "Decompress") : NULL;
        fn_cl cld = hcab ? (fn_cl)GET(hcab, "CloseDecompressor") : NULL;
        static const DWORD bads[4] = { 0u, 1u, 6u, 99u };
        int bo[4] = { 0 };
        DWORD be[4] = { S125_SENTINEL, S125_SENTINEL, S125_SENTINEL, S125_SENTINEL };
        char bs[4][16];
        int msb = 0, msl = 0, mqb = 0, mql = 0, lqb = 0, lsl = 0, zco = 0, zdo = 0, zgo = 0;
        DWORD emsb = S125_SENTINEL, emsl = S125_SENTINEL, emqb = S125_SENTINEL, emql = S125_SENTINEL;
        DWORD elqb = S125_SENTINEL, elsl = S125_SENTINEL, ezco = S125_SENTINEL, ezdo = S125_SENTINEL, ezgo = S125_SENTINEL;
        DWORD mvb = 0, lvb = 0;
        SIZE_T zcl = 0;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16], s8[16], s9[16];
        int i;

        if (cc && cm && si && qi && clc && cd && dm && cld) {
            void *hm = NULL, *hl = NULL, *dmh = NULL;
            DWORD v;
            BYTE cbuf[256], ubuf[256];
            SIZE_T ulen = 0;
            for (i = 0; i < 4; i++) {
                void *ht = NULL;
                SetLastError(S125_SENTINEL);
                bo[i] = cc(bads[i], NULL, &ht) ? 1 : 0;
                be[i] = GetLastError();
                if (ht) clc(ht);
            }
            if (cc(2u, NULL, &hm) && hm) {
                v = 32768u; SetLastError(S125_SENTINEL); msb = si(hm, 2, &v, 4) ? 1 : 0; emsb = GetLastError();
                v = 0u;     SetLastError(S125_SENTINEL); msl = si(hm, 3, &v, 4) ? 1 : 0; emsl = GetLastError();
                mvb = 0;    SetLastError(S125_SENTINEL); mqb = qi(hm, 2, &mvb, 4) ? 1 : 0; emqb = GetLastError();
                v = 0;      SetLastError(S125_SENTINEL); mql = qi(hm, 3, &v, 4) ? 1 : 0; emql = GetLastError();
                SetLastError(S125_SENTINEL); zco = cm(hm, "", 0, cbuf, sizeof cbuf, &zcl) ? 1 : 0; ezco = GetLastError();
                clc(hm);
            }
            if (cc(5u, NULL, &hl) && hl) {
                lvb = 0; SetLastError(S125_SENTINEL); lqb = qi(hl, 2, &lvb, 4) ? 1 : 0; elqb = GetLastError();
                v = 0;   SetLastError(S125_SENTINEL); lsl = si(hl, 3, &v, 4) ? 1 : 0; elsl = GetLastError();
                clc(hl);
            }
            if (cd(2u, NULL, &dmh) && dmh) {
                SetLastError(S125_SENTINEL); zdo = dm(dmh, "", 0, ubuf, sizeof ubuf, &ulen) ? 1 : 0; ezdo = GetLastError();
                SetLastError(S125_SENTINEL); zgo = dm(dmh, "XXXX", 4, ubuf, sizeof ubuf, &ulen) ? 1 : 0; ezgo = GetLastError();
                cld(dmh);
            }
        }
        for (i = 0; i < 4; i++) fmt_err(be[i], bs[i]);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s,%d/%s,%d/%s,%d/%s mzi=%d/%s,%d/%s,%d/%s/%lu,%d/%s lzi=%d/%s/%lu,%d/%s z0=%d/%s/%u,%d/%s,%d/%s",
            bo[0], bs[0], bo[1], bs[1], bo[2], bs[2], bo[3], bs[3],
            msb, fmt_err(emsb, s1), msl, fmt_err(emsl, s2),
            mqb, fmt_err(emqb, s3), (unsigned long)mvb, mql, fmt_err(emql, s4),
            lqb, fmt_err(elqb, s5), (unsigned long)lvb, lsl, fmt_err(elsl, s6),
            zco, fmt_err(ezco, s7), (unsigned)zcl, zdo, fmt_err(ezdo, s8), zgo, fmt_err(ezgo, s9));
    }

    if (CASE("S125-WO-54.winsqlite3_sql_lifecycle")) {
        if (!hsql) {
            g_ret = 1; g_err = 0;
            ROW("missing=1");
        } else {
            typedef int (WINAPI *fn_ver)(void);
            typedef int (WINAPI *fn_open)(const char *, void **);
            typedef int (WINAPI *fn_open2)(const char *, void **, int, const char *);
            typedef int (WINAPI *fn_exec)(void *, const char *, void *, void *, char **);
            typedef int (WINAPI *fn_prep)(void *, const char *, int, void **, const char **);
            typedef int (WINAPI *fn_bt)(void *, int, const char *, int, void *);
            typedef int (WINAPI *fn_bi64)(void *, int, long long);
            typedef int (WINAPI *fn_step)(void *);
            typedef int (WINAPI *fn_fin)(void *);
            typedef int (WINAPI *fn_chg)(void *);
            typedef long long (WINAPI *fn_rid)(void *);
            typedef int (WINAPI *fn_ct)(void *, int);
            typedef const unsigned char *(WINAPI *fn_ctxt)(void *, int);
            typedef long long (WINAPI *fn_ci64)(void *, int);
            typedef int (WINAPI *fn_close)(void *);
            fn_ver   f_ver   = (fn_ver)GET(hsql, "sqlite3_libversion_number");
            fn_open  f_open  = (fn_open)GET(hsql, "sqlite3_open");
            fn_open2 f_open2 = (fn_open2)GET(hsql, "sqlite3_open_v2");
            fn_exec  f_exec  = (fn_exec)GET(hsql, "sqlite3_exec");
            fn_prep  f_prep  = (fn_prep)GET(hsql, "sqlite3_prepare_v2");
            fn_bt    f_bt    = (fn_bt)GET(hsql, "sqlite3_bind_text");
            fn_bi64  f_bi64  = (fn_bi64)GET(hsql, "sqlite3_bind_int64");
            fn_step  f_step  = (fn_step)GET(hsql, "sqlite3_step");
            fn_fin   f_fin   = (fn_fin)GET(hsql, "sqlite3_finalize");
            fn_chg   f_chg   = (fn_chg)GET(hsql, "sqlite3_changes");
            fn_rid   f_rid   = (fn_rid)GET(hsql, "sqlite3_last_insert_rowid");
            fn_ct    f_ct    = (fn_ct)GET(hsql, "sqlite3_column_type");
            fn_ctxt  f_ctxt  = (fn_ctxt)GET(hsql, "sqlite3_column_text");
            fn_ci64  f_ci64  = (fn_ci64)GET(hsql, "sqlite3_column_int64");
            fn_close f_close = (fn_close)GET(hsql, "sqlite3_close");
            void *db = NULL, *db2 = NULL, *st = NULL;
            int ge3m = 0, ropen = -1, rexec = -1, s1 = -1, chg = -1, s2 = -1, t0 = -1, s3 = -1, rro = -1;
            long long rid = -1, val = -1;
            char name[32] = "-";

            if (f_ver && f_open && f_open2 && f_exec && f_prep && f_bt && f_bi64 &&
                f_step && f_fin && f_chg && f_rid && f_ct && f_ctxt && f_ci64 && f_close) {
                ge3m = (f_ver() >= 3000000);
                ropen = f_open(":memory:", &db);
                if (ropen == 0 && db) {
                    rexec = f_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, val INT);", NULL, NULL, NULL);
                    if (f_prep(db, "INSERT INTO t(name, val) VALUES(?1, ?2);", -1, &st, NULL) == 0 && st) {
                        f_bt(st, 1, "alpha", -1, (void *)(INT_PTR)-1);
                        f_bi64(st, 2, 123456789012LL);
                        s1 = f_step(st);
                        f_fin(st); st = NULL;
                        chg = f_chg(db);
                        rid = f_rid(db);
                    }
                    if (f_prep(db, "SELECT name, val FROM t WHERE id=1;", -1, &st, NULL) == 0 && st) {
                        s2 = f_step(st);
                        if (s2 == 100) {
                            const char *tx = (const char *)f_ctxt(st, 0);
                            t0 = f_ct(st, 0);
                            if (tx) a_sanitize(tx, name, (int)sizeof name);
                            val = f_ci64(st, 1);
                        }
                        s3 = f_step(st);
                        f_fin(st); st = NULL;
                    }
                    rro = f_open2(":memory:", &db2, 1, NULL);
                    if (db2) f_close(db2);
                    f_close(db);
                }
            }
            g_ret = 1; g_err = 0;
            ROW("ver=%d open=%d exec=%d ins=%d/%d/%lld sel=%d/%d/%s/%lld/%d ro=%d",
                ge3m, ropen, rexec, s1, chg, rid, s2, t0, name, val, s3, rro);
        }
    }

    if (CASE("S125-WO-55.winsqlite3_win32_helpers")) {
        if (!hsql) {
            g_ret = 1; g_err = 0;
            ROW("missing=1");
        } else {
            typedef char *(WINAPI *fn_u28)(const WCHAR *);
            typedef WCHAR *(WINAPI *fn_82u)(const char *);
            typedef char *(WINAPI *fn_mb)(const char *, int);
            typedef int (WINAPI *fn_sd8)(unsigned long, const char *);
            typedef void (WINAPI *fn_free)(void *);
            fn_u28  u28  = (fn_u28)GET(hsql, "sqlite3_win32_unicode_to_utf8");
            fn_82u  u82  = (fn_82u)GET(hsql, "sqlite3_win32_utf8_to_unicode");
            fn_mb   m28  = (fn_mb)GET(hsql, "sqlite3_win32_mbcs_to_utf8_v2");
            fn_mb   u2m  = (fn_mb)GET(hsql, "sqlite3_win32_utf8_to_mbcs_v2");
            fn_sd8  sd8  = (fn_sd8)GET(hsql, "sqlite3_win32_set_directory8");
            fn_free sfree = (fn_free)GET(hsql, "sqlite3_free");
            int eq_u28 = 0, n_u28 = 0, eq_u82 = 0, n_u82 = 0, eq_m1 = 0, eq_m2 = 0, n_m = 0;
            int r0 = -1, r3 = -1, r2 = -1, rclr = -1;

            if (u28 && u82 && m28 && u2m && sd8 && sfree) {
                static const WCHAR wsrc[4] = { L'h', L'i', 0x00E9u, 0 };
                static const char usrc[5] = { 'h', 'i', (char)0xC3, (char)0xA9, 0 };
                char *p = u28(wsrc);
                WCHAR *w;
                if (p) { eq_u28 = (memcmp(p, usrc, 5) == 0); sfree(p); }
                n_u28 = (u28(NULL) == NULL);

                w = u82(usrc);
                if (w) { eq_u82 = (wcscmp(w, wsrc) == 0); sfree(w); }
                n_u82 = (u82(NULL) == NULL);

                p = m28("abc", 1); if (p) { eq_m1 = (strcmp(p, "abc") == 0); sfree(p); }
                p = u2m("abc", 1); if (p) { eq_m2 = (strcmp(p, "abc") == 0); sfree(p); }
                n_m = (m28(NULL, 1) == NULL);

                r0 = sd8(0, "C:\\Temp");
                r3 = sd8(3, "C:\\Temp");
                r2 = sd8(2, "C:\\Temp");
                rclr = sd8(2, NULL);
            }
            g_ret = 1; g_err = 0;
            ROW("u28=%d/%d u82=%d/%d mb=%d/%d/%d dir=%d/%d/%d/%d",
                eq_u28, n_u28, eq_u82, n_u82, eq_m1, eq_m2, n_m, r0, r3, r2, rclr);
        }
    }

    if (CASE("S125-WO-56.scripting_dictionary")) {
        static const GUID clsid_dict = { 0xEE09B103u, 0x97E0u, 0x11CFu, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
        void *disp = NULL;
        HRESULT hcm1 = E_FAIL, hadd = E_FAIL, hdup = E_FAIL, hcmne = E_FAIL, hrm = E_FAIL;
        DWORD sc_dup = 0, sc_cmne = 0, sc_rm = 0;
        int ex_b = -9, ex_n = -9, cnt1 = -1, cnt0 = -1;

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(CoCreateInstance(&clsid_dict, NULL, CLSCTX_INPROC_SERVER, &S125_IID_IDispatch, &disp)) && disp) {
            EXCEPINFO ei;
            DISPID id;
            VARIANT args[2], res;
            DISPPARAMS dp;

            memset(&ei, 0, sizeof ei);
            hcm1 = disp_put_i4(disp, L"CompareMode", 1, &ei); free_ei(&ei);

            if (SUCCEEDED(disp_get_id(disp, L"Add", &id))) {
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"Key");
                args[0].vt = VT_I4;   args[0].lVal = 42;
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 2; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                hadd = disp_invoke(disp, id, DISPATCH_METHOD, &dp, NULL, &ei); free_ei(&ei);
                VariantClear(&args[1]); VariantClear(&args[0]);
            }

            if (SUCCEEDED(disp_get_id(disp, L"Exists", &id))) {
                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"KEY");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_BOOL)
                    ex_b = (int)res.boolVal;
                free_ei(&ei); VariantClear(&args[0]); VariantClear(&res);
            }

            if (SUCCEEDED(disp_get_id(disp, L"Add", &id))) {
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"KEY");
                args[0].vt = VT_I4;   args[0].lVal = 99;
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 2; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                hdup = disp_invoke(disp, id, DISPATCH_METHOD, &dp, NULL, &ei);
                sc_dup = (DWORD)ei.scode; free_ei(&ei);
                VariantClear(&args[1]); VariantClear(&args[0]);
            }

            memset(&ei, 0, sizeof ei);
            hcmne = disp_put_i4(disp, L"CompareMode", 0, &ei);
            sc_cmne = (DWORD)ei.scode; free_ei(&ei);

            if (SUCCEEDED(disp_get_id(disp, L"Remove", &id))) {
                VariantInit(&args[0]);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"no_such");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                hrm = disp_invoke(disp, id, DISPATCH_METHOD, &dp, NULL, &ei);
                sc_rm = (DWORD)ei.scode; free_ei(&ei);
                VariantClear(&args[0]);
            }

            if (SUCCEEDED(disp_get_id(disp, L"Add", &id))) {
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[1].vt = VT_I4;   args[1].lVal = 7;
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"seven");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 2; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                disp_invoke(disp, id, DISPATCH_METHOD, &dp, NULL, &ei); free_ei(&ei);
                VariantClear(&args[1]); VariantClear(&args[0]);
            }
            if (SUCCEEDED(disp_get_id(disp, L"Exists", &id))) {
                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_R8; args[0].dblVal = 7.0;
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_BOOL)
                    ex_n = (int)res.boolVal;
                free_ei(&ei); VariantClear(&res);
            }
            memset(&ei, 0, sizeof ei);
            if (SUCCEEDED(disp_get_prop(disp, L"Count", &res, &ei)) && res.vt == VT_I4) cnt1 = res.lVal;
            free_ei(&ei); VariantClear(&res);

            if (SUCCEEDED(disp_get_id(disp, L"RemoveAll", &id))) {
                DISPPARAMS d0 = { NULL, NULL, 0, 0 };
                memset(&ei, 0, sizeof ei);
                disp_invoke(disp, id, DISPATCH_METHOD, &d0, NULL, &ei); free_ei(&ei);
            }
            memset(&ei, 0, sizeof ei);
            if (SUCCEEDED(disp_get_prop(disp, L"Count", &res, &ei)) && res.vt == VT_I4) cnt0 = res.lVal;
            free_ei(&ei); VariantClear(&res);

            com_rel(disp);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("cm1=%08lX add=%08lX ex=%d dup=%08lX/%08lX cmne=%08lX/%08lX rm=%08lX/%08lX num=%d/%d/%d",
            (unsigned long)hcm1, (unsigned long)hadd, ex_b,
            (unsigned long)hdup, (unsigned long)sc_dup,
            (unsigned long)hcmne, (unsigned long)sc_cmne,
            (unsigned long)hrm, (unsigned long)sc_rm,
            ex_n, cnt1, cnt0);
    }

    if (CASE("S125-WO-57.vbscript_regexp")) {
        static const GUID clsid_re = { 0x3F4DACA4u, 0x160Du, 0x11D2u, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
        void *disp = NULL;
        int b1 = -9, b0 = -9, rep_eq = 0, mc_cnt = -1, m_fi = -1, m_len = -1;
        char mv0[32] = "-";
        HRESULT hbad = E_FAIL;
        DWORD sc_bad = 0;

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(CoCreateInstance(&clsid_re, NULL, CLSCTX_INPROC_SERVER, &S125_IID_IDispatch, &disp)) && disp) {
            EXCEPINFO ei;
            DISPID id;
            VARIANT args[2], res;
            DISPPARAMS dp;

            memset(&ei, 0, sizeof ei);
            disp_put_bstr(disp, L"Pattern", L"([a-z]+)([0-9]+)", &ei); free_ei(&ei);
            disp_put_bool(disp, L"IgnoreCase", VARIANT_TRUE, &ei); free_ei(&ei);
            disp_put_bool(disp, L"Global", VARIANT_TRUE, &ei); free_ei(&ei);

            if (SUCCEEDED(disp_get_id(disp, L"Test", &id))) {
                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"Abc123");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_BOOL) b1 = (int)res.boolVal;
                free_ei(&ei); VariantClear(&args[0]); VariantClear(&res);

                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"---");
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_BOOL) b0 = (int)res.boolVal;
                free_ei(&ei); VariantClear(&args[0]); VariantClear(&res);
            }

            if (SUCCEEDED(disp_get_id(disp, L"Replace", &id))) {
                VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"a1 b2");
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"$2-$1");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 2; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_BSTR && res.bstrVal)
                    rep_eq = (wcscmp(res.bstrVal, L"1-a 2-b") == 0);
                free_ei(&ei); VariantClear(&args[1]); VariantClear(&args[0]); VariantClear(&res);
            }

            if (SUCCEEDED(disp_get_id(disp, L"Execute", &id))) {
                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"ab12 cd34");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                if (SUCCEEDED(disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei)) && res.vt == VT_DISPATCH && res.pdispVal) {
                    void *mc = res.pdispVal;
                    VARIANT rc, rm;
                    DISPID iid;
                    memset(&ei, 0, sizeof ei);
                    if (SUCCEEDED(disp_get_prop(mc, L"Count", &rc, &ei)) && rc.vt == VT_I4) mc_cnt = rc.lVal;
                    free_ei(&ei); VariantClear(&rc);
                    if (SUCCEEDED(disp_get_id(mc, L"Item", &iid))) {
                        VARIANT idx;
                        DISPPARAMS dpi = { &idx, NULL, 1, 0 };
                        VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
                        VariantInit(&rm);
                        memset(&ei, 0, sizeof ei);
                        if (SUCCEEDED(disp_invoke(mc, iid, DISPATCH_PROPERTYGET | DISPATCH_METHOD, &dpi, &rm, &ei)) &&
                            rm.vt == VT_DISPATCH && rm.pdispVal) {
                            void *m0 = rm.pdispVal;
                            VARIANT pv;
                            memset(&ei, 0, sizeof ei);
                            if (SUCCEEDED(disp_get_prop(m0, L"Value", &pv, &ei)) && pv.vt == VT_BSTR && pv.bstrVal)
                                w_to_ascii(pv.bstrVal, mv0, (int)sizeof mv0);
                            free_ei(&ei); VariantClear(&pv);
                            memset(&ei, 0, sizeof ei);
                            if (SUCCEEDED(disp_get_prop(m0, L"FirstIndex", &pv, &ei)) && pv.vt == VT_I4) m_fi = pv.lVal;
                            free_ei(&ei); VariantClear(&pv);
                            memset(&ei, 0, sizeof ei);
                            if (SUCCEEDED(disp_get_prop(m0, L"Length", &pv, &ei)) && pv.vt == VT_I4) m_len = pv.lVal;
                            free_ei(&ei); VariantClear(&pv);
                        }
                        free_ei(&ei); VariantClear(&rm);
                    }
                }
                free_ei(&ei); VariantClear(&args[0]); VariantClear(&res);
            }

            memset(&ei, 0, sizeof ei);
            disp_put_bstr(disp, L"Pattern", L"[unclosed", &ei); free_ei(&ei);
            if (SUCCEEDED(disp_get_id(disp, L"Test", &id))) {
                VariantInit(&args[0]); VariantInit(&res);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"x");
                dp.rgvarg = args; dp.rgdispidNamedArgs = NULL; dp.cArgs = 1; dp.cNamedArgs = 0;
                memset(&ei, 0, sizeof ei);
                hbad = disp_invoke(disp, id, DISPATCH_METHOD, &dp, &res, &ei);
                sc_bad = (DWORD)ei.scode;
                free_ei(&ei); VariantClear(&args[0]); VariantClear(&res);
            }
            com_rel(disp);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("t1=%d t0=%d rep=%d ex=%d/%s/%d/%d bad=%08lX/%08lX",
            b1, b0, rep_eq, mc_cnt, mv0, m_fi, m_len, (unsigned long)hbad, (unsigned long)sc_bad);
    }

    if (CASE("S125-WO-58.activescript_js_vbs")) {
        static const GUID clsid_js  = { 0xF414C260u, 0x6AC0u, 0x11CFu, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
        static const GUID clsid_vbs = { 0xB54F3741u, 0x5B07u, 0x11CFu, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
        char js_buf[128], vbs_buf[128];

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        probe_activescript_engine(&clsid_js, js_buf);
        probe_activescript_engine(&clsid_vbs, vbs_buf);
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("js=%s vbs=%s", js_buf, vbs_buf);
    }
}

/* ==== Group 9: S125-WO-59..62 (Crypt32 CertStore/CertGetNameString/CryptQueryObject, SystemFunction036/ProcessPrng) ==== */

/* Valid self-signed DER X.509 cert (CN=S125TestCert, no SAN) */
static const BYTE g_s125_der_cert[493] = {
    0x30, 0x82, 0x01, 0xE9, 0x30, 0x82, 0x01, 0x52, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5C,
    0x0C, 0xF5, 0x3B, 0xE8, 0xD3, 0xF0, 0x35, 0x59, 0x8A, 0x99, 0x70, 0xAD, 0xD8, 0x21, 0x30, 0x0F,
    0x1A, 0x2F, 0x03, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
    0x05, 0x00, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0C, 0x53,
    0x31, 0x32, 0x35, 0x54, 0x65, 0x73, 0x74, 0x43, 0x65, 0x72, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32,
    0x36, 0x31, 0x32, 0x32, 0x37, 0x30, 0x34, 0x30, 0x34, 0x33, 0x33, 0x5A, 0x17, 0x0D, 0x33, 0x36,
    0x31, 0x32, 0x32, 0x34, 0x30, 0x34, 0x30, 0x34, 0x33, 0x33, 0x5A, 0x30, 0x17, 0x31, 0x15, 0x30,
    0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0C, 0x53, 0x31, 0x32, 0x35, 0x54, 0x65, 0x73, 0x74,
    0x43, 0x65, 0x72, 0x74, 0x30, 0x81, 0x9F, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8D, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81,
    0x00, 0xB7, 0xD7, 0xC7, 0xA9, 0x14, 0x00, 0xAE, 0x46, 0xAF, 0x94, 0x19, 0x1F, 0xBA, 0x4E, 0xE2,
    0x74, 0xD1, 0x4B, 0x39, 0x59, 0x57, 0x17, 0xDE, 0x8E, 0xFB, 0x25, 0x43, 0xC2, 0xC4, 0x7A, 0x5F,
    0x93, 0x56, 0xDA, 0xE9, 0xDA, 0xD4, 0x82, 0x09, 0x6D, 0x06, 0xA0, 0x57, 0x56, 0x8F, 0x54, 0xF1,
    0x3E, 0x40, 0xEC, 0x24, 0x09, 0x92, 0x00, 0x74, 0x56, 0x88, 0x3E, 0xC7, 0xBD, 0x24, 0x3D, 0x6A,
    0x00, 0xC0, 0x41, 0x5B, 0x32, 0xAB, 0x75, 0x67, 0xF9, 0x08, 0xE1, 0xEB, 0x3D, 0x4A, 0xD1, 0xE7,
    0xAA, 0xAF, 0x45, 0x7F, 0xF3, 0x65, 0x5E, 0x06, 0xFF, 0x24, 0x19, 0x2F, 0x90, 0x33, 0xD6, 0x87,
    0x83, 0xC6, 0xB8, 0xE0, 0xCC, 0xCA, 0x75, 0x61, 0x7F, 0xE5, 0xF5, 0x36, 0xD4, 0x2E, 0xDD, 0x65,
    0x24, 0x37, 0x11, 0x26, 0xF1, 0xEA, 0xD2, 0x3F, 0x80, 0xBA, 0x75, 0x94, 0x79, 0x90, 0x5F, 0x4E,
    0x95, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x32, 0x30, 0x30, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D,
    0x0E, 0x04, 0x16, 0x04, 0x14, 0xBF, 0xBB, 0xA6, 0xBC, 0xAB, 0xFB, 0x3E, 0x3B, 0x15, 0x2B, 0x6A,
    0xF2, 0x43, 0x21, 0x6C, 0x5D, 0x1D, 0x27, 0xA9, 0x06, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13,
    0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x81, 0x81, 0x00, 0x4D, 0x26, 0xD5,
    0x8F, 0x42, 0xD0, 0xC6, 0x8D, 0x91, 0x8B, 0x65, 0x31, 0xC4, 0x80, 0x5B, 0x7E, 0xDA, 0xD8, 0x94,
    0x9A, 0xD2, 0xD1, 0x36, 0xA7, 0x19, 0x3E, 0x51, 0xF8, 0xC6, 0xA6, 0xD1, 0xCB, 0xF4, 0xE0, 0xA3,
    0xBC, 0x2D, 0xC9, 0x2A, 0x02, 0x2A, 0x2A, 0xD3, 0x6C, 0x0E, 0xC6, 0x7D, 0xBE, 0x97, 0x6B, 0xE0,
    0x40, 0x8F, 0xA7, 0x1F, 0x75, 0x6D, 0xCA, 0x8C, 0x01, 0x16, 0x71, 0x56, 0x9F, 0xFB, 0x5F, 0xD1,
    0xAF, 0x2C, 0xF0, 0xBD, 0xEC, 0x63, 0x7F, 0x99, 0x37, 0x70, 0xDC, 0xF2, 0x45, 0xF9, 0x8F, 0xEA,
    0xD8, 0xF1, 0x2C, 0x0C, 0xA1, 0xB4, 0x6B, 0x93, 0x6A, 0xFD, 0x2E, 0x28, 0xF6, 0x79, 0xC6, 0x30,
    0x9A, 0x07, 0x39, 0x86, 0x44, 0x78, 0x7D, 0xC1, 0xAD, 0xBD, 0x5C, 0x3F, 0x47, 0x91, 0xAA, 0x31,
    0xA5, 0x16, 0x48, 0x01, 0x45, 0xE1, 0x5F, 0x27, 0xEE, 0x3E, 0x8A, 0xDB, 0xB6
};

typedef struct { DWORD cbData; BYTE *pbData; } S125_BLOB;

static void grp_wo_crypt_rng(int arg)
{
    HMODULE hcr  = LoadLibraryW(L"crypt32.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    HMODULE hbcp = LoadLibraryW(L"bcryptprimitives.dll");
    (void)arg;

    if (CASE("S125-WO-59.certstore_dup_checkflag")) {
        typedef void *(WINAPI *fn_os)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef void *(WINAPI *fn_ds)(void *);
        typedef BOOL  (WINAPI *fn_cs)(void *, DWORD);
        typedef BOOL  (WINAPI *fn_add)(void *, DWORD, const BYTE *, DWORD, DWORD, const void **);
        typedef const void *(WINAPI *fn_en)(void *, const void *);
        typedef BOOL  (WINAPI *fn_fr)(const void *);
        fn_os  os  = hcr ? (fn_os)GET(hcr, "CertOpenStore") : NULL;
        fn_ds  ds  = hcr ? (fn_ds)GET(hcr, "CertDuplicateStore") : NULL;
        fn_cs  cs  = hcr ? (fn_cs)GET(hcr, "CertCloseStore") : NULL;
        fn_add add = hcr ? (fn_add)GET(hcr, "CertAddEncodedCertificateToStore") : NULL;
        fn_en  en  = hcr ? (fn_en)GET(hcr, "CertEnumCertificatesInStore") : NULL;
        fn_fr  fr  = hcr ? (fn_fr)GET(hcr, "CertFreeCertificateContext") : NULL;
        int n0 = 0, c0 = 0, o1 = 0, o2 = 0, ok1 = 0, found = 0, ok2 = 0;
        DWORD e2 = S125_SENTINEL, ec1 = S125_SENTINEL, ec2 = S125_SENTINEL;

        if (os && ds && cs && add && en && fr) {
            void *h1 = os((const char *)(ULONG_PTR)2, 0, 0, 0, NULL);
            void *h2 = h1 ? ds(h1) : NULL;
            const void *ctx = NULL;
            n0 = (ds(NULL) == NULL);
            c0 = cs(NULL, 0) ? 1 : 0;
            if (h1 && h2) {
                o1 = add(h1, 1u, g_s125_der_cert, (DWORD)sizeof g_s125_der_cert, 1u, &ctx) ? 1 : 0;
                if (ctx) { fr(ctx); ctx = NULL; }
                SetLastError(S125_SENTINEL);
                o2 = add(h1, 1u, g_s125_der_cert, (DWORD)sizeof g_s125_der_cert, 1u, NULL) ? 1 : 0;
                e2 = GetLastError();

                SetLastError(S125_SENTINEL);
                ok1 = cs(h1, 2u /* CERT_CLOSE_STORE_CHECK_FLAG */) ? 1 : 0;
                ec1 = GetLastError();

                ctx = en(h2, NULL);
                found = (ctx != NULL);
                if (ctx) fr(ctx);

                SetLastError(S125_SENTINEL);
                ok2 = cs(h2, 2u) ? 1 : 0;
                ec2 = GetLastError();
            }
        }
        g_ret = 1; g_err = 0;
        ROW("dup0=%d cl0=%d add=%d,%d/%08lX cl1=%d/%08lX still=%d cl2=%d/%08lX",
            n0, c0, o1, o2, (unsigned long)e2, ok1, (unsigned long)ec1, found, ok2, (unsigned long)ec2);
    }

    if (CASE("S125-WO-60.certgetnamestring_w_a")) {
        typedef const void *(WINAPI *fn_cc)(DWORD, const BYTE *, DWORD);
        typedef BOOL  (WINAPI *fn_fr)(const void *);
        typedef DWORD (WINAPI *fn_gnw)(const void *, DWORD, DWORD, void *, WCHAR *, DWORD);
        typedef DWORD (WINAPI *fn_gna)(const void *, DWORD, DWORD, void *, char *, DWORD);
        fn_cc  cc  = hcr ? (fn_cc)GET(hcr, "CertCreateCertificateContext") : NULL;
        fn_fr  fr  = hcr ? (fn_fr)GET(hcr, "CertFreeCertificateContext") : NULL;
        fn_gnw gnw = hcr ? (fn_gnw)GET(hcr, "CertGetNameStringW") : NULL;
        fn_gna gna = hcr ? (fn_gna)GET(hcr, "CertGetNameStringA") : NULL;
        DWORD nw = 0, rw = 0, ra = 0, rn = 0, rd = 0, en = S125_SENTINEL;
        char swb[16] = "-";
        int a0 = -1, w0 = -1;

        if (cc && fr && gnw && gna) {
            const void *c = cc(1u, g_s125_der_cert, (DWORD)sizeof g_s125_der_cert);
            WCHAR wb[16];
            char ab[16];
            if (c) {
                nw = gnw(c, 4u, 0, NULL, NULL, 0);
                memset(wb, 0, sizeof wb); wb[0] = L'X';
                rw = gnw(c, 4u, 0, NULL, wb, 5);
                w_to_ascii(wb, swb, (int)sizeof swb);
                memset(ab, 0, sizeof ab); ab[0] = 'X';
                ra = gna(c, 4u, 0, NULL, ab, 5);
                a0 = (unsigned char)ab[0];
                memset(wb, 0, sizeof wb); wb[0] = L'X';
                SetLastError(S125_SENTINEL);
                rn = gnw(NULL, 4u, 0, NULL, wb, 8);
                en = GetLastError();
                w0 = (int)wb[0];
                rd = gnw(c, 6u, 0, NULL, wb, 16);
                fr(c);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("wq=%lu wsm=%lu/%s asm=%lu/%d cn=%lu/%08lX/%d dns=%lu",
            (unsigned long)nw, (unsigned long)rw, swb, (unsigned long)ra, a0,
            (unsigned long)rn, (unsigned long)en, w0, (unsigned long)rd);
    }

    if (CASE("S125-WO-61.cryptqueryobject_matrix")) {
        typedef BOOL (WINAPI *fn_qo)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
        typedef BOOL (WINAPI *fn_b2s)(const BYTE *, DWORD, DWORD, char *, DWORD *);
        typedef BOOL (WINAPI *fn_cs)(void *, DWORD);
        typedef BOOL (WINAPI *fn_fr)(const void *);
        fn_qo  qo  = hcr ? (fn_qo)GET(hcr, "CryptQueryObject") : NULL;
        fn_b2s b2s = hcr ? (fn_b2s)GET(hcr, "CryptBinaryToStringA") : NULL;
        fn_cs  cs  = hcr ? (fn_cs)GET(hcr, "CertCloseStore") : NULL;
        fn_fr  fr  = hcr ? (fn_fr)GET(hcr, "CertFreeCertificateContext") : NULL;
        int oder = 0, opem = 0, oeb = 0, ogb = 0, oef = 0, omf = 0;
        DWORD ct1 = 0, ft1 = 0, ct2 = 0, ft2 = 0;
        DWORD eeb = S125_SENTINEL, egb = S125_SENTINEL, eef = S125_SENTINEL, emf = S125_SENTINEL;
        WCHAR empf[MAX_PATH], missf[MAX_PATH];

        path_in(empf, L"qobj_empty.der");
        path_in(missf, L"qobj_missing.der");
        write_all_file(empf, "", 0);

        if (qo && b2s && cs && fr) {
            DWORD et = 0, cch = 0;
            void *st = NULL;
            const void *ctx = NULL;
            S125_BLOB b = { (DWORD)sizeof g_s125_der_cert, (BYTE *)(uintptr_t)g_s125_der_cert };
            S125_BLOB eb = { 0, (BYTE *)(uintptr_t)"x" };
            S125_BLOB gb = { 4, (BYTE *)(uintptr_t)"ABCD" };

            oder = qo(2u, &b, 0x3FFEu, 0xEu, 0, &et, &ct1, &ft1, &st, NULL, &ctx) ? 1 : 0;
            if (ctx) { fr(ctx); ctx = NULL; }
            if (st)  { cs(st, 0); st = NULL; }

            if (b2s(g_s125_der_cert, (DWORD)sizeof g_s125_der_cert, 0u, NULL, &cch) && cch > 0 && cch < 2048) {
                char pem[2048];
                if (b2s(g_s125_der_cert, (DWORD)sizeof g_s125_der_cert, 0u, pem, &cch)) {
                    S125_BLOB pb = { cch, (BYTE *)pem };
                    opem = qo(2u, &pb, 0x3FFEu, 0xEu, 0, &et, &ct2, &ft2, &st, NULL, &ctx) ? 1 : 0;
                    if (ctx) { fr(ctx); ctx = NULL; }
                    if (st)  { cs(st, 0); st = NULL; }
                }
            }

            SetLastError(S125_SENTINEL); oeb = qo(2u, &eb, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) ? 1 : 0; eeb = GetLastError();
            SetLastError(S125_SENTINEL); ogb = qo(2u, &gb, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) ? 1 : 0; egb = GetLastError();
            SetLastError(S125_SENTINEL); oef = qo(1u, empf, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) ? 1 : 0; eef = GetLastError();
            SetLastError(S125_SENTINEL); omf = qo(1u, missf, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) ? 1 : 0; emf = GetLastError();
        }
        DeleteFileW(empf);
        g_ret = 1; g_err = 0;
        ROW("der=%d/%lu/%lu pem=%d/%lu/%lu empb=%d/%08lX garb=%d/%08lX empf=%d/%08lX missf=%d/%08lX",
            oder, (unsigned long)ct1, (unsigned long)ft1,
            opem, (unsigned long)ct2, (unsigned long)ft2,
            oeb, (unsigned long)eeb, ogb, (unsigned long)egb,
            oef, (unsigned long)eef, omf, (unsigned long)emf);
    }

    if (CASE("S125-WO-62.sysfunc036_processprng")) {
        typedef BOOLEAN (WINAPI *fn_sf36)(PVOID, ULONG);
        typedef BOOL    (WINAPI *fn_prng)(PBYTE, SIZE_T);
        fn_sf36 sf36 = hadv ? (fn_sf36)GET(hadv, "SystemFunction036") : NULL;
        fn_prng prng = hbcp ? (fn_prng)GET(hbcp, "ProcessPrng") : NULL;
        BYTE b[16];
        int r0n = -1, r0v = -1, r16 = -1, nz16 = 0, pf = 0, p0 = -1, p16 = -1, pnz = 0;
        DWORD e0n = S125_SENTINEL, e0v = S125_SENTINEL, e16 = S125_SENTINEL, ep0 = S125_SENTINEL, ep16 = S125_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16], s5[16];
        int i;

        if (sf36) {
            SetLastError(S125_SENTINEL); r0n = sf36(NULL, 0) ? 1 : 0; e0n = GetLastError();
            memset(b, 0, sizeof b);
            SetLastError(S125_SENTINEL); r0v = sf36(b, 0) ? 1 : 0; e0v = GetLastError();
            memset(b, 0, sizeof b);
            SetLastError(S125_SENTINEL); r16 = sf36(b, 16) ? 1 : 0; e16 = GetLastError();
            for (i = 0; i < 16; i++) if (b[i]) nz16 = 1;
        }
        if (prng) {
            pf = 1;
            memset(b, 0, sizeof b);
            SetLastError(S125_SENTINEL); p0 = prng(b, 0) ? 1 : 0; ep0 = GetLastError();
            memset(b, 0, sizeof b);
            SetLastError(S125_SENTINEL); p16 = prng(b, 16) ? 1 : 0; ep16 = GetLastError();
            for (i = 0; i < 16; i++) if (b[i]) pnz = 1;
        }
        g_ret = 1; g_err = 0;
        ROW("s0n=%d/%s s0v=%d/%s s16=%d/%s/%d prng=%d/%d/%s,%d/%s/%d",
            r0n, fmt_err(e0n, s1), r0v, fmt_err(e0v, s2), r16, fmt_err(e16, s3), nz16,
            pf, p0, fmt_err(ep0, s4), p16, fmt_err(ep16, s5), pnz);
    }
}

/* ==== Group 10: S125-WO-63..71 (MulDiv, Rects, MapWindowPoints, DrawEdge/Frame, TextExtent/ABC, Regions, WorldXform) ==== */

static void grp_wo_gdi_u32a(int arg)
{
    (void)arg;

    if (CASE("S125-WO-63.muldiv_matrix")) {
        int z1 = MulDiv(1, 1, 0), z2 = MulDiv(0, 0, 0);
        int h1 = MulDiv(1, 1, 2), h2 = MulDiv(-1, 1, 2), h3 = MulDiv(1, 1, -2);
        int h4 = MulDiv(-1, -1, 2), h5 = MulDiv(3, 1, 2), h6 = MulDiv(-3, 1, 2);
        int i1 = MulDiv(INT_MIN, 1, 1), i2 = MulDiv(INT_MIN, -1, -1), i3 = MulDiv(INT_MIN, 1, -1);
        int i4 = MulDiv(INT_MIN, 2, 2), i5 = MulDiv(INT_MIN, INT_MIN, INT_MIN), i6 = MulDiv(1, 1, INT_MIN);
        int o1 = MulDiv(0x40000001, 2, 1), o2 = MulDiv(INT_MAX, INT_MAX, INT_MAX), o3 = MulDiv(0, INT_MIN, -1);
        g_ret = 1; g_err = 0;
        ROW("z=%d,%d h=%d,%d,%d,%d,%d,%d im=%d,%d,%d,%d,%d,%d ov=%d,%d,%d",
            z1, z2, h1, h2, h3, h4, h5, h6, i1, i2, i3, i4, i5, i6, o1, o2, o3);
    }

    if (CASE("S125-WO-64.rect_helpers")) {
        POINT p0 = { 0, 0 }, p9 = { 9, 9 }, p10 = { 10, 5 }, p5 = { 5, 10 };
        RECT r = { 10, 0, 5, 10 }, r2 = { 20, 0, 15, 10 }, box = { 0, 0, 10, 10 };
        RECT a = { 0, 0, 10, 10 }, bc = { 5, 5, 15, 15 }, bb = { 0, 0, 10, 4 }, ba = { -1, -1, 20, 20 };
        RECT d1 = { 0 }, d2 = { 0 }, d3 = { 0 };
        int n1 = OffsetRect(NULL, 1, 1) ? 1 : 0;
        int n2 = InflateRect(NULL, 1, 1) ? 1 : 0;
        int n3 = SetRect(NULL, 0, 0, 1, 1) ? 1 : 0;
        int n4 = SetRectEmpty(NULL) ? 1 : 0;
        int n5 = CopyRect(NULL, NULL) ? 1 : 0;
        int n6 = EqualRect(NULL, NULL) ? 1 : 0;
        int n7 = IsRectEmpty(NULL) ? 1 : 0;
        int n8 = PtInRect(NULL, p0) ? 1 : 0;
        int n9 = SubtractRect(NULL, NULL, NULL) ? 1 : 0;
        int ie = IsRectEmpty(&r) ? 1 : 0;
        int eq = EqualRect(&r, &r2) ? 1 : 0;
        int pt1 = PtInRect(&box, p0) ? 1 : 0;
        int pt2 = PtInRect(&box, p9) ? 1 : 0;
        int pt3 = PtInRect(&box, p10) ? 1 : 0;
        int pt4 = PtInRect(&box, p5) ? 1 : 0;
        int s1 = SubtractRect(&d1, &a, &bc) ? 1 : 0;
        int s2 = SubtractRect(&d2, &a, &bb) ? 1 : 0;
        int s3 = SubtractRect(&d3, &a, &ba) ? 1 : 0;
        g_ret = 1; g_err = 0;
        ROW("n=%d/%d/%d/%d/%d/%d/%d/%d/%d inv=%d/%d pt=%d/%d/%d/%d sub=%d/%ld,%ld,%ld,%ld,%d/%ld,%ld,%ld,%ld,%d/%ld,%ld,%ld,%ld",
            n1, n2, n3, n4, n5, n6, n7, n8, n9, ie, eq, pt1, pt2, pt3, pt4,
            s1, d1.left, d1.top, d1.right, d1.bottom,
            s2, d2.left, d2.top, d2.right, d2.bottom,
            s3, d3.left, d3.top, d3.right, d3.bottom);
    }

    if (CASE("S125-WO-65.mapwindowpoints")) {
        HWND hw = make_hidden_wnd(NULL, 100, 120, 200, 200);
        HWND hc = hw ? make_hidden_wnd(hw, 15, 25, 50, 50) : NULL;
        int r1 = 0, rn = 0, rd = 0, rp = 0, rbh = 0, rbp = 0;
        DWORD e1 = S125_SENTINEL, ebh = S125_SENTINEL, ebp = S125_SENTINEL;
        POINT p = { 1, 2 };
        char s1[16], sbh[16], sbp[16];

        if (hw && hc) {
            SetLastError(S125_SENTINEL); r1 = MapWindowPoints(hc, hw, NULL, 0); e1 = GetLastError();
            rn = MapWindowPoints(hc, NULL, NULL, 0);
            rd = MapWindowPoints(hc, GetDesktopWindow(), NULL, 0);
            rp = MapWindowPoints(hc, hw, &p, 1);
            SetLastError(S125_SENTINEL); rbh = MapWindowPoints((HWND)(ULONG_PTR)0x12345u, hw, &p, 1); ebh = GetLastError();
            SetLastError(S125_SENTINEL); rbp = MapWindowPoints(hc, hw, NULL, 1); ebp = GetLastError();
        }
        if (hc) DestroyWindow(hc);
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("c0=%08lX/%s dsk=%d p1=%d/%ld,%ld badh=%d/%s badp=%d/%s",
            (unsigned long)(DWORD)r1, fmt_err(e1, s1), rn == rd,
            rp == r1, p.x, p.y, rbh, fmt_err(ebh, sbh), rbp, fmt_err(ebp, sbp));
    }

    if (CASE("S125-WO-66.drawedge_frame_focus")) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        DWORD *bits = NULL;
        HBITMAP bm;
        RECT rn = { 0, 0, 20, 20 }, r2 = { 0, 0, 20, 20 }, r3 = { 0, 0, 20, 20 }, emp = { 5, 5, 5, 5 };
        int oden = 0, odeok = 0, odfca = 0, o0 = 0, o6 = 0, oe = 0, odfr = 0, oinv = 0, restored = 0;
        DWORD eden = S125_SENTINEL, edfr = S125_SENTINEL, einv = S125_SENTINEL;
        char sden[16], sdfr[16], sinv[16];

        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 32;
        bmi.bmiHeader.biHeight = -32;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        bm = dc ? CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) : NULL;

        if (dc && bm && bits) {
            HGDIOBJ old = SelectObject(dc, bm);
            int i;
            for (i = 0; i < 32 * 32; i++) bits[i] = 0x00112233u;

            SetLastError(S125_SENTINEL); oden = DrawEdge(NULL, &rn, EDGE_RAISED, BF_RECT | BF_ADJUST) ? 1 : 0; eden = GetLastError();
            odeok = DrawEdge(dc, &r2, EDGE_RAISED, BF_RECT | BF_ADJUST) ? 1 : 0;
            odfca = DrawFrameControl(dc, &r3, DFC_BUTTON, DFCS_BUTTONPUSH | DFCS_ADJUSTRECT) ? 1 : 0;
            o0 = DrawFrameControl(dc, &r3, 0, 0) ? 1 : 0;
            o6 = DrawFrameControl(dc, &r3, 6, 0) ? 1 : 0;
            oe = DrawFrameControl(dc, &emp, DFC_BUTTON, DFCS_BUTTONPUSH) ? 1 : 0;
            SetLastError(S125_SENTINEL); odfr = DrawFocusRect(NULL, &r2) ? 1 : 0; edfr = GetLastError();
            SetLastError(S125_SENTINEL); oinv = InvertRect(NULL, &r2) ? 1 : 0; einv = GetLastError();

            for (i = 0; i < 32 * 32; i++) bits[i] = 0x00112233u;
            InvertRect(dc, &r2);
            InvertRect(dc, &r2);
            restored = ((bits[5 * 32 + 5] & 0x00FFFFFFu) == 0x00112233u);

            SelectObject(dc, old);
            DeleteObject(bm);
        }
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("den=%d/%s/%ld,%ld,%ld,%ld deok=%d/%ld,%ld,%ld,%ld dfca=%d/%ld,%ld,%ld,%ld dfcb=%d,%d,%d dfr=%d/%s inv=%d/%s/%d",
            oden, fmt_err(eden, sden), rn.left, rn.top, rn.right, rn.bottom,
            odeok, r2.left, r2.top, r2.right, r2.bottom,
            odfca, r3.left, r3.top, r3.right, r3.bottom,
            o0, o6, oe, odfr, fmt_err(edfr, sdfr), oinv, fmt_err(einv, sinv), restored);
    }

    if (CASE("S125-WO-67.gettextextentexpoint")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = make_arial_font(16);
        int dx[4] = { -1, -1, -1, -1 };
        SIZE sz = { -1, -1 };
        int onnf = 0, onf = 0, onfa = 0, oz0 = 0, ons = 0, onc = 0;
        DWORD ennf = S125_SENTINEL, enf = S125_SENTINEL, enfa = S125_SENTINEL, ens = S125_SENTINEL, enc = S125_SENTINEL;
        int fit_f = 99, fit_fa = 99, fit_z = 99, fit_ns = 99;
        int cx_nnf = 0, d0_nnf = 0, cx_z = -1, cy_z = 0, cx_ns = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        if (dc && hf) {
            HGDIOBJ old = SelectObject(dc, hf);
            SetLastError(S125_SENTINEL); onnf = GetTextExtentExPointW(dc, L"ABCD", 4, -5, NULL, dx, &sz) ? 1 : 0; ennf = GetLastError();
            cx_nnf = (sz.cx > 0); d0_nnf = (dx[0] > 0);

            SetLastError(S125_SENTINEL); onf = GetTextExtentExPointW(dc, L"ABCD", 4, -5, &fit_f, dx, &sz) ? 1 : 0; enf = GetLastError();
            SetLastError(S125_SENTINEL); onfa = GetTextExtentExPointA(dc, "ABCD", 4, -5, &fit_fa, dx, &sz) ? 1 : 0; enfa = GetLastError();

            sz.cx = -1; sz.cy = -1;
            oz0 = GetTextExtentExPointW(dc, L"", 0, 100, &fit_z, NULL, &sz) ? 1 : 0;
            cx_z = (int)sz.cx; cy_z = (sz.cy > 0);

            sz.cx = -1; sz.cy = -1;
            SetLastError(S125_SENTINEL); ons = GetTextExtentExPointW(dc, NULL, 5, 100, &fit_ns, NULL, &sz) ? 1 : 0; ens = GetLastError();
            cx_ns = (int)sz.cx;

            SetLastError(S125_SENTINEL); onc = GetTextExtentExPointW(dc, L"AB", -1, 100, &fit_ns, NULL, &sz) ? 1 : 0; enc = GetLastError();
            SelectObject(dc, old);
        }
        if (hf) DeleteObject(hf);
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("n_nf=%d/%s/%d/%d n_f=%d/%s/%d n_fa=%d/%s/%d z0=%d/%d/%d/%d ns=%d/%s/%d/%d nc=%d/%s",
            onnf, fmt_err(ennf, s1), cx_nnf, d0_nnf,
            onf, fmt_err(enf, s2), fit_f,
            onfa, fmt_err(enfa, s3), fit_fa,
            oz0, fit_z, cx_z, cy_z,
            ons, fmt_err(ens, s4), fit_ns, cx_ns,
            onc, fmt_err(enc, s5));
    }

    if (CASE("S125-WO-68.getcharabcwidths_sys_tt")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = make_arial_font(16);
        ABC abc[2];
        ABCFLOAT af[2];
        int w[2] = { 0, 0 };
        int so1 = 0, so2 = 0, sb2 = 0, so3 = 0, sw3 = 0, to1 = 0, tb1 = 0;
        int bor = 0, boh = 0, bon = 0;
        DWORD se1 = S125_SENTINEL, ber = S125_SENTINEL, beh = S125_SENTINEL, ben = S125_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16];

        memset(abc, 0, sizeof abc);
        memset(af, 0, sizeof af);
        if (dc) {
            HGDIOBJ old = SelectObject(dc, GetStockObject(SYSTEM_FONT));
            SetLastError(S125_SENTINEL); so1 = GetCharABCWidthsW(dc, L'A', L'B', abc) ? 1 : 0; se1 = GetLastError();
            so2 = GetCharABCWidthsFloatW(dc, L'A', L'B', af) ? 1 : 0; sb2 = (so2 && af[0].abcfB > 0.0f);
            so3 = GetCharWidth32W(dc, L'A', L'B', w) ? 1 : 0; sw3 = (so3 && w[0] > 0);
            if (hf) {
                SelectObject(dc, hf);
                memset(abc, 0, sizeof abc);
                to1 = GetCharABCWidthsW(dc, L'A', L'B', abc) ? 1 : 0; tb1 = (to1 && abc[0].abcB > 0);
                SetLastError(S125_SENTINEL); bor = GetCharABCWidthsW(dc, L'Z', L'A', abc) ? 1 : 0; ber = GetLastError();
                SetLastError(S125_SENTINEL); boh = GetCharABCWidthsW(dc, 0, 0x10000u, abc) ? 1 : 0; beh = GetLastError();
                SetLastError(S125_SENTINEL); bon = GetCharABCWidthsW(dc, L'A', L'A', NULL) ? 1 : 0; ben = GetLastError();
            }
            SelectObject(dc, old);
        }
        if (hf) DeleteObject(hf);
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("sys=%d/%s,%d/%d,%d/%d tt=%d/%d bad=%d/%s,%d/%s,%d/%s",
            so1, fmt_err(se1, s1), so2, sb2, so3, sw3, to1, tb1,
            bor, fmt_err(ber, s2), boh, fmt_err(beh, s3), bon, fmt_err(ben, s4));
    }

    if (CASE("S125-WO-69.region_poly_comb_off")) {
        POINT tri[3] = { { 0, 0 }, { 10, 0 }, { 5, 10 } };
        HRGN p0 = CreatePolygonRgn(tri, 0, ALTERNATE);
        HRGN p1 = CreatePolygonRgn(tri, 1, ALTERNATE);
        HRGN p2 = CreatePolygonRgn(tri, 2, ALTERNATE);
        HRGN pb = CreatePolygonRgn(tri, 3, 0);
        HRGN pt = CreatePolygonRgn(tri, 3, ALTERNATE);
        HRGN r1 = CreateRectRgn(0, 0, 10, 10);
        HRGN r2 = CreateRectRgn(20, 20, 30, 30);
        HRGN rd = CreateRectRgn(0, 0, 1, 1);
        HRGN e1 = CreateRectRgn(0, 0, 0, 0);
        HRGN e2 = CreateRectRgn(5, 5, 5, 5);
        int ca1, co2, cx3, ccp, can, cm0, eqn0, eqn1, eqee, or_, kept, rir;
        DWORD ean, em0;
        RECT box = { 0 }, z = { 5, 5, 5, 5 };
        char san[16], sm0[16];

        ca1 = CombineRgn(rd, r1, r2, RGN_AND);
        co2 = CombineRgn(rd, r1, r2, RGN_OR);
        cx3 = CombineRgn(rd, r1, r1, RGN_XOR);
        ccp = CombineRgn(rd, r1, NULL, RGN_COPY);
        SetLastError(S125_SENTINEL); can = CombineRgn(rd, r1, NULL, RGN_AND); ean = GetLastError();
        SetLastError(S125_SENTINEL); cm0 = CombineRgn(rd, r1, r2, 0); em0 = GetLastError();

        eqn0 = EqualRgn(NULL, NULL) ? 1 : 0;
        eqn1 = EqualRgn(r1, NULL) ? 1 : 0;
        eqee = EqualRgn(e1, e2) ? 1 : 0;

        or_ = OffsetRgn(r1, 1 << 27, 0);
        GetRgnBox(r1, &box);
        kept = (box.left == 0 && box.top == 0 && box.right == 10 && box.bottom == 10);
        rir = RectInRegion(r1, &z) ? 1 : 0;

        if (p0) DeleteObject(p0);
        if (p1) DeleteObject(p1);
        if (p2) DeleteObject(p2);
        if (pb) DeleteObject(pb);
        if (pt) DeleteObject(pt);
        DeleteObject(r1); DeleteObject(r2); DeleteObject(rd); DeleteObject(e1); DeleteObject(e2);
        g_ret = 1; g_err = 0;
        ROW("poly=%d,%d,%d,%d,%d comb=%d/%d/%d/%d/%d/%s/%d/%s eq=%d/%d/%d off=%d/%d rir=%d",
            p0 != NULL, p1 != NULL, p2 != NULL, pb != NULL, pt != NULL,
            ca1, co2, cx3, ccp, can, fmt_err(ean, san), cm0, fmt_err(em0, sm0),
            eqn0, eqn1, eqee, or_, kept, rir);
    }

    if (CASE("S125-WO-70.getregiondata_extcreate")) {
        HRGN r = CreateRectRgn(10, 20, 30, 40);
        BYTE buf[128], buf2[128], buf3[128];
        DWORD need = GetRegionData(r, 0, NULL);
        DWORD r0, rsm, rok, e0, esm, e1;
        HRGN h1, h2, h3;
        RGNDATAHEADER hdr;
        RECT rc1 = { 1, 2, 3, 4 }, b2 = { 0 }, b3 = { 0 };
        XFORM xf = { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 6.0f };
        int bok = 0;
        char s0[16], ssm[16], s1[16];

        memset(buf, 0, sizeof buf);
        SetLastError(S125_SENTINEL); r0 = GetRegionData(r, 0, (LPRGNDATA)buf); e0 = GetLastError();
        SetLastError(S125_SENTINEL); rsm = GetRegionData(r, need > 0 ? need - 1 : 0, (LPRGNDATA)buf); esm = GetLastError();
        rok = GetRegionData(r, need, (LPRGNDATA)buf);

        memset(buf2, 0, sizeof buf2);
        memset(&hdr, 0, sizeof hdr);
        hdr.dwSize = (DWORD)sizeof(RGNDATAHEADER) + 4;
        hdr.iType = RDH_RECTANGLES;
        hdr.nCount = 1;
        hdr.nRgnSize = sizeof(RECT);
        memcpy(buf2, &hdr, sizeof hdr);
        memcpy(buf2 + sizeof(hdr) + 4, &rc1, sizeof rc1);
        SetLastError(S125_SENTINEL); h1 = ExtCreateRegion(NULL, 52, (const RGNDATA *)buf2); e1 = GetLastError();

        memset(buf3, 0, sizeof buf3);
        memset(&hdr, 0, sizeof hdr);
        hdr.dwSize = sizeof(RGNDATAHEADER);
        hdr.iType = 99;
        hdr.nCount = 1;
        memcpy(buf3, &hdr, sizeof hdr);
        memcpy(buf3 + sizeof(hdr), &rc1, sizeof rc1);
        h2 = ExtCreateRegion(NULL, 48, (const RGNDATA *)buf3);
        if (h2) {
            GetRgnBox(h2, &b2);
            bok = (b2.left == 1 && b2.top == 2 && b2.right == 3 && b2.bottom == 4);
        }

        h3 = ExtCreateRegion(&xf, need, (const RGNDATA *)buf);
        if (h3) GetRgnBox(h3, &b3);

        if (h1) DeleteObject(h1);
        if (h2) DeleteObject(h2);
        if (h3) DeleteObject(h3);
        DeleteObject(r);
        g_ret = 1; g_err = 0;
        ROW("need=%lu g0n=%lu/%s gsm=%lu/%s gok=%d big=%d/%s it=%d/%d xf=%ld,%ld,%ld,%ld",
            (unsigned long)need, (unsigned long)r0, fmt_err(e0, s0),
            (unsigned long)rsm, fmt_err(esm, ssm), rok == need,
            h1 != NULL, fmt_err(e1, s1), h2 != NULL, bok,
            b3.left, b3.top, b3.right, b3.bottom);
    }

    if (CASE("S125-WO-71.graphicsmode_worldxform")) {
        HDC dc = CreateCompatibleDC(NULL);
        XFORM id = { 1, 0, 0, 1, 0, 0 }, sc = { 2, 0, 0, 2, 10, 20 }, t4 = { 3, 0, 0, 3, 0, 0 };
        XFORM z = { 0, 0, 0, 0, 0, 0 }, cur = { 0 };
        XFORM a = { 1, 0, 0, 1, 5e9f, 0 }, b = { 1, 0, 0, 1, 0, 0 }, o = { 0 };
        int o1 = 0, o2 = 0, rbf = 0, mode = 0, o4 = 0, eq3 = 0, os = 0, rst1 = 0, rst2 = 0, c1 = 0, c2 = 0;

        if (dc) {
            o1 = ModifyWorldTransform(dc, NULL, MWT_IDENTITY) ? 1 : 0;
            o2 = SetWorldTransform(dc, &id) ? 1 : 0;
            SetGraphicsMode(dc, GM_ADVANCED);
            SetWorldTransform(dc, &sc);
            rbf = SetGraphicsMode(dc, GM_COMPATIBLE);
            mode = GetGraphicsMode(dc);
            if (mode != GM_ADVANCED) SetGraphicsMode(dc, GM_ADVANCED);
            o4 = ModifyWorldTransform(dc, &t4, 4u /* MWT_SET */) ? 1 : 0;
            GetWorldTransform(dc, &cur);
            eq3 = (cur.eM11 == 3.0f);
            os = SetWorldTransform(dc, &z) ? 1 : 0;
            rst1 = ModifyWorldTransform(dc, NULL, MWT_IDENTITY) ? 1 : 0;
            rst2 = SetGraphicsMode(dc, GM_COMPATIBLE);
            c1 = CombineTransform(&o, &a, &b) ? 1 : 0;
            c2 = CombineTransform(&o, &b, &a) ? 1 : 0;
            DeleteDC(dc);
        }
        g_ret = 1; g_err = 0;
        ROW("cmwt=%d/%d bf=%d/%d mwt4=%d/%d sing=%d rst=%d/%d ct=%d/%d",
            o1, o2, rbf, mode, o4, eq3, os, rst1, rst2, c1, c2);
    }
}

/* ==== Group 11: S125-WO-72..80 (MapMode/LPtoDP, Path, Pen/Hatch, Icon/Cursor, TabbedText/Miter, ShlwapiStr, Char*, LPIEx, Metrics) ==== */

static void grp_wo_gdi_u32b(int arg)
{
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    (void)arg;

    if (CASE("S125-WO-72.mapmode_lptodp_dptolp")) {
        HDC dc = CreateCompatibleDC(NULL);
        POINT p = { 10, 20 };
        SIZE old1 = { 99, 99 }, old2 = { 99, 99 }, ve = { 0, 0 };
        int n01, n02, ng1, ng2, bd1, bd2, otxt, oani;
        DWORD en01, en02, eng1, eng2, ebd1, ebd2;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16];

        SetLastError(S125_SENTINEL); n01 = LPtoDP(NULL, NULL, 0) ? 1 : 0; en01 = GetLastError();
        SetLastError(S125_SENTINEL); n02 = DPtoLP(NULL, NULL, 0) ? 1 : 0; en02 = GetLastError();
        SetLastError(S125_SENTINEL); ng1 = LPtoDP(dc, &p, -1) ? 1 : 0; eng1 = GetLastError();
        SetLastError(S125_SENTINEL); ng2 = DPtoLP(dc, &p, -1) ? 1 : 0; eng2 = GetLastError();
        SetLastError(S125_SENTINEL); bd1 = LPtoDP(NULL, &p, 1) ? 1 : 0; ebd1 = GetLastError();
        SetLastError(S125_SENTINEL); bd2 = DPtoLP(NULL, &p, 1) ? 1 : 0; ebd2 = GetLastError();

        otxt = SetWindowExtEx(dc, 0, 0, &old1) ? 1 : 0;
        SetMapMode(dc, MM_ANISOTROPIC);
        SetWindowExtEx(dc, 100, 100, NULL);
        oani = SetWindowExtEx(dc, 0, 50, &old2) ? 1 : 0;
        SetMapMode(dc, MM_ISOTROPIC);
        SetWindowExtEx(dc, 100, 100, NULL);
        SetViewportExtEx(dc, 200, 400, NULL);
        GetViewportExtEx(dc, &ve);
        if (dc) DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("n0=%d/%s,%d/%s neg=%d/%s,%d/%s bad=%d/%s,%d/%s etxt=%d/%ld,%ld eani=%d/%ld,%ld iso=%ld,%ld",
            n01, fmt_err(en01, s1), n02, fmt_err(en02, s2),
            ng1, fmt_err(eng1, s3), ng2, fmt_err(eng2, s4),
            bd1, fmt_err(ebd1, s5), bd2, fmt_err(ebd2, s6),
            otxt, old1.cx, old1.cy, oani, old2.cx, old2.cy, ve.cx, ve.cy);
    }

    if (CASE("S125-WO-73.path_pathtoregion_getpath")) {
        HDC dc = CreateCompatibleDC(NULL);
        int rn = -9, ro = -9, np = -9, ert = -1, cnt = -9, rsm = -9, rok = -9, raft = -9;
        DWORD en = S125_SENTINEL, eo = S125_SENTINEL, eemp = S125_SENTINEL, esm = S125_SENTINEL, eaft = S125_SENTINEL;
        HRGN h1 = NULL, h2 = NULL;
        POINT pts[4];
        BYTE ty[4] = { 0 };
        RECT bx = { 0 };
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        if (dc) {
            SetLastError(S125_SENTINEL); rn = GetPath(dc, NULL, NULL, 0); en = GetLastError();
            BeginPath(dc); MoveToEx(dc, 0, 0, NULL); LineTo(dc, 10, 0);
            SetLastError(S125_SENTINEL); ro = GetPath(dc, NULL, NULL, 0); eo = GetLastError();
            AbortPath(dc);

            BeginPath(dc); EndPath(dc);
            np = GetPath(dc, NULL, NULL, 0);
            SetLastError(S125_SENTINEL); h1 = PathToRegion(dc); eemp = GetLastError();
            if (h1) { ert = GetRgnBox(h1, &bx); DeleteObject(h1); }

            BeginPath(dc); MoveToEx(dc, 0, 0, NULL); LineTo(dc, 10, 0); LineTo(dc, 5, 10); CloseFigure(dc); EndPath(dc);
            cnt = GetPath(dc, NULL, NULL, 0);
            SetLastError(S125_SENTINEL); rsm = GetPath(dc, pts, ty, 1); esm = GetLastError();
            rok = GetPath(dc, pts, ty, 3);
            h2 = PathToRegion(dc);
            if (h2) DeleteObject(h2);
            SetLastError(S125_SENTINEL); raft = GetPath(dc, NULL, NULL, 0); eaft = GetLastError();
            DeleteDC(dc);
        }
        g_ret = 1; g_err = 0;
        ROW("none=%d/%s open=%d/%s emp=%d/%d/%s/%d tri=%d,%d/%s,%d/%u,%u,%u,%d,%d/%s",
            rn, fmt_err(en, s1), ro, fmt_err(eo, s2),
            np, h1 != NULL, fmt_err(eemp, s3), ert,
            cnt, rsm, fmt_err(esm, s4), rok, (unsigned)ty[0], (unsigned)ty[1], (unsigned)ty[2],
            h2 != NULL, raft, fmt_err(eaft, s5));
    }

    if (CASE("S125-WO-74.extcreatepen_hatch_syscol")) {
        LOGBRUSH lb = { BS_SOLID, RGB(255, 0, 0), 0 }, lb0 = { BS_NULL, 0, 0 }, gout = { 0 };
        DWORD us[2] = { 2, 2 };
        HPEN p_c2, p_ga, p_ci, p_u0, p_u17, p_nl, p_ok;
        DWORD eu0, eu17;
        HBRUSH h5, h6, h12, hm1, sb;
        int s5 = -1, s6 = -1, sdel = 0, sstill = 0;
        char su0[16], su17[16];

        p_c2 = ExtCreatePen(PS_COSMETIC | PS_SOLID, 2, &lb, 0, NULL);
        p_ga = ExtCreatePen(PS_GEOMETRIC | PS_ALTERNATE, 1, &lb, 0, NULL);
        p_ci = ExtCreatePen(PS_COSMETIC | PS_INSIDEFRAME, 1, &lb, 0, NULL);
        SetLastError(S125_SENTINEL); p_u0  = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &lb, 0, NULL); eu0 = GetLastError();
        SetLastError(S125_SENTINEL); p_u17 = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &lb, 17, us); eu17 = GetLastError();
        p_nl = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 1, &lb0, 0, NULL);
        p_ok = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &lb, 2, us);

        h5 = CreateHatchBrush(5, 0xFF);
        if (h5 && GetObjectW(h5, sizeof gout, &gout) == sizeof gout) s5 = (int)gout.lbStyle;
        h6 = CreateHatchBrush(6, 0xFF);
        memset(&gout, 0, sizeof gout);
        if (h6 && GetObjectW(h6, sizeof gout, &gout) == sizeof gout) s6 = (int)gout.lbStyle;
        h12 = CreateHatchBrush(12, 0xFF);
        hm1 = CreateHatchBrush(-1, 0xFF);

        sb = GetSysColorBrush(COLOR_WINDOW);
        sdel = DeleteObject(sb) ? 1 : 0;
        sstill = (GetObjectW(sb, sizeof gout, &gout) == sizeof gout);

        if (p_c2) DeleteObject(p_c2);
        if (p_ga) DeleteObject(p_ga);
        if (p_ci) DeleteObject(p_ci);
        if (p_u0) DeleteObject(p_u0);
        if (p_u17) DeleteObject(p_u17);
        if (p_nl && p_nl != (HPEN)GetStockObject(NULL_PEN)) DeleteObject(p_nl);
        if (p_ok) DeleteObject(p_ok);
        if (h5) DeleteObject(h5);
        if (h6) DeleteObject(h6);
        if (h12) DeleteObject(h12);
        if (hm1) DeleteObject(hm1);

        g_ret = 1; g_err = 0;
        ROW("ep=%d/%d/%d/%d/%s,%d/%s,%d,%d hb=%d/%d,%d/%d,%d,%d scb=%d/%d,%d,%d",
            p_c2 != NULL, p_ga != NULL, p_ci != NULL,
            p_u0 != NULL, fmt_err(eu0, su0), p_u17 != NULL, fmt_err(eu17, su17),
            p_nl == (HPEN)GetStockObject(NULL_PEN), p_ok != NULL,
            h5 != NULL, s5, h6 != NULL, s6, h12 != NULL, hm1 != NULL,
            sdel, sstill, GetSysColorBrush(31) == NULL, GetSysColorBrush(-1) == NULL);
    }

    if (CASE("S125-WO-75.stock_icon_cursor_destroy")) {
        HICON hi = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
        HCURSOR hc = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
        ICONINFO ii;
        int d1 = hi ? (DestroyIcon(hi) ? 1 : 0) : 0;
        int g1 = 0, d2 = hc ? (DestroyCursor(hc) ? 1 : 0) : 0, g2 = 0;
        int dn1, dn2;
        DWORD en1, en2, eni;
        HICON hni;
        char s1[16], s2[16], sni[16];

        memset(&ii, 0, sizeof ii);
        if (hi && GetIconInfo(hi, &ii)) {
            g1 = 1;
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
        }
        memset(&ii, 0, sizeof ii);
        if (hc && GetIconInfo((HICON)hc, &ii)) {
            g2 = 1;
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
        }
        SetLastError(S125_SENTINEL); dn1 = DestroyIcon(NULL) ? 1 : 0; en1 = GetLastError();
        SetLastError(S125_SENTINEL); dn2 = DestroyCursor(NULL) ? 1 : 0; en2 = GetLastError();
        SetLastError(S125_SENTINEL); hni = LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(32512)); eni = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ic=%d/%d/%d cu=%d/%d/%d dn=%d/%s,%d/%s ni=%d/%s",
            hi != NULL, d1, g1, hc != NULL, d2, g2,
            dn1, fmt_err(en1, s1), dn2, fmt_err(en2, s2), hni == NULL, fmt_err(eni, sni));
    }

    if (CASE("S125-WO-76.tabbedtext_miter_brushorg")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = make_arial_font(16);
        DWORD d0 = 99, d1 = 0, d2 = 0;
        int ts = 100;
        float m = -1.0f, oldm = -1.0f;
        int o05 = 0, o1 = 0, on = 0, gn = 0, g0ok = 0, s1ok = 0, g2ok = 0;
        DWORD e05 = S125_SENTINEL, en = S125_SENTINEL, egn = S125_SENTINEL;
        POINT bp = { 99, 99 };
        char s1[16], s2[16], s3[16];

        if (dc && hf) {
            HGDIOBJ old = SelectObject(dc, hf);
            d0 = GetTabbedTextExtentW(dc, L"", 0, 0, NULL);
            d1 = GetTabbedTextExtentW(dc, L"a\tb", 3, 0, NULL);
            d2 = GetTabbedTextExtentW(dc, L"a\tb", 3, 1, &ts);

            GetMiterLimit(dc, &m);
            SetLastError(S125_SENTINEL); o05 = SetMiterLimit(dc, 0.5f, &oldm) ? 1 : 0; e05 = GetLastError();
            o1 = SetMiterLimit(dc, 1.0f, &oldm) ? 1 : 0;
            SetLastError(S125_SENTINEL); on = SetMiterLimit(NULL, 2.0f, &oldm) ? 1 : 0; en = GetLastError();
            SetLastError(S125_SENTINEL); gn = GetMiterLimit(dc, NULL) ? 1 : 0; egn = GetLastError();

            GetBrushOrgEx(dc, &bp); g0ok = (bp.x == 0 && bp.y == 0);
            bp.x = 99; bp.y = 99;
            s1ok = (SetBrushOrgEx(dc, 7, 13, &bp) && bp.x == 0 && bp.y == 0);
            GetBrushOrgEx(dc, &bp); g2ok = (bp.x == 7 && bp.y == 13);

            SelectObject(dc, old);
        }
        if (hf) DeleteObject(hf);
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("tab=%d/%d/%d ml=%d,%d/%s,%d/%d,%d/%s,%d/%s bo=%d/%d/%d",
            d0 == 0, LOWORD(d1) > 0, LOWORD(d2) > LOWORD(d1),
            m == 10.0f, o05, fmt_err(e05, s1), o1, oldm == 10.0f,
            on, fmt_err(en, s2), gn, fmt_err(egn, s3), g0ok, s1ok, g2ok);
    }

    if (CASE("S125-WO-77.shlwapi_str_helpers")) {
        typedef int   (WINAPI *fn_spn)(PCWSTR, PCWSTR);
        typedef PCWSTR(WINAPI *fn_pbrk)(PCWSTR, PCWSTR);
        typedef BOOL  (WINAPI *fn_trim)(PWSTR, PCWSTR);
        typedef PWSTR (WINAPI *fn_catb)(PWSTR, PCWSTR, int);
        typedef PWSTR (WINAPI *fn_cpynx)(PWSTR, PCWSTR, int);
        typedef int   (WINAPI *fn_ti)(PWSTR, UINT, DWORD, int);
        fn_spn   spn   = hshl ? (fn_spn)GET(hshl, "StrSpnW") : NULL;
        fn_spn   cspni = hshl ? (fn_spn)GET(hshl, "StrCSpnIW") : NULL;
        fn_pbrk  pbrk  = hshl ? (fn_pbrk)GET(hshl, "StrPBrkW") : NULL;
        fn_trim  trim  = hshl ? (fn_trim)GET(hshl, "StrTrimW") : NULL;
        fn_catb  catb  = hshl ? (fn_catb)GET(hshl, "StrCatBuffW") : NULL;
        fn_cpynx cpynx = hshl ? (fn_cpynx)GET(hshl, "StrCpyNXW") : NULL;
        fn_ti    ti    = hshl ? (fn_ti)GET(hshl, "StrFromTimeIntervalW") : NULL;
        WCHAR b[32];
        int s1 = -1, sn = -1, ci = -1, pb = 0, pbn = 0, tr1 = -1, tr2 = -1, trn = -1, nx_off = -1, ti1 = 0, ti0 = -1;
        char sb1[16] = "-", sbc[16] = "-", sb0[16] = "-", sbn[16] = "-";

        if (spn && cspni && pbrk && trim && catb && cpynx && ti) {
            const WCHAR *p;
            WCHAR *pe;
            s1 = spn(L"aaab", L"a");
            sn = spn(NULL, L"a");
            ci = cspni(L"abCd", L"c");
            p = pbrk(L"hello", L"lo"); pb = (p && wcscmp(p, L"llo") == 0);
            pbn = (pbrk(NULL, L"a") == NULL);

            wcscpy(b, L"  hi  "); tr1 = trim(b, L" ") ? 1 : 0; w_to_ascii(b, sb1, 16);
            tr2 = trim(b, L" ") ? 1 : 0;
            trn = trim(NULL, L" ") ? 1 : 0;

            wcscpy(b, L"ab"); catb(b, L"cdef", 5); w_to_ascii(b, sbc, 16);
            catb(b, L"z", 0); w_to_ascii(b, sb0, 16);

            memset(b, 0, sizeof b); pe = cpynx(b, L"hello", 4);
            w_to_ascii(b, sbn, 16); nx_off = pe ? (int)(pe - b) : -1;

            ti1 = (ti(b, 16, 65000u, 3) > 0);
            ti0 = ti(b, 0, 1000u, 3);
        }
        g_ret = 1; g_err = 0;
        ROW("spn=%d/%d/%d/%d/%d tr=%d/%s/%d/%d cat=%s/%s nx=%s/%d ti=%d/%d",
            s1, sn, ci, pb, pbn, tr1, sb1, tr2, trn, sbc, sb0, sbn, nx_off, ti1, ti0);
    }

    if (CASE("S125-WO-78.charnext_prev_upper_ischar")) {
        WCHAR s[] = L"ab";
        WCHAR u[6] = { L'a', L'B', 0, L'c', L'D', 0 };
        int n1 = (CharNextW(s) == s + 1);
        int n2 = (CharNextW(s + 2) == s + 2);
        int nn = (CharNextW(NULL) == NULL);
        int p0 = (CharPrevW(s, s) == s);
        int p1 = (CharPrevW(s, s + 2) == s + 1);
        int pn = (CharPrevW(NULL, NULL) == NULL);
        DWORD r1 = CharUpperBuffW(u, 5);
        int c0 = (int)u[0], c3 = (int)u[3];
        DWORD r0 = CharLowerBuffW(u, 0);
        DWORD rn0 = CharUpperBuffW(NULL, 0);
        int a1 = IsCharAlphaW(L'A') ? 1 : 0;
        int a2 = IsCharAlphaW(L'5') ? 1 : 0;
        int a3 = IsCharAlphaW(L'_') ? 1 : 0;
        int a4 = IsCharAlphaW(0x00E9u) ? 1 : 0;
        int a5 = IsCharAlphaW(0x03A9u) ? 1 : 0;
        int an1 = IsCharAlphaNumericW(L'5') ? 1 : 0;
        int an2 = IsCharAlphaNumericW(L'_') ? 1 : 0;
        int u1 = IsCharUpperW(0x03A9u) ? 1 : 0;
        int l1 = IsCharLowerW(0x00E9u) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("cn=%d/%d/%d cp=%d/%d/%d ub=%lu/%d/%d/%lu/%lu ic=%d/%d/%d/%d/%d,%d/%d,%d/%d",
            n1, n2, nn, p0, p1, pn, (unsigned long)r1, c0, c3, (unsigned long)r0, (unsigned long)rn0,
            a1, a2, a3, a4, a5, an1, an2, u1, l1);
    }

    if (CASE("S125-WO-79.lpiex_procfeature")) {
        typedef BOOL (WINAPI *fn_lpi)(int, void *, PDWORD);
        fn_lpi lpi = g_k32 ? (fn_lpi)GET(g_k32, "GetLogicalProcessorInformationEx") : NULL;
        int c0o0 = 0, c0o1 = 0, rel0 = 0, g4o0 = 0, g4o1 = 0, rel4 = 0, allo0 = 0, allgt0 = 0, ob = 0, on = 0;
        DWORD ec0 = S125_SENTINEL, eb = S125_SENTINEL, en = S125_SENTINEL, blen = 77;
        char sc0[16], sb[16], sn[16];

        if (lpi) {
            DWORD len = 0;
            BYTE *buf = NULL;
            SetLastError(S125_SENTINEL); c0o0 = lpi(0, NULL, &len) ? 1 : 0; ec0 = GetLastError();
            if (len > 0) {
                buf = (BYTE *)calloc(1, len);
                if (buf) {
                    c0o1 = lpi(0, buf, &len) ? 1 : 0;
                    if (c0o1 && len >= 8) {
                        DWORD rel = 0, sz = 0;
                        memcpy(&rel, buf, 4); memcpy(&sz, buf + 4, 4);
                        rel0 = (rel == 0 && sz >= 40);
                    }
                    free(buf);
                }
            }
            len = 0; g4o0 = lpi(4, NULL, &len) ? 1 : 0;
            if (len > 0) {
                buf = (BYTE *)calloc(1, len);
                if (buf) {
                    g4o1 = lpi(4, buf, &len) ? 1 : 0;
                    if (g4o1 && len >= 8) {
                        DWORD rel = 0;
                        memcpy(&rel, buf, 4);
                        rel4 = (rel == 4);
                    }
                    free(buf);
                }
            }
            len = 0; allo0 = lpi(0xFFFF, NULL, &len) ? 1 : 0; allgt0 = (len > 0);
            blen = 77; SetLastError(S125_SENTINEL); ob = lpi(99, NULL, &blen) ? 1 : 0; eb = GetLastError();
            SetLastError(S125_SENTINEL); on = lpi(0, NULL, NULL) ? 1 : 0; en = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("c0=%d/%s,%d/%d g4=%d/%d/%d all=%d/%d bad=%d/%s/%lu nl=%d/%s pf=%d,%d,%d,%d",
            c0o0, fmt_err(ec0, sc0), c0o1, rel0, g4o0, g4o1, rel4, allo0, allgt0,
            ob, fmt_err(eb, sb), (unsigned long)blen, on, fmt_err(en, sn),
            IsProcessorFeaturePresent(2) ? 1 : 0,
            IsProcessorFeaturePresent(10) ? 1 : 0,
            IsProcessorFeaturePresent(12) ? 1 : 0,
            IsProcessorFeaturePresent(999) ? 1 : 0);
    }

    if (CASE("S125-WO-80.kbdtype_syscolor_metrics")) {
        int k0 = GetKeyboardType(0), k1 = GetKeyboardType(1), k2 = GetKeyboardType(2);
        int k3 = GetKeyboardType(3), km1 = GetKeyboardType(-1);
        DWORD cn, c31, c25, es, em;
        int cx, cy, cm, cb, i1, i2;
        char ss[16], sm[16];

        SetLastError(S125_SENTINEL);
        cn = GetSysColor(-1); c31 = GetSysColor(31); c25 = GetSysColor(25);
        es = GetLastError();

        SetLastError(S125_SENTINEL);
        cx = GetSystemMetrics(SM_CXSCREEN) > 0;
        cy = GetSystemMetrics(SM_CYSCREEN) > 0;
        cm = GetSystemMetrics(SM_CMONITORS) >= 1;
        cb = GetSystemMetrics(SM_CLEANBOOT);
        i1 = GetSystemMetrics(-1);
        i2 = GetSystemMetrics(9999);
        em = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("kt=%d/%d/%d/%d/%d sc=%lu/%lu/%lu/%s sm=%d/%d/%d/%d/%d/%d/%s",
            k0, k1, k2, k3, km1,
            (unsigned long)cn, (unsigned long)c31, (unsigned long)c25, fmt_err(es, ss),
            cx, cy, cm, cb, i1, i2, fmt_err(em, sm));
    }
}

static const Group groups[] = {
    { "rp_sec_sys",      grp_rp_sec_sys,      0, 0, 15000 },
    { "rp_path_reg_cab", grp_rp_path_reg_cab, 0, 0, 15000 },
    { "wo_seh_rtl",      grp_wo_seh_rtl,      0, 0, 15000 },
    { "wo_res_sys",      grp_wo_res_sys,      0, 0, 15000 },
    { "wo_pathcch",      grp_wo_pathcch,      0, 0, 15000 },
    { "wo_vol_file",     grp_wo_vol_file,     0, 0, 15000 },
    { "wo_env_con_tmr",  grp_wo_env_con_tmr,  0, 0, 15000 },
    { "wo_cab_sql_scr",  grp_wo_cab_sql_scr,  0, 0, 15000 },
    { "wo_crypt_rng",    grp_wo_crypt_rng,    0, 0, 15000 },
    { "wo_gdi_u32a",     grp_wo_gdi_u32a,     0, 0, 15000 },
    { "wo_gdi_u32b",     grp_wo_gdi_u32b,     0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    (void)INFO;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s125");
}
