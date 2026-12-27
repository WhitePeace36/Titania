/*
 * sweep126_oracle.c - Sweep 126 Windows 11 26100 Re-Probes & Real-OSS / Leniency Oracle (79 probes)
 *
 *   S126-RP-01..11: Mandatory Sweep 125 follow-up re-probes (mounted =V:/=C:/=Q: diag, 9 crash-free
 *                   re-probes, and Shlwapi StrCpyNXW ordinal #400).
 *   S126-WO-01..68: 68 brand-new real-OSS & weird/lenient Win11 26100 probes across 8 domains,
 *                   zero duplicates of Sweeps 120-125.
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <limits.h>
#include <ole2.h>
#include <oleauto.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

#define S126_SENTINEL 0x13572468u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S126_SENTINEL || e == SEED) { strcpy(buf, "kept"); return buf; }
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
        wc.lpszClassName = L"S126HiddenWndClass";
        RegisterClassW(&wc);
        reg_done = 1;
    }
    return CreateWindowExW(0, L"S126HiddenWndClass", L"S126", style, x, y, w, h,
                           parent, NULL, GetModuleHandleW(NULL), NULL);
}

static void free_ei(EXCEPINFO *ei)
{
    if (!ei) return;
    if (ei->bstrSource) SysFreeString(ei->bstrSource);
    if (ei->bstrDescription) SysFreeString(ei->bstrDescription);
    if (ei->bstrHelpFile) SysFreeString(ei->bstrHelpFile);
    memset(ei, 0, sizeof *ei);
}

/* Valid self-signed DER X.509 cert (CN=S125TestCert, valid 2026-12-27..2036-12-24) */
static const BYTE g_s126_der_cert[493] = {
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

/* ============================================================================
 * PART A: Mandatory Sweep 125 Follow-Up Re-Probes (S126-RP-01..11)
 * ============================================================================ */

typedef struct {
    UINT min_bundle;
    UINT found_id;
    int found_len;
    WCHAR found_str[64];
} S126_STR_FIND;

static BOOL CALLBACK s126_find_str_bundle(HMODULE hm, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    S126_STR_FIND *ctx = (S126_STR_FIND *)(uintptr_t)lp;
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

typedef struct {
    ULONG cbSize;
    COORD dwSize;
    COORD dwCursorPosition;
    WORD  wAttributes;
    SMALL_RECT srWindow;
    COORD dwMaximumWindowSize;
    WORD  wPopupAttributes;
    BOOL  bFullscreenSupported;
    COLORREF ColorTable[16];
} S126_CSBIEX;

static void norm_drv(char *s, char drv, char canon)
{
    if (s[0] == drv || s[0] == (char)(drv + 32)) s[0] = canon;
}

static void grp_rp_s125_a(int arg)
{
    HMODULE hu = GetModuleHandleW(L"user32.dll");
    S126_STR_FIND sf;
    (void)arg;

    memset(&sf, 0, sizeof sf);
    sf.min_bundle = 0xFFFFFFFFu;
    if (hu) EnumResourceNamesW(hu, MAKEINTRESOURCEW(6), s126_find_str_bundle, (LONG_PTR)(uintptr_t)&sf);

    /* S126-RP-01: Mounted =V: / =C: vs unmounted =Q: GetFullPathNameW diagnostic (S125-OPEN-3) */
    if (CASE("S126-RP-01.fullpath_drive_env_mounted")) {
        DWORD mask = GetLogicalDrives();
        WCHAR drv_v = 0, drv_q = 0, ch;
        WCHAR old_cwd[MAX_PATH], old_eqc[MAX_PATH], sub_dir[MAX_PATH];
        WCHAR dev_v[4] = { 0, L':', 0, 0 };
        WCHAR eq_v[4] = { L'=', 0, L':', 0 };
        WCHAR eq_q[4] = { L'=', 0, L':', 0 };
        WCHAR val[64], inp[64], out[MAX_PATH];
        char bv_ex[96] = "-", bv_ex2[96] = "-", bv_no[96] = "-", bv_tr[96] = "-", bv_del[96] = "-";
        char bq_ex[96] = "-", bc_ex[96] = "-", bc_no[96] = "-";
        int ddd_ok = 0, chdir_ok = 0;

        for (ch = L'V'; ch >= L'M'; ch--) {
            if (!(mask & (1u << (ch - L'A')))) {
                if (!drv_v) drv_v = ch;
                else if (!drv_q) { drv_q = ch; break; }
            }
        }
        if (!drv_v) drv_v = L'V';
        if (!drv_q) drv_q = L'Q';
        dev_v[0] = drv_v; eq_v[1] = drv_v; eq_q[1] = drv_q;

        GetCurrentDirectoryW(MAX_PATH, old_cwd);
        old_eqc[0] = 0;
        GetEnvironmentVariableW(L"=C:", old_eqc, MAX_PATH);

        path_in(sub_dir, L"s126sub");
        CreateDirectoryW(sub_dir, NULL);

        ddd_ok = DefineDosDeviceW(0, dev_v, g_dir) ? 1 : 0;

        /* 1. Mounted drive V: (different from CWD on C:) with existing dir V:\s126sub */
        _snwprintf(val, 64, L"%lc:\\s126sub", drv_v);
        SetEnvironmentVariableW(eq_v, val);
        _snwprintf(inp, 64, L"%lc:file.txt", drv_v);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bv_ex, (int)sizeof bv_ex); norm_drv(bv_ex, (char)drv_v, 'V');

        _snwprintf(inp, 64, L"%lc:sub2\\f.txt", drv_v);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bv_ex2, (int)sizeof bv_ex2); norm_drv(bv_ex2, (char)drv_v, 'V');

        /* 2. Mounted drive V: with NON-EXISTING dir V:\nosub */
        _snwprintf(val, 64, L"%lc:\\nosub", drv_v);
        SetEnvironmentVariableW(eq_v, val);
        _snwprintf(inp, 64, L"%lc:file.txt", drv_v);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bv_no, (int)sizeof bv_no); norm_drv(bv_no, (char)drv_v, 'V');

        /* 3. Mounted drive V: with trailing slash V:\s126sub\ */
        _snwprintf(val, 64, L"%lc:\\s126sub\\", drv_v);
        SetEnvironmentVariableW(eq_v, val);
        _snwprintf(inp, 64, L"%lc:file.txt", drv_v);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bv_tr, (int)sizeof bv_tr); norm_drv(bv_tr, (char)drv_v, 'V');

        /* 4. Mounted drive V: with =V: unset */
        SetEnvironmentVariableW(eq_v, NULL);
        _snwprintf(inp, 64, L"%lc:file.txt", drv_v);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bv_del, (int)sizeof bv_del); norm_drv(bv_del, (char)drv_v, 'V');

        /* 5. Unmounted drive Q: with =Q:=Q:\sub */
        _snwprintf(val, 64, L"%lc:\\sub", drv_q);
        SetEnvironmentVariableW(eq_q, val);
        _snwprintf(inp, 64, L"%lc:file.txt", drv_q);
        out[0] = 0; GetFullPathNameW(inp, MAX_PATH, out, NULL);
        w_to_ascii(out, bq_ex, (int)sizeof bq_ex); norm_drv(bq_ex, (char)drv_q, 'Q');
        SetEnvironmentVariableW(eq_q, NULL);

        /* 6. Switch CWD onto V:\s126sub so C: is a non-CWD REAL mounted drive! */
        _snwprintf(val, 64, L"%lc:\\s126sub", drv_v);
        chdir_ok = SetCurrentDirectoryW(val) ? 1 : 0;
        if (chdir_ok) {
            SetEnvironmentVariableW(L"=C:", L"C:\\Windows");
            out[0] = 0; GetFullPathNameW(L"C:file.txt", MAX_PATH, out, NULL);
            w_to_ascii(out, bc_ex, (int)sizeof bc_ex);

            SetEnvironmentVariableW(L"=C:", L"C:\\NoSuchDir_S126");
            out[0] = 0; GetFullPathNameW(L"C:file.txt", MAX_PATH, out, NULL);
            w_to_ascii(out, bc_no, (int)sizeof bc_no);
        }

        SetCurrentDirectoryW(old_cwd);
        SetEnvironmentVariableW(L"=C:", old_eqc[0] ? old_eqc : NULL);
        if (ddd_ok) DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev_v, g_dir);

        g_ret = 1; g_err = 0;
        ROW("ddd=%d cd=%d vex=%s vex2=%s vno=%s vtr=%s vdel=%s qex=%s cex=%s cno=%s",
            ddd_ok, chdir_ok, bv_ex, bv_ex2, bv_no, bv_tr, bv_del, bq_ex, bc_ex, bc_no);
    }

    /* S126-RP-02: Crash-free LoadStringW matrix (no n=-1 /GS overflow or NULL buf AV) */
    if (CASE("S126-RP-02.loadstringw_clean")) {
        const WCHAR *ro = NULL;
        WCHAR b[8];
        int r0 = -9, r1 = -9, rt = -9, rm = -9, rm0 = -9, rh0 = -9;
        DWORD e0 = S126_SENTINEL, e1 = S126_SENTINEL, em = S126_SENTINEL, em0 = S126_SENTINEL, eh0 = S126_SENTINEL;
        int ro_match = 0, b1_0 = -1, b1_1 = -1, tr_c0 = 0, tr_nul = 0, mb0 = -1, rk = 0;
        char s0[16], s1[16], sm[16], sm0[16], sh0[16];

        if (hu && sf.found_len >= 2) {
            ro = NULL;
            SetLastError(S126_SENTINEL); r0 = LoadStringW(hu, sf.found_id, (LPWSTR)&ro, 0); e0 = GetLastError();
            if (ro && r0 == sf.found_len) ro_match = (wcsncmp(ro, sf.found_str, (size_t)sf.found_len) == 0);

            b[0] = L'X'; b[1] = L'Y'; b[2] = 0;
            SetLastError(S126_SENTINEL); r1 = LoadStringW(hu, sf.found_id, b, 1); e1 = GetLastError();
            b1_0 = (int)b[0]; b1_1 = (int)b[1];

            b[0] = L'X'; b[1] = L'Y'; b[2] = 0;
            rt = LoadStringW(hu, sf.found_id, b, 2);
            tr_c0 = (b[0] == sf.found_str[0]); tr_nul = (b[1] == 0);

            b[0] = L'Z'; b[1] = 0;
            SetLastError(S126_SENTINEL); rm = LoadStringW(hu, 65432u, b, 8); em = GetLastError();
            mb0 = (int)b[0];

            ro = (const WCHAR *)(uintptr_t)0x1234u;
            SetLastError(S126_SENTINEL); rm0 = LoadStringW(hu, 65432u, (LPWSTR)&ro, 0); em0 = GetLastError();
            rk = (ro == (const WCHAR *)(uintptr_t)0x1234u);

            b[0] = L'Q'; b[1] = 0;
            SetLastError(S126_SENTINEL); rh0 = LoadStringW(NULL, 65432u, b, 8); eh0 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("z0=%d/%d/%d/%s n1=%d/%d/%d/%s tr=%d/%d/%d miss=%d/%s/%d miss0=%d/%s/%d h0=%d/%s",
            r0 == sf.found_len, ro != NULL, ro_match, fmt_err(e0, s0),
            r1, b1_0, b1_1, fmt_err(e1, s1), rt, tr_c0, tr_nul,
            rm, fmt_err(em, sm), mb0, rm0, fmt_err(em0, sm0), rk, rh0, fmt_err(eh0, sh0));
    }

    /* S126-RP-03: Crash-free LoadStringA matrix (pins n=0 -1 vs 0!) */
    if (CASE("S126-RP-03.loadstringa_clean")) {
        char a[64];
        int ra = -9, r0 = -9, r1 = -9, r2 = -9, rm = -9, rm0 = -9;
        DWORD e0 = S126_SENTINEL, e1 = S126_SENTINEL, em = S126_SENTINEL, em0 = S126_SENTINEL;
        int a0_0 = -1, a1_0 = -1, a1_1 = -1, a2_nul = 0, am0 = -1;
        char s0[16], s1[16], sm[16], sm0[16];

        memset(a, 0, sizeof a);
        if (hu && sf.found_len >= 2) {
            ra = LoadStringA(hu, sf.found_id, a, 64);
            a[0] = 'X'; a[1] = 0;
            SetLastError(S126_SENTINEL); r0 = LoadStringA(hu, sf.found_id, a, 0); e0 = GetLastError();
            a0_0 = (unsigned char)a[0];

            a[0] = 'X'; a[1] = 'Y'; a[2] = 0;
            SetLastError(S126_SENTINEL); r1 = LoadStringA(hu, sf.found_id, a, 1); e1 = GetLastError();
            a1_0 = (unsigned char)a[0]; a1_1 = (unsigned char)a[1];

            a[0] = 'X'; a[1] = 'Y'; a[2] = 'Z'; a[3] = 0;
            r2 = LoadStringA(hu, sf.found_id, a, 2);
            a2_nul = (a[1] == 0);

            a[0] = 'Z'; a[1] = 0;
            SetLastError(S126_SENTINEL); rm = LoadStringA(hu, 65432u, a, 8); em = GetLastError();
            am0 = (unsigned char)a[0];

            a[0] = 'W'; a[1] = 0;
            SetLastError(S126_SENTINEL); rm0 = LoadStringA(hu, 65432u, a, 0); em0 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d n0=%d/%s/%d n1=%d/%d/%d/%s n2=%d/%d miss=%d/%s/%d miss0=%d/%s",
            ra > 0, r0, fmt_err(e0, s0), a0_0, r1, a1_0, a1_1, fmt_err(e1, s1),
            r2, a2_nul, rm, fmt_err(em, sm), am0, rm0, fmt_err(em0, sm0));
    }

    /* S126-RP-04: Crash-free Get/SetEnvironmentVariable & ExpandEnvironmentStrings bounds */
    if (CASE("S126-RP-04.envvar_expand_clean")) {
        WCHAR wb[64];
        char ab[64];
        DWORD gw0, gw1, gw5, gw6, ga0, ga1, ga5, ga6;
        int wc1, wc5, wm, ac1, ac5, am;
        int sv2, sv3, sv4;
        DWORD esv2, esv3, esv4;
        DWORD ex0, ex5, ex6, exa0, exa5, exa6;
        int exm = 0, exlit = 0, exam = 0;
        char s2[16], s3[16], s4[16];

        SetEnvironmentVariableW(L"S126_ENV_T", L"hello");
        gw0 = GetEnvironmentVariableW(L"S126_ENV_T", NULL, 0);
        wb[0] = L'X'; wb[1] = 0; gw1 = GetEnvironmentVariableW(L"S126_ENV_T", wb, 1); wc1 = (int)wb[0];
        wb[0] = L'X'; wb[1] = 0; gw5 = GetEnvironmentVariableW(L"S126_ENV_T", wb, 5); wc5 = (int)wb[0];
        memset(wb, 0, sizeof wb); gw6 = GetEnvironmentVariableW(L"S126_ENV_T", wb, 6); wm = (wcscmp(wb, L"hello") == 0);

        ga0 = GetEnvironmentVariableA("S126_ENV_T", NULL, 0);
        ab[0] = 'X'; ab[1] = 0; ga1 = GetEnvironmentVariableA("S126_ENV_T", ab, 1); ac1 = (unsigned char)ab[0];
        ab[0] = 'X'; ab[1] = 0; ga5 = GetEnvironmentVariableA("S126_ENV_T", ab, 5); ac5 = (unsigned char)ab[0];
        memset(ab, 0, sizeof ab); ga6 = GetEnvironmentVariableA("S126_ENV_T", ab, 6); am = (strcmp(ab, "hello") == 0);

        SetLastError(S126_SENTINEL); sv2 = SetEnvironmentVariableW(L"", L"1") ? 1 : 0; esv2 = GetLastError();
        SetLastError(S126_SENTINEL); sv3 = SetEnvironmentVariableW(L"A=B", L"1") ? 1 : 0; esv3 = GetLastError();
        SetLastError(S126_SENTINEL); sv4 = SetEnvironmentVariableW(L"S126_NO_SUCH_VAR", NULL) ? 1 : 0; esv4 = GetLastError();

        ex0 = ExpandEnvironmentStringsW(L"%S126_ENV_T%", NULL, 0);
        ex5 = ExpandEnvironmentStringsW(L"%S126_ENV_T%", wb, 5);
        memset(wb, 0, sizeof wb); ex6 = ExpandEnvironmentStringsW(L"%S126_ENV_T%", wb, 6); exm = (wcscmp(wb, L"hello") == 0);
        memset(wb, 0, sizeof wb); ExpandEnvironmentStringsW(L"%NO_SUCH_S126% %% %S126_ENV_T%", wb, 64);
        exlit = (wcscmp(wb, L"%NO_SUCH_S126% %% hello") == 0);

        exa0 = ExpandEnvironmentStringsA("%S126_ENV_T%", NULL, 0);
        exa5 = ExpandEnvironmentStringsA("%S126_ENV_T%", ab, 5);
        memset(ab, 0, sizeof ab); exa6 = ExpandEnvironmentStringsA("%S126_ENV_T%", ab, 6); exam = (strcmp(ab, "hello") == 0);

        SetEnvironmentVariableW(L"S126_ENV_T", NULL);
        g_ret = 1; g_err = 0;
        ROW("gw=%lu,%lu/%d,%lu/%d,%lu/%d ga=%lu,%lu/%d,%lu/%d,%lu/%d sv=%d/%s,%d/%s,%d/%s exw=%lu/%lu/%lu/%d/%d exa=%lu/%lu/%lu/%d",
            (unsigned long)gw0, (unsigned long)gw1, wc1, (unsigned long)gw5, wc5, (unsigned long)gw6, wm,
            (unsigned long)ga0, (unsigned long)ga1, ac1, (unsigned long)ga5, ac5, (unsigned long)ga6, am,
            sv2, fmt_err(esv2, s2), sv3, fmt_err(esv3, s3), sv4, fmt_err(esv4, s4),
            (unsigned long)ex0, (unsigned long)ex5, (unsigned long)ex6, exm, exlit,
            (unsigned long)exa0, (unsigned long)exa5, (unsigned long)exa6, exam);
    }

    /* S126-RP-05: Crash-free CreateConsoleScreenBuffer (skip CONSOLE_GRAPHICS_BUFFER NULL) */
    if (CASE("S126-RP-05.console_screenbuf_clean")) {
        typedef BOOL (WINAPI *fn_csbiex)(HANDLE, S126_CSBIEX *);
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
            HANDLE hga, hbad, hsh;
            DWORD ega, ebad, esh, eex0 = S126_SENTINEL;
            int oex0 = 0, oex1 = 0, sz_ok = 0, rw_ok = 0, rw_m = 0;
            S126_CSBIEX ex;
            COORD c0 = { 0, 0 }, c1 = { 1, 0 };
            DWORD nw = 0, nw2 = 0, nr = 0;
            WCHAR rbuf[8] = { 0 };
            char sga[16], sbad[16], ssh[16], sex0[16];

            SetLastError(S126_SENTINEL); hga = CreateConsoleScreenBuffer(GENERIC_ALL, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL); ega = GetLastError();
            if (hga != INVALID_HANDLE_VALUE) CloseHandle(hga);
            SetLastError(S126_SENTINEL); hbad = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, 99, NULL); ebad = GetLastError();
            if (hbad != INVALID_HANDLE_VALUE) CloseHandle(hbad);
            SetLastError(S126_SENTINEL); hsh = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 4, NULL, 1, NULL); esh = GetLastError();
            if (hsh != INVALID_HANDLE_VALUE) CloseHandle(hsh);

            if (gex) {
                memset(&ex, 0, sizeof ex);
                SetLastError(S126_SENTINEL); oex0 = gex(h, &ex) ? 1 : 0; eex0 = GetLastError();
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
            ROW("nocon=0 ga=%d/%s badf=%d/%s sh=%d/%s ex=%d/%s,%d/%d rw=%d/%d",
                hga != INVALID_HANDLE_VALUE, fmt_err(ega, sga),
                hbad != INVALID_HANDLE_VALUE, fmt_err(ebad, sbad),
                hsh != INVALID_HANDLE_VALUE, fmt_err(esh, ssh),
                oex0, fmt_err(eex0, sex0), oex1, sz_ok, rw_ok, rw_m);
        }
    }
}

/* ---- Group 2: S126-RP-06..11 ---- */
typedef struct {
    void **lpVtbl;
    int err_cnt;
} S126_ScriptSite;

static const GUID S126_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID S126_IID_IActiveScript = { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID S126_IID_IActiveScriptSite = { 0xDB01A1E3u, 0xA42Bu, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID S126_IID_IActiveScriptParse = { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID S126_IID_IActiveScriptParse = { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static HRESULT STDMETHODCALLTYPE s126_site_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &S126_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &S126_IID_IActiveScriptSite, sizeof(GUID)) == 0) {
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE s126_site_addref(void *self) { (void)self; return 1; }
static ULONG STDMETHODCALLTYPE s126_site_release(void *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE s126_site_get_lcid(void *self, LCID *plcid) { (void)self; if (plcid) *plcid = 0x0409u; return S_OK; }
static HRESULT STDMETHODCALLTYPE s126_site_get_item(void *self, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE s126_site_get_docver(void *self, BSTR *v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE s126_site_on_term(void *self, const VARIANT *r, const EXCEPINFO *e) { (void)self; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE s126_site_on_state(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE s126_site_on_err(void *self, void *err)
{ S126_ScriptSite *s = (S126_ScriptSite *)self; (void)err; s->err_cnt++; return S_OK; }
static HRESULT STDMETHODCALLTYPE s126_site_on_enter(void *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE s126_site_on_leave(void *self) { (void)self; return S_OK; }

static void *g_s126_site_vtbl[11] = {
    (void *)s126_site_qi, (void *)s126_site_addref, (void *)s126_site_release,
    (void *)s126_site_get_lcid, (void *)s126_site_get_item, (void *)s126_site_get_docver,
    (void *)s126_site_on_term, (void *)s126_site_on_state, (void *)s126_site_on_err,
    (void *)s126_site_on_enter, (void *)s126_site_on_leave
};

static void s126_probe_activescript(const GUID *clsid, char out[160])
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_site)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_state)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_close)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_add_item)(void *, LPCOLESTR, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_init_new)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
    void *eng = NULL, *prs = NULL;
    S126_ScriptSite site;
    HRESULT hc = E_FAIL, hqi = E_FAIL, hss = E_FAIL, hin = E_FAIL, hst = E_FAIL;
    HRESULT h1 = E_FAIL, hn = E_FAIL, hs = E_FAIL, hcl = E_FAIL;
    DWORD x1 = 0, xn = 0, xs = 0, xcl = 0;
    int vt1 = -1, eq1 = 0;

    site.lpVtbl = g_s126_site_vtbl;
    site.err_cnt = 0;

    g_exc = 0;
    TRY hc = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &S126_IID_IActiveScript, &eng); CATCH
    if (g_exc) { snprintf(out, 160, "cc_exc=%08lX", (unsigned long)g_exc); return; }
    if (FAILED(hc) || !eng) { snprintf(out, 160, "cc=%08lX", (unsigned long)hc); return; }

    g_exc = 0;
    TRY hqi = com_qi(eng, &S126_IID_IActiveScriptParse, &prs); CATCH
    if (!g_exc && SUCCEEDED(hqi) && prs) {
        VARIANT res;
        EXCEPINFO ei;
        g_exc = 0; TRY hss = ((fn_set_site)vtbl_of(eng)[3])(eng, &site); CATCH
        g_exc = 0; TRY hin = ((fn_init_new)vtbl_of(prs)[3])(prs); CATCH
        g_exc = 0; TRY hst = ((fn_set_state)vtbl_of(eng)[5])(eng, 1u /* SCRIPTSTATE_STARTED */); CATCH

        VariantInit(&res); memset(&ei, 0, sizeof ei);
        g_exc = 0;
        TRY h1 = ((fn_parse)vtbl_of(prs)[5])(prs, L"2 + 3 * 4", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei); CATCH
        x1 = g_exc;
        if (!x1) {
            vt1 = (int)res.vt;
            if (res.vt == VT_I4) eq1 = (res.lVal == 14);
            else if (res.vt == VT_I2) eq1 = (res.iVal == 14);
            else if (res.vt == VT_R8) eq1 = (res.dblVal == 14.0);
        }
        VariantClear(&res); free_ei(&ei);

        g_exc = 0;
        TRY hn = ((fn_add_item)vtbl_of(eng)[8])(eng, L"", 2u); CATCH
        xn = g_exc;

        VariantInit(&res); memset(&ei, 0, sizeof ei);
        g_exc = 0;
        TRY hs = ((fn_parse)vtbl_of(prs)[5])(prs, L"(((bad", NULL, NULL, NULL, 0, 0, 0, &res, &ei); CATCH
        xs = g_exc;
        VariantClear(&res); free_ei(&ei);

        g_exc = 0; TRY ((fn_close)vtbl_of(eng)[7])(eng); CATCH
        g_exc = 0; TRY hcl = ((fn_add_item)vtbl_of(eng)[8])(eng, L"x", 2u); CATCH
        xcl = g_exc;
        g_exc = 0; TRY com_rel(prs); CATCH
    }
    g_exc = 0; TRY com_rel(eng); CATCH
    g_exc = 0;
    snprintf(out, 160, "init=%08lX/%08lX/%08lX p1=%08lX/%08lX/%d/%d an=%08lX/%08lX bad=%08lX/%08lX/%d cl=%08lX/%08lX",
             (unsigned long)hss, (unsigned long)hin, (unsigned long)hst,
             (unsigned long)h1, (unsigned long)x1, vt1, eq1,
             (unsigned long)hn, (unsigned long)xn,
             (unsigned long)hs, (unsigned long)xs, site.err_cnt > 0,
             (unsigned long)hcl, (unsigned long)xcl);
}

static void grp_rp_s125_b(int arg)
{
    HMODULE hcr = LoadLibraryW(L"crypt32.dll");
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
    (void)arg;

    /* S126-RP-06: Crash-free JScript/VBScript IActiveScript (TRY-isolated per call) */
    if (CASE("S126-RP-06.activescript_js_vbs_clean")) {
        static const GUID clsid_js  = { 0xF414C260u, 0x6AC0u, 0x11CFu, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
        static const GUID clsid_vbs = { 0xB54F3741u, 0x5B07u, 0x11CFu, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
        char js_buf[160], vbs_buf[160];

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        s126_probe_activescript(&clsid_js, js_buf);
        s126_probe_activescript(&clsid_vbs, vbs_buf);
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("js=[%s] vbs=[%s]", js_buf, vbs_buf);
    }

    /* S126-RP-07: Crash-free CertDuplicateStore + CertCloseStore(CHECK_FLAG) (no ds(NULL) AV) */
    if (CASE("S126-RP-07.certstore_dup_checkflag_clean")) {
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
        int c0 = 0, o1 = 0, o2 = 0, ok1 = 0, found = 0, ok2 = 0;
        DWORD ec0 = S126_SENTINEL, e2 = S126_SENTINEL, ec1 = S126_SENTINEL, ec2 = S126_SENTINEL;
        char sc0[16], sc1[16], sc2[16];

        if (os && ds && cs && add && en && fr) {
            void *h1 = os((const char *)(ULONG_PTR)2, 0, 0, 0, NULL);
            void *h2 = h1 ? ds(h1) : NULL;
            const void *ctx = NULL;
            SetLastError(S126_SENTINEL); c0 = cs(NULL, 0) ? 1 : 0; ec0 = GetLastError();
            if (h1 && h2) {
                o1 = add(h1, 1u, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert, 1u, &ctx) ? 1 : 0;
                if (ctx) { fr(ctx); ctx = NULL; }
                SetLastError(S126_SENTINEL);
                o2 = add(h1, 1u, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert, 1u, NULL) ? 1 : 0;
                e2 = GetLastError();

                SetLastError(S126_SENTINEL);
                ok1 = cs(h1, 2u /* CERT_CLOSE_STORE_CHECK_FLAG */) ? 1 : 0;
                ec1 = GetLastError();

                ctx = en(h2, NULL);
                found = (ctx != NULL);
                if (ctx) fr(ctx);

                SetLastError(S126_SENTINEL);
                ok2 = cs(h2, 2u) ? 1 : 0;
                ec2 = GetLastError();
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cl0=%d/%s add=%d,%d/%08lX cl1=%d/%s still=%d cl2=%d/%s",
            c0, fmt_err(ec0, sc0), o1, o2, (unsigned long)e2,
            ok1, fmt_err(ec1, sc1), found, ok2, fmt_err(ec2, sc2));
    }

    /* S126-RP-08: Crash-free CertGetNameStringW/A short-buffer parity (no NULL cert AV) */
    if (CASE("S126-RP-08.certgetnamestring_clean")) {
        typedef const void *(WINAPI *fn_cc)(DWORD, const BYTE *, DWORD);
        typedef BOOL  (WINAPI *fn_fr)(const void *);
        typedef DWORD (WINAPI *fn_gnw)(const void *, DWORD, DWORD, void *, WCHAR *, DWORD);
        typedef DWORD (WINAPI *fn_gna)(const void *, DWORD, DWORD, void *, char *, DWORD);
        fn_cc  cc  = hcr ? (fn_cc)GET(hcr, "CertCreateCertificateContext") : NULL;
        fn_fr  fr  = hcr ? (fn_fr)GET(hcr, "CertFreeCertificateContext") : NULL;
        fn_gnw gnw = hcr ? (fn_gnw)GET(hcr, "CertGetNameStringW") : NULL;
        fn_gna gna = hcr ? (fn_gna)GET(hcr, "CertGetNameStringA") : NULL;
        DWORD nw = 0, na = 0, rw5 = 0, rw1 = 0, ra5 = 0, ra1 = 0, rwf = 0, raf = 0, rdns = 0, rattr = 0;
        char sw5[16] = "-", sa5[16] = "-", swf[16] = "-", saf[16] = "-";
        int w1_0 = -1, a1_0 = -1;

        if (cc && fr && gnw && gna) {
            const void *c = cc(1u, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert);
            WCHAR wb[16];
            char ab[16];
            if (c) {
                nw = gnw(c, 4u, 0, NULL, NULL, 0);
                na = gna(c, 4u, 0, NULL, NULL, 0);

                memset(wb, 0, sizeof wb); wb[0] = L'X';
                rw5 = gnw(c, 4u, 0, NULL, wb, 5);
                w_to_ascii(wb, sw5, (int)sizeof sw5);

                memset(wb, 0, sizeof wb); wb[0] = L'X';
                rw1 = gnw(c, 4u, 0, NULL, wb, 1);
                w1_0 = (int)wb[0];

                memset(ab, 0, sizeof ab); ab[0] = 'X';
                ra5 = gna(c, 4u, 0, NULL, ab, 5);
                a_sanitize(ab, sa5, (int)sizeof sa5);

                memset(ab, 0, sizeof ab); ab[0] = 'X';
                ra1 = gna(c, 4u, 0, NULL, ab, 1);
                a1_0 = (unsigned char)ab[0];

                memset(wb, 0, sizeof wb); rwf = gnw(c, 4u, 0, NULL, wb, 16); w_to_ascii(wb, swf, 16);
                memset(ab, 0, sizeof ab); raf = gna(c, 4u, 0, NULL, ab, 16); a_sanitize(ab, saf, 16);
                rdns = gnw(c, 6u, 0, NULL, wb, 16);
                rattr = gnw(c, 3u, 0, NULL, wb, 16);
                fr(c);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("q=%lu/%lu w5=%lu/%s w1=%lu/%d a5=%lu/%s a1=%lu/%d full=%lu/%s,%lu/%s dns=%lu attr=%lu",
            (unsigned long)nw, (unsigned long)na,
            (unsigned long)rw5, sw5, (unsigned long)rw1, w1_0,
            (unsigned long)ra5, sa5, (unsigned long)ra1, a1_0,
            (unsigned long)rwf, swf, (unsigned long)raf, saf,
            (unsigned long)rdns, (unsigned long)rattr);
    }

    /* S126-RP-09: Crash-free MapWindowPoints (no NULL, 1 AV) */
    if (CASE("S126-RP-09.mapwindowpoints_clean")) {
        HWND hw = make_hidden_wnd(NULL, 100, 120, 200, 200);
        HWND hc = hw ? make_hidden_wnd(hw, 15, 25, 50, 50) : NULL;
        int r1 = 0, rn = 0, rd = 0, rp = 0, rs = 0, rr = 0, rbh = 0;
        DWORD e1 = S126_SENTINEL, ebh = S126_SENTINEL;
        POINT p = { 1, 2 };
        RECT rc = { 2, 3, 12, 13 };
        char s1[16], sbh[16];

        if (hw && hc) {
            SetLastError(S126_SENTINEL); r1 = MapWindowPoints(hc, hw, NULL, 0); e1 = GetLastError();
            rn = MapWindowPoints(hc, NULL, NULL, 0);
            rd = MapWindowPoints(hc, GetDesktopWindow(), NULL, 0);
            rp = MapWindowPoints(hc, hw, &p, 1);
            rr = MapWindowPoints(hc, hw, (LPPOINT)&rc, 2);
            rs = MapWindowPoints(hc, hc, &p, 1);
            SetLastError(S126_SENTINEL); rbh = MapWindowPoints((HWND)(ULONG_PTR)0x12345u, hw, &p, 1); ebh = GetLastError();
        }
        if (hc) DestroyWindow(hc);
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("c0=%08lX/%s dsk=%d p1=%d/%ld,%ld rc=%d/%ld,%ld,%ld,%ld self=%d badh=%d/%s",
            (unsigned long)(DWORD)r1, fmt_err(e1, s1), rn == rd,
            rp == r1, p.x, p.y, rr == r1, rc.left, rc.top, rc.right, rc.bottom,
            rs, rbh, fmt_err(ebh, sbh));
    }

    /* S126-RP-10: Crash-free CharNextW/A, CharPrevW/A, CharUpperBuff/LowerBuff, IsChar* */
    if (CASE("S126-RP-10.charnext_prev_upper_clean")) {
        WCHAR ws[] = L"ab";
        char as[] = "ab";
        WCHAR wu[6] = { L'a', L'B', 0, L'c', L'D', 0 };
        char au[6] = { 'a', 'B', 0, 'c', 'D', 0 };
        int wn1 = (CharNextW(ws) == ws + 1);
        int wn2 = (CharNextW(ws + 2) == ws + 2);
        int wp0 = (CharPrevW(ws, ws) == ws);
        int wp1 = (CharPrevW(ws, ws + 2) == ws + 1);
        int an1 = (CharNextA(as) == as + 1);
        int an2 = (CharNextA(as + 2) == as + 2);
        int ap0 = (CharPrevA(as, as) == as);
        int ap1 = (CharPrevA(as, as + 2) == as + 1);
        DWORD wr1 = CharUpperBuffW(wu, 5);
        DWORD wr0 = CharLowerBuffW(wu, 0);
        DWORD wrn = CharUpperBuffW(NULL, 0);
        DWORD ar1 = CharUpperBuffA(au, 5);
        DWORD ar0 = CharLowerBuffA(au, 0);
        int a1 = IsCharAlphaW(L'A') ? 1 : 0, a2 = IsCharAlphaW(L'5') ? 1 : 0, a3 = IsCharAlphaW(L'_') ? 1 : 0;
        int a4 = IsCharAlphaW(0x00E9u) ? 1 : 0, a5 = IsCharAlphaW(0x03A9u) ? 1 : 0;
        int an_5 = IsCharAlphaNumericW(L'5') ? 1 : 0, an_u = IsCharAlphaNumericW(L'_') ? 1 : 0;
        int u1 = IsCharUpperW(0x03A9u) ? 1 : 0, l1 = IsCharLowerW(0x00E9u) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("w=%d/%d,%d/%d a=%d/%d,%d/%d ubw=%lu/%d/%d/%lu/%lu uba=%lu/%d/%d/%lu ic=%d/%d/%d/%d/%d,%d/%d,%d/%d",
            wn1, wn2, wp0, wp1, an1, an2, ap0, ap1,
            (unsigned long)wr1, (int)wu[0], (int)wu[3], (unsigned long)wr0, (unsigned long)wrn,
            (unsigned long)ar1, (unsigned char)au[0], (unsigned char)au[3], (unsigned long)ar0,
            a1, a2, a3, a4, a5, an_5, an_u, u1, l1);
    }

    /* S126-RP-11: Shlwapi StrCpyNXW ordinal #400 / StrCpyNXA #399 + StrSpn/Trim/CatBuff/TimeInterval */
    if (CASE("S126-RP-11.shlwapi_strcpynx_ord400")) {
        typedef int    (WINAPI *fn_spn)(PCWSTR, PCWSTR);
        typedef PCWSTR (WINAPI *fn_pbrk)(PCWSTR, PCWSTR);
        typedef BOOL   (WINAPI *fn_trim)(PWSTR, PCWSTR);
        typedef PWSTR  (WINAPI *fn_catb)(PWSTR, PCWSTR, int);
        typedef PWSTR  (WINAPI *fn_cpynxw)(PWSTR, PCWSTR, int);
        typedef PSTR   (WINAPI *fn_cpynxa)(PSTR, PCSTR, int);
        typedef int    (WINAPI *fn_ti)(PWSTR, UINT, DWORD, int);
        fn_spn    spn   = hshl ? (fn_spn)GET(hshl, "StrSpnW") : NULL;
        fn_spn    cspni = hshl ? (fn_spn)GET(hshl, "StrCSpnIW") : NULL;
        fn_pbrk   pbrk  = hshl ? (fn_pbrk)GET(hshl, "StrPBrkW") : NULL;
        fn_trim   trim  = hshl ? (fn_trim)GET(hshl, "StrTrimW") : NULL;
        fn_catb   catb  = hshl ? (fn_catb)GET(hshl, "StrCatBuffW") : NULL;
        fn_cpynxw cpynxw = hshl ? (fn_cpynxw)GET(hshl, MAKEINTRESOURCEA(400)) : NULL;
        fn_cpynxa cpynxa = hshl ? (fn_cpynxa)GET(hshl, MAKEINTRESOURCEA(399)) : NULL;
        fn_ti     ti    = hshl ? (fn_ti)GET(hshl, "StrFromTimeIntervalW") : NULL;
        int kb_has = (hkb && GET(hkb, "StrCpyNXW") != NULL);
        WCHAR b[32];
        char ab[32];
        int s1 = -1, sn = -1, ci = -1, pb = 0, pbn = 0, tr1 = -1, tr2 = -1, trn = -1;
        int nxw_off = -1, nxw0_off = -1, nxa_off = -1, ti1 = 0, ti0 = -1;
        char sb1[16] = "-", sbc[16] = "-", sb0[16] = "-", sbnw[16] = "-", sbna[16] = "-";

        if (spn && cspni && pbrk && trim && catb && ti) {
            const WCHAR *p;
            s1 = spn(L"aaab", L"a");
            g_exc = 0; TRY sn = spn(NULL, L"a"); CATCH if (g_exc) sn = -2;
            ci = cspni(L"abCd", L"c");
            p = pbrk(L"hello", L"lo"); pb = (p && wcscmp(p, L"llo") == 0);
            g_exc = 0; TRY pbn = (pbrk(NULL, L"a") == NULL); CATCH if (g_exc) pbn = -2;

            wcscpy(b, L"  hi  "); tr1 = trim(b, L" ") ? 1 : 0; w_to_ascii(b, sb1, 16);
            tr2 = trim(b, L" ") ? 1 : 0;
            g_exc = 0; TRY trn = trim(NULL, L" ") ? 1 : 0; CATCH if (g_exc) trn = -2;

            wcscpy(b, L"ab"); catb(b, L"cdef", 5); w_to_ascii(b, sbc, 16);
            catb(b, L"z", 0); w_to_ascii(b, sb0, 16);

            ti1 = (ti(b, 16, 65000u, 3) > 0);
            ti0 = ti(b, 0, 1000u, 3);
        }
        if (cpynxw) {
            WCHAR *pe;
            memset(b, 0, sizeof b);
            pe = cpynxw(b, L"hello", 4);
            w_to_ascii(b, sbnw, 16); nxw_off = pe ? (int)(pe - b) : -1;
            b[0] = L'Q'; pe = cpynxw(b, L"hello", 0);
            nxw0_off = (pe == b && b[0] == L'Q') ? 1 : 0;
        }
        if (cpynxa) {
            char *pa;
            memset(ab, 0, sizeof ab);
            pa = cpynxa(ab, "hello", 4);
            a_sanitize(ab, sbna, 16); nxa_off = pa ? (int)(pa - ab) : -1;
        }
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("ord=%d/%d kb=%d spn=%d/%d/%d/%d/%d tr=%d/%s/%d/%d cat=%s/%s nxw=%s/%d/%d nxa=%s/%d ti=%d/%d",
            cpynxw != NULL, cpynxa != NULL, kb_has,
            s1, sn, ci, pb, pbn, tr1, sb1, tr2, trn, sbc, sb0,
            sbnw, nxw_off, nxw0_off, sbna, nxa_off, ti1, ti0);
    }
}

/* ============================================================================
 * PART B: 68 Brand-New Real-OSS & Weird/Lenient Win11 26100 Probes (S126-WO-01..68)
 * ============================================================================ */

/* ==== Group 3: Loader, ActCtx, PE, Files, Streams, Replace/Move, Resources (S126-WO-01..09) ==== */

typedef struct { BOOLEAN DeleteFile; } S126_FDI;
typedef struct { LARGE_INTEGER AllocationSize; } S126_FAI;
typedef struct { LARGE_INTEGER EndOfFile; } S126_FEOFI;
typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE  RootDirectory;
    DWORD   FileNameLength;
    WCHAR   FileName[MAX_PATH];
} S126_FRI;

static void s126_dummy_code_target(void) {}

static void grp_wo_loader_actctx_fs(int arg)
{
    (void)arg;

    /* S126-WO-01: GetModuleHandleExW flag conflicts, FROM_ADDRESS on stack/heap/code, NULL out */
    if (CASE("S126-WO-01.getmodulehandleex_flags_combo")) {
        HMODULE hm = NULL;
        int o_pin_u, o_addr_c, o_addr_s, o_addr_n, o_nullp, o_badf;
        DWORD e_pin_u, e_addr_c, e_addr_s, e_addr_n, e_nullp, e_badf;
        int stack_var = 42, same_self = 0, hm_pin_null = 0, hm_as_null = 0;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16];

        hm = (HMODULE)(uintptr_t)0x1234u;
        SetLastError(S126_SENTINEL);
        o_pin_u = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     L"kernel32.dll", &hm) ? 1 : 0;
        e_pin_u = GetLastError();
        hm_pin_null = (hm == NULL);

        hm = NULL;
        SetLastError(S126_SENTINEL);
        o_addr_c = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCWSTR)(const void *)&s126_dummy_code_target, &hm) ? 1 : 0;
        e_addr_c = GetLastError();
        same_self = (hm == GetModuleHandleW(NULL));

        hm = (HMODULE)(uintptr_t)0x5678u;
        SetLastError(S126_SENTINEL);
        o_addr_s = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCWSTR)(const void *)&stack_var, &hm) ? 1 : 0;
        e_addr_s = GetLastError();
        hm_as_null = (hm == NULL);

        hm = (HMODULE)(uintptr_t)0x5678u;
        SetLastError(S126_SENTINEL);
        o_addr_n = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      NULL, &hm) ? 1 : 0;
        e_addr_n = GetLastError();

        SetLastError(S126_SENTINEL);
        o_nullp = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", NULL) ? 1 : 0;
        e_nullp = GetLastError();

        hm = NULL;
        SetLastError(S126_SENTINEL);
        o_badf = GetModuleHandleExW(0x100u, L"kernel32.dll", &hm) ? 1 : 0;
        e_badf = GetLastError();
        if (o_badf && hm) FreeLibrary(hm);

        g_ret = 1; g_err = 0;
        ROW("pinu=%d/%s/%d ac=%d/%s/%d as=%d/%s/%d an=%d/%s np=%d/%s bf=%d/%s",
            o_pin_u, fmt_err(e_pin_u, s1), hm_pin_null,
            o_addr_c, fmt_err(e_addr_c, s2), same_self,
            o_addr_s, fmt_err(e_addr_s, s3), hm_as_null,
            o_addr_n, fmt_err(e_addr_n, s4),
            o_nullp, fmt_err(e_nullp, s5),
            o_badf, fmt_err(e_badf, s6));
    }

    /* S126-WO-02: LoadLibraryExW LOAD_LIBRARY_SEARCH_* conflicts + Add/RemoveDllDirectory */
    if (CASE("S126-WO-02.loadlibraryex_search_conflicts")) {
        typedef BOOL (WINAPI *fn_sdd)(DWORD);
        typedef void *(WINAPI *fn_add)(PCWSTR);
        typedef BOOL (WINAPI *fn_rem)(void *);
        fn_sdd sdd = g_k32 ? (fn_sdd)GET(g_k32, "SetDefaultDllDirectories") : NULL;
        fn_add addd = g_k32 ? (fn_add)GET(g_k32, "AddDllDirectory") : NULL;
        fn_rem remd = g_k32 ? (fn_rem)GET(g_k32, "RemoveDllDirectory") : NULL;
        HMODULE h1, h2, h3;
        DWORD e1, e2, e3, es0 = S126_SENTINEL, esb = S126_SENTINEL, ear = S126_SENTINEL, erm = S126_SENTINEL;
        int os0 = -1, osb = -1, orel = -1, oabs = -1, orm = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16];

        SetLastError(S126_SENTINEL);
        h1 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00001000u /* SEARCH_DEFAULT_DIRS */ | 0x00000008u /* ALTERED_SEARCH_PATH */);
        e1 = GetLastError();
        if (h1) FreeLibrary(h1);

        SetLastError(S126_SENTINEL);
        h2 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00000100u /* SEARCH_DLL_LOAD_DIR */);
        e2 = GetLastError();
        if (h2) FreeLibrary(h2);

        SetLastError(S126_SENTINEL);
        h3 = LoadLibraryExW(L"kernel32.dll", (HANDLE)(ULONG_PTR)1, 0);
        e3 = GetLastError();
        if (h3) FreeLibrary(h3);

        if (sdd) {
            SetLastError(S126_SENTINEL); os0 = sdd(0) ? 1 : 0; es0 = GetLastError();
            SetLastError(S126_SENTINEL); osb = sdd(0xFFFFu) ? 1 : 0; esb = GetLastError();
        }
        if (addd && remd) {
            void *c1, *c2;
            SetLastError(S126_SENTINEL); c1 = addd(L"relative_dir"); ear = GetLastError();
            orel = (c1 != NULL);
            if (c1) remd(c1);
            c2 = addd(L"C:\\");
            oabs = (c2 != NULL);
            if (c2) remd(c2);
            SetLastError(S126_SENTINEL); orm = remd(NULL) ? 1 : 0; erm = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("conf=%d/%s dld=%d/%s hres=%d/%s sdd=%d/%s,%d/%s add=%d/%s,%d rem0=%d/%s",
            h1 != NULL, fmt_err(e1, s1), h2 != NULL, fmt_err(e2, s2), h3 != NULL, fmt_err(e3, s3),
            os0, fmt_err(es0, s4), osb, fmt_err(esb, s5),
            orel, fmt_err(ear, s6), oabs, orm, fmt_err(erm, s7));
    }

    /* S126-WO-03: Activation Context Create/Activate/Deactivate/GetCurrent/FindSection */
    if (CASE("S126-WO-03.actctx_manifest_lifecycle")) {
        static const char manifest_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity name=\"S126TestAsm\" version=\"1.0.0.0\" type=\"win32\"/>\r\n"
            "  <file name=\"s126dummy.dll\"/>\r\n"
            "</assembly>\r\n";
        WCHAR mpath[MAX_PATH], miss[MAX_PATH];
        ACTCTXW ac;
        HANDLE hbad, hmiss, hok, hcur = NULL;
        ULONG_PTR cookie = 0;
        DWORD ebad, emiss, edbad = S126_SENTINEL, efm = S126_SENTINEL, xdbad = 0;
        int oact = 0, oget = 0, same = 0, odeact = 0, odbad = 0, ofhit = 0, ofmiss = 0;
        char s1[16], s2[16], s3[16], s4[16];

        path_in(mpath, L"s126.manifest");
        path_in(miss, L"s126_missing.manifest");
        write_all_file(mpath, manifest_xml, (DWORD)(sizeof manifest_xml - 1));

        memset(&ac, 0, sizeof ac); ac.cbSize = 4;
        SetLastError(S126_SENTINEL); hbad = CreateActCtxW(&ac); ebad = GetLastError();

        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = miss;
        SetLastError(S126_SENTINEL); hmiss = CreateActCtxW(&ac); emiss = GetLastError();

        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = mpath;
        hok = CreateActCtxW(&ac);
        if (hok != INVALID_HANDLE_VALUE) {
            ACTCTX_SECTION_KEYED_DATA skd;
            oact = ActivateActCtx(hok, &cookie) ? 1 : 0;
            oget = GetCurrentActCtx(&hcur) ? 1 : 0;
            same = (hcur == hok);
            if (hcur) ReleaseActCtx(hcur);

            memset(&skd, 0, sizeof skd); skd.cbSize = sizeof skd;
            ofhit = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"s126dummy.dll", &skd) ? 1 : 0;
            memset(&skd, 0, sizeof skd); skd.cbSize = sizeof skd;
            SetLastError(S126_SENTINEL);
            ofmiss = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"s126_nosuch.dll", &skd) ? 1 : 0;
            efm = GetLastError();

            odeact = DeactivateActCtx(0, cookie) ? 1 : 0;
            g_exc = 0;
            SetLastError(S126_SENTINEL);
            TRY odbad = DeactivateActCtx(0, cookie) ? 1 : 0; edbad = GetLastError(); CATCH
            xdbad = g_exc;
            g_exc = 0;
            ReleaseActCtx(hok);
        }
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s miss=%d/%s ok=%d act=%d get=%d/%d find=%d,%d/%s deact=%d,%d/%s/%08lX",
            hbad != INVALID_HANDLE_VALUE, fmt_err(ebad, s1),
            hmiss != INVALID_HANDLE_VALUE, fmt_err(emiss, s2),
            hok != INVALID_HANDLE_VALUE, oact, oget, same,
            ofhit, ofmiss, fmt_err(efm, s4), odeact, odbad, fmt_err(edbad, s3), (unsigned long)xdbad);
    }

    /* S126-WO-04: DELETE_ON_CLOSE reopen/share, FileDispositionInfo toggle, FileRenameInfo */
    if (CASE("S126-WO-04.delete_on_close_reopen_rename")) {
        typedef BOOL (WINAPI *fn_sfibh)(HANDLE, int, void *, DWORD);
        fn_sfibh sfibh = g_k32 ? (fn_sfibh)GET(g_k32, "SetFileInformationByHandle") : NULL;
        WCHAR p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
        HANDLE h1, h2, h3;
        DWORD e_nosh = S126_SENTINEL, e_ren0 = S126_SENTINEL, e_ren1 = S126_SENTINEL;
        int o_reopen = 0, o_nosh = 0, gone_after = 0;
        int d_set = 0, d_clr = 0, kept_after = 0;
        int ren0 = 0, ren1 = 0, ren_moved = 0;
        char s1[16], s2[16], s3[16];

        path_in(p1, L"doc1.txt");
        path_in(p2, L"doc2.txt");
        path_in(p3, L"doc3.txt");

        /* DELETE_ON_CLOSE + FILE_SHARE_DELETE */
        h1 = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE | DELETE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                         CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            h2 = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, 0, NULL);
            o_reopen = (h2 != INVALID_HANDLE_VALUE);
            if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

            SetLastError(S126_SENTINEL);
            h3 = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            e_nosh = GetLastError();
            o_nosh = (h3 != INVALID_HANDLE_VALUE);
            if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);

            CloseHandle(h1);
            gone_after = (GetFileAttributesW(p1) == INVALID_FILE_ATTRIBUTES);
        }

        /* FileDispositionInfo set TRUE then clear FALSE before close */
        write_all_file(p2, "abc", 3);
        h1 = CreateFileW(p2, DELETE | GENERIC_WRITE, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE && sfibh) {
            S126_FDI fdi;
            fdi.DeleteFile = TRUE; d_set = sfibh(h1, 4 /* FileDispositionInfo */, &fdi, sizeof fdi) ? 1 : 0;
            fdi.DeleteFile = FALSE; d_clr = sfibh(h1, 4, &fdi, sizeof fdi) ? 1 : 0;
            CloseHandle(h1);
            kept_after = (GetFileAttributesW(p2) != INVALID_FILE_ATTRIBUTES);
        } else if (h1 != INVALID_HANDLE_VALUE) {
            CloseHandle(h1);
        }

        /* FileRenameInfo onto existing p3 with ReplaceIfExists=FALSE then TRUE */
        write_all_file(p3, "dst", 3);
        h1 = CreateFileW(p2, DELETE | GENERIC_WRITE, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE && sfibh) {
            S126_FRI fri;
            DWORD nbytes = (DWORD)(wcslen(p3) * sizeof(WCHAR));
            memset(&fri, 0, sizeof fri);
            fri.ReplaceIfExists = FALSE;
            fri.RootDirectory = NULL;
            fri.FileNameLength = nbytes;
            memcpy(fri.FileName, p3, nbytes);
            SetLastError(S126_SENTINEL);
            ren0 = sfibh(h1, 3 /* FileRenameInfo */, &fri, (DWORD)(offsetof(S126_FRI, FileName) + nbytes)) ? 1 : 0;
            e_ren0 = GetLastError();

            fri.ReplaceIfExists = TRUE;
            SetLastError(S126_SENTINEL);
            ren1 = sfibh(h1, 3, &fri, (DWORD)(offsetof(S126_FRI, FileName) + nbytes)) ? 1 : 0;
            e_ren1 = GetLastError();
            CloseHandle(h1);
            ren_moved = (GetFileAttributesW(p2) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(p3) != INVALID_FILE_ATTRIBUTES);
        } else if (h1 != INVALID_HANDLE_VALUE) {
            CloseHandle(h1);
        }

        g_ret = 1; g_err = 0;
        ROW("doc=%d,%d/%s,gone=%d disp=%d/%d/kept=%d ren=%d/%s,%d/%s/mv=%d",
            o_reopen, o_nosh, fmt_err(e_nosh, s1), gone_after,
            d_set, d_clr, kept_after,
            ren0, fmt_err(e_ren0, s2), ren1, fmt_err(e_ren1, s3), ren_moved);
    }

    /* S126-WO-05: GetFileAttributesExW invalid level, NUL/CON, verbatim trailing dot/space, empty */
    if (CASE("S126-WO-05.file_attrs_ex_devices_trailing")) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        WCHAR fp[MAX_PATH], fsp[MAX_PATH], ftr[MAX_PATH], dtr[MAX_PATH], verb[MAX_PATH + 8];
        int o_lv1, o_nul, o_dnul, o_sp, o_vsp, o_emp, o_ftr, o_dtr;
        DWORD e_lv1, e_nul, e_dnul, e_sp, e_vsp, e_emp, e_ftr;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16];

        path_in(fp, L"attrf.txt");
        write_all_file(fp, "x", 1);
        _snwprintf(fsp, MAX_PATH, L"%ls   ", fp);
        _snwprintf(ftr, MAX_PATH, L"%ls\\", fp);
        _snwprintf(dtr, MAX_PATH, L"%ls\\", g_dir);
        _snwprintf(verb, MAX_PATH + 8, L"\\\\?\\%ls   ", fp);

        SetLastError(S126_SENTINEL); o_lv1 = GetFileAttributesExW(fp, (GET_FILEEX_INFO_LEVELS)1, &fad) ? 1 : 0; e_lv1 = GetLastError();
        SetLastError(S126_SENTINEL); o_nul = GetFileAttributesExW(L"NUL", GetFileExInfoStandard, &fad) ? 1 : 0; e_nul = GetLastError();
        SetLastError(S126_SENTINEL); o_dnul = GetFileAttributesExW(L"\\\\.\\NUL", GetFileExInfoStandard, &fad) ? 1 : 0; e_dnul = GetLastError();
        SetLastError(S126_SENTINEL); o_sp = GetFileAttributesExW(fsp, GetFileExInfoStandard, &fad) ? 1 : 0; e_sp = GetLastError();
        SetLastError(S126_SENTINEL); o_vsp = GetFileAttributesExW(verb, GetFileExInfoStandard, &fad) ? 1 : 0; e_vsp = GetLastError();
        SetLastError(S126_SENTINEL); o_emp = (GetFileAttributesW(L"") != INVALID_FILE_ATTRIBUTES); e_emp = GetLastError();
        SetLastError(S126_SENTINEL); o_ftr = (GetFileAttributesW(ftr) != INVALID_FILE_ATTRIBUTES); e_ftr = GetLastError();
        o_dtr = (GetFileAttributesW(dtr) != INVALID_FILE_ATTRIBUTES);

        g_ret = 1; g_err = 0;
        ROW("lv1=%d/%s nul=%d/%s dnul=%d/%s sp=%d/%s vsp=%d/%s emp=%d/%s ftr=%d/%s dtr=%d",
            o_lv1, fmt_err(e_lv1, s1), o_nul, fmt_err(e_nul, s2), o_dnul, fmt_err(e_dnul, s3),
            o_sp, fmt_err(e_sp, s4), o_vsp, fmt_err(e_vsp, s5),
            o_emp, fmt_err(e_emp, s6), o_ftr, fmt_err(e_ftr, s7), o_dtr);
    }

    /* S126-WO-06: ReplaceFileW (self/missing/backup/ro) + MoveFileExW onto RO/dir + CopyFileExW cancel */
    if (CASE("S126-WO-06.replacefile_movefileex_edge")) {
        WCHAR src[MAX_PATH], dst[MAX_PATH], bak[MAX_PATH], miss[MAX_PATH], dir1[MAX_PATH], ro[MAX_PATH];
        int r_self, r_msrc, r_mdst, r_ok, bak_ex, m_ro, m_dir, c_can;
        DWORD e_self, e_msrc, e_mdst, e_mro, e_mdir, e_ccan;
        BOOL cancel_flag = TRUE;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16];

        path_in(src, L"rep_src.txt");
        path_in(dst, L"rep_dst.txt");
        path_in(bak, L"rep_bak.txt");
        path_in(miss, L"rep_miss.txt");
        path_in(dir1, L"rep_dir");
        path_in(ro, L"rep_ro.txt");
        write_all_file(src, "NEW", 3);
        write_all_file(dst, "OLD", 3);
        CreateDirectoryW(dir1, NULL);

        SetLastError(S126_SENTINEL); r_self = ReplaceFileW(dst, dst, NULL, 0, NULL, NULL) ? 1 : 0; e_self = GetLastError();
        SetLastError(S126_SENTINEL); r_msrc = ReplaceFileW(dst, miss, NULL, 0, NULL, NULL) ? 1 : 0; e_msrc = GetLastError();
        SetLastError(S126_SENTINEL); r_mdst = ReplaceFileW(miss, src, NULL, 0, NULL, NULL) ? 1 : 0; e_mdst = GetLastError();
        r_ok = ReplaceFileW(dst, src, bak, 0, NULL, NULL) ? 1 : 0;
        bak_ex = (GetFileAttributesW(bak) != INVALID_FILE_ATTRIBUTES);

        write_all_file(src, "S2", 2);
        write_all_file(ro, "RO", 2);
        SetFileAttributesW(ro, FILE_ATTRIBUTE_READONLY);
        SetLastError(S126_SENTINEL); m_ro = MoveFileExW(src, ro, MOVEFILE_REPLACE_EXISTING) ? 1 : 0; e_mro = GetLastError();
        SetFileAttributesW(ro, FILE_ATTRIBUTE_NORMAL);

        write_all_file(src, "S3", 2);
        SetLastError(S126_SENTINEL); m_dir = MoveFileExW(src, dir1, MOVEFILE_REPLACE_EXISTING) ? 1 : 0; e_mdir = GetLastError();

        SetLastError(S126_SENTINEL);
        c_can = CopyFileExW(src, miss, NULL, NULL, &cancel_flag, 0) ? 1 : 0;
        e_ccan = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("self=%d/%s msrc=%d/%s mdst=%d/%s rok=%d/bak=%d mro=%d/%s mdir=%d/%s ccan=%d/%s",
            r_self, fmt_err(e_self, s1), r_msrc, fmt_err(e_msrc, s2), r_mdst, fmt_err(e_mdst, s3),
            r_ok, bak_ex, m_ro, fmt_err(e_mro, s4), m_dir, fmt_err(e_mdir, s5), c_can, fmt_err(e_ccan, s6));
    }

    /* S126-WO-07: FindFirstFileExW LimitToDirectories, InfoBasic, invalid enums/flags, FindFirstStreamW */
    if (CASE("S126-WO-07.findfirstfileex_limit_dirs")) {
        typedef HANDLE (WINAPI *fn_ffs)(LPCWSTR, int, void *, DWORD);
        typedef BOOL (WINAPI *fn_fns)(HANDLE, void *);
        fn_ffs ffs = g_k32 ? (fn_ffs)GET(g_k32, "FindFirstStreamW") : NULL;
        fn_fns fns = g_k32 ? (fn_fns)GET(g_k32, "FindNextStreamW") : NULL;
        WCHAR sub[MAX_PATH], pat[MAX_PATH], f1[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        int n_files_in_lim = 0, basic_alt_empty = 1, o_blv, o_bop, o_bfl, st_ok = -1, st_data = 0, st_miss = -1;
        DWORD e_blv, e_bop, e_bfl, e_stm = S126_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16];

        path_in(sub, L"ffex_d");
        CreateDirectoryW(sub, NULL);
        _snwprintf(f1, MAX_PATH, L"%ls\\regular_long_name_12345.txt", sub);
        write_all_file(f1, "hi", 2);
        _snwprintf(pat, MAX_PATH, L"%ls\\*", sub);

        h = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchLimitToDirectories, NULL, 0);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.cAlternateFileName[0] != 0) basic_alt_empty = 0;
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) n_files_in_lim++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }

        SetLastError(S126_SENTINEL);
        h = FindFirstFileExW(pat, (FINDEX_INFO_LEVELS)99, &fd, FindExSearchNameMatch, NULL, 0);
        e_blv = GetLastError(); o_blv = (h != INVALID_HANDLE_VALUE); if (o_blv) FindClose(h);

        SetLastError(S126_SENTINEL);
        h = FindFirstFileExW(pat, FindExInfoStandard, &fd, (FINDEX_SEARCH_OPS)99, NULL, 0);
        e_bop = GetLastError(); o_bop = (h != INVALID_HANDLE_VALUE); if (o_bop) FindClose(h);

        SetLastError(S126_SENTINEL);
        h = FindFirstFileExW(pat, FindExInfoStandard, &fd, FindExSearchNameMatch, NULL, 0x100u);
        e_bfl = GetLastError(); o_bfl = (h != INVALID_HANDLE_VALUE); if (o_bfl) FindClose(h);

        if (ffs && fns) {
            struct { LARGE_INTEGER sz; WCHAR name[MAX_PATH + 36]; } sd;
            memset(&sd, 0, sizeof sd);
            h = ffs(f1, 0, &sd, 0);
            st_ok = (h != INVALID_HANDLE_VALUE);
            if (st_ok) {
                st_data = (wcscmp(sd.name, L"::$DATA") == 0 && sd.sz.QuadPart == 2);
                FindClose(h);
            }
            SetLastError(S126_SENTINEL);
            h = ffs(L"C:\\s126_no_such_stream_file_xyz", 0, &sd, 0);
            e_stm = GetLastError(); st_miss = (h != INVALID_HANDLE_VALUE);
            if (st_miss) FindClose(h);
        }

        g_ret = 1; g_err = 0;
        ROW("limfiles=%d alt0=%d blv=%d/%s bop=%d/%s bfl=%d/%s st=%d/%d,%d/%s",
            n_files_in_lim, basic_alt_empty,
            o_blv, fmt_err(e_blv, s1), o_bop, fmt_err(e_bop, s2), o_bfl, fmt_err(e_bfl, s3),
            st_ok, st_data, st_miss, fmt_err(e_stm, s4));
    }

    /* S126-WO-08: SetEndOfFile RO, FileAllocationInfo shrink truncates EOF, FlushFileBuffers RO, GetFileSizeEx pipe */
    if (CASE("S126-WO-08.file_eof_alloc_flush_pipe")) {
        typedef BOOL (WINAPI *fn_sfibh)(HANDLE, int, void *, DWORD);
        fn_sfibh sfibh = g_k32 ? (fn_sfibh)GET(g_k32, "SetFileInformationByHandle") : NULL;
        WCHAR fp[MAX_PATH];
        HANDLE h, pr = NULL, pw = NULL;
        LARGE_INTEGER sz;
        int o_seof_ro = 0, o_fl_ro = 0, o_eof_grow = 0, o_alloc_sh = 0, o_gfs_inv = 0, o_gfs_pipe = 0;
        long long sz_grow = -1, sz_sh = -1;
        DWORD e_seof = S126_SENTINEL, e_fl = S126_SENTINEL, e_inv = S126_SENTINEL, e_pipe = S126_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16];

        path_in(fp, L"eof1.bin");
        write_all_file(fp, "0123456789", 10);

        h = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            SetLastError(S126_SENTINEL); o_seof_ro = SetEndOfFile(h) ? 1 : 0; e_seof = GetLastError();
            SetLastError(S126_SENTINEL); o_fl_ro = FlushFileBuffers(h) ? 1 : 0; e_fl = GetLastError();
            CloseHandle(h);
        }

        h = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE && sfibh) {
            S126_FEOFI eofi;
            S126_FAI fai;
            eofi.EndOfFile.QuadPart = 8192;
            o_eof_grow = sfibh(h, 6 /* FileEndOfFileInfo */, &eofi, sizeof eofi) ? 1 : 0;
            sz.QuadPart = -1; GetFileSizeEx(h, &sz); sz_grow = sz.QuadPart;

            fai.AllocationSize.QuadPart = 4;
            o_alloc_sh = sfibh(h, 5 /* FileAllocationInfo */, &fai, sizeof fai) ? 1 : 0;
            sz.QuadPart = -1; GetFileSizeEx(h, &sz); sz_sh = sz.QuadPart;
            CloseHandle(h);
        } else if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }

        SetLastError(S126_SENTINEL); o_gfs_inv = GetFileSizeEx(INVALID_HANDLE_VALUE, &sz) ? 1 : 0; e_inv = GetLastError();
        if (CreatePipe(&pr, &pw, NULL, 0)) {
            SetLastError(S126_SENTINEL); o_gfs_pipe = GetFileSizeEx(pr, &sz) ? 1 : 0; e_pipe = GetLastError();
            CloseHandle(pr); CloseHandle(pw);
        }

        g_ret = 1; g_err = 0;
        ROW("seof_ro=%d/%s fl_ro=%d/%s grow=%d/%lld sh=%d/%lld inv=%d/%s pipe=%d/%s",
            o_seof_ro, fmt_err(e_seof, s1), o_fl_ro, fmt_err(e_fl, s2),
            o_eof_grow, sz_grow, o_alloc_sh, sz_sh,
            o_gfs_inv, fmt_err(e_inv, s3), o_gfs_pipe, fmt_err(e_pipe, s4));
    }

    /* S126-WO-09: FindResourceExW language fallback, SizeofResource(NULL), BeginUpdateResourceW */
    if (CASE("S126-WO-09.findres_lang_fallback_order")) {
        HMODULE hk = GetModuleHandleW(L"kernel32.dll");
        HRSRC r_neut, r_en, r_de;
        DWORD e_de = S126_SENTINEL, e_sz0 = S126_SENTINEL, e_upm = S126_SENTINEL, e_upb = S126_SENTINEL;
        DWORD sz0;
        void *lk0;
        HANDLE hu_m;
        int o_upb;
        char s1[16], s2[16], s3[16], s4[16];

        /* Version info (RT_VERSION=16, id=1) exists in kernel32.dll in en-US (0x0409) */
        r_neut = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL));
        r_en   = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0x0409u);
        SetLastError(S126_SENTINEL);
        r_de   = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0x0407u);
        e_de   = GetLastError();

        SetLastError(S126_SENTINEL); sz0 = SizeofResource(hk, NULL); e_sz0 = GetLastError();
        lk0 = LockResource(NULL);

        SetLastError(S126_SENTINEL);
        hu_m = BeginUpdateResourceW(L"C:\\s126_no_such_dir\\file.exe", FALSE);
        e_upm = GetLastError();

        SetLastError(S126_SENTINEL);
        o_upb = EndUpdateResourceW((HANDLE)(ULONG_PTR)0x12345u, TRUE) ? 1 : 0;
        e_upb = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("neut=%d en=%d de=%d/%s sz0=%lu/%s lk0=%d upm=%d/%s upb=%d/%s",
            r_neut != NULL, r_en != NULL, r_de != NULL, fmt_err(e_de, s1),
            (unsigned long)sz0, fmt_err(e_sz0, s2), lk0 != NULL,
            hu_m != NULL, fmt_err(e_upm, s3), o_upb, fmt_err(e_upb, s4));
    }
}

/* ==== Group 4: Sync, Waitable Timers, APC, WaitOnAddress/Barrier/SRW, Process, Fiber, Reg, Overlapped (S126-WO-10..18) ==== */

static int g_apc_log[4];
static int g_apc_cnt;
static void CALLBACK s126_apc_fn(ULONG_PTR param)
{
    if (g_apc_cnt < 4) g_apc_log[g_apc_cnt++] = (int)param;
}

static void grp_wo_sync_proc_apc_wait(int arg)
{
    (void)arg;

    /* S126-WO-10: Cross-type sync ops (SetEvent on sem/mtx, ReleaseSemaphore/Mutex cross-type/overflow) */
    if (CASE("S126-WO-10.sync_cross_type_ops")) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE sm = CreateSemaphoreW(NULL, 1, 2, NULL);
        HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
        int o_se_sm, o_pe_mx, o_rs_ev, o_rm_ev, o_rm_unown, o_rs_ovf;
        DWORD e_se_sm, e_pe_mx, e_rs_ev, e_rm_ev, e_rm_unown, e_rs_ovf, e_sm_bad1, e_sm_bad2;
        HANDLE sm_b1, sm_b2;
        LONG prev = 99;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16], s8[16];

        SetLastError(S126_SENTINEL); o_se_sm = SetEvent(sm) ? 1 : 0; e_se_sm = GetLastError();
        SetLastError(S126_SENTINEL); o_pe_mx = PulseEvent(mx) ? 1 : 0; e_pe_mx = GetLastError();
        SetLastError(S126_SENTINEL); o_rs_ev = ReleaseSemaphore(ev, 1, &prev) ? 1 : 0; e_rs_ev = GetLastError();
        SetLastError(S126_SENTINEL); o_rm_ev = ReleaseMutex(ev) ? 1 : 0; e_rm_ev = GetLastError();
        SetLastError(S126_SENTINEL); o_rm_unown = ReleaseMutex(mx) ? 1 : 0; e_rm_unown = GetLastError();
        SetLastError(S126_SENTINEL); o_rs_ovf = ReleaseSemaphore(sm, 5, &prev) ? 1 : 0; e_rs_ovf = GetLastError();
        SetLastError(S126_SENTINEL); sm_b1 = CreateSemaphoreW(NULL, 3, 2, NULL); e_sm_bad1 = GetLastError();
        SetLastError(S126_SENTINEL); sm_b2 = CreateSemaphoreW(NULL, 0, 0, NULL); e_sm_bad2 = GetLastError();

        if (sm_b1) CloseHandle(sm_b1);
        if (sm_b2) CloseHandle(sm_b2);
        if (ev) CloseHandle(ev);
        if (sm) CloseHandle(sm);
        if (mx) CloseHandle(mx);
        g_ret = 1; g_err = 0;
        ROW("se_sm=%d/%s pe_mx=%d/%s rs_ev=%d/%s rm_ev=%d/%s unown=%d/%s ovf=%d/%s/%ld bsm=%d/%s,%d/%s",
            o_se_sm, fmt_err(e_se_sm, s1), o_pe_mx, fmt_err(e_pe_mx, s2),
            o_rs_ev, fmt_err(e_rs_ev, s3), o_rm_ev, fmt_err(e_rm_ev, s4),
            o_rm_unown, fmt_err(e_rm_unown, s5), o_rs_ovf, fmt_err(e_rs_ovf, s6), prev,
            sm_b1 != NULL, fmt_err(e_sm_bad1, s7), sm_b2 != NULL, fmt_err(e_sm_bad2, s8));
    }

    /* S126-WO-11: CreateWaitableTimerExW HIGH_RESOLUTION, bad flags, SetWaitableTimer neg period, Cancel preserves signal */
    if (CASE("S126-WO-11.waitable_timer_ex_highres")) {
        typedef HANDLE (WINAPI *fn_cwte)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
        fn_cwte cwte = g_k32 ? (fn_cwte)GET(g_k32, "CreateWaitableTimerExW") : NULL;
        HANDLE ht = NULL, hbad = NULL, ha0 = NULL;
        DWORD ebad = S126_SENTINEL, ea0 = S126_SENTINEL, enegp = S126_SENTINEL;
        int o_hr = 0, o_set0 = 0, w1 = -1, o_can = 0, w2 = -1, o_negp = 0;
        char s1[16], s2[16], s3[16];

        if (cwte) {
            LARGE_INTEGER due;
            /* CREATE_WAITABLE_TIMER_MANUAL_RESET (1) | CREATE_WAITABLE_TIMER_HIGH_RESOLUTION (2) */
            ht = cwte(NULL, NULL, 3u, TIMER_ALL_ACCESS);
            o_hr = (ht != NULL);
            if (ht) {
                due.QuadPart = 0; /* immediate */
                o_set0 = SetWaitableTimer(ht, &due, 0, NULL, NULL, FALSE) ? 1 : 0;
                w1 = (int)WaitForSingleObject(ht, 500);
                o_can = CancelWaitableTimer(ht) ? 1 : 0;
                w2 = (int)WaitForSingleObject(ht, 0); /* manual-reset stays signaled after CancelWaitableTimer! */

                due.QuadPart = -100000;
                SetLastError(S126_SENTINEL);
                o_negp = SetWaitableTimer(ht, &due, -5, NULL, NULL, FALSE) ? 1 : 0;
                enegp = GetLastError();
                CloseHandle(ht);
            }
            SetLastError(S126_SENTINEL); hbad = cwte(NULL, NULL, 0x100u, TIMER_ALL_ACCESS); ebad = GetLastError();
            if (hbad) CloseHandle(hbad);
            SetLastError(S126_SENTINEL); ha0 = cwte(NULL, NULL, 1u, 0); ea0 = GetLastError();
            if (ha0) CloseHandle(ha0);
        }
        g_ret = 1; g_err = 0;
        ROW("hr=%d set0=%d w1=%d can=%d w2=%d negp=%d/%s badf=%d/%s acc0=%d/%s",
            o_hr, o_set0, w1, o_can, w2, o_negp, fmt_err(enegp, s3),
            hbad != NULL, fmt_err(ebad, s1), ha0 != NULL, fmt_err(ea0, s2));
    }

    /* S126-WO-12: QueueUserAPC FIFO order, SleepEx(0,TRUE), WFSOEx(signaled vs unsignaled, 0, TRUE) */
    if (CASE("S126-WO-12.apc_queue_sleepex_wfsoex")) {
        HANDLE ev_sig = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE ev_uns = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD q1, q2, q3, qbad, rs, ws1, ws2, ebad = S126_SENTINEL;
        int c_after_sig = -1, c_after_uns = -1, c_after_slp = -1;
        char sb[16];

        g_apc_cnt = 0; memset(g_apc_log, 0, sizeof g_apc_log);
        q1 = QueueUserAPC(s126_apc_fn, GetCurrentThread(), 11);
        q2 = QueueUserAPC(s126_apc_fn, GetCurrentThread(), 22);
        rs = SleepEx(0, TRUE);
        c_after_slp = g_apc_cnt;

        /* Queue another APC, wait on SIGNALED event (should NOT run APC!) then UNSIGNALED event (SHOULD run APC!) */
        q3 = QueueUserAPC(s126_apc_fn, GetCurrentThread(), 33);
        ws1 = WaitForSingleObjectEx(ev_sig, 0, TRUE);
        c_after_sig = g_apc_cnt;
        ws2 = WaitForSingleObjectEx(ev_uns, 0, TRUE);
        c_after_uns = g_apc_cnt;

        SetLastError(S126_SENTINEL);
        qbad = QueueUserAPC(s126_apc_fn, ev_sig, 44);
        ebad = GetLastError();

        if (ev_sig) CloseHandle(ev_sig);
        if (ev_uns) CloseHandle(ev_uns);
        g_ret = 1; g_err = 0;
        ROW("q=%lu,%lu,%lu slp=%lu/%d/%d,%d sig=%lu/%d uns=%lu/%d/%d bad=%lu/%s",
            (unsigned long)q1, (unsigned long)q2, (unsigned long)q3,
            (unsigned long)rs, c_after_slp, g_apc_log[0], g_apc_log[1],
            (unsigned long)ws1, c_after_sig, (unsigned long)ws2, c_after_uns, g_apc_log[2],
            (unsigned long)qbad, fmt_err(ebad, sb));
    }

    /* S126-WO-13: WaitOnAddress, SynchronizationBarrier, SRWLOCK TryAcquire */
    if (CASE("S126-WO-13.waitonaddress_barrier_srw")) {
        typedef BOOL (WINAPI *fn_woa)(volatile void *, void *, SIZE_T, DWORD);
        typedef BOOL (WINAPI *fn_isb)(void *, LONG, LONG);
        typedef BOOL (WINAPI *fn_dsb)(void *);
        typedef void (WINAPI *fn_srw_init)(void *);
        typedef BOOLEAN (WINAPI *fn_srw_try)(void *);
        typedef void (WINAPI *fn_srw_rel)(void *);
        HMODULE hsyn = LoadLibraryW(L"api-ms-win-core-synch-l1-2-0.dll");
        fn_woa woa = hsyn ? (fn_woa)GET(hsyn, "WaitOnAddress") : NULL;
        fn_isb isb = g_k32 ? (fn_isb)GET(g_k32, "InitializeSynchronizationBarrier") : NULL;
        fn_dsb dsb = g_k32 ? (fn_dsb)GET(g_k32, "DeleteSynchronizationBarrier") : NULL;
        fn_srw_init srw_init = g_k32 ? (fn_srw_init)GET(g_k32, "InitializeSRWLock") : NULL;
        fn_srw_try  srw_te   = g_k32 ? (fn_srw_try)GET(g_k32, "TryAcquireSRWLockExclusive") : NULL;
        fn_srw_try  srw_ts   = g_k32 ? (fn_srw_try)GET(g_k32, "TryAcquireSRWLockShared") : NULL;
        fn_srw_rel  srw_re   = g_k32 ? (fn_srw_rel)GET(g_k32, "ReleaseSRWLockExclusive") : NULL;
        fn_srw_rel  srw_rs   = g_k32 ? (fn_srw_rel)GET(g_k32, "ReleaseSRWLockShared") : NULL;
        volatile DWORD val = 10;
        DWORD cmp_diff = 99, cmp_eq = 10;
        int w_ne = -1, w_to = -1, w_s0 = -1, w_s3 = -1, w_s16 = -1;
        DWORD e_ne = S126_SENTINEL, e_to = S126_SENTINEL, e_s0 = S126_SENTINEL, e_s3 = S126_SENTINEL, e_s16 = S126_SENTINEL;
        int b0 = -1, bn = -1, bs = -1, bok = -1;
        DWORD eb0 = S126_SENTINEL, ebn = S126_SENTINEL, ebs = S126_SENTINEL;
        int te1 = -1, te2 = -1, ts1 = -1, ts2 = -1, ts3 = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16], s8[16];

        if (!woa && g_k32) woa = (fn_woa)GET(g_k32, "WaitOnAddress");
        if (woa) {
            SetLastError(S126_SENTINEL); w_ne = woa(&val, &cmp_diff, 4, 0) ? 1 : 0; e_ne = GetLastError();
            SetLastError(S126_SENTINEL); w_to = woa(&val, &cmp_eq, 4, 0) ? 1 : 0; e_to = GetLastError();
            SetLastError(S126_SENTINEL); w_s0 = woa(&val, &cmp_eq, 0, 0) ? 1 : 0; e_s0 = GetLastError();
            SetLastError(S126_SENTINEL); w_s3 = woa(&val, &cmp_eq, 3, 0) ? 1 : 0; e_s3 = GetLastError();
            SetLastError(S126_SENTINEL); w_s16 = woa(&val, &cmp_eq, 16, 0) ? 1 : 0; e_s16 = GetLastError();
        }
        if (isb && dsb) {
            BYTE bar[64];
            memset(bar, 0, sizeof bar);
            SetLastError(S126_SENTINEL); b0 = isb(bar, 0, -1) ? 1 : 0; eb0 = GetLastError();
            SetLastError(S126_SENTINEL); bn = isb(bar, -1, -1) ? 1 : 0; ebn = GetLastError();
            SetLastError(S126_SENTINEL); bs = isb(bar, 2, -2) ? 1 : 0; ebs = GetLastError();
            bok = isb(bar, 2, -1) ? 1 : 0;
            if (bok) dsb(bar);
        }
        if (srw_init && srw_te && srw_ts && srw_re && srw_rs) {
            void *lock = NULL;
            srw_init(&lock);
            te1 = srw_te(&lock) ? 1 : 0;
            te2 = srw_te(&lock) ? 1 : 0; /* non-recursive -> 0 */
            ts1 = srw_ts(&lock) ? 1 : 0; /* held exclusive -> 0 */
            srw_re(&lock);
            ts2 = srw_ts(&lock) ? 1 : 0;
            ts3 = srw_ts(&lock) ? 1 : 0; /* shared + shared -> 1 */
            srw_rs(&lock); srw_rs(&lock);
        }
        if (hsyn) FreeLibrary(hsyn);
        g_ret = 1; g_err = 0;
        ROW("woa=%d/%s,%d/%s,%d/%s,%d/%s,%d/%s bar=%d/%s,%d/%s,%d/%s,%d srw=%d/%d/%d/%d/%d",
            w_ne, fmt_err(e_ne, s1), w_to, fmt_err(e_to, s2),
            w_s0, fmt_err(e_s0, s3), w_s3, fmt_err(e_s3, s4), w_s16, fmt_err(e_s16, s5),
            b0, fmt_err(eb0, s6), bn, fmt_err(ebn, s7), bs, fmt_err(ebs, s8), bok,
            te1, te2, ts1, ts2, ts3);
    }

    /* S126-WO-14: CreateProcessW lpAppName=NULL .exe auto-append, CREATE_SUSPENDED STILL_ACTIVE, bad flags */
    if (CASE("S126-WO-14.createprocess_appname_search")) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        WCHAR cmd[64];
        DWORD ec_susp = 0, ec_done = 0, e_badf = S126_SENTINEL, e_miss = S126_SENTINEL;
        int o_ok = 0, o_badf = 0, o_miss = 0;
        char s1[16], s2[16];

        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        wcscpy(cmd, L"cmd /c exit 7");
        o_ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi) ? 1 : 0;
        if (o_ok) {
            GetExitCodeProcess(pi.hProcess, &ec_susp);
            ResumeThread(pi.hThread);
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &ec_done);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        memset(&pi, 0, sizeof pi);
        wcscpy(cmd, L"cmd /c exit 0");
        SetLastError(S126_SENTINEL);
        o_badf = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi) ? 1 : 0;
        e_badf = GetLastError();
        if (o_badf) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }

        memset(&pi, 0, sizeof pi);
        wcscpy(cmd, L"s126_no_such_exe_xyz");
        SetLastError(S126_SENTINEL);
        o_miss = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) ? 1 : 0;
        e_miss = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ok=%d/%lu/%lu badf=%d/%s miss=%d/%s",
            o_ok, (unsigned long)ec_susp, (unsigned long)ec_done,
            o_badf, fmt_err(e_badf, s1), o_miss, fmt_err(e_miss, s2));
    }

    /* S126-WO-15: Fiber self-switch, double ConvertThreadToFiber, ConvertFiberToThread when not fiber, CreateFiberEx bad flags */
    if (CASE("S126-WO-15.fiber_self_delete_convert")) {
        typedef BOOL (WINAPI *fn_itaf)(void);
        fn_itaf itaf = g_k32 ? (fn_itaf)GET(g_k32, "IsThreadAFiber") : NULL;
        int is0 = itaf ? (itaf() ? 1 : 0) : -1;
        int cft0, is1, cft1, is2;
        DWORD ecft0, ec2, ebf = S126_SENTINEL;
        void *f1, *f2, *fbad;
        char s1[16], s2[16], s3[16];

        SetLastError(S126_SENTINEL); cft0 = ConvertFiberToThread() ? 1 : 0; ecft0 = GetLastError();
        f1 = ConvertThreadToFiber((void *)(uintptr_t)0x123u);
        is1 = itaf ? (itaf() ? 1 : 0) : -1;
        SetLastError(S126_SENTINEL); f2 = ConvertThreadToFiber(NULL); ec2 = GetLastError();

        /* Self-switch must be a clean no-op */
        if (f1) SwitchToFiber(f1);

        SetLastError(S126_SENTINEL);
        fbad = CreateFiberEx(0, 0, 0x100u, (LPFIBER_START_ROUTINE)(void *)&s126_dummy_code_target, NULL);
        ebf = GetLastError();
        if (fbad) DeleteFiber(fbad);

        cft1 = ConvertFiberToThread() ? 1 : 0;
        is2 = itaf ? (itaf() ? 1 : 0) : -1;

        g_ret = 1; g_err = 0;
        ROW("is=%d/%d/%d cft0=%d/%s f1=%d f2=%d/%s badf=%d/%s cft1=%d",
            is0, is1, is2, cft0, fmt_err(ecft0, s1), f1 != NULL,
            f2 != NULL, fmt_err(ec2, s2), fbad != NULL, fmt_err(ebf, s3), cft1);
    }

    /* S126-WO-16: PriorityClass, ThreadPriority bounds, ProcessAffinity invalid handle, GetProcessIdOfThread */
    if (CASE("S126-WO-16.priority_affinity_exit_handles")) {
        typedef DWORD (WINAPI *fn_gpit)(HANDLE);
        fn_gpit gpit = g_k32 ? (fn_gpit)GET(g_k32, "GetProcessIdOfThread") : NULL;
        DWORD orig_pc = GetPriorityClass(GetCurrentProcess());
        int orig_tp = GetThreadPriority(GetCurrentThread());
        int o_pc_bad, o_tp_set, tp_got, o_tp_bad, o_aff_bad, pid_eq = -1, hcnt_ok;
        DWORD e_pc_bad, e_tp_bad, e_aff_bad, hcnt = 0;
        DWORD_PTR pa = 0, sa = 0;
        char s1[16], s2[16], s3[16];

        SetLastError(S126_SENTINEL); o_pc_bad = SetPriorityClass(GetCurrentProcess(), 0x1234u) ? 1 : 0; e_pc_bad = GetLastError();
        o_tp_set = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) ? 1 : 0;
        tp_got = GetThreadPriority(GetCurrentThread());
        SetThreadPriority(GetCurrentThread(), orig_tp);
        SetLastError(S126_SENTINEL); o_tp_bad = SetThreadPriority(GetCurrentThread(), 99) ? 1 : 0; e_tp_bad = GetLastError();

        SetLastError(S126_SENTINEL);
        o_aff_bad = GetProcessAffinityMask((HANDLE)(ULONG_PTR)0x12345u, &pa, &sa) ? 1 : 0;
        e_aff_bad = GetLastError();

        hcnt_ok = (GetProcessHandleCount(GetCurrentProcess(), &hcnt) && hcnt > 0);
        if (gpit) pid_eq = (gpit(GetCurrentThread()) == GetCurrentProcessId());

        g_ret = 1; g_err = 0;
        ROW("pc=%lu badpc=%d/%s tp=%d/%d badtp=%d/%s affbad=%d/%s hcnt=%d pideq=%d",
            (unsigned long)orig_pc, o_pc_bad, fmt_err(e_pc_bad, s1),
            o_tp_set, tp_got, o_tp_bad, fmt_err(e_tp_bad, s2),
            o_aff_bad, fmt_err(e_aff_bad, s3), hcnt_ok, pid_eq);
    }

    /* S126-WO-17: RegCreateKeyExW empty/slashes, RegEnumValueW NULL lpcbData, RegQueryInfoKeyW all-NULL, RegGetValueW RRF_NOEXPAND */
    if (CASE("S126-WO-17.reg_key_slashes_empty_enum")) {
        typedef LONG (WINAPI *fn_rgv)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
        HMODULE hadv = GetModuleHandleW(L"advapi32.dll");
        fn_rgv rgv = hadv ? (fn_rgv)GET(hadv, "RegGetValueW") : NULL;
        HKEY hk = NULL, hk_emp = NULL, hk_sl = NULL;
        LONG r_cr, r_emp = -1, r_sl = -1, r_ev_null = -1, r_ev_cb0 = -1, r_qi = -1, r_noexp = -1, r_exp = -1;
        int noexp_lit = 0, exp_diff = 0;
        WCHAR sub[64];

        _snwprintf(sub, 64, L"Software\\TitaniaS126_%lu", (unsigned long)GetCurrentProcessId());
        r_cr = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
        if (r_cr == 0 && hk) {
            const WCHAR *expv = L"%SystemRoot%\\x";
            WCHAR vname[32];
            DWORD vnl = 32, vt = 0, cb = 0;
            BYTE buf[128];

            RegSetValueExW(hk, L"ev", 0, REG_EXPAND_SZ, (const BYTE *)expv, (DWORD)((wcslen(expv) + 1) * sizeof(WCHAR)));

            r_emp = RegCreateKeyExW(hk, L"", 0, NULL, REG_OPTION_VOLATILE, KEY_READ, NULL, &hk_emp, NULL);
            if (hk_emp) RegCloseKey(hk_emp);

            r_sl = RegCreateKeyExW(hk, L"a\\\\b\\", 0, NULL, REG_OPTION_VOLATILE, KEY_READ, NULL, &hk_sl, NULL);
            if (hk_sl) RegCloseKey(hk_sl);

            /* lpData != NULL with lpcbData == NULL -> ERROR_INVALID_PARAMETER (87) */
            vnl = 32;
            r_ev_null = RegEnumValueW(hk, 0, vname, &vnl, NULL, &vt, buf, NULL);
            /* lpData == NULL with lpcbData != NULL -> ERROR_SUCCESS (0) and returns size */
            vnl = 32; cb = 0;
            r_ev_cb0 = RegEnumValueW(hk, 0, vname, &vnl, NULL, &vt, NULL, &cb);

            r_qi = RegQueryInfoKeyW(hk, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);

            if (rgv) {
                WCHAR ob[256];
                DWORD obcb = sizeof ob;
                memset(ob, 0, sizeof ob);
                r_noexp = rgv(hk, NULL, L"ev", 0x00000004u /* RRF_RT_REG_EXPAND_SZ */ | 0x10000000u /* RRF_NOEXPAND */, NULL, ob, &obcb);
                noexp_lit = (r_noexp == 0 && wcscmp(ob, expv) == 0);

                obcb = sizeof ob;
                memset(ob, 0, sizeof ob);
                r_exp = rgv(hk, NULL, L"ev", 0x00000002u /* RRF_RT_REG_SZ */, NULL, ob, &obcb);
                exp_diff = (r_exp == 0 && wcsstr(ob, L"%SystemRoot%") == NULL);
            }
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, sub); /* clean up volatile root if empty */
        }
        /* Also clean up nested a\b if created */
        {
            WCHAR s_ab[96], s_a[96];
            _snwprintf(s_ab, 96, L"%ls\\a\\b", sub);
            _snwprintf(s_a, 96, L"%ls\\a", sub);
            RegDeleteKeyW(HKEY_CURRENT_USER, s_ab);
            RegDeleteKeyW(HKEY_CURRENT_USER, s_a);
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%ld sl=%ld evn=%ld ev0=%ld qi=%ld noexp=%ld/%d exp=%ld/%d",
            r_emp, r_sl, r_ev_null, r_ev_cb0, r_qi, r_noexp, noexp_lit, r_exp, exp_diff);
    }

    /* S126-WO-18: GetOverlappedResult / GetOverlappedResultEx manual OVERLAPPED Internal state */
    if (CASE("S126-WO-18.overlapped_getresult_manual")) {
        typedef BOOL (WINAPI *fn_gorex)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
        fn_gorex gorex = g_k32 ? (fn_gorex)GET(g_k32, "GetOverlappedResultEx") : NULL;
        WCHAR fp[MAX_PATH];
        HANDLE hf;
        OVERLAPPED ov;
        DWORD xfer = 77;
        int o_pend = 0, o_done = 0, o_ex0 = -1, o_exapc = -1;
        DWORD e_pend = S126_SENTINEL, e_ex0 = S126_SENTINEL, e_exapc = S126_SENTINEL;
        char s1[16], s2[16], s3[16];

        path_in(fp, L"ov1.bin");
        write_all_file(fp, "abcd", 4);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            memset(&ov, 0, sizeof ov);
            ov.Internal = (ULONG_PTR)0x00000103u; /* STATUS_PENDING */
            SetLastError(S126_SENTINEL);
            o_pend = GetOverlappedResult(hf, &ov, &xfer, FALSE) ? 1 : 0;
            e_pend = GetLastError();

            if (gorex) {
                SetLastError(S126_SENTINEL);
                o_ex0 = gorex(hf, &ov, &xfer, 0, FALSE) ? 1 : 0;
                e_ex0 = GetLastError();

                g_apc_cnt = 0;
                QueueUserAPC(s126_apc_fn, GetCurrentThread(), 55);
                SetLastError(S126_SENTINEL);
                o_exapc = gorex(hf, &ov, &xfer, 0, TRUE) ? 1 : 0;
                e_exapc = GetLastError();
                SleepEx(0, TRUE); /* drain if not already run */
            }

            memset(&ov, 0, sizeof ov);
            ov.Internal = 0; /* STATUS_SUCCESS */
            ov.InternalHigh = 4;
            xfer = 0;
            o_done = GetOverlappedResult(hf, &ov, &xfer, FALSE) ? 1 : 0;
            CloseHandle(hf);
        }
        g_ret = 1; g_err = 0;
        ROW("pend=%d/%s done=%d/%lu ex0=%d/%s exapc=%d/%s/%d",
            o_pend, fmt_err(e_pend, s1), o_done, (unsigned long)xfer,
            o_ex0, fmt_err(e_ex0, s2), o_exapc, fmt_err(e_exapc, s3), g_apc_cnt);
    }
}

/* ==== Group 5: User32 Windowing, Controls, Clipboard, Input, Menus, Dialogs, Metrics (S126-WO-19..28) ==== */

static BOOL CALLBACK s126_enum_wnd_stop(HWND hw, LPARAM lp)
{
    (void)hw;
    (*(int *)(uintptr_t)lp)++;
    return FALSE;
}

static INT_PTR CALLBACK s126_dlg_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static void grp_wo_u32_controls_win(int arg)
{
    HMODULE hu32 = GetModuleHandleW(L"user32.dll");
    (void)arg;

    /* S126-WO-19: GetClassInfoExW cbSize leniency, RegisterClassExW dup, UnregisterClassW with live hwnd */
    if (CASE("S126-WO-19.getclassinfoex_regclass_dup")) {
        WNDCLASSEXW wc, q;
        ATOM a1, a2;
        HWND hw = NULL;
        int o_q0, o_qok, o_qbtn, o_unreg_live = 0, o_unreg_ok = 0;
        DWORD e_dup = S126_SENTINEL, e_q0 = S126_SENTINEL, e_unreg = S126_SENTINEL, e_glp = S126_SENTINEL;
        ULONG_PTR glp_bad = 0;
        char s1[16], s2[16], s3[16], s4[16];

        memset(&wc, 0, sizeof wc);
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S126ClsTest";
        a1 = RegisterClassExW(&wc);

        SetLastError(S126_SENTINEL); a2 = RegisterClassExW(&wc); e_dup = GetLastError();

        memset(&q, 0, sizeof q); q.cbSize = 0;
        SetLastError(S126_SENTINEL); o_q0 = GetClassInfoExW(wc.hInstance, L"S126ClsTest", &q) ? 1 : 0; e_q0 = GetLastError();

        memset(&q, 0, sizeof q); q.cbSize = sizeof q;
        o_qok = GetClassInfoExW(wc.hInstance, L"S126ClsTest", &q) ? 1 : 0;

        memset(&q, 0, sizeof q); q.cbSize = sizeof q;
        o_qbtn = GetClassInfoExW(NULL, L"BUTTON", &q) ? 1 : 0;

        hw = CreateWindowExW(0, L"S126ClsTest", L"x", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
        if (hw) {
            SetLastError(S126_SENTINEL);
            o_unreg_live = UnregisterClassW(L"S126ClsTest", wc.hInstance) ? 1 : 0;
            e_unreg = GetLastError();

            SetLastError(S126_SENTINEL);
            glp_bad = GetClassLongPtrW(hw, 999);
            e_glp = GetLastError();
            DestroyWindow(hw);
        }
        o_unreg_ok = UnregisterClassW(L"S126ClsTest", wc.hInstance) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("reg=%d dup=%d/%s q0=%d/%s qok=%d qbtn=%d unreg=%d/%s,%d glp=%lu/%s",
            a1 != 0, a2 != 0, fmt_err(e_dup, s1), o_q0, fmt_err(e_q0, s2),
            o_qok, o_qbtn, o_unreg_live, fmt_err(e_unreg, s3), o_unreg_ok,
            (unsigned long)glp_bad, fmt_err(e_glp, s4));
    }

    /* S126-WO-20: AdjustWindowRectEx (WS_OVERLAPPED/CHILD + bMenu) & AdjustWindowRectExForDpi */
    if (CASE("S126-WO-20.adjustwindowrect_ex_dpi")) {
        typedef BOOL (WINAPI *fn_awrdpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
        fn_awrdpi awrdpi = hu32 ? (fn_awrdpi)GET(hu32, "AdjustWindowRectExForDpi") : NULL;
        RECT r_ov = { 0, 0, 100, 100 }, r_ovm = { 0, 0, 100, 100 }, r_chm = { 0, 0, 100, 100 };
        RECT r_d96 = { 0, 0, 100, 100 }, r_d192 = { 0, 0, 100, 100 }, r_d0 = { 0, 0, 100, 100 };
        int o1, o2, o3, od96 = -1, od192 = -1, od0 = -1, h_menu_gt = 0, h_dpi_gt = 0;
        DWORD ed0 = S126_SENTINEL;
        char s1[16];

        o1 = AdjustWindowRectEx(&r_ov, WS_OVERLAPPEDWINDOW, FALSE, 0) ? 1 : 0;
        o2 = AdjustWindowRectEx(&r_ovm, WS_OVERLAPPEDWINDOW, TRUE, 0) ? 1 : 0;
        o3 = AdjustWindowRectEx(&r_chm, WS_CHILD, TRUE, WS_EX_CLIENTEDGE) ? 1 : 0;
        h_menu_gt = ((r_ovm.bottom - r_ovm.top) > (r_ov.bottom - r_ov.top));

        if (awrdpi) {
            od96 = awrdpi(&r_d96, WS_OVERLAPPEDWINDOW, FALSE, 0, 96) ? 1 : 0;
            od192 = awrdpi(&r_d192, WS_OVERLAPPEDWINDOW, FALSE, 0, 192) ? 1 : 0;
            h_dpi_gt = ((r_d192.bottom - r_d192.top) > (r_d96.bottom - r_d96.top));
            SetLastError(S126_SENTINEL);
            od0 = awrdpi(&r_d0, WS_OVERLAPPEDWINDOW, FALSE, 0, 0) ? 1 : 0;
            ed0 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("ov=%d/%d ovm=%d/gt=%d chm=%d/%d,%d dpi=%d,%d/gt=%d d0=%d/%s",
            o1, (r_ov.right - r_ov.left) > 100, o2, h_menu_gt,
            o3, (r_chm.right - r_chm.left) > 100, (r_chm.bottom - r_chm.top) > 100,
            od96, od192, h_dpi_gt, od0, fmt_err(ed0, s1));
    }

    /* S126-WO-21: EnumWindows / EnumChildWindows / EnumThreadWindows stop & LastError preservation */
    if (CASE("S126-WO-21.enumwindows_stop_lasterr")) {
        HWND hp = make_hidden_wnd(NULL, 0, 0, 100, 100);
        HWND hc = hp ? make_hidden_wnd(hp, 10, 10, 30, 30) : NULL;
        int c_w = 0, c_c = 0, c_t = 0, c_bt = 0;
        int ow, oc, ot, obt;
        DWORD ew, ec, et, ebt;
        char s1[16], s2[16], s3[16], s4[16];

        SetLastError(S126_SENTINEL); ow = EnumWindows(s126_enum_wnd_stop, (LPARAM)(uintptr_t)&c_w) ? 1 : 0; ew = GetLastError();
        SetLastError(S126_SENTINEL); oc = EnumChildWindows(hp, s126_enum_wnd_stop, (LPARAM)(uintptr_t)&c_c) ? 1 : 0; ec = GetLastError();
        SetLastError(S126_SENTINEL); ot = EnumThreadWindows(GetCurrentThreadId(), s126_enum_wnd_stop, (LPARAM)(uintptr_t)&c_t) ? 1 : 0; et = GetLastError();
        SetLastError(S126_SENTINEL); obt = EnumThreadWindows(0xDEADBEEFu, s126_enum_wnd_stop, (LPARAM)(uintptr_t)&c_bt) ? 1 : 0; ebt = GetLastError();

        if (hc) DestroyWindow(hc);
        if (hp) DestroyWindow(hp);
        g_ret = 1; g_err = 0;
        ROW("ew=%d/%s/%d ec=%d/%s/%d et=%d/%s/%d ebt=%d/%s/%d",
            ow, fmt_err(ew, s1), c_w, oc, fmt_err(ec, s2), c_c,
            ot, fmt_err(et, s3), c_t, obt, fmt_err(ebt, s4), c_bt);
    }

    /* S126-WO-22: Edit control EM_LIMITTEXT(0) default 30000 vs 0x7FFFFFFE, EM_REPLACESEL undo, EM_LINE* */
    if (CASE("S126-WO-22.edit_limittext_replacesel")) {
        HWND hp = make_hidden_wnd(NULL, 0, 0, 200, 200);
        HWND he1 = hp ? CreateWindowExW(0, L"EDIT", L"abc", WS_CHILD, 0, 0, 100, 24, hp, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        HWND he2 = hp ? CreateWindowExW(0, L"EDIT", L"line1\r\nline2", WS_CHILD | ES_MULTILINE, 0, 30, 100, 60, hp, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        LRESULT lim1_def = -1, lim1_0 = -1, lim2_def = -1, lim2_0 = -1;
        LRESULT undo0 = -1, undo1 = -1, lcnt = -1, lidx = -1, llen = -1, gtl = -1, gt0 = -1, gt1 = -1;
        WCHAR buf[16];
        char srep[16] = "-";

        if (he1 && he2) {
            lim1_def = SendMessageW(he1, EM_GETLIMITTEXT, 0, 0);
            SendMessageW(he1, EM_LIMITTEXT, 0, 0);
            lim1_0 = SendMessageW(he1, EM_GETLIMITTEXT, 0, 0);

            lim2_def = SendMessageW(he2, EM_GETLIMITTEXT, 0, 0);
            SendMessageW(he2, EM_LIMITTEXT, 0, 0);
            lim2_0 = SendMessageW(he2, EM_GETLIMITTEXT, 0, 0);

            SendMessageW(he1, EM_SETSEL, 1, 2);
            SendMessageW(he1, EM_REPLACESEL, FALSE, (LPARAM)L"XY");
            undo0 = SendMessageW(he1, EM_CANUNDO, 0, 0);
            SendMessageW(he1, EM_SETSEL, 0, 1);
            SendMessageW(he1, EM_REPLACESEL, TRUE, (LPARAM)L"Z");
            undo1 = SendMessageW(he1, EM_CANUNDO, 0, 0);
            memset(buf, 0, sizeof buf);
            GetWindowTextW(he1, buf, 16);
            w_to_ascii(buf, srep, 16);

            lcnt = SendMessageW(he2, EM_GETLINECOUNT, 0, 0);
            lidx = SendMessageW(he2, EM_LINEINDEX, 1, 0);
            llen = SendMessageW(he2, EM_LINELENGTH, 0, 0);

            gtl = SendMessageW(he1, WM_GETTEXTLENGTH, 0, 0);
            buf[0] = L'Q'; gt0 = SendMessageW(he1, WM_GETTEXT, 0, (LPARAM)buf);
            buf[0] = L'Q'; gt1 = SendMessageW(he1, WM_GETTEXT, 1, (LPARAM)buf);
        }
        if (he1) DestroyWindow(he1);
        if (he2) DestroyWindow(he2);
        if (hp) DestroyWindow(hp);
        g_ret = 1; g_err = 0;
        ROW("lim1=%ld/%ld lim2=%ld/%ld rep=%s undo=%ld/%ld ml=%ld/%ld/%ld gt=%ld/%ld/%ld/%d",
            (long)lim1_def, (long)lim1_0, (long)lim2_def, (long)lim2_0,
            srep, (long)undo0, (long)undo1, (long)lcnt, (long)lidx, (long)llen,
            (long)gtl, (long)gt0, (long)gt1, (int)buf[0]);
    }

    /* S126-WO-23: Clipboard CF_UNICODETEXT -> CF_TEXT / CF_OEMTEXT auto-synthesis & priority format */
    if (CASE("S126-WO-23.clipboard_autosynth_formats")) {
        HWND hw = make_hidden_wnd(NULL, 0, 0, 50, 50);
        int o_open = 0, has_u = 0, has_a = 0, has_o = 0, a_match = 0, prio = -2;
        UINT prio_list[2] = { CF_BITMAP, CF_TEXT };
        char sa[32] = "-";

        if (hw && OpenClipboard(hw)) {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
            o_open = 1;
            EmptyClipboard();
            if (hg) {
                WCHAR *p = (WCHAR *)GlobalLock(hg);
                if (p) { wcscpy(p, L"Hello"); GlobalUnlock(hg); }
                if (!SetClipboardData(CF_UNICODETEXT, hg)) GlobalFree(hg);
            }
            CloseClipboard();

            has_u = IsClipboardFormatAvailable(CF_UNICODETEXT) ? 1 : 0;
            has_a = IsClipboardFormatAvailable(CF_TEXT) ? 1 : 0;
            has_o = IsClipboardFormatAvailable(CF_OEMTEXT) ? 1 : 0;
            prio = GetPriorityClipboardFormat(prio_list, 2);

            if (OpenClipboard(hw)) {
                HANDLE ha = GetClipboardData(CF_TEXT);
                if (ha) {
                    const char *pa = (const char *)GlobalLock(ha);
                    if (pa) {
                        a_sanitize(pa, sa, 32);
                        a_match = (strcmp(pa, "Hello") == 0);
                        GlobalUnlock(ha);
                    }
                }
                EmptyClipboard();
                CloseClipboard();
            }
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("open=%d avail=%d/%d/%d prio=%d amatch=%d/%s",
            o_open, has_u, has_a, has_o, prio, a_match, sa);
    }

    /* S126-WO-24: MapVirtualKeyExW, GetKeyNameTextW, VkKeyScanExW, ToUnicodeEx */
    if (CASE("S126-WO-24.mapvirtualkey_keystate")) {
        HKL kl = GetKeyboardLayout(0);
        UINT vsc_a = MapVirtualKeyExW('A', 0 /* MAPVK_VK_TO_VSC */, kl);
        UINT vk_back = MapVirtualKeyExW(vsc_a, 1 /* MAPVK_VSC_TO_VK */, kl);
        UINT ch_a = MapVirtualKeyExW('A', 2 /* MAPVK_VK_TO_CHAR */, kl);
        UINT bad_t = MapVirtualKeyExW('A', 99, kl);
        UINT bad_c = MapVirtualKeyExW(0xFFFFu, 0, kl);
        WCHAR kn[32];
        int kn_esc, kn0, kn1;
        SHORT vks_a = VkKeyScanExW(L'a', kl);
        SHORT vks_A = VkKeyScanExW(L'A', kl);
        BYTE ks[256];
        WCHAR tu_out[4] = { 0 };
        int tu_n;

        kn[0] = L'X'; kn_esc = GetKeyNameTextW(1L << 16, kn, 32);
        kn[0] = L'X'; kn0 = GetKeyNameTextW(1L << 16, kn, 0);
        kn[0] = L'X'; kn1 = GetKeyNameTextW(1L << 16, kn, 1);

        memset(ks, 0, sizeof ks);
        tu_n = ToUnicodeEx('A', vsc_a, ks, tu_out, 4, 0, kl);

        g_ret = 1; g_err = 0;
        ROW("vsc=%u vk=%u ch=%u bad=%u/%u kn=%d/%d/%d/%d vks=%04X/%04X tu=%d/%u",
            vsc_a != 0, vk_back == 'A', ch_a, bad_t, bad_c,
            kn_esc > 0, kn0, kn1, (int)kn[0],
            (unsigned)(WORD)vks_a, (unsigned)(WORD)vks_A, tu_n, (unsigned)tu_out[0]);
    }

    /* S126-WO-25: InsertMenuItemW cbSize leniency, IsMenu, TrackPopupMenuEx invalid menu */
    if (CASE("S126-WO-25.insertmenuitem_cbsize_track")) {
        HMENU hm = CreatePopupMenu();
        HWND hw = make_hidden_wnd(NULL, 0, 0, 50, 50);
        MENUITEMINFOW mii;
        int o_cb0 = 0, o_cbm = 0, o_ok = 0, ism0, ismh, ismw, o_tpm = 0;
        DWORD e_cb0 = S126_SENTINEL, e_cbm = S126_SENTINEL, e_tpm = S126_SENTINEL;
        char s1[16], s2[16], s3[16];

        ism0 = IsMenu(NULL) ? 1 : 0;
        ismh = IsMenu(hm) ? 1 : 0;
        ismw = IsMenu((HMENU)hw) ? 1 : 0;

        if (hm) {
            memset(&mii, 0, sizeof mii);
            mii.cbSize = 0; mii.fMask = MIIM_STRING | MIIM_ID; mii.wID = 1; mii.dwTypeData = (LPWSTR)L"A";
            SetLastError(S126_SENTINEL); o_cb0 = InsertMenuItemW(hm, 0, TRUE, &mii) ? 1 : 0; e_cb0 = GetLastError();

            mii.cbSize = sizeof mii - 4;
            SetLastError(S126_SENTINEL); o_cbm = InsertMenuItemW(hm, 0, TRUE, &mii) ? 1 : 0; e_cbm = GetLastError();

            mii.cbSize = sizeof mii;
            o_ok = InsertMenuItemW(hm, 0, TRUE, &mii) ? 1 : 0;
            DestroyMenu(hm);
        }
        SetLastError(S126_SENTINEL);
        o_tpm = TrackPopupMenuEx(NULL, 0, 0, 0, hw, NULL) ? 1 : 0;
        e_tpm = GetLastError();

        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("ism=%d/%d/%d cb0=%d/%s cbm=%d/%s ok=%d tpm=%d/%s",
            ism0, ismh, ismw, o_cb0, fmt_err(e_cb0, s1), o_cbm, fmt_err(e_cbm, s2),
            o_ok, o_tpm, fmt_err(e_tpm, s3));
    }

    /* S126-WO-26: CreateDialogIndirectParamW in-memory DLGTEMPLATE + radio/check/tab/DlgItemInt */
    if (CASE("S126-WO-26.dialog_enddialog_defdlgproc")) {
        /* Build aligned in-memory DLGTEMPLATE with 3 controls: Edit(101), Radio1(102), Radio2(103) */
        BYTE buf[512];
        BYTE *p = buf;
        DLGTEMPLATE *dt;
        DLGITEMTEMPLATE *di;
        HWND hdlg;
        int o_dlg = 0, id1 = 0, chk1 = -1, chk2 = -1, chk_r1 = -1, chk_r2 = -1;
        int tab_next = 0, tab_prev = 0;
        UINT v_pos = 0, v_neg = 0;
        BOOL tr_pos = FALSE, tr_neg = FALSE, tr_u = FALSE;

        memset(buf, 0, sizeof buf);
        dt = (DLGTEMPLATE *)p;
        dt->style = WS_POPUP | DS_MODALFRAME;
        dt->cdit = 3; dt->x = 0; dt->y = 0; dt->cx = 100; dt->cy = 80;
        p += sizeof(DLGTEMPLATE);
        p += 6; /* empty menu, class, title (3 WORDs) */

        /* Item 1: Edit (atom 0x0081), id=101, WS_TABSTOP */
        p = buf + (((size_t)(p - buf) + 3u) & ~(size_t)3u);
        di = (DLGITEMTEMPLATE *)p;
        di->style = WS_CHILD | WS_VISIBLE | WS_TABSTOP;
        di->x = 4; di->y = 4; di->cx = 60; di->cy = 12; di->id = 101;
        p += sizeof(DLGITEMTEMPLATE);
        *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0081; p += 2; /* EDIT */
        *(WORD *)p = 0; p += 2; /* title */
        *(WORD *)p = 0; p += 2; /* extra */

        /* Item 2: Button (atom 0x0080), id=102, BS_AUTORADIOBUTTON | WS_TABSTOP */
        p = buf + (((size_t)(p - buf) + 3u) & ~(size_t)3u);
        di = (DLGITEMTEMPLATE *)p;
        di->style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_RADIOBUTTON;
        di->x = 4; di->y = 20; di->cx = 40; di->cy = 12; di->id = 102;
        p += sizeof(DLGITEMTEMPLATE);
        *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0080; p += 2; /* BUTTON */
        *(WORD *)p = 0; p += 2; *(WORD *)p = 0; p += 2;

        /* Item 3: Button (atom 0x0080), id=103, BS_RADIOBUTTON | WS_TABSTOP */
        p = buf + (((size_t)(p - buf) + 3u) & ~(size_t)3u);
        di = (DLGITEMTEMPLATE *)p;
        di->style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_RADIOBUTTON;
        di->x = 4; di->y = 36; di->cx = 40; di->cy = 12; di->id = 103;
        p += sizeof(DLGITEMTEMPLATE);
        *(WORD *)p = 0xFFFF; p += 2; *(WORD *)p = 0x0080; p += 2; /* BUTTON */
        *(WORD *)p = 0; p += 2; *(WORD *)p = 0; p += 2;

        hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), (LPCDLGTEMPLATEW)buf, NULL, s126_dlg_proc, 0);
        if (hdlg) {
            HWND h1 = GetDlgItem(hdlg, 101);
            HWND h2 = GetDlgItem(hdlg, 102);
            HWND h3 = GetDlgItem(hdlg, 103);
            o_dlg = 1;
            id1 = GetDlgCtrlID(h1);
            CheckDlgButton(hdlg, 102, BST_CHECKED);
            chk1 = (int)IsDlgButtonChecked(hdlg, 102);
            CheckRadioButton(hdlg, 102, 103, 103);
            chk_r1 = (int)IsDlgButtonChecked(hdlg, 102);
            chk_r2 = (int)IsDlgButtonChecked(hdlg, 103);
            chk2 = (h2 && h3) ? 1 : 0;

            tab_next = (GetNextDlgTabItem(hdlg, h1, FALSE) == h2);
            tab_prev = (GetNextDlgTabItem(hdlg, h1, TRUE) == h3);

            SetDlgItemInt(hdlg, 101, (UINT)-42, TRUE);
            v_neg = GetDlgItemInt(hdlg, 101, &tr_neg, TRUE);
            v_pos = GetDlgItemInt(hdlg, 101, &tr_u, FALSE);
            SetDlgItemInt(hdlg, 101, 12345, FALSE);
            v_pos = GetDlgItemInt(hdlg, 101, &tr_pos, FALSE);
            DestroyWindow(hdlg);
        }
        g_ret = 1; g_err = 0;
        ROW("dlg=%d id=%d chk=%d,%d/%d,%d tab=%d/%d neg=%d/%d pos=%u/%d u=%d",
            o_dlg, id1, chk1, chk_r1, chk_r2, chk2, tab_next, tab_prev,
            (int)v_neg, tr_neg ? 1 : 0, v_pos, tr_pos ? 1 : 0, tr_u ? 1 : 0);
    }

    /* S126-WO-27: GetWindowPlacement length=0, GetClientRect(NULL), IsWindowUnicode W vs A, IsChild self */
    if (CASE("S126-WO-27.window_placement_scroll_rect")) {
        HWND hw = make_hidden_wnd(NULL, 10, 20, 120, 100);
        HWND ha = CreateWindowExA(0, "STATIC", "a", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
        WINDOWPLACEMENT wp;
        RECT rc;
        int o_gp0 = 0, wp_len_after = -1, o_gp1 = 0, o_sp0 = 0, o_cr0 = 0, o_wr0 = 0;
        int uni_w = -1, uni_a = -1, ch_self = -1;
        DWORD e_gp0 = S126_SENTINEL, e_sp0 = S126_SENTINEL, e_cr0 = S126_SENTINEL, e_wr0 = S126_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16];

        if (hw) {
            memset(&wp, 0, sizeof wp);
            SetLastError(S126_SENTINEL); o_gp0 = GetWindowPlacement(hw, &wp) ? 1 : 0; e_gp0 = GetLastError();
            wp_len_after = (int)wp.length;

            memset(&wp, 0, sizeof wp); wp.length = sizeof wp;
            o_gp1 = GetWindowPlacement(hw, &wp) ? 1 : 0;

            memset(&wp, 0, sizeof wp);
            SetLastError(S126_SENTINEL); o_sp0 = SetWindowPlacement(hw, &wp) ? 1 : 0; e_sp0 = GetLastError();

            uni_w = IsWindowUnicode(hw) ? 1 : 0;
            ch_self = IsChild(hw, hw) ? 1 : 0;
            DestroyWindow(hw);
        }
        if (ha) {
            uni_a = IsWindowUnicode(ha) ? 1 : 0;
            DestroyWindow(ha);
        }
        SetLastError(S126_SENTINEL); o_cr0 = GetClientRect(NULL, &rc) ? 1 : 0; e_cr0 = GetLastError();
        SetLastError(S126_SENTINEL); o_wr0 = GetWindowRect(NULL, &rc) ? 1 : 0; e_wr0 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("gp0=%d/%s/%d gp1=%d sp0=%d/%s cr0=%d/%s wr0=%d/%s uni=%d/%d chself=%d",
            o_gp0, fmt_err(e_gp0, s1), wp_len_after == (int)sizeof(WINDOWPLACEMENT),
            o_gp1, o_sp0, fmt_err(e_sp0, s2),
            o_cr0, fmt_err(e_cr0, s3), o_wr0, fmt_err(e_wr0, s4), uni_w, uni_a, ch_self);
    }

    /* S126-WO-28: SystemParametersInfoW bad cbSize/action, GetSystemMetrics out-of-range, GetSystemMetricsForDpi */
    if (CASE("S126-WO-28.sysparamsinfo_metrics_edge")) {
        typedef int (WINAPI *fn_gsmd)(int, UINT);
        fn_gsmd gsmd = hu32 ? (fn_gsmd)GET(hu32, "GetSystemMetricsForDpi") : NULL;
        NONCLIENTMETRICSW ncm;
        RECT wa;
        int o_wa, o_ncm0, o_ncmok, o_badact, sm_neg, sm_big, sm_d96 = -1, sm_d192 = -1, sm_d0 = -1;
        DWORD e_ncm0, e_badact, e_smn, e_smb, e_d0 = S126_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        memset(&wa, 0, sizeof wa);
        o_wa = SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0) ? 1 : 0;

        memset(&ncm, 0, sizeof ncm); ncm.cbSize = 4;
        SetLastError(S126_SENTINEL); o_ncm0 = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0) ? 1 : 0; e_ncm0 = GetLastError();

        memset(&ncm, 0, sizeof ncm); ncm.cbSize = sizeof ncm;
        o_ncmok = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0) ? 1 : 0;

        SetLastError(S126_SENTINEL); o_badact = SystemParametersInfoW(0x9999u, 0, &wa, 0) ? 1 : 0; e_badact = GetLastError();

        SetLastError(S126_SENTINEL); sm_neg = GetSystemMetrics(-1); e_smn = GetLastError();
        SetLastError(S126_SENTINEL); sm_big = GetSystemMetrics(9999); e_smb = GetLastError();

        if (gsmd) {
            sm_d96 = gsmd(SM_CXVSCROLL, 96);
            sm_d192 = gsmd(SM_CXVSCROLL, 192);
            SetLastError(S126_SENTINEL); sm_d0 = gsmd(SM_CXVSCROLL, 0); e_d0 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("wa=%d/%d ncm=%d/%s,%d bad=%d/%s sm=%d/%s,%d/%s dpi=%d/%d/%d/%s",
            o_wa, (wa.right > wa.left && wa.bottom > wa.top),
            o_ncm0, fmt_err(e_ncm0, s1), o_ncmok,
            o_badact, fmt_err(e_badact, s2),
            sm_neg, fmt_err(e_smn, s3), sm_big, fmt_err(e_smb, s4),
            sm_d96 > 0, sm_d192 > sm_d96, sm_d0, fmt_err(e_d0, s5));
    }
}

/* ==== Group 6: GDI, DIB, ExtTextOut/SaveDC, Clip/Palette, Font, ROP/Modes, WIC, DWrite, GDI+ (S126-WO-29..37) ==== */

static int CALLBACK s126_enum_font_stop(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)(uintptr_t)lp)++;
    return 0;
}

static int CALLBACK s126_enum_font_ret7(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    int *c = (int *)(uintptr_t)lp;
    (void)lf; (void)tm; (void)type;
    (*c)++;
    return (*c >= 2) ? 0 : 7;
}

static void grp_wo_gdi_dwrite_wic_font(int arg)
{
    (void)arg;

    /* S126-WO-29: DeleteObject stock/NULL, SelectObject bad DC/obj, GetCurrentObject, GetObjectType */
    if (CASE("S126-WO-29.gdi_select_delete_stock")) {
        HDC dc = CreateCompatibleDC(NULL);
        HGDIOBJ sbr = GetStockObject(WHITE_BRUSH);
        HGDIOBJ spn = GetStockObject(BLACK_PEN);
        int d_sbr, d_spn, d_null, s_null, s_bad, s_bdc;
        DWORD ed_null, es_null, es_bdc;
        DWORD t_null, t_sbr, t_dc, t_badobj;
        HGDIOBJ cur_bad;
        char s1[16], s2[16], s3[16];

        d_sbr = DeleteObject(sbr) ? 1 : 0;
        d_spn = DeleteObject(spn) ? 1 : 0;
        t_sbr = GetObjectType(sbr); /* stock brush MUST still be OBJ_BRUSH (2)! */

        SetLastError(S126_SENTINEL); d_null = DeleteObject(NULL) ? 1 : 0; ed_null = GetLastError();
        t_null = GetObjectType(NULL);
        t_dc = GetObjectType(dc);

        SetLastError(S126_SENTINEL); s_null = (SelectObject(dc, NULL) != NULL); es_null = GetLastError();
        s_bad = (SelectObject(dc, (HGDIOBJ)(ULONG_PTR)0x12345u) != NULL);
        SetLastError(S126_SENTINEL); s_bdc = (SelectObject(NULL, sbr) != NULL); es_bdc = GetLastError();

        cur_bad = GetCurrentObject(dc, 99);
        t_badobj = (cur_bad != NULL);

        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("del=%d/%d/%lu d0=%d/%s typ=%lu/%lu sel=%d/%s,%d,%d/%s c99=%lu",
            d_sbr, d_spn, (unsigned long)t_sbr, d_null, fmt_err(ed_null, s1),
            (unsigned long)t_null, (unsigned long)t_dc,
            s_null, fmt_err(es_null, s2), s_bad, s_bdc, fmt_err(es_bdc, s3), (unsigned long)t_badobj);
    }

    /* S126-WO-30: CreateDIBSection biWidth=0/biHeight=0/biBitCount=0/3/top-down + GetObject(DIBSECTION) + GetDIBits */
    if (CASE("S126-WO-30.gdi_createdibsection_edge")) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        void *bits = NULL;
        HBITMAP h_w0, h_h0, h_b0, h_b3, h_td;
        DWORD e_w0, e_h0, e_b0, e_b3;
        int ds_ok = 0, ds_bmh = 0, ds_bih = 0, gd_q = -1;
        char s1[16], s2[16], s3[16], s4[16];

        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32; bmi.bmiHeader.biCompression = BI_RGB;

        bmi.bmiHeader.biWidth = 0; bmi.bmiHeader.biHeight = 4;
        SetLastError(S126_SENTINEL); h_w0 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0); e_w0 = GetLastError();
        if (h_w0) DeleteObject(h_w0);

        bmi.bmiHeader.biWidth = 4; bmi.bmiHeader.biHeight = 0;
        SetLastError(S126_SENTINEL); h_h0 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0); e_h0 = GetLastError();
        if (h_h0) DeleteObject(h_h0);

        bmi.bmiHeader.biWidth = 4; bmi.bmiHeader.biHeight = 4; bmi.bmiHeader.biBitCount = 0;
        SetLastError(S126_SENTINEL); h_b0 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0); e_b0 = GetLastError();
        if (h_b0) DeleteObject(h_b0);

        bmi.bmiHeader.biBitCount = 3;
        SetLastError(S126_SENTINEL); h_b3 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0); e_b3 = GetLastError();
        if (h_b3) DeleteObject(h_b3);

        bmi.bmiHeader.biWidth = 8; bmi.bmiHeader.biHeight = -6; bmi.bmiHeader.biBitCount = 32;
        h_td = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        if (h_td) {
            DIBSECTION ds;
            BITMAPINFO qbi;
            memset(&ds, 0, sizeof ds);
            ds_ok = (GetObjectW(h_td, sizeof ds, &ds) == (int)sizeof ds);
            ds_bmh = ds.dsBm.bmHeight;
            ds_bih = ds.dsBmih.biHeight;
            memset(&qbi, 0, sizeof qbi);
            qbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            gd_q = GetDIBits(dc, h_td, 0, 0, NULL, &qbi, DIB_RGB_COLORS);
            DeleteObject(h_td);
        }
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("w0=%d/%s h0=%d/%s b0=%d/%s b3=%d/%s td=%d/%d/%d/%d gdq=%d",
            h_w0 != NULL, fmt_err(e_w0, s1), h_h0 != NULL, fmt_err(e_h0, s2),
            h_b0 != NULL, fmt_err(e_b0, s3), h_b3 != NULL, fmt_err(e_b3, s4),
            h_td != NULL, ds_ok, ds_bmh, ds_bih, gd_q);
    }

    /* S126-WO-31: ExtTextOutW cbCount=0 + ETO_OPAQUE / ETO_GLYPH_INDEX, GetGlyphIndicesW, SaveDC/RestoreDC edges */
    if (CASE("S126-WO-31.gdi_exttextout_glyph_savedc")) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        DWORD *bits = NULL;
        HBITMAP bm;
        RECT r = { 0, 0, 4, 4 };
        int o_opq = 0, px_ok = 0, o_gi0 = 0, o_clpn = 0, gi_ok = 0, gi_miss = 0;
        int sv1 = 0, sv2 = 0, rs0 = -1, rs99 = -1, rsm1 = -1, rs1 = -1, rs_emp = -1;

        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 8; bmi.bmiHeader.biHeight = -8;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32; bmi.bmiHeader.biCompression = BI_RGB;
        bm = dc ? CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) : NULL;

        if (dc && bm && bits) {
            HGDIOBJ old = SelectObject(dc, bm);
            WORD glyphs[2] = { 0, 0 };
            WCHAR txt[2] = { L'A', 0xFFFEu };
            SetBkColor(dc, RGB(0x11, 0x22, 0x33));
            o_opq = ExtTextOutW(dc, 0, 0, ETO_OPAQUE, &r, NULL, 0, NULL) ? 1 : 0;
            px_ok = ((bits[0] & 0x00FFFFFFu) == 0x00112233u);
            o_gi0 = ExtTextOutW(dc, 0, 0, ETO_GLYPH_INDEX, NULL, L"", 0, NULL) ? 1 : 0;
            o_clpn = ExtTextOutW(dc, 0, 0, ETO_CLIPPED, NULL, L"A", 1, NULL) ? 1 : 0;

            if (GetGlyphIndicesW(dc, txt, 2, glyphs, GGI_MARK_NONEXISTING_GLYPHS) == 2) {
                gi_ok = (glyphs[0] != 0xFFFFu);
                gi_miss = (glyphs[1] == 0xFFFFu);
            }

            sv1 = SaveDC(dc);
            sv2 = SaveDC(dc);
            rs0 = RestoreDC(dc, 0) ? 1 : 0;
            rs99 = RestoreDC(dc, 99) ? 1 : 0;
            rsm1 = RestoreDC(dc, -1) ? 1 : 0;
            rs1 = RestoreDC(dc, 1) ? 1 : 0;
            rs_emp = RestoreDC(dc, -1) ? 1 : 0;

            SelectObject(dc, old);
            DeleteObject(bm);
        }
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("opq=%d/%d gi0=%d clpn=%d ggi=%d/%d sv=%d/%d rs=%d/%d/%d/%d/%d",
            o_opq, px_ok, o_gi0, o_clpn, gi_ok, gi_miss, sv1, sv2, rs0, rs99, rsm1, rs1, rs_emp);
    }

    /* S126-WO-32: ClipRgn, ExcludeClipRect/IntersectClipRect, CreatePalette(0), GetStockObject(99) */
    if (CASE("S126-WO-32.gdi_pal_clip_brush_pen")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = dc ? CreateCompatibleBitmap(dc, 32, 32) : NULL;
        HGDIOBJ old = (dc && bm) ? SelectObject(dc, bm) : NULL;
        int sc0 = -1, gcb0 = -1, ic1 = -1, ex1 = -1, ic_emp = -1;
        RECT rc;
        LOGPALETTE lp;
        HPALETTE hp0;
        HGDIOBJ st99;
        DWORD ep0 = S126_SENTINEL, est99 = S126_SENTINEL;
        char s1[16], s2[16];

        if (dc) {
            sc0 = SelectClipRgn(dc, NULL);
            gcb0 = GetClipBox(dc, &rc);
            ic1 = IntersectClipRect(dc, 0, 0, 20, 20);
            ex1 = ExcludeClipRect(dc, 5, 5, 10, 10); /* hole -> COMPLEXREGION (3) */
            ic_emp = IntersectClipRect(dc, 25, 25, 30, 30); /* disjoint -> NULLREGION (1) */
        }
        memset(&lp, 0, sizeof lp); lp.palVersion = 0x300; lp.palNumEntries = 0;
        SetLastError(S126_SENTINEL); hp0 = CreatePalette(&lp); ep0 = GetLastError();
        if (hp0) DeleteObject(hp0);

        SetLastError(S126_SENTINEL); st99 = GetStockObject(99); est99 = GetLastError();

        if (dc && old) SelectObject(dc, old);
        if (bm) DeleteObject(bm);
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("sc0=%d gcb0=%d ic1=%d ex1=%d icemp=%d pal0=%d/%s st99=%d/%s",
            sc0, gcb0, ic1, ex1, ic_emp, hp0 != NULL, fmt_err(ep0, s1), st99 != NULL, fmt_err(est99, s2));
    }

    /* S126-WO-33: EnumFontFamiliesExW stop return value, GetTextMetricsW(NULL), GetTextFaceW bounds, GetFontUnicodeRanges */
    if (CASE("S126-WO-33.gdi_font_enum_metrics_ext")) {
        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        TEXTMETRICW tm;
        WCHAR face[64];
        int c1 = 0, c2 = 0, r1 = -1, r2 = -1, tm_null, tf_q = -1, tf_s = -1, tf_s0 = -1, ur_sz = -1;
        DWORD e_tm = S126_SENTINEL;
        char s1[16];

        memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
        if (dc) {
            r1 = EnumFontFamiliesExW(dc, &lf, s126_enum_font_stop, (LPARAM)(uintptr_t)&c1, 0);
            r2 = EnumFontFamiliesExW(dc, &lf, s126_enum_font_ret7, (LPARAM)(uintptr_t)&c2, 0);
            tf_q = GetTextFaceW(dc, 0, NULL);
            face[0] = L'X'; face[1] = L'Y'; face[2] = L'Z';
            tf_s = GetTextFaceW(dc, 2, face);
            tf_s0 = (face[1] == 0);
            ur_sz = (int)GetFontUnicodeRanges(dc, NULL);
        }
        SetLastError(S126_SENTINEL); tm_null = GetTextMetricsW(NULL, &tm) ? 1 : 0; e_tm = GetLastError();
        if (dc) DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("ef1=%d/%d ef2=%d/%d tm0=%d/%s tfq=%d tfs=%d/%d ur=%d",
            r1, c1, r2, c2 > 0, tm_null, fmt_err(e_tm, s1), tf_q > 1, tf_s, tf_s0, ur_sz > 0);
    }

    /* S126-WO-34: GDI mode setters invalid values (StretchBltMode, ROP2, BkMode, PolyFillMode, TextAlign, ArcDir) */
    if (CASE("S126-WO-34.gdi_dib_blt_rop_stretch")) {
        HDC dc = CreateCompatibleDC(NULL);
        int sb0 = -1, sb99 = -1, r2_0 = -1, r2_17 = -1, bm0 = -1, bm99 = -1;
        int pf0 = -1, pf3 = -1, ad0 = -1, ad3 = -1;
        UINT ta_bad = 0;
        if (dc) {
            sb0 = SetStretchBltMode(dc, 0);
            sb99 = SetStretchBltMode(dc, 99);
            r2_0 = SetROP2(dc, 0);
            r2_17 = SetROP2(dc, 17);
            bm0 = SetBkMode(dc, 0);
            bm99 = SetBkMode(dc, 99);
            pf0 = SetPolyFillMode(dc, 0);
            pf3 = SetPolyFillMode(dc, 3);
            ta_bad = SetTextAlign(dc, 0xFFFFFFFFu);
            ad0 = SetArcDirection(dc, 0);
            ad3 = SetArcDirection(dc, 3);
            DeleteDC(dc);
        }
        g_ret = 1; g_err = 0;
        ROW("sb=%d/%d r2=%d/%d bm=%d/%d pf=%d/%d ta=%08X ad=%d/%d",
            sb0, sb99, r2_0, r2_17, bm0, bm99, pf0, pf3, (unsigned)ta_bad, ad0, ad3);
    }

    /* S126-WO-35: WIC PNG Encoder -> IStream -> Decoder roundtrip + invalid encoder GUID */
    if (CASE("S126-WO-35.wic_encoder_decoder_roundtrip")) {
        static const GUID clsid_wic = { 0xCACAF262u, 0x9370u, 0x4615u, { 0xA1, 0x3B, 0x9F, 0x55, 0x39, 0xDA, 0x4C, 0x0A } };
        static const GUID iid_wic   = { 0xEC5EC8A9u, 0xC395u, 0x4314u, { 0x9C, 0x77, 0x54, 0xD7, 0xA9, 0x35, 0xFF, 0x70 } };
        static const GUID fmt_png   = { 0x1B7CFAF4u, 0x713Fu, 0x473Cu, { 0xBB, 0xCD, 0x61, 0x37, 0x42, 0x5F, 0xAE, 0xAF } };
        static const GUID pf_bgra   = { 0x6FDDC324u, 0x4E03u, 0x4BFEu, { 0xB1, 0x85, 0x3D, 0x77, 0x76, 0x8D, 0xC9, 0x0F } };
        static const GUID fmt_bad   = { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_cre_enc)(void *, const GUID *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_enc_init)(void *, IStream *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_new_frm)(void *, void **, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_commit)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_frm_init)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_set_sz)(void *, UINT, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_set_pf)(void *, GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_wr_px)(void *, UINT, UINT, UINT, BYTE *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_dec_stm)(void *, IStream *, const GUID *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_frm)(void *, UINT, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_sz)(void *, UINT *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cp_px)(void *, const void *, UINT, UINT, BYTE *);
        void *fac = NULL, *enc = NULL, *frm = NULL, *dec = NULL, *dfrm = NULL, *benc = NULL;
        IStream *stm = NULL;
        HRESULT hcc = E_FAIL, hbad = E_FAIL, henc = E_FAIL, hdec = E_FAIL;
        UINT dw = 0, dh = 0;
        int px_eq = 0;

        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hcc = CoCreateInstance(&clsid_wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, &fac);
        if (SUCCEEDED(hcc) && fac) {
            hbad = ((fn_cre_enc)vtbl_of(fac)[8])(fac, &fmt_bad, NULL, &benc);
            if (benc) com_rel(benc);

            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                henc = ((fn_cre_enc)vtbl_of(fac)[8])(fac, &fmt_png, NULL, &enc);
                if (SUCCEEDED(henc) && enc) {
                    BYTE src_px[4 * 4 * 4];
                    int i;
                    GUID pf = pf_bgra;
                    for (i = 0; i < 64; i += 4) { src_px[i] = 0x10; src_px[i+1] = 0x80; src_px[i+2] = 0xE0; src_px[i+3] = 0xFF; }
                    henc = ((fn_enc_init)vtbl_of(enc)[3])(enc, stm, 2u /* WICBitmapEncoderNoCache */);
                    if (SUCCEEDED(henc)) henc = ((fn_new_frm)vtbl_of(enc)[10])(enc, &frm, NULL);
                    if (SUCCEEDED(henc) && frm) {
                        henc = ((fn_frm_init)vtbl_of(frm)[3])(frm, NULL);
                        if (SUCCEEDED(henc)) henc = ((fn_set_sz)vtbl_of(frm)[4])(frm, 4, 4);
                        if (SUCCEEDED(henc)) henc = ((fn_set_pf)vtbl_of(frm)[6])(frm, &pf);
                        if (SUCCEEDED(henc)) henc = ((fn_wr_px)vtbl_of(frm)[10])(frm, 4, 16, 64, src_px);
                        if (SUCCEEDED(henc)) henc = ((fn_commit)vtbl_of(frm)[12])(frm);
                        com_rel(frm);
                    }
                    if (SUCCEEDED(henc)) henc = ((fn_commit)vtbl_of(enc)[11])(enc);
                    com_rel(enc);

                    if (SUCCEEDED(henc)) {
                        LARGE_INTEGER zero;
                        typedef HRESULT (STDMETHODCALLTYPE *fn_seek)(IStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
                        zero.QuadPart = 0;
                        ((fn_seek)vtbl_of(stm)[5])(stm, zero, STREAM_SEEK_SET, NULL);
                        hdec = ((fn_dec_stm)vtbl_of(fac)[4])(fac, stm, NULL, 1u /* WICDecodeMetadataCacheOnLoad */, &dec);
                        if (SUCCEEDED(hdec) && dec) {
                            hdec = ((fn_get_frm)vtbl_of(dec)[13])(dec, 0, &dfrm);
                            if (SUCCEEDED(hdec) && dfrm) {
                                BYTE dst_px[64];
                                memset(dst_px, 0, sizeof dst_px);
                                ((fn_get_sz)vtbl_of(dfrm)[3])(dfrm, &dw, &dh);
                                if (SUCCEEDED(((fn_cp_px)vtbl_of(dfrm)[7])(dfrm, NULL, 16, 64, dst_px))) {
                                    px_eq = (dst_px[0] == 0x10 && dst_px[1] == 0x80 && dst_px[2] == 0xE0 && dst_px[3] == 0xFF);
                                }
                                com_rel(dfrm);
                            }
                            com_rel(dec);
                        }
                    }
                }
                com_rel(stm);
            }
            com_rel(fac);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("cc=%08lX bad=%08lX enc=%08lX dec=%08lX sz=%ux%u px=%d",
            (unsigned long)hcc, (unsigned long)hbad, (unsigned long)henc, (unsigned long)hdec, dw, dh, px_eq);
    }

    /* S126-WO-36: DirectWrite FontCollection FindFamilyName, FontFace GlyphIndices & TryGetFontTable */
    if (CASE("S126-WO-36.dwrite_glyphrun_fontface")) {
        static const GUID iid_dwf = { 0xB859EE5Au, 0xD838u, 0x4B5Bu, { 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(DWORD, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_col)(void *, void **, BOOL);
        typedef UINT32  (STDMETHODCALLTYPE *fn_cnt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_find)(void *, const WCHAR *, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_fam)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_fnt)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cre_ff)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ggi)(void *, const UINT32 *, UINT32, UINT16 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_tbl)(void *, UINT32, const void **, UINT32 *, void **, BOOL *);
        typedef void    (STDMETHODCALLTYPE *fn_rtbl)(void *, void *);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        fn_dwcf dwcf = hdw ? (fn_dwcf)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *col = NULL, *fam = NULL, *fnt = NULL, *ff = NULL;
        HRESULT hf = E_FAIL, hc = E_FAIL;
        BOOL ex_miss = TRUE, ex_head = FALSE, ex_zzzz = TRUE;
        UINT32 idx_m = 99, cnt = 0;
        int gi_ok = 0;

        if (dwcf) {
            hf = dwcf(0 /* DWRITE_FACTORY_TYPE_SHARED */, &iid_dwf, &fac);
            if (SUCCEEDED(hf) && fac) {
                hc = ((fn_get_col)vtbl_of(fac)[3])(fac, &col, FALSE);
                if (SUCCEEDED(hc) && col) {
                    cnt = ((fn_cnt)vtbl_of(col)[3])(col);
                    ((fn_find)vtbl_of(col)[5])(col, L"NoSuchFont_S126_XYZ", &idx_m, &ex_miss);
                    if (cnt > 0 && SUCCEEDED(((fn_get_fam)vtbl_of(col)[4])(col, 0, &fam)) && fam) {
                        if (SUCCEEDED(((fn_get_fnt)vtbl_of(fam)[5])(fam, 0, &fnt)) && fnt) {
                            if (SUCCEEDED(((fn_cre_ff)vtbl_of(fnt)[13])(fnt, &ff)) && ff) {
                                UINT32 cps[2] = { 'A', 'B' };
                                UINT16 gis[2] = { 0, 0 };
                                const void *td = NULL;
                                UINT32 tsz = 0;
                                void *tctx = NULL;
                                if (SUCCEEDED(((fn_ggi)vtbl_of(ff)[11])(ff, cps, 2, gis))) {
                                    gi_ok = (gis[0] != 0 && gis[1] != 0 && gis[0] != gis[1]);
                                }
                                /* 'head' in little-endian OpenType tag: 'h'|'e'<<8|'a'<<16|'d'<<24 */
                                if (SUCCEEDED(((fn_tbl)vtbl_of(ff)[12])(ff, 0x64616568u, &td, &tsz, &tctx, &ex_head)) && ex_head) {
                                    ((fn_rtbl)vtbl_of(ff)[13])(ff, tctx);
                                }
                                ((fn_tbl)vtbl_of(ff)[12])(ff, 0x5A5A5A5Au, &td, &tsz, &tctx, &ex_zzzz);
                                com_rel(ff);
                            }
                            com_rel(fnt);
                        }
                        com_rel(fam);
                    }
                    com_rel(col);
                }
                com_rel(fac);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("f=%08lX c=%08lX cnt=%d miss=%d/%u gi=%d head=%d zzzz=%d",
            (unsigned long)hf, (unsigned long)hc, cnt > 0, ex_miss ? 1 : 0, (unsigned)idx_m,
            gi_ok, ex_head ? 1 : 0, ex_zzzz ? 1 : 0);
    }

    /* S126-WO-37: GDI+ SaveGraphics/RestoreGraphics, Clip empty/infinite, CreateFontFamilyFromName missing */
    if (CASE("S126-WO-37.gdip_graphics_state_clip_xform")) {
        typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } S126_GSI;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const S126_GSI *, void *);
        typedef void (WINAPI *fn_shut)(ULONG_PTR);
        typedef int (WINAPI *fn_cre_bmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *fn_cre_gfx)(void *, void **);
        typedef int (WINAPI *fn_del_img)(void *);
        typedef int (WINAPI *fn_del_gfx)(void *);
        typedef int (WINAPI *fn_save)(void *, UINT32 *);
        typedef int (WINAPI *fn_rest)(void *, UINT32);
        typedef int (WINAPI *fn_clipr)(void *, INT, INT, INT, INT, int);
        typedef int (WINAPI *fn_iscl)(void *, BOOL *);
        typedef int (WINAPI *fn_rstcl)(void *);
        typedef int (WINAPI *fn_ffam)(const WCHAR *, void *, void **);
        HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
        fn_start   gp_start = hgp ? (fn_start)GET(hgp, "GdiplusStartup") : NULL;
        fn_shut    gp_shut  = hgp ? (fn_shut)GET(hgp, "GdiplusShutdown") : NULL;
        fn_cre_bmp gp_bmp   = hgp ? (fn_cre_bmp)GET(hgp, "GdipCreateBitmapFromScan0") : NULL;
        fn_cre_gfx gp_gfx   = hgp ? (fn_cre_gfx)GET(hgp, "GdipGetImageGraphicsContext") : NULL;
        fn_del_img gp_dimg  = hgp ? (fn_del_img)GET(hgp, "GdipDisposeImage") : NULL;
        fn_del_gfx gp_dgfx  = hgp ? (fn_del_gfx)GET(hgp, "GdipDeleteGraphics") : NULL;
        fn_save    gp_save  = hgp ? (fn_save)GET(hgp, "GdipSaveGraphics") : NULL;
        fn_rest    gp_rest  = hgp ? (fn_rest)GET(hgp, "GdipRestoreGraphics") : NULL;
        fn_clipr   gp_clip  = hgp ? (fn_clipr)GET(hgp, "GdipSetClipRectI") : NULL;
        fn_iscl    gp_emp   = hgp ? (fn_iscl)GET(hgp, "GdipIsClipEmpty") : NULL;
        fn_iscl    gp_inf   = hgp ? (fn_iscl)GET(hgp, "GdipIsInfiniteClip") : NULL;
        fn_rstcl   gp_rclip = hgp ? (fn_rstcl)GET(hgp, "GdipResetClip") : NULL;
        fn_ffam    gp_ffam  = hgp ? (fn_ffam)GET(hgp, "GdipCreateFontFamilyFromName") : NULL;
        ULONG_PTR tok = 0;
        S126_GSI si = { 1, NULL, FALSE, FALSE };
        int s_inf0 = -1, s_emp1 = -1, s_inf1 = -1, s_rst = -1, s_r0 = -1, s_r99 = -1, s_ff = -1;
        BOOL b_inf0 = FALSE, b_emp1 = FALSE, b_inf1 = FALSE, b_inf2 = FALSE;

        if (gp_start && gp_shut && gp_start(&tok, &si, NULL) == 0) {
            void *bmp = NULL, *gfx = NULL, *ff = NULL;
            if (gp_bmp && gp_gfx && gp_bmp(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp) {
                if (gp_gfx(bmp, &gfx) == 0 && gfx) {
                    UINT32 st = 0;
                    if (gp_inf) gp_inf(gfx, &b_inf0);
                    if (gp_save) gp_save(gfx, &st);
                    if (gp_clip) gp_clip(gfx, 0, 0, 0, 0, 0 /* CombineModeReplace */);
                    if (gp_emp) gp_emp(gfx, &b_emp1);
                    if (gp_inf) gp_inf(gfx, &b_inf1);
                    if (gp_rest) {
                        s_r0 = gp_rest(gfx, 0);
                        s_r99 = gp_rest(gfx, 99999u);
                        s_rst = gp_rest(gfx, st);
                    }
                    if (gp_rclip) gp_rclip(gfx);
                    if (gp_inf) gp_inf(gfx, &b_inf2);
                    s_inf0 = b_inf0 ? 1 : 0; s_emp1 = b_emp1 ? 1 : 0; s_inf1 = b_inf1 ? 1 : 0;
                    if (gp_dgfx) gp_dgfx(gfx);
                }
                if (gp_dimg) gp_dimg(bmp);
            }
            if (gp_ffam) s_ff = gp_ffam(L"NoSuchFont_S126_XYZ", NULL, &ff);
            gp_shut(tok);
        }
        g_ret = 1; g_err = 0;
        ROW("inf0=%d emp1=%d inf1=%d inf2=%d rest=%d/%d/%d ffmiss=%d",
            s_inf0, s_emp1, s_inf1, b_inf2 ? 1 : 0, s_r0, s_r99, s_rst, s_ff);
    }
}

/* ==== Group 7: COM/OLE, Variant, Storage, Shlwapi, Shell, GIT, IShellLink, IUri (S126-WO-38..46) ==== */

static void grp_wo_com_ole_shell_shl(int arg)
{
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    HMODULE hsh32 = LoadLibraryW(L"shell32.dll");
    HMODULE hurl = LoadLibraryW(L"urlmon.dll");
    (void)arg;

    /* S126-WO-38: LoadTypeLib missing, SysAllocStringLen(NULL,5)/ByteLen(NULL,5), SafeArray metadata */
    if (CASE("S126-WO-38.ole_dispatch_bstr_sa_meta")) {
        ITypeLib *tl = NULL;
        HRESULT h_tl = LoadTypeLib(L"C:\\s126_no_such_tlb.tlb", &tl);
        BSTR b1 = SysAllocStringLen(NULL, 5);
        BSTR b2 = SysAllocStringByteLen(NULL, 5);
        UINT l1 = SysStringLen(b1), bl1 = SysStringByteLen(b1);
        UINT l2 = SysStringLen(b2), bl2 = SysStringByteLen(b2);
        SAFEARRAYBOUND bnd = { 3, -2 };
        SAFEARRAY *sa_v = SafeArrayCreate(VT_VARIANT, 1, &bnd);
        SAFEARRAY *sa_b = SafeArrayCreate(VT_BSTR, 1, &bnd);
        VARTYPE vt_v = 0, vt_b = 0;
        UINT es_v = 0, es_b = 0, dim_v = 0;
        LONG lb = 0, ub = 0;

        if (sa_v) {
            SafeArrayGetVartype(sa_v, &vt_v);
            es_v = SafeArrayGetElemsize(sa_v);
            dim_v = SafeArrayGetDim(sa_v);
            SafeArrayGetLBound(sa_v, 1, &lb);
            SafeArrayGetUBound(sa_v, 1, &ub);
            SafeArrayDestroy(sa_v);
        }
        if (sa_b) {
            SafeArrayGetVartype(sa_b, &vt_b);
            es_b = SafeArrayGetElemsize(sa_b);
            SafeArrayDestroy(sa_b);
        }
        if (b1) SysFreeString(b1);
        if (b2) SysFreeString(b2);
        g_ret = 1; g_err = 0;
        ROW("tl=%08lX b1=%u/%u b2=%u/%u sav=%u/%u/%u/%ld..%ld sab=%u/%u",
            (unsigned long)h_tl, l1, bl1, l2, bl2,
            (unsigned)vt_v, es_v == sizeof(VARIANT), dim_v, lb, ub,
            (unsigned)vt_b, es_b == sizeof(BSTR));
    }

    /* S126-WO-39: VariantCopyInd self-alias, VarAnd/VarOr/VarNot 3-valued VT_NULL, VarNeg/VarAbs INT_MIN */
    if (CASE("S126-WO-39.ole_variant_misc_helpers")) {
        VARIANT v_self, v_null, v_t, v_f, v_imin, v_smin, res;
        LONG lv = 777;
        HRESULT h_ci, h_and_f, h_and_t, h_or_t, h_or_f, h_not_n, h_neg, h_abs;
        int ci_vt, ci_val, af_vt, af_val, at_vt, ot_vt, ot_val, of_vt, nn_vt, neg_vt, neg_eq = 0, abs_vt, abs_val = 0;

        VariantInit(&v_self); v_self.vt = VT_BYREF | VT_I4; v_self.plVal = &lv;
        h_ci = VariantCopyInd(&v_self, &v_self);
        ci_vt = (int)v_self.vt; ci_val = (v_self.vt == VT_I4) ? (int)v_self.lVal : -1;

        VariantInit(&v_null); v_null.vt = VT_NULL;
        VariantInit(&v_t); v_t.vt = VT_BOOL; v_t.boolVal = VARIANT_TRUE;
        VariantInit(&v_f); v_f.vt = VT_BOOL; v_f.boolVal = VARIANT_FALSE;

        VariantInit(&res); h_and_f = VarAnd(&v_null, &v_f, &res); af_vt = res.vt; af_val = (res.vt == VT_BOOL) ? (int)res.boolVal : 0; VariantClear(&res);
        VariantInit(&res); h_and_t = VarAnd(&v_null, &v_t, &res); at_vt = res.vt; VariantClear(&res);
        VariantInit(&res); h_or_t  = VarOr(&v_null, &v_t, &res);  ot_vt = res.vt; ot_val = (res.vt == VT_BOOL) ? (int)res.boolVal : 0; VariantClear(&res);
        VariantInit(&res); h_or_f  = VarOr(&v_null, &v_f, &res);  of_vt = res.vt; VariantClear(&res);
        VariantInit(&res); h_not_n = VarNot(&v_null, &res);       nn_vt = res.vt; VariantClear(&res);

        VariantInit(&v_imin); v_imin.vt = VT_I4; v_imin.lVal = INT_MIN;
        VariantInit(&res); h_neg = VarNeg(&v_imin, &res);
        neg_vt = res.vt;
        if (res.vt == VT_R8) neg_eq = (res.dblVal == 2147483648.0);
        else if (res.vt == VT_I8) neg_eq = (res.llVal == 2147483648LL);
        VariantClear(&res);

        VariantInit(&v_smin); v_smin.vt = VT_I2; v_smin.iVal = -32768;
        VariantInit(&res); h_abs = VarAbs(&v_smin, &res);
        abs_vt = res.vt;
        if (res.vt == VT_I4) abs_val = (int)res.lVal;
        VariantClear(&res);

        g_ret = 1; g_err = 0;
        ROW("ci=%08lX/%d/%d and=%08lX/%d/%d,%08lX/%d or=%08lX/%d/%d,%08lX/%d not=%08lX/%d neg=%08lX/%d/%d abs=%08lX/%d/%d",
            (unsigned long)h_ci, ci_vt, ci_val,
            (unsigned long)h_and_f, af_vt, af_val, (unsigned long)h_and_t, at_vt,
            (unsigned long)h_or_t, ot_vt, ot_val, (unsigned long)h_or_f, of_vt,
            (unsigned long)h_not_n, nn_vt,
            (unsigned long)h_neg, neg_vt, neg_eq, (unsigned long)h_abs, abs_vt, abs_val);
    }

    /* S126-WO-40: StgCreateDocfileOnILockBytes + StgIsStorageILockBytes + dup/missing/rename/destroy/Stat */
    if (CASE("S126-WO-40.ole_stg_memory_lockbytes")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cs)(IStorage *, const WCHAR *, DWORD, DWORD, DWORD, IStream **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_os)(IStorage *, const WCHAR *, void *, DWORD, DWORD, IStream **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ren)(IStorage *, const WCHAR *, const WCHAR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_del)(IStorage *, const WCHAR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_stat)(IStorage *, STATSTG *, DWORD);
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        HRESULT h_is0 = E_FAIL, h_cr = E_FAIL, h_is1 = E_FAIL, h_s1 = E_FAIL, h_dup = E_FAIL;
        HRESULT h_miss = E_FAIL, h_ren = E_FAIL, h_del = E_FAIL, h_stat = E_FAIL;
        int st_name_null = -1;

        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
            h_is0 = StgIsStorageILockBytes(lb);
            h_cr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            if (SUCCEEDED(h_cr) && stg) {
                IStream *s1 = NULL, *s2 = NULL;
                STATSTG st;
                h_is1 = StgIsStorageILockBytes(lb);
                h_s1 = ((fn_cs)vtbl_of(stg)[3])(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1);
                if (s1) com_rel(s1);
                h_dup = ((fn_cs)vtbl_of(stg)[3])(stg, L"S1", STGM_FAILIFTHERE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
                if (s2) com_rel(s2);
                h_miss = ((fn_os)vtbl_of(stg)[4])(stg, L"NoSuch", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s2);
                if (s2) com_rel(s2);
                h_ren = ((fn_ren)vtbl_of(stg)[13])(stg, L"S1", L"S2");
                h_del = ((fn_del)vtbl_of(stg)[12])(stg, L"S2");
                memset(&st, 0, sizeof st);
                h_stat = ((fn_stat)vtbl_of(stg)[17])(stg, &st, STATFLAG_NONAME);
                st_name_null = (st.pwcsName == NULL);
                if (st.pwcsName) CoTaskMemFree(st.pwcsName);
                com_rel(stg);
            }
            com_rel(lb);
        }
        g_ret = 1; g_err = 0;
        ROW("is0=%08lX cr=%08lX is1=%08lX s1=%08lX dup=%08lX miss=%08lX ren=%08lX del=%08lX stat=%08lX/%d",
            (unsigned long)h_is0, (unsigned long)h_cr, (unsigned long)h_is1,
            (unsigned long)h_s1, (unsigned long)h_dup, (unsigned long)h_miss,
            (unsigned long)h_ren, (unsigned long)h_del, (unsigned long)h_stat, st_name_null);
    }

    /* S126-WO-41: Shlwapi PathIsRelativeW, PathStripToRootW, PathCommonPrefixW, PathRelativePathToW, PathQuoteSpacesW */
    if (CASE("S126-WO-41.shlwapi_path_extra_edge")) {
        typedef BOOL (WINAPI *fn_isrel)(PCWSTR);
        typedef BOOL (WINAPI *fn_strip)(PWSTR);
        typedef int  (WINAPI *fn_comm)(PCWSTR, PCWSTR, PWSTR);
        typedef BOOL (WINAPI *fn_relto)(PWSTR, PCWSTR, DWORD, PCWSTR, DWORD);
        typedef void (WINAPI *fn_qsp)(PWSTR);
        fn_isrel isrel = hshl ? (fn_isrel)GET(hshl, "PathIsRelativeW") : NULL;
        fn_strip strip = hshl ? (fn_strip)GET(hshl, "PathStripToRootW") : NULL;
        fn_comm  comm  = hshl ? (fn_comm)GET(hshl, "PathCommonPrefixW") : NULL;
        fn_relto relto = hshl ? (fn_relto)GET(hshl, "PathRelativePathToW") : NULL;
        fn_qsp   qsp   = hshl ? (fn_qsp)GET(hshl, "PathQuoteSpacesW") : NULL;
        fn_qsp   uqsp  = hshl ? (fn_qsp)GET(hshl, "PathUnquoteSpacesW") : NULL;
        int r_emp = -1, r_sl = -1, r_cd = -1, r_cs = -1, r_ca = -1, r_unc = -1;
        int st1 = -1, st2 = -1, st3 = -1, cp1 = -1, cp2 = -1, rt1 = -1, rt2 = -1;
        char s_st1[32] = "-", s_st2[32] = "-", s_rt1[32] = "-", s_q1[32] = "-", s_uq1[32] = "-";

        if (isrel && strip && comm && relto && qsp && uqsp) {
            WCHAR b[MAX_PATH];
            r_emp = isrel(L"") ? 1 : 0;
            r_sl  = isrel(L"\\a") ? 1 : 0;
            r_cd  = isrel(L"C:") ? 1 : 0;
            r_cs  = isrel(L"C:\\") ? 1 : 0;
            r_ca  = isrel(L"C:a") ? 1 : 0;
            r_unc = isrel(L"\\\\srv\\sh") ? 1 : 0;

            wcscpy(b, L"C:\\a\\b"); st1 = strip(b) ? 1 : 0; w_to_ascii(b, s_st1, 32);
            wcscpy(b, L"\\\\srv\\sh\\a"); st2 = strip(b) ? 1 : 0; w_to_ascii(b, s_st2, 32);
            wcscpy(b, L"rel\\a"); st3 = strip(b) ? 1 : 0;

            cp1 = comm(L"C:\\a\\b", L"C:\\a\\c", b);
            cp2 = comm(L"C:\\ab", L"C:\\ac", b);

            rt1 = relto(b, L"C:\\a\\b", FILE_ATTRIBUTE_DIRECTORY, L"C:\\a\\c\\f.txt", 0) ? 1 : 0;
            w_to_ascii(b, s_rt1, 32);
            rt2 = relto(b, L"C:\\a", FILE_ATTRIBUTE_DIRECTORY, L"D:\\a", FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;

            wcscpy(b, L"a b"); qsp(b); w_to_ascii(b, s_q1, 32);
            uqsp(b); w_to_ascii(b, s_uq1, 32);
        }
        g_ret = 1; g_err = 0;
        ROW("rel=%d/%d/%d/%d/%d/%d st=%d/%s,%d/%s,%d cp=%d/%d rt=%d/%s,%d q=%s/%s",
            r_emp, r_sl, r_cd, r_cs, r_ca, r_unc, st1, s_st1, st2, s_st2, st3,
            cp1, cp2, rt1, s_rt1, rt2, s_q1, s_uq1);
    }

    /* S126-WO-42: StrToInt64ExW hex/ws/sign, StrCmpLogicalW, StrFormatKBSizeW, SHStrDupW(NULL) */
    if (CASE("S126-WO-42.shlwapi_str_format_conv")) {
        typedef BOOL (WINAPI *fn_s2i64)(PCWSTR, DWORD, LONGLONG *);
        typedef int  (WINAPI *fn_cmplog)(PCWSTR, PCWSTR);
        typedef PWSTR (WINAPI *fn_kb)(LONGLONG, PWSTR, UINT);
        typedef HRESULT (WINAPI *fn_dup)(PCWSTR, WCHAR **);
        fn_s2i64 s2i = hshl ? (fn_s2i64)GET(hshl, "StrToInt64ExW") : NULL;
        fn_cmplog cl = hshl ? (fn_cmplog)GET(hshl, "StrCmpLogicalW") : NULL;
        fn_kb kb     = hshl ? (fn_kb)GET(hshl, "StrFormatKBSizeW") : NULL;
        fn_dup sdup  = hshl ? (fn_dup)GET(hshl, "SHStrDupW") : NULL;
        LONGLONG v1 = -1, v2 = -1, v3 = -1, v4 = -1;
        int o1 = -1, o2 = -1, o3 = -1, o4 = -1, c1 = 0, c2 = 0;
        HRESULT hdup = E_FAIL;
        char skb0[32] = "-", skb1[32] = "-";

        if (s2i && cl && kb && sdup) {
            WCHAR b[32];
            WCHAR *out = NULL;
            o1 = s2i(L"  0x10", 1 /* STIF_SUPPORT_HEX */, &v1) ? 1 : 0;
            o2 = s2i(L"+0x10", 1, &v2) ? 1 : 0;
            o3 = s2i(L"-0x10", 1, &v3) ? 1 : 0;
            o4 = s2i(L"", 1, &v4) ? 1 : 0;
            c1 = cl(L"file2", L"file10"); if (c1 < 0) c1 = -1; else if (c1 > 0) c1 = 1;
            c2 = cl(L"001", L"1");       if (c2 < 0) c2 = -1; else if (c2 > 0) c2 = 1;
            kb(0, b, 32); w_to_ascii(b, skb0, 32);
            kb(1, b, 32); w_to_ascii(b, skb1, 32);
            hdup = sdup(NULL, &out);
            if (out) CoTaskMemFree(out);
        }
        g_ret = 1; g_err = 0;
        ROW("i64=%d/%lld,%d/%lld,%d/%lld,%d cmp=%d/%d kb=%s|%s dup0=%08lX",
            o1, (long long)v1, o2, (long long)v2, o3, (long long)v3, o4,
            c1, c2, skb0, skb1, (unsigned long)hdup);
    }

    /* S126-WO-43: SHGetFolderPathW invalid CSIDL, SHGetSpecialFolderPathW, SHParseDisplayName, ILIsEqual/ILIsParent */
    if (CASE("S126-WO-43.shell_shgetfolder_parse_idlist")) {
        typedef HRESULT (WINAPI *fn_shgfp)(HWND, int, HANDLE, DWORD, LPWSTR);
        typedef BOOL    (WINAPI *fn_shgsfp)(HWND, LPWSTR, int, BOOL);
        typedef HRESULT (WINAPI *fn_shpdn)(PCWSTR, void *, void **, DWORD, DWORD *);
        typedef BOOL    (WINAPI *fn_ileq)(const void *, const void *);
        typedef BOOL    (WINAPI *fn_ilpar)(const void *, const void *, BOOL);
        typedef void    (WINAPI *fn_ilfree)(void *);
        fn_shgfp  gfp  = hsh32 ? (fn_shgfp)GET(hsh32, "SHGetFolderPathW") : NULL;
        fn_shgsfp gsfp = hsh32 ? (fn_shgsfp)GET(hsh32, "SHGetSpecialFolderPathW") : NULL;
        fn_shpdn  pdn  = hsh32 ? (fn_shpdn)GET(hsh32, "SHParseDisplayName") : NULL;
        fn_ileq   ileq = hsh32 ? (fn_ileq)GET(hsh32, "ILIsEqual") : NULL;
        fn_ilpar  ilp  = hsh32 ? (fn_ilpar)GET(hsh32, "ILIsParent") : NULL;
        fn_ilfree ilf  = hsh32 ? (fn_ilfree)GET(hsh32, "ILFree") : NULL;
        HRESULT h_bad = E_FAIL, h_ok = E_FAIL, h_p1 = E_FAIL, h_pmiss = E_FAIL;
        int o_sfp_bad = -1, eq_self = -1, par_dir = -1;
        WCHAR buf[MAX_PATH], sub[MAX_PATH];

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (gfp) {
            h_bad = gfp(NULL, 0x7FFF | 0x8000 /* CSIDL_FLAG_CREATE */, NULL, 0, buf);
            h_ok  = gfp(NULL, 0x001C /* CSIDL_LOCAL_APPDATA */ | 0x4000 /* DONT_VERIFY */, NULL, 0, buf);
        }
        if (gsfp) o_sfp_bad = gsfp(NULL, buf, 0x7FFF, FALSE) ? 1 : 0;
        if (pdn && ileq && ilp && ilf) {
            void *p1 = NULL, *p2 = NULL, *pm = NULL;
            path_in(sub, L"ilsub");
            CreateDirectoryW(sub, NULL);
            h_p1 = pdn(g_dir, NULL, &p1, 0, NULL);
            if (SUCCEEDED(h_p1) && p1) {
                eq_self = ileq(p1, p1) ? 1 : 0;
                if (SUCCEEDED(pdn(sub, NULL, &p2, 0, NULL)) && p2) {
                    par_dir = ilp(p1, p2, TRUE) ? 1 : 0;
                    ilf(p2);
                }
                ilf(p1);
            }
            h_pmiss = pdn(L"C:\\s126_no_such_dir_xyz_999", NULL, &pm, 0, NULL);
            if (pm) ilf(pm);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("gfp=%08lX/%08lX sfpbad=%d pdn=%08lX/%d/%d miss=%08lX",
            (unsigned long)h_bad, (unsigned long)h_ok, o_sfp_bad,
            (unsigned long)h_p1, eq_self, par_dir, (unsigned long)h_pmiss);
    }

    /* S126-WO-44: IGlobalInterfaceTable Register/Get/Revoke/DoubleRevoke + CoCreateFreeThreadedMarshaler */
    if (CASE("S126-WO-44.com_git_and_ftm")) {
        static const GUID clsid_git = { 0x00000323u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID iid_git   = { 0x00000146u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID iid_stm   = { 0x0000000Cu, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID iid_mar   = { 0x00000003u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_reg)(void *, IUnknown *, const GUID *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_rev)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get)(void *, DWORD, const GUID *, void **);
        void *git = NULL, *got = NULL, *mar = NULL;
        IStream *stm = NULL;
        IUnknown *ftm = NULL;
        DWORD cookie = 0;
        HRESULT hcc = E_FAIL, hreg = E_FAIL, hget = E_FAIL, hrev1 = E_FAIL, hrev2 = E_FAIL, hget2 = E_FAIL, hftm = E_FAIL, hqim = E_FAIL;

        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hcc = CoCreateInstance(&clsid_git, NULL, CLSCTX_INPROC_SERVER, &iid_git, &git);
        if (SUCCEEDED(hcc) && git && SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
            hreg = ((fn_reg)vtbl_of(git)[3])(git, (IUnknown *)stm, &iid_stm, &cookie);
            if (SUCCEEDED(hreg)) {
                hget = ((fn_get)vtbl_of(git)[5])(git, cookie, &iid_stm, &got);
                if (got) com_rel(got);
                hrev1 = ((fn_rev)vtbl_of(git)[4])(git, cookie);
                hrev2 = ((fn_rev)vtbl_of(git)[4])(git, cookie);
                got = NULL;
                hget2 = ((fn_get)vtbl_of(git)[5])(git, cookie, &iid_stm, &got);
                if (got) com_rel(got);
            }
            com_rel(stm);
        }
        if (git) com_rel(git);

        hftm = CoCreateFreeThreadedMarshaler(NULL, &ftm);
        if (SUCCEEDED(hftm) && ftm) {
            hqim = com_qi(ftm, &iid_mar, &mar);
            if (mar) com_rel(mar);
            com_rel(ftm);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("cc=%08lX reg=%08lX/%d get=%08lX rev=%08lX/%08lX get2=%08lX ftm=%08lX/%08lX",
            (unsigned long)hcc, (unsigned long)hreg, cookie != 0,
            (unsigned long)hget, (unsigned long)hrev1, (unsigned long)hrev2, (unsigned long)hget2,
            (unsigned long)hftm, (unsigned long)hqim);
    }

    /* S126-WO-45: IShellLinkW + IPersistFile Save/Load roundtrip */
    if (CASE("S126-WO-45.ole_ishelllink_persist")) {
        static const GUID clsid_lnk = { 0x00021401u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID iid_slw   = { 0x000214F9u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID iid_pf    = { 0x0000010Bu, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_setp)(void *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_geta)(void *, LPWSTR, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sethk)(void *, WORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gethk)(void *, WORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_setsc)(void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_getsc)(void *, int *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_save)(void *, LPCOLESTR, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_load)(void *, LPCOLESTR, DWORD);
        void *sl = NULL, *pf = NULL, *sl2 = NULL, *pf2 = NULL;
        WCHAR lnk[MAX_PATH], args_out[64] = { 0 };
        HRESULT hcc = E_FAIL, hsave = E_FAIL, hload = E_FAIL;
        WORD hk = 0;
        int sc = 0, args_eq = 0;

        path_in(lnk, L"test_s126.lnk");
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hcc = CoCreateInstance(&clsid_lnk, NULL, CLSCTX_INPROC_SERVER, &iid_slw, &sl);
        if (SUCCEEDED(hcc) && sl) {
            ((fn_setp)vtbl_of(sl)[20])(sl, L"C:\\Windows\\System32\\cmd.exe");
            ((fn_setp)vtbl_of(sl)[11])(sl, L"/c echo hi");
            ((fn_sethk)vtbl_of(sl)[13])(sl, 0x0241u /* CTRL+A */);
            ((fn_setsc)vtbl_of(sl)[15])(sl, SW_SHOWMAXIMIZED);
            if (SUCCEEDED(com_qi(sl, &iid_pf, &pf)) && pf) {
                hsave = ((fn_save)vtbl_of(pf)[6])(pf, lnk, TRUE);
                com_rel(pf);
            }
            com_rel(sl);
        }
        if (SUCCEEDED(hsave) && SUCCEEDED(CoCreateInstance(&clsid_lnk, NULL, CLSCTX_INPROC_SERVER, &iid_slw, &sl2)) && sl2) {
            if (SUCCEEDED(com_qi(sl2, &iid_pf, &pf2)) && pf2) {
                hload = ((fn_load)vtbl_of(pf2)[5])(pf2, lnk, STGM_READ);
                if (SUCCEEDED(hload)) {
                    ((fn_geta)vtbl_of(sl2)[10])(sl2, args_out, 64);
                    args_eq = (wcscmp(args_out, L"/c echo hi") == 0);
                    ((fn_gethk)vtbl_of(sl2)[12])(sl2, &hk);
                    ((fn_getsc)vtbl_of(sl2)[14])(sl2, &sc);
                }
                com_rel(pf2);
            }
            com_rel(sl2);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("cc=%08lX save=%08lX load=%08lX args=%d hk=%04X sc=%d",
            (unsigned long)hcc, (unsigned long)hsave, (unsigned long)hload, args_eq, (unsigned)hk, sc);
    }

    /* S126-WO-46: urlmon CreateUri / IUri canonicalization & component getters */
    if (CASE("S126-WO-46.urlmon_uri_create_iuri")) {
        typedef HRESULT (WINAPI *fn_curi)(LPCWSTR, DWORD, DWORD_PTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_getb)(void *, BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_getd)(void *, DWORD *);
        fn_curi curi = hurl ? (fn_curi)GET(hurl, "CreateUri") : NULL;
        void *u1 = NULL, *u2 = NULL, *ub = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, hb = E_FAIL;
        DWORD port = 0, scheme = 0;
        char shost[32] = "-", spath[32] = "-", sqry[32] = "-", sfrg[32] = "-", sfpath[48] = "-";

        if (curi) {
            h1 = curi(L"http://user:pass@example.com:8080/a/../b?q=1#frag", 0x00000002u /* Uri_CREATE_CANONICALIZE */, 0, &u1);
            if (SUCCEEDED(h1) && u1) {
                BSTR b = NULL;
                if (SUCCEEDED(((fn_getb)vtbl_of(u1)[13])(u1, &b)) && b) { w_to_ascii(b, shost, 32); SysFreeString(b); b = NULL; }
                if (SUCCEEDED(((fn_getb)vtbl_of(u1)[15])(u1, &b)) && b) { w_to_ascii(b, spath, 32); SysFreeString(b); b = NULL; }
                if (SUCCEEDED(((fn_getb)vtbl_of(u1)[17])(u1, &b)) && b) { w_to_ascii(b, sqry, 32);  SysFreeString(b); b = NULL; }
                if (SUCCEEDED(((fn_getb)vtbl_of(u1)[12])(u1, &b)) && b) { w_to_ascii(b, sfrg, 32);  SysFreeString(b); b = NULL; }
                ((fn_getd)vtbl_of(u1)[23])(u1, &port);
                ((fn_getd)vtbl_of(u1)[24])(u1, &scheme);
                com_rel(u1);
            }
            h2 = curi(L"file:///C:/dir/a%20b.txt", 0x00000002u, 0, &u2);
            if (SUCCEEDED(h2) && u2) {
                BSTR b = NULL;
                if (SUCCEEDED(((fn_getb)vtbl_of(u2)[15])(u2, &b)) && b) { w_to_ascii(b, sfpath, 48); SysFreeString(b); }
                com_rel(u2);
            }
            hb = curi(L":::", 0, 0, &ub);
            if (ub) com_rel(ub);
        }
        g_ret = 1; g_err = 0;
        ROW("h1=%08lX/%s:%lu/s=%lu%s%s%s h2=%08lX/%s hb=%08lX",
            (unsigned long)h1, shost, (unsigned long)port, (unsigned long)scheme, spath, sqry, sfrg,
            (unsigned long)h2, sfpath, (unsigned long)hb);
    }
}

/* ==== Group 8: Winsock, WinHTTP, WinINet, BCrypt, Crypt32, Security, IPHLPAPI (S126-WO-47..55) ==== */

typedef struct {
    ULONG cbSize;
    ULONG dwInfoVersion;
    BYTE *pbNonce;
    ULONG cbNonce;
    BYTE *pbAuthData;
    ULONG cbAuthData;
    BYTE *pbTag;
    ULONG cbTag;
    BYTE *pbMacContext;
    ULONG cbMacContext;
    ULONG cbAAD;
    ULONGLONG cbData;
    ULONG dwFlags;
} S126_BCRYPT_GCM_INFO;

static void grp_wo_net_http_crypto_sec(int arg)
{
    WSADATA wd;
    int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    (void)arg;

    /* S126-WO-47: getsockopt/setsockopt optlen small/large, SO_TYPE setsockopt, TCP_NODELAY on UDP, WSAAddressToStringW shortbuf */
    if (CASE("S126-WO-47.wsa_sockopt_len_and_addr")) {
        SOCKET st = wsa_ok ? socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) : INVALID_SOCKET;
        SOCKET su = wsa_ok ? socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) : INVALID_SOCKET;
        int r_gs2 = -9, r_gs8 = -9, r_ss2 = -9, r_sot = -9, r_ndu = -9, r_a2s1 = -9, r_a2s2 = -9;
        int e_gs2 = 0, e_ss2 = 0, e_sot = 0, e_ndu = 0, e_a2s1 = 0;
        DWORD alen1 = 4, alen2 = 32;
        char sa[32] = "-";

        if (st != INVALID_SOCKET) {
            int buf[2] = { 65536, 0 };
            int l2 = 2, l8 = 8;
            r_gs2 = getsockopt(st, SOL_SOCKET, SO_RCVBUF, (char *)buf, &l2); e_gs2 = WSAGetLastError();
            r_gs8 = getsockopt(st, SOL_SOCKET, SO_RCVBUF, (char *)buf, &l8);
            r_ss2 = setsockopt(st, SOL_SOCKET, SO_RCVBUF, (const char *)buf, 2); e_ss2 = WSAGetLastError();
            r_sot = setsockopt(st, SOL_SOCKET, SO_TYPE, (const char *)buf, 4); e_sot = WSAGetLastError();
            closesocket(st);
        }
        if (su != INVALID_SOCKET) {
            int on = 1;
            r_ndu = setsockopt(su, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, 4); e_ndu = WSAGetLastError();
            closesocket(su);
        }
        if (wsa_ok) {
            struct sockaddr_in sin;
            WCHAR abuf[32];
            memset(&sin, 0, sizeof sin);
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(0x7F000001u);
            sin.sin_port = htons(8080);
            r_a2s1 = WSAAddressToStringW((LPSOCKADDR)&sin, sizeof sin, NULL, abuf, &alen1); e_a2s1 = WSAGetLastError();
            r_a2s2 = WSAAddressToStringW((LPSOCKADDR)&sin, sizeof sin, NULL, abuf, &alen2);
            if (r_a2s2 == 0) w_to_ascii(abuf, sa, 32);
        }
        g_ret = 1; g_err = 0;
        ROW("gs2=%d/%d gs8=%d ss2=%d/%d sot=%d/%d ndu=%d/%d a2s=%d/%d/%lu,%d/%s",
            r_gs2, e_gs2, r_gs8, r_ss2, e_ss2, r_sot, e_sot, r_ndu, e_ndu,
            r_a2s1, e_a2s1, (unsigned long)alen1, r_a2s2, sa);
    }

    /* S126-WO-48: TCP loopback MSG_PEEK, recv(0), scatter-gather WSARecv, short getpeername, shutdown(SD_SEND)->EOF */
    if (CASE("S126-WO-48.wsa_loopback_recv_peek_oob")) {
        SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET, acc = INVALID_SOCKET;
        int n_peek = -9, n_r0 = -9, n_sg = -9, r_gp_sm = -9, e_gp_sm = 0, n_eof = -9;
        char got[8] = "-";

        if (wsa_ok) {
            struct sockaddr_in sin;
            int slen = sizeof sin;
            srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            memset(&sin, 0, sizeof sin);
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(0x7F000001u);
            sin.sin_port = 0;
            if (srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sin, sizeof sin) == 0 &&
                listen(srv, 1) == 0 && getsockname(srv, (struct sockaddr *)&sin, &slen) == 0) {
                cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sin, sizeof sin) == 0) {
                    acc = accept(srv, NULL, NULL);
                    if (acc != INVALID_SOCKET) {
                        char pbuf[8] = { 0 }, rbuf[8] = { 0 };
                        WSABUF wbs[2];
                        DWORD recvd = 0, flags = 0;
                        int small_len = 4;
                        send(cli, "ABCD", 4, 0);
                        /* Wait briefly for loopback delivery */
                        {
                            fd_set rf; struct timeval tv = { 1, 0 };
                            FD_ZERO(&rf); FD_SET(acc, &rf);
                            select(0, &rf, NULL, NULL, &tv);
                        }
                        n_peek = recv(acc, pbuf, 4, MSG_PEEK);
                        n_r0 = recv(acc, pbuf, 0, 0);

                        wbs[0].len = 0; wbs[0].buf = pbuf;
                        wbs[1].len = 4; wbs[1].buf = rbuf;
                        if (WSARecv(acc, wbs, 2, &recvd, &flags, NULL, NULL) == 0) {
                            n_sg = (int)recvd;
                            memcpy(got, rbuf, 4); got[4] = 0;
                        }

                        r_gp_sm = getpeername(acc, (struct sockaddr *)&sin, &small_len);
                        e_gp_sm = WSAGetLastError();

                        shutdown(cli, SD_SEND);
                        n_eof = recv(acc, pbuf, 4, 0);
                        closesocket(acc);
                    }
                    closesocket(cli);
                }
            }
            if (srv != INVALID_SOCKET) closesocket(srv);
        }
        g_ret = 1; g_err = 0;
        ROW("peek=%d r0=%d sg=%d/%s gpsm=%d/%d eof=%d",
            n_peek, n_r0, n_sg, got, r_gp_sm, e_gp_sm, n_eof);
    }

    /* S126-WO-49: WinHttpCrackUrl IPv6/port65536/empty-path/no-scheme + WinHttpQueryOption invalid */
    if (CASE("S126-WO-49.winhttp_crack_create_exotic")) {
        typedef struct {
            DWORD dwStructSize; LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme;
            LPWSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
            LPWSTR lpszUserName; DWORD dwUserNameLength; LPWSTR lpszPassword; DWORD dwPasswordLength;
            LPWSTR lpszUrlPath; DWORD dwUrlPathLength; LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
        } S126_UC;
        typedef BOOL (WINAPI *fn_crack)(LPCWSTR, DWORD, DWORD, S126_UC *);
        typedef void *(WINAPI *fn_open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *fn_qopt)(void *, DWORD, void *, DWORD *);
        typedef BOOL (WINAPI *fn_close)(void *);
        HMODULE hwh = LoadLibraryW(L"winhttp.dll");
        fn_crack crack = hwh ? (fn_crack)GET(hwh, "WinHttpCrackUrl") : NULL;
        fn_open  wopen = hwh ? (fn_open)GET(hwh, "WinHttpOpen") : NULL;
        fn_qopt  qopt  = hwh ? (fn_qopt)GET(hwh, "WinHttpQueryOption") : NULL;
        fn_close wcl   = hwh ? (fn_close)GET(hwh, "WinHttpCloseHandle") : NULL;
        int o_v6 = -1, o_p0 = -1, o_p65536 = -1, o_nos = -1, o_emp = -1, o_qo = -1;
        DWORD e_p65536 = S126_SENTINEL, e_nos = S126_SENTINEL, e_qo = S126_SENTINEL;
        WORD v6_port = 0, p0_port = 99;
        DWORD emp_plen = 99;
        char sv6h[32] = "-", s1[16], s2[16], s3[16];

        if (crack) {
            S126_UC uc;
            WCHAR hbuf[64], pbuf[64];
            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = hbuf; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = pbuf; uc.dwUrlPathLength = 64;
            o_v6 = crack(L"http://[::1]:8080/x", 0, 0, &uc) ? 1 : 0;
            v6_port = uc.nPort; w_to_ascii(hbuf, sv6h, 32);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = hbuf; uc.dwHostNameLength = 64;
            o_p0 = crack(L"http://a.b:0/", 0, 0, &uc) ? 1 : 0;
            p0_port = uc.nPort;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = hbuf; uc.dwHostNameLength = 64;
            SetLastError(S126_SENTINEL); o_p65536 = crack(L"http://a.b:65536/", 0, 0, &uc) ? 1 : 0; e_p65536 = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = hbuf; uc.dwHostNameLength = 64;
            SetLastError(S126_SENTINEL); o_nos = crack(L"example.com/a", 0, 0, &uc) ? 1 : 0; e_nos = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUrlPath = pbuf; uc.dwUrlPathLength = 64;
            o_emp = crack(L"http://example.com", 0, 0, &uc) ? 1 : 0;
            emp_plen = uc.dwUrlPathLength;
        }
        if (wopen && qopt && wcl) {
            void *hs = wopen(L"S126/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
            if (hs) {
                DWORD v = 0, cb = sizeof v;
                SetLastError(S126_SENTINEL); o_qo = qopt(hs, 0x9999u, &v, &cb) ? 1 : 0; e_qo = GetLastError();
                wcl(hs);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("v6=%d/%s:%u p0=%d/%u p65=%d/%s nos=%d/%s emp=%d/%lu qo=%d/%s",
            o_v6, sv6h, (unsigned)v6_port, o_p0, (unsigned)p0_port,
            o_p65536, fmt_err(e_p65536, s1), o_nos, fmt_err(e_nos, s2),
            o_emp, (unsigned long)emp_plen, o_qo, fmt_err(e_qo, s3));
    }

    /* S126-WO-50: WinINet InternetTimeFromSystemTimeW / ToSystemTimeW + InternetCrackUrlW ICU_DECODE */
    if (CASE("S126-WO-50.wininet_time_cookie_url")) {
        typedef BOOL (WINAPI *fn_tfst)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
        typedef BOOL (WINAPI *fn_ttst)(LPCWSTR, SYSTEMTIME *, DWORD);
        typedef BOOL (WINAPI *fn_iso)(void *, DWORD, void *, DWORD);
        HMODULE hwi = LoadLibraryW(L"wininet.dll");
        fn_tfst tfst = hwi ? (fn_tfst)GET(hwi, "InternetTimeFromSystemTimeW") : NULL;
        fn_ttst ttst = hwi ? (fn_ttst)GET(hwi, "InternetTimeToSystemTimeW") : NULL;
        fn_iso  iso  = hwi ? (fn_iso)GET(hwi, "InternetSetOptionW") : NULL;
        int o_f1 = -1, o_t1 = -1, o_tbad = -1, o_iso = -1, rt_eq = 0;
        DWORD e_tbad = S126_SENTINEL, e_iso = S126_SENTINEL;
        char stime[48] = "-", s1[16], s2[16];

        if (tfst && ttst) {
            SYSTEMTIME st_in, st_out;
            WCHAR tbuf[64];
            memset(&st_in, 0, sizeof st_in);
            st_in.wYear = 2025; st_in.wMonth = 7; st_in.wDay = 4; st_in.wDayOfWeek = 5;
            st_in.wHour = 12; st_in.wMinute = 34; st_in.wSecond = 56;
            memset(tbuf, 0, sizeof tbuf);
            o_f1 = tfst(&st_in, 0 /* INTERNET_RFC1123_FORMAT */, tbuf, (DWORD)sizeof tbuf) ? 1 : 0;
            w_to_ascii(tbuf, stime, 48);
            memset(&st_out, 0, sizeof st_out);
            o_t1 = ttst(tbuf, &st_out, 0) ? 1 : 0;
            rt_eq = (st_out.wYear == 2025 && st_out.wMonth == 7 && st_out.wDay == 4 && st_out.wHour == 12 && st_out.wSecond == 56);
            SetLastError(S126_SENTINEL); o_tbad = ttst(L"not-a-date", &st_out, 0) ? 1 : 0; e_tbad = GetLastError();
        }
        if (iso) {
            DWORD v = 1;
            SetLastError(S126_SENTINEL); o_iso = iso(NULL, 0x9999u, &v, sizeof v) ? 1 : 0; e_iso = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("fmt=%d/%s rt=%d/%d bad=%d/%s iso=%d/%s",
            o_f1, stime, o_t1, rt_eq, o_tbad, fmt_err(e_tbad, s1), o_iso, fmt_err(e_iso, s2));
    }

    /* S126-WO-51: BCrypt AES-GCM roundtrip + tampered tag (0xC000A002) + AES-CBC 0-byte padding + bad key len */
    if (CASE("S126-WO-51.bcrypt_aes_gcm_cbc_edge")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_setp)(void *, LPCWSTR, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_genk)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_destk)(void *);
        typedef NTS (WINAPI *fn_crypt)(void *, BYTE *, ULONG, void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_open  bopen  = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close bclose = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_setp  bsetp  = hbc ? (fn_setp)GET(hbc, "BCryptSetProperty") : NULL;
        fn_genk  bgenk  = hbc ? (fn_genk)GET(hbc, "BCryptGenerateSymmetricKey") : NULL;
        fn_destk bdestk = hbc ? (fn_destk)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_crypt benc   = hbc ? (fn_crypt)GET(hbc, "BCryptEncrypt") : NULL;
        fn_crypt bdec   = hbc ? (fn_crypt)GET(hbc, "BCryptDecrypt") : NULL;
        NTS s_badk = -1, s_genc = -1, s_gdec = -1, s_gtamp = -1, s_cbc0 = -1;
        int gcm_eq = 0;
        ULONG cbc0_out = 0;

        if (bopen && bclose && bsetp && bgenk && bdestk && benc && bdec) {
            void *alg = NULL, *key = NULL;
            BYTE rawkey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            if (bopen(&alg, L"AES", NULL, 0) == 0 && alg) {
                WCHAR gcm_mode[] = L"ChainingModeGCM";
                WCHAR cbc_mode[] = L"ChainingModeCBC";
                s_badk = bgenk(alg, &key, NULL, 0, rawkey, 15, 0);
                if (key) { bdestk(key); key = NULL; }

                bsetp(alg, L"ChainingMode", (BYTE *)gcm_mode, (ULONG)sizeof gcm_mode, 0);
                if (bgenk(alg, &key, NULL, 0, rawkey, 16, 0) == 0 && key) {
                    BYTE nonce[12] = { 1,1,1,1,2,2,2,2,3,3,3,3 };
                    BYTE aad[4] = { 'A','A','D','1' };
                    BYTE pt[8] = { 'h','e','l','l','o','1','2','3' };
                    BYTE ct[16] = { 0 }, dec[16] = { 0 }, tag[16] = { 0 };
                    ULONG outn = 0;
                    S126_BCRYPT_GCM_INFO gi;
                    memset(&gi, 0, sizeof gi);
                    gi.cbSize = sizeof gi; gi.dwInfoVersion = 1;
                    gi.pbNonce = nonce; gi.cbNonce = 12;
                    gi.pbAuthData = aad; gi.cbAuthData = 4;
                    gi.pbTag = tag; gi.cbTag = 16;
                    s_genc = benc(key, pt, 8, &gi, NULL, 0, ct, 16, &outn, 0);
                    if (s_genc == 0) {
                        s_gdec = bdec(key, ct, outn, &gi, NULL, 0, dec, 16, &outn, 0);
                        gcm_eq = (s_gdec == 0 && outn == 8 && memcmp(dec, pt, 8) == 0);
                        tag[0] ^= 0xFFu;
                        s_gtamp = bdec(key, ct, 8, &gi, NULL, 0, dec, 16, &outn, 0);
                    }
                    bdestk(key); key = NULL;
                }

                bsetp(alg, L"ChainingMode", (BYTE *)cbc_mode, (ULONG)sizeof cbc_mode, 0);
                if (bgenk(alg, &key, NULL, 0, rawkey, 16, 0) == 0 && key) {
                    BYTE iv[16] = { 0 }, ct[32] = { 0 }, pt0[1] = { 0 };
                    s_cbc0 = benc(key, pt0, 0, NULL, iv, 16, ct, 32, &cbc0_out, 1 /* BCRYPT_BLOCK_PADDING */);
                    bdestk(key);
                }
                bclose(alg, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("badk=%08lX gcm=%08lX/%08lX/%d tamp=%08lX cbc0=%08lX/%lu",
            (unsigned long)s_badk, (unsigned long)s_genc, (unsigned long)s_gdec, gcm_eq,
            (unsigned long)s_gtamp, (unsigned long)s_cbc0, (unsigned long)cbc0_out);
    }

    /* S126-WO-52: BCrypt HMAC-SHA256 (0-len key + RFC vector) & BCryptDeriveKeyPBKDF2 (iter=1 & iter=0) */
    if (CASE("S126-WO-52.bcrypt_hmac_pbkdf2")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_chash)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_hdata)(void *, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fhash)(void *, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dhash)(void *);
        typedef NTS (WINAPI *fn_pbkdf2)(void *, BYTE *, ULONG, BYTE *, ULONG, ULONGLONG, BYTE *, ULONG, ULONG);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_open   bopen   = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close  bclose  = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_chash  bchash  = hbc ? (fn_chash)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hdata  bhdata  = hbc ? (fn_hdata)GET(hbc, "BCryptHashData") : NULL;
        fn_fhash  bfhash  = hbc ? (fn_fhash)GET(hbc, "BCryptFinishHash") : NULL;
        fn_dhash  bdhash  = hbc ? (fn_dhash)GET(hbc, "BCryptDestroyHash") : NULL;
        fn_pbkdf2 bpbkdf2 = hbc ? (fn_pbkdf2)GET(hbc, "BCryptDeriveKeyPBKDF2") : NULL;
        NTS s_h0 = -1, s_h1 = -1, s_p1 = -1, s_p0 = -1;
        BYTE d0[32] = { 0 }, d1[32] = { 0 }, dk[32] = { 0 };

        if (bopen && bclose && bchash && bhdata && bfhash && bdhash) {
            void *alg = NULL, *hh = NULL;
            if (bopen(&alg, L"SHA256", NULL, 8 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */) == 0 && alg) {
                BYTE msg[] = "abc";
                BYTE key[] = "key";
                s_h0 = bchash(alg, &hh, NULL, 0, NULL, 0, 0);
                if (s_h0 == 0 && hh) { bhdata(hh, msg, 3, 0); bfhash(hh, d0, 32, 0); bdhash(hh); hh = NULL; }
                s_h1 = bchash(alg, &hh, NULL, 0, key, 3, 0);
                if (s_h1 == 0 && hh) { bhdata(hh, msg, 3, 0); bfhash(hh, d1, 32, 0); bdhash(hh); hh = NULL; }
                if (bpbkdf2) {
                    BYTE pw[] = "password", salt[] = "salt";
                    s_p1 = bpbkdf2(alg, pw, 8, salt, 4, 1, dk, 32, 0);
                    s_p0 = bpbkdf2(alg, pw, 8, salt, 4, 0, dk, 32, 0);
                }
                bclose(alg, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("h0=%08lX/%02X%02X%02X%02X h1=%08lX/%02X%02X%02X%02X pb1=%08lX/%02X%02X%02X%02X pb0=%08lX",
            (unsigned long)s_h0, d0[0], d0[1], d0[2], d0[3],
            (unsigned long)s_h1, d1[0], d1[1], d1[2], d1[3],
            (unsigned long)s_p1, dk[0], dk[1], dk[2], dk[3], (unsigned long)s_p0);
    }

    /* S126-WO-53: CryptFindOIDInfo, CryptHashCertificate size query (SHA1/SHA256), CertVerifyTimeValidity */
    if (CASE("S126-WO-53.crypt_asn1_oid_hash_edge")) {
        typedef const void *(WINAPI *fn_oid)(DWORD, void *, DWORD);
        typedef BOOL (WINAPI *fn_hcert)(ULONG_PTR, DWORD, DWORD, const BYTE *, DWORD, BYTE *, DWORD *);
        typedef const void *(WINAPI *fn_cc)(DWORD, const BYTE *, DWORD);
        typedef BOOL (WINAPI *fn_fr)(const void *);
        typedef LONG (WINAPI *fn_vtv)(LPFILETIME, const void *);
        HMODULE hcr = LoadLibraryW(L"crypt32.dll");
        fn_oid   foid  = hcr ? (fn_oid)GET(hcr, "CryptFindOIDInfo") : NULL;
        fn_hcert hcert = hcr ? (fn_hcert)GET(hcr, "CryptHashCertificate") : NULL;
        fn_cc    cc    = hcr ? (fn_cc)GET(hcr, "CertCreateCertificateContext") : NULL;
        fn_fr    fr    = hcr ? (fn_fr)GET(hcr, "CertFreeCertificateContext") : NULL;
        fn_vtv   vtv   = hcr ? (fn_vtv)GET(hcr, "CertVerifyTimeValidity") : NULL;
        int o_sha256 = -1, o_cn = -1, o_unk = -1, o_hc1 = -1, o_hc2 = -1;
        DWORD cb1 = 0, cb2 = 0;
        LONG tv_past = 99, tv_ok = 99, tv_fut = 99;

        if (foid) {
            o_sha256 = (foid(1 /* CRYPT_OID_INFO_OID_KEY */, (void *)"1.2.840.113549.1.1.11", 0) != NULL);
            o_cn     = (foid(1, (void *)"2.5.4.3", 0) != NULL);
            o_unk    = (foid(1, (void *)"1.2.3.4.5.6.7.8.9.999", 0) != NULL);
        }
        if (hcert) {
            o_hc1 = hcert(0, 0x00008004u /* CALG_SHA1 */, 0, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert, NULL, &cb1) ? 1 : 0;
            o_hc2 = hcert(0, 0x0000800Cu /* CALG_SHA_256 */, 0, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert, NULL, &cb2) ? 1 : 0;
        }
        if (cc && fr && vtv) {
            const void *c = cc(1u, g_s126_der_cert, (DWORD)sizeof g_s126_der_cert);
            if (c) {
                /* Cert is valid 2025-01-01 to 2035-01-01. pCertInfo is at offset 3 pointers (or sizeof(DWORD)+ptr+DWORD+pad) -> let's read cleanly via CERT_CONTEXT! */
                typedef struct { DWORD enc; BYTE *pb; DWORD cb; const void *pCertInfo; void *hStore; } S126_CC;
                const S126_CC *ctx = (const S126_CC *)c;
                SYSTEMTIME st; FILETIME ft;
                memset(&st, 0, sizeof st); st.wYear = 2020; st.wMonth = 1; st.wDay = 1; SystemTimeToFileTime(&st, &ft);
                tv_past = vtv(&ft, ctx->pCertInfo);
                st.wYear = 2030; SystemTimeToFileTime(&st, &ft);
                tv_ok = vtv(&ft, ctx->pCertInfo);
                st.wYear = 2040; SystemTimeToFileTime(&st, &ft);
                tv_fut = vtv(&ft, ctx->pCertInfo);
                fr(c);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("oid=%d/%d/%d hc=%d/%lu,%d/%lu tv=%ld/%ld/%ld",
            o_sha256, o_cn, o_unk, o_hc1, (unsigned long)cb1, o_hc2, (unsigned long)cb2,
            tv_past, tv_ok, tv_fut);
    }

    /* S126-WO-54: InitializeAcl (small/unaligned/valid), AddAccessAllowedAce, DeleteAce OOB, LookupPrivilegeValue/Name */
    if (CASE("S126-WO-54.sec_acl_ace_token_privs")) {
        BYTE abuf[64];
        int o_a4, o_a10, o_a64, o_ace = 0, o_del9 = 0, o_lp1, o_lp2, o_ln_sm = 0;
        DWORD e_a4, e_a10, e_del9 = S126_SENTINEL, e_lp2, e_lnsm = S126_SENTINEL, lnsz = 4;
        LUID luid = { 0, 0 };
        WCHAR pnbuf[64];
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        SetLastError(S126_SENTINEL); o_a4 = InitializeAcl((PACL)abuf, 4, ACL_REVISION) ? 1 : 0; e_a4 = GetLastError();
        SetLastError(S126_SENTINEL); o_a10 = InitializeAcl((PACL)abuf, 10, ACL_REVISION) ? 1 : 0; e_a10 = GetLastError();
        o_a64 = InitializeAcl((PACL)abuf, 64, ACL_REVISION) ? 1 : 0;
        if (o_a64) {
            SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
            PSID sid = NULL;
            if (AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &sid) && sid) {
                o_ace = AddAccessAllowedAce((PACL)abuf, ACL_REVISION, GENERIC_READ, sid) ? 1 : 0;
                FreeSid(sid);
            }
            SetLastError(S126_SENTINEL); o_del9 = DeleteAce((PACL)abuf, 9) ? 1 : 0; e_del9 = GetLastError();
        }
        o_lp1 = LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid) ? 1 : 0;
        SetLastError(S126_SENTINEL); o_lp2 = LookupPrivilegeValueW(NULL, L"SeNoSuchPriv_S126", &luid) ? 1 : 0; e_lp2 = GetLastError();
        if (o_lp1) {
            SetLastError(S126_SENTINEL);
            o_ln_sm = LookupPrivilegeNameW(NULL, &luid, pnbuf, &lnsz) ? 1 : 0;
            e_lnsm = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("acl=%d/%s,%d/%s,%d ace=%d del9=%d/%s lp=%d,%d/%s lnsm=%d/%s/%lu",
            o_a4, fmt_err(e_a4, s1), o_a10, fmt_err(e_a10, s2), o_a64,
            o_ace, o_del9, fmt_err(e_del9, s3), o_lp1, o_lp2, fmt_err(e_lp2, s4),
            o_ln_sm, fmt_err(e_lnsm, s5), (unsigned long)lnsz);
    }

    /* S126-WO-55: IPHLPAPI ConvertLengthToIpv4Mask, ConvertInterfaceIndexToLuid(0), GetBestInterface(127.0.0.1), GetNetworkParams short */
    if (CASE("S126-WO-55.iphlpapi_convert_parse_edge")) {
        typedef DWORD (WINAPI *fn_clm)(ULONG, ULONG *);
        typedef DWORD (WINAPI *fn_i2l)(DWORD, ULONGLONG *);
        typedef DWORD (WINAPI *fn_gbi)(DWORD, DWORD *);
        typedef DWORD (WINAPI *fn_gnp)(void *, ULONG *);
        HMODULE hip = LoadLibraryW(L"iphlpapi.dll");
        fn_clm clm = hip ? (fn_clm)GET(hip, "ConvertLengthToIpv4Mask") : NULL;
        fn_i2l i2l = hip ? (fn_i2l)GET(hip, "ConvertInterfaceIndexToLuid") : NULL;
        fn_gbi gbi = hip ? (fn_gbi)GET(hip, "GetBestInterface") : NULL;
        fn_gnp gnp = hip ? (fn_gnp)GET(hip, "GetNetworkParams") : NULL;
        DWORD r_m0 = 99, r_m24 = 99, r_m32 = 99, r_m33 = 99, r_i0 = 99, r_gbi = 99, r_gnp = 99;
        ULONG m0 = 1, m24 = 0, m32 = 0, m33 = 77, nsz = 4;
        ULONGLONG luid = 0;
        DWORD best_if = 0;
        BYTE smallbuf[4];

        if (clm) {
            r_m0  = clm(0, &m0);
            r_m24 = clm(24, &m24);
            r_m32 = clm(32, &m32);
            r_m33 = clm(33, &m33);
        }
        if (i2l) r_i0 = i2l(0, &luid);
        if (gbi) r_gbi = gbi(htonl(0x7F000001u), &best_if);
        if (gnp) r_gnp = gnp(smallbuf, &nsz);

        g_ret = 1; g_err = 0;
        ROW("m0=%lu/%08lX m24=%lu/%08lX m32=%lu/%08lX m33=%lu/%08lX i0=%lu gbi=%lu/%d gnp=%lu/%d",
            (unsigned long)r_m0, (unsigned long)m0,
            (unsigned long)r_m24, (unsigned long)m24,
            (unsigned long)r_m32, (unsigned long)m32,
            (unsigned long)r_m33, (unsigned long)m33,
            (unsigned long)r_i0, (unsigned long)r_gbi, best_if != 0,
            (unsigned long)r_gnp, nsz > 4);
    }

    if (wsa_ok) WSACleanup();
}

/* ==== Group 9: CRT, Format, NLS, IDN/Normalize, Locale, Calendar/TZ, Version (S126-WO-56..62) ==== */

static void grp_wo_crt_nls_time_math(int arg)
{
    HMODULE hms = LoadLibraryW(L"msvcrt.dll");
    HMODULE huc = LoadLibraryW(L"ucrtbase.dll");
    HMODULE hvr = LoadLibraryW(L"version.dll");
    (void)arg;

    /* S126-WO-56: msvcrt wcstol/strtoul base 0/1/16/37, "0x" endptr, negative strtoul, ERANGE */
    if (CASE("S126-WO-56.crt_wcstol_strtoul_base")) {
        typedef long (__cdecl *fn_wtol)(const WCHAR *, WCHAR **, int);
        typedef unsigned long (__cdecl *fn_stoul)(const char *, char **, int);
        typedef int *(__cdecl *fn_errno)(void);
        fn_wtol  m_wtol  = hms ? (fn_wtol)GET(hms, "wcstol") : NULL;
        fn_stoul m_stoul = hms ? (fn_stoul)GET(hms, "strtoul") : NULL;
        fn_errno m_err   = hms ? (fn_errno)GET(hms, "_errno") : NULL;
        long v_b0h = -1, v_b0o = -1, v_b1 = -1, v_b37 = -1, v_0x = -1, v_ovf = 0;
        unsigned long u_neg = 0;
        int e_b1 = -1, e_b37 = -1, e_ovf = -1, e_uneg = -1, ep_0x = -1;

        if (m_wtol && m_stoul && m_err) {
            WCHAR *ep = NULL;
            char *epc = NULL;
            const WCHAR *s0x = L"0x";
            v_b0h = m_wtol(L"  +0x10", &ep, 0);
            v_b0o = m_wtol(L"010", &ep, 0);
            *m_err() = 0; v_b1 = m_wtol(L"10", &ep, 1); e_b1 = *m_err();
            *m_err() = 0; v_b37 = m_wtol(L"10", &ep, 37); e_b37 = *m_err();
            ep = NULL; v_0x = m_wtol(s0x, &ep, 16); ep_0x = ep ? (int)(ep - s0x) : -1;
            *m_err() = 0; v_ovf = m_wtol(L"99999999999999999999", &ep, 10); e_ovf = *m_err();
            *m_err() = 0; u_neg = m_stoul("-1", &epc, 10); e_uneg = *m_err();
        }
        g_ret = 1; g_err = 0;
        ROW("b0=%ld/%ld b1=%ld/%d b37=%ld/%d x0=%ld/%d ovf=%d/%d uneg=%d/%d",
            v_b0h, v_b0o, v_b1, e_b1, v_b37, e_b37, v_0x, ep_0x,
            v_ovf == LONG_MAX, e_ovf, u_neg == ULONG_MAX, e_uneg);
    }

    /* S126-WO-57: msvcrt _snwprintf exact-fit vs _snwprintf_s(_TRUNCATE) + _wcsicmp */
    if (CASE("S126-WO-57.crt_swprintf_s_vsnprintf_trunc")) {
        typedef int (__cdecl *fn_snwp)(WCHAR *, size_t, const WCHAR *, ...);
        typedef int (__cdecl *fn_snwps)(WCHAR *, size_t, size_t, const WCHAR *, ...);
        typedef int (__cdecl *fn_icmp)(const WCHAR *, const WCHAR *);
        typedef int *(__cdecl *fn_errno)(void);
        fn_snwp  m_snw  = hms ? (fn_snwp)GET(hms, "_snwprintf") : NULL;
        fn_snwps m_snws = hms ? (fn_snwps)GET(hms, "_snwprintf_s") : NULL;
        fn_icmp  m_icmp = hms ? (fn_icmp)GET(hms, "_wcsicmp") : NULL;
        fn_errno m_err  = hms ? (fn_errno)GET(hms, "_errno") : NULL;
        int r_ex = -9, ex_nul = -1, r_tr = -9, tr_nul = -1, tr_err = -1, r_u = -9, ic1 = -9, ic2 = -9;
        char str[8] = "-";

        if (m_snw && m_snws && m_icmp && m_err) {
            WCHAR b[8];
            b[0] = L'Q'; b[1] = L'Q'; b[2] = L'Q'; b[3] = L'Q'; b[4] = L'Z';
            r_ex = m_snw(b, 4, L"abcd");
            ex_nul = (int)b[4]; /* exact fit does NOT write NUL at b[4] */

            memset(b, 0x55, sizeof b);
            *m_err() = 0;
            r_tr = m_snws(b, 4, (size_t)-1 /* _TRUNCATE */, L"abcdef");
            tr_err = *m_err();
            tr_nul = (b[3] == 0);
            w_to_ascii(b, str, 8);

            ic1 = m_icmp(L"AbC", L"aBc");
            ic2 = m_icmp(L"_", L"a"); /* ASCII '_' (95) < 'a' (97) -> <0! */
            if (ic2 < 0) ic2 = -1; else if (ic2 > 0) ic2 = 1;
        }
        if (huc) {
            typedef int (__cdecl *fn_stdio)(unsigned __int64, WCHAR *, size_t, const WCHAR *, void *, ...);
            fn_stdio u_snw = (fn_stdio)GET(huc, "__stdio_common_vswprintf");
            r_u = (u_snw != NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("ex=%d/%d tr=%d/%d/%d/%s ic=%d/%d uc=%d",
            r_ex, ex_nul, r_tr, tr_nul, tr_err, str, ic1, ic2, r_u);
    }

    /* S126-WO-58: msvcrt _wopen/_write/_read _O_TEXT CRLF + ^Z EOF + _setmode + _dup/_filelengthi64 */
    if (CASE("S126-WO-58.crt_file_open_fd_dup_stat")) {
        typedef int (__cdecl *fn_wopen)(const WCHAR *, int, ...);
        typedef int (__cdecl *fn_rw)(int, void *, unsigned int);
        typedef int (__cdecl *fn_close)(int);
        typedef int (__cdecl *fn_setmode)(int, int);
        typedef int (__cdecl *fn_dup)(int);
        typedef __int64 (__cdecl *fn_lseek64)(int, __int64, int);
        typedef __int64 (__cdecl *fn_flen64)(int);
        fn_wopen   m_open = hms ? (fn_wopen)GET(hms, "_wopen") : NULL;
        fn_rw      m_wr   = hms ? (fn_rw)GET(hms, "_write") : NULL;
        fn_rw      m_rd   = hms ? (fn_rw)GET(hms, "_read") : NULL;
        fn_close   m_cl   = hms ? (fn_close)GET(hms, "_close") : NULL;
        fn_setmode m_sm   = hms ? (fn_setmode)GET(hms, "_setmode") : NULL;
        fn_dup     m_dup  = hms ? (fn_dup)GET(hms, "_dup") : NULL;
        fn_lseek64 m_lsk  = hms ? (fn_lseek64)GET(hms, "_lseeki64") : NULL;
        fn_flen64  m_fln  = hms ? (fn_flen64)GET(hms, "_filelengthi64") : NULL;
        WCHAR fp[MAX_PATH];
        int nw = -1, nr_txt = -1, nr_bin = -1, prev_m = -1, dup_ok = 0;
        long long flen = -1;
        char s_txt[16] = "-";

        path_in(fp, L"crt_txt.dat");
        if (m_open && m_wr && m_rd && m_cl && m_sm && m_dup && m_lsk && m_fln) {
            /* _O_RDWR(2) | _O_CREAT(0x100) | _O_TRUNC(0x200) | _O_TEXT(0x4000) ; _S_IREAD|_S_IWRITE(0x180) */
            int fd = m_open(fp, 0x0002 | 0x0100 | 0x0200 | 0x4000, 0x0180);
            if (fd >= 0) {
                char wbuf[] = "a\nb\x1A" "c";
                char rbuf[16];
                int fd2;
                nw = m_wr(fd, wbuf, 5); /* writes 'a','\r','\n','b',0x1A,'c' -> 6 bytes on disk! */
                flen = (long long)m_fln(fd);
                m_lsk(fd, 0, 0);
                memset(rbuf, 0, sizeof rbuf);
                nr_txt = m_rd(fd, rbuf, 16); /* stops at 0x1A (^Z) and turns \r\n into \n -> 3 bytes "a\nb"! */
                if (nr_txt >= 0 && nr_txt < 16) rbuf[nr_txt] = 0;
                a_sanitize(rbuf, s_txt, 16);

                prev_m = m_sm(fd, 0x8000 /* _O_BINARY */);
                m_lsk(fd, 0, 0);
                nr_bin = m_rd(fd, rbuf, 16); /* reads all 6 raw bytes */

                fd2 = m_dup(fd);
                dup_ok = (fd2 >= 0 && fd2 != fd);
                if (fd2 >= 0) m_cl(fd2);
                m_cl(fd);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("nw=%d flen=%lld txt=%d/%s pm=%X bin=%d dup=%d",
            nw, flen, nr_txt, s_txt, (unsigned)prev_m, nr_bin, dup_ok);
    }

    /* S126-WO-59: IdnToAscii / IdnToUnicode + NormalizeString / IsNormalizedString */
    if (CASE("S126-WO-59.nls_idn_punycode_normalize")) {
        typedef int  (WINAPI *fn_idn)(DWORD, LPCWSTR, int, LPWSTR, int);
        typedef int  (WINAPI *fn_norm)(int, LPCWSTR, int, LPWSTR, int);
        typedef BOOL (WINAPI *fn_isnorm)(int, LPCWSTR, int);
        HMODULE hnm = LoadLibraryW(L"normaliz.dll");
        fn_idn    i2a = hnm ? (fn_idn)GET(hnm, "IdnToAscii") : NULL;
        fn_idn    i2u = hnm ? (fn_idn)GET(hnm, "IdnToUnicode") : NULL;
        fn_norm   nrm = hnm ? (fn_norm)GET(hnm, "NormalizeString") : NULL;
        fn_isnorm isn = hnm ? (fn_isnorm)GET(hnm, "IsNormalizedString") : NULL;
        WCHAR b[64], u[64];
        int ra_q = -1, ra = -1, ra_emp = -1, ru = -1, rt_eq = 0;
        int is_c0 = -1, is_c1 = -1, nc = -1, nd = -1, nc_eq = 0, nd_eq = 0;
        DWORD e_emp = S126_SENTINEL;
        char sa[48] = "-", s1[16];
        static const WCHAR w_buecher[] = { L'b', 0x00FC, L'c', L'h', L'e', L'r', L'.', L'e', L'x', L'a', L'm', L'p', L'l', L'e', 0 };
        static const WCHAR w_decomp[]  = { L'e', 0x0301, 0 };
        static const WCHAR w_comp[]    = { 0x00E9, 0 };

        if (i2a && i2u) {
            ra_q = i2a(0, w_buecher, -1, NULL, 0);
            memset(b, 0, sizeof b); ra = i2a(0, w_buecher, -1, b, 64); w_to_ascii(b, sa, 48);
            memset(u, 0, sizeof u); ru = i2u(0, b, -1, u, 64); rt_eq = (wcscmp(u, w_buecher) == 0);
            SetLastError(S126_SENTINEL); ra_emp = i2a(0, L"", 0, b, 64); e_emp = GetLastError();
        }
        if (nrm && isn) {
            is_c0 = isn(1 /* NormalizationC */, w_decomp, -1) ? 1 : 0;
            is_c1 = isn(1, w_comp, -1) ? 1 : 0;
            memset(b, 0, sizeof b); nc = nrm(1, w_decomp, -1, b, 64); nc_eq = (b[0] == 0x00E9 && b[1] == 0);
            memset(b, 0, sizeof b); nd = nrm(2 /* NormalizationD */, w_comp, -1, b, 64); nd_eq = (b[0] == L'e' && b[1] == 0x0301 && b[2] == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("idn=%d/%d/%s rt=%d/%d emp=%d/%s norm=%d/%d c=%d/%d d=%d/%d",
            ra_q, ra, sa, ru, rt_eq, ra_emp, fmt_err(e_emp, s1),
            is_c0, is_c1, nc, nc_eq, nd, nd_eq);
    }

    /* S126-WO-60: LocaleNameToLCID, LCIDToLocaleName, GetLocaleInfoEx, IsValidLocaleName */
    if (CASE("S126-WO-60.nls_locale_info_enum_lcid")) {
        typedef LCID (WINAPI *fn_n2l)(LPCWSTR, DWORD);
        typedef int  (WINAPI *fn_l2n)(LCID, LPWSTR, int, DWORD);
        typedef int  (WINAPI *fn_gli)(LPCWSTR, LCTYPE, LPWSTR, int);
        typedef BOOL (WINAPI *fn_ivl)(LPCWSTR);
        fn_n2l n2l = g_k32 ? (fn_n2l)GET(g_k32, "LocaleNameToLCID") : NULL;
        fn_l2n l2n = g_k32 ? (fn_l2n)GET(g_k32, "LCIDToLocaleName") : NULL;
        fn_gli gli = g_k32 ? (fn_gli)GET(g_k32, "GetLocaleInfoEx") : NULL;
        fn_ivl ivl = g_k32 ? (fn_ivl)GET(g_k32, "IsValidLocaleName") : NULL;
        LCID l_en = 0, l_inv = 0, l_bad = 0;
        DWORD e_bad = S126_SENTINEL, e_l2nb = S126_SENTINEL, e_glib = S126_SENTINEL, cp_num = 0;
        int n_en = -1, n_inv = -1, n_bad = -1, g_dec = -1, g_cp = -1, g_bad = -1, iv_ok = -1, iv_bad = -1;
        char sen[16] = "-", sdec[8] = "-", s1[16], s2[16], s3[16];

        if (n2l) {
            l_en = n2l(L"en-US", 0);
            l_inv = n2l(L"", 0);
            SetLastError(S126_SENTINEL); l_bad = n2l(L"zz-INVALID-S126", 0); e_bad = GetLastError();
        }
        if (l2n) {
            WCHAR b[32];
            memset(b, 0, sizeof b); n_en = l2n(0x0409u, b, 32, 0); w_to_ascii(b, sen, 16);
            n_inv = l2n(0x007Fu, b, 32, 0);
            SetLastError(S126_SENTINEL); n_bad = l2n(0xFFFFu, b, 32, 0); e_l2nb = GetLastError();
        }
        if (gli) {
            WCHAR b[16];
            memset(b, 0, sizeof b); g_dec = gli(L"en-US", 0x0000000Eu /* LOCALE_SDECIMAL */, b, 16); w_to_ascii(b, sdec, 8);
            g_cp = gli(L"en-US", 0x20000000u /* LOCALE_RETURN_NUMBER */ | 0x00001004u /* IDEFAULTANSICODEPAGE */, (LPWSTR)&cp_num, 2);
            SetLastError(S126_SENTINEL); g_bad = gli(L"zz-INVALID-S126", 0x0000000Eu, b, 16); e_glib = GetLastError();
        }
        if (ivl) {
            iv_ok = ivl(L"en-US") ? 1 : 0;
            iv_bad = ivl(L"zz-INVALID-S126") ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("n2l=%04lX/%04lX/%04lX/%s l2n=%d/%s,%d,%d/%s gli=%d/%s,%d/%lu,%d/%s iv=%d/%d",
            (unsigned long)l_en, (unsigned long)l_inv, (unsigned long)l_bad, fmt_err(e_bad, s1),
            n_en, sen, n_inv, n_bad, fmt_err(e_l2nb, s2),
            g_dec, sdec, g_cp, (unsigned long)cp_num, g_bad, fmt_err(e_glib, s3), iv_ok, iv_bad);
    }

    /* S126-WO-61: GetCalendarInfoEx + SystemTimeToTzSpecificLocalTime / TzSpecificLocalTimeToSystemTime */
    if (CASE("S126-WO-61.nls_calendar_tz_dynamic")) {
        typedef int (WINAPI *fn_gci)(LPCWSTR, DWORD, LPCWSTR, DWORD, LPWSTR, int, LPDWORD);
        fn_gci gci = g_k32 ? (fn_gci)GET(g_k32, "GetCalendarInfoEx") : NULL;
        int c_day = -1, c_mon = -1, c_yr = -1, o_toloc = 0, o_toutc = 0;
        DWORD yr_val = 0;
        char sday[16] = "-", smon[16] = "-";
        TIME_ZONE_INFORMATION tzi;
        SYSTEMTIME utc, loc, back;

        if (gci) {
            WCHAR b[32];
            memset(b, 0, sizeof b); c_day = gci(L"en-US", 1 /* CAL_GREGORIAN */, NULL, 7 /* CAL_SDAYNAME1 */, b, 32, NULL); w_to_ascii(b, sday, 16);
            memset(b, 0, sizeof b); c_mon = gci(L"en-US", 1, NULL, 21 /* CAL_SMONTHNAME1 */, b, 32, NULL); w_to_ascii(b, smon, 16);
            c_yr = gci(L"en-US", 1, NULL, 0x20000000u /* CAL_RETURN_NUMBER */ | 48 /* CAL_ITWODIGITYEARMAX */, NULL, 0, &yr_val);
        }
        /* Synthetic UTC+2 (Bias = -120 minutes, no DST) */
        memset(&tzi, 0, sizeof tzi);
        tzi.Bias = -120;
        memset(&utc, 0, sizeof utc);
        utc.wYear = 2025; utc.wMonth = 6; utc.wDay = 15; utc.wHour = 23; utc.wMinute = 30;
        memset(&loc, 0, sizeof loc); memset(&back, 0, sizeof back);
        o_toloc = SystemTimeToTzSpecificLocalTime(&tzi, &utc, &loc) ? 1 : 0;
        o_toutc = TzSpecificLocalTimeToSystemTime(&tzi, &loc, &back) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("cal=%d/%s,%d/%s,%d/%d tz=%d/%u-%u-%u:%u/%d/%u-%u-%u:%u",
            c_day, sday, c_mon, smon, c_yr, yr_val >= 2029,
            o_toloc, (unsigned)loc.wMonth, (unsigned)loc.wDay, (unsigned)loc.wHour, (unsigned)loc.wMinute,
            o_toutc, (unsigned)back.wMonth, (unsigned)back.wDay, (unsigned)back.wHour, (unsigned)back.wMinute);
    }

    /* S126-WO-62: VerQueryValueW root VS_FIXEDFILEINFO, Translation, missing subblock, empty subblock */
    if (CASE("S126-WO-62.version_verqueryvalue_lang")) {
        typedef DWORD (WINAPI *fn_gfvis)(LPCWSTR, LPDWORD);
        typedef BOOL  (WINAPI *fn_gfvi)(LPCWSTR, DWORD, DWORD, void *);
        typedef BOOL  (WINAPI *fn_vqv)(const void *, LPCWSTR, void **, PUINT);
        fn_gfvis gfvis = hvr ? (fn_gfvis)GET(hvr, "GetFileVersionInfoSizeW") : NULL;
        fn_gfvi  gfvi  = hvr ? (fn_gfvi)GET(hvr, "GetFileVersionInfoW") : NULL;
        fn_vqv   vqv   = hvr ? (fn_vqv)GET(hvr, "VerQueryValueW") : NULL;
        int o_root = -1, sig_ok = 0, o_tr = -1, o_desc = -1, o_miss = -1, o_emp = -1;
        DWORD e_miss = S126_SENTINEL, e_emp = S126_SENTINEL;
        char s1[16], s2[16];

        if (gfvis && gfvi && vqv) {
            WCHAR kpath[MAX_PATH];
            DWORD dummy = 0, sz;
            GetModuleFileNameW(g_k32, kpath, MAX_PATH);
            sz = gfvis(kpath, &dummy);
            if (sz > 0) {
                BYTE *vbuf = (BYTE *)malloc(sz);
                if (vbuf) {
                    if (gfvi(kpath, 0, sz, vbuf)) {
                        void *p = NULL;
                        UINT len = 0;
                        o_root = vqv(vbuf, L"\\", &p, &len) ? 1 : 0;
                        if (o_root && p && len >= 4) sig_ok = (*(const DWORD *)p == 0xFEEF04BDu);

                        p = NULL; len = 0;
                        o_tr = vqv(vbuf, L"\\VarFileInfo\\Translation", &p, &len) ? 1 : 0;
                        if (o_tr && p && len >= 4) {
                            const WORD *tr = (const WORD *)p;
                            WCHAR qsub[96];
                            void *dp = NULL; UINT dlen = 0;
                            _snwprintf(qsub, 96, L"\\StringFileInfo\\%04X%04X\\FileDescription", tr[0], tr[1]);
                            o_desc = (vqv(vbuf, qsub, &dp, &dlen) && dp && dlen > 0) ? 1 : 0;
                        }
                        p = NULL; len = 0;
                        SetLastError(S126_SENTINEL); o_miss = vqv(vbuf, L"\\NoSuchSubBlock_S126", &p, &len) ? 1 : 0; e_miss = GetLastError();
                        p = NULL; len = 0;
                        SetLastError(S126_SENTINEL); o_emp = vqv(vbuf, L"", &p, &len) ? 1 : 0; e_emp = GetLastError();
                    }
                    free(vbuf);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("root=%d/%d tr=%d desc=%d miss=%d/%s emp=%d/%s",
            o_root, sig_ok, o_tr, o_desc, o_miss, fmt_err(e_miss, s1), o_emp, fmt_err(e_emp, s2));
    }
}

/* ==== Group 10: ComCtl32 DPA/DSA/ImageList, WinMM, WinRT HSTRING, DbgHelp, WMI, NTDLL (S126-WO-63..68) ==== */

static int CALLBACK s126_dpa_cmp(void *p1, void *p2, LPARAM lp)
{
    uintptr_t a = (uintptr_t)p1, b = (uintptr_t)p2;
    (void)lp;
    return (a < b) ? -1 : ((a > b) ? 1 : 0);
}

static void grp_wo_media_misc_sys(int arg)
{
    HMODULE hcc = LoadLibraryW(L"comctl32.dll");
    HMODULE hwm = LoadLibraryW(L"winmm.dll");
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    HMODULE hdh = LoadLibraryW(L"dbghelp.dll");
    (void)arg;

    /* S126-WO-63: ComCtl32 DPA_*, DSA_*, ImageList_* (name or ordinal fallback!) */
    if (CASE("S126-WO-63.comctl_dpa_dsa_imagelist")) {
        typedef void *(WINAPI *fn_dpa_cr)(int);
        typedef BOOL  (WINAPI *fn_dpa_ds)(void *);
        typedef int   (WINAPI *fn_dpa_in)(void *, int, void *);
        typedef void *(WINAPI *fn_dpa_gp)(void *, int);
        typedef void *(WINAPI *fn_dpa_dp)(void *, int);
        typedef BOOL  (WINAPI *fn_dpa_so)(void *, int (CALLBACK *)(void *, void *, LPARAM), LPARAM);
        typedef void *(WINAPI *fn_dsa_cr)(int, int);
        typedef BOOL  (WINAPI *fn_dsa_ds)(void *);
        typedef int   (WINAPI *fn_dsa_in)(void *, int, const void *);
        typedef BOOL  (WINAPI *fn_dsa_gi)(void *, int, void *);
        typedef void *(WINAPI *fn_il_cr)(int, int, UINT, int, int);
        typedef BOOL  (WINAPI *fn_il_ds)(void *);
        typedef int   (WINAPI *fn_il_add)(void *, HBITMAP, HBITMAP);
        typedef int   (WINAPI *fn_il_cnt)(void *);
        typedef BOOL  (WINAPI *fn_il_rem)(void *, int);
        fn_dpa_cr dpa_cr = hcc ? (fn_dpa_cr)(GET(hcc, "DPA_Create") ? GET(hcc, "DPA_Create") : GET(hcc, MAKEINTRESOURCEA(328))) : NULL;
        fn_dpa_ds dpa_ds = hcc ? (fn_dpa_ds)(GET(hcc, "DPA_Destroy") ? GET(hcc, "DPA_Destroy") : GET(hcc, MAKEINTRESOURCEA(329))) : NULL;
        fn_dpa_in dpa_in = hcc ? (fn_dpa_in)(GET(hcc, "DPA_InsertPtr") ? GET(hcc, "DPA_InsertPtr") : GET(hcc, MAKEINTRESOURCEA(334))) : NULL;
        fn_dpa_gp dpa_gp = hcc ? (fn_dpa_gp)(GET(hcc, "DPA_GetPtr") ? GET(hcc, "DPA_GetPtr") : GET(hcc, MAKEINTRESOURCEA(332))) : NULL;
        fn_dpa_dp dpa_dp = hcc ? (fn_dpa_dp)(GET(hcc, "DPA_DeletePtr") ? GET(hcc, "DPA_DeletePtr") : GET(hcc, MAKEINTRESOURCEA(336))) : NULL;
        fn_dpa_so dpa_so = hcc ? (fn_dpa_so)(GET(hcc, "DPA_Sort") ? GET(hcc, "DPA_Sort") : GET(hcc, MAKEINTRESOURCEA(338))) : NULL;
        fn_dsa_cr dsa_cr = hcc ? (fn_dsa_cr)(GET(hcc, "DSA_Create") ? GET(hcc, "DSA_Create") : GET(hcc, MAKEINTRESOURCEA(320))) : NULL;
        fn_dsa_ds dsa_ds = hcc ? (fn_dsa_ds)(GET(hcc, "DSA_Destroy") ? GET(hcc, "DSA_Destroy") : GET(hcc, MAKEINTRESOURCEA(321))) : NULL;
        fn_dsa_in dsa_in = hcc ? (fn_dsa_in)(GET(hcc, "DSA_InsertItem") ? GET(hcc, "DSA_InsertItem") : GET(hcc, MAKEINTRESOURCEA(324))) : NULL;
        fn_dsa_gi dsa_gi = hcc ? (fn_dsa_gi)(GET(hcc, "DSA_GetItem") ? GET(hcc, "DSA_GetItem") : GET(hcc, MAKEINTRESOURCEA(322))) : NULL;
        fn_il_cr  il_cr  = hcc ? (fn_il_cr)GET(hcc, "ImageList_Create") : NULL;
        fn_il_ds  il_ds  = hcc ? (fn_il_ds)GET(hcc, "ImageList_Destroy") : NULL;
        fn_il_add il_add = hcc ? (fn_il_add)GET(hcc, "ImageList_Add") : NULL;
        fn_il_cnt il_cnt = hcc ? (fn_il_cnt)GET(hcc, "ImageList_GetImageCount") : NULL;
        fn_il_rem il_rem = hcc ? (fn_il_rem)GET(hcc, "ImageList_Remove") : NULL;
        int dpa_ok = 0, dpa_s0 = -1, dpa_del = -1, dsa_ok = 0, dsa_v = -1, il_c1 = -1, il_c2 = -1, il_r = -1;

        if (dpa_cr && dpa_ds && dpa_in && dpa_gp && dpa_dp && dpa_so) {
            void *d = dpa_cr(4);
            if (d) {
                dpa_in(d, 0x7FFFFFFF, (void *)(uintptr_t)30u);
                dpa_in(d, 0x7FFFFFFF, (void *)(uintptr_t)10u);
                dpa_in(d, 0x7FFFFFFF, (void *)(uintptr_t)20u);
                dpa_ok = dpa_so(d, s126_dpa_cmp, 0) ? 1 : 0;
                dpa_s0 = (int)(uintptr_t)dpa_gp(d, 0);
                dpa_del = (int)(uintptr_t)dpa_dp(d, 1);
                dpa_ds(d);
            }
        }
        if (dsa_cr && dsa_ds && dsa_in && dsa_gi) {
            void *s = dsa_cr(sizeof(int), 4);
            if (s) {
                int x = 1234, y = 0;
                dsa_in(s, 0x7FFFFFFF, &x);
                dsa_ok = dsa_gi(s, 0, &y) ? 1 : 0;
                dsa_v = y;
                dsa_ds(s);
            }
        }
        if (il_cr && il_ds && il_add && il_cnt && il_rem) {
            void *il = il_cr(16, 16, 0x20 /* ILC_COLOR32 */, 2, 2);
            if (il) {
                HDC dc = CreateCompatibleDC(NULL);
                HBITMAP bm = dc ? CreateCompatibleBitmap(dc, 32, 16) : NULL;
                if (bm) {
                    il_add(il, bm, NULL);
                    il_c1 = il_cnt(il); /* 32x16 bitmap adds TWO 16x16 images! */
                    il_r = il_rem(il, -1) ? 1 : 0; /* remove all */
                    il_c2 = il_cnt(il);
                    DeleteObject(bm);
                }
                if (dc) DeleteDC(dc);
                il_ds(il);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("dpa=%d/%d/%d dsa=%d/%d il=%d/%d/%d",
            dpa_ok, dpa_s0, dpa_del, dsa_ok, dsa_v, il_c1, il_r, il_c2);
    }

    /* S126-WO-64: WinMM mmioStringToFOURCCA, mciGetErrorStringW, timeKillEvent(0), timeSetEvent bad */
    if (CASE("S126-WO-64.winmm_mmtime_aux_mixer")) {
        typedef DWORD (WINAPI *fn_fcc)(LPCSTR, UINT);
        typedef BOOL  (WINAPI *fn_mcie)(DWORD, LPWSTR, UINT);
        typedef UINT  (WINAPI *fn_tke)(UINT);
        typedef UINT  (WINAPI *fn_tse)(UINT, UINT, void *, DWORD_PTR, UINT);
        fn_fcc  fcc  = hwm ? (fn_fcc)GET(hwm, "mmioStringToFOURCCA") : NULL;
        fn_mcie mcie = hwm ? (fn_mcie)GET(hwm, "mciGetErrorStringW") : NULL;
        fn_tke  tke  = hwm ? (fn_tke)GET(hwm, "timeKillEvent") : NULL;
        fn_tse  tse  = hwm ? (fn_tse)GET(hwm, "timeSetEvent") : NULL;
        DWORD f1 = 0, f2 = 0;
        int m_ok = -1, m_bad = -1, m_sz0 = -1;
        UINT tk0 = 999, ts0 = 999;

        if (fcc) {
            f1 = fcc("fmt", 0);                 /* 'f','m','t',' ' */
            f2 = fcc("riff", 0x00000010u /* MMIO_TOUPPER */);
        }
        if (mcie) {
            WCHAR b[64];
            m_ok = mcie(0, b, 64) ? 1 : 0;
            m_bad = mcie(99999u, b, 64) ? 1 : 0;
            m_sz0 = mcie(0, b, 0) ? 1 : 0;
        }
        if (tke) tk0 = tke(0);
        if (tse) ts0 = tse(0, 0, NULL, 0, 0);
        g_ret = 1; g_err = 0;
        ROW("fcc=%08lX/%08lX mci=%d/%d/%d tk0=%u ts0=%u",
            (unsigned long)f1, (unsigned long)f2, m_ok, m_bad, m_sz0, tk0, ts0);
    }

    /* S126-WO-65: WinRT HSTRING (WindowsCreateString/RawBuffer/Empty/Dup/Compare/Concat/Substring/Reference) + RoInit */
    if (CASE("S126-WO-65.winrt_hstring_roinit")) {
        typedef HRESULT (WINAPI *fn_wcs)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_wds)(void *);
        typedef const WCHAR *(WINAPI *fn_wrb)(void *, UINT32 *);
        typedef BOOL    (WINAPI *fn_wie)(void *);
        typedef HRESULT (WINAPI *fn_wdup)(void *, void **);
        typedef HRESULT (WINAPI *fn_wcmp)(void *, void *, INT32 *);
        typedef HRESULT (WINAPI *fn_wcat)(void *, void *, void **);
        typedef HRESULT (WINAPI *fn_wsub)(void *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_wref)(const WCHAR *, UINT32, void *, void **);
        typedef HRESULT (WINAPI *fn_roinit)(int);
        typedef void    (WINAPI *fn_rouninit)(void);
        fn_wcs     wcs     = hcb ? (fn_wcs)GET(hcb, "WindowsCreateString") : NULL;
        fn_wds     wds     = hcb ? (fn_wds)GET(hcb, "WindowsDeleteString") : NULL;
        fn_wrb     wrb     = hcb ? (fn_wrb)GET(hcb, "WindowsGetStringRawBuffer") : NULL;
        fn_wie     wie     = hcb ? (fn_wie)GET(hcb, "WindowsIsStringEmpty") : NULL;
        fn_wdup    wdup    = hcb ? (fn_wdup)GET(hcb, "WindowsDuplicateString") : NULL;
        fn_wcmp    wcmp    = hcb ? (fn_wcmp)GET(hcb, "WindowsCompareStringOrdinal") : NULL;
        fn_wcat    wcat    = hcb ? (fn_wcat)GET(hcb, "WindowsConcatString") : NULL;
        fn_wsub    wsub    = hcb ? (fn_wsub)GET(hcb, "WindowsSubstring") : NULL;
        fn_wref    wref    = hcb ? (fn_wref)GET(hcb, "WindowsCreateStringReference") : NULL;
        fn_roinit  roinit  = hcb ? (fn_roinit)GET(hcb, "RoInitialize") : NULL;
        fn_rouninit roun   = hcb ? (fn_rouninit)GET(hcb, "RoUninitialize") : NULL;
        HRESULT h_n0 = E_FAIL, h_n5 = E_FAIL, h_dup0 = E_FAIL, h_cat = E_FAIL, h_sub = E_FAIL, h_refb = E_FAIL, h_ro = E_FAIL;
        int n0_is_null = -1, rb0_ok = -1, emp0 = -1, cmp_res = -99;
        char scat[16] = "-", ssub[16] = "-";

        if (roinit && roun) {
            h_ro = roinit(1 /* RO_INIT_MULTITHREADED */);
            if (SUCCEEDED(h_ro)) roun();
        }
        if (wcs && wds && wrb && wie && wdup && wcmp && wcat && wsub && wref) {
            void *h0 = (void *)(uintptr_t)0x123u, *h5 = NULL, *ha = NULL, *hb = NULL, *hc = NULL, *hs = NULL, *hr = NULL;
            UINT32 len = 99;
            const WCHAR *raw;
            BYTE hdr[32];
            WCHAR non_nul[3] = { L'a', L'b', L'c' };

            h_n0 = wcs(NULL, 0, &h0); n0_is_null = (h0 == NULL);
            h_n5 = wcs(NULL, 5, &h5);
            raw = wrb(NULL, &len); rb0_ok = (raw != NULL && raw[0] == 0 && len == 0);
            emp0 = wie(NULL) ? 1 : 0;
            h_dup0 = wdup(NULL, &h5);

            if (SUCCEEDED(wcs(L"ab", 2, &ha)) && SUCCEEDED(wcs(L"cd", 2, &hb))) {
                wcmp(ha, hb, &cmp_res);
                h_cat = wcat(ha, hb, &hc);
                if (SUCCEEDED(h_cat) && hc) {
                    w_to_ascii(wrb(hc, &len), scat, 16);
                    h_sub = wsub(hc, 2, &hs);
                    if (SUCCEEDED(h_sub) && hs) {
                        w_to_ascii(wrb(hs, &len), ssub, 16);
                        wds(hs);
                    }
                    wds(hc);
                }
                wds(ha); wds(hb);
            }
            /* Missing NUL at index 2 -> E_INVALIDARG */
            memset(hdr, 0, sizeof hdr);
            h_refb = wref(non_nul, 2, hdr, &hr);
        }
        g_ret = 1; g_err = 0;
        ROW("ro=%08lX n0=%08lX/%d n5=%08lX rb0=%d emp0=%d dup0=%08lX cmp=%d cat=%08lX/%s sub=%08lX/%s refb=%08lX",
            (unsigned long)h_ro, (unsigned long)h_n0, n0_is_null, (unsigned long)h_n5,
            rb0_ok, emp0, (unsigned long)h_dup0, cmp_res,
            (unsigned long)h_cat, scat, (unsigned long)h_sub, ssub, (unsigned long)h_refb);
    }

    /* S126-WO-66: DbgHelp SymInitializeW/SearchPathW/Cleanup/DoubleCleanup + ImageDirectoryEntryToDataEx */
    if (CASE("S126-WO-66.dbghelp_sym_path_dir")) {
        typedef BOOL  (WINAPI *fn_sinit)(HANDLE, PCWSTR, BOOL);
        typedef BOOL  (WINAPI *fn_sclean)(HANDLE);
        typedef BOOL  (WINAPI *fn_sgsp)(HANDLE, PWSTR, DWORD);
        typedef BOOL  (WINAPI *fn_sssp)(HANDLE, PCWSTR);
        typedef void *(WINAPI *fn_idtd)(void *, BOOLEAN, USHORT, ULONG *, void **);
        fn_sinit  sinit  = hdh ? (fn_sinit)GET(hdh, "SymInitializeW") : NULL;
        fn_sclean sclean = hdh ? (fn_sclean)GET(hdh, "SymCleanup") : NULL;
        fn_sgsp   sgsp   = hdh ? (fn_sgsp)GET(hdh, "SymGetSearchPathW") : NULL;
        fn_sssp   sssp   = hdh ? (fn_sssp)GET(hdh, "SymSetSearchPathW") : NULL;
        fn_idtd   idtd   = hdh ? (fn_idtd)GET(hdh, "ImageDirectoryEntryToDataEx") : NULL;
        int o_init = -1, o_set = -1, o_get = -1, sp_eq = 0, o_cl1 = -1, o_cl2 = -1, o_imp = -1, o_d99 = -1;
        DWORD e_cl2 = S126_SENTINEL;
        char s1[16];

        if (sinit && sclean && sgsp && sssp) {
            HANDLE hp = (HANDLE)(ULONG_PTR)0x5126u;
            WCHAR sp[128];
            o_init = sinit(hp, L"C:\\s126sym", FALSE) ? 1 : 0;
            if (o_init) {
                o_set = sssp(hp, L"C:\\s126sym2") ? 1 : 0;
                memset(sp, 0, sizeof sp);
                o_get = sgsp(hp, sp, 128) ? 1 : 0;
                sp_eq = (wcscmp(sp, L"C:\\s126sym2") == 0);
                o_cl1 = sclean(hp) ? 1 : 0;
                SetLastError(S126_SENTINEL); o_cl2 = sclean(hp) ? 1 : 0; e_cl2 = GetLastError();
            }
        }
        if (idtd) {
            ULONG sz = 0;
            void *sh = NULL;
            void *p1 = idtd(GetModuleHandleW(NULL), TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz, &sh);
            void *p99 = idtd(GetModuleHandleW(NULL), TRUE, 99, &sz, &sh);
            o_imp = (p1 != NULL && sz > 0);
            o_d99 = (p99 != NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("init=%d set=%d get=%d/%d cl=%d,%d/%s dir=%d/%d",
            o_init, o_set, o_get, sp_eq, o_cl1, o_cl2, fmt_err(e_cl2, s1), o_imp, o_d99);
    }

    /* S126-WO-67: WMI IWbemPath parser (CLSID_WbemDefPath) */
    if (CASE("S126-WO-67.wmi_iwbempath_parser")) {
        static const GUID clsid_wp = { 0xCF4CC405u, 0xE2C5u, 0x4DDDu, { 0xB3, 0xCE, 0x5E, 0x75, 0x82, 0xD8, 0xC9, 0xFA } };
        static const GUID iid_wp   = { 0x3BC15AF2u, 0x736Cu, 0x477Eu, { 0x9E, 0x51, 0x23, 0x8A, 0xF8, 0x66, 0x7D, 0xCC } };
        typedef HRESULT (WINAPI *fn_set)(void *, ULONG, LPCWSTR);
        typedef HRESULT (WINAPI *fn_gstr)(void *, ULONG *, LPWSTR);
        typedef HRESULT (WINAPI *fn_gcnt)(void *, ULONG *);
        typedef HRESULT (WINAPI *fn_gns)(void *, ULONG, ULONG *, LPWSTR);
        typedef HRESULT (WINAPI *fn_gkl)(void *, void **);
        typedef HRESULT (WINAPI *fn_gk2)(void *, ULONG, ULONG, ULONG *, LPWSTR, VARIANT *, ULONG *);
        void *wp = NULL, *kl = NULL;
        HRESULT hcc = E_FAIL, hset = E_FAIL, hbad = E_FAIL;
        ULONG nsc = 0, kc = 0;
        char ssrv[16] = "-", sns0[16] = "-", sns1[16] = "-", scls[32] = "-", skn[16] = "-", skv[16] = "-";

        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hcc = CoCreateInstance(&clsid_wp, NULL, CLSCTX_INPROC_SERVER, &iid_wp, &wp);
        if (SUCCEEDED(hcc) && wp) {
            hset = ((fn_set)vtbl_of(wp)[3])(wp, 4 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\"");
            if (SUCCEEDED(hset)) {
                WCHAR b[64];
                ULONG bl;
                bl = 64; if (SUCCEEDED(((fn_gstr)vtbl_of(wp)[7])(wp, &bl, b))) w_to_ascii(b, ssrv, 16);
                ((fn_gcnt)vtbl_of(wp)[8])(wp, &nsc);
                bl = 64; if (nsc >= 1 && SUCCEEDED(((fn_gns)vtbl_of(wp)[10])(wp, 0, &bl, b))) w_to_ascii(b, sns0, 16);
                bl = 64; if (nsc >= 2 && SUCCEEDED(((fn_gns)vtbl_of(wp)[10])(wp, 1, &bl, b))) w_to_ascii(b, sns1, 16);
                bl = 64; if (SUCCEEDED(((fn_gstr)vtbl_of(wp)[21])(wp, &bl, b))) w_to_ascii(b, scls, 32);
                if (SUCCEEDED(((fn_gkl)vtbl_of(wp)[22])(wp, &kl)) && kl) {
                    ((fn_gcnt)vtbl_of(kl)[3])(kl, &kc);
                    if (kc >= 1) {
                        VARIANT kv;
                        ULONG cimt = 0;
                        VariantInit(&kv);
                        bl = 64;
                        if (SUCCEEDED(((fn_gk2)vtbl_of(kl)[7])(kl, 0, 0, &bl, b, &kv, &cimt))) {
                            w_to_ascii(b, skn, 16);
                            if (kv.vt == VT_BSTR && kv.bstrVal) w_to_ascii(kv.bstrVal, skv, 16);
                        }
                        VariantClear(&kv);
                    }
                    com_rel(kl);
                }
            }
            hbad = ((fn_set)vtbl_of(wp)[3])(wp, 4, L":::invalid=path===");
            com_rel(wp);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("cc=%08lX set=%08lX srv=%s ns=%lu/%s,%s cls=%s key=%lu/%s=%s bad=%08lX",
            (unsigned long)hcc, (unsigned long)hset, ssrv, (unsigned long)nsc, sns0, sns1, scls,
            (unsigned long)kc, skn, skv, (unsigned long)hbad);
    }

    /* S126-WO-68: ntdll RtlBitMap (0-count edges, FindClearBitsAndSet), Rtl SList, RtlCompareMemory */
    if (CASE("S126-WO-68.ntdll_rtl_bitmap_slist_cmp")) {
        typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } S126_BM;
        typedef void  (WINAPI *fn_bmi)(S126_BM *, ULONG *, ULONG);
        typedef void  (WINAPI *fn_bmop)(S126_BM *, ULONG, ULONG);
        typedef ULONG (WINAPI *fn_bmf)(S126_BM *, ULONG, ULONG);
        typedef ULONG (WINAPI *fn_bmn)(S126_BM *);
        typedef BOOLEAN (WINAPI *fn_bma)(S126_BM *, ULONG, ULONG);
        typedef SIZE_T (WINAPI *fn_cmp)(const void *, const void *, SIZE_T);
        typedef void  (WINAPI *fn_sli)(PSLIST_HEADER);
        typedef PSLIST_ENTRY (WINAPI *fn_slpush)(PSLIST_HEADER, PSLIST_ENTRY);
        typedef PSLIST_ENTRY (WINAPI *fn_slpop)(PSLIST_HEADER);
        typedef USHORT (WINAPI *fn_sldep)(PSLIST_HEADER);
        typedef PSLIST_ENTRY (WINAPI *fn_slfl)(PSLIST_HEADER);
        fn_bmi    bmi    = g_nt ? (fn_bmi)GET(g_nt, "RtlInitializeBitMap") : NULL;
        fn_bmop   bmset  = g_nt ? (fn_bmop)GET(g_nt, "RtlSetBits") : NULL;
        fn_bmop   bmclr  = g_nt ? (fn_bmop)GET(g_nt, "RtlClearBits") : NULL;
        fn_bmf    bmfcs  = g_nt ? (fn_bmf)GET(g_nt, "RtlFindClearBitsAndSet") : NULL;
        fn_bmn    bmnset = g_nt ? (fn_bmn)GET(g_nt, "RtlNumberOfSetBits") : NULL;
        fn_bma    bmas   = g_nt ? (fn_bma)GET(g_nt, "RtlAreBitsSet") : NULL;
        fn_cmp    rcmp   = g_nt ? (fn_cmp)GET(g_nt, "RtlCompareMemory") : NULL;
        fn_sli    sli    = g_nt ? (fn_sli)GET(g_nt, "RtlInitializeSListHead") : NULL;
        fn_slpush slpush = g_nt ? (fn_slpush)GET(g_nt, "RtlInterlockedPushEntrySList") : NULL;
        fn_slpop  slpop  = g_nt ? (fn_slpop)GET(g_nt, "RtlInterlockedPopEntrySList") : NULL;
        fn_sldep  sldep  = g_nt ? (fn_sldep)GET(g_nt, "RtlQueryDepthSList") : NULL;
        fn_slfl   slfl   = g_nt ? (fn_slfl)GET(g_nt, "RtlInterlockedFlushSList") : NULL;
        ULONG f0 = 999, f3 = 999, fbig = 999, nset = 999;
        int as0 = -1, as3 = -1;
        SIZE_T c_eq = 99, c_df = 99, c_0 = 99;
        USHORT d1 = 99, d2 = 99, d3 = 99;
        int pop_ok = 0, fl_ok = 0;

        if (bmi && bmset && bmclr && bmfcs && bmnset && bmas) {
            ULONG bits[2] = { 0, 0 };
            S126_BM bm;
            bmi(&bm, bits, 16);
            bmset(&bm, 0, 4);
            f0 = bmfcs(&bm, 0, 0);
            f3 = bmfcs(&bm, 3, 0); /* should find at bit 4 and set bits 4..6 */
            fbig = bmfcs(&bm, 20, 0); /* 0xFFFFFFFF */
            as0 = bmas(&bm, 0, 0) ? 1 : 0;
            as3 = bmas(&bm, 4, 3) ? 1 : 0;
            bmclr(&bm, 5, 1);
            nset = bmnset(&bm); /* 4 + 3 - 1 = 6 */
        }
        if (rcmp) {
            c_eq = rcmp("abcdef", "abcdef", 6);
            c_df = rcmp("abcXef", "abcdef", 6);
            c_0  = rcmp("a", "b", 0);
        }
        if (sli && slpush && slpop && sldep && slfl) {
            /* 16-byte aligned heap alloc for SLIST_HEADER + SLIST_ENTRY on x64 */
            BYTE *mem = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (mem) {
                PSLIST_HEADER hdr = (PSLIST_HEADER)mem;
                PSLIST_ENTRY e1 = (PSLIST_ENTRY)(mem + 64);
                PSLIST_ENTRY e2 = (PSLIST_ENTRY)(mem + 128);
                PSLIST_ENTRY p, f;
                sli(hdr);
                slpush(hdr, e1);
                slpush(hdr, e2);
                d1 = sldep(hdr);
                p = slpop(hdr);
                pop_ok = (p == e2);
                d2 = sldep(hdr);
                f = slfl(hdr);
                fl_ok = (f == e1);
                d3 = sldep(hdr);
                VirtualFree(mem, 0, MEM_RELEASE);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("bm=%lu/%lu/%08lX/%d/%d/%lu cmp=%lu/%lu/%lu sl=%u/%d/%u/%d/%u",
            (unsigned long)f0, (unsigned long)f3, (unsigned long)fbig, as0, as3, (unsigned long)nset,
            (unsigned long)c_eq, (unsigned long)c_df, (unsigned long)c_0,
            (unsigned)d1, pop_ok, (unsigned)d2, fl_ok, (unsigned)d3);
    }
}

static const Group g_groups[] = {
    { "env",               grp_env,                  0, 0, 15000 },
    { "rp_s125_a",         grp_rp_s125_a,            0, 0, 20000 },
    { "rp_s125_b",         grp_rp_s125_b,            0, 0, 20000 },
    { "wo_loader_actctx",  grp_wo_loader_actctx_fs,  0, 0, 20000 },
    { "wo_sync_proc_reg",  grp_wo_sync_proc_apc_wait,0, 0, 25000 },
    { "wo_u32_ctrl_win",   grp_wo_u32_controls_win,  0, 0, 20000 },
    { "wo_gdi_dw_wic",     grp_wo_gdi_dwrite_wic_font,0,0, 20000 },
    { "wo_com_ole_shl",    grp_wo_com_ole_shell_shl, 0, 0, 20000 },
    { "wo_net_http_cry",   grp_wo_net_http_crypto_sec,0,0, 20000 },
    { "wo_crt_nls_ver",    grp_wo_crt_nls_time_math, 0, 0, 20000 },
    { "wo_media_misc",     grp_wo_media_misc_sys,    0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s126");
}
