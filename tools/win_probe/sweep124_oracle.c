/*
 * sweep124_oracle.c - Sweep 124 Windows 11 26100 Leniency & Real-OSS Oracle (120 probes)
 *
 *   S124-CSR-01..60: CRT/UCRT (msvcrt & ucrtbase), DPAPI/CredMan/SSPI/Security,
 *                    PSAPI/TlHelp32/PDH, RPC/UUID, DNSAPI, Cabinet, LZ32, Services/EventLog.
 *   S124-GHD-01..60: DXGI/D3D11-WARP/D3D9-NULLREF, HidP/RawInput, ODBC/SQL,
 *                    IMM32/UXTheme/DWM/SHCore/CommDlg, Userenv/WinSpool/WtsApi/PowrProf/Mscms.
 *
 * Strict C11 compatibility for BOTH MSVC VS 2026 (cl /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpedantic -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <tlhelp32.h>
#include <time.h>
#include <math.h>
#include <locale.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif

/* ==== Common Constants & Helpers ==== */
#define S124_SENTINEL 0x12345678u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S124_SENTINEL || e == SEED) return "kept";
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

static int ci_eq_w(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return a == b;
    return _wcsicmp(a, b) == 0;
}

static HWND make_hidden_wnd(const WCHAR *cls, HWND parent)
{
    static int reg_done = 0;
    DWORD style = parent ? WS_CHILD : WS_OVERLAPPEDWINDOW;
    if (!reg_done) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S124HiddenWndCls";
        RegisterClassW(&wc);
        reg_done = 1;
    }
    return CreateWindowExW(0, cls ? cls : L"S124HiddenWndCls", L"s124", style,
                           0, 0, 16, 16, parent, NULL, GetModuleHandleW(NULL), NULL);
}

/* ==== CRT Invalid-Parameter Handler & Function Pointers ==== */
typedef void (__cdecl *s124_invparam_fn)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned int, uintptr_t);
static void __cdecl s124_noop_invparam(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned int d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
}

typedef s124_invparam_fn (__cdecl *fn_set_iph)(s124_invparam_fn);
typedef int *(__cdecl *fn_errno_p)(void);

typedef struct {
    HMODULE hm, hu;
    fn_errno_p m_errno, u_errno;
    fn_set_iph m_set_iph, u_set_tiph, u_set_iph;
    s124_invparam_fn prev_m, prev_ut, prev_u;
} CrtCtx;

static void crt_init(CrtCtx *c)
{
    memset(c, 0, sizeof *c);
    c->hm = LoadLibraryW(L"msvcrt.dll");
    c->hu = LoadLibraryW(L"ucrtbase.dll");
    if (c->hm) {
        c->m_errno = (fn_errno_p)GET(c->hm, "_errno");
        c->m_set_iph = (fn_set_iph)GET(c->hm, "_set_invalid_parameter_handler");
        if (c->m_set_iph) c->prev_m = c->m_set_iph(s124_noop_invparam);
    }
    if (c->hu) {
        c->u_errno = (fn_errno_p)GET(c->hu, "_errno");
        c->u_set_tiph = (fn_set_iph)GET(c->hu, "_set_thread_local_invalid_parameter_handler");
        c->u_set_iph = (fn_set_iph)GET(c->hu, "_set_invalid_parameter_handler");
        if (c->u_set_tiph) c->prev_ut = c->u_set_tiph(s124_noop_invparam);
        else if (c->u_set_iph) c->prev_u = c->u_set_iph(s124_noop_invparam);
    }
}

static void crt_fini(CrtCtx *c)
{
    if (c->m_set_iph) c->m_set_iph(c->prev_m);
    if (c->u_set_tiph) c->u_set_tiph(c->prev_ut);
    else if (c->u_set_iph) c->u_set_iph(c->prev_u);
}

static void set_e(fn_errno_p ep, int v) { if (ep) *ep() = v; }
static int get_e(fn_errno_p ep) { return ep ? *ep() : -999; }

typedef int (__cdecl *fn_ucrt_vsp)(uint64_t, char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *fn_ucrt_vswp)(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list);

static int __cdecl call_u_vsp(fn_ucrt_vsp f, uint64_t opt, char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = f(opt, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int __cdecl call_u_vswp(fn_ucrt_vswp f, uint64_t opt, WCHAR *buf, size_t n, const WCHAR *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = f(opt, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

/* Windows ABI _stat64 layout (48 bytes on both x64 and x86) */
typedef struct {
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned int st_rdev;
    int64_t st_size;
    int64_t st_atime;
    int64_t st_mtime;
    int64_t st_ctime;
} S124_STAT64;
_Static_assert(sizeof(S124_STAT64) == 56, "S124_STAT64 size");

/* =====================================================================
 * GROUP 1: csr_crt1 (S124-CSR-01..08)
 * ===================================================================== */
static void grp_csr_crt1(int arg)
{
    CrtCtx crt;
    (void)arg;
    crt_init(&crt);
    if (!crt.hm || !crt.hu) {
        if (CASE("S124-CSR-01.snprintf_narrow")) { g_ret = 0; g_err = 0; ROW("missing=crt"); }
        crt_fini(&crt);
        return;
    }

    if (CASE("S124-CSR-01.snprintf_narrow")) {
        typedef int (__cdecl *fn_sn)(char *, size_t, const char *, ...);
        fn_sn m_sn = (fn_sn)GET(crt.hm, "_snprintf");
        fn_ucrt_vsp u_vsp = (fn_ucrt_vsp)GET(crt.hu, "__stdio_common_vsprintf");
        char b[16];
        int m_cnt = -99, r_ex = -99, r_tr = -99, e_ex = -1, e_tr = -1;
        unsigned b4_ex = 0, b5_ex = 0, b3_tr = 0, b4_tr = 0;
        int r_us = -99, e_us = -1, r_ul5 = -99, r_ul4 = -99, r_ud = -99;
        unsigned b3_us = 0, b5_ul = 0, b4_ul = 0, b3_ud = 0;

        if (m_sn) {
            m_cnt = m_sn(NULL, 0, "%s", "hello");
            memset(b, 0xAA, sizeof b);
            set_e(crt.m_errno, 0);
            r_ex = m_sn(b, 5, "hello");
            e_ex = get_e(crt.m_errno);
            b4_ex = (unsigned char)b[4];
            b5_ex = (unsigned char)b[5];

            memset(b, 0xAA, sizeof b);
            set_e(crt.m_errno, 0);
            r_tr = m_sn(b, 4, "hello");
            e_tr = get_e(crt.m_errno);
            b3_tr = (unsigned char)b[3];
            b4_tr = (unsigned char)b[4];
        }
        if (u_vsp) {
            memset(b, 0xAA, sizeof b);
            set_e(crt.u_errno, 7);
            r_us = call_u_vsp(u_vsp, 2, b, 4, "hello");
            e_us = get_e(crt.u_errno);
            b3_us = (unsigned char)b[3];

            memset(b, 0xAA, sizeof b);
            r_ul5 = call_u_vsp(u_vsp, 1, b, 5, "hello");
            b5_ul = (unsigned char)b[5];

            memset(b, 0xAA, sizeof b);
            r_ul4 = call_u_vsp(u_vsp, 1, b, 4, "hello");
            b4_ul = (unsigned char)b[4];

            memset(b, 0xAA, sizeof b);
            r_ud = call_u_vsp(u_vsp, 0, b, 4, "hello");
            b3_ud = (unsigned char)b[3];
        }
        g_ret = 1; g_err = 0;
        ROW("mcnt=%d mex=%d/%u/%u/%d mtr=%d/%u/%u/%d ustd=%d/%u/%d uleg=%d/%u/%d/%u udef=%d/%u",
            m_cnt, r_ex, b4_ex, b5_ex, e_ex, r_tr, b3_tr, b4_tr, e_tr,
            r_us, b3_us, e_us, r_ul5, b5_ul, r_ul4, b4_ul, r_ud, b3_ud);
    }

    if (CASE("S124-CSR-02.snwprintf_wide")) {
        typedef int (__cdecl *fn_snw)(WCHAR *, size_t, const WCHAR *, ...);
        fn_snw m_snw = (fn_snw)GET(crt.hm, "_snwprintf");
        fn_snw m_swc = (fn_snw)GET(crt.hm, "_swprintf_c");
        fn_ucrt_vswp u_vswp = (fn_ucrt_vswp)GET(crt.hu, "__stdio_common_vswprintf");
        WCHAR w[16];
        int wcnt = -99, r_ex = -99, e_ex = -1, r_tr = -99, e_tr = -1;
        unsigned w4_ex = 0, w5_ex = 0, w3_tr = 0, w4_tr = 0;
        int r_wc = -99, r_us = -99, r_ud = -99, r_u0 = -99;
        unsigned w4_wc = 0, w3_us = 0, w3_ud = 0;
        int i;

        if (m_snw) {
            wcnt = m_snw(NULL, 0, L"%s", L"hello");
            for (i = 0; i < 16; i++) w[i] = 0x5555;
            set_e(crt.m_errno, 0);
            r_ex = m_snw(w, 5, L"hello");
            e_ex = get_e(crt.m_errno);
            w4_ex = w[4]; w5_ex = w[5];

            for (i = 0; i < 16; i++) w[i] = 0x5555;
            set_e(crt.m_errno, 0);
            r_tr = m_snw(w, 4, L"hello");
            e_tr = get_e(crt.m_errno);
            w3_tr = w[3]; w4_tr = w[4];
        }
        if (m_swc) {
            for (i = 0; i < 16; i++) w[i] = 0x5555;
            r_wc = m_swc(w, 5, L"hello");
            w4_wc = w[4];
        }
        if (u_vswp) {
            for (i = 0; i < 16; i++) w[i] = 0x5555;
            r_us = call_u_vswp(u_vswp, 2, w, 4, L"hello");
            w3_us = w[3];

            for (i = 0; i < 16; i++) w[i] = 0x5555;
            r_ud = call_u_vswp(u_vswp, 0, w, 4, L"hello");
            w3_ud = w[3];

            r_u0 = call_u_vswp(u_vswp, 0, w, 0, L"hello");
        }
        g_ret = 1; g_err = 0;
        ROW("wcnt=%d wex=%d/%u/%u/%d wtr=%d/%u/%u/%d wc=%d/%u ustd=%d/%u udef=%d/%u/%d",
            wcnt, r_ex, w4_ex, w5_ex, e_ex, r_tr, w3_tr, w4_tr, e_tr,
            r_wc, w4_wc, r_us, w3_us, r_ud, w3_ud, r_u0);
    }

    if (CASE("S124-CSR-03.printf_specifiers")) {
        typedef int (__cdecl *fn_sn)(char *, size_t, const char *, ...);
        typedef int (__cdecl *fn_snw)(WCHAR *, size_t, const WCHAR *, ...);
        fn_sn m_sn = (fn_sn)GET(crt.hm, "_snprintf");
        fn_snw m_snw = (fn_snw)GET(crt.hm, "_snwprintf");
        fn_ucrt_vsp u_vsp = (fn_ucrt_vsp)GET(crt.hu, "__stdio_common_vsprintf");
        fn_ucrt_vswp u_vswp = (fn_ucrt_vswp)GET(crt.hu, "__stdio_common_vswprintf");
        char mb[128] = {0}, ub[128] = {0}, pbuf[32] = {0}, altb[32] = {0};
        WCHAR mw[64] = {0}, uw0[64] = {0}, uw4[64] = {0};
        char mw_a[64] = {0}, uw0_a[64] = {0}, uw4_a[64] = {0};
        int m_ok = 0, plen = 0, pup = 0;
        void *ptrv = (void *)(uintptr_t)0x12ABu;
        const char *exp_p = (sizeof(void *) == 8) ? "00000000000012AB" : "000012AB";
        char exp_n[128];

        snprintf(exp_n, sizeof exp_n, "a|W|L|h|-42|%s|(null)", exp_p);
        if (m_sn && u_vsp) {
            m_sn(mb, sizeof mb, "%s|%S|%ls|%hs|%I64d|%p|%s",
                 "a", L"W", L"L", "h", (long long)-42, ptrv, (const char *)NULL);
            call_u_vsp(u_vsp, 2, ub, sizeof ub, "%s|%S|%ls|%hs|%I64d|%p|%s",
                       "a", L"W", L"L", "h", (long long)-42, ptrv, (const char *)NULL);
            m_ok = (strcmp(mb, exp_n) == 0 && strcmp(ub, exp_n) == 0);
            call_u_vsp(u_vsp, 2, pbuf, sizeof pbuf, "%p", ptrv);
            plen = (int)strlen(pbuf);
            pup = (strcmp(pbuf, exp_p) == 0);
            call_u_vsp(u_vsp, 2, altb, sizeof altb, "%#p", (void *)(uintptr_t)0x1Au);
        }
        if (m_snw) {
            m_snw(mw, 64, L"%s|%S|%ls|%hs", L"W", "A", L"L", "H");
            w_to_ascii(mw, mw_a, sizeof mw_a);
        }
        if (u_vswp) {
            call_u_vswp(u_vswp, 0, uw0, 64, L"%s|%S", "A", L"W");
            call_u_vswp(u_vswp, 4, uw4, 64, L"%s|%S", L"W", "A");
            w_to_ascii(uw0, uw0_a, sizeof uw0_a);
            w_to_ascii(uw4, uw4_a, sizeof uw4_a);
        }
        g_ret = 1; g_err = 0;
        ROW("m_ok=%d plen=%d pup=%d mw=%s uw0=%s uw4=%s altp=%s",
            m_ok, plen, pup, mw_a, uw0_a, uw4_a, altb);
    }

    if (CASE("S124-CSR-04.strtod_wcstod")) {
        typedef double (__cdecl *fn_sd)(const char *, char **);
        typedef double (__cdecl *fn_wd)(const WCHAR *, WCHAR **);
        fn_sd u_sd = (fn_sd)GET(crt.hu, "strtod");
        fn_wd u_wd = (fn_wd)GET(crt.hu, "wcstod");
        fn_sd m_sd = (fn_sd)GET(crt.hm, "strtod");
        char *ep = NULL;
        WCHAR *wep = NULL;
        int uinf_ok = 0, uinf_end = -1;
        uint64_t b_nan = 0, b_ind = 0, b_snan = 0;
        double v24 = 0, v16 = 0, vd = 0, ve = 0, vov = 0, vud = 0, mvd = 0;
        int ed = -1, ee = -1, e_ov = -1, e_ud = -1, is_ov = 0, is_ud0 = 0, enab = -1;
        int eminf = -1, emhex = -1, emd = -1, w_ok = 0;

        if (u_sd && u_wd) {
            const char *s1 = "  +inf";
            double d1 = u_sd(s1, &ep);
            double d2 = u_wd(L"-INFINITY", &wep);
            uinf_ok = (isinf(d1) && d1 > 0 && isinf(d2) && d2 < 0);
            uinf_end = (int)(ep - s1);

            double dn = u_sd("nan", NULL);
            double di = u_sd("nan(ind)", NULL);
            double ds = u_sd("nan(snan)", NULL);
            memcpy(&b_nan, &dn, 8);
            memcpy(&b_ind, &di, 8);
            memcpy(&b_snan, &ds, 8);

            v24 = u_sd("0x1.8p4", NULL);
            v16 = u_wd(L"0x1p+4", &wep);
            w_ok = (v16 == 16.0);

            const char *sd = "1.5d2";
            vd = u_sd(sd, &ep); ed = (int)(ep - sd);
            const char *se = "1.5e+";
            ve = u_sd(se, &ep); ee = (int)(ep - se);

            set_e(crt.u_errno, 0);
            vov = u_sd("1e400", NULL);
            e_ov = get_e(crt.u_errno);
            is_ov = isinf(vov) ? 1 : 0;

            set_e(crt.u_errno, 0);
            vud = u_sd("1e-400", NULL);
            e_ud = get_e(crt.u_errno);
            is_ud0 = (vud == 0.0) ? 1 : 0;

            const char *snab = "nan(a-b)";
            (void)u_sd(snab, &ep);
            enab = (int)(ep - snab);
        }
        if (m_sd) {
            const char *s_i = "inf", *s_h = "0x1p4", *s_d = "1.5d2";
            (void)m_sd(s_i, &ep); eminf = (int)(ep - s_i);
            (void)m_sd(s_h, &ep); emhex = (int)(ep - s_h);
            mvd = m_sd(s_d, &ep); emd = (int)(ep - s_d);
        }
        g_ret = 1; g_err = 0;
        ROW("uinf=%d/%d unan=%016llX/%016llX/%016llX uhex=%d/%d/%d ud=%.1f/%d ue=%.1f/%d ovf=%d/%d udf=%d/%d nab=%d minf=%d mhex=%d md=%.1f/%d",
            uinf_ok, uinf_end,
            (unsigned long long)b_nan, (unsigned long long)b_ind, (unsigned long long)b_snan,
            (int)v24, (int)v16, w_ok, vd, ed, ve, ee,
            is_ov, e_ov, is_ud0, e_ud, enab, eminf, emhex, mvd, emd);
    }

    if (CASE("S124-CSR-05.strtoi64_wcstoui64")) {
        typedef int64_t (__cdecl *fn_i64)(const char *, char **, int);
        typedef uint64_t (__cdecl *fn_wu64)(const WCHAR *, WCHAR **, int);
        fn_i64 m_i64 = (fn_i64)GET(crt.hm, "_strtoi64");
        fn_wu64 m_wu64 = (fn_wu64)GET(crt.hm, "_wcstoui64");
        fn_i64 u_i64 = (fn_i64)GET(crt.hu, "_strtoi64");
        fn_wu64 u_wu64 = (fn_wu64)GET(crt.hu, "_wcstoui64");
        char *ep = NULL;
        WCHAR *wep = NULL;
        long long v8 = 0, v0 = 0, v16 = 0, b36_1 = 0, b36_2 = 0;
        int e0 = -1, m_0xz = -1, m_m0x = -1, u_0xz = -1, u_m0x = -1;
        int sovf_max = 0, sovf_min = 0, m_neg1_e = -1, eb1 = -1, eb37 = -1, km = -1, ku = -1;
        unsigned long long m_neg = 0, u_neg = 0;

        if (m_i64 && m_wu64 && u_i64 && u_wu64) {
            const char *s08 = "08", *s0xz = "0xZ", *sm0x = "-0x";
            v8 = m_i64("010", NULL, 0);
            v0 = m_i64(s08, &ep, 0); e0 = (int)(ep - s08);
            v16 = m_i64("0x10", NULL, 0);

            (void)m_i64(s0xz, &ep, 16); m_0xz = (int)(ep - s0xz);
            (void)m_i64(sm0x, &ep, 16); m_m0x = (int)(ep - sm0x);
            (void)u_i64(s0xz, &ep, 16); u_0xz = (int)(ep - s0xz);
            (void)u_i64(sm0x, &ep, 16); u_m0x = (int)(ep - sm0x);

            b36_1 = u_i64("z", NULL, 36);
            b36_2 = u_i64("ZZ", NULL, 36);

            set_e(crt.u_errno, 0);
            int64_t vmax = u_i64("9223372036854775808", NULL, 10);
            sovf_max = (vmax == INT64_MAX && get_e(crt.u_errno) == 34);
            set_e(crt.u_errno, 0);
            int64_t vmin = u_i64("-9223372036854775809", NULL, 10);
            sovf_min = (vmin == INT64_MIN && get_e(crt.u_errno) == 34);

            set_e(crt.m_errno, 7);
            uint64_t mn1 = m_wu64(L"-1", &wep, 10);
            m_neg1_e = (mn1 == UINT64_MAX) ? get_e(crt.m_errno) : -1;

            set_e(crt.m_errno, 0);
            m_neg = (unsigned long long)m_wu64(L"-18446744073709551616", NULL, 10);
            set_e(crt.u_errno, 0);
            u_neg = (unsigned long long)u_wu64(L"-18446744073709551616", NULL, 10);

            set_e(crt.u_errno, 0);
            (void)u_i64("10", NULL, 1); eb1 = get_e(crt.u_errno);
            set_e(crt.u_errno, 0);
            (void)u_i64("10", NULL, 37); eb37 = get_e(crt.u_errno);

            set_e(crt.m_errno, 7); (void)m_i64("42", &ep, 10); km = get_e(crt.m_errno);
            set_e(crt.u_errno, 7); (void)u_i64("42", &ep, 10); ku = get_e(crt.u_errno);
        }
        g_ret = 1; g_err = 0;
        ROW("mb0=%lld/%lld/%d/%lld m0x=%d/%d u0x=%d/%d b36=%lld/%lld sovf=%d/%d uneg=%llu/%llu/%d badb=%d/%d keep=%d/%d",
            v8, v0, e0, v16, m_0xz, m_m0x, u_0xz, u_m0x, b36_1, b36_2,
            sovf_max, sovf_min, m_neg, u_neg, m_neg1_e, eb1, eb37, km, ku);
    }

    if (CASE("S124-CSR-06.splitpath_s")) {
        typedef int (__cdecl *fn_wsp)(const WCHAR *, WCHAR *, size_t, WCHAR *, size_t, WCHAR *, size_t, WCHAR *, size_t);
        fn_wsp wsp = (fn_wsp)GET(crt.hu, "_wsplitpath_s");
        WCHAR drv[8], dir[32], fn[32], ext[32];
        char da[8], ira[32], fna[32], exa[32], dfn[32], dex[32];
        int r1 = -1, rdot = -1, rpart = -1, rmm1 = -1, rmm2 = -1, d0 = -1, rovf = -1, allz = 0, eovf = -1;

        if (wsp) {
            r1 = wsp(L"C:\\dir/sub\\file.tar.gz", drv, 8, dir, 32, fn, 32, ext, 32);
            w_to_ascii(drv, da, sizeof da); w_to_ascii(dir, ira, sizeof ira);
            w_to_ascii(fn, fna, sizeof fna); w_to_ascii(ext, exa, sizeof exa);

            rdot = wsp(L"C:\\dir\\.gitignore", drv, 8, dir, 32, fn, 32, ext, 32);
            w_to_ascii(fn, dfn, sizeof dfn); w_to_ascii(ext, dex, sizeof dex);

            rpart = wsp(L"C:\\dir\\foo.txt", NULL, 0, NULL, 0, fn, 32, ext, 32);

            drv[0] = L'Q';
            rmm1 = wsp(L"C:\\a.txt", drv, 0, NULL, 0, NULL, 0, NULL, 0);
            d0 = (int)drv[0];
            rmm2 = wsp(L"C:\\a.txt", NULL, 4, NULL, 0, NULL, 0, NULL, 0);

            drv[0] = L'X'; dir[0] = L'X'; fn[0] = L'X'; ext[0] = L'X';
            set_e(crt.u_errno, 0);
            rovf = wsp(L"C:\\dir\\file.gz", drv, 8, dir, 32, fn, 32, ext, 2);
            eovf = get_e(crt.u_errno);
            allz = (drv[0] == 0 && dir[0] == 0 && fn[0] == 0 && ext[0] == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("full=%d/%s/%s/%s/%s dot=%d/%s/%s part=%d mm=%d/%d/%d ovf=%d/%d/%d",
            r1, da, ira, fna, exa, rdot, dfn[0] ? dfn : "-", dex, rpart, rmm1, rmm2, d0, rovf, allz, eovf);
    }

    if (CASE("S124-CSR-07.makepath_s")) {
        typedef int (__cdecl *fn_wmp)(WCHAR *, size_t, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
        fn_wmp wmp = (fn_wmp)GET(crt.hu, "_wmakepath_s");
        WCHAR buf[64];
        int r1 = -1, eq1 = 0, r2 = -1, eq2 = 0, r3 = -1, eq3 = 0;
        int ro2 = -1, z2 = 0, ro5 = -1, z5 = 0, rov = -1, eqov = 0;

        if (wmp) {
            r1 = wmp(buf, 64, L"C", L"a/b", L"foo", L"txt");
            eq1 = (wcscmp(buf, L"C:a/b\\foo.txt") == 0);

            r2 = wmp(buf, 64, L"D:", L"x/", L"bar", L".c");
            eq2 = (wcscmp(buf, L"D:x/bar.c") == 0);

            r3 = wmp(buf, 3, L"C", NULL, NULL, NULL);
            eq3 = (wcscmp(buf, L"C:") == 0);

            buf[0] = L'Z';
            ro2 = wmp(buf, 2, L"C", NULL, NULL, NULL);
            z2 = (buf[0] == 0);

            buf[0] = L'Z';
            ro5 = wmp(buf, 5, L"C", L"ab", L"cd", NULL);
            z5 = (buf[0] == 0);

            wcscpy(buf, L"name");
            rov = wmp(buf, 64, L"C", L"dir", buf, L"txt");
            eqov = (wcscmp(buf, L"C:dir\\name.txt") == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("n1=%d/%d n2=%d/%d ex3=%d/%d ov2=%d/%d ov5=%d/%d ovl=%d/%d",
            r1, eq1, r2, eq2, r3, eq3, ro2, z2, ro5, z5, rov, eqov);
    }

    if (CASE("S124-CSR-08.access_wstat64")) {
        typedef int (__cdecl *fn_ws64)(const WCHAR *, S124_STAT64 *);
        typedef int (__cdecl *fn_wa)(const WCHAR *, int);
        fn_ws64 m_st = (fn_ws64)GET(crt.hm, "_wstat64");
        fn_ws64 u_st = (fn_ws64)GET(crt.hu, "_wstat64");
        fn_wa m_ac = (fn_wa)GET(crt.hm, "_waccess");
        fn_wa u_ac = (fn_wa)GET(crt.hu, "_waccess");
        WCHAR pdir[MAX_PATH], pdir_bs[MAX_PATH], pfile[MAX_PATH], pfile_bs[MAX_PATH], pro[MAX_PATH];
        S124_STAT64 st;
        int mdir = -9, emdir = -1, udir = -9, eudir = -1, isd = 0;
        int msl = -9, emsl = -1, usl = -9, eusl = -1;
        int mfsl = -9, ufsl = -9, mcr = -9, ucr = -9, cdev = -1, mcd = -9, ucd = -9, mnul = -9;
        unsigned nul_mode = 0;
        int adsl = -9, afsl = -9, aro2 = -9, aro4 = -9, am8 = -9, au8 = -9;

        path_in(pdir, L"st_dir");
        CreateDirectoryW(pdir, NULL);
        _snwprintf(pdir_bs, MAX_PATH, L"%ls\\", pdir); pdir_bs[MAX_PATH - 1] = 0;
        path_in(pfile, L"st_f.txt");
        write_all_file(pfile, "abc", 3);
        _snwprintf(pfile_bs, MAX_PATH, L"%ls\\", pfile); pfile_bs[MAX_PATH - 1] = 0;
        path_in(pro, L"st_ro.txt");
        write_all_file(pro, "ro", 2);
        SetFileAttributesW(pro, FILE_ATTRIBUTE_READONLY);

        if (m_st && u_st) {
            memset(&st, 0, sizeof st); set_e(crt.m_errno, 0); mdir = m_st(pdir, &st); emdir = get_e(crt.m_errno);
            memset(&st, 0, sizeof st); set_e(crt.u_errno, 0); udir = u_st(pdir, &st); eudir = get_e(crt.u_errno);
            isd = ((st.st_mode & 0xF000u) == 0x4000u);

            set_e(crt.m_errno, 0); msl = m_st(pdir_bs, &st); emsl = get_e(crt.m_errno);
            set_e(crt.u_errno, 0); usl = u_st(pdir_bs, &st); eusl = get_e(crt.u_errno);

            mfsl = m_st(pfile_bs, &st);
            ufsl = u_st(pfile_bs, &st);

            memset(&st, 0, sizeof st); mcr = m_st(L"C:\\", &st);
            memset(&st, 0, sizeof st); ucr = u_st(L"C:\\", &st); cdev = (int)st.st_dev;
            mcd = m_st(L"C:", &st); ucd = u_st(L"C:", &st);

            memset(&st, 0, sizeof st); mnul = m_st(L"NUL", &st); nul_mode = st.st_mode;
        }
        if (m_ac && u_ac) {
            adsl = u_ac(pdir_bs, 0);
            afsl = u_ac(pfile_bs, 0);
            aro2 = u_ac(pro, 2);
            aro4 = u_ac(pro, 4);
            am8 = m_ac(pfile, 8);
            au8 = u_ac(pfile, 8);
        }
        SetFileAttributesW(pro, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(pro); DeleteFileW(pfile); RemoveDirectoryW(pdir);
        g_ret = 1; g_err = 0;
        ROW("mdir=%d/%d udir=%d/%d/%d mdir_sl=%d/%d udir_sl=%d/%d f_sl=%d/%d croot=%d/%d/%d cd=%d/%d nul=%d/0x%X acc=%d/%d/%d/%d/%d/%d",
            mdir, emdir, udir, eudir, isd, msl, emsl, usl, eusl, mfsl, ufsl,
            mcr, ucr, cdev, mcd, ucd, mnul, nul_mode, adsl, afsl, aro2, aro4, am8, au8);
    }

    crt_fini(&crt);
}

/* =====================================================================
 * GROUP 2: csr_crt2 (S124-CSR-09..16)
 * ===================================================================== */
static int g_qs_magic = 0x5124BEEF;
static int g_qs_ctx_ok = 1;
static int __cdecl s124_cmp_s(void *ctx, const void *a, const void *b)
{
    int va = *(const int *)a, vb = *(const int *)b;
    if (ctx != &g_qs_magic) g_qs_ctx_ok = 0;
    return (va > vb) - (va < vb);
}

static void grp_csr_crt2(int arg)
{
    CrtCtx crt;
    (void)arg;
    crt_init(&crt);
    if (!crt.hm || !crt.hu) {
        if (CASE("S124-CSR-09.osfhandle")) { g_ret = 0; g_err = 0; ROW("missing=crt"); }
        crt_fini(&crt);
        return;
    }

    if (CASE("S124-CSR-09.osfhandle")) {
        typedef int (__cdecl *fn_open_osf)(intptr_t, int);
        typedef intptr_t (__cdecl *fn_get_osf)(int);
        typedef int (__cdecl *fn_wr)(int, const void *, unsigned int);
        typedef int (__cdecl *fn_cl)(int);
        fn_open_osf u_open = (fn_open_osf)GET(crt.hu, "_open_osfhandle");
        fn_get_osf u_get = (fn_get_osf)GET(crt.hu, "_get_osfhandle");
        fn_wr u_wr = (fn_wr)GET(crt.hu, "_write");
        fn_cl u_cl = (fn_cl)GET(crt.hu, "_close");
        int r1 = -9, e1 = -1, r0 = -9, e0 = -1, r2 = -9, e2 = -1;
        int f1 = -9, fe1 = -1, f2 = -9, fe2 = -1, f9 = -9, fe9 = -1;
        int eq = 0, raw_len = -1, rc = -9, ec = -1;
        WCHAR fp[MAX_PATH];

        path_in(fp, L"osf.txt");
        if (u_open && u_get && u_wr && u_cl) {
            set_e(crt.u_errno, 0); r1 = u_open((intptr_t)INVALID_HANDLE_VALUE, 0); e1 = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); r0 = u_open(0, 0); e0 = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); r2 = u_open((intptr_t)-2, 0); e2 = get_e(crt.u_errno);

            set_e(crt.u_errno, 0); f1 = (int)u_get(-1); fe1 = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); f2 = (int)u_get(-2); fe2 = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); f9 = (int)u_get(9999); fe9 = get_e(crt.u_errno);

            HANDLE h = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                int fd = u_open((intptr_t)h, 0);
                if (fd >= 0) {
                    eq = (u_get(fd) == (intptr_t)h);
                    u_wr(fd, "A\nB", 3);
                    u_cl(fd);
                    set_e(crt.u_errno, 0);
                    rc = (int)u_get(fd);
                    ec = get_e(crt.u_errno);
                } else {
                    CloseHandle(h);
                }
                HANDLE hr = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (hr != INVALID_HANDLE_VALUE) {
                    char rb[16];
                    DWORD nr = 0;
                    if (ReadFile(hr, rb, sizeof rb, &nr, NULL)) raw_len = (int)nr;
                    CloseHandle(hr);
                }
                DeleteFileW(fp);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("invh=%d/%d/%d/%d/%d/%d invfd=%d/%d/%d/%d/%d/%d eq=%d wlen=%d closed=%d/%d",
            r1, e1, r0, e0, r2, e2, f1, fe1, f2, fe2, f9, fe9, eq, raw_len, rc, ec);
    }

    if (CASE("S124-CSR-10.putenv_wputenv_s")) {
        typedef int (__cdecl *fn_pe)(const char *);
        typedef int (__cdecl *fn_wpes)(const WCHAR *, const WCHAR *);
        typedef char *(__cdecl *fn_ge)(const char *);
        fn_pe u_pe = (fn_pe)GET(crt.hu, "_putenv");
        fn_wpes u_wpes = (fn_wpes)GET(crt.hu, "_wputenv_s");
        fn_ge u_ge = (fn_ge)GET(crt.hu, "getenv");
        int rs = -9, gok = 0, wok = 0, rr = -9, gone = 0, wgone = 0, rmiss = -9;
        int rnoeq = -9, enoeq = -1, remp1 = -9, remp2 = -9, req = -9, leaked = 0;
        WCHAR wb[32];

        if (u_pe && u_wpes && u_ge) {
            rs = u_pe("S124_ENV=hello");
            const char *v = u_ge("S124_ENV");
            gok = (v && strcmp(v, "hello") == 0);
            wb[0] = 0;
            wok = (GetEnvironmentVariableW(L"S124_ENV", wb, 32) == 5 && wcscmp(wb, L"hello") == 0);

            rr = u_wpes(L"S124_ENV", L"");
            gone = (u_ge("S124_ENV") == NULL);
            SetLastError(S124_SENTINEL);
            wgone = (GetEnvironmentVariableW(L"S124_ENV", wb, 32) == 0 && GetLastError() == 203);

            rmiss = u_pe("S124_NEVER_SET=");
            set_e(crt.u_errno, 0); rnoeq = u_pe("S124_NOEQ"); enoeq = get_e(crt.u_errno);
            remp1 = u_pe("=val");
            remp2 = u_wpes(L"", L"val");

            req = u_wpes(L"S124_EQ=BAD", L"1");
            leaked = (u_ge("S124_EQ") != NULL);
            if (leaked) u_pe("S124_EQ=");
        }
        g_ret = 1; g_err = 0;
        ROW("set=%d/%d/%d rem=%d/%d/%d rem_miss=%d noeq=%d/%d emp=%d/%d name_eq=%d/%d",
            rs, gok, wok, rr, gone, wgone, rmiss, rnoeq, enoeq, remp1, remp2, req, leaked);
    }

    if (CASE("S124-CSR-11.set_get_errno")) {
        typedef int (__cdecl *fn_se)(int);
        typedef int (__cdecl *fn_ge)(int *);
        typedef int (__cdecl *fn_sde)(unsigned long);
        typedef int (__cdecl *fn_gde)(unsigned long *);
        fn_se u_se = (fn_se)GET(crt.hu, "_set_errno");
        fn_ge u_ge = (fn_ge)GET(crt.hu, "_get_errno");
        fn_sde u_sde = (fn_sde)GET(crt.hu, "_set_doserrno");
        fn_gde u_gde = (fn_gde)GET(crt.hu, "_get_doserrno");
        int r1 = -1, r2 = -1, v = 0, rn = -1, v2 = 0, rn2 = -1, v3 = 0;
        int d1 = -1, d2 = -1, dn = -1, ea = 0;
        unsigned long dv = 0;

        if (u_se && u_ge && u_sde && u_gde) {
            r1 = u_se(1234);
            r2 = u_ge(&v);
            rn = u_ge(NULL);
            u_ge(&v2);
            rn2 = u_se(-5);
            u_ge(&v3);
            d1 = u_sde(5678);
            d2 = u_gde(&dv);
            dn = u_gde(NULL);
            u_ge(&ea);
            u_se(0);
            u_sde(0);
        }
        g_ret = 1; g_err = 0;
        ROW("rt=%d/%d/%d null_g=%d/%d neg=%d/%d dos=%d/%d/%lu/%d/%d",
            r1, r2, v, rn, v2, rn2, v3, d1, d2, dv, dn, ea);
    }

    if (CASE("S124-CSR-12.qsort_s_bsearch_s")) {
        typedef void (__cdecl *fn_qs)(void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
        typedef void *(__cdecl *fn_bs)(const void *, const void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
        fn_qs u_qs = (fn_qs)GET(crt.hu, "qsort_s");
        fn_bs u_bs = (fn_bs)GET(crt.hu, "bsearch_s");
        int a5[5] = { 5, 1, 4, 2, 3 };
        int a12[12] = { 12, 3, 9, 1, 8, 5, 11, 2, 7, 4, 10, 6 };
        int dup[5] = { 10, 20, 20, 20, 30 };
        int key = 20, sorted = 0, idx = -1, eq_n = -1, eq_sz = -1, eb_sz = -1, eb_nk = -1, eb_nb = -1;

        g_qs_ctx_ok = 1;
        if (u_qs && u_bs) {
            int i, ok5 = 1, ok12 = 1;
            u_qs(a5, 5, sizeof(int), s124_cmp_s, &g_qs_magic);
            u_qs(a12, 12, sizeof(int), s124_cmp_s, &g_qs_magic);
            for (i = 0; i < 5; i++) if (a5[i] != i + 1) ok5 = 0;
            for (i = 0; i < 12; i++) if (a12[i] != i + 1) ok12 = 0;
            sorted = (ok5 && ok12);

            void *found = u_bs(&key, dup, 5, sizeof(int), s124_cmp_s, &g_qs_magic);
            if (found) idx = (int)((const int *)found - dup);

            set_e(crt.u_errno, 0); u_qs(NULL, 0, sizeof(int), s124_cmp_s, &g_qs_magic); eq_n = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); u_qs(a5, 0, 0, s124_cmp_s, &g_qs_magic); eq_sz = get_e(crt.u_errno);

            set_e(crt.u_errno, 0); (void)u_bs(&key, a5, 0, 0, s124_cmp_s, &g_qs_magic); eb_sz = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); (void)u_bs(NULL, a5, 0, sizeof(int), s124_cmp_s, &g_qs_magic); eb_nk = get_e(crt.u_errno);
            set_e(crt.u_errno, 0); (void)u_bs(&key, NULL, 0, sizeof(int), s124_cmp_s, &g_qs_magic); eb_nb = get_e(crt.u_errno);
        }
        g_ret = 1; g_err = 0;
        ROW("qs=%d/%d bs_idx=%d q0=%d/%d b_zsz=%d b_nk=%d b_nb=%d",
            sorted, g_qs_ctx_ok, idx, eq_n, eq_sz, eb_sz, eb_nk, eb_nb);
    }

    if (CASE("S124-CSR-13.gmtime64_mkgmtime64")) {
        typedef int (__cdecl *fn_gt64)(struct tm *, const int64_t *);
        typedef int64_t (__cdecl *fn_mk64)(struct tm *);
        typedef int (__cdecl *fn_pe)(const char *);
        typedef void (__cdecl *fn_tzs)(void);
        fn_gt64 m_gt = (fn_gt64)GET(crt.hm, "_gmtime64_s");
        fn_gt64 u_gt = (fn_gt64)GET(crt.hu, "_gmtime64_s");
        fn_gt64 u_lt = (fn_gt64)GET(crt.hu, "_localtime64_s");
        fn_mk64 u_mk = (fn_mk64)GET(crt.hu, "_mkgmtime64");
        fn_pe u_pe = (fn_pe)GET(crt.hu, "_putenv");
        fn_tzs u_tzs = (fn_tzs)GET(crt.hu, "_tzset");
        struct tm tm1, tm2;
        int64_t t;
        int ur_m1 = -1, ym1 = -9, hm1 = -9, wm1 = -9;
        int r43200 = -1, r43201 = -1, ff_ok = 0;
        int m46800 = -1, m46801 = -1, u1605600 = -1, u1605601 = -1;
        int lt_m1 = -1, lt_0 = -1, mk_m1_e = -1;
        long long mk0 = -9, mk_m1 = -9, mk69 = -9, mk3000 = -9;

        if (u_pe && u_tzs) { u_pe("TZ=UTC0"); u_tzs(); }
        if (m_gt && u_gt && u_lt && u_mk) {
            t = -1; memset(&tm1, 0, sizeof tm1); ur_m1 = u_gt(&tm1, &t);
            ym1 = tm1.tm_year; hm1 = tm1.tm_hour; wm1 = tm1.tm_wday;

            t = -43200; r43200 = u_gt(&tm1, &t);
            t = -43201; memset(&tm1, 0, sizeof tm1); r43201 = u_gt(&tm1, &t);
            ff_ok = (tm1.tm_year == -1);

            t = 0x793406FFFLL + 46800; m46800 = m_gt(&tm1, &t);
            t = 0x793406FFFLL + 46801; m46801 = m_gt(&tm1, &t);
            t = 0x793406FFFLL + 1605600; u1605600 = u_gt(&tm1, &t);
            t = 0x793406FFFLL + 1605601; u1605601 = u_gt(&tm1, &t);

            t = -1; lt_m1 = u_lt(&tm2, &t);
            t = 0; lt_0 = u_lt(&tm2, &t);

            memset(&tm2, 0, sizeof tm2); tm2.tm_year = 70; tm2.tm_mon = 0; tm2.tm_mday = 1;
            mk0 = u_mk(&tm2);

            memset(&tm2, 0, sizeof tm2); tm2.tm_year = 69; tm2.tm_mon = 11; tm2.tm_mday = 31;
            tm2.tm_hour = 23; tm2.tm_min = 59; tm2.tm_sec = 59;
            set_e(crt.u_errno, 0);
            mk_m1 = u_mk(&tm2);
            mk_m1_e = get_e(crt.u_errno);

            memset(&tm2, 0, sizeof tm2); tm2.tm_year = 69; tm2.tm_mon = 0; tm2.tm_mday = 1;
            mk69 = u_mk(&tm2);

            memset(&tm2, 0, sizeof tm2); tm2.tm_year = 1100; tm2.tm_mon = 11; tm2.tm_mday = 31;
            tm2.tm_hour = 23; tm2.tm_min = 59; tm2.tm_sec = 59;
            mk3000 = u_mk(&tm2);
        }
        if (u_pe && u_tzs) { u_pe("TZ="); u_tzs(); }
        g_ret = 1; g_err = 0;
        ROW("m1=%d/%d/%d/%d cut=%d/%d/%d max=%d/%d/%d/%d lt=%d/%d mk=%lld/%lld/%d/%lld/%lld",
            ur_m1, ym1, hm1, wm1, r43200, r43201, ff_ok,
            m46800, m46801, u1605600, u1605601, lt_m1, lt_0,
            mk0, mk_m1, mk_m1_e, mk69, mk3000);
    }

    if (CASE("S124-CSR-14.setlocale")) {
        typedef char *(__cdecl *fn_sl)(int, const char *);
        fn_sl u_sl = (fn_sl)GET(crt.hu, "setlocale");
        fn_sl m_sl = (fn_sl)GET(crt.hm, "setlocale");
        char s0[32] = "-", s4[32] = "-";
        int ok1 = 0, has_u8 = 0, ok2 = 0, ok3 = 0, ok4 = 0, ok5 = 0;
        int ok_bad = -1, e_bad = -1, ok_cat = -1, e_cat = -1, m1 = 0, m_cu8 = 0;

        if (u_sl && m_sl) {
            const char *p = u_sl(0 /* LC_ALL */, NULL);
            if (p) a_sanitize(p, s0, sizeof s0);
            p = u_sl(0, ".UTF8"); ok1 = (p != NULL); has_u8 = (p && (strstr(p, "UTF8") || strstr(p, "utf8") || strstr(p, "65001")));
            p = u_sl(0, ".UTF-8"); ok2 = (p != NULL);
            p = u_sl(0, ".65001"); ok3 = (p != NULL);
            p = u_sl(0, "C.UTF8"); ok4 = (p != NULL); if (p) a_sanitize(p, s4, sizeof s4);
            p = u_sl(0, "POSIX"); ok5 = (p != NULL);

            set_e(crt.u_errno, 7);
            p = u_sl(0, "NoSuchLocale_S124");
            ok_bad = (p != NULL); e_bad = get_e(crt.u_errno);

            set_e(crt.u_errno, 0);
            p = u_sl(99, "C");
            ok_cat = (p != NULL); e_cat = get_e(crt.u_errno);
            u_sl(0, "C");

            m1 = (m_sl(0, ".UTF8") != NULL);
            m_cu8 = (m_sl(0, "C.UTF8") != NULL);
            m_sl(0, "C");
        }
        g_ret = 1; g_err = 0;
        ROW("init=%s u_utf8=%d/%d u_utf8d=%d u_65001=%d u_cutf8=%d/%s u_posix=%d u_bad=%d/%d u_cat=%d/%d m_utf8=%d/%d",
            s0, ok1, has_u8, ok2, ok3, ok4, s4, ok5, ok_bad, e_bad, ok_cat, e_cat, m1, m_cu8);
    }

    if (CASE("S124-CSR-15.gmtime32_mkgmtime32")) {
        typedef int (__cdecl *fn_gt32)(struct tm *, const int32_t *);
        typedef int32_t (__cdecl *fn_mk32)(struct tm *);
        fn_gt32 u_gt32 = (fn_gt32)GET(crt.hu, "_gmtime32_s");
        fn_mk32 u_mk32 = (fn_mk32)GET(crt.hu, "_mkgmtime32");
        struct tm tm1;
        int32_t t;
        int rm1 = -1, ym1 = -9, dm1 = -9, hm1 = -9, mm1 = -9, sm1 = -9;
        int r43200 = -1, h43200 = -9, r43201 = -1, ff = 0, rmax = -1, ymax = -9;
        long mk0 = -9, mkmax = -9, mkovf = -9, mknorm = -9;

        if (u_gt32 && u_mk32) {
            t = -1; memset(&tm1, 0, sizeof tm1); rm1 = u_gt32(&tm1, &t);
            ym1 = tm1.tm_year; dm1 = tm1.tm_mday; hm1 = tm1.tm_hour; mm1 = tm1.tm_min; sm1 = tm1.tm_sec;

            t = -43200; memset(&tm1, 0, sizeof tm1); r43200 = u_gt32(&tm1, &t); h43200 = tm1.tm_hour;
            t = -43201; memset(&tm1, 0, sizeof tm1); r43201 = u_gt32(&tm1, &t); ff = (tm1.tm_year == -1);
            t = 0x7FFFFFFF; memset(&tm1, 0, sizeof tm1); rmax = u_gt32(&tm1, &t); ymax = tm1.tm_year;

            memset(&tm1, 0, sizeof tm1); tm1.tm_year = 70; tm1.tm_mon = 0; tm1.tm_mday = 1;
            mk0 = u_mk32(&tm1);

            memset(&tm1, 0, sizeof tm1); tm1.tm_year = 138; tm1.tm_mon = 0; tm1.tm_mday = 19;
            tm1.tm_hour = 3; tm1.tm_min = 14; tm1.tm_sec = 7;
            mkmax = u_mk32(&tm1);

            memset(&tm1, 0, sizeof tm1); tm1.tm_year = 138; tm1.tm_mon = 0; tm1.tm_mday = 19;
            tm1.tm_hour = 3; tm1.tm_min = 14; tm1.tm_sec = 8;
            mkovf = u_mk32(&tm1);

            memset(&tm1, 0, sizeof tm1); tm1.tm_year = 70; tm1.tm_mon = 0; tm1.tm_mday = 32;
            mknorm = u_mk32(&tm1);
        }
        g_ret = 1; g_err = 0;
        ROW("g_m1=%d/%d/%d/%d/%d/%d g_43200=%d/%d g_43201=%d/%d g_max=%d/%d mk=%ld/%ld/%ld/%ld",
            rm1, ym1, dm1, hm1, mm1, sm1, r43200, h43200, r43201, ff, rmax, ymax, mk0, mkmax, mkovf, mknorm);
    }

    if (CASE("S124-CSR-16.getenv_s_dupenv_s")) {
        typedef int (__cdecl *fn_pe)(const char *);
        typedef int (__cdecl *fn_ges)(size_t *, char *, size_t, const char *);
        typedef int (__cdecl *fn_wges)(size_t *, WCHAR *, size_t, const WCHAR *);
        typedef int (__cdecl *fn_des)(char **, size_t *, const char *);
        typedef void (__cdecl *fn_fr)(void *);
        fn_pe u_pe = (fn_pe)GET(crt.hu, "_putenv");
        fn_ges u_ges = (fn_ges)GET(crt.hu, "getenv_s");
        fn_wges u_wges = (fn_wges)GET(crt.hu, "_wgetenv_s");
        fn_des u_des = (fn_des)GET(crt.hu, "_dupenv_s");
        fn_fr u_fr = (fn_fr)GET(crt.hu, "free");
        char buf[32]; WCHAR wbuf[32]; char *dp = NULL;
        size_t l0 = 99, lsm = 99, lok = 99, lm = 99, lmm = 99, ld = 99, ldm = 99;
        int r0 = -1, rsm = -1, z0 = 0, rok = -1, eq = 0, rm = -1, rmm1 = -1, rmm2 = -1;
        int rd = -1, deq = 0, rdm = -1, pnull = 0;

        if (u_pe && u_ges && u_wges && u_des && u_fr) {
            u_pe("S124_GENV=abcde");
            r0 = u_ges(&l0, NULL, 0, "S124_GENV");
            buf[0] = 'X';
            rsm = u_ges(&lsm, buf, 4, "S124_GENV");
            z0 = (buf[0] == 0);
            rok = u_ges(&lok, buf, 6, "S124_GENV");
            eq = (strcmp(buf, "abcde") == 0);
            rm = u_ges(&lm, buf, 16, "S124_NO_SUCH");
            rmm1 = u_ges(&lmm, buf, 0, "S124_GENV");
            rmm2 = u_wges(&lmm, wbuf, 0, L"S124_GENV");
            rd = u_des(&dp, &ld, "S124_GENV");
            deq = (dp && strcmp(dp, "abcde") == 0);
            if (dp) u_fr(dp);
            dp = (char *)(uintptr_t)0x1;
            rdm = u_des(&dp, &ldm, "S124_NO_SUCH");
            pnull = (dp == NULL && ldm == 0);
            u_pe("S124_GENV=");
        }
        g_ret = 1; g_err = 0;
        ROW("sz=%d/%zu sm=%d/%zu/%d ok=%d/%zu/%d miss=%d/%zu mm=%d/%d dup=%d/%zu/%d/%d/%d",
            r0, l0, rsm, lsm, z0, rok, lok, eq, rm, lm, rmm1, rmm2, rd, ld, deq, rdm, pnull);
    }

    crt_fini(&crt);
}

/* =====================================================================
 * GROUP 3: csr_sec1 (S124-CSR-17..23) — DPAPI, SSPI, GetUserName/Ex
 * ===================================================================== */
typedef struct {
    DWORD fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    DWORD cbMaxToken;
    WCHAR *Name;
    WCHAR *Comment;
} S124_SECPKGW;

typedef struct {
    DWORD fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    DWORD cbMaxToken;
    char *Name;
    char *Comment;
} S124_SECPKGA;

static void grp_csr_sec1(int arg)
{
    HMODULE hcr = LoadLibraryW(L"crypt32.dll");
    HMODULE hsec = LoadLibraryW(L"secur32.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    (void)arg;

    if (CASE("S124-CSR-17.dpapi_roundtrip")) {
        typedef BOOL (WINAPI *fn_cpd)(DATA_BLOB *, const WCHAR *, DATA_BLOB *, void *, void *, DWORD, DATA_BLOB *);
        typedef BOOL (WINAPI *fn_cud)(DATA_BLOB *, WCHAR **, DATA_BLOB *, void *, void *, DWORD, DATA_BLOB *);
        fn_cpd cpd = hcr ? (fn_cpd)GET(hcr, "CryptProtectData") : NULL;
        fn_cud cud = hcr ? (fn_cud)GET(hcr, "CryptUnprotectData") : NULL;
        static const BYTE dpapi_pfx[20] = {
            0x01,0x00,0x00,0x00, 0xD0,0x8C,0x9D,0xDF, 0x01,0x15,0xD1,0x11, 0x8C,0x7A,0x00,0xC0, 0x4F,0xC2,0x97,0xEB
        };
        BYTE pt1[] = "secret-s124";
        DATA_BLOB in1 = { 11, pt1 }, ct1 = { 0, NULL }, out1 = { 0, NULL };
        WCHAR *desc1 = NULL;
        BOOL ok1 = 0, ok2 = 0, ok3 = 0, oklm = 0;
        DWORD e1 = S124_SENTINEL, e2 = S124_SENTINEL;
        int pfx_ok = 0, pt_ok = 0, d_ok = 0, d_null = -1, d_emp = -1;
        char se1[16], se2[16];

        if (cpd && cud) {
            SetLastError(S124_SENTINEL);
            ok1 = cpd(&in1, L"MyDesc", NULL, NULL, NULL, 1 /* UI_FORBIDDEN */, &ct1);
            e1 = GetLastError();
            if (ok1 && ct1.cbData >= 20 && ct1.pbData)
                pfx_ok = (memcmp(ct1.pbData, dpapi_pfx, 20) == 0);
            if (ok1) {
                SetLastError(S124_SENTINEL);
                ok2 = cud(&ct1, &desc1, NULL, NULL, NULL, 1, &out1);
                e2 = GetLastError();
                pt_ok = (ok2 && out1.cbData == 11 && out1.pbData && memcmp(out1.pbData, pt1, 11) == 0);
                d_ok = (ok2 && desc1 && wcscmp(desc1, L"MyDesc") == 0);
                if (out1.pbData) LocalFree(out1.pbData);
                if (desc1) LocalFree(desc1);
                if (ct1.pbData) LocalFree(ct1.pbData);
            }

            BYTE pt3[] = "abc";
            DATA_BLOB in3 = { 3, pt3 }, ct3 = { 0, NULL }, out3 = { 0, NULL };
            WCHAR *desc3 = (WCHAR *)(uintptr_t)0x1;
            if (cpd(&in3, NULL, NULL, NULL, NULL, 1, &ct3)) {
                ok3 = cud(&ct3, &desc3, NULL, NULL, NULL, 1, &out3);
                if (ok3) {
                    d_null = (desc3 == NULL);
                    d_emp = (desc3 && desc3[0] == 0);
                    if (desc3) LocalFree(desc3);
                    if (out3.pbData) LocalFree(out3.pbData);
                }
                if (ct3.pbData) LocalFree(ct3.pbData);
            }

            DATA_BLOB ct4 = { 0, NULL }, out4 = { 0, NULL };
            if (cpd(&in3, NULL, NULL, NULL, NULL, 5 /* UI_FORBIDDEN|LOCAL_MACHINE */, &ct4)) {
                oklm = cud(&ct4, NULL, NULL, NULL, NULL, 1, &out4);
                if (out4.pbData) LocalFree(out4.pbData);
                if (ct4.pbData) LocalFree(ct4.pbData);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("p1=%d/%s/%d u1=%d/%s/%d/%d nd=%d/%d/%d lm=%d",
            ok1, fmt_err(e1, se1), pfx_ok, ok2, fmt_err(e2, se2), pt_ok, d_ok, ok3, d_null, d_emp, oklm);
    }

    if (CASE("S124-CSR-18.dpapi_errors_entropy")) {
        typedef BOOL (WINAPI *fn_cpd)(DATA_BLOB *, const WCHAR *, DATA_BLOB *, void *, void *, DWORD, DATA_BLOB *);
        typedef BOOL (WINAPI *fn_cud)(DATA_BLOB *, WCHAR **, DATA_BLOB *, void *, void *, DWORD, DATA_BLOB *);
        fn_cpd cpd = hcr ? (fn_cpd)GET(hcr, "CryptProtectData") : NULL;
        fn_cud cud = hcr ? (fn_cud)GET(hcr, "CryptUnprotectData") : NULL;
        BOOL oke0 = 0, oku0 = 0, oknp = 0, okwe = 0, okne = 0, okge = 0, oktam = 0, okgarb = 0, okz = 0;
        DWORD enp = S124_SENTINEL, ewe = S124_SENTINEL, ene = S124_SENTINEL;
        DWORD etam = S124_SENTINEL, egarb = S124_SENTINEL, ez = S124_SENTINEL;
        int cb0 = -1, pb0_nn = 0;
        char snp[16], swe[16], sne[16], stam[16], sgarb[16], sz[16];

        if (cpd && cud) {
            BYTE empty_b[1] = { 0 };
            DATA_BLOB ie = { 0, empty_b }, cte = { 0, NULL }, oute = { 0, NULL };
            oke0 = cpd(&ie, NULL, NULL, NULL, NULL, 1, &cte);
            if (oke0) {
                oku0 = cud(&cte, NULL, NULL, NULL, NULL, 1, &oute);
                if (oku0) {
                    cb0 = (int)oute.cbData;
                    pb0_nn = (oute.pbData != NULL);
                    if (oute.pbData) LocalFree(oute.pbData);
                }
                if (cte.pbData) LocalFree(cte.pbData);
            }

            DATA_BLOB inp = { 0, NULL }, ctnp = { 0, NULL };
            SetLastError(S124_SENTINEL);
            oknp = cpd(&inp, NULL, NULL, NULL, NULL, 1, &ctnp);
            enp = GetLastError();
            if (ctnp.pbData) LocalFree(ctnp.pbData);

            BYTE msg[] = "hello", s1[] = "SALT1", s2[] = "SALT2";
            DATA_BLOB im = { 5, msg }, e1 = { 5, s1 }, e2 = { 5, s2 }, ctm = { 0, NULL }, om = { 0, NULL };
            if (cpd(&im, NULL, &e1, NULL, NULL, 1, &ctm)) {
                SetLastError(S124_SENTINEL); okwe = cud(&ctm, NULL, &e2, NULL, NULL, 1, &om); ewe = GetLastError();
                if (om.pbData) { LocalFree(om.pbData); om.pbData = NULL; }
                SetLastError(S124_SENTINEL); okne = cud(&ctm, NULL, NULL, NULL, NULL, 1, &om); ene = GetLastError();
                if (om.pbData) { LocalFree(om.pbData); om.pbData = NULL; }
                okge = cud(&ctm, NULL, &e1, NULL, NULL, 1, &om);
                if (om.pbData) { LocalFree(om.pbData); om.pbData = NULL; }
                if (ctm.cbData > 0) ctm.pbData[ctm.cbData - 1] ^= 1;
                SetLastError(S124_SENTINEL); oktam = cud(&ctm, NULL, &e1, NULL, NULL, 1, &om); etam = GetLastError();
                if (om.pbData) LocalFree(om.pbData);
                LocalFree(ctm.pbData);
            }

            BYTE garb[32];
            memcpy(garb, "NOT_A_DPAPI_BLOB_123456789012345", 32);
            DATA_BLOB ig = { 32, garb }, iz = { 0, garb }, og = { 0, NULL };
            SetLastError(S124_SENTINEL); okgarb = cud(&ig, NULL, NULL, NULL, NULL, 1, &og); egarb = GetLastError();
            if (og.pbData) { LocalFree(og.pbData); og.pbData = NULL; }
            SetLastError(S124_SENTINEL); okz = cud(&iz, NULL, NULL, NULL, NULL, 1, &og); ez = GetLastError();
            if (og.pbData) LocalFree(og.pbData);
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%d/%d/%d np=%d/%s ent=%d/%s/%d/%s/%d tam=%d/%s garb=%d/%s z=%d/%s",
            oke0, oku0, cb0, pb0_nn, oknp, fmt_err(enp, snp),
            okwe, fmt_err(ewe, swe), okne, fmt_err(ene, sne), okge,
            oktam, fmt_err(etam, stam), okgarb, fmt_err(egarb, sgarb), okz, fmt_err(ez, sz));
    }

    if (CASE("S124-CSR-19.crypt_protect_memory")) {
        typedef BOOL (WINAPI *fn_cpm)(void *, DWORD, DWORD);
        fn_cpm cpm = hcr ? (fn_cpm)GET(hcr, "CryptProtectMemory") : NULL;
        fn_cpm cum = hcr ? (fn_cpm)GET(hcr, "CryptUnprotectMemory") : NULL;
        BOOL ok16 = 0, ok16u = 0, okcp = 0, oksl = 0, ok8 = 0, ok5 = 0, ok15 = 0, ok0 = 0, okf3 = 0, okf4 = 0;
        int chg = 0, rst = 0;
        DWORD e8 = S124_SENTINEL, e5 = S124_SENTINEL, e15 = S124_SENTINEL, e0 = S124_SENTINEL;
        DWORD ef3 = S124_SENTINEL, ef4 = S124_SENTINEL;
        char s8[16], s5[16], s15[16], s0[16], sf3[16], sf4[16];

        if (cpm && cum) {
            BYTE b16[16], orig[16];
            memcpy(orig, "0123456789ABCDEF", 16);
            memcpy(b16, orig, 16);
            ok16 = cpm(b16, 16, 0);
            chg = (memcmp(b16, orig, 16) != 0);
            ok16u = cum(b16, 16, 0);
            rst = (memcmp(b16, orig, 16) == 0);

            memcpy(b16, orig, 16);
            okcp = (cpm(b16, 16, 1) && cum(b16, 16, 1) && memcmp(b16, orig, 16) == 0);
            memcpy(b16, orig, 16);
            oksl = (cpm(b16, 16, 2) && cum(b16, 16, 2) && memcmp(b16, orig, 16) == 0);

            BYTE b8[8] = { 1,2,3,4,5,6,7,8 };
            SetLastError(S124_SENTINEL); ok8 = cpm(b8, 8, 0); e8 = GetLastError();
            if (ok8) cum(b8, 8, 0);

            SetLastError(S124_SENTINEL); ok5 = cpm(b16, 5, 0); e5 = GetLastError();
            SetLastError(S124_SENTINEL); ok15 = cpm(b16, 15, 0); e15 = GetLastError();
            SetLastError(S124_SENTINEL); ok0 = cpm(b16, 0, 0); e0 = GetLastError();

            memcpy(b16, orig, 16);
            SetLastError(S124_SENTINEL); okf3 = cpm(b16, 16, 3); ef3 = GetLastError();
            memcpy(b16, orig, 16);
            SetLastError(S124_SENTINEL); okf4 = cpm(b16, 16, 4); ef4 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("b16=%d/%d/%d/%d sc=%d/%d b8=%d/%s badn=%d/%s/%d/%s/%d/%s badf=%d/%s/%d/%s",
            ok16, chg, ok16u, rst, okcp, oksl, ok8, fmt_err(e8, s8),
            ok5, fmt_err(e5, s5), ok15, fmt_err(e15, s15), ok0, fmt_err(e0, s0),
            okf3, fmt_err(ef3, sf3), okf4, fmt_err(ef4, sf4));
    }

    if (CASE("S124-CSR-20.enum_sec_pkgs")) {
        typedef LONG (WINAPI *fn_esp)(ULONG *, S124_SECPKGW **);
        typedef LONG (WINAPI *fn_fcb)(void *);
        fn_esp esp = hsec ? (fn_esp)GET(hsec, "EnumerateSecurityPackagesW") : NULL;
        fn_fcb fcb = hsec ? (fn_fcb)GET(hsec, "FreeContextBuffer") : NULL;
        ULONG cnt = 0, i;
        S124_SECPKGW *pkgs = NULL;
        LONG st = -1, st_f1 = -1, st_fn = -1, st_nc = -1;
        int neg = 0, ntlm = 0, sch = 0, kerb = 0, all_v1 = 1;

        if (esp && fcb) {
            st = esp(&cnt, &pkgs);
            if (st == 0 && pkgs) {
                for (i = 0; i < cnt; i++) {
                    if (pkgs[i].wVersion != 1 || !pkgs[i].Name || !pkgs[i].cbMaxToken) all_v1 = 0;
                    if (pkgs[i].Name) {
                        if (ci_eq_w(pkgs[i].Name, L"Negotiate")) neg = 1;
                        if (ci_eq_w(pkgs[i].Name, L"NTLM")) ntlm = 1;
                        if (ci_eq_w(pkgs[i].Name, L"Schannel") ||
                            ci_eq_w(pkgs[i].Name, L"Microsoft Unified Security Protocol Provider")) sch = 1;
                        if (ci_eq_w(pkgs[i].Name, L"Kerberos")) kerb = 1;
                    }
                }
                st_f1 = fcb(pkgs);
            }
            st_fn = fcb(NULL);
            g_exc = 0;
            TRY { st_nc = esp(NULL, &pkgs); } CATCH;
            if (g_exc) { st_nc = (LONG)g_exc; g_exc = 0; }
        }
        g_ret = 1; g_err = 0;
        ROW("st=%08lX cnt_ok=%d v1=%d has=%d/%d/%d/%d f1=%08lX fn=%08lX nc=%08lX",
            (unsigned long)st, cnt > 0, all_v1, neg, ntlm, sch, kerb,
            (unsigned long)st_f1, (unsigned long)st_fn, (unsigned long)st_nc);
    }

    if (CASE("S124-CSR-21.query_sec_pkg_info")) {
        typedef LONG (WINAPI *fn_qspw)(WCHAR *, S124_SECPKGW **);
        typedef LONG (WINAPI *fn_qspa)(char *, S124_SECPKGA **);
        typedef LONG (WINAPI *fn_fcb)(void *);
        fn_qspw qspw = hsec ? (fn_qspw)GET(hsec, "QuerySecurityPackageInfoW") : NULL;
        fn_qspa qspa = hsec ? (fn_qspa)GET(hsec, "QuerySecurityPackageInfoA") : NULL;
        fn_fcb fcb = hsec ? (fn_fcb)GET(hsec, "FreeContextBuffer") : NULL;
        static WCHAR w_neg[] = L"Negotiate", w_ntlm[] = L"NTLM", w_sch[] = L"Schannel";
        static WCHAR w_mu[] = L"Microsoft Unified Security Protocol Provider", w_lo[] = L"ntlm", w_miss[] = L"NoSuchPkg_S124";
        static char a_ntlm[] = "NTLM";
        S124_SECPKGW *p = NULL;
        S124_SECPKGA *pa = NULL;
        LONG st_neg = -1, st_ntlm = -1, st_sch = -1, st_mu = -1, st_lo = -1, st_miss = -1, st_null = -1, st_a = -1;
        unsigned r_neg = 0, r_ntlm = 0, r_sch = 0, r_mu = 0;

        if (qspw && qspa && fcb) {
            st_neg = qspw(w_neg, &p); if (st_neg == 0 && p) { r_neg = p->wRPCID; fcb(p); p = NULL; }
            st_ntlm = qspw(w_ntlm, &p); if (st_ntlm == 0 && p) { r_ntlm = p->wRPCID; fcb(p); p = NULL; }
            st_sch = qspw(w_sch, &p); if (st_sch == 0 && p) { r_sch = p->wRPCID; fcb(p); p = NULL; }
            st_mu = qspw(w_mu, &p); if (st_mu == 0 && p) { r_mu = p->wRPCID; fcb(p); p = NULL; }
            st_lo = qspw(w_lo, &p); if (st_lo == 0 && p) { fcb(p); p = NULL; }
            st_miss = qspw(w_miss, &p); if (st_miss == 0 && p) { fcb(p); p = NULL; }
            g_exc = 0;
            TRY { st_null = qspw(NULL, &p); } CATCH;
            if (g_exc) { st_null = (LONG)g_exc; g_exc = 0; }
            st_a = qspa(a_ntlm, &pa); if (st_a == 0 && pa) { fcb(pa); pa = NULL; }
        }
        g_ret = 1; g_err = 0;
        ROW("neg=%08lX/%u ntlm=%08lX/%u sch=%08lX/%u muspp=%08lX/%u lo=%08lX miss=%08lX null=%08lX a=%08lX",
            (unsigned long)st_neg, r_neg, (unsigned long)st_ntlm, r_ntlm,
            (unsigned long)st_sch, r_sch, (unsigned long)st_mu, r_mu,
            (unsigned long)st_lo, (unsigned long)st_miss, (unsigned long)st_null, (unsigned long)st_a);
    }

    if (CASE("S124-CSR-22.get_user_name")) {
        typedef BOOL (WINAPI *fn_gunw)(WCHAR *, DWORD *);
        typedef BOOL (WINAPI *fn_guna)(char *, DWORD *);
        fn_gunw gunw = hadv ? (fn_gunw)GET(hadv, "GetUserNameW") : NULL;
        fn_guna guna = hadv ? (fn_guna)GET(hadv, "GetUserNameA") : NULL;
        WCHAR wbuf[260] = { 0 };
        char abuf[260] = { 0 };
        BOOL ok0 = 0, oksm = 0, okex = 0, oknl = 0, okb0 = 0, oka0 = 0, oka1 = 0;
        DWORD e0 = S124_SENTINEL, esm = S124_SENTINEL, enl = S124_SENTINEL, eb0 = S124_SENTINEL, ea0 = S124_SENTINEL;
        DWORD need = 0, n1 = 0, n2 = 0, n3 = 256, nb0 = 0, na = 0;
        int gt1 = 0, eq1 = 0, eq2 = 0, leneq = 0, aeq = 0;
        char s0[16], ssm[16], snl[16], sb0[16], sa0[16];

        if (gunw && guna) {
            SetLastError(S124_SENTINEL); ok0 = gunw(NULL, &need); e0 = GetLastError();
            gt1 = (need > 1);
            if (need > 1 && need < 260) {
                n1 = need - 1;
                SetLastError(S124_SENTINEL); oksm = gunw(wbuf, &n1); esm = GetLastError();
                eq1 = (n1 == need);

                n2 = need;
                okex = gunw(wbuf, &n2);
                eq2 = (n2 == need);
                leneq = (okex && wcslen(wbuf) + 1 == need);
            }
            SetLastError(S124_SENTINEL); oknl = gunw(NULL, &n3); enl = GetLastError();
            SetLastError(S124_SENTINEL); okb0 = gunw(wbuf, &nb0); eb0 = GetLastError();

            SetLastError(S124_SENTINEL); oka0 = guna(NULL, &na); ea0 = GetLastError();
            if (na > 1 && na < 260) {
                DWORD na2 = na;
                oka1 = guna(abuf, &na2);
                aeq = (oka1 && na2 == na && strlen(abuf) + 1 == na);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%d/%s/%d sm=%d/%s/%d ex=%d/%d/%d nl=%d/%s b0=%d/%s a=%d/%s/%d/%d",
            ok0, fmt_err(e0, s0), gt1, oksm, fmt_err(esm, ssm), eq1, okex, eq2, leneq,
            oknl, fmt_err(enl, snl), okb0, fmt_err(eb0, sb0), oka0, fmt_err(ea0, sa0), oka1, aeq);
    }

    if (CASE("S124-CSR-23.get_user_name_ex")) {
        typedef BOOLEAN (WINAPI *fn_gunexw)(int, WCHAR *, ULONG *);
        fn_gunexw gunex = hsec ? (fn_gunexw)GET(hsec, "GetUserNameExW") : NULL;
        WCHAR buf[260] = { 0 };
        BOOLEAN ok0 = 0, oksm = 0, okex = 0, oknl = 0, okunk = 0, ok99 = 0;
        DWORD e0 = S124_SENTINEL, esm = S124_SENTINEL, enl = S124_SENTINEL, eunk = S124_SENTINEL, e99 = S124_SENTINEL;
        ULONG need = 0, sz1 = 0, sz2 = 0, sz3 = 256, sz4 = 256, sz5 = 256;
        int eq1 = 0, excl = 0, hasbs = 0, eq3 = 0;
        char s0[16], ssm[16], snl[16], sunk[16], s99[16];

        if (gunex) {
            SetLastError(S124_SENTINEL); ok0 = gunex(2 /* NameSamCompatible */, NULL, &need); e0 = GetLastError();
            if (need > 2 && need < 260) {
                sz1 = need - 1;
                SetLastError(S124_SENTINEL); oksm = gunex(2, buf, &sz1); esm = GetLastError();
                eq1 = (sz1 == need);

                sz2 = need;
                okex = gunex(2, buf, &sz2);
                excl = (okex && sz2 == need - 1 && wcslen(buf) == sz2);
                hasbs = (okex && wcschr(buf, L'\\') != NULL);
            }
            SetLastError(S124_SENTINEL); oknl = gunex(2, NULL, &sz3); enl = GetLastError();
            eq3 = (sz3 == need);
            SetLastError(S124_SENTINEL); okunk = gunex(0 /* NameUnknown */, buf, &sz4); eunk = GetLastError();
            SetLastError(S124_SENTINEL); ok99 = gunex(99, buf, &sz5); e99 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%d/%s sm=%d/%s/%d ex=%d/%d/%d nl=%d/%s/%d unk=%d/%s f99=%d/%s",
            (int)ok0, fmt_err(e0, s0), (int)oksm, fmt_err(esm, ssm), eq1,
            (int)okex, excl, hasbs, (int)oknl, fmt_err(enl, snl), eq3,
            (int)okunk, fmt_err(eunk, sunk), (int)ok99, fmt_err(e99, s99));
    }
}

/* =====================================================================
 * GROUP 4: csr_sec2 (S124-CSR-24..29) — LookupAccount, SID/SDDL, CredMan
 * ===================================================================== */
typedef struct {
    DWORD Flags;
    DWORD Type;
    WCHAR *TargetName;
    WCHAR *Comment;
    FILETIME LastWritten;
    DWORD CredentialBlobSize;
    BYTE *CredentialBlob;
    DWORD Persist;
    DWORD AttributeCount;
    void *Attributes;
    WCHAR *TargetAlias;
    WCHAR *UserName;
} S124_CREDW;

static void grp_csr_sec2(int arg)
{
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    typedef BOOL (WINAPI *fn_s2sid)(const WCHAR *, PSID *);
    typedef BOOL (WINAPI *fn_sid2s)(PSID, WCHAR **);
    typedef BOOL (WINAPI *fn_las)(const WCHAR *, PSID, WCHAR *, DWORD *, WCHAR *, DWORD *, SID_NAME_USE *);
    typedef BOOL (WINAPI *fn_lan)(const WCHAR *, const WCHAR *, PSID, DWORD *, WCHAR *, DWORD *, SID_NAME_USE *);
    typedef BOOL (WINAPI *fn_eqsid)(PSID, PSID);
    typedef BOOL (WINAPI *fn_vs)(PSID);
    fn_s2sid s2sid = hadv ? (fn_s2sid)GET(hadv, "ConvertStringSidToSidW") : NULL;
    fn_sid2s sid2s = hadv ? (fn_sid2s)GET(hadv, "ConvertSidToStringSidW") : NULL;
    fn_las las = hadv ? (fn_las)GET(hadv, "LookupAccountSidW") : NULL;
    fn_lan lan = hadv ? (fn_lan)GET(hadv, "LookupAccountNameW") : NULL;
    fn_eqsid eqsid = hadv ? (fn_eqsid)GET(hadv, "EqualSid") : NULL;
    fn_vs vsid = hadv ? (fn_vs)GET(hadv, "IsValidSid") : NULL;
    (void)arg;

    if (CASE("S124-CSR-24.lookup_account_sid")) {
        PSID s_ev = NULL, s_sys = NULL, s_adm = NULL, s_unm = NULL;
        WCHAR nm[128], dm[128];
        DWORD nl, dl;
        SID_NAME_USE use = 0;
        BOOL ok_ev0 = 0, ok_ev = 0, ok_sys = 0, ok_adm = 0, ok_unm = 0, ok_nu = 0, ok_nn = 0;
        DWORD e_ev0 = S124_SENTINEL, e_unm = S124_SENTINEL, e_nu = S124_SENTINEL, e_nn = S124_SENTINEL;
        DWORD ev0_n = 0, ev0_d = 0, ev_n = 0, ev_d = 0;
        int ev_nm = 0, ev_dm = 0, ev_u = 0, sys_nm = 0, sys_dm = 0, sys_u = 0, adm_nm = 0, adm_dm = 0, adm_u = 0;
        int nu_exc = 0, nn_exc = 0;
        char sev0[16], sunm[16], snu[16], snn[16];

        if (s2sid && las) {
            s2sid(L"S-1-1-0", &s_ev);
            s2sid(L"S-1-5-18", &s_sys);
            s2sid(L"S-1-5-32-544", &s_adm);
            s2sid(L"S-1-5-99999", &s_unm);

            if (s_ev) {
                nl = 0; dl = 0; SetLastError(S124_SENTINEL);
                ok_ev0 = las(NULL, s_ev, NULL, &nl, NULL, &dl, &use);
                e_ev0 = GetLastError(); ev0_n = nl; ev0_d = dl;

                nl = 128; dl = 128; nm[0] = 0; dm[0] = 0;
                ok_ev = las(NULL, s_ev, nm, &nl, dm, &dl, &use);
                ev_nm = (ok_ev && wcscmp(nm, L"Everyone") == 0);
                ev_dm = (ok_ev && dm[0] == 0);
                ev_n = nl; ev_d = dl; ev_u = (int)use;

                nl = 64; dl = 64; SetLastError(S124_SENTINEL);
                g_exc = 0;
                TRY { ok_nu = las(NULL, s_ev, nm, &nl, dm, &dl, NULL); e_nu = GetLastError(); } CATCH;
                nu_exc = (g_exc != 0); g_exc = 0;

                nl = 64; dl = 64; SetLastError(S124_SENTINEL);
                g_exc = 0;
                TRY { ok_nn = las(NULL, s_ev, NULL, &nl, dm, &dl, &use); e_nn = GetLastError(); } CATCH;
                nn_exc = (g_exc != 0); g_exc = 0;
            }
            if (s_sys) {
                nl = 128; dl = 128;
                ok_sys = las(NULL, s_sys, nm, &nl, dm, &dl, &use);
                sys_nm = (ok_sys && wcscmp(nm, L"SYSTEM") == 0);
                sys_dm = (ok_sys && wcscmp(dm, L"NT AUTHORITY") == 0);
                sys_u = (int)use;
            }
            if (s_adm) {
                nl = 128; dl = 128;
                ok_adm = las(NULL, s_adm, nm, &nl, dm, &dl, &use);
                adm_nm = (ok_adm && wcscmp(nm, L"Administrators") == 0);
                adm_dm = (ok_adm && wcscmp(dm, L"BUILTIN") == 0);
                adm_u = (int)use;
            }
            if (s_unm) {
                nl = 128; dl = 128; SetLastError(S124_SENTINEL);
                ok_unm = las(NULL, s_unm, nm, &nl, dm, &dl, &use);
                e_unm = GetLastError();
            }
            if (s_ev) LocalFree(s_ev);
            if (s_sys) LocalFree(s_sys);
            if (s_adm) LocalFree(s_adm);
            if (s_unm) LocalFree(s_unm);
        }
        g_ret = 1; g_err = 0;
        ROW("ev0=%d/%s/%lu/%lu ev=%d/%d/%d/%lu/%lu/%d sys=%d/%d/%d/%d adm=%d/%d/%d/%d unm=%d/%s nu=%d/%s/%d nn=%d/%s/%d",
            ok_ev0, fmt_err(e_ev0, sev0), ev0_n, ev0_d,
            ok_ev, ev_nm, ev_dm, ev_n, ev_d, ev_u,
            ok_sys, sys_nm, sys_dm, sys_u,
            ok_adm, adm_nm, adm_dm, adm_u,
            ok_unm, fmt_err(e_unm, sunm),
            ok_nu, nu_exc ? "EXC" : fmt_err(e_nu, snu), nu_exc,
            ok_nn, nn_exc ? "EXC" : fmt_err(e_nn, snn), nn_exc);
    }

    if (CASE("S124-CSR-25.lookup_account_name")) {
        PSID s_ev = NULL, s_sys = NULL, s_adm = NULL;
        BYTE sbuf[128];
        WCHAR dbuf[128];
        DWORD sl, dl, sl_q = 0, dl_q = 0, sl_aft = 0, dl_aft = 0;
        SID_NAME_USE use = 0;
        BOOL okq = 0, ok1 = 0, okmiss = 0, oknu = 0;
        DWORD eq = S124_SENTINEL, emiss = S124_SENTINEL, enu = S124_SENTINEL;
        int d_unt = 0, ev_eq = 0, ev_u = 0, sys_eq = 0, ls_eq = 0, adm_eq = 0, adm_u = 0, nu_exc = 0;
        char sq[16], smiss[16], snu[16];

        if (s2sid && lan && eqsid) {
            s2sid(L"S-1-1-0", &s_ev);
            s2sid(L"S-1-5-18", &s_sys);
            s2sid(L"S-1-5-32-544", &s_adm);

            wcscpy(dbuf, L"ZZZZ");
            sl = 0; dl = 64; SetLastError(S124_SENTINEL);
            okq = lan(NULL, L"Everyone", NULL, &sl, dbuf, &dl, &use);
            eq = GetLastError(); sl_q = sl; dl_q = dl;
            d_unt = (dbuf[0] == L'Z');

            sl = 64; dl = 64;
            ok1 = lan(NULL, L"Everyone", sbuf, &sl, dbuf, &dl, &use);
            ev_eq = (ok1 && s_ev && eqsid(sbuf, s_ev));
            sl_aft = sl; dl_aft = dl; ev_u = (int)use;

            sl = 128; dl = 128;
            if (lan(NULL, L"NT AUTHORITY\\SYSTEM", sbuf, &sl, dbuf, &dl, &use))
                sys_eq = (s_sys && eqsid(sbuf, s_sys) && use == SidTypeWellKnownGroup);

            sl = 128; dl = 128;
            if (lan(NULL, L"LocalSystem", sbuf, &sl, dbuf, &dl, &use))
                ls_eq = (s_sys && eqsid(sbuf, s_sys) && wcscmp(dbuf, L"NT AUTHORITY") == 0);

            sl = 128; dl = 128;
            if (lan(NULL, L"BUILTIN\\Administrators", sbuf, &sl, dbuf, &dl, &use)) {
                adm_eq = (s_adm && eqsid(sbuf, s_adm));
                adm_u = (int)use;
            }

            sl = 128; dl = 128; SetLastError(S124_SENTINEL);
            okmiss = lan(NULL, L"NoSuchAccount_S124_XYZ", sbuf, &sl, dbuf, &dl, &use);
            emiss = GetLastError();

            sl = 64; dl = 64; SetLastError(S124_SENTINEL);
            g_exc = 0;
            TRY { oknu = lan(NULL, L"Everyone", sbuf, &sl, dbuf, &dl, NULL); enu = GetLastError(); } CATCH;
            nu_exc = (g_exc != 0); g_exc = 0;

            if (s_ev) LocalFree(s_ev);
            if (s_sys) LocalFree(s_sys);
            if (s_adm) LocalFree(s_adm);
        }
        g_ret = 1; g_err = 0;
        ROW("q=%d/%s/%lu/%lu/%d ev=%d/%d/%lu/%lu/%d sys=%d/%d adm=%d/%d miss=%d/%s nu=%d/%s/%d",
            okq, fmt_err(eq, sq), sl_q, dl_q, d_unt,
            ok1, ev_eq, sl_aft, dl_aft, ev_u,
            sys_eq, ls_eq, adm_eq, adm_u,
            okmiss, fmt_err(emiss, smiss),
            oknu, nu_exc ? "EXC" : fmt_err(enu, snu), nu_exc);
    }

    if (CASE("S124-CSR-26.sid_string_aliases")) {
        typedef BOOL (WINAPI *fn_isid)(PSID, PSID_IDENTIFIER_AUTHORITY, BYTE);
        typedef DWORD *(WINAPI *fn_gsa)(PSID, DWORD);
        fn_isid initsid = hadv ? (fn_isid)GET(hadv, "InitializeSid") : NULL;
        fn_gsa gsa = hadv ? (fn_gsa)GET(hadv, "GetSidSubAuthority") : NULL;
        BYTE b0[32], bhi[32];
        SID_IDENTIFIER_AUTHORITY a0 = { { 0,0,0,0,0,0 } };
        SID_IDENTIFIER_AUTHORITY ahi = { { 0x00,0x01,0x00,0x00,0x00,0x02 } };
        WCHAR *sw = NULL;
        char s0[32] = "-", shi[48] = "-";
        BOOL ok0 = 0, okhi = 0, okzz = 0;
        DWORD e0 = S124_SENTINEL, ezz = S124_SENTINEL, ens = S124_SENTINEL, eno = S124_SENTINEL, esn = S124_SENTINEL;
        int al_wd = 0, al_sy = 0, al_ba = 0, al_au = 0, al_lo = 0;
        char se0[16], szz[16], sns[16], sno[16], ssn[16];

        if (initsid && gsa && sid2s && s2sid && eqsid) {
            initsid(b0, &a0, 0);
            SetLastError(S124_SENTINEL); ok0 = sid2s(b0, &sw); e0 = GetLastError();
            if (ok0 && sw) { w_to_ascii(sw, s0, sizeof s0); LocalFree(sw); sw = NULL; }

            initsid(bhi, &ahi, 1); *gsa(bhi, 0) = 5;
            okhi = sid2s(bhi, &sw);
            if (okhi && sw) { w_to_ascii(sw, shi, sizeof shi); LocalFree(sw); sw = NULL; }

            PSID p1 = NULL, p2 = NULL;
            if (s2sid(L"WD", &p1) && s2sid(L"S-1-1-0", &p2)) { al_wd = eqsid(p1, p2); }
            if (p1) LocalFree(p1);
            if (p2) LocalFree(p2);
            p1 = p2 = NULL;
            if (s2sid(L"SY", &p1) && s2sid(L"S-1-5-18", &p2)) { al_sy = eqsid(p1, p2); }
            if (p1) LocalFree(p1);
            if (p2) LocalFree(p2);
            p1 = p2 = NULL;
            if (s2sid(L"BA", &p1) && s2sid(L"S-1-5-32-544", &p2)) { al_ba = eqsid(p1, p2); }
            if (p1) LocalFree(p1);
            if (p2) LocalFree(p2);
            p1 = p2 = NULL;
            if (s2sid(L"AU", &p1) && s2sid(L"S-1-5-11", &p2)) { al_au = eqsid(p1, p2); }
            if (p1) LocalFree(p1);
            if (p2) LocalFree(p2);
            p1 = p2 = NULL;
            if (s2sid(L"wd", &p1) && s2sid(L"S-1-1-0", &p2)) { al_lo = eqsid(p1, p2); }
            if (p1) LocalFree(p1);
            if (p2) LocalFree(p2);
            p1 = p2 = NULL;

            SetLastError(S124_SENTINEL); okzz = s2sid(L"ZZ", &p1); ezz = GetLastError();
            if (p1) { LocalFree(p1); p1 = NULL; }
            SetLastError(S124_SENTINEL); (void)s2sid(NULL, &p1); ens = GetLastError();
            SetLastError(S124_SENTINEL); (void)s2sid(L"S-1-1-0", NULL); eno = GetLastError();
            SetLastError(S124_SENTINEL); (void)sid2s(NULL, &sw); esn = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("s0=%d/%s/%s shi=%d/%s al=%d/%d/%d/%d/%d bad=%d/%s/%s/%s/%s",
            ok0, s0, fmt_err(e0, se0), okhi, shi,
            al_wd, al_sy, al_ba, al_au, al_lo,
            okzz, fmt_err(ezz, szz), fmt_err(ens, sns), fmt_err(eno, sno), fmt_err(esn, ssn));
    }

    if (CASE("S124-CSR-27.sddl_roundtrip")) {
        typedef BOOL (WINAPI *fn_s2sd)(const WCHAR *, DWORD, PSECURITY_DESCRIPTOR *, ULONG *);
        typedef BOOL (WINAPI *fn_sd2s)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, WCHAR **, ULONG *);
        typedef BOOL (WINAPI *fn_vsd)(PSECURITY_DESCRIPTOR);
        typedef BOOL (WINAPI *fn_gsdd)(PSECURITY_DESCRIPTOR, BOOL *, PACL *, BOOL *);
        fn_s2sd s2sd = hadv ? (fn_s2sd)GET(hadv, "ConvertStringSecurityDescriptorToSecurityDescriptorW") : NULL;
        fn_sd2s sd2s = hadv ? (fn_sd2s)GET(hadv, "ConvertSecurityDescriptorToStringSecurityDescriptorW") : NULL;
        fn_vsd vsd = hadv ? (fn_vsd)GET(hadv, "IsValidSecurityDescriptor") : NULL;
        fn_gsdd gsdd = hadv ? (fn_gsdd)GET(hadv, "GetSecurityDescriptorDacl") : NULL;
        PSECURITY_DESCRIPTOR sd = NULL;
        WCHAR *out = NULL;
        ULONG sdlen = 0, ol1 = 0, ol2 = 0, len_emp = 0;
        BOOL ok1 = 0, ok2 = 0, oknac = 0, oklo = 0, okemp = 0;
        BOOL pres = 0, defd = 0;
        PACL dacl = NULL;
        DWORD e1 = S124_SENTINEL, elo = S124_SENTINEL, eemp = S124_SENTINEL;
        DWORD erev = S124_SENTINEL, esyn = S124_SENTINEL, epfx = S124_SENTINEL;
        char rt1[64] = "-", rt2[64] = "-";
        char se1[16], selo[16], seemp[16], serev[16], sesyn[16], sepfx[16];

        if (s2sd && sd2s && vsd && gsdd) {
            SetLastError(S124_SENTINEL);
            ok1 = s2sd(L"D:(A;;GA;;;WD)", 1, &sd, &sdlen);
            e1 = GetLastError();
            if (ok1 && sd) {
                if (vsd(sd) && sd2s(sd, 1, DACL_SECURITY_INFORMATION, &out, &ol1) && out) {
                    w_to_ascii(out, rt1, sizeof rt1);
                    LocalFree(out); out = NULL;
                }
                LocalFree(sd); sd = NULL;
            }

            ok2 = s2sd(L"D:P(A;OICI;GRGX;;;AU)", 1, &sd, &sdlen);
            if (ok2 && sd) {
                if (sd2s(sd, 1, DACL_SECURITY_INFORMATION, &out, &ol2) && out) {
                    w_to_ascii(out, rt2, sizeof rt2);
                    LocalFree(out); out = NULL;
                }
                LocalFree(sd); sd = NULL;
            }

            oknac = s2sd(L"D:NO_ACCESS_CONTROL", 1, &sd, &sdlen);
            if (oknac && sd) {
                gsdd(sd, &pres, &dacl, &defd);
                LocalFree(sd); sd = NULL;
            }

            SetLastError(S124_SENTINEL);
            oklo = s2sd(L"d:(a;;ga;;;wd)", 1, &sd, &sdlen);
            elo = GetLastError();
            if (sd) { LocalFree(sd); sd = NULL; }

            SetLastError(S124_SENTINEL);
            okemp = s2sd(L"", 1, &sd, &len_emp);
            eemp = GetLastError();
            if (sd) { LocalFree(sd); sd = NULL; }

            SetLastError(S124_SENTINEL); (void)s2sd(L"D:(A;;GA;;;WD)", 2, &sd, &sdlen); erev = GetLastError();
            if (sd) { LocalFree(sd); sd = NULL; }
            SetLastError(S124_SENTINEL); (void)s2sd(L"D:(BAD;;;WD)", 1, &sd, &sdlen); esyn = GetLastError();
            if (sd) { LocalFree(sd); sd = NULL; }
            SetLastError(S124_SENTINEL); (void)s2sd(L"X:WD", 1, &sd, &sdlen); epfx = GetLastError();
            if (sd) { LocalFree(sd); sd = NULL; }
        }
        g_ret = 1; g_err = 0;
        ROW("d1=%d/%s/%s/%lu d2=%d/%s/%lu nac=%d/%d/%d lo=%d/%s emp=%d/%s/%lu rev=%s bad=%s/%s",
            ok1, fmt_err(e1, se1), rt1, ol1,
            ok2, rt2, ol2,
            oknac, pres, dacl == NULL,
            oklo, fmt_err(elo, selo),
            okemp, fmt_err(eemp, seemp), len_emp,
            fmt_err(erev, serev), fmt_err(esyn, sesyn), fmt_err(epfx, sepfx));
    }

    if (CASE("S124-CSR-28.credman")) {
        typedef BOOL (WINAPI *fn_cw)(S124_CREDW *, DWORD);
        typedef BOOL (WINAPI *fn_cr)(const WCHAR *, DWORD, DWORD, S124_CREDW **);
        typedef BOOL (WINAPI *fn_ce)(const WCHAR *, DWORD, DWORD *, S124_CREDW ***);
        typedef BOOL (WINAPI *fn_cd)(const WCHAR *, DWORD, DWORD);
        typedef void (WINAPI *fn_cf)(void *);
        fn_cw cw = hadv ? (fn_cw)GET(hadv, "CredWriteW") : NULL;
        fn_cr cr = hadv ? (fn_cr)GET(hadv, "CredReadW") : NULL;
        fn_ce ce = hadv ? (fn_ce)GET(hadv, "CredEnumerateW") : NULL;
        fn_cd cd = hadv ? (fn_cd)GET(hadv, "CredDeleteW") : NULL;
        fn_cf cf = hadv ? (fn_cf)GET(hadv, "CredFree") : NULL;
        WCHAR targ[64], filt[64];
        static WCHAR uname[] = L"alice";
        BYTE blob[5] = { 'p','w','1','2','3' };
        S124_CREDW c, *out = NULL, **arr = NULL;
        BOOL okw = 0, okr = 0, oken = 0, okallf = 0, okd = 0, okd2 = 0, okr2 = 0;
        DWORD ew = S124_SENTINEL, eallf = S124_SENTINEL, ed2 = S124_SENTINEL, er2 = S124_SENTINEL, cnt = 0;
        int uok = 0, bok = 0;
        char sw[16], sallf[16], sd2[16], sr2[16];

        _snwprintf(targ, 64, L"S124_Cred_%lu_A", (unsigned long)GetCurrentProcessId());
        _snwprintf(filt, 64, L"S124_Cred_%lu_*", (unsigned long)GetCurrentProcessId());
        if (cw && cr && ce && cd && cf) {
            memset(&c, 0, sizeof c);
            c.Type = 1 /* CRED_TYPE_GENERIC */;
            c.TargetName = targ;
            c.CredentialBlobSize = 5;
            c.CredentialBlob = blob;
            c.Persist = 1 /* CRED_PERSIST_SESSION */;
            c.UserName = uname;

            SetLastError(S124_SENTINEL); okw = cw(&c, 0); ew = GetLastError();
            okr = cr(targ, 1, 0, &out);
            if (okr && out) {
                uok = (out->UserName && wcscmp(out->UserName, L"alice") == 0);
                bok = (out->CredentialBlobSize == 5 && out->CredentialBlob && memcmp(out->CredentialBlob, blob, 5) == 0);
                cf(out); out = NULL;
            }
            oken = ce(filt, 0, &cnt, &arr);
            if (oken && arr) { cf(arr); arr = NULL; }

            SetLastError(S124_SENTINEL); okallf = ce(L"S124_Cred_*", 1 /* ALL */, &cnt, &arr); eallf = GetLastError();
            if (arr) { cf(arr); arr = NULL; }

            okd = cd(targ, 1, 0);
            SetLastError(S124_SENTINEL); okd2 = cd(targ, 1, 0); ed2 = GetLastError();
            SetLastError(S124_SENTINEL); okr2 = cr(targ, 1, 0, &out); er2 = GetLastError();
            if (out) cf(out);
            cf(NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("w=%d/%s r=%d/%d/%d en=%d/%lu allf=%d/%s d=%d/%d/%s/%d/%s",
            okw, fmt_err(ew, sw), okr, uok, bok, oken, cnt, okallf, fmt_err(eallf, sallf),
            okd, okd2, fmt_err(ed2, sd2), okr2, fmt_err(er2, sr2));
    }

    if (CASE("S124-CSR-29.lookup_edge_cases")) {
        BYTE sbuf[128], bad_sid[12] = { 2, 1, 0,0,0,0,0,5, 0,0,0,0 };
        WCHAR nm[128], dm[128];
        DWORD sl, dl, nl;
        SID_NAME_USE use = 0;
        BOOL okemp = 0, oknul = 0, okse = 0, oksd = 0, okbs = 0;
        DWORD eemp = S124_SENTINEL, enul = S124_SENTINEL, esd = S124_SENTINEL, ebs = S124_SENTINEL;
        int eu = 0, eval = 0;
        char semp[16], snul[16], ssd[16], sbs[16];

        if (lan && las && vsid) {
            sl = 128; dl = 128; SetLastError(S124_SENTINEL);
            okemp = lan(NULL, L"", sbuf, &sl, dm, &dl, &use);
            eemp = GetLastError(); eu = (int)use; eval = okemp ? vsid(sbuf) : 0;

            sl = 128; dl = 128; SetLastError(S124_SENTINEL);
            oknul = lan(NULL, NULL, sbuf, &sl, dm, &dl, &use);
            enul = GetLastError();

            sl = 128; dl = 128;
            okse = lan(L"", L"Everyone", sbuf, &sl, dm, &dl, &use);

            sl = 128; dl = 128; SetLastError(S124_SENTINEL);
            oksd = lan(L".", L"Everyone", sbuf, &sl, dm, &dl, &use);
            esd = GetLastError();

            nl = 128; dl = 128; SetLastError(S124_SENTINEL);
            okbs = las(NULL, bad_sid, nm, &nl, dm, &dl, &use);
            ebs = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%s/%d/%d nul=%d/%s sys=%d/%d/%s bsid=%d/%s",
            okemp, fmt_err(eemp, semp), eu, eval, oknul, fmt_err(enul, snul),
            okse, oksd, fmt_err(esd, ssd), okbs, fmt_err(ebs, sbs));
    }
}

/* =====================================================================
 * GROUP 5: csr_psapi_pdh (S124-CSR-30..41) — TlHelp32, PSAPI, PDH
 * ===================================================================== */
typedef struct {
    void *lpBaseOfDll;
    DWORD SizeOfImage;
    void *EntryPoint;
} S124_MODINFO;

typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} S124_PMC;

typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
} S124_PMC_EX;

typedef struct {
    WCHAR *szMachineName;
    WCHAR *szObjectName;
    WCHAR *szInstanceName;
    WCHAR *szParentInstance;
    DWORD dwInstanceIndex;
    WCHAR *szCounterName;
} S124_PDH_EL;

static void grp_csr_psapi_pdh(int arg)
{
    HMODULE hps = LoadLibraryW(L"psapi.dll");
    HMODULE hpdh = LoadLibraryW(L"pdh.dll");
    HANDLE self = GetCurrentProcess();
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    (void)arg;

    if (CASE("S124-CSR-30.tlhelp32_process")) {
        HANDLE h0, h;
        PROCESSENTRY32W pe;
        int okf0 = 0, found = 0;
        BOOL okz = 0, oksm = 0, okbig = 0, okih = 0;
        DWORD ef0 = S124_SENTINEL, ez = S124_SENTINEL, esm = S124_SENTINEL;
        DWORD ebig = S124_SENTINEL, eend = S124_SENTINEL, eih = S124_SENTINEL;
        char sf0[16], sz[16], ssm[16], sbig[16], send[16], sih[16];

        SetLastError(S124_SENTINEL);
        h0 = CreateToolhelp32Snapshot(0, 0);
        ef0 = GetLastError();
        okf0 = (h0 != INVALID_HANDLE_VALUE);
        if (okf0) CloseHandle(h0);

        h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (h != INVALID_HANDLE_VALUE) {
            memset(&pe, 0, sizeof pe);
            pe.dwSize = 0; SetLastError(S124_SENTINEL); okz = Process32FirstW(h, &pe); ez = GetLastError();
            pe.dwSize = sizeof pe - 4; SetLastError(S124_SENTINEL); oksm = Process32FirstW(h, &pe); esm = GetLastError();
            pe.dwSize = sizeof pe + 4; SetLastError(S124_SENTINEL); okbig = Process32FirstW(h, &pe); ebig = GetLastError();
            pe.dwSize = sizeof pe;
            if (Process32FirstW(h, &pe)) {
                DWORD mypid = GetCurrentProcessId();
                do {
                    if (pe.th32ProcessID == mypid) found = 1;
                    SetLastError(S124_SENTINEL);
                } while (Process32NextW(h, &pe));
                eend = GetLastError();
            }
            CloseHandle(h);
        }
        pe.dwSize = sizeof pe;
        SetLastError(S124_SENTINEL); okih = Process32FirstW(INVALID_HANDLE_VALUE, &pe); eih = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("f0=%d/%s dz=%d/%s dsm=%d/%s dbig=%d/%s walk=%d/%s ih=%d/%s",
            okf0, fmt_err(ef0, sf0), okz, fmt_err(ez, sz), oksm, fmt_err(esm, ssm),
            okbig, fmt_err(ebig, sbig), found, fmt_err(eend, send), okih, fmt_err(eih, sih));
    }

    if (CASE("S124-CSR-31.tlhelp32_mod_thread")) {
        HANDLE h, h32, ht;
        MODULEENTRY32W me;
        PROCESSENTRY32W pe;
        THREADENTRY32 te;
        int oksm = 0, fexe = 0, fk32 = 0, okm32 = 0, ftid = 0;
        BOOL okwr = 0, okm32f = 0, oktez = 0;
        DWORD eend = S124_SENTINEL, ewr = S124_SENTINEL, em32 = S124_SENTINEL;
        DWORD em32f = S124_SENTINEL, etend = S124_SENTINEL, etez = S124_SENTINEL;
        char send[16], swr[16], sm32[16], sm32f[16], stend[16], stez[16];

        h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
        oksm = (h != INVALID_HANDLE_VALUE);
        if (oksm) {
            me.dwSize = sizeof me;
            if (Module32FirstW(h, &me)) {
                HMODULE hexe = GetModuleHandleW(NULL);
                do {
                    if (me.hModule == hexe) fexe = 1;
                    if (me.hModule == hK32) fk32 = 1;
                    SetLastError(S124_SENTINEL);
                } while (Module32NextW(h, &me));
                eend = GetLastError();
            }
            pe.dwSize = sizeof pe;
            SetLastError(S124_SENTINEL); okwr = Process32FirstW(h, &pe); ewr = GetLastError();
            CloseHandle(h);
        }

        SetLastError(S124_SENTINEL); h32 = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE32, 0); em32 = GetLastError();
        okm32 = (h32 != INVALID_HANDLE_VALUE);
        if (okm32) {
            me.dwSize = sizeof me;
            SetLastError(S124_SENTINEL); okm32f = Module32FirstW(h32, &me); em32f = GetLastError();
            CloseHandle(h32);
        }

        ht = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (ht != INVALID_HANDLE_VALUE) {
            te.dwSize = 0; SetLastError(S124_SENTINEL); oktez = Thread32First(ht, &te); etez = GetLastError();
            te.dwSize = sizeof te;
            if (Thread32First(ht, &te)) {
                DWORD mytid = GetCurrentThreadId(), mypid = GetCurrentProcessId();
                do {
                    if (te.th32ThreadID == mytid && te.th32OwnerProcessID == mypid) ftid = 1;
                    SetLastError(S124_SENTINEL);
                } while (Thread32Next(ht, &te));
                etend = GetLastError();
            }
            CloseHandle(ht);
        }
        g_ret = 1; g_err = 0;
        ROW("sm=%d/%d/%d/%s wr=%d/%s m32=%d/%s/%d/%s th=%d/%s/%d/%s",
            oksm, fexe, fk32, fmt_err(eend, send), okwr, fmt_err(ewr, swr),
            okm32, fmt_err(em32, sm32), okm32f, fmt_err(em32f, sm32f),
            oktez, fmt_err(etez, stez), ftid, fmt_err(etend, stend));
    }

    if (CASE("S124-CSR-32.enum_process_modules")) {
        typedef BOOL (WINAPI *fn_epm)(HANDLE, HMODULE *, DWORD, DWORD *);
        typedef BOOL (WINAPI *fn_epmex)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
        fn_epm epm = hps ? (fn_epm)GET(hps, "EnumProcessModules") : NULL;
        fn_epmex epmex = hps ? (fn_epmex)GET(hps, "EnumProcessModulesEx") : NULL;
        DWORD n0 = 0, n1 = 0, nf[5] = { 0 };
        HMODULE one = NULL;
        BOOL ok0 = 0, ok1 = 0, okf[5] = { 0 }, okbp = 0;
        DWORD ef10 = S124_SENTINEL, ebp = S124_SENTINEL;
        char sf10[16], sbp[16];

        if (epm && epmex) {
            ok0 = epm(self, NULL, 0, &n0);
            ok1 = epm(self, &one, sizeof one, &n1);
            okf[0] = epmex(self, NULL, 0, &nf[0], 0);
            okf[1] = epmex(self, NULL, 0, &nf[1], 1);
            okf[2] = epmex(self, NULL, 0, &nf[2], 2);
            okf[3] = epmex(self, NULL, 0, &nf[3], 3);
            SetLastError(S124_SENTINEL); okf[4] = epmex(self, NULL, 0, &nf[4], 0x10); ef10 = GetLastError();
            SetLastError(S124_SENTINEL); okbp = epm(NULL, NULL, 0, &n1); ebp = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("e0=%d/%d/%d e1=%d/%d/%d f0=%d/%d f1=%d/%d f2=%d/%d f3=%d/%d f10=%d/%s badp=%d/%s",
            ok0, (n0 % sizeof(HMODULE)) == 0, n0 >= 2 * sizeof(HMODULE),
            ok1, one == GetModuleHandleW(NULL), n1 == n0,
            okf[0], nf[0] > 0, okf[1], nf[1] > 0, okf[2], nf[2] > 0, okf[3], nf[3] > 0,
            okf[4], fmt_err(ef10, sf10), okbp, fmt_err(ebp, sbp));
    }

    if (CASE("S124-CSR-33.get_module_info")) {
        typedef BOOL (WINAPI *fn_gmi)(HANDLE, HMODULE, S124_MODINFO *, DWORD);
        fn_gmi gmi = hps ? (fn_gmi)GET(hps, "GetModuleInformation") : NULL;
        S124_MODINFO mi, mi2;
        BOOL ok1 = 0, okn = 0, oksm = 0, okbig = 0, okbm = 0, okbp = 0;
        DWORD en = S124_SENTINEL, esm = S124_SENTINEL, ebm = S124_SENTINEL, ebp = S124_SENTINEL;
        int beq = 0, sgt = 0, eqexe = 0;
        char sn[16], ssm[16], sbm[16], sbp[16];

        if (gmi) {
            memset(&mi, 0, sizeof mi);
            ok1 = gmi(self, hK32, &mi, sizeof mi);
            beq = (mi.lpBaseOfDll == (void *)hK32); sgt = (mi.SizeOfImage > 0);

            memset(&mi2, 0, sizeof mi2); SetLastError(S124_SENTINEL);
            okn = gmi(self, NULL, &mi2, sizeof mi2); en = GetLastError();
            eqexe = (okn && mi2.lpBaseOfDll == (void *)GetModuleHandleW(NULL));

            SetLastError(S124_SENTINEL); oksm = gmi(self, hK32, &mi, sizeof mi - 4); esm = GetLastError();
            okbig = gmi(self, hK32, &mi, sizeof mi + 8);
            SetLastError(S124_SENTINEL); okbm = gmi(self, (HMODULE)(ULONG_PTR)0x12340000, &mi, sizeof mi); ebm = GetLastError();
            SetLastError(S124_SENTINEL); okbp = gmi(NULL, hK32, &mi, 4); ebp = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("k32=%d/%d/%d hnull=%d/%s/%d sm=%d/%s big=%d bm=%d/%s bp_sm=%d/%s",
            ok1, beq, sgt, okn, fmt_err(en, sn), eqexe, oksm, fmt_err(esm, ssm),
            okbig, okbm, fmt_err(ebm, sbm), okbp, fmt_err(ebp, sbp));
    }

    if (CASE("S124-CSR-34.get_module_base_name")) {
        typedef DWORD (WINAPI *fn_gmbw)(HANDLE, HMODULE, WCHAR *, DWORD);
        typedef DWORD (WINAPI *fn_gmba)(HANDLE, HMODULE, char *, DWORD);
        fn_gmbw gmbw = hps ? (fn_gmbw)GET(hps, "GetModuleBaseNameW") : NULL;
        fn_gmba gmba = hps ? (fn_gmba)GET(hps, "GetModuleBaseNameA") : NULL;
        WCHAR wb[260]; char ab[32];
        DWORD nf = 0, n4 = 0, n1 = 0, n0 = 0, n0b = 0, nn = 0, na4 = 0;
        DWORD ef = S124_SENTINEL, e4 = S124_SENTINEL, e1 = S124_SENTINEL;
        DWORD e0 = S124_SENTINEL, e0b = S124_SENTINEL, ea4 = S124_SENTINEL;
        int cieq = 0, nul3 = 0, b0 = -1, anul = 0, i;
        char sf[16], s4[16], s1[16], s0[16], s0b[16], sa4[16];

        if (gmbw && gmba) {
            SetLastError(S124_SENTINEL); nf = gmbw(self, hK32, wb, 260); ef = GetLastError();
            cieq = (nf == 12 && ci_eq_w(wb, L"kernel32.dll"));

            for (i = 0; i < 8; i++) wb[i] = 0x5555;
            SetLastError(S124_SENTINEL); n4 = gmbw(self, hK32, wb, 4); e4 = GetLastError();
            nul3 = (wb[3] == 0);

            wb[0] = 0x5555;
            SetLastError(S124_SENTINEL); n1 = gmbw(self, hK32, wb, 1); e1 = GetLastError();
            b0 = (int)wb[0];

            SetLastError(S124_SENTINEL); n0 = gmbw(self, hK32, wb, 0); e0 = GetLastError();
            SetLastError(S124_SENTINEL); n0b = gmbw(self, (HMODULE)(ULONG_PTR)0x12340000, wb, 0); e0b = GetLastError();
            nn = gmbw(self, NULL, wb, 260);

            memset(ab, 0x55, sizeof ab);
            SetLastError(S124_SENTINEL); na4 = gmba(self, hK32, ab, 4); ea4 = GetLastError();
            anul = (ab[3] == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("full=%lu/%d/%s tr4=%lu/%d/%s l1=%lu/%d/%s l0=%lu/%s/%lu/%s hnull=%d a4=%lu/%d/%s",
            nf, cieq, fmt_err(ef, sf), n4, nul3, fmt_err(e4, s4), n1, b0, fmt_err(e1, s1),
            n0, fmt_err(e0, s0), n0b, fmt_err(e0b, s0b), nn > 0, na4, anul, fmt_err(ea4, sa4));
    }

    if (CASE("S124-CSR-35.get_module_filename_ex")) {
        typedef DWORD (WINAPI *fn_gmfw)(HANDLE, HMODULE, WCHAR *, DWORD);
        typedef DWORD (WINAPI *fn_gmfa)(HANDLE, HMODULE, char *, DWORD);
        fn_gmfw gmfw = hps ? (fn_gmfw)GET(hps, "GetModuleFileNameExW") : NULL;
        fn_gmfa gmfa = hps ? (fn_gmfa)GET(hps, "GetModuleFileNameExA") : NULL;
        WCHAR wb[260]; char ab[32];
        DWORD nf = 0, n5 = 0, n1 = 0, n0p = 0, n0 = 0, nbm = 0, na5 = 0, na1 = 0;
        DWORD ef = S124_SENTINEL, e5 = S124_SENTINEL, e1 = S124_SENTINEL, e0p = S124_SENTINEL;
        DWORD e0 = S124_SENTINEL, ebm = S124_SENTINEL, ea5 = S124_SENTINEL;
        int nul4 = 0, b0z = 0, anul = 0, ab0z = 0, i;
        char sf[16], s5[16], s1[16], s0p[16], s0[16], sbm[16], sa5[16];

        if (gmfw && gmfa) {
            SetLastError(S124_SENTINEL); nf = gmfw(self, hK32, wb, 260); ef = GetLastError();
            for (i = 0; i < 8; i++) wb[i] = 0x5555;
            SetLastError(S124_SENTINEL); n5 = gmfw(self, hK32, wb, 5); e5 = GetLastError();
            nul4 = (wb[4] == 0);

            wb[0] = 0x5555;
            SetLastError(S124_SENTINEL); n1 = gmfw(self, hK32, wb, 1); e1 = GetLastError();
            b0z = (wb[0] == 0);

            SetLastError(S124_SENTINEL); n0p = gmfw(NULL, hK32, wb, 0); e0p = GetLastError();
            SetLastError(S124_SENTINEL); n0 = gmfw(self, hK32, wb, 0); e0 = GetLastError();
            SetLastError(S124_SENTINEL); nbm = gmfw(self, (HMODULE)(ULONG_PTR)0x12340000, wb, 260); ebm = GetLastError();

            memset(ab, 0x55, sizeof ab);
            SetLastError(S124_SENTINEL); na5 = gmfa(self, hK32, ab, 5); ea5 = GetLastError();
            anul = (ab[4] == 0);
            ab[0] = 0x55;
            na1 = gmfa(self, hK32, ab, 1);
            ab0z = (ab[0] == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("full=%d/%s tr5=%lu/%d/%s l1=%lu/%d/%s l0=%lu/%s/%lu/%s bm=%lu/%s a=%lu/%d/%s/%lu/%d",
            nf > 12, fmt_err(ef, sf), n5, nul4, fmt_err(e5, s5), n1, b0z, fmt_err(e1, s1),
            n0p, fmt_err(e0p, s0p), n0, fmt_err(e0, s0), nbm, fmt_err(ebm, sbm),
            na5, anul, fmt_err(ea5, sa5), na1, ab0z);
    }

    if (CASE("S124-CSR-36.get_mapped_filename")) {
        typedef DWORD (WINAPI *fn_gmf)(HANDLE, void *, WCHAR *, DWORD);
        fn_gmf gmf = hps ? (fn_gmf)GET(hps, "GetMappedFileNameW") : NULL;
        WCHAR wb[260];
        DWORD nf = 0, n8 = 0, n0 = 0, na = 0, nu = 0;
        DWORD ef = S124_SENTINEL, e8 = S124_SENTINEL, e0 = S124_SENTINEL, ea = S124_SENTINEL, eu = S124_SENTINEL;
        int isdev = 0, nul7 = 0, i;
        char sf[16], s8[16], s0[16], sa[16], su[16];

        if (gmf) {
            SetLastError(S124_SENTINEL); nf = gmf(self, (void *)hK32, wb, 260); ef = GetLastError();
            isdev = (nf > 8 && _wcsnicmp(wb, L"\\Device\\", 8) == 0);

            for (i = 0; i < 12; i++) wb[i] = 0x5555;
            SetLastError(S124_SENTINEL); n8 = gmf(self, (void *)hK32, wb, 8); e8 = GetLastError();
            nul7 = (wb[7] == 0);

            SetLastError(S124_SENTINEL); n0 = gmf(self, (void *)hK32, wb, 0); e0 = GetLastError();

            void *vp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (vp) {
                SetLastError(S124_SENTINEL); na = gmf(self, vp, wb, 260); ea = GetLastError();
                VirtualFree(vp, 0, MEM_RELEASE);
            }
            SetLastError(S124_SENTINEL); nu = gmf(self, (void *)(ULONG_PTR)0x10000, wb, 260); eu = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("full=%d/%d/%s tr8=%lu/%d/%s l0=%lu/%s anon=%lu/%s unmap=%lu/%s",
            nf > 0, isdev, fmt_err(ef, sf), n8, nul7, fmt_err(e8, s8),
            n0, fmt_err(e0, s0), na, fmt_err(ea, sa), nu, fmt_err(eu, su));
    }

    if (CASE("S124-CSR-37.get_process_memory_info")) {
        typedef BOOL (WINAPI *fn_gpmi)(HANDLE, void *, DWORD);
        fn_gpmi gpmi = hps ? (fn_gpmi)GET(hps, "GetProcessMemoryInfo") : NULL;
        S124_PMC pmc;
        S124_PMC_EX pmcx;
        BYTE raw[128];
        BOOL ok1 = 0, ok2 = 0, okm = 0, oksm = 0, okbig = 0, oknul = 0;
        DWORD em = S124_SENTINEL, esm = S124_SENTINEL, enul = S124_SENTINEL;
        DWORD cbm = 0, cbb = 0;
        char sm[16], ssm[16], snul[16];

        if (gpmi) {
            memset(&pmc, 0, sizeof pmc);
            ok1 = gpmi(self, &pmc, sizeof pmc);
            memset(&pmcx, 0, sizeof pmcx);
            ok2 = gpmi(self, &pmcx, sizeof pmcx);

            memset(raw, 0, sizeof raw); SetLastError(S124_SENTINEL);
            okm = gpmi(self, raw, (DWORD)(sizeof(S124_PMC) + 4)); em = GetLastError();
            memcpy(&cbm, raw, 4);

            SetLastError(S124_SENTINEL); oksm = gpmi(self, raw, (DWORD)(sizeof(S124_PMC) - 4)); esm = GetLastError();

            memset(raw, 0, sizeof raw);
            okbig = gpmi(self, raw, sizeof raw);
            memcpy(&cbb, raw, 4);

            SetLastError(S124_SENTINEL); oknul = gpmi(self, NULL, sizeof pmc); enul = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("pmc=%d/%d/%d ex=%d/%d/%d mid=%d/%s/%ld sm=%d/%s big=%d/%lu nul=%d/%s",
            ok1, pmc.cb == sizeof pmc, pmc.WorkingSetSize > 0,
            ok2, pmcx.cb == sizeof pmcx, pmcx.PrivateUsage > 0,
            okm, fmt_err(em, sm), (long)cbm - (long)sizeof(S124_PMC),
            oksm, fmt_err(esm, ssm), okbig, cbb, oknul, fmt_err(enul, snul));
    }

    if (CASE("S124-CSR-38.pdh_open_close")) {
        typedef LONG (WINAPI *fn_poq)(const WCHAR *, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *fn_pcq)(HANDLE);
        fn_poq poq = hpdh ? (fn_poq)GET(hpdh, "PdhOpenQueryW") : NULL;
        fn_pcq pcq = hpdh ? (fn_pcq)GET(hpdh, "PdhCloseQuery") : NULL;
        HANDLE q1 = NULL, q2 = NULL, q3 = NULL;
        LONG st1 = -1, st2 = -1, stno = -1, stlog = -1, pc1 = -1, pc1d = -1, pc2 = -1, pcn = -1, pcb = -1;

        if (poq && pcq) {
            st1 = poq(NULL, 0, &q1);
            st2 = poq(L"", 42, &q2);
            stno = poq(NULL, 0, NULL);
            stlog = poq(L"C:\\NoSuchLog_S124.blg", 0, &q3);
            if (q1) { pc1 = pcq(q1); pc1d = pcq(q1); }
            if (q2) { pc2 = pcq(q2); }
            pcn = pcq(NULL);
            pcb = pcq((HANDLE)(ULONG_PTR)0x1234);
        }
        g_ret = 1; g_err = 0;
        ROW("q1=%08lX/%d q2=%08lX/%d no=%08lX log=%08lX c1=%08lX/%08lX c2=%08lX cn=%08lX cb=%08lX",
            (unsigned long)st1, q1 != NULL, (unsigned long)st2, q2 != NULL,
            (unsigned long)stno, (unsigned long)stlog,
            (unsigned long)pc1, (unsigned long)pc1d, (unsigned long)pc2,
            (unsigned long)pcn, (unsigned long)pcb);
    }

    if (CASE("S124-CSR-39.pdh_validate_path")) {
        typedef LONG (WINAPI *fn_pvp)(const WCHAR *);
        typedef LONG (WINAPI *fn_pvpx)(HANDLE, const WCHAR *);
        fn_pvp pvp = hpdh ? (fn_pvp)GET(hpdh, "PdhValidatePathW") : NULL;
        fn_pvpx pvpx = hpdh ? (fn_pvpx)GET(hpdh, "PdhValidatePathExW") : NULL;
        LONG smem = -1, scpu = -1, ssyn = -1, semp = -1, snul = -1, snobj = -1, snctr = -1, sinst = -1, sex = -1;

        if (pvp && pvpx) {
            smem = pvp(L"\\Memory\\Available Bytes");
            scpu = pvp(L"\\Processor(_Total)\\% Processor Time");
            ssyn = pvp(L"not_a_counter_path");
            semp = pvp(L"");
            snul = pvp(NULL);
            snobj = pvp(L"\\NoSuchObj_S124\\Foo");
            snctr = pvp(L"\\Memory\\NoSuchCtr_S124");
            sinst = pvp(L"\\Memory(0)\\Available Bytes");
            sex = pvpx(NULL, L"\\Memory\\Available Bytes");
        }
        g_ret = 1; g_err = 0;
        ROW("mem=%08lX cpu=%08lX syn=%08lX emp=%08lX nul=%08lX nobj=%08lX nctr=%08lX inst=%08lX ex=%08lX",
            (unsigned long)smem, (unsigned long)scpu, (unsigned long)ssyn, (unsigned long)semp,
            (unsigned long)snul, (unsigned long)snobj, (unsigned long)snctr, (unsigned long)sinst, (unsigned long)sex);
    }

    if (CASE("S124-CSR-40.pdh_make_counter_path")) {
        typedef LONG (WINAPI *fn_pmcp)(S124_PDH_EL *, WCHAR *, DWORD *, DWORD);
        fn_pmcp pmcp = hpdh ? (fn_pmcp)GET(hpdh, "PdhMakeCounterPathW") : NULL;
        S124_PDH_EL el;
        WCHAR buf[256];
        char pno_a[64] = "-";
        DWORD sz = 0, len0 = 0;
        LONG st0 = -1, st1 = -1, st2 = -1, st4 = -1, stpno = -1, stnobj = -1, stbf = -1;
        int eq1 = 0, eq2 = 0, eq0 = 0, eqff = 0, eq4 = 0;
        static WCHAR w_mem[] = L"Memory", w_av[] = L"Available Bytes", w_pc[] = L"MYPC";
        static WCHAR w_pr[] = L"Processor", w_z[] = L"0", w_pt[] = L"% Processor Time";
        static WCHAR w_th[] = L"Thread", w_sv[] = L"svchost", w_id[] = L"ID Thread";

        if (pmcp) {
            memset(&el, 0, sizeof el); el.szObjectName = w_mem; el.szCounterName = w_av;
            sz = 0; st0 = pmcp(&el, NULL, &sz, 0); len0 = sz;
            sz = 256; st1 = pmcp(&el, buf, &sz, 0);
            eq1 = (st1 == 0 && wcscmp(buf, L"\\Memory\\Available Bytes") == 0);

            memset(&el, 0, sizeof el);
            el.szMachineName = w_pc; el.szObjectName = w_pr; el.szInstanceName = w_z;
            el.dwInstanceIndex = 2; el.szCounterName = w_pt;
            sz = 256; st2 = pmcp(&el, buf, &sz, 0);
            eq2 = (st2 == 0 && wcscmp(buf, L"\\\\MYPC\\Processor(0#2)\\% Processor Time") == 0);

            el.szMachineName = NULL; el.dwInstanceIndex = 0; sz = 256;
            eq0 = (pmcp(&el, buf, &sz, 0) == 0 && wcscmp(buf, L"\\Processor(0)\\% Processor Time") == 0);
            el.dwInstanceIndex = 0xFFFFFFFFu; sz = 256;
            eqff = (pmcp(&el, buf, &sz, 0) == 0 && wcscmp(buf, L"\\Processor(0)\\% Processor Time") == 0);

            memset(&el, 0, sizeof el);
            el.szObjectName = w_th; el.szParentInstance = w_sv; el.szInstanceName = w_z; el.szCounterName = w_id;
            sz = 256; st4 = pmcp(&el, buf, &sz, 0);
            eq4 = (st4 == 0 && wcscmp(buf, L"\\Thread(svchost/0)\\ID Thread") == 0);

            el.szInstanceName = NULL; sz = 256; buf[0] = 0;
            stpno = pmcp(&el, buf, &sz, 0);
            if (stpno == 0) w_to_ascii(buf, pno_a, sizeof pno_a);

            memset(&el, 0, sizeof el); el.szCounterName = w_av; sz = 256;
            stnobj = pmcp(&el, buf, &sz, 0);
            el.szObjectName = w_mem; sz = 256;
            stbf = pmcp(&el, buf, &sz, 4);
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%08lX/%lu min=%08lX/%d mach=%08lX/%d idx0=%d/%d par=%08lX/%d pno=%08lX/%s err=%08lX/%08lX",
            (unsigned long)st0, len0, (unsigned long)st1, eq1, (unsigned long)st2, eq2,
            eq0, eqff, (unsigned long)st4, eq4, (unsigned long)stpno, pno_a,
            (unsigned long)stnobj, (unsigned long)stbf);
    }

    if (CASE("S124-CSR-41.pdh_parse_counter_path")) {
        typedef LONG (WINAPI *fn_ppcp)(const WCHAR *, S124_PDH_EL *, DWORD *, DWORD);
        fn_ppcp ppcp = hpdh ? (fn_ppcp)GET(hpdh, "PdhParseCounterPathW") : NULL;
        BYTE raw[1024];
        S124_PDH_EL *el = (S124_PDH_EL *)raw;
        DWORD sz0 = 0, sz1 = 0, szf = sizeof raw;
        LONG stq0 = -1, stq1 = -1, st1 = -1, st2 = -1, stbad = -1, stemp = -1, stfl = -1;
        int hasm = 0, eqo = 0, inull = 0, eqall = 0;
        DWORD idx1 = 0, idx2 = 0;

        if (ppcp) {
            const WCHAR *p1 = L"\\Memory\\Available Bytes";
            sz0 = 0; stq0 = ppcp(p1, NULL, &sz0, 0);
            sz1 = 0; stq1 = ppcp(p1, el, &sz1, 0);

            memset(raw, 0, sizeof raw); szf = sizeof raw;
            st1 = ppcp(p1, el, &szf, 0);
            if (st1 == 0) {
                hasm = (el->szMachineName != NULL && wcsncmp(el->szMachineName, L"\\\\", 2) == 0);
                eqo = (el->szObjectName && wcscmp(el->szObjectName, L"Memory") == 0 &&
                       el->szCounterName && wcscmp(el->szCounterName, L"Available Bytes") == 0);
                inull = (el->szInstanceName == NULL);
                idx1 = el->dwInstanceIndex;
            }

            memset(raw, 0, sizeof raw); szf = sizeof raw;
            st2 = ppcp(L"\\\\HOST1\\Thread(proc/0#3)\\ID Thread", el, &szf, 0);
            if (st2 == 0) {
                eqall = (el->szMachineName && wcscmp(el->szMachineName, L"\\\\HOST1") == 0 &&
                         el->szObjectName && wcscmp(el->szObjectName, L"Thread") == 0 &&
                         el->szParentInstance && wcscmp(el->szParentInstance, L"proc") == 0 &&
                         el->szInstanceName && wcscmp(el->szInstanceName, L"0") == 0 &&
                         el->szCounterName && wcscmp(el->szCounterName, L"ID Thread") == 0);
                idx2 = el->dwInstanceIndex;
            }

            szf = sizeof raw; stbad = ppcp(L"bad", el, &szf, 0);
            szf = sizeof raw; stemp = ppcp(L"", el, &szf, 0);
            szf = sizeof raw; stfl = ppcp(p1, el, &szf, 1);
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%08lX/%d q1=%08lX/%d p1=%08lX/%d/%d/%d/%08lX p2=%08lX/%d/%lu err=%08lX/%08lX/%08lX",
            (unsigned long)stq0, sz0 > sizeof(S124_PDH_EL),
            (unsigned long)stq1, sz1 > sizeof(S124_PDH_EL),
            (unsigned long)st1, hasm, eqo, inull, (unsigned long)idx1,
            (unsigned long)st2, eqall, idx2,
            (unsigned long)stbad, (unsigned long)stemp, (unsigned long)stfl);
    }
}

/* =====================================================================
 * GROUP 6: csr_rpc_dns (S124-CSR-42..50) — RPC/UUID & DNSAPI
 * ===================================================================== */
static void grp_csr_rpc_dns(int arg)
{
    HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
    HMODULE hdns = LoadLibraryW(L"dnsapi.dll");
    (void)arg;

    if (CASE("S124-CSR-42.uuid_from_string")) {
        typedef LONG (WINAPI *fn_ufsw)(const WCHAR *, UUID *);
        typedef LONG (WINAPI *fn_ufsa)(const unsigned char *, UUID *);
        fn_ufsw ufsw = hrpc ? (fn_ufsw)GET(hrpc, "UuidFromStringW") : NULL;
        fn_ufsa ufsa = hrpc ? (fn_ufsa)GET(hrpc, "UuidFromStringA") : NULL;
        UUID g1, g2, gn;
        LONG slo = -1, sup = -1, snul = -1, semp = -1, sbr = -1, ssp = -1, shy = -1, san = -1;
        int eqb = 0, equ = 0, isnil = 0;

        if (ufsw && ufsa) {
            slo = ufsw(L"01234567-89ab-cdef-0123-456789abcdef", &g1);
            eqb = (slo == 0 && g1.Data1 == 0x01234567u && g1.Data2 == 0x89ABu && g1.Data3 == 0xCDEFu && g1.Data4[0] == 0x01);
            sup = ufsw(L"01234567-89AB-CDEF-0123-456789ABCDEF", &g2);
            equ = (sup == 0 && memcmp(&g1, &g2, sizeof g1) == 0);

            memset(&gn, 0xAA, sizeof gn);
            snul = ufsw(NULL, &gn);
            {
                UUID z; memset(&z, 0, sizeof z);
                isnil = (memcmp(&gn, &z, sizeof z) == 0);
            }
            semp = ufsw(L"", &g2);
            sbr = ufsw(L"{01234567-89ab-cdef-0123-456789abcdef}", &g2);
            ssp = ufsw(L"01234567-89ab-cdef-0123-456789abcdef ", &g2);
            shy = ufsw(L"0123456789ab-cdef-0123-456789abcdef", &g2);
            memset(&gn, 0xAA, sizeof gn);
            san = ufsa(NULL, &gn);
        }
        g_ret = 1; g_err = 0;
        ROW("lo=%ld/%d up=%ld/%d nul=%ld/%d emp=%ld br=%ld sp=%ld hy=%ld an=%ld",
            slo, eqb, sup, equ, snul, isnil, semp, sbr, ssp, shy, san);
    }

    if (CASE("S124-CSR-43.uuid_to_string_free")) {
        typedef LONG (WINAPI *fn_utsw)(const UUID *, WCHAR **);
        typedef LONG (WINAPI *fn_utsa)(const UUID *, unsigned char **);
        typedef LONG (WINAPI *fn_rsfw)(WCHAR **);
        typedef LONG (WINAPI *fn_rsfa)(unsigned char **);
        fn_utsw utsw = hrpc ? (fn_utsw)GET(hrpc, "UuidToStringW") : NULL;
        fn_utsa utsa = hrpc ? (fn_utsa)GET(hrpc, "UuidToStringA") : NULL;
        fn_rsfw rsfw = hrpc ? (fn_rsfw)GET(hrpc, "RpcStringFreeW") : NULL;
        fn_rsfa rsfa = hrpc ? (fn_rsfa)GET(hrpc, "RpcStringFreeA") : NULL;
        UUID u = { 0x01234567u, 0x89ABu, 0xCDEFu, { 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF } };
        WCHAR *sw = NULL;
        unsigned char *sa = NULL;
        LONG stw = -1, stfw = -1, stfnw = -1, stfnnw = -1, sta = -1, stfa = -1, stfna = -1, stfnna = -1, stno = -1;
        int eqw = 0, zw = 0, eqa = 0;

        if (utsw && utsa && rsfw && rsfa) {
            stw = utsw(&u, &sw);
            eqw = (stw == 0 && sw && wcscmp(sw, L"01234567-89ab-cdef-0123-456789abcdef") == 0);
            stfw = rsfw(&sw); zw = (sw == NULL);
            stfnw = rsfw(&sw);
            stfnnw = rsfw(NULL);

            sta = utsa(&u, &sa);
            eqa = (sta == 0 && sa && strcmp((const char *)sa, "01234567-89ab-cdef-0123-456789abcdef") == 0);
            stfa = rsfa(&sa);
            stfna = rsfa(&sa);
            stfnna = rsfa(NULL);
            stno = utsw(&u, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("w=%ld/%d/%ld/%d/%ld/%ld a=%ld/%d/%ld/%ld/%ld no=%ld",
            stw, eqw, stfw, zw, stfnw, stfnnw, sta, eqa, stfa, stfna, stfnna, stno);
    }

    if (CASE("S124-CSR-44.uuid_ops")) {
        typedef LONG (WINAPI *fn_cnil)(UUID *);
        typedef int (WINAPI *fn_isnil)(UUID *, LONG *);
        typedef int (WINAPI *fn_cmp)(UUID *, UUID *, LONG *);
        typedef int (WINAPI *fn_eq)(UUID *, UUID *, LONG *);
        typedef USHORT (WINAPI *fn_hash)(UUID *, LONG *);
        fn_cnil cnil = hrpc ? (fn_cnil)GET(hrpc, "UuidCreateNil") : NULL;
        fn_isnil isnil = hrpc ? (fn_isnil)GET(hrpc, "UuidIsNil") : NULL;
        fn_cmp ucmp = hrpc ? (fn_cmp)GET(hrpc, "UuidCompare") : NULL;
        fn_eq ueq = hrpc ? (fn_eq)GET(hrpc, "UuidEqual") : NULL;
        fn_hash uhash = hrpc ? (fn_hash)GET(hrpc, "UuidHash") : NULL;
        UUID u, a, b;
        LONG stcn = -1, st = -1, sthn = -1;
        int is1 = 0, isnull = 0, isns = 0, cab = 0, cba = 0, cnn = 9, eq0 = 9, eq1 = 9, hdet = 0;
        unsigned hnull = 999;

        if (cnil && isnil && ucmp && ueq && uhash) {
            memset(&u, 0xCC, sizeof u);
            stcn = cnil(&u);
            is1 = isnil(&u, &st);
            isnull = isnil(NULL, &st);
            isns = isnil(NULL, NULL);

            memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
            a.Data1 = 0x00000002u; b.Data1 = 0x01000000u;
            cab = ucmp(&a, &b, &st);
            cba = ucmp(&b, &a, &st);
            cnn = ucmp(NULL, &u, &st);
            eq0 = ueq(&a, &b, &st);
            eq1 = ueq(NULL, &u, &st);
            hnull = uhash(NULL, &sthn);
            hdet = (uhash(&a, &st) == uhash(&a, NULL));
        }
        g_ret = 1; g_err = 0;
        ROW("nil=%ld/%d/%d/%d cmp=%d/%d/%d eq=%d/%d hash=%u/%ld/%d",
            stcn, is1, isnull, isns, cab, cba, cnn, eq0, eq1, hnull, sthn, hdet);
    }

    if (CASE("S124-CSR-45.uuid_create_v4_v1")) {
        typedef LONG (WINAPI *fn_uc)(UUID *);
        fn_uc uc = hrpc ? (fn_uc)GET(hrpc, "UuidCreate") : NULL;
        fn_uc ucs = hrpc ? (fn_uc)GET(hrpc, "UuidCreateSequential") : NULL;
        UUID u1, u2, s1, s2;
        LONG st1 = -1, st2 = -1, ss1 = -1, ss2 = -1;
        int v1 = 0, var1 = 0, diff = 0, sv = 0, svar = 0, sdiff = 0, snode = 0;

        if (uc && ucs) {
            st1 = uc(&u1); st2 = uc(&u2);
            v1 = (u1.Data3 >> 12) & 0xF; var1 = (u1.Data4[0] >> 6) & 3;
            diff = (memcmp(&u1, &u2, sizeof u1) != 0);

            ss1 = ucs(&s1); ss2 = ucs(&s2);
            sv = (s1.Data3 >> 12) & 0xF; svar = (s1.Data4[0] >> 6) & 3;
            sdiff = (memcmp(&s1, &s2, sizeof s1) != 0);
            snode = (memcmp(s1.Data4 + 2, s2.Data4 + 2, 6) == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("v4=%ld/%ld/%d/%d/%d v1=%d/%d/%d/%d/%d/%d",
            st1, st2, v1, var1, diff,
            (ss1 == 0 || ss1 == 1824), (ss2 == 0 || ss2 == 1824), sv, svar, sdiff, snode);
    }

    if (CASE("S124-CSR-46.rpc_binding_compose")) {
        typedef LONG (WINAPI *fn_bcw)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
        typedef LONG (WINAPI *fn_bca)(unsigned char *, unsigned char *, unsigned char *, unsigned char *, unsigned char *, unsigned char **);
        typedef LONG (WINAPI *fn_rsfw)(WCHAR **);
        fn_bcw bcw = hrpc ? (fn_bcw)GET(hrpc, "RpcStringBindingComposeW") : NULL;
        fn_bca bca = hrpc ? (fn_bca)GET(hrpc, "RpcStringBindingComposeA") : NULL;
        fn_rsfw rsfw = hrpc ? (fn_rsfw)GET(hrpc, "RpcStringFreeW") : NULL;
        WCHAR *s1 = NULL, *s2 = NULL, *s3 = NULL, *s4 = NULL;
        char s3a[16] = "-";
        LONG st1 = -1, st2 = -1, st3 = -1, stbad = -1, stwn = -1, stan = -1;
        int eq1 = 0, eq2 = 0;
        static WCHAR w_obj[] = L"01234567-89AB-CDEF-0123-456789ABCDEF";
        static WCHAR w_nil[] = L"00000000-0000-0000-0000-000000000000";
        static WCHAR w_tcp[] = L"ncacn_ip_tcp", w_lrpc[] = L"ncalrpc", w_addr[] = L"127.0.0.1";
        static WCHAR w_ep[] = L"135", w_opt[] = L"Security=Impersonation", w_bad[] = L"not-a-uuid";
        static unsigned char a_bad[] = "not-a-uuid", a_lrpc[] = "ncalrpc";

        if (bcw && bca && rsfw) {
            st1 = bcw(w_obj, w_tcp, w_addr, w_ep, w_opt, &s1);
            eq1 = (st1 == 0 && s1 && wcscmp(s1, L"01234567-89ab-cdef-0123-456789abcdef@ncacn_ip_tcp:127.0.0.1[135,Security=Impersonation]") == 0);
            if (s1) rsfw(&s1);

            st2 = bcw(w_nil, w_lrpc, NULL, NULL, NULL, &s2);
            eq2 = (st2 == 0 && s2 && wcscmp(s2, L"ncalrpc:") == 0);
            if (s2) rsfw(&s2);

            st3 = bcw(NULL, NULL, NULL, NULL, NULL, &s3);
            if (st3 == 0 && s3) { w_to_ascii(s3, s3a, sizeof s3a); rsfw(&s3); }

            stbad = bcw(w_bad, w_lrpc, NULL, NULL, NULL, &s4);
            if (s4) rsfw(&s4);

            stwn = bcw(w_bad, w_lrpc, NULL, NULL, NULL, NULL);
            stan = bca(a_bad, a_lrpc, NULL, NULL, NULL, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("full=%ld/%d nil=%ld/%d alln=%ld/%s bad=%ld outn=%ld/%ld",
            st1, eq1, st2, eq2, st3, s3a, stbad, stwn, stan);
    }

    if (CASE("S124-CSR-47.rpc_binding_parse")) {
        typedef LONG (WINAPI *fn_bpw)(WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
        typedef LONG (WINAPI *fn_bpa)(unsigned char *, unsigned char **, unsigned char **, unsigned char **, unsigned char **, unsigned char **);
        typedef LONG (WINAPI *fn_rsfw)(WCHAR **);
        fn_bpw bpw = hrpc ? (fn_bpw)GET(hrpc, "RpcStringBindingParseW") : NULL;
        fn_bpa bpa = hrpc ? (fn_bpa)GET(hrpc, "RpcStringBindingParseA") : NULL;
        fn_rsfw rsfw = hrpc ? (fn_rsfw)GET(hrpc, "RpcStringFreeW") : NULL;
        WCHAR *o = NULL, *ps = NULL, *ad = NULL, *ep = NULL, *op = NULL;
        unsigned char *oa = NULL;
        LONG st1 = -1, st2 = -1, stnc = -1, stub = -1, stat = -1, stwn = -1, stan = -1;
        int eqall = 0, eqps = 0, epemp = 0;
        static WCHAR w_p1[] = L"01234567-89ab-cdef-0123-456789abcdef@ncalrpc:host[endpoint=myep,opt1=2]";
        static WCHAR w_p2[] = L"ncalrpc:", w_nc[] = L"ncalrpc", w_ub[] = L"ncalrpc:[ep", w_at[] = L"@ncalrpc:";

        if (bpw && bpa && rsfw) {
            st1 = bpw(w_p1, &o, &ps, &ad, &ep, &op);
            if (st1 == 0) {
                eqall = (o && wcscmp(o, L"01234567-89ab-cdef-0123-456789abcdef") == 0 &&
                         ps && wcscmp(ps, L"ncalrpc") == 0 &&
                         ad && wcscmp(ad, L"host") == 0 &&
                         ep && wcscmp(ep, L"myep") == 0 &&
                         op && wcscmp(op, L"opt1=2") == 0);
                rsfw(&o); rsfw(&ps); rsfw(&ad); rsfw(&ep); rsfw(&op);
            }
            st2 = bpw(w_p2, NULL, &ps, NULL, &ep, NULL);
            if (st2 == 0) {
                eqps = (ps && wcscmp(ps, L"ncalrpc") == 0);
                epemp = (ep && ep[0] == 0);
                rsfw(&ps); rsfw(&ep);
            }
            stnc = bpw(w_nc, NULL, NULL, NULL, NULL, NULL);
            stub = bpw(w_ub, NULL, NULL, NULL, NULL, NULL);
            stat = bpw(w_at, NULL, NULL, NULL, NULL, NULL);
            stwn = bpw(NULL, &o, NULL, NULL, NULL, NULL);
            stan = bpa(NULL, &oa, NULL, NULL, NULL, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("p1=%ld/%d p2=%ld/%d/%d err=%ld/%ld/%ld nul=%ld/%ld",
            st1, eqall, st2, eqps, epemp, stnc, stub, stat, stwn, stan);
    }

    if (CASE("S124-CSR-48.rpc_exception_filter")) {
        typedef int (WINAPI *fn_ef)(unsigned long);
        fn_ef ef = hrpc ? (fn_ef)GET(hrpc, "I_RpcExceptionFilter") : NULL;
        int r1 = -1, r2 = -1, r3 = -1, r4 = -1, r5 = -1, r6 = -1, r7 = -1, r8 = -1;
        if (ef) {
            r1 = ef(0xC0000005u);
            r2 = ef(0xC00000FDu);
            r3 = ef(0x80000003u);
            r4 = ef(0xC000001Du);
            r5 = ef(0xC0000409u);
            r6 = ef(1722u);
            r7 = ef(0xC0000094u);
            r8 = ef(0xE06D7363u);
        }
        g_ret = 1; g_err = 0;
        ROW("av=%d so=%d bp=%d ill=%d gs=%d rpc=%d div0=%d cpp=%d", r1, r2, r3, r4, r5, r6, r7, r8);
    }

    if (CASE("S124-CSR-49.dns_validate_name_basic")) {
        typedef LONG (WINAPI *fn_dvn)(const WCHAR *, int);
        fn_dvn dvn = hdns ? (fn_dvn)GET(hdns, "DnsValidateName_W") : NULL;
        LONG d[9], hl[6], hf[3];
        memset(d, -1, sizeof d); memset(hl, -1, sizeof hl); memset(hf, -1, sizeof hf);
        if (dvn) {
            d[0] = dvn(L"example.com", 0);
            d[1] = dvn(L"example.com.", 0);
            d[2] = dvn(L".", 0);
            d[3] = dvn(L"a..b", 0);
            d[4] = dvn(L".a", 0);
            d[5] = dvn(L"a_b.com", 0);
            d[6] = dvn(L"a b.com", 0);
            d[7] = dvn(L"", 0);
            d[8] = dvn(NULL, 0);

            hl[0] = dvn(L"host1", 3);
            hl[1] = dvn(L"a.b", 3);
            hl[2] = dvn(L"123", 3);
            hl[3] = dvn(L"a_b", 3);
            hl[4] = dvn(L"-bad", 3);
            hl[5] = dvn(L"bad-", 3);

            hf[0] = dvn(L"123.456", 2);
            hf[1] = dvn(L"127.0.0.1", 2);
            hf[2] = dvn(L"a_b.example.com", 2);
        }
        g_ret = 1; g_err = 0;
        ROW("dom=%ld/%ld/%ld/%ld/%ld/%ld/%ld/%ld/%ld hl=%ld/%ld/%ld/%ld/%ld/%ld hf=%ld/%ld/%ld",
            d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8],
            hl[0], hl[1], hl[2], hl[3], hl[4], hl[5], hf[0], hf[1], hf[2]);
    }

    if (CASE("S124-CSR-50.dns_validate_lengths_srv_wc")) {
        typedef LONG (WINAPI *fn_dvn)(const WCHAR *, int);
        typedef BOOL (WINAPI *fn_dnc)(const WCHAR *, const WCHAR *);
        fn_dvn dvn = hdns ? (fn_dvn)GET(hdns, "DnsValidateName_W") : NULL;
        fn_dnc dnc = hdns ? (fn_dnc)GET(hdns, "DnsNameCompare_W") : NULL;
        WCHAR s63[65], s64[66], s2_63[68], s2_64[69], s255[260], s256[260];
        LONG l63 = -1, l64 = -1, l263 = -1, l264 = -1, t255 = -1, t256 = -1;
        LONG srv[4] = { -1,-1,-1,-1 }, wc[3] = { -1,-1,-1 };
        BOOL c1 = 0, c2 = 0, c3 = 0;
        int i;

        for (i = 0; i < 63; i++) s63[i] = L'a';
        s63[63] = 0;
        for (i = 0; i < 64; i++) s64[i] = L'a';
        s64[64] = 0;
        s2_63[0] = L'a'; s2_63[1] = L'.'; for (i = 0; i < 63; i++) s2_63[2 + i] = L'b'; s2_63[65] = 0;
        s2_64[0] = L'a'; s2_64[1] = L'.'; for (i = 0; i < 64; i++) s2_64[2 + i] = L'b'; s2_64[66] = 0;
        /* 63 + 1 + 63 + 1 + 63 + 1 + 63 = 255 */
        {
            int pos = 0, g;
            for (g = 0; g < 4; g++) {
                if (g) s255[pos++] = L'.';
                for (i = 0; i < 63; i++) s255[pos++] = (WCHAR)(L'a' + g);
            }
            s255[pos] = 0;
            memcpy(s256, s255, sizeof(WCHAR) * (size_t)pos);
            s256[pos] = L'.'; s256[pos + 1] = 0;
        }
        if (dvn && dnc) {
            l63 = dvn(s63, 0); l64 = dvn(s64, 0);
            l263 = dvn(s2_63, 0); l264 = dvn(s2_64, 0);
            t255 = dvn(s255, 0); t256 = dvn(s256, 0);

            srv[0] = dvn(L"_http._tcp.example.com", 5);
            srv[1] = dvn(L"http.example.com", 5);
            srv[2] = dvn(L"_", 5);
            srv[3] = dvn(L"_a*b.com", 5);

            wc[0] = dvn(L"*.example.com", 4);
            wc[1] = dvn(L"*a.example.com", 4);
            wc[2] = dvn(L"a.*.com", 4);

            c1 = dnc(L"Example.COM.", L"example.com");
            c2 = dnc(NULL, NULL);
            c3 = dnc(L"a", NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("len=%ld/%ld/%ld/%ld/%ld/%ld srv=%ld/%ld/%ld/%ld wc=%ld/%ld/%ld cmp=%d/%d/%d",
            l63, l64, l263, l264, t255, t256,
            srv[0], srv[1], srv[2], srv[3], wc[0], wc[1], wc[2], c1, c2, c3);
    }
}

/* =====================================================================
 * GROUP 7: csr_cab_lz_svc (S124-CSR-51..60) — Cabinet, LZ32, SCM, EventLog
 * ===================================================================== */
#ifndef _WIN64
#pragma pack(push, 4)
#endif
typedef struct { int erfOper; int erfType; BOOL fError; } S124_ERF;
typedef struct {
    LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet;
    BOOL fReserve, hasprev, hasnext;
} S124_FDICABINFO;
typedef struct {
    LONG cb; char *psz1, *psz2, *psz3; void *pv; INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder; int fdie;
} S124_FDINOTIF;
typedef struct {
    ULONG cb, cbFolderThresh;
    UINT cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
    int iCab, iDisk, fFailOnIncompressible;
    USHORT setID;
    char szDisk[256], szCab[256], szCabPath[256];
} S124_CCAB;
#ifndef _WIN64
#pragma pack(pop)
#endif

typedef struct { const BYTE *data; LONG len; LONG pos; } MemStream;
static MemStream g_fdi_ms;

static void * __cdecl cab_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl cab_free(void *p) { free(p); }

static INT_PTR __cdecl mem_open(char *fn, int of, int pm) { (void)fn; (void)of; (void)pm; return 1; }
static UINT __cdecl mem_read(INT_PTR hf, void *pv, UINT cb)
{
    LONG avail;
    (void)hf;
    if (g_fdi_ms.pos >= g_fdi_ms.len) return 0;
    avail = g_fdi_ms.len - g_fdi_ms.pos;
    if ((LONG)cb > avail) cb = (UINT)avail;
    memcpy(pv, g_fdi_ms.data + g_fdi_ms.pos, cb);
    g_fdi_ms.pos += (LONG)cb;
    return cb;
}
static UINT __cdecl mem_write(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; return cb; }
static int __cdecl mem_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl mem_seek(INT_PTR hf, LONG dist, int st)
{
    LONG np = g_fdi_ms.pos;
    (void)hf;
    if (st == 0) np = dist;
    else if (st == 1) np += dist;
    else if (st == 2) np = g_fdi_ms.len + dist;
    if (np < 0) return -1;
    g_fdi_ms.pos = np;
    return np;
}

/* File-backed FCI/FDI callbacks for S124-CSR-52 */
static char g_cab_dir[MAX_PATH];
static int g_cab_tmp_seq = 0;

static INT_PTR __cdecl fci_open(char *fn, int oflag, int pmode, int *err, void *pv)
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
static UINT __cdecl fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    DWORD nr = 0; (void)pv;
    if (!ReadFile((HANDLE)hf, mem, cb, &nr, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return nr;
}
static UINT __cdecl fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    DWORD nw = 0; (void)pv;
    if (!WriteFile((HANDLE)hf, mem, cb, &nw, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return nw;
}
static int __cdecl fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)hf)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}
static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int st, int *err, void *pv)
{
    DWORD m = (st == 1) ? FILE_CURRENT : (st == 2 ? FILE_END : FILE_BEGIN);
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, m);
    (void)pv;
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != 0) { if (err) *err = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int __cdecl fci_del(char *fn, int *err, void *pv)
{
    (void)pv;
    if (!DeleteFileA(fn)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL __cdecl fci_tmp(char *out, int cb, void *pv)
{
    (void)pv;
    snprintf(out, (size_t)cb, "%s\\ct%d.tmp", g_cab_dir, ++g_cab_tmp_seq);
    DeleteFileA(out);
    return TRUE;
}
static int __cdecl fci_placed(S124_CCAB *c, char *f, LONG cb, BOOL cont, void *pv)
{ (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static BOOL __cdecl fci_nextcab(S124_CCAB *c, ULONG prev, void *pv)
{ (void)c; (void)prev; (void)pv; return TRUE; }
static LONG __cdecl fci_status(UINT t, ULONG a, ULONG b, void *pv)
{ (void)t; (void)a; (void)b; (void)pv; return 0; }
static INT_PTR __cdecl fci_openinfo(char *fn, USHORT *d, USHORT *t, USHORT *a, int *err, void *pv)
{
    *d = 0x5821; *t = 0; *a = 0;
    return fci_open(fn, 0 /* O_RDONLY */, 0, err, pv);
}

/* FDI extraction into two in-memory buffers */
typedef struct {
    BYTE b1[256], b2[256];
    int l1, l2;
} CabExt;

static INT_PTR __cdecl fdi_fs_open(char *fn, int of, int pm) { int e = 0; return fci_open(fn, of, pm, &e, NULL); }
static UINT __cdecl fdi_fs_read(INT_PTR hf, void *p, UINT cb) { int e = 0; return fci_read(hf, p, cb, &e, NULL); }
static UINT __cdecl fdi_fs_write(INT_PTR hf, void *p, UINT cb)
{
    if (hf == (INT_PTR)0x7001 || hf == (INT_PTR)0x7002) return cb;
    { int e = 0; return fci_write(hf, p, cb, &e, NULL); }
}
static int __cdecl fdi_fs_close(INT_PTR hf)
{
    if (hf == (INT_PTR)0x7001 || hf == (INT_PTR)0x7002) return 0;
    { int e = 0; return fci_close(hf, &e, NULL); }
}
static LONG __cdecl fdi_fs_seek(INT_PTR hf, LONG d, int s) { int e = 0; return fci_seek(hf, d, s, &e, NULL); }

static CabExt *g_cext = NULL;
static UINT __cdecl fdi_cap_write(INT_PTR hf, void *p, UINT cb)
{
    if (g_cext && hf == (INT_PTR)0x7001) {
        if (g_cext->l1 + (int)cb <= (int)sizeof g_cext->b1) {
            memcpy(g_cext->b1 + g_cext->l1, p, cb); g_cext->l1 += (int)cb;
        }
        return cb;
    }
    if (g_cext && hf == (INT_PTR)0x7002) {
        if (g_cext->l2 + (int)cb <= (int)sizeof g_cext->b2) {
            memcpy(g_cext->b2 + g_cext->l2, p, cb); g_cext->l2 += (int)cb;
        }
        return cb;
    }
    return fdi_fs_write(hf, p, cb);
}

static INT_PTR __cdecl fdi_notify(int fdint, S124_FDINOTIF *pn)
{
    if (fdint == 2 /* COPY_FILE */) {
        if (pn->psz1 && strcmp(pn->psz1, "f1.txt") == 0) return (INT_PTR)0x7001;
        if (pn->psz1 && strcmp(pn->psz1, "f2.txt") == 0) return (INT_PTR)0x7002;
        return 0;
    }
    if (fdint == 3 /* CLOSE_FILE_INFO */) return 1;
    return 0;
}

static void grp_csr_cab_lz_svc(int arg)
{
    HMODULE hcab = LoadLibraryW(L"cabinet.dll");
    HMODULE hlz = LoadLibraryW(L"lz32.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    (void)arg;

    if (CASE("S124-CSR-51.cabinet_fdi_errors")) {
        typedef void *(__cdecl *fn_fc)(void *, void *, void *, void *, void *, void *, void *, int, S124_ERF *);
        typedef BOOL (__cdecl *fn_fic)(void *, INT_PTR, S124_FDICABINFO *);
        typedef BOOL (__cdecl *fn_fd)(void *);
        fn_fc fc = hcab ? (fn_fc)GET(hcab, "FDICreate") : NULL;
        fn_fic fic = hcab ? (fn_fic)GET(hcab, "FDIIsCabinet") : NULL;
        fn_fd fd = hcab ? (fn_fd)GET(hcab, "FDIDestroy") : NULL;
        S124_ERF erf, erf2;
        S124_FDICABINFO ci;
        int ok1 = 0, e1 = -1, okna = 0, nafe = -1, naop = -1, oknc = -1, ncfe = -1, posok = 0;
        int oktr = -1, trfe = -1, okd = -1, okdn = -1;

        if (fc && fic && fd) {
            memset(&erf, 0, sizeof erf);
            void *hf = fc((void *)cab_alloc, (void *)cab_free, (void *)mem_open, (void *)mem_read,
                          (void *)mem_write, (void *)mem_close, (void *)mem_seek, -1, &erf);
            ok1 = (hf != NULL); e1 = erf.fError;

            memset(&erf2, 0, sizeof erf2);
            void *hna = fc(NULL, (void *)cab_free, (void *)mem_open, (void *)mem_read,
                           (void *)mem_write, (void *)mem_close, (void *)mem_seek, -1, &erf2);
            okna = (hna != NULL); nafe = erf2.fError; naop = erf2.erfOper;
            if (hna) fd(hna);

            if (hf) {
                static const BYTE noncab[] = "NOT A CABINET FILE 12345678901234567890";
                g_fdi_ms.data = noncab; g_fdi_ms.len = (LONG)(sizeof noncab - 1); g_fdi_ms.pos = 4;
                erf.fError = 0;
                oknc = fic(hf, 1, &ci);
                ncfe = erf.fError;
                posok = (g_fdi_ms.pos == 4);

                static const BYTE trunc[] = "MSCF";
                g_fdi_ms.data = trunc; g_fdi_ms.len = 4; g_fdi_ms.pos = 0;
                erf.fError = 0;
                oktr = fic(hf, 1, &ci);
                trfe = erf.fError;

                okd = fd(hf);
            }
            okdn = fd(NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("c1=%d/%d na=%d/%d/%d nc=%d/%d/%d tr=%d/%d d=%d/%d",
            ok1, e1, okna, nafe, naop, oknc, ncfe, posok, oktr, trfe, okd, okdn);
    }

    if (CASE("S124-CSR-52.cabinet_fci_fdi_roundtrip")) {
        typedef void *(__cdecl *fn_fci_c)(S124_ERF *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, S124_CCAB *, void *);
        typedef BOOL (__cdecl *fn_fci_a)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
        typedef BOOL (__cdecl *fn_fci_fl)(void *, BOOL, void *, void *);
        typedef BOOL (__cdecl *fn_fci_d)(void *);
        typedef void *(__cdecl *fn_fdi_c)(void *, void *, void *, void *, void *, void *, void *, int, S124_ERF *);
        typedef BOOL (__cdecl *fn_fdi_is)(void *, INT_PTR, S124_FDICABINFO *);
        typedef BOOL (__cdecl *fn_fdi_cp)(void *, char *, char *, int, void *, void *, void *);
        typedef BOOL (__cdecl *fn_fdi_d)(void *);
        fn_fci_c fci_c = hcab ? (fn_fci_c)GET(hcab, "FCICreate") : NULL;
        fn_fci_a fci_a = hcab ? (fn_fci_a)GET(hcab, "FCIAddFile") : NULL;
        fn_fci_fl fci_fl = hcab ? (fn_fci_fl)GET(hcab, "FCIFlushCabinet") : NULL;
        fn_fci_d fci_d = hcab ? (fn_fci_d)GET(hcab, "FCIDestroy") : NULL;
        fn_fdi_c fdi_c = hcab ? (fn_fdi_c)GET(hcab, "FDICreate") : NULL;
        fn_fdi_is fdi_is = hcab ? (fn_fdi_is)GET(hcab, "FDIIsCabinet") : NULL;
        fn_fdi_cp fdi_cp = hcab ? (fn_fdi_cp)GET(hcab, "FDICopy") : NULL;
        fn_fdi_d fdi_d = hcab ? (fn_fdi_d)GET(hcab, "FDIDestroy") : NULL;
        BOOL oka1 = 0, oka2 = 0, okbc = 0, okfl = 0, okfd = 0, okis = 0, okcp = 0;
        int bcop = -1, cfiles = -1, cfolders = -1, icab = -1, eq1 = 0, eq2 = 0;

        WideCharToMultiByte(CP_ACP, 0, g_dir, -1, g_cab_dir, MAX_PATH, NULL, NULL);
        if (fci_c && fci_a && fci_fl && fci_d && fdi_c && fdi_is && fdi_cp && fdi_d) {
            WCHAR wf1[MAX_PATH], wf2[MAX_PATH];
            char af1[MAX_PATH + 32], af2[MAX_PATH + 32], cabp[MAX_PATH + 32], cabdir_sl[MAX_PATH + 32];
            static const char d1[] = "Hello CAB plain!";
            char d2[176];
            int i;
            for (i = 0; i < 8; i++) memcpy(d2 + i * 22, "MSZIP_TEST_0123456789 ", 22);
            path_in(wf1, L"f1.txt"); write_all_file(wf1, d1, 16);
            path_in(wf2, L"f2.txt"); write_all_file(wf2, d2, 176);
            snprintf(af1, sizeof af1, "%s\\f1.txt", g_cab_dir);
            snprintf(af2, sizeof af2, "%s\\f2.txt", g_cab_dir);
            snprintf(cabdir_sl, sizeof cabdir_sl, "%s\\", g_cab_dir);
            snprintf(cabp, sizeof cabp, "%s\\o.cab", g_cab_dir);

            S124_CCAB ccab; S124_ERF erf;
            memset(&ccab, 0, sizeof ccab); memset(&erf, 0, sizeof erf);
            ccab.cb = 0x100000; ccab.cbFolderThresh = 0x100000;
            strcpy(ccab.szCab, "o.cab");
            snprintf(ccab.szCabPath, sizeof ccab.szCabPath, "%.255s", cabdir_sl);

            void *hfci = fci_c(&erf, (void *)fci_placed, (void *)cab_alloc, (void *)cab_free,
                               (void *)fci_open, (void *)fci_read, (void *)fci_write, (void *)fci_close,
                               (void *)fci_seek, (void *)fci_del, (void *)fci_tmp, &ccab, NULL);
            if (hfci) {
                char n1[] = "f1.txt", n2[] = "f2.txt", n3[] = "f3.txt";
                oka1 = fci_a(hfci, af1, n1, FALSE, (void *)fci_nextcab, (void *)fci_status, (void *)fci_openinfo, 0);
                oka2 = fci_a(hfci, af2, n2, FALSE, (void *)fci_nextcab, (void *)fci_status, (void *)fci_openinfo, 1);
                erf.fError = 0; erf.erfOper = 0;
                okbc = fci_a(hfci, af1, n3, FALSE, (void *)fci_nextcab, (void *)fci_status, (void *)fci_openinfo, 0x000F);
                bcop = erf.erfOper;
                okfl = fci_fl(hfci, FALSE, (void *)fci_nextcab, (void *)fci_status);
                okfd = fci_d(hfci);
            }

            S124_ERF ferf; memset(&ferf, 0, sizeof ferf);
            CabExt ext; memset(&ext, 0, sizeof ext); g_cext = &ext;
            void *hfdi = fdi_c((void *)cab_alloc, (void *)cab_free, (void *)fdi_fs_open, (void *)fdi_fs_read,
                               (void *)fdi_cap_write, (void *)fdi_fs_close, (void *)fdi_fs_seek, -1, &ferf);
            if (hfdi) {
                INT_PTR ch = fdi_fs_open(cabp, 0, 0);
                if (ch != -1) {
                    S124_FDICABINFO ci; memset(&ci, 0, sizeof ci);
                    okis = fdi_is(hfdi, ch, &ci);
                    cfiles = ci.cFiles; cfolders = ci.cFolders; icab = ci.iCabinet;
                    fdi_fs_close(ch);
                }
                char cabn[] = "o.cab";
                okcp = fdi_cp(hfdi, cabn, cabdir_sl, 0, (void *)fdi_notify, NULL, NULL);
                fdi_d(hfdi);
            }
            g_cext = NULL;
            eq1 = (ext.l1 == 16 && memcmp(ext.b1, d1, 16) == 0);
            eq2 = (ext.l2 == 176 && memcmp(ext.b2, d2, 176) == 0);
            DeleteFileW(wf1); DeleteFileW(wf2); DeleteFileA(cabp);
        }
        g_ret = 1; g_err = 0;
        ROW("fci=%d/%d/%d/%d/%d/%d is=%d/%d/%d/%d cp=%d/%d/%d",
            oka1, oka2, okbc, bcop, okfl, okfd, okis, cfiles, cfolders, icab, okcp, eq1, eq2);
    }

    if (CASE("S124-CSR-53.lz32_plain_seek")) {
        typedef INT (WINAPI *fn_lzo)(WCHAR *, LPOFSTRUCT, WORD);
        typedef INT (WINAPI *fn_lzr)(INT, char *, INT);
        typedef LONG (WINAPI *fn_lzs)(INT, LONG, INT);
        typedef void (WINAPI *fn_lzc)(INT);
        fn_lzo lzo = hlz ? (fn_lzo)GET(hlz, "LZOpenFileW") : NULL;
        fn_lzr lzr = hlz ? (fn_lzr)GET(hlz, "LZRead") : NULL;
        fn_lzs lzs = hlz ? (fn_lzs)GET(hlz, "LZSeek") : NULL;
        fn_lzc lzc = hlz ? (fn_lzc)GET(hlz, "LZClose") : NULL;
        WCHAR fp[MAX_PATH], fmiss[MAX_PATH];
        OFSTRUCT ofs;
        char rb[16];
        INT rex = -9, h = -9, r1 = -9, r2 = -9, reof = -9, rmiss = -9;
        LONG sk2 = -9, skpast = -9, skneg = -9;
        int eq1 = 0, eq2 = 0, em = -1;

        path_in(fp, L"p.txt"); write_all_file(fp, "0123456789", 10);
        path_in(fmiss, L"no_s124.txt");
        if (lzo && lzr && lzs && lzc) {
            memset(&ofs, 0, sizeof ofs);
            rex = lzo(fp, &ofs, OF_EXIST);
            memset(&ofs, 0, sizeof ofs);
            h = lzo(fp, &ofs, OF_READ);
            if (h >= 0) {
                r1 = lzr(h, rb, 4); eq1 = (r1 == 4 && memcmp(rb, "0123", 4) == 0);
                sk2 = lzs(h, -2, 2);
                r2 = lzr(h, rb, 4); eq2 = (r2 == 2 && memcmp(rb, "89", 2) == 0);
                skpast = lzs(h, 50, 0);
                reof = lzr(h, rb, 4);
                skneg = lzs(h, -5, 0);
                lzc(h);
            }
            lzc(-1);
            memset(&ofs, 0, sizeof ofs);
            rmiss = lzo(fmiss, &ofs, OF_READ);
            em = (int)ofs.nErrCode;
        }
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("ex=%d op=%d rd=%d/%d/%ld/%d/%d past=%ld/%d neg=%ld miss=%d/%d",
            rex, h >= 0, r1, eq1, sk2, r2, eq2, skpast, reof, skneg, rmiss, em);
    }

    if (CASE("S124-CSR-54.lz32_szdd_expanded_name")) {
        typedef INT (WINAPI *fn_lzo)(WCHAR *, LPOFSTRUCT, WORD);
        typedef INT (WINAPI *fn_lzr)(INT, char *, INT);
        typedef void (WINAPI *fn_lzc)(INT);
        typedef INT (WINAPI *fn_gew)(WCHAR *, WCHAR *);
        typedef INT (WINAPI *fn_gea)(char *, char *);
        fn_lzo lzo = hlz ? (fn_lzo)GET(hlz, "LZOpenFileW") : NULL;
        fn_lzr lzr = hlz ? (fn_lzr)GET(hlz, "LZRead") : NULL;
        fn_lzc lzc = hlz ? (fn_lzc)GET(hlz, "LZClose") : NULL;
        fn_gew gew = hlz ? (fn_gew)GET(hlz, "GetExpandedNameW") : NULL;
        fn_gea gea = hlz ? (fn_gea)GET(hlz, "GetExpandedNameA") : NULL;
        static const BYTE szdd[20] = {
            'S','Z','D','D', 0x88,0xF0,0x27,0x33, 'A','t', 5,0,0,0, 0x1F, 'H','E','L','L','O'
        };
        WCHAR fpk[MAX_PATH], ffb[MAX_PATH], fpl[MAX_PATH], fms[MAX_PATH], outw[MAX_PATH];
        char apk[MAX_PATH], apl[MAX_PATH], ams[MAX_PATH], outa[MAX_PATH], pkend[32] = "-";
        OFSTRUCT ofs;
        char rb[16];
        INT okfb = 0, nr = -9, rwpk = -9, rwpl = -9, rwms = -9, rapk = -9, rapl = -9, rams = -9;
        int eqh = 0, outk = 0;

        path_in(fpk, L"foo.tx_"); write_all_file(fpk, szdd, 20);
        path_in(ffb, L"foo.txt"); DeleteFileW(ffb);
        path_in(fpl, L"plain.txt"); write_all_file(fpl, "PLAIN", 5);
        path_in(fms, L"nope.tx_"); DeleteFileW(fms);
        if (lzo && lzr && lzc && gew && gea) {
            memset(&ofs, 0, sizeof ofs);
            INT h = lzo(ffb, &ofs, OF_READ);
            okfb = (h >= 0);
            if (h >= 0) {
                nr = lzr(h, rb, 16);
                eqh = (nr == 5 && memcmp(rb, "HELLO", 5) == 0);
                lzc(h);
            }
            outw[0] = 0; rwpk = gew(fpk, outw);
            {
                const WCHAR *bn = wcsrchr(outw, L'\\');
                w_to_ascii(bn ? bn + 1 : outw, pkend, sizeof pkend);
            }
            outw[0] = 0; rwpl = gew(fpl, outw);
            wcscpy(outw, L"KEEP");
            rwms = gew(fms, outw);
            outk = (wcscmp(outw, L"KEEP") == 0);

            WideCharToMultiByte(CP_ACP, 0, fpk, -1, apk, MAX_PATH, NULL, NULL);
            WideCharToMultiByte(CP_ACP, 0, fpl, -1, apl, MAX_PATH, NULL, NULL);
            WideCharToMultiByte(CP_ACP, 0, fms, -1, ams, MAX_PATH, NULL, NULL);
            rapk = gea(apk, outa);
            rapl = gea(apl, outa);
            rams = gea(ams, outa);
        }
        DeleteFileW(fpk); DeleteFileW(fpl);
        g_ret = 1; g_err = 0;
        ROW("fb=%d/%d/%d gw=%d/%s/%d/%d/%d ga=%d/%d/%d",
            okfb, nr, eqh, rwpk, pkend, rwpl, rwms, outk, rapk, rapl, rams);
    }

    if (CASE("S124-CSR-55.scm_open_close")) {
        typedef SC_HANDLE (WINAPI *fn_oscm)(const WCHAR *, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *fn_csh)(SC_HANDLE);
        fn_oscm oscm = hadv ? (fn_oscm)GET(hadv, "OpenSCManagerW") : NULL;
        fn_csh csh = hadv ? (fn_csh)GET(hadv, "CloseServiceHandle") : NULL;
        SC_HANDLE h;
        BOOL ok1 = 0, okc1 = 0, okc2 = 0, ok2 = 0, okedb = 0, oksf = 0, okbg = 0, okcn = 0;
        DWORD ec2 = S124_SENTINEL, eedb = S124_SENTINEL, esf = S124_SENTINEL, ebg = S124_SENTINEL, ecn = S124_SENTINEL;
        char sc2[16], sedb[16], ssf[16], sbg[16], scn[16];

        if (oscm && csh) {
            h = oscm(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE); ok1 = (h != NULL);
            if (h) {
                okc1 = csh(h);
                SetLastError(S124_SENTINEL); okc2 = csh(h); ec2 = GetLastError();
            }
            h = oscm(L"", L"ServicesActive", SC_MANAGER_ENUMERATE_SERVICE); ok2 = (h != NULL);
            if (h) csh(h);

            SetLastError(S124_SENTINEL); h = oscm(NULL, L"", SC_MANAGER_ENUMERATE_SERVICE); eedb = GetLastError();
            okedb = (h != NULL); if (h) csh(h);

            SetLastError(S124_SENTINEL); h = oscm(NULL, L"ServicesFailed", SC_MANAGER_ENUMERATE_SERVICE); esf = GetLastError();
            oksf = (h != NULL); if (h) csh(h);

            SetLastError(S124_SENTINEL); h = oscm(NULL, L"BogusDB_S124", SC_MANAGER_ENUMERATE_SERVICE); ebg = GetLastError();
            okbg = (h != NULL); if (h) csh(h);

            SetLastError(S124_SENTINEL); okcn = csh(NULL); ecn = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("s1=%d/%d/%d/%s s2=%d edb=%d/%s sf=%d/%s bg=%d/%s cn=%d/%s",
            ok1, okc1, okc2, fmt_err(ec2, sc2), ok2, okedb, fmt_err(eedb, sedb),
            oksf, fmt_err(esf, ssf), okbg, fmt_err(ebg, sbg), okcn, fmt_err(ecn, scn));
    }

    if (CASE("S124-CSR-56.open_service")) {
        typedef SC_HANDLE (WINAPI *fn_oscm)(const WCHAR *, const WCHAR *, DWORD);
        typedef SC_HANDLE (WINAPI *fn_osw)(SC_HANDLE, const WCHAR *, DWORD);
        typedef SC_HANDLE (WINAPI *fn_osa)(SC_HANDLE, const char *, DWORD);
        typedef BOOL (WINAPI *fn_csh)(SC_HANDLE);
        fn_oscm oscm = hadv ? (fn_oscm)GET(hadv, "OpenSCManagerW") : NULL;
        fn_osw osw = hadv ? (fn_osw)GET(hadv, "OpenServiceW") : NULL;
        fn_osa osa = hadv ? (fn_osa)GET(hadv, "OpenServiceA") : NULL;
        fn_csh csh = hadv ? (fn_csh)GET(hadv, "CloseServiceHandle") : NULL;
        SC_HANDLE scm = NULL, h = NULL, hev = NULL;
        int okm = 0, oke = 0, oknh = 0, okev = 0, oksvch = 0, okeva = 0;
        DWORD em = S124_SENTINEL, ee = S124_SENTINEL, es1 = S124_SENTINEL, es2 = S124_SENTINEL;
        DWORD enh = S124_SENTINEL, esvch = S124_SENTINEL;
        char sm[16], se[16], ss1[16], ss2[16], snh[16], ssvch[16];

        if (oscm && osw && osa && csh) {
            scm = oscm(NULL, NULL, SC_MANAGER_CONNECT);
            if (scm) {
                SetLastError(S124_SENTINEL); h = osw(scm, L"NoSuchSvc_S124_XYZ", SERVICE_QUERY_STATUS); em = GetLastError();
                okm = (h != NULL); if (h) csh(h);

                SetLastError(S124_SENTINEL); h = osw(scm, L"", SERVICE_QUERY_STATUS); ee = GetLastError();
                oke = (h != NULL); if (h) csh(h);

                SetLastError(S124_SENTINEL); h = osw(scm, L"Bad/Name", SERVICE_QUERY_STATUS); es1 = GetLastError();
                if (h) csh(h);
                SetLastError(S124_SENTINEL); h = osw(scm, L"Bad\\Name", SERVICE_QUERY_STATUS); es2 = GetLastError();
                if (h) csh(h);

                SetLastError(S124_SENTINEL); h = osw(NULL, L"EventLog", SERVICE_QUERY_STATUS); enh = GetLastError();
                oknh = (h != NULL); if (h) csh(h);

                hev = osw(scm, L"EventLog", SERVICE_QUERY_STATUS); okev = (hev != NULL);
                if (hev) {
                    SetLastError(S124_SENTINEL); h = osw(hev, L"EventLog", SERVICE_QUERY_STATUS); esvch = GetLastError();
                    oksvch = (h != NULL); if (h) csh(h);
                    csh(hev);
                }
                h = osa(scm, "EventLog", SERVICE_QUERY_STATUS); okeva = (h != NULL); if (h) csh(h);
                csh(scm);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("miss=%d/%s emp=%d/%s sl=%s/%s nh=%d/%s ev=%d svch=%d/%s eva=%d",
            okm, fmt_err(em, sm), oke, fmt_err(ee, se), fmt_err(es1, ss1), fmt_err(es2, ss2),
            oknh, fmt_err(enh, snh), okev, oksvch, fmt_err(esvch, ssvch), okeva);
    }

    if (CASE("S124-CSR-57.query_service_status_ex")) {
        typedef SC_HANDLE (WINAPI *fn_oscm)(const WCHAR *, const WCHAR *, DWORD);
        typedef SC_HANDLE (WINAPI *fn_osw)(SC_HANDLE, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *fn_qss)(SC_HANDLE, SERVICE_STATUS *);
        typedef BOOL (WINAPI *fn_qssex)(SC_HANDLE, int, BYTE *, DWORD, DWORD *);
        typedef BOOL (WINAPI *fn_csh)(SC_HANDLE);
        fn_oscm oscm = hadv ? (fn_oscm)GET(hadv, "OpenSCManagerW") : NULL;
        fn_osw osw = hadv ? (fn_osw)GET(hadv, "OpenServiceW") : NULL;
        fn_qss qss = hadv ? (fn_qss)GET(hadv, "QueryServiceStatus") : NULL;
        fn_qssex qssex = hadv ? (fn_qssex)GET(hadv, "QueryServiceStatusEx") : NULL;
        fn_csh csh = hadv ? (fn_csh)GET(hadv, "CloseServiceHandle") : NULL;
        SERVICE_STATUS ss;
        SERVICE_STATUS_PROCESS ssp;
        BYTE buf[64];
        DWORD need = 0, need_sm = 0, need_ex = 0;
        BOOL ok1 = 0, oknh0 = 0, okex = 0;
        DWORD escm = S124_SENTINEL, enull = S124_SENTINEL, eacc = S124_SENTINEL;
        DWORD elvl = S124_SENTINEL, esm = S124_SENTINEL, enh0 = S124_SENTINEL;
        int tok = 0, stok = 0, steq = 0;
        char sscm[16], snull[16], sacc[16], slvl[16], ssm[16], snh0[16];

        if (oscm && osw && qss && qssex && csh) {
            SC_HANDLE scm = oscm(NULL, NULL, SC_MANAGER_CONNECT);
            if (scm) {
                SC_HANDLE hst = osw(scm, L"EventLog", SERVICE_QUERY_STATUS);
                SC_HANDLE hcfg = osw(scm, L"EventLog", SERVICE_QUERY_CONFIG);
                memset(&ss, 0, sizeof ss);
                if (hst) {
                    ok1 = qss(hst, &ss);
                    tok = (ss.dwServiceType != 0);
                    stok = (ss.dwCurrentState >= 1 && ss.dwCurrentState <= 7);
                }
                SetLastError(S124_SENTINEL); (void)qss(scm, &ss); escm = GetLastError();
                SetLastError(S124_SENTINEL); (void)qss(NULL, &ss); enull = GetLastError();
                if (hcfg) { SetLastError(S124_SENTINEL); (void)qss(hcfg, &ss); eacc = GetLastError(); }
                if (hst) {
                    SetLastError(S124_SENTINEL); (void)qssex(hst, 1, buf, 64, &need); elvl = GetLastError();
                    SetLastError(S124_SENTINEL); (void)qssex(hst, 0, buf, 4, &need_sm); esm = GetLastError();
                }
                SetLastError(S124_SENTINEL); oknh0 = qssex(NULL, 0, NULL, 0, &need); enh0 = GetLastError();
                if (hst) {
                    memset(&ssp, 0, sizeof ssp);
                    okex = qssex(hst, 0, (BYTE *)&ssp, sizeof ssp, &need_ex);
                    steq = (okex && ssp.dwCurrentState == ss.dwCurrentState);
                    csh(hst);
                }
                if (hcfg) csh(hcfg);
                csh(scm);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("q1=%d/%d/%d badh=%s/%s noacc=%s lvl=%s sm=%s/%lu nh0=%d/%s ex=%d/%lu/%d",
            ok1, tok, stok, fmt_err(escm, sscm), fmt_err(enull, snull), fmt_err(eacc, sacc),
            fmt_err(elvl, slvl), fmt_err(esm, ssm), need_sm, oknh0, fmt_err(enh0, snh0), okex, need_ex, steq);
    }

    if (CASE("S124-CSR-58.query_service_config_names")) {
        typedef SC_HANDLE (WINAPI *fn_oscm)(const WCHAR *, const WCHAR *, DWORD);
        typedef SC_HANDLE (WINAPI *fn_osw)(SC_HANDLE, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *fn_qsc)(SC_HANDLE, QUERY_SERVICE_CONFIGW *, DWORD, DWORD *);
        typedef BOOL (WINAPI *fn_gsn)(SC_HANDLE, const WCHAR *, WCHAR *, DWORD *);
        typedef BOOL (WINAPI *fn_csh)(SC_HANDLE);
        fn_oscm oscm = hadv ? (fn_oscm)GET(hadv, "OpenSCManagerW") : NULL;
        fn_osw osw = hadv ? (fn_osw)GET(hadv, "OpenServiceW") : NULL;
        fn_qsc qsc = hadv ? (fn_qsc)GET(hadv, "QueryServiceConfigW") : NULL;
        fn_gsn gsdn = hadv ? (fn_gsn)GET(hadv, "GetServiceDisplayNameW") : NULL;
        fn_gsn gskn = hadv ? (fn_gsn)GET(hadv, "GetServiceKeyNameW") : NULL;
        fn_csh csh = hadv ? (fn_csh)GET(hadv, "CloseServiceHandle") : NULL;
        BOOL ok0 = 0, okcfg = 0, okd0 = 0, okdn = 0, okkn = 0, okm = 0;
        DWORD e0 = S124_SENTINEL, ed0 = S124_SENTINEL, em = S124_SENTINEL;
        DWORD need = 0, need2 = 0, cch = 0, need_d = 0, kcch = 256;
        int gt = 0, tok = 0, binok = 0, gtd = 0, eqlen = 0, eqkey = 0;
        WCHAR disp[256] = { 0 }, key[256] = { 0 };
        char s0[16], sd0[16], sm[16];

        if (oscm && osw && qsc && gsdn && gskn && csh) {
            SC_HANDLE scm = oscm(NULL, NULL, SC_MANAGER_CONNECT);
            if (scm) {
                SC_HANDLE hcfg = osw(scm, L"EventLog", SERVICE_QUERY_CONFIG);
                if (hcfg) {
                    SetLastError(S124_SENTINEL); ok0 = qsc(hcfg, NULL, 0, &need); e0 = GetLastError();
                    gt = (need >= sizeof(QUERY_SERVICE_CONFIGW));
                    if (need > 0 && need < 65536) {
                        QUERY_SERVICE_CONFIGW *cfg = (QUERY_SERVICE_CONFIGW *)calloc(1, need);
                        if (cfg) {
                            okcfg = qsc(hcfg, cfg, need, &need2);
                            tok = (okcfg && cfg->dwServiceType != 0);
                            binok = (okcfg && cfg->lpBinaryPathName && cfg->lpBinaryPathName[0] != 0);
                            free(cfg);
                        }
                    }
                    csh(hcfg);
                }
                cch = 0; SetLastError(S124_SENTINEL); okd0 = gsdn(scm, L"EventLog", NULL, &cch); ed0 = GetLastError();
                need_d = cch; gtd = (need_d > 0);
                if (need_d > 0 && need_d < 250) {
                    cch = need_d + 1;
                    okdn = gsdn(scm, L"EventLog", disp, &cch);
                    eqlen = (okdn && cch == need_d && wcslen(disp) == cch);
                    if (okdn) {
                        kcch = 256;
                        okkn = gskn(scm, disp, key, &kcch);
                        eqkey = (okkn && ci_eq_w(key, L"EventLog"));
                    }
                }
                cch = 256; SetLastError(S124_SENTINEL); okm = gsdn(scm, L"NoSuchSvc_S124", disp, &cch); em = GetLastError();
                csh(scm);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cfg0=%d/%s/%d cfg=%d/%d/%d dn0=%d/%s/%d dn=%d/%d kn=%d/%d miss=%d/%s",
            ok0, fmt_err(e0, s0), gt, okcfg, tok, binok, okd0, fmt_err(ed0, sd0), gtd,
            okdn, eqlen, okkn, eqkey, okm, fmt_err(em, sm));
    }

    if (CASE("S124-CSR-59.register_event_source")) {
        typedef HANDLE (WINAPI *fn_resw)(const WCHAR *, const WCHAR *);
        typedef HANDLE (WINAPI *fn_resa)(const char *, const char *);
        typedef BOOL (WINAPI *fn_des)(HANDLE);
        fn_resw resw = hadv ? (fn_resw)GET(hadv, "RegisterEventSourceW") : NULL;
        fn_resa resa = hadv ? (fn_resa)GET(hadv, "RegisterEventSourceA") : NULL;
        fn_des des = hadv ? (fn_des)GET(hadv, "DeregisterEventSource") : NULL;
        HANDLE h;
        int ok1 = 0, ok2 = 0, okes = 0, okns = 0, ok3 = 0;
        BOOL okd1 = 0, okd1b = 0, okd2 = 0, okdn = 0, okd3 = 0;
        DWORD ed1b = S124_SENTINEL, ees = S124_SENTINEL, ens = S124_SENTINEL, edn = S124_SENTINEL;
        char sd1b[16], ses[16], sns[16], sdn[16];

        if (resw && resa && des) {
            h = resw(NULL, L"S124_ProbeSrc"); ok1 = (h != NULL);
            if (h) {
                okd1 = des(h);
                SetLastError(S124_SENTINEL); okd1b = des(h); ed1b = GetLastError();
            }
            h = resw(L"", L"S124_ProbeSrc"); ok2 = (h != NULL);
            if (h) okd2 = des(h);

            SetLastError(S124_SENTINEL); h = resw(NULL, L""); ees = GetLastError();
            okes = (h != NULL); if (h) des(h);

            SetLastError(S124_SENTINEL); h = resw(NULL, NULL); ens = GetLastError();
            okns = (h != NULL); if (h) des(h);

            SetLastError(S124_SENTINEL); okdn = des(NULL); edn = GetLastError();

            h = resa(NULL, "S124_ProbeSrc"); ok3 = (h != NULL);
            if (h) okd3 = des(h);
        }
        g_ret = 1; g_err = 0;
        ROW("r1=%d/%d/%d/%s r2=%d/%d es=%d/%s ns=%d/%s dn=%d/%s a=%d/%d",
            ok1, okd1, okd1b, fmt_err(ed1b, sd1b), ok2, okd2,
            okes, fmt_err(ees, ses), okns, fmt_err(ens, sns), okdn, fmt_err(edn, sdn), ok3, okd3);
    }

    if (CASE("S124-CSR-60.eventlog_readonly")) {
        typedef HANDLE (WINAPI *fn_oel)(const WCHAR *, const WCHAR *);
        typedef BOOL (WINAPI *fn_gel)(HANDLE, DWORD *);
        typedef BOOL (WINAPI *fn_cel)(HANDLE);
        typedef BOOL (WINAPI *fn_rep)(HANDLE, WORD, WORD, DWORD, PSID, WORD, DWORD, const WCHAR **, void *);
        fn_oel oel = hadv ? (fn_oel)GET(hadv, "OpenEventLogW") : NULL;
        fn_gel gnum = hadv ? (fn_gel)GET(hadv, "GetNumberOfEventLogRecords") : NULL;
        fn_gel gold = hadv ? (fn_gel)GET(hadv, "GetOldestEventLogRecord") : NULL;
        fn_cel cel = hadv ? (fn_cel)GET(hadv, "CloseEventLog") : NULL;
        fn_rep rep = hadv ? (fn_rep)GET(hadv, "ReportEventW") : NULL;
        HANDLE h = NULL;
        DWORD cnt = 0, old = 0;
        BOOL okcnt = 0, okold = 0, okrs = 0, okrh = 0, okcl = 0, okcln = 0;
        DWORD ecntn = S124_SENTINEL, eoldn = S124_SENTINEL, ers = S124_SENTINEL, erh = S124_SENTINEL, ecln = S124_SENTINEL;
        char scntn[16], soldn[16], srs[16], srh[16], scln[16];

        if (oel && gnum && gold && cel && rep) {
            h = oel(NULL, L"Application");
            if (h) {
                okcnt = gnum(h, &cnt);
                okold = gold(h, &old);
                SetLastError(S124_SENTINEL); okrs = rep(h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, NULL, NULL); ers = GetLastError();
            }
            SetLastError(S124_SENTINEL); (void)gnum(NULL, &cnt); ecntn = GetLastError();
            SetLastError(S124_SENTINEL); (void)gold(NULL, &old); eoldn = GetLastError();
            SetLastError(S124_SENTINEL); okrh = rep(NULL, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 0, NULL, NULL); erh = GetLastError();
            if (h) okcl = cel(h);
            SetLastError(S124_SENTINEL); okcln = cel(NULL); ecln = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("op=%d rec=%d/%d badh=%s/%s rpt=%d/%s/%d/%s cl=%d/%d/%s",
            h != NULL, okcnt, okold, fmt_err(ecntn, scntn), fmt_err(eoldn, soldn),
            okrs, fmt_err(ers, srs), okrh, fmt_err(erh, srh), okcl, okcln, fmt_err(ecln, scln));
    }
}

/* =====================================================================
 * Local ABI-exact structs & GUIDs for DXGI, D3D11, D3D9 (S124-GHD-01..16)
 * ===================================================================== */
static const GUID S124_IID_IDXGIFactory1 = { 0x770aae78u, 0xf26fu, 0x4dbau, { 0xa8,0x29,0x25,0x3c,0x83,0xd1,0xb3,0x87 } };
static const GUID S124_IID_IDXGIFactory4 = { 0x1bc6ea02u, 0xef36u, 0x464fu, { 0xbf,0x0c,0x21,0xca,0x39,0xe5,0x16,0x8a } };
static const GUID S124_IID_IDXGIFactory5 = { 0x7632e1f5u, 0xee65u, 0x4dcau, { 0x87,0xfd,0x84,0xcd,0x75,0xf8,0x83,0x8d } };
static const GUID S124_IID_IDXGIAdapter1 = { 0x29038f61u, 0x3839u, 0x4626u, { 0x91,0xfd,0x08,0x68,0x79,0x01,0x1a,0x05 } };
static const GUID S124_IID_IDXGIDevice1  = { 0x77db970fu, 0x6276u, 0x48bau, { 0xba,0x28,0x07,0x01,0x43,0xb4,0x39,0x2c } };
static const GUID S124_IID_ID3D11Device1 = { 0xa04bfb29u, 0x08efu, 0x43d6u, { 0xa4,0x9c,0xa9,0xbd,0xbd,0xcb,0xe6,0x86 } };
static const GUID S124_PRIV_GUID         = { 0x51240014u, 0x1111u, 0x2222u, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA } };

typedef struct {
    WCHAR Description[128];
    UINT VendorId, DeviceId, SubSysId, Revision;
    SIZE_T DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    LUID AdapterLuid;
    UINT Flags;
} S124_DXGI_ADAPTER_DESC1;

typedef struct {
    UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags, StructureByteStride;
} S124_D3D11_BUF_DESC;

typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} S124_D3D11_TEX2D_DESC;

typedef struct {
    void *pData;
    UINT RowPitch, DepthPitch;
} S124_D3D11_MAPPED;

typedef struct {
    UINT left, top, front, right, bottom, back;
} S124_D3D11_BOX;

typedef struct {
    BOOL BlendEnable;
    UINT SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha;
    BYTE RenderTargetWriteMask;
} S124_D3D11_RT_BLEND;

typedef struct {
    BOOL AlphaToCoverageEnable, IndependentBlendEnable;
    S124_D3D11_RT_BLEND RenderTarget[8];
} S124_D3D11_BLEND_DESC;

typedef struct {
    UINT FillMode, CullMode;
    BOOL FrontCounterClockwise;
    INT DepthBias;
    float DepthBiasClamp, SlopeScaledDepthBias;
    BOOL DepthClipEnable, ScissorEnable, MultisampleEnable, AntialiasedLineEnable;
} S124_D3D11_RAST_DESC;

typedef struct {
    UINT StencilFailOp, StencilDepthFailOp, StencilPassOp, StencilFunc;
} S124_D3D11_DSOP;

typedef struct {
    BOOL DepthEnable;
    UINT DepthWriteMask, DepthFunc;
    BOOL StencilEnable;
    BYTE StencilReadMask, StencilWriteMask;
    S124_D3D11_DSOP FrontFace, BackFace;
} S124_D3D11_DS_DESC;

typedef struct {
    UINT Filter, AddressU, AddressV, AddressW;
    float MipLODBias;
    UINT MaxAnisotropy, ComparisonFunc;
    float BorderColor[4];
    float MinLOD, MaxLOD;
} S124_D3D11_SAMP_DESC;

typedef struct {
    UINT Format, ViewDimension;
    UINT UnionData[4];
} S124_D3D11_SRV_DESC;

typedef struct {
    UINT BackBufferWidth, BackBufferHeight, BackBufferFormat, BackBufferCount;
    UINT MultiSampleType;
    DWORD MultiSampleQuality;
    UINT SwapEffect;
    HWND hDeviceWindow;
    BOOL Windowed, EnableAutoDepthStencil;
    UINT AutoDepthStencilFormat;
    DWORD Flags;
    UINT FullScreen_RefreshRateInHz, PresentationInterval;
} S124_D3D9_PP;

typedef HRESULT (WINAPI *fn_d3d11_create)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);

static HRESULT make_warp_dev(fn_d3d11_create fn, UINT flags, void **dev, void **ctx)
{
    UINT fl = 0;
    *dev = NULL;
    if (ctx) *ctx = NULL;
    return fn(NULL, 5 /* D3D_DRIVER_TYPE_WARP */, NULL, flags, NULL, 0, 7 /* SDK_VERSION */, dev, &fl, ctx);
}

/* =====================================================================
 * GROUP 8: ghd_dxgi_d3d11a (S124-GHD-01..08)
 * ===================================================================== */
static void grp_ghd_dxgi_d3d11a(int arg)
{
    HMODULE hdxgi = LoadLibraryW(L"dxgi.dll");
    HMODULE hd11 = LoadLibraryW(L"d3d11.dll");
    fn_d3d11_create d11c = hd11 ? (fn_d3d11_create)GET(hd11, "D3D11CreateDevice") : NULL;
    (void)arg;

    if (CASE("S124-GHD-01.dxgi_enum_warp")) {
        typedef HRESULT (WINAPI *fn_cf1)(const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ea1)(void *, UINT, void **);
        typedef BOOL (STDMETHODCALLTYPE *fn_iscur)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ewa)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gd1)(void *, S124_DXGI_ADAPTER_DESC1 *);
        fn_cf1 cf1 = hdxgi ? (fn_cf1)GET(hdxgi, "CreateDXGIFactory1") : NULL;
        void *f1 = NULL, *f4 = NULL, *a0 = NULL, *a99 = NULL, *aw = NULL;
        HRESULT hra0 = E_FAIL, hra99 = E_FAIL, hran = E_FAIL, hrw = E_FAIL;
        BOOL cur = 0;
        int vid_ms = 0, is_sw = 0;

        if (cf1 && SUCCEEDED(cf1(&S124_IID_IDXGIFactory1, &f1)) && f1) {
            hra0 = ((fn_ea1)vtbl_of(f1)[12])(f1, 0, &a0);
            hra99 = ((fn_ea1)vtbl_of(f1)[12])(f1, 99, &a99);
            hran = ((fn_ea1)vtbl_of(f1)[12])(f1, 0, NULL);
            cur = ((fn_iscur)vtbl_of(f1)[13])(f1);
            if (SUCCEEDED(com_qi(f1, &S124_IID_IDXGIFactory4, &f4)) && f4) {
                hrw = ((fn_ewa)vtbl_of(f4)[27])(f4, &S124_IID_IDXGIAdapter1, &aw);
                if (SUCCEEDED(hrw) && aw) {
                    S124_DXGI_ADAPTER_DESC1 d;
                    memset(&d, 0, sizeof d);
                    if (SUCCEEDED(((fn_gd1)vtbl_of(aw)[10])(aw, &d))) {
                        vid_ms = (d.VendorId == 0x1414u);
                        is_sw = ((d.Flags & 2u) != 0);
                    }
                    com_rel(aw);
                }
                com_rel(f4);
            }
            com_rel(a0); com_rel(a99); com_rel(f1);
        }
        g_ret = 1; g_err = 0;
        ROW("a0=%08lX a99=%08lX an=%08lX cur=%d warp=%08lX/%d/%d",
            (unsigned long)hra0, (unsigned long)hra99, (unsigned long)hran, cur ? 1 : 0,
            (unsigned long)hrw, vid_ms, is_sw);
    }

    if (CASE("S124-GHD-02.dxgi_tearing_mwa")) {
        typedef HRESULT (WINAPI *fn_cf2)(UINT, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cfs)(void *, UINT, void *, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_mwa)(void *, HWND, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gwa)(void *, HWND *);
        fn_cf2 cf2 = hdxgi ? (fn_cf2)GET(hdxgi, "CreateDXGIFactory2") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL);
        void *f5 = NULL;
        BOOL tear = -1;
        HWND got = NULL;
        HRESULT hrt = E_FAIL, hrts = E_FAIL, hrtb = E_FAIL, hrtn = E_FAIL;
        HRESULT hrm1 = E_FAIL, hrg = E_FAIL, hrmn = E_FAIL, hrmf = E_FAIL;

        if (cf2 && hw && SUCCEEDED(cf2(0, &S124_IID_IDXGIFactory5, &f5)) && f5) {
            hrt  = ((fn_cfs)vtbl_of(f5)[28])(f5, 0, &tear, 4);
            hrts = ((fn_cfs)vtbl_of(f5)[28])(f5, 0, &tear, 2);
            hrtb = ((fn_cfs)vtbl_of(f5)[28])(f5, 99, &tear, 4);
            g_exc = 0; TRY { hrtn = ((fn_cfs)vtbl_of(f5)[28])(f5, 0, NULL, 4); } CATCH;
            if (g_exc) { hrtn = (HRESULT)g_exc; g_exc = 0; }
            hrm1 = ((fn_mwa)vtbl_of(f5)[8])(f5, hw, 3);
            hrg  = ((fn_gwa)vtbl_of(f5)[9])(f5, &got);
            hrmn = ((fn_mwa)vtbl_of(f5)[8])(f5, NULL, 0);
            hrmf = ((fn_mwa)vtbl_of(f5)[8])(f5, hw, 0x80000000u);
            com_rel(f5);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("tear=%08lX/%d ts=%08lX tb=%08lX tn=%08lX mwa=%08lX/%08lX/%d mn=%08lX mf=%08lX",
            (unsigned long)hrt, tear ? 1 : 0, (unsigned long)hrts, (unsigned long)hrtb,
            (unsigned long)hrtn, (unsigned long)hrm1, (unsigned long)hrg, got == hw,
            (unsigned long)hrmn, (unsigned long)hrmf);
    }

    if (CASE("S124-GHD-03.d3d11_create_matrix")) {
        typedef UINT (STDMETHODCALLTYPE *fn_gcf)(void *);
        UINT fl_asc[2] = { 0x9100u, 0xB000u }, fl_desc[2] = { 0xB000u, 0x9100u };
        UINT o1 = 0, o2 = 0, onull = 0, cf = 0;
        void *d1 = NULL, *d2 = NULL, *dn = NULL, *dt = NULL, *dst = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, hnull = E_FAIL, hn1 = E_FAIL, hz0 = E_FAIL, hsdk = E_FAIL, hst = E_FAIL;

        if (d11c) {
            h1 = d11c(NULL, 5, NULL, 0, fl_asc, 2, 7, &d1, &o1, NULL);
            h2 = d11c(NULL, 5, NULL, 0, fl_desc, 2, 7, &d2, &o2, NULL);
            hnull = d11c(NULL, 4 /* NULL */, NULL, 0, NULL, 0, 7, &dn, &onull, NULL);
            hn1 = d11c(NULL, 5, NULL, 0, NULL, 1, 7, &dt, NULL, NULL);
            hz0 = d11c(NULL, 5, NULL, 0, fl_asc, 0, 7, &dt, NULL, NULL);
            hsdk = d11c(NULL, 5, NULL, 0, NULL, 0, 0, &dt, NULL, NULL);
            hst = d11c(NULL, 5, NULL, 1 /* SINGLETHREADED */, NULL, 0, 7, &dst, NULL, NULL);
            if (SUCCEEDED(hst) && dst) cf = ((fn_gcf)vtbl_of(dst)[38])(dst);
            com_rel(d1); com_rel(d2); com_rel(dn); com_rel(dt); com_rel(dst);
        }
        g_ret = 1; g_err = 0;
        ROW("asc=%08lX/%X desc=%08lX/%X null=%08lX/%X n1=%08lX z0=%08lX sdk=%08lX st=%08lX/%u",
            (unsigned long)h1, o1, (unsigned long)h2, o2, (unsigned long)hnull, onull,
            (unsigned long)hn1, (unsigned long)hz0, (unsigned long)hsdk, (unsigned long)hst, cf);
    }

    if (CASE("S124-GHD-04.d3d11_format_support")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cfs)(void *, UINT, UINT *);
        void *dev = NULL;
        HRESULT hrgba = E_FAIL, hbc7 = E_FAIL, hd24 = E_FAIL, hunk = E_FAIL, hbad = E_FAIL, hnul = E_FAIL;
        UINT srgba = 0, sbc7 = 0, sd24 = 0, sunk = 0xAA, sbad = 0xAA;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_cfs cfs = (fn_cfs)vtbl_of(dev)[29];
            hrgba = cfs(dev, 28, &srgba);
            hbc7  = cfs(dev, 98, &sbc7);
            hd24  = cfs(dev, 45, &sd24);
            hunk  = cfs(dev, 0, &sunk);
            hbad  = cfs(dev, 0xFFFFu, &sbad);
            hnul  = cfs(dev, 28, NULL);
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("rgba=%08lX/%d bc7=%08lX/%d/%d d24=%08lX/%d unk=%08lX/%u bad=%08lX/%u null=%08lX",
            (unsigned long)hrgba, (srgba & 0x6020u) == 0x6020u,
            (unsigned long)hbc7, (sbc7 & 0x2020u) == 0x2020u, !(sbc7 & 0x4000u),
            (unsigned long)hd24, (sd24 & 0x10020u) == 0x10020u,
            (unsigned long)hunk, sunk, (unsigned long)hbad, sbad, (unsigned long)hnul);
    }

    if (CASE("S124-GHD-05.d3d11_msaa_features")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_msaa)(void *, UINT, UINT, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_fs)(void *, UINT, void *, UINT);
        void *dev = NULL;
        HRESULT h1 = E_FAIL, h4 = E_FAIL, h0 = E_FAIL, hu = E_FAIL, hn = E_FAIL;
        HRESULT hth = E_FAIL, hths = E_FAIL, hthn = E_FAIL, hbf = E_FAIL, hopt = E_FAIL;
        UINT q1 = 0, q4 = 0, q0 = 99, qu = 99;
        BOOL th[2] = { 0, 0 }, opt[14] = { 0 };

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_msaa msaa = (fn_msaa)vtbl_of(dev)[30];
            fn_fs fs = (fn_fs)vtbl_of(dev)[33];
            h1 = msaa(dev, 28, 1, &q1);
            h4 = msaa(dev, 28, 4, &q4);
            h0 = msaa(dev, 28, 0, &q0);
            hu = msaa(dev, 0, 1, &qu);
            g_exc = 0; TRY { hn = msaa(dev, 28, 1, NULL); } CATCH;
            if (g_exc) { hn = (HRESULT)g_exc; g_exc = 0; }
            hth  = fs(dev, 0, th, sizeof th);
            hths = fs(dev, 0, th, 4);
            g_exc = 0; TRY { hthn = fs(dev, 0, NULL, sizeof th); } CATCH;
            if (g_exc) { hthn = (HRESULT)g_exc; g_exc = 0; }
            hbf  = fs(dev, 999, th, sizeof th);
            hopt = fs(dev, 5 /* D3D11_FEATURE_D3D11_OPTIONS */, opt, sizeof opt);
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("ms=%08lX/%d,%08lX/%d,%08lX/%u,%08lX/%u,%08lX fs=%08lX/%08lX/%08lX/%08lX/%08lX",
            (unsigned long)h1, q1 > 0, (unsigned long)h4, q4 > 0, (unsigned long)h0, q0,
            (unsigned long)hu, qu, (unsigned long)hn,
            (unsigned long)hth, (unsigned long)hths, (unsigned long)hthn, (unsigned long)hbf, (unsigned long)hopt);
    }

    if (CASE("S124-GHD-06.d3d11_create_buffer")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, const S124_D3D11_BUF_DESC *, const void *, void **);
        void *dev = NULL, *b = NULL;
        HRESULT hnd = E_FAIL, hw0 = E_FAIL, hcb20 = E_FAIL, hcb16 = E_FAIL;
        HRESULT himm = E_FAIL, hstgb = E_FAIL, hdyn0 = E_FAIL, hpr = E_FAIL;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_cb cb = (fn_cb)vtbl_of(dev)[3];
            S124_D3D11_BUF_DESC d;
            hnd = cb(dev, NULL, NULL, &b); com_rel(b); b = NULL;

            memset(&d, 0, sizeof d); d.ByteWidth = 0; d.Usage = 0; d.BindFlags = 1;
            hw0 = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.ByteWidth = 20; d.BindFlags = 4 /* CB */;
            hcb20 = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.ByteWidth = 16;
            hcb16 = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.Usage = 1 /* IMMUTABLE */; d.BindFlags = 1;
            himm = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.Usage = 3 /* STAGING */; d.BindFlags = 1; d.CPUAccessFlags = 0x20000u;
            hstgb = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.Usage = 2 /* DYNAMIC */; d.BindFlags = 1; d.CPUAccessFlags = 0;
            hdyn0 = cb(dev, &d, NULL, &b); com_rel(b); b = NULL;

            d.Usage = 0; d.BindFlags = 1; d.CPUAccessFlags = 0;
            hpr = cb(dev, &d, NULL, NULL);
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("nd=%08lX w0=%08lX cb=%08lX/%08lX imm=%08lX stgb=%08lX dyn0=%08lX probe=%08lX",
            (unsigned long)hnd, (unsigned long)hw0, (unsigned long)hcb20, (unsigned long)hcb16,
            (unsigned long)himm, (unsigned long)hstgb, (unsigned long)hdyn0, (unsigned long)hpr);
    }

    if (CASE("S124-GHD-07.d3d11_create_tex2d")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_ct2)(void *, const S124_D3D11_TEX2D_DESC *, const void *, void **);
        typedef void (STDMETHODCALLTYPE *fn_gd)(void *, S124_D3D11_TEX2D_DESC *);
        void *dev = NULL, *t = NULL;
        HRESULT hnd = E_FAIL, hok = E_FAIL, hpr = E_FAIL, hw0 = E_FAIL, ha0 = E_FAIL, hs0 = E_FAIL, hbc5 = E_FAIL, hstgb = E_FAIL;
        UINT mips = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_ct2 ct2 = (fn_ct2)vtbl_of(dev)[5];
            S124_D3D11_TEX2D_DESC d, outd;
            hnd = ct2(dev, NULL, NULL, &t); com_rel(t); t = NULL;

            memset(&d, 0, sizeof d);
            d.Width = 16; d.Height = 16; d.MipLevels = 0; d.ArraySize = 1; d.Format = 28;
            d.SampleCount = 1; d.Usage = 0; d.BindFlags = 8 /* SRV */;
            hok = ct2(dev, &d, NULL, &t);
            if (SUCCEEDED(hok) && t) {
                memset(&outd, 0, sizeof outd);
                ((fn_gd)vtbl_of(t)[10])(t, &outd);
                mips = outd.MipLevels;
                com_rel(t); t = NULL;
            }
            hpr = ct2(dev, &d, NULL, NULL);

            d.MipLevels = 1;
            d.Width = 0; hw0 = ct2(dev, &d, NULL, &t); com_rel(t); t = NULL; d.Width = 16;
            d.ArraySize = 0; ha0 = ct2(dev, &d, NULL, &t); com_rel(t); t = NULL; d.ArraySize = 1;
            d.SampleCount = 0; hs0 = ct2(dev, &d, NULL, &t); com_rel(t); t = NULL; d.SampleCount = 1;

            d.Width = 5; d.Height = 5; d.Format = 98 /* BC7 */;
            hbc5 = ct2(dev, &d, NULL, &t); com_rel(t); t = NULL;

            d.Width = 4; d.Height = 4; d.Format = 28; d.Usage = 3; d.BindFlags = 8; d.CPUAccessFlags = 0x20000u;
            hstgb = ct2(dev, &d, NULL, &t); com_rel(t); t = NULL;
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("nd=%08lX ok=%08lX/%u probe=%08lX w0=%08lX a0=%08lX s0=%08lX bc5=%08lX stgb=%08lX",
            (unsigned long)hnd, (unsigned long)hok, mips, (unsigned long)hpr,
            (unsigned long)hw0, (unsigned long)ha0, (unsigned long)hs0, (unsigned long)hbc5, (unsigned long)hstgb);
    }

    if (CASE("S124-GHD-08.d3d11_map_unmap")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, const S124_D3D11_BUF_DESC *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_map)(void *, void *, UINT, UINT, UINT, S124_D3D11_MAPPED *);
        typedef void (STDMETHODCALLTYPE *fn_unmap)(void *, void *, UINT);
        void *dev = NULL, *ctx = NULL, *bdef = NULL, *bstg = NULL, *bdyn = NULL;
        HRESULT hdef = E_FAIL, hsdisc = E_FAIL, hsrw = E_FAIL, hsdbl = E_FAIL, hdrd = E_FAIL, hdwd = E_FAIL, hnullms = E_FAIL;
        int eq = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, &ctx)) && dev && ctx) {
            fn_cb cb = (fn_cb)vtbl_of(dev)[3];
            fn_map mp = (fn_map)vtbl_of(ctx)[14];
            fn_unmap ump = (fn_unmap)vtbl_of(ctx)[15];
            S124_D3D11_BUF_DESC d;
            S124_D3D11_MAPPED ms, ms2;

            memset(&d, 0, sizeof d); d.ByteWidth = 64; d.Usage = 0; d.BindFlags = 1;
            cb(dev, &d, NULL, &bdef);
            d.Usage = 3; d.BindFlags = 0; d.CPUAccessFlags = 0x30000u;
            cb(dev, &d, NULL, &bstg);
            d.Usage = 2; d.BindFlags = 1; d.CPUAccessFlags = 0x10000u;
            cb(dev, &d, NULL, &bdyn);

            if (bdef) hdef = mp(ctx, bdef, 0, 2 /* WRITE */, 0, &ms);
            if (bstg) {
                hsdisc = mp(ctx, bstg, 0, 4 /* WRITE_DISCARD */, 0, &ms);
                hsrw = mp(ctx, bstg, 0, 3 /* READ_WRITE */, 0, &ms);
                if (SUCCEEDED(hsrw)) {
                    DWORD v = 0xA55A1234u;
                    memcpy(ms.pData, &v, 4);
                    hsdbl = mp(ctx, bstg, 0, 1 /* READ */, 0, &ms2);
                    if (SUCCEEDED(hsdbl)) ump(ctx, bstg, 0);
                    ump(ctx, bstg, 0);
                    if (SUCCEEDED(mp(ctx, bstg, 0, 1, 0, &ms))) {
                        DWORD got = 0;
                        memcpy(&got, ms.pData, 4);
                        eq = (got == 0xA55A1234u);
                        ump(ctx, bstg, 0);
                    }
                }
                hnullms = mp(ctx, bstg, 0, 1, 0, NULL);
            }
            if (bdyn) {
                hdrd = mp(ctx, bdyn, 0, 1, 0, &ms);
                hdwd = mp(ctx, bdyn, 0, 4, 0, &ms);
                if (SUCCEEDED(hdwd)) ump(ctx, bdyn, 0);
            }
            com_rel(bdef); com_rel(bstg); com_rel(bdyn); com_rel(ctx); com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("def=%08lX stg=%08lX/%08lX/%08lX/%d dyn=%08lX/%08lX nullms=%08lX",
            (unsigned long)hdef, (unsigned long)hsdisc, (unsigned long)hsrw, (unsigned long)hsdbl, eq,
            (unsigned long)hdrd, (unsigned long)hdwd, (unsigned long)hnullms);
    }
}

/* =====================================================================
 * GROUP 9: ghd_d3d11b_d3d9 (S124-GHD-09..16)
 * ===================================================================== */
static void grp_ghd_d3d11b_d3d9(int arg)
{
    HMODULE hd11 = LoadLibraryW(L"d3d11.dll");
    HMODULE hd9 = LoadLibraryW(L"d3d9.dll");
    fn_d3d11_create d11c = hd11 ? (fn_d3d11_create)GET(hd11, "D3D11CreateDevice") : NULL;
    (void)arg;

    if (CASE("S124-GHD-09.d3d11_state_dedup")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_mk)(void *, const void *, void **);
        void *dev = NULL, *o1 = NULL, *o2 = NULL;
        HRESULT hb = E_FAIL, hr = E_FAIL, hd = E_FAIL, hs = E_FAIL;
        HRESULT hbp = E_FAIL, hrp = E_FAIL, hdp = E_FAIL, hsp = E_FAIL;
        int db = 0, dr = 0, dd = 0, ds = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_mk mk_b = (fn_mk)vtbl_of(dev)[20];
            fn_mk mk_d = (fn_mk)vtbl_of(dev)[21];
            fn_mk mk_r = (fn_mk)vtbl_of(dev)[22];
            fn_mk mk_s = (fn_mk)vtbl_of(dev)[23];

            hb = mk_b(dev, NULL, &o1); com_rel(o1); o1 = NULL;
            hr = mk_r(dev, NULL, &o1); com_rel(o1); o1 = NULL;
            hd = mk_d(dev, NULL, &o1); com_rel(o1); o1 = NULL;
            hs = mk_s(dev, NULL, &o1); com_rel(o1); o1 = NULL;

            S124_D3D11_BLEND_DESC bd; memset(&bd, 0, sizeof bd);
            bd.RenderTarget[0].SrcBlend = 2; bd.RenderTarget[0].DestBlend = 1; bd.RenderTarget[0].BlendOp = 1;
            bd.RenderTarget[0].SrcBlendAlpha = 2; bd.RenderTarget[0].DestBlendAlpha = 1; bd.RenderTarget[0].BlendOpAlpha = 1;
            bd.RenderTarget[0].RenderTargetWriteMask = 0xF;
            hbp = mk_b(dev, &bd, NULL);
            if (SUCCEEDED(mk_b(dev, &bd, &o1)) && SUCCEEDED(mk_b(dev, &bd, &o2))) db = (o1 == o2);
            com_rel(o1); com_rel(o2); o1 = o2 = NULL;

            S124_D3D11_RAST_DESC rd; memset(&rd, 0, sizeof rd);
            rd.FillMode = 3; rd.CullMode = 3; rd.DepthClipEnable = TRUE;
            hrp = mk_r(dev, &rd, NULL);
            if (SUCCEEDED(mk_r(dev, &rd, &o1)) && SUCCEEDED(mk_r(dev, &rd, &o2))) dr = (o1 == o2);
            com_rel(o1); com_rel(o2); o1 = o2 = NULL;

            S124_D3D11_DS_DESC ddsc; memset(&ddsc, 0, sizeof ddsc);
            ddsc.DepthEnable = TRUE; ddsc.DepthWriteMask = 1; ddsc.DepthFunc = 2;
            ddsc.StencilReadMask = 0xFF; ddsc.StencilWriteMask = 0xFF;
            ddsc.FrontFace.StencilFailOp = ddsc.FrontFace.StencilDepthFailOp = ddsc.FrontFace.StencilPassOp = 1;
            ddsc.FrontFace.StencilFunc = 8;
            ddsc.BackFace = ddsc.FrontFace;
            hdp = mk_d(dev, &ddsc, NULL);
            if (SUCCEEDED(mk_d(dev, &ddsc, &o1)) && SUCCEEDED(mk_d(dev, &ddsc, &o2))) dd = (o1 == o2);
            com_rel(o1); com_rel(o2); o1 = o2 = NULL;

            S124_D3D11_SAMP_DESC sd; memset(&sd, 0, sizeof sd);
            sd.Filter = 0x15; sd.AddressU = sd.AddressV = sd.AddressW = 3; sd.MaxAnisotropy = 1;
            sd.ComparisonFunc = 1; sd.MinLOD = -3.402823466e+38f; sd.MaxLOD = 3.402823466e+38f;
            hsp = mk_s(dev, &sd, NULL);
            if (SUCCEEDED(mk_s(dev, &sd, &o1)) && SUCCEEDED(mk_s(dev, &sd, &o2))) ds = (o1 == o2);
            com_rel(o1); com_rel(o2);
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("null=%08lX/%08lX/%08lX/%08lX probe=%08lX/%08lX/%08lX/%08lX dedup=%d/%d/%d/%d",
            (unsigned long)hb, (unsigned long)hr, (unsigned long)hd, (unsigned long)hs,
            (unsigned long)hbp, (unsigned long)hrp, (unsigned long)hdp, (unsigned long)hsp,
            db, dr, dd, ds);
    }

    if (CASE("S124-GHD-10.d3d11_deferred_context")) {
        typedef void (STDMETHODCALLTYPE *fn_gic)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cdc)(void *, UINT, void **);
        typedef UINT (STDMETHODCALLTYPE *fn_gt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_fcl)(void *, BOOL, void **);
        typedef void (STDMETHODCALLTYPE *fn_ecl)(void *, void *, BOOL);
        void *dev = NULL, *imm = NULL, *imm2 = NULL, *def = NULL, *cl = NULL, *cl2 = NULL, *dbad = NULL;
        void *dst = NULL, *defst = NULL;
        int same = 0;
        UINT timm = 99, tdef = 99;
        HRESULT hrdc = E_FAIL, hrfin = E_FAIL, hrcf = E_FAIL, hrimmfin = E_FAIL, hrstdc = E_FAIL;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, &imm)) && dev && imm) {
            ((fn_gic)vtbl_of(dev)[40])(dev, &imm2);
            same = (imm == imm2);
            timm = ((fn_gt)vtbl_of(imm)[112])(imm);
            hrdc = ((fn_cdc)vtbl_of(dev)[27])(dev, 0, &def);
            if (SUCCEEDED(hrdc) && def) {
                tdef = ((fn_gt)vtbl_of(def)[112])(def);
                hrfin = ((fn_fcl)vtbl_of(def)[114])(def, FALSE, &cl);
                if (SUCCEEDED(hrfin) && cl) ((fn_ecl)vtbl_of(imm)[58])(imm, cl, FALSE);
            }
            hrcf = ((fn_cdc)vtbl_of(dev)[27])(dev, 1, &dbad);
            hrimmfin = ((fn_fcl)vtbl_of(imm)[114])(imm, FALSE, &cl2);
            com_rel(cl); com_rel(cl2); com_rel(def); com_rel(dbad); com_rel(imm2); com_rel(imm); com_rel(dev);
        }
        if (d11c && SUCCEEDED(make_warp_dev(d11c, 1 /* SINGLETHREADED */, &dst, NULL)) && dst) {
            hrstdc = ((fn_cdc)vtbl_of(dst)[27])(dst, 0, &defst);
            com_rel(defst); com_rel(dst);
        }
        g_ret = 1; g_err = 0;
        ROW("imm=%d/%u dc=%08lX/%u/%08lX cf=%08lX immfin=%08lX stdc=%08lX",
            same, timm, (unsigned long)hrdc, tdef, (unsigned long)hrfin,
            (unsigned long)hrcf, (unsigned long)hrimmfin, (unsigned long)hrstdc);
    }

    if (CASE("S124-GHD-11.d3d11_dxgi_latency_priority")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_setu)(void *, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_getu)(void *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_seti)(void *, INT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_geti)(void *, INT *);
        void *dev = NULL, *dev1 = NULL, *dx1 = NULL;
        HRESULT hd1 = E_FAIL, hx1 = E_FAIL, hs2 = E_FAIL, hg = E_FAIL, hs0 = E_FAIL, hs17 = E_FAIL;
        HRESULT hgp = E_FAIL, hsp8 = E_FAIL, hgpn = E_FAIL;
        UINT lat = 99;
        INT pri = 99;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            hd1 = com_qi(dev, &S124_IID_ID3D11Device1, &dev1);
            hx1 = com_qi(dev, &S124_IID_IDXGIDevice1, &dx1);
            if (SUCCEEDED(hx1) && dx1) {
                hs2  = ((fn_setu)vtbl_of(dx1)[12])(dx1, 2);
                hg   = ((fn_getu)vtbl_of(dx1)[13])(dx1, &lat);
                hs0  = ((fn_setu)vtbl_of(dx1)[12])(dx1, 0);
                hs17 = ((fn_setu)vtbl_of(dx1)[12])(dx1, 17);
                hgp  = ((fn_geti)vtbl_of(dx1)[11])(dx1, &pri);
                hsp8 = ((fn_seti)vtbl_of(dx1)[10])(dx1, 8);
                g_exc = 0; TRY { hgpn = ((fn_geti)vtbl_of(dx1)[11])(dx1, NULL); } CATCH;
                if (g_exc) { hgpn = (HRESULT)g_exc; g_exc = 0; }
            }
            com_rel(dev1); com_rel(dx1); com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("d1=%08lX x1=%08lX lat=%08lX/%08lX/%u/%08lX/%08lX pri=%08lX/%d/%08lX/%08lX",
            (unsigned long)hd1, (unsigned long)hx1, (unsigned long)hs2, (unsigned long)hg, lat,
            (unsigned long)hs0, (unsigned long)hs17, (unsigned long)hgp, pri,
            (unsigned long)hsp8, (unsigned long)hgpn);
    }

    if (CASE("S124-GHD-12.d3d11_copy_roundtrip")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, const S124_D3D11_BUF_DESC *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ct2)(void *, const S124_D3D11_TEX2D_DESC *, const void *, void **);
        typedef void (STDMETHODCALLTYPE *fn_usr)(void *, void *, UINT, const S124_D3D11_BOX *, const void *, UINT, UINT);
        typedef void (STDMETHODCALLTYPE *fn_cr)(void *, void *, void *);
        typedef void (STDMETHODCALLTYPE *fn_csr)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const S124_D3D11_BOX *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_map)(void *, void *, UINT, UINT, UINT, S124_D3D11_MAPPED *);
        typedef void (STDMETHODCALLTYPE *fn_unmap)(void *, void *, UINT);
        void *dev = NULL, *ctx = NULL, *bdef = NULL, *bstg = NULL, *tdef = NULL, *tstg = NULL;
        int buf_ok = 0, tex_ok = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, &ctx)) && dev && ctx) {
            fn_cb cb = (fn_cb)vtbl_of(dev)[3];
            fn_ct2 ct2 = (fn_ct2)vtbl_of(dev)[5];
            fn_usr usr = (fn_usr)vtbl_of(ctx)[48];
            fn_cr cr = (fn_cr)vtbl_of(ctx)[47];
            fn_csr csr = (fn_csr)vtbl_of(ctx)[46];
            fn_map mp = (fn_map)vtbl_of(ctx)[14];
            fn_unmap ump = (fn_unmap)vtbl_of(ctx)[15];
            S124_D3D11_BUF_DESC bd;
            S124_D3D11_TEX2D_DESC td;
            S124_D3D11_MAPPED ms;
            uint32_t src[16], i;

            for (i = 0; i < 16; i++) src[i] = 0x1000u + i;
            memset(&bd, 0, sizeof bd); bd.ByteWidth = 64; bd.Usage = 0; bd.BindFlags = 1;
            cb(dev, &bd, NULL, &bdef);
            bd.Usage = 3; bd.BindFlags = 0; bd.CPUAccessFlags = 0x20000u;
            cb(dev, &bd, NULL, &bstg);
            if (bdef && bstg) {
                usr(ctx, bdef, 0, NULL, src, 0, 0);
                cr(ctx, bstg, bdef);
                if (SUCCEEDED(mp(ctx, bstg, 0, 1, 0, &ms))) {
                    buf_ok = (memcmp(ms.pData, src, 64) == 0);
                    ump(ctx, bstg, 0);
                }
            }

            memset(&td, 0, sizeof td);
            td.Width = 4; td.Height = 4; td.MipLevels = 1; td.ArraySize = 1; td.Format = 28;
            td.SampleCount = 1; td.Usage = 0; td.BindFlags = 8;
            ct2(dev, &td, NULL, &tdef);
            td.Usage = 3; td.BindFlags = 0; td.CPUAccessFlags = 0x20000u;
            ct2(dev, &td, NULL, &tstg);
            if (tdef && tstg) {
                S124_D3D11_BOX box = { 1, 1, 0, 3, 3, 1 };
                usr(ctx, tdef, 0, NULL, src, 16, 64);
                csr(ctx, tstg, 0, 1, 1, 0, tdef, 0, &box);
                if (SUCCEEDED(mp(ctx, tstg, 0, 1, 0, &ms))) {
                    const BYTE *base = (const BYTE *)ms.pData;
                    uint32_t p11 = 0, p22 = 0;
                    memcpy(&p11, base + ms.RowPitch * 1 + 4, 4);
                    memcpy(&p22, base + ms.RowPitch * 2 + 8, 4);
                    tex_ok = (p11 == src[5] && p22 == src[10]);
                    ump(ctx, tstg, 0);
                }
            }
            com_rel(bdef); com_rel(bstg); com_rel(tdef); com_rel(tstg); com_rel(ctx); com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("buf=%d tex=%d", buf_ok, tex_ok);
    }

    if (CASE("S124-GHD-13.d3d11_views")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_ct2)(void *, const S124_D3D11_TEX2D_DESC *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_mkview)(void *, void *, const void *, void **);
        typedef void (STDMETHODCALLTYPE *fn_gsd)(void *, S124_D3D11_SRV_DESC *);
        void *dev = NULL, *tsrv = NULL, *srv = NULL, *rtv = NULL, *uav = NULL;
        HRESULT hrn = E_FAIL, hsrv = E_FAIL, hpr = E_FAIL, hrtv = E_FAIL, huav = E_FAIL;
        int fmt_ok = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            S124_D3D11_TEX2D_DESC td;
            fn_mkview mk_srv = (fn_mkview)vtbl_of(dev)[7];
            fn_mkview mk_uav = (fn_mkview)vtbl_of(dev)[8];
            fn_mkview mk_rtv = (fn_mkview)vtbl_of(dev)[9];
            memset(&td, 0, sizeof td);
            td.Width = 4; td.Height = 4; td.MipLevels = 1; td.ArraySize = 1; td.Format = 28;
            td.SampleCount = 1; td.Usage = 0; td.BindFlags = 8;
            ((fn_ct2)vtbl_of(dev)[5])(dev, &td, NULL, &tsrv);
            hrn = mk_srv(dev, NULL, NULL, &srv); com_rel(srv); srv = NULL;
            if (tsrv) {
                hsrv = mk_srv(dev, tsrv, NULL, &srv);
                if (SUCCEEDED(hsrv) && srv) {
                    S124_D3D11_SRV_DESC sd; memset(&sd, 0, sizeof sd);
                    ((fn_gsd)vtbl_of(srv)[8])(srv, &sd);
                    fmt_ok = (sd.Format == 28 && sd.ViewDimension == 4);
                    com_rel(srv);
                }
                hpr = mk_srv(dev, tsrv, NULL, NULL);
                hrtv = mk_rtv(dev, tsrv, NULL, &rtv); com_rel(rtv);
                huav = mk_uav(dev, tsrv, NULL, &uav); com_rel(uav);
                com_rel(tsrv);
            }
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("rn=%08lX srv=%08lX/%d probe=%08lX rtvb=%08lX uavb=%08lX",
            (unsigned long)hrn, (unsigned long)hsrv, fmt_ok, (unsigned long)hpr,
            (unsigned long)hrtv, (unsigned long)huav);
    }

    if (CASE("S124-GHD-14.d3d11_private_data")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_gpd)(void *, const GUID *, UINT *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_spd)(void *, const GUID *, UINT, const void *);
        void *dev = NULL;
        HRESULT hmiss = E_FAIL, hset = E_FAIL, hq = E_FAIL, hsm = E_FAIL, hok = E_FAIL, hdel = E_FAIL, haft = E_FAIL;
        UINT sz = 0, sz4 = 4, sz16 = 16;
        char buf[32] = { 0 };
        int eq = 0;

        if (d11c && SUCCEEDED(make_warp_dev(d11c, 0, &dev, NULL)) && dev) {
            fn_gpd gpd = (fn_gpd)vtbl_of(dev)[34];
            fn_spd spd = (fn_spd)vtbl_of(dev)[35];
            sz = 16; hmiss = gpd(dev, &S124_PRIV_GUID, &sz, buf);
            hset = spd(dev, &S124_PRIV_GUID, 8, "s124_tag");
            sz = 0; hq = gpd(dev, &S124_PRIV_GUID, &sz, NULL);
            sz4 = 4; hsm = gpd(dev, &S124_PRIV_GUID, &sz4, buf);
            sz16 = 16; hok = gpd(dev, &S124_PRIV_GUID, &sz16, buf);
            eq = (SUCCEEDED(hok) && sz16 == 8 && memcmp(buf, "s124_tag", 8) == 0);
            hdel = spd(dev, &S124_PRIV_GUID, 0, NULL);
            { UINT sza = 16; haft = gpd(dev, &S124_PRIV_GUID, &sza, buf); }
            com_rel(dev);
        }
        g_ret = 1; g_err = 0;
        ROW("miss=%08lX set=%08lX q=%08lX/%u sm=%08lX/%u ok=%08lX/%u/%d del=%08lX/%08lX",
            (unsigned long)hmiss, (unsigned long)hset, (unsigned long)hq, sz,
            (unsigned long)hsm, sz4, (unsigned long)hok, sz16, eq,
            (unsigned long)hdel, (unsigned long)haft);
    }

    if (CASE("S124-GHD-15.d3d9_nullref_vb_surf")) {
        typedef void *(WINAPI *fn_c9)(UINT);
        typedef HRESULT (WINAPI *fn_c9ex)(UINT, void **);
        typedef UINT (STDMETHODCALLTYPE *fn_gac)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cdev)(void *, UINT, UINT, HWND, DWORD, S124_D3D9_PP *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cvb)(void *, UINT, DWORD, DWORD, UINT, void **, HANDLE *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cops)(void *, UINT, UINT, UINT, UINT, void **, HANDLE *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_lock)(void *, UINT, UINT, void **, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_unlock)(void *);
        fn_c9 c9 = hd9 ? (fn_c9)GET(hd9, "Direct3DCreate9") : NULL;
        fn_c9ex c9ex = hd9 ? (fn_c9ex)GET(hd9, "Direct3DCreate9Ex") : NULL;
        void *p0 = NULL, *p9 = NULL, *p9ex = NULL, *dev = NULL, *vb = NULL, *surf = NULL;
        HRESULT hexn = E_FAIL, hex = E_FAIL, hdev = E_FAIL, hvb = E_FAIL, hsurf = E_FAIL;
        UINT ac = 0;
        int vbok = 0;
        HWND hw = make_hidden_wnd(NULL, NULL);

        if (c9 && c9ex) {
            p0 = c9(0);
            p9 = c9(32);
            hexn = c9ex(32, NULL);
            hex = c9ex(32, &p9ex);
            if (p9) {
                ac = ((fn_gac)vtbl_of(p9)[4])(p9);
                if (hw) {
                    S124_D3D9_PP pp;
                    memset(&pp, 0, sizeof pp);
                    pp.BackBufferWidth = 16; pp.BackBufferHeight = 16;
                    pp.BackBufferFormat = 0; pp.SwapEffect = 1;
                    pp.hDeviceWindow = hw; pp.Windowed = TRUE;
                    hdev = ((fn_cdev)vtbl_of(p9)[16])(p9, 0, 4 /* NULLREF */, hw, 0x20 /* SWVP */, &pp, &dev);
                    if (SUCCEEDED(hdev) && dev) {
                        hvb = ((fn_cvb)vtbl_of(dev)[26])(dev, 64, 0, 0, 2 /* SYSTEMMEM */, &vb, NULL);
                        if (SUCCEEDED(hvb) && vb) {
                            void *ptr = NULL;
                            if (SUCCEEDED(((fn_lock)vtbl_of(vb)[11])(vb, 0, 64, &ptr, 0)) && ptr) {
                                memset(ptr, 0x5A, 64);
                                ((fn_unlock)vtbl_of(vb)[12])(vb);
                                if (SUCCEEDED(((fn_lock)vtbl_of(vb)[11])(vb, 0, 64, &ptr, 0)) && ptr) {
                                    vbok = (((const BYTE *)ptr)[0] == 0x5A && ((const BYTE *)ptr)[63] == 0x5A);
                                    ((fn_unlock)vtbl_of(vb)[12])(vb);
                                }
                            }
                            com_rel(vb);
                        }
                        hsurf = ((fn_cops)vtbl_of(dev)[36])(dev, 4, 4, 21 /* A8R8G8B8 */, 2 /* SYSTEMMEM */, &surf, NULL);
                        com_rel(surf);
                        com_rel(dev);
                    }
                }
            }
            com_rel(p0); com_rel(p9); com_rel(p9ex);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("c0=%d c9=%d exn=%08lX ex=%08lX ac=%d dev=%08lX vb=%08lX/%d surf=%08lX",
            p0 == NULL, p9 != NULL, (unsigned long)hexn, (unsigned long)hex, ac > 0,
            (unsigned long)hdev, (unsigned long)hvb, vbok, (unsigned long)hsurf);
    }

    if (CASE("S124-GHD-16.d3d9_caps_rs")) {
        typedef void *(WINAPI *fn_c9)(UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gdc)(void *, UINT, UINT, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cdf)(void *, UINT, UINT, UINT, DWORD, UINT, UINT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cdev)(void *, UINT, UINT, HWND, DWORD, S124_D3D9_PP *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctex)(void *, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_srs)(void *, UINT, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_grs)(void *, UINT, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_tcl)(void *);
        fn_c9 c9 = hd9 ? (fn_c9)GET(hd9, "Direct3DCreate9") : NULL;
        void *p9 = NULL, *dev = NULL, *tex = NULL;
        BYTE caps[512];
        HRESULT hcapn = E_FAIL, hcap = E_FAIL, hbadf = E_FAIL, ht0 = E_FAIL;
        HRESULT hsr = E_FAIL, hgr = E_FAIL, htcl = E_FAIL;
        DWORD v = 99;
        HWND hw = make_hidden_wnd(NULL, NULL);

        if (c9 && (p9 = c9(32)) != NULL) {
            hcapn = ((fn_gdc)vtbl_of(p9)[14])(p9, 0, 4, NULL);
            hcap  = ((fn_gdc)vtbl_of(p9)[14])(p9, 0, 4, caps);
            hbadf = ((fn_cdf)vtbl_of(p9)[10])(p9, 0, 4, 22, 0, 3, 0xDEADu);
            if (hw) {
                S124_D3D9_PP pp;
                memset(&pp, 0, sizeof pp);
                pp.BackBufferWidth = 16; pp.BackBufferHeight = 16;
                pp.SwapEffect = 1; pp.hDeviceWindow = hw; pp.Windowed = TRUE;
                if (SUCCEEDED(((fn_cdev)vtbl_of(p9)[16])(p9, 0, 4, hw, 0x20, &pp, &dev)) && dev) {
                    ht0 = ((fn_ctex)vtbl_of(dev)[23])(dev, 0, 0, 1, 0, 21, 2, &tex, NULL);
                    com_rel(tex);
                    hsr = ((fn_srs)vtbl_of(dev)[57])(dev, 27, TRUE);
                    hgr = ((fn_grs)vtbl_of(dev)[58])(dev, 27, &v);
                    htcl = ((fn_tcl)vtbl_of(dev)[3])(dev);
                    com_rel(dev);
                }
            }
            com_rel(p9);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("capn=%08lX cap=%08lX badf=%08lX t0=%08lX rs=%08lX/%08lX/%lu tcl=%08lX",
            (unsigned long)hcapn, (unsigned long)hcap, (unsigned long)hbadf, (unsigned long)ht0,
            (unsigned long)hsr, (unsigned long)hgr, v, (unsigned long)htcl);
    }
}

/* =====================================================================
 * GROUP 10: ghd_hid_raw (S124-GHD-17..28) — HidP & RawInput
 * ===================================================================== */
typedef USHORT S124_USAGE;

typedef struct {
    USHORT usage_page; UCHAR report_id; UCHAR start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG bit_field;
    USHORT end_byte, link_collection;
    S124_USAGE link_usage_page, link_usage;
    ULONG flags;
    ULONG unknown_tokens[8];
    S124_USAGE usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG logical_min, logical_max;
    LONG physical_min, physical_max;
    LONG units, units_exp;
} S124_PP_VCAPS;
_Static_assert(sizeof(S124_PP_VCAPS) == 0x68, "S124_PP_VCAPS size");

typedef struct {
    S124_USAGE usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG collection_type;
} S124_PP_COLL;
_Static_assert(sizeof(S124_PP_COLL) == 16, "S124_PP_COLL size");

typedef struct {
    char magic[8];
    S124_USAGE usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
} S124_PP_HDR;
_Static_assert(sizeof(S124_PP_HDR) == 0x2C, "S124_PP_HDR size");

typedef struct {
    S124_PP_HDR hdr;
    S124_PP_VCAPS caps[4];
    S124_PP_COLL nodes[1];
} S124_PP_GAMEPAD;

typedef struct {
    S124_PP_HDR hdr;
    S124_PP_VCAPS caps[1];
    S124_PP_COLL nodes[1];
} S124_PP_KBD;

#pragma pack(push, 4)
typedef struct {
    S124_USAGE Usage, UsagePage;
    USHORT InputReportByteLength, OutputReportByteLength, FeatureReportByteLength, Reserved[17];
    USHORT NumberLinkCollectionNodes;
    USHORT NumberInputButtonCaps, NumberInputValueCaps, NumberInputDataIndices;
    USHORT NumberOutputButtonCaps, NumberOutputValueCaps, NumberOutputDataIndices;
    USHORT NumberFeatureButtonCaps, NumberFeatureValueCaps, NumberFeatureDataIndices;
} S124_HIDP_CAPS;

typedef struct {
    S124_USAGE UsageMin, UsageMax;
    USHORT StringMin, StringMax, DesignatorMin, DesignatorMax, DataIndexMin, DataIndexMax;
} S124_HIDP_RANGE;

typedef struct {
    S124_USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    S124_USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute;
    USHORT ReportCount, Reserved2;
    ULONG Reserved[9];
    S124_HIDP_RANGE Range;
} S124_HIDP_BCAPS;

typedef struct {
    S124_USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    S124_USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute, HasNull;
    UCHAR Reserved;
    USHORT BitSize, ReportCount, Reserved2[5];
    ULONG UnitsExp, Units;
    LONG LogicalMin, LogicalMax, PhysicalMin, PhysicalMax;
    S124_HIDP_RANGE Range;
} S124_HIDP_VCAPS;

typedef struct {
    S124_USAGE LinkUsage, LinkUsagePage;
    USHORT Parent, NumberOfChildren, NextSibling, FirstChild;
    ULONG CollectionType : 8, IsAlias : 1, Reserved : 23;
    void *UserContext;
} S124_HIDP_LCN;

typedef struct { USHORT DataIndex, Reserved; ULONG RawValue; } S124_HIDP_DATA;
typedef struct { S124_USAGE Usage, UsagePage; } S124_UAP;
#pragma pack(pop)
_Static_assert(sizeof(S124_HIDP_CAPS) == 64 && sizeof(S124_HIDP_BCAPS) == 72 && sizeof(S124_HIDP_VCAPS) == 72, "HIDP struct sizes");

static void build_pp_fixtures(S124_PP_GAMEPAD *gp, S124_PP_KBD *kb)
{
    memset(gp, 0, sizeof *gp);
    memcpy(gp->hdr.magic, "HidP KDR", 8);
    gp->hdr.usage = 0x05; gp->hdr.usage_page = 0x01;
    gp->hdr.r[0].start = 0; gp->hdr.r[0].count = 3; gp->hdr.r[0].end = 3; gp->hdr.r[0].byte_length = 8;
    gp->hdr.r[1].start = 3; gp->hdr.r[1].count = 1; gp->hdr.r[1].end = 4; gp->hdr.r[1].byte_length = 4;
    gp->hdr.r[2].start = 4; gp->hdr.r[2].count = 0; gp->hdr.r[2].end = 4; gp->hdr.r[2].byte_length = 0;
    gp->hdr.caps_size = (USHORT)(4 * sizeof(S124_PP_VCAPS));
    gp->hdr.number_link_collection_nodes = 1;

    /* 0: 8 variable buttons 1..8 at byte 1 bit 0 */
    gp->caps[0].usage_page = 0x09; gp->caps[0].report_id = 1; gp->caps[0].start_bit = 0;
    gp->caps[0].bit_size = 1; gp->caps[0].report_count = 8; gp->caps[0].start_byte = 1;
    gp->caps[0].total_bits = 8; gp->caps[0].bit_field = 0x02; gp->caps[0].end_byte = 2;
    gp->caps[0].link_collection = 0; gp->caps[0].link_usage_page = 0x01; gp->caps[0].link_usage = 0x05;
    gp->caps[0].flags = 0x1C /* BUTTON|ABSOLUTE|RANGE */;
    gp->caps[0].usage_min = 1; gp->caps[0].usage_max = 8;
    gp->caps[0].data_index_min = 0; gp->caps[0].data_index_max = 7;

    /* 1: signed 16-bit X axis at byte 2 */
    gp->caps[1].usage_page = 0x01; gp->caps[1].report_id = 1; gp->caps[1].start_bit = 0;
    gp->caps[1].bit_size = 16; gp->caps[1].report_count = 1; gp->caps[1].start_byte = 2;
    gp->caps[1].total_bits = 16; gp->caps[1].bit_field = 0x02; gp->caps[1].end_byte = 4;
    gp->caps[1].link_collection = 0; gp->caps[1].link_usage_page = 0x01; gp->caps[1].link_usage = 0x05;
    gp->caps[1].flags = 0x08 /* ABSOLUTE */;
    gp->caps[1].usage_min = 0x30; gp->caps[1].usage_max = 0x30;
    gp->caps[1].data_index_min = 8; gp->caps[1].data_index_max = 8;
    gp->caps[1].logical_min = -32768; gp->caps[1].logical_max = 32767;
    gp->caps[1].physical_min = -1000; gp->caps[1].physical_max = 1000;

    /* 2: 4-bit Hat Switch with HasNull at byte 4 */
    gp->caps[2].usage_page = 0x01; gp->caps[2].report_id = 1; gp->caps[2].start_bit = 0;
    gp->caps[2].bit_size = 4; gp->caps[2].report_count = 1; gp->caps[2].start_byte = 4;
    gp->caps[2].total_bits = 4; gp->caps[2].bit_field = 0x42 /* NullState|Abs|Var|Data */; gp->caps[2].end_byte = 5;
    gp->caps[2].link_collection = 0; gp->caps[2].link_usage_page = 0x01; gp->caps[2].link_usage = 0x05;
    gp->caps[2].flags = 0x08 /* ABSOLUTE */;
    gp->caps[2].usage_min = 0x39; gp->caps[2].usage_max = 0x39;
    gp->caps[2].data_index_min = 9; gp->caps[2].data_index_max = 9;
    gp->caps[2].null_value = 1;
    gp->caps[2].logical_min = 1; gp->caps[2].logical_max = 8;
    gp->caps[2].physical_min = 0; gp->caps[2].physical_max = 315;

    /* 3: Output LED button at byte 1 */
    gp->caps[3].usage_page = 0x08; gp->caps[3].report_id = 1; gp->caps[3].start_bit = 0;
    gp->caps[3].bit_size = 1; gp->caps[3].report_count = 1; gp->caps[3].start_byte = 1;
    gp->caps[3].total_bits = 1; gp->caps[3].bit_field = 0x02; gp->caps[3].end_byte = 2;
    gp->caps[3].link_collection = 0; gp->caps[3].link_usage_page = 0x01; gp->caps[3].link_usage = 0x05;
    gp->caps[3].flags = 0x0C /* BUTTON|ABSOLUTE */;
    gp->caps[3].usage_min = 1; gp->caps[3].usage_max = 1;
    gp->caps[3].data_index_min = 0; gp->caps[3].data_index_max = 0;

    gp->nodes[0].usage = 0x05; gp->nodes[0].usage_page = 0x01; gp->nodes[0].collection_type = 1;

    memset(kb, 0, sizeof *kb);
    memcpy(kb->hdr.magic, "HidP KDR", 8);
    kb->hdr.usage = 0x06; kb->hdr.usage_page = 0x01;
    kb->hdr.r[0].start = 0; kb->hdr.r[0].count = 1; kb->hdr.r[0].end = 1; kb->hdr.r[0].byte_length = 8;
    kb->hdr.r[1].start = 1; kb->hdr.r[1].count = 0; kb->hdr.r[1].end = 1; kb->hdr.r[1].byte_length = 0;
    kb->hdr.r[2].start = 1; kb->hdr.r[2].count = 0; kb->hdr.r[2].end = 1; kb->hdr.r[2].byte_length = 0;
    kb->hdr.caps_size = (USHORT)sizeof(S124_PP_VCAPS);
    kb->hdr.number_link_collection_nodes = 1;

    kb->caps[0].usage_page = 0x07; kb->caps[0].report_id = 0; kb->caps[0].start_bit = 0;
    kb->caps[0].bit_size = 8; kb->caps[0].report_count = 6; kb->caps[0].start_byte = 2;
    kb->caps[0].total_bits = 48; kb->caps[0].bit_field = 0x00 /* Array */; kb->caps[0].end_byte = 8;
    kb->caps[0].link_collection = 0; kb->caps[0].link_usage_page = 0x01; kb->caps[0].link_usage = 0x06;
    kb->caps[0].flags = 0x1C /* BUTTON|ABSOLUTE|RANGE */;
    kb->caps[0].usage_min = 0; kb->caps[0].usage_max = 0x65;
    kb->caps[0].null_value = 0; kb->caps[0].logical_min = 0x65;
    kb->caps[0].data_index_min = 0; kb->caps[0].data_index_max = 101;

    kb->nodes[0].usage = 0x06; kb->nodes[0].usage_page = 0x01; kb->nodes[0].collection_type = 1;
}

typedef struct { BYTE buf[32]; int n; } ScanBuf;
static BOOLEAN WINAPI s124_scan_cb(void *ctx, BYTE *sc, ULONG len)
{
    ScanBuf *sb = (ScanBuf *)ctx;
    ULONG i;
    for (i = 0; i < len && sb->n < 32; i++) sb->buf[sb->n++] = sc[i];
    return TRUE;
}

static void grp_ghd_hid_raw(int arg)
{
    HMODULE hhid = LoadLibraryW(L"hid.dll");
    S124_PP_GAMEPAD gp;
    S124_PP_KBD kb;
    (void)arg;
    build_pp_fixtures(&gp, &kb);

    if (CASE("S124-GHD-17.hidp_invalid_pp")) {
        typedef NTS (WINAPI *fn_gc)(void *, S124_HIDP_CAPS *);
        typedef NTS (WINAPI *fn_gv)(ULONG *);
        fn_gc gc = hhid ? (fn_gc)GET(hhid, "HidP_GetCaps") : NULL;
        fn_gv gv = hhid ? (fn_gv)GET(hhid, "HidP_GetVersionInternal") : NULL;
        S124_HIDP_CAPS caps;
        NTS snul = -1, smag = -1, scsz = -1, snn = -1, sv = -1;
        ULONG ver = 0;

        if (gc) {
            char bad[128] = "BAD_MAG!";
            S124_PP_GAMEPAD corrupt = gp;
            corrupt.hdr.caps_size = 0x10;
            snul = gc(NULL, &caps);
            smag = gc(bad, &caps);
            scsz = gc(&corrupt, &caps);
            g_exc = 0;
            TRY { snn = gc(NULL, NULL); } CATCH;
            if (g_exc) { snn = (NTS)g_exc; g_exc = 0; }
        }
        if (gv) sv = gv(&ver);
        g_ret = 1; g_err = 0;
        ROW("null=%08lX mag=%08lX csz=%08lX nn=%08lX ver=%08lX/%lu",
            (unsigned long)snul, (unsigned long)smag, (unsigned long)scsz, (unsigned long)snn,
            (unsigned long)sv, ver);
    }

    if (CASE("S124-GHD-18.hidp_caps_lcn_bv")) {
        typedef NTS (WINAPI *fn_gc)(void *, S124_HIDP_CAPS *);
        typedef NTS (WINAPI *fn_lcn)(S124_HIDP_LCN *, ULONG *, void *);
        typedef NTS (WINAPI *fn_bc)(int, S124_HIDP_BCAPS *, USHORT *, void *);
        typedef NTS (WINAPI *fn_vc)(int, S124_HIDP_VCAPS *, USHORT *, void *);
        fn_gc gc = hhid ? (fn_gc)GET(hhid, "HidP_GetCaps") : NULL;
        fn_lcn glcn = hhid ? (fn_lcn)GET(hhid, "HidP_GetLinkCollectionNodes") : NULL;
        fn_bc gbc = hhid ? (fn_bc)GET(hhid, "HidP_GetButtonCaps") : NULL;
        fn_vc gvc = hhid ? (fn_vc)GET(hhid, "HidP_GetValueCaps") : NULL;
        S124_HIDP_CAPS c; S124_HIDP_LCN nodes[2]; S124_HIDP_BCAPS bc[2]; S124_HIDP_VCAPS vc[4];
        NTS sc = -1, sl0 = -1, sl1 = -1, sb = -1, sv1 = -1, sv2 = -1;
        ULONG nl0 = 0, nl1 = 1;
        USHORT nb = 1, nv1 = 1, nv2 = 4;

        memset(&c, 0, sizeof c); memset(bc, 0, sizeof bc); memset(vc, 0, sizeof vc);
        if (gc && glcn && gbc && gvc) {
            sc = gc(&gp, &c);
            sl0 = glcn(nodes, &nl0, &gp);
            sl1 = glcn(nodes, &nl1, &gp);
            sb = gbc(0, bc, &nb, &gp);
            sv1 = gvc(0, vc, &nv1, &gp);
            sv2 = gvc(0, vc, &nv2, &gp);
        }
        g_ret = 1; g_err = 0;
        ROW("caps=%08lX/%u/%u/%u/%u/%u/%u/%u lcn=%08lX/%lu,%08lX/%lu bc=%08lX/%u/%u/%u/%u vc1=%08lX/%u vc2=%08lX/%u",
            (unsigned long)sc, c.UsagePage, c.Usage, c.InputReportByteLength,
            c.NumberInputButtonCaps, c.NumberInputValueCaps, c.NumberInputDataIndices, c.NumberLinkCollectionNodes,
            (unsigned long)sl0, nl0, (unsigned long)sl1, nl1,
            (unsigned long)sb, bc[0].IsRange, bc[0].Range.UsageMin, bc[0].Range.UsageMax, bc[0].ReportCount,
            (unsigned long)sv1, nv1, (unsigned long)sv2, nv2);
    }

    if (CASE("S124-GHD-19.hidp_specific_caps")) {
        typedef NTS (WINAPI *fn_sbc)(int, S124_USAGE, USHORT, S124_USAGE, S124_HIDP_BCAPS *, USHORT *, void *);
        typedef NTS (WINAPI *fn_svc)(int, S124_USAGE, USHORT, S124_USAGE, S124_HIDP_VCAPS *, USHORT *, void *);
        fn_sbc sbc = hhid ? (fn_sbc)GET(hhid, "HidP_GetSpecificButtonCaps") : NULL;
        fn_svc svc = hhid ? (fn_svc)GET(hhid, "HidP_GetSpecificValueCaps") : NULL;
        S124_HIDP_BCAPS bc[4]; S124_HIDP_VCAPS vc[4];
        USHORT n1 = 4, n2 = 4, n3 = 4, n4 = 4, n5 = 4;
        NTS sbok = -1, sbmiss = -1, svhat = -1, sbadt = -1, sfeat = -1;

        if (sbc && svc) {
            sbok   = sbc(0, 0x09, 0, 3, bc, &n1, &gp);
            sbmiss = sbc(0, 0xFF, 0, 0, bc, &n2, &gp);
            svhat  = svc(0, 0x01, 0, 0x39, vc, &n3, &gp);
            sbadt  = sbc(3, 0, 0, 0, bc, &n4, &gp);
            sfeat  = svc(2, 0, 0, 0, vc, &n5, &gp);
        }
        g_ret = 1; g_err = 0;
        ROW("bok=%08lX/%u bmiss=%08lX/%u vhat=%08lX/%u badt=%08lX feat=%08lX",
            (unsigned long)sbok, n1, (unsigned long)sbmiss, n2, (unsigned long)svhat, n3,
            (unsigned long)sbadt, (unsigned long)sfeat);
    }

    if (CASE("S124-GHD-20.hidp_max_lengths")) {
        typedef ULONG (WINAPI *fn_mul)(int, S124_USAGE, void *);
        typedef ULONG (WINAPI *fn_mdl)(int, void *);
        fn_mul mul = hhid ? (fn_mul)GET(hhid, "HidP_MaxUsageListLength") : NULL;
        fn_mdl mdl = hhid ? (fn_mdl)GET(hhid, "HidP_MaxDataListLength") : NULL;
        ULONG ma = 0, mb = 0, mn = 0, mo = 0, mbt = 0, mnul = 0, mdgp = 0, mka = 0, mdka = 0;

        if (mul && mdl) {
            ma = mul(0, 0, &gp); mb = mul(0, 0x09, &gp); mn = mul(0, 0xFF, &gp);
            mo = mul(1, 0, &gp); mbt = mul(3, 0, &gp); mnul = mul(0, 0, NULL);
            mdgp = mdl(0, &gp);
            mka = mul(0, 0x07, &kb); mdka = mdl(0, &kb);
        }
        g_ret = 1; g_err = 0;
        ROW("gp=%lu/%lu/%lu/%lu/%lu/%lu/%lu kbd=%lu/%lu", ma, mb, mn, mo, mbt, mnul, mdgp, mka, mdka);
    }

    if (CASE("S124-GHD-21.hidp_usages_rep_id")) {
        typedef NTS (WINAPI *fn_su)(int, S124_USAGE, USHORT, S124_USAGE *, ULONG *, void *, char *, ULONG);
        typedef NTS (WINAPI *fn_gex)(int, USHORT, S124_UAP *, ULONG *, void *, char *, ULONG);
        fn_su setu = hhid ? (fn_su)GET(hhid, "HidP_SetUsages") : NULL;
        fn_su getu = hhid ? (fn_su)GET(hhid, "HidP_GetUsages") : NULL;
        fn_su unsu = hhid ? (fn_su)GET(hhid, "HidP_UnsetUsages") : NULL;
        fn_gex gex = hhid ? (fn_gex)GET(hhid, "HidP_GetUsagesEx") : NULL;
        char rpt[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        S124_USAGE inu[3] = { 1, 3, 5 }, outu[8] = { 0 };
        S124_UAP uap[8];
        ULONG ns = 3, ng1 = 1, ng8 = 8, nex = 8, n1 = 1;
        NTS sset = -1, sg1 = -1, sg8 = -1, sex = -1, sid2 = -1, sid0 = -1, sun1 = -1, sun2 = -1;
        int eq = 0;

        if (setu && getu && unsu && gex) {
            sset = setu(0, 0x09, 0, inu, &ns, &gp, rpt, 8);
            sg1 = getu(0, 0x09, 0, outu, &ng1, &gp, rpt, 8);
            sg8 = getu(0, 0x09, 0, outu, &ng8, &gp, rpt, 8);
            eq = (sg8 == 0x00110000 && ng8 == 3 && outu[0] == 1 && outu[1] == 3 && outu[2] == 5);
            sex = gex(0, 0, uap, &nex, &gp, rpt, 8);

            rpt[0] = 2; ng8 = 8; sid2 = getu(0, 0x09, 0, outu, &ng8, &gp, rpt, 8);
            rpt[0] = 0; ng8 = 8; sid0 = getu(0, 0x09, 0, outu, &ng8, &gp, rpt, 8);
            rpt[0] = 1;

            {
                S124_USAGE u3 = 3, u7 = 7;
                n1 = 1; sun1 = unsu(0, 0x09, 0, &u3, &n1, &gp, rpt, 8);
                n1 = 1; sun2 = unsu(0, 0x09, 0, &u7, &n1, &gp, rpt, 8);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("set=%08lX/%lu g1=%08lX/%lu g8=%08lX/%lu/%d ex=%08lX/%lu id2=%08lX id0=%08lX un=%08lX/%08lX",
            (unsigned long)sset, ns, (unsigned long)sg1, ng1, (unsigned long)sg8, ng8, eq,
            (unsigned long)sex, nex, (unsigned long)sid2, (unsigned long)sid0,
            (unsigned long)sun1, (unsigned long)sun2);
    }

    if (CASE("S124-GHD-22.hidp_scaled_hat_null")) {
        typedef NTS (WINAPI *fn_sv)(int, S124_USAGE, USHORT, S124_USAGE, ULONG, void *, char *, ULONG);
        typedef NTS (WINAPI *fn_gv)(int, S124_USAGE, USHORT, S124_USAGE, ULONG *, void *, char *, ULONG);
        typedef NTS (WINAPI *fn_gsv)(int, S124_USAGE, USHORT, S124_USAGE, LONG *, void *, char *, ULONG);
        fn_sv sv = hhid ? (fn_sv)GET(hhid, "HidP_SetUsageValue") : NULL;
        fn_gv gv = hhid ? (fn_gv)GET(hhid, "HidP_GetUsageValue") : NULL;
        fn_gsv gsv = hhid ? (fn_gsv)GET(hhid, "HidP_GetScaledUsageValue") : NULL;
        char rpt[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        ULONG raw = 0; LONG scaled = 0, vh3 = -99, vh0 = -99, vh15 = -99;
        NTS sr = -1, ss = -1, sh3 = -1, sh0 = -1, sh15 = -1, sblen = -1, sbt0 = -1;

        if (sv && gv && gsv) {
            sv(0, 0x01, 0, 0x30, 0xFF00u, &gp, rpt, 8);
            sr = gv(0, 0x01, 0, 0x30, &raw, &gp, rpt, 8);
            ss = gsv(0, 0x01, 0, 0x30, &scaled, &gp, rpt, 8);

            sv(0, 0x01, 0, 0x39, 3, &gp, rpt, 8);
            sh3 = gsv(0, 0x01, 0, 0x39, &vh3, &gp, rpt, 8);

            rpt[4] = 0;
            sh0 = gsv(0, 0x01, 0, 0x39, &vh0, &gp, rpt, 8);

            rpt[4] = 15;
            sh15 = gsv(0, 0x01, 0, 0x39, &vh15, &gp, rpt, 8);

            sblen = gsv(0, 0x01, 0, 0x30, &scaled, &gp, rpt, 4);
            sbt0  = gsv(3, 0x01, 0, 0x30, &scaled, &gp, rpt, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("axis=%08lX/%lX,%08lX/%ld hat3=%08lX/%ld hat0=%08lX/%ld hat15=%08lX blen=%08lX bt0=%08lX",
            (unsigned long)sr, raw, (unsigned long)ss, scaled,
            (unsigned long)sh3, vh3, (unsigned long)sh0, vh0, (unsigned long)sh15,
            (unsigned long)sblen, (unsigned long)sbt0);
    }

    if (CASE("S124-GHD-23.hidp_init_set_get_data")) {
        typedef NTS (WINAPI *fn_ir)(int, UCHAR, void *, char *, ULONG);
        typedef NTS (WINAPI *fn_sd)(int, S124_HIDP_DATA *, ULONG *, void *, char *, ULONG);
        fn_ir ir = hhid ? (fn_ir)GET(hhid, "HidP_InitializeReportForID") : NULL;
        fn_sd sd = hhid ? (fn_sd)GET(hhid, "HidP_SetData") : NULL;
        fn_sd gd = hhid ? (fn_sd)GET(hhid, "HidP_GetData") : NULL;
        char rpt[8];
        S124_HIDP_DATA d[2] = { { 2, 0, 1 }, { 8, 0, 0x1234 } }, out[16];
        ULONG n0 = 0, n2 = 2, ng1 = 1, ng16 = 16, i;
        NTS sinit = -1, snoid = -1, ssd0 = -1, ssd = -1, sgd1 = -1, sgd = -1;
        int zok = 0, match = 0;

        if (ir && sd && gd) {
            memset(rpt, 0xAA, sizeof rpt);
            sinit = ir(0, 1, &gp, rpt, 8);
            zok = (rpt[0] == 1 && rpt[1] == 0 && rpt[7] == 0);
            snoid = ir(0, 9, &gp, rpt, 8);
            ssd0 = sd(0, d, &n0, &gp, rpt, 8);
            ssd = sd(0, d, &n2, &gp, rpt, 8);
            sgd1 = gd(0, out, &ng1, &gp, rpt, 8);
            sgd = gd(0, out, &ng16, &gp, rpt, 8);
            if (sgd == 0x00110000) {
                int f2 = 0, f8 = 0;
                for (i = 0; i < ng16; i++) {
                    if (out[i].DataIndex == 2 && out[i].RawValue == 1) f2 = 1;
                    if (out[i].DataIndex == 8 && out[i].RawValue == 0x1234) f8 = 1;
                }
                match = (f2 && f8);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("init=%08lX/%d noid=%08lX sd0=%08lX sd=%08lX/%lu gd1=%08lX/%lu gd=%08lX/%lu/%d",
            (unsigned long)sinit, zok, (unsigned long)snoid, (unsigned long)ssd0,
            (unsigned long)ssd, n2, (unsigned long)sgd1, ng1, (unsigned long)sgd, ng16, match);
    }

    if (CASE("S124-GHD-24.hidp_usage_list_diff")) {
        typedef NTS (WINAPI *fn_uld)(S124_USAGE *, S124_USAGE *, S124_USAGE *, S124_USAGE *, ULONG);
        fn_uld uld = hhid ? (fn_uld)GET(hhid, "HidP_UsageListDifference") : NULL;
        S124_USAGE p1[4] = { 1,2,3,0 }, c1[4] = { 2,4,0,0 }, brk[4], mk[4];
        S124_USAGE p2[4] = { 1,0,9,0 }, c2[4] = { 2,0,8,0 };
        S124_USAGE b1[4] = { 0 }, m1[4] = { 0 }, b2[4] = { 0 }, m2[4] = { 0 };
        NTS s1 = -1, s2 = -1, s0 = -1;

        if (uld) {
            memset(brk, 0xFF, sizeof brk); memset(mk, 0xFF, sizeof mk);
            s1 = uld(p1, c1, brk, mk, 4);
            memcpy(b1, brk, sizeof b1); memcpy(m1, mk, sizeof m1);
            memset(brk, 0xFF, sizeof brk); memset(mk, 0xFF, sizeof mk);
            s2 = uld(p2, c2, brk, mk, 4);
            memcpy(b2, brk, sizeof b2); memcpy(m2, mk, sizeof m2);
            s0 = uld(NULL, NULL, NULL, NULL, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("d1=%08lX/%u,%u,%u/%u,%u d2=%08lX/%u,%u/%u,%u z0=%08lX",
            (unsigned long)s1, b1[0], b1[1], b1[2], m1[0], m1[1],
            (unsigned long)s2, b2[0], b2[1], m2[0], m2[1], (unsigned long)s0);
    }

    if (CASE("S124-GHD-25.hidp_i8042_scancodes")) {
        typedef NTS (WINAPI *fn_tr)(S124_USAGE *, ULONG, int, ULONG *, BOOLEAN (WINAPI *)(void *, BYTE *, ULONG), void *);
        fn_tr tr = hhid ? (fn_tr)GET(hhid, "HidP_TranslateUsagesToI8042ScanCodes") : NULL;
        ScanBuf sb;
        ULONG mods = 0;
        NTS smk = -1, sbr = -1, ssh = -1, sp = -1, sunk = -1;
        unsigned b0 = 0, b1 = 0, bsh = 0;
        int np = 0, pok = 0;
        static const BYTE exp_p[6] = { 0xE1,0x1D,0x45,0xE1,0x9D,0xC5 };

        if (tr) {
            S124_USAGE ua = 0x04, ush = 0xE1, up = 0x48, ubad = 0xFF;
            memset(&sb, 0, sizeof sb); smk = tr(&ua, 1, 1, &mods, s124_scan_cb, &sb); if (sb.n) b0 = sb.buf[0];
            memset(&sb, 0, sizeof sb); sbr = tr(&ua, 1, 0, &mods, s124_scan_cb, &sb); if (sb.n) b1 = sb.buf[0];
            memset(&sb, 0, sizeof sb); mods = 0; ssh = tr(&ush, 1, 1, &mods, s124_scan_cb, &sb); if (sb.n) bsh = sb.buf[0];
            memset(&sb, 0, sizeof sb); mods = 0; sp = tr(&up, 1, 1, &mods, s124_scan_cb, &sb);
            np = sb.n; pok = (np == 6 && memcmp(sb.buf, exp_p, 6) == 0);
            memset(&sb, 0, sizeof sb); sunk = tr(&ubad, 1, 1, &mods, s124_scan_cb, &sb);
        }
        g_ret = 1; g_err = 0;
        ROW("a=%08lX/%02X,%08lX/%02X sh=%08lX/%lu/%02X pause=%08lX/%d/%d unk=%08lX",
            (unsigned long)smk, b0, (unsigned long)sbr, b1,
            (unsigned long)ssh, mods, bsh, (unsigned long)sp, np, pok, (unsigned long)sunk);
    }

    if (CASE("S124-GHD-26.rawinput_device_list")) {
        UINT rnn, rsz, rboth, rq, rsm = 0, rfull = 0, n = 0, n0 = 0;
        DWORD enn, esz, eboth, esm = S124_SENTINEL;
        char snn[16], ssz[16], sboth[16], ssm[16];
        int sm_eq = 0, full_eq = 0;

        SetLastError(S124_SENTINEL); rnn = GetRawInputDeviceList(NULL, NULL, sizeof(RAWINPUTDEVICELIST)); enn = GetLastError();
        SetLastError(S124_SENTINEL); rsz = GetRawInputDeviceList(NULL, &n, 4); esz = GetLastError();
        SetLastError(S124_SENTINEL); rboth = GetRawInputDeviceList(NULL, NULL, 4); eboth = GetLastError();
        n = 0; rq = GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
        if (rq == 0 && n > 0) {
            RAWINPUTDEVICELIST one;
            RAWINPUTDEVICELIST *arr = (RAWINPUTDEVICELIST *)calloc(n, sizeof(RAWINPUTDEVICELIST));
            n0 = 0; SetLastError(S124_SENTINEL);
            rsm = GetRawInputDeviceList(&one, &n0, sizeof one); esm = GetLastError();
            sm_eq = (n0 == n);
            if (arr) {
                UINT nf = n;
                rfull = GetRawInputDeviceList(arr, &nf, sizeof(RAWINPUTDEVICELIST));
                full_eq = (rfull == n);
                free(arr);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("nn=%d/%s sz=%d/%s both=%d/%s q=%u/%d sm=%d/%s/%d full=%d",
            (int)rnn, fmt_err(enn, snn), (int)rsz, fmt_err(esz, ssz), (int)rboth, fmt_err(eboth, sboth),
            rq, n > 0, (int)rsm, fmt_err(esm, ssm), sm_eq, full_eq);
    }

    if (CASE("S124-GHD-27.rawinput_device_info")) {
        HANDLE hdev = NULL;
        UINT n = 0;
        if (GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)) == 0 && n > 0) {
            RAWINPUTDEVICELIST *arr = (RAWINPUTDEVICELIST *)calloc(n, sizeof(RAWINPUTDEVICELIST));
            if (arr && GetRawInputDeviceList(arr, &n, sizeof(RAWINPUTDEVICELIST)) != (UINT)-1 && n > 0)
                hdev = arr[0].hDevice;
            free(arr);
        }
        UINT sz = 0, rbh, rns = (UINT)-1, rbc = (UINT)-1, rdn0 = (UINT)-1, rdnsm = (UINT)-1, rdnf = (UINT)-1;
        UINT rdi0 = (UINT)-1, rdi4 = (UINT)-1, rdiok = (UINT)-1;
        DWORD ebh, ens = S124_SENTINEL, ebc = S124_SENTINEL, ednsm = S124_SENTINEL, edi0 = S124_SENTINEL, edi4 = S124_SENTINEL;
        int eq_sz = 0, eq_len = 0, cb_eq = 0;
        char sbh[16], sns[16], sbc[16], sdnsm[16], sdi0[16], sdi4[16];

        SetLastError(S124_SENTINEL); rbh = GetRawInputDeviceInfoW((HANDLE)(ULONG_PTR)0x12345, RIDI_DEVICENAME, NULL, &sz); ebh = GetLastError();
        if (hdev) {
            WCHAR wbuf[512];
            RID_DEVICE_INFO info;
            SetLastError(S124_SENTINEL); rns = GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, NULL, NULL); ens = GetLastError();
            sz = 0; SetLastError(S124_SENTINEL); rbc = GetRawInputDeviceInfoW(hdev, 0x9999u, NULL, &sz); ebc = GetLastError();
            sz = 0; rdn0 = GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, NULL, &sz);
            if (sz > 2 && sz < 512) {
                UINT sz2 = 2, szf = sz;
                SetLastError(S124_SENTINEL); rdnsm = GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, wbuf, &sz2); ednsm = GetLastError();
                rdnf = GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, wbuf, &szf);
                eq_sz = (rdnf == sz);
                eq_len = (rdnf == (UINT)wcslen(wbuf));
            }
            memset(&info, 0, sizeof info); info.cbSize = 0; sz = sizeof info;
            SetLastError(S124_SENTINEL); rdi0 = GetRawInputDeviceInfoW(hdev, RIDI_DEVICEINFO, &info, &sz); edi0 = GetLastError();
            memset(&info, 0, sizeof info); info.cbSize = 4; sz = sizeof info;
            SetLastError(S124_SENTINEL); rdi4 = GetRawInputDeviceInfoW(hdev, RIDI_DEVICEINFO, &info, &sz); edi4 = GetLastError();
            memset(&info, 0, sizeof info); info.cbSize = sizeof info; sz = sizeof info;
            rdiok = GetRawInputDeviceInfoW(hdev, RIDI_DEVICEINFO, &info, &sz);
            cb_eq = (rdiok == sizeof info && info.cbSize == sizeof info);
        }
        g_ret = 1; g_err = 0;
        ROW("bh=%d/%s ns=%d/%s bc=%d/%s dn=%d/%d/%s/%d/%d di0=%d/%s di4=%d/%s diok=%d/%d",
            (int)rbh, fmt_err(ebh, sbh), (int)rns, fmt_err(ens, sns), (int)rbc, fmt_err(ebc, sbc),
            (int)rdn0, (int)rdnsm, fmt_err(ednsm, sdnsm), eq_sz, eq_len,
            (int)rdi0, fmt_err(edi0, sdi0), (int)rdi4, fmt_err(edi4, sdi4), (int)rdiok, cb_eq);
    }

    if (CASE("S124-GHD-28.rawinput_data_buf_reg")) {
        UINT sz = 64, rd1, rd2, rb0, rbh, rbn, rgsz, rgnn, rgz, z = 0;
        DWORD ed1, ed2, ebh, ebn, egsz, egnn, egz;
        LRESULT lrok, lrbad;
        RAWINPUTDEVICE dummy;
        char sd1[16], sd2[16], sbh[16], sbn[16], sgsz[16], sgnn[16], sgz[16];

        memset(&dummy, 0, sizeof dummy);
        SetLastError(S124_SENTINEL); rd1 = GetRawInputData(NULL, RID_INPUT, NULL, &sz, 4); ed1 = GetLastError();
        SetLastError(S124_SENTINEL); rd2 = GetRawInputData((HRAWINPUT)(ULONG_PTR)0x12345, 0x9999u, NULL, &sz, sizeof(RAWINPUTHEADER)); ed2 = GetLastError();
        sz = 0; rb0 = GetRawInputBuffer(NULL, &sz, sizeof(RAWINPUTHEADER));
        SetLastError(S124_SENTINEL); rbh = GetRawInputBuffer(NULL, &sz, 4); ebh = GetLastError();
        SetLastError(S124_SENTINEL); rbn = GetRawInputBuffer(NULL, NULL, sizeof(RAWINPUTHEADER)); ebn = GetLastError();
        SetLastError(S124_SENTINEL); rgsz = GetRegisteredRawInputDevices(NULL, &sz, 4); egsz = GetLastError();
        SetLastError(S124_SENTINEL); rgnn = GetRegisteredRawInputDevices(NULL, NULL, sizeof(RAWINPUTDEVICE)); egnn = GetLastError();
        SetLastError(S124_SENTINEL); rgz = GetRegisteredRawInputDevices(&dummy, &z, sizeof dummy); egz = GetLastError();
        lrok = DefRawInputProc(NULL, 0, sizeof(RAWINPUTHEADER));
        lrbad = DefRawInputProc(NULL, 0, 4);
        g_ret = 1; g_err = 0;
        ROW("data=%d/%s,%d/%s buf=%u/%u,%d/%s,%d/%s reg=%d/%s,%d/%s,%d/%s def=%ld/%ld",
            (int)rd1, fmt_err(ed1, sd1), (int)rd2, fmt_err(ed2, sd2),
            rb0, sz, (int)rbh, fmt_err(ebh, sbh), (int)rbn, fmt_err(ebn, sbn),
            (int)rgsz, fmt_err(egsz, sgsz), (int)rgnn, fmt_err(egnn, sgnn), (int)rgz, fmt_err(egz, sgz),
            (long)lrok, (long)lrbad);
    }
}

/* =====================================================================
 * GROUP 11: ghd_odbc (S124-GHD-29..38)
 * ===================================================================== */
typedef short S124_SQLRET;
typedef short S124_SQLSMALL;
typedef unsigned short S124_SQLUSMALL;
typedef int S124_SQLINT;
typedef unsigned int S124_SQLUINT;
typedef intptr_t S124_SQLLEN;

typedef S124_SQLRET (WINAPI *fn_sql_alloc)(S124_SQLSMALL, void *, void **);
typedef S124_SQLRET (WINAPI *fn_sql_free)(S124_SQLSMALL, void *);
typedef S124_SQLRET (WINAPI *fn_sql_sea)(void *, S124_SQLINT, void *, S124_SQLINT);
typedef S124_SQLRET (WINAPI *fn_sql_gea)(void *, S124_SQLINT, void *, S124_SQLINT, S124_SQLINT *);
typedef S124_SQLRET (WINAPI *fn_sql_gdrw)(S124_SQLSMALL, void *, S124_SQLSMALL, WCHAR *, S124_SQLINT *, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *);

static void odbc_state(fn_sql_gdrw gdr, S124_SQLSMALL ht, void *h, char out[8])
{
    WCHAR st[8] = { 0 }, msg[64];
    S124_SQLINT ne = 0;
    S124_SQLSMALL tl = 0;
    S124_SQLRET r;
    strcpy(out, "-");
    if (gdr && h) {
        r = gdr(ht, h, 1, st, &ne, msg, 64, &tl);
        if ((r == 0 || r == 1) && st[0]) w_to_ascii(st, out, 8);
    }
}

static void grp_ghd_odbc(int arg)
{
    HMODULE hod = LoadLibraryW(L"odbc32.dll");
    HMODULE hcp = LoadLibraryW(L"odbccp32.dll");
    fn_sql_alloc s_alloc = hod ? (fn_sql_alloc)GET(hod, "SQLAllocHandle") : NULL;
    fn_sql_alloc s_astd  = hod ? (fn_sql_alloc)GET(hod, "SQLAllocHandleStd") : NULL;
    fn_sql_free  s_free  = hod ? (fn_sql_free)GET(hod, "SQLFreeHandle") : NULL;
    fn_sql_sea   s_sea   = hod ? (fn_sql_sea)GET(hod, "SQLSetEnvAttr") : NULL;
    fn_sql_gea   s_gea   = hod ? (fn_sql_gea)GET(hod, "SQLGetEnvAttr") : NULL;
    fn_sql_gdrw  s_gdrw  = hod ? (fn_sql_gdrw)GET(hod, "SQLGetDiagRecW") : NULL;
    (void)arg;

    if (CASE("S124-GHD-29.odbc_alloc_handle")) {
        void *h = NULL, *henv = NULL, *hdbc = (void *)(uintptr_t)0x1, *hstd = NULL, *hdbc2 = NULL;
        S124_SQLRET rin = -9, rno = -9, rt0 = -9, rte = -9, rdbc0 = -9, rstd = -9, rstdd = -9;
        char stte[8] = "-", stdbc[8] = "-";

        if (s_alloc && s_astd && s_free) {
            rin = s_alloc(1, (void *)(uintptr_t)0x1234, &h);
            rno = s_alloc(1, NULL, NULL);
            if (s_alloc(1, NULL, &henv) == 0 && henv) {
                rt0 = s_alloc(99, NULL, &h);
                rte = s_alloc(99, henv, &h);
                odbc_state(s_gdrw, 1, henv, stte);
                rdbc0 = s_alloc(2, henv, &hdbc);
                odbc_state(s_gdrw, 1, henv, stdbc);
                s_free(1, henv);
            }
            rstd = s_astd(1, NULL, &hstd);
            if (rstd == 0 && hstd) {
                rstdd = s_alloc(2, hstd, &hdbc2);
                if (hdbc2) s_free(2, hdbc2);
                s_free(1, hstd);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("in=%d no=%d t=%d/%d/%s dbc0=%d/%s/%d std=%d/%d",
            rin, rno, rt0, rte, stte, rdbc0, stdbc, hdbc == NULL, rstd, rstdd);
    }

    if (CASE("S124-GHD-30.odbc_env_attr")) {
        void *henv = NULL;
        S124_SQLRET rg0 = -9, rcp0 = -9, rbadv = -9, rv3 = -9, rg3 = -9, rv380 = -9, rnts0 = -9, rbada = -9, rgp = -9;
        S124_SQLUINT v0 = 99, v3 = 99, pool = 99;
        S124_SQLINT sl0 = -1, sl3 = -1, slp = -1;
        char sg0[8] = "-", scp0[8] = "-", sbadv[8] = "-", snts[8] = "-", sbada[8] = "-";

        if (s_alloc && s_free && s_sea && s_gea && s_alloc(1, NULL, &henv) == 0 && henv) {
            rg0 = s_gea(henv, 200, &v0, 0, &sl0); if (rg0 < 0) odbc_state(s_gdrw, 1, henv, sg0);
            rcp0 = s_sea(henv, 202, (void *)0, 0); if (rcp0 < 0) odbc_state(s_gdrw, 1, henv, scp0);
            rbadv = s_sea(henv, 200, (void *)(uintptr_t)99, 0); if (rbadv < 0) odbc_state(s_gdrw, 1, henv, sbadv);
            rv3 = s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            rg3 = s_gea(henv, 200, &v3, 0, &sl3);
            rv380 = s_sea(henv, 200, (void *)(uintptr_t)380, 0);
            rnts0 = s_sea(henv, 10001, (void *)0, 0); if (rnts0 < 0) odbc_state(s_gdrw, 1, henv, snts);
            rbada = s_sea(henv, 99999, (void *)0, 0); if (rbada < 0) odbc_state(s_gdrw, 1, henv, sbada);
            rgp = s_gea(NULL, 201, &pool, 0, &slp);
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("g0=%d/%u/%d/%s cp0=%d/%s badv=%d/%s v3=%d/%d/%u/%d v380=%d nts0=%d/%s bada=%d/%s gp=%d/%u",
            rg0, v0, sl0, sg0, rcp0, scp0, rbadv, sbadv, rv3, rg3, v3, sl3, rv380, rnts0, snts, rbada, sbada, rgp, pool);
    }

    if (CASE("S124-GHD-31.odbc_free_order")) {
        void *henv = NULL, *hdbc = NULL;
        S124_SQLRET rfe1 = -9, rsvo = -9, rfd = -9, rsva = -9, rfe2 = -9, rfnul = -9;
        char sfe1[8] = "-", ssvo[8] = "-", ssva[8] = "-";

        if (s_alloc && s_free && s_sea && s_alloc(1, NULL, &henv) == 0 && henv) {
            s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            if (s_alloc(2, henv, &hdbc) == 0 && hdbc) {
                rfe1 = s_free(1, henv); odbc_state(s_gdrw, 1, henv, sfe1);
                rsvo = s_sea(henv, 200, (void *)(uintptr_t)2, 0); odbc_state(s_gdrw, 1, henv, ssvo);
                rfd = s_free(2, hdbc);
                rsva = s_sea(henv, 200, (void *)(uintptr_t)2, 0); if (rsva < 0) odbc_state(s_gdrw, 1, henv, ssva);
            }
            rfe2 = s_free(1, henv);
            rfnul = s_free(1, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("fe1=%d/%s svopen=%d/%s fd=%d svaft=%d/%s fe2=%d fnull=%d",
            rfe1, sfe1, rsvo, ssvo, rfd, rsva, ssva, rfe2, rfnul);
    }

    if (CASE("S124-GHD-32.odbc_connect_attr")) {
        typedef S124_SQLRET (WINAPI *fn_scaw)(void *, S124_SQLINT, void *, S124_SQLINT);
        typedef S124_SQLRET (WINAPI *fn_gcaw)(void *, S124_SQLINT, void *, S124_SQLINT, S124_SQLINT *);
        fn_scaw scaw = hod ? (fn_scaw)GET(hod, "SQLSetConnectAttrW") : NULL;
        fn_gcaw gcaw = hod ? (fn_gcaw)GET(hod, "SQLGetConnectAttrW") : NULL;
        void *henv = NULL, *hdbc = NULL, *hstmt = NULL, *hdesc = NULL;
        S124_SQLRET rst = -9, rds = -9, rs1 = -9, rg1 = -9, rac = -9, rdead = -9, rcat = -9, rcsm = -9, rcok = -9, runk = -9;
        S124_SQLUINT to = 0, ac = 99;
        S124_SQLINT cl1 = -1, cl2 = -1;
        WCHAR cb[16] = { 0 };
        int eq = 0;
        char st1[8] = "-", st2[8] = "-", st3[8] = "-", st4[8] = "-";

        if (s_alloc && s_free && s_sea && scaw && gcaw && s_alloc(1, NULL, &henv) == 0) {
            s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            if (s_alloc(2, henv, &hdbc) == 0 && hdbc) {
                rst = s_alloc(3, hdbc, &hstmt); odbc_state(s_gdrw, 2, hdbc, st1);
                rds = s_alloc(4, hdbc, &hdesc); odbc_state(s_gdrw, 2, hdbc, st2);
                rs1 = scaw(hdbc, 103, (void *)(uintptr_t)15, 0);
                rg1 = gcaw(hdbc, 103, &to, 0, NULL);
                rac = gcaw(hdbc, 102, &ac, 0, NULL);
                rdead = scaw(hdbc, 1209, (void *)(uintptr_t)1, 0); odbc_state(s_gdrw, 2, hdbc, st3);
                {
                    static WCHAR wdb[] = L"testdb";
                    rcat = scaw(hdbc, 109, wdb, -3 /* SQL_NTS */);
                    rcsm = gcaw(hdbc, 109, cb, 6, &cl1);
                    rcok = gcaw(hdbc, 109, cb, sizeof cb, &cl2);
                    eq = (rcok == 0 && wcscmp(cb, L"testdb") == 0);
                }
                runk = scaw(hdbc, 99999, NULL, 0); odbc_state(s_gdrw, 2, hdbc, st4);
                s_free(2, hdbc);
            }
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("st=%d/%s ds=%d/%s to=%d/%d/%u ac=%d/%u dead=%d/%s cat=%d/%d/%d,%d/%d/%d unk=%d/%s",
            rst, st1, rds, st2, rs1, rg1, to, rac, ac, rdead, st3, rcat, rcsm, cl1, rcok, cl2, eq, runk, st4);
    }

    if (CASE("S124-GHD-33.odbc_diag_rec_pop")) {
        typedef S124_SQLRET (WINAPI *fn_sqlerr)(void *, void *, void *, WCHAR *, S124_SQLINT *, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *);
        fn_sqlerr serr = hod ? (fn_sqlerr)GET(hod, "SQLErrorW") : NULL;
        void *henv = NULL, *hdbc = NULL;
        WCHAR st[8], msg[256];
        S124_SQLINT ne = 0;
        S124_SQLSMALL tl = 0, tlnul = 0, tlsm = 0, tlok = 0, tlok2 = 0;
        S124_SQLRET r0 = -9, r2 = -9, rneg = -9, rnul = -9, rsm = -9, rok1 = -9, rok2 = -9, rerr = -9, raft = -9;
        int nul3 = 0;

        if (s_alloc && s_free && s_gdrw && serr && s_alloc(1, NULL, &henv) == 0 && henv) {
            (void)s_alloc(2, henv, &hdbc); /* triggers HY010 */
            r0 = s_gdrw(1, henv, 0, st, &ne, msg, 64, &tl);
            r2 = s_gdrw(1, henv, 2, st, &ne, msg, 64, &tl);
            rneg = s_gdrw(1, henv, 1, st, &ne, msg, -1, &tl);
            rnul = s_gdrw(1, henv, 1, st, &ne, NULL, 0, &tlnul);
            msg[3] = L'Z';
            rsm = s_gdrw(1, henv, 1, st, &ne, msg, 4, &tlsm);
            nul3 = (msg[3] == 0);
            rok1 = s_gdrw(1, henv, 1, st, &ne, msg, 256, &tlok);
            rok2 = s_gdrw(1, henv, 1, st, &ne, msg, 256, &tlok2);
            rerr = serr(henv, NULL, NULL, st, &ne, msg, 256, &tl);
            raft = s_gdrw(1, henv, 1, st, &ne, msg, 256, &tl);
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("r0=%d r2=%d neg=%d null=%d/%d sm=%d/%d/%d rep=%d/%d pop=%d/%d",
            r0, r2, rneg, rnul, tlnul > 0, rsm, tlsm == tlok, nul3, rok1, rok2, rerr, raft);
    }

    if (CASE("S124-GHD-34.odbc_diag_field")) {
        typedef S124_SQLRET (WINAPI *fn_gdf)(S124_SQLSMALL, void *, S124_SQLSMALL, S124_SQLSMALL, void *, S124_SQLSMALL, S124_SQLSMALL *);
        fn_gdf gdfw = hod ? (fn_gdf)GET(hod, "SQLGetDiagFieldW") : NULL;
        fn_gdf gdfa = hod ? (fn_gdf)GET(hod, "SQLGetDiagFieldA") : NULL;
        void *henv = NULL, *hdbc = NULL;
        S124_SQLINT num = -1;
        S124_SQLRET retc = 99, rnum = -9, rrc = -9, rrow = -9, rssw = -9, rssa = -9, rorg = -9, rbad = -9;
        S124_SQLLEN rcnt = -1;
        S124_SQLSMALL sl = 0, slw = 0, sla = 0;
        WCHAR ssw[16] = { 0 }, org[32] = { 0 };
        char sswa[16] = "-", ssa[16] = "-";
        int org_iso = 0;

        if (s_alloc && s_free && gdfw && gdfa && s_alloc(1, NULL, &henv) == 0 && henv) {
            (void)s_alloc(2, henv, &hdbc);
            rnum = gdfw(1, henv, 0, 2 /* NUMBER */, &num, 0, &sl);
            rrc  = gdfw(1, henv, 0, 1 /* RETURNCODE */, &retc, 0, &sl);
            rrow = gdfw(1, henv, 0, 3 /* ROW_COUNT */, &rcnt, 0, &sl);
            rssw = gdfw(1, henv, 1, 4 /* SQLSTATE */, ssw, sizeof ssw, &slw);
            if (rssw == 0) w_to_ascii(ssw, sswa, sizeof sswa);
            rssa = gdfa(1, henv, 1, 4, ssa, sizeof ssa, &sla);
            rorg = gdfw(1, henv, 1, 8 /* CLASS_ORIGIN */, org, sizeof org, &sl);
            org_iso = (rorg == 0 && wcscmp(org, L"ISO 9075") == 0);
            rbad = gdfw(1, henv, 1, 9999, ssw, sizeof ssw, &sl);
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("num=%d/%d retc=%d/%d rowenv=%d ssw=%d/%d/%s ssa=%d/%d/%s org=%d/%d bad=%d",
            rnum, num, rrc, retc, rrow, rssw, slw, sswa, rssa, sla, ssa, rorg, org_iso, rbad);
    }

    if (CASE("S124-GHD-35.odbc_datasources")) {
        typedef S124_SQLRET (WINAPI *fn_dsw)(void *, S124_SQLUSMALL, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *);
        typedef S124_SQLRET (WINAPI *fn_dsa)(void *, S124_SQLUSMALL, char *, S124_SQLSMALL, S124_SQLSMALL *, char *, S124_SQLSMALL, S124_SQLSMALL *);
        fn_dsw dsw = hod ? (fn_dsw)GET(hod, "SQLDataSourcesW") : NULL;
        fn_dsa dsa = hod ? (fn_dsa)GET(hod, "SQLDataSourcesA") : NULL;
        void *henv = NULL;
        WCHAR s1[64], s2[64]; char a1[64], a2[64];
        S124_SQLSMALL l1 = 0, l2 = 0;
        S124_SQLRET rpre = -9, rdir = -9, rneg = -9, rok = -9, rdira = -9;
        char spre[8] = "-", sdir[8] = "-", sneg[8] = "-", sdira[8] = "-";

        if (s_alloc && s_free && s_sea && dsw && dsa && s_alloc(1, NULL, &henv) == 0 && henv) {
            rpre = dsw(henv, 2 /* FIRST */, s1, 64, &l1, s2, 64, &l2); odbc_state(s_gdrw, 1, henv, spre);
            s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            rdir = dsw(henv, 99, s1, 64, &l1, s2, 64, &l2); odbc_state(s_gdrw, 1, henv, sdir);
            rneg = dsw(henv, 31 /* FIRST_USER */, s1, -1, &l1, s2, 64, &l2); if (rneg < 0) odbc_state(s_gdrw, 1, henv, sneg);
            rok  = dsw(henv, 2, s1, 64, &l1, s2, 64, &l2);
            rdira = dsa(henv, 99, a1, 64, &l1, a2, 64, &l2); odbc_state(s_gdrw, 1, henv, sdira);
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("pre=%d/%s dir=%d/%s neg=%d/%s ok=%d dira=%d/%s",
            rpre, spre, rdir, sdir, rneg, sneg, (rok == 0 || rok == 100), rdira, sdira);
    }

    if (CASE("S124-GHD-36.odbc_drivers")) {
        typedef S124_SQLRET (WINAPI *fn_drv)(void *, S124_SQLUSMALL, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *);
        fn_drv drvw = hod ? (fn_drv)GET(hod, "SQLDriversW") : NULL;
        void *henv = NULL;
        WCHAR d1[256] = { 0 }, d2[1024] = { 0 };
        S124_SQLSMALL l1 = 0, l2 = 0, l1s = 0, l2s = 0, l1f = 0, l2f = 0;
        S124_SQLRET rpre = -9, rdir = -9, rq = -9, rsm = -9, rok = -9;
        char spre[8] = "-", sdir[8] = "-", sq[8] = "-", ssm[8] = "-";
        int leq = 0;

        if (s_alloc && s_free && s_sea && drvw && s_alloc(1, NULL, &henv) == 0 && henv) {
            rpre = drvw(henv, 2, d1, 64, &l1, d2, 64, &l2); odbc_state(s_gdrw, 1, henv, spre);
            s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            rdir = drvw(henv, 31 /* FIRST_USER */, d1, 64, &l1, d2, 64, &l2); odbc_state(s_gdrw, 1, henv, sdir);
            rq = drvw(henv, 2, NULL, 0, &l1, NULL, 0, &l2); if (rq == 1) odbc_state(s_gdrw, 1, henv, sq);
            rsm = drvw(henv, 2, d1, 4, &l1s, d2, 4, &l2s); if (rsm == 1) odbc_state(s_gdrw, 1, henv, ssm);
            rok = drvw(henv, 2, d1, 256, &l1f, d2, 1024, &l2f);
            leq = (rok == 0 && l1f == (S124_SQLSMALL)wcslen(d1));
            s_free(1, henv);
        }
        g_ret = 1; g_err = 0;
        ROW("pre=%d/%s dir=%d/%s q=%d/%d/%d/%s sm=%d/%s ok=%d/%d/%d",
            rpre, spre, rdir, sdir, rq, l1 > 0, l2 > 0, sq, rsm, ssm, rok, l1f > 0, leq);
    }

    if (CASE("S124-GHD-37.odbc_legacy_v2")) {
        typedef S124_SQLRET (WINAPI *fn_ae)(void **);
        typedef S124_SQLRET (WINAPI *fn_ac)(void *, void **);
        typedef S124_SQLRET (WINAPI *fn_h1)(void *);
        fn_ae ae = hod ? (fn_ae)GET(hod, "SQLAllocEnv") : NULL;
        fn_ac ac = hod ? (fn_ac)GET(hod, "SQLAllocConnect") : NULL;
        fn_h1 dc = hod ? (fn_h1)GET(hod, "SQLDisconnect") : NULL;
        fn_h1 fc = hod ? (fn_h1)GET(hod, "SQLFreeConnect") : NULL;
        fn_h1 fe = hod ? (fn_h1)GET(hod, "SQLFreeEnv") : NULL;
        void *henv = NULL, *hdbc = NULL;
        S124_SQLRET rae = -9, rgv = -9, rac = -9, rdc = -9, rfc = -9, rfe = -9;
        S124_SQLUINT v = 0;
        char sdc[8] = "-";

        if (ae && ac && dc && fc && fe && s_gea) {
            rae = ae(&henv);
            if (rae == 0 && henv) {
                rgv = s_gea(henv, 200, &v, 0, NULL);
                rac = ac(henv, &hdbc);
                if (rac == 0 && hdbc) {
                    rdc = dc(hdbc); odbc_state(s_gdrw, 2, hdbc, sdc);
                    rfc = fc(hdbc);
                }
                rfe = fe(henv);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("ae=%d gv=%d/%u ac=%d dc=%d/%s free=%d/%d", rae, rgv, v, rac, rdc, sdc, rfc, rfe);
    }

    if (CASE("S124-GHD-38.odbc_connect_validdsn")) {
        typedef S124_SQLRET (WINAPI *fn_conn)(void *, WCHAR *, S124_SQLSMALL, WCHAR *, S124_SQLSMALL, WCHAR *, S124_SQLSMALL);
        typedef S124_SQLRET (WINAPI *fn_dconn)(void *, HWND, WCHAR *, S124_SQLSMALL, WCHAR *, S124_SQLSMALL, S124_SQLSMALL *, S124_SQLUSMALL);
        typedef BOOL (WINAPI *fn_vdsn)(const WCHAR *);
        fn_conn conn = hod ? (fn_conn)GET(hod, "SQLConnectW") : NULL;
        fn_dconn dconn = hod ? (fn_dconn)GET(hod, "SQLDriverConnectW") : NULL;
        fn_vdsn vdsn = hcp ? (fn_vdsn)GET(hcp, "SQLValidDSNW") : NULL;
        if (!vdsn && hod) vdsn = (fn_vdsn)GET(hod, "SQLValidDSNW");
        void *henv = NULL, *hdbc = NULL;
        S124_SQLRET rc = -9, rdc = -9;
        char stc[8] = "-", stdc[8] = "-";
        BOOL vok = 0, vemp = 0, vbrk = 0, vsemi = 0, vstar = 0;

        if (s_alloc && s_free && s_sea && conn && dconn && s_alloc(1, NULL, &henv) == 0) {
            s_sea(henv, 200, (void *)(uintptr_t)3, 0);
            if (s_alloc(2, henv, &hdbc) == 0 && hdbc) {
                static WCHAR wdsn[] = L"__S124_NO_SUCH_DSN__";
                static WCHAR wcs[] = L"DSN=__S124_NO_SUCH_DSN__;";
                WCHAR out[64]; S124_SQLSMALL ol = 0;
                rc = conn(hdbc, wdsn, -3, NULL, 0, NULL, 0); odbc_state(s_gdrw, 2, hdbc, stc);
                rdc = dconn(hdbc, NULL, wcs, -3, out, 64, &ol, 0); odbc_state(s_gdrw, 2, hdbc, stdc);
                s_free(2, hdbc);
            }
            s_free(1, henv);
        }
        if (vdsn) {
            vok = vdsn(L"Valid_DSN1");
            vemp = vdsn(L"");
            vbrk = vdsn(L"a[b");
            vsemi = vdsn(L"a;b");
            vstar = vdsn(L"a*b");
        }
        g_ret = 1; g_err = 0;
        ROW("conn=%d/%s dconn=%d/%s valid=%d/%d/%d/%d/%d",
            rc, stc, rdc, stdc, vok, vemp, vbrk, vsemi, vstar);
    }
}

/* =====================================================================
 * GROUP 12: ghd_ui_shell (S124-GHD-39..48) — IMM32, UXTheme, DWM, SHCore, CommDlg
 * ===================================================================== */
#pragma pack(push, 1)
typedef struct {
    UINT32 cbSize;
    UINT32 rateRefresh[2];
    UINT64 qpcRefreshPeriod;
    UINT32 rateCompose[2];
    UINT64 qpcVBlank;
    UINT64 cRefresh;
    UINT32 cDXRefresh;
    UINT64 qpcCompose;
    UINT64 cFrame;
    UINT32 cDXPresent;
    UINT64 cRefreshFrame;
    UINT64 cFrameSubmitted;
    UINT32 cDXPresentSubmitted;
    UINT64 cFrameConfirmed;
    UINT32 cDXPresentConfirmed;
    UINT64 cRefreshConfirmed;
    UINT32 cDXRefreshConfirmed;
    UINT64 cFramesLate;
    UINT32 cFramesOutstanding;
    UINT64 cFrameDisplayed;
    UINT64 qpcFrameDisplayed;
    UINT64 cRefreshFrameDisplayed;
    UINT64 cFrameComplete;
    UINT64 qpcFrameComplete;
    UINT64 cFramePending;
    UINT64 qpcFramePending;
    UINT64 cFramesDisplayed;
    UINT64 cFramesComplete;
    UINT64 cFramesPending;
    UINT64 cFramesAvailable;
    UINT64 cFramesDropped;
    UINT64 cFramesMissed;
    UINT64 cRefreshNextDisplayed;
    UINT64 cRefreshNextPresented;
    UINT64 cRefreshesDisplayed;
    UINT64 cRefreshesPresented;
    UINT64 cRefreshStarted;
    UINT64 cPixelsReceived;
    UINT64 cPixelsDrawn;
    UINT64 cBuffersEmpty;
} S124_DWM_TIMING;
#pragma pack(pop)
_Static_assert(sizeof(S124_DWM_TIMING) == 292, "S124_DWM_TIMING size");

typedef struct { int l, r, t, b; } S124_MARGINS;

static void grp_ghd_ui_shell(int arg)
{
    HMODULE himm = LoadLibraryW(L"imm32.dll");
    HMODULE hux = LoadLibraryW(L"uxtheme.dll");
    HMODULE hdwm = LoadLibraryW(L"dwmapi.dll");
    HMODULE hshc = LoadLibraryW(L"shcore.dll");
    HMODULE hcd = LoadLibraryW(L"comdlg32.dll");
    (void)arg;

    if (CASE("S124-GHD-39.imm_open_conv")) {
        typedef HANDLE (WINAPI *fn_igc)(HWND);
        typedef BOOL (WINAPI *fn_irc)(HWND, HANDLE);
        typedef BOOL (WINAPI *fn_isos)(HANDLE, BOOL);
        typedef BOOL (WINAPI *fn_igos)(HANDLE);
        typedef BOOL (WINAPI *fn_igcs)(HANDLE, DWORD *, DWORD *);
        typedef BOOL (WINAPI *fn_iscs)(HANDLE, DWORD, DWORD);
        fn_igc igc = himm ? (fn_igc)GET(himm, "ImmGetContext") : NULL;
        fn_irc irc = himm ? (fn_irc)GET(himm, "ImmReleaseContext") : NULL;
        fn_isos isos = himm ? (fn_isos)GET(himm, "ImmSetOpenStatus") : NULL;
        fn_igos igos = himm ? (fn_igos)GET(himm, "ImmGetOpenStatus") : NULL;
        fn_igcs igcs = himm ? (fn_igcs)GET(himm, "ImmGetConversionStatus") : NULL;
        fn_iscs iscs = himm ? (fn_iscs)GET(himm, "ImmSetConversionStatus") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL);
        BOOL rs42 = 0, op42 = 0, rs0 = 0, op0 = 0, opn = 0, rsn = 0, rgc1 = 0, rgc2 = 0, rsc = 0, rgc3 = 0, rscn = 0;
        DWORD eopn = S124_SENTINEL, esn = S124_SENTINEL, escn = S124_SENTINEL, c1 = 0xAA, s1 = 0xBB;
        char sopn[16], ssn[16], sscn[16];

        if (hw && igc && irc && isos && igos && igcs && iscs) {
            HANDLE himc = igc(hw);
            if (himc) {
                rs42 = isos(himc, 42); op42 = igos(himc);
                rs0  = isos(himc, FALSE); op0 = igos(himc);
                rgc1 = igcs(himc, &c1, NULL);
                rgc2 = igcs(himc, NULL, &s1);
                rsc  = iscs(himc, 1, 0);
                rgc3 = igcs(himc, &c1, &s1);
                irc(hw, himc);
            }
            SetLastError(S124_SENTINEL); opn = igos(NULL); eopn = GetLastError();
            SetLastError(S124_SENTINEL); rsn = isos(NULL, TRUE); esn = GetLastError();
            SetLastError(S124_SENTINEL); rscn = iscs(NULL, 0, 0); escn = GetLastError();
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("op42=%d/%d op0=%d/%d opn=%d/%s sn=%d/%s conv=%d/%d/%d/%d/%lu scn=%d/%s",
            rs42, op42, rs0, op0, opn, fmt_err(eopn, sopn), rsn, fmt_err(esn, ssn),
            rgc1, rgc2, rsc, rgc3, c1, rscn, fmt_err(escn, sscn));
    }

    if (CASE("S124-GHD-40.imm_comp_notify_wnd")) {
        typedef HANDLE (WINAPI *fn_igc)(HWND);
        typedef BOOL (WINAPI *fn_irc)(HWND, HANDLE);
        typedef LONG (WINAPI *fn_igcs)(HANDLE, DWORD, void *, DWORD);
        typedef BOOL (WINAPI *fn_ni)(HANDLE, DWORD, DWORD, DWORD);
        typedef HWND (WINAPI *fn_gdw)(HWND);
        typedef BOOL (WINAPI *fn_acx)(HWND, HANDLE, DWORD);
        fn_igc igc = himm ? (fn_igc)GET(himm, "ImmGetContext") : NULL;
        fn_irc irc = himm ? (fn_irc)GET(himm, "ImmReleaseContext") : NULL;
        fn_igcs igcs = himm ? (fn_igcs)GET(himm, "ImmGetCompositionStringW") : NULL;
        fn_ni ni = himm ? (fn_ni)GET(himm, "ImmNotifyIME") : NULL;
        fn_gdw gdw = himm ? (fn_gdw)GET(himm, "ImmGetDefaultIMEWnd") : NULL;
        fn_acx acx = himm ? (fn_acx)GET(himm, "ImmAssociateContextEx") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL), imew = NULL, imewb = NULL;
        LONG gcur = -9, gbad = -9, gnul = -9;
        BOOL ncan = 0, ncmp = 0, nnul = 0, isw = 0, axdef = 0, axbad = 0;

        if (hw && igc && irc && igcs && ni && gdw && acx) {
            HANDLE himc = igc(hw);
            if (himc) {
                gcur = igcs(himc, 0x0080 /* GCS_CURSORPOS */, NULL, 0);
                gbad = igcs(himc, 0xDEADu, NULL, 0);
                ncan = ni(himc, 0x0015 /* NI_COMPOSITIONSTR */, 4 /* CPS_CANCEL */, 0);
                ncmp = ni(himc, 0x0015, 1 /* CPS_COMPLETE */, 0);
                irc(hw, himc);
            }
            gnul = igcs(NULL, 0x0008 /* GCS_COMPSTR */, NULL, 0);
            nnul = ni(NULL, 0x0015, 4, 0);
            imew = gdw(hw); isw = imew ? IsWindow(imew) : FALSE;
            imewb = gdw((HWND)(ULONG_PTR)0x12345);
            axdef = acx(hw, NULL, 0x10 /* IACE_DEFAULT */);
            axbad = acx((HWND)(ULONG_PTR)0x12345, NULL, 0);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("gcs=%ld/%ld/%ld notify=%d/%d/%d imew=%d/%d/%d ace=%d/%d",
            gcur, gbad, gnul, ncan, ncmp, nnul, imew != NULL, isw ? 1 : 0, imewb == NULL, axdef, axbad);
    }

    if (CASE("S124-GHD-41.uxtheme_open_dpi_close")) {
        typedef BOOL (WINAPI *fn_iat)(void);
        typedef HANDLE (WINAPI *fn_otd)(HWND, const WCHAR *);
        typedef HANDLE (WINAPI *fn_otdd)(HWND, const WCHAR *, UINT);
        typedef HRESULT (WINAPI *fn_ctd)(HANDLE);
        typedef HRESULT (WINAPI *fn_swt)(HWND, const WCHAR *, const WCHAR *);
        fn_iat iat = hux ? (fn_iat)GET(hux, "IsAppThemed") : NULL;
        fn_otd otd = hux ? (fn_otd)GET(hux, "OpenThemeData") : NULL;
        fn_otdd otdd = hux ? (fn_otdd)GET(hux, "OpenThemeDataForDpi") : NULL;
        fn_ctd ctd = hux ? (fn_ctd)GET(hux, "CloseThemeData") : NULL;
        fn_swt swt = hux ? (fn_swt)GET(hux, "SetWindowTheme") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL);
        BOOL at = 0;
        HANDLE thn = NULL, thnc = NULL, thms = NULL, td0 = NULL, td96 = NULL, tdhi = NULL, thdis = NULL;
        HRESULT hc1 = E_FAIL, hc2 = E_FAIL, hcn = E_FAIL, hcb = E_FAIL, hswt = E_FAIL;
        DWORD enc = S124_SENTINEL, ems = S124_SENTINEL;
        char snc[16], sms[16];

        if (hw && iat && otd && ctd && swt) {
            at = iat();
            thn = otd(NULL, L"Button");
            if (thn) { hc1 = ctd(thn); hc2 = ctd(thn); }
            hcn = ctd(NULL);
            hcb = ctd((HANDLE)(ULONG_PTR)0x12345);
            SetLastError(S124_SENTINEL); thnc = otd(NULL, NULL); enc = GetLastError();
            SetLastError(S124_SENTINEL); thms = otd(NULL, L"NoSuchClass999"); ems = GetLastError();
            if (otdd) {
                td0 = otdd(NULL, L"Button", 0); if (td0) ctd(td0);
                td96 = otdd(NULL, L"Button", 96); if (td96) ctd(td96);
                tdhi = otdd(NULL, L"Button", 9601); if (tdhi) ctd(tdhi);
            }
            hswt = swt(hw, L"", L"");
            thdis = otd(hw, L"Button");
            if (thdis) ctd(thdis);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("at=%d nbtn=%d/%08lX/%08lX cl=%08lX/%08lX nullc=%d/%s miss=%d/%s dpi=%d/%d/%d swt=%08lX/%d",
            at ? 1 : 0, thn != NULL, (unsigned long)hc1, (unsigned long)hc2,
            (unsigned long)hcn, (unsigned long)hcb, thnc == NULL, fmt_err(enc, snc),
            thms == NULL, fmt_err(ems, sms), td0 != NULL, td96 != NULL, tdhi != NULL,
            (unsigned long)hswt, thdis == NULL);
    }

    if (CASE("S124-GHD-42.uxtheme_part_color")) {
        typedef HANDLE (WINAPI *fn_otd)(HWND, const WCHAR *);
        typedef HRESULT (WINAPI *fn_ctd)(HANDLE);
        typedef BOOL (WINAPI *fn_ipd)(HANDLE, int, int);
        typedef HRESULT (WINAPI *fn_gtc)(HANDLE, int, int, int, COLORREF *);
        typedef COLORREF (WINAPI *fn_gtsc)(HANDLE, int);
        fn_otd otd = hux ? (fn_otd)GET(hux, "OpenThemeData") : NULL;
        fn_ctd ctd = hux ? (fn_ctd)GET(hux, "CloseThemeData") : NULL;
        fn_ipd ipd = hux ? (fn_ipd)GET(hux, "IsThemePartDefined") : NULL;
        fn_gtc gtc = hux ? (fn_gtc)GET(hux, "GetThemeColor") : NULL;
        fn_gtsc gtsc = hux ? (fn_gtsc)GET(hux, "GetThemeSysColor") : NULL;
        BOOL p10 = 0, p11 = 0, p99 = 0, pn = 0;
        HRESULT hc = E_FAIL, hcn = E_FAIL, hch = E_FAIL, hcp = E_FAIL;
        int sceq = 0;
        COLORREF c = 0;

        if (otd && ctd && ipd && gtc && gtsc) {
            HANDLE th = otd(NULL, L"Button");
            if (th) {
                p10 = ipd(th, 1, 0);
                p11 = ipd(th, 1, 1);
                p99 = ipd(th, 999, 0);
                hc  = gtc(th, 1, 1, 3803, &c);
                hcn = gtc(th, 1, 1, 3803, NULL);
                hcp = gtc(th, 1, 1, 99999, &c);
                ctd(th);
            }
            pn  = ipd(NULL, 1, 0);
            hch = gtc(NULL, 1, 1, 3803, &c);
            sceq = (gtsc(NULL, COLOR_WINDOW) == GetSysColor(COLOR_WINDOW));
        }
        g_ret = 1; g_err = 0;
        ROW("part=%d/%d/%d/%d clr=%08lX/%08lX/%08lX/%08lX sysc=%d",
            p10, p11, p99, pn, (unsigned long)hc, (unsigned long)hcn, (unsigned long)hch, (unsigned long)hcp, sceq);
    }

    if (CASE("S124-GHD-43.dwm_window_attr")) {
        typedef HRESULT (WINAPI *fn_swa)(HWND, DWORD, const void *, DWORD);
        typedef HRESULT (WINAPI *fn_gwa)(HWND, DWORD, void *, DWORD);
        fn_swa swa = hdwm ? (fn_swa)GET(hdwm, "DwmSetWindowAttribute") : NULL;
        fn_gwa gwa = hdwm ? (fn_gwa)GET(hdwm, "DwmGetWindowAttribute") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL);
        HWND hc = hw ? make_hidden_wnd(NULL, hw) : NULL;
        DWORD one = 1, two = 2, bad33 = 99, v20 = 99, v33 = 99, cl = 99;
        HRESULT hs20 = E_FAIL, hg20 = E_FAIL, hs33 = E_FAIL, hg33 = E_FAIL, hs33b = E_FAIL;
        HRESULT hs13 = E_FAIL, hg14 = E_FAIL, hs0 = E_FAIL, hs1 = E_FAIL, hs25 = E_FAIL, hssz = E_FAIL, hsn = E_FAIL, hch9 = E_FAIL;

        if (hw && hc && swa && gwa) {
            RECT rc;
            hs20 = swa(hw, 20, &one, 4); hg20 = gwa(hw, 20, &v20, 4);
            hs33 = swa(hw, 33, &two, 4); hg33 = gwa(hw, 33, &v33, 4);
            hs33b = swa(hw, 33, &bad33, 4);
            hs13 = swa(hw, 13, &one, 4); hg14 = gwa(hw, 14, &cl, 4);
            hs0  = swa(hw, 0, &one, 4);
            hs1  = swa(hw, 1, &one, 4);
            hs25 = swa(hw, 25, &one, 4);
            hssz = swa(hw, 20, &one, 2);
            hsn  = swa(hw, 20, NULL, 4);
            hch9 = gwa(hc, 9, &rc, sizeof rc);
        }
        if (hc) DestroyWindow(hc);
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("d20=%08lX/%08lX/%lu c33=%08lX/%08lX/%lu/%08lX clk=%08lX/%08lX/%lu bad=%08lX/%08lX/%08lX/%08lX/%08lX ch9=%08lX",
            (unsigned long)hs20, (unsigned long)hg20, v20,
            (unsigned long)hs33, (unsigned long)hg33, v33, (unsigned long)hs33b,
            (unsigned long)hs13, (unsigned long)hg14, cl,
            (unsigned long)hs0, (unsigned long)hs1, (unsigned long)hs25, (unsigned long)hssz, (unsigned long)hsn,
            (unsigned long)hch9);
    }

    if (CASE("S124-GHD-44.dwm_extend_timing_color")) {
        typedef HRESULT (WINAPI *fn_ext)(HWND, const S124_MARGINS *);
        typedef HRESULT (WINAPI *fn_ti)(HWND, S124_DWM_TIMING *);
        typedef HRESULT (WINAPI *fn_cc)(DWORD *, BOOL *);
        fn_ext ext = hdwm ? (fn_ext)GET(hdwm, "DwmExtendFrameIntoClientArea") : NULL;
        fn_ti gti = hdwm ? (fn_ti)GET(hdwm, "DwmGetCompositionTimingInfo") : NULL;
        fn_cc gcc = hdwm ? (fn_cc)GET(hdwm, "DwmGetColorizationColor") : NULL;
        HWND hw = make_hidden_wnd(NULL, NULL);
        HRESULT he1 = E_FAIL, hen = E_FAIL, heb = E_FAIL, ht1 = E_FAIL, htsz = E_FAIL, htb = E_FAIL, hthw = E_FAIL, htn = E_FAIL;
        HRESULT hcc = E_FAIL, hccn = E_FAIL;
        DWORD eeb = S124_SENTINEL, clr = 0;
        BOOL opq = 0;
        int rr_gt0 = 0;
        char seb[16];

        if (hw && ext && gti && gcc) {
            S124_MARGINS m = { 0, 0, 1, 0 };
            S124_DWM_TIMING ti;
            he1 = ext(hw, &m);
            hen = ext(hw, NULL);
            SetLastError(S124_SENTINEL); heb = ext((HWND)(ULONG_PTR)0x12345, &m); eeb = GetLastError();

            memset(&ti, 0, sizeof ti); ti.cbSize = sizeof ti;
            ht1 = gti(NULL, &ti);
            rr_gt0 = (ti.rateRefresh[0] > 0);

            ti.cbSize = 4;
            htsz = gti(NULL, &ti);
            htb  = gti(hw, &ti);
            ti.cbSize = sizeof ti;
            hthw = gti(hw, &ti);
            htn  = gti(NULL, NULL);

            hcc  = gcc(&clr, &opq);
            hccn = gcc(NULL, &opq);
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("ext=%08lX/%08lX/%08lX/%s ti=%08lX/%d/%08lX/%08lX/%08lX/%08lX cc=%08lX/%08lX",
            (unsigned long)he1, (unsigned long)hen, (unsigned long)heb, fmt_err(eeb, seb),
            (unsigned long)ht1, rr_gt0, (unsigned long)htsz, (unsigned long)htb, (unsigned long)hthw, (unsigned long)htn,
            (unsigned long)hcc, (unsigned long)hccn);
    }

    if (CASE("S124-GHD-45.shcore_process_dpi")) {
        typedef HRESULT (WINAPI *fn_gpda)(HANDLE, int *);
        typedef HRESULT (WINAPI *fn_spda)(int);
        fn_gpda gpda = hshc ? (fn_gpda)GET(hshc, "GetProcessDpiAwareness") : NULL;
        fn_spda spda = hshc ? (fn_spda)GET(hshc, "SetProcessDpiAwareness") : NULL;
        int a0 = -9, a1 = -9, ab = 77;
        HRESULT h0 = E_FAIL, h1 = E_FAIL, hn = E_FAIL, hb = E_FAIL, hsb = E_FAIL;

        if (gpda && spda) {
            h0 = gpda(NULL, &a0);
            h1 = gpda(GetCurrentProcess(), &a1);
            hn = gpda(NULL, NULL);
            hb = gpda((HANDLE)(ULONG_PTR)0x12345, &ab);
            hsb = spda(99);
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%08lX/%08lX/%d/%d null=%08lX badh=%08lX/%d sbad=%08lX",
            (unsigned long)h0, (unsigned long)h1, a0 == a1, (a0 >= 0 && a0 <= 2),
            (unsigned long)hn, (unsigned long)hb, ab, (unsigned long)hsb);
    }

    if (CASE("S124-GHD-46.shcore_monitor_dpi")) {
        typedef HRESULT (WINAPI *fn_gdfm)(HMONITOR, int, UINT *, UINT *);
        typedef HRESULT (WINAPI *fn_gsfm)(HMONITOR, int *);
        fn_gdfm gdfm = hshc ? (fn_gdfm)GET(hshc, "GetDpiForMonitor") : NULL;
        fn_gsfm gsfm = hshc ? (fn_gsfm)GET(hshc, "GetScaleFactorForMonitor") : NULL;
        POINT pt = { 0, 0 };
        HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
        UINT x = 0, y = 0;
        int sf = 0, ok0 = 0;
        HRESULT h0 = E_FAIL, h1 = E_FAIL, h2 = E_FAIL, hbt = E_FAIL, hnx = E_FAIL, hny = E_FAIL;
        HRESULT hbh = E_FAIL, hnh = E_FAIL, hsf = E_FAIL, hsfn = E_FAIL, hsfb = E_FAIL;

        if (gdfm && gsfm) {
            h0 = gdfm(hm, 0, &x, &y); ok0 = (x >= 96 && y >= 96);
            h1 = gdfm(hm, 1, &x, &y);
            h2 = gdfm(hm, 2, &x, &y);
            hbt = gdfm(hm, 99, &x, &y);
            hnx = gdfm(hm, 0, NULL, &y);
            hny = gdfm(hm, 0, &x, NULL);
            hbh = gdfm((HMONITOR)(ULONG_PTR)0x12345, 0, &x, &y);
            hnh = gdfm(NULL, 0, &x, &y);
            hsf  = gsfm(hm, &sf);
            hsfn = gsfm(hm, NULL);
            hsfb = gsfm(NULL, &sf);
        }
        g_ret = 1; g_err = 0;
        ROW("dpi=%08lX/%d,%08lX,%08lX bt=%08lX nxy=%08lX/%08lX bh=%08lX/%08lX sf=%08lX/%d/%08lX/%08lX",
            (unsigned long)h0, ok0, (unsigned long)h1, (unsigned long)h2,
            (unsigned long)hbt, (unsigned long)hnx, (unsigned long)hny,
            (unsigned long)hbh, (unsigned long)hnh,
            (unsigned long)hsf, sf >= 100, (unsigned long)hsfn, (unsigned long)hsfb);
    }

    if (CASE("S124-GHD-47.comdlg_get_file_title")) {
        typedef short (WINAPI *fn_gftw)(const WCHAR *, WCHAR *, WORD);
        typedef short (WINAPI *fn_gfta)(const char *, char *, WORD);
        fn_gftw gftw = hcd ? (fn_gftw)GET(hcd, "GetFileTitleW") : NULL;
        fn_gfta gfta = hcd ? (fn_gfta)GET(hcd, "GetFileTitleA") : NULL;
        WCHAR wb[64]; char ab[64];
        short rq0 = -99, rqb0 = -99, rsm = -99, rex = -99;
        short rstar = -99, rqmk = -99, rtsl = -99, remp = -99, rnul = -99;
        short ra0 = -99, ra1 = -99, rast = -99;
        int unch = 0, eq = 0;

        if (gftw && gfta) {
            const WCHAR *p = L"C:\\dir\\sub\\note.s124_unreg";
            rq0 = gftw(p, NULL, 0);
            rqb0 = gftw(p, wb, 0);
            wb[0] = L'Z'; rsm = gftw(p, wb, 4); unch = (wb[0] == L'Z');
            rex = gftw(p, wb, 16); eq = (rex == 0 && wcscmp(wb, L"note.s124_unreg") == 0);
            rstar = gftw(L"C:\\dir\\a*b.txt", wb, 64);
            rqmk  = gftw(L"C:\\dir\\a?b.txt", wb, 64);
            rtsl  = gftw(L"C:\\dir\\", wb, 64);
            remp  = gftw(L"", wb, 64);
            rnul  = gftw(NULL, wb, 64);
            ra0 = gfta("C:\\dir\\note.s124_unreg", ab, 0);
            ra1 = gfta("C:\\dir\\note.s124_unreg", ab, 16);
            rast = gfta("C:\\dir\\a*b.txt", ab, 64);
        }
        g_ret = 1; g_err = 0;
        ROW("w=%d/%d/%d/%d/%d/%d bad=%d/%d/%d/%d/%d a=%d/%d/%d",
            rq0, rqb0, rsm, unch, rex, eq, rstar, rqmk, rtsl, remp, rnul, ra0, ra1, rast);
    }

    if (CASE("S124-GHD-48.comdlg_structsize_errors")) {
        typedef BOOL (WINAPI *fn_ofn)(OPENFILENAMEW *);
        typedef BOOL (WINAPI *fn_cc)(CHOOSECOLORW *);
        typedef BOOL (WINAPI *fn_pd)(PRINTDLGW *);
        typedef BOOL (WINAPI *fn_ps)(PAGESETUPDLGW *);
        typedef HWND (WINAPI *fn_fr)(FINDREPLACEW *);
        typedef DWORD (WINAPI *fn_err)(void);
        fn_ofn gofn = hcd ? (fn_ofn)GET(hcd, "GetOpenFileNameW") : NULL;
        fn_ofn gsfn = hcd ? (fn_ofn)GET(hcd, "GetSaveFileNameW") : NULL;
        fn_cc cc = hcd ? (fn_cc)GET(hcd, "ChooseColorW") : NULL;
        fn_pd pd = hcd ? (fn_pd)GET(hcd, "PrintDlgW") : NULL;
        fn_ps ps = hcd ? (fn_ps)GET(hcd, "PageSetupDlgW") : NULL;
        fn_fr fr = hcd ? (fn_fr)GET(hcd, "FindTextW") : NULL;
        fn_err cerr = hcd ? (fn_err)GET(hcd, "CommDlgExtendedError") : NULL;
        BOOL rs = 0, rc = 0, rp = 0, rps = 0, rnh = 0;
        int isN = 0;
        DWORD es = 99, ec = 99, ep = 99, eps = 99, ef = 99, enh = 99;

        if (gofn && gsfn && cc && pd && ps && fr && cerr) {
            OPENFILENAMEW ofn; CHOOSECOLORW ccs; PRINTDLGW pds; PAGESETUPDLGW pss; FINDREPLACEW frs;
            memset(&ofn, 0, sizeof ofn); ofn.lStructSize = 1; rs = gsfn(&ofn); es = cerr();
            memset(&ccs, 0, sizeof ccs); ccs.lStructSize = 1; rc = cc(&ccs); ec = cerr();
            memset(&pds, 0, sizeof pds); pds.lStructSize = 1; rp = pd(&pds); ep = cerr();
            memset(&pss, 0, sizeof pss); pss.lStructSize = 1; rps = ps(&pss); eps = cerr();
            memset(&frs, 0, sizeof frs); frs.lStructSize = 1; isN = (fr(&frs) == NULL); ef = cerr();

            memset(&ofn, 0, sizeof ofn); ofn.lStructSize = sizeof ofn;
            ofn.Flags = 0x40 /* OFN_ENABLETEMPLATE */; ofn.hInstance = NULL; ofn.lpTemplateName = L"T";
            rnh = gofn(&ofn); enh = cerr();
        }
        g_ret = 1; g_err = 0;
        ROW("save=%d/%lu clr=%d/%lu prn=%d/%lu ps=%d/%lu find=%d/%lu nohi=%d/%lu",
            rs, es, rc, ec, rp, ep, rps, eps, isN, ef, rnh, enh);
    }
}

/* =====================================================================
 * GROUP 13: ghd_sys_drv (S124-GHD-49..60) — Userenv, WinSpool, WtsApi, PowrProf, Mscms
 * ===================================================================== */
typedef struct {
    DWORD dwType;
    void *pProfileData;
    DWORD cbDataSize;
} S124_PROFILE;

typedef struct {
    DWORD phSize, phCMMType, phVersion, phClass, phDataColorSpace, phConnectionSpace;
    DWORD phDateTime[3];
    DWORD phSignature, phPlatform, phProfileFlags, phManufacturer, phModel;
    DWORD phAttributes[2];
    DWORD phRenderingIntent;
    LONG phIlluminant[3];
    DWORD phCreator;
    BYTE phReserved[44];
} S124_PROFILEHDR;
_Static_assert(sizeof(S124_PROFILEHDR) == 128, "S124_PROFILEHDR size");

static int env_block_has(const void *blk, const WCHAR *pfx)
{
    const WCHAR *p = (const WCHAR *)blk;
    size_t n = wcslen(pfx);
    if (!p) return 0;
    while (*p) {
        if (_wcsnicmp(p, pfx, n) == 0) return 1;
        p += wcslen(p) + 1;
    }
    return 0;
}

static void grp_ghd_sys_drv(int arg)
{
    HMODULE hue = LoadLibraryW(L"userenv.dll");
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    HMODULE hwts = LoadLibraryW(L"wtsapi32.dll");
    HMODULE hpp = LoadLibraryW(L"powrprof.dll");
    HMODULE hmsc = LoadLibraryW(L"mscms.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    typedef BOOL (WINAPI *fn_opt)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *fn_eqsid)(PSID, PSID);
    typedef void *(WINAPI *fn_fsid)(PSID);
    fn_opt opt = hadv ? (fn_opt)GET(hadv, "OpenProcessToken") : NULL;
    fn_eqsid eqsid = hadv ? (fn_eqsid)GET(hadv, "EqualSid") : NULL;
    fn_fsid fsid = hadv ? (fn_fsid)GET(hadv, "FreeSid") : NULL;
    (void)arg;

    if (CASE("S124-GHD-49.userenv_env_block")) {
        typedef BOOL (WINAPI *fn_ceb)(void **, HANDLE, BOOL);
        typedef BOOL (WINAPI *fn_deb)(void *);
        fn_ceb ceb = hue ? (fn_ceb)GET(hue, "CreateEnvironmentBlock") : NULL;
        fn_deb deb = hue ? (fn_deb)GET(hue, "DestroyEnvironmentBlock") : NULL;
        void *e1 = NULL, *e0 = NULL, *et = NULL;
        BOOL ok1 = 0, d1 = 0, ok0 = 0, d0 = 0, dn = 0, cn = 0, ct = 0;
        int has1 = 0, sr1 = 0, has0 = 0, sr0 = 0;
        DWORD edn = S124_SENTINEL, ecn = S124_SENTINEL, ect = S124_SENTINEL;
        char sdn[16], scn[16], sct[16];

        SetEnvironmentVariableW(L"S124_INH_CANARY", L"yes");
        if (ceb && deb) {
            ok1 = ceb(&e1, NULL, TRUE);
            if (ok1 && e1) { has1 = env_block_has(e1, L"S124_INH_CANARY="); sr1 = env_block_has(e1, L"SystemRoot="); d1 = deb(e1); }
            ok0 = ceb(&e0, NULL, FALSE);
            if (ok0 && e0) { has0 = env_block_has(e0, L"S124_INH_CANARY="); sr0 = env_block_has(e0, L"SystemRoot="); d0 = deb(e0); }
            SetLastError(S124_SENTINEL); dn = deb(NULL); edn = GetLastError();
            SetLastError(S124_SENTINEL); cn = ceb(NULL, NULL, FALSE); ecn = GetLastError();
            SetLastError(S124_SENTINEL); ct = ceb(&et, (HANDLE)(ULONG_PTR)0x12345, FALSE); ect = GetLastError();
            if (et) deb(et);
        }
        SetEnvironmentVariableW(L"S124_INH_CANARY", NULL);
        g_ret = 1; g_err = 0;
        ROW("inh=%d/%d/%d/%d clean=%d/%d/%d/%d dn=%d/%s cn=%d/%s ct=%d/%s",
            ok1, has1, sr1, d1, ok0, has0, sr0, d0,
            dn, fmt_err(edn, sdn), cn, fmt_err(ecn, scn), ct, fmt_err(ect, sct));
    }

    if (CASE("S124-GHD-50.userenv_profile_dir")) {
        typedef BOOL (WINAPI *fn_gupw)(HANDLE, WCHAR *, DWORD *);
        typedef BOOL (WINAPI *fn_gupa)(HANDLE, char *, DWORD *);
        typedef BOOL (WINAPI *fn_gall)(WCHAR *, DWORD *);
        fn_gupw gupw = hue ? (fn_gupw)GET(hue, "GetUserProfileDirectoryW") : NULL;
        fn_gupa gupa = hue ? (fn_gupa)GET(hue, "GetUserProfileDirectoryA") : NULL;
        fn_gall gall = hue ? (fn_gall)GET(hue, "GetAllUsersProfileDirectoryW") : NULL;
        HANDLE tok = NULL;
        WCHAR wb[512]; char ab[512];
        BOOL rw0 = 0, rw3 = 0, rwf = 0, ra0 = 0, ra3 = 0, raf = 0, rnt = 0, rns = 0, rall0 = 0, rall1 = 0;
        DWORD ew0 = S124_SENTINEL, ew3 = S124_SENTINEL, ea0 = S124_SENTINEL, ea3 = S124_SENTINEL;
        DWORD ent = S124_SENTINEL, ens = S124_SENTINEL, eall0 = S124_SENTINEL;
        DWORD sz0 = 0, sz3 = 3, szf = 0, sza0 = 0, sza3 = 3, asz = 0;
        int wlen_eq = 0;
        char sw0[16], sw3[16], sa0[16], sa3[16], snt[16], sns[16], sall[16];

        if (opt && gupw && gupa && gall && opt(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            SetLastError(S124_SENTINEL); rw0 = gupw(tok, NULL, &sz0); ew0 = GetLastError();
            SetLastError(S124_SENTINEL); rw3 = gupw(tok, wb, &sz3); ew3 = GetLastError();
            if (sz0 > 0 && sz0 < 512) {
                szf = sz0; rwf = gupw(tok, wb, &szf);
                wlen_eq = (rwf && wcslen(wb) + 1 == szf);
            }
            SetLastError(S124_SENTINEL); ra0 = gupa(tok, NULL, &sza0); ea0 = GetLastError();
            SetLastError(S124_SENTINEL); ra3 = gupa(tok, ab, &sza3); ea3 = GetLastError();
            if (sza3 > 0 && sza3 < 512) { DWORD af = sza3; raf = gupa(tok, ab, &af); }

            szf = 512; SetLastError(S124_SENTINEL); rnt = gupw(NULL, wb, &szf); ent = GetLastError();
            SetLastError(S124_SENTINEL); rns = gupw(tok, wb, NULL); ens = GetLastError();

            asz = 0; SetLastError(S124_SENTINEL); rall0 = gall(NULL, &asz); eall0 = GetLastError();
            if (asz > 0 && asz < 512) { DWORD af = asz; rall1 = gall(wb, &af); }
            CloseHandle(tok);
        }
        g_ret = 1; g_err = 0;
        ROW("w=%d/%s,%d/%s/%d,%d/%d a0=%d/%s/%d a3=%d/%s/%d err=%d/%s,%d/%s all=%d/%s/%d",
            rw0, fmt_err(ew0, sw0), rw3, fmt_err(ew3, sw3), sz3 == sz0, rwf, wlen_eq,
            ra0, fmt_err(ea0, sa0), sza0 > 0, ra3, fmt_err(ea3, sa3), raf,
            rnt, fmt_err(ent, snt), rns, fmt_err(ens, sns), rall0, fmt_err(eall0, sall), rall1);
    }

    if (CASE("S124-GHD-51.userenv_expand_appcontainer")) {
        typedef BOOL (WINAPI *fn_exw)(HANDLE, const WCHAR *, WCHAR *, DWORD);
        typedef BOOL (WINAPI *fn_exa)(HANDLE, const char *, char *, DWORD);
        typedef HRESULT (WINAPI *fn_dac)(const WCHAR *, PSID *);
        fn_exw exw = hue ? (fn_exw)GET(hue, "ExpandEnvironmentStringsForUserW") : NULL;
        fn_exa exa = hue ? (fn_exa)GET(hue, "ExpandEnvironmentStringsForUserA") : NULL;
        fn_dac dac = hue ? (fn_dac)GET(hue, "DeriveAppContainerSidFromAppContainerName") : NULL;
        HANDLE tok = NULL;
        WCHAR wb[260] = { 0 }; char ab[260] = { 0 };
        BOOL riso = 0, rsr = 0, rsm = 0, rnd = 0, rns = 0, ra = 0, rasm = 0;
        int leaked = 0, expok = 0, aceq = 0;
        DWORD esm = S124_SENTINEL, end = S124_SENTINEL, ens = S124_SENTINEL, easm = S124_SENTINEL;
        HRESULT hac1 = E_FAIL, hac2 = E_FAIL, hace = E_FAIL;
        char ssm[16], snd[16], sns[16], sasm[16];

        SetEnvironmentVariableW(L"S124_PROC_ONLY", L"leaked");
        if (opt && exw && exa && opt(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            riso = exw(NULL, L"%S124_PROC_ONLY%", wb, 64);
            leaked = (riso && wcscmp(wb, L"leaked") == 0);
            rsr = exw(tok, L"%SystemRoot%", wb, 260);
            expok = (rsr && wb[0] != L'%' && wcslen(wb) >= 3);
            SetLastError(S124_SENTINEL); rsm = exw(tok, L"%SystemRoot%", wb, 2); esm = GetLastError();
            SetLastError(S124_SENTINEL); rnd = exw(tok, L"hi", NULL, 10); end = GetLastError();
            SetLastError(S124_SENTINEL); rns = exw(tok, NULL, wb, 10); ens = GetLastError();
            ra = exa(tok, "%SystemRoot%", ab, 260);
            SetLastError(S124_SENTINEL); rasm = exa(tok, "%SystemRoot%", ab, 2); easm = GetLastError();
            CloseHandle(tok);
        }
        if (dac && eqsid && fsid) {
            PSID s1 = NULL, s2 = NULL, s3 = NULL;
            hac1 = dac(L"S124.Test.App", &s1);
            hac2 = dac(L"s124.test.app", &s2);
            if (SUCCEEDED(hac1) && SUCCEEDED(hac2) && s1 && s2) aceq = eqsid(s1, s2);
            hace = dac(L"", &s3);
            if (s1) fsid(s1);
            if (s2) fsid(s2);
            if (s3) fsid(s3);
        }
        SetEnvironmentVariableW(L"S124_PROC_ONLY", NULL);
        g_ret = 1; g_err = 0;
        ROW("iso=%d/%d sr=%d/%d sm=%d/%s nd=%d/%s ns=%d/%s a=%d/%d/%s ac=%08lX/%08lX/%d/%08lX",
            riso, leaked, rsr, expok, rsm, fmt_err(esm, ssm), rnd, fmt_err(end, snd), rns, fmt_err(ens, sns),
            ra, rasm, fmt_err(easm, sasm), (unsigned long)hac1, (unsigned long)hac2, aceq, (unsigned long)hace);
    }

    if (CASE("S124-GHD-52.winspool_default_printer")) {
        typedef BOOL (WINAPI *fn_gdpw)(WCHAR *, DWORD *);
        typedef BOOL (WINAPI *fn_gdpa)(char *, DWORD *);
        fn_gdpw gdpw = hws ? (fn_gdpw)GET(hws, "GetDefaultPrinterW") : NULL;
        fn_gdpa gdpa = hws ? (fn_gdpa)GET(hws, "GetDefaultPrinterA") : NULL;
        WCHAR wb[512]; char ab[512];
        BOOL rwn = 0, ran = 0, rw0 = 0, rw1 = 0, rwf = 0;
        DWORD ewn = S124_SENTINEL, ean = S124_SENTINEL, ew0 = S124_SENTINEL, ew1 = S124_SENTINEL;
        DWORD sz0 = 0, sz1 = 1;
        int leq = 0, aok = 0;
        char swn[16], san[16], sw0[16], sw1[16];

        if (gdpw && gdpa) {
            SetLastError(S124_SENTINEL); rwn = gdpw(wb, NULL); ewn = GetLastError();
            SetLastError(S124_SENTINEL); ran = gdpa(ab, NULL); ean = GetLastError();
            sz0 = 0; SetLastError(S124_SENTINEL); rw0 = gdpw(NULL, &sz0); ew0 = GetLastError();
            if (ew0 == 122 && sz0 > 1 && sz0 < 512) {
                sz1 = 1; SetLastError(S124_SENTINEL); rw1 = gdpw(wb, &sz1); ew1 = GetLastError();
                DWORD szf = sz0;
                rwf = gdpw(wb, &szf);
                leq = (rwf && wcslen(wb) + 1 == szf);
                DWORD sza = 0;
                if (!gdpa(NULL, &sza) && GetLastError() == 122 && sza > 1 && sza < 512)
                    aok = gdpa(ab, &sza) ? 1 : 0;
            }
        }
        g_ret = 1; g_err = 0;
        ROW("wn=%d/%s an=%d/%s w0=%d/%s/%d w1=%d/%s/%d wf=%d/%d a=%d",
            rwn, fmt_err(ewn, swn), ran, fmt_err(ean, san),
            rw0, fmt_err(ew0, sw0), sz0 > 0, rw1, fmt_err(ew1, sw1), (ew0 == 122 ? (sz1 == sz0) : 0),
            rwf, leq, aok);
    }

    if (CASE("S124-GHD-53.winspool_enum_printers")) {
        typedef BOOL (WINAPI *fn_epw)(DWORD, const WCHAR *, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
        typedef BOOL (WINAPI *fn_epa)(DWORD, const char *, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
        fn_epw epw = hws ? (fn_epw)GET(hws, "EnumPrintersW") : NULL;
        fn_epa epa = hws ? (fn_epa)GET(hws, "EnumPrintersA") : NULL;
        DWORD need = 0, ret = 0, need2 = 0, ret2 = 0;
        BOOL rl99 = 0, rl3 = 0, rnn = 0, rnr = 0, rnb = 0, rq = 0, rfull = 0, rla99 = 0;
        DWORD el99 = S124_SENTINEL, el3 = S124_SENTINEL, enn = S124_SENTINEL, enr = S124_SENTINEL;
        DWORD enb = S124_SENTINEL, eq = S124_SENTINEL, ela99 = S124_SENTINEL;
        char sl99[16], sl3[16], snn[16], snr[16], snb[16], sq[16], sla99[16];

        if (epw && epa) {
            SetLastError(S124_SENTINEL); rl99 = epw(2, NULL, 99, NULL, 0, &need, &ret); el99 = GetLastError();
            SetLastError(S124_SENTINEL); rl3  = epw(2, NULL, 3, NULL, 0, &need, &ret); el3 = GetLastError();
            SetLastError(S124_SENTINEL); rnn  = epw(2, NULL, 1, NULL, 0, NULL, &ret); enn = GetLastError();
            SetLastError(S124_SENTINEL); rnr  = epw(2, NULL, 1, NULL, 0, &need, NULL); enr = GetLastError();
            SetLastError(S124_SENTINEL); rnb  = epw(2, NULL, 1, NULL, 16, &need, &ret); enb = GetLastError();
            need = 0; ret = 0; SetLastError(S124_SENTINEL); rq = epw(2, NULL, 4, NULL, 0, &need, &ret); eq = GetLastError();
            if (eq == 122 && need > 0 && need < 1048576) {
                BYTE *b = (BYTE *)calloc(1, need);
                if (b) { rfull = epw(2, NULL, 4, b, need, &need2, &ret2); free(b); }
            }
            SetLastError(S124_SENTINEL); rla99 = epa(2, NULL, 99, NULL, 0, &need, &ret); ela99 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("l99=%d/%s l3=%d/%s nn=%d/%s nr=%d/%s nb=%d/%s l4=%d/%s/%d/%d la99=%d/%s",
            rl99, fmt_err(el99, sl99), rl3, fmt_err(el3, sl3), rnn, fmt_err(enn, snn),
            rnr, fmt_err(enr, snr), rnb, fmt_err(enb, snb), rq, fmt_err(eq, sq), rfull, ret2 > 0,
            rla99, fmt_err(ela99, sla99));
    }

    if (CASE("S124-GHD-54.winspool_open_get_printer")) {
        typedef BOOL (WINAPI *fn_op)(WCHAR *, HANDLE *, void *);
        typedef BOOL (WINAPI *fn_cp)(HANDLE);
        typedef BOOL (WINAPI *fn_gp)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);
        typedef BOOL (WINAPI *fn_epw)(DWORD, const WCHAR *, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
        fn_op op = hws ? (fn_op)GET(hws, "OpenPrinterW") : NULL;
        fn_cp cp = hws ? (fn_cp)GET(hws, "ClosePrinter") : NULL;
        fn_gp gp = hws ? (fn_gp)GET(hws, "GetPrinterW") : NULL;
        fn_epw epw = hws ? (fn_epw)GET(hws, "EnumPrintersW") : NULL;
        HANDLE h = NULL;
        static WCHAR wmiss[] = L"__S124_NO_SUCH_PRINTER__", wx[] = L"x";
        BOOL rmiss = 0, rnh = 0, rcn = 0, rcb = 0, rgl99 = 0, rgnn = 0, rg0 = 0, rgf = 0, rcl = 0;
        DWORD emiss = S124_SENTINEL, enh = S124_SENTINEL, ecn = S124_SENTINEL, ecb = S124_SENTINEL;
        DWORD egl99 = S124_SENTINEL, egnn = S124_SENTINEL, eg0 = S124_SENTINEL;
        char smiss[16], snh[16], scn[16], scb[16], sgl99[16], sgnn[16], sg0[16];

        if (op && cp && gp && epw) {
            SetLastError(S124_SENTINEL); rmiss = op(wmiss, &h, NULL); emiss = GetLastError();
            SetLastError(S124_SENTINEL); rnh = op(wx, NULL, NULL); enh = GetLastError();
            SetLastError(S124_SENTINEL); rcn = cp(NULL); ecn = GetLastError();
            SetLastError(S124_SENTINEL); rcb = cp((HANDLE)(ULONG_PTR)0x12345); ecb = GetLastError();

            DWORD need = 0, ret = 0;
            if (!epw(2, NULL, 4, NULL, 0, &need, &ret) && GetLastError() == 122 && need > 0 && need < 1048576) {
                BYTE *b = (BYTE *)calloc(1, need);
                if (b && epw(2, NULL, 4, b, need, &need, &ret) && ret > 0) {
                    /* PRINTER_INFO_4W starts with LPWSTR pPrinterName */
                    WCHAR *pname = *(WCHAR **)b;
                    HANDLE hp = NULL;
                    if (pname && op(pname, &hp, NULL) && hp) {
                        DWORD gn = 0;
                        SetLastError(S124_SENTINEL); rgl99 = gp(hp, 99, NULL, 0, &gn); egl99 = GetLastError();
                        SetLastError(S124_SENTINEL); rgnn  = gp(hp, 2, NULL, 0, NULL); egnn = GetLastError();
                        gn = 0; SetLastError(S124_SENTINEL); rg0 = gp(hp, 2, NULL, 0, &gn); eg0 = GetLastError();
                        if (eg0 == 122 && gn > 0 && gn < 1048576) {
                            BYTE *pb = (BYTE *)calloc(1, gn);
                            if (pb) { rgf = gp(hp, 2, pb, gn, &gn); free(pb); }
                        }
                        rcl = cp(hp);
                    }
                }
                free(b);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("miss=%d/%s nh=%d/%s cl=%d/%s,%d/%s gp=%d/%s,%d/%s,%d/%s,%d/%d",
            rmiss, fmt_err(emiss, smiss), rnh, fmt_err(enh, snh),
            rcn, fmt_err(ecn, scn), rcb, fmt_err(ecb, scb),
            rgl99, fmt_err(egl99, sgl99), rgnn, fmt_err(egnn, sgnn),
            rg0, fmt_err(eg0, sg0), rgf, rcl);
    }

    if (CASE("S124-GHD-55.wts_query_session")) {
        typedef BOOL (WINAPI *fn_qsi)(HANDLE, DWORD, int, void **, DWORD *);
        typedef void (WINAPI *fn_wfm)(void *);
        fn_qsi qsiw = hwts ? (fn_qsi)GET(hwts, "WTSQuerySessionInformationW") : NULL;
        fn_qsi qsia = hwts ? (fn_qsi)GET(hwts, "WTSQuerySessionInformationA") : NULL;
        fn_wfm wfm = hwts ? (fn_wfm)GET(hwts, "WTSFreeMemory") : NULL;
        void *p = NULL;
        DWORD cb = 0, cb4 = 0, cb8 = 0, cb16 = 0, cb29 = 0, cb24w = 0, cb24a = 0, v4 = 0, mysid = 0xFFFFFFFFu;
        BOOL ok4 = 0, rs4 = 0, rs8 = 0, rc99 = 0, rnb = 0, rns = 0;
        DWORD es8 = S124_SENTINEL, ec99 = S124_SENTINEL, enb = S124_SENTINEL, ens = S124_SENTINEL, efn = S124_SENTINEL;
        int sideq = 0;
        char ss8[16], sc99[16], snb[16], sns[16], sfn[16];

        ProcessIdToSessionId(GetCurrentProcessId(), &mysid);
        if (qsiw && qsia && wfm) {
            ok4 = qsiw(NULL, (DWORD)-1, 4, &p, &cb4);
            if (ok4 && p) { sideq = (*(DWORD *)p == mysid); wfm(p); p = NULL; }
            if (qsiw(NULL, (DWORD)-1, 8, &p, &cb8) && p) { wfm(p); p = NULL; }
            if (qsiw(NULL, (DWORD)-1, 16, &p, &cb16) && p) { wfm(p); p = NULL; }
            if (qsiw(NULL, (DWORD)-1, 29, &p, &cb29) && p) { wfm(p); p = NULL; }
            if (qsiw(NULL, (DWORD)-1, 24, &p, &cb24w) && p) { wfm(p); p = NULL; }
            if (qsia(NULL, (DWORD)-1, 24, &p, &cb24a) && p) { wfm(p); p = NULL; }

            rs4 = qsiw(NULL, 99999u, 4, &p, &cb);
            if (rs4 && p) { v4 = *(DWORD *)p; wfm(p); p = NULL; }
            SetLastError(S124_SENTINEL); rs8 = qsiw(NULL, 99999u, 8, &p, &cb); es8 = GetLastError();
            if (p) { wfm(p); p = NULL; }
            SetLastError(S124_SENTINEL); rc99 = qsiw(NULL, (DWORD)-1, 99, &p, &cb); ec99 = GetLastError();
            SetLastError(S124_SENTINEL); rnb = qsiw(NULL, (DWORD)-1, 4, NULL, &cb); enb = GetLastError();
            SetLastError(S124_SENTINEL); rns = qsiw(NULL, (DWORD)-1, 4, &p, NULL); ens = GetLastError();
            SetLastError(S124_SENTINEL); wfm(NULL); efn = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("id=%d/%lu/%d sz=%lu/%lu/%lu/%lu/%lu b99=%d/%lu,%d/%s err=%d/%s,%d/%s,%d/%s fnull=%s",
            ok4, cb4, sideq, cb8, cb16, cb29, cb24w, cb24a,
            rs4, v4, rs8, fmt_err(es8, ss8),
            rc99, fmt_err(ec99, sc99), rnb, fmt_err(enb, snb), rns, fmt_err(ens, sns), fmt_err(efn, sfn));
    }

    if (CASE("S124-GHD-56.wts_enum_sessions")) {
        typedef BOOL (WINAPI *fn_es)(HANDLE, DWORD, DWORD, void **, DWORD *);
        typedef void (WINAPI *fn_wfm)(void *);
        typedef BOOL (WINAPI *fn_wfmx)(int, void *, ULONG);
        fn_es es = hwts ? (fn_es)GET(hwts, "WTSEnumerateSessionsW") : NULL;
        fn_wfm wfm = hwts ? (fn_wfm)GET(hwts, "WTSFreeMemory") : NULL;
        fn_wfmx wfmx = hwts ? (fn_wfmx)GET(hwts, "WTSFreeMemoryExW") : NULL;
        void *list = NULL;
        DWORD cnt = 0;
        BOOL rok = 0, rres = 0, rver = 0, rnp = 0, rfx99 = 0, rfx0 = 0;
        DWORD eres = S124_SENTINEL, ever = S124_SENTINEL, enp = S124_SENTINEL, efx99 = S124_SENTINEL;
        char sres[16], sver[16], snp[16], sfx99[16];

        if (es && wfm && wfmx) {
            rok = es(NULL, 0, 1, &list, &cnt);
            if (rok && list) { wfm(list); list = NULL; }
            SetLastError(S124_SENTINEL); rres = es(NULL, 1, 1, &list, &cnt); eres = GetLastError();
            SetLastError(S124_SENTINEL); rver = es(NULL, 0, 2, &list, &cnt); ever = GetLastError();
            SetLastError(S124_SENTINEL); rnp  = es(NULL, 0, 1, NULL, &cnt); enp = GetLastError();
            SetLastError(S124_SENTINEL); rfx99 = wfmx(99, NULL, 0); efx99 = GetLastError();
            rfx0 = wfmx(0, NULL, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d res=%d/%s ver=%d/%s np=%d/%s fx=%d/%s,%d",
            rok, cnt > 0, rres, fmt_err(eres, sres), rver, fmt_err(ever, sver),
            rnp, fmt_err(enp, snp), rfx99, fmt_err(efx99, sfx99), rfx0);
    }

    if (CASE("S124-GHD-57.powrprof_scheme_role")) {
        typedef DWORD (WINAPI *fn_pgas)(HKEY, GUID **);
        typedef int (WINAPI *fn_pr0)(void);
        typedef int (WINAPI *fn_prx)(ULONG);
        typedef BOOLEAN (WINAPI *fn_gpc)(void *);
        fn_pgas pgas = hpp ? (fn_pgas)GET(hpp, "PowerGetActiveScheme") : NULL;
        fn_pr0 pr0 = hpp ? (fn_pr0)GET(hpp, "PowerDeterminePlatformRole") : NULL;
        fn_prx prx = hpp ? (fn_prx)GET(hpp, "PowerDeterminePlatformRoleEx") : NULL;
        fn_gpc gpc = hpp ? (fn_gpc)GET(hpp, "GetPwrCapabilities") : NULL;
        GUID *g = NULL, *g2 = NULL;
        BYTE cap[76];
        DWORD rok = 999, rno = 999, rroot = 999, ecapn = S124_SENTINEL;
        int r0 = 0, r1 = 0, r2 = 0, r99 = 0;
        BOOLEAN rcap = 0, rcapn = 0;
        char scapn[16];

        if (pgas && pr0 && prx && gpc) {
            rok = pgas(NULL, &g);
            rno = pgas(NULL, NULL);
            rroot = pgas((HKEY)(ULONG_PTR)0x12345, &g2);
            if (g) LocalFree(g);
            if (g2) LocalFree(g2);
            r0 = pr0(); r1 = prx(1); r2 = prx(2); r99 = prx(99);
            rcap = gpc(cap);
            SetLastError(S124_SENTINEL); rcapn = gpc(NULL); ecapn = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("act=%lu/%d no=%lu root=%lu role=%d/%d/%d/%d cap=%d,%d/%s",
            rok, g != NULL, rno, rroot, r0 > 0, r1 > 0, r2 > 0, r99 > 0,
            (int)rcap, (int)rcapn, fmt_err(ecapn, scapn));
    }

    if (CASE("S124-GHD-58.powrprof_nt_power_info")) {
        typedef NTS (WINAPI *fn_cnpi)(int, void *, ULONG, void *, ULONG);
        fn_cnpi cnpi = hpp ? (fn_cnpi)GET(hpp, "CallNtPowerInformation") : NULL;
        SYSTEM_INFO si;
        BYTE b76[76], b32[32], b16[16], b4[4], in4[4] = { 1, 0, 0, 0 };
        NTS s4ok = -1, s4sm = -1, s4n = -1, s4in = -1;
        NTS s11sm = -1, s11n = -1, s11ok = -1;
        NTS s5ok = -1, s5sm = -1, s12ok = -1, s12sm = -1, s16ok = -1, s16sm = -1, s999 = -1;
        int cpu0 = 0;

        GetSystemInfo(&si);
        if (cnpi) {
            ULONG ncpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
            ULONG *ppi = (ULONG *)calloc(ncpus, 24);
            s4ok = cnpi(4, NULL, 0, b76, 76);
            s4sm = cnpi(4, NULL, 0, b4, 4);
            s4n  = cnpi(4, NULL, 0, NULL, 0);
            s4in = cnpi(4, in4, 4, b76, 76);

            s11sm = cnpi(11, NULL, 0, b4, 4);
            s11n  = cnpi(11, NULL, 0, NULL, 0);
            if (ppi) {
                s11ok = cnpi(11, NULL, 0, ppi, ncpus * 24);
                cpu0 = (s11ok == 0 && ppi[0] == 0 && ppi[1] > 0);
                free(ppi);
            }
            s5ok  = cnpi(5, NULL, 0, b32, 32);  s5sm  = cnpi(5, NULL, 0, b4, 4);
            s12ok = cnpi(12, NULL, 0, b16, 16); s12sm = cnpi(12, NULL, 0, b4, 4);
            s16ok = cnpi(16, NULL, 0, b4, 4);   s16sm = cnpi(16, NULL, 0, b4, 2);
            s999  = cnpi(999, NULL, 0, b16, 16);
        }
        g_ret = 1; g_err = 0;
        ROW("l4=%08lX/%08lX/%08lX/%08lX l11=%08lX/%08lX/%08lX/%d l5=%08lX/%08lX l12=%08lX/%08lX l16=%08lX/%08lX l999=%08lX",
            (unsigned long)s4ok, (unsigned long)s4sm, (unsigned long)s4n, (unsigned long)s4in,
            (unsigned long)s11sm, (unsigned long)s11n, (unsigned long)s11ok, cpu0,
            (unsigned long)s5ok, (unsigned long)s5sm, (unsigned long)s12ok, (unsigned long)s12sm,
            (unsigned long)s16ok, (unsigned long)s16sm, (unsigned long)s999);
    }

    if (CASE("S124-GHD-59.mscms_color_dir_srgb")) {
        typedef BOOL (WINAPI *fn_gcdw)(const WCHAR *, WCHAR *, DWORD *);
        typedef BOOL (WINAPI *fn_gcda)(const char *, char *, DWORD *);
        typedef BOOL (WINAPI *fn_gsc)(const WCHAR *, DWORD, WCHAR *, DWORD *);
        fn_gcdw gcdw = hmsc ? (fn_gcdw)GET(hmsc, "GetColorDirectoryW") : NULL;
        fn_gcda gcda = hmsc ? (fn_gcda)GET(hmsc, "GetColorDirectoryA") : NULL;
        fn_gsc gsc = hmsc ? (fn_gsc)GET(hmsc, "GetStandardColorSpaceProfileW") : NULL;
        WCHAR wb[512]; char ab[512];
        DWORD sz0 = 0, sz4 = 4, szf = 0, asz = 0, ssz = 0;
        BOOL rw0 = 0, rw4 = 0, rwf = 0, rwn = 0, rwm = 0, ra0 = 0, raf = 0, rs0 = 0, rsf = 0, rsb = 0;
        DWORD ew0 = S124_SENTINEL, ew4 = S124_SENTINEL, ewn = S124_SENTINEL, ewm = S124_SENTINEL;
        DWORD ea0 = S124_SENTINEL, es0 = S124_SENTINEL, esb = S124_SENTINEL;
        int wbeq = 0, abeq = 0;
        char sw0[16], sw4[16], swn[16], swm[16], sa0[16], ss0[16], ssb[16];

        if (gcdw && gcda && gsc) {
            SetLastError(S124_SENTINEL); rw0 = gcdw(NULL, NULL, &sz0); ew0 = GetLastError();
            SetLastError(S124_SENTINEL); rw4 = gcdw(NULL, wb, &sz4); ew4 = GetLastError();
            if (sz0 > 0 && sz0 <= sizeof wb) {
                szf = sz0; rwf = gcdw(NULL, wb, &szf);
                wbeq = (rwf && (wcslen(wb) + 1) * sizeof(WCHAR) == szf);
            }
            SetLastError(S124_SENTINEL); rwn = gcdw(NULL, wb, NULL); ewn = GetLastError();
            szf = sizeof wb; SetLastError(S124_SENTINEL); rwm = gcdw(L"__no_such_host_99__", wb, &szf); ewm = GetLastError();

            asz = 0; SetLastError(S124_SENTINEL); ra0 = gcda(NULL, NULL, &asz); ea0 = GetLastError();
            if (asz > 0 && asz <= sizeof ab) {
                DWORD af = asz; raf = gcda(NULL, ab, &af);
                abeq = (raf && strlen(ab) + 1 == af);
            }
            ssz = 0; SetLastError(S124_SENTINEL); rs0 = gsc(NULL, 0x73524742u, NULL, &ssz); es0 = GetLastError();
            if (ssz > 0 && ssz <= sizeof wb) { DWORD sf = ssz; rsf = gsc(NULL, 0x73524742u, wb, &sf); }
            szf = sizeof wb; SetLastError(S124_SENTINEL); rsb = gsc(NULL, 0x12345678u, wb, &szf); esb = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("w=%d/%s,%d/%s/%d,%d/%d wn=%d/%s wm=%d/%s a=%d/%s/%d/%d srgb=%d/%s/%d sbad=%d/%s",
            rw0, fmt_err(ew0, sw0), rw4, fmt_err(ew4, sw4), sz4 == sz0, rwf, wbeq,
            rwn, fmt_err(ewn, swn), rwm, fmt_err(ewm, swm),
            ra0, fmt_err(ea0, sa0), raf, abeq, rs0, fmt_err(es0, ss0), rsf, rsb, fmt_err(esb, ssb));
    }

    if (CASE("S124-GHD-60.mscms_open_icc_profile")) {
        typedef HANDLE (WINAPI *fn_ocp)(S124_PROFILE *, DWORD, DWORD, DWORD);
        typedef BOOL (WINAPI *fn_icv)(HANDLE, BOOL *);
        typedef BOOL (WINAPI *fn_gph)(HANDLE, S124_PROFILEHDR *);
        typedef BOOL (WINAPI *fn_gfh)(HANDLE, void *, DWORD *);
        typedef BOOL (WINAPI *fn_ccp)(HANDLE);
        fn_ocp ocp = hmsc ? (fn_ocp)GET(hmsc, "OpenColorProfileW") : NULL;
        fn_icv icv = hmsc ? (fn_icv)GET(hmsc, "IsColorProfileValid") : NULL;
        fn_gph gph = hmsc ? (fn_gph)GET(hmsc, "GetColorProfileHeader") : NULL;
        fn_gfh gfh = hmsc ? (fn_gfh)GET(hmsc, "GetColorProfileFromHandle") : NULL;
        fn_ccp ccp = hmsc ? (fn_ccp)GET(hmsc, "CloseColorProfile") : NULL;
        HANDLE hn = NULL, hbt = NULL, hms = NULL, hj = NULL, h = NULL;
        DWORD en = S124_SENTINEL, ebt = S124_SENTINEL, ems = S124_SENTINEL, ej = S124_SENTINEL;
        DWORD eg0 = S124_SENTINEL, ecln = S124_SENTINEL, eclb = S124_SENTINEL, gsz = 0;
        BOOL riv = 0, valid = 0, rgh = 0, rg0 = 0, rgf = 0, rcl = 0, rcln = 0, rclb = 0;
        int sigok = 0;
        char sn[16], sbt[16], sms[16], sj[16], sg0[16], scln[16], sclb[16];

        if (ocp && icv && gph && gfh && ccp) {
            static WCHAR wx[] = L"x", wmiss[] = L"C:\\__s124_no_such_icc_99__.icm";
            BYTE junk[16] = { 1, 2, 3 };
            BYTE icc[132];
            S124_PROFILE p1 = { 99, wx, 4 };
            S124_PROFILE p2 = { 1, wmiss, (DWORD)((wcslen(wmiss) + 1) * sizeof(WCHAR)) };
            S124_PROFILE p3 = { 2, junk, 16 };
            S124_PROFILE p4;

            SetLastError(S124_SENTINEL); hn  = ocp(NULL, 1, 1, 3); en = GetLastError();
            SetLastError(S124_SENTINEL); hbt = ocp(&p1, 1, 1, 3); ebt = GetLastError();
            SetLastError(S124_SENTINEL); hms = ocp(&p2, 1, 1, 3); ems = GetLastError();
            SetLastError(S124_SENTINEL); hj  = ocp(&p3, 1, 1, 3); ej = GetLastError();
            if (hn) ccp(hn);
            if (hbt) ccp(hbt);
            if (hms) ccp(hms);
            if (hj) ccp(hj);

            memset(icc, 0, sizeof icc);
            icc[3] = 132;
            memcpy(icc + 36, "acsp", 4);
            p4.dwType = 2; p4.pProfileData = icc; p4.cbDataSize = 132;
            h = ocp(&p4, 1, 1, 3);
            if (h) {
                S124_PROFILEHDR hdr;
                BYTE outb[256];
                memset(&hdr, 0, sizeof hdr);
                riv = icv(h, &valid);
                rgh = gph(h, &hdr);
                sigok = (rgh && hdr.phSignature == 0x61637370u);
                gsz = 0; SetLastError(S124_SENTINEL); rg0 = gfh(h, NULL, &gsz); eg0 = GetLastError();
                if (gsz > 0 && gsz <= sizeof outb) { DWORD f = gsz; rgf = gfh(h, outb, &f); }
                rcl = ccp(h);
            }
            SetLastError(S124_SENTINEL); rcln = ccp(NULL); ecln = GetLastError();
            SetLastError(S124_SENTINEL); rclb = ccp((HANDLE)(ULONG_PTR)0x12345); eclb = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("err=%d/%s,%d/%s,%d/%s,%d/%s icc=%d/%d/%d/%d/%d/%d/%s/%lu/%d/%d cl=%d/%s,%d/%s",
            hn == NULL, fmt_err(en, sn), hbt == NULL, fmt_err(ebt, sbt),
            hms == NULL, fmt_err(ems, sms), hj == NULL, fmt_err(ej, sj),
            h != NULL, riv, valid, rgh, sigok, rg0, fmt_err(eg0, sg0), gsz, rgf, rcl,
            rcln, fmt_err(ecln, scln), rclb, fmt_err(eclb, sclb));
    }
}

static const Group groups[] = {
    { "csr_crt1",        grp_csr_crt1,        0, 0, 15000 },
    { "csr_crt2",        grp_csr_crt2,        0, 0, 15000 },
    { "csr_sec1",        grp_csr_sec1,        0, 0, 15000 },
    { "csr_sec2",        grp_csr_sec2,        0, 0, 15000 },
    { "csr_psapi_pdh",   grp_csr_psapi_pdh,   0, 0, 15000 },
    { "csr_rpc_dns",     grp_csr_rpc_dns,     0, 0, 15000 },
    { "csr_cab_lz_svc",  grp_csr_cab_lz_svc,  0, 0, 15000 },
    { "ghd_dxgi_d3d11a", grp_ghd_dxgi_d3d11a, 0, 0, 15000 },
    { "ghd_d3d11b_d3d9", grp_ghd_d3d11b_d3d9, 0, 0, 15000 },
    { "ghd_hid_raw",     grp_ghd_hid_raw,     0, 0, 15000 },
    { "ghd_odbc",        grp_ghd_odbc,        0, 0, 15000 },
    { "ghd_ui_shell",    grp_ghd_ui_shell,    0, 0, 15000 },
    { "ghd_sys_drv",     grp_ghd_sys_drv,     0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    (void)INFO;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s124");
}
