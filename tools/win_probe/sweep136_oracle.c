/*
 * sweep136_oracle.c - Sweep 136 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Group 1 (S136-RP-01..06): S135-RP-02 FileMoniker confirmation + 5 active P0 stub boundary probes
 *     RP-01: CreateFileMoniker::CommonPrefixWith 10-pair shared-char backtrack confirmation
 *     RP-02: ntmarta.dll AccRewrite* / AccFreeIndexArray / AccProvGetCapabilities boundaries
 *     RP-03: CryptExportPublicKeyInfoFromBCryptKeyHandle (RSA-2048 & ECDSA_P256) boundaries
 *     RP-04: GDI PlgBlt rotated / sheared / degenerate / monochrome-vs-color mask boundaries
 *     RP-05: msftedit.dll EM_DISPLAYBAND / EM_FORMATRANGE + ITextServices::TxGetDropTarget
 *     RP-06: WMI IWbemServices::CreateClassEnum & ExecNotificationQuery boundaries
 *
 *   Group 2 (S136-WO-01..17): Kernel32 / Ntdll / File / Process / Thread / VM / Heap / Sync (17)
 *   Group 3 (S136-WO-18..34): Security / BCrypt / Crypt32 / Registry / NLS / UCRT / Cred (17)
 *   Group 4 (S136-WO-35..58): User32 / GDI / ComCtl32 / Shell32 / Shlwapi / DWrite (24)
 *   Group 5 (S136-WO-59..72): COM / OLE32 / OleAut32 / Variant / SafeArray / PropSys (14)
 *   Group 6 (S136-WO-73..79): WinINet / WinHTTP / Ws2_32 / WinMM / MSACM32 / Version / Rpcrt4 (7)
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
#include <aclapi.h>
#include <sddl.h>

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

#define S136_SENT 0x13672468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S136_SENT || e == SEED) { strcpy(b, "kept"); return b; }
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

static LRESULT CALLBACK s136_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s136_reg_class(const WCHAR *cls, int cb_cls, int cb_wnd, HBRUSH hbr)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = s136_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.cbClsExtra = cb_cls;
    wc.cbWndExtra = cb_wnd;
    wc.hbrBackground = hbr;
    return RegisterClassExW(&wc);
}

/* Minimal ITextHost for S136-RP-05 (x64 & x86 MSVC C11 + MinGW C11 compatible via fastcall+EDX dummy) */
#if defined(_M_IX86) || defined(__i386__)
#define S136_TC __fastcall
#define S136_EDX , void *s136_edx_
#define S136_EDX_USE (void)s136_edx_;
#define S136_EDX_CALL , NULL
#else
#define S136_TC STDMETHODCALLTYPE
#define S136_EDX
#define S136_EDX_USE
#define S136_EDX_CALL
#endif

typedef struct S136TextHost S136TextHost;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(S136TextHost *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(S136TextHost *);
    ULONG   (STDMETHODCALLTYPE *Release)(S136TextHost *);
    HDC     (S136_TC *TxGetDC)(S136TextHost * S136_EDX);
    INT     (S136_TC *TxReleaseDC)(S136TextHost * S136_EDX, HDC);
    BOOL    (S136_TC *TxShowScrollBar)(S136TextHost * S136_EDX, INT, BOOL);
    BOOL    (S136_TC *TxEnableScrollBar)(S136TextHost * S136_EDX, INT, INT);
    BOOL    (S136_TC *TxSetScrollRange)(S136TextHost * S136_EDX, INT, LONG, INT, BOOL);
    BOOL    (S136_TC *TxSetScrollPos)(S136TextHost * S136_EDX, INT, INT, BOOL);
    void    (S136_TC *TxInvalidateRect)(S136TextHost * S136_EDX, const RECT *, BOOL);
    void    (S136_TC *TxViewChange)(S136TextHost * S136_EDX, BOOL);
    BOOL    (S136_TC *TxCreateCaret)(S136TextHost * S136_EDX, HBITMAP, INT, INT);
    BOOL    (S136_TC *TxShowCaret)(S136TextHost * S136_EDX, BOOL);
    BOOL    (S136_TC *TxSetCaretPos)(S136TextHost * S136_EDX, INT, INT);
    BOOL    (S136_TC *TxSetTimer)(S136TextHost * S136_EDX, UINT, UINT);
    void    (S136_TC *TxKillTimer)(S136TextHost * S136_EDX, UINT);
    void    (S136_TC *TxScrollWindowEx)(S136TextHost * S136_EDX, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void    (S136_TC *TxSetCapture)(S136TextHost * S136_EDX, BOOL);
    void    (S136_TC *TxSetFocus)(S136TextHost * S136_EDX);
    void    (S136_TC *TxSetCursor)(S136TextHost * S136_EDX, HCURSOR, BOOL);
    BOOL    (S136_TC *TxScreenToClient)(S136TextHost * S136_EDX, POINT *);
    BOOL    (S136_TC *TxClientToScreen)(S136TextHost * S136_EDX, POINT *);
    HRESULT (S136_TC *TxActivate)(S136TextHost * S136_EDX, LONG *);
    HRESULT (S136_TC *TxDeactivate)(S136TextHost * S136_EDX, LONG);
    HRESULT (S136_TC *TxGetClientRect)(S136TextHost * S136_EDX, RECT *);
    HRESULT (S136_TC *TxGetViewInset)(S136TextHost * S136_EDX, RECT *);
    HRESULT (S136_TC *TxGetCharFormat)(S136TextHost * S136_EDX, const void **);
    HRESULT (S136_TC *TxGetParaFormat)(S136TextHost * S136_EDX, const void **);
    COLORREF(S136_TC *TxGetSysColor)(S136TextHost * S136_EDX, int);
    HRESULT (S136_TC *TxGetBackStyle)(S136TextHost * S136_EDX, int *);
    HRESULT (S136_TC *TxGetMaxLength)(S136TextHost * S136_EDX, DWORD *);
    HRESULT (S136_TC *TxGetScrollBars)(S136TextHost * S136_EDX, DWORD *);
    HRESULT (S136_TC *TxGetPasswordChar)(S136TextHost * S136_EDX, WCHAR *);
    HRESULT (S136_TC *TxGetAcceleratorPos)(S136TextHost * S136_EDX, LONG *);
    HRESULT (S136_TC *TxGetExtent)(S136TextHost * S136_EDX, SIZEL *);
    HRESULT (S136_TC *OnTxCharFormatChange)(S136TextHost * S136_EDX, const void *);
    HRESULT (S136_TC *OnTxParaFormatChange)(S136TextHost * S136_EDX, const void *);
    HRESULT (S136_TC *TxGetPropertyBits)(S136TextHost * S136_EDX, DWORD, DWORD *);
    HRESULT (S136_TC *TxNotify)(S136TextHost * S136_EDX, DWORD, void *);
    HIMC    (S136_TC *TxImmGetContext)(S136TextHost * S136_EDX);
    void    (S136_TC *TxImmReleaseContext)(S136TextHost * S136_EDX, HIMC);
    HRESULT (S136_TC *TxGetSelectionBarWidth)(S136TextHost * S136_EDX, LONG *);
} S136TextHostVtbl;

struct S136TextHost {
    const S136TextHostVtbl *vtbl;
    LONG ref;
    BYTE cf[120];
    BYTE pf[188];
};

static HRESULT STDMETHODCALLTYPE th_qi(S136TextHost *t, REFIID riid, void **ppv)
{
    static const GUID iid_th = { 0xc5bdd8d0, 0xd26e, 0x11ce, { 0xa8, 0x9e, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &iid_th)) {
        *ppv = t; t->ref++; return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE th_addref(S136TextHost *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG STDMETHODCALLTYPE th_rel(S136TextHost *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static HDC S136_TC th_getdc(S136TextHost *t S136_EDX) { (void)t; S136_EDX_USE return NULL; }
static INT S136_TC th_reldc(S136TextHost *t S136_EDX, HDC h) { (void)t; S136_EDX_USE (void)h; return 1; }
static BOOL S136_TC th_showsb(S136TextHost *t S136_EDX, INT b, BOOL s) { (void)t; S136_EDX_USE (void)b; (void)s; return FALSE; }
static BOOL S136_TC th_ensb(S136TextHost *t S136_EDX, INT b, INT a) { (void)t; S136_EDX_USE (void)b; (void)a; return FALSE; }
static BOOL S136_TC th_srange(S136TextHost *t S136_EDX, INT b, LONG mn, INT mx, BOOL r) { (void)t; S136_EDX_USE (void)b;(void)mn;(void)mx;(void)r; return FALSE; }
static BOOL S136_TC th_spos(S136TextHost *t S136_EDX, INT b, INT p, BOOL r) { (void)t; S136_EDX_USE (void)b;(void)p;(void)r; return FALSE; }
static void S136_TC th_inv(S136TextHost *t S136_EDX, const RECT *r, BOOL e) { (void)t; S136_EDX_USE (void)r;(void)e; }
static void S136_TC th_vchg(S136TextHost *t S136_EDX, BOOL u) { (void)t; S136_EDX_USE (void)u; }
static BOOL S136_TC th_ccaret(S136TextHost *t S136_EDX, HBITMAP b, INT w, INT h) { (void)t; S136_EDX_USE (void)b;(void)w;(void)h; return FALSE; }
static BOOL S136_TC th_scaret(S136TextHost *t S136_EDX, BOOL s) { (void)t; S136_EDX_USE (void)s; return FALSE; }
static BOOL S136_TC th_pcaret(S136TextHost *t S136_EDX, INT x, INT y) { (void)t; S136_EDX_USE (void)x;(void)y; return FALSE; }
static BOOL S136_TC th_stimer(S136TextHost *t S136_EDX, UINT id, UINT to) { (void)t; S136_EDX_USE (void)id;(void)to; return FALSE; }
static void S136_TC th_ktimer(S136TextHost *t S136_EDX, UINT id) { (void)t; S136_EDX_USE (void)id; }
static void S136_TC th_scroll(S136TextHost *t S136_EDX, INT dx, INT dy, const RECT *r, const RECT *c, HRGN u, RECT *ur, UINT f)
{ (void)t; S136_EDX_USE (void)dx;(void)dy;(void)r;(void)c;(void)u;(void)ur;(void)f; }
static void S136_TC th_cap(S136TextHost *t S136_EDX, BOOL c) { (void)t; S136_EDX_USE (void)c; }
static void S136_TC th_foc(S136TextHost *t S136_EDX) { (void)t; S136_EDX_USE }
static void S136_TC th_cur(S136TextHost *t S136_EDX, HCURSOR c, BOOL f) { (void)t; S136_EDX_USE (void)c;(void)f; }
static BOOL S136_TC th_s2c(S136TextHost *t S136_EDX, POINT *p) { (void)t; S136_EDX_USE (void)p; return TRUE; }
static BOOL S136_TC th_c2s(S136TextHost *t S136_EDX, POINT *p) { (void)t; S136_EDX_USE (void)p; return TRUE; }
static HRESULT S136_TC th_act(S136TextHost *t S136_EDX, LONG *o) { (void)t; S136_EDX_USE if (o) *o = 0; return S_OK; }
static HRESULT S136_TC th_deact(S136TextHost *t S136_EDX, LONG o) { (void)t; S136_EDX_USE (void)o; return S_OK; }
static HRESULT S136_TC th_crect(S136TextHost *t S136_EDX, RECT *r) { (void)t; S136_EDX_USE r->left = 0; r->top = 0; r->right = 200; r->bottom = 100; return S_OK; }
static HRESULT S136_TC th_inset(S136TextHost *t S136_EDX, RECT *r) { (void)t; S136_EDX_USE memset(r, 0, sizeof *r); return S_OK; }
static HRESULT S136_TC th_getcf(S136TextHost *t S136_EDX, const void **pp) { S136_EDX_USE *pp = t->cf; return S_OK; }
static HRESULT S136_TC th_getpf(S136TextHost *t S136_EDX, const void **pp) { S136_EDX_USE *pp = t->pf; return S_OK; }
static COLORREF S136_TC th_syscol(S136TextHost *t S136_EDX, int i) { (void)t; S136_EDX_USE return GetSysColor(i); }
static HRESULT S136_TC th_bstyle(S136TextHost *t S136_EDX, int *s) { (void)t; S136_EDX_USE *s = 1; return S_OK; }
static HRESULT S136_TC th_maxlen(S136TextHost *t S136_EDX, DWORD *l) { (void)t; S136_EDX_USE *l = 65536; return S_OK; }
static HRESULT S136_TC th_sbars(S136TextHost *t S136_EDX, DWORD *s) { (void)t; S136_EDX_USE *s = 0; return S_OK; }
static HRESULT S136_TC th_pw(S136TextHost *t S136_EDX, WCHAR *c) { (void)t; S136_EDX_USE *c = 0; return S_FALSE; }
static HRESULT S136_TC th_acc(S136TextHost *t S136_EDX, LONG *p) { (void)t; S136_EDX_USE *p = -1; return S_OK; }
static HRESULT S136_TC th_ext(S136TextHost *t S136_EDX, SIZEL *sz) { (void)t; S136_EDX_USE sz->cx = 5000; sz->cy = 2500; return S_OK; }
static HRESULT S136_TC th_cfchg(S136TextHost *t S136_EDX, const void *p) { (void)t; S136_EDX_USE (void)p; return S_OK; }
static HRESULT S136_TC th_pfchg(S136TextHost *t S136_EDX, const void *p) { (void)t; S136_EDX_USE (void)p; return S_OK; }
static HRESULT S136_TC th_props(S136TextHost *t S136_EDX, DWORD mask, DWORD *bits) { (void)t; S136_EDX_USE *bits = mask & 0x1; return S_OK; }
static HRESULT S136_TC th_notify(S136TextHost *t S136_EDX, DWORD n, void *p) { (void)t; S136_EDX_USE (void)n;(void)p; return S_OK; }
static HIMC S136_TC th_immget(S136TextHost *t S136_EDX) { (void)t; S136_EDX_USE return NULL; }
static void S136_TC th_immrel(S136TextHost *t S136_EDX, HIMC h) { (void)t; S136_EDX_USE (void)h; }
static HRESULT S136_TC th_selbar(S136TextHost *t S136_EDX, LONG *w) { (void)t; S136_EDX_USE *w = 0; return S_OK; }

static const S136TextHostVtbl g_th_vtbl = {
    th_qi, th_addref, th_rel, th_getdc, th_reldc, th_showsb, th_ensb, th_srange, th_spos,
    th_inv, th_vchg, th_ccaret, th_scaret, th_pcaret, th_stimer, th_ktimer, th_scroll,
    th_cap, th_foc, th_cur, th_s2c, th_c2s, th_act, th_deact, th_crect, th_inset,
    th_getcf, th_getpf, th_syscol, th_bstyle, th_maxlen, th_sbars, th_pw, th_acc,
    th_ext, th_cfchg, th_pfchg, th_props, th_notify, th_immget, th_immrel, th_selbar
};

/* =========================================================================
 * Group 1: s136_reprobe (S136-RP-01..06)
 * ========================================================================= */
static void grp_s136_reprobe(int arg)
{
    (void)arg;

    /* S136-RP-01: CreateFileMoniker::CommonPrefixWith 10-pair shared-char backtrack confirmation (from S135-RP-02) */
    if (CASE("S136-RP-01.ole32_file_moniker_common_prefix_char_backtrack")) {
        static const WCHAR *pairs[10][2] = {
            { L"C:\\alpha\\beta\\x",      L"C:\\alpha\\beta\\y" },
            { L"C:\\alpha\\beta\\f1",     L"C:\\alpha\\beta\\f2" },
            { L"C:\\alpha\\beta\\foo1",   L"C:\\alpha\\beta\\foo2" },
            { L"C:\\dir\\f1",             L"C:\\dir\\f2" },
            { L"C:\\f1",                  L"C:\\f2" },
            { L"C:\\x",                   L"C:\\y" },
            { L"rel\\f1",                 L"rel\\f2" },
            { L"\\\\srv\\sh\\f1",         L"\\\\srv\\sh\\f2" },
            { L"C:\\a\\bc",               L"C:\\a\\bd\\e" },
            { L"C:\\alpha\\beta\\f1.txt", L"C:\\alpha\\beta\\f2.txt" }
        };
        IBindCtx *bc = NULL;
        char out[960] = {0};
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

    /* S136-RP-02: ntmarta.dll AccRewrite* / AccFreeIndexArray / AccProvGetCapabilities boundaries */
    if (CASE("S136-RP-02.ntmarta_acc_rewrite_and_entries_edges")) {
        typedef DWORD (WINAPI *fn_get_ee)(PACL, PULONG, PEXPLICIT_ACCESSW *);
        typedef DWORD (WINAPI *fn_set_ee)(ULONG, PEXPLICIT_ACCESSW, PACL, PACL *);
        typedef DWORD (WINAPI *fn_get_hr)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
        typedef DWORD (WINAPI *fn_get_nr)(LPCWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
        typedef DWORD (WINAPI *fn_free_idx)(void *, ULONG, void *);
        typedef void  (WINAPI *fn_caps)(ULONG, PULONG);
        HMODULE hm = LoadLibraryW(L"ntmarta.dll");
        fn_get_ee p_gee = hm ? (fn_get_ee)GET(hm, "AccRewriteGetExplicitEntriesFromAcl") : NULL;
        fn_set_ee p_see = hm ? (fn_set_ee)GET(hm, "AccRewriteSetEntriesInAcl") : NULL;
        fn_get_hr p_ghr = hm ? (fn_get_hr)GET(hm, "AccRewriteGetHandleRights") : NULL;
        fn_get_nr p_gnr = hm ? (fn_get_nr)GET(hm, "AccRewriteGetNamedRights") : NULL;
        fn_free_idx p_fi = hm ? (fn_free_idx)GET(hm, "AccFreeIndexArray") : NULL;
        fn_caps p_caps = hm ? (fn_caps)GET(hm, "AccProvGetCapabilities") : NULL;
        DWORD r_gnul = 999, r_gemp = 999, r_set0 = 999, r_set1 = 999, r_g1 = 999;
        DWORD r_nr_ok = 999, r_nr_mis = 999, r_hr_ok = 999, r_hr_bad = 999, r_fi = 999;
        ULONG c0 = 99, c1 = 99, c2 = 99, caps = 0xDEADBEEFu;
        PEXPLICIT_ACCESSW ea0 = NULL, ea1 = NULL, ea2 = NULL;
        PACL acl0 = NULL, acl1 = NULL;
        BYTE acl_buf[64];
        PSID world = NULL;
        SID_IDENTIFIER_AUTHORITY wa = SECURITY_WORLD_SID_AUTHORITY;
        WCHAR fp[MAX_PATH], fmis[MAX_PATH];
        HANDLE hf = INVALID_HANDLE_VALUE;
        PSECURITY_DESCRIPTOR sd1 = NULL, sd2 = NULL, sd3 = NULL, sd4 = NULL;

        memset(acl_buf, 0, sizeof acl_buf);
        InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION);
        AllocateAndInitializeSid(&wa, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world);
        path_in(fp, L"s136_marta.txt");
        path_in(fmis, L"s136_marta_missing.txt");
        write_file_bytes(fp, "x", 1);

        if (p_gee) {
            r_gnul = p_gee(NULL, &c0, &ea0);
            if (ea0) LocalFree(ea0);
            r_gemp = p_gee((PACL)acl_buf, &c1, &ea1);
            if (ea1) LocalFree(ea1);
        }
        if (p_see && world) {
            EXPLICIT_ACCESSW ea;
            memset(&ea, 0, sizeof ea);
            ea.grfAccessPermissions = GENERIC_READ;
            ea.grfAccessMode = GRANT_ACCESS;
            ea.grfInheritance = NO_INHERITANCE;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
            ea.Trustee.ptstrName = (LPWSTR)world;
            r_set0 = p_see(0, NULL, NULL, &acl0);
            r_set1 = p_see(1, &ea, NULL, &acl1);
            if (r_set1 == 0 && acl1 && p_gee) {
                r_g1 = p_gee(acl1, &c2, &ea2);
                if (ea2) LocalFree(ea2);
            }
            if (acl0) LocalFree(acl0);
            if (acl1) LocalFree(acl1);
        }
        if (p_gnr) {
            r_nr_ok = p_gnr(fp, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd1);
            if (sd1) LocalFree(sd1);
            r_nr_mis = p_gnr(fmis, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd2);
            if (sd2) LocalFree(sd2);
        }
        if (p_ghr) {
            hf = CreateFileW(fp, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                r_hr_ok = p_ghr(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd3);
                if (sd3) LocalFree(sd3);
                CloseHandle(hf);
            }
            r_hr_bad = p_ghr((HANDLE)(ULONG_PTR)0x12340, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd4);
            if (sd4) LocalFree(sd4);
        }
        if (p_fi) r_fi = p_fi(NULL, 0, NULL);
        if (p_caps) p_caps(0, &caps);
        if (world) FreeSid(world);
        if (hm) FreeLibrary(hm);

        g_ret = 1; g_err = 0;
        ROW("gee=n:%lu:%lu,e:%lu:%lu,1:%lu:%lu set=%lu,%lu nr=%lu,%lu hr=%lu,%lu fi=%lu caps=%d",
            (unsigned long)r_gnul, (unsigned long)c0, (unsigned long)r_gemp, (unsigned long)c1,
            (unsigned long)r_g1, (unsigned long)c2, (unsigned long)r_set0, (unsigned long)r_set1,
            (unsigned long)r_nr_ok, (unsigned long)r_nr_mis, (unsigned long)r_hr_ok, (unsigned long)r_hr_bad,
            (unsigned long)r_fi, caps != 0xDEADBEEFu);
    }

    /* S136-RP-03: CryptExportPublicKeyInfoFromBCryptKeyHandle (RSA-2048 & ECDSA_P256) */
    if (CASE("S136-RP-03.crypt32_export_pubkey_from_bcrypt_handle")) {
        typedef LONG (WINAPI *fn_open)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *fn_close)(PVOID, ULONG);
        typedef LONG (WINAPI *fn_gen)(PVOID, PVOID *, ULONG, ULONG);
        typedef LONG (WINAPI *fn_fin)(PVOID, ULONG);
        typedef LONG (WINAPI *fn_dest)(PVOID);
        typedef BOOL (WINAPI *fn_exp)(PVOID, DWORD, LPCSTR, DWORD, void *, PCERT_PUBLIC_KEY_INFO, DWORD *);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        HMODULE hcr = GetModuleHandleW(L"crypt32.dll");
        fn_open p_open = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close p_close = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_gen p_gen = hbc ? (fn_gen)GET(hbc, "BCryptGenerateKeyPair") : NULL;
        fn_fin p_fin = hbc ? (fn_fin)GET(hbc, "BCryptFinalizeKeyPair") : NULL;
        fn_dest p_dest = hbc ? (fn_dest)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_exp p_exp = hcr ? (fn_exp)GET(hcr, "CryptExportPublicKeyInfoFromBCryptKeyHandle") : NULL;
        BOOL b_rsa_q = 0, b_rsa_sm = 0, b_rsa_ok = 0, b_ec_q = 0, b_ec_ok = 0, b_nul = 0, b_enc0 = 0;
        DWORD e_sm = 0, e_nul = 0, e_enc0 = 0, cb_r = 0, cb_e = 0, cb_sm = 4;
        char oid_r[48] = "-", oid_e[48] = "-", eb[3][16];
        int pk_r = 0, pk_e = 0;

        if (p_open && p_close && p_gen && p_fin && p_dest && p_exp) {
            PVOID alg = NULL, key = NULL;
            BYTE buf[1024];
            DWORD cbn = 0;
            SetLastError(S136_SENT);
            b_nul = p_exp(NULL, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cbn);
            e_nul = GetLastError();

            if (p_open(&alg, L"RSA", NULL, 0) == 0) {
                if (p_gen(alg, &key, 1024, 0) == 0 && p_fin(key, 0) == 0) {
                    b_rsa_q = p_exp(key, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb_r);
                    SetLastError(S136_SENT);
                    b_rsa_sm = p_exp(key, X509_ASN_ENCODING, NULL, 0, NULL, (PCERT_PUBLIC_KEY_INFO)buf, &cb_sm);
                    e_sm = GetLastError();
                    SetLastError(S136_SENT);
                    b_enc0 = p_exp(key, 0, NULL, 0, NULL, NULL, &cbn);
                    e_enc0 = GetLastError();
                    if (b_rsa_q && cb_r > 0 && cb_r <= sizeof buf) {
                        DWORD c = cb_r;
                        memset(buf, 0, sizeof buf);
                        b_rsa_ok = p_exp(key, X509_ASN_ENCODING, NULL, 0, NULL, (PCERT_PUBLIC_KEY_INFO)buf, &c);
                        if (b_rsa_ok) {
                            PCERT_PUBLIC_KEY_INFO pi = (PCERT_PUBLIC_KEY_INFO)buf;
                            if (pi->Algorithm.pszObjId) snprintf(oid_r, sizeof oid_r, "%s", pi->Algorithm.pszObjId);
                            pk_r = (pi->PublicKey.cbData > 0);
                        }
                    }
                    p_dest(key);
                }
                p_close(alg, 0);
            }
            alg = NULL; key = NULL;
            if (p_open(&alg, L"ECDSA_P256", NULL, 0) == 0) {
                if (p_gen(alg, &key, 256, 0) == 0 && p_fin(key, 0) == 0) {
                    b_ec_q = p_exp(key, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb_e);
                    if (b_ec_q && cb_e > 0 && cb_e <= sizeof buf) {
                        DWORD c = cb_e;
                        memset(buf, 0, sizeof buf);
                        b_ec_ok = p_exp(key, X509_ASN_ENCODING, NULL, 0, NULL, (PCERT_PUBLIC_KEY_INFO)buf, &c);
                        if (b_ec_ok) {
                            PCERT_PUBLIC_KEY_INFO pi = (PCERT_PUBLIC_KEY_INFO)buf;
                            if (pi->Algorithm.pszObjId) snprintf(oid_e, sizeof oid_e, "%s", pi->Algorithm.pszObjId);
                            pk_e = (pi->PublicKey.cbData > 0);
                        }
                    }
                    p_dest(key);
                }
                p_close(alg, 0);
            }
        }
        if (hbc) FreeLibrary(hbc);
        g_ret = 1; g_err = 0;
        ROW("nul=%d/%s enc0=%d/%s rsa=q:%d:%d,sm:%d/%s:%d,ok:%d[%s]:%d ec=q:%d:%d,ok:%d[%s]:%d",
            b_nul, fe(e_nul, eb[0]), b_enc0, fe(e_enc0, eb[1]),
            b_rsa_q, cb_r > 0, b_rsa_sm, fe(e_sm, eb[2]), cb_sm == cb_r,
            b_rsa_ok, oid_r, pk_r, b_ec_q, cb_e > 0, b_ec_ok, oid_e, pk_e);
    }

    /* S136-RP-04: GDI PlgBlt rotated / sheared / degenerate / monochrome-vs-color mask */
    if (CASE("S136-RP-04.gdi_plgblt_rotated_sheared_degenerate_mask")) {
        BITMAPINFO bmi;
        void *sp = NULL, *dp = NULL;
        HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
        HBITMAP sb = NULL, db = NULL, osb = NULL, odb = NULL;
        HBITMAP mb1 = NULL, mb32 = NULL;
        BYTE mask_bits[16];
        POINT p_aa[3]  = { {0, 0}, {4, 0}, {0, 4} };
        POINT p_rot[3] = { {8, 0}, {8, 8}, {0, 0} }; /* 90 deg CW: src(0,0)->(8,0), src(w,0)->(8,8), src(0,h)->(0,0) */
        POINT p_shr[3] = { {2, 0}, {6, 0}, {4, 4} };
        POINT p_deg[3] = { {0, 0}, {4, 0}, {8, 0} }; /* collinear */
        BOOL r_aa = 0, r_rot = 0, r_shr = 0, r_deg = 0, r_w0 = 0, r_neg = 0, r_m1 = 0, r_m32 = 0, r_inv = 0;
        COLORREF c_rot = 0, c_m_in = 0, c_m_out = 0;
        int x, y;

        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        sb = CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &sp, NULL, 0);
        db = CreateDIBSection(ddc, &bmi, DIB_RGB_COLORS, &dp, NULL, 0);
        osb = (HBITMAP)SelectObject(sdc, sb);
        odb = (HBITMAP)SelectObject(ddc, db);

        for (y = 0; y < 16; y++)
            for (x = 0; x < 16; x++)
                SetPixel(sdc, x, y, (x < 4 && y < 4) ? RGB(0xEE, 0x22, 0x11) : RGB(0x11, 0xCC, 0x33));
        memset(dp, 0, 16 * 16 * 4);

        r_aa  = PlgBlt(ddc, p_aa, sdc, 0, 0, 4, 4, NULL, 0, 0);
        memset(dp, 0, 16 * 16 * 4);
        r_rot = PlgBlt(ddc, p_rot, sdc, 0, 0, 8, 8, NULL, 0, 0);
        c_rot = GetPixel(ddc, 6, 2); /* maps from src near (2,2) -> red */

        memset(dp, 0, 16 * 16 * 4);
        r_shr = PlgBlt(ddc, p_shr, sdc, 0, 0, 4, 4, NULL, 0, 0);
        r_deg = PlgBlt(ddc, p_deg, sdc, 0, 0, 4, 4, NULL, 0, 0);
        r_w0  = PlgBlt(ddc, p_aa, sdc, 0, 0, 0, 4, NULL, 0, 0);
        r_neg = PlgBlt(ddc, p_aa, sdc, 0, 0, -4, 4, NULL, 0, 0);

        /* 1bpp mask: bit 7 (x=0) = 1 (draw), bit 6 (x=1) = 0 (keep dest) */
        memset(mask_bits, 0x80, sizeof mask_bits);
        mb1 = CreateBitmap(8, 8, 1, 1, mask_bits);
        memset(dp, 0x55, 16 * 16 * 4);
        r_m1 = PlgBlt(ddc, p_aa, sdc, 0, 0, 4, 4, mb1, 0, 0);
        c_m_in  = GetPixel(ddc, 0, 0);
        c_m_out = GetPixel(ddc, 1, 0);

        /* Non-1bpp bitmap passed as hbmMask */
        mb32 = CreateCompatibleBitmap(sdc, 8, 8);
        r_m32 = PlgBlt(ddc, p_aa, sdc, 0, 0, 4, 4, mb32, 0, 0);
        r_inv = PlgBlt(NULL, p_aa, sdc, 0, 0, 4, 4, NULL, 0, 0);

        if (mb32) DeleteObject(mb32);
        if (mb1) DeleteObject(mb1);
        SelectObject(sdc, osb); SelectObject(ddc, odb);
        DeleteObject(sb); DeleteObject(db);
        DeleteDC(sdc); DeleteDC(ddc);

        g_ret = 1; g_err = 0;
        ROW("aa=%d rot=%d:%06lX shr=%d deg=%d w0=%d neg=%d m1=%d:%06lX,%06lX m32=%d inv=%d",
            r_aa, r_rot, (unsigned long)(c_rot & 0xFFFFFFu), r_shr, r_deg, r_w0, r_neg,
            r_m1, (unsigned long)(c_m_in & 0xFFFFFFu), (unsigned long)(c_m_out & 0xFFFFFFu), r_m32, r_inv);
    }

    /* S136-RP-05: msftedit.dll EM_DISPLAYBAND / EM_FORMATRANGE + ITextServices::TxGetDropTarget */
    if (CASE("S136-RP-05.richedit_displayband_formatrange_and_txgetdroptarget")) {
        typedef struct {
            HDC hdc; HDC hdcTarget; RECT rc; RECT rcPage; LONG cpMin; LONG cpMax;
        } S136_FR;
        typedef HRESULT (WINAPI *fn_cts)(IUnknown *, void *, IUnknown **);
        typedef HRESULT (S136_TC *fn_gdt)(void * S136_EDX, IDropTarget **);
        static const GUID iid_ts = { 0x8d33f740, 0xcf58, 0x11ce, { 0xa8, 0x9d, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
        HMODULE hre = LoadLibraryW(L"msftedit.dll");
        LRESULT db_nul = -9, db_pre = -9, fr_m = -9, fr_r = -9, db_post = -9, fr_clr = -9;
        HRESULT hr_cts = -1, hr_qi = -1, hr_dtn = -1, hr_dt = -1, hr_dt_qi = -1, hr_dl = -1;
        int dt_nz = 0;

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (hre) {
            HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"Hello Sweep136",
                WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            if (hw) {
                HDC dc = CreateCompatibleDC(NULL);
                HBITMAP bm = CreateCompatibleBitmap(dc, 200, 100);
                HBITMAP ob = (HBITMAP)SelectObject(dc, bm);
                RECT rc = { 0, 0, 2000, 1000 };
                S136_FR fr;
                memset(&fr, 0, sizeof fr);
                fr.hdc = dc; fr.hdcTarget = dc;
                fr.rc = rc; fr.rcPage = rc;
                fr.cpMin = 0; fr.cpMax = -1;
                db_nul = SendMessageW(hw, WM_USER + 51 /* EM_DISPLAYBAND */, 0, 0);
                db_pre = SendMessageW(hw, WM_USER + 51, 0, (LPARAM)&rc);
                fr_m   = SendMessageW(hw, WM_USER + 57 /* EM_FORMATRANGE */, FALSE, (LPARAM)&fr);
                fr_r   = SendMessageW(hw, WM_USER + 57, TRUE, (LPARAM)&fr);
                db_post = SendMessageW(hw, WM_USER + 51, 0, (LPARAM)&rc);
                fr_clr = SendMessageW(hw, WM_USER + 57, FALSE, 0);
                SelectObject(dc, ob); DeleteObject(bm); DeleteDC(dc);
                DestroyWindow(hw);
            }
            {
                fn_cts p_cts = (fn_cts)GET(hre, "CreateTextServices");
                if (p_cts) {
                    S136TextHost host;
                    IUnknown *punk = NULL;
                    void *ts = NULL;
                    memset(&host, 0, sizeof host);
                    host.vtbl = &g_th_vtbl;
                    host.ref = 1;
                    *(DWORD *)host.cf = 60; /* sizeof(CHARFORMATW) */
                    *(DWORD *)host.pf = 156; /* sizeof(PARAFORMATW) */
                    hr_cts = p_cts(NULL, &host, &punk);
                    if (SUCCEEDED(hr_cts) && punk) {
                        hr_qi = IUnknown_QueryInterface(punk, &iid_ts, &ts);
                        if (SUCCEEDED(hr_qi) && ts) {
                            /* ITextServices vtbl: 0..2 IUnknown, 3..17 Tx*, 18 TxGetDropTarget */
                            fn_gdt p_gdt = (fn_gdt)vtbl_of(ts)[18];
                            IDropTarget *dt = NULL;
                            hr_dtn = p_gdt(ts S136_EDX_CALL, NULL);
                            hr_dt  = p_gdt(ts S136_EDX_CALL, &dt);
                            dt_nz = (dt != NULL);
                            if (dt) {
                                IDropTarget *dt2 = NULL;
                                hr_dt_qi = IDropTarget_QueryInterface(dt, &IID_IDropTarget, (void **)&dt2);
                                if (dt2) IDropTarget_Release(dt2);
                                hr_dl = IDropTarget_DragLeave(dt);
                                IDropTarget_Release(dt);
                            }
                            com_rel(ts);
                        }
                        IUnknown_Release(punk);
                    }
                }
            }
            FreeLibrary(hre);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("db=%lld,%lld,%lld fr=%d,%d,%lld cts=%08lX,%08lX dt=n:%08lX,ok:%08lX:%d,qi:%08lX,dl:%08lX",
            (long long)db_nul, (long long)db_pre, (long long)db_post,
            fr_m > 0, fr_r > 0, (long long)fr_clr,
            (unsigned long)hr_cts, (unsigned long)hr_qi,
            (unsigned long)hr_dtn, (unsigned long)hr_dt, dt_nz,
            (unsigned long)hr_dt_qi, (unsigned long)hr_dl);
    }

    /* S136-RP-06: WMI IWbemServices::CreateClassEnum & ExecNotificationQuery boundaries */
    if (CASE("S136-RP-06.wmi_create_class_enum_and_exec_notif_query")) {
        static const GUID clsid_loc = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
        static const GUID iid_loc   = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_conn)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cce)(void *, BSTR, LONG, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_enq)(void *, BSTR, BSTR, LONG, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_next)(void *, LONG, ULONG, void **, ULONG *);
        void *loc = NULL, *svc = NULL;
        HRESULT hr_co = -1, hr_conn = -1;
        HRESULT hr_ce_nul = -1, hr_ce_ok = -1, hr_ce_nx = -1, hr_ce_mis = -1;
        HRESULT hr_nq_badl = -1, hr_nq_badq = -1, hr_nq_ok = -1, hr_nq_nul = -1;
        ULONG got = 0;

        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hr_co = CoCreateInstance(&clsid_loc, NULL, CLSCTX_INPROC_SERVER, &iid_loc, &loc);
        if (SUCCEEDED(hr_co) && loc) {
            BSTR ns = SysAllocString(L"ROOT\\CIMV2");
            fn_conn p_conn = (fn_conn)vtbl_of(loc)[3];
            hr_conn = p_conn(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            SysFreeString(ns);
            if (SUCCEEDED(hr_conn) && svc) {
                /* IWbemServices vtbl: 0..2 IUnk, 3 OpenNs, 4 CancelAsync, 5 QuerySink, 6 GetObj, 7 GetObjAsync,
                 * 8 PutClass, 9 PutClassAsync, 10 DelClass, 11 DelClassAsync, 12 CreateClassEnum, ...
                 * 20 ExecQuery, 21 ExecQueryAsync, 22 ExecNotificationQuery */
                fn_cce p_cce = (fn_cce)vtbl_of(svc)[12];
                fn_enq p_enq = (fn_enq)vtbl_of(svc)[22];
                BSTR sup = SysAllocString(L"CIM_OperatingSystem");
                BSTR mis = SysAllocString(L"NoSuchClass_S136");
                BSTR wql = SysAllocString(L"WQL");
                BSTR badl = SysAllocString(L"BOGUS");
                BSTR badq = SysAllocString(L"NOT A VALID WQL QUERY");
                BSTR goodq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'");
                void *en = NULL;

                hr_ce_nul = p_cce(svc, sup, 0, NULL, NULL);
                hr_ce_ok  = p_cce(svc, sup, 0x30 /* FORWARD_ONLY|RETURN_IMMEDIATELY */, NULL, &en);
                if (SUCCEEDED(hr_ce_ok) && en) {
                    void *obj = NULL;
                    fn_next p_nx = (fn_next)vtbl_of(en)[4];
                    hr_ce_nx = p_nx(en, 2000, 1, &obj, &got);
                    if (obj) com_rel(obj);
                    com_rel(en); en = NULL;
                }
                hr_ce_mis = p_cce(svc, mis, 0, NULL, &en);
                if (en) { com_rel(en); en = NULL; }

                hr_nq_nul  = p_enq(svc, wql, goodq, 0x30, NULL, NULL);
                hr_nq_badl = p_enq(svc, badl, goodq, 0, NULL, &en);
                if (en) { com_rel(en); en = NULL; }
                hr_nq_badq = p_enq(svc, wql, badq, 0, NULL, &en);
                if (en) { com_rel(en); en = NULL; }
                hr_nq_ok   = p_enq(svc, wql, goodq, 0x30, NULL, &en);
                if (en) { com_rel(en); en = NULL; }

                SysFreeString(sup); SysFreeString(mis);
                SysFreeString(wql); SysFreeString(badl); SysFreeString(badq); SysFreeString(goodq);
                com_rel(svc);
            }
            com_rel(loc);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("co=%08lX,%08lX ce=nul:%08lX,ok:%08lX,nx:%08lX:%lu,mis:%08lX nq=nul:%08lX,bl:%08lX,bq:%08lX,ok:%08lX",
            (unsigned long)hr_co, (unsigned long)hr_conn,
            (unsigned long)hr_ce_nul, (unsigned long)hr_ce_ok, (unsigned long)hr_ce_nx, (unsigned long)got,
            (unsigned long)hr_ce_mis, (unsigned long)hr_nq_nul, (unsigned long)hr_nq_badl,
            (unsigned long)hr_nq_badq, (unsigned long)hr_nq_ok);
    }
}

/* =========================================================================
 * Group 2: s136_nt_k32 (S136-WO-01..17)
 * ========================================================================= */
static volatile LONG g_fls_cb_cnt = 0;
static VOID WINAPI s136_fls_cb(PVOID lpFlsData)
{
    if (lpFlsData == (PVOID)(ULONG_PTR)0x136u) InterlockedIncrement(&g_fls_cb_cnt);
}
static DWORD WINAPI s136_fls_thr(LPVOID p)
{
    DWORD idx = *(DWORD *)p;
    FlsSetValue(idx, (PVOID)(ULONG_PTR)0x136u);
    return 0;
}
static volatile LONG g_apc_fired = 0;
static VOID CALLBACK s136_timer_apc(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)lo; (void)hi;
    if (arg == (LPVOID)(ULONG_PTR)0x55AAu) InterlockedIncrement(&g_apc_fired);
}
static BOOL CALLBACK s136_initonce_cb(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    int *calls = (int *)param;
    (void)io;
    (*calls)++;
    if (*calls == 1) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    *ctx = (PVOID)(ULONG_PTR)0xBEE0u;
    return TRUE;
}

static void grp_s136_nt_k32(int arg)
{
    (void)arg;

    /* S136-WO-01: GetTempFileNameW uUnique=0/nonzero/>16bit, prefix truncation/empty, missing dir */
    if (CASE("S136-WO-01.k32_temp_filename_unique_prefix_and_missing_dir")) {
        WCHAR sub[MAX_PATH], mis[MAX_PATH], out1[MAX_PATH], out2[MAX_PATH], out3[MAX_PATH], out4[MAX_PATH];
        UINT u0, u1, u2, u3, um;
        DWORD e_m = 0;
        char b2[32] = "-", b3[32] = "-", b4[32] = "-", eb[16];
        const WCHAR *p;

        path_in(sub, L"tfn_dir");
        path_in(mis, L"tfn_no_such_dir");
        CreateDirectoryW(sub, NULL);

        out1[0] = out2[0] = out3[0] = out4[0] = 0;
        u0 = GetTempFileNameW(sub, L"ABCDE", 0, out1);
        int ex0 = (u0 != 0 && GetFileAttributesW(out1) != INVALID_FILE_ATTRIBUTES);

        u1 = GetTempFileNameW(sub, L"XY", 0x1234, out2);
        int ex1 = (GetFileAttributesW(out2) != INVALID_FILE_ATTRIBUTES);
        p = wcsrchr(out2, L'\\'); w2a(p ? p + 1 : out2, b2, sizeof b2);

        u2 = GetTempFileNameW(sub, L"LONGPREFIX", 0x10055, out3);
        p = wcsrchr(out3, L'\\'); w2a(p ? p + 1 : out3, b3, sizeof b3);

        u3 = GetTempFileNameW(sub, L"", 0x000A, out4);
        p = wcsrchr(out4, L'\\'); w2a(p ? p + 1 : out4, b4, sizeof b4);

        SetLastError(S136_SENT);
        um = GetTempFileNameW(mis, L"pre", 0, out1);
        e_m = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("u0=%d:%d u1=%04X:%d[%s] u2=%04X[%s] u3=%04X[%s] mis=%u/%s",
            u0 != 0, ex0, u1, ex1, b2, u2, b3, u3, b4, um, fe(e_m, eb));
    }

    /* S136-WO-02: SearchPathW extension without dot, existing ext, semicolon list, exact buf boundary */
    if (CASE("S136-WO-02.k32_searchpath_ext_dot_null_and_shortbuf")) {
        WCHAR d1[MAX_PATH], f1[MAX_PATH], plist[MAX_PATH * 2], buf[MAX_PATH];
        WCHAR *fp = NULL;
        DWORD r_nodot, r_dot, r_hasext, r_semi, r_exact, r_short, e_nd = 0;
        char eb[16];

        path_in(d1, L"sp_dir");
        CreateDirectoryW(d1, NULL);
        _snwprintf(f1, MAX_PATH, L"%ls\\hello.txt", d1);
        write_file_bytes(f1, "hi", 2);
        _snwprintf(plist, MAX_PATH * 2, L";C:\\no_such_s136_dir;%ls", d1);

        SetLastError(S136_SENT);
        r_nodot = SearchPathW(d1, L"hello", L"txt", MAX_PATH, buf, &fp);
        e_nd = GetLastError();

        r_dot    = SearchPathW(d1, L"hello", L".txt", MAX_PATH, buf, &fp);
        int fp_ok = (r_dot > 0 && fp && wcscmp(fp, L"hello.txt") == 0);
        r_hasext = SearchPathW(d1, L"hello.txt", L".exe", MAX_PATH, buf, &fp);
        r_semi   = SearchPathW(plist, L"hello", L".txt", MAX_PATH, buf, &fp);

        r_short  = SearchPathW(d1, L"hello", L".txt", r_dot, buf, NULL);      /* exact len = too small for NUL */
        r_exact  = SearchPathW(d1, L"hello", L".txt", r_dot + 1, buf, NULL);  /* len + 1 = exact fit */

        g_ret = 1; g_err = 0;
        ROW("nd=%lu/%s dot=%d:%d he=%d semi=%d sh=%d ex=%d",
            (unsigned long)r_nodot, fe(e_nd, eb), r_dot > 0, fp_ok,
            r_hasext == r_dot, r_semi == r_dot,
            r_short == r_dot + 1, r_exact == r_dot);
    }

    /* S136-WO-03: NeedCurrentDirectoryForExePathW env var toggle & GetShortPathNameW missing/wildcard/0 */
    if (CASE("S136-WO-03.k32_need_curdir_and_get_short_path_nonexist")) {
        typedef BOOL (WINAPI *fn_ncd)(LPCWSTR);
        fn_ncd p_ncd = (fn_ncd)GET(g_k32, "NeedCurrentDirectoryForExePathW");
        BOOL n_unset_b = 0, n_unset_s = 0, n_empty_b = 0, n_empty_s = 0, n_set_b = 0, n_set_fs = 0;
        WCHAR mis[MAX_PATH], wc_p[MAX_PATH], buf[64];
        DWORD s_mis = 0, e_mis = 0, s_wc = 0, e_wc = 0, s_0 = 0, e_0 = 0;
        char eb[3][16];

        if (p_ncd) {
            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
            n_unset_b = p_ncd(L"foo.exe");
            n_unset_s = p_ncd(L"dir\\foo.exe");

            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"");
            n_empty_b = p_ncd(L"foo.exe");
            n_empty_s = p_ncd(L"dir\\foo.exe");

            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"1");
            n_set_b  = p_ncd(L"foo.exe");
            n_set_fs = p_ncd(L"dir/foo.exe");
            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
        }

        path_in(mis, L"no_such_short_s136.txt");
        path_in(wc_p, L"bad*name.txt");
        SetLastError(S136_SENT); s_mis = GetShortPathNameW(mis, buf, 64); e_mis = GetLastError();
        SetLastError(S136_SENT); s_wc  = GetShortPathNameW(wc_p, buf, 64); e_wc = GetLastError();
        SetLastError(S136_SENT); s_0   = GetShortPathNameW(g_dir, NULL, 0); e_0 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ncd=u:%d,%d e:%d,%d s:%d,%d sp=mis:%lu/%s wc:%lu/%s z:%d/%s",
            n_unset_b, n_unset_s, n_empty_b, n_empty_s, n_set_b, n_set_fs,
            (unsigned long)s_mis, fe(e_mis, eb[0]), (unsigned long)s_wc, fe(e_wc, eb[1]),
            s_0 > 0, fe(e_0, eb[2]));
    }

    /* S136-WO-04: GetFileAttributesExW bad info level + SetFileInformationByHandle Basic/EOF/Alloc/Disp/Rename */
    if (CASE("S136-WO-04.k32_file_attrs_ex_and_setfileinfo_by_handle")) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        WCHAR f1[MAX_PATH], f2[MAX_PATH];
        BOOL b_lvl = 0, b_mis = 0, b_eof = 0, b_bas = 0, b_ren = 0, b_disp = 0;
        DWORD e_lvl = 0, e_mis = 0, sz_after = 0;
        HANDLE h;
        char eb[2][16];

        path_in(f1, L"sfi_src.bin");
        path_in(f2, L"sfi_dst.bin");
        write_file_bytes(f1, "abcd", 4);

        SetLastError(S136_SENT);
        b_lvl = GetFileAttributesExW(f1, (GET_FILEEX_INFO_LEVELS)1, &fad);
        e_lvl = GetLastError();
        SetLastError(S136_SENT);
        b_mis = GetFileAttributesExW(f2, GetFileExInfoStandard, &fad);
        e_mis = GetLastError();

        h = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            FILE_END_OF_FILE_INFO eofi;
            FILE_BASIC_INFO bi;
            struct {
                BOOL ReplaceIfExists;
                HANDLE RootDirectory;
                DWORD FileNameLength;
                WCHAR FileName[32];
            } ri;
            FILE_DISPOSITION_INFO di;
            eofi.EndOfFile.QuadPart = 123;
            b_eof = SetFileInformationByHandle(h, FileEndOfFileInfo, &eofi, sizeof eofi);
            sz_after = GetFileSize(h, NULL);

            memset(&bi, 0, sizeof bi);
            bi.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
            b_bas = SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi);

            memset(&ri, 0, sizeof ri);
            ri.ReplaceIfExists = TRUE;
            wcscpy(ri.FileName, L"sfi_dst.bin");
            ri.FileNameLength = (DWORD)(wcslen(ri.FileName) * sizeof(WCHAR));
            b_ren = SetFileInformationByHandle(h, FileRenameInfo, &ri, (DWORD)(offsetof(FILE_RENAME_INFO, FileName) + ri.FileNameLength));

            di.DeleteFile = TRUE;
            b_disp = SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di);
            CloseHandle(h);
        }
        int gone = (GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f1) == INVALID_FILE_ATTRIBUTES);

        g_ret = 1; g_err = 0;
        ROW("lvl=%d/%s mis=%d/%s eof=%d:%lu bas=%d ren=%d disp=%d gone=%d",
            b_lvl, fe(e_lvl, eb[0]), b_mis, fe(e_mis, eb[1]),
            b_eof, (unsigned long)sz_after, b_bas, b_ren, b_disp, gone);
    }

    /* S136-WO-05: NtCreateSection & NtMapViewOfSection subtle error precedence */
    if (CASE("S136-WO-05.nt_create_section_and_map_view_error_precedence")) {
        typedef NTS (WINAPI *fn_cs)(PHANDLE, ACCESS_MASK, OAttr *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
        typedef NTS (WINAPI *fn_mv)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
        typedef NTS (WINAPI *fn_uv)(HANDLE, PVOID);
        fn_cs p_cs = (fn_cs)GET(g_nt, "NtCreateSection");
        fn_mv p_mv = (fn_mv)GET(g_nt, "NtMapViewOfSection");
        fn_uv p_uv = (fn_uv)GET(g_nt, "NtUnmapViewOfSection");
        NTS s_z = -1, s_conf = -1, s_p0 = -1, s_a0 = -1, s_ok = -1;
        NTS s_unal = -1, s_inh = -1, s_prot = -1, s_map = -1;
        HANDLE h0 = NULL, h1 = NULL;
        LARGE_INTEGER sz0, sz4k, off;
        PVOID base = NULL;
        SIZE_T vsz = 0;

        sz0.QuadPart = 0;
        sz4k.QuadPart = 4096;
        if (p_cs && p_mv && p_uv) {
            s_z    = p_cs(&h0, SECTION_ALL_ACCESS, NULL, &sz0, PAGE_READWRITE, SEC_COMMIT, NULL);
            if (h0) { CloseHandle(h0); h0 = NULL; }
            s_conf = p_cs(&h0, SECTION_ALL_ACCESS, NULL, &sz4k, PAGE_READWRITE, SEC_COMMIT | SEC_RESERVE, NULL);
            if (h0) { CloseHandle(h0); h0 = NULL; }
            s_p0   = p_cs(&h0, SECTION_ALL_ACCESS, NULL, &sz4k, 0, SEC_COMMIT, NULL);
            if (h0) { CloseHandle(h0); h0 = NULL; }
            s_a0   = p_cs(&h0, SECTION_ALL_ACCESS, NULL, &sz4k, PAGE_READWRITE, 0, NULL);
            if (h0) { CloseHandle(h0); h0 = NULL; }

            s_ok   = p_cs(&h1, SECTION_MAP_READ, NULL, &sz4k, PAGE_READONLY, SEC_COMMIT, NULL);
            if (s_ok == 0 && h1) {
                off.QuadPart = 123;
                base = NULL; vsz = 0;
                s_unal = p_mv(h1, GetCurrentProcess(), &base, 0, 0, &off, &vsz, 2, 0, PAGE_READONLY);
                base = NULL; vsz = 0;
                s_inh  = p_mv(h1, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 3 /* bad inherit */, 0, PAGE_READONLY);
                base = NULL; vsz = 0;
                s_prot = p_mv(h1, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
                base = NULL; vsz = 1; /* rounds up to page */
                s_map  = p_mv(h1, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
                if (s_map == 0 && base) p_uv(GetCurrentProcess(), base);
                CloseHandle(h1);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cs=z:%08lX,cf:%08lX,p0:%08lX,a0:%08lX,ok:%08lX mv=ua:%08lX,ih:%08lX,pr:%08lX,ok:%08lX:%lu",
            (unsigned long)s_z, (unsigned long)s_conf, (unsigned long)s_p0, (unsigned long)s_a0, (unsigned long)s_ok,
            (unsigned long)s_unal, (unsigned long)s_inh, (unsigned long)s_prot, (unsigned long)s_map, (unsigned long)vsz);
    }

    /* S136-WO-06: GetSystemWow64Directory2W & IsWow64Process2 */
    if (CASE("S136-WO-06.k32_wow64_dir2_and_iswow64process2")) {
        typedef UINT (WINAPI *fn_d2)(LPWSTR, UINT, WORD);
        typedef BOOL (WINAPI *fn_w2)(HANDLE, USHORT *, USHORT *);
        HMODULE hkb = LoadLibraryW(L"kernelbase.dll");
        fn_d2 p_d2 = hkb ? (fn_d2)GET(hkb, "GetSystemWow64Directory2W") : NULL;
        if (!p_d2) p_d2 = (fn_d2)GET(g_k32, "GetSystemWow64Directory2W");
        fn_w2 p_w2 = (fn_w2)GET(g_k32, "IsWow64Process2");
        WCHAR buf[MAX_PATH] = {0};
        UINT d_386 = 0, d_64 = 0, d_unk = 0, d_sm = 0, d_0 = 0;
        DWORD e_64 = 0, e_unk = 0, e_bad = 0;
        BOOL w_ok = 0, w_nn = 0, w_bad = 0;
        USHORT pm = 0xFFFF, nm = 0xFFFF, pm2 = 0xFFFF;
        char eb[3][16];

        if (p_d2) {
            d_386 = p_d2(buf, MAX_PATH, IMAGE_FILE_MACHINE_I386);
            d_0   = p_d2(NULL, 0, IMAGE_FILE_MACHINE_I386);
            d_sm  = p_d2(buf, 4, IMAGE_FILE_MACHINE_I386);
            SetLastError(S136_SENT); d_64  = p_d2(buf, MAX_PATH, IMAGE_FILE_MACHINE_AMD64); e_64 = GetLastError();
            SetLastError(S136_SENT); d_unk = p_d2(buf, MAX_PATH, IMAGE_FILE_MACHINE_UNKNOWN); e_unk = GetLastError();
        }
        if (p_w2) {
            w_ok = p_w2(GetCurrentProcess(), &pm, &nm);
            w_nn = p_w2(GetCurrentProcess(), &pm2, NULL);
            SetLastError(S136_SENT);
            w_bad = p_w2((HANDLE)(ULONG_PTR)0x12340, &pm2, NULL);
            e_bad = GetLastError();
        }
        if (hkb) FreeLibrary(hkb);
        g_ret = 1; g_err = 0;
        ROW("d2=386:%d,0:%d,sm:%d,64:%u/%s,unk:%u/%s w2=ok:%d:%04X,%04X nn:%d:%04X bad:%d/%s",
            d_386 > 0, d_0 == d_386 + 1, d_sm == d_386 + 1,
            d_64, fe(e_64, eb[0]), d_unk, fe(e_unk, eb[1]),
            w_ok, pm, nm, w_nn, pm2, w_bad, fe(e_bad, eb[2]));
    }

    /* S136-WO-07: GetThreadInformation / SetThreadInformation & Set/GetThreadIdealProcessorEx */
    if (CASE("S136-WO-07.k32_thread_info_and_ideal_processor_ex")) {
        typedef BOOL (WINAPI *fn_gti)(HANDLE, int, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_sti)(HANDLE, int, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_gip)(HANDLE, PPROCESSOR_NUMBER);
        typedef BOOL (WINAPI *fn_sip)(HANDLE, PPROCESSOR_NUMBER, PPROCESSOR_NUMBER);
        fn_gti p_gti = (fn_gti)GET(g_k32, "GetThreadInformation");
        fn_sti p_sti = (fn_sti)GET(g_k32, "SetThreadInformation");
        fn_gip p_gip = (fn_gip)GET(g_k32, "GetThreadIdealProcessorEx");
        fn_sip p_sip = (fn_sip)GET(g_k32, "SetThreadIdealProcessorEx");
        DWORD mp = 99, mp_bad = 99, e_bc = 0, e_bs = 0, e_ig = 0, e_in = 0;
        BOOL g_ok = 0, s_ok = 0, g_bc = 0, s_bs = 0, ip_g = 0, ip_s = 0, ip_bg = 0, ip_bn = 0;
        PROCESSOR_NUMBER pn, prev, badg, badn;
        char eb[4][16];

        if (p_gti && p_sti) {
            g_ok = p_gti(GetCurrentThread(), 0 /* ThreadMemoryPriority */, &mp, sizeof mp);
            DWORD new_mp = 3; /* MEMORY_PRIORITY_BELOW_NORMAL */
            s_ok = p_sti(GetCurrentThread(), 0, &new_mp, sizeof new_mp);
            p_gti(GetCurrentThread(), 0, &mp_bad, sizeof mp_bad);
            p_sti(GetCurrentThread(), 0, &mp, sizeof mp); /* restore */

            SetLastError(S136_SENT); g_bc = p_gti(GetCurrentThread(), 99, &mp, sizeof mp); e_bc = GetLastError();
            SetLastError(S136_SENT); s_bs = p_sti(GetCurrentThread(), 0, &new_mp, 2); e_bs = GetLastError();
        }
        memset(&pn, 0, sizeof pn); memset(&prev, 0, sizeof prev);
        memset(&badg, 0, sizeof badg); memset(&badn, 0, sizeof badn);
        if (p_gip && p_sip) {
            ip_g = p_gip(GetCurrentThread(), &pn);
            PROCESSOR_NUMBER p0 = { 0, 0, 0 };
            ip_s = p_sip(GetCurrentThread(), &p0, &prev);
            badg.Group = 99; badg.Number = 0;
            SetLastError(S136_SENT); ip_bg = p_sip(GetCurrentThread(), &badg, NULL); e_ig = GetLastError();
            badn.Group = 0; badn.Number = 250;
            SetLastError(S136_SENT); ip_bn = p_sip(GetCurrentThread(), &badn, NULL); e_in = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("ti=g:%d:%lu,s:%d:%lu,bc:%d/%s,bs:%d/%s ip=g:%d,s:%d,bg:%d/%s,bn:%d/%s",
            g_ok, (unsigned long)mp, s_ok, (unsigned long)mp_bad,
            g_bc, fe(e_bc, eb[0]), s_bs, fe(e_bs, eb[1]),
            ip_g, ip_s, ip_bg, fe(e_ig, eb[2]), ip_bn, fe(e_in, eb[3]));
    }

    /* S136-WO-08: GetProcessMitigationPolicy invalid policy / wrong length / valid queries */
    if (CASE("S136-WO-08.k32_process_mitigation_policies_matrix")) {
        typedef BOOL (WINAPI *fn_gmp)(HANDLE, int, PVOID, SIZE_T);
        fn_gmp p_gmp = (fn_gmp)GET(g_k32, "GetProcessMitigationPolicy");
        DWORD buf[4] = {0};
        BOOL r_dep = 0, r_aslr = 0, r_dc = 0, r_sh = 0, r_badp = 0, r_len0 = 0, r_len2 = 0, r_len8 = 0, r_badh = 0;
        DWORD e_bp = 0, e_l0 = 0, e_l2 = 0, e_l8 = 0, e_bh = 0;
        char eb[5][16];

        if (p_gmp) {
            r_dep  = p_gmp(GetCurrentProcess(), 0 /* ProcessDEPPolicy */, buf, 8);
            r_aslr = p_gmp(GetCurrentProcess(), 1 /* ProcessASLRPolicy */, buf, 4);
            r_dc   = p_gmp(GetCurrentProcess(), 2 /* ProcessDynamicCodePolicy */, buf, 4);
            r_sh   = p_gmp(GetCurrentProcess(), 3 /* ProcessStrictHandleCheckPolicy */, buf, 4);
            SetLastError(S136_SENT); r_badp = p_gmp(GetCurrentProcess(), 99, buf, 4); e_bp = GetLastError();
            SetLastError(S136_SENT); r_len0 = p_gmp(GetCurrentProcess(), 1, buf, 0); e_l0 = GetLastError();
            SetLastError(S136_SENT); r_len2 = p_gmp(GetCurrentProcess(), 1, buf, 2); e_l2 = GetLastError();
            SetLastError(S136_SENT); r_len8 = p_gmp(GetCurrentProcess(), 1, buf, 8); e_l8 = GetLastError();
            SetLastError(S136_SENT); r_badh = p_gmp((HANDLE)(ULONG_PTR)0x12340, 1, buf, 4); e_bh = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d,%d,%d,%d bp=%d/%s l0=%d/%s l2=%d/%s l8=%d/%s bh=%d/%s",
            r_dep, r_aslr, r_dc, r_sh,
            r_badp, fe(e_bp, eb[0]), r_len0, fe(e_l0, eb[1]),
            r_len2, fe(e_l2, eb[2]), r_len8, fe(e_l8, eb[3]), r_badh, fe(e_bh, eb[4]));
    }

    /* S136-WO-09: RtlCompressBuffer / RtlDecompressBuffer XPRESS, XPRESS_HUFF, NONE, DEFAULT, bad format, smallbuf */
    if (CASE("S136-WO-09.nt_rtl_compress_buffer_xpress_and_chunk_edges")) {
        typedef NTS (WINAPI *fn_ws)(USHORT, PULONG, PULONG);
        typedef NTS (WINAPI *fn_cb)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
        typedef NTS (WINAPI *fn_db)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
        fn_ws p_ws = (fn_ws)GET(g_nt, "RtlGetCompressionWorkSpaceSize");
        fn_cb p_cb = (fn_cb)GET(g_nt, "RtlCompressBuffer");
        fn_db p_db = (fn_db)GET(g_nt, "RtlDecompressBuffer");
        NTS s_none = -1, s_def = -1, s_bad = -1, s_x_ws = -1, s_x_c = -1, s_x_d = -1, s_xh_ws = -1, s_sm = -1;
        ULONG ws_c = 0, ws_f = 0, clen = 0, dlen = 0;
        BYTE src[256], cmp[512], dst[256];
        int i, eq = 0;

        for (i = 0; i < 256; i++) src[i] = (BYTE)('A' + (i % 4));
        if (p_ws && p_cb && p_db) {
            s_none = p_ws(0 /* NONE */, &ws_c, &ws_f);
            s_def  = p_ws(1 /* DEFAULT */, &ws_c, &ws_f);
            s_bad  = p_ws(9, &ws_c, &ws_f);
            s_x_ws = p_ws(3 /* XPRESS */, &ws_c, &ws_f);
            if (s_x_ws == 0 && ws_c > 0) {
                void *ws = HeapAlloc(GetProcessHeap(), 0, ws_c);
                if (ws) {
                    s_x_c = p_cb(3, src, sizeof src, cmp, sizeof cmp, 4096, &clen, ws);
                    s_sm  = p_cb(3, src, sizeof src, cmp, 2, 4096, &dlen, ws);
                    if (s_x_c == 0) {
                        memset(dst, 0, sizeof dst);
                        s_x_d = p_db(3, dst, sizeof dst, cmp, clen, &dlen);
                        eq = (s_x_d == 0 && dlen == sizeof src && memcmp(src, dst, sizeof src) == 0);
                    }
                    HeapFree(GetProcessHeap(), 0, ws);
                }
            }
            s_xh_ws = p_ws(4 /* XPRESS_HUFF */, &ws_c, &ws_f);
        }
        g_ret = 1; g_err = 0;
        ROW("ws=n:%08lX,d:%08lX,b:%08lX,x:%08lX,xh:%08lX x=c:%08lX,sm:%08lX,d:%08lX:%d",
            (unsigned long)s_none, (unsigned long)s_def, (unsigned long)s_bad,
            (unsigned long)s_x_ws, (unsigned long)s_xh_ws,
            (unsigned long)s_x_c, (unsigned long)s_sm, (unsigned long)s_x_d, eq);
    }

    /* S136-WO-10: Private HeapCreate / HeapAlloc(0) / HeapReAlloc(IN_PLACE, ZERO_MEMORY) / Validate / Lock */
    if (CASE("S136-WO-10.k32_heap_create_alloc_realloc_size_validate_edges")) {
        HANDLE h = HeapCreate(0, 0, 0);
        void *p0 = NULL, *p1 = NULL, *p2 = NULL, *p3 = NULL;
        SIZE_T sz0 = 999, sz1 = 999;
        BOOL v_all = 0, v_p = 0, lk = 0, ulk = 0, hi_bad = 0;
        int zfill = 0;
        DWORD e_hi = 0;
        char eb[16];

        if (h) {
            p0 = HeapAlloc(h, HEAP_ZERO_MEMORY, 0);
            if (p0) sz0 = HeapSize(h, 0, p0);
            p1 = HeapAlloc(h, 0, 16);
            if (p1) {
                memset(p1, 0xAA, 16);
                p2 = HeapReAlloc(h, HEAP_ZERO_MEMORY, p1, 128);
                if (p2) {
                    int i; zfill = 1;
                    sz1 = HeapSize(h, 0, p2);
                    for (i = 16; i < 128; i++) if (((BYTE *)p2)[i] != 0) zfill = 0;
                    p3 = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p2, 32);
                    if (p3) p2 = p3;
                }
            }
            v_all = HeapValidate(h, 0, NULL);
            v_p   = p2 ? HeapValidate(h, 0, p2) : 0;
            lk    = HeapLock(h);
            ulk   = HeapUnlock(h);
            SetLastError(S136_SENT);
            hi_bad = HeapSetInformation(h, (HEAP_INFORMATION_CLASS)99, NULL, 0);
            e_hi = GetLastError();
            if (p0) HeapFree(h, 0, p0);
            if (p2) HeapFree(h, 0, p2);
            HeapDestroy(h);
        }
        g_ret = 1; g_err = 0;
        ROW("p0=%d:%lu p2=%d:%lu:%d ip=%d v=%d,%d lk=%d,%d hi=%d/%s",
            p0 != NULL, (unsigned long)sz0, p2 != NULL, (unsigned long)sz1, zfill,
            p3 != NULL, v_all, v_p, lk, ulk, hi_bad, fe(e_hi, eb));
    }

    /* S136-WO-11: VirtualAlloc / VirtualProtect / VirtualFree / VirtualQuery edge flags & errors */
    if (CASE("S136-WO-11.k32_virtual_alloc_protect_query_lock_edges")) {
        void *p_f0, *p_s0, *p = NULL;
        DWORD e_f0 = 0, e_s0 = 0, e_pn = 0, e_fr = 0, e_fc = 0, oldp = 0;
        BOOL b_pn = 0, b_g = 0, b_fr = 0, b_fc = 0, b_dc = 0, b_rel = 0;
        MEMORY_BASIC_INFORMATION mbi1, mbi2;
        char eb[5][16];

        SetLastError(S136_SENT); p_f0 = VirtualAlloc(NULL, 4096, 0, PAGE_READWRITE); e_f0 = GetLastError();
        SetLastError(S136_SENT); p_s0 = VirtualAlloc(NULL, 0, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); e_s0 = GetLastError();

        p = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memset(&mbi1, 0, sizeof mbi1); memset(&mbi2, 0, sizeof mbi2);
        if (p) {
            SetLastError(S136_SENT); b_pn = VirtualProtect(p, 4096, PAGE_READONLY, NULL); e_pn = GetLastError();
            b_g = VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            VirtualQuery(p, &mbi1, sizeof mbi1);
            SetLastError(S136_SENT); b_fr = VirtualFree(p, 4096, MEM_RELEASE); e_fr = GetLastError();
            SetLastError(S136_SENT); b_fc = VirtualFree(p, 0, MEM_RELEASE | MEM_DECOMMIT); e_fc = GetLastError();
            b_dc = VirtualFree(p, 0, MEM_DECOMMIT);
            VirtualQuery(p, &mbi2, sizeof mbi2);
            b_rel = VirtualFree(p, 0, MEM_RELEASE);
        }
        g_ret = 1; g_err = 0;
        ROW("va=f0:%d/%s,s0:%d/%s vp=n:%d/%s,g:%d:%lX vf=r:%d/%s,c:%d/%s,dc:%d:%lX,rel:%d",
            p_f0 != NULL, fe(e_f0, eb[0]), p_s0 != NULL, fe(e_s0, eb[1]),
            b_pn, fe(e_pn, eb[2]), b_g, (unsigned long)mbi1.Protect,
            b_fr, fe(e_fr, eb[3]), b_fc, fe(e_fc, eb[4]),
            b_dc, (unsigned long)mbi2.State, b_rel);
    }

    /* S136-WO-12: LockFile / UnlockFile / LockFileEx shared+shared, shared+excl conflict, 0-len, beyond EOF */
    if (CASE("S136-WO-12.k32_file_lock_unlock_ex_overlap_and_zero_len")) {
        WCHAR fp[MAX_PATH];
        HANDLE h1, h2;
        OVERLAPPED ov;
        BOOL s1 = 0, s2 = 0, ex_cf = 0, l0 = 0, u0 = 0, l_eof = 0, u_bad = 0, u1 = 0, u2 = 0;
        DWORD e_cf = 0, e_ub = 0;
        char eb[2][16];

        path_in(fp, L"s136_lock.bin");
        write_file_bytes(fp, "0123456789ABCDEF", 16);
        h1 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        h2 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            memset(&ov, 0, sizeof ov);
            s1 = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov); /* shared */
            s2 = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov); /* shared overlap */
            SetLastError(S136_SENT);
            ex_cf = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 8, 0, &ov);
            e_cf = GetLastError();
            l0 = LockFile(h1, 10, 0, 0, 0);
            u0 = UnlockFile(h1, 10, 0, 0, 0);
            l_eof = LockFile(h1, 1000, 0, 16, 0);
            SetLastError(S136_SENT);
            u_bad = UnlockFile(h1, 200, 0, 4, 0);
            e_ub = GetLastError();
            UnlockFile(h1, 1000, 0, 16, 0);
            u1 = UnlockFileEx(h1, 0, 8, 0, &ov);
            u2 = UnlockFileEx(h2, 0, 8, 0, &ov);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        g_ret = 1; g_err = 0;
        ROW("sh=%d,%d cf=%d/%s z=%d,%d eof=%d ub=%d/%s u=%d,%d",
            s1, s2, ex_cf, fe(e_cf, eb[0]), l0, u0, l_eof, u_bad, fe(e_ub, eb[1]), u1, u2);
    }

    /* S136-WO-13: CreateWaitableTimerExW / SetWaitableTimer negative period, cancel preserves signal, APC */
    if (CASE("S136-WO-13.k32_waitable_timer_manual_sync_cancel_and_apc")) {
        HANDLE hbad, ht;
        DWORD e_bf = 0, e_np = 0, e_mis = 0, w1 = 99, w2 = 99;
        BOOL b_np = 0, b_ok = 0, b_can = 0, b_apc = 0;
        LARGE_INTEGER due;
        char eb[3][16];

        SetLastError(S136_SENT);
        hbad = CreateWaitableTimerExW(NULL, NULL, 0x80, TIMER_ALL_ACCESS);
        e_bf = GetLastError();
        if (hbad) CloseHandle(hbad);

        SetLastError(S136_SENT);
        HANDLE hmis = OpenWaitableTimerW(SYNCHRONIZE, FALSE, L"NoSuchTimer_S136_XYZ");
        e_mis = GetLastError();
        if (hmis) CloseHandle(hmis);

        ht = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_MANUAL_RESET, TIMER_ALL_ACCESS);
        if (ht) {
            due.QuadPart = -10000; /* 1 ms */
            SetLastError(S136_SENT);
            b_np = SetWaitableTimer(ht, &due, -5, NULL, NULL, FALSE);
            e_np = GetLastError();

            b_ok = SetWaitableTimer(ht, &due, 0, NULL, NULL, FALSE);
            w1 = WaitForSingleObject(ht, 2000);
            b_can = CancelWaitableTimer(ht);
            w2 = WaitForSingleObject(ht, 0); /* manual-reset stays signaled after cancel! */

            g_apc_fired = 0;
            due.QuadPart = -10000;
            b_apc = SetWaitableTimer(ht, &due, 0, s136_timer_apc, (LPVOID)(ULONG_PTR)0x55AAu, FALSE);
            SleepEx(500, TRUE);
            CloseHandle(ht);
        }
        g_ret = 1; g_err = 0;
        ROW("bf=%d/%s mis=%d/%s np=%d/%s ok=%d w=%lu,can:%d,w2:%lu apc=%d:%ld",
            hbad != NULL, fe(e_bf, eb[0]), hmis != NULL, fe(e_mis, eb[1]),
            b_np, fe(e_np, eb[2]), b_ok, (unsigned long)w1, b_can, (unsigned long)w2,
            b_apc, (long)g_apc_fired);
    }

    /* S136-WO-14: SRWLock / ConditionVariable timeout / InitOnce retry / WaitOnAddress */
    if (CASE("S136-WO-14.k32_srwlock_condvar_initonce_and_waitonaddress")) {
        typedef BOOL (WINAPI *fn_woa)(volatile VOID *, PVOID, SIZE_T, DWORD);
        HMODULE hs = LoadLibraryW(L"api-ms-win-core-synch-l1-2-0.dll");
        fn_woa p_woa = hs ? (fn_woa)GET(hs, "WaitOnAddress") : NULL;
        SRWLOCK lk;
        CONDITION_VARIABLE cv;
        INIT_ONCE io;
        BOOL ex1, sh_blk, sh1, sh2, cv0, io1, io2, ioc0, ioc1;
        BOOL w_ne = 0, w_eq = 0;
        DWORD e_cv = 0, e_io1 = 0, e_ne = 0, e_eq = 0;
        int calls = 0;
        PVOID ctx = NULL, ctx2 = NULL;
        BOOL pend = FALSE;
        LONG val = 42, cmp_ne = 7, cmp_eq = 42;
        char eb[4][16];

        InitializeSRWLock(&lk);
        InitializeConditionVariable(&cv);
        ex1 = TryAcquireSRWLockExclusive(&lk);
        sh_blk = TryAcquireSRWLockShared(&lk);
        SetLastError(S136_SENT);
        cv0 = SleepConditionVariableSRW(&cv, &lk, 0, 0);
        e_cv = GetLastError();
        ReleaseSRWLockExclusive(&lk);

        sh1 = TryAcquireSRWLockShared(&lk);
        sh2 = TryAcquireSRWLockShared(&lk);
        ReleaseSRWLockShared(&lk);
        ReleaseSRWLockShared(&lk);

        InitOnceInitialize(&io);
        ioc0 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx2);
        SetLastError(S136_SENT);
        io1 = InitOnceExecuteOnce(&io, s136_initonce_cb, &calls, &ctx);
        e_io1 = GetLastError();
        io2 = InitOnceExecuteOnce(&io, s136_initonce_cb, &calls, &ctx);
        ioc1 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx2);

        if (p_woa) {
            SetLastError(S136_SENT); w_ne = p_woa(&val, &cmp_ne, 4, 0); e_ne = GetLastError();
            SetLastError(S136_SENT); w_eq = p_woa(&val, &cmp_eq, 4, 0); e_eq = GetLastError();
        }
        if (hs) FreeLibrary(hs);
        g_ret = 1; g_err = 0;
        ROW("srw=%d,%d,%d,%d cv=%d/%s io=c0:%d,1:%d/%s,2:%d:%d,c1:%d:%d woa=ne:%d/%s,eq:%d/%s",
            ex1, sh_blk, sh1, sh2, cv0, fe(e_cv, eb[0]),
            ioc0, io1, fe(e_io1, eb[1]), io2, ctx == (PVOID)(ULONG_PTR)0xBEE0u,
            ioc1, ctx2 == (PVOID)(ULONG_PTR)0xBEE0u,
            w_ne, fe(e_ne, eb[2]), w_eq, fe(e_eq, eb[3]));
    }

    /* S136-WO-15: FindFirstStreamW info/flag errors + CreateHardLinkW link count & errors */
    if (CASE("S136-WO-15.k32_file_streams_and_hardlink_edges")) {
        typedef HANDLE (WINAPI *fn_ffs)(LPCWSTR, int, LPVOID, DWORD);
        fn_ffs p_ffs = (fn_ffs)GET(g_k32, "FindFirstStreamW");
        WIN32_FIND_STREAM_DATA fsd;
        WCHAR f1[MAX_PATH], f2[MAX_PATH], fmis[MAX_PATH];
        HANDLE hs1 = INVALID_HANDLE_VALUE, hs_lvl = INVALID_HANDLE_VALUE, hs_fl = INVALID_HANDLE_VALUE;
        DWORD e_lvl = 0, e_fl = 0, e_hlm = 0, e_hle = 0, nlinks = 0;
        BOOL hl1 = 0, hl_ex = 0, hl_mis = 0;
        char sn[32] = "-", eb[4][16];

        path_in(f1, L"hl_orig.txt");
        path_in(f2, L"hl_link.txt");
        path_in(fmis, L"hl_missing.txt");
        write_file_bytes(f1, "hello", 5);

        if (p_ffs) {
            memset(&fsd, 0, sizeof fsd);
            hs1 = p_ffs(f1, 0 /* FindStreamInfoStandard */, &fsd, 0);
            if (hs1 != INVALID_HANDLE_VALUE) { w2a(fsd.cStreamName, sn, sizeof sn); FindClose(hs1); }
            SetLastError(S136_SENT); hs_lvl = p_ffs(f1, 1, &fsd, 0); e_lvl = GetLastError();
            SetLastError(S136_SENT); hs_fl  = p_ffs(f1, 0, &fsd, 1); e_fl = GetLastError();
        }
        hl1 = CreateHardLinkW(f2, f1, NULL);
        if (hl1) {
            HANDLE hf = CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            BY_HANDLE_FILE_INFORMATION bhfi;
            if (hf != INVALID_HANDLE_VALUE) {
                if (GetFileInformationByHandle(hf, &bhfi)) nlinks = bhfi.nNumberOfLinks;
                CloseHandle(hf);
            }
        }
        SetLastError(S136_SENT); hl_ex  = CreateHardLinkW(f2, f1, NULL); e_hle = GetLastError();
        SetLastError(S136_SENT); hl_mis = CreateHardLinkW(f2, fmis, NULL); e_hlm = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("fs=%d[%s],lvl:%d/%s,fl:%d/%s hl=%d:%lu,ex:%d/%s,mis:%d/%s",
            hs1 != INVALID_HANDLE_VALUE, sn,
            hs_lvl != INVALID_HANDLE_VALUE, fe(e_lvl, eb[0]),
            hs_fl != INVALID_HANDLE_VALUE, fe(e_fl, eb[1]),
            hl1, (unsigned long)nlinks, hl_ex, fe(e_hle, eb[2]), hl_mis, fe(e_hlm, eb[3]));
    }

    /* S136-WO-16: GetModuleHandleExW FROM_ADDRESS, PIN|UNCHANGED conflict, bad addr, NULL */
    if (CASE("S136-WO-16.k32_module_handle_ex_pin_from_addr_and_path_edge")) {
        HMODULE hm = NULL, hm_self = GetModuleHandleW(NULL);
        int stack_var = 0;
        BOOL b_fa, b_cf, b_bad, b_stk, b_nul, b_pm;
        DWORD e_cf = 0, e_bad = 0, e_stk = 0, e_pm = 0;
        char eb[4][16];

        b_fa = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(void *)&grp_s136_nt_k32, &hm);
        int same_fa = (b_fa && hm == hm_self);

        SetLastError(S136_SENT);
        b_cf = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            L"kernel32.dll", &hm);
        e_cf = GetLastError();

        SetLastError(S136_SENT);
        b_bad = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(ULONG_PTR)0x1000u, &hm);
        e_bad = GetLastError();

        SetLastError(S136_SENT);
        b_stk = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(void *)&stack_var, &hm);
        e_stk = GetLastError();

        hm = NULL;
        b_nul = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &hm);
        int same_nul = (b_nul && hm == hm_self);

        SetLastError(S136_SENT);
        b_pm = GetModuleHandleExW(0, L"kernel32.dll", NULL);
        e_pm = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("fa=%d:%d cf=%d/%s bad=%d/%s stk=%d/%s nul=%d:%d pm=%d/%s",
            b_fa, same_fa, b_cf, fe(e_cf, eb[0]), b_bad, fe(e_bad, eb[1]),
            b_stk, fe(e_stk, eb[2]), b_nul, same_nul, b_pm, fe(e_pm, eb[3]));
    }

    /* S136-WO-17: FlsAlloc callback on thread exit & FlsFree + TlsGetValue LastError clearing & invalid slot */
    if (CASE("S136-WO-17.k32_tls_fls_limits_and_callback_order")) {
        DWORD fls, tls;
        LONG cb_thr = 0, cb_free = 0;
        DWORD e_tg_ok = 0, e_tg_bad = 0, e_ts_bad = 0, e_ff_bad = 0;
        BOOL b_ts = 0, b_ff = 0;
        PVOID v_ok, v_bad;
        char eb[4][16];

        g_fls_cb_cnt = 0;
        fls = FlsAlloc(s136_fls_cb);
        if (fls != FLS_OUT_OF_INDEXES) {
            HANDLE th = CreateThread(NULL, 0, s136_fls_thr, &fls, 0, NULL);
            if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
            cb_thr = g_fls_cb_cnt;
            FlsSetValue(fls, (PVOID)(ULONG_PTR)0x136u);
            FlsFree(fls);
            cb_free = g_fls_cb_cnt;
        }
        SetLastError(S136_SENT); b_ff = FlsFree(0xFFFFu); e_ff_bad = GetLastError();

        tls = TlsAlloc();
        TlsSetValue(tls, (PVOID)(ULONG_PTR)0x42u);
        SetLastError(S136_SENT); v_ok = TlsGetValue(tls); e_tg_ok = GetLastError();
        TlsFree(tls);

        SetLastError(S136_SENT); v_bad = TlsGetValue(0xFFFFFFFFu); e_tg_bad = GetLastError();
        SetLastError(S136_SENT); b_ts  = TlsSetValue(0xFFFFFFFFu, NULL); e_ts_bad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("fls=thr:%ld,free:%ld,bad:%d/%s tls=ok:%d/%s,bg:%d/%s,bs:%d/%s",
            (long)cb_thr, (long)cb_free, b_ff, fe(e_ff_bad, eb[0]),
            v_ok == (PVOID)(ULONG_PTR)0x42u, fe(e_tg_ok, eb[1]),
            v_bad == NULL, fe(e_tg_bad, eb[2]), b_ts, fe(e_ts_bad, eb[3]));
    }
}

/* =========================================================================
 * Group 3: s136_sec_crypto_nls_crt (S136-WO-18..34)
 * ========================================================================= */
static void __cdecl s136_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned l, uintptr_t r)
{ (void)e; (void)f; (void)fi; (void)l; (void)r; }

static void grp_s136_sec_crypto_nls_crt(int arg)
{
    (void)arg;

    /* S136-WO-18: SDDL quirks: empty "", "D:", "D:NO_ACCESS_CONTROL", "D:P(...)", bad rev, malformed */
    if (CASE("S136-WO-18.advapi_sddl_quirks_owner_group_dacl_flags")) {
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG sdl = 0;
        BOOL b_emp, b_ed, b_nac, b_prot, b_rev0, b_rev2, b_bad;
        BOOL dp_ed = 0, dp_nac = 0;
        PACL d_ed = (PACL)1, d_nac = (PACL)1;
        BOOL df = 0;
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0, e_r0 = 0, e_r2 = 0, e_bad = 0;
        LPWSTR s_rt = NULL;
        char rt[64] = "-", eb[3][16];

        b_emp = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"", SDDL_REVISION_1, &sd, &sdl);
        if (sd) { LocalFree(sd); sd = NULL; }

        b_ed = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", SDDL_REVISION_1, &sd, NULL);
        if (b_ed && sd) { GetSecurityDescriptorDacl(sd, &dp_ed, &d_ed, &df); LocalFree(sd); sd = NULL; }

        b_nac = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:NO_ACCESS_CONTROL", SDDL_REVISION_1, &sd, NULL);
        if (b_nac && sd) { GetSecurityDescriptorDacl(sd, &dp_nac, &d_nac, &df); LocalFree(sd); sd = NULL; }

        b_prot = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL);
        if (b_prot && sd) {
            GetSecurityDescriptorControl(sd, &ctrl, &rev);
            if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s_rt, NULL) && s_rt) {
                w2a(s_rt, rt, sizeof rt);
                LocalFree(s_rt);
            }
            LocalFree(sd); sd = NULL;
        }

        SetLastError(S136_SENT); b_rev0 = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", 0, &sd, NULL); e_r0 = GetLastError();
        SetLastError(S136_SENT); b_rev2 = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", 2, &sd, NULL); e_r2 = GetLastError();
        SetLastError(S136_SENT); b_bad  = ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;BAD;;;WD)", SDDL_REVISION_1, &sd, NULL); e_bad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("emp=%d ed=%d:%d,%d nac=%d:%d,%d prot=%d:%d[%s] r0=%d/%s r2=%d/%s bad=%d/%s",
            b_emp, b_ed, dp_ed, d_ed != NULL, b_nac, dp_nac, d_nac == NULL,
            b_prot, (ctrl & SE_DACL_PROTECTED) != 0, rt,
            b_rev0, fe(e_r0, eb[0]), b_rev2, fe(e_r2, eb[1]), b_bad, fe(e_bad, eb[2]));
    }

    /* S136-WO-19: EqualDomainSid / EqualPrefixSid / GetWindowsAccountDomainSid / GetAclInformation / AddAccessAllowedAceEx */
    if (CASE("S136-WO-19.advapi_sid_equal_domain_prefix_and_acl_info_sizes")) {
        PSID s1 = NULL, s2 = NULL, s3 = NULL, sw = NULL;
        BOOL eq = 0, eq_ok1 = 0, eq_ok2 = 0, eq_nd = 0, pref1 = 0, pref2 = 0, dom_ok = 0, dom_nd = 0;
        DWORD e_nd = 0, e_dnd = 0, e_asm = 0, e_abc = 0, e_ar = 0, cb_dom = 64;
        BYTE dom_buf[64], acl_buf[128];
        ACL_SIZE_INFORMATION asi;
        ACL_REVISION_INFORMATION ari;
        BOOL gi_r = 0, gi_s = 0, gi_sm = 0, gi_bc = 0, ace_ok = 0, ace_br = 0;
        char eb[5][16];

        ConvertStringSidToSidW(L"S-1-5-21-100-200-300-500", &s1);
        ConvertStringSidToSidW(L"S-1-5-21-100-200-300-501", &s2);
        ConvertStringSidToSidW(L"S-1-5-21-100-200-999-500", &s3);
        ConvertStringSidToSidW(L"S-1-1-0", &sw);

        if (s1 && s2 && s3 && sw) {
            eq_ok1 = EqualDomainSid(s1, s2, &eq);
            int r1 = eq;
            eq = 1;
            eq_ok2 = EqualDomainSid(s1, s3, &eq);
            int r2 = eq;
            SetLastError(S136_SENT); eq_nd = EqualDomainSid(s1, sw, &eq); e_nd = GetLastError();
            pref1 = EqualPrefixSid(s1, s2);
            pref2 = EqualPrefixSid(s1, s3);
            dom_ok = GetWindowsAccountDomainSid(s1, dom_buf, &cb_dom);
            cb_dom = 64;
            SetLastError(S136_SENT); dom_nd = GetWindowsAccountDomainSid(sw, dom_buf, &cb_dom); e_dnd = GetLastError();

            InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION);
            ace_ok = AddAccessAllowedAceEx((PACL)acl_buf, ACL_REVISION, OBJECT_INHERIT_ACE, GENERIC_READ, sw);
            SetLastError(S136_SENT);
            ace_br = AddAccessAllowedAceEx((PACL)acl_buf, 99, 0, GENERIC_READ, sw);
            e_ar = GetLastError();

            gi_r = GetAclInformation((PACL)acl_buf, &ari, sizeof ari, AclRevisionInformation);
            gi_s = GetAclInformation((PACL)acl_buf, &asi, sizeof asi, AclSizeInformation);
            SetLastError(S136_SENT); gi_sm = GetAclInformation((PACL)acl_buf, &asi, 4, AclSizeInformation); e_asm = GetLastError();
            SetLastError(S136_SENT); gi_bc = GetAclInformation((PACL)acl_buf, &asi, sizeof asi, (ACL_INFORMATION_CLASS)99); e_abc = GetLastError();

            LocalFree(s1); LocalFree(s2); LocalFree(s3); LocalFree(sw);
            g_ret = 1; g_err = 0;
            ROW("ed=%d:%d,%d:%d,nd:%d/%s pf=%d,%d dom=%d:%lu,nd:%d/%s ace=%d,br:%d/%s gi=r:%d:%lu,s:%d:%lu,sm:%d/%s,bc:%d/%s",
                eq_ok1, r1, eq_ok2, r2, eq_nd, fe(e_nd, eb[0]), pref1, pref2,
                dom_ok, (unsigned long)cb_dom, dom_nd, fe(e_dnd, eb[1]),
                ace_ok, ace_br, fe(e_ar, eb[2]),
                gi_r, (unsigned long)ari.AclRevision, gi_s, (unsigned long)asi.AceCount,
                gi_sm, fe(e_asm, eb[3]), gi_bc, fe(e_abc, eb[4]));
            goto done_wo19;
        }
        g_ret = 0; g_err = 0;
        ROW("sid_fail");
    done_wo19:;
    }

    /* S136-WO-20: BCryptEncrypt / BCryptDecrypt padding, 0-byte, 16-byte, badlen, smallbuf, IV mutation, bad pad */
    if (CASE("S136-WO-20.bcrypt_encrypt_decrypt_padding_iv_edge_buffers")) {
        typedef LONG (WINAPI *fn_open)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *fn_close)(PVOID, ULONG);
        typedef LONG (WINAPI *fn_sp)(PVOID, LPCWSTR, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_gsk)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_dk)(PVOID);
        typedef LONG (WINAPI *fn_enc)(PVOID, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_open p_open = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close p_close = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_sp p_sp = hbc ? (fn_sp)GET(hbc, "BCryptSetProperty") : NULL;
        fn_gsk p_gsk = hbc ? (fn_gsk)GET(hbc, "BCryptGenerateSymmetricKey") : NULL;
        fn_dk p_dk = hbc ? (fn_dk)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_enc p_enc = hbc ? (fn_enc)GET(hbc, "BCryptEncrypt") : NULL;
        fn_enc p_dec = hbc ? (fn_enc)GET(hbc, "BCryptDecrypt") : NULL;
        LONG s_0 = -1, s_16 = -1, s_np = -1, s_q = -1, s_sm = -1, s_biv = -1, s_dec = -1, s_bpad = -1;
        ULONG cb0 = 0, cb16 = 0, cbq = 0, cbsm = 0, cbd = 0;
        int iv_mut = 0, dec_ok = 0;

        if (p_open && p_close && p_sp && p_gsk && p_dk && p_enc && p_dec) {
            PVOID alg = NULL, key = NULL;
            BYTE rawkey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            BYTE iv[16], iv_orig[16], pt[16], ct[64], out[64];
            memset(pt, 'A', sizeof pt);
            memset(iv_orig, 0x11, sizeof iv_orig);
            if (p_open(&alg, L"AES", NULL, 0) == 0) {
                p_sp(alg, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", (ULONG)sizeof(L"ChainingModeCBC"), 0);
                if (p_gsk(alg, &key, NULL, 0, rawkey, 16, 0) == 0) {
                    memcpy(iv, iv_orig, 16);
                    s_0 = p_enc(key, pt, 0, NULL, iv, 16, ct, sizeof ct, &cb0, 1 /* BCRYPT_BLOCK_PADDING */);

                    memcpy(iv, iv_orig, 16);
                    s_q = p_enc(key, pt, 16, NULL, iv, 16, NULL, 0, &cbq, 1);

                    memcpy(iv, iv_orig, 16);
                    s_sm = p_enc(key, pt, 16, NULL, iv, 16, ct, 16, &cbsm, 1);

                    memcpy(iv, iv_orig, 16);
                    s_16 = p_enc(key, pt, 16, NULL, iv, 16, ct, sizeof ct, &cb16, 1);
                    iv_mut = (memcmp(iv, iv_orig, 16) != 0);

                    memcpy(iv, iv_orig, 16);
                    s_np = p_enc(key, pt, 5, NULL, iv, 16, ct, sizeof ct, &cbsm, 0);

                    memcpy(iv, iv_orig, 16);
                    s_biv = p_enc(key, pt, 16, NULL, iv, 8, ct, sizeof ct, &cbsm, 0);

                    if (s_16 == 0) {
                        memcpy(iv, iv_orig, 16);
                        s_dec = p_dec(key, ct, cb16, NULL, iv, 16, out, sizeof out, &cbd, 1);
                        dec_ok = (s_dec == 0 && cbd == 16 && memcmp(out, pt, 16) == 0);
                        ct[cb16 - 1] ^= 0xFF; /* corrupt PKCS7 padding */
                        memcpy(iv, iv_orig, 16);
                        s_bpad = p_dec(key, ct, cb16, NULL, iv, 16, out, sizeof out, &cbd, 1);
                    }
                    p_dk(key);
                }
                p_close(alg, 0);
            }
        }
        if (hbc) FreeLibrary(hbc);
        g_ret = 1; g_err = 0;
        ROW("p0=%08lX:%lu q=%08lX:%lu sm=%08lX p16=%08lX:%lu:iv=%d np=%08lX biv=%08lX dec=%08lX:%d bpad=%08lX",
            (unsigned long)s_0, (unsigned long)cb0, (unsigned long)s_q, (unsigned long)cbq,
            (unsigned long)s_sm, (unsigned long)s_16, (unsigned long)cb16, iv_mut,
            (unsigned long)s_np, (unsigned long)s_biv, (unsigned long)s_dec, dec_ok, (unsigned long)s_bpad);
    }

    /* S136-WO-21: BCryptCreateHash BCRYPT_HASH_REUSABLE_FLAG, BCryptDuplicateHash, 0-len, post-finish, wrong cbOut */
    if (CASE("S136-WO-21.bcrypt_create_hash_reusable_dup_and_zero_len")) {
        typedef LONG (WINAPI *fn_open)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *fn_close)(PVOID, ULONG);
        typedef LONG (WINAPI *fn_ch)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_hd)(PVOID, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_fh)(PVOID, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_dup)(PVOID, PVOID *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *fn_dh)(PVOID);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_open p_open = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close p_close = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_ch p_ch = hbc ? (fn_ch)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hd p_hd = hbc ? (fn_hd)GET(hbc, "BCryptHashData") : NULL;
        fn_fh p_fh = hbc ? (fn_fh)GET(hbc, "BCryptFinishHash") : NULL;
        fn_dup p_dup = hbc ? (fn_dup)GET(hbc, "BCryptDuplicateHash") : NULL;
        fn_dh p_dh = hbc ? (fn_dh)GET(hbc, "BCryptDestroyHash") : NULL;
        LONG s_r1 = -1, s_r2 = -1, s_z = -1, s_dup = -1, s_post = -1, s_sm = -1, s_big = -1;
        int r_eq = 0, dup_diff = 0;

        if (p_open && p_close && p_ch && p_hd && p_fh && p_dup && p_dh) {
            PVOID alg = NULL, h = NULL, h2 = NULL;
            BYTE d1[32], d2[32], d3[64];
            if (p_open(&alg, L"SHA256", NULL, 0) == 0) {
                /* Reusable hash */
                if (p_ch(alg, &h, NULL, 0, NULL, 0, 0x20 /* BCRYPT_HASH_REUSABLE_FLAG */) == 0) {
                    p_hd(h, (PUCHAR)"abc", 3, 0);
                    s_r1 = p_fh(h, d1, 32, 0);
                    p_hd(h, (PUCHAR)"abc", 3, 0);
                    s_r2 = p_fh(h, d2, 32, 0);
                    r_eq = (s_r1 == 0 && s_r2 == 0 && memcmp(d1, d2, 32) == 0);
                    p_dh(h); h = NULL;
                }
                /* Non-reusable: 0-len, dup diverge, wrong finish len, post-finish */
                if (p_ch(alg, &h, NULL, 0, NULL, 0, 0) == 0) {
                    s_z = p_hd(h, NULL, 0, 0);
                    p_hd(h, (PUCHAR)"pre", 3, 0);
                    s_dup = p_dup(h, &h2, NULL, 0, 0);
                    if (s_dup == 0 && h2) {
                        p_hd(h,  (PUCHAR)"1", 1, 0);
                        p_hd(h2, (PUCHAR)"2", 1, 0);
                        s_sm  = p_fh(h2, d2, 16, 0);
                        s_big = p_fh(h2, d3, 64, 0);
                        p_fh(h2, d2, 32, 0);
                        p_fh(h,  d1, 32, 0);
                        dup_diff = (memcmp(d1, d2, 32) != 0);
                        s_post = p_hd(h, (PUCHAR)"x", 1, 0);
                        p_dh(h2);
                    }
                    p_dh(h);
                }
                p_close(alg, 0);
            }
        }
        if (hbc) FreeLibrary(hbc);
        g_ret = 1; g_err = 0;
        ROW("reuse=%08lX,%08lX:%d z=%08lX dup=%08lX:%d sm=%08lX big=%08lX post=%08lX",
            (unsigned long)s_r1, (unsigned long)s_r2, r_eq, (unsigned long)s_z,
            (unsigned long)s_dup, dup_diff, (unsigned long)s_sm, (unsigned long)s_big, (unsigned long)s_post);
    }

    /* S136-WO-22: CryptBinaryToStringW NOCRLF / NOCR / HEXRAW / 0-len / shortbuf + CryptStringToBinaryW HEX STRICT */
    if (CASE("S136-WO-22.crypt32_binary_to_string_nocrlf_lf_and_decode_strict")) {
        BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR b1[64] = {0}, b2[64] = {0}, b3[64] = {0};
        DWORD c1 = 64, c2 = 64, c3 = 64, c_sm = 3, c_z = 64, e_sm = 0, e_z = 0, e_odd = 0, e_hx = 0;
        BOOL r1, r2, r3, r_sm, r_z, d_odd, d_hx;
        BYTE out[16];
        DWORD co = 16;
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", eb[4][16];

        r1 = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b1, &c1);
        w2a(b1, s1, sizeof s1);
        r2 = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR, b2, &c2);
        int has_lf_only = (r2 && c2 >= 2 && b2[c2 - 1] == L'\n' && b2[c2 - 2] != L'\r');
        r3 = CryptBinaryToStringW(raw, 4, CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF, b3, &c3);
        w2a(b3, s3, sizeof s3);
        (void)s2;

        SetLastError(S136_SENT); r_sm = CryptBinaryToStringW(raw, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b1, &c_sm); e_sm = GetLastError();
        SetLastError(S136_SENT); r_z  = CryptBinaryToStringW(raw, 0, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b1, &c_z); e_z = GetLastError();

        co = 16; SetLastError(S136_SENT); d_odd = CryptStringToBinaryW(L"ABC", 3, CRYPT_STRING_HEXRAW, out, &co, NULL, NULL); e_odd = GetLastError();
        co = 16; SetLastError(S136_SENT); d_hx  = CryptStringToBinaryW(L"DE AD !!", 8, CRYPT_STRING_HEX | 0x20000000u /* STRICT */, out, &co, NULL, NULL); e_hx = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("b64=%d:%lu[%s] lf=%d:%lu:%d hx=%d:%lu[%s] sm=%d/%s:%lu z=%d/%s:%lu odd=%d/%s hxs=%d/%s",
            r1, (unsigned long)c1, s1, r2, (unsigned long)c2, has_lf_only,
            r3, (unsigned long)c3, s3, r_sm, fe(e_sm, eb[0]), (unsigned long)c_sm,
            r_z, fe(e_z, eb[1]), (unsigned long)c_z, d_odd, fe(e_odd, eb[2]), d_hx, fe(e_hx, eb[3]));
    }

    /* S136-WO-23: CertCreateCertificateContext errors & CertStrToNameW / CertNameToStrW flags & truncation */
    if (CASE("S136-WO-23.crypt32_cert_create_context_and_name_to_str_flags")) {
        BYTE bad_der[6] = { 0x30, 0x80, 0x02, 0x01, 0x01, 0x00 };
        PCCERT_CONTEXT cc0, cc1;
        DWORD e0 = 0, e1 = 0;
        BYTE nbuf[256];
        DWORD ncb = sizeof nbuf;
        CERT_NAME_BLOB blob;
        WCHAR s1[128] = {0}, s2[128] = {0}, s3[8] = {0};
        DWORD r_s2n, r_q, r_x500, r_rev, r_tr;
        char a1[80] = "-", a2[80] = "-", a3[16] = "-", eb[2][16];

        SetLastError(S136_SENT); cc0 = CertCreateCertificateContext(0, bad_der, sizeof bad_der); e0 = GetLastError();
        SetLastError(S136_SENT); cc1 = CertCreateCertificateContext(X509_ASN_ENCODING, bad_der, 3); e1 = GetLastError();
        if (cc0) CertFreeCertificateContext(cc0);
        if (cc1) CertFreeCertificateContext(cc1);

        r_s2n = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test, O=\"Acme, Inc\"", CERT_X500_NAME_STR, NULL, nbuf, &ncb, NULL);
        blob.cbData = ncb; blob.pbData = nbuf;
        r_q    = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, NULL, 0);
        r_x500 = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG, s1, 128);
        r_rev  = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_SIMPLE_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, s2, 128);
        r_tr   = CertNameToStrW(X509_ASN_ENCODING, &blob, CERT_X500_NAME_STR, s3, 5);
        w2a(s1, a1, sizeof a1); w2a(s2, a2, sizeof a2); w2a(s3, a3, sizeof a3);

        g_ret = 1; g_err = 0;
        ROW("cc=e0:%d/%s,tr:%d/%s s2n=%lu q=%lu x500=%lu[%s] rev=%lu[%s] tr=%lu[%s]",
            cc0 != NULL, fe(e0, eb[0]), cc1 != NULL, fe(e1, eb[1]),
            (unsigned long)r_s2n, (unsigned long)r_q,
            (unsigned long)r_x500, a1, (unsigned long)r_rev, a2, (unsigned long)r_tr, a3);
    }

    /* S136-WO-24: CryptDecodeObjectEx ALLOC/NOCOPY on OCTET_STRING, UNICODE_ANY_STRING, BITS, bad enc */
    if (CASE("S136-WO-24.crypt32_decode_object_ex_flags_and_structs")) {
        BYTE oct_der[5] = { 0x04, 0x03, 0x11, 0x22, 0x33 };
        BYTE utf_der[7] = { 0x0C, 0x05, 'H', 'e', 'l', 'l', 'o' };
        BYTE bit_der[5] = { 0x03, 0x03, 0x04, 0xAB, 0xC0 }; /* 4 unused bits */
        CRYPT_DATA_BLOB *po = NULL;
        CERT_NAME_VALUE *pu = NULL;
        CRYPT_BIT_BLOB *pb = NULL;
        DWORD cb = 0, e_enc = 0;
        BOOL b_oct, b_utf, b_bit, b_enc;
        char us[32] = "-", eb[16];

        b_oct = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, oct_der, sizeof oct_der,
            CRYPT_DECODE_ALLOC_FLAG | CRYPT_DECODE_NOCOPY_FLAG, NULL, &po, &cb);
        int oct_ok = (b_oct && po && po->cbData == 3 && po->pbData == oct_der + 2);
        if (po) LocalFree(po);

        cb = 0;
        b_utf = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_ANY_STRING, utf_der, sizeof utf_der,
            CRYPT_DECODE_ALLOC_FLAG, NULL, &pu, &cb);
        if (b_utf && pu && pu->Value.pbData) w2a((const WCHAR *)pu->Value.pbData, us, sizeof us);
        DWORD vt = (b_utf && pu) ? pu->dwValueType : 0;
        if (pu) LocalFree(pu);

        cb = 0;
        b_bit = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BITS, bit_der, sizeof bit_der,
            CRYPT_DECODE_ALLOC_FLAG, NULL, &pb, &cb);
        DWORD bcb = (b_bit && pb) ? pb->cbData : 0, b_un = (b_bit && pb) ? pb->cUnusedBits : 99;
        if (pb) LocalFree(pb);

        cb = 0; SetLastError(S136_SENT);
        b_enc = CryptDecodeObjectEx(0, X509_OCTET_STRING, oct_der, sizeof oct_der, CRYPT_DECODE_ALLOC_FLAG, NULL, &po, &cb);
        e_enc = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("oct=%d:%d utf=%d:%lu[%s] bit=%d:%lu:%lu enc0=%d/%s",
            b_oct, oct_ok, b_utf, (unsigned long)vt, us, b_bit, (unsigned long)bcb, (unsigned long)b_un,
            b_enc, fe(e_enc, eb));
    }

    /* S136-WO-25: CertOpenStore(MEMORY), CertAddEncodedCertificateToStore ADD_NEW dup, FindCertificateInStore, props */
    if (CASE("S136-WO-25.crypt32_cert_store_add_dup_find_and_props")) {
        /* Minimal valid self-contained X.509 v1 DER cert (CN=S136, valid 2020..2035, 4-byte dummy pubkey/sig) */
        static const BYTE cert_der[] = {
            0x30, 0x6F,
              0x30, 0x5A,
                0x02, 0x01, 0x01,
                0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
                0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, 'S', '1', '3', '6',
                0x30, 0x1E,
                  0x17, 0x0D, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
                  0x17, 0x0D, '3','5','0','1','0','1','0','0','0','0','0','0','Z',
                0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, 'S', '1', '3', '6',
                0x30, 0x08, 0x30, 0x02, 0x06, 0x00, 0x03, 0x02, 0x00, 0xAA,
              0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
              0x03, 0x02, 0x00, 0xBB
        };
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        PCCERT_CONTEXT c1 = NULL, cf1 = NULL, cf2 = NULL;
        BOOL a1 = 0, a_dup = 0, a_use = 0, p_s1 = 0, p_s2 = 0, p_set = 0, p_get = 0, p_del = 0;
        DWORD e_dup = 0, cb1 = 20, cb2 = 32, cbf = 64;
        BYTE h1[20], h2[32];
        WCHAR fn_in[] = L"MyFriendly", fn_out[32] = {0};
        CRYPT_DATA_BLOB fblob = { sizeof fn_in, (BYTE *)fn_in };
        char fn_a[32] = "-", eb[16];

        if (st) {
            a1 = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, cert_der, sizeof cert_der, CERT_STORE_ADD_NEW, &c1);
            SetLastError(S136_SENT);
            a_dup = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, cert_der, sizeof cert_der, CERT_STORE_ADD_NEW, NULL);
            e_dup = GetLastError();
            a_use = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, cert_der, sizeof cert_der, CERT_STORE_ADD_USE_EXISTING, NULL);
            if (c1) {
                p_s1 = CertGetCertificateContextProperty(c1, CERT_SHA1_HASH_PROP_ID, h1, &cb1);
                p_s2 = CertGetCertificateContextProperty(c1, CERT_SHA256_HASH_PROP_ID, h2, &cb2);
                p_set = CertSetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, 0, &fblob);
                p_get = CertGetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, fn_out, &cbf);
                w2a(fn_out, fn_a, sizeof fn_a);
                p_del = CertSetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL);
                DWORD cb_after = 64;
                BOOL g_after = CertGetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, fn_out, &cb_after);
                p_del = (p_del && !g_after);

                CRYPT_HASH_BLOB hb = { cb1, h1 };
                cf1 = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"S136", NULL);
                cf2 = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
                if (cf1) CertFreeCertificateContext(cf1);
                if (cf2) CertFreeCertificateContext(cf2);
                CertFreeCertificateContext(c1);
            }
            CertCloseStore(st, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("add=%d,dup:%d/%s,use:%d prop=s1:%d:%lu,s2:%d:%lu,fn:%d,%d[%s],del:%d find=%d,%d",
            a1, a_dup, fe(e_dup, eb), a_use, p_s1, (unsigned long)cb1, p_s2, (unsigned long)cb2,
            p_set, p_get, fn_a, p_del, cf1 != NULL, cf2 != NULL);
    }

    /* S136-WO-26: RegEnumKeyExW / RegEnumValueW small buffer ERROR_MORE_DATA & RegQueryInfoKeyW & VOLATILE */
    if (CASE("S136-WO-26.advapi_reg_enum_more_data_query_info_and_volatile")) {
        HKEY hk = NULL, hsub = NULL;
        DWORD disp1 = 0, disp2 = 0, nsub = 99, maxsub = 99, nval = 99, maxvn = 99, maxvd = 99;
        LONG r_c1, r_c2, r_ek_sm, r_ek_ok, r_ek_end, r_ev_smn, r_ev_smd, r_ev_ok, r_qi;
        WCHAR nbuf[32];
        DWORD nl_k1 = 3, nl_k2 = 32, nl_v1 = 3, dl_v1 = 2, nl_v2 = 32, dl_v2 = 32, vtype = 0;
        BYTE vdata[32];

        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaS136RegTest");
        r_c1 = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaS136RegTest", 0, NULL,
            REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, &disp1);
        r_c2 = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaS136RegTest\\SubKeyLong", 0, NULL,
            REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hsub, &disp2);
        if (hsub) RegCloseKey(hsub);
        if (hk) {
            RegSetValueExW(hk, L"LongValName", 0, REG_SZ, (const BYTE *)L"HelloWorld", (DWORD)sizeof(L"HelloWorld"));
            r_qi = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, &maxvn, &maxvd, NULL, NULL);
            r_ek_sm  = RegEnumKeyExW(hk, 0, nbuf, &nl_k1, NULL, NULL, NULL, NULL);
            r_ek_ok  = RegEnumKeyExW(hk, 0, nbuf, &nl_k2, NULL, NULL, NULL, NULL);
            DWORD nl3 = 32;
            r_ek_end = RegEnumKeyExW(hk, 1, nbuf, &nl3, NULL, NULL, NULL, NULL);
            r_ev_smn = RegEnumValueW(hk, 0, nbuf, &nl_v1, NULL, &vtype, vdata, &dl_v2);
            nl_v2 = 32;
            r_ev_smd = RegEnumValueW(hk, 0, nbuf, &nl_v2, NULL, &vtype, vdata, &dl_v1);
            nl_v2 = 32; dl_v2 = 32;
            r_ev_ok  = RegEnumValueW(hk, 0, nbuf, &nl_v2, NULL, &vtype, vdata, &dl_v2);
            RegCloseKey(hk);
        } else {
            r_qi = r_ek_sm = r_ek_ok = r_ek_end = r_ev_smn = r_ev_smd = r_ev_ok = -1;
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaS136RegTest");

        g_ret = 1; g_err = 0;
        ROW("cr=%ld:%lu,%ld:%lu qi=%ld:%lu,%lu,%lu,%lu,%lu ek=%ld:%lu,%ld:%lu,%ld ev=%ld:%lu,%ld:%lu,%ld:%lu,%lu",
            (long)r_c1, (unsigned long)disp1, (long)r_c2, (unsigned long)disp2,
            (long)r_qi, (unsigned long)nsub, (unsigned long)maxsub, (unsigned long)nval, (unsigned long)maxvn, (unsigned long)maxvd,
            (long)r_ek_sm, (unsigned long)nl_k1, (long)r_ek_ok, (unsigned long)nl_k2, (long)r_ek_end,
            (long)r_ev_smn, (unsigned long)nl_v1, (long)r_ev_smd, (unsigned long)dl_v1,
            (long)r_ev_ok, (unsigned long)nl_v2, (unsigned long)dl_v2);
    }

    /* S136-WO-27: LCMapStringEx Turkish I, fullwidth/halfwidth, titlecase, sortkey, conflict flags */
    if (CASE("S136-WO-27.nls_lcmapstringex_case_sortkey_and_halfwidth")) {
        WCHAR o_tr[16] = {0}, o_hw[16] = {0}, o_tc[32] = {0};
        BYTE sk[64];
        int r_tr, r_hw, r_tc, r_sk, r_sm, r_cf;
        DWORD e_sm = 0, e_cf = 0;
        WCHAR fw_src[3] = { 0xFF21, 0xFF11, 0 }; /* fullwidth A1 */
        char a_hw[16] = "-", a_tc[32] = "-", eb[2][16];

        r_tr = LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", -1, o_tr, 16, NULL, NULL, 0);
        r_hw = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_HALFWIDTH, fw_src, -1, o_hw, 16, NULL, NULL, 0);
        w2a(o_hw, a_hw, sizeof a_hw);
        r_tc = LCMapStringEx(L"en-US", 0x00000300 /* LCMAP_TITLECASE */, L"hello WORLD", -1, o_tc, 32, NULL, NULL, 0);
        w2a(o_tc, a_tc, sizeof a_tc);
        r_sk = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", -1, (LPWSTR)sk, sizeof sk, NULL, NULL, 0);
        SetLastError(S136_SENT);
        r_sm = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"abcdef", -1, o_hw, 2, NULL, NULL, 0);
        e_sm = GetLastError();
        SetLastError(S136_SENT);
        r_cf = LCMapStringEx(L"en-US", LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"abc", -1, o_hw, 16, NULL, NULL, 0);
        e_cf = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("tr=%d:%04X hw=%d[%s] tc=%d[%s] sk=%d sm=%d/%s cf=%d/%s",
            r_tr, (unsigned)o_tr[0], r_hw, a_hw, r_tc, a_tc, r_sk > 0,
            r_sm, fe(e_sm, eb[0]), r_cf, fe(e_cf, eb[1]));
    }

    /* S136-WO-28: IdnToAscii / IdnToUnicode punycode, STD3 rules, empty, smallbuf */
    if (CASE("S136-WO-28.nls_idn_to_ascii_and_unicode_punycode_edges")) {
        typedef int (WINAPI *fn_idn)(DWORD, LPCWSTR, int, LPWSTR, int);
        HMODULE hn = LoadLibraryW(L"normaliz.dll");
        fn_idn p_a = hn ? (fn_idn)GET(hn, "IdnToAscii") : NULL;
        fn_idn p_u = hn ? (fn_idn)GET(hn, "IdnToUnicode") : NULL;
        WCHAR munchen[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
        WCHAR out[64] = {0}, rt[64] = {0};
        int ra = 0, ru = 0, r_std0 = 0, r_std1 = 0, r_emp = 0, r_sm = 0;
        DWORD e_std = 0, e_emp = 0, e_sm = 0;
        char sa[64] = "-", eb[3][16];
        int eq = 0;

        if (p_a && p_u) {
            ra = p_a(0, munchen, -1, out, 64);
            w2a(out, sa, sizeof sa);
            if (ra > 0) {
                ru = p_u(0, out, -1, rt, 64);
                eq = (ru > 0 && wcscmp(rt, munchen) == 0);
            }
            r_std0 = p_a(0, L"bad_host.com", -1, out, 64);
            SetLastError(S136_SENT); r_std1 = p_a(0x2 /* IDN_USE_STD3_ASCII_RULES */, L"bad_host.com", -1, out, 64); e_std = GetLastError();
            SetLastError(S136_SENT); r_emp  = p_a(0, L"", -1, out, 64); e_emp = GetLastError();
            SetLastError(S136_SENT); r_sm   = p_a(0, L"example.com", -1, out, 4); e_sm = GetLastError();
        }
        if (hn) FreeLibrary(hn);
        g_ret = 1; g_err = 0;
        ROW("a=%d[%s] u=%d:%d std=%d,%d/%s emp=%d/%s sm=%d/%s",
            ra, sa, ru, eq, r_std0 > 0, r_std1, fe(e_std, eb[0]),
            r_emp, fe(e_emp, eb[1]), r_sm, fe(e_sm, eb[2]));
    }

    /* S136-WO-29: FoldStringW ligatures/digits/precomposed + NormalizeString / IsNormalizedString */
    if (CASE("S136-WO-29.nls_foldstringw_and_normalize_string_nfc_nfd")) {
        typedef int  (WINAPI *fn_norm)(int, LPCWSTR, int, LPWSTR, int);
        typedef BOOL (WINAPI *fn_isnorm)(int, LPCWSTR, int);
        HMODULE hn = LoadLibraryW(L"normaliz.dll");
        fn_norm p_n = hn ? (fn_norm)GET(hn, "NormalizeString") : NULL;
        fn_isnorm p_in = hn ? (fn_isnorm)GET(hn, "IsNormalizedString") : NULL;
        WCHAR lig[] = { 0xFB01, 0x00E6, 0 }; /* fi-ligature + ae */
        WCHAR dig[] = { 0x0661, 0x0662, 0x0663, 0 }; /* Arabic-Indic 123 */
        WCHAR e_dec[] = { L'e', 0x0301, 0 }; /* e + combining acute */
        WCHAR o1[16] = {0}, o2[16] = {0}, o3[16] = {0}, o4[16] = {0};
        int f_lig, f_dig, f_pre, f_bad, n_c = 0, n_d = 0, n_bad = 0;
        BOOL in_c0 = 0, in_c1 = 0;
        DWORD e_fb = 0, e_nb = 0;
        char a1[16] = "-", a2[16] = "-", eb[2][16];

        f_lig = FoldStringW(MAP_EXPAND_LIGATURES, lig, -1, o1, 16); w2a(o1, a1, sizeof a1);
        f_dig = FoldStringW(MAP_FOLDDIGITS, dig, -1, o2, 16); w2a(o2, a2, sizeof a2);
        f_pre = FoldStringW(MAP_PRECOMPOSED, e_dec, -1, o3, 16);
        SetLastError(S136_SENT); f_bad = FoldStringW(0, L"a", -1, o1, 16); e_fb = GetLastError();

        if (p_n && p_in) {
            in_c0 = p_in(1 /* NormalizationC */, e_dec, -1);
            n_c   = p_n(1, e_dec, -1, o4, 16);
            in_c1 = p_in(1, o4, -1);
            n_d   = p_n(2 /* NormalizationD */, o4, -1, o3, 16);
            SetLastError(S136_SENT); n_bad = p_n(0, L"a", -1, o4, 16); e_nb = GetLastError();
        }
        if (hn) FreeLibrary(hn);
        g_ret = 1; g_err = 0;
        ROW("fold=l:%d[%s],d:%d[%s],p:%d:%04X,b:%d/%s norm=ic:%d,%d,c:%d:%04X,d:%d,b:%d/%s",
            f_lig, a1, f_dig, a2, f_pre, (unsigned)o3[0], f_bad, fe(e_fb, eb[0]),
            in_c0, in_c1, n_c, (unsigned)o4[0], n_d, n_bad, fe(e_nb, eb[1]));
    }

    /* S136-WO-30: Live ucrtbase.dll printf %s/%S/%hs/%ls, %#x(0), %.0f banker's round, _wcstoi64 base 36/37, wcstod */
    if (CASE("S136-WO-30.ucrt_wprintf_percent_s_S_c_C_and_errno_edges")) {
        typedef int (__cdecl *fn_swp)(unsigned __int64, WCHAR *, size_t, const WCHAR *, void *, ...);
        typedef __int64 (__cdecl *fn_wi64)(const WCHAR *, WCHAR **, int);
        typedef double (__cdecl *fn_wtd)(const WCHAR *, WCHAR **);
        typedef int *(__cdecl *fn_err)(void);
        typedef void *(__cdecl *fn_siph)(void *);
        HMODULE hu = LoadLibraryW(L"ucrtbase.dll");
        fn_swp p_swp = hu ? (fn_swp)GET(hu, "__stdio_common_vswprintf") : NULL;
        fn_wi64 p_wi = hu ? (fn_wi64)GET(hu, "_wcstoi64") : NULL;
        fn_wtd p_td = hu ? (fn_wtd)GET(hu, "wcstod") : NULL;
        fn_err p_er = hu ? (fn_err)GET(hu, "_errno") : NULL;
        fn_siph p_iph = hu ? (fn_siph)GET(hu, "_set_thread_local_invalid_parameter_handler") : NULL;
        WCHAR buf[128] = {0};
        char out[128] = "-";
        __int64 v36 = 0, v37 = 0;
        int e37 = 0, is_inf = 0, is_nan = 0, is_hex = 0;
        void *old_iph = NULL;

        if (p_iph) old_iph = p_iph((void *)s136_iph);
        if (p_swp) {
            /* Use standard _snwprintf via helper? Better: call _swprintf_p or swprintf directly via ucrtbase _snwprintf */
            typedef int (__cdecl *fn_snw)(WCHAR *, size_t, const WCHAR *, ...);
            fn_snw p_snw = (fn_snw)GET(hu, "_snwprintf");
            if (p_snw) {
                p_snw(buf, 128, L"%s|%S|%hs|%#x|%.0f,%.0f,%.0f|%.*s",
                    L"W", "A", "H", 0u, 0.5, 1.5, 2.5, -2, L"xy");
                w2a(buf, out, sizeof out);
            }
        }
        if (p_wi && p_er) {
            WCHAR *ep = NULL;
            *p_er() = 0;
            v36 = p_wi(L"zz", &ep, 36);
            *p_er() = 0;
            v37 = p_wi(L"10", &ep, 37);
            e37 = *p_er();
        }
        if (p_td) {
            WCHAR *ep = NULL;
            double d1 = p_td(L"inf", &ep);
            double d2 = p_td(L"nan", &ep);
            double d3 = p_td(L"0x1p4", &ep);
            is_inf = (d1 > 1e300);
            is_nan = (d2 != d2);
            is_hex = (d3 == 16.0);
        }
        if (p_iph) p_iph(old_iph);
        if (hu) FreeLibrary(hu);
        g_ret = 1; g_err = 0;
        ROW("fmt=[%s] b36=%lld b37=%lld:%d td=%d,%d,%d", out, (long long)v36, (long long)v37, e37, is_inf, is_nan, is_hex);
    }

    /* S136-WO-31: Live ucrtbase.dll _gmtime64_s / _localtime64_s bounds & wcsftime %#m/%#d/%j/%u/%V */
    if (CASE("S136-WO-31.ucrt_time_gmtime64_bounds_and_wcsftime_edges")) {
        typedef int (__cdecl *fn_gm)(struct tm *, const __int64 *);
        typedef size_t (__cdecl *fn_wf)(WCHAR *, size_t, const WCHAR *, const struct tm *);
        typedef void *(__cdecl *fn_siph)(void *);
        HMODULE hu = LoadLibraryW(L"ucrtbase.dll");
        fn_gm p_gm = hu ? (fn_gm)GET(hu, "_gmtime64_s") : NULL;
        fn_wf p_wf = hu ? (fn_wf)GET(hu, "wcsftime") : NULL;
        fn_siph p_iph = hu ? (fn_siph)GET(hu, "_set_thread_local_invalid_parameter_handler") : NULL;
        struct tm t;
        __int64 neg = -1, zero = 0, max_ok = 32535215999LL, max_over = 32536799999LL + 86400LL * 30LL;
        int r_neg = -1, r_z = -1, r_ok = -1, r_ov = -1;
        size_t n_wf = 0;
        WCHAR wb[64] = {0};
        char ab[64] = "-";
        void *old_iph = NULL;

        if (p_iph) old_iph = p_iph((void *)s136_iph);
        if (p_gm) {
            r_neg = p_gm(&t, &neg);
            r_z   = p_gm(&t, &zero);
            r_ok  = p_gm(&t, &max_ok);
            r_ov  = p_gm(&t, &max_over);
            if (p_wf) {
                __int64 d = 1741178705LL; /* 2025-03-05 12:45:05 UTC (Wed) */
                p_gm(&t, &d);
                n_wf = p_wf(wb, 64, L"%Y-%#m-%#d %H:%M:%S j=%j u=%u V=%V", &t);
                w2a(wb, ab, sizeof ab);
            }
        }
        if (p_iph) p_iph(old_iph);
        if (hu) FreeLibrary(hu);
        g_ret = 1; g_err = 0;
        ROW("gm=n:%d,z:%d,ok:%d,ov:%d wf=%lu[%s]", r_neg, r_z, r_ok, r_ov, (unsigned long)n_wf, ab);
    }

    /* S136-WO-32: Live ucrtbase.dll _wfopen_s text vs binary CRLF, _fseeki64, ungetc+fseek, _chsize_s */
    if (CASE("S136-WO-32.ucrt_file_fseeki64_ungetc_and_chsize_s")) {
        typedef int (__cdecl *fn_wfo)(FILE **, const WCHAR *, const WCHAR *);
        typedef int (__cdecl *fn_fcl)(FILE *);
        typedef size_t (__cdecl *fn_fw)(const void *, size_t, size_t, FILE *);
        typedef size_t (__cdecl *fn_fr)(void *, size_t, size_t, FILE *);
        typedef int (__cdecl *fn_fsk)(FILE *, __int64, int);
        typedef __int64 (__cdecl *fn_ftl)(FILE *);
        typedef int (__cdecl *fn_ug)(int, FILE *);
        typedef int (__cdecl *fn_gc)(FILE *);
        typedef int (__cdecl *fn_fn)(FILE *);
        typedef int (__cdecl *fn_chs)(int, __int64);
        typedef void *(__cdecl *fn_siph)(void *);
        HMODULE hu = LoadLibraryW(L"ucrtbase.dll");
        fn_wfo p_wfo = hu ? (fn_wfo)GET(hu, "_wfopen_s") : NULL;
        fn_fcl p_fcl = hu ? (fn_fcl)GET(hu, "fclose") : NULL;
        fn_fw  p_fw  = hu ? (fn_fw)GET(hu, "fwrite") : NULL;
        fn_fr  p_fr  = hu ? (fn_fr)GET(hu, "fread") : NULL;
        fn_fsk p_fsk = hu ? (fn_fsk)GET(hu, "_fseeki64") : NULL;
        fn_ftl p_ftl = hu ? (fn_ftl)GET(hu, "_ftelli64") : NULL;
        fn_ug  p_ug  = hu ? (fn_ug)GET(hu, "ungetc") : NULL;
        fn_gc  p_gc  = hu ? (fn_gc)GET(hu, "fgetc") : NULL;
        fn_fn  p_fn  = hu ? (fn_fn)GET(hu, "_fileno") : NULL;
        fn_chs p_chs = hu ? (fn_chs)GET(hu, "_chsize_s") : NULL;
        fn_siph p_iph = hu ? (fn_siph)GET(hu, "_set_thread_local_invalid_parameter_handler") : NULL;
        WCHAR ft[MAX_PATH], fb[MAX_PATH];
        FILE *f = NULL;
        int crlf_sz = -1, sk_neg = -9, ug_c = -9, chs_r = -9;
        __int64 pos_end = -1;
        void *old_iph = NULL;

        path_in(ft, L"ucrt_t.txt");
        path_in(fb, L"ucrt_b.bin");
        if (p_iph) old_iph = p_iph((void *)s136_iph);
        if (p_wfo && p_fcl && p_fw && p_fr && p_fsk && p_ftl && p_ug && p_gc && p_fn && p_chs) {
            if (p_wfo(&f, ft, L"w+") == 0 && f) {
                p_fw("a\nb\n", 1, 4, f);
                p_fcl(f); f = NULL;
            }
            {
                HANDLE h = CreateFileW(ft, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
                if (h != INVALID_HANDLE_VALUE) { crlf_sz = (int)GetFileSize(h, NULL); CloseHandle(h); }
            }
            if (p_wfo(&f, fb, L"w+b") == 0 && f) {
                p_fw("ABCD", 1, 4, f);
                sk_neg = p_fsk(f, -5, SEEK_SET);
                p_fsk(f, 0, SEEK_SET);
                p_ug('Z', f);
                p_fsk(f, 1, SEEK_SET); /* fseek clears ungetc pushback */
                ug_c = p_gc(f);        /* should be 'B' (66) */
                chs_r = p_chs(p_fn(f), 10);
                p_fsk(f, 0, SEEK_END);
                pos_end = p_ftl(f);
                p_fcl(f);
            }
        }
        if (p_iph) p_iph(old_iph);
        if (hu) FreeLibrary(hu);
        g_ret = 1; g_err = 0;
        ROW("crlf=%d skn=%d ug=%d chs=%d end=%lld", crlf_sz, sk_neg, ug_c, chs_r, (long long)pos_end);
    }

    /* S136-WO-33: CompareStringEx SORT_STRINGSORT / SORT_DIGITSASNUMBERS / bad flags & GetNLSVersionEx */
    if (CASE("S136-WO-33.k32_compare_string_ex_flags_and_sort_version")) {
        int c_ws, c_ss, c_d0, c_d1, c_bf;
        DWORD e_bf = 0, e_v = 0;
        NLSVERSIONINFOEX v;
        BOOL v_ok, v_bad;
        char eb[2][16];

        c_ws = CompareStringEx(L"en-US", 0, L"co-op", -1, L"coop", -1, NULL, NULL, 0);
        c_ss = CompareStringEx(L"en-US", SORT_STRINGSORT, L"co-op", -1, L"coop", -1, NULL, NULL, 0);
        c_d0 = CompareStringEx(L"en-US", 0, L"file2", -1, L"file10", -1, NULL, NULL, 0);
        c_d1 = CompareStringEx(L"en-US", 0x00000008 /* SORT_DIGITSASNUMBERS */, L"file2", -1, L"file10", -1, NULL, NULL, 0);
        SetLastError(S136_SENT);
        c_bf = CompareStringEx(L"en-US", 0xFFFFFFFFu, L"a", -1, L"b", -1, NULL, NULL, 0);
        e_bf = GetLastError();

        memset(&v, 0, sizeof v);
        v.dwNLSVersionInfoSize = sizeof v;
        v_ok = GetNLSVersionEx(COMPARE_STRING, L"en-US", &v);
        SetLastError(S136_SENT);
        v_bad = GetNLSVersionEx((NLS_FUNCTION)99, L"en-US", &v);
        e_v = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cmp=ws:%d,ss:%d,d0:%d,d1:%d,bf:%d/%s ver=%d:%d,bad:%d/%s",
            c_ws, c_ss, c_d0, c_d1, c_bf, fe(e_bf, eb[0]),
            v_ok, v.dwNLSVersion != 0, v_bad, fe(e_v, eb[1]));
    }

    /* S136-WO-34: CredMarshalCredentialW / Unmarshal / IsMarshaled + CredReadW/DeleteW missing */
    if (CASE("S136-WO-34.advapi_cred_marshal_unmarshal_and_missing")) {
        typedef struct { LPWSTR UserName; } S136_UT;
        typedef BOOL (WINAPI *fn_cm)(int, PVOID, LPWSTR *);
        typedef BOOL (WINAPI *fn_cu)(LPCWSTR, int *, PVOID *);
        typedef BOOL (WINAPI *fn_ci)(LPCWSTR);
        typedef void (WINAPI *fn_cf)(PVOID);
        typedef BOOL (WINAPI *fn_cr)(LPCWSTR, DWORD, DWORD, PVOID *);
        typedef BOOL (WINAPI *fn_cd)(LPCWSTR, DWORD, DWORD);
        HMODULE ha = GetModuleHandleW(L"advapi32.dll");
        fn_cm p_cm = (fn_cm)GET(ha, "CredMarshalCredentialW");
        fn_cu p_cu = (fn_cu)GET(ha, "CredUnmarshalCredentialW");
        fn_ci p_ci = (fn_ci)GET(ha, "CredIsMarshaledCredentialW");
        fn_cf p_cf = (fn_cf)GET(ha, "CredFree");
        fn_cr p_cr = (fn_cr)GET(ha, "CredReadW");
        fn_cd p_cd = (fn_cd)GET(ha, "CredDeleteW");
        BOOL b_m = 0, b_is1 = 0, b_is0 = 0, b_u = 0, b_ubad = 0, b_rm = 0, b_dm = 0;
        DWORD e_ub = 0, e_rm = 0, e_dm = 0;
        int utype = -1;
        int ueq = 0;
        char eb[3][16];

        if (p_cm && p_cu && p_ci && p_cf) {
            S136_UT ut = { L"s136user" };
            LPWSTR ms = NULL;
            PVOID uout = NULL;
            b_m = p_cm(2 /* UsernameTargetCredential */, &ut, &ms);
            if (b_m && ms) {
                b_is1 = p_ci(ms);
                b_u = p_cu(ms, &utype, &uout);
                if (b_u && uout) {
                    S136_UT *uo = (S136_UT *)uout;
                    ueq = (uo->UserName && wcscmp(uo->UserName, L"s136user") == 0);
                    p_cf(uout);
                }
                p_cf(ms);
            }
            b_is0 = p_ci(L"not_marshaled");
            SetLastError(S136_SENT); b_ubad = p_cu(L"not_marshaled", &utype, &uout); e_ub = GetLastError();
        }
        if (p_cr && p_cd) {
            PVOID cr = NULL;
            SetLastError(S136_SENT); b_rm = p_cr(L"S136_NoSuchCred_XYZ", 1 /* CRED_TYPE_GENERIC */, 0, &cr); e_rm = GetLastError();
            SetLastError(S136_SENT); b_dm = p_cd(L"S136_NoSuchCred_XYZ", 1, 0); e_dm = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("m=%d is=%d,%d u=%d:%d:%d ub=%d/%s rm=%d/%s dm=%d/%s",
            b_m, b_is1, b_is0, b_u, utype, ueq, b_ubad, fe(e_ub, eb[0]),
            b_rm, fe(e_rm, eb[1]), b_dm, fe(e_dm, eb[2]));
    }
}

/* =========================================================================
 * Group 4: s136_ui_gdi_comctl_shell (S136-WO-35..58)
 * ========================================================================= */
static int g_prop_cnt = 0;
static BOOL CALLBACK s136_prop_enum(HWND h, LPWSTR str, HANDLE data, ULONG_PTR ud)
{
    (void)h; (void)str; (void)data; (void)ud;
    g_prop_cnt++;
    return FALSE; /* early stop after first */
}

static void grp_s136_ui_gdi_comctl_shell(int arg)
{
    (void)arg;
    InitCommonControls();

    /* S136-WO-35: GetRawInputDeviceList & RegisterRawInputDevices edge flags */
    if (CASE("S136-WO-35.u32_rawinput_device_list_and_register_flags")) {
        UINT nd = 0xFFFFu, nd_sm = 0, r_q, r_badcb, r_sm;
        RAWINPUTDEVICELIST dummy;
        DWORD e_cb = 0, e_sm = 0, e_rm = 0, e_is = 0, e_rcb = 0;
        BOOL b_rm, b_is, b_rcb, b_reg, b_unreg;
        RAWINPUTDEVICE rid;
        UINT nreg = 0;
        HWND hw;
        char eb[5][16];

        r_q = GetRawInputDeviceList(NULL, &nd, sizeof(RAWINPUTDEVICELIST));
        SetLastError(S136_SENT); r_badcb = GetRawInputDeviceList(NULL, &nd, 4); e_cb = GetLastError();
        SetLastError(S136_SENT); r_sm = GetRawInputDeviceList(&dummy, &nd_sm, sizeof(RAWINPUTDEVICELIST)); e_sm = GetLastError();

        s136_reg_class(L"S136_RI", 0, 0, NULL);
        hw = CreateWindowExW(0, L"S136_RI", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);

        memset(&rid, 0, sizeof rid);
        rid.usUsagePage = 1; rid.usUsage = 2; /* mouse */
        rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = hw; /* REMOVE requires hwndTarget == NULL */
        SetLastError(S136_SENT); b_rm = RegisterRawInputDevices(&rid, 1, sizeof rid); e_rm = GetLastError();

        rid.dwFlags = RIDEV_INPUTSINK; rid.hwndTarget = NULL; /* INPUTSINK requires hwndTarget != NULL */
        SetLastError(S136_SENT); b_is = RegisterRawInputDevices(&rid, 1, sizeof rid); e_is = GetLastError();

        rid.dwFlags = 0; rid.hwndTarget = hw;
        SetLastError(S136_SENT); b_rcb = RegisterRawInputDevices(&rid, 1, 4); e_rcb = GetLastError();

        b_reg = RegisterRawInputDevices(&rid, 1, sizeof rid);
        GetRegisteredRawInputDevices(NULL, &nreg, sizeof rid);
        rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
        b_unreg = RegisterRawInputDevices(&rid, 1, sizeof rid);

        if (hw) DestroyWindow(hw);
        UnregisterClassW(L"S136_RI", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("list=q:%u,cb:%u/%s,sm:%u/%s reg=rm:%d/%s,is:%d/%s,cb:%d/%s,ok:%d:%u,un:%d",
            r_q, r_badcb, fe(e_cb, eb[0]), r_sm, fe(e_sm, eb[1]),
            b_rm, fe(e_rm, eb[2]), b_is, fe(e_is, eb[3]), b_rcb, fe(e_rcb, eb[4]),
            b_reg, nreg, b_unreg);
    }

    /* S136-WO-36: CreateWindowExW extended style interactions, WS_CHILD NULL parent, GetParent vs GetAncestor */
    if (CASE("S136-WO-36.u32_createwindowex_exstyle_style_interactions")) {
        HWND h_ov, h_pop, h_ch_bad, h_ch, h_own;
        DWORD ex_ov = 0, ex_pop = 0, e_ch = 0;
        int p_ch = 0, ga_p = 0, ga_r = 0, p_own = 0, ga_ro = 0;
        RECT r1 = { 0, 0, 100, 100 }, r2 = { 0, 0, 100, 100 };
        BOOL a1, a2;
        char eb[16];

        s136_reg_class(L"S136_WEX", 0, 0, NULL);
        h_ov  = CreateWindowExW(0, L"S136_WEX", L"O", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        h_pop = CreateWindowExW(0, L"S136_WEX", L"P", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        SetLastError(S136_SENT);
        h_ch_bad = CreateWindowExW(0, L"S136_WEX", L"C", WS_CHILD, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        e_ch = GetLastError();
        h_ch  = CreateWindowExW(0, L"S136_WEX", L"C", WS_CHILD, 0, 0, 50, 50, h_ov, NULL, GetModuleHandleW(NULL), NULL);
        h_own = CreateWindowExW(0, L"S136_WEX", L"W", WS_POPUP, 0, 0, 50, 50, h_ov, NULL, GetModuleHandleW(NULL), NULL);

        if (h_ov)  ex_ov  = (DWORD)GetWindowLongW(h_ov, GWL_EXSTYLE);
        if (h_pop) ex_pop = (DWORD)GetWindowLongW(h_pop, GWL_EXSTYLE);
        if (h_ch) {
            p_ch = (GetParent(h_ch) == h_ov);
            ga_p = (GetAncestor(h_ch, GA_PARENT) == h_ov);
            ga_r = (GetAncestor(h_ch, GA_ROOT) == h_ov);
        }
        if (h_own) {
            p_own = (GetParent(h_own) == h_ov);
            ga_ro = (GetAncestor(h_own, GA_ROOTOWNER) == h_ov);
        }
        a1 = AdjustWindowRectEx(&r1, WS_OVERLAPPEDWINDOW, FALSE, 0);
        a2 = AdjustWindowRectEx(&r2, WS_OVERLAPPEDWINDOW, TRUE, WS_EX_TOOLWINDOW);

        if (h_own) DestroyWindow(h_own);
        if (h_ch)  DestroyWindow(h_ch);
        if (h_pop) DestroyWindow(h_pop);
        if (h_ov)  DestroyWindow(h_ov);
        UnregisterClassW(L"S136_WEX", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("ex=ov:%d,pop:%d chbad=%d/%s anc=c:%d,%d,%d o:%d,%d adj=%d:%d,%d:%d",
            (ex_ov & WS_EX_WINDOWEDGE) != 0, (ex_pop & WS_EX_WINDOWEDGE) != 0,
            h_ch_bad != NULL, fe(e_ch, eb), p_ch, ga_p, ga_r, p_own, ga_ro,
            a1, (r1.right - r1.left) > 100, a2, (r2.bottom - r2.top) > (r1.bottom - r1.top));
    }

    /* S136-WO-37: InvalidateRect / ValidateRect / GetUpdateRect / GetUpdateRgn / ScrollWindowEx */
    if (CASE("S136-WO-37.u32_scrollwindowex_invalidate_validate_updatergn")) {
        HWND hw;
        RECT r_inv = { 10, 10, 60, 60 }, r_val = { 20, 20, 40, 40 }, ur, sr;
        HRGN hr = CreateRectRgn(0, 0, 0, 0), srgn = CreateRectRgn(0, 0, 0, 0);
        BOOL g1 = 0, g2 = 0;
        int t1 = -1, t2 = -1, t3 = -1, sw = -1;

        s136_reg_class(L"S136_UPD", 0, 0, NULL);
        hw = CreateWindowExW(0, L"S136_UPD", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hw) {
            ValidateRect(hw, NULL);
            InvalidateRect(hw, &r_inv, TRUE);
            g1 = GetUpdateRect(hw, &ur, FALSE);
            t1 = GetUpdateRgn(hw, hr, FALSE);
            ValidateRect(hw, &r_val);
            t2 = GetUpdateRgn(hw, hr, FALSE);
            ValidateRect(hw, NULL);
            g2 = GetUpdateRect(hw, &ur, FALSE);
            t3 = GetUpdateRgn(hw, hr, FALSE);
            memset(&sr, 0, sizeof sr);
            sw = ScrollWindowEx(hw, 10, 0, NULL, NULL, srgn, &sr, SW_INVALIDATE);
            DestroyWindow(hw);
        }
        DeleteObject(hr); DeleteObject(srgn);
        UnregisterClassW(L"S136_UPD", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("g1=%d t1=%d t2=%d g2=%d t3=%d sw=%d:%d", g1, t1, t2, g2, t3, sw, sr.right > sr.left);
    }

    /* S136-WO-38: SetPropW / GetPropW / RemovePropW / EnumPropsExW + RealGetWindowClassW / GetClassNameW */
    if (CASE("S136-WO-38.u32_window_props_and_real_get_class_name")) {
        HWND hw, hb;
        HANDLE g1, g2, g3, rm1, rm2;
        DWORD e_mis = 0;
        WCHAR cn1[32] = {0}, cn2[32] = {0}, cn_tr[4] = {0};
        UINT n1, n2, n3;
        char a1[32] = "-", a2[32] = "-", a3[8] = "-", eb[16];

        s136_reg_class(L"S136_PROP", 0, 0, NULL);
        hw = CreateWindowExW(0, L"S136_PROP", L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hb = CreateWindowExW(0, L"BUTTON", L"B", WS_CHILD, 0, 0, 10, 10, hw, NULL, GetModuleHandleW(NULL), NULL);

        SetPropW(hw, L"FooProp", (HANDLE)(ULONG_PTR)0x123u);
        SetPropW(hw, (LPCWSTR)(ULONG_PTR)1, (HANDLE)(ULONG_PTR)0x456u);
        g1 = GetPropW(hw, L"fooprop"); /* case-insensitive */
        g2 = GetPropW(hw, (LPCWSTR)(ULONG_PTR)1);
        SetLastError(S136_SENT); g3 = GetPropW(hw, L"NoSuchProp"); e_mis = GetLastError();
        g_prop_cnt = 0;
        EnumPropsExW(hw, s136_prop_enum, 0);
        rm1 = RemovePropW(hw, L"FOOPROP");
        rm2 = RemovePropW(hw, L"FOOPROP");

        n1 = RealGetWindowClassW(hb, cn1, 32); w2a(cn1, a1, sizeof a1);
        n2 = (UINT)GetClassNameW(hw, cn2, 32); w2a(cn2, a2, sizeof a2);
        n3 = (UINT)GetClassNameW(hw, cn_tr, 4); w2a(cn_tr, a3, sizeof a3);

        DestroyWindow(hb); DestroyWindow(hw);
        UnregisterClassW(L"S136_PROP", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("p=%d,%d,mis:%d/%s en=%d rm=%d,%d cls=%u[%s],%u[%s],tr:%u[%s]",
            g1 == (HANDLE)(ULONG_PTR)0x123u, g2 == (HANDLE)(ULONG_PTR)0x456u,
            g3 != NULL, fe(e_mis, eb), g_prop_cnt,
            rm1 == (HANDLE)(ULONG_PTR)0x123u, rm2 != NULL,
            n1, a1, n2, a2, n3, a3);
    }

    /* S136-WO-39: Caret / EnableWindow / IsWindowUnicode (A vs W class) / SetCapture */
    if (CASE("S136-WO-39.u32_caret_enable_unicode_and_capture_edges")) {
        WNDCLASSEXA wca;
        HWND hw, ha;
        BOOL c1, c2, c3, en1, en2, en3, isw1, isw2, isw3;
        POINT pt = { -1, -1 };

        s136_reg_class(L"S136_UNI_W", 0, 0, NULL);
        memset(&wca, 0, sizeof wca);
        wca.cbSize = sizeof wca;
        wca.lpfnWndProc = DefWindowProcA;
        wca.hInstance = GetModuleHandleW(NULL);
        wca.lpszClassName = "S136_UNI_A";
        RegisterClassExA(&wca);

        hw = CreateWindowExW(0, L"S136_UNI_W", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        ha = CreateWindowExA(0, "S136_UNI_A", "", WS_POPUP, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);

        c1 = CreateCaret(hw, NULL, 2, 12);
        c2 = SetCaretPos(7, 9);
        c3 = GetCaretPos(&pt);
        DestroyCaret();

        en1 = EnableWindow(hw, FALSE); /* was enabled -> returns 0 */
        en2 = EnableWindow(hw, FALSE); /* was disabled -> returns non-zero (1) */
        en3 = EnableWindow(hw, TRUE);  /* was disabled -> returns non-zero (1) */
        isw1 = IsWindowUnicode(hw);
        isw2 = IsWindowUnicode(ha);
        isw3 = IsWindowUnicode(NULL);

        DestroyWindow(ha); DestroyWindow(hw);
        UnregisterClassW(L"S136_UNI_W", GetModuleHandleW(NULL));
        UnregisterClassA("S136_UNI_A", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("car=%d,%d,%d:%ld,%ld en=%d,%d,%d:%d uni=%d,%d,%d",
            c1, c2, c3, (long)pt.x, (long)pt.y,
            en1 != 0, en2 != 0, en3 != 0, IsWindowEnabled(NULL),
            isw1 != 0, isw2 != 0, isw3 != 0);
    }

    /* S136-WO-40: CharLowerW / CharUpperW pseudo-pointer, CharLowerBuffW, CharNextW/PrevW, IsChar* */
    if (CASE("S136-WO-40.u32_char_lower_upper_next_prev_and_ischar")) {
        WCHAR ch_lo = (WCHAR)(ULONG_PTR)CharLowerW((LPWSTR)(ULONG_PTR)L'Z');
        WCHAR ch_up = (WCHAR)(ULONG_PTR)CharUpperW((LPWSTR)(ULONG_PTR)L'a');
        WCHAR s[] = L"AbC12";
        DWORD nb = CharLowerBuffW(s, 3); /* only first 3 chars */
        WCHAR e_ac = 0x00C9; /* Latin capital E acute */
        WCHAR *n1 = CharNextW(s);
        WCHAR *n_end = CharNextW(s + 5); /* at NUL stays at NUL */
        WCHAR *p_beg = CharPrevW(s, s);  /* at start stays at start */
        WCHAR *p_1   = CharPrevW(s, s + 2);
        char sa[16];
        w2a(s, sa, sizeof sa);

        g_ret = 1; g_err = 0;
        ROW("ch=%04X,%04X buf=%lu[%s] np=%d,%d,%d,%d is=%d,%d,%d,%d,%d",
            (unsigned)ch_lo, (unsigned)ch_up, (unsigned long)nb, sa,
            (int)(n1 - s), (int)(n_end - (s + 5)), (int)(p_beg - s), (int)(p_1 - s),
            IsCharAlphaW(e_ac) != 0, IsCharUpperW(e_ac) != 0, IsCharLowerW(e_ac) != 0,
            IsCharAlphaNumericW(L'7') != 0, IsCharAlphaW(L'7') != 0);
    }

    /* S136-WO-41: CreateFontIndirectW, GetTextFaceW, GetTextMetricsW, GetCharABCWidthsW / GetCharWidth32W inverted */
    if (CASE("S136-WO-41.gdi_createfontindirect_metrics_abc_widths_edges")) {
        LOGFONTW lf;
        HFONT hf, of;
        HDC dc = CreateCompatibleDC(NULL);
        TEXTMETRICW tm;
        ABC abc[3];
        INT cw[3];
        WCHAR face[64] = {0}, ftr[4] = {0};
        int n_q, n_ok, n_tr;
        BOOL b_tm, b_abc, b_abc_inv, b_cw, b_cw_inv;

        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16;
        lf.lfWeight = FW_BOLD;
        wcscpy(lf.lfFaceName, L"Arial");
        hf = CreateFontIndirectW(&lf);
        of = (HFONT)SelectObject(dc, hf);

        n_q  = GetTextFaceW(dc, 0, NULL);
        n_ok = GetTextFaceW(dc, 64, face);
        n_tr = GetTextFaceW(dc, 4, ftr);
        memset(&tm, 0, sizeof tm);
        b_tm = GetTextMetricsW(dc, &tm);
        b_abc = GetCharABCWidthsW(dc, 'A', 'C', abc);
        b_abc_inv = GetCharABCWidthsW(dc, 'C', 'A', abc);
        b_cw = GetCharWidth32W(dc, 'A', 'C', cw);
        b_cw_inv = GetCharWidth32W(dc, 'C', 'A', cw);

        SelectObject(dc, of); DeleteObject(hf); DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("tf=%d,%d,%d tm=%d:%d:%d abc=%d,%d cw=%d,%d",
            n_q > 0, n_ok == n_q, n_tr == 4,
            b_tm, tm.tmHeight > 0 && tm.tmHeight == tm.tmAscent + tm.tmDescent,
            tm.tmWeight >= 600, b_abc, b_abc_inv, b_cw, b_cw_inv);
    }

    /* S136-WO-42: CreateHatchBrush / CreatePatternBrush / GetObjectW LOGBRUSH / SetDIBitsToDevice */
    if (CASE("S136-WO-42.gdi_hatch_pattern_brush_and_setdibitstodevice")) {
        HBRUSH bh_ok, bh_neg, bh_6, bp_ok, bp_nul;
        LOGBRUSH lb1, lb2;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8), ob;
        BITMAPINFO bmi;
        DWORD src_px[16]; /* 4x4 top-down */
        int i, r_td, r_bu, r_bad;
        COLORREF p_td0, p_td3, p_bu0;

        bh_ok  = CreateHatchBrush(HS_CROSS, RGB(10, 20, 30));
        bh_neg = CreateHatchBrush(-1, RGB(0, 0, 0));
        bh_6   = CreateHatchBrush(6, RGB(0, 0, 0));
        memset(&lb1, 0, sizeof lb1);
        if (bh_ok) GetObjectW(bh_ok, sizeof lb1, &lb1);

        bp_ok  = CreatePatternBrush(bm);
        bp_nul = CreatePatternBrush(NULL);
        memset(&lb2, 0, sizeof lb2);
        if (bp_ok) GetObjectW(bp_ok, sizeof lb2, &lb2);

        ob = (HBITMAP)SelectObject(dc, bm);
        for (i = 0; i < 16; i++) src_px[i] = (i < 4) ? 0x00FF0000u /* row 0: R=FF (BGRA) */ : 0x0000FF00u /* green */;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4;
        bmi.bmiHeader.biHeight = -4; /* top-down */
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        r_td = SetDIBitsToDevice(dc, 0, 0, 4, 4, 0, 0, 0, 4, src_px, &bmi, DIB_RGB_COLORS);
        p_td0 = GetPixel(dc, 0, 0); /* row 0 -> red 0x0000FF */
        p_td3 = GetPixel(dc, 0, 3); /* row 3 -> green 0x00FF00 */

        bmi.bmiHeader.biHeight = 4; /* bottom-up: row 0 is bottom (y=3), row 3 is top (y=0) */
        r_bu = SetDIBitsToDevice(dc, 0, 0, 4, 4, 0, 0, 0, 4, src_px, &bmi, DIB_RGB_COLORS);
        p_bu0 = GetPixel(dc, 0, 0); /* green */

        bmi.bmiHeader.biBitCount = 3; /* invalid */
        r_bad = SetDIBitsToDevice(dc, 0, 0, 4, 4, 0, 0, 0, 4, src_px, &bmi, DIB_RGB_COLORS);

        SelectObject(dc, ob);
        if (bh_ok) DeleteObject(bh_ok);
        if (bh_neg) DeleteObject(bh_neg);
        if (bh_6) DeleteObject(bh_6);
        if (bp_ok) DeleteObject(bp_ok);
        if (bp_nul) DeleteObject(bp_nul);
        DeleteObject(bm); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("hb=%d:%u,%lu,%06lX,%d,%d pb=%d:%u,%d sdib=td:%d:%06lX,%06lX bu:%d:%06lX bad:%d",
            bh_ok != NULL, lb1.lbStyle, (unsigned long)lb1.lbHatch, (unsigned long)lb1.lbColor,
            bh_neg != NULL, bh_6 != NULL, bp_ok != NULL, lb2.lbStyle, bp_nul != NULL,
            r_td, (unsigned long)(p_td0 & 0xFFFFFFu), (unsigned long)(p_td3 & 0xFFFFFFu),
            r_bu, (unsigned long)(p_bu0 & 0xFFFFFFu), r_bad);
    }

    /* S136-WO-43: GetDIBits query / 24bpp / bad biSize + StretchDIBits horizontal flip */
    if (CASE("S136-WO-43.gdi_stretchdibits_and_getdibits_formats_edges")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 4, 4), ob;
        BITMAPINFO bmi;
        DWORD src[16];
        BYTE out24[64];
        int r_q, r_24, r_bad, r_str, i;
        COLORREF c0, c3;

        ob = (HBITMAP)SelectObject(dc, bm);
        for (i = 0; i < 16; i++) src[i] = ((i % 4) == 0) ? 0x000000FFu /* x=0 blue */ : 0x00FF0000u /* red */;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4; bmi.bmiHeader.biHeight = -4;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        /* Flip horizontally: nSrcWidth = -4? Or nDestWidth = -4! Use nDestX=3, nDestWidth=-4 */
        r_str = StretchDIBits(dc, 3, 0, -4, 4, 0, 0, 4, 4, src, &bmi, DIB_RGB_COLORS, SRCCOPY);
        c0 = GetPixel(dc, 0, 0); /* flipped: was x=3 (red 0x0000FF) */
        c3 = GetPixel(dc, 3, 0); /* flipped: was x=0 (blue 0xFF0000) */

        SelectObject(dc, ob); /* deselect before GetDIBits */
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        r_q = GetDIBits(dc, bm, 0, 4, NULL, &bmi, DIB_RGB_COLORS);
        int q_ok = (r_q != 0 && bmi.bmiHeader.biWidth == 4 && bmi.bmiHeader.biHeight == 4);

        bmi.bmiHeader.biBitCount = 24;
        bmi.bmiHeader.biCompression = BI_RGB;
        r_24 = GetDIBits(dc, bm, 0, 4, out24, &bmi, DIB_RGB_COLORS);

        bmi.bmiHeader.biSize = 16;
        r_bad = GetDIBits(dc, bm, 0, 4, NULL, &bmi, DIB_RGB_COLORS);

        DeleteObject(bm); DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("str=%d:%06lX,%06lX gdib=q:%d:%d,24:%d,bad:%d",
            r_str, (unsigned long)(c0 & 0xFFFFFFu), (unsigned long)(c3 & 0xFFFFFFu),
            r_q != 0, q_ok, r_24, r_bad);
    }

    /* S136-WO-44: CombineRgn / OffsetRgn / EqualRgn / PtInRegion / RectInRegion boundaries */
    if (CASE("S136-WO-44.gdi_rgn_combine_offset_equal_pt_rect_in_region")) {
        HRGN r1 = CreateRectRgn(0, 0, 10, 10);
        HRGN r2 = CreateRectRgn(5, 5, 15, 15);
        HRGN e1 = CreateRectRgn(0, 0, 0, 0);
        HRGN e2 = CreateRectRgn(5, 5, 5, 5);
        HRGN dst = CreateRectRgn(0, 0, 0, 0);
        int c_and, c_or, c_xor, c_dif, c_cp, c_bad, c_n2, off_e, off_r;
        BOOL eq_e, pt_in, pt_rb, rc_t, rc_o, rc_e;
        RECT rt_touch = { 10, 0, 20, 10 }, rt_ov = { 9, 9, 20, 20 }, rt_emp = { 2, 2, 2, 2 };

        c_and = CombineRgn(dst, r1, r2, RGN_AND);
        c_or  = CombineRgn(dst, r1, r2, RGN_OR);
        c_xor = CombineRgn(dst, r1, r2, RGN_XOR);
        c_dif = CombineRgn(dst, r1, r2, RGN_DIFF);
        c_cp  = CombineRgn(dst, r1, NULL, RGN_COPY);
        c_n2  = CombineRgn(dst, r1, NULL, RGN_OR);
        c_bad = CombineRgn(dst, r1, r2, 99);
        off_e = OffsetRgn(e1, 5, 5);
        off_r = OffsetRgn(r1, 0, 0);
        eq_e  = EqualRgn(e1, e2);
        pt_in = PtInRegion(r1, 0, 0);
        pt_rb = PtInRegion(r1, 10, 10); /* right/bottom exclusive */
        rc_t  = RectInRegion(r1, &rt_touch);
        rc_o  = RectInRegion(r1, &rt_ov);
        rc_e  = RectInRegion(r1, &rt_emp);

        DeleteObject(r1); DeleteObject(r2); DeleteObject(e1); DeleteObject(e2); DeleteObject(dst);
        g_ret = 1; g_err = 0;
        ROW("cmb=%d,%d,%d,%d,%d,n2:%d,b:%d off=%d,%d eq=%d pt=%d,%d rc=%d,%d,%d",
            c_and, c_or, c_xor, c_dif, c_cp, c_n2, c_bad, off_e, off_r, eq_e, pt_in, pt_rb, rc_t, rc_o, rc_e);
    }

    /* S136-WO-45: CreatePalette / GetPaletteEntries / SetPaletteEntries / ResizePalette / GetNearestPaletteIndex */
    if (CASE("S136-WO-45.gdi_palette_create_entries_nearest_and_realize")) {
        struct { WORD ver, cnt; PALETTEENTRY e[4]; } lp;
        HPALETTE hp, hp_v0, hp_c0;
        PALETTEENTRY out[6];
        UINT g_q, g_oob, n_idx, s_ok, rz_ok, g_after;

        memset(&lp, 0, sizeof lp);
        lp.ver = 0x0100; lp.cnt = 1;
        hp_v0 = CreatePalette((LOGPALETTE *)&lp);
        lp.ver = 0x0300; lp.cnt = 0;
        hp_c0 = CreatePalette((LOGPALETTE *)&lp);

        lp.ver = 0x0300; lp.cnt = 4;
        lp.e[0].peRed = 255; lp.e[1].peGreen = 255; lp.e[2].peBlue = 255;
        lp.e[3].peRed = 128; lp.e[3].peGreen = 128; lp.e[3].peBlue = 128;
        hp = CreatePalette((LOGPALETTE *)&lp);

        g_q = GetPaletteEntries(hp, 0, 0, NULL);
        g_oob = GetPaletteEntries(hp, 10, 2, out);
        n_idx = GetNearestPaletteIndex(hp, RGB(10, 250, 5));
        rz_ok = ResizePalette(hp, 6);
        g_after = GetPaletteEntries(hp, 0, 6, out);
        s_ok = SetPaletteEntries(hp, 4, 1, &lp.e[0]);

        if (hp_v0) DeleteObject(hp_v0);
        if (hp_c0) DeleteObject(hp_c0);
        if (hp) DeleteObject(hp);
        g_ret = 1; g_err = 0;
        ROW("cr=v0:%d,c0:%d,ok:%d ge=q:%u,oob:%u near=%u rz=%u:%u:%d set=%u",
            hp_v0 != NULL, hp_c0 != NULL, hp != NULL, g_q, g_oob, n_idx,
            rz_ok, g_after, (out[5].peRed == 0 && out[5].peGreen == 0 && out[5].peBlue == 0), s_ok);
    }

    /* S136-WO-46: ExcludeClipRect / OffsetClipRgn / SetMetaRgn / GetMetaRgn */
    if (CASE("S136-WO-46.gdi_dc_clip_exclude_offset_and_meta_rgn")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 64, 64);
        HBITMAP ob = (HBITMAP)SelectObject(dc, bm);
        HRGN r = CreateRectRgn(0, 0, 40, 40), tmp = CreateRectRgn(0, 0, 0, 0);
        int o0, s1, ex1, ex2, sm, gc_after, gm_after;

        o0 = OffsetClipRgn(dc, 5, 5); /* no clip selected */
        s1 = SelectClipRgn(dc, r);
        ex1 = ExcludeClipRect(dc, 10, 10, 20, 20); /* punch hole -> COMPLEXREGION (3) */
        sm = SetMetaRgn(dc);
        gc_after = GetClipRgn(dc, tmp);
        gm_after = GetMetaRgn(dc, tmp);
        SelectClipRgn(dc, r);
        ex2 = ExcludeClipRect(dc, 0, 0, 40, 40);   /* exclude all -> NULLREGION (1) */

        SelectObject(dc, ob); DeleteObject(bm); DeleteObject(r); DeleteObject(tmp); DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("o0=%d s1=%d ex1=%d sm=%d gc=%d gm=%d ex2=%d", o0, s1, ex1, sm, gc_after, gm_after, ex2);
    }

    /* S136-WO-47: ReBarWindow32 bands count, height, idtoindex, showband, moveband, deleteband */
    if (CASE("S136-WO-47.comctl_rebar_bands_count_height_and_delete")) {
        HWND hp, hrb;
        REBARBANDINFOW rbi;
        LRESULT i1, i2, ibad, cnt1, id0, idm, mv, sh, del1, delb, cnt2;

        s136_reg_class(L"S136_CC", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_CC", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hrb = CreateWindowExW(0, REBARCLASSNAMEW, L"", WS_CHILD | RBS_VARHEIGHT, 0, 0, 300, 40, hp, NULL, GetModuleHandleW(NULL), NULL);

        memset(&rbi, 0, sizeof rbi);
        rbi.cbSize = 8; /* invalid cbSize */
        ibad = SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi);

        memset(&rbi, 0, sizeof rbi);
        rbi.cbSize = REBARBANDINFOW_V6_SIZE;
        rbi.fMask = RBBIM_ID | RBBIM_TEXT | RBBIM_SIZE;
        rbi.wID = 101; rbi.lpText = L"B1"; rbi.cx = 80;
        i1 = SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi);
        rbi.wID = 102; rbi.lpText = L"B2"; rbi.cx = 80;
        i2 = SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi);

        cnt1 = SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0);
        id0  = SendMessageW(hrb, RB_IDTOINDEX, 102, 0);
        idm  = SendMessageW(hrb, RB_IDTOINDEX, 999, 0);
        mv   = SendMessageW(hrb, RB_MOVEBAND, 0, 1);
        sh   = SendMessageW(hrb, RB_SHOWBAND, 0, FALSE);
        del1 = SendMessageW(hrb, RB_DELETEBAND, 0, 0);
        delb = SendMessageW(hrb, RB_DELETEBAND, 99, 0);
        cnt2 = SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0);

        DestroyWindow(hp);
        UnregisterClassW(L"S136_CC", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("ins=%d,%d,bad:%d cnt=%lld id=%lld,%lld mv=%d sh=%d del=%d,%d cnt2=%lld",
            i1 != 0, i2 != 0, ibad != 0, (long long)cnt1, (long long)id0, (long long)idm,
            mv != 0, sh != 0, del1 != 0, delb != 0, (long long)cnt2);
    }

    /* S136-WO-48: ComboBoxEx32 items, indent, combo/edit controls (CBS_DROPDOWN vs CBS_DROPDOWNLIST), delete */
    if (CASE("S136-WO-48.comctl_comboboxex_items_indent_delete_and_edit")) {
        HWND hp, hcb1, hcb2;
        COMBOBOXEXITEMW it;
        WCHAR buf[32] = {0};
        LRESULT i0, i1, cnt, gi, del_ok, del_oob;
        HWND c1, e1, c2, e2;
        char sa[32] = "-";

        s136_reg_class(L"S136_CBX", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_CBX", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hcb1 = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWN, 0, 0, 150, 100, hp, NULL, GetModuleHandleW(NULL), NULL);
        hcb2 = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 150, 100, hp, NULL, GetModuleHandleW(NULL), NULL);

        memset(&it, 0, sizeof it);
        it.mask = CBEIF_TEXT | CBEIF_INDENT | CBEIF_LPARAM;
        it.iItem = -1; it.pszText = L"Alpha"; it.iIndent = 2; it.lParam = 77;
        i0 = SendMessageW(hcb1, CBEM_INSERTITEMW, 0, (LPARAM)&it);
        it.iItem = 0; it.pszText = L"Zero"; it.iIndent = 1; it.lParam = 88;
        i1 = SendMessageW(hcb1, CBEM_INSERTITEMW, 0, (LPARAM)&it);

        cnt = SendMessageW(hcb1, CB_GETCOUNT, 0, 0);
        memset(&it, 0, sizeof it);
        it.mask = CBEIF_TEXT | CBEIF_INDENT | CBEIF_LPARAM;
        it.iItem = 1; it.pszText = buf; it.cchTextMax = 32;
        gi = SendMessageW(hcb1, CBEM_GETITEMW, 0, (LPARAM)&it);
        w2a(buf, sa, sizeof sa);

        c1 = (HWND)SendMessageW(hcb1, CBEM_GETCOMBOCONTROL, 0, 0);
        e1 = (HWND)SendMessageW(hcb1, CBEM_GETEDITCONTROL, 0, 0);
        c2 = (HWND)SendMessageW(hcb2, CBEM_GETCOMBOCONTROL, 0, 0);
        e2 = (HWND)SendMessageW(hcb2, CBEM_GETEDITCONTROL, 0, 0);

        del_ok  = SendMessageW(hcb1, CBEM_DELETEITEM, 0, 0);
        del_oob = SendMessageW(hcb1, CBEM_DELETEITEM, 99, 0);

        DestroyWindow(hp);
        UnregisterClassW(L"S136_CBX", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("ins=%lld,%lld cnt=%lld gi=%d[%s]:%d,%lld ctl=%d,%d,%d,%d del=%lld,%lld",
            (long long)i0, (long long)i1, (long long)cnt, gi != 0, sa, it.iIndent, (long long)it.lParam,
            c1 != NULL, e1 != NULL, c2 != NULL, e2 != NULL, (long long)del_ok, (long long)del_oob);
    }

    /* S136-WO-49: SysIPAddress32 blank/set/get/range/clear & SysLink LM_GETITEM / LM_GETIDEALHEIGHT */
    if (CASE("S136-WO-49.comctl_ipaddress_and_syslink_messages")) {
        HWND hp, hip, hlk;
        DWORD addr = 0;
        LRESULT b0, g1, b1, b2;
        LRESULT lm_g = -1, lm_h = -1;
        LITEM li;
        char uid[32] = "-", url[64] = "-";

        s136_reg_class(L"S136_IPL", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_IPL", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hip = CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD, 0, 0, 150, 24, hp, NULL, GetModuleHandleW(NULL), NULL);
        b0 = SendMessageW(hip, IPM_ISBLANK, 0, 0);
        SendMessageW(hip, IPM_SETADDRESS, 0, MAKEIPADDRESS(192, 168, 1, 42));
        g1 = SendMessageW(hip, IPM_GETADDRESS, 0, (LPARAM)&addr);
        b1 = SendMessageW(hip, IPM_ISBLANK, 0, 0);
        SendMessageW(hip, IPM_CLEARADDRESS, 0, 0);
        b2 = SendMessageW(hip, IPM_ISBLANK, 0, 0);

        hlk = CreateWindowExW(0, L"SysLink", L"Go <a id=\"ok\" href=\"https://example.com\">here</a>",
            WS_CHILD, 0, 0, 200, 30, hp, NULL, GetModuleHandleW(NULL), NULL);
        if (hlk) {
            memset(&li, 0, sizeof li);
            li.mask = LIF_ITEMINDEX | LIF_ITEMID | LIF_URL;
            li.iLink = 0;
            lm_g = SendMessageW(hlk, LM_GETITEM, 0, (LPARAM)&li);
            w2a(li.szID, uid, sizeof uid);
            w2a(li.szUrl, url, sizeof url);
            lm_h = SendMessageW(hlk, LM_GETIDEALHEIGHT, 0, 0);
        }
        DestroyWindow(hp);
        UnregisterClassW(L"S136_IPL", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("ip=b:%d,%d,%d g:%lld:%08lX lk=ex:%d,g:%lld[%s|%s],h:%d",
            b0 != 0, b1 != 0, b2 != 0, (long long)g1, (unsigned long)addr,
            hlk != NULL, (long long)lm_g, uid, url, lm_h > 0);
    }

    /* S136-WO-50: SysListView32 LVS_EX_CHECKBOXES state image mask, LVM_GETHEADER, LVM_GETSUBITEMRECT */
    if (CASE("S136-WO-50.comctl_listview_checkboxes_header_and_subitem_rect")) {
        HWND hp, hlv, hhdr;
        LVCOLUMNW col;
        LVITEMW it;
        RECT sr;
        LRESULT st1, st2, r_sr;

        s136_reg_class(L"S136_LV", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_LV", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        hlv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 280, 180, hp, NULL, GetModuleHandleW(NULL), NULL);
        SendMessageW(hlv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT,
            LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT);

        memset(&col, 0, sizeof col);
        col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 80; col.pszText = L"C0";
        SendMessageW(hlv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        col.pszText = L"C1"; col.cx = 90;
        SendMessageW(hlv, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

        memset(&it, 0, sizeof it);
        it.mask = LVIF_TEXT; it.iItem = 0; it.pszText = L"Row0";
        SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iSubItem = 1; it.pszText = L"Sub1";
        SendMessageW(hlv, LVM_SETITEMTEXTW, 0, (LPARAM)&it);

        st1 = SendMessageW(hlv, LVM_GETITEMSTATE, 0, LVIS_STATEIMAGEMASK);
        memset(&it, 0, sizeof it);
        it.stateMask = LVIS_STATEIMAGEMASK;
        it.state = INDEXTOSTATEIMAGEMASK(2);
        SendMessageW(hlv, LVM_SETITEMSTATE, 0, (LPARAM)&it);
        st2 = SendMessageW(hlv, LVM_GETITEMSTATE, 0, LVIS_STATEIMAGEMASK);

        hhdr = (HWND)SendMessageW(hlv, LVM_GETHEADER, 0, 0);
        memset(&sr, 0, sizeof sr);
        sr.top = 1; sr.left = LVIR_BOUNDS;
        r_sr = SendMessageW(hlv, LVM_GETSUBITEMRECT, 0, (LPARAM)&sr);

        DestroyWindow(hp);
        UnregisterClassW(L"S136_LV", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("st=%04lX,%04lX hdr=%d sr=%d:%d,%d",
            (unsigned long)st1, (unsigned long)st2, hhdr != NULL,
            r_sr != 0, sr.left == 80, (sr.right - sr.left) == 90);
    }

    /* S136-WO-51: SysTreeView32 TVS_CHECKBOXES default state, expand/collapse, GETITEMRECT collapsed child */
    if (CASE("S136-WO-51.comctl_treeview_checkbox_state_and_rect_edges")) {
        HWND hp, htv;
        TVINSERTSTRUCTW ins;
        HTREEITEM hr, hc;
        TVITEMW ti;
        RECT rc_c1, rc_c2;
        LRESULT st0, st1, cnt, gr1, gr2;

        s136_reg_class(L"S136_TV", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_TV", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        htv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | TVS_CHECKBOXES | TVS_HASLINES, 0, 0, 250, 180, hp, NULL, GetModuleHandleW(NULL), NULL);

        memset(&ins, 0, sizeof ins);
        ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT; ins.item.pszText = L"Root";
        hr = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        ins.hParent = hr; ins.item.pszText = L"Child";
        hc = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);

        cnt = SendMessageW(htv, TVM_GETCOUNT, 0, 0);
        st0 = SendMessageW(htv, TVM_GETITEMSTATE, (WPARAM)hr, TVIS_STATEIMAGEMASK);
        memset(&ti, 0, sizeof ti);
        ti.mask = TVIF_HANDLE | TVIF_STATE; ti.hItem = hr;
        ti.stateMask = TVIS_STATEIMAGEMASK; ti.state = INDEXTOSTATEIMAGEMASK(2);
        SendMessageW(htv, TVM_SETITEMW, 0, (LPARAM)&ti);
        st1 = SendMessageW(htv, TVM_GETITEMSTATE, (WPARAM)hr, TVIS_STATEIMAGEMASK);

        memset(&rc_c1, 0, sizeof rc_c1); memcpy(&rc_c1, &hc, sizeof hc);
        gr1 = SendMessageW(htv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc_c1); /* collapsed -> 0 */
        SendMessageW(htv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hr);
        memset(&rc_c2, 0, sizeof rc_c2); memcpy(&rc_c2, &hc, sizeof hc);
        gr2 = SendMessageW(htv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc_c2); /* expanded -> 1 */

        DestroyWindow(hp);
        UnregisterClassW(L"S136_TV", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("cnt=%lld st=%04lX,%04lX gr=%d,%d:%d",
            (long long)cnt, (unsigned long)st0, (unsigned long)st1,
            gr1 != 0, gr2 != 0, rc_c2.bottom > rc_c2.top);
    }

    /* S136-WO-52: ToolbarWindow32 commandtoindex, enable/check/state, addstring, getrect, delete OOB */
    if (CASE("S136-WO-52.comctl_toolbar_check_enable_string_and_rect")) {
        HWND hp, htb;
        TBBUTTON tb[2];
        RECT r_ok, r_mis;
        LRESULT c1, idx0, idxm, en0, en1, chk0, chk1, astr, gro, grm, delb;

        s136_reg_class(L"S136_TB", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_TB", L"", WS_POPUP, 0, 0, 300, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        htb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD, 0, 0, 300, 30, hp, NULL, GetModuleHandleW(NULL), NULL);
        SendMessageW(htb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);

        memset(tb, 0, sizeof tb);
        tb[0].idCommand = 201; tb[0].fsState = TBSTATE_ENABLED; tb[0].fsStyle = BTNS_BUTTON;
        tb[1].idCommand = 202; tb[1].fsState = TBSTATE_ENABLED; tb[1].fsStyle = BTNS_CHECK;
        SendMessageW(htb, TB_ADDBUTTONSW, 2, (LPARAM)tb);

        c1   = SendMessageW(htb, TB_BUTTONCOUNT, 0, 0);
        idx0 = SendMessageW(htb, TB_COMMANDTOINDEX, 202, 0);
        idxm = SendMessageW(htb, TB_COMMANDTOINDEX, 999, 0);
        en0  = SendMessageW(htb, TB_ISBUTTONENABLED, 201, 0);
        SendMessageW(htb, TB_ENABLEBUTTON, 201, FALSE);
        en1  = SendMessageW(htb, TB_ISBUTTONENABLED, 201, 0);
        chk0 = SendMessageW(htb, TB_ISBUTTONCHECKED, 202, 0);
        SendMessageW(htb, TB_CHECKBUTTON, 202, TRUE);
        chk1 = SendMessageW(htb, TB_ISBUTTONCHECKED, 202, 0);
        astr = SendMessageW(htb, TB_ADDSTRINGW, 0, (LPARAM)L"One\0Two\0");
        gro  = SendMessageW(htb, TB_GETRECT, 201, (LPARAM)&r_ok);
        grm  = SendMessageW(htb, TB_GETRECT, 999, (LPARAM)&r_mis);
        delb = SendMessageW(htb, TB_DELETEBUTTON, 99, 0);

        DestroyWindow(hp);
        UnregisterClassW(L"S136_TB", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("cnt=%lld idx=%lld,%lld en=%d,%d chk=%d,%d str=%lld gr=%d,%d delb=%d",
            (long long)c1, (long long)idx0, (long long)idxm, en0 != 0, en1 != 0,
            chk0 != 0, chk1 != 0, (long long)astr, gro != 0, grm != 0, delb != 0);
    }

    /* S136-WO-53: SysTabControl32 cursel OOB, curfocus, itemrect OOB, rowcount, deleteall */
    if (CASE("S136-WO-53.comctl_tab_cursel_oob_focus_rect_and_rows")) {
        HWND hp, htc;
        TCITEMW ti;
        RECT rc;
        LRESULT s1, s_oob, cs_after, cf1, gr_ok, gr_oob, rows, cnt2;

        s136_reg_class(L"S136_TC", 0, 0, NULL);
        hp = CreateWindowExW(0, L"S136_TC", L"", WS_POPUP, 0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        htc = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | TCS_MULTILINE, 0, 0, 250, 150, hp, NULL, GetModuleHandleW(NULL), NULL);

        memset(&ti, 0, sizeof ti);
        ti.mask = TCIF_TEXT;
        ti.pszText = L"T0"; SendMessageW(htc, TCM_INSERTITEMW, 0, (LPARAM)&ti);
        ti.pszText = L"T1"; SendMessageW(htc, TCM_INSERTITEMW, 1, (LPARAM)&ti);
        ti.pszText = L"T2"; SendMessageW(htc, TCM_INSERTITEMW, 2, (LPARAM)&ti);

        s1 = SendMessageW(htc, TCM_SETCURSEL, 1, 0);
        s_oob = SendMessageW(htc, TCM_SETCURSEL, 99, 0);
        cs_after = SendMessageW(htc, TCM_GETCURSEL, 0, 0);
        SendMessageW(htc, TCM_SETCURFOCUS, 2, 0);
        cf1 = SendMessageW(htc, TCM_GETCURFOCUS, 0, 0);
        gr_ok  = SendMessageW(htc, TCM_GETITEMRECT, 0, (LPARAM)&rc);
        gr_oob = SendMessageW(htc, TCM_GETITEMRECT, 99, (LPARAM)&rc);
        rows = SendMessageW(htc, TCM_GETROWCOUNT, 0, 0);
        SendMessageW(htc, TCM_DELETEALLITEMS, 0, 0);
        cnt2 = SendMessageW(htc, TCM_GETITEMCOUNT, 0, 0);

        DestroyWindow(hp);
        UnregisterClassW(L"S136_TC", GetModuleHandleW(NULL));
        g_ret = 1; g_err = 0;
        ROW("sel=%lld,oob:%lld,aft:%lld foc=%lld gr=%d,%d rows=%d cnt2=%lld",
            (long long)s1, (long long)s_oob, (long long)cs_after, (long long)cf1,
            gr_ok != 0, gr_oob != 0, rows >= 1, (long long)cnt2);
    }

    /* S136-WO-54: SHFileOperationW FO_RENAME, multi-file double-NUL FO_COPY, bad wFunc */
    if (CASE("S136-WO-54.shell_shfileoperation_rename_multi_and_badfunc")) {
        WCHAR d_src[MAX_PATH], d_dst[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], fr[MAX_PATH];
        WCHAR multi[MAX_PATH * 2 + 4], to2[MAX_PATH + 2];
        SHFILEOPSTRUCTW op;
        int r_ren, r_cp, r_bf;
        int ex_r, ex_c1, ex_c2;

        path_in(d_src, L"shfo_src"); path_in(d_dst, L"shfo_dst");
        CreateDirectoryW(d_src, NULL); CreateDirectoryW(d_dst, NULL);
        _snwprintf(f1, MAX_PATH, L"%ls\\a.txt", d_src);
        _snwprintf(f2, MAX_PATH, L"%ls\\b.txt", d_src);
        _snwprintf(fr, MAX_PATH, L"%ls\\r.txt", d_src);
        write_file_bytes(f1, "1", 1);
        write_file_bytes(f2, "2", 1);

        memset(multi, 0, sizeof multi); wcscpy(multi, f1);
        memset(to2, 0, sizeof to2); wcscpy(to2, fr);
        memset(&op, 0, sizeof op);
        op.wFunc = FO_RENAME; op.pFrom = multi; op.pTo = to2;
        op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
        r_ren = SHFileOperationW(&op);
        ex_r = (GetFileAttributesW(fr) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f1) == INVALID_FILE_ATTRIBUTES);

        /* Multi-file copy: fr\0f2\0\0 -> d_dst\0\0 */
        memset(multi, 0, sizeof multi);
        wcscpy(multi, fr);
        wcscpy(multi + wcslen(fr) + 1, f2);
        memset(to2, 0, sizeof to2); wcscpy(to2, d_dst);
        memset(&op, 0, sizeof op);
        op.wFunc = FO_COPY; op.pFrom = multi; op.pTo = to2;
        op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
        r_cp = SHFileOperationW(&op);
        {
            WCHAR c1[MAX_PATH], c2[MAX_PATH];
            _snwprintf(c1, MAX_PATH, L"%ls\\r.txt", d_dst);
            _snwprintf(c2, MAX_PATH, L"%ls\\b.txt", d_dst);
            ex_c1 = (GetFileAttributesW(c1) != INVALID_FILE_ATTRIBUTES);
            ex_c2 = (GetFileAttributesW(c2) != INVALID_FILE_ATTRIBUTES);
        }
        memset(&op, 0, sizeof op);
        op.wFunc = 99; op.pFrom = multi; op.pTo = to2;
        op.fFlags = FOF_SILENT | FOF_NOERRORUI;
        r_bf = SHFileOperationW(&op);

        g_ret = 1; g_err = 0;
        ROW("ren=%d:%d cp=%d:%d,%d bf=%d", r_ren, ex_r, r_cp, ex_c1, ex_c2, r_bf != 0);
    }

    /* S136-WO-55: SHGetFileInfoW PIDL displayname, directory attrs, smallicon, NULL path */
    if (CASE("S136-WO-55.shell_shgetfileinfo_pidl_dir_icon_and_null")) {
        SHFILEINFOW sfi;
        WCHAR fp[MAX_PATH];
        LPITEMIDLIST pidl = NULL;
        DWORD_PTR r_pidl = 0, r_dir, r_ico, r_nul;
        int dn_ok = 0, dir_f = 0, ico_ok = 0;

        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        path_in(fp, L"s136_sfi_file.txt");
        write_file_bytes(fp, "hi", 2);
        pidl = ILCreateFromPathW(fp);
        if (pidl) {
            memset(&sfi, 0, sizeof sfi);
            r_pidl = SHGetFileInfoW((LPCWSTR)pidl, 0, &sfi, sizeof sfi, SHGFI_PIDL | SHGFI_DISPLAYNAME);
            dn_ok = (sfi.szDisplayName[0] != 0 && wcsstr(sfi.szDisplayName, L"s136_sfi_file") != NULL);
            ILFree(pidl);
        }
        memset(&sfi, 0, sizeof sfi);
        sfi.dwAttributes = SFGAO_FOLDER;
        r_dir = SHGetFileInfoW(L"FakeDir", FILE_ATTRIBUTE_DIRECTORY, &sfi, sizeof sfi,
            SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED);
        dir_f = ((sfi.dwAttributes & SFGAO_FOLDER) != 0);

        memset(&sfi, 0, sizeof sfi);
        r_ico = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
            SHGFI_USEFILEATTRIBUTES | SHGFI_ICON | SHGFI_SMALLICON);
        ico_ok = (sfi.hIcon != NULL);
        if (sfi.hIcon) DestroyIcon(sfi.hIcon);

        memset(&sfi, 0, sizeof sfi);
        r_nul = SHGetFileInfoW(NULL, 0, &sfi, sizeof sfi, SHGFI_DISPLAYNAME);
        CoUninitialize();

        g_ret = 1; g_err = 0;
        ROW("pidl=%d:%d dir=%d:%d ico=%d:%d nul=%d",
            r_pidl != 0, dn_ok, r_dir != 0, dir_f, r_ico != 0, ico_ok, r_nul != 0);
    }

    /* S136-WO-56: AssocQueryKeyW & UrlApplySchemeW edges */
    if (CASE("S136-WO-56.shlwapi_assoc_query_key_and_url_apply_scheme_edges")) {
        HKEY hk = NULL, hk2 = NULL;
        HRESULT ha_ok, ha_mis, ha_bad;
        WCHAR u1[64] = {0}, u2[64] = {0}, u3[64] = {0}, u4[64] = {0}, u5[4] = {0};
        DWORD c1 = 64, c2 = 64, c3 = 64, c4 = 64, c5 = 4;
        HRESULT h1, h2, h3, h4, h5;
        char s1[64] = "-", s2[64] = "-", s3[64] = "-", s4[64] = "-";

        ha_ok  = AssocQueryKeyW(0, ASSOCKEY_CLASS, L".txt", NULL, &hk);
        if (hk) RegCloseKey(hk);
        ha_mis = AssocQueryKeyW(0, ASSOCKEY_CLASS, L".s136_nosuch_xyz", NULL, &hk2);
        if (hk2) RegCloseKey(hk2);
        ha_bad = AssocQueryKeyW(0, (ASSOCKEY)99, L".txt", NULL, &hk2);

        h1 = UrlApplySchemeW(L"www.example.com", u1, &c1, URL_APPLY_GUESSSCHEME); w2a(u1, s1, sizeof s1);
        h2 = UrlApplySchemeW(L"ftp.example.com", u2, &c2, URL_APPLY_GUESSSCHEME); w2a(u2, s2, sizeof s2);
        h3 = UrlApplySchemeW(L"https://already.org", u3, &c3, URL_APPLY_DEFAULT); w2a(u3, s3, sizeof s3);
        h4 = UrlApplySchemeW(L"plainhost", u4, &c4, URL_APPLY_DEFAULT); w2a(u4, s4, sizeof s4);
        h5 = UrlApplySchemeW(L"www.example.com", u5, &c5, URL_APPLY_GUESSSCHEME);

        g_ret = 1; g_err = 0;
        ROW("ak=%08lX,%08lX,%08lX u1=%08lX[%s] u2=%08lX[%s] u3=%08lX[%s] u4=%08lX[%s] u5=%08lX",
            (unsigned long)ha_ok, (unsigned long)ha_mis, (unsigned long)ha_bad,
            (unsigned long)h1, s1, (unsigned long)h2, s2, (unsigned long)h3, s3,
            (unsigned long)h4, s4, (unsigned long)h5);
    }

    /* S136-WO-57: PathCreateFromUrlW & UrlCreateFromPathW percent, pipe-drive, UNC, already-URL, smallbuf */
    if (CASE("S136-WO-57.shlwapi_path_url_from_to_percent_and_unc_edges")) {
        WCHAR b1[128] = {0}, b2[128] = {0}, b3[128] = {0}, b4[128] = {0}, b5[128] = {0}, bsm[4] = {0};
        DWORD c1 = 128, c2 = 128, c3 = 128, c4 = 128, c5 = 128, csm = 4;
        HRESULT p1, p2, p3, p4, u1, u2, u3, u_sm;
        char s1[64] = "-", s2[64] = "-", s3[64] = "-", s4[64] = "-", s5[64] = "-";

        p1 = PathCreateFromUrlW(L"file:///C:/a%20b/c%23d.txt", b1, &c1, 0); w2a(b1, s1, sizeof s1);
        p2 = PathCreateFromUrlW(L"file://server/share/x.txt", b2, &c2, 0); w2a(b2, s2, sizeof s2);
        p3 = PathCreateFromUrlW(L"file:///C|/dir/f.txt", b3, &c3, 0); w2a(b3, s3, sizeof s3);
        p4 = PathCreateFromUrlW(L"http://example.com/a", b4, &c4, 0);

        c4 = 128;
        u1 = UrlCreateFromPathW(L"C:\\a b\\c#d.txt", b4, &c4, 0); w2a(b4, s4, sizeof s4);
        u2 = UrlCreateFromPathW(L"\\\\server\\share\\a b", b5, &c5, 0); w2a(b5, s5, sizeof s5);
        c5 = 128;
        u3 = UrlCreateFromPathW(L"file:///C:/already.txt", b5, &c5, 0);
        u_sm = UrlCreateFromPathW(L"C:\\long\\path.txt", bsm, &csm, 0);

        g_ret = 1; g_err = 0;
        ROW("p=%08lX[%s],%08lX[%s],%08lX[%s],%08lX u=%08lX[%s],%08lX[%s],%08lX,sm:%08lX",
            (unsigned long)p1, s1, (unsigned long)p2, s2, (unsigned long)p3, s3, (unsigned long)p4,
            (unsigned long)u1, s4, (unsigned long)u2, s5, (unsigned long)u3, (unsigned long)u_sm);
    }

    /* S136-WO-58: DirectWrite IDWriteFontFace metrics, glyph indices, HasCharacter */
    if (CASE("S136-WO-58.dwrite_font_face_metrics_glyph_indices_and_haschar")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwc)(int, REFIID, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsfc)(void *, void **, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ffn)(void *, const WCHAR *, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gff)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gf)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_hc)(void *, UINT32, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cff)(void *, void **);
        typedef void    (STDMETHODCALLTYPE *fn_gm)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ggi)(void *, const UINT32 *, UINT32, UINT16 *);
        typedef struct { UINT16 upem, asc, desc; INT16 gap; UINT16 cap, xh; INT16 up, ut, sp, st; } DWF_M;
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        fn_dwc p_dwc = hdw ? (fn_dwc)GET(hdw, "DWriteCreateFactory") : NULL;
        HRESULT h_f = -1, h_col = -1, h_hc1 = -1, h_hc2 = -1, h_ff = -1, h_gi = -1;
        BOOL has_a = 0, has_pua = 1;
        DWF_M m;
        UINT16 gi[3] = { 0, 0, 99 };

        memset(&m, 0, sizeof m);
        if (p_dwc) {
            void *fac = NULL, *col = NULL, *fam = NULL, *fnt = NULL, *ff = NULL;
            h_f = p_dwc(0 /* SHARED */, &iid_dwf, &fac);
            if (SUCCEEDED(h_f) && fac) {
                h_col = ((fn_gsfc)vtbl_of(fac)[3])(fac, &col, FALSE);
                if (SUCCEEDED(h_col) && col) {
                    UINT32 idx = 0; BOOL ex = FALSE;
                    if (FAILED(((fn_ffn)vtbl_of(col)[5])(col, L"Arial", &idx, &ex)) || !ex) idx = 0;
                    if (SUCCEEDED(((fn_gff)vtbl_of(col)[4])(col, idx, &fam)) && fam) {
                        /* IDWriteFontList: 0..2 IUnk, 3 GetFontCollection, 4 GetFontCount, 5 GetFont */
                        if (SUCCEEDED(((fn_gf)vtbl_of(fam)[5])(fam, 0, &fnt)) && fnt) {
                            /* IDWriteFont: 0..2 IUnk, 3 GetFontFamily, 4 GetWeight, 5 GetStretch, 6 GetStyle,
                             * 7 IsSymbolFont, 8 GetFaceNames, 9 GetInformationalStrings, 10 GetSimulations,
                             * 11 GetMetrics, 12 HasCharacter, 13 CreateFontFace */
                            h_hc1 = ((fn_hc)vtbl_of(fnt)[12])(fnt, 'A', &has_a);
                            h_hc2 = ((fn_hc)vtbl_of(fnt)[12])(fnt, 0xE123, &has_pua);
                            h_ff  = ((fn_cff)vtbl_of(fnt)[13])(fnt, &ff);
                            if (SUCCEEDED(h_ff) && ff) {
                                /* IDWriteFontFace: 0..2 IUnk, 3 GetType, 4 GetFiles, 5 GetIndex, 6 GetSimulations,
                                 * 7 IsSymbolFont, 8 GetMetrics, 9 GetGlyphCount, 10 GetDesignGlyphMetrics,
                                 * 11 GetGlyphIndices */
                                UINT32 cps[3] = { 'A', ' ', 0xFFFF };
                                ((fn_gm)vtbl_of(ff)[8])(ff, &m);
                                h_gi = ((fn_ggi)vtbl_of(ff)[11])(ff, cps, 3, gi);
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
        if (hdw) FreeLibrary(hdw);
        g_ret = 1; g_err = 0;
        ROW("f=%08lX,%08lX hc=%08lX:%d,%08lX:%d ff=%08lX m=%d,%d gi=%08lX:%d,%d",
            (unsigned long)h_f, (unsigned long)h_col,
            (unsigned long)h_hc1, has_a != 0, (unsigned long)h_hc2, has_pua != 0,
            (unsigned long)h_ff, m.upem > 0, m.asc > 0,
            (unsigned long)h_gi, gi[0] != 0, gi[2] == 0);
    }
}

/* =========================================================================
 * Group 5: s136_com_ole_variant (S136-WO-59..72)
 * ========================================================================= */
typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    LONG ref;
    LONG create_cnt;
} S136CF;

static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *i, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = i; IClassFactory_AddRef(i); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_add(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((S136CF *)i)->ref); }
static ULONG STDMETHODCALLTYPE cf_rel(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((S136CF *)i)->ref); }
static HRESULT STDMETHODCALLTYPE cf_ci(IClassFactory *i, IUnknown *outer, REFIID riid, void **ppv)
{
    S136CF *c = (S136CF *)i;
    (void)outer;
    InterlockedIncrement(&c->create_cnt);
    return cf_qi(i, riid, ppv);
}
static HRESULT STDMETHODCALLTYPE cf_lock(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static const IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_add, cf_rel, cf_ci, cf_lock };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG ref;
    LONG rel_called;
} S136Unk;
static HRESULT STDMETHODCALLTYPE u_qi(IUnknown *i, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown)) { *p = i; IUnknown_AddRef(i); return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE u_add(IUnknown *i) { return (ULONG)InterlockedIncrement(&((S136Unk *)i)->ref); }
static ULONG STDMETHODCALLTYPE u_rel(IUnknown *i)
{ S136Unk *u = (S136Unk *)i; InterlockedIncrement(&u->rel_called); return (ULONG)InterlockedDecrement(&u->ref); }
static const IUnknownVtbl g_u_vtbl = { u_qi, u_add, u_rel };

static void grp_s136_com_ole_variant(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S136-WO-59: CoGetTreatAsClass & CoRegisterClassObject / CoGetClassObject / CoRevokeClassObject */
    if (CASE("S136-WO-59.ole32_co_get_treat_as_and_register_class_object")) {
        static const GUID clsid_rnd = { 0x13600001, 0x1360, 0x4136, { 0x81, 0x36, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
        CLSID out;
        S136CF cf = { &g_cf_vtbl, 1, 0 };
        DWORD reg = 0;
        IClassFactory *got = NULL;
        IUnknown *inst = NULL;
        HRESULT h_ta, h_tan, h_reg, h_badc, h_gco, h_ci, h_rev1, h_rev2;

        memset(&out, 0, sizeof out);
        h_ta  = CoGetTreatAsClass(&clsid_rnd, &out);
        int ta_eq = IsEqualCLSID(&out, &clsid_rnd);
        h_tan = CoGetTreatAsClass(&clsid_rnd, NULL);

        h_badc = CoRegisterClassObject(&clsid_rnd, (IUnknown *)&cf, 0, REGCLS_MULTIPLEUSE, &reg);
        h_reg  = CoRegisterClassObject(&clsid_rnd, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
        h_gco  = CoGetClassObject(&clsid_rnd, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&got);
        if (got) IClassFactory_Release(got);
        h_ci   = CoCreateInstance(&clsid_rnd, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inst);
        if (inst) IUnknown_Release(inst);
        h_rev1 = CoRevokeClassObject(reg);
        h_rev2 = CoRevokeClassObject(reg);

        g_ret = 1; g_err = 0;
        ROW("ta=%08lX:%d,n:%08lX reg=b:%08lX,ok:%08lX gco=%08lX ci=%08lX:%ld rev=%08lX,%08lX",
            (unsigned long)h_ta, ta_eq, (unsigned long)h_tan,
            (unsigned long)h_badc, (unsigned long)h_reg, (unsigned long)h_gco,
            (unsigned long)h_ci, (long)cf.create_cnt, (unsigned long)h_rev1, (unsigned long)h_rev2);
    }

    /* S136-WO-60: VariantCopyInd VT_BYREF|I4, BSTR, VARIANT (nested BYREF), in-place, NULL byref, bad VariantClear */
    if (CASE("S136-WO-60.oleaut_variant_copyind_byref_inplace_and_badclear")) {
        VARIANT src, dst, inner, vbad;
        LONG val = 1234;
        BSTR bs = SysAllocString(L"hello");
        HRESULT h_i4, h_bs, h_vv, h_vv2, h_nul, h_ip, h_clr;
        int bs_ok = 0, ip_ok = 0;

        VariantInit(&dst);
        VariantInit(&src); src.vt = VT_BYREF | VT_I4; src.plVal = &val;
        h_i4 = VariantCopyInd(&dst, &src);
        int i4_ok = (SUCCEEDED(h_i4) && dst.vt == VT_I4 && dst.lVal == 1234);
        VariantClear(&dst);

        VariantInit(&src); src.vt = VT_BYREF | VT_BSTR; src.pbstrVal = &bs;
        h_bs = VariantCopyInd(&dst, &src);
        bs_ok = (SUCCEEDED(h_bs) && dst.vt == VT_BSTR && dst.bstrVal != bs && wcscmp(dst.bstrVal, L"hello") == 0);
        VariantClear(&dst);

        VariantInit(&inner); inner.vt = VT_I4; inner.lVal = 77;
        VariantInit(&src); src.vt = VT_BYREF | VT_VARIANT; src.pvarVal = &inner;
        h_vv = VariantCopyInd(&dst, &src);
        int vv_ok = (SUCCEEDED(h_vv) && dst.vt == VT_I4 && dst.lVal == 77);
        VariantClear(&dst);

        /* BYREF|VARIANT pointing to BYREF|I4 */
        inner.vt = VT_BYREF | VT_I4; inner.plVal = &val;
        h_vv2 = VariantCopyInd(&dst, &src);
        VariantClear(&dst);

        /* BYREF|I4 with NULL plVal */
        src.vt = VT_BYREF | VT_I4; src.plVal = NULL;
        h_nul = VariantCopyInd(&dst, &src);

        /* In-place VariantCopyInd(&dst, &dst) */
        dst.vt = VT_BYREF | VT_I4; dst.plVal = &val;
        h_ip = VariantCopyInd(&dst, &dst);
        ip_ok = (SUCCEEDED(h_ip) && dst.vt == VT_I4 && dst.lVal == 1234);
        VariantClear(&dst);

        memset(&vbad, 0, sizeof vbad);
        vbad.vt = 0x7FFF;
        h_clr = VariantClear(&vbad);
        SysFreeString(bs);

        g_ret = 1; g_err = 0;
        ROW("i4=%08lX:%d bs=%08lX:%d vv=%08lX:%d vv2=%08lX nul=%08lX ip=%08lX:%d clr=%08lX",
            (unsigned long)h_i4, i4_ok, (unsigned long)h_bs, bs_ok,
            (unsigned long)h_vv, vv_ok, (unsigned long)h_vv2, (unsigned long)h_nul,
            (unsigned long)h_ip, ip_ok, (unsigned long)h_clr);
    }

    /* S136-WO-61: VarDecFromStr & VarBstrFromDec accounting parens, grouping, sci notation, trailing zeros, overflow */
    if (CASE("S136-WO-61.oleaut_vardec_from_str_and_bstr_roundtrip")) {
        DECIMAL d;
        BSTR b1 = NULL, b2 = NULL;
        HRESULT h1, h2, h3, h4, h5, h6, h7, hb1, hb2;
        char s1[32] = "-", s2[32] = "-";

        h1 = VarDecFromStr(L"1.50", 0x0409, 0, &d);
        hb1 = VarBstrFromDec(&d, 0x0409, 0, &b1);
        if (b1) { w2a(b1, s1, sizeof s1); SysFreeString(b1); }

        h2 = VarDecFromStr(L"(12.5)", 0x0409, 0, &d);
        hb2 = VarBstrFromDec(&d, 0x0409, 0, &b2);
        if (b2) { w2a(b2, s2, sizeof s2); SysFreeString(b2); }

        h3 = VarDecFromStr(L"1,234.56", 0x0409, 0, &d);
        h4 = VarDecFromStr(L"1e5", 0x0409, 0, &d);
        h5 = VarDecFromStr(L"abc", 0x0409, 0, &d);
        h6 = VarDecFromStr(L"", 0x0409, 0, &d);
        h7 = VarDecFromStr(L"1e30", 0x0409, 0, &d);

        g_ret = 1; g_err = 0;
        ROW("d1=%08lX/%08lX[%s] d2=%08lX/%08lX[%s] grp=%08lX sci=%08lX bad=%08lX emp=%08lX ov=%08lX",
            (unsigned long)h1, (unsigned long)hb1, s1,
            (unsigned long)h2, (unsigned long)hb2, s2,
            (unsigned long)h3, (unsigned long)h4, (unsigned long)h5, (unsigned long)h6, (unsigned long)h7);
    }

    /* S136-WO-62: VarDateFromStr & VarBstrFromDate ISO/US/time/leap-invalid/flags */
    if (CASE("S136-WO-62.oleaut_vardate_from_str_and_bstr_from_date")) {
        DATE dt1 = 0, dt2 = 0, dt3 = 0, dt4 = 0, dt5 = 0;
        HRESULT h1, h2, h3, h4, h5, hb1, hb2;
        BSTR b1 = NULL, b2 = NULL;
        char s1[48] = "-", s2[48] = "-";

        h1 = VarDateFromStr(L"2025-03-15", 0x0409, 0, &dt1);
        h2 = VarDateFromStr(L"03/15/2025", 0x0409, 0, &dt2);
        h3 = VarDateFromStr(L"14:30:00", 0x0409, VAR_TIMEVALUEONLY, &dt3);
        h4 = VarDateFromStr(L"2025-02-29", 0x0409, 0, &dt4); /* 2025 not leap */
        h5 = VarDateFromStr(L"15 Mar 2025", 0x0409, VAR_DATEVALUEONLY, &dt5);

        hb1 = VarBstrFromDate(dt1, LOCALE_INVARIANT, VAR_DATEVALUEONLY, &b1);
        if (b1) { w2a(b1, s1, sizeof s1); SysFreeString(b1); }
        hb2 = VarBstrFromDate(dt3, LOCALE_INVARIANT, VAR_TIMEVALUEONLY, &b2);
        if (b2) { w2a(b2, s2, sizeof s2); SysFreeString(b2); }

        g_ret = 1; g_err = 0;
        ROW("h=%08lX,%08lX:%d,%08lX,%08lX,%08lX:%d b1=%08lX[%s] b2=%08lX[%s]",
            (unsigned long)h1, (unsigned long)h2, dt1 == dt2,
            (unsigned long)h3, (unsigned long)h4, (unsigned long)h5, dt5 == dt1,
            (unsigned long)hb1, s1, (unsigned long)hb2, s2);
    }

    /* S136-WO-63: VarFormatNumber / VarFormatPercent / VarFormatCurrency */
    if (CASE("S136-WO-63.oleaut_varformat_number_percent_currency")) {
        VARIANT v;
        BSTR b1 = NULL, b2 = NULL, b3 = NULL, b4 = NULL;
        HRESULT h1, h2, h3, h4;
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-";

        VariantInit(&v); v.vt = VT_R8; v.dblVal = -0.5;
        h1 = VarFormatNumber(&v, 2, -1 /* inc lead */, -1 /* parens */, 0, 0, &b1);
        if (b1) { w2a(b1, s1, sizeof s1); SysFreeString(b1); }

        v.dblVal = 12345.678;
        h2 = VarFormatNumber(&v, 2, -1, 0, -1 /* group */, 0, &b2);
        if (b2) { w2a(b2, s2, sizeof s2); SysFreeString(b2); }

        v.dblVal = 0.125;
        h3 = VarFormatPercent(&v, 2, -1, 0, 0, 0, &b3);
        if (b3) { w2a(b3, s3, sizeof s3); SysFreeString(b3); }

        v.dblVal = -12.5;
        h4 = VarFormatCurrency(&v, 2, -1, -1, 0, 0, &b4);
        if (b4) { w2a(b4, s4, sizeof s4); SysFreeString(b4); }

        g_ret = 1; g_err = 0;
        ROW("n1=%08lX[%s] n2=%08lX[%s] pct=%08lX[%s] cur=%08lX[%s]",
            (unsigned long)h1, s1, (unsigned long)h2, s2,
            (unsigned long)h3, s3, (unsigned long)h4, s4);
    }

    /* S136-WO-64: SafeArrayCreateVectorEx / AccessData nested locks / Destroy locked / Unaccess unlocked / PtrOfIndex / CopyData */
    if (CASE("S136-WO-64.oleaut_safearray_access_locks_ptr_and_copydata")) {
        SAFEARRAY *sa = SafeArrayCreateVectorEx(VT_I4, -5, 4, NULL);
        SAFEARRAY *sa_dif = SafeArrayCreateVectorEx(VT_I4, 0, 3, NULL);
        LONG lb = 0, ub = 0, idx_ok = -3, idx_oob = 0;
        void *p1 = NULL, *p2 = NULL, *pi = NULL;
        HRESULT h_a1 = -1, h_a2 = -1, h_dl = -1, h_u1 = -1, h_u2 = -1, h_u3 = -1;
        HRESULT h_po = -1, h_pb = -1, h_cd = -1;
        USHORT lk_after = 99;

        if (sa) {
            SafeArrayGetLBound(sa, 1, &lb);
            SafeArrayGetUBound(sa, 1, &ub);
            h_a1 = SafeArrayAccessData(sa, &p1);
            h_a2 = SafeArrayAccessData(sa, &p2);
            lk_after = sa->cLocks;
            h_dl = SafeArrayDestroy(sa); /* locked -> DISP_E_ARRAYISLOCKED */
            h_u1 = SafeArrayUnaccessData(sa);
            h_u2 = SafeArrayUnaccessData(sa);
            h_u3 = SafeArrayUnaccessData(sa); /* extra unaccess -> E_UNEXPECTED */
            h_po = SafeArrayPtrOfIndex(sa, &idx_ok, &pi);
            h_pb = SafeArrayPtrOfIndex(sa, &idx_oob, &pi);
            if (sa_dif) h_cd = SafeArrayCopyData(sa, sa_dif);
            SafeArrayDestroy(sa);
        }
        if (sa_dif) SafeArrayDestroy(sa_dif);
        g_ret = 1; g_err = 0;
        ROW("bnd=%ld..%ld acc=%08lX,%08lX:%u dl=%08lX un=%08lX,%08lX,%08lX ptr=%08lX,%08lX cd=%08lX",
            (long)lb, (long)ub, (unsigned long)h_a1, (unsigned long)h_a2, (unsigned)lk_after,
            (unsigned long)h_dl, (unsigned long)h_u1, (unsigned long)h_u2, (unsigned long)h_u3,
            (unsigned long)h_po, (unsigned long)h_pb, (unsigned long)h_cd);
    }

    /* S136-WO-65: BSTR SysAllocString(NULL/""), SysAllocStringLen(NULL,5), SysAllocStringByteLen odd, SysReAllocString(NULL) */
    if (CASE("S136-WO-65.oleaut_bstr_alloc_byte_len_and_realloc_null")) {
        BSTR b_nul = SysAllocString(NULL);
        BSTR b_emp = SysAllocString(L"");
        BSTR b_len = SysAllocStringLen(NULL, 5);
        BSTR b_byt = SysAllocStringByteLen("abc", 3);
        UINT l_emp = SysStringLen(b_emp), bl_emp = SysStringByteLen(b_emp);
        UINT l_len = SysStringLen(b_len);
        UINT l_byt = SysStringLen(b_byt), bl_byt = SysStringByteLen(b_byt);
        BSTR b_ra = SysAllocString(L"xy");
        INT ra1 = SysReAllocStringLen(&b_ra, NULL, 6);
        UINT l_ra1 = SysStringLen(b_ra);
        int pref_ok = (b_ra && b_ra[0] == L'x' && b_ra[1] == L'y');
        INT ra2 = SysReAllocString(&b_ra, NULL);
        int ra2_nul = (b_ra == NULL);

        SysFreeString(b_emp); SysFreeString(b_len); SysFreeString(b_byt);
        g_ret = 1; g_err = 0;
        ROW("n=%d e=%d:%u,%u l=%d:%u b=%d:%u,%u ra=%d:%u:%d,%d:%d nl=%u,%u",
            b_nul != NULL, b_emp != NULL, l_emp, bl_emp, b_len != NULL, l_len,
            b_byt != NULL, l_byt, bl_byt, ra1, l_ra1, pref_ok, ra2, ra2_nul,
            SysStringLen(NULL), SysStringByteLen(NULL));
    }

    /* S136-WO-66: VarDiv (0/0 overflow vs 5/0 div0), VarIdiv, VarMod, VarPow, VarNeg(INT_MIN), VarCmp NULL/EMPTY */
    if (CASE("S136-WO-66.oleaut_var_math_div_idiv_mod_pow_neg_and_cmp")) {
        VARIANT a, b, r;
        HRESULT h_d, h_d0, h_00, h_id, h_m, h_m0, h_p, h_neg, h_cn, h_ce;
        VARTYPE vt_d = 0, vt_neg = 0;
        LONG idv = 0, mv = 0;
        double dv = 0, pv = 0;

        VariantInit(&a); VariantInit(&b); VariantInit(&r);
        a.vt = VT_I4; a.lVal = 5; b.vt = VT_I4; b.lVal = 2;
        h_d = VarDiv(&a, &b, &r); vt_d = r.vt; dv = (r.vt == VT_R8) ? r.dblVal : 0; VariantClear(&r);

        b.lVal = 0;
        h_d0 = VarDiv(&a, &b, &r); VariantClear(&r);
        a.lVal = 0;
        h_00 = VarDiv(&a, &b, &r); VariantClear(&r);

        a.lVal = 7; b.lVal = 2;
        h_id = VarIdiv(&a, &b, &r); idv = r.lVal; VariantClear(&r);
        b.lVal = 4;
        h_m = VarMod(&a, &b, &r); mv = r.lVal; VariantClear(&r);
        b.lVal = 0;
        h_m0 = VarMod(&a, &b, &r); VariantClear(&r);

        a.lVal = 2; b.lVal = 10;
        h_p = VarPow(&a, &b, &r); pv = (r.vt == VT_R8) ? r.dblVal : 0; VariantClear(&r);

        a.vt = VT_I4; a.lVal = INT_MIN;
        h_neg = VarNeg(&a, &r); vt_neg = r.vt; VariantClear(&r);

        a.vt = VT_NULL; b.vt = VT_I4; b.lVal = 0;
        h_cn = VarCmp(&a, &b, 0x0409, 0);
        a.vt = VT_EMPTY;
        h_ce = VarCmp(&a, &b, 0x0409, 0);

        g_ret = 1; g_err = 0;
        ROW("div=%08lX:%u:%.1f,d0:%08lX,00:%08lX id=%08lX:%ld mod=%08lX:%ld,m0:%08lX pow=%08lX:%.0f neg=%08lX:%u cmp=%08lX,%08lX",
            (unsigned long)h_d, (unsigned)vt_d, dv, (unsigned long)h_d0, (unsigned long)h_00,
            (unsigned long)h_id, (long)idv, (unsigned long)h_m, (long)mv, (unsigned long)h_m0,
            (unsigned long)h_p, pv, (unsigned long)h_neg, (unsigned)vt_neg,
            (unsigned long)h_cn, (unsigned long)h_ce);
    }

    /* S136-WO-67: CreateItemMoniker / CreatePointerMoniker / CreateClassMoniker / IsSystemMoniker / Hash */
    if (CASE("S136-WO-67.ole32_item_pointer_class_moniker_ops")) {
        static const GUID clsid_t = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00 } };
        S136Unk u1 = { &g_u_vtbl, 1, 0 }, u2 = { &g_u_vtbl, 1, 0 };
        IMoniker *mi1 = NULL, *mi2 = NULL, *mp1 = NULL, *mp2 = NULL, *mc = NULL;
        IBindCtx *bc = NULL;
        DWORD sys_i = 0, sys_p = 0, sys_c = 0, hash_i = 0;
        HRESULT eq_i = -1, eq_p = -1, h_dn = -1;
        char dn[64] = "-";

        CreateBindCtx(0, &bc);
        CreateItemMoniker(L"!", L"Item1", &mi1);
        CreateItemMoniker(L"!", L"item1", &mi2); /* case-insensitive */
        CreatePointerMoniker((IUnknown *)&u1, &mp1);
        CreatePointerMoniker((IUnknown *)&u2, &mp2);
        CreateClassMoniker(&clsid_t, &mc);

        if (mi1 && mi2) {
            IMoniker_IsSystemMoniker(mi1, &sys_i);
            eq_i = IMoniker_IsEqual(mi1, mi2);
            IMoniker_Hash(mi1, &hash_i);
        }
        if (mp1 && mp2) {
            IMoniker_IsSystemMoniker(mp1, &sys_p);
            eq_p = IMoniker_IsEqual(mp1, mp2);
        }
        if (mc && bc) {
            LPOLESTR s = NULL;
            IMoniker_IsSystemMoniker(mc, &sys_c);
            h_dn = IMoniker_GetDisplayName(mc, bc, NULL, &s);
            if (s) { w2a(s, dn, sizeof dn); CoTaskMemFree(s); }
        }
        if (mi1) IMoniker_Release(mi1);
        if (mi2) IMoniker_Release(mi2);
        if (mp1) IMoniker_Release(mp1);
        if (mp2) IMoniker_Release(mp2);
        if (mc)  IMoniker_Release(mc);
        if (bc)  IBindCtx_Release(bc);

        g_ret = 1; g_err = 0;
        ROW("sys=%lu,%lu,%lu eq=%08lX,%08lX hash=%d dn=%08lX[%s]",
            (unsigned long)sys_i, (unsigned long)sys_p, (unsigned long)sys_c,
            (unsigned long)eq_i, (unsigned long)eq_p, hash_i != 0, (unsigned long)h_dn, dn);
    }

    /* S136-WO-68: ReleaseStgMedium TYMED_HGLOBAL with/without pUnkForRelease, TYMED_ISTREAM, OleIsCurrentClipboard */
    if (CASE("S136-WO-68.ole32_release_stgmedium_and_ole_clipboard")) {
        STGMEDIUM m1, m2, m3;
        S136Unk u = { &g_u_vtbl, 2, 0 };
        HGLOBAL hg1 = GlobalAlloc(GMEM_MOVEABLE, 16), hg2 = GlobalAlloc(GMEM_MOVEABLE, 16);
        IStream *st = NULL;
        HRESULT h_cb;

        memset(&m1, 0, sizeof m1); m1.tymed = TYMED_HGLOBAL; m1.hGlobal = hg1;
        ReleaseStgMedium(&m1);

        memset(&m2, 0, sizeof m2); m2.tymed = TYMED_HGLOBAL; m2.hGlobal = hg2; m2.pUnkForRelease = (IUnknown *)&u;
        ReleaseStgMedium(&m2);
        int hg2_alive = (GlobalSize(hg2) >= 16);
        GlobalFree(hg2);

        CreateStreamOnHGlobal(NULL, TRUE, &st);
        memset(&m3, 0, sizeof m3); m3.tymed = TYMED_ISTREAM; m3.pstm = st;
        ReleaseStgMedium(&m3);

        h_cb = OleIsCurrentClipboard(NULL);
        g_ret = 1; g_err = 0;
        ROW("m1=%lu m2=%lu:rel=%ld,alive=%d m3=%lu cb=%08lX",
            (unsigned long)m1.tymed, (unsigned long)m2.tymed, (long)u.rel_called,
            hg2_alive, (unsigned long)m3.tymed, (unsigned long)h_cb);
    }

    /* S136-WO-69: PropVariantClear invalid vt & CreateILockBytesOnHGlobal WriteAt/ReadAt/SetSize/Stat */
    if (CASE("S136-WO-69.ole32_propvariant_clear_badvt_and_ilockbytes")) {
        PROPVARIANT pv;
        ILockBytes *lb = NULL;
        HRESULT h_bad, h_cr, h_w, h_r, h_ss, h_st;
        ULONG nw = 0, nr = 0;
        BYTE buf[16];
        STATSTG stg;
        ULARGE_INTEGER off, nsz;

        memset(&pv, 0, sizeof pv);
        pv.vt = 0x7FFF;
        h_bad = PropVariantClear(&pv);

        h_cr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        h_w = h_r = h_ss = h_st = -1;
        memset(&stg, 0, sizeof stg);
        if (SUCCEEDED(h_cr) && lb) {
            off.QuadPart = 2;
            h_w = ILockBytes_WriteAt(lb, off, "ABCD", 4, &nw);
            off.QuadPart = 0;
            memset(buf, 0xCC, sizeof buf);
            h_r = ILockBytes_ReadAt(lb, off, buf, 10, &nr); /* short read 6 bytes */
            nsz.QuadPart = 12;
            h_ss = ILockBytes_SetSize(lb, nsz);
            h_st = ILockBytes_Stat(lb, &stg, STATFLAG_NONAME);
            ILockBytes_Release(lb);
        }
        g_ret = 1; g_err = 0;
        ROW("pvc=%08lX lb=%08lX w=%08lX:%lu r=%08lX:%lu:%02X,%02X ss=%08lX st=%08lX:%llu",
            (unsigned long)h_bad, (unsigned long)h_cr, (unsigned long)h_w, (unsigned long)nw,
            (unsigned long)h_r, (unsigned long)nr, buf[0], buf[2],
            (unsigned long)h_ss, (unsigned long)h_st, (unsigned long long)stg.cbSize.QuadPart);
    }

    /* S136-WO-70: PropSys PropVariantToBoolean / Int64 / Double / GUID coercions */
    if (CASE("S136-WO-70.propsys_propvariant_coercions_bool_int64_guid")) {
        typedef HRESULT (WINAPI *fn_tb)(const PROPVARIANT *, BOOL *);
        typedef HRESULT (WINAPI *fn_ti64)(const PROPVARIANT *, LONGLONG *);
        typedef HRESULT (WINAPI *fn_td)(const PROPVARIANT *, double *);
        typedef HRESULT (WINAPI *fn_tg)(const PROPVARIANT *, GUID *);
        typedef HRESULT (WINAPI *fn_ig)(REFGUID, PROPVARIANT *);
        HMODULE hp = LoadLibraryW(L"propsys.dll");
        fn_tb p_tb = hp ? (fn_tb)GET(hp, "PropVariantToBoolean") : NULL;
        fn_ti64 p_ti = hp ? (fn_ti64)GET(hp, "PropVariantToInt64") : NULL;
        fn_td p_td = hp ? (fn_td)GET(hp, "PropVariantToDouble") : NULL;
        fn_tg p_tg = hp ? (fn_tg)GET(hp, "PropVariantToGUID") : NULL;
        fn_ig p_ig = hp ? (fn_ig)GET(hp, "InitPropVariantFromGUIDAsString") : NULL;
        HRESULT hb1 = -1, hb2 = -1, hi1 = -1, hi_ov = -1, hd1 = -1, hg1 = -1, hg2 = -1;
        BOOL b1 = 0, b2 = 1;
        LONGLONG i1 = 0, i2 = 0;
        double d1 = 0;
        int geq = 0;

        if (p_tb && p_ti && p_td && p_tg && p_ig) {
            static const GUID g_in = { 0xAABBCCDD, 0x1122, 0x3344, { 0x55,0x66,0x77,0x88,0x99,0x00,0xAA,0xBB } };
            PROPVARIANT pv;
            GUID g_out;
            memset(&pv, 0, sizeof pv); pv.vt = VT_LPWSTR; pv.pwszVal = L"true";
            hb1 = p_tb(&pv, &b1);
            pv.pwszVal = L"notabool";
            hb2 = p_tb(&pv, &b2);

            pv.pwszVal = L"-1234567890123";
            hi1 = p_ti(&pv, &i1);
            pv.vt = VT_UI8; pv.uhVal.QuadPart = 0xFFFFFFFFFFFFFFFFULL;
            hi_ov = p_ti(&pv, &i2);

            pv.vt = VT_LPWSTR; pv.pwszVal = L"3.25";
            hd1 = p_td(&pv, &d1);

            memset(&pv, 0, sizeof pv);
            hg1 = p_ig(&g_in, &pv);
            memset(&g_out, 0, sizeof g_out);
            hg2 = p_tg(&pv, &g_out);
            geq = IsEqualGUID(&g_in, &g_out);
            PropVariantClear(&pv);
        }
        if (hp) FreeLibrary(hp);
        g_ret = 1; g_err = 0;
        ROW("b=%08lX:%d,%08lX i64=%08lX:%lld,ov:%08lX dbl=%08lX:%.2f g=%08lX,%08lX:%d",
            (unsigned long)hb1, b1 != 0, (unsigned long)hb2,
            (unsigned long)hi1, (long long)i1, (unsigned long)hi_ov,
            (unsigned long)hd1, d1, (unsigned long)hg1, (unsigned long)hg2, geq);
    }

    /* S136-WO-71: CoGetCurrentProcess / CoGetMarshalSizeMax / CoMarshalInterface / CoUnmarshalInterface / empty stream */
    if (CASE("S136-WO-71.ole32_marshal_interface_and_empty_stream_edges")) {
        DWORD cp1 = CoGetCurrentProcess(), cp2 = CoGetCurrentProcess();
        IStream *st = NULL, *st_emp = NULL;
        S136Unk u = { &g_u_vtbl, 1, 0 };
        IUnknown *uout = NULL;
        ULONG msz = 0;
        HRESULT h_msz = -1, h_mar = -1, h_unm = -1, h_emp = -1;
        LARGE_INTEGER z = { { 0, 0 } };

        CreateStreamOnHGlobal(NULL, TRUE, &st);
        h_msz = CoGetMarshalSizeMax(&msz, &IID_IUnknown, (IUnknown *)&u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        if (st) {
            h_mar = CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
            h_unm = CoUnmarshalInterface(st, &IID_IUnknown, (void **)&uout);
            if (uout) IUnknown_Release(uout);
            IStream_Release(st);
        }
        CreateStreamOnHGlobal(NULL, TRUE, &st_emp);
        if (st_emp) {
            h_emp = CoGetInterfaceAndReleaseStream(st_emp, &IID_IUnknown, (void **)&uout);
        }
        g_ret = 1; g_err = 0;
        ROW("cp=%d msz=%08lX:%d mar=%08lX unm=%08lX:%d emp=%08lX",
            cp1 != 0 && cp1 == cp2, (unsigned long)h_msz, msz > 0,
            (unsigned long)h_mar, (unsigned long)h_unm, uout == (IUnknown *)&u, (unsigned long)h_emp);
    }

    /* S136-WO-72: StringFromCLSID / CLSIDFromProgID missing & empty / CoDosDateTimeToFileTime edges */
    if (CASE("S136-WO-72.ole32_string_clsid_progid_and_dosdatetime")) {
        static const GUID g = { 0x01020304, 0x0506, 0x0708, { 0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10 } };
        LPOLESTR s = NULL;
        CLSID out;
        HRESULT h_s, h_nb, h_pm, h_pe;
        FILETIME ft;
        WORD dd = 0, dt = 0;
        BOOL b_dt1, b_dt2, b_ft1;
        char sa[48] = "-";

        h_s = StringFromCLSID(&g, &s);
        if (s) { w2a(s, sa, sizeof sa); CoTaskMemFree(s); }
        h_nb = CLSIDFromString(L"01020304-0506-0708-090A-0B0C0D0E0F10", &out); /* missing braces */
        h_pm = CLSIDFromProgID(L"NoSuchProgID.S136.1", &out);
        h_pe = CLSIDFromProgID(L"", &out);

        b_dt1 = CoDosDateTimeToFileTime((WORD)((2025 - 1980) << 9 | (3 << 5) | 15), (WORD)((12 << 11) | (30 << 5) | 5), &ft);
        b_ft1 = CoFileTimeToDosDateTime(&ft, &dd, &dt);
        b_dt2 = CoDosDateTimeToFileTime(0, 0, &ft); /* invalid day=0, month=0 */

        g_ret = 1; g_err = 0;
        ROW("s=%08lX[%s] nb=%08lX pm=%08lX pe=%08lX dt=%d,%d:%04X,%04X,z:%d",
            (unsigned long)h_s, sa, (unsigned long)h_nb, (unsigned long)h_pm, (unsigned long)h_pe,
            b_dt1, b_ft1, dd, dt, b_dt2);
    }

    CoUninitialize();
}

/* =========================================================================
 * Group 6: s136_net_media_misc (S136-WO-73..79)
 * ========================================================================= */
static BOOL CALLBACK s136_acm_cb(HANDLE hadid, DWORD_PTR dwInst, DWORD fdwSupport)
{
    int *cnt = (int *)dwInst;
    (void)hadid; (void)fdwSupport;
    (*cnt)++;
    return FALSE; /* stop on first */
}

static void grp_s136_net_media_misc(int arg)
{
    (void)arg;

    /* S136-WO-73: WinINet InternetCombineUrlW & HttpAddRequestHeadersW ADD_IF_NEW / REPLACE / COALESCE_WITH_SEMICOLON */
    if (CASE("S136-WO-73.wininet_combine_url_and_add_headers_flags")) {
        typedef HANDLE (WINAPI *fn_io)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HANDLE (WINAPI *fn_ic)(HANDLE, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef HANDLE (WINAPI *fn_ho)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
        typedef BOOL   (WINAPI *fn_ah)(HANDLE, LPCWSTR, DWORD, DWORD);
        typedef BOOL   (WINAPI *fn_qi)(HANDLE, DWORD, LPVOID, LPDWORD, LPDWORD);
        typedef BOOL   (WINAPI *fn_cl)(HANDLE);
        typedef BOOL   (WINAPI *fn_cmb)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD);
        HMODULE hi = LoadLibraryW(L"wininet.dll");
        fn_io p_io = hi ? (fn_io)GET(hi, "InternetOpenW") : NULL;
        fn_ic p_ic = hi ? (fn_ic)GET(hi, "InternetConnectW") : NULL;
        fn_ho p_ho = hi ? (fn_ho)GET(hi, "HttpOpenRequestW") : NULL;
        fn_ah p_ah = hi ? (fn_ah)GET(hi, "HttpAddRequestHeadersW") : NULL;
        fn_qi p_qi = hi ? (fn_qi)GET(hi, "HttpQueryInfoW") : NULL;
        fn_cl p_cl = hi ? (fn_cl)GET(hi, "InternetCloseHandle") : NULL;
        fn_cmb p_cmb = hi ? (fn_cmb)GET(hi, "InternetCombineUrlW") : NULL;
        WCHAR ub[128] = {0}, qv[128] = {0};
        DWORD ul = 128, usm = 4, ql = sizeof qv;
        BOOL c_ok = 0, c_sm = 0, a1 = 0, a_dup = 0, a_rm = 0, a_cs = 0, a_del = 0, q1 = 0, q2 = 0;
        DWORD e_sm = 0, e_dup = 0, e_rm = 0, e_q2 = 0;
        char su[80] = "-", sq[64] = "-", eb[4][16];

        if (p_cmb) {
            c_ok = p_cmb(L"http://host:8080/a/b/c", L"../x?q=1#f", ub, &ul, 0);
            w2a(ub, su, sizeof su);
            SetLastError(S136_SENT); c_sm = p_cmb(L"http://host/a/", L"b", ub, &usm, 0); e_sm = GetLastError();
        }
        if (p_io && p_ic && p_ho && p_ah && p_qi && p_cl) {
            HANDLE h1 = p_io(L"S136", 1, NULL, NULL, 0);
            HANDLE h2 = h1 ? p_ic(h1, L"localhost", 80, NULL, NULL, 3, 0, 0) : NULL;
            HANDLE h3 = h2 ? p_ho(h2, L"GET", L"/", NULL, NULL, NULL, 0, 0) : NULL;
            if (h3) {
                a1 = p_ah(h3, L"X-S136: one\r\n", (DWORD)-1, 0x20000000u /* ADD */);
                SetLastError(S136_SENT);
                a_dup = p_ah(h3, L"X-S136: two\r\n", (DWORD)-1, 0x10000000u /* ADD_IF_NEW */);
                e_dup = GetLastError();
                SetLastError(S136_SENT);
                a_rm = p_ah(h3, L"X-Missing: v\r\n", (DWORD)-1, 0x80000000u /* REPLACE */);
                e_rm = GetLastError();
                a_cs = p_ah(h3, L"X-S136: two\r\n", (DWORD)-1, 0x01000000u /* COALESCE_WITH_SEMICOLON */);
                wcscpy(qv, L"X-S136"); ql = sizeof qv;
                q1 = p_qi(h3, 65535u | 0x80000000u /* CUSTOM | REQUEST_HEADERS */, qv, &ql, NULL);
                w2a(qv, sq, sizeof sq);
                a_del = p_ah(h3, L"X-S136:\r\n", (DWORD)-1, 0x80000000u /* REPLACE empty deletes */);
                wcscpy(qv, L"X-S136"); ql = sizeof qv;
                SetLastError(S136_SENT);
                q2 = p_qi(h3, 65535u | 0x80000000u, qv, &ql, NULL);
                e_q2 = GetLastError();
                p_cl(h3);
            }
            if (h2) p_cl(h2);
            if (h1) p_cl(h1);
        }
        if (hi) FreeLibrary(hi);
        g_ret = 1; g_err = 0;
        ROW("cmb=%d[%s],sm:%d/%s hdr=1:%d,dup:%d/%s,rm:%d/%s,cs:%d,q1:%d[%s],del:%d,q2:%d/%s",
            c_ok, su, c_sm, fe(e_sm, eb[0]), a1, a_dup, fe(e_dup, eb[1]),
            a_rm, fe(e_rm, eb[2]), a_cs, q1, sq, a_del, q2, fe(e_q2, eb[3]));
    }

    /* S136-WO-74: WinHttpCrackUrl & WinHttpCreateUrl IPv6, userinfo, port=0/65536/alpha, ftp scheme */
    if (CASE("S136-WO-74.winhttp_crack_create_url_ipv6_port_userinfo_edges")) {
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
        } S136_UC;
        typedef BOOL (WINAPI *fn_cr)(LPCWSTR, DWORD, DWORD, S136_UC *);
        typedef BOOL (WINAPI *fn_mk)(S136_UC *, DWORD, LPWSTR, LPDWORD);
        HMODULE hw = LoadLibraryW(L"winhttp.dll");
        fn_cr p_cr = hw ? (fn_cr)GET(hw, "WinHttpCrackUrl") : NULL;
        fn_mk p_mk = hw ? (fn_mk)GET(hw, "WinHttpCreateUrl") : NULL;
        S136_UC uc;
        WCHAR host[64] = {0}, usr[32] = {0}, pwd[32] = {0}, path[64] = {0}, ext[64] = {0}, out1[128] = {0}, out2[128] = {0};
        BOOL b1 = 0, b_p0 = 0, b_pbig = 0, b_pabc = 0, b_ftp = 0, m1 = 0, m2 = 0;
        DWORD e_p0 = 0, e_pbig = 0, e_pabc = 0, e_ftp = 0, l1 = 128, l2 = 128;
        WORD port1 = 0, port0 = 99;
        char sh[40] = "-", su[16] = "-", sp[16] = "-", so1[64] = "-", so2[64] = "-", eb[4][16];

        if (p_cr && p_mk) {
            memset(&uc, 0, sizeof uc);
            uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUserName = usr;  uc.dwUserNameLength = 32;
            uc.lpszPassword = pwd;  uc.dwPasswordLength = 32;
            uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 64;
            uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
            b1 = p_cr(L"https://bob:pw@[::1]:8443/p?a=1#f", 0, 0, &uc);
            port1 = uc.nPort;
            w2a(host, sh, sizeof sh); w2a(usr, su, sizeof su); w2a(pwd, sp, sizeof sp);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(S136_SENT); b_p0 = p_cr(L"http://host:0/a", 0, 0, &uc); e_p0 = GetLastError(); port0 = uc.nPort;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(S136_SENT); b_pbig = p_cr(L"http://host:65536/a", 0, 0, &uc); e_pbig = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(S136_SENT); b_pabc = p_cr(L"http://host:abc/a", 0, 0, &uc); e_pabc = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(S136_SENT); b_ftp = p_cr(L"ftp://host/a", 0, 0, &uc); e_ftp = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1 /* HTTP */; uc.lpszHostName = L"example.com"; uc.nPort = 80; uc.lpszUrlPath = L"/x";
            m1 = p_mk(&uc, 0, out1, &l1); w2a(out1, so1, sizeof so1);

            uc.nScheme = 2 /* HTTPS */; uc.lpszHostName = L"::1"; uc.nPort = 443; uc.lpszUrlPath = L"/y";
            m2 = p_mk(&uc, 0, out2, &l2); w2a(out2, so2, sizeof so2);
        }
        if (hw) FreeLibrary(hw);
        g_ret = 1; g_err = 0;
        ROW("v6=%d[%s|%s|%s:%u] p0=%d/%s:%u big=%d/%s abc=%d/%s ftp=%d/%s mk=%d[%s],%d[%s]",
            b1, sh, su, sp, (unsigned)port1,
            b_p0, fe(e_p0, eb[0]), (unsigned)port0, b_pbig, fe(e_pbig, eb[1]),
            b_pabc, fe(e_pabc, eb[2]), b_ftp, fe(e_ftp, eb[3]), m1, so1, m2, so2);
    }

    /* S136-WO-75: Winsock2 getsockopt/setsockopt (SO_TYPE, TCP_NODELAY, SO_LINGER badlen, ioctlsocket, getsockname/peername) */
    if (CASE("S136-WO-75.ws2_getsockopt_setsockopt_and_ioctlsocket_edges")) {
        WSADATA wd;
        SOCKET st, su;
        int stype = 0, slen = sizeof stype, nd = 1, nd_out = 0, nd_len = sizeof nd_out;
        int r_st = -1, r_nd1 = -1, r_nd2 = -1, r_ling = -1, r_bc = -1, r_io = -1, r_sn = -1, r_pn = -1;
        int e_ling = 0, e_bc = 0, e_sn = 0, e_pn = 0;
        u_long avail = 99;
        struct linger lg = { 1, 5 };
        struct sockaddr_in sa;
        int salen = sizeof sa;

        WSAStartup(MAKEWORD(2, 2), &wd);
        st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (st != INVALID_SOCKET && su != INVALID_SOCKET) {
            r_st  = getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen);
            r_nd1 = setsockopt(st, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof nd);
            r_nd2 = getsockopt(st, IPPROTO_TCP, TCP_NODELAY, (char *)&nd_out, &nd_len);
            r_ling = setsockopt(st, SOL_SOCKET, SO_LINGER, (const char *)&lg, 2); /* bad optlen */
            e_ling = WSAGetLastError();
            int bc = 1;
            r_bc = setsockopt(st, SOL_SOCKET, SO_BROADCAST, (const char *)&bc, sizeof bc);
            e_bc = WSAGetLastError();
            r_io = ioctlsocket(su, FIONREAD, &avail);
            r_sn = getsockname(st, (struct sockaddr *)&sa, &salen); e_sn = WSAGetLastError();
            salen = sizeof sa;
            r_pn = getpeername(st, (struct sockaddr *)&sa, &salen); e_pn = WSAGetLastError();
        }
        if (st != INVALID_SOCKET) closesocket(st);
        if (su != INVALID_SOCKET) closesocket(su);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("ty=%d:%d nd=%d,%d:%d lg=%d/%d bc=%d/%d io=%d:%lu sn=%d/%d pn=%d/%d",
            r_st, stype, r_nd1, r_nd2, nd_out != 0, r_ling, e_ling, r_bc, e_bc,
            r_io, (unsigned long)avail, r_sn, e_sn, r_pn, e_pn);
    }

    /* S136-WO-76: WinMM mmioStringToFOURCCW/A (1..5 chars, empty, TOUPPER) + waveOut bad ID/handle + waveIn errors */
    if (CASE("S136-WO-76.winmm_mmio_fourcc_and_wave_bad_handle_edges")) {
        FOURCC f1 = mmioStringToFOURCCW(L"a", 0);
        FOURCC f2 = mmioStringToFOURCCW(L"ab", MMIO_TOUPPER);
        FOURCC f3 = mmioStringToFOURCCW(L"abcde", 0);
        FOURCC f0 = mmioStringToFOURCCW(L"", 0);
        WAVEFORMATEX wfx;
        MMRESULT r_id, r_cl, r_rs, r_wi;
        WCHAR eb[32] = {0};

        memset(&wfx, 0, sizeof wfx);
        wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 176400;
        r_id = waveOutOpen(NULL, 999, &wfx, 0, 0, WAVE_FORMAT_QUERY);
        r_cl = waveOutClose(NULL);
        r_rs = waveOutReset(NULL);
        r_wi = waveInGetErrorTextW(MMSYSERR_NOERROR, eb, 32);

        g_ret = 1; g_err = 0;
        ROW("fcc=%08lX,%08lX,%08lX,%08lX wo=%u,%u,%u wi=%u:%d",
            (unsigned long)f1, (unsigned long)f2, (unsigned long)f3, (unsigned long)f0,
            r_id, r_cl, r_rs, r_wi, eb[0] != 0);
    }

    /* S136-WO-77: MSACM32 acmFormatSuggest flags/badfmt/smallbuf + acmGetVersion + acmDriverEnum stop */
    if (CASE("S136-WO-77.msacm32_format_suggest_flags_and_driver_enum")) {
        typedef DWORD (WINAPI *fn_ver)(void);
        typedef MMRESULT (WINAPI *fn_fs)(HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, DWORD, DWORD);
        typedef MMRESULT (WINAPI *fn_de)(BOOL (CALLBACK *)(HANDLE, DWORD_PTR, DWORD), DWORD_PTR, DWORD);
        HMODULE ha = LoadLibraryW(L"msacm32.dll");
        fn_ver p_ver = ha ? (fn_ver)GET(ha, "acmGetVersion") : NULL;
        fn_fs  p_fs  = ha ? (fn_fs)GET(ha, "acmFormatSuggest") : NULL;
        fn_de  p_de  = ha ? (fn_de)GET(ha, "acmDriverEnum") : NULL;
        DWORD ver = 0;
        MMRESULT r_ok = 999, r_bf = 999, r_sm = 999, r_unk = 999, r_de = 999;
        int drv_cnt = 0;

        if (p_ver) ver = p_ver();
        if (p_fs) {
            WAVEFORMATEX src, dst;
            memset(&src, 0, sizeof src);
            src.wFormatTag = WAVE_FORMAT_PCM; src.nChannels = 2; src.nSamplesPerSec = 44100;
            src.wBitsPerSample = 16; src.nBlockAlign = 4; src.nAvgBytesPerSec = 176400;
            memset(&dst, 0, sizeof dst);
            dst.wFormatTag = WAVE_FORMAT_PCM; dst.nChannels = 1; dst.nSamplesPerSec = 22050; dst.wBitsPerSample = 16;
            r_ok  = p_fs(NULL, &src, &dst, sizeof dst, 0x00010000u | 0x00020000u | 0x00040000u | 0x00080000u);
            r_bf  = p_fs(NULL, &src, &dst, sizeof dst, 0x80000000u);
            r_sm  = p_fs(NULL, &src, &dst, 4, 0);
            src.wFormatTag = 0x9999;
            r_unk = p_fs(NULL, &src, &dst, sizeof dst, 0x00010000u);
        }
        if (p_de) r_de = p_de(s136_acm_cb, (DWORD_PTR)&drv_cnt, 0);
        if (ha) FreeLibrary(ha);
        g_ret = 1; g_err = 0;
        ROW("ver=%d fs=ok:%u,bf:%u,sm:%u,unk:%u de=%u:%d",
            ver != 0, r_ok, r_bf, r_sm, r_unk, r_de, drv_cnt <= 1);
    }

    /* S136-WO-78: Version.dll GetFileVersionInfoSizeW / GetFileVersionInfoW / VerQueryValueW edges */
    if (CASE("S136-WO-78.version_verqueryvalue_and_file_version_info_edges")) {
        typedef DWORD (WINAPI *fn_sz)(LPCWSTR, LPDWORD);
        typedef BOOL  (WINAPI *fn_get)(LPCWSTR, DWORD, DWORD, LPVOID);
        typedef BOOL  (WINAPI *fn_vq)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
        HMODULE hv = LoadLibraryW(L"version.dll");
        fn_sz  p_sz  = hv ? (fn_sz)GET(hv, "GetFileVersionInfoSizeW") : NULL;
        fn_get p_get = hv ? (fn_get)GET(hv, "GetFileVersionInfoW") : NULL;
        fn_vq  p_vq  = hv ? (fn_vq)GET(hv, "VerQueryValueW") : NULL;
        DWORD hnd = 99, sz = 0, sz_m = 0, e_m = 0, e_vq = 0;
        BOOL b_get = 0, b_root = 0, b_tr = 0, b_mis = 0;
        int sig_ok = 0, tr_ok = 0;
        char eb[2][16];

        if (p_sz && p_get && p_vq) {
            SetLastError(S136_SENT);
            sz_m = p_sz(L"C:\\NoSuchFile_S136.dll", &hnd);
            e_m = GetLastError();

            sz = p_sz(L"kernel32.dll", &hnd);
            if (sz > 0) {
                void *buf = HeapAlloc(GetProcessHeap(), 0, sz);
                if (buf) {
                    b_get = p_get(L"kernel32.dll", 0, sz, buf);
                    if (b_get) {
                        VS_FIXEDFILEINFO *ffi = NULL;
                        void *tr = NULL;
                        UINT len = 0;
                        b_root = p_vq(buf, L"\\", (LPVOID *)&ffi, &len);
                        sig_ok = (b_root && ffi && len >= sizeof *ffi && ffi->dwSignature == 0xFEEF04BDu);
                        len = 0;
                        b_tr = p_vq(buf, L"\\VarFileInfo\\Translation", &tr, &len);
                        tr_ok = (b_tr && tr && len >= 4);
                        SetLastError(S136_SENT);
                        b_mis = p_vq(buf, L"\\NoSuchPathS136", &tr, &len);
                        e_vq = GetLastError();
                    }
                    HeapFree(GetProcessHeap(), 0, buf);
                }
            }
        }
        if (hv) FreeLibrary(hv);
        g_ret = 1; g_err = 0;
        ROW("mis=%lu/%s ok=%d,g:%d,rt:%d:%d,tr:%d:%d,vq:%d/%s",
            (unsigned long)sz_m, fe(e_m, eb[0]), sz > 0 && hnd == 0,
            b_get, b_root, sig_ok, b_tr, tr_ok, b_mis, fe(e_vq, eb[1]));
    }

    /* S136-WO-79: Rpcrt4 UuidCreateNil / UuidIsNil(NULL) / UuidEqual(NULL, nil) / UuidToStringW / UuidFromStringW bad */
    if (CASE("S136-WO-79.rpcrt4_uuid_nil_null_equal_tostring_and_bad")) {
        typedef LONG (WINAPI *fn_cn)(UUID *);
        typedef int  (WINAPI *fn_in)(UUID *, LONG *);
        typedef int  (WINAPI *fn_eq)(UUID *, UUID *, LONG *);
        typedef int  (WINAPI *fn_cmp)(UUID *, UUID *, LONG *);
        typedef LONG (WINAPI *fn_t2s)(const UUID *, WCHAR **);
        typedef LONG (WINAPI *fn_s2u)(const WCHAR *, UUID *);
        typedef LONG (WINAPI *fn_free)(WCHAR **);
        HMODULE hr = LoadLibraryW(L"rpcrt4.dll");
        fn_cn  p_cn  = hr ? (fn_cn)GET(hr, "UuidCreateNil") : NULL;
        fn_in  p_in  = hr ? (fn_in)GET(hr, "UuidIsNil") : NULL;
        fn_eq  p_eq  = hr ? (fn_eq)GET(hr, "UuidEqual") : NULL;
        fn_cmp p_cmp = hr ? (fn_cmp)GET(hr, "UuidCompare") : NULL;
        fn_t2s p_t2s = hr ? (fn_t2s)GET(hr, "UuidToStringW") : NULL;
        fn_s2u p_s2u = hr ? (fn_s2u)GET(hr, "UuidFromStringW") : NULL;
        fn_free p_fr = hr ? (fn_free)GET(hr, "RpcStringFreeW") : NULL;
        UUID u1, u2;
        LONG st1 = -1, st2 = -1, st3 = -1, st4 = -1, st_t = -1, st_b = -1;
        int in_nil = -1, in_nul = -1, eq_nn = -1, cmp_nn = 99;
        WCHAR *str = NULL;
        char sa[48] = "-";

        if (p_cn && p_in && p_eq && p_cmp && p_t2s && p_s2u && p_fr) {
            p_cn(&u1);
            in_nil = p_in(&u1, &st1);
            in_nul = p_in(NULL, &st2);
            eq_nn  = p_eq(NULL, &u1, &st3);
            cmp_nn = p_cmp(NULL, &u1, &st4);
            st_t = p_t2s(&u1, &str);
            if (str) { w2a(str, sa, sizeof sa); p_fr(&str); }
            st_b = p_s2u(L"not-a-valid-uuid", &u2);
        }
        if (hr) FreeLibrary(hr);
        g_ret = 1; g_err = 0;
        ROW("in=%d:%ld,n:%d:%ld eq=%d:%ld cmp=%d:%ld s=%ld[%s] bad=%ld",
            in_nil, (long)st1, in_nul, (long)st2, eq_nn, (long)st3,
            cmp_nn, (long)st4, (long)st_t, sa, (long)st_b);
    }
}

static const Group g_groups[] = {
    { "env",                    grp_env,                    0, 0, 10000 },
    { "s136_reprobe",           grp_s136_reprobe,           0, 0, 15000 },
    { "s136_nt_k32",            grp_s136_nt_k32,            0, 0, 20000 },
    { "s136_sec_crypto_nls_crt",grp_s136_sec_crypto_nls_crt,0, 0, 20000 },
    { "s136_ui_gdi_comctl_shell",grp_s136_ui_gdi_comctl_shell,0,0, 20000 },
    { "s136_com_ole_variant",   grp_s136_com_ole_variant,   0, 0, 20000 },
    { "s136_net_media_misc",    grp_s136_net_media_misc,    0, 0, 20000 },
};

int main(int argc, char **argv)
{
    (void)ROWST; (void)SKIPROW;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof *g_groups), "s136");
}
