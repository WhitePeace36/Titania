/*
 * sweep127_oracle.c - Sweep 127 Windows 11 26100 Re-Probes & Deep Subsystem Leniency Oracle (80 probes)
 *
 *   S127-RP-01..02: Mandatory Sweep 126 crash-free VEH/SEH-wrapped re-probes:
 *                   - S127-RP-01: LoadLibraryExW LOAD_LIBRARY_SEARCH_* + Add/RemoveDllDirectory(NULL/bogus/dup)
 *                   - S127-RP-02: FindResourceExW + Begin/EndUpdateResourceW(NULL/0x12345) x64+x86
 *   S127-WO-01..78: 78 brand-new weird/lenient & real-OSS Win11 26100 probes across 10 groups,
 *                   zero duplicates of Sweeps 120-126:
 *     Grp 1 (WO-01..12): ComCtl32 (Header, StatusBar, UpDown, ToolTip, ListView, TreeView, Tab, Progress/TrackBar,
 *                        ImageList, Toolbar/Rebar, ComboBoxEx/DateTimePicker, Subclass)
 *     Grp 2 (WO-13..17): RichEdit (msftedit.dll & riched20.dll: CRLF/LF/CR stream-in, EXSETSEL/GETLINE,
 *                        CHARFORMAT2/PARAFORMAT2, FINDTEXTEXW/undo, limit/readonly/modify)
 *     Grp 3 (WO-18..24): Shell32 / Shlwapi / Assoc / PIDLs (SHGetFileInfoW USEFILEATTRIBUTES/EXETYPE,
 *                        AssocQueryStringW NOTRUNCATE/pcchOut=NULL/AssocCreate, PIDL NULL/empty/root,
 *                        SHCreateDirectoryExW, PathFind/Remove/Strip/MatchSpec, SHGet/Set/DeleteValue,
 *                        ShellExecuteExW/SHGetDiskFreeSpaceExW/PathMakeUniqueName)
 *     Grp 4 (WO-25..33): BCrypt / NCrypt / Crypt32 / DPAPI / CertStore / Schannel
 *     Grp 5 (WO-34..38): WinMM / Audio / Time / Joystick / MCI / MSACM
 *     Grp 6 (WO-39..43): MSI / Version / SetupAPI
 *     Grp 7 (WO-44..52): Kernel32 Heap / VirtualQuery / Mailslot / NamedPipe / Job / SRW+InitOnce /
 *                        StackBackTrace / ThreadPool / Sync Ex Access
 *     Grp 8 (WO-53..57): WinINet / URLMon / WinHTTP / Shlwapi URL Lenient Parsing
 *     Grp 9 (WO-58..65): GDI+ / WIC / DirectWrite Lenient Edge Cases
 *     Grp 10 (WO-66..78): User32 Controls/Monitor/State, GDI Bitmap/Color/Rgn, Kernel32 Dir/CP/FileTime,
 *                         OLE32/OLEAUT32, Advapi32 SID/SD, Ntdll Rtl*, WS2_32, MSVCRT/UCRT
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <limits.h>
#include <ole2.h>
#include <oleauto.h>
#include <commctrl.h>
#include <richedit.h>
#include <shellapi.h>
#include <shlobj.h>
#include <mmsystem.h>
#include <errno.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "winmm.lib")
#endif

#define S127_SENTINEL 0x13572468u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S127_SENTINEL || e == SEED) { strcpy(buf, "kept"); return buf; }
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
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

static HWND make_hidden_wnd(HWND parent, int x, int y, int w, int h)
{
    static int reg_done = 0;
    DWORD style = parent ? WS_CHILD : WS_OVERLAPPEDWINDOW;
    if (!reg_done) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S127HiddenWndClass";
        RegisterClassW(&wc);
        reg_done = 1;
    }
    return CreateWindowExW(0, L"S127HiddenWndClass", L"S127", style, x, y, w, h,
                           parent, NULL, GetModuleHandleW(NULL), NULL);
}

/* Valid self-signed DER X.509 cert (CN=S125TestCert, valid 2026-12-27..2036-12-24) */
static const BYTE g_s127_der_cert[493] = {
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
 * PART A: Mandatory Sweep 126 Crash-Free Re-Probes (S127-RP-01..02)
 * ============================================================================ */

static void grp_rp_s126(int arg)
{
    (void)arg;

    /* S127-RP-01: Crash-free LoadLibraryExW LOAD_LIBRARY_SEARCH_* + Add/RemoveDllDirectory (from S126-WO-02) */
    if (CASE("S127-RP-01.loadlib_search_and_dll_dir")) {
        typedef BOOL (WINAPI *fn_sdd)(DWORD);
        typedef void *(WINAPI *fn_add)(PCWSTR);
        typedef BOOL (WINAPI *fn_rem)(void *);
        fn_sdd sdd = g_k32 ? (fn_sdd)GET(g_k32, "SetDefaultDllDirectories") : NULL;
        fn_add addd = g_k32 ? (fn_add)GET(g_k32, "AddDllDirectory") : NULL;
        fn_rem remd = g_k32 ? (fn_rem)GET(g_k32, "RemoveDllDirectory") : NULL;
        HMODULE h1, h2, h3;
        DWORD e1, e2, e3;
        DWORD es0 = S127_SENTINEL, esb = S127_SENTINEL, ear = S127_SENTINEL;
        DWORD erm0 = S127_SENTINEL, ermb = S127_SENTINEL, erm2 = S127_SENTINEL;
        DWORD xrm0 = 0, xrmb = 0, xrm2 = 0;
        volatile int os0 = -1, osb = -1, orel = -1, oabs = -1, orm1 = -1;
        volatile int orm0 = -1, ormb = -1, orm2 = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16], s6[16], s7[16], s8[16], s9[16];

        SetLastError(S127_SENTINEL);
        h1 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00001000u | 0x00000008u);
        e1 = GetLastError();
        if (h1) FreeLibrary(h1);

        SetLastError(S127_SENTINEL);
        h2 = LoadLibraryExW(L"kernel32.dll", NULL, 0x00000100u /* LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR */);
        e2 = GetLastError();
        if (h2) FreeLibrary(h2);

        SetLastError(S127_SENTINEL);
        h3 = LoadLibraryExW(L"kernel32.dll", (HANDLE)(ULONG_PTR)1, 0);
        e3 = GetLastError();
        if (h3) FreeLibrary(h3);

        if (sdd) {
            SetLastError(S127_SENTINEL); os0 = sdd(0) ? 1 : 0; es0 = GetLastError();
            SetLastError(S127_SENTINEL); osb = sdd(0xFFFFu) ? 1 : 0; esb = GetLastError();
        }
        if (addd && remd) {
            void *c1, *c2;
            SetLastError(S127_SENTINEL); c1 = addd(L"relative_dir"); ear = GetLastError();
            orel = (c1 != NULL);
            if (c1) remd(c1);

            c2 = addd(L"C:\\");
            oabs = (c2 != NULL);
            if (c2) {
                orm1 = remd(c2) ? 1 : 0;
                /* Double-remove of valid cookie: VEH/SEH-protected */
                g_exc = 0;
                TRY
                    SetLastError(S127_SENTINEL);
                    orm2 = remd(c2) ? 1 : 0;
                    erm2 = GetLastError();
                CATCH
                xrm2 = g_exc;
            }
            /* RemoveDllDirectory(NULL): VEH/SEH-protected */
            g_exc = 0;
            TRY
                SetLastError(S127_SENTINEL);
                orm0 = remd(NULL) ? 1 : 0;
                erm0 = GetLastError();
            CATCH
            xrm0 = g_exc;

            /* RemoveDllDirectory(0x12345): VEH/SEH-protected */
            g_exc = 0;
            TRY
                SetLastError(S127_SENTINEL);
                ormb = remd((void *)(ULONG_PTR)0x12345u) ? 1 : 0;
                ermb = GetLastError();
            CATCH
            xrmb = g_exc;
        }
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("conf=%d/%s dld=%d/%s hres=%d/%s sdd=%d/%s,%d/%s add=%d/%s,%d,%d rem2=%d/%s/%08lX rem0=%d/%s/%08lX remb=%d/%s/%08lX",
            h1 != NULL, fmt_err(e1, s1), h2 != NULL, fmt_err(e2, s2), h3 != NULL, fmt_err(e3, s3),
            (int)os0, fmt_err(es0, s4), (int)osb, fmt_err(esb, s5),
            (int)orel, fmt_err(ear, s6), (int)oabs, (int)orm1,
            (int)orm2, fmt_err(erm2, s7), (unsigned long)xrm2,
            (int)orm0, fmt_err(erm0, s8), (unsigned long)xrm0,
            (int)ormb, fmt_err(ermb, s9), (unsigned long)xrmb);
    }

    /* S127-RP-02: Crash-free FindResourceExW + EndUpdateResourceW(NULL/0x12345) (from S126-WO-09) */
    if (CASE("S127-RP-02.findres_and_endupdateres_safe")) {
        HMODULE hk = GetModuleHandleW(L"kernel32.dll");
        HRSRC r_neut, r_en, r_de;
        DWORD e_de = S127_SENTINEL, e_sz0 = S127_SENTINEL, e_upm = S127_SENTINEL;
        DWORD e_up0 = S127_SENTINEL, e_upb = S127_SENTINEL, x_up0 = 0, x_upb = 0;
        DWORD sz0;
        void *lk0;
        HANDLE hu_m;
        volatile int o_up0 = -1, o_upb = -1;
        char s1[16], s2[16], s3[16], s4[16], s5[16];

        r_neut = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL));
        r_en   = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0x0409u);
        SetLastError(S127_SENTINEL);
        r_de   = FindResourceExW(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0x0407u);
        e_de   = GetLastError();

        SetLastError(S127_SENTINEL); sz0 = SizeofResource(hk, NULL); e_sz0 = GetLastError();
        lk0 = LockResource(NULL);

        SetLastError(S127_SENTINEL);
        hu_m = BeginUpdateResourceW(L"C:\\s127_no_such_dir\\file.exe", FALSE);
        e_upm = GetLastError();

        g_exc = 0;
        TRY
            SetLastError(S127_SENTINEL);
            o_up0 = EndUpdateResourceW(NULL, TRUE) ? 1 : 0;
            e_up0 = GetLastError();
        CATCH
        x_up0 = g_exc;

        g_exc = 0;
        TRY
            SetLastError(S127_SENTINEL);
            o_upb = EndUpdateResourceW((HANDLE)(ULONG_PTR)0x12345u, TRUE) ? 1 : 0;
            e_upb = GetLastError();
        CATCH
        x_upb = g_exc;

        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("neut=%d en=%d de=%d/%s sz0=%lu/%s lk0=%d upm=%d/%s up0=%d/%s/%08lX upb=%d/%s/%08lX",
            r_neut != NULL, r_en != NULL, r_de != NULL, fmt_err(e_de, s1),
            (unsigned long)sz0, fmt_err(e_sz0, s2), lk0 != NULL,
            hu_m != NULL, fmt_err(e_upm, s3),
            (int)o_up0, fmt_err(e_up0, s4), (unsigned long)x_up0,
            (int)o_upb, fmt_err(e_upb, s5), (unsigned long)x_upb);
    }
}

/* ============================================================================
 * GROUP 1: ComCtl32 Controls Deep Edges (S127-WO-01..12)
 * ============================================================================ */

static int g_sc_log[8];
static int g_sc_cnt;
typedef LRESULT (WINAPI *fn_defsubclass)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *fn_remsubclass)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR);
static fn_defsubclass g_pDefSubclass;
static fn_remsubclass g_pRemSubclass;

static LRESULT CALLBACK s127_sub_proc_a(HWND hw, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    if (msg == WM_APP + 17) {
        if (g_sc_cnt < 8) g_sc_log[g_sc_cnt++] = (int)(id * 100 + ref);
        if (wp == 99 && g_pRemSubclass) g_pRemSubclass(hw, s127_sub_proc_a, id);
    }
    return g_pDefSubclass ? g_pDefSubclass(hw, msg, wp, lp) : DefWindowProcW(hw, msg, wp, lp);
}

static LRESULT CALLBACK s127_sub_proc_b(HWND hw, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    if (msg == WM_APP + 17) {
        if (g_sc_cnt < 8) g_sc_log[g_sc_cnt++] = (int)(id * 100 + ref);
    }
    return g_pDefSubclass ? g_pDefSubclass(hw, msg, wp, lp) : DefWindowProcW(hw, msg, wp, lp);
}

static void init_comctl_all(void)
{
    static int done = 0;
    HMODULE hcc;
    typedef BOOL (WINAPI *fn_icce)(const INITCOMMONCONTROLSEX *);
    fn_icce icce;
    INITCOMMONCONTROLSEX icc;
    if (done) return;
    done = 1;
    hcc = LoadLibraryW(L"comctl32.dll");
    icce = hcc ? (fn_icce)GET(hcc, "InitCommonControlsEx") : NULL;
    if (icce) {
        icc.dwSize = sizeof icc;
        icc.dwICC = 0x0000FFFFu;
        icce(&icc);
    }
}

static void grp_wo_comctl32(int arg)
{
    HWND parent;
    (void)arg;
    init_comctl_all();
    parent = make_hidden_wnd(NULL, 0, 0, 400, 300);

    /* S127-WO-01: Header control (SysHeader32) insert/get/order/layout/delete OOB */
    if (CASE("S127-WO-01.comctl_header_control")) {
        HWND hh = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD | HDS_BUTTONS, 0, 0, 300, 24,
                                  parent, NULL, GetModuleHandleW(NULL), NULL);
        HDITEMW hi;
        WCHAR buf[32];
        int i0 = -9, i1 = -9, cnt1 = -9, cnt2 = -9;
        volatile int i_oob = -9;
        DWORD x_oob = 0;
        int g_ok = -1, g_oob = -1, d_oob = -1, d_ok = -1, ord_ok = -1, ord_get = -1;
        int ord_set[2] = { 1, 0 }, ord_out[2] = { -1, -1 };
        int lay_ok = -1;
        char txt[32] = "";
        if (hh) {
            memset(&hi, 0, sizeof hi);
            hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT;
            hi.cxy = 80;
            hi.fmt = HDF_LEFT | HDF_STRING;
            hi.pszText = L"Col0";
            i0 = (int)SendMessageW(hh, HDM_INSERTITEMW, 0, (LPARAM)&hi);
            hi.pszText = L"Col1";
            hi.cxy = 120;
            i1 = (int)SendMessageW(hh, HDM_INSERTITEMW, 999, (LPARAM)&hi);
            /* Negative index insert (VEH/SEH-protected: Win11 Header_OnInsertItem AVs on i<0) */
            hi.pszText = L"Neg";
            g_exc = 0;
            TRY
                i_oob = (int)SendMessageW(hh, HDM_INSERTITEMW, (WPARAM)-1, (LPARAM)&hi);
            CATCH
            x_oob = g_exc;
            g_exc = 0;
            cnt1 = (int)SendMessageW(hh, HDM_GETITEMCOUNT, 0, 0);

            memset(&hi, 0, sizeof hi);
            memset(buf, 0, sizeof buf);
            hi.mask = HDI_TEXT | HDI_WIDTH;
            hi.pszText = buf;
            hi.cchTextMax = 32;
            g_ok = SendMessageW(hh, HDM_GETITEMW, 1, (LPARAM)&hi) ? 1 : 0;
            w_to_ascii(buf, txt, sizeof txt);
            g_oob = SendMessageW(hh, HDM_GETITEMW, 99, (LPARAM)&hi) ? 1 : 0;

            if (cnt1 == 2) {
                ord_ok = SendMessageW(hh, HDM_SETORDERARRAY, 2, (LPARAM)ord_set) ? 1 : 0;
                ord_get = SendMessageW(hh, HDM_GETORDERARRAY, 2, (LPARAM)ord_out) ? 1 : 0;
            }
            {
                RECT rc = { 0, 0, 300, 100 };
                WINDOWPOS wp;
                HDLAYOUT hdl;
                memset(&wp, 0, sizeof wp);
                hdl.prc = &rc;
                hdl.pwpos = &wp;
                lay_ok = SendMessageW(hh, HDM_LAYOUT, 0, (LPARAM)&hdl) ? 1 : 0;
            }
            d_oob = SendMessageW(hh, HDM_DELETEITEM, 99, 0) ? 1 : 0;
            d_ok = SendMessageW(hh, HDM_DELETEITEM, 0, 0) ? 1 : 0;
            cnt2 = (int)SendMessageW(hh, HDM_GETITEMCOUNT, 0, 0);
            DestroyWindow(hh);
        }
        g_ret = 1; g_err = 0;
        ROW("hh=%d ins=%d/%d/%d:%08lX cnt=%d/%d get=%d/%s/%d ord=%d/%d:%d,%d lay=%d del=%d/%d",
            hh != NULL, i0, i1, (int)i_oob, (unsigned long)x_oob, cnt1, cnt2, g_ok, txt, g_oob,
            ord_ok, ord_get, ord_out[0], ord_out[1], lay_ok, d_oob, d_ok);
    }

    /* S127-WO-02: StatusBar SB_SETPARTS -1 right-edge, >256 parts, SB_SIMPLE, OOB text/rect */
    if (CASE("S127-WO-02.comctl_statusbar_parts_simple")) {
        HWND hs = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD, 0, 0, 300, 22,
                                  parent, NULL, GetModuleHandleW(NULL), NULL);
        int p3[3] = { 80, 160, -1 };
        int big[260];
        int outp[4] = { 0, 0, 0, 0 };
        int ok3 = -1, ok260 = -1, ok0 = -1, nparts = -1;
        int st0 = -1, st_oob = -1, st_simp = -1, simp_on = -1, is_simp1 = -1, is_simp0 = -1;
        int gl0 = -1, gl_oob = -1, r_ok = -1, r_oob = -1;
        WCHAR gbuf[32];
        char txt[32] = "";
        int i;
        for (i = 0; i < 260; i++) big[i] = (i + 1) * 10;
        if (hs) {
            ok3 = SendMessageW(hs, SB_SETPARTS, 3, (LPARAM)p3) ? 1 : 0;
            nparts = (int)SendMessageW(hs, SB_GETPARTS, 4, (LPARAM)outp);
            ok260 = SendMessageW(hs, SB_SETPARTS, 260, (LPARAM)big) ? 1 : 0;
            ok0 = SendMessageW(hs, SB_SETPARTS, 0, (LPARAM)p3) ? 1 : 0;
            SendMessageW(hs, SB_SETPARTS, 3, (LPARAM)p3);

            st0 = SendMessageW(hs, SB_SETTEXTW, 0 | SBT_NOBORDERS, (LPARAM)L"Part0") ? 1 : 0;
            st_oob = SendMessageW(hs, SB_SETTEXTW, 99, (LPARAM)L"OOB") ? 1 : 0;
            st_simp = SendMessageW(hs, SB_SETTEXTW, SB_SIMPLEID, (LPARAM)L"Simple") ? 1 : 0;
            simp_on = SendMessageW(hs, SB_SIMPLE, TRUE, 0) ? 1 : 0;
            is_simp1 = SendMessageW(hs, SB_ISSIMPLE, 0, 0) ? 1 : 0;
            SendMessageW(hs, SB_SIMPLE, FALSE, 0);
            is_simp0 = SendMessageW(hs, SB_ISSIMPLE, 0, 0) ? 1 : 0;

            memset(gbuf, 0, sizeof gbuf);
            gl0 = LOWORD(SendMessageW(hs, SB_GETTEXTW, 0, (LPARAM)gbuf));
            w_to_ascii(gbuf, txt, sizeof txt);
            gl_oob = LOWORD(SendMessageW(hs, SB_GETTEXTLENGTHW, 99, 0));
            {
                RECT rc;
                r_ok = SendMessageW(hs, SB_GETRECT, 0, (LPARAM)&rc) ? 1 : 0;
                r_oob = SendMessageW(hs, SB_GETRECT, 99, (LPARAM)&rc) ? 1 : 0;
            }
            DestroyWindow(hs);
        }
        g_ret = 1; g_err = 0;
        ROW("hs=%d p=%d/%d:%d,%d,%d p260=%d p0=%d st=%d/%d/%d simp=%d/%d/%d gt=%d/%s/%d rc=%d/%d",
            hs != NULL, ok3, nparts, outp[0], outp[1], outp[2], ok260, ok0,
            st0, st_oob, st_simp, simp_on, is_simp1, is_simp0, gl0, txt, gl_oob, r_ok, r_oob);
    }

    /* S127-WO-03: UpDown control (msctls_updown32) range32/inverted/equal/pos clamping/base/buddy */
    if (CASE("S127-WO-03.comctl_updown_range_pos_buddy")) {
        HWND he = CreateWindowExW(0, L"EDIT", L"42", WS_CHILD, 0, 0, 80, 22,
                                  parent, NULL, GetModuleHandleW(NULL), NULL);
        HWND hu = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | UDS_SETBUDDYINT, 80, 0, 20, 22,
                                  parent, NULL, GetModuleHandleW(NULL), NULL);
        int lo = 0, hi = 0, p1 = -1, p2 = -1, p3 = -1, p_inv = -1, p_eq = -1;
        BOOL err1 = -1, err2 = -1;
        int b16 = -1, b8 = -1, bget = -1, bud_eq = 0;
        WCHAR etxt[32];
        char ea[32] = "";
        if (hu && he) {
            HWND prev_b = (HWND)SendMessageW(hu, UDM_SETBUDDY, (WPARAM)he, 0);
            HWND cur_b = (HWND)SendMessageW(hu, UDM_GETBUDDY, 0, 0);
            (void)prev_b;
            bud_eq = (cur_b == he);

            SendMessageW(hu, UDM_SETRANGE32, 10, 50);
            SendMessageW(hu, UDM_GETRANGE32, (WPARAM)&lo, (LPARAM)&hi);
            SendMessageW(hu, UDM_SETPOS32, 0, 999);
            p1 = (int)SendMessageW(hu, UDM_GETPOS32, 0, (LPARAM)&err1);
            SendMessageW(hu, UDM_SETPOS32, 0, -5);
            p2 = (int)SendMessageW(hu, UDM_GETPOS32, 0, (LPARAM)&err2);
            memset(etxt, 0, sizeof etxt);
            GetWindowTextW(he, etxt, 32);
            w_to_ascii(etxt, ea, sizeof ea);

            /* Inverted range (100..0) */
            SendMessageW(hu, UDM_SETRANGE32, 100, 0);
            SendMessageW(hu, UDM_SETPOS32, 0, 75);
            p_inv = (int)SendMessageW(hu, UDM_GETPOS32, 0, 0);
            /* Equal range (7..7) */
            SendMessageW(hu, UDM_SETRANGE32, 7, 7);
            SendMessageW(hu, UDM_SETPOS32, 0, 20);
            p_eq = (int)SendMessageW(hu, UDM_GETPOS32, 0, 0);

            b16 = (int)SendMessageW(hu, UDM_SETBASE, 16, 0);
            b8  = (int)SendMessageW(hu, UDM_SETBASE, 8, 0);
            bget = (int)SendMessageW(hu, UDM_GETBASE, 0, 0);
            SetWindowTextW(he, L"notanumber");
            p3 = (int)SendMessageW(hu, UDM_GETPOS32, 0, (LPARAM)&err2);
        }
        if (hu) DestroyWindow(hu);
        if (he) DestroyWindow(he);
        g_ret = 1; g_err = 0;
        ROW("hu=%d bud=%d rng=%d,%d pos=%d/%d,%d/%d ed=%s inv=%d eq=%d base=%d/%d/%d bad=%d/%d",
            hu != NULL, bud_eq, lo, hi, p1, (int)err1, p2, (int)err2, ea, p_inv, p_eq, b16, b8, bget, p3, (int)err2);
    }

    /* S127-WO-04: ToolTip (tooltips_class32) add/cbSize/delay/maxwidth/text/del */
    if (CASE("S127-WO-04.comctl_tooltip_lifecycle")) {
        HWND ht = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP,
                                  0, 0, 0, 0, parent, NULL, GetModuleHandleW(NULL), NULL);
        int a_bad = -1, a_v1 = -1, a_ok = -1, cnt1 = -1, cnt2 = -1;
        int d_init = -1, mw1 = -1, mw2 = -1, gti = -1;
        WCHAR tbuf[32];
        char ta[32] = "";
        if (ht) {
            TTTOOLINFOW ti;
            memset(&ti, 0, sizeof ti);
            ti.cbSize = 12; /* bogus */
            ti.hwnd = parent;
            ti.uId = 1;
            ti.lpszText = L"Bad";
            a_bad = SendMessageW(ht, TTM_ADDTOOLW, 0, (LPARAM)&ti) ? 1 : 0;

            memset(&ti, 0, sizeof ti);
            ti.cbSize = TTTOOLINFOW_V1_SIZE;
            ti.hwnd = parent;
            ti.uId = 1;
            ti.rect.right = 50; ti.rect.bottom = 50;
            ti.lpszText = L"TipV1";
            a_v1 = SendMessageW(ht, TTM_ADDTOOLW, 0, (LPARAM)&ti) ? 1 : 0;

            memset(&ti, 0, sizeof ti);
            ti.cbSize = sizeof ti;
            ti.hwnd = parent;
            ti.uId = 2;
            ti.rect.right = 100; ti.rect.bottom = 50;
            ti.lpszText = L"TipFull";
            a_ok = SendMessageW(ht, TTM_ADDTOOLW, 0, (LPARAM)&ti) ? 1 : 0;
            cnt1 = (int)SendMessageW(ht, TTM_GETTOOLCOUNT, 0, 0);

            ti.lpszText = L"Updated";
            SendMessageW(ht, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);
            memset(tbuf, 0, sizeof tbuf);
            ti.lpszText = tbuf;
            gti = SendMessageW(ht, TTM_GETTOOLINFOW, 0, (LPARAM)&ti) ? 1 : 0;
            w_to_ascii(tbuf, ta, sizeof ta);

            SendMessageW(ht, TTM_SETDELAYTIME, TTDT_INITIAL, MAKELONG(777, 0));
            d_init = (int)SendMessageW(ht, TTM_GETDELAYTIME, TTDT_INITIAL, 0);
            mw1 = (int)SendMessageW(ht, TTM_SETMAXTIPWIDTH, 0, 240);
            mw2 = (int)SendMessageW(ht, TTM_GETMAXTIPWIDTH, 0, 0);

            SendMessageW(ht, TTM_DELTOOLW, 0, (LPARAM)&ti);
            cnt2 = (int)SendMessageW(ht, TTM_GETTOOLCOUNT, 0, 0);
            DestroyWindow(ht);
        }
        g_ret = 1; g_err = 0;
        ROW("ht=%d add=%d/%d/%d cnt=%d/%d gti=%d/%s dly=%d mw=%d/%d",
            ht != NULL, a_bad, a_v1, a_ok, cnt1, cnt2, gti, ta, d_init, mw1, mw2);
    }

    /* S127-WO-05: ListView deep edges: partial mask/OOB subitem, select-all -1, FINDITEM empty/prefix/wrap, OWNERDATA */
    if (CASE("S127-WO-05.comctl_listview_deep_edges")) {
        HWND hlv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 300, 200,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        HWND hvo = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA, 0, 0, 300, 200,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int g_m0 = -1, g_oob = -1, g_sub = -1, sel_cnt = -1, nxt0 = -1, nxt1 = -1;
        int f_emp = -9, f_pfx = -9, f_wrap = -9, f_miss = -9;
        int cw = -9, dc0 = -1, vo_cnt = -1;
        if (hlv) {
            LVCOLUMNW col;
            LVITEMW it;
            LVFINDINFOW fi;
            WCHAR buf[32];
            memset(&col, 0, sizeof col);
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.cx = 100;
            col.pszText = L"C0";
            SendMessageW(hlv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
            cw = (int)SendMessageW(hlv, LVM_GETCOLUMNWIDTH, 0, 0);

            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT;
            it.iItem = 0; it.pszText = L"Alpha"; SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            it.iItem = 1; it.pszText = L"Beta";  SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            it.iItem = 2; it.pszText = L"Apple"; SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);

            /* LVM_GETITEMW mask=0, OOB iItem, OOB iSubItem */
            memset(&it, 0, sizeof it);
            it.iItem = 0; it.mask = 0;
            g_m0 = SendMessageW(hlv, LVM_GETITEMW, 0, (LPARAM)&it) ? 1 : 0;
            it.iItem = 99; it.mask = LVIF_TEXT; it.pszText = buf; it.cchTextMax = 32;
            g_oob = SendMessageW(hlv, LVM_GETITEMW, 0, (LPARAM)&it) ? 1 : 0;
            it.iItem = 0; it.iSubItem = 5; it.mask = LVIF_TEXT; buf[0] = L'Z';
            g_sub = SendMessageW(hlv, LVM_GETITEMW, 0, (LPARAM)&it) ? 1 : 0;

            /* Select-all via iItem = -1 */
            memset(&it, 0, sizeof it);
            it.stateMask = LVIS_SELECTED;
            it.state = LVIS_SELECTED;
            SendMessageW(hlv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&it);
            sel_cnt = (int)SendMessageW(hlv, LVM_GETSELECTEDCOUNT, 0, 0);
            nxt0 = (int)SendMessageW(hlv, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
            nxt1 = (int)SendMessageW(hlv, LVM_GETNEXTITEM, (WPARAM)nxt0, LVNI_SELECTED);

            /* LVM_FINDITEMW: empty, prefix, wrap from idx 1 looking for Alpha, miss */
            memset(&fi, 0, sizeof fi);
            fi.flags = LVFI_STRING; fi.psz = L"";
            f_emp = (int)SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
            fi.flags = LVFI_PARTIAL; fi.psz = L"App";
            f_pfx = (int)SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
            fi.flags = LVFI_STRING | LVFI_WRAP; fi.psz = L"Alpha";
            f_wrap = (int)SendMessageW(hlv, LVM_FINDITEMW, 1, (LPARAM)&fi);
            fi.flags = LVFI_STRING; fi.psz = L"Zebra";
            f_miss = (int)SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);

            dc0 = SendMessageW(hlv, LVM_DELETECOLUMN, 0, 0) ? 1 : 0;
            DestroyWindow(hlv);
        }
        if (hvo) {
            SendMessageW(hvo, LVM_SETITEMCOUNT, 1000, 0);
            vo_cnt = (int)SendMessageW(hvo, LVM_GETITEMCOUNT, 0, 0);
            DestroyWindow(hvo);
        }
        g_ret = 1; g_err = 0;
        ROW("cw=%d get=%d/%d/%d sel=%d/%d/%d find=%d/%d/%d/%d dc=%d vo=%d",
            cw, g_m0, g_oob, g_sub, sel_cnt, nxt0, nxt1, f_emp, f_pfx, f_wrap, f_miss, dc0, vo_cnt);
    }

    /* S127-WO-06: TreeView hierarchy, TVI_SORT, TVM_GETNEXTITEM, TVM_SELECTITEM(NULL), TVM_DELETEITEM(TVI_ROOT) */
    if (CASE("S127-WO-06.comctl_treeview_deep_edges")) {
        HWND htv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | TVS_HASLINES, 0, 0, 200, 200,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int cnt1 = -1, cnt2 = -1, ord_ok = 0, par_ok = 0, car_null = -1, del_all = -1, g_m0 = -1;
        if (htv) {
            TVINSERTSTRUCTW tvi;
            HTREEITEM hRoot, hC1, hC2, hFirst, hSecond, hPar, hCar;
            TVITEMW it;
            WCHAR b1[16], b2[16];
            memset(&tvi, 0, sizeof tvi);
            tvi.hParent = TVI_ROOT;
            tvi.hInsertAfter = TVI_LAST;
            tvi.item.mask = TVIF_TEXT;
            tvi.item.pszText = L"Root";
            hRoot = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);

            tvi.hParent = hRoot;
            tvi.hInsertAfter = TVI_SORT;
            tvi.item.pszText = L"Zeta";
            hC1 = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
            tvi.item.pszText = L"Alpha";
            hC2 = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
            (void)hC1; (void)hC2;

            cnt1 = (int)SendMessageW(htv, TVM_GETCOUNT, 0, 0);
            hFirst = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hRoot);
            hSecond = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)hFirst);
            hPar = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_PARENT, (LPARAM)hFirst);
            par_ok = (hPar == hRoot);

            memset(&it, 0, sizeof it);
            it.mask = TVIF_TEXT; it.hItem = hFirst; it.pszText = b1; it.cchTextMax = 16; b1[0] = 0;
            SendMessageW(htv, TVM_GETITEMW, 0, (LPARAM)&it);
            it.hItem = hSecond; it.pszText = b2; b2[0] = 0;
            SendMessageW(htv, TVM_GETITEMW, 0, (LPARAM)&it);
            ord_ok = (wcscmp(b1, L"Alpha") == 0 && wcscmp(b2, L"Zeta") == 0);

            memset(&it, 0, sizeof it);
            it.mask = 0; it.hItem = hRoot;
            g_m0 = SendMessageW(htv, TVM_GETITEMW, 0, (LPARAM)&it) ? 1 : 0;

            SendMessageW(htv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hFirst);
            SendMessageW(htv, TVM_SELECTITEM, TVGN_CARET, 0);
            hCar = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CARET, 0);
            car_null = (hCar == NULL);

            del_all = SendMessageW(htv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT) ? 1 : 0;
            cnt2 = (int)SendMessageW(htv, TVM_GETCOUNT, 0, 0);
            DestroyWindow(htv);
        }
        g_ret = 1; g_err = 0;
        ROW("htv=%d cnt=%d/%d ord=%d par=%d m0=%d car0=%d delall=%d",
            htv != NULL, cnt1, cnt2, ord_ok, par_ok, g_m0, car_null, del_all);
    }

    /* S127-WO-07: TabControl empty TCM_GETITEMRECT, TCM_ADJUSTRECT, SETCURSEL(-1), SETITEMEXTRA after insert */
    if (CASE("S127-WO-07.comctl_tab_deep_edges")) {
        HWND htc = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD, 0, 0, 300, 200,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int rc_emp = -1, rc_ok = -1, rc_oob = -1, ext_ok = -1, ext_late = -1;
        int sel1 = -9, sel_clr = -9, sel_cur = -9, rows = -1, adj_ok = 0;
        if (htc) {
            RECT rc, r1, r2;
            TCITEMW tci;
            memset(&rc, 0, sizeof rc);
            rc_emp = SendMessageW(htc, TCM_GETITEMRECT, 0, (LPARAM)&rc) ? 1 : 0;
            ext_ok = SendMessageW(htc, TCM_SETITEMEXTRA, 8, 0) ? 1 : 0;

            memset(&tci, 0, sizeof tci);
            tci.mask = TCIF_TEXT; tci.pszText = L"Tab0";
            SendMessageW(htc, TCM_INSERTITEMW, 0, (LPARAM)&tci);
            tci.pszText = L"Tab1";
            SendMessageW(htc, TCM_INSERTITEMW, 1, (LPARAM)&tci);

            ext_late = SendMessageW(htc, TCM_SETITEMEXTRA, 12, 0) ? 1 : 0;
            rc_ok = SendMessageW(htc, TCM_GETITEMRECT, 0, (LPARAM)&rc) ? 1 : 0;
            rc_oob = SendMessageW(htc, TCM_GETITEMRECT, 99, (LPARAM)&rc) ? 1 : 0;

            sel1 = (int)SendMessageW(htc, TCM_SETCURSEL, 1, 0);
            sel_clr = (int)SendMessageW(htc, TCM_SETCURSEL, (WPARAM)-1, 0);
            sel_cur = (int)SendMessageW(htc, TCM_GETCURSEL, 0, 0);
            rows = (int)SendMessageW(htc, TCM_GETROWCOUNT, 0, 0);

            r1.left = 0; r1.top = 0; r1.right = 300; r1.bottom = 200;
            r2 = r1;
            SendMessageW(htc, TCM_ADJUSTRECT, FALSE, (LPARAM)&r2);
            SendMessageW(htc, TCM_ADJUSTRECT, TRUE, (LPARAM)&r2);
            adj_ok = (r2.left == r1.left && r2.top == r1.top && r2.right == r1.right && r2.bottom == r1.bottom);
            DestroyWindow(htc);
        }
        g_ret = 1; g_err = 0;
        ROW("htc=%d rc=%d/%d/%d ext=%d/%d sel=%d/%d/%d rows=%d adj=%d",
            htc != NULL, rc_emp, rc_ok, rc_oob, ext_ok, ext_late, sel1, sel_clr, sel_cur, rows, adj_ok);
    }

    /* S127-WO-08: ProgressBar equal min==max, STEPIT wrap, PBM_SETSTATE & TrackBar linesize/rects */
    if (CASE("S127-WO-08.comctl_progress_trackbar_deep")) {
        HWND hpb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD, 0, 0, 200, 20,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        HWND htb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD, 0, 30, 200, 30,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int eq_pos = -9, st1 = -9, st2 = -9, pbst1 = -9, pbst2 = -9;
        int tb_lo = -9, tb_hi = -9, tb_ls1 = -9, tb_ls2 = -9, ch_ok = 0, th_ok = 0;
        if (hpb) {
            SendMessageW(hpb, PBM_SETRANGE32, 50, 50);
            SendMessageW(hpb, PBM_SETPOS, 70, 0);
            eq_pos = (int)SendMessageW(hpb, PBM_GETPOS, 0, 0);

            SendMessageW(hpb, PBM_SETRANGE32, 0, 10);
            SendMessageW(hpb, PBM_SETPOS, 8, 0);
            SendMessageW(hpb, PBM_SETSTEP, 5, 0);
            SendMessageW(hpb, PBM_STEPIT, 0, 0);
            st1 = (int)SendMessageW(hpb, PBM_GETPOS, 0, 0);
            SendMessageW(hpb, PBM_STEPIT, 0, 0);
            st2 = (int)SendMessageW(hpb, PBM_GETPOS, 0, 0);

            SendMessageW(hpb, PBM_SETSTATE, PBST_PAUSED, 0);
            pbst1 = (int)SendMessageW(hpb, PBM_GETSTATE, 0, 0);
            SendMessageW(hpb, PBM_SETSTATE, PBST_ERROR, 0);
            pbst2 = (int)SendMessageW(hpb, PBM_GETSTATE, 0, 0);
            DestroyWindow(hpb);
        }
        if (htb) {
            RECT rc1, rc2;
            SendMessageW(htb, TBM_SETRANGEMIN, FALSE, 10);
            SendMessageW(htb, TBM_SETRANGEMAX, FALSE, 50);
            SendMessageW(htb, TBM_SETPOS, TRUE, 0);
            tb_lo = (int)SendMessageW(htb, TBM_GETPOS, 0, 0);
            SendMessageW(htb, TBM_SETPOS, TRUE, 999);
            tb_hi = (int)SendMessageW(htb, TBM_GETPOS, 0, 0);
            tb_ls1 = (int)SendMessageW(htb, TBM_SETLINESIZE, 0, 3);
            tb_ls2 = (int)SendMessageW(htb, TBM_GETLINESIZE, 0, 0);
            memset(&rc1, 0, sizeof rc1); memset(&rc2, 0, sizeof rc2);
            SendMessageW(htb, TBM_GETCHANNELRECT, 0, (LPARAM)&rc1);
            SendMessageW(htb, TBM_GETTHUMBRECT, 0, (LPARAM)&rc2);
            ch_ok = (rc1.right > rc1.left);
            th_ok = (rc2.right > rc2.left && rc2.bottom > rc2.top);
            DestroyWindow(htb);
        }
        g_ret = 1; g_err = 0;
        ROW("pb:eq=%d step=%d/%d st=%d/%d tb:cl=%d/%d ls=%d/%d rc=%d/%d",
            eq_pos, st1, st2, pbst1, pbst2, tb_lo, tb_hi, tb_ls1, tb_ls2, ch_ok, th_ok);
    }

    /* S127-WO-09: ImageList zero dims, ReplaceIcon(-1 & OOB), Copy(SWAP/invalid), Duplicate, SetImageCount, Remove(-1) */
    if (CASE("S127-WO-09.comctl_imagelist_deep_edges")) {
        HMODULE hcc = LoadLibraryW(L"comctl32.dll");
        typedef HIMAGELIST (WINAPI *fn_cr)(int, int, UINT, int, int);
        typedef BOOL (WINAPI *fn_ds)(HIMAGELIST);
        typedef int (WINAPI *fn_ri)(HIMAGELIST, int, HICON);
        typedef int (WINAPI *fn_cnt)(HIMAGELIST);
        typedef BOOL (WINAPI *fn_cp)(HIMAGELIST, int, HIMAGELIST, int, UINT);
        typedef HIMAGELIST (WINAPI *fn_dup)(HIMAGELIST);
        typedef BOOL (WINAPI *fn_sic)(HIMAGELIST, UINT);
        typedef BOOL (WINAPI *fn_rem)(HIMAGELIST, int);
        typedef BOOL (WINAPI *fn_gis)(HIMAGELIST, int *, int *);
        fn_cr il_cr = hcc ? (fn_cr)GET(hcc, "ImageList_Create") : NULL;
        fn_ds il_ds = hcc ? (fn_ds)GET(hcc, "ImageList_Destroy") : NULL;
        fn_ri il_ri = hcc ? (fn_ri)GET(hcc, "ImageList_ReplaceIcon") : NULL;
        fn_cnt il_cnt = hcc ? (fn_cnt)GET(hcc, "ImageList_GetImageCount") : NULL;
        fn_cp il_cp = hcc ? (fn_cp)GET(hcc, "ImageList_Copy") : NULL;
        fn_dup il_dup = hcc ? (fn_dup)GET(hcc, "ImageList_Duplicate") : NULL;
        fn_sic il_sic = hcc ? (fn_sic)GET(hcc, "ImageList_SetImageCount") : NULL;
        fn_rem il_rem = hcc ? (fn_rem)GET(hcc, "ImageList_Remove") : NULL;
        fn_gis il_gis = hcc ? (fn_gis)GET(hcc, "ImageList_GetIconSize") : NULL;
        int cr0 = -1, r0 = -9, r1 = -9, roob = -9, cp_ok = -1, cp_oob = -1;
        int dup_cnt = -1, sic_cnt = -1, rem_all = -1, rem_cnt = -1, cx = -1, cy = -1;
        if (il_cr && il_ds && il_ri && il_cnt && il_cp && il_dup && il_sic && il_rem && il_gis) {
            HIMAGELIST h0 = il_cr(0, 16, ILC_COLOR32, 1, 1);
            HIMAGELIST h = il_cr(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
            HICON hic = LoadIconW(NULL, MAKEINTRESOURCEW(32512) /* IDI_APPLICATION */);
            cr0 = (h0 != NULL);
            if (h0) il_ds(h0);
            if (h && hic) {
                il_gis(h, &cx, &cy);
                r0 = il_ri(h, -1, hic);
                r1 = il_ri(h, -1, hic);
                roob = il_ri(h, 99, hic);
                cp_ok = il_cp(h, 0, h, 1, ILCF_SWAP) ? 1 : 0;
                cp_oob = il_cp(h, 0, h, 99, ILCF_MOVE) ? 1 : 0;
                {
                    HIMAGELIST hd = il_dup(h);
                    if (hd) { dup_cnt = il_cnt(hd); il_ds(hd); }
                }
                il_sic(h, 5);
                sic_cnt = il_cnt(h);
                rem_all = il_rem(h, -1) ? 1 : 0;
                rem_cnt = il_cnt(h);
                il_ds(h);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cr0=%d sz=%d,%d ri=%d/%d/%d cp=%d/%d dup=%d sic=%d rem=%d/%d",
            cr0, cx, cy, r0, r1, roob, cp_ok, cp_oob, dup_cnt, sic_cnt, rem_all, rem_cnt);
    }

    /* S127-WO-10: Toolbar (ToolbarWindow32) & Rebar (ReBarWindow32) */
    if (CASE("S127-WO-10.comctl_toolbar_rebar")) {
        HWND htb = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL, WS_CHILD, 0, 0, 300, 30,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        HWND hrb = CreateWindowExW(0, REBARCLASSNAMEW, NULL, WS_CHILD, 0, 30, 300, 30,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int add_ok = -1, cnt1 = -1, cnt2 = -1, idx_hit = -9, idx_miss = -9;
        int en0 = -1, chk1 = -1, del_oob = -1, rb_bad = -1, rb_ok = -1, rb_cnt = -1;
        if (htb) {
            TBBUTTON btns[2];
            memset(btns, 0, sizeof btns);
            btns[0].idCommand = 101; btns[0].fsState = TBSTATE_ENABLED; btns[0].fsStyle = TBSTYLE_BUTTON;
            btns[1].idCommand = 102; btns[1].fsState = TBSTATE_ENABLED; btns[1].fsStyle = TBSTYLE_CHECK;
            SendMessageW(htb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
            add_ok = SendMessageW(htb, TB_ADDBUTTONSW, 2, (LPARAM)btns) ? 1 : 0;
            cnt1 = (int)SendMessageW(htb, TB_BUTTONCOUNT, 0, 0);
            idx_hit = (int)SendMessageW(htb, TB_COMMANDTOINDEX, 102, 0);
            idx_miss = (int)SendMessageW(htb, TB_COMMANDTOINDEX, 999, 0);
            SendMessageW(htb, TB_ENABLEBUTTON, 101, MAKELONG(FALSE, 0));
            en0 = SendMessageW(htb, TB_ISBUTTONENABLED, 101, 0) ? 1 : 0;
            SendMessageW(htb, TB_CHECKBUTTON, 102, MAKELONG(TRUE, 0));
            chk1 = SendMessageW(htb, TB_ISBUTTONCHECKED, 102, 0) ? 1 : 0;
            del_oob = SendMessageW(htb, TB_DELETEBUTTON, 99, 0) ? 1 : 0;
            SendMessageW(htb, TB_DELETEBUTTON, 0, 0);
            cnt2 = (int)SendMessageW(htb, TB_BUTTONCOUNT, 0, 0);
            DestroyWindow(htb);
        }
        if (hrb) {
            REBARBANDINFOW rbi;
            memset(&rbi, 0, sizeof rbi);
            rbi.cbSize = 12; /* invalid */
            rb_bad = SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) ? 1 : 0;
            memset(&rbi, 0, sizeof rbi);
            rbi.cbSize = REBARBANDINFOW_V6_SIZE;
            rbi.fMask = RBBIM_TEXT | RBBIM_SIZE;
            rbi.lpText = L"Band0";
            rbi.cx = 100;
            rb_ok = SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) ? 1 : 0;
            rb_cnt = (int)SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0);
            DestroyWindow(hrb);
        }
        g_ret = 1; g_err = 0;
        ROW("tb:add=%d cnt=%d/%d idx=%d/%d en=%d chk=%d doob=%d rb:%d/%d/%d",
            add_ok, cnt1, cnt2, idx_hit, idx_miss, en0, chk1, del_oob, rb_bad, rb_ok, rb_cnt);
    }

    /* S127-WO-11: ComboBoxEx (ComboBoxEx32) & DateTimePicker (SysDateTimePick32) */
    if (CASE("S127-WO-11.comctl_comboex_dtp")) {
        HWND hce = CreateWindowExW(0, WC_COMBOBOXEXW, NULL, WS_CHILD | CBS_DROPDOWN, 0, 0, 150, 120,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        HWND hdt = CreateWindowExW(0, DATETIMEPICK_CLASSW, NULL, WS_CHILD | DTS_SHOWNONE, 0, 40, 150, 24,
                                   parent, NULL, GetModuleHandleW(NULL), NULL);
        int i0 = -9, i1 = -9, got_ok = -1, ind = -1, has_cb = 0, has_ed = 0, del_ok = -1;
        int dt_set = -1, dt_get = -1, dt_yr = 0, dt_none = -1, dt_g2 = -1;
        char txt[32] = "";
        if (hce) {
            COMBOBOXEXITEMW ci;
            WCHAR buf[32];
            memset(&ci, 0, sizeof ci);
            ci.mask = CBEIF_TEXT | CBEIF_INDENT;
            ci.iItem = -1; ci.pszText = L"First"; ci.iIndent = 2;
            i0 = (int)SendMessageW(hce, CBEM_INSERTITEMW, 0, (LPARAM)&ci);
            ci.pszText = L"Second"; ci.iIndent = 0;
            i1 = (int)SendMessageW(hce, CBEM_INSERTITEMW, 0, (LPARAM)&ci);
            memset(&ci, 0, sizeof ci);
            memset(buf, 0, sizeof buf);
            ci.mask = CBEIF_TEXT | CBEIF_INDENT; ci.iItem = 1; ci.pszText = buf; ci.cchTextMax = 32;
            got_ok = SendMessageW(hce, CBEM_GETITEMW, 0, (LPARAM)&ci) ? 1 : 0;
            ind = ci.iIndent;
            w_to_ascii(buf, txt, sizeof txt);
            has_cb = (SendMessageW(hce, CBEM_GETCOMBOCONTROL, 0, 0) != 0);
            has_ed = (SendMessageW(hce, CBEM_GETEDITCONTROL, 0, 0) != 0);
            del_ok = (int)SendMessageW(hce, CBEM_DELETEITEM, 0, 0);
            DestroyWindow(hce);
        }
        if (hdt) {
            SYSTEMTIME st, st2;
            memset(&st, 0, sizeof st);
            st.wYear = 2026; st.wMonth = 7; st.wDay = 4;
            dt_set = SendMessageW(hdt, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st) ? 1 : 0;
            memset(&st2, 0, sizeof st2);
            dt_get = (int)SendMessageW(hdt, DTM_GETSYSTEMTIME, 0, (LPARAM)&st2);
            dt_yr = st2.wYear;
            dt_none = SendMessageW(hdt, DTM_SETSYSTEMTIME, GDT_NONE, 0) ? 1 : 0;
            dt_g2 = (int)SendMessageW(hdt, DTM_GETSYSTEMTIME, 0, (LPARAM)&st2);
            DestroyWindow(hdt);
        }
        g_ret = 1; g_err = 0;
        ROW("ce:ins=%d/%d get=%d/%s/%d sub=%d/%d del=%d dt:s=%d g=%d/%d none=%d/%d",
            i0, i1, got_ok, txt, ind, has_cb, has_ed, del_ok, dt_set, dt_get, dt_yr, dt_none, dt_g2);
    }

    /* S127-WO-12: ComCtl32 SetWindowSubclass / GetWindowSubclass / RemoveWindowSubclass LIFO & self-remove */
    if (CASE("S127-WO-12.comctl_subclass_lifo_selfrem")) {
        HMODULE hcc = LoadLibraryW(L"comctl32.dll");
        typedef BOOL (WINAPI *fn_set)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR, DWORD_PTR);
        typedef BOOL (WINAPI *fn_get)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR, DWORD_PTR *);
        fn_set sc_set = hcc ? (fn_set)GET(hcc, "SetWindowSubclass") : NULL;
        fn_get sc_get = hcc ? (fn_get)GET(hcc, "GetWindowSubclass") : NULL;
        if (hcc && !sc_set) sc_set = (fn_set)GET(hcc, MAKEINTRESOURCEA(410));
        if (hcc && !sc_get) sc_get = (fn_get)GET(hcc, MAKEINTRESOURCEA(411));
        HWND hw = make_hidden_wnd(parent, 0, 0, 50, 50);
        int s1 = -1, s2 = -1, s1u = -1, g_hit = -1, g_miss = -1, r_miss = -1, r_ok = -1;
        DWORD_PTR ref_out = 999;
        int log1[4] = { 0, 0, 0, 0 }, n1 = 0, log2[4] = { 0, 0, 0, 0 }, n2 = 0;
        g_pDefSubclass = hcc ? (fn_defsubclass)GET(hcc, "DefSubclassProc") : NULL;
        g_pRemSubclass = hcc ? (fn_remsubclass)GET(hcc, "RemoveWindowSubclass") : NULL;
        if (hcc && !g_pRemSubclass) g_pRemSubclass = (fn_remsubclass)GET(hcc, MAKEINTRESOURCEA(412));
        if (hcc && !g_pDefSubclass) g_pDefSubclass = (fn_defsubclass)GET(hcc, MAKEINTRESOURCEA(413));
        if (hw && sc_set && sc_get && g_pRemSubclass && g_pDefSubclass) {
            s1 = sc_set(hw, s127_sub_proc_a, 1, 10) ? 1 : 0;
            s2 = sc_set(hw, s127_sub_proc_b, 2, 20) ? 1 : 0;
            /* Update existing (proc_a, id=1) refData from 10 to 15 without reordering/duplicating */
            s1u = sc_set(hw, s127_sub_proc_a, 1, 15) ? 1 : 0;
            g_hit = sc_get(hw, s127_sub_proc_a, 1, &ref_out) ? 1 : 0;
            g_miss = sc_get(hw, s127_sub_proc_a, 99, &ref_out) ? 1 : 0;

            g_sc_cnt = 0;
            SendMessageW(hw, WM_APP + 17, 99 /* proc_a self-removes */, 0);
            n1 = g_sc_cnt;
            if (n1 > 0) log1[0] = g_sc_log[0];
            if (n1 > 1) log1[1] = g_sc_log[1];

            /* Second send: proc_a was removed, only proc_b fires */
            g_sc_cnt = 0;
            SendMessageW(hw, WM_APP + 17, 0, 0);
            n2 = g_sc_cnt;
            if (n2 > 0) log2[0] = g_sc_log[0];

            r_miss = g_pRemSubclass(hw, s127_sub_proc_a, 1) ? 1 : 0;
            r_ok = g_pRemSubclass(hw, s127_sub_proc_b, 2) ? 1 : 0;
        }
        if (hw) DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("set=%d/%d/%d get=%d/%lu/%d m1=%d:%d,%d m2=%d:%d rem=%d/%d",
            s1, s2, s1u, g_hit, (unsigned long)ref_out, g_miss,
            n1, log1[0], log1[1], n2, log2[0], r_miss, r_ok);
    }

    if (parent) DestroyWindow(parent);
}

/* ============================================================================
 * GROUP 2: RichEdit (msftedit.dll & riched20.dll) Deep Edges (S127-WO-13..17)
 * ============================================================================ */

typedef struct {
    const BYTE *data;
    DWORD len;
    DWORD pos;
} S127_ES_CTX;

static DWORD CALLBACK s127_es_in(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    S127_ES_CTX *c = (S127_ES_CTX *)(uintptr_t)cookie;
    DWORD rem = c->len - c->pos;
    DWORD take = (DWORD)cb < rem ? (DWORD)cb : rem;
    if (take > 0) {
        memcpy(pb, c->data + c->pos, take);
        c->pos += take;
    }
    *pcb = (LONG)take;
    return 0;
}

static void grp_wo_richedit(int arg)
{
    HMODULE hmsft = LoadLibraryW(L"msftedit.dll");
    HMODULE hre20 = LoadLibraryW(L"riched20.dll");
    HWND parent = make_hidden_wnd(NULL, 0, 0, 400, 300);
    (void)arg;

    /* S127-WO-13: RichEdit EM_STREAMIN line-ending normalization (\r\n vs \n vs \r, RTF vs plain) */
    if (CASE("S127-WO-13.richedit_streamin_line_endings")) {
        HWND hre = hmsft ? CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 300, 200,
                                           parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        int w_crlf = -1, l_def = -1, l_crlf = -1, g_def = -1, g_crlf = -1;
        int w_lf = -1, w_cr = -1, rtf_len = -1;
        char rtf_txt[32] = "";
        if (hre) {
            static const char s_crlf[] = "AB\r\nCD";
            static const char s_lf[]   = "AB\nCD";
            static const char s_cr[]   = "AB\rCD";
            static const char s_rtf[]  = "{\\rtf1 Hi\\par Yo}";
            EDITSTREAM es;
            S127_ES_CTX ctx;
            GETTEXTLENGTHEX gtl;
            GETTEXTEX gt;
            WCHAR wbuf[32];

            ctx.data = (const BYTE *)s_crlf; ctx.len = (DWORD)strlen(s_crlf); ctx.pos = 0;
            es.dwCookie = (DWORD_PTR)(uintptr_t)&ctx; es.dwError = 0; es.pfnCallback = s127_es_in;
            SendMessageW(hre, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
            w_crlf = (int)SendMessageW(hre, WM_GETTEXTLENGTH, 0, 0);
            gtl.flags = GTL_DEFAULT; gtl.codepage = 1200;
            l_def = (int)SendMessageW(hre, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            gtl.flags = GTL_USECRLF | GTL_NUMCHARS; gtl.codepage = 1200;
            l_crlf = (int)SendMessageW(hre, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            memset(&gt, 0, sizeof gt); gt.cb = sizeof wbuf; gt.flags = GT_DEFAULT; gt.codepage = 1200;
            g_def = (int)SendMessageW(hre, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf);
            gt.flags = GT_USECRLF;
            g_crlf = (int)SendMessageW(hre, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wbuf);

            ctx.data = (const BYTE *)s_lf; ctx.len = (DWORD)strlen(s_lf); ctx.pos = 0;
            SendMessageW(hre, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
            w_lf = (int)SendMessageW(hre, WM_GETTEXTLENGTH, 0, 0);

            ctx.data = (const BYTE *)s_cr; ctx.len = (DWORD)strlen(s_cr); ctx.pos = 0;
            SendMessageW(hre, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
            w_cr = (int)SendMessageW(hre, WM_GETTEXTLENGTH, 0, 0);

            ctx.data = (const BYTE *)s_rtf; ctx.len = (DWORD)strlen(s_rtf); ctx.pos = 0;
            SendMessageW(hre, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            rtf_len = (int)SendMessageW(hre, WM_GETTEXTLENGTH, 0, 0);
            memset(wbuf, 0, sizeof wbuf);
            GetWindowTextW(hre, wbuf, 32);
            w_to_ascii(wbuf, rtf_txt, sizeof rtf_txt);
            DestroyWindow(hre);
        }
        g_ret = 1; g_err = 0;
        ROW("hre=%d crlf=%d/%d/%d/%d/%d lf=%d cr=%d rtf=%d/%s",
            hre != NULL, w_crlf, l_def, l_crlf, g_def, g_crlf, w_lf, w_cr, rtf_len, rtf_txt);
    }

    /* S127-WO-14: RichEdit EM_EXSETSEL (0,-1)/inverted/past-end + EM_GETLINE buf word 0/1/exact/OOB */
    if (CASE("S127-WO-14.richedit_exsetsel_getline")) {
        HWND hre = hmsft ? CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 300, 200,
                                           parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        LONG a0 = -9, a1 = -9, b0 = -9, b1 = -9, c0 = -9, c1 = -9;
        int gl0 = -9, gl1 = -9, gl5 = -9, gloob = -9, lfc = -9, lidx = -9, llen = -9;
        char ltxt[16] = "";
        if (hre) {
            CHARRANGE cr;
            WCHAR lbuf[16];
            SetWindowTextW(hre, L"Hello\r\nWorld");

            cr.cpMin = 0; cr.cpMax = -1;
            SendMessageW(hre, EM_EXSETSEL, 0, (LPARAM)&cr);
            SendMessageW(hre, EM_EXGETSEL, 0, (LPARAM)&cr);
            a0 = cr.cpMin; a1 = cr.cpMax;

            cr.cpMin = 5; cr.cpMax = 2; /* inverted */
            SendMessageW(hre, EM_EXSETSEL, 0, (LPARAM)&cr);
            SendMessageW(hre, EM_EXGETSEL, 0, (LPARAM)&cr);
            b0 = cr.cpMin; b1 = cr.cpMax;

            cr.cpMin = 0; cr.cpMax = 9999; /* past-end */
            SendMessageW(hre, EM_EXSETSEL, 0, (LPARAM)&cr);
            SendMessageW(hre, EM_EXGETSEL, 0, (LPARAM)&cr);
            c0 = cr.cpMin; c1 = cr.cpMax;

            memset(lbuf, 0, sizeof lbuf); lbuf[0] = 0;
            gl0 = (int)SendMessageW(hre, EM_GETLINE, 0, (LPARAM)lbuf);
            memset(lbuf, 0, sizeof lbuf); lbuf[0] = 1;
            gl1 = (int)SendMessageW(hre, EM_GETLINE, 0, (LPARAM)lbuf);
            memset(lbuf, 0, sizeof lbuf); lbuf[0] = 5;
            gl5 = (int)SendMessageW(hre, EM_GETLINE, 0, (LPARAM)lbuf);
            if (gl5 >= 0 && gl5 < 15) lbuf[gl5] = 0;
            w_to_ascii(lbuf, ltxt, sizeof ltxt);
            memset(lbuf, 0, sizeof lbuf); lbuf[0] = 16;
            gloob = (int)SendMessageW(hre, EM_GETLINE, 99, (LPARAM)lbuf);

            lfc = (int)SendMessageW(hre, EM_EXLINEFROMCHAR, 0, 7);
            lidx = (int)SendMessageW(hre, EM_LINEINDEX, 1, 0);
            llen = (int)SendMessageW(hre, EM_LINELENGTH, 0, 0);
            DestroyWindow(hre);
        }
        g_ret = 1; g_err = 0;
        ROW("all=%ld,%ld inv=%ld,%ld end=%ld,%ld gl=%d/%d/%d:%s/oob=%d ln=%d/%d/%d",
            a0, a1, b0, b1, c0, c1, gl0, gl1, gl5, ltxt, gloob, lfc, lidx, llen);
    }

    /* S127-WO-15: RichEdit EM_SETCHARFORMAT / EM_GETCHARFORMAT (SCF_ALL/SCF_SELECTION/mixed) & PARAFORMAT */
    if (CASE("S127-WO-15.richedit_charformat_paraformat")) {
        HWND hre = hmsft ? CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 300, 200,
                                           parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        int cf_bad = -1, cf_all = -1, cf_sel = -1, bold_1 = -1, bold_mix_mask = -1;
        int pf_ok = -1, pf_aln = -1;
        if (hre) {
            CHARFORMAT2W cf;
            PARAFORMAT2 pf;
            CHARRANGE cr;
            SetWindowTextW(hre, L"ABCDEF");

            memset(&cf, 0, sizeof cf);
            cf.cbSize = 12; /* bogus */
            cf_bad = SendMessageW(hre, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf) ? 1 : 0;

            memset(&cf, 0, sizeof cf);
            cf.cbSize = sizeof cf;
            cf.dwMask = CFM_BOLD | CFM_COLOR;
            cf.dwEffects = 0;
            cf.crTextColor = RGB(10, 20, 30);
            cf_all = SendMessageW(hre, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf) ? 1 : 0;

            /* Make first 3 chars bold */
            cr.cpMin = 0; cr.cpMax = 3;
            SendMessageW(hre, EM_EXSETSEL, 0, (LPARAM)&cr);
            cf.dwMask = CFM_BOLD;
            cf.dwEffects = CFE_BOLD;
            cf_sel = SendMessageW(hre, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf) ? 1 : 0;

            memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
            SendMessageW(hre, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            bold_1 = ((cf.dwMask & CFM_BOLD) && (cf.dwEffects & CFE_BOLD)) ? 1 : 0;

            /* Select across bold + non-bold -> CFM_BOLD bit in dwMask must be cleared! */
            cr.cpMin = 0; cr.cpMax = 6;
            SendMessageW(hre, EM_EXSETSEL, 0, (LPARAM)&cr);
            memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
            SendMessageW(hre, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            bold_mix_mask = (cf.dwMask & CFM_BOLD) ? 1 : 0;

            memset(&pf, 0, sizeof pf);
            pf.cbSize = sizeof pf;
            pf.dwMask = PFM_ALIGNMENT;
            pf.wAlignment = PFA_CENTER;
            pf_ok = SendMessageW(hre, EM_SETPARAFORMAT, 0, (LPARAM)&pf) ? 1 : 0;
            memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf;
            SendMessageW(hre, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
            pf_aln = (int)pf.wAlignment;
            DestroyWindow(hre);
        }
        g_ret = 1; g_err = 0;
        ROW("cf:bad=%d all=%d sel=%d b1=%d mix=%d pf:%d/%d",
            cf_bad, cf_all, cf_sel, bold_1, bold_mix_mask, pf_ok, pf_aln);
    }

    /* S127-WO-16: RichEdit EM_FINDTEXTEXW (empty/case/wholeword/backward) & Undo */
    if (CASE("S127-WO-16.richedit_findtextex_undo")) {
        HWND hre = hmsft ? CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 300, 200,
                                           parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        LONG f_emp = -9, f_ci = -9, f_cs = -9, f_ww = -9, f_bk = -9;
        int cu1 = -1, cu2 = -1, u_ok = -1;
        if (hre) {
            FINDTEXTEXW ft;
            SetWindowTextW(hre, L"foo Foo foobar FOO");
            memset(&ft, 0, sizeof ft);
            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1; ft.lpstrText = L"";
            f_emp = (LONG)SendMessageW(hre, EM_FINDTEXTEXW, FR_DOWN, (LPARAM)&ft);

            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1; ft.lpstrText = L"FOO";
            f_ci = (LONG)SendMessageW(hre, EM_FINDTEXTEXW, FR_DOWN, (LPARAM)&ft);

            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1; ft.lpstrText = L"FOO";
            f_cs = (LONG)SendMessageW(hre, EM_FINDTEXTEXW, FR_DOWN | FR_MATCHCASE, (LPARAM)&ft);

            ft.chrg.cpMin = 5; ft.chrg.cpMax = -1; ft.lpstrText = L"foo";
            f_ww = (LONG)SendMessageW(hre, EM_FINDTEXTEXW, FR_DOWN | FR_WHOLEWORD, (LPARAM)&ft);

            ft.chrg.cpMin = 18; ft.chrg.cpMax = 0; ft.lpstrText = L"Foo";
            f_bk = (LONG)SendMessageW(hre, EM_FINDTEXTEXW, FR_MATCHCASE, (LPARAM)&ft);

            SendMessageW(hre, EM_EMPTYUNDOBUFFER, 0, 0);
            cu1 = SendMessageW(hre, EM_CANUNDO, 0, 0) ? 1 : 0;
            SendMessageW(hre, EM_REPLACESEL, TRUE, (LPARAM)L"XYZ");
            cu2 = SendMessageW(hre, EM_CANUNDO, 0, 0) ? 1 : 0;
            u_ok = SendMessageW(hre, EM_UNDO, 0, 0) ? 1 : 0;
            DestroyWindow(hre);
        }
        g_ret = 1; g_err = 0;
        ROW("find:emp=%ld ci=%ld cs=%ld ww=%ld bk=%ld undo=%d/%d/%d",
            f_emp, f_ci, f_cs, f_ww, f_bk, cu1, cu2, u_ok);
    }

    /* S127-WO-17: RichEdit20W vs RICHEDIT50W limit/readonly/modify/replacesel */
    if (CASE("S127-WO-17.richedit20_limit_readonly_modify")) {
        HWND h20 = hre20 ? CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100,
                                           parent, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        DWORD lim0 = 0, lim1 = 0;
        int m0 = -1, m1 = -1, ro_ok = -1, len_ro = -1;
        if (h20) {
            lim0 = (DWORD)SendMessageW(h20, EM_GETLIMITTEXT, 0, 0);
            SendMessageW(h20, EM_EXLIMITTEXT, 0, 0);
            lim1 = (DWORD)SendMessageW(h20, EM_GETLIMITTEXT, 0, 0);
            SetWindowTextW(h20, L"ABC");
            m0 = SendMessageW(h20, EM_GETMODIFY, 0, 0) ? 1 : 0;
            SendMessageW(h20, EM_SETMODIFY, TRUE, 0);
            m1 = SendMessageW(h20, EM_GETMODIFY, 0, 0) ? 1 : 0;
            ro_ok = SendMessageW(h20, EM_SETREADONLY, TRUE, 0) ? 1 : 0;
            SendMessageW(h20, EM_REPLACESEL, FALSE, (LPARAM)L"ZZZ");
            len_ro = (int)SendMessageW(h20, WM_GETTEXTLENGTH, 0, 0);
            DestroyWindow(h20);
        }
        g_ret = 1; g_err = 0;
        ROW("h20=%d lim=%lu/%lu mod=%d/%d ro=%d len=%d",
            h20 != NULL, (unsigned long)lim0, (unsigned long)lim1, m0, m1, ro_ok, len_ro);
    }

    if (parent) DestroyWindow(parent);
}

/* ============================================================================
 * GROUP 3: Shell32 / Shlwapi / Assoc / PIDLs Deep Edges (S127-WO-18..24)
 * ============================================================================ */

static void grp_wo_shell_shlwapi(int arg)
{
    HMODULE hshl = LoadLibraryW(L"shell32.dll");
    HMODULE hshw = LoadLibraryW(L"shlwapi.dll");
    (void)arg;

    /* S127-WO-18: SHGetFileInfoW USEFILEATTRIBUTES on nonexistent paths/exts/spaces & SHGFI_EXETYPE */
    if (CASE("S127-WO-18.shell_shgetfileinfo_usefileattr")) {
        typedef DWORD_PTR (WINAPI *fn_shgfi)(LPCWSTR, DWORD, SHFILEINFOW *, UINT, UINT);
        fn_shgfi shgfi = hshl ? (fn_shgfi)GET(hshl, "SHGetFileInfoW") : NULL;
        SHFILEINFOW sfi;
        DWORD_PTR r_txt = 0, r_zzz = 0, r_dir = 0, r_sp = 0, r_miss = 0, r_exe_miss = 0, r_exe_self = 0, r_badcb = 0;
        int has_t1 = 0, has_t2 = 0, has_d1 = 0, has_ic = 0;
        WCHAR self_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        if (shgfi) {
            memset(&sfi, 0, sizeof sfi);
            r_txt = shgfi(L"C:\\s127_no_such\\file.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                          SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME | SHGFI_DISPLAYNAME);
            has_t1 = (sfi.szTypeName[0] != 0);
            has_d1 = (wcscmp(sfi.szDisplayName, L"file.txt") == 0);

            memset(&sfi, 0, sizeof sfi);
            r_zzz = shgfi(L"C:\\s127_no_such\\foo.zzz_s127", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                          SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
            has_t2 = (sfi.szTypeName[0] != 0);

            memset(&sfi, 0, sizeof sfi);
            r_dir = shgfi(L"C:\\s127_no_such_dir", FILE_ATTRIBUTE_DIRECTORY, &sfi, sizeof sfi,
                          SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME | SHGFI_ICON);
            has_ic = (sfi.hIcon != NULL);
            if (sfi.hIcon) DestroyIcon(sfi.hIcon);

            memset(&sfi, 0, sizeof sfi);
            r_sp = shgfi(L"C:\\s127_no_such\\a.txt   ", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME);

            memset(&sfi, 0, sizeof sfi);
            r_miss = shgfi(L"C:\\s127_no_such\\missing.txt", 0, &sfi, sizeof sfi, SHGFI_TYPENAME);

            memset(&sfi, 0, sizeof sfi);
            r_exe_miss = shgfi(L"C:\\s127_no_such\\missing.exe", 0, &sfi, sizeof sfi, SHGFI_EXETYPE);
            r_exe_self = shgfi(self_path, 0, &sfi, sizeof sfi, SHGFI_EXETYPE);
            r_badcb = shgfi(L"file.txt", FILE_ATTRIBUTE_NORMAL, &sfi, 4, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
        }
        g_ret = 1; g_err = 0;
        ROW("txt=%d/%d/%d zzz=%d/%d dir=%d/%d sp=%d miss=%d exem=%d exes=%08lX badcb=%d",
            r_txt != 0, has_t1, has_d1, r_zzz != 0, has_t2, r_dir != 0, has_ic,
            r_sp != 0, r_miss != 0, r_exe_miss != 0, (unsigned long)r_exe_self, r_badcb != 0);
    }

    /* S127-WO-19: AssocQueryStringW NOTRUNCATE, pcchOut=NULL, unknown ext, AssocCreate */
    if (CASE("S127-WO-19.shlwapi_assoc_query_deep")) {
        typedef HRESULT (WINAPI *fn_aqs)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        typedef HRESULT (WINAPI *fn_ac)(CLSID, const GUID *, void **);
        fn_aqs aqs = hshw ? (fn_aqs)GET(hshw, "AssocQueryStringW") : NULL;
        fn_ac  ac  = hshw ? (fn_ac)GET(hshw, "AssocCreate") : NULL;
        HRESULT h_null = -1, h_unk = -1, h_q = -1, h_nt = -1, h_tr = -1, h_ac = -1;
        DWORD c_q = 0, c_nt = 2, c_tr = 2;
        WCHAR buf[16];
        if (aqs) {
            h_null = aqs(0, 2 /* ASSOCSTR_EXECUTABLE */, L".txt", L"open", buf, NULL);
            c_q = 0;
            h_unk = aqs(0, 2 /* ASSOCSTR_EXECUTABLE */, L".zzz_s127_nonexist", L"open", NULL, &c_q);
            c_q = 0;
            h_q = aqs(0, 3 /* ASSOCSTR_FRIENDLYDOCNAME */, L".txt", NULL, NULL, &c_q);
            buf[0] = L'X';
            c_nt = 2;
            h_nt = aqs(0x00000040u /* ASSOCF_NOTRUNCATE */, 3, L".txt", NULL, buf, &c_nt);
            c_tr = 2;
            h_tr = aqs(0, 3, L".txt", NULL, buf, &c_tr);
        }
        if (ac) {
            static const GUID clsid_qa = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
            static const GUID iid_qa   = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
            void *pqa = NULL;
            h_ac = ac(clsid_qa, &iid_qa, &pqa);
            if (pqa) com_rel(pqa);
        }
        g_ret = 1; g_err = 0;
        ROW("null=%08lX unk=%08lX q=%08lX/%d nt=%08lX/%d tr=%08lX/%d ac=%08lX",
            (unsigned long)h_null, (unsigned long)h_unk, (unsigned long)h_q, c_q > 2,
            (unsigned long)h_nt, c_nt > 2, (unsigned long)h_tr, c_tr > 0, (unsigned long)h_ac);
    }

    /* S127-WO-20: PIDL APIs on NULL/empty/root/path: ILCreateFromPathW, ILClone, ILFindLastID, ILRemoveLastID, ILGetSize */
    if (CASE("S127-WO-20.shell_pidl_null_empty_root")) {
        typedef LPITEMIDLIST (WINAPI *fn_cr)(LPCWSTR);
        typedef LPITEMIDLIST (WINAPI *fn_cl)(LPCITEMIDLIST);
        typedef LPITEMIDLIST (WINAPI *fn_fl)(LPCITEMIDLIST);
        typedef BOOL (WINAPI *fn_rl)(LPITEMIDLIST);
        typedef UINT (WINAPI *fn_gs)(LPCITEMIDLIST);
        typedef BOOL (WINAPI *fn_eq)(LPCITEMIDLIST, LPCITEMIDLIST);
        typedef void (WINAPI *fn_fr)(LPITEMIDLIST);
        fn_cr il_cr = hshl ? (fn_cr)GET(hshl, "ILCreateFromPathW") : NULL;
        fn_cl il_cl = hshl ? (fn_cl)GET(hshl, "ILClone") : NULL;
        fn_fl il_fl = hshl ? (fn_fl)GET(hshl, "ILFindLastID") : NULL;
        fn_rl il_rl = hshl ? (fn_rl)GET(hshl, "ILRemoveLastID") : NULL;
        fn_gs il_gs = hshl ? (fn_gs)GET(hshl, "ILGetSize") : NULL;
        fn_eq il_eq = hshl ? (fn_eq)GET(hshl, "ILIsEqual") : NULL;
        fn_fr il_fr = hshl ? (fn_fr)GET(hshl, "ILFree") : NULL;
        USHORT empty_pidl = 0;
        int sz_null = -1, sz_emp = -1, cl_null = -1, cl_emp = -1, rl_null = -1, rl_emp = -1;
        int eq_nn = -1, eq_ee = -1, eq_ne = -1, fl_emp = -1, cr_miss = -1, cr_dir = -1, rl_dir = -1, eq_cl = -1;
        if (il_cr && il_cl && il_fl && il_rl && il_gs && il_eq && il_fr) {
            LPITEMIDLIST p;
            sz_null = (int)il_gs(NULL);
            sz_emp  = (int)il_gs((LPCITEMIDLIST)&empty_pidl);
            p = il_cl(NULL); cl_null = (p != NULL); if (p) il_fr(p);
            p = il_cl((LPCITEMIDLIST)&empty_pidl); cl_emp = (p != NULL ? (int)il_gs(p) : -1); if (p) il_fr(p);
            rl_null = il_rl(NULL) ? 1 : 0;
            rl_emp  = il_rl((LPITEMIDLIST)&empty_pidl) ? 1 : 0;
            eq_nn   = il_eq(NULL, NULL) ? 1 : 0;
            eq_ee   = il_eq((LPCITEMIDLIST)&empty_pidl, (LPCITEMIDLIST)&empty_pidl) ? 1 : 0;
            eq_ne   = il_eq(NULL, (LPCITEMIDLIST)&empty_pidl) ? 1 : 0;
            fl_emp  = (il_fl((LPCITEMIDLIST)&empty_pidl) == (LPITEMIDLIST)&empty_pidl);

            p = il_cr(L"C:\\s127_no_such_dir_xyz\\file.txt");
            cr_miss = (p != NULL);
            if (p) il_fr(p);

            p = il_cr(g_dir);
            cr_dir = (p != NULL);
            if (p) {
                LPITEMIDLIST p2 = il_cl(p);
                eq_cl = p2 ? (il_eq(p, p2) ? 1 : 0) : -1;
                rl_dir = il_rl(p) ? 1 : 0;
                if (p2) il_fr(p2);
                il_fr(p);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("sz=%d/%d cl=%d/%d rl=%d/%d eq=%d/%d/%d fl=%d cr=%d/%d/%d/%d",
            sz_null, sz_emp, cl_null, cl_emp, rl_null, rl_emp, eq_nn, eq_ee, eq_ne, fl_emp,
            cr_miss, cr_dir, eq_cl, rl_dir);
    }

    /* S127-WO-21: SHCreateDirectoryExW existing, relative, nested, forward-slash, file-blocking, NULL */
    if (CASE("S127-WO-21.shell_shcreatedirectoryex")) {
        typedef int (WINAPI *fn_scd)(HWND, LPCWSTR, const SECURITY_ATTRIBUTES *);
        fn_scd scd = hshl ? (fn_scd)GET(hshl, "SHCreateDirectoryExW") : NULL;
        WCHAR p_nest[MAX_PATH], p_fwd[MAX_PATH], p_blk[MAX_PATH];
        int r_ex = -1, r_rel = -1, r_nest = -1, r_nest2 = -1, r_fwd = -1, r_blk = -1, r_null = -1;
        if (scd) {
            r_ex = scd(NULL, g_dir, NULL);
            r_rel = scd(NULL, L"s127_rel_dir", NULL);
            path_in(p_nest, L"scd_a\\scd_b\\scd_c");
            r_nest = scd(NULL, p_nest, NULL);
            r_nest2 = scd(NULL, p_nest, NULL);
            _snwprintf(p_fwd, MAX_PATH, L"%ls/scd_fwd/sub", g_dir);
            p_fwd[MAX_PATH - 1] = 0;
            r_fwd = scd(NULL, p_fwd, NULL);
            path_in(p_blk, L"scd_blocker");
            write_all_file(p_blk, "x", 1);
            r_blk = scd(NULL, p_blk, NULL);
            r_null = scd(NULL, NULL, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("ex=%d rel=%d nest=%d/%d fwd=%d blk=%d null=%d",
            r_ex, r_rel, r_nest, r_nest2, r_fwd, r_blk, r_null);
    }

    /* S127-WO-22: Shlwapi PathFindExtensionW, PathRemoveExtensionW, PathStripPathW, PathMatchSpecW multi-spec */
    if (CASE("S127-WO-22.shlwapi_path_ext_strip_matchspec")) {
        typedef LPCWSTR (WINAPI *fn_pfe)(LPCWSTR);
        typedef void (WINAPI *fn_pre)(LPWSTR);
        typedef void (WINAPI *fn_psp)(LPWSTR);
        typedef BOOL (WINAPI *fn_pms)(LPCWSTR, LPCWSTR);
        typedef BOOL (WINAPI *fn_prn)(LPWSTR, LPCWSTR);
        fn_pfe pfe = hshw ? (fn_pfe)GET(hshw, "PathFindExtensionW") : NULL;
        fn_pre pre = hshw ? (fn_pre)GET(hshw, "PathRemoveExtensionW") : NULL;
        fn_psp psp = hshw ? (fn_psp)GET(hshw, "PathStripPathW") : NULL;
        fn_pms pms = hshw ? (fn_pms)GET(hshw, "PathMatchSpecW") : NULL;
        fn_prn prn = hshw ? (fn_prn)GET(hshw, "PathRenameExtensionW") : NULL;
        char e1[16] = "", e2[16] = "", e3[16] = "", r1[32] = "", sp1[32] = "", rn1[32] = "";
        int m1 = -1, m2 = -1, m3 = -1, m4 = -1, m5 = -1, m6 = -1, rn_ok = -1;
        if (pfe && pre && psp && pms && prn) {
            WCHAR b1[64], b2[64], b3[64];
            w_to_ascii(pfe(L"C:\\a.b\\foo"), e1, sizeof e1);
            w_to_ascii(pfe(L"C:\\dir\\foo."), e2, sizeof e2);
            w_to_ascii(pfe(L"C:\\dir\\a.b.c"), e3, sizeof e3);

            wcscpy(b1, L"C:\\a.b\\foo.bar.baz");
            pre(b1);
            w_to_ascii(b1, r1, sizeof r1);

            wcscpy(b2, L"C:\\a\\b\\file.txt");
            psp(b2);
            w_to_ascii(b2, sp1, sizeof sp1);

            wcscpy(b3, L"C:\\dir\\foo");
            rn_ok = prn(b3, L".log") ? 1 : 0;
            w_to_ascii(b3, rn1, sizeof rn1);

            m1 = pms(L"foo.log", L"*.txt;*.log") ? 1 : 0;
            m2 = pms(L"README", L"*.*") ? 1 : 0;
            m3 = pms(L"README", L"*") ? 1 : 0;
            m4 = pms(L"foo.", L"*.*") ? 1 : 0;
            m5 = pms(L"foo.txt", L"") ? 1 : 0;
            m6 = pms(L"foo.txt", L" *.TXT ; *.md ") ? 1 : 0;
        }
        g_ret = 1; g_err = 0;
        ROW("ext=[%s]/[%s]/[%s] rem=%s sp=%s rn=%d/%s ms=%d/%d/%d/%d/%d/%d",
            e1, e2, e3, r1, sp1, rn_ok, rn1, m1, m2, m3, m4, m5, m6);
    }

    /* S127-WO-23: Shlwapi SHSetValueW / SHGetValueW / SHDeleteKeyW / SHRegGetValueW(SRRF_NOEXPAND) */
    if (CASE("S127-WO-23.shlwapi_reg_helpers")) {
        typedef LSTATUS (WINAPI *fn_ssv)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD);
        typedef LSTATUS (WINAPI *fn_sgv)(HKEY, LPCWSTR, LPCWSTR, DWORD *, void *, DWORD *);
        typedef LSTATUS (WINAPI *fn_sdk)(HKEY, LPCWSTR);
        typedef LSTATUS (WINAPI *fn_srgv)(HKEY, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
        fn_ssv  ssv  = hshw ? (fn_ssv)GET(hshw, "SHSetValueW") : NULL;
        fn_sgv  sgv  = hshw ? (fn_sgv)GET(hshw, "SHGetValueW") : NULL;
        fn_sdk  sdk  = hshw ? (fn_sdk)GET(hshw, "SHDeleteKeyW") : NULL;
        fn_srgv srgv = hshw ? (fn_srgv)GET(hshw, "SHRegGetValueW") : NULL;
        static const WCHAR sub[] = L"Software\\TitaniaS127RegTest";
        static const WCHAR subc[] = L"Software\\TitaniaS127RegTest\\Child";
        LSTATUS r_set = -1, r_setc = -1, r_sz = -1, r_exp = -1, r_noexp = -1, r_del = -1, r_del2 = -1;
        DWORD ty1 = 0, ty2 = 0, cb1 = 0, cb2 = 0;
        int exp_ok = 0, noexp_ok = 0;
        if (ssv && sgv && sdk && srgv) {
            WCHAR val[] = L"%S127_REG_V%\\end";
            WCHAR out1[64], out2[64];
            SetEnvironmentVariableW(L"S127_REG_V", L"HELLO");
            sdk(HKEY_CURRENT_USER, sub);
            r_set  = ssv(HKEY_CURRENT_USER, sub, L"Exp", REG_EXPAND_SZ, val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
            r_setc = ssv(HKEY_CURRENT_USER, subc, L"K", REG_SZ, L"V", 4);

            cb1 = 0;
            r_sz = sgv(HKEY_CURRENT_USER, sub, L"Exp", &ty1, NULL, &cb1);
            cb1 = sizeof out1;
            r_exp = sgv(HKEY_CURRENT_USER, sub, L"Exp", &ty1, out1, &cb1);
            exp_ok = (r_exp == 0 && wcscmp(out1, L"%S127_REG_V%\\end") == 0);

            cb2 = sizeof out2;
            r_noexp = srgv(HKEY_CURRENT_USER, sub, L"Exp", 0x1000FFFFu /* SRRF_NOEXPAND | SRRF_RT_ANY */, &ty2, out2, &cb2);
            noexp_ok = (r_noexp == 0 && wcscmp(out2, L"%S127_REG_V%\\end") == 0);

            r_del  = sdk(HKEY_CURRENT_USER, sub);
            r_del2 = sdk(HKEY_CURRENT_USER, sub);
            SetEnvironmentVariableW(L"S127_REG_V", NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("set=%ld/%ld sz=%ld/%lu/%lu gv=%ld/%d srgv=%ld/%lu/%d del=%ld/%ld",
            (long)r_set, (long)r_setc, (long)r_sz, (unsigned long)ty1, (unsigned long)cb1,
            (long)r_exp, exp_ok, (long)r_noexp, (unsigned long)ty2, noexp_ok, (long)r_del, (long)r_del2);
    }

    /* S127-WO-24: ShellExecuteExW missing/bad cbSize + SHGetDiskFreeSpaceExW + PathYetAnotherMakeUniqueName */
    if (CASE("S127-WO-24.shell_exec_err_diskfree_unique")) {
        typedef BOOL (WINAPI *fn_see)(SHELLEXECUTEINFOW *);
        typedef BOOL (WINAPI *fn_df)(LPCWSTR, ULARGE_INTEGER *, ULARGE_INTEGER *, ULARGE_INTEGER *);
        typedef BOOL (WINAPI *fn_uniq)(LPWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
        fn_see see = hshl ? (fn_see)GET(hshl, "ShellExecuteExW") : NULL;
        fn_df  df  = hshl ? (fn_df)GET(hshl, "SHGetDiskFreeSpaceExW") : NULL;
        fn_uniq uniq = hshl ? (fn_uniq)GET(hshl, "PathYetAnotherMakeUniqueName") : NULL;
        int o_badcb = -1, o_miss = -1, o_dfok = -1, o_dfbad = -1, o_u1 = -1, o_u2 = -1, u2_diff = 0;
        DWORD e_badcb = S127_SENTINEL, e_miss = S127_SENTINEL, e_dfbad = S127_SENTINEL;
        ULONG_PTR hi_miss = 0;
        char s1[16], s2[16], s3[16];
        if (see) {
            SHELLEXECUTEINFOW sei;
            memset(&sei, 0, sizeof sei);
            sei.cbSize = 8;
            SetLastError(S127_SENTINEL);
            o_badcb = see(&sei) ? 1 : 0;
            e_badcb = GetLastError();

            memset(&sei, 0, sizeof sei);
            sei.cbSize = sizeof sei;
            sei.fMask = SEE_MASK_FLAG_NO_UI;
            sei.lpFile = L"C:\\s127_no_such_dir\\missing_app.exe";
            SetLastError(S127_SENTINEL);
            o_miss = see(&sei) ? 1 : 0;
            e_miss = GetLastError();
            hi_miss = (ULONG_PTR)sei.hInstApp;
        }
        if (df) {
            ULARGE_INTEGER a, b, c;
            o_dfok = df(L"C:\\", &a, &b, &c) ? 1 : 0;
            SetLastError(S127_SENTINEL);
            o_dfbad = df(L"Q:\\s127_no_drive\\", &a, &b, &c) ? 1 : 0;
            e_dfbad = GetLastError();
        }
        if (uniq) {
            WCHAR base[MAX_PATH], u1[MAX_PATH], u2[MAX_PATH];
            path_in(base, L"uniq.txt");
            o_u1 = uniq(u1, base, NULL, NULL) ? 1 : 0;
            write_all_file(base, "a", 1);
            o_u2 = uniq(u2, base, NULL, NULL) ? 1 : 0;
            u2_diff = (o_u1 && o_u2 && wcscmp(u1, u2) != 0);
        }
        g_ret = 1; g_err = 0;
        ROW("see:cb=%d/%s miss=%d/%s/%lu df=%d,%d/%s uniq=%d/%d/%d",
            o_badcb, fmt_err(e_badcb, s1), o_miss, fmt_err(e_miss, s2), (unsigned long)hi_miss,
            o_dfok, o_dfbad, fmt_err(e_dfbad, s3), o_u1, o_u2, u2_diff);
    }
}

/* ============================================================================
 * GROUP 4: BCrypt / NCrypt / Crypt32 / DPAPI / CertStore / Schannel (S127-WO-25..33)
 * ============================================================================ */

static void grp_wo_crypto_sec(int arg)
{
    HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
    HMODULE hnc = LoadLibraryW(L"ncrypt.dll");
    HMODULE hcr = LoadLibraryW(L"crypt32.dll");
    HMODULE hsc = LoadLibraryW(L"secur32.dll");
    (void)arg;

    /* S127-WO-25: BCryptOpenAlgorithmProvider bad alg/flags + BCryptGetProperty NULL/0/short/unknown + SetProperty RO */
    if (CASE("S127-WO-25.bcrypt_alg_prop_matrix")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_getp)(void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
        typedef NTS (WINAPI *fn_setp)(void *, LPCWSTR, BYTE *, ULONG, ULONG);
        fn_open  bopen  = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close bclose = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_getp  bgetp  = hbc ? (fn_getp)GET(hbc, "BCryptGetProperty") : NULL;
        fn_setp  bsetp  = hbc ? (fn_setp)GET(hbc, "BCryptSetProperty") : NULL;
        NTS s_unk = -1, s_hmac_aes = -1, s_badf = -1, s_ok = -1;
        NTS s_qn = -1, s_q0 = -1, s_q2 = -1, s_qunk = -1, s_ro = -1;
        ULONG r_qn = 0, r_q0 = 0, r_q2 = 0, hlen = 0;
        if (bopen && bclose && bgetp && bsetp) {
            void *h = NULL;
            BYTE tmp[8];
            s_unk = bopen(&h, L"NO_SUCH_ALG_S127", NULL, 0);
            s_hmac_aes = bopen(&h, L"AES", NULL, 0x00000008u /* BCRYPT_ALG_HANDLE_HMAC_FLAG */);
            if (s_hmac_aes == 0 && h) { bclose(h, 0); h = NULL; }
            s_badf = bopen(&h, L"SHA256", NULL, 0x00008000u);
            if (s_badf == 0 && h) { bclose(h, 0); h = NULL; }

            s_ok = bopen(&h, L"SHA256", NULL, 0);
            if (s_ok == 0 && h) {
                s_qn = bgetp(h, L"HashDigestLength", NULL, 0, &r_qn, 0);
                s_q0 = bgetp(h, L"HashDigestLength", tmp, 0, &r_q0, 0);
                s_q2 = bgetp(h, L"HashDigestLength", tmp, 2, &r_q2, 0);
                bgetp(h, L"HashDigestLength", (BYTE *)&hlen, sizeof hlen, &r_qn, 0);
                s_qunk = bgetp(h, L"NoSuchProp_S127", tmp, sizeof tmp, &r_qn, 0);
                s_ro = bsetp(h, L"HashDigestLength", (BYTE *)&hlen, sizeof hlen, 0);
                bclose(h, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("unk=%08lX ha=%08lX bf=%08lX q=%08lX/%lu,%08lX/%lu,%08lX/%lu hl=%lu qu=%08lX ro=%08lX",
            (unsigned long)s_unk, (unsigned long)s_hmac_aes, (unsigned long)s_badf,
            (unsigned long)s_qn, (unsigned long)r_qn, (unsigned long)s_q0, (unsigned long)r_q0,
            (unsigned long)s_q2, (unsigned long)r_q2, (unsigned long)hlen,
            (unsigned long)s_qunk, (unsigned long)s_ro);
    }

    /* S127-WO-26: BCryptCreateHash NULL obj, 0-byte input, bad FinishHash len, reusable vs non-reusable */
    if (CASE("S127-WO-26.bcrypt_hash_reuse_and_zero")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_ch)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_hd)(void *, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fh)(void *, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dh)(void *);
        fn_open  bopen  = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close bclose = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_ch    bch    = hbc ? (fn_ch)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hd    bhd    = hbc ? (fn_hd)GET(hbc, "BCryptHashData") : NULL;
        fn_fh    bfh    = hbc ? (fn_fh)GET(hbc, "BCryptFinishHash") : NULL;
        fn_dh    bdh    = hbc ? (fn_dh)GET(hbc, "BCryptDestroyHash") : NULL;
        NTS s_ch1 = -1, s_hd0 = -1, s_hdn = -1, s_fhbad = -1, s_fh1 = -1, s_reuse_no = -1;
        NTS s_ch2 = -1, s_fh2a = -1, s_fh2b = -1;
        int d1_ok = 0, d2_same = 0;
        if (bopen && bclose && bch && bhd && bfh && bdh) {
            void *ha = NULL, *hh = NULL;
            BYTE d1[32], d2a[32], d2b[32], dummy = 0;
            /* SHA256("") starts with E3 B0 C4 42 */
            if (bopen(&ha, L"SHA256", NULL, 0) == 0 && ha) {
                s_ch1 = bch(ha, &hh, NULL, 0, NULL, 0, 0);
                if (s_ch1 == 0 && hh) {
                    s_hd0 = bhd(hh, &dummy, 0, 0);
                    s_hdn = bhd(hh, NULL, 0, 0);
                    s_fhbad = bfh(hh, d1, 16, 0);
                    s_fh1 = bfh(hh, d1, 32, 0);
                    d1_ok = (s_fh1 == 0 && d1[0] == 0xE3 && d1[1] == 0xB0 && d1[2] == 0xC4 && d1[3] == 0x42);
                    s_reuse_no = bhd(hh, &dummy, 1, 0);
                    bdh(hh); hh = NULL;
                }
                s_ch2 = bch(ha, &hh, NULL, 0, NULL, 0, 0x00000020u /* BCRYPT_HASH_REUSABLE_FLAG */);
                if (s_ch2 == 0 && hh) {
                    BYTE msg[3] = { 'a', 'b', 'c' };
                    bhd(hh, msg, 3, 0);
                    s_fh2a = bfh(hh, d2a, 32, 0);
                    bhd(hh, msg, 3, 0);
                    s_fh2b = bfh(hh, d2b, 32, 0);
                    d2_same = (s_fh2a == 0 && s_fh2b == 0 && memcmp(d2a, d2b, 32) == 0);
                    bdh(hh);
                }
                bclose(ha, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("ch=%08lX hd0=%08lX/%08lX fhb=%08lX fh=%08lX/%d nr=%08lX re=%08lX/%08lX/%08lX/%d",
            (unsigned long)s_ch1, (unsigned long)s_hd0, (unsigned long)s_hdn,
            (unsigned long)s_fhbad, (unsigned long)s_fh1, d1_ok, (unsigned long)s_reuse_no,
            (unsigned long)s_ch2, (unsigned long)s_fh2a, (unsigned long)s_fh2b, d2_same);
    }

    /* S127-WO-27: BCrypt ECDSA_P256 keygen, sign, verify, tamper, Export/Import public key */
    if (CASE("S127-WO-27.bcrypt_ecdsa_sign_export")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_gkp)(void *, void **, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fkp)(void *, ULONG);
        typedef NTS (WINAPI *fn_dk)(void *);
        typedef NTS (WINAPI *fn_sign)(void *, void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
        typedef NTS (WINAPI *fn_ver)(void *, void *, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_exp)(void *, void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
        typedef NTS (WINAPI *fn_imp)(void *, void *, LPCWSTR, void **, BYTE *, ULONG, ULONG);
        fn_open  bopen = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close bclos = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_gkp   bgkp  = hbc ? (fn_gkp)GET(hbc, "BCryptGenerateKeyPair") : NULL;
        fn_fkp   bfkp  = hbc ? (fn_fkp)GET(hbc, "BCryptFinalizeKeyPair") : NULL;
        fn_dk    bdk   = hbc ? (fn_dk)GET(hbc, "BCryptDestroyKey") : NULL;
        fn_sign  bsign = hbc ? (fn_sign)GET(hbc, "BCryptSignHash") : NULL;
        fn_ver   bver  = hbc ? (fn_ver)GET(hbc, "BCryptVerifySignature") : NULL;
        fn_exp   bexp  = hbc ? (fn_exp)GET(hbc, "BCryptExportKey") : NULL;
        fn_imp   bimp  = hbc ? (fn_imp)GET(hbc, "BCryptImportKeyPair") : NULL;
        NTS s_gen = -1, s_fin = -1, s_sg = -1, s_v1 = -1, s_vbad = -1, s_eq = -1, s_ex = -1, s_im = -1, s_v2 = -1;
        ULONG sglen = 0, publen = 0;
        if (bopen && bclos && bgkp && bfkp && bdk && bsign && bver && bexp && bimp) {
            void *ha = NULL, *hk = NULL, *hpub = NULL;
            BYTE hash[32], sig[128], pub[128];
            memset(hash, 0x5A, sizeof hash);
            if (bopen(&ha, L"ECDSA_P256", NULL, 0) == 0 && ha) {
                s_gen = bgkp(ha, &hk, 256, 0);
                if (s_gen == 0 && hk) {
                    s_fin = bfkp(hk, 0);
                    s_sg = bsign(hk, NULL, hash, 32, sig, sizeof sig, &sglen, 0);
                    s_v1 = bver(hk, NULL, hash, 32, sig, sglen, 0);
                    hash[0] ^= 1;
                    s_vbad = bver(hk, NULL, hash, 32, sig, sglen, 0);
                    hash[0] ^= 1;
                    s_eq = bexp(hk, NULL, L"ECCPUBLICBLOB", NULL, 0, &publen, 0);
                    if (s_eq == 0 && publen <= sizeof pub) {
                        s_ex = bexp(hk, NULL, L"ECCPUBLICBLOB", pub, publen, &publen, 0);
                        s_im = bimp(ha, NULL, L"ECCPUBLICBLOB", &hpub, pub, publen, 0);
                        if (s_im == 0 && hpub) {
                            s_v2 = bver(hpub, NULL, hash, 32, sig, sglen, 0);
                            bdk(hpub);
                        }
                    }
                    bdk(hk);
                }
                bclos(ha, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("g=%08lX f=%08lX sg=%08lX/%lu v=%08lX/%08lX exp=%08lX/%lu/%08lX imp=%08lX/%08lX",
            (unsigned long)s_gen, (unsigned long)s_fin, (unsigned long)s_sg, (unsigned long)sglen,
            (unsigned long)s_v1, (unsigned long)s_vbad, (unsigned long)s_eq, (unsigned long)publen,
            (unsigned long)s_ex, (unsigned long)s_im, (unsigned long)s_v2);
    }

    /* S127-WO-28: BCryptDeriveKeyCapi deterministic vector + bad length */
    if (CASE("S127-WO-28.bcrypt_derive_key_capi")) {
        typedef NTS (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(void *, ULONG);
        typedef NTS (WINAPI *fn_ch)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_hd)(void *, BYTE *, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dh)(void *);
        typedef NTS (WINAPI *fn_dkc)(void *, void *, BYTE *, ULONG, ULONG);
        fn_open  bopen = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close bclos = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_ch    bch   = hbc ? (fn_ch)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hd    bhd   = hbc ? (fn_hd)GET(hbc, "BCryptHashData") : NULL;
        fn_dh    bdh   = hbc ? (fn_dh)GET(hbc, "BCryptDestroyHash") : NULL;
        fn_dkc   bdkc  = hbc ? (fn_dkc)GET(hbc, "BCryptDeriveKeyCapi") : NULL;
        NTS s_ok = -1, s_0 = -1, s_big = -1;
        BYTE k1[16];
        memset(k1, 0, sizeof k1);
        if (bopen && bclos && bch && bhd && bdh && bdkc) {
            void *ha = NULL, *hh = NULL;
            BYTE pw[4] = { 'p', 'a', 's', 's' };
            BYTE big[128];
            if (bopen(&ha, L"SHA256", NULL, 0) == 0 && ha) {
                if (bch(ha, &hh, NULL, 0, NULL, 0, 0) == 0 && hh) {
                    bhd(hh, pw, 4, 0);
                    s_ok = bdkc(hh, NULL, k1, 16, 0);
                    bdh(hh); hh = NULL;
                }
                if (bch(ha, &hh, NULL, 0, NULL, 0, 0) == 0 && hh) {
                    bhd(hh, pw, 4, 0);
                    s_0 = bdkc(hh, NULL, k1, 0, 0);
                    bdh(hh); hh = NULL;
                }
                if (bch(ha, &hh, NULL, 0, NULL, 0, 0) == 0 && hh) {
                    bhd(hh, pw, 4, 0);
                    s_big = bdkc(hh, NULL, big, 128, 0);
                    bdh(hh);
                }
                bclos(ha, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%08lX/%02X%02X%02X%02X z0=%08lX big=%08lX",
            (unsigned long)s_ok, k1[0], k1[1], k1[2], k1[3], (unsigned long)s_0, (unsigned long)s_big);
    }

    /* S127-WO-29: DPAPI CryptProtectData/UnprotectData 0-byte blob, NULL descr, wrong entropy, corrupt blob */
    if (CASE("S127-WO-29.dpapi_zero_descr_entropy_corrupt")) {
        typedef struct { DWORD cbData; BYTE *pbData; } S127_BLOB;
        typedef BOOL (WINAPI *fn_pd)(S127_BLOB *, LPCWSTR, S127_BLOB *, void *, void *, DWORD, S127_BLOB *);
        typedef BOOL (WINAPI *fn_ud)(S127_BLOB *, LPWSTR *, S127_BLOB *, void *, void *, DWORD, S127_BLOB *);
        fn_pd pd = hcr ? (fn_pd)GET(hcr, "CryptProtectData") : NULL;
        fn_ud ud = hcr ? (fn_ud)GET(hcr, "CryptUnprotectData") : NULL;
        int o_z1 = -1, o_uz1 = -1, uz1_cb = -1, o_zn = -1, o_we = -1, o_cor = -1, o_nullout = -1;
        DWORD e_zn = S127_SENTINEL, e_we = S127_SENTINEL, e_cor = S127_SENTINEL, e_no = S127_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16];
        if (pd && ud) {
            BYTE b0 = 0, msg[4] = { 'A', 'B', 'C', 'D' }, ent1[3] = { 1, 2, 3 }, ent2[3] = { 9, 9, 9 };
            S127_BLOB in, out, plain, e1, e2;
            LPWSTR descr = (LPWSTR)(ULONG_PTR)0x1;

            /* 0-byte with non-NULL pbData */
            in.cbData = 0; in.pbData = &b0;
            memset(&out, 0, sizeof out);
            o_z1 = pd(&in, NULL, NULL, NULL, NULL, 1 /* CRYPTPROTECT_UI_FORBIDDEN */, &out) ? 1 : 0;
            if (o_z1) {
                memset(&plain, 0, sizeof plain);
                o_uz1 = ud(&out, &descr, NULL, NULL, NULL, 1, &plain) ? 1 : 0;
                uz1_cb = (int)plain.cbData;
                if (plain.pbData) LocalFree(plain.pbData);
                if (descr && descr != (LPWSTR)(ULONG_PTR)0x1) LocalFree(descr);
                if (out.pbData) LocalFree(out.pbData);
            }
            /* 0-byte with NULL pbData */
            in.cbData = 0; in.pbData = NULL;
            memset(&out, 0, sizeof out);
            SetLastError(S127_SENTINEL);
            o_zn = pd(&in, NULL, NULL, NULL, NULL, 1, &out) ? 1 : 0;
            e_zn = GetLastError();
            if (out.pbData) LocalFree(out.pbData);

            /* Protect with entropy, unprotect with wrong entropy + corrupted blob */
            in.cbData = 4; in.pbData = msg;
            e1.cbData = 3; e1.pbData = ent1;
            e2.cbData = 3; e2.pbData = ent2;
            memset(&out, 0, sizeof out);
            if (pd(&in, L"S127D", &e1, NULL, NULL, 1, &out)) {
                memset(&plain, 0, sizeof plain);
                SetLastError(S127_SENTINEL);
                o_we = ud(&out, NULL, &e2, NULL, NULL, 1, &plain) ? 1 : 0;
                e_we = GetLastError();
                if (plain.pbData) LocalFree(plain.pbData);

                if (out.cbData > 8) out.pbData[out.cbData - 1] ^= 0xFF;
                memset(&plain, 0, sizeof plain);
                SetLastError(S127_SENTINEL);
                o_cor = ud(&out, NULL, &e1, NULL, NULL, 1, &plain) ? 1 : 0;
                e_cor = GetLastError();
                if (plain.pbData) LocalFree(plain.pbData);

                SetLastError(S127_SENTINEL);
                o_nullout = ud(&out, NULL, NULL, NULL, NULL, 1, NULL) ? 1 : 0;
                e_no = GetLastError();
                LocalFree(out.pbData);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("z1=%d/%d/%d zn=%d/%s we=%d/%s cor=%d/%s no=%d/%s",
            o_z1, o_uz1, uz1_cb, o_zn, fmt_err(e_zn, s1), o_we, fmt_err(e_we, s2),
            o_cor, fmt_err(e_cor, s3), o_nullout, fmt_err(e_no, s4));
    }

    /* S127-WO-30: CertOpenSystemStoreW empty/custom + CertNameToStrW NULL/1/5 + CertGetCertificateContextProperty */
    if (CASE("S127-WO-30.crypt32_certstore_nametostr_prop")) {
        typedef void *(WINAPI *fn_oss)(ULONG_PTR, LPCWSTR);
        typedef BOOL (WINAPI *fn_cls)(void *, DWORD);
        typedef void *(WINAPI *fn_os)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL (WINAPI *fn_add)(void *, DWORD, const BYTE *, DWORD, DWORD, const void **);
        typedef DWORD (WINAPI *fn_nts)(DWORD, void *, DWORD, LPWSTR, DWORD);
        typedef BOOL (WINAPI *fn_gcp)(const void *, DWORD, void *, DWORD *);
        typedef BOOL (WINAPI *fn_fcc)(const void *);
        fn_oss oss = hcr ? (fn_oss)GET(hcr, "CertOpenSystemStoreW") : NULL;
        fn_cls cls = hcr ? (fn_cls)GET(hcr, "CertCloseStore") : NULL;
        fn_os  os  = hcr ? (fn_os)GET(hcr, "CertOpenStore") : NULL;
        fn_add add = hcr ? (fn_add)GET(hcr, "CertAddEncodedCertificateToStore") : NULL;
        fn_nts nts = hcr ? (fn_nts)GET(hcr, "CertNameToStrW") : NULL;
        fn_gcp gcp = hcr ? (fn_gcp)GET(hcr, "CertGetCertificateContextProperty") : NULL;
        fn_fcc fcc = hcr ? (fn_fcc)GET(hcr, "CertFreeCertificateContext") : NULL;
        int s_emp = -1, s_root = -1;
        DWORD e_emp = S127_SENTINEL;
        DWORD q_len = 0, r1 = 0, r5 = 0, rfull = 0, sha_cb = 0;
        int gcp_q = -1, gcp_ok = -1;
        char b5[16] = "", bf[32] = "", s1[16];
        if (oss && cls) {
            void *h;
            SetLastError(S127_SENTINEL);
            h = oss(0, L"");
            e_emp = GetLastError();
            s_emp = (h != NULL);
            if (h) cls(h, 0);

            h = oss(0, L"ROOT");
            s_root = (h != NULL);
            if (h) cls(h, 0);
        }
        if (os && cls && add && nts && gcp && fcc) {
            void *hm = os((const char *)(ULONG_PTR)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            if (hm) {
                const void *pcc = NULL;
                if (add(hm, 1 /* X509_ASN_ENCODING */, g_s127_der_cert, sizeof g_s127_der_cert, 4 /* CERT_STORE_ADD_ALWAYS */, &pcc) && pcc) {
                    /* CERT_CONTEXT: dwCertEncodingType, pbCertEncoded, cbCertEncoded, pCertInfo, hCertStore */
                    /* CERT_INFO: dwVersion, SerialNumber(blob), SignatureAlgorithm(algid), Issuer(blob) ... */
                    /* Use CertGetCertificateContextProperty(CERT_SHA1_HASH_PROP_ID=3) & CertStrToNameW roundtrip */
                    typedef BOOL (WINAPI *fn_stn)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
                    fn_stn stn = (fn_stn)GET(hcr, "CertStrToNameW");
                    BYTE sha[20];
                    sha_cb = 0;
                    gcp_q = gcp(pcc, 3 /* CERT_SHA1_HASH_PROP_ID */, NULL, &sha_cb) ? 1 : 0;
                    if (sha_cb == 20) gcp_ok = gcp(pcc, 3, sha, &sha_cb) ? 1 : 0;
                    if (stn) {
                        BYTE nb[128];
                        DWORD nblen = sizeof nb;
                        struct { DWORD cb; BYTE *pb; } blob;
                        if (stn(1, L"CN=S127Cert, O=Org", 3 /* CERT_X500_NAME_STR */, NULL, nb, &nblen, NULL)) {
                            WCHAR w5[8], wf[64];
                            blob.cb = nblen; blob.pb = nb;
                            q_len = nts(1, &blob, 3, NULL, 0);
                            w5[0] = L'Q';
                            r1 = nts(1, &blob, 3, w5, 1);
                            r5 = nts(1, &blob, 3, w5, 5);
                            w_to_ascii(w5, b5, sizeof b5);
                            rfull = nts(1, &blob, 3, wf, 64);
                            w_to_ascii(wf, bf, sizeof bf);
                        }
                    }
                    fcc(pcc);
                }
                cls(hm, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("oss:emp=%d/%s root=%d nts:q=%lu r1=%lu r5=%lu/%s rf=%lu/%s sha=%d/%lu/%d",
            s_emp, fmt_err(e_emp, s1), s_root,
            (unsigned long)q_len, (unsigned long)r1, (unsigned long)r5, b5,
            (unsigned long)rfull, bf, gcp_q, (unsigned long)sha_cb, gcp_ok);
    }

    /* S127-WO-31: CryptEncodeObjectEx / CryptDecodeObjectEx (X509_INTEGER/invalid DER) & CryptMsgOpenToEncode(CMSG_DATA) */
    if (CASE("S127-WO-31.crypt32_asn1_and_cmsg_data")) {
        typedef BOOL (WINAPI *fn_enc)(DWORD, const char *, const void *, DWORD, void *, void *, DWORD *);
        typedef BOOL (WINAPI *fn_dec)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
        typedef void *(WINAPI *fn_moe)(DWORD, DWORD, DWORD, const void *, char *, void *);
        typedef void *(WINAPI *fn_mod)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
        typedef BOOL (WINAPI *fn_mu)(void *, const BYTE *, DWORD, BOOL);
        typedef BOOL (WINAPI *fn_mgp)(void *, DWORD, DWORD, void *, DWORD *);
        typedef BOOL (WINAPI *fn_mc)(void *);
        fn_enc enc = hcr ? (fn_enc)GET(hcr, "CryptEncodeObjectEx") : NULL;
        fn_dec dec = hcr ? (fn_dec)GET(hcr, "CryptDecodeObjectEx") : NULL;
        fn_moe moe = hcr ? (fn_moe)GET(hcr, "CryptMsgOpenToEncode") : NULL;
        fn_mod mod = hcr ? (fn_mod)GET(hcr, "CryptMsgOpenToDecode") : NULL;
        fn_mu  mu  = hcr ? (fn_mu)GET(hcr, "CryptMsgUpdate") : NULL;
        fn_mgp mgp = hcr ? (fn_mgp)GET(hcr, "CryptMsgGetParam") : NULL;
        fn_mc  mc  = hcr ? (fn_mc)GET(hcr, "CryptMsgClose") : NULL;
        int e_ok = -1, d_short = -1, d_ok = -1, d_val = 0, d_bad = -1, cm_ok = 0;
        DWORD e_short = S127_SENTINEL, e_bad = S127_SENTINEL;
        char s1[16], s2[16];
        if (enc && dec) {
            int v = 0x123456;
            BYTE der[32], bad[2] = { 0x02, 0x10 };
            DWORD dlen = sizeof der, outlen = 2;
            e_ok = enc(1, (const char *)(ULONG_PTR)27 /* X509_INTEGER */, &v, 0, NULL, der, &dlen) ? 1 : 0;
            if (e_ok) {
                SetLastError(S127_SENTINEL);
                d_short = dec(1, (const char *)(ULONG_PTR)27, der, dlen, 0, NULL, &d_val, &outlen) ? 1 : 0;
                e_short = GetLastError();
                outlen = sizeof d_val;
                d_ok = dec(1, (const char *)(ULONG_PTR)27, der, dlen, 0, NULL, &d_val, &outlen) ? 1 : 0;
            }
            outlen = sizeof d_val;
            SetLastError(S127_SENTINEL);
            d_bad = dec(1, (const char *)(ULONG_PTR)27, bad, 2, 0, NULL, &d_val, &outlen) ? 1 : 0;
            e_bad = GetLastError();
        }
        if (moe && mod && mu && mgp && mc) {
            void *hm = moe(0x00010001u /* X509_ASN | PKCS_7_ASN */, 0, 1 /* CMSG_DATA */, NULL, NULL, NULL);
            if (hm) {
                BYTE in[5] = { 'h', 'e', 'l', 'l', 'o' }, encb[128], decb[32];
                DWORD elen = sizeof encb, dlen = sizeof decb;
                if (mu(hm, in, 5, TRUE) && mgp(hm, 29 /* CMSG_CONTENT_PARAM */, 0, encb, &elen)) {
                    void *hd = mod(0x00010001u, 0, 0, 0, NULL, NULL);
                    if (hd) {
                        if (mu(hd, encb, elen, TRUE) && mgp(hd, 29, 0, decb, &dlen) && dlen == 5 && memcmp(decb, in, 5) == 0)
                            cm_ok = 1;
                        mc(hd);
                    }
                }
                mc(hm);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("enc=%d sh=%d/%s dec=%d/%X bad=%d/%s cmsg=%d",
            e_ok, d_short, fmt_err(e_short, s1), d_ok, (unsigned)d_val, d_bad, fmt_err(e_bad, s2), cm_ok);
    }

    /* S127-WO-32: NCryptOpenStorageProvider unknown/valid + NCryptGetProperty NULL/short + ephemeral key sign */
    if (CASE("S127-WO-32.ncrypt_provider_prop_ephemeral")) {
        typedef LONG (WINAPI *fn_osp)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *fn_fo)(ULONG_PTR);
        typedef LONG (WINAPI *fn_gp)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD *, DWORD);
        typedef LONG (WINAPI *fn_cpk)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
        typedef LONG (WINAPI *fn_fk)(ULONG_PTR, DWORD);
        fn_osp osp = hnc ? (fn_osp)GET(hnc, "NCryptOpenStorageProvider") : NULL;
        fn_fo  fo  = hnc ? (fn_fo)GET(hnc, "NCryptFreeObject") : NULL;
        fn_gp  gp  = hnc ? (fn_gp)GET(hnc, "NCryptGetProperty") : NULL;
        fn_cpk cpk = hnc ? (fn_cpk)GET(hnc, "NCryptCreatePersistedKey") : NULL;
        fn_fk  fk  = hnc ? (fn_fk)GET(hnc, "NCryptFinalizeKey") : NULL;
        LONG s_unk = -1, s_ok = -1, s_qn = -1, s_q2 = -1, s_k = -1, s_fk = -1;
        DWORD cb1 = 0, cb2 = 0;
        if (osp && fo && gp && cpk && fk) {
            ULONG_PTR hp = 0, hk = 0;
            BYTE tmp[4];
            s_unk = osp(&hp, L"NoSuchKSP_S127", 0);
            s_ok = osp(&hp, L"Microsoft Software Key Storage Provider", 0);
            if (s_ok == 0 && hp) {
                s_qn = gp(hp, L"Name", NULL, 0, &cb1, 0);
                s_q2 = gp(hp, L"Name", tmp, 2, &cb2, 0);
                s_k = cpk(hp, &hk, L"ECDSA_P256", NULL /* ephemeral */, 0, 0);
                if (s_k == 0 && hk) {
                    s_fk = fk(hk, 0);
                    fo(hk);
                }
                fo(hp);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("unk=%08lX ok=%08lX qn=%08lX/%d q2=%08lX k=%08lX fk=%08lX",
            (unsigned long)s_unk, (unsigned long)s_ok, (unsigned long)s_qn, cb1 > 4,
            (unsigned long)s_q2, (unsigned long)s_k, (unsigned long)s_fk);
    }

    /* S127-WO-33: Schannel / Secur32 AcquireCredentialsHandleW valid/bad-ver/bad-use/unknown-pkg */
    if (CASE("S127-WO-33.schannel_acquire_creds_edges")) {
        typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } S127_SH;
        typedef struct {
            DWORD dwVersion; DWORD cCreds; void *paCred; void *hRootStore;
            DWORD cMappers; void *aphMappers; DWORD cSupportedAlgs; DWORD *palgSupportedAlgs;
            DWORD grbitEnabledProtocols; DWORD dwMinimumCipherStrength; DWORD dwMaximumCipherStrength;
            DWORD dwSessionLifespan; DWORD dwFlags; DWORD dwCredFormat;
        } S127_SCH_CRED;
        typedef LONG (WINAPI *fn_ach)(LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, S127_SH *, LARGE_INTEGER *);
        typedef LONG (WINAPI *fn_fch)(S127_SH *);
        typedef LONG (WINAPI *fn_qca)(S127_SH *, ULONG, void *);
        fn_ach ach = hsc ? (fn_ach)GET(hsc, "AcquireCredentialsHandleW") : NULL;
        fn_fch fch = hsc ? (fn_fch)GET(hsc, "FreeCredentialsHandle") : NULL;
        fn_qca qca = hsc ? (fn_qca)GET(hsc, "QueryCredentialsAttributesW") : NULL;
        LONG s_unk = -1, s_u0 = -1, s_bv = -1, s_ok = -1, s_qbad = -1;
        if (ach && fch && qca) {
            S127_SH ch;
            LARGE_INTEGER exp;
            S127_SCH_CRED sc;
            WCHAR pkg_ok[] = L"Microsoft Unified Security Protocol Provider";
            WCHAR pkg_unk[] = L"NoSuchSecPkg_S127";
            BYTE qbuf[64];

            memset(&ch, 0, sizeof ch);
            s_unk = ach(NULL, pkg_unk, 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &ch, &exp);

            memset(&sc, 0, sizeof sc); sc.dwVersion = 4;
            s_u0 = ach(NULL, pkg_ok, 0, NULL, &sc, NULL, NULL, &ch, &exp);

            sc.dwVersion = 99;
            s_bv = ach(NULL, pkg_ok, 2, NULL, &sc, NULL, NULL, &ch, &exp);

            memset(&sc, 0, sizeof sc); sc.dwVersion = 4 /* SCHANNEL_CRED_VERSION */;
            s_ok = ach(NULL, pkg_ok, 2, NULL, &sc, NULL, NULL, &ch, &exp);
            if (s_ok == 0) {
                s_qbad = qca(&ch, 9999, qbuf);
                fch(&ch);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("unk=%08lX u0=%08lX bv=%08lX ok=%08lX qbad=%08lX",
            (unsigned long)s_unk, (unsigned long)s_u0, (unsigned long)s_bv,
            (unsigned long)s_ok, (unsigned long)s_qbad);
    }
}

/* ============================================================================
 * GROUP 5: WinMM / Audio / Time / Joystick / MCI / MSACM (S127-WO-34..38)
 * ============================================================================ */

static void grp_wo_winmm_msacm(int arg)
{
    HMODULE hacm = LoadLibraryW(L"msacm32.dll");
    (void)arg;

    /* S127-WO-34: timeBeginPeriod(0), mismatched timeEndPeriod, underflow, huge period */
    if (CASE("S127-WO-34.winmm_time_period_mismatch")) {
        MMRESULT r0, r1, rm, r_ok, r_uf, r_big;
        DWORD t1, t2;
        r0 = timeBeginPeriod(0);
        r_big = timeBeginPeriod(1000000u);
        r1 = timeBeginPeriod(1);
        rm = timeEndPeriod(2);
        r_ok = timeEndPeriod(1);
        r_uf = timeEndPeriod(1);
        t1 = timeGetTime();
        t2 = timeGetTime();
        g_ret = 1; g_err = 0;
        ROW("b0=%u big=%u b1=%u mis=%u e1=%u uf=%u mono=%d",
            (unsigned)r0, (unsigned)r_big, (unsigned)r1, (unsigned)rm,
            (unsigned)r_ok, (unsigned)r_uf, (t2 - t1) < 10000u);
    }

    /* S127-WO-35: waveOut/mixer/midiOut/aux caps & invalid device IDs & WAVE_FORMAT_QUERY */
    if (CASE("S127-WO-35.winmm_wave_mixer_midi_caps")) {
        WAVEOUTCAPSW wc;
        MIXERCAPSW mc;
        MIDIOUTCAPSW moc;
        MMRESULT w_bad, w_null, w_sh, m_bad, mi_bad, wf_bad1, wf_bad2;
        UINT nw = waveOutGetNumDevs(), nm = mixerGetNumDevs(), nmi = midiOutGetNumDevs(), naux = auxGetNumDevs();
        HWAVEOUT hwo = NULL;
        WAVEFORMATEX wfx;
        w_bad  = waveOutGetDevCapsW(999, &wc, sizeof wc);
        w_null = waveOutGetDevCapsW(0, NULL, sizeof wc);
        w_sh   = waveOutGetDevCapsW(WAVE_MAPPER, &wc, 4);
        m_bad  = mixerGetDevCapsW(999, &mc, sizeof mc);
        mi_bad = midiOutGetDevCapsW(999, &moc, sizeof moc);

        memset(&wfx, 0, sizeof wfx);
        wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 0; wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16; wfx.nBlockAlign = 0; wfx.nAvgBytesPerSec = 0;
        wf_bad1 = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, WAVE_FORMAT_QUERY);

        wfx.wFormatTag = 0x9999; wfx.nChannels = 2; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 176400;
        wf_bad2 = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, WAVE_FORMAT_QUERY);
        g_ret = 1; g_err = 0;
        ROW("n=%d/%d/%d/%d wbad=%u wnull=%u wsh=%u mbad=%u mibad=%u wfq=%u/%u",
            nw < 1000u, nm < 1000u, nmi < 1000u, naux < 1000u,
            (unsigned)w_bad, (unsigned)w_null, (unsigned)w_sh, (unsigned)m_bad, (unsigned)mi_bad,
            (unsigned)wf_bad1, (unsigned)wf_bad2);
    }

    /* S127-WO-36: PlaySoundW(NULL,NULL,0), missing wav, joyGetDevCapsW(99), joyGetPosEx bad size, mmioStringToFOURCCW */
    if (CASE("S127-WO-36.winmm_playsound_joy_fourccw")) {
        int ps0, psmiss, sps0;
        JOYCAPSW jc;
        JOYINFOEX ji;
        MMRESULT j_bad, j_sz;
        FOURCC f1, f2, f3;
        ps0 = PlaySoundW(NULL, NULL, 0) ? 1 : 0;
        psmiss = PlaySoundW(L"C:\\s127_no_such_sound.wav", NULL, SND_FILENAME | SND_NODEFAULT) ? 1 : 0;
        sps0 = sndPlaySoundW(NULL, 0) ? 1 : 0;
        j_bad = joyGetDevCapsW(99, &jc, sizeof jc);
        memset(&ji, 0, sizeof ji); ji.dwSize = 4;
        j_sz = joyGetPosEx(0, &ji);
        f1 = mmioStringToFOURCCW(L"ab", 0);
        f2 = mmioStringToFOURCCW(L"ab", MMIO_TOUPPER);
        f3 = mmioStringToFOURCCW(L"w", MMIO_TOUPPER);
        g_ret = 1; g_err = 0;
        ROW("ps=%d/%d sps=%d joy=%u/%u fcc=%08lX/%08lX/%08lX",
            ps0, psmiss, sps0, (unsigned)j_bad, (unsigned)j_sz,
            (unsigned long)f1, (unsigned long)f2, (unsigned long)f3);
    }

    /* S127-WO-37: mciSendStringW empty/bogus/close-all + mmioOpenW missing + mmioCreateChunk odd-pad */
    if (CASE("S127-WO-37.winmm_mci_and_mmio_chunk")) {
        MCIERROR e_emp, e_bog, e_cls;
        WCHAR rbuf[64];
        HMMIO hm_miss, hm_ram;
        MMIOINFO mi;
        int miss_ok = 0, pad_pos = -1;
        e_emp = mciSendStringW(L"", rbuf, 64, NULL);
        e_bog = mciSendStringW(L"bogus_cmd_s127", rbuf, 64, NULL);
        e_cls = mciSendStringW(L"close all", rbuf, 64, NULL);

        hm_miss = mmioOpenW(L"C:\\s127_no_such_dir\\a.wav", NULL, MMIO_EXIST);
        miss_ok = (hm_miss != NULL);

        memset(&mi, 0, sizeof mi);
        mi.fccIOProc = FOURCC_MEM;
        mi.cchBuffer = 256;
        hm_ram = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
        if (hm_ram) {
            MMCKINFO ck;
            memset(&ck, 0, sizeof ck);
            ck.ckid = mmioStringToFOURCCA("TEST", 0);
            if (mmioCreateChunk(hm_ram, &ck, 0) == MMSYSERR_NOERROR) {
                mmioWrite(hm_ram, "ABC", 3); /* odd 3 bytes -> Ascend pads to 4! */
                mmioAscend(hm_ram, &ck, 0);
                pad_pos = (int)mmioSeek(hm_ram, 0, SEEK_CUR);
            }
            mmioClose(hm_ram, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("mci=%lu/%lu/%lu miss=%d pad=%d",
            (unsigned long)e_emp, (unsigned long)e_bog, (unsigned long)e_cls, miss_ok, pad_pos);
    }

    /* S127-WO-38: MSACM acmGetVersion, acmMetrics, acmFormatSuggest, acmStreamOpen PCM->PCM */
    if (CASE("S127-WO-38.msacm_metrics_suggest_stream")) {
        typedef DWORD (WINAPI *fn_ver)(void);
        typedef MMRESULT (WINAPI *fn_met)(void *, UINT, void *);
        typedef MMRESULT (WINAPI *fn_sug)(void *, WAVEFORMATEX *, WAVEFORMATEX *, DWORD, DWORD);
        typedef MMRESULT (WINAPI *fn_so)(void **, void *, WAVEFORMATEX *, WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *fn_sc)(void *, DWORD);
        fn_ver ver = hacm ? (fn_ver)GET(hacm, "acmGetVersion") : NULL;
        fn_met met = hacm ? (fn_met)GET(hacm, "acmMetrics") : NULL;
        fn_sug sug = hacm ? (fn_sug)GET(hacm, "acmFormatSuggest") : NULL;
        fn_so  so  = hacm ? (fn_so)GET(hacm, "acmStreamOpen") : NULL;
        fn_sc  sc  = hacm ? (fn_sc)GET(hacm, "acmStreamClose") : NULL;
        int has_v = 0;
        DWORD max_fmt = 0;
        MMRESULT r_m = 999, r_sug_ok = 999, r_sug_bad = 999, r_so_q = 999, r_so = 999, r_sc = 999;
        if (ver) has_v = (ver() >= 0x05000000u);
        if (met) r_m = met(NULL, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &max_fmt);
        if (sug && so && sc) {
            WAVEFORMATEX src, dst;
            void *hs = NULL;
            memset(&src, 0, sizeof src);
            src.wFormatTag = WAVE_FORMAT_PCM; src.nChannels = 2; src.nSamplesPerSec = 44100;
            src.wBitsPerSample = 16; src.nBlockAlign = 4; src.nAvgBytesPerSec = 176400;
            memset(&dst, 0, sizeof dst);
            dst.wFormatTag = WAVE_FORMAT_PCM;
            r_sug_ok = sug(NULL, &src, &dst, sizeof dst, 0x00010000u /* ACM_FORMATSUGGESTF_WFORMATTAG */);

            dst.wFormatTag = 0x9999;
            r_sug_bad = sug(NULL, &src, &dst, sizeof dst, 0x00010000u);

            dst = src;
            dst.nSamplesPerSec = 22050; dst.nAvgBytesPerSec = 88200;
            r_so_q = so(NULL, NULL, &src, &dst, NULL, 0, 0, 1 /* ACM_STREAMOPENF_QUERY */);
            r_so = so(&hs, NULL, &src, &dst, NULL, 0, 0, 0);
            if (r_so == 0 && hs) r_sc = sc(hs, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("v=%d met=%u/%d sug=%u/%u so=%u/%u/%u",
            has_v, (unsigned)r_m, max_fmt >= sizeof(WAVEFORMATEX),
            (unsigned)r_sug_ok, (unsigned)r_sug_bad, (unsigned)r_so_q, (unsigned)r_so, (unsigned)r_sc);
    }
}

/* ============================================================================
 * GROUP 6: MSI / Version / SetupAPI Deep Edges (S127-WO-39..43)
 * ============================================================================ */

static void grp_wo_msi_ver_setup(int arg)
{
    HMODULE hmsi = LoadLibraryW(L"msi.dll");
    HMODULE hver = LoadLibraryW(L"version.dll");
    HMODULE hsup = LoadLibraryW(L"setupapi.dll");
    (void)arg;

    /* S127-WO-39: MsiOpenDatabaseW errors, create DB, table persistent, primary keys, summary info */
    if (CASE("S127-WO-39.msi_database_keys_summary")) {
        typedef UINT (WINAPI *fn_open)(LPCWSTR, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_close)(ULONG);
        typedef UINT (WINAPI *fn_ov)(ULONG, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_ve)(ULONG, ULONG);
        typedef int  (WINAPI *fn_pers)(ULONG, LPCWSTR);
        typedef UINT (WINAPI *fn_pk)(ULONG, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_rc)(ULONG);
        typedef UINT (WINAPI *fn_gsi)(ULONG, LPCWSTR, UINT, ULONG *);
        typedef UINT (WINAPI *fn_ssp)(ULONG, UINT, UINT, INT, FILETIME *, LPCWSTR);
        typedef UINT (WINAPI *fn_gsp)(ULONG, UINT, UINT *, INT *, FILETIME *, LPWSTR, DWORD *);
        typedef UINT (WINAPI *fn_sp)(ULONG);
        fn_open  m_open  = hmsi ? (fn_open)GET(hmsi, "MsiOpenDatabaseW") : NULL;
        fn_close m_close = hmsi ? (fn_close)GET(hmsi, "MsiCloseHandle") : NULL;
        fn_ov    m_ov    = hmsi ? (fn_ov)GET(hmsi, "MsiDatabaseOpenViewW") : NULL;
        fn_ve    m_ve    = hmsi ? (fn_ve)GET(hmsi, "MsiViewExecute") : NULL;
        fn_pers  m_pers  = hmsi ? (fn_pers)GET(hmsi, "MsiDatabaseIsTablePersistentW") : NULL;
        fn_pk    m_pk    = hmsi ? (fn_pk)GET(hmsi, "MsiDatabaseGetPrimaryKeysW") : NULL;
        fn_rc    m_rc    = hmsi ? (fn_rc)GET(hmsi, "MsiRecordGetFieldCount") : NULL;
        fn_gsi   m_gsi   = hmsi ? (fn_gsi)GET(hmsi, "MsiGetSummaryInformationW") : NULL;
        fn_ssp   m_ssp   = hmsi ? (fn_ssp)GET(hmsi, "MsiSummaryInfoSetPropertyW") : NULL;
        fn_gsp   m_gsp   = hmsi ? (fn_gsp)GET(hmsi, "MsiSummaryInfoGetPropertyW") : NULL;
        fn_sp    m_sp    = hmsi ? (fn_sp)GET(hmsi, "MsiSummaryInfoPersist") : NULL;
        UINT r_miss = 999, r_badm = 999, r_cr = 999, r_pk = 999, pk_cnt = 0;
        int p_miss = -9, p_real = -9;
        UINT r_gsi = 999, r_ssp = 999, r_gsp = 999, r_sp = 999, dt = 0;
        char title[32] = "";
        if (m_open && m_close && m_ov && m_ve && m_pers && m_pk && m_rc && m_gsi && m_ssp && m_gsp && m_sp) {
            ULONG hdb = 0, hv = 0, hrec = 0, hsi = 0;
            WCHAR dbp[MAX_PATH], wbuf[32];
            DWORD cch = 32;
            r_miss = m_open(L"C:\\s127_no_such_dir\\a.msi", (LPCWSTR)0 /* MSIDBOPEN_READONLY */, &hdb);
            r_badm = m_open(L"C:\\s127_no_such_dir\\a.msi", (LPCWSTR)99, &hdb);

            path_in(dbp, L"s127_test.msi");
            r_cr = m_open(dbp, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &hdb);
            if (r_cr == 0 && hdb) {
                p_miss = m_pers(hdb, L"NoSuchTable");
                if (m_ov(hdb, L"CREATE TABLE `T1` (`K1` CHAR(32) NOT NULL, `V1` INT PRIMARY KEY `K1`)", &hv) == 0) {
                    m_ve(hv, 0);
                    m_close(hv);
                }
                p_real = m_pers(hdb, L"T1");
                r_pk = m_pk(hdb, L"T1", &hrec);
                if (r_pk == 0 && hrec) {
                    pk_cnt = m_rc(hrec);
                    m_close(hrec);
                }
                r_gsi = m_gsi(hdb, NULL, 4, &hsi);
                if (r_gsi == 0 && hsi) {
                    r_ssp = m_ssp(hsi, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, L"S127Title");
                    r_sp = m_sp(hsi);
                    wbuf[0] = 0;
                    r_gsp = m_gsp(hsi, 2, &dt, NULL, NULL, wbuf, &cch);
                    w_to_ascii(wbuf, title, sizeof title);
                    m_close(hsi);
                }
                m_close(hdb);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("miss=%u badm=%u cr=%u pers=%d/%d pk=%u/%u si=%u/%u/%u/%u:%u/%s",
            r_miss, r_badm, r_cr, p_miss, p_real, r_pk, pk_cnt,
            r_gsi, r_ssp, r_sp, r_gsp, dt, title);
    }

    /* S127-WO-40: MsiRecordSetStringW/GetStringW field 0, exact/undersized pcch (ERROR_MORE_DATA!), MSI_NULL_INTEGER */
    if (CASE("S127-WO-40.msi_record_string_int_edges")) {
        typedef ULONG (WINAPI *fn_cr)(UINT);
        typedef UINT (WINAPI *fn_close)(ULONG);
        typedef UINT (WINAPI *fn_ss)(ULONG, UINT, LPCWSTR);
        typedef UINT (WINAPI *fn_gs)(ULONG, UINT, LPWSTR, DWORD *);
        typedef UINT (WINAPI *fn_si)(ULONG, UINT, int);
        typedef int  (WINAPI *fn_gi)(ULONG, UINT);
        typedef BOOL (WINAPI *fn_isn)(ULONG, UINT);
        typedef UINT (WINAPI *fn_ds)(ULONG, UINT);
        fn_cr    m_cr    = hmsi ? (fn_cr)GET(hmsi, "MsiCreateRecord") : NULL;
        fn_close m_close = hmsi ? (fn_close)GET(hmsi, "MsiCloseHandle") : NULL;
        fn_ss    m_ss    = hmsi ? (fn_ss)GET(hmsi, "MsiRecordSetStringW") : NULL;
        fn_gs    m_gs    = hmsi ? (fn_gs)GET(hmsi, "MsiRecordGetStringW") : NULL;
        fn_si    m_si    = hmsi ? (fn_si)GET(hmsi, "MsiRecordSetInteger") : NULL;
        fn_gi    m_gi    = hmsi ? (fn_gi)GET(hmsi, "MsiRecordGetInteger") : NULL;
        fn_isn   m_isn   = hmsi ? (fn_isn)GET(hmsi, "MsiRecordIsNull") : NULL;
        fn_ds    m_ds    = hmsi ? (fn_ds)GET(hmsi, "MsiRecordDataSize") : NULL;
        UINT r_s0 = 999, r_oob = 999, r_q0 = 999, r_ex = 999, r_ok = 999, dsz = 0;
        DWORD c_q0 = 0, c_ex = 5, c_ok = 6;
        int isn_nul = -1, gi_num = 0, gi_abc = 0;
        char out[16] = "";
        if (m_cr && m_close && m_ss && m_gs && m_si && m_gi && m_isn && m_ds) {
            ULONG hr = m_cr(3);
            if (hr) {
                WCHAR buf[16];
                r_s0 = m_ss(hr, 0, L"Hello");
                r_oob = m_ss(hr, 99, L"X");
                dsz = m_ds(hr, 0);

                c_q0 = 0;
                r_q0 = m_gs(hr, 0, L"", &c_q0);
                c_ex = 5; /* exact len without NUL -> ERROR_MORE_DATA (234), *pcch=5 */
                r_ex = m_gs(hr, 0, buf, &c_ex);
                c_ok = 6;
                r_ok = m_gs(hr, 0, buf, &c_ok);
                w_to_ascii(buf, out, sizeof out);

                m_si(hr, 1, (int)0x80000000u /* MSI_NULL_INTEGER */);
                isn_nul = m_isn(hr, 1) ? 1 : 0;

                m_ss(hr, 2, L"123");
                gi_num = m_gi(hr, 2);
                m_ss(hr, 3, L"abc");
                gi_abc = (m_gi(hr, 3) == (int)0x80000000u);
                m_close(hr);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("s0=%u oob=%u dsz=%u q0=%u/%lu ex=%u/%lu ok=%u/%lu/%s nul=%d gi=%d/%d",
            r_s0, r_oob, dsz, r_q0, (unsigned long)c_q0, r_ex, (unsigned long)c_ex,
            r_ok, (unsigned long)c_ok, out, isn_nul, gi_num, gi_abc);
    }

    /* S127-WO-41: MSI QueryProductState/GetProductInfo invalid/unknown GUID & MsiCreateRecord(0 / 65536) */
    if (CASE("S127-WO-41.msi_product_queries_and_rec0")) {
        typedef int  (WINAPI *fn_qps)(LPCWSTR);
        typedef UINT (WINAPI *fn_gpi)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        typedef ULONG (WINAPI *fn_cr)(UINT);
        typedef UINT (WINAPI *fn_close)(ULONG);
        typedef UINT (WINAPI *fn_fc)(ULONG);
        fn_qps   qps = hmsi ? (fn_qps)GET(hmsi, "MsiQueryProductStateW") : NULL;
        fn_gpi   gpi = hmsi ? (fn_gpi)GET(hmsi, "MsiGetProductInfoW") : NULL;
        fn_cr    cr  = hmsi ? (fn_cr)GET(hmsi, "MsiCreateRecord") : NULL;
        fn_close cls = hmsi ? (fn_close)GET(hmsi, "MsiCloseHandle") : NULL;
        fn_fc    fc  = hmsi ? (fn_fc)GET(hmsi, "MsiRecordGetFieldCount") : NULL;
        int st_bad = -99, st_unk = -99;
        UINT gpi_unk = 999, r0_ok = 0, r0_fc = 99, rbig_ok = 99;
        if (qps && gpi && cr && cls && fc) {
            WCHAR buf[32];
            DWORD cch = 32;
            st_bad = qps(L"not-a-guid");
            st_unk = qps(L"{11111111-2222-3333-4444-555555555555}");
            gpi_unk = gpi(L"{11111111-2222-3333-4444-555555555555}", L"InstalledProductName", buf, &cch);
            {
                ULONG h0 = cr(0);
                r0_ok = (h0 != 0);
                if (h0) { r0_fc = fc(h0); cls(h0); }
                ULONG hb = cr(65536);
                rbig_ok = (hb != 0);
                if (hb) cls(hb);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("qps=%d/%d gpi=%u rec0=%u/%u rec64k=%u", st_bad, st_unk, gpi_unk, r0_ok, r0_fc, rbig_ok);
    }

    /* S127-WO-42: Version VerLanguageNameW exact/short/unknown + GetFileVersionInfoSizeW missing + VerQueryValueW StringFileInfo */
    if (CASE("S127-WO-42.version_langname_and_stringinfo")) {
        typedef DWORD (WINAPI *fn_sz)(LPCWSTR, DWORD *);
        typedef BOOL (WINAPI *fn_get)(LPCWSTR, DWORD, DWORD, void *);
        typedef BOOL (WINAPI *fn_qv)(const void *, LPCWSTR, void **, UINT *);
        typedef DWORD (WINAPI *fn_ln)(DWORD, LPWSTR, DWORD);
        fn_sz  vsz  = hver ? (fn_sz)GET(hver, "GetFileVersionInfoSizeW") : NULL;
        fn_get vget = hver ? (fn_get)GET(hver, "GetFileVersionInfoW") : NULL;
        fn_qv  vqv  = hver ? (fn_qv)GET(hver, "VerQueryValueW") : NULL;
        fn_ln  vln  = hver ? (fn_ln)GET(hver, "VerLanguageNameW") : NULL;
        DWORD sz_miss = 99, e_miss = S127_SENTINEL, ln_en = 0, ln_sh = 0, ln_unk = 0;
        int q_root = -1, q_tr = -1, q_sfi = -1, q_miss = -1;
        char s1[16], lsh[16] = "";
        if (vsz && vget && vqv && vln) {
            DWORD dummy = 99, sz;
            WCHAR lbuf[64], sbuf[8];
            SetLastError(S127_SENTINEL);
            sz_miss = vsz(L"C:\\s127_no_such_dir\\nope.dll", &dummy);
            e_miss = GetLastError();

            ln_en = vln(0x0409, lbuf, 64);
            sbuf[0] = 0;
            ln_sh = vln(0x0409, sbuf, 5);
            w_to_ascii(sbuf, lsh, sizeof lsh);
            ln_unk = vln(0xFFFF, lbuf, 64);

            sz = vsz(L"kernel32.dll", &dummy);
            if (sz > 0) {
                void *mem = malloc(sz);
                if (mem && vget(L"kernel32.dll", 0, sz, mem)) {
                    void *p = NULL;
                    UINT len = 0;
                    q_root = vqv(mem, L"\\", &p, &len) ? 1 : 0;
                    q_tr   = vqv(mem, L"\\VarFileInfo\\Translation", &p, &len) ? 1 : 0;
                    if (q_tr && p && len >= 4) {
                        const WORD *tr = (const WORD *)p;
                        WCHAR sub[96];
                        _snwprintf(sub, 96, L"\\StringFileInfo\\%04x%04x\\FileDescription", tr[0], tr[1]);
                        sub[95] = 0;
                        q_sfi = vqv(mem, sub, &p, &len) ? 1 : 0;
                    }
                    q_miss = vqv(mem, L"\\StringFileInfo\\040904B0\\NoSuchKey_S127", &p, &len) ? 1 : 0;
                }
                free(mem);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("miss=%lu/%s ln=%d/%lu:%s/%d q=%d/%d/%d/%d",
            (unsigned long)sz_miss, fmt_err(e_miss, s1), ln_en > 5, (unsigned long)ln_sh, lsh, ln_unk > 0,
            q_root, q_tr, q_sfi, q_miss);
    }

    /* S127-WO-43: SetupAPI SetupDiDestroyDeviceInfoList(INVALID/NULL), empty enum, unknown class GUID */
    if (CASE("S127-WO-43.setupapi_devinfolist_and_class")) {
        typedef void *(WINAPI *fn_cr)(const GUID *, HWND);
        typedef BOOL (WINAPI *fn_ds)(void *);
        typedef BOOL (WINAPI *fn_enum)(void *, DWORD, void *);
        typedef BOOL (WINAPI *fn_cn)(const GUID *, LPWSTR, DWORD, DWORD *);
        fn_cr   sd_cr  = hsup ? (fn_cr)GET(hsup, "SetupDiCreateDeviceInfoList") : NULL;
        fn_ds   sd_ds  = hsup ? (fn_ds)GET(hsup, "SetupDiDestroyDeviceInfoList") : NULL;
        fn_enum sd_en  = hsup ? (fn_enum)GET(hsup, "SetupDiEnumDeviceInfo") : NULL;
        fn_cn   sd_cn  = hsup ? (fn_cn)GET(hsup, "SetupDiClassNameFromGuidW") : NULL;
        int d_inv = -1, d_null = -1, en_emp = -1, cn_unk = -1, cn_sh = -1;
        DWORD e_inv = S127_SENTINEL, e_null = S127_SENTINEL, e_emp = S127_SENTINEL;
        DWORD e_cnunk = S127_SENTINEL, e_cnsh = S127_SENTINEL;
        char s1[16], s2[16], s3[16], s4[16], s5[16];
        if (sd_cr && sd_ds && sd_en && sd_cn) {
            void *hdi;
            struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } did;
            static const GUID g_unk = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
            /* GUID_DEVCLASS_DISPLAY = {4d36e968-e325-11ce-bfc1-08002be10318} */
            static const GUID g_disp = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
            WCHAR buf[4];
            DWORD req = 0;

            SetLastError(S127_SENTINEL);
            d_inv = sd_ds(INVALID_HANDLE_VALUE) ? 1 : 0;
            e_inv = GetLastError();

            SetLastError(S127_SENTINEL);
            d_null = sd_ds(NULL) ? 1 : 0;
            e_null = GetLastError();

            hdi = sd_cr(NULL, NULL);
            if (hdi && hdi != INVALID_HANDLE_VALUE) {
                memset(&did, 0, sizeof did); did.cbSize = sizeof did;
                SetLastError(S127_SENTINEL);
                en_emp = sd_en(hdi, 0, &did) ? 1 : 0;
                e_emp = GetLastError();
                sd_ds(hdi);
            }

            SetLastError(S127_SENTINEL);
            cn_unk = sd_cn(&g_unk, buf, 4, &req) ? 1 : 0;
            e_cnunk = GetLastError();

            SetLastError(S127_SENTINEL);
            cn_sh = sd_cn(&g_disp, buf, 2, &req) ? 1 : 0;
            e_cnsh = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("dinv=%d/%s dnull=%d/%s emp=%d/%s cnunk=%d/%s cnsh=%d/%s",
            d_inv, fmt_err(e_inv, s1), d_null, fmt_err(e_null, s2), en_emp, fmt_err(e_emp, s3),
            cn_unk, fmt_err(e_cnunk, s4), cn_sh, fmt_err(e_cnsh, s5));
    }
}

/* ============================================================================
 * GROUP 7: Kernel32 Heap / Virtual / Mailslot / Pipe / Job / SRW / Backtrace / TP / Sync (S127-WO-44..52)
 * ============================================================================ */

static int g_io_calls;
static BOOL CALLBACK s127_initonce_fn(PINIT_ONCE pio, PVOID param, PVOID *ctx)
{
    (void)pio;
    g_io_calls++;
    if (g_io_calls == 1) return FALSE; /* fail first time -> must retry! */
    if (ctx) *ctx = param;
    return TRUE;
}

static volatile LONG g_tp_runs;
static volatile LONG g_tp_long_ok;
static HANDLE g_tp_ev;

static void CALLBACK s127_tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK wk)
{
    (void)wk;
    InterlockedIncrement(&g_tp_runs);
    if (ctx == (void *)(ULONG_PTR)1) {
        if (CallbackMayRunLong(inst)) InterlockedExchange(&g_tp_long_ok, 1);
        SetEventWhenCallbackReturns(inst, g_tp_ev);
    }
}

static void grp_wo_k32_core(int arg)
{
    (void)arg;

    /* S127-WO-44: HeapAlloc(0) != NULL, HeapSize(0)==0, HeapReAlloc(HEAP_ZERO_MEMORY) grow & shrink to 0, HeapFree(NULL) */
    if (CASE("S127-WO-44.k32_heap_zero_realloc_zeromem")) {
        HANDLE h = HeapCreate(0, 0, 0);
        int p0_nn = 0, sz0_ok = 0, z64_ok = 0, z128_ok = 0, p0b_nn = 0, sz0b_ok = 0, fnull = -1, huge_null = 0;
        DWORD e_fnull = S127_SENTINEL;
        char s1[16];
        if (h) {
            BYTE *p = (BYTE *)HeapAlloc(h, 0, 0);
            p0_nn = (p != NULL);
            if (p) {
                sz0_ok = (HeapSize(h, 0, p) == 0);
                p = (BYTE *)HeapReAlloc(h, HEAP_ZERO_MEMORY, p, 64);
                if (p) {
                    int i, allz = 1;
                    for (i = 0; i < 64; i++) if (p[i] != 0) allz = 0;
                    z64_ok = allz;
                    memset(p, 0xAA, 64);
                    p = (BYTE *)HeapReAlloc(h, HEAP_ZERO_MEMORY, p, 128);
                    if (p) {
                        int ok = 1;
                        for (i = 0; i < 64; i++) if (p[i] != 0xAA) ok = 0;
                        for (i = 64; i < 128; i++) if (p[i] != 0) ok = 0;
                        z128_ok = ok;
                        p = (BYTE *)HeapReAlloc(h, 0, p, 0);
                        p0b_nn = (p != NULL);
                        if (p) {
                            sz0b_ok = (HeapSize(h, 0, p) == 0);
                            HeapFree(h, 0, p);
                        }
                    }
                }
            }
            SetLastError(S127_SENTINEL);
            fnull = HeapFree(h, 0, NULL) ? 1 : 0;
            e_fnull = GetLastError();
            huge_null = (HeapAlloc(h, 0, (SIZE_T)-64) == NULL);
            HeapDestroy(h);
        }
        g_ret = 1; g_err = 0;
        ROW("p0=%d/%d z64=%d z128=%d sh0=%d/%d fnull=%d/%s huge=%d",
            p0_nn, sz0_ok, z64_ok, z128_ok, p0b_nn, sz0b_ok, fnull, fmt_err(e_fnull, s1), huge_null);
    }

    /* S127-WO-45: VirtualQuery on NULL, undersized dwLength, MEM_RESERVE (Protect=0), stack guard page */
    if (CASE("S127-WO-45.k32_virtualquery_null_reserve_guard")) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T r_null, r_sh, r_res, r_stk;
        DWORD e_sh = S127_SENTINEL;
        DWORD st_null = 0, st_res = 0, ap_res = 0, p_res = 99;
        int found_guard = 0, stk_commit = 0;
        void *res;
        int stack_var = 0;
        char s1[16];

        memset(&mbi, 0, sizeof mbi);
        r_null = VirtualQuery(NULL, &mbi, sizeof mbi);
        st_null = mbi.State;

        SetLastError(S127_SENTINEL);
        r_sh = VirtualQuery(&stack_var, &mbi, sizeof mbi - 1);
        e_sh = GetLastError();

        res = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        memset(&mbi, 0, sizeof mbi);
        r_res = res ? VirtualQuery(res, &mbi, sizeof mbi) : 0;
        st_res = mbi.State; ap_res = mbi.AllocationProtect; p_res = mbi.Protect;
        if (res) VirtualFree(res, 0, MEM_RELEASE);

        memset(&mbi, 0, sizeof mbi);
        r_stk = VirtualQuery(&stack_var, &mbi, sizeof mbi);
        stk_commit = (r_stk == sizeof mbi && mbi.State == MEM_COMMIT);
        if (stk_commit && mbi.AllocationBase && (BYTE *)mbi.BaseAddress > (BYTE *)mbi.AllocationBase) {
            MEMORY_BASIC_INFORMATION gmbi;
            if (VirtualQuery((BYTE *)mbi.BaseAddress - 4096, &gmbi, sizeof gmbi) == sizeof gmbi) {
                found_guard = ((gmbi.Protect & PAGE_GUARD) != 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("null=%d/%lX sh=%lu/%s res=%d/%lX/%lX/%lX stk=%d guard=%d",
            r_null == sizeof mbi, (unsigned long)st_null, (unsigned long)r_sh, fmt_err(e_sh, s1),
            r_res == sizeof mbi, (unsigned long)st_res, (unsigned long)ap_res, (unsigned long)p_res,
            stk_commit, found_guard);
    }

    /* S127-WO-46: Mailslots CreateMailslotW(max=0, WAIT_FOREVER), bad name, write 2 msgs, FIFO read, timeout=0 */
    if (CASE("S127-WO-46.k32_mailslot_lifecycle")) {
        WCHAR mname[128];
        HANDLE hbad, hms, hcl;
        DWORD e_bad = S127_SENTINEL, e_to = S127_SENTINEL;
        DWORD mx = 99, nx0 = 0, cnt0 = 99, to0 = 0, nx1 = 0, cnt1 = 99, nr1 = 0, nr2 = 0, nr3 = 0, nw = 0;
        int rd_ok = 0, rd_to = -1;
        char s1[16], s2[16];

        SetLastError(S127_SENTINEL);
        hbad = CreateMailslotW(L"bad_mailslot_name", 0, MAILSLOT_WAIT_FOREVER, NULL);
        e_bad = GetLastError();
        if (hbad != INVALID_HANDLE_VALUE) CloseHandle(hbad);

        _snwprintf(mname, 128, L"\\\\.\\mailslot\\s127_ms_%lu", (unsigned long)GetCurrentProcessId());
        hms = CreateMailslotW(mname, 0, MAILSLOT_WAIT_FOREVER, NULL);
        if (hms != INVALID_HANDLE_VALUE) {
            GetMailslotInfo(hms, &mx, &nx0, &cnt0, &to0);
            hcl = CreateFileW(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hcl != INVALID_HANDLE_VALUE) {
                WriteFile(hcl, "HI", 2, &nw, NULL);
                WriteFile(hcl, "WORLD", 5, &nw, NULL);
                CloseHandle(hcl);
            }
            GetMailslotInfo(hms, NULL, &nx1, &cnt1, NULL);
            {
                char b1[16], b2[16];
                memset(b1, 0, sizeof b1); memset(b2, 0, sizeof b2);
                ReadFile(hms, b1, sizeof b1, &nr1, NULL);
                ReadFile(hms, b2, sizeof b2, &nr2, NULL);
                rd_ok = (nr1 == 2 && memcmp(b1, "HI", 2) == 0 && nr2 == 5 && memcmp(b2, "WORLD", 5) == 0);
            }
            SetMailslotInfo(hms, 0);
            SetLastError(S127_SENTINEL);
            {
                char b3[8];
                rd_to = ReadFile(hms, b3, sizeof b3, &nr3, NULL) ? 1 : 0;
                e_to = GetLastError();
            }
            CloseHandle(hms);
        }
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s ms=%d i0=%lu/%lX/%lu/%lX i1=%lu/%lu rd=%d to=%d/%s",
            hbad != INVALID_HANDLE_VALUE, fmt_err(e_bad, s1), hms != INVALID_HANDLE_VALUE,
            (unsigned long)mx, (unsigned long)nx0, (unsigned long)cnt0, (unsigned long)to0,
            (unsigned long)nx1, (unsigned long)cnt1, rd_ok, rd_to, fmt_err(e_to, s2));
    }

    /* S127-WO-47: NamedPipe byte-mode vs message-mode PeekNamedPipe NULL out-ptrs & ERROR_MORE_DATA partial read */
    if (CASE("S127-WO-47.k32_namedpipe_byte_vs_msg_peek")) {
        WCHAR pnb[128], pnm[128];
        HANDLE sb, cb, sm, cm;
        int pb_null = -1, pm_null = -1, r1_ok = -1;
        DWORD tot_b = 99, left_b = 99, tot_m = 99, left_m = 99, left_m2 = 99, nw = 0, nr = 0, e_r1 = S127_SENTINEL;
        char s1[16];
        _snwprintf(pnb, 128, L"\\\\.\\pipe\\s127_pb_%lu", (unsigned long)GetCurrentProcessId());
        _snwprintf(pnm, 128, L"\\\\.\\pipe\\s127_pm_%lu", (unsigned long)GetCurrentProcessId());

        sb = CreateNamedPipeW(pnb, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        cb = CreateFileW(pnb, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (sb != INVALID_HANDLE_VALUE && cb != INVALID_HANDLE_VALUE) {
            WriteFile(cb, "hi", 2, &nw, NULL);
            WriteFile(cb, "world", 5, &nw, NULL);
            pb_null = PeekNamedPipe(sb, NULL, 0, NULL, NULL, NULL) ? 1 : 0;
            PeekNamedPipe(sb, NULL, 0, NULL, &tot_b, &left_b);
        }
        if (cb != INVALID_HANDLE_VALUE) CloseHandle(cb);
        if (sb != INVALID_HANDLE_VALUE) CloseHandle(sb);

        sm = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        cm = CreateFileW(pnm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (sm != INVALID_HANDLE_VALUE && cm != INVALID_HANDLE_VALUE) {
            BYTE ch = 0;
            WriteFile(cm, "hi", 2, &nw, NULL);
            WriteFile(cm, "world", 5, &nw, NULL);
            pm_null = PeekNamedPipe(sm, NULL, 0, NULL, NULL, NULL) ? 1 : 0;
            PeekNamedPipe(sm, NULL, 0, NULL, &tot_m, &left_m);
            SetLastError(S127_SENTINEL);
            r1_ok = ReadFile(sm, &ch, 1, &nr, NULL) ? 1 : 0;
            e_r1 = GetLastError();
            PeekNamedPipe(sm, NULL, 0, NULL, NULL, &left_m2);
        }
        if (cm != INVALID_HANDLE_VALUE) CloseHandle(cm);
        if (sm != INVALID_HANDLE_VALUE) CloseHandle(sm);
        g_ret = 1; g_err = 0;
        ROW("byte=%d/%lu/%lu msg=%d/%lu/%lu r1=%d/%s/%lu/l2=%lu",
            pb_null, (unsigned long)tot_b, (unsigned long)left_b,
            pm_null, (unsigned long)tot_m, (unsigned long)left_m,
            r1_ok, fmt_err(e_r1, s1), (unsigned long)nr, (unsigned long)left_m2);
    }

    /* S127-WO-48: JobObject SetInformationJobObject bad length/flags & TerminateJobObject on empty job */
    if (CASE("S127-WO-48.k32_jobobject_len_flags_term")) {
        HANDLE hj = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext;
        int s_sh = -1, s_lg = -1, s_bf = -1, s_ok = -1, q_ok = -1, t_ok = -1;
        DWORD e_sh = S127_SENTINEL, e_lg = S127_SENTINEL, e_bf = S127_SENTINEL, retlen = 0;
        char s1[16], s2[16], s3[16];
        if (hj) {
            memset(&ext, 0, sizeof ext);
            SetLastError(S127_SENTINEL);
            s_sh = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &ext, sizeof ext - 4) ? 1 : 0;
            e_sh = GetLastError();

            SetLastError(S127_SENTINEL);
            s_lg = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &ext, sizeof ext + 4) ? 1 : 0;
            e_lg = GetLastError();

            ext.BasicLimitInformation.LimitFlags = 0x80000000u;
            SetLastError(S127_SENTINEL);
            s_bf = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &ext, sizeof ext) ? 1 : 0;
            e_bf = GetLastError();

            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            s_ok = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &ext, sizeof ext) ? 1 : 0;
            q_ok = QueryInformationJobObject(hj, JobObjectExtendedLimitInformation, &ext, sizeof ext, &retlen) ? 1 : 0;
            t_ok = TerminateJobObject(hj, 0) ? 1 : 0;
            CloseHandle(hj);
        }
        g_ret = 1; g_err = 0;
        ROW("sh=%d/%s lg=%d/%s bf=%d/%s ok=%d q=%d/%d term=%d",
            s_sh, fmt_err(e_sh, s1), s_lg, fmt_err(e_lg, s2), s_bf, fmt_err(e_bf, s3),
            s_ok, q_ok, retlen == sizeof ext, t_ok);
    }

    /* S127-WO-49: SRWLOCK TryAcquire exclusive/shared contention & InitOnceExecuteOnce failure retry */
    if (CASE("S127-WO-49.k32_srwlock_try_and_initonce_retry")) {
        SRWLOCK srw;
        int e1, e2, s_while_e, s1, s2, e_while_s, e3;
        INIT_ONCE io;
        BOOL pend = FALSE;
        void *ctx = NULL;
        int chk0, r1, r2, r3, chk1;

        InitializeSRWLock(&srw);
        e1 = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        e2 = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        s_while_e = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        ReleaseSRWLockExclusive(&srw);

        s1 = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        s2 = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        e_while_s = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        ReleaseSRWLockShared(&srw);
        ReleaseSRWLockShared(&srw);
        e3 = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        if (e3) ReleaseSRWLockExclusive(&srw);

        InitOnceInitialize(&io);
        g_io_calls = 0;
        chk0 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx) ? 1 : 0;
        r1 = InitOnceExecuteOnce(&io, s127_initonce_fn, (void *)(ULONG_PTR)0x40, &ctx) ? 1 : 0;
        r2 = InitOnceExecuteOnce(&io, s127_initonce_fn, (void *)(ULONG_PTR)0x40, &ctx) ? 1 : 0;
        r3 = InitOnceExecuteOnce(&io, s127_initonce_fn, (void *)(ULONG_PTR)0x90, &ctx) ? 1 : 0;
        chk1 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx) ? 1 : 0;
        g_ret = 1; g_err = 0;
        ROW("srw=%d/%d/%d/%d/%d/%d/%d io:chk=%d/%d r=%d/%d/%d calls=%d ctx=%lX",
            e1, e2, s_while_e, s1, s2, e_while_s, e3,
            chk0, chk1, r1, r2, r3, g_io_calls, (unsigned long)(ULONG_PTR)ctx);
    }

    /* S127-WO-50: RtlCaptureStackBackTrace skip > depth, count=0, BackTraceHash=NULL vs non-NULL */
    if (CASE("S127-WO-50.k32_capture_stack_backtrace_edges")) {
        typedef USHORT (WINAPI *fn_bt)(ULONG, ULONG, PVOID *, PULONG);
        fn_bt bt = g_nt ? (fn_bt)GET(g_nt, "RtlCaptureStackBackTrace") : NULL;
        void *frames[16];
        ULONG hash = 0;
        USHORT c_ok = 99, c_nh = 99, c_0 = 99, c_sk = 99;
        if (bt) {
            c_ok = bt(0, 8, frames, &hash);
            c_nh = bt(0, 8, frames, NULL);
            c_0  = bt(0, 0, frames, NULL);
            c_sk = bt(500, 8, frames, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%d nh=%d h=%d c0=%u sk=%u",
            c_ok > 0, c_nh > 0, hash != 0, (unsigned)c_0, (unsigned)c_sk);
    }

    /* S127-WO-51: ThreadPool Work submit/wait + CallbackMayRunLong + SetEventWhenCallbackReturns */
    if (CASE("S127-WO-51.k32_threadpool_work_and_whenreturns")) {
        PTP_WORK pw;
        DWORD w_ev = 99;
        g_tp_runs = 0; g_tp_long_ok = 0;
        g_tp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        pw = CreateThreadpoolWork(s127_tp_work_cb, (void *)(ULONG_PTR)1, NULL);
        if (pw) {
            SubmitThreadpoolWork(pw);
            SubmitThreadpoolWork(pw);
            WaitForThreadpoolWorkCallbacks(pw, FALSE);
            CloseThreadpoolWork(pw);
        }
        if (g_tp_ev) {
            w_ev = WaitForSingleObject(g_tp_ev, 1000);
            CloseHandle(g_tp_ev);
            g_tp_ev = NULL;
        }
        g_ret = 1; g_err = 0;
        ROW("runs=%ld long=%ld ev=%lu", (long)g_tp_runs, (long)g_tp_long_ok, (unsigned long)w_ev);
    }

    /* S127-WO-52: CreateEventExW bad flags & OpenEventW(SYNCHRONIZE) access denied on SetEvent + CreateSemaphoreExW bad counts */
    if (CASE("S127-WO-52.k32_sync_ex_flags_and_access")) {
        HANDLE hbf, hev, hsyn, hs1, hs2;
        DWORD e_bf = S127_SENTINEL, e_se = S127_SENTINEL, e_s1 = S127_SENTINEL, e_s2 = S127_SENTINEL;
        int o_se = -1;
        WCHAR evname[64];
        char s1[16], s2[16], s3[16], s4[16];

        SetLastError(S127_SENTINEL);
        hbf = CreateEventExW(NULL, NULL, 0xFF, EVENT_ALL_ACCESS);
        e_bf = GetLastError();
        if (hbf) CloseHandle(hbf);

        _snwprintf(evname, 64, L"Local\\S127EvAcc_%lu", (unsigned long)GetCurrentProcessId());
        hev = CreateEventExW(NULL, evname, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
        hsyn = OpenEventW(SYNCHRONIZE, FALSE, evname);
        if (hsyn) {
            SetLastError(S127_SENTINEL);
            o_se = SetEvent(hsyn) ? 1 : 0;
            e_se = GetLastError();
            CloseHandle(hsyn);
        }
        if (hev) CloseHandle(hev);

        SetLastError(S127_SENTINEL);
        hs1 = CreateSemaphoreExW(NULL, 5, 2, NULL, 0, SEMAPHORE_ALL_ACCESS);
        e_s1 = GetLastError();
        if (hs1) CloseHandle(hs1);

        SetLastError(S127_SENTINEL);
        hs2 = CreateSemaphoreExW(NULL, 0, 0, NULL, 0, SEMAPHORE_ALL_ACCESS);
        e_s2 = GetLastError();
        if (hs2) CloseHandle(hs2);

        g_ret = 1; g_err = 0;
        ROW("bf=%d/%s se=%d/%s s1=%d/%s s2=%d/%s",
            hbf != NULL, fmt_err(e_bf, s1), o_se, fmt_err(e_se, s2),
            hs1 != NULL, fmt_err(e_s1, s3), hs2 != NULL, fmt_err(e_s2, s4));
    }
}

/* ============================================================================
 * GROUP 8: WinINet / URLMon / WinHTTP / Shlwapi URL Lenient Parsing (S127-WO-53..57)
 * ============================================================================ */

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
} S127_URL_COMP;

static void grp_wo_url_net_parse(int arg)
{
    HMODULE hinet = LoadLibraryW(L"wininet.dll");
    HMODULE hhttp = LoadLibraryW(L"winhttp.dll");
    HMODULE humon = LoadLibraryW(L"urlmon.dll");
    HMODULE hshw  = LoadLibraryW(L"shlwapi.dll");
    (void)arg;

    /* S127-WO-53: InternetCrackUrlW explicit len, ICU_DECODE/ESCAPE, missing scheme, port 0, empty host */
    if (CASE("S127-WO-53.wininet_crackurl_lenient")) {
        typedef BOOL (WINAPI *fn_cu)(LPCWSTR, DWORD, DWORD, S127_URL_COMP *);
        fn_cu cu = hinet ? (fn_cu)GET(hinet, "InternetCrackUrlW") : NULL;
        int o_part = -1, o_nosch = -1, o_p0 = -1, o_eh = -1, o_dec = -1, o_esc = -1;
        DWORD e_nosch = S127_SENTINEL, e_p0 = S127_SENTINEL, e_eh = S127_SENTINEL;
        WORD port0 = 99;
        char part_p[32] = "", dec_p[32] = "", esc_p[32] = "", s1[16], s2[16], s3[16];
        if (cu) {
            S127_URL_COMP uc;
            WCHAR host[64], path[64], extra[64];

            /* Explicit length truncating before ?q=1 */
            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 64;
            o_part = cu(L"http://ex.com/ab?q=1", 16 /* stops at /ab */, 0, &uc) ? 1 : 0;
            w_to_ascii(path, part_p, sizeof part_p);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            SetLastError(S127_SENTINEL);
            o_nosch = cu(L"example.com/a", 0, 0, &uc) ? 1 : 0;
            e_nosch = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            SetLastError(S127_SENTINEL);
            o_p0 = cu(L"http://ex.com:0/p", 0, 0, &uc) ? 1 : 0;
            e_p0 = GetLastError();
            port0 = uc.nPort;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            SetLastError(S127_SENTINEL);
            o_eh = cu(L"http:///path", 0, 0, &uc) ? 1 : 0;
            e_eh = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            o_dec = cu(L"http://ex.com/a%20b%ZZ", 0, 0x10000000u /* ICU_DECODE */, &uc) ? 1 : 0;
            w_to_ascii(path, dec_p, sizeof dec_p);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            o_esc = cu(L"http://ex.com/a b", 0, 0x80000000u /* ICU_ESCAPE */, &uc) ? 1 : 0;
            w_to_ascii(path, esc_p, sizeof esc_p);
        }
        g_ret = 1; g_err = 0;
        ROW("part=%d/%s nosch=%d/%s p0=%d/%s/%u eh=%d/%s dec=%d/%s esc=%d/%s",
            o_part, part_p, o_nosch, fmt_err(e_nosch, s1), o_p0, fmt_err(e_p0, s2), (unsigned)port0,
            o_eh, fmt_err(e_eh, s3), o_dec, dec_p, o_esc, esc_p);
    }

    /* S127-WO-54: InternetCanonicalizeUrlW spaces/dots/query/fragment/shortbuf & InternetCombineUrlW */
    if (CASE("S127-WO-54.wininet_canon_combine_lenient")) {
        typedef BOOL (WINAPI *fn_can)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        typedef BOOL (WINAPI *fn_cmb)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
        fn_can can = hinet ? (fn_can)GET(hinet, "InternetCanonicalizeUrlW") : NULL;
        fn_cmb cmb = hinet ? (fn_cmb)GET(hinet, "InternetCombineUrlW") : NULL;
        int o_sp = -1, o_dot = -1, o_sh = -1, o_cmb = -1;
        DWORD e_sh = S127_SENTINEL, l_sh = 4;
        char c_sp[64] = "", c_dot[64] = "", c_cmb[64] = "", s1[16];
        if (can && cmb) {
            WCHAR out[128];
            DWORD len = 128;
            o_sp = can(L"http://h/a b#f", out, &len, 0) ? 1 : 0;
            w_to_ascii(out, c_sp, sizeof c_sp);

            len = 128;
            o_dot = can(L"http://h/a/b/../c?x=1/../2#f", out, &len, 0) ? 1 : 0;
            w_to_ascii(out, c_dot, sizeof c_dot);

            l_sh = 4;
            SetLastError(S127_SENTINEL);
            o_sh = can(L"http://example.com/path", out, &l_sh, 0) ? 1 : 0;
            e_sh = GetLastError();

            len = 128;
            o_cmb = cmb(L"http://h/a/b/c", L"../d?q=1", out, &len, 0) ? 1 : 0;
            w_to_ascii(out, c_cmb, sizeof c_cmb);
        }
        g_ret = 1; g_err = 0;
        ROW("sp=%d/%s dot=%d/%s sh=%d/%s/%lu cmb=%d/%s",
            o_sp, c_sp, o_dot, c_dot, o_sh, fmt_err(e_sh, s1), (unsigned long)l_sh, o_cmb, c_cmb);
    }

    /* S127-WO-55: UrlCreateFromPathW & PathCreateFromUrlW UNC, spaces, '#', already-URL, non-file URL */
    if (CASE("S127-WO-55.shlwapi_url_path_unc_roundtrip")) {
        typedef HRESULT (WINAPI *fn_u2p)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_p2u)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        fn_p2u p2u = hshw ? (fn_p2u)GET(hshw, "UrlCreateFromPathW") : NULL;
        fn_u2p u2p = hshw ? (fn_u2p)GET(hshw, "PathCreateFromUrlW") : NULL;
        HRESULT h_p1 = -1, h_u1 = -1, h_unc = -1, h_uncr = -1, h_alr = -1, h_nonf = -1;
        int rt1 = 0, rt_unc = 0;
        char u_unc[64] = "";
        if (p2u && u2p) {
            WCHAR u[128], p[128];
            DWORD c;
            c = 128; h_p1 = p2u(L"C:\\a b\\c#d.txt", u, &c, 0);
            c = 128; h_u1 = u2p(u, p, &c, 0);
            rt1 = (h_u1 == 0 && wcscmp(p, L"C:\\a b\\c#d.txt") == 0);

            c = 128; h_unc = p2u(L"\\\\srv\\sh\\my file.txt", u, &c, 0);
            w_to_ascii(u, u_unc, sizeof u_unc);
            c = 128; h_uncr = u2p(u, p, &c, 0);
            rt_unc = (h_uncr == 0 && wcscmp(p, L"\\\\srv\\sh\\my file.txt") == 0);

            c = 128; h_alr = p2u(L"http://example.com/a", u, &c, 0);
            c = 128; h_nonf = u2p(L"http://example.com/a", p, &c, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("rt1=%08lX/%08lX/%d unc=%08lX/%s/%08lX/%d alr=%08lX nonf=%08lX",
            (unsigned long)h_p1, (unsigned long)h_u1, rt1,
            (unsigned long)h_unc, u_unc, (unsigned long)h_uncr, rt_unc,
            (unsigned long)h_alr, (unsigned long)h_nonf);
    }

    /* S127-WO-56: CoInternetParseUrl (CANON/SCHEMA/DOMAIN/UNESCAPE/shortbuf) & CoInternetCompareUrl */
    if (CASE("S127-WO-56.urlmon_cointernetparseurl_matrix")) {
        typedef HRESULT (WINAPI *fn_pu)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_cmp)(LPCWSTR, LPCWSTR, DWORD);
        fn_pu  pu  = humon ? (fn_pu)GET(humon, "CoInternetParseUrl") : NULL;
        fn_cmp cmp = humon ? (fn_cmp)GET(humon, "CoInternetCompareUrl") : NULL;
        HRESULT h_can = -1, h_sch = -1, h_dom = -1, h_un = -1, h_sh = -1, h_c1 = -1, h_c2 = -1;
        DWORD r_sh = 0;
        char s_sch[16] = "", s_dom[32] = "", s_un[32] = "";
        if (pu && cmp) {
            WCHAR out[128];
            DWORD c = 0;
            /* PARSE_CANONICALIZE=1, PARSE_SCHEMA=13, PARSE_DOMAIN=15, PARSE_UNESCAPE=19 */
            h_can = pu(L"http://EX.COM/a/../b", 1, 0, out, 128, &c, 0);
            h_sch = pu(L"https://ex.com:8443/p", 13, 0, out, 128, &c, 0);
            w_to_ascii(out, s_sch, sizeof s_sch);
            h_dom = pu(L"https://ex.com:8443/p", 15, 0, out, 128, &c, 0);
            w_to_ascii(out, s_dom, sizeof s_dom);
            h_un  = pu(L"http://ex.com/a%20b", 19, 0, out, 128, &c, 0);
            w_to_ascii(out, s_un, sizeof s_un);
            h_sh  = pu(L"https://example.com/longpath", 1, 0, out, 4, &r_sh, 0);

            h_c1 = cmp(L"HTTP://EX.COM/a", L"http://ex.com/a", 0);
            h_c2 = cmp(L"http://ex.com/A", L"http://ex.com/a", 0);
        }
        g_ret = 1; g_err = 0;
        ROW("can=%08lX sch=%08lX/%s dom=%08lX/%s un=%08lX/%s sh=%08lX/%lu cmp=%08lX/%08lX",
            (unsigned long)h_can, (unsigned long)h_sch, s_sch, (unsigned long)h_dom, s_dom,
            (unsigned long)h_un, s_un, (unsigned long)h_sh, (unsigned long)r_sh,
            (unsigned long)h_c1, (unsigned long)h_c2);
    }

    /* S127-WO-57: WinHttpCrackUrl explicit partial len, user:pass, port 0, missing scheme + WinHttpCreateUrl */
    if (CASE("S127-WO-57.winhttp_crack_create_lenient")) {
        typedef BOOL (WINAPI *fn_wcu)(LPCWSTR, DWORD, DWORD, S127_URL_COMP *);
        typedef BOOL (WINAPI *fn_wcr)(S127_URL_COMP *, DWORD, LPWSTR, DWORD *);
        fn_wcu wcu = hhttp ? (fn_wcu)GET(hhttp, "WinHttpCrackUrl") : NULL;
        fn_wcr wcr = hhttp ? (fn_wcr)GET(hhttp, "WinHttpCreateUrl") : NULL;
        int o_part = -1, o_up = -1, o_p0 = -1, o_nos = -1, o_cr = -1;
        DWORD e_p0 = S127_SENTINEL, e_nos = S127_SENTINEL;
        WORD p_def = 0;
        char c_part[32] = "", c_user[16] = "", c_cr[64] = "", s1[16], s2[16];
        if (wcu && wcr) {
            S127_URL_COMP uc;
            WCHAR host[64], path[64], user[32], pass[32], out[128];
            DWORD olen = 128;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            o_part = wcu(L"https://ex.com/xy?q=1", 17 /* /xy */, 0, &uc) ? 1 : 0;
            p_def = uc.nPort;
            w_to_ascii(path, c_part, sizeof c_part);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUserName = user; uc.dwUserNameLength = 32;
            uc.lpszPassword = pass; uc.dwPasswordLength = 32;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            o_up = wcu(L"http://bob:pw@ex.com/p", 0, 0, &uc) ? 1 : 0;
            w_to_ascii(user, c_user, sizeof c_user);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            SetLastError(S127_SENTINEL);
            o_p0 = wcu(L"http://ex.com:0/p", 0, 0, &uc) ? 1 : 0;
            e_p0 = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            SetLastError(S127_SENTINEL);
            o_nos = wcu(L"ex.com/p", 0, 0, &uc) ? 1 : 0;
            e_nos = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1 /* INTERNET_SCHEME_HTTP */;
            uc.lpszHostName = L"ex.com"; uc.dwHostNameLength = 6;
            uc.nPort = 80;
            uc.lpszUrlPath = L"/p"; uc.dwUrlPathLength = 2;
            uc.lpszExtraInfo = L"a=1"; uc.dwExtraInfoLength = 3; /* no leading '?' */
            o_cr = wcr(&uc, 0, out, &olen) ? 1 : 0;
            w_to_ascii(out, c_cr, sizeof c_cr);
        }
        g_ret = 1; g_err = 0;
        ROW("part=%d/%u/%s up=%d/%s p0=%d/%s nos=%d/%s cr=%d/%s",
            o_part, (unsigned)p_def, c_part, o_up, c_user,
            o_p0, fmt_err(e_p0, s1), o_nos, fmt_err(e_nos, s2), o_cr, c_cr);
    }
}

/* ============================================================================
 * GROUP 9: GDI+ / WIC / DirectWrite Lenient Edge Cases (S127-WO-58..65)
 * ============================================================================ */

typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} S127_GDIP_IN;

typedef struct { float X, Y, Width, Height; } S127_RECTF;
typedef struct { int X, Y, Width, Height; } S127_RECTI;
typedef struct { float X, Y; } S127_PTF;

static void grp_wo_gdip_wic_dwrite(int arg)
{
    HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
    HMODULE hdw = LoadLibraryW(L"dwrite.dll");
    typedef int (WINAPI *fn_gp_start)(ULONG_PTR *, const S127_GDIP_IN *, void *);
    typedef void (WINAPI *fn_gp_shut)(ULONG_PTR);
    fn_gp_start gp_start = hgp ? (fn_gp_start)GET(hgp, "GdiplusStartup") : NULL;
    fn_gp_shut  gp_shut  = hgp ? (fn_gp_shut)GET(hgp, "GdiplusShutdown") : NULL;
    ULONG_PTR gp_tok = 0;
    int gp_up = 0;
    (void)arg;

    if (gp_start) {
        S127_GDIP_IN in;
        memset(&in, 0, sizeof in);
        in.GdiplusVersion = 1;
        gp_up = (gp_start(&gp_tok, &in, NULL) == 0);
    }

    /* S127-WO-58: GdipCreateBitmapFromScan0 0/neg dims, 0/neg/unaligned stride, invalid PixelFormat, OOB pixel */
    if (CASE("S127-WO-58.gdip_bitmap_scan0_lenient")) {
        typedef int (WINAPI *fn_cre)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *fn_del)(void *);
        typedef int (WINAPI *fn_gpx)(void *, int, int, DWORD *);
        typedef int (WINAPI *fn_spx)(void *, int, int, DWORD);
        fn_cre cre = hgp ? (fn_cre)GET(hgp, "GdipCreateBitmapFromScan0") : NULL;
        fn_del del = hgp ? (fn_del)GET(hgp, "GdipDisposeImage") : NULL;
        fn_gpx gpx = hgp ? (fn_gpx)GET(hgp, "GdipBitmapGetPixel") : NULL;
        fn_spx spx = hgp ? (fn_spx)GET(hgp, "GdipBitmapSetPixel") : NULL;
        int st_w0 = -1, st_h0 = -1, st_negw = -1, st_s0_null = -1, st_s0_ptr = -1;
        int st_negs_ptr = -1, st_negs_null = -1, st_unalign = -1, st_badpf = -1;
        int st_gpx_oob = -1, st_spx_oob = -1, st_px_ok = -1;
        DWORD px = 0;
        if (gp_up && cre && del && gpx && spx) {
            void *bmp = NULL;
            BYTE buf[64];
            const int pf32 = 0x26200A; /* PixelFormat32bppARGB */
            memset(buf, 0x33, sizeof buf);

            st_w0 = cre(0, 4, 0, pf32, NULL, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_h0 = cre(4, 0, 0, pf32, NULL, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_negw = cre(-2, 4, 0, pf32, NULL, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_s0_null = cre(4, 4, 0, pf32, NULL, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_s0_ptr = cre(4, 4, 0, pf32, buf, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_negs_ptr = cre(4, 4, -16, pf32, buf + 48, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_negs_null = cre(4, 4, -16, pf32, NULL, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_unalign = cre(4, 4, 3, pf32, buf, &bmp); if (bmp) { del(bmp); bmp = NULL; }
            st_badpf = cre(4, 4, 16, 0, buf, &bmp); if (bmp) { del(bmp); bmp = NULL; }

            if (cre(4, 4, 0, pf32, NULL, &bmp) == 0 && bmp) {
                st_gpx_oob = gpx(bmp, -1, 0, &px);
                st_spx_oob = spx(bmp, 4, 0, 0xFF112233u);
                spx(bmp, 1, 2, 0xFF112233u);
                st_px_ok = (gpx(bmp, 1, 2, &px) == 0 && px == 0xFF112233u);
                del(bmp);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("w0=%d h0=%d nw=%d s0=%d/%d ns=%d/%d ua=%d pf=%d oob=%d/%d px=%d",
            st_w0, st_h0, st_negw, st_s0_null, st_s0_ptr, st_negs_ptr, st_negs_null,
            st_unalign, st_badpf, st_gpx_oob, st_spx_oob, st_px_ok);
    }

    /* S127-WO-59: GdipCreateMatrix2 singular/zero non-invertible GdipInvertMatrix + Prepend vs Append */
    if (CASE("S127-WO-59.gdip_matrix_invert_and_order")) {
        typedef int (WINAPI *fn_m2)(float, float, float, float, float, float, void **);
        typedef int (WINAPI *fn_md)(void *);
        typedef int (WINAPI *fn_inv)(void *);
        typedef int (WINAPI *fn_isinv)(void *, BOOL *);
        typedef int (WINAPI *fn_isid)(void *, BOOL *);
        typedef int (WINAPI *fn_sc)(void *, float, float, int);
        typedef int (WINAPI *fn_tr)(void *, float, float, int);
        typedef int (WINAPI *fn_el)(void *, float *);
        fn_m2    m2    = hgp ? (fn_m2)GET(hgp, "GdipCreateMatrix2") : NULL;
        fn_md    md    = hgp ? (fn_md)GET(hgp, "GdipDeleteMatrix") : NULL;
        fn_inv   inv   = hgp ? (fn_inv)GET(hgp, "GdipInvertMatrix") : NULL;
        fn_isinv isinv = hgp ? (fn_isinv)GET(hgp, "GdipIsMatrixInvertible") : NULL;
        fn_isid  isid  = hgp ? (fn_isid)GET(hgp, "GdipIsMatrixIdentity") : NULL;
        fn_sc    sc    = hgp ? (fn_sc)GET(hgp, "GdipScaleMatrix") : NULL;
        fn_tr    tr    = hgp ? (fn_tr)GET(hgp, "GdipTranslateMatrix") : NULL;
        fn_el    el    = hgp ? (fn_el)GET(hgp, "GdipGetMatrixElements") : NULL;
        BOOL id1 = -1, ii1 = -1, iis = -1, iiz = -1;
        int inv_s = -1, inv_z = -1, dx_pre = -999, dx_app = -999;
        if (gp_up && m2 && md && inv && isinv && isid && sc && tr && el) {
            void *m = NULL;
            float e[6];
            if (m2(1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, &m) == 0 && m) {
                isid(m, &id1); isinv(m, &ii1); md(m); m = NULL;
            }
            if (m2(1.0f, 2.0f, 2.0f, 4.0f, 0.0f, 0.0f, &m) == 0 && m) {
                isinv(m, &iis); inv_s = inv(m); md(m); m = NULL;
            }
            if (m2(0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, &m) == 0 && m) {
                isinv(m, &iiz); inv_z = inv(m); md(m); m = NULL;
            }
            /* Scale(2,2) then Translate(10,0) Prepend -> dx=20; Append -> dx=10 */
            if (m2(1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, &m) == 0 && m) {
                sc(m, 2.0f, 2.0f, 0);
                tr(m, 10.0f, 0.0f, 0 /* Prepend */);
                el(m, e); dx_pre = (int)(e[4] + 0.5f);
                md(m); m = NULL;
            }
            if (m2(1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, &m) == 0 && m) {
                sc(m, 2.0f, 2.0f, 0);
                tr(m, 10.0f, 0.0f, 1 /* Append */);
                el(m, e); dx_app = (int)(e[4] + 0.5f);
                md(m);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("id=%d/%d sing=%d/%d zero=%d/%d ord=%d/%d",
            (int)id1, (int)ii1, (int)iis, inv_s, (int)iiz, inv_z, dx_pre, dx_app);
    }

    /* S127-WO-60: GdipCreateRegionRectI empty/neg rect, GdipIsEmptyRegion, GdipIsInfiniteRegion, Exclude self, PtVisible */
    if (CASE("S127-WO-60.gdip_region_empty_infinite_vis")) {
        typedef int (WINAPI *fn_bmp)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *fn_gfx)(void *, void **);
        typedef int (WINAPI *fn_dimg)(void *);
        typedef int (WINAPI *fn_dgfx)(void *);
        typedef int (WINAPI *fn_cr)(void **);
        typedef int (WINAPI *fn_crr)(const S127_RECTI *, void **);
        typedef int (WINAPI *fn_dr)(void *);
        typedef int (WINAPI *fn_is)(void *, void *, BOOL *);
        typedef int (WINAPI *fn_cmb)(void *, const S127_RECTI *, int);
        typedef int (WINAPI *fn_vis)(void *, int, int, void *, BOOL *);
        fn_bmp  cre_b = hgp ? (fn_bmp)GET(hgp, "GdipCreateBitmapFromScan0") : NULL;
        fn_gfx  cre_g = hgp ? (fn_gfx)GET(hgp, "GdipGetImageGraphicsContext") : NULL;
        fn_dimg del_b = hgp ? (fn_dimg)GET(hgp, "GdipDisposeImage") : NULL;
        fn_dgfx del_g = hgp ? (fn_dgfx)GET(hgp, "GdipDeleteGraphics") : NULL;
        fn_cr   cre_r = hgp ? (fn_cr)GET(hgp, "GdipCreateRegion") : NULL;
        fn_crr  cre_rr = hgp ? (fn_crr)GET(hgp, "GdipCreateRegionRectI") : NULL;
        fn_dr   del_r = hgp ? (fn_dr)GET(hgp, "GdipDeleteRegion") : NULL;
        fn_is   is_e  = hgp ? (fn_is)GET(hgp, "GdipIsEmptyRegion") : NULL;
        fn_is   is_i  = hgp ? (fn_is)GET(hgp, "GdipIsInfiniteRegion") : NULL;
        fn_cmb  cmb_r = hgp ? (fn_cmb)GET(hgp, "GdipCombineRegionRectI") : NULL;
        fn_vis  vis_p = hgp ? (fn_vis)GET(hgp, "GdipIsVisibleRegionPointI") : NULL;
        BOOL def_inf = -1, emp0 = -1, emp_neg = -1, ex_emp = -1, v_in = -1, v_br = -1;
        if (gp_up && cre_b && cre_g && del_b && del_g && cre_r && cre_rr && del_r && is_e && is_i && cmb_r && vis_p) {
            void *bmp = NULL, *gfx = NULL, *r = NULL;
            if (cre_b(32, 32, 0, 0x26200A, NULL, &bmp) == 0 && cre_g(bmp, &gfx) == 0) {
                if (cre_r(&r) == 0 && r) { is_i(r, gfx, &def_inf); del_r(r); r = NULL; }
                {
                    S127_RECTI r0 = { 10, 10, 0, 0 };
                    if (cre_rr(&r0, &r) == 0 && r) { is_e(r, gfx, &emp0); del_r(r); r = NULL; }
                }
                {
                    S127_RECTI rn = { 10, 10, -5, -5 };
                    if (cre_rr(&rn, &r) == 0 && r) { is_e(r, gfx, &emp_neg); del_r(r); r = NULL; }
                }
                {
                    S127_RECTI r1 = { 5, 5, 10, 10 };
                    if (cre_rr(&r1, &r) == 0 && r) {
                        vis_p(r, 5, 5, gfx, &v_in);
                        vis_p(r, 15, 15, gfx, &v_br);
                        cmb_r(r, &r1, 4 /* CombineModeExclude */);
                        is_e(r, gfx, &ex_emp);
                        del_r(r);
                    }
                }
            }
            if (gfx) del_g(gfx);
            if (bmp) del_b(bmp);
        }
        g_ret = 1; g_err = 0;
        ROW("inf=%d e0=%d en=%d vis=%d/%d ex=%d",
            (int)def_inf, (int)emp0, (int)emp_neg, (int)v_in, (int)v_br, (int)ex_emp);
    }

    /* S127-WO-61: GdipMeasureString empty string & 0x0 layout rect & trailing spaces flag */
    if (CASE("S127-WO-61.gdip_measurestring_empty_0x0")) {
        typedef int (WINAPI *fn_bmp)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *fn_gfx)(void *, void **);
        typedef int (WINAPI *fn_dimg)(void *);
        typedef int (WINAPI *fn_dgfx)(void *);
        typedef int (WINAPI *fn_ff)(void **);
        typedef int (WINAPI *fn_dff)(void *);
        typedef int (WINAPI *fn_fnt)(void *, float, int, int, void **);
        typedef int (WINAPI *fn_dfnt)(void *);
        typedef int (WINAPI *fn_sf)(int, WORD, void **);
        typedef int (WINAPI *fn_dsf)(void *);
        typedef int (WINAPI *fn_ms)(void *, const WCHAR *, int, void *, const S127_RECTF *, void *, S127_RECTF *, int *, int *);
        fn_bmp  cre_b = hgp ? (fn_bmp)GET(hgp, "GdipCreateBitmapFromScan0") : NULL;
        fn_gfx  cre_g = hgp ? (fn_gfx)GET(hgp, "GdipGetImageGraphicsContext") : NULL;
        fn_dimg del_b = hgp ? (fn_dimg)GET(hgp, "GdipDisposeImage") : NULL;
        fn_dgfx del_g = hgp ? (fn_dgfx)GET(hgp, "GdipDeleteGraphics") : NULL;
        fn_ff   ff_ss = hgp ? (fn_ff)GET(hgp, "GdipGetGenericFontFamilySansSerif") : NULL;
        fn_dff  del_ff = hgp ? (fn_dff)GET(hgp, "GdipDeleteFontFamily") : NULL;
        fn_fnt  cre_f = hgp ? (fn_fnt)GET(hgp, "GdipCreateFont") : NULL;
        fn_dfnt del_f = hgp ? (fn_dfnt)GET(hgp, "GdipDeleteFont") : NULL;
        fn_sf   cre_sf = hgp ? (fn_sf)GET(hgp, "GdipCreateStringFormat") : NULL;
        fn_dsf  del_sf = hgp ? (fn_dsf)GET(hgp, "GdipDeleteStringFormat") : NULL;
        fn_ms   ms    = hgp ? (fn_ms)GET(hgp, "GdipMeasureString") : NULL;
        int st_e0 = -1, st_em1 = -1, st_hi = -1, cp0 = -1, ln0 = -1, cpm1 = -1, lnm1 = -1, cphi = -1, lnhi = -1;
        int w_hi = 0, w_e0 = -1, ts_wider = 0;
        if (gp_up && cre_b && cre_g && del_b && del_g && ff_ss && del_ff && cre_f && del_f && cre_sf && del_sf && ms) {
            void *bmp = NULL, *gfx = NULL, *ff = NULL, *fnt = NULL, *sf_ts = NULL;
            if (cre_b(64, 64, 0, 0x26200A, NULL, &bmp) == 0 && cre_g(bmp, &gfx) == 0 &&
                ff_ss(&ff) == 0 && cre_f(ff, 12.0f, 0, 2 /* UnitPixel */, &fnt) == 0) {
                S127_RECTF r0 = { 0, 0, 0, 0 }, out, out_a, out_as;
                st_e0 = ms(gfx, L"", 0, fnt, &r0, NULL, &out, &cp0, &ln0);
                w_e0 = (out.Width == 0.0f);
                st_em1 = ms(gfx, L"", -1, fnt, &r0, NULL, &out, &cpm1, &lnm1);
                st_hi = ms(gfx, L"Hello", 5, fnt, &r0, NULL, &out, &cphi, &lnhi);
                w_hi = (out.Width > 5.0f && out.Height > 5.0f);
                if (cre_sf(0x00000800 /* StringFormatFlagsMeasureTrailingSpaces */, 0, &sf_ts) == 0) {
                    ms(gfx, L"A", 1, fnt, &r0, sf_ts, &out_a, NULL, NULL);
                    ms(gfx, L"A    ", 5, fnt, &r0, sf_ts, &out_as, NULL, NULL);
                    ts_wider = (out_as.Width > out_a.Width);
                    del_sf(sf_ts);
                }
            }
            if (fnt) del_f(fnt);
            if (ff) del_ff(ff);
            if (gfx) del_g(gfx);
            if (bmp) del_b(bmp);
        }
        g_ret = 1; g_err = 0;
        ROW("e0=%d/%d/%d/w0=%d em1=%d/%d/%d hi=%d/%d/%d/wh=%d ts=%d",
            st_e0, cp0, ln0, w_e0, st_em1, cpm1, lnm1, st_hi, cphi, lnhi, w_hi, ts_wider);
    }

    /* S127-WO-62: GdipCreatePath empty FlattenPath/GetPointCount/GetPathBounds + Line/Bezier/Reset */
    if (CASE("S127-WO-62.gdip_path_empty_flatten_bezier")) {
        typedef int (WINAPI *fn_cp)(int, void **);
        typedef int (WINAPI *fn_dp)(void *);
        typedef int (WINAPI *fn_pc)(void *, int *);
        typedef int (WINAPI *fn_fl)(void *, void *, float);
        typedef int (WINAPI *fn_gb)(void *, S127_RECTF *, void *, void *);
        typedef int (WINAPI *fn_al)(void *, float, float, float, float);
        typedef int (WINAPI *fn_ab)(void *, float, float, float, float, float, float, float, float);
        typedef int (WINAPI *fn_rp)(void *);
        typedef int (WINAPI *fn_ar)(void *, int, int, int, int);
        fn_cp cp = hgp ? (fn_cp)GET(hgp, "GdipCreatePath") : NULL;
        fn_dp dp = hgp ? (fn_dp)GET(hgp, "GdipDeletePath") : NULL;
        fn_pc pc = hgp ? (fn_pc)GET(hgp, "GdipGetPointCount") : NULL;
        fn_fl fl = hgp ? (fn_fl)GET(hgp, "GdipFlattenPath") : NULL;
        fn_gb gb = hgp ? (fn_gb)GET(hgp, "GdipGetPathWorldBounds") : NULL;
        fn_al al = hgp ? (fn_al)GET(hgp, "GdipAddPathLine") : NULL;
        fn_ab ab = hgp ? (fn_ab)GET(hgp, "GdipAddPathBezier") : NULL;
        fn_rp rp = hgp ? (fn_rp)GET(hgp, "GdipResetPath") : NULL;
        fn_ar ar = hgp ? (fn_ar)GET(hgp, "GdipAddPathRectangleI") : NULL;
        int c0 = -1, st_fl0 = -1, st_gb0 = -1, b0_z = 0, c_ln = -1, c_bz = -1, c_fl = -1, c_rst = -1, c_r0 = -1;
        if (gp_up && cp && dp && pc && fl && gb && al && ab && rp && ar) {
            void *p = NULL;
            if (cp(0 /* FillModeAlternate */, &p) == 0 && p) {
                S127_RECTF b = { 9, 9, 9, 9 };
                pc(p, &c0);
                st_fl0 = fl(p, NULL, 0.25f);
                st_gb0 = gb(p, &b, NULL, NULL);
                b0_z = (b.X == 0 && b.Y == 0 && b.Width == 0 && b.Height == 0);

                al(p, 0, 0, 10, 10);
                pc(p, &c_ln);

                rp(p);
                pc(p, &c_rst);

                ab(p, 0, 0, 10, 40, 30, 40, 40, 0);
                pc(p, &c_bz);
                fl(p, NULL, 0.25f);
                pc(p, &c_fl);

                rp(p);
                ar(p, 0, 0, 0, 0);
                pc(p, &c_r0);
                dp(p);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("c0=%d fl0=%d gb0=%d/%d ln=%d rst=%d bz=%d/%d r0=%d",
            c0, st_fl0, st_gb0, b0_z, c_ln, c_rst, c_bz, c_fl > c_bz, c_r0);
    }

    /* S127-WO-63: GDI+ LineBrush 0-rect, HatchBrush invalid style, SetPenDashArray empty/neg */
    if (CASE("S127-WO-63.gdip_brush_pen_degenerate")) {
        typedef int (WINAPI *fn_lb)(const S127_RECTI *, DWORD, DWORD, int, int, void **);
        typedef int (WINAPI *fn_hb)(int, DWORD, DWORD, void **);
        typedef int (WINAPI *fn_db)(void *);
        typedef int (WINAPI *fn_cp)(DWORD, float, int, void **);
        typedef int (WINAPI *fn_dp)(void *);
        typedef int (WINAPI *fn_da)(void *, const float *, int);
        fn_lb lb = hgp ? (fn_lb)GET(hgp, "GdipCreateLineBrushFromRectI") : NULL;
        fn_hb hb = hgp ? (fn_hb)GET(hgp, "GdipCreateHatchBrush") : NULL;
        fn_db db = hgp ? (fn_db)GET(hgp, "GdipDeleteBrush") : NULL;
        fn_cp cp = hgp ? (fn_cp)GET(hgp, "GdipCreatePen1") : NULL;
        fn_dp dp = hgp ? (fn_dp)GET(hgp, "GdipDeletePen") : NULL;
        fn_da da = hgp ? (fn_da)GET(hgp, "GdipSetPenDashArray") : NULL;
        int st_lb0 = -1, st_lbok = -1, st_hb_bad = -1, st_da0 = -1, st_daneg = -1, st_daok = -1;
        if (gp_up && lb && hb && db && cp && dp && da) {
            void *br = NULL, *pen = NULL;
            S127_RECTI r0 = { 0, 0, 0, 10 }, r1 = { 0, 0, 10, 10 };
            float dneg[2] = { -1.0f, 2.0f }, dok[2] = { 2.0f, 1.0f };
            st_lb0 = lb(&r0, 0xFF000000u, 0xFFFFFFFFu, 0, 0, &br); if (br) { db(br); br = NULL; }
            st_lbok = lb(&r1, 0xFF000000u, 0xFFFFFFFFu, 0, 0, &br); if (br) { db(br); br = NULL; }
            st_hb_bad = hb(99, 0xFF000000u, 0xFFFFFFFFu, &br); if (br) { db(br); br = NULL; }
            if (cp(0xFF000000u, 1.0f, 2, &pen) == 0 && pen) {
                st_da0 = da(pen, dok, 0);
                st_daneg = da(pen, dneg, 2);
                st_daok = da(pen, dok, 2);
                dp(pen);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("lb=%d/%d hb=%d da=%d/%d/%d", st_lb0, st_lbok, st_hb_bad, st_da0, st_daneg, st_daok);
    }

    /* S127-WO-64: WIC CreateComponentInfo bad CLSID, CreateStream 0-byte, Palette FixedBW, ColorContext EXIF */
    if (CASE("S127-WO-64.wic_component_stream_palette_cc")) {
        static const GUID clsid_wic = { 0xCACAF262u, 0x9370u, 0x4615u, { 0xA1, 0x3B, 0x9F, 0x55, 0x39, 0xDA, 0x4C, 0x0A } };
        static const GUID iid_wic   = { 0xEC5EC8A9u, 0xC395u, 0x4314u, { 0x9C, 0x77, 0x54, 0xD7, 0xA9, 0x35, 0xFF, 0x70 } };
        static const GUID clsid_bad = { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_cci)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_out)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_stm_mem)(void *, BYTE *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_pal_pre)(void *, DWORD, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_pal_cnt)(void *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cc_exif)(void *, UINT);
        void *fac = NULL, *ci = NULL, *stm = NULL, *pal = NULL, *cc = NULL;
        HRESULT h_ci = E_FAIL, h_s0 = E_FAIL, h_p = E_FAIL, h_cc = E_FAIL;
        UINT pcnt = 0;
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&clsid_wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, &fac)) && fac) {
            BYTE dummy = 0;
            h_ci = ((fn_cci)vtbl_of(fac)[6])(fac, &clsid_bad, &ci);
            if (ci) com_rel(ci);

            if (SUCCEEDED(((fn_out)vtbl_of(fac)[14])(fac, &stm)) && stm) {
                h_s0 = ((fn_stm_mem)vtbl_of(stm)[16])(stm, &dummy, 0);
                com_rel(stm);
            }
            if (SUCCEEDED(((fn_out)vtbl_of(fac)[9])(fac, &pal)) && pal) {
                h_p = ((fn_pal_pre)vtbl_of(pal)[3])(pal, 3 /* WICBitmapPaletteTypeFixedBW */, FALSE);
                if (SUCCEEDED(h_p)) ((fn_pal_cnt)vtbl_of(pal)[8])(pal, &pcnt);
                com_rel(pal);
            }
            if (SUCCEEDED(((fn_out)vtbl_of(fac)[15])(fac, &cc)) && cc) {
                h_cc = ((fn_cc_exif)vtbl_of(cc)[5])(cc, 1 /* sRGB */);
                com_rel(cc);
            }
            com_rel(fac);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("ci=%08lX s0=%08lX pal=%08lX/%u cc=%08lX",
            (unsigned long)h_ci, (unsigned long)h_s0, (unsigned long)h_p, pcnt, (unsigned long)h_cc);
    }

    /* S127-WO-65: DirectWrite FindFamilyName(L"Arial") glyph/table + TextLayout SetMaxWidth(-1)/SetFontSize(0) + Typography */
    if (CASE("S127-WO-65.dwrite_arial_layout_typo")) {
        static const GUID iid_dwf = { 0xB859EE5Au, 0xD838u, 0x4B5Bu, { 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(DWORD, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_col)(void *, void **, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_find)(void *, const WCHAR *, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_fam)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_fnt)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cre_ff)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ggi)(void *, const UINT32 *, UINT32, UINT16 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, const WCHAR *, void *, DWORD, DWORD, DWORD, float, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, const WCHAR *, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_smw)(void *, float);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cty)(void *, void **);
        typedef UINT32  (STDMETHODCALLTYPE *fn_tycnt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cns)(void *, DWORD, const WCHAR *, BOOL, void **);
        fn_dwcf dwcf = hdw ? (fn_dwcf)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *col = NULL, *fam = NULL, *fnt = NULL, *ff = NULL, *tf = NULL, *tl = NULL, *ty = NULL, *ns = NULL;
        BOOL ex_ar = FALSE;
        int gi_ok = 0;
        HRESULT h_mw0 = E_FAIL, h_mwn = E_FAIL, h_ty = E_FAIL, h_ns = E_FAIL;
        UINT32 ty_cnt = 99;
        if (dwcf && SUCCEEDED(dwcf(0, &iid_dwf, &fac)) && fac) {
            if (SUCCEEDED(((fn_get_col)vtbl_of(fac)[3])(fac, &col, FALSE)) && col) {
                UINT32 idx = 0;
                ((fn_find)vtbl_of(col)[5])(col, L"Arial", &idx, &ex_ar);
                if (ex_ar && SUCCEEDED(((fn_get_fam)vtbl_of(col)[4])(col, idx, &fam)) && fam) {
                    if (SUCCEEDED(((fn_get_fnt)vtbl_of(fam)[5])(fam, 0, &fnt)) && fnt) {
                        if (SUCCEEDED(((fn_cre_ff)vtbl_of(fnt)[13])(fnt, &ff)) && ff) {
                            UINT32 cps[2] = { 'A', 'B' };
                            UINT16 gis[2] = { 0, 0 };
                            if (SUCCEEDED(((fn_ggi)vtbl_of(ff)[11])(ff, cps, 2, gis)))
                                gi_ok = (gis[0] != 0 && gis[1] != 0 && gis[0] != gis[1]);
                            com_rel(ff);
                        }
                        com_rel(fnt);
                    }
                    com_rel(fam);
                }
                com_rel(col);
            }
            if (SUCCEEDED(((fn_ctf)vtbl_of(fac)[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                if (SUCCEEDED(((fn_ctl)vtbl_of(fac)[18])(fac, L"Hello", 5, tf, 100.0f, 50.0f, &tl)) && tl) {
                    h_mw0 = ((fn_smw)vtbl_of(tl)[28])(tl, 0.0f);
                    h_mwn = ((fn_smw)vtbl_of(tl)[28])(tl, -1.0f);
                    com_rel(tl);
                }
                com_rel(tf);
            }
            h_ty = ((fn_cty)vtbl_of(fac)[16])(fac, &ty);
            if (SUCCEEDED(h_ty) && ty) {
                ty_cnt = ((fn_tycnt)vtbl_of(ty)[4])(ty);
                com_rel(ty);
            }
            h_ns = ((fn_cns)vtbl_of(fac)[22])(fac, 1 /* NONE */, L"en-us", FALSE, &ns);
            if (ns) com_rel(ns);
            com_rel(fac);
        }
        g_ret = 1; g_err = 0;
        ROW("ar=%d/%d mw=%08lX/%08lX ty=%08lX/%u ns=%08lX",
            ex_ar ? 1 : 0, gi_ok, (unsigned long)h_mw0, (unsigned long)h_mwn,
            (unsigned long)h_ty, (unsigned)ty_cnt, (unsigned long)h_ns);
    }

    if (gp_up && gp_shut) gp_shut(gp_tok);
}

/* ============================================================================
 * GROUP 10: User32 / GDI / Kernel32 / OLE / Advapi / Ntdll / WS2 / CRT Edges (S127-WO-66..78)
 * ============================================================================ */

static int g_mon_cnt;
static BOOL CALLBACK s127_mon_cb(HMONITOR hm, HDC hdc, LPRECT lprc, LPARAM lp)
{
    (void)hm; (void)hdc; (void)lprc; (void)lp;
    g_mon_cnt++;
    return FALSE; /* stop after 1st */
}

static void __cdecl s127_inv_param(const wchar_t *expr, const wchar_t *fn, const wchar_t *file, unsigned int line, uintptr_t res)
{
    (void)expr; (void)fn; (void)file; (void)line; (void)res;
}

static void grp_wo_misc_subsystems(int arg)
{
    (void)arg;

    /* S127-WO-66: User32 ListBox/ComboBox/Static/Button deep edges */
    if (CASE("S127-WO-66.u32_lb_cb_static_btn_edges")) {
        HWND par = make_hidden_wnd(NULL, 0, 0, 300, 200);
        HWND hlb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 100, 100, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND hcb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 110, 0, 100, 100, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND hst = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_ICON, 0, 110, 32, 32, par, NULL, GetModuleHandleW(NULL), NULL);
        int lb_p = -9, lb_e = -9, lb_emp = -9, lb_oob = -9, cb_e = -9, cb_clr = -9, cb_drp = -9, st_eq = 0;
        if (hlb) {
            SendMessageW(hlb, LB_ADDSTRING, 0, (LPARAM)L"Apple");
            SendMessageW(hlb, LB_ADDSTRING, 0, (LPARAM)L"Application");
            lb_p = (int)SendMessageW(hlb, LB_FINDSTRING, (WPARAM)-1, (LPARAM)L"app");
            lb_e = (int)SendMessageW(hlb, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"app");
            lb_emp = (int)SendMessageW(hlb, LB_FINDSTRING, (WPARAM)-1, (LPARAM)L"");
            lb_oob = (int)SendMessageW(hlb, LB_GETTEXTLEN, 99, 0);
            DestroyWindow(hlb);
        }
        if (hcb) {
            SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"One");
            SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"Two");
            cb_e = (int)SendMessageW(hcb, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"TWO");
            SendMessageW(hcb, CB_SETCURSEL, 1, 0);
            cb_clr = (int)SendMessageW(hcb, CB_SETCURSEL, (WPARAM)-1, 0);
            cb_drp = (int)SendMessageW(hcb, CB_GETDROPPEDSTATE, 0, 0);
            DestroyWindow(hcb);
        }
        if (hst) {
            HICON hic = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
            SendMessageW(hst, STM_SETICON, (WPARAM)hic, 0);
            st_eq = ((HICON)SendMessageW(hst, STM_GETICON, 0, 0) == hic);
            DestroyWindow(hst);
        }
        if (par) DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("lb=%d/%d/%d/%d cb=%d/%d/%d st=%d", lb_p, lb_e, lb_emp, lb_oob, cb_e, cb_clr, cb_drp, st_eq);
    }

    /* S127-WO-67: MonitorFromPoint/Rect OOB & empty rect + GetMonitorInfoW cbSize + EnumDisplayMonitors stop */
    if (CASE("S127-WO-67.u32_monitor_from_pt_rect_info")) {
        POINT oob = { 99999, 99999 };
        RECT empty = { 0, 0, 0, 0 };
        HMONITOR m_null = MonitorFromPoint(oob, MONITOR_DEFAULTTONULL);
        HMONITOR m_pri  = MonitorFromPoint(oob, MONITOR_DEFAULTTOPRIMARY);
        HMONITOR m_near = MonitorFromPoint(oob, MONITOR_DEFAULTTONEAREST);
        HMONITOR mr_null = MonitorFromRect(&empty, MONITOR_DEFAULTTONULL);
        HMONITOR mr_pri  = MonitorFromRect(&empty, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi;
        MONITORINFOEXW miex;
        int i_bad = -1, i_ok = -1, i_ex = -1, ed_ret = -1;
        memset(&mi, 0, sizeof mi); mi.cbSize = 16;
        i_bad = GetMonitorInfoW(m_pri, &mi) ? 1 : 0;
        memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
        i_ok = GetMonitorInfoW(m_pri, &mi) ? 1 : 0;
        memset(&miex, 0, sizeof miex); miex.cbSize = sizeof miex;
        i_ex = GetMonitorInfoW(m_pri, (LPMONITORINFO)&miex) ? 1 : 0;
        g_mon_cnt = 0;
        ed_ret = EnumDisplayMonitors(NULL, NULL, s127_mon_cb, 0) ? 1 : 0;
        g_ret = 1; g_err = 0;
        ROW("pt=%d/%d/%d rc=%d/%d mi=%d/%d/%d ed=%d/%d",
            m_null != NULL, m_pri != NULL, m_near != NULL,
            mr_null != NULL, mr_pri != NULL, i_bad, i_ok, i_ex, ed_ret, g_mon_cnt);
    }

    /* S127-WO-68: User32 IsWindowVisible/IsWindowEnabled hierarchy, EnableWindow prev return, GetAncestor(0), GetLastActivePopup(NULL) */
    if (CASE("S127-WO-68.u32_vis_enabled_ancestor_popup")) {
        HWND par = make_hidden_wnd(NULL, 0, 0, 200, 200);
        HWND ch = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, par, NULL, GetModuleHandleW(NULL), NULL);
        int ch_vis_hidpar = IsWindowVisible(ch) ? 1 : 0;
        int e_was_en = EnableWindow(par, FALSE) ? 1 : 0; /* 0 = was enabled */
        int ch_en_dispar = IsWindowEnabled(ch) ? 1 : 0;
        int e_was_dis = EnableWindow(par, TRUE) ? 1 : 0; /* non-zero = was disabled */
        HWND anc0 = GetAncestor(ch, 0);
        HWND anc1 = GetAncestor(ch, GA_PARENT);
        HWND anc2 = GetAncestor(ch, GA_ROOT);
        HWND pop0 = GetLastActivePopup(NULL);
        DestroyWindow(ch);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("vis=%d en=%d/%d/%d anc=%d/%d/%d pop0=%d",
            ch_vis_hidpar, e_was_en, ch_en_dispar, e_was_dis,
            anc0 != NULL, anc1 == par, anc2 == par, pop0 != NULL);
    }

    /* S127-WO-69: GDI CreateBitmap(0,0)/(neg), Get/SetBitmapBits, GetNearestColor(NULL), SetDCBrushColor, Empty Rgn */
    if (CASE("S127-WO-69.gdi_bitmap_dccolor_emptyrgn")) {
        HBITMAP b0 = CreateBitmap(0, 0, 1, 1, NULL);
        HBITMAP bn = CreateBitmap(-1, 4, 1, 1, NULL);
        HDC hdc = CreateCompatibleDC(NULL);
        COLORREF nc_null = GetNearestColor(NULL, 0);
        COLORREF prev_b = SetDCBrushColor(hdc, RGB(10, 20, 30));
        COLORREF cur_b  = GetDCBrushColor(hdc);
        HRGN re = CreateRectRgn(0, 0, 0, 0);
        int pt_e = PtInRegion(re, 0, 0) ? 1 : 0;
        RECT r1 = { 0, 0, 10, 10 };
        int rc_e = RectInRegion(re, &r1) ? 1 : 0;
        int off_e = OffsetRgn(re, 5, 5);
        int b0_ok = (b0 != NULL);
        BITMAP bm;
        int b0_w = -1, b0_h = -1;
        if (b0) {
            if (GetObjectW(b0, sizeof bm, &bm)) { b0_w = bm.bmWidth; b0_h = bm.bmHeight; }
            DeleteObject(b0);
        }
        if (bn) DeleteObject(bn);
        DeleteObject(re);
        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("b0=%d:%d,%d bn=%d nc=%08lX dc=%06lX/%06lX rgn=%d/%d/%d",
            b0_ok, b0_w, b0_h, bn != NULL, (unsigned long)nc_null,
            (unsigned long)(prev_b & 0xFFFFFF), (unsigned long)(cur_b & 0xFFFFFF),
            pt_e, rc_e, off_e);
    }

    /* S127-WO-70: Kernel32 GetTempPathW / GetSystemDirectoryW / GetCurrentDirectoryW shortbuf & SetCurrentDirectoryW(L"") */
    if (CASE("S127-WO-70.k32_dir_queries_shortbuf")) {
        WCHAR b[MAX_PATH], sm[4];
        DWORD l_tp, l_tps, l_sd, l_sds, l_cd, l_cds, e_emp = S127_SENTINEL;
        int o_emp;
        char s1[16];
        l_tp  = GetTempPathW(MAX_PATH, b);
        l_tps = GetTempPathW(2, sm);
        l_sd  = GetSystemDirectoryW(b, MAX_PATH);
        l_sds = GetSystemDirectoryW(sm, 0);
        l_cd  = GetCurrentDirectoryW(MAX_PATH, b);
        l_cds = GetCurrentDirectoryW(0, NULL);
        SetLastError(S127_SENTINEL);
        o_emp = SetCurrentDirectoryW(L"") ? 1 : 0;
        e_emp = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("tp=%d sd=%d cd=%d emp=%d/%s",
            (l_tps == l_tp + 1), (l_sds == l_sd + 1), (l_cds == l_cd + 1), o_emp, fmt_err(e_emp, s1));
    }

    /* S127-WO-71: MultiByteToWideChar / WideCharToMultiByte CP1252 lpUsedDefaultChar, UTF8 forbidden, bad CP, cb=0 */
    if (CASE("S127-WO-71.k32_cp_mbwc_edges")) {
        int r_cb0, r_badcp, r_u8def, r_1252;
        DWORD e_cb0, e_badcp, e_u8def;
        BOOL used = FALSE;
        WCHAR wb[8], snow[2] = { 0x2603, 0 };
        char ab[8];
        char s1[16], s2[16], s3[16];

        SetLastError(S127_SENTINEL);
        r_cb0 = MultiByteToWideChar(CP_UTF8, 0, "abc", 0, wb, 8);
        e_cb0 = GetLastError();

        SetLastError(S127_SENTINEL);
        r_badcp = MultiByteToWideChar(99999, 0, "abc", 3, wb, 8);
        e_badcp = GetLastError();

        SetLastError(S127_SENTINEL);
        r_u8def = WideCharToMultiByte(CP_UTF8, 0, snow, 1, ab, 8, NULL, &used);
        e_u8def = GetLastError();

        used = FALSE;
        r_1252 = WideCharToMultiByte(1252, 0, snow, 1, ab, 8, "?", &used);
        g_ret = 1; g_err = 0;
        ROW("cb0=%d/%s badcp=%d/%s u8def=%d/%s cp1252=%d/%d/%c",
            r_cb0, fmt_err(e_cb0, s1), r_badcp, fmt_err(e_badcp, s2),
            r_u8def, fmt_err(e_u8def, s3), r_1252, used ? 1 : 0, (r_1252 > 0 ? ab[0] : '!'));
    }

    /* S127-WO-72: GetFileAttributesW(L""/NULL), CompareFileTime, FileTimeToDosDateTime pre-1980 & SystemTimeToFileTime invalid */
    if (CASE("S127-WO-72.k32_fileattr_dosdatetime_systime")) {
        DWORD a_emp, e_emp, a_nul, e_nul;
        FILETIME ft1 = { 100, 1 }, ft2 = { 200, 1 }, ft_out;
        SYSTEMTIME st;
        WORD ddate = 0, dtime = 0;
        int d_pre, d_1980, st_feb29, st_h24;
        char s1[16], s2[16];

        SetLastError(S127_SENTINEL); a_emp = GetFileAttributesW(L""); e_emp = GetLastError();
        SetLastError(S127_SENTINEL); a_nul = GetFileAttributesW(NULL); e_nul = GetLastError();

        memset(&st, 0, sizeof st); st.wYear = 1979; st.wMonth = 12; st.wDay = 31;
        SystemTimeToFileTime(&st, &ft_out);
        d_pre = FileTimeToDosDateTime(&ft_out, &ddate, &dtime) ? 1 : 0;

        st.wYear = 1980; st.wMonth = 1; st.wDay = 1; st.wSecond = 3;
        SystemTimeToFileTime(&st, &ft_out);
        d_1980 = FileTimeToDosDateTime(&ft_out, &ddate, &dtime) ? 1 : 0;

        memset(&st, 0, sizeof st); st.wYear = 2025; st.wMonth = 2; st.wDay = 29;
        st_feb29 = SystemTimeToFileTime(&st, &ft_out) ? 1 : 0;
        st.wMonth = 1; st.wDay = 1; st.wHour = 24;
        st_h24 = SystemTimeToFileTime(&st, &ft_out) ? 1 : 0;
        g_ret = 1; g_err = 0;
        ROW("emp=%lX/%s nul=%lX/%s cmp=%ld/%ld/%ld dos=%d/%d:%04X,%04X st=%d/%d",
            (unsigned long)a_emp, fmt_err(e_emp, s1), (unsigned long)a_nul, fmt_err(e_nul, s2),
            (long)CompareFileTime(&ft1, &ft1), (long)CompareFileTime(&ft1, &ft2), (long)CompareFileTime(&ft2, &ft1),
            d_pre, d_1980, (unsigned)ddate, (unsigned)dtime, st_feb29, st_h24);
    }

    /* S127-WO-73: OLE32 CoTaskMemAlloc(0)/Realloc(NULL)/Realloc(0)/Free(NULL), IIDFromString(NULL), CreateOleAdviseHolder */
    if (CASE("S127-WO-73.ole32_taskmem_iid_advise")) {
        void *p0 = CoTaskMemAlloc(0);
        void *p1 = CoTaskMemRealloc(NULL, 16);
        void *p2 = p1 ? CoTaskMemRealloc(p1, 0) : (void *)1;
        GUID g;
        HRESULT h_iid0 = IIDFromString(NULL, &g);
        IOleAdviseHolder *oah = NULL;
        IDataAdviseHolder *dah = NULL;
        HRESULT h_oah = CreateOleAdviseHolder(&oah);
        HRESULT h_dah = CreateDataAdviseHolder(&dah);
        int p0_nn = (p0 != NULL), p1_nn = (p1 != NULL), p2_null = (p2 == NULL);
        if (p0) CoTaskMemFree(p0);
        CoTaskMemFree(NULL);
        if (oah) com_rel(oah);
        if (dah) com_rel(dah);
        g_ret = 1; g_err = 0;
        ROW("tm=%d/%d/%d iid0=%08lX oah=%08lX dah=%08lX",
            p0_nn, p1_nn, p2_null, (unsigned long)h_iid0, (unsigned long)h_oah, (unsigned long)h_dah);
    }

    /* S127-WO-74: OLEAUT32 SafeArray NULL queries, SysStringLen(NULL), VarParseNumFromStr & VarDateFromStr invalid */
    if (CASE("S127-WO-74.oleaut_sa_null_parsenum_date")) {
        UINT d0 = SafeArrayGetDim(NULL);
        UINT e0 = SafeArrayGetElemsize(NULL);
        UINT l0 = SysStringLen(NULL);
        UINT bl0 = SysStringByteLen(NULL);
        SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 0);
        void *pv = NULL;
        HRESULT h_acc = sa ? SafeArrayAccessData(sa, &pv) : E_FAIL;
        NUMPARSE np;
        BYTE digs[32];
        HRESULT h_np1, h_np_emp, h_dt_bad;
        DATE dt = 0;
        if (sa && SUCCEEDED(h_acc)) SafeArrayUnaccessData(sa);
        if (sa) SafeArrayDestroy(sa);
        SysFreeString(NULL);

        memset(&np, 0, sizeof np);
        np.cDig = 32;
        np.dwInFlags = NUMPRS_STD;
        h_np1 = VarParseNumFromStr(L"  -1,234.56 ", 0x0409, 0, &np, digs);
        np.cDig = 32;
        h_np_emp = VarParseNumFromStr(L"", 0x0409, 0, &np, digs);
        h_dt_bad = VarDateFromStr(L"not-a-date", 0x0409, 0, &dt);
        g_ret = 1; g_err = 0;
        ROW("null=%u/%u/%u/%u sa0=%08lX np=%08lX/%d/%d emp=%08lX dt=%08lX",
            d0, e0, l0, bl0, (unsigned long)h_acc,
            (unsigned long)h_np1, (int)np.cDig, (int)np.nPwr10,
            (unsigned long)h_np_emp, (unsigned long)h_dt_bad);
    }

    /* S127-WO-75: Advapi32 AllocateAndInitializeSid >8, EqualPrefixSid, CreateWellKnownSid size-query/unknown, SD bad rev */
    if (CASE("S127-WO-75.advapi_sid_prefix_wellknown_sd")) {
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID s_bad = NULL, s1 = NULL, s2 = NULL;
        DWORD e_bad, e_wkq, e_wku, e_sd;
        int o_bad, o_pfx = -1, o_wkq, o_wku, o_wkok = -1, o_iswk = -1, o_sd;
        BYTE wkbuf[64];
        DWORD wkcb = 0;
        SECURITY_DESCRIPTOR sd;
        char s1e[16], s2e[16], s3e[16], s4e[16];

        SetLastError(S127_SENTINEL);
        o_bad = AllocateAndInitializeSid(&nt, 9, 1, 2, 3, 4, 5, 6, 7, 8, &s_bad) ? 1 : 0;
        e_bad = GetLastError();
        if (s_bad) FreeSid(s_bad);

        AllocateAndInitializeSid(&nt, 2, 32, 544, 0, 0, 0, 0, 0, 0, &s1);
        AllocateAndInitializeSid(&nt, 2, 32, 545, 0, 0, 0, 0, 0, 0, &s2);
        if (s1 && s2) o_pfx = EqualPrefixSid(s1, s2) ? 1 : 0;
        if (s1) FreeSid(s1);
        if (s2) FreeSid(s2);

        SetLastError(S127_SENTINEL);
        o_wkq = CreateWellKnownSid(WinWorldSid, NULL, NULL, &wkcb) ? 1 : 0;
        e_wkq = GetLastError();

        if (wkcb <= sizeof wkbuf) {
            o_wkok = CreateWellKnownSid(WinWorldSid, NULL, wkbuf, &wkcb) ? 1 : 0;
            if (o_wkok) o_iswk = IsWellKnownSid(wkbuf, WinWorldSid) ? 1 : 0;
        }

        wkcb = sizeof wkbuf;
        SetLastError(S127_SENTINEL);
        o_wku = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)999, NULL, wkbuf, &wkcb) ? 1 : 0;
        e_wku = GetLastError();

        SetLastError(S127_SENTINEL);
        o_sd = InitializeSecurityDescriptor(&sd, 2) ? 1 : 0;
        e_sd = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s pfx=%d wkq=%d/%s/%lu ok=%d/%d wku=%d/%s sd=%d/%s",
            o_bad, fmt_err(e_bad, s1e), o_pfx, o_wkq, fmt_err(e_wkq, s2e), (unsigned long)wkcb,
            o_wkok, o_iswk, o_wku, fmt_err(e_wku, s3e), o_sd, fmt_err(e_sd, s4e));
    }

    /* S127-WO-76: Ntdll RtlAnsiStringToUnicodeString shortbuf, RtlUpcase/DowncaseUnicodeChar, RtlIntegerToUnicodeString, RtlUnicodeStringToInteger */
    if (CASE("S127-WO-76.ntdll_rtl_string_int_conv")) {
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } AStr;
        typedef void (WINAPI *fn_ius)(UStr *, LPCWSTR);
        typedef void (WINAPI *fn_ias)(AStr *, const char *);
        typedef NTS  (WINAPI *fn_a2u)(UStr *, const AStr *, BOOLEAN);
        typedef WCHAR (WINAPI *fn_uc)(WCHAR);
        typedef NTS  (WINAPI *fn_i2u)(ULONG, ULONG, UStr *);
        typedef NTS  (WINAPI *fn_u2i)(const UStr *, ULONG, ULONG *);
        fn_ius ius = g_nt ? (fn_ius)GET(g_nt, "RtlInitUnicodeString") : NULL;
        fn_ias ias = g_nt ? (fn_ias)GET(g_nt, "RtlInitAnsiString") : NULL;
        fn_a2u a2u = g_nt ? (fn_a2u)GET(g_nt, "RtlAnsiStringToUnicodeString") : NULL;
        fn_uc  upc = g_nt ? (fn_uc)GET(g_nt, "RtlUpcaseUnicodeChar") : NULL;
        fn_uc  dnc = g_nt ? (fn_uc)GET(g_nt, "RtlDowncaseUnicodeChar") : NULL;
        fn_i2u i2u = g_nt ? (fn_i2u)GET(g_nt, "RtlIntegerToUnicodeString") : NULL;
        fn_u2i u2i = g_nt ? (fn_u2i)GET(g_nt, "RtlUnicodeStringToInteger") : NULL;
        NTS s_sh = -1, s_b3 = -1, s_hex = -1, s_bin = -1, s_neg = -1;
        ULONG v_hex = 0, v_bin = 0, v_neg = 0;
        WCHAR u_ss = 0, u_e = 0, d_e = 0;
        if (ius && ias && a2u && upc && dnc && i2u && u2i) {
            AStr a;
            UStr u;
            WCHAR small_b[2], big_b[32];
            ias(&a, "HelloWorld");
            u.Length = 0; u.MaximumLength = sizeof small_b; u.Buffer = small_b;
            s_sh = a2u(&u, &a, FALSE);

            u_ss = upc(0x00DF); /* sharp s stays 0x00DF */
            u_e  = upc(0x00E9); /* e-acute -> 0x00C9 */
            d_e  = dnc(0x00C9); /* E-acute -> 0x00E9 */

            u.Length = 0; u.MaximumLength = sizeof big_b; u.Buffer = big_b;
            s_b3 = i2u(42, 3 /* invalid base */, &u);

            ius(&u, L"0x1A"); s_hex = u2i(&u, 0, &v_hex);
            ius(&u, L"0b101"); s_bin = u2i(&u, 0, &v_bin);
            ius(&u, L"  -42"); s_neg = u2i(&u, 10, &v_neg);
        }
        g_ret = 1; g_err = 0;
        ROW("sh=%08lX uc=%04X/%04X/%04X b3=%08lX u2i=%08lX:%lu,%08lX:%lu,%08lX:%ld",
            (unsigned long)s_sh, (unsigned)u_ss, (unsigned)u_e, (unsigned)d_e,
            (unsigned long)s_b3, (unsigned long)s_hex, (unsigned long)v_hex,
            (unsigned long)s_bin, (unsigned long)v_bin, (unsigned long)s_neg, (long)(int)v_neg);
    }

    /* S127-WO-77: WS2_32 WSAEnumProtocolsW size-query, getprotobyname, getservbyname, WSAStringToAddressW, bad sock */
    if (CASE("S127-WO-77.ws2_enumproto_serv_strtoaddr")) {
        WSADATA wd;
        int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wd) == 0);
        int ep_r = -9, ep_e = 0, p_tcp = -1, p_unk = -1, sv_http = -1, sv_unk = -1, s2a_ok = -1, s2a_bad = -1, gs_bad = -1;
        DWORD len = 0;
        if (wsa_ok) {
            struct protoent *pe;
            struct servent *se;
            struct sockaddr_in sin;
            INT sinlen = sizeof sin;
            WCHAR addr_ok[] = L"127.0.0.1:8080";
            WCHAR addr_bad[] = L"999.999.999.999";
            int opt = 0, optlen = sizeof opt;

            ep_r = WSAEnumProtocolsW(NULL, NULL, &len);
            ep_e = WSAGetLastError();

            pe = getprotobyname("tcp"); p_tcp = pe ? pe->p_proto : -1;
            pe = getprotobyname("nosuchproto_s127"); p_unk = (pe != NULL);

            se = getservbyname("http", "tcp"); sv_http = se ? (int)ntohs((u_short)se->s_port) : -1;
            se = getservbyname("nosuchsvc_s127", NULL); sv_unk = (se != NULL);

            memset(&sin, 0, sizeof sin);
            s2a_ok = (WSAStringToAddressW(addr_ok, AF_INET, NULL, (struct sockaddr *)&sin, &sinlen) == 0 &&
                      ntohs(sin.sin_port) == 8080);
            sinlen = sizeof sin;
            s2a_bad = (WSAStringToAddressW(addr_bad, AF_INET, NULL, (struct sockaddr *)&sin, &sinlen) == 0);

            getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_TYPE, (char *)&opt, &optlen);
            gs_bad = WSAGetLastError();
            WSACleanup();
        }
        g_ret = 1; g_err = 0;
        ROW("ep=%d/%d/%d proto=%d/%d serv=%d/%d s2a=%d/%d gs=%d",
            ep_r, ep_e, len > 0, p_tcp, p_unk, sv_http, sv_unk, s2a_ok, s2a_bad, gs_bad);
    }

    /* S127-WO-78: MSVCRT/UCRT _wsplitpath_s ERANGE, wcsncpy_s(_TRUNCATE), swscanf %n, wcstoll ERANGE */
    if (CASE("S127-WO-78.crt_splitpath_wcsncpy_s_wcstoll")) {
        _invalid_parameter_handler prev_iph = _set_invalid_parameter_handler(s127_inv_param);
        WCHAR drv[2], dir[8], fn[8], ext[8], dst[4];
        errno_t e_sp, e_tr;
        int n_sc = -1, v_sc = -1, r_sc = -1;
        long long ovf;
        int e_ovf;
        char d_tr[8] = "";

        e_sp = _wsplitpath_s(L"C:\\longdir\\filename.txt", drv, 2, dir, 8, fn, 8, ext, 8);
        dst[0] = 0;
        e_tr = wcsncpy_s(dst, 4, L"ABCDEF", _TRUNCATE);
        w_to_ascii(dst, d_tr, sizeof d_tr);

        r_sc = swscanf(L"123abc", L"%d%n", &v_sc, &n_sc);
        errno = 0;
        ovf = wcstoll(L"999999999999999999999999999", NULL, 10);
        e_ovf = errno;
        _set_invalid_parameter_handler(prev_iph);
        g_ret = 1; g_err = 0;
        ROW("sp=%d tr=%d/%s sc=%d/%d/%d ovf=%d/%d",
            (int)e_sp, (int)e_tr, d_tr, r_sc, v_sc, n_sc, ovf == LLONG_MAX, e_ovf);
    }
}

static const Group g_groups[] = {
    { "env",               grp_env,                  0, 0, 15000 },
    { "rp_s126",           grp_rp_s126,              0, 0, 20000 },
    { "wo_comctl32",       grp_wo_comctl32,          0, 0, 20000 },
    { "wo_richedit",       grp_wo_richedit,          0, 0, 20000 },
    { "wo_shell_shlwapi",  grp_wo_shell_shlwapi,     0, 0, 20000 },
    { "wo_crypto_sec",     grp_wo_crypto_sec,        0, 0, 20000 },
    { "wo_winmm_msacm",    grp_wo_winmm_msacm,       0, 0, 20000 },
    { "wo_msi_ver_setup",  grp_wo_msi_ver_setup,     0, 0, 20000 },
    { "wo_k32_core",       grp_wo_k32_core,          0, 0, 20000 },
    { "wo_url_net_parse",  grp_wo_url_net_parse,     0, 0, 20000 },
    { "wo_gdip_wic_dw",    grp_wo_gdip_wic_dwrite,   0, 0, 20000 },
    { "wo_misc_subsys",    grp_wo_misc_subsystems,   0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s127");
}
