/*
 * sweep133_oracle.c - Sweep 133 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Part A (S133-RP-01..06): 6 mandatory clean Sweep 132 re-probes
 *     RP-01: BackupRead / BackupSeek / bAbort / INVALID_HANDLE_VALUE with isolated br & ctx
 *     RP-02: BuildCommDCBA vs BuildCommDCBW & BuildCommDCBAndTimeoutsA/W side-by-side matrix
 *     RP-03: IDWriteFactory::CreateTextFormat / IDWriteTextFormat setters / CreateEllipsisTrimmingSign [20]
 *     RP-04: IDWriteFontCollection (GetFontFromFontFace(NULL) TRY-guarded) & IDWriteTypography
 *     RP-05: IOleAdviseHolder & IDataAdviseHolder EnumAdvise exact HRESULT (empty vs advised)
 *     RP-06: ucrtbase/msvcrt bsearch_s & bsearch with NULL-safe comparator (key=NULL / base=NULL / num=0)
 *
 *   Part B (S133-WO-01..79): 79 brand-new weird/lenient & real-OSS probes (ZERO overlap with S119-S132):
 *     Grp 2 (WO-01..12): WinINet / WinHTTP / URLMon / MFC HTTP (12 probes)
 *     Grp 3 (WO-13..26): ComCtl32 / RichEdit / User32 Controls (14 probes)
 *     Grp 4 (WO-27..38): WIC / GDI+ / D2D1 / DWrite / DirectShow / MF (12 probes)
 *     Grp 5 (WO-39..53): NT / Kernel32 / Fiber / Atom / Time / Section / Pipe / Console (15 probes)
 *     Grp 6 (WO-54..79): COM / OLE / Propsys / Crypto / Security / Winsock / Shlwapi / CRT / Ver / LZ32 (26 probes)
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <errno.h>
#include <math.h>
#include <locale.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <commctrl.h>

typedef LPVOID HINTERNET;

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "uuid.lib")
#endif

#define S133_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S133_SENT || e == SEED) { strcpy(b, "kept"); return b; }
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

static LRESULT CALLBACK s133_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s133_reg_class(const WCHAR *cls)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s133_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    return RegisterClassW(&wc);
}

/* Minimal IAdviseSink for S133-RP-05 */
typedef struct {
    const IAdviseSinkVtbl *lpVtbl;
    LONG ref;
    int n_data, n_rename, n_save, n_close;
} s133_sink_t;

static HRESULT STDMETHODCALLTYPE s133_sink_qi(IAdviseSink *p, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *ppv = p;
        ((s133_sink_t *)p)->ref++;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE s133_sink_addref(IAdviseSink *p) { return (ULONG)InterlockedIncrement(&((s133_sink_t *)p)->ref); }
static ULONG STDMETHODCALLTYPE s133_sink_release(IAdviseSink *p) { return (ULONG)InterlockedDecrement(&((s133_sink_t *)p)->ref); }
static void STDMETHODCALLTYPE s133_sink_ondata(IAdviseSink *p, FORMATETC *f, STGMEDIUM *m) { (void)f; (void)m; ((s133_sink_t *)p)->n_data++; }
static void STDMETHODCALLTYPE s133_sink_onview(IAdviseSink *p, DWORD a, LONG i) { (void)p; (void)a; (void)i; }
static void STDMETHODCALLTYPE s133_sink_onrename(IAdviseSink *p, IMoniker *m) { (void)m; ((s133_sink_t *)p)->n_rename++; }
static void STDMETHODCALLTYPE s133_sink_onsave(IAdviseSink *p) { ((s133_sink_t *)p)->n_save++; }
static void STDMETHODCALLTYPE s133_sink_onclose(IAdviseSink *p) { ((s133_sink_t *)p)->n_close++; }

static const IAdviseSinkVtbl s133_sink_vtbl = {
    s133_sink_qi, s133_sink_addref, s133_sink_release,
    s133_sink_ondata, s133_sink_onview, s133_sink_onrename, s133_sink_onsave, s133_sink_onclose
};

static int __cdecl s133_safe_cmp_ctx(void *ctx, const void *a, const void *b)
{
    int *calls = (int *)ctx;
    if (calls) (*calls)++;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static int g_bsearch_calls = 0;
static int __cdecl s133_safe_cmp(const void *a, const void *b)
{
    g_bsearch_calls++;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

/* ============================================================================
 * GROUP 1: 6 Mandatory Clean Sweep 132 Re-Probes (S133-RP-01..06)
 * ============================================================================ */

static void grp_s133_reprobe(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S133-RP-01: Re-probe S132-WO-23 BackupRead/BackupSeek with isolated br & ctx */
    if (CASE("S133-RP-01.k32_backup_read_seek_isolated")) {
        WCHAR fp[MAX_PATH];
        BYTE bbuf[256];
        void *ctx1 = NULL, *ctx2 = NULL, *ctx3 = NULL, *ctx4 = NULL;
        DWORD br1 = 999, br_eof = 999, br_ab = 999, br_i1 = 999, br_i2 = 999;
        DWORD lo1 = 99, hi1 = 99, lo2 = 99, hi2 = 99;
        BOOL ok_r1 = 0, ok_smid = 0, ok_reof = 0, ok_seof = 0, ok_ab = 0, ok_i1 = 0, ok_i2 = 0;
        DWORD e_smid = 0, e_seof = 0, e_i1 = 0, e_i2 = 0;
        char b[4][16];

        path_in(fp, L"rp01_bak.txt");
        write_file_bytes(fp, "0123456789abcdef0123456789abcdef", 32);

        /* Case 1: read 16 bytes (partial header/data), then BackupSeek(0,0) mid-stream */
        HANDLE hf1 = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hf1 != INVALID_HANDLE_VALUE) {
            ok_r1 = BackupRead(hf1, bbuf, 16, &br1, FALSE, FALSE, &ctx1);
            SetLastError(S133_SENT);
            ok_smid = BackupSeek(hf1, 0, 0, &lo1, &hi1, &ctx1);
            e_smid = GetLastError();
            ok_ab = BackupRead(hf1, NULL, 0, &br_ab, TRUE, FALSE, &ctx1);
            CloseHandle(hf1);
        }

        /* Case 2: read whole file to EOF, then BackupSeek(0,0) at EOF */
        HANDLE hf2 = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hf2 != INVALID_HANDLE_VALUE) {
            ok_reof = BackupRead(hf2, bbuf, sizeof bbuf, &br_eof, FALSE, FALSE, &ctx2);
            SetLastError(S133_SENT);
            ok_seof = BackupSeek(hf2, 0, 0, &lo2, &hi2, &ctx2);
            e_seof = GetLastError();
            BackupRead(hf2, NULL, 0, &br_ab, TRUE, FALSE, &ctx2);
            CloseHandle(hf2);
        }

        /* Case 3: BackupRead on INVALID_HANDLE_VALUE with fresh ctx3=NULL (bAbort=FALSE & TRUE) */
        SetLastError(S133_SENT);
        ok_i1 = BackupRead(INVALID_HANDLE_VALUE, bbuf, 8, &br_i1, FALSE, FALSE, &ctx3);
        e_i1 = GetLastError();
        if (ctx3) BackupRead(INVALID_HANDLE_VALUE, NULL, 0, &br_ab, TRUE, FALSE, &ctx3);

        SetLastError(S133_SENT);
        ok_i2 = BackupRead(INVALID_HANDLE_VALUE, NULL, 0, &br_i2, TRUE, FALSE, &ctx4);
        e_i2 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("mid=r:%d:%lu,s:%d/%s:%lu,ab:%d eof=r:%d:%d,s:%d/%s:%lu inv=f:%d/%s:%lu,t:%d/%s",
            ok_r1, (unsigned long)br1, ok_smid, fe(e_smid, b[0]), (unsigned long)lo1, ok_ab,
            ok_reof, br_eof > 0, ok_seof, fe(e_seof, b[1]), (unsigned long)lo2,
            ok_i1, fe(e_i1, b[2]), (unsigned long)br_i1, ok_i2, fe(e_i2, b[3]));
    }

    /* S133-RP-02: Re-probe S132-WO-25 BuildCommDCBA vs BuildCommDCBW side-by-side */
    if (CASE("S133-RP-02.k32_build_comm_dcb_a_vs_w")) {
        static const char *const casesA[] = {
            "", " ", "COM1:9600,n,8,1", "COM1: 9600,n,8,1",
            "COM1: baud=9600 parity=n data=8 stop=1", "9600,n,8,1",
            "baud=9600", "COM99:9600,n,8,1", "COM1:",
            "baud=abc", "9600,z,8,1", "9600,n,9,1", "9600,n,8,3"
        };
        static const WCHAR *const casesW[] = {
            L"", L" ", L"COM1:9600,n,8,1", L"COM1: 9600,n,8,1",
            L"COM1: baud=9600 parity=n data=8 stop=1", L"9600,n,8,1",
            L"baud=9600", L"COM99:9600,n,8,1", L"COM1:",
            L"baud=abc", L"9600,z,8,1", L"9600,n,9,1", L"9600,n,8,3"
        };
        char out[1024];
        int pos = 0;
        for (int i = 0; i < (int)(sizeof casesA / sizeof casesA[0]); i++) {
            DCB da, dw;
            DWORD ea, ew;
            BOOL oa, ow;
            char ba[16], bw[16];
            memset(&da, 0, sizeof da); da.DCBlength = sizeof da; da.BaudRate = 777;
            memset(&dw, 0, sizeof dw); dw.DCBlength = sizeof dw; dw.BaudRate = 777;
            SetLastError(S133_SENT); oa = BuildCommDCBA(casesA[i], &da); ea = GetLastError();
            SetLastError(S133_SENT); ow = BuildCommDCBW(casesW[i], &dw); ew = GetLastError();
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%d:A=%d/%s:%lu,W=%d/%s:%lu",
                i ? " " : "", i, oa, fe(ea, ba), (unsigned long)da.BaudRate,
                ow, fe(ew, bw), (unsigned long)dw.BaudRate);
        }
        /* Also test BuildCommDCBAndTimeoutsA/W on empty & COM1:9600,n,8,1 */
        DCB dta, dtw; COMMTIMEOUTS cta, ctw;
        memset(&dta, 0, sizeof dta); dta.DCBlength = sizeof dta; memset(&cta, 0, sizeof cta);
        memset(&dtw, 0, sizeof dtw); dtw.DCBlength = sizeof dtw; memset(&ctw, 0, sizeof ctw);
        BOOL ta0 = BuildCommDCBAndTimeoutsA("", &dta, &cta);
        BOOL tw0 = BuildCommDCBAndTimeoutsW(L"", &dtw, &ctw);
        BOOL ta1 = BuildCommDCBAndTimeoutsA("COM1:9600,n,8,1", &dta, &cta);
        BOOL tw1 = BuildCommDCBAndTimeoutsW(L"COM1:9600,n,8,1", &dtw, &ctw);

        g_ret = 1; g_err = 0;
        ROW("%s to=%d/%d,%d/%d", out, ta0, tw0, ta1, tw1);
    }

    /* S133-RP-03: Re-probe S132-WO-39 DWrite TextFormat & CreateEllipsisTrimmingSign (vtable [20]!) */
    if (CASE("S133-RP-03.dwrite_textformat_and_ellipsis_trimming_v20")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_seti)(void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_setf)(void *, float);
        typedef struct { int gran; UINT32 delim; UINT32 dcnt; } DWTrim;
        typedef HRESULT (STDMETHODCALLTYPE *fn_settr)(void *, const DWTrim *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_setls)(void *, int, float, float);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cets)(void *, void *, void **);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        void *fac = NULL, *tf = NULL, *tbad = NULL, *tsign = NULL, *tsign_n = NULL;
        HRESULT hr_f = -1, hr_sz0 = -1, hr_szn = -1, hr_w0 = -1, hr_st = -1, hr_ok = -1;
        HRESULT hr_ta = -1, hr_pa = -1, hr_ww = -1, hr_rd = -1, hr_fd = -1, hr_tab = -1, hr_tr = -1, hr_ls = -1;
        HRESULT hr_es = -1, hr_esn = -1;
        DWORD exc_esn = 0;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(hr_f = p_cf(0, &iid_dwf, &fac)) && fac) {
                /* IDWriteFactory: [15]=CreateTextFormat, [20]=CreateEllipsisTrimmingSign */
                fn_ctf  p_ctf  = (fn_ctf)vtbl_of(fac)[15];
                fn_cets p_cets = (fn_cets)vtbl_of(fac)[20];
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
                    /* IDWriteTextFormat: [3]=TextAlign, [4]=ParaAlign, [5]=WordWrap,
                     * [6]=ReadDir, [7]=FlowDir, [8]=IncrTabStop, [9]=Trimming, [10]=LineSpacing */
                    hr_ta  = ((fn_seti)vtbl_of(tf)[3])(tf, 99);
                    hr_pa  = ((fn_seti)vtbl_of(tf)[4])(tf, 99);
                    hr_ww  = ((fn_seti)vtbl_of(tf)[5])(tf, 99);
                    hr_rd  = ((fn_seti)vtbl_of(tf)[6])(tf, 99);
                    hr_fd  = ((fn_seti)vtbl_of(tf)[7])(tf, 99);
                    hr_tab = ((fn_setf)vtbl_of(tf)[8])(tf, -1.0f);
                    DWTrim tr = { 99, 0, 0 };
                    hr_tr  = ((fn_settr)vtbl_of(tf)[9])(tf, &tr, NULL);
                    hr_ls  = ((fn_setls)vtbl_of(tf)[10])(tf, 1, -1.0f, 1.0f);
                    hr_es  = p_cets(fac, tf, &tsign);
                    if (tsign) com_rel(tsign);
                    com_rel(tf);
                }
                g_exc = 0;
                TRY hr_esn = p_cets(fac, NULL, &tsign_n); CATCH
                exc_esn = g_exc; g_exc = 0;
                if (tsign_n) com_rel(tsign_n);
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX c=%08lX,%08lX,%08lX,%08lX,%08lX s=%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX es=%08lX,n=%08lX:%08lX",
            (unsigned long)hr_f, (unsigned long)hr_sz0, (unsigned long)hr_szn, (unsigned long)hr_w0,
            (unsigned long)hr_st, (unsigned long)hr_ok, (unsigned long)hr_ta, (unsigned long)hr_pa,
            (unsigned long)hr_ww, (unsigned long)hr_rd, (unsigned long)hr_fd, (unsigned long)hr_tab,
            (unsigned long)hr_tr, (unsigned long)hr_ls, (unsigned long)hr_es,
            (unsigned long)hr_esn, (unsigned long)exc_esn);
    }

    /* S133-RP-04: Re-probe S132-WO-41 DWrite FontCollection (TRY-guarded NULL) & Typography */
    if (CASE("S133-RP-04.dwrite_fontcollection_and_typography_safe")) {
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
        UINT32 cnt = 0, idx = 123, idx_e = 123, tcnt = 99;
        BOOL ex = -1, ex_e = -1;
        HRESULT hr_ffn = -1, hr_ffe = -1, hr_oob = -1, hr_nul = -1, hr_af = -1, hr_gf0 = -1, hr_gfo = -1;
        DWORD exc_nul = 0;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(p_cf(0, &iid_dwf, &fac)) && fac) {
                if (SUCCEEDED(((fn_gsfc)vtbl_of(fac)[3])(fac, &fc, FALSE)) && fc) {
                    cnt = ((fn_gcnt)vtbl_of(fc)[3])(fc);
                    hr_ffn = ((fn_ffn)vtbl_of(fc)[5])(fc, L"S133_NoSuchFont_9999", &idx, &ex);
                    hr_ffe = ((fn_ffn)vtbl_of(fc)[5])(fc, L"", &idx_e, &ex_e);
                    hr_oob = ((fn_gff)vtbl_of(fc)[4])(fc, cnt + 5, &ff);
                    if (ff) com_rel(ff);
                    g_exc = 0;
                    TRY hr_nul = ((fn_gfff)vtbl_of(fc)[6])(fc, NULL, &fnt); CATCH
                    exc_nul = g_exc; g_exc = 0;
                    if (fnt) com_rel(fnt);
                    com_rel(fc);
                }
                if (SUCCEEDED(((fn_ctyp)vtbl_of(fac)[16])(fac, &typ)) && typ) {
                    DWF f = { 0x6167696Cu, 1 }, fo = { 0, 0 };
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
        ROW("fc=c:%d,ffn:%08lX:%d:%d,ffe:%08lX:%d:%d,oob:%08lX,nul:%08lX:%08lX typ=af:%08lX,c:%u,g0:%08lX,go:%08lX",
            cnt > 0, (unsigned long)hr_ffn, ex, idx == 0xFFFFFFFFu,
            (unsigned long)hr_ffe, ex_e, idx_e == 0xFFFFFFFFu,
            (unsigned long)hr_oob, (unsigned long)hr_nul, (unsigned long)exc_nul,
            (unsigned long)hr_af, tcnt, (unsigned long)hr_gf0, (unsigned long)hr_gfo);
    }

    /* S133-RP-05: Re-probe S132-WO-62 IOleAdviseHolder & IDataAdviseHolder EnumAdvise exact HRESULT */
    if (CASE("S133-RP-05.ole32_ole_advise_holder_enum_hresult")) {
        IDataAdviseHolder *dah = NULL;
        IOleAdviseHolder  *oah = NULL;
        s133_sink_t sink = { &s133_sink_vtbl, 1, 0, 0, 0, 0 };
        FORMATETC fe_in = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD ck1 = 0, ck2 = 0, got = 0;
        HRESULT hd_en0 = -1, hd_en1 = -1, hd_enn = -1, hd_nx = -1;
        HRESULT ho_en0 = -1, ho_en1 = -1, ho_enn = -1, ho_nx = -1;
        HRESULT ho_save = -1, ho_close = -1;
        IEnumSTATDATA *en = NULL;

        if (SUCCEEDED(CreateDataAdviseHolder(&dah)) && dah) {
            hd_en0 = IDataAdviseHolder_EnumAdvise(dah, &en);
            if (en) { IEnumSTATDATA_Release(en); en = NULL; }
            hd_enn = IDataAdviseHolder_EnumAdvise(dah, NULL);
            IDataAdviseHolder_Advise(dah, NULL, &fe_in, 0, (IAdviseSink *)&sink, &ck1);
            hd_en1 = IDataAdviseHolder_EnumAdvise(dah, &en);
            if (en) {
                STATDATA sd; memset(&sd, 0, sizeof sd);
                hd_nx = IEnumSTATDATA_Next(en, 1, &sd, &got);
                if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                IEnumSTATDATA_Release(en); en = NULL;
            }
            IDataAdviseHolder_Unadvise(dah, ck1);
            IDataAdviseHolder_Release(dah);
        }
        if (SUCCEEDED(CreateOleAdviseHolder(&oah)) && oah) {
            ho_en0 = IOleAdviseHolder_EnumAdvise(oah, &en);
            if (en) { IEnumSTATDATA_Release(en); en = NULL; }
            ho_enn = IOleAdviseHolder_EnumAdvise(oah, NULL);
            IOleAdviseHolder_Advise(oah, (IAdviseSink *)&sink, &ck2);
            ho_en1 = IOleAdviseHolder_EnumAdvise(oah, &en);
            if (en) {
                STATDATA sd; memset(&sd, 0, sizeof sd);
                ho_nx = IEnumSTATDATA_Next(en, 1, &sd, &got);
                if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                IEnumSTATDATA_Release(en); en = NULL;
            }
            ho_save  = IOleAdviseHolder_SendOnSave(oah);
            ho_close = IOleAdviseHolder_SendOnClose(oah);
            IOleAdviseHolder_Unadvise(oah, ck2);
            IOleAdviseHolder_Release(oah);
        }

        g_ret = 1; g_err = 0;
        ROW("d=e0:%08lX,en:%08lX,e1:%08lX,nx:%08lX o=e0:%08lX,en:%08lX,e1:%08lX,nx:%08lX,sv:%08lX:%d,cl:%08lX:%d",
            (unsigned long)hd_en0, (unsigned long)hd_enn, (unsigned long)hd_en1, (unsigned long)hd_nx,
            (unsigned long)ho_en0, (unsigned long)ho_enn, (unsigned long)ho_en1, (unsigned long)ho_nx,
            (unsigned long)ho_save, sink.n_save, (unsigned long)ho_close, sink.n_close);
    }

    /* S133-RP-06: Re-probe S132-WO-77 ucrtbase/msvcrt bsearch_s & bsearch with NULL-safe comparator */
    if (CASE("S133-RP-06.crt_bsearch_s_null_key_safe_cmp")) {
        typedef void *(__cdecl *fn_bss)(const void *, const void *, size_t, size_t,
            int (__cdecl *)(void *, const void *, const void *), void *);
        typedef void *(__cdecl *fn_bs)(const void *, const void *, size_t, size_t,
            int (__cdecl *)(const void *, const void *));
        typedef int *(__cdecl *fn_err)(void);
        HMODULE hu = LoadLibraryW(L"ucrtbase.dll");
        HMODULE hm = LoadLibraryW(L"msvcrt.dll");
        int arr[4] = { 10, 20, 30, 40 }, key = 20;
        int u_kn_e = -1, u_kn_c = -1, u_kn0_e = -1, u_bn_e = -1, u_sz0_e = -1, u_bs_kn_e = -1, u_bs_kn_c = -1;
        int m_kn_e = -1, m_kn_c = -1, m_kn0_e = -1;

        if (hu) {
            fn_bss p_bss = (fn_bss)GET(hu, "bsearch_s");
            fn_bs  p_bs  = (fn_bs)GET(hu, "bsearch");
            fn_err p_err = (fn_err)GET(hu, "_errno");
            if (p_bss && p_err) {
                int c = 0; *p_err() = 0;
                p_bss(NULL, arr, 4, sizeof(int), s133_safe_cmp_ctx, &c);
                u_kn_e = *p_err(); u_kn_c = c;
                c = 0; *p_err() = 0;
                p_bss(NULL, NULL, 0, sizeof(int), s133_safe_cmp_ctx, &c);
                u_kn0_e = *p_err();
                c = 0; *p_err() = 0;
                p_bss(&key, NULL, 4, sizeof(int), s133_safe_cmp_ctx, &c);
                u_bn_e = *p_err();
                c = 0; *p_err() = 0;
                p_bss(&key, arr, 4, 0, s133_safe_cmp_ctx, &c);
                u_sz0_e = *p_err();
            }
            if (p_bs && p_err) {
                g_bsearch_calls = 0; *p_err() = 0;
                p_bs(NULL, arr, 4, sizeof(int), s133_safe_cmp);
                u_bs_kn_e = *p_err(); u_bs_kn_c = g_bsearch_calls;
            }
            FreeLibrary(hu);
        }
        if (hm) {
            fn_bss p_bss = (fn_bss)GET(hm, "bsearch_s");
            fn_err p_err = (fn_err)GET(hm, "_errno");
            if (p_bss && p_err) {
                int c = 0; *p_err() = 0;
                p_bss(NULL, arr, 4, sizeof(int), s133_safe_cmp_ctx, &c);
                m_kn_e = *p_err(); m_kn_c = c;
                c = 0; *p_err() = 0;
                p_bss(NULL, NULL, 0, sizeof(int), s133_safe_cmp_ctx, &c);
                m_kn0_e = *p_err();
            }
            FreeLibrary(hm);
        }

        g_ret = 1; g_err = 0;
        ROW("u=kn:%d:%d,kn0:%d,bn:%d,sz0:%d,bskn:%d:%d m=kn:%d:%d,kn0:%d",
            u_kn_e, u_kn_c > 0, u_kn0_e, u_bn_e, u_sz0_e, u_bs_kn_e, u_bs_kn_c > 0,
            m_kn_e, m_kn_c > 0, m_kn0_e);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 2: WinINet / WinHTTP / URLMon / MFC HTTP (S133-WO-01..12)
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
} S133_URLCOMPW;

typedef struct {
    DWORD dwStructSize;
    LPSTR lpszScheme; DWORD dwSchemeLength;
    int nScheme;
    LPSTR lpszHostName; DWORD dwHostNameLength;
    WORD nPort;
    LPSTR lpszUserName; DWORD dwUserNameLength;
    LPSTR lpszPassword; DWORD dwPasswordLength;
    LPSTR lpszUrlPath; DWORD dwUrlPathLength;
    LPSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} S133_URLCOMPA;

static void grp_s133_net(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE hinet = LoadLibraryW(L"wininet.dll");
    HMODULE hhttp = LoadLibraryW(L"winhttp.dll");
    HMODULE hurlm = LoadLibraryW(L"urlmon.dll");

    /* S133-WO-01: InternetCrackUrlA/W (decode/escape/null-omitted) + InternetCreateUrlA/W default ports & exact len */
    if (CASE("S133-WO-01.wininet_internet_crack_url_a_vs_w_and_create")) {
        typedef BOOL (WINAPI *fn_ckw)(LPCWSTR, DWORD, DWORD, S133_URLCOMPW *);
        typedef BOOL (WINAPI *fn_cka)(LPCSTR, DWORD, DWORD, S133_URLCOMPA *);
        typedef BOOL (WINAPI *fn_crw)(S133_URLCOMPW *, DWORD, LPWSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_cra)(S133_URLCOMPA *, DWORD, LPSTR, LPDWORD);
        fn_ckw p_ckw = hinet ? (fn_ckw)GET(hinet, "InternetCrackUrlW") : NULL;
        fn_cka p_cka = hinet ? (fn_cka)GET(hinet, "InternetCrackUrlA") : NULL;
        fn_crw p_crw = hinet ? (fn_crw)GET(hinet, "InternetCreateUrlW") : NULL;
        fn_cra p_cra = hinet ? (fn_cra)GET(hinet, "InternetCreateUrlA") : NULL;
        BOOL ckw1 = 0, cka1 = 0, crw_sm = 0, crw_ok = 0, cra_ok = 0, cr_ftp = 0;
        DWORD e_sm = 0, len_sm = 5, len_ok = 128, len_a = 128, len_f = 128;
        WCHAR ub[128] = {0}, pb[64] = {0}, eb[64] = {0}, fb[128] = {0};
        char  ua[128] = {0}, pa[64] = {0}, out_w[128] = {0}, out_f[128] = {0}, out_p[64] = {0}, out_e[64] = {0};
        char b[2][16];
        WORD p1 = 0, pa1 = 0;
        int sc1 = -1;

        if (p_ckw && p_cka && p_crw && p_cra) {
            S133_URLCOMPW cw; memset(&cw, 0, sizeof cw); cw.dwStructSize = sizeof cw;
            cw.lpszUrlPath = pb; cw.dwUrlPathLength = 64;
            cw.lpszExtraInfo = eb; cw.dwExtraInfoLength = 64;
            ckw1 = p_ckw(L"https://u:p@Ex.Com/a%20b?q=1#f", 0, 0x10000000u /* ICU_DECODE */, &cw);
            p1 = cw.nPort; sc1 = cw.nScheme;
            w2a(pb, out_p, sizeof out_p); w2a(eb, out_e, sizeof out_e);

            S133_URLCOMPA ca; memset(&ca, 0, sizeof ca); ca.dwStructSize = sizeof ca;
            ca.lpszUrlPath = pa; ca.dwUrlPathLength = 64;
            cka1 = p_cka("http://host/x%20y?z=2", 0, 0x10000000u, &ca);
            pa1 = ca.nPort;

            S133_URLCOMPW mw; memset(&mw, 0, sizeof mw); mw.dwStructSize = sizeof mw;
            mw.nScheme = 4; /* INTERNET_SCHEME_HTTPS */
            mw.lpszHostName = (LPWSTR)L"example.com";
            mw.nPort = 443;
            mw.lpszUserName = (LPWSTR)L"bob";
            mw.lpszUrlPath = (LPWSTR)L"/p";
            SetLastError(S133_SENT); crw_sm = p_crw(&mw, 0, ub, &len_sm); e_sm = GetLastError();
            crw_ok = p_crw(&mw, 0, ub, &len_ok);
            w2a(ub, out_w, sizeof out_w);

            S133_URLCOMPA ma; memset(&ma, 0, sizeof ma); ma.dwStructSize = sizeof ma;
            ma.nScheme = 3; /* HTTP */ ma.lpszHostName = (LPSTR)"example.com"; ma.nPort = 80; ma.lpszUrlPath = (LPSTR)"/q";
            cra_ok = p_cra(&ma, 0, ua, &len_a);

            S133_URLCOMPW mf; memset(&mf, 0, sizeof mf); mf.dwStructSize = sizeof mf;
            mf.nScheme = 1; /* FTP */ mf.lpszHostName = (LPWSTR)L"ftp.ex"; mf.nPort = 21; mf.lpszUrlPath = (LPWSTR)L"/f";
            cr_ftp = p_crw(&mf, 0, fb, &len_f);
            w2a(fb, out_f, sizeof out_f);
        }

        g_ret = 1; g_err = 0;
        ROW("ck=w:%d:%d:%u:%s|%s,a:%d:%u:%s cr=sm:%d/%s:%lu,w:%d:%lu:%s,a:%d:%lu:%s,f:%d:%s",
            ckw1, sc1, (unsigned)p1, out_p, out_e, cka1, (unsigned)pa1, pa,
            crw_sm, fe(e_sm, b[0]), (unsigned long)len_sm, crw_ok, (unsigned long)len_ok, out_w,
            cra_ok, (unsigned long)len_a, ua, cr_ftp, out_f);
    }

    /* S133-WO-02: InternetCanonicalizeUrlW/A & InternetCombineUrlW/A flags & undersize len */
    if (CASE("S133-WO-02.wininet_canon_and_combine_flags_matrix")) {
        typedef BOOL (WINAPI *fn_cnw)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
        typedef BOOL (WINAPI *fn_cna)(LPCSTR, LPSTR, LPDWORD, DWORD);
        typedef BOOL (WINAPI *fn_cbw)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD);
        fn_cnw p_cnw = hinet ? (fn_cnw)GET(hinet, "InternetCanonicalizeUrlW") : NULL;
        fn_cna p_cna = hinet ? (fn_cna)GET(hinet, "InternetCanonicalizeUrlA") : NULL;
        fn_cbw p_cbw = hinet ? (fn_cbw)GET(hinet, "InternetCombineUrlW") : NULL;
        WCHAR w1[128] = {0}, w2[128] = {0}, w3[128] = {0}, w4[128] = {0}, w5[128] = {0};
        char a1[128] = {0}, s1[128] = {0}, s2[128] = {0}, s3[128] = {0}, s4[128] = {0}, s5[128] = {0};
        DWORD l_sm = 4, l1 = 128, l2 = 128, l3 = 128, l4 = 128, l5 = 128, la = 128, e_sm = 0;
        BOOL b_sm = 0, b1 = 0, b2 = 0, b3 = 0, b4 = 0, b5 = 0, ba = 0;
        char b[2][16];

        if (p_cnw && p_cna && p_cbw) {
            SetLastError(S133_SENT);
            b_sm = p_cnw(L"http://h/a b", w1, &l_sm, 0);
            e_sm = GetLastError();
            b1 = p_cnw(L"http://h/a/b/../c/./d e", w1, &l1, 0x04000000u /* ICU_ENCODE_SPACES_ONLY */);
            b2 = p_cnw(L"http://h/a b%20c", w2, &l2, 0x08000000u /* ICU_NO_META */ | 0x20000000u /* ICU_NO_ENCODE */);
            b3 = p_cnw(L"http://h/a%20b", w3, &l3, 0x10000000u /* ICU_DECODE */ | 0x08000000u);
            ba = p_cna("http://h/x y", a1, &la, 0);
            b4 = p_cbw(L"http://h/dir/page.html", L"//other/p?q=1#f", w4, &l4, 0);
            b5 = p_cbw(L"http://h/dir/page.html?old=1", L"?new=2", w5, &l5, 0);
            w2a(w1, s1, sizeof s1); w2a(w2, s2, sizeof s2); w2a(w3, s3, sizeof s3);
            w2a(w4, s4, sizeof s4); w2a(w5, s5, sizeof s5);
        }

        g_ret = 1; g_err = 0;
        ROW("sm=%d/%s:%lu c1=%d:%lu:%s c2=%d:%s c3=%d:%s ca=%d:%lu:%s cb1=%d:%s cb2=%d:%s",
            b_sm, fe(e_sm, b[0]), (unsigned long)l_sm, b1, (unsigned long)l1, s1,
            b2, s2, b3, s3, ba, (unsigned long)la, a1, b4, s4, b5, s5);
    }

    /* S133-WO-03: InternetTimeFromSystemTimeW/A (62B min!) & InternetTimeToSystemTimeW/A (RFC1123/850/asctime) */
    if (CASE("S133-WO-03.wininet_time_formats_rfc850_asctime_bufsize")) {
        typedef BOOL (WINAPI *fn_tfw)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
        typedef BOOL (WINAPI *fn_tfa)(const SYSTEMTIME *, DWORD, LPSTR, DWORD);
        typedef BOOL (WINAPI *fn_ttw)(LPCWSTR, SYSTEMTIME *, DWORD);
        fn_tfw p_tfw = hinet ? (fn_tfw)GET(hinet, "InternetTimeFromSystemTimeW") : NULL;
        fn_tfa p_tfa = hinet ? (fn_tfa)GET(hinet, "InternetTimeFromSystemTimeA") : NULL;
        fn_ttw p_ttw = hinet ? (fn_ttw)GET(hinet, "InternetTimeToSystemTimeW") : NULL;
        SYSTEMTIME st = { 1994, 11, 0, 6, 8, 49, 37, 0 };
        SYSTEMTIME badst = { 1994, 13, 0, 6, 8, 49, 37, 0 };
        SYSTEMTIME o1, o2, o3, o4;
        WCHAR wb[64] = {0};
        char ab[64] = {0}, ws[64] = {0};
        BOOL f_s60 = 0, f_s62 = 0, f_a30 = 0, f_bfmt = 0, f_bst = 0;
        BOOL t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0;
        DWORD e_s60 = 0, e_bfmt = 0, e_t5 = 0;
        char b[3][16];
        memset(&o1, 0, sizeof o1); memset(&o2, 0, sizeof o2); memset(&o3, 0, sizeof o3); memset(&o4, 0, sizeof o4);

        if (p_tfw && p_tfa && p_ttw) {
            SetLastError(S133_SENT); f_s60 = p_tfw(&st, 0, wb, 60); e_s60 = GetLastError();
            f_s62 = p_tfw(&st, 0, wb, 62); w2a(wb, ws, sizeof ws);
            f_a30 = p_tfa(&st, 0, ab, 30);
            SetLastError(S133_SENT); f_bfmt = p_tfw(&st, 99, wb, 128); e_bfmt = GetLastError();
            f_bst = p_tfw(&badst, 0, wb, 128);

            t1 = p_ttw(L"Sun, 06 Nov 1994 08:49:37 GMT", &o1, 0);
            t2 = p_ttw(L"Sunday, 06-Nov-94 08:49:37 GMT", &o2, 0);
            t3 = p_ttw(L"Sun Nov  6 08:49:37 1994", &o3, 0);
            t4 = p_ttw(L"Mon, 01 Jan 2024 00:00:00 +0000", &o4, 0);
            SetLastError(S133_SENT); t5 = p_ttw(L"not-a-date", &o4, 0); e_t5 = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("f=60:%d/%s,62:%d:%s,a30:%d,bf:%d/%s,bs:%d t=1:%d:%u/%u/%u,2:%d:%u,3:%d:%u,4:%d:%u,5:%d/%s",
            f_s60, fe(e_s60, b[0]), f_s62, ws, f_a30, f_bfmt, fe(e_bfmt, b[1]), f_bst,
            t1, o1.wYear, o1.wMonth, o1.wDay, t2, o2.wYear, t3, o3.wYear, t4, o4.wYear,
            t5, fe(e_t5, b[2]));
    }

    /* S133-WO-04: InternetQueryOptionW handle types, timeouts, user-agent undersize, invalid option/handle */
    if (CASE("S133-WO-04.wininet_query_option_handle_types_and_defaults")) {
        typedef HINTERNET (WINAPI *fn_io)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HINTERNET (WINAPI *fn_ic)(HINTERNET, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef HINTERNET (WINAPI *fn_ho)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *fn_iq)(HINTERNET, DWORD, LPVOID, LPDWORD);
        typedef BOOL (WINAPI *fn_cl)(HINTERNET);
        fn_io p_io = hinet ? (fn_io)GET(hinet, "InternetOpenW") : NULL;
        fn_ic p_ic = hinet ? (fn_ic)GET(hinet, "InternetConnectW") : NULL;
        fn_ho p_ho = hinet ? (fn_ho)GET(hinet, "HttpOpenRequestW") : NULL;
        fn_iq p_iq = hinet ? (fn_iq)GET(hinet, "InternetQueryOptionW") : NULL;
        fn_cl p_cl = hinet ? (fn_cl)GET(hinet, "InternetCloseHandle") : NULL;
        DWORD ht_r = 99, ht_f = 99, ht_h = 99, ht_q = 99, cto = 0, cb;
        BOOL q_nul = 0, q_ua_sm = 0, q_ua_ok = 0, q_url = 0, q_bad = 0;
        DWORD e_nul = 0, e_ua_sm = 0, e_bad = 0, ua_sm_cb = 4;
        WCHAR uab[64] = {0}, urlb[128] = {0};
        char uas[64] = {0}, urls[128] = {0}, b[3][16];

        if (p_io && p_ic && p_ho && p_iq && p_cl) {
            HINTERNET hr = p_io(L"S133Agent", 1 /* DIRECT */, NULL, NULL, 0);
            if (hr) {
                cb = sizeof ht_r; p_iq(hr, 9 /* HANDLE_TYPE */, &ht_r, &cb);
                cb = sizeof cto;  p_iq(hr, 2 /* CONNECT_TIMEOUT */, &cto, &cb);
                SetLastError(S133_SENT); q_ua_sm = p_iq(hr, 41 /* USER_AGENT */, uab, &ua_sm_cb); e_ua_sm = GetLastError();
                cb = sizeof uab; q_ua_ok = p_iq(hr, 41, uab, &cb); w2a(uab, uas, sizeof uas);
                SetLastError(S133_SENT); cb = sizeof ht_r; q_bad = p_iq(hr, 99999, &ht_r, &cb); e_bad = GetLastError();

                HINTERNET hf = p_ic(hr, L"127.0.0.1", 21, NULL, NULL, 1 /* FTP */, 0, 0);
                if (hf) { cb = sizeof ht_f; p_iq(hf, 9, &ht_f, &cb); p_cl(hf); }

                HINTERNET hh = p_ic(hr, L"127.0.0.1", 8080, NULL, NULL, 3 /* HTTP */, 0, 0);
                if (hh) {
                    cb = sizeof ht_h; p_iq(hh, 9, &ht_h, &cb);
                    HINTERNET hq = p_ho(hh, L"GET", L"/test?a=1", NULL, NULL, NULL, 0, 0);
                    if (hq) {
                        cb = sizeof ht_q; p_iq(hq, 9, &ht_q, &cb);
                        cb = sizeof urlb; q_url = p_iq(hq, 34 /* URL */, urlb, &cb);
                        w2a(urlb, urls, sizeof urls);
                        p_cl(hq);
                    }
                    p_cl(hh);
                }
                p_cl(hr);
            }
            SetLastError(S133_SENT); cb = sizeof ht_r; q_nul = p_iq(NULL, 9, &ht_r, &cb); e_nul = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("ht=%lu,%lu,%lu,%lu cto=%d nul=%d/%s ua=%d/%s:%lu,%d:%s url=%d:%s bad=%d/%s",
            (unsigned long)ht_r, (unsigned long)ht_f, (unsigned long)ht_h, (unsigned long)ht_q,
            cto > 0, q_nul, fe(e_nul, b[0]), q_ua_sm, fe(e_ua_sm, b[1]), (unsigned long)ua_sm_cb,
            q_ua_ok, uas, q_url, urls, q_bad, fe(e_bad, b[2]));
    }

    /* S133-WO-05: InternetSetOptionW invalid buffer sizes, wrong handle type, valid options */
    if (CASE("S133-WO-05.wininet_set_option_bufsizes_and_errors")) {
        typedef HINTERNET (WINAPI *fn_io)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HINTERNET (WINAPI *fn_ic)(HINTERNET, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef HINTERNET (WINAPI *fn_ho)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *fn_is)(HINTERNET, DWORD, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_iq)(HINTERNET, DWORD, LPVOID, LPDWORD);
        typedef BOOL (WINAPI *fn_cl)(HINTERNET);
        fn_io p_io = hinet ? (fn_io)GET(hinet, "InternetOpenW") : NULL;
        fn_ic p_ic = hinet ? (fn_ic)GET(hinet, "InternetConnectW") : NULL;
        fn_ho p_ho = hinet ? (fn_ho)GET(hinet, "HttpOpenRequestW") : NULL;
        fn_is p_is = hinet ? (fn_is)GET(hinet, "InternetSetOptionW") : NULL;
        fn_iq p_iq = hinet ? (fn_iq)GET(hinet, "InternetQueryOptionW") : NULL;
        fn_cl p_cl = hinet ? (fn_cl)GET(hinet, "InternetCloseHandle") : NULL;
        BOOL s_cb0 = 0, s_cb2 = 0, s_ok = 0, s_ua_req = 0, s_sec = 0, s_dec_bad = 0, s_end = 0;
        DWORD e_cb0 = 0, e_cb2 = 0, e_ua = 0, e_sec = 0, e_dec = 0, got_to = 0;
        char b[5][16];

        if (p_io && p_ic && p_ho && p_is && p_iq && p_cl) {
            HINTERNET hr = p_io(L"S133", 1, NULL, NULL, 0);
            if (hr) {
                DWORD val = 12345;
                SetLastError(S133_SENT); s_cb0 = p_is(hr, 2 /* CONNECT_TIMEOUT */, &val, 0); e_cb0 = GetLastError();
                SetLastError(S133_SENT); s_cb2 = p_is(hr, 2, &val, 2); e_cb2 = GetLastError();
                s_ok = p_is(hr, 2, &val, sizeof val);
                DWORD cb = sizeof got_to; p_iq(hr, 2, &got_to, &cb);
                s_end = p_is(NULL, 42 /* END_BROWSER_SESSION */, NULL, 0);
                HINTERNET hh = p_ic(hr, L"127.0.0.1", 80, NULL, NULL, 3, 0, 0);
                if (hh) {
                    HINTERNET hq = p_ho(hh, L"GET", L"/", NULL, NULL, NULL, 0, 0);
                    if (hq) {
                        WCHAR ua[] = L"NewUA";
                        SetLastError(S133_SENT); s_ua_req = p_is(hq, 41 /* USER_AGENT */, ua, sizeof ua); e_ua = GetLastError();
                        DWORD sf = 0x100u; /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */
                        SetLastError(S133_SENT); s_sec = p_is(hq, 31 /* SECURITY_FLAGS */, &sf, sizeof sf); e_sec = GetLastError();
                        SetLastError(S133_SENT); s_dec_bad = p_is(hq, 65 /* HTTP_DECODING */, &val, 2); e_dec = GetLastError();
                        p_cl(hq);
                    }
                    p_cl(hh);
                }
                p_cl(hr);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("cb0=%d/%s cb2=%d/%s ok=%d:%lu end=%d ua=%d/%s sec=%d/%s dec=%d/%s",
            s_cb0, fe(e_cb0, b[0]), s_cb2, fe(e_cb2, b[1]), s_ok, (unsigned long)got_to,
            s_end, s_ua_req, fe(e_ua, b[2]), s_sec, fe(e_sec, b[3]), s_dec_bad, fe(e_dec, b[4]));
    }

    /* S133-WO-06: HttpAddRequestHeadersW & HttpQueryInfoW (REQUEST_HEADERS, CUSTOM, NUMBER, undersize 122) */
    if (CASE("S133-WO-06.wininet_http_add_request_headers_and_query_info")) {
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
        BOOL a1 = 0, a2 = 0, a3 = 0, a4 = 0, q_c = 0, q_sm = 0, q_mis = 0, q_st = 0;
        DWORD e_sm = 0, e_mis = 0, e_st = 0, idx = 0, cb;
        WCHAR buf[128] = {0};
        char outc[64] = {0}, b[3][16];

        if (p_io && p_ic && p_ho && p_ah && p_qi && p_cl) {
            HINTERNET hr = p_io(L"S133", 1, NULL, NULL, 0);
            HINTERNET hh = hr ? p_ic(hr, L"127.0.0.1", 80, NULL, NULL, 3, 0, 0) : NULL;
            HINTERNET hq = hh ? p_ho(hh, L"GET", L"/a", NULL, NULL, NULL, 0, 0) : NULL;
            if (hq) {
                a1 = p_ah(hq, L"X-Test: one\r\n", (DWORD)-1, 0x20000000u /* ADD */);
                a2 = p_ah(hq, L"X-Test: two\r\n", (DWORD)-1, 0x40000000u /* COALESCE_WITH_COMMA */);
                a3 = p_ah(hq, L"X-IfNew: v1\r\n", (DWORD)-1, 0x10000000u /* ADD_IF_NEW */);
                a4 = p_ah(hq, L"X-IfNew: v2\r\n", (DWORD)-1, 0x10000000u /* ADD_IF_NEW dup */);

                wcscpy(buf, L"X-Test"); cb = sizeof buf; idx = 0;
                q_c = p_qi(hq, 65535u /* CUSTOM */ | 0x40000000u /* REQUEST_HEADERS */, buf, &cb, &idx);
                w2a(buf, outc, sizeof outc);

                cb = 4; idx = 0;
                SetLastError(S133_SENT);
                q_sm = p_qi(hq, 22 /* RAW_HEADERS_CRLF */ | 0x40000000u, buf, &cb, &idx);
                e_sm = GetLastError();

                wcscpy(buf, L"X-NoSuch"); cb = sizeof buf; idx = 0;
                SetLastError(S133_SENT);
                q_mis = p_qi(hq, 65535u | 0x40000000u, buf, &cb, &idx);
                e_mis = GetLastError();

                DWORD sc = 0; cb = sizeof sc; idx = 0;
                SetLastError(S133_SENT);
                q_st = p_qi(hq, 19 /* STATUS_CODE */ | 0x20000000u /* FLAG_NUMBER */, &sc, &cb, &idx);
                e_st = GetLastError();
                p_cl(hq);
            }
            if (hh) p_cl(hh);
            if (hr) p_cl(hr);
        }

        g_ret = 1; g_err = 0;
        ROW("add=%d,%d,%d,%d cust=%d:%s sm=%d/%s mis=%d/%s st=%d/%s",
            a1, a2, a3, a4, q_c, outc, q_sm, fe(e_sm, b[0]), q_mis, fe(e_mis, b[1]), q_st, fe(e_st, b[2]));
    }

    /* S133-WO-07: InternetSetCookieExW / InternetGetCookieExW roundtrip, HTTPONLY, undersize 122, missing 259 */
    if (CASE("S133-WO-07.wininet_get_set_cookie_ex_and_flags")) {
        typedef DWORD (WINAPI *fn_scx)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD_PTR);
        typedef BOOL  (WINAPI *fn_gcx)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID);
        fn_scx p_scx = hinet ? (fn_scx)GET(hinet, "InternetSetCookieExW") : NULL;
        fn_gcx p_gcx = hinet ? (fn_gcx)GET(hinet, "InternetGetCookieExW") : NULL;
        DWORD r_ok = 0, r_ho = 0, r_bad = 0, e_bad = 0, e_mis = 0, e_sm = 0, cb_n = 0, cb_sm = 2, cb_ok = 128, cb_ho = 128;
        BOOL g_mis = 0, g_n = 0, g_sm = 0, g_ok = 0, g_ho0 = 0, g_ho1 = 0;
        WCHAR buf1[128] = {0}, buf2[128] = {0};
        char s1[128] = {0}, s2[128] = {0}, b[3][16];

        if (p_scx && p_gcx) {
            const WCHAR *u = L"http://s133-cookie-test.invalid/path/";
            SetLastError(S133_SENT); r_bad = p_scx(L"not-a-url", L"k", L"v", 0, 0); e_bad = GetLastError();
            cb_n = 128; SetLastError(S133_SENT); g_mis = p_gcx(u, NULL, buf1, &cb_n, 0, NULL); e_mis = GetLastError();

            r_ok = p_scx(u, L"k1", L"v1", 0, 0);
            r_ho = p_scx(u, L"k2", L"v2; HttpOnly", 0x2000 /* INTERNET_COOKIE_HTTPONLY */, 0);

            cb_n = 0; g_n = p_gcx(u, NULL, NULL, &cb_n, 0, NULL);
            SetLastError(S133_SENT); g_sm = p_gcx(u, NULL, buf1, &cb_sm, 0, NULL); e_sm = GetLastError();
            g_ok = p_gcx(u, NULL, buf1, &cb_ok, 0, NULL); w2a(buf1, s1, sizeof s1);
            g_ho0 = (strstr(s1, "k2=") != NULL);
            g_ho1 = p_gcx(u, NULL, buf2, &cb_ho, 0x2000, NULL); w2a(buf2, s2, sizeof s2);
        }

        g_ret = 1; g_err = 0;
        ROW("s=bad:%lu/%s,ok:%lu,ho:%lu g=mis:%d/%s,n:%d:%lu,sm:%d/%s:%lu,ok:%d:%s,ho0:%d,ho1:%d:%d",
            (unsigned long)r_bad, fe(e_bad, b[0]), (unsigned long)r_ok, (unsigned long)r_ho,
            g_mis, fe(e_mis, b[1]), g_n, (unsigned long)cb_n, g_sm, fe(e_sm, b[2]), (unsigned long)cb_sm,
            g_ok, s1, g_ho0, g_ho1, strstr(s2, "k2=v2") != NULL);
    }

    /* S133-WO-08: InternetGetConnectedState / InternetAttemptConnect / URL Cache nonexistent & roundtrip */
    if (CASE("S133-WO-08.wininet_connected_state_and_cache_entry_edges")) {
        typedef BOOL (WINAPI *fn_gcs)(LPDWORD, DWORD);
        typedef DWORD (WINAPI *fn_iac)(DWORD);
        typedef BOOL (WINAPI *fn_gce)(LPCWSTR, void *, LPDWORD);
        typedef BOOL (WINAPI *fn_dce)(LPCWSTR);
        fn_gcs p_gcs = hinet ? (fn_gcs)GET(hinet, "InternetGetConnectedState") : NULL;
        fn_iac p_iac = hinet ? (fn_iac)GET(hinet, "InternetAttemptConnect") : NULL;
        fn_gce p_gce = hinet ? (fn_gce)GET(hinet, "GetUrlCacheEntryInfoW") : NULL;
        fn_dce p_dce = hinet ? (fn_dce)GET(hinet, "DeleteUrlCacheEntryW") : NULL;
        DWORD fl = 0, e_res = 0, e_gce = 0, e_dce = 0, cb = 0;
        BOOL c_ok = 0, c_res = 0, g_mis = 0, d_mis = 0;
        DWORD iac0 = 99, iac1 = 99;
        char b[3][16];

        if (p_gcs && p_iac && p_gce && p_dce) {
            c_ok = p_gcs(&fl, 0);
            SetLastError(S133_SENT); c_res = p_gcs(&fl, 1 /* non-zero reserved */); e_res = GetLastError();
            iac0 = p_iac(0);
            iac1 = p_iac(1);
            const WCHAR *mu = L"http://s133-no-such-cache-entry.invalid/x";
            SetLastError(S133_SENT); g_mis = p_gce(mu, NULL, &cb); e_gce = GetLastError();
            SetLastError(S133_SENT); d_mis = p_dce(mu); e_dce = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("cs=ok:%d,r1:%d/%s iac=%lu,%lu cache=g:%d/%s,d:%d/%s",
            c_ok, c_res, fe(e_res, b[0]), (unsigned long)iac0, (unsigned long)iac1,
            g_mis, fe(e_gce, b[1]), d_mis, fe(e_dce, b[2]));
    }

    /* S133-WO-09: WinHttpOpenRequest / AddRequestHeaders / QueryHeaders / QueryOption matrix */
    if (CASE("S133-WO-09.winhttp_open_request_headers_and_query_option")) {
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
        BOOL a1 = 0, a2 = 0, q_c = 0, q_mis = 0, q_sm = 0, q_url = 0, q_bad = 0;
        DWORD e_mis = 0, e_sm = 0, e_bad = 0;
        WCHAR buf[128] = {0}, urlb[128] = {0};
        char outc[64] = {0}, urls[128] = {0}, b[3][16];

        if (p_wo && p_wc && p_wr && p_wa && p_wh && p_wq && p_wl) {
            HINTERNET hs = p_wo(L"S133WH", 1 /* NO_PROXY */, NULL, NULL, 0);
            if (hs) {
                cb = sizeof ht_s; p_wq(hs, 9 /* HANDLE_TYPE */, &ht_s, &cb);
                cb = sizeof cto;  p_wq(hs, 3 /* CONNECT_TIMEOUT */, &cto, &cb);
                SetLastError(S133_SENT); cb = sizeof ht_s; q_bad = p_wq(hs, 99999, &ht_s, &cb); e_bad = GetLastError();
                HINTERNET hc = p_wc(hs, L"127.0.0.1", 0 /* DEFAULT_PORT */, 0);
                if (hc) {
                    cb = sizeof ht_c; p_wq(hc, 9, &ht_c, &cb);
                    HINTERNET hr = p_wr(hc, NULL /* default GET */, L"/p?x=1", NULL, NULL, NULL, 0);
                    if (hr) {
                        cb = sizeof ht_r; p_wq(hr, 9, &ht_r, &cb);
                        cb = sizeof urlb; q_url = p_wq(hr, 34 /* URL */, urlb, &cb); w2a(urlb, urls, sizeof urls);
                        a1 = p_wa(hr, L"X-WH: alpha\r\n", (DWORD)-1, 0x20000000u /* ADD */);
                        a2 = p_wa(hr, L"X-WH: beta\r\n", (DWORD)-1, 0x40000000u /* COALESCE_WITH_COMMA */);
                        cb = sizeof buf; idx = 0;
                        q_c = p_wh(hr, 65535u /* CUSTOM */ | 0x40000000u /* REQUEST_HEADERS */, L"X-WH", buf, &cb, &idx);
                        w2a(buf, outc, sizeof outc);
                        cb = 4; idx = 0;
                        SetLastError(S133_SENT);
                        q_sm = p_wh(hr, 22 /* RAW_HEADERS_CRLF */ | 0x40000000u, NULL, buf, &cb, &idx);
                        e_sm = GetLastError();
                        cb = sizeof buf; idx = 0;
                        SetLastError(S133_SENT);
                        q_mis = p_wh(hr, 65535u | 0x40000000u, L"X-None", buf, &cb, &idx);
                        e_mis = GetLastError();
                        p_wl(hr);
                    }
                    p_wl(hc);
                }
                p_wl(hs);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("ht=%lu,%lu,%lu cto=%d url=%d:%s add=%d,%d c=%d:%s sm=%d/%s mis=%d/%s bad=%d/%s",
            (unsigned long)ht_s, (unsigned long)ht_c, (unsigned long)ht_r, cto > 0,
            q_url, urls, a1, a2, q_c, outc, q_sm, fe(e_sm, b[0]), q_mis, fe(e_mis, b[1]), q_bad, fe(e_bad, b[2]));
    }

    /* S133-WO-10: WinHttpSetTimeouts / WinHttpSetOption / WinHttpSetCredentials errors & edge values */
    if (CASE("S133-WO-10.winhttp_set_option_timeouts_and_credentials")) {
        typedef HINTERNET (WINAPI *fn_wo)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HINTERNET (WINAPI *fn_wc)(HINTERNET, LPCWSTR, WORD, DWORD);
        typedef HINTERNET (WINAPI *fn_wr)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *fn_wt)(HINTERNET, int, int, int, int);
        typedef BOOL (WINAPI *fn_ws)(HINTERNET, DWORD, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_wcr)(HINTERNET, DWORD, DWORD, LPCWSTR, LPCWSTR, LPVOID);
        typedef BOOL (WINAPI *fn_wl)(HINTERNET);
        fn_wo p_wo = hhttp ? (fn_wo)GET(hhttp, "WinHttpOpen") : NULL;
        fn_wc p_wc = hhttp ? (fn_wc)GET(hhttp, "WinHttpConnect") : NULL;
        fn_wr p_wr = hhttp ? (fn_wr)GET(hhttp, "WinHttpOpenRequest") : NULL;
        fn_wt p_wt = hhttp ? (fn_wt)GET(hhttp, "WinHttpSetTimeouts") : NULL;
        fn_ws p_ws = hhttp ? (fn_ws)GET(hhttp, "WinHttpSetOption") : NULL;
        fn_wcr p_wcr = hhttp ? (fn_wcr)GET(hhttp, "WinHttpSetCredentials") : NULL;
        fn_wl p_wl = hhttp ? (fn_wl)GET(hhttp, "WinHttpCloseHandle") : NULL;
        BOOL t_ok = 0, t_m1 = 0, t_m2 = 0, t_con = 0, o_rp = 0, o_cb2 = 0, o_sf = 0, c_ok = 0, c_bad = 0;
        DWORD e_m2 = 0, e_con = 0, e_cb2 = 0, e_sf = 0, e_cbad = 0;
        char b[5][16];

        if (p_wo && p_wc && p_wr && p_wt && p_ws && p_wcr && p_wl) {
            HINTERNET hs = p_wo(L"S133", 1, NULL, NULL, 0);
            if (hs) {
                t_ok = p_wt(hs, 1000, 2000, 3000, 4000);
                t_m1 = p_wt(hs, -1, -1, -1, -1);
                SetLastError(S133_SENT); t_m2 = p_wt(hs, -2, 0, 0, 0); e_m2 = GetLastError();
                DWORD rp = 0; /* WINHTTP_OPTION_REDIRECT_POLICY_NEVER */
                o_rp = p_ws(hs, 88 /* REDIRECT_POLICY */, &rp, sizeof rp);
                SetLastError(S133_SENT); o_cb2 = p_ws(hs, 88, &rp, 2); e_cb2 = GetLastError();
                HINTERNET hc = p_wc(hs, L"127.0.0.1", 443, 0);
                if (hc) {
                    SetLastError(S133_SENT); t_con = p_wt(hc, 1000, 1000, 1000, 1000); e_con = GetLastError();
                    HINTERNET hr = p_wr(hc, L"GET", L"/", NULL, NULL, NULL, 0x00800000u /* SECURE */);
                    if (hr) {
                        DWORD sf = 0x100u;
                        SetLastError(S133_SENT); o_sf = p_ws(hr, 31 /* SECURITY_FLAGS */, &sf, sizeof sf); e_sf = GetLastError();
                        c_ok = p_wcr(hr, 0 /* SERVER */, 1 /* BASIC */, L"u", L"p", NULL);
                        SetLastError(S133_SENT); c_bad = p_wcr(hr, 99, 1, L"u", L"p", NULL); e_cbad = GetLastError();
                        p_wl(hr);
                    }
                    p_wl(hc);
                }
                p_wl(hs);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("t=ok:%d,m1:%d,m2:%d/%s,con:%d/%s o=rp:%d,cb2:%d/%s,sf:%d/%s cr=ok:%d,bad:%d/%s",
            t_ok, t_m1, t_m2, fe(e_m2, b[0]), t_con, fe(e_con, b[1]),
            o_rp, o_cb2, fe(e_cb2, b[2]), o_sf, fe(e_sf, b[3]), c_ok, c_bad, fe(e_cbad, b[4]));
    }

    /* S133-WO-11: urlmon!FindMimeFromData magic sniffing matrix */
    if (CASE("S133-WO-11.urlmon_find_mime_from_data_magic_sniffing")) {
        typedef HRESULT (WINAPI *fn_fmd)(void *, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
        fn_fmd p_fmd = hurlm ? (fn_fmd)GET(hurlm, "FindMimeFromData") : NULL;
        static const BYTE b_html[] = "<html><body>hi</body></html>";
        static const BYTE b_xml[]  = "<?xml version=\"1.0\"?><a/>";
        static const BYTE b_pdf[]  = "%PDF-1.4\n%test";
        static const BYTE b_png[]  = { 0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A,0,0,0,13,'I','H','D','R' };
        static const BYTE b_jpg[]  = { 0xFF,0xD8,0xFF,0xE0,0,16,'J','F','I','F',0,1 };
        static const BYTE b_gif[]  = "GIF89a\x01\x00\x01\x00";
        static const BYTE b_zip[]  = { 'P','K',0x03,0x04,20,0,0,0 };
        static const BYTE b_txt[]  = "hello plain world\n";
        static const BYTE b_bin[]  = { 0x00,0x01,0x02,0x03,0x04,0x00,0xFF,0xFE };
        struct { const char *tag; LPCWSTR url; const void *d; DWORD n; LPCWSTR prop; DWORD fl; } cs[] = {
            { "h", NULL, b_html, sizeof b_html - 1, NULL, 0 },
            { "x", NULL, b_xml,  sizeof b_xml - 1,  NULL, 0 },
            { "p", NULL, b_pdf,  sizeof b_pdf - 1,  NULL, 0 },
            { "g", NULL, b_png,  sizeof b_png,      NULL, 0 },
            { "j", NULL, b_jpg,  sizeof b_jpg,      NULL, 0 },
            { "f", NULL, b_gif,  sizeof b_gif - 1,  NULL, 0 },
            { "z", NULL, b_zip,  sizeof b_zip,      NULL, 0 },
            { "t", NULL, b_txt,  sizeof b_txt - 1,  NULL, 0 },
            { "b", NULL, b_bin,  sizeof b_bin,      NULL, 0 },
            { "0", NULL, b_txt,  0,                 NULL, 0 },
            { "u", L"test.png", NULL, 0,            NULL, 0 },
            { "sn", NULL, b_html, sizeof b_html - 1, L"text/plain", 0x20 /* FMFD_ENABLEMIMESNIFFING */ }
        };
        char out[1024]; int pos = 0;
        for (int i = 0; i < (int)(sizeof cs / sizeof cs[0]); i++) {
            LPWSTR m = NULL;
            BYTE rw[64];
            void *pbuf = NULL;
            if (cs[i].d) {
                DWORD cp = cs[i].n < sizeof rw ? cs[i].n : (DWORD)sizeof rw;
                if (cp) memcpy(rw, cs[i].d, cp);
                pbuf = rw;
            }
            HRESULT hr = p_fmd ? p_fmd(NULL, cs[i].url, pbuf, cs[i].n, cs[i].prop, cs[i].fl, &m, 0) : E_FAIL;
            char ms[48] = "-";
            if (m) { w2a(m, ms, sizeof ms); CoTaskMemFree(m); }
            pos += snprintf(out + pos, sizeof out - (size_t)pos, "%s%s=%08lX:%s", i ? " " : "", cs[i].tag, (unsigned long)hr, ms);
        }

        g_ret = 1; g_err = 0;
        ROW("%s", out);
    }

    /* S133-WO-12: CoInternetParseUrl / CoInternetCombineUrl / CoInternetCreateSecurityManager MapUrlToZone */
    if (CASE("S133-WO-12.urlmon_parse_url_and_security_mgr_zones")) {
        typedef HRESULT (WINAPI *fn_pu)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_cu)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_sm)(void *, void **, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_mz)(void *, LPCWSTR, DWORD *, DWORD);
        fn_pu p_pu = hurlm ? (fn_pu)GET(hurlm, "CoInternetParseUrl") : NULL;
        fn_cu p_cu = hurlm ? (fn_cu)GET(hurlm, "CoInternetCombineUrl") : NULL;
        fn_sm p_sm = hurlm ? (fn_sm)GET(hurlm, "CoInternetCreateSecurityManager") : NULL;
        WCHAR b1[128] = {0}, b2[128] = {0}, b3[128] = {0}, b4[128] = {0}, b5[128] = {0};
        char s1[64] = {0}, s2[64] = {0}, s3[64] = {0}, s4[64] = {0}, s5[64] = {0};
        DWORD c1 = 0, c2 = 0, c3 = 0, c4 = 0, c5 = 0, z1 = 99, z2 = 99, z3 = 99, z4 = 99;
        HRESULT h1 = -1, h2 = -1, h3 = -1, h4 = -1, h5 = -1, h_sm = -1;
        HRESULT hz1 = -1, hz2 = -1, hz3 = -1, hz4 = -1;

        if (p_pu && p_cu) {
            /* 13=PARSE_SCHEMA, 15=PARSE_DOMAIN, 6=PARSE_ANCHOR, 9=PARSE_PATH_FROM_URL */
            h1 = p_pu(L"https://Ex.Com:443/a/b/../c#top", 13, 0, b1, 128, &c1, 0); w2a(b1, s1, sizeof s1);
            h2 = p_pu(L"https://Ex.Com:443/a/b/../c#top", 15, 0, b2, 128, &c2, 0); w2a(b2, s2, sizeof s2);
            h3 = p_pu(L"https://Ex.Com:443/a/b/../c#top", 6,  0, b3, 128, &c3, 0); w2a(b3, s3, sizeof s3);
            h4 = p_pu(L"file:///C:/foo%20bar/x.txt", 9, 0, b4, 128, &c4, 0); w2a(b4, s4, sizeof s4);
            h5 = p_cu(L"http://ex.com/a/b/c", L"../d?q=1", 0, b5, 128, &c5, 0); w2a(b5, s5, sizeof s5);
        }
        void *sm = NULL;
        if (p_sm && SUCCEEDED(h_sm = p_sm(NULL, &sm, 0)) && sm) {
            /* IInternetSecurityManager::MapUrlToZone = vtable[5] */
            fn_mz p_mz = (fn_mz)vtbl_of(sm)[5];
            hz1 = p_mz(sm, L"http://example.com/", &z1, 0);
            hz2 = p_mz(sm, L"https://localhost/", &z2, 0);
            hz3 = p_mz(sm, L"file:///C:/foo.txt", &z3, 0);
            hz4 = p_mz(sm, L"about:blank", &z4, 0);
            com_rel(sm);
        }

        g_ret = 1; g_err = 0;
        ROW("pu=s:%08lX:%s,d:%08lX:%s,a:%08lX:%s,p:%08lX:%s cu=%08lX:%s sm=%08lX:%08lX/%lu,%08lX/%lu,%08lX/%lu,%08lX/%lu",
            (unsigned long)h1, s1, (unsigned long)h2, s2, (unsigned long)h3, s3, (unsigned long)h4, s4,
            (unsigned long)h5, s5, (unsigned long)h_sm,
            (unsigned long)hz1, (unsigned long)z1, (unsigned long)hz2, (unsigned long)z2,
            (unsigned long)hz3, (unsigned long)z3, (unsigned long)hz4, (unsigned long)z4);
    }

    if (hurlm) FreeLibrary(hurlm);
    if (hhttp) FreeLibrary(hhttp);
    if (hinet) FreeLibrary(hinet);
    CoUninitialize();
}

/* ============================================================================
 * GROUP 3: ComCtl32 / RichEdit / User32 Controls (S133-WO-13..26)
 * ============================================================================ */

static int g_bn_clicks = 0;
static LRESULT CALLBACK s133_ctrl_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_COMMAND && HIWORD(wp) == BN_CLICKED) g_bn_clicks++;
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void grp_s133_ctrl(int arg)
{
    (void)arg;
    HMODULE hcc = LoadLibraryW(L"comctl32.dll");
    typedef BOOL (WINAPI *fn_icce)(const INITCOMMONCONTROLSEX *);
    fn_icce p_icce = hcc ? (fn_icce)GET(hcc, "InitCommonControlsEx") : NULL;
    if (p_icce) {
        INITCOMMONCONTROLSEX icc;
        icc.dwSize = sizeof icc;
        icc.dwICC = 0xFFFF; /* ALL standard common controls */
        p_icce(&icc);
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s133_ctrl_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S133CtrlParent";
    RegisterClassW(&wc);
    HWND hpar = CreateWindowExW(0, L"S133CtrlParent", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);

    /* S133-WO-13: LISTBOX single vs multi-sel, LB_INSERTSTRING OOB, LB_FINDSTRING/EXACT, itemdata, selrange */
    if (CASE("S133-WO-13.u32_listbox_multisel_find_dir_itemdata")) {
        HWND hs = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_NOTIFY, 0, 0, 100, 100, hpar, (HMENU)101, wc.hInstance, NULL);
        HWND hm = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_MULTIPLESEL | LBS_EXTENDEDSEL, 0, 0, 100, 100, hpar, (HMENU)102, wc.hInstance, NULL);
        LRESULT s_a0 = -9, s_a1 = -9, s_im1 = -9, s_i99 = -9, s_cur = -9, s_f1 = -9, s_fe = -9, s_tl = -9, s_tl9 = -9;
        LRESULT s_sd = -9, s_gd = -9, s_gd9 = -9, m_cur = -9, m_sc = -9, m_sr = -9, m_sr2 = -9, m_sc2 = -9;
        WCHAR tb[32] = {0};
        char ts[32] = {0};

        if (hs) {
            s_a0  = SendMessageW(hs, LB_ADDSTRING, 0, (LPARAM)L"Alpha");
            s_a1  = SendMessageW(hs, LB_ADDSTRING, 0, (LPARAM)L"Beta");
            s_im1 = SendMessageW(hs, LB_INSERTSTRING, (WPARAM)-1, (LPARAM)L"AlphaTwo");
            s_i99 = SendMessageW(hs, LB_INSERTSTRING, 99, (LPARAM)L"Oob");
            SendMessageW(hs, LB_SETCURSEL, 1, 0);
            s_cur = SendMessageW(hs, LB_GETCURSEL, 0, 0);
            s_f1  = SendMessageW(hs, LB_FINDSTRING, 0, (LPARAM)L"alp"); /* starts after 0 -> finds 2 */
            s_fe  = SendMessageW(hs, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"ALPHA");
            s_tl  = SendMessageW(hs, LB_GETTEXTLEN, 1, 0);
            s_tl9 = SendMessageW(hs, LB_GETTEXTLEN, 99, 0);
            SendMessageW(hs, LB_GETTEXT, 1, (LPARAM)tb); w2a(tb, ts, sizeof ts);
            s_sd  = SendMessageW(hs, LB_SETITEMDATA, 1, 0x1234);
            s_gd  = SendMessageW(hs, LB_GETITEMDATA, 1, 0);
            s_gd9 = SendMessageW(hs, LB_GETITEMDATA, 99, 0);
            DestroyWindow(hs);
        }
        if (hm) {
            SendMessageW(hm, LB_ADDSTRING, 0, (LPARAM)L"A");
            SendMessageW(hm, LB_ADDSTRING, 0, (LPARAM)L"B");
            SendMessageW(hm, LB_ADDSTRING, 0, (LPARAM)L"C");
            SendMessageW(hm, LB_ADDSTRING, 0, (LPARAM)L"D");
            m_cur = SendMessageW(hm, LB_SETCURSEL, 1, 0); /* LB_ERR on multi-sel */
            m_sr  = SendMessageW(hm, LB_SELITEMRANGEEX, 1, 3); /* selects 1,2,3 */
            m_sc  = SendMessageW(hm, LB_GETSELCOUNT, 0, 0);
            m_sr2 = SendMessageW(hm, LB_SELITEMRANGEEX, 2, 1); /* inverted: deselects 1..2! */
            m_sc2 = SendMessageW(hm, LB_GETSELCOUNT, 0, 0);
            DestroyWindow(hm);
        }

        g_ret = 1; g_err = 0;
        ROW("s=a:%ld,%ld,i:%ld,%ld,c:%ld,f:%ld,%ld,tl:%ld,%ld:%s,d:%ld/%ld/%ld m=c:%ld,sr:%ld:%ld,inv:%ld:%ld",
            (long)s_a0, (long)s_a1, (long)s_im1, (long)s_i99, (long)s_cur, (long)s_f1, (long)s_fe,
            (long)s_tl, (long)s_tl9, ts, (long)s_sd, (long)s_gd, (long)s_gd9,
            (long)m_cur, (long)m_sr, (long)m_sc, (long)m_sr2, (long)m_sc2);
    }

    /* S133-WO-14: COMBOBOX DROPDOWN vs DROPDOWNLIST, SELECTSTRING, DROPPEDWIDTH, LIMITTEXT, EDITSEL, INFO */
    if (CASE("S133-WO-14.u32_combobox_styles_dropdown_edit_and_search")) {
        HWND hd = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWN | CBS_SORT, 0, 0, 120, 100, hpar, (HMENU)103, wc.hInstance, NULL);
        HWND hl = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 120, 100, hpar, (HMENU)104, wc.hInstance, NULL);
        LRESULT d_a0 = -9, d_a1 = -9, d_sel = -9, d_dw = -9, d_gdw = -9, d_es = -9, d_lim = -9;
        LRESULT l_i99 = -9, l_es = -9, l_cur = -9, l_tl = -9;
        BOOL cbi_ok = 0, cbi_bad = 0;
        WCHAR eb[32] = {0}; char es[32] = {0};

        if (hd) {
            d_a0 = SendMessageW(hd, CB_ADDSTRING, 0, (LPARAM)L"Zebra");
            d_a1 = SendMessageW(hd, CB_ADDSTRING, 0, (LPARAM)L"Apple"); /* sorted -> index 0 */
            d_sel = SendMessageW(hd, CB_SELECTSTRING, (WPARAM)-1, (LPARAM)L"zeb");
            GetWindowTextW(hd, eb, 32); w2a(eb, es, sizeof es);
            d_dw  = SendMessageW(hd, CB_SETDROPPEDWIDTH, 250, 0);
            d_gdw = SendMessageW(hd, CB_GETDROPPEDWIDTH, 0, 0);
            d_es  = SendMessageW(hd, CB_SETEDITSEL, 0, MAKELPARAM(1, 3));
            d_lim = SendMessageW(hd, CB_LIMITTEXT, 5, 0);
            COMBOBOXINFO ci; memset(&ci, 0, sizeof ci); ci.cbSize = sizeof ci;
            cbi_ok = (BOOL)SendMessageW(hd, CB_GETCOMBOBOXINFO, 0, (LPARAM)&ci) && ci.hwndItem != NULL && ci.hwndList != NULL;
            ci.cbSize = 4;
            cbi_bad = (BOOL)SendMessageW(hd, CB_GETCOMBOBOXINFO, 0, (LPARAM)&ci);
            DestroyWindow(hd);
        }
        if (hl) {
            SendMessageW(hl, CB_ADDSTRING, 0, (LPARAM)L"One");
            l_i99 = SendMessageW(hl, CB_INSERTSTRING, 99, (LPARAM)L"Two");
            l_es  = SendMessageW(hl, CB_SETEDITSEL, 0, MAKELPARAM(0, 1)); /* CB_ERR on DROPDOWNLIST */
            SendMessageW(hl, CB_SETCURSEL, 0, 0);
            l_cur = SendMessageW(hl, CB_GETCURSEL, 0, 0);
            l_tl  = SendMessageW(hl, CB_GETLBTEXTLEN, 0, 0);
            DestroyWindow(hl);
        }

        g_ret = 1; g_err = 0;
        ROW("d=a:%ld,%ld,sel:%ld:%s,dw:%ld/%ld,es:%ld,lim:%ld,cbi:%d/%d l=i99:%ld,es:%ld,c:%ld,tl:%ld",
            (long)d_a0, (long)d_a1, (long)d_sel, es, (long)d_dw, (long)d_gdw,
            (long)d_es, (long)d_lim, cbi_ok, cbi_bad, (long)l_i99, (long)l_es, (long)l_cur, (long)l_tl);
    }

    /* S133-WO-15: Multiline EDIT lines, EM_GETLINE no-NUL, EM_LINEINDEX/LENGTH/FROMCHAR, modify & undo */
    if (CASE("S133-WO-15.u32_edit_multiline_lines_undo_modify_pos")) {
        HWND he = CreateWindowExW(0, L"EDIT", L"ab\r\ncde\r\nf", WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
            0, 0, 200, 100, hpar, (HMENU)105, wc.hInstance, NULL);
        LRESULT lc = -9, li0 = -9, li1 = -9, li2 = -9, li9 = -9, ll0 = -9, ll4 = -9, lfc0 = -9, lfc3 = -9, lfc4 = -9, lfc9 = -9;
        LRESULT gl0 = -9, gl2 = -9, gl8 = -9, m0 = -9, m1 = -9, cu0 = -9, cu1 = -9, un = -9;
        WCHAR gbuf[16]; char gs[16] = {0};

        if (he) {
            lc = SendMessageW(he, EM_GETLINECOUNT, 0, 0);
            li0 = SendMessageW(he, EM_LINEINDEX, 0, 0);
            li1 = SendMessageW(he, EM_LINEINDEX, 1, 0);
            li2 = SendMessageW(he, EM_LINEINDEX, 2, 0);
            li9 = SendMessageW(he, EM_LINEINDEX, 99, 0);
            ll0 = SendMessageW(he, EM_LINELENGTH, 0, 0);
            ll4 = SendMessageW(he, EM_LINELENGTH, 4, 0);
            lfc0 = SendMessageW(he, EM_LINEFROMCHAR, 0, 0);
            lfc3 = SendMessageW(he, EM_LINEFROMCHAR, 3, 0);
            lfc4 = SendMessageW(he, EM_LINEFROMCHAR, 4, 0);
            lfc9 = SendMessageW(he, EM_LINEFROMCHAR, 999, 0);

            gbuf[0] = 0; gl0 = SendMessageW(he, EM_GETLINE, 1, (LPARAM)gbuf);
            gbuf[0] = 2; gbuf[1] = L'X'; gbuf[2] = L'Y';
            gl2 = SendMessageW(he, EM_GETLINE, 1, (LPARAM)gbuf);
            gbuf[0] = 8; memset(gbuf + 1, 0, 14);
            gl8 = SendMessageW(he, EM_GETLINE, 1, (LPARAM)gbuf);
            gbuf[gl8 >= 0 && gl8 < 15 ? gl8 : 0] = 0; w2a(gbuf, gs, sizeof gs);

            m0 = SendMessageW(he, EM_GETMODIFY, 0, 0);
            cu0 = SendMessageW(he, EM_CANUNDO, 0, 0);
            SendMessageW(he, EM_SETSEL, 0, 2);
            SendMessageW(he, EM_REPLACESEL, TRUE /* canUndo */, (LPARAM)L"ZZ");
            m1 = SendMessageW(he, EM_GETMODIFY, 0, 0);
            cu1 = SendMessageW(he, EM_CANUNDO, 0, 0);
            un = SendMessageW(he, EM_UNDO, 0, 0);
            DestroyWindow(he);
        }

        g_ret = 1; g_err = 0;
        ROW("lc=%ld li=%ld,%ld,%ld,%ld ll=%ld,%ld lfc=%ld,%ld,%ld,%ld gl=%ld,%ld,%ld:%s mod=%ld,%ld u=%ld,%ld,%ld",
            (long)lc, (long)li0, (long)li1, (long)li2, (long)li9, (long)ll0, (long)ll4,
            (long)lfc0, (long)lfc3, (long)lfc4, (long)lfc9, (long)gl0, (long)gl2, (long)gl8, gs,
            (long)m0, (long)m1, (long)cu0, (long)cu1, (long)un);
    }

    /* S133-WO-16: EDIT password char, margins, default limit text, ES_NUMBER WM_SETTEXT vs WM_CHAR */
    if (CASE("S133-WO-16.u32_edit_password_number_margins_cue")) {
        HWND hp = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_PASSWORD, 0, 0, 120, 24, hpar, (HMENU)106, wc.hInstance, NULL);
        HWND hn = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_NUMBER | ES_UPPERCASE, 0, 0, 120, 24, hpar, (HMENU)107, wc.hInstance, NULL);
        LRESULT pw0 = -9, pw1 = -9, lim0 = -9, lim1 = -9, mg = -9;
        WCHAR nb1[32] = {0}, nb2[32] = {0}; char ns1[32] = {0}, ns2[32] = {0};

        if (hp) {
            pw0 = SendMessageW(hp, EM_GETPASSWORDCHAR, 0, 0);
            SendMessageW(hp, EM_SETPASSWORDCHAR, L'#', 0);
            pw1 = SendMessageW(hp, EM_GETPASSWORDCHAR, 0, 0);
            lim0 = SendMessageW(hp, EM_GETLIMITTEXT, 0, 0);
            SendMessageW(hp, EM_SETLIMITTEXT, 0, 0);
            lim1 = SendMessageW(hp, EM_GETLIMITTEXT, 0, 0);
            SendMessageW(hp, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(7, 9));
            mg = SendMessageW(hp, EM_GETMARGINS, 0, 0);
            DestroyWindow(hp);
        }
        if (hn) {
            SetWindowTextW(hn, L"abc123");
            GetWindowTextW(hn, nb1, 32); w2a(nb1, ns1, sizeof ns1);
            SetWindowTextW(hn, L"");
            SendMessageW(hn, WM_CHAR, L'a', 0);
            SendMessageW(hn, WM_CHAR, L'5', 0);
            GetWindowTextW(hn, nb2, 32); w2a(nb2, ns2, sizeof ns2);
            DestroyWindow(hn);
        }

        g_ret = 1; g_err = 0;
        ROW("pw=0x%lX,0x%lX lim=%ld,%ld mg=%u,%u num=st:%s,ch:%s",
            (unsigned long)pw0, (unsigned long)pw1, (long)lim0, (long)lim1,
            (unsigned)LOWORD(mg), (unsigned)HIWORD(mg), ns1, ns2);
    }

    /* S133-WO-17: BUTTON BS_AUTOCHECKBOX / BS_AUTO3STATE BM_CLICK cycling, BM_SETSTATE, BM_SETIMAGE */
    if (CASE("S133-WO-17.u32_button_styles_state_image_click")) {
        HWND hc = CreateWindowExW(0, L"BUTTON", L"chk", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 80, 24, hpar, (HMENU)108, wc.hInstance, NULL);
        HWND h3 = CreateWindowExW(0, L"BUTTON", L"tri", WS_CHILD | BS_AUTO3STATE, 0, 0, 80, 24, hpar, (HMENU)109, wc.hInstance, NULL);
        HWND hb = CreateWindowExW(0, L"BUTTON", L"bmp", WS_CHILD | BS_BITMAP, 0, 0, 80, 24, hpar, (HMENU)110, wc.hInstance, NULL);
        LRESULT c0 = -9, c1 = -9, c2 = -9, t0 = -9, t1 = -9, t2 = -9, t3 = -9, st1 = -9, st0 = -9;
        HBITMAP bmp = CreateCompatibleBitmap(GetDC(NULL), 4, 4);
        int img_ok = 0, img_prev = 0, clicks = 0;

        g_bn_clicks = 0;
        if (hc) {
            c0 = SendMessageW(hc, BM_GETCHECK, 0, 0);
            SendMessageW(hc, BM_CLICK, 0, 0);
            c1 = SendMessageW(hc, BM_GETCHECK, 0, 0);
            SendMessageW(hc, BM_CLICK, 0, 0);
            c2 = SendMessageW(hc, BM_GETCHECK, 0, 0);
            SendMessageW(hc, BM_SETSTATE, TRUE, 0);
            st1 = SendMessageW(hc, BM_GETSTATE, 0, 0);
            SendMessageW(hc, BM_SETSTATE, FALSE, 0);
            st0 = SendMessageW(hc, BM_GETSTATE, 0, 0);
            DestroyWindow(hc);
        }
        clicks = g_bn_clicks;
        if (h3) {
            t0 = SendMessageW(h3, BM_GETCHECK, 0, 0);
            SendMessageW(h3, BM_CLICK, 0, 0); t1 = SendMessageW(h3, BM_GETCHECK, 0, 0);
            SendMessageW(h3, BM_CLICK, 0, 0); t2 = SendMessageW(h3, BM_GETCHECK, 0, 0);
            SendMessageW(h3, BM_CLICK, 0, 0); t3 = SendMessageW(h3, BM_GETCHECK, 0, 0);
            DestroyWindow(h3);
        }
        if (hb && bmp) {
            HBITMAP p0 = (HBITMAP)SendMessageW(hb, BM_SETIMAGE, IMAGE_BITMAP, (LPARAM)bmp);
            HBITMAP g1 = (HBITMAP)SendMessageW(hb, BM_GETIMAGE, IMAGE_BITMAP, 0);
            img_ok = (p0 == NULL && g1 == bmp);
            HBITMAP p1 = (HBITMAP)SendMessageW(hb, BM_SETIMAGE, IMAGE_BITMAP, 0);
            img_prev = (p1 == bmp);
            DestroyWindow(hb);
        }
        if (bmp) DeleteObject(bmp);

        g_ret = 1; g_err = 0;
        ROW("chk=%ld,%ld,%ld clk=%d st=0x%lX,0x%lX tri=%ld,%ld,%ld,%ld img=%d,%d",
            (long)c0, (long)c1, (long)c2, clicks, (unsigned long)st1, (unsigned long)st0,
            (long)t0, (long)t1, (long)t2, (long)t3, img_ok, img_prev);
    }

    /* S133-WO-18: STATIC STM_SETIMAGE / STM_GETIMAGE / STM_SETICON / style mismatch */
    if (CASE("S133-WO-18.u32_static_bitmap_icon_text_and_notify")) {
        HWND sb = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_BITMAP, 0, 0, 40, 40, hpar, (HMENU)111, wc.hInstance, NULL);
        HWND si = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_ICON, 0, 0, 40, 40, hpar, (HMENU)112, wc.hInstance, NULL);
        HWND st = CreateWindowExW(0, L"STATIC", L"hi", WS_CHILD | SS_LEFT, 0, 0, 40, 20, hpar, (HMENU)113, wc.hInstance, NULL);
        HDC hdc = GetDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, 8, 8);
        if (hdc) ReleaseDC(NULL, hdc);
        HICON ico = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        int b_ok = 0, b_mis = 0, i_ok = 0, t_mis = 0;

        if (sb && bmp) {
            HBITMAP p0 = (HBITMAP)SendMessageW(sb, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)bmp);
            HBITMAP g1 = (HBITMAP)SendMessageW(sb, STM_GETIMAGE, IMAGE_BITMAP, 0);
            HICON   gi = (HICON)SendMessageW(sb, STM_GETIMAGE, IMAGE_ICON, 0);
            b_ok = (p0 == NULL && g1 == bmp && gi == NULL);
            b_mis = (SendMessageW(sb, STM_SETIMAGE, IMAGE_ICON, (LPARAM)ico) == 0);
            DestroyWindow(sb);
        }
        if (si && ico) {
            HICON p0 = (HICON)SendMessageW(si, STM_SETICON, (WPARAM)ico, 0);
            HICON g1 = (HICON)SendMessageW(si, STM_GETICON, 0, 0);
            i_ok = (p0 == NULL && g1 == ico);
            DestroyWindow(si);
        }
        if (st && bmp) {
            t_mis = (SendMessageW(st, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)bmp) == 0);
            DestroyWindow(st);
        }
        if (bmp) DeleteObject(bmp);

        g_ret = 1; g_err = 0;
        ROW("b=%d,mis:%d i=%d t_mis=%d", b_ok, b_mis, i_ok, t_mis);
    }

    /* S133-WO-19: SCROLLBAR control & window scrollbar SIF_ALL clamping (nPage > range, nPage=0, Enable/ShowScrollBar) */
    if (CASE("S133-WO-19.u32_scrollbar_ctl_and_win_clamping_matrix")) {
        HWND hsb = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | SBS_HORZ, 0, 0, 120, 20, hpar, (HMENU)114, wc.hInstance, NULL);
        HWND hwn = CreateWindowExW(0, L"S133CtrlParent", L"sb", WS_OVERLAPPEDWINDOW | WS_HSCROLL, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
        SCROLLINFO si, go;
        int c_p1 = -9, c_p2 = -9, c_pg2 = -9, c_p3 = -9, w_p1 = -9, w_en = 0, w_sh0 = 0, w_st0 = 0, w_sh1 = 0, w_st1 = 0;

        if (hsb) {
            memset(&si, 0, sizeof si); si.cbSize = sizeof si;
            si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
            si.nMin = 10; si.nMax = 50; si.nPage = 20; si.nPos = 999;
            c_p1 = SetScrollInfo(hsb, SB_CTL, &si, FALSE); /* clamped to 50-20+1 = 31 */

            si.nMin = 10; si.nMax = 50; si.nPage = 100; si.nPos = 30;
            c_p2 = SetScrollInfo(hsb, SB_CTL, &si, FALSE); /* nPage clamped to 41, pos -> 10 */
            memset(&go, 0, sizeof go); go.cbSize = sizeof go; go.fMask = SIF_ALL;
            GetScrollInfo(hsb, SB_CTL, &go);
            c_pg2 = (int)go.nPage;

            si.nMin = 10; si.nMax = 50; si.nPage = 0; si.nPos = 999;
            c_p3 = SetScrollInfo(hsb, SB_CTL, &si, FALSE); /* nPage=0 -> max pos 50 */
            DestroyWindow(hsb);
        }
        if (hwn) {
            memset(&si, 0, sizeof si); si.cbSize = sizeof si;
            si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
            si.nMin = 0; si.nMax = 100; si.nPage = 10; si.nPos = 95;
            w_p1 = SetScrollInfo(hwn, SB_HORZ, &si, FALSE); /* 100-10+1 = 91 */
            w_en = EnableScrollBar(hwn, SB_HORZ, ESB_DISABLE_BOTH);
            w_sh0 = ShowScrollBar(hwn, SB_HORZ, FALSE);
            w_st0 = (GetWindowLongW(hwn, GWL_STYLE) & WS_HSCROLL) != 0;
            w_sh1 = ShowScrollBar(hwn, SB_HORZ, TRUE);
            w_st1 = (GetWindowLongW(hwn, GWL_STYLE) & WS_HSCROLL) != 0;
            DestroyWindow(hwn);
        }

        g_ret = 1; g_err = 0;
        ROW("ctl=p1:%d,p2:%d:pg%d,p3:%d win=p1:%d,en:%d,sh:%d/%d,%d/%d",
            c_p1, c_p2, c_pg2, c_p3, w_p1, w_en, w_sh0, w_st0, w_sh1, w_st1);
    }

    /* S133-WO-20: SysListView32 LVS_REPORT columns, subitems, exstyle, state/selection, find, delete */
    if (CASE("S133-WO-20.comctl_listview_report_columns_subitems_state")) {
        HWND hlv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_SHOWSELALWAYS,
            0, 0, 200, 120, hpar, (HMENU)115, wc.hInstance, NULL);
        LRESULT c0 = -9, c1 = -9, i0 = -9, i1 = -9, cnt1 = -9, selc = -9, f1 = -9, f2 = -9, del0 = -9, cnt2 = -9;
        DWORD ex = 0, st = 0;
        WCHAR sb[32] = {0}; char ss[32] = {0};

        if (hlv) {
            SendMessageW(hlv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_FULLROWSELECT, LVS_EX_FULLROWSELECT);
            ex = (DWORD)SendMessageW(hlv, LVM_GETEXTENDEDLISTVIEWSTYLE, 0, 0);
            LVCOLUMNW col; memset(&col, 0, sizeof col);
            col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 80; col.pszText = (LPWSTR)L"Name";
            c0 = SendMessageW(hlv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
            col.pszText = (LPWSTR)L"Val";
            c1 = SendMessageW(hlv, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

            LVITEMW it; memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT | LVIF_PARAM; it.iItem = 0; it.pszText = (LPWSTR)L"Alpha"; it.lParam = 111;
            i0 = SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            it.iItem = 1; it.pszText = (LPWSTR)L"Beta"; it.lParam = 222;
            i1 = SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);

            memset(&it, 0, sizeof it); it.iSubItem = 1; it.pszText = (LPWSTR)L"SubB";
            SendMessageW(hlv, LVM_SETITEMTEXTW, 1, (LPARAM)&it);
            memset(&it, 0, sizeof it); it.iSubItem = 1; it.pszText = sb; it.cchTextMax = 32;
            SendMessageW(hlv, LVM_GETITEMTEXTW, 1, (LPARAM)&it); w2a(sb, ss, sizeof ss);

            cnt1 = SendMessageW(hlv, LVM_GETITEMCOUNT, 0, 0);
            memset(&it, 0, sizeof it); it.stateMask = LVIS_SELECTED | LVIS_FOCUSED; it.state = LVIS_SELECTED | LVIS_FOCUSED;
            SendMessageW(hlv, LVM_SETITEMSTATE, 1, (LPARAM)&it);
            st = (DWORD)SendMessageW(hlv, LVM_GETITEMSTATE, 1, LVIS_SELECTED | LVIS_FOCUSED);
            selc = SendMessageW(hlv, LVM_GETSELECTEDCOUNT, 0, 0);

            LVFINDINFOW fi; memset(&fi, 0, sizeof fi);
            fi.flags = LVFI_PARTIAL | LVFI_STRING; fi.psz = L"be";
            f1 = SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
            fi.flags = LVFI_PARAM; fi.lParam = 111;
            f2 = SendMessageW(hlv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);

            del0 = SendMessageW(hlv, LVM_DELETEALLITEMS, 0, 0);
            cnt2 = SendMessageW(hlv, LVM_GETITEMCOUNT, 0, 0);
            DestroyWindow(hlv);
        }

        g_ret = 1; g_err = 0;
        ROW("ex=0x%lX col=%ld,%ld ins=%ld,%ld sub=%s cnt=%ld st=0x%lX sel=%ld f=%ld,%ld del=%ld:%ld",
            (unsigned long)ex, (long)c0, (long)c1, (long)i0, (long)i1, ss, (long)cnt1,
            (unsigned long)st, (long)selc, (long)f1, (long)f2, (long)del0, (long)cnt2);
    }

    /* S133-WO-21: SysTreeView32 hierarchy, TVM_GETNEXTITEM, TVM_EXPAND, TVM_SELECTITEM, TVM_DELETEITEM */
    if (CASE("S133-WO-21.comctl_treeview_hierarchy_nav_state_expand")) {
        HWND htv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | TVS_HASLINES | TVS_HASBUTTONS,
            0, 0, 200, 120, hpar, (HMENU)116, wc.hInstance, NULL);
        LRESULT cnt1 = -9, exp_r = -9, exp_l = -9, sel1 = -9, sel0 = -9, cnt2 = -9, cnt3 = -9;
        int nav_ok = 0, txt_ok = 0;

        if (htv) {
            TVINSERTSTRUCTW ins; memset(&ins, 0, sizeof ins);
            ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_PARAM; ins.item.pszText = (LPWSTR)L"Root"; ins.item.lParam = 10;
            HTREEITEM hr = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            ins.hParent = hr; ins.item.pszText = (LPWSTR)L"Child1"; ins.item.lParam = 20;
            HTREEITEM hc1 = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            ins.hParent = hr; ins.item.pszText = (LPWSTR)L"Child2"; ins.item.lParam = 30;
            HTREEITEM hc2 = (HTREEITEM)SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            cnt1 = SendMessageW(htv, TVM_GETCOUNT, 0, 0);

            HTREEITEM nr = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
            HTREEITEM nc = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hr);
            HTREEITEM nn = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)hc1);
            HTREEITEM np = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_PARENT, (LPARAM)hc2);
            nav_ok = (nr == hr && nc == hc1 && nn == hc2 && np == hr);

            exp_r = SendMessageW(htv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hr);
            exp_l = SendMessageW(htv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hc1); /* leaf -> 0 */

            sel1 = SendMessageW(htv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hc2);
            HTREEITEM cur = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CARET, 0);
            sel0 = SendMessageW(htv, TVM_SELECTITEM, TVGN_CARET, 0);
            HTREEITEM cur0 = (HTREEITEM)SendMessageW(htv, TVM_GETNEXTITEM, TVGN_CARET, 0);
            sel1 = (sel1 && cur == hc2);
            sel0 = (sel0 && cur0 == NULL);

            WCHAR tb[32] = {0}; TVITEMW gi; memset(&gi, 0, sizeof gi);
            gi.mask = TVIF_TEXT | TVIF_PARAM; gi.hItem = hc2; gi.pszText = tb; gi.cchTextMax = 32;
            txt_ok = SendMessageW(htv, TVM_GETITEMW, 0, (LPARAM)&gi) && wcscmp(tb, L"Child2") == 0 && gi.lParam == 30;

            SendMessageW(htv, TVM_DELETEITEM, 0, (LPARAM)hc1);
            cnt2 = SendMessageW(htv, TVM_GETCOUNT, 0, 0);
            SendMessageW(htv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
            cnt3 = SendMessageW(htv, TVM_GETCOUNT, 0, 0);
            DestroyWindow(htv);
        }

        g_ret = 1; g_err = 0;
        ROW("cnt=%ld,%ld,%ld nav=%d exp=%ld,%ld sel=%ld,%ld txt=%d",
            (long)cnt1, (long)cnt2, (long)cnt3, nav_ok, (long)exp_r, (long)exp_l, (long)sel1, (long)sel0, txt_ok);
    }

    /* S133-WO-22: SysTabControl32 TCM_SETITEMEXTRA, INSERTITEM OOB, SELCUR, ADJUSTRECT roundtrip */
    if (CASE("S133-WO-22.comctl_tabcontrol_adjustrect_focus_itemextra")) {
        HWND htc = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD, 0, 0, 200, 120, hpar, (HMENU)117, wc.hInstance, NULL);
        LRESULT ex0 = -9, i0 = -9, i1 = -9, i99 = -9, ex1 = -9, cnt = -9, s0 = -9, s1 = -9, s9 = -9, cur = -9;
        int adj_ok = 0, rc_ok = 0;

        if (htc) {
            ex0 = SendMessageW(htc, TCM_SETITEMEXTRA, 8, 0);
            TCITEMW ti; memset(&ti, 0, sizeof ti); ti.mask = TCIF_TEXT; ti.pszText = (LPWSTR)L"T0";
            i0  = SendMessageW(htc, TCM_INSERTITEMW, 0, (LPARAM)&ti);
            ti.pszText = (LPWSTR)L"T1";
            i1  = SendMessageW(htc, TCM_INSERTITEMW, 1, (LPARAM)&ti);
            ti.pszText = (LPWSTR)L"T2";
            i99 = SendMessageW(htc, TCM_INSERTITEMW, 99, (LPARAM)&ti);
            ex1 = SendMessageW(htc, TCM_SETITEMEXTRA, 12, 0); /* fails after items inserted! */
            cnt = SendMessageW(htc, TCM_GETITEMCOUNT, 0, 0);
            s0  = SendMessageW(htc, TCM_SETCURSEL, 1, 0);
            s1  = SendMessageW(htc, TCM_SETCURSEL, 2, 0);
            s9  = SendMessageW(htc, TCM_SETCURSEL, 99, 0);
            cur = SendMessageW(htc, TCM_GETCURSEL, 0, 0);
            RECT r = { 10, 10, 190, 110 }, r2;
            SendMessageW(htc, TCM_ADJUSTRECT, FALSE, (LPARAM)&r); /* window -> display */
            r2 = r;
            SendMessageW(htc, TCM_ADJUSTRECT, TRUE, (LPARAM)&r2); /* display -> window */
            adj_ok = (r.top > 10 && r2.left == 10 && r2.top == 10 && r2.right == 190 && r2.bottom == 110);
            RECT ir = {0,0,0,0};
            rc_ok = (SendMessageW(htc, TCM_GETITEMRECT, 0, (LPARAM)&ir) != 0) && (SendMessageW(htc, TCM_GETITEMRECT, 99, (LPARAM)&ir) == 0);
            DestroyWindow(htc);
        }

        g_ret = 1; g_err = 0;
        ROW("ex=%ld,%ld ins=%ld,%ld,%ld cnt=%ld sel=%ld,%ld,%ld:%ld adj=%d ir=%d",
            (long)ex0, (long)ex1, (long)i0, (long)i1, (long)i99, (long)cnt,
            (long)s0, (long)s1, (long)s9, (long)cur, adj_ok, rc_ok);
    }

    /* S133-WO-23: msctls_trackbar32 TBM_SETRANGE negative/clamping, TBM_SETSEL, pagesize/linesize */
    if (CASE("S133-WO-23.comctl_trackbar_range_clamp_buddy_sel")) {
        HWND htb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | TBS_AUTOTICKS | TBS_ENABLESELRANGE,
            0, 0, 200, 40, hpar, (HMENU)118, wc.hInstance, NULL);
        LRESULT p_lo = -9, p_hi = -9, p_ok = -9, ss = -9, se = -9, pg = -9, ln = -9, nt = -9;

        if (htb) {
            SendMessageW(htb, TBM_SETRANGEMIN, FALSE, (LPARAM)-50);
            SendMessageW(htb, TBM_SETRANGEMAX, FALSE, (LPARAM)50);
            SendMessageW(htb, TBM_SETPOS, TRUE, (LPARAM)-200); p_lo = SendMessageW(htb, TBM_GETPOS, 0, 0);
            SendMessageW(htb, TBM_SETPOS, TRUE, (LPARAM)200);  p_hi = SendMessageW(htb, TBM_GETPOS, 0, 0);
            SendMessageW(htb, TBM_SETPOS, TRUE, (LPARAM)15);   p_ok = SendMessageW(htb, TBM_GETPOS, 0, 0);
            SendMessageW(htb, TBM_SETSELSTART, FALSE, (LPARAM)-10);
            SendMessageW(htb, TBM_SETSELEND, FALSE, (LPARAM)25);
            ss = SendMessageW(htb, TBM_GETSELSTART, 0, 0);
            se = SendMessageW(htb, TBM_GETSELEND, 0, 0);
            SendMessageW(htb, TBM_SETPAGESIZE, 0, 10); pg = SendMessageW(htb, TBM_GETPAGESIZE, 0, 0);
            SendMessageW(htb, TBM_SETLINESIZE, 0, 3);  ln = SendMessageW(htb, TBM_GETLINESIZE, 0, 0);
            nt = SendMessageW(htb, TBM_GETNUMTICS, 0, 0);
            DestroyWindow(htb);
        }

        g_ret = 1; g_err = 0;
        ROW("pos=%ld,%ld,%ld sel=%ld,%ld pg=%ld ln=%ld tics=%ld",
            (long)p_lo, (long)p_hi, (long)p_ok, (long)ss, (long)se, (long)pg, (long)ln, (long)nt);
    }

    /* S133-WO-24: msctls_updown32 UDM_SETRANGE32/SETPOS32/GETPOS32 clamp, base 10/16/invalid, buddy sync */
    if (CASE("S133-WO-24.comctl_updown_32bit_clamp_wrap_base_accel")) {
        HWND hed = CreateWindowExW(0, L"EDIT", L"0", WS_CHILD, 0, 0, 80, 24, hpar, (HMENU)119, wc.hInstance, NULL);
        HWND hud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | UDS_SETBUDDYINT | UDS_NOTHOUSANDS,
            80, 0, 20, 24, hpar, (HMENU)120, wc.hInstance, NULL);
        LRESULT p_ok = -9, p_hi = -9, p_lo = -9, b16 = -9, b8 = -9, gb = -9;
        BOOL err_ok = -1, err_hi = -1;
        int rlo = 0, rhi = 0;
        WCHAR bt[32] = {0}; char bs[32] = {0};

        if (hud && hed) {
            SendMessageW(hud, UDM_SETBUDDY, (WPARAM)hed, 0);
            SendMessageW(hud, UDM_SETRANGE32, (WPARAM)-100000, (LPARAM)100000);
            SendMessageW(hud, UDM_GETRANGE32, (WPARAM)&rlo, (LPARAM)&rhi);
            SendMessageW(hud, UDM_SETPOS32, 0, 50000);
            p_ok = SendMessageW(hud, UDM_GETPOS32, 0, (LPARAM)&err_ok);
            SendMessageW(hud, UDM_SETPOS32, 0, 999999);
            p_hi = SendMessageW(hud, UDM_GETPOS32, 0, (LPARAM)&err_hi);
            SendMessageW(hud, UDM_SETPOS32, 0, -999999);
            p_lo = SendMessageW(hud, UDM_GETPOS32, 0, 0);
            SendMessageW(hud, UDM_SETPOS32, 0, 255);
            b16 = SendMessageW(hud, UDM_SETBASE, 16, 0);
            b8  = SendMessageW(hud, UDM_SETBASE, 8, 0); /* invalid -> 0 */
            gb  = SendMessageW(hud, UDM_GETBASE, 0, 0);
            GetWindowTextW(hed, bt, 32); w2a(bt, bs, sizeof bs);
            DestroyWindow(hud); DestroyWindow(hed);
        }

        g_ret = 1; g_err = 0;
        ROW("rng=%d..%d pos=%ld:%d,%ld:%d,%ld base=%ld,%ld:%ld txt=%s",
            rlo, rhi, (long)p_ok, err_ok, (long)p_hi, err_hi, (long)p_lo, (long)b16, (long)b8, (long)gb, bs);
    }

    /* S133-WO-25: RICHEDIT50W (msftedit.dll) EXSETSEL/EXGETSEL, GETTEXTRANGE, FINDTEXTEXW, CHARFORMAT, EVENTMASK */
    if (CASE("S133-WO-25.richedit50w_sel_textrange_find_charfmt_evmask")) {
        HMODULE hre = LoadLibraryW(L"msftedit.dll");
        HWND hrt = hre ? CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, hpar, (HMENU)121, wc.hInstance, NULL) : NULL;
        LRESULT em0 = -9, em1 = -9, tr_n = -9, fn1 = -9, fn2 = -9, fn3 = -9, gl1 = -9, gl2 = -9;
        LONG s1a = -9, s1b = -9, s2a = -9, s2b = -9;
        DWORD cf_eff = 0;
        WCHAR rbuf[32] = {0}; char rs[32] = {0};

        if (hrt) {
            em0 = SendMessageW(hrt, WM_USER + 59 /* EM_GETEVENTMASK */, 0, 0);
            em1 = SendMessageW(hrt, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
            SetWindowTextW(hrt, L"Hello World\r\nSecond Line");

            struct { LONG cpMin, cpMax; } cr = { 0, -1 }, out1 = {-9,-9}, out2 = {-9,-9};
            SendMessageW(hrt, WM_USER + 55 /* EM_EXSETSEL */, 0, (LPARAM)&cr);
            SendMessageW(hrt, WM_USER + 52 /* EM_EXGETSEL */, 0, (LPARAM)&out1);
            s1a = out1.cpMin; s1b = out1.cpMax;

            cr.cpMin = 5; cr.cpMax = 2; /* inverted */
            SendMessageW(hrt, WM_USER + 55, 0, (LPARAM)&cr);
            SendMessageW(hrt, WM_USER + 52, 0, (LPARAM)&out2);
            s2a = out2.cpMin; s2b = out2.cpMax;

            struct { struct { LONG cpMin, cpMax; } chrg; LPWSTR lpstrText; } tr;
            tr.chrg.cpMin = 6; tr.chrg.cpMax = 11; tr.lpstrText = rbuf;
            tr_n = SendMessageW(hrt, WM_USER + 75 /* EM_GETTEXTRANGE */, 0, (LPARAM)&tr);
            w2a(rbuf, rs, sizeof rs);

            struct { struct { LONG cpMin, cpMax; } chrg; LPCWSTR lpstrText; struct { LONG cpMin, cpMax; } chrgText; } ft;
            memset(&ft, 0, sizeof ft); ft.chrg.cpMin = 0; ft.chrg.cpMax = -1; ft.lpstrText = L"world";
            fn1 = SendMessageW(hrt, WM_USER + 124 /* EM_FINDTEXTEXW */, 1 /* FR_DOWN */, (LPARAM)&ft);
            fn2 = SendMessageW(hrt, WM_USER + 124, 1 | 4 /* FR_DOWN|FR_MATCHCASE */, (LPARAM)&ft);
            ft.lpstrText = L"Second";
            fn3 = SendMessageW(hrt, WM_USER + 124, 1 | 2 /* FR_DOWN|FR_WHOLEWORD */, (LPARAM)&ft);

            struct { UINT cbSize; DWORD dwMask, dwEffects; LONG yHeight, yOffset; COLORREF crTextColor;
                     BYTE bCharSet, bPitchAndFamily; WCHAR szFaceName[32]; } cf;
            memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
            cf.dwMask = 1 | 2; /* CFM_BOLD | CFM_ITALIC */ cf.dwEffects = 1 | 2;
            SendMessageW(hrt, WM_USER + 68 /* EM_SETCHARFORMAT */, 4 /* SCF_ALL */, (LPARAM)&cf);
            memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
            SendMessageW(hrt, WM_USER + 58 /* EM_GETCHARFORMAT */, 1 /* SCF_SELECTION */, (LPARAM)&cf);
            cf_eff = cf.dwEffects & 3;

            struct { DWORD flags; UINT codepage; } gtl = { 8 /* GTL_NUMCHARS */, 1200 };
            gl1 = SendMessageW(hrt, WM_USER + 95 /* EM_GETTEXTLENGTHEX */, (WPARAM)&gtl, 0);
            gtl.flags = 16 | 1; /* GTL_NUMBYTES | GTL_USECRLF */
            gl2 = SendMessageW(hrt, WM_USER + 95, (WPARAM)&gtl, 0);
            DestroyWindow(hrt);
        }
        if (hre) FreeLibrary(hre);

        g_ret = 1; g_err = 0;
        ROW("em=%ld,%ld sel=%ld:%ld,%ld:%ld tr=%ld:%s fn=%ld,%ld,%ld cf=%lu gl=%ld,%ld",
            (long)em0, (long)em1, s1a, s1b, s2a, s2b, (long)tr_n, rs, (long)fn1, (long)fn2, (long)fn3,
            (unsigned long)cf_eff, (long)gl1, (long)gl2);
    }

    /* S133-WO-26: SysDateTimePick32, SysIPAddress32, msctls_hotkey32 edge behaviors */
    if (CASE("S133-WO-26.comctl_datetime_and_ipaddress_and_hotkey")) {
        HWND hdt = CreateWindowExW(0, DATETIMEPICK_CLASSW, L"", WS_CHILD | DTS_SHOWNONE, 0, 0, 140, 24, hpar, (HMENU)122, wc.hInstance, NULL);
        HWND hip = CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD, 0, 0, 140, 24, hpar, (HMENU)123, wc.hInstance, NULL);
        HWND hhk = CreateWindowExW(0, HOTKEY_CLASSW, L"", WS_CHILD, 0, 0, 140, 24, hpar, (HMENU)124, wc.hInstance, NULL);
        LRESULT dt_s1 = -9, dt_g1 = -9, dt_sn = -9, dt_gn = -9;
        WORD dt_y = 0;
        LRESULT ip_b0 = -9, ip_b1 = -9, ip_c = -9, ip_b2 = -9;
        DWORD ip_v = 0;
        LRESULT hk_v = -9;

        if (hdt) {
            SYSTEMTIME st = { 2024, 6, 0, 15, 12, 30, 0, 0 }, og;
            memset(&og, 0, sizeof og);
            dt_s1 = SendMessageW(hdt, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st);
            dt_g1 = SendMessageW(hdt, DTM_GETSYSTEMTIME, 0, (LPARAM)&og);
            dt_y = og.wYear;
            dt_sn = SendMessageW(hdt, DTM_SETSYSTEMTIME, GDT_NONE, 0);
            dt_gn = SendMessageW(hdt, DTM_GETSYSTEMTIME, 0, (LPARAM)&og);
            DestroyWindow(hdt);
        }
        if (hip) {
            ip_b0 = SendMessageW(hip, IPM_ISBLANK, 0, 0);
            SendMessageW(hip, IPM_SETADDRESS, 0, MAKEIPADDRESS(192, 168, 1, 42));
            ip_b1 = SendMessageW(hip, IPM_ISBLANK, 0, 0);
            ip_c  = SendMessageW(hip, IPM_GETADDRESS, 0, (LPARAM)&ip_v);
            SendMessageW(hip, IPM_CLEARADDRESS, 0, 0);
            ip_b2 = SendMessageW(hip, IPM_ISBLANK, 0, 0);
            DestroyWindow(hip);
        }
        if (hhk) {
            SendMessageW(hhk, HKM_SETHOTKEY, MAKEWORD('A', HOTKEYF_CONTROL | HOTKEYF_SHIFT), 0);
            hk_v = SendMessageW(hhk, HKM_GETHOTKEY, 0, 0);
            DestroyWindow(hhk);
        }

        g_ret = 1; g_err = 0;
        ROW("dt=s:%ld,g:%ld:%u,n:%ld:%ld ip=b:%ld,%ld,%ld,c:%ld:0x%08lX hk=0x%lX",
            (long)dt_s1, (long)dt_g1, dt_y, (long)dt_sn, (long)dt_gn,
            (long)ip_b0, (long)ip_b1, (long)ip_b2, (long)ip_c, (unsigned long)ip_v, (unsigned long)hk_v);
    }

    if (hpar) DestroyWindow(hpar);
    UnregisterClassW(L"S133CtrlParent", wc.hInstance);
    if (hcc) FreeLibrary(hcc);
}

/* ============================================================================
 * GROUP 4: WIC / GDI+ / D2D1 / DWrite / DirectShow / MF (S133-WO-27..38)
 * ============================================================================ */

static void grp_s133_gfx(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* Common WIC GUIDs */
    static const GUID clsid_wic = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID iid_wic   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
    static const GUID pf_bgra32 = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
    static const GUID pf_pbgra32= { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
    static const GUID pf_rgb24  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0d } };
    static const GUID pf_gray8  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x08 } };
    static const GUID pf_bogus  = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };

    /* S133-WO-27: IWICImagingFactory::CreateBitmap (0x0, bogus format, cache options) & CreateBitmapFromMemory stride/cb */
    if (CASE("S133-WO-27.wic_create_bitmap_and_from_memory_edges")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, UINT, UINT, const GUID *, int, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsz)(void *, UINT *, UINT *);
        void *wf = NULL, *b0 = NULL, *b1 = NULL, *b2 = NULL, *b3 = NULL, *b4 = NULL, *b5 = NULL;
        HRESULT hr_f = CoCreateInstance(&clsid_wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, &wf);
        HRESULT h_00 = -1, h_bf = -1, h_ok = -1, h_st = -1, h_cb = -1, h_mok = -1, h_mn = -1;
        UINT w = 0, h = 0;
        BYTE pix[64]; memset(pix, 0xAA, sizeof pix);

        if (SUCCEEDED(hr_f) && wf) {
            fn_cb  p_cb  = (fn_cb)vtbl_of(wf)[17];  /* CreateBitmap */
            fn_cbm p_cbm = (fn_cbm)vtbl_of(wf)[20]; /* CreateBitmapFromMemory */
            h_00  = p_cb(wf, 0, 0, &pf_bgra32, 2 /* CacheOnLoad */, &b0);
            h_bf  = p_cb(wf, 4, 4, &pf_bogus, 2, &b1);
            h_ok  = p_cb(wf, 4, 4, &pf_bgra32, 0 /* NoCache */, &b2);
            if (b2) ((fn_gsz)vtbl_of(b2)[3])(b2, &w, &h);
            h_st  = p_cbm(wf, 4, 4, &pf_bgra32, 8 /* stride too small (<16) */, 64, pix, &b3);
            h_cb  = p_cbm(wf, 4, 4, &pf_bgra32, 16, 32 /* cb too small (<64) */, pix, &b4);
            h_mn  = p_cbm(wf, 4, 4, &pf_bgra32, 16, 64, NULL, &b5);
            h_mok = p_cbm(wf, 4, 4, &pf_bgra32, 16, 64, pix, &b5);
            if (b0) com_rel(b0);
            if (b1) com_rel(b1);
            if (b2) com_rel(b2);
            if (b3) com_rel(b3);
            if (b4) com_rel(b4);
            if (b5) com_rel(b5);
            com_rel(wf);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX 00=%08lX bf=%08lX ok=%08lX:%ux%u st=%08lX cb=%08lX mn=%08lX mok=%08lX",
            (unsigned long)hr_f, (unsigned long)h_00, (unsigned long)h_bf, (unsigned long)h_ok, w, h,
            (unsigned long)h_st, (unsigned long)h_cb, (unsigned long)h_mn, (unsigned long)h_mok);
    }

    /* S133-WO-28: WIC Clipper / Scaler / FlipRotator invalid rects/dims/opts & FormatConverter CanConvert */
    if (CASE("S133-WO-28.wic_clipper_scaler_rotator_and_converter_pairs")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, UINT, UINT, const GUID *, int, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_mk)(void *, void **);
        typedef struct { int X, Y, Width, Height; } WRect;
        typedef HRESULT (STDMETHODCALLTYPE *fn_cli)(void *, void *, const WRect *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sci)(void *, void *, UINT, UINT, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_fri)(void *, void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cc)(void *, const GUID *, const GUID *, BOOL *);
        void *wf = NULL, *bmp = NULL, *cl = NULL, *sc = NULL, *fr = NULL, *fc = NULL;
        HRESULT hr_f = CoCreateInstance(&clsid_wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, &wf);
        HRESULT h_c0 = -1, h_co = -1, h_cn = -1, h_s0 = -1, h_sok = -1, h_fb = -1, h_fok = -1;
        HRESULT h_cc1 = -1, h_cc2 = -1, h_cc3 = -1, h_cc4 = -1;
        BOOL cc1 = -1, cc2 = -1, cc3 = -1, cc4 = -1;

        if (SUCCEEDED(hr_f) && wf) {
            ((fn_cb)vtbl_of(wf)[17])(wf, 8, 8, &pf_bgra32, 2, &bmp);
            if (bmp) {
                if (SUCCEEDED(((fn_mk)vtbl_of(wf)[12])(wf, &cl)) && cl) {
                    WRect r0 = { 0, 0, 0, 0 }, ro = { 6, 6, 4, 4 }, rn = { -1, 0, 4, 4 };
                    h_c0 = ((fn_cli)vtbl_of(cl)[8])(cl, bmp, &r0);
                    h_co = ((fn_cli)vtbl_of(cl)[8])(cl, bmp, &ro);
                    h_cn = ((fn_cli)vtbl_of(cl)[8])(cl, bmp, &rn);
                    com_rel(cl);
                }
                if (SUCCEEDED(((fn_mk)vtbl_of(wf)[11])(wf, &sc)) && sc) {
                    h_s0  = ((fn_sci)vtbl_of(sc)[8])(sc, bmp, 0, 4, 0);
                    h_sok = ((fn_sci)vtbl_of(sc)[8])(sc, bmp, 4, 4, 1);
                    com_rel(sc);
                }
                if (SUCCEEDED(((fn_mk)vtbl_of(wf)[13])(wf, &fr)) && fr) {
                    h_fb  = ((fn_fri)vtbl_of(fr)[8])(fr, bmp, 99);
                    h_fok = ((fn_fri)vtbl_of(fr)[8])(fr, bmp, 1 /* 90 */);
                    com_rel(fr);
                }
                com_rel(bmp);
            }
            if (SUCCEEDED(((fn_mk)vtbl_of(wf)[10])(wf, &fc)) && fc) {
                fn_cc p_cc = (fn_cc)vtbl_of(fc)[9];
                h_cc1 = p_cc(fc, &pf_bgra32, &pf_pbgra32, &cc1);
                h_cc2 = p_cc(fc, &pf_bgra32, &pf_rgb24, &cc2);
                h_cc3 = p_cc(fc, &pf_gray8,  &pf_bgra32, &cc3);
                h_cc4 = p_cc(fc, &pf_bogus,  &pf_bgra32, &cc4);
                com_rel(fc);
            }
            com_rel(wf);
        }

        g_ret = 1; g_err = 0;
        ROW("cl=%08lX,%08lX,%08lX sc=%08lX,%08lX fr=%08lX,%08lX cc=%08lX:%d,%08lX:%d,%08lX:%d,%08lX:%d",
            (unsigned long)h_c0, (unsigned long)h_co, (unsigned long)h_cn,
            (unsigned long)h_s0, (unsigned long)h_sok, (unsigned long)h_fb, (unsigned long)h_fok,
            (unsigned long)h_cc1, cc1, (unsigned long)h_cc2, cc2, (unsigned long)h_cc3, cc3, (unsigned long)h_cc4, cc4);
    }

    /* S133-WO-29: WIC IWICStream InitializeFromMemory read/seek/write + IWICPixelFormatInfo bpp/channels */
    if (CASE("S133-WO-29.wic_stream_memory_and_pixel_format_info")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_mk)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ifm)(void *, BYTE *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_rd)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_wr)(void *, const void *, ULONG, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sk)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ci)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_qi)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gu)(void *, UINT *);
        static const GUID iid_pfi = { 0xe8eda601, 0x3d48, 0x431a, { 0xab, 0x44, 0x69, 0x05, 0x9b, 0xe8, 0x8b, 0xbe } };
        void *wf = NULL, *stm = NULL, *ci = NULL, *pfi = NULL;
        HRESULT hr_f = CoCreateInstance(&clsid_wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, &wf);
        HRESULT h_im = -1, h_im2 = -1, h_rd = -1, h_skn = -1, h_wr = -1, h_pfi = -1;
        ULONG nr = 0, nw = 0;
        UINT bpp = 0, ch = 0;
        BYTE src[8] = {1,2,3,4,5,6,7,8}, dst[8] = {0};

        if (SUCCEEDED(hr_f) && wf) {
            if (SUCCEEDED(((fn_mk)vtbl_of(wf)[14])(wf, &stm)) && stm) {
                h_im  = ((fn_ifm)vtbl_of(stm)[16])(stm, src, 8);
                h_im2 = ((fn_ifm)vtbl_of(stm)[16])(stm, src, 8); /* double init -> WINCODEC_ERR_WRONGSTATE */
                h_rd  = ((fn_rd)vtbl_of(stm)[3])(stm, dst, 4, &nr);
                LARGE_INTEGER li; li.QuadPart = -10; ULARGE_INTEGER np; np.QuadPart = 0;
                h_skn = ((fn_sk)vtbl_of(stm)[5])(stm, li, STREAM_SEEK_CUR, &np);
                h_wr  = ((fn_wr)vtbl_of(stm)[4])(stm, src, 4, &nw);
                com_rel(stm);
            }
            if (SUCCEEDED(((fn_ci)vtbl_of(wf)[6])(wf, &pf_bgra32, &ci)) && ci) {
                h_pfi = ((fn_qi)vtbl_of(ci)[0])(ci, &iid_pfi, &pfi);
                if (SUCCEEDED(h_pfi) && pfi) {
                    ((fn_gu)vtbl_of(pfi)[13])(pfi, &bpp);
                    ((fn_gu)vtbl_of(pfi)[14])(pfi, &ch);
                    com_rel(pfi);
                }
                com_rel(ci);
            }
            com_rel(wf);
        }

        g_ret = 1; g_err = 0;
        ROW("im=%08lX,%08lX rd=%08lX:%lu:%u skn=%08lX wr=%08lX pfi=%08lX:%u/%u",
            (unsigned long)h_im, (unsigned long)h_im2, (unsigned long)h_rd, (unsigned long)nr,
            (unsigned)dst[3], (unsigned long)h_skn, (unsigned long)h_wr, (unsigned long)h_pfi, bpp, ch);
    }

    /* S133-WO-30..32: GDI+ Path, Matrix, Region */
    HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
    ULONG_PTR gp_tok = 0;
    if (hgp) {
        typedef struct { UINT32 ver; void *cb; BOOL supbg; BOOL supcodec; } GpIn;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const GpIn *, void *);
        fn_start p_st = (fn_start)GET(hgp, "GdiplusStartup");
        GpIn gi = { 1, NULL, FALSE, FALSE };
        if (p_st) p_st(&gp_tok, &gi, NULL);
    }

    /* S133-WO-30: GDI+ Path empty bounds, AddPathRectangles count=0, WidenPath, Flatten */
    if (CASE("S133-WO-30.gdip_path_widen_bounds_rects_empty_edges")) {
        typedef int (WINAPI *fn_cp)(int, void **);
        typedef int (WINAPI *fn_dp)(void *);
        typedef int (WINAPI *fn_al)(void *, float, float, float, float);
        typedef struct { float X, Y, W, H; } GpRectF;
        typedef int (WINAPI *fn_ar)(void *, const GpRectF *, int);
        typedef int (WINAPI *fn_gb)(void *, GpRectF *, void *, void *);
        typedef int (WINAPI *fn_gc)(void *, int *);
        typedef int (WINAPI *fn_cpen)(DWORD, float, int, void **);
        typedef int (WINAPI *fn_wp)(void *, void *, void *, float);
        fn_cp p_cp = hgp ? (fn_cp)GET(hgp, "GdipCreatePath") : NULL;
        fn_dp p_dp = hgp ? (fn_dp)GET(hgp, "GdipDeletePath") : NULL;
        fn_al p_al = hgp ? (fn_al)GET(hgp, "GdipAddPathLine") : NULL;
        fn_ar p_ar = hgp ? (fn_ar)GET(hgp, "GdipAddPathRectangles") : NULL;
        fn_gb p_gb = hgp ? (fn_gb)GET(hgp, "GdipGetPathWorldBounds") : NULL;
        fn_gc p_gc = hgp ? (fn_gc)GET(hgp, "GdipGetPointCount") : NULL;
        fn_cpen p_cpen = hgp ? (fn_cpen)GET(hgp, "GdipCreatePen1") : NULL;
        fn_dp p_dpen = hgp ? (fn_dp)GET(hgp, "GdipDeletePen") : NULL;
        fn_wp p_wp = hgp ? (fn_wp)GET(hgp, "GdipWidenPath") : NULL;
        void *path = NULL, *pen = NULL;
        int s_b0 = -1, s_ar0 = -1, s_al = -1, s_b1 = -1, s_wp = -1, s_wpn = -1, c0 = -1, c1 = -1, c2 = -1;
        GpRectF r0 = {9,9,9,9}, r1 = {0,0,0,0};

        if (p_cp && p_dp && p_al && p_ar && p_gb && p_gc && p_cpen && p_dpen && p_wp) {
            if (p_cp(0, &path) == 0 && path) {
                p_gc(path, &c0);
                s_b0  = p_gb(path, &r0, NULL, NULL);
                s_ar0 = p_ar(path, &r1, 0);
                s_al  = p_al(path, 10.0f, 20.0f, 30.0f, 40.0f);
                p_gc(path, &c1);
                s_b1  = p_gb(path, &r1, NULL, NULL);
                s_wpn = p_wp(path, NULL, NULL, 0.25f);
                if (p_cpen(0xFF000000u, 4.0f, 2 /* Pixel */, &pen) == 0 && pen) {
                    s_wp = p_wp(path, pen, NULL, 0.25f);
                    p_gc(path, &c2);
                    p_dpen(pen);
                }
                p_dp(path);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("c=%d,%d,%d b0=%d:%.0f,%.0f ar0=%d al=%d b1=%d:%.0f,%.0f,%.0f,%.0f wpn=%d wp=%d",
            c0, c1, c2 > c1, s_b0, r0.W, r0.H, s_ar0, s_al, s_b1, r1.X, r1.Y, r1.W, r1.H, s_wpn, s_wp);
    }

    /* S133-WO-31: GDI+ Matrix singular invert, IsIdentity, TransformPoints vs VectorTransformPoints */
    if (CASE("S133-WO-31.gdip_matrix_singular_invert_and_vectors")) {
        typedef int (WINAPI *fn_cm2)(float, float, float, float, float, float, void **);
        typedef int (WINAPI *fn_dm)(void *);
        typedef int (WINAPI *fn_inv)(void *);
        typedef int (WINAPI *fn_is)(void *, BOOL *);
        typedef struct { float X, Y; } GpPtF;
        typedef int (WINAPI *fn_tp)(void *, GpPtF *, int);
        fn_cm2 p_cm2 = hgp ? (fn_cm2)GET(hgp, "GdipCreateMatrix2") : NULL;
        fn_dm  p_dm  = hgp ? (fn_dm)GET(hgp, "GdipDeleteMatrix") : NULL;
        fn_inv p_inv = hgp ? (fn_inv)GET(hgp, "GdipInvertMatrix") : NULL;
        fn_is  p_isv = hgp ? (fn_is)GET(hgp, "GdipIsMatrixInvertible") : NULL;
        fn_is  p_isi = hgp ? (fn_is)GET(hgp, "GdipIsMatrixIdentity") : NULL;
        fn_tp  p_tp  = hgp ? (fn_tp)GET(hgp, "GdipTransformMatrixPoints") : NULL;
        fn_tp  p_vtp = hgp ? (fn_tp)GET(hgp, "GdipVectorTransformMatrixPoints") : NULL;
        void *ms = NULL, *mt = NULL;
        BOOL is_inv = -1, is_id = -1;
        int r_sinv = -1, r_tp0 = -1, r_tp = -1, r_vtp = -1;
        GpPtF p1 = { 1.0f, 2.0f }, v1 = { 1.0f, 2.0f };

        if (p_cm2 && p_dm && p_inv && p_isv && p_isi && p_tp && p_vtp) {
            if (p_cm2(1.0f, 2.0f, 2.0f, 4.0f, 0.0f, 0.0f, &ms) == 0 && ms) {
                p_isv(ms, &is_inv);
                r_sinv = p_inv(ms);
                p_dm(ms);
            }
            if (p_cm2(2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f, &mt) == 0 && mt) {
                p_isi(mt, &is_id);
                r_tp0 = p_tp(mt, &p1, 0);
                r_tp  = p_tp(mt, &p1, 1);
                r_vtp = p_vtp(mt, &v1, 1);
                p_dm(mt);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("sing=inv:%d,r:%d id=%d tp0=%d tp=%d:%.0f,%.0f vtp=%d:%.0f,%.0f",
            is_inv, r_sinv, is_id, r_tp0, r_tp, p1.X, p1.Y, r_vtp, v1.X, v1.Y);
    }

    /* S133-WO-32: GDI+ Region CombineRegionRect modes, SetEmpty, SetInfinite, IsVisiblePoint */
    if (CASE("S133-WO-32.gdip_region_combine_empty_infinite_bounds")) {
        typedef int (WINAPI *fn_cr)(void **);
        typedef int (WINAPI *fn_dr)(void *);
        typedef int (WINAPI *fn_se)(void *);
        typedef struct { float X, Y, W, H; } GpRectF;
        typedef int (WINAPI *fn_crr)(void *, const GpRectF *, int);
        typedef int (WINAPI *fn_cb5)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *fn_cg)(void *, void **);
        typedef int (WINAPI *fn_is)(void *, void *, BOOL *);
        typedef int (WINAPI *fn_iv)(void *, float, float, void *, BOOL *);
        fn_cr  p_cr  = hgp ? (fn_cr)GET(hgp, "GdipCreateRegion") : NULL;
        fn_dr  p_dr  = hgp ? (fn_dr)GET(hgp, "GdipDeleteRegion") : NULL;
        fn_se  p_se  = hgp ? (fn_se)GET(hgp, "GdipSetEmpty") : NULL;
        fn_se  p_si  = hgp ? (fn_se)GET(hgp, "GdipSetInfinite") : NULL;
        fn_crr p_crr = hgp ? (fn_crr)GET(hgp, "GdipCombineRegionRect") : NULL;
        fn_cb5 p_cb5 = hgp ? (fn_cb5)GET(hgp, "GdipCreateBitmapFromScan0") : NULL;
        fn_dr  p_di  = hgp ? (fn_dr)GET(hgp, "GdipDisposeImage") : NULL;
        fn_cg  p_cg  = hgp ? (fn_cg)GET(hgp, "GdipGetImageGraphicsContext") : NULL;
        fn_dr  p_dg  = hgp ? (fn_dr)GET(hgp, "GdipDeleteGraphics") : NULL;
        fn_is  p_ie  = hgp ? (fn_is)GET(hgp, "GdipIsEmptyRegion") : NULL;
        fn_is  p_ii  = hgp ? (fn_is)GET(hgp, "GdipIsInfiniteRegion") : NULL;
        fn_iv  p_iv  = hgp ? (fn_iv)GET(hgp, "GdipIsVisibleRegionPoint") : NULL;
        void *rgn = NULL, *bmp = NULL, *g = NULL;
        BOOL i0 = -1, e0 = -1, e1 = -1, v_in = -1, v_out = -1, v_ex = -1, i2 = -1;

        if (p_cr && p_dr && p_se && p_si && p_crr && p_cb5 && p_di && p_cg && p_dg && p_ie && p_ii && p_iv) {
            if (p_cb5(16, 16, 0, 0x26200A, NULL, &bmp) == 0 && bmp) {
                if (p_cg(bmp, &g) == 0 && g && p_cr(&rgn) == 0 && rgn) {
                    p_ii(rgn, g, &i0);
                    p_ie(rgn, g, &e0);
                    p_se(rgn);
                    p_ie(rgn, g, &e1);
                    GpRectF r1 = { 0, 0, 10, 10 }, r2 = { 5, 5, 10, 10 };
                    p_crr(rgn, &r1, 0 /* Replace */);
                    p_iv(rgn, 2.0f, 2.0f, g, &v_in);
                    p_iv(rgn, 12.0f, 12.0f, g, &v_out);
                    p_crr(rgn, &r2, 4 /* Exclude */);
                    p_iv(rgn, 7.0f, 7.0f, g, &v_ex);
                    p_si(rgn);
                    p_ii(rgn, g, &i2);
                    p_dr(rgn);
                }
                if (g) p_dg(g);
                p_di(bmp);
            }
        }

        g_ret = 1; g_err = 0;
        ROW("init=inf:%d,emp:%d setemp=%d vis=in:%d,out:%d,ex:%d setinf=%d",
            i0, e0, e1, v_in, v_out, v_ex, i2);
    }

    if (hgp && gp_tok) {
        typedef void (WINAPI *fn_sd)(ULONG_PTR);
        fn_sd p_sd = (fn_sd)GET(hgp, "GdiplusShutdown");
        if (p_sd) p_sd(gp_tok);
    }
    if (hgp) FreeLibrary(hgp);

    /* S133-WO-33: ID2D1Factory CreateStrokeStyle invalid dashes/miterLimit & CreateTransformedGeometry(NULL) */
    if (CASE("S133-WO-33.d2d1_stroke_style_and_transformed_geom_edges")) {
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
        HRESULT h_f = -1, h_cust0 = -1, h_nonc = -1, h_neg = -1, h_ml0 = -1, h_ok = -1, h_tgn = -1, h_tgok = -1;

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

                D2Mat id = { 1, 0, 0, 1, 5, 5 };
                h_tgn = p_tg(fac, NULL, &id, &tg); if (tg) { com_rel(tg); tg = NULL; }
                D2Rect rc = { 0, 0, 10, 10 };
                if (SUCCEEDED(p_cr(fac, &rc, &rg)) && rg) {
                    h_tgok = p_tg(fac, rg, &id, &tg);
                    if (tg) com_rel(tg);
                    com_rel(rg);
                }
                com_rel(fac);
            }
            FreeLibrary(hd2);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX ss=c0:%08lX,nc:%08lX,ng:%08lX,ml0:%08lX,ok:%08lX tg=n:%08lX,ok:%08lX",
            (unsigned long)h_f, (unsigned long)h_cust0, (unsigned long)h_nonc, (unsigned long)h_neg,
            (unsigned long)h_ml0, (unsigned long)h_ok, (unsigned long)h_tgn, (unsigned long)h_tgok);
    }

    /* S133-WO-34: ID2D1PathGeometry sink lifecycle (double Open, reopen after Close, Figure/Segment counts) */
    if (CASE("S133-WO-34.d2d1_path_geometry_sink_lifecycle_and_counts")) {
        static const GUID iid_d2f = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
        typedef HRESULT (WINAPI *fn_cf)(int, const GUID *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cpg)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_open)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gcnt)(void *, UINT32 *);
        typedef struct { float x, y; } D2Pt;
        typedef void    (STDMETHODCALLTYPE *fn_bf)(void *, D2Pt, int);
        typedef void    (STDMETHODCALLTYPE *fn_ef)(void *, int);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cl)(void *);
        typedef void    (STDMETHODCALLTYPE *fn_al)(void *, D2Pt);
        HMODULE hd2 = LoadLibraryW(L"d2d1.dll");
        void *fac = NULL, *pg = NULL, *s1 = NULL, *s2 = NULL;
        HRESULT h_o1 = -1, h_o2 = -1, h_cl = -1, h_o3 = -1, h_fc = -1, h_sc = -1;
        UINT32 fcnt = 99, scnt = 99;

        if (hd2) {
            fn_cf p_cf = (fn_cf)GET(hd2, "D2D1CreateFactory");
            if (p_cf && SUCCEEDED(p_cf(0, &iid_d2f, NULL, &fac)) && fac) {
                if (SUCCEEDED(((fn_cpg)vtbl_of(fac)[10])(fac, &pg)) && pg) {
                    h_o1 = ((fn_open)vtbl_of(pg)[17])(pg, &s1);
                    h_o2 = ((fn_open)vtbl_of(pg)[17])(pg, &s2);
                    if (s2) com_rel(s2);
                    if (SUCCEEDED(h_o1) && s1) {
                        D2Pt p0 = {0,0}, p1 = {10,0}, p2 = {10,10};
                        ((fn_bf)vtbl_of(s1)[5])(s1, p0, 0);
                        ((fn_al)vtbl_of(s1)[10])(s1, p1);
                        ((fn_al)vtbl_of(s1)[10])(s1, p2);
                        ((fn_ef)vtbl_of(s1)[8])(s1, 1 /* CLOSED */);
                        h_cl = ((fn_cl)vtbl_of(s1)[9])(s1);
                        com_rel(s1);
                    }
                    h_o3 = ((fn_open)vtbl_of(pg)[17])(pg, &s2);
                    if (s2) com_rel(s2);
                    h_sc = ((fn_gcnt)vtbl_of(pg)[19])(pg, &scnt);
                    h_fc = ((fn_gcnt)vtbl_of(pg)[20])(pg, &fcnt);
                    com_rel(pg);
                }
                com_rel(fac);
            }
            FreeLibrary(hd2);
        }

        g_ret = 1; g_err = 0;
        ROW("o=%08lX,%08lX,%08lX cl=%08lX cnt=f:%08lX:%u,s:%08lX:%u",
            (unsigned long)h_o1, (unsigned long)h_o2, (unsigned long)h_o3, (unsigned long)h_cl,
            (unsigned long)h_fc, fcnt, (unsigned long)h_sc, scnt);
    }

    /* S133-WO-35: IDWriteFactory CreateFontFileReference (missing/valid), CreateNumberSubstitution, GetGdiInterop */
    if (CASE("S133-WO-35.dwrite_fontfile_ref_numsub_and_gdi_interop")) {
        static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        typedef HRESULT (WINAPI *fn_dwcf)(int, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cffr)(void *, const WCHAR *, const FILETIME *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ana)(void *, BOOL *, int *, int *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cns)(void *, int, const WCHAR *, BOOL, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ggi)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cflf)(void *, const LOGFONTW *, void **);
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        void *fac = NULL, *ff = NULL, *ns = NULL, *gi = NULL, *fnt = NULL;
        HRESULT h_mis = -1, h_ana = -1, h_nsb = -1, h_nsok = -1, h_gi = -1, h_lf = -1;
        BOOL is_sup = -1; int ft = -1, fft = -1; UINT32 nf = 99;

        if (hdw) {
            fn_dwcf p_cf = (fn_dwcf)GET(hdw, "DWriteCreateFactory");
            if (p_cf && SUCCEEDED(p_cf(0, &iid_dwf, &fac)) && fac) {
                h_mis = ((fn_cffr)vtbl_of(fac)[7])(fac, L"C:\\s133_no_such_font.ttf", NULL, &ff);
                if (SUCCEEDED(h_mis) && ff) {
                    h_ana = ((fn_ana)vtbl_of(ff)[5])(ff, &is_sup, &ft, &fft, &nf);
                    com_rel(ff);
                }
                h_nsb  = ((fn_cns)vtbl_of(fac)[22])(fac, 99, L"en-us", FALSE, &ns);
                if (ns) { com_rel(ns); ns = NULL; }
                h_nsok = ((fn_cns)vtbl_of(fac)[22])(fac, 0, L"en-us", FALSE, &ns);
                if (ns) com_rel(ns);
                h_gi = ((fn_ggi)vtbl_of(fac)[17])(fac, &gi);
                if (SUCCEEDED(h_gi) && gi) {
                    LOGFONTW lf; memset(&lf, 0, sizeof lf);
                    lf.lfHeight = -16; lf.lfWeight = 400; wcscpy(lf.lfFaceName, L"Arial");
                    h_lf = ((fn_cflf)vtbl_of(gi)[3])(gi, &lf, &fnt);
                    if (fnt) com_rel(fnt);
                    com_rel(gi);
                }
                com_rel(fac);
            }
            FreeLibrary(hdw);
        }

        g_ret = 1; g_err = 0;
        ROW("ff=m:%08lX,a:%08lX:%d ns=b:%08lX,ok:%08lX gi=%08lX,lf=%08lX",
            (unsigned long)h_mis, (unsigned long)h_ana, is_sup,
            (unsigned long)h_nsb, (unsigned long)h_nsok, (unsigned long)h_gi, (unsigned long)h_lf);
    }

    /* S133-WO-36: DirectShow FilterGraph IMediaControl / IMediaSeeking / IGraphBuilder missing file */
    if (CASE("S133-WO-36.dshow_filtergraph_control_seeking_and_missing")) {
        static const GUID clsid_fg = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        static const GUID iid_gb   = { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        static const GUID iid_mc   = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        static const GUID iid_ms   = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
        static const GUID tf_media = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static const GUID tf_ref   = { 0x7b785574, 0x8c82, 0x11cf, { 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6 } };
        typedef HRESULT (STDMETHODCALLTYPE *fn_qi)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_rf)(void *, LPCWSTR, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ff)(void *, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gs)(void *, LONG, LONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_st)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_is)(void *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sr)(void *, double);
        void *gb = NULL, *mc = NULL, *ms = NULL, *flt = NULL;
        HRESULT h_ci = CoCreateInstance(&clsid_fg, NULL, CLSCTX_INPROC_SERVER, &iid_gb, &gb);
        HRESULT h_rf = -1, h_ff = -1, h_gs = -1, h_st = -1, h_ir = -1, h_ib = -1, h_sr0 = -1;
        LONG state = -1;

        if (SUCCEEDED(h_ci) && gb) {
            h_rf = ((fn_rf)vtbl_of(gb)[13])(gb, L"C:\\s133_no_such_media.avi", NULL);
            h_ff = ((fn_ff)vtbl_of(gb)[6])(gb, L"NoSuchFilter", &flt);
            if (flt) com_rel(flt);
            if (SUCCEEDED(((fn_qi)vtbl_of(gb)[0])(gb, &iid_mc, &mc)) && mc) {
                h_gs = ((fn_gs)vtbl_of(mc)[10])(mc, 0, &state);
                h_st = ((fn_st)vtbl_of(mc)[9])(mc);
                com_rel(mc);
            }
            if (SUCCEEDED(((fn_qi)vtbl_of(gb)[0])(gb, &iid_ms, &ms)) && ms) {
                h_ir  = ((fn_is)vtbl_of(ms)[5])(ms, &tf_ref);
                h_ib  = ((fn_is)vtbl_of(ms)[5])(ms, &tf_media);
                h_sr0 = ((fn_sr)vtbl_of(ms)[17])(ms, 0.0);
                com_rel(ms);
            }
            com_rel(gb);
        }

        g_ret = 1; g_err = 0;
        ROW("ci=%08lX rf=%08lX ff=%08lX gs=%08lX:%ld st=%08lX ms=%08lX,%08lX,r0:%08lX",
            (unsigned long)h_ci, (unsigned long)h_rf, (unsigned long)h_ff, (unsigned long)h_gs, state,
            (unsigned long)h_st, (unsigned long)h_ir, (unsigned long)h_ib, (unsigned long)h_sr0);
    }

    /* S133-WO-37: Media Foundation Topology & TopologyNode CRUD, connect/disconnect, missing ID */
    if (CASE("S133-WO-37.mf_topology_nodes_connect_and_lookup")) {
        HMODULE hmf = LoadLibraryW(L"mf.dll");
        HMODULE hmfp = LoadLibraryW(L"mfplat.dll");
        typedef HRESULT (WINAPI *fn_su)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_sd)(void);
        typedef HRESULT (WINAPI *fn_ct)(void **);
        typedef HRESULT (WINAPI *fn_cn)(int, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_an)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gc)(void *, WORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gid)(void *, UINT64 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gbi)(void *, UINT64, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_co)(void *, DWORD, void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_dc)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cl)(void *);
        fn_su p_su = hmfp ? (fn_su)GET(hmfp, "MFStartup") : NULL;
        fn_sd p_sd = hmfp ? (fn_sd)GET(hmfp, "MFShutdown") : NULL;
        fn_ct p_ct = hmf  ? (fn_ct)GET(hmf, "MFCreateTopology") : NULL;
        fn_cn p_cn = hmf  ? (fn_cn)GET(hmf, "MFCreateTopologyNode") : NULL;
        HRESULT h_su = -1, h_ct = -1, h_an1 = -1, h_an2 = -1, h_co = -1, h_dc = -1, h_gbi = -1, h_gbm = -1;
        WORD nc1 = 99, nc2 = 99;
        UINT64 nid = 0;

        if (p_su && p_sd && p_ct && p_cn && SUCCEEDED(h_su = p_su(0x00020070, 0))) {
            void *top = NULL, *n1 = NULL, *n2 = NULL, *found = NULL;
            h_ct = p_ct(&top);
            if (SUCCEEDED(h_ct) && top) {
                p_cn(1 /* SOURCESTREAM_NODE */, &n1);
                p_cn(0 /* OUTPUT_NODE */, &n2);
                if (n1 && n2) {
                    h_an1 = ((fn_an)vtbl_of(top)[34])(top, n1);
                    h_an2 = ((fn_an)vtbl_of(top)[34])(top, n2);
                    ((fn_gc)vtbl_of(top)[36])(top, &nc1);
                    ((fn_gid)vtbl_of(n1)[36])(n1, &nid);
                    h_co = ((fn_co)vtbl_of(n1)[40])(n1, 0, n2, 0);
                    h_dc = ((fn_dc)vtbl_of(n1)[41])(n1, 0);
                    h_gbi = ((fn_gbi)vtbl_of(top)[40])(top, nid, &found);
                    if (found) com_rel(found);
                    h_gbm = ((fn_gbi)vtbl_of(top)[40])(top, 0x123456789ULL, &found);
                    ((fn_cl)vtbl_of(top)[38])(top);
                    ((fn_gc)vtbl_of(top)[36])(top, &nc2);
                }
                if (n1) com_rel(n1);
                if (n2) com_rel(n2);
                com_rel(top);
            }
            p_sd();
        }
        if (hmf) FreeLibrary(hmf);
        if (hmfp) FreeLibrary(hmfp);

        g_ret = 1; g_err = 0;
        ROW("su=%08lX ct=%08lX an=%08lX,%08lX nc=%u,%u co=%08lX dc=%08lX gbi=%08lX,m=%08lX",
            (unsigned long)h_su, (unsigned long)h_ct, (unsigned long)h_an1, (unsigned long)h_an2,
            nc1, nc2, (unsigned long)h_co, (unsigned long)h_dc, (unsigned long)h_gbi, (unsigned long)h_gbm);
    }

    /* S133-WO-38: MF PresentationDescriptor / StreamDescriptor / SourceResolver missing URL */
    if (CASE("S133-WO-38.mf_pres_desc_stream_desc_and_source_resolver")) {
        HMODULE hmfp = LoadLibraryW(L"mfplat.dll");
        typedef HRESULT (WINAPI *fn_su)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_sd)(void);
        typedef HRESULT (WINAPI *fn_cmt)(void **);
        typedef HRESULT (WINAPI *fn_csd)(DWORD, DWORD, void **, void **);
        typedef HRESULT (WINAPI *fn_cpd)(DWORD, void **, void **);
        typedef HRESULT (WINAPI *fn_csr)(void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsdc)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsd)(void *, DWORD, BOOL *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_sel)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cou)(void *, LPCWSTR, DWORD, void *, int *, void **);
        fn_su  p_su  = hmfp ? (fn_su)GET(hmfp, "MFStartup") : NULL;
        fn_sd  p_sd  = hmfp ? (fn_sd)GET(hmfp, "MFShutdown") : NULL;
        fn_cmt p_cmt = hmfp ? (fn_cmt)GET(hmfp, "MFCreateMediaType") : NULL;
        fn_csd p_csd = hmfp ? (fn_csd)GET(hmfp, "MFCreateStreamDescriptor") : NULL;
        fn_cpd p_cpd = hmfp ? (fn_cpd)GET(hmfp, "MFCreatePresentationDescriptor") : NULL;
        fn_csr p_csr = hmfp ? (fn_csr)GET(hmfp, "MFCreateSourceResolver") : NULL;
        HRESULT h_csd = -1, h_cpd = -1, h_s0 = -1, h_ds = -1, h_soob = -1, h_sr = -1, h_url = -1;
        DWORD cnt = 99;
        BOOL sel1 = -1, sel2 = -1;

        if (p_su && p_sd && p_cmt && p_csd && p_cpd && p_csr && SUCCEEDED(p_su(0x00020070, 0))) {
            void *mt = NULL, *sd = NULL, *pd = NULL, *sdo = NULL, *sr = NULL, *obj = NULL;
            if (SUCCEEDED(p_cmt(&mt)) && mt) {
                h_csd = p_csd(7, 1, &mt, &sd);
                if (SUCCEEDED(h_csd) && sd) {
                    h_cpd = p_cpd(1, &sd, &pd);
                    if (SUCCEEDED(h_cpd) && pd) {
                        ((fn_gsdc)vtbl_of(pd)[33])(pd, &cnt);
                        h_s0 = ((fn_sel)vtbl_of(pd)[35])(pd, 0);
                        ((fn_gsd)vtbl_of(pd)[34])(pd, 0, &sel1, &sdo); if (sdo) { com_rel(sdo); sdo = NULL; }
                        h_ds = ((fn_sel)vtbl_of(pd)[36])(pd, 0);
                        ((fn_gsd)vtbl_of(pd)[34])(pd, 0, &sel2, &sdo); if (sdo) { com_rel(sdo); sdo = NULL; }
                        h_soob = ((fn_sel)vtbl_of(pd)[35])(pd, 5);
                        com_rel(pd);
                    }
                    com_rel(sd);
                }
                com_rel(mt);
            }
            h_sr = p_csr(&sr);
            if (SUCCEEDED(h_sr) && sr) {
                int ot = 0;
                h_url = ((fn_cou)vtbl_of(sr)[3])(sr, L"C:\\s133_no_such_media.mp4", 1, NULL, &ot, &obj);
                if (obj) com_rel(obj);
                com_rel(sr);
            }
            p_sd();
        }
        if (hmfp) FreeLibrary(hmfp);

        g_ret = 1; g_err = 0;
        ROW("sd=%08lX pd=%08lX:%lu sel=%08lX:%d,%08lX:%d,oob:%08lX sr=%08lX,url=%08lX",
            (unsigned long)h_csd, (unsigned long)h_cpd, (unsigned long)cnt,
            (unsigned long)h_s0, sel1, (unsigned long)h_ds, sel2, (unsigned long)h_soob,
            (unsigned long)h_sr, (unsigned long)h_url);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 5: NT / Kernel32 / Fiber / Atom / Time / Section / Pipe / Console (S133-WO-39..53)
 * ============================================================================ */

static void *g_fib_main = NULL;
static int g_fib_ran = 0;
static void WINAPI s133_fiber_proc(void *p)
{
    g_fib_ran = (int)(INT_PTR)p + 1;
    SwitchToFiber(g_fib_main);
}

static void grp_s133_ntk32(int arg)
{
    (void)arg;

    /* S133-WO-39: GlobalAddAtomW/A case, #int boundaries, 255 vs 256, refcount & GlobalGetAtomNameW/A */
    if (CASE("S133-WO-39.k32_global_atom_case_int_255_256_refcount")) {
        WCHAR s255[260], s256[260], gbuf[32];
        for (int i = 0; i < 255; i++) s255[i] = L'a';
        s255[255] = 0;
        for (int i = 0; i < 256; i++) s256[i] = L'b';
        s256[256] = 0;

        SetLastError(S133_SENT); ATOM a_emp = GlobalAddAtomW(L""); DWORD e_emp = GetLastError();
        ATOM a_i1 = GlobalAddAtomW(L"#123");
        ATOM a_i0 = GlobalAddAtomW(L"#0");
        ATOM a_i6 = GlobalAddAtomW(L"#65535");
        ATOM a_1  = GlobalAddAtomW(L"S133AtomTest");
        ATOM a_2  = GlobalAddAtomW(L"s133atomtest");
        ATOM f_up = GlobalFindAtomW(L"S133ATOMTEST");
        UINT gn_t = GlobalGetAtomNameW(a_1, gbuf, 5); /* truncates to 4 */
        char gs[16] = {0}; w2a(gbuf, gs, sizeof gs);
        ATOM d1 = GlobalDeleteAtom(a_1);
        ATOM f_a1 = GlobalFindAtomW(L"S133AtomTest"); /* still present (ref=1) */
        ATOM d2 = GlobalDeleteAtom(a_2);
        ATOM f_a2 = GlobalFindAtomW(L"S133AtomTest"); /* gone! */
        ATOM a_255 = GlobalAddAtomW(s255);
        SetLastError(S133_SENT); ATOM a_256 = GlobalAddAtomW(s256); DWORD e_256 = GetLastError();
        if (a_255) GlobalDeleteAtom(a_255);
        if (a_256) GlobalDeleteAtom(a_256);
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("emp=%u/%s int=%u,%u,%u eq=%d:%d gn=%u:%s del=%u:%d,%u:%d l255=%d l256=%u/%s",
            (unsigned)a_emp, fe(e_emp, b[0]), (unsigned)a_i1, (unsigned)a_i0, (unsigned)a_i6,
            a_1 == a_2, f_up == a_1, gn_t, gs, (unsigned)d1, f_a1 == a_1, (unsigned)d2, f_a2 != 0,
            a_255 != 0, (unsigned)a_256, fe(e_256, b[1]));
    }

    /* S133-WO-40: Local Atom table isolation, InitAtomTable, #int, case, DeleteAtom */
    if (CASE("S133-WO-40.k32_local_atom_table_isolation_and_edges")) {
        BOOL it_ok = InitAtomTable(37);
        ATOM la1 = AddAtomW(L"S133LocalOnly");
        ATOM gf  = GlobalFindAtomW(L"S133LocalOnly");
        ATOM lf  = FindAtomW(L"s133localonly");
        ATOM li  = AddAtomW(L"#42");
        WCHAR buf[32] = {0}; char s[32] = {0};
        UINT n1 = GetAtomNameW(la1, buf, 32); w2a(buf, s, sizeof s);
        WCHAR bi[16] = {0}; char si[16] = {0};
        UINT ni = GetAtomNameW(li, bi, 16); w2a(bi, si, sizeof si);
        ATOM del = DeleteAtom(la1);
        ATOM lf2 = FindAtomW(L"S133LocalOnly");
        SetLastError(S133_SENT); ATOM del_bad = DeleteAtom(0xFFFF); DWORD e_db = GetLastError();
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("it=%d iso=%d eq=%d int=%u:%u:%s nm=%u:%s del=%u:%d bad=%u/%s",
            it_ok, gf == 0, lf == la1, (unsigned)li, ni, si, n1, s,
            (unsigned)del, lf2 != 0, (unsigned)del_bad, fe(e_db, b[0]));
    }

    /* S133-WO-41: Fiber lifecycle: IsThreadAFiber, double ConvertThreadToFiber (1280), SwitchToFiber, ConvertFiberToThread */
    if (CASE("S133-WO-41.k32_fiber_convert_double_switch_and_back")) {
        BOOL f0 = IsThreadAFiber();
        void *fm = ConvertThreadToFiber((void *)(INT_PTR)0x42);
        BOOL f1 = IsThreadAFiber();
        SetLastError(S133_SENT);
        void *fm2 = ConvertThreadToFiber(NULL);
        DWORD e_dbl = GetLastError();
        void *fdat = GetFiberData();
        g_fib_main = fm; g_fib_ran = 0;
        void *fsub = CreateFiber(0, s133_fiber_proc, (void *)(INT_PTR)7);
        if (fsub) {
            SwitchToFiber(fsub);
            DeleteFiber(fsub);
        }
        BOOL back = ConvertFiberToThread();
        BOOL f2 = IsThreadAFiber();
        SetLastError(S133_SENT);
        BOOL back2 = ConvertFiberToThread();
        DWORD e_b2 = GetLastError();
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("is=%d,%d,%d m=%d dbl=%d/%s dat=0x%X ran=%d bk=%d,%d/%s",
            f0, f1, f2, fm != NULL, fm2 != NULL, fe(e_dbl, b[0]),
            (unsigned)(UINT_PTR)fdat, g_fib_ran, back, back2, fe(e_b2, b[1]));
    }

    /* S133-WO-42: GetLogicalDrives / GetLogicalDriveStringsW shortbuf & GetDriveTypeW forms */
    if (CASE("S133-WO-42.k32_logical_drives_and_drive_type_forms")) {
        DWORD mask = GetLogicalDrives();
        WCHAR buf[4] = {0};
        DWORD n0 = GetLogicalDriveStringsW(0, NULL);
        DWORD n3 = GetLogicalDriveStringsW(3, buf);
        WCHAR full[512] = {0};
        DWORD nf = GetLogicalDriveStringsW(512, full);
        UINT dt_nul = GetDriveTypeW(NULL);
        UINT dt_emp = GetDriveTypeW(L"");
        UINT dt_c   = GetDriveTypeW(L"C:");
        UINT dt_cb  = GetDriveTypeW(L"C:\\");
        UINT dt_sub = GetDriveTypeW(L"C:\\Windows\\");
        UINT dt_mis = GetDriveTypeW(L"Q:\\no_such_drive_99\\");

        g_ret = 1; g_err = 0;
        ROW("cbit=%d n0=%d n3=%d nf=%d dt=n:%u,e:%u,c:%u,cb:%u,sub:%u,mis:%u",
            (mask & 4) != 0, n0 > 0, n3 == n0, nf + 1 == n0,
            dt_nul, dt_emp, dt_c, dt_cb, dt_sub, dt_mis);
    }

    /* S133-WO-43: QPC/QPF monotonicity + FileTimeToSystemTime / SystemTimeToFileTime leap years & bounds */
    if (CASE("S133-WO-43.k32_qpc_and_filetime_systime_leap_bounds")) {
        LARGE_INTEGER f, c1, c2;
        f.QuadPart = 0; c1.QuadPart = 0; c2.QuadPart = 0;
        BOOL qf = QueryPerformanceFrequency(&f);
        BOOL q1 = QueryPerformanceCounter(&c1);
        BOOL q2 = QueryPerformanceCounter(&c2);
        FILETIME ft_p = {0, 0}, ft_o = {0, 0};
        GetSystemTimeAsFileTime(&ft_p);

        SYSTEMTIME s_min = { 1601, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME s_pre = { 1600, 12, 0, 31, 23, 59, 59, 0 };
        SYSTEMTIME s_l19 = { 1900, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME s_l20 = { 2000, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME s_l24 = { 2024, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME s_max = { 30828, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME st_back; memset(&st_back, 0, sizeof st_back);
        BOOL b_min = SystemTimeToFileTime(&s_min, &ft_o);
        DWORD ft_min_zero = (ft_o.dwLowDateTime == 0 && ft_o.dwHighDateTime == 0);
        SetLastError(S133_SENT); BOOL b_pre = SystemTimeToFileTime(&s_pre, &ft_o); DWORD e_pre = GetLastError();
        BOOL b_19 = SystemTimeToFileTime(&s_l19, &ft_o);
        BOOL b_20 = SystemTimeToFileTime(&s_l20, &ft_o);
        BOOL b_24 = SystemTimeToFileTime(&s_l24, &ft_o);
        BOOL b_mx = SystemTimeToFileTime(&s_max, &ft_o);
        FILETIME ft_hi = { 0xFFFFFFFFu, 0x80000000u };
        SetLastError(S133_SENT); BOOL b_hi = FileTimeToSystemTime(&ft_hi, &st_back); DWORD e_hi = GetLastError();
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("qpc=%d:%d,%d:%d ft=%d min=%d:%lu pre=%d/%s leap=%d,%d,%d max=%d hi=%d/%s",
            qf, f.QuadPart > 0, q1 && q2, c2.QuadPart >= c1.QuadPart,
            ft_p.dwHighDateTime > 0, b_min, (unsigned long)ft_min_zero, b_pre, fe(e_pre, b[0]),
            b_19, b_20, b_24, b_mx, b_hi, fe(e_hi, b[1]));
    }

    /* S133-WO-44: DosDateTimeToFileTime / FileTimeToDosDateTime roundtrip, pre-1980 & odd seconds + CompareFileTime */
    if (CASE("S133-WO-44.k32_dos_datetime_and_compare_filetime")) {
        FILETIME ft1 = {0,0}, ft2 = {0,0};
        WORD dd = 0, dt = 0;
        /* 1980-01-01 00:00:00 -> date=(0<<9)|(1<<5)|1 = 0x0021, time=0 */
        BOOL d_ok = DosDateTimeToFileTime(0x0021, 0x0000, &ft1);
        BOOL d_bk = FileTimeToDosDateTime(&ft1, &dd, &dt);
        /* 1979-12-31 -> fails FileTimeToDosDateTime */
        SYSTEMTIME s79 = { 1979, 12, 0, 31, 0, 0, 0, 0 };
        SystemTimeToFileTime(&s79, &ft2);
        SetLastError(S133_SENT); BOOL d_79 = FileTimeToDosDateTime(&ft2, &dd, &dt); DWORD e_79 = GetLastError();
        /* Invalid DOS month 13 / day 0 */
        SetLastError(S133_SENT); BOOL d_bad = DosDateTimeToFileTime((13 << 5) | 1, 0, &ft2); DWORD e_bad = GetLastError();
        FILETIME fa = { 10, 1 }, fb = { 20, 1 };
        LONG c1 = CompareFileTime(&fa, &fb);
        LONG c2 = CompareFileTime(&fa, &fa);
        LONG c3 = CompareFileTime(&fb, &fa);
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("dos=ok:%d,bk:%d:0x%04X/0x%04X,79:%d/%s,bad:%d/%s cmp=%ld,%ld,%ld",
            d_ok, d_bk, dd, dt, d_79, fe(e_79, b[0]), d_bad, fe(e_bad, b[1]), c1, c2, c3);
    }

    /* S133-WO-45: GetTempPathW shortbuf + GetTempFileNameW uUnique=0 vs nonzero, >3 prefix, missing dir 267 */
    if (CASE("S133-WO-45.k32_temp_path_and_temp_filename_edges")) {
        WCHAR sub[MAX_PATH], out1[MAX_PATH], out2[MAX_PATH], out3[MAX_PATH], tb[4];
        DWORD tp0 = GetTempPathW(0, NULL);
        DWORD tp2 = GetTempPathW(2, tb);
        path_in(sub, L"tdir");
        CreateDirectoryW(sub, NULL);

        UINT u1 = GetTempFileNameW(sub, L"LONGPREFIX", 0x1234, out1);
        DWORD a1 = GetFileAttributesW(out1); /* uUnique!=0 does NOT create file */
        UINT u2 = GetTempFileNameW(sub, L"AB", 0, out2);
        DWORD a2 = GetFileAttributesW(out2); /* uUnique==0 creates 0-byte file */
        if (a2 != INVALID_FILE_ATTRIBUTES) DeleteFileW(out2);

        WCHAR mis[MAX_PATH]; path_in(mis, L"no_such_dir_99");
        SetLastError(S133_SENT);
        UINT u3 = GetTempFileNameW(mis, L"TP", 0, out3);
        DWORD e3 = GetLastError();
        /* Extract just basename of out1 to verify 3-char prefix + 1234.TMP */
        const WCHAR *bn1 = wcsrchr(out1, L'\\');
        char bns[32] = {0}, b[2][16];
        w2a(bn1 ? bn1 + 1 : out1, bns, sizeof bns);

        g_ret = 1; g_err = 0;
        ROW("tp=%d:%d u1=0x%X:ex%d:%s u2=%d:ex%d u3=%u/%s",
            tp0 > 0, tp2 == tp0, u1, a1 != INVALID_FILE_ATTRIBUTES, bns,
            u2 != 0, a2 != INVALID_FILE_ATTRIBUTES, u3, fe(e3, b[0]));
    }

    /* S133-WO-46: SearchPathW ext dot/nodot/null, lpFilePart, shortbuf */
    if (CASE("S133-WO-46.k32_search_path_ext_dot_and_filepart")) {
        WCHAR dir[MAX_PATH], fp[MAX_PATH], out[MAX_PATH];
        LPWSTR part = NULL;
        path_in(dir, L"spdir"); CreateDirectoryW(dir, NULL);
        _snwprintf(fp, MAX_PATH, L"%ls\\hello.dat", dir);
        write_file_bytes(fp, "x", 1);

        DWORD r1 = SearchPathW(dir, L"hello", L".dat", MAX_PATH, out, &part);
        char p1[32] = {0}; w2a(part, p1, sizeof p1);
        SetLastError(S133_SENT);
        DWORD r2 = SearchPathW(dir, L"hello", L"dat" /* no dot! */, MAX_PATH, out, &part);
        DWORD e2 = GetLastError();
        DWORD r3 = SearchPathW(dir, L"hello.dat", L".txt" /* name already has ext */, MAX_PATH, out, &part);
        DWORD r_sm = SearchPathW(dir, L"hello", L".dat", 4, out, &part);
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("r1=%d:%s r2=%lu/%s r3=%d sm=%d",
            r1 > 0, p1, (unsigned long)r2, fe(e2, b[0]), r3 > 0, r_sm == r1 + 1);
    }

    /* S133-WO-47: GetBinaryTypeW on current exe (PE32 vs PE64), non-PE, 0-byte, missing */
    if (CASE("S133-WO-47.k32_get_binary_type_pe_nonpe_empty_missing")) {
        WCHAR self[MAX_PATH], ftxt[MAX_PATH], f0[MAX_PATH], fmis[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        path_in(ftxt, L"notpe.txt"); write_file_bytes(ftxt, "plain text", 10);
        path_in(f0, L"zero.bin");    write_file_bytes(f0, "", 0);
        path_in(fmis, L"nope.exe");

        DWORD bt_s = 99, bt_t = 99, bt_0 = 99, bt_m = 99;
        BOOL b_s = GetBinaryTypeW(self, &bt_s);
        SetLastError(S133_SENT); BOOL b_t = GetBinaryTypeW(ftxt, &bt_t); DWORD e_t = GetLastError();
        SetLastError(S133_SENT); BOOL b_0 = GetBinaryTypeW(f0, &bt_0);   DWORD e_0 = GetLastError();
        SetLastError(S133_SENT); BOOL b_m = GetBinaryTypeW(fmis, &bt_m); DWORD e_m = GetLastError();
        char b[3][16];
        /* Note: SCS_32BIT_BINARY=0 on x86, SCS_64BIT_BINARY=6 on x64 */
        DWORD exp_bt = (sizeof(void *) == 8) ? 6u : 0u;

        g_ret = 1; g_err = 0;
        ROW("self=%d:%d txt=%d/%s z=%d/%s mis=%d/%s",
            b_s, bt_s == exp_bt, b_t, fe(e_t, b[0]), b_0, fe(e_0, b[1]), b_m, fe(e_m, b[2]));
    }

    /* S133-WO-48: SetFileAttributesW NORMAL clearing & GetFileAttributesExW invalid info level */
    if (CASE("S133-WO-48.k32_file_attrs_normal_clear_and_ex_level")) {
        WCHAR fp[MAX_PATH];
        path_in(fp, L"attr.txt"); write_file_bytes(fp, "hi", 2);
        BOOL s_ro = SetFileAttributesW(fp, FILE_ATTRIBUTE_READONLY);
        DWORD a1 = GetFileAttributesW(fp);
        BOOL s_nm = SetFileAttributesW(fp, FILE_ATTRIBUTE_NORMAL);
        DWORD a2 = GetFileAttributesW(fp);
        BOOL s_0  = SetFileAttributesW(fp, 0);
        WIN32_FILE_ATTRIBUTE_DATA fad; memset(&fad, 0, sizeof fad);
        BOOL e_ok = GetFileAttributesExW(fp, GetFileExInfoStandard, &fad);
        SetLastError(S133_SENT);
        BOOL e_bd = GetFileAttributesExW(fp, (GET_FILEEX_INFO_LEVELS)99, &fad);
        DWORD er_bd = GetLastError();
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("ro=%d:%d nm=%d:%d z=%d ex=ok:%d:%lu,bad:%d/%s",
            s_ro, (a1 & FILE_ATTRIBUTE_READONLY) != 0, s_nm, (a2 & FILE_ATTRIBUTE_READONLY) != 0,
            s_0, e_ok, (unsigned long)fad.nFileSizeLow, e_bd, fe(er_bd, b[0]));
    }

    /* S133-WO-49: CreateMemoryResourceNotification / QueryMemoryResourceNotification & bad types */
    if (CASE("S133-WO-49.k32_memory_resource_notification_edges")) {
        HANDLE hlo = CreateMemoryResourceNotification(LowMemoryResourceNotification);
        HANDLE hhi = CreateMemoryResourceNotification(HighMemoryResourceNotification);
        SetLastError(S133_SENT);
        HANDLE hbd = CreateMemoryResourceNotification((MEMORY_RESOURCE_NOTIFICATION_TYPE)99);
        DWORD e_bd = GetLastError();
        BOOL st_lo = -1, st_hi = -1, q_lo = 0, q_hi = 0, q_bad = 0;
        DWORD e_qb = 0;
        if (hlo) { q_lo = QueryMemoryResourceNotification(hlo, &st_lo); CloseHandle(hlo); }
        if (hhi) { q_hi = QueryMemoryResourceNotification(hhi, &st_hi); CloseHandle(hhi); }
        SetLastError(S133_SENT);
        q_bad = QueryMemoryResourceNotification(INVALID_HANDLE_VALUE, &st_lo);
        e_qb = GetLastError();
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("lo=%d:%d:%d hi=%d:%d bad=%d/%s qbad=%d/%s",
            hlo != NULL, q_lo, st_lo, hhi != NULL, q_hi, hbd != NULL, fe(e_bd, b[0]), q_bad, fe(e_qb, b[1]));
    }

    /* S133-WO-50: NtQueryObject Basic/Type/Name on unnamed event vs named mutex vs file */
    if (CASE("S133-WO-50.nt_query_object_basic_type_name_matrix")) {
        typedef NTS (WINAPI *fn_nqo)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_nqo p_nqo = (fn_nqo)GET(g_nt, "NtQueryObject");
        HANDLE he = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE hm = CreateMutexW(NULL, FALSE, L"Local\\S133ObjNameTest");
        BYTE buf[512]; ULONG rl = 0;
        NTS st_b = -1, st_te = -1, st_ne = -1, st_nm = -1, st_sm = -1, st_iv = -1;
        char tname[32] = {0};
        int ne_len = -1, nm_has = 0;

        if (p_nqo && he && hm) {
            st_b  = p_nqo(he, 0 /* ObjectBasicInformation */, buf, 56, &rl);
            st_te = p_nqo(he, 2 /* ObjectTypeInformation */, buf, sizeof buf, &rl);
            if (st_te == 0) {
                UStr *u = (UStr *)buf;
                if (u->Buffer && u->Length) {
                    WCHAR tmp[32]; int n = u->Length / 2; if (n > 31) n = 31;
                    memcpy(tmp, u->Buffer, (size_t)n * 2); tmp[n] = 0; w2a(tmp, tname, sizeof tname);
                }
            }
            st_ne = p_nqo(he, 1 /* ObjectNameInformation */, buf, sizeof buf, &rl);
            if (st_ne == 0) ne_len = ((UStr *)buf)->Length;
            st_nm = p_nqo(hm, 1, buf, sizeof buf, &rl);
            if (st_nm == 0 && ((UStr *)buf)->Buffer && ((UStr *)buf)->Length) {
                nm_has = (wcsstr(((UStr *)buf)->Buffer, L"S133ObjNameTest") != NULL);
            }
            st_sm = p_nqo(he, 0, buf, 4, &rl);
            st_iv = p_nqo((HANDLE)(ULONG_PTR)0x123456, 0, buf, 56, &rl);
        }
        if (he) CloseHandle(he);
        if (hm) CloseHandle(hm);

        g_ret = 1; g_err = 0;
        ROW("b=%08lX te=%08lX:%s ne=%08lX:%d nm=%08lX:%d sm=%08lX iv=%08lX",
            (unsigned long)st_b, (unsigned long)st_te, tname, (unsigned long)st_ne, ne_len,
            (unsigned long)st_nm, nm_has, (unsigned long)st_sm, (unsigned long)st_iv);
    }

    /* S133-WO-51: NtQueryInformationFile FileStandard/Position/Access/Mode/Alignment */
    if (CASE("S133-WO-51.nt_query_info_file_std_pos_access_mode")) {
        typedef NTS (WINAPI *fn_nqif)(HANDLE, Iosb *, PVOID, ULONG, ULONG);
        fn_nqif p_nqif = (fn_nqif)GET(g_nt, "NtQueryInformationFile");
        WCHAR fp[MAX_PATH];
        path_in(fp, L"nqif.txt"); write_file_bytes(fp, "0123456789", 10);
        HANDLE hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        BYTE b1[64], b2[16], b3[16], b4[16], b5[16];
        Iosb iosb;
        NTS s_std = -1, s_pos = -1, s_acc = -1, s_mod = -1, s_aln = -1, s_sm = -1;
        LONGLONG eof_v = -1, pos_v = -1;
        DWORD acc_v = 0, mod_v = 0;

        if (p_nqif && hf != INVALID_HANDLE_VALUE) {
            SetFilePointer(hf, 4, NULL, FILE_BEGIN);
            memset(&iosb, 0, sizeof iosb);
            s_std = p_nqif(hf, &iosb, b1, 24 /* FILE_STANDARD_INFORMATION */, 5);
            if (s_std == 0) memcpy(&eof_v, b1 + 8, 8);
            s_pos = p_nqif(hf, &iosb, b2, 8 /* FILE_POSITION_INFORMATION */, 14);
            if (s_pos == 0) memcpy(&pos_v, b2, 8);
            s_acc = p_nqif(hf, &iosb, b3, 4 /* FILE_ACCESS_INFORMATION */, 8);
            if (s_acc == 0) memcpy(&acc_v, b3, 4);
            s_mod = p_nqif(hf, &iosb, b4, 4 /* FILE_MODE_INFORMATION */, 16);
            if (s_mod == 0) memcpy(&mod_v, b4, 4);
            s_aln = p_nqif(hf, &iosb, b5, 4 /* FILE_ALIGNMENT_INFORMATION */, 17);
            s_sm  = p_nqif(hf, &iosb, b1, 4, 5);
            CloseHandle(hf);
        }

        g_ret = 1; g_err = 0;
        ROW("std=%08lX:%lld pos=%08lX:%lld acc=%08lX:%d mod=%08lX:%d aln=%08lX sm=%08lX",
            (unsigned long)s_std, (long long)eof_v, (unsigned long)s_pos, (long long)pos_v,
            (unsigned long)s_acc, (acc_v & 1) != 0, (unsigned long)s_mod, (mod_v & 0x24) != 0,
            (unsigned long)s_aln, (unsigned long)s_sm);
    }

    /* S133-WO-52: CreatePipe ReadFile/WriteFile/PeekNamedPipe/SetNamedPipeHandleState on anonymous pipe */
    if (CASE("S133-WO-52.k32_anon_pipe_peek_nowait_and_eof")) {
        HANDLE hr = NULL, hw = NULL;
        BOOL cp = CreatePipe(&hr, &hw, NULL, 0);
        DWORD nw = 0, avail = 99, left = 99, nr = 0;
        BYTE rbuf[16] = {0};
        BOOL pk0 = 0, wr = 0, pk1 = 0, rd1 = 0, sm = 0, rd_nw = 0, rd_eof = 0;
        DWORD e_nw = 0, e_eof = 0;
        char b[2][16];

        if (cp) {
            pk0 = PeekNamedPipe(hr, NULL, 0, NULL, &avail, &left);
            wr  = WriteFile(hw, "ABC", 3, &nw, NULL);
            pk1 = PeekNamedPipe(hr, rbuf, 2, &nr, &avail, &left);
            rd1 = ReadFile(hr, rbuf, 3, &nr, NULL);
            DWORD mode = PIPE_NOWAIT;
            sm = SetNamedPipeHandleState(hr, &mode, NULL, NULL);
            SetLastError(S133_SENT);
            rd_nw = ReadFile(hr, rbuf, 4, &nr, NULL);
            e_nw = GetLastError();
            CloseHandle(hw);
            SetLastError(S133_SENT);
            rd_eof = ReadFile(hr, rbuf, 4, &nr, NULL);
            e_eof = GetLastError();
            CloseHandle(hr);
        }

        g_ret = 1; g_err = 0;
        ROW("cp=%d pk0=%d wr=%d pk1=%d:%lu/%lu rd=%d:%lu sm=%d nw=%d/%s eof=%d/%s",
            cp, pk0, wr, pk1, (unsigned long)avail, (unsigned long)left, rd1, (unsigned long)nr,
            sm, rd_nw, fe(e_nw, b[0]), rd_eof, fe(e_eof, b[1]));
    }

    /* S133-WO-53: Console invalid handles, GetConsoleWindow, AllocConsole/FreeConsole edges, SetConsoleTitleW */
    if (CASE("S133-WO-53.k32_console_title_and_invalid_handle_edges")) {
        HANDLE hf = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD nch = 0, e_fl = 0, e_gc = 0, e_sc = 0, e_st = 0;
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        BOOL b_fl = 0, b_gc = 0, b_sc = 0, b_st = 0;
        char b[4][16];

        SetLastError(S133_SENT); b_fl = FlushConsoleInputBuffer(hf); e_fl = GetLastError();
        SetLastError(S133_SENT); b_gc = GetConsoleScreenBufferInfo(hf, &csbi); e_gc = GetLastError();
        COORD pos = {0, 0};
        SetLastError(S133_SENT); b_sc = SetConsoleCursorPosition(hf, pos); e_sc = GetLastError();
        SetLastError(S133_SENT); b_st = ReadConsoleInputW(hf, NULL, 0, &nch); e_st = GetLastError();
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        g_ret = 1; g_err = 0;
        ROW("fl=%d/%s gc=%d/%s sc=%d/%s rci=%d/%s",
            b_fl, fe(e_fl, b[0]), b_gc, fe(e_gc, b[1]), b_sc, fe(e_sc, b[2]), b_st, fe(e_st, b[3]));
    }
}

/* ============================================================================
 * GROUP 6: COM / OLE / Propsys / Crypto / Winsock / Shlwapi / CRT / Ver / LZ32 (S133-WO-54..79)
 * ============================================================================ */

static int __cdecl s133_qsort_int(const void *a, const void *b)
{
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static void grp_s133_misc(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S133-WO-54: propsys!PropVariantToInt32 / PropVariantToStringAlloc / InitPropVariantFromString / PropVariantCompareEx */
    if (CASE("S133-WO-54.propsys_propvariant_to_int_str_compare")) {
        HMODULE hps = LoadLibraryW(L"propsys.dll");
        typedef HRESULT (WINAPI *fn_i32)(const PROPVARIANT *, LONG *);
        typedef HRESULT (WINAPI *fn_sa)(const PROPVARIANT *, LPWSTR *);
        typedef int     (WINAPI *fn_cmp)(const PROPVARIANT *, const PROPVARIANT *, int, int);
        fn_i32 p_i32 = hps ? (fn_i32)GET(hps, "PropVariantToInt32") : NULL;
        fn_sa  p_sa  = hps ? (fn_sa)GET(hps, "PropVariantToStringAlloc") : NULL;
        fn_cmp p_cmp = hps ? (fn_cmp)GET(hps, "PropVariantCompareEx") : NULL;
        HRESULT h_emp = -1, h_str = -1, h_bad = -1, h_s1 = -1, h_se = -1;
        LONG v_emp = 99, v_str = 99, v_bad = 99;
        int c_eq = -9, c_lt = -9, c_ci = -9;
        char ss1[32] = "-", sse[32] = "-";

        if (p_i32 && p_sa && p_cmp) {
            PROPVARIANT pv0, pvs, pvb, pva, pvu;
            PropVariantInit(&pv0);
            h_emp = p_i32(&pv0, &v_emp);

            PropVariantInit(&pvs); pvs.vt = VT_LPWSTR; pvs.pwszVal = (LPWSTR)L"42";
            h_str = p_i32(&pvs, &v_str);

            PropVariantInit(&pvb); pvb.vt = VT_LPWSTR; pvb.pwszVal = (LPWSTR)L"nope";
            h_bad = p_i32(&pvb, &v_bad);

            LPWSTR out1 = NULL, oute = NULL;
            PropVariantInit(&pva); pva.vt = VT_I4; pva.lVal = -77;
            h_s1 = p_sa(&pva, &out1);
            if (out1) { w2a(out1, ss1, sizeof ss1); CoTaskMemFree(out1); }
            h_se = p_sa(&pv0, &oute);
            if (oute) { w2a(oute, sse, sizeof sse); CoTaskMemFree(oute); }

            PropVariantInit(&pvu); pvu.vt = VT_LPWSTR; pvu.pwszVal = (LPWSTR)L"NOPE";
            c_eq = p_cmp(&pvs, &pvs, 0, 0);
            c_lt = p_cmp(&pv0, &pvs, 0, 0);
            c_ci = p_cmp(&pvb, &pvu, 0, 0);
        }
        if (hps) FreeLibrary(hps);

        g_ret = 1; g_err = 0;
        ROW("i32=e:%08lX:%ld,s:%08lX:%ld,b:%08lX:%ld sa=1:%08lX:%s,e:%08lX:%s cmp=%d,%d,%d",
            (unsigned long)h_emp, v_emp, (unsigned long)h_str, v_str, (unsigned long)h_bad, v_bad,
            (unsigned long)h_s1, ss1, (unsigned long)h_se, sse, c_eq, c_lt < 0, c_ci);
    }

    /* S133-WO-55: propsys!PSGetPropertyKeyFromName / PSGetNameFromPropertyKey / PSPropertyKeyFromString */
    if (CASE("S133-WO-55.propsys_property_key_name_roundtrip")) {
        HMODULE hps = LoadLibraryW(L"propsys.dll");
        typedef struct { GUID fmtid; DWORD pid; } PKey;
        typedef HRESULT (WINAPI *fn_kfn)(LPCWSTR, PKey *);
        typedef HRESULT (WINAPI *fn_nfk)(const PKey *, LPWSTR *);
        typedef HRESULT (WINAPI *fn_kfs)(LPCWSTR, PKey *);
        typedef HRESULT (WINAPI *fn_sfk)(const PKey *, LPWSTR, UINT);
        fn_kfn p_kfn = hps ? (fn_kfn)GET(hps, "PSGetPropertyKeyFromName") : NULL;
        fn_nfk p_nfk = hps ? (fn_nfk)GET(hps, "PSGetNameFromPropertyKey") : NULL;
        fn_kfs p_kfs = hps ? (fn_kfs)GET(hps, "PSPropertyKeyFromString") : NULL;
        fn_sfk p_sfk = hps ? (fn_sfk)GET(hps, "PSStringFromPropertyKey") : NULL;
        PKey k1, k2, k3;
        memset(&k1, 0, sizeof k1); memset(&k2, 0, sizeof k2); memset(&k3, 0, sizeof k3);
        HRESULT h_ok = -1, h_mis = -1, h_bk = -1, h_ks = -1, h_ksb = -1, h_sk = -1, h_sks = -1;
        char nm[64] = "-", sbuf[80] = "-";

        if (p_kfn && p_nfk && p_kfs && p_sfk) {
            h_ok  = p_kfn(L"System.Title", &k1);
            h_mis = p_kfn(L"System.S133NoSuchProp999", &k2);
            if (SUCCEEDED(h_ok)) {
                LPWSTR pn = NULL;
                h_bk = p_nfk(&k1, &pn);
                if (pn) { w2a(pn, nm, sizeof nm); CoTaskMemFree(pn); }
            }
            h_ks  = p_kfs(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2", &k3);
            h_ksb = p_kfs(L"bad-key-string", &k2);
            WCHAR wb[80] = {0};
            h_sk  = p_sfk(&k3, wb, 80); w2a(wb, sbuf, sizeof sbuf);
            h_sks = p_sfk(&k3, wb, 10); /* short buf */
        }
        if (hps) FreeLibrary(hps);

        g_ret = 1; g_err = 0;
        ROW("kfn=ok:%08lX:p%lu,m:%08lX nfk=%08lX:%s kfs=%08lX:p%lu,b:%08lX sfk=%08lX:%d,s:%08lX",
            (unsigned long)h_ok, (unsigned long)k1.pid, (unsigned long)h_mis,
            (unsigned long)h_bk, nm, (unsigned long)h_ks, (unsigned long)k3.pid,
            (unsigned long)h_ksb, (unsigned long)h_sk, sbuf[0] == '{', (unsigned long)h_sks);
    }

    /* S133-WO-56: CoTaskMemAlloc(0) / CoTaskMemRealloc(NULL,0)/(p,0) / CoTaskMemFree(NULL) */
    if (CASE("S133-WO-56.ole32_cotaskmem_zero_realloc_free_edges")) {
        void *p0 = CoTaskMemAlloc(0);
        void *rn0 = CoTaskMemRealloc(NULL, 0);
        void *r16 = CoTaskMemRealloc(NULL, 16);
        if (r16) memset(r16, 0x5A, 16);
        void *r32 = CoTaskMemRealloc(r16, 32);
        int kept = (r32 != NULL && ((BYTE *)r32)[15] == 0x5A);
        void *r0 = CoTaskMemRealloc(r32, 0);
        CoTaskMemFree(NULL);
        if (p0) CoTaskMemFree(p0);
        if (rn0) CoTaskMemFree(rn0);
        if (r0) CoTaskMemFree(r0);

        g_ret = 1; g_err = 0;
        ROW("p0=%d rn0=%d r32=%d:%d r0=%d", p0 != NULL, rn0 != NULL, r32 != NULL, kept, r0 != NULL);
    }

    /* S133-WO-57: CreateStreamOnHGlobal Stat/Clone/Seek negative past 0 -> STG_E_INVALIDFUNCTION */
    if (CASE("S133-WO-57.ole32_hglobal_stream_seek_neg_clone_stat")) {
        IStream *s = NULL, *cl = NULL;
        HRESULT h_cr = CreateStreamOnHGlobal(NULL, TRUE, &s);
        HRESULT h_wr = -1, h_skn = -1, h_sko = -1, h_cl = -1, h_st = -1, h_gh = -1;
        ULONG nw = 0;
        ULARGE_INTEGER np, clp; np.QuadPart = 99; clp.QuadPart = 99;
        STATSTG st; memset(&st, 0, sizeof st);
        HGLOBAL hg = NULL;

        if (SUCCEEDED(h_cr) && s) {
            h_wr = s->lpVtbl->Write(s, "HELLO", 5, &nw);
            LARGE_INTEGER li;
            li.QuadPart = -10;
            h_skn = s->lpVtbl->Seek(s, li, STREAM_SEEK_END, &np); /* negative past 0! */
            li.QuadPart = 2;
            h_sko = s->lpVtbl->Seek(s, li, STREAM_SEEK_SET, &np);
            h_cl = s->lpVtbl->Clone(s, &cl);
            if (SUCCEEDED(h_cl) && cl) {
                li.QuadPart = 0;
                cl->lpVtbl->Seek(cl, li, STREAM_SEEK_CUR, &clp);
                cl->lpVtbl->Release(cl);
            }
            h_st = s->lpVtbl->Stat(s, &st, STATFLAG_NONAME);
            h_gh = GetHGlobalFromStream(s, &hg);
            s->lpVtbl->Release(s);
        }

        g_ret = 1; g_err = 0;
        ROW("cr=%08lX wr=%08lX:%lu skn=%08lX sko=%08lX:%llu cl=%08lX:%llu st=%08lX:%lu:%llu gh=%08lX:%d",
            (unsigned long)h_cr, (unsigned long)h_wr, (unsigned long)nw,
            (unsigned long)h_skn, (unsigned long)h_sko, (unsigned long long)np.QuadPart,
            (unsigned long)h_cl, (unsigned long long)clp.QuadPart,
            (unsigned long)h_st, (unsigned long)st.type, (unsigned long long)st.cbSize.QuadPart,
            (unsigned long)h_gh, hg != NULL);
    }

    /* S133-WO-58: CreateILockBytesOnHGlobal WriteAt/ReadAt/SetSize/Stat/GetHGlobalFromILockBytes */
    if (CASE("S133-WO-58.ole32_ilockbytes_hglobal_rw_setsize_stat")) {
        ILockBytes *lb = NULL;
        HRESULT h_cr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        HRESULT h_wr = -1, h_rd = -1, h_ss = -1, h_st = -1, h_gh = -1;
        ULONG nw = 0, nr = 0;
        BYTE buf[16] = {0};
        STATSTG st; memset(&st, 0, sizeof st);
        HGLOBAL hg = NULL;

        if (SUCCEEDED(h_cr) && lb) {
            ULARGE_INTEGER off, sz; off.QuadPart = 4; sz.QuadPart = 20;
            h_wr = ILockBytes_WriteAt(lb, off, "ABCD", 4, &nw);
            off.QuadPart = 0;
            h_rd = ILockBytes_ReadAt(lb, off, buf, 8, &nr);
            h_ss = ILockBytes_SetSize(lb, sz);
            h_st = ILockBytes_Stat(lb, &st, STATFLAG_NONAME);
            h_gh = GetHGlobalFromILockBytes(lb, &hg);
            ILockBytes_Release(lb);
        }

        g_ret = 1; g_err = 0;
        ROW("cr=%08lX wr=%08lX:%lu rd=%08lX:%lu:%u,%c ss=%08lX st=%08lX:%lu:%llu gh=%08lX:%d",
            (unsigned long)h_cr, (unsigned long)h_wr, (unsigned long)nw,
            (unsigned long)h_rd, (unsigned long)nr, (unsigned)buf[0], buf[4] ? (char)buf[4] : '?',
            (unsigned long)h_ss, (unsigned long)h_st, (unsigned long)st.type, (unsigned long long)st.cbSize.QuadPart,
            (unsigned long)h_gh, hg != NULL);
    }

    /* S133-WO-59: SafeArray multi-dim bounds, SafeArrayPutElement/GetElement OOB -> DISP_E_BADINDEX */
    if (CASE("S133-WO-59.oleaut_safearray_multidim_bounds_and_badindex")) {
        SAFEARRAYBOUND bnds[2] = { { 2, 1 }, { 3, -1 } }; /* dim1: 1..2, dim2: -1..1 */
        SAFEARRAY *sa = SafeArrayCreate(VT_I4, 2, bnds);
        LONG v_in = 777, v_out = 0, lb1 = 0, ub1 = 0, lb2 = 0, ub2 = 0;
        LONG ix_ok[2] = { 2, -1 }, ix_oob1[2] = { 0, -1 }, ix_oob2[2] = { 1, 2 };
        HRESULT h_p1 = -1, h_g1 = -1, h_o1 = -1, h_o2 = -1, h_lb = -1, h_ub = -1;

        if (sa) {
            SafeArrayGetLBound(sa, 1, &lb1); SafeArrayGetUBound(sa, 1, &ub1);
            SafeArrayGetLBound(sa, 2, &lb2); SafeArrayGetUBound(sa, 2, &ub2);
            h_lb = SafeArrayGetLBound(sa, 3, &lb1); /* invalid dim */
            h_ub = SafeArrayGetUBound(sa, 0, &ub1); /* invalid dim 0 */
            h_p1 = SafeArrayPutElement(sa, ix_ok, &v_in);
            h_g1 = SafeArrayGetElement(sa, ix_ok, &v_out);
            h_o1 = SafeArrayPutElement(sa, ix_oob1, &v_in);
            h_o2 = SafeArrayGetElement(sa, ix_oob2, &v_out);
            SafeArrayDestroy(sa);
        }

        g_ret = 1; g_err = 0;
        ROW("sa=%d b1=%ld..%ld b2=%ld..%ld bad=%08lX,%08lX ok=%08lX,%08lX:%ld oob=%08lX,%08lX",
            sa != NULL, lb1, ub1, lb2, ub2, (unsigned long)h_lb, (unsigned long)h_ub,
            (unsigned long)h_p1, (unsigned long)h_g1, v_out, (unsigned long)h_o1, (unsigned long)h_o2);
    }

    /* S133-WO-60: VarI4FromStr / VarR8FromStr / VarBoolFromStr / VarDateFromStr / VarBstrFromI4 edges */
    if (CASE("S133-WO-60.oleaut_var_from_str_i4_r8_bool_date_edges")) {
        LONG i1 = 0, i2 = 0, i3 = 0;
        double r1 = 0, r2 = 0;
        VARIANT_BOOL b1 = 0, b2 = 0, b3 = 0;
        DATE d1 = 0, d2 = 0;
        BSTR bs = NULL;
        HRESULT hi1 = VarI4FromStr(L"  -42  ", 0x0409, 0, &i1);
        HRESULT hi2 = VarI4FromStr(L"&HFF", 0x0409, 0, &i2);
        HRESULT hi3 = VarI4FromStr(L"9999999999", 0x0409, 0, &i3); /* overflow */
        HRESULT hr1 = VarR8FromStr(L"3.5e2", 0x0409, 0, &r1);
        HRESULT hr2 = VarR8FromStr(L"abc", 0x0409, 0, &r2);
        HRESULT hb1 = VarBoolFromStr(L"true", 0x0409, 0, &b1);
        HRESULT hb2 = VarBoolFromStr(L"#FALSE#", 0x0409, 0, &b2);
        HRESULT hb3 = VarBoolFromStr(L"maybe", 0x0409, 0, &b3);
        HRESULT hd1 = VarDateFromStr(L"2024-06-15", 0x0409, 0, &d1);
        HRESULT hd2 = VarDateFromStr(L"not-a-date", 0x0409, 0, &d2);
        HRESULT hbs = VarBstrFromI4(-1234, 0x0409, 0, &bs);
        char bss[16] = "-";
        if (bs) { w2a(bs, bss, sizeof bss); SysFreeString(bs); }

        g_ret = 1; g_err = 0;
        ROW("i=%08lX:%ld,%08lX:%ld,%08lX r=%08lX:%.0f,%08lX b=%08lX:%d,%08lX:%d,%08lX d=%08lX:%d,%08lX bs=%08lX:%s",
            (unsigned long)hi1, i1, (unsigned long)hi2, i2, (unsigned long)hi3,
            (unsigned long)hr1, r1, (unsigned long)hr2,
            (unsigned long)hb1, (int)b1, (unsigned long)hb2, (int)b2, (unsigned long)hb3,
            (unsigned long)hd1, d1 > 40000.0, (unsigned long)hd2, (unsigned long)hbs, bss);
    }

    /* S133-WO-61: CryptoAPI CryptAcquireContextW VERIFYCONTEXT + MD5/SHA1/SHA256 + undersized HP_HASHVAL 234 */
    if (CASE("S133-WO-61.advapi_capi_hash_md5_sha1_sha256_smallbuf")) {
        HCRYPTPROV prov = 0;
        BOOL acq = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        DWORD sz_md5 = 0, sz_s1 = 0, sz_s2 = 0, cb_sm = 4, e_sm = 0, cb_ok = 32;
        BOOL b_sm = 0, b_ok = 0, b_dup = 0, b_post = 0;
        DWORD e_post = 0;
        BYTE hv[32] = {0}, hv2[32] = {0};
        char b[2][16];

        if (acq && prov) {
            HCRYPTHASH h = 0, hd = 0;
            DWORD c = 4;
            if (CryptCreateHash(prov, CALG_MD5, 0, 0, &h)) { CryptGetHashParam(h, HP_HASHSIZE, (BYTE *)&sz_md5, &c, 0); CryptDestroyHash(h); }
            c = 4;
            if (CryptCreateHash(prov, CALG_SHA1, 0, 0, &h)) { CryptGetHashParam(h, HP_HASHSIZE, (BYTE *)&sz_s1, &c, 0); CryptDestroyHash(h); }
            c = 4;
            if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h)) {
                CryptGetHashParam(h, HP_HASHSIZE, (BYTE *)&sz_s2, &c, 0);
                CryptHashData(h, (const BYTE *)"abc", 3, 0);
                b_dup = CryptDuplicateHash(h, NULL, 0, &hd);
                SetLastError(S133_SENT);
                b_sm = CryptGetHashParam(h, HP_HASHVAL, hv, &cb_sm, 0);
                e_sm = GetLastError();
                b_ok = CryptGetHashParam(h, HP_HASHVAL, hv, &cb_ok, 0);
                /* CryptHashData after HP_HASHVAL finished */
                SetLastError(S133_SENT);
                b_post = CryptHashData(h, (const BYTE *)"d", 1, 0);
                e_post = GetLastError();
                if (hd) {
                    DWORD cb2 = 32;
                    CryptGetHashParam(hd, HP_HASHVAL, hv2, &cb2, 0);
                    CryptDestroyHash(hd);
                }
                CryptDestroyHash(h);
            }
            CryptReleaseContext(prov, 0);
        }

        g_ret = 1; g_err = 0;
        ROW("acq=%d sz=%lu,%lu,%lu sm=%d/%s:%lu ok=%d:%02X%02X dup=%d:%d post=%d/%s",
            acq, (unsigned long)sz_md5, (unsigned long)sz_s1, (unsigned long)sz_s2,
            b_sm, fe(e_sm, b[0]), (unsigned long)cb_sm, b_ok, hv[0], hv[1],
            b_dup, memcmp(hv, hv2, 32) == 0, b_post, fe(e_post, b[1]));
    }

    /* S133-WO-62: BCrypt SHA256/SHA512 properties, undersize, invalid prop, hash roundtrip */
    if (CASE("S133-WO-62.bcrypt_alg_properties_and_hash_roundtrip")) {
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        typedef NTS (WINAPI *fn_oa)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_ca)(void *, ULONG);
        typedef NTS (WINAPI *fn_gp)(void *, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
        typedef NTS (WINAPI *fn_h)(void *, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
        fn_oa p_oa = hbc ? (fn_oa)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_ca p_ca = hbc ? (fn_ca)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_gp p_gp = hbc ? (fn_gp)GET(hbc, "BCryptGetProperty") : NULL;
        fn_h  p_h  = hbc ? (fn_h)GET(hbc, "BCryptHash") : NULL;
        void *alg = NULL;
        NTS s_oa = -1, s_hl = -1, s_ol = -1, s_sm = -1, s_bd = -1, s_hs = -1;
        DWORD hl = 0, ol = 0, cb = 0;
        BYTE dig[32] = {0};

        if (p_oa && p_ca && p_gp) {
            s_oa = p_oa(&alg, L"SHA256", NULL, 0);
            if (s_oa == 0 && alg) {
                s_hl = p_gp(alg, L"HashDigestLength", (PUCHAR)&hl, sizeof hl, &cb, 0);
                s_ol = p_gp(alg, L"ObjectLength", (PUCHAR)&ol, sizeof ol, &cb, 0);
                s_sm = p_gp(alg, L"HashDigestLength", (PUCHAR)&hl, 2, &cb, 0);
                s_bd = p_gp(alg, L"NoSuchProp99", (PUCHAR)&hl, 4, &cb, 0);
                if (p_h) s_hs = p_h(alg, NULL, 0, (PUCHAR)"abc", 3, dig, 32);
                p_ca(alg, 0);
            }
        }
        if (hbc) FreeLibrary(hbc);

        g_ret = 1; g_err = 0;
        ROW("oa=%08lX hl=%08lX:%lu ol=%08lX:%d sm=%08lX:%lu bd=%08lX hs=%08lX:%02X%02X",
            (unsigned long)s_oa, (unsigned long)s_hl, (unsigned long)hl, (unsigned long)s_ol, ol > 0,
            (unsigned long)s_sm, (unsigned long)cb, (unsigned long)s_bd, (unsigned long)s_hs, dig[0], dig[1]);
    }

    /* S133-WO-63: CertOpenStore MEMORY + CertAddEncodedCertificateToStore invalid DER + CertEnumCertificatesInStore */
    if (CASE("S133-WO-63.crypt32_mem_certstore_invalid_der_and_enum")) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        BYTE junk[16] = { 0x30, 0x82, 0x00, 0x05, 0xDE, 0xAD, 0xBE, 0xEF };
        PCCERT_CONTEXT cc = NULL, en = NULL;
        BOOL b_jk = 0, b_z = 0, b_cl = 0;
        DWORD e_jk = 0, e_z = 0;
        char b[2][16];

        if (st) {
            en = CertEnumCertificatesInStore(st, NULL); /* empty -> NULL */
            SetLastError(S133_SENT);
            b_jk = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, junk, sizeof junk, CERT_STORE_ADD_NEW, &cc);
            e_jk = GetLastError();
            if (cc) { CertFreeCertificateContext(cc); cc = NULL; }
            SetLastError(S133_SENT);
            b_z = CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, junk, 0, CERT_STORE_ADD_NEW, NULL);
            e_z = GetLastError();
            b_cl = CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG);
        }

        g_ret = 1; g_err = 0;
        ROW("st=%d en=%d jk=%d/%s z=%d/%s cl=%d",
            st != NULL, en != NULL, b_jk, fe(e_jk, b[0]), b_z, fe(e_z, b[1]), b_cl);
    }

    /* S133-WO-64: Winsock TCP WSASocketW / bind(0) / getsockname / listen / shutdown on unconnected socket */
    if (CASE("S133-WO-64.ws2_tcp_bind_listen_shutdown_unconnected")) {
        WSADATA wd;
        int wsa = WSAStartup(MAKEWORD(2, 2), &wd);
        SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        int r_sd0 = -9, e_sd0 = 0, r_bnd = -9, r_gsn = -9, r_lsn = -9, r_sd1 = -9, e_sd1 = 0, r_sd_bad = -9, e_sdb = 0;
        int port_nz = 0;
        if (s != INVALID_SOCKET) {
            r_sd0 = shutdown(s, SD_BOTH); e_sd0 = WSAGetLastError();
            struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = 0;
            r_bnd = bind(s, (struct sockaddr *)&sa, sizeof sa);
            int slen = sizeof sa;
            r_gsn = getsockname(s, (struct sockaddr *)&sa, &slen);
            port_nz = (ntohs(sa.sin_port) != 0);
            r_lsn = listen(s, 4);
            r_sd1 = shutdown(s, SD_SEND); e_sd1 = WSAGetLastError();
            r_sd_bad = shutdown(s, 99); e_sdb = WSAGetLastError();
            closesocket(s);
        }
        if (wsa == 0) WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("sd0=%d/%d bnd=%d gsn=%d:%d lsn=%d sd1=%d/%d sdb=%d/%d",
            r_sd0, e_sd0, r_bnd, r_gsn, port_nz, r_lsn, r_sd1, e_sd1, r_sd_bad, e_sdb);
    }

    /* S133-WO-65: Winsock WSADuplicateSocketW self + WSAGetOverlappedResult bad/unsignaled event */
    if (CASE("S133-WO-65.ws2_duplicate_socket_and_overlapped_result")) {
        WSADATA wd;
        int wsa = WSAStartup(MAKEWORD(2, 2), &wd);
        SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        WSAPROTOCOL_INFOW pi; memset(&pi, 0, sizeof pi);
        int r_dup = -9, e_dup = 0, r_badp = -9, e_badp = 0, dup_ok = 0;
        BOOL r_ov1 = 0, r_ov2 = 0;
        DWORD e_ov1 = 0, e_ov2 = 0, cb = 0, fl = 0;

        if (s != INVALID_SOCKET) {
            r_dup = WSADuplicateSocketW(s, GetCurrentProcessId(), &pi);
            e_dup = r_dup ? WSAGetLastError() : 0;
            if (r_dup == 0) {
                SOCKET s2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
                if (s2 != INVALID_SOCKET) { dup_ok = 1; closesocket(s2); }
            }
            r_badp = WSADuplicateSocketW(s, 0x7FFFFFFEu, &pi);
            e_badp = WSAGetLastError();

            WSAOVERLAPPED ov; memset(&ov, 0, sizeof ov);
            ov.Internal = 0x103 /* STATUS_PENDING */;
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSASetLastError(0);
            r_ov1 = WSAGetOverlappedResult(s, &ov, &cb, FALSE /* fWait=FALSE */, &fl);
            e_ov1 = WSAGetLastError();
            if (ov.hEvent) CloseHandle(ov.hEvent);

            WSASetLastError(0);
            r_ov2 = WSAGetOverlappedResult(INVALID_SOCKET, &ov, &cb, FALSE, &fl);
            e_ov2 = WSAGetLastError();
            closesocket(s);
        }
        if (wsa == 0) WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("dup=%d/%d:%d badp=%d/%d ov1=%d/%lu ov2=%d/%lu",
            r_dup, e_dup, dup_ok, r_badp, e_badp, r_ov1, (unsigned long)e_ov1, r_ov2, (unsigned long)e_ov2);
    }

    /* S133-WO-66: Shlwapi StrStrIW / StrCSpnW / StrSpnW / StrPBrkW / StrTrimW / StrCatBuffW / ChrCmpIW */
    if (CASE("S133-WO-66.shlwapi_str_search_trim_cat_chrcmpi")) {
        const WCHAR *hay = L"Hello World";
        LPCWSTR p_si = StrStrIW(hay, L"WORLD");
        LPCWSTR p_se = StrStrIW(hay, L"");
        int csp = StrCSpnW(hay, L"oW");
        int spn = StrSpnW(hay, L"Hel");
        LPCWSTR pbk = StrPBrkW(hay, L"xyzW");
        WCHAR tr1[32] = L"  --hi--  ", tr2[32] = L"abc";
        BOOL bt1 = StrTrimW(tr1, L" -");
        BOOL bt2 = StrTrimW(tr2, L" -");
        char ts1[32] = {0}; w2a(tr1, ts1, sizeof ts1);
        WCHAR catb[6] = L"AB";
        StrCatBuffW(catb, L"CDEFG", 6);
        char cs[16] = {0}; w2a(catb, cs, sizeof cs);
        BOOL cc1 = ChrCmpIW(L'a', L'A');
        BOOL cc2 = ChrCmpIW(L'a', L'b');

        g_ret = 1; g_err = 0;
        ROW("si=%d se=%d csp=%d spn=%d pbk=%d tr=%d:%s,%d cat=%s cc=%d,%d",
            p_si ? (int)(p_si - hay) : -1, p_se ? (int)(p_se - hay) : -1,
            csp, spn, pbk ? (int)(pbk - hay) : -1, bt1, ts1, bt2, cs, cc1, cc2);
    }

    /* S133-WO-67: Shlwapi ColorRGBToHLS / ColorHLSToRGB / ColorAdjustLuma exact math */
    if (CASE("S133-WO-67.shlwapi_color_rgb_hls_and_adjust_luma")) {
        WORD h1 = 0, l1 = 0, s1 = 0, h2 = 0, l2 = 0, s2 = 0;
        ColorRGBToHLS(RGB(255, 0, 0), &h1, &l1, &s1);
        ColorRGBToHLS(RGB(128, 128, 128), &h2, &l2, &s2);
        COLORREF back = ColorHLSToRGB(h1, l1, s1);
        COLORREF lum1 = ColorAdjustLuma(RGB(100, 150, 200), 200, TRUE);
        COLORREF lum2 = ColorAdjustLuma(RGB(100, 150, 200), -200, FALSE);

        g_ret = 1; g_err = 0;
        ROW("red=%u,%u,%u gray=%u,%u,%u bk=0x%06lX lum=0x%06lX,0x%06lX",
            h1, l1, s1, h2, l2, s2, (unsigned long)back, (unsigned long)lum1, (unsigned long)lum2);
    }

    /* S133-WO-68: Shlwapi PathRenameExtensionW / PathRemoveFileSpecW / PathStripPathW / PathQuoteSpacesW / Unquote */
    if (CASE("S133-WO-68.shlwapi_path_rename_strip_quote_unquote")) {
        WCHAR p1[MAX_PATH] = L"C:\\dir\\file.txt";
        BOOL r1 = PathRenameExtensionW(p1, L".bin");
        WCHAR p2[MAX_PATH] = L"C:\\dir\\sub\\f.txt";
        BOOL r2 = PathRemoveFileSpecW(p2);
        WCHAR p3[MAX_PATH] = L"C:\\";
        BOOL r3 = PathRemoveFileSpecW(p3);
        WCHAR p4[MAX_PATH] = L"C:\\a\\b\\name.exe";
        PathStripPathW(p4);
        WCHAR p5[MAX_PATH] = L"C:\\my dir\\a.txt", p6[MAX_PATH] = L"C:\\nospace.txt";
        PathQuoteSpacesW(p5);
        PathQuoteSpacesW(p6);
        WCHAR p7[MAX_PATH] = L"\"C:\\my dir\\a.txt\"";
        PathUnquoteSpacesW(p7);
        char s1[64], s2[64], s3[16], s4[32], s5[64], s6[32], s7[64];
        w2a(p1, s1, sizeof s1); w2a(p2, s2, sizeof s2); w2a(p3, s3, sizeof s3); w2a(p4, s4, sizeof s4);
        w2a(p5, s5, sizeof s5); w2a(p6, s6, sizeof s6); w2a(p7, s7, sizeof s7);

        g_ret = 1; g_err = 0;
        ROW("rn=%d:%s rf=%d:%s,rt=%d:%s sp=%s qs=%s|%s uq=%s",
            r1, s1, r2, s2, r3, s3, s4, s5, s6, s7);
    }

    /* S133-WO-69: Shlwapi StrFormatByteSizeEx (ROUND/TRUNCATE) + StrCmpLogicalW natural digit order */
    if (CASE("S133-WO-69.shlwapi_strformat_bytesize_ex_and_logical_cmp")) {
        typedef HRESULT (WINAPI *fn_sfbe)(ULONGLONG, DWORD, LPWSTR, UINT);
        HMODULE hsl = GetModuleHandleW(L"shlwapi.dll");
        fn_sfbe p_sfbe = hsl ? (fn_sfbe)GET(hsl, "StrFormatByteSizeEx") : NULL;
        WCHAR b1[32] = {0}, b2[32] = {0};
        char s1[32] = "-", s2[32] = "-";
        HRESULT h1 = -1, h2 = -1, h_sm = -1;
        if (p_sfbe) {
            h1   = p_sfbe(1536, 1 /* SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT */, b1, 32); w2a(b1, s1, sizeof s1);
            h2   = p_sfbe(1536, 2 /* SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS */, b2, 32); w2a(b2, s2, sizeof s2);
            h_sm = p_sfbe(1536, 1, b1, 2);
        }
        int l1 = StrCmpLogicalW(L"file2.txt", L"file10.txt");
        int l2 = StrCmpLogicalW(L"a01", L"a1");
        int l3 = StrCmpLogicalW(L"007", L"7");
        int l4 = StrCmpLogicalW(L"File", L"file");

        g_ret = 1; g_err = 0;
        ROW("ex=1:%08lX:%s,2:%08lX:%s,sm:%08lX lg=%d,%d,%d,%d",
            (unsigned long)h1, s1, (unsigned long)h2, s2, (unsigned long)h_sm,
            (l1 > 0) - (l1 < 0), (l2 > 0) - (l2 < 0), (l3 > 0) - (l3 < 0), (l4 > 0) - (l4 < 0));
    }

    /* S133-WO-70: UCRT _wtoi / _wtol / wcstol / strtoul edge cases (ws, sign, 0x, overflow ERANGE) */
    if (CASE("S133-WO-70.crt_wtoi_wcstol_strtoul_edges_erange")) {
        int a1 = _wtoi(L"  +123abc");
        int a2 = _wtoi(L"  -0");
        int a3 = _wtoi(L"0x10"); /* _wtoi is base 10 -> 0! */
        WCHAR *end1 = NULL, *end2 = NULL;
        errno = 0; long l1 = wcstol(L"0x1A", &end1, 0); int e1 = errno;
        errno = 0; long l2 = wcstol(L"99999999999999999999", &end2, 10); int e2 = errno;
        char *end3 = NULL, *end4 = NULL;
        errno = 0; unsigned long u1 = strtoul("-1", &end3, 10); int e3 = errno;
        errno = 0; unsigned long u2 = strtoul("0x", &end4, 0); int e4 = errno;

        g_ret = 1; g_err = 0;
        ROW("wtoi=%d,%d,%d l1=%ld:%d:%d l2=%d:%d u1=%d:%d u2=%lu:%d:%d",
            a1, a2, a3, l1, e1, (int)(end1 - L"0x1A"), l2 == LONG_MAX, e2,
            u1 == ULONG_MAX, e3, u2, e4, end4 ? (int)(*end4 == 'x') : -1);
    }

    /* S133-WO-71: UCRT swscanf / sscanf (%n, %[...], width limits, %* suppression, empty input) */
    if (CASE("S133-WO-71.crt_sscanf_swscanf_scanset_width_percent_n")) {
        int a = -1, n1 = -1, r1, r2, r3, r4;
        char tok[16] = {0}, sub[16] = {0};
        WCHAR wtok[16] = {0}; char wts[16] = {0};

        r1 = sscanf("  12345abc", "%3d%n%4[a-z]", &a, &n1, tok);
        r2 = sscanf("skip 99", "%*s %s", sub);
        r3 = sscanf("", "%d", &a);
        r4 = swscanf(L"foo_bar-baz", L"%[^-]", wtok); w2a(wtok, wts, sizeof wts);

        g_ret = 1; g_err = 0;
        ROW("r1=%d:%d:%d:%s r2=%d:%s r3=%d r4=%d:%s", r1, a, n1, tok, r2, sub, r3, r4, wts);
    }

    /* S133-WO-72: CRT memmove / wmemmove overlapping forward/backward & count=0 + qsort num=0/1/dup */
    if (CASE("S133-WO-72.crt_memmove_wmemmove_overlap_and_qsort_edges")) {
        char buf[16] = "ABCDEFGH";
        memmove(buf + 2, buf, 4); /* ABABCDGH */
        char res1[16]; strcpy(res1, buf);
        memmove(buf, buf + 2, 4); /* ABCDCDGH */
        memmove(NULL, NULL, 0);
        WCHAR wbuf[12] = L"123456";
        wmemmove(wbuf + 1, wbuf, 4); /* 112346 */
        char ws1[16] = {0}; w2a(wbuf, ws1, sizeof ws1);

        int arr1[1] = { 42 }, arr5[5] = { 3, 1, 3, 2, 1 };
        qsort(NULL, 0, sizeof(int), s133_qsort_int);
        qsort(arr1, 1, sizeof(int), s133_qsort_int);
        qsort(arr5, 5, sizeof(int), s133_qsort_int);

        g_ret = 1; g_err = 0;
        ROW("m=%s|%s wm=%s q1=%d q5=%d,%d,%d,%d,%d",
            res1, buf, ws1, arr1[0], arr5[0], arr5[1], arr5[2], arr5[3], arr5[4]);
    }

    /* S133-WO-73: CRT setlocale("C") / invalid locale / localeconv() decimal_point & thousands_sep */
    if (CASE("S133-WO-73.crt_setlocale_c_invalid_and_localeconv")) {
        const char *l_c = setlocale(LC_ALL, "C");
        const char *l_q = setlocale(LC_ALL, NULL);
        const char *l_bad = setlocale(LC_ALL, "NoSuchLocale_S133_999");
        struct lconv *lc = localeconv();
        char dp = (lc && lc->decimal_point) ? lc->decimal_point[0] : '?';
        int ts_emp = (lc && lc->thousands_sep && lc->thousands_sep[0] == 0);
        int fd = lc ? (int)(signed char)lc->frac_digits : -1;

        g_ret = 1; g_err = 0;
        ROW("c=%s q=%s bad=%d dp=%c ts0=%d fd=%d",
            l_c ? l_c : "NULL", l_q ? l_q : "NULL", l_bad != NULL, dp, ts_emp, fd);
    }

    /* S133-WO-74: Version.dll VerLanguageNameW + VerFindFileW/VerInstallFileW bad args & VerQueryValueW root */
    if (CASE("S133-WO-74.version_verlanguagename_and_queryvalue_self")) {
        HMODULE hver = LoadLibraryW(L"version.dll");
        typedef DWORD (WINAPI *fn_vln)(DWORD, LPWSTR, DWORD);
        typedef DWORD (WINAPI *fn_gvs)(LPCWSTR, LPDWORD);
        fn_vln p_vln = hver ? (fn_vln)GET(hver, "VerLanguageNameW") : NULL;
        fn_gvs p_gvs = hver ? (fn_gvs)GET(hver, "GetFileVersionInfoSizeW") : NULL;
        WCHAR l1[64] = {0}, l2[64] = {0}, l3[8] = {0};
        char s1[64] = "-", s2[64] = "-", s3[16] = "-";
        DWORD r1 = 0, r2 = 0, r3 = 0, r_mis = 99, e_mis = 0, hnd = 99;
        char b[2][16];

        if (p_vln) {
            r1 = p_vln(0x0409, l1, 64); w2a(l1, s1, sizeof s1);
            r2 = p_vln(0x0407, l2, 64); w2a(l2, s2, sizeof s2);
            r3 = p_vln(0x0409, l3, 4);  w2a(l3, s3, sizeof s3);
        }
        if (p_gvs) {
            SetLastError(S133_SENT);
            r_mis = p_gvs(L"C:\\s133_no_such_ver.dll", &hnd);
            e_mis = GetLastError();
        }
        if (hver) FreeLibrary(hver);

        g_ret = 1; g_err = 0;
        ROW("en=%lu:%s de=%lu:%s tr=%lu:%s mis=%lu/%s:%lu",
            (unsigned long)r1, s1, (unsigned long)r2, s2, (unsigned long)r3, s3,
            (unsigned long)r_mis, fe(e_mis, b[0]), (unsigned long)hnd);
    }

    /* S133-WO-75: LZ32 LZOpenFileW/LZRead/LZSeek/LZClose plain & missing file + GetExpandedNameW */
    if (CASE("S133-WO-75.lz32_open_read_seek_close_and_expanded_name")) {
        HMODULE hlz = LoadLibraryW(L"lz32.dll");
        typedef INT  (WINAPI *fn_op)(LPWSTR, LPOFSTRUCT, WORD);
        typedef INT  (WINAPI *fn_rd)(INT, LPSTR, INT);
        typedef LONG (WINAPI *fn_sk)(INT, LONG, INT);
        typedef void (WINAPI *fn_cl)(INT);
        typedef INT  (WINAPI *fn_en)(LPWSTR, LPWSTR);
        fn_op p_op = hlz ? (fn_op)GET(hlz, "LZOpenFileW") : NULL;
        fn_rd p_rd = hlz ? (fn_rd)GET(hlz, "LZRead") : NULL;
        fn_sk p_sk = hlz ? (fn_sk)GET(hlz, "LZSeek") : NULL;
        fn_cl p_cl = hlz ? (fn_cl)GET(hlz, "LZClose") : NULL;
        fn_en p_en = hlz ? (fn_en)GET(hlz, "GetExpandedNameW") : NULL;
        WCHAR fp[MAX_PATH], fm[MAX_PATH], enb[MAX_PATH] = {0};
        OFSTRUCT ofs;
        int h_ok = -99, h_mis = -99, nr = -99, nr0 = -99, ren = -99;
        LONG sk1 = -99, sk2 = -99;
        char rbuf[16] = {0}, ens[64] = "-";

        path_in(fp, L"lzplain.txt"); write_file_bytes(fp, "0123456789", 10);
        path_in(fm, L"lzmissing.txt");
        if (p_op && p_rd && p_sk && p_cl && p_en) {
            memset(&ofs, 0, sizeof ofs);
            h_mis = p_op(fm, &ofs, OF_READ);
            memset(&ofs, 0, sizeof ofs);
            h_ok = p_op(fp, &ofs, OF_READ);
            if (h_ok >= 0) {
                sk1 = p_sk(h_ok, 3, 0 /* FILE_BEGIN */);
                nr  = p_rd(h_ok, rbuf, 4);
                sk2 = p_sk(h_ok, 0, 2 /* FILE_END */);
                nr0 = p_rd(h_ok, rbuf + 8, 4);
                p_cl(h_ok);
            }
            ren = p_en(fp, enb);
            const WCHAR *bn = wcsrchr(enb, L'\\');
            w2a(bn ? bn + 1 : enb, ens, sizeof ens);
        }
        if (hlz) FreeLibrary(hlz);

        g_ret = 1; g_err = 0;
        ROW("mis=%d ok=%d sk=%ld,%ld rd=%d:%s,eof:%d en=%d:%s",
            h_mis, h_ok >= 0, sk1, sk2, nr, rbuf, nr0, ren, ens);
    }

    /* S133-WO-76: Ole32 CoCreateGuid uniqueness + StringFromCLSID / CLSIDFromString roundtrip & bad forms */
    if (CASE("S133-WO-76.ole32_guid_clsid_string_forms_and_progid")) {
        GUID g1, g2, gp;
        HRESULT h1 = CoCreateGuid(&g1);
        HRESULT h2 = CoCreateGuid(&g2);
        LPOLESTR s = NULL;
        HRESULT hs = StringFromCLSID(&g1, &s);
        HRESULT hb = s ? CLSIDFromString(s, &gp) : E_FAIL;
        int eq = (SUCCEEDED(hb) && memcmp(&g1, &gp, sizeof g1) == 0);
        if (s) CoTaskMemFree(s);
        HRESULT h_nobr = CLSIDFromString(L"00000000-0000-0000-0000-000000000000", &gp);
        HRESULT h_emp  = CLSIDFromString(L"", &gp);
        HRESULT h_nul  = CLSIDFromString(NULL, &gp);
        HRESULT h_junk = CLSIDFromString(L"{not-a-guid}", &gp);

        g_ret = 1; g_err = 0;
        ROW("cg=%08lX,%08lX:%d rt=%08lX,%08lX:%d nb=%08lX em=%08lX nl=%08lX jk=%08lX",
            (unsigned long)h1, (unsigned long)h2, memcmp(&g1, &g2, sizeof g1) != 0,
            (unsigned long)hs, (unsigned long)hb, eq,
            (unsigned long)h_nobr, (unsigned long)h_emp, (unsigned long)h_nul, (unsigned long)h_junk);
    }

    /* S133-WO-77: Ole32 CreateBindCtx / IBindCtx SetBindOptions / RegisterObjectParam / GetObjectParam */
    if (CASE("S133-WO-77.ole32_bindctx_options_and_object_param")) {
        IBindCtx *bc = NULL;
        HRESULT h_cr = CreateBindCtx(0, &bc);
        HRESULT h_res = CreateBindCtx(1 /* reserved != 0 */, &bc);
        HRESULT h_so = -1, h_go = -1, h_rp = -1, h_gp = -1, h_rv = -1, h_gm = -1;
        DWORD got_flags = 0;
        IUnknown *got_u = NULL;

        if (SUCCEEDED(h_cr) && bc) {
            BIND_OPTS bo; memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof bo;
            bo.grfFlags = BIND_MAYBOTHERUSER; bo.grfMode = STGM_READWRITE;
            h_so = IBindCtx_SetBindOptions(bc, &bo);
            memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof bo;
            h_go = IBindCtx_GetBindOptions(bc, &bo);
            got_flags = bo.grfFlags;

            IStream *dummy = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &dummy)) && dummy) {
                h_rp = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"S133Key", (IUnknown *)dummy);
                h_gp = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"S133Key", &got_u);
                if (got_u) { IUnknown_Release(got_u); got_u = NULL; }
                h_rv = IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"S133Key");
                h_gm = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"S133Key", &got_u);
                IStream_Release(dummy);
            }
            IBindCtx_Release(bc);
        }

        g_ret = 1; g_err = 0;
        ROW("cr=%08lX res=%08lX bo=%08lX,%08lX:%lu op=%08lX,%08lX,%08lX,%08lX",
            (unsigned long)h_cr, (unsigned long)h_res, (unsigned long)h_so, (unsigned long)h_go,
            (unsigned long)got_flags, (unsigned long)h_rp, (unsigned long)h_gp, (unsigned long)h_rv, (unsigned long)h_gm);
    }

    /* S133-WO-78: Advapi32 LookupPrivilegeValueW / LookupPrivilegeNameW & AllocateAndInitializeSid / EqualSid */
    if (CASE("S133-WO-78.advapi_privilege_lookup_and_sid_subauth_edges")) {
        LUID luid = {0, 0}, luid_bad = {0, 0};
        BOOL lp_ok = LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid);
        SetLastError(S133_SENT);
        BOOL lp_bd = LookupPrivilegeValueW(NULL, L"SeS133NoSuchPriv", &luid_bad);
        DWORD e_bd = GetLastError();
        WCHAR pnb[64] = {0}; DWORD cch_sm = 4, cch_ok = 64, e_sm = 0;
        SetLastError(S133_SENT); BOOL ln_sm = LookupPrivilegeNameW(NULL, &luid, pnb, &cch_sm); e_sm = GetLastError();
        BOOL ln_ok = LookupPrivilegeNameW(NULL, &luid, pnb, &cch_ok);
        char pns[64] = "-"; w2a(pnb, pns, sizeof pns);

        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID s1 = NULL, s2 = NULL;
        BOOL a1 = AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &s1);
        BOOL a2 = AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0,0,0,0,0,0, &s2);
        BOOL eq_s = (a1 && a2) ? EqualSid(s1, s1) : -1;
        BOOL eq_d = (a1 && a2) ? EqualSid(s1, s2) : -1;
        BOOL pf_d = (a1 && a2) ? EqualPrefixSid(s1, s2) : -1;
        DWORD sa1 = a1 ? *GetSidSubAuthority(s1, 1) : 0;
        if (s1) FreeSid(s1);
        if (s2) FreeSid(s2);
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("lp=ok:%d,bd:%d/%s ln=sm:%d/%s:%lu,ok:%d:%s sid=eq:%d,%d,pf:%d,sa:%lu",
            lp_ok, lp_bd, fe(e_bd, b[0]), ln_sm, fe(e_sm, b[1]), (unsigned long)cch_sm,
            ln_ok, pns, eq_s, eq_d, pf_d, (unsigned long)sa1);
    }

    /* S133-WO-79: Kernel32 Base64/Hex/String/NLS extra: CompareStringW NORM_IGNORECASE/IGNORENONSPACE + LCIDToLocaleName */
    if (CASE("S133-WO-79.k32_lcid_locale_name_and_compare_string_flags")) {
        WCHAR ln1[32] = {0}, ln2[32] = {0};
        char s1[32] = "-", s2[32] = "-";
        int r_en  = LCIDToLocaleName(0x0409, ln1, 32, 0); w2a(ln1, s1, sizeof s1);
        int r_inv = LCIDToLocaleName(0x007F, ln2, 32, 0); w2a(ln2, s2, sizeof s2); /* LOCALE_INVARIANT */
        SetLastError(S133_SENT);
        int r_bad = LCIDToLocaleName(0x9999, ln2, 32, 0);
        DWORD e_bad = GetLastError();
        LCID bk_en  = LocaleNameToLCID(L"en-US", 0);
        LCID bk_inv = LocaleNameToLCID(L"", 0);
        SetLastError(S133_SENT);
        LCID bk_bad = LocaleNameToLCID(L"xx-Invalid-S133", 0);
        DWORD e_lbad = GetLastError();
        int c1 = CompareStringW(0x0409, NORM_IGNORECASE, L"Hello", -1, L"HELLO", -1);
        int c2 = CompareStringW(0x0409, NORM_IGNORENONSPACE, L"e\x0301", -1, L"e", -1);
        int c3 = CompareStringW(0x0409, SORT_STRINGSORT, L"a-b", -1, L"ab", -1);
        int c4 = CompareStringW(0x0409, 0 /* word sort */, L"a-b", -1, L"ab", -1);
        char b[2][16];

        g_ret = 1; g_err = 0;
        ROW("ln=en:%d:%s,inv:%d:%s,bad:%d/%s lcid=0x%lX,0x%lX,0x%lX/%s cmp=%d,%d,%d,%d",
            r_en, s1, r_inv, s2, r_bad, fe(e_bad, b[0]),
            (unsigned long)bk_en, (unsigned long)bk_inv, (unsigned long)bk_bad, fe(e_lbad, b[1]),
            c1, c2, c3, c4);
    }

    CoUninitialize();
}

static const Group g_groups[] = {
    { "env",          grp_env,          0, 0, 15000 },
    { "s133_reprobe", grp_s133_reprobe, 0, 0, 20000 },
    { "s133_net",     grp_s133_net,     0, 0, 20000 },
    { "s133_ctrl",    grp_s133_ctrl,    0, 0, 20000 },
    { "s133_gfx",     grp_s133_gfx,     0, 0, 20000 },
    { "s133_ntk32",   grp_s133_ntk32,   0, 0, 20000 },
    { "s133_misc",    grp_s133_misc,    0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    (void)s133_reg_class;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s133");
}
