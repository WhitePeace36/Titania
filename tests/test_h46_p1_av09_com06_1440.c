/*
 * Dual-arch regression test for Bug Hunt 46 P1:
 *   1. H46-AV-09 (src/advapi32_etw_elf_reg.cpp): fault-safe tt_probe_peek_copy /
 *      tt_probe_poke_copy across OperationStart/End, PerfReg*, Wmi*, BaseReg*,
 *      and CheckForHiberboot on valid, PAGE_READONLY, and PAGE_NOACCESS buffers.
 *   2. H46-AV-09 (src/richedit.cpp): fault-safe copies across copy_out (WM_GETTEXT),
 *      EM_GET/SETCHARFORMAT, EM_GET/SETPARAFORMAT, EM_GETTEXTEX/LENGTHEX, EM_GETLINE,
 *      EM_GETTEXTRANGE, EM_GETSELTEXT, EM_DISPLAYBAND, DllGetVersion, and TOM
 *      IDispatch::Invoke (tom_check_iid_null, tom_ret_long/bstr/disp rollback).
 *   3. H46-COM-06 (src/usrmarshal.cpp): VARIANT_UserSize/Marshal/Unmarshal VT_RECORD
 *      <2 GiB guest staging on i386, RecFieldList/RecFieldPair UnwindUndo armed across
 *      tt_VariantClear with chained-SEH re-arming (zero leaks, zero double-Release).
 *   4. H46-COM-06 (src/p2_web_ext.cpp): ShowHTMLDialog -> mshtml_dispex_{set,get}_prop
 *      <2 GiB VARIANT staging and UnwindUndo armed across tt_VariantClear on SEH unwind.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <richedit.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp helper for SEH unwind tests ---- */
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;
#define CUSTOM_SEH_CODE 0xE0460906u

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CUSTOM_SEH_CODE &&
        InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * 1. advapi32_etw_elf_reg (H46-AV-09)
 * ================================================================== */

typedef struct {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
} OP_START_PARAMS_;

typedef struct {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
} OP_END_PARAMS_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;

static void test_advapi32_etw_elf_reg(void *ro_page, void *na_page)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32) failed");
    if (!adv) return;

    typedef BOOL (WINAPI *op_start_t)(OP_START_PARAMS_ *);
    typedef BOOL (WINAPI *op_end_t)(OP_END_PARAMS_ *);
    typedef LONG (WINAPI *perf_qval_t)(HKEY, USTR_ *, DWORD *, DWORD *, BYTE *, DWORD *, DWORD *);
    typedef LONG (WINAPI *perf_qinfo_t)(HKEY, USTR_ *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, FILETIME *);
    typedef LONG (WINAPI *perf_eval_t)(HKEY, DWORD, USTR_ *, DWORD *, DWORD *, BYTE *, DWORD *, DWORD *);
    typedef LONG (WINAPI *perf_close_t)(HKEY *);
    typedef ULONG (WINAPI *wmi_ts_t)(const LONGLONG *, LONGLONG *);
    typedef ULONGLONG (WINAPI *wmi_open_t)(void *);
    typedef ULONG (WINAPI *wmi_close_t)(ULONGLONG);
    typedef ULONG (WINAPI *wmi_qall_t)(HANDLE *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *wmi_qone_a_t)(HANDLE *, LPCSTR *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *wmi_qone_w_t)(HANDLE *, LPCWSTR *, ULONG, ULONG *, void *);
    typedef DWORD (WINAPI *hiber_t)(BOOLEAN *, BOOLEAN);
    typedef LONG (WINAPI *breg_ver_t)(HKEY, DWORD *);

    op_start_t pOpStart = (op_start_t)GetProcAddress(adv, "OperationStart");
    op_end_t pOpEnd = (op_end_t)GetProcAddress(adv, "OperationEnd");
    perf_qval_t pPQVal = (perf_qval_t)GetProcAddress(adv, "PerfRegQueryValue");
    perf_qinfo_t pPQInfo = (perf_qinfo_t)GetProcAddress(adv, "PerfRegQueryInfoKey");
    perf_eval_t pPEVal = (perf_eval_t)GetProcAddress(adv, "PerfRegEnumValue");
    perf_close_t pPClose = (perf_close_t)GetProcAddress(adv, "PerfRegCloseKey");
    wmi_ts_t pWmiTs = (wmi_ts_t)GetProcAddress(adv, "WmiConvertTimestamp");
    wmi_open_t pWmiOpen = (wmi_open_t)GetProcAddress(adv, "WmiOpenTraceWithCursor");
    wmi_close_t pWmiClose = (wmi_close_t)GetProcAddress(adv, "WmiCloseTraceWithCursor");
    wmi_qall_t pWmiQAll = (wmi_qall_t)GetProcAddress(adv, "WmiQueryAllDataMultipleW");
    wmi_qone_a_t pWmiQOneA = (wmi_qone_a_t)GetProcAddress(adv, "WmiQuerySingleInstanceMultipleA");
    wmi_qone_w_t pWmiQOneW = (wmi_qone_w_t)GetProcAddress(adv, "WmiQuerySingleInstanceMultipleW");
    hiber_t pHiber = (hiber_t)GetProcAddress(adv, "CheckForHiberboot");
    breg_ver_t pBRegVer = (breg_ver_t)GetProcAddress(adv, "BaseRegGetVersion");

    CHECK(pOpStart && pOpEnd && pPQVal && pPQInfo && pPEVal && pPClose, "missing advapi32 exports");
    if (pOpStart && pOpEnd) {
        OP_START_PARAMS_ sp = { 1, 77, 0 };
        OP_END_PARAMS_ ep = { 1, 77, 0 };
        CHECK(pOpStart(&sp) == TRUE, "OperationStart valid failed");
        CHECK(pOpEnd(&ep) == TRUE, "OperationEnd valid failed");
        SetLastError(0);
        CHECK(pOpStart((OP_START_PARAMS_ *)na_page) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "OperationStart PAGE_NOACCESS failed: le=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pOpEnd((OP_END_PARAMS_ *)na_page) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "OperationEnd PAGE_NOACCESS failed: le=%lu", (unsigned long)GetLastError());
    }

    if (pPQVal && pPQInfo && pPEVal && pPClose) {
        HKEY hkPerf = (HKEY)(ULONG_PTR)0x80000004u;
        WCHAR gbuf[16] = L"Global";
        USTR_ vn = { 12, 14, gbuf };
        DWORD ty = 0, cb = 0, cbl = 0;
        LONG r = pPQVal(hkPerf, &vn, NULL, &ty, NULL, &cb, &cbl);
        CHECK(r == ERROR_MORE_DATA && cb > 0, "PerfRegQueryValue size query r=%ld cb=%lu", r, (unsigned long)cb);
        BYTE *buf = (BYTE *)malloc(cb ? cb : 16);
        CHECK(buf != NULL, "malloc failed");
        if (buf) {
            DWORD cb2 = cb;
            r = pPQVal(hkPerf, &vn, NULL, &ty, buf, &cb2, &cbl);
            CHECK(r == ERROR_SUCCESS && cbl == cb2, "PerfRegQueryValue read r=%ld", r);
            free(buf);
        }
        /* RO output pointers must fail cleanly without host fault */
        CHECK(pPQVal(hkPerf, &vn, NULL, (DWORD *)ro_page, NULL, &cb, &cbl) == ERROR_INVALID_PARAMETER,
              "PerfRegQueryValue RO lpType");
        CHECK(pPQVal(hkPerf, &vn, NULL, &ty, NULL, (DWORD *)ro_page, &cbl) == ERROR_INVALID_PARAMETER,
              "PerfRegQueryValue RO lpcbData");
        CHECK(pPQVal(hkPerf, &vn, NULL, &ty, (BYTE *)ro_page, &cb, &cbl) == ERROR_INVALID_PARAMETER,
              "PerfRegQueryValue RO lpData");

        DWORD nsub = 9, nval = 0, maxvn = 0, maxvd = 0;
        FILETIME ft = { 0, 0 };
        CHECK(pPQInfo(hkPerf, NULL, NULL, &nsub, NULL, NULL, &nval, &maxvn, &maxvd, NULL, &ft) == ERROR_SUCCESS &&
              nsub == 0 && nval == 1, "PerfRegQueryInfoKey valid");
        CHECK(pPQInfo(hkPerf, NULL, NULL, (DWORD *)ro_page, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "PerfRegQueryInfoKey RO lpcSubKeys");
        CHECK(pPQInfo(hkPerf, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, (FILETIME *)ro_page) == ERROR_INVALID_PARAMETER,
              "PerfRegQueryInfoKey RO lpft");

        WCHAR nb[32] = { 0 };
        USTR_ out_name = { 0, sizeof(nb), nb };
        DWORD ety = 0, ecbl = 99;
        CHECK(pPEVal(hkPerf, 0, &out_name, NULL, &ety, NULL, NULL, &ecbl) == ERROR_SUCCESS && ecbl == 0,
              "PerfRegEnumValue valid");
        CHECK(pPEVal(hkPerf, 0, (USTR_ *)ro_page, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "PerfRegEnumValue RO lpValueName");

        HKEY hcopy = hkPerf;
        CHECK(pPClose(&hcopy) == ERROR_SUCCESS && hcopy == NULL, "PerfRegCloseKey valid");
        CHECK(pPClose((HKEY *)ro_page) == ERROR_INVALID_HANDLE, "PerfRegCloseKey RO phKey");
    }

    if (pWmiTs) {
        LONGLONG in_ts = 1000, out_ts = 0;
        CHECK(pWmiTs(&in_ts, &out_ts) == ERROR_SUCCESS, "WmiConvertTimestamp valid");
        CHECK(pWmiTs((const LONGLONG *)na_page, &out_ts) == ERROR_INVALID_PARAMETER, "WmiConvertTimestamp NA in");
        CHECK(pWmiTs(&in_ts, (LONGLONG *)ro_page) == ERROR_INVALID_PARAMETER, "WmiConvertTimestamp RO out");
    }

    if (pWmiOpen && pWmiClose) {
        BYTE lf[512];
        memset(lf, 0, sizeof(lf));
        ULONGLONG th = pWmiOpen(lf);
        CHECK(th != ~0ULL && th != 0, "WmiOpenTraceWithCursor valid");
        if (th != ~0ULL && th != 0)
            CHECK(pWmiClose(th) == ERROR_SUCCESS, "WmiCloseTraceWithCursor valid");
        CHECK(pWmiOpen(ro_page) == ~0ULL, "WmiOpenTraceWithCursor RO Logfile");
    }

    if (pWmiQAll && pWmiQOneA && pWmiQOneW) {
        ULONG sz = 64;
        HANDLE h = NULL;
        const char *na = "inst";
        const WCHAR *nw = L"inst";
        CHECK(pWmiQAll((HANDLE *)na_page, 1, &sz, NULL) == ERROR_INVALID_PARAMETER, "WmiQueryAllDataMultipleW NA handles");
        CHECK(pWmiQAll(&h, 1, (ULONG *)ro_page, NULL) == ERROR_INVALID_PARAMETER, "WmiQueryAllDataMultipleW RO size");
        CHECK(pWmiQOneA(&h, (LPCSTR *)na_page, 1, &sz, NULL) == ERROR_INVALID_PARAMETER, "WmiQuerySingleInstanceMultipleA NA names");
        CHECK(pWmiQOneA(&h, &na, 1, (ULONG *)ro_page, NULL) == ERROR_INVALID_PARAMETER, "WmiQuerySingleInstanceMultipleA RO size");
        CHECK(pWmiQOneW(&h, (LPCWSTR *)na_page, 1, &sz, NULL) == ERROR_INVALID_PARAMETER, "WmiQuerySingleInstanceMultipleW NA names");
        CHECK(pWmiQOneW(&h, &nw, 1, (ULONG *)ro_page, NULL) == ERROR_INVALID_PARAMETER, "WmiQuerySingleInstanceMultipleW RO size");
    }

    if (pHiber) {
        BOOLEAN hb = TRUE;
        CHECK(pHiber(&hb, FALSE) == ERROR_SUCCESS && hb == FALSE, "CheckForHiberboot valid");
        CHECK(pHiber((BOOLEAN *)ro_page, FALSE) == ERROR_INVALID_PARAMETER, "CheckForHiberboot RO");
    }

    if (pBRegVer) {
        DWORD ver = 0;
        HKEY hkPerf = (HKEY)(ULONG_PTR)0x80000004u;
        CHECK(pBRegVer(hkPerf, &ver) == ERROR_SUCCESS && ver == 5, "BaseRegGetVersion valid");
        CHECK(pBRegVer(hkPerf, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER, "BaseRegGetVersion RO");
    }
}

/* ==================================================================
 * 2. richedit (H46-AV-09)
 * ================================================================== */

static const GUID kIID_ITextDocument_ =
    { 0x8CC497C0u, 0xA1DFu, 0x11CEu, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };

static void test_richedit(void *ro_page, void *na_page)
{
    HMODULE re_mod = LoadLibraryA("riched20.dll");
    CHECK(re_mod != NULL, "LoadLibrary(riched20) failed");
    if (!re_mod) return;

    typedef HRESULT (WINAPI *dgv_t)(DWORD *);
    dgv_t pDgv = (dgv_t)GetProcAddress(re_mod, "DllGetVersion");
    if (pDgv) {
        DWORD vi[5] = { 20, 0, 0, 0, 0 };
        CHECK(pDgv(vi) == S_OK && vi[1] == 5, "riched20 DllGetVersion valid");
        CHECK(pDgv((DWORD *)ro_page) == E_INVALIDARG, "riched20 DllGetVersion RO");
    }

    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                              0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW(RichEdit20W) failed");
    if (!hw) return;

    SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"Hello\r\nWorld");
    SendMessageW(hw, EM_SETSEL, 0, 5);

    /* WM_GETTEXT (copy_out) */
    WCHAR gbuf[32] = { 0 };
    CHECK(SendMessageW(hw, WM_GETTEXT, 32, (LPARAM)gbuf) > 0 && wcsncmp(gbuf, L"Hello", 5) == 0,
          "WM_GETTEXT valid");
    CHECK(SendMessageW(hw, WM_GETTEXT, 32, (LPARAM)ro_page) == 0, "WM_GETTEXT RO");

    /* EM_GETCHARFORMAT / EM_SETCHARFORMAT */
    CHARFORMAT2W cf;
    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    CHECK(SendMessageW(hw, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf) != 0, "EM_GETCHARFORMAT valid");
    CHECK(SendMessageW(hw, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)ro_page) == 0, "EM_GETCHARFORMAT RO");
    CHECK(SendMessageW(hw, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)na_page) == 0, "EM_SETCHARFORMAT NA");

    /* EM_GETPARAFORMAT / EM_SETPARAFORMAT */
    PARAFORMAT2 pf;
    memset(&pf, 0, sizeof(pf));
    pf.cbSize = sizeof(pf);
    CHECK(SendMessageW(hw, EM_GETPARAFORMAT, 0, (LPARAM)&pf) != 0, "EM_GETPARAFORMAT valid");
    CHECK(SendMessageW(hw, EM_GETPARAFORMAT, 0, (LPARAM)ro_page) == 0, "EM_GETPARAFORMAT RO");
    CHECK(SendMessageW(hw, EM_SETPARAFORMAT, 0, (LPARAM)na_page) == 0, "EM_SETPARAFORMAT NA");

    /* EM_GETTEXTEX / EM_GETTEXTLENGTHEX */
    GETTEXTEX gt;
    memset(&gt, 0, sizeof(gt));
    gt.cb = sizeof(gbuf);
    gt.flags = GT_DEFAULT;
    gt.codepage = 1200;
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)gbuf) > 0, "EM_GETTEXTEX valid");
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)na_page, (LPARAM)gbuf) == 0, "EM_GETTEXTEX NA gt");
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)ro_page) == 0, "EM_GETTEXTEX RO buf");

    GETTEXTLENGTHEX gl = { GTL_NUMCHARS, 1200 };
    CHECK(SendMessageW(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) > 0, "EM_GETTEXTLENGTHEX valid");
    CHECK(SendMessageW(hw, EM_GETTEXTLENGTHEX, (WPARAM)na_page, 0) == E_INVALIDARG, "EM_GETTEXTLENGTHEX NA");

    /* EM_GETLINE */
    WCHAR lbuf[32];
    memset(lbuf, 0, sizeof(lbuf));
    *(WORD *)lbuf = 30;
    CHECK(SendMessageW(hw, EM_GETLINE, 0, (LPARAM)lbuf) >= 5 && wcsncmp(lbuf, L"Hello", 5) == 0,
          "EM_GETLINE valid");
    CHECK(SendMessageW(hw, EM_GETLINE, 0, (LPARAM)ro_page) == 0, "EM_GETLINE RO");

    /* EM_GETTEXTRANGE / EM_GETSELTEXT / EM_DISPLAYBAND */
    TEXTRANGEW tr;
    tr.chrg.cpMin = 0;
    tr.chrg.cpMax = 5;
    tr.lpstrText = gbuf;
    CHECK(SendMessageW(hw, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 5 && wcscmp(gbuf, L"Hello") == 0,
          "EM_GETTEXTRANGE valid");
    tr.lpstrText = (LPWSTR)ro_page;
    CHECK(SendMessageW(hw, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 0, "EM_GETTEXTRANGE RO text");
    CHECK(SendMessageW(hw, EM_GETTEXTRANGE, 0, (LPARAM)na_page) == 0, "EM_GETTEXTRANGE NA struct");

    CHECK(SendMessageW(hw, EM_GETSELTEXT, 0, (LPARAM)gbuf) == 5 && wcscmp(gbuf, L"Hello") == 0,
          "EM_GETSELTEXT valid");
    CHECK(SendMessageW(hw, EM_GETSELTEXT, 0, (LPARAM)ro_page) == 0, "EM_GETSELTEXT RO");
    CHECK(SendMessageW(hw, EM_DISPLAYBAND, 0, (LPARAM)na_page) == 0, "EM_DISPLAYBAND NA");

    /* TOM IDispatch::Invoke (tom_check_iid_null, tom_ret_long/bstr/disp) */
    IUnknown *ole = NULL;
    SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE failed");
    if (ole) {
        IDispatch *td = NULL;
        HRESULT hr = ole->lpVtbl->QueryInterface(ole, &kIID_ITextDocument_, (void **)&td);
        CHECK(hr == S_OK && td != NULL, "QI(ITextDocument) hr=0x%lx", (unsigned long)hr);
        if (td) {
            DISPPARAMS dp;
            memset(&dp, 0, sizeof(dp));
            LPOLESTR nm_sc = (LPOLESTR)L"StoryCount";
            LPOLESTR nm_nm = (LPOLESTR)L"Name";
            LPOLESTR nm_sel = (LPOLESTR)L"Selection";
            DISPID id_sc = -1, id_nm = -1, id_sel = -1;
            CHECK(td->lpVtbl->GetIDsOfNames(td, &IID_NULL, &nm_sc, 1, 0, &id_sc) == S_OK, "GetIDs(StoryCount)");
            CHECK(td->lpVtbl->GetIDsOfNames(td, &IID_NULL, &nm_nm, 1, 0, &id_nm) == S_OK, "GetIDs(Name)");
            CHECK(td->lpVtbl->GetIDsOfNames(td, &IID_NULL, &nm_sel, 1, 0, &id_sel) == S_OK, "GetIDs(Selection)");

            VARIANT res;
            VariantInit(&res);
            CHECK(td->lpVtbl->Invoke(td, id_sc, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK &&
                  V_VT(&res) == VT_I4 && V_I4(&res) >= 1, "TOM Invoke StoryCount");
            VariantClear(&res);

            /* RO pVarResult on long, bstr, disp must return E_INVALIDARG and free BSTR/COM cleanly */
            CHECK(td->lpVtbl->Invoke(td, id_sc, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, (VARIANT *)ro_page, NULL, NULL) == E_INVALIDARG,
                  "TOM tom_ret_long RO");
            CHECK(td->lpVtbl->Invoke(td, id_nm, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, (VARIANT *)ro_page, NULL, NULL) == E_INVALIDARG,
                  "TOM tom_ret_bstr RO");
            CHECK(td->lpVtbl->Invoke(td, id_sel, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, (VARIANT *)ro_page, NULL, NULL) == E_INVALIDARG,
                  "TOM tom_ret_disp RO");
            CHECK(td->lpVtbl->Invoke(td, id_sc, (REFIID)na_page, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == E_INVALIDARG,
                  "TOM tom_check_iid_null NA");

            td->lpVtbl->Release(td);
        }
        ole->lpVtbl->Release(ole);
    }

    DestroyWindow(hw);
}

/* ==================================================================
 * 3. usrmarshal (H46-COM-06): VT_RECORD UnwindUndo & <2 GiB staging
 * ================================================================== */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int release_calls;
    int raise_on_release_at; /* 1-based release call number that raises CUSTOM_SEH_CODE (0 = never) */
} FieldUnk;

static HRESULT WINAPI funk_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI funk_addref(IUnknown *self)
{
    FieldUnk *u = (FieldUnk *)self;
    return (ULONG)InterlockedIncrement(&u->refs);
}

static ULONG WINAPI funk_release(IUnknown *self)
{
    FieldUnk *u = (FieldUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    int call_no = ++u->release_calls;
    if (u->raise_on_release_at > 0 && call_no == u->raise_on_release_at) {
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}

static IUnknownVtbl g_funk_vtbl = { funk_qi, funk_addref, funk_release };

typedef struct {
    IRecordInfoVtbl *lpVtbl;
    LONG refs;
    FieldUnk *f1;
    FieldUnk *f2;
    int put_calls;
    int put_var_low_ok;
    int put_arm_raise_on_release;
} MockRecInfo;

static HRESULT WINAPI mri_qi(IRecordInfo *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRecordInfo)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mri_addref(IRecordInfo *self) { return (ULONG)InterlockedIncrement(&((MockRecInfo *)self)->refs); }
static ULONG WINAPI mri_release(IRecordInfo *self) { return (ULONG)InterlockedDecrement(&((MockRecInfo *)self)->refs); }
static HRESULT WINAPI mri_init(IRecordInfo *self, PVOID pv) { (void)self; if (pv) *(DWORD *)pv = 0; return S_OK; }
static HRESULT WINAPI mri_clear(IRecordInfo *self, PVOID pv) { (void)self; (void)pv; return S_OK; }
static HRESULT WINAPI mri_copy(IRecordInfo *self, PVOID src, PVOID dst) { (void)self; *(DWORD *)dst = *(DWORD *)src; return S_OK; }
static HRESULT WINAPI mri_getguid(IRecordInfo *self, GUID *g) { (void)self; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI mri_getname(IRecordInfo *self, BSTR *nm) { (void)self; *nm = SysAllocString(L"MockRec"); return S_OK; }
static HRESULT WINAPI mri_getsize(IRecordInfo *self, ULONG *sz) { (void)self; *sz = sizeof(DWORD); return S_OK; }
static HRESULT WINAPI mri_getti(IRecordInfo *self, ITypeInfo **ti) { (void)self; *ti = NULL; return E_NOTIMPL; }

static HRESULT WINAPI mri_getfield(IRecordInfo *self, PVOID pv, LPCOLESTR name, VARIANT *out)
{
    (void)pv;
    MockRecInfo *m = (MockRecInfo *)self;
    VariantInit(out);
    FieldUnk *u = (name && wcscmp(name, L"f2") == 0) ? m->f2 : m->f1;
    if (!u) return E_FAIL;
    u->lpVtbl->AddRef((IUnknown *)u);
    V_VT(out) = VT_UNKNOWN;
    V_UNKNOWN(out) = (IUnknown *)u;
    return S_OK;
}

static HRESULT WINAPI mri_getfield_nc(IRecordInfo *self, PVOID pv, LPCOLESTR name, VARIANT *out, PVOID *p)
{
    (void)self; (void)pv; (void)name; (void)out; (void)p;
    return E_NOTIMPL;
}

static HRESULT WINAPI mri_putfield(IRecordInfo *self, ULONG flags, PVOID pv, LPCOLESTR name, VARIANT *val)
{
    (void)flags; (void)pv; (void)name;
    MockRecInfo *m = (MockRecInfo *)self;
    m->put_calls++;
    if (sizeof(void *) == 4) {
        if ((uintptr_t)val >= 0x80000000u) m->put_var_low_ok = 0;
    }
    if (m->put_arm_raise_on_release && val && V_VT(val) == VT_UNKNOWN && V_UNKNOWN(val)) {
        /* Arm next Release() on the field object so record_payload_unmarshal_into's tt_VariantClear raises SEH */
        FieldUnk *u = (FieldUnk *)V_UNKNOWN(val);
        u->raise_on_release_at = u->release_calls + 1;
        m->put_arm_raise_on_release = 0;
    }
    return S_OK;
}

static HRESULT WINAPI mri_putfield_nc(IRecordInfo *self, ULONG flags, PVOID pv, LPCOLESTR name, VARIANT *val)
{
    (void)self; (void)flags; (void)pv; (void)name; (void)val;
    return E_NOTIMPL;
}

static HRESULT WINAPI mri_getfieldnames(IRecordInfo *self, ULONG *pc, BSTR *rg)
{
    (void)self;
    if (!pc) return E_INVALIDARG;
    if (!rg) { *pc = 2; return S_OK; }
    ULONG n = *pc < 2 ? *pc : 2;
    if (n >= 1) rg[0] = SysAllocString(L"f1");
    if (n >= 2) rg[1] = SysAllocString(L"f2");
    *pc = n;
    return S_OK;
}

static BOOL WINAPI mri_match(IRecordInfo *self, IRecordInfo *other) { return self == other; }
static PVOID WINAPI mri_create(IRecordInfo *self) { (void)self; return CoTaskMemAlloc(sizeof(DWORD)); }
static HRESULT WINAPI mri_create_copy(IRecordInfo *self, PVOID src, PVOID *dst)
{
    (void)self;
    *dst = CoTaskMemAlloc(sizeof(DWORD));
    if (!*dst) return E_OUTOFMEMORY;
    *(DWORD *)*dst = *(DWORD *)src;
    return S_OK;
}
static HRESULT WINAPI mri_destroy(IRecordInfo *self, PVOID pv) { (void)self; CoTaskMemFree(pv); return S_OK; }

static IRecordInfoVtbl g_mri_vtbl = {
    mri_qi, mri_addref, mri_release,
    mri_init, mri_clear, mri_copy,
    mri_getguid, mri_getname, mri_getsize, mri_getti,
    mri_getfield, mri_getfield_nc, mri_putfield, mri_putfield_nc,
    mri_getfieldnames, mri_match, mri_create, mri_create_copy, mri_destroy
};

static void test_usrmarshal(void)
{
    FieldUnk f1 = { &g_funk_vtbl, 1, 0, 0 };
    FieldUnk f2 = { &g_funk_vtbl, 1, 0, 0 };
    MockRecInfo mri = { &g_mri_vtbl, 1, &f1, &f2, 0, 1, 0 };
    DWORD rec_data = 0x12345678u;

    VARIANT src;
    VariantInit(&src);
    V_VT(&src) = VT_RECORD;
    V_RECORD(&src) = &rec_data;
    V_RECORDINFO(&src) = (IRecordInfo *)&mri;

    ULONG flags = MSHCTX_INPROC;
    ULONG sz = VARIANT_UserSize(&flags, 0, &src);
    CHECK(sz > 0, "VARIANT_UserSize(VT_RECORD) returned 0");
    CHECK(f1.refs == 1 && f2.refs == 1, "UserSize field refs unbalanced: f1=%ld f2=%ld", (long)f1.refs, (long)f2.refs);

    unsigned char *wire = (unsigned char *)calloc(1, sz + 256);
    CHECK(wire != NULL, "calloc wire failed");
    if (!wire) return;

    unsigned char *end = VARIANT_UserMarshal(&flags, wire, &src);
    CHECK(end > wire && (ULONG)(end - wire) <= sz + 256, "VARIANT_UserMarshal(VT_RECORD) failed");

    /* Normal unmarshal roundtrip + verify < 2 GiB pvarField on i386 */
    VARIANT dst;
    VariantInit(&dst);
    mri.put_calls = 0;
    mri.put_var_low_ok = 1;
    unsigned char *uend = VARIANT_UserUnmarshal(&flags, wire, &dst);
    CHECK(uend == end && V_VT(&dst) == VT_RECORD, "VARIANT_UserUnmarshal(VT_RECORD) failed");
    CHECK(mri.put_calls == 2, "PutField calls=%d expected 2", mri.put_calls);
    CHECK(mri.put_var_low_ok == 1, "PutField received >=2 GiB VARIANT on i386");
    VARIANT_UserFree(&flags, &dst);
    CHECK(f1.refs == 1 && f2.refs == 1, "post-roundtrip refs f1=%ld f2=%ld", (long)f1.refs, (long)f2.refs);

    /* Case A: SEH inside RecFieldList::drain_vals (field 2 raises SEH #1; field 1 MUST still be released!) */
    f1.release_calls = 0; f1.raise_on_release_at = 0;
    f2.release_calls = 0; f2.raise_on_release_at = 1;
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jb) == 0) {
        (void)VARIANT_UserSize(&flags, 0, &src);
    }
    InterlockedExchange(&g_seh_armed, 0);
    CHECK(g_seh_code == CUSTOM_SEH_CODE, "RecFieldList SEH #1 was not caught");
    CHECK(f2.release_calls == 1 && f2.refs == 1, "RecFieldList SEH #1 f2 release=%d refs=%ld", f2.release_calls, (long)f2.refs);
    CHECK(f1.release_calls == 1 && f1.refs == 1, "RecFieldList SEH #1 leaked f1! release=%d refs=%ld", f1.release_calls, (long)f1.refs);

    /* Case B: SEH inside record_payload_unmarshal_into's tt_VariantClear(&tmp) (after PutField) */
    f1.release_calls = 0; f1.raise_on_release_at = 0;
    f2.release_calls = 0; f2.raise_on_release_at = 0;
    mri.put_calls = 0;
    mri.put_arm_raise_on_release = 1;
    /* Re-marshal fresh wire buffer (in-proc CoMarshalInterface table entry is consumed once per unmarshal) */
    memset(wire, 0, sz + 256);
    end = VARIANT_UserMarshal(&flags, wire, &src);
    CHECK(end > wire, "re-marshal for Case B failed");
    VARIANT dst2;
    VariantInit(&dst2);
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jb) == 0) {
        (void)VARIANT_UserUnmarshal(&flags, wire, &dst2);
    }
    InterlockedExchange(&g_seh_armed, 0);
    CHECK(g_seh_code == CUSTOM_SEH_CODE, "RecFieldPair tt_VariantClear SEH was not caught");
    /* f1 must be released exactly once during the failed clear (no double release), and refs balanced! */
    CHECK(f1.refs == 1, "RecFieldPair SEH unbalanced f1.refs=%ld", (long)f1.refs);

    /* Verify usrmarshal remains healthy after SEH unwind */
    f1.raise_on_release_at = 0; f2.raise_on_release_at = 0;
    mri.put_arm_raise_on_release = 0;
    memset(wire, 0, sz + 256);
    end = VARIANT_UserMarshal(&flags, wire, &src);
    VARIANT dst3;
    VariantInit(&dst3);
    uend = VARIANT_UserUnmarshal(&flags, wire, &dst3);
    CHECK(uend == end && V_VT(&dst3) == VT_RECORD, "post-SEH VARIANT_UserUnmarshal failed");
    VARIANT_UserFree(&flags, &dst3);

    free(wire);
}

/* ==================================================================
 * 4. p2_web_ext (H46-COM-06): ShowHTMLDialog mshtml_dispex_{set,get}_prop
 * ================================================================== */

typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    int release_calls;
    int raise_on_release_at;
} ArgDisp;

static HRESULT WINAPI adisp_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI adisp_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((ArgDisp *)self)->refs); }
static ULONG WINAPI adisp_release(IDispatch *self)
{
    ArgDisp *a = (ArgDisp *)self;
    LONG r = InterlockedDecrement(&a->refs);
    int call_no = ++a->release_calls;
    if (a->raise_on_release_at > 0 && call_no == a->raise_on_release_at) {
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI adisp_gtic(IDispatch *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI adisp_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI adisp_gids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI adisp_inv(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)self; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return DISP_E_MEMBERNOTFOUND; }

static IDispatchVtbl g_adisp_vtbl = {
    adisp_qi, adisp_addref, adisp_release,
    adisp_gtic, adisp_gti, adisp_gids, adisp_inv
};

typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG refs;
    WCHAR url[MAX_PATH];
} UrlMk;

static HRESULT WINAPI mk_qi(IMoniker *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mk_addref(IMoniker *self) { return (ULONG)InterlockedIncrement(&((UrlMk *)self)->refs); }
static ULONG WINAPI mk_release(IMoniker *self) { return (ULONG)InterlockedDecrement(&((UrlMk *)self)->refs); }
static HRESULT WINAPI mk_getclsid(IMoniker *self, CLSID *c) { (void)self; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mk_isdirty(IMoniker *self) { (void)self; return S_FALSE; }
static HRESULT WINAPI mk_load(IMoniker *self, IStream *s) { (void)self; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mk_save(IMoniker *self, IStream *s, BOOL c) { (void)self; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mk_sizemax(IMoniker *self, ULARGE_INTEGER *u) { (void)self; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mk_bto(IMoniker *self, IBindCtx *b, IMoniker *l, REFIID r, void **p) { (void)self; (void)b; (void)l; (void)r; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mk_bts(IMoniker *self, IBindCtx *b, IMoniker *l, REFIID r, void **p) { (void)self; (void)b; (void)l; (void)r; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mk_reduce(IMoniker *self, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **r) { (void)self; (void)b; (void)h; (void)l; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI mk_compose(IMoniker *self, IMoniker *r, BOOL o, IMoniker **c) { (void)self; (void)r; (void)o; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mk_enum(IMoniker *self, BOOL f, IEnumMoniker **e) { (void)self; (void)f; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI mk_iseq(IMoniker *self, IMoniker *o) { (void)self; (void)o; return S_FALSE; }
static HRESULT WINAPI mk_hash(IMoniker *self, DWORD *d) { (void)self; *d = 1; return S_OK; }
static HRESULT WINAPI mk_isrun(IMoniker *self, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)self; (void)b; (void)l; (void)n; return S_FALSE; }
static HRESULT WINAPI mk_gettime(IMoniker *self, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)self; (void)b; (void)l; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mk_inv(IMoniker *self, IMoniker **m) { (void)self; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mk_cprefix(IMoniker *self, IMoniker *o, IMoniker **m) { (void)self; (void)o; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mk_relpath(IMoniker *self, IMoniker *o, IMoniker **m) { (void)self; (void)o; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mk_getdn(IMoniker *self, IBindCtx *b, IMoniker *l, LPOLESTR *out)
{
    (void)b; (void)l;
    UrlMk *m = (UrlMk *)self;
    size_t bytes = (wcslen(m->url) + 1) * sizeof(WCHAR);
    LPOLESTR p = (LPOLESTR)CoTaskMemAlloc(bytes);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, m->url, bytes);
    *out = p;
    return S_OK;
}
static HRESULT WINAPI mk_parsedn(IMoniker *self, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **m) { (void)self; (void)b; (void)l; (void)d; (void)e; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mk_issys(IMoniker *self, DWORD *d) { (void)self; *d = 0; return S_OK; }

static IMonikerVtbl g_mk_vtbl = {
    mk_qi, mk_addref, mk_release,
    mk_getclsid, mk_isdirty, mk_load, mk_save, mk_sizemax,
    mk_bto, mk_bts, mk_reduce, mk_compose, mk_enum, mk_iseq,
    mk_hash, mk_isrun, mk_gettime, mk_inv, mk_cprefix, mk_relpath,
    mk_getdn, mk_parsedn, mk_issys
};

static void test_p2_web_ext(void *na_page)
{
    HMODULE mshtml = LoadLibraryA("mshtml.dll");
    CHECK(mshtml != NULL, "LoadLibrary(mshtml) failed");
    if (!mshtml) return;

    typedef HRESULT (WINAPI *shd_t)(HWND, IMoniker *, VARIANT *, WCHAR *, VARIANT *);
    shd_t pShd = (shd_t)GetProcAddress(mshtml, "ShowHTMLDialog");
    CHECK(pShd != NULL, "GetProcAddress(ShowHTMLDialog) failed");
    if (!pShd) return;

    HWND parent = CreateWindowExW(0, L"STATIC", L"H46Parent", WS_POPUP,
                                  0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "CreateWindowExW(parent) failed");
    if (!parent) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h46", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *html = "<html><head><script>window.returnValue = 42;</script></head><body>ok</body></html>";
        DWORD wr = 0;
        WriteFile(hf, html, (DWORD)strlen(html), &wr, NULL);
        CloseHandle(hf);
    }

    UrlMk mk;
    mk.lpVtbl = &g_mk_vtbl;
    mk.refs = 1;
    wcscpy(mk.url, tmp_file);

    /* Normal ShowHTMLDialog with VT_DISPATCH arg_in: exercises <2 GiB VARIANT staging & balanced refcount */
    ArgDisp ad = { &g_adisp_vtbl, 1, 0, 0 };
    VARIANT vin, vout;
    VariantInit(&vin);
    VariantInit(&vout);
    V_VT(&vin) = VT_DISPATCH;
    V_DISPATCH(&vin) = (IDispatch *)&ad;

    HRESULT hr = pShd(parent, (IMoniker *)&mk, &vin, (WCHAR *)L"dialogWidth:200px;dialogHeight:150px", &vout);
    CHECK(hr == S_OK, "ShowHTMLDialog normal hr=0x%lx", (unsigned long)hr);
    CHECK(ad.refs == 1 && ad.release_calls >= 1,
          "ShowHTMLDialog arg_in refs unbalanced: refs=%ld rels=%d", (long)ad.refs, ad.release_calls);
    VariantClear(&vout);

    /* NA pvarArgIn must fail cleanly without crashing */
    VariantInit(&vout);
    CHECK(pShd(parent, (IMoniker *)&mk, (VARIANT *)na_page, NULL, &vout) == E_INVALIDARG,
          "ShowHTMLDialog NA pvarArgIn");

    /* SEH inside mshtml_dispex_set_prop's tt_VariantClear(arg): first Release() on ad raises SEH */
    ArgDisp ad_seh = { &g_adisp_vtbl, 1, 0, 1 };
    VariantInit(&vin);
    VariantInit(&vout);
    V_VT(&vin) = VT_DISPATCH;
    V_DISPATCH(&vin) = (IDispatch *)&ad_seh;
    g_seh_code = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jb) == 0) {
        (void)pShd(parent, (IMoniker *)&mk, &vin, NULL, &vout);
    }
    InterlockedExchange(&g_seh_armed, 0);
    CHECK(g_seh_code == CUSTOM_SEH_CODE, "ShowHTMLDialog mshtml_dispex_set_prop SEH was not caught");
    /* Must unwind cleanly with balanced refcount and zero double-Release */
    CHECK(ad_seh.refs == 1, "ShowHTMLDialog SEH unbalanced ad_seh.refs=%ld (rels=%d)",
          (long)ad_seh.refs, ad_seh.release_calls);

    /* Follow-up ShowHTMLDialog must still succeed cleanly after SEH unwind */
    ArgDisp ad2 = { &g_adisp_vtbl, 1, 0, 0 };
    VariantInit(&vin);
    VariantInit(&vout);
    V_VT(&vin) = VT_DISPATCH;
    V_DISPATCH(&vin) = (IDispatch *)&ad2;
    hr = pShd(parent, (IMoniker *)&mk, &vin, NULL, &vout);
    CHECK(hr == S_OK && ad2.refs == 1, "ShowHTMLDialog post-SEH hr=0x%lx refs=%ld", (unsigned long)hr, (long)ad2.refs);
    VariantClear(&vout);

    DeleteFileW(tmp_file);
    DestroyWindow(parent);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, seh_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc pages failed");
    if (ro_page && na_page) {
        /* Seed plausible struct size headers on ro_page before locking RO */
        ((DWORD *)ro_page)[0] = 60; /* CHARFORMATW/PARAFORMAT size or cb */
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

        test_advapi32_etw_elf_reg(ro_page, na_page);
        test_richedit(ro_page, na_page);
        test_usrmarshal();
        test_p2_web_ext(na_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H46_P1_AV09_COM06_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H46_P1_AV09_COM06_1440 OK (%d checks)\n", g_pass);
    return 0;
}
