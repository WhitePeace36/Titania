/* oleaut32: BSTR, VARIANT conversions, SAFEARRAY layout, OLE dates. Written against the SDK
 * headers and import library, so ordinal-only imports (SysAllocString is #2) are exercised too. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <oleauto.h>
#include <objidl.h>
#include <olectl.h>
#include <math.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HRESULT change(VARIANT *out, VARTYPE from_vt, LONGLONG ival, double dval, const WCHAR *s, VARTYPE to)
{
    VARIANT in; VariantInit(&in); VariantInit(out);
    in.vt = from_vt;
    if (from_vt == VT_R8) in.dblVal = dval;
    else if (from_vt == VT_BSTR) in.bstrVal = SysAllocString(s);
    else if (from_vt == VT_BOOL) in.boolVal = ival ? VARIANT_TRUE : VARIANT_FALSE;
    else in.llVal = ival;
    HRESULT hr = VariantChangeType(out, &in, 0, to);
    VariantClear(&in);
    return hr;
}

/* COM apartments and context tokens (.NET reads the apartment through IComThreadingInfo) */
static int apt_fails;
#define ACHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); apt_fails++; } } while (0)
static APTTYPE token_apartment(void)
{
    ULONG_PTR tok = 0; IComThreadingInfo *ti = NULL; APTTYPE t = (APTTYPE)-5;
    if (CoGetContextToken(&tok) != S_OK || !tok) return (APTTYPE)-4;
    if (((IUnknown *)tok)->lpVtbl->QueryInterface((IUnknown *)tok, &IID_IComThreadingInfo, (void **)&ti) != S_OK || !ti) return (APTTYPE)-3;
    ti->lpVtbl->GetCurrentApartmentType(ti, &t);
    ti->lpVtbl->Release(ti);
    return t;
}
static DWORD WINAPI implicit_thread(void *arg)
{
    (void)arg;
    APTTYPE t; APTTYPEQUALIFIER q;
    ACHECK(CoGetApartmentType(&t, &q) == S_OK && t == APTTYPE_MTA && q == APTTYPEQUALIFIER_IMPLICIT_MTA);
    return 0;
}
static DWORD WINAPI sta_thread(void *arg)
{
    ULONG_PTR *other = (ULONG_PTR *)arg, mine = 0;
    ACHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    ACHECK(token_apartment() == APTTYPE_STA || token_apartment() == APTTYPE_MAINSTA);
    ACHECK(CoGetContextToken(&mine) == S_OK && mine != *other);   /* an STA has its own context */
    ACHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == RPC_E_CHANGED_MODE);
    /* an STA wait pumps messages and still ends when the handle is signalled from elsewhere */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL); DWORD idx = 9;
    ACHECK(CoWaitForMultipleHandles(0, 30, 1, &ev, &idx) == RPC_S_CALLPENDING);
    PostThreadMessageW(GetCurrentThreadId(), WM_USER, 0, 0);
    HANDLE setter = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)SetEvent, ev, CREATE_SUSPENDED, NULL);
    ResumeThread(setter);
    ACHECK(CoWaitForMultipleHandles(0, 5000, 1, &ev, &idx) == S_OK && idx == 0);
    WaitForSingleObject(setter, 5000); CloseHandle(setter); CloseHandle(ev);
    CoUninitialize();
    return 0;
}
static int apartment_tests(void)
{
    ULONG_PTR tok = 1;
    ACHECK(CoGetContextToken(&tok) == CO_E_NOTINITIALIZED);       /* no COM yet, no MTA */
    ACHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    ACHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_FALSE);
    ACHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == RPC_E_CHANGED_MODE);
    APTTYPE t; APTTYPEQUALIFIER q;
    ACHECK(CoGetApartmentType(&t, &q) == S_OK && t == APTTYPE_MTA && q == APTTYPEQUALIFIER_NONE);
    ACHECK(token_apartment() == APTTYPE_MTA);
    ULONG_PTR mta = 0; ACHECK(CoGetContextToken(&mta) == S_OK && mta);
    IComThreadingInfo *ti = NULL;
    ACHECK(CoGetObjectContext(&IID_IComThreadingInfo, (void **)&ti) == S_OK && ti);
    if (ti) ti->lpVtbl->Release(ti);
    HANDLE evs[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, TRUE, NULL) }; DWORD idx = 9;
    ACHECK(CoWaitForMultipleHandles(0, 0, 2, evs, &idx) == S_OK && idx == 1);
    ACHECK(CoWaitForMultipleHandles(COWAIT_WAITALL, 20, 2, evs, &idx) == RPC_S_CALLPENDING);
    ACHECK(CoWaitForMultipleHandles(0, 0, 0, NULL, &idx) == E_INVALIDARG && idx == 0);   /* Win11: no handles first */
    idx = 9;
    ACHECK(CoWaitForMultipleHandles(0, 0, 0, evs, &idx) == RPC_E_NO_SYNC && idx == 0);
    CloseHandle(evs[0]); CloseHandle(evs[1]);
    HANDLE th = CreateThread(NULL, 0, implicit_thread, NULL, 0, NULL);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    th = CreateThread(NULL, 0, sta_thread, &mta, 0, NULL);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    CoUninitialize(); CoUninitialize();
    return apt_fails;
}


/* ---- DECIMAL, CURRENCY and date text (src/oleaut32_num.cpp) ---- */
static int dec_is(const DECIMAL *d, BYTE scale, BYTE sign, ULONG hi, ULONGLONG lo) { return d->scale == scale && d->sign == sign && d->Hi32 == hi && d->Lo64 == lo; }
static int bstr_is(BSTR b, const WCHAR *s) { int ok = b && !wcscmp(b, s); SysFreeString(b); return ok; }
static DATE ymd(WORD y, WORD m, WORD d, WORD h, WORD mi, WORD s) { SYSTEMTIME st = { y, m, 0, d, h, mi, s, 0 }; DATE v = 0; SystemTimeToVariantTime(&st, &v); return v; }
static void test_numeric_text(void)
{
    DECIMAL d; CY cy; BSTR b; DATE dt;
    /* VarDecFromStr */
    /* through VarParseNumFromStr, which drops trailing zeros: scale 2 (VBA's CDec("1.50") is 1.5) */
    CHECK(VarDecFromStr(L"123.4500", 0x409, 0, &d) == S_OK && dec_is(&d, 2, 0, 0, 12345));
    CHECK(VarDecFromStr(L"  -1,234.5 ", 0x409, 0, &d) == S_OK && dec_is(&d, 1, DECIMAL_NEG, 0, 12345));
    CHECK(VarDecFromStr(L"79228162514264337593543950335", 0x409, 0, &d) == S_OK && d.Hi32 == 0xFFFFFFFF && d.Lo64 == ~0ULL && d.scale == 0);
    CHECK(VarDecFromStr(L"0.0000000000000000000000000001", 0x409, 0, &d) == S_OK && dec_is(&d, 28, 0, 0, 1));
    CHECK(VarDecFromStr(L"1.5e3", 0x409, 0, &d) == S_OK && dec_is(&d, 0, 0, 0, 1500));
    CHECK(VarDecFromStr(L"1.234,5", 0x407, 0, &d) == S_OK && dec_is(&d, 1, 0, 0, 12345));      /* de-DE separators */
    CHECK(VarDecFromStr(L"79228162514264337593543950336", 0x409, 0, &d) == DISP_E_OVERFLOW);
    CHECK(VarDecFromStr(L"12abc", 0x409, 0, &d) == DISP_E_TYPEMISMATCH);
    CHECK(VarDecFromStr(L"", 0x409, 0, &d) == DISP_E_TYPEMISMATCH);
    /* VarBstrFromDec: trailing zeros are not printed, the locale's decimal separator */
    CHECK(VarDecFromStr(L"123.4500", 0x409, 0, &d) == S_OK && VarBstrFromDec(&d, 0x409, 0, &b) == S_OK && bstr_is(b, L"123.45"));
    CHECK(VarDecFromStr(L"-0.05", 0x409, 0, &d) == S_OK && VarBstrFromDec(&d, 0x409, 0, &b) == S_OK && bstr_is(b, L"-0.05"));
    CHECK(VarDecFromStr(L"1234.5", 0x409, 0, &d) == S_OK && VarBstrFromDec(&d, 0x407, 0, &b) == S_OK && bstr_is(b, L"1234,5"));
    d.scale = 29;
    CHECK(VarBstrFromDec(&d, 0x409, 0, &b) == E_INVALIDARG);
    /* currency: exact, half to even */
    CHECK(VarCyFromStr(L"1234.5678", 0x409, 0, &cy) == S_OK && cy.int64 == 12345678);
    CHECK(VarCyFromStr(L"1.00005", 0x409, 0, &cy) == S_OK && cy.int64 == 10000);
    CHECK(VarCyFromStr(L"1.00015", 0x409, 0, &cy) == S_OK && cy.int64 == 10002);
    CHECK(VarCyFromStr(L"922337203685477.5807", 0x409, 0, &cy) == S_OK && cy.int64 == 0x7FFFFFFFFFFFFFFFLL);   /* exact at the limit */
    CHECK(VarCyFromStr(L"922337203685477.5808", 0x409, 0, &cy) == DISP_E_OVERFLOW);
    CHECK(VarCyFromStr(L"x", 0x409, 0, &cy) == DISP_E_TYPEMISMATCH);
    cy.int64 = 12345678; CHECK(VarBstrFromCy(cy, 0x409, 0, &b) == S_OK && bstr_is(b, L"1234.5678"));
    cy.int64 = 10000; CHECK(VarBstrFromCy(cy, 0x409, 0, &b) == S_OK && bstr_is(b, L"1"));
    cy.int64 = -5000; CHECK(VarBstrFromCy(cy, 0x409, 0, &b) == S_OK && bstr_is(b, L"-0.5"));
    CHECK(VarDecFromStr(L"12.34565", 0x409, 0, &d) == S_OK && VarCyFromDec(&d, &cy) == S_OK && cy.int64 == 123456);
    CHECK(VarDecFromStr(L"100000000000000000000", 0x409, 0, &d) == S_OK && VarCyFromDec(&d, &cy) == DISP_E_OVERFLOW);
    /* the ordinal-only imports resolve to these (4Classic's MFC imports #114, #113, #232, #94...) */
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    CHECK(GetProcAddress(oa, (LPCSTR)114) == GetProcAddress(oa, "VarBstrFromDate") && GetProcAddress(oa, (LPCSTR)114) != NULL);
    CHECK(GetProcAddress(oa, (LPCSTR)197) == GetProcAddress(oa, "VarDecFromStr") && GetProcAddress(oa, (LPCSTR)228) != NULL);

    /* VarDateFromStr: the locale's date order, month names, AM/PM */
    CHECK(VarDateFromStr(L"1/2/2024", 0x409, 0, &dt) == S_OK && dt == ymd(2024, 1, 2, 0, 0, 0));
    CHECK(VarDateFromStr(L"2024-01-02 13:30:15", 0x409, 0, &dt) == S_OK && fabs(dt - ymd(2024, 1, 2, 13, 30, 15)) < 1e-9);
    CHECK(VarDateFromStr(L"January 5, 2024 3:04:05 PM", 0x409, 0, &dt) == S_OK && fabs(dt - ymd(2024, 1, 5, 15, 4, 5)) < 1e-9);
    CHECK(VarDateFromStr(L"5 Jan 99", 0x409, 0, &dt) == S_OK && dt == ymd(1999, 1, 5, 0, 0, 0));
    CHECK(VarDateFromStr(L"3:04 PM", 0x409, 0, &dt) == S_OK && fabs(dt - (15 * 60 + 4) / 1440.0) < 1e-9);      /* time only: day 0 */
    CHECK(VarDateFromStr(L"2.1.2024", 0x407, 0, &dt) == S_OK && dt == ymd(2024, 1, 2, 0, 0, 0));             /* de-DE: d.m.y */
    CHECK(VarDateFromStr(L"1/2/2024 6:00", 0x409, VAR_DATEVALUEONLY, &dt) == S_OK && dt == ymd(2024, 1, 2, 0, 0, 0));
    CHECK(VarDateFromStr(L"13/13/2024", 0x409, 0, &dt) == DISP_E_TYPEMISMATCH);
    CHECK(VarDateFromStr(L"2/30/2024", 0x409, 0, &dt) == DISP_E_TYPEMISMATCH);
    CHECK(VarDateFromStr(L"hello", 0x409, 0, &dt) == DISP_E_TYPEMISMATCH);
    CHECK(VarDateFromStr(L"25:00", 0x409, 0, &dt) == DISP_E_TYPEMISMATCH);
    /* VarBstrFromDate: short date + long time, the zero part left out */
    CHECK(VarBstrFromDate(ymd(2024, 1, 2, 15, 4, 5), 0x409, 0, &b) == S_OK && bstr_is(b, L"1/2/2024 3:04:05 PM"));
    CHECK(VarBstrFromDate(ymd(2024, 1, 2, 0, 0, 0), 0x409, 0, &b) == S_OK && bstr_is(b, L"1/2/2024"));
    CHECK(VarBstrFromDate(0.5, 0x409, 0, &b) == S_OK && bstr_is(b, L"12:00:00 PM"));
    CHECK(VarBstrFromDate(ymd(2024, 1, 2, 15, 4, 5), 0x407, 0, &b) == S_OK && bstr_is(b, L"02.01.2024 15:04:05"));
    CHECK(VarBstrFromDate(1e9, 0x409, 0, &b) == E_INVALIDARG);
    /* VariantChangeType uses the same paths; bug: a date string never converted to VT_DATE, and a
     * time-only date printed as "12/30/1899 ..." */
    VARIANT s, r; VariantInit(&s); VariantInit(&r);
    s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"1/2/2024");
    CHECK(VariantChangeType(&r, &s, 0, VT_DATE) == S_OK && r.vt == VT_DATE && r.date == ymd(2024, 1, 2, 0, 0, 0));
    CHECK(VariantChangeType(&r, &s, 0, VT_DECIMAL) == DISP_E_TYPEMISMATCH);
    VariantClear(&s);
    s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"0.1");
    CHECK(VariantChangeType(&r, &s, 0, VT_DECIMAL) == S_OK && r.vt == VT_DECIMAL && dec_is(&r.decVal, 1, 0, 0, 1));
    VARIANT t; VariantInit(&t);
    CHECK(VariantChangeType(&t, &r, 0, VT_BSTR) == S_OK && t.vt == VT_BSTR && !wcscmp(t.bstrVal, L"0.1"));
    VariantClear(&t); VariantClear(&s);
    s.vt = VT_DATE; s.date = 0.25;
    CHECK(VariantChangeType(&t, &s, 0, VT_BSTR) == S_OK && !wcscmp(t.bstrVal, L"6:00:00 AM"));
    VariantClear(&t);
    s.vt = VT_R8; s.dblVal = 0.1;
    CHECK(VariantChangeType(&r, &s, 0, VT_DECIMAL) == S_OK && dec_is(&r.decVal, 1, 0, 0, 1));   /* 15 significant digits, not the binary value */
    s.vt = VT_CY; s.cyVal.int64 = 25000;
    CHECK(VariantChangeType(&t, &s, 0, VT_BSTR) == S_OK && !wcscmp(t.bstrVal, L"2.5"));
    VariantClear(&t);

    /* OleTranslateColor */
    COLORREF c = 0;
    CHECK(OleTranslateColor(0x80000000 | COLOR_WINDOW, NULL, &c) == S_OK && c == GetSysColor(COLOR_WINDOW));
    CHECK(OleTranslateColor(0x00123456, NULL, &c) == S_OK && c == 0x00123456);
    CHECK(OleTranslateColor(0x00123456, NULL, NULL) == S_OK);
    CHECK(OleTranslateColor(0x80000100, NULL, &c) == E_INVALIDARG);
    CHECK(OleTranslateColor(0x01000000, NULL, &c) == S_OK && c == 0x01000000);   /* no palette, no check (Windows 11, oleaut32:181) */
    CHECK(OleTranslateColor(0x03000000, NULL, &c) == E_INVALIDARG);
}
/* stdole2.tlb, the OLE Automation type library, registered as Windows has it (bug: no file and no TypeLib key: type libraries
 * importing stdole2 (OLE_COLOR, IFontDisp, ...) could not be resolved, the marshaller had no description for their methods;
 * QueryPathOfRegTypeLib was a stub that always failed) */
static void test_stdole2(void)
{
    static const GUID libid = { 0x00020430, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID nolib = { 0x7a3c1eff, 0x5b2d, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x01 } };
    BSTR p = NULL;
    const WCHAR *want = sizeof(void *) == 8 ? L"C:\\windows\\system32\\stdole2.tlb" : L"C:\\windows\\SysWOW64\\stdole2.tlb";
    CHECK(QueryPathOfRegTypeLib(&libid, 2, 0, 0, &p) == S_OK && p && !_wcsicmp(p, want));
    if (p && !_wcsicmp(p, want)) {   /* the file: an MSFT type library of this platform (SYS_WIN64 3, SYS_WIN32 1) */
        HANDLE f = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        BYTE h[24] = { 0 }; DWORD got = 0;
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, h, sizeof h, &got, NULL) && got == sizeof h);
        CHECK(!memcmp(h, "MSFT", 4) && (h[20] & 0xF) == (sizeof(void *) == 8 ? 3 : 1));
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    SysFreeString(p); p = NULL;
    CHECK(QueryPathOfRegTypeLib(&libid, 2, 0, 0x409, &p) == S_OK && p && !_wcsicmp(p, want));   /* LCID -> language neutral */
    SysFreeString(p); p = NULL;
    CHECK(QueryPathOfRegTypeLib(&libid, 0xFFFF, 0xFFFF, 0, &p) == S_OK && p && !_wcsicmp(p, want));   /* the highest version */
    SysFreeString(p); p = NULL;
    /* no 2.1: Vista+/Win11 26100 requires registered minor >= requested minor (Wine typelib.c:1829 3.40 -> TYPE_E_LIBNOTREGISTERED) */
    p = (BSTR)(ULONG_PTR)1;
    CHECK(QueryPathOfRegTypeLib(&libid, 2, 1, 0, &p) == TYPE_E_LIBNOTREGISTERED && !p);
    p = (BSTR)(ULONG_PTR)1;
    CHECK(QueryPathOfRegTypeLib(&libid, 3, 0, 0, &p) == TYPE_E_LIBNOTREGISTERED && !p);   /* no 3.x */
    CHECK(QueryPathOfRegTypeLib(&nolib, 1, 0, 0, &p) == TYPE_E_LIBNOTREGISTERED && !p);
    /* the shared TypeLib key; its dispinterfaces go through IDispatch in this view */
    WCHAR v[128]; LONG n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"TypeLib\\{00020430-0000-0000-C000-000000000046}\\2.0", v, &n) == 0 && !wcscmp(v, L"OLE Automation"));
    n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"TypeLib\\{00020430-0000-0000-C000-000000000046}\\2.0\\0\\win32", v, &n) == 0 && !_wcsicmp(v, L"C:\\windows\\SysWOW64\\stdole2.tlb"));
    /* FLAGS and HELPDIR are subkeys (bug, review 110 R2: named values of 2.0) */
    n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"TypeLib\\{00020430-0000-0000-C000-000000000046}\\2.0\\FLAGS", v, &n) == 0 && !wcscmp(v, L"0"));
    n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"TypeLib\\{00020430-0000-0000-C000-000000000046}\\2.0\\HELPDIR", v, &n) == 0 && !_wcsicmp(v, L"C:\\windows\\system32"));
    n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"Interface\\{BEF6E003-A874-101A-8BBA-00AA00300CAB}\\ProxyStubClsid32", v, &n) == 0 && !wcscmp(v, L"{00020420-0000-0000-C000-000000000046}"));
    n = sizeof v;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"Interface\\{7BF80981-BF32-101A-8BBB-00AA00300CAB}\\TypeLib", v, &n) == 0 && !wcscmp(v, L"{00020430-0000-0000-C000-000000000046}"));
}

/* Topic 384 review H1: custom guest IErrorInfo lifecycle on CoUninitialize, normal thread exit, and TerminateThread */
typedef struct {
    const IErrorInfoVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
} GuestErrorInfo;
static HRESULT WINAPI gei_qi(IErrorInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IErrorInfo)) {
        InterlockedIncrement(&((GuestErrorInfo *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gei_addref(IErrorInfo *self) { return (ULONG)InterlockedIncrement(&((GuestErrorInfo *)self)->refs); }
static ULONG WINAPI gei_release(IErrorInfo *self)
{
    GuestErrorInfo *g = (GuestErrorInfo *)self;
    InterlockedIncrement(&g->release_calls);
    return (ULONG)InterlockedDecrement(&g->refs);
}
static HRESULT WINAPI gei_get_guid(IErrorInfo *s, GUID *g) { (void)s; if (!g) return E_POINTER; memset(g, 0, sizeof *g); return S_OK; }
static HRESULT WINAPI gei_get_str(IErrorInfo *s, BSTR *b) { (void)s; if (!b) return E_POINTER; *b = NULL; return S_OK; }
static HRESULT WINAPI gei_get_ctx(IErrorInfo *s, DWORD *c) { (void)s; if (!c) return E_POINTER; *c = 0; return S_OK; }
static const IErrorInfoVtbl gei_vtbl = { gei_qi, gei_addref, gei_release, gei_get_guid, gei_get_str, gei_get_str, gei_get_str, gei_get_ctx };

typedef struct { GuestErrorInfo *gei; HANDLE ready; int mode; int fails; } gei_arg;
static DWORD WINAPI gei_thread(void *p)
{
    gei_arg *a = (gei_arg *)p;
    if (a->mode == 0) {
        /* CoUninitialize releases ErrorInfo when com_init hits 0 */
        if (CoInitializeEx(NULL, COINIT_MULTITHREADED) != S_OK) a->fails++;
        if (SetErrorInfo(0, (IErrorInfo *)a->gei) != S_OK) a->fails++;
        if (a->gei->refs != 2) a->fails++;
        CoUninitialize();
        if (a->gei->refs != 1) a->fails++;
        IErrorInfo *got = (IErrorInfo *)0x1;
        if (GetErrorInfo(0, &got) != S_FALSE || got != NULL) a->fails++;
    } else if (a->mode == 1) {
        /* normal thread exit releases ErrorInfo before thread handle signals */
        if (SetErrorInfo(0, (IErrorInfo *)a->gei) != S_OK) a->fails++;
        if (a->gei->refs != 2) a->fails++;
    } else {
        /* TerminateThread (START_KILLED) must NOT invoke guest Release() */
        SetErrorInfo(0, (IErrorInfo *)a->gei);
        SetEvent(a->ready);
        Sleep(60000);
    }
    return 0;
}

/* Topic 384: CreateErrorInfo / ICreateErrorInfo / IErrorInfo / ISupportErrorInfo + per-thread SetErrorInfo / GetErrorInfo */
static DWORD WINAPI errinfo_worker(void *arg)
{
    int *wfail = (int *)arg;
    IErrorInfo *ei = (IErrorInfo *)0x1;
    if (GetErrorInfo(0, &ei) != S_FALSE || ei != NULL) (*wfail)++;
    ICreateErrorInfo *cei = NULL;
    if (CreateErrorInfo(&cei) != S_OK || !cei) { (*wfail)++; return 0; }
    ICreateErrorInfo_SetDescription(cei, L"worker thread error");
    IErrorInfo *wei = NULL;
    if (ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&wei) != S_OK || !wei) (*wfail)++;
    ICreateErrorInfo_Release(cei);
    if (wei) {
        if (SetErrorInfo(0, wei) != S_OK) (*wfail)++;
        IErrorInfo_Release(wei);
        IErrorInfo *got = NULL;
        if (GetErrorInfo(0, &got) != S_OK || !got) (*wfail)++;
        else {
            BSTR desc = NULL;
            if (IErrorInfo_GetDescription(got, &desc) != S_OK || !desc || wcscmp(desc, L"worker thread error")) (*wfail)++;
            SysFreeString(desc);
            IErrorInfo_Release(got);
        }
        /* also leave a second error info in TLS when thread exits to exercise destructor cleanup */
        if (CreateErrorInfo(&cei) == S_OK && cei) {
            ICreateErrorInfo_SetSource(cei, L"exiting thread");
            if (ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&wei) == S_OK && wei) {
                SetErrorInfo(0, wei);
                IErrorInfo_Release(wei);
            }
            ICreateErrorInfo_Release(cei);
        }
    }
    return 0;
}
static void test_error_info(void)
{
    static const GUID TEST_IID = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    CHECK(GetProcAddress(oa, (LPCSTR)202) == GetProcAddress(oa, "CreateErrorInfo") && GetProcAddress(oa, "CreateErrorInfo") != NULL);
    CHECK(CreateErrorInfo(NULL) == E_INVALIDARG);

    IErrorInfo *none = (IErrorInfo *)0x1;
    CHECK(GetErrorInfo(0, &none) == S_FALSE && none == NULL);
    CHECK(GetErrorInfo(1, &none) == E_INVALIDARG);
    CHECK(GetErrorInfo(0, NULL) == E_INVALIDARG);
    CHECK(SetErrorInfo(1, NULL) == E_INVALIDARG);

    ICreateErrorInfo *cei = NULL;
    CHECK(CreateErrorInfo(&cei) == S_OK && cei != NULL);
    if (!cei) return;
    CHECK(ICreateErrorInfo_SetGUID(cei, &TEST_IID) == S_OK);
    CHECK(ICreateErrorInfo_SetSource(cei, L"Titania.Source") == S_OK);
    CHECK(ICreateErrorInfo_SetDescription(cei, L"Something failed") == S_OK);
    CHECK(ICreateErrorInfo_SetHelpFile(cei, L"help.chm") == S_OK);
    CHECK(ICreateErrorInfo_SetHelpContext(cei, 4242) == S_OK);

    IErrorInfo *ei = NULL;
    ISupportErrorInfo *sei = NULL;
    IUnknown *u1 = NULL, *u2 = NULL, *u3 = NULL;
    CHECK(ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei) == S_OK && ei != NULL);
    CHECK(ICreateErrorInfo_QueryInterface(cei, &IID_ISupportErrorInfo, (void **)&sei) == S_OK && sei != NULL);
    CHECK(ICreateErrorInfo_QueryInterface(cei, &IID_IUnknown, (void **)&u1) == S_OK);
    CHECK(IErrorInfo_QueryInterface(ei, &IID_IUnknown, (void **)&u2) == S_OK);
    CHECK(ISupportErrorInfo_QueryInterface(sei, &IID_IUnknown, (void **)&u3) == S_OK);
    CHECK(u1 == u2 && u2 == u3);   /* COM identity across tear-offs */
    if (u1) IUnknown_Release(u1);
    if (u2) IUnknown_Release(u2);
    if (u3) IUnknown_Release(u3);

    CHECK(ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, &IID_IErrorInfo) == S_OK);
    CHECK(ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, &TEST_IID) == S_FALSE);
    CHECK(ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, NULL) == E_INVALIDARG);
    ISupportErrorInfo_Release(sei);

    /* SetErrorInfo on main thread, release local refs so TLS slot holds sole ref, verify worker isolation */
    CHECK(SetErrorInfo(0, ei) == S_OK);
    ICreateErrorInfo_Release(cei);
    IErrorInfo_Release(ei);

    int wfail = 0;
    HANDLE th = CreateThread(NULL, 0, errinfo_worker, &wfail, 0, NULL);
    CHECK(th != NULL);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(wfail == 0);

    /* GetErrorInfo transfers ownership and clears main thread's slot */
    IErrorInfo *got = NULL, *got2 = (IErrorInfo *)0x1;
    CHECK(GetErrorInfo(0, &got) == S_OK && got != NULL);
    CHECK(GetErrorInfo(0, &got2) == S_FALSE && got2 == NULL);
    if (got) {
        GUID g = { 0 }; DWORD ctx = 0;
        BSTR src = NULL, desc = NULL, desc2 = NULL, hf = NULL;
        CHECK(IErrorInfo_GetGUID(got, &g) == S_OK && !memcmp(&g, &TEST_IID, sizeof g));
        CHECK(IErrorInfo_GetSource(got, &src) == S_OK && src && !wcscmp(src, L"Titania.Source"));
        CHECK(IErrorInfo_GetDescription(got, &desc) == S_OK && desc && !wcscmp(desc, L"Something failed"));
        CHECK(IErrorInfo_GetDescription(got, &desc2) == S_OK && desc2 && desc2 != desc && !wcscmp(desc2, L"Something failed"));
        CHECK(IErrorInfo_GetHelpFile(got, &hf) == S_OK && hf && !wcscmp(hf, L"help.chm"));
        CHECK(IErrorInfo_GetHelpContext(got, &ctx) == S_OK && ctx == 4242);
        CHECK(IErrorInfo_GetGUID(got, NULL) == E_POINTER);
        CHECK(IErrorInfo_GetDescription(got, NULL) == E_POINTER);
        SysFreeString(src); SysFreeString(desc); SysFreeString(desc2); SysFreeString(hf);
        /* clear a BSTR field to NULL and verify NULL is returned */
        ICreateErrorInfo *cei2 = NULL;
        CHECK(IErrorInfo_QueryInterface(got, &IID_ICreateErrorInfo, (void **)&cei2) == S_OK && cei2);
        if (cei2) {
            BSTR cleared = (BSTR)0x1;
            CHECK(ICreateErrorInfo_SetDescription(cei2, NULL) == S_OK);
            CHECK(IErrorInfo_GetDescription(got, &cleared) == S_OK && cleared == NULL);
            ICreateErrorInfo_Release(cei2);
        }
        IErrorInfo_Release(got);
    }

    /* H1 regressions: CoUninitialize, normal thread exit, and TerminateThread with guest IErrorInfo */
    {
        GuestErrorInfo g1 = { &gei_vtbl, 1, 0 };
        gei_arg a1 = { &g1, NULL, 0, 0 };
        HANDLE t1 = CreateThread(NULL, 0, gei_thread, &a1, 0, NULL);
        CHECK(t1 && WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0);
        if (t1) CloseHandle(t1);
        CHECK(a1.fails == 0 && g1.refs == 1 && g1.release_calls == 1);

        GuestErrorInfo g2 = { &gei_vtbl, 1, 0 };
        gei_arg a2 = { &g2, NULL, 1, 0 };
        HANDLE t2 = CreateThread(NULL, 0, gei_thread, &a2, 0, NULL);
        CHECK(t2 && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
        if (t2) CloseHandle(t2);
        CHECK(a2.fails == 0 && g2.refs == 1 && g2.release_calls == 1);

        GuestErrorInfo g3 = { &gei_vtbl, 1, 0 };
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        gei_arg a3 = { &g3, ready, 2, 0 };
        HANDLE t3 = CreateThread(NULL, 0, gei_thread, &a3, 0, NULL);
        CHECK(t3 && ready && WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
        if (t3) {
            CHECK(TerminateThread(t3, 0));
            CHECK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0);
            CloseHandle(t3);
        }
        if (ready) CloseHandle(ready);
        CHECK(g3.release_calls == 0); /* killed thread must never run guest Release() */
    }
}

/* wave 826: conversions, VarFormat, the shared HFONT cache and picture saving as on Windows */
static void test_wave826(void)
{
    VARIANT s, d; HRESULT hr;
    VariantInit(&s); VariantInit(&d);
    /* same-size signed/unsigned integers convert bit for bit; any number converts to Null, a string does not */
    s.vt = VT_I1; s.cVal = -1;
    CHECK(VariantChangeType(&d, &s, 0, VT_UI1) == S_OK && d.vt == VT_UI1 && d.bVal == 255);
    s.vt = VT_UI4; s.ulVal = 0xFFFFFFFF;
    CHECK(VariantChangeType(&d, &s, 0, VT_I4) == S_OK && d.vt == VT_I4 && d.lVal == -1);
    s.vt = VT_I2; s.iVal = 300;
    CHECK(VariantChangeType(&d, &s, 0, VT_UI1) == DISP_E_OVERFLOW);   /* other pairs still range-check */
    s.vt = VT_R8; s.dblVal = 2.5;
    CHECK(VariantChangeType(&d, &s, 0, VT_NULL) == S_OK && d.vt == VT_NULL);
    s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"5");
    VariantInit(&d);
    CHECK(VariantChangeType(&d, &s, 0, VT_NULL) == S_OK && d.vt == VT_NULL);
    VariantClear(&s);
    /* no string is a type mismatch, no output pointer an invalid argument */
    signed char c = 7; DATE dt = 1;
    CHECK(VarI1FromStr(NULL, 0x409, 0, &c) == DISP_E_TYPEMISMATCH && c == 7);
    CHECK(VarDateFromStr(NULL, 0x409, 0, &dt) == DISP_E_TYPEMISMATCH);
    CHECK(VarDateFromStr(L"1/2/2003", 0x409, 0, NULL) == E_INVALIDARG);

    /* VarFormat: digit placeholders, grouping, scientific, string placeholders, argument checks */
    BSTR out = NULL;
    s.vt = VT_R8; s.dblVal = 1234.5;
    hr = VarFormat(&s, (LPOLESTR)L"#,##0.00", 0, 0, 0, &out);
    CHECK(hr == S_OK && out && !wcscmp(out, L"1,234.50")); SysFreeString(out); out = NULL;
    hr = VarFormat(&s, (LPOLESTR)L"0.00E+00", 0, 0, 0, &out);
    CHECK(hr == S_OK && out && !wcscmp(out, L"1.23E+03")); SysFreeString(out); out = NULL;
    CHECK(VarFormat(&s, (LPOLESTR)L"0", 8, 0, 0, &out) == E_INVALIDARG && !out);
    CHECK(VarFormat(&s, (LPOLESTR)L"0", 0, 4, 0, &out) == E_INVALIDARG && !out);
    s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"ab");
    hr = VarFormat(&s, (LPOLESTR)L"@@@@", 0, 0, 0, &out);
    CHECK(hr == S_OK && out && !wcscmp(out, L"  ab")); SysFreeString(out); out = NULL;
    VariantClear(&s);

    /* IFont: equal fonts share one HFONT from the process cache */
    FONTDESC fd = { sizeof fd, (LPOLESTR)L"Arial", { 120000, 0 }, FW_NORMAL, ANSI_CHARSET, FALSE, FALSE, FALSE };
    IFont *f1 = NULL, *f2 = NULL;
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&f1) == S_OK && f1);
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&f2) == S_OK && f2);
    if (f1 && f2) {
        HFONT h1 = NULL, h2 = NULL;
        CHECK(IFont_get_hFont(f1, &h1) == S_OK && IFont_get_hFont(f2, &h2) == S_OK && h1 && h1 == h2);
        CHECK(IFont_AddRefHfont(f1, h1) == S_OK && IFont_ReleaseHfont(f1, h1) == S_OK);
        CHECK(IFont_ReleaseHfont(f1, (HFONT)(ULONG_PTR)0x1234) == S_FALSE);   /* not in the cache */
        CHECK(IFont_AddRefHfont(f1, NULL) == E_INVALIDARG);
        CHECK(IFont_put_Name(f1, NULL) == CTL_E_INVALIDPROPERTYVALUE);
        /* through IDispatch, the value property (the name) is the font's value for VariantChangeType */
        IDispatch *disp = NULL;
        if (IFont_QueryInterface(f1, &IID_IDispatch, (void **)&disp) == S_OK && disp) {
            s.vt = VT_DISPATCH; s.pdispVal = disp;
            VariantInit(&d);
            CHECK(VariantChangeType(&d, &s, 0, VT_BSTR) == S_OK && d.vt == VT_BSTR && !wcscmp(d.bstrVal, L"Arial"));
            VariantClear(&d);
            IDispatch_Release(disp);
        }
    }
    if (f1) IFont_Release(f1);
    if (f2) IFont_Release(f2);
    fd.lpstrName = NULL; f1 = (IFont *)1;
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&f1) == CTL_E_INVALIDPROPERTYVALUE && !f1);

    /* IPicture::SaveAsFile: a bitmap is only saved as a memory copy (a .bmp file) */
    PICTDESC pd = { sizeof pd, PICTYPE_BITMAP };
    HDC dc = GetDC(NULL);
    pd.bmp.hbitmap = CreateCompatibleBitmap(dc, 4, 4);
    ReleaseDC(NULL, dc);
    IPicture *pic = NULL;
    CHECK(OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic) == S_OK && pic);
    if (pic) {
        IStream *st = NULL; LONG cb = -1;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
        if (st) {
            CHECK(IPicture_SaveAsFile(pic, st, FALSE, &cb) == E_FAIL);
            CHECK(IPicture_SaveAsFile(pic, st, TRUE, &cb) == S_OK && cb > 54);
            HGLOBAL g = NULL; GetHGlobalFromStream(st, &g);
            const char *b = g ? (const char *)GlobalLock(g) : NULL;
            CHECK(b && b[0] == 'B' && b[1] == 'M');
            if (b) GlobalUnlock(g);
            IStream_Release(st);
        }
        HPALETTE pal = (HPALETTE)1;
        CHECK(IPicture_get_hPal(pic, (OLE_HANDLE *)&pal) == S_OK);
        IPicture_Release(pic);
    }
    void *pv = (void *)1;
    CHECK(OleLoadPicturePath(NULL, NULL, 0, 0, &IID_IPicture, &pv) == E_INVALIDARG);
}

int main(void)
{
    /* import by ordinal (7-Zip, Python extensions): bug: every oleaut32 ordinal resolved through
     * the user32 group to whichever table exported that "#N" (#4 became xapofx's CreateFX) */
    {
        HMODULE oa = GetModuleHandleA("oleaut32.dll");
        CHECK(oa != NULL);
        static const struct { WORD ord; const char *name; } ords[] = {
            { 2, "SysAllocString" }, { 4, "SysAllocStringLen" }, { 6, "SysFreeString" }, { 7, "SysStringLen" },
            { 8, "VariantInit" }, { 9, "VariantClear" }, { 10, "VariantCopy" }, { 150, "SysAllocStringByteLen" } };
        for (size_t i = 0; i < sizeof ords / sizeof ords[0]; i++) {
            FARPROC a = GetProcAddress(oa, (LPCSTR)(ULONG_PTR)ords[i].ord), n = GetProcAddress(oa, ords[i].name);
            if (!a || a != n) printf("ordinal %u: %p, %s: %p\n", ords[i].ord, (void *)a, ords[i].name, (void *)n);
            CHECK(a && a == n);
        }
        SetLastError(0xdeadbeef);
        CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)1) && GetLastError() == ERROR_INVALID_ORDINAL);   /* oleaut32 has no #1 */
        /* the per-module export arrays give the same answers the second time, misses included */
        for (int rep = 0; rep < 3; rep++) {
            for (size_t i = 0; i < sizeof ords / sizeof ords[0]; i++)
                CHECK(GetProcAddress(oa, (LPCSTR)(ULONG_PTR)ords[i].ord) == GetProcAddress(oa, ords[i].name));
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)1) && GetLastError() == ERROR_INVALID_ORDINAL);
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, "NoSuchFunctionAnywhere") && GetLastError() == ERROR_PROC_NOT_FOUND);
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)60000) && GetLastError() == ERROR_INVALID_ORDINAL);   /* beyond the array (Windows 10.0.26100) */
        }
        /* kernel32 keeps refusing kernelbase-only names, also from the cache */
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        for (int rep = 0; rep < 2; rep++) {
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(k32, "WaitOnAddress") && GetLastError() == ERROR_PROC_NOT_FOUND);
            CHECK(GetProcAddress(k32, "Sleep") != NULL);
        }
        /* switching between modules (the cached module is per thread) */
        CHECK(GetProcAddress(k32, "Sleep") != GetProcAddress(oa, "SysAllocString") && GetProcAddress(oa, "SysAllocString") == GetProcAddress(oa, (LPCSTR)2));
    }
    /* BSTR: length prefix, embedded NULs, byte strings */
    BSTR b = SysAllocString(L"hello");
    CHECK(b && SysStringLen(b) == 5 && SysStringByteLen(b) == 10 && !wcscmp(b, L"hello") && ((DWORD *)b)[-1] == 10);
    BSTR z = SysAllocStringLen(L"a\0b", 3);
    CHECK(SysStringLen(z) == 3 && z[1] == 0 && z[2] == L'b' && z[3] == 0);
    BSTR raw = SysAllocStringByteLen("abc", 3);
    CHECK(SysStringByteLen(raw) == 3 && !strcmp((char *)raw, "abc"));
    CHECK(SysReAllocString(&b, L"bye") && SysStringLen(b) == 3 && !wcscmp(b, L"bye"));
    CHECK(SysStringLen(NULL) == 0);
    SysFreeString(b); SysFreeString(z); SysFreeString(raw); SysFreeString(NULL);

    /* VARIANT conversions */
    VARIANT v;
    CHECK(change(&v, VT_R8, 0, 2.5, NULL, VT_I4) == S_OK && v.lVal == 2);          /* banker's rounding */
    CHECK(change(&v, VT_R8, 0, 3.5, NULL, VT_I4) == S_OK && v.lVal == 4);
    CHECK(change(&v, VT_I4, 300, 0, NULL, VT_UI1) == DISP_E_OVERFLOW);
    CHECK(change(&v, VT_BSTR, 0, 0, L" 42 ", VT_I4) == S_OK && v.lVal == 42);
    CHECK(change(&v, VT_BSTR, 0, 0, L"1.5", VT_R8) == S_OK && v.dblVal == 1.5);
    CHECK(change(&v, VT_BSTR, 0, 0, L"abc", VT_I4) == DISP_E_TYPEMISMATCH);
    CHECK(change(&v, VT_I4, -7, 0, NULL, VT_BSTR) == S_OK && !wcscmp(v.bstrVal, L"-7")); VariantClear(&v);
    CHECK(change(&v, VT_R8, 0, 0.25, NULL, VT_BSTR) == S_OK && !wcscmp(v.bstrVal, L"0.25")); VariantClear(&v);
    CHECK(change(&v, VT_BOOL, 1, 0, NULL, VT_BSTR) == S_OK && !wcscmp(v.bstrVal, L"-1")); VariantClear(&v);
    CHECK(change(&v, VT_BSTR, 0, 0, L"True", VT_BOOL) == S_OK && v.boolVal == VARIANT_TRUE);
    CHECK(change(&v, VT_I4, 0, 0, NULL, VT_BOOL) == S_OK && v.boolVal == VARIANT_FALSE);
    VARIANT n; VariantInit(&n); n.vt = VT_NULL; VariantInit(&v);
    CHECK(VariantChangeType(&v, &n, 0, VT_I4) == DISP_E_TYPEMISMATCH);
    VARIANT bv; VariantInit(&bv); bv.vt = VT_BOOL; bv.boolVal = VARIANT_FALSE; VariantInit(&v);
    CHECK(VariantChangeType(&v, &bv, VARIANT_ALPHABOOL, VT_BSTR) == S_OK && !wcscmp(v.bstrVal, L"False")); VariantClear(&v);
    /* VariantCopy deep-copies strings */
    VARIANT s1, s2; VariantInit(&s1); VariantInit(&s2);
    s1.vt = VT_BSTR; s1.bstrVal = SysAllocString(L"copy me");
    CHECK(VariantCopy(&s2, &s1) == S_OK && s2.bstrVal != s1.bstrVal && !wcscmp(s2.bstrVal, L"copy me"));
    CHECK(VariantClear(&s1) == S_OK && s1.vt == VT_EMPTY && VariantClear(&s2) == S_OK);

    /* SAFEARRAY: 2-D, bounds in natural order, leftmost index varies fastest */
    SAFEARRAYBOUND bounds[2] = { { 3, 1 }, { 2, 10 } };   /* a(1..3, 10..11) */
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 2, bounds);
    CHECK(sa && SafeArrayGetDim(sa) == 2 && SafeArrayGetElemsize(sa) == 4);
    LONG lb, ub; VARTYPE vt;
    CHECK(SafeArrayGetLBound(sa, 1, &lb) == S_OK && lb == 1 && SafeArrayGetUBound(sa, 1, &ub) == S_OK && ub == 3);
    CHECK(SafeArrayGetLBound(sa, 2, &lb) == S_OK && lb == 10 && SafeArrayGetUBound(sa, 2, &ub) == S_OK && ub == 11);
    CHECK(SafeArrayGetUBound(sa, 3, &ub) == DISP_E_BADINDEX);
    CHECK(SafeArrayGetVartype(sa, &vt) == S_OK && vt == VT_I4);
    for (LONG i = 1; i <= 3; i++) for (LONG j = 10; j <= 11; j++) { LONG idx[2] = { i, j }, val = i * 100 + j; SafeArrayPutElement(sa, idx, &val); }
    LONG *data;
    CHECK(SafeArrayAccessData(sa, (void **)&data) == S_OK && data[0] == 110 && data[1] == 210 && data[3] == 111);
    CHECK(SafeArrayDestroy(sa) == DISP_E_ARRAYISLOCKED);
    SafeArrayUnaccessData(sa);
    LONG bad[2] = { 4, 10 }, out;
    CHECK(SafeArrayGetElement(sa, bad, &out) == DISP_E_BADINDEX);
    CHECK(SafeArrayDestroy(sa) == S_OK);
    /* BSTR vector: elements are copied in and out, Redim keeps the prefix */
    SAFEARRAY *sv = SafeArrayCreateVector(VT_BSTR, 0, 2);
    LONG i0 = 0, i1 = 1; BSTR in0 = SysAllocString(L"zero"), got = NULL;
    CHECK(SafeArrayPutElement(sv, &i0, in0) == S_OK && SafeArrayGetElement(sv, &i0, &got) == S_OK && got != in0 && !wcscmp(got, L"zero"));
    SysFreeString(got); SysFreeString(in0);
    SAFEARRAYBOUND nb = { 5, 0 };
    CHECK(SafeArrayRedim(sv, &nb) == S_OK && SafeArrayGetUBound(sv, 1, &ub) == S_OK && ub == 4);
    CHECK(SafeArrayGetElement(sv, &i0, &got) == S_OK && !wcscmp(got, L"zero")); SysFreeString(got);
    CHECK(SafeArrayGetElement(sv, &i1, &got) == S_OK && got != NULL && SysStringLen(got) == 0);
    SysFreeString(got);
    SAFEARRAY *copy = NULL;
    CHECK(SafeArrayCopy(sv, &copy) == S_OK && copy && SafeArrayGetElement(copy, &i0, &got) == S_OK && !wcscmp(got, L"zero")); SysFreeString(got);
    SafeArrayDestroy(copy); SafeArrayDestroy(sv);
    /* Redim of an empty array (bug: the size of the other dimensions came from the total count, 0 for an empty
     * array, so the data stayed 1 byte and ATL's CComSafeArray::Resize + copy overran the heap: EdgeUpdate's heap
     * corruption) */
    SAFEARRAYBOUND zb = { 0, 0 }, grow = { 100, 0 };
    SAFEARRAY *se = SafeArrayCreate(VT_UI1, 1, &zb);
    BYTE *bp = NULL;
    CHECK(se && SafeArrayRedim(se, &grow) == S_OK && SafeArrayGetUBound(se, 1, &ub) == S_OK && ub == 99);
    CHECK(se && SafeArrayAccessData(se, (void **)&bp) == S_OK && bp && HeapSize(GetProcessHeap(), 0, bp) >= 100);
    if (bp) { memset(bp, 0x5a, 100); SafeArrayUnaccessData(se); }
    CHECK(se && SafeArrayRedim(se, &zb) == S_OK && SafeArrayRedim(se, &grow) == S_OK);   /* back to empty and up again */
    bp = NULL;
    CHECK(se && SafeArrayAccessData(se, (void **)&bp) == S_OK && bp && HeapSize(GetProcessHeap(), 0, bp) >= 100);
    if (bp) SafeArrayUnaccessData(se);
    SafeArrayDestroy(se);
    SAFEARRAYBOUND zb2[2] = { { 3, 0 }, { 0, 0 } };   /* 2-D: the leftmost dimension (3) stays, the rightmost (empty) grows */
    se = SafeArrayCreate(VT_I4, 2, zb2);
    SAFEARRAYBOUND g2 = { 4, 0 };
    LONG *lp = NULL;
    CHECK(se && SafeArrayRedim(se, &g2) == S_OK && SafeArrayAccessData(se, (void **)&lp) == S_OK && lp &&
          HeapSize(GetProcessHeap(), 0, lp) >= 4 * 3 * sizeof(LONG));
    if (lp) SafeArrayUnaccessData(se);
    SafeArrayDestroy(se);
    /* review 79 F3: the data size is computed in 64 bits with overflow checks; too large fails with
     * E_OUTOFMEMORY and leaves the array as it was (bug: in a 32-bit process 0x20000001 cells of 8 bytes made
     * an 8-byte block with a bound of 536 million cells) */
    se = SafeArrayCreateVector(VT_R8, 0, 1);
    SAFEARRAYBOUND huge = { 0x20000001, 0 };
    double *dp = NULL;
    CHECK(se && SafeArrayRedim(se, &huge) == E_OUTOFMEMORY && SafeArrayGetUBound(se, 1, &ub) == S_OK && ub == 0);
    CHECK(se && SafeArrayAccessData(se, (void **)&dp) == S_OK && dp && HeapSize(GetProcessHeap(), 0, dp) >= sizeof(double));
    if (dp) { dp[0] = 1.5; SafeArrayUnaccessData(se); }
    SAFEARRAYBOUND big4 = { 0x20000000, 0 };   /* exactly 4 GiB: over Windows' limit on both architectures */
    CHECK(se && SafeArrayRedim(se, &big4) == E_OUTOFMEMORY);
    SAFEARRAYBOUND two = { 2, 0 };
    CHECK(se && SafeArrayRedim(se, &two) == S_OK && SafeArrayGetUBound(se, 1, &ub) == S_OK && ub == 1);
    double dv = 0; LONG ix0 = 0;
    CHECK(se && SafeArrayGetElement(se, &ix0, &dv) == S_OK && dv == 1.5);
    SafeArrayDestroy(se);
    /* 2-D: the 64-bit product of the dimensions wraps (2^32 * 2^32 cells); Redim of the rightmost one too */
    SAFEARRAYBOUND wrap[2] = { { 0x80000000u, 0 }, { 0x80000000u, 0 } };
    CHECK(SafeArrayCreate(VT_UI1, 2, wrap) == NULL);
    SAFEARRAYBOUND tall[2] = { { 0x10000, 0 }, { 0x10000, 0 } };   /* 2^32 cells of 4 bytes */
    CHECK(SafeArrayCreate(VT_I4, 2, tall) == NULL);
    SAFEARRAYBOUND small2[2] = { { 0x10000, 0 }, { 1, 0 } };
    se = SafeArrayCreate(VT_I4, 2, small2);
    SAFEARRAYBOUND wide = { 0x10000, 0 };
    CHECK(se && SafeArrayRedim(se, &wide) == E_OUTOFMEMORY && SafeArrayGetUBound(se, 2, &ub) == S_OK && ub == 0);
    SafeArrayDestroy(se);
    /* SafeArrayAllocData on a descriptor whose size does not fit: E_OUTOFMEMORY, no data */
    SAFEARRAY *sd = NULL;
    CHECK(SafeArrayAllocDescriptorEx(VT_I4, 1, &sd) == S_OK && sd);
    if (sd) {
        sd->cbElements = sizeof(LONG);
        sd->rgsabound[0].cElements = 0x40000000; sd->rgsabound[0].lLbound = 0;
        CHECK(SafeArrayAllocData(sd) == E_OUTOFMEMORY && sd->pvData == NULL);
        sd->rgsabound[0].cElements = 4;
        CHECK(SafeArrayAllocData(sd) == S_OK && sd->pvData);
        SafeArrayDestroy(sd);
    }
    CHECK(SafeArrayAllocData(NULL) == E_INVALIDARG);
    /* an index far from the lower bound (idx - lLbound overflows a LONG) is out of range, not wrapped */
    se = SafeArrayCreateVector(VT_I4, -2, 4);
    LONG farix = 0x7fffffff; LONG lv;
    CHECK(se && SafeArrayGetElement(se, &farix, &lv) == DISP_E_BADINDEX);
    SafeArrayDestroy(se);

    /* OLE dates: 1899-12-30 is 0, negative dates count the fraction forward */
    SYSTEMTIME st = { 2000, 1, 0, 1, 12, 0, 0, 0 }; DATE d;
    CHECK(SystemTimeToVariantTime(&st, &d) && d == 36526.5);
    /* two-digit years: 0..49 are 2000..2049, 50..99 are 1950..1999 (Windows 1903+) */
    CHECK(ymd(30, 1, 1, 0, 0, 0) == ymd(2030, 1, 1, 0, 0, 0) && ymd(49, 1, 1, 0, 0, 0) == ymd(2049, 1, 1, 0, 0, 0));
    CHECK(ymd(50, 1, 1, 0, 0, 0) == ymd(1950, 1, 1, 0, 0, 0));
    {
        UDATE ud = { { 49, 1, 0, 1 }, 0 }; DATE ud_d = 0;
        CHECK(VarDateFromUdate(&ud, 0, &ud_d) == S_OK && ud_d == ymd(2049, 1, 1, 0, 0, 0));
        ud.st.wYear = 30;
        CHECK(VarDateFromUdate(&ud, 0, &ud_d) == S_OK && ud_d == ymd(2030, 1, 1, 0, 0, 0));
    }
    CHECK(VariantTimeToSystemTime(-1.25, &st) && st.wYear == 1899 && st.wMonth == 12 && st.wDay == 29 && st.wHour == 6);
    CHECK(VariantTimeToSystemTime(0.0, &st) && st.wYear == 1899 && st.wMonth == 12 && st.wDay == 30 && st.wDayOfWeek == 6);

    fails += apartment_tests();
    test_numeric_text();
    test_stdole2();
    test_error_info();
    test_wave826();

    /* regression (#23): VariantCopyInd NULL byref and cyclic VT_VARIANT|VT_BYREF must fail cleanly */
    {
        VARIANT dst, vn, cyc1, cyc2;
        VariantInit(&dst);
        VariantInit(&vn); vn.vt = VT_I4 | VT_BYREF; vn.byref = NULL;
        CHECK(VariantCopyInd(&dst, &vn) == E_INVALIDARG);
        vn.vt = VT_VARIANT | VT_BYREF; vn.pvarVal = NULL;
        CHECK(VariantCopyInd(&dst, &vn) == E_INVALIDARG);
        vn.vt = VT_BSTR | VT_BYREF; vn.pbstrVal = NULL;
        CHECK(VariantCopyInd(&dst, &vn) == E_INVALIDARG);
        vn.vt = VT_ARRAY | VT_I4 | VT_BYREF; vn.pparray = NULL;
        CHECK(VariantCopyInd(&dst, &vn) == E_INVALIDARG);
        VariantInit(&cyc1); cyc1.vt = VT_VARIANT | VT_BYREF; cyc1.pvarVal = &cyc1;
        CHECK(VariantCopyInd(&dst, &cyc1) == E_INVALIDARG);
        CHECK(VariantCopyInd(NULL, &cyc1) == E_INVALIDARG);
        VariantInit(&cyc2);
        cyc1.vt = VT_VARIANT | VT_BYREF; cyc1.pvarVal = &cyc2;
        cyc2.vt = VT_VARIANT | VT_BYREF; cyc2.pvarVal = &cyc1;
        CHECK(VariantCopyInd(&dst, &cyc1) == E_INVALIDARG);
    }
    /* regression (#23): SafeArrayUnlock atomic CAS must not underflow cLocks under concurrent unlocks */
    {
        SAFEARRAY *csa = SafeArrayCreateVector(VT_I4, 0, 4);
        CHECK(csa != NULL);
        if (csa) {
            HANDLE th[4] = { 0 };
            /* drive concurrent lock + double-unlock storms from 4 threads */
            CHECK(SafeArrayUnlock(csa) == E_UNEXPECTED && csa->cLocks == 0);
            extern DWORD WINAPI sa_unlock_race_worker(void *arg);
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, sa_unlock_race_worker, csa, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
            CHECK(csa->cLocks == 0);
            CHECK(SafeArrayUnlock(csa) == E_UNEXPECTED && csa->cLocks == 0);
            CHECK(SafeArrayDestroy(csa) == S_OK);
        }
    }

    if (!fails) printf("OLEAUT32 OK\n");
    return fails;
}

DWORD WINAPI sa_unlock_race_worker(void *arg)
{
    SAFEARRAY *sa = (SAFEARRAY *)arg;
    for (int i = 0; i < 2000; i++) {
        SafeArrayLock(sa);
        SafeArrayUnlock(sa);
        SafeArrayUnlock(sa);   /* deliberate extra unlock racing against 0/1 */
    }
    return 0;
}
