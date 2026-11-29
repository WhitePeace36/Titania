/* oleaut32: BSTR, VARIANT conversions, SAFEARRAY layout, OLE dates. Written against the SDK
 * headers and import library, so ordinal-only imports (SysAllocString is #2) are exercised too. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <oleauto.h>
#include <objidl.h>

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
    ACHECK(CoWaitForMultipleHandles(0, 0, 0, NULL, &idx) == RPC_E_NO_SYNC);
    CloseHandle(evs[0]); CloseHandle(evs[1]);
    HANDLE th = CreateThread(NULL, 0, implicit_thread, NULL, 0, NULL);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    th = CreateThread(NULL, 0, sta_thread, &mta, 0, NULL);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    CoUninitialize(); CoUninitialize();
    return apt_fails;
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
        CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)1) && GetLastError() == ERROR_PROC_NOT_FOUND);   /* oleaut32 has no #1 */
        /* the per-module export arrays give the same answers the second time, misses included */
        for (int rep = 0; rep < 3; rep++) {
            for (size_t i = 0; i < sizeof ords / sizeof ords[0]; i++)
                CHECK(GetProcAddress(oa, (LPCSTR)(ULONG_PTR)ords[i].ord) == GetProcAddress(oa, ords[i].name));
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)1) && GetLastError() == ERROR_PROC_NOT_FOUND);
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, "NoSuchFunctionAnywhere") && GetLastError() == ERROR_PROC_NOT_FOUND);
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(oa, (LPCSTR)(ULONG_PTR)60000) && GetLastError() == ERROR_PROC_NOT_FOUND);   /* beyond the array */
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
    CHECK(SafeArrayGetElement(sv, &i1, &got) == S_OK && got == NULL);
    SAFEARRAY *copy = NULL;
    CHECK(SafeArrayCopy(sv, &copy) == S_OK && copy && SafeArrayGetElement(copy, &i0, &got) == S_OK && !wcscmp(got, L"zero")); SysFreeString(got);
    SafeArrayDestroy(copy); SafeArrayDestroy(sv);

    /* OLE dates: 1899-12-30 is 0, negative dates count the fraction forward */
    SYSTEMTIME st = { 2000, 1, 0, 1, 12, 0, 0, 0 }; DATE d;
    CHECK(SystemTimeToVariantTime(&st, &d) && d == 36526.5);
    CHECK(VariantTimeToSystemTime(-1.25, &st) && st.wYear == 1899 && st.wMonth == 12 && st.wDay == 29 && st.wHour == 6);
    CHECK(VariantTimeToSystemTime(0.0, &st) && st.wYear == 1899 && st.wMonth == 12 && st.wDay == 30 && st.wDayOfWeek == 6);

    fails += apartment_tests();
    if (!fails) printf("OLEAUT32 OK\n");
    return fails;
}
