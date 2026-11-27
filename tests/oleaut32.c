/* oleaut32: BSTR, VARIANT conversions, SAFEARRAY layout, OLE dates. Written against the SDK
 * headers and import library, so ordinal-only imports (SysAllocString is #2) are exercised too. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <oleauto.h>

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

int main(void)
{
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

    if (!fails) printf("OLEAUT32 OK\n");
    return fails;
}
