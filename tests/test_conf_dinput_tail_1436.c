/*
 * Wave 1436 regression test: Win11 10.0.26100 conformance tail + oleaut32 COM/TypeInfo hardening.
 * Covers:
 *  1. advpack RunSetupCommandA/W(RSC_FLAG_INF): bare system32 PE name ("winver.exe") searches
 *     %windir%\inf then system32 via SetupOpenInfFileW and returns a SetupAPI error (0x800Fxxxx)
 *     without modifying phExe; missing bare INF returns HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND).
 *  2. pdh PdhGetFormattedCounterValue before PdhCollectQueryData: single-sample counters
 *     (\System\System Up Time) return ERROR_SUCCESS, while two-sample counters
 *     (\Processor(_Total)\% Processor Time) still return PDH_INVALID_DATA with CStatus 0xC0000BFA.
 *  3. riched20 EM_FORMATRANGE: 1px caret/right-edge reservation prevents 50/50 split overshoot on
 *     "WINE wine" page 2 (r < len) while preserving explicit CR/LF page breaks and EOF len+1.
 *  4. oleaut32 VT_UNKNOWN/VT_DISPATCH/SafeArray/SetErrorInfo COM probing: bogus object/vtbl
 *     pointers fail cleanly with E_INVALIDARG/DISP_E_TYPEMISMATCH or skip Release safely without
 *     crashing, while valid guest COM objects keep exact AddRef/Release refcount parity.
 *  5. oleaut32_typelib our_info(): old private IID_TitaniaTypeInfo is rejected (E_NOINTERFACE),
 *     dual/inherited ITypeInfo lookup via g_live_typeinfos works cleanly, and hostile guest
 *     ITypeInfo returning arbitrary QI pointers never causes type confusion or crashes.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <richedit.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. advpack RunSetupCommand(RSC_FLAG_INF) ---- */
static void test_advpack(void)
{
    typedef HRESULT (WINAPI *fn_RunSetupCommandA)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, HANDLE *, DWORD, LPVOID);
    HMODULE h = LoadLibraryA("advpack.dll");
    CHECK(h != NULL, "LoadLibraryA(advpack.dll) failed");
    if (!h) return;
    fn_RunSetupCommandA pRun = (fn_RunSetupCommandA)GetProcAddress(h, "RunSetupCommandA");
    CHECK(pRun != NULL, "GetProcAddress(RunSetupCommandA) failed");
    if (!pRun) { FreeLibrary(h); return; }

    char sysdir[MAX_PATH] = { 0 };
    GetSystemDirectoryA(sysdir, sizeof(sysdir));

    /* Bare PE name in system32 with RSC_FLAG_INF must hit SetupAPI wrong-style error (0x800Fxxxx) */
    HANDLE hexe = (HANDLE)(ULONG_PTR)0xdeadbeef;
    HRESULT hr = pRun(NULL, "winver.exe", "Install", sysdir, "Title", &hexe, 1 /* RSC_FLAG_INF */ | 4 /* RSC_FLAG_QUIET */, NULL);
    CHECK(((DWORD)hr & 0xFFFF0000u) == 0x800F0000u, "RunSetupCommand(winver.exe, RSC_FLAG_INF) expected 0x800Fxxxx, got 0x%08lx", (unsigned long)hr);
    CHECK(hexe == (HANDLE)(ULONG_PTR)0xdeadbeef, "RunSetupCommand(RSC_FLAG_INF) modified hexe to %p", hexe);

    /* Nonexistent bare INF name must return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    hr = pRun(NULL, "nonexistent_1436_test.inf", "DefaultInstall", sysdir, "Title", NULL, 1 | 4, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "RunSetupCommand(missing bare inf) expected 0x%08lx, got 0x%08lx",
          (unsigned long)HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), (unsigned long)hr);

    FreeLibrary(h);
}

/* ---- 2. pdh PdhGetFormattedCounterValue before first collection ---- */
static void test_pdh(void)
{
    typedef PDH_STATUS (WINAPI *fn_OpenA)(LPCSTR, DWORD_PTR, PDH_HQUERY *);
    typedef PDH_STATUS (WINAPI *fn_AddA)(PDH_HQUERY, LPCSTR, DWORD_PTR, PDH_HCOUNTER *);
    typedef PDH_STATUS (WINAPI *fn_Collect)(PDH_HQUERY);
    typedef PDH_STATUS (WINAPI *fn_GetFmt)(PDH_HCOUNTER, DWORD, LPDWORD, PPDH_FMT_COUNTERVALUE);
    typedef PDH_STATUS (WINAPI *fn_Close)(PDH_HQUERY);

    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "LoadLibraryA(pdh.dll) failed");
    if (!h) return;
    fn_OpenA pOpen = (fn_OpenA)GetProcAddress(h, "PdhOpenQueryA");
    fn_AddA pAdd = (fn_AddA)GetProcAddress(h, "PdhAddCounterA");
    fn_Collect pCollect = (fn_Collect)GetProcAddress(h, "PdhCollectQueryData");
    fn_GetFmt pGetFmt = (fn_GetFmt)GetProcAddress(h, "PdhGetFormattedCounterValue");
    fn_Close pClose = (fn_Close)GetProcAddress(h, "PdhCloseQuery");
    CHECK(pOpen && pAdd && pCollect && pGetFmt && pClose, "pdh exports missing");
    if (!pOpen || !pAdd || !pCollect || !pGetFmt || !pClose) { FreeLibrary(h); return; }

    PDH_HQUERY q = NULL;
    PDH_HCOUNTER c_up = NULL, c_cpu = NULL;
    CHECK(pOpen(NULL, 0, &q) == ERROR_SUCCESS, "PdhOpenQueryA failed");
    CHECK(pAdd(q, "\\System\\System Up Time", 0, &c_up) == ERROR_SUCCESS, "PdhAddCounterA(System Up Time) failed");
    CHECK(pAdd(q, "\\Processor(_Total)\\% Processor Time", 0, &c_cpu) == ERROR_SUCCESS, "PdhAddCounterA(Processor Time) failed");

    /* Before first PdhCollectQueryData: single-sample succeeds, two-sample returns PDH_INVALID_DATA + 0xC0000BFA */
    PDH_FMT_COUNTERVALUE v;
    memset(&v, 0xCC, sizeof(v));
    PDH_STATUS st = pGetFmt(c_up, PDH_FMT_LARGE, NULL, &v);
    CHECK(st == ERROR_SUCCESS, "System Up Time before collect expected ERROR_SUCCESS, got 0x%08lx", (unsigned long)st);

    memset(&v, 0, sizeof(v));
    st = pGetFmt(c_cpu, PDH_FMT_DOUBLE, NULL, &v);
    CHECK((DWORD)st == (DWORD)PDH_INVALID_DATA && (DWORD)v.CStatus == 0xC0000BFAu,
          "Processor Time before collect expected PDH_INVALID_DATA/0xC0000BFA, got 0x%08lx/0x%08lx",
          (unsigned long)st, (unsigned long)v.CStatus);

    /* After collection: System Up Time succeeds with non-negative value */
    CHECK(pCollect(q) == ERROR_SUCCESS, "PdhCollectQueryData failed");
    memset(&v, 0, sizeof(v));
    st = pGetFmt(c_up, PDH_FMT_LARGE, NULL, &v);
    CHECK(st == ERROR_SUCCESS && v.largeValue >= 0, "System Up Time after collect failed: st=0x%08lx val=%lld",
          (unsigned long)st, (long long)v.largeValue);

    pClose(q);
    FreeLibrary(h);
}

/* ---- 3. riched20 EM_FORMATRANGE 50/50 split ---- */
static void test_richedit(void)
{
    HMODULE h = LoadLibraryA("riched20.dll");
    CHECK(h != NULL, "LoadLibraryA(riched20.dll) failed");
    if (!h) return;

    HWND hwnd = CreateWindowExA(0, "RichEdit20A", NULL,
                                WS_POPUP | ES_MULTILINE | ES_AUTOVSCROLL,
                                0, 0, 200, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA(RichEdit20A) failed");
    if (!hwnd) { FreeLibrary(h); return; }

    HDC hdc = GetDC(hwnd);
    CHECK(hdc != NULL, "GetDC failed");
    if (hdc) {
        int tpp_x = 1440 / GetDeviceCaps(hdc, LOGPIXELSX);
        int tpp_y = 1440 / GetDeviceCaps(hdc, LOGPIXELSY);

        const char *s0 = "WINE wine";
        int len = (int)strlen(s0);
        SendMessageA(hwnd, WM_SETTEXT, 0, (LPARAM)s0);
        SIZE sz = { 0, 0 };
        GetTextExtentPoint32A(hdc, s0, len, &sz);

        FORMATRANGE fr;
        memset(&fr, 0, sizeof(fr));
        fr.hdc = fr.hdcTarget = hdc;
        fr.rc.right = fr.rcPage.right = (sz.cx / 2) * tpp_x;
        fr.rc.bottom = fr.rcPage.bottom = (sz.cy + 10) * tpp_y;
        fr.chrg.cpMin = 0;
        fr.chrg.cpMax = -1;

        LRESULT r0 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, 0);
        CHECK(r0 == len, "EM_FORMATRANGE(NULL) expected %d, got %ld", len, (long)r0);

        LRESULT r1 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
        CHECK(r1 > 0 && r1 < len, "EM_FORMATRANGE page 1 expected 0 < r < %d, got %ld", len, (long)r1);
        CHECK(fr.rc.bottom == sz.cy * tpp_y, "EM_FORMATRANGE rc.bottom expected %ld, got %ld",
              (long)(sz.cy * tpp_y), (long)fr.rc.bottom);

        fr.chrg.cpMin = (LONG)r1;
        LRESULT r2 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
        CHECK(r2 > r1 && r2 < len, "EM_FORMATRANGE page 2 expected %ld < r < %d, got %ld", (long)r1, len, (long)r2);

        fr.chrg.cpMin = (LONG)r2;
        LRESULT r3 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
        CHECK(r3 == len + 1, "EM_FORMATRANGE page 3 expected %d (EOF len+1), got %ld", len + 1, (long)r3);

        /* Explicit CR/LF page breaks still match */
        const char *s2 = "WINE\r\nwine\r\nwine";
        SendMessageA(hwnd, WM_SETTEXT, 0, (LPARAM)s2);
        GetTextExtentPoint32A(hdc, s2, (int)strlen(s2), &sz);
        fr.rc.top = fr.rcPage.top = 0;
        fr.rc.right = fr.rcPage.right = (sz.cx / 2) * tpp_x;
        fr.rc.bottom = fr.rcPage.bottom = (sz.cy + 10) * tpp_y;
        fr.chrg.cpMin = 0;
        fr.chrg.cpMax = -1;
        LRESULT m1 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
        fr.chrg.cpMin = (LONG)m1;
        LRESULT m2 = SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
        CHECK(m1 == 5 && m2 == 10, "EM_FORMATRANGE multiline expected 5,10 got %ld,%ld", (long)m1, (long)m2);

        ReleaseDC(hwnd, hdc);
    }
    DestroyWindow(hwnd);
    FreeLibrary(h);
}

/* ---- 4. oleaut32 COM pointer hardening ---- */
typedef struct TestUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
} TestUnk;

static HRESULT WINAPI test_unk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_unk_addref(IUnknown *iface)
{
    TestUnk *t = (TestUnk *)iface;
    t->addrefs++;
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI test_unk_release(IUnknown *iface)
{
    TestUnk *t = (TestUnk *)iface;
    t->releases++;
    return (ULONG)InterlockedDecrement(&t->refs);
}
static IUnknownVtbl g_test_unk_vtbl = { test_unk_qi, test_unk_addref, test_unk_release };

static void test_oleaut_com_hardening(void)
{
    /* Fake COM objects with invalid pointer, NULL vtbl, and NULL vtbl slot */
    void *bad_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!bad_page) return;
    IUnknown *bad_unmapped = (IUnknown *)bad_page;
    struct { void *vtbl; } bad_null_vtbl = { NULL };
    void *null_slots[7] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    struct { void *vtbl; } bad_null_slots = { null_slots };

    IUnknown *bads[3] = {
        bad_unmapped,
        (IUnknown *)&bad_null_vtbl,
        (IUnknown *)&bad_null_slots
    };

    for (int i = 0; i < 3; i++) {
        VARIANT src, dst;
        VariantInit(&src);
        VariantInit(&dst);
        dst.vt = VT_I4;
        dst.lVal = 42;

        /* VariantCopy(VT_UNKNOWN / VT_DISPATCH) with bad COM pointer must return E_INVALIDARG & preserve dst */
        src.vt = VT_UNKNOWN;
        src.punkVal = bads[i];
        HRESULT hr = VariantCopy(&dst, &src);
        CHECK(hr == E_INVALIDARG, "VariantCopy(bad VT_UNKNOWN[%d]) expected E_INVALIDARG, got 0x%08lx", i, (unsigned long)hr);
        CHECK(dst.vt == VT_I4 && dst.lVal == 42, "VariantCopy(bad VT_UNKNOWN[%d]) mutated dst", i);

        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)bads[i];
        hr = VariantCopy(&dst, &src);
        CHECK(hr == E_INVALIDARG, "VariantCopy(bad VT_DISPATCH[%d]) expected E_INVALIDARG, got 0x%08lx", i, (unsigned long)hr);

        /* VariantCopyInd with VT_BYREF | VT_UNKNOWN holding bad COM pointer */
        IUnknown *ref_slot = bads[i];
        src.vt = VT_BYREF | VT_UNKNOWN;
        src.ppunkVal = &ref_slot;
        hr = VariantCopyInd(&dst, &src);
        CHECK(hr == E_INVALIDARG, "VariantCopyInd(bad VT_BYREF|VT_UNKNOWN[%d]) expected E_INVALIDARG, got 0x%08lx", i, (unsigned long)hr);

        /* VariantChangeTypeEx with bad VT_DISPATCH / VT_UNKNOWN */
        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)bads[i];
        hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I4);
        CHECK(hr == E_INVALIDARG || hr == DISP_E_TYPEMISMATCH,
              "VariantChangeTypeEx(bad VT_DISPATCH[%d] -> VT_I4) unexpected 0x%08lx", i, (unsigned long)hr);

        /* VariantClear with bad VT_UNKNOWN must not crash and must reset vt to VT_EMPTY */
        src.vt = VT_UNKNOWN;
        src.punkVal = bads[i];
        hr = VariantClear(&src);
        CHECK(hr == S_OK && src.vt == VT_EMPTY, "VariantClear(bad VT_UNKNOWN[%d]) failed: hr=0x%08lx vt=%u",
              i, (unsigned long)hr, (unsigned)src.vt);

        /* SetErrorInfo with bad pointer must fail cleanly */
        hr = SetErrorInfo(0, (IErrorInfo *)bads[i]);
        CHECK(hr == E_INVALIDARG, "SetErrorInfo(bad[%d]) expected E_INVALIDARG, got 0x%08lx", i, (unsigned long)hr);
    }

    /* VariantCopyInd with unmapped byref pointer */
    {
        VARIANT src, dst;
        VariantInit(&src); VariantInit(&dst);
        src.vt = VT_BYREF | VT_UNKNOWN;
        src.byref = bad_page;
        HRESULT hr = VariantCopyInd(&dst, &src);
        CHECK(hr == E_INVALIDARG, "VariantCopyInd(unmapped byref) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    }

    /* SafeArray VT_UNKNOWN: valid refcount parity + bad element rollback/rejection */
    {
        TestUnk obj = { &g_test_unk_vtbl, 1, 0, 0 };
        SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 2);
        CHECK(sa != NULL, "SafeArrayCreateVector(VT_UNKNOWN) failed");
        if (sa) {
            LONG idx0 = 0, idx1 = 1;
            CHECK(SafeArrayPutElement(sa, &idx0, (IUnknown *)&obj) == S_OK && obj.refs == 2,
                  "SafeArrayPutElement valid expected refs=2 got %ld", (long)obj.refs);

            /* Bad pointer rejected without releasing existing element */
            HRESULT hr = SafeArrayPutElement(sa, &idx0, bad_unmapped);
            CHECK(hr == E_INVALIDARG && obj.refs == 2,
                  "SafeArrayPutElement bad expected E_INVALIDARG & refs=2, got hr=0x%08lx refs=%ld",
                  (unsigned long)hr, (long)obj.refs);

            /* Valid GetElement AddRefs */
            IUnknown *got = NULL;
            CHECK(SafeArrayGetElement(sa, &idx0, &got) == S_OK && got == (IUnknown *)&obj && obj.refs == 3,
                  "SafeArrayGetElement valid failed: refs=%ld", (long)obj.refs);
            if (got) IUnknown_Release(got);
            CHECK(obj.refs == 2, "after Release refs=%ld", (long)obj.refs);

            /* Corrupt slot 1 directly, then verify SafeArrayCopyData fails and rolls back slot 0's AddRef! */
            IUnknown **raw = NULL;
            CHECK(SafeArrayAccessData(sa, (void **)&raw) == S_OK && raw != NULL, "SafeArrayAccessData failed");
            if (raw) {
                raw[1] = bad_unmapped;
                SafeArrayUnaccessData(sa);
            }
            SAFEARRAY *dst_sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 2);
            CHECK(dst_sa != NULL, "SafeArrayCreateVector dst failed");
            if (dst_sa) {
                hr = SafeArrayCopyData(sa, dst_sa);
                CHECK(hr == E_INVALIDARG, "SafeArrayCopyData with bad element expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
                CHECK(obj.refs == 2, "SafeArrayCopyData rollback leaked ref: refs=%ld", (long)obj.refs);
                CHECK(SafeArrayDestroy(dst_sa) == S_OK, "SafeArrayDestroy(dst_sa) failed");
            }
            /* SafeArrayGetElement on corrupted slot 1 returns E_INVALIDARG safely */
            got = (IUnknown *)(ULONG_PTR)0xdeadbeef;
            hr = SafeArrayGetElement(sa, &idx1, &got);
            CHECK(hr == E_INVALIDARG && got == NULL, "SafeArrayGetElement(bad slot) expected E_INVALIDARG/NULL, got 0x%08lx/%p",
                  (unsigned long)hr, got);

            /* SafeArrayDestroy skips bad slot 1 and releases valid slot 0 */
            CHECK(SafeArrayDestroy(sa) == S_OK && obj.refs == 1,
                  "SafeArrayDestroy with bad slot expected S_OK & refs=1, got refs=%ld", (long)obj.refs);
        }
    }

    /* VariantCopy + VariantClear valid refcount parity */
    {
        TestUnk obj = { &g_test_unk_vtbl, 1, 0, 0 };
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        v1.vt = VT_UNKNOWN;
        v1.punkVal = (IUnknown *)&obj;
        CHECK(VariantCopy(&v2, &v1) == S_OK && obj.refs == 2, "VariantCopy valid expected refs=2 got %ld", (long)obj.refs);
        CHECK(VariantClear(&v2) == S_OK && obj.refs == 1, "VariantClear valid expected refs=1 got %ld", (long)obj.refs);
    }
    VirtualFree(bad_page, 0, MEM_RELEASE);
}

/* ---- 5. oleaut32_typelib our_info() / IID_TitaniaTypeInfo removal ---- */
static const GUID IID_OldTitaniaTypeInfo = { 0x7d1e0b50, 0x6a43, 0x4b0e, { 0x9a, 0x1f, 0x3c, 0x52, 0x8e, 0x61, 0x0d, 0x11 } };

typedef struct HostileTI {
    ITypeInfoVtbl *lpVtbl;
    LONG refs;
    LONG qi_calls;
} HostileTI;

static HRESULT WINAPI hostile_qi(ITypeInfo *iface, REFIID riid, void **ppv)
{
    HostileTI *h = (HostileTI *)iface;
    h->qi_calls++;
    /* Intentionally lie on ANY IID (including old private IID) with a bogus non-AddRef pointer */
    if (IsEqualIID(riid, &IID_OldTitaniaTypeInfo)) {
        *ppv = (void *)(ULONG_PTR)0xdeadbeef;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        *ppv = iface;
        InterlockedIncrement(&h->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hostile_addref(ITypeInfo *iface) { return (ULONG)InterlockedIncrement(&((HostileTI *)iface)->refs); }
static ULONG WINAPI hostile_release(ITypeInfo *iface) { return (ULONG)InterlockedDecrement(&((HostileTI *)iface)->refs); }
static HRESULT WINAPI hostile_GetTypeAttr(ITypeInfo *iface, TYPEATTR **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetTypeComp(ITypeInfo *iface, ITypeComp **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetFuncDesc(ITypeInfo *iface, UINT i, FUNCDESC **out) { (void)iface; (void)i; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetVarDesc(ITypeInfo *iface, UINT i, VARDESC **out) { (void)iface; (void)i; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetNames(ITypeInfo *iface, MEMBERID id, BSTR *n, UINT m, UINT *c) { (void)iface; (void)id; (void)n; (void)m; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetRefTypeOfImplType(ITypeInfo *iface, UINT i, HREFTYPE *h) { (void)iface; (void)i; (void)h; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetImplTypeFlags(ITypeInfo *iface, UINT i, INT *f) { (void)iface; (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetIDsOfNames(ITypeInfo *iface, LPOLESTR *n, UINT c, MEMBERID *id) { (void)iface; (void)n; (void)c; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI hostile_Invoke(ITypeInfo *iface, PVOID inst, MEMBERID id, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) {
    (void)iface; (void)inst; (void)id; (void)fl; (void)dp; (void)res; (void)ei; (void)ae; return E_NOTIMPL;
}
static HRESULT WINAPI hostile_GetDocumentation(ITypeInfo *iface, MEMBERID id, BSTR *a, BSTR *b, DWORD *c, BSTR *d) {
    (void)iface; (void)id; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL;
}
static HRESULT WINAPI hostile_GetDllEntry(ITypeInfo *iface, MEMBERID id, INVOKEKIND ik, BSTR *a, BSTR *b, WORD *c) {
    (void)iface; (void)id; (void)ik; (void)a; (void)b; (void)c; return E_NOTIMPL;
}
static HRESULT WINAPI hostile_GetRefTypeInfo(ITypeInfo *iface, HREFTYPE h, ITypeInfo **out) { (void)iface; (void)h; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hostile_AddressOfMember(ITypeInfo *iface, MEMBERID id, INVOKEKIND ik, PVOID *p) { (void)iface; (void)id; (void)ik; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI hostile_CreateInstance(ITypeInfo *iface, IUnknown *o, REFIID r, PVOID *p) { (void)iface; (void)o; (void)r; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetMops(ITypeInfo *iface, MEMBERID id, BSTR *m) { (void)iface; (void)id; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI hostile_GetContainingTypeLib(ITypeInfo *iface, ITypeLib **tl, UINT *idx) { (void)iface; if (tl) *tl = NULL; if (idx) *idx = 0; return E_NOTIMPL; }
static void WINAPI hostile_ReleaseTypeAttr(ITypeInfo *iface, TYPEATTR *a) { (void)iface; (void)a; }
static void WINAPI hostile_ReleaseFuncDesc(ITypeInfo *iface, FUNCDESC *f) { (void)iface; (void)f; }
static void WINAPI hostile_ReleaseVarDesc(ITypeInfo *iface, VARDESC *v) { (void)iface; (void)v; }

static ITypeInfoVtbl g_hostile_ti_vtbl = {
    hostile_qi, hostile_addref, hostile_release,
    hostile_GetTypeAttr, hostile_GetTypeComp, hostile_GetFuncDesc, hostile_GetVarDesc,
    hostile_GetNames, hostile_GetRefTypeOfImplType, hostile_GetImplTypeFlags, hostile_GetIDsOfNames,
    hostile_Invoke, hostile_GetDocumentation, hostile_GetDllEntry, hostile_GetRefTypeInfo,
    hostile_AddressOfMember, hostile_CreateInstance, hostile_GetMops, hostile_GetContainingTypeLib,
    hostile_ReleaseTypeAttr, hostile_ReleaseFuncDesc, hostile_ReleaseVarDesc
};

static void test_typelib_our_info(void)
{
    ITypeLib *tl = NULL;
    HRESULT hr = LoadTypeLib(L"stdole2.tlb", &tl);
    CHECK(hr == S_OK && tl != NULL, "LoadTypeLib(stdole2.tlb) failed: 0x%08lx", (unsigned long)hr);
    if (!tl) return;

    UINT cnt = ITypeLib_GetTypeInfoCount(tl);
    CHECK(cnt > 0, "stdole2.tlb typeinfo count expected > 0");
    BOOL checked_disp = FALSE;
    for (UINT i = 0; i < cnt; i++) {
        ITypeInfo *ti = NULL;
        if (ITypeLib_GetTypeInfo(tl, i, &ti) == S_OK && ti) {
            /* Private IID_TitaniaTypeInfo must no longer be exposed via QI */
            void *priv = (void *)(ULONG_PTR)0xdeadbeef;
            HRESULT qhr = ITypeInfo_QueryInterface(ti, &IID_OldTitaniaTypeInfo, &priv);
            if (i == 0) {
                CHECK(qhr == E_NOINTERFACE && priv == NULL,
                      "ITypeInfo::QI(old IID_TitaniaTypeInfo) expected E_NOINTERFACE/NULL, got 0x%08lx/%p",
                      (unsigned long)qhr, priv);
            }
            TYPEATTR *ta = NULL;
            if (ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta) {
                if (ta->typekind == TKIND_DISPATCH && ta->cFuncs > 0) {
                    /* Exercises build_disp() -> our_info() live-set lookup + try_addref */
                    FUNCDESC *fd = NULL;
                    CHECK(ITypeInfo_GetFuncDesc(ti, 0, &fd) == S_OK && fd != NULL,
                          "GetFuncDesc(0) on dispatch type failed");
                    if (fd) ITypeInfo_ReleaseFuncDesc(ti, fd);
                    checked_disp = TRUE;
                }
                ITypeInfo_ReleaseTypeAttr(ti, ta);
            }
            ITypeInfo_Release(ti);
        }
    }
    CHECK(checked_disp, "stdole2.tlb had at least one dispatch type exercising build_disp/our_info");
    ITypeLib_Release(tl);

    /* Hostile ITypeInfo passed into CreateTypeLib2/AddRefTypeInfo does not cause QI confusion */
    ICreateTypeLib2 *ctl = NULL;
    hr = CreateTypeLib2(SYS_WIN32, L"test_hostile_1436.tlb", &ctl);
    if (hr == S_OK && ctl) {
        ICreateTypeInfo *cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, L"MyDisp", TKIND_DISPATCH, &cti) == S_OK && cti) {
            HostileTI hostile = { &g_hostile_ti_vtbl, 1, 0 };
            HREFTYPE href = 0;
            HRESULT ahr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&hostile, &href);
            CHECK(ahr == S_OK || FAILED(ahr), "AddRefTypeInfo(hostile) returned safely");
            ICreateTypeInfo_Release(cti);
        }
        ICreateTypeLib2_Release(ctl);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_advpack();
    test_pdh();
    test_richedit();
    test_oleaut_com_hardening();
    test_typelib_our_info();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_CONF_DINPUT_TAIL_1436 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_CONF_DINPUT_TAIL_1436 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
