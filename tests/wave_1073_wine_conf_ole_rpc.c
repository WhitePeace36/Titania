/* Wave 1073: Wine ole32:compobj/marshal and oleaut32:vartype conformance on Win11 26100 terms:
 *   - VarCyFromR8 (and VarCyFromR4/Date, VariantChangeType to VT_CY) is exact like Windows' x87 fmul + fistp at a 64-bit
 *     mantissa, whatever precision the program's x87 control word has (Windows starts threads at 53 bits, Direct3D sets
 *     24): host long double math ran at the program's precision, 922337203685476.0 came out 448 units off.
 *   - VariantChangeType of a VT_I8 to VT_CY is exact (went through double).
 *   - VariantChangeType of VT_BOOL 1 to VT_DECIMAL is 1 (the value as it is, VARIANT_TRUE -1), not -1.
 *   - SysReAllocStringLen(&b, b, longer) keeps b's text and no longer reads past it (crashed on i386).
 *   - OleRegGetMiscStatus/OleRegEnumVerbs/CoGetTreatAsClass treat oleaut32's StdFont/StdPicture as registered.
 *   - CoSuspendClassObjects (CoReleaseServerProcess at 0) hides a local server's class object from its own process too.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static unsigned short get_cw(void) { unsigned short cw; __asm__ volatile("fnstcw %0" : "=m"(cw)); return cw; }
static void set_cw(unsigned short cw) { __asm__ volatile("fldcw %0" : : "m"(cw)); }

static void test_cy_from_r8_at(unsigned short pc)
{
    unsigned short old = get_cw();
    set_cw((unsigned short)((old & ~0x300) | pc));
    CY cy; HRESULT hr;
    hr = VarCyFromR8(922337203685476.0, &cy);
    CHECK(hr == S_OK && cy.int64 == 0x7FFFFFFFFFFFC240LL, "pc %#x: VarCyFromR8 hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromR8(-922337203685476.0, &cy);
    CHECK(hr == S_OK && cy.int64 == -0x7FFFFFFFFFFFC240LL, "pc %#x: VarCyFromR8(-) hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromR8(-461168601842738.7904, &cy);
    CHECK(hr == S_OK && (ULONGLONG)cy.int64 == 0xBFFFFFFFFFFFFF23ULL, "pc %#x: VarCyFromR8 rounding hr %#lx %llx", pc, hr, (ULONGLONG)cy.int64);
    hr = VarCyFromR8(-922337203685477.5, &cy);
    CHECK(hr == S_OK && cy.int64 == -9223372036854775000LL, "pc %#x: VarCyFromR8(near min) hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromR8(-922337203685477.5808, &cy);   /* the double is ...477.625: below the smallest CY */
    CHECK(hr == DISP_E_OVERFLOW, "pc %#x: VarCyFromR8(below min) hr %#lx", pc, hr);
    hr = VarCyFromR8(922337203685477.5807, &cy);
    CHECK(hr == DISP_E_OVERFLOW, "pc %#x: VarCyFromR8(above max) hr %#lx", pc, hr);
    hr = VarCyFromR8(1e300, &cy);
    CHECK(hr == DISP_E_OVERFLOW, "pc %#x: VarCyFromR8(1e300) hr %#lx", pc, hr);
    hr = VarCyFromR8(1e-300, &cy);
    CHECK(hr == S_OK && cy.int64 == 0, "pc %#x: VarCyFromR8(1e-300) hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromR8(-1.0, &cy);
    CHECK(hr == S_OK && cy.int64 == -10000, "pc %#x: VarCyFromR8(-1) hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromR4(0.5f, &cy);
    CHECK(hr == S_OK && cy.int64 == 5000, "pc %#x: VarCyFromR4 hr %#lx %lld", pc, hr, cy.int64);
    hr = VarCyFromDate(922337203685476.0, &cy);
    CHECK(hr == S_OK && cy.int64 == 0x7FFFFFFFFFFFC240LL, "pc %#x: VarCyFromDate hr %#lx %lld", pc, hr, cy.int64);
    VARIANT s, d;
    VariantInit(&s); VariantInit(&d);
    V_VT(&s) = VT_R8; V_R8(&s) = 922337203685476.0;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == S_OK && V_VT(&d) == VT_CY && V_CY(&d).int64 == 0x7FFFFFFFFFFFC240LL, "pc %#x: R8->CY hr %#lx %lld", pc, hr, V_CY(&d).int64);
    unsigned short now = get_cw();
    set_cw(old);
    CHECK((now & 0x300) == pc, "the x87 precision changed: %#x", now);
}

static void test_change_type(void)
{
    VARIANT s, d; HRESULT hr;
    VariantInit(&s); VariantInit(&d);
    /* VarCyFromI8 caps at +/-922337203685476 (vartype.c:3311), VarCyFromUI8 at +922337203685477 */
    V_VT(&s) = VT_I8; V_I8(&s) = 922337203685476LL;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == S_OK && V_CY(&d).int64 == 9223372036854760000LL, "I8->CY hr %#lx %lld", hr, V_CY(&d).int64);
    V_I8(&s) = -922337203685476LL;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == S_OK && V_CY(&d).int64 == -9223372036854760000LL, "-I8->CY hr %#lx %lld", hr, V_CY(&d).int64);
    V_I8(&s) = 922337203685477LL;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == DISP_E_OVERFLOW, "I8->CY overflow hr %#lx", hr);
    V_I8(&s) = -922337203685477LL;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == DISP_E_OVERFLOW, "-I8->CY overflow hr %#lx", hr);
    V_VT(&s) = VT_UI8; V_UI8(&s) = 922337203685477ULL;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == S_OK && V_CY(&d).int64 == 9223372036854770000LL, "UI8->CY hr %#lx %lld", hr, V_CY(&d).int64);
    V_VT(&s) = VT_I4; V_I4(&s) = -7;
    hr = VariantChangeType(&d, &s, 0, VT_CY);
    CHECK(hr == S_OK && V_CY(&d).int64 == -70000, "I4->CY hr %#lx %lld", hr, V_CY(&d).int64);

    /* VT_BOOL -> VT_DECIMAL: the value as it is */
    V_VT(&s) = VT_BOOL; V_BOOL(&s) = 1;
    hr = VariantChangeType(&d, &s, 0, VT_DECIMAL);
    CHECK(hr == S_OK && V_VT(&d) == VT_DECIMAL && V_DECIMAL(&d).sign == 0 && V_DECIMAL(&d).Hi32 == 0 && V_DECIMAL(&d).Lo64 == 1,
          "BOOL 1->DECIMAL hr %#lx sign %d lo %llu", hr, V_DECIMAL(&d).sign, V_DECIMAL(&d).Lo64);
    V_VT(&s) = VT_BOOL; V_BOOL(&s) = VARIANT_TRUE;
    hr = VariantChangeType(&d, &s, 0, VT_DECIMAL);
    CHECK(hr == S_OK && V_DECIMAL(&d).sign == 0x80 && V_DECIMAL(&d).Lo64 == 1, "BOOL TRUE->DECIMAL hr %#lx sign %d", hr, V_DECIMAL(&d).sign);
    V_VT(&s) = VT_BOOL; V_BOOL(&s) = VARIANT_FALSE;
    hr = VariantChangeType(&d, &s, 0, VT_DECIMAL);
    CHECK(hr == S_OK && V_DECIMAL(&d).sign == 0 && V_DECIMAL(&d).Lo64 == 0, "BOOL FALSE->DECIMAL hr %#lx", hr);
    DECIMAL dec;
    hr = VarDecFromBool(1, &dec);   /* VarDecFromBool itself still makes -1 */
    CHECK(hr == S_OK && dec.sign == 0x80 && dec.Lo64 == 1, "VarDecFromBool(1) hr %#lx sign %d", hr, dec.sign);
}

static void test_realloc_string(void)
{
    BSTR b = SysAllocStringLen(L"Test", 4);
    CHECK(b != NULL, "SysAllocStringLen");
    CHECK(SysReAllocStringLen(&b, b, 1000000) == TRUE, "SysReAllocStringLen(&b, b, 1000000)");
    CHECK(SysStringLen(b) == 1000000 && !memcmp(b, L"Test", 8) && b[1000000] == 0, "len %u", SysStringLen(b));
    CHECK(SysReAllocStringLen(&b, b + 2, 2) == TRUE && SysStringLen(b) == 2 && !memcmp(b, L"st", 4) && !b[2], "the tail of b");
    CHECK(SysReAllocStringLen(&b, b, 6) == TRUE && SysStringLen(b) == 6 && !memcmp(b, L"st", 4) && !b[6], "grow from 2");
    CHECK(SysReAllocString(&b, b) == TRUE && SysStringLen(b) == 2 && !memcmp(b, L"st", 6), "SysReAllocString(&b, b)");
    CHECK(SysReAllocStringLen(&b, L"other", 5) == TRUE && !memcmp(b, L"other", 12), "an unrelated source");
    SysFreeString(b);
    /* an odd-byte binary BSTR keeps its last byte when grown from itself */
    b = SysAllocStringByteLen("abc", 3);
    CHECK(b != NULL && SysStringByteLen(b) == 3, "SysAllocStringByteLen");
    CHECK(SysReAllocStringLen(&b, b, 1000000) == TRUE && !memcmp(b, "abc", 3), "odd-byte grow lost its tail");
    SysFreeString(b);
}

static const CLSID CLSID_StdFont_ = { 0x0be35203, 0x8f91, 0x11ce, { 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const CLSID CLSID_Missing = { 0x7a3c1e55, 0x0b2d, 0x4f61, { 0x9e, 0x27, 0x31, 0x5c, 0x80, 0x44, 0xa9, 0x10 } };

static void test_builtin_registered(void)
{
    DWORD st = 0xdeadbeef; HRESULT hr;
    hr = OleRegGetMiscStatus(&CLSID_StdFont_, DVASPECT_ICON, &st);
    CHECK(hr == S_OK && st == 0, "OleRegGetMiscStatus(StdFont) hr %#lx st %#lx", hr, st);
    hr = OleRegGetMiscStatus(&CLSID_StdPicture, DVASPECT_CONTENT, &st);
    CHECK(hr == S_OK && st == 0, "OleRegGetMiscStatus(StdPicture) hr %#lx st %#lx", hr, st);
    st = 0xdeadbeef;
    hr = OleRegGetMiscStatus(&CLSID_Missing, DVASPECT_ICON, &st);
    CHECK(hr == REGDB_E_CLASSNOTREG && st == 0, "OleRegGetMiscStatus(missing) hr %#lx st %#lx", hr, st);
    hr = OleRegGetMiscStatus(&CLSID_StdFont_, DVASPECT_ICON, NULL);
    CHECK(hr == E_INVALIDARG, "OleRegGetMiscStatus(NULL) hr %#lx", hr);
    IEnumOLEVERB *ev = (IEnumOLEVERB *)1;
    hr = OleRegEnumVerbs(&CLSID_StdFont_, &ev);
    CHECK(hr == OLEOBJ_E_NOVERBS && !ev, "OleRegEnumVerbs(StdFont) hr %#lx", hr);
    hr = OleRegEnumVerbs(&CLSID_Missing, &ev);
    CHECK(hr == REGDB_E_CLASSNOTREG, "OleRegEnumVerbs(missing) hr %#lx", hr);
    CLSID c;
    hr = CoGetTreatAsClass(&CLSID_StdFont_, &c);
    CHECK(hr == S_FALSE && IsEqualCLSID(&c, &CLSID_StdFont_), "CoGetTreatAsClass(StdFont) hr %#lx", hr);
    LPOLESTR name = NULL;
    hr = OleRegGetUserType(&CLSID_StdFont_, USERCLASSTYPE_FULL, &name);
    CHECK(hr == S_OK && name, "OleRegGetUserType(StdFont) hr %#lx", hr);
    CoTaskMemFree(name);
}

/* ---- a class factory for the local server registration */
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out) { *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL lock) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf = { &cf_vtbl };
static const CLSID CLSID_Local = { 0x5c1f0e2a, 0x6b47, 0x4d0e, { 0x8a, 0x13, 0x20, 0x73, 0x10, 0x73, 0x0c, 0x01 } };

static void test_suspended_local_server(void)
{
    DWORD cookie = 0; HRESULT hr; IClassFactory *cf = NULL;
    hr = CoRegisterClassObject(&CLSID_Local, (IUnknown *)&g_cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr %#lx", hr);
    hr = CoGetClassObject(&CLSID_Local, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf == &g_cf, "in-process before suspension hr %#lx", hr);
    CHECK(CoAddRefServerProcess() == 1, "CoAddRefServerProcess");
    CHECK(CoReleaseServerProcess() == 0, "CoReleaseServerProcess");   /* suspends the class objects */
    cf = (IClassFactory *)1;
    hr = CoGetClassObject(&CLSID_Local, CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK((hr == REGDB_E_CLASSNOTREG || hr == CO_E_SERVER_STOPPING) && !cf, "after CoReleaseServerProcess hr %#lx", hr);
    CHECK(CoResumeClassObjects() == (HRESULT)0x800706c6, "CoResumeClassObjects without a suspended LOCAL_SERVER class");   /* Windows 11, wave_1073:179/185 */
    hr = CoGetClassObject(&CLSID_Local, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf == &g_cf, "after CoResumeClassObjects hr %#lx", hr);
    CHECK(CoSuspendClassObjects() == S_OK, "CoSuspendClassObjects");
    hr = CoGetClassObject(&CLSID_Local, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == REGDB_E_CLASSNOTREG, "after CoSuspendClassObjects hr %#lx", hr);
    CHECK(CoResumeClassObjects() == (HRESULT)0x800706c6, "CoResumeClassObjects without a suspended LOCAL_SERVER class");   /* Windows 11, wave_1073:179/185 */
    CHECK(CoRevokeClassObject(cookie) == S_OK, "CoRevokeClassObject");
}

int main(void)
{
    test_cy_from_r8_at(0x300);   /* 64-bit mantissa */
    test_cy_from_r8_at(0x200);   /* 53 bits: how Windows starts threads */
    test_cy_from_r8_at(0x000);   /* 24 bits: Direct3D's */
    test_change_type();
    test_realloc_string();
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");
    test_builtin_registered();
    test_suspended_local_server();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1073 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1073 OK\n");
    return 0;
}
