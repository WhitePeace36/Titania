/*
 * Topic 451: P3-3 COM Part 2 (oleaut32 270 REAL-Wine + 10 COM Satellite DLLs = 330 exports).
 * Exercises VARIANT conversions, DECIMAL/CY/VARIANT arithmetic & bitwise ops, VarParseNumFromStr,
 * VarFormat / UDATE, OleCreateFontIndirect / OleLoadPicture / OleSavePictureFile, CreateDispTypeInfo,
 * CreateTypeLib2 -> LoadTypeLib round-trip, and all 10 COM satellite DLLs on x86_64 and i386.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Minimal IDispatch returning a fixed VARIANT for DISPID_VALUE (counts invocations for M2) */
typedef struct TestDisp {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    LONG invoke_count;
    VARIANT val;
} TestDisp;

static HRESULT STDMETHODCALLTYPE td_QI(IDispatch *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE td_AddRef(IDispatch *This) { return (ULONG)InterlockedIncrement(&((TestDisp *)This)->refs); }
static ULONG STDMETHODCALLTYPE td_Release(IDispatch *This) { return (ULONG)InterlockedDecrement(&((TestDisp *)This)->refs); }
static HRESULT STDMETHODCALLTYPE td_GTIC(IDispatch *This, UINT *n) { (void)This; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE td_GTI(IDispatch *This, UINT i, LCID l, ITypeInfo **t) { (void)This; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE td_GIDON(IDispatch *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)This; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE td_Invoke(IDispatch *This, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (id != DISPID_VALUE || !res) return DISP_E_MEMBERNOTFOUND;
    ((TestDisp *)This)->invoke_count++;
    return VariantCopy(res, &((TestDisp *)This)->val);
}
static IDispatchVtbl g_td_vtbl = { td_QI, td_AddRef, td_Release, td_GTIC, td_GTI, td_GIDON, td_Invoke };

/* Custom guest-implemented IFont for C1 devirtualization regression test */
typedef struct GuestFont {
    IFontVtbl *lpVtbl;
    LONG refs;
    LONG calls;
} GuestFont;
static HRESULT STDMETHODCALLTYPE gf_QI(IFont *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFont)) {
        This->lpVtbl->AddRef(This); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gf_AddRef(IFont *This) { return (ULONG)InterlockedIncrement(&((GuestFont *)This)->refs); }
static ULONG STDMETHODCALLTYPE gf_Release(IFont *This) { return (ULONG)InterlockedDecrement(&((GuestFont *)This)->refs); }
static HRESULT STDMETHODCALLTYPE gf_get_Name(IFont *This, BSTR *p) { ((GuestFont *)This)->calls++; *p = SysAllocString(L"Arial"); return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Name(IFont *This, BSTR n) { (void)This; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Size(IFont *This, CY *p) { ((GuestFont *)This)->calls++; p->int64 = 120000; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Size(IFont *This, CY s) { (void)This; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Bold(IFont *This, BOOL *p) { ((GuestFont *)This)->calls++; *p = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Bold(IFont *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Italic(IFont *This, BOOL *p) { ((GuestFont *)This)->calls++; *p = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Italic(IFont *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Underline(IFont *This, BOOL *p) { ((GuestFont *)This)->calls++; *p = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Underline(IFont *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Strikethrough(IFont *This, BOOL *p) { ((GuestFont *)This)->calls++; *p = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Strikethrough(IFont *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Weight(IFont *This, SHORT *p) { ((GuestFont *)This)->calls++; *p = 700; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Weight(IFont *This, SHORT w) { (void)This; (void)w; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_Charset(IFont *This, SHORT *p) { ((GuestFont *)This)->calls++; *p = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_put_Charset(IFont *This, SHORT c) { (void)This; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_get_hFont(IFont *This, HFONT *p) { (void)This; *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE gf_Clone(IFont *This, IFont **p) { (void)This; *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE gf_IsEqual(IFont *This, IFont *o) { (void)This; (void)o; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE gf_SetRatio(IFont *This, LONG a, LONG b) { (void)This; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_QueryTextMetrics(IFont *This, TEXTMETRICOLE *t) { (void)This; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE gf_AddRefHfont(IFont *This, HFONT h) { (void)This; (void)h; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_ReleaseHfont(IFont *This, HFONT h) { (void)This; (void)h; return S_OK; }
static HRESULT STDMETHODCALLTYPE gf_SetHdc(IFont *This, HDC h) { (void)This; (void)h; return S_OK; }
static IFontVtbl g_gf_vtbl = {
    gf_QI, gf_AddRef, gf_Release,
    gf_get_Name, gf_put_Name, gf_get_Size, gf_put_Size, gf_get_Bold, gf_put_Bold,
    gf_get_Italic, gf_put_Italic, gf_get_Underline, gf_put_Underline,
    gf_get_Strikethrough, gf_put_Strikethrough, gf_get_Weight, gf_put_Weight,
    gf_get_Charset, gf_put_Charset, gf_get_hFont, gf_Clone, gf_IsEqual,
    gf_SetRatio, gf_QueryTextMetrics, gf_AddRefHfont, gf_ReleaseHfont, gf_SetHdc
};

/* Custom guest-implemented IPicture+IDispatch for C1 OleSavePictureFile regression test */
typedef struct GuestPic {
    IPictureVtbl *lpVtbl;
    LONG refs;
    LONG save_calls;
} GuestPic;
static HRESULT STDMETHODCALLTYPE gp_QI(IPicture *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPicture) || IsEqualIID(riid, &IID_IDispatch)) {
        This->lpVtbl->AddRef(This); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gp_AddRef(IPicture *This) { return (ULONG)InterlockedIncrement(&((GuestPic *)This)->refs); }
static ULONG STDMETHODCALLTYPE gp_Release(IPicture *This) { return (ULONG)InterlockedDecrement(&((GuestPic *)This)->refs); }
static HRESULT STDMETHODCALLTYPE gp_get_Handle(IPicture *This, OLE_HANDLE *p) { (void)This; *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_get_hPal(IPicture *This, OLE_HANDLE *p) { (void)This; *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_get_Type(IPicture *This, SHORT *p) { (void)This; *p = PICTYPE_NONE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_get_Width(IPicture *This, OLE_XSIZE_HIMETRIC *p) { (void)This; *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_get_Height(IPicture *This, OLE_YSIZE_HIMETRIC *p) { (void)This; *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_Render(IPicture *This, HDC hdc, LONG x, LONG y, LONG cx, LONG cy, OLE_XPOS_HIMETRIC xs, OLE_YPOS_HIMETRIC ys, OLE_XSIZE_HIMETRIC cxs, OLE_YSIZE_HIMETRIC cys, LPCRECT prc) { (void)This;(void)hdc;(void)x;(void)y;(void)cx;(void)cy;(void)xs;(void)ys;(void)cxs;(void)cys;(void)prc; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_set_hPal(IPicture *This, OLE_HANDLE h) { (void)This;(void)h; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_get_CurDC(IPicture *This, HDC *p) { (void)This; *p = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_SelectPicture(IPicture *This, HDC hdc, HDC *phdc, OLE_HANDLE *ph) { (void)This;(void)hdc;(void)phdc;(void)ph; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE gp_get_KeepOriginalFormat(IPicture *This, BOOL *p) { (void)This; *p = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_put_KeepOriginalFormat(IPicture *This, BOOL b) { (void)This;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_PictureChanged(IPicture *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE gp_SaveAsFile(IPicture *This, LPSTREAM pStream, BOOL fSaveMemCopy, LONG *pCbSize)
{
    (void)fSaveMemCopy;
    ((GuestPic *)This)->save_calls++;
    const char payload[] = "GUESTPIC451";
    ULONG written = 0;
    HRESULT hr = IStream_Write(pStream, payload, (ULONG)(sizeof(payload) - 1), &written);
    if (pCbSize) *pCbSize = (LONG)written;
    return hr;
}
static HRESULT STDMETHODCALLTYPE gp_get_Attributes(IPicture *This, DWORD *p) { (void)This; *p = 0; return S_OK; }
static IPictureVtbl g_gp_vtbl = {
    gp_QI, gp_AddRef, gp_Release,
    gp_get_Handle, gp_get_hPal, gp_get_Type, gp_get_Width, gp_get_Height, gp_Render,
    gp_set_hPal, gp_get_CurDC, gp_SelectPicture, gp_get_KeepOriginalFormat,
    gp_put_KeepOriginalFormat, gp_PictureChanged, gp_SaveAsFile, gp_get_Attributes
};

/* Hostile IStream::Read returning got > cb for H1 regression test */
typedef struct BadStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
} BadStream;
static HRESULT STDMETHODCALLTYPE bs_QI(IStream *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        This->lpVtbl->AddRef(This); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bs_AddRef(IStream *This) { return (ULONG)InterlockedIncrement(&((BadStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE bs_Release(IStream *This) { return (ULONG)InterlockedDecrement(&((BadStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE bs_Read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)This; (void)pv;
    if (pcbRead) *pcbRead = cb + 4096; /* hostile over-report */
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bs_Write(IStream *This, const void *pv, ULONG cb, ULONG *pcbW) { (void)This;(void)pv;(void)cb;(void)pcbW; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_Seek(IStream *This, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)This;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_SetSize(IStream *This, ULARGE_INTEGER s) { (void)This;(void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_CopyTo(IStream *This, IStream *s, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)This;(void)s;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_Commit(IStream *This, DWORD f) { (void)This;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE bs_Revert(IStream *This) { (void)This; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_LockRegion(IStream *This, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)This;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_UnlockRegion(IStream *This, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)This;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_Stat(IStream *This, STATSTG *p, DWORD f) { (void)This;(void)p;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bs_Clone(IStream *This, IStream **p) { (void)This;*p=NULL; return E_NOTIMPL; }
static IStreamVtbl g_bs_vtbl = {
    bs_QI, bs_AddRef, bs_Release, bs_Read, bs_Write, bs_Seek, bs_SetSize, bs_CopyTo,
    bs_Commit, bs_Revert, bs_LockRegion, bs_UnlockRegion, bs_Stat, bs_Clone
};

/* Minimal object for CreateDispTypeInfo::Invoke test (includes VT_VARIANT param for H4) */
typedef struct CalcObj {
    struct CalcVtbl *lpVtbl;
    LONG bias;
} CalcObj;
typedef struct CalcVtbl {
    LONG (STDMETHODCALLTYPE *AddBias)(CalcObj *This, LONG a, LONG b);
    LONG (STDMETHODCALLTYPE *VarEcho)(CalcObj *This, VARIANT v);
} CalcVtbl;
static LONG STDMETHODCALLTYPE calc_AddBias(CalcObj *This, LONG a, LONG b) { return This->bias + a + b; }
static LONG STDMETHODCALLTYPE calc_VarEcho(CalcObj *This, VARIANT v) { (void)This; return (v.vt == VT_I4) ? (v.lVal * 2) : -1; }
static CalcVtbl g_calc_vtbl = { calc_AddBias, calc_VarEcho };

static void test_var_conversions(void)
{
    VARIANT_BOOL vb = 0;
    CHECK(VarBoolFromI4(42, &vb) == S_OK && vb == VARIANT_TRUE, "VarBoolFromI4(42)");
    CHECK(VarBoolFromI4(0, &vb) == S_OK && vb == VARIANT_FALSE, "VarBoolFromI4(0)");
    CHECK(VarBoolFromR8(-0.1, &vb) == S_OK && vb == VARIANT_TRUE, "VarBoolFromR8");

    signed char i1 = 0;
    BYTE ui1 = 0;
    SHORT i2 = 0;
    USHORT ui2 = 0;
    LONG i4 = 0;
    ULONG ui4 = 0;
    LONG64 i8 = 0;
    ULONG64 ui8 = 0;
    float r4 = 0;
    double r8 = 0;
    CY cy = { 0 };
    DATE dt = 0;
    DECIMAL dec;
    memset(&dec, 0, sizeof(dec));
    BSTR bstr = NULL;

    /* Banker's rounding checks */
    CHECK(VarI1FromR8(2.5, &i1) == S_OK && i1 == 2, "VarI1FromR8(2.5) banker's round = %d", (int)i1);
    CHECK(VarI1FromR8(3.5, &i1) == S_OK && i1 == 4, "VarI1FromR8(3.5) banker's round = %d", (int)i1);
    CHECK(VarI1FromI4(200, &i1) == DISP_E_OVERFLOW, "VarI1FromI4(200) overflow");
    CHECK(VarUI1FromI1(-1, &ui1) == DISP_E_OVERFLOW, "VarUI1FromI1(-1) overflow");
    CHECK(VarUI1FromStr(L"250", 0x409, 0, &ui1) == S_OK && ui1 == 250, "VarUI1FromStr(250)");
    CHECK(VarI2FromStr(L"-12345", 0x409, 0, &i2) == S_OK && i2 == -12345, "VarI2FromStr");
    CHECK(VarUI2FromStr(L"60000", 0x409, 0, &ui2) == S_OK && ui2 == 60000, "VarUI2FromStr");
    CHECK(VarI4FromCy((CY){ .int64 = 25000 }, &i4) == S_OK && i4 == 2, "VarI4FromCy(2.5) banker's = %ld", (long)i4);
    CHECK(VarI4FromCy((CY){ .int64 = 35000 }, &i4) == S_OK && i4 == 4, "VarI4FromCy(3.5) banker's = %ld", (long)i4);
    CHECK(VarUI4FromI8(3000000000LL, &ui4) == S_OK && ui4 == 3000000000UL, "VarUI4FromI8");
    CHECK(VarI8FromUI8(0x7FFFFFFFFFFFFFFFULL, &i8) == S_OK && i8 == 0x7FFFFFFFFFFFFFFFLL, "VarI8FromUI8");
    CHECK(VarI8FromUI8(0x8000000000000000ULL, &i8) == DISP_E_OVERFLOW, "VarI8FromUI8 overflow");
    CHECK(VarUI8FromStr(L"18446744073709551615", 0x409, 0, &ui8) == S_OK && ui8 == 0xFFFFFFFFFFFFFFFFULL, "VarUI8FromStr max");
    CHECK(VarR4FromStr(L"3.25", 0x409, 0, &r4) == S_OK && fabsf(r4 - 3.25f) < 1e-5f, "VarR4FromStr");
    CHECK(VarR8FromI8(-123456789012LL, &r8) == S_OK && fabs(r8 - (-123456789012.0)) < 1.0, "VarR8FromI8");
    CHECK(VarCyFromI4(1234, &cy) == S_OK && cy.int64 == 12340000LL, "VarCyFromI4");
    CHECK(VarDateFromI4(100, &dt) == S_OK && dt == 100.0, "VarDateFromI4");
    CHECK(VarDateFromR8(3000000.0, &dt) == DISP_E_OVERFLOW, "VarDateFromR8 overflow");
    CHECK(VarDecFromI2(-500, &dec) == S_OK && dec.Lo64 == 500 && dec.sign == DECIMAL_NEG, "VarDecFromI2");
    CHECK(VarBstrFromUI8(9876543210123ULL, 0x409, 0, &bstr) == S_OK && bstr && wcscmp(bstr, L"9876543210123") == 0, "VarBstrFromUI8");
    SysFreeString(bstr);
    CHECK(VarBstrFromI1(-42, 0x409, 0, &bstr) == S_OK && bstr && wcscmp(bstr, L"-42") == 0, "VarBstrFromI1");
    SysFreeString(bstr);

    /* Var*FromDisp via DISPID_VALUE */
    TestDisp td;
    td.lpVtbl = &g_td_vtbl;
    td.refs = 1;
    VariantInit(&td.val);
    td.val.vt = VT_I4;
    td.val.lVal = 777;
    CHECK(VarI4FromDisp((IDispatch *)&td, 0x409, &i4) == S_OK && i4 == 777, "VarI4FromDisp");
    CHECK(VarBstrFromDisp((IDispatch *)&td, 0x409, 0, &bstr) == S_OK && bstr && wcscmp(bstr, L"777") == 0, "VarBstrFromDisp");
    SysFreeString(bstr);
}

static void test_dec_cy_r8_ops(void)
{
    DECIMAL a, b, c;
    CHECK(VarDecFromStr(L"123.45", 0x409, 0, &a) == S_OK, "VarDecFromStr a");
    CHECK(VarDecFromStr(L"0.55", 0x409, 0, &b) == S_OK, "VarDecFromStr b");
    CHECK(VarDecAdd(&a, &b, &c) == S_OK, "VarDecAdd");
    double d = 0;
    CHECK(VarR8FromDec(&c, &d) == S_OK && fabs(d - 124.0) < 1e-9, "VarDecAdd value = %f", d);

    CHECK(VarDecSub(&b, &a, &c) == S_OK, "VarDecSub");
    CHECK(VarR8FromDec(&c, &d) == S_OK && fabs(d - (-122.9)) < 1e-9, "VarDecSub value = %f", d);

    CHECK(VarDecAbs(&c, &c) == S_OK && VarR8FromDec(&c, &d) == S_OK && fabs(d - 122.9) < 1e-9, "VarDecAbs");
    CHECK(VarDecNeg(&c, &c) == S_OK && VarR8FromDec(&c, &d) == S_OK && fabs(d - (-122.9)) < 1e-9, "VarDecNeg");

    DECIMAL fx, fl;
    CHECK(VarDecFix(&c, &fx) == S_OK && VarR8FromDec(&fx, &d) == S_OK && d == -122.0, "VarDecFix(-122.9) = %f", d);
    CHECK(VarDecInt(&c, &fl) == S_OK && VarR8FromDec(&fl, &d) == S_OK && d == -123.0, "VarDecInt(-122.9) = %f", d);

    DECIMAL d1, d2, dm, dq;
    VarDecFromI4(10, &d1);
    VarDecFromI4(4, &d2);
    CHECK(VarDecMul(&d1, &d2, &dm) == S_OK && VarR8FromDec(&dm, &d) == S_OK && d == 40.0, "VarDecMul");
    CHECK(VarDecDiv(&d1, &d2, &dq) == S_OK && VarR8FromDec(&dq, &d) == S_OK && fabs(d - 2.5) < 1e-9, "VarDecDiv 10/4 = %f", d);
    DECIMAL zero; VarDecFromI4(0, &zero);
    CHECK(VarDecDiv(&d1, &zero, &dq) == DISP_E_DIVBYZERO, "VarDecDiv / 0");

    DECIMAL rnd;
    CHECK(VarDecRound(&dq, 0, &rnd) == S_OK && VarR8FromDec(&rnd, &d) == S_OK && d == 2.0, "VarDecRound(2.5, 0) = %f", d);
    CHECK(VarDecCmp(&d1, &d2) == VARCMP_GT, "VarDecCmp GT");
    CHECK(VarDecCmpR8(&dq, 2.5) == VARCMP_EQ, "VarDecCmpR8 EQ");

    /* CY arithmetic */
    CY c1 = { .int64 = 125000 }; /* 12.5 */
    CY c2 = { .int64 =  25000 }; /*  2.5 */
    CY cr = { 0 };
    CHECK(VarCyAdd(c1, c2, &cr) == S_OK && cr.int64 == 150000, "VarCyAdd");
    CHECK(VarCySub(c2, c1, &cr) == S_OK && cr.int64 == -100000, "VarCySub");
    CHECK(VarCyAbs(cr, &cr) == S_OK && cr.int64 == 100000, "VarCyAbs");
    CHECK(VarCyNeg(cr, &cr) == S_OK && cr.int64 == -100000, "VarCyNeg");
    CHECK(VarCyMul(c1, c2, &cr) == S_OK && cr.int64 == 312500, "VarCyMul 12.5*2.5 = %lld", (long long)cr.int64);
    CHECK(VarCyMulI4(c2, 4, &cr) == S_OK && cr.int64 == 100000, "VarCyMulI4");
    CHECK(VarCyMulI8(c2, 10LL, &cr) == S_OK && cr.int64 == 250000, "VarCyMulI8");
    CY cneg = { .int64 = -12500 }; /* -1.25 */
    CHECK(VarCyFix(cneg, &cr) == S_OK && cr.int64 == -10000, "VarCyFix(-1.25)");
    CHECK(VarCyInt(cneg, &cr) == S_OK && cr.int64 == -20000, "VarCyInt(-1.25)");
    CHECK(VarCyRound(c2, 0, &cr) == S_OK && cr.int64 == 20000, "VarCyRound(2.5, 0)");
    CHECK(VarCyCmp(c1, c2) == VARCMP_GT, "VarCyCmp");
    CHECK(VarCyCmpR8(c1, 12.5) == VARCMP_EQ, "VarCyCmpR8");

    /* R4/R8 helpers */
    CHECK(VarR4CmpR8(1.5f, 1.5) == VARCMP_EQ, "VarR4CmpR8");
    double p = 0;
    CHECK(VarR8Pow(2.0, 10.0, &p) == S_OK && p == 1024.0, "VarR8Pow");
    CHECK(VarR8Round(2.5, 0, &p) == S_OK && p == 2.0, "VarR8Round(2.5, 0)");
    CHECK(VarR8Round(3.5, 0, &p) == S_OK && p == 4.0, "VarR8Round(3.5, 0)");
}

/* topic 586 (Wine oleaut32:vartest/vartype/olepicture): which types a VARIANT may hold, operators that must not
 * walk an operand they reject, Bool conversions, stacked "lt" picture headers */
static void test_variant_type_rules_586(void)
{
    VARIANT v, d, r;
    memset(&v, 0, sizeof v); memset(&d, 0, sizeof d); VariantInit(&r);
    v.vt = VT_HRESULT;
    CHECK(VariantClear(&v) == DISP_E_BADVARTYPE, "VariantClear(VT_HRESULT)");
    v.vt = 15;
    CHECK(VariantClear(&v) == DISP_E_BADVARTYPE, "VariantClear(15)");
    v.vt = VT_BYREF | VT_NULL;
    CHECK(VariantClear(&v) == DISP_E_BADVARTYPE, "VariantClear(byref null)");
    v.vt = VT_I4 | VT_RESERVED;
    CHECK(VariantClear(&v) == DISP_E_BADVARTYPE, "VariantClear(reserved)");
    v.vt = VT_CLSID;
    CHECK(VariantCopy(&v, &v) == DISP_E_BADVARTYPE, "VariantCopy(clsid onto itself)");
    CHECK(VariantCopy(&d, &v) == DISP_E_BADVARTYPE, "VariantCopy(clsid)");
    CHECK(VariantClear(&v) == S_OK && v.vt == VT_EMPTY, "VariantClear(VT_CLSID)");
    v.vt = VT_I4; v.lVal = 7; d.vt = VT_LPSTR;
    CHECK(VariantCopy(&d, &v) == DISP_E_BADVARTYPE && d.vt == VT_LPSTR, "VariantCopy(bad destination)");
    memset(&d, 0, sizeof d);
    LONG n = 5;
    v.vt = VT_BYREF | VT_HRESULT; v.byref = &n;
    CHECK(VariantCopyInd(&d, &v) == E_INVALIDARG, "VariantCopyInd(byref hresult)");
    v.vt = VT_BYREF | VT_I4;
    CHECK(VariantCopyInd(&d, &v) == S_OK && d.vt == VT_I4 && d.lVal == 5, "VariantCopyInd(byref i4)");

    /* an array operand is refused before its value is looked at: the union holds a BSTR, not a SAFEARRAY */
    BSTR s = SysAllocString(L"12");
    VARIANT a, b;
    memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
    a.vt = VT_ARRAY | VT_BSTR; a.bstrVal = s;
    b.vt = VT_ARRAY | VT_BSTR; b.bstrVal = s;
    CHECK(VarSub(&a, &b, &r) == DISP_E_TYPEMISMATCH && r.vt == VT_EMPTY, "VarSub(array)");
    CHECK(VarAdd(&a, &b, &r) == DISP_E_TYPEMISMATCH, "VarAdd(array)");
    a.vt = VT_BYREF | VT_BSTR; b.vt = VT_BYREF | VT_BSTR;
    CHECK(VarSub(&a, &b, &r) == DISP_E_BADVARTYPE, "VarSub(byref)");
    a.vt = VT_ARRAY | VT_VECTOR | VT_I4; b.vt = a.vt;
    CHECK(VarSub(&a, &b, &r) == DISP_E_TYPEMISMATCH, "VarSub(array|vector): the array wins");
    a.vt = VT_UNKNOWN; a.llVal = 10000; b.vt = VT_I4; b.lVal = 3;   /* not a pointer: must not be AddRef'ed */
    CHECK(FAILED(VarMod(&a, &b, &r)), "VarMod(unknown with a number in the union)");
    a.vt = VT_VECTOR | VT_I4; b.vt = VT_VECTOR | VT_I4;
    CHECK(VarSub(&a, &b, &r) == DISP_E_BADVARTYPE, "VarSub(vector)");
    SysFreeString(s);

    ULONG u4 = 0; ULONG64 u8 = 0; DECIMAL dec;
    CHECK(VarUI4FromBool(VARIANT_TRUE, &u4) == S_OK && u4 == 0xFFFFFFFFu, "VarUI4FromBool(-1) = %#lx", u4);
    CHECK(VarUI8FromBool((VARIANT_BOOL)-32768, &u8) == S_OK && u8 == 0xFFFFFFFFFFFF8000ull, "VarUI8FromBool(-32768)");
    CHECK(VarUI4FromBool(5, &u4) == S_OK && u4 == 5, "VarUI4FromBool(5)");
    memset(&dec, 0x55, sizeof dec);
    CHECK(VarDecFromBool(5, &dec) == S_OK && dec.sign == 0x80 && dec.scale == 0 && dec.Hi32 == 0 && dec.Lo64 == 1, "VarDecFromBool(5) = -1");
    CHECK(VarDecFromBool(0, &dec) == S_OK && dec.sign == 0 && dec.Lo64 == 0, "VarDecFromBool(0)");

    /* OleLoadPicture: a zero-size "lt" header is the empty picture, also behind further headers; a bad size fails */
    for (int headers = 1; headers <= 3; headers++) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 8 * headers);
        DWORD *p = (DWORD *)GlobalLock(h);
        for (int i = 0; i < headers; i++) { memcpy(&p[2 * i], "lt\0\0", 4); p[2 * i + 1] = i == headers - 1 ? 0 : 8; }
        GlobalUnlock(h);
        IStream *stm = NULL; IPicture *pic = NULL; short type = -1;
        CreateStreamOnHGlobal(h, TRUE, &stm);
        HRESULT hr = OleLoadPicture(stm, 8 * headers, TRUE, &IID_IPicture, (void **)&pic);
        CHECK(hr == S_OK && pic, "OleLoadPicture(empty, %d headers) = %#lx", headers, hr);
        if (pic) { CHECK(IPicture_get_Type(pic, &type) == S_OK && type == PICTYPE_NONE, "empty picture type %d", type); IPicture_Release(pic); }
        IStream_Release(stm);
    }
    {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 12);
        DWORD *p = (DWORD *)GlobalLock(h);
        memcpy(p, "lt\0\0", 4); p[1] = 0x7FFFFFFF; p[2] = 0;   /* a size the stream does not have */
        GlobalUnlock(h);
        IStream *stm = NULL; IPicture *pic = (IPicture *)1;
        CreateStreamOnHGlobal(h, TRUE, &stm);
        CHECK(FAILED(OleLoadPicture(stm, 0, TRUE, &IID_IPicture, (void **)&pic)) && !pic, "OleLoadPicture(header with a huge size)");
        IStream_Release(stm);
    }
}

static void test_variant_ops_and_parse(void)
{
    VARIANT a, b, r;
    VariantInit(&a); VariantInit(&b); VariantInit(&r);
    a.vt = VT_I4; a.lVal = 20;
    b.vt = VT_I4; b.lVal = 6;

    CHECK(VarAdd(&a, &b, &r) == S_OK && r.vt == VT_I4 && r.lVal == 26, "VarAdd");
    CHECK(VarSub(&a, &b, &r) == S_OK && r.vt == VT_I4 && r.lVal == 14, "VarSub");
    CHECK(VarMul(&a, &b, &r) == S_OK && r.vt == VT_I4 && r.lVal == 120, "VarMul");
    CHECK(VarDiv(&a, &b, &r) == S_OK && r.vt == VT_R8 && fabs(r.dblVal - (20.0 / 6.0)) < 1e-9, "VarDiv");
    CHECK(VarIdiv(&a, &b, &r) == S_OK && r.vt == VT_I4 && r.lVal == 3, "VarIdiv");
    CHECK(VarMod(&a, &b, &r) == S_OK && r.vt == VT_I4 && r.lVal == 2, "VarMod");
    CHECK(VarPow(&b, &(VARIANT){ .vt = VT_I4, .lVal = 3 }, &r) == S_OK && r.vt == VT_R8 && r.dblVal == 216.0, "VarPow");
    CHECK(VarNeg(&a, &r) == S_OK && r.vt == VT_I4 && r.lVal == -20, "VarNeg");
    CHECK(VarAbs(&r, &r) == S_OK && r.vt == VT_I4 && r.lVal == 20, "VarAbs alias");

    VARIANT f; VariantInit(&f); f.vt = VT_R8; f.dblVal = -3.7;
    CHECK(VarFix(&f, &r) == S_OK && r.vt == VT_R8 && r.dblVal == -3.0, "VarFix");
    CHECK(VarInt(&f, &r) == S_OK && r.vt == VT_R8 && r.dblVal == -4.0, "VarInt");
    CHECK(VarRound(&f, 0, &r) == S_OK && r.vt == VT_R8 && r.dblVal == -4.0, "VarRound");

    /* Bitwise & 3-valued NULL logic */
    VARIANT t, fls, nul;
    VariantInit(&t); VariantInit(&fls); VariantInit(&nul);
    t.vt = VT_BOOL; t.boolVal = VARIANT_TRUE;
    fls.vt = VT_BOOL; fls.boolVal = VARIANT_FALSE;
    nul.vt = VT_NULL;
    CHECK(VarNot(&t, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_FALSE, "VarNot");
    CHECK(VarAnd(&nul, &fls, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_FALSE, "NULL And False = False");
    CHECK(VarOr(&nul, &t, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE, "NULL Or True = True");
    CHECK(VarXor(&t, &t, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_FALSE, "VarXor");
    CHECK(VarEqv(&t, &t, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE, "VarEqv");
    CHECK(VarImp(&t, &fls, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_FALSE, "VarImp");
    /* the operators' types: the arithmetic ones refuse unsigned integers, the integer ones work in I4 (I8 for an I8) */
    {
        VARIANT u, i4, rec;
        memset(&u, 0, sizeof u); memset(&i4, 0, sizeof i4); memset(&rec, 0, sizeof rec);
        u.vt = VT_UI4; u.ulVal = 0xFFFFFFFF; i4.vt = VT_I4; i4.lVal = 7; rec.vt = VT_RECORD;
        CHECK(VarSub(&u, &i4, &r) == DISP_E_BADVARTYPE && VarSub(&nul, &u, &r) == DISP_E_BADVARTYPE, "VarSub(UI4)");
        CHECK(VarSub(&i4, &rec, &r) == DISP_E_TYPEMISMATCH && VarSub(&rec, &i4, &r) == DISP_E_TYPEMISMATCH, "VarSub(record)");
        CHECK(FAILED(VarMul(&u, &i4, &r)) && FAILED(VarAdd(&i4, &u, &r)), "VarMul, VarAdd(UI4)");
        CHECK(VarAnd(&u, &i4, &r) == S_OK && r.vt == VT_I4 && r.lVal == 7, "VarAnd(UI4) is an I4");
        CHECK(VarIdiv(&i4, &u, &r) == S_OK && r.vt == VT_I4 && r.lVal == -7, "VarIdiv(UI4): its bits as an I4");
        CHECK(VarOr(&nul, &u, &r) == S_OK && r.vt == VT_I4 && r.lVal == -1, "NULL Or 0xFFFFFFFF = -1");
        u.vt = VT_I8; u.llVal = 0x100000000LL;
        CHECK(VarOr(&u, &i4, &r) == S_OK && r.vt == VT_I8 && r.llVal == 0x100000007LL, "VarOr(I8)");
        u.vt = VT_UI8;
        CHECK(VarOr(&u, &i4, &r) == DISP_E_OVERFLOW, "VarOr(UI8 beyond I4)");
        i4.vt = VT_INT; u.vt = VT_I8;
        CHECK(VarAnd(&u, &i4, &r) == DISP_E_TYPEMISMATCH, "VarAnd(I8, INT)");   /* Windows 11, p3_com_oleaut_451:448 */
        u.vt = VT_VARIANT; i4.vt = VT_I4;
        CHECK(VarMod(&u, &i4, &r) == DISP_E_TYPEMISMATCH, "VarMod(VT_VARIANT)");
    }

    /* VarCat & VarCmp */
    VARIANT s1, s2;
    VariantInit(&s1); VariantInit(&s2);
    s1.vt = VT_BSTR; s1.bstrVal = SysAllocString(L"Hello ");
    s2.vt = VT_BSTR; s2.bstrVal = SysAllocString(L"World");
    CHECK(VarCat(&s1, &s2, &r) == S_OK && r.vt == VT_BSTR && wcscmp(r.bstrVal, L"Hello World") == 0, "VarCat");
    VariantClear(&r); VariantClear(&s1); VariantClear(&s2);
    CHECK(VarCmp(&a, &b, 0x409, 0) == VARCMP_GT, "VarCmp GT");
    CHECK(VarCmp(&a, &nul, 0x409, 0) == VARCMP_NULL, "VarCmp NULL");

    /* VarParseNumFromStr + VarNumFromParseNum */
    NUMPARSE np;
    BYTE digs[64];
    memset(&np, 0, sizeof(np));
    np.cDig = 64;
    np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L"  -1,234.50 ", 0x409, 0, &np, digs) == S_OK, "VarParseNumFromStr");
    CHECK((np.dwOutFlags & NUMPRS_NEG) && (np.dwOutFlags & NUMPRS_THOUSANDS) && (np.dwOutFlags & NUMPRS_DECIMAL), "VarParseNumFromStr flags");
    VariantInit(&r);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8, &r) == S_OK && r.vt == VT_R8 && fabs(r.dblVal - (-1234.5)) < 1e-9, "VarNumFromParseNum R8");

    memset(&np, 0, sizeof(np));
    np.cDig = 64;
    np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L"&H1A", 0x409, 0, &np, digs) == S_OK, "VarParseNumFromStr hex");
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, &r) == S_OK && r.vt == VT_I4 && r.lVal == 0x1A, "VarNumFromParseNum hex = %ld", (long)r.lVal);

    /* VectorFromBstr / BstrFromVector / SetOaNoCache */
    BSTR orig = SysAllocString(L"Titania451");
    SAFEARRAY *psa = NULL;
    BSTR back = NULL;
    CHECK(VectorFromBstr(orig, &psa) == S_OK && psa != NULL, "VectorFromBstr");
    CHECK(BstrFromVector(psa, &back) == S_OK && back != NULL && wcscmp(back, orig) == 0, "BstrFromVector roundtrip");
    SafeArrayDestroy(psa);
    SysFreeString(orig);
    SysFreeString(back);
    {
        typedef void (WINAPI *sonc_t)(void);
        sonc_t sonc = (sonc_t)GetProcAddress(GetModuleHandleA("oleaut32.dll"), "SetOaNoCache");
        CHECK(sonc != NULL, "SetOaNoCache export");
        if (sonc) sonc();
    }
}

static void test_udate_and_format(void)
{
    UDATE ud;
    memset(&ud, 0, sizeof(ud));
    ud.st.wYear = 2024;
    ud.st.wMonth = 2;
    ud.st.wDay = 29;
    ud.st.wHour = 14;
    ud.st.wMinute = 30;
    ud.st.wSecond = 45;
    DATE dt = 0;
    CHECK(VarDateFromUdate(&ud, 0, &dt) == S_OK, "VarDateFromUdate");
    UDATE ud2;
    memset(&ud2, 0, sizeof(ud2));
    CHECK(VarUdateFromDate(dt, 0, &ud2) == S_OK, "VarUdateFromDate");
    CHECK(ud2.st.wYear == 2024 && ud2.st.wMonth == 2 && ud2.st.wDay == 29 &&
          ud2.st.wHour == 14 && ud2.st.wMinute == 30 && ud2.st.wSecond == 45 && ud2.wDayOfYear == 60,
          "UDATE roundtrip y=%u m=%u d=%u doy=%u", ud2.st.wYear, ud2.st.wMonth, ud2.st.wDay, ud2.wDayOfYear);

    /* Day rollover: Jan 32 -> Feb 1 */
    UDATE roll;
    memset(&roll, 0, sizeof(roll));
    roll.st.wYear = 2025; roll.st.wMonth = 1; roll.st.wDay = 32;
    DATE dt_roll = 0;
    CHECK(VarDateFromUdateEx(&roll, 0x409, 0, &dt_roll) == S_OK && VarUdateFromDate(dt_roll, 0, &ud2) == S_OK &&
          ud2.st.wMonth == 2 && ud2.st.wDay == 1, "VarDateFromUdateEx rollover");

    BSTR mn = NULL, wn = NULL;
    CHECK(VarMonthName(3, FALSE, 0, &mn) == S_OK && mn && wcslen(mn) >= 3, "VarMonthName");
    SysFreeString(mn);
    CHECK(VarWeekdayName(1, TRUE, 1, 0, &wn) == S_OK && wn && wcslen(wn) >= 2, "VarWeekdayName");
    SysFreeString(wn);
    LPOLESTR *alt = (LPOLESTR *)0x1;
    CHECK(GetAltMonthNames(0x409, &alt) == S_OK && alt == NULL, "GetAltMonthNames");

    WCHAR dec_sep[8] = L".", thou_sep[8] = L",", cur_dec[8] = L".";
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec_sep, 8);
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, thou_sep, 8);
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SMONDECIMALSEP, cur_dec, 8);
    WCHAR exp_num[32], exp_pct[32], exp_cur[32];
    wsprintfW(exp_num, L"1%ls234%ls57", thou_sep, dec_sep);
    wsprintfW(exp_pct, L"25%ls6%%", dec_sep);
    wsprintfW(exp_cur, L"12%ls50", cur_dec);

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_R8;
    v.dblVal = 1234.567;
    BSTR out = NULL;
    CHECK(VarFormatNumber(&v, 2, -1, 0, -1, 0, &out) == S_OK && out && wcsstr(out, exp_num) != NULL, "VarFormatNumber got=%ls exp=%ls", out ? out : L"(null)", exp_num);
    SysFreeString(out);
    v.dblVal = 0.256;
    CHECK(VarFormatPercent(&v, 1, -1, 0, 0, 0, &out) == S_OK && out && wcscmp(out, exp_pct) == 0, "VarFormatPercent got=%ls exp=%ls", out ? out : L"(null)", exp_pct);
    SysFreeString(out);
    v.dblVal = -12.5;
    CHECK(VarFormatCurrency(&v, 2, -1, -1, 0, 0, &out) == S_OK && out && wcschr(out, L'(') != NULL && wcsstr(out, exp_cur) != NULL, "VarFormatCurrency got=%ls exp=%ls", out ? out : L"(null)", exp_cur);
    SysFreeString(out);

    VARIANT dv; VariantInit(&dv); dv.vt = VT_DATE; dv.date = dt;
    CHECK(VarFormatDateTime(&dv, 4, 0, &out) == S_OK && out && wcscmp(out, L"14:30") == 0, "VarFormatDateTime ShortTime");
    SysFreeString(out);
    CHECK(VarFormat(&dv, L"yyyy-mm-dd hh:nn:ss", 0, 0, 0, &out) == S_OK && out && wcscmp(out, L"2024-02-29 14:30:45") == 0, "VarFormat date");
    SysFreeString(out);

    BYTE tok[128];
    int actual = 0;
    CHECK(VarTokenizeFormatString(L"0.00", tok, sizeof(tok), 0, 0, 0x409, &actual) == S_OK && actual > 0, "VarTokenizeFormatString");
    v.dblVal = 7.5;
    CHECK(VarFormatFromTokens(&v, NULL, tok, 0, &out, 0x409) == S_OK && out && wcscmp(out, L"7.50") == 0, "VarFormatFromTokens");
    SysFreeString(out);
}

static void test_ole_font_picture_typelib(void)
{
    /* OleCreateFontIndirect */
    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = L"Arial";
    fd.cySize.int64 = 120000; /* 12pt */
    fd.sWeight = 700;
    fd.fItalic = TRUE;
    IFont *font = NULL;
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font) == S_OK && font != NULL, "OleCreateFontIndirect");
    if (font) {
        BSTR fn = NULL;
        BOOL bold = FALSE;
        HFONT hf = NULL;
        CHECK(IFont_get_Name(font, &fn) == S_OK && fn && wcscmp(fn, L"Arial") == 0, "IFont::get_Name");
        SysFreeString(fn);
        CHECK(IFont_get_Bold(font, &bold) == S_OK && bold == TRUE, "IFont::get_Bold");
        CHECK(IFont_get_hFont(font, &hf) == S_OK && hf != NULL, "IFont::get_hFont");
        IFont *cloned = NULL;
        CHECK(IFont_Clone(font, &cloned) == S_OK && cloned != NULL && IFont_IsEqual(font, cloned) == S_OK, "IFont::Clone/IsEqual");
        if (cloned) IFont_Release(cloned);
        IFont_Release(font);
    }

    /* Build a minimal 2x2 24-bit BMP in memory and test OleLoadPicture / OleSavePictureFile / OleLoadPictureFile */
    uint8_t bmp[14 + 40 + 16];
    memset(bmp, 0, sizeof(bmp));
    bmp[0] = 'B'; bmp[1] = 'M';
    *(uint32_t *)(bmp + 2) = sizeof(bmp);
    *(uint32_t *)(bmp + 10) = 54;
    *(uint32_t *)(bmp + 14) = 40;
    *(int32_t  *)(bmp + 18) = 2; /* width */
    *(int32_t  *)(bmp + 22) = 2; /* height */
    *(uint16_t *)(bmp + 26) = 1;
    *(uint16_t *)(bmp + 28) = 24;
    *(uint32_t *)(bmp + 34) = 16;
    bmp[54] = 0xFF; /* blue pixel */

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(bmp));
    void *ptr = GlobalLock(hg);
    memcpy(ptr, bmp, sizeof(bmp));
    GlobalUnlock(hg);
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    IPicture *pic = NULL;
    CHECK(OleLoadPicture(stm, (LONG)sizeof(bmp), FALSE, &IID_IPicture, (void **)&pic) == S_OK && pic != NULL, "OleLoadPicture BMP");
    IStream_Release(stm);
    if (pic) {
        SHORT ptype = 0;
        OLE_XSIZE_HIMETRIC pw = 0;
        OLE_YSIZE_HIMETRIC ph = 0;
        CHECK(IPicture_get_Type(pic, &ptype) == S_OK && ptype == PICTYPE_BITMAP, "IPicture::get_Type");
        CHECK(IPicture_get_Width(pic, &pw) == S_OK && pw > 0, "IPicture::get_Width");
        CHECK(IPicture_get_Height(pic, &ph) == S_OK && ph > 0, "IPicture::get_Height");

        IDispatch *pdisp = NULL;
        CHECK(IPicture_QueryInterface(pic, &IID_IDispatch, (void **)&pdisp) == S_OK && pdisp != NULL, "IPicture QI IDispatch");
        if (pdisp) {
            WCHAR tmpdir[MAX_PATH], picpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            wsprintfW(picpath, L"%sp3_451_test.bmp", tmpdir);
            BSTR bp = SysAllocString(picpath);
            CHECK(OleSavePictureFile(pdisp, bp) == S_OK, "OleSavePictureFile");
            VARIANT vpath; VariantInit(&vpath); vpath.vt = VT_BSTR; vpath.bstrVal = bp;
            IDispatch *pdisp2 = NULL;
            CHECK(OleLoadPictureFile(vpath, &pdisp2) == S_OK && pdisp2 != NULL, "OleLoadPictureFile");
            if (pdisp2) IDispatch_Release(pdisp2);
            IPicture *pic3 = NULL;
            CHECK(OleLoadPicturePath(picpath, NULL, 0, 0, &IID_IPicture, (void **)&pic3) == S_OK && pic3 != NULL, "OleLoadPicturePath");
            if (pic3) IPicture_Release(pic3);
            DeleteFileW(picpath);
            SysFreeString(bp);
            IDispatch_Release(pdisp);
        }
        IPicture_Release(pic);
    }

    /* OleCreatePropertyFrameIndirect */
    OCPFIPARAMS ocp;
    memset(&ocp, 0, sizeof(ocp));
    ocp.cbStructSize = sizeof(ocp);
    ocp.lpszCaption = L"Props";
    CHECK(OleCreatePropertyFrameIndirect(&ocp) == S_OK, "OleCreatePropertyFrameIndirect");

    /* CreateDispTypeInfo + Invoke */
    PARAMDATA pdata[2] = { { L"a", VT_I4 }, { L"b", VT_I4 } };
    METHODDATA mdata[1] = { { L"AddBias", pdata, 100, 0, CC_STDCALL, 2, DISPATCH_METHOD, VT_I4 } };
    INTERFACEDATA idata = { mdata, 1 };
    ITypeInfo *dti = NULL;
    CHECK(CreateDispTypeInfo(&idata, 0x409, &dti) == S_OK && dti != NULL, "CreateDispTypeInfo");
    if (dti) {
        LPOLESTR nm = L"AddBias";
        MEMBERID mid = -1;
        CHECK(ITypeInfo_GetIDsOfNames(dti, &nm, 1, &mid) == S_OK && mid == 100, "CreateDispTypeInfo GetIDsOfNames");
        TYPEATTR *ta = NULL;
        ITypeInfo *ifc = NULL;
        HREFTYPE ref = 9;
        CHECK(ITypeInfo_GetTypeAttr(dti, &ta) == S_OK && ta->typekind == TKIND_COCLASS && ta->cImplTypes == 1 && !ta->cFuncs, "CreateDispTypeInfo gives a coclass");
        if (ta) ITypeInfo_ReleaseTypeAttr(dti, ta);
        CHECK(ITypeInfo_GetRefTypeOfImplType(dti, 0, &ref) == S_OK && ref == 0, "its interface's HREFTYPE");
        CHECK(ITypeInfo_GetRefTypeOfImplType(dti, 1, &ref) == TYPE_E_ELEMENTNOTFOUND, "only one interface");
        CHECK(ITypeInfo_GetRefTypeInfo(dti, ref, &ifc) == S_OK && ifc, "its interface");
        if (ifc) {
            CHECK(ITypeInfo_GetTypeAttr(ifc, &ta) == S_OK && ta->typekind == TKIND_INTERFACE && ta->cFuncs, "the interface has the methods");
            ITypeInfo_ReleaseTypeAttr(ifc, ta);
            ITypeInfo_Release(ifc);
        }
        CalcObj obj = { &g_calc_vtbl, 50 };
        VARIANT args[2];
        VariantInit(&args[0]); VariantInit(&args[1]);
        args[0].vt = VT_I4; args[0].lVal = 7; /* arg 1 (b) */
        args[1].vt = VT_I4; args[1].lVal = 3; /* arg 0 (a) */
        DISPPARAMS dp = { args, NULL, 2, 0 };
        VARIANT res; VariantInit(&res);
        CHECK(ITypeInfo_Invoke(dti, &obj, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK &&
              res.vt == VT_I4 && res.lVal == 60, "CreateDispTypeInfo Invoke = %ld", (long)res.lVal);
        ITypeInfo_Release(dti);
    }

    /* CreateTypeLib2 -> SaveAllChanges -> LoadTypeLib roundtrip! */
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%sp3_451_test.tlb", tmpdir);
    ICreateTypeLib2 *ctl = NULL;
    CHECK(CreateTypeLib2(SYS_WIN32, tlbpath, &ctl) == S_OK && ctl != NULL, "CreateTypeLib2");
    if (ctl) {
        static const GUID lib_guid = { 0x45100001, 0x1234, 0x5678, { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x01 } };
        static const GUID ti_guid  = { 0x45100002, 0x1234, 0x5678, { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x02 } };
        CHECK(ICreateTypeLib2_SetName(ctl, L"TestLib451") == S_OK, "CTL SetName");
        CHECK(ICreateTypeLib2_SetGuid(ctl, &lib_guid) == S_OK, "CTL SetGuid");
        CHECK(ICreateTypeLib2_SetVersion(ctl, 2, 3) == S_OK, "CTL SetVersion");
        ICreateTypeInfo *cti = NULL;
        CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"ITest451", TKIND_INTERFACE, &cti) == S_OK && cti != NULL, "CTL CreateTypeInfo");
        if (cti) {
            ICreateTypeInfo_SetGuid(cti, &ti_guid);
            FUNCDESC fdesc;
            memset(&fdesc, 0, sizeof(fdesc));
            fdesc.memid = 1;
            fdesc.funckind = FUNC_PUREVIRTUAL;
            fdesc.invkind = INVOKE_FUNC;
            fdesc.callconv = CC_STDCALL;
            fdesc.elemdescFunc.tdesc.vt = VT_I4;
            CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fdesc) == S_OK, "CTI AddFuncDesc");
            LPOLESTR fnames[1] = { L"Ping" };
            CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fnames, 1) == S_OK, "CTI SetFuncAndParamNames");
            ICreateTypeInfo_LayOut(cti);
            ICreateTypeInfo_Release(cti);
        }
        CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "CTL SaveAllChanges");
        ICreateTypeLib2_Release(ctl);

        ITypeLib *loaded = NULL;
        CHECK(LoadTypeLib(tlbpath, &loaded) == S_OK && loaded != NULL, "LoadTypeLib roundtrip");
        if (loaded) {
            CHECK(ITypeLib_GetTypeInfoCount(loaded) == 1, "Loaded TypeInfoCount == 1");
            TLIBATTR *la = NULL;
            CHECK(ITypeLib_GetLibAttr(loaded, &la) == S_OK && la &&
                  IsEqualGUID(&la->guid, &lib_guid) && la->wMajorVerNum == 2 && la->wMinorVerNum == 3,
                  "Loaded TLIBATTR matches");
            if (la) ITypeLib_ReleaseTLibAttr(loaded, la);
            ITypeInfo *lti = NULL;
            CHECK(ITypeLib_GetTypeInfo(loaded, 0, &lti) == S_OK && lti != NULL, "Loaded GetTypeInfo(0)");
            if (lti) {
                BSTR tname = NULL;
                CHECK(ITypeInfo_GetDocumentation(lti, MEMBERID_NIL, &tname, NULL, NULL, NULL) == S_OK &&
                      tname && wcscmp(tname, L"ITest451") == 0, "Loaded TypeInfo name == ITest451");
                SysFreeString(tname);
                ITypeInfo_Release(lti);
            }
            ITypeLib_Release(loaded);
        }
        DeleteFileW(tlbpath);
    }
}

static void test_com_satellites(void)
{
    /* 1. olecli32 (C2: 64-bit LONG_PTR handles; H8: safe rejection of unregistered objects) */
    HMODULE h_olecli = LoadLibraryA("olecli32.dll");
    CHECK(h_olecli != NULL, "LoadLibrary olecli32");
    if (h_olecli) {
        typedef LONG (WINAPI *reg_t)(const char *, const char *, LONG, LONG_PTR *);
        typedef LONG (WINAPI *ren_t)(LONG_PTR, const char *);
        typedef LONG (WINAPI *op_t)(LONG_PTR);
        typedef BOOL (WINAPI *meta_t)(HDC);
        typedef LONG (WINAPI *qt_t)(void *, LONG *);
        typedef LONG (WINAPI *shn_t)(void *, const char *, const char *);
        reg_t reg = (reg_t)GetProcAddress(h_olecli, "OleRegisterClientDoc");
        ren_t ren = (ren_t)GetProcAddress(h_olecli, "OleRenameClientDoc");
        op_t  sav = (op_t)GetProcAddress(h_olecli, "OleSavedClientDoc");
        op_t  rev = (op_t)GetProcAddress(h_olecli, "OleRevokeClientDoc");
        meta_t meta = (meta_t)GetProcAddress(h_olecli, "OleIsDcMeta");
        qt_t qt = (qt_t)GetProcAddress(h_olecli, "OleQueryType");
        shn_t shn = (shn_t)GetProcAddress(h_olecli, "OleSetHostNames");
        CHECK(reg && ren && sav && rev && meta && qt && shn, "olecli32 exports");
        LONG_PTR lh = (LONG_PTR)(intptr_t)0xDEADBEEF12345678LL;
        CHECK(reg && reg("TestClass", "Doc1", 0, &lh) == 0 && lh > 0 && lh < 0x10000000, "OleRegisterClientDoc 64-bit handle");
        CHECK(ren && ren(lh, "Doc2") == 0, "OleRenameClientDoc");
        CHECK(sav && sav(lh) == 0, "OleSavedClientDoc");
        CHECK(rev && rev(lh) == 0, "OleRevokeClientDoc");
        CHECK(rev && rev(lh) != 0, "OleRevokeClientDoc twice fails");
        LONG otype = 0;
        CHECK(qt && qt((void *)(uintptr_t)0x1234, &otype) == 23 /* OLE_ERROR_OBJECT */, "OleQueryType rejects bogus ptr");
        CHECK(shn && shn((void *)(uintptr_t)0x1234, "A", "B") == 23 /* OLE_ERROR_OBJECT */, "OleSetHostNames rejects bogus ptr");
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(meta && meta(dc) == FALSE, "OleIsDcMeta memdc == FALSE");
        DeleteDC(dc);
        FreeLibrary(h_olecli);
    }

    /* 2. coml2 */
    HMODULE h_coml2 = LoadLibraryA("coml2.dll");
    CHECK(h_coml2 != NULL, "LoadLibrary coml2");
    if (h_coml2) {
        typedef HRESULT (WINAPI *clb_t)(HGLOBAL, BOOL, ILockBytes **);
        typedef HRESULT (WINAPI *ghg_t)(ILockBytes *, HGLOBAL *);
        typedef HRESULT (WINAPI *f2n_t)(const GUID *, WCHAR *);
        typedef HRESULT (WINAPI *n2f_t)(const WCHAR *, GUID *);
        clb_t clb = (clb_t)GetProcAddress(h_coml2, "CreateILockBytesOnHGlobal");
        ghg_t ghg = (ghg_t)GetProcAddress(h_coml2, "GetHGlobalFromILockBytes");
        f2n_t f2n = (f2n_t)GetProcAddress(h_coml2, "FmtIdToPropStgName");
        n2f_t n2f = (n2f_t)GetProcAddress(h_coml2, "PropStgNameToFmtId");
        CHECK(clb && ghg && f2n && n2f, "coml2 exports");
        ILockBytes *lb = NULL;
        HGLOBAL hg = NULL;
        CHECK(clb && clb(NULL, TRUE, &lb) == S_OK && lb != NULL, "coml2!CreateILockBytesOnHGlobal");
        if (lb) {
            CHECK(ghg && ghg(lb, &hg) == S_OK && hg != NULL, "coml2!GetHGlobalFromILockBytes");
            ILockBytes_Release(lb);
        }
        WCHAR psname[64];
        GUID g_in = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, g_out;
        memset(&g_out, 0, sizeof(g_out));
        CHECK(f2n && n2f && f2n(&g_in, psname) == S_OK && n2f(psname, &g_out) == S_OK && IsEqualGUID(&g_in, &g_out), "coml2 FmtId roundtrip");
        FreeLibrary(h_coml2);
    }

    /* 3. olesvr32 (C2: 64-bit LONG_PTR handles) */
    HMODULE h_olesvr = LoadLibraryA("olesvr32.dll");
    CHECK(h_olesvr != NULL, "LoadLibrary olesvr32");
    if (h_olesvr) {
        typedef LONG (WINAPI *rs_t)(const char *, void *, LONG_PTR *, HINSTANCE, LONG);
        typedef LONG (WINAPI *rsd_t)(LONG_PTR, const char *, void *, LONG_PTR *);
        typedef LONG (WINAPI *op_t)(LONG_PTR);
        typedef LONG (WINAPI *unb_t)(LONG_PTR, BOOL *);
        typedef LONG (WINAPI *ren_t)(LONG_PTR, const char *);
        rs_t rs = (rs_t)GetProcAddress(h_olesvr, "OleRegisterServer");
        rsd_t rsd = (rsd_t)GetProcAddress(h_olesvr, "OleRegisterServerDoc");
        op_t blk = (op_t)GetProcAddress(h_olesvr, "OleBlockServer");
        unb_t unb = (unb_t)GetProcAddress(h_olesvr, "OleUnblockServer");
        ren_t ren = (ren_t)GetProcAddress(h_olesvr, "OleRenameServerDoc");
        op_t revd = (op_t)GetProcAddress(h_olesvr, "OleRevokeServerDoc");
        op_t revs = (op_t)GetProcAddress(h_olesvr, "OleRevokeServer");
        CHECK(rs && rsd && blk && unb && ren && revd && revs, "olesvr32 exports");
        LONG_PTR ls = (LONG_PTR)(intptr_t)0xDEADBEEF11111111LL;
        LONG_PTR ld = (LONG_PTR)(intptr_t)0xDEADBEEF22222222LL;
        int dummy_srv = 1, dummy_doc = 2;
        BOOL more = TRUE;
        CHECK(rs && rs("SrvCls", &dummy_srv, &ls, NULL, 0) == 0 && ls > 0 && ls < 0x10000000, "OleRegisterServer 64-bit handle");
        CHECK(blk && blk(ls) == 0, "OleBlockServer");
        CHECK(unb && unb(ls, &more) == 0 && more == FALSE, "OleUnblockServer");
        CHECK(rsd && rsd(ls, "DocA", &dummy_doc, &ld) == 0 && ld > 0 && ld < 0x10000000, "OleRegisterServerDoc 64-bit handle");
        CHECK(ren && ren(ld, "DocB") == 0, "OleRenameServerDoc");
        CHECK(revd && revd(ld) == 0, "OleRevokeServerDoc");
        CHECK(revs && revs(ls) == 0, "OleRevokeServer");
        FreeLibrary(h_olesvr);
    }

    /* 4. iprop */
    HMODULE h_iprop = LoadLibraryA("iprop.dll");
    CHECK(h_iprop != NULL, "LoadLibrary iprop");
    if (h_iprop) {
        typedef HRESULT (WINAPI *pvc_t)(PROPVARIANT *, const PROPVARIANT *);
        typedef HRESULT (WINAPI *pvcl_t)(PROPVARIANT *);
        pvc_t pvc = (pvc_t)GetProcAddress(h_iprop, "PropVariantCopy");
        pvcl_t pvcl = (pvcl_t)GetProcAddress(h_iprop, "PropVariantClear");
        CHECK(pvc && pvcl, "iprop exports");
        PROPVARIANT s, d;
        memset(&s, 0, sizeof(s)); memset(&d, 0, sizeof(d));
        s.vt = VT_I4; s.lVal = 99;
        CHECK(pvc && pvc(&d, &s) == S_OK && d.vt == VT_I4 && d.lVal == 99, "iprop!PropVariantCopy");
        CHECK(pvcl && pvcl(&d) == S_OK && d.vt == VT_EMPTY, "iprop!PropVariantClear");
        FreeLibrary(h_iprop);
    }

    /* 5. olepro32 (Win11 26100 sweep102 fuzz.s102_com_proxy_misc.086/.145: 32-bit SysWOW64 only, absent on x64) */
    HMODULE h_olepro = LoadLibraryA("olepro32.dll");
#ifdef _WIN64
    CHECK(h_olepro == NULL, "olepro32 absent on Win11 x64");
#else
    CHECK(h_olepro != NULL, "LoadLibrary olepro32");
    if (h_olepro) {
        typedef HRESULT (WINAPI *otc_t)(OLE_COLOR, HPALETTE, COLORREF *);
        otc_t otc = (otc_t)GetProcAddress(h_olepro, "OleTranslateColor");
        COLORREF cr = 0;
        CHECK(otc && otc(0x00112233, NULL, &cr) == S_OK && cr == 0x00112233, "olepro32!OleTranslateColor");
        FreeLibrary(h_olepro);
    }
#endif

    /* 6. wintypes */
    HMODULE h_wintypes = LoadLibraryA("wintypes.dll");
    HMODULE h_combase = LoadLibraryA("combase.dll");
    CHECK(h_wintypes != NULL && h_combase != NULL, "LoadLibrary wintypes/combase");
    if (h_wintypes && h_combase) {
        typedef HRESULT (WINAPI *ro_con_t)(const WCHAR *, UINT16, BOOL *);
        typedef HRESULT (WINAPI *ro_ptn_t)(void *, DWORD *, void ***);
        typedef HRESULT (WINAPI *ro_rns_t)(void *, void *, DWORD, const void **, DWORD *, void ***, DWORD *, void ***);
        typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
        typedef const WCHAR *(WINAPI *wgsrb_t)(void *, UINT32 *);
        typedef HRESULT (WINAPI *wds_t)(void *);
        ro_con_t ro_con = (ro_con_t)GetProcAddress(h_wintypes, "RoIsApiContractMajorVersionPresent");
        ro_ptn_t ro_ptn = (ro_ptn_t)GetProcAddress(h_wintypes, "RoParseTypeName");
        ro_rns_t ro_rns = (ro_rns_t)GetProcAddress(h_wintypes, "RoResolveNamespace");
        wcs_t wcs = (wcs_t)GetProcAddress(h_combase, "WindowsCreateString");
        wgsrb_t wgsrb = (wgsrb_t)GetProcAddress(h_combase, "WindowsGetStringRawBuffer");
        wds_t wds = (wds_t)GetProcAddress(h_combase, "WindowsDeleteString");
        CHECK(ro_con && ro_ptn && ro_rns && wcs && wgsrb && wds, "wintypes exports");
        BOOL pres = FALSE;
        CHECK(ro_con && ro_con(L"Windows.Foundation.UniversalApiContract", 10, &pres) == S_OK && pres == TRUE, "RoIsApiContract present");
        CHECK(ro_con && ro_con(L"Windows.Foundation.UniversalApiContract", 99, &pres) == S_OK && pres == FALSE, "RoIsApiContract future");

        if (wcs && ro_ptn && wgsrb && wds) {
            const WCHAR *tn = L"Windows.Foundation.Collections.IMap`2<String, Windows.Foundation.Collections.IVector`1<Int32>>";
            void *hs = NULL;
            wcs(tn, (UINT32)wcslen(tn), &hs);
            DWORD nparts = 0;
            void **parts = NULL;
            CHECK(ro_ptn(hs, &nparts, &parts) == S_OK && nparts == 4 && parts != NULL, "RoParseTypeName count=%lu", (unsigned long)nparts);
            if (parts) {
                CHECK(wcscmp(wgsrb(parts[0], NULL), L"Windows.Foundation.Collections.IMap`2") == 0, "part0");
                CHECK(wcscmp(wgsrb(parts[1], NULL), L"String") == 0, "part1");
                CHECK(wcscmp(wgsrb(parts[2], NULL), L"Windows.Foundation.Collections.IVector`1") == 0, "part2");
                CHECK(wcscmp(wgsrb(parts[3], NULL), L"Int32") == 0, "part3");
                for (DWORD i = 0; i < nparts; i++) wds(parts[i]);
                CoTaskMemFree(parts);
            }
            wds(hs);

            /* Invalid generic syntax must fail (including L6 edge cases) */
            const WCHAR *bad_cases[] = { L"Bad.Type<Int32>", L"A..B", L"A.`1<Int32>", L".Leading", L"Trailing." };
            for (size_t bi = 0; bi < sizeof(bad_cases) / sizeof(bad_cases[0]); bi++) {
                wcs(bad_cases[bi], (UINT32)wcslen(bad_cases[bi]), &hs);
                CHECK(ro_ptn(hs, &nparts, &parts) == (HRESULT)0x80000011 /* RO_E_METADATA_INVALID_TYPE_FORMAT */, "RoParseTypeName rejects invalid[%zu]", bi);
                wds(hs);
            }

            /* RoResolveNamespace (H7 unpaired out-ptrs rejected) */
            const WCHAR *ns = L"Windows.Foundation";
            wcs(ns, (UINT32)wcslen(ns), &hs);
            DWORD nsubs = 0;
            void **subs = NULL;
            CHECK(ro_rns && ro_rns(hs, NULL, 0, NULL, &nsubs, NULL, NULL, NULL) == E_INVALIDARG, "RoResolveNamespace unpaired files");
            CHECK(ro_rns && ro_rns(hs, NULL, 0, NULL, NULL, &subs, NULL, NULL) == E_INVALIDARG, "RoResolveNamespace unpaired files2");
            CHECK(ro_rns && ro_rns(hs, NULL, 0, NULL, NULL, NULL, &nsubs, NULL) == E_INVALIDARG, "RoResolveNamespace unpaired subs");
            CHECK(ro_rns && ro_rns(hs, NULL, 0, NULL, NULL, NULL, &nsubs, &subs) == S_OK && nsubs >= 2 && subs != NULL, "RoResolveNamespace");
            if (subs) {
                for (DWORD i = 0; i < nsubs; i++) wds(subs[i]);
                CoTaskMemFree(subs);
            }
            wds(hs);
        }
    }
    if (h_wintypes) FreeLibrary(h_wintypes);
    if (h_combase) FreeLibrary(h_combase);

    /* 7. xolehlp (CDECL! + M6 transaction state/retaining codes) */
    HMODULE h_xolehlp = LoadLibraryA("xolehlp.dll");
    CHECK(h_xolehlp != NULL, "LoadLibrary xolehlp");
    if (h_xolehlp) {
        typedef HRESULT (__cdecl *dtc_t)(const char *, const char *, REFIID, DWORD, WORD, void *, void **);
        typedef HRESULT (__cdecl *dtcexa_t)(const char *, const char *, REFIID, DWORD, void *, void **);
        typedef HRESULT (__cdecl *dtcexw_t)(const WCHAR *, const WCHAR *, REFIID, DWORD, void *, void **);
        typedef struct ITxVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *Commit)(void *, BOOL, DWORD, DWORD);
            HRESULT (STDMETHODCALLTYPE *Abort)(void *, void *, BOOL, BOOL);
            HRESULT (STDMETHODCALLTYPE *GetTransactionInfo)(void *, void *);
        } ITxVtbl;
        typedef struct ITxDispVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *GetOptionsObject)(void *, void **);
            HRESULT (STDMETHODCALLTYPE *BeginTransaction)(void *, IUnknown *, LONG, ULONG, void *, void **);
        } ITxDispVtbl;
        dtc_t dtc = (dtc_t)GetProcAddress(h_xolehlp, "DtcGetTransactionManager");
        dtcexa_t dtca = (dtcexa_t)GetProcAddress(h_xolehlp, "DtcGetTransactionManagerExA");
        dtcexw_t dtcw = (dtcexw_t)GetProcAddress(h_xolehlp, "DtcGetTransactionManagerExW");
        CHECK(dtc && dtca && dtcw, "xolehlp exports");
        static const GUID IID_ITxDisp = { 0x3A6AD9E1, 0x23B9, 0x11CF, { 0xAD,0x60,0x00,0xAA,0x00,0xA7,0x4C,0xCD } };
        IUnknown *disp = NULL;
        CHECK(dtc && dtc(NULL, NULL, &IID_ITxDisp, 0, 0, NULL, (void **)&disp) == S_OK && disp != NULL, "DtcGetTransactionManager");
        if (disp) {
            ITxDispVtbl *dv = *(ITxDispVtbl **)disp;
            void *tx = NULL;
            CHECK(dv->BeginTransaction(disp, NULL, 0x1000, 0, NULL, &tx) == S_OK && tx != NULL, "DTC BeginTransaction");
            if (tx) {
                ITxVtbl *tv = *(ITxVtbl **)tx;
                CHECK(tv->Commit(tx, TRUE, 0, 0) == (HRESULT)0x8004D00F, "DTC Commit(fRetaining=TRUE) == XACT_E_NOTSUPPORTED");
                CHECK(tv->Commit(tx, FALSE, 0, 0) == S_OK, "DTC Commit(FALSE)");
                CHECK(tv->Commit(tx, FALSE, 0, 0) == (HRESULT)0x8004D00E, "DTC double Commit == XACT_E_NOTRANSACTION");
                tv->Release(tx);
            }
            IUnknown_Release(disp);
        }
        disp = NULL;
        CHECK(dtca && dtca(NULL, NULL, &IID_ITxDisp, 0, NULL, (void **)&disp) == S_OK && disp != NULL, "DtcGetTransactionManagerExA");
        if (disp) IUnknown_Release(disp);
        disp = NULL;
        CHECK(dtcw && dtcw(NULL, NULL, &IID_ITxDisp, 0, NULL, (void **)&disp) == S_OK && disp != NULL, "DtcGetTransactionManagerExW");
        if (disp) IUnknown_Release(disp);
        FreeLibrary(h_xolehlp);
    }

    /* 8. actxprxy */
    HMODULE h_actx = LoadLibraryA("actxprxy.dll");
    CHECK(h_actx != NULL, "LoadLibrary actxprxy");
    if (h_actx) {
        typedef void (WINAPI *gpdi_t)(const void ***, const CLSID **);
        gpdi_t gpdi = (gpdi_t)GetProcAddress(h_actx, "GetProxyDllInfo");
        const void **pfi = NULL;
        const CLSID *pclsid = NULL;
        CHECK(gpdi != NULL, "actxprxy!GetProxyDllInfo");
        if (gpdi) {
            gpdi(&pfi, &pclsid);
            CHECK(pfi != NULL && pclsid != NULL, "GetProxyDllInfo outputs non-NULL");
        }
        FreeLibrary(h_actx);
    }

    /* 9. mtxdm (CDECL!) */
    HMODULE h_mtx = LoadLibraryA("mtxdm.dll");
    CHECK(h_mtx != NULL, "LoadLibrary mtxdm");
    if (h_mtx) {
        typedef HRESULT (__cdecl *gdm_t)(IUnknown **);
        gdm_t gdm = (gdm_t)GetProcAddress(h_mtx, "GetDispenserManager");
        IUnknown *dm = NULL;
        CHECK(gdm && gdm(&dm) == S_OK && dm != NULL, "mtxdm!GetDispenserManager");
        if (dm) IUnknown_Release(dm);
        FreeLibrary(h_mtx);
    }

    /* 10. rometadata (C3 full 62-method IMetaDataImport vtable, H1 size cap, H3 uninit [out] VARIANT) */
    HMODULE h_romd = LoadLibraryA("rometadata.dll");
    CHECK(h_romd != NULL, "LoadLibrary rometadata");
    if (h_romd) {
        typedef HRESULT (WINAPI *mdgd_t)(REFCLSID, REFIID, void **);
        typedef struct IMDDExVtbl {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *DefineScope)(void *, REFCLSID, DWORD, REFIID, IUnknown **);
            HRESULT (STDMETHODCALLTYPE *OpenScope)(void *, const WCHAR *, DWORD, REFIID, IUnknown **);
            HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, REFIID, IUnknown **);
            HRESULT (STDMETHODCALLTYPE *SetOption)(void *, REFGUID, const VARIANT *);
            HRESULT (STDMETHODCALLTYPE *GetOption)(void *, REFGUID, VARIANT *);
        } IMDDExVtbl;
        mdgd_t mdgd = (mdgd_t)GetProcAddress(h_romd, "MetaDataGetDispenser");
        static const GUID CLSID_CMD = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
        static const GUID IID_MDDEx = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
        static const GUID IID_MDImp = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };
        static const GUID OPT_KEY   = { 0x45101111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
        IUnknown *disp = NULL;
        CHECK(mdgd && mdgd(&CLSID_CMD, &IID_MDDEx, (void **)&disp) == S_OK && disp != NULL, "rometadata!MetaDataGetDispenser");
        if (disp) {
            IMDDExVtbl *dv = *(IMDDExVtbl **)disp;
            /* H3: GetOption on garbage-filled [out] VARIANT */
            VARIANT vin; VariantInit(&vin); vin.vt = VT_I4; vin.lVal = 451;
            CHECK(dv->SetOption(disp, &OPT_KEY, &vin) == S_OK, "RoMD SetOption");
            VARIANT vout;
            memset(&vout, 0xCC, sizeof(vout));
            CHECK(dv->GetOption(disp, &OPT_KEY, &vout) == S_OK && vout.vt == VT_I4 && vout.lVal == 451, "RoMD GetOption uninit [out]");

            /* H1: OpenScopeOnMemory rejects huge cbData cleanly */
            IUnknown *imp = NULL;
            BYTE tiny[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECK(dv->OpenScopeOnMemory(disp, tiny, 0x10000000u, 0, &IID_MDImp, &imp) == (HRESULT)0x8013110E && imp == NULL, "RoMD OpenScopeOnMemory huge cap");

            /* C3: DefineScope -> call IMetaDataImport slots 9, 10, 11, 61, 64 */
            CHECK(dv->DefineScope(disp, &CLSID_CMD, 0, &IID_MDImp, &imp) == S_OK && imp != NULL, "RoMD DefineScope");
            if (imp) {
                void **vtbl = *(void ***)imp;
                typedef HRESULT (STDMETHODCALLTYPE *find_td_t)(void *, const WCHAR *, uint32_t, uint32_t *);
                typedef HRESULT (STDMETHODCALLTYPE *get_scope_t)(void *, WCHAR *, ULONG, ULONG *, GUID *);
                typedef HRESULT (STDMETHODCALLTYPE *get_mod_t)(void *, uint32_t *);
                typedef BOOL    (STDMETHODCALLTYPE *is_valid_t)(void *, uint32_t);
                typedef HRESULT (STDMETHODCALLTYPE *is_global_t)(void *, uint32_t, int *);
                uint32_t td = 99, mod = 0;
                WCHAR sname[64] = { 0 };
                ULONG slen = 0;
                GUID mvid = { 0 };
                int glob = -1;
                CHECK(((find_td_t)vtbl[9])(imp, L"Missing", 0, &td) == (HRESULT)0x80131130 && td == 0, "IMetaDataImport[9] FindTypeDefByName");
                CHECK(((get_scope_t)vtbl[10])(imp, sname, 64, &slen, &mvid) == S_OK && slen > 1 && sname[0] != 0, "IMetaDataImport[10] GetScopeProps");
                CHECK(((get_mod_t)vtbl[11])(imp, &mod) == S_OK && mod == 0x00000001u, "IMetaDataImport[11] GetModuleFromScope");
                CHECK(((is_valid_t)vtbl[61])(imp, 0x00000001u) == TRUE, "IMetaDataImport[61] IsValidToken(mod)==TRUE");
                CHECK(((is_valid_t)vtbl[61])(imp, 0x02009999u) == FALSE, "IMetaDataImport[61] IsValidToken(bad)==FALSE");
                CHECK(((is_global_t)vtbl[64])(imp, 0x00000001u, &glob) == S_OK && glob == 0, "IMetaDataImport[64] IsGlobal");
                IUnknown_Release(imp);
            }
            IUnknown_Release(disp);
        }
        FreeLibrary(h_romd);
    }
}

static void test_round2_regressions(void)
{
    /* C4: VarParseNumFromStr / Var*FromStr leading fractional zeros */
    {
        NUMPARSE np;
        BYTE digs[64];
        memset(&np, 0, sizeof(np));
        np.cDig = 64;
        np.dwInFlags = NUMPRS_STD;
        CHECK(VarParseNumFromStr(L"0.05", 0x409, 0, &np, digs) == S_OK &&
              np.cDig == 1 && digs[0] == 5 && np.nPwr10 == -2,
              "C4 VarParseNumFromStr(0.05) cDig=%d d0=%u pwr=%d", np.cDig, digs[0], np.nPwr10);
        float r4 = 0;
        double r8 = 0;
        SHORT i2 = -1;
        CHECK(VarR4FromStr(L"0.05", 0x409, 0, &r4) == S_OK && fabsf(r4 - 0.05f) < 1e-6f, "C4 VarR4FromStr(0.05) = %f", r4);
        CHECK(VarR8FromStr(L"0.00025", 0x409, 0, &r8) == S_OK && fabs(r8 - 0.00025) < 1e-9, "C4 VarR8FromStr(0.00025) = %.8f", r8);
        CHECK(VarI2FromStr(L"0.09", 0x409, 0, &i2) == S_OK && i2 == 0, "C4 VarI2FromStr(0.09) = %d", (int)i2);
    }

    /* H6: VarNumFromParseNum bounds & negative hex into CY/DECIMAL */
    {
        NUMPARSE np;
        BYTE digs[8] = { 1, 0 };
        VARIANT r;
        VariantInit(&r);
        memset(&np, 0, sizeof(np));
        np.cDig = 2;
        np.nBaseShift = 99;
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, &r) == DISP_E_OVERFLOW, "H6 invalid nBaseShift=99");   /* Windows 11, p3_com_oleaut_451:1109/1112 */
        np.nBaseShift = 0;
        digs[0] = 15;
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, &r) == S_OK && r.vt == VT_I4 && r.lVal == 150, "H6 decimal digit 15");
        np.nBaseShift = 4;
        np.dwOutFlags = NUMPRS_NEG | NUMPRS_HEX_OCT;
        digs[0] = 1; digs[1] = 0;
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_CY, &r) == S_OK && r.vt == VT_CY && r.cyVal.int64 == -160000LL, "H6 neg hex -> CY");
        CHECK(VarNumFromParseNum(&np, digs, VTBIT_DECIMAL, &r) == S_OK && r.vt == VT_DECIMAL &&
              r.decVal.sign == DECIMAL_NEG && r.decVal.Lo64 == 16, "H6 neg hex -> DECIMAL");
    }

    /* M2, M3, L3, L4: VarAdd single DISPID_VALUE invoke, VT_UI8 > INT64_MAX, VarCyCmpR8 exactness, VarR8Pow, VarCat BOOL */
    {
        TestDisp td;
        memset(&td, 0, sizeof(td));
        td.lpVtbl = &g_td_vtbl;
        td.refs = 1;
        VariantInit(&td.val);
        td.val.vt = VT_BSTR;
        td.val.bstrVal = SysAllocString(L"Foo");
        VARIANT lhs, rhs, res;
        VariantInit(&lhs); VariantInit(&rhs); VariantInit(&res);
        lhs.vt = VT_DISPATCH; lhs.pdispVal = (IDispatch *)&td;
        rhs.vt = VT_BSTR; rhs.bstrVal = SysAllocString(L"Bar");
        CHECK(VarAdd(&lhs, &rhs, &res) == S_OK && res.vt == VT_BSTR && wcscmp(res.bstrVal, L"FooBar") == 0 && td.invoke_count == 1,
              "M2 VarAdd invokes DISPID_VALUE once (got %ld)", (long)td.invoke_count);
        VariantClear(&res);
        VariantClear(&rhs);
        VariantClear(&td.val);

        VARIANT u1, u2;
        VariantInit(&u1); VariantInit(&u2);
        u1.vt = VT_UI8; u1.ullVal = 0x8000000000000000ULL;
        u2.vt = VT_UI8; u2.ullVal = 5ULL;
        CHECK(FAILED(VarAdd(&u1, &u2, &res)), "VarAdd refuses VT_UI8, as on Windows");
        CY cymax = { .int64 = 0x7FFFFFFFFFFFFFFFLL };
        CHECK(VarCyCmpR8(cymax, 922337203685477.625) == VARCMP_LT, "M3 VarCyCmpR8 CY_MAX < 922337203685477.625");

        double p = 0;
        CHECK(VarR8Pow(-2.0, 0.5, &p) == E_INVALIDARG, "L3 VarR8Pow domain error == E_INVALIDARG");
        CHECK(VarR8Pow(0.0, -1.0, &p) == DISP_E_DIVBYZERO, "L3 VarR8Pow(0,-1) == DISP_E_DIVBYZERO");
        CHECK(VarR4CmpR8((float)NAN, 1.0) != VARCMP_EQ, "L3 VarR4CmpR8 NaN != EQ");

        VARIANT vb, vs;
        VariantInit(&vb); VariantInit(&vs);
        vb.vt = VT_BOOL; vb.boolVal = VARIANT_TRUE;
        vs.vt = VT_BSTR; vs.bstrVal = SysAllocString(L"!");
        CHECK(VarCat(&vb, &vs, &res) == S_OK && res.vt == VT_BSTR && wcscmp(res.bstrVal, L"True!") == 0,
              "L4 VarCat VT_BOOL = %ls", (res.vt == VT_BSTR && res.bstrVal) ? res.bstrVal : L"(null)");
        VariantClear(&res);
        VariantClear(&vs);
    }

    /* H2, M5, L5: VarFormat* large numbers, VT_NULL, iNumDig>99, quoted specifiers, VAR_TIMEVALUEONLY */
    {
        VARIANT v;
        BSTR out = NULL;
        VariantInit(&v);
        v.vt = VT_R8; v.dblVal = 1e300;
        CHECK(VarFormatNumber(&v, 2, -1, 0, 0, 0, &out) == S_OK && out && wcslen(out) > 300 && wcsstr(out, L"inf") == NULL,
              "H2 VarFormatNumber(1e300) len=%zu", out ? wcslen(out) : 0);
        SysFreeString(out); out = NULL;

        v.vt = VT_NULL;
        CHECK(VarFormatNumber(&v, 2, -1, 0, 0, 0, &out) == S_OK && out && out[0] == 0, "M5 VarFormatNumber(VT_NULL)");
        SysFreeString(out); out = NULL;

        v.vt = VT_I4; v.lVal = 42;
        CHECK(VarFormatNumber(&v, 100, -1, 0, 0, 0, &out) == E_INVALIDARG, "M5 VarFormatNumber iNumDig=100");
        v.vt = VT_R8; v.dblVal = 1.5;
        CHECK(VarFormat(&v, L"0.000000000000000000000000000000", 0, 0, 0, &out) == S_OK && out &&
              wcsstr(out, L"nan") == NULL && wcsstr(out, L"inf") == NULL, "H2 VarFormat 30 frac digits");
        SysFreeString(out); out = NULL;

        UDATE ud;
        memset(&ud, 0, sizeof(ud));
        ud.st.wYear = 2024; ud.st.wMonth = 5; ud.st.wDay = 1;
        DATE dt = 0;
        VarDateFromUdate(&ud, 0, &dt);
        v.vt = VT_DATE; v.date = dt;
        CHECK(VarFormat(&v, L"\"0\" yyyy", 0, 0, 0, &out) == S_OK && out && wcscmp(out, L"0 2024") == 0,
              "M5 VarFormat quoted spec = %ls", out ? out : L"(null)");
        SysFreeString(out); out = NULL;

        /* L5: VAR_TIMEVALUEONLY ignores invalid year */
        memset(&ud, 0, sizeof(ud));
        ud.st.wYear = 60000; ud.st.wHour = 6; ud.st.wMinute = 0; ud.st.wSecond = 0;
        CHECK(VarDateFromUdateEx(&ud, 0x409, VAR_TIMEVALUEONLY, &dt) == S_OK && fabs(dt - 0.25) < 1e-9, "L5 VAR_TIMEVALUEONLY");
    }

    /* C1, H9, H10, L1, L2, M7: Guest IFont/IPicture (no devirt), cbSizeofstruct, HFONT refcount, OleIconToCursor */
    {
        FONTDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.cbSizeofstruct = 4;
        fd.lpstrName = (LPOLESTR)L"Arial";   /* a NULL name is CTL_E_INVALIDPROPERTYVALUE on Windows */
        IFont *badf = NULL;
        CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&badf) == S_OK && badf, "H9 OleCreateFontIndirect ignores cbSizeofstruct");
        if (badf) IFont_Release(badf);

        fd.cbSizeofstruct = sizeof(fd);
        fd.lpstrName = L"Arial";
        fd.cySize.int64 = 120000;
        fd.sWeight = 700;
        fd.fItalic = TRUE;
        fd.sCharset = 1;
        IFont *font = NULL;
        CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font) == S_OK && font != NULL, "C1 OleCreateFontIndirect");
        if (font) {
            GuestFont gf = { &g_gf_vtbl, 1, 0 };
            CHECK(IFont_IsEqual(font, (IFont *)&gf) == S_OK && gf.calls >= 7, "C1 IFont::IsEqual calls guest vtable (calls=%ld)", (long)gf.calls);

            /* H10: AddRefHfont keeps HFONT alive across put_Name */
            HFONT hf = NULL;
            CHECK(IFont_get_hFont(font, &hf) == S_OK && hf != NULL, "H10 get_hFont");
            if (hf) {
                CHECK(IFont_AddRefHfont(font, hf) == S_OK, "H10 AddRefHfont");
                BSTR nn = SysAllocString(L"Courier New");
                CHECK(IFont_put_Name(font, nn) == S_OK, "H10 put_Name");
                SysFreeString(nn);
                LOGFONTW lf;
                memset(&lf, 0, sizeof(lf));
                CHECK(GetObjectW(hf, sizeof(lf), &lf) > 0, "H10 HFONT still alive while refcounted");
                CHECK(IFont_ReleaseHfont(font, hf) == S_OK, "H10 ReleaseHfont");
            }
            IFont_Release(font);
        }

        /* C1: Guest IPicture passed to OleSavePictureFile */
        GuestPic gp = { &g_gp_vtbl, 1, 0 };
        WCHAR tmpdir[MAX_PATH], gpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(gpath, L"%sp3_451_guestpic.bin", tmpdir);
        BSTR bpath = SysAllocString(gpath);
        CHECK(OleSavePictureFile((IDispatch *)&gp, bpath) == S_OK && gp.save_calls == 1,
              "C1 OleSavePictureFile invokes guest SaveAsFile (calls=%ld)", (long)gp.save_calls);
        DeleteFileW(gpath);
        SysFreeString(bpath);

        /* H9 & L2: OleCreatePictureIndirect size validation & PICTYPE_NONE handle == 0 */
        struct { UINT cbSizeofstruct; UINT picType; } min_pd = { 8, PICTYPE_NONE };
        IPicture *npic = NULL;
        min_pd.cbSizeofstruct = 4;
        CHECK(OleCreatePictureIndirect((PICTDESC *)&min_pd, &IID_IPicture, FALSE, (void **)&npic) == E_INVALIDARG, "H9 small PICTDESC");
        min_pd.cbSizeofstruct = 8;
        CHECK(OleCreatePictureIndirect((PICTDESC *)&min_pd, &IID_IPicture, FALSE, (void **)&npic) == S_OK && npic != NULL, "H9 8-byte PICTYPE_NONE");
        if (npic) {
            OLE_HANDLE h = (OLE_HANDLE)0x1234;
            CHECK(IPicture_get_Handle(npic, &h) == S_OK && h == 0, "L2 PICTYPE_NONE handle == 0");
            IPicture_Release(npic);
        }

        /* M7: OleIconToCursor returns NULL on invalid HICON */
        CHECK(OleIconToCursor(NULL, (HICON)(uintptr_t)0x1234) == NULL, "M7 OleIconToCursor invalid returns NULL");
    }

    /* C5 & H1: Malformed BMPs & hostile IStream::Read rejected cleanly */
    {
        uint8_t bad1[64];
        memset(bad1, 0, sizeof(bad1));
        bad1[0] = 'B'; bad1[1] = 'M';
        *(uint32_t *)(bad1 + 14) = 0xFFFFFFF8u; /* 32-bit wraparound biSize */
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(bad1));
        memcpy(GlobalLock(hg), bad1, sizeof(bad1)); GlobalUnlock(hg);
        IStream *s = NULL; IPicture *p = NULL;
        CreateStreamOnHGlobal(hg, TRUE, &s);
        CHECK(OleLoadPicture(s, sizeof(bad1), FALSE, &IID_IPicture, (void **)&p) != S_OK && p == NULL, "C5 bad biSize wrap");
        IStream_Release(s);

        uint8_t bad2[64];
        memset(bad2, 0, sizeof(bad2));
        bad2[0] = 'B'; bad2[1] = 'M';
        *(uint32_t *)(bad2 + 10) = 54;
        *(uint32_t *)(bad2 + 14) = 40;
        *(int32_t  *)(bad2 + 18) = 2;
        *(int32_t  *)(bad2 + 22) = (int32_t)0x80000000u; /* INT32_MIN height */
        *(uint16_t *)(bad2 + 26) = 1;
        *(uint16_t *)(bad2 + 28) = 24;
        hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(bad2));
        memcpy(GlobalLock(hg), bad2, sizeof(bad2)); GlobalUnlock(hg);
        CreateStreamOnHGlobal(hg, TRUE, &s);
        CHECK(OleLoadPicture(s, sizeof(bad2), FALSE, &IID_IPicture, (void **)&p) != S_OK && p == NULL, "C5 INT32_MIN height");
        IStream_Release(s);

        BadStream bs = { &g_bs_vtbl, 1 };
        CHECK(OleLoadPictureEx((IStream *)&bs, 100, FALSE, &IID_IPicture, 0, 0, 0, (void **)&p) != S_OK && p == NULL, "H1 hostile IStream::Read");
    }

    /* H3 & H4: DispTypeInfoImpl::Invoke uninit [out] VARIANT + VT_VARIANT param + NULL rgvarg */
    {
        PARAMDATA pdata[1] = { { L"v", VT_VARIANT } };
        METHODDATA mdata[1] = { { L"VarEcho", pdata, 200, 1, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 } };
        INTERFACEDATA idata = { mdata, 1 };
        ITypeInfo *dti = NULL;
        CHECK(CreateDispTypeInfo(&idata, 0x409, &dti) == S_OK && dti != NULL, "H4 CreateDispTypeInfo VT_VARIANT");
        if (dti) {
            CalcObj obj = { &g_calc_vtbl, 0 };
            DISPPARAMS bad_dp = { NULL, NULL, 1, 0 };
            VARIANT res;
            memset(&res, 0xCC, sizeof(res));
            CHECK(ITypeInfo_Invoke(dti, &obj, 200, DISPATCH_METHOD, &bad_dp, &res, NULL, NULL) == E_INVALIDARG, "H4 NULL rgvarg");

            VARIANT arg; VariantInit(&arg); arg.vt = VT_I4; arg.lVal = 21;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            memset(&res, 0xCC, sizeof(res)); /* uninitialized [out] VARIANT! */
            CHECK(ITypeInfo_Invoke(dti, &obj, 200, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK &&
                  res.vt == VT_I4 && res.lVal == 42, "H3+H4 uninit [out] + VT_VARIANT param = %ld", (long)res.lVal);
            ITypeInfo_Release(dti);
        }
    }

    /* H5: Empty CreateTypeLib2 -> LoadTypeLib round-trip */
    {
        WCHAR tmpdir[MAX_PATH], etlb[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(etlb, L"%sp3_451_empty.tlb", tmpdir);
        ICreateTypeLib2 *ctl = NULL;
        CHECK(CreateTypeLib2(SYS_WIN32, etlb, &ctl) == S_OK && ctl != NULL, "H5 empty CreateTypeLib2");
        if (ctl) {
            ICreateTypeLib2_SetName(ctl, L"EmptyLib451");
            CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "H5 empty SaveAllChanges");
            ICreateTypeLib2_Release(ctl);
            ITypeLib *loaded = NULL;
            CHECK(LoadTypeLib(etlb, &loaded) == S_OK && loaded != NULL && ITypeLib_GetTypeInfoCount(loaded) == 0,
                  "H5 empty LoadTypeLib roundtrip");
            if (loaded) ITypeLib_Release(loaded);
            DeleteFileW(etlb);
        }
    }
}

typedef struct AggOuter451 {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *inner;
} AggOuter451;

static HRESULT WINAPI agg_outer_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    AggOuter451 *o = (AggOuter451 *)iface;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        o->refs++;
        *ppv = o;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IDispatch) && o->inner)
        return IUnknown_QueryInterface(o->inner, riid, ppv);
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI agg_outer_addref(IUnknown *iface) { return (ULONG)++((AggOuter451 *)iface)->refs; }
static ULONG WINAPI agg_outer_release(IUnknown *iface) { return (ULONG)--((AggOuter451 *)iface)->refs; }
static const IUnknownVtbl g_agg_outer_vtbl = { agg_outer_qi, agg_outer_addref, agg_outer_release };

static void test_stddispatch_agg(void)
{
    INTERFACEDATA idata = { NULL, 0 };
    ITypeInfo *dti = NULL;
    CHECK(CreateDispTypeInfo(&idata, 0x409, &dti) == S_OK && dti != NULL, "H6 CreateDispTypeInfo");
    if (!dti) return;

    /* Non-aggregated refcount sanity */
    {
        IUnknown *inner = NULL;
        IDispatch *disp = NULL;
        UINT tic = 99;
        CHECK(CreateStdDispatch(NULL, &idata, dti, &inner) == S_OK && inner != NULL, "H6 non-agg CreateStdDispatch");
        if (inner) {
            CHECK(IUnknown_QueryInterface(inner, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL, "H6 non-agg QI IDispatch");
            if (disp) {
                CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK && tic == 1, "H6 non-agg GetTypeInfoCount");
                CHECK(IDispatch_Release(disp) == 1, "H6 non-agg IDispatch Release leaves ref 1");
            }
            CHECK(IUnknown_Release(inner) == 0, "H6 non-agg final Release -> 0");
        }
    }

    /* Aggregated: QI(inner, IID_IDispatch) must AddRef outer so IDispatch::Release balances outer->refs */
    {
        AggOuter451 outer = { &g_agg_outer_vtbl, 1, NULL };
        CHECK(CreateStdDispatch((IUnknown *)&outer, &outer, dti, &outer.inner) == S_OK && outer.inner != NULL, "H6 agg CreateStdDispatch");
        if (outer.inner) {
            for (int i = 0; i < 3; i++) {
                IDispatch *disp = NULL;
                UINT tic = 0;
                CHECK(IUnknown_QueryInterface(outer.inner, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL, "H6 agg QI IDispatch");
                CHECK(outer.refs == 2, "H6 agg QI IDispatch bumped outer refs to 2 (got %ld)", (long)outer.refs);
                if (disp) {
                    CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK && tic == 1, "H6 agg GetTypeInfoCount");
                    CHECK(IDispatch_Release(disp) == 1, "H6 agg IDispatch Release returned 1");
                    CHECK(outer.refs == 1, "H6 agg outer refs restored to 1 (got %ld)", (long)outer.refs);
                }
            }
            CHECK(IUnknown_Release(outer.inner) == 0, "H6 agg inner Release -> 0 (no inner ref leak)");
        }
    }

    ITypeInfo_Release(dti);

    /* L4: VarImp(VT_UI1(0), VT_NULL) -> VT_UI1(0xFF), not VT_I2(-1) */
    {
        VARIANT l, r, res;
        VariantInit(&l); VariantInit(&r); VariantInit(&res);
        V_VT(&l) = VT_UI1; V_UI1(&l) = 0;
        V_VT(&r) = VT_NULL;
        CHECK(VarImp(&l, &r, &res) == S_OK && V_VT(&res) == VT_UI1 && V_UI1(&res) == 0xFF,
              "L4 VarImp(VT_UI1(0), VT_NULL) -> vt=%u val=%u", V_VT(&res), V_UI1(&res));
        VariantClear(&res);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_var_conversions();
    test_dec_cy_r8_ops();
    test_variant_type_rules_586();
    test_variant_ops_and_parse();
    test_udate_and_format();
    test_ole_font_picture_typelib();
    test_com_satellites();
    test_round2_regressions();
    test_stddispatch_agg();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "P3_COM_OLEAUT_451 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("P3_COM_OLEAUT_451 OK\n");
    return 0;
}
