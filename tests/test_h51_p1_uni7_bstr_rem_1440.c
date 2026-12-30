/* Regression test for H51-UNI-07: canonical checked tt_alloc_bstr migration across 23 modules. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <olectl.h>
#include <urlmon.h>
#include <msxml6.h>
#include <msctf.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static int bstr_eq(BSTR b, const WCHAR *want)
{
    if (!b || !want) return 0;
    size_t wl = wcslen(want);
    return SysStringLen(b) == wl && wmemcmp(b, want, wl) == 0 && b[wl] == 0;
}

static void test_oleaut_bstr_bounds_and_conversions(void)
{
    /* Win32 BSTR 32-bit byte-length ABI bound: UINT32_MAX / 2 (0x7FFFFFFFu WCHARs). */
    BSTR ovf1 = SysAllocStringLen(L"abc", 0x80000000u);
    CHECK(ovf1 == NULL, "SysAllocStringLen(0x80000000u) should return NULL");
    BSTR ovf2 = SysAllocStringLen(NULL, 0xFFFFFFFFu);
    CHECK(ovf2 == NULL, "SysAllocStringLen(0xFFFFFFFFu) should return NULL");
    BSTR ovf3 = SysAllocStringLen(L"abc", 0x7FFFFFFFu);
    CHECK(ovf3 == NULL, "SysAllocStringLen(0x7FFFFFFFu) should fail OOM/bounds");

    /* Empty string vs NULL semantics. */
    BSTR empty = SysAllocStringLen(NULL, 0);
    CHECK(empty != NULL && SysStringLen(empty) == 0 && empty[0] == 0,
          "SysAllocStringLen(NULL, 0) must return non-NULL empty BSTR");
    SysFreeString(empty);

    CHECK(SysAllocString(NULL) == NULL, "SysAllocString(NULL) must return NULL");
    BSTR s = SysAllocString(L"");
    CHECK(s != NULL && SysStringLen(s) == 0 && s[0] == 0, "SysAllocString(\"\") empty BSTR");
    CHECK(SysReAllocString(&s, L"titania-bstr") != 0 && bstr_eq(s, L"titania-bstr"),
          "SysReAllocString to non-empty");
    CHECK(SysReAllocString(&s, L"") != 0 && s != NULL && SysStringLen(s) == 0,
          "SysReAllocString to empty");
    CHECK(SysReAllocString(&s, NULL) != 0 && s == NULL,
          "SysReAllocString(NULL) clears BSTR");

    /* VarBstrFrom* paths in oleaut32.cpp / oleaut32_var.cpp / oleaut32_num.cpp. */
    BSTR b = NULL;
    HRESULT hr = VarBstrFromI4(-42, 0x0409, 0, &b);
    CHECK(hr == S_OK && bstr_eq(b, L"-42"), "VarBstrFromI4(-42) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(b); b = NULL;

    hr = VarBstrFromR4(0.0f, 0x0409, 0, &b);
    CHECK(hr == S_OK && bstr_eq(b, L"0"), "VarBstrFromR4(0.0f) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(b); b = NULL;

    hr = VarBstrFromR8(1234.5, 0x0409, 0, &b);
    CHECK(hr == S_OK && bstr_eq(b, L"1234.5"), "VarBstrFromR8(1234.5) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(b); b = NULL;

    DECIMAL dec;
    memset(&dec, 0, sizeof dec);
    dec.scale = 2;
    dec.Lo64 = 12345;
    hr = VarBstrFromDec(&dec, 0x0409, 0, &b);
    CHECK(hr == S_OK && bstr_eq(b, L"123.45"), "VarBstrFromDec(123.45) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(b); b = NULL;

    hr = VarBstrFromDate(2.5, 0x0409, 0, &b);
    CHECK(hr == S_OK && b != NULL && SysStringLen(b) > 0, "VarBstrFromDate hr=0x%08lx", (unsigned long)hr);
    SysFreeString(b); b = NULL;

    /* IFont::get_Name -> oleaut32_ext.cpp std::basic_string<WCHAR> tt_alloc_bstr(data, size). */
    FONTDESC fd;
    memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = L"Segoe UI";
    fd.cySize.int64 = 120000;
    fd.sWeight = 400;
    IFont *font = NULL;
    hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font);
    CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (font) {
        hr = IFont_get_Name(font, &b);
        CHECK(hr == S_OK && bstr_eq(b, L"Segoe UI"), "IFont::get_Name hr=0x%08lx", (unsigned long)hr);
        SysFreeString(b); b = NULL;
        IFont_Release(font);
    }
}

static void test_msxml_chardata_bstr(void)
{
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "DOMDocument60 hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    BSTR src = SysAllocString(L"HelloWorld");
    IXMLDOMText *txt = NULL;
    hr = IXMLDOMDocument2_createTextNode(doc, src, &txt);
    SysFreeString(src);
    CHECK(hr == S_OK && txt != NULL, "createTextNode hr=0x%08lx", (unsigned long)hr);
    if (txt) {
        BSTR sub = NULL;
        hr = IXMLDOMText_substringData(txt, 5, 5, &sub);
        CHECK(hr == S_OK && bstr_eq(sub, L"World"), "substringData(5,5) hr=0x%08lx", (unsigned long)hr);
        SysFreeString(sub); sub = NULL;

        hr = IXMLDOMText_substringData(txt, 0, 0, &sub);
        CHECK(hr == S_FALSE && sub == NULL, "substringData(0,0) -> S_FALSE, NULL");

        IXMLDOMText *tail = NULL;
        hr = IXMLDOMText_splitText(txt, 5, &tail);
        CHECK(hr == S_OK && tail != NULL, "splitText(5) hr=0x%08lx", (unsigned long)hr);
        if (tail) {
            BSTR head_s = NULL, tail_s = NULL;
            CHECK(IXMLDOMText_get_data(txt, &head_s) == S_OK && bstr_eq(head_s, L"Hello"),
                  "splitText head == Hello");
            CHECK(IXMLDOMText_get_data(tail, &tail_s) == S_OK && bstr_eq(tail_s, L"World"),
                  "splitText tail == World");
            SysFreeString(head_s);
            SysFreeString(tail_s);
            IXMLDOMText_Release(tail);
        }
        IXMLDOMText_Release(txt);
    }
    IXMLDOMDocument2_Release(doc);
}

static void test_urlmon_and_opc_bstr(void)
{
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    CHECK(hUrl != NULL, "LoadLibrary(urlmon.dll)");
    if (hUrl) {
        typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
        fn_CreateUri pCreateUri = (fn_CreateUri)GetProcAddress(hUrl, "CreateUri");
        CHECK(pCreateUri != NULL, "GetProcAddress(CreateUri)");
        if (pCreateUri) {
            IUri *uri = NULL;
            HRESULT hr = pCreateUri(L"https://example.com/a/b?x=1", Uri_CREATE_CANONICALIZE, 0, &uri);
            CHECK(hr == S_OK && uri != NULL, "CreateUri hr=0x%08lx", (unsigned long)hr);
            if (uri) {
                BSTR host = NULL;
                hr = IUri_GetPropertyBSTR(uri, Uri_PROPERTY_HOST, &host, 0);
                CHECK(hr == S_OK && bstr_eq(host, L"example.com"), "IUri host hr=0x%08lx", (unsigned long)hr);
                SysFreeString(host);

                BSTR frag = NULL;
                hr = IUri_GetPropertyBSTR(uri, Uri_PROPERTY_FRAGMENT, &frag, 0);
                CHECK(hr == S_FALSE && frag != NULL && SysStringLen(frag) == 0,
                      "IUri missing fragment -> S_FALSE + empty BSTR");
                SysFreeString(frag);
                IUri_Release(uri);
            }
        }
    }

    /* IOpcFactory::CreatePartUri -> IOpcUri::GetRawUri (opcservices.cpp). */
    static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
    static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };
    typedef struct IOpcFactory_t IOpcFactory_t;
    typedef struct IOpcFactoryVtbl_t {
        HRESULT (WINAPI *QueryInterface)(IOpcFactory_t *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
        ULONG   (WINAPI *Release)(IOpcFactory_t *);
        HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, IUri **);
        HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IUri **);
    } IOpcFactoryVtbl_t;
    struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        IUri *part = NULL;
        hr = fac->lpVtbl->CreatePartUri(fac, L"/word/document.xml", &part);
        CHECK(hr == S_OK && part != NULL, "CreatePartUri hr=0x%08lx", (unsigned long)hr);
        if (part) {
            BSTR raw = NULL;
            hr = IUri_GetRawUri(part, &raw);
            CHECK(hr == S_OK && bstr_eq(raw, L"/word/document.xml"),
                  "IOpcUri::GetRawUri hr=0x%08lx", (unsigned long)hr);
            SysFreeString(raw);
            IUri_Release(part);
        }
        fac->lpVtbl->Release(fac);
    }
}

static void test_msctf_category_bstr(void)
{
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "LoadLibrary(msctf.dll)");
    if (!hCtf) return;
    typedef HRESULT (WINAPI *fn_TF_CreateCategoryMgr)(ITfCategoryMgr **);
    fn_TF_CreateCategoryMgr pCreate = (fn_TF_CreateCategoryMgr)GetProcAddress(hCtf, "TF_CreateCategoryMgr");
    CHECK(pCreate != NULL, "GetProcAddress(TF_CreateCategoryMgr)");
    if (!pCreate) return;

    ITfCategoryMgr *cat = NULL;
    HRESULT hr = pCreate(&cat);
    CHECK(hr == S_OK && cat != NULL, "TF_CreateCategoryMgr hr=0x%08lx", (unsigned long)hr);
    if (cat) {
        static const GUID kClsid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
        static const GUID kGuid  = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02 } };
        hr = ITfCategoryMgr_RegisterGUIDDescription(cat, &kClsid, &kGuid, L"H51-BSTR-Desc", 13);
        CHECK(hr == S_OK, "RegisterGUIDDescription hr=0x%08lx", (unsigned long)hr);
        BSTR desc = NULL;
        hr = ITfCategoryMgr_GetGUIDDescription(cat, &kGuid, &desc);
        CHECK(hr == S_OK && bstr_eq(desc, L"H51-BSTR-Desc"),
              "GetGUIDDescription hr=0x%08lx", (unsigned long)hr);
        SysFreeString(desc);
        ITfCategoryMgr_UnregisterGUIDDescription(cat, &kClsid, &kGuid);
        ITfCategoryMgr_Release(cat);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_oleaut_bstr_bounds_and_conversions();
    test_msxml_chardata_bstr();
    test_urlmon_and_opc_bstr();
    test_msctf_category_bstr();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H51_P1_UNI7_BSTR_REM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H51_P1_UNI7_BSTR_REM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
