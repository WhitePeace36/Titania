/*
 * p2_2_web_mshtml_487: Verifies all 45 remaining unique P2-2 web COM classes across
 * mshtml (35), urlmon (8), iertutil (1), and ieframe (1 — Internet only):
 *   - CoCreateInstance for all 45 CLSIDs + QI NULL/unknown/identity/invalid pointer checks
 *   - DllGetClassObject directly on mshtml.dll, ieframe.dll, iertutil.dll
 *   - HTMLDocument (IHTMLDocument2/3, IPersistStreamInit, IPersistMoniker, IOleObject,
 *     IOleCommandTarget, IDispatch, IObjectWithSite, IMarkupServices, IHTMLElement body,
 *     write/writeln SAFEARRAY, Load/Save stream round-trip, htmlfile ProgID)
 *   - HTMLPopup (IHTMLPopup show/hide/get_document/get_isOpen)
 *   - PersistentZoneIdentifier (IZoneIdentifier GetId/SetId/Remove + IPersistFile Load/Save)
 *   - HttpProtocol / HttpsProtocol / FtpProtocol / AboutProtocol / ResProtocol / JSProtocol /
 *     MailtoProtocol / DeCompMimeFilter (IInternetProtocol/Ex, IInternetProtocolInfo,
 *     IInternetPriority, Start/StartEx/Read/Seek/ParseUrl/CombineUrl/CompareUrl/QueryInfo)
 *   - CUri (IUri, IPersistStream Save/Load round-trip, IUriBuilder)
 *   - HTMLLoadOptions (IHtmlLoadOptions / IOptionArray SetOption/QueryOption)
 *   - IImgCtx (Load, SelectChanges, SetCallback, GetStateInfo, Disconnect)
 *   - All 7 C*PropertyPage classes (IPropertyPage::GetPageInfo, SetObjects, Activate/Deactivate)
 */

#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <docobj.h>
#include <urlmon.h>
#include <optary.h>
#include <mshtml.h>
#include <iimgctx.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++;                                                           \
    }                                                                           \
} while (0)

/* Local GUIDs for classes not always defined in mingw headers */
static const GUID MY_CLSID_IEFrame_Internet         = { 0x871C5380, 0x42A0, 0x1069, { 0xA2,0xEA, 0x08,0x00,0x2B,0x30,0x30,0x9D } };
static const GUID MY_CLSID_CUri                     = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C, 0xCE,0xCD,0x47,0xC2,0x43,0x0C } };
static const GUID MY_CLSID_CdlProtocol              = { 0x3DD53D40, 0x7B8B, 0x11D0, { 0xB0,0x13, 0x00,0xAA,0x00,0x59,0xCE,0x02 } };
static const GUID MY_CLSID_DeCompMimeFilter         = { 0x8F6B0360, 0xB80D, 0x11D0, { 0xA9,0xB3, 0x00,0x60,0x97,0x94,0x23,0x11 } };
static const GUID MY_CLSID_FtpProtocol              = { 0x79EAC9E3, 0xBAF9, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_CLSID_GopherProtocol           = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_CLSID_HttpProtocol             = { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_CLSID_HttpsProtocol            = { 0x79EAC9E5, 0xBAF9, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_CLSID_MkProtocol               = { 0x79EAC9E6, 0xBAF9, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_CLSID_PersistentZoneIdentifier = { 0x0968E258, 0x16C7, 0x4DBA, { 0xAA,0x86, 0x46,0x2D,0xD6,0x1E,0x31,0xA3 } };

static const GUID MY_CLSID_AboutProtocol             = { 0x3050F406, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CAnchorBrowsePropertyPage = { 0x3050F3BB, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CBackgroundPropertyPage   = { 0x3050F232, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CCDAnchorPropertyPage     = { 0x3050F1FC, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CCDGenericPropertyPage    = { 0x3050F17F, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CDocBrowsePropertyPage    = { 0x3050F3B4, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CDwnBindInfo              = { 0x3050F3C2, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CHiFiUses                 = { 0x5AAF51B3, 0xB1F0, 0x11D1, { 0xB6,0xAB, 0x00,0xA0,0xC9,0x08,0x33,0xE9 } };
static const GUID MY_CLSID_CHtmlComponentConstructor = { 0x3050F4F8, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CImageBrowsePropertyPage  = { 0x3050F3B3, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CInlineStylePropertyPage  = { 0x3050F296, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CPeerHandler              = { 0x5AAF51B2, 0xB1F0, 0x11D1, { 0xB6,0xAB, 0x00,0xA0,0xC9,0x08,0x33,0xE9 } };
static const GUID MY_CLSID_CRecalcEngine             = { 0x3050F499, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CSvrOMUses                = { 0x3050F4F0, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_CoBMPFilter               = { 0x607FD4E8, 0x0A03, 0x11D1, { 0xAB,0x1D, 0x00,0xC0,0x4F,0xC9,0xB3,0x04 } };
static const GUID MY_CLSID_CrSource                  = { 0x65014010, 0x9F62, 0x11D1, { 0xA6,0x51, 0x00,0x60,0x08,0x11,0xD5,0xCE } };
static const GUID MY_CLSID_ExternalFrameworkSite     = { 0x3050F163, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_HTADocument               = { 0x3050F5C8, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_HTMLDocument              = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID MY_CLSID_HTMLLoadOptions           = { 0x18845040, 0x0FA5, 0x11D1, { 0xBA,0x19, 0x00,0xC0,0x4F,0xD9,0x12,0xD0 } };
static const GUID MY_CLSID_HTMLPluginDocument        = { 0x25336921, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID MY_CLSID_HTMLPopup                 = { 0x3050F667, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_HTMLPopupDoc              = { 0x3050F67D, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_HTMLServerDoc             = { 0x3050F4E7, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_IImgCtx                   = { 0x3050F3D6, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_IntDitherer               = { 0x05F6FE1A, 0xECEF, 0x11D0, { 0xAA,0xE7, 0x00,0xC0,0x4F,0xC9,0xB3,0x04 } };
static const GUID MY_CLSID_JSProtocol                = { 0x3050F3B2, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_MHTMLDocument             = { 0x3050F3D9, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_MailtoProtocol            = { 0x3050F3DA, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_ResProtocol               = { 0x3050F3BC, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_SVGDocumentClass          = { 0x30590066, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID MY_CLSID_Scriptlet                 = { 0xAE24FDAE, 0x03C6, 0x11D1, { 0x8B,0x76, 0x00,0x80,0xC7,0x44,0xF3,0x89 } };
static const GUID MY_CLSID_SysimageProtocol          = { 0x76E67A63, 0x06E9, 0x11D2, { 0xA8,0x40, 0x00,0x60,0x08,0x05,0x93,0x82 } };
static const GUID MY_CLSID_TridentAPI                = { 0x429AF92C, 0xA51F, 0x11D2, { 0x86,0x1E, 0x00,0xC0,0x4F,0xA3,0x5C,0x89 } };
static const GUID MY_CLSID_XHTMLDocumentClass        = { 0x30590067, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static const GUID MY_IID_NULL  = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID MY_IID_Bogus = { 0xDEADBEEF, 0x1234, 0x5678, { 0xAA,0xBB, 0xCC,0xDD,0xEE,0xFF,0x00,0x11 } };

typedef struct {
    const char *name;
    const GUID *clsid;
} ClassEntry;

static const ClassEntry kAll45Classes[] = {
    { "ieframe!Internet",                 &MY_CLSID_IEFrame_Internet },
    { "iertutil!CUri",                    &MY_CLSID_CUri },
    { "urlmon!CdlProtocol",               &MY_CLSID_CdlProtocol },
    { "urlmon!DeCompMimeFilter",          &MY_CLSID_DeCompMimeFilter },
    { "urlmon!FtpProtocol",               &MY_CLSID_FtpProtocol },
    { "urlmon!GopherProtocol",            &MY_CLSID_GopherProtocol },
    { "urlmon!HttpProtocol",              &MY_CLSID_HttpProtocol },
    { "urlmon!HttpsProtocol",             &MY_CLSID_HttpsProtocol },
    { "urlmon!MkProtocol",                &MY_CLSID_MkProtocol },
    { "urlmon!PersistentZoneIdentifier",  &MY_CLSID_PersistentZoneIdentifier },
    { "mshtml!AboutProtocol",             &MY_CLSID_AboutProtocol },
    { "mshtml!CAnchorBrowsePropertyPage", &MY_CLSID_CAnchorBrowsePropertyPage },
    { "mshtml!CBackgroundPropertyPage",   &MY_CLSID_CBackgroundPropertyPage },
    { "mshtml!CCDAnchorPropertyPage",     &MY_CLSID_CCDAnchorPropertyPage },
    { "mshtml!CCDGenericPropertyPage",    &MY_CLSID_CCDGenericPropertyPage },
    { "mshtml!CDocBrowsePropertyPage",    &MY_CLSID_CDocBrowsePropertyPage },
    { "mshtml!CDwnBindInfo",              &MY_CLSID_CDwnBindInfo },
    { "mshtml!CHiFiUses",                 &MY_CLSID_CHiFiUses },
    { "mshtml!CHtmlComponentConstructor", &MY_CLSID_CHtmlComponentConstructor },
    { "mshtml!CImageBrowsePropertyPage",  &MY_CLSID_CImageBrowsePropertyPage },
    { "mshtml!CInlineStylePropertyPage",  &MY_CLSID_CInlineStylePropertyPage },
    { "mshtml!CPeerHandler",              &MY_CLSID_CPeerHandler },
    { "mshtml!CRecalcEngine",             &MY_CLSID_CRecalcEngine },
    { "mshtml!CSvrOMUses",                &MY_CLSID_CSvrOMUses },
    { "mshtml!CoBMPFilter",               &MY_CLSID_CoBMPFilter },
    { "mshtml!CrSource",                  &MY_CLSID_CrSource },
    { "mshtml!ExternalFrameworkSite",     &MY_CLSID_ExternalFrameworkSite },
    { "mshtml!HTADocument",               &MY_CLSID_HTADocument },
    { "mshtml!HTMLDocument",              &MY_CLSID_HTMLDocument },
    { "mshtml!HTMLLoadOptions",           &MY_CLSID_HTMLLoadOptions },
    { "mshtml!HTMLPluginDocument",        &MY_CLSID_HTMLPluginDocument },
    { "mshtml!HTMLPopup",                 &MY_CLSID_HTMLPopup },
    { "mshtml!HTMLPopupDoc",              &MY_CLSID_HTMLPopupDoc },
    { "mshtml!HTMLServerDoc",             &MY_CLSID_HTMLServerDoc },
    { "mshtml!IImgCtx",                   &MY_CLSID_IImgCtx },
    { "mshtml!IntDitherer",               &MY_CLSID_IntDitherer },
    { "mshtml!JSProtocol",                &MY_CLSID_JSProtocol },
    { "mshtml!MHTMLDocument",             &MY_CLSID_MHTMLDocument },
    { "mshtml!MailtoProtocol",            &MY_CLSID_MailtoProtocol },
    { "mshtml!ResProtocol",               &MY_CLSID_ResProtocol },
    { "mshtml!SVGDocumentClass",          &MY_CLSID_SVGDocumentClass },
    { "mshtml!Scriptlet",                 &MY_CLSID_Scriptlet },
    { "mshtml!SysimageProtocol",          &MY_CLSID_SysimageProtocol },
    { "mshtml!TridentAPI",                &MY_CLSID_TridentAPI },
    { "mshtml!XHTMLDocumentClass",        &MY_CLSID_XHTMLDocumentClass },
};

static void test_all_45_cocreate(void)
{
    const size_t n = sizeof(kAll45Classes) / sizeof(kAll45Classes[0]);
    CHECK(n == 45, "expected 45 classes, got %zu", n);
    for (size_t i = 0; i < n; i++) {
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(kAll45Classes[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CoCreateInstance(%s) failed: 0x%08lx", kAll45Classes[i].name, (unsigned long)hr);
        if (!unk) continue;

        /* QI NULL ppv -> E_POINTER */
        hr = IUnknown_QueryInterface(unk, &IID_IUnknown, NULL);
        CHECK(hr == E_POINTER, "%s: QI(NULL ppv) expected E_POINTER, got 0x%08lx", kAll45Classes[i].name, (unsigned long)hr);

        /* QI invalid unwritable ppv -> E_POINTER */
        hr = IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)(uintptr_t)0x1000);
        CHECK(hr == E_POINTER, "%s: QI(bad ppv) expected E_POINTER, got 0x%08lx", kAll45Classes[i].name, (unsigned long)hr);

        /* QI invalid unreadable riid -> E_INVALIDARG or E_POINTER (AggCom) and *ppv cleared */
        void *sentinel = (void *)(uintptr_t)0xCAFEBABE;
        hr = IUnknown_QueryInterface(unk, (const IID *)(uintptr_t)0x1000, &sentinel);
        CHECK((hr == E_INVALIDARG || hr == E_POINTER) && sentinel == NULL, "%s: QI(bad riid) expected E_INVALIDARG/E_POINTER + NULL, got 0x%08lx/%p",
              kAll45Classes[i].name, (unsigned long)hr, sentinel);

        /* QI unknown IID -> E_NOINTERFACE and *ppv cleared */
        sentinel = (void *)(uintptr_t)0xCAFEBABE;
        hr = IUnknown_QueryInterface(unk, &MY_IID_Bogus, &sentinel);
        CHECK(hr == E_NOINTERFACE && sentinel == NULL, "%s: QI(bogus) expected E_NOINTERFACE/NULL, got 0x%08lx/%p",
              kAll45Classes[i].name, (unsigned long)hr, sentinel);

        /* Canonical IUnknown identity */
        IUnknown *unk2 = NULL;
        hr = IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&unk2);
        CHECK(hr == S_OK && unk2 == unk, "%s: canonical IUnknown mismatch", kAll45Classes[i].name);
        if (unk2) IUnknown_Release(unk2);

        IUnknown_Release(unk);
    }
}

static void test_dll_get_class_object(void)
{
    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    struct { const char *dll; const GUID *good; const GUID *bad; } cases[] = {
        { "mshtml.dll",   &MY_CLSID_HTMLDocument,     &MY_CLSID_CUri },
        { "ieframe.dll",  &MY_CLSID_IEFrame_Internet, &MY_CLSID_HTMLDocument },
        { "iertutil.dll", &MY_CLSID_CUri,             &MY_CLSID_HTMLDocument },
    };
    for (size_t i = 0; i < 3; i++) {
        HMODULE hm = LoadLibraryA(cases[i].dll);
        CHECK(hm != NULL, "LoadLibraryA(%s) failed", cases[i].dll);
        if (!hm) continue;
        dgco_t fn = (dgco_t)(void *)GetProcAddress(hm, "DllGetClassObject");
        CHECK(fn != NULL, "GetProcAddress(%s, DllGetClassObject) failed", cases[i].dll);
        if (fn) {
            IClassFactory *cf = NULL;
            HRESULT hr = fn(cases[i].good, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "%s DllGetClassObject(good) failed: 0x%08lx", cases[i].dll, (unsigned long)hr);
            if (cf) {
                IUnknown *obj = NULL;
                hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&obj);
                CHECK(hr == S_OK && obj != NULL, "%s CF::CreateInstance failed: 0x%08lx", cases[i].dll, (unsigned long)hr);
                if (obj) IUnknown_Release(obj);
                IClassFactory_Release(cf);
            }
            void *p = (void *)(uintptr_t)0x1234;
            hr = fn(cases[i].bad, &IID_IClassFactory, &p);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && p == NULL, "%s DllGetClassObject(bad) expected CLASS_E_CLASSNOTAVAILABLE, got 0x%08lx",
                  cases[i].dll, (unsigned long)hr);
            hr = fn(NULL, &IID_IClassFactory, &p);
            CHECK(FAILED(hr), "%s DllGetClassObject(NULL clsid) should fail", cases[i].dll);
        }
        FreeLibrary(hm);
    }
}

static void test_html_document(void)
{
    CLSID prog_clsid = { 0 };
    HRESULT hr = CLSIDFromProgID(L"htmlfile", &prog_clsid);
    CHECK(hr == S_OK && IsEqualGUID(&prog_clsid, &MY_CLSID_HTMLDocument), "CLSIDFromProgID(htmlfile) failed");

    IHTMLDocument2 *doc2 = NULL;
    hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreateInstance(HTMLDocument, IHTMLDocument2) failed: 0x%08lx", (unsigned long)hr);
    if (!doc2) return;

    /* Canonical IUnknown across all interfaces */
    IUnknown *u_base = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IUnknown, (void **)&u_base) == S_OK, "QI IUnknown");

    /* ReadyState / URL / Title / DesignMode / Cookie (Win11: freshly created HTMLDocument is "uninitialized") */
    BSTR b = NULL;
    CHECK(IHTMLDocument2_get_readyState(doc2, &b) == S_OK && b && wcscmp(b, L"uninitialized") == 0, "default readyState");
    if (b) { SysFreeString(b); b = NULL; }

    BSTR url_in = SysAllocString(L"https://launcher.example.com/news");
    CHECK(IHTMLDocument2_put_URL(doc2, url_in) == S_OK, "put_URL");
    SysFreeString(url_in);
    CHECK(IHTMLDocument2_get_URL(doc2, &b) == S_OK && b && wcscmp(b, L"https://launcher.example.com/news") == 0, "get_URL");
    if (b) { SysFreeString(b); b = NULL; }

    BSTR title_in = SysAllocString(L"Titania Launcher");
    CHECK(IHTMLDocument2_put_title(doc2, title_in) == S_OK, "put_title");
    SysFreeString(title_in);
    CHECK(IHTMLDocument2_get_title(doc2, &b) == S_OK && b && wcscmp(b, L"Titania Launcher") == 0, "get_title");
    if (b) { SysFreeString(b); b = NULL; }

    /* write / writeln via SAFEARRAY of VARIANT(VT_BSTR) */
    SAFEARRAYBOUND sb = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &sb);
    CHECK(sa != NULL, "SafeArrayCreate");
    if (sa) {
        VARIANT *pv = NULL;
        SafeArrayAccessData(sa, (void **)&pv);
        VariantInit(&pv[0]);
        pv[0].vt = VT_BSTR;
        pv[0].bstrVal = SysAllocString(L"<b>Welcome</b>");
        SafeArrayUnaccessData(sa);
        CHECK(IHTMLDocument2_write(doc2, sa) == S_OK, "IHTMLDocument2::write");
        CHECK(IHTMLDocument2_writeln(doc2, sa) == S_OK, "IHTMLDocument2::writeln");
        SafeArrayDestroy(sa);
    }

    /* Body IHTMLElement reflects written HTML */
    IHTMLElement *body = NULL;
    CHECK(IHTMLDocument2_get_body(doc2, &body) == S_OK && body != NULL, "get_body");
    if (body) {
        CHECK(IHTMLElement_get_tagName(body, &b) == S_OK && b && wcscmp(b, L"BODY") == 0, "body tagName");
        if (b) { SysFreeString(b); b = NULL; }
        CHECK(IHTMLElement_get_innerHTML(body, &b) == S_OK && b && wcsstr(b, L"<b>Welcome</b>") != NULL, "body innerHTML after write");
        if (b) { SysFreeString(b); b = NULL; }
        CHECK(IHTMLElement_get_innerText(body, &b) == S_OK && b && wcsstr(b, L"Welcome") != NULL, "body innerText");
        if (b) { SysFreeString(b); b = NULL; }
        IHTMLElement_Release(body);
    }

    /* IPersistStreamInit: InitNew, Load from IStream, Save round-trip */
    IPersistStreamInit *psi = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi != NULL, "QI IPersistStreamInit");
    if (psi) {
        IUnknown *u_psi = NULL;
        CHECK(IPersistStreamInit_QueryInterface(psi, &IID_IUnknown, (void **)&u_psi) == S_OK && u_psi == u_base, "IPersistStreamInit IUnknown identity");
        if (u_psi) IUnknown_Release(u_psi);

        CLSID cid = { 0 };
        CHECK(IPersistStreamInit_GetClassID(psi, &cid) == S_OK && IsEqualGUID(&cid, &MY_CLSID_HTMLDocument), "PSI GetClassID");
        CHECK(IPersistStreamInit_InitNew(psi) == S_OK, "PSI InitNew");
        CHECK(IPersistStreamInit_IsDirty(psi) == S_FALSE, "PSI IsDirty after InitNew");

        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
        if (stm) {
            const char *html = "<html><head><title>StreamTitle</title></head><body><p>Hello Stream</p></body></html>";
            ULONG wr = 0;
            LARGE_INTEGER z = { { 0, 0 } };
            CHECK(IStream_Write(stm, html, (ULONG)strlen(html), &wr) == S_OK, "stream write");
            CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK, "stream seek");
            CHECK(IPersistStreamInit_Load(psi, stm) == S_OK, "PSI Load");
            CHECK(IHTMLDocument2_get_title(doc2, &b) == S_OK && b && wcscmp(b, L"StreamTitle") == 0, "title after PSI Load");
            if (b) { SysFreeString(b); b = NULL; }

            IStream *stm2 = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm2) == S_OK && stm2) {
                CHECK(IPersistStreamInit_Save(psi, stm2, TRUE) == S_OK, "PSI Save");
                IStream_Release(stm2);
            }
            IStream_Release(stm);
        }
        IPersistStreamInit_Release(psi);
    }

    /* IPersistMoniker */
    IPersistMoniker *pm = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IPersistMoniker, (void **)&pm) == S_OK && pm != NULL, "QI IPersistMoniker");
    if (pm) {
        IMoniker *mk = NULL;
        if (CreateURLMoniker(NULL, L"https://moniker.example.org/page", &mk) == S_OK && mk) {
            CHECK(IPersistMoniker_Load(pm, TRUE, mk, NULL, 0) == S_OK, "IPersistMoniker::Load");
            CHECK(IHTMLDocument2_get_URL(doc2, &b) == S_OK && b && wcsstr(b, L"moniker.example.org") != NULL, "URL after IPersistMoniker::Load");
            if (b) { SysFreeString(b); b = NULL; }
            IMoniker *cur = NULL;
            CHECK(IPersistMoniker_GetCurMoniker(pm, &cur) == S_OK && cur == mk, "GetCurMoniker");
            if (cur) IMoniker_Release(cur);
            IMoniker_Release(mk);
        }
        IPersistMoniker_Release(pm);
    }

    /* IHTMLDocument3 */
    IHTMLDocument3 *doc3 = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3 != NULL, "QI IHTMLDocument3");
    if (doc3) {
        IUnknown *u_doc3 = NULL;
        CHECK(IHTMLDocument3_QueryInterface(doc3, &IID_IUnknown, (void **)&u_doc3) == S_OK && u_doc3 == u_base, "IHTMLDocument3 IUnknown identity");
        if (u_doc3) IUnknown_Release(u_doc3);

        BSTR dir_in = SysAllocString(L"ltr");
        CHECK(IHTMLDocument3_put_dir(doc3, dir_in) == S_OK, "doc3 put_dir");
        SysFreeString(dir_in);
        CHECK(IHTMLDocument3_get_dir(doc3, &b) == S_OK && b && wcscmp(b, L"ltr") == 0, "doc3 get_dir");
        if (b) { SysFreeString(b); b = NULL; }
        IHTMLDocument3_Release(doc3);
    }

    /* IOleObject */
    IOleObject *ole = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IOleObject, (void **)&ole) == S_OK && ole != NULL, "QI IOleObject");
    if (ole) {
        CLSID cid = { 0 };
        CHECK(IOleObject_GetUserClassID(ole, &cid) == S_OK && IsEqualGUID(&cid, &MY_CLSID_HTMLDocument), "IOleObject GetUserClassID");
        SIZEL sz_in = { 8000, 6000 }, sz_out = { 0, 0 };
        CHECK(IOleObject_SetExtent(ole, DVASPECT_CONTENT, &sz_in) == S_OK, "SetExtent");
        CHECK(IOleObject_GetExtent(ole, DVASPECT_CONTENT, &sz_out) == S_OK && sz_out.cx == 8000 && sz_out.cy == 6000, "GetExtent");
        DWORD misc = 0;
        CHECK(IOleObject_GetMiscStatus(ole, DVASPECT_CONTENT, &misc) == S_OK && misc != 0, "GetMiscStatus");
        LPOLESTR utype = NULL;
        CHECK(IOleObject_GetUserType(ole, USERCLASSTYPE_FULL, &utype) == S_OK && utype != NULL, "GetUserType");
        if (utype) CoTaskMemFree(utype);
        IOleObject_Release(ole);
    }

    /* IOleCommandTarget */
    IOleCommandTarget *cmd = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IOleCommandTarget, (void **)&cmd) == S_OK && cmd != NULL, "QI IOleCommandTarget");
    if (cmd) {
        OLECMD oc = { 1, 0 };
        CHECK(IOleCommandTarget_QueryStatus(cmd, NULL, 1, &oc, NULL) == S_OK && (oc.cmdf & OLECMDF_SUPPORTED), "QueryStatus");
        CHECK(IOleCommandTarget_Exec(cmd, NULL, 1, 0, NULL, NULL) == S_OK, "Exec");
        IOleCommandTarget_Release(cmd);
    }

    /* IMarkupServices */
    IMarkupServices *ms = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IMarkupServices, (void **)&ms) == S_OK && ms != NULL, "QI IMarkupServices");
    if (ms) {
        ELEMENT_TAG_ID tid = TAGID_NULL;
        BSTR tag_div = SysAllocString(L"div");
        CHECK(IMarkupServices_GetTagIDForName(ms, tag_div, &tid) == S_OK && tid != TAGID_NULL, "GetTagIDForName(div)");
        SysFreeString(tag_div);
        CHECK(IMarkupServices_GetNameForTagID(ms, tid, &b) == S_OK && b && _wcsicmp(b, L"div") == 0, "GetNameForTagID(div)");
        if (b) { SysFreeString(b); b = NULL; }
        IMarkupServices_Release(ms);
    }

    /* IDispatch GetIDsOfNames + Invoke(title) */
    IDispatch *disp = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL, "QI IDispatch");
    if (disp) {
        LPOLESTR nm = (LPOLESTR)L"title";
        DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(disp, &MY_IID_NULL, &nm, 1, 0, &did) == S_OK && did == 1, "IDispatch GetIDsOfNames(title)");
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT vres;
        VariantInit(&vres);
        CHECK(IDispatch_Invoke(disp, did, &MY_IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &vres, NULL, NULL) == S_OK &&
              vres.vt == VT_BSTR && vres.bstrVal && wcscmp(vres.bstrVal, L"StreamTitle") == 0, "IDispatch Invoke(get title)");
        VariantClear(&vres);
        IDispatch_Release(disp);
    }

    /* HTMLPopup */
    IHTMLPopup *pop = NULL;
    hr = CoCreateInstance(&MY_CLSID_HTMLPopup, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLPopup, (void **)&pop);
    CHECK(hr == S_OK && pop != NULL, "CoCreateInstance(HTMLPopup)");
    if (pop) {
        VARIANT_BOOL open = VARIANT_TRUE;
        CHECK(IHTMLPopup_get_isOpen(pop, &open) == S_OK && open == VARIANT_FALSE, "popup initially closed");
        CHECK(IHTMLPopup_show(pop, 0, 0, 100, 100, NULL) == S_OK, "popup show");
        CHECK(IHTMLPopup_get_isOpen(pop, &open) == S_OK && open == VARIANT_TRUE, "popup open after show");
        IHTMLDocument *pdoc = NULL;
        CHECK(IHTMLPopup_get_document(pop, &pdoc) == S_OK && pdoc != NULL, "popup get_document");
        if (pdoc) IHTMLDocument_Release(pdoc);
        CHECK(IHTMLPopup_hide(pop) == S_OK, "popup hide");
        CHECK(IHTMLPopup_get_isOpen(pop, &open) == S_OK && open == VARIANT_FALSE, "popup closed after hide");
        IHTMLPopup_Release(pop);
    }

    if (u_base) IUnknown_Release(u_base);
    IHTMLDocument2_Release(doc2);
}

static void test_persistent_zone_identifier(void)
{
    IZoneIdentifier *zi = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_PersistentZoneIdentifier, NULL, CLSCTX_INPROC_SERVER, &IID_IZoneIdentifier, (void **)&zi);
    CHECK(hr == S_OK && zi != NULL, "CoCreateInstance(PersistentZoneIdentifier)");
    if (!zi) return;

    DWORD z = 0;
    hr = IZoneIdentifier_GetId(zi, &z);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && z == URLZONE_UNTRUSTED, "initial GetId expected ERROR_NOT_FOUND, got 0x%08lx", (unsigned long)hr);
    CHECK(IZoneIdentifier_GetId(zi, NULL) == E_INVALIDARG, "GetId(NULL)");
    CHECK(IZoneIdentifier_GetId(zi, (DWORD *)(uintptr_t)0x1000) == E_INVALIDARG, "GetId(bad ptr)");

    CHECK(IZoneIdentifier_SetId(zi, URLZONE_INTERNET) == S_OK, "SetId(INTERNET)");
    CHECK(IZoneIdentifier_GetId(zi, &z) == S_OK && z == URLZONE_INTERNET, "GetId == INTERNET");
    CHECK(IZoneIdentifier_SetId(zi, 99) == E_INVALIDARG, "SetId(invalid)");
    CHECK(IZoneIdentifier_SetId(zi, URLZONE_TRUSTED) == S_OK, "SetId(TRUSTED)");

    /* IPersistFile round-trip on a temp file */
    IPersistFile *pf = NULL;
    CHECK(IZoneIdentifier_QueryInterface(zi, &IID_IPersistFile, (void **)&pf) == S_OK && pf != NULL, "QI IPersistFile");
    if (pf) {
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(IZoneIdentifier_QueryInterface(zi, &IID_IUnknown, (void **)&u1) == S_OK, "zi IUnknown");
        CHECK(IPersistFile_QueryInterface(pf, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2, "PZI canonical IUnknown");
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);

        CLSID cid = { 0 };
        CHECK(IPersistFile_GetClassID(pf, &cid) == S_OK && IsEqualGUID(&cid, &MY_CLSID_PersistentZoneIdentifier), "PZI GetClassID");

        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(tmpfile, L"%sp2_zone_487_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(tmpfile);

        CHECK(IPersistFile_Load(pf, tmpfile, 0) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "Load missing file");
        CHECK(IPersistFile_Save(pf, tmpfile, TRUE) == S_OK, "Save temp file");

        /* Reload in a fresh instance */
        IZoneIdentifier *zi2 = NULL;
        if (CoCreateInstance(&MY_CLSID_PersistentZoneIdentifier, NULL, CLSCTX_INPROC_SERVER, &IID_IZoneIdentifier, (void **)&zi2) == S_OK && zi2) {
            IPersistFile *pf2 = NULL;
            if (IZoneIdentifier_QueryInterface(zi2, &IID_IPersistFile, (void **)&pf2) == S_OK && pf2) {
                CHECK(IPersistFile_Load(pf2, tmpfile, 0) == S_OK, "Load saved file");
                DWORD z2 = 0;
                CHECK(IZoneIdentifier_GetId(zi2, &z2) == S_OK && z2 == URLZONE_TRUSTED, "reloaded zone == TRUSTED (got %lu)", (unsigned long)z2);
                CHECK(IZoneIdentifier_Remove(zi2) == S_OK, "Remove");
                CHECK(IPersistFile_Save(pf2, tmpfile, TRUE) == S_OK, "Save after Remove");
                IPersistFile_Release(pf2);
            }
            IZoneIdentifier_Release(zi2);
        }

        /* Reload again -> removed */
        CHECK(IPersistFile_Load(pf, tmpfile, 0) == S_OK, "Load after Remove");
        CHECK(IZoneIdentifier_GetId(zi, &z) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND), "GetId after Remove+Save+Load");
        DeleteFileW(tmpfile);
        IPersistFile_Release(pf);
    }

    IZoneIdentifier_Release(zi);
}

static void test_protocols(void)
{
    /* AboutProtocol: Start + Read + Seek + ParseUrl + QueryInfo */
    IInternetProtocol *about = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&about);
    CHECK(hr == S_OK && about != NULL, "CoCreateInstance(AboutProtocol)");
    if (about) {
        CHECK(IInternetProtocol_Start(about, L"about:hello", NULL, NULL, 0, 0) == S_OK, "AboutProtocol::Start");
        static const WCHAR expect_hello[] = { 0xfeff,'<','H','T','M','L','>','h','e','l','l','o','<','/','H','T','M','L','>',0 };
        BYTE buf[64] = { 0 };
        ULONG got = 0;
        CHECK(IInternetProtocol_Read(about, buf, sizeof(buf), &got) == S_OK &&
              got == sizeof(expect_hello) && memcmp(buf, expect_hello, sizeof(expect_hello)) == 0,
              "AboutProtocol::Read got %lu bytes (expected %lu)", (unsigned long)got, (unsigned long)sizeof(expect_hello));
        LARGE_INTEGER z = { { 0, 0 } };
        ULARGE_INTEGER np = { { 0, 0 } };
        CHECK(IInternetProtocol_Seek(about, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "AboutProtocol::Seek");
        CHECK(IInternetProtocol_LockRequest(about, 0) == S_OK, "LockRequest");
        CHECK(IInternetProtocol_UnlockRequest(about) == S_OK, "UnlockRequest");

        IInternetProtocolInfo *info = NULL;
        CHECK(IInternetProtocol_QueryInterface(about, &IID_IInternetProtocolInfo, (void **)&info) == S_OK && info != NULL, "About QI Info");
        if (info) {
            IUnknown *u1 = NULL, *u2 = NULL;
            IInternetProtocol_QueryInterface(about, &IID_IUnknown, (void **)&u1);
            IInternetProtocolInfo_QueryInterface(info, &IID_IUnknown, (void **)&u2);
            CHECK(u1 && u1 == u2, "Protocol canonical IUnknown");
            if (u1) IUnknown_Release(u1);
            if (u2) IUnknown_Release(u2);

            WCHAR out[128] = { 0 };
            DWORD cch = 0;
            CHECK(IInternetProtocolInfo_ParseUrl(info, L"about:blank", PARSE_SCHEMA, 0, out, 128, &cch, 0) == INET_E_DEFAULT_ACTION,
                  "About ParseUrl(PARSE_SCHEMA) == INET_E_DEFAULT_ACTION");
            CHECK(IInternetProtocolInfo_ParseUrl(info, L"about:blank", PARSE_SECURITY_URL, 0, out, 128, &cch, 0) == S_OK &&
                  wcscmp(out, L"about:blank") == 0, "About ParseUrl(PARSE_SECURITY_URL)");
            DWORD val = 99, cb = 0;
            CHECK(IInternetProtocolInfo_QueryInfo(info, L"about:blank", QUERY_USES_NETWORK, 0, &val, sizeof val, &cb, 0) == S_OK && val == 0,
                  "About QUERY_USES_NETWORK == 0");
            CHECK(IInternetProtocolInfo_QueryInfo(info, L"about:blank", QUERY_IS_SAFE, 0, &val, sizeof val, &cb, 0) == S_OK && val == 1,
                  "About QUERY_IS_SAFE == 1");
            IInternetProtocolInfo_Release(info);
        }
        CHECK(IInternetProtocol_Terminate(about, 0) == S_OK, "Terminate");
        IInternetProtocol_Release(about);
    }

    /* HttpProtocol & HttpsProtocol: ParseUrl, CombineUrl, QueryInfo, IInternetProtocolEx, IInternetPriority */
    IInternetProtocolInfo *http_info = NULL;
    hr = CoCreateInstance(&MY_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocolInfo, (void **)&http_info);
    CHECK(hr == S_OK && http_info != NULL, "CoCreateInstance(HttpProtocol, Info)");
    if (http_info) {
        WCHAR out[256] = { 0 };
        DWORD cch = 0;
        CHECK(IInternetProtocolInfo_CombineUrl(http_info, L"http://example.com/a/b", L"../c", 0, out, 256, &cch, 0) == S_OK &&
              wcsstr(out, L"example.com/c") != NULL, "Http CombineUrl");
        DWORD val = 0, cb = 0;
        CHECK(IInternetProtocolInfo_QueryInfo(http_info, L"http://example.com/", QUERY_USES_NETWORK, 0, &val, sizeof val, &cb, 0) == S_OK && val == 1,
              "Http QUERY_USES_NETWORK == 1");
        CHECK(IInternetProtocolInfo_QueryInfo(http_info, L"http://example.com/", QUERY_IS_SECURE, 0, &val, sizeof val, &cb, 0) == S_OK && val == 0,
              "Http QUERY_IS_SECURE == 0");

        IInternetPriority *prio = NULL;
        CHECK(IInternetProtocolInfo_QueryInterface(http_info, &IID_IInternetPriority, (void **)&prio) == S_OK && prio != NULL, "Http QI Priority");
        if (prio) {
            LONG p = 0;
            CHECK(IInternetPriority_SetPriority(prio, 5) == S_OK, "SetPriority");
            CHECK(IInternetPriority_GetPriority(prio, &p) == S_OK && p == 5, "GetPriority");
            IInternetPriority_Release(prio);
        }

        IInternetProtocolEx *pex = NULL;
        CHECK(IInternetProtocolInfo_QueryInterface(http_info, &IID_IInternetProtocolEx, (void **)&pex) == S_OK && pex != NULL, "Http QI ProtocolEx");
        if (pex) {
            IUri *uri = NULL;
            if (CreateUri(L"http://example.com/test", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri) {
                HRESULT shr = IInternetProtocolEx_StartEx(pex, uri, NULL, NULL, 0, 0);
                CHECK(shr == S_OK || shr == (HRESULT)0x800C0004L /* INET_E_CANNOT_CONNECT */, "Http StartEx hr=0x%08lx", (unsigned long)shr);
                IUri_Release(uri);
            }
            IInternetProtocolEx_Release(pex);
        }
        IInternetProtocolInfo_Release(http_info);
    }

    IInternetProtocolInfo *https_info = NULL;
    hr = CoCreateInstance(&MY_CLSID_HttpsProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocolInfo, (void **)&https_info);
    CHECK(hr == S_OK && https_info != NULL, "CoCreateInstance(HttpsProtocol, Info)");
    if (https_info) {
        DWORD val = 0, cb = 0;
        CHECK(IInternetProtocolInfo_QueryInfo(https_info, L"https://example.com/", QUERY_IS_SECURE, 0, &val, sizeof val, &cb, 0) == S_OK && val == 1,
              "Https QUERY_IS_SECURE == 1");
        IInternetProtocolInfo_Release(https_info);
    }

    /* ResProtocol: ParseUrl */
    IInternetProtocolInfo *res_info = NULL;
    hr = CoCreateInstance(&MY_CLSID_ResProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocolInfo, (void **)&res_info);
    CHECK(hr == S_OK && res_info != NULL, "CoCreateInstance(ResProtocol, Info)");
    if (res_info) {
        WCHAR out[256] = { 0 }, expected_sec[MAX_PATH + 16] = L"file://";
        DWORD cch = 0;
        DWORD splen = SearchPathW(NULL, L"ieframe.dll", NULL, MAX_PATH, expected_sec + 7, NULL);
        CHECK(splen > 0 && IInternetProtocolInfo_ParseUrl(res_info, L"res://ieframe.dll/navcancl.htm", PARSE_SECURITY_URL, 0, out, 256, &cch, 0) == S_OK &&
              wcscmp(out, expected_sec) == 0, "Res ParseUrl(SECURITY_URL) got '%ls' expected '%ls'", out, expected_sec);
        IInternetProtocolInfo_Release(res_info);
    }
}

static void test_curi_loadopts_imgctx_proppage(void)
{
    /* CUri: IUri + IPersistStream + IUriBuilder */
    IUri *curi = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IUri, (void **)&curi);
    CHECK(hr == S_OK && curi != NULL, "CoCreateInstance(CUri, IUri)");
    if (curi) {
        IPersistStream *ps = NULL;
        CHECK(IUri_QueryInterface(curi, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL, "CUri QI IPersistStream");
        if (ps) {
            CLSID cid = { 0 };
            CHECK(IPersistStream_GetClassID(ps, &cid) == S_OK && IsEqualGUID(&cid, &MY_CLSID_CUri), "CUri GetClassID");
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                CHECK(IPersistStream_Save(ps, stm, FALSE) == S_OK, "CUri Save");
                LARGE_INTEGER z = { { 0, 0 } };
                IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                CHECK(IPersistStream_Load(ps, stm) == S_OK, "CUri Load");
                IStream_Release(stm);
            }
            IPersistStream_Release(ps);
        }
        IUriBuilder *ub = NULL;
        CHECK(IUri_QueryInterface(curi, &IID_IUriBuilder, (void **)&ub) == S_OK && ub != NULL, "CUri QI IUriBuilder");
        if (ub) {
            CHECK(IUriBuilder_SetSchemeName(ub, L"https") == S_OK, "CUri builder SetSchemeName");
            CHECK(IUriBuilder_SetHost(ub, L"titania.test") == S_OK, "CUri builder SetHost");
            CHECK(IUriBuilder_SetPath(ub, L"/ok") == S_OK, "CUri builder SetPath");
            IUri *built = NULL;
            CHECK(IUriBuilder_CreateUri(ub, Uri_CREATE_CANONICALIZE, 0, 0, &built) == S_OK && built != NULL, "CUri builder CreateUri");
            if (built) {
                BSTR host = NULL;
                CHECK(IUri_GetHost(built, &host) == S_OK && host && wcscmp(host, L"titania.test") == 0, "built URI host");
                if (host) SysFreeString(host);
                IUri_Release(built);
            }
            IUriBuilder_Release(ub);
        }
        IUri_Release(curi);
    }

    /* HTMLLoadOptions */
    IHtmlLoadOptions *lo = NULL;
    hr = CoCreateInstance(&MY_CLSID_HTMLLoadOptions, NULL, CLSCTX_INPROC_SERVER, &IID_IHtmlLoadOptions, (void **)&lo);
    CHECK(hr == S_OK && lo != NULL, "CoCreateInstance(HTMLLoadOptions)");
    if (lo) {
        ULONG cb = 4;
        DWORD val = 0;
        CHECK(IHtmlLoadOptions_QueryOption(lo, HTMLLOADOPTION_CODEPAGE, &val, &cb) == S_OK && cb == 0, "unset option cb == 0");
        DWORD cp = 65001;
        CHECK(IHtmlLoadOptions_SetOption(lo, HTMLLOADOPTION_CODEPAGE, &cp, sizeof cp) == S_OK, "SetOption");
        cb = 2;
        CHECK(IHtmlLoadOptions_QueryOption(lo, HTMLLOADOPTION_CODEPAGE, &val, &cb) == E_FAIL && cb == 4, "QueryOption too small");
        cb = 4;
        CHECK(IHtmlLoadOptions_QueryOption(lo, HTMLLOADOPTION_CODEPAGE, &val, &cb) == S_OK && cb == 4 && val == 65001, "QueryOption exact");
        CHECK(IHtmlLoadOptions_QueryOption(lo, HTMLLOADOPTION_CODEPAGE, &val, NULL) == E_INVALIDARG, "QueryOption NULL pcb");
        IHtmlLoadOptions_Release(lo);
    }

    /* IImgCtx */
    IImgCtx *img = NULL;
    hr = CoCreateInstance(&MY_CLSID_IImgCtx, NULL, CLSCTX_INPROC_SERVER, &IID_IImgCtx, (void **)&img);
    CHECK(hr == S_OK && img != NULL, "CoCreateInstance(IImgCtx)");
    if (img) {
        ULONG st = 0;
        SIZE sz = { 0, 0 };
        CHECK(IImgCtx_GetStateInfo(img, &st, &sz, FALSE) == S_OK && (st & IMGLOAD_NOTLOADED), "IImgCtx initial NOTLOADED");
        CHECK(IImgCtx_SelectChanges(img, IMGCHG_COMPLETE, 0, FALSE) == S_OK, "IImgCtx SelectChanges");
        CHECK(IImgCtx_Load(img, L"about:blank", 0) == S_OK, "IImgCtx Load");
        CHECK(IImgCtx_GetStateInfo(img, &st, &sz, TRUE) == S_OK && (st & IMGLOAD_COMPLETE), "IImgCtx COMPLETE");
        CHECK(IImgCtx_Disconnect(img) == S_OK, "IImgCtx Disconnect");
        IImgCtx_Release(img);
    }

    /* PropertyPage */
    IPropertyPage *pp = NULL;
    hr = CoCreateInstance(&MY_CLSID_CAnchorBrowsePropertyPage, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyPage, (void **)&pp);
    CHECK(hr == S_OK && pp != NULL, "CoCreateInstance(CAnchorBrowsePropertyPage)");
    if (pp) {
        PROPPAGEINFO ppi = { 0 };
        ppi.cb = sizeof(ppi);
        CHECK(IPropertyPage_GetPageInfo(pp, &ppi) == S_OK && ppi.pszTitle != NULL, "PropertyPage GetPageInfo");
        if (ppi.pszTitle) CoTaskMemFree(ppi.pszTitle);
        RECT rc = { 0, 0, 320, 240 };
        CHECK(IPropertyPage_Activate(pp, NULL, &rc, FALSE) == S_OK, "PropertyPage Activate");
        CHECK(IPropertyPage_IsPageDirty(pp) == S_FALSE, "PropertyPage IsPageDirty");
        CHECK(IPropertyPage_Apply(pp) == S_OK, "PropertyPage Apply");
        CHECK(IPropertyPage_Deactivate(pp) == S_OK, "PropertyPage Deactivate");
        IPropertyPage_Release(pp);
    }
}

/* Custom guest IStream returning bogus got > 4096 to verify H1 stack-OOB protection */
typedef struct {
    IStream iface;
    LONG refs;
    ULONG bogus_got;
} BogusReadStream;

static HRESULT WINAPI bogus_qi(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        IStream_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bogus_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((BogusReadStream *)iface)->refs); }
static ULONG WINAPI bogus_release(IStream *iface) { return (ULONG)InterlockedDecrement(&((BogusReadStream *)iface)->refs); }
static HRESULT WINAPI bogus_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    BogusReadStream *s = (BogusReadStream *)iface;
    (void)pv; (void)cb;
    if (pcbRead) *pcbRead = s->bogus_got;
    return S_OK;
}
static HRESULT WINAPI bogus_write(IStream *i, const void *p, ULONG c, ULONG *w) { (void)i;(void)p;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bogus_seek(IStream *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI bogus_setsize(IStream *i, ULARGE_INTEGER s) { (void)i;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI bogus_copyto(IStream *i, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bogus_commit(IStream *i, DWORD f) { (void)i;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI bogus_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI bogus_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI bogus_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI bogus_stat(IStream *i, STATSTG *s, DWORD f) { (void)i;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI bogus_clone(IStream *i, IStream **p) { (void)i;(void)p; return E_NOTIMPL; }

static IStreamVtbl kBogusStreamVtbl = {
    bogus_qi, bogus_addref, bogus_release, bogus_read, bogus_write,
    bogus_seek, bogus_setsize, bogus_copyto, bogus_commit, bogus_revert,
    bogus_lock, bogus_unlock, bogus_stat, bogus_clone
};

static void test_r1_regressions(void)
{
    /* H1: PersistStreamInit::Load rejects guest IStream returning got > 4096 & 0xFFFFFFFF */
    IHTMLDocument2 *doc2 = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2) == S_OK && doc2, "H1 doc2");
    if (doc2) {
        IPersistStreamInit *psi = NULL;
        if (IHTMLDocument2_QueryInterface(doc2, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
            BogusReadStream bs1 = { { &kBogusStreamVtbl }, 1, 65536 };
            CHECK(IPersistStreamInit_Load(psi, &bs1.iface) == E_FAIL, "H1: got=65536 must fail with E_FAIL");
            BogusReadStream bs2 = { { &kBogusStreamVtbl }, 1, 0xFFFFFFFFu };
            CHECK(IPersistStreamInit_Load(psi, &bs2.iface) == E_FAIL, "H1: got=0xFFFFFFFF must fail with E_FAIL");
            /* Also test zero-vtable object pointer */
            void *zero_obj[4] = { NULL, NULL, NULL, NULL };
            CHECK(IPersistStreamInit_Load(psi, (IStream *)zero_obj) == E_INVALIDARG, "H3: zero-vtable IStream must fail");
            IPersistStreamInit_Release(psi);
        }

        /* H2: SAFEARRAY cbElements validation & unreadable SAFEARRAY pointer */
        BYTE small_buf[1] = { 0 };
        SAFEARRAY bad_sa;
        memset(&bad_sa, 0, sizeof bad_sa);
        bad_sa.cDims = 1;
        bad_sa.fFeatures = FADF_VARIANT;
        bad_sa.cbElements = 1;
        bad_sa.pvData = small_buf;
        bad_sa.rgsabound[0].cElements = 1;
        CHECK(IHTMLDocument2_write(doc2, &bad_sa) == E_INVALIDARG, "H2: FADF_VARIANT with cbElements=1 must return E_INVALIDARG");
        CHECK(IHTMLDocument2_write(doc2, (SAFEARRAY *)(uintptr_t)0x1000) == E_POINTER, "H2: unreadable SAFEARRAY* must return E_POINTER");

        /* H4: VT_BYREF|VT_BSTR works cleanly without reading pointer bytes as WCHARs; VT_ARRAY|VT_BSTR rejected */
        BSTR byref_bstr = SysAllocString(L"ByRefText");
        SAFEARRAYBOUND sb = { 1, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &sb);
        if (sa) {
            VARIANT *pv = NULL;
            SafeArrayAccessData(sa, (void **)&pv);
            VariantInit(&pv[0]);
            pv[0].vt = VT_BYREF | VT_BSTR;
            pv[0].pbstrVal = &byref_bstr;
            SafeArrayUnaccessData(sa);
            CHECK(IHTMLDocument2_write(doc2, sa) == S_OK, "H4: write with VT_BYREF|VT_BSTR");
            /* Clear vt before SafeArrayDestroy so oleaut doesn't double-free stack ptr */
            SafeArrayAccessData(sa, (void **)&pv);
            pv[0].vt = VT_EMPTY;
            SafeArrayUnaccessData(sa);
            SafeArrayDestroy(sa);
        }
        IHTMLElement *body = NULL;
        if (IHTMLDocument2_get_body(doc2, &body) == S_OK && body) {
            BSTR html = NULL;
            CHECK(IHTMLElement_get_innerHTML(body, &html) == S_OK && html && wcsstr(html, L"ByRefText") != NULL, "H4: body contains ByRefText");
            if (html) SysFreeString(html);
            IHTMLElement_Release(body);
        }
        IDispatch *disp = NULL;
        if (IHTMLDocument2_QueryInterface(doc2, &IID_IDispatch, (void **)&disp) == S_OK && disp) {
            VARIANT v_byref;
            VariantInit(&v_byref);
            v_byref.vt = VT_BYREF | VT_BSTR;
            v_byref.pbstrVal = &byref_bstr;
            DISPPARAMS dp = { &v_byref, NULL, 1, 0 };
            CHECK(IDispatch_Invoke(disp, 1, &MY_IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK, "H4: Invoke put_title VT_BYREF|VT_BSTR");
            BSTR got_t = NULL;
            CHECK(IHTMLDocument2_get_title(doc2, &got_t) == S_OK && got_t && wcscmp(got_t, L"ByRefText") == 0, "H4: title == ByRefText");
            if (got_t) SysFreeString(got_t);

            VARIANT v_arr;
            VariantInit(&v_arr);
            v_arr.vt = VT_ARRAY | VT_BSTR;
            v_arr.parray = NULL;
            DISPPARAMS dp2 = { &v_arr, NULL, 1, 0 };
            CHECK(IDispatch_Invoke(disp, 1, &MY_IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp2, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH,
                  "H4: Invoke put_title VT_ARRAY|VT_BSTR rejected");

            /* L2: GetIDsOfNames cNames > 1 returns DISP_E_UNKNOWNNAME */
            LPOLESTR nms[2] = { (LPOLESTR)L"title", (LPOLESTR)L"arg1" };
            DISPID dids[2] = { 0, 0 };
            CHECK(IDispatch_GetIDsOfNames(disp, &MY_IID_NULL, nms, 2, 0, dids) == DISP_E_UNKNOWNNAME && dids[0] == 1 && dids[1] == -1,
                  "L2: GetIDsOfNames cNames==2 returns DISP_E_UNKNOWNNAME");
            IDispatch_Release(disp);
        }
        SysFreeString(byref_bstr);

        /* M1: Exact mshtml.h ELEMENT_TAG_ID constants */
        IMarkupServices *ms = NULL;
        if (IHTMLDocument2_QueryInterface(doc2, &IID_IMarkupServices, (void **)&ms) == S_OK && ms) {
            struct { const WCHAR *name; ELEMENT_TAG_ID id; } tags[] = {
                { L"a", TAGID_A }, { L"body", TAGID_BODY }, { L"br", TAGID_BR },
                { L"button", TAGID_BUTTON }, { L"div", TAGID_DIV }, { L"form", TAGID_FORM },
                { L"head", TAGID_HEAD }, { L"hr", TAGID_HR }, { L"html", TAGID_HTML },
                { L"iframe", TAGID_IFRAME }, { L"img", TAGID_IMG }, { L"input", TAGID_INPUT },
                { L"p", TAGID_P }, { L"script", TAGID_SCRIPT }, { L"span", TAGID_SPAN },
                { L"style", TAGID_STYLE }, { L"table", TAGID_TABLE }, { L"td", TAGID_TD },
                { L"title", TAGID_TITLE }, { L"tr", TAGID_TR },
            };
            for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); i++) {
                BSTR tn = SysAllocString(tags[i].name);
                ELEMENT_TAG_ID got_id = TAGID_NULL;
                CHECK(IMarkupServices_GetTagIDForName(ms, tn, &got_id) == S_OK && got_id == tags[i].id,
                      "M1: GetTagIDForName(%ls) expected %d got %d", tags[i].name, (int)tags[i].id, (int)got_id);
                SysFreeString(tn);
                BSTR rn = NULL;
                CHECK(IMarkupServices_GetNameForTagID(ms, tags[i].id, &rn) == S_OK && rn && _wcsicmp(rn, tags[i].name) == 0,
                      "M1: GetNameForTagID(%d) expected %ls", (int)tags[i].id, tags[i].name);
                if (rn) SysFreeString(rn);
            }
            /* M4: Unwritable non-NULL optional out-ptr -> E_POINTER */
            CHECK(IMarkupServices_ParseString(ms, (OLECHAR *)L"<b>x</b>", 0, (IMarkupContainer **)(uintptr_t)0x1000, NULL, NULL) == E_POINTER,
                  "M4: ParseString bad ppContainerResult");
            IMarkupServices_Release(ms);
        }

        /* M4: Unwritable non-NULL optional out-ptrs on execCommand / execCommandShowHelp / attachEvent */
        VARIANT v_empty;
        VariantInit(&v_empty);
        CHECK(IHTMLDocument2_execCommand(doc2, NULL, VARIANT_FALSE, v_empty, (VARIANT_BOOL *)(uintptr_t)0x1000) == E_POINTER, "M4: execCommand bad pfRet");
        CHECK(IHTMLDocument2_execCommandShowHelp(doc2, NULL, (VARIANT_BOOL *)(uintptr_t)0x1000) == E_POINTER, "M4: execCommandShowHelp bad pfRet");
        IHTMLDocument3 *doc3 = NULL;
        if (IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
            CHECK(IHTMLDocument3_attachEvent(doc3, NULL, NULL, (VARIANT_BOOL *)(uintptr_t)0x1000) == E_POINTER, "M4: attachEvent bad pfRet");
            IHTMLDocument3_Release(doc3);
        }
        IHTMLDocument2_Release(doc2);
    }

    /* H3 & M2 & L2: CUri IsEqual/SetIUri invalid pointer, self SetIUri, PersistStream::Load invalidating builder, GetClassID(NULL)==E_POINTER */
    IUri *curi = NULL;
    if (CoCreateInstance(&MY_CLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IUri, (void **)&curi) == S_OK && curi) {
        BOOL eq = FALSE;
        void *zero_obj[4] = { NULL, NULL, NULL, NULL };
        CHECK(IUri_IsEqual(curi, (IUri *)(uintptr_t)0x1000, &eq) == E_INVALIDARG, "H3: CUri::IsEqual(0x1000)");
        CHECK(IUri_IsEqual(curi, (IUri *)zero_obj, &eq) == E_INVALIDARG, "H3: CUri::IsEqual(zero-vtable)");
        CHECK(IUri_IsEqual(curi, curi, (BOOL *)(uintptr_t)0x1000) == E_POINTER, "H3: CUri::IsEqual(bad out)");

        IUriBuilder *ub = NULL;
        if (IUri_QueryInterface(curi, &IID_IUriBuilder, (void **)&ub) == S_OK && ub) {
            CHECK(IUriBuilder_SetIUri(ub, (IUri *)(uintptr_t)0x1000) == E_INVALIDARG, "H3: SetIUri(0x1000)");
            CHECK(IUriBuilder_SetIUri(ub, (IUri *)zero_obj) == E_INVALIDARG, "H3: SetIUri(zero-vtable)");
            CHECK(IUriBuilder_SetIUri(ub, curi) == S_OK, "H3: self SetIUri must not cycle/crash");
            IUriBuilder_Release(ub);
        }
        IPersistStream *ps = NULL;
        if (IUri_QueryInterface(curi, &IID_IPersistStream, (void **)&ps) == S_OK && ps) {
            CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER, "L2: CUri::GetClassID(NULL) == E_POINTER");
            IPersistStream_Release(ps);
        }
        IUri_Release(curi);
    }

    /* M3: PersistentZoneIdentifier Save rejects invalid zone 999 + GetFullPathNameW path canonicalization */
    IZoneIdentifier *zi = NULL;
    if (CoCreateInstance(&MY_CLSID_PersistentZoneIdentifier, NULL, CLSCTX_INPROC_SERVER, &IID_IZoneIdentifier, (void **)&zi) == S_OK && zi) {
        IPersistFile *pf = NULL;
        if (IZoneIdentifier_QueryInterface(zi, &IID_IPersistFile, (void **)&pf) == S_OK && pf) {
            WCHAR tmpdir[MAX_PATH], fullpath[MAX_PATH], dotpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            wsprintfW(fullpath, L"%sp2_zone_m3_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
            wsprintfW(dotpath, L"%s.\\p2_zone_m3_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(fullpath);

            CHECK(IZoneIdentifier_SetId(zi, 999) == E_INVALIDARG, "M3: SetId(999) == E_INVALIDARG");
            CHECK(IPersistFile_Save(pf, fullpath, TRUE) == E_INVALIDARG, "M3: Save after SetId(999) must return E_INVALIDARG");
            CHECK(GetFileAttributesW(fullpath) == INVALID_FILE_ATTRIBUTES, "M3: invalid Save must not create file");

            CHECK(IZoneIdentifier_SetId(zi, URLZONE_INTRANET) == S_OK, "M3: SetId(INTRANET)");
            CHECK(IPersistFile_Save(pf, dotpath, TRUE) == S_OK, "M3: Save with dotpath");

            IZoneIdentifier *zi2 = NULL;
            if (CoCreateInstance(&MY_CLSID_PersistentZoneIdentifier, NULL, CLSCTX_INPROC_SERVER, &IID_IZoneIdentifier, (void **)&zi2) == S_OK && zi2) {
                IPersistFile *pf2 = NULL;
                if (IZoneIdentifier_QueryInterface(zi2, &IID_IPersistFile, (void **)&pf2) == S_OK && pf2) {
                    DWORD z = 0;
                    CHECK(IPersistFile_Load(pf2, fullpath, 0) == S_OK, "M3: Load with canonical fullpath");
                    CHECK(IZoneIdentifier_GetId(zi2, &z) == S_OK && z == URLZONE_INTRANET, "M3: canonicalized zone == INTRANET");
                    IPersistFile_Release(pf2);
                }
                IZoneIdentifier_Release(zi2);
            }
            DeleteFileW(fullpath);
            IPersistFile_Release(pf);
        }
        IZoneIdentifier_Release(zi);
    }

    /* L2: PropertyPage::GetPageInfo accepts cb == 0 */
    IPropertyPage *pp = NULL;
    if (CoCreateInstance(&MY_CLSID_CAnchorBrowsePropertyPage, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyPage, (void **)&pp) == S_OK && pp) {
        PROPPAGEINFO ppi;
        memset(&ppi, 0, sizeof ppi);
        CHECK(IPropertyPage_GetPageInfo(pp, &ppi) == S_OK && ppi.cb == sizeof(ppi) && ppi.pszTitle != NULL, "L2: GetPageInfo cb==0");
        if (ppi.pszTitle) CoTaskMemFree(ppi.pszTitle);
        IPropertyPage_Release(pp);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    test_all_45_cocreate();
    test_dll_get_class_object();
    test_html_document();
    test_persistent_zone_identifier();
    test_protocols();
    test_curi_loadopts_imgctx_proppage();
    test_r1_regressions();

    CoUninitialize();

    if (g_failures == 0) {
        printf("P2_2_WEB_MSHTML_487 OK\n");
        return 0;
    }
    fprintf(stderr, "P2_2_WEB_MSHTML_487 FAILED (%d failures)\n", g_failures);
    return 1;
}
