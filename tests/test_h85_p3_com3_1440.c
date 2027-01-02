/*
 * Regression test for Hunt 85 Wave 0 (H84-AV-12 Part 3):
 * Fault-safe COM out-pointer clears and AddRef/factory publish pokes with
 * zero reference leaks in src/mshtml_dom.cpp and src/p4_com_classes.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(kIID_Bogus,                    0xDEAD8503, 0xBEEF, 0x1440, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88);
DEF_GUID(kCLSID_HTMLDocument,           0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13);

/* P4 COM CLSIDs & IIDs */
DEF_GUID(kCLSID_DxDiagProvider,         0xA65B8071, 0x3BFE, 0x4213, 0x9A,0x5B,0x49,0x1D,0xA4,0x46,0x1C,0xA7);
DEF_GUID(kIID_IDxDiagProvider,          0x9C6B4CB0, 0x23F8, 0x49CC, 0xA3,0xED,0x45,0xA5,0x50,0x00,0xA6,0xD2);
DEF_GUID(kIID_IDxDiagContainer,         0x7D0F462F, 0x4064, 0x4862, 0xBC,0x7F,0x93,0x3E,0x50,0x58,0xC1,0x0F);

DEF_GUID(kCLSID_GameExplorer,           0x9A5EA990, 0x3034, 0x4D6F, 0x91,0x28,0x01,0xF3,0xC6,0x10,0x22,0xBC);
DEF_GUID(kIID_IGameExplorer,            0xE7B2FB72, 0xD728, 0x49B3, 0xA5,0xF2,0x18,0xEB,0xF5,0xF1,0x34,0x9E);
DEF_GUID(kIID_IGameExplorer2,           0x86874AA7, 0xA1ED, 0x450D, 0xA7,0xEB,0xB8,0x9E,0x20,0xB2,0xFF,0xF3);

DEF_GUID(kCLSID_AutomaticUpdates,       0xBFE18E9C, 0x6D87, 0x4450, 0xB3,0x7C,0xE0,0x2F,0x0B,0x37,0x38,0x03);
DEF_GUID(kIID_IAutomaticUpdates,        0x673425BF, 0xC082, 0x4C7C, 0xBD,0xFD,0x56,0x94,0x64,0xB8,0xE0,0xCE);
DEF_GUID(kIID_IAutomaticUpdatesSettings,0x2EE48F22, 0xAF3C, 0x405F, 0x89,0x70,0xF7,0x1B,0xE1,0x2E,0xE9,0xA2);

DEF_GUID(kCLSID_UpdateSession,          0x4CB43D7F, 0x7EEE, 0x4906, 0x86,0x98,0x60,0xDA,0x1C,0x38,0xF2,0xFE);
DEF_GUID(kIID_IUpdateSession,           0x816858A4, 0x260D, 0x4260, 0x93,0x3A,0x25,0x85,0xF1,0xAB,0xC7,0x6B);
DEF_GUID(kIID_IUpdateSearcher,          0x8F45ABF1, 0xF9AE, 0x4B95, 0xA9,0x33,0xF0,0xF6,0x6E,0x50,0x56,0xEA);

DEF_GUID(kCLSID_ADOConnection,          0x00000514, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kIID__Connection,              0x00000550, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kCLSID_ADORecordset,           0x00000535, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kIID__Recordset,               0x00000556, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);

DEF_GUID(kCLSID_DataLinks,              0x2206CDB2, 0x19C1, 0x11D1, 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29);
DEF_GUID(kIID_IDataSourceLocator,       0x2206CCB2, 0x19C1, 0x11D1, 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29);
DEF_GUID(kIID_IDataInitialize,          0x2206CCB1, 0x19C1, 0x11D1, 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29);

DEF_GUID(kCLSID_DataConvert,            0xC8B522D1, 0x5CF3, 0x11CE, 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D);
DEF_GUID(kIID_IDataConvert,             0x0C733A8D, 0x2A1C, 0x11CE, 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D);
DEF_GUID(kIID_IDCInfo,                  0x0C733A9C, 0x2A1C, 0x11CE, 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D);

DEF_GUID(kCLSID_UserIdentityManager,    0xA9AE6C91, 0x1D1B, 0x11D2, 0xB2,0x1A,0x00,0xC0,0x4F,0xA3,0x57,0xFA);
DEF_GUID(kIID_IUserIdentityManager,     0xA9AE6C90, 0x1D1B, 0x11D2, 0xB2,0x1A,0x00,0xC0,0x4F,0xA3,0x57,0xFA);
DEF_GUID(kIID_IEnumUserIdentity,        0xA9AE6C8F, 0x1D1B, 0x11D2, 0xB2,0x1A,0x00,0xC0,0x4F,0xA3,0x57,0xFA);

DEF_GUID(kCLSID_SpVoice,                0x96749377, 0x3391, 0x11D2, 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96);
DEF_GUID(kIID_ISpVoice,                 0x6C44DF74, 0x72B9, 0x4992, 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4);
DEF_GUID(kIID_ISpeechVoice,             0x269316D8, 0x57BD, 0x11D2, 0x9E,0xEE,0x00,0xC0,0x4F,0x79,0x73,0x96);

DEF_GUID(kCLSID_SpStream,               0x715D9C59, 0x4442, 0x11D2, 0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28);
DEF_GUID(kIID_ISpStream,                0x12E3CCA9, 0x7518, 0x44C5, 0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E);

DEF_GUID(kCLSID_D3DX8,                  0x58356C5D, 0x0BFD, 0x48ED, 0x93,0xC5,0xF4,0x52,0x0B,0x62,0x33,0xDE);
DEF_GUID(kIID_ID3DX8,                   0x3AC50043, 0xCF82, 0x4C44, 0x86,0x2E,0xB2,0x06,0xB4,0xF0,0x33,0x01);

static void **g_ro_out = NULL;
static void **g_na_out = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void check_qi_fault_safety(IUnknown *u, const GUID *iid, const char *label)
{
    ULONG r0 = get_refcount(u);
    void *ok = (void *)(uintptr_t)0xDEADBEEF;

    HRESULT hr = IUnknown_QueryInterface(u, iid, NULL);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", label, (unsigned long)hr);

    hr = IUnknown_QueryInterface(u, iid, g_ro_out);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", label, (unsigned long)hr);
    CHECK(*g_ro_out == (void *)(uintptr_t)0x12345678, "%s QI(RO) preserved RO page", label);

    hr = IUnknown_QueryInterface(u, iid, g_na_out);
    CHECK(hr == E_POINTER, "%s QI(NOACCESS) hr=0x%08lx", label, (unsigned long)hr);

    /* Bogus IID with RO/NOACCESS must also fail cleanly with E_POINTER */
    hr = IUnknown_QueryInterface(u, &kIID_Bogus, g_ro_out);
    CHECK(hr == E_POINTER, "%s QI(bogus, RO) hr=0x%08lx", label, (unsigned long)hr);
    hr = IUnknown_QueryInterface(u, &kIID_Bogus, g_na_out);
    CHECK(hr == E_POINTER, "%s QI(bogus, NOACCESS) hr=0x%08lx", label, (unsigned long)hr);

    /* Bogus IID with valid out must zero *out and return E_NOINTERFACE */
    hr = IUnknown_QueryInterface(u, &kIID_Bogus, &ok);
    CHECK(hr == E_NOINTERFACE && ok == NULL, "%s QI(bogus, ok) hr=0x%08lx ok=%p", label, (unsigned long)hr, ok);

    /* Verify ZERO reference leak across all failed QI calls */
    ULONG r1 = get_refcount(u);
    CHECK(r1 == r0, "%s refcount after failed QIs: got %lu want %lu", label, (unsigned long)r1, (unsigned long)r0);

    /* Valid QI must succeed and release cleanly back to r0 */
    ok = NULL;
    hr = IUnknown_QueryInterface(u, iid, &ok);
    CHECK(hr == S_OK && ok != NULL, "%s QI(valid) hr=0x%08lx ok=%p", label, (unsigned long)hr, ok);
    if (ok) {
        IUnknown_Release((IUnknown *)ok);
        ULONG r2 = get_refcount(u);
        CHECK(r2 == r0, "%s refcount after valid QI+Release: got %lu want %lu", label, (unsigned long)r2, (unsigned long)r0);
    }
}

/* ================================================================== Part 1: mshtml_dom.cpp */

static IHTMLDocument2 *create_doc_html(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    HGLOBAL hg;
    IStream *stm = NULL;
    size_t len = strlen(utf8);

    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        IHTMLDocument2_Release(doc);
        return NULL;
    }
    hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStreamInit_Release(psi);
    return doc;
}

static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc2 = create_doc_html(
        "<!DOCTYPE html><html><head><style>body{color:red}</style></head>"
        "<body><div id='d1' data-x='1'>hello<!--c--></div>"
        "<select id='s1'><option>A</option></select></body></html>");
    CHECK(doc2 != NULL, "create_doc_html");
    if (!doc2) return;

    IHTMLDocument3 *doc3 = NULL;
    HRESULT hr = IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(hr == S_OK && doc3 != NULL, "doc2->QI(IHTMLDocument3)");
    if (!doc3) { IHTMLDocument2_Release(doc2); return; }

    /* Element + DomNode + TypedElemSub (Div) + Text/Comment children + Attr + Collections */
    BSTR bid = SysAllocString(L"d1");
    IHTMLElement *el = NULL;
    hr = IHTMLDocument3_getElementById(doc3, bid, &el);
    SysFreeString(bid);
    CHECK(hr == S_OK && el != NULL, "getElementById(d1)");
    if (el) {
        IUnknown *u = (IUnknown *)el;
        check_qi_fault_safety(u, &IID_IHTMLElement, "DomNode(div)/IHTMLElement");
        check_qi_fault_safety(u, &IID_IHTMLElement2, "DomNode(div)/IHTMLElement2");
        check_qi_fault_safety(u, &IID_IHTMLDOMNode, "DomNode(div)/IHTMLDOMNode");
        check_qi_fault_safety(u, &IID_IHTMLDOMNode2, "DomNode(div)/IHTMLDOMNode2");
        check_qi_fault_safety(u, &IID_IDispatchEx, "DomNode(div)/IDispatchEx");
        check_qi_fault_safety(u, &IID_IHTMLDivElement, "DomNode(div)/IHTMLDivElement(ts->qi)");

        IHTMLDOMNode *dn = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLDOMNode, (void **)&dn)) && dn) {
            ULONG r0 = get_refcount((IUnknown *)dn);
            CHECK(IHTMLDOMNode_get_childNodes(dn, (IDispatch **)g_ro_out) == E_POINTER, "get_childNodes(RO)");
            CHECK(IHTMLDOMNode_get_childNodes(dn, (IDispatch **)g_na_out) == E_POINTER, "get_childNodes(NA)");
            CHECK(IHTMLDOMNode_get_attributes(dn, (IDispatch **)g_ro_out) == E_POINTER, "get_attributes(RO)");
            CHECK(IHTMLDOMNode_get_attributes(dn, (IDispatch **)g_na_out) == E_POINTER, "get_attributes(NA)");
            CHECK(IHTMLDOMNode_get_firstChild(dn, (IHTMLDOMNode **)g_ro_out) == E_POINTER, "get_firstChild(RO)");
            CHECK(IHTMLDOMNode_get_firstChild(dn, (IHTMLDOMNode **)g_na_out) == E_POINTER, "get_firstChild(NA)");
            CHECK(IHTMLDOMNode_cloneNode(dn, VARIANT_FALSE, (IHTMLDOMNode **)g_ro_out) == E_POINTER, "cloneNode(RO)");
            CHECK(IHTMLDOMNode_cloneNode(dn, VARIANT_FALSE, (IHTMLDOMNode **)g_na_out) == E_POINTER, "cloneNode(NA)");
            CHECK(get_refcount((IUnknown *)dn) == r0, "DomNode refcount after failed getters/clone");

            /* Text node child */
            IHTMLDOMNode *fc = NULL;
            if (SUCCEEDED(IHTMLDOMNode_get_firstChild(dn, &fc)) && fc) {
                check_qi_fault_safety((IUnknown *)fc, &IID_IHTMLDOMTextNode, "DomNode(text)/IHTMLDOMTextNode");
                IHTMLDOMNode *nc = NULL;
                if (SUCCEEDED(IHTMLDOMNode_get_nextSibling(fc, &nc)) && nc) {
                    check_qi_fault_safety((IUnknown *)nc, &IID_IHTMLCommentElement, "DomNode(comment)/IHTMLCommentElement");
                    IHTMLDOMNode_Release(nc);
                }
                IHTMLDOMNode_Release(fc);
            }

            /* Children collection + IEnumVARIANT */
            IDispatch *ch_disp = NULL;
            if (SUCCEEDED(IHTMLDOMNode_get_childNodes(dn, &ch_disp)) && ch_disp) {
                check_qi_fault_safety((IUnknown *)ch_disp, &IID_IHTMLDOMChildrenCollection, "DomChildrenCollection");
                IHTMLDOMChildrenCollection *col = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(ch_disp, &IID_IHTMLDOMChildrenCollection, (void **)&col)) && col) {
                    CHECK(IHTMLDOMChildrenCollection_get__newEnum(col, (IUnknown **)g_ro_out) == E_POINTER, "col::_newEnum(RO)");
                    CHECK(IHTMLDOMChildrenCollection_get__newEnum(col, (IUnknown **)g_na_out) == E_POINTER, "col::_newEnum(NA)");
                    CHECK(IHTMLDOMChildrenCollection_item(col, 0, (IDispatch **)g_ro_out) == E_POINTER, "col::item(RO)");
                    IUnknown *en_u = NULL;
                    if (SUCCEEDED(IHTMLDOMChildrenCollection_get__newEnum(col, &en_u)) && en_u) {
                        check_qi_fault_safety(en_u, &IID_IEnumVARIANT, "DomEnumVariant");
                        IEnumVARIANT *ev = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(en_u, &IID_IEnumVARIANT, (void **)&ev)) && ev) {
                            CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_ro_out) == E_POINTER, "DomEnumVariant::Clone(RO)");
                            CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_na_out) == E_POINTER, "DomEnumVariant::Clone(NA)");
                            IEnumVARIANT_Release(ev);
                        }
                        IUnknown_Release(en_u);
                    }
                    IHTMLDOMChildrenCollection_Release(col);
                }
                IDispatch_Release(ch_disp);
            }

            /* Attribute collection + DomAttr */
            IDispatch *at_disp = NULL;
            if (SUCCEEDED(IHTMLDOMNode_get_attributes(dn, &at_disp)) && at_disp) {
                check_qi_fault_safety((IUnknown *)at_disp, &IID_IHTMLAttributeCollection, "DomAttrCollection");
                IHTMLAttributeCollection2 *ac2 = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(at_disp, &IID_IHTMLAttributeCollection2, (void **)&ac2)) && ac2) {
                    BSTR aname = SysAllocString(L"data-x");
                    CHECK(IHTMLAttributeCollection2_getNamedItem(ac2, aname, (IHTMLDOMAttribute **)g_ro_out) == E_POINTER, "getNamedItem(RO)");
                    IHTMLDOMAttribute *attr = NULL;
                    if (SUCCEEDED(IHTMLAttributeCollection2_getNamedItem(ac2, aname, &attr)) && attr) {
                        check_qi_fault_safety((IUnknown *)attr, &IID_IHTMLDOMAttribute, "DomAttr/IHTMLDOMAttribute");
                        check_qi_fault_safety((IUnknown *)attr, &IID_IHTMLDOMAttribute2, "DomAttr/IHTMLDOMAttribute2");
                        IHTMLDOMAttribute2 *a2 = NULL;
                        if (SUCCEEDED(IHTMLDOMAttribute_QueryInterface(attr, &IID_IHTMLDOMAttribute2, (void **)&a2)) && a2) {
                            CHECK(IHTMLDOMAttribute2_cloneNode(a2, VARIANT_FALSE, (IHTMLDOMAttribute **)g_ro_out) == E_POINTER, "DomAttr::cloneNode(RO)");
                            CHECK(IHTMLDOMAttribute2_cloneNode(a2, VARIANT_FALSE, (IHTMLDOMAttribute **)g_na_out) == E_POINTER, "DomAttr::cloneNode(NA)");
                            IHTMLDOMAttribute2_Release(a2);
                        }
                        IHTMLDOMAttribute_Release(attr);
                    }
                    SysFreeString(aname);
                    IHTMLAttributeCollection2_Release(ac2);
                }
                IDispatch_Release(at_disp);
            }
            IHTMLDOMNode_Release(dn);
        }
        IHTMLElement_Release(el);
    }

    /* Select element -> TypedElemSub::get_options */
    BSTR sid = SysAllocString(L"s1");
    IHTMLElement *sel_el = NULL;
    if (SUCCEEDED(IHTMLDocument3_getElementById(doc3, sid, &sel_el)) && sel_el) {
        check_qi_fault_safety((IUnknown *)sel_el, &IID_IHTMLSelectElement, "DomNode(select)/IHTMLSelectElement");
        IHTMLSelectElement *sel = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(sel_el, &IID_IHTMLSelectElement, (void **)&sel)) && sel) {
            ULONG r0 = get_refcount((IUnknown *)sel);
            CHECK(IHTMLSelectElement_get_options(sel, (IDispatch **)g_ro_out) == E_POINTER, "select::get_options(RO)");
            CHECK(IHTMLSelectElement_get_options(sel, (IDispatch **)g_na_out) == E_POINTER, "select::get_options(NA)");
            CHECK(get_refcount((IUnknown *)sel) == r0, "select refcount after get_options fault");
            IHTMLSelectElement_Release(sel);
        }
        IHTMLElement_Release(sel_el);
    }
    SysFreeString(sid);

    /* StyleSheets collection & StyleSheet */
    IHTMLStyleSheetsCollection *ssc = NULL;
    CHECK(IHTMLDocument2_get_styleSheets(doc2, (IHTMLStyleSheetsCollection **)g_ro_out) == E_POINTER, "get_styleSheets(RO)");
    if (SUCCEEDED(IHTMLDocument2_get_styleSheets(doc2, &ssc)) && ssc) {
        check_qi_fault_safety((IUnknown *)ssc, &IID_IHTMLStyleSheetsCollection, "HtmlStyleSheetsColObj");
        CHECK(IHTMLStyleSheetsCollection_get__newEnum(ssc, (IUnknown **)g_ro_out) == E_POINTER, "ssc::_newEnum(RO)");
        VARIANT idx, res;
        VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
        VariantInit(&res);
        if (SUCCEEDED(IHTMLStyleSheetsCollection_item(ssc, &idx, &res)) && res.vt == VT_DISPATCH && res.pdispVal) {
            check_qi_fault_safety((IUnknown *)res.pdispVal, &IID_IHTMLStyleSheet, "HtmlStyleSheetObj");
            IHTMLStyleSheet *ss = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(res.pdispVal, &IID_IHTMLStyleSheet, (void **)&ss)) && ss) {
                ULONG r0 = get_refcount((IUnknown *)ss);
                CHECK(IHTMLStyleSheet_get_owningElement(ss, (IHTMLElement **)g_ro_out) == E_POINTER, "ss::get_owningElement(RO)");
                CHECK(IHTMLStyleSheet_get_owningElement(ss, (IHTMLElement **)g_na_out) == E_POINTER, "ss::get_owningElement(NA)");
                CHECK(IHTMLStyleSheet_get_parentStyleSheet(ss, (IHTMLStyleSheet **)g_ro_out) == E_POINTER, "ss::get_parentStyleSheet(RO)");
                CHECK(IHTMLStyleSheet_get_imports(ss, (IHTMLStyleSheetsCollection **)g_ro_out) == E_POINTER, "ss::get_imports(RO)");
                CHECK(get_refcount((IUnknown *)ss) == r0, "ss refcount after failed getters");
                IHTMLStyleSheet_Release(ss);
            }
            IDispatch_Release(res.pdispVal);
        }
        IHTMLStyleSheetsCollection_Release(ssc);
    }

    /* Document factories with RO/NOACCESS */
    BSTR tag = SysAllocString(L"span");
    CHECK(IHTMLDocument2_createElement(doc2, tag, (IHTMLElement **)g_ro_out) == E_POINTER, "createElement(RO)");
    CHECK(IHTMLDocument2_createElement(doc2, tag, (IHTMLElement **)g_na_out) == E_POINTER, "createElement(NA)");
    CHECK(IHTMLDocument3_createTextNode(doc3, tag, (IHTMLDOMNode **)g_ro_out) == E_POINTER, "createTextNode(RO)");
    SysFreeString(tag);

    IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc2);
}

/* ================================================================== Part 2: p4_com_classes.cpp */

/* Minimal C vtable definitions for targeted P4 factory/getter fault-safety checks */
typedef struct {
    DWORD dwSize;
    DWORD dwDxDiagHeaderVersion;
    BOOL bAllowWHQLChecks;
    void *pReserved;
} DXDIAG_INIT_PARAMS_T;

typedef struct IDxDiagProvider_T IDxDiagProvider_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxDiagProvider_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDxDiagProvider_T *);
    ULONG   (WINAPI *Release)(IDxDiagProvider_T *);
    HRESULT (WINAPI *Initialize)(IDxDiagProvider_T *, DXDIAG_INIT_PARAMS_T *);
    HRESULT (WINAPI *GetRootContainer)(IDxDiagProvider_T *, void **);
} IDxDiagProvider_Vtbl;
struct IDxDiagProvider_T { const IDxDiagProvider_Vtbl *lpVtbl; };

typedef struct IDxDiagContainer_T IDxDiagContainer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxDiagContainer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDxDiagContainer_T *);
    ULONG   (WINAPI *Release)(IDxDiagContainer_T *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(IDxDiagContainer_T *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(IDxDiagContainer_T *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetChildContainer)(IDxDiagContainer_T *, const WCHAR *, void **);
} IDxDiagContainer_Vtbl;
struct IDxDiagContainer_T { const IDxDiagContainer_Vtbl *lpVtbl; };

typedef struct IAutomaticUpdates_T IAutomaticUpdates_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAutomaticUpdates_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAutomaticUpdates_T *);
    ULONG   (WINAPI *Release)(IAutomaticUpdates_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IAutomaticUpdates_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IAutomaticUpdates_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IAutomaticUpdates_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IAutomaticUpdates_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *DetectNow)(IAutomaticUpdates_T *);
    HRESULT (WINAPI *Pause)(IAutomaticUpdates_T *);
    HRESULT (WINAPI *Resume)(IAutomaticUpdates_T *);
    HRESULT (WINAPI *ShowSettingsDialog)(IAutomaticUpdates_T *);
    HRESULT (WINAPI *get_Settings)(IAutomaticUpdates_T *, void **);
} IAutomaticUpdates_Vtbl;
struct IAutomaticUpdates_T { const IAutomaticUpdates_Vtbl *lpVtbl; };

typedef struct IUpdateSession_T IUpdateSession_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUpdateSession_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUpdateSession_T *);
    ULONG   (WINAPI *Release)(IUpdateSession_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUpdateSession_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUpdateSession_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IUpdateSession_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUpdateSession_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_ClientApplicationID)(IUpdateSession_T *, BSTR *);
    HRESULT (WINAPI *put_ClientApplicationID)(IUpdateSession_T *, BSTR);
    HRESULT (WINAPI *get_ReadOnly)(IUpdateSession_T *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_WebProxy)(IUpdateSession_T *, void **);
    HRESULT (WINAPI *put_WebProxy)(IUpdateSession_T *, void *);
    HRESULT (WINAPI *CreateUpdateSearcher)(IUpdateSession_T *, void **);
    HRESULT (WINAPI *CreateUpdateDownloader)(IUpdateSession_T *, void **);
    HRESULT (WINAPI *CreateUpdateInstaller)(IUpdateSession_T *, void **);
} IUpdateSession_Vtbl;
struct IUpdateSession_T { const IUpdateSession_Vtbl *lpVtbl; };

typedef struct IUserIdentity_T IUserIdentity_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUserIdentity_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUserIdentity_T *);
    ULONG   (WINAPI *Release)(IUserIdentity_T *);
    HRESULT (WINAPI *GetCookie)(IUserIdentity_T *, GUID *);
    HRESULT (WINAPI *GetName)(IUserIdentity_T *, WCHAR *, ULONG);
    HRESULT (WINAPI *OpenIdentityRegKey)(IUserIdentity_T *, DWORD, HANDLE *);
} IUserIdentity_Vtbl;
struct IUserIdentity_T { const IUserIdentity_Vtbl *lpVtbl; };

typedef struct IUserIdentityManager_T IUserIdentityManager_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUserIdentityManager_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUserIdentityManager_T *);
    ULONG   (WINAPI *Release)(IUserIdentityManager_T *);
    HRESULT (WINAPI *EnumIdentities)(IUserIdentityManager_T *, void **);
    HRESULT (WINAPI *ManageIdentities)(IUserIdentityManager_T *, HANDLE, DWORD);
    HRESULT (WINAPI *Logon)(IUserIdentityManager_T *, HANDLE, DWORD, IUserIdentity_T **);
} IUserIdentityManager_Vtbl;
struct IUserIdentityManager_T { const IUserIdentityManager_Vtbl *lpVtbl; };

static void test_p4_com_classes(void)
{
    /* 1. DxDiagProvider + DxDiagContainer */
    IDxDiagProvider_T *dxp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DxDiagProvider, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IDxDiagProvider, (void **)&dxp);
    CHECK(hr == S_OK && dxp != NULL, "CoCreateInstance(DxDiagProvider) hr=0x%08lx", (unsigned long)hr);
    if (dxp) {
        check_qi_fault_safety((IUnknown *)dxp, &kIID_IDxDiagProvider, "DxDiagProvider");
        DXDIAG_INIT_PARAMS_T ip;
        memset(&ip, 0, sizeof(ip));
        ip.dwSize = sizeof(ip);
        ip.dwDxDiagHeaderVersion = 111;
        CHECK(dxp->lpVtbl->Initialize(dxp, &ip) == S_OK, "DxDiagProvider::Initialize");
        CHECK(dxp->lpVtbl->GetRootContainer(dxp, g_ro_out) == E_INVALIDARG ||
              dxp->lpVtbl->GetRootContainer(dxp, g_ro_out) == E_POINTER, "DxDiagProvider::GetRootContainer(RO)");
        CHECK(dxp->lpVtbl->GetRootContainer(dxp, g_na_out) == E_INVALIDARG ||
              dxp->lpVtbl->GetRootContainer(dxp, g_na_out) == E_POINTER, "DxDiagProvider::GetRootContainer(NA)");
        IDxDiagContainer_T *root = NULL;
        if (SUCCEEDED(dxp->lpVtbl->GetRootContainer(dxp, (void **)&root)) && root) {
            check_qi_fault_safety((IUnknown *)root, &kIID_IDxDiagContainer, "DxDiagContainer");
            /* Parity: NULL pwszContainer leaves *ppInstance untouched on E_INVALIDARG */
            void *sentinel = (void *)(uintptr_t)0xCAFEBABE;
            CHECK(root->lpVtbl->GetChildContainer(root, NULL, &sentinel) == E_INVALIDARG &&
                  sentinel == (void *)(uintptr_t)0xCAFEBABE, "GetChildContainer(NULL) leaves sentinel");
            CHECK(FAILED(root->lpVtbl->GetChildContainer(root, L"DxDiag_SystemInfo", g_ro_out)),
                  "GetChildContainer(RO)");
            CHECK(FAILED(root->lpVtbl->GetChildContainer(root, L"DxDiag_SystemInfo", g_na_out)),
                  "GetChildContainer(NA)");
            root->lpVtbl->Release(root);
        }
        dxp->lpVtbl->Release(dxp);
    }

    /* 2. GameExplorer (multi-interface tear-off) */
    IUnknown *ge = NULL;
    hr = CoCreateInstance(&kCLSID_GameExplorer, NULL, CLSCTX_INPROC_SERVER, &kIID_IGameExplorer, (void **)&ge);
    CHECK(hr == S_OK && ge != NULL, "CoCreateInstance(GameExplorer) hr=0x%08lx", (unsigned long)hr);
    if (ge) {
        check_qi_fault_safety(ge, &kIID_IGameExplorer, "GameExplorer/v1");
        check_qi_fault_safety(ge, &kIID_IGameExplorer2, "GameExplorer/v2");
        IUnknown_Release(ge);
    }

    /* 3. AutomaticUpdates + get_Settings */
    IAutomaticUpdates_T *au = NULL;
    hr = CoCreateInstance(&kCLSID_AutomaticUpdates, NULL, CLSCTX_INPROC_SERVER, &kIID_IAutomaticUpdates, (void **)&au);
    CHECK(hr == S_OK && au != NULL, "CoCreateInstance(AutomaticUpdates) hr=0x%08lx", (unsigned long)hr);
    if (au) {
        check_qi_fault_safety((IUnknown *)au, &kIID_IAutomaticUpdates, "AutomaticUpdates");
        CHECK(au->lpVtbl->get_Settings(au, g_ro_out) == E_POINTER, "AutomaticUpdates::get_Settings(RO)");
        CHECK(au->lpVtbl->get_Settings(au, g_na_out) == E_POINTER, "AutomaticUpdates::get_Settings(NA)");
        IUnknown *st = NULL;
        if (SUCCEEDED(au->lpVtbl->get_Settings(au, (void **)&st)) && st) {
            check_qi_fault_safety(st, &kIID_IAutomaticUpdatesSettings, "AutomaticUpdatesSettings");
            IUnknown_Release(st);
        }
        au->lpVtbl->Release(au);
    }

    /* 4. UpdateSession factories */
    IUpdateSession_T *us = NULL;
    hr = CoCreateInstance(&kCLSID_UpdateSession, NULL, CLSCTX_INPROC_SERVER, &kIID_IUpdateSession, (void **)&us);
    CHECK(hr == S_OK && us != NULL, "CoCreateInstance(UpdateSession) hr=0x%08lx", (unsigned long)hr);
    if (us) {
        check_qi_fault_safety((IUnknown *)us, &kIID_IUpdateSession, "UpdateSession");
        CHECK(us->lpVtbl->CreateUpdateSearcher(us, g_ro_out) == E_POINTER, "CreateUpdateSearcher(RO)");
        CHECK(us->lpVtbl->CreateUpdateSearcher(us, g_na_out) == E_POINTER, "CreateUpdateSearcher(NA)");
        CHECK(us->lpVtbl->CreateUpdateDownloader(us, g_ro_out) == E_POINTER, "CreateUpdateDownloader(RO)");
        CHECK(us->lpVtbl->CreateUpdateInstaller(us, g_ro_out) == E_POINTER, "CreateUpdateInstaller(RO)");
        IUnknown *srch = NULL;
        if (SUCCEEDED(us->lpVtbl->CreateUpdateSearcher(us, (void **)&srch)) && srch) {
            check_qi_fault_safety(srch, &kIID_IUpdateSearcher, "UpdateSearcher");
            IUnknown_Release(srch);
        }
        us->lpVtbl->Release(us);
    }

    /* 5. ADOConnection + ConnectionPointContainer tear-off + ADORecordset */
    IUnknown *conn = NULL;
    hr = CoCreateInstance(&kCLSID_ADOConnection, NULL, CLSCTX_INPROC_SERVER, &kIID__Connection, (void **)&conn);
    CHECK(hr == S_OK && conn != NULL, "CoCreateInstance(ADOConnection) hr=0x%08lx", (unsigned long)hr);
    if (conn) {
        check_qi_fault_safety(conn, &kIID__Connection, "ADOConnection");
        check_qi_fault_safety(conn, &IID_IConnectionPointContainer, "ADOConnection/ICPC");
        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(conn, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, (IEnumConnectionPoints **)g_ro_out) == E_POINTER, "ADO::EnumCP(RO)");
            CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, (IEnumConnectionPoints **)g_na_out) == E_POINTER, "ADO::EnumCP(NA)");
            IConnectionPointContainer_Release(cpc);
        }
        IUnknown_Release(conn);
    }

    IUnknown *rs = NULL;
    hr = CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &kIID__Recordset, (void **)&rs);
    CHECK(hr == S_OK && rs != NULL, "CoCreateInstance(ADORecordset) hr=0x%08lx", (unsigned long)hr);
    if (rs) {
        check_qi_fault_safety(rs, &kIID__Recordset, "ADORecordset");
        check_qi_fault_safety(rs, &IID_IPersistStream, "ADORecordset/IPersistStream");
        IUnknown_Release(rs);
    }

    /* 6. DataLinks & DataConvert (oledb32) */
    IUnknown *dl = NULL;
    hr = CoCreateInstance(&kCLSID_DataLinks, NULL, CLSCTX_INPROC_SERVER, &kIID_IDataSourceLocator, (void **)&dl);
    CHECK(hr == S_OK && dl != NULL, "CoCreateInstance(DataLinks) hr=0x%08lx", (unsigned long)hr);
    if (dl) {
        check_qi_fault_safety(dl, &kIID_IDataSourceLocator, "DataLinks");
        check_qi_fault_safety(dl, &kIID_IDataInitialize, "DataLinks/IDataInitialize");
        IUnknown_Release(dl);
    }

    IUnknown *dc = NULL;
    hr = CoCreateInstance(&kCLSID_DataConvert, NULL, CLSCTX_INPROC_SERVER, &kIID_IDataConvert, (void **)&dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreateInstance(DataConvert) hr=0x%08lx", (unsigned long)hr);
    if (dc) {
        check_qi_fault_safety(dc, &kIID_IDataConvert, "DataConvert");
        check_qi_fault_safety(dc, &kIID_IDCInfo, "DataConvert/IDCInfo");
        IUnknown_Release(dc);
    }

    /* 7. UserIdentityManager (msident) */
    IUserIdentityManager_T *uim = NULL;
    hr = CoCreateInstance(&kCLSID_UserIdentityManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IUserIdentityManager, (void **)&uim);
    CHECK(hr == S_OK && uim != NULL, "CoCreateInstance(UserIdentityManager) hr=0x%08lx", (unsigned long)hr);
    if (uim) {
        check_qi_fault_safety((IUnknown *)uim, &kIID_IUserIdentityManager, "UserIdentityManager");
        CHECK(uim->lpVtbl->EnumIdentities(uim, g_ro_out) == E_INVALIDARG, "EnumIdentities(RO)");
        CHECK(uim->lpVtbl->EnumIdentities(uim, g_na_out) == E_INVALIDARG, "EnumIdentities(NA)");
        IUnknown *en = NULL;
        if (SUCCEEDED(uim->lpVtbl->EnumIdentities(uim, (void **)&en)) && en) {
            check_qi_fault_safety(en, &kIID_IEnumUserIdentity, "EnumUserIdentity");
            IUnknown_Release(en);
        }
        IUserIdentity_T *uid = NULL;
        CHECK(uim->lpVtbl->Logon(uim, NULL, 0, (IUserIdentity_T **)g_ro_out) == E_INVALIDARG, "Logon(RO)");
        if (SUCCEEDED(uim->lpVtbl->Logon(uim, NULL, 0, &uid)) && uid) {
            CHECK(uid->lpVtbl->OpenIdentityRegKey(uid, 0, (HANDLE *)g_ro_out) == E_INVALIDARG, "OpenIdentityRegKey(RO)");
            CHECK(uid->lpVtbl->OpenIdentityRegKey(uid, 0, (HANDLE *)g_na_out) == E_INVALIDARG, "OpenIdentityRegKey(NA)");
            HANDLE hk = NULL;
            if (SUCCEEDED(uid->lpVtbl->OpenIdentityRegKey(uid, 0, &hk)) && hk)
                RegCloseKey((HKEY)hk);
            uid->lpVtbl->Release(uid);
        }
        uim->lpVtbl->Release(uim);
    }

    /* 8. SAPI SpVoice & SpStream */
    IUnknown *voice = NULL;
    hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, (void **)&voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%08lx", (unsigned long)hr);
    if (voice) {
        check_qi_fault_safety(voice, &kIID_ISpVoice, "SpVoice/ISpVoice");
        check_qi_fault_safety(voice, &kIID_ISpeechVoice, "SpVoice/ISpeechVoice");
        IUnknown_Release(voice);
    }

    IUnknown *spstm = NULL;
    hr = CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, (void **)&spstm);
    CHECK(hr == S_OK && spstm != NULL, "CoCreateInstance(SpStream) hr=0x%08lx", (unsigned long)hr);
    if (spstm) {
        check_qi_fault_safety(spstm, &kIID_ISpStream, "SpStream");
        IUnknown_Release(spstm);
    }

    /* 9. D3DX8 (dx8vb) */
    IUnknown *dx8 = NULL;
    hr = CoCreateInstance(&kCLSID_D3DX8, NULL, CLSCTX_INPROC_SERVER, &kIID_ID3DX8, (void **)&dx8);
    CHECK(hr == S_OK && dx8 != NULL, "CoCreateInstance(D3DX8) hr=0x%08lx", (unsigned long)hr);
    if (dx8) {
        check_qi_fault_safety(dx8, &kIID_ID3DX8, "D3DX8");
        IUnknown_Release(dx8);
    }

    /* 10. Per-DLL DllGetClassObject with RO/NOACCESS out-pointer */
    HMODULE hDx = LoadLibraryA("dxdiagn.dll");
    CHECK(hDx != NULL, "LoadLibrary(dxdiagn.dll)");
    if (hDx) {
        typedef HRESULT (WINAPI *fn_dgco)(REFCLSID, REFIID, void **);
        fn_dgco pDgco = (fn_dgco)(void *)GetProcAddress(hDx, "DllGetClassObject");
        CHECK(pDgco != NULL, "dxdiagn!DllGetClassObject");
        if (pDgco) {
            CHECK(pDgco(&kCLSID_DxDiagProvider, &IID_IClassFactory, g_ro_out) == E_POINTER, "dxdiagn!DGCO(RO)");
            CHECK(pDgco(&kCLSID_DxDiagProvider, &IID_IClassFactory, g_na_out) == E_POINTER, "dxdiagn!DGCO(NA)");
        }
        FreeLibrary(hDx);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc RO/NA pages");
    if (!ro_page || !na_page) return 1;

    *(void **)ro_page = (void *)(uintptr_t)0x12345678;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect PAGE_READONLY");
    g_ro_out = (void **)ro_page;
    g_na_out = (void **)na_page;

    test_mshtml_dom();
    test_p4_com_classes();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_COM3_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H85_P3_COM3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
